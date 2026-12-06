# Boreas Next：连接信用返还的归属问题与 B3 候选方案

**状态：候选 / 未接线 / 未冻结 / 未运行。** 基线 `8bde51f5`。协议文本、`0x0A`/B1a/B1b/B1c
与任何 wire 定义**未改**；代码侧只新增纯算法账本 `crates/boreas-tunnel/src/next_credit.rs`、
`crates/boreas-tunnel/src/next_credit/tests.rs`，以及 `crates/boreas-tunnel/src/lib.rs` 的一行
`pub mod next_credit;`。**没有**编译、`cargo check/test/clippy`、运行、联网、提交或推送。文中所有数字都是**闭式算术上界**（窗口 / RTT），不是吞吐实测，也不是
任何门禁的通过证据。凡标 `[事实]` 的句子可在基线源码或已有文档中逐行核对；标 `[缺口]`
的是当前契约**未**定义、本文只给出候选裁决方式的性质；标 `[待决]` 的必须由某一方负责人裁定。

本文回应 [实施记录](../engineering/boreas-next-implementation.zh-CN.md) 第 33 行记录的反例：

> 先发 8 KiB `REVOKE`（占本类保留池）、再发 8 KiB `BUSINESS`（占通用池），允许 `BUSINESS`
> 先被消费时，仅含增量 `8192` 的 `CONN_WINDOW` 无法说明要归还哪一个池。

本文给 3 个可实现候选，选 1 个，并把 wire 变更、正确性条件、B3 单元正反例、窗口算例与
后续真实负载指标写清。**本文不放宽、不重解释**任何现有帧字段，也不要求改动他人的控制帧
实现；它只是给后续版本对齐用的候选，冻结与否由协议负责人裁定（§10）。

---

## 0. 结论摘要

| # | 结论 | 证据类型 |
|---:|---|---|
| 1 | 冲突是**结构性的**：`CONN_WINDOW` 载荷固定 4 字节、只有 `increment: u32`，没有池/类标识 | `[事实]` `crates/boreas-proto/src/next/fixed.rs:167-220`、`docs/protocol/boreas-next-session.md:309,359` |
| 2 | 因此"还哪个池"只能来自**帧内显式标签**，或来自**删除共享池**使问题不存在；不能来自 TCP 到达顺序、也不能靠两端各自推算 | 本文 §2.3 |
| 3 | **选定方案 B**：lane 严格等于 `STREAM_OPEN.class`，每个 lane 有不可变 ceiling；新增 `CONN_CREDIT(0x0E)` 携带 `lane + 累计水位`；`CONN_WINDOW(0x0A)` 在 v4 **未注册**（沿用 `AUTH` 的"结构合法、协议层拒绝"先例，§4.1） | 本文 §3、§4 |
| 4 | 安全性的关键不是"信标签"，而是每条 lane 的 `occupancy ≤ C`（接收）与 `sent − released_seen ≤ C`（发送）：错标/重复/陈旧的释放通知**最多只能在本 lane ceiling 内移动额度**，越界即连接级错误，无法造成跨池或内存越界 | 本文 §4.3、§5.1 |
| 5 | 现有两个性能门属于**两个不同物理区间**：500 Mbps 门是同机 netns（低 RTT），3 Mbps 门是 200 ms **单程**延迟（RTT≈400 ms，`max_ping: 415`）；把二者混成一个"窗口要多大"的问题是错误陈述 | `[事实]` `.github/workflows/performance.yml:71,78-105`；本文 §6 |
| 6 | 单流 16 KiB 在任何一种 200 ms 读法下都到不了 3 Mbps（0.33–0.66 Mbps）；128 KiB 连接窗口在 RTT≈400 ms 时只有 **2.62 Mbps < 3 Mbps**。要过 3 Mbps 门，`BUSINESS` lane 与单流 ceiling 都需 ≥150 000 B | `[计算]` 本文 §6.2 |
| 7 | 但**不需要** 12.5 MB：12.5 MB 只属于"500 Mbps @ 200 ms RTT"这个**没有任何 CI 门覆盖**的场景。把 `BUSINESS` lane 设为 192 KiB 可同时满足 500 Mbps@RTT≤1 ms 与 3 Mbps@RTT=400 ms | `[计算]` 本文 §6.3 |
| 8 | 代价是单连接最坏内存从 §7.6 的 288 KiB 升到 **512–528 KiB**（双向合计），约 3.56–3.67× 基线 144 KiB；且 `BUSINESS` ceiling 远大于旧"连接队列上限 128 KiB"，因此 §8.2 的**单条聚合上限必须改成按类独立上限**，否则"高优先流出队独立"不成立 | `[计算]`+`[缺口]` 本文 §7 |
| 9 | B3 用例已写成纯单元测试（`next_credit/tests.rs`），但**未运行**；所有吞吐数字都是上界推算，`[未运行]` | 本文 §8、§9 |
| 10 | 最初 B3a 只做**固定 initial capacity + `released_total`**：initial 在构造时一次性承诺，之后唯一更新值是 `released_total <= sent`；**不做**预增授予、动态参数或 wire 分配，`192 KiB`/`512 KiB` 均不是账本常量 | 本文 §0.1、§4.1 |

**推荐（recommendation）**：采纳方案 B，并把 §10 的 DD-1…DD-11 交给对应负责人；在
DD-1（帧号）与 DD-3（内存预算）闭合之前，`next_credit.rs` 不写入"已可上线"的实现，也不接任何
wire 帧。

### 0.1 本轮修订：B3a 收窄为"固定 initial capacity + `released_total`"

**已发现的内部矛盾（本轮修正）**：本文初稿在 §6.3 允许"有界超前授予"，同时又把发送端的检查写成
`cumulative_granted <= sent`。两者不能同时成立：超前授予必然让 `granted_total > sent`。正确写法
只有两类，不能混用：

| 模型 | 唯一更新值 | 发送端可用额度 | 一致性条件 |
|---|---|---|---|
| **固定 capacity（B3a，选定）** | `released_total` | `C − (sent − released_seen)` | `released_total <= sent` |
| 超前授予（**本阶段不做**） | `granted_total`（可 > `sent`） | `C − sent + granted_total` | `granted_total − sent <= C` |

B3a 取第一行：**initial capacity 在构造时一次性承诺并计入全局预算**，之后唯一变化的是
`released_total`；因此 `released_total <= sent` 是一条真正成立、可断言的检查。超前授予整体推迟
（DD-11），§6.3 的授予策略降级为"未来候选"，不再作为 B3a 的实现依据。

**已落地（纯算法，未接线、未冻结）**：

- [`next_credit.rs`](../../crates/boreas-tunnel/src/next_credit.rs)：`Lane`（8 类，typed）、
  `LaneLimits`、`SenderCredit`、`ReceiverCredit`、`CreditError`。
- [`next_credit/tests.rs`](../../crates/boreas-tunnel/src/next_credit/tests.rs)：交错双向、跨 lane
  隔离、容量、越界/陈旧、零额、极值、伪随机对账。
- 仅在 `crates/boreas-tunnel/src/lib.rs` 增加一行 `pub mod next_credit;`。

**边界声明**：这套 `fixed initial / released_total` 账本是**最初独立核心账本**，它**不**标记
wire 冻结，也**不**标记 e2e 冻结，且**没有**实现 `0x0E`；`0x0A`、B1a/B1b/B1c 与协议文本一律
未改。`192 KiB`/`512 KiB` 仍是 §7 的**候选参数**，没有写进账本常量：capacity 由调用方传入，
测试里的数值只是夹具。真实 RTT 复核（已核实高延迟脚本为**双向**、200 ms 为**单程**）要在集成后
再做；在拿到实测前，本文不声称任何吞吐或内存达标。

---

## 1. 事实基线（与本文直接相关的四段代码）

### 1.1 `CONN_WINDOW` 只有 4 字节增量

`[事实]` `ConnWindow` 的载荷是 `increment: u32`，`PAYLOAD_LEN = 4`，校验只有
"非零且 ≤ 2^31-1"（`crates/boreas-proto/src/next/fixed.rs:102-110,167-220`）；注册表行
`0x0A | CONN_WINDOW | 0 | 已建立 | 4`（`boreas-next-session.md:309`），载荷说明同样只有
`increment`（同文件 `:359`）。**没有任何位可以表达"这 8 KiB 是哪个池的"。**

### 1.2 旧账本只有一个连接窗口 + 每流窗口

`[事实]` `h2credit.rs` 是"单方向、一个连接窗口 + 每流窗口"的纯账本：
`WindowUpdate { connection_increment, stream_increment }`（`:32-37`）；`recv_data` 同时扣
两个窗口（`:219-254`）；`release_capacity` 只把 `n` 还给连接窗口、把 `min(n, 缺口)` 还给
流窗口（`:256-334`）；`committed = Σ(开着的流窗口) + 连接窗口 + queued ≤ budget`（`:180-183`）。
它**没有类/池维度**，也没有"这 n 字节属于哪个池"的记录 —— 因为在这个模型里不存在该问题。

### 1.3 现行契约引入了保留池，于是问题出现

`[事实]` §7.2 把每方向的 `W = 128 KiB` 切成"每类保留池 64 KiB + 通用池 64 KiB"，并要求
`R + G == W` 是单元测试断言（`:482-497`）；消费顺序是"先扣本类保留池，扣完再扣通用池"
（`:499`）；`BUSINESS` 权重 1、无保留池（`:391`）。`CONN_WINDOW_INITIAL = 131 072`、
`STREAM_WINDOW_INITIAL = 16 384`、`STREAM_WINDOW_MAX = 131 072`（`:507-513`）。

`[缺口]` 一旦某类的字节**可以跨两个池**，返还 `n` 字节就必须回答"这 n 字节当初扣的是哪个池"。
4 字节的 `increment` 无法回答，且两端都不能可靠地自行推算（见 §2.3）。

### 1.4 准入与内存账本的单位纪律

`[事实]` `resource.rs:10-16` 只有全局握手/认证/每对端/字节四类计数；`ByteCredit` 是 RAII
归还（`:208-225`）。`memledger.rs:34-44` 明确有三个类，其中 `CommittedCredit` 的定义就是
"已经承诺出去的信用"；`memledger.rs:1-12` 声明它**不是**进程上限、不做 RSS 采样。
`scheduler.rs:50-59` 是 DRR + FIFO，`:316-339` 的 `ClassBudget::admit_control` 只是
"Control 类独立的包/字节双上限"，没有连接级调度。

本文的"ceiling"就是 `CommittedCredit`：它在 `HELLO` 时一次性计入，与实际分配的缓冲区分开。

---

## 2. 问题陈述：不可接受的三种"解法"

### 2.1 最小反例

设每方向 `W = 128 KiB`，`REVOKE` 保留池 8 KiB，通用池 64 KiB：

1. A 端开一条 `REVOKE` 流，发 8 KiB。接收方按"先扣本类保留池"把这 8 KiB 记在 `REVOKE` 池。
2. A 端再开一条 `BUSINESS` 流，发 8 KiB。接收方把这 8 KiB 记在通用池。
3. 接收方先消费 `BUSINESS` 的 8 KiB，发 `CONN_WINDOW(8192)`。

问题：A 端收到 8192 后，`REVOKE` 池与通用池各应 +8192，还是其中一个 +8192，还是两者按
某个比例？**帧里没有答案。** 如果 A 端猜错，两端池余额漂移；漂移的下游后果不是"性能差
一点"，而是：`REVOKE` 在业务满载时拿不到自己的保留额度（§7.2 的整个卖点失效），或者
`BUSINESS` 被允许越过通用池上限（内存上界失效）。

### 2.2 为什么这个反例不能靠"改大/改小"绕过

- 把通用池调大不会消除歧义：只要**任何一个类**的字节能跨两个池，返还就仍然有歧义。
- 给 `BUSINESS` 也发保留池只是把"BUSINESS 侵占保留池"问题换成"BUSINESS 与 REVOKE 的保留
  池之间互借"，问题依旧。
- 把 `CONN_WINDOW` 的 4 字节拆成"高 8 位池号 + 低 24 位增量"，是**静默给现有字段赋新义**，
  `fixed.rs` 的解码器、已写好的 `ConnWindow` 类型与任何已对齐该字段的实现都会被无声改变。
  本文明确**拒绝**这种做法。

### 2.3 三种被禁止的"解决"方式

| 被禁方式 | 为什么不成立 |
|---|---|
| 靠 TCP 字节到达顺序反推 | 一条 TCP 连接内部顺序确实一致，但这把**连接层顺序**当成**信用语义的唯一来源**：一旦实现改为多 worker 并发产出、或批量写、或将来出现优先级抢占，发送端的记账顺序就可能与线上顺序不同；而且这使"池"这件与传输无关的事依赖传输的 FIFO 假设，属于把不变量建在实现细节上。契约 §8.3 已经禁止"依赖 `read()` 分片"，同一理由适用于"依赖发送顺序"。 |
| 两端各自按同一规则推算 | 规则"先扣保留池后扣通用池"是**逐字节**的，因此结果依赖该连接上同类的历史交错与并发；两端必须对"哪 8 KiB 先到"达成一致，仍回到上一行。而且两端实现独立演进时，任何一侧的规则漂移都会变成"静默超额"而不是显式错误。 |
| 换一条连接 | 换连接不改变同一条物理路径上的排队（§8.5 的连接级 TCP HOL）、也不改变"一条认证通道"这条不变量（§1）；更要重新认证、重新 ATTACH，成本与语义都不可接受。本文的任何方案都**必须**在单连接内成立。 |

---

## 3. 三个候选

记号：`lane` = 一个"每方向、每类、有独立 ceiling 的信用通道"；`C` = ceiling（承诺上限，
`HELLO` 时固定，B3a 在构造时全额承诺）；`sent` / `released_seen` 是发送端的累计量；
`received` / `released` 是接收端的累计量；`occupancy = received − released`，
`available = C − (sent − released_seen)`。

### 候选 A：保留两池 + 带 tag 的返还帧

新增 `CONN_CREDIT{ kind: u8, increment: u32 }`，`kind ∈ {reserved:REVOKE…, general}`；`0x0A`
继续表示"通用池返还"。消费顺序仍是"先保留后通用"。

| 维度 | 评价 |
|---|---|
| wire | 新帧 1 个；`0x0A` 语义不变 |
| 归属确定性 | **只在禁止 spillover 时确定**。若某类字节可以"先扣保留、扣完扣通用"，那么一条 12 KiB 的 `REVOKE` 流里前 8 KiB 属保留池、后 4 KiB 属通用池；接收端返还 6 KiB 时，tag 该给谁？只能再引入逐字节历史 → 又回到顺序依赖 |
| 结论 | **落选**：它的"确定版本"就是把 spillover 删掉，而那正是候选 B |

### 候选 B（选定）：lane 严格等于 class，另设带类型的返还帧

- 每个类恰好一个 lane；**一个字节的 lane 由它所在流的 `class` 唯一决定**（`STREAM_OPEN.class`，
  `boreas-next-session.md:330-341`），不存在跨池，也不需要逐字节历史。
- 每个 lane 的 `C` 在 `HELLO` 时固定（`[待决]` DD-2：由 `limits` 携带），会话内不可变。
- 新增 `CONN_CREDIT(0x0E)`：`lane + 累计授予水位`，绝对水位而非增量 → 重复/乱序天然幂等。
- 每流仍用**现有** `STREAM_WINDOW`（增量，语义不变）只返还**流**窗口；lane 额度只由
  `CONN_CREDIT` 返还。两个账分开，互不"赋新义"。
- `0x0A CONN_WINDOW` 在 v4 **未注册**：codec 仍结构合法（`FixedError` 层不动），会话层收到即
  `GOAWAY(PROTOCOL_ERROR)`。这与 `AUTH/AUTH_RESULT` 的"codec 合法、协议层禁止"完全同构
  （`boreas-next-session.md:190,300-303`），不是新分层发明。

### 候选 C：取消连接级信用，只保留每流窗口 + 每类并发流上限

不需要新帧，也不需要连接级返还：`BUSINESS` 的内存上界 = `max_business_streams ×
stream_ceiling`。

| 维度 | 评价 |
|---|---|
| wire | **零变更**（只改 §6.1/§7 的数值） |
| 内存上界 | `8 × 192 KiB = 1.5 MiB`（若并发上限 8），或 `64 × 192 KiB = 12 MiB`（若沿用 §7.4 的 64）；比候选 B 差 3–25× |
| 公平 | 无法表达"多流共享一个连接预算"：一条流开满即可占满全部额度，只能靠 DRR 推流，而 DRR 不能约束在途字节 |
| 结论 | **落选**：把一个"每连接"的预算降级成"每流 × 并发数"，等于用内存换简单性，而 §7.6 与 D5 正是要求内存可控 |

### 3.1 比较结论

| 方案 | 归属是否唯一 | 内存上界 | REVOKE 独立性 | 对既有帧的影响 | 裁定 |
|---|---|---|---|---|---|
| A | 否（除非退化成 B） | `Σ` 两池 | 依赖实现 | `0x0A` 保留 | 落选 |
| **B** | **是（lane=class）** | **`Σ C`，逐 lane 封顶** | **结构性（独立 lane + 独立出队上限）** | **新增 1 帧；`0x0A` 未注册** | **选定** |
| C | 是（无池） | `流数 × 流上限` | 靠调度善意 | 无 | 落选 |

---

## 4. 选定方案 B 的规格

### 4.1 术语与账本

| 量 | 位置 | 含义 |
|---|---|---|
| `lane(stream)` | 两端 | `= STREAM_OPEN.class`，`1..=8`；`lane 0` 与未知值非法；`lane` 必须在该 role 的 `granted_classes` 内 |
| `C(lane)` | 两端（`HELLO.limits`） | 每方向 ceiling，会话内不可变 |
| `sent(lane)` | 发送端 | 累计已在该 lane 发出的 `DATA` 字节 |
| `released_seen(lane)` | 发送端 | 已收到的该 lane **累计**释放水位（取最大值） |
| `received(lane)` | 接收端 | 累计已接受的 `DATA` 字节 |
| `released(lane)` | 接收端 | 累计已释放字节（释放水位的来源） |
| `available(lane)` | 发送端 | `C − (sent − released_seen)` |
| `occupancy(lane)` / `remaining(lane)` | 接收端 | `received − released` / `C − occupancy` |
| `stream_w(s)` / `stream_ceiling(c)` | 两端 | 每流窗口与每流上限（`STREAM_WINDOW` 仍用增量，属 B4 层） |

**核心不变量（两方向各自独立成立；B3a 固定 capacity 模型）：**

```text
I1  Σ C(lane) == HELLO.limits.conn_budget               （每方向；取代 R + G == W）
I2  C(lane) > 0，会话内不可变；lane 集合 = 该 role 的 granted_classes
I3  接收端：occupancy(lane) = received - released <= C(lane)
I4  接收端：released_total(lane) <= received(lane)      （不能归还从未收到的字节）
I5  接收端：remaining(lane) = C(lane) - occupancy(lane) >= 0
I6  发送端：available(lane) = C(lane) - (sent - released_seen) >= 0，且 sent - released_seen <= C
I7  发送端：入账 DATA 时 n <= min(stream_w(s), available(lane))
I8  一条流的所有字节只扣 lane(class(s)) 一个 lane（无跨池）
I9  任一操作只作用于本方向；不存在跨方向借用
I10 关闭/RST 丢弃的字节恰好返还一次；流 ID 永不复用
I11 released_total 水位单调不减；相等或更低即幂等空操作；绝不下调 released_seen
I12 只有构造（对应 HELLO 协商）能设置 C；没有任何帧能移动 C
```

`I3`/`I6` 是本方案对 §7.3「只有在字节被消费后才允许发 `WINDOW`」的**收紧型等价物**：
B3a 的 initial capacity 在构造时全额承诺，因此不存在"窗口可以长到 ceiling"这一层，
`occupancy <= C` 与 `sent - released_seen <= C` 就是两端各自的全部约束。"承诺窗口 + 占用 ≤
ceiling"的写法（允许有界超前授予）只在 `C` 大于 initial 时才有意义，**属于 DD-11 的未来候选，
不是 B3a 的规则**；本文初稿把两者混写并配上 `granted_total <= sent`，是不可同时成立的写法，
已在 §0.1 修正。对契约 §7.3 第 1、2 条的修订建议（DD-5）只针对 `w + q <= C` 这一未来形态。

### 4.2 wire 变更（全部为候选，未落码）

**新增帧类型 `0x0E CONN_CREDIT`（连接级，`stream_id` 必须 0，载荷恰好 12 字节）**

| 偏移 | 长度 | 字段 | 约束 |
|---:|---:|---|---|
| 0 | 1 | `lane` | 必须等于某个已授予的 stream class（`1..=8`）；`0` 或未授予值 → `GOAWAY(PROTOCOL_ERROR)` |
| 1 | 1 | `reserved` | 必须 0 |
| 2 | 2 | `reserved16` | 必须 0 |
| 4 | 8 | `released_total` | 大端 `u64`，该 lane 在本方向的**累计**释放水位；必须 ≥ 当前已见水位且 ≤ 发送端 `sent(lane)` |

要点：

- **绝对水位而非增量**：重复帧幂等；乱序帧按"取最大值并忽略陈旧"处理（`I11`）；`u64` 不会
  在 128 KiB 量级上溢出，且溢出被显式检出。
- **没有"预增"字段**：`released_total` 只能追平 `sent`，不能超过（B3a 的固定 capacity 模型）。
  若将来要做超前授予，必须换成 §0.1 第二行的 `granted_total` 语义并单独评审（DD-11），**不能**
  让本帧的同一个 8 字节在不同版本里表示两种东西。
- **不做 `flags` 复用**：帧头的 `flags` 仍必须为 0（`frame.rs:49-50`）。把 lane 编码进
  `flags`、或把 `0x0A` 的 4 字节拆位，都被本文拒绝（§2.2）。
- **`0x0A` 未注册**：`fixed.rs` 的 `ConnWindow` 类型保留不动（避免改动他人已交付的实现），
  但 v4 会话层不接收它；若将来需要互通旧编号，只能新增类型号或提升版本，**不得**原地重定义。
- **16 字节头与长度校验不变**：`length ≠ 12` → `FRAME_SIZE_ERROR`（连接级，§5.2 规则）。
- **优先级**：与 `WINDOW` 同级（最高层，§8.1 的第一档）。credit 帧很小、且延迟它会直接让对端
  停摆，所以必须与 `RST/WINDOW` 同档，而不是排在 `BUSINESS` 后面。

**`HELLO.limits` 扩展（属于 B1b，尚未冻结）**：现表只有 `conn_window / stream_window /
max_streams / max_frame` 且"只能更小"（`boreas-next-session.md:206`）。候选新增两个键：

```text
limits.business_stream_ceiling   u32   每流上限（BUSINESS）
limits.lanes                     map: class(u8) -> ceiling(u32)
```

`Σ lanes = conn_budget` 必须由接收方自检（`I1`），发送方收到后同样自检；不闭合即
`GOAWAY(PROTOCOL_ERROR)`。`lanes` 只允许包含本 role 的 `granted_classes`；出现多余键
→ `POLICY_REJECTED`（与 §4.4 第 9 项同类）。

**不改的帧**：`STREAM_OPEN`、`STREAM_DATA`、`STREAM_WINDOW`、`STREAM_FIN`、`STREAM_RST`、
`GOAWAY`、`PING/PONG` 的字段与长度一字不动。尤其 `STREAM_WINDOW` 仍是"每流增量"，**不**承担
lane 语义；`STREAM_DATA` 仍不透明，**不**加池标签。

### 4.3 为什么"标签可以被误用、但不会破坏不变量"

这是本方案与候选 A 的关键差别，值得单独写清，因为评审最容易在这里提出"对端乱标怎么办"：

1. **接收端的内存只由 `C` 与 `occupancy` 决定**，与对端标签无关：`DATA` 扣的是 `lane(class)`，
   而 `class` 是接收端在 `STREAM_OPEN` 时自己校验过的（§6.2 第 1 项），不是对端在本帧里的自称。
2. 因此一个错标的 `CONN_CREDIT{ lane=CONTROL }` 最多让**发送端**以为 `CONTROL` 额度更多；
   发送端随后发 `CONTROL` 字节时，接收端仍按 `CONTROL` 的真实 `remaining` 判定，越界即
   `RST(FLOW_CONTROL_ERROR)` / `GOAWAY(FLOW_CONTROL_ERROR)`（§15.2 N14/N15）。
3. **跨池移动不可能**：没有任何 API 或帧把额度从 lane A 移到 lane B。`C` 不可变（`I12`），
   所以即使对端连续误标，任一 lane 的可用额度都不会超过 `C`。
4. 超额释放（`released_total > sent`）是**发送端可检**的连接级错误：它证明对端账已错乱，
   按 §2.4 的失败关闭风格直接 `GOAWAY(PROTOCOL_ERROR)`，不做"尽力纠正"。
5. 唯一的真实代价是**误标造成的自我停摆**：对端把额度记到了我们不打算用的 lane 上，
   我们那条 lane 就会缺额度。这由每流/每类 deadline 兜底（§7.4 单流事务超时），并由
   §9 的"窗口耗尽事件"指标暴露；它不是内存或公平性缺陷。

### 4.4 与"不修改他人控制帧实现"的边界

- 新增 `FrameKind::ConnCredit`（`0x0E`）需要 B1a 的注册表增加**一个枚举项**；这是任何 wire
  变更都无法避免的加法，且不改任何既有 kind 的解析/区间语义。
- 若协议负责人拒绝新增类型号，**没有等价替代**：唯一不改帧头的做法是"lane 只由 class 决定
  且不存在连接级返还"，而 RST 丢弃的字节必须能还给 lane（否则 lane 永久漏账），所以仍需
  一个连接级帧。此时应退回"新版本号 + 新注册表"，而不是复用 `0x0A`。

---

## 5. 完整正确性条件（可判定）

### 5.1 返还、重放、超额、未知标签、跨池

| # | 条件 | 判定与后果 |
|---:|---|---|
| C1 | `released_total` 严格大于已见水位 | `released_seen = released_total`；重算 `available`；`I6` 必须仍成立 |
| C2 | `released_total == 已见水位` | 幂等空操作，不计数、不报错（对端重传/重复可以发生） |
| C3 | `released_total < 已见水位` | 陈旧；**忽略**，余额不变；本地审计记一次（不得当错误、不得下调水位） |
| C4 | `released_total > sent(lane)` | `GOAWAY(PROTOCOL_ERROR)`：超额释放，对端账已错 |
| C5 | 更新后 `available` 越出 `0..=C(lane)` | 内部不变量被破坏：立即失败（`Overflow`/连接级），不"修正"账本 |
| C6 | `lane == 0`、`lane ∉ granted_classes`、或该 lane 在本会话不存在 | `GOAWAY(PROTOCOL_ERROR)`（fail closed；未知标签不得被忽略） |
| C7 | 载荷长度 ≠ 12、`reserved != 0` | `FRAME_SIZE_ERROR` / `PROTOCOL_ERROR` |
| C8 | 收到 `0x0A CONN_WINDOW` | `GOAWAY(PROTOCOL_ERROR)`（未注册，§4.2） |
| C9 | `STREAM_WINDOW` 增量 0 或 > 2^31-1 | `PROTOCOL_ERROR`（保持不变） |
| C10 | `STREAM_WINDOW` 使 `stream_w > stream_ceiling` | `PROTOCOL_ERROR`（把旧的"超初始值"换成"超 ceiling"，`[待决]` DD-5） |
| C11 | 重复的 `STREAM_WINDOW` 未越过 ceiling | 接受；后果被 `stream_ceiling` 与 `C(lane)` 双重封顶，不产生内存越界（**残余**：单流窗口可被对端抬到 ceiling，属已计入承诺的额度） |
| C12 | 任何接口尝试把额度从 lane A 移到 lane B | 类型上不可表达（`LaneCredit` 只接受 `lane == class` 的返还），或在运行时返回 `CrossLaneDenied`；**不得**通过"先归还再借出"实现 |

### 5.2 RST / FIN / GOAWAY / 窗口已用 / 在途确认分界

| # | 场景 | 必须的行为 |
|---:|---|---|
| C13 | 收到 `RST`（本端或对端） | 该流所有**未释放**字节由 owner token 的清理路径**恰好一次** `release` 到 `lane(class)`，并释放缓冲；**不**复活 `stream_w`（流已死，ID 不复用）；重复 `RST` 幂等 |
| C14 | 发出 `RST` 前已有部分 `DATA` 在途 | 对端可能已记账；本端仍满足 `released_total ≤ sent`，不需要撤销已释放额度 |
| C15 | `FIN` 先到、字节尚未释放 | 流进入半关闭/排空；`FIN` 本身**不**返还任何额度；返还只跟随 owner token 的 `release`（`I4`） |
| C16 | `FIN` 与 `RST` 交叉 | 以 `RST` 为准：丢弃并返还；`FIN` 之后到达的 `DATA` 丢弃并返还（§6.3 的竞态表不变） |
| C17 | `GOAWAY` 之后 | 不开新流；已开流（`id ≤ last`）继续；仍接受其 `CONN_CREDIT` 直到连接关闭（否则对端 lane 会永久缺额） |
| C18 | `available(lane) == 0` 而仍有数据要发 | **不**轮询、不空转：把该 lane 标记为 `NeedsCredit`，挂在"等 `CONN_CREDIT`/`STREAM_WINDOW`"的条件上；由 credit 到达唤醒（§8.4 的非忙等要求） |
| C19 | 已释放额度被重复通知 | 由 `released_total` 绝对值保证幂等（C2）；**不**存在"同一字节释放两次"的路径：第二次 `release` 会因 `occupancy` 不足而 `ReleaseExceedsHeld`（`I4`） |
| C20 | 在途确认的分界 | **`release` 的触发点是"字节已从 mux 的接收队列移交给下游有界队列"或"已丢弃"，而不是对端 E2E 的 ACK。** 下游队列满时必须**不释放**，于是额度不回来 → 端到端背压（§8.2 末段）。禁止先搬进无界缓冲再释放（那会让 `I3` 失去意义），也禁止新增 E2E ACK 信用字段（本文不引入） |
| C21 | 关闭连接 | 先取消全部 worker 再 join（§9 的"cancel ALL before joining ANY"），然后 drop 该连接的全部 lane 账与 `ByteCredit`/`ConnectionCredit`（RAII，`resource.rs:208-225`）；`memledger` 的 `CommittedCredit` 同步释放 |

### 5.3 多方向与并发

| # | 条件 |
|---:|---|
| C22 | 两个方向各一套 lane 账；A→B 的 `CONN_CREDIT` 只改 A 的**发送**账，绝不改 B 的发送账（`I9`） |
| C23 | 接收端的 `received`/`released` 与发送端的 `sent`/`released_seen` 是**两套独立状态**；两侧不互相假设，只用 `occupancy ≤ C` 与 `sent − released_seen ≤ C` 各自成立来对账 |
| C24 | 同 lane 内多流并发：`Σ_stream_w` 允许大于 `C`（§7.3 第 4 条已说明流窗口之和不作内存上界），但实际在途 ≤ `C`；一条流拿不到额度时其余流继续（DRR 量子 + `available>0` 判定） |
| C25 | 每流上限 `stream_ceiling(c)` 只在该类内部生效；`BUSINESS` 的 `stream_ceiling` 允许等于 `C(BUSINESS)`（单流跑满），此时并发流按 DRR 分享，`C` 仍然封顶总内存 |

### 5.4 非阻塞调度与控制队列公平（B4 的前置条件）

| # | 条件 |
|---:|---|
| C26 | I/O 线程在同一线程内交替读写（`Duplex` 不是 `Sync`，`stream.rs:39-87`），任何路径都不得在持有队列锁时做 `read`/`write`/验签/落盘 |
| C27 | 每轮有**明确字节预算**（不是 `read()` 返回值）：建议读 64 KiB / 写 64 KiB，控制帧 ≤ `MAX_CONTROL_FRAMES_PER_ROUND = 32`（现值，§5.1） |
| C28 | 出队分档：`GOAWAY/PING/PONG/RST/WINDOW/CONN_CREDIT` > `REVOKE` > `CONTROL/ATTACH/ADDRESS` > `BUSINESS`(DRR) > `EVENT`；同一档内按类轮转 |
| C29 | **公平性可判定**：任一档在本轮用完自己的配额后必须让位；`REVOKE` 每轮上限（建议 8 帧 / 8 KiB），因此"`REVOKE` 队列持续非空"时 `CONTROL` 仍能在 `ceil(REVOKE_round_cap/frames_per_round)+1` 轮内得到服务。禁止"高优先队列未空就永不服务低优先"这种事实上的饥饿 |
| C30 | 一帧的字节中间不得插入另一帧（写游标；§8.1 原文保留）；有控制帧待发时，**不**开始一个 16 KiB 的 `BUSINESS` 帧（否则控制帧要等整帧序列化，§8.5 的 131 ms 最坏排队就是从这里来的） |
| C31 | 无数据可写时阻塞在 `wait_progress(timeout)` 或条件变量；**禁止** 1 ms 定时轮询（基线 `8bde51f` 刚删掉它，§8.4） |
| C32 | 额度耗尽 / 队列满都不得自旋：`NeedsCredit`、`QueueFull` 都是"挂起 + 唤醒"，不是重试循环 |

### 5.5 高优先流出队独立性（明确方案）

`[缺口]` §8.2 现在是**单条**"每连接出站合计 128 KiB"。一旦 `C(BUSINESS)` 升到 192 KiB
（§6.3），这条聚合上限就会**先于**窗口生效，并且允许 `BUSINESS` 占满全连接队列 —— 那时
`CONTROL`/`REVOKE` 的出队要么被挤掉，要么靠调度善意。因此必须改成：

1. **每类独立出站队列**，上限 `= C(lane) + MAX_FRAME_PAYLOAD`（允许一个正在成形/半写的帧）。
2. **不设跨类共享的字节计数器**；`BUSINESS` 队列满只让 `BUSINESS` 的产出方背压。
3. 单独保留"控制帧待发 ≤ 32 帧"的槽位（与字节账分开），避免帧数风暴挤掉字节预算。
4. 可判定断言：`BUSINESS` 队列处于上限时，向 `CONTROL` 入队仍然成功（B3/B4 单元测试）；
   且此时 `REVOKE` 仍能在其 lane 内出帧（§15.1 P3）。
5. 单 TCP 连接的物理耦合（内核发送缓冲、丢包 RTO）**不可能**靠本方案消除，本文不声称
   亚 RTT 保证；若要量化必须按 §8.5 输出 p50/p99/max 与丢包率，并记录 `SO_SNDBUF`。

---

## 6. 窗口算例（闭式上界，不是实测）

### 6.1 公式与读取口径

```text
单流/单 lane 吞吐上界  goodput <= min(w_stream, w_lane) / RTT      （字节/秒）
所需窗口              W = target_bps / 8 × RTT
```

关于现有两个性能门的**读取方式**（这是本文最重要的口径纠正）：

| 门 | 出处 | 延迟口径 | 下限 |
|---|---|---|---|
| 低延迟 500 Mbps（Direct/WSS/GSO，16 格） | `docs/engineering/pre10-performance-merge-gate.md:9-16,25-28` | 同机 netns，**RTT 未在门槛里出现**，实际为亚毫秒级 | 每格中位数 ≥ 500 decimal Mbps |
| 高延迟档 | `.github/workflows/performance.yml:78-105` | 作业名写 **"one-way 200 ms / loss 0.1%"**，同档 `max_ping: 415` | 3 Mbps |

`[事实]` `max_ping: 415` 只有在"单程 200 ms ⇒ RTT≈400 ms"时才自洽；若 200 ms 是 RTT，
该值应约为 215。**因此本文同时给出 200 ms 与 400 ms 两种读法**，并把"到底是哪一种"列为
DD-7 待决项。这不是把配置读法当成测量，而是说明：**两种读法都不改变结论方向**（见 6.2）。

### 6.2 两个门需要多大窗口

| 目标 | RTT | 需要 `W` | 16 KiB 单流可得 | 128 KiB 连接窗口可得 | 192 KiB lane 可得 |
|---|---:|---:|---:|---:|---:|
| 500 Mbps | 0.5 ms（netns 乐观） | 31 250 B | 262 Mbps ❌ | 2 097 Mbps ✅ | 3 145 Mbps ✅ |
| 500 Mbps | 1 ms | 62 500 B | 131 Mbps ❌ | 1 049 Mbps ✅ | 1 573 Mbps ✅ |
| 500 Mbps | 2 ms | 125 000 B | 65.5 Mbps ❌ | 524 Mbps ✅（勉强） | 786 Mbps ✅ |
| 3 Mbps | 200 ms（RTT 读法） | 75 000 B | 0.655 Mbps ❌ | 5.24 Mbps ✅ | 7.86 Mbps ✅ |
| 3 Mbps | 400 ms（单程读法） | 150 000 B | 0.328 Mbps ❌ | **2.62 Mbps ❌** | 3.93 Mbps ✅ |
| 500 Mbps | 200 ms | 12 500 000 B | 0.655 Mbps ❌ | 5.24 Mbps ❌ | 7.86 Mbps ❌ |

由此得到三条**可写进文档的硬结论**：

1. **单流 16 KiB 在任何 RTT ≥ 0.26 ms 的场景下都拿不到 500 Mbps**，在 200/400 ms 下只有
   0.33–0.66 Mbps。原 §7 的 `STREAM_WINDOW_INITIAL = 16 384` 是 bootstrap 值，**不能**作为
   500 Mbps 门的配置。
2. **128 KiB 连接窗口在 RTT≈400 ms 时低于 3 Mbps 门 13%**（2.62 vs 3.0）。也就是说：若
   v4 的 mux 直接按现契约默认值上线，高延迟门会**仅因窗口算术**而失败，与实现质量无关。
3. 反过来，**12.5 MB 只出现在"500 Mbps @ 200 ms RTT"这一行**，而**没有任何 CI 门**测量它
   （500 Mbps 门是同机 netns，高延迟门是 3 Mbps）。把这一行当成"默认值必须放大 43×"的理由，
   是把两个物理区间混成一个问题。

### 6.3 能否避开"单流 16 KiB 在 200 ms 不到 3 Mbps"？

**能，而且不需要 12.5 MB。** 条件是同时改三件事（都在 §7 的默认值表里）：

1. `BUSINESS` 的**每流上限**从 16 KiB 提到 192 KiB（`stream_ceiling(BUSINESS)`），
   使单流在 400 ms 下的上界为 `192×1024×8/0.4/1e6 = 3.93 Mbps`。
2. `BUSINESS` 的**lane ceiling** 同为 192 KiB，使 lane 不成为新的瓶颈（单流可跑满）。
3. 连接预算 `Σ C` 随之升到 248 KiB/方向（§7.1 表），但**保留类的 ceiling 一个都不动**，
   所以 `REVOKE` 的独立性与内存上界不受影响。

代价与残余（必须如实写）：

- 单连接最坏内存 512 KiB（双向，Edge，不含 `REVOKE` lane）/ 528 KiB（含），3.56–3.67× 基线
  144 KiB、1.78–1.83× §7.6 的 288 KiB。**它不是实测 RSS**，`memledger` 也不测 RSS
  （`memledger.rs:1-12`）；必须按 D5 补齐采样。
- 若按 §7.4 允许 64 条 `BUSINESS` 并发流共享 192 KiB，则每流在 400 ms 下只有
  `3×1024×8/0.4 ≈ 0.061 Mbps`；即"高吞吐"与"高并发"在同一 ceiling 下互斥。这是设计选择，
  必须在 CLI/文档里写明，不能靠"再多开几条流凑吞吐"（§7.7 第 4 条已禁止）。
- **B3a 没有"延迟预算"**：initial capacity 在构造时**全额**承诺，`release` 是唯一回流路径，
  因此上面的算例是**保守**的（一开始就能跑满 lane），不需要任何"先小后大"的授予阶段。
  下面这套 deferred 机制只是**未来候选**（DD-11），不属于 B3a，也不在 `next_credit.rs` 里：
  `HELLO` 时按 ceiling 计入 `CommittedCredit`，但初始只承诺 16 KiB/流；接收端在
  "`available == 0` 且有数据待发"事件上用 `Ping` RTT ρ 与近期消费速率 r 把额度抬到
  `min(C, max(w, r×ρ×1.25))`，并按 `grow_cap = C − 16 KiB × (活跃流数 − 1)` 限制单流增速、
  每 lane 每轮 ≤1 帧、全局每轮 ≤8 帧。**它与 B3a 的固定 capacity 是两套模型**：一旦启用，
  发送端检查必须换成 `granted_total − sent <= C`（§0.1 第二行），不能与 `released_total <= sent`
  混用同一帧字段。

### 6.4 低延迟 500 Mbps 需要多少内存？

同机 netns 若 RTT ≤ 1 ms，500 Mbps 只需 62 500 B/方向；`BUSINESS` lane 192 KiB 给出
1 573 Mbps 的算术上界，因此**低延迟门不需要更大内存**。真正需要 12.5 MB 的是
"500 Mbps × 200 ms"，本文明确**不**为它调内存（DD-8）。

---

## 7. 默认值提案（与 §7.2 / §7.6 的差异）

### 7.1 lane 表（lane id == stream class，`[待决]` DD-4）

| lane（=class） | 名称 | 每方向 ceiling | 每流 ceiling | 说明 |
|---:|---|---:|---:|---|
| 1 | `PUBLIC` | 16 KiB | 16 KiB | 不变 |
| 3 | `CONTROL` | 16 KiB | 16 KiB | 不变 |
| 4 | `ATTACH` | 8 KiB | 8 KiB | 不变 |
| 5 | `ADDRESS` | 4 KiB | 4 KiB | 不变 |
| 6 | `BUSINESS` | **192 KiB** | **192 KiB** | 唯一变化项；B3a 构造时**全额**承诺（无初始小窗） |
| 7 | `EVENT` | 4 KiB | 4 KiB | 不变 |
| 8 | `REVOKE` | 8 KiB | 8 KiB | 不变；仅 Core–Core |
| 2 | `ENROLL` | **v4 不设 lane** | — | class B 运行时关闭；见 DD-4 |

`Σ C = 16+16+8+4+192+4+8 = 248 KiB`（Edge 会话不授予 lane 8，则为 240 KiB）。
原来的 `R + G == W` 断言被 `I1`（`Σ C == conn_budget`）取代；**旧断言必须删除而不是保留**，
否则两套算术会同时存在（`[待决]` DD-6）。

### 7.2 每连接内存（双向，最坏）

| 项 | 每方向 | 双向 |
|---|---:|---:|
| `Σ C`（Edge，不含 REVOKE lane） | 240 KiB | 480 KiB |
| 成帧余量（一个部分帧） | 16 KiB | 32 KiB |
| **合计** | 256 KiB | **512 KiB = 524 288 B** |

对照：§7.6 的 288 KiB（×1.78）、基线 `runtime.rs:41` 的 144 KiB（×3.56）。
若同时授予 `REVOKE` lane（Core–Core），加 16 KiB（双向）→ 528 KiB。

**这不是"只放大内存"**：增量 192 KiB 是 `BUSINESS` 一个 lane 的 ceiling，B3a 在构造时
一次性承诺（“承诺”是账本量，不等于立刻分配同样多的缓冲）；`PUBLIC/CONTROL/ATTACH/
ADDRESS/EVENT/REVOKE` 的 ceiling 一分未动，`REVOKE` 的独立性因此仍是结构性的。但 3.56×
是必须公开的数字，且必须由 D5 的实测 RSS 才有资格声称"满足资源门槛"。

### 7.3 与现有文档的冲突清单（本文只登记，不修改）

| 位置 | 现文 | 本方案要求 |
|---|---|---|
| `boreas-next-session.md:482-497` | `R + G == W` 且 `R+G=128 KiB` | 改为 `Σ C == conn_budget`（248 KiB） |
| 同 `:499` | "先扣保留池、扣完扣通用池" | 删除 spillover：一字节只属一个 lane |
| 同 `:505-521` | 返还只能在消费后、且增量 ≤ 已消费 | B3a 用"固定 capacity + `released_total ≤ sent`"（`I3`–`I6`）；`w + q ≤ C` 的超前授予形态属 DD-11 |
| 同 `:509-513` | `CONN_WINDOW_INITIAL / STREAM_WINDOW_MAX` | `BUSINESS` 用 lane/stream ceiling；`STREAM_WINDOW_MAX` 提到 ≥192 KiB |
| 同 `:309,359` | `CONN_WINDOW(0x0A)` 为 4 字节增量 | v4 未注册；新增 `0x0E CONN_CREDIT` |
| 同 `:588-599` | 每连接出站合计 128 KiB | 按类独立上限（`C(lane)+16 KiB`），不设跨类共享字节账 |
| 同 `:822`（B3 完成判据） | `R + G == W` | 换成 `I1–I12` + §8 正反例 |
| `performance.yml` 的高延迟档 | 3 Mbps @ 200 ms 单程 | 需要 ~150 000 B；`BUSINESS` 192 KiB 覆盖它 |

---

## 8. B3 单元正反例（B3a 部分已写成 `next_credit/tests.rs`，`[未运行]`）

下表保留"设计与断言"的完整清单；其中 P1–P14、N1–N13 的核心已落到
[`next_credit/tests.rs`](../../crates/boreas-tunnel/src/next_credit/tests.rs)，需要 `next_stream.rs`
或 wire 层的 P11/P12/P14 与 N5/N8 仍只是设计。**全部未运行**：本环境不编译、不跑测试。

### 8.1 正例

| # | 构造 | 断言 |
|---:|---|---|
| P1 | 为每个 role 构造 lane 表 | `lane(class)` 是全函数；`class 2` 在 v4 无 lane（显式，而非静默映射到 `BUSINESS`） |
| P2 | Edge / Core 两套表 | `Σ C == conn_budget`（`I1`），两方向各自成立 |
| P3 | **原反例**：`REVOKE` 8 KiB → `BUSINESS` 8 KiB → 先释放 `BUSINESS` → `CONN_CREDIT{lane=6, 8192}` | `BUSINESS` 的 `available` 恢复；`REVOKE` 余额**逐字节不变**；不存在任何跨 lane 调整 |
| P4 | 同一 `CONN_CREDIT` 发两次 | 第二次是空操作；`available`、`released_seen`、计数器全不变；返回 `Ok`（幂等） |
| P5 | 陈旧水位（较小值） | 忽略；余额不变，水位不下调；只产生一条审计 |
| P6 | `RST` 时 3 KiB 未释放 | owner token 清理时 `release(3072)` 恰好一次；`occupancy` 减 3 KiB、`available` 加 3 KiB；流窗口不复活；ID 不可复用 |
| P7 | `FIN` 时 1 KiB 未释放 | `FIN` 本身零释放；只有 owner token 的 `release` 才让额度回流（`I4`） |
| P8 | 两流共享 `lane=6`：A 吃满 lane，B 有数据 | B 被"`available == 0`"挡下（`NeedsCredit`）；A 释放后 B 前进；A 不被饿死（DRR 量子） |
| P9 | 单流上限 = lane ceiling = 192 KiB | B3a 从构造起就允许 ≥150 000 B 在途；**账本断言，不是吞吐断言** |
| P10 | 方向独立性 | A→B 的释放通知不改变 B→A 的任一计数 |
| P11 | `GOAWAY` 后仍有 `CONN_CREDIT` | 被接受；`id ≤ last` 的流继续；`id > last` 标记可重试且不消耗配额 |
| P12 | `close_stream` 有未释放字节 | 进入 drain；`release` 后 `stream` 记录移除；lane 余额**不**因关流而回溯（不产生负更新） |
| P13 | Debug/Display | 不输出任何载荷字节（沿用 `next/frame/tests.rs` 的脱敏纪律） |
| P14 | `BUSINESS` 出站队列处于上限时向 `CONTROL` 入队 | 成功（§5.5-4 的独立性断言） |
| P15 | 同一 lane 两条流各 96 KiB 需求、lane 192 KiB | 前两条合计 192 KiB 入账成功；第三条 `CapacityExceeded` 且账不漂移（B3a 没有 `grow_cap`，流间分享属 B4） |

### 8.2 反例

| # | 构造 | 期望 |
|---:|---|---|
| N1 | `CONN_CREDIT{lane=0}` | `GOAWAY(PROTOCOL_ERROR)` |
| N2 | `CONN_CREDIT{lane=9}` / `{lane=2 而 class B 关闭}` | `GOAWAY(PROTOCOL_ERROR)`；**不得**当成 `BUSINESS` |
| N3 | `released_total > sent(lane)` | `GOAWAY(PROTOCOL_ERROR)`（超额释放，账本 `AckBeyondSent`、无 mutation） |
| N4 | 释放后 `available` 越出 `0..=C(lane)` | 立即失败（内部不变量被破坏，不"修正"账本） |
| N5 | 收到 `0x0A CONN_WINDOW` | `GOAWAY(PROTOCOL_ERROR)`（未注册） |
| N6 | `CONN_CREDIT` 载荷 11 或 13 字节 | `GOAWAY(FRAME_SIZE_ERROR)`（codec 层，不分配） |
| N7 | `reserved != 0` 或 `reserved16 != 0` | `GOAWAY(PROTOCOL_ERROR)` |
| N8 | 在 `class` 未授予的流上开 lane | `RST(NOT_AUTHORIZED)`；字节不得回落到 `BUSINESS` lane |
| N9 | `STREAM_WINDOW` 增量 0 / >2^31-1 | `PROTOCOL_ERROR` |
| N10 | `STREAM_WINDOW` 使流窗口越过 `stream_ceiling` | `PROTOCOL_ERROR` |
| N11 | 64 条流 × 192 KiB 流窗口 | 允许构造（流窗口之和不是内存上界）；但 `sent − released_seen ≤ C` 逐 lane 成立 |
| N12 | 任何"从 lane 3 借给 lane 6"的 API 用法 | 类型不可表达，或 `Err(CrossLaneDenied)`；**无**运行时路径能移动 `C` |
| N13 | 水位 `u64::MAX` 后再加 | `Err(Overflow)`，计数不变、不回绕 |
| N14 | 空载荷 `DATA` / 空 item 入队 | 拒绝（沿用既有 `EmptyItem`/`ZeroLength` 风格） |
| N15 | 一条 `BUSINESS` 流连发 3 个 16 KiB 帧而 `available` 只剩 40 KiB | 第 3 帧在账本层 `CapacityExceeded`；前两帧不被回滚（上层再映射为 `FLOW_CONTROL_ERROR`） |

---

## 9. 后续真实负载指标（全部 `[未运行]`）

**没有任何一项在本任务中运行。** 本节只定义"将来要采什么"，阈值来源必须是被点名的文档，
不得在本文件里发明数字。

| ID | 指标 | 定义 / 采集 | 阈值来源 |
|---|---|---|---|
| M1 | 双向 goodput | 每方向独立统计；分母按被验证文档定义；同时记录 `PING` RTT | 500 Mbps（`pre10-performance-merge-gate.md:25-28`）、3/1/0.5 Mbps（`performance.yml:78-105`） |
| M2 | RTT / 丢包 | `PING/PONG` 的 p50/p99/max；netem 参数与 `tc -s qdisc` 快照 | 只报告，不设新门 |
| M3 | 窗口耗尽事件 | 每 lane "`available==0` 且有数据待发"的累计时长与次数 | `[待决]` DD-9：阈值须由 A9 预算表给出 |
| M4 | 在途字节分布 | 每 lane 的 `sent − released_seen` 与 `occupancy` 的时间加权分布 | 与 `Σ C` 对账 |
| M5 | 控制面延迟 | `CONTROL/ATTACH/ADDRESS` 在 `BUSINESS` 满载下的 p50/p99/max（出队段与端到端段分开） | **必须**来自 A9 资源预算表（`boreas-next-validation.zh-CN.md:75-77`），现在没有 |
| M6 | `REVOKE` 延迟 | 本地执行段与网络等待段**分开**报告，p50/p99/max + 丢包率 | 同一 A9 表；禁止声称亚 RTT |
| M7 | 单连接峰值内存 | RSS/PSS（非 `memledger`）、承诺额度、实际队列、`SO_SNDBUF` | D5：实测前不得声称满足 288/512 KiB |
| M8 | CPU | s/GiB（沿用 `node-owner-performance-2026-12-06.md:42-49` 的口径） | 只报告 |
| M9 | 公平 | 8/16/64 条 `BUSINESS` 流下各自份额的 min/median 比 | 由 DRR 量子与流窗口分享推出，不设新门 |
| M10 | 协议洁癖 | 超额/陈旧/未知 lane/重复 credit 的计数（干净跑应为 0） | 应为 0 |
| M11 | 完整性 | 双向字节数 + SHA-256 逐流一致 | 必须保留（不可为提速省略） |

---

## 10. 决策依赖（谁在什么时候必须裁定）

| ID | 事项 | 影响 | 需要谁裁定 |
|---|---|---|---|
| **DD-1** | 新增 `0x0E CONN_CREDIT` 并让 `0x0A` 在 v4 未注册 | 帧注册表（§5.2）与 `FrameKind` 需要加法；不改既有 kind 行为 | 协议负责人 + B1a 负责人 |
| **DD-2** | `HELLO.limits` 增加 `lanes` 与 `business_stream_ceiling` | B1b 的 CBOR 布局尚未冻结，现在改成本最低；两键必须自洽（`I1`） | B1b 负责人 + 协议负责人 |
| **DD-3** | `BUSINESS` lane/stream ceiling = 192 KiB；单连接最坏 512–528 KiB | §7.6 从 288 KiB 变 512 KiB；D5 实测前不得声称达标 | 资源预算负责人 + 性能负责人 |
| **DD-4** | v4 不设 `ENROLL` lane（class B 关闭） | 省 8 KiB，但必须显式写"未设"，不能靠"反正没用" | 协议负责人 |
| **DD-5** | §7.3 返还规则：B3a 先按"固定 capacity + `released_total ≤ sent`"落地；`w + q ≤ C` 的超前授予形态随 DD-11 再议 | 是**显式修订**，需要评审记录；不是字段重解释 | 协议负责人 |
| **DD-6** | 删除 `R + G == W` 断言，改用 `I1` | 两套算术不能并存 | 协议负责人 + B3 实现者 |
| **DD-7** | `performance.yml` 的 200 ms 是单程还是 RTT | 决定高延迟档需要 75 KiB 还是 150 KiB；两种读法都不影响"16 KiB 必败" | 性能负责人（并提供该作业实测 `ping` 值） |
| **DD-8** | "500 Mbps @ 200 ms RTT"（12.5 MB）是否成为目标 | 若成为目标，单连接内存需 ~43×；本文**不**为它放大 | 资源 + 性能 + 产品共同裁定 |
| **DD-9** | 控制面/`REVOKE` 延迟阈值 | 现在没有 A9 预算表，CI 不得自造数字 | A9 负责人 |
| **DD-10** | class A/B 将来是否需要独立 lane | lane 表按 role 授予，A/B 打开时只需新增键，但届时要复核 `Σ C` | BID-1 评审 |
| **DD-11** | 是否引入"超前授予 / deferred per-session budget"（`granted_total > sent`） | 一旦启用，发送端检查从 `released_total ≤ sent` 换成 `granted_total − sent ≤ C`，且**必须换字段语义或换帧**，不能在同一 8 字节上双关；B3a 不做 | 协议负责人 + 性能负责人 |

---

## 11. 明确未做的事

- 协议文本、`0x0A`、B1a/B1b/B1c、工作流、`Cargo.*`、`docs/engineering/*` 一律未改；代码只新增
  `crates/boreas-tunnel/src/next_credit.rs`、`crates/boreas-tunnel/src/next_credit/tests.rs`，并在
  `crates/boreas-tunnel/src/lib.rs` 加一行 `pub mod next_credit;`。没有改任何既有模块的行为。
- 没有编译、`cargo check/test/clippy`、`rustfmt`、运行、联网、提交、推送、派发 CI；测试是
  **写好的静态文本**，不是运行结果。
- 没有实现 `0x0E`，也没有把账本接到会话、流或运行时；`next_credit` 目前只有单元测试可见。
- 没有实测吞吐、延迟、RSS、丢包；**本文所有带宽数字都是 `W/RTT` 的闭式上界**，不能当作
  任何门禁的证据，也不能反推实现质量。
- 没有声称 `REVOKE` 在满载/丢包下具备亚 RTT 保证；单 TCP 连接的 HOL 依旧存在（§8.5）。
- 没有修改 `ConnWindow`/`h2credit`/`scheduler`/`memledger`/`resource` 的既有语义；本文只把
  它们当作可复用的账单/账本形状引用。
- 没有裁决 DD-1…DD-11 中的任何一项；它们列在 §10 供负责人签字。

## 12. 引用

| 事实 | 位置 |
|---|---|
| `CONN_WINDOW` 4 字节、无标签 | `crates/boreas-proto/src/next/fixed.rs:167-220`；`docs/protocol/boreas-next-session.md:309,359` |
| 帧注册表 13 个类型、`flags` 必须 0 | `crates/boreas-proto/src/next/frame.rs:44-115` |
| 单方向连接窗口 + 每流窗口账本 | `crates/boreas-tunnel/src/h2credit.rs:30-37,180-183,219-254,256-334` |
| 保留池/通用池与 `R + G == W` | `docs/protocol/boreas-next-session.md:480-503` |
| 窗口参数与返还规则 | 同 `:505-521` |
| 每连接内存 288 KiB | 同 `:541-551` |
| BDP 算例（200 ms 口径） | 同 `:553-573` |
| 出队顺序、队列上界、非忙等 | 同 `:579-614` |
| 连接级 HOL 无法消除 | 同 `:616-624` |
| 关闭语义 | 同 `:628-638` |
| B3 的完成判据（现文） | 同 `:822` |
| 连接信用返还反例 | `docs/engineering/boreas-next-implementation.zh-CN.md:33` |
| 准入/内存账本单位纪律 | `crates/boreas-tunnel/src/resource.rs:10-16,208-225`；`crates/boreas-tunnel/src/memledger.rs:1-12,34-44`；`crates/boreas-tunnel/src/scheduler.rs:50-59,316-339` |
| 500 Mbps 门（16 格、同机 netns） | `docs/engineering/pre10-performance-merge-gate.md:9-16,25-28` |
| 高延迟档 200 ms 单程 / 3 Mbps | `.github/workflows/performance.yml:71,78-105` |
| A9 之前不得自造控制面阈值 | `docs/engineering/boreas-next-validation.zh-CN.md:75-77` |
| 已落地的纯算法账本（B3a） | `crates/boreas-tunnel/src/next_credit.rs`、`crates/boreas-tunnel/src/next_credit/tests.rs`；`crates/boreas-tunnel/src/lib.rs` 的 `pub mod next_credit;` |
