# Boreas Next：统一传输会话与多路复用线协议契约（Phase A）

**状态：candidate / 未实现 / 未冻结。** 本文只定义契约，不描述已上线行为。基线为 GitHub `main` `8bde51f5`。截至该基线，仓库内不存在 Boreas Next 的传输会话、帧编解码、流多路复用或 `boreas <config>` 新入口的任何源码或运行证据；[实施记录](../engineering/boreas-next-implementation.zh-CN.md) 第 9–10 行把 Phase A 记为“编写中”、Phase B 记为“未开始”。本文不改变该结论，也不构成验收证据。

本文覆盖提案 §3、§4、§5、§11、§12、§14、§15–16 中属于 Phase A 的线协议部分。凡是“必须”“禁止”均指实现约束；凡是“建议”“待定”均指尚未获得证据或尚未由负责人裁定。标注 `[事实]` 的句子可在基线源码中逐行核对；标注 `[缺口]` 的句子是当前实现**不**满足、且本文不声称已满足的性质。

**本版修订要点**：上一版把生产 Hop 写成 X.509/TLS，这是错误的；本版按基线源码更正（§2.1、§12.1），并据此重写三种入站 class、窗口算术与 I/O 模型。

**未冻结声明**：本文的帧、流与 class 设计**不是**“已选定的新协议”。B1a 的编解码落地只证明信封可实现，不构成协议冻结；密码信任（尤其入网/匿名通道，§12.2 BID-1）未经独立审查前，任何实现都不得据此宣称线格式已定稿。

---

## 1. 术语与不可替代的五件事

| 术语 | 含义 | 不是什么 |
|---|---|---|
| Transport | Direct TCP，或 WSS（外层 TLS + HTTP Upgrade + WS） | 不授予节点权限 |
| Hop channel（内层通道） | 两条传输之上共同的加密与对端证明层：class C 是 **BWG3**；class A/B 由 BID-1 定义（未接通） | 不是外层 TLS，不是证书身份，没有 exporter |
| Session | 一次 Hop channel 上的 `HELLO`/`HELLO_ACK` 结果与 epoch | 不是长期身份 |
| Stream | 该 Session 上的逻辑流，有类型、窗口、生命周期 | 不是连接，不共享认证结论 |
| Credential / Grant | 长期身份与当前授权 | 不由端口、URL、地址推导 |

提案 §3 的核心规则在本契约中落为一句可实现的话：**端口只决定字节怎么到；Hop channel 只决定“这条通道是谁”；流只决定操作怎么做；每次操作仍要单独检查授权。**

由此得到三条硬约束：

1. 认证完成的 Stream 不自动获得其他 Stream 的操作权限（提案 §14.7）。
2. 匿名阶段的任何状态都不能升级为设备/组身份（提案 §14.2）。
3. 地址来源（静态 / DHCP）不进入认证判定，也不改变流的合法性（提案 §14.3）。

---

## 2. 生产传输的事实基线

### 2.1 生产 Hop 是 BWG3，不是 TLS

`[事实]` 生产 Hop 与 E2E 使用 `boreas-crypto` 的 WireGuard 式、**TLS-less** 的 PQ 通道：

- 帧魔数 `FRAME_MAGIC = b"BWG3"`，两条消息 `MSG_INIT=1` / `MSG_RESP=2`（`crates/boreas-crypto/src/pq_wg.rs:53-55`）。
- 协议名 `BOREAS-PQ-WG-v3-X25519-MLKEM768-MLDSA65-AES256GCM`（`pq_wg.rs:80`），X25519 + ML-KEM-768 混合、ML-DSA-65 身份签名、AES-256-GCM 记录层（`pq_wg.rs:43-51`）。
- 无证书链、无 `CertificateVerify`、无 TLS 记录层；`PqWgParameters.tls_free = true`（`pq_wg.rs:1015`），`InnerTlsSession::is_tls_free()` 就是为此存在（`crates/boreas-tunnel/src/tls.rs:167`）。
- `crates/boreas-tunnel/src/openssl_inner_tls.rs:73-155` 是**适配器**：`PqWgInnerConnector` / `PqWgInnerAcceptor` 把 BWG3 接进 `InnerTlsConnector` / `InnerTlsAcceptor` seam。

`[事实]` **`InnerTls*` 是历史接口名**，不是“内层 TLS 会话”。生产实现里 `SessionSecurity::PqWg(..)` 走 `policy.validate_pq_wg(..)`，只有合成测试才会构造 `SessionSecurity::Tls(..)`（`tls.rs:132-139,318-322`）。因此：

- 任何“内层 X.509 / 证书链 / TLS ClientHello / TLS exporter”的表述在本项目中都是错误的，本文不使用。
- `tls.rs:46-47` 的注释“Values come from the verified certificate chain”对 pq_wg 路径是**过期描述**，不能当作事实引用；事实来源是 `openssl_inner_tls.rs:59-71` 的 SPKI 哈希映射。

### 2.2 对端身份来自“已知 SPKI 哈希”查表

`[事实]` 双向都先按 SPKI 哈希查本地已知身份，查不到即拒绝：

- 发起方消息 1 携带 `init_spki_hash[32]`（`pq_wg.rs:873-884`）；接受方 `resolver.resolve_spki_hash(&init_spki_hash).ok_or(PqWgError::UnknownPeer)?`（`pq_wg.rs:1094-1100`）。
- 响应消息 2 携带 `resp_spki_hash[32]`；发起方同样查表（`pq_wg.rs:951-957`）。
- 适配器把查表结果交给 `PeerIdentityExtractor::resolve_spki_hash`，并要求返回的 SPKI 与哈希逐字节一致（`openssl_inner_tls.rs:59-71`）。

推论（本文的关键前提）：**BWG3 只能与“Core 已经知道的身份”握手。** 一个新设备、一个新邀请、一个匿名访客都不在 Core 的已知身份集合里，因此**无法**完成 BWG3。这不是配置问题，是握手结构决定的。

### 2.3 两种外层传输

| | Direct | WSS |
|---|---|---|
| 外层 TLS | **无**（`TransportMode::Direct`） | 有，标准 TLS + web PKI 证书链（只证明站点） |
| HTTP Upgrade | 无 | 有，`ws://`/`wss://` 升级 |
| 加密与对端认证 | **BWG3** | **BWG3**（在外层 TLS 之内） |
| 谁是 Boreas 身份 | BWG3 的 SPKI 映射 | BWG3 的 SPKI 映射 |

`[事实]` `TransportMode` 明确区分 `Direct` / `Ws` / `Wss`，并注明 `Ws` 是“显式无外层 TLS 的 WebSocket，不得自动降级选择”（`tls.rs:37-44`）。`[事实]` 现有运行时已经有 `LinkClient::new_direct` 与 `LinkClient::new(outer, inner)` 两条路径，Direct 永不构造外层 TLS（`endpoint.rs:44-55,111-120`）。

因此：**Direct 上加密与 Core 验证由内层通道提供，不额外加外层 TLS。** 外层 TLS 只属于 WSS，且它不改变 Boreas 身份判定。上表的“BWG3”是 class C 的现状；class A/B 的内层通道由 BID-1 定义（§12.2），在它完成前 A/B 不接通。

### 2.4 版本判别只能发生在 BWG3 之后

`[事实]` v3 在 Direct 上的首 4 字节是 `BWG3`；在 WSS 上是外层 TLS 记录。v4 的 class C 仍用 BWG3，因此 Direct 首 4 字节同样是 `BWG3`。**握手之前没有任何可用的版本判别位**；若 BID-1 为 class A/B 引入第二种内层握手，判别点仍是“内层通道完成后的第一帧”。

因此判别点固定为：BWG3 完成后的**第一帧**。

| 方向 | v4 侧看到 | v3 侧看到 | 结果 |
|---|---|---|---|
| v4 客户端 → v3 服务端 | 不适用 | 首字节 `0x42` ≠ `PROTO_MAJOR(3)`，`AppHeader::parse` 返回 `BadVersion`（`crates/boreas-proto/src/lib.rs:53-57`） | v3 在头部解析即拒绝，不读 body |
| v3 客户端 → v4 服务端 | 首 4 字节 ≠ `42 4E 58 01` | 不适用 | v4 回 `GOAWAY(UNSUPPORTED_VERSION)` 后关闭 |

- v4 的 `GOAWAY` 帧首字节是 `0x42`，v3 解析器会在第 1 字节判定 `BadVersion` 并关闭，不会把 body 当控制载荷解释。因此这里可以安全地发一帧再关，不必静默。
- 反向（v3 拒绝 v4）不是本仓库的责任，也不做兼容层。**禁止**保留“v3 兼容模式”开关（提案 §15 Phase C：“不保留隐式回退”）。
- 代价：一次完整的 BWG3 握手后才被拒绝。该成本由既有准入账本与握手 deadline 约束（`resource.rs:56-71`、`runtime.rs:748-807`），不需要新机制。**不要**为省这次握手在 BWG3 之前加明文版本探测字节：那会在未认证字节上新增解析入口。

---

## 3. 三种入站 class（应用授权类别）

class **不是**“传输前分流”，而是**内层通道成功建立、并由可信 Core 校验之后**的应用授权类别。所有类别共用同一个 `BNX\x01` 编解码、同一个 `HELLO`/`HELLO_ACK`、同一套流与窗口；差别只在“这条内层通道证明了谁”，以及由此授予的 capability。

**不存在无内层通道的应用帧路径。** 任何 `BNX\x01` 帧都只出现在已建立的内层通道之内；没有第二套帧、没有明文应用分流、没有“先明文后升级”。

| class | 名称 | 内层通道证明了什么 | 应用授权 | 允许的流 | v4 运行时 |
|---|---|---|---|---|---|
| **A** | 匿名 `Anonymous` | 只证明服务端是被 pin 授权的 Core；客户端无凭据 | 只读公共对象 | `PUBLIC`、`EVENT` | **BID-1 前不开放** |
| **B** | 待入网 `EnrollPending` | 服务端身份 + 邀请证明 + enrollment claim 私钥 | `ENROLL_ONLY` | `ENROLL`、只读 `PUBLIC`、`EVENT` | **BID-1 前不开放** |
| **C** | 已认证 `Credentialed` | BWG3 已知 SPKI → `(net_id, node, generation, role)` | 按 role / capability | 按 §6.1 | 开放（BWG3） |

### 3.1 为什么 A/B 现在建立不了

`[缺口]` BWG3 要求接受方在握手第一步就按 `init_spki_hash` 查到发起方 SPKI（§2.2）。新设备、共享组首次入网、匿名访客都不在 Core 的已知身份集合里，因此**无法**完成 BWG3。

`[缺口]` **不得**把这个缺口写成已解决，也不得用下列任何方式补洞：明文应用通道、TOFU 接受未知 SPKI、把 WSS 外层 WebPKI 证书当 Core 身份、自造密钥交换/AEAD、把签名当加密。v4 的对外运行时在 BID-1 审查完成前**不开放** A/B 路径（§12.2）。

`[事实]` 同时必须说清：**不宣布基线 BWG3 已经足够支持“未认识的具名设备/组”。** 它只支持已经在 Core 已知身份集合里的对端。

内层通道的类型由 endpoint/配置**显式选择**，不在同一端口用嗅探分流。若 BID-1 最终引入第二种内层握手，其共存与选择由该审查单独定义；无论选哪种，都**不得**引入明文分支。

### 3.2 class 如何确定

`HELLO.mode` 取值：`0=device`、`1=group`、`2=core`、`3=anonymous`、`4=enrollment`。

内层通道类型约束允许的 mode，不匹配即 `POLICY_REJECTED`：

| 内层通道 | 允许的 mode |
|---|---|
| BWG3（已知 SPKI） | `0` / `1` / `2`，且必须与解析出的 `role` 一致 |
| BID-1 通道（服务器已认证、客户端无长期凭据） | `3` / `4` |

class 本身**不授予任何操作**；每条流仍按 §6.2 逐项检查。class 只决定“这个会话最多能申请哪一类 capability”。

### 3.3 A：匿名（设计边界，运行时关闭）

- 只允许 `PUBLIC`（只读签名的 Roots / Policy / Status 子集）与 `EVENT`；`ENROLL`、`ATTACH`、`ADDRESS`、`BUSINESS`、`REVOKE`、`CONTROL` 写操作一律 `RST(NOT_AUTHORIZED)`。
- 不产生 `PeerId`，不进入 `authenticated_global`，不参与 ATTACH，不写目录。
- 独立匿名准入池（§7.5）；匿名池耗尽只影响匿名，不影响 class C。
- **不可升级**：需要身份时必须新建连接、走 class C。不提供“在同一连接上补认证”的帧。

### 3.4 B：待入网（设计边界，运行时关闭）

- 独立连接、**服务器先验证**；`ENROLL_ONLY` 状态，**不是匿名会话**（客户端须证明持有邀请 secret 与本次 enrollment claim 私钥；服务端须证明自己是 pin 所授权的目标 Core，不能只靠 WSS 站点证书、DNS、IP 或路径）。
- 只允许 `ENROLL`（邀请声明 / CSR / PoP / 结果交付）、刷新 Roots/Policy/Status 所需的只读 `PUBLIC`、以及 `EVENT`；**不得**授予 ATTACH、ADDRESS、BUSINESS、REVOKE、CONTROL 写操作或任何普通客户端能力。
- 成功后服务端必须终止该受限会话；客户端必须**新建连接**，用新凭据完成内层认证 + `HELLO`，才进入 class C。不得复用 `transport_id`、密钥或流。
- 失败对外统一 `ENROLL_REJECTED`（§6.5），差异只写本地审计。
- 次数、幂等、崩溃恢复属于 Phase F 与生命周期契约 §9。

### 3.5 C：已认证

| `mode` | 角色 | 允许的流 | 是否需要 ATTACH |
|---|---|---|---|
| `0=device` | Edge（独立设备） | PUBLIC, CONTROL, ATTACH, ADDRESS, BUSINESS, EVENT | 是（ADDRESS/BUSINESS 前） |
| `1=group` | Edge（共享组凭据） | 同上 | 是 |
| `2=core` | Core | PUBLIC, CONTROL, REVOKE, EVENT, BUSINESS（仅中继） | **否** |

- **Core–Core 不走 Edge ATTACH**：Core 在 `HELLO_ACK` 之后即可开 `CONTROL`（目录/成员/状态）与 `REVOKE`（撤销）；不得开 `ATTACH`，不得签发/接受 Edge 的接入对象、静态许可或地址租约。
- **Core–Core 可以有 `BUSINESS` 中继**，但只在**专属 Core 路由权限**下：中继权限来自 Core 之间的路由/邻接授权，不是 Edge 的地址所有权、ATTACH 或 VIP 映射。Core 中继不因此获得 Edge 的业务 ACL 权限。
- 共享组：每个连接仍有独立 `transport_id`、独立流、独立地址与独立 E2E；`HELLO.mode=1` 不改变任何认证规则（提案 §14.6）。
- 静态地址与 DHCP 客户端在 class C 内**完全同构**，只在 `ADDRESS` 分支不同（提案 §11.1）。
- **五元组 ACL 的 `group` 维度不得直接复用 `node_id`/VIP**：组是独立主体（GroupCredential），必须有自己的主体绑定；用 node/VIP 推导 group 会把“地址”当成“身份”，正是提案 §14.5 禁止的。详见 §6.6。

### 3.6 反向可达性：Edge 主动，Core 不拨入

`[事实]` 反向拨号在基线里是 Core–Core mesh 的概念（`relay.rs:822` 的 `dial_role`、`relay.rs:837` 的 `reverse_dial_allowed`），不是 Core→Edge。

- **Core 永不主动拨 Edge。** Edge 无入站可达性时，由 Edge 主动建立到 Core 的已认证连接。
- 在该 Edge 发起的连接上，Edge 是**发起方**（奇数 stream ID），Core 是**响应方**（偶数 stream ID）。
- Core 可以用偶数 ID 开：**BUSINESS 数据接入流**，以及**经授权的 CONTROL/ATTACH 通知流**。
- **不得在 Edge 会话上开 `REVOKE`**：撤销事件只在 Core–Core 会话上传播（§6.1），Edge 通过 `ATTACH` 通知与 `CONTROL` 得知结果。反向连接不改变这条权限边界。
- stream ID 奇偶由**会话角色**决定，与谁拨 TCP 无关；因此反向连接不需要第二套规则。
- 反向连接的认证与正向完全相同，**不因为“是我拨的”而信任对端**。
- Core–Core 之间仍可互相拨号（mesh），那是 Core↔Core，不受本条限制。

---

## 4. 会话建立（三种 class 共用）

```text
Direct:  TCP → 内层通道 → HELLO/HELLO_ACK → 多路复用
WSS:     TCP → 外层 TLS（仅站点）→ HTTP Upgrade → 内层通道 → HELLO/HELLO_ACK → 多路复用

内层通道：
  class C → BWG3（SPKI 查表 → PeerIdentity）          ← 现在唯一可用的
  class A/B → BID-1 定义的服务器认证通道（未接通）
```

三种 class 之后的路径**完全相同**：同一个 `BNX\x01`、同一个 `HELLO`、同一套流与窗口。class 只影响“这条内层通道证明了谁”和由此授予的 capability。

### 4.1 没有第二次客户端签名

**本阶段不定义 `AUTH` 签名。** 理由：

1. 内层通道已经完成对端证明：class C 由 BWG3 证明对端持有其 ML-DSA-65 私钥（`pq_wg.rs:1102-1104` 验发起方签名、`pq_wg.rs:960` 验响应方签名），并把 SPKI 映射为 `(net_id, node_id, identity_generation, role)`；class A/B 的证明方式由 BID-1 定义。
2. 再加一个客户端签名只会复制同一信任锚，扩大验签面，不增加保证；而“不要自造加密/不新增原语”是本阶段的硬约束。
3. `HELLO` 位于内层通道的加密记录之内，跨连接重放没有意义：重放会落在另一个内层会话里，而 `HELLO` 只在该会话内生效。

因此 `HELLO` 是**声明**，不是证明。服务端必须把声明与**已认证事实**逐项比对（§4.4），这正是 v3 `authorize_hello` 的做法（`session.rs:126-186`），只是输入换成了 v4 字段。

`0x03`/`0x04` 在 codec 层是**结构合法**的帧（长度区间有效、`stream_id` 允许为 0），但本模式**未把它们注册为可生产或可接收**：任何一方收到即 `PROTOCOL_ERROR`。保留编号是为了把“应用证明”留给**后续评审**（不是现在的 BID-1 通道设计，也不是现在发明一种证明）；在此之前它们不是“已定义但暂未启用”，而是“未注册”。

### 4.2 HELLO / HELLO_ACK 字段

载荷是确定性 CBOR（沿用既有子集：最短长度、键序确定、禁止尾随字节）。**精确字节布局交 B1b**（§14），本节只固定字段语义与上限。

`HELLO`（type `0x01`，`stream_id=0`，1..=1024 字节）：

| 字段 | 类型 | 约束 |
|---|---|---|
| `version_min`,`version_max` | u8 ×2 | 必须覆盖 `1` |
| `net_id` | bstr(16) | 非全零；必须等于本端 NetworkID |
| `target_core.node_id` | u16 | 非零，必须等于本机 |
| `target_core.identity_generation` | u64 | 非零，必须等于本机当前世代 |
| `mode` | u8 | `0=device` / `1=group` / `2=core`，必须与已认证 role 一致 |
| `capabilities` | u64 | 必须是已知位集合的子集 |
| `limits` | map | `conn_window`、`stream_window`、`max_streams`、`max_frame`，只能更小 |
| `classes` | u16 位图 | 必须是该 role 允许集合的子集（§3.5） |
| `conn_epoch` | u64 | 发起方任取、非零；**仅用于关联日志，不是安全值** |

`HELLO_ACK`（type `0x02`，`stream_id=0`，1..=1024 字节）：`version`(u8)、`net_id`(bstr16)、`transport_id`(bstr16，服务端任取，**仅关联**)、`limits`（服务端裁剪后）、`granted_classes`(u16)、`conn_epoch`（回显）、`server_time`(u64，微秒)。

> `transport_id` **不是**生命周期契约 §5.3 的 `session_id`。后者是由接入对象字段派生出的绑定值，不经本契约的线上字段传递（见 §4.6）。命名分开是为了避免两个不同生命周期的东西共用一个名字。

### 4.3 为什么没有 nonce

不设 `client_nonce`/`server_nonce`：本阶段没有需要对 nonce 签名的东西；接入层需要的两个 nonce 由生命周期契约的接入对象自带（§4.6）。`conn_epoch` 与 `transport_id` 都是关联值，**禁止**把它们当 nonce、MAC 输入或密钥材料——v3 对 `connection_instance` 已有同样的明文规定（`crates/boreas-proto/src/messages.rs:446-447`）。

### 4.4 服务端必须逐项比对

| # | 检查 | 失败码 |
|---:|---|---|
| 1 | `net_id` == 本地 | `NETWORK_MISMATCH` |
| 2 | `target_core.node_id` / `identity_generation` == 本机当前 | `TARGET_CORE_MISMATCH` |
| 3 | 已认证 role 在该监听允许列表内 | `POLICY_REJECTED` |
| 4 | `mode` 与已认证 role 一致 | `POLICY_REJECTED` |
| 5 | 已认证身份仍 current（世代未变、未撤销、目录未过期） | `AUTH_EXPIRED` / `REVOKED` |
| 6 | `version_min..=version_max` 覆盖 1 | `UNSUPPORTED_VERSION` |
| 7 | `limits` 不超过本地上限 | `PROTOCOL_ERROR` |
| 8 | `capabilities` 无未知位 | `POLICY_REJECTED` |
| 9 | `classes` 是该 role 允许集合的子集 | `POLICY_REJECTED` |
| 10 | `conn_epoch != 0` | `PROTOCOL_ERROR` |

第 5 项复用 `LiveIdentities` / `IdentityEpoch`（`node_runtime/identity.rs:50-86`）。任一项失败：发 `GOAWAY(code)` 后关闭，不进入多路复用。

### 4.5 认证完成 → ATTACH（仅 Edge）

```text
HELLO_ACK
  ├─ mode=core:  立即可开 CONTROL / REVOKE（无 ATTACH）
  └─ mode=device|group:
       STREAM_OPEN(class=ATTACH) + 首个请求体
         → 校验：实际认证对端 == 接入对象主体；双方 epoch 均 current
         → 返回接入对象
         → ESTABLISHED_ATTACHED（携带 attach_generation / target_core / valid_until）
```

`[缺口]` **v4 接入对象不能直接等同 `node_runtime` 的旧 `AttachmentLease`。** 旧对象绑定 v3 的专用连接假设与旧目录键，v4 的接入对象 schema、有效期与撤销语义由**接入生命周期契约**定义。本文只规定：

- ATTACH 是一条 `ATTACH` 流，绑定字段见 §6.2；
- ATTACH 之前只允许 `PUBLIC`/`EVENT`；`ADDRESS`/`BUSINESS` 在 ATTACH 完成前一律 `RST_STREAM(NOT_AUTHORIZED)`；
- 接入对象的持久化必须先于响应返回（沿用 `attachment.rs:76-87` 的“先落盘再暴露”顺序），但对象本身不是同一个类型。
- 一条 ATTACH 流只承载**一个**接入对象，载荷对该对象是**不透明**的：本契约不解析其字段。
- **已确认**：v4 使用**独立签名域**的 `AttachmentGrant`（生命周期契约 §5.2），不复用旧 `AttachmentLease` 的 TBS。可复用的是既有验签与事务原语（`SignedObject` 的 Ed25519+ML-DSA 双签、`signature_input` 域分离、先落盘再返回的顺序），**不是**旧对象的字节布局或旧目录键。
- **不得**出现“旧 lease 一条流、新 grant 另一条流”的双轨；旧对象在新版运行时里不再被接受。

### 4.6 与生命周期契约的衔接

两份契约的分工（与生命周期契约 §2.4 对齐，冲突时按同一顺序处理）：

1. **帧、stream、会话状态、HELLO/ATTACH 承载顺序 → 本文优先。**
2. **对象字段、签名域、authority 映射、地址/路由/撤销语义、事务提交点 → 生命周期契约优先。**
3. 对象命名或“是否新造对象”的分歧，必须在 Phase A 冻结时二选一并两份同步，不能靠实现猜。

三个具体接口点：

| 点 | 本文的立场 |
|---|---|
| `session_id` | 生命周期契约 §5.3 的 `session_id` 是由接入对象字段**派生**的绑定值，不是线上字段；本文的 `transport_id` 只是连接关联 id。两者不同名、不同源，不得互相赋值 |
| `client_nonce` / `server_nonce` | 由接入对象自带（生命周期 §5.2），随 ATTACH 载荷传递；本文的 `HELLO`/`HELLO_ACK` 不设 nonce |
| `channel_binding` | 生命周期 §5.3 要求它来自“底层认证通道的 transcript 哈希”。`[缺口]` 当前 BWG3 的 `PqWgStream` **不暴露**握手 transcript 哈希（`pq_wg.rs` 内部计算 `h` 但无访问器），也不存在 TLS exporter。**没有实现 channel binding 时，依赖它的场景保持“未接通”**：不得把“双方 nonce + 各自本地 secret”拼成跨端绑定——两端各自的本地 secret 不同，拼出来的值也不一致，那不是绑定而是自欺。要接通只能由 BID-1 提供真正的绑定源（内层 TLS exporter 或暴露 BWG3 transcript），并经评审 |

错误码分属两套命名空间：本文 §6.4 是**线上**数值码（出现在 `GOAWAY`/`RST` 里）；生命周期契约 §12 是**对象/事务**具名码（出现在 ATTACH/ADDRESS 载荷里）。两者不共用编号，也不互相映射为同一个数；线层只负责把“该流为什么结束”表达成 §6.4 的码。

---

## 5. 帧布局与固定类载荷

### 5.1 通用头（16 字节，网络字节序）

| 偏移 | 长度 | 字段 | 约束 |
|---:|---:|---|---|
| 0 | 4 | `magic` | 恒为 `42 4E 58 01`（`BNX\x01`）；这是唯一的应用帧 magic（§5.4） |
| 4 | 1 | `version` | 恒为 `1` |
| 5 | 1 | `frame_type` | §5.2 注册表；未知值 → `PROTOCOL_ERROR` |
| 6 | 2 | `flags` | 本轮全部保留，**必须为 0**；非 0 → `PROTOCOL_ERROR` |
| 8 | 4 | `stream_id` | 连接级帧必须 0；流级帧必须非 0 |
| 12 | 4 | `length` | 载荷字节数，`≤ 16384` |

| 常量 | 值 |
|---|---:|
| `HEADER_LEN` | 16 |
| `MAX_FRAME_PAYLOAD` | 16384 |
| `MAX_PARTIAL_BUFFER` | 16400（一个连接上未成帧字节上限） |
| `MAX_CONTROL_FRAMES_PER_ROUND` | 32（每调度轮，不是每 `read()`，见 §8.3） |

### 5.2 多路复用会话注册表（magic `BNX\x01`）

| 值 | 名称 | `stream_id` | 合法状态 | 载荷长度 |
|---:|---|---|---|---:|
| `0x01` | `HELLO` | 0 | 未建立 | codec 1..=1024（CBOR，B1b） |
| `0x02` | `HELLO_ACK` | 0 | 已收 HELLO | codec 1..=1024（CBOR，B1b） |
| `0x03` | `AUTH` | 0 | **结构合法，本模式未注册为可接收** | codec 1..=4096；收到即 `PROTOCOL_ERROR` |
| `0x04` | `AUTH_RESULT` | 0 | **结构合法，本模式未注册为可接收** | codec 1..=256；收到即 `PROTOCOL_ERROR` |
| `0x05` | `STREAM_OPEN` | 非 0，新建 | 已建立 | codec 1..=8192；载荷层恰好 **56** |
| `0x06` | `STREAM_DATA` | 非 0，已开 | 已建立 | **1..=16384** |
| `0x07` | `STREAM_WINDOW` | 非 0，已开 | 已建立 | **4** |
| `0x08` | `STREAM_FIN` | 非 0，已开 | 已建立 | **0** |
| `0x09` | `STREAM_RST` | 非 0 | 已建立 | **2** |
| `0x0A` | `CONN_WINDOW` | 0 | 保留的结构类型；按流类结算的会话不接收 | **4** |
| `0x0B` | `GOAWAY` | 0 | 已建立 / 关闭中 | **14** |
| `0x0C` | `PING` | 0 | 已建立 | **8** |
| `0x0D` | `PONG` | 0 | 已建立 | **8** |
| `0x0E` | `CONN_CREDIT` | 0 | 固定分流信用的会话已建立后 | **12** |

规则：

- 定长类型的 `length` 与表不符即 `FRAME_SIZE_ERROR`（连接级），不“尽力解析”。
- **未知 `frame_type` 是连接级错误**，不是可忽略帧：忽略未知帧会形成“对端可发送我方不理解的控制语义”的降级面。未知 **stream class** 只 `RST` 该流（§6.2），二者不同层。
- `PING`/`PONG` 只做连通性与 RTT 采样，**不**延长接入、租约或授权有效期。

**编解码器只做信封，不解析载荷。** B1a 校验 magic / version / type / flags / stream_id / 长度区间，**不**知道任何业务字段；上表“codec”是信封允许区间，“载荷层”是协议要求。两者不符时由会话层给出同一错误码（`FRAME_SIZE_ERROR` 或 `PROTOCOL_ERROR`），codec 不需要区分。`AUTH`/`AUTH_RESULT` 在 codec 层是合法帧、在协议层禁止出现，正是这一分层的结果。

### 5.3 固定类载荷字节布局（后续 schema 层，不属于 B1a）

本节定义的是**载荷层**，不是信封层。B1a 只实现信封（§5.1–5.2），其可写范围是 `src/v4.rs` + `src/v4/frame.rs` + 其测试；定长载荷的编解码属于后续条目 **B1c**（§14），本节先固定字节布局作为其验收依据。**B1a 落地不等于本节冻结**：布局仍可能随 BID-1 与评审调整。

全部大端定宽。偏移相对于**载荷起点**（即头之后第 0 字节）。

**`STREAM_OPEN`（codec 1..=8192；载荷层恰好 56 字节）**

| 偏移 | 长度 | 字段 | 约束 |
|---:|---:|---|---|
| 0 | 1 | `class` | §6.1；未知值 → `RST(UNSUPPORTED_CLASS)` |
| 1 | 1 | `reserved` | 必须 0 |
| 2 | 8 | `request_id` | 事务类非零；非事务类可为 0 |
| 10 | 8 | `auth_epoch` | 必须等于本会话 `HELLO_ACK` 之后的服务端 epoch |
| 18 | 2 | `target_core` | 必须等于本机 |
| 20 | 4 | `capability` | 位图，必须在 `granted_classes` 内 |
| 24 | 16 | `address_ref` | 全零表示不适用；否则为静态分配或租约引用 |
| 40 | 16 | `idempotency_key` | 事务类必须非零 |

合计 `1+1+8+8+2+4+16+16 = 56`。codec 的 `1..=8192` 只是信封区间；本层要求恰好 56，长度不等即会话层 `GOAWAY(FRAME_SIZE_ERROR)`。**没有** `transport_id`/`session_id` 字段：连接本身已经确定它们，重复携带只会制造第二个真相来源。首请求体作为该流的第一个 `STREAM_DATA` 发送，不塞进 `STREAM_OPEN`。

**schema 层与会话层的分工**（避免把可恢复错误升级成连接错误）：

| 检查 | 层 | 失败后果 |
|---|---|---|
| 长度恰好 56、`reserved == 0` | schema（B1d） | 结构错误 → 会话层 `GOAWAY(FRAME_SIZE_ERROR)` / `PROTOCOL_ERROR` |
| `class` 取值是否已知 | **会话层** | `RST(UNSUPPORTED_CLASS)`，连接继续；schema 层必须把 `class` 当不透明 `u8`，**不得**在此拒绝 |
| `class` 在该 role/状态下是否允许、`auth_epoch` 是否 current、`capability` 是否在授予集内、`address_ref` 是否属于本会话 | 会话层（§6.2） | `RST(NOT_AUTHORIZED)` / `RST(EPOCH_CHANGED)` |

**`STREAM_DATA`（1..=16384）**：不透明流字节。空载荷不合法（`FRAME_SIZE_ERROR`）：它没有语义，只会浪费一轮调度。

**`STREAM_WINDOW`（4 字节）**：`increment: u32`，`1..=2^31-1`。`0` → `PROTOCOL_ERROR`（零增量不是负增量，也不能当“无操作”）。

**`STREAM_FIN`（0 字节）**：`length` 必须为 0。

**`STREAM_RST`（2 字节）**：`code: u16`，取自 §6.4。`length` 必须为 2。

**`CONN_WINDOW`（4 字节，保留）**：`increment: u32`，`1..=2^31-1`。它没有流类字段；按流类结算的会话必须拒绝它，不能猜测额度归属。

**`CONN_CREDIT`（12 字节，固定分流方案）**：第 0 字节是流类（`1..=8`），其后 3 字节必须全零，最后 8 字节是大端 `released_total: u64`。它只表示该方向、该类已经消费或经有界清理后释放的累计字节数，不表示新增授予量；`0` 是结构合法的初始水位。会话层仍须检查类已启用、更新属于正确方向、水位不超过实际发送量，并使重复/陈旧更新不改变余额。此类型已定义编解码，不代表握手或运行时已经启用该模式。

**`GOAWAY`（14 字节）**：`last_stream_id: u32`、`code: u16`、`retry_after_ms: u32`、`drain_deadline_ms: u32`。

**`PING` / `PONG`（各 8 字节）**：Direct 保活使用已认证加密会话内的连接级帧。`PONG` 原样回显对应 `PING` 的值；未匹配或非预期的 `PONG` 不确认任何探测，也不延后其期限。WSS 保活使用外层 WebSocket Ping/Pong，不再发送第二套保活帧。两种传输都只在已认证角色确定后启动周期发送：Edge 向 Core 发起；Core 对 Edge 只应答，Core 对 Core 独立发起。发送周期取本地对应配置，不协商；只允许一个待响应探测，完整写出并刷新后等待匹配 Pong 30 秒。连接断开时销毁探测状态，新连接重新认证并重新计时。

### 5.4 只有一套应用帧

**没有第二套帧，也没有公共事务帧。** 之前的 `BNXP` / 12 字节公共头占位已删除：

- 只有一个 magic `42 4E 58 01`、一个 16 字节头、一个类型注册表（§5.2）。
- 公共对象（Roots / Policy / Status）作为 `PUBLIC` **流**在 `BNX\x01` 内传输，不再有独立的请求/响应帧。
- 不存在“无内层通道的应用帧路径”：class A/B 也必须先建立内层通道（§3），因此不存在明文应用分流，也不存在按前 4 字节嗅探分流的 preflight。
- 因此 B1a 的 codec 只有一种 magic，无需参数化；class 与 mode 由 `HELLO` 表达，不由帧头表达。

---

## 6. 流类型、绑定与状态机

### 6.1 流类型

| class | 值 | 用途 | 权重 | 保留池（§7.2） | 允许的 role |
|---|---:|---|---:|---:|---|
| `PUBLIC` | 1 | 公共目录子集、bootstrap、recovery | 64 | 16 KiB | 全部（含匿名、入网） |
| `ENROLL` | 2 | **本阶段不使用**（class B 运行时关闭；恢复后走受限 ENROLL 流） | — | — | 仅入网（B） |
| `CONTROL` | 3 | Directory / Membership / Status / 拓扑 | 256 | 16 KiB | device, group, core |
| `ATTACH` | 4 | 接入、续租、撤销通知 | 128 | 8 KiB | device, group |
| `ADDRESS` | 5 | 申请、续租、释放、迁移 | 128 | 4 KiB | device, group（ATTACHED 后） |
| `BUSINESS` | 6 | E2E 建立、接收通道、数据帧 | 1 | 0（仅通用池） | device, group（ATTACHED 后）；core 仅中继 |
| `EVENT` | 7 | 本地状态、明确错误、取消、保活 | 8 | 4 KiB | 全部（含匿名、入网） |
| `REVOKE` | 8 | Core–Core 撤销、ACK、冲突 | 1000 | 8 KiB | **仅 Core–Core**（双方均为 Core） |

`BUSINESS` 权重 1 且无保留池，是有意的：它是唯一可长期满载的类；其余类必须能在自己的保留池内独立前进。

值 `2` 保留给提案的 `ENROLL` 流类，Phase B 不实现：入网能力在 class B 中通过受限 `ENROLL` 流完成（§3.4），不是另一套帧。这样不会出现“没有会话却开流”的矛盾。

### 6.2 每条 `STREAM_OPEN` 的重新检查

发起方从 `1`、响应方从 `2` 开始，各自每次恰好 `+2`，不跳号也不重用。应用层拒绝（包括
未知类或授权过期）和达到并发限制时仍消耗该 ID，但不接受流；正常的拒绝以对应 RST
报告。`GOAWAY` 发出后，在途到达的合规后续 OPEN 同样消耗 ID，不推进已接受水位。
本端未发任何 OPEN 的预检失败不消耗 ID。收到重复 `GOAWAY` 时，对端给出的最高已接受
ID 可保持或降低，不能升高。

服务端对每条 `STREAM_OPEN` 必须重新检查（**不得**因“同一连接已认证”而跳过）：

1. `class` 在该 role / 该状态下是否允许；
2. `auth_epoch` 是否仍 current；
3. `capability` 是否在 `granted_classes` 内；
4. `address_ref` 是否属于本会话（非零时）；
5. 并发流数、打开速率、队列字节是否仍在预算内（§7）。

### 6.3 流状态机与并发关闭竞态

```text
IDLE ──OPEN──▶ OPEN ──FIN(send)──▶ HALF_CLOSED_LOCAL ──FIN(recv)──▶ CLOSED
                 │  ▲                      │
                 │  └────FIN(recv)─────────┘ (HALF_CLOSED_REMOTE)
                 ├──RST(send/recv)──▶ RESET ──▶ CLOSED（ID 不可复用）
                 └──GOAWAY 且 id > last_stream_id──▶ UNPROCESSED（上层另判能否重试）
```

**并发竞态必须显式允许，不得报错**（上一版遗漏）：

| 竞态 | 处理 |
|---|---|
| 双方同时 `RST` 同一流 | 幂等；收到 `RST` 后状态转 `RESET`，重复 `RST` 静默忽略 |
| 双方 `FIN` 交叉在途 | 两个方向各自进入半关闭，随后都到 `CLOSED`；不视为非法迁移 |
| `RST` 后收到 `FIN` | 忽略 `FIN`（流已 `RESET`） |
| `FIN` 后收到 `RST` | 正常：`RST` 可中止半关闭的流 |
| `RST`/`FIN` 落在已 `CLOSED` 的流 | 静默忽略，不计数、不升级为连接错误 |
| `RST` 与已在途 `DATA` 交叉 | 仅在有界重置上下文能确定该流、授权和信用归属时丢弃并结算一次；不得自动返还，也不得交付 |

实现要求：已消耗且终结的流上的重复 `RST`/`FIN` 可以幂等忽略。从未打开的流上收到
`DATA`/`WINDOW` 或对端明确在同向 FIN 后发送新 DATA，都不能交付。没有匹配的有界重置
上下文时，终结流上的 DATA 由会话层拒绝，不用永久历史或无限静默丢弃代替流控校验。
`GOAWAY` 只报告未处理的流，不自动重放任何事务。

### 6.4 错误码

编号空间独立于 HTTP/2（不要复用其数值语义）。

| 码 | 名称 | 允许帧 |
|---:|---|---|
| 0 | `NO_ERROR` | GOAWAY, RST |
| 1 | `PROTOCOL_ERROR` | GOAWAY, RST |
| 2 | `FRAME_SIZE_ERROR` | GOAWAY |
| 3 | `UNSUPPORTED_VERSION` | GOAWAY |
| 4 | `NETWORK_MISMATCH` | GOAWAY |
| 5 | `TARGET_CORE_MISMATCH` | GOAWAY |
| 6 | `AUTH_FAILED` | GOAWAY |
| 7 | `AUTH_EXPIRED` | GOAWAY |
| 8 | `REVOKED` | GOAWAY, RST |
| 9 | `POLICY_REJECTED` | GOAWAY, RST |
| 10 | `FLOW_CONTROL_ERROR` | GOAWAY, RST |
| 11 | `ENHANCE_YOUR_CALM` | GOAWAY, RST |
| 12 | `INTERNAL` | GOAWAY, RST |
| 13 | `UNSUPPORTED_CLASS` | RST |
| 14 | `NOT_AUTHORIZED` | RST |
| 15 | `EPOCH_CHANGED` | RST |
| 16 | `CANCELLED` | RST |
| 17 | `DEADLINE_EXCEEDED` | RST |
| 18 | `ATTACH_REJECTED` | RST |
| 19 | `ENROLL_REJECTED` | RST（class B） |

对外只带码，不带原因文本；详细原因写本地审计（沿用 `error.rs:1-8` 的“错误不带对端文本”）。

### 6.5 class B 的错误统一性

入网失败对外只返回 `ENROLL_REJECTED`，**不**区分“邀请不存在 / 已用尽 / 已过期 / 证明错误”。差异只写本地审计。这是为了避免把入网变成枚举接口。

### 6.6 `BUSINESS` 与五元组 ACL

`BUSINESS` 流承载的是**已授权**的业务；授权判定在数据面按五元组（源地址、目的地址、协议、目的端口、`group`）执行，不由流类别或 class 推导。

- **`group` 维度必须来自 GroupCredential 的主体绑定，不得直接用 `node_id` 或 VIP 代替。** 把地址或节点号当组，会把“地址所有权”偷换成“身份”，正是提案 §14.5 禁止的。
- 一个 group 会话可能对应多个节点/地址；一个节点也可能只属于一个 group。两者是多对多，不能用等式简化。
- 五元组 ACL 的变更走 `CONTROL`/策略对象，不在数据帧里携带“我是哪个组”的自称字段；数据面只认已安装的策略与已认证的会话主体。
- 中继场景（§3.5 Core–Core `BUSINESS` 中继）只改变“谁转发”，不改变“谁被授权”：中继 Core 不得因为转发而获得目标 group 的 ACL 权限。

---

## 7. 窗口、配额与内存预算（本版重算）

### 7.1 单位纪律

- **字节**用于窗口、缓冲、队列、内存账本；**计数**用于并发流数、握手数、打开速率。
- 两类数字禁止相加或互相折算（沿用 `memledger.rs:46-63`：字节桶是字节，握手/电路桶是计数）。
- **窗口是 credit 余额，不是“只增不减”的常量。** 每个方向有两个余额：`send_window`（我还能发多少）与 `recv_window`（我允许对方发多少）。`DATA` 使两者同时减少；只有 `WINDOW` 帧能让它们增加。

### 7.2 连接窗口与保留池（算术必须闭合）

每个方向一个连接窗口 `W`。`W` 被切成“通用池 + 每类保留池”，且**和必须恰好等于 W**：

| 池 | 大小 |
|---|---:|
| `REVOKE` | 8 KiB |
| `CONTROL` | 16 KiB |
| `ATTACH` | 8 KiB |
| `ADDRESS` | 4 KiB |
| `PUBLIC` | 16 KiB |
| `ENROLL` | 8 KiB |
| `EVENT` | 4 KiB |
| **保留合计 R** | **64 KiB** |
| **通用池 G** | **64 KiB** |
| **连接窗口 W = R + G** | **128 KiB = 131 072** |

上一版曾写“保留 280 KiB + 通用 768 KiB 对 1 MiB”，两者相加超过 `W`，是算术错误；本表已闭合，`R + G == W` 必须是一条单元测试断言。

消费顺序：某类的 `DATA` 先扣**自己的**保留池，扣完再扣通用池；通用池不足即拒绝该帧。这样“业务满载时控制仍有配额”是可断言的性质，而不是调度器的善意。

Phase B 不产生 `ENROLL` 流（class B 运行时关闭），其 8 KiB 保留池在此期间**闲置且不借给通用池**。这是有意的保守：宁可浪费 8 KiB，也不要出现“先借后收”的算术漂移，否则 `R + G == W` 这条断言就不再成立。

**`REVOKE` 的优先性只有两处**：独立保留池、writer 先调度。它**不**免除：并发流数上限、打开速率、单帧 16384 上限、单流队列 16 KiB 上限、`STREAM_OPEN` 的 epoch 与 capability 检查。因此“REVOKE 优先”不等于“REVOKE 无界”；任何以“撤销很重要”为由绕过流上限的实现都是缺陷。

### 7.3 窗口参数与“双方可知的返还”

| 参数 | 值 | 说明 |
|---|---:|---|
| `CONN_WINDOW_INITIAL` | 131 072（128 KiB） | 每方向 |
| `STREAM_WINDOW_INITIAL` | 16 384（16 KiB） | 每流 |
| `STREAM_WINDOW_MAX` | 131 072 | 不得超过连接窗口 |
| 单流队列上限 | 16 384 | 与初始流窗口一致 |
| 连接队列上限 | 131 072 | 与连接窗口一致 |

规则：

1. **发送方**：`send_window -= len(DATA)`；收到 `WINDOW(increment)` 时 `send_window += increment`。若增加后超过该窗口的初始值 → `PROTOCOL_ERROR`（对方超额授予）。
2. **接收方**：只有在字节被**消费**（交给 handler 或写入下游）之后，才允许发 `WINDOW(increment)`，且 `increment ≤ 自上次更新以来已消费的字节数`。**禁止**在“收到即归还”，那会让缓冲无界。
3. 因此“返还”对双方都是可知的：发送方知道自己的余额，接收方知道自己的未消费量；任一方的账不平即为协议错误，而不是静默漂移。
4. 各流窗口之和**不是**内存上界，也不必 ≤ `W`；真正的约束是连接窗口与队列上限。不要用“64 流 × 16 KiB”去估算内存。
5. `increment == 0` → `PROTOCOL_ERROR`。

### 7.4 并发、速率与超时

| 参数 | device/group | core | 匿名（A） | 入网（B） |
|---|---:|---:|---:|---:|
| 最大并发流 | 64 | 64 | 4 | 8 |
| 打开速率 | 32/s，突发 64 | 32/s，突发 64 | 2/s，突发 4 | 4/s，突发 8 |
| 超速 | `RST(ENHANCE_YOUR_CALM)`；>256/s → `GOAWAY` | 同左 | `GOAWAY`（不拖住扫描） | `RST` / 关闭 |
| `HELLO` 超时 | 5 s | 5 s | 5 s | 5 s |
| 单流事务超时 | 30 s | 30 s | 10 s | 30 s |

三类都走同一套流与窗口，差别只在**额度**：匿名与入网用更小的并发数、打开速率与连接窗口（匿名 64 KiB、入网 128 KiB），且不能借用具名池。它们不是“另一种协议”，因此不存在“事务级 vs 流级”两套模型。

### 7.5 准入账本需要新增匿名池

`[事实]` 现有 `resource.rs:11-16` 只有 `handshakes_global` / `authenticated_global` / `authenticated_per_peer` / `bytes_global`，且 `AuthenticatedPeer` 只能由已验证身份构造（`resource.rs:112-136`）。

`[缺口]` class A/B 既没有 `PeerId` 也不能计入 `authenticated_global`，需要新增 `anonymous_global` 与 `anonymous_bytes_global`，并保证：匿名池与具名池互不借调；匿名耗尽只影响匿名；匿名连接不写 `peers` 表。

### 7.6 每连接内存（双向分开，再相加）

| 项 | 每方向 | 双向合计 |
|---|---:|---:|
| 连接窗口（可缓存未消费字节） | 128 KiB | 256 KiB |
| 成帧余量（一个部分帧） | 16 KiB | 32 KiB |
| **合计** | 144 KiB | **288 KiB = 294 912 字节** |

对照 `[事实]` `runtime.rs:41` 的现状 `CONNECTION_BUFFER_BUDGET = 2 × (64 KiB + 8 KiB) = 144 KiB`。v4 是 **2.05 倍**，不是上一版的 7.8 倍。

`[缺口]` 即便如此，`memledger.rs:1-12` 已明确“三个计数器不是进程上限”。在拿到真实 RSS/PSS 采样前，**不得**声称该预算满足任何资源门槛；也不得把“窗口”当“已分配内存”。

### 7.7 这些默认值不是性能档（BDP 算例）

上面的窗口是**bootstrap 默认值**，目标是“能跑通、内存可控”，不是“跑满带宽”。在高 RTT 下它们受窗口/BDP 硬约束：

```text
吞吐上界 ≈ 窗口 / RTT

单流 16 KiB @ 200 ms   → 16 384 / 0.2 ≈ 81.9 KB/s ≈ 0.66 Mbit/s
通用池 64 KiB @ 200 ms → 65 536 / 0.2 ≈ 327.7 KB/s ≈ 2.62 Mbit/s
连接窗口 128 KiB @ 200 ms → 131 072 / 0.2 ≈ 655.4 KB/s ≈ 5.24 Mbit/s

500 Mbit/s 的 BDP @ 200 ms = 500e6 × 0.2 / 8 = 12.5 MB
12.5 MB / 128 KiB ≈ 95×；12.5 MB / 288 KiB ≈ 43×
```

结论（必须如实写进文档与 CLI，不得含糊）：

1. **默认配置在 200 ms RTT 下只能到个位数 Mbit/s**，与 500 Mbps 档相差约两个数量级；把默认值当性能档是错误陈述。
2. 要接近 500 Mbps @ 200 ms，连接窗口需约 **12.5 MB/方向**，单连接内存约 **43 倍**于 §7.6 的 288 KiB。这与当前资源预算**直接冲突**，必须由资源预算与性能门槛共同裁定，本文不擅自放大。
3. 因此 Phase B 之后必须做**窗口量测**（不同 RTT/丢包下的吞吐与内存曲线），再决定是否引入可配置窗口、每流更大窗口或多连接聚合；在此之前任何“满足 500 Mbps”的说法都只能针对已测配置，不能针对默认值。
4. 单流 16 KiB 在高 RTT 下尤其受限；如果业务需要单流高吞吐，必须显式提高该流窗口，而不是靠增加并发流“凑”吞吐（后者会放大内存与公平性问题）。

---

## 8. I/O 模型、调度与连接级 TCP HOL

### 8.1 一条连接一个 I/O 线程（不是 reader + writer 两个）

`[事实]` `Duplex` 是 `Read + Write + Send`，**不是 `Sync`**（`stream.rs:39-87`），而 BWG3 的 `PqWgStream` 在同一个对象里持有双向 AEAD 状态与记录计数器（`pq_wg.rs:57-60` 明确“计数器不上线，双方本地跟踪并作为 nonce”）。因此：

- **不能**把 `Duplex` 拆给两个线程，也**不能**用 `try_clone` 复制 socket：加密状态不可分裂。
- 正确模型：**一个 I/O 线程独占 `Duplex`**，用非阻塞 + `enable_progress`/`progress_io`/`wait_progress`/`has_pending_output` 这一既有 seam（`stream.rs:44-52`）在同一线程里交替读写。
- handler 在**独立的有界 worker 池**上运行，与 I/O 线程之间用**有界队列**通信；I/O 线程只做复制、解帧、入队，不验签、不落盘、不做业务解析（提案 §4.4 末段）。
- 出队顺序：`GOAWAY`/`PING`/`PONG`/`RST`/`WINDOW` > `REVOKE` > `CONTROL`/`ATTACH`/`ADDRESS` > `BUSINESS`（DRR，按 §6.1 权重）> `EVENT`。每写完一帧重新检查高优先队列；**不得**在一帧字节中间插入另一帧。

### 8.2 队列上界

| 队列 | 上界 |
|---|---:|
| 每流出站 | 16 KiB |
| 每连接出站合计 | 128 KiB |
| 每流入站 | 16 KiB |
| 每连接入站合计 | 128 KiB |
| handler 待处理任务 | 每连接 64 |
| 控制帧待发 | 32 帧 |

任一出站队列满：停止从源读取（背压），不丢字节；若持续超过该流 deadline → `RST(DEADLINE_EXCEEDED)`。入站队列满：停止从 socket 读取，连接窗口自然不再归还——这就是端到端背压，不需要额外机制。

### 8.3 规则不得依赖 `read()` 分片

**禁止**用“一次 `read()` 里出现了多少帧”作为任何判据。对端可以完全控制字节如何分片，因此：

- 所有限流写成“每调度轮 / 每秒 / 每帧数”，例如 `MAX_CONTROL_FRAMES_PER_ROUND = 32`、打开速率令牌桶、`MAX_FRAME_PAYLOAD`。
- 一轮 = I/O 线程的一次调度迭代，带明确的字节预算（例如 64 KiB 读写各一），与底层 `read()` 返回多少无关。
- 超时一律用墙钟（`Instant` deadline），不用“读了几次”。
- 固定类载荷（§5.3）是定长的，因此解析在字节流上做，天然与分片无关。

### 8.4 控制路径不忙等

- 无数据可写时，I/O 线程必须阻塞在 `wait_progress(timeout)` 或队列条件变量上，**不得**以 1 ms 定时轮询自旋。`[事实]` 基线最近一次性能提交正是“wake owner on readiness instead of 1ms timer polling”（`8bde51f`），不要重新引入。
- `wait_progress` 的 timeout 只用于周期性检查 deadline 与 epoch，不代表轮询频率上限；空闲时允许更长。
- handler 池用阻塞队列，不 spin。

### 8.5 连接级 TCP HOL：无法消除，只能量化

一条 TCP 连接上所有流共享同一个发送缓冲与拥塞窗口：

1. **单帧最坏排队** = `MAX_FRAME_PAYLOAD / 瓶颈速率`。16 KiB 在 1 Mbit/s 上约 **131 ms**，10 Mbit/s 上约 **13 ms**。
2. **内核发送缓冲**会额外隐藏排队；必须显式设定并记录 `SO_SNDBUF` 上界，否则“控制低延迟”不可测。
3. **丢包重传**：一次 RTO（常见最小 200 ms）冻结全部流，包括 `REVOKE`。
4. 因此**不得**声称 `REVOKE` 在丢包或满载下具备亚 RTT 保证；CI 必须输出 p50/p99/max 与丢包率，而不是一个布尔（提案 §16.4A）。
5. 消除连接级 HOL 只能靠多条 TCP 连接，而那会把“一条认证通道”拆成两条需要分别认证的通道，与 §1 冲突。**v4 不做**，这是有意的取舍。

---

## 9. 关闭语义

| 帧 | 语义 | 对端必须 | 禁止 |
|---|---|---|---|
| `STREAM_FIN` | 本方向不再发 `DATA`；进入半关闭 | 仍可向该流发送 | 用 FIN 表达错误；FIN 后再发 DATA |
| `STREAM_RST` | 立即中止，双向关闭，归还配额 | 丢弃该流待发/待收字节；重复 RST 幂等 | 把 RST 当 FIN 继续读；复用该 ID |
| `GOAWAY` | 本端不再新建流，声明 `last_stream_id` 与原因 | 停止开新流；`id > last` 标记未处理，上层检查事务幂等性后才可重试 | 用 GOAWAY 表达“撤销” |

- 发送 `GOAWAY` 后仍可完成 `id ≤ last_stream_id` 的流；`drain_deadline_ms`（默认 5000）到期或全部流关闭后关闭连接。
- **撤销不是关闭**：撤销走 `REVOKE` 流并触发本地 epoch 失效（§10）；关闭只是撤销之后的可选动作。
- 关闭必须幂等：先取消全部 worker，再 join，再归还准入信用（沿用 `ingress.rs:1-3` 的 “cancel ALL before joining ANY”）。

---

## 10. epoch guard 与取消

### 10.1 会话守卫

```rust
struct SessionGuard {
    local: IdentityEpoch,
    peer: IdentityEpoch,
    policy_hash: [u8; 32],
    auth_epoch: u64,
    attachment: Option<AttachmentEpoch>, // attach_generation + target_core + valid_until
    revoked: Arc<AtomicBool>,
    cancellation: Arc<SocketCancellation>,
}
```

检查点（缺一不可）：`STREAM_OPEN` 接受前、handler 每次分派前、每批出站 `DATA` 前、每条携带授权的入站控制请求处理前。

语义与 `node_runtime/ingress.rs:28-46` 的 `ConnectionGuard::is_current()` 一致，v4 只是提升到“连接 + 流”两级。

### 10.2 失效动作（顺序固定）

1. 置 `revoked`，停止接受新 `STREAM_OPEN`；
2. 对全部 `BUSINESS` 流发 `RST(EPOCH_CHANGED)`；
3. 若仍可写，发 `GOAWAY(REVOKED)`；
4. 保留 `CONTROL`/`ATTACH` 到 drain deadline，用于投递撤销/排空通知；
5. 到期 `cancel()`（`socket_cancellation.rs:56-62` 的 latch + shutdown）并 join。

**禁止**在 epoch 变化时迁移已有队列；沿用 `dispatch.rs:75-100` 的 fencing 语义（变化即丢弃）。

### 10.3 取消

- 硬取消（deadline、撤销、关闭）走 `SocketCancellation`：取消后不再安装新 socket，且 shutdown 的是最新 socket（`socket_cancellation.rs:22-62`）。
- 软取消（单流超时、单流 RST）走每流 token，在帧边界检查，不阻塞 I/O 线程。
- 任何 join 都不得在持有 authority/identity 互斥锁时进行。

---

## 11. CoreEndpointSet 与 bootstrap

### 11.1 对象形态

复用既有 `Endpoints` 骨架（`node_directory.rs:18`）与 `Envelope` 双签封装（`node_directory.rs:19,54-57`）、域分离 `signature_input`（`node_directory.rs:53`），但必须新建类型：

| 现状 | v4 要求 | 原因 |
|---|---|---|
| `Locator.service: Service{Directory,Attachment,Business,IdentityPrelude}`（`node_directory.rs:15`） | 改为 `transport: {Direct, Wss}`，同一 Core 可同时发布两类 | 提案 §12：取消按 Service 分别发布 |
| 无 capability | 增加 `capabilities: u64`（只表达业务能力，不表达权限） | 提案 §12 |
| `locators.len() ≤ 8`（`node_directory.rs:46`） | 保持 8，语义改为“每传输类” | 避免地址爆炸 |
| `validate_url` 允许查询串（`node_directory.rs:65` 断言 `wss://…/tunnel?x=1` 合法） | **必须拒绝** query / fragment / userinfo | 查询串会成为未认证的定位输入 |
| 无 priority | 增加 `priority: u8`（仅提示） | 提案 §12 |

`[事实]` 原地修改 `Endpoints` 会破坏已发布的候选向量（`docs/protocol/vectors/`），因此 v4 用新类型 `CoreEndpointSet` + 新 type 号 + 新域标签，Phase C 完成替换后删除旧发布路径。

### 11.2 验证顺序（顺序即安全）

1. **规范解码**：沿用“重新编码后与输入逐字节相等”的策略（`node_directory.rs:50,56`）。
2. **签名**：`signature_input(kind, tbs)` 后交既有 pki 验签器；Ed25519 与 ML-DSA 都必须通过。
3. **NetworkID** 等于本地 pin；全零拒绝。
4. **PolicyHash** 等于本地策略或在其允许链内。
5. **CoreIdentity**（`core` / `identity_generation` / `identity_hash`）等于本次连接目标。
6. **序列单调**：`seq` 按 `(net_id, core)` 单调；回退即整份作废（不取较大者）。
7. **时间窗**：`issued ≤ now < expires`，时钟偏移 ≤ 300 s，`expires - issued ≤ 7 d`。
8. **locator 结构**：1..=8，`(transport,url)` 不重复，按该键排序。
9. **locator 语法**：`direct://` 接受数值 `IP:port`（IPv4 或带方括号的 IPv6，端口非 0、非 unspecified、非 multicast）或合法 DNS 域名加非 0 端口（`direct://host:port`，无路径/query/fragment/userinfo，仅字母数字、`-` 与 `.` 分隔标签），Core 校验 `Endpoints` 的 `node_directory::validate_url` 与 Edge/Core 配置 `V4Endpoint` 遵循同一规则；`wss://` 必须是主机名或合法 IPv6 字面量 + 可选非 0 端口 + 可选路径，**无** query/fragment/userinfo，ASCII，总长 ≤ 1024。域名仅在拨号时经系统解析器解析（A/AAAA/CNAME），定位符解析本身离线、不发起网络请求；Core 身份仍由根签名 `core-hop` 绑定的 ML-DSA 公钥指纹认证。
10. **能力位**：未知位置位 → 整份作废，不忽略。
11. `priority`/`region`/`capacity` 只参与排序，不参与授权。

任一步失败：整份作废并保留上一份有效集合，不得部分采用。

### 11.3 bootstrap 与反向可达性

- **直连 bootstrap**：无目录时用配置中固定的一个 endpoint 建立 class C 会话，在 `PUBLIC` 流上取签名 Roots/Policy/Status。`[缺口]` class A/B 运行时关闭，因此“无凭据客户端”的直连 bootstrap 目前**未接通**；不得用明文事务代替。locator 本身不授予信任；收到的 Roots 不替换本地 pin（`recovery/sync.rs:1-4`）。
- `[缺口]` 现有 bootstrap 是独立 MAGIC `BOREASBOOTSTRAP\x01` + 独立监听（`node_runtime/bootstrap.rs:13`），recovery 也是独立端口（`recovery/server.rs:15`）。v4 要求它们变成 `PUBLIC` 流，否则“两个入口之外没有第三个”（提案 §14.1）不成立。Phase B 不迁移，但**禁止**为它们新增端口。
- **反向可达性**按 §3.6：Edge 主动、Core 不拨入、Core 用偶数 ID 开反向逻辑流。
- **禁止静默降级**：WSS 失败不得自动改试未在 `CoreEndpointSet` 中声明的 Direct 地址（提案 §11.3）。允许的回退只能是集合中显式列出的另一个 locator，且每次回退都重新验证 Core 身份。

---

## 12. 密码边界与阻塞性集成决定

### 12.1 允许使用（全部来自基线，不自造）

| 用途 | 使用 | 证据 |
|---|---|---|
| Hop 加密与对端认证 | BWG3：X25519 + ML-KEM-768、ML-DSA-65、AES-256-GCM、域分离 HOP/E2E | `pq_wg.rs:43-96,855-1025` |
| 入网/匿名的内层通道 | `[缺口]` 尚未存在；首选方向是评估现有 OpenSSL TLS 1.3（§12.2），不得自造 | — |
| 对端身份 | SPKI 哈希查表 → `PeerIdentity` | `openssl_inner_tls.rs:59-71` |
| 握手参数复核 | `check_inner_tls` → `Policy::validate_pq_wg` | `tls.rs:306-324` |
| 管理对象签名 | Ed25519 + ML-DSA-65 双签，AND 规则 | `messages.rs:914-934,1862-1868` |
| 域分离签名输入 | `signature_input(kind, tbs)` | `node_directory.rs:53` |
| 随机数 | `csprng`（`/dev/urandom` / `BCryptGenRandom`） | `ws.rs:1018` |
| WS 掩码 | 每帧新掩码，客户端必掩、服务端必不掩 | `ws.rs:915-918,1010-1030` |
| 外层 TLS（仅 WSS） | 既有 `OuterTlsConnector`/`OuterTlsAcceptor`（web PKI） | `tls.rs:20-26` |

**禁止**：新增 AEAD/KEX/KDF/MAC；用哈希当 MAC；把 `transport_id`/`conn_epoch` 当密钥材料；为匿名或入网路径发明“加密明文”构造；为性能跳过 `validate_pq_wg`、世代、role allow-list、能力位、`net_id` 中任一项。

### 12.2 BID-1：入网与匿名的内层通道（阻塞，独立审查）

`[缺口]` 事实：BWG3 接受方必须先查到发起方 SPKI（§2.2）。因此新设备、共享组首次入网、匿名访问都无法用 BWG3 建立内层通道。

**首选方向（供评审，不是定稿）**：评估把**现有 OpenSSL TLS 1.3** 作为 Direct/WSS 共同的**内层**通道，用于服务器认证与 AEAD。要求：

1. Core 的凭据必须经 **NetworkRoot pin** 验证，并**绑定内层 TLS 公钥、NetworkID 与预期目标 Core**；不能拿外层 WSS 的 WebPKI 证书代替 Core 身份。
2. 必须先核实库确实提供 **exporter** 接口与所需 **PQ 策略**（ML-KEM 混合组、ML-DSA 证书认证）；channel binding 用 exporter，不自造绑定。
3. **不得**为跑通而关闭或放宽验证（证书链、`CertificateVerify`、pin、目标绑定），也不得自造握手/AEAD。
4. 客户端侧仍要证明“我是谁”：匿名是“没有长期凭据”，入网是“邀请 secret + enrollment claim 私钥”，不是“跳过认证”。

**硬冲突判定**：若该方向无法同时满足（a）Direct 不加外层 TLS、（b）无预置凭据的客户端也能得到服务器认证与 AEAD、（c）现有 PQ 承诺（ML-KEM-768 + ML-DSA-65）不被降级，则必须明确写出**硬冲突**并交回评审，**不得默认退回明文**，也不得悄悄改用非 PQ 套件。

**在 BID-1 关闭前**：class A/B 的运行时路径保持**关闭**（§3.3/§3.4）；文档与 CLI 必须如实写“未接通”，不得写成已满足“Direct 加密”，也不得提供任何明文应用通道。

应用层证明（“客户端如何证明持有某凭据”）留给**后续评审**：`0x03`/`0x04` 结构仍合法、编号保留，但本模式未注册（§4.1）。

---

## 13. 基线代码复用清查

“可复用”指语义与失败关闭性质可直接沿用；“不能直接复用”指必须新建或改造。**行号对应 `8bde51f5` 基线提交，不是工作树**；引用时以函数名/常量名为准。

| # | 现有文件 / 位置 | 现状证据 | 可复用 | 不能直接复用 / 需要的改动 |
|---:|---|---|---|---|
| 1 | `crates/boreas-crypto/src/pq_wg.rs:53-96,855-1200` | `BWG3` 魔数、双向 SPKI 查表、ML-DSA 签名、AES-256-GCM 记录层、HOP/E2E 域分离 | 整个 Hop 加密层；`tls_free=true` 的事实 | 无（不改密码层；扩展属 BID-1） |
| 2 | `pq_wg.rs:1094-1100` | 接受方 `resolve_spki_hash` 查不到即 `UnknownPeer` | “只接已知身份”的失败关闭 | **这就是入网缺口的根因**，不能靠配置绕过 |
| 3 | `crates/boreas-tunnel/src/openssl_inner_tls.rs:59-71,73-155` | 适配器：SPKI→`PeerIdentity`，双向 `PqWgInnerConnector/Acceptor` | 适配器整体 | 无（`InnerTls*` 只是历史接口名） |
| 4 | `crates/boreas-tunnel/src/tls.rs:37-44,132-167,306-324` | `TransportMode{Direct,Ws,Wss}`；生产 `SessionSecurity::PqWg`；`is_tls_free()`；`check_inner_tls` | 传输枚举、策略复核 | 第 46-47 行“certificate chain”注释对 pq_wg 已过期，不可引用 |
| 5 | `crates/boreas-proto/src/lib.rs:21-96` | `PROTO_MAJOR=3`、8 字节 `AppHeader`、`MAX_BODY_LEN=65536`、`ALLOWED_FLAGS=0` | 失败关闭的头部解析风格 | v4 是 16 字节带 magic 的新头；**不得**扩展旧头 |
| 6 | `lib.rs:276-346` | `SecurityMode`/`PeerRole`/`SessionContext`/`ControlType` 注册表 | 枚举 + `TryFrom<u8>` + 未知值拒绝 | v4 需要新帧/错误/流类注册表 |
| 7 | `crates/boreas-proto/src/messages.rs:446-457` | `SessionParams`；注释明确 `connection_instance` 不是秘密/nonce/MAC | “关联值≠认证值”的区分 | `SessionHello/Accept` 语义替换为 HELLO/ACK |
| 8 | `messages.rs:914-934,1862-1868` | `SignedObject`，Ed25519+ML-DSA 双签必需，长度 64 / 3309 | 管理对象签名封装与 AND 规则 | 其上的握手语义不可复用 |
| 9 | `node_directory.rs:15-19,43-57` | `Service`、`Locator`、`Endpoints`、`Envelope`、域分离 `signature_input` | 规范编码（重编码比对）、域分离、时间窗 | `Service` 维度改 `transport`；需 capability/priority；新 type 号 |
| 10 | `node_directory.rs:34-42,65` | `validate_url` 允许 `wss://…?x=1` | `direct://` 数值地址基本校验 | **不能**用于 v4 locator（须拒 query/fragment/userinfo）→ 用 `V4Endpoint` |
| 11 | `crates/boreas-tunnel/src/session.rs:53-121` | `SessionPolicy` + `validate()`：零网络/零世代、MTU 区间、role allow-list | 本地策略的失败关闭形状与检查项清单 | 字段绑定 v3 会话语义；v4 用 `SessionGuard` |
| 12 | `session.rs:126-186` | `authorize_hello`：net_id、source/destination、role、path_role、suite、MTU、capabilities | 检查项集合（§4.4 逐条对应） | 输入换成 HELLO/ACK；`path_role`/`Dir` 在 v4 消失 |
| 13 | `session.rs:38-45,203-396` | 帧缓冲上限、`MAX_PENDING_*`、poison、部分写失败即永久失败、部分帧 30 s | 成帧失败关闭、poison、写游标、deadline 纪律 | 单流假设；v4 需多流 demux，不能直接套 `FrameIo` |
| 14 | `session.rs:687-787` | 首帧必须是 Hello、Accept 必须镜像、认证后解除握手 deadline | “首帧唯一合法”“认证后解除握手超时” | 载荷与状态替换；v4 无 Accept 镜像 |
| 15 | `crates/boreas-tunnel/src/ws.rs:32-68,915-918,1010-1030` | WS 头/帧/消息/分片上限、掩码方向强制、CSPRNG 掩码 | 整个 WS 层 | 无（外层传输不改） |
| 16 | `ws.rs:1254-1262,1501-1564` | `validate_path`；握手 + 静态页/拒绝分类 | 路径校验、握手分派 | 路径是运维选择，不是认证 |
| 17 | `crates/boreas-tunnel/src/http_fallback.rs:1-18` | 预计算不可变静态页、统一拒绝响应 | 统一静态响应 | 不得据此做差异化行为 |
| 18 | `crates/boreas-tunnel/src/runtime.rs:41` | `CONNECTION_BUFFER_BUDGET = 2×(64 KiB+8 KiB)` | 单连接字节预算记账 | 数值需按 §7.6 重算为 288 KiB，且需实测 |
| 19 | `runtime.rs:710-807,1038-1122` | `LinkServer`、Direct/WSS accept、`PublicTransportClient`（先占准入再做外层 TLS、绝对 deadline、重定向、WSS 降级拒绝） | 外层建立骨架、准入顺序、公共对象的只读事务语义（v4 中改为 `PUBLIC` 流） | 单流假设；v4 需在其上叠 `TransportSession`；`PublicTransportClient` 的“无内层握手”形态**不得**复用到 v4 |
| 20 | `runtime.rs:104-128` | `runtime_capabilities`、`HARD_HANDSHAKE_DEADLINE_SUPPORTED`（Windows false） | 能力自述与平台差异 | v4 在 Windows 同样不得声称绝对握手 deadline |
| 21 | `crates/boreas-tunnel/src/endpoint.rs:11-92` | `EndpointTransport{Direct,CdnWss}`、`Endpoint`、`Ingress`；Direct 永不构造外层 TLS | 传输类的显式来源、懒构造 | 单 endpoint 模型；v4 用 `CoreEndpointSet` |
| 22 | `crates/boreas-tunnel/src/stream.rs:39-87,361-491` | `Duplex`、`DeadlineIo` 绝对截止、`enable_progress`/`progress_io`/`wait_progress` | 字节层与单线程非阻塞 I/O 的 seam | 无（§8.1 依赖它） |
| 23 | `crates/boreas-tunnel/src/resource.rs:56-90,112-206` | 全局握手槽、字节信用、`AuthenticatedPeer` 只能由已验证身份构造、RAII 归还 | 准入账本 | 缺匿名池（§7.5） |
| 24 | `crates/boreas-tunnel/src/h2credit.rs:16-23,78-103` | 单向连接窗口 + 每流窗口、`committed ≤ budget`、关闭归还 | 窗口算术与不变量（作为纯账本） | 无每类保留池；无 `WINDOW_UPDATE` 编码；需包一层分类池 |
| 25 | `crates/boreas-tunnel/src/scheduler.rs:9-15,53-60,287-330` | DRR + 队列年龄丢弃 + `ClassBudget::admit_control` | BUSINESS 流间调度与控制准入模型 | **未接入运行时**；不能当连接调度器；需补控制优先层 |
| 26 | `crates/boreas-tunnel/src/memledger.rs:34-63,109-124` | 三类计数器、字节桶与计数桶分离 | 单位纪律与“不是进程上限” | 无“连接窗口”桶；不测 RSS |
| 27 | `crates/boreas-tunnel/src/circuit.rs:291,356` / `relay.rs:101,546` | 电路 reset、`CircuitState`、`Direction` | RST 的“立即中止且不可复用”参照 | 电路 ≠ 流；FIN/窗口不在这里 |
| 28 | `crates/boreas-tunnel/src/error.rs:22-136` | `SessionReject`/`CircuitReject`/`TunnelError`，只带静态原因 | 失败关闭的错误分类风格 | 无线上编码；v4 需 §6.4 数值注册表 |
| 29 | `crates/boreas-tunnel/src/socket_cancellation.rs:22-62` | latch 取消、shutdown 最新 socket、取消后拒绝新 socket | 硬取消整体 | 无 |
| 30 | `crates/boreas-tunnel/src/ws_endpoint.rs:11-13,63-107,313-415` | `WsUrl` 解析、同源重定向、`MAX_WS_REDIRECTS=5` | WSS URL 与重定向策略 | 允许 query；`V4Endpoint` 更严格 |
| 31 | `crates/boreas-tunnel/src/failover.rs:285,822-857` | `select_path`、`dial_role`、`reverse_dial_allowed` | 端点选择与 Core–Core 反向拨号决策 | 输入改 `CoreEndpointSet`；决策≠授权；**不是** Core→Edge |
| 32 | `node_runtime/ingress.rs:24-48` | `ConnectionGuard::is_current()`、`IngressHandler`、cancel-all-before-join | epoch 守卫与关闭顺序 | 连接级；v4 需连接+流两级 |
| 33 | `node_runtime/identity.rs:50-86` | `LiveIdentities`、`IdentityEpoch`（capture/current） | 世代捕获与失效判定 | 无 |
| 34 | `node_runtime/attachment.rs:37-124` | 旧 `PendingAttachment`/`AttachmentOwner`/`core_handler`，联签 + 先落盘再返回 | **仅**“durable 先于返回”的顺序 | `[缺口]` v4 接入对象**不能**等同旧 `AttachmentLease`；schema 归生命周期契约 |
| 35 | `node_runtime/attachment/prelude.rs:1-57` | 独立连接的 Edge 公钥身份提交，MAGIC `BR-EDGE-ID`，回执明确“不是认证” | “匿名前置阶段独立、不可升级”的样板 | v4 归入 class A/B；不得让它升级 |
| 36 | `node_runtime/control_wire.rs:6-49,91-97` | 12 字节 `BOREAS3\0` 记录头、`Operation`、`ObjectKind`、Recovery 白名单 | 对象种类与 Recovery 白名单 | 记录头与流模型不兼容；对象载荷可作流内载荷 |
| 37 | `node_runtime/bootstrap.rs:13-16,125` | 独立 MAGIC `BOREASBOOTSTRAP\x01`、`MAX_RESPONSE_BYTES` | 响应上限与 bundle 结构 | 独立协议/端口 → 必须变 `PUBLIC` 流（§11.3） |
| 38 | `node_runtime/recovery/{server,sync}.rs` | 独立端口、3 s 超时、只允许 Status 落盘、locator 不授予信任 | “收到 roots 不替换 pin” | 同上，必须变 `PUBLIC` 流 |
| 39 | `node_runtime/dispatch.rs:21-23,41-100` | `Generation` fencing、epoch 变化丢弃不迁移 | 队列 fencing 语义 | 无 |
| 40 | `node_runtime/business_wire.rs:7-22` | `Open`/`ReceiveReady` 请求-响应封装 | BUSINESS 流内首请求/确认载荷 | 外层 `Fragment` 封装换成 v4 帧 |
| 41 | `node_runtime/catalog.rs:13-17,37-65` | 私有状态目录、`O_NOFOLLOW`、属主/权限检查 | 本地状态落盘检查项 | 无 |
| 42 | `crates/boreas-cli/src/node_v3.rs:118-144` | 按 `ListenerKind` 分六类建监听 | 各服务 handler 接线方式 | **这是要删除的形状**；v4 只允许两个监听类 |
| 43 | `crates/boreas-cli/src/config/v3.rs:20-23,75-77` | `Transport{Direct,CdnWss}`、`ListenerKind` 六值、`wss-fallback` 仅限 Business | 传输枚举 | `kind` 取消；`wss_fallback` 语义重定义 |
| 44 | `crates/boreas-tunnel/src/lib.rs:20-35,93-110` | crate 自述“blocking / thread-per-connection / 无 HTTP/2 / 无 h2 流控” | 自述边界与导出组织 | 无 |

---

## 14. Phase B 落地顺序

先纯编解码（可无网络单测），再接传输，再接复用，最后接握手与 CLI。v4 代码与 v3 代码编译期共存，直到 Phase C 删除旧路径。

| 步 | 新增/修改 | 依赖 | 完成判据（可静态审查） |
|---|---|---|---|
| **B0** | 无代码 | — | BID-1 给出首选方向并完成独立评审，或明确本阶段只做 class C（本文默认后者：A/B 运行时关闭） |
| **B1a** | `crates/boreas-proto/src/v4.rs`、`next/frame.rs`、`next/frame/tests.rs`（由 `next-frame-codec` 负责） | 无 | **单一** magic `BNX\x01`；16 字节头；13 个类型号全部结构合法（含 `AUTH` 1..=4096、`AUTH_RESULT` 1..=256）；`STREAM_OPEN` 1..=8192；`STREAM_DATA` 1..=16384（空载荷非法）；定长类型区间 4/0/2/14/8/8；不推断奇偶、不解析载荷、不查状态；切分/合并/超长/未知类型/非零 flags 负例 |
| **B1b** | `crates/boreas-proto/src/v4/handshake.rs` | B1a | `HELLO`/`HELLO_ACK` 的确定性 CBOR 精确布局、字段上限、规范重编码比对；本阶段单独排期 |
| **B1c** | `crates/boreas-proto/src/v4/fixed.rs`（由 `next-frame-codec` 负责） | B1a | §5.3 中**与状态无关**的定长载荷：`STREAM_WINDOW`/`CONN_WINDOW` 4（增量 `1..=0x7FFF_FFFF`）、`STREAM_FIN` 0、`STREAM_RST` 2（码为裸 `u16`）、`GOAWAY` 14（`last_stream_id 0..=0x7FFF_FFFF`）、`PING`/`PONG` 8（不透明）。不做码表合法性、不做累计窗口、不做 `PONG` 回显校验 |
| **B1d** | `crates/boreas-proto/src/v4/open.rs`（名称待定，后续排期） | B1c | `STREAM_OPEN` 恰好 56：`reserved == 0` 为结构校验；`class` 按 §5.3 的分工表当**不透明 `u8`**，取值合法性留给会话层 |
| **B2** | `crates/boreas-tunnel/src/v4_transport.rs` | B1a | `TransportSession` 只能由 Direct 或 WSS 两条既有路径产生；类型上无法构造“未认证的 TransportSession”；复用 `DeadlineIo`；内层通道类型由配置显式选择，**无嗅探 preflight**、无明文分支 |
| **B3** | `v4_credit.rs`、`v4_stream.rs` | B1a | `R + G == W` 断言；窗口余额增减与“消费后归还”；保留池不被 BUSINESS 侵占；REVOKE 仍受流数与队列上限 |
| **B4** | `next_mux.rs` | B2,B3 | 单 I/O 线程 + 有界队列；轮次预算而非 `read()` 分片；控制优先；FIN/RST/GOAWAY 与 §6.3 竞态；无忙等 |
| **B5** | `next_handshake.rs`、`next_guard.rs` | B2,B4 | `HELLO` 十项比对；三种 class 判定（A/B 运行时关闭）；Core–Core 无 ATTACH；epoch 失效五步；取消顺序 |
| **B6** | `v4_endpoint.rs`（负责人）、`v4_endpoint_set.rs` | B1a | 严格 locator 解析；`CoreEndpointSet` 十一项验证；失败整份作废 |
| **B7** | `crates/boreas-cli/src/node_v4.rs`、`config/v4.rs` | B5,B6 | 两个监听类即可启动；一个只用于自检的 echo 流类；**不迁移任何业务服务**；不做伪启动 |
| **B8** | `.github/workflows/next-mux.yml` | B1–B7 | §15 正反例全部有对应 job；产物含候选 SHA |

约束：

- B1a 必须能在**无** `openssl-inner-tls` feature 下编译与测试，从而进入默认 workspace CI。
- B2 起需要真实 BWG3，只能在带 feature 的 job 中验证；不得因此把接口设计成“只在 Linux 存在”。
- B7 在 Phase B 结束前不得成为默认入口，也不得在 `boreas <config>` 中回退到 v3 运行时。

---

## 15. CI 正反例

本契约不在本地编译；**CI 是唯一编译与运行证据**。

### 15.1 正例

| # | 用例 | 断言 |
|---:|---|---|
| P1 | Direct 与 WSS 各跑完整 `BWG3→HELLO→ATTACH→CONTROL→BUSINESS` | 两条路径的流事件序列逐项相同（除外层握手） |
| P2 | 仅 Direct、仅 WSS、双监听 | 均完成同一套流程；端口审计无第三入口 |
| P3 | BUSINESS 占满通用池 | CONTROL/ATTACH/ADDRESS p99 ≤ 预算；REVOKE 在保留池内成功出帧 |
| P4 | 单流零窗口 | 该流停滞，其他流继续；归还后恢复 |
| P5 | 慢读者 | 触发背压不丢字节；连接内存不超 §7.6 |
| P6 | 静态与 DHCP 客户端 | 认证/ATTACH/错误分类相同，仅地址分支不同 |
| P7 | Core–Core | 不开 ATTACH 即可 CONTROL/REVOKE；不出现 ADDRESS/ATTACH；`BUSINESS` 只在专属 Core 中继授权下出现 |
| P8 | Edge 发起反向连接 | Core 用偶数 ID 开 `BUSINESS` 数据接入与经授权的 `CONTROL`/`ATTACH` 通知；**不得**开 `REVOKE`；Edge 无入站监听 |
| P9 | 撤销 | BUSINESS 立即 RST；新 ATTACH 被拒；输出 p50/p99/max |
| P10 | GOAWAY 后重连 | `id > last` 在别处重开成功；无 worker/配额泄漏 |
| P11 | 并发 RST/FIN 交叉 | 双方同时 RST、FIN 交叉均不报错，最终都到 CLOSED |
| P12 | v4 对 v3、v3 对 v4 | 双向在首帧被拒；v3 侧报 `BadVersion` |

### 15.2 反例

| # | 用例 | 期望 |
|---:|---|---|
| N1 | BWG3 之后首帧为 v3 `AppHeader`（首字节 `0x03`） | `GOAWAY(UNSUPPORTED_VERSION)` |
| N2 | magic 正确、`version=2` | `GOAWAY(UNSUPPORTED_VERSION)` |
| N3 | `flags != 0` | `GOAWAY(PROTOCOL_ERROR)` |
| N4 | 未知 `frame_type` | `GOAWAY(PROTOCOL_ERROR)` |
| N5 | 定长类型 `length` 不符 | `GOAWAY(FRAME_SIZE_ERROR)`，不分配载荷 |
| N6 | `length > 16384` | `GOAWAY(FRAME_SIZE_ERROR)` |
| N7 | 发送 `AUTH`/`AUTH_RESULT` | `GOAWAY(PROTOCOL_ERROR)` |
| N8 | `stream_id=0` 上的 `DATA` | `GOAWAY(PROTOCOL_ERROR)` |
| N9 | 客户端发起偶数 ID | `GOAWAY(PROTOCOL_ERROR)` |
| N10 | 复用已关闭流 ID | `GOAWAY(PROTOCOL_ERROR)` |
| N11 | 未开流上的 `DATA`/`WINDOW` | `GOAWAY(PROTOCOL_ERROR)` |
| N12 | 已 RESET/CLOSED 流上的重复 `RST`/`FIN` | 静默忽略（**不是**错误） |
| N13 | `WINDOW` 增量 0 或超额（超初始值） | `GOAWAY(PROTOCOL_ERROR)` |
| N14 | 超出流窗口 1 字节 | `RST(FLOW_CONTROL_ERROR)`，连接不受影响 |
| N15 | 超出连接窗口 | `GOAWAY(FLOW_CONTROL_ERROR)` |
| N16 | 未知 stream class | `RST(UNSUPPORTED_CLASS)`，连接继续 |
| N17 | class A 请求 `BUSINESS`/`ATTACH`/`ENROLL` | `RST(NOT_AUTHORIZED)` |
| N18 | class B 请求读私有目录或开 `ATTACH` | `RST(NOT_AUTHORIZED)`；事务类失败统一 `ENROLL_REJECTED` |
| N19 | `mode` 与已认证 role 不一致 | `GOAWAY(POLICY_REJECTED)` |
| N20 | epoch 过期后继续发 `DATA` | `RST(EPOCH_CHANGED)` |
| N21 | >256 次 `STREAM_OPEN`/s | `GOAWAY(ENHANCE_YOUR_CALM)`，不 OOM |
| N22 | `CoreEndpointSet` 序列回退 | 整份作废，保留上一份 |
| N23 | locator 带 query/fragment/userinfo | 整份作废 |
| N24 | locator 未知 capability 位 | 整份作废 |
| N25 | `REVOKE` 乱序 / 重复 / 同序号不同 TBS | 乱序的**首次有效事件**必须按生命周期契约持久接受并执行；重复事件可重传已有 ACK，不得丢弃；只有同一 namespace/seq 的不同 TBS 才判冲突并冻结 |
| N26 | 入网失败的各种原因 | 对外统一 `ENROLL_REJECTED`，无差异 |
| N27 | 未在 Core 已知身份集合里的设备/组尝试 BWG3 | `UnknownPeer`，连接关闭；**不得**回退明文或 TOFU |
| N28 | 在 Edge 会话上尝试开 `REVOKE`（含反向连接） | `RST(NOT_AUTHORIZED)` |
| N29 | Core–Core 在无专属中继授权时开 `BUSINESS` | `RST(NOT_AUTHORIZED)` |

### 15.3 证据要求

- 每个 job 上传：候选 SHA、配置、测试摘要、延迟分布（P3/P9）、内存峰值（P5）。
- `skipped`、取消、与候选无关的旧运行**不算通过**（沿用 [实施记录](../engineering/boreas-next-implementation.zh-CN.md) 第 25 行）。
- 单元测试全绿不得替代真实双节点验收。

---

## 16. 未决事项

| # | 事项 | 影响 | 需要的决定 |
|---:|---|---|---|
| **BID-1** | 入网/匿名的内层通道（§12.2） | class A/B 能否建立；决定其服务器认证与 AEAD | 首选方向：评估现有 OpenSSL TLS 1.3 作为共同内层通道，Core 凭据经 NetworkRoot pin 验证并绑定内层公钥/网络/目标；须先确认 exporter 与 PQ 策略；若与现有承诺冲突则写明硬冲突，**不得默认明文**。关闭前 A/B 运行时保持未接通 |
| **BID-2** | `channel_binding` 无来源（§4.6） | 依赖绑定的场景无法接通 | 由 BID-1 提供 exporter 或暴露 BWG3 transcript；在此之前保持“未接通”，不得用双方 nonce + 各自本地 secret 拼绑定 |
| **D-AUTH** | 本阶段不定义 `AUTH` 签名，`0x03/0x04` 结构合法但未注册 | 应用层证明留给后续评审 | 负责人确认 §4.1 的推理成立；后续评审再决定是否启用 |
| D1 | Direct 不加**外层** TLS（§2.3） | 已按事实确定 | 内层通道类型仍可能由 BID-1 调整（例如改为内层 TLS 1.3），那是内层而非外层，不改变本条 |
| D2 | `resource.rs` 无匿名池 | 匿名洪泛可能挤占认证槽 | Phase B 内新增 `anonymous_global`/`anonymous_bytes_global` |
| D3 | `validate_url` 接受 query | 不能用于 v4 locator | 采用 `V4Endpoint`，不改旧函数（保 v3 向量） |
| D4 | `Endpoints` 的 `Service` 维度与 8 上限 | 原地改会破坏候选向量 | 新建 `CoreEndpointSet` 类型 |
| D5 | 每连接 288 KiB ≈ 现状 144 KiB 的 2.05 倍 | 资源门槛无实测 | Phase B 末补真实 RSS/PSS；之前不得声称满足 |
| D8 | 默认窗口在 200 ms 下只有个位数 Mbit/s，与 500 Mbps 档差约两个数量级（§7.7） | 默认值不能当性能档；放大窗口与内存预算直接冲突（约 43×） | 必须做窗口量测后由资源与性能门槛共同裁定；本文不擅自放大 |
| D6 | bootstrap/recovery 独立端口与“两入口”冲突 | Phase C 必须合并为 `PUBLIC` 流 | 契约已定目标；Phase B 禁止新增端口 |
| D7 | Windows 无绝对握手 deadline | 平台差异 | 与 v3 同样的诚实声明 |

---

## 17. 与提案条款的对应

| 提案 | 本文落点 |
|---|---|
| §3 总体架构、五者不可替代 | §1 |
| §3.1 数据面职责分离 | §7.1、§8.1 |
| §3.2 逻辑模块 | §14 |
| §4.1 两个端口 | §3、§11.3、D6 |
| §4.2 外层建立顺序 | §2.3、§4 |
| §4.3 TransportHello 最小语义 | §4.2、§4.4 |
| §4.4 全部 Stream 类型 | §6.1 |
| §4.5 帧与背压 | §5、§7、§8 |
| §4.6 每条消息的绑定 | §6.2、§10 |
| §5 路径 | §11.2（路径是运维选择，不是认证） |
| §11 冷启动与恢复 | §3.4、§4.5、§11.3 |
| §12 签名目录与 endpoint | §11 |
| §14 不变量 | §1、§3.3、§7.2、§9、§10 |
| §15 Phase A/B | 全文、§14 |
| §16.1 / §16.4A / §16.6 | §15 |

## 18. 明确不在本契约内

- 邀请事务、CSR/PoP、次数与幂等交付（Phase F；本文只固定 class B 的三条线协议约束）。
- 地址分配、租约、回收、冲突（Phase D）。
- 系统路由与网络 helper（Phase E）。
- 配置 schema、单文件/目录合并、`boreas <config>` 语义（配置与迁移契约）。
- v4 接入对象的 schema 与生命周期（接入生命周期契约）。
- 撤销账本的持久格式与 Core–Core ACK 状态机（`revocations-v1.md`、`authority-revocation-v1.md` 已有候选；本文只定义 `REVOKE` 流的承载与优先级）。
- WSS 路径的具体取值：由部署时生成、可轮换、可由运维在签名目录中发布；路径不是认证因子。
