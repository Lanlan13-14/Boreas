# Boreas v4 自包含配置契约（Phase A）

状态：**配置契约，启动与运行时接线分阶段实施。** 基线 `8bde51f5`（GitHub main）。
实现和验证进度见 [实施记录](engineering/boreas-next-implementation.zh-CN.md)。以下示例
是结构示意；占位符（如 `"<core-private-credential>"`）不是任何密钥或密码编码格式。

---

## 0. 一句话契约

> 普通节点只有一个部署制品与一个入口：`boreas <config>`，`<config>` 是单个
> `version = 4` 的 TOML 文件（Core 可选同名目录分片视图）。传输只由 `endpoint` /
> `[[listen]].transport` 决定，Edge 的动态与静态地址只差一行 `address`，Core 只有
> “仅 Direct / 仅 WSS / 双入口”三种严格形态。版本永不被猜测，字段永不被覆盖，
> 秘密永不进入诊断输出，结构校验永不被表述为业务就绪。

# 0.1 与既有实现的关系（不制造兼容层）

下表描述当前源码中的入口处理与退役状态，不构成运行支持承诺。v4 目标入口是 `boreas <path>`（见末行），但 **v4-only 未完成**：下表所列旧入口仍在二进制中接线、未删除，仅在帮助/文档中标为 deprecated legacy；不得据此声称旧代码已删。删除它们需先完成 v4 单入口的 Core/Edge 真实通信验收，且 `daemon.rs` 仍消费 `node::OuterTransport`，不得先删。分支名 `work/boreas-next` 保持不变，不是入口名。

| 既有入口 | 处理状态 |
|---|---|
| `boreas node run --config <path>`（`node_v3::run`） | deprecated legacy：仍由 `main::run_with_columns` → `node::run` 接线；调用即进入 v3 长运行节点，与 v4 单入口互不连通 |
| `boreas config-check <path>` / `config-migrate <path>` | deprecated legacy：仅离线结构工具；`config-check` 只校验原生 v4（`version = 4`，拒绝 v1/v2/v3），`config-migrate` 只读 v1/v2 并打印 v2；不启动 daemon |
| `boreas config legacy-review` / `legacy-candidate` | 已从 v4 CLI 退役；返回 `E_LEGACY_PARSER_UNAVAILABLE`，不读取旧源 |
| `boreas config legacy-verify` | 仅校验管理员另行签发的 v4 候选，不解析或导入旧配置 |
| `boreas node serve` / `node connect` | deprecated legacy：仍由 `node::run` 接线；帮助文本已改为明确非 v4 入口 |
| `boreas daemon serve|connect` | deprecated legacy：仍由 `daemon::run_daemon_command` 接线；v4 替代路径完整验收前不得删除唯一可用通信载体 |
| `boreas pki v3-prepare` | deprecated legacy：仍由 `pki_cmd` → `pki_v3::prepare` 接线，仅供旧 v3 材料组装 |
| `boreas <path>` | v4 目标入口（native v4，`version = 4`）；v4-only 未完成，生产功能仍受 runtime prerequisite 与 `docs/engineering/gates.json` 门禁限制 |

硬规则：**不存在 v4 ↔ v3 适配器。** 禁止 `impl From<v4::Config> for config::v3::NodeConfig`、禁止“v4 解析失败回退 v3”、禁止按文件名推断版本、禁止在 v3 加载器里追加 `Some(4)`。v4 只产出自己的 `RuntimePlan`；旧 CLI 退役是运行时路径替换，不是并行入口清理的表面工程。

---

## 1. 入口契约：`boreas <path>`

### 1.1 分派顺序

1. `boreas-easy` / `boreas console` 的 argv[0] 别名行为完全不变（`main::is_easy_entrypoint`）。
2. 提取全局 `--lang`（`main::extract_lang_flag`），其余参数按序判定。
3. 第一个参数是**保留字** ⇒ 走既有子命令，行为不变。
4. 否则若参数个数为 1 且满足 §1.2 路径形状 ⇒ 新入口。
5. 否则未知命令（exit 2），**不做任何 `stat`/`open`**。

保留字（精确、大小写敏感，新增必须登记）：`doctor`、`self-check`、`status`、`menu`、
`console`、`update-check`、`update`、`confirm`、`config-check`、`config-migrate`、
`config-save-candidate`、`node`、`pki`、`daemon`、`ctl`、`config`、`help`、`--help`、
`-h`、`--version`。

保留字优先于文件系统：工作目录里有名为 `status` 的文件时，`boreas status` 仍是子命令，
要启动它必须写 `./status` 或绝对路径。

### 1.2 路径形状（纯语法，先于 I/O）

满足任一即视为路径：绝对路径（Unix `/…`；Windows `X:\…` / `X:/…`，盘符后必须紧跟分隔符）、
含 `/` 或 `\`、以 `./` `../` `.\` `..\` 开头、以精确小写 `.toml` 结尾（`EDGE.TOML` 不算）。

一律拒绝 `E_ENTRY_PATH_AMBIGUOUS`：空串、`.`、`..`、`C:`、`\\server\share`、`\\?\`、
`\\.\`、含 NUL 或 ASCII 控制字符、含非盘符位置的 `:`（Windows 备用数据流）。

不做：`~` 展开、`$VAR`/`%VAR%` 展开、`PATH` 搜索、cwd 隐式查找、通配符展开、从 argv[0]
推导配置位置、`--config` 形式的第二入口。

### 1.3 形态由**已打开的句柄**决定

Linux：逐级校验父目录后，最后一级用 `openat(…, O_PATH|O_NOFOLLOW|O_CLOEXEC)` 获取句柄，
再用 `fstat` 判定形态，不预先打开设备/FIFO，也不用 `is_dir()`。验证通过后从已持有的
句柄取得可读描述符，不按调用者原路径重新寻找文件。

Windows：路径型读取见 §7.3（默认拒绝）；不推断 ACL。

单文件 = `version = 4` 完整文档；目录 = 分片视图，**只在 Core 上合法**
（`E_DIR_EDGE_SINGLE_FILE`：Edge 的唯一部署制品是一个自包含文件）。

### 1.4 版本矩阵：双向都不隐式误认

| 输入 | 结果 |
|---|---|
| `boreas edge.toml`（v4） | 新入口 |
| `boreas /etc/boreas/core/`（v4 目录，Core） | 新入口，合并 |
| `boreas x.toml` 缺 `version` | `E_VERSION_MISSING` |
| `boreas x.toml`（`version = "4"` / `4.0`） | `E_VERSION_NOT_INTEGER`（只接受 TOML 整数） |
| `boreas x.toml`（`version = 1/2/3`） | `E_VERSION_LEGACY`；需使用原生 v4 配置，不转换旧文档 |
| `boreas x.toml`（`5` 等） | `E_VERSION_UNSUPPORTED` |
| `boreas config-check v4.toml` | 拒绝，提示改 `boreas config check` |
| `boreas config check v3.toml` | `E_VERSION_LEGACY` |
| `boreas node run --config v4.toml` | 拒绝（不得新增 v4 分支） |
| `boreas config-migrate v4.toml` | 拒绝（源必须是 v1/v2） |
| `boreas config check v4.toml --config x` | `E_ENTRY_EXTRA_ARGUMENT` |

启动入口出现任何额外参数（`--transport`、`--host`、`--port`、`--socket`、`--material-dir`、
`--state-dir`、`--check`）都是 exit 2 的拒绝，不是被忽略——这就是“不制造六端口兼容层”
在 CLI 层的落实。

### 1.5 退出码与零副作用

| 码 | 含义 | 副作用 |
|---|---|---|
| 0 | 干净退出（含 SIGINT/SIGTERM 正常收尾） | 只清理自己创建的资源 |
| 2 | 命令行或配置被拒绝 | 没有任何副作用：不建状态目录、不开 socket、不 bind、不建 TUN、不装路由、不写候选 |
| 1 | 进入运行时后失败 | 由运行时契约负责清理 |

配置阶段失败一律 2；stderr 一行，stdout 空（`config` 子命令除外，见 §9）。

---

## 2. Edge：最小动态 / 静态，可选本机路由意图

### 2.1 最小形态

```toml
version = 4
endpoint = "direct://203.0.113.10:7443"

[credential]
private = "<opaque-secret>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<opaque-public-pin>"
policy = "<opaque-public-policy>"
```

静态 Edge 的唯一功能差异是增加一行 `address = "10.20.1.8/32"`；使用默认保活时，把
`endpoint` 换成 `wss://core.example.com/<path>` 就能切换成 WSS，其余不变。
**没有 `transport` 字段**（出现即 `E_UNKNOWN_FIELD`，提示传输由 scheme 决定）。

### 2.2 Edge 字段

| 字段 | 类型 | 必选 | 规则 |
|---|---|---|---|
| `version` | 整数 | 是 | 精确 `4` |
| `endpoint` | 字符串 | 是 | 只能 `V4Endpoint`（§4），ASCII ≤ 1024 B（与会话契约一致） |
| `address` | 字符串 | 否 | 规范 `a.b.c.d/32`，主机位为零，IPv4 单地址；出现即静态，缺省即动态 |
| `instance` | 字符串 | 否 | `[a-z0-9][a-z0-9-]{0,31}`，默认 `default`；**非网络语义**，只用于同机多实例的状态目录隔离（共享组必需时才写），普通 Edge 不必配置 |
| `direct-ping-interval-seconds` | 整数 | 否 | Direct Edge 主动向 Core 发送 Ping 的间隔，`1..=86400`，默认 `120`；WSS Edge 显式设置 ⇒ `E_DIRECT_KEEPALIVE_SCOPE` |
| `wss-ping-interval-seconds` | 整数 | 否 | WSS Edge 主动向 Core 发送 Ping 的间隔，`1..=86400`，默认 `120`；Direct Edge 显式设置 ⇒ `E_WS_KEEPALIVE_SCOPE` |
| `[credential].private` | 字符串 | 是 | 私有凭据（也许是私钥），≤ 32 KiB；§3.3 |
| `[trust].network` | 字符串 | 是 | 32 个**小写**十六进制（16 字节）；大写即 `E_CANONICAL_FORM` |
| `[trust].root-pin` | 字符串 | 是 | 单行、≤ 512 B；公共值 |
| `[trust].policy` | 字符串 | 是 | ≤ 32 KiB，可多行；公共签名对象，`check` 只验边界不验签名 |

当前原生实现的命名身份材料另要求 `[hop]` 中包含 `edge-hop`、
`edge-hop-ed25519`、`edge-hop-mldsa65`：根双签声明必须绑定本机
`[credential].certificate` 的公钥和设备身份；有效期参与会话期限计算。
这只是材料验证，不表示撤销对账或节点数据面已经就绪。

### 2.3 可选 `[routing]` 本机意图（Edge 也有）

```toml
[routing]
accept-overlay = true          # 默认 false
accept = ["192.168.10.0/24"]   # 默认空：不接受覆盖网之外的任何远端网段
```

| 字段 | 类型 | 必选 | 规则 |
|---|---|---|---|
| `accept-overlay` | 布尔 | 否 | 默认 `false`；`true` 才自动安装覆盖网段路由 |
| `accept` | 字符串数组 | 否 | ≤ 64 项，规范 IPv4 CIDR（前缀 8..=32、主机位为零、非 `0.0.0.0/0`、非 multicast/reserved） |
| `advertise` | 字符串数组 | 否 | ≤ 64 项，规则同上；**导出本身不是授权**，实际可发布前缀 = 本机意图 ∩ 签名策略 ∩ 对端有效 RouteGrant |
| `allow-default` | 布尔 | 否 | 默认 `false`；**`true` 一律拒绝**（`E_DEFAULT_ROUTE_UNSUPPORTED`）：默认路由与管理网段变更可能切断 SSH，本版不提供该开关 |

**缺省绝不等于“接受全部”。** 不写 `[routing]` 时 `accept` 为空、`accept-overlay` 为
`false`：只允许显式声明的覆盖网意图，任何额外远端网段必须逐条写进 `accept`，且仍要过
策略与 `RouteGrant`。Core 与 Edge 共用此表的语义。

Edge 禁止 `[node]`、`[[listen]]`、`[addressing]`、`[enrollment]`、`[limits]`
（`E_ROLE_SECTION_FORBIDDEN`），以及 `materials`、`state-dir`、`bootstrap`、`selection`、
`recovery`、`neighbors`、`[tun]`、`[dns]`、`listen.kind`（`E_UNKNOWN_FIELD`）。

### 2.4 可选 Direct / WSS 周期保活

把 `direct-ping-interval-seconds = 60` 或 `wss-ping-interval-seconds = 30` 写在第一个表（如 `[credential]` 或 `[node]`）之前。每台节点对每种传输最多一个本地值，不从对端读取，不协商，也没有按监听器或对端覆盖：

- Core 只在已认证的 Core–Core 会话中按当前传输对应的本地值主动发 Ping，不论本端是拨号方还是监听方。
- Edge 按自己所用传输的值向 Core 主动发 Ping；Core 在 Edge–Core 会话中只响应 Pong，不主动发 Ping。Edge 的另一种传输字段不适用，显式设置会报错。
- Direct 在已认证的加密会话内发 Boreas `PING`/`PONG`，WSS 使用 WebSocket 控制帧，不在同一连接叠加两套探测。Core 可以同时配置两项，即使当前只监听一种传输，它也可主动拨号另一种传输。

适用字段省略时为 `120` 秒；`0`、负数或大于 `86400` ⇒ `E_RANGE`，非整数 ⇒ `E_TYPE_MISMATCH`。不接受旧字段、CLI 参数或环境变量作为替代。启动时读取，修改后需重启。

发送方按本地单调时钟调度，业务与 Pong 不重置周期；遇到背压跳过错过的周期，不突发补发。最多等待一个 Pong；Ping 完整写出并刷新后启动固定的 30 秒配对等待。没有收到对端主动 Ping 不是超时条件，配置较长的间隔不会被对端的较短间隔覆盖。断开销毁计时与未完成 Ping，重连通过身份校验后重新计时。保活不是 TCP keepalive，也不续期任何授权或地址租约。若经过反向代理，发送间隔宜短于该代理自己的空闲断开时间。

---

## 3. Core：严格单/双入口与内联凭据/信任

> 与《Boreas v4 架构改进方案》（`Boreas-Next-Architecture-Proposal.zh-CN.md`）冲突时以提案为准。提案 §2.2、§4.1、§16.1、§18：
> 一台 Core 最多两个监听入口，每个 socket 只承担一种传输；可以只开 Direct、只开
> WSS，或两者同时开在**不同** socket 上。禁止在同一 TCP 端口嗅探 Direct 与 TLS/WSS。
> 运行时 `gate` 接受 1 或 2 个 listener，并再次拒绝同传输重复与同一 socket。
> 同一 socket 的判定与 schema 的 bind overlap 是同一个分类器：IPv4-mapped
> （`::ffff:a.b.c.d`）视作对应 IPv4；`0.0.0.0`、`[::]` 与 `::ffff:0.0.0.0` 都是
> 未指定地址，同端口任一端未指定即拒绝。不同的已指定地址即使同端口也是两个 socket。
> 每个 WSS 入口使用自己声明的证书与私钥，不与另一个入口共用 acceptor。
> Direct 与 WSS 进入同一个 named acceptor、HELLO、ATTACH 与业务路径，class 不按入口删减。
> 任一已启用入口都必须承载全部 stream class（提案 §0.2、§4.4、§16.1）；
> 只开一个入口时不得缺能力，开两个入口时能力相同，不按服务再拆端口。

### 3.1 形态

```toml
version = 4

[node]
role = "core"
private = "<opaque-secret>"
root-grant = "<signed-scoped-core-operational-grant>"     # 签名授权，不是私钥
revocation-grant = "<signed-edge-access-revoker-grant>"   # 必需：每个 Core 都必须能撤销任意 Edge
enrollment-grant = "<signed-enrollment-grant>"            # enabled = true 时必需

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<opaque-public-pin>"
policy = "<opaque-public-policy>"

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"

[[listen]]
transport = "wss"
address = "0.0.0.0:443"
advertise = "wss://core.example.com/"     # 显式根路径合法
certificate-chain = '''<public-wss-certificate-chain>'''
private-key = '''<opaque-secret>'''

[addressing]
dynamic = true
pool = ["10.20.128.0/17"]
static = ["10.20.1.8/32=edge-example"]

[routing]
accept-overlay = true
allow-default = false

[enrollment]
enabled = true
```

Core 的公开撤销控制证据也内联在同一份 `[core.control]` 表中：只存已签名的 manifest、
授权/grant、status、每个成员（含本机）的 peer identity/endpoints 与其 root 签名 Core-hop
密钥绑定声明、fence 提交指针，不存签名私钥、不引入第二个 `control.toml`。schema 只做闭合
字段、大小上限与表形状检查；解析器（`material::control_evidence`）只做结构解析（固定长度、
签名形状、键空间闭合、`peers` 与 `peer-hops` 一一对应），不验签、不产出任何已验证密钥；
签名、成员/授权绑定、hop 与 TLS 对端 SPKI 的绑定、status 新鲜度和持久 fence 仍由运行时
verifier 在 root 验证与真实 TLS 之后完成，解析成功不等于撤销已对账或 Core 已 ready。

当前离线撤销信任契约（2026-12-15，实现基线以 `v4_current_authority.rs`、
`v4_revocation_event.rs`、`v4_revoke_grant.rs`、`v4_revocation_runtime.rs`
与 `config/v4/revocation_runtime.rs` 实际实现为准）：
`[core.control]` 10 个顶层字段与 §6.2 数组配对说明**保持不变**（`grants` /
`revokers` / `key-bindings` 按同一数组下标配对，`peers` / `peer-hops` 另按
同一数组下标配对，两组之间无位置对应），但运行时对离线撤销的签名检查
严格大于解析器：`verify_manifest` + `prepare_material` 依次校验
manifest 的 NetworkRoot 双签、net/root/policy/有效期，membership 与 manifest
条目一一对应，operational grant 与 manifest 条目 `grant_digest` 的
`authority_digest` 精确相等，`verify_offline_current_revoker_grant` 以
`RootSignedCoreHop`（root 双签 Core-hop 声明，属签名**声明**而非观测到的
TLS 对端密钥）校验离线 revoker grant，`verify_offline_key_binding` 再
独立校验 KeyBinding 的 root 双签、SPKI 哈希与 grant/hop/policy 窗口交集。
`OfflineManifestEntry` 需同时携带 operational grant + 离线 grant +
binding：`OfflineGrantIndex::bind` 要求每条目必须有已验证的
`VerifiedIssuerAuthorization`（operational grant，`grant_digest` 精确
匹配）、`VerifiedOfflineRevokerGrant`（离线 grant，net/root/policy、
generation、epoch 与条目一致）与 `VerifiedOfflineRevokerBinding`
（binding，`key_id` 与 `authority_digest` 与条目精确匹配），并独立
维护 `(epoch, grant_digest)` 的 `offline_floor` 跨移除单调、拒绝
同 epoch 不同 digest 的等价签名。`OfflineGrantIndex` 与
`OfflineRevokerMetadata` **仅为离线元数据**：不能替代
`VerifiedRevokerKeys`/TLS 会话、HELLO 身份、event/ACK 授权，不能满足
`AuthorityView::open` 的 session 完备性检查，也不能转换为
`Namespace` 或驱动 `Runtime::apply`/`import`；会话层撤销仍须由
`AuthorityView`（session `VerifiedRevokerKeys` 全覆盖）与
`v4_revocation_runtime::Runtime`（经 `verify_current` 校验 event
信封）独立授权。Core 生产接线（真实 TLS + HELLO + 双边对账 +
`RuntimePlan` → 运行时）**当前尚未验收**：离线索引可提前建模
manifest 完备性，但不得表述为业务就绪或已上线撤销能力。

仅 Direct 时删除整个 wss `[[listen]]` 块；仅 WSS 时删除 direct 块。三种形态共用同一
schema、同一合并器、同一校验结果。

`role = "core"` 是**形态声明，不是授权**：运行时必须与已验证的签名身份角色比对，不一致
即拒绝启动（TOML 只能收窄，永不授予）。Edge 文档不含 `[node]`，因此没有 Edge 自声明
角色的通道。

### 3.2 Core 字段

| 字段 | 类型 | 必选 | 规则 |
|---|---|---|---|
| `version` | 整数 | 是 | 精确 `4` |
| `instance` | 字符串 | 否 | 同 §2.2 |
| `direct-ping-interval-seconds` | 整数 | 否 | 本机在 Core–Core Direct 会话中的主动 Ping 间隔，`1..=86400`，默认 `120`；见 §2.4 |
| `wss-ping-interval-seconds` | 整数 | 否 | 本机在 Core–Core WSS 会话中的主动 Ping 间隔，`1..=86400`，默认 `120`；见 §2.4 |
| `[node].role` | 字符串 | 是 | 精确小写 `core` |
| `[node].private` | 字符串 | 是 | ≤ 32 KiB；§3.3 |
| `[node].root-grant` | 字符串 | 是 | 签名授权 ≤ 16 KiB；§3.3 |
| `[node].revocation-grant` | 字符串 | **是** | 签名授权 ≤ 16 KiB。架构要求每个 Core 都能撤销任意 Edge（与 home Core、地址来源无关）；缺失即无法建立受信撤销权限，配置直接拒绝 |
| `[node].enrollment-grant` | 字符串 | 条件 | `[enrollment].enabled = true` 时必选；`false` 时禁止出现（`E_UNUSED_SECRET`：不落“有授权但未启用”的隐藏能力） |
| `[trust].network` / `root-pin` / `policy` | 同 Edge | 是 | 同 §2.2 |
| `[[listen]]` 数量 | 数组表 | 是 | 1 或 2；0 或 >2 ⇒ `E_CORE_LISTENER_COUNT` |
| `[[listen]].transport` | 字符串 | 是 | 精确 `direct` 或 `wss`；每种至多一个（`E_CORE_LISTENER_DUPLICATE_TRANSPORT`） |
| `[[listen]].address` | 字符串 | 是 | 绑定地址：`SocketAddr` 字面量，允许 `0.0.0.0` / `[::]`，端口 1..=65535；两个 listener 不得绑定同一 socket（`E_CORE_LISTENER_BIND_DUPLICATE`） |
| `[[listen]].advertise` | 字符串 | 是 | 恰好一个 `V4Endpoint`；不得 wildcard/multicast；scheme 必须等于 `transport`（`E_ENDPOINT_ADVERTISE_MISMATCH`） |
| `[[listen]].random-path` | 布尔 | 否 | 仅 `wss`，**默认 `false`**；见 §4.3 |
| `[[listen]].fallback-page` | 布尔 | 否 | 仅 `wss`，默认 `false` |
| `[[listen]].certificate-chain` | 字符串 | 条件 | `wss` 必选，≤ 64 KiB（`MAX_CERTIFICATE_PEM_BYTES`），公共值；`direct` 出现即 `E_LISTENER_FIELD_SCOPE` |
| `[[listen]].private-key` | 字符串 | 条件 | `wss` 必选，≤ 16 KiB（`MAX_PRIVATE_KEY_PEM_BYTES`），可内联多行 PEM；与 `certificate-chain` 必须成对（`E_LISTENER_CREDENTIAL_PAIR`） |
| `[addressing].dynamic` | 布尔 | 否 | 默认 `false`（默认拒绝：不写就不分配） |
| `[addressing].pool` | 字符串数组 | 条件 | `dynamic = true` 时必选非空，≤ 16 项；规范 IPv4 CIDR（前缀 8..=32、主机位为零、互不重叠、非 `0.0.0.0/0`/multicast） |
| `[addressing].static` | 字符串数组 | 否 | ≤ 256 项，每项 `a.b.c.d/32=<device-id>`；`device-id` = `[a-z0-9][a-z0-9._-]{0,63}`；地址与 id 各自唯一；不落入任何 pool |
| `[routing]` | 表 | 否 | 语义与 Edge 相同（§2.3） |
| `[enrollment].enabled` | 布尔 | 否 | 默认 `false` |
| `[limits].sessions` | 整数 | 否 | 1..=1024，默认 256；**结构上限**，每 Core 并发会话预算待资源契约确认 |
| `[limits].streams-per-session` | 整数 | 否 | 1..=64，默认 64；上界来自会话契约的“最大并发流 64”，不得更高 |
| `[limits].buffer-bytes` | 整数 | 否 | 1 MiB..=256 MiB，默认 32 MiB；按会话契约的连接预算（每连接约 288 KiB 量级）折算，账本细节见 D2 |

`public-streams` **不在当前配置草案中**：匿名和待入网最终仍走统一多路复用，额度由会话层决定。
若将来需要允许运维者覆盖公开流配额，必须与会话契约同版修订。
窗口与帧上限（连接窗口 131 072、流窗口 16 384、`MAX_FRAME_PAYLOAD` 16 384）**不是配置
面**，由会话契约拥有；任何暴露都是联合修订（D2）。

Core 禁止 `endpoint`、`address`、`[credential]`（`E_ROLE_SECTION_FORBIDDEN`），以及
`[[neighbors]]`、`bootstrap`、`recovery`、`materials`、`state-dir`、`listen.kind`、
每家服务独立 `advertise`、`[dns]`（`E_UNKNOWN_FIELD`）。

### 3.3 三类值：私钥 / 签名授权 / 公共

| 字段 | 类别 | 处理 |
|---|---|---|
| `[credential].private`、`[node].private` | 私有凭据（可能是私钥） | 不透明；不解析；不打开任何文件；脱敏时置空 |
| `root-grant`、`revocation-grant`、`enrollment-grant`、`[core.control]` 内所有 signed evidence 与 signature | **签名授权对象/公共证据**（不是私钥） | 配置层不验签；所有字符串值按受保护值处理；`show --redacted` 置空，digest 纳入真实字节 |
| `[[listen]].private-key` | TLS 私钥 | 不透明，可多行 PEM；脱敏时置空 |
| `root-pin`、`policy`、`certificate-chain`、`network`、`endpoint`、`address`、`instance` | 公共 | 原样保留，可在 `show` 中显示 |

统一规则（只在“尚不知道确切编码”的范围内做边界检查）：

| 规则 | 说明 |
|---|---|
| 不透明 | 配置层**不解析、不解码、不校验语法**；编码属于凭据/协议规范 |
| 不打开 | 值永远不被当成文件引用；解析过程**不打开任何外部文件**，也不存在“值 → 路径”的通路 |
| 形状 | 非空、≤ 上表字节上限、UTF-8、无 NUL；允许多行（PEM 原生多行是常态），除 CR/LF 外不得含 C0 控制字符 |
| 不猜 | 不因“像路径 / 像 base64 / 像 PEM / 像 JWT”而接受或拒绝；合法封装**可以包含 `/`**，因此不做路径形状判定 |
| 不比较 | 不做明文相等比较、不打印长度、不在任何诊断里出现片段 |

### 3.4 已删除概念（配置层显式拒绝，不静默忽略）

`materials`、`state-dir`、`[tun]`、`bootstrap`、`selection`、`recovery`、`[[neighbors]]`、
`listen.kind`、每种服务独立 `advertise`、`[dns]`。一个 listener 承载同一多路复用协议：
不得通过配置重新引入 control/business/bootstrap/recovery/attachment/identity-prelude
六端口形态。

---

## 4. 定位符：只有 `V4Endpoint`

`endpoint`、`[[listen]].advertise`、（后续）邀请与 `EndpointSet` 共用
`boreas_tunnel::v4_endpoint::V4Endpoint`（lead 并行实现，会话契约亦只消费它）。
配置层**不得**复制 scheme 解析，不得用字符串前缀判断绕过。范围仅限 endpoint/advertise：
v3 的 `validate_locator` 与绑定地址校验都不改。

### 4.1 语法与规范化（已确认的规则）

| 要求 | 规则 | 理由 |
|---|---|---|
| 错误枚举 | 只有三种：`UnsupportedScheme` / `InvalidDirect` / `InvalidWss`。**不带**文本、偏移或原值；字段路径与行列由配置侧附加 | 输入可能含内联私钥 |
| scheme | 精确小写 `direct://` / `wss://`；大写直接 `UnsupportedScheme`，不归一 | 一个可审计拼写 |
| 规范闭环 | `Display` 幂等；`Eq`/`Hash` 与 `Display` 一致；排序用规范 `Display` | 规范文档与摘要直接取 `Display` 字节 |
| 长度 | ASCII ≤ 1024 B | 与会话契约一致 |
| 默认端口 | `wss` 的 `:443` 省略；非 443 端口保留 | `wss://h` 与 `wss://h:443` 必须同摘要 |
| WSS 路径 | 规范路径**总是以 `/` 开头**，`wss://h` 规范为 `wss://h/`；尾斜杠不合并（`/a` ≠ `/a/`）；`wss://host/` 是**合法**配置 | 路径是入口身份一部分；根路径不能被禁 |
| 点段 | 对**字面量** `.` / `..` 段按 RFC 3986 移除（`/a/../node` ≡ `/node`）；`%2e` 类转义**不改写、不解码**；百分号编码与十六进制大小写原样 | 与既有 `WsUrl` 一致 |
| 不承诺 | 不声称“反代解析后相同”的两种拼写必然相等；摘要只对规范化后的字面量负责 | 不把未验证的后端语义写进契约 |
| `direct://` | 数值 `SocketAddr`：允许 loopback 与带方括号 IPv6；端口非 0、非 unspecified、非 multicast；拒绝 DNS 名、IPv4 广播、带 zone/scope 的 IPv6、以及不带 scope 的 link-local（`fe80::/10`） | 不做隐式 DNS、不做 443 提升 |
| IPv4-mapped | `direct://[::ffff:192.0.2.1]:7443` 规范化为 `direct://192.0.2.1:7443` | 同一地址不产生两种摘要 |
| WSS host | 保留 TLS 身份拼写：**不**把 mapped IPv6 改写成 IPv4；IP 字面量保留方括号；host 大小写规范化方式由该模块决定，但必须与 `Eq`/`Display` 一致且幂等 | TLS 的 Host/SNI/IP 校验依赖拼写 |
| `wss://` 其它 | 拒绝 userinfo、query、fragment；host 必填 | 邀请秘密走 fragment，不进入配置 |

### 4.2 绑定地址不是定位符

`[[listen]].address` 允许 wildcard，由配置层自己的 `BindAddr` 校验（`SocketAddr` 字面量、
端口非 0），错误码 `E_LISTENER_BIND`。`V4Endpoint` 不要为 bind 放宽“永不接受
wildcard/multicast/broadcast/port 0”。

### 4.3 `random-path`：不是基础能力，也不是“抗扫描”手段

- **默认 `false`。** 显式 `wss://host/` 合法，不能被禁止或“修正”成随机路径。
- 路径不授予任何成员资格（endpoint/DNS/IP/Host/路径都不证明身份），因此**禁止**把它宣传为
  扫描规避或安全特性；它只是入口路径管理。
- 若将来保留随机路径（等正常入口管理实现），运行时**不得悄悄更改**已经写入 Edge 配置的
  URL：轮换必须可被对端获知，或必须保持已发布的入口路径继续可用。
- 当前结构验证拒绝 `random-path = true`（`E_FEATURE_PENDING`），直到入口管理实现和验收；
  `false` 或省略时路径可为 `/` 或任何通过定位符解析的显式路径。

### 4.4 与 v3 的刻意差异

`config::v3::validate_locator` 目前接受 `wss://…?query` 且只拒绝 fragment。v4 更严
（query 与 fragment 都拒绝），这是新 schema 的收紧；v3 语料与测试不动，也不要求
`v4_endpoint` 去兼容 v3。

---

## 5. 跨字段规则（默认拒绝，按序求值）

1. `version` 必须是整数 4。
2. 形态互斥：`endpoint` 有且 `[node]` 无 ⇒ Edge；`[node].role = "core"` 有且 `endpoint` 无
   ⇒ Core；其余 ⇒ `E_ROLE_AMBIGUOUS`。
3. Core：`[[listen]]` 1..=2、传输不重复；`wss` 必须有证书链 + 私钥且成对；`direct`
   不得有这两个字段。
4. `dynamic = true` ⇒ `pool` 非空；`dynamic = false` ⇒ `pool` 缺省或空。
5. `static` 每项唯一、不落入 pool。
6. `enrollment.enabled = true` ⇒ `enrollment-grant` 存在；`false` ⇒ 不存在。
7. `allow-default = true` ⇒ 一律拒绝（默认路由/SSH 风险，本版无开关）。
8. `streams-per-session ≤ 64`（会话契约上界）。
9. `advertise` scheme = `transport`；`advertise` 不得 wildcard/multicast。
10. 任意层级未登记键 ⇒ `E_UNKNOWN_FIELD` + 键路径 + 建议。

**`check` 不能验证、也不得暗示已验证**：签名、作用域、私钥与公钥是否匹配、pool 是否被
签名策略授权、前缀是否被对端 `RouteGrant` 允许、地址是否真被分配。分配表与任何密钥都
**不是** TOML 权威；它们只是意图与材料引用，权威来自签名对象与运行时状态。

---

## 6. 规范化、合并与唯一摘要

### 6.1 合并（目录形态）

1. 用**已打开目录 fd** 枚举直属成员；不递归、不 `glob`、不跟随符号链接。
2. 成员名精确匹配 `^[a-z0-9][a-z0-9._-]*\.toml$`（ASCII 小写）。隐藏、备份和不以
   小写 `.toml` 结尾的条目不加载；在本地检查结果中计数。对以小写 `.toml` 结尾、非隐藏
   但名字不合规的候选（例如 `Core.toml`）报 `E_SHARD_NAME`，避免误以为分片已加载。
3. 名字匹配的非普通文件成员（目录、FIFO、socket、设备或符号链接）一律拒绝。
4. 排序 = 成员名字节序；编号只是可读性约定，不是优先级。
5. 每个成员单独解析为树，合并是**按键路径的严格并集**：同一路径重复定义标量、数组，或
   表与非表冲突、重复空表 ⇒ `E_DUPLICATE_KEY`。共享父表可合并不重叠的子路径，不做覆盖。
   错误给冲突来源的分片序号，不回显未经 schema 校验的任意键路径或文件名。
6. `version = 4` 恰好出现在一个成员中（缺失 `E_VERSION_MISSING`，重复 `E_DUPLICATE_KEY`）。
7. 数组表（`[[listen]]`）只能在一个成员里声明；跨成员追加 ⇒ `E_DUPLICATE_KEY`。
   本契约**不定义**跨分片数组扩展（显式 ID 扩展留待单独评审），因此不存在“目录顺序
   赋予网络语义”的通道。
8. 不支持 `include`、递归 include、环境变量插值、外部路径引用、通配符（`E_UNKNOWN_FIELD`
   / `E_SHARD_KIND`）。
9. 边界：成员 ≤ 32 个（资源上限，不是安全边界），单成员 ≤ 64 KiB，合并 ≤ 256 KiB，
   空目录 `E_SHARD_EMPTY`；一次枚举最多检查 1024 个直属条目（含忽略项），超出时报 `E_SHARD_COUNT`。
10. 同一逻辑文档写成单个 `core.toml` 与写成目录，必须得到**逐字节相同**的规范文档与
    相同摘要。

### 6.2 规范形式（唯一拼写）

- 段序固定：Edge `version, endpoint, address, instance, <当前传输的 ping 间隔>, [credential], [trust], [routing]`；
  Core `version, instance, direct-ping-interval-seconds, wss-ping-interval-seconds, [node], [trust], [[listen]](direct→wss), [addressing],
  [routing], [enrollment], [limits]`。
- 段内键序 = schema 声明序；缺省值**展开写出**（写全与省略等价）。
- Core 的 `[core.control]` 位于 `[hop]` 之后、`[[listen]]` 之前；10 个顶层字段按 schema 声明顺序 `manifest, manifest-ed25519, manifest-mldsa65, grants, revokers, key-bindings, status, peer-hops, peers, fence`，嵌套表键按字典序，`grants`、`revokers`、`key-bindings`、`peer-hops`、`peers` 数组保持声明顺序且均为必需；数组表每项必须用 `[[core.control.<field>]]`，其字段名按 schema 允许项闭合，不得改写为内联表。
- `[core.control]` 的签名对象/字符串值、数组项及 fence token/sequence 等状态指针全部纳入唯一规范文档与 `config_hash`。`show --redacted` 保留表和数组结构、键名与非字符串标量，递归清空全部字符串叶；错误信息不回显其内容。
- `peer-hops` 与 `peers` 按配置声明顺序位置一一对应（含本机成员），长度必须相等且不得为空；每项键空间闭合为 `statement`（base64，恰为 125 字节 canonical Core-hop TBS）、`ed25519`（hex，64 字节）、`mldsa65`（hex，3309 字节）。`grants`、`revokers`、`key-bindings` 按同一数组下标配对（第 i 项彼此对应），三者长度必须相等且不得为空；`peers`、`peer-hops` 另按同一数组下标配对，长度必须相等且不得为空。两组之间不存在位置对应：解析器不要求 grants 组与 peers 组长度相等（membership 一致性由运行时另行校验）。`grants`/`revokers`/`key-bindings`/`peers`/`peer-hops` 各上限 16（membership 最多 16 个 Core）。非本机成员的 revoker、key-binding（含其 ed25519-spki/mldsa65-spki）与 SPKI 在本机仅经过结构解析（固定长度、签名形状、键空间闭合、TBS 形状与 CoreID 唯一性），不参与本机授权判定，不与 root、membership 或 TLS SPKI 比对。解析器拒绝：组内长度不等、空数组、未知键、错误的固定长度或签名形状、TBS 形状非法（版本/类型/usage/authority/取值域），以及按**已解码声明**识别出的重复 CoreID（同一 CoreID 任何两个代际、或同一代际出现两次）；签名形状或原始字节不被当作身份。解析器**不**验证 root 双签、不与 membership Core/代际、已验证 endpoint 或 TLS SPKI 比对，也**不**产出 `VerifiedCoreHopKey`——这些绑定由运行时在 membership 经 root 验证且 TLS 对端真实建立之后完成。
- `canonical` 对 TOML `Value::Float` 采用可往返的最短十进制拼写，整数值加 `.0` 保持 float 类型；Datetime 用锁定 `toml` 版本的 RFC 3339 `Display` 拼写。禁止依赖 map 插入顺序。缺省值
- 空数组 `[]`；数组按声明顺序，不排序（去重是校验，不是规范化）。
- 字符串一律基本字符串 `"…"`，转义仅 `\"`、`\\`、`\n`、`\t`、`\u00XX`（其余控制字符）；
  多行 PEM 以 `\n` 转义输出，内容逐字节保真；不用内联表。
- 键一律裸键；行结束 LF，文件以单个换行结尾，无注释、无多余空白、无 BOM。
- 输入可含 CRLF 与注释（按行结束处理），规范输出永不保留；输入含 UTF-8 BOM 即
  `E_CANONICAL_FORM`，不静默剥离。

### 6.3 唯一真实摘要：`config_hash`

```
config_hash = SHA-256( 完整规范文档的全部字节 )
```

- **包括**所有秘密与签名授权字段的真实字节；是唯一摘要，**没有** `source_digest`、
  没有按长度抹除的占位符、没有第二个算法。
- 因此同长度换钥必然改变 `config_hash`；reload / no-op 判定与内部比较都用它。
- 语义：`config_hash` 是**本地敏感值**。它包含秘密的等值信息，可被当作弱验证器，
  **不得**出现在日志、遥测、状态输出、`show`、错误消息或工单里。
- `check` 可按提案在 JSON 中给出它，但必须带 `"config_hash_scope":"local-sensitive-do-not-publish"`；
  `config digest` 是**唯一**显式导出入口，且使用说明必须写明它是本地敏感摘要
  （用于单文件/分片对照、部署前复核与权限最佳实践），不得公开张贴。
- 注释、空白、纯分片改名不改变 `config_hash`（逻辑文档未变）；这类材料级差异由文件
  元数据对比处理，不需要另一套字节哈希。
- 后端：运行时构建（Linux + `openssl-inner-tls`）用 `openssl::sha::sha256`。默认五目标
  构建在没有后端时输出 `"hash_backend":"unavailable"`、`"config_hash":null`，`digest`
  exit 2（`E_HASH_UNAVAILABLE`）；**不发明替代哈希，不自行实现 SHA-256**。默认构建是否
  引入已在锁文件中的摘要 crate，是需单独评估的决定（D1）；即使将来可用，也**不构成**
  Windows 路径读取已安全的证据。

### 6.4 不进入摘要

运行状态、邀请账本、撤销账本、租约、会话、计数器、状态目录内容、成员文件名本身。

---

## 7. 文件安全

### 7.1 Linux：全程持有 descriptor

对配置路径与**每一级祖先**，所有判断都必须来自**已持有的 fd**：

| 步骤 | 做法 | 失败码 |
|---|---|---|
| 打开 | `openat(dirfd, name, …)`，标志为 `O_PATH` + `O_NOFOLLOW` + `O_CLOEXEC`（祖先再加 `O_DIRECTORY`）；从 `/` 的 fd 逐级下钻，每级校验后保留该 fd 供下一级使用 | `E_FILE_SYMLINK` |
| 读取 | 只能从已验证的文件句柄取得可读描述符，重开后核对元数据、用 `take(limit+1)` 读取；若依赖的 procfs 无法确认，直接拒绝，不回退到用户路径 | `E_FILE_READ` |
| 类型/链接 | `fstat`：`S_IFREG`、`st_nlink == 1` | `E_FILE_NOT_REGULAR` / `E_FILE_LINK_COUNT` |
| 权限 | 文件 `0600` 精确、目录 `0700` 精确（任何 group/world 位即拒绝） | `E_FILE_PERMISSIONS` |
| 属主 | `st_uid == euid` 或 `0` | `E_FILE_OWNER` |
| 祖先 | 每级 `uid ∈ {euid,0}`、无 group/world 写位、非符号链接 | `E_ANCESTOR_UNSAFE` |
| 大小/编码 | 1 B..=上限（文件 256 KiB / 成员 64 KiB）；UTF-8、无 BOM、无 NUL | `E_DOC_TOO_LARGE` / `E_SHARD_TOO_LARGE` / `E_CANONICAL_FORM` |

这套逐级 `openat` 下钻正是补上既有文档承认的缺口（`O_NOFOLLOW` 只保护末级组件、中间目录
符号链接仍由内核解析）；模式可参考 `config::save_candidate_at_root` 的 fd 走法。

### 7.2 变化证据，不是原子性

1. 一次读取从固定目录句柄完成祖先、根、分片检查，不按原路径定位第二个目录。
2. 目录形态：先枚举并获取直属分片的描述符元数据，逐个读取并核对；读完再从同一个目录
   句柄重新枚举并比对 `(name, st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns, st_mode,
   st_uid, st_nlink)`。有差异立即报 `E_FILE_CHANGED_DURING_READ`，本次不重试。
3. 单文件同理：读前后同一 fd 上比对同一组字段。
4. **不把 mtime 或“重读一遍”当作安全判断**：mtime/ctime 只是变化证据之一，与 ino、size、
   mode、uid、nlink 一起使用；不存在“mtime 未变就安全”的推论。
5. **不宣称并发原子性**：本契约只提供“发现变更就拒绝”，不保证读取期间配置不可变，
   也不保证与编辑器/部署脚本的并发写入一致。
6. 部署建议（文档级，不是加载器行为）：由配置属主在同一目录内写临时文件（0600）→
   `fsync` 文件 → `rename` 覆盖 → `fsync` 目录，用原子发布代替就地编辑；多分片需要作为一批
   发布，应使用单独准备好的完整配置目录，以管理操作切换，不假设逐个替换分片是事务；加载器不写入、不 chmod。

### 7.3 Windows 与其他平台

| 能力 | Linux | Windows | macOS/其他 |
|---|---|---|---|
| v4 运行时启动 | 可（本阶段唯一） | 拒绝 `E_PLATFORM_RUNTIME_UNSUPPORTED` | 拒绝 |
| **路径型** v4 读取（`check`/`show`/`digest`） | 需通过文件安全检查 | **默认拒绝** `E_PLATFORM_SECRET_CONFIDENTIALITY_UNVERIFIED` | 同 Windows，暂未实现受信读取 |
| 纯内存解析（测试/嵌入） | 可 | 可（不触碰任何真实密钥文件） | 可 |
| 属主/权限校验 | 完整 | 不做；ACL 与 protected ancestors 无法验证 | 完整（Unix） |

Windows 上，v4 文档必然含秘密字段，而我们无法验证 NTFS ACL、属主与受保护祖先，因此
**含秘密的路径型 API 默认拒绝**。仅为测试与嵌入提供纯内存解析入口（不打开文件）。
这条不能因为“digest 现在可用了”或“reparse 拒绝了”就放宽：Windows 文件读取**未**被证明
安全。放宽的前置是独立的 ACL/protected-ancestor 检查实现与证据（D5）。

运行时 `cfg` 门与现状一致：`node` 模块对 `node_v3` 用
`#[cfg(all(feature = "openssl-inner-tls", target_os = "linux"))]`；v4 运行时模块用同样的门。

### 7.4 异常不得泄密

- v4 模块禁止 `unwrap`/`expect`（除已证明无 NUL 的 `CString::new`）；禁止携带字段值的 `panic!`。
- 承载秘密的结构**不派生** `Debug`/`Serialize`：手写 `Debug` 打印 `<redacted>`，序列化只能
  经 §9 的显式渲染器。
- 错误只带 `code + path + line/col + 建议`；不拼接 OS 错误里的完整路径，用固定文案。

---

## 8. TOML 错误会带原文——处置

`toml` 的解析错误默认在 `Display`/`Debug` 里带出错行原文；配置里可能有内联私钥，所以：

1. **禁止** `format!("{e}")` / `{e:?}` / `.to_string()` 任何 `toml::de::Error`，也禁止把它
   作为会被打印的 `source` 链成员。
2. 只提取类别（`syntax`/`duplicate`/`unknown`/`type`）与位置：若该版本暴露 `span()`，
   用**我们自己的**字节扫描算 `(line, column)`（1-based）与区间长度；不可用则只给类别与
   `line: null`，不猜行、不退化成打印原文。
3. 语义错误（缺失/范围/枚举/跨字段）全部由我们自己的校验器产出，附字段路径与建议；
   `V4Endpoint` 只给三枚举类别，位置由配置侧附加。
4. 由测试强制：非法文档（拼错键、类型错、行内语法错）各嵌入唯一哨兵串，断言
   stdout/stderr/JSON 都不出现哨兵及其前 8 字符。
5. 同一禁令适用于 `config_hash` 之外的一切输出：不写原始分片字节、不写行上下文、不写片段。

---

## 9. `config check` / `show` / `digest`

```
boreas config check  <path>
boreas config show   <path> --redacted
boreas config digest <path>
```

三者共用同一 `load`（同一 fd 检查、同一合并、同一 schema、同一跨字段校验），因此不存在
“三条路径三种解释”。都不启动运行时、不开 socket、不 bind、不建 TUN、不装路由、不读状态
目录、不写任何文件。

### 9.1 `check`

有效参数时 stdout 是一个 JSON 对象，exit 0/2。未知或缺失参数在 stderr 显示固定用法，
不会读配置。以下是结构检查的输出，不表示运行时就绪。

```json
{
  "schema": "boreas-config-v4",
  "version": 4,
  "role": "core",
  "representation": "directory",
  "shard_count": 2,
  "ignored_entries": 0,
  "config_hash": "sha256:<64 hex>",
  "config_hash_scope": "local-sensitive-do-not-publish",
  "hash_backend": "sha256",
  "not_verified": ["credential-encoding", "signature", "grant-scope", "policy-authorization", "runtime"],
  "verified_signatures": false,
  "runtime_started": false,
  "ready": null
}
```

验证失败时 exit 2，`errors[]` 包含固定 `code`；schema 错误带静态 `path`，分片解析/冲突错误
可带零基 `shard`/`first_shard` 和一基 `line`/`column`，无法确定时是 `null`。分片用字节序
编号，不回显用户路径、文件名、TOML 原文或键值。

硬性语义：`verified_signatures`、`runtime_started` 恒 `false`，`ready` 恒 `null`；
`config_hash` 只在 `check`/`digest` 出现且标 `local-sensitive`；`show`、日志、遥测、
状态、错误消息不包含摘要或秘密长度。

### 9.2 `digest`

stdout 恰好一行 `sha256:<64 hex>` + `\n`；exit 0。失败 exit 2、stdout 空、stderr 一行。
无后端 ⇒ `E_HASH_UNAVAILABLE`，不打印替代值。与 `check` 的 `config_hash` 必须相同
（同一函数）。用途：单文件 vs 分片对照、部署前复核、权限最佳实践；
**明确是本地敏感值**，使用说明必须写明不得公开张贴。

### 9.3 `show --redacted`

- 未给 `--redacted` ⇒ 用法错误 `E_CONFIG_USAGE`，exit 2；不提供未脱敏导出。
- stdout = 规范文档（§6.2），但秘密、签名授权、未解码的信任/证书块一律写空串 `""`；
  不打印可能被误填为私钥的原文，也不把脱敏输出作为可加载配置。首行固定
  `# REDACTED v4: secret fields emptied; this file is not a loadable configuration`。
- **不输出 `config_hash`**，不输出任何长度或片段。
- 幂等：同输入两次逐字节相同。

---

## 10. 状态边界

### 10.1 配置 vs 状态

| 属于配置 | 绝不属于配置 |
|---|---|
| version、endpoint/listen、WSS 保活间隔、内联凭据与签名授权、trust、地址意图、路由意图、enrollment 开关、资源上限 | 状态路径、materials 目录、TUN 名/MTU、邻居图、邀请/撤销账本、status/LSA/catalog、租约、会话、Attachment、计数器 |

### 10.2 派生状态位置（用户不配置）

```
Linux 运行时根：/var/lib/boreas/v4/<network:32hex-lower>/<role>/<instance>/
```

- `role` ∈ {`core`,`edge`}；`instance` 默认 `default`，语义只用于同机多实例隔离。
- 内容沿用既有私有状态家族（`policy.state`、`status.state`、`lsa.state`、`catalog.state`、
  `signed-directory.state`、`edge-attachment/`、`node.sock` 等），但**不复用** v3 的
  schema 名。
- 缺则 `mkdir` 0700 并 `fsync` 父目录；祖先检查同 §7.1；已存在组件必须 euid/root 所有、
  无 group/world 位、非符号链接，否则 `E_ANCESTOR_UNSAFE`（不修复）。
- 同一 `(network, role, instance)` 只允许一个活拥有者；互斥由运行时独占锁保证（Phase D）。
  配置层只保证声明层唯一，**不**声称已实现互斥。

### 10.3 `check` 与运行时

- `check` 不读、不建、不校验状态目录，不知道节点是否在运行。
- 生效配置摘要不通过任何接口暴露（v4 状态 socket 语义未定义）；`config digest` **不能**
  证明“运行中节点在用这份配置”。
- 既有 `boreas node state --socket` 仍是 v3 的 `boreas-node-state-v3`。
- 与验证型 supervisor 的精确 argv + schema 配对是本阶段**未定义**项（D4）：在单独评审前，
  `boreas <path>` 不得发送 ready 通知、不得绑定 v3 schema、不得声称被 supervisor 接受。

---

## 11. Reload、候选与不承诺

### 11.1 触发与完整验证

仅 `SIGHUP`，同一进程同一路径（不重解析 argv）。必须依次通过 §7 → §6.1 → §1.4 →
§3 → §5 → §6.2 → 重算 `config_hash`。任何一步失败 ⇒ 保留旧配置继续运行，
`E_RELOAD_REJECTED_KEEPING_OLD`，状态 `config_rejected`，不做部分应用。

### 11.2 可 reload / 必须重启

| 字段组 | reload |
|---|---|
| `[routing].*` | 可（走 Phase E 的路由事务；Phase E 前拒绝） |
| `[limits].*` | 可，仅对新会话生效（存量不回收） |
| `[enrollment].enabled` + `enrollment-grant` | 可，整体成功或整体失败 |
| `[addressing].static` | 可（Phase D 后） |
| `endpoint`、`[[listen]]`（地址/传输/证书）、`direct-ping-interval-seconds`、`wss-ping-interval-seconds`、`[node].private`、三个 grant、`[trust].*`、Edge `address`、`[node].role`、`instance` | **必须重启**（`E_RELOAD_NONRELOADABLE`，列字段路径） |

`config_hash` 相同 ⇒ 空操作成功（`changed:false`，不触碰运行时）；不同且只涉及“必须重启”
字段 ⇒ 拒绝并提示重启，**不**应用其余部分。因为摘要包含秘密字节，同长度换钥同样会被发现；
但换钥依然不可在线生效。

### 11.3 不承诺的能力

1. 零停机 listener 重绑；2. 在线换凭据/换信任根；3. 状态目录迁移或复用旧账本；
4. reload 失败后自动回滚到上一份文档（旧文档不保留）；5. 用 `check` 证明密钥/签名有效；
6. 用 `check` 证明业务可用；7. 运行中节点的生效配置可被查询；8. Windows/macOS 上 v4 运行时；
9. 首次在线获取 `[trust].policy`（v4.0 要求内联）；10. 跨分片数组扩展；
11. 用 `random-path` 提供扫描规避或任何安全属性。

---

## 12. 三级验收（A 结构 / B 凭据验证 / C 运行）

| 级别 | 内容 | 本阶段 |
|---|---|---|
| A 结构 | 解析、合并、规范化、摘要、脱敏、endpoint 语法、字段范围、跨字段、文件/目录 fd 安全、CLI 退出码与 JSON 形状 | **可实现可测**（§15） |
| B 凭据/信任 | 能否解码、公钥是否匹配签名身份、grant 作用域、root-pin 是否签发了 policy、pool/前缀是否被策略授权 | 不属于本阶段；`check` 恒 `verified_signatures:false` |
| C 运行 | 每个 socket 一种传输地 bind 一个或两个入口、TUN、路由事务、Attachment、E2E 双向流量、撤销延迟分布、重启对账 | 结构上 1/2 listener 已进入 `gate`；生产 ATTACH→BUSINESS 仍因缺少双边撤销对账与 PacketAuthority 而 fail-closed，不宣称双向流量已验收 |

A 级可做的验收条目（含提案验收矩阵里与配置相关者）：单 `core.toml` 与目录拆分同规范文档
同摘要；仅 Direct / 仅 WSS / 双入口三形态；重复字段/重复表/非法数组扩展/未知字段/缺文件/
隐藏/备份/递归 include 的明确拒绝；改名不覆盖、冲突不论先后都失败；软链接/非普通文件/
不安全权限/不可信属主/不安全祖先被拒（Linux 完整，Windows 默认拒绝）；`check`/`show`/`digest`
对单文件与目录同结果；脱敏、日志、错误不含秘密或长度；分片语义变更后摘要变化、无效 reload
不中断旧配置且无半新半旧；静态 Edge 与动态 Edge 只差一行 `address`、Direct↔WSS 只改
`endpoint` 且其余逐字节相同（未显式配置 WSS 保活）。真实握手、验签、地址分配、双向流量、撤销生效属 B/C。

---

## 13. 破坏性版本边界

v4 不复用旧版运行状态，不允许连接旧节点、线协议降级或回退到旧六端口旁路。按原始
架构提案提供独立离线审查与待审核候选工具，见 [迁移工具边界](config/next-legacy-migration.zh-CN.md)：
现阶段只检查旧配置及部分身份对象的结构，并保存管理员自备模板；不验证旧签名、不自动
转换旧权限或状态，也不激活候选。正式部署仍须原生 v4 凭据和独立核验的签名授权。

---

## 14. Rust 文件归属（下一阶段可直接实施）

原则：只加新模块 + `main.rs` 三处最小接线；不改既有 v3/v2 语义；不产生 v4↔v3 适配器。

| 文件 | 归属 | 内容 |
|---|---|---|
| `crates/boreas-tunnel/src/v4_endpoint.rs`（+ `lib.rs` 一行 `pub mod`） | **lead（进行中）** | `V4Endpoint` 唯一语法与三枚举错误（§4） |
| `config/v4/mod.rs` | 实现者 | `load(path, PlatformCaps) -> Result<Loaded, V4Error>`、`Loaded { config, shards, canonical, digest, capabilities }`、模块编排、错误码表 |
| `config/v4/model.rs` | 同 | `EdgeDoc`/`CoreDoc`/`Listen`/`Addressing`/`Routing`/`Enrollment`/`Limits`；`Secret`（手写 `Debug`、无 `Serialize`）；`Grant`（同上，类别不同）；`BindAddr` |
| `config/v4/source.rs` | 同 | §7 的 fd 纪律、祖先下钻、成员枚举、读后证据比对；Linux 完整版 + `cfg(not(linux))` 的**默认拒绝**版（仅留纯内存解析给测试） |
| `config/v4/merge.rs` | 同 | 键路径并集、重复检测（来源分片序号）、排序及字节/深度边界 |
| `config/v4/schema.rs` | 同 | 字段范围、枚举、跨字段（§5）、`not_verified` 常量 |
| `config/v4/canonical.rs` | 同 | 规范发射器（§6.2）+ `config_hash`（完整字节）+ `HashBackend::{Sha256, Unavailable}` |
| `config/v4/redact.rs` | 同 | `show --redacted`（秘密/授权空串，无摘要） |
| `config/v4/diag.rs` | 同 | 错误 → `{code,path,shard,line,column,message,hint}`；**唯一**接触 `toml::de::Error` 的模块（§8） |
| `config/v4/plan.rs` | 同 | `RuntimePlan`（可打印视图、派生状态位置、传输/地址模式、capabilities）；Phase A 只定义类型与纯函数 |
| `config/v4/run.rs` | 同 | `boreas <path>` 启动前段：加载 → `RuntimePlan` → 明确 `E_RUNTIME_NOT_WIRED` 结束（Phase A 不启动任何东西） |
| `config/v4/cli.rs` | 同 | `config check/show/digest` 的参数与 JSON |
| `config/v4/{tests,source_tests,canary_tests}.rs` | 同 | §15；内联 `#[cfg(test)] mod`，不加集成测试目录 |
| `crates/boreas-cli/src/main.rs` | 单一 owner（建议 lead） | 三处：`config` 入保留字表；`run_with_columns` 前插“路径形状 → v4”分支；`help_text()` 增两行。不改既有分支 |

禁止清单：v4→v3 字段桥接；`if v4 fails { try v3 }`；在 `config.rs`/`config/v3.rs` 增加
`version = 4`；复制 `V4Endpoint` 判定；复用 `v3::validate_locator` 处理 v4 定位符；
给 v4 加 `--listen`/`--port`/`--transport`/`--material-dir`/`--state-dir`；让 v4 产生六端口、
`listener.kind` 或 `[[neighbors]]` 的内部表示；把 grant 当私钥或把私钥当 grant 命名。

---

## 15. 测试清单（A 级，离线、无 crypto、无网络）

| 测试 | 断言要点 |
|---|---|
| `v4_edge_dynamic_and_static_differ_only_by_address` | 规范文档只差 `address`；`address_mode` 为 `dynamic`/`static` |
| `v4_transport_is_derived_and_transport_key_rejected` | `transport = "direct"` ⇒ `E_UNKNOWN_FIELD`；不设置 WSS 保活时，两种传输的原始输入只改 `endpoint` |
| `v4_core_single_and_dual_entry` | 1/2 个 listener 通过；0/3 个、同传输重复 ⇒ 对应码 |
| `v4_core_listener_field_scope_and_pairing` | `direct` 带证书链、`wss` 缺私钥、只给一半 ⇒ `E_LISTENER_FIELD_SCOPE`/`E_LISTENER_CREDENTIAL_PAIR` |
| Direct / WSS 保活配置 | 缺省与显式 `120` 等价；`1`/`86400` 接受；非整数、越界、Edge 设置了不适用字段均拒绝；非默认值改变摘要 |
| `v4_core_requires_revocation_grant` | 缺 `revocation-grant` ⇒ 拒绝；`capabilities.revocation` 恒 `true`；`enrollment.enabled` 时缺 grant ⇒ 拒绝，`false` 时带 grant ⇒ `E_UNUSED_SECRET` |
| `v4_edge_routing_defaults_are_empty_not_all` | 无 `[routing]` ⇒ `accept` 空、`accept-overlay=false`；`allow-default=true` ⇒ `E_DEFAULT_ROUTE_UNSUPPORTED`（SSH/管理网风险） |
| `v4_unknown_and_deleted_concepts_rejected_with_path` | `materials`/`[tun]`/`[[neighbors]]`/`[dns]`/`listen.kind` 各自给路径与提示 |
| `v4_endpoints_are_next_endpoint_only` | 大写 scheme、DNS 名、`ws://`、`http://`、userinfo、query、fragment、`0.0.0.0`、multicast、广播、port 0、zone/scope、无 scope link-local 全部拒绝；配层无第二套解析 |
| `v4_endpoint_canonicalization_is_stable` | `wss://h` ≡ `wss://h/`；`:443` 省略；`/a` ≠ `/a/`；`/a/../n` ≡ `/n`；`%2e`/`%2F` 原样；direct mapped IPv6 → IPv4；WSS 保留 mapped IPv6 与方括号；`wss://host/` 合法 |
| `v4_random_path_defaults_false_and_never_rewrites` | 默认 `false`；`random-path=false` + 根路径合法；当前 `true` 直接拒绝 |
| `v4_bind_allows_wildcard_but_advertise_does_not` | `address="0.0.0.0:7443"` 通过；`advertise="direct://0.0.0.0:7443"` 拒绝 |
| `v4_single_file_and_directory_are_identical` | 规范文档逐字节相同、`config_hash` 相同（无第二摘要字段） |
| `v4_same_length_credential_rotation_changes_hash` | 等长替换秘密 ⇒ `config_hash` 变化；注释/空白/纯改名 ⇒ 不变 |
| `v4_digest_is_redacted_from_everywhere_but_check_and_digest` | `show`、错误、日志结构、状态 JSON 均不含摘要或秘密长度；`check` 的摘要带 `local-sensitive` 标记 |
| `v4_shard_order_or_rename_never_overrides` | 重排/改名不改变摘要；重复键 ⇒ 报来源分片序号 |
| `v4_shard_name_filter_refuses_backup_hidden_uppercase` | `x.toml~`、`.x.toml.swp`、`X.TOML`、`x.toml`（合法）、`x.txt` |
| `v4_shard_bounds` | 33 个成员、单成员 64 KiB+1、总量 256 KiB+1、空目录各自拒绝 |
| `v4_symlink_hardlink_and_ancestor_refused` | 末级符号链接、硬链接（nlink 2）、中间目录符号链接、group/world 可写祖先（Linux） |
| `v4_permissions_0600_accepted_0644_refused` | 精确模式检查 |
| `v4_change_evidence_uses_held_fd` | 读前后 `(dev,ino,size,mtime,ctime,mode,uid,nlink)` 不一致 ⇒ `E_FILE_CHANGED_DURING_READ`；不依赖路径重开或 mtime 单独判断 |
| `v4_canary_never_echoed` | 三类非法文档各含哨兵；stdout/stderr/JSON 均不含哨兵及其前 8 字符 |
| `v4_secret_shape_is_not_guessed` | 含 `/`、`\n`（多行 PEM）、`-----BEGIN`、看似路径的值都**不因形状被拒**；只按非空/上限/NUL/控制字符判定 |
| `v4_redacted_show_is_empty_secret_and_not_loadable` | 秘密与授权为 `""`；回灌 ⇒ `E_SECRET_EMPTY`；两次输出逐字节相同 |
| `v4_check_declares_no_runtime_claims` | `verified_signatures:false`、`runtime_started:false`、`ready:null`、`not_verified` 非空 |
| `v4_entry_accepts_path_shapes_only` | 保留字优先；`./status` 与 `status` 分流；`foo` 不 stat；`.`/`C:`/UNC 拒绝；多参拒绝 |
| `v4_version_matrix_is_bidirectional` | v3 文档给新入口 ⇒ 拒绝；v4 给 `config-check`/`node run`/`migrate` ⇒ 拒绝 |
| `v4_directory_representation_requires_core` | Edge 目录 ⇒ `E_DIR_EDGE_SINGLE_FILE` |
| `v4_reload_invalid_keeps_previous` | 无效 reload ⇒ 旧配置仍生效、无部分应用、状态 `config_rejected` |
| `v4_reload_nonreloadable_lists_fields` | 改 `endpoint`/`[trust]`/私钥/等长换钥 ⇒ `E_RELOAD_NONRELOADABLE`，列字段与“需重启” |
| `v4_hash_backend_unavailable_is_explicit` | 无后端 ⇒ `config_hash:null`、`digest` exit 2、无替代算法 |
| `v4_platform_default_deny` | `#[cfg(not(target_os="linux"))]` 路径型读取拒绝；`#[cfg(windows)]` reparse 拒绝且不读 ACL、不宣称安全；纯内存解析可用 |
| `v4_cross_field_refusals` | `dynamic=false`+`pool`、`static` 入 pool、enrollment 授权成孤儿、`allow-default=true`、`streams-per-session>64` |

---

## 16. 依赖

| 依赖 | 状态 | 用途 |
|---|---|---|
| `serde`（derive，SemVer `1`，精确版本由锁文件固定） | 已有 | v4 反序列化 + `deny_unknown_fields`；不得锁在已撤回版本 |
| `toml`（`=1.2.1`） | 已有 | 解析、`Value`/表树；错误不打印（§8） |
| `boreas-tunnel::v4_endpoint` | 同仓库新模块 | 定位符语法（无 feature 门） |
| `libc`（`=0.2.191`，`cfg(unix)`） | 已有 | `openat`/`fstat`/`O_NOFOLLOW`/祖先下钻 |
| `openssl`（可选，`openssl-inner-tls`） | 已有 | `config_hash` 的 SHA-256（`openssl::sha::sha256`） |
| 新增 crate | **0** | 预期不产生 `Cargo.lock` 变更；默认构建摘要后端见 D1 |

明确不引入：`walkdir`、`glob`、`tempfile`、`zeroize`、`secrecy`、`sha2`、`regex`、
任何异步运行时。

---

## 17. 开放事项

| 编号 | 事项 | 当前写法 |
|---|---|---|
| D1 | 默认五目标构建的摘要后端 | 现在只用 `openssl-inner-tls` 的 SHA-256；默认构建 `hash_backend:"unavailable"`。若日后要让默认构建也能 `digest`，优先评估**已在锁文件中**的 crate，仍不满足再走“新增依赖 + 审计 + lock 变更”的独立决定。不得以此声称 Windows 读取安全 |
| D2 | 会话参数是否进配置面 | `[limits]` 只保留 `sessions`/`streams-per-session`/`buffer-bytes`；窗口与 `MAX_FRAME_PAYLOAD` 由会话契约拥有。若要把窗口写进配置，须与会话契约同版联合修订，并保留 `R+G==W` 断言 |
| D3 | `[trust].policy` 必选 | 必选；放宽需要单独的“策略引导”运行时契约 |
| D4 | 与验证型 supervisor 的配对 | 未定义；不发 ready、不绑 v3 schema |
| D5 | Windows 秘密机密性 | 路径型读取默认拒绝；放宽需 ACL/protected-ancestor 检查实现与证据 |
| D6 | `instance` 的命名与上限 | 保留为可选、默认 `default`；仅状态隔离用途 |

---

## 18. 剩余独立工作块（优先级）

“独立”指可单独成 PR、不阻塞其他块；优先级高的先做。

| 优先 | 工作块 | 依赖 | 产出 |
|---|---|---|---|
| P0 | `v4_endpoint`（lead，进行中） | — | 三枚举错误、规范 `Display`、`Eq/Hash` |
| P0 | `config/v4` 纯函数层：`model` + `schema` + `merge` + `canonical` + `diag` | P0 上 | A 级语义测试（无 I/O） |
| P1 | `config/v4/source`：fd 纪律、祖先下钻、变化证据、平台默认拒绝 | 纯函数层 | A 级文件安全测试 |
| P1 | `main.rs` 接线 + `config/v4/cli`（check/show/digest） | 上两项 | 入口矩阵测试 |
| P2 | reload 状态机 | P1 | reload 测试 |
| P3 | 默认构建摘要后端评估（D1） | P1 | 决定记录 |
| P3 | Windows 秘密机密性（D5） | source | 解除默认拒绝的证据 |
| P4 | `RuntimePlan` → 运行时接线（Phase D）+ supervisor 新配对（D4） | P1–P3 | C 级验收 |
| P4 | 会话参数与 `[limits]` 联合修订（D2） | 会话契约 | 联合契约更新 |
| P5 | `EndpointSet`/邀请、Phase E 路由事务 | P1、P4 | 后续阶段契约 |

---

## 19. 锚点（符号，不用行号）

| 位置 | 现状 | v4 关系 |
|---|---|---|
| `main::run_with_columns` | 子命令匹配、未知命令兜底 | 新入口插在其前；保留字加 `config` |
| `main::is_easy_entrypoint` | `boreas-easy` 别名 | 不动 |
| `main::run_config_check`、`migration::run_cli` | 只认 1/2/3 | 不动 |
| `config::MAX_CONFIG_BYTES` | 64 KiB | v4 每成员 64 KiB、总量 256 KiB |
| `config::Config::read_file_inner`、`config::open_no_follow` | fd 优先、`O_NOFOLLOW`、mode/owner | 借其策略；v4 追加祖先下钻与读后证据 |
| `config::v3::validate_locator` | 接受 wss query、拒 fragment | 不改；v4 用 `V4Endpoint`（更严） |
| `config::v3::load_runtime_config` | 版本探测 + fd 检查 | v4 另写（版本集合不同） |
| `node_v3::run` | `node run --config` | deprecated legacy，仍接线；v4 单入口验收后另行删除 |
| `node::run`（`node_v3` 的 feature+target 门） | Linux + openssl 才编入 | v4 运行时模块同门 |
| `config::state::STATE_SCHEMA` | `boreas-node-state-v3` | 不复用；新配对见 D4 |
| `boreas_crypto::backend::MAX_PRIVATE_KEY_PEM_BYTES` / `MAX_CERTIFICATE_PEM_BYTES` | 16 KiB / 64 KiB | 直接作为 WSS 私钥/证书链的配置上限 |
| `boreas_tunnel::ws_endpoint::WsUrl` | 现有 WSS 解析 | `V4Endpoint` 的行为基线 |
| `docs/protocol/boreas-next-session.md` | 64 并发流、128 KiB 连接窗口、16 KiB 流窗口、16 KiB 帧、locator ≤1024 | `[limits]` 与 endpoint 长度的唯一依据 |
| `docs/config-v3.md`、`docs/config/README.md` | v3 文档；已承认末级 symlink 缺口 | v4 沿用 fail-closed 风格并补缺口 |
| `docs/engineering/platform-support.md` | 五目标 CI 矩阵 | v4 运行时仅 Linux |

---

## 20. 错误码索引（稳定标识）

| 组 | 码 |
|---|---|
| 入口 | `E_ENTRY_UNKNOWN_COMMAND`、`E_ENTRY_PATH_AMBIGUOUS`、`E_ENTRY_EXTRA_ARGUMENT` |
| 版本 | `E_VERSION_MISSING`、`E_VERSION_NOT_INTEGER`、`E_VERSION_UNSUPPORTED`、`E_VERSION_LEGACY` |
| schema | `E_UNKNOWN_FIELD`、`E_DUPLICATE_KEY`、`E_MISSING_FIELD`、`E_RANGE`、`E_TYPE_MISMATCH`、`E_ENUM`、`E_CANONICAL_FORM` |
| 角色 | `E_ROLE_AMBIGUOUS`、`E_ROLE_SECTION_FORBIDDEN` |
| 秘密/授权 | `E_SECRET_EMPTY`、`E_SECRET_TOO_LONG`、`E_SECRET_NUL`、`E_UNUSED_SECRET` |
| 定位符 | `E_ENDPOINT_UNSUPPORTED_SCHEME`、`E_ENDPOINT_INVALID_DIRECT`、`E_ENDPOINT_INVALID_WSS`、`E_ENDPOINT_ADVERTISE_MISMATCH`（映射 `V4Endpoint` 的 `UnsupportedScheme`/`InvalidDirect`/`InvalidWss`，只附加位置） |
| 保活 | `E_WS_KEEPALIVE_SCOPE`：Direct Edge 显式设置 WSS 保活；`E_DIRECT_KEEPALIVE_SCOPE`：WSS Edge 显式设置 Direct 保活 |
| 监听 | `E_CORE_LISTENER_COUNT`、`E_CORE_LISTENER_DUPLICATE_TRANSPORT`、`E_CORE_LISTENER_BIND_DUPLICATE`、`E_LISTENER_BIND`、`E_LISTENER_FIELD_SCOPE`、`E_LISTENER_CREDENTIAL_PAIR` |
| 地址 | `E_ADDRESS_NOT_HOST32`、`E_POOL_NOT_CANONICAL`、`E_POOL_OVERLAP`、`E_STATIC_IN_POOL`、`E_STATIC_DUPLICATE` |
| 路由 | `E_ROUTE_PREFIX`、`E_DEFAULT_ROUTE_UNSUPPORTED` |
| 限额或能力 | `E_RANGE`、`E_FEATURE_PENDING` |
| 文档边界 | `E_DOC_TOO_LARGE`、`E_SHARD_TOO_LARGE`、`E_SHARD_COUNT`、`E_SHARD_EMPTY`、`E_SHARD_NAME`、`E_SHARD_KIND` |
| 文件 | `E_FILE_READ`、`E_FILE_NOT_REGULAR`、`E_FILE_SYMLINK`、`E_FILE_PERMISSIONS`、`E_FILE_OWNER`、`E_FILE_LINK_COUNT`、`E_ANCESTOR_UNSAFE`、`E_FILE_CHANGED_DURING_READ` |
| 平台/输出 | `E_PLATFORM_RUNTIME_UNSUPPORTED`、`E_PLATFORM_SECRET_CONFIDENTIALITY_UNVERIFIED`、`E_HASH_UNAVAILABLE`、`E_REDACTED_REQUIRED` |
| 生命周期 | `E_RELOAD_NONRELOADABLE`、`E_RELOAD_REJECTED_KEEPING_OLD`、`E_DIR_EDGE_SINGLE_FILE`、`E_RUNTIME_NOT_WIRED` |

---

## 21. 本契约不做的事

1. 不定义任何秘密/凭据/证书的编码格式、算法或线格式。
2. 不定义 v4 的传输、多路复用、状态机、地址分配、撤销传播（Phase B–F）。
3. 不把任何示例写成“可运行”；占位符不能被任何解析器当作合法秘密。
4. 不承诺与 v3 的互通、回退或双栈；两阶段内两个入口并存但语义隔离，Phase D 单路替换。
5. 不声称任何验收已通过；A/B/C 的分界见 §12。
