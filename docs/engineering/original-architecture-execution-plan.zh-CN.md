# Boreas v4 按原架构完整推进总文档（实施路线、差距清单、阶段计划与验收标准）

> 版本：v1.0（2026-12-27）  
> 基准提案：[`boreas-original-architecture-proposal.zh-CN.md`](boreas-original-architecture-proposal.zh-CN.md)（用户提供的最开始架构改进方案 v2，下文简称“原提案”，引用 §章节 即指该文件）  
> 代码基线：`main` @ `ad754f9`（已含 PR #11～#15：动态租约、PQ E2E 业务转发、离线追加签发 CLI、Core 侧 freshness probe/撤销 halt、RouteGrant 主体绑定与前缀交集、服务端口 ACL 流跟踪）  
> 当前 `main` 已验证 CI 证据：`Workspace CI` run `52072260321` success；`Linux tunnel and network acceptance` run `52072260333` 全部步骤 success（含 OpenSSL 4.1.1 全量 Clippy/测试、真 TUN 动态租约安装清理、`two_netns_full_processes_forward_udp_over_kernel_tun` 双 netns 完整进程内核 TUN UDP E2E）。

---

## 1. 核心判断与总体路线

### 1.0 用户最高裁定（2026-12-27）

> **“Next 文档的功能要实现都要有，方式可以不一样以减小改动量这没问题。”**

本条为最高实施原则，凌驾于前文任何“必须按提案指定内部实现”的字面理解之上：
1. **功能面 100% 全覆盖**：原提案列出的所有产品能力一个不少，全部要落地并通过验收——
   - 最多 Direct + WSS 两个统一入口、单连接多路复用各类协议流；
   - 独立设备身份与共享组凭据并存、长期离线后凭据不变即可重连、接入撤销与身份吊销区分且不自动恢复；
   - 静态地址、DHCP 动态地址、混合模式并存且连接资格与地址来源正交；
   - 自动 TUN/地址/网段路由配置与退出清理、路由意图与授权交集、不覆盖用户现有网络配置；
   - 一次性 `boreas-enroll://` 邀请链接（期限、原子次数、事务幂等与断点恢复窗口、受限在线签发、Direct/WSS 同构、生成与手工同构的自包含 TOML）；
   - 任意 Core 可撤销任意 Edge（`EdgeAccessRevoker`），在线 Core 收到有效撤销立即（目标毫秒级）本地执行、Core–Core 经优先事件通道传播与逐 Core ACK、重启先对账；
   - 多 Core 分池防重复分配、endpoint 故障切换、地址策略（默认动态可换址、静态预留保固定）；
   - **手工与邀请都只需“一个 TOML 文件 + `boreas <config>` 启动”**（Edge 普通配置收敛到 `endpoint`/`[credential]`/`[trust]` 三块，静态只多一行 `address`；Direct/WSS 仅差 endpoint 一行；Core 单文件含 WSS 证书与全部信任配置，可选目录分片且哈希与单文件一致）；
   - WSS 随机路径与浏览器回落页、私密脱敏导出、退役 v1–v3 多端口运行时与迁移审核工具。
2. **实现方式允许等价替代（减小改动量优先）**：内部编码、文件字段名、函数分层、线程模型、消息帧格式不必拘泥于提案示意写法，优先复用仓库已验证的密码学对象、`Lane` 多路复用、`Material`、`SessionBridge`、`InvitationLedger`、`ReconciliationScheduler` 等组件，只做最小改动实现等价且安全的语义。下方 1.3 节给出逐项功能 → 低改动等价实现映射。

### 1.1 结论：走路线 A（保留已验证引擎，收敛用户模型与运行时架构），对外严格对齐原提案

不重写底层加密 wire、不把已有的 PQ E2E、租约状态机、撤销账本推翻重来（即不走代价极高的 Phase A 全量重做 wire 路线）；但**所有用户能感知的配置、拓扑、生命周期和对外行为必须严格对齐原提案**，不再把内部签名对象的拼装责任转嫁给用户。

为什么选路线 A：
- 现有 v4 已具备原提案要求的大部分底层安全原语和 8 类逻辑流：`Lane::{Public=1, Enroll=2, Control=3, Attach=4, Address=5, Business=6, Event=7, Revoke=8}`（见 `crates/boreas-tunnel/src/v4_credit.rs:48-65`），且已经实现单连接上的流复用（`SessionBridge` / `BusinessSession`）、双向 PQ E2E、动态租约 `ALLOCATE→ASSIGN→SignedAck→AckResult`、续租/释放、地址池磁盘持久化 owner、撤销账本/ACK/优先事件对象、目录分片合并与规范哈希（`merge.rs`/`canonical.rs`）、以及离线邀请事务账本 `InvitationLedger`（`crates/boreas-pki/src/v4_enroll.rs`，约 2000 行，已实现原子核销次数、PREPARED/ISSUED/DELIVERED、幂等恢复与恢复窗口、 fencing，但尚未接入运行时）。
- 目前偏离原提案的地方主要集中在 **配置耦合、Core 单会话串行循环与单 TUN 假设、Edge 只能发去 Core VIP 的逐包规则、撤销传播用轮询代替优先事件流、在线 enrollment 未接运行时、旧 v3 CLI 残留**。这些都可以在保留已验证密码学引擎的前提下逐阶段重构并真实验收。

### 1.2 不可妥协的安全底线（“消除未接线缺口” ≠ 取消安全拒绝）

原提案 §14 的 24 条安全不变量与仓库已有校验必须保留：
- NetworkRoot 私钥永不上线 Core、不进配置、不进链接；Core 只持有受限的 `CoreOperational`、`EdgeAccessRevoker`、`Status` / 受限签发权限（§13.1.6、§10.5）。
- 拉取来的任何公开签名对象都必须用 Edge 本地独立配置的 `root-pin`（指纹）和 `policy` 独立验签；**绝不因为从当前 `endpoint` 收到就信任**（§14.8、§14.22）。
- 地址不证明身份；静态地址与动态地址都走同一凭据认证与当前 `Attachment`（§7、§14.3、§14.5）。
- 撤销接入（`RevokeAccess`）与吊销身份（`RevokeIdentity`）严格区分，均**不自动恢复**；旧 Session/随机数/密文/epoch 永不复活（§7A.2、§14.13、§14.18）。
- 数据面 ACL 与系统路由解耦：OS 里有 `10.20.0.0/16 dev boreas0` 不代表任意源 IP 或任意伪造包都能转发（§9.5、§14.11）。

### 1.3 原提案全部功能 → 低改动等价实现总映射表（功能 100% 覆盖，一个不落）

| 原提案功能项 | 章节 | 低改动等价实现方式（复用现有引擎） | 落地阶段 |
|---|---|---|---|
| Direct/WSS 最多两个统一入口、无按服务分端口 | §4.1 | 已有：`schema.rs` 限制 1~2 个 `[[listen]]` 且 transport 唯一，单 socket 单传输；P4 删除 v3 旧多端口运行时。 | 已有 + P4 清理 |
| 单连接多路复用 Public/Enroll/Control/Attach/Address/Business/Event/Revoke 八类流 | §4.4 | 已有 `Lane` 1–8 与 `SessionBridge`；P2 把 `Lane::Enroll`（邀请）与撤销通知接入现有连接流泵，复用同一 socket，不新开监听端口。 | P2 |
| 流背压、优先级、控制不被业务饿死、REVOKE 不被大数据流阻塞 | §4.5 | 复用 `SessionBridge` 现有 per-lane credit/window；事件循环每轮先处理撤销/控制流、限制每轮业务包配额（如每轮最多 64 包），写慢流/零窗口下撤销与控制延迟测试。 | P1 基础 + P2 强化 |
| 独立设备身份与共享组凭据并存、统一 ATTACH、静态/动态资格正交 | §6、§7 | 独立设备沿用现有 ATTACH；共享组在同一 ATTACH 增加“组凭据 + 每次连接独立 SessionID”验证分支（复用 `Principal::Group`），会话映射键用 `(GroupID, SessionID)`，动态照旧走 `ADDRESS`。 | P3 |
| 长期离线后凭据不变即可重连（未撤销前提）、旧会话不复活 | §11.2、§14.13 | 已有 `run_with_retry` 退避重连 + 每次全新 ATTACH 随机数/SessionID；补强：动态租约过期回收后自动重新 `ALLOCATE`（当旧租约已过期时重置本地已过期 ClientState 而不是报 epoch 冲突卡死），`RevokeAccess` 后持久拒绝自动重连直到新 `access_epoch`。 | P1/P2 |
| 静态预留与动态池混合、动态开关 | §8.2–8.4 | 已有 `[addressing] dynamic`/`pool`/`static` 与 `E_STATIC_IN_POOL` 防重叠、磁盘 owner 与隔离期；P1 补静态极简 Edge 打包与双模式同时接入测试。 | P1 |
| 自动网段路由（免逐条 `/32`）、冲突保护、退出只清自身对象 | §9.1–9.3 | 接入后自动装覆盖网段路由（如 `10.20.0.0/16`），`[routing].accept` 与授权前缀交集自动装远端网段；`LinuxNetGuard` 按 ownership 精确回滚自身对象，共享 TUN 由进程级 owner 统一退出清理。 | P1 |
| 极简 Edge 单文件 TOML（三块配置，静态只多一行 `address`） | §13.2、§13.5、§16.5A | **`bvc1:` 打包进 `[credential].private`**（<32KB），`Material::from_config` 内存拆包后走原有验签；用户 TOML 零 `[hop]`、零 `[business]`、零 `route-grant`。 | P1 |
| 手工配置与邀请链接生成同构配置 | §10.3、§13.3、§16.5A | 手工签发 CLI 与 `boreas enroll` 客户端调用同一个 `write_minimal_edge_toml` 序列化函数（同一 `bvc1:` 编码器），两者输出模型 100% 一致（仅各自独立私钥/endpoint 按链接不同而不同）。 | P1 编码器 + P2 共用 |
| Core 单文件与可选目录分片同哈希 | §13.1、§16.5B | 已有 `merge.rs`/`canonical.rs`/`load.rs`；补全 §16.5B 测试矩阵与 `config check/show/digest` 一致性验收。 | P1/P4 |
| 一次性邀请链接（次数、期限、幂等、恢复窗口、受限在线签发） | §10、§16.5 | 服务端直接嵌入已有 `boreas_pki::v4_enroll::InvitationLedger`（原子核销/恢复/持久化/恢复窗口全部已实现）到 `Lane::Enroll` 流处理器；签发复用 `control_provision`/`provision_edge_cli` 现有签名函数，增加对客户端 `DeviceIdentity` 公钥的 CSR 私钥签名 PoP 校验；链接秘密放 URL `#fragment`；新增 CLI `boreas invite create` 与 `boreas enroll`。 | P2 |
| 任意 Core 撤销任意 Edge、RevokeAccess / RevokeIdentity 区分、立即执行与逐 Core ACK | §7A | 复用 `RevocationLog`/`FenceIndex`/`RevocationOwner`；补：1) 会话内/控制流即时签名撤销通知推送至 Edge，本地验签后毫秒级停流清路由并持久标记；2) `AccessRevoked` 阻止自动重连、只有更高 `access_epoch` 的新授权可解锁，`IdentityRevoked` 永远拒绝直到重新签发身份；3) `boreas revoke` 管理命令与各 Core ACK 状态输出。 | P2 |
| 多 Core 分池与 endpoint 故障切换 | §8.5、§11.3、§12 | Edge `endpoint` 兼容单字符串并支持 `endpoints` 数组；`run_with_retry` 轮换 endpoint 完整重走 TLS/HELLO/ATTACH（不复用旧 socket/密文）；各 Core 用不重叠池前缀（启动校验自身池归属）。跨 Core 互访通过 Core–Core 加密会话转发。 | P3 |
| WSS 随机路径与回落页、不静默降级 Direct | §5、§11.3、§16.6 | 已有 `fallback-page` 与路径校验；切换 endpoint 时按 scheme 精确选择 Direct/WSS，WSS 失败只重试 WSS 候选，不回退未配置 Direct。 | 已有 + P3 验证 |
| 脱敏预览与秘密防泄露 | §13.4、§13.1.6 | 已有 `Secret` 类型脱敏；补对 `bvc1:` 打包凭据和私钥键在 `show --redacted`/日志/错误串中的强制无泄露测试。 | P1/P4 |
| 退役旧 v1–v3 与迁移审核工具 | §0、Phase G | P4 删除 `node run`/`pki v3-prepare`/旧 `daemon` 多端口路径与不接 v4 的占位 TUI；提供只读 `boreas migrate` 解析旧文件生成待审极简 TOML（不自动启动）。 | P4 |

---

## 2. 当前实现与原提案的真实差距（逐条核实代码后的精确对照）

### 2.1 配置模型与单文件启动（对应原提案 §13、§16.5A、§16.5B）

| 原提案要求 | 代码现状与证据 | 差距判定 |
|---|---|---|
| Edge 普通 TOML 只含 `endpoint`、`[credential].private`、`[trust]`；动态无 `address`，静态仅多一行 `address`（§13.2.1–13.2.3、§13.5） | `schema.rs:572` 的 `hop` 是 `Option<Table>`，结构检查允许省略；但 `material.rs:341` 第一行就是 `let hop = config.hop.as_ref().ok_or(MaterialError::MissingHop)?`，`Material::from_config` 强依赖 `[hop]` 里的 `core-hop`、`access`、`edge-hop` 或 21 键动态束；动态 Edge 还被强制要求 `[credential].device-ed25519-private` + `device-mldsa65-private`（`model.rs:481-488`）。当前 `provision-core` / `issue-dynamic-edge` 生成的 Edge TOML 也把这些内部键全部写进文件。 | **偏离严重**：用户配置层背着内部材料清单（正是提案 §13.5 明令删除的“外部凭据/公共网络材料目录”变体）。 |
| 启动只需 `boreas <config>`，状态自动放在派生受限位置（§13.1.6、§13.2） | `boreas <path>` 已接入 `config/v4` 运行时（`run.rs` `native::start`），状态根自动派生 `/var/lib/boreas/v4/<net_hex>/<role>/<instance>` 并做 `0700`/`0600` 校验。 | 基础已符合，无需重做；文档中旧 TUI `doctor`/`menu` 等需明确分层或退役。 |
| Direct 与 WSS 对 Edge 完全同构，只改 `endpoint` 一行（§13.2.5） | schema 与 `dial_edge` 已支持 `direct://IP:port` 与 `wss://host[:port]/path` 两种 `endpoint`；Direct 上 `random-path` 拒绝、WSS `random-path=true` 拒绝。 | 基础已符合；邀请生成与配置切换测试需补“两配置除 endpoint 外逐字节相同”断言。 |
| 共享组凭据 `[credential].private` 安装到多台机器并发接入（§6.4、§13.2.4、§16.3） | `model.rs` 的 `credential` 是单 `Secret` 字符串，PKI 有 `v4_access`（支持 `SubjectIdentity` / `Principal::Group`）与 `v4_business_session` 组策略接口，但 ATTACH 生产路径当前强绑定单个设备 `peer.node_id() == initial_access.device_id() == grant.device_id()`（`v4_attach_session.rs:1077-1080`）。 | **未实现**：目前只支持独立设备凭据。 |
| Core 单文件包含一切（除 NetworkRoot 私钥），可选目录分片与单文件规范哈希相同（§13.1、§16.5B） | `merge.rs`、`canonical.rs`、`load.rs`（支持单文件或目录合并后走同一 `schema::parse_document`）、`boreas config check/show --redacted/digest` 已存在。 | **大部分已具备**；需补验收矩阵 §16.5B 的“单文件↔分片互转同哈希、乱序文件名不影响结果、未知/备份/软链拒绝”专项测试，以及检查 `[core.control]` 子表名与提案示例中的公开证据区块命名是否需兼容别名。 |

### 2.2 数据面：多 Edge 并发、Edge↔Edge 互访与自动路由（对应原提案 §4.5、§9、§16.1、§16.4）

| 原提案要求 | 代码现状与证据 | 差距判定 |
|---|---|---|
| 单 Core 同时长期服务多台 Edge，控制/续租不被单个慢业务流饿死（§4.5） | `run.rs` 的 `run_path` 对 Core 执行一次 `accept_core → attach_core → drive_live`；`business_live::run_session_loop` 是一个内部 `loop { ... sleep(2ms) }` 直到租约过期/对端断开/max_duration 才返回，**返回前 Core 不会再次调用 `accept_core`**。因此当前一个 Core 进程同时只能长期服务 1 台 Edge 的 BUSINESS 泵（后续连接在 TCP backlog 排队但无人受理）。 | **核心阻断缺口**：单 Core 多 Edge 长期并发未实现。 |
| 自动网段路由（无需逐条 `/32`），覆盖全网在线节点互访（§9.1、§9.2、§13.4） | `linux_net.rs` 安装 TUN 和单地址；`run.rs::install_tun_and_routes` 仅 Edge 端安装 `RouteGrant` 推导路由；Core 端 `install_overlay_vip_tun` / `apply_core_overlay_network` 每次会话都新建一张 TUN 并装 `core_vip`（若同时多会话会撞同一张接口地址和路由冲突）。`LivePacketAuthority::evaluate_packet` 强制 `to_peer` 包 `src==local_ip && dst==remote_ip`（Core 上 `local_ip=core_vip, remote_ip=edge_ip`；Edge 上 `local_ip=edge_ip, remote_ip=core_vip`）。 | **只能 Edge↔Core VIP 点对点通信**：Edge 发包给另一台 Edge 的租约 IP 会被本端 `dst != remote_ip` 直接拒绝；Core 也没有把包从 Edge 1 转给 Edge 2 的机制。 |
| 数据面受会话/E2E、源地址所有权、目标撤销状态、目的前缀与 epoch 约束（§9.5） | 现有 `LivePacketAuthority`（源/目的 IP 对 + 协议端口 ACL + freshness gate + E2E）与 `Binding_check`（租约/release/过期）已落地；Minimax/主控已把端口 ACL 升级为“允许任意非零源端口访问已授权服务端口 `P`，有界 4096 流表放行精确反向五元组”。 | 基础良好；需要把目的 IP 规则扩展为“本端 IP 或授权覆盖网段内的对端节点 IP”，并在 Core 路由转发层增加“源 IP 必须等于发送会话绑定的租约/静态 IP”防伪造检查。 |
| 配置默认不要 `[business]` 端口表、`route-grant` 四键、`[routing].accept` 手填（§13.2、§13.4） | `BusinessConfig` 默认 `enabled=false`（`model.rs` `Default`），不填 `[business]` 时 `run.rs` 走 `drive_business`（旧控制泵，拒绝 `DataReady`/`Open` 非 Event 流），**不会转发普通 IP 业务包**；启用转发还必须配置 `allowed-udp-ports`/`allowed-tcp-ports` 非空和 `route-grant`。 | **默认不转发业务**：与“接入即自动配置 TUN 和路由并提供加密业务通信”的目标体验不一致。 |

### 2.3 身份、撤销、在线 enrollment 与多 Core（对应原提案 §6、§7A、§8.5、§10、§11）

| 领域 | 代码现状与证据 | 差距判定 |
|---|---|---|
| 即时撤销：`Lane::Revoke` 优先事件流、毫秒级本地执行（§7A.3、§14.17） | 库层已有 `v4_revoke_event`（`Event { Target, Operation }`、`verify_current`）、`v4_revocation_log`、`RevocationOwner`、`CoreStartup`。PR #14 已做到 **Core 侧** 每 100ms 轮询 `FenceIndex`/`RevocationLog` + `core_cleanup` 原子置 `halt` 停会话（秒级以内、有上限 100ms 延迟，非立即推送）；`business_live::handle_runtime_event` **没有处理 `Lane::Revoke` 或会话内撤销通知流**（非 `Lane::Address` 的 `Open` 一律 `reset_control`），Edge 侧在被撤销时只会在对端关闭、续租失败或租约到期时停止。 | 本地账本执行已有基础，但**不是事件推送通道**，Edge 不实时收到撤销事件，也未实现 `RevokeAccess` vs `RevokeIdentity` 在接入门的持久区分重授权规则。 |
| 任意 Core 撤销任意 Edge（`EdgeAccessRevoker`，§7A.1） | `revocation_runtime.rs` 已有 `RevocationOwner`、`Principal::Device`/`Group`、Core–Core 对账与撤销同步。 | 权限模型在库层存在；需验证跨 home Core 的撤销权限 scope 是否覆盖全网 Edge，并暴露明确的管理命令（离线签名提交或经已授权管理流提交）与逐 Core ACK 查询输出。 |
| 一次性邀请链接 `boreas-enroll://`（§10、§16.5） | `schema.rs` 允许 `[enrollment] enabled=true`，但 `run.rs:2219-2227` 启动门对 `enrollment.is_online()` 返回 `E_RUNTIME_ENROLLMENT_NOT_PROVISIONED`，对 `enabled` 返回 `E_RUNTIME_ENROLLMENT_UNSUPPORTED`；`enrollment.rs` 的 `OnlineEnrollmentHandle::admit_unprovisioned` 硬拒。`Lane::Enroll` 在 v4 运行时无服务端处理器。仓库已有 `boreas-pki/src/v4_enroll.rs` 的 `InvitationLedger`（`claim`、`propose_issuance`、`commit_issuance`、`recover`、`mark_delivered`、`fence`），以及 `v4_device_identity` 签发逻辑和 `issue-dynamic-edge` 离线签发函数。 | **邀请账本已写好但未接线**；缺 `Lane::Enroll` 线上流协议、CSR/PoP、受限在线签发密钥（`IdentityAuthority`/`Enrollment` 权限 grant）托管、链接格式与客户端 `boreas enroll <link>` 安装流程。原提案中的 `[enrollment]` 配置块语义应明确：原提案是**管理端离线/CLI 创建邀请**，普通运行 `core.toml` 不应被迫写复杂邀请子表，建议以 `boreas invite create/list/revoke` 管理命令为主，`[enrollment]` 旧配置块在简化后映射到同一邀请账本或明确保留兼容模式。 |
| 多 Core 分池、故障切换与跨 Core 连通（§8.5、§11.3、§12） | Core–Core 对账（`ReconciliationScheduler`、`SharedCoreAcceptor`、peer-hop/LSA）已在 Core 多成员启动和运行中运行；`mesh_route`/`mesh_relay`/`failover` 在 tunnel crate 有组件；但 `model.rs` Edge `endpoint` 是单值（不是列表），`run.rs` Edge 失败后 `run_with_retry` 只对同一 `endpoint` 重试；动态池是单一 Core 的 `pool`（`Pool` 绑定单 `CoreId`）。 | 未实现 Edge 多 endpoint 自动故障切换、跨 Core 地址/路由宣告与跨 Core 业务转发。原提案默认策略是**各 Core 用互不重叠池、切 Core 允许换动态 IP、业务流明确重建而不复用旧密文**，可以不走“共享动态池强一致性”的复杂路线（§8.5、§8.6）。 |
| 旧 v1–v3 CLI 与多端口残留（§0 第 4 条、Phase G） | `main.rs` 仍分发：`node run`（v3 `node_v3::run` 多监听端口模型）、`pki v3-prepare`、`config-check`、`config-migrate`、`config-save-candidate`、`console`/`menu`/`doctor` 等大量 v3 管理菜单；`cli.rs` `USAGE` 仍写旧命令。 | **未退役**。按提案应在 v4 自包含闭环验收后清理运行时旧入口，保留只读迁移/审核导出工具。 |
| 24 项生产门禁 `gates.json` | 保持 `production_approved: false`、24 个 `G-*` 全 `open`。 | 属于发布审计/证据门槛，不影响用户运行，但功能对齐后必须按矩阵补证据逐项关闭。 |

---

## 3. 总体技术架构：目标运行模型

### 3.1 用户面配置模型（对齐 §13）

**普通 Edge（动态地址）自包含 TOML 完整形态：**
```toml
version = 4
endpoint = "direct://203.0.113.10:7443"   # 或 wss://core.example.com/<random-path>

[credential]
private = "<私有凭据封装>"                  # 见 3.2 凭据封装格式，单字符串承载所需私钥

[trust]
network = "<32 位小写 hex NetworkID>"
root-pin = "<64 位小写 hex NetworkRoot pin>"
policy = "<base64 双签 NetworkPolicy>"
```

- 静态地址 Edge **只多一行** `address = "10.20.1.20"`（或 `/32` 规范化输入；与 Core 静态分配一致即可）。
- 传输切换：把 `endpoint` 的 scheme 从 `direct://` 改成 `wss://`，**文件其余字节完全不变**。
- 可选高级区块（普通用户不填）：`[routing]`（`accept` 远端网段、`advertise` 本网段、`accept-overlay` 默认 true、`allow-default` 默认 false）、可选的窄化访问控制 `[access]`（若未来定义显式端口 ACL；**不把内部 `RouteGrant` 4 键或 21 键 `[hop]` 当普通配置暴露**）。
- `[hop]` 在过渡期保留为**可选覆盖/兼容字段**：存在时走原有离线自包含路径；省略时走“**在线拉取公开签名证据 + 本地缓存**”路径。Core 的 `core.toml` 同样是单文件包含 `[[listen]]`、`[node]`、`[trust]`、`[addressing]`、`[core.control]`（公开签名授权与撤销权限，绝不含 NetworkRoot 私钥）。

### 3.2 `[credential].private` 凭据封装（向后兼容）

为了不强迫用户管理多把分离密钥，同时不破坏现有 PEM 私钥解析：

1. 普通 RSA/PEM 或单个 Ed25519 PKCS#8 PEM 字符串：保持原解析兼容（带显式 `[hop]` 的旧配置继续使用）。
2. **新封装字符串** `BVC1.<base64url(canonical CBOR/TOML/二进制)>>`（或直接规范化二进制 envelope 编码，推荐**紧凑二进制 envelope + 规范 TOML/JSON 的 `boreas-credential` 域签名可选**）包含：
   - `kind`: `device` | `group`；
   - TLS/命名 hop 所需的本端私钥与证书（若属于静态槽位证书则绑定其公钥）；
   - 设备 Ed25519 私钥（32 字节 seed）与 ML-DSA-65 种子（32 字节）——不再存两条完整大 PEM，减少 TOML 体积；
   - 对应的公开指纹引用（`device_id` 不必手填，由签名 `device-identity`/`access` 材料在拉取时绑定，或由签发器写入公开只读元信息）。
3. 派生设备签名私钥时通过 `PKey::private_key_from_seed` 还原 ML-DSA-65 和 Ed25519 密钥，并与在线拉取/本地验签的 `device-identity` 中公钥**比对一致性**（防止凭据与身份材料错配）。

### 3.3 公开/运行证据携带方式：打包进 `[credential].private`（P1 主方案，零握手协议改动）

**核心思路（最大化减小改动量）**：用户唯一要带走的是一个 `edge.toml` 文件。签发工具把该 Edge 运行所需的**全部非根私钥材料与设备签名私钥**（`edge-hop`/`access`/`core-hop`/`device-identity`/`directory`/`fence` 等公开签名对象 + Edge TLS 私钥 + 设备 Ed25519/ML-DSA-65 私钥）在内存中编码成一个紧凑不透明字符串，作为 `credential.private`（上限 32KB，现有实测打包后约 12–18KB，留足余量）。若超出 32KB 才退回 `[hop]` 兼容模式（正常动态/静态 bundle 实测远低于上限）。

- **读取**：`Material::from_config` 检查 `config.body` 的 Edge 凭据是否带 `bvc1:` 前缀：
  - 若是：内存中解开为键值对，合成与旧版完全相同的 `hop` 表（含 `edge-hop-*`、`access-*`、`core-*`、`device-identity` 等）以及提取 `device_ed25519_private`/`device_mldsa65_private` PEM，填入 `config.hop` 的内存副本（**绝不写回磁盘 TOML**），再调用**现有未改动的 `Material::from_config` 主体验签逻辑**；
  - 若否：走原有 `config.hop` 分支（旧配置 100% 兼容）。
- **结果**：
  - 用户 TOML 只有 `version`、`endpoint`、`[credential].private`、`[trust]`（静态仅多一行 `address`），完全满足 §13.2、§13.5、§16.5A；
  - 单文件拷到任意机器、任何用户目录都能直接 `boreas edge.toml` 运行，不依赖预拷状态目录或新拉取协议；
  - 私钥字段绝不出现在 `--redacted` 输出中（`credential.private` 本身就是 `Secret` 类型，redacted 输出已强制遮蔽）；
  - 不需要新增未认证握手消息，也不存在“公网枚举他人证据包”的风险。

**P2 邀请链接与它的衔接**：`boreas enroll <link>` 从 Core 拿到签好的身份与公开证据后，在客户端本地把私钥和证据打包成同一个 `bvc1:` 字符串写进 `credential.private`，因此**手工签发的极简 TOML 和邀请链接生成的 TOML 格式、字段数、运行路径 100% 完全一致**（满足 §13.3、§16.5A）。

### 3.4 Core 多 Edge 并发数据面架构（单共享 TUN + 单线程事件循环）

由于 `LiveSession`、`BusinessSession`、`CoreTunHub`、`LinuxNetGuard`（内部含 `Rc`/`RefCell`）都是**单线程对象**，不跨线程搬动它们，采用**一个线程上的非阻塞事件循环多路复用多个会话**：

```text
                  ┌─────────────────── Core 主事件循环（单线程） ───────────────────┐
                  │  1. 非阻塞 accept_scan（每轮扫一次 socket，不在会话内长期阻塞）      │
                  │     → 新连接 TLS/HELLO/ATTACH（独立短超时预算）                    │
                  │  2. 共享物理 TUN（1 张：core_vip + 覆盖网段路由 10.20.0.0/16）读取    │
                  │     → 按包目的 IP 查 ip_to_session[目的IP] 投递到对应会话 inbox      │
                  │     → 无在线会话拥有该目的 IP：丢弃（不广播、不串线）               │
                  │  3. 逐个会话调用 pump.step(now_us)：                                │
                  │     - tick_authorized 收发 E2E、心跳、超时检查                     │
                  │     - ADDRESS 续租 / 释放 / AckResult 与 expires 更新              │
                  │     - 撤销 halt / freshness 原子标志检查                           │
                  │  4. 跨会话转发队列（Edge↔Edge 用户态中转，不进内核 TUN 防回环）        │
                  │     - 会话 A 解密出的包：src 必须 == A 的已授权租约/静态 IP           │
                  │     - 若 dst 属于在线会话 B 的租约 IP：直接交给 B 的出站加密队列      │
                  │     - 若 dst == core_vip 或本机管理 VIP：写入物理 TUN（交给内核本机） │
                  │  5. 驱动 ReconciliationScheduler 一轮（非阻塞/有预算上限）            │
                  │  6. 已结束会话 retire：清 ip_to_session、释放地址池租约、           │
                  │     关闭其 socket/stream；绝不动共享 TUN、不删别的会话路由            │
                  └──────────────────────────────────────────────────────────────────┘
```

**为什么“Edge↔Edge 走用户态转投”而不是“写进 Linux 内核 TUN 再靠内核路由绕回”：**
- 如果 Core 把 Edge 1 发来的目的为 Edge 2 的包写进物理 TUN 网卡，Linux 会认为这是本机收到的包，如果本机路由表里 `10.20.0.0/16 dev boreas0`，内核**不会**从同一个接口再原样发回（Linux 默认会对同一接口来的同网段包做 hairpin/ICMP redirect 或不回送），即使能绕回来也会变成明文二次注入，触发防伪造检查或暴露明文给本机其它 socket。
- 在 Core 用户态把解密后的 IPv4 包直接交给目标会话的 `BusinessPackets` 加密通道发给 Edge 2：
  - 全程密文离开 Core（对边缘网络不可见明文）；
  - 不依赖内核 `ip_forward=1`、NAT 或 iptables；
  - 逐包 ACL、源 IP 所有权、双方会话 freshness/撤销 epoch 检查全部在 Core 会话边界强制执行（满足原提案 §9.5）。

**TunView 与 LivePacketAuthority 的修改契约（第一阶段核心）**
- 每个会话的出站/入站地址策略改为基于**会话角色和授权前缀集合**判断，而非单一 `remote_ip`：
  - `PeerPolicy { local_ip, allowed_dst_prefixes: Vec<V4Prefix>, allowed_src_prefixes: Vec<V4Prefix>, allow_non_core_dests: bool }`；
  - Edge 出站（`ToPeer`）：`src == local_ip`（本机租约/静态 IP 严格绑定，防伪造），`dst` 属于授权覆盖网段（如 `10.20.0.0/16` 或 `[routing].accept` 授权前缀；默认包含 `core_vip` 与同覆盖网其他成员 IP）；Edge 入站（`FromPeer`）：`dst == local_ip`，`src` 属于允许的对端前缀（覆盖网段）。
  - Core 端会话的 `TunView` 改为**双向队列接口**：
    - 发给 `core_vip`（或本机其他受管 overlay 地址）的包走物理 TUN 内核入口；
    - 发给其他在线成员租约 IP 的包直接从共享路由表查目标会话并注入目标会话的接收队列（标记“本包已经过 Core 授权中转”，在接收会话侧仍须满足其 ACL 和目标会话 freshness gate，但 `src` 保持为发送端 Edge 的真实 IP 不变，不能伪装成 `core_vip`！）。
  - **因此 `LivePacketAuthority` 在 Core 侧的 `local_ip` 校验不能简单写死 `core_vip`**：对于“Core 本机收发”与“Core 用户态代转”要区分：
    - 传输层身份（E2E 加密身份、PeerIdentity）始终是 `Edge_i ↔ Core`（这是每条链路的 PQ E2E 安全通道）；
    - 内层 IPv4 包头的 `src`/`dst` 在 Edge↔Edge 场景保持终端真实 IP（`Edge1_IP ↔ Edge2_IP`），Core 是加密 overlay 路由器——这正是 WireGuard/Tailscale 类 overlay VPN 的标准工作方式！
  - 实现落点：Core 会话上的 `PacketAuthority` 按方向验证：
    - `FromPeer`（来自 Edge_i）：`src` 必须等于 `Edge_i` 绑定的地址（IP 所有权防伪造），`dst` 必须是 `core_vip` 或 `Core` 已授权可到达的目的前缀（同覆盖网其他 Edge IP / 获授权的网段）；
    - `ToPeer`（发给 Edge_i）：`dst` 必须等于 `Edge_i` 绑定的地址（防止把别的目的包错发给 Edge_i 的地址空间），`src` 必须是 `core_vip`（若来自 Core 本机）或来自另一个已验证在线会话绑定的真实源 IP（在 Core 中转投递前已检查过 `src == 源会话.local_ip`）。
    这样 Edge↔Edge 包的源地址始终是真实发送方租约 IP，接收方 Edge 看到的 `src` 就是 Edge 1 的真实租约 IP、回复给 Edge 1 的包能原路回去，**双向端到端可达**。

### 3.5 默认业务面开启策略（不再默认把业务卡死）

原提案 §11.1、§13.4：接入完成、拿到地址后自动配置 TUN 和网段路由并提供加密业务通信，不要求用户写 `[business]`。

- 将 `BusinessConfig.enabled` 的**默认运行语义**从“false 走旧拒绝泵”改为：**默认 `enabled = true`（E2E 加密业务面自动开启）**，原 `[business].enabled = false` 仅在用户显式写出 `enabled = false` 时才关闭业务面（此时只允许管理/控制，不做普通 IP 转发）。
- 端口 ACL：原提案 §9.5 的数据面约束是“当前 Session、E2E、源地址许可、目标撤销状态、目的前缀/路由授权、身份/epoch”，**没有要求普通配置指定 TCP/UDP 端口号**。因此默认 `allowed-udp-ports` / `allowed-tcp-ports` 为空时，在**上述授权覆盖网段内放行合法非分片 IPv4 流量**（仍然强制源 IP 归属、会话 E2E、租约有效和 freshness 检查）；当用户显式配置了非空端口列表时，才启用严格的端口服务流表限制。这样既不违背提案，又保留高级 ACL 能力。
- 所有 `config check` 的现有显式配置继续兼容；需要更新的只是“默认无 `[business]` 时不要走那个报 `E2eAndDispatcher` 的旧 `drive_business` 拒绝泵”。

---

## 4. 分阶段实施计划、任务包与验收关卡

每个阶段**独立分支、独立 PR、GitHub 真 Linux CI（含内核 TUN / network namespace）全绿后才合并进 `main`**。每个阶段合并后立即更新用户文档（简/繁/英）和本文件状态，绝不把未验收代码写成已支持。

### 阶段 P1：极简自包含 TOML + 多 Edge 共享 TUN 并发 + Edge↔Edge 互访 + 默认自动业务面

**目标用户场景（验收后的真实体验）**
- 管理员用一条命令初始化 Core（或提供正式 CA 离线初始化命令），再为每个新设备签出一个**只有约 12 行**的 `edge.toml`（动态无 `address`，静态多一行 `address`），拷到目标机器 `boreas edge.toml` 启动。
- 多台 Edge（≥3 台）**同时长期在线**，各自拿到独立隧道 IP；每台 Edge 都能：
  - 访问 Core 的隧道 IP（如 ssh 到 `10.20.1.1`）；
  - **直接访问其他 Edge 的隧道 IP**（Edge 1 ↔ Edge 2 UDP/TCP 双向通信）；
  - 单台 Edge 断开或重启，其他在线 Edge 通信不中断；
  - 撤销其中一台后，Core 端立即拦截其流量并回收其路由，不影响其他设备。

**任务包拆分（仅使用 Ember 与 GPT，不用 Minimax）**

1. **包 P1-A（派给 Ember）：`credential.private` 打包解包 + 极简自包含 Edge TOML 生成**
   - 允许范围：新建独立模块 `credential_bundle.rs`（在 `mod.rs` 声明）+ 修改 `material.rs` 顶部 `Material::from_config` 入口（做 `bvc1:` 拆包后委托原有逻辑，不动内部验签代码）、`provision_edge_cli.rs`、`control_provision.rs`（仅在生成 Edge TOML 部分可选输出极简格式）、`cli.rs`（`issue-dynamic-edge` 与 `provision-core` 参数），必要时为单测改 `tests.rs`。**严禁修改 `run.rs` / `business_live.rs` / `business_driver_inc.rs` / `linux_net.rs`（归 GPT）**。
   - 内容：
     - 新格式 `bvc1:`：规范二进制（magic + 版本 + 条目计数 + 每条 `[key_len:u16][key][val_len:u32][val_bytes]`，严格上限：最多 64 条、单值 ≤ 32KB、总解码字节 ≤ 24KB，拒绝重复键/未知多余尾字节/畸形长度），base64 标准编码后前缀 `bvc1:`。解码上限保证不触发 `PRIVATE_CREDENTIAL_MAX = 32*1024` 的字符串长度上限（base64 前原始二进制 ≤ 22KB，base64 后 ≤ 30KB，始终 < 32KB；签发时检查超长报错）。
     - 在 `Material::from_config(config: &Config)` 开头判断：若 Edge 的 `credential.private.expose()` 以 `bvc1:` 开头，解出 `hop` 键值 map（全部为字符串或整数类型：注意 `allocator-epoch`/`edge-device-id`/`directory-head-sequence` 等整数键要还原成 `toml::Value::Integer`，其他还原成 `String`），在内存里 clone 一份 `config` 并填入 `hop`（要求原 `config.hop` 必须为 None，防止混用歧义）以及提取两个 device 私钥 PEM 放入 `credential.device_ed25519_private` / `device_mldsa65_private`，然后执行原有的 `from_config` 内部逻辑（可以把现有函数体抽成私有 `from_config_materialized(cfg: &Config)` 供两个入口调用，行为完全不变）。若 Edge 既无 `[hop]` 又无 `bvc1:` 凭据，返回清晰的结构/材料缺失错误。
     - 升级 `issue-dynamic-edge`：增加 `--minimal`（或默认极简、`--full-materials` 退回旧格式——**为向后兼容已有测试，默认仍带 `--full-materials` 兼容或同步更新测试，推荐 `issue-dynamic-edge` 默认输出极简 TOML 并同步更新其测试断言**），极简模式下：省略顶层 `[hop]`、省略 `device-ed25519-private`/`device-mldsa65-private` 字段、省略 `[business].route-grant*` 四键（因为 P1 默认业务面不再需要用户配 route-grant！但保留 `enabled = true` 或不写 `[business]`，与 GPT 的默认业务策略对齐：**推荐极简模式完全不写 `[business]` 和 `[hop]`，只写 `version`/`endpoint`/`[credential].private`/`[trust]`**！把 `route-grant` 原始四键字节也塞进 `bvc1:` 包内部，在拆包时若存在则同时填进内存副本的 `business.route_grant` 结构，这样旧路由代码还能继续工作！）。设备 Ed25519/ML-DSA 私钥以 PKCS#8 PEM 字符串或 32 字节 seed 编码存入包内（存 PEM 字符串最简单且与现有 `PKey::private_key_from_pem` 代码零摩擦）。
     - 静态 Edge 支持：给 `issue-dynamic-edge` 增加可选 `--static-address <ipv4>`（或在已有参数上扩展），静态模式下顶层写一行 `address = "<ipv4>"`（注意 `schema.rs` 的 `static_host` 接受什么格式先读代码确认：它接受 `10.20.1.20` 还是 `10.20.1.20/32`），并从 Core 的 `[addressing].static` 或离线 `issue_static` 材料生成对应 `static-assignment` 打包进 `bvc1:`（若本期实现静态参数复杂，至少把 `bvc1:` 解包同时支持 `address` 覆盖且写全单测）。
     - `provision-core` 生成的示例 `edge.toml` 也默认改成极简格式（把完整对象打包进 `credential.private`），同步更新三语部署文档中的示例说明。
     - 单元测试（严禁 ML-DSA 静默跳过、临时目录用 `$HOME` 私有目录）：1) 动态极简 TOML 解析后 `config.hop.is_none()`、`config.business` 未启用或空 grant、磁盘文件里没有 `[hop]` 字符串；`Material::from_config` 与 `provision(now)` 成功；2) 直接取磁盘上该 TOML 的字节把 `direct://...` 改为 `wss://example.invalid/x` 后其余字节完全相同；3) 篡改 `bvc1:` 内任一签名一字节或超长/重复键必须 `Err`；4) 极短凭据越界/损坏 base64 不 panic 只报错；5) 原有 `provision_edge_cli` 测试全部适配通过。
2. **包 P1-B（派给 GPT，强时间盒、先推保底 commit）：Core 多会话非阻塞调度 + 共享 TUN + Edge↔Edge 路由与源 IP 防伪造**
   - 允许范围：`run.rs`（会话循环、`run_path`/`run_with_retry` Core 分支、Core 会话调度器）、`business_live.rs`（`CoreTunHub`/`TunView`、`LivePacketAuthority` 策略化 IP 匹配、`run_session_loop` 拆成 `LiveSessionPump` 结构体 + `step()` 非阻塞单轮步进，旧 `run_session_loop` 保留为单会话循环调用同一个 `step()` 以保证兼容）、`run/business_driver_inc.rs`（构造 `LiveSessionPump` 配置并注入会话调度器）、`linux_net.rs`（Core 共享 TUN 一次性创建与多会话清理隔离）、`v4_business_packet.rs` / `v4_business_runtime.rs`（**仅**当 `FromPeer` 允许目的地址不等于 `local_ip` 需要暴露一个不改库 crate 的替代方案受阻时小改，优先在 CLI 层用 `PacketAuthority` 控制并用目标 `TunView` 接收路由）。
   - 关键实现要求：
     - Core 的共享 TUN 在 Core 进程级只创建一次（安装 `core_vip` 与覆盖网段路由），在 `LiveSessionPump` 间共享其 packet IO（通过单线程调度器转发，`Rc<RefCell<...>>` 安全共享，不跨 `Send` 边界）。
     - `LivePacketAuthority` 中 `provider()` 提供的 `SessionPacketFacts` 扩展可选的前缀许可字段（保留原有字段默认值兼容现有构造点）：对 Edge 会话允许 `dst` 属于授权 overlay 前缀（默认 `10.20.0.0/16` 或 policy overlay）而不限于单一 `remote_ip`，但 `src` 入站仍严格校验会话远端绑定 IP；Core 侧允许来自该 Edge 绑定 IP 的包目的为覆盖网内已授权 IP，并按 `ip_to_session` 表决定写物理 TUN 还是投进另一会话的出站方向。
     - 特别注意避免 `TunView` 写回物理 TUN 导致回环：Core 会话收到来自 Edge 1 的包（`FromPeer`）时，由会话层将其交到一个**按包内 `dst` 分发的中转接口**（可以实现一个专门的 `CoreRelayTun` 包装 `PacketIo` 传给 `BusinessPackets`：它的 `write_packet` 不直接写物理 TUN，而是按 `dst` 查 `ip_to_session`——是别的 Edge 就直接放进对应会话的 `peer_to_peer_tx_queue` 作为其 `ToPeer` 待发包，是本机 `core_vip` 才写物理 TUN！这样从 `BusinessPackets` 视角只是把包“写进 TUN”，但实际上被路由器分到了另一条隧道或内核栈，天然解耦）。
     - 默认开启业务面：`config.business.enabled` 在未显式写 `enabled = false` 时进入加密业务面，空端口列表在授权覆盖网内放行非分片 IPv4（显式配置端口列表时仍走严格 ACL）。
   - 测试要求（GPT 必须写，主控在 GitHub runner 实跑验收）：
     - 新增 Linux 双 netns（或三 netns：1 Core + 2 Edge，用 `unshare --net --mount --fork` 与独立 sysfs 挂载，参照现有 `two_netns_full_processes_forward_udp_over_kernel_tun` 成熟 harness）测试 `multi_edge_share_core_tun_and_forward_peer_to_peer`：
       1. 启动 Core（默认业务开启配置）+ 两台独立动态 Edge（Edge A、Edge B，不同 `device_id`、不同租约 IP）**同时**在线；
       2. 验证 Core 只创建一张 `boreas*` TUN，两台 Edge 各有一张 `boreas*` TUN 和各自租约 IP；
       3. 两台 Edge 各自绑定**随机源端口**向 Core 的 `core_vip` UDP echo 发 10 个包，全部收到回包（验证并发与 ACL）；
       4. **Edge A 向 Edge B 的租约 IP 发 UDP 包，Edge B 原样收到（或经 echo 回复 Edge A 收到）**（验证 Edge↔Edge 中转）；再验证 Edge B → Edge A 反向也通；
       5. 杀掉 Edge A 进程（SIGKILL）后等待其会话超时清理，Edge B 继续与 Core 通信成功（验证互不干扰）；Edge A 重新启动重新连上，拿到有效租约后恢复与 Edge B 通信；
       6. 测试进程退出清理后，各 netns 内不残留 Boreas 创建的路由或孤儿地址。
     - 保留并通过原有全部 `two_netns_full_processes_forward_udp_over_kernel_tun`、`post_handoff_business_forwards_e2e_packets_enforces_acl_and_renews_lease` 等测试（需要更新旧测试对默认 `[business]` 行为假设的地方要逐条核对，不能靠删测试蒙混过关）。

**P1 合并门禁（我亲自执行）**
- 本地：全 workspace `clippy --all-targets -- -D warnings`（默认 features 与 OpenSSL inner-tls features）零警告、`boreas-cli` 全量单测通过；
- GitHub：`Workspace CI` + `linux-system.yml`（push 到合并候选分支 dispatch）全部 success，且日志中确认新增的 `multi_edge_share_core_tun_and_forward_peer_to_peer` **真实执行**（非 env skip），双 Edge 并发、Edge↔Edge 回包计数断言通过。

---

### 阶段 P2：一次性邀请链接入网（`boreas-enroll://`）+ 事件推送式优先撤销

**目标用户场景**
- 管理员在 Core 机器上运行一条命令：
  `boreas invite create --max-uses 1 --ttl-hours 24 --dynamic`（或 `--address 10.20.1.20`）
  输出一条链接：`boreas-enroll://v4?endpoint=direct%3A%2F%2F203.0.113.10%3A7443&network=...&pin=...#invite=<id>&secret=<高熵秘密>`（秘密放 URL fragment，不进 HTTP path/普通日志，符合 §10.2、§16.6）。
- 新机器执行：`boreas enroll "<链接>" --output /etc/boreas/edge.toml`，自动完成本地密钥生成、连 Core（Direct 或 WSS，只看链接里的 endpoint）、走 `Lane::Enroll` 流提交邀请证明和公钥 PoP、服务端核销次数并签身份、客户端验签后写出**与手工完全同构的极简自包含 TOML**（§13.3）。之后正常启动 `boreas /etc/boreas/edge.toml`。

**实现要点（充分复用仓库已有组件，不重写账本）**
1. **账本直接复用 `crates/boreas-pki/src/v4_enroll.rs` 的 `InvitationLedger`**（它已实现 `claim` / `propose_issuance` / `commit_issuance` / `recover` / `mark_delivered` / `sweep` / `fence`、可用次数原子核销、相同事务 ID + 相同公钥幂等返回同一结果、不同公钥无法抢占、恢复窗口与持久化 fencing）。不再使用 `enrollment.rs` 里那个 `admit_unprovisioned` 硬拒的半成品 `OnlineEnrollmentHandle`（可在确认引用后合并/退役它）。
2. **受限在线签发密钥**：
   - Core 启动时需要一个由 NetworkRoot 离线签发的受限签发授权（`IdentityAuthority` / `Enrollment` 权限，scope 限制：只签 Edge 角色、指定 home Core/池范围、限定 TTL、**不含 NetworkRoot 私钥**，§10.5）。
   - `provision-core` 扩展为可选生成/导出 Core 的受限签发密钥文件（放在 Core 状态目录 `0600`，**不写进 Edge 配置**）；生产 Core 离线工具签发一个受限 EnrollmentAuthority 授权并附私钥给对应 Core。
   - Core 在 `Lane::Enroll` 流上接收 CSR/PoP（公钥 + 私钥对挑战签名证明）+ 邀请 ID/秘密 HMAC/签名证明 + 事务 ID：
     - 先验证邀请秘密（比对秘密哈希，恒定时间比较）、有效期、剩余次数，再调 `InvitationLedger::claim` 原子锁定次数；
     - 服务端签 `DeviceIdentity`（或共享组 SessionGrant）+ `InitialAccess`（动态则提供池与策略，静态则附带 `StaticAssignment`）+ 公开 Core 证据，写入 `commit_issuance`；
     - 返回客户端后用 `mark_delivered` 记录交付；若在 ISSUED 后响应丢失，客户端用相同 `transaction_id` 重试 `recover` 获取完全相同的签发结果（字节哈希一致），不会多扣次数。
3. **客户端 `boreas enroll`**：本地生成 Ed25519 + ML-DSA-65 密钥与 32 字节随机 `transaction_id`（先原子写入本地临时状态文件防崩溃丢事务 ID），请求成功并本地验签后组装极简 TOML，在私有目标目录原子写盘（沿用刚修好的私有目录暂存 + `rename` 方案），随后可选自动执行一次连通性自检（连接一次确认 ATTACH 与业务面建立）才报告成功（§10.3、§16.5）。
4. **事件推送式撤销（`Lane::Revoke` / ATTACH 通知流）**：
   - 保留 Core 侧现有的 100ms probe + 原子 halt 作为兜底；
   - 增加 Core 主动事件下发：当本地撤销账本新增 `RevokeAccess`/`RevokeIdentity` 提交或从 Core–Core `Lane::Revoke` 对端收到有效撤销事件时，向当前持有目标设备在线会话的连接（`Lane::Control` 或专用撤销通知流/事件流，带签名 envelope）立即推送撤销事件；
   - Edge 侧 `business_live` / 会话循环收到并**本地验签**（验证撤销签发者是 NetworkRoot 授权的 `EdgeAccessRevoker`、目标匹配本 `device_id`/`session`、防重放序号）后：
     - 立即置 `halt` 并关闭本地 E2E/业务流、清理本地路由（走与 Core 相同的原子退出路径），**延迟目标毫秒级（本地处理后 < 50ms，记录实测分布而非承诺 SLA）**；
     - 将撤销状态持久化到本地状态文件，标记 `RevokeAccess` 未显式重新授权前**不自动重连**（区分 `RevokeIdentity` 长期失效；`RevokeAccess` 需要管理员签发新的更高 `access_epoch` 授权才允许重新 ATTACH），重启进程也不复活旧接入（§7A.2、§7A.4、§7A.5）。
   - 提供明确的管理 CLI（例如 `boreas revoke --core <core-config> --device-id <id> --mode access|identity`）生成并提交签名撤销事件，支持查看各 Core 的 ACK 状态（§7A.3、§14.20），管理输出严格区分“已确认执行”和“未确认”。

**P2 验收标准（全部写进 GitHub Linux CI 实跑）**
- `boreas invite create` 创建次数为 1 的链接，两台不同机器/不同密钥并发抢：恰好 1 台成功，另 1 台被拒且错误码明确；
- 模拟在 ISSUED 后丢弃响应并崩溃：客户端重启后用本地保存的 `transaction_id` 重试，拿回字节完全相同的配置，邀请剩余次数仍正确；
- Direct 与 WSS 链接各自跑通一次完整入网并写出极简 TOML，生成的 TOML 与手工签发的 TOML 经 `config digest` 验证规范哈希/模型一致（§16.5A）；
- 入网完成后立刻用撤销命令撤销该设备：测量从服务端发起撤销到 Edge 进程本地关闭业务流/停止转发的端到端延迟（正常回环网络下记录毫秒级实测值，CI 断言在合理上限内且不等待租约到期）；被 `RevokeAccess` 撤销的 Edge 重启进程后**不会自动恢复业务**，直到管理员签发新的显式重授权；`RevokeIdentity` 拒绝任何显式接入重授权直到重新签发身份。

---

### 阶段 P3：共享组凭据并发 + 多 Core 分池与自动故障切换

**目标用户场景**
- 共享组：管理员签发一份组凭据装进多台客户端，所有客户端用**同一份极简配置**（`endpoint` + 组凭据 + `trust`）同时上线，各自分到不同动态地址（§6.4、§16.3）。
- 多 Core：Core A、Core B 属于同一 NetworkID；不同 Core 分配互不重叠的动态池（例如 Core 1 `10.20.1.0/24`、Core 2 `10.20.2.0/24`）。Edge 可配多个候选 endpoint（向后兼容单字符串，支持数组 `endpoints = [...]` 或签名 endpoint 列表），当前 Core 不可达时自动尝试下一个，**切换 Core 时完整重新认证和 ATTACH**，绝不复用旧会话密钥或旧密文（§11.3）。

**实现要点**
1. **共享组凭据并发**：
   - `model.rs` / `material.rs` 支持 `credential.kind = Group`（封装标记）；
   - ATTACH 验证分支在 `GroupCredential` 模式下：验证组凭据 PoP，但不把 `peer.node_id() == device_id` 当单设备唯一约束；以 `(GroupID, SessionID)` 作为会话唯一键（原提案 §6.4 第 5 点），每次连接签发独立的短期 `SessionGrant`（含独立临时身份/`SessionIdentity`）与独立动态租约；
   - 组静态地址保护：若组凭据配了静态 `address`，同一时刻只允许一个会话持有该 IP（第二个请求同地址直接拒绝冲突，符合 §6.4 共享组限制）；
   - 撤销语义：按 SessionID 撤销只停单个实例，按 Group 撤销停全部该组成员；管理界面和文档明确标注“审计归因到组，不做单设备精确归因”（§6.1、§14.14）。
2. **多 Core 分池与故障切换**：
   - 网络策略或签名目录中为每个 Core 声明不重叠的动态地址池 CIDR（`pool = ["10.20.1.0/24"]` 属于 Core 1，`["10.20.2.0/24"]` 属于 Core 2），Core 启动时校验自身池与分配给自己 CoreID 的签名目录 range 一致；
   - Edge `endpoint` 支持多值（兼容单字符串 `endpoint` 与数组 `endpoints`）：连接失败按指数退避依次切换；WSS 失败**绝不静默降级成未配置的 Direct**（§11.3）；
   - 切到新 Core 后：动态 Edge 重新申请或恢复租约（允许换到该 Core 池里的新 IP，因为路由和每包策略会按新租约 epoch 更新并清理旧路由，§8.6、§14.11）；静态 Edge 验证新 Core 签发的当前 `Attachment`/使用许可，使用许可有效则用原固定 IP；
   - **跨 Core Edge 互访（如果要做多 Core 跨域互访）**：Core A 和 Core B 之间已通过 `Lane::Business` 或 mesh 对账会话互连；Core A 收到来自自己名下 Edge 发往另一 Core 池内地址的包时，走 Core–Core 加密通道转发给 Core B，Core B 再注入其对应 Edge 会话。非重叠池使得路由分发只需一张简单的“池前缀 → 归属 Core”表，安全且无需全局租约锁。若跨 Core 互访作为后续子步，先在 P3 验收“多 Core 各自接入 + Edge 故障切换上线”，再把跨 Core 转发作为 P3-B 独立验收，避免一次塞太大。

**P3 验收标准**
- 同一份共享组配置同时启动 3 个实例：3 个不同 `SessionID`、3 个不同动态 IP 同时与 Core 通信，杀掉其中 1 个不影响另外 2 个；组级撤销让 3 个全停。
- Core 1、Core 2 各配不重叠池；Edge 默认连 Core 1 拿到 `pool1` 的 IP；停掉 Core 1 后 Edge 在退避后自动连上 Core 2、通过新 Core 的完整认证拿到 `pool2` 的 IP 并继续通信；Core 1 恢复期间未同步完撤销账本前不接受新 ATTACH（§7A.5、§11.3）。

---

### 阶段 P4：退役旧 v1–v3 入口 + 迁移工具 + 24 项生产门禁推进

1. **清理旧 CLI 与旧运行时（Phase G、§0 第 4 条）**
   - 从 `main.rs` 移除旧多监听端口 v3 运行时入口：`node run`（`node_v3::run`）、`daemon`/`ctl` 旧 v3 路径、`pki v3-prepare`、`config-check`、`config-migrate` 等 v3 专用命令（若脚本/README 引用需同步清理）。
   - 保留**只读迁移工具**：新增或整理 `boreas migrate inspect <old-config-or-dir>` / `boreas migrate export --out <dir>`：只读解析旧材料，列出可保留公钥/身份、必须重签的授权、无法自动转换的权限，生成**不自动激活**的新极简 Core/Edge TOML 草案（Phase G）。不承诺新旧节点在线互通。
   - `console` / `boreas-easy` 等 TUI 控制台若不接入 v4 实时状态则要么接入 v4 状态视图（显示真实会话数、地址池用量、邀请和撤销状态），要么明确标注为离线配置工具，不允许 `status: foundation_only` 的假占位界面混在用户帮助里。
2. **文档全面收敛**
   - 所有三语 `README*`、`docs/config*`、`docs/deployment/*` 删除复杂的 `[hop]` 手工拼装教程，主教程只保留“Core 一个 TOML + Edge 一个极简 TOML”或“`boreas invite create` + `boreas enroll`”两条路径；
   - `boreas-original-architecture-proposal.zh-CN.md` 保持原文不动作为历史基准，另维护 `docs/engineering/architecture-conformance.md` 逐条映射提案 21 条结论与 24 条不变量对应的代码文件和 CI 测试证据。
3. **生产门禁（`gates.json`）逐项推进**
   - 在功能矩阵全部对齐后，按 `docs/engineering/platform-release-gates.md` 逐项跑真实证据（1 GiB TUN 哈希传输、并发规模与 RSS/CPU 30 分钟、撤销延迟分布与满载优先级、慢流/零窗口不阻塞 REVOKE、跨平台矩阵、外部安全审计），按流程更新 `gates.json`；**未拿到全部证据前绝不改 `production_approved`**。

---

## 5. 工程执行规范（防拖延、防冲突、防假绿）

1. **代理使用约束（用户明确指令）**
   - **只用 Ember（`grok` 槽位，实际模型 Muse Ember 1.1）和 GPT（`GPT` 槽位，模型 GPT 6.2 Sol）**；**彻底停用 Minimax**（此前两次断连/限流事故）。
   - GPT 任务必须给**定死的技术方案与时间盒**（任务书写清要改的函数和已有类型、严禁通读几千行大文件做发散研究、第 15 分钟强制首次 commit + push 保底、总时间 ≤45–55 分钟），剩余测试/收尾由我接手。
2. **Git 与并行隔离**
   - 每个子代理一个独立 `git worktree`（从最新 `origin/main` 切出专属分支），严格划分文件所有权清单；共享文件必须指明“只能改哪个函数/哪几行”或由我主控改接口。
   - 子代理只负责实现、本地测试、commit、push、发 PR，**禁止合并 `main`**；跨分支冲突与合并顺序由我亲自处理。
   - 推送统一使用：`git -c credential.helper='!gh auth git-credential' push ...`（避免 401）。
3. **编译与环境纪律（沙箱教训固化）**
   - 统一使用 `/usr/local/bin/boreas-wt-cargo`（固定 Rust `1.100.0-aarch64-unknown-linux-musl` + `/tmp/pr10-prefix` OpenSSL 4.1.1 静态库含 ML-DSA-65 + `CARGO_INCREMENTAL=0` + 全局 `flock` 串行编译 + `jobs=2`），每个代理固定一个专属 `CARGO_TARGET_DIR`。
   - 禁止 `cp -a` 复制 target 缓存（PRoot 文件保护钩子会阻止删除硬链接副本导致 rmeta 找不到）；BusyBox 工具参数兼容（`flock` 无 `-w`，`timeout` 用 `-k` 不用 `--kill-after`）。
   - 沙箱不能 `unshare --net`（EINVAL），**严禁在本地设置 `BOREAS_FULL_NETNS_TEST` 等环境变量制造 0.00s 假通过**，真内核 TUN/netns 验收一律在 GitHub `linux-system.yml` 跑，并核对日志中的 `... ok` 与实际耗时/回显计数。
   - **测试禁止静默跳过**：不再写 `if PKey::private_key_from_seed(...ML_DSA_65...).is_err() { return; }`，一律 `.expect()`；涉及 `load()` 的临时 TOML 目录必须建在 `$HOME` 下 `0700` 私有目录（不能放 `1777` 的 `/tmp`，非 root runner 会触发 `AncestorUnsafe`）。
4. **进程卫生与清理**
   - 合并 PR 后删除本地与 GitHub 远端功能分支、移除 worktree，保持 `main` 干净快进。
   - 文档在代码验收通过后同步更新到与真实实现一致，绝不把“设计好了”写成“已支持”。

---

## 6. 阶段里程碑速查表

| 阶段 | 核心交付 | 用户可感知结果 | 验收硬关卡 | 状态 |
|---|---|---|---|---|
| P1 | 极简 TOML（无 `[hop]`）、Core 单共享 TUN 多会话事件循环、Edge↔Edge 互访、默认业务开启、源 IP 防伪造 | 一台服务器同时带多台设备组网互访；Edge 配置约 12 行、启动只需 `boreas edge.toml` | 真 Linux 多 netns 3 进程同时在线、Core 与双向 Edge↔Edge UDP 通、单机断开不影响他人、重连恢复 | **启动中** |
| P2 | `boreas invite create` + `boreas enroll` 一次性链接（复用 `InvitationLedger` + `Lane::Enroll`）、受限签发密钥、`Lane::Revoke`/通知流即时推送撤销、RevokeAccess/RevokeIdentity 区分 | 发一条链接给别人即可一键装新机器；管理员一键撤销某台设备毫秒级断网且不会自动复活 | 1 次邀请并发抢只成功 1 次、崩溃恢复幂等返回同结果、Direct/WSS 全跑通、撤销实测延迟与重启不重连 | 待 P1 完成 |
| P3 | 共享组凭据并发（`(GroupID, SessionID)` 独立地址）、多 Core 非重叠池与 endpoint 自动故障切换、跨 Core 转发（P3-B） | 一份组配置装多台机器同时在线；主服务器挂了 Edge 自动切备用服务器 | 3 实例同组并发独立 IP；停主 Core 自动切备 Core 重新认证后恢复通信 | 待 P2 完成 |
| P4 | 删除 v1–v3 多端口旧入口与 TUI 占位、只读迁移导出工具、生产 24 门禁逐项证据闭环 | 干净的 v4 单一产品形态 | 全仓回归 + `gates.json` 对应项有真实冻结 commit 证据后按发布流程关闭 | 待 P3 完成 |
