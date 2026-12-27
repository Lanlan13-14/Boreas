# 非真机闭环验收清单（多核 / 共享入口 / BUSINESS / ADDRESS·ENROLL / RouteGrant·TUN / 旧 CLI 退役 / Actions）

> 基线：`boreas-next-20261213` 仓库**当前代码**重新核对（2026-12-14），不照抄 `full-completion-plan-20261214.md` 旧结论。
> 范围：仅**非真机**（代码级接线 + 单元/集成测试 + CI 验收）。真机/真网/真设备验收另列、不得用本清单冒充。
> 状态图例：`[已实现组件]` = 库/模块存在且有单测，但不等于生产可用；`[未接生产]` = 生产入口未调用/未装配；`[待CI]` = 需 Actions 实跑验证；`[真机]` = 需真机/真实网络，本轮不做。
>
> **时效更新（2026-12-27，PR #11 合入 `7a9b7ea`）：** 本表基线为 2026-12-14，下列旧条目中 C（BUSINESS 数据面未装配/TUN 端点被占用）、D1（`dynamic_address_owner()` 恒返回 `DynamicAddressOwnerMissing`、动态 Edge 必拒）、E（RouteGrant 未进入生产）中描述“恒拒/零实例化/空 plan 走不通”的部分已被 PR #11 取代：进程级 `DynamicPoolRuntime` 与 `CurrentState`、Edge ADDRESS 分配与 ACK、TUN 队列移交 `CoreTunHub`、PQ E2E BUSINESS 转发与 UDP 已在 [Linux CI 52048704059](https://github.com/Lanlan13-14/Boreas/actions/runs/52048704059) 的双 netns 全进程测试通过。**仍未闭环或新发现的精确缺口**（如 `AlwaysLiveGate` 常真、RouteGrant 意图交集与 ownership 真实性、静态 Edge 空 plan、Core 多 Edge 并发、ACL 源端口语义、在线 enrollment 等）已全部重新核实并整理到 [dynamic-business-dataplane-backlog.md](dynamic-business-dataplane-backlog.md)，请以该清单为最新工程待办依据；本表 A/B/F/G 中未被取代的历史条目与生产门 `gates.json` 结论仍保留备查。
> 铁律：**存在 API ≠ 闭环**。每项成功条件都写可核实命令/测试类别，未满足前一律视为未闭环。

---

## A. Core mesh 持续对账 / session 安装与 ACK

| 状态 | 项 | 当前证据（文件 / 函数） | 成功条件（可核实） |
|---|---|---|---|
| [已实现组件] | `RevocationOwner` 对账 API | `crates/boreas-tunnel/src/v4_revocation_owner.rs`：`open`(:176)、`apply`(:252)、`add_reconciliation`(:306)、`poll_reconciliation`(:342)、`retire_expired_reconciliations`(:406)、`disconnect_reconciliation`(:422)、`synchronized`(:441)、`recover_pending`(:282) | `rg "pub fn add_reconciliation|pub fn poll_reconciliation|pub fn synchronized" crates/boreas-tunnel/src/v4_revocation_owner.rs` 有定义；`cargo test -p boreas-tunnel revocation_owner` 通过（类别：owner 单测） |
| [已实现组件] | 对账流与 ACK 状态机 | `crates/boreas-tunnel/src/v4_reconcile_stream.rs`：`SharedRuntime`(:190)、`AckExchange`(:363)、`ack_binding_holds`(:100)、`accept_peer_ack`(:654)、`accept_ack_receipt`(:736)、`ack_completed`(:130) | `cargo test -p boreas-tunnel v4_reconcile_stream` 通过（类别：ACK 绑定/重复拒绝/回执提交单测） |
| [已实现组件] | 对账参数/调用序列（仅数据） | `crates/boreas-cli/src/config/v4/revocation_runtime.rs`：`ReconciliationDriver`(:1464)、`ReconciliationDriverConfig`(:1491)、`reconciliation_driver_config`、`reconciliation_calls`(:1589)、`ReconciliationInputs`(:1611)；`prepare_material`/`start_reconciliation`(:2290) | `cargo test -p boreas-cli revocation_runtime` 通过且断言 `calls[0].starts_with("add_reconciliation")`（:2572）（类别：契约测试，**不证明调度已运行**） |
| [已实现组件] | 启动门与 checkpoint | `revocation_runtime.rs`：`open_core`(:1229)、`CoreStartup::synchronized`(:1189)、`startup_gate`(:1951)、`bind_reconciliation_ingress`(:1846)；`crates/boreas-pki/src/v4_reconcile_checkpoint.rs` | `cargo test -p boreas-cli startup_gate` 通过；单成员 `synchronized` 返 `Ok(true)`（类别：启动门测试） |
| [未接生产] | **无生产调度器调用对账 owner** | 全仓 `rg "add_reconciliation\(|poll_reconciliation\(|retire_expired_reconciliations\(" crates/` 仅命中定义与注释字符串，**零生产调用**；`run.rs` 的 `start_core` 只做 `bind_reconciliation_ingress` + `lifecycle.before_gate()`（`run.rs` ≈:285–304） | `rg "add_reconciliation|poll_reconciliation|retire_expired" crates/boreas-cli/src/config/v4/run.rs` 必须出现**真实调用**（非注释/字符串），且可被测试计数（如 `poll_reconciliation` 被调次数断言）；`cargo test -p boreas-cli` 含新增 scheduler 集成测试通过 |
| [未接生产] | **多成员 Core 仍 `PeerHopMissing` 停门** | `ReconciliationLifecycle::before_gate`（`revocation_runtime.rs`:1782）slots 非空即 `Err(PeerHopMissing)`；`run.rs` 注释"One member continues. More than one stays closed: hop evidence is not in the operator file, so neither direction is dialed or accepted."；`dial_core`(:2032)/`accept_core`(:2096) 未被 `run.rs` 调用 | 删除/绕过 `before_gate` 对已绑定多成员的停门，改为真实 dial+accept；`rg "PeerHopMissing" crates/boreas-cli/src/config/v4/run.rs` 不再是多成员路径的终端；新增多成员启动集成测试：2 Core 带 hop evidence 启动、`synchronized==true` 才开监听（类别：集成测试） |
| [未接生产] | **远端 hop evidence 供给缺失** | `remote_core_peers` 只供 identity+endpoints（`revocation_runtime.rs` :803 注释）；注释明示 driver "still blocked on the hop statement"(:1555)；`reconciliation_driver_for` 注释"obtaining the exchanges is the part that is still blocked on the hop statement"(:1555) | operator file/manifest 能供给 root-signed `CoreHopEvidence`，或 `expected_core_hop()`(:1301)在多成员生产路径真实返回；`cargo test` 含"缺 hop 时拒启、齐 hop 时双向 HELLO 通过"用例（类别：证据供给测试） |
| [未接生产] | **对账 ACK 生产闭环未装配** | `ReconcileSession` 需的 `SigningKeys`、`CurrentRevoker`（`prepared.authority` 的 `AuthorityView<C>`）、`AckSigner`、`check_ack` 闭包（`v4_reconcile_stream.rs`:817–866 签名）在 `run.rs` 未组装；`core_cleanup`（`run.rs` :324）对 principal/session 非空一律 `Err`（BUSINESS 无 owner 可 ACK） | `run.rs` 出现 `SigningKeys`/`CurrentRevoker`/`AckSigner` 真实构造并传入 poll；双 Core 集成测试：revoke 事件 → peer ACK → `ack_completed` → `synchronized` 由 false→true（类别：双端集成测试） |
| [待CI] | 对账 CI 验收 | `.github/workflows/revocation.yml` 仅跑组件级真实 OpenSSL/ledger/owner 测试 | revocation workflow 覆盖"双 Core REVOKE 全轮 + ACK + retire"集成场景并全绿（类别：CI 全绿） |
| [真机] | 多 Core 真实节点互联/真网重连 | 无 | 另行真机验收，本清单不计入 |

---

## B. 共享 listener 生产接入

| 状态 | 项 | 当前证据 | 成功条件 |
|---|---|---|---|
| [已实现组件] | 共享入口 API（组件） | `crates/boreas-tunnel/src/v4_inner_named.rs` 模块文档 "+ `NamedCoreAcceptor::with_core_peers`"：同监听/同证书，按完成握手后 peer leaf SPKI SHA-256 选唯一候选，选中后全量验证 | `cargo test -p boreas-tunnel v4_inner_named` 通过（类别：选择失败不降级单测） |
| [未接生产] | **生产未调用 `with_core_peers`** | `rg -n "with_core_peers" crates/boreas-cli/src` 无命中；`material.rs::core_acceptor()`(:869) 用 `NamedCoreAcceptor::new`（仅单 Edge）；`revocation_runtime::accept_core`(:2122) 用 `NamedCoreAcceptor::new_core`（仅单 Core peer） | `rg "with_core_peers" crates/boreas-cli/src` 出现生产调用，且 `ProvisionedMaterial::core_acceptor` 改为共享入口或新增 `shared_core_acceptor` 并被 `run.rs` 使用（类别：代码级接线核查） |
| [未接生产] | **生产监听是"最多 2 个独立 socket"而非共享入口** | `run.rs::gate()` 对 Core listeners 逐一校验 Direct/WSS 各至多 1 且 socket 不重叠（`sockets_overlap`），注释"Direct and WSS are never multiplexed by sniffing a single fd"；`RuntimePlan` 为 Edge attach 建监听 | 同一 listener 同时服务"命名 Edge + 至少 1 个命名 Core peer"集成测试通过：单端口、单证书，Edge 与 Core peer 均经同一入口完成握手且选错 peer 即拒（类别：集成测试） |
| [待CI] | one-listener 契约 | `crates/boreas-cli/tests/v4_one_listener_contract.rs` 存在 | 该契约测试在 CI 全绿，并新增"共享入口多 peer"契约用例（类别：契约测试 + CI） |
| [真机] | 真实双节点同端口接入 | 无 | 真机验收 |

---

## C. BUSINESS 真实 owner

| 状态 | 项 | 当前证据 | 成功条件 |
|---|---|---|---|
| [已实现组件] | `BusinessRuntime`（泛型） | `crates/boreas-tunnel/src/v4_business_runtime.rs`：`BusinessRuntime<P,A,F>`(:59)、`new`(:79)/`new_authorized`(:95)、`initiate`(:148)/`initiate_authorized`(:160)、`tick_authorized`(:343)、`open_control`(:453) | `cargo test -p boreas-tunnel v4_business_runtime` 通过（类别：运行时单测） |
| [已实现组件] | 封包权威 trait 与静态实现 | `v4_business_authority.rs`：`PacketAcl`(:85)、`CurrentState`(:116)、`LiveState`/`CurrentStateSource`/`AuthorityLease`、`StaticPacketAuthority`(:185)；`v4_business_packet.rs`：`PacketAuthority` trait(:29)、`BusinessPackets`(:56) | `cargo test -p boreas-tunnel v4_business_authority` 通过（类别：权威评估单测） |
| [已实现组件] | E2E 密码与多路复用运行时 | `v4_business_crypto.rs`：`BusinessCrypto::new`(:77)/`connect`(:152)/`accept`(:162)；`v4_multiplexed_runtime.rs`：`MultiplexedRuntime<P,A,F>`(:245)、`tick_authorized`(:395)、`ControlDispatcher` 约束；`v4_business_pipe.rs`：`BusinessPipeOwner`/`SessionFence`；`v4_business_tun.rs`：`BusinessTun::new`(:104) | 各自 `cargo test -p boreas-tunnel <模块>` 通过（类别：组件单测） |
| [已实现组件] | `BusinessSession` | `v4_business_session.rs`：`poll`(:173)、`poll_authorized`(:190) | `cargo test -p boreas-tunnel v4_business_session` 通过（类别：会话单测） |
| ~~[未接生产]~~（PR #11 已接通 E2E BUSINESS 数据面） | **~~生产 BUSINESS 仍 fail-closed（无 owner）~~（历史条目；剩余在线 freshness 缺口见新清单）** | `run.rs`：`BusinessPrerequisite` 枚举逐项点名 PacketAuthority/TransportFence/E2eAndDispatcher/TunAndRoute 缺失（≈:572–603）；`handoff_and_drive` 在 Handoff 即报 PacketAuthority/TransportFence（:619–626）；`drive_business` 仅放行 `None` 与 Event-lane 自 Open，其余 lane → `E2eAndDispatcher`（≈:714–744） | `rg "BusinessRuntime::new_authorized\|StaticPacketAuthority\|BusinessTun::new" crates/boreas-cli/src/config/v4/run.rs` 出现真实装配；`BusinessPrerequisite` 不再是生产必经出口（类别：接线核查 + 端到端集成测试） |
| [未接生产] | **无生产 `LiveState` 实现** | `run.rs` 注释："No `CurrentStateSource`/`LiveState` view exists that binds … ATTACH seal, static permit ledger generation, revocation log/index, signed ACL and trusted UTC under one shared gate"（:577–581）；`rg "impl LiveState for|impl CurrentStateSource for" crates/boreas-cli/src` 无生产实现 | 存在生产 `LiveState` 实现，同锁绑定 ATTACH seal + permit ledger + `FenceIndex`/`RevocationLog` + `PacketAcl` + trusted UTC，且每包一次 `with_current`；测试：撤销/ACL 替换后下一包即拒（类别：集成测试） |
| [未接生产] | **无 `TransportFence` / `ControlDispatcher` 生产装配** | `run.rs` 注释"no live `TransportFence` backed by the same lock … one-shot `RevocationFence` startup check must not be reused as per-packet authorization"（:582–585）；`SessionEvent::Open` 被注释明示"is a notification, not authorization"（:735–739） | `MultiplexedRuntime` + 真实 `ControlDispatcher` 在 `run.rs` 装配，`poll_authorized` 接入 drive 循环；测试：未授权 stream Open 被拒（类别：集成测试） |
| [未接生产] | **无真实 E2E 身份供给** | `run.rs` 注释"`BusinessCrypto::new` needs the local `PqWgIdentity`, a verified local/peer `PeerIdentity` and a live `PeerIdentityExtractor`"（:586–588）——生产未供给 | material 供给 `PqWgIdentity` + verified `PeerIdentity` + extractor，`BusinessCrypto::connect/accept` 在生产路径被调（类别：接线核查） |
| [待CI] | BUSINESS CI 验收 | `.github/workflows/next-business-data.yml` 存在 | 该 workflow 覆盖 Edge→Core 真实封包往返 + ACL 拒绝 + 撤销后拒包，全绿（类别：CI 全绿） |
| [真机] | 真机 Tunnel 业务流量 | 无 | 真机验收 |

---

## D. dynamic ADDRESS / ENROLL owner

### D1. 动态 ADDRESS

| 状态 | 项 | 当前证据 | 成功条件 |
|---|---|---|---|
| [已实现组件] | 客户端状态机 | `crates/boreas-tunnel/src/v4_address_client.rs`：`AddressClient`(:107)、`allocate`(:157)、`assign`(:170)、`ack_result`(:222)、`renew`(:267)、`release`(:291)、`durable`(:351) | `cargo test -p boreas-tunnel v4_address_client` 通过（类别：客户端单测） |
| [已实现组件] | 传输桥 | `v4_address_stream.rs`：`AddressStream`(:50)、`enqueue`(:129) | `cargo test -p boreas-tunnel v4_address_stream` 通过 |
| [已实现组件] | 服务端分配器 | `crates/boreas-pki/src/v4_address_dispatch.rs`：`AddressServer<'a,P,C>`(:183)、`open`(:198)/`recover`(:215)、`handle_message`(:265)、`allocator`(:285)、`dispatch_verified`(:310)（泛型 `Checkpoint + CurrentState`） | `cargo test -p boreas-pki v4_address_dispatch` 通过（类别：分配器单测） |
| ~~[未接生产]~~（PR #11 已接通，见顶部更新） | **~~生产动态地址必拒~~（历史条目，已解决）** | `run.rs::dynamic_address_owner()` 恒返 `Err(DynamicAddressOwnerMissing)`（≈:752）；`gate()` Edge 无静态地址即调它（≈:765）；`validate_permit` 动态地址同样拒（≈:2462） | `run.rs` 出现 `AddressServer::open` + 真实 `CurrentState` + durable lease store 装配；动态 Edge 启动不再走 `DynamicAddressOwnerMissing`（类别：接线核查） |
| ~~[未接生产]~~（PR #11 已接通分配/续租；释放见集成测试） | **~~服务端 `CurrentState`/checkpoint/store 未接线；客户端未接入 attach~~（历史条目）** | `AddressServer` 在 `crates/boreas-cli/src` 零实例化（`rg "AddressServer" crates/boreas-cli/src` 无命中）；`drive_business` 注释"enrollment, address … have no production owner"（≈:725） | 集成测试：动态 Edge ALLOCATE→ASSIGN→ACK→续租/释放全流程，durable 重启后 lease 不复发放；`address_ref` 不被当作 IPv4（类别：集成测试） |
| [待CI] | ADDRESS CI | 无专属 workflow | 新增/复用 CI 集成场景全绿 |

### D2. ENROLL（在线入网）

| 状态 | 项 | 当前证据 | 成功条件 |
|---|---|---|---|
| [已实现组件] | 策略与准入（配置面） | `crates/boreas-cli/src/config/v4/enrollment.rs`：`OnlineEnrollmentPolicy`(:90)、`from_config`(:103)、`OnlineEnrollmentHandle`(:201)、`bind`(:208)、`admit`(:255)/`admit_at_unix_time`(:287)、`journal_path`(:176)；`enrollment/` 子目录 | `cargo test -p boreas-cli enrollment` 通过（类别：策略单测） |
| [未接生产] | **Core 在线 enrollment 生产拒启** | `run.rs::gate()`：`core.enrollment.is_online()` → `EnrollmentNotProvisioned`（"this startup owns neither the journal nor a verified issuer, so it must not claim the service is listening"），`enabled` → `EnrollmentUnsupported`（≈:771–779） | Core 能真实监听 enrollment 服务：journal + verified issuer + listener/stream/store 装配，`EnrollmentNotProvisioned` 不再是 online 路径终端（类别：接线核查） |
| [未接生产] | **CSR PoP/签发/撤销运行时 owner 不存在** | `rg "enrollment" crates/boreas-cli/src/config/v4/run.rs` 仅 gate 拒启；无 PKI service listener/stream/store/issuer/revocation owner | 集成测试：未入网设备凭一次性邀请 + CSR PoP 拿证、重复使用邀请被拒、撤销后不可再入网（类别：集成测试） |
| [待CI] | `G-ENROLL` 门 | `docs/engineering/gates.json`：`G-ENROLL.status == "open"` | enrollment 集成场景 CI 全绿后方可登记证据（类别：CI 全绿） |

---

## E. Linux RouteGrant / TUN 所有权

| 状态 | 项 | 当前证据 | 成功条件 |
|---|---|---|---|
| [已实现组件] | Route 规划（证据模型） | `crates/boreas-tun/src/v4_route_plan.rs`：`RouteOwnership`(:214)、`RouteGrant`(:226)、`RoutePlan`（:353 grants/ownerships）、覆盖/身份匹配逻辑(:889–1004） | `cargo test -p boreas-tun v4_route_plan` 通过（类别：规划单测） |
| [已实现组件] | Route 应用（快照/回滚） | `crates/boreas-tun/src/v4_route_apply.rs`：`InstalledOwner`/`OwnedRoute`、`RouteCookie::parse_observed`(:418） | `cargo test -p boreas-tun v4_route_apply` 通过（类别：应用单测） |
| [已实现组件] | Linux TUN 与静态安装 | `crates/boreas-cli/src/config/v4/linux_net.rs`：`LinuxTunSettings`(:95)、`plan_local_routes`(:438)、`apply_static_network`(:474)、`route_authority_prerequisite`(:424)、`LinuxNetGuard::installed_routes`(:335)/`shutdown`(:348)；`crates/boreas-tun/src/linux.rs`：`TunConfig`(:117)、`open_tun`(:541) | `cargo test -p boreas-cli linux_net` 通过（类别：静态安装单测） |
| [已实现组件] | `BusinessTun`（单属主调度） | `crates/boreas-tunnel/src/v4_business_tun.rs`：`BusinessTun::new`(:104)、`install`(:118)、`retire`(:142)、`tick`(:155)（泛型 TUN `P`） | `cargo test -p boreas-tunnel v4_business_tun` 通过 |
| [部分接线]（PR #11 动态分支已接入；静态分支/意图交集仍缺，见新清单） | **RouteGrant/RouteOwnership 部分接线** | `linux_net.rs::route_authority_prerequisite()` 恒返 `RouteAuthorityUnavailable{VerifiedRouteGrants}`(:424–426)；`run.rs::install_tun_and_routes` 在 routing 意图非空即 `Err(RouteAuthorityUnavailable)`（≈:2530），否则用空 `RoutePlan{ additions: Vec::new(), … }` + 静态 permit 调 `apply_static_network`（≈:2535–2545） | `install_tun_and_routes` 接收已验签 `RouteGrant`/`RouteOwnership` 并据此生成真实 `RoutePlan`；测试：无 grant 时不装路由、有 grant 时装且只装授权前缀（类别：集成测试） |
| ~~[未接生产]~~（PR #11 已通过 take_queue/CoreTunHub 移交） | **~~TUN 设备已被静态安装占用，`BusinessTun` 无端点~~（历史条目）** | `run.rs` 注释"`LinuxTunSettings` only installs address/scope/RouteGrant and `apply_static_network` claims the device, so `BusinessTun` has no free endpoint"（:594–597）；`BusinessPrerequisite::TunAndRoute`（:598–602）明示缺"RouteGrant/`RouteOwnership`-bound cleanup owner" | 同一 TUN 设备要么移交 `BusinessTun`、要么由 RouteGrant 绑定的 cleanup owner 统一持有并在 shutdown 回收；`rg "BusinessTun" crates/boreas-cli/src/config/v4/run.rs` 出现真实构造/移交（类别：接线核查 + 重启清理测试） |
| [未接生产] | **cookie/双快照/回滚生产路径未接** | `v4_route_apply.rs` 的 cookie/快照逻辑在 `run.rs` 未被驱动（`install_tun_and_routes` 只用空 plan + 静态路径） | foreign-route 冲突不覆写自家路由、进程重启后旧路由可回收的集成测试通过（类别：集成测试） |
| [待CI] | Linux 真 TUN CI | `.github/workflows/linux-system.yml`（linux_device + `BOREAS_REQUIRE_TUN=1`） | 含 RouteGrant 路径的 TUN/路由场景在 linux-system 全绿（类别：CI 全绿） |
| [真机] | 真实 Linux 主机 TUN/路由 | 无 | 真机验收 |

---

## F. 旧 v1–v3 CLI 入口退役

| 状态 | 项 | 当前证据 | 成功条件 |
|---|---|---|---|
| [已实现组件] | v4 唯一运行入口 | `main.rs`(:339–412）分发：`config` → `config::v4::run`；裸路径且 `path_argument` 校验通过 → `config::v4::run::start`；其余未知命令拒 | `cargo test -p boreas-cli` CLI 分发测试通过（类别：单测） |
| [未接生产] | **旧入口仍在线（未退役）** | `main.rs` 仍分发：`node`→`node::run`（`node.rs`:181，Linux+feature 下真后端 serve/connect :345/:363）、`daemon`/`ctl`（`daemon.rs`:44/:242，真 TUN+SO_PEERCRED Linux :281）、`config-check`/`config-migrate`（`main.rs` run_config_check/migrate，legacy v1/v2、拒 v3 :1693–1696）、`pki`→`pki_cmd`、`pki_v3`（`main.rs`:45、:1576 `config::v3::load_runtime_config`）、`status/console/menu/confirm` | 退役条件：v4 真实 Core/Edge 通信（含对账、BUSINESS、动态地址）替代验收通过后，删除/禁用 `node`、`daemon serve/connect`、v1–v3 `config-check/config-migrate`、`pki_v3` 入口；`cargo build` 无残留引用，help/文档/workflow 同步（类别：退役后全仓测试 + `rg` 零残留） |
| [已实现组件] | v4 `legacy-review/legacy-candidate` 已禁用 | `config` v4 内 legacy 入口返回 `E_LEGACY_PARSER_UNAVAILABLE`（与 help/迁移文档同步） | 保持：`rg "E_LEGACY_PARSER_UNAVAILABLE" crates/boreas-cli/src` 命中且有测试（类别：单测） |
| [待CI] | 退役回归 | 未执行 | 退役后 CI 全绿 + 一次"旧入口不可用且无运行能力归零"证据（类别：CI 全绿） |
| [真机] | 旧 daemon 真机能力 | `daemon.rs` 标注 real TUN 需 Linux | 真机验收，退役前不得先删唯一可用路径 |

> 注：`node serve` 在非 `openssl-inner-tls` 时为 `no_backend` stub（`node.rs`:250），但 feature 开启时是真后端——退役判断以 feature 组合全集为准，不能按单平台 stub 误判为"已退役"。

---

## G. Actions / Cross-platform 验收

| 状态 | 项 | 当前证据 | 成功条件 |
|---|---|---|---|
| [已实现组件] | 快速 CI | `.github/workflows/ci.yml`：lock 校验 + ubuntu/windows `clippy -D warnings` + `cargo test --workspace --locked` | CI 全绿（类别：CI 全绿） |
| [已实现组件] | 五平台打包（开发构建） | `.github/workflows/platforms.yml`：Linux x86_64/aarch64 musl、Windows x86_64、macOS Intel/Apple Silicon，测 `doctor`/静态 ELF；文件头自述**不证明** VPN/TLS/WSS/TUN/路由/DNS/安全验收 | 平台 CI 全绿**仅**记为"可构建可运行 doctor"，不得登记为功能验收（类别：CI 全绿 + 证据边界） |
| [已实现组件] | 原生包设备 CI | `.github/workflows/native-device.yml`：Wintun（Windows）/utun（macOS）真设备 + `BOREAS_DEVICE_EVIDENCE` 守卫（≥1 通过、0 失败、0 ignore） | 证据 marker 产出且守卫通过（类别：CI 全绿） |
| [已实现组件] | Linux 系统级 CI | `.github/workflows/linux-system.yml`：`linux_device.rs` + `BOREAS_REQUIRE_TUN=1` | 全绿（类别：CI 全绿） |
| [已实现组件] | 专用组件 CI | `revocation.yml`、`next-business-data.yml`、`next-reconnect.yml`、`openwrt.yml`、`rust-tls.yml`、`dependencies.yml` 等 | 各自全绿（类别：CI 全绿） |
| [未接生产] | **无覆盖本清单闭环的 CI 场景** | 无 workflow 跑"多成员 Core 对账全轮 + ACK"、"BUSINESS 端到端封包"、"动态 ADDRESS 全流程"、"共享 listener 多 peer"集成验收 | 新增 4 类集成场景并接入 CI（新 workflow 或扩展现有），全绿（类别：CI 全绿） |
| [未接生产] | **全部生产门未过** | `docs/engineering/gates.json`：`production_approved: false`，`G-*` 全部 `open`，`release_commit: null`（含 `G-REVOKE`/`G-ENROLL`/`G-E2E`/`G-TUN`/`G-CONVERGE`） | 逐门登记真实证据后方可由人工审批放行；本清单禁止以平台/doctor 绿灯冒充门证据（类别：证据登记核查） |
| [待CI] | 声称"已实现"的用例待实跑 | 本地禁止 cargo（本轮），故 A–F 中标 [已实现组件] 的单测均以"待CI"计 | 触发对应 CI 并留存 run 链接后，再将单测状态升级为已验证 |

---

## 闭环顺序建议（每步以本表成功条件为准）

1. A：先补 hop evidence 供给与生产调度器（`add/poll/synchronized/retire` 进 `run.rs`），解 `PeerHopMissing` 与 ACK 装配。
2. B：把 `with_core_peers` 接入 `core_acceptor`/对账 accept 路径，单端口同时服务 Edge + Core peer。
3. C + E：先做 Linux TUN 所有权移交（RouteGrant 绑定 cleanup owner → `BusinessTun` 拿端点），再装 BUSINESS owner（LiveState/TransportFence/E2E/dispatcher）进 `drive_business`。
4. D：ADDRESS/ENROLL 的 `CurrentState`/journal/issuer/store 接线，打通动态 Edge 与在线入网。
5. F：v4 真实全链路（A–E）验收通过后，退役 node/daemon/v1–v3 旧入口。
6. G：补 4 类集成 CI 并逐门登记 `gates.json` 证据；真机验收独立进行。
