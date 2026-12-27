# Boreas v4 文档缺口与工程待办清单（供工程师使用）

> 用途：本文是**交给工程团队补齐的实现/验证清单**，不是面向普通用户的部署限制说明。目标形态是：已获授权、材料与拓扑匹配的合法配置能够完整完成静态/动态地址接入、路由下发与清理、在线身份/撤销同步、BUSINESS 数据转发与运维生命周期，不需要用户靠关闭检查或绕过校验来“避坑”。
>
> **底线不混淆：** 用户要求消除“功能未接通/未装配/材料不全就无法工作”的工程缺口，不是取消密码学与权限校验。无效签名、伪造身份、过期租约、真实撤销、越权路由、时钟回滚和持久化损坏仍必须拒绝并安全清理；这叫正常授权结果，不叫“遗留 fail-closed 边界”。

## 0. 当前已完成的真实基线（不要把已完成项重做或再写成“没实现”）

- 基线合并提交：`7a9b7eab742e8ad3f066b6486eab55643a60e55f`（PR #11 合入 `main`）。关键验证分支提交：`3be92118cea766ad638a81fbcd54a26d50df14e4`。
- 已通过的 GitHub Actions：
  - Linux tunnel and network acceptance：[`52048704059`](https://github.com/Lanlan13-14/Boreas/actions/runs/52048704059)（OpenSSL 构建、`boreas-cli/openssl-inner-tls` + `boreas-dns/secure-upstream` Clippy 与全量 workspace 测试、真实 Linux TUN 租约安装/清理、release binary、双 netns 全进程内核 TUN UDP E2E、authenticated network）。
  - Workspace CI：[`52048707518`](https://github.com/Lanlan13-14/Boreas/actions/runs/52048707518)。
  - Security audit：[`52048707507`](https://github.com/Lanlan13-14/Boreas/actions/runs/52048707507)。
- 已通过的关键 E2E：`config::v4::run::native::tests::dynamic_live::two_netns_full_processes_forward_udp_over_kernel_tun`（`crates/boreas-cli/src/config/v4/run/dynamic_live_owner_tests.rs`，测试要求 `BOREAS_FULL_NETNS_TEST=1`，CI 已在 `.github/workflows/linux-system.yml` 显式设置）。
  - 测试在隔离外层 netns 下建 Core/Edge 两个独立 network+mount namespace 与独立 sysfs，通过 veth 连接。
  - 双方均调用真实 `native::start` 完整进程入口（非直接调内部 helper），跑过材料验签、HELLO、grant-only ATTACH、同连接 ADDRESS 分配、租约验证/签名 ACK/持久化、Core 进程级 `DynamicPoolRuntime`、Linux 内核 TUN（接口名形如 `boreas0`）、安装 Edge 租约 IP 与授权 overlay 路由、Core overlay VIP、E2E PQ 加密 BUSINESS 会话与 UDP 回显。
  - 另有 `post_handoff_business_forwards_e2e_packets_enforces_acl_and_renews_lease`（VirtualTun、15s TTL、多次续租与 ACL 丢包验证）和 `address_lease_release_quarantines_server_row_and_clears_client_active`（释放后进入 Quarantined、不复用）。
- 因此旧文档中以下说法**已过时，本次已全部删除/改写**：动态池“没有分配器”、无静态 `address` 的动态 Edge“启动必拒 `DynamicAddressOwnerMissing`”、ADDRESS allocator/`CurrentState` “未接入 `run.rs`”、TUN 队列“无法移交 BUSINESS”、BUSINESS 数据面整体“未接线”。
- `docs/engineering/gates.json` 仍为 `production_approved: false`、24 个 gate 全 `open`。该生产准入账本与“某个 Linux 单 Core 单 Edge 流程已跑通”是两回事，工程师不得因为本文档写成目标形态就擅自改 `gates.json`；只有按各 gate 定义补齐证据后才更新。

---

## 1. P0：材料签发与用户可复现开通链路（当前最大操作断层）

### 1.1 动态 `[hop]` 21 键与签名 `RouteGrant` 缺少正式生产签发 CLI

**现状证据**

- 动态材料全集由 `material.rs::DynamicMaterialBytes` 校验：21 个键必须全部存在或全部不存在；除基础 named-hop 材料外，还需要 `directory`(+双签)、`fence`(+双签)、`device-identity`、`issuer-authorization`(+双签)、`allocator-epoch`、5 个时长字段、`issuer-epoch`、`directory-head-sequence/hash`、`fence-head-sequence/digest`；动态 Edge 还需要 `[credential].device-ed25519-private` 与 `device-mldsa65-private` 用于签名 ACK 的 PoP。
- `control_provision.rs` 有 `DynamicBundleSet::generate_with_lease_policy`、`render_dynamic_hop`、`render_core_toml`、`render_edge_toml`、`issue_route_authority_and_grant`、`provision_to_dir` 等内部 Rust 生成器；CLI 只暴露了 `boreas config provision-core <out-dir> <core-state-dir> [--port <port>]`（`crates/boreas-cli/src/config/v4/cli.rs`）。
- `boreas pki --help`（`pki_cmd.rs`）目前没有一条正式命令能基于既有离线 CA/Root 私钥给指定网络、Core、Edge 签发上述动态材料包与 `RouteGrant`。`issue_route_authority_and_grant` 甚至只在 `provision_to_dir` 内被调用。
- `provision_to_dir` 每次运行都**新生成一对 Ed25519 + ML-DSA-65 NetworkRoot 密钥**、固定 `net_id = [0x52;16]`、生成自签根体系与 24h 有效期的实验材料，监听写死 `127.0.0.1:<port>`，动态池范围固定 `10.20.50.10..10.20.50.40`（配置 CIDR `10.20.50.0/26`），静态预留写 `10.20.3.7/32=edge1`，`RouteGrant` 固定发给 `node_id(core_id, 7, Edge)` 并覆盖 `10.20.0.0/16`。根私钥不单独持久化成可复用 CA 目录；`out_dir` 下用 `create_new(true)` 写 `core.toml`/`edge.toml`（重复对同一目录运行会失败），并把 `core-state` 预置在**传入的精确路径**中。
- `run.rs::StateRoot::derive` 在生产二进制中把状态根固定推导为 `/var/lib/boreas/v4/<network-hex>/core/default`（`BOREAS_TEST_STATE_BASE` 覆盖只在 `#[cfg(test)]` 生效）。因此直接跑 `boreas config provision-core /tmp/out /tmp/state` 后再 `boreas /tmp/out/core.toml`，生产 `start()` 去找的是 `/var/lib/boreas/v4/<network>/core/default`，看不到 `/tmp/state` 里预生成的 `manifest.checkpoint`/`revocation.log`/anchor，导致启动失败。此外 `provision_to_dir` 内部只对最后一级 `state_dir` 调 `ensure_private_dir`（chmod `0700`），用 `create_dir_all` 顺带创建的上层目录（`/var/lib/boreas`、`/var/lib/boreas/v4/...`）默认是 `0755`，而 `StateRoot::verify_dir` 对 `/var/lib/boreas` 以下所有层级都要求 `private=true`（必须 `0700` 且属主等于 euid），所以直接跑 `provision-core` 后还需手动把整条中间目录链 chmod 成 `0700` 才能启动。现有双 netns 测试是先显式调 `ensure_0700_chain(&core_sr.path)` 并把 state_dir 传成正式派生路径才跑通的。**先算正式派生路径、把 state_dir 参数直接传成该路径**（测试还用 `BOREAS_TEST_STATE_BASE`）才跑通的。

**工程师要做的事**

1. 提供正式离线签发 CLI（例如 `boreas pki v4-provision-core` / `v4-issue-dynamic-edge` / `v4-issue-route-grant`，命名由项目定），输入**既有**离线 CA/Root 密钥目录、`net_id`、策略、Core ID/generation、Edge device ID/identity generation、动态池范围、租约参数与授权前缀；不得偷偷每次换新根。
2. 生成并明确导出/部署 Core 的持久化 state（`manifest.checkpoint`、`reconcile.*`、`revocation.log`、`ledger.anchor`、status 文件、allocator checkpoint/lease store）与 Edge 私有 device 签名密钥，权限 `0700`/`0600`、owner 与运行用户一致、路径无 symlink；说明与 `run.rs::StateRoot` 默认路径的精确映射，或增加受控的显式 state 路径配置项（不要把测试环境变量当生产开关）。
3. `provision-core` 作为实验/快速体验工具必须在 `--help` 和文档里明示“每次生成全新隔离测试根，仅用于全新实验网络”，或者拆成明确的 `--lab` 模式；重复生成要支持安全的 `--force`/新目录策略而不是晦涩的 `E_PROVISION_FAILED`。
4. 离线 head pin（`directory-head-*`、`fence-head-*`）必须来自独立已认证的控制面发布值，不能只是“把刚签的 bytes 哈希填进去”就算抗回滚；写明轮换和更新流程。
5. 提供一份由公开 CLI 从 0 生成、拷贝到两台机器、启动并跑通业务的可重复脚本与 CI 用例（不准只靠 `control_provision.rs` 私有函数在测试进程内拼材料）。

### 1.2 Core 单进程多 Edge / 多 Core 的会话模型缺口

**现状证据**

- `native::start` 的 Core 接受循环在 `run.rs` 中按顺序 accept 并进入 `drive_live` -> `handoff_and_drive` -> `drive_business_live` -> `run_session_loop`；`run_session_loop` 一旦建立 BUSINESS 会话就会长期运行到租约过期、对端关闭或错误才返回。Core 安装的是按 `core_vip` 组织的单个 `CoreTunHub`/`outcome._network`，Edge 的目的地址在 `SessionLoopSpec` 中被限制为单个 `core_vip`。
- 这意味着“单 Core 同时给多台 Edge 各自独立做长期 BUSINESS 包转发”“Core 一边维持多条 Edge 会话一边继续 accept 新 Edge”并没有被当前顺序会话循环完整实现；现有真实 E2E 只验证了 **1 Core + 1 Edge**。
- `route_authority.rs` 的 `RouteGrant` 验证调用 `verify_route_grant_for_plan(..., local_core_id, ...)` 时**没有把 RouteGrant 的 `subject_node_id` / `SubjectIdentity` 与当前会话真实主体绑定**（验证后转 `boreas_tun::RouteGrant` 时丢掉了 `subject_node_id`）。精确语义：ATTACH 中 `peer.node_id()` 等于 `initial_access.device_id()`（即 `[hop].edge-device-id`，且须等于 `grant.device_id()`，见 `v4_attach_session.rs:1077-1080`），**不是**动态租约 IPv4 尾段。`control_provision.rs` 签的 subject 是 `node_id(core_id, 7, Edge)`，只是在 `core_id=1`、`device_id=0x0007` 时恰好等于 `device_id`；一旦 `edge-device-id` 不是该值，grant 主体就对不上。绑定必须以当前已验证会话主体（Edge 侧 `grant.device_id()`、Core 侧被接纳会话的 `device_id()` 及 `SubjectIdentity::Node(...)`）为准并用测试钉死。

**工程师要做的事**

1. Core 改为会话注册表/多会话并发泵：每个已接纳 Edge 有独立 `BusinessSession`/`LiveRuntime`/租约绑定与 TUN view，共享同一物理 TUN/路由表但按目的 IP 精确分流；`CoreTunHub` 支持多活动目的地址、队列公平性与每会话额度，不能一个会话阻塞其他 Edge 的 accept/HELLO/ADDRESS/对账。
2. `RouteGrant` 验证必须把签名对象里的 `subject_node_id`（以及 `subject_identity`）绑定到当前会话已验证的 Edge node ID / 租约主体；Core 自身使用该 grant 时也要明确它代表的是哪一端、哪个方向，不能仅凭“签名有效”就把任意 grant 装到任意会话上。
3. 为单 Core 多 Edge（至少 3 台 Edge 同时在线、不同动态租约、各自 ACL、单独断开一条不影响其余）补真实双进程/多进程内核 TUN CI。

---

## 2. P0：BUSINESS 实时安全状态源目前用 `AlwaysLiveGate` 顶替

**现状证据（重要，不要把这条写成“已经逐包查撤销”）**

- `crates/boreas-cli/src/config/v4/business_live.rs::run_session_loop`（约 645 行）内部定义：
  `struct AlwaysLiveGate; impl BusinessFreshnessGate for AlwaysLiveGate { fn is_current(&self) -> bool { true } }`，并把它传给 `build_live_session_full`。
- `LivePacketAuthority` / `LiveFence` 确实在每次 `current`/`authorize`/`with_authorized`/`with_live` 时调用 `gate.is_current()` 并加同一把 `Mutex`，也调用 `binding_check()`；但当前 `binding_check` **只检查** `released_cell`（本进程收到 release 时置位）、`expires_cell`（租约/信任截止时间在内存中的数值）和 `grant.validity()` 的墙钟区间。它**没有**查询 `RevocationLog`、`FenceIndex`、`StatusStore` 的撤销/冻结/时钟 latch、authority checkpoint 或远端身份撤销状态。
- 已有的 `dynamic_runtime.rs::DynamicBusinessStateSource`（约 432–650 行）本来想做更完整的 `CurrentStateSource`，但它依赖 `StaticPermitLedger` 与 `StaticEndpoint` 三元组，并且在 `sealed.is_dynamic_address()` 时直接 `return false`（注释写明只接受 static seal）；它也没有接入 `business_live.rs`。
- `run.rs` 里 `core_cleanup()`（约 445 行）对 `impact.principal.is_some() || impact.session.is_some()` 一律返回 `Err("revocation ledger commit or fence failed")`，注释仍写“BUSINESS owns denial of a live session”。这意味着一旦撤销事件需要按 principal/session 清理活跃 BUSINESS 会话，当前 cleanup 回调并不能真正关闭对应 BUSINESS session/TUN/路由句柄。
- `handle_runtime_event`（`business_live.rs` 约 383 行）只特殊处理 `Lane::Address` 的 `Open`；其他 lane 的 `Open` 直接 `reset_control(..., 0x0201)`，其他事件分支为空随后 `control_dispatched()`。对于控制/撤销/状态同步 lane 的入站帧没有完整生产 dispatcher。
- `business_live.rs` 的 `pump_address_transport` 与 `read_address_message` 中忽略了部分 `AddressStream::write` / `poll_authorized` 错误（`if let Err(_we) ... {}` / `let _ = ...`），可能掩盖写失败或状态机错误。

**工程师要做的事**

1. 用真实的每会话 `BusinessFreshnessGate` / `CurrentStateSource` 替换 `AlwaysLiveGate`：
   - 绑定当前会话的 `AttachmentEvidenceSeal`（支持 dynamic lease 与 static permit 两种分支，不能把 dynamic permit 伪装成 static permit）、access epoch、identity generation、双方 `PeerIdentity` 与 SPKI、租约当前 committed epoch/binding；
   - 在 owner 的同一把锁/事务视图内核对 `FenceIndex`、`RevocationLog`（无 gap/conflict）、`StatusStore`（未过期、未冻结、未 poison、未 clock-latch）、已 pin 的 authority manifest head 与 ACL 版本；
   - 可信 UTC 必须走带单调 floor 的时间源，时钟回退立即关闭会话；`lease_epoch` 在续租提交新 binding 后要原子推进（现在 `expires_cell` 会更新，但要核对 epoch/lease_id 同步，注释提到的 `lease_epoch_cell` 实际并未实现）。
2. 打通 `CoreStartup` / `RevocationOwner` 的撤销清理回调到真实活跃 BUSINESS session 注册表：收到匹配 device/session/Core 的撤销时，先持久化 fence/ledger，再在同一线性化点禁止新包、关闭对应 `BusinessSession`、撤销 TUN 路由与地址 ownership，最后 ACK fence 完成。现在 `core_cleanup` 直接报错会导致撤销无法确认。
3. Edge 侧也要有可验证的撤销/状态新鲜度来源（例如经过认证的 status 同步或 Core 签名的短周期状态票据，附离线/断连最大宽限期策略），不能只有 Core 单方知道撤销而 Edge 一直发到租约自然到期。
4. 完整实现 post-handoff `ControlDispatcher`：区分 BUSINESS 数据流、ADDRESS 流、撤销/控制流、未知 lane；对撤销/控制帧必须先持久提交再 `control_dispatched()`；所有 `poll_authorized`/`AddressStream::write/read` 错误显式传播，禁止吞错。
5. 增加在线负向测试：会话已成功转发后，分别注入 device revoke、session revoke、Core revoke、status 过期/冻结、时钟回退、租约释放、续租持久化失败、authority head 回退，验证**后续 0 个业务包发出/写入 TUN**、路由和会话被回收、重启后不会复活旧权限。

---

## 3. P0：路由意图、`RouteGrant`/`RouteOwnership` 与静态地址路由的真实接线

**现状证据**

1. **静态 Edge 的非空路由仍然必拒。** `run.rs::install_tun_and_routes`（约 4702 行）对 Core 直接返回 `not-applicable`；对 Edge：
   - 若 `config.business.route_grant.is_none()` 且 `routing.accept`/`advertise` 非空或 `accept-overlay = true`，直接 `Err(RouteAuthorityUnavailable)`（机器码 `E_RUNTIME_ROUTE_AUTHORITY`）。
   - 若是**静态地址 Edge**（`attached.static_permit()` 为 `Some`），函数根本不看 `config.business.route_grant` 分支，直接构造**空的 `RoutePlan`** 调 `apply_static_network`（约 4787–4797 行）。也就是说静态 Edge 即使配了有效 `RouteGrant` 和非空 `accept`，也不会安装那些授权前缀。
2. **有 `RouteGrant` 时的 plan 忽略本地 `routing` 意图。** `route_authority.rs::build_verified_route_plan`（约 186–270 行）虽然接收 `routing: &Routing` 并计算了 `intent_prefixes`，但随后 `let _ = (local_ip, intent_prefixes);` 把它丢掉，直接把 `plan_prefixes = vec![grant.prefix]` 同时塞进 `LocalIntent.accept` 和 `SessionAccess.allowed_prefixes`。然后 `install_tun_and_routes` 用 `routing_from_plan(&plan)`（从 plan additions 反推 `Routing.accept`）传给 `apply_dynamic_network`，等于用 grant 自己证明自己符合本地 intent，本地管理员配置的 `routing.accept` 限制被绕开。
3. **路由归属映射与运行时输入存在硬编码/合成。** 注意协议现状：`boreas_proto` 当前 `ObjectType` 只有 `NodeIdentity/AttachmentLease/CoreLsa/RouteGrant/DirectGrant/StatusSnapshot`，**没有独立 `RouteOwnership` wire 对象**；`v4_route_plan::RouteOwnership` 是 planner 内部同组所有权视图。当前 `verify_route_grant_for_plan` 用 `ownership_hash = sha256(route_grant_envelope)`、`ownership_id = sha256(grant_id)[..16]` 填入 planner 结构，并硬编码 `SessionAccess { session_valid: true, access_valid: true }`、`AddressPermit { valid: true }`、`existing_routes: Vec::new()`、`protected_prefixes: Vec::new()`。不要求凭空发明一个不存在的 proto 对象；要求明确映射与冲突规则、绑定真实 session/permit、真实规划前路由快照与完整 protected 列表（若将来要引入正式 `RouteOwnership` 协议对象，须单独立项改 wire 契约，不阻塞本阶段路由闭环）。
4. **Core 侧 route guard 的身份。** `business_driver_inc.rs` Core 分支在没有 `_network` 且 `route_grant.is_some()` 时调用 `apply_core_overlay_network`；该函数里的 `CoreAuthenticatedSession::is_current()` 固定返回 `true`。路由清理 guard 存在 `outcome._network` 中随会话退出析构清理，这点已有基础，但 lease 续租换 epoch、路由前缀变更或撤销时缺少主动 reconcile 计划（目前主要依赖进程/会话结束清理）。
5. `linux_net.rs` 还留着 `route_authority_prerequisite()` / `dynamic_route_authority_prerequisite()` 恒返回 `RouteAuthorityUnavailable { VerifiedRouteGrants }` 的旧 helper 和对应“非空 plan 必拒”的文档注释/单测；`run.rs` 顶部模块注释、`BusinessPrerequisite` 枚举、`DynamicAddressLiveOwnerMissing` 错误文案、`address_owner.rs` 顶部 `dead_code` reason 也还写着“动态地址无 allocator / BUSINESS 未接线”。这些不再反映主路径，但必须清理以免误导后续开发。

**工程师要做的事**

1. 统一静态与动态 Edge 的已验证路由规划入口：只要 `routing` 非空或需要安装授权路由，就从当前已验证的签名 `RouteGrant` 集合构造真实 `RoutePlan`，静态 Edge 同样走 `plan_local_routes` -> `apply_static_network`，不再传空 plan。
2. 本地意图取交集：最终可安装前缀必须是 `本地 routing.accept（或明确的 accept-overlay 语义） ∩ 签名 RouteGrant.prefix ∩ 网络策略 allowed_prefixes ∩ 当前 session/access 允许范围`，且满足 `linux_net::validate_intent`。绝不能把 grant 前缀直接伪装成本地 intent。
3. 在现有 wire 契约下明确 ownership 映射与冲突规则：同一 `RoutePlan` 中同一 prefix 不得出现多个冲突 owner 同时安装；`owner_core` 与目标 Core 一致，ownership 哈希与 `route_instance_id`（绑定真实 `session_id`）共同参与安装归属；处理 epoch、撤销与 owner 冲突。
4. 规划时使用真实的当前 session/access/address permit 有效性、规划前真实 OS 路由快照，以及完整探测出的 protected prefixes（管理网段、物理 LAN 网段、本机地址、策略路由等，不能只给空 Vec）。`CoreAuthenticatedSession` 和 Edge 的 `SessionGuard` 都要接真实存活/撤销状态，不能恒 `true`。
5. 清理不再使用的恒拒 helper、误导性 `dead_code` reason、过时错误文案和注释；更新 `run/tests.rs` 中专门断言“缺 owner 报错”的旧单测，使其改为断言“已装配真实 owner；仅在真实材料缺失/撤销/冲突时拒绝”。
6. 验收测试：静态 Edge 带有效 grant + 非空 accept 成功安装精确前缀；无 grant 的非空 accept 按明确规则处理（或作为未授权意图明确报配置错误，而不是伪装支持）；grant 比 accept 宽时只装交集；grant 比 accept 窄或不含目标时不装越界路由；foreign 路由冲突不覆盖、退出/重启只清理本实例 cookie 路由；`/0` 与 `allow-default` 仍拒绝。

---

## 4. P1：ACL 语义与业务协议覆盖

**现状证据**

- `business_live.rs::build_acl(local_ip, remote_ip, udp_ports, tcp_ports)` 对每个配置端口 `p` 生成两条规则：`(local_ip -> remote_ip, sport=p, dport=p)` 和 `(remote_ip -> local_ip, sport=p, dport=p)`。
- 也就是说源端口**和**目的端口都必须等于列表中的端口。真实 Linux E2E 之所以能通，是因为测试客户端专门写了 `s.bind((lease_ip, 51820))`；普通应用（例如客户端随机源端口 `53000` 访问服务端 `51820`）会被 ACL 丢弃。
- `schema.rs::business_section`：`enabled = true` 时 `allowed-udp-ports` 和 `allowed-tcp-ports` 至少一个非空，否则报 `E_MISSING_FIELD`（路径 `business.allowed-udp-ports`）；每个列表最多 64 项，端口范围 `1..=65535` 自动去重。`renew-before-seconds` 范围 `1..=3600`，默认 `20`（`model.rs`）。
- `route-grant` 是可选键，但一旦写了 `route-grant`，另外三个键 `route-grant-authorization`、`route-grant-ed25519`、`route-grant-mldsa65` 必须同时存在（base64 / 小写 hex 规范检查在 schema 层，签名验算在 `route_authority.rs` 运行建 plan 时）。
- 代码支持解析 `allowed-tcp-ports` 并把 `TransportProtocol::Tcp` 加入 ACL，`LivePacketAuthority` 也会检查，但真实内核 TUN 全进程 CI 目前只测了 **UDP 51820 回显**；TCP 握手/重传/并发流/关闭、分片拒绝（代码 `info.fragment.is_some()` 直接拒）、MTU 边界尚未在完整进程 TUN CI 验收。
- `run_session_loop` 的会话打开方向：Edge 主动 `initiate_authorized` 一条 BUSINESS stream，所有 IP 包封装在这条会话流里；`handle_runtime_event` 会对其他非 ADDRESS 的 `Open` 发 reset。多流/跨会话并发没有作为用户面能力验收。

**工程师要做的事**

1. 把 ACL 改成清晰的“本地/远端服务端口”语义或增加显式规则结构（例如允许 `local-port -> remote-port` 或“远端目的端口集合 + 回程源端口匹配”），使用普通随机源端口的客户端也能访问已授权服务端口，同时仍然拒绝未授权端口/协议。更新测试不要靠强制客户端绑定 51820 掩盖语义问题。
2. 在真实双 netns 内核 TUN CI 中增加 TCP echo/批量传输、非特权随机源端口访问允许端口、未授权端口/协议丢弃、IP 分片拒绝、MTU/大包边界、双向并发流量测试。
3. 明确动态租约续租与 BUSINESS 的耦合行为：当前续租失败在租约到期时会停止转发并结束 `run_session_loop`；若产品目标是长期守护进程，应在 `run_path` 外层实现会话重连/重新 ATTACH/重新租约的受控退避恢复（当前 Edge `run_with_retry` 在 `drive_live` 返回 Err 后是否重试取决于错误分类，需核对并测试断线重连不会卡死或重用旧 epoch）。另外 `BOREAS_BUSINESS_TEST_DURATION_SECS` 是测试限时退出开关，生产部署不得设置，文档应明确它是测试专用变量。

---

## 5. P1：在线入网（enrollment）、多 Core/旧入口与跨平台范围

- **在线 enrollment 仍未接入启动路径**：`run.rs::gate`（约 2227–2230 行）对 `core.enrollment.is_online()` 返回 `EnrollmentNotProvisioned`（`E_RUNTIME_ENROLLMENT_NOT_PROVISIONED`），对 `enrollment.enabled` 返回 `EnrollmentUnsupported`（`E_RUNTIME_ENROLLMENT_UNSUPPORTED`）。`enrollment.rs` 有策略/journal/admit 库组件，但没有在 `run.rs` 装配 listener/stream/store/issuer。本次用户教程应继续写 `enrollment.enabled = false`（静态/离线预签发材料路径可用），工程师若要把 online enrollment 也纳入“无边界”目标，需补齐在线邀请/CSR PoP/签发/撤销全链路和 `G-ENROLL` 证据。
- **多 Core mesh 路由与 failover**：Core 启动已有多成员对账调度器、`shared_core_acceptor` 与启动 gate（`run.rs` `start_configured`），`boreas pki core-request/core-authorize/core-sign-lsa` 可用；但跨 Core 的 BUSINESS 路由分发、多 Core 动态地址池一致性/防双占、Edge 自动 failover 没有经过端到端验收。教程不能把多 Core 控制面材料配置等同于跨 Core 业务转发已可用。`core_cleanup` 对非空 impact 返回错误的问题在多 Core 撤销传播中同样会卡住。
- **旧 v1–v3 CLI 入口仍在**：`node`、`daemon`/`ctl`、旧 `config-check`/`config-migrate`、`pki_v3` 仍从 `main.rs` 分发。按 `multicore-closure-checklist.zh-CN.md` 的退役条件，应在 v4 完整闭环验收后再删除/禁用并跑全仓回归，不能提前删到没有可用路径。
- **跨平台 BUSINESS 数据面**：v4 生产 `native::start` 的 TUN/BUSINESS 路径是 Linux 专用（`linux_net.rs`、`business_live.rs` 的 `#[cfg(target_os = "linux")]`）；Windows Wintun、macOS utun 只有库/设备测试，不要在用户文档宣称 Windows/macOS 已支持 v4 隧道转发。

---

## 6. 生产发布门禁（`gates.json` / `platform-release-gates.md`）

即便上面 P0/P1 全部完成，也只能说明功能闭环可用；要改 `docs/engineering/gates.json` 的 `production_approved` 与各 `G-*` 状态，必须按 `docs/engineering/platform-release-gates.md` 的正式流程提供**同一冻结 commit** 的证据并由独立审批：

- `G-DATA`：VirtualTun 与真实 LinuxTun 的 1 GiB 传输、哈希、断连/拥塞/重连矩阵（现在的 UDP echo 远不等于 1 GiB 哈希验收）。
- `G-AUTHZ` / `G-REVOKE`：完整权限链、重放/分歧、在线撤销与真实句柄清理、重启/分区/时钟回滚矩阵。
- `G-RESOURCE` / `G-PERF` / `G-DOS`：规定规模（195/291 连接等）长时 RSS/PSS/cgroup、规定 RTT/丢包/速率拓扑、分阶段洪泛与公平性。
- `G-TUN` / `G-MTU` / `G-NO-DOWNGRADE` / `G-E2E` / `G-E2E-COST`：队列/GSO/checksum/回退、DF/PTB/MTU 矩阵、严格模式失败抓包证明绝不降级发 hop-only 明文、跨场景 E2E 身份绑定及成本复测。
- `G-CONVERGE` / `G-FAILOVER` / `G-PREFIX` / `G-ENROLL` / `G-SANDBOX` / `G-UPGRADE` / `G-SUPPLY` / `G-UI` / `G-OPERATIONS` / `G-EXTERNAL-REVIEW`：各自对应的收敛/四 Core failover/前缀属性、16 路入网竞争与故障幂等、seccomp/ABI 审计、崩溃断电升级恢复、SBOM/离线双签供应链、终端安全矩阵、备份恢复/密钥吊销/过载演练，以及**独立第三方密码学/协议审计与发现闭环**。

---

## 7. 工程师交付验收清单（建议按 PR 顺序）

1. **PR A（材料与 CLI）**：正式离线动态材料/RouteGrant 签发命令 + state 目录自动对齐 + 实验 `provision-core` 明确标注/隔离 + 文档命令实测脚本。
2. **PR B（路由正确性）**：静态/动态统一 grant 规划、intent 取交集、真实 ownership/session/protected/snapshot、subject 绑定、移除恒拒 helper 和过时注释；Linux TUN 路由矩阵测试全绿。
3. **PR C（实时授权与撤销闭环）**：替换 `AlwaysLiveGate`，接 `RevocationLog`/`FenceIndex`/`StatusStore`/authority/lease epoch，接 `core_cleanup` 与 post-handoff control dispatcher，消除吞错；在线撤销/时钟回退/续租失败零泄漏测试通过。
4. **PR D（多会话与协议覆盖）**：Core 并发多 Edge 会话泵与共享 TUN 分流、TCP 与随机源端口 ACL、长期续租/释放/断线重连、多 Edge 隔离测试。
5. **PR E（生产门禁证据）**：按冻结 commit 跑齐各 gate 工作流，留存不可变 run URL/报告 SHA-256/独立评审，最后才更新 `gates.json` 并清理本次所有用户文档中的工程备注链接（如果届时所有项已闭环）。

每个 PR 最低检查：

```sh
cargo clippy --workspace --all-targets --locked --features boreas-cli/openssl-inner-tls,boreas-dns/secure-upstream -- -D warnings
cargo test --locked --workspace --features boreas-cli/openssl-inner-tls,boreas-dns/secure-upstream
sudo -E env PATH="$PATH" BOREAS_DYNAMIC_NET_TEST=1 cargo test --locked -p boreas-cli --features openssl-inner-tls --bin boreas dynamic_apply_network_installs_real_tun_lease_ip_and_cleans_up -- --test-threads=1
sudo -E env PATH="$PATH" BOREAS_FULL_NETNS_TEST=1 cargo test --locked -p boreas-cli --bin boreas --features openssl-inner-tls config::v4::run::native::tests::dynamic_live::two_netns_full_processes_forward_udp_over_kernel_tun -- --nocapture --test-threads=1
```

> 注意：本地不设 `BOREAS_FULL_NETNS_TEST=1` 时该测试函数会直接 `return` 并显示 `ok`，**不算跑过 E2E**；验收必须看 CI 中对应 step 实际执行并输出 `ECHO_OK` / 测试断言成功的日志。
