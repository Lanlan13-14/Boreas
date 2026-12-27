# Boreas v4 工程待办清单（更新于 2026-12-27，PR #13 / #14 / #15 已合入 `main`）

> 本文供工程团队跟踪“消除功能未接线类缺口”的剩余实现与验收工作。
> **底线不混淆：** 消除的是“材料或代码没接线导致合法配置无法工作”的工程缺口；无效签名、伪造身份、过期租约、真实撤销、越权路由、时钟回滚和持久化损坏仍必须拒绝，这是正常的安全授权结果。

## 0. 本轮已合并并验收通过的成果（不要再重做，也不要在文档里写成“未实现”）

**当前 `main` 提交：`522bb1064e4ffb204de0c28885e2a734050fb889`**（含 PR #11 动态地址、PR #12 文档、PR #13 离线签发 CLI、PR #14 实时 freshness/撤销 halt、PR #15 路由授权与 ACL 修正）。

### `main` 最新真实全绿 CI 证据（提交 `522bb10` 精确匹配）

- **Workspace CI**：run [`52072260321`](https://github.com/Lanlan13-14/Boreas/actions/runs/52072260321) —— 全部 job `success`（`Cargo.lock`、`Rust / Linux`：默认特性 `clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace --locked`、Tools/Vectors/packaging）。
- **Linux tunnel and network acceptance**：run [`52072260333`](https://github.com/Lanlan13-14/Boreas/actions/runs/52072260333) —— **全部步骤 `success`**：
  - `Lint and test OpenSSL feature set`：pinned OpenSSL 4.1.1 下 `--features boreas-cli/openssl-inner-tls,boreas-dns/secure-upstream` 的全 workspace `clippy -D warnings` 与全量 `cargo test`（非 root `runner` 用户、`nproc` 并发）通过；
  - `Verify dynamic ADDRESS TUN installation in isolated netns`：`dynamic_apply_network_installs_real_tun_lease_ip_and_cleans_up`（`BOREAS_DYNAMIC_NET_TEST=1`）在真实内核 TUN 上安装租约 IP 并清理通过；
  - `Verify two-netns full Core/Edge processes forward UDP over kernel TUN`：`two_netns_full_processes_forward_udp_over_kernel_tun`（`BOREAS_FULL_NETNS_TEST=1`）真实双 network namespace + 独立 mount/sysfs、两个 `native::start` 完整进程、内核 TUN、动态租约、RouteGrant 路由与 PQ E2E UDP 回显通过；
  - `Build OpenSSL release binary` 与 `Exercise authenticated network`（`netns_daemon_smoke.sh`）均通过。
- `docs/engineering/gates.json` 保持 `production_approved: false`、各 `G-*` 仍为 `open`——本阶段是**功能接线闭环与指定场景验收**，不等于生产 24 门禁全部关闭（见第 4 节）。

### 本轮具体合入的代码改动

1. **离线材料签发与实验 provisioning 自洽（PR #13，另含主控修正与 #15 加固）**
   - `boreas config provision-core <out-dir> [<core-state-dir>] [--port <port>] [--force]`：
     - 省略 `<core-state-dir>` 时自动写入生产派生路径 `/var/lib/boreas/v4/52525252525252525252525252525252/core/default`，并对目录链 `chmod 0700`；
     - 显式传入错误的 `<core-state-dir>` 会报 `E_PROVISION_STATE_PATH_MISMATCH` 并提示期望路径，不再静默写错位置；
     - 将根私钥与 IdentityAuthority 私钥分别持久化到 `<out-dir>/root-keys/` 和 `<out-dir>/ia-keys/`（`0700`/`0600`、防 symlink），支持 `--force` 受控覆盖；
     - 实验 `RouteGrant` 的 `subject_node_id` 固定取 `slot.device_id`（与 ATTACH 会话主体一致）。
   - 新增离线追加签发命令：
     `boreas config issue-dynamic-edge <existing-core-toml> <out-dir> --signing-dir <dir> --device-id <u16> [--udp-port <port>] [--validity-hours <N>] [--lease-ttl-seconds <S>] [--root-keys-dir <dir>] [--ia-keys-dir <dir>] [--force]`
     - 校验根 pin 与现有 Core 完全一致（错根报 `E_ISSUE_ROOT_PIN_MISMATCH`）、私钥权限 `0600` 非 symlink；
     - 池上下文（含租约 TTL）与 Core 已验证的 `Pool` 严格一致：默认继承 Core 的 TTL，显式指定不同 TTL 报 `E_ISSUE_TTL_MISMATCH`，避免两端 allocator 上下文不一致；
     - **写盘安全加固（#15）**：新 Edge TOML（含私钥）的写盘前自验改为**在目标私有目录 `out_dir`（`0700`）内生成随机名 `0600` 暂存文件、`O_NOFOLLOW` + `create_new`、经真实 `load` + `Material::from_config` + `provision(now_us)` 验签通过后原子 `rename` 落盘**，不再把含私钥的临时文件写到 `1777` 的公共 `/tmp`（消除了非 root 下 `E_ANCESTOR_UNSAFE` 失败和 `/tmp` 目录预建攻击风险）。

2. **BUSINESS 在线 freshness gate 与撤销清理闭环（PR #14）**
   - `business_live.rs` 中原来的 `AlwaysLiveGate { is_current() -> true }` 已删除，替换为 `LiveBusinessFreshnessGate`（只读原子 `halt` / `owner_ok` / `poisoned`，**不在持包锁时获取 owner 锁，无 AB-BA 死锁**）。
   - **Core 侧实时核验**：在 `business_driver_inc.rs` 构造真实的 `freshness_probe` 闭包，通过 `startup.synchronized(utc, now)` 与 `DynamicAddressGate::with_address_gate` 检查真实 `FenceIndex` / `RevocationLog`（调用 `core_revocation_current`：本地账本 gap/conflict 或有未 ACK 撤销提交时停包，且 `index.check` 拒绝已撤销主体/session/过期 access epoch 或未出示必要撤销引用）。`run_session_loop` 启动前先跑一次 probe（不通过则拒绝进入转发），运行中每 **100ms** 在非 I/O 锁上下文执行一次 probe，失败立即将 `owner_ok` 置 false 并结束会话（返回 `"business-revoked"`）。
   - **撤销事件原子 halt 清理**：`core_cleanup` 不再对非空 `Impact` 返回 `Err`。它通过全局活跃会话注册表把匹配的会话 `halt` 原子标志置 `true`（Device principal/session 精确匹配；无法证明组归属的 `Principal::Group` 撤销保守 halt 本机全部活跃 BUSINESS 会话；注册表锁中毒时返回错误而非假报 `Fenced`），随后由会话主循环观察到 halt 退出并经 `outcome.retire()` / `LinuxNetGuard` 回收 TUN、地址和路由。会话结束通过 RAII guard 自动注销注册表项。
   - **修掉 Core 续租不刷新过期时间 bug**：新增 `CorePoolHandler::committed_lease_expiry_us`（查询 `LeaseState::Active { acknowledged: true }` 的真实租约有效期）与 `advance_committed_expiry`（单调向前推进、上限 `trusted_until_us`）。Core 在处理 `Renew` 和收到 `AckResult` 的地址消息分支后都会推进 `expires_cell`；Edge 侧续租成功也用单调 `fetch_max` 更新，避免时间回退。
   - **不再静默吞流错误**：`pump_address_transport` 与 `read_address_message` 中的 `poll_authorized` 忽略非阻塞 `Busy`，其余错误传播；`AddressStream::write` 的错误显式传播。
   - **已有测试证明（非 skip）**：沙箱内用 `/tmp/pr10-prefix` 的 OpenSSL 4.1.1（ML-DSA-65 已硬断言可用）真跑了 `dynamic_live` 测试与新增 freshness/撤销测试并通过；`main` CI `52072260333` 在真 Linux runner 上全套通过。

3. **RouteGrant 主体绑定、意图交集、静态/动态统一路由与 ACL 修正（PR #15）**
   - `route_authority.rs`：
     - 新增 `verify_route_grant_for_plan_bound` 与 `RoutePlanContext` / `build_verified_route_plan_checked`：验证 `RouteGrant.subject_node_id` 与 `ManagementObject.subject_identity` 一致，并可强制要求等于当前会话的 `expected_subject_node_id`（Edge 安装时传 `attached.grant.device_id()`，不是租约 IP 尾段）；`owner_core == 0` 拒绝，不再 `.max(1)` 静默修正。
     - 新增 `intersect_with_grant`：`routing.accept` 非空时计算**本地意图与 `grant.prefix` 的子前缀交集**（`grant` 宽则保留本地 `intent`，`intent` 宽则收窄为 `grant.prefix`），不相交直接报错；不再丢弃本地意图安装整个 `grant.prefix`。`routing` 默认全空时回退为已验证的 `grant.prefix`（与现有 CI 配置兼容）。原 10 参数 `build_verified_route_plan` 保留签名委托给 `checked` 版，供 Core 侧 `business_driver_inc.rs` 调用（Core 侧可复用配置里的 grant，主体参数传 `None`）。
   - `linux_net.rs` 与 `run.rs::install_tun_and_routes`：
     - `validate_intent` 改为**前缀覆盖包含语义**（`routing.accept` 中任意前缀 `contains` 待装前缀即通过），本地显式 `routing.accept` 现在真正约束安装的路由；删除不再使用的 `routing_from_plan` 自证明回环；动态安装改为把真实 `&config.routing` 传给 `apply_dynamic_network`。
     - **静态 Edge 有 `RouteGrant` 时也生成真实 `RoutePlan` 传给 `apply_static_network`**（不再传空 plan 丢弃意图）；无 `route_grant` 且 `routing` 非空仍返回 `E_RUNTIME_ROUTE_AUTHORITY`（提示缺少路由授权材料），无 `route_grant` 且 `routing` 为空时安装 TUN 与本机地址。
     - 清理了恒拒 helper `route_authority_prerequisite` / `dynamic_route_authority_prerequisite` 及对应旧测试，更新了过时注释；新增纯函数 `protected_prefixes_for_host` 与测试（当前 `install_tun_and_routes` 传入的 `protected_prefixes` 仍为空 Vec、apply 层实时观测快照做二次 foreign route 冲突拦截，见剩余项 2.2）。
   - **ACL 服务端口流跟踪（`v4_business_authority.rs`）**：
     - 新增 `PacketAcl::with_service_ports` 与内部 `ServicePortAcl`，`business_live::build_acl` 已改用它。每个配置的端口 `P` 作为服务端口：允许任一端用**任意非零源端口**访问对端端口 `P`，并把已放行请求五元组记入容量上限 `MAX_TRACKED_FLOWS = 4096` 的有界队列（重复登记幂等、不重复占名额；满时淘汰最旧流，被淘汰流的回程包会被拒绝）；只允许精确匹配的反向五元组通过。
     - 效果：普通客户端绑随机源端口即可访问 `51820` 等服务端口并收到回包；伪造 `sport=P, dport=9999`、未授权目的端口、错源/目的 IP、未放行协议和 IP 分片全部拒绝。原有 VirtualTun 回归 `post_handoff_business_forwards_e2e_packets_enforces_acl_and_renews_lease`（含 `9999->9999` 丢包断言）在真 ML-DSA 环境下通过。

---

## 1. 剩余未闭环项（下一轮工程目标，按优先级）

### 1.1 P0 — 单 Core 同时并发服务多台 Edge 的长期 BUSINESS 会话泵

**现状证据**

- `run.rs` 的 `accept_core` / `run_core_accept_turn` / `drive_live` 仍在**同一个线程**里顺序执行 `accept -> HELLO -> attach_core -> handoff_and_drive -> run_session_loop`。一旦第一台 Edge 建立了 BUSINESS 会话进入 `run_session_loop`，Core 在第一个会话结束前不会回到 accept 循环接收第二台 Edge。
- 现有双 netns CI（`two_netns_full_processes_forward_udp_over_kernel_tun`）与新增代码都没有改变这一串行模型：本阶段验收的是 **1 Core + 1 Edge** 的完整闭环。

**要做的改动**

1. Core 在 listener 主线程维持 `accept`、HELLO 握手与调度（或 accept 后在 worker 线程做完整 attach），把建立好会话后的 `handoff_and_drive`/`drive_live` 放到**有上限的会话 worker 任务**（有界线程池或受 `limits.sessions` 约束的受控线程集）执行，让 accept 循环立即回去接下一台 Edge。注意：`BusinessSession`、socket transport、`LinuxNetGuard`、`DynamicPoolRuntime` 线程安全性（`Send`/`Sync`）需先确认：若 `BusinessSession` 或 `DynamicPoolRuntime` 非 `Send`，用**共享通道/有界 actor 任务在单个 driver 线程 multiplex 多个 `run_session_loop` 的轮次（把单会话阻塞循环拆成非阻塞 `tick_one_turn`）**比直接跨线程 `spawn` 更安全。
2. Core 的 TUN 入口改为按**多台 Edge 的目的租约 IP 集合**做 `TunView` 分流（目前每个 `AttachedSession` 在 `outcome._network` 自持一个 TUN 或在 Core 侧用 `install_overlay_vip_tun(core_vip)` 安装单一 VIP TUN，多 Edge 各自打开独立 TUN 会互相抢地址和路由）。需要一个 **Core 进程级共享 TUN 设备 + 多会话 `TunView` 路由分发器**（`CoreTunHub` 扩展为多 `destination` 会话注册表），由它统一持有物理 TUN fd、地址 `core_vip` 和租约路由。
3. `DynamicPoolRuntime` 当前在 `run.rs` 中已用 `Mutex` 串行访问，但内部包含非 `Send` 闭包组件时需拆出 `Send` 的事务入口供多会话复用；确认续租/释放只更新对应 `session_id` 的租约，互不串线。
4. 新增真实双 netns 多进程测试：`1 Core + 3 台不同 device_id 的动态 Edge`（可用 `issue-dynamic-edge` 或测试 fixture 签发不同 `device_id`）同时在线转发各自 ACL 允许的 UDP/TCP 流量，单独断开/撤销其中 1 台时另外 2 台持续收发不断流；Core 重启后 3 台租约状态从磁盘恢复且不重复发放同一 IP。

### 1.2 P1 — Edge 侧 freshness 来源与路由规划输入完善

1. **Edge 侧 freshness 目前主要依赖本地状态**：PR #14 的 Core 侧 freshness 已经实时查 `RevocationOwner`/`FenceIndex`/`RevocationLog`，而 Edge 侧（`freshness_probe` 传 `None`）目前靠 `LiveBusinessFreshnessGate` 的原子 `halt`/`owner_ok`（默认 true）加 `binding_check`（`released_cell`、租约过期时间与 `grant.validity()`）以及 `BusinessRuntime` 的 seal 有效期检查。
   - 若要求 **Edge 在 Core 被撤销或远端身份被吊销时也不依赖对端断开、本地限期停发**：为 Edge 增加轻量认证状态同步（例如在现有 `Lane::Control` 或 `Lane::Address` 上由 Core 周期性发送带根/StatusAuthority 签名且绑定当前 session/lease_epoch 的短时状态证明，`FreshnessProof { not_after, status_seq, lease_epoch }`，Edge gate 在证明超过最大宽限期（如 2×租约 tick 间隔或固定 10s）未刷新时自动置 `owner_ok=false`）。补齐对应的 Edge 侧断网/超宽限期停包测试。
2. **路由规划 `protected_prefixes` 与规划前快照传入**：
   - `protected_prefixes_for_host` 纯函数已实现，但 `run.rs::install_tun_and_routes` 目前给 `RoutePlanContext.protected_prefixes` 传的是空 `Vec::new()`，`existing_routes` 也是空 `Vec::new()`（应用层 `apply_dynamic_network`/`apply_static_network` 内部仍会实时 `observe_routes` 并检查 `ForeignRoutePresent` 和拒绝 `/0`）。
   - 建议在 `install_tun_and_routes` 调规划器前通过 `IpRunner` 读出本机非 `boreas*` 接口的 IPv4 地址与直连 CIDR 填进 `protected_prefixes_for_host`，并把真实路由快照转为 `InstalledRoute` 传给 `existing_routes`，让 `plan_route_changes` 在规划期就显式报告 protected/冲突拒绝原因，而不只依赖 apply 阶段。
3. **TCP 与随机源端口的真内核 TUN E2E 覆盖**：
   - 单元层 `PacketAcl` 的随机源端口、回程匹配与 `TCP`/`UDP` 协议区分已有测试，VirtualTun 会话测试已验证；CI 的 `linux-system.yml` 双 netns 测试目前客户端脚本仍以固定源端口 `51820` 测 UDP 回显。
   - 建议扩展 `linux-system.yml` 双 netns 步骤：客户端使用**随机源端口**（不绑 `51820` 而绑 `0`）发包验证新流表规则、再跑一轮 `allowed-tcp-ports` 的 TCP echo 双向收发、分片包丢弃与未授权目的端口拒绝。ACL 和 probe 代码已具备条件，只差把这个真 TUN 测试加进 CI。

### 1.3 P1 — 在线 enrollment、多 Core 业务路由与旧入口退役

- **在线 enrollment**：`run.rs::gate` 对 `core.enrollment.is_online()` 仍返回 `E_RUNTIME_ENROLLMENT_NOT_PROVISIONED`、对 `enrollment.enabled` 返回 `E_RUNTIME_ENROLLMENT_UNSUPPORTED`。库层 `enrollment.rs` 已有策略与 journal/admit 组件，需装配 listener/stream/store/issuer 与撤销联动才能开启 `[enrollment].enabled = true`。当前标准部署继续使用离线预签发材料（含新增的 `issue-dynamic-edge`）。
- **多 Core 跨域 BUSINESS 路由与动态池**：Core 多成员控制面对账、`shared_core_acceptor` 和 `ReconciliationScheduler` 已在运行；但跨 Core 的 LAN 路由分发、多 Core 共享同一动态池的防双占一致性、以及 Edge 对多个 Core 的自动 failover 尚未实现/验收。用户文档保持“一份 Edge 配置选择一个 `endpoint`”的准确说明。
- **旧 v1–v3 CLI 入口退役**：`node`、`daemon`/`ctl`、旧 `config-check`/`config-migrate`、`pki_v3` 仍在 `main.rs` 分发。待 1.1（多 Edge 并发）和 1.3 必要业务闭环验收后，再按退役清单移除并跑全仓测试。
- **跨平台 BUSINESS**：v4 生产 `native::start` 的 TUN/BUSINESS 数据面为 **Linux**（`linux_net.rs`/`business_live.rs` 为 `target_os = "linux"`）；Windows Wintun、macOS utun 只有库和设备测试，不要在用户文档宣称 Windows/macOS 已支持 v4 业务转发。

---

## 2. 生产发布门禁（`docs/engineering/gates.json`）

`gates.json` 当前仍为 `production_approved: false`、24 个 `G-*` 全部 `open`。要变更它们，必须按 `docs/engineering/platform-release-gates.md` 对**同一冻结 commit** 取得完整门禁证据并走离线双人签名的发布流程：

- `G-DATA`（VirtualTun/真 LinuxTun 1 GiB 传输哈希与断连/拥塞/重连矩阵）、`G-AUTHZ`/`G-REVOKE`（权限/重放/分歧与在线撤销清理重启分区矩阵，本轮 PR #14 已打基础但未跑完 gate 矩阵）、`G-RESOURCE`/`G-PERF`/`G-DOS`（规定连接规模与长时间 RSS/PSS、RTT/丢包/速率拓扑与洪泛公平性）、`G-TUN`/`G-MTU`/`G-NO-DOWNGRADE`/`G-E2E`/`G-E2E-COST`、`G-CONVERGE`/`G-FAILOVER`/`G-PREFIX`/`G-ENROLL`/`G-SANDBOX`/`G-UPGRADE`/`G-SUPPLY`/`G-UI`/`G-OPERATIONS`，以及 `G-EXTERNAL-REVIEW`（独立第三方密码学/协议审计与问题闭环）。

## 3. 下轮验收参考命令

本地（PRoot 沙箱不能 `unshare --net`）可用统一包装器 `/usr/local/bin/boreas-wt-cargo`（内置 Rust 1.100 + `/tmp/pr10-prefix` OpenSSL 4.1.1 ML-DSA 支持）跑非 netns 测试；内核 TUN 验收必须用 GitHub runner（push `crates/**` 到 `main` 自动触发，或在分支手动 dispatch）：

```sh
# GitHub runner 上自动执行（.github/workflows/linux-system.yml）：
cargo clippy --locked --workspace --all-targets --features boreas-cli/openssl-inner-tls,boreas-dns/secure-upstream -- -D warnings
cargo test --locked --workspace --features boreas-cli/openssl-inner-tls,boreas-dns/secure-upstream
sudo -E env "PATH=$PATH" BOREAS_REQUIRE_TUN=1 cargo test --locked -p boreas-tun --test linux_device -- --test-threads=1
sudo -E env "PATH=$PATH" BOREAS_DYNAMIC_NET_TEST=1 cargo test --locked -p boreas-cli --features openssl-inner-tls --bin boreas dynamic_apply_network_installs_real_tun_lease_ip_and_cleans_up -- --test-threads=1
sudo -E env "PATH=$PATH" BOREAS_FULL_NETNS_TEST=1 cargo test --locked -p boreas-cli --bin boreas --features openssl-inner-tls config::v4::run::native::tests::dynamic_live::two_netns_full_processes_forward_udp_over_kernel_tun -- --nocapture --test-threads=1
```

> 测试编写纪律提醒：凡使用 `load()` 读取临时 TOML 的测试，临时目录必须建在 `$HOME`（或 `/var/lib`）等**祖先目录没有 group/world 写权限**的位置（`/tmp` 是 `1777`，非 root Linux runner 上会被 `source.rs::check_ancestor` 拒绝）；严禁在测试中写 `if ML-DSA keygen 失败 { return; }` 静默跳过冒充通过，应直接 `.expect()` 断言环境支持。
