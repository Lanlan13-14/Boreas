# Boreas Next 开发交接（2026-12-08）

## 状态与安全边界

本次提交是**开发中进度快照，不是生产可用版本**。`crates/boreas-cli/src/config/v4/run.rs` 的 `revocation_reconciled` 仍恒为 `false`，生产启动保护必须保持失败关闭。动态 Edge、持续并发监听、完整业务数据面、接入后重连及撤销运行时尚未闭环。不要用恒真、空账本、静态签名或测试替身绕过权限和对账，也不要将本次推送视为验收、合并 main 或发布授权。

本提交基于 `3204bd2f580c8ca28d0fab69eca7bb9769b22129`，目标分支 `work/boreas-next`。仓库中的源码和本文档以本提交为准；外部隔离树是候选，并未自动包含在该提交中。

## 主树已包含

- ATTACH Edge/Core 在真实认证连接上完成双向 FIN 并向 `BusinessSession` 交接原有 transport、dispatch、信用账本及累计水位。交接有静默条件；时间倒退、过期和错误失败关闭。相关：`crates/boreas-tunnel/src/next_attach_session.rs`、`next_session_bridge.rs`、`next_business_session.rs`。
- 真实 Core–Core 命名 TLS/HELLO 和受限撤销对账流组件：`next_inner_named.rs`、`next_hello_exchange.rs`、`next_reconcile_stream.rs`。对账流是组件，尚无生产双向持续调度。
- 已验证本地 Edge Hop 身份及签名窗口；接入至业务阶段保留可信 UTC/单调时间底线及最短授权期限。`crates/boreas-cli/src/config/v4/material.rs`、`run.rs`。
- 撤销日志恢复、检查点、ACK 缺失拒绝、日志偏移锚定及可核验上下文组件：`crates/boreas-pki/src/next_revocation_runtime.rs`、`next_reconcile_checkpoint.rs`、`next_revocation_log.rs`。本地 checkpoint 不证明最新性，也无法检测整盘/VM 回滚。
- 动态租约证书持久与双签验封、证书 TTL 和 ACK deadline 分离、实时路由调用方检查接口：`next_address*.rs`、`next_dynamic_lease.rs`。没有真实设备签名 ACK 生产流程。
- 状态文件加锁、目录 fd 相对读取/写入、FIFO 非阻塞拒绝、有界数据分配、原子接入快照及失败清理；链接丢失/协议/授权错误分类，建立前保守退避及退役接口。实际接入后自动重连未接线。
- 基线数个文件只调整分行，修复当前工具链 `clippy::possible_missing_else`；没有改变这些判断的语义。

## 103 隔离快照验证（非生产节点验收）

构建测试只在 `103.240.198.233` 的 `/root/boreas-next-push-verify-1208`，`CARGO_TARGET_DIR=/root/boreas-next-fast-20261207/target`，`CARGO_INCREMENTAL=0`，串行执行。精确提交代码加本文件前：

- `cargo clippy -j1 -p boreas-pki --features openssl-backend --all-targets -- -D warnings`：通过。
- `cargo clippy -j1 -p boreas-tunnel --features openssl-inner-tls --all-targets -- -D warnings`：通过。
- `cargo clippy -j1 -p boreas-cli --features openssl-inner-tls --all-targets -- -D warnings`：通过。
- CLI v4 native 24 项；ATTACH 会话 25 项（含 Direct/WSS 双端同连接交接）；session bridge 12 项；撤销 formal 10 项；对账流 5 项；当前租约 8 项；动态租约双签 1 项：均通过、0 failed。过滤时应检查 running 数量，0 项不能算通过。
- 这些是组件/夹具测试；真实节点多 Core 对账、真实 TUN 双向、自动重连、动态地址、撤销竞态及原有三项完整验收仍未通过或未运行。

## 未合入的隔离候选

以下保留在执行环境，**不随本提交推送**：

1. `/var/minis/workspace/boreas-next-parallel-revoke-1208`：`AuthorityView`、`RevocationOwner`、`AuthorityStore` 等候选；较早快照 4 项材料存储、4 项权威、6 项 owner、12 项 formal 测试通过；最新变动必须重新独立审阅、合并、测试。权威状态最新性和历史签发者授权不能由签名有效期证明。
2. `/var/minis/workspace/boreas-next-parallel-data-1208`：权限门、多个会话 TUN、Core 中继和有界入口候选；隔离快照入口 2、中继 12、权限门 4、TUN switch 4、会话 7 项通过，采用测试授权，并非生产真实授权或多节点验收。
3. `/var/minis/workspace/boreas-next-device-identity-1208`：设备身份双签、设备签名 ACK、私钥文件安全读取和地址客户端状态机候选。早期快照身份 5、ACK 1、地址双签分派 1，安全读取材料 11、source 28 项通过；后续地址客户端状态机尚未经编译。其 wire profile 未冻结、实时权限与具体客户端持久存储未接线。
4. `/var/minis/workspace/boreas-next-parallel-address-1208`：动态地址其他候选。多个树存在交叉文件和不同快照，禁止整树覆盖；应逐文件合并，保留本提交已有逻辑并重新验证。

恢复包：`/var/minis/shared/boreas/next-20261207-recovery/` 中 `pre-push-1208.patch`、`pre-push-1208-untracked.tar.gz` 及 `device-identity-*`、`data-relay-*`、`revoke-authority-*`。以各隔离树和最新备份时间为准；这些本地路径不等于 GitHub 交付物。

## 后续工作顺序

1. 以已认证、防回滚、具最新性证据的成员/授权/撤销状态，可信时间和独立 checkpoint 实现正式日志与历史验签恢复；构建真实 `RevocationOwner`，实现双 Core 认证对账持续监听、拨号、断线与重建。
2. 将 ATTACH、地址、业务队列、socket/TUN 不可逆 I/O 和资源清理纳入同一真实撤销栅栏；验证撤销与并发 check/use、异常及清理不确定场景。
3. 完成设备身份和签名 ACK 协议与稳定编码，实际同会话 ADDRESS 分配、持久 COMMITTED/ACTIVE、客户端恢复与续租释放、地址和路由安装；按生命周期规范处理崩溃恢复与旧代隔离。
4. 实现 Core 持续多入口多连接、经认证目的地发现、E2E、逐包 ACL、动态/静态路由所有权及可靠退出；Edge 接入后断线重连需先验证旧代资源被真实清理并执行防重放。
5. 在同一最终提交上重新跑严格检查、三项原 skipped 验收及真实节点启动、双向数据、断链重连、动态地址和撤销；验证通过后才考虑合并 main 和发布 pre。

## 环境和操作注意

用户授权清理可重建编译中间产物；2026-12-08 已删除 103 的 `/root/boreas-next-fast-20261207/target/debug/incremental`，未删除其余编译现场，清理后可用约 2.4 GB。`boreas-v3` 检查为 active；不得覆盖或重启现网服务。用户禁止本机编译；103 SSH 密码只从环境变量 `ZEPHYR_BUILD_SSH_PASSWORD` 引用，严禁写入 Git、日志或交接文档。每次远端构建前检查空间和并发，优先串行并关闭增量编译。
