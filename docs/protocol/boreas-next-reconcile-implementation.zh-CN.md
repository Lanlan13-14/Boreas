# 撤销启动对账组件（候选实现）

`next_reconcile` 是候选 wire profile，不是已协商冻结协议。它只对经过重放的正式 lifecycle `RevocationLog` 工作；不使用实验性 `next_revoke_log`。启动必须调用 `Coordinator::open`：它检验根双签 `VerifiedMembership`、本机身份与目录匹配，然后打开现有账本、重新验证所有事件/ACK，并同步重建 fence；不能丢失账本后自动创建空账本。建账是可信运维的独立步骤。

每个目录中的其他 Core 必须独立发起带随机 nonce 的挑战。响应签名覆盖请求摘要、成员身份及完整命名空间集合。命名空间按网络、签发 Core、签名 key ID、代际和授权 epoch 区分；摘要是该命名空间中序号和事件 TBS 摘要的域分离 SHA-256 前缀链，不依赖本机日志记录顺序或 ACK。通过重叠前缀对比检测分叉；较新的事件必须逐个经当前权威验证、持久提交并同步 fence，最终与对端高水位摘要一致。任一缺口、不可达成员、过期成员/授权、错误签名或冲突都不能允许 READY；冲突会冻结。目录必须恰好只包含当前 Core 才可返回 READY_SINGLE_CORE。远端空摘要不是本地完整性的独立证据，必须由认证对端签名、绑定新鲜挑战并逐个对账。

## 集成契约和未完成项

- 尚未接入现有 Core–Core 网络会话、启动入口或 Attachment/数据面 gate；当前 CLI 的关闭门保持不变。系统仍不能宣称端到端可用。`CorePeer` 证明目录、身份和状态，不证明字节来自某条 TLS 连接；调用者必须验证双向认证并将响应绑定同一连接，掉线立即 `disconnected`。响应端需要调用 `response_for`、使用最新授权的 CoreOperational 双密钥签名，然后通过有界帧发送；拉取端需要按请求限制大小/数量、调用 `event` 和 `import`。现有 wire profile 尚未协商数字 ID、分页、deadline、请求者鉴权或消息分片。
- 状态机依赖调用方提供最新目录、抗回滚根策略和本机身份的信任边界；当前 API 并不强制证明这三个输入已持续保持最新，因此集成前包括单 Core 在内的 READY 均不能用于真实准入。不得以该组件绕过 CLI 关闭门。
- `CurrentPeerGrant` 是需要实际接入的权威接口：必须查询抗回滚、最新且未吊销的授权与状态；仅返回未过期签名 grant 不足以授权。`VerifiedMembership` 和网络策略也必须从抗回滚、最新权威目录获取；从旧签名目录无法证明成员没有增加。需要在所有准入点的同一互斥 gate 内刷新这些权威、调用 `readiness`，不能缓存 READY；成员、授权、状态、日志、会话变化必须失效旧轮次。
- 正式账本当前锁检查点不能抵御日志和锁文件一起回滚或整目录回滚。必须引入独立、防回滚单调锚，否则受该威胁模型时任何 READY 都不安全；`open` 回调必须独立核实历史状态与本机已提交事实。密钥轮换后可信历史包含证明尚无格式和验证器；不能从对端签名、事件时间或声称提交的 checkpoint 推断历史存在。缺失证据的历史缺口和重放保持关闭；`import` 只接受 `verify_current` 可得到的当前授权事件。
- fence 实现必须同步阻断 session、attachment、数据面、路由、地址和缺失 reauth 引用；账本 `Fence` trait 只规定调用，实际生产 gate/fence 清理尚未组装。ACK 本身也要求当前受信签名者状态校验。
- 不得在对账成功后假定永久完整：必须处理同步期并发撤销及网络断开，保障同一 gate / 连接上顺序提交并使受影响轮次重新对账。当前组件按调用者约束工作，不提供分布式一致性或全网原子快照。

建议 CI（OpenSSL 3.5+，ML-DSA-65 可用）：

```sh
cargo test -p boreas-proto next_reconcile
cargo test -p boreas-pki --features openssl-backend next_revoke_grant::tests::formal_tests
cargo test -p boreas-pki --features openssl-backend
cargo test --workspace
```
