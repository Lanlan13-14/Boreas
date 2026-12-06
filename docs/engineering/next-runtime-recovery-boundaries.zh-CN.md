# Next 运行时恢复边界（未完成）

本文件描述可对接的代码，而非产品完成声明。`boreas <config>` 当前仍由 `revocation_reconciled` 拒绝启动；未实现全网撤销对账、可授权的双向数据面、自动重连或真实网络验收。不得将此拒绝改成 `true`。

## 拨号资源所有者

`boreas_tunnel::next_link_owner::run_outbound` 执行现有 `next_link_retry` 状态机：原目标、指数退避与抖动、超时重连、终态安全失败、取消以及重连之前销毁旧 session。对接方实现 `LinkConnector::dial` 和 `authenticate`，每次都必须使用新的 named TLS、HELLO、channel binding、撤销对账、ATTACH、地址许可、身份及 E2E 密钥；`LinkSession::run` 负责驱动 SessionIo、网络设备、严格双向包处理和各类授权，并要求在每个操作及等待时有界响应取消。`Session` 的 Drop 必须关闭连接、流、心跳计时器、TUN/路由和队列。安全错误、过期、撤销、地址隔离缺失一律不得归类为可重试传输错误。实现须自行提供加密安全随机抖动。此接口尚未对接 `run.rs`，Core 的持续监听也尚未实现。

`run.rs::drive_live` 仅在上述现有启动前置门被真实满足后维持已附着连接和心跳，遇到未经业务授权的任何帧立即失败，不转发。其 Edge 端沿用 ATTACH 的单调时间基准。它并非数据面，不应把存活等同于业务成功。

## 静态地址恢复

`next_static_recovery::restore_reusable_static_ledger` 由地址权威调用；它需要已经从持久签名记录重新验证的旧 assignment、grant 和 permit、已认证并持久提交的精确结束证据和精确复用隔离证据。必须在唯一地址权威事务内与撤销和新签发串行化；函数仅检查对象一致性和账本精确匹配，不能证明证据真实性、可信状态是否过期、全网隔离或已持久化。旧连接断开、进程退出、本地超时均不构成复用凭据。失败不返回账本。恢复账本必须与 `CoreAttachInput.previous_permit` / `previous_attach_epoch` 的同一持久快照原子绑定，随后用于同一签发事务，不可多实例并发。已更正新会话 acquisition 的 predecessor：它不是同会话 renewal；位置仍由签名校验和持久提交严格推进。

现有 CLI `attach_core` 依旧对存在旧许可 fail-closed：尚缺签名持久记录反序列化、历史验签、撤销对账、真实隔离事件以及崩溃安全的权威事务，不能仅因为函数存在就删除该 fence。无法证明隔离时允许保持不可重连，不允许重复发放。

## 撤销与数据面

可信撤销事务完成后，调用 `EdgeAttachSession::terminate_authorization(now)` 或 `CoreAttachSession::terminate_authorization()`，立即销毁对应 session、队列、E2E、TUN 和路由；这两个方法本身既不验证也不持久化事件。调用方还必须限制撤销作用于确切 NetworkID、主体、generation、access epoch 和 session，先完成当前 Core 的全网缺口对账，接收实时撤销并阻止 race；当前尚无对接。

业务实现还需将已认证会话接入 `SessionDispatch` 的授权和双向流控，绑定独立 E2E、逐包 ACL、源/目标地址许可、身份和路由授权；任何来源身份、地址和策略不匹配必须丢弃，撤销后已排队数据不能泄漏。旧协议 `e2e.rs` 的存在不能证明其已安全接入 Next。尚需 Direct/WSS 的真实双向 TUN、断链重连、心跳、撤销、授权拒绝、进程崩溃恢复以及地址竞争端到端测试。
