# Boreas Next 撤销验证与日志实现边界

本实现使用 `boreas_proto::next_revocation` 的确定性 CBOR Event/ACK 信封与 `signature_input`；该 CBOR 数值编码配置仍须对端协商，不能冒充已冻结的互操作标准。旧 `next_revoke_event` / `next_revoke_log` 是另一套候选格式，不能作为本实现输入或自动迁移。

## 根授权的事件双公钥绑定

`next_revocation_event::KeyBinding` 是新增的、由独立 NetworkRoot 的 Ed25519 与 ML-DSA-65 对同一消息双签的声明。其 TBS 是固定 129 字节：版本 1（1）、现有根双签 `RevokeGrantStatement` 的 TBS SHA-256（32）、issuer key ID（16）、Ed25519 SPKI DER SHA-256（32）、ML-DSA-65 SPKI DER SHA-256（32）、not_before 和 expires（各 8，大端，UTC 微秒）。签名输入为 `BOREAS-NEXT-REVOCATION-KEY-BINDING\0 || TBS`。声明有效窗口必须包含于对应 grant 和已验证 network policy 的窗口内。公钥必须是不同算法的真实 SPKI；绑定和根签的 grant 共同覆盖网络、Core、generation、ALL_EDGES、capabilities、authorization epoch 和策略摘要。签名和解析不会自行证明此授权仍是最新或尚未被撤销。

先用 `verify_edge_access_revoker_grant` 验证根授权，再用 `verify_key_binding` 验证根双签的绑定和公钥；`verify_current` 严格解码 Event，比较网络/Core/key id/generation/epoch/操作能力及签名时间窗口，验证相同正式 TBS 的两种算法签名，得到不可公开构造的 `VerifiedEvent`。`not_before` 作为签发窗口下界；事件必须处于其半开窗口，且整个事件窗口包含在密钥绑定窗口内。调用者必须以认证、防回滚的来源在持有同一执行门锁期间检查最新 generation、authorization epoch 和 signer 未撤销状态，且重验信任后立刻使用；此代码未提供该状态来源，不能用事件自身或 bool 来代替。`verify_committed` 仅供重启重验已持久提交的精确事件，它使用日志收取时间核验原事件窗口，产生只能重放、不能新接收的令牌；不实现退休授权下的历史缺口证明。

## 持久接口

Linux/OpenSSL 后端提供 `next_revocation_log::RevocationLog::{create,open,receive,retry_ack}`。`create` 仅限可信操作者明确新建，`open` 只打开既有文件；实例与网络、本地 receiver Core ID/generation、调用方 binding 绑定。持久提交含正式双签 Event 全信封、接收时间及可重建 fence 的全部事件字段，链式哈希、fsync 后调用同步 `Fence`；调用者必须持统一排他门锁，任何错误时全局关闭准入。`Fence` 必须同步拒绝已撤销对象并驱动活动会话/数据面和资源清理，不能以这里的 trait 声称运行时已经执行。

首次 ACK 需要提供双签签名器，以及调用 `next_revocation_ack_check::check_ack_signatures` 的校验闭包；日志进一步校验本地接收 Core、网络、generation、事件摘要、ledger epoch 和 fence 状态，将原始信封 fsync 后才返回。`retry_ack` 从持久字节重传；先前已提交但签名失败导致没有 ACK 时，重启先重放 fence，再创建并存储首个 ACK。ACK 检查器只证明签名及根授权范围，调用者还须独立验证 ACK signer 当前/历史 epoch 和状态。若该信息不可用，禁止以 ACK 声称确认。

`open` 对所有事件和 ACK 调用提供的验证器，重建 fence；任何非规范/缺失记录、链断裂、无效签名、未完成写入或检查点不符均报错，不能退化为空日志。锁文件包含已 fsync 长度与链头，可检测单独对日志的截断（含截断成合法空头）；追加中毒标记不干净时拒绝打开。文件及祖先目录须防替换、回滚和删除；同时回滚日志与锁文件、整个目录丢失或恶意有写权限者重写均不能靠本地 hash chain 检出，必须配独立认证单调检查点，当前尚未接线。

## 必要后续

当前没有把上述接口接入 Core–Core REVOKE 流、启动准入门、共享数据面 fence、session/地址/路由/队列清理、已认证状态分发、严格跨 Core 对账或管理 UI，也没有实现签名密钥轮换后的可信历史包含证明和跨回滚检查点。因此不能宣称线上即时撤销或全网确认；不能在上述信任条件未满足时启用放行。`open` 的 ACK 校验若只使用当前有效 grant/时间，历史 ACK 过期或授权轮换后会 fail closed，仍需受信历史验证路径。无本机编译或测试运行记录。
