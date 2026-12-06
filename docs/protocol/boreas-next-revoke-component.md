# Next 撤销组件集成边界（草案，未启用运行时）

本组件不是完成的 Core–Core 撤销功能，默认构建不启用，只有明确打开 `experimental-next-revocation` 才可编译测试。其事件/ACK 字节布局和 `BOREAS-V4-*` 单签域与生命周期契约的 `BOREAS-NEXT-REVOKE` 对象类型、封装及 Ed25519 + ML-DSA-65 双签要求**不一致**，不得互通或用于生产。`issuer_key_id = SHA256(hop SPKI DER)[0..16]` 亦为候选方案。grant 当前仅绑定 ML-DSA-65 Hop key；ACK signer 的 `operational_authorized` 只是调用方断言，不是 CoreOperational 的密码学权限证明。正式实现必须按已核准契约重做签名、权限绑定与互通向量，不得把这些候选调用当成最终授权。grant 本身仍由 NetworkRoot 双签。

## 接口与调用顺序

1. 验证独立 pin、policy、签名 Core hop binding 和双签 revoker grant；独立认证当前 generation/authorization epoch 与 signer 吊销状态。通过 `next_revoke_event::verify_current` 验证规范 TBS、域分离 ML-DSA 签名、全网 scope 与操作能力。传入的当前值必须来自可信当前目录/策略/状态，不可来自事件或对端。该函数只处理当前 grant，历史有效性和先前承诺验证尚无实现；旧历史补拉需要新的经过评审的验证器，否则保持 RECONCILING，不能伪造 token。
2. 在部署时显式 `RevocationLog::create`，启动时只 `open` 已有日志，传入可重新验签的验证器和 `Fence`。启动门禁必须在调用前关闭，完整重放所有事件且重建 fence 后仍须进行网络对账。不得以 `local_gap_or_conflict() == false` 当作对账完成。`gaps(namespace)` 提供本地缺口，不能推断从未观察到的 namespace 是否完整。
3. `receive` 由 Core–Core 认证、受限流调用，调用者持有跨 admission、数据包收发、队列 dequeue、地址和路由的统一 gate；提交和同步 fence 之间不能有可见放行窗口。`Fence::fence` 必须在返回前同步地设置拒绝标记并取消新接入、新流、相关会话/队列、permit/lease/route 使用；未引用的旧撤销须立即 fence 新 reauth，不能仅按 access epoch 简单比较。OS 删除失败可以返回 `Residual`，拒绝不可撤销。错误时保持 gate 关闭并告警；不能当作成功。
4. 成功 ACK 在 fence 后由 `AckSigner` 生成、追加 `AckStored` 并 fsync，才由 `receive` 返回原始字节；重复事件复用原始字节。提供了 ML-DSA `LocalAckSigner` 和 `next_revoke_ack::verify`，接受方必须独立确认 receiver 网络、Core/世代、当前状态及业务授权，禁止把 `operational_authorized=true` 视为验证。ACK 仅证明单个接收 Core 的声明。源端确认集合必须来自**认证签名成员目录**，每个成员独立 UNCONFIRMED/OFFLINE/FAILED/CONFIRMED，尚未实现；不能声称全网完成。

`RevocationLog` 是有界单写者日志，记录完整事件 TBS、签名、接收时间、单调 fence generation 和前序 hash；可重放目标、操作和 epoch，外部 fence 将其解析为可重复执行的 permit/lease/route/queue 意图。并未记录逐个资源的枚举或清理进度，现阶段不等同于完整 lifecycle §8.3 账本设计；使用前须完成资源意图/清理进度和静态 permit、动态 lease、路由所有权集成。日志出现部分记录、锁标记污染、签名失效、冲突或 I/O 错误时 fail closed。冲突记录保存第二份已验签事件，重放保守 fence 两份，返回错误而非选择赢家。

日志使用受限文件权限、NOFOLLOW 和独占锁，但**不会安全验证全部父目录**：调用者须在私有、可信、不被重命名或替换的目录中运行，保护整个父目录链及日志和锁。hash chain 不防同权限篡改或有效前缀/整目录回滚，不可当防回滚信任锚；必须提供独立持久单调 checkpoint/可信状态及恢复流程。当前不实现压缩、全局回滚检测、发送队列、签名目录对账、原始源事件持久导出、发起者持久单调 seq、自动重试、在线 dispatcher、dataplane 或真实资源 fence，因此不能发布或打开接入。`AckSigner` 为可替换的信任边界；错误实现可以伪造本地 ACK，生产应使用受审签名器并在接收端再次验签。

## 验证

这些组件尚未接入生产运行时。项目正式集成验收使用工作流固定的 OpenSSL 4.1.1（参照 `.github/workflows/rust-tls.yml`）；受控 Linux 测试可运行以下命令，测试通过不等于多 Core 撤销验收通过：

```sh
cargo test --locked -p boreas-pki --features experimental-next-revocation next_revoke
cargo test --locked -p boreas-pki --features experimental-next-revocation
cargo clippy --locked -p boreas-pki --features experimental-next-revocation --all-targets -- -D warnings
```

现有测试覆盖真实 ML-DSA 正负例、签名域、ACK 绑定、逆序与本地 GAP、重复精确 ACK、重启重放 fence、首 ACK 签名失败恢复、冲突、独占锁、半写/污染锁及缺失日志。还需在 CI 故障注入每个写/fsync/门禁崩溃点，验证文件系统语义、真实同时到达竞争、每种目标/操作、撤销后静态/动态地址、队列 dequeue、路由残留、reauth 未引用冲突、历史承诺、跨 Core 会话与逐成员 ACK，并测量真实 p50/p99/max；这些均未运行/未声明达标。
