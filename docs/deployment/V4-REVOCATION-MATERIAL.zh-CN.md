# v4 撤销材料与对账组件边界

## 当前范围

本分支提供可独立验证的组件，不是生产启动或生产验收。`run.rs::revocation_reconciled` 继续返回 `false`。没有把权威材料、RevocationOwner 或清理器接入 CLI 启动，也没有实现持续 Core 监听、拨号、断线重连或真实业务/TUN I/O 闭环。

* `boreas_pki::next_current_authority` 验证 NetworkRoot 对规范 manifest 的 Ed25519 + ML-DSA 双签，绑定完整 CoreOperational grant 和 revoker key 集合，并对每次查询检查独立 `Checkpoint` 与单调 UTC。签名有效期不证明“最新”；首次配置必须有独立可信最新视图。跨主机或整盘回滚需要独立故障域的线性一致锚。
* `boreas_pki::next_reconcile_checkpoint` 将成员、授权和可信 UTC 水位写入同一原子镜像，使用独立锚 CAS、fsync、同目录 rename 和独占锁；重开拒绝水位或 UTC 回退。格式 v2 不会自动迁移 v1。
* `boreas_pki::next_revocation_log` 暴露精确 append head 与缺失 ACK 清单。协调器拒绝缺失 ACK、日志缺口、旧策略 peer、重复进行中的 peer 挑战以及无真实本地授权的单 Core 就绪。导入后废弃其他 peer 的旧摘要。
* `boreas_tunnel::next_revocation_owner` 在同一进程锁内串行化重放、控制变更、对账轮询、deny index 检查和调用方实际 I/O closure。账本 head 必须匹配另一独立锚；本地 ACK 必须由当前本地 CoreOperational grant 双签。多 Core 授权要求每个 peer 两个方向均完成且仍在有效期内；断线或超时使整对会话失效。该锁不能约束逃逸的外部句柄，也不能代替分布式下游 fence。
* CLI 内部 `material::authority_store` 只保存 manifest 和两份根签名，不保存私钥。初始化、重开、更新与已提交 staging 恢复均要求独立锚；pre-CAS staging、格式损坏、非递增版本或存储不确定性失败关闭。它不是最新状态分发服务，也不持久化 grant/revoker/历史验签材料。

## 生产仍未完成

1. 真实 CLI 材料配置、审核后的初始化/迁移/恢复操作、最新视图持续分发和历史授权恢复。
2. 双 Core 持续认证监听与拨号、周期调度、断线重建和真实远端对账验收。
3. 将 ATTACH、地址、队列、socket/TUN 与所有不可逆 I/O 的实际资源生命周期接入同一 Owner；真实失败关闭清理、无逃逸句柄和分布式 fence 验证。
4. 最终同一提交上的严格检查、真实节点启动/数据/断链/撤销验收。

因此不得将 `revocation_reconciled` 改为 `true`，也不得把组件测试表述为生产通过。
