# GitHub Actions 怎么看

> 本页标签与 `.github/workflows/*.yml` 的 `name:` 字段以文件为准（改 workflow 显示名须同步 `performance.yml` 对 `Linux tunnel integration` 的 `workflow_run` 监听）。原 `crypto-poc.yml`（OpenSSL CLI 冒烟）与 `node-v3-runtime.yml` 已删除；`rust-tls.yml` 的 `serial-performance` job 在合并后不再存在。

| 标签 | 看什么 | 何时看 |
|---|---|---|
| Workspace build and test | `Cargo.lock`、`Rust / Linux`、`Rust / Windows`、`Tools / Vectors and packaging` 并行；仅 Linux Rust 作业上传格式补丁 | 常规代码 PR；只改普通文档不触发 |
| Linux tunnel integration | 真实 Linux 隧道和加密认证（pq768）；含 functional netns、私有 DNS、主备切换、双向吞吐和 GSO；job 为 `acceptance-scope` / `openssl-rust-mtls` / `identity-candidate` / `functional-netns` / `mandatory-acceptance`，不再有 `serial-performance` | 改隧道、加密或部署相关代码；查看运行摘要中的实际覆盖 |
| Network routing checks | 路由/MTU 矩阵（`tools/release/netns_routing_matrix.sh`）；`performance.yml` 的 `source` / `routing` / `required` job；自动监听 `main` 上「Linux tunnel integration」完成事件，或手动输入受信 `source_run_id` | 延迟路由验收；最终汇总所需作业未实际成功即不通过 |
| Dependency security audit | Rust 依赖和原生 OpenSSL 安全通告、构建固定项 | 依赖与安全验收；保留每日检查 |
| Linux TUN device tests | 真设备包收发与清理（Linux） | 改隧道设备时 |
| Native packet devices | Windows/macOS 驱动真包验证 | 改数据设备时；不是普通单测的重复 |
| OpenWrt Package | 路由器用户空间兼容、五平台开发包可执行及两种静态 Linux 包 | 主线、交接验收分支或手动；不会发版 |
| Release / Build, verify and publish | 本次提交的五平台和静态制品构建、校验与发布；只在最后发布作业授予写权限 | 正式候选全部验收通过后手动触发；不替代真实网络验收 |

正式吞吐测试（默认、GSO、高延迟及网络矩阵）统一在隔离的测试命名空间中启用 BBR 和 FQ，将 TCP 收发缓冲的默认值和上限设为 32 MiB；实际通告窗口仍随链路变化。延迟档保留 RTT 和丢包设定，不再用 netem 限速。环境不支持 BBR 或无法应用配置时，测试失败而不静默回退。部署默认值不变。

正常链路与高延迟链路的三轮双向吞吐下限和完整性检查仍自动跑；单电路的首秒观测与短长传输对比是手动诊断，不替代正式门槛。测速环境与旧版不同，数据不能直接用来归因代码提速。`skipped` 不算通过。

集成运行只构建并验证一次候选制品。适用的功能验收分配到独立的 `functional-netns` job；吞吐和 GSO 观察在 `rust-tls.yml` 内部的 `openssl-rust-mtls` / `functional-netns` / `mandatory-acceptance` 中完成，不再有独立的 `serial-performance` 顺序 job。`rust-tls.yml` 的 `acceptance-scope` 输出 `candidate_pr`（旧名 `next_pr`），且 `work/v111-handoff` 等分支名仍在受信 ref 列表中（见 `rust-tls.yml:11` 与 `:1033` 起的 `if:` 条件）——不要据本页声称它们已不是验收资格。开发二进位制归档名称不变；构建证据仍在 `rust-tls-<run_id>`，功能日志在 `rust-tls-functional-<case>-<run_id>-<attempt>`。

[v4 CI 去重审计（文件名保留历史 boreas-next 前缀）](boreas-next-ci-consolidation.zh-CN.md) 记录此前各分支的作业依赖和制品消费者。同一 runner 的成对性能样本保留串行；独立功能矩阵可并行。不同平台、签名责任或测试参数的作业即使都构建 Linux 制品，也不能仅凭名字相似合并。重命名工作流时同时核对 `workflow_run` 的显示名引用，不能用改名绕过验收。

## OpenSSL 版本与历史证据

目前集成与发布使用官方 OpenSSL `4.1.1`，并验证源码摘要、编译选项和链接。旧报告里的 `4.1.1-dev` 对应以前受审的固定提交 `941390af2ac35f41d2f95bb0bac823dbf0700845`，不是当前构建所用版本。查某次运行时，以该运行的构建摘要和制品清单为准，不将历史证据自动转给新版依赖。
