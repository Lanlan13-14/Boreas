# GitHub Actions

## 当前工作流

| 文件 | 职责 | 动作 | 理由 |
|---|---|---|---|
| `ci.yml` | Rust 格式、Clippy、测试与工具校验 | 保留：唯一日常门禁 | PR 和 main push 只跑一份通用检查。 |
| `security.yml` | RustSec 和依赖审计 | 保留：安全门禁 | 安全扫描独立于 Rust 编译矩阵，并按依赖变更触发。 |
| `rust-tls.yml` | OpenSSL、Linux tunnel、netns 验收 | 合并至 `linux-system.yml` | 重型验收改为手动，保留单一 Linux 集成入口。 |
| `linux-system.yml` | Linux TUN 与 OpenSSL 网络验收 | 保留：手动 | 统一真实设备和端到端网络检查。 |
| `release.yml` | 多平台包、源码、校验和、GitHub Release | 保留：tag 或手动 | 只在发版时跑矩阵；手动表单保留 prerelease/stable 选择。 |
| `business-data.yml` | BUSINESS 数据面专项 | 删除 | 通用测试及验收已覆盖，重复触发。 |
| `core-mesh.yml` | Core mesh 专项 | 删除 | 与 Linux 验收重复。 |
| `reconnect-recovery.yml` | 恢复专项 | 删除 | 与 workspace/验收覆盖重复。 |
| `revocation.yml` | 撤销专项 | 删除 | 与 workspace/验收覆盖重复。 |
| `ws-redirect.yml` | WebSocket redirect | 删除 | 仅绑定已退役分支。 |
| `wss-fallback.yml` | WSS fallback | 删除 | 与现有测试重复。 |
| `dependencies.yml` | 依赖安全 | 合并为 `security.yml` | 同一审计只保留一处。 |
| `deploy.yml` | 部署脚本 | 删除 | 与主 CI 脚本检查重复。 |
| `interop.yml` | 协议互操作 | 删除 | 与 workspace 协议测试重复。 |
| `native-device.yml` | Windows/macOS TUN 实机 | 删除 | 平台打包留在 Release 阶段。 |
| `openwrt.yml` | OpenWrt 打包 | 删除 | 旧分支触发失效，Release 统一产包。 |
| `perf-gate.yml` | Direct/WSS 基准 | 删除 | 基准不再随日常推送触发。 |
| `performance.yml` | 路由/MTU 验收 | 删除 | 与 Linux 网络验收重复。 |
| `platforms.yml` | 五平台开发构建 | 删除 | 平台矩阵改在 Release 执行。 |
| `publish-prerelease.yml` | Release 发布 | 合并为 `release.yml` | 只保留一个发布入口和 pre/stable 开关。 |
| `refresh-lock.yml` | 锁文件维护 | 删除 | 主 CI 已验证锁文件一致性。 |
| `refresh-vectors.yml` | 测试向量生成 | 删除 | 维护操作不再常驻 CI。 |
| `release-promotion-gate.yml` | 发布状态报告 | 删除 | 不产出产品资产，不构成发布门禁。 |
| `sandbox-diagnostics.yml` | 沙箱诊断报告 | 删除 | 报告 artifact 无发布消费者。 |

原有 22 个 workflow 收敛为 5 个。PR/main push 的通用构建、Clippy 与测试只有 `ci.yml` 一份；安全审计按安全文件变更及 nightly 执行；真实 Linux/OpenSSL 验收按需 dispatch；release 矩阵只在 tag 或手动发布执行。
