<p align="center">
  <img src="docs/assets/boreas-logo.svg" alt="Boreas Logo" width="88" height="88">
</p>

<h1 align="center">Boreas</h1>

<p align="center">
  <a href="README.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.en.md">English</a>
</p>

> **开发状态：尚未达到生产可用。** 本仓库当前为开发/预发布状态。`docs/engineering/gates.json` 中全部 24 项生产门禁均为 `open`，`production_approved` 为 `false`。不要在生产服务器上部署本软件。

## 当前状态（2026-12-14）

- 分支：`work/boreas-next`，包版本 `0.1.0-pre.18`。
- 单入口：`boreas <config>`，`<config>` 是单个 `version = 4` 的 TOML 文件。版本永不猜测，字段永不覆盖，不存在 v4 ↔ 旧版本适配器（见 [配置契约](docs/config-v4-contract.zh-CN.md)）。
- 运行环境要求：Linux，且构建时启用 `openssl-inner-tls`。非 Linux 或未启用该特性，启动直接返回 `E_RUNTIME_PLATFORM_UNSUPPORTED`（退出码 2）。
- 运行时按 fail-closed 语义工作：任何前置（业务权限、传输围栏、路由权威、撤销围栏、动态地址）不满足时不建隧道，错误按 `E_RUNTIME_*` 返回。
- 历史教程中的 `v0.1.0-pre.9` 性能表格是旧版本数据，新分支未重测；切勿据此推断当前性能或验收结论。

## 已知阻断项

以下为合并/发布前必须消除的已知阻断项，来自 `docs/engineering/gates.json` 及运行时代码现状：

- **生产门禁全开：** `G-CRYPTO`、`G-FRAME`、`G-DATA`、`G-RESOURCE`、`G-PERF`、`G-ENROLL`、`G-AUTHZ`、`G-REVOKE`、`G-DOS`、`G-TUN`、`G-MTU`、`G-DNS`、`G-SANDBOX`、`G-UPGRADE`、`G-CONVERGE`、`G-PREFIX`、`G-FAILOVER`、`G-SUPPLY`、`G-UI`、`G-E2E`、`G-NO-DOWNGRADE`、`G-E2E-COST`、`G-EXTERNAL-REVIEW`、`G-OPERATIONS` 均为 `open`，`production_approved: false`。
- **独立安全审计缺失：** `G-EXTERNAL-REVIEW` 尚无独立机构的加密/协议审计报告，高/严重问题数未关闭。不得以"能跑"代替安全审计。
- **生产证据缺失：** 整机数据面与拓扑验收证据、精确发布版本在各原生平台的真机包 I/O 与功能证据、Linux 静态链接检查记录均缺失（`G-E2E`、`G-DATA`、`platforms: {}`）。
- **1Gbps 只是目标，未达成：** 仓库内不存在可复现的 1Gbps 级基准。任何 1Gbps 说法都需先通过可复现的基准测试证明，本页不声称已达到。
- **尚无完整生产运行闭环：** v4 单入口的真实双端 Core/Edge 通信验收、生产流量承载、容灾切换等均未完成（`G-FAILOVER`、`G-OPERATIONS` open）。

## 不是 WireGuard；旧版已退役

Boreas 使用自己的认证与加密协议，**它不是 WireGuard，不兼容 WireGuard 客户端。**

旧 v1–v3 配置和旧命令路径正在退役：`boreas config legacy-review` 与 `legacy-candidate` 已从 v4 CLI 退役，返回 `E_LEGACY_PARSER_UNAVAILABLE`，不读取旧源文件；仅 `legacy-verify` 保留，用于校验管理员另行签发的 v4 候选。详见 [旧版迁移边界](docs/config/next-legacy-migration.zh-CN.md)。

## 文档索引（历史/未由当前运行时保证）

以下文档是历史材料，不代表当前运行时支持；使用前须按配置契约核对当前源码行为：

- [配置契约](docs/config-v4-contract.zh-CN.md)：当前唯一生效的配置契约，契约而非验收结论。
- [双机互联教程](docs/deployment/README.md)：针对旧版 `v0.1.0-pre.9`，部署参数与运行时可能不一致。
- [安装脚本参数说明](docs/deployment/ONE_CLICK.md)：旧版安装方式，仅作历史参考。
- [多 Node 拓扑指南](docs/deployment/NODE_V3.zh-CN.md)：独立历史路径，不是当前单入口的扩展。
- [离线双签发布说明](docs/deployment/VERIFIED-SERVICE.md)：发布流程仍受门禁限制。
- [生产门禁台账](docs/engineering/gates.json)：当前门禁状态的唯一事实来源。

许可证：[GPL-3.0-only](LICENSE)。
