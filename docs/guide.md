# Boreas v4 所有功能與模块使用指南

此索引按“要完成的事情”组织文档，并补充 CLI、配置、传输、身份材料、路由/TUN、DNS、Mesh、升级和诊断入口。每个配置示例的 `<...>` 都是占位符；运行时必须替换为实际签发或环境值。

## 先搭起一条 Core–Edge 隧道

1. 按[安装指南](deployment/INSTALL.md)准备 Linux 二进制、TUN 和配置目录。
2. 用[双机部署教程](deployment/README.md)配置 Core 与 Edge（静态指派或动态地址池租约）、`[business]` 数据面和启动顺序。
3. 选 WSS 时按[WSS 模式教程](deployment/wss.md)准备 DNS、TLS 证书、Core listener、Edge endpoint 和检查命令。
4. 多台 Edge 接入一台 Core 或布置 Core mesh 时读[Core 拓扑教程](deployment/linux-core-mesh-topology.md)。
5. 每台机器运行 `boreas config check <file>`，再启动 `sudo boreas <file>`；按教程中的 curl/openssl/SSH 步骤分别检查入口、TLS、隧道和已许可路由。

## 配置与节点材料

- [v4 配置参考](config/README.md)：Core 与 Edge 的每个主要字段、transport、addressing、routing、控制材料和 CLI 配置命令。
- [规范配置契约](config-v4-contract.zh-CN.md)：字段类型、签名材料、归一化和验证规则；用于编写或审阅配置生成器。
- [Core 配置示例](config/core.example.toml) 和 [Edge 配置示例](config/edge.example.toml)：结构示例，不是可直接启动的真实凭据。
- [身份与网络材料](enrollment/README.md)：root pin、策略、节点私钥、地址许可、Core grants 与 `[core.control]` 公开证据用途。
- `boreas config provision-core <out-dir> [<core-state-dir>] [--advertise <endpoint>] [--port <port>] [--validity-hours <N>] [--static]`（Linux `openssl-inner-tls`）：生成一套全新随机根的实验 Core+Edge 配置，默认启用动态分配；加 `--static` 则同时生成纯静态 Core 与匹配的静态 Edge，不带动态地址束或设备签名私钥。`issue-dynamic-edge` 仍要求 Core 为动态模式；追加静态 Edge 用 `boreas config issue-static-edge <core.toml> <out-dir> --static-address <ipv4> --signing-dir <dir> --device-id <u16>`（动态 Core 与静态 Core 均适用；纯静态 Core 用 `provision-core --static` 生成）：它按 Core 状态根原子预留地址（独立预留存储，不改 Core TOML 的单条命名预留），签出 Edge 与 `edge-<id>.admission.toml`；把记录用 `admit-edge` 装到 Core 上后，运行中的 Core 会复验预留与签名指派一致才放行。
- `boreas config renew-status <core.toml> --signing-dir <dir>`：续签 Core 的状态快照，每台最长 24 小时、至少每日一次，运行中的 Core 自动采用，见[双机部署](deployment/README.md#续期状态快照core-每-24-小时必须执行)。mesh 场景每台 Core 用自己的 `--signing-dir <out>/status-keys/core-<id>`。
- 在线邀请入网：`boreas invite create <core.toml> --mode static --address <ipv4/32>` 在纯静态（`provision-core --static`）与动态 Core 上均可签发固定地址 Edge；`--mode dynamic` 需动态 Core 池，纯静态 Core 拒绝。签名密钥默认取 `<core.toml 目录>`（`root-keys/`/`ia-keys/`）。在线入网 Edge 由签发 Core 自动准入（静态邀请含静态预留），无需单独 `admit-edge`；`boreas enroll <link> --output edge.toml` 后运行 `boreas edge.toml`/`--start`。`enroll` 校验产物根钉（`pin`）与网络 ID（`net`）与链接一致。
- `boreas config provision-mesh <out-dir> --state-base /var/lib/boreas --core <id>:<host-ip>:<port> ...`：多台 Core（2–16 台）共用一个根一次签发，见[Core 拓扑](deployment/linux-core-mesh-topology.md)。`provision-core`/`provision-mesh` 生成的样例 Edge 只是 bootstrap 样例，不是 admission record，其余 Edge 须 `issue-dynamic-edge` / `issue-static-edge` + `admit-edge`；同根重签用 `provision-core --reuse-keys-from <旧输出目录>`。
- `boreas pki --help`：仅保留 `verify-policy` 离线策略验证；旧离线 PKI 签发子命令（init-ca 等 10 条）已于 P0-3 退役（退出码 2），签名材料由网络管理员签发至 v4 字段。相关构建需支持 OpenSSL ML-DSA-65 的 `openssl-inner-tls`。生产私钥应在签发环境内生成与保管。

常用配置命令：

```sh
boreas config check /etc/boreas/node.toml
boreas config show /etc/boreas/node.toml --redacted
boreas config digest /etc/boreas/node.toml
```

`check` 验证 v4 schema 和必要材料结构；`show --redacted` 检查脱敏后的配置；`digest` 为归一化配置生成摘要。启动只采用单参数 `boreas <config>`。

## 传输与隧道数据

- **Direct TCP**：Core 配置 `transport = "direct"` 和可达 `direct://host:port`；使用独立 socket 和相应 listener。
- **WSS**：Core 使用 TLS listener、证书链/私钥及路径；Edge 用同路径 `wss://host/path`。浏览器首页回落页与 WSS 隧道是同一 listener 的两种 HTTP 请求结果；详见[教程](deployment/wss.md)。
- **心跳与连接**：transport keepalive 用于维持连接；DNS endpoint 与重试规则见[重定向与 endpoint 规则](engineering/ws-redirects.md)。
- **加密记录**：`boreas-crypto` 提供记录与帧加密实现；协议行为见 `docs/protocol/` 中对应协议说明，部署者不直接调用这些内部 API。
- **IPv4/TUN**：Linux 主机用 `/dev/net/tun` 承载 overlay IPv4。设备条件、路由安装与清理见 [Linux TUN](engineering/tun-linux.md)；内核 route plan 见 `boreas-tun::v4_route_plan`。只访问 signed policy 与本机 `[routing].accept` 允许的前缀。
- **MTU/分片/批处理**：包尺寸、分片和批次上限由 packet path 与 TUN 模块负责；调优边界见[批处理设计](engineering/bounded-batch-optimization.md)和[数据面设计](engineering/data-plane-design.md)。

## DNS 功能

DNS 能力分为 DNS 封包解析、service policy、上游选择、权威/副本状态和运行时 dispatch，代码位于 `crates/boreas-dns`。相关资料：[DNS daemon 部署](engineering/dns-daemon-deployment.md)、[DNS runtime review](engineering/dns-runtime-review.md)。主要模块包括 `dns_packet_service`、`dns_runtime`、`dns_replica`、`dns_dispatch`、`dns_service_policy` 和 `secure_upstream`。listener 本身不会建立 DNS 服务；需要对应网络签发的 DNS service policy 和 runtime 输入。

### 配置与检查 DNS 转发

先从网络管理员取得 DNS service policy、允许的 zone、Core DNS 服务地址和上游地址。部署 Core 的控制材料后，确认 policy 加载，再启动 DNS 服务。使用 `dig @<core-dns-ip> <name> A` 分别查询允许与拒绝的名称；大响应再用 `dig +tcp @<core-dns-ip> <name> A` 检查 TCP fallback。DNS 专门教程覆盖监听地址、上游、ACL 和日志；`secure_upstream` 只提供加密上游适配器，不会自行生成信任锚或 DNS policy。

## Core mesh、会话与撤销

- **单 Core 多 Edge**：见[拓扑教程](deployment/linux-core-mesh-topology.md)。每个 Edge 用独立凭据和静态地址许可。
- **多 Core**：每个 Core 要有独立 Core 身份、network-issued Core peer-hop/peer/fence 证据和匹配代际；端口/endpoint 只是网络位置，不能替代签名成员关系。旧离线 mesh 子命令已退役（见 `boreas pki --help` 的退役说明，退出码 2）；控制材料由网络管理员签发至 `[core.control]` 后再按拓扑教程逐 Core 部署。
- **HELLO/ATTACH**：命名内层 TLS 验证 peer identity，HELLO 协商角色/能力，ATTACH 建立有期限的节点会话；运维材料必须由签发端与目标 Core/Edge 对应。
- **revocation/reconcile**：撤销 fence 与 owner 驱动用于判断 Core 控制面状态；相关协议在 `docs/protocol/` 的 revocation/reconcile 文档，运维设计见 `engineering/handshake-stage-evidence.md`。不要把已连通 TCP 当作 session 已授权。
- **Addressing（静态与动态地址）**：静态 Edge 用 `address` + 签名 `static-assignment`（经 admission record 接入；Core `[addressing].static` 只登记 provision 时指名的首台命名 Edge 的一条 bootstrap，不是静态 Edge 的 allowlist）；动态 Edge 省略 `address`，Core 设 `dynamic = true` 与 `pool`，由 Core 进程级 `DynamicPoolRuntime` owner 统一分配租约。动态 Edge 通过同一连接的 grant-only ATTACH 后打开 ADDRESS lane，完成 ALLOCATE → ASSIGN → SignedAck（设备私钥 PoP）→ AckResult，持久化客户端 Active 状态，并在 `[business]` 启用后按 `renew-before-seconds` 自动续租、按 `release` 释放并进入隔离回收。双方 `[hop]` 必须携带同一网络签发的完整 21 键动态束与防回滚 head；只写 `pool` 字段本身不产生签名授权。
- **BUSINESS 加密数据面与 `RouteGrant`**：`[business]` 默认开启（`enabled = false` 可关闭）；端口列表为空时放行 overlay 成员间全部流量，非空即为严格白名单。Core 与 Edge 在 TUN 安装完成后建立 PQ E2E 加密 BUSINESS 会话转发 IPv4 UDP/TCP。ACL 精确匹配会话两端 overlay IP、协议与端口（列出的端口是服务端口，客户端可用任意非零源端口）；`route-grant` 四键组提供 RouteAuthority 签名授权，运行时验签后生成路由计划。Linux 内核 TUN 接口名形如 `boreas0`；实测可用与 CI 一致的 UDP 回显脚本验证（见[双机部署 §4.3](deployment/README.md#43-验证加密-udp-业务与-acl)）。
- **Convergence**：`v4_reconcile`、revocation checkpoint 和 owner 协调成员/撤销状态；编码与事务边界见 protocol 文档。消费方使用目标 Core 的 signed authority 和 checkpoint，不把某个 Core 的本地缓存当成全网状态。

## CLI、服务和系统集成

| 入口/模块 | 用途 | 怎么使用/去哪看 |
|---|---|---|
| `boreas <config>` | 加载单个 v4 Core/Edge TOML 并启动角色 runtime | 双机部署、WSS、Core topology |
| `boreas config check/show/digest` | 静态检查、脱敏查看、配置摘要 | 本页“配置与节点材料”及配置参考 |
| `boreas pki verify-policy` | 离线 ML-DSA-65 策略验证（旧 PKI 签发命令已退役，见 `boreas pki --help`） | `boreas pki --help`、身份材料教程 |
| `boreas status/menu/console` | 状态视图和本地运维控制界面 | `boreas help` 与 `crates/boreas-cli/src/main.rs` 的命令参数 |
| `boreas node/daemon/ctl` | 现有专项服务和 socket 控制入口 | 依子命令 `--help`；配置前核对它接受的配置版本和运行平台 |
| `boreas update-check/update` | 查询或执行签名验证后的更新流程 | `boreas update-check --help`、`boreas update --help` |
| `boreas-supervisor` | service 安装、readiness、drain、sandbox 和更新 staging 组件 | `crates/boreas-supervisor` 与安装/升级文档；库模块不等于每个命令都已在主 CLI 开放 |
| `boreas-proto` | 公共消息、DNS、身份、撤销、目录数据类型 | `docs/protocol/`；不单独运行 |
| `boreas-pki` | 签名对象、身份/地址/授权验证及持久化类型 | CLI PKI 帮助与协议文档；不单独运行 |
| `boreas-crypto` | 密钥、认证加密记录与帧实现 | 库内实现，由 transport/runtime 调用 |
| `boreas-tunnel` | transport、WSS、session、mesh、packet/DNS adapter | 由 CLI runtime 调用；不独立配置监听器 |
| `boreas-tun` | Linux/macOS/Windows TUN 与 route adapter | 平台指南；实际主 CLI runtime 的 platform/feature 条件须匹配 |
| `boreas-dns` | DNS wire、policy、upstream、authority/runtime | DNS 指南与控制服务配置 |

## 更新、运行检查和开发参考

- [升级指南](upgrade/README.md)：替换二进制、检查配置和 systemd 重启。
- [发布说明](releases/README.md)：了解用户可下载包的命名和渠道。
- [协议文档](protocol/)：消息、身份、控制、撤销和会话格式。
- [TUN 与 sandbox 运维](engineering/tun-linux.md)、`engineering/sandbox-runtime.md`。
- 构建测试和 CI 维护文档属于贡献者资料；它们解释仓库代码模块，不会自动开启对应运行时功能。
