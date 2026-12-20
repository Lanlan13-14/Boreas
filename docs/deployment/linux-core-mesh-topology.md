# Boreas v4 Core 网络拓扑

本页介绍 Core 作为统一网络入口的部署方式，以及 Edge 与 Core 之间的连接关系。当前用户配置以一台 Core 和多台 Edge 为主要形态；每台 Edge 通过自己的 `endpoint` 连接选定的 Core。

```text
                    ┌──────────────┐
                    │    Core A    │
                    │ 10.20.1.1    │
                    └───┬──────┬───┘
                        │      │
                    Edge 1  Edge 2
                    10.20.1.20 10.20.1.21
```

## Core

Core 需要具备可访问的网络入口、Core 节点材料、网络信任材料、地址和路由策略。单入口 Direct 示例：

```toml
version = 4
instance = "core-a"

[node]
role = "core"
private = "<core-private-credential>"
root-grant = "<signed-core-grant>"
revocation-grant = "<signed-revocation-grant>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64 位小写十六进制网络根指纹>"
policy = "<base64 签名策略>"

[core.control]
manifest = "<signed-control-manifest>"
manifest-ed25519 = "<ed25519-signature>"
manifest-mldsa65 = "<mldsa65-signature>"
grants = ["<signed-grant>"]
revokers = ["<signed-revoker>"]
key-bindings = ["<signed-key-binding>"]
status = ["<signed-status>"]
peer-hops = []
peers = []
fence = "<signed-fence>"

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"

[addressing]
dynamic = false
pool = []
static = ["10.20.1.20/32=edge-a", "10.20.1.21/32=edge-b"]

[routing]
accept-overlay = false
accept = []
advertise = []
```

`[core.control]` 放置网络管理员提供的签名公开控制材料。Core 对外公布的 `advertise` 应使用其他节点可以访问的主机名或 IP 地址。

## Edge

网络管理员为每台 Edge 签发静态地址许可，并在 Core 的 `[addressing].static` 表中预留对应地址。Edge 的 `address` 必须与该许可一致。

```toml
version = 4
instance = "edge-a"
endpoint = "direct://203.0.113.10:7443"
address = "10.20.1.20/32"

[credential]
private = "<edge-private-credential>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64 位小写十六进制网络根指纹>"
policy = "<base64 签名策略>"

[routing]
accept-overlay = false
accept = []
advertise = []
```

## WSS 模式

Core 将 listener `transport` 设为 `wss`，本机 `address` 绑定 TLS 端口，对外 `advertise` 写 `wss://主机名/路径`，并填入 PEM `certificate-chain`/`private-key`。Edge `endpoint` 须与 Core `advertise` 中的 URL 路径相同（`random-path` 仅 WSS 可设 `false`，`true` 拒绝；Direct 上任何值都拒绝）。普通浏览器不带 Upgrade 头 GET/HEAD（常用 `/`）的内置页面由 `fallback-page = true` 开启；它与 WebSocket 隧道路径分开，详细 DNS、证书和验收见 [WSS 双机教程](wss.md)。

## 多 Core mesh 配置

多 Core 不是把多个地址加到 Edge `endpoint`。每个 Core 需要唯一 Core ID、自己的私钥和 network-authorized `[core.control]` peer/peer-hop、fence、revocation、generation 一致的签名证据。端点地址只负责找到 peer，不能代替成员授权。离线生成流程是：

```sh
boreas pki core-request /secure/core-b-private 00112233445566778899aabbccddeeff 12 7 30
boreas pki core-authorize /secure/offline-ca /secure/previous-roots.pem core.request /out/authorized-roots.pem 12
boreas pki core-sign-lsa /secure/core-b-private /etc/boreas/roots.pem /out/core-b.lsa 7 1 300 11:12:500
```

确切参数和材料输入格式可运行 `boreas pki --help` 查阅；私钥留在对应 Core，跨节点分发签过名的公开 grant/LSA 和 peer 控制材料，并按配置契约放入每个 Core 的 `[core.control]`。先启动并确认 Core reconciliation/LSA 状态，再启动 Edge；每份 Edge 配置一次选择一个 Core，不能据此推断自动 failover。

## 逐台部署与验收

1. 为每台 Core 建立唯一身份并取得 network-issued mesh 控制材料。
2. 为每台 Edge 申请独立私钥、唯一静态地址和匹配签名许可。
3. 每台机器只保存自己的私钥；公开签名证据按 peer 分发。
4. 对每份 TOML 执行 `boreas config check <file>`。
5. 放行 listener TCP 端口，先启动所有需要的 Core，再启动 Edge。
6. `[routing]` 目前仅作结构字段：Edge 因缺少 `RouteGrant`/`RouteOwnership`，非空路由意图会以 `E_RUNTIME_ROUTE_AUTHORITY` 拒绝启动；Core 也不会将配置路由实时发布。Edge-to-Edge 转发尚未接通。

详见[配置参考](../config/README.md)、[身份与网络材料](../enrollment/README.md)、[WSS 教程](wss.md)、[双机部署](README.md)和[安装指南](INSTALL.md)。


## 生成 Core mesh 材料

每个 Core 用独立私钥、Core ID 和 generation。按[身份材料教程](../enrollment/README.md)在新 Core 私钥环境运行 `boreas pki core-request ...`，只把 `core.request` 交给离线网络 CA；CA 运行 `core-authorize` 签发 roots/grant；新 Core 再运行 `core-sign-lsa` 生成公开 LSA。具体可复制参数和字段解释见身份材料教程。私钥留在各自 Core，不随 request/LSA 分发。将签发的 peer-hop、peer、fence、revocation 与 generation 匹配材料配置到每个 Core 的 `[core.control]`，然后逐台运行 `boreas config check`。先启动 Core 并确认 reconciliation/LSA 状态，再启动 Edge。
