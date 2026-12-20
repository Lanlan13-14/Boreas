# Boreas v4 双机部署

本教程在两台 Linux 主机之间建立 Boreas v4 隧道：Core 提供入口，Edge 连接 Core。

```text
Edge 10.20.1.20  ───── 加密隧道 ─────>  Core 10.20.1.1
                                         direct://203.0.113.10:7443
```

## 1. 准备主机

两台主机需要 Linux 和 `/dev/net/tun`。Core 主机放行 Edge 访问的 TCP 端口，本例使用 `7443`。安装与主机架构匹配、启用 `openssl-inner-tls` 的 Boreas 二进制：

```sh
sudo install -m 0755 boreas /usr/local/bin/boreas
boreas --version
```

## 2. Core 配置

在 Core 创建 `/etc/boreas/core.toml`，把示例值替换为网络管理员签发的实际材料：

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

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"

[addressing]
dynamic = false
pool = []
static = ["10.20.1.20/32=edge-a"]

[routing]
accept-overlay = false
accept = []
advertise = []

[enrollment]
enabled = false

[limits]
sessions = 256
streams-per-session = 64
buffer-bytes = 33554432
```

需要控制证据时，在同一文件中加入 `[core.control]`，字段见[配置参考](../config/README.md)。`[[listen]].address` 是本机绑定地址，`advertise` 是 Edge 连接使用的地址。**目前网络面未接通：** Edge 上任何非空 `[routing].accept`/`advertise` 或 `accept-overlay = true` 会因缺少独立 `RouteGrant`/`RouteOwnership` 以 `E_RUNTIME_ROUTE_AUTHORITY` 拒绝启动，Core 也不会把配置路由实时发布；空数组为中性默认值。

## 3. Edge 配置

在 Edge 创建 `/etc/boreas/edge.toml`：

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

`[addressing].static` 用 `"address/32=device-name"` 保留地址，例如 `"10.20.1.20/32=edge-a"`；等号后是小写 device 标签，不是签名 `[hop].edge-device-id` 数字。当前具名材料路径支持静态指派。虽然 schema 接受 `[addressing].pool` 和 `dynamic = true`，生产 ADDRESS allocator/lease owner 尚未接线；Edge 没有静态 `address` 会在启动时拒绝。Enrollment 字段也可以通过结构检查，但 `enabled = true` 当前会在启动材料路径被拒绝。部署前请看[完整 v4 配置字段指南](../config/README.md)。

## 4. 验证并启动

配置中的 `root-pin`、策略签名、Core/Edge 凭据和地址许可必须来自同一网络管理员签发的材料，不能用示例占位符直接启动。先做结构校验（仅 `check`，不验证签名/凭据编码/授权/运行就绪）：

```sh
boreas config check /etc/boreas/core.toml
boreas config check /etc/boreas/edge.toml
boreas config show /etc/boreas/core.toml --redacted
boreas config digest /etc/boreas/core.toml
```

`check` 失败为 JSON（`{"errors":[...]}`，无输入回显），按错误码与字段路径补全；`show --redacted` 须显式带 `--redacted`（不带则在读文件前即拒绝），用于确认角色、listener、地址和路由，不会展开私钥；`digest` 输出 `sha256:<hex>`（规范化全文含 secret 真实字节），对 secret 为等值判据，不得发布/外传，仅本地记录。`check` 通过只代表结构合法，不代表签名已验算或节点可运行。Core 的 `address` 是本机监听 socket，`advertise` 和 Edge 的 `endpoint` 是 Edge 实际拨号的公网或可路由地址，不能互换。

启动前确认 Core 防火墙放行 TCP `7443`，Edge 到该地址的 DNS/路由可达，Linux TUN 已可用。先启动 Core，再启动 Edge：

```sh
sudo boreas /etc/boreas/core.toml
sudo boreas /etc/boreas/edge.toml
```

## 5. systemd

Core 和 Edge 使用相同的 service 文件，只替换配置路径：

```ini
[Unit]
Description=Boreas v4
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/boreas /etc/boreas/core.toml
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now boreas
sudo systemctl status boreas
```

Edge 的 `ExecStart` 使用 `/etc/boreas/edge.toml`。

## 6. 使用隧道地址

使用分配给节点的 overlay 地址访问允许的 SSH、数据库或内部 HTTP 服务：

```sh
ssh user@10.20.1.1
```

## WSS 模式

Core listener 设 `transport = "wss"`，`address` 为本机 TLS socket，`advertise` 为 Edge 可访问的 `wss://域名/路径`；填写 PEM 证书链和私钥。Edge 的 `endpoint` 路径必须与 Core `advertise` 中 URL 的路径一致；`random-path` 仅 WSS 可设 `false`（`true` 拒绝；Direct 上任何值都拒绝），隧道路径只由 `advertise` 与 `endpoint` 决定。浏览器不带 Upgrade 头的普通 GET/HEAD（常用 `/`）内置回落页通过 `fallback-page = true` 启用；隧道仍走 WebSocket 路径。完整 DNS、证书和两端配置见[WSS 双机教程](wss.md)。

## 常见问题

- **配置检查报 listener 或签名错误：**用网络签发材料替换 `<...>` 占位值，并检查 TOML 键名与大小写。
- **Edge 连接超时：**核对 Core `advertise` 与 Edge `endpoint` 的主机、端口和 `/tunnel` 路径，并放行 TCP 端口。
- **TLS 证书错误：**检查 SAN、有效期、完整证书链和私钥匹配。
- **隧道连接但目标不可达：**核对 Edge 地址与 Core 静态许可，以及双方 `[routing].accept` 前缀。
- **TUN 设备缺失：**启用 Linux TUN 支持，并确认服务可访问 `/dev/net/tun`。

多节点和多 Core 请看 [Core 拓扑教程](linux-core-mesh-topology.md)。
