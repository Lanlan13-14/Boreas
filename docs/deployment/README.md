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
root-pin = "<network-root-pin>"
policy = "<signed-network-policy>"

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"

[addressing]
dynamic = false
pool = []
static = ["10.20.1.20/32=2"]

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]
advertise = []

[enrollment]
enabled = false

[limits]
sessions = 256
streams-per-session = 64
buffer-bytes = 33554432
```

需要控制证据时，在同一文件中加入 `[core.control]`，字段见[配置参考](../config/README.md)。`[[listen]].address` 是本机绑定地址，`advertise` 是 Edge 连接使用的地址。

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
root-pin = "<network-root-pin>"
policy = "<signed-network-policy>"

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]
advertise = []
```

每台 Edge 使用自己的私有凭据和签名静态地址许可。Edge 的 `address` 与 Core 的 `[addressing].static` 条目必须一致。

## 4. 检查与启动

```sh
boreas config check /etc/boreas/core.toml
boreas config check /etc/boreas/edge.toml
```

先启动 Core，再启动 Edge：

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

更多字段见[配置契约](../config-v4-contract.zh-CN.md)和[Core/Edge 拓扑](linux-core-mesh-topology.md)。
