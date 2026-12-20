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
root-pin = "<network-root-pin>"
policy = "<signed-network-policy>"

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
static = ["10.20.1.20/32=2", "10.20.1.21/32=3"]

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]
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
root-pin = "<network-root-pin>"
policy = "<signed-network-policy>"

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]
advertise = []
```

要使用 WSS，将 Core listener 的 `transport` 设为 `wss` 并提供证书链和私钥；Edge `endpoint` 使用相同路径的 `wss://` URL。

## 部署顺序

1. 在 Core 上准备配置、信任材料和监听端口。
2. 在 Edge 上准备各自配置，填写 Core 公布地址。
3. 两端执行 `boreas config check <config.toml>`。
4. 启动 Core，再启动 Edge。
5. 使用隧道地址测试节点连通性和已配置路由。

参考：[配置参考](../config/README.md)、[双机部署](README.md)、[安装](INSTALL.md)。
