# Boreas v4 Core 网络拓扑

本页介绍 Core 作为网络入口、Edge 接入 Core 的拓扑，以及静态地址与动态地址池在多节点场景下的配置方式。

```text
                    ┌──────────────┐
                    │    Core A    │
                    │ 10.20.1.1    │
                    └───┬──────┬───┘
                        │      │
                    Edge 1  Edge 2
                 静态/动态租约   静态/动态租约
```

## 单 Core 与 Edge 地址分配

Core 提供 listener、网络信任、地址池和路由策略；每台 Edge 通过 `endpoint` 选择要连接的 Core。

### 静态地址模式

- Core `[addressing]`：`dynamic = false`，在 `static` 中为每台 Edge 预留唯一 `/32` 地址，例如 `static = ["10.20.1.20/32=edge-a", "10.20.1.21/32=edge-b"]`（等号后为小写 device 标签）。
- 每台 Edge 写对应的 `address = "10.20.1.20/32"`（或 `.21`），并在 `[hop]` 携带该地址的签名 `static-assignment` 与自身独立的身份凭据。
- 需要加密业务流量时，Core 与各 Edge 配置 `[business]`（见[双机部署教程](README.md)）。

### 动态地址池模式

- Core 设置：

```toml
[addressing]
dynamic = true
pool = ["10.20.50.0/26"]
static = ["10.20.1.20/32=edge-a"]
```

- Core 进程级 `DynamicPoolRuntime` 地址池 owner 在进程启动时打开一次（基于 Core 状态根和磁盘 allocator 持久化），负责池内地址的分配、签名确认、续租、释放、隔离期与回收，而不是每来一个 Edge 就重建一份分配器。
- 每个动态 Edge 省略顶层 `address`、不写 `static-assignment*`，携带绑定到自身 `device_id` / `identity_generation` 的完整 21 键动态 `[hop]` 束以及 `[credential]` 的两个 device 签名私钥。
- Core 也可以在同一网络中同时保留静态预留条目（`[addressing].static`）并允许其他 Edge 走动态池；静态预留地址与动态池 CIDR 不允许重叠（`E_STATIC_IN_POOL`）。
- 每台 Edge 必须拥有独立凭据与独立设备身份，不要多台 Edge 共用同一份 `device-identity` 或同一私钥。

## Core 配置结构示例（Direct）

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
dynamic = true
pool = ["10.20.50.0/26"]
static = ["10.20.1.20/32=edge-a"]

[routing]
accept-overlay = false
accept = []
advertise = []

[business]
enabled = true
allowed-udp-ports = [51820]
allowed-tcp-ports = []
renew-before-seconds = 8
route-grant = "<base64 RouteGrant envelope>"
route-grant-authorization = "<base64 root authorization>"
route-grant-ed25519 = "<lowercase hex signature>"
route-grant-mldsa65 = "<lowercase hex signature>"
```

`[core.control]` 放置网络管理员签发的公开控制证据；Core 对外公布的 `advertise` 使用 Edge 可访问的 IP 或域名。`[hop]` 按角色填写 Core 的控制与动态地址材料（见[配置参考](../config/README.md)）。

## Edge 配置结构示例

静态 Edge 写 `address` + `[hop]` 的 `static-assignment*`；动态 Edge 省略这两者之一切到动态材料。共同部分：

```toml
version = 4
instance = "edge-a"
endpoint = "direct://203.0.113.10:7443"
# 静态 Edge 取消下一行注释并写专属地址；动态 Edge 保持省略
# address = "10.20.1.20/32"

[credential]
private = "<edge-private-credential>"
# 动态 Edge 另加 device-ed25519-private / device-mldsa65-private

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64 位小写十六进制网络根指纹>"
policy = "<base64 签名策略>"

[routing]
accept-overlay = false
accept = []
advertise = []

[business]
enabled = true
allowed-udp-ports = [51820]
allowed-tcp-ports = []
renew-before-seconds = 8
route-grant = "<base64 RouteGrant envelope>"
route-grant-authorization = "<base64 root authorization>"
route-grant-ed25519 = "<lowercase hex signature>"
route-grant-mldsa65 = "<lowercase hex signature>"
```

## WSS 模式

Core listener 设 `transport = "wss"`，本机 `address` 绑定 TLS 端口，`advertise` 写 `wss://主机名/路径`，并提供 PEM `certificate-chain` / `private-key`。所有连向该 Core 的 Edge 把 `endpoint` 写成同一路径的 `wss://主机名/路径`。

- 多个 Edge 可以通过各自的 `endpoint` 路径或同一个域名入口接入 WSS listener；
- `fallback-page = true` 让普通浏览器看到内置页面（便于确认域名解析、TLS 证书与端口可达），与隧道 WebSocket 升级互不冲突；
- `random-path` 仅 WSS 可设 `false`（或不写），`true` 或 Direct 上任何值都会被结构校验拒绝。

详细 DNS、证书与验收步骤见 [WSS 双机教程](wss.md)。

## 多 Core 拓扑与控制材料

多 Core 不是只在 Edge `endpoint` 里多写几个地址。每个 Core 需要唯一 Core ID、自己的节点私钥，以及 network-authorized 的 peer/peer-hop、fence、revocation 和 generation 匹配的签名控制证据。端点地址只负责找到 peer，成员关系由签名证据授权。

离线 PKI 命令生成流程：

```sh
boreas pki core-request /secure/core-b-private 00112233445566778899aabbccddeeff 12 7 30
boreas pki core-authorize /secure/offline-ca /secure/previous-roots.pem core.request /out/authorized-roots.pem 12
boreas pki core-sign-lsa /secure/core-b-private /etc/boreas/roots.pem /out/core-b.lsa 7 1 300 11:12:500
```

确切参数和材料格式运行 `boreas pki --help` 或查阅[身份材料教程](../enrollment/README.md)。私钥留在各自 Core，跨节点只分发签过名的公开 grant/LSA 与 `[core.control]` 证据。

- Core 进程在启动时会绑定一次 listener，多成员目录下先驱动 `ReconciliationScheduler` 推进对账并确认 `synchronized` 后才开放业务接入；单成员目录直接通过对称启动门后服务 Edge。
- 同一份 Edge 配置一次选择一个 Core `endpoint`；`endpoint` 字段本身不表示自动 failover。若要多入口备份，可在运维层配置多个 Edge 实例或按运维策略切换配置并重启。
- 跨 Core 的业务路由分发、多 Core 共享动态池一致性以及多 Edge 并发长期数据泵的进一步工程闭环项，集中列在[工程待办清单](../engineering/dynamic-business-dataplane-backlog.md)，请勿把多 Core 控制面对账状态直接等同于跨 Core LAN 转发验收。

## 逐台部署与验收步骤

1. 为 Core 准备唯一身份、listener 和匹配 `[core.control]` 材料；决定使用静态预留池、动态池或两者并存。
2. 为每台 Edge 签发独立凭据与独立 `device_id`：静态 Edge 签发 `static-assignment` 并在 Core `static` 中预留；动态 Edge 签发独立 `device-identity`、device 签名私钥及绑定同一地址目录/allocator epoch 的动态束。
3. 在 Core 与每台 Edge 上配置一致的 `[business]` 允许端口与 `RouteGrant` 材料，并确认 ACL 的端口与业务 socket 绑定方式匹配。
4. 保持文件权限 `0600`、目录 `0700`，逐台执行 `boreas config check <file>`。
5. 防火墙放行各 Core 的 listener TCP 端口；先启动 Core（观察对账/监听就绪日志），再启动各 Edge。
6. 在每台 Edge 上用 `ip -4 -o address show scope global` 找到 `boreas*` 接口的隧道地址，并用绑定该地址与授权源端口的 socket 按[双机教程第 4.3 节](README.md#43-验证加密-udp-业务与-acl)验证到 Core VIP 的加密回包。

详见[配置参考](../config/README.md)、[身份与网络材料](../enrollment/README.md)、[WSS 教程](wss.md)、[双机部署](README.md)和[安装指南](INSTALL.md)。
