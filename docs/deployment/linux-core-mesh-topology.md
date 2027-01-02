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

- Core `[addressing]`：`dynamic = false`，`static` 恰好一条，且只能是 provision Core 时指名的首个命名 Edge 的 attach/bootstrap 切片，例如 `static = ["10.20.1.20/32=edge-a"]`（等号后为小写 device 标签）。它不是实际静态 Edge 的 allowlist，不要把每台 Edge 都写进 `static`。
- 每台静态 Edge 写对应的 `address = "10.20.1.20/32"`，并在 `[hop]` 携带该地址的签名 `static-assignment` 与自身独立的身份凭据；实际静态地址由签名 `static-assignment` + Core 的 admission record（`admit-edge` 安装）决定。只有 Core 文档指名的首台 Edge 的 `address` 须与 `[addressing].static` 这条 bootstrap 记录一致；其余静态 Edge 用 `boreas config issue-static-edge <core.toml> <out> --static-address <ip> --signing-dir <dir> --device-id <n>` 签发（对动态 Core 与静态 Core 均适用）：它按 Core 状态根在静态预留存储中原子预留地址与设备（不改 Core TOML 的单条命名预留），随后仍须用 `admit-edge` 安装回传的 admission record，运行中的 Core 复验预留与签名 `static-assignment` 一致后才放行。纯静态 Core 用 `provision-core --static` 生成。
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
- Core 也可以在同一网络中保留这唯一一条 bootstrap 静态条目（`[addressing].static`，仅指名首台 Edge）并允许其他 Edge 走动态池；该 bootstrap 地址与动态池 CIDR 不允许重叠（`E_STATIC_IN_POOL`）。其余静态 Edge 的地址仍由各自签名 `static-assignment` + admission record 决定，不登记在 `[addressing].static` 中。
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
# 动态 Edge 另加 device-mldsa65-private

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

控制材料由网络管理员签发至各 Core 的 `[core.control]`（旧离线 PKI 命令已退役，见文末说明）。原生多 Core 签发请用 `provision-core`（单台，见[双机部署](README.md)）或 `provision-mesh`（多台一次签发全部 Core）：

```sh
sudo boreas config provision-mesh /etc/boreas-mesh --state-base /var/lib/boreas \
  --core 1:203.0.113.11:19501 --core 2:203.0.113.12:19502
```

`provision-mesh` 让多台 Core 共用同一个 NetworkRoot + IdentityAuthority（支持 2–16 台 Core，配置单文件上限已提至 1 MiB，与 `[core.control]` 的 `CORE_CONTROL_MAX` 一致）：`--state-base` 只能是运行时状态根 `/var/lib/boreas`，每个 `--core <id>:<host-ip>:<port>` 是一台 Core 的 ID 与对外端点。它写出 `<out>/core-<id>.toml` 与每台的样例 `edge-<id>.toml`（`--no-edge` 可关；样例只是 bootstrap，不是 admission record，其余 Edge 仍须 `issue-dynamic-edge`/`issue-static-edge` + `admit-edge`），checkpoint 预置在 `/var/lib/boreas/v4/<net-hex>/core/core-<id>`，共享 root/IA 私钥在 `<out>/root-keys/`、`<out>/ia-keys/`，每台 Core 的状态签发私钥在 `<out>/status-keys/core-<id>/`。每台 Core 的状态快照最长 24 小时（与 `--validity-hours` 无关，续期见[双机部署续期章节](README.md#续期状态快照core-每-24-小时必须执行)）；续期某台时 `--signing-dir` 指向该核目录：

```sh
sudo boreas config renew-status /etc/boreas-mesh/core-1.toml --signing-dir /etc/boreas-mesh/status-keys/core-1
```

`[limits]` 可在 Core 配置中编辑（`sessions`/`streams-per-session`/`buffer-bytes`，或用 `provision-mesh --limits-*` 在签发时写入，改后重启 Core 生效）：`sessions` 只在启用 BUSINESS 的多-session Core 上强制（ATTACH 前预留名额，达上限拒绝新 Edge）；`streams-per-session` 经 HELLO 协商（Core 还按对端通告裁剪）；`buffer-bytes` 是每会话接收/缓冲预算，经 HELLO 等比例缩放 `conn_window`/`stream_window`/lane 上限并成为会话信用账本上限（32 MiB 基线不变）。静态 Edge 签发已支持：动态/静态 Core 均可用 `issue-static-edge`（静态预留存储 + 签名指派），`provision-core --static` 生成纯静态 Core；但签名本身不自动登记，`admit-edge` 安装 admission record 仍是接入必需步骤（见上文静态地址模式）。材料格式见[配置契约](../config-v4-contract.zh-CN.md)与[身份材料教程](../enrollment/README.md)。私钥留在各自 Core，跨节点只分发签过名的公开 grant/LSA 与 `[core.control]` 证据。

- Core 进程在启动时会绑定一次 listener，多成员目录下先驱动 `ReconciliationScheduler` 推进对账并确认 `synchronized` 后才开放业务接入；单成员目录直接通过对称启动门后服务 Edge。
- 同一份 Edge 配置一次选择一个 Core `endpoint`；`endpoint` 字段本身不表示自动 failover。若要多入口备份，可在运维层配置多个 Edge 实例或按运维策略切换配置并重启。
- 跨 Core 的业务路由分发、多 Core 共享动态池一致性以及多 Edge 并发长期数据泵的进一步工程闭环项。请勿把多 Core 控制面对账状态直接等同于跨 Core LAN 转发验收。

## 逐台部署与验收步骤

1. 为 Core 准备唯一身份、listener 和匹配 `[core.control]` 材料；决定使用静态预留池、动态池或两者并存。
2. 为每台 Edge 签发独立凭据与独立 `device_id`：静态 Edge 签发 `static-assignment` 并经 `admit-edge` 登记 admission record（不要往 Core `[addressing].static` 里逐台加预留——它只含 provision 指名的首台 bootstrap）；动态 Edge 签发独立 `device-identity`、device 签名私钥及绑定同一地址目录/allocator epoch 的动态束。静态 Edge 用 `issue-static-edge` 签发（动态/静态 Core 均可，含静态预留存储）后仍须 `admit-edge` 登记，不要假设只签发 `static-assignment` 就能接入。
3. 在 Core 与每台 Edge 上配置一致的 `[business]` 允许端口与 `RouteGrant` 材料，并确认 ACL 的端口与业务 socket 绑定方式匹配。
4. 保持文件权限 `0600`、目录 `0700`，逐台执行 `boreas config check <file>`。
5. 防火墙放行各 Core 的 listener TCP 端口；先启动 Core（观察对账/监听就绪日志），再启动各 Edge。
6. 在每台 Edge 上用 `ip -4 -o address show scope global` 找到 `boreas*` 接口的隧道地址，并用绑定该地址与授权源端口的 socket 按[双机教程第 4.3 节](README.md#43-验证加密-udp-业务与-acl)验证到 Core VIP 的加密回包。

详见[配置参考](../config/README.md)、[身份与网络材料](../enrollment/README.md)、[WSS 教程](wss.md)、[双机部署](README.md)和[安装指南](INSTALL.md)。

> **旧离线 PKI CLI 已退役（P0-3）：** `boreas pki init-ca, sign-policy, issue-node, sign-status, verify-bundle, core-request, core-authorize, core-sign-lsa, stage-pool-migration, verify-pool-migration` 现于分发层以退出码 `2` 退役，并提示原生 v4 迁移路径（`boreas <v4-config.toml>`，旧配置用 `boreas migrate inspect` / `boreas migrate plan`）。保留的命令是 `boreas pki verify-policy`（离线 ML-DSA-65 策略验证，见 `boreas pki --help`）。签名材料由网络管理员签发至上文 v4 字段，用原生 v4 配置运行节点。
