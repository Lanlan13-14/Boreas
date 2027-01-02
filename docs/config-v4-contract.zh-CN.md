# Boreas v4 配置契约

每个节点使用一份 TOML 配置，文件以 `version = 4` 开头。顶层含 `endpoint` 的文件描述 Edge；含 `[node]` 和 `[[listen]]` 的文件描述 Core。

## Edge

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

[hop]
roots = "<base64 roots bundle>"
identity-ca = "<identity CA certificate PEM>"
policy-mldsa65 = "<小写十六进制策略签名>"
core-id = 1
core-generation = 1
core-hop = "<base64 core-hop TBS>"
core-hop-mldsa65 = "<小写十六进制签名>"
access = "<base64 initial-access TBS>"
access-mldsa65 = "<小写十六进制签名>"
edge-device-id = 2
edge-identity-generation = 1
core-operational = "<base64 Core operational grant>"
operational-mldsa65 = "<小写十六进制签名>"
edge-hop = "<base64 edge-hop TBS>"
edge-hop-mldsa65 = "<小写十六进制签名>"
static-assignment = "<base64 static-assignment TBS>"
static-assignment-mldsa65 = "<小写十六进制签名>"

[routing]
accept-overlay = false
accept = []
advertise = []
```

Edge 使用网络管理员签发的静态 IPv4 `/32` 地址和对应 `static-assignment` 材料；若省略顶层 `address`，则选择动态租约模式，此时不写 `static-assignment*`，改为在 `[hop]` 提供完整 21 键签名动态束（directory/fence/device-identity/issuer 授权、epoch、租约时长和防回滚 head），并在 `[credential]` 提供匹配的 `device-mldsa65-private` 与 `device-mldsa65-private`。

## Core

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
```

网络 ID、网络根 pin 和策略由网络共享；Edge 与 Core 各自持有对应角色的节点凭据和签名 hop 材料。

## Listener 与控制材料

Core 至少配置一个 `[[listen]]`，最多两个且每种传输各一个。`transport` 为 `direct` 或 `wss`，分别填写本地 `address` 与对外 `advertise`。每个 socket 只承担一种传输，禁止在同一 TCP 端口嗅探 Direct 与 WSS；Direct 和 WSS 使用不同 socket。运行时 `gate` 接受 1 或 2 个 listener，并检查传输重复与 socket 重叠。每个入口都承载所有已定义的 stream class。WSS listener 还需 `certificate-chain` 和 `private-key`。网络签发的公开 manifest、grant、revoker、key binding、status、peer-hop、peer 和 fence 证据放在 `[core.control]`。

## 地址模式、BUSINESS 与路由

Core 设 `[addressing].dynamic = true` 并提供非空规范 `pool`（IPv4 CIDR，主机位为零、`8..=32`、至多 16 个且互不重叠）时启用动态地址池；Core 进程级地址池 owner 负责分配、ACK、续租、释放与隔离回收，静态预留地址不能落入动态池。静态模式使用 `dynamic = false` 和 `static = ["<ip>/32=<device>"]`，Edge 的 `address` 必须与预留和签名指派一致。

`[business]` 在 Core 和 Edge 上启用 ATTACH 后的加密 IPv4 UDP/TCP 数据面，默认 `enabled = true`。`allowed-udp-ports` / `allowed-tcp-ports` 均为空（默认）时放行 overlay 成员之间的全部非分片 IPv4 流量，任一非空即为严格白名单（每项 `1..=65535`，各至多 64 项）；白名单 ACL 允许非零源端口访问列出的服务端口 `P` 并只放行已放行请求的反向流（有界流表跟踪），未授权目的端口与伪造回程拒绝，未列出端口、协议和 IP 分片不转发。`renew-before-seconds` 默认 `20`（`1..=3600`），控制动态 Edge 提前续租窗口。

`route-grant`、`route-grant-authorization`、`route-grant-mldsa65` 是三键一组的可选签名路由授权（Base64 信封、根授权候选和小写十六进制 ML-DSA-65 根授权签名），由 RouteAuthority 签发并在运行时验签后生成路由计划。`[routing]` 的 `accept`/`advertise`（规范 IPv4 前缀 `8..=32`，各至多 64 条）和 `accept-overlay` 表达本地路由意图并配合已验证 `RouteGrant` 使用；`allow-default = true` 与 `0.0.0.0/0` 仍被拒绝。地址和路由由会话绑定的 Linux guard 负责安装、回滚与退出清理。

`[enrollment]` 的在线 CSR 模式需 `enabled = true`、`mode = "online"`、`csr-pop = "mldsa65-pkcs10"`、journal/TTL 字段及 `[node].enrollment-grant` 成组出现。旧 `csr-pop-oid` 不再接受；标准离线预签发部署保持默认 `enabled = false`。

## 命令

```sh
boreas config check /etc/boreas/node.toml
boreas config show /etc/boreas/node.toml --redacted
boreas config digest /etc/boreas/node.toml
boreas /etc/boreas/node.toml
```

`check` 校验配置结构、字段和类型；`show --redacted` 输出脱敏配置；`digest` 输出规范化摘要。使用配置文件路径作为唯一启动参数。

快速生成一套隔离的单 Core + Edge 实验材料（每次生成全新测试根，仅用于实验环境）：`boreas config provision-core <out-dir> [<core-state-dir>] [--advertise <endpoint>] [--port <port>] [--validity-hours <N>] [--static]`（仅 Linux `openssl-inner-tls` 构建；`<core-state-dir>` 须对应 Core 实际状态根）。默认同时生成动态 Core 和动态 Edge；加 `--static` 则生成关闭动态分配的静态 Core 与匹配的静态 Edge（不携带动态束）。`issue-dynamic-edge` 仍要求动态 Core；追加静态 Edge 用 `issue-static-edge`（地址预留写入 Core 状态根的独立预留存储，Core TOML 只保留指名 Edge 的一条预留；记录经 `admit-edge` 安装后，运行时复验预留与签名指派一致）。
