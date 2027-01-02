# Boreas v4 配置参考

v4 配置描述一个节点：它是谁、连哪里、监听哪里、信任哪个网络、允许走哪些路由。
文件开头固定 `version = 4`。角色由文件形状判定，不靠声明：

- 有顶层 `endpoint`、没有 `[node]`：Edge（只拨号、只用自己的凭据）。
- 有 `[node]`、没有 `endpoint`：Core（监听、发地址、做授权）。
- 两者都有或都没有：矛盾，校验拒绝。

每个节点只存自己的私有凭据（Edge 在 `[credential]`，Core 在 `[node]`）。

大小上限：整份配置文档最大 1 MiB（与 `[core.control]` 的 `CORE_CONTROL_MAX` 一致）；Core 可用目录分片（每个文件最大 256 KiB、最多 32 片），Edge 必须是单文件。

## 校验分层：check、解码、验签是三件事

```sh
boreas config check  /etc/boreas/node.toml
boreas config show   /etc/boreas/node.toml --redacted
boreas config digest /etc/boreas/node.toml
boreas /etc/boreas/node.toml
```

- `check` 只验文档形状（字段名、类型、范围、地址写法、角色禁区）。成功输出是
  JSON，有 SHA-256 后端时包含 `config_hash` —— 这是敏感值，请勿上传到公开 CI 制品、日志或工单，只记录通过/失败和错误码、路径。
- `show --redacted` 必须显式加 `--redacted`，否则读文件前就拒绝。输出清空
  私钥、grant、TLS 私钥和不透明信任 blob，仅供排查。
- `digest` 输出 `sha256:<hex>`，含 secret 真实字节，只存本地变更记录。
- `boreas <path>` 启动时先做结构校验，再解码 `[hop]`：`Material::from_config`
  只做解码与结构校验（base64/hex/PEM 解码、键集、root-pin 比对、陈述形状），
  **不验签**；`provision(now_us)` 才用可信时间验签并检查授权、签发范围和有效期。
  `check` 通过不等于签名通过或节点可跑。

管理员签发的材料用 `<...>` 占位，本文示例不可直接运行。

## 功能能力索引（先看这个，知道有什么能用）

| 你想做的事 | 支持情况 | 在哪配 |
|---|---|---|
| Edge 用域名连 Core（WSS） | 支持：`endpoint`/`advertise` 可写 DNS hostname，拨号时用系统解析器解析（A/AAAA） | Edge `endpoint`、Core `[[listen]].advertise` |
| 一个 Core 套多个 CDN 域名 / Edge 多域名切换（WSS） | 支持：Core 同一 WSS 监听用 `advertise` + `advertise-aliases` 挂多个公开域名（如不同地域 CDN 回源到同一 socket）；Edge 用 `endpoint`（首选）+ `endpoints`（备选）配多个域名，首选失败同轮自动切下一个域名 | Edge `endpoint`/`endpoints`、Core `[[listen]].advertise`/`advertise-aliases`、`provision-core --advertise-alias` |
| 用 CNAME 指向 Core | DNS 层支持：运营方在 DNS 管理端配 CNAME/A/AAAA，系统解析器跟随别名解析；程序没有单独的 CNAME 配置，解析结果必须指向可达 Core | DNS 管理端（不在 TOML 里） |
| WSS 遇到 HTTP 重定向 | 支持 301/302/307/308，最多跟随 5 次；禁止 wss→ws 降级；循环拒绝；每次跟随重新拨号+TLS+升级 | 不用配，客户端自动跟随 |
| 域名解析出多个 IP | 系统解析器结果去重，最多取 16 个；每批最多 4 个 TCP 握手竞速，首个成功后 25ms 内选最快 TCP 连接（非 ICMP RTT 或 TLS/HTTP 总延迟；单批 500ms）。TLS/upgrade 只在胜者上进行，后续失败不回退同批其他 IP | 自动，无须配置 |
| 浏览器打开 WSS 地址看到内置页 | `fallback-page = true` 时，不带 Upgrade 头的 GET/HEAD（任意合法路径，常用 `/`）返回内置静态页；不发重定向 | Core WSS `[[listen]].fallback-page` |
| Direct 用域名 | 支持：Edge `endpoint` 与 Core `[[listen]].advertise` 可写 `direct://域名:端口`，拨号时系统解析器解析（A/AAAA/CNAME），多 IP 与 WSS 完全同一逻辑（最多 16 个去重地址、每批最多 4 个竞速、非阻塞 TCP 竞速选最快，不做 HTTP/TLS 重定向）；`--advertise direct://域名:端口` 同样适用于 `provision-core`（绑定 `0.0.0.0:端口`） | Edge `endpoint`、Core `[[listen]].advertise`、`provision-core --advertise` |
| Core 监听写域名 | 不支持：`listen.address` 只接受 IP:port 字面量 | — |
| 隧道路径随机化/轮换 | 不支持：没有 `random-path` 路径控制；路径只由 `advertise`/`endpoint` 决定 | — |
| 静态地址分配 | 支持静态指派；动态地址池支持经签名材料校验的租约分配 | Edge `address`、Core `[addressing]`、`[hop]` 动态材料 |
| 动态地址生命周期 | 支持首次分配、签名确认、持久化客户端状态、续租与释放；Core 地址池 owner 按进程常驻 | Core/Edge `[hop]` 动态材料、`[business].renew-before-seconds` |
| BUSINESS IPv4 转发 | 支持 Linux TUN 上经 E2E 加密、ACL 和有效期检查的 UDP/TCP 转发；默认启用，`[business].enabled = false` 可关闭 | `[business]`、`RouteGrant`、TUN |

> 域名 / DNS / 重定向属于 **endpoint 连接层**（`advertise`/`endpoint` locator，
> Direct 与 WSS 都可写域名）；Edge 的 `address = "10.20.1.20/32"` 始终是
> overlay 地址，与 locator 域名无关。
>
> **安全边界**：域名只作为寻址入口。连接建立后仍通过根签名 `core-hop`
> 公钥指纹严格认证目标 Core（ML-DSA 证书 SPKI 校验并与 `core-hop` 绑定），
> 因此 DNS 劫持/污染只能导致连不上（可用性风险），不能让伪造 Core 通过认证。

## 完整示例

### Edge（Direct，静态地址）

```toml
version = 4
instance = "edge-a"
endpoint = "direct://203.0.113.10:7443"
address = "10.20.1.20/32"

[credential]
private = "<本 Edge 私有凭据>"
certificate = "<身份证书 PEM 内容>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64 位小写十六进制网络根指纹>"
policy = "<base64 签名策略>"

[routing]
accept-overlay = false
accept = []
advertise = []
```

### Edge（WSS）——只改拨号与保活

```toml
endpoint = "wss://vpn.example.com/tunnel"
wss-ping-interval-seconds = 120
# direct-ping-interval-seconds 属于 Direct 连接，此处省略。
```

### Core（Direct + WSS）

```toml
version = 4
instance = "core-a"

[node]
role = "core"
private = "<Core 私有凭据>"
root-grant = "<根授权签名材料>"
revocation-grant = "<撤销授权签名材料>"
certificate = "<身份证书 PEM 内容>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64 位小写十六进制网络根指纹>"
policy = "<base64 签名策略>"

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"

[[listen]]
transport = "wss"
address = "0.0.0.0:443"
advertise = "wss://vpn.example.com/tunnel"
fallback-page = true
certificate-chain = "<PEM 证书链内容，不是文件路径>"
private-key = "<PEM 私钥内容，不是文件路径>"

[addressing]
dynamic = false
pool = []
static = ["10.20.1.20/32=edge-a"]

[routing]
accept-overlay = false
accept = []
advertise = []

[limits]
sessions = 256
streams-per-session = 64
buffer-bytes = 33554432
```

`[hop]`（两端都有）和 Core 的 `[core.control]` 是管理员签发的公开材料：
按角色各有字段白名单，来源见[身份与网络材料](../enrollment/README.md)。

## 顶层字段

### `version` — 整数 / 必填 / 无默认

告诉程序按 v4 合同读文档，只能是 `4`。

### `instance` — 字符串 / 可选 / 默认 `"default"`

本地实例名，用于区分同机多节点的状态目录，不参与授权。格式：≤32 字符，首字符
小写字母或数字，其余小写字母/数字/`-`。单节点可省略；同机多实例时各写不同值。
误配：大写、空格、下划线、中文。

### `endpoint` — 字符串 / Edge 必填、Core 禁止 / 无默认

Edge 要拨的唯一 Core 地址，两种写法支持边界不同：

- `direct://203.0.113.10:7443`：接受 IP 字面量（IPv4 或带括号的 IPv6）或 DNS 域名
  （`direct://vpn.example.com:7443`）+ 非零端口；禁止路径、query、fragment、
  userinfo。拨号时域名经系统解析器解析（A/AAAA/CNAME），多 IP 竞速逻辑与 WSS
  完全相同（上限 16 个去重地址、每批最多 4 个、非阻塞 TCP 竞速选最快；Direct
  无 HTTP/TLS 层，不做重定向）。`provision-core --advertise direct://域名:端口`
  同样可用（本机绑定为 `0.0.0.0:端口`，域名串绝不当本机绑定地址解析）。
- `wss://vpn.example.com/tunnel`：**接受 DNS hostname 或 IP 字面量** + 可选端口
  （省略默认 443）+ 路径。拨号时用系统解析器解析 hostname（A/AAAA）；
  运营方在 DNS 管理端配 CNAME/A/AAAA 指向可达 Core（CNAME 在 DNS 层，不在 TOML）；解析结果须能连到 Core。TLS 证书按 hostname 校验
  （IP 字面量按 IP SAN 校验，没有 DNS SNI）。locator 最长 1024 ASCII 字节；
  `wss://` 路径可以含百分号编码，但 URL 禁止 query、fragment 和 userinfo。

**多个 IP 怎么选（不用配，行为固定）**：系统解析器返回 A/AAAA 全部地址
（CNAME 由解析器跟随成最终地址），程序取前 16 个去重后按批拨号：
每批最多 4 个并发 TCP 建连，单批预算 500ms；首个建连成功后 25ms 内若有
更快建连则选最快的，慢的直接关闭。按实测 TCP 建连耗时选胜者（非 DNS 顺序、非 ICMP RTT、非端到端 TLS/HTTP 延迟）；TLS/Host/路径仍按 `endpoint` 原值校验，TLS 只在胜者上做，其后续失败不回退同批其他 IP。系统 resolver 的阻塞时长不受 socket 拨号预算约束，如需上限请在系统 DNS 层配置超时。

**多 CDN 域名与故障切换（WSS 和 Direct 均可用）**：

- 首选入口仍写 `endpoint = "wss://cn-cdn.example.com/tunnel"`；附加备选域名写
  `endpoints = ["wss://global-cdn.example.com/tunnel", "wss://us-cdn.example.com/tunnel"]`。
  规则：`endpoints` 中所有条目必须与 `endpoint` 同 scheme（不能 WSS 和 Direct 混写），
  互不重复且不能与 `endpoint` 重复，含 `endpoint` 总数最多 8 个。
- 切换行为：先试首选 `endpoint`；若遇到网络/路径类失败（DNS 解析失败、连不上、超时、
  TLS 外层失败、WS 升级失败），同一轮内立即尝试下一个备选域名，不在候选之间退避等待；
  所有候选本轮都失败后才进入指数退避 sleep，下一轮重新从首选 `endpoint` 开始（首选恢复后自动优先使用首选）。
  身份/信任/准入拒绝类错误**绝不切换域名**，立即失败退出。每个候选都用它自己的域名做
  TLS SNI 和 HTTP `Host` 头发给对应 CDN。连上后 Core 身份仍由根签名的 `core-hop`
  ML-DSA 证书公钥指纹严格认证，域名或 DNS 被劫持不能伪造 Core。
- 证书要求：Edge 对每个候选域名校验其对外 TLS 证书（对应 CDN 的边缘证书，或直连源站时
  SAN 匹配该域名并受系统信任 / `SSL_CERT_FILE` 信任的证书）。
- 不配置 `endpoints` 时，行为与单域名完全一致，配置哈希不变。

必须与 Core 的公开域名匹配：`endpoint` 可以等于 Core 某条 `[[listen]].advertise`，
也可以是 Core 同一 WSS 监听配置的 `advertise-aliases` 之一（不同地域套不同 CDN 时，两端 path 必须一致）。误配：抄 Core 本机 `address`（如 `0.0.0.0:7443`）当拨号地址；
WSS 两端路径不一致（路径只由 `advertise`/`endpoint` 决定）。

**WSS 重定向（客户端自动跟随，不用配）**：拨号升级若回 301/302/307/308，
客户端带非空 `Location` 重新拨号+TLS+升级，最多 5 次；禁止 wss→ws 降级；
循环或超次拒绝。这与 `random-path` 无关（那个键不控制路径）；
Core 的 fallback 页也不发重定向。排错：日志/抓包看 Location 指向是否
可达且证书匹配；300/304/305 等其他状态不跟随。

### `address` — 字符串 / Edge 可选、Core 顶层禁止 / 默认省略（动态）

Edge 的静态 overlay 地址，必须是规范 `/32` 主机地址，如 `10.20.1.20/32`。
写了就是具名静态 Edge，需要 Core `[addressing].static` 里同一签名指派预留；省略即动态地址，
此时 Edge 必须携带管理员签发且绑定到 Core、网络和设备身份的动态 `[hop]` 材料，启动时由
Core 的进程级地址池 owner 分配租约，并在 Edge 侧持久化客户端状态。文本一致只是必要条件，
授权来自签名材料。动态租约不是静态 permit；首次分配、ACK、续租、释放和回收都会检查
租约有效期、撤销/围栏状态与会话绑定。误配：缺 `/32`、写网段、动态材料不完整或与 Core 不匹配。

### `wss-ping-interval-seconds` / `direct-ping-interval-seconds` — 整数秒 / 可选 / 默认 120

保活间隔，范围 1..=86400。Edge 按拨号传输只写对应的一个（写错传输会被拒绝）；
Core 两种连接都可能发生，两个都可写。省略用 120 秒。

## 身份与信任

### `[credential].private` — 字符串 / Edge 必填 / 无默认

本 Edge 私有凭据，secret 上限，只由本节点读取。`check` 只看长度/非法字符，不验证密钥内容。

### `[credential].certificate` — 字符串 / 可选 / 默认省略

身份证书 PEM 内容（非文件路径），named-hop 组装需要它。

### `[node].role` — 字符串 / Core 必填 / 无默认

只能写字面 `"core"`，为 Core 文档形状标记。

### `[node].private` — 字符串 / Core 必填 / 无默认

Core 私有凭据，规则同 `[credential].private`。


### `[node].certificate` — 字符串 / 可选 / 默认省略

Core 身份证书 PEM 内容，规则同 `[credential].certificate`。

### `[node].root-grant` / `[node].revocation-grant` — 字符串 / Core 必填 / 无默认

管理员签发的公开 grant 材料，各 ≤16 KiB。
`root-grant` 为本 Core 的身份授权来源，`revocation-grant` 授权它使用已签名
Edge 撤销范围；缺任一个都会令 Core 所需信任材料不完整。

### `[node].enrollment-grant` — 字符串 / 可选 / 默认省略

只在启用 online enrollment 时存在，必须与 `[enrollment]` 成对出现
（见“Enrollment”）。关闭时留下它会被拒。

### `[trust].network` — 字符串 / 必填 / 无默认

16 字节网络 ID，恰 32 位小写十六进制。两端不一致就是两个网络，握手必失败。

### `[trust].root-pin` — 字符串 / 必填 / 无默认

公开 blob，上限 512 字节。材料解码按 32 字节小写十六进制解释，并与 roots bundle
网络根指纹比对（`from_config` 只解码/比对，不验签；验签在 `provision`）。
误配：填文件名、写大写、位数不对。

### `[trust].policy` — 字符串 / 必填 / 无默认

公开 blob，上限 32 KiB。材料解码按 base64 解出策略 TBS，签名验算在 `provision`。为策略正文，三者（network/root-pin/policy）必须同源。

## Core 监听 `[[listen]]`

至少 1 条、至多 2 条，每种传输至多 1 条（direct + wss）。Edge 不得有此节。

### `transport` — 字符串 / 必填 / 无默认

只能 `"direct"` 或 `"wss"`。direct 不需要证书；wss 必须配证书对。

### `address` — 字符串 / 必填 / 无默认

Core 本机绑定 socket，如 `0.0.0.0:7443`。**只接受 IP:port 字面量，不可写域名**
（`core.example.com:7443` 拒绝），拒绝 port 0、组播/广播、IPv6 scope id。
只决定本机听哪里，Edge 看不到它；防火墙放行此端口。换绑网卡改 IP/端口。

### `advertise` — 字符串 / 必填 / 无默认

Edge 实际拨号的公开 locator，scheme 必须与 `transport` 一致：direct 用
`direct://203.0.113.10:7443`（IP 字面量）或 `direct://vpn.example.com:7443`
（域名，拨号时系统解析，与 WSS 同一多 IP 竞速逻辑），wss 用
`wss://vpn.example.com/tunnel`（可域名，拨号时系统解析）。与 `address` 的区别：
“本机听” vs “别人怎么找到我”，NAT/域名场景最易弄反。
两条 listener 同端口须能证明不重叠；常规做法是 direct 与 wss 用不同端口。

### `certificate-chain` / `private-key` — 字符串 / 仅 WSS / 无默认

PEM 内容（非文件路径），两者须成对出现：wss 缺一个拒绝，
direct 出现任一个也拒绝。换证书后重启 Core；证书 SAN 须覆盖 `advertise` 域名。

### `advertise-aliases` — 字符串数组 / 仅 listener / 默认 `[]`

同一监听 socket 额外服务的公开域名列表（用于“一台 Core 套多个地域的不同 CDN”场景，
例如国内 CDN 域名和海外 CDN 域名都回源到同一个 Core WSS 端口）。
规则：每个别名必须与 `advertise` 同 scheme；WSS 别名还必须与 `advertise` 有相同的
端口和路径（这样同一个 WSS 监听器能直接接收这些域名经各自 CDN 回源过来的连接）；
不能与 `advertise` 或其他别名重复，含 `advertise` 总数最多 8 个。
Core 只开一个本机 socket（`address`），不需要也不允许为同一 transport 写多条 `[[listen]]`。
所有域名（主 `advertise` + 所有别名）都会写进根授权的签名 `Endpoints` locator 列表，
并且由 `issue-dynamic-edge` / `issue-static-edge` 签发的 Edge 会自动带上 `endpoints` 备选列表。
`provision-core` 可用重复 `--advertise-alias <wss-url>` 生成。

### `fallback-page` — 布尔 / 仅 WSS / 默认 `false`

设 `true` 后，普通浏览器发不带 `Upgrade` 头的 GET/HEAD（任意合法路径，
排查常用 `/`）会得到程序内置静态页，方便探活；隧道仍走 WebSocket 路径。
页面本身不建隧道、不做身份验证，内容不含版本/证书路径/节点信息。
不需要时保持 `false`。direct 上写它直接拒绝。

### `random-path` — 布尔 / 仅 WSS / 默认 `false`

当前无路径控制 runtime：WSS 上 `false` 是唯一接受值，`true` 拒绝（`E_FEATURE_PENDING`）；Direct 上该键不可出现（`E_LISTENER_FIELD_SCOPE`）。
隧道路径只由 `advertise` 与 Edge `endpoint` 决定，两端必须相同。（旧字符串写法 `random-path = "/tunnel"` 已无效。）

## 地址分配：Edge `address` / `[addressing]` / `[hop]`

Boreas v4 支持两种互斥的地址模式，启动时由签名材料授权（`provision` 验签）：

- **静态指派**：Edge 写规范 `/32` 的 `address`，Core 在 `[addressing].static` 预留相同地址，Edge 的 `[hop]` 携带覆盖该地址的签名 `static-assignment`。
- **动态租约**：Edge 省略顶层 `address`，Core 设 `[addressing].dynamic = true` 并配置 `pool`；Core 与 Edge 的 `[hop]` 都携带同一网络签发的完整动态地址材料（地址目录、allocator fence、设备身份、issuer 授权与防回滚 head），Core 进程级地址池 owner 统一分配、确认、续租、回收租约。

### `[addressing].dynamic` — 布尔 / 可选 / 默认 `false`

是否启用动态地址池。启用后，Core 必须携带完整、经签名校验的动态 `[hop]` 材料，
Edge 省略顶层 `address` 并携带与同一 Core 绑定的动态材料；Core 的进程级地址池 owner
负责租约的分配、确认、续租、释放和回收。单独填写 `dynamic = true` 或 `pool` 不会产生
授权，也不能替代签名材料。

### `[addressing].pool` — 字符串数组 / 可选 / 默认空

动态池，规范 IPv4 CIDR（主机位为零、前缀 8..=32、至多 16 条、互不重叠）。
只有 `dynamic = true` 时有意义；静态地址不能落入池内。

### `[addressing].static` — 字符串数组 / 可选 / 默认空

静态预留，每条 `<address>=<device>`，如 `"10.20.1.20/32=edge-a"`。
地址与 device 在文档内都必须唯一。device 是小写标识（≤64 字符，首字符小写字母/
数字，其余小写字母/数字/`.`/`_`/`-`）；旧 `=1` 写法已过期。

### `[hop]` — 表 / runtime 所需的自包含材料块 / Edge 与 Core 的键集不同

schema 允许不写 `[hop]`，因此 `config check` 的最小 fixture 可以省略；但完整节点启动与具名 Edge/Core 材料构建需要由管理员签发的相应公开材料。缺块、漏必需键或键放错角色，会在启动材料解码/验签阶段失败。

- `roots` — 字符串（严格 padded base64 的 roots bundle）。提供网络根包；
  解码后与 `network`、`root-pin` 比对（不验签）。
- `identity-ca` — 字符串（单个有界 PEM CERTIFICATE 块）。身份 CA 证书，
  `provision` 用它建信任锚。
- `policy-mldsa65` — 字符串（定长小写 hex 签名）。
  对 `[trust].policy` 的 ML-DSA-65 签名，`provision` 验策略签名用。
- `core-id` — 整数（u8，1..=16）。目标 Core 编号；须与 core-hop 声明一致。
- `core-generation` — 非零无符号整数（u64）。目标 Core 代际；须与 core-hop 一致。
- `core-hop` / `core-hop-mldsa65` — 字符串（base64 声明 +
  ML-DSA-65 hex 签名）。Core 的 hop 绑定声明，`provision` 验签。
- `access` / `access-mldsa65` — 字符串（base64 声明 + ML-DSA-65 签名）。
  初始 access 声明，`provision` 验 Edge 准入。
- `edge-device-id` — 整数（非零 u16）。数字 device id，须与已签 edge-hop 一致。
- `edge-identity-generation` — 非零无符号整数（u64）。Edge 身份代际，须与 edge-hop 一致。
- `edge-hop` / `edge-hop-mldsa65` — 字符串（声明 + ML-DSA-65 签名）。
  Edge 的 hop 绑定声明，`provision` 验签，并须盖住 Edge 自身 `address`。
- `core-operational`（Edge）/ `operational-mldsa65` —
  字符串。CoreOperational 授权，`provision` 检查其 grant 范围。
- `revocation-mldsa65`（Core）— 字符串。
  撤销范围签名，`provision` 检查 revocation 范围。
- `membership` / `local-identity` / `identity-authority` /
  `identity-authority-mldsa65`（Core，可选整组）—
  字符串。Core 身份授权候选，五个要么全有要么全无；`provision` 验签。
- `static-assignment` / `static-assignment-mldsa65` —
  字符串（仅静态 Edge）。静态地址指派签名，`provision` 验其覆盖 Edge `address`；动态 Edge 不写这三个键。
- 动态地址束（Core 开 `dynamic = true` 或 Edge 省略 `address` 时 21 键全部必填、静态路径一个都不能写）：
  `directory` / `directory-mldsa65`（根签地址目录）、
  `fence` / `fence-mldsa65`（allocator fence 陈述与 ML-DSA-65 签名）、
  `device-identity`（签名的设备身份 envelope）、
  `issuer-authorization` / `issuer-mldsa65`（IdentityAuthority 根授权与 ML-DSA-65 签名）、
  整数 `allocator-epoch`、`issuer-epoch`（非零）以及正整数秒 `ack-timeout-seconds`、`lease-ttl-seconds`、
  `hold-floor-seconds`、`hold-ceiling-seconds`、`release-hold-seconds`，
  以及独立 pin 的防回滚头 `directory-head-sequence` / `directory-head-hash`（64 位小写 hex）和
  `fence-head-sequence` / `fence-head-digest`（64 位小写 hex）。
  动态 Edge 还必须在 `[credential]` 配 `device-mldsa65-private`
  （与该 Edge `device-identity` 中公钥匹配的 PKCS#8 PEM 私钥），用于对动态租约 SignedAck 做持有证明签名。

```toml
[hop]
roots = "<base64 roots bundle>"
identity-ca = "<PEM CERTIFICATE 内容>"
policy-mldsa65 = "<小写 hex 签名>"
core-id = 1
core-generation = 1
core-hop = "<base64 CoreHop 声明>"
core-hop-mldsa65 = "<hex 签名>"
access = "<base64 初始 access 声明>"
access-mldsa65 = "<hex 签名>"
edge-device-id = 7
edge-identity-generation = 1
edge-hop = "<base64 EdgeHop 声明>"
edge-hop-mldsa65 = "<hex 签名>"
core-operational = "<base64 CoreOperational 声明>"
operational-mldsa65 = "<hex 签名>"
static-assignment = "<base64 静态指派声明>"
static-assignment-mldsa65 = "<hex 签名>"
```

校验分层：`check` 只看 `[hop]` 外形（白名单、类型、大小）；`from_config` 做
解码与结构校验；`provision` 验签与授权。

### `[core.control]`（Core 可选）— 表 / 无默认

Core 自包含的公开控制证据（替代旧独立 control 文件），只放公开签名对象，
不放任何私钥：`manifest` / `manifest-mldsa65`（控制清单与
签名）、`grants`（授权对象列表）、`revokers`（撤销者）、`key-bindings`（密钥绑定）、
`status`（状态证据）、`peer-hops` / `peers`（对端 hop/节点证据）、`fence`（围栏
证据）。未知键会被拒；语义解码在启动材料层做。缺失时 revocation 门不就绪，
多 Core 部署从管理员处取整份证据。

## BUSINESS 数据面与路由 `[business]` / `[routing]`

### `[business]` — 表 / Core 与 Edge 可选 / 默认开启

`[business]` 配置 ATTACH 完成后的加密 TUN 业务数据面。默认启用：Core 与 Edge 在完成握手、地址许可或动态租约提交和 TUN 安装后建立 PQ E2E 加密的 BUSINESS 会话，转发 IPv4 UDP/TCP 报文。只有显式写 `enabled = false` 时才只做接入与控制面会话，不转发业务流量。Edge 之间经 Core 互通；Core 逐包核对源地址归属。

```toml
[business]
enabled = true
allowed-udp-ports = [51820]
allowed-tcp-ports = []
renew-before-seconds = 8
route-grant = "<base64 RouteGrant envelope>"
route-grant-authorization = "<base64 root authorization>"
route-grant-mldsa65 = "<lowercase hex signature>"
```

字段规则：

- `enabled`：布尔，默认 `true`。
- `allowed-udp-ports` / `allowed-tcp-ports`：整数数组，每项 `1..=65535`，各最多 64 个、自动去重。**两个列表都为空（默认）表示允许 overlay 成员之间的全部非分片 IPv4 流量**；任一列表非空即变为严格的服务端口白名单。需要限制端口的部署必须显式写出列表。ACL 按会话两端的 overlay 地址精确匹配地址、协议与端口，并把列表中的每个端口 `P` 视为服务端口：任一端可用任意非零源端口向对端服务端口 `P` 发起连接，ACL 内部维护容量有界（最多 4096 条）的已放行请求流表，只放行这些已登记请求的精确反向四元组回包（幂等登记，溢出时淘汰最旧流而非拒绝新流）。伪造 `sport=P` 发往未请求的目的端口 `9999` 或任何未授权目的端口都会被拒绝；非 IPv4、IP 分片报文也不进入转发。
- `renew-before-seconds`：整数秒，`1..=3600`，默认 `20`。动态 Edge 在租约剩余有效期进入该窗口（或达到内部检查周期）时通过同一加密会话的 ADDRESS lane 发起续租，并原子持久化新状态后再推进会话绑定；释放或租约失效会触发对应状态清理。
- `route-grant`：可选字符串，base64 编码的签名 `RouteGrant` envelope。它与 `route-grant-authorization`、`route-grant-mldsa65` 组成三字段集合：写了 `route-grant` 就必须三个键全部写齐；全部不写时，仅安装根签名网络策略中的 overlay 网段路由；其他前缀一律需要 `RouteGrant`。三项由网络管理员用 RouteAuthority 签发，分别表示授权对象 envelope、签发者根授权候选、根授权的 ML-DSA-65 签名（小写 hex）。
- 运行时会重新验证 `route-grant-authorization` 的根签名与范围，并通过 `ManagementTrust` 验证 `RouteGrant` 的双签名、issuer 权限（必须是 `RouteAuthority`）、有效期与前缀合法性，据此生成 overlay route plan。默认路由（`0.0.0.0/0`）永远不作为转发路由安装。

### `[routing]` — 本地路由意图

`[routing]` 表达本机希望接收或公布的前缀意图，需与已签发的 `RouteGrant` 授权范围配合：

- `accept-overlay`：布尔，默认 `false`。表示希望接受覆盖本机 overlay 地址段的路由。
- `accept` / `advertise`：IPv4 CIDR 字符串数组，须规范（主机位为零、前缀 `8..=32`），各至多 64 条、不可重复；默认均为空。`accept` 表示希望安装/接收的前缀，`advertise` 表示希望向网络公布的前缀意图。安装路由时会与已验证的 `RouteGrant` 授权前缀求**子前缀交集**（`accept` 宽时收窄为已授权范围，`accept` 窄时只装落在 `accept` 覆盖范围内的部分，互不相交则拒绝），静态 Edge 与动态 Edge 共用这一规则；`RouteGrant` 必须与当前接入会话的主体 `device_id` 匹配。
- `allow-default`：必须保持默认 `false`；写 `true` 会在结构校验时报 `E_DEFAULT_ROUTE_UNSUPPORTED`，`0.0.0.0/0` 也会因前缀小于 `/8` 被拒（`E_ROUTE_PREFIX`）。

安装与清理绑定到会话的 Linux 路由 owner（`LinuxNetGuard`），地址和路由在退出或失败回滚时按归属清理。生产配置中所有 `<...>` 占位符都必须替换为网络管理员为同一 `network`、Core、Edge 身份签发的真实材料；`config check` 只做结构校验，签名验算在 `boreas <config>` 启动阶段执行。


## Enrollment

### `[enrollment].enabled` — 布尔 / 可选 / 默认 `false`；`mode` — 字符串 / 可选 / 默认 `"disabled"`

启用必须同时 `enabled = true` 与 `mode = "online"`，且存在
`[node].enrollment-grant`。离线预签发部署保持默认 `enabled = false`；在线入网材料与签发端配置见[身份与网络材料](../enrollment/README.md)。

### `[enrollment].state` — 字符串 / online 必填 / 无默认

相对 journal 文件名（≤64 字节，无分隔符/上层目录/隐藏名）。

### `[enrollment].csr-pop` — 字符串 / online 必填 / 无默认

闭集选项，目前唯一接受值 `"mldsa65-pkcs10"`：以 ML-DSA-65 PKCS#10 自签名
作为 CSR 持有证明。旧键 `csr-pop-oid` 已删除且无别名，出现即按未知字段拒绝；任何其他值都拒绝，不做重写。

### `[enrollment].identity-ttl-seconds` — 整数 / online 必填 / 无默认

一次性身份有效期，60..=86400 秒。

```toml
[node]
enrollment-grant = "<管理员签发的 enrollment 授权>"

[enrollment]
enabled = true
mode = "online"
state = "enrollment.journal"
csr-pop = "mldsa65-pkcs10"
identity-ttl-seconds = 3600
```

关闭时须清除尾巴：`enabled = false` 却留 `state`/`csr-pop`/旧 `csr-pop-oid`（未知字段）/
`identity-ttl-seconds` 或 `enrollment-grant` 都会被拒。

## `[limits]`（Core 可选）

### `sessions` — 整数 / 可选 / 默认 256（1..=1024）
### `streams-per-session` — 整数 / 可选 / 默认 64（1..=64）
### `buffer-bytes` — 整数 / 可选 / 默认 33554432（1 MiB..=256 MiB）

`[limits]` 只在 Core 上有，**可编辑**：直接改 Core 配置文件后重启 Core 生效（也可用 `provision-mesh --limits-sessions`/`--limits-streams-per-session`/`--limits-buffer-bytes` 在签发时写入）。Edge 不得有 `[limits]`。运行时语义：`sessions` 只在启用 BUSINESS 的多-session Core 上强制（slot 在 ATTACH 开始前预留，达上限后新 Edge 在 ATTACH 前被拒绝、已在线会话不受影响；业务禁用单-session 路径不受影响，天然只服务一个会话）；`streams-per-session` 成为 HELLO 的 `max_streams`（Core 的 ACK 还会按对端通告裁剪，即协商值）；`buffer-bytes` 是每会话接收/缓冲预算：等比例缩放 HELLO 的 `conn_window`、`stream_window` 与 BUSINESS 等 lane 上限（32 MiB 基线与历史契约逐位一致，1 MiB..=256 MiB 均合法，`max_frame` 不变），Core 的 ACK 按对端通告裁剪，协商值直接成为会话信用账本的 lane 上限，超额在途字节被拒绝。

## 常见误配速查

| 现象 | 多半错在哪 |
|---|---|
| `check` 报未知字段 | 拼写/大小写错，或字段放错角色/层级 |
| `check` 报地址/前缀不规范 | 缺 `/32`、主机位非零、域名当绑定地址、port 0、动态束只写一部分 |
| `check` 过但启动报材料错 | `[hop]` 解码失败（base64/hex/PEM、缺字段、root-pin 对不上） |
| 启动报签名/授权错 | 签名不符、有效期外、grant 范围错、静态指派盖错地址 |
| WSS 能连 Edge 连不上 | `advertise` 与 `endpoint` 路径/域名不一致；证书 SAN 未覆盖域名；代理改写 Upgrade 头 |
| 域名解析不到或连错机器 | 运营方 DNS 的 A/AAAA/CNAME 未指向可达 Core；先用系统解析器验证域名解析结果 |
| 浏览器有页面但隧道不通 | 页面与隧道无关；查 `[hop]` 签名、policy、地址材料、HELLO 身份 |
| 隧道已连接但业务包不通 | 确认两端 `business.enabled = true`、端口 ACL 与源/目的端口匹配、TUN 地址与已安装路由、RouteGrant 有效且属于同一网络 |
| 动态租约分配失败 | 检查 Core `addressing.dynamic = true` 与 `pool`、双方 21 键动态束完整且属于同一目录/fence/epoch、Edge 两个 device 私钥与 `device-identity` 匹配、系统时钟准确 |
| 改路径/证书没生效 | 只改一端；路径以 `advertise`/`endpoint` 为准，证书改后重启 Core |

配套：[v4 配置合同](../config-v4-contract.zh-CN.md)、[Core 与 Edge 部署](../deployment/README.md)、
[身份与网络材料](../enrollment/README.md)、[WSS 双机教程](../deployment/wss.md)。

样例假值为 fixture-only 占位符，不可运行。字段与默认值已按当前 `main`（含 PR #11 动态地址与 BUSINESS 运行时）的
`schema.rs`、`model.rs`、`material.rs`、`business_live.rs`、`route_authority.rs` 核对。
