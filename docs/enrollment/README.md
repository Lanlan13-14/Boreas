# Boreas v4 身份与网络材料

Boreas 网络由网络身份、签名策略和节点凭据共同建立。Core 与 Edge 使用相同的网络 ID、网络根公钥 pin 和签名策略；每个节点持有自己的私有凭据。Core 还需持有对应角色的授权材料。

## 材料与用途

| 材料 | 用途 | 保存位置 |
|---|---|---|
| 网络 ID | 标识一个 overlay 网络 | Core 和 Edge 的 `[trust]` |
| 网络根 pin | 固定网络根公钥指纹 | Core 和 Edge 的 `[trust]` |
| 签名策略 | 定义节点和网络操作权限 | Core 和 Edge 的 `[trust]` |
| 节点私有凭据 | 证明单个节点身份 | 该节点的 `[credential]` 或 `[node]` |
| Core 授权 | 授权 Core 执行控制操作 | Core 的 `[node]` |
| Core 控制证据 | 提供已签名的 manifest、grant、revoker、key binding、status 和 fence | Core 的 `[core.control]` |

网络管理员签发材料并提供 v4 配置值。私有凭据只放在所属节点；不要将其放进仓库、工单或聊天记录。公开签名材料可按配置契约放入 Core 配置。

## Edge

Core 会话使用 `[hop]` 中的网络根、身份 CA、策略双签名、Core hop、初始 access、Core operational、Edge hop 和静态地址许可。字段名与编码格式见[配置契约](../config-v4-contract.zh-CN.md)。

```toml
[credential]
private = "<edge-private-credential>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64-character-lowercase-hex-fingerprint>"
policy = "<signed-policy-base64>"
```

## Core 配置位置

```toml
[node]
role = "core"
private = "<core-private-credential>"
root-grant = "<signed-core-grant>"
revocation-grant = "<signed-revocation-grant>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64-character-lowercase-hex-fingerprint>"
policy = "<signed-policy-base64>"
```

公开签名控制证据放在 `[core.control]`。字段结构见[配置契约](../config-v4-contract.zh-CN.md)。所有示例值都是占位符，须使用签发方给出的真实材料。

### Core mesh grant 和 LSA（旧 CLI 已退役）

多 Core 控制证据由网络管理员签发至各 Core 的 `[core.control]`：每个 Core 使用唯一 Core ID 与私钥，跨节点只分发签过名的公开 grant/LSA 与匹配的 peer/fence/revocation 证据，generation 必须一致。旧离线子命令 `core-request`、`core-authorize`、`core-sign-lsa` 已退役（退出码 2，见文末说明），不要再脚本化调用；用原生 v4 配置运行节点：`boreas <v4-config.toml>`。

### 原生签发入口（正式部署）

- 单台 Core：`boreas config provision-core <out-dir> [--advertise <endpoint>] [--overlay-prefix <RFC1918 /16>]`。`--overlay-prefix` 必须是 RFC1918 `/16`（默认 `10.20.0.0/16`），签入 policy 并绑定新身份。`provision-core` 生成的 `edge.toml` 是样例 bootstrap Edge 文档，**不是 admission record**：只有 Core 文档指名的首台 Edge 由此接入，其余 Edge 用 `issue-dynamic-edge`（动态 Core）或 `issue-static-edge`（动态/静态 Core 签静态 Edge，含静态预留存储）签发并经 `admit-edge` 登记。
- 在线静态邀请：`boreas invite create <core.toml> --mode static --address <ipv4/32>` 可在纯静态 Core（`provision-core --static`）与动态 Core 上签发带固定地址的在线 Edge（签名密钥默认取 `<core.toml 目录>` 的 `root-keys/`/`ia-keys/`，可用 `--signing-dir <dir>` 指定）；`--mode dynamic` 需要动态 Core 池，纯静态 Core 上被拒绝。在线入网的 Edge 由签发 Core 自动准入并（静态邀请时）写入静态预留，无需再跑 `admit-edge`；`boreas enroll <link> --output edge.toml` 后运行 `boreas edge.toml`（或 `--start`）。`enroll` 校验产物根钉（`pin`）与网络 ID（`net`）与链接一致，不一致拒绝且不写文件。
- 同根重建/复用既有根体系：再加 `--reuse-keys-from <旧 provision 输出目录>`，复用既有的 root + IdentityAuthority + 状态签发三套私钥（all-or-nothing，也可用 `--root-keys-dir`/`--ia-keys-dir`/`--status-keys-dir` 三项分别指定；写入前验签、root pin 不变、已有 manifest checkpoint 不覆盖）。不要每次重建都换根。
- 多台 Core：`boreas config provision-mesh <out-dir> --state-base /var/lib/boreas --core <id>:<host-ip>:<port> ...`（2–16 台共用一个 NetworkRoot + IdentityAuthority；`--state-base` 只能是运行时状态根 `/var/lib/boreas`）。每台的样例 Edge 同样只是 bootstrap，不是 admission record。
- 状态快照：每台 Core 的签名状态快照最长 24 小时，与 `--validity-hours` 无关，到期前用 `boreas config renew-status <core.toml> --signing-dir <dir>` 续签（运行中的 Core 自动采用）。单台 Core 的 `--signing-dir` 是 provision 输出目录；mesh 时每台 Core 用自己的 `<out>/status-keys/core-<id>` 目录（见[双机部署](../deployment/README.md)）。

## 相关文档

- [v4 配置参考](../config/README.md)
- [v4 配置契约](../config-v4-contract.zh-CN.md)
- [双机部署](../deployment/README.md)

## 动态地址与 BUSINESS 路由授权材料

静态 Edge 的地址授权是签名 `static-assignment`（填入 `[hop].static-assignment*`）：静态地址由该签名决定，并经 Core 的 admission record（`admit-edge` 安装、逐连接重验签）接入。Core 文档 `[addressing].static` 不是实际静态 Edge 的 allowlist——它恰好一条，只能是 provision Core 时指名的首个命名 Edge 的 attach/bootstrap 切片；其余静态 Edge 不写进该字段。动态地址租约使用另一组离线签发对象：`AddressDirectory`（限定池 CIDR 与 allocator epoch）、121 字节 allocator `Fence` statement、Edge 的 `DeviceIdentity` envelope、IdentityAuthority 的 `issuer-authorization`（ML-DSA-65 签名），以及四个时长参数、epoch 和独立 pin 的 directory/fence head；这些对应动态 `[hop]` 的 21 个键（见[配置参考](../config/README.md)）。动态 Edge 还持有与 `device-identity` 公钥匹配的设备签名私钥（`device-mldsa65-private`）用于 ACK PoP。

安装 overlay 路由需要 RouteAuthority 签发的签名 `RouteGrant` 及其根授权（`[business].route-grant` 四键组）。私钥与根授权密钥留在离线环境，节点配置只放本节点必需的私钥和公开签名证据。工程侧一键实验生成器 `boreas config provision-core` 可生成自洽的实验根与全套样例（其 `edge.toml` 是样例 bootstrap，不是 admission record）。静态 Edge 签发已支持：动态/静态 Core 均可用 `boreas config issue-static-edge <core.toml> <out> --static-address <ip> --signing-dir <dir> --device-id <n>`（静态预留存储 + 签名指派），纯静态 Core 用 `provision-core --static` 生成；但签名本身不自动登记，仍须经 Core 的 admission record（`admit-edge` 安装）登记后才被接受。`[addressing].static` 仍只含 provision 指名的首台 bootstrap，不是全部静态 Edge 的放行名单。

> **旧离线 PKI CLI 已退役（P0-3）：** `boreas pki init-ca, sign-policy, issue-node, sign-status, verify-bundle, core-request, core-authorize, core-sign-lsa, stage-pool-migration, verify-pool-migration` 现于分发层以退出码 `2` 退役，并提示原生 v4 迁移路径（`boreas <v4-config.toml>`，旧配置用 `boreas migrate inspect` / `boreas migrate plan`）。保留的命令是 `boreas pki verify-policy`（离线 ML-DSA-65 策略验证，见 `boreas pki --help`）。签名材料由网络管理员签发至上文 v4 字段，用原生 v4 配置运行节点。
