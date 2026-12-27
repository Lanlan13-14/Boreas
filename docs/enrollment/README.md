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

### Core mesh grant 和 LSA

以下是一组参数示例：Core ID `12`、issuer generation `7`、有效期 30 天；实际值必须按网络 policy 分配。先在新 Core 的私钥环境生成 request：

```sh
boreas pki core-request /secure/core-b-private 00112233445566778899aabbccddeeff 12 7 30
```

参数依序为新 Core 私钥目录、network ID、Core ID、issuer generation、有效天数；会产出 `core.request` 和本地私钥材料。把公开 `core.request` 交给离线网络 CA 管理员，不传私钥。管理员用现有 roots 和该 request 签发新 roots/grant：

```sh
boreas pki core-authorize /secure/offline-ca /secure/previous-roots.pem core.request /out/authorized-roots.pem 12
```

签发后，将授权后的公开 roots/evidence 按 v4 contract 放入 Core `[core.control]`，在新 Core 上使用其私钥及授权 roots 生成 LSA：

```sh
boreas pki core-sign-lsa /secure/core-b-private /etc/boreas/roots.pem /out/core-b.lsa 7 1 300 11:12:500
```

参数依序为 Core 私钥目录、授权 roots、输出 LSA、Core generation、递增 sequence、TTL 秒数及零个或多个 `peer:rtt-ms:loss-ppm` 样本。将公开 LSA/evidence 配发到授权的 Core peer 控制材料；不要把私钥随 LSA 分发。用 `[core.control]` 中的对应 grant、fence、revocation 与 peer evidence 才能完成运行时验证。

每台 Core 必须使用不同 Core ID 和私钥。`core-authorize` 是离线签发动作，交付范围要按网络 policy 和版本 generation 管理；更新 peer/root generation 后需重新签发和分发对应证据。`boreas pki verify-bundle --material-dir <DIR> --roots <FILE> --require-peer` 可验证包含 peer 的公开材料包。

## 命令生成哪些材料

以下流程在离线 CA 建立根，再为节点签发身份材料：

```sh
boreas pki init-ca --ca-dir /secure/offline-ca --net-id <32HEX> --generation 1 --validity-days 365
boreas pki issue-node --ca-dir /secure/offline-ca --out-dir /out/edge-a --role edge --home-core 1 --vip-octet 20 --generation 1 --validity-hours 720
boreas pki sign-status --ca-dir /secure/offline-ca --out /out/status.signed --sequence 1 --ttl-seconds 3600
```

`init-ca` 建立离线根私钥和初始 roots；`issue-node` 生成节点身份包，需明确 Core ID 和 VIP 尾段；`sign-status` 签署网络状态。ID、generation、network ID 和期限须依 policy 分配。完整选项见 `boreas pki --help`。根私钥留在离线 CA，节点只接收自己的私有凭据；公开签名材料填入相应 v4 字段。部署前逐包运行 `verify-bundle`。



```sh
boreas pki verify-bundle --material-dir /etc/boreas/materials
```

具体子命令及输入目录格式以 `boreas pki --help` 为准。

## 相关文档

- [v4 配置参考](../config/README.md)
- [v4 配置契约](../config-v4-contract.zh-CN.md)
- [双机部署](../deployment/README.md)


## 实际 PKI 签发流程

常用材料由离线 CA 管理员运行以下命令创建；先按网络 policy 选好网 ID、节点 ID、Core ID、地址尾段、generation 和期限：

```sh
boreas pki init-ca --ca-dir /secure/offline-ca --net-id <32HEX> --generation 1 --validity-days 365
boreas pki sign-policy --ca-dir /secure/offline-ca --out-dir /out/policy --sequence 1 --ttl-seconds 3600 --overlay-prefix 10.20.0.0/16
boreas pki issue-node --ca-dir /secure/offline-ca --out-dir /out/edge-a --role edge --home-core 1 --vip-octet 20 --generation 1 --validity-hours 720
boreas pki sign-status --ca-dir /secure/offline-ca --out /out/status --sequence 1 --ttl-seconds 3600
boreas pki verify-bundle --material-dir /out/edge-a --roots /out/roots.pem
```

`init-ca` 建立根密钥及初始 roots；`sign-policy` 签发网络策略和 overlay 前缀；`issue-node` 根据角色、Core ID 和 VIP 尾段生成节点包；`sign-status` 签署带序列号和 TTL 的网络状态；`verify-bundle` 验证输出材料。以上使用已实现 CLI 的真实 flag 格式。CA 私钥只留离线签发环境，节点只拿对应私有凭据；公开签名材料填入其 v4 配置。额外参数见 `boreas pki --help`。

## 动态地址与 BUSINESS 路由授权材料

静态 Edge 的地址授权是签名 `static-assignment`（填入 `[hop].static-assignment*`）。动态地址租约使用另一组离线签发对象：`AddressDirectory`（限定池 CIDR 与 allocator epoch）、121 字节 allocator `Fence` statement、Edge 的 `DeviceIdentity` envelope、IdentityAuthority 的 `issuer-authorization` 双签，以及四个时长参数、epoch 和独立 pin 的 directory/fence head；这些对应动态 `[hop]` 的 21 个键（见[配置参考](../config/README.md)）。动态 Edge 还持有与 `device-identity` 公钥匹配的两把设备签名私钥（`device-ed25519-private`、`device-mldsa65-private`）用于 ACK PoP。

安装 overlay 路由需要 RouteAuthority 签发的签名 `RouteGrant` 及其根授权（`[business].route-grant` 四键组）。私钥与根授权密钥留在离线环境，节点配置只放本节点必需的私钥和公开签名证据。工程侧一键实验生成器 `boreas config provision-core` 可生成自洽的实验根与全套样例，正式批量签发 CLI 的扩展项见[工程待办清单](../engineering/dynamic-business-dataplane-backlog.md)。
