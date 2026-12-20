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

## 校验材料

如需检查已签发的节点材料包：

```sh
boreas pki verify-bundle --material-dir /etc/boreas/materials
```

具体子命令及输入目录格式以 `boreas pki --help` 为准。

## 相关文档

- [v4 配置参考](../config/README.md)
- [v4 配置契约](../config-v4-contract.zh-CN.md)
- [双机部署](../deployment/README.md)
