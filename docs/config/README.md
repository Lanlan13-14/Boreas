# Boreas v4 配置参考

v4 配置以 `version = 4` 开头。顶层含 `endpoint` 的文件描述 Edge，含 `[node]` 的文件描述 Core。每个节点只保存自己的私有凭据。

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
identity-ca = "<identity CA 证书 PEM>"
policy-ed25519 = "<小写十六进制 Ed25519 策略签名>"
policy-mldsa65 = "<小写十六进制 ML-DSA-65 策略签名>"
core-id = 1
core-generation = 1
core-hop = "<base64 Core hop TBS>"
core-hop-ed25519 = "<小写十六进制 Core hop Ed25519 签名>"
core-hop-mldsa65 = "<小写十六进制 Core hop ML-DSA-65 签名>"
access = "<base64 initial access TBS>"
access-ed25519 = "<小写十六进制 access Ed25519 签名>"
access-mldsa65 = "<小写十六进制 access ML-DSA-65 签名>"
edge-device-id = 2
edge-identity-generation = 1
core-operational = "<base64 Core operational grant>"
operational-ed25519 = "<小写十六进制 operational Ed25519 签名>"
operational-mldsa65 = "<小写十六进制 operational ML-DSA-65 签名>"
edge-hop = "<base64 Edge hop TBS>"
edge-hop-ed25519 = "<小写十六进制 Edge hop Ed25519 签名>"
edge-hop-mldsa65 = "<小写十六进制 Edge hop ML-DSA-65 签名>"
static-assignment = "<base64 static-assignment TBS>"
static-assignment-ed25519 = "<小写十六进制 assignment Ed25519 签名>"
static-assignment-mldsa65 = "<小写十六进制 assignment ML-DSA-65 签名>"

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]
advertise = []
```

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
static = ["10.20.1.1/32=1"]

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]
advertise = []

[enrollment]
enabled = false
```

网络管理员为每台 Edge 签发静态地址许可。Edge 的 `address` 与 Core 的 `[addressing].static` 条目保持一致。

每个 `[[listen]]` 选择 `direct` 或 `wss`，并填写本机绑定地址和对外公布的 endpoint。Core 可配置一到两个 listener，每种传输各一个；Direct 和 WSS 使用不同 socket。WSS listener 还需 `certificate-chain` 和 `private-key`。网络签发的 manifest、grant、revoker、key binding、status、peer-hop、peer 和 fence 等公开控制证据放在 `[core.control]`。

## WSS 回落页

WSS listener 可选设置 `fallback-page = true`。浏览器对 `/` 发送 HTTP GET/HEAD 时，Core 返回随程序编译的静态页；Edge 仍连接配置的 `/tunnel` 并执行原有 WebSocket 握手。该页不读取外部文件、不运行脚本、不代理请求，也不建立隧道 session，不替代身份验证或网络授权。默认关闭；实际部署见[完整教程](../deployment/wss.md)。

## 路由与入网

`[routing].accept` 和 `[routing].advertise` 填写 IPv4 前缀。`[enrollment]` 保存入网开关和签发参数。

## 配置命令

```sh
boreas config check /etc/boreas/node.toml
boreas config show /etc/boreas/node.toml --redacted
boreas config digest /etc/boreas/node.toml
boreas /etc/boreas/node.toml
```

`check` 校验配置结构；`show --redacted` 显示脱敏视图；`digest` 输出规范化摘要。启动时把配置文件路径作为唯一参数。

## 参考

- [v4 配置契约](../config-v4-contract.zh-CN.md)
- [Core 与 Edge 部署](../deployment/README.md)
- [身份材料](../enrollment/README.md)
