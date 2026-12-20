# WSS 双机接入教程

本文从 Core 证书准备、DNS/TCP、v4 TOML listener，到 Edge endpoint 和浏览器测试逐步配置 WSS。需要网络管理员签发的节点私钥、根 pin、策略和 Core/Edge 凭据；示例占位符不能直接运行。

## 1. 准备域名与证书

`vpn.example.com` 可用 A/AAAA 记录直接指向 Core 公网 IP，也可在 DNS 服务商处设 CNAME 指向最终解析到 Core 的名称；CNAME 在 DNS 配，不是 Boreas TOML 字段。Edge 用系统 resolver 查 A/AAAA；最多取前 16 个去重结果，每批最多 4 个 TCP 连接并发竞速，选择最快 TCP 握手（不是最低 TLS/HTTP 端到端延迟）。TCP 胜者后续 TLS 或 WebSocket upgrade 失败时，不会重试同批其他 IP。证书 SAN 按原 hostname 校验；若 endpoint 写 IP 字面量，证书须含对应 IP SAN。防火墙和云安全组放行 TCP/443：

```sh
sudo install -d -m 0700 /etc/boreas/tls
sudo install -m 0644 fullchain.pem /etc/boreas/tls/fullchain.pem
sudo install -m 0600 privkey.pem /etc/boreas/tls/privkey.pem
```

Boreas 使用配置中的 PEM 内容；证书更新后重启 Core 载入新证书。证书签发和续期由外部 ACME/PKI 工具完成。

## 2. Core WSS listener

在 Core 的完整 v4 配置中设置 WSS listener：

```toml
[[listen]]
transport = "wss"
address = "0.0.0.0:443"
advertise = "wss://vpn.example.com/tunnel"
fallback-page = true
certificate-chain = "<PEM certificate-chain content>"
private-key = "<PEM private-key content>"
```

`address` 是本机绑定 socket；`advertise` 是 Edge 拨号 URL，隧道 WebSocket 路径即该 URL 的 `/tunnel` 路径（由 `advertise` 决定）。`random-path` 是仅 WSS listener 可出现的布尔键：WSS 上 `false` 接受、`true` 拒绝（`E_FEATURE_PENDING`，没有随机路径 runtime）；Direct 上 true/false 都拒绝（`E_LISTENER_FIELD_SCOPE`）。`fallback-page` 只让浏览器不带 Upgrade 头的普通 GET/HEAD（任意合法路径，常用 `/`） 得到编译进程序的内置静态页；它不建隧道、不参与隧道授权。关闭（默认）时这类普通请求被拒（`BadUpgrade`），不回 200。证书字段要求 PEM 内容，不是文件路径；按 TOML 字符串转义换行。可参考 [Core 配置示例](../config/core.example.toml) 和[配置参考](../config/README.md)。

Direct 和 WSS 可同时启用，但要使用不同端口；每种传输最多一个 listener。

## 3. Edge 配置

Edge 使用管理员签发的凭据和静态地址许可，endpoint 指向 WSS tunnel 路径：

```toml
version = 4
instance = "edge-a"
endpoint = "wss://vpn.example.com/tunnel"
address = "10.20.1.20/32"

[credential]
private = "<edge-private-credential>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64 位小写十六进制网络根指纹>"
policy = "<base64 签名策略>"

[routing]
accept-overlay = false
accept = []
advertise = []
```

Edge `address` 必须与 Core `[addressing].static` 的签名许可匹配。浏览器首页 URL 是 `https://vpn.example.com/`，不是 Edge endpoint。

## 4. 检查并运行

在两台机器分别校验，再启动 Core、Edge：

```sh
boreas config check /etc/boreas/core.toml
sudo boreas /etc/boreas/core.toml
```

```sh
boreas config check /etc/boreas/edge.toml
sudo boreas /etc/boreas/edge.toml
```

验证 TLS 和回落页：

```sh
openssl s_client -connect vpn.example.com:443 -servername vpn.example.com </dev/null
curl -i https://vpn.example.com/
```

浏览器请求 `/`，Edge 使用 `/tunnel`。服务日志可用 `journalctl -u boreas -f` 查看。

## 5. 排错

- **证书错误：**检查 SAN、SNI 域名、证书链和私钥配对。
- **连接超时：**检查 DNS、公网路由、安全组和主机 TCP/443 防火墙。
- **浏览器有页面、Edge 无法连接：**确认 Edge endpoint 与 Core `advertise` 的路径（`/tunnel`）完全一致，并检查 Edge 身份与网络签名材料（`check` 不验证签名；签名在启动 `boreas <path>` 时由 `provision` 验算（`from_config` 只解码不验签））。
- **`/` 没有页面：**确认 `fallback-page = true` 写在 WSS listener，而不是 Direct listener，然后重启 Core。
- **页面可见但隧道不通：**页面回应不代表节点已认证；查看日志并核对授权材料、时间、静态地址许可和路由前缀。
