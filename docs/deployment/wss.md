# WSS 双机接入教程

本文从 Core 证书准备、DNS/TCP、v4 TOML listener，到 Edge endpoint 和浏览器测试逐步配置 WSS。需要网络管理员签发的节点私钥、根 pin、策略和 Core/Edge 凭据；示例占位符不能直接运行。

## 1. 准备域名与证书

令 `vpn.example.com` 的 DNS 指向 Core 公网 IP。Core 需要 SAN 包含此域名的 PEM 证书链及匹配私钥，防火墙放行 TCP/443。将证书和私钥放入受限目录：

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
random-path = "/tunnel"
fallback-page = true
certificate-chain = "<PEM certificate-chain content>"
private-key = "<PEM private-key content>"
```

`address` 是本机绑定 socket；`advertise` 是 Edge 拨号 URL。`random-path` 必须与 URL 的 `/tunnel` 路径一致。`fallback-page` 只让浏览器对 `/` 的普通 GET/HEAD 得到内置页面，不参与隧道授权。证书字段要求 PEM 内容，不是文件路径；按 TOML 字符串转义换行。可参考 [Core 配置示例](../config/core.example.toml) 和[配置参考](../config/README.md)。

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
root-pin = "<network-root-pin>"
policy = "<signed-network-policy>"

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]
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
- **浏览器有页面、Edge 无法连接：**确认 Edge endpoint、Core `advertise` 和 `random-path` 的路径完全一致，并检查 Edge 身份与网络签名材料。
- **`/` 没有页面：**确认 `fallback-page = true` 写在 WSS listener，而不是 Direct listener，然后重启 Core。
- **页面可见但隧道不通：**页面回应不代表节点已认证；查看日志并核对授权材料、时间、静态地址许可和路由前缀。
