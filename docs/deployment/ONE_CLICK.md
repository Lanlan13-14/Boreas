# 安装脚本与 `boreas.env` 说明

> **pre10 源码契约：** 非 CDN 一律使用默认 `direct`，绝不使用外层 TLS/WSS。下方示例选择 Direct，不需要 `BOREAS_TLS_NAME`、`BOREAS_WS_HOST`、`outer.pem`、`outer.key` 或 `outer-ca.pem`。仅真实 CDN 入口/回源链路可显式设置 `BOREAS_TRANSPORT=cdn-wss`，此时客户端须设置 TLS 名、回源端须安装外层服务端材料。裸 `wss` 被拒绝；历史 pre.9 二进制不实现该新契约，两端必须使用配套源码构建。

简体中文 · [繁體中文](ONE_CLICK.zh-TW.md) · [English](ONE_CLICK.en.md)

**第一次部署请先读[双机教程](README.md)。** 这一页解释脚本到底做了什么，供修改路径、升级或排错时查阅。

## “一键安装”到底做什么

`tools/deploy/one-click.sh` 接收你已经下载、签发并检查过的本地文件，然后调用 `install.sh`：

- 核对 SHA-256、静态 ELF 和 CPU 架构；
- 检查配置文件、节点材料、签名网络策略和根公钥 pin 的路径与权限；
- 把二进制、配置和材料安装到 `/opt/boreas`；
- 可选安装旧版 root systemd 服务模板。

它**不会**下载二进制、编译、签发证书、开放防火墙或自动启动服务。名字里的“一键”不代表“一台机器跑完就能组网”。它也不是 `curl | sh` 安装器。

本页适用于与脚本同一源码修订的开发构建。主教程使用 `v0.1.0-pre.9`；不要混用 `pre.3` 的旧命令。需要签名发布清单、非特权运行和就绪失败回退时，使用[离线双签服务](VERIFIED-SERVICE.md)，不要在同一主机混装两套服务。

## 输入文件

默认使用 root 私有的 `/root/boreas-stage`：

```text
/root/boreas-stage/
├── boreas                   # 本机架构的静态 pq768 二进制
├── node.toml                # 本机配置；Core 与 Edge 不完全相同
├── material/                # 本机签发的节点材料及 peer.signed
├── policy/                  # 恰好三个文件
│   ├── policy.tbs
│   ├── policy.ed25519.sig
│   └── policy.mldsa65.sig
└── pins/
    ├── root.ed25519.der
    └── root.mldsa65.der
```

目录权限 `0700`，文件权限 `0600`。不要放软链接、子目录、备份文件或 `ca/` 私钥。`pins/` 是独立预配的网络根公钥，不应从未知发布包中直接取得信任。

`node.toml` 中的 `[paths]` 使用绝对路径。安装器会改写 `identity_key`、`roots` 和 `state_dir`，让它们指向安装后的位置，不修改源文件。改配置时仍应先运行：

```sh
boreas config-check /root/boreas-stage/node.toml
```

这只检查配置格式，不证明证书正确、对端可达或隧道能传数据。

## 预演和安装

在**与二进制同一版本**的源码目录执行。替换 `NET_ID` 和 `RELEASE_ID`；`DIGEST` 从本地文件计算，安装器会用它核对实际输入。

```sh
STAGE=/root/boreas-stage
NET_ID=你的32位网络ID
DIGEST=$(sha256sum "$STAGE/boreas" | cut -d' ' -f1)
RELEASE_ID=pre9-first-install

install_boreas() {
  sudo sh tools/deploy/one-click.sh \
    --stage "$STAGE" --network-id "$NET_ID" --sha256 "$DIGEST" \
    --release "$RELEASE_ID" --service systemd --accept-legacy-service "$@"
}

install_boreas --dry-run
install_boreas --apply
```

- `--dry-run`：只读检查，不写安装目录、不执行候选二进制。
- `--apply`：正式安装，会执行候选二进制做配置与材料检查，但不会启动服务。
- `--service systemd --accept-legacy-service`：明确选择 root 开发服务模板。测试环境之外的部署请评估离线双签路径。
- `--service none`：只安装文件，不创建服务，也不接受 `--accept-legacy-service`。

不要用相同的 `RELEASE_ID` 安装改动后的输入；使用新的 ID。不要把 `active` 指针变化当作正在运行的进程已更新：升级后要审核变更、重启服务并重新验收。

安装后的主要路径：

```text
/opt/boreas/
├── active                         # 当前 release id
├── boreas-run                     # 创建 TUN、地址和路由的启动脚本
├── releases/<release-id>/
│   ├── boreas
│   ├── config.toml
│   └── materials/
└── state/
    ├── control.sock               # daemon 启动后创建
    ├── status.state / policy.state
    └── <release-id>.*             # 策略输入与根公钥 pin
```

`/usr/local/bin/boreas` 指向安装后的命令入口。`boreas-easy` 是控制台入口，不是另一个组网程序。

## `boreas.env`：Core 和 Edge 各写一份

文件位置固定为 `/etc/boreas/boreas.env`，root 所有、权限 `0600`。不要加引号、行尾注释、空格或 CRLF 换行；这是 `KEY=VALUE` 配置，不是任意 shell 脚本。

### Core

```ini
BOREAS_TRANSPORT=direct
BOREAS_ROLE=core
BOREAS_VIP=10.20.1.1
BOREAS_PEER_VIP=10.20.1.2
BOREAS_LISTEN=0.0.0.0:8443
BOREAS_TUN_NAME=btun0
BOREAS_MTU=1360
```

### Edge

```ini
BOREAS_TRANSPORT=direct
BOREAS_ROLE=edge
BOREAS_VIP=10.20.1.2
BOREAS_PEER_VIP=10.20.1.1
BOREAS_CONNECT=203.0.113.10:8443
BOREAS_WS_HOST=boreas.internal:8443
BOREAS_TUN_NAME=btun0
BOREAS_MTU=1360
```

把 `203.0.113.10` 换成 Core 的公网 IP 或解析到 Core 的域名。不要把隧道 IP 填进 `BOREAS_CONNECT`。Direct 使用原始 TCP，遵循 DNS CNAME，但不支持 HTTP 重定向。重启后会重新向系统解析器查询；系统 DNS 缓存仍由系统解析器控制，不能保证绕过其缓存。

| 参数 | 必填角色 | 含义 |
| --- | --- | --- |
| `BOREAS_ROLE` | 两端 | `core` 监听；`edge` 主动连接 |
| `BOREAS_TRANSPORT` | 两端 | `direct`（默认）或显式 CDN 的 `cdn-wss`；两端必须相同 |
| `BOREAS_VIP` | 两端 | 本机隧道 IPv4，不带 `/32` |
| `BOREAS_PEER_VIP` | 两端 | 对端隧道 IPv4，不带 `/32` |
| `BOREAS_LISTEN` | Core | 数字 IPv4 + 监听端口 |
| `BOREAS_CONNECT` | Edge | Core 的底层 IPv4 或 DNS 域名及端口，不是隧道 IP；例如 `origin.example.com:8443` |
| `BOREAS_TLS_NAME` | Edge，仅 CDN | 与 Core 的 `outer.pem` 中 DNS SAN 匹配；不带端口 |
| `BOREAS_WS_HOST` | Edge | WebSocket HTTP Host；省略时使用 `BOREAS_TLS_NAME` |
| `BOREAS_WS_PATH` | 两端可选 | WSS 路径，默认 `/tunnel`；两端须完全一致（含查询串），CDN 必须原样转发；不接受空格、片段或反斜杠 |
| `BOREAS_WS_KEEPALIVE_SECONDS` | 两端可选 | 空闲发送 WS Ping 的间隔，默认 `125` 秒；整数 `1..86400`；`direct` 不发送 WS 帧 |
| `BOREAS_WSS_FALLBACK` | Core，仅 CDN 可选 | `0`（默认关闭）或 `1`；非隧道 `GET`/`HEAD` 返回编译进二进制的不可变 HTML。只接受 `core` + `cdn-wss`，Edge/Direct 开启会被拒绝 |
| `BOREAS_TUN_NAME` | 可选 | 默认 `btun0`；不要提前手工创建同名接口 |
| `BOREAS_MTU` | 可选 | 默认 `1360`；启动脚本接受 `1280..1400` |

`cdn-wss` 要求 Core 的材料目录含 `outer.pem` 和对应 `outer.key`。私有 CA 时，Edge 材料中含 `outer-ca.pem`；公共 CA 时使用系统 OpenSSL 信任根。`direct` 不使用外层 TLS/WebSocket，但仍有 Boreas 自身的认证和加密，不能经过 CDN。

WSS 路径和保活同时支持 `daemon serve` / `daemon connect` 的 `--ws-path`、`--ws-keepalive-seconds`。例如两端在 `boreas.env` 写入：

```ini
BOREAS_WS_PATH=/my-service/ws
BOREAS_WS_KEEPALIVE_SECONDS=125
```

Core 按完整请求路径精确匹配；旧版忽略路径的行为不再保留。路径不是凭证，不替代节点认证、证书校验或防火墙。WS Ping/Pong 只保活外层，不改端到端数据，也不跳过状态/策略过期与吊销检查。网络代理的空闲限制若小于或接近 125 秒，应配置更短周期（例如 30 秒）；本默认值不保证适配所有 CDN 超时。

需要普通浏览器访问同一 WSS 入口时，仅在 Core 的 `boreas.env` 添加 `BOREAS_WSS_FALLBACK=1`；无需 Nginx、额外端口、额外证书或外部 HTML 文件。等价 daemon 参数为 `--wss-fallback`。正式 `/tunnel` Upgrade 仍进入原有严格认证，不能被网页替代。普通 `GET`/`HEAD` 在既有绝对握手截止时间和连接预算内收到静态响应后关闭，不进入 hop/E2E、不创建认证会话。

页面没有外部资源、后端 API、动态文件、请求体处理或反向代理；服务端不逐请求读盘、拼接响应或压缩，完整响应一次静态写出。Brotli/gzip 为源码阶段生成的固定表示，支持 `HEAD`、表示一致的弱 ETag 和 `Vary: Accept-Encoding`，响应带严格 CSP、`nosniff` 与禁止 framing。它只支持 TLS 内的 HTTP/1.1，不是 HTTP/2 或通用 Web 服务器。CDN 必须同时允许 WebSocket Upgrade 与这些普通 HTTPS 请求。伪装页不替代防火墙/限流，也不保证规避主动探测。

未认证 TLS、WS 或 hop 握手失败只丢弃该连接；单路 Core 有 4 个接入任务槽和最多 8 个同时握手预算，均有绝对截止时间，拒绝日志限速，已有资源上限继续生效。本地故障和认证后的协议/策略错误仍 fail-closed；这不是无限连接洪泛防护，超额 TLS/新建连接洪泛需要 CDN/防火墙在上游削峰。

静态构建若找不到系统 CA，且 `/etc/ssl/certs/ca-certificates.crt` 确实存在，可在 `boreas.env` 加：

```ini
SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
```

这不是关闭证书验证，也不是所有发行版通用的固定路径。

## 启动和确认

先 Core，后 Edge：

```sh
sudo systemctl daemon-reload
sudo systemctl start boreas.service
sudo journalctl -u boreas.service -n 100 --no-pager
```

然后两端都查询真实运行状态：

```sh
sudo boreas ctl status --socket /opt/boreas/state/control.sock
```

`systemctl` 显示 `active` 只说明进程未退出。必须继续确认 `daemon_connected:true`、`status_fresh:true` 和双向 `ping`。完整命令见[双机教程验收部分](README.md#7-启动并验证)。

全部通过后才设置开机启动：

```sh
sudo systemctl enable boreas.service
```

启动脚本只管理自己创建的 `btun0`、本机 `/32` 地址和对端 `/32` 路由；遇到已有接口、地址或路由会拒绝启动，不会替换。它不修改默认路由、防火墙、系统 DNS 或全局 IPv6。

## 常见错误

| 报错/现象 | 处理方式 |
| --- | --- |
| `binary architecture ... does not match` | 换目标 CPU 对应的构建。当前发布页的双机 pq768 主流程是 x86-64；ARM64 主机不能直接运行它 |
| `SHA-256 mismatch` | 重新准备二进制并核对来源，不要绕过摘要检查 |
| 路径、属主或权限被拒绝 | 使用 root 私有目录；移除软链接和多余文件。不要改成 `0777` |
| `--network-id does not match` | 配置和 `--network-id` 必须是同一个 32 位网络 ID |
| `WSS requires both outer.pem and outer.key` | 补齐 Core 的 WSS 证书与对应私钥，或两端明确改用 `direct` |
| `BOREAS_TLS_NAME` / SAN 错误 | 只填证书 DNS 名称，不带 `https://`、端口或路径 |
| 退出码 `78` | 启动脚本拒绝了不安全或已存在的配置/网络状态；看日志，先解决冲突，不要循环重启 |
| `active` 指针正确但服务失败 | 安装成功不等于运行成功；看 `journalctl`，再查 `ctl status` 与双向连通性 |

## 停止与升级

```sh
sudo systemctl stop boreas.service
sudo systemctl disable boreas.service   # 不再需要开机启动时
```

正常停止时，脚本清理自己添加的地址和路由。状态目录不是缓存，不要通过删除 `status.state` 或 `policy.state` 绕过授权、防回退检查。

升级前备份，使用新 `RELEASE_ID` 完成预演和安装，审核并重启服务，然后重做双机验收。旧进程不会因 `active` 指针切换而自动更新；如果安装或启动失败，也不要假定旧服务已经恢复。详细状态与回退规则见[策略与状态说明](POLICY-STATE.md)。
