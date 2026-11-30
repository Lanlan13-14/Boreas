# 两台 Linux 主机互联：从零开始

> **pre10 源码契约：** 非 CDN 一律使用默认 `direct`，绝不使用外层 TLS/WSS。下方示例选择 Direct，不需要 `BOREAS_TLS_NAME`、`BOREAS_WS_HOST`、`outer.pem`、`outer.key` 或 `outer-ca.pem`。仅真实 CDN 入口/回源链路可显式设置 `BOREAS_TRANSPORT=cdn-wss`，此时客户端须设置 TLS 名、回源端须安装外层服务端材料。裸 `wss` 被拒绝；历史 pre.9 二进制不实现该新契约，两端必须使用配套源码构建。

简体中文 · [繁體中文](README.zh-TW.md) · [English](README.en.md)

这份教程只做一件事：**让 Core 和 Edge 能通过 `10.20.1.1`、`10.20.1.2` 互相访问。** 你不需要先懂 TLS、PKI、TUN 或 Rust；遇到这些名词时，会说明它在这里是干什么的。

- 适用版本：**`v0.1.0-pre.9` x86-64 Linux**，两台机器使用同一个二进制。
- 主流程：Direct TCP + 已认证加密的非 TLS PQ hop/E2E，不经过 CDN，不需要购买域名。
- 管理方式：systemd。不要和旧版 `pre.3` 的手工命令混用。
- 项目仍是开发预览。请用可重装的测试机，保留云控制台等带外管理入口；不要先拿生产服务器试验。

> **完成标志**：两端状态里 `daemon_connected` 和 `status_fresh` 都为 `true`，而且双向 `ping` 都成功。只看 `systemctl` 显示 `active` 不算完成。

<a id="workflow"></a>

## 0. 先分清两台机器和三个地址

| 名称 | 它是什么 | 本教程的值 |
| --- | --- | --- |
| Core | 有公网 IP、等待 Edge 接入的机器 | 隧道 IP：`10.20.1.1` |
| Edge | 主动连接 Core 的机器，可以在 NAT 后面 | 隧道 IP：`10.20.1.2` |
| Core 公网 IP | Edge 建立连接时访问的真实地址 | 示例：`203.0.113.10`，**必须替换** |
| 隧道 IP | 连接建立后，两台机器互访使用的地址 | 就是上面的 `10.20.1.x` |
| 证书名称 | Edge 用来核对 Core 证书的名字 | 示例：`boreas.internal`，按教程签发即可 |

本教程最终得到：

```text
Edge                                              Core
10.20.1.2  ── 加密隧道 ──> 203.0.113.10:8443 ──> 10.20.1.1
```

普通上网流量不走这条隧道。Boreas 只添加到对端隧道 IP 的一条路由，不改默认路由或系统 DNS。

### 开始前检查

**Core：**

1. 在云平台安全组和本机防火墙中，允许 Edge 访问 **TCP 8443**。不需要开放 UDP。
2. 确认 SSH 不依赖 `10.20.1.0/24` 网段，避免和示例隧道地址冲突。

**Core 和 Edge 都执行：**

```sh
uname -m
ls -l /dev/net/tun
date -u
systemctl --version | head -n 1
```

`uname -m` 应输出 `x86_64`。如果 `/dev/net/tun` 不存在，可尝试 `sudo modprobe tun`；容器/VPS 若仍没有这个设备，需要服务商开启 TUN，继续复制命令也解决不了。

程序还需要 `curl`、`ip`、`ping`、`readelf`、`sha256sum`。Debian/Ubuntu 可安装：

```sh
sudo apt-get update
sudo apt-get install -y curl iproute2 iputils-ping binutils coreutils ca-certificates
```

## 1. 下载程序（Core 和 Edge 都执行）

发布页按 CPU 架构命名的 `tar.gz` 是基础 CLI 包，**不是本教程需要的带网络功能的二进制**。请下载名称带 `pq768` 的独立二进制；教程另下载同版本源码包，只是为了使用其中的安装脚本。

```sh
sudo -i
umask 077
mkdir -p /root/boreas-download
cd /root/boreas-download

BASE=https://github.com/Lanlan13-14/Boreas/releases/download/v0.1.0-pre.9
BIN=boreas-linux-x86_64-musl-pq768
curl -fLO "$BASE/$BIN"
curl -fLO "$BASE/SHA256SUMS-0.1.0-pre.9"
curl -fLO "$BASE/boreas-0.1.0-pre.9-source.tar.gz"
# 只校验本教程下载的两个文件，不因清单里其他未下载文件而报错
grep -E '  (boreas-linux-x86_64-musl-pq768|boreas-0\.1\.0-pre\.8-source\.tar\.gz)$' \
  SHA256SUMS-0.1.0-pre.9 | sha256sum -c -
install -m 0755 "$BIN" /usr/local/bin/boreas
boreas doctor
```

校验结果中，二进制和源码包都应显示 `OK`；`doctor` 应包含 `"daemon":true`、`"tls_backend":true` 和 `"networking":true`。

> SHA-256 检查只能发现下载损坏或与发布清单不一致，不能替代软件来源审核。不要执行来源不明的二进制，也不要使用 `curl ... | sh`。

<a id="offline-issuance"></a>

## 2. 签发连接所需的材料（只在 Core 或一台独立签发机执行）

可以把 Core 当作测试用签发机，使用刚安装的同一个 `boreas`。`ca/` 是整个网络的管理钥匙：**不要复制到 Edge，不要提交到 Git，也不要上传到网盘。**

先在 Core 上创建私有工作目录，并生成一个网络 ID：

```sh
sudo -i
umask 077
mkdir -p /root/boreas-pki
cd /root/boreas-pki
NET_ID=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
printf '%s\n' "$NET_ID" > ./net-id
printf 'NET_ID=%s\n' "$NET_ID"
```

记下输出的 32 位十六进制 `NET_ID`（不要包含前面的 `NET_ID=`），后面两台机器都要用。然后执行：

<a id="network-policy"></a>

```sh
boreas pki init-ca --ca-dir ./ca --net-id "$NET_ID" --validity-days 365

# Core：身份有效期 365 天；证书名称与后面的 boreas.internal 对应
boreas pki issue-node --ca-dir ./ca --out-dir ./core --role core \
  --home-core 1 --vip-octet 1 --generation 1 --validity-hours 8760 \
  --outer-san boreas.internal

# Edge：不需要 WSS 服务端证书
boreas pki issue-node --ca-dir ./ca --out-dir ./edge --role edge \
  --home-core 1 --vip-octet 2 --generation 1 --validity-hours 8760

# 网络授权状态每天需要更新一次；见“日常维护”
boreas pki sign-status --ca-dir ./ca --out ./status.signed \
  --sequence 1 --ttl-seconds 86400

# 签名网络策略：规定本网络使用 10.20.0.0/16
boreas pki sign-policy --ca-dir ./ca --out-dir ./policy-issued \
  --sequence 1 --ttl-seconds 31536000

cp ./status.signed ./core/status.signed
cp ./status.signed ./edge/status.signed
cp ./core/local.signed ./edge/peer.signed
cp ./edge/local.signed ./core/peer.signed

boreas pki verify-bundle --material-dir ./core --require-peer
boreas pki verify-bundle --material-dir ./edge --require-peer
```

两次验包都应显示 `"status":"ok"`。Core 的本地/对端节点 ID 是 `1/2`，Edge 是 `2/1`。

### 这些文件是什么？

- `identity.key`：本机私钥。Core 和 Edge 各有一份，**绝不能互相复制**。
- `local.signed`：本机已签名的身份。
- `peer.signed`：允许连接的对端身份，不是对端私钥。
- `outer.pem` / `outer.key`：Core 的 WSS 证书和私钥。
- `outer-ca.pem`：Edge 用来信任 Core 私有证书的 CA 公钥证书。
- `status.signed`：网络授权状态，示例有效期为 24 小时。
- `policy/`：本网络允许使用哪个网段的签名规则。

如果你使用独立签发机，只需把下面的 `core/`、`edge/` 等输出安全地传到对应机器；不要把整个工作目录发给两端。

## 3. 准备两台机器的配置

下面分 Core 和 Edge 操作。路径、文件名、权限不要随意省略：安装器会拒绝不安全的材料目录。

### 3.1 Core

在 Core 的 `/root/boreas-pki` 中执行：

```sh
install -d -m 0700 /root/boreas-stage/material /root/boreas-stage/policy /root/boreas-stage/pins
cp ./core/* /root/boreas-stage/material/
cp /root/boreas-download/boreas-linux-x86_64-musl-pq768 /root/boreas-stage/boreas
install -m 0600 ./policy-issued/tbs.cbor /root/boreas-stage/policy/policy.tbs
install -m 0600 ./policy-issued/ed25519.sig /root/boreas-stage/policy/policy.ed25519.sig
install -m 0600 ./policy-issued/mldsa65.sig /root/boreas-stage/policy/policy.mldsa65.sig
install -m 0600 ./policy-issued/root-ed25519.der /root/boreas-stage/pins/root.ed25519.der
install -m 0600 ./policy-issued/root-mldsa65.der /root/boreas-stage/pins/root.mldsa65.der
```

在 Core 创建 `/root/boreas-stage/node.toml`，先把 `NET_ID` 那一行换成你实际的 32 位值：

```toml
version = 2

[node]
net_id = "把这里替换成你的网络ID"
role = "core"
home_core_id = 1
vip_octet = 1
node_id = 1
identity_generation = 1
security_mode = "e2e-required"
suite = "pq768"

[paths]
identity_key = "/root/boreas-stage/material/identity.key"
roots = ["/root/boreas-stage/material/roots.cbor"]
state_dir = "/opt/boreas/state"

[uplink]
primary = "boreas.internal:8443"
paths = 1
probe_paths = 0

[limits]
ipv6 = false
advertise_routes = false
accept_routes = false
edge_direct = false
allow_edges = true
default_route = false
```

### 3.2 Edge

**在签发机（本教程中的 Core）打包只给 Edge 的文件：**

```sh
cd /root/boreas-pki
install -d -m 0700 /root/boreas-edge-export/material /root/boreas-edge-export/policy-issued
cp -a ./edge/. /root/boreas-edge-export/material/
cp -a ./policy-issued/. /root/boreas-edge-export/policy-issued/
tar -C /root -czf /root/boreas-edge-export.tar.gz boreas-edge-export
```

把这个压缩包安全地传到 Edge 的 `/root/`。可以用 `scp`、云控制台文件传输等你已有的安全工具；**压缩包不能包含 `ca/` 或 `core/`**。

例如你已在自己的电脑上配置好 SSH，可执行（替换两个公网地址）：

```sh
# 仅示例，在自己的电脑执行；也可直接用 scp 从 Core 传到 Edge
scp root@Core公网IP:/root/boreas-edge-export.tar.gz ./
scp ./boreas-edge-export.tar.gz root@Edge公网IP:/root/
```

然后在 Edge 解包并准备目录：

```sh
sudo -i
umask 077
install -d -m 0700 /root/boreas-stage/material /root/boreas-stage/policy /root/boreas-stage/pins
tar -C /root -xzf /root/boreas-edge-export.tar.gz
cp /root/boreas-edge-export/material/* /root/boreas-stage/material/
cp /root/boreas-download/boreas-linux-x86_64-musl-pq768 /root/boreas-stage/boreas
install -m 0600 /root/boreas-edge-export/policy-issued/tbs.cbor /root/boreas-stage/policy/policy.tbs
install -m 0600 /root/boreas-edge-export/policy-issued/ed25519.sig /root/boreas-stage/policy/policy.ed25519.sig
install -m 0600 /root/boreas-edge-export/policy-issued/mldsa65.sig /root/boreas-stage/policy/policy.mldsa65.sig
install -m 0600 /root/boreas-edge-export/policy-issued/root-ed25519.der /root/boreas-stage/pins/root.ed25519.der
install -m 0600 /root/boreas-edge-export/policy-issued/root-mldsa65.der /root/boreas-stage/pins/root.mldsa65.der
```

在 Edge 创建 `/root/boreas-stage/node.toml`，同样替换 `net_id`：

```toml
version = 2

[node]
net_id = "把这里替换成你的网络ID"
role = "edge"
home_core_id = 1
vip_octet = 2
node_id = 2
identity_generation = 1
security_mode = "e2e-required"
suite = "pq768"

[paths]
identity_key = "/root/boreas-stage/material/identity.key"
roots = ["/root/boreas-stage/material/roots.cbor"]
state_dir = "/opt/boreas/state"

[uplink]
primary = "boreas.internal:8443"
paths = 1
probe_paths = 0

[limits]
ipv6 = false
advertise_routes = false
accept_routes = false
edge_direct = false
allow_edges = false
default_route = false
```

最后在两台机器执行：

```sh
chown -R root:root /root/boreas-stage
find /root/boreas-stage -type d -exec chmod 0700 {} \;
find /root/boreas-stage -type f -exec chmod 0600 {} \;
/usr/local/bin/boreas config-check /root/boreas-stage/node.toml
```

配置检查通过只说明文件格式正确；身份是否匹配、端口是否能连、隧道是否可用，要到启动后验证。

## 4. 获取安装脚本（Core 和 Edge 都执行）

安装脚本必须和二进制来自同一个 `pre.9` 提交。不要从其他分支或旧标签拿脚本混用。

```sh
cd /root
cp /root/boreas-download/boreas-0.1.0-pre.9-source.tar.gz ./
```

第 1 步已校验过二进制和源码包；如果文件没有变化，可以直接解压：

```sh
cd /root
tar -xzf boreas-0.1.0-pre.9-source.tar.gz
cd boreas-0.1.0-pre.9
```

后续安装命令都在这个源码目录执行。

## 5. 安装（Core 和 Edge 都执行）

这里的“一键安装”只是把已经准备好的文件安装到 `/opt/boreas`，**不会下载、签发材料或启动服务**。先预演，确认通过后再正式安装。

在当前源码目录执行：

```sh
# 两台机器都填入同一个 32 位网络 ID（不要加引号以外内容）
NET_ID=你的网络ID

STAGE=/root/boreas-stage
DIGEST=$(sha256sum "$STAGE/boreas" | cut -d' ' -f1)
RELEASE_ID=pre9-first-install

install_boreas() {
  sh tools/deploy/one-click.sh \
    --stage "$STAGE" --network-id "$NET_ID" --sha256 "$DIGEST" \
    --release "$RELEASE_ID" --service systemd --accept-legacy-service "$@"
}

install_boreas --dry-run
```

没有报错后再执行：

```sh
install_boreas --apply
cat /opt/boreas/active
boreas doctor
```

`/opt/boreas/active` 应输出 `pre9-first-install`。此命令会安装 systemd 服务，但暂不启动。它使用的是仓库现有的 root 开发服务模板，只适合预览测试。

## 6. 告诉程序本机是 Core 还是 Edge

`boreas.env` 写本机的连接参数，不要填 `/32`，也不要把 Core 和 Edge 两份内容合并。

先创建文件（Core 和 Edge 都执行）：

```sh
install -d -m 0700 -o root -g root /etc/boreas
install -m 0600 -o root -g root /dev/null /etc/boreas/boreas.env
```

**Core** 的 `/etc/boreas/boreas.env`：

```ini
BOREAS_TRANSPORT=direct
BOREAS_ROLE=core
BOREAS_VIP=10.20.1.1
BOREAS_PEER_VIP=10.20.1.2
BOREAS_LISTEN=0.0.0.0:8443
BOREAS_TUN_NAME=btun0
BOREAS_MTU=1360
```

**Edge** 的 `/etc/boreas/boreas.env`，把第一处地址换成 Core 的真实公网 IP：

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

最容易填错的三项：

- `BOREAS_CONNECT` 是 **Core 公网 IP + 端口**，不是 `10.20.1.1`。
- `BOREAS_TLS_NAME` 必须和签发 Core 时 `--outer-san` 的名称一致，不能带端口。
- `BOREAS_WS_HOST` 可以带端口；本教程不需要公网 DNS 解析 `boreas.internal`。

启动脚本会自行创建 `btun0` 和隧道地址。**不要提前手工创建 `btun0`。**

<a id="verify-and-maintain"></a>

## 7. 启动并验证

### 先启动 Core

```sh
systemctl daemon-reload
systemctl start boreas.service
systemctl status boreas.service --no-pager
ss -ltnp 'sport = :8443'
journalctl -u boreas.service -n 50 --no-pager
```

确认 `8443` 正在监听、日志没有错误后，再启动 Edge。

### 再启动 Edge

```sh
systemctl daemon-reload
systemctl start boreas.service
systemctl status boreas.service --no-pager
journalctl -u boreas.service -n 50 --no-pager
```

### 两端分别检查状态

```sh
boreas ctl status --socket /opt/boreas/state/control.sock
ip -4 addr show dev btun0
ip -4 route show
```

正常状态应包含：

```text
"daemon_connected":true
"security_mode":"e2e-required"
"status_fresh":true
```

### 最后做双向测试

Edge 执行：

```sh
ping -c 4 -I 10.20.1.2 10.20.1.1
```

Core 执行：

```sh
ping -c 4 -I 10.20.1.1 10.20.1.2
```

两边都收到回复，才算部署成功。再查看一次 `boreas ctl status`，`tx_packets`、`rx_packets` 应比刚才增加。

现在可以在 Edge 上尝试 `ssh 用户@10.20.1.1`。前提是 Core 的 SSH 服务确实在运行、监听该地址，且主机防火墙允许隧道接口上的连接。

全部通过后，若需要开机启动，再在两台机器执行：

```sh
systemctl enable boreas.service
```

## 8. 连不上时，按这个顺序查

先在出问题的机器看日志，不要连续重启碰运气：

```sh
journalctl -u boreas.service -n 100 --no-pager
boreas ctl status --socket /opt/boreas/state/control.sock
```

| 你看到的情况 | 先做什么 |
| --- | --- |
| `config-check` 报错 | 检查 `net_id` 是否为同一个 32 位十六进制值；Core/Edge 的 `role`、`vip_octet`、`node_id` 是否与上表一致 |
| 安装器说摘要不符 | 重新下载 pre.9 二进制；确认 `boreas` 来自 `boreas-linux-x86_64-musl-pq768`，不是基础 CLI 压缩包 |
| 安装器说路径或权限不安全 | 不要 `chmod -R 777`。确认 `/root/boreas-stage` 为 root 所有、目录 `0700`、文件 `0600`，且没有软链接 |
| Core 没监听 8443 | 看 Core 日志；检查 `BOREAS_LISTEN=0.0.0.0:8443`，并确认端口没有被其他程序占用 |
| Edge 连接超时 | 查 Core 云安全组和防火墙是否允许 TCP 8443；检查 Edge 的 `BOREAS_CONNECT` 是否填了 Core 的真实公网 IP |
| 出现 `outer handshake`、证书或 SAN 错误 | 检查 Core 的 `outer.pem`/`outer.key`、Edge 的 `outer-ca.pem` 是否都在各自的 `material/`；`BOREAS_TLS_NAME` 必须是 `boreas.internal`，不能带端口 |
| `daemon_connected:false` | 检查两端网络 ID、材料交换是否正确：Core 的 `peer.signed` 来自 Edge，Edge 的来自 Core；两端时间是否准确 |
| `status_fresh:false` | 状态快照已过期。按下一节签发新序号并更新两端的 `status.signed` |
| 提示 `btun0`、地址或路由已存在 | 先 `systemctl stop boreas.service`，查明是谁创建的；不要强行覆盖已有网络配置 |
| 已连接但只有一个方向能 `ping` | 两端都执行 `ip -4 addr show dev btun0` 和 `ip -4 route get 对端隧道IP`；检查主机防火墙是否拦截 ICMP |

静态 OpenSSL 在某些主机上找不到系统 CA 路径时，可在 `boreas.env` 增加：

```ini
SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
```

仅当该文件确实存在时使用，例如先执行 `ls -l /etc/ssl/certs/ca-certificates.crt`。私有 CA 已随材料提供，但仍不能靠删除 CA 文件或关闭证书验证来解决错误。

## 9. 日常维护：证书、授权状态、重启和停用

### 每天更新授权状态

本教程把 `status.signed` 的有效期设为 24 小时。**这是当前协议的限制，不是可以省略的建议。** 过期后隧道会停止承载业务流量。

在签发机上、旧状态过期前执行（序号必须递增）：

```sh
cd /root/boreas-pki
boreas pki sign-status --ca-dir ./ca --out ./status-2.signed \
  --sequence 2 --ttl-seconds 86400
```

把同一个新文件分发到两台机器。假设已把 `status-2.signed` 放在目标机的 `/root/`，执行：

```sh
RELEASE_ID=$(cat /opt/boreas/active)
install -m 0600 -o root -g root /root/status-2.signed \
  "/opt/boreas/releases/$RELEASE_ID/materials/status.signed.new"
mv "/opt/boreas/releases/$RELEASE_ID/materials/status.signed.new" \
  "/opt/boreas/releases/$RELEASE_ID/materials/status.signed"
boreas ctl status --socket /opt/boreas/state/control.sock
```

确认 `status_sequence` 已更新、`status_fresh:true`。下次使用序号 `3`，不要重复使用 `2`，也不要降低序号。**不要删除 `/opt/boreas/state` 里的状态文件来绕过检查。**

如果准备长期使用，应把签发、审核和安全分发安排成受控的运维流程；私钥所在的 `ca/` 不应放在定时任务都能直接读取的联网服务器上。

### 身份到期或重新安装

本教程签发的节点身份有效期是 365 天，CA 也是 365 天。到期前需要按变更流程续签；涉及根密钥、网络策略或版本切换时，先读[策略与状态说明](POLICY-STATE.md)，不要直接覆盖旧材料。

同一个安装 `RELEASE_ID` 只接受完全相同的输入。修改二进制、配置、策略或材料后重新安装时，使用新的 ID，例如 `pre9-second-install`，并重新做预演和双向验收。

### 重启、停止、卸载前该知道的事

```sh
systemctl restart boreas.service   # 修改 boreas.env 后重启
systemctl stop boreas.service      # 停止隧道
systemctl disable boreas.service   # 取消开机启动
```

正常停止后，启动脚本会清理自己添加的隧道地址和路由。保留 `/opt/boreas/state`，不要把它当缓存删除。仓库的安装器没有提供通用一键卸载命令；清理现有部署前先备份并核对实际文件。

## 10. 可选：其他连接方式和高级部署

### 不用 WSS，改用 TCP 直连

两端同时把 `BOREAS_TRANSPORT=cdn-wss` 改为 `BOREAS_TRANSPORT=direct`，再重启并重新验收。Core 仍需放行 TCP 8443。

`direct` 没有外层 TLS 和 WebSocket，不能经过 CDN；Boreas 自己的认证与加密仍然启用。不要为了“能连上”而在一端 WSS、另一端 direct——两端必须一致。

### 使用公共 CA 或 CDN

Core 材料目录中的 `outer.pem` 和 `outer.key` 必须是实际公网服务使用的完整证书链与私钥；Edge 的 `BOREAS_TLS_NAME` 填证书 DNS SAN 中的域名。公共 CA 场景通常不需要分发 `outer-ca.pem`，使用系统信任根即可。

CDN/反向代理必须支持 WebSocket、正确的 Host/SNI 和路径 `/tunnel`，并配置合适的连接超时。安装器不会替你申请域名证书、配置 DNS 或 CDN。更换这些组件后，要重新验证，而不是只检查端口是否开放。

### 多 Core、私有 DNS、非特权运行

这些不是双机教程里的开关：

- [多 Core 拓扑](linux-core-mesh-topology.md)：使用独立的 `boreas node mesh-run`、拓扑文件和材料布局。
- [私有 DNS](../engineering/dns-daemon-deployment.md)：需要另外签发和安装区数据；双机互通不要求它。
- [离线双签 systemd 服务](VERIFIED-SERVICE.md)：适用于需要发布签名、非特权运行和就绪失败回退的部署；不要与本教程的 root 开发服务混装。

## 术语速查

| 名词 | 在本教程里的意思 |
| --- | --- |
| Core / Edge | 等待接入的一端 / 主动连接的一端 |
| VIP、隧道 IP | Boreas 分配给节点的内网地址，不是公网 IP |
| WSS | TLS 加 WebSocket；用来承载加密连接，不是另一种组网协议 |
| CA、证书 | 给节点身份或 WSS 服务签名、供对端核验身份的材料 |
| `peer.signed` | 对端被允许接入的公开身份，不包含对端私钥 |
| TUN、`btun0` | Linux 用来把隧道 IP 数据包交给 Boreas 的虚拟网卡 |
| 状态快照 | 带有效期和序号的授权信息，防止旧授权无限期使用 |
| 网络策略 | 本网络允许使用哪些地址的签名规则 |
| pin | 提前保存的根公钥，用于核对网络策略的签名者 |
