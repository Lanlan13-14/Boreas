# Boreas Node v3：统一节点部署指南

> 适用源码：`v0.1.0-pre.13`。本页介绍 `boreas node run` 的完整生命周期，适用于需要统一 Core/Thin Edge、多个目的地连接、签名目录和运行时恢复的用户。
>
> **只想让两台 Linux 主机互通，请使用[双机教程](README.md)。** 双机 `daemon serve/connect` 和这里的 v3 是不同运行路径，不要混用配置文件、材料布局或 systemd 单元。
>
> **当前发布边界：** pre13 发布页没有预编译的 `boreas-supervisor`，公开 `boreas pki` 也尚未提供 `membership.signed` 签发子命令。下文会明确标出这两个需要独立工具完成的步骤。它不是“复制全部命令即可部署”的声明；不要使用测试内部函数、手拼签名对象或导入未经审计的脚本冒充完整签发流程。

简体中文 · [English](NODE_V3.md)

## 1. v3 与双机模式有什么区别？

| 项目 | 双机 `daemon` | Node v3 `node run` |
| --- | --- | --- |
| 主要用途 | 固定 Core 与固定 Edge 互联 | 统一节点、多目的地、签名目录与恢复 |
| 对端身份 | 单个 `peer.signed` | 经验证的节点目录、Core 成员资格和接入租约 |
| TUN | 服务脚本创建一个 TUN | 管理员预配一个持久 TUN，由服务 UID 所有 |
| Edge 入站监听 | 由 Edge 主动连接 Core | Thin Edge 不配置入站监听，主动建立接收通道 |
| 业务连接 | 一个固定对端 | 每个目的地独立的 E2E 工作器 |
| 配置 | v1/v2 `node.toml` + `boreas.env` | 独立、严格的 v3 `node.toml` |
| 服务 | root 开发模板 | 非 root、签名发布准入、真实就绪检查 |
| 与 `mesh-run` 的关系 | 无关 | 也不是 `mesh-run`；后者仍是单独的固定拓扑诊断/运行路径 |

v3 的核心不是“支持更多端口”，而是把以下职责分开：

```text
签名材料与授权 → 控制面目录与接入 → 业务连接 → 唯一 TUN 数据分发
```

一个 TCP 或 WSS 地址只是连接线索，不会因为它写在配置里就自动成为可信 Core。节点身份、成员资格、服务地址和 Edge 接入分别有验证边界。

## 2. 部署前准备

v3 的服务路径要求：

- Linux、systemd、可信 UTC；
- 支持 `/dev/net/tun`；
- 服务使用独立的 `boreas` 系统用户，不使用 root；
- 软件发布信任公钥与节点网络信任材料分别管理；
- 保留 `/var/lib/boreas/state`，它是防重放、吊销和代次状态，不是缓存；
- 预配 TUN 与明确的路由，程序不自行取得 `CAP_NET_ADMIN`；
- 从独立可信来源取得部署工具和 `boreas-supervisor`，不要拿待验证候选包自己证明来源。

正式服务还要求支持其 Landlock、seccomp、密封执行和文件系统约束。先读[离线双签服务说明](VERIFIED-SERVICE.md)，再准备发布公钥和签名发布清单。

**不要在已有双机部署上直接运行安装器。** `install-v3.sh` 遇到已有 `boreas.service`、`/etc/boreas`、`/var/lib/boreas` 或同名服务账号会拒绝覆盖。迁移需要单独备份和审核，不能用删除状态目录的方式绕过。

## 3. 准备哪些材料？

先明确两套信任不能混为一谈：

| 信任类别 | 管什么 | 常见位置 |
| --- | --- | --- |
| 节点网络信任 | 谁可以加入网络、访问哪个 VIP、签发哪些状态和接入关系 | `/etc/boreas/materials` 与独立 root pin |
| 软件发布信任 | 哪个 Boreas 程序版本允许安装和运行 | `/etc/boreas/release-trust` |

网络根和身份签发机构私钥应离线保存。在线 Core 只获得经过根授权的限定 CoreOperational 密钥；Thin Edge 不持有 Core 或状态签发私钥。

### 3.1 每个节点都有

| 文件 | 内容 |
| --- | --- |
| `local.signed` | 本机签名身份，决定真实角色、NodeID、VIP 与代次 |
| `identity.key` | 本机 ML-DSA 私钥 |
| `identity.ed25519.key` | 与身份绑定的 Ed25519 私钥，用于相关接入签名 |
| `roots.cbor` | 网络授权材料包 |
| `root-ed25519.der`、`root-mldsa65.der` | 独立预配的 NetworkRoot 公钥 pin |
| `network-policy.tbs` | 网络策略原文 |
| `network-policy.ed25519.sig` | 策略 Ed25519 签名 |
| `network-policy.mldsa65.sig` | 策略 ML-DSA-65 签名 |
| `status.signed` | 初始状态快照；没有新鲜状态时只能恢复，不能开展业务 |

现有 `pki init-ca`、`pki issue-node`、`pki sign-status`、`pki sign-policy` 可以提供其中一部分输入，但 **v3 策略和根 pin 使用 `network-*` 文件名，不能照搬双机安装器的 `policy.*`、release 前缀布局。**

### 3.2 Core 额外需要

| 文件 | 内容 |
| --- | --- |
| `membership.signed` | NetworkRoot 签署的 Core 成员清单，绑定身份代次与哈希 |
| `core.ed25519.key` | 本 Core 的限定 Ed25519 运行密钥 |
| `core.mldsa65.key` | 本 Core 的限定 ML-DSA 运行密钥 |

Core 的运行私钥必须与根授权的 CoreOperational 记录精确匹配。任意 Core 私钥、节点私钥或 IdentityAuthority 私钥不能替代它。

使用 CDN/WSS 的监听还需要：

- `outer.pem`：源站 TLS 证书链；
- `outer.key`：对应私钥；
- 拨号方使用系统公共根，或按部署提供 `outer-ca.pem`。

Direct 监听不会因为材料目录里恰好存在这些证书就自动启用 TLS。

如果指定唯一的 StatusSigner Core 在运行时续签状态，它还可持有 `status.ed25519.key` 与 `status.mldsa65.key`，放在 v3 的材料目录中。旧 daemon 的 `state/status-ca` 自动续签布局不能套到这里；Edge 和其他 Core 不应持有状态签发私钥。

### 3.3 当前缺少的公开发布入口

pre13 的公开 CLI 未提供 `membership.signed` 签发子命令。仓库中的 `sign_membership_offline` 是库级离线签发边界，测试夹具会调用它构造材料，但**测试夹具不是面向运维的签发工具**。

因此，实际部署需要项目提供并审核一个独立签发工具，至少完成：

1. 解析并验证策略和根 pin；
2. 验证所有 Core 身份及代次；
3. 以签名身份原文的哈希构造 Core 成员清单；
4. 设置严格有效期和单调序号；
5. 使用 NetworkRoot 的 Ed25519 与 ML-DSA-65 私钥双签；
6. 在输出前重新验证完整对象；
7. 安全分发公开结果，不传播根私钥。

在这个入口补齐前，不应把“手写一份 `membership.signed`”当作普通配置步骤。

## 4. Core 配置

下面是结构示例，不是可直接照抄的公网配置。将地址替换为你实际审核过的入口，并使用独立网络材料。

```toml
version = 3
materials = '/etc/boreas/materials'
state-dir = '/var/lib/boreas/state'
bootstrap = ['direct://192.0.2.11:7400']
selection = 'nearest-healthy'

[tun]
name = 'boreas0'
mtu = 1360

[limits]
connections = 64
buffer_bytes = 33554432

[[listen]]
kind = 'bootstrap'
address = '0.0.0.0:7400'
transport = 'direct'
advertise = ['direct://192.0.2.10:7400']

[[listen]]
kind = 'control'
address = '0.0.0.0:7401'
transport = 'direct'
advertise = ['direct://192.0.2.10:7401']

[[listen]]
kind = 'business'
address = '0.0.0.0:7402'
transport = 'direct'
advertise = ['direct://192.0.2.10:7402']

[[listen]]
kind = 'attachment'
address = '0.0.0.0:7403'
transport = 'direct'
advertise = ['direct://192.0.2.10:7403']

[[listen]]
kind = 'identity-prelude'
address = '0.0.0.0:7404'
transport = 'direct'
advertise = ['direct://192.0.2.10:7404']

[[listen]]
kind = 'recovery'
address = '0.0.0.0:7405'
transport = 'direct'
```

`192.0.2.0/24` 是文档示例网段，必须替换。对外防火墙只开放确实需要的端口，不要直接照抄开放所有端口。

### 为什么有这么多监听器？

| 类型 | 作用 | 是否直接授予业务权限 |
| --- | --- | --- |
| `bootstrap` | 提供自身 Core 身份、成员资格、服务地址和状态材料 | 否 |
| `control` | 同步经过验证的签名目录对象 | 否 |
| `attachment` | 验证 Edge 提案并共同签署接入租约 | 只建立授权关系，不等于已有业务连接 |
| `identity-prelude` | 帮助 Edge 发布自身签名身份 | 否 |
| `business` | 承载业务握手及 E2E 数据 | 必须另外通过授权与路由验证 |
| `recovery` | 恢复 Roots、Policy、Status 等公共授权材料 | 否 |

服务地址按用途签名，不能把目录地址当成接入授权，也不能因为业务端口可连接就认为目录同步成功。

单 Core 不需要写 `[[neighbors]]`。多 Core 时，该段只提供签名邻居身份和连接候选地址，**不会自行授予 Core 成员资格**；成员资格、CoreLSA 和各服务地址仍需正确签发与同步。

## 5. Thin Edge 配置

```toml
version = 3
materials = '/etc/boreas/materials'
state-dir = '/var/lib/boreas/state'
bootstrap = ['direct://192.0.2.10:7400']
recovery = ['direct://192.0.2.10:7405']
selection = 'nearest-healthy'

[tun]
name = 'boreas0'
mtu = 1360
```

Thin Edge：

- 不写 `role = 'edge'`，真实角色来自签名身份；
- 不写 `[[listen]]` 或 advertised 地址；
- 不写 `[[neighbors]]` 或手工 Core 图；
- 从 Bootstrap 获取材料后，仍需本地根 pin 验签；
- 与 Core 建立签名 Attachment 后，才能进入业务路径；
- 主动建立 NAT 接收通道，Core 不需要反向拨入。

即使只有一台 Core，也要通过这组流程；`bootstrap` 数组不等于一份业务白名单。

## 6. Direct 和 CDN/WSS 可以分别监听

v3 的 `transport` 属于单个监听器，不是整个进程的唯一开关。例如在同一配置中增加：

```toml
[[listen]]
kind = 'business'
address = '0.0.0.0:7443'
transport = 'direct'
advertise = ['direct://192.0.2.10:7443']

[[listen]]
kind = 'business'
address = '0.0.0.0:7444'
transport = 'cdn-wss'
advertise = ['wss://cdn.example.net/boreas']
```

要求：

- 监听 socket 不能重复；
- `direct://` 使用数字 IP 和非零端口；
- CDN 使用明确的 `wss://` 名称和请求路径；
- advertised 传输类型必须与监听一致；
- CDN 必须正确转发 WebSocket、Host/SNI 和路径，并校验源站证书；
- 不把失败的 WSS 静默降级为 Direct；
- Recovery 仍是独立的 Direct-only 协议。

需要同一 CDN 业务入口向普通浏览器返回内置静态页时，仅在上面 `cdn-wss` 的 `business` 监听器块追加 `wss-fallback = true`。默认 `false`，不得用于 Direct、Bootstrap、Recovery、Attachment 或 Identity Prelude。它复用该监听器的外层证书与端口，不读取自定义 HTML，不需要 Nginx；正式 Upgrade 始终优先并继续原认证。页面是编译进二进制的固定内容，无后端/代理/动态文件，支持一次静态写出的 Brotli/gzip/identity 响应。普通 HTTP 仍受原有握手截止、并发和内存预算约束；高访问应让 CDN 缓存正常页面，恶意洪泛需上游削峰，不能将静态页 RPS 当作新建 TLS 或隧道容量保证。

配置文件最多 8 个监听器。业务工作器和目的地队列也有有界上限；上限不是容量或吞吐保证。

## 7. 预配 TUN 与路由

以下只是单 Core / 单 Edge 示例。多目的地部署要为每个经授权的远端 VIP 添加明确路由，不要靠默认路由猜测。

Core 示例：

```sh
sudo ip tuntap add dev boreas0 mode tun user boreas
sudo ip link set dev boreas0 mtu 1360 up
sudo ip addr add 10.20.1.1/32 dev boreas0
sudo ip route add 10.20.1.2/32 dev boreas0
```

Edge 示例：

```sh
sudo ip tuntap add dev boreas0 mode tun user boreas
sudo ip link set dev boreas0 mtu 1360 up
sudo ip addr add 10.20.1.2/32 dev boreas0
sudo ip route add 10.20.1.1/32 dev boreas0
```

地址必须与签名身份和策略一致。`node run` 会附加到由当前服务 UID 所有的持久 TUN，核对 MTU、队列和接口状态；它不会用 root 权限替你创建或重建 TUN。

这些命令只影响当前系统。若需重启后保留，应通过你审核过的网络管理配置或服务前置脚本持久化；不要把接口所有权重定向到 root 后仍期待非 root 服务能附加。

## 8. 安装服务框架

准备好**独立可信、root 所有且不可被普通用户写入**的 `boreas-supervisor` 后，在同版源码目录执行：

```sh
sudo sh tools/deploy/install-v3.sh /绝对路径/boreas-supervisor
```

它会：

- 创建专用 `boreas` 用户和受限目录；
- 安装 supervisor、服务启动器与 systemd 单元；
- 安装候选版本验收入口；
- **不会安装节点程序候选，也不会启动服务。**

pre13 发布页未提供预编译 supervisor，因此这里需要经过独立可信构建、审核和分发；不要用 `curl | sh` 或把 release tag 当作软件发布信任根。

## 9. 安装配置与网络材料

安装器会创建 `/etc/boreas/materials` 和 `/var/lib/boreas/state`。部署时至少满足：

- 配置：`/etc/boreas/node.toml`，绝对路径、严格 v3、无未知字段；
- 配置文件 `0600`，服务 UID 可读；
- 私钥文件 `0600`，无多余硬链接，不可被组或其他用户读取；
- 材料目录路径没有不安全软链接或可写父目录；
- `/var/lib/boreas/state` 为服务 UID 所有、`0700`；
- 材料目录与状态目录不能相同；
- 不预先手工创建空的 `status.state`、`policy.state`、`catalog.state` 等运行状态文件；
- 根 pin 与 `roots.cbor` 必须对应，但根 pin 的信任来源必须独立审核。

先检查配置：

```sh
sudo -u boreas /独立可信路径/boreas config-check /etc/boreas/node.toml
```

这里只是语法和静态约束检查，**不代表证书、成员资格、状态、端口、路由或业务连接已经有效**。

## 10. 软件发布准入

在 `/etc/boreas/release-trust` 安装独立发布信任：

```text
ed25519.der
mldsa65.der
key-id
min-sequence
```

这些不是 NetworkRoot 文件，也不是节点身份公钥。发布私钥不应放在节点上。

使用项目正式发布的签名清单、程序资产和两份签名，先验证再应用：

```sh
sudo /usr/local/libexec/boreas/stage-verified-release verify \
  /绝对路径/manifest.json /绝对路径/boreas \
  /绝对路径/manifest.ed25519.sig /绝对路径/manifest.mldsa65.sig

sudo /usr/local/libexec/boreas/stage-verified-release apply \
  --confirm-manifest-sha256 审核后的清单SHA256 \
  /绝对路径/manifest.json /绝对路径/boreas \
  /绝对路径/manifest.ed25519.sig /绝对路径/manifest.mldsa65.sig
```

不要复制上面的占位参数直接运行。清单格式、签名和最低版本序号必须来自你审核过的正式发布流程；节点网络材料本身不是软件发布产物。

## 11. 验收，不只看 `active`

服务 UID 查询自己的状态：

```sh
sudo -u boreas /已安装版本路径/boreas node state \
  --socket /var/lib/boreas/state/node.sock
```

关注：

| 状态 | 含义 |
| --- | --- |
| `recovering` | 缺少新鲜、当前的身份或授权状态 |
| `waiting-route` | 授权可用，但尚无确认的业务路由 |
| `running` | 有真实 TUN、业务工作器和确认路由 |
| `stopping` | 正在关闭 |

同时检查：

```sh
systemctl status boreas.service --no-pager
journalctl -u boreas.service -n 100 --no-pager
ip -d link show boreas0
ip route get 对端VIP
ping -c 4 对端VIP
```

验收顺序应是：

1. 配置与材料验证通过；
2. TUN 属主、MTU 和路由正确；
3. 控制面获得新鲜状态；
4. Edge 接入租约可续期；
5. 节点状态为 `running`；
6. 双向 VIP 连通；
7. 对签名发布路径，再检查 active 版本和失败候选回滚。

**`config-check` 成功、端口在监听或 systemd 显示 active，都不能替代上述验收。**

## 12. 日常运维与故障定位

### 状态或租约到期

状态、接入租约、Core 成员资格和服务地址各有自己的有效期。一个对象续签不会自动延长其他对象。

- 状态失效时先走恢复，不要继续业务；
- Edge 接入需要续租，身份代次变化会触发新的授权边界；
- 成员资格或服务地址更新必须使用合法的新代次/序号；
- 不要用恢复旧状态目录的方式“解决”回滚或冲突。

### Core 故障

新电路必须重新验证成员资格、端点、接入代次和 E2E。旧 TCP 流、旧工作器队列和旧密文不会直接搬进新电路。应用仍负责自身重连与恢复。

### 常见现象

| 现象 | 优先检查 |
| --- | --- |
| `Core needs explicit ingress` | Core 没有配置监听器，或签名角色与配置不符 |
| `thin Edge cannot...` | Edge 写了邻居图、advertise 或不适当的监听声明 |
| `membership` / grant 相关错误 | Core 成员对象、身份代次或 CoreOperational 授权不匹配 |
| 一直 `recovering` | 状态快照、根 pin、策略、可信时间或恢复入口 |
| 一直 `waiting-route` | Core 身份/服务地址、Attachment、业务端口或路由授权 |
| TUN 附加失败 | 是否持久、属主是否为服务 UID、MTU/队列/UP 状态是否符合要求 |
| 安装器拒绝运行 | 是否已有双机部署、旧状态、同名账号或已有 systemd 单元 |
| 候选版本启动后回退 | 看实际节点状态、真实 TUN 和路由就绪，不只是二进制能否执行 |

## 13. 完成公开运维教程还缺什么？

要把本页升级为“一条命令都不能少的完整公开发行教程”，项目还应提供并验收：

1. 离线 `membership.signed` 签发与验证 CLI；
2. 初始 CoreOperational 授权、Core 成员和服务地址的可复现签发流程；
3. 正式发布的独立 `boreas-supervisor` 资产及可信来源；
4. 节点程序发布清单和双签名的生成/审核说明；
5. 单 Core 多 Edge、双监听、续租、吊销、Core 故障迁移与回滚的公开机验收；
6. 持久 TUN 与系统网络管理器集成的发行版示例。

这些内容不是文案问题。完成前，双机教程仍是公开安装器覆盖最完整的路径；v3 本页用于解释实际配置和部署边界，而不是暗示它已经具有同等的一键部署体验。
