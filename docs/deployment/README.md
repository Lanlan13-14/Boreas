# Boreas v4 双机部署与验证

本教程在两台 Linux 主机之间部署 Boreas v4：Core 提供加密入口、地址池与路由管理，Edge 连接 Core 并通过隧道地址通信。支持**静态地址指派**与**动态地址池租约**两种模式，业务流量通过 `[business]` 数据面承载。

```text
Edge（静态 10.20.1.20 或动态租约 10.20.50.x） ───── 加密隧道 ───── Core（VIP 10.20.1.1）
                                                                     direct://203.0.113.10:7443
```

## 1. 准备主机与二进制

两台主机都需要：

- Linux，已加载 TUN 模块且存在 `/dev/net/tun`（可用 `ls -l /dev/net/tun` 检查）；
- `iproute2`（提供 `ip` 命令，Boreas 用它在事务内安装地址与路由）；
- 与主机 CPU 架构匹配、编译时启用 `openssl-inner-tls` feature 的 `boreas` 二进制（动态签名、ML-DSA-65 与 PQ E2E 都需要它）。

```sh
sudo install -m 0755 boreas /usr/local/bin/boreas
boreas --version
sudo modprobe tun 2>/dev/null || true
ls -l /dev/net/tun
```

配置目录权限要求严格：

- 配置父目录使用 `0700`、属主为 root（或运行 Boreas 的有效用户）；
- 单个 TOML 文件必须是 `0600`（Edge 只接受单文件配置，不接受目录分片）；
- 路径各级不能是指向不受信位置的符号链接。

```sh
sudo install -d -m 0700 /etc/boreas
```

### 内置快速实验材料生成器（可选）

如果想先在实验环境中立刻跑通“动态租约 + 加密数据面”，且使用**启用 `openssl-inner-tls` 的 Linux 二进制**，可以直接生成一整套自洽材料：

```sh
# 默认使用历史实验室配置：net_id = 52...52、Core instance = "default"；
# 以下选项 --net-id / --core-id / --overlay-prefix / --static-address / --pool-range 可参数化网络（见下文）。
# 省略 <core-state-dir> 时，生成器自动把预置 Core 状态直接写到生产状态根
# /var/lib/boreas/v4/52525252525252525252525252525252/core/default，
# 并把整条目录链收紧为 0700（无需再手工推算路径或逐级 chmod）。
sudo boreas config provision-core /etc/boreas-lab --port 7443
```

旧两参数形式仍兼容：`boreas config provision-core <out-dir> <core-state-dir> [选项]`，但显式传入的 `<core-state-dir>` 必须恰等于上面的生产路径，否则明确报 `E_PROVISION_STATE_PATH_MISMATCH` 并打印期望路径（不会静默写到运行时不读的目录）。新增 `--force` 时允许覆盖已存在的 `core.toml`/`edge.toml` 与密钥文件；默认不覆盖。

生成结果：

- `/etc/boreas-lab/core.toml` 与 `/etc/boreas-lab/edge.toml`（权限 `0600`，目录 `0700`），`create_new` 写入（目录里已有同名文件时会报错，换个新目录即可）；
- 预置好的 Core checkpoint / 撤销日志状态文件位于 `/var/lib/boreas/v4/52525252525252525252525252525252/core/default`，owner 为执行命令的用户（用 `sudo` 即为 root，整条链 `0700`）；
- 本次实验的根私钥与 IdentityAuthority 私钥落盘在 `/etc/boreas-lab/root-keys/`（`network-root-mldsa65.pem`）与 `/etc/boreas-lab/ia-keys/`（`identity-authority-mldsa65.pem`），目录 `0700`、文件 `0600`。这是本实验网络的离线签发根，请离线保管；后续追加 Edge 时复用同一目录，不要每次换根；
- 配置已包含：默认 `[addressing].dynamic = true`、动态池 `10.20.50.0/26`（租约范围 `10.20.50.10`–`10.20.50.40`）、完整的动态 `[hop]` 材料、Edge `device-mldsa65-private`、以及启用的 `[business]`（UDP `51820`，含签名 `RouteGrant` 覆盖 `10.20.0.0/16`）；用 `--static` 时 Core 为 `dynamic = false` 且池为空，Core/Edge 都不带动态 `[hop]` 束，Edge 使用 `address = "10.20.3.7/32"` 与签名静态指派。`issue-dynamic-edge` 仅能用于动态 Core。
- 状态签名私钥在 `/etc/boreas-lab/status-keys/`（`status-signer-mldsa65.pem`，`0600`），用于[续期状态快照](#续期状态快照core-每-24-小时必须执行)；
- 不加 `--advertise` 时只监听 `127.0.0.1`，仅供单机试用。

跨主机部署时用 `--advertise` 写明 Edge 实际连接的地址，无需再手工修改 `core.toml` 和 `edge.toml`：

```sh
# Direct
sudo boreas config provision-core /etc/boreas-lab --advertise direct://203.0.113.10:7443
# WSS
sudo boreas config provision-core /etc/boreas-lab --advertise wss://vpn.example.com/tunnel \
  --certificate-chain fullchain.pem --private-key privkey.pem
```

该地址会写入签名的 Core 端点、`[[listen]]` 与之后签发的每台 Edge，Core 在所有网卡上监听同一端口。Core 位于 CDN 或端口转发之后、本机端口不同时，再加 `--port <本机端口>`。单 Core 部署事后手工改 `[[listen]]` 与 `endpoint` 仍可工作，但签名端点不会随之改变；多 Core 中继会核对签名端点，不能手工改。

> **实验材料边界**：不带任何复用选项时，`provision-core` 默认新生成随机根 + IdentityAuthority + 状态签发私钥（落盘到 `root-keys/`/`ia-keys/`/`status-keys/` 供后续 `issue-*-edge`/`renew-status` 复用），并使用历史实验室默认参数（`net_id = 52…52`、Core 槽位 1、`10.20.0.0/16`、bootstrap 地址 `10.20.3.7`、池 `10.20.50.10`–`10.20.50.40`）；`--net-id`/`--core-id`/`--overlay-prefix`/`--static-address`/`--pool-range` 可参数化生成的网络，`--static` 生成纯静态 Core，同根重建用 `--reuse-keys-from` 等复用选项（见下文）。全部材料默认 24 小时后失效，届时须重新生成并重新分发；用 `--validity-hours <N>`（最长 8784）延长，适合功能验证与联调。生产网络请用原生 v4 签发入口（`provision-core`/`provision-mesh`，或网络管理员向 v4 字段签发材料）；旧离线网络 CA 的 `boreas pki` 签发流程已于 P0-3 退役。

#### 可选参数与同根重建

`provision-core` 还接受以下原生选项（完整语法以 `boreas config --help` 为准）：

- `--net-id <32hex>`：网络 ID（32 位非零十六进制；默认历史实验室值 `5252…52`）。
- `--core-id <1..16>`：Core 槽位 ID，范围 1..16（默认 1）。
- `--overlay-prefix <A.B.C.D/16>`：overlay 网段，**必须是 RFC1918 的 `/16`**（默认 `10.20.0.0/16`）；选定的网段会被签入 policy 并绑定到新身份。
- `--static-address <ipv4>`：生成 Core 所指名的 bootstrap 样例 Edge 的固定地址（默认 `10.20.3.7`），须为 overlay 内可用地址且非 Core VIP；与 `issue-dynamic-edge --static-address`（给追加 Edge 签发）不同——这里只决定样例 Edge。
- `--pool-range <first>-<last>`：动态池首末地址（如 `10.20.50.10-10.20.50.40`，默认即此范围）；必须是同一 overlay `/24` 内递增的可用地址，且不得包含 Core VIP 或 bootstrap 静态地址。
- `--static`：生成纯静态 Core（`dynamic = false`、池为空）与匹配的静态样例 Edge，不带动态束与设备签名私钥；之后给静态 Core 追加静态 Edge 用 `issue-static-edge` + `admit-edge`（预留存储说明见下文）。
- `--reuse-keys-from <旧 provision 输出目录>`：同根重建时复用既有的 root + IdentityAuthority + 状态签发三套私钥（all-or-nothing：要么用 `--reuse-keys-from`，要么同时给出 `--root-keys-dir`/`--ia-keys-dir`/`--status-keys-dir`；写入前校验目录/文件非 symlink、`0600`、ML-DSA-65 与三把互不相同，旧 `core.toml` 存在时还校验三把公钥正是该 Core 根签 bundle 授权的；root pin 不变，状态目录里已有的 manifest checkpoint 绝不覆盖，故同根重建须指向新鲜的状态目录；复用同时保留 Core 的 TLS/operational 私钥（`core-hop` 的 SPKI 承诺不变），但因策略有效期重新签发，`network_policy_digest` 随之改变，存量 Edge 已下载的配置文件仍须用同一复用密钥重新下发后接入）。重建示例：

  ```sh
  sudo boreas config provision-core /etc/boreas-lab --reuse-keys-from /etc/boreas-lab
  ```
- 生成的 `edge.toml` 是**样例 bootstrap Edge 文档，不是 admission record**：只有该首台命名 Edge 由 Core 文档指名接入；其余 Edge 必须用 `issue-dynamic-edge`（动态 Core）或 `issue-static-edge`（动态/静态 Core 签静态 Edge，含静态预留存储）签发后经 `admit-edge` 登记（见下文），不能把样例文件当作登记记录。

#### 多 Core 拓扑（`provision-mesh`）

多台 Core 请用原生 `provision-mesh` 一次性签发（支持 2–16 台 Core 共用同一个 NetworkRoot + IdentityAuthority，状态私钥按核分别落盘；配置单文件上限为 1 MiB，16 台全互联也放得下）：

```sh
sudo boreas config provision-mesh /etc/boreas-mesh --state-base /var/lib/boreas \
  --core 1:203.0.113.11:19501 --core 2:203.0.113.12:19502
```

其中 `--state-base` 只能是运行时状态根 `/var/lib/boreas`，每个 `--core <id>:<host-ip>:<port>` 给出一台 Core 的 ID 与对外可达端点（签名端点 locator）。产物为 `<out>/core-<id>.toml`（及每台默认一台样例 `edge-<id>.toml`，`--no-edge` 可关），checkpoint 预置在 `/var/lib/boreas/v4/<net-hex>/core/core-<id>`，共享的 root/IA 离线私钥在 `<out>/root-keys/`、`<out>/ia-keys/`，每台 Core 的状态签发私钥在 `<out>/status-keys/core-<id>/`。续期某台 Core 的状态快照时，`renew-status` 的 `--signing-dir` 指向该核专属目录（`<out>/status-keys/core-<id>`）：

```sh
sudo boreas config renew-status /etc/boreas-mesh/core-1.toml --signing-dir /etc/boreas-mesh/status-keys/core-1
```

其余 mesh 选项（每核地址段 `--range`、中继授权 `--relay`、有效期、以及 `[limits]` 的 `--limits-sessions`/`--limits-streams-per-session`/`--limits-buffer-bytes`）见 `boreas config --help`；mesh 样例 Edge 同样只是 bootstrap 样例，不是 admission record，其余 Edge 仍须 `issue-dynamic-edge`/`issue-static-edge` + `admit-edge`。

### 续期状态快照（Core 每 24 小时必须执行）

Core 只在持有有效的签名状态快照时接受 Edge，协议规定一份快照最长 24 小时，与 `--validity-hours` 无关。到期前在 Core 主机上执行：

```sh
sudo boreas config renew-status /etc/boreas-lab/core.toml --signing-dir /etc/boreas-lab
```

命令签发并验证下一份快照，写入 Core 状态目录。运行中的 Core 几秒内自动采用，无需重启，也不影响在线 Edge。剩余不足 6 小时时 Core 每小时在日志中提醒一次；过期后 Core 保持运行但拒绝所有 Edge，续期后自动恢复。过期状态下启动 Core 会直接报错退出，续期后再启动即可。

`--signing-dir` 只需要 `status-keys/`：它只能签状态快照，可以留在 Core 主机上供定时任务使用；`root-keys/` 与 `ia-keys/` 仍应离线保管。建议用 systemd 定时执行：

```ini
# /etc/systemd/system/boreas-status.service
[Service]
Type=oneshot
ExecStart=/usr/local/bin/boreas config renew-status /etc/boreas-lab/core.toml --signing-dir /etc/boreas-lab

# /etc/systemd/system/boreas-status.timer
[Timer]
OnCalendar=*-*-* 00/8:00:00
Persistent=true

[Install]
WantedBy=timers.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now boreas-status.timer
```

旧版本生成的网络没有保存状态签名私钥，无法续期，须用新版本重新生成一次：先停止 Core，移走旧的 Core 状态目录，再执行 `provision-core`。

### 追加签发新的动态 Edge（不换根、不重启 Core）

已有一台按上一步生成的 Core 时，可用同一套离线根/IA 密钥再签发新的动态 Edge，无需换根、**Core 无需为纯动态 Edge 修改 `static` 列表，也无需重启 Core**（只要 Core 的 directory/fence/epoch 未变）：

```sh
# --signing-dir 可直接指向 provision-core 的输出目录（自动识别 root-keys/ 与 ia-keys/），
# 也可指向扁平放着 4 个 PEM 的目录，或用 --root-keys-dir/--ia-keys-dir 分别指定。
sudo boreas config issue-dynamic-edge /etc/boreas-lab/core.toml /etc/boreas-lab/edges \
  --signing-dir /etc/boreas-lab --device-id 17
# 可选：--validity-hours 24 --lease-ttl-seconds 300（仅当与 Core 一致时；默认即继承 Core 的 TTL，传不同值会报 E_ISSUE_TTL_MISMATCH） --udp-port 51820 --force

# 在 Core 主机上登记这台 Edge（Core 可保持运行）：
sudo boreas config admit-edge /etc/boreas-lab/core.toml /etc/boreas-lab/edges/edge-17.admission.toml
```

**必须执行 `admit-edge`**：Core 文档只指名一台 Edge，其余 Edge 要先登记才能接入。`edge-<device-id>.admission.toml` 只含公开的已签名对象、不含私钥；`admit-edge` 会完整验签后写入 Core 状态目录，运行中的 Core 会在该 Edge 下次连接时读取，无需重启。删除登记文件只会阻止新连接；吊销仍须使用签名撤销。

Edge 文件默认是**极简格式**：只有 `endpoint`、`[credential].private`、`[trust]`（静态地址另加一行 `address`），全部签名材料与设备私钥打包在 `bvc2:` 凭据里，因此整个文件都要按私钥保管。`--full-materials` 输出逐项展开的旧格式；已有的完整格式可用 `boreas config minimize-edge <edge.toml> <新文件>` 转换。不写 `--udp-port` 表示允许 overlay 成员间的全部 IPv4 流量。

对动态 Core 加 `--static-address 10.20.3.20` 可签发**静态地址** Edge（动态 Core 专用路径）：文件只多一行 `address`，同样需要 `admit-edge`。对静态 Core（或在动态 Core 上走预留存储路径）用 `issue-static-edge`。对静态 Core 则用 `boreas config issue-static-edge <core.toml> <out-dir> --static-address 10.20.3.20 --signing-dir <dir> --device-id <u16>`：地址与设备在 Core 状态根的预留存储中原子登记（不改 Core TOML），产物含 Edge 文档与 `edge-<id>.admission.toml`，装好记录后运行中 Core 会同时复验签名指派与预留记录。地址必须在 overlay 网段内，且不能与地址池、Core 或其他设备冲突。`[addressing].static` 只描述 Core 文档的命名 bootstrap Edge，并非全部静态 Edge 的放行名单；其余静态 Edge 不要写进去。同一设备换网络后会立即接管自己的地址，其他设备不能接管。

输出为 `<out-dir>/edge-<device-id>.toml`（文件 `0600`、目录 `0700`；已存在时默认报错，`--force` 才覆盖）。签发时会校验 signing 根公钥 pin 与 Core `[trust].root-pin` 完全一致、4 个私钥文件均为 `0600` 且非 symlink，并在进程内对生成文件跑真实 `load` + `Material::from_config` + `provision(now_us)` 验签，通过才写盘。生成的 Edge 顶层无 `address`，`RouteGrant` 的 `subject_node_id` 等于 `--device-id`。

跨机使用快速实验配置时，安全地把 `edge.toml` 复制到 Edge（其中含有该 Edge 的私钥）：

```sh
sudo install -m 0600 -o root -g root edge.toml /etc/boreas/edge.toml
```

然后直接跳到[第 4 节：校验、启动与连通性验证](#4-校验启动与连通性验证)。

---

## 2. Core 配置

在 Core 创建 `/etc/boreas/core.toml`，把 `<...>` 替换为同一网络离线签发的真实材料。

### 2.1 静态预留示例

```toml
version = 4
instance = "core-a"

[node]
role = "core"
private = "<core-private-credential>"
certificate = "<core-hop-certificate-pem>"
root-grant = "<signed-core-grant>"
revocation-grant = "<signed-revocation-grant>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64 位小写十六进制网络根指纹>"
policy = "<base64 签名策略 TBS>"

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"

[addressing]
dynamic = false
pool = []
static = ["10.20.1.20/32=edge-a"]

[routing]
accept-overlay = false
accept = []
advertise = []

[enrollment]
enabled = false

[limits]
sessions = 256
streams-per-session = 64
buffer-bytes = 33554432
```

### 2.2 开启动态地址池

把上面的 `[addressing]` 改为：

```toml
[addressing]
dynamic = true
pool = ["10.20.50.0/26"]
static = ["10.20.1.20/32=edge-a"]
```

动态模式下 Core 的 `[hop]` 除了常规 named-hop 材料（`roots`、`identity-ca`、`policy-*`、`core-id`、`core-generation`、`core-hop*`、`access*`、`edge-device-id`、`edge-identity-generation`、`operational-*`、`revocation-*` 及 Core 控制证据等）外，还必须包含完整 **21 键动态材料束**（地址目录 `directory` 及双签、allocator `fence` 及双签、`device-identity`、`issuer-authorization` 及双签、`allocator-epoch`、5 个租约时长秒数、`issuer-epoch`、`directory-head-sequence/hash`、`fence-head-sequence/digest`）。

`[hop]` 和 `[core.control]` 键白名单按角色区分，具体字段、编码与互斥关系见[v4 配置参考](../config/README.md)与[身份与网络材料](../enrollment/README.md)。`[[listen]].address` 是 Core 本机绑定的 socket，`advertise` 是 Edge 实际拨号使用的可达 locator。

### 2.3 启用 `[business]` 数据面

在 Core 和 Edge 的配置文件末尾都加上相同的业务段（端口按你的业务调整；注意ACL 按服务端口放行（允许客户端随机源端口访问已授权服务端口，回程按已放行流四元组精确匹配））：

```toml
[business]
enabled = true
allowed-udp-ports = [51820]
allowed-tcp-ports = []
renew-before-seconds = 8
route-grant = "<base64 RouteGrant envelope>"
route-grant-authorization = "<base64 root authorization candidate>"
route-grant-mldsa65 = "<lowercase hex root-auth ML-DSA-65 signature>"
```

`route-grant*` 四键是可选的签名路由授权组；使用时四键必须齐全，由 RouteAuthority 离线签发。

---

## 3. Edge 配置

### 3.1 静态地址 Edge

在 Edge 创建 `/etc/boreas/edge.toml`：

```toml
version = 4
instance = "edge-a"
endpoint = "direct://203.0.113.10:7443"
address = "10.20.1.20/32"

[credential]
private = "<edge-private-credential>"
certificate = "<edge-certificate-pem>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64 位小写十六进制网络根指纹>"
policy = "<base64 签名策略 TBS>"

[hop]
roots = "<base64 roots bundle>"
identity-ca = "<identity CA certificate PEM>"
policy-mldsa65 = "<小写 hex 签名>"
core-id = 1
core-generation = 1
core-hop = "<base64 core-hop TBS>"
core-hop-mldsa65 = "<小写 hex 签名>"
access = "<base64 initial-access TBS>"
access-mldsa65 = "<小写 hex 签名>"
edge-device-id = 2
edge-identity-generation = 1
core-operational = "<base64 Core operational grant>"
operational-mldsa65 = "<小写 hex 签名>"
edge-hop = "<base64 edge-hop TBS>"
edge-hop-mldsa65 = "<小写 hex 签名>"
static-assignment = "<base64 static assignment TBS>"
static-assignment-mldsa65 = "<小写 hex 签名>"

[routing]
accept-overlay = false
accept = []
advertise = []

[business]
enabled = true
allowed-udp-ports = [51820]
allowed-tcp-ports = []
renew-before-seconds = 8
route-grant = "<base64 RouteGrant envelope>"
route-grant-authorization = "<base64 root authorization candidate>"
route-grant-mldsa65 = "<lowercase hex signature>"
```

`[addressing].static`（Core 侧）只含 provision 时指名的首个命名 Edge 的一条 bootstrap 记录（`"10.20.1.20/32=edge-a"`，`=` 后是小写 device 标识字符串如 `edge-a`，与 `[hop].edge-device-id` 的数字 ID 是两个不同字段）；它不是实际静态 Edge 的 allowlist，其余静态 Edge 不写在这里。实际静态 Edge 的地址由该 Edge 的签名 `static-assignment` 决定，并经 `admit-edge` 的 admission record 接入（Core 对记录重验签后才认）；Core 文档指名的那台 Edge，其顶层 `address` 还必须与这条 bootstrap 记录一致。

### 3.2 动态租约 Edge

动态 Edge 与静态 Edge 的差异：

- **省略**顶层 `address`，**不写** `[hop]` 里的 `static-assignment` / `static-assignment-mldsa65`；
- `[hop]` 写入完整 21 键动态材料束（绑定同一网络、目标 Core、Edge `device_id` 与代际）；
- `[credential]` 增加两个用于动态租约 ACK 持有证明的私钥（PKCS#8 PEM，公钥须与 `device-identity` 一致）：

```toml
[credential]
private = "<edge-hop-private-credential>"
certificate = "<edge-certificate-pem>"
device-mldsa65-private = "<device-mldsa65-pkcs8-pem>"
```

启动后 Core 的进程级地址池 owner 从签名地址目录的池中分配租约，Edge 验证租约与使用许可、用设备私钥签 `SignedAck`、把 Active 客户端状态持久化到本地 `DurableStore`，随后安装 TUN 地址和已授权路由，并在运行期间按 `renew-before-seconds` 自动续租。

标准离线部署保持 `[enrollment].enabled = false`（预签发材料入网）。

---

## 4. 校验、启动与连通性验证

### 4.1 结构校验与启动前检查

`root-pin`、策略签名、凭据、地址材料必须属于同一个网络。`boreas config check` 只做**结构校验**（不验签、不启动节点），签名与授权在 `boreas <path>` 启动时验算。

```sh
sudo boreas config check /etc/boreas/core.toml
sudo boreas config check /etc/boreas/edge.toml
sudo boreas config show /etc/boreas/core.toml --redacted
```

> `check` 输出的 JSON 可能带有 `config_hash`（敏感等值指纹），不要粘贴到公开工单或公网日志；本地记录通过/失败与错误码即可。

启动前确认：

1. Core 防火墙/安全组放行 listener TCP 端口（示例 `7443`）；
2. Edge 能访问 Core 的 `advertise` 地址（`nc -vz 203.0.113.10 7443` 或 `curl -v` 测 TCP）；
3. 两台机器系统时间准确（NTP 同步），因为签名有效期和租约窗口按可信 UTC 检查；
4. `/dev/net/tun` 可读写，`ip` 命令可用。

### 4.2 启动节点

先启动 Core，再启动 Edge（调试时可先前台运行看日志）：

```sh
# Core 主机（用快速实验配置时路径为 /etc/boreas-lab/core.toml）
sudo boreas /etc/boreas/core.toml

# Edge 主机（另开终端；快速实验配置路径为 /etc/boreas/edge.toml）
sudo boreas /etc/boreas/edge.toml
```

在 Edge 上检查隧道接口与租约地址是否已安装（生产默认接口名形如 `boreas0`，不是 `tun0`）：

```sh
ip -4 -o address show scope global
ip -4 route show 10.20.0.0/16
```

你会看到 Core 的 overlay VIP（默认策略下 Core ID 1 为 `10.20.1.1`）和 Edge 的地址（静态示例 `10.20.1.20`，动态示例为 `10.20.50.10`–`10.20.50.40` 之一），以及指向对应 `boreas*` 接口的 overlay 路由。

### 4.3 验证加密 UDP 业务与 ACL

下面的验证方式与仓库 CI 的真实双网络命名空间内核 TUN E2E 一致。把 `<edge-lease-ip>` 换成你在 Edge 上看到的隧道 IPv4：

在 **Core** 主机启动 UDP echo 服务（绑定 Core overlay VIP `10.20.1.1:51820`）：

```sh
python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.20.1.1", 51820))
print("echo listening on 10.20.1.1:51820", flush=True)
while True:
    data, addr = s.recvfrom(2048)
    s.sendto(b"ECHO:" + data, addr)
PY
```

在 **Edge** 主机用**绑定到租约 IP 与已授权端口**的 socket 发包（例如 `51820`）：

```sh
EDGE_IP=<edge-lease-ip> python3 - <<'PY'
import os, socket
edge_ip = os.environ["EDGE_IP"]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((edge_ip, 51820))
s.settimeout(8)
ok = 0
for i in range(5):
    s.sendto(f"ping-{i}".encode(), ("10.20.1.1", 51820))
    data, _ = s.recvfrom(2048)
    if data.startswith(b"ECHO:"):
        ok += 1
print(f"ECHO_OK={ok}/5")
PY
```

收到 `ECHO_OK=5/5` 说明：Outer 传输 → 命名内层 TLS → HELLO/ATTACH →（动态时 ADDRESS 分配与签名 ACK）→ TUN 安装与路由 → PQ E2E 加密 BUSINESS 通道 → ACL 检查 的整条链路已打通。

你也可以在 Edge 上发一个**未授权端口**的包（例如 `9999`）确认它不会收到 echo 回包（ACL 丢包）。

---

## 5. systemd 常驻

两台主机分别创建 `/etc/systemd/system/boreas.service`，只改 `ExecStart` 的配置路径：

```ini
[Unit]
Description=Boreas v4
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/boreas /etc/boreas/core.toml
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

Edge 上将 `ExecStart` 改为 `/usr/local/bin/boreas /etc/boreas/edge.toml`（使用快速实验 Core 配置则为 `/etc/boreas-lab/core.toml`）。

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now boreas
sudo systemctl status boreas
journalctl -u boreas -f
```

注意：

- 服务以 root 运行时，状态根在 `/var/lib/boreas/v4/<network-hex>/<core|edge>/<instance>`（`0700`），动态租约客户端状态与地址池租约状态会持久化在其中；
- 不要给生产 systemd unit 设置 `BOREAS_BUSINESS_TEST_DURATION_SECS` —— 它是测试用来让 BUSINESS 循环定时退出的专用变量；
- 修改配置或证书后执行 `sudo systemctl restart boreas`。

## 6. WSS 模式

Core listener 设 `transport = "wss"`，本机 `address` 绑定 TLS 端口，对外 `advertise` 写 `wss://域名/路径` 并填入 PEM `certificate-chain` / `private-key`；Edge `endpoint` 路径与 `advertise` 路径完全一致即可（例如 `wss://vpn.example.com/tunnel`）。

- `fallback-page = true` 让浏览器访问域名时看到内置页面（方便确认 443 端口与证书正常）；隧道本身仍走 WebSocket 升级路径；
- `random-path` 只在 WSS 上接受 `false`（或不写），`true` 与 Direct 上的该键都会被结构校验拒绝。

完整 DNS、TLS 证书与 WSS 验收步骤见[WSS 双机教程](wss.md)。

## 7. 常见问题排查

- **配置目录或文件权限报错：** 确认配置目录 `0700`、文件 `0600`、属主为运行用户（通常 root），Edge 使用单文件路径而非目录。
- **`check` 报未知字段或键组合错误：** 按 JSON 中的 `code` 与 `path` 修改；动态束 21 键必须全写或全不写；`route-grant*` 四键必须成组；静态 Edge 不要写动态束或 `device-*-private`。
- **`check` 通过但启动报材料/签名错误：** `check` 不验签。检查 `<...>` 是否都已替换为真实材料、PEM 是否为内容而非文件路径、base64 是否带标准 padding、hex 是否小写、`root-pin` 是否 64 位小写 hex、系统时钟是否在有效期内。
- **动态分配失败：** 核对 Core `[addressing].dynamic = true` 且 `pool` 非空、Core 与动态 Edge 的动态束来自同一 directory/fence/epoch、Edge 两个 device 私钥与 `device-identity` 公钥匹配。
- **Core 报 `signed status snapshot has expired`：** 执行 [`renew-status`](#续期状态快照core-每-24-小时必须执行) 后再启动。
- **Edge 一直重连：** 连接中断、CDN 或 Core 不可用时 Edge 不退出，日志中的 `connection lost`、`connection failed` 行给出具体错误和下次重试时间。证书、签名或吊销类错误不会重试。
- **`attachment is not valid yet`：** Edge 时钟比 Core 慢 60 秒以上，同步时间后自动恢复。
- **`the server certificate is not trusted`：** Edge 使用系统 CA（Debian/Ubuntu 需安装 `ca-certificates`）；自签 CA 用环境变量 `SSL_CERT_FILE` 指定。
- **Edge 连接超时或 WSS 失败：** 核对 `advertise` 与 `endpoint` 的 IP/域名、端口与路径一致，防火墙放行 TCP 端口；WSS 另查证书 SAN 是否覆盖域名、完整证书链是否正确。
- **隧道已建立但业务测试无回包：** 确认两端 `business.enabled = true`；确认目标端口在 `allowed-udp-ports` 列表内（源端口可为随机端口，ACL 会自动放行对应回程四元组；端口 0 与未授权目的端口会被拒绝）；`ip -4 addr` 与 `ip -4 route` 确认隧道接口有对应地址和 `10.20.0.0/16` 路由。
- **找不到 TUN 或 `ip` 报错：** `sudo modprobe tun`，确认 `/dev/net/tun` 存在且可写，安装 `iproute2`。

多 Edge 与多 Core 拓扑见 [Core 拓扑教程](linux-core-mesh-topology.md)。

---

## 在线邀请入网与本地撤销（Next P2–P4）

Boreas 支持“一个 TOML + `boreas <toml>` 启动”之外的**在线一次性邀请链接入网**与**管理员即时撤销**：

1. **创建邀请链接**（在持有 `provision-core` 签发目录或离线 `root-keys`/`ia-keys` 的机器上）：
   ```sh
   sudo boreas invite create /etc/boreas/core.toml --max-uses 1 --ttl-hours 24
   ```
   命令输出一条 `boreas-enroll://v1?...#...` 链接。秘密只编码在 `#` fragment 中，不会进入 HTTP 请求路径或代理日志。

   签名密钥默认取自 `<core.toml 目录>`（`provision-core` 落盘的 `root-keys/` 与 `ia-keys/`）。静态邀请：`boreas invite create <core.toml> --mode static --address <ipv4/32>`——`--mode static` 在纯静态 Core（`provision-core --static`）与动态 Core 上均可签发指定地址的 Edge；`--mode dynamic`（默认）需要动态 Core 的地址池，纯静态 Core 上会被拒绝（提示改用 `--mode static --address ...`）。

2. **新 Edge 一键入网**：
   ```sh
   boreas enroll 'boreas-enroll://...' --output ./edge.toml
   在线入网得到的 Edge 由签发它的 Core **自动登记准入**（`admit-edge` 等价动作；静态邀请另写入静态地址预留），无需再单独跑 `admit-edge`；随后运行 `boreas edge.toml`（或 `boreas enroll ... --start`）即可。`enroll` 会把产物与邀请链接里的根钉（链接参数 `pin`）和网络 ID（`net`）比对，不一致直接拒绝、不会写出文件。
   ```
   客户端在本地生成 ML-DSA-65 密钥对并做 PoP 签名，通过加密邀请通道向 Core 提交；服务端原子核销次数（持久化写前日志，断电重启不会重复扣减次数；若首次响应丢失，客户端用同一 `transaction_id` 重试即可取回第一次的签发产物，绝不重签）。客户端收到 TOML 后**用本地私钥真实运行 `Material::provision` 验签**后才写出文件。加 `--start` 参数可在写出后直接启动。

3. **邀请列表与撤销**：
   - `boreas invite list <core.toml>` 查看本机邀请及核销/吊销状态；
   - `boreas invite revoke <core.toml> --id <invite-id>` 吊销一条尚未用完的邀请；
   - `boreas revoke <core.toml> --device-id <id> --kind <access|identity>` 持久封禁指定设备（Core 每 100ms 检查本地封禁表，立即终止其在线会话并拒绝后续自动重连）；
   - `boreas revoke status --core <core.toml> --event-id <hex>` 查询本机当前生效的封禁列表。

4. **旧配置迁移审核（只读，绝不修改原文件）**：
   - `boreas migrate inspect <旧配置文件或目录>` 列出哪些项可保留、哪些必须离线重签（输出自动脱敏私钥）；
   - `boreas migrate plan <源> --out-dir <目录>` 只输出审核用的 `core.draft.toml`、`edge.draft.toml` 与 `MIGRATION-REVIEW.md`（带“草稿未激活”标记，绝不覆盖已有草稿）；**草稿不可直接运行**，须按审核清单离线重签材料、用原生 `provision-core`/`provision-mesh`（或管理员签发）生成正式 v4 配置后才能启动，草稿本身不是可运行配置。

> 邀请会话使用首字节 `0x42` 的 PSK 认证加密通道（AES-256-GCM + HKDF）。`direct://` 邀请与普通 TLS ClientHello（首字节 `0x16`）共享同一 TCP 监听端口；`wss://` 邀请在完成标准外层 TLS 与 WebSocket Upgrade 后（同样走正常配置的隧道路径，可直接经过 CDN 回源），在 WebSocket 数据帧里传输加密邀请流（首字节同为 `0x42`，而普通隧道首字节为内层 TLS 的 `0x16`），**同样无需额外开放端口**。若使用私有 CA 签发的 WSS 证书，可设环境变量 `BOREAS_ENROLL_CA_FILE=/path/to/ca.pem` 指定信任的根证书。
>
> **旧运行时命令已退役**：`boreas node`、`boreas daemon`、`boreas ctl`、`boreas config-save-candidate`、`boreas pki v3-prepare` 和旧离线 PKI 子命令（`init-ca`、`sign-policy`、`issue-node`、`sign-status`、`verify-bundle`、`core-request`、`core-authorize`、`core-sign-lsa`、`stage-pool-migration`、`verify-pool-migration`）已退役（返回退出码 `2` 并提示使用 `boreas <v4-config>` 或 `boreas migrate inspect`）。离线只读检查 `config-check`、`boreas pki verify-policy` 与旧配置迁移审核 `migrate inspect` / `migrate plan` 保持可用。
