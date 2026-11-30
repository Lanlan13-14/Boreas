<p align="center">
  <img src="docs/assets/boreas-logo.svg" alt="Boreas Logo" width="88" height="88">
</p>

<h1 align="center">Boreas</h1>

<p align="center">
  <a href="README.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.en.md">English</a>
</p>

Boreas 用加密隧道连接两台 Linux 主机，让它们获得一对内网 IP。连上以后，可以直接用这些 IP 访问对端的 SSH、Web 管理页或其他服务，而不必把这些服务单独暴露到公网。

```text
你的电脑 / 服务器（Edge）                 有公网地址的服务器（Core）
10.20.1.2 ───── 加密隧道 ─────> 公网 IP:8443 ───── 10.20.1.1
```

**第一次使用，直接看：[两台 Linux 主机互联教程](docs/deployment/README.md)。** 教程使用当前 `v0.1.0-pre.9`，从下载程序一直写到双向 `ping` 验证。

## 你需要准备什么

- 两台 **x86-64 Linux** 主机，可以使用 `sudo` 或 root；
- Core 有一个 Edge 能访问的公网 IP，并能开放一个 TCP 端口（示例用 `8443`）；
- 两台机器有 `/dev/net/tun`，系统时间正确；
- 安装时使用 **systemd**；不需要购买域名，也不需要自己编译 Rust。

只想让两台机器互通的话，用上面的教程即可。多 Core、私有 DNS、离线双签发布都是可选功能，不是首次部署的前置步骤。

## 装好后能做什么

```sh
# 在 Edge 上访问 Core 的 SSH（用户和端口按实际情况替换）
ssh root@10.20.1.1

# 在 Core 上反向测试 Edge
ping 10.20.1.2
```

默认只连接两台机器的隧道 IP，**不会接管整台机器的上网流量**，不会修改默认路由，也不会修改系统 DNS。Core 的公网接入端口仍需放行；业务服务可以只监听隧道 IP。

## 两种连接方式

| 方式 | 什么时候用 | 需要什么 |
| --- | --- | --- |
| `direct`（pre10 源码默认） | 不经过 CDN 的直接 TCP 连接 | Core 放行 TCP 端口；绝不使用外层 TLS / WebSocket |
| `cdn-wss`（显式选择） | 仅 CDN 接入/回源 Endpoint | Core 源站 TLS 证书；Edge 校验证书域名，私有 CA 须加 `outer-ca.pem` |

pre10 源码会拒绝含义不明的旧 `wss` 参数。下方 pre9 表格是历史数据：其中“直连 WSS”不属于 pre10 允许的部署方式；原 pre9 二进制仍须按对应版本的契约使用，不要将新源码参数直接套入旧程序。WS 重定向的 URL、SNI、Host 与最终 socket 行为见[明确契约](docs/engineering/ws-redirects.md)。

两种方式都使用 Boreas 自己的认证与加密协议。**它不是 WireGuard，不兼容 WireGuard 客户端，也尚未经过独立安全审计。** 项目仍处于开发预览阶段，先在可重装、保留云控制台入口的机器上测试。

## 实测性能表现（v0.1.0-pre.9）

下面是 2026-11-29 在两台全新 **1 vCPU** Linode 实例上对 `v0.1.0-pre.9`（`99e23b1`）的实测结果，让你可以直观评估实际开销与带宽上限。三种传输模式各测了一次 **TUN TCPv4 GSO 关闭** 和一次 **开启**：

- **测试方法**：`ping` 每方向 4 包；`iperf3` 单 TCP 流每方向测试 5 秒，**每个配置每方向只测一次**（下表吞吐均为接收端数据）；CPU 为整个双向采样期间的单核平均占用率。
- **GSO**：`boreas daemon serve/connect --tun-tcpv4-gso`，让 TUN 使用 `vnet_hdr` + TSO4 以减少 TUN 读系统调用。**默认关闭**，两端须同时开启，需要新建的真实 Linux TUN。下表 `GSO 关` 为默认行为，`GSO 开` 为显式开启。**官方 `boreas-run` 服务脚本目前没有提供该开关**，本次测试是在两端对 `boreas-run` 临时加了一行传参。

| 链路模式 | GSO | 平均延迟 (Core→Edge / Edge→Core) | Edge → Core 吞吐 | Core → Edge 吞吐 | Boreas 平均 CPU (Core / Edge) |
| --- | --- | --- | ---: | ---: | ---: |
| 公网直连基线（不走隧道） | — | 67.9 / 67.9 ms | 1051.7 Mbps | 1082.3 Mbps | — |
| **TCP 直连（`direct`）** | **关** | 66.9 / 67.0 ms | **406.3 Mbps** | **343.9 Mbps** | 48.9% / 42.8% |
| **TCP 直连（`direct`）** | **开** | 67.1 / 67.1 ms | **477.4 Mbps** | **530.3 Mbps** | 44.8% / 49.8% |
| **直连 WSS（`wss`）** | **关** | 68.2 / 68.0 ms | **375.5 Mbps** | **443.2 Mbps** | 51.9% / 62.9% |
| **直连 WSS（`wss`）** | **开** | 66.8 / 66.8 ms | **372.1 Mbps** | **339.7 Mbps** | 59.3% / 56.7% |
| **Cloudflare CDN/WSS（`wss`）** | **关** | 78.1 / 78.9 ms | **366.5 Mbps** | **430.7 Mbps** | 50.7% / 66.6% |
| **Cloudflare CDN/WSS（`wss`）** | **开** | 77.4 / 78.2 ms | **409.2 Mbps** | **437.8 Mbps** | 52.4% / 60.6% |

**这组数据说明什么：**

- **延迟增加很小**：直连 WSS 和 `direct` 相比公网直连基本没有额外 RTT；经过 Cloudflare CDN 回源时，多约 `10–11 ms` 中转延迟。
- **单核机器吞吐约 `340–530 Mbps`**：全程开启 `pq768` 后量子端到端加密，六组配置的接收端吞吐约为同机公网基线的 `31%–49%`。
- **GSO 的效果因模式而异，不是通用加速开关**：`direct` 开启后两方向都明显提升（`406.3 → 477.4`、`343.9 → 530.3 Mbps`）；直连 WSS 开启后 `Core → Edge` 反而下降（`443.2 → 339.7 Mbps`）；CDN/WSS 基本持平（`+11.7%` / `+1.7%`）。开启 GSO 后 iperf 内层 TCP 重传均为 0（关闭时 `Core → Edge` 为 `10920–14786`），但这不等于吞吐更高。
- **CDN/WSS 空闲断线问题已修复**：`pre9` 新增 `--ws-keepalive-seconds`（默认 `BOREAS_WS_KEEPALIVE_SECONDS=125`）。实测 CDN/WSS 空闲 **175 秒**（超过此前约 127 秒的代理空闲断线点）后两端仍保持 `daemon_connected=true`、日志无 `UnexpectedEof`，双向 `ping` 正常。
- **已知边界**：每个配置每方向只有一次 5 秒单流样本，同一配置的重复波动未量化，同类机器上单次波动可达约 `±20%`，因此 `±15%` 以内的差异不应视为有效结论；六组按顺序执行、未做交替对照。加密加用户态 TUN 转发主要消耗 CPU，Boreas 进程平均占用单核 `43%–67%`，峰值接近跑满。实际表现会随机型、核数、运营商、CDN 路由与并发流数变化，不作为任何带宽保证。

## 常用命令

```sh
# 查看运行状态；这不是只看 systemd 是否显示 active
sudo boreas ctl status --socket /opt/boreas/state/control.sock

# 查看日志
sudo journalctl -u boreas.service -n 100 --no-pager

# 重启 / 停止
sudo systemctl restart boreas.service
sudo systemctl stop boreas.service
```

`boreas doctor` 查看二进制支持的功能，`boreas config-check <配置文件>` 检查配置格式。检查通过不代表对端已经连通；最终以状态输出和双向 `ping` 为准。

## 继续阅读

- [首次部署：两台 Linux 主机互联](docs/deployment/README.md)
- [安装脚本和 `boreas.env` 参数说明](docs/deployment/ONE_CLICK.md)
- [多 Core 拓扑](docs/deployment/linux-core-mesh-topology.md)
- [配置字段参考](docs/config/README.md)
- [离线双签发布与非特权服务](docs/deployment/VERIFIED-SERVICE.md)

许可证：[GPL-3.0-only](LICENSE)。
