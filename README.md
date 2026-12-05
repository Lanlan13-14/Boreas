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

**第一次使用，直接看：[两台 Linux 主机互联教程](docs/deployment/README.md)。** 教程使用当前 `v0.1.0-pre.9`，从下载程序一直写到双向 `ping` 验证。需要统一 Core/Thin Edge、多目的地、签名目录和运行时恢复，另见 [Node v3 部署指南](docs/deployment/NODE_V3.zh-CN.md)；它是独立运行路径，不是双机教程的参数扩展。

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

## 实测性能表现（v0.1.0-pre.13）

2026-12-05，我们在两台 Linode 新加坡 **2C4G 共享型实例（Shared CPU）**上测试了 `v0.1.0-pre.13`（`664af7405556`）。Core 和 Edge 都在新加坡，使用 Debian 13.8、Linux 6.12 和 iperf3 3.18；全程开启 `pq768` 端到端加密。测试涵盖 TCP 直连、经过 Cloudflare 的 CDN/WSS，以及不经过 CDN 的 WSS 诊断连接，每种连接分别测试 GSO 关闭和开启。

每个方向使用一条 TCP 流测试 5 秒，表中为接收端吞吐和双向平均延迟。Boreas CPU 是进程平均占用，100% 表示占满一个核心。

| 连接方式 | GSO | 平均延迟 (Core→Edge / Edge→Core) | Edge → Core | Core → Edge | Boreas 平均 CPU (Core / Edge) |
| --- | --- | --- | ---: | ---: | ---: |
| 公网直连（不经过隧道） | — | 0.4 / 0.5 ms | 4828 Mbps | 3968 Mbps | — |
| **TCP 直连（`direct`）** | 关 | 0.7 / 0.9 ms | **700 Mbps** | **616 Mbps** | 58.4% / 67.2% |
| **TCP 直连（`direct`）** | 开 | 1.4 / 0.9 ms | **670 Mbps** | **546 Mbps** | 55.6% / 64.5% |
| 不经 CDN 的 WSS¹ | 关 | 0.9 / 0.7 ms | 523 Mbps | 468 Mbps | 62.0% / 67.8% |
| 不经 CDN 的 WSS¹ | 开 | 0.9 / 1.0 ms | 526 Mbps | 459 Mbps | 59.8% / 67.8% |
| **Cloudflare CDN/WSS（`cdn-wss`）** | 关 | 3.5 / 4.0 ms | **534 Mbps** | **467 Mbps** | 60.4% / 70.8% |
| **Cloudflare CDN/WSS（`cdn-wss`）** | 开 | 6.5 / 5.3 ms | **587 Mbps** | **420 Mbps** | 50.5% / 65.2% |

**怎么看这组结果：**

- **TCP 直连的单流吞吐约为 546–700 Mbps。** 同地域两台机器的公网往返延迟不到 1 ms，隧道延迟也大致保持在这个水平。
- **经过 Cloudflare 后，单流吞吐约为 420–587 Mbps。** 本次连接落在 `colo=SIN`，隧道平均延迟约为 3.5–6.5 ms。
- **所有隧道测试的双向 ping 均为 4/4，内层 iperf3 连接没有重传。** 公网基线 Edge → Core / Core → Edge 的重传数为 127108 / 21630。
- **开启 GSO 不代表更快。** 这轮测试里，Direct 两个方向都低了一些；CDN/WSS 则是 Edge → Core 上升、Core → Edge 下降。每种配置只测了一次，结果更适合用来了解这台实例上的表现，而不是给不同配置下定论。
- 这是两台共享型实例上的单流测试。不同地区、CPU 和网络线路会影响结果；实际多流吞吐还会受到并发数和 CDN 路由影响。

¹ 不经过 CDN 的 WSS 是为观察传输开销增加的诊断连接：使用 `cdn-wss` 直拨 Core 的 443 端口，并用私有 CA 验证源站证书。常规非 CDN 部署请使用 `direct`；`wss` 不是可单独选择的传输参数。

GSO 可通过 `BOREAS_TUN_TCPV4_GSO=1` 开启，两端需要保持一致。本次没有修改 `boreas-run` 或 systemd 服务模板。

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
