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

## 实测性能表现（v0.1.0-pre.11）

下面是 2026-12-02 在两台全新 **1 vCPU** Linode 实例（东京 Core / 新加坡 Edge）上对 `v0.1.0-pre.11`（`12934ff`）的实测结果。按 `pre10+` 源码契约，非 CDN 裸 `wss` 已被显式拒绝，本次测试 `direct` 与 `cdn-wss`（经 Cloudflare 回源，域名回源至 Core 443 端口）各测一次 **TUN TCPv4 GSO 关闭** 和一次 **开启**：

- **测试方法**：`ping` 每方向 4 包；`iperf3` 单 TCP 流每方向测试 5 秒，**每个配置每方向只测一次**（下表吞吐均为接收端数据）；CPU 为整个双向采样窗口的单核平均占用率。
- **GSO**：`boreas daemon serve/connect --tun-tcpv4-gso`，让 TUN 使用 `vnet_hdr` + TSO4 以减少 TUN 读系统调用。**默认关闭**，两端须同时开启，需要新建的真实 Linux TUN。下表 `GSO 关` 为默认行为，`GSO 开` 为显式开启。**官方 `boreas-run` 服务脚本目前没有提供该开关**，本次测试是在两端对 `boreas-run` 临时加了一行传参，测后恢复原始模板。

| 链路模式 | GSO | 平均延迟 (Core→Edge / Edge→Core) | Edge → Core 吞吐 | Core → Edge 吞吐 | Boreas 平均 CPU (Core / Edge) |
| --- | --- | --- | ---: | ---: | ---: |
| 公网直连基线（不走隧道） | — | 67.3 / 67.3 ms | 1067.9 Mbps | 1080.2 Mbps | — |
| **TCP 直连（`direct`）** | **关** | 67.4 / 67.4 ms | **394.6 Mbps** | **419.3 Mbps** | 29.0% / 52.5% |
| **TCP 直连（`direct`）** | **开** | 68.0 / 67.9 ms | **518.0 Mbps** | **335.1 Mbps** | 26.2% / 56.5% |
| **Cloudflare CDN/WSS（`cdn-wss`）\*** | **关** | 385.1 / 384.8 ms | **77.3 Mbps** | **84.3 Mbps** | 8.8% / 18.6% |
| **Cloudflare CDN/WSS（`cdn-wss`）\*** | **开** | 384.2 / 383.0 ms | **88.4 Mbps** | **81.8 Mbps** | 8.5% / 18.1% |

**这组数据说明什么：**

- **`direct` 延迟几乎无额外开销、单核吞吐约 `335–518 Mbps`**：相比公网直连基线仅增加 `< 1 ms`（GSO 关仅 `+0.1 ms` 级）；全程开启 `pq768` 后量子端到端加密，接收端吞吐约为同机公网基线的 `31%–49%`。
- **\*Cloudflare CDN 回源绕行故障说明**：正式采样窗口（13:29–13:35 UTC）期间，Edge 至 Cloudflare 边缘节点（`colo=SIN`）仅约 `1.5 ms`，但 Cloudflare 新加坡回源东京 Core 的骨干链路出现异常绕行，RTT 升至 `383–385 ms`，受高延迟单流 BDP 限制吞吐仅 `77–88 Mbps`（重传 `0`）。同机同配置在 13:16 UTC 未绕行窗口（Core → Edge RTT `70.6 ms`）下，单次 `cdn-wss`（GSO 关）实测接收端为 **416 Mbps**（Edge → Core，重传 `6955`）与 **325 Mbps**（Core → Edge，重传 `0`）。
- **GSO 的效果因方向而异，不是通用加速开关**：`direct` 开启后 Edge → Core 明显提升（`394.6 → 518.0 Mbps`，内层重传 `18686 → 0`），但 Core → Edge 从 `419.3` 降至 `335.1 Mbps`；CDN/WSS 在绕行期下两组差异在波动范围内（`77.3 → 88.4` / `84.3 → 81.8 Mbps`，重传均 `0`）。
- **已知边界**：每个配置每方向只有一次 5 秒单流样本，同一配置的重复波动未量化，同类机器上单次波动可达约 `±20%`，因此 `±15%` 以内的差异不应视为有效结论；各组按顺序执行、未做交替对照。加密加用户态 TUN 转发主要消耗 CPU（`direct` 下 Edge 平均占用单核 `52%–57%`，峰值可达 `80%–86%`）。实际表现会随机型、核数、运营商、CDN 路由与并发流数变化，不作为任何带宽保证。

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
