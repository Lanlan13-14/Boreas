# Boreas

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · [English](README.en.md)

Boreas 用加密隧道连接两台 Linux 主机，让它们获得一对内网 IP。连上以后，可以直接用这些 IP 访问对端的 SSH、Web 管理页或其他服务，而不必把这些服务单独暴露到公网。

```text
你的电脑 / 服务器（Edge）                 有公网地址的服务器（Core）
10.20.1.2 ───── 加密隧道 ─────> 公网 IP:8443 ───── 10.20.1.1
```

**第一次使用，直接看：[两台 Linux 主机互联教程](docs/deployment/README.md)。** 教程使用当前 `v0.1.0-pre.8`，从下载程序一直写到双向 `ping` 验证。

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
| `wss`（默认） | 首次部署；需要经过 CDN 或支持 WebSocket 的反向代理 | Core 配置 TLS 证书；私有 CA 的 Edge 需要 `outer-ca.pem` |
| `direct` | 两端直接 TCP 连接，不需要外层 TLS / WebSocket | Core 放行 TCP 端口；不能用 CDN |

两种方式都使用 Boreas 自己的认证与加密协议。**它不是 WireGuard，不兼容 WireGuard 客户端，也尚未经过独立安全审计。** 项目仍处于开发预览阶段，先在可重装、保留云控制台入口的机器上测试。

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
