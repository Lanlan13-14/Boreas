# Boreas

<p align="center">
  <img src="docs/assets/boreas-logo.svg" alt="Boreas logo" width="128" height="128">
</p>

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · [English](README.en.md)

Boreas 通过加密虚拟 IP 网络连接不同网络中的 Linux 主机。Core 提供可连接的网络入口，Edge 连接 Core，并通过私有隧道地址与对端通信。

```text
Edge 主机 ───────── 加密隧道 ───────── Core
```

## 功能

- 通过 Linux TUN 接口传送 IPv4 流量。
- 使用 Direct TCP 或 WebSocket Secure（WSS）连接 Core 与 Edge。
- 使用节点私有凭据、签名网络策略、静态地址许可和路由选择。
- 为主机间 IPv4 通信提供私有隧道地址。

Boreas v4 使用版本化 TOML 配置描述 Core 和 Edge。Core 配置监听器、网络信任、静态地址与路由；每台 Edge 配置 Core endpoint、节点凭据、签名地址许可与路由。

## 文档

- [文档索引](docs/README.md)
- [配置契约](docs/config-v4-contract.zh-CN.md)
- [配置参考](docs/config/README.md)
- [Linux 双机部署](docs/deployment/README.md)
- [安装指南](docs/deployment/INSTALL.md)
- [身份与网络材料](docs/enrollment/README.md)
- [升级](docs/upgrade/README.md)
- [发布版本](docs/releases/README.md)
- [协议文档](docs/protocol/)
- [许可证](LICENSE)
