# Boreas 文件

[简体中文](../README.zh-CN.md) · [繁體中文](../README.zh-TW.md) · [English](../README.en.md)

Boreas 使用加密虚拟 IP 网络连接不同网络中的 Linux 主机。Core 提供可连接的网络入口；Edge 连接 Core，并使用私有隧道地址通信。

```text
Edge 主机 ───────── 加密隧道 ───────── Core
```

## 功能

- 通过 Linux TUN 接口传送 IPv4 流量。
- 使用 Direct TCP 或 WebSocket Secure（WSS）连接 Core 和 Edge。
- 使用节点私有凭据、签名网络策略、静态地址许可和路由选择。
- 为主机间 IPv4 连接提供私有隧道地址。

Boreas v4 使用经过认证的网络授权和传输组件，通过版本化 TOML 配置描述 Core 与 Edge 节点。Core 配置监听器、网络信任、静态地址和路由策略；每台 Edge 配置 Core endpoint、节点凭据、签名地址许可和路由策略。

## 文档

- [项目介绍](../README.zh-CN.md)
- [配置契约](config-v4-contract.zh-CN.md)
- [配置参考](config/README.md)
- [Linux 双机部署](deployment/README.md)
- [安装指南](deployment/INSTALL.md)
- [Core 与多 Edge 拓扑](deployment/linux-core-mesh-topology.md)
- [身份与网络材料](enrollment/README.md)
- [升级](upgrade/README.md)
- [发布版本](releases/README.md)
- [协议文档](protocol/)
- [许可证](../LICENSE)

---

[繁体中文索引](README.zh-TW.md) · [English index](README.en.md)
