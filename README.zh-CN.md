# Boreas

<p align="center">
  <img src="docs/assets/boreas-logo.svg" alt="Boreas logo" width="128" height="128">
</p>

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · [English](README.en.md)

Boreas 通过加密虚拟 IP 网络连接不同网络中的 Linux 主机。Core 提供可连接的网络入口与地址、路由管理；Edge 连接 Core，并使用私有隧道地址与对端通信。

```text
Edge 主机 ───────── 加密隧道 ───────── Core
```

## 功能

- 通过 Linux TUN 接口传送 IPv4 流量，支持 Direct TCP 与 WebSocket Secure（WSS）传输。
- 支持静态地址指派，也支持 Core 进程级地址池 owner 统一管理的动态租约分配、签名确认、持久化、自动续租与释放。
- 在 `[business]` 中启用加密业务数据面：E2E 加密承载 IPv4 UDP/TCP 流量，按端口 ACL 放行，并按签名 `RouteGrant` 安装和管理 overlay 路由。
- 使用节点私有凭据、Ed25519 + ML-DSA-65 双签名网络策略与身份材料，支持 WSS 域名、证书、HTTP 重定向和内置浏览器回落页。

Boreas v4 使用版本化 TOML 配置描述 Core 和 Edge。Core 配置监听器、网络信任、静态预留或动态地址池、路由策略与 `[core.control]` 控制材料；每台 Edge 配置 Core `endpoint`、节点凭据、静态 `address` 或动态地址材料，以及 `[business]` 和 `[routing]`。

## 快速入口

- [Linux 双机部署与验证教程](docs/deployment/README.md)：从材料准备、Core/Edge 配置到启动、隧道地址和 UDP/TCP 连通性验证。
- [v4 配置参考](docs/config/README.md)：全部字段、动态地址材料、`[business]` ACL、`RouteGrant` 与 `[routing]` 说明。
- [Core 与多 Edge / 多 Core 拓扑](docs/deployment/linux-core-mesh-topology.md)

## 文档

- [文档索引](docs/README.md)
- [功能与模块使用指南](docs/guide.md)
- [配置契约](docs/config-v4-contract.zh-CN.md)
- [配置参考](docs/config/README.md)
- [Linux 双机部署](docs/deployment/README.md)
- [安装指南](docs/deployment/INSTALL.md)
- [身份与网络材料](docs/enrollment/README.md)
- [升级](docs/upgrade/README.md)
- [发布版本](docs/releases/README.md)
- [协议文档](docs/protocol/)
- [工程实现待办清单（开发团队）](docs/engineering/dynamic-business-dataplane-backlog.md)
- [许可证](LICENSE)
