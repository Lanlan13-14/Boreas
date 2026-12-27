# Boreas v4

[简体中文](../README.zh-CN.md) · [繁體中文](../README.zh-TW.md) · [English](../README.en.md)

Boreas 通过加密虚拟 IP 网络连接不同网络中的 Linux 主机。Core 提供网络入口；Edge 连接 Core，并使用私有隧道地址与对端通信。

```text
Edge 主机 ───────── 加密隧道 ───────── Core
```

## 已实现能力

- Linux TUN 上的 IPv4 Core–Edge 转发。
- Direct TCP 与 WSS 传输。
- 静态地址许可，以及由 Core 进程级 owner 管理、持久化并续租的签名动态地址租约。
- 显式 `[business]` 下，E2E 加密、端口 ACL 与签名 `RouteGrant` 约束的 UDP/TCP 转发。

**证据范围：** Linux CI 已通过双 network namespace、完整 Core/Edge 进程、内核 TUN、动态地址、签名路由材料与 UDP echo 流程。生产发布门禁账本由工程团队单独维护，广义拓扑与平台扩展计划见工程待办清单。

## 文档

- [项目介绍](../README.zh-CN.md)
- [功能与模块使用指南](guide.md)：按隧道、WSS、TUN、动态地址、`[business]`、Mesh、CLI 查阅。
- [v4 配置契约](config-v4-contract.zh-CN.md)
- [配置参考](config/README.md)
- [Linux 双机部署与验证](deployment/README.md)
- [Core 拓扑](deployment/linux-core-mesh-topology.md)
- [安装指南](deployment/INSTALL.md)
- [身份与网络材料](enrollment/README.md)
- [升级](upgrade/README.md)
- [发布版本](releases/README.md)
- [协议文档](protocol/)
- [工程师待办：动态地址 / BUSINESS 广义部署闭环](engineering/dynamic-business-dataplane-backlog.md)
- [许可证](../LICENSE)

---

[繁體中文索引](README.zh-TW.md) · [English index](README.en.md)
