# Boreas

<p align="center">
  <img src="docs/assets/boreas-logo.svg" alt="Boreas 標誌" width="128" height="128">
</p>

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · [English](README.en.md)

Boreas 透過加密虛擬 IP 網路連接不同網路中的 Linux 主機。Core 提供可連線的網路入口以及位址、路由管理；Edge 連上 Core，並透過私有隧道位址與對端通訊。

```text
Edge 主機 ───────── 加密隧道 ───────── Core
```

## 功能

- 透過 Linux TUN 介面傳送 IPv4 流量，支援 Direct TCP 與 WebSocket Secure（WSS）傳輸。
- 支援靜態位址指派，也支援由 Core 進程級位址池 owner 統一管理的動態租約分配、簽章確認、持久化、自動續租與釋放。
- 在 `[business]` 中啟用加密業務資料面：E2E 加密承載 IPv4 UDP/TCP 流量，按連接埠 ACL 放行，並按簽章 `RouteGrant` 安裝和管理 overlay 路由。
- 使用節點私有憑據與 Ed25519 + ML-DSA-65 雙簽章網路策略和身分材料，支援 WSS 網域、憑證、HTTP 重定向和內建瀏覽器回落頁。

Boreas v4 使用版本化 TOML 設定描述 Core 和 Edge。Core 設定監聽器、網路信任、靜態預留或動態位址池、路由策略與 `[core.control]` 控制材料；每台 Edge 設定 Core `endpoint`、節點憑據、靜態 `address` 或動態位址材料，以及 `[business]` 和 `[routing]`。

## 快速入口

- [Linux 雙機部署與驗證教程](docs/deployment/README.zh-TW.md)：從材料準備、Core/Edge 設定到啟動、隧道位址與 UDP/TCP 連通性驗證。
- [v4 設定參考](docs/config/README.zh-TW.md)：全部欄位、動態位址材料、`[business]` ACL、`RouteGrant` 與 `[routing]` 說明。
- [Core 與多 Edge / 多 Core 拓撲](docs/deployment/linux-core-mesh-topology.zh-TW.md)

## 文件

- [文件索引](docs/README.zh-TW.md)
- [功能與模組使用指南](docs/guide.zh-TW.md)
- [設定契約](docs/config-v4-contract.zh-TW.md)
- [設定參考](docs/config/README.zh-TW.md)
- [Linux 雙機部署](docs/deployment/README.zh-TW.md)
- [安裝指南](docs/deployment/INSTALL.zh-TW.md)
- [身分與網路材料](docs/enrollment/README.zh-TW.md)
- [升級](docs/upgrade/README.zh-TW.md)
- [發行版本](docs/releases/README.zh-TW.md)
- [協議文件](docs/protocol/)
- [工程實作待辦清單（開發團隊）](docs/engineering/dynamic-business-dataplane-backlog.md)
- [授權](LICENSE)
