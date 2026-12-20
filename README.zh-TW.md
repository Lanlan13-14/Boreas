# Boreas

<p align="center">
  <img src="docs/assets/boreas-logo.svg" alt="Boreas 標誌" width="128" height="128">
</p>

[简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md) · [English](README.en.md)

Boreas 透過加密虛擬 IP 網路連接不同網路中的 Linux 主機。Core 提供可連線的網路入口；Edge 連上 Core，並透過私有隧道位址通訊。

```text
Edge 主機 ───────── 加密隧道 ───────── Core
```

## 功能

- 透過 Linux TUN 介面傳送 IPv4 流量。
- 使用 Direct TCP 或 WebSocket Secure（WSS）連接 Core 和 Edge。
- 使用節點私有憑據、簽章網路策略、靜態位址許可和路由選擇。
- 為主機間 IPv4 連線提供私有隧道位址。

Boreas v4 以已驗證的網路授權和傳輸元件為基礎，透過版本化 TOML 設定描述 Core 與 Edge 節點。Core 設定監聽器、網路信任、靜態位址和路由策略；每台 Edge 設定 Core endpoint、節點憑據、簽章位址許可和路由策略。

## 文件

- [文件索引](docs/README.zh-TW.md)
- [設定契約](docs/config-v4-contract.zh-TW.md)
- [設定參考](docs/config/README.zh-TW.md)
- [Linux 雙機部署](docs/deployment/README.zh-TW.md)
- [安裝指南](docs/deployment/INSTALL.zh-TW.md)
- [身分與網路材料](docs/enrollment/README.zh-TW.md)
- [升級](docs/upgrade/README.zh-TW.md)
- [發行版本](docs/releases/README.zh-TW.md)
- [協議文件](docs/protocol/)
- [授權](LICENSE)
