# Boreas

Boreas 透過加密虛擬 IP 網路連接不同網路中的 Linux 主機。Core 提供可連線的網路入口；Edge 連接至 Core，並使用私有隧道位址互通。

```text
Edge 主機 ───────── 加密隧道 ───────── Core
```

## 功能

- 透過 Linux TUN 介面承載 IPv4 流量。
- 使用 Direct TCP 或 WebSocket Secure（WSS）連接 Core 與 Edge。
- 以節點私有憑據、簽章網路策略、靜態位址許可和路由選擇管理網路。
- 為 Linux 主機提供私有隧道位址與 IPv4 連通能力。

Boreas v4 以已驗證的網路授權和傳輸元件為基礎，透過版本化設定描述 Core 與 Edge 節點。Core 設定 listener、網路信任、靜態位址和路由策略；每台 Edge 設定 Core endpoint、節點憑據、簽章位址許可和路由策略。

## 文件

- [文件索引](docs/README.md)
- [設定契約](docs/config-v4-contract.zh-TW.md)
- [設定參考](docs/config/README.zh-TW.md)
- [Linux 主機部署](docs/deployment/README.zh-TW.md)
- [安裝](docs/deployment/INSTALL.zh-TW.md)
- [身分與網路材料](docs/enrollment/README.zh-TW.md)
- [升級](docs/upgrade/README.zh-TW.md)
- [發佈](docs/releases/README.zh-TW.md)
- [協定文件](docs/protocol/)
- [授權條款](LICENSE)
