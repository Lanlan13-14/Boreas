# Boreas v4 文件

[简体中文](../README.zh-CN.md) · [繁體中文](../README.zh-TW.md) · [English](../README.en.md)

Boreas 透過加密虛擬 IP 網路連接不同網路中的 Linux 主機。Core 提供網路入口；Edge 連上 Core，並使用私有隧道位址與對端通訊。

```text
Edge 主機 ───────── 加密隧道 ───────── Core
```

## 已實作能力

- Linux TUN 上的 IPv4 Core–Edge 轉發。
- Direct TCP 與 WSS 傳輸。
- 靜態地址指派，以及由 Core 進程級 owner 管理、持久化並續租的簽章動態地址租約。
- 明確啟用 `[business]` 後，由端口 ACL 與簽章 `RouteGrant` 約束的 E2E 加密 UDP/TCP 轉發。

**證據範圍：** Linux CI 已通過雙 network namespace、完整 Core/Edge 進程、核心 TUN、動態地址、簽章路由材料與 UDP echo 流程。正式發行門禁帳本由工程團隊另行維護；更廣拓撲與平台擴充計畫見工程待辦清單。

## 文件

- [專案介紹](../README.zh-TW.md)
- [功能與模組指南](guide.zh-TW.md)
- [v4 設定契約](config-v4-contract.zh-TW.md)
- [設定參考](config/README.zh-TW.md)
- [Linux 雙主機部署與驗證](deployment/README.zh-TW.md)
- [Core 拓撲](deployment/linux-core-mesh-topology.zh-TW.md)
- [WSS 設定](deployment/wss.zh-TW.md)
- [安裝指南](deployment/INSTALL.zh-TW.md)
- [身分與網路材料](enrollment/README.zh-TW.md)
- [升級](upgrade/README.zh-TW.md)
- [發行版本](releases/README.zh-TW.md)
- [協議文件](protocol/)
- [工程師待辦：動態地址／BUSINESS 廣義部署閉環](engineering/dynamic-business-dataplane-backlog.md)
- [授權](../LICENSE)

---

[简体中文索引](README.md) · [English index](README.en.md)
