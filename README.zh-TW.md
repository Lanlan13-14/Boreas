<p align="center">
  <img src="docs/assets/boreas-logo.svg" alt="Boreas Logo" width="88" height="88">
</p>

<h1 align="center">Boreas</h1>

<p align="center">
  <a href="README.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.en.md">English</a>
</p>

Boreas 透過加密隧道連接兩台 Linux 主機，讓它們取得一對內網 IP。連線後，可以直接使用這些 IP 存取對端的 SSH、Web 管理頁或其他服務，不必將這些服務個別暴露在公網。

```text
你的電腦 / 伺服器（Edge）                 有公網位址的伺服器（Core）
10.20.1.2 ───── 加密隧道 ─────> 公網 IP:8443 ───── 10.20.1.1
```

**第一次使用，直接看：[兩台 Linux 主機互連教學](docs/deployment/README.zh-TW.md)。** 教學使用目前的 `v0.1.0-pre.9`，從下載程式一直寫到雙向 `ping` 驗證。需要統一 Core/Thin Edge、多目的地、簽名目錄與執行時恢復，另見 [Node v3 說明](docs/deployment/NODE_V3.md)（[簡體中文部署指南](docs/deployment/NODE_V3.zh-CN.md)）；它是獨立運行路徑，不是雙機教學的參數擴充。

## 你需要準備什麼

- 兩台 **x86-64 Linux** 主機，可以使用 `sudo` 或 root；
- Core 有一個 Edge 能存取的公網 IP，並能開放一個 TCP 連接埠（範例使用 `8443`）；
- 兩台機器有 `/dev/net/tun`，系統時間正確；
- 安裝時使用 **systemd**；不需要購買網域名稱，也不需要自行編譯 Rust。

只想讓兩台機器互連的話，使用上述教學即可。多 Core、私有 DNS、離線雙簽發布都是選用功能，不是首次部署的前置步驟。

## 安裝後能做什麼

```sh
# 在 Edge 上存取 Core 的 SSH（使用者與連接埠依實際情況替換）
ssh root@10.20.1.1

# 在 Core 上反向測試 Edge
ping 10.20.1.2
```

預設只連接兩台機器的隧道 IP，**不會接管整台機器的上網流量**，不會修改預設路由，也不會修改系統 DNS。Core 的公網接入連接埠仍需放行；業務服務可以只監聽隧道 IP。

## 兩種連線方式

| 方式 | 什麼時候用 | 需要什麼 |
| --- | --- | --- |
| `direct`（pre10 原始碼預設） | 不經 CDN 的直接 TCP | Core 放行 TCP 連接埠；絕不使用外層 TLS/WebSocket |
| `cdn-wss`（明確選擇） | 僅 CDN 接入/回源 Endpoint | 源站 TLS 憑證；Edge 驗證憑證域名，私有 CA 須加 `outer-ca.pem` |

pre10 原始碼拒絕含義不明的舊 `wss` 參數。下方 pre9 表格為歷史數據，其中「直連 WSS」不屬於 pre10 允許的部署方式；不要把新原始碼參數套入舊程式。參見 [WS 重新導向與端點身分契約](docs/engineering/ws-redirects.md)。

兩種方式都使用 Boreas 自己的認證與加密協定。**它不是 WireGuard，不相容 WireGuard 用戶端，也尚未經過獨立安全稽核。** 專案仍處於開發預覽階段，請先在可重裝、保留雲端主控台入口的機器上測試。

## 實測效能表現（v0.1.0-pre.13）

2026-12-05，我們在兩台 Linode 新加坡 **2C4G 共享型執行個體（Shared CPU）**上測試了 `v0.1.0-pre.13`（`664af7405556`）。Core 和 Edge 都在新加坡，使用 Debian 13.8、Linux 6.12 和 iperf3 3.18，全程開啟 `pq768` 端到端加密。測試涵蓋 TCP 直連、經過 Cloudflare 的 CDN/WSS，以及不經過 CDN 的 WSS 診斷連線，每種連線分別測試 GSO 關閉和開啟。

每個方向使用一條 TCP 流測試 5 秒，表中為接收端吞吐與雙向平均延遲。Boreas CPU 是程序平均佔用，100% 表示佔滿一個核心。

| 連線方式 | GSO | 平均延遲 (Core→Edge / Edge→Core) | Edge → Core | Core → Edge | Boreas 平均 CPU (Core / Edge) |
| --- | --- | --- | ---: | ---: | ---: |
| 公網直連（不經過隧道） | — | 0.4 / 0.5 ms | 4828 Mbps | 3968 Mbps | — |
| **TCP 直連（`direct`）** | 關 | 0.7 / 0.9 ms | **700 Mbps** | **616 Mbps** | 58.4% / 67.2% |
| **TCP 直連（`direct`）** | 開 | 1.4 / 0.9 ms | **670 Mbps** | **546 Mbps** | 55.6% / 64.5% |
| 不經 CDN 的 WSS¹ | 關 | 0.9 / 0.7 ms | 523 Mbps | 468 Mbps | 62.0% / 67.8% |
| 不經 CDN 的 WSS¹ | 開 | 0.9 / 1.0 ms | 526 Mbps | 459 Mbps | 59.8% / 67.8% |
| **Cloudflare CDN/WSS（`cdn-wss`）** | 關 | 3.5 / 4.0 ms | **534 Mbps** | **467 Mbps** | 60.4% / 70.8% |
| **Cloudflare CDN/WSS（`cdn-wss`）** | 開 | 6.5 / 5.3 ms | **587 Mbps** | **420 Mbps** | 50.5% / 65.2% |

**怎麼看這組結果：**

- **TCP 直連的單流吞吐約為 546–700 Mbps。** 同地域兩台機器的公網往返延遲不到 1 ms，隧道延遲也大致維持在這個水準。
- **經過 Cloudflare 後，單流吞吐約為 420–587 Mbps。** 本次連線落在 `colo=SIN`，隧道平均延遲約為 3.5–6.5 ms。
- **所有隧道測試的雙向 ping 均為 4/4，內層 iperf3 連線沒有重傳。** 公網基線 Edge → Core / Core → Edge 的重傳數為 127108 / 21630。
- **開啟 GSO 不代表更快。** 這輪測試裡，Direct 兩個方向都低了一些；CDN/WSS 則是 Edge → Core 上升、Core → Edge 下降。每種設定只測了一次，結果更適合用來了解這台執行個體上的表現，而不是替不同設定下定論。
- 這是兩台共享型執行個體上的單流測試。不同地區、CPU 和網路線路會影響結果；實際多流吞吐還會受到併發數和 CDN 路由影響。

¹ 不經過 CDN 的 WSS 是為觀察傳輸開銷增加的診斷連線：使用 `cdn-wss` 直撥 Core 的 443 連接埠，並用私有 CA 驗證源站憑證。一般非 CDN 部署請使用 `direct`；`wss` 不是可單獨選擇的傳輸參數。

GSO 可透過 `BOREAS_TUN_TCPV4_GSO=1` 開啟，兩端需要保持一致。本次沒有修改 `boreas-run` 或 systemd 服務範本。

## 常用命令

```sh
# 查看執行狀態；不是只看 systemd 是否顯示 active
sudo boreas ctl status --socket /opt/boreas/state/control.sock

# 查看日誌
sudo journalctl -u boreas.service -n 100 --no-pager

# 重新啟動 / 停止
sudo systemctl restart boreas.service
sudo systemctl stop boreas.service
```

`boreas doctor` 查看二進位檔支援的功能，`boreas config-check <設定檔>` 檢查設定格式。檢查通過不代表對端已連線；最終以狀態輸出與雙向 `ping` 為準。

## 繼續閱讀

- [首次部署：兩台 Linux 主機互連](docs/deployment/README.zh-TW.md)
- [安裝腳本與 `boreas.env` 參數說明](docs/deployment/ONE_CLICK.zh-TW.md)
- [多 Core 拓撲](docs/deployment/linux-core-mesh-topology.zh-TW.md)
- [設定欄位參考](docs/config/README.md)
- [離線雙簽發布與非特權服務](docs/deployment/VERIFIED-SERVICE.md)

授權條款：[GPL-3.0-only](LICENSE)。
