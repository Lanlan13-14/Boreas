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

**第一次使用，直接看：[兩台 Linux 主機互連教學](docs/deployment/README.zh-TW.md)。** 教學使用目前的 `v0.1.0-pre.9`，從下載程式一直寫到雙向 `ping` 驗證。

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

## 實測效能表現（v0.1.0-pre.9）

以下是 2026-11-29 在兩台全新 **1 vCPU** Linode 執行個體上對 `v0.1.0-pre.9`（`99e23b1`）的實測結果，方便你評估實際開銷與頻寬上限。三種傳輸模式各測一次 **TUN TCPv4 GSO 關閉** 與一次 **開啟**：

- **測試方法**：`ping` 每方向 4 封包；`iperf3` 單一 TCP 流每方向測試 5 秒，**每個設定每方向只測一次**（下表吞吐皆為接收端數值）；CPU 為整個雙向取樣期間的單核平均佔用率。
- **GSO**：`boreas daemon serve/connect --tun-tcpv4-gso`，讓 TUN 使用 `vnet_hdr` + TSO4 以減少 TUN 讀取系統呼叫。**預設關閉**，兩端須同時開啟，需要新建的真實 Linux TUN。下表 `GSO 關` 為預設行為，`GSO 開` 為明確開啟。**官方 `boreas-run` 服務腳本目前沒有提供該開關**，本次測試是在兩端對 `boreas-run` 暫時加了一行傳參。

| 鏈路模式 | GSO | 平均延遲 (Core→Edge / Edge→Core) | Edge → Core 吞吐 | Core → Edge 吞吐 | Boreas 平均 CPU (Core / Edge) |
| --- | --- | --- | ---: | ---: | ---: |
| 公網直連基線（不走隧道） | — | 67.9 / 67.9 ms | 1051.7 Mbps | 1082.3 Mbps | — |
| **TCP 直連（`direct`）** | **關** | 66.9 / 67.0 ms | **406.3 Mbps** | **343.9 Mbps** | 48.9% / 42.8% |
| **TCP 直連（`direct`）** | **開** | 67.1 / 67.1 ms | **477.4 Mbps** | **530.3 Mbps** | 44.8% / 49.8% |
| **直連 WSS（`wss`）** | **關** | 68.2 / 68.0 ms | **375.5 Mbps** | **443.2 Mbps** | 51.9% / 62.9% |
| **直連 WSS（`wss`）** | **開** | 66.8 / 66.8 ms | **372.1 Mbps** | **339.7 Mbps** | 59.3% / 56.7% |
| **Cloudflare CDN/WSS（`wss`）** | **關** | 78.1 / 78.9 ms | **366.5 Mbps** | **430.7 Mbps** | 50.7% / 66.6% |
| **Cloudflare CDN/WSS（`wss`）** | **開** | 77.4 / 78.2 ms | **409.2 Mbps** | **437.8 Mbps** | 52.4% / 60.6% |

**這組數據說明什麼：**

- **延遲增加很小**：直連 WSS 和 `direct` 相比公網直連基本沒有額外 RTT；經過 Cloudflare CDN 回源時，多約 `10–11 ms` 中轉延遲。
- **單核機器吞吐約 `340–530 Mbps`**：全程開啟 `pq768` 後量子端到端加密，六組設定的接收端吞吐約為同機公網基線的 `31%–49%`。
- **GSO 的效果因模式而異，不是通用加速開關**：`direct` 開啟後兩方向都明顯提升（`406.3 → 477.4`、`343.9 → 530.3 Mbps`）；直連 WSS 開啟後 `Core → Edge` 反而下降（`443.2 → 339.7 Mbps`）；CDN/WSS 基本持平（`+11.7%` / `+1.7%`）。開啟 GSO 後 iperf 內層 TCP 重傳均為 0（關閉時 `Core → Edge` 為 `10920–14786`），但這不等於吞吐更高。
- **CDN/WSS 閒置斷線問題已修復**：`pre9` 新增 `--ws-keepalive-seconds`（預設 `BOREAS_WS_KEEPALIVE_SECONDS=125`）。實測 CDN/WSS 閒置 **175 秒**（超過此前約 127 秒的代理閒置斷線點）後兩端仍保持 `daemon_connected=true`、日誌無 `UnexpectedEof`，雙向 `ping` 正常。
- **已知邊界**：每個設定每方向只有一次 5 秒單流樣本，同一設定的重複波動未量化，同類機器上單次波動可達約 `±20%`，因此 `±15%` 以內的差異不應視為有效結論；六組依序執行、未做交替對照。加密加上使用者態 TUN 轉發主要消耗 CPU，Boreas 程序平均佔用單核 `43%–67%`，峰值接近跑滿。實際表現會隨機型、核心數、網路線路、CDN 路由與併發流數變化，不作為任何頻寬保證。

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
