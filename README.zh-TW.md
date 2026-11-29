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
| `wss`（預設） | 首次部署；需要經過 CDN 或支援 WebSocket 的反向代理 | Core 設定 TLS 憑證；私有 CA 的 Edge 需要 `outer-ca.pem` |
| `direct` | 兩端直接 TCP 連線，不需要外層 TLS / WebSocket | Core 放行 TCP 連接埠；不能使用 CDN |

兩種方式都使用 Boreas 自己的認證與加密協定。**它不是 WireGuard，不相容 WireGuard 用戶端，也尚未經過獨立安全稽核。** 專案仍處於開發預覽階段，請先在可重裝、保留雲端主控台入口的機器上測試。

## 實測效能表現（v0.1.0-pre.9）

以下是 2026-11-29 在兩台全新 **1 vCPU** Linode 執行個體上對 `v0.1.0-pre.9`（`99e23b1`）的實測結果，方便你評估實際開銷與頻寬上限：

- **測試環境**：Core 在東京、Edge 在新加坡；AMD EPYC 7713（1 vCPU / 967 MiB 記憶體），Debian 13（核心 `6.12.118+deb13-amd64`），MTU `1360`，`pq768` + `e2e-required`，啟用 BBR + `fq` 與 32 MiB TCP 緩衝區調校。
- **測試方法**：`ping` 每方向 4 封包；`iperf3` 單一 TCP 流每方向測試 5 秒（下表吞吐皆為接收端數值）；CPU 為整個雙向取樣期間的單核平均佔用率。

| 鏈路模式 | 平均延遲 (Core→Edge / Edge→Core) | Edge → Core 吞吐 | Core → Edge 吞吐 | Boreas 平均 CPU (Core / Edge) |
| --- | --- | ---: | ---: | ---: |
| 公網直連基線（不走隧道） | 67.0 / 66.6 ms | 1060.8 Mbps | 1081.4 Mbps | — |
| **直連 WSS（`wss`）** | 67.8 / 67.8 ms | **178.3 Mbps** | **143.4 Mbps** | 21.8% / 38.1% |
| **Cloudflare CDN/WSS（`wss`）** | 77.9 / 78.5 ms | **296.9 Mbps** | **309.3 Mbps** | 27.8% / 68.0% |
| **TCP 直連（`direct`）** | 68.2 / 67.9 ms | **518.8 Mbps** | **486.0 Mbps** | 37.7% / 57.8% |

**這組數據說明什麼：**

- **延遲增加很小**：直連 WSS 和 `direct` 相比公網直連只多出約 `1 ms` 的 RTT；經過 Cloudflare CDN 回源時，多約 `11–12 ms` 中轉延遲。
- **Direct 模式雙向吞吐最均衡**：`direct`（TCP 直連、無外層 TLS/WebSocket）在單核上實測達到 `518.8 / 486.0 Mbps`（雙向均接近公網基線的 45%–49%）。CDN/WSS 路徑雙向也達到約 `297–309 Mbps`。
- **CDN/WSS 空閒斷線問題已修復**：`pre9` 新增 `--ws-keepalive-seconds`（預設 `BOREAS_WS_KEEPALIVE_SECONDS=125`）。實測 CDN/WSS 空閒 **175 秒**（超過此前約 127 秒的代理空閒斷線點）後兩端仍保持 `daemon_connected=true`、日誌無 `UnexpectedEof`，雙向 `ping` 正常。
- **已知邊界與瓶頸**：加密加上使用者態 TUN 轉發主要消耗 CPU，在 1 vCPU 下跑高吞吐時 Boreas 程序峰值接近跑滿單核。直連 WSS 在該次 5 秒短測窗口中的吞吐低於 `direct` 與 CDN/WSS，且 Core 的系統總佔用出現短時衝高（與 `direct`、CDN 使用的核心態 GSO 路徑差異有關）。實際表現會隨機型、核心數、網路線路、CDN 路由與併發流數變化，不作為任何頻寬保證。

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
