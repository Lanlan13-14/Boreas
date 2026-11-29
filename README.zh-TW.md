# Boreas

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · [English](README.en.md)

Boreas 透過加密隧道連接兩台 Linux 主機，讓它們取得一對內網 IP。連線後，可以直接使用這些 IP 存取對端的 SSH、Web 管理頁或其他服務，不必將這些服務個別暴露在公網。

```text
你的電腦 / 伺服器（Edge）                 有公網位址的伺服器（Core）
10.20.1.2 ───── 加密隧道 ─────> 公網 IP:8443 ───── 10.20.1.1
```

**第一次使用，直接看：[兩台 Linux 主機互連教學](docs/deployment/README.zh-TW.md)。** 教學使用目前的 `v0.1.0-pre.8`，從下載程式一直寫到雙向 `ping` 驗證。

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
