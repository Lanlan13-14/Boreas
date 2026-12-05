# 安裝腳本與 `boreas.env` 說明

> **pre10 源码契约：** 非 CDN 一律使用默认 `direct`，绝不使用外层 TLS/WSS。下方示例选择 Direct，不需要 `BOREAS_TLS_NAME`、`BOREAS_WS_HOST`、`outer.pem`、`outer.key` 或 `outer-ca.pem`。仅真实 CDN 入口/回源链路可显式设置 `BOREAS_TRANSPORT=cdn-wss`，此时客户端须设置 TLS 名、回源端须安装外层服务端材料。裸 `wss` 被拒绝；历史 pre.9 二进制不实现该新契约，两端必须使用配套源码构建。

[简体中文](ONE_CLICK.md) · 繁體中文 · [English](ONE_CLICK.en.md)

**第一次部署請先讀[雙機教學](README.zh-TW.md)。** 這一頁解釋腳本到底做了什麼，供修改路徑、升級或排錯時查閱。

## 「一鍵安裝」到底做什麼

`tools/deploy/one-click.sh` 接收你已經下載、簽發並檢查過的本機檔案，然後呼叫 `install.sh`：

- 核對 SHA-256、靜態 ELF 和 CPU 架構；
- 檢查設定檔、節點材料、簽章網路策略和根公鑰 pin 的路徑與權限；
- 把二進位檔、設定和材料安裝到 `/opt/boreas`；
- 選用安裝舊版 root systemd 服務範本。

它**不會**下載二進位檔、編譯、簽發憑證、開放防火牆或自動啟動服務。名字裡的「一鍵」不代表「一台機器跑完就能組網」。它也不是 `curl | sh` 安裝器。

本頁適用於與腳本同一原始碼修訂的開發建置。主教學使用 `v0.1.0-pre.9`；不要混用 `pre.3` 的舊命令。需要簽章發布清單、非特權執行和就緒失敗回退時，使用[離線雙簽服務](VERIFIED-SERVICE.md)，不要在同一主機混裝兩套服務。

## 輸入檔案

預設使用 root 私有的 `/root/boreas-stage`：

```text
/root/boreas-stage/
├── boreas                   # 本機架構的靜態 pq768 二進位檔
├── node.toml                # 本機設定；Core 與 Edge 不完全相同
├── material/                # 本機簽發的節點材料及 peer.signed
├── policy/                  # 恰好三個檔案
│   ├── policy.tbs
│   ├── policy.ed25519.sig
│   └── policy.mldsa65.sig
└── pins/
    ├── root.ed25519.der
    └── root.mldsa65.der
```

目錄權限 `0700`，檔案權限 `0600`。不要放軟連結、子目錄、備份檔或 `ca/` 私鑰。`pins/` 是獨立預配的網路根公鑰，不應從未知發布包中直接取得信任。

`node.toml` 中的 `[paths]` 使用絕對路徑。安裝器會改寫 `identity_key`、`roots` 和 `state_dir`，讓它們指向安裝後的位置，不修改來源檔案。改設定時仍應先執行：

```sh
boreas config-check /root/boreas-stage/node.toml
```

這只檢查設定格式，不證明憑證正確、對端可達或隧道能傳資料。

## 預演和安裝

在**與二進位檔同一版本**的原始碼目錄執行。替換 `NET_ID` 和 `RELEASE_ID`；`DIGEST` 從本機檔案計算，安裝器會用它核對實際輸入。

```sh
STAGE=/root/boreas-stage
NET_ID=你的32位網路ID
DIGEST=$(sha256sum "$STAGE/boreas" | cut -d' ' -f1)
RELEASE_ID=pre9-first-install

install_boreas() {
  sudo sh tools/deploy/one-click.sh \
    --stage "$STAGE" --network-id "$NET_ID" --sha256 "$DIGEST" \
    --release "$RELEASE_ID" --service systemd --accept-legacy-service "$@"
}

install_boreas --dry-run
install_boreas --apply
```

- `--dry-run`：唯讀檢查，不寫安裝目錄、不執行候選二進位檔。
- `--apply`：正式安裝，會執行候選二進位檔做設定與材料檢查，但不會啟動服務。
- `--service systemd --accept-legacy-service`：明確選擇 root 開發服務範本。測試環境之外的部署請評估離線雙簽路徑。
- `--service none`：只安裝檔案，不建立服務，也不接受 `--accept-legacy-service`。

不要用相同的 `RELEASE_ID` 安裝改動後的輸入；使用新的 ID。不要把 `active` 指標變化當作正在執行的程序已更新：升級後要審核變更、重啟服務並重新驗收。

安裝後的主要路徑：

```text
/opt/boreas/
├── active                         # 目前 release id
├── boreas-run                     # 建立 TUN、位址和路由的啟動腳本
├── releases/<release-id>/
│   ├── boreas
│   ├── config.toml
│   └── materials/
└── state/
    ├── control.sock               # daemon 啟動後建立
    ├── status.state / policy.state
    └── <release-id>.*             # 策略輸入與根公鑰 pin
```

`/usr/local/bin/boreas` 指向安裝後的命令入口。`boreas-easy` 是主控台入口，不是另一個組網程式。

## `boreas.env`：Core 和 Edge 各寫一份

檔案位置固定為 `/etc/boreas/boreas.env`，root 所有、權限 `0600`。不要加引號、行尾註解、空格或 CRLF 換行；這是 `KEY=VALUE` 設定，不是任意 shell 腳本。

### Core

```ini
BOREAS_TRANSPORT=direct
BOREAS_ROLE=core
BOREAS_VIP=10.20.1.1
BOREAS_PEER_VIP=10.20.1.2
BOREAS_LISTEN=0.0.0.0:8443
BOREAS_TUN_NAME=btun0
BOREAS_MTU=1360
```

### Edge

```ini
BOREAS_TRANSPORT=direct
BOREAS_ROLE=edge
BOREAS_VIP=10.20.1.2
BOREAS_PEER_VIP=10.20.1.1
BOREAS_CONNECT=203.0.113.10:8443
BOREAS_WS_HOST=boreas.internal:8443
BOREAS_TUN_NAME=btun0
BOREAS_MTU=1360
```

把 `203.0.113.10` 換成 Core 的公網 IP。不要把隧道 IP 填進 `BOREAS_CONNECT`。

| 參數 | 必填角色 | 含義 |
| --- | --- | --- |
| `BOREAS_ROLE` | 兩端 | `core` 監聽；`edge` 主動連線 |
| `BOREAS_TRANSPORT` | 兩端 | `direct`（預設）或顯式 CDN 的 `cdn-wss`；兩端必須相同 |
| `BOREAS_VIP` | 兩端 | 本機隧道 IPv4，不帶 `/32` |
| `BOREAS_PEER_VIP` | 兩端 | 對端隧道 IPv4，不帶 `/32` |
| `BOREAS_LISTEN` | Core | 數字 IPv4 + 監聽連接埠 |
| `BOREAS_CONNECT` | Edge | Core 的真實底層 IPv4 + 連接埠，不是隧道 IP |
| `BOREAS_TLS_NAME` | Edge，仅 CDN | 與 Core 的 `outer.pem` 中 DNS SAN 相符；不帶連接埠 |
| `BOREAS_WS_HOST` | Edge | WebSocket HTTP Host；省略時使用 `BOREAS_TLS_NAME` |
| `BOREAS_WS_PATH` | 兩端可選 | WSS 路徑；預設 `/tunnel`；兩端須完全相同（含查詢字串），代理須原樣轉發 |
| `BOREAS_WS_KEEPALIVE_SECONDS` | 兩端可選 | 閒置 WS Ping 間隔，預設 `125` 秒；整數 `1..86400`；`direct` 不傳 WS 幀 |
| `BOREAS_WSS_FALLBACK` | Core，僅 CDN 可選 | `0`（預設關閉）或 `1`；非隧道 `GET`/`HEAD` 回傳編譯進二進位的不可變 HTML。僅允許 `core` + `cdn-wss`，Edge/Direct 開啟會被拒絕 |
| `BOREAS_TUN_NAME` | 選用 | 預設 `btun0`；不要提前手動建立同名介面 |
| `BOREAS_MTU` | 選用 | 預設 `1360`；啟動腳本接受 `1280..1400` |

`cdn-wss` 要求 Core 的材料目錄含 `outer.pem` 和對應 `outer.key`。私有 CA 時，Edge 材料中含 `outer-ca.pem`；公共 CA 時使用系統 OpenSSL 信任根。`direct` 不使用外層 TLS/WebSocket，但仍有 Boreas 自身的認證和加密，不能經過 CDN。

兩端 `daemon serve` / `daemon connect` 支援 `--ws-path` 與 `--ws-keepalive-seconds`：

```ini
BOREAS_WS_PATH=/my-service/ws
BOREAS_WS_KEEPALIVE_SECONDS=125
```

Core 精確比對完整路徑。路徑不是憑證；Ping/Pong 不略過憑證、身分、簽名狀態、策略期限或撤銷檢查。代理閒置時限接近或低於 125 秒時，應配置較短週期（例如 30 秒）。

需要普通瀏覽器存取同一 WSS 入口時，僅在 Core 的 `boreas.env` 加入 `BOREAS_WSS_FALLBACK=1`；無需 Nginx、額外連接埠、額外憑證或外部 HTML 檔案。等價 daemon 參數為 `--wss-fallback`。正式 `/tunnel` Upgrade 仍進入原有嚴格認證，不能改由網頁取代。普通 `GET`/`HEAD` 在既有絕對握手截止時間與連線預算內收到靜態回應後關閉，不建立 hop/E2E 或認證工作階段。

頁面沒有外部資源、後端 API、動態檔案、請求內文處理或反向代理；伺服器不逐請求讀盤、拼接回應或壓縮，完整 identity 回應一次靜態寫出。僅支援 `GET`/`HEAD` 與嚴格 identity 協商；不實作 HTTP/2、條件請求、Brotli/gzip 或通用代理。明確拒絕 identity 的用戶端得到 `406`。回應具有嚴格 CSP、`nosniff` 與禁止 framing。CDN 必須同時放行 WebSocket Upgrade 與普通 HTTPS 請求。本頁不取代防火牆/限流，也不保證規避主動探測。

未認證 TLS、WS 與 hop 握手拒絕只關閉該連線。單路 Core 有四個接入任務槽與最多八個同時握手預算，均有絕對截止時間，拒絕日誌限速並保留資源配額。超額 TLS/新連線洪泛需由上游 CDN/防火牆削峰。本機故障及認證後的協定/授權錯誤仍 fail-closed；這不是無限洪泛防護。

靜態建置若找不到系統 CA，且 `/etc/ssl/certs/ca-certificates.crt` 確實存在，可在 `boreas.env` 加：

```ini
SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
```

這不是關閉憑證驗證，也不是所有發行版通用的固定路徑。

## 啟動和確認

先 Core，後 Edge：

```sh
sudo systemctl daemon-reload
sudo systemctl start boreas.service
sudo journalctl -u boreas.service -n 100 --no-pager
```

然後兩端都查詢真實執行狀態：

```sh
sudo boreas ctl status --socket /opt/boreas/state/control.sock
```

`systemctl` 顯示 `active` 只說明程序未退出。必須繼續確認 `daemon_connected:true`、`status_fresh:true` 和雙向 `ping`。完整命令見[雙機教學驗收部分](README.zh-TW.md#verify-and-maintain)。

全部通過後才設定開機啟動：

```sh
sudo systemctl enable boreas.service
```

啟動腳本只管理自己建立的 `btun0`、本機 `/32` 位址和對端 `/32` 路由；遇到已有介面、位址或路由會拒絕啟動，不會替換。它不修改預設路由、防火牆、系統 DNS 或全域 IPv6。

## 常見錯誤

| 報錯／現象 | 處理方式 |
| --- | --- |
| `binary architecture ... does not match` | 換目標 CPU 對應的建置。目前發布頁的雙機 pq768 主流程是 x86-64；ARM64 主機不能直接執行它 |
| `SHA-256 mismatch` | 重新準備二進位檔並核對來源，不要繞過摘要檢查 |
| 路徑、屬主或權限被拒絕 | 使用 root 私有目錄；移除軟連結和多餘檔案。不要改成 `0777` |
| `--network-id does not match` | 設定和 `--network-id` 必須是同一個 32 位網路 ID |
| `WSS requires both outer.pem and outer.key` | 補齊 Core 的 WSS 憑證與對應私鑰，或兩端明確改用 `direct` |
| `BOREAS_TLS_NAME` / SAN 錯誤 | 只填憑證 DNS 名稱，不帶 `https://`、連接埠或路徑 |
| 結束碼 `78` | 啟動腳本拒絕了不安全或已存在的設定／網路狀態；看日誌，先解決衝突，不要迴圈重啟 |
| `active` 指標正確但服務失敗 | 安裝成功不等於執行成功；看 `journalctl`，再查 `ctl status` 與雙向連通性 |

## 停止與升級

```sh
sudo systemctl stop boreas.service
sudo systemctl disable boreas.service   # 不再需要開機啟動時
```

正常停止時，腳本清理自己添加的位址和路由。狀態目錄不是快取，不要透過刪除 `status.state` 或 `policy.state` 繞過授權、防回退檢查。

升級前備份，使用新 `RELEASE_ID` 完成預演和安裝，審核並重啟服務，然後重做雙機驗收。舊程序不會因 `active` 指標切換而自動更新；如果安裝或啟動失敗，也不要假定舊服務已經恢復。詳細狀態與回退規則見[策略與狀態說明](POLICY-STATE.md)。
