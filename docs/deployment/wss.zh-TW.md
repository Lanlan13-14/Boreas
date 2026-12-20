# WSS 模式雙機部署

本教程以一台 Core 和一台 Edge 建立 WSS 加密傳輸，涵蓋 DNS、TLS 憑證、兩端 v4 設定、啟動、驗收及瀏覽器頁面。請將 `<...>` 換成網路管理方簽發的實際值。

## 1. DNS 與 TLS 憑證

`vpn.example.com` 可用 A/AAAA 直接指向 Core 公網 IP，也可在 DNS 服務商設 CNAME 指向最終解析到 Core 的名稱；CNAME 在 DNS 配，不是 Boreas TOML 欄位。Edge 透過系統 resolver 查 A/AAAA，最多取前 16 個去重結果，每批最多 4 個 TCP 連線並發競速，選最快 TCP 握手（不是最低 TLS/HTTP 端到端延遲）；勝者後續 TLS 或 WebSocket upgrade 失敗時，不會重試同批其他 IP。憑證 SAN 按原 hostname 校驗；若 endpoint 用 IP 字面值，憑證須有對應 IP SAN。防火牆及雲端安全組放行 TCP 443：

```sh
sudo install -d -m 0700 /etc/boreas/tls
sudo install -m 0644 fullchain.pem /etc/boreas/tls/fullchain.pem
sudo install -m 0600 privkey.pem /etc/boreas/tls/privkey.pem
```

v4 TOML 欄位需要 PEM 內容，不是檔案路徑。部署系統讀取檔案後填入設定；私鑰只供服務帳號讀取。憑證續期後須重載或重新啟動 Core。

## 2. Core listener

`address` 是 Core 本機監聽位址；`advertise` 是 Edge 可連線的公開 URL：

```toml
[[listen]]
transport = "wss"
address = "0.0.0.0:443"
advertise = "wss://vpn.example.com/tunnel"
fallback-page = true
certificate-chain = "<PEM full chain>"
private-key = "<PEM private key>"
```

Edge URL 的路徑須與 `advertise` 中的 `/tunnel` 相同 —— 路徑只由 `advertise`/`endpoint` 決定。`random-path` 是僅 WSS listener 可出現的布林鍵：WSS 上 `false` 接受、`true` 拒絕（`E_FEATURE_PENDING`，沒有隨機路徑 runtime）；Direct 上 true/false 都拒絕（`E_LISTENER_FIELD_SCOPE`）。一般瀏覽器不帶 Upgrade 頭的 HTTP GET/HEAD（任意合法路徑，常用 `/`） 取得編譯進程式的內建頁面；隧道則使用 `/tunnel` WebSocket upgrade。瀏覽器頁面不建立隧道 session，也不改變 TLS、HELLO 身分驗證或網路授權。省略或設為 `false` 時不提供此頁面。

## 3. Edge endpoint

```toml
version = 4
instance = "edge-a"
endpoint = "wss://vpn.example.com/tunnel"
address = "10.20.1.20/32"

[credential]
private = "<edge-private-credential>"

[trust]
network = "<network-id>"
root-pin = "<64 位小寫十六進位網路根指紋>"
policy = "<base64 簽章策略>"
```

依[設定契約](../config-v4-contract.zh-TW.md)加入完整 hop、identity 和地址簽章材料。此段只展示連線相關欄位，不是可直接啟動的完整簽發材料。

## 4. 檢查與啟動

兩台主機分別執行：

```sh
boreas config check /etc/boreas/node.toml
boreas config show /etc/boreas/node.toml --redacted
```

在 Core 確認 DNS、憑證 SAN/有效期和 TCP 443 防火牆，再先啟動 Core、後啟動 Edge：

```sh
sudo boreas /etc/boreas/core.toml
sudo boreas /etc/boreas/edge.toml
```

檢查 TLS 憑證：

```sh
openssl s_client -connect vpn.example.com:443 -servername vpn.example.com </dev/null
```

瀏覽器開啟 `https://vpn.example.com/`，確認回落頁。這只驗證 TLS 和一般 HTTP 回應，不代表隧道 session 已授權。查看 Edge 日誌中的 WebSocket upgrade、HELLO 和 session readiness，再測試 signed route policy 允許的 overlay IP。

## 5. 排錯

- **DNS 位址錯誤：** 在 Edge 執行 `getent ahosts vpn.example.com`，比對 Core 公網位址。
- **拒絕連線或逾時：** 檢查 Core `address`、NAT、主機防火牆和雲端 TCP 443 規則。
- **憑證錯誤：** 確認 SAN、完整憑證鏈、有效日期及 endpoint 使用正確網域。
- **TLS 正常但 WebSocket 失敗：** 比對 `advertise` 與 Edge `endpoint`，檢查 proxy 是否移除 Upgrade header。
- **瀏覽器頁面正常但 Edge 離線：** 頁面 GET 與隧道授權無關；檢查 signed credential、policy、地址許可、HELLO 身分和服務日誌。
- **設定無效：** 對每份 TOML 執行 `boreas config check`，先修正回報的欄位路徑。
