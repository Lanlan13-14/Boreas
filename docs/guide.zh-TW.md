# Boreas 功能與模組使用指南

此索引按「要完成的工作」整理文件，並列出 CLI、設定、傳輸、身分材料、路由/TUN、DNS、Mesh 與診斷入口。範例中的 `<...>` 都是佔位值，請以實際簽發的材料或主機環境值替換。

## 建立 Core–Edge 隧道

1. 依[安裝指南](deployment/INSTALL.zh-TW.md)準備 Linux 執行檔、設定目錄和 TUN。
2. 依[雙機部署](deployment/README.zh-TW.md)建立 Core 與 Edge（靜態指派或動態池租約）、`[business]` 資料面與啟動順序。
3. 使用 WSS 時閱讀[WSS 模式教程](deployment/wss.zh-TW.md)，設定 DNS、TLS 憑證、Core listener、Edge endpoint、瀏覽器回落頁並按步驟驗收。
4. 多台 Edge 或 Core mesh 請看[Core 拓撲](deployment/linux-core-mesh-topology.zh-TW.md)。
5. 每台主機執行 `boreas config check <file>`，用 `show --redacted` 檢查脫敏設定，再執行 `sudo boreas <file>`。

## 設定和簽章材料

- [v4 設定參考](config/README.zh-TW.md)：Core、Edge、listener、trust、addressing、routing、DNS 和限制欄位。
- [v4 設定契約](config-v4-contract.zh-TW.md)：schema、正規化、簽章物件和驗證規則。
- [Core 範例](config/core.example.toml)、[Edge 範例](config/edge.example.toml)：結構範例，不含可直接使用的簽章憑證。
- [註冊和 PKI](enrollment/README.zh-TW.md)：root pin、policy、節點身分、地址許可、Core grant 和控制證據。
- `boreas config provision-core <out-dir> [<core-state-dir>] [--advertise <endpoint>] [--port <port>] [--validity-hours <N>] [--static]`（Linux `openssl-inner-tls`）可產生全新隨機根的實驗 Core + Edge 材料，預設啟用動態租約；加上 `--static` 則產生純靜態 Core 與相符的靜態 Edge，不含動態地址束或設備簽章私鑰。`issue-dynamic-edge` 仍要求 Core 為動態模式；追加靜態 Edge 使用 `boreas config issue-static-edge <core.toml> <out-dir> --static-address <ipv4> --signing-dir <dir> --device-id <u16>`（動態 Core 與靜態 Core 均適用；純靜態 Core 用 `provision-core --static` 產生）：它按 Core 狀態根原子預留位址（獨立預留儲存，不改 Core TOML 的單條指名預留），再以 `admit-edge` 安裝回傳的入場記錄；執行中的 Core 會複驗預留與簽章指派一致才放行。僅供實驗室使用。
- `boreas config renew-status <core.toml> --signing-dir <dir>`：續簽 Core 的狀態快照，每台最長 24 小時、至少每日一次，執行中的 Core 自動採用，見[雙機部署](deployment/README.zh-TW.md#續期狀態快照core-每-24-小時必須執行)。mesh 場景每台 Core 用自己的 `--signing-dir <out>/status-keys/core-<id>`。
- 線上邀請入網：`boreas invite create <core.toml> --mode static --address <ipv4/32>` 在純靜態與動態 Core 上均可簽發固定位址 Edge；`--mode dynamic` 需要動態 Core 位址池。線上入網 Edge 由簽發 Core 自動准入（靜態邀請含靜態預留），無需單獨 `admit-edge`；`boreas enroll <link> --output edge.toml` 後執行 `boreas edge.toml`/`--start`。`enroll` 會驗證產物 root pin（`pin`）與 network ID（`net`）與連結是否一致。
- `boreas config provision-mesh <out-dir> --state-base /var/lib/boreas --core <id>:<host-ip>:<port> ...`：多台 Core（2–16 台）共用一個根一次簽發，見[Core 拓撲](deployment/linux-core-mesh-topology.zh-TW.md)。`provision-core`/`provision-mesh` 產生的範例 Edge 只是 bootstrap 範例，不是 admission record，其餘 Edge 須 `issue-dynamic-edge` / `issue-static-edge` + `admit-edge`；同根重簽用 `provision-core --reuse-keys-from <舊輸出目錄>`。
- `boreas pki --help`：僅保留 `verify-policy` 離線策略驗證；舊離線 PKI 簽發子命令（init-ca 等 10 條）已於 P0-3 退役（退出碼 2），簽署材料由網路管理員簽發至 v4 欄位。需要 PKI 功能時使用含 `openssl-inner-tls` 且具 ML-DSA-65 支援的 OpenSSL 3.6+ 建置。

```sh
boreas config check /etc/boreas/node.toml
boreas config show /etc/boreas/node.toml --redacted
boreas config digest /etc/boreas/node.toml
```

`check` 驗證 v4 設定；`show --redacted` 檢查欄位而不顯示私鑰；`digest` 計算正規化設定摘要。runtime 使用單一檔案入口 `boreas <config>`。

## 傳輸、封包和 TUN

- **Direct TCP：** Core 設定 `direct` listener，Edge 使用可連線的 `direct://主機:連接埠`。
- **WSS：** Core 設定 TLS 憑證鏈、私鑰和 `wss://主機/路徑`；Edge 使用相同路徑。一般 HTTP 瀏覽器頁面與 WebSocket 隧道升級分開處理，參閱[教程](deployment/wss.zh-TW.md)。
- **連線保活和 endpoint：** 見[endpoint/redirect 規則](engineering/ws-redirects.md)。
- **加密記錄：** `boreas-crypto` 實作認證加密記錄和 frame，由 transport 呼叫。
- **Linux TUN 和路由：** [TUN 運作](engineering/tun-linux.md)說明 `/dev/net/tun`、路由安裝和清除；只接受授權的 overlay prefix。
- **MTU、分片和批次：** 見[批次設計](engineering/bounded-batch-optimization.md)及[資料面設計](engineering/data-plane-design.md)。

## DNS

DNS 功能位於 `crates/boreas-dns`，分為 DNS 封包、service policy、upstream、authority/replica state 和 runtime dispatch。請看[DNS 部署](engineering/dns-daemon-deployment.md)及[DNS runtime review](engineering/dns-runtime-review.md)。模組包括 `dns_packet_service`、`dns_runtime`、`dns_replica`、`dns_dispatch`、`dns_service_policy` 和 `secure_upstream`。listener 本身不會建立 DNS 服務，還需網路簽發的 service policy 和 runtime 輸入。

### 設定與測試 DNS forwarding

先向網路管理員取得 DNS service policy、允許的 zone、Core DNS 位址與 upstream。部署 Core 控制材料並確認 policy 載入，再啟動 DNS 服務。分別測試允許與拒絕的名稱：`dig @<core-dns-ip> <name> A`；較大的回應再用 `dig +tcp @<core-dns-ip> <name> A` 檢查 TCP。專門教程涵蓋 listener、upstream、ACL 和日誌。`secure_upstream` 提供加密 upstream adapter，不會自行建立 trust anchor 或 policy。

## Core mesh、session 和撤銷

- **一台 Core 多台 Edge：** 每台 Edge 使用自己的 credential 和地址許可，見[拓撲教程](deployment/linux-core-mesh-topology.zh-TW.md)。
- **多 Core mesh：** 每台 Core 都要有獨立 Core 身分，以及同一 generation 的網路授權 peer-hop、peer、fence 和撤銷證據。endpoint 只表示連線位置，簽章證據才授權成員關係。舊離線 mesh 子命令已退役（見 `boreas pki --help`，退出碼 2）；控制證據由網路管理員簽發至 `[core.control]`。
- **HELLO/ATTACH：** 驗證命名 inner TLS 身分後協商角色和 capability，再建立 session。每台節點使用簽發給該節點的材料。
- **撤銷和 reconciliation：** signed fence 和 owner 狀態會影響 session 接受，見 `docs/protocol/` 和[握手證據](engineering/handshake-stage-evidence.md)。
- **靜態與動態位址：** 靜態 Edge 設 `address` 並攜帶簽章 `static-assignment`（經 admission record 接入；Core `[addressing].static` 只登記 provision 時指名的首台命名 Edge 的一條 bootstrap，不是靜態 Edge 的 allowlist）；動態 Edge 省略 `address`，由 Core 進程級 `DynamicPoolRuntime` owner 分配租約。同一連接完成 grant-only ATTACH 後，Edge 開啟 ADDRESS lane 執行 ALLOCATE → ASSIGN → SignedAck（裝置私鑰 PoP）→ AckResult、持久化 Active 狀態，啟用 `[business]` 時依 `renew-before-seconds` 自動續租與釋放。雙端 `[hop]` 必須帶完整 21 鍵簽章動態束與防回滾 head；單寫 `pool` 不會產生授權。
- **BUSINESS 資料面與 `RouteGrant`：** `[business]` 預設關閉；設 `enabled = true` 並配置允許 UDP/TCP 連接埠後，Core 與 Edge 在 TUN 就緒後建立 PQ E2E 加密 BUSINESS 會話。ACL 匹配會話雙端 IP、協定與連接埠（目前每個列出連接埠 `P` 對應雙向 `sport=P,dport=P`，客戶端來源埠也需一致）。`route-grant` 四鍵組提供 RouteAuthority 簽章授權，啟動後驗簽產生路由計畫。核心 TUN 介面名為 `boreas*`，可用[雙機部署 §4.3](deployment/README.zh-TW.md#43-驗證加密-udp-轉發與-acl) 的 UDP 回顯腳本驗證。
- **故障轉移與收斂：** `boreas-tunnel::failover` 和 `v4_reconcile` 協調 owner 與撤銷 checkpoint；協定格式見 `docs/protocol/`。單機快取不能代替全網 authority。

## CLI 和 crate 對照

| 入口/模組 | 功能 | 使用方式 |
|---|---|---|
| `boreas <config>` | 啟動 v4 Core 或 Edge | 部署教程 |
| `boreas config check/show/digest` | 驗證、脫敏檢視和摘要 | 本頁上方 |
| `boreas pki verify-policy` | 離線 ML-DSA-65 策略驗證（舊 PKI 簽發命令已退役） | `boreas pki --help`、註冊指南 |
| `boreas status/menu/console` | 狀態和本機操作介面 | 用 `boreas help` 查可用參數 |
| `boreas node/daemon/ctl` | service 和 socket 控制入口 | 查各子命令 `--help`、平台和設定契約 |
| `boreas update-check/update` | 檢查並執行簽章更新 | 子命令 `--help`、升級指南 |
| `boreas-supervisor` | readiness、drain、sandbox 和更新 staging | `crates/boreas-supervisor`；library 不等於 CLI 命令 |
| `boreas-proto` | 訊息、DNS 和簽章資料型別 | 協定文件 |
| `boreas-pki` | 簽章物件、身分/地址驗證和持久化 | PKI CLI、協定文件 |
| `boreas-crypto` | key、加密 record 和 frame | runtime 內部函式庫 |
| `boreas-tunnel` | transport、WSS、session、mesh、封包 adapter | 由 CLI runtime 呼叫 |
| `boreas-tun` | 各平台 TUN 和 route adapter | 平台指南及編譯 feature |
| `boreas-dns` | DNS wire、policy、upstream、authority 和 runtime | DNS 文件和網路服務策略 |

## 運維和其他文件

- [升級](upgrade/README.zh-TW.md)、[release 套件](releases/README.zh-TW.md)、[協定文件](protocol/)。
- TUN、sandbox 和 CI 工程文件解釋實作與操作；閱讀文件本身不會啟用 runtime 功能。
