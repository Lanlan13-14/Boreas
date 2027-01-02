# Boreas v4 設定契約

Boreas 每個節點使用一份 TOML 設定。檔案以 `version = 4` 開始。Edge 檔案包含頂層 `endpoint`；Core 檔案包含 `[node]` 和一個以上的 `[[listen]]`。

## Edge

```toml
version = 4
instance = "edge-a"
endpoint = "direct://203.0.113.10:7443"
address = "10.20.1.20/32"

[credential]
private = "<edge-private-credential>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64 位小寫十六進位網路根指紋>"
policy = "<base64 簽章策略>"

[hop]
roots = "<base64 roots bundle>"
identity-ca = "<identity CA certificate PEM>"
policy-mldsa65 = "<策略簽章十六進位>"
core-id = 1
core-generation = 1
core-hop = "<base64 core-hop TBS>"
core-hop-mldsa65 = "<core-hop 簽章十六進位>"
access = "<base64 initial-access TBS>"
access-mldsa65 = "<access 簽章十六進位>"
edge-device-id = 2
edge-identity-generation = 1
core-operational = "<base64 Core operational grant>"
operational-mldsa65 = "<operational 簽章十六進位>"
edge-hop = "<base64 edge-hop TBS>"
edge-hop-mldsa65 = "<edge-hop 簽章十六進位>"
static-assignment = "<base64 static assignment TBS>"
static-assignment-mldsa65 = "<assignment 簽章十六進位>"

[routing]
accept-overlay = false
accept = []
advertise = []
```

Edge 的 `endpoint` 使用 `direct://host:port`（IP 字面值或 DNS hostname，與 WSS 一樣走系統解析與多 IP TCP 競速）或 `wss://host[:port]/path`（可用 hostname 或 IP）。DNS/CNAME、多 IP TCP 競速、WSS HTTP 重定向和 listener 選項，請看[詳細 v4 設定參考](config/README.zh-TW.md)。靜態 Edge 使用網路管理員簽發的 `/32` `address` 與對應 `static-assignment` 材料；動態 Edge 省略頂層 `address` 與 `static-assignment*`，改在 `[hop]` 提供完整 21 鍵簽章動態束（directory、fence、device identity、issuer 授權、epoch、租約時長與防回滾 head），並在 `[credential]` 提供相符的 `device-mldsa65-private` 與 `device-mldsa65-private`。

## Core

```toml
version = 4
instance = "core-a"

[node]
role = "core"
private = "<core-private-credential>"
root-grant = "<signed-core-grant>"
revocation-grant = "<signed-revocation-grant>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64 位小寫十六進位網路根指紋>"
policy = "<base64 簽章策略>"

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"

[addressing]
dynamic = false
pool = []
static = ["10.20.1.20/32=edge-a"]

[routing]
accept-overlay = false
accept = []
advertise = []

[enrollment]
enabled = false
```

Edge 的 `endpoint` 使用 `direct://host:port`（IP 字面值或 DNS hostname，與 WSS 一樣走系統解析與多 IP TCP 競速）或 `wss://host[:port]/path`（可用 hostname 或 IP）。DNS/CNAME、多 IP TCP 競速、WSS HTTP 重定向和 listener 選項，請看[詳細 v4 設定參考](config/README.zh-TW.md)。Edge 的靜態位址由網路管理員簽發，並在 Core `[addressing].static` 保留相同位址；Core 和 Edge 使用相同 network ID、root pin 和簽章策略，各自保有私有憑據及 hop 材料。

## 監聽器與 Core 控制證據

每個 `[[listen]]` 選擇 `direct` 或 `wss`、本機綁定位址及對外 locator。Core 可設定一或兩個 listener，每種傳輸各一個；Direct 和 WSS 使用不同 socket。WSS listener 另需 `certificate-chain` 和 `private-key`。網路管理員提供的簽章 manifest、grant、revoker、key binding、status、peer-hop、peer 和 fence 證據放在可選的 `[core.control]`。

## 位址模式、BUSINESS 與路由

Core 設定 `[addressing].dynamic = true` 並提供非空規範 `pool`（IPv4 CIDR、host bits 為零、`8..=32`、至多 16 筆且互不重叠）時啟用動態位址池；Core 進程級位址池 owner 負責分配、ACK、續租、釋放與隔離回收，靜態預留位址不可落入動態池。靜態模式使用 `dynamic = false` 與 `static = ["<ip>/32=<device>"]`。

`[business]` 在 Core 和 Edge 上啟用 ATTACH 後的加密 IPv4 UDP/TCP 資料面，預設 `enabled = true`。`allowed-udp-ports` / `allowed-tcp-ports` 均為空（預設）時放行 overlay 成員之間的全部非分片 IPv4 流量，任一非空即為嚴格白名單（每項 `1..=65535`，各至多 64 項）；白名單 ACL 允許非零來源連接埠存取列出的服務連接埠 `P` 並只放行已放行請求的反向流（有界流表追蹤），未授權目的連接埠與偽造回程拒絕，未列出連接埠、協定與 IP 分片不轉發。`renew-before-seconds` 預設 `20`（`1..=3600`），控制動態 Edge 提前續租窗口。

`route-grant`、`route-grant-authorization`、`route-grant-mldsa65` 是三鍵一組的可選簽章路由授權（base64 envelope/根授權候選 + 小寫 hex 根授權簽名），由 RouteAuthority 簽發並在運行時驗簽後產生路由計畫。`[routing]` 的 `accept`/`advertise`（規範 IPv4 前綴 `8..=32`，各至多 64 條）和 `accept-overlay` 表達本機路由意圖並配合已驗證 `RouteGrant` 使用；`allow-default = true` 與 `0.0.0.0/0` 仍會被拒絕。位址與路由由會話綁定的 Linux guard 負責安裝、回滾與退出清理。

`[enrollment]` 線上模式需 `enabled = true`、`mode = "online"` 與 `[node].enrollment-grant` 以及對應 journal/OID/TTL 欄位成組出現；標準離線預簽發部署保持預設 `enabled = false`。

## 設定命令

```sh
boreas config check /etc/boreas/node.toml
boreas config show /etc/boreas/node.toml --redacted
boreas config digest /etc/boreas/node.toml
boreas /etc/boreas/node.toml
```

`check` 驗證 TOML 結構、欄位名稱和型別。`show --redacted` 顯示已遮蔽機密值的設定；`digest` 輸出標準化摘要。啟動節點時將設定路徑作為唯一位置參數。

快速產生一套隔離的單 Core + Edge 實驗材料（每次產生全新測試根，僅供實驗環境）：`boreas config provision-core <out-dir> [<core-state-dir>] [--advertise <endpoint>] [--port <port>] [--validity-hours <N>] [--static]`（僅 Linux `openssl-inner-tls` 建置；`<core-state-dir>` 須對應 Core 實際狀態根）。預設同時產生動態 Core 與 Edge；加上 `--static` 則產生不含動態材料的純靜態 Core 與相符 Edge。`issue-dynamic-edge` 仍要求動態 Core；追加靜態 Edge 使用 `issue-static-edge`，位址預留寫入 Core 狀態根的獨立預留儲存（Core TOML 只保留指名 Edge 的一條預留），紀錄經 `admit-edge` 安裝後，執行期會複驗預留與簽章指派一致。
