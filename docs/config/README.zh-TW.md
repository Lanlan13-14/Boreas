# Boreas v4 設定參考

v4 設定檔以 `version = 4`（TOML 整數）開頭。**角色由檔案形狀判定，而非宣告**：
頂層含 `endpoint` 且不含 `[node]` 的檔案是 Edge；含 `[node]` 且不含 `endpoint`
的檔案是 Core；兩者皆有或皆無 → `E_ROLE_AMBIGUOUS`。每個節點只保存自己的私有
憑證（Edge 在 `[credential]`，Core 在 `[node]`）。

驗證器（`crates/boreas-cli/src/config/v4/schema.rs`）以逐層白名單檢查欄位、型別、
列舉、範圍、地址規範與角色禁區：任何未列出的鍵在每一層都被拒絕，未知鍵路徑
報告為其父路徑下的 `*`，錯誤輸出不回顯使用者輸入。

## 設定命令與信任邊界

```sh
boreas config check  /etc/boreas/node.toml
boreas config show   /etc/boreas/node.toml --redacted
boreas config digest /etc/boreas/node.toml
boreas /etc/boreas/node.toml
```

依 `check → show --redacted → digest → start` 順序執行。

- **`check` 只做結構驗證**（`cli.rs` / `load.rs` / `schema.rs`）。它只確認文件形狀、
  型別、範圍、地址規範與角色禁區合法，輸出 JSON：`verified_signatures: false`、
  `runtime_started: false`、`ready: null`，`not_verified` 明確列出
  `credential-encoding`、`signature`、`grant-scope`、`policy-authorization`、
  `runtime`。成功輸出 JSON 在有 SHA-256 後端時含有 `config_hash` —— 本身即敏感值：請勿上傳公開 CI 制品/日誌，只記通過與否、錯誤碼與路徑。它不驗證 `[hop]` 材料的編碼完整性與簽名，也不檢查憑證內容。
- **材料解碼與驗算在啟動路徑**：`boreas <path>` 先執行同樣結構驗證，再於
  `material.rs` 分兩步處理：`Material::from_config` **只做解碼與結構驗證**
  （嚴格 base64/十六進位/PEM 解碼、角色鍵集、PEM 信封、roots bundle 結構、
  root-pin 相等性、Core/Edge 陳述形狀），**不做密碼學驗簽**；
  `provision(now_us)` 才在呼叫方提供的可信 UTC 時間下執行簽名/授權檢查
  （網路策略簽名、身份 CA 信任錨、initial access、雙 hop 綁定、CoreOperational
  grant 範圍、revocation 範圍、靜態指派與有效窗）。得到的 `readiness` 恆為
  `MaterialOnly` —— 構造出具名 hop 客戶端，但不是「完整節點可啟動」的宣告。
  動態地址 Edge 與 enrollment 由啟動門拒絕（見下文）。
- **`show` 必須顯式帶 `--redacted`**，不帶則直接拒絕（`E_CONFIG_USAGE`，連檔案
  都不讀）。脫敏輸出首行固定為
  `# REDACTED v4: secret fields emptied; this file is not a loadable configuration`：
  私有憑證、grant、TLS 私鑰為空字串；`root-pin`、`policy`、`certificate-chain`
  按「未解析的不透明 blob」同樣清空（避免誤放憑證經此洩漏）；`[hop]` 的字串/整數
  葉與結構化欄位（網路 ID、locator、綁定地址、CIDR、device id、limits）原樣輸出；
  `[core.control]` 的葉子全部脫敏；省略欄位按預設值展開；鍵序為合約規範序。
  輸出是合法 TOML 結構，但**不可載入**（空值會被 schema 拒絕）。
- **`digest` 輸出 `sha256:<hex>`**：對合約規範化後的完整文件（含每個 secret 的真實
  位元組）求 SHA-256。無 `openssl-inner-tls` feature 時無雜湊後端
  （`E_HASH_UNAVAILABLE`），`check` 中 `config_hash: null, hash_backend: "unavailable"`。
  註解、格式、分片名、單檔/目錄布局不影響 digest；`show` 永不輸出 digest。
  digest 對 secret 是等值判據（equality oracle）：
  `config_hash_scope: "local-sensitive-do-not-publish"` —— **不可記錄、發佈或外傳**，
  僅本地用於變更記錄與比對。
- 目錄形式檔案有額外護欄（`source.rs`）：成員至多 32 個；檔案恆為 `0600`（目錄
  `0700`），屬主為 root 或有效使用者，無群組/全域寫位，路徑及祖先均不可為
  symlink，並以 TOCTOU 安全方式 reopen。**Edge 必須是單檔**（目錄 →
  `E_DIR_EDGE_SINGLE_FILE`）；Core 允許目錄分片（合併後仍按同一 schema 驗證），
  分片名與布局不進入 digest。
- 其他入口：`check/show/digest` 只接受原生 v4；`legacy-review`/`legacy-candidate`
  已退役直接拒絕（`E_LEGACY_PARSER_UNAVAILABLE`，不讀路徑）；`legacy-verify`
  僅接受已獨立評審過的 v4 候選，不解析任何舊版本來源。

`check` 拒絕以 JSON（`{"errors":[...]}`）輸出，無使用者輸入回顯；`show`/`digest`
拒絕走 stderr。排錯見文末錯誤索引。

## 功能能力索引（先看這個，知道有什麼能用）

| 你想做的事 | 支持情況 | 在哪配 |
|---|---|---|
| Edge 用域名連 Core（WSS） | 支持：`endpoint`/`advertise` 可寫 DNS hostname，撥號時用系統解析器解析（A/AAAA） | Edge `endpoint`、Core `[[listen]].advertise` |
| 用 CNAME 指向 Core | DNS 層支持：營運方在 DNS 管理端配 CNAME/A/AAAA，系統解析器跟隨別名解析；程序沒有單獨 CNAME 配置，解析結果必須指向可達 Core | DNS 管理端（不在 TOML 裡） |
| WSS 遇到 HTTP 重定向 | 支持 301/302/307/308，最多跟隨 5 次；禁止 wss→ws 降級；循環拒絕；每次跟隨重新撥號+TLS+升級 | 不用配，客戶端自動跟隨 |
| 域名解析出多個 IP | 系統解析器結果去重，最多取 16 個；每批最多 4 個 TCP 握手競速，首個成功後 25ms 內選最快 TCP 連線（非 ICMP RTT 或 TLS/HTTP 總延遲；單批 500ms）。TLS/upgrade 只在勝者上進行，後續失敗不回退同批其他 IP | 自動，無須設定 |
| 瀏覽器打開 WSS 地址看到內建頁 | `fallback-page = true` 時，不帶 Upgrade 頭的 GET/HEAD（任意合法路徑，常用 `/`）回傳內建靜態頁；不發重定向 | Core WSS `[[listen]].fallback-page` |
| Direct 用域名 | 支持：Edge `endpoint` 與 Core `[[listen]].advertise` 可寫 `direct://域名:端口`，撥號時系統解析器解析（A/AAAA/CNAME），多 IP 與 WSS 完全同一邏輯（最多 16 個去重地址、每批最多 4 個競速、非阻塞 TCP 競速選最快，不做 HTTP/TLS 重定向）；`--advertise direct://域名:端口` 同樣適用於 `provision-core`（綁定 `0.0.0.0:端口`） | Edge `endpoint`、Core `[[listen]].advertise`、`provision-core --advertise` |
| Core 監聽寫域名 | 不支持：`listen.address` 只接受 IP:port 字面量 | — |
| 隧道路徑隨機化/輪換 | 不支持：沒有 `random-path` 路徑控制；路徑只由 `advertise`/`endpoint` 決定 | — |
| 靜態位址分配 | 支援：Edge `address` 與 Core `[addressing].static` 預留及簽章指派一致 | Edge `address`、Core `[addressing]`、`[hop]` 靜態指派 |
| 動態位址租約 | 支援：Core 進程級位址池 owner 負責分配、簽章 ACK、持久化、續租與釋放 | Core `[addressing].dynamic`/`pool`、雙端動態 `[hop]` 材料 |
| BUSINESS IPv4 轉發 | 支援：明確啟用 `[business]` 後，經 E2E 加密、ACL 與簽章 `RouteGrant` 在 Linux TUN 轉發 UDP/TCP | `[business]`、`RouteGrant`、Linux TUN |

> 域名 / DNS / 重定向屬於 **endpoint 連接層**（`advertise`/`endpoint` locator，
> Direct 與 WSS 都可寫域名）；Edge 的 `address = "10.20.1.20/32"` 始終是
> overlay 地址，與 locator 域名無關。
>
> **安全邊界**：域名只作為尋址入口。連線建立後仍通過根簽名 `core-hop`
> 公鑰指紋嚴格認證目標 Core（ML-DSA 證書 SPKI 校驗並與 `core-hop` 綁定），
> 因此 DNS 劫持/污染只能導致連不上（可用性風險），不能讓偽造 Core 通過認證。

## Edge 最小結構樣例（schema fixture）

下文 TOML 與 schema 測試的正向 fixture **逐字一致**：通過 `config check` 的結構驗證；為 fixture，不可執行（憑證、pin、policy 皆為假字串）。

```toml
version = 4
endpoint = "direct://203.0.113.10:7443"

[credential]
private = "fixture-credential-not-a-real-key"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "fixture-root-pin"
policy = "fixture-policy"
```

欄位角色：

- `endpoint` (Edge 必填、Core 禁止)：`direct://IP或域名:port` 接受 IP 字面值或 DNS hostname（撥號時解析，多 IP 競速與 WSS 相同邏輯；不做 HTTP/TLS 重定向），`wss://host[:port][/path]` 接受 DNS hostname 或 IP；WSS 默认端口 443。DNS 由系统 resolver 解析 A/AAAA，CNAME 在 DNS 控制台配置，TOML 没有 CNAME 字段。TLS 以原 hostname 校验证书；IP 字面值按 IP SAN 校验。locator 最长 1024 ASCII 字节；禁止 query、fragment、userinfo。必须与 Core 的 `advertise` 完全相同。
- `address`（可選）：靜態 overlay 地址，須為規範化 `/32` 主機地址
  （`E_ADDRESS_NOT_HOST32`）。填寫時必須與 Core `[addressing].static` 中同一簽章指派條目一致；
  省略時走動態租約路徑，Edge 攜帶完整簽章動態 `[hop]` 束與 `[credential]` 裝置私鑰，由 Core 進程級位址池 owner 發放租約。
- `instance`（可選，預設 `"default"`）：≤32 字元，首字元為小寫字母或數字，其餘小寫
  字母/數字/`-`（`E_CANONICAL_FORM`）。
- `wss-ping-interval-seconds` / `direct-ping-interval-seconds`（可選）：保活間隔，
  1..=86400 秒。Edge 按 endpoint 傳輸二選一：Direct endpoint 上出現 wss 欄位 →
  `E_WS_KEEPALIVE_SCOPE`，WSS endpoint 上出現 direct 欄位 → `E_DIRECT_KEEPALIVE_SCOPE`。
- `[credential].private`（Edge 必填，secret 位元組上限）：本節點私有憑證，只由本節點
  讀取；schema 只做長度/NUL/控制字元檢查，不驗證編碼與歸屬。
  `[credential].certificate`（可選，公開 blob）：身分憑證 PEM 內容。
- `[trust].network`：16 位元組網路 ID，恰 32 位小寫十六進位。
- `[trust].root-pin`：公開 blob，上限 512 位元組；`Material::from_config` 將其按
  32 位元組小寫十六進位解碼並與 roots bundle 網路根指紋做相等性檢查（解碼/結構
  驗證，不驗簽）；`provision(now_us)` 才以之作信任錨驗簽。結構層只保證非空、
  無控制字元。
- `[trust].policy`：公開 blob，上限 32 KiB；`Material::from_config` 在上限內按
  base64 解碼策略 TBS（解碼/結構驗證，不驗簽）；結構層不解析；簽名驗算在
  `provision(now_us)`。
- `[business]`：可選，Core 與 Edge 皆可設定，預設 `enabled = true`；啟用加密 UDP/TCP 資料面、ACL 與 `RouteGrant`，見「BUSINESS 資料面與路由」。
- `[routing]`：見「BUSINESS 資料面與路由」。
- `[hop]`：公開簽名材料（鍵白名單按角色），見「`[hop]` 材料」。

Edge 禁止出現 `[[listen]]`、`[addressing]`、`[enrollment]`、`[limits]`、`[core]`
（`E_ROLE_SECTION_FORBIDDEN`）。

## Core 最小結構樣例（schema fixture）

同理，與 schema 測試正向 fixture 逐字一致，只通過結構驗證、不可執行：

```toml
version = 4

[node]
role = "core"
private = "fixture-node-private"
root-grant = "fixture-root-grant"
revocation-grant = "fixture-revocation-grant"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "fixture-root-pin"
policy = "fixture-policy"

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"
```

欄位角色：

- `[node].role`：只接受字面 `"core"`（`E_ENUM`），其餘一律拒絕。
- `[node].private`：Core 私有憑證（secret 位元組上限）。
- `[node].root-grant` / `[node].revocation-grant`：必填公開 grant 材料，各 ≤16 KiB；不是金鑰。`root-grant` 是此 Core 的身份授權來源；`revocation-grant` 授權 Core 使用已簽發的 Edge 撤銷範圍。結構層只查非空/控制字元，不猜編碼；簽名私鑰在 `[node]`，`[core.control]` 不放私鑰。
- `[node].enrollment-grant`：可選，且與 `[enrollment]` 緊密耦合（見下文
  「Enrollment」精確規則；`E_UNUSED_SECRET` / `E_MISSING_FIELD` 強制耦合）。
- `[node].certificate`：身分憑證 PEM
  內容。
- `[[listen]]`（必填；1–2 筆）：每筆恰選 `direct` 或 `wss` 之一；每種傳輸至多一筆，
  兩個 listener 須綁定不同 socket。`address` 為字面 IPv4/IPv6 socket 且埠非零
  （拒 port 0、群播/廣播、IPv6 scope id）；`advertise` 為 Edge 撥號的公開 locator，
  其 scheme 須與 transport 一致（`E_ENDPOINT_ADVERTISE_MISMATCH`）。若兩 listener
  同埠且無法證明不重疊（任一側通配，含 `::ffff:0.0.0.0`）→
  `E_CORE_LISTENER_BIND_OVERLAP_UNPROVEN`，兩種傳輸請綁不同埠。
- `certificate-chain` / `private-key`（僅 WSS listener，PEM 內容非檔案路徑）：
  兩者皆有或皆無（`E_LISTENER_CREDENTIAL_PAIR`）；Direct listener 上出現 TLS 材料 → `E_LISTENER_FIELD_SCOPE`。
- `fallback-page`（僅 WSS listener，預設 `false`）：見「WSS 回落頁」。
- `random-path`（僅 WSS listener，預設 `false`）：`false` 僅在 WSS 接受；
  `true` 為 `E_FEATURE_PENDING`；Direct 上任何值皆為 `E_LISTENER_FIELD_SCOPE`。
  見「WSS 回落頁」。
- `[addressing]`（可選，預設 `dynamic = false`、pool/static 皆空）：見「靜態地址與 device id」。
- `[routing]`（可選）：見「路由」。
- `[enrollment]`（可選，預設 `enabled = false`）：見「Enrollment」。
- `[limits]`（可選；只在 Core）：`sessions` 1..=1024（預設 256）、`streams-per-session`
  1..=64（預設 64）、`buffer-bytes` 1 MiB..=256 MiB（預設 32 MiB）。此段可編輯：改 Core 設定後重啟 Core 生效（簽發時亦可用 `provision-mesh --limits-sessions`／`--limits-streams-per-session`／`--limits-buffer-bytes` 寫入）。`sessions` 只在啟用 BUSINESS 的多-session Core 強制（ATTACH 前預留名額，達上限拒絕新 Edge；業務禁用單-session 路徑不受影響）；`streams-per-session` 成為 HELLO 的 `max_streams`（Core ACK 另按對端通告裁剪，即協商值）；`buffer-bytes` 是每會話接收/緩衝預算：等比例縮放 HELLO 的 `conn_window`、`stream_window` 與 BUSINESS 等 lane 上限（32 MiB 基線與歷史契約逐位一致，1 MiB..=256 MiB 均合法，`max_frame` 不變），Core ACK 按對端通告裁剪，協商值直接成為會話信用帳本的 lane 上限，超額在途位元組被拒絕。
- `wss-ping-interval-seconds` / `direct-ping-interval-seconds`（可選）：Core 可撥
  兩種傳輸，故兩者皆有效；省略即該傳輸預設值。

Core 禁止頂層 `endpoint`、`address`、`[credential]`（`E_ROLE_SECTION_FORBIDDEN`），
且至少需一個 listener（`E_CORE_LISTENER_COUNT`）。

## `[hop]` 材料（結構 vs 驗算）

`check` 之後，`[hop]` 的存在仍只是外形不透明的 payload：schema 強制角色鍵白名單
（Edge/Core 清單不同）、葉型別（只許字串/整數）、大小與控制字元 —— 因此巢狀在
`[hop]` 下的 include/path/override 擴充也會被 `check` 拒絕。真正解碼與密碼學驗算
都在啟動時，且分工須分清：`Material::from_config` 只做解碼與結構驗證（嚴格帶
padding 標準 base64、定長小寫十六進位簽名與 root-pin、單一有界 PEM 區塊、roots
bundle 結構、root-pin 相等性、陳述形狀），**不驗任何簽名**；`provision(now_us)`
以 caller 提供之可信時間做簽名/授權檢查（網路策略與策略摘要、roots bundle、
identity CA 錨、initial access、雙 hop 綁定、CoreOperational grant 範圍、
revocation 範圍、靜態地址指派或動態位址束含有效窗）。**`check` 不驗算其中任何一項。**
動態 Edge 省略 `static-assignment*`，改帶完整 21 鍵動態束；完整鍵名與編碼見 [v4 設定契約](../config-v4-contract.zh-TW.md) 與英文詳表。

鍵集按角色不同 —— Edge 表含 `roots`、`identity-ca`、`policy-mldsa65`、
`core-id`、`core-generation`、三個 `core-hop-*`、`access*`、`edge-device-id`、
`edge-identity-generation`、`edge-hop*`、`core-operational` 與 `operational-*`、
`static-assignment*`；Core 表另含 `revocation-*`、`membership`、`local-identity`
與 `identity-authority*`（後五者要嘛全有要嘛全無）。已簽靜態地址指派 TBS 必須
覆蓋 Edge 自身地址（Edge 側驗算器由所設 `address` 餵給）；未簽地址不予替代。

## 地址分配與 device id

- **Edge** 自宣告靜態地址：`address = "10.20.1.20/32"`（`/32` 後綴必填）。
- **Core** 以 `[addressing].static` 中的 `<address>=<device>` 字串預留 —— 例如
  `static = ["10.20.1.20/32=edge-a"]`。（舊文件曾以 `=1` 示範此欄；device 段為識別字串，非數字 id。）
- **Device id 合約**：device 段是小寫識別字：≤64 字元，首字元小寫字母或數字，
  其餘小寫字母/數字/`.`/`_`/`-`（`Edge-A` 被拒）。文件層面上，地址與 device 在
  `[addressing].static` 內各須唯一（`E_STATIC_DUPLICATE`），僅文件內檢查。**數字
  device id** 是另一概念：Edge 的 `[hop].edge-device-id` 必須為非零 `u16`，並在
  材料層與已簽 edge-hop/身分證明中的 device id 相符。
- Edge 的 `address` 須與 Core `[addressing].static` 條目的地址 **文字相符**（解析後
  皆為規範 `/32`）—— Core 預留與 Edge 宣告來自同一份已簽靜態地址指派證據
  （網路管理員簽發）；僅文字自符並非授權本身。
- `[addressing].pool` 為規範 IPv4 CIDR（host bits 為零、前綴 8..=32、至多 16 筆、
  兩兩不交，`E_POOL_*`）；pool 僅在 `dynamic = true` 時有意義
  （`E_POOL_REQUIRES_DYNAMIC` / `E_MISSING_FIELD`），static 條目不可落入 pool
  （`E_STATIC_IN_POOL`）。Core 啟用 `dynamic = true` 時須配置非空 `pool`；Core 與動態 Edge 的 `[hop]` 必須攜帶完整的 21 鍵簽章動態束（directory、fence、device-identity、issuer 授權、epoch、租約時長與獨立 pin 的防回滾 head），動態 Edge 另需 `[credential].device-mldsa65-private`。

**多 CDN 域名與故障切換（WSS 和 Direct 均可用）**：首選仍寫在 `endpoint`（例如 `wss://cn-cdn.example.com/tunnel`），備選域名寫在 `endpoints = ["wss://global-cdn.example.com/tunnel", ...]`。規則：`endpoints` 所有項目必須與 `endpoint` 同 scheme（不可混用 WSS 和 Direct），互不重複，含 `endpoint` 最多 8 個。切換行為：若遇到網路/路徑類失敗（DNS 失敗、連線超時、TLS 外層失敗、WS 升級失敗），同一輪內立即嘗試下一個備選域名；所有候選都失敗後才進入指數退避，下一輪重新從首選開始。身份/信任/准入拒絕類錯誤絕不換域名，立即失敗。每個候選用各自域名做 TLS SNI 和 HTTP Host；Core 身份仍由根簽名的 `core-hop` ML-DSA 公鑰指紋驗證。外層 TLS 驗證每個候選域名的憑證（CDN 邊緣憑證或受信 SAN）。不配置 `endpoints` 時行為與雜湊不變。

## `advertise-aliases` — 字串陣列 / listener / 預設 `[]`

同一監聽 socket 額外服務的公開域名列表（用於一臺 Core 套多個地域 CDN）。每個別名必須與 `advertise` 同 scheme；WSS 別名還必須與 `advertise` 同連接埠和路徑；不可重複，含 `advertise` 最多 8 個。Core 只開一個本機 socket（`address`），不可為同一 transport 寫多條 `[[listen]]`。所有域名會簽入 `Endpoints`，`issue-dynamic-edge` / `issue-static-edge` / `invite` 簽出的 Edge 會自動帶 `endpoints` 備選。`provision-core` 可重複傳 `--advertise-alias <wss-url>`。

## WSS 回落頁

WSS listener 設 `fallback-page = true`（預設 `false`）時，瀏覽器送出不帶 Upgrade 頭的普通
HTTP **GET 或 HEAD**（任意合法路徑，排查常用 `/`）可取得編譯進程式的不可變靜態頁（identity 回應為預計算位元組
切片）。特性（均依實作 `http_fallback.rs`、`ws.rs`）：

- **僅 WSS listener**：Direct listener 上的 `fallback-page` → `E_LISTENER_FIELD_SCOPE`。
- **任意合法目標的 GET/HEAD（無 Upgrade 頭）都得此頁**，無 body、無其他方法；其餘一律統一拒絕。排查時常用 `/`，但頁面不限根路徑。
- 隧道不受影響：Edge 連到**所設 WebSocket 路徑**並完成一般 upgrade。頁面無 tunnel
  session、不讀外部檔、不執行腳本、不代理請求 —— 它**不是隧道，也不是身分驗證
  成功訊號**；身分/named-inner-TLS 檢查與網路授權不受影響。
- 安全/除錯含義：啟用後，能連到 WSS 埠者可輕易取得此頁；頁面本身不驗證身分或網路授權；回應不帶身分、不洩漏部署設定（不暴露版本資訊、
  憑證路徑或節點資訊）。關閉時此類請求以 `BadUpgrade` 拒絕（舊分類），而非回 200。
- **關於 `random-path`**：目前 v4 schema 裡 `random-path` 不是可用的路徑控制設定。
  在 WSS listener 上，`random-path = false` 是唯一被接受的值（模型固定為 false）；
  `random-path = true` 無條件拒絕（`E_FEATURE_PENDING` ——「尚無 entry-path 管理
  runtime」）。在 Direct listener 上該鍵**根本不可出現**：`random-path = false`
  同樣被拒（`E_LISTENER_FIELD_SCOPE`）。因此 `random-path = false` 不能說成
  「普遍接受」，只能說「僅在 WSS 接受」。隧道路徑只由 `advertise` 與 Edge
  `endpoint` 決定，此欄位不會輪換或隨機化路徑；先前文件中
  `random-path = "/tunnel"` 的樣例對 schema 而言已是無效 TOML。
- **WSS 重定向（客戶端自動，不用配）**：撥號升級回 301/302/307/308 且 Location 非空時，重新撥號+TLS+升級，最多 5 次；禁止 wss→ws 降級，循環拒絕。與 `random-path` 無關；Core fallback 頁不發重定向。
- 部署步驟（DNS、憑證、WSS listener、curl 除錯）見
  [完整 WSS 教程](../deployment/wss.zh-TW.md)。

## BUSINESS 資料面與路由

### `[business]`（Core 與 Edge 可選，預設開啟）

`[business]` 啟用 ATTACH 完成後的加密 TUN 資料面。預設啟用：Core 與 Edge 在租約/位址許可提交與 TUN 安裝後建立 PQ E2E 加密的 BUSINESS 會話轉發 IPv4 UDP/TCP；只有明確寫 `enabled = false` 時才不轉發業務封包。

```toml
[business]
enabled = true
allowed-udp-ports = [51820]
allowed-tcp-ports = []
renew-before-seconds = 8
route-grant = "<base64 RouteGrant envelope>"
route-grant-authorization = "<base64 root authorization>"
route-grant-mldsa65 = "<lowercase hex signature>"
```

- `enabled`：布林，預設 `true`。
- `allowed-udp-ports` / `allowed-tcp-ports`：整數陣列，每項 `1..=65535`、各至多 64 個並自動去重；**兩個列表都為空（預設）表示允許 overlay 成員之間的全部非分片 IPv4 流量**；任一列表非空即成為嚴格的服務連接埠白名單，需要限制連接埠的部署必須明確列出。ACL 精確匹配會話雙端 overlay IP 與協定，並將每個列出連接埠 `P` 視為服務連接埠：任一端可用任意非零來源連接埠連向對端 `P`；已放行請求記錄在有界流表（最多 4096 筆，滿時淘汰最舊）中，只放行這些已放行請求的精確反向四元組回包。偽造 `sport=P` 發往未請求目的連接埠（如 `9999`）、未列出連接埠/協定、非 IPv4 與 IP 分片封包皆拒絕。
- `renew-before-seconds`：整數秒，`1..=3600`，預設 `20`。動態 Edge 在租約接近到期時經同一加密會話的 ADDRESS lane 續租，先持久化新狀態再更新會話綁定；釋放或租約到期會觸發清理。
- `route-grant`：可選的 base64 `RouteGrant` envelope。不填時僅安裝根簽章網路策略中的 overlay 網段路由，其他前綴一律需要 `RouteGrant`。一旦填寫，必須同時填齊三個鍵：`route-grant`（envelope）、`route-grant-authorization`（base64 根授權候選）與 `route-grant-mldsa65`（小寫 hex 根授權簽名）；由網路 RouteAuthority 簽發。運行時會重新驗根授權與 `RouteGrant` 的 ML-DSA-65 簽章、issuer 權限、有效期與 IPv4 前綴，並據此產生路由計畫。預設路由 `0.0.0.0/0` 永不作為轉發路由安裝。

### `[routing]`

- `accept-overlay`（布林，預設 `false`）：是否接受覆蓋本機 overlay 的路由意圖。
- `accept` / `advertise`（規範 IPv4 CIDR 陣列，host bits 為零、前綴 `8..=32`，各至多 64 筆且不可重複，預設空）：本機希望接收或公布的前綴意圖。實際安裝路由取本地 `accept` 與已驗證 `RouteGrant` 前綴的**子前綴交集**（互不相交則拒絕），並綁定當前會話主體 `device_id`，靜態與動態 Edge 共用此規則。
- `allow-default` 必須維持 `false`（`true` 報 `E_DEFAULT_ROUTE_UNSUPPORTED`）；`0.0.0.0/0` 同時被前綴下限拒絕（`E_ROUTE_PREFIX`）。

位址與路由由綁定會話的 Linux 路由 owner（`LinuxNetGuard`）管理，負責安裝、失敗回滾與退出清理。所有 `<...>` 必須換成同一 `network`、Core、Edge 身分對應的真實簽章材料；`config check` 只驗結構，簽章驗算在 `boreas <config>` 啟動時進行。

## Enrollment

`[enrollment]` 與 `[node].enrollment-grant` 的精確耦合（`schema.rs::enrollment()` +
`parse_core_document`）：

- 需要 `enabled = true` **且** `mode = "online"` **且**存在 `[node].enrollment-grant`。
- `state`（單一相對 journal 檔名，≤64 位元組，無分隔符/上層目錄/隱藏名）、
  `csr-pop`（閉集選項，唯一接受 `"mldsa65-pkcs10"`；舊鍵 `csr-pop-oid` 為未知欄位且無別名）、
  `identity-ttl-seconds`（60..=86400）在 `enabled = true ∧ mode = "online"` 時皆必填。
- `enabled = false` 卻設 `state`/`csr-pop`/`identity-ttl-seconds` → `E_UNUSED_SECRET`；
  `enabled = false` 卻有 `[node].enrollment-grant` → `E_UNUSED_SECRET`；
  `enabled = true` 但無 `mode = "online"`（含省略 `mode`）→ `E_ENUM`；
  `enabled = true ∧ mode = "online"` 卻無 `[node].enrollment-grant` → `E_MISSING_FIELD`。
- 標準部署使用 `enabled = false` 走離線預簽發材料路徑。線上入網材料與簽發端部署見[身分與網路材料](../enrollment/README.zh-TW.md)。

## 常見誤配

| 現象 | 多半錯在哪 |
|---|---|
| `check` 報未知欄位 | 拼寫/大小寫錯，或欄位放錯角色/層級 |
| `check` 報地址/前綴不規範 | 缺 `/32`、主機位非零、域名當綁定地址、port 0 |
| `check` 過但啟動報材料錯 | `[hop]` 解碼失敗（base64/hex/PEM、缺欄位、root-pin 對不上） |
| 啟動報簽名/授權錯 | 簽名不符、有效期外、grant 範圍錯、靜態指派蓋錯地址 |
| WSS 能連 Edge 連不上 | `advertise` 與 `endpoint` 主機/路徑不一致；憑證 SAN 未覆蓋域名；代理改寫 Upgrade 頭 |
| 域名解析不到或連錯機器 | DNS A/AAAA/CNAME 未指向可達 Core；先用系統工具驗證解析結果 |
| 瀏覽器有頁面但隧道不通 | 頁面與隧道無關；查 `[hop]` 簽名、policy、位址材料、HELLO 身分 |
| 隧道已連但業務封包不通 | 確認兩端 `business.enabled = true`、ACL 連接埠與來源/目的埠匹配、TUN 位址與路由已安裝、`RouteGrant` 有效 |
| 動態租約分配失敗 | 檢查 Core `dynamic = true` 與非空 `pool`、雙端 21 鍵動態束完整且綁定一致、Edge 裝置私鑰匹配、系統時鐘準確 |

## 參考

- [v4 設定合約](../config-v4-contract.zh-TW.md)
- [Core 與 Edge 部署](../deployment/README.zh-TW.md)
- [身分與網路材料](../enrollment/README.zh-TW.md)

## 附註

- 樣例中所有假值皆為 **fixture-only 佔位符**：結構合法、不可執行，亦非金鑰、密碼
  或編碼主張。
- 本頁每個鍵名已對 `schema.rs`、`material.rs`、`canonical.rs`、`cli.rs` 與
  `schema/tests.rs` fixture 在原始碼提交 `8bdfecf` 逐一核對；狀態性主張（如
  「fallback-page 已實作」、「動態地址與 `[business]` 轉發已接線」）對含 PR #11 的實作核對，
  非按計畫宣稱。
