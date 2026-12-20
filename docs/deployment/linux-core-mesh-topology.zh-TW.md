# Boreas v4 Core 網路拓撲

本頁介紹 Core 作為網路入口的部署方式，以及 Edge 與 Core 的連線關係。使用一台 Core 搭配多台 Edge；每台 Edge 透過自己的 `endpoint` 連線至指定 Core。

```text
                    ┌──────────────┐
                    │    Core A    │
                    │ 10.20.1.1    │
                    └───┬──────┬───┘
                        │      │
                    Edge 1  Edge 2
                    10.20.1.20 10.20.1.21
```

## Core

Core 需要可存取的 listener、Core 節點材料、網路信任材料、位址設定和路由策略。單一 Direct listener 範例：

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
root-pin = "<64 位小写十六进制网络根指纹>"
policy = "<base64 签名策略>"

[core.control]
manifest = "<signed-control-manifest>"
manifest-ed25519 = "<ed25519-signature>"
manifest-mldsa65 = "<mldsa65-signature>"
grants = ["<signed-grant>"]
revokers = ["<signed-revoker>"]
key-bindings = ["<signed-key-binding>"]
status = ["<signed-status>"]
peer-hops = []
peers = []
fence = "<signed-fence>"

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"

[addressing]
dynamic = false
pool = []
static = ["10.20.1.20/32=edge-a", "10.20.1.21/32=edge-b"]

[routing]
accept-overlay = false
accept = []
advertise = []
```

`[core.control]` 放置網路管理員提供的簽名公開控制材料。`advertise` 使用其他節點可連線的主機名稱或 IP 位址。

## Edge

網路管理員為每台 Edge 簽發靜態位址許可，並在 Core 的 `[addressing].static` 表保留對應位址。Edge 的 `address` 必須符合該許可。

```toml
version = 4
instance = "edge-a"
endpoint = "direct://203.0.113.10:7443"
address = "10.20.0.10/32"

[credential]
private = "<edge-private-credential>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64 位小写十六进制网络根指纹>"
policy = "<base64 签名策略>"

[routing]
accept-overlay = false
accept = []
advertise = []
```

## WSS 模式

將 listener 的 `transport` 設為 `wss`，`address` 綁定 Core TLS socket，`advertise` 填 Edge 可訪問的 WSS URL。提供 `certificate-chain` 和 `private-key`，Edge `endpoint` 路徑須與 `advertise` URL 路徑相同（`random-path` 僅 WSS 可設 `false`，`true` 拒絕；Direct 上任何值都拒絕）；需讓瀏覽器以無 Upgrade 頭 GET/HEAD（常用 `/`）取得內建頁面時才設 `fallback-page = true`。DNS、憑證、雙端設定與排錯步驟見[完整 WSS 教程](wss.zh-TW.md)。

## Multi-Core 拓撲

Core mesh 不是多填幾個 Edge URL 就會形成。每個 Core 都需要獨立 Core 身分及網路授權的 `[core.control]` peer 條目；網路授權方也要提供相符的 peer-hop、peer 證據及 fence/撤銷狀態。每台 Core 使用自己的 v4 設定，所有 Core 都安裝網路簽發的 multi-Core 材料。共享入口只接受已設定的 Edge 或 Core peer；遠端角色依據 TLS 驗證身分選擇，不依賴對端自報 endpoint 名稱。

部署前為每台 Core 分配唯一 Core ID 和唯一 listener socket；檢查 peer 證據屬於相同 network、代際一致，並備妥要求的撤銷協調狀態。啟動 Core 節點後再啟動 Edge；從服務日誌檢查協調與 readiness，再驗證預期 Edge-to-Edge 路由。Edge `endpoint` 每份設定只選一個 Core；列出多個位址不會自動提供 failover。

## 分節點部署與驗收

1. 準備 Core 身分及網路簽發的控制材料。
2. 為每台 Edge 預留不同靜態 overlay 位址，並簽發相符許可。
3. 每個節點只保存自己的私鑰；按 v4 契約分發公開簽章授權材料。
4. 對每份設定執行 `boreas config check`。
5. 放行公告的 TCP 連接埠，先啟動 Core，再啟動 Edge。
6. `[routing]` 目前僅是結構欄位：Edge 因缺少 `RouteGrant`/`RouteOwnership`，非空路由意圖會以 `E_RUNTIME_ROUTE_AUTHORITY` 拒絕啟動；Core 也不會將設定路由即時發布。不要將本指南視為 Edge-to-Edge 轉發已可用。

參閱[設定參考](../config/README.zh-TW.md)、[WSS 教程](wss.zh-TW.md)、[雙機部署](README.zh-TW.md)和[安裝指南](INSTALL.zh-TW.md)。


## 產生 Core mesh 材料

每台 Core 使用獨立私鑰、Core ID 和 generation。在新 Core 安全環境執行 `boreas pki core-request ...`，只把公開 request 交給離線網路 CA；CA 以 `core-authorize` 簽發 roots/grant，新 Core 再用 `core-sign-lsa` 產生公開 LSA。確切範例參數見[身分材料教程](../enrollment/README.zh-TW.md)。私鑰不得隨 request 或 LSA 分發。將 peer-hop、peer、fence、revocation 和 generation 相符證據放入各 Core 的 `[core.control]`，逐台執行 `boreas config check`；先啟動 Core、確認 reconciliation/LSA，再啟動 Edge。
