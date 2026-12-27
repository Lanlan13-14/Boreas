# Boreas v4 Core 網路拓撲

本頁介紹 Core 作為網路入口、Edge 接入 Core 的拓撲，以及靜態位址與動態位址池在多節點情境下的設定方式。

```text
                    ┌──────────────┐
                    │    Core A    │
                    │ 10.20.1.1    │
                    └───┬──────┬───┘
                        │      │
                    Edge 1  Edge 2
                 靜態/動態租約   靜態/動態租約
```

## 單一 Core 與位址分配

Core 提供 listener、網路信任、位址池和路由策略；每台 Edge 透過 `endpoint` 選擇要連線的 Core。

### 靜態位址模式

- Core `[addressing]`：`dynamic = false`，在 `static` 為每台 Edge 預留唯一 `/32` 位址，例如 `static = ["10.20.1.20/32=edge-a", "10.20.1.21/32=edge-b"]`（等號後為小寫 device 標籤）。
- 每台 Edge 寫入對應 `address`，並在 `[hop]` 攜帶自己的憑據與覆蓋該位址的簽章 `static-assignment`。

### 動態位址池模式

Core 設定：

```toml
[addressing]
dynamic = true
pool = ["10.20.50.0/26"]
static = ["10.20.1.20/32=edge-a"]
```

- Core 的進程級 `DynamicPoolRuntime` 位址池 owner 在進程啟動時開啟一次（以 Core 狀態根下的磁碟 allocator 持久化為基礎），負責租約分配、簽章 ACK、續租、釋放、隔離期與回收。
- 每台動態 Edge 省略頂層 `address` 與 `static-assignment*`，攜帶綁定自身 `device_id` / `identity_generation` 的完整 21 鍵動態 `[hop]` 束，以及 `[credential]` 的兩個裝置簽章私鑰（`device-ed25519-private` / `device-mldsa65-private`）。
- 靜態預留與動態池可並存，但位址不可重疊（`E_STATIC_IN_POOL`）。每台 Edge 必須有獨立憑據與裝置身分，不得共用私鑰或 `device-identity`。

## Core 與 Edge 結構範例

Core（Direct）：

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
dynamic = true
pool = ["10.20.50.0/26"]
static = ["10.20.1.20/32=edge-a"]

[routing]
accept-overlay = false
accept = []
advertise = []

[business]
enabled = true
allowed-udp-ports = [51820]
allowed-tcp-ports = []
renew-before-seconds = 8
route-grant = "<base64 RouteGrant envelope>"
route-grant-authorization = "<base64 root authorization>"
route-grant-ed25519 = "<lowercase hex signature>"
route-grant-mldsa65 = "<lowercase hex signature>"
```

視網路需求在 Core 加入 `[core.control]` 與對應 `[hop]` 公開簽章證據（見[設定參考](../config/README.zh-TW.md)）。Edge 靜態模式寫 `address` 與 `static-assignment*`，動態模式省略後改帶動態束；兩者都可在檔案末尾加上與 Core 對應的 `[business]` 區塊。

## WSS 模式

Core listener 設 `transport = "wss"`，本機 `address` 綁定 TLS 連接埠，`advertise` 寫 `wss://主機名/路徑` 並提供 PEM `certificate-chain` / `private-key`。連向此 Core 的 Edge 將 `endpoint` 設為相同路徑的 `wss://主機名/路徑`。

`fallback-page = true` 讓一般瀏覽器看到內建頁面（用於檢查 DNS、TLS 與連接埠），與 WebSocket 隧道升級分開。`random-path` 僅 WSS 可寫 `false`（或不寫）。詳細步驟見 [WSS 雙機教程](wss.zh-TW.md)。

## 多 Core 拓撲與控制材料

Core mesh 不是多填幾個 Edge `endpoint` 位址就會形成。每個 Core 都需要獨立 Core ID、自己的私鑰，以及 network-authorized 的 `[core.control]` peer/peer-hop、fence、revocation 與 generation 相符的簽章證據。離線產生流程：

```sh
boreas pki core-request /secure/core-b-private 00112233445566778899aabbccddeeff 12 7 30
boreas pki core-authorize /secure/offline-ca /secure/previous-roots.pem core.request /out/authorized-roots.pem 12
boreas pki core-sign-lsa /secure/core-b-private /etc/boreas/roots.pem /out/core-b.lsa 7 1 300 11:12:500
```

私鑰留在各自 Core，只分發簽過名的公開 grant/LSA 與 `[core.control]` 證據（參數見 `boreas pki --help` 與[身分材料教程](../enrollment/README.zh-TW.md)）。

多成員 Core 啟動時會驅動 `ReconciliationScheduler` 並在 `synchronized` 門檻通過後服務接入。單份 Edge 設定一次選擇一個 Core `endpoint`，不代表自動 failover。跨 Core 業務路由分發、跨 Core 共享動態池與多會話並發 BUSINESS 泵等進一步工程項目集中列在[工程待辦清單](../engineering/dynamic-business-dataplane-backlog.md)。

## 分節點部署與驗收

1. 準備 Core 身分、listener、`[core.control]` 證據並選擇靜態預留、動態池或兩者並存。
2. 為每台 Edge 簽發獨立憑據與獨立 `device_id` 的靜態或動態材料。
3. 在 Core 與 Edge 上設定一致的 `[business]` 連接埠與 `RouteGrant` 材料，讓業務 socket 綁定方式符合 ACL。
4. 保持檔案 `0600`、目錄 `0700`，逐台執行 `boreas config check <file>`。
5. 放行各 Core listener TCP 連接埠；先啟動 Core，再啟動 Edge。
6. 在每台 Edge 上以 `ip -4 -o address show scope global` 找到 `boreas*` 介面的隧道 IP，並依[雙機部署 §4.3](README.zh-TW.md#43-驗證加密-udp-轉發與-acl) 驗證到 Core VIP 的加密回包。

參閱[設定參考](../config/README.zh-TW.md)、[WSS 教程](wss.zh-TW.md)、[雙機部署](README.zh-TW.md)和[安裝指南](INSTALL.zh-TW.md)。
