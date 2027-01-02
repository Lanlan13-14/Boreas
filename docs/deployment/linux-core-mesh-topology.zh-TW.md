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

- Core `[addressing]`：`dynamic = false`，`static` 恰好一條，且只能是 provision Core 時指名的首個命名 Edge 的 attach/bootstrap 切片，例如 `static = ["10.20.1.20/32=edge-a"]`（等號後為小寫 device 標籤）。它不是實際靜態 Edge 的 allowlist，不要把每台 Edge 都寫進 `static`。
- 每台靜態 Edge 寫入自己的 `address`（如 `"10.20.1.20/32"`），並在 `[hop]` 攜帶自己的憑據與覆蓋該位址的簽章 `static-assignment`；實際靜態位址由該簽章 `static-assignment` 與 Core 的 admission record（以 `admit-edge` 安裝）決定。只有首台命名 Edge 的 `address` 須與 `[addressing].static` 這條 bootstrap 記錄一致；其餘靜態 Edge 以 `boreas config issue-static-edge <core.toml> <out> --static-address <ip> --signing-dir <dir> --device-id <n>` 簽發（動態與靜態 Core 均適用）：它按 Core 狀態根在靜態預留儲存中原子預留位址與裝置（不改 Core TOML 的單條指名預留），隨後仍須以 `admit-edge` 安裝回傳的 admission record，執行中的 Core 複驗預留與簽章 `static-assignment` 一致後才放行。純靜態 Core 用 `provision-core --static` 產生。

### 動態位址池模式

Core 設定：

```toml
[addressing]
dynamic = true
pool = ["10.20.50.0/26"]
static = ["10.20.1.20/32=edge-a"]
```

- Core 的進程級 `DynamicPoolRuntime` 位址池 owner 在進程啟動時開啟一次（以 Core 狀態根下的磁碟 allocator 持久化為基礎），負責租約分配、簽章 ACK、續租、釋放、隔離期與回收。
- 每台動態 Edge 省略頂層 `address` 與 `static-assignment*`，攜帶綁定自身 `device_id` / `identity_generation` 的完整 21 鍵動態 `[hop]` 束，以及 `[credential]` 的兩個裝置簽章私鑰（`device-mldsa65-private`）。
- Core 可保留這唯一一條 bootstrap 靜態條目（`[addressing].static`，僅指名首台 Edge）並同時提供動態池；該 bootstrap 位址與動態池 CIDR 不可重疊（`E_STATIC_IN_POOL`）。其餘靜態 Edge 的位址仍由各自簽章 `static-assignment` + admission record 決定，不登記在 `[addressing].static` 中。每台 Edge 必須有獨立憑據與裝置身分，不得共用私鑰或 `device-identity`。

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
route-grant-mldsa65 = "<lowercase hex signature>"
```

視網路需求在 Core 加入 `[core.control]` 與對應 `[hop]` 公開簽章證據（見[設定參考](../config/README.zh-TW.md)）。Edge 靜態模式寫 `address` 與 `static-assignment*`，動態模式省略後改帶動態束；兩者都可在檔案末尾加上與 Core 對應的 `[business]` 區塊。

## WSS 模式

Core listener 設 `transport = "wss"`，本機 `address` 綁定 TLS 連接埠，`advertise` 寫 `wss://主機名/路徑` 並提供 PEM `certificate-chain` / `private-key`。連向此 Core 的 Edge 將 `endpoint` 設為相同路徑的 `wss://主機名/路徑`。

`fallback-page = true` 讓一般瀏覽器看到內建頁面（用於檢查 DNS、TLS 與連接埠），與 WebSocket 隧道升級分開。`random-path` 僅 WSS 可寫 `false`（或不寫）。詳細步驟見 [WSS 雙機教程](wss.zh-TW.md)。

## 多 Core 拓撲與控制材料

Core mesh 不是多填幾個 Edge `endpoint` 位址就會形成。每個 Core 都需要獨立 Core ID、自己的私鑰，以及 network-authorized 的 `[core.control]` peer/peer-hop、fence、revocation 與 generation 相符的簽章證據。舊離線 PKI 命令已退役（退出碼 2）；原生多 Core 簽發請用 `provision-core`（單台，見[雙機部署](README.zh-TW.md)）或 `provision-mesh`（多台一次簽發）：

```sh
sudo boreas config provision-mesh /etc/boreas-mesh --state-base /var/lib/boreas \
  --core 1:203.0.113.11:19501 --core 2:203.0.113.12:19502
```

`provision-mesh` 讓多台 Core 共用同一 NetworkRoot + IdentityAuthority（支援 2–16 台 Core，設定單檔上限已提高至 1 MiB，與 `[core.control]` 的 `CORE_CONTROL_MAX` 一致）：`--state-base` 只能是執行時期狀態根 `/var/lib/boreas`，每個 `--core <id>:<host-ip>:<port>` 是一台 Core 的 ID 與對外端點。它寫出 `<out>/core-<id>.toml` 與每台的範例 `edge-<id>.toml`（`--no-edge` 可關；範例只是 bootstrap，不是 admission record，其餘 Edge 仍須 `issue-dynamic-edge`/`issue-static-edge` + `admit-edge`），checkpoint 預置於 `/var/lib/boreas/v4/<net-hex>/core/core-<id>`，共享 root/IA 私鑰在 `<out>/root-keys/`、`<out>/ia-keys/`，每台 Core 的狀態簽發私鑰在 `<out>/status-keys/core-<id>/`。每台 Core 的狀態快照最長 24 小時（與 `--validity-hours` 無關，續期見[雙機部署續期章節](README.zh-TW.md#續期狀態快照core-每-24-小時必須執行)）；續期某台時 `--signing-dir` 指向該核目錄：

```sh
sudo boreas config renew-status /etc/boreas-mesh/core-1.toml --signing-dir /etc/boreas-mesh/status-keys/core-1
```

`[limits]` 可在 Core 設定中編輯（`sessions`/`streams-per-session`/`buffer-bytes`，或用 `provision-mesh --limits-*` 在簽發時寫入，改後重啟 Core 生效）：`sessions` 只在啟用 BUSINESS 的多-session Core 上強制（ATTACH 前預留名額，達上限拒絕新 Edge）；`streams-per-session` 經 HELLO 協商（Core 另按對端通告裁剪）；`buffer-bytes` 是每會話接收/緩衝預算，經 HELLO 等比例縮放 `conn_window`/`stream_window`/lane 上限並成為會話信用帳本上限（32 MiB 基線不變）。靜態 Edge 簽發已支援：動態/靜態 Core 均可用 `issue-static-edge`（靜態預留儲存 + 簽章指派），`provision-core --static` 產生純靜態 Core；但簽章本身不自動登記，`admit-edge` 安裝 admission record 仍是接入必需步驟（見上文靜態位址模式）。私鑰留在各自 Core，只分發簽過名的公開 grant/LSA 與 `[core.control]` 證據（參數見 `boreas config --help` 與[身分材料教程](../enrollment/README.zh-TW.md)）。

多成員 Core 啟動時會驅動 `ReconciliationScheduler` 並在 `synchronized` 門檻通過後服務接入。單份 Edge 設定一次選擇一個 Core `endpoint`，不代表自動 failover。跨 Core 業務路由分發、跨 Core 共享動態池與多會話並發 BUSINESS 泵等進一步工程項目尚未閉環。

## 分節點部署與驗收

1. 準備 Core 身分、listener、`[core.control]` 證據並選擇靜態預留、動態池或兩者並存。
2. 為每台 Edge 簽發獨立憑據與獨立 `device_id`：靜態 Edge 簽發 `static-assignment` 並經 `admit-edge` 登記 admission record（不要往 Core `[addressing].static` 逐台加預留——它只含 provision 指名的首台 bootstrap），動態 Edge 簽發獨立 `device-identity`、裝置私鑰與動態束。靜態 Edge 用 `issue-static-edge` 簽發（動態/靜態 Core 均可，含靜態預留儲存）後仍須 `admit-edge` 登記，不要假設只簽發 `static-assignment` 就能接入。
3. 在 Core 與 Edge 上設定一致的 `[business]` 連接埠與 `RouteGrant` 材料，讓業務 socket 綁定方式符合 ACL。
4. 保持檔案 `0600`、目錄 `0700`，逐台執行 `boreas config check <file>`。
5. 放行各 Core listener TCP 連接埠；先啟動 Core，再啟動 Edge。
6. 在每台 Edge 上以 `ip -4 -o address show scope global` 找到 `boreas*` 介面的隧道 IP，並依[雙機部署 §4.3](README.zh-TW.md#43-驗證加密-udp-轉發與-acl) 驗證到 Core VIP 的加密回包。

參閱[設定參考](../config/README.zh-TW.md)、[WSS 教程](wss.zh-TW.md)、[雙機部署](README.zh-TW.md)和[安裝指南](INSTALL.zh-TW.md)。

> **舊離線 PKI CLI 已退役（P0-3）：** `boreas pki init-ca, sign-policy, issue-node, sign-status, verify-bundle, core-request, core-authorize, core-sign-lsa, stage-pool-migration, verify-pool-migration` 現於分發層以退出碼 `2` 退役，並提示原生 v4 遷移路徑（`boreas <v4-config.toml>`，舊設定用 `boreas migrate inspect` / `boreas migrate plan`）。保留的命令是 `boreas pki verify-policy`（離線 ML-DSA-65 策略驗證，見 `boreas pki --help`）。簽署材料由網路管理員簽發至上文 v4 欄位，用原生 v4 設定執行節點。
