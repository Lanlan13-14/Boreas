# Boreas v4 身分與網路材料

Boreas 網路由網路身分、簽署策略和節點憑據共同建立。Core 與 Edge 使用相同的網路 ID、網路根公鑰 pin 和簽署策略；每個節點持有自己的私有憑據。Core 也需要對應角色的授權材料。

## 材料與用途

| 材料 | 用途 | 位置 |
|---|---|---|
| 網路 ID | 識別 overlay 網路 | Core 和 Edge 的 `[trust]` |
| 網路根 pin | 固定網路根公鑰指紋 | Core 和 Edge 的 `[trust]` |
| 簽署策略 | 定義網路權限 | Core 和 Edge 的 `[trust]` |
| 節點私有憑據 | 證明單一節點身分 | 該節點的 `[credential]` 或 `[node]` |
| Core 授權 | 授權 Core 控制操作 | Core 的 `[node]` |
| Core 控制證據 | 已簽署 manifest、grant、revoker、key binding、status 和 fence | Core 的 `[core.control]` |

網路管理員負責簽發材料並提供 v4 設定值。私有憑據只存放在所屬節點，不要放入程式碼儲存庫、工單或對話。

## Edge 設定位置

Edge 的 `[hop]` 保存網路根、identity CA、策略雙簽、Core hop、初始 access、Core operational grant、Edge hop 和靜態位址許可。欄位名稱與編碼格式見[設定契約](../config-v4-contract.zh-TW.md)。

```toml
[credential]
private = "<edge-private-credential>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64-character-lowercase-hex-fingerprint>"
policy = "<signed-policy-base64>"
```

## Core 設定位置

```toml
[node]
role = "core"
private = "<core-private-credential>"
root-grant = "<signed-core-grant>"
revocation-grant = "<signed-revocation-grant>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64-character-lowercase-hex-fingerprint>"
policy = "<signed-policy-base64>"
```

公開簽署控制證據設定在 `[core.control]`。欄位請參閱[設定契約](../config-v4-contract.zh-TW.md)。範例值是佔位文字，請使用網路管理員簽發的實際材料。

## 多 Core 設定材料（舊 CLI 已退役）

多 Core 控制證據由網路管理員簽發至各 Core 的 `[core.control]`：每台 Core 使用唯一 Core ID 與私鑰，跨節點只分發簽署的公開 grant/LSA 與匹配的 peer/fence/revocation 證據，generation 必須一致。舊離線子命令 `core-request`、`core-authorize`、`core-sign-lsa` 已退役（退出碼 2，見文末說明），不要再以腳本呼叫；用原生 v4 設定執行節點：`boreas <v4-config.toml>`。保留的離線驗證是 `boreas pki verify-policy`（見 `boreas pki --help`）；舊 `verify-bundle` 材料目錄檢查無 CLI 後繼，v4 執行階段會在啟動時對設定內嵌的簽署材料做密碼學校驗。

## 相關文件

- [v4 設定參考](../config/README.zh-TW.md)
- [v4 設定契約](../config-v4-contract.zh-TW.md)
- [雙主機部署](../deployment/README.zh-TW.md)


舊離線 PKI 簽發命令已退役，請勿以腳本呼叫（見文末說明）。

## 動態位址與 BUSINESS 路由授權材料

靜態 Edge 的位址授權是簽章 `static-assignment`（`[hop].static-assignment*`），並經 Core 的 admission record（`admit-edge` 安裝、逐連線重驗簽）接入。Core `[addressing].static` 不是實際靜態 Edge 的 allowlist——它恰好一條，只能是 provision Core 時指名的首個命名 Edge 的 attach/bootstrap 切片；其餘靜態 Edge 不寫進該欄位。動態租約使用另一組離線簽發物件：`AddressDirectory`（池 CIDR 與 allocator epoch）、121 位元組 allocator `Fence` statement、Edge 的 `DeviceIdentity` envelope、ML-DSA-65 簽章的 IdentityAuthority `issuer-authorization`、租約時長參數、epoch 與獨立 pin 的 directory/fence head —— 對應動態 `[hop]` 的 21 個鍵（見[設定參考](../config/README.zh-TW.md)）。動態 Edge 另持有與 `device-identity` 公鑰相符的兩把裝置簽章私鑰（`device-mldsa65-private`）用於 ACK 持有證明。

安裝 overlay 路由需要 RouteAuthority 簽發的 `RouteGrant` 與根授權（`[business].route-grant` 四鍵組）。根私鑰留在離線環境；`boreas config provision-core` 可產生自洽的實驗根與範例材料（其 `edge.toml` 是範例 bootstrap，不是 admission record）。靜態 Edge 簽發已支援：動態/靜態 Core 均可用 `boreas config issue-static-edge <core.toml> <out> --static-address <ip> --signing-dir <dir> --device-id <n>`（靜態預留儲存 + 簽章指派），純靜態 Core 用 `provision-core --static` 產生；但簽章本身不自動登記，仍須經 Core 的 admission record（`admit-edge` 安裝）登記後才被接受。`[addressing].static` 仍只含 provision 指名的首台 bootstrap，不是全部靜態 Edge 的放行名單。

### 原生簽發入口（正式部署）

- 單台 Core：`boreas config provision-core <out-dir> [--advertise <endpoint>] [--overlay-prefix <RFC1918 /16>]`。`--overlay-prefix` 必須是 RFC1918 `/16`（預設 `10.20.0.0/16`），簽入 policy 並綁定新身分。產生的 `edge.toml` 是範例 bootstrap Edge 文件，**不是 admission record**：只有 Core 文件指名的首台 Edge 由此接入，其餘 Edge 用 `issue-dynamic-edge`（動態 Core）或 `issue-static-edge`（動態/靜態 Core 簽靜態 Edge，含靜態預留儲存）簽發並經 `admit-edge` 登記。
- 線上靜態邀請：`boreas invite create <core.toml> --mode static --address <ipv4/32>` 可對純靜態 Core（`provision-core --static`）或動態 Core 簽發固定位址 Edge（簽署金鑰預設取 `<core.toml 目錄>` 的 `root-keys/`/`ia-keys/`，可用 `--signing-dir <dir>` 指定）；`--mode dynamic` 需要動態 Core 位址池，純靜態 Core 上會被拒絕。線上入網 Edge 由簽發 Core 自動准入（靜態邀請含靜態預留），無需再跑 `admit-edge`；`boreas enroll <link> --output edge.toml` 後執行 `boreas edge.toml`（或 `--start`）。`enroll` 會驗證產物的 root pin（`pin`）與 network ID（`net`）與連結一致。
- 同根重建／複用既有根體系：再加 `--reuse-keys-from <舊 provision 輸出目錄>`，複用既有的 root + IdentityAuthority + 狀態簽發三套私鑰（all-or-nothing，亦可用 `--root-keys-dir`/`--ia-keys-dir`/`--status-keys-dir` 三項分別指定；寫入前驗簽、root pin 不變、既有 manifest checkpoint 不覆寫）。不要每次重建都換根。
- 多台 Core：`boreas config provision-mesh <out-dir> --state-base /var/lib/boreas --core <id>:<host-ip>:<port> ...`（2–16 台共用一個 NetworkRoot + IdentityAuthority；`--state-base` 只能是執行時期狀態根 `/var/lib/boreas`）。每台的範例 Edge 同樣只是 bootstrap，不是 admission record。
- 狀態快照：每台 Core 的簽章狀態快照最長 24 小時，與 `--validity-hours` 無關，到期前用 `boreas config renew-status <core.toml> --signing-dir <dir>` 續簽（執行中的 Core 自動採用）。單台 Core 的 `--signing-dir` 是 provision 輸出目錄；mesh 時每台 Core 用自己的 `<out>/status-keys/core-<id>` 目錄（見[雙機部署](../deployment/README.zh-TW.md)）。

> **舊離線 PKI CLI 已退役（P0-3）：** `boreas pki init-ca, sign-policy, issue-node, sign-status, verify-bundle, core-request, core-authorize, core-sign-lsa, stage-pool-migration, verify-pool-migration` 現於分發層以退出碼 `2` 退役，並提示原生 v4 遷移路徑（`boreas <v4-config.toml>`，舊設定用 `boreas migrate inspect` / `boreas migrate plan`）。保留的命令是 `boreas pki verify-policy`（離線 ML-DSA-65 策略驗證，見 `boreas pki --help`）。簽署材料由網路管理員簽發至上文 v4 欄位，用原生 v4 設定執行節點。
