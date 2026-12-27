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

## 多 Core 設定材料

Core mesh 使用離線 PKI 子命令產生 request、grant 和 LSA。先在新 Core 的安全環境產生 request 與私鑰材料：

```sh
boreas pki core-request /secure/core-b-private 00112233445566778899aabbccddeeff 12 7 30
```

參數依序為私鑰材料目錄、network ID、Core ID、issuer generation 和有效天數。只把公開 `core.request` 送給離線 CA；CA 以既有 roots 授權：

```sh
boreas pki core-authorize /secure/offline-ca /secure/previous-roots.pem core.request /out/authorized-roots.pem 12
```

新 Core 以本機私鑰及授權 roots 簽署 LSA：

```sh
boreas pki core-sign-lsa /secure/core-b-private /etc/boreas/roots.pem /out/core-b.lsa 7 1 300 11:12:500
```

參數為私鑰目錄、roots、輸出檔案、Core generation、遞增 sequence、TTL 秒數，以及可選的 `peer:rtt-ms:loss-ppm` 觀測。私鑰留在本機；只分發簽章公開 grant/LSA，並把匹配的 peer、fence、revocation 證據加入各 Core 的 `[core.control]`。每台 Core 必須使用唯一身分，相關簽章記錄 generation 必須一致。peer 材料包可用 `boreas pki verify-bundle --material-dir <DIR> --roots <FILE> --require-peer` 驗證。

## 驗證材料包

檢查已簽發且採用 CLI 支援格式的節點材料包：

```sh
boreas pki verify-bundle --material-dir /etc/boreas/materials --roots /etc/boreas/roots.pem --require-peer
```

`--material-dir` 指向材料目錄；`--roots` 提供用來驗證簽章的公開 roots；`--require-peer` 要求 bundle 含有 peer 證據。可用子命令以 `boreas pki --help` 為準。需要 PKI CLI 的建置須啟用 `openssl-inner-tls` 並使用 OpenSSL 3.6 或更新版本。

## 相關文件

- [v4 設定參考](../config/README.zh-TW.md)
- [v4 設定契約](../config-v4-contract.zh-TW.md)
- [雙主機部署](../deployment/README.zh-TW.md)


## PKI 簽發命令會產生甚麼

以下命令建立簽發輸出；目錄名稱由管理員選擇。限制私鑰目錄的存取，只有所屬節點需要的私鑰才部署到該節點：

```sh
boreas pki init-ca --ca-dir /secure/offline-ca --net-id <32HEX> --generation 1 --validity-days 365
boreas pki issue-node --ca-dir /secure/offline-ca --out-dir /out/edge-a --role edge --home-core 1 --vip-octet 20 --generation 1 --validity-hours 720
boreas pki sign-status --ca-dir /secure/offline-ca --out /out/status.signed --sequence 1 --ttl-seconds 3600
```

`init-ca` 建立離線根材料和初始 roots；`issue-node` 建立節點身分材料包，Core ID 與 VIP 尾碼都明確指定；`sign-status` 簽署網路狀態。ID、generation、network ID 和期限需依 policy 分配。完整參數及其他簽署命令以 `boreas pki --help` 為準。CA 私鑰留在離線環境；只將所屬節點的私有憑據放到該節點，公開簽章記錄填入對應 v4 欄位；部署前執行 `verify-bundle`。


## 生成哪些 PKI 材料

CLI 支持的通用材料命令使用具名选项。以下演示应由离线 CA 管理员执行，替换策略指定的 ID 和期限：

```sh
boreas pki init-ca --ca-dir /secure/offline-ca --net-id <32HEX> --generation 1 --validity-days 365
boreas pki sign-policy --ca-dir /secure/offline-ca --out-dir /out/policy --sequence 1 --ttl-seconds 3600 --overlay-prefix 10.20.0.0/16
boreas pki issue-node --ca-dir /secure/offline-ca --out-dir /out/edge-a --role edge --home-core 1 --vip-octet 20 --generation 1 --validity-hours 720
boreas pki sign-status --ca-dir /secure/offline-ca --out /out/status --sequence 1 --ttl-seconds 3600
boreas pki verify-bundle --material-dir /out/edge-a --roots /out/roots.pem
```

`init-ca` 建立根金鑰及初始 roots；`sign-policy` 產生含 overlay prefix 的簽署策略；`issue-node` 為指定角色/Core/VIP 簽發節點包；`sign-status` 產生有序號和 TTL 的簽署狀態；最後驗證材料包。以上指令列使用 CLI 的實際參數名稱與格式；路徑、網路、身份、generation 和 TTL 請由部署 policy 分配。

## 動態位址與 BUSINESS 路由授權材料

靜態 Edge 的位址授權是簽章 `static-assignment`（`[hop].static-assignment*`）。動態租約使用另一組離線簽發物件：`AddressDirectory`（池 CIDR 與 allocator epoch）、121 位元組 allocator `Fence` statement、Edge 的 `DeviceIdentity` envelope、雙簽的 IdentityAuthority `issuer-authorization`、租約時長參數、epoch 與獨立 pin 的 directory/fence head —— 對應動態 `[hop]` 的 21 個鍵（見[設定參考](../config/README.zh-TW.md)）。動態 Edge 另持有與 `device-identity` 公鑰相符的兩把裝置簽章私鑰（`device-ed25519-private`、`device-mldsa65-private`）用於 ACK 持有證明。

安裝 overlay 路由需要 RouteAuthority 簽發的 `RouteGrant` 與根授權（`[business].route-grant` 四鍵組）。根私鑰留在離線環境；`boreas config provision-core` 可產生自洽的實驗根與範例材料，正式批次簽發 CLI 項目見[工程待辦清單](../engineering/dynamic-business-dataplane-backlog.md)。
