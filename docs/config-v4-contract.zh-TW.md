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
policy-ed25519 = "<策略簽章十六進位>"
policy-mldsa65 = "<策略簽章十六進位>"
core-id = 1
core-generation = 1
core-hop = "<base64 core-hop TBS>"
core-hop-ed25519 = "<core-hop 簽章十六進位>"
core-hop-mldsa65 = "<core-hop 簽章十六進位>"
access = "<base64 initial-access TBS>"
access-ed25519 = "<access 簽章十六進位>"
access-mldsa65 = "<access 簽章十六進位>"
edge-device-id = 2
edge-identity-generation = 1
core-operational = "<base64 Core operational grant>"
operational-ed25519 = "<operational 簽章十六進位>"
operational-mldsa65 = "<operational 簽章十六進位>"
edge-hop = "<base64 edge-hop TBS>"
edge-hop-ed25519 = "<edge-hop 簽章十六進位>"
edge-hop-mldsa65 = "<edge-hop 簽章十六進位>"
static-assignment = "<base64 static assignment TBS>"
static-assignment-ed25519 = "<assignment 簽章十六進位>"
static-assignment-mldsa65 = "<assignment 簽章十六進位>"

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]
advertise = []
```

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
static = ["10.20.1.1/32=1"]

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]
advertise = []

[enrollment]
enabled = false
```

Edge 的靜態位址由網路管理員簽發，並在 Core 的 `[addressing].static` 表保留相同位址。Core 和 Edge 使用相同的 network ID、root pin 和簽章策略；每個節點使用自己的私有憑據及簽章 hop 材料。

## 監聽器與 Core 控制證據

每個 `[[listen]]` 選擇 `direct` 或 `wss`、本機綁定位址及對外 locator。Core 可設定一或兩個 listener，每種傳輸各一個；Direct 和 WSS 使用不同 socket。WSS listener 另需 `certificate-chain` 和 `private-key`。網路管理員提供的簽章 manifest、grant、revoker、key binding、status、peer-hop、peer 和 fence 證據放在可選的 `[core.control]`。

## 路由與入網

`[routing].accept` 和 `[routing].advertise` 填寫 IPv4 前綴。預設路由不列入發布範圍。`[enrollment]` 儲存啟用開關與簽發參數；身分簽發由網路的 enrollment service 處理。

## 設定命令

```sh
boreas config check /etc/boreas/node.toml
boreas config show /etc/boreas/node.toml --redacted
boreas config digest /etc/boreas/node.toml
boreas /etc/boreas/node.toml
```

`check` 驗證 TOML 結構、欄位名稱和型別。`show --redacted` 顯示已遮蔽機密值的設定；`digest` 輸出標準化摘要。啟動節點時將設定路徑作為唯一位置參數。
