# Boreas v4 設定參考

v4 設定以 `version = 4` 開始。頂層包含 `endpoint` 的檔案描述 Edge，包含 `[node]` 的檔案描述 Core。每個節點只保存自己的私有憑據。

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
identity-ca = "<identity CA 憑證 PEM>"
policy-ed25519 = "<小寫十六進位 Ed25519 策略簽章>"
policy-mldsa65 = "<小寫十六進位 ML-DSA-65 策略簽章>"
core-id = 1
core-generation = 1
core-hop = "<base64 Core hop TBS>"
core-hop-ed25519 = "<小寫十六進位 Core hop Ed25519 簽章>"
core-hop-mldsa65 = "<小寫十六進位 Core hop ML-DSA-65 簽章>"
access = "<base64 initial access TBS>"
access-ed25519 = "<小寫十六進位 access Ed25519 簽章>"
access-mldsa65 = "<小寫十六進位 access ML-DSA-65 簽章>"
edge-device-id = 2
edge-identity-generation = 1
core-operational = "<base64 Core operational grant>"
operational-ed25519 = "<小寫十六進位 operational Ed25519 簽章>"
operational-mldsa65 = "<小寫十六進位 operational ML-DSA-65 簽章>"
edge-hop = "<base64 Edge hop TBS>"
edge-hop-ed25519 = "<小寫十六進位 Edge hop Ed25519 簽章>"
edge-hop-mldsa65 = "<小寫十六進位 Edge hop ML-DSA-65 簽章>"
static-assignment = "<base64 static-assignment TBS>"
static-assignment-ed25519 = "<小寫十六進位 assignment Ed25519 簽章>"
static-assignment-mldsa65 = "<小寫十六進位 assignment ML-DSA-65 簽章>"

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

網路管理員為每台 Edge 簽發靜態位址許可。Edge 的 `address` 與 Core 的 `[addressing].static` 條目保持一致。

## Listener 與 Core 控制材料

每個 `[[listen]]` 選擇 `direct` 或 `wss`，並填寫本機綁定位址與對外公布的 endpoint。Core 可設定一到兩個 listener，每種傳輸各一個；Direct 和 WSS 使用不同 socket。WSS listener 另需 `certificate-chain` 和 `private-key`。網路簽發的公開 manifest、grant、revoker、key binding、status、peer-hop、peer 與 fence 證據放在 `[core.control]`。



`[routing].accept` 和 `[routing].advertise` 填寫 IPv4 前綴。`[enrollment]` 保存入網開關和簽發參數。

## WSS 回落頁

WSS listener 可選設定 `fallback-page = true`。瀏覽器對 `/` 送出 HTTP GET/HEAD 時，Core 會回傳隨程式編譯的靜態頁；Edge 仍連線設定的 `/tunnel` 並進行原有 WebSocket handshake。此頁不讀取外部檔案、不執行腳本、不代理請求，也不建立隧道 session，不會取代身分驗證或網路授權。預設關閉；部署步驟見[完整教程](../deployment/wss.zh-TW.md)。

## 設定命令

```sh
boreas config check /etc/boreas/node.toml
boreas config show /etc/boreas/node.toml --redacted
boreas config digest /etc/boreas/node.toml
boreas /etc/boreas/node.toml
```

`check` 驗證設定結構；`show --redacted` 顯示遮蔽檢視；`digest` 輸出標準化摘要。啟動節點時將設定檔路徑作為唯一參數。

## 延伸閱讀

- [v4 設定契約](../config-v4-contract.zh-TW.md)
- [Core 與 Edge 部署](../deployment/README.zh-TW.md)
- [身分材料](../enrollment/README.zh-TW.md)
