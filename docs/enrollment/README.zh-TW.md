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

## 驗證材料套件

```sh
boreas pki verify-bundle --material-dir /etc/boreas/materials
```

可用子命令和輸入格式請執行 `boreas pki --help` 查看。

## 相關文件

- [v4 設定參考](../config/README.zh-TW.md)
- [v4 設定契約](../config-v4-contract.zh-TW.md)
- [雙主機部署](../deployment/README.zh-TW.md)
