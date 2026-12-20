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
root-pin = "<network-root-pin>"
policy = "<signed-network-policy>"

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
static = ["10.20.1.20/32=2", "10.20.1.21/32=3"]

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]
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
root-pin = "<network-root-pin>"
policy = "<signed-network-policy>"

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]
advertise = []
```

使用 WSS 時，將 Core listener 的 `transport` 設為 `wss` 並提供憑證鏈和私鑰；Edge `endpoint` 使用相同路徑的 `wss://` URL。

## 部署順序

1. 在 Core 準備設定、信任材料和 listener port。
2. 為每台 Edge 建立獨立設定，填入 Core 公開位址。
3. 在每台主機執行 `boreas config check <config.toml>`。
4. 先啟動 Core，再啟動 Edge。
5. 測試隧道位址和已設定的路由。

參考：[設定參考](../config/README.md)、[雙主機部署](README.zh-TW.md)、[安裝](INSTALL.zh-TW.md)。
