# Boreas v4 雙主機部署

本指南使用 Boreas v4 在兩台 Linux 主機之間建立隧道。Core 提供 listener，Edge 連線至 Core。

```text
Edge 10.20.1.20 ───── 加密隧道 ───── Core 10.20.1.1
                                         direct://203.0.113.10:7443
```

## 1. 準備主機

兩台主機都需要 Linux 和 `/dev/net/tun`。讓 Edge 可以連到 Core listener；本例使用 TCP `7443`。安裝已啟用 `openssl-inner-tls` 且符合主機架構的 Boreas 二進位檔：

```sh
sudo install -m 0755 boreas /usr/local/bin/boreas
boreas --version
```

## 2. 設定 Core

在 Core 建立 `/etc/boreas/core.toml`，並將範例值替換為網路簽發的材料：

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

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"

[addressing]
dynamic = false
pool = []
static = ["10.20.1.20/32=2"]

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]
advertise = []

[enrollment]
enabled = false

[limits]
sessions = 256
streams-per-session = 64
buffer-bytes = 33554432
```

網路提供控制證據時，在同一檔案加入 `[core.control]`；欄位見[設定參考](../config/README.zh-TW.md)。`[[listen]].address` 是本機綁定位址，`advertise` 是 Edge 使用的對外位址。

## 3. 設定 Edge

在 Edge 建立 `/etc/boreas/edge.toml`：

```toml
version = 4
instance = "edge-a"
endpoint = "direct://203.0.113.10:7443"
address = "10.20.1.20/32"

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

每台 Edge 使用自己的私有憑據與簽章靜態位址許可。Edge 的 `address` 必須與 Core 的 `[addressing].static` 條目一致。

## 4. 驗證與啟動

`root-pin`、策略簽章、Core/Edge 憑證和地址許可必須由同一網路簽發。範例中的佔位值不能直接使用。啟動前先檢查兩份檔案：

```sh
boreas config check /etc/boreas/core.toml
boreas config check /etc/boreas/edge.toml
boreas config show /etc/boreas/core.toml --redacted
boreas config digest /etc/boreas/core.toml
```

`check` 會指出有問題的設定路徑；`show --redacted` 可檢視角色、listener、地址和路由而不顯示私鑰；`digest` 可記錄正規化設定。Core 的 `address` 是本機綁定位址；`advertise` 與 Edge 的 `endpoint` 才是 Edge 撥號使用的可達位址。

啟動前，讓 Core 防火牆放行 TCP `7443`，確認 Edge 能路由到公布位址，並提供 `/dev/net/tun`。先啟動 Core，再啟動 Edge：

```sh
sudo boreas /etc/boreas/core.toml
sudo boreas /etc/boreas/edge.toml
```

## 5. systemd

兩台主機使用相同的 service unit，只替換設定路徑：

```ini
[Unit]
Description=Boreas v4
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/boreas /etc/boreas/core.toml
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now boreas
sudo systemctl status boreas
```

Edge 的 `ExecStart` 使用 `/etc/boreas/edge.toml`。

## 6. 使用隧道位址

使用分配的覆疊網路位址連線至允許的 SSH、資料庫或內部 HTTP 服務：

```sh
ssh user@10.20.1.1
```

## WSS 模式

Core listener 設為 `transport = "wss"`，`address` 是本機 TLS socket，`advertise` 為 Edge 可連線的 `wss://網域/路徑`，並填入 PEM 憑證鏈和私鑰。Edge `endpoint` 路徑要與 Core `random-path` 相同。`fallback-page = true` 可讓瀏覽器對 `/` 取得內建頁面；隧道仍走 WebSocket 路徑。完整 DNS、憑證和雙端設定見[WSS 雙機教程](wss.zh-TW.md)。

## 常見問題

- `boreas config check` 錯誤：以網路簽發材料替換所有佔位值，並檢查 TOML 欄位拼寫。
- Edge 連線逾時：確認 `advertise`/`endpoint` 的主機、連接埠、path 相同，且防火牆已放行。
- TLS 失敗：檢查憑證 SAN、有效期、完整鏈和私鑰配對。
- 隧道已連線但目標不可達：比對靜態地址許可與雙端 `[routing].accept`。
- 找不到 TUN：檢查 Linux 核心 TUN 支援和 `/dev/net/tun` 權限。

多節點和多 Core 請看[拓撲教程](linux-core-mesh-topology.zh-TW.md)。