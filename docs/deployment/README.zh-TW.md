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

## 4. 檢查與啟動

```sh
boreas config check /etc/boreas/core.toml
boreas config check /etc/boreas/edge.toml
```

先啟動 Core，再啟動 Edge：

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

其餘欄位請參閱[設定契約](../config-v4-contract.zh-TW.md)和[Core/Edge 拓撲](linux-core-mesh-topology.zh-TW.md)。
