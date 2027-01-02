# Boreas v4 雙機部署與驗證

本教程在兩台 Linux 主機之間部署 Boreas v4：Core 提供加密入口、位址池與路由管理，Edge 連上 Core 並使用私有隧道位址通訊。支援**靜態位址指派**與**動態位址池租約**兩種模式，業務流量由 `[business]` 資料面承載。

```text
Edge（靜態 10.20.1.20 或動態租約 10.20.50.x） ───── 加密隧道 ───── Core（VIP 10.20.1.1）
                                                                     direct://203.0.113.10:7443
```

## 1. 準備主機與二進位檔

兩台主機都需要：

- Linux，已載入 TUN 核心模組且存在 `/dev/net/tun`（`ls -l /dev/net/tun`）；
- `iproute2`（提供 `ip` 命令，Boreas 用它以交易式安裝位址與路由）；
- 符合 CPU 架構、編譯啟用 `openssl-inner-tls` feature 的 `boreas` 二進位檔（動態簽章、ML-DSA-65 與 PQ E2E 都需要）。

```sh
sudo install -m 0755 boreas /usr/local/bin/boreas
boreas --version
sudo modprobe tun 2>/dev/null || true
ls -l /dev/net/tun
```

設定權限要求嚴格：

- 設定父目錄權限 `0700`、屬主為 root（或執行 Boreas 的有效使用者）；
- 單一 TOML 檔案權限 `0600`（Edge 只接受單檔案，不接受目錄分片）；
- 路徑各級不得是符號連結指向不受信位置。

```sh
sudo install -d -m 0700 /etc/boreas
```

### 內建快速實驗材料產生器（可選）

若想先在實驗環境快速跑通「動態租約 + 加密資料面」，且使用啟用 `openssl-inner-tls` 的 Linux 二進位檔，可直接產生一整套自洽材料：

```sh
# 預設使用歷史實驗室設定：net_id = 52...52、Core instance = "default"；
# 以下選項 --net-id / --core-id / --overlay-prefix / --static-address / --pool-range 可參數化網路（見下文）。
# 省略 <core-state-dir> 時，產生器自動把預置 Core 狀態直接寫入正式狀態根
# /var/lib/boreas/v4/52525252525252525252525252525252/core/default，
# 並把整條目錄鏈收緊為 0700（不再需要手動推算路徑或逐級 chmod）。
sudo boreas config provision-core /etc/boreas-lab --port 7443
```

舊兩參數形式仍相容：`boreas config provision-core <out-dir> <core-state-dir> [選項]`，但顯式傳入的 `<core-state-dir>` 必須恰等於上述正式路徑，否則明確報 `E_PROVISION_STATE_PATH_MISMATCH` 並印出期望路徑（不會靜默寫入執行時期不讀的目錄）。新增 `--force` 時允許覆寫既有 `core.toml`/`edge.toml` 與金鑰檔案；預設不覆寫。

產生結果：

- `/etc/boreas-lab/core.toml` 與 `/etc/boreas-lab/edge.toml`（檔案 `0600`、目錄 `0700`），以 `create_new` 寫入（同名檔已存在時會報錯，換新目錄即可）；
- 預置 Core checkpoint / 撤銷日誌狀態位於 `/var/lib/boreas/v4/52525252525252525252525252525252/core/default`（屬主為執行使用者，`sudo` 下為 root，整條鏈 `0700`）；
- 本次實驗的根私鑰與 IdentityAuthority 私鑰落盤在 `/etc/boreas-lab/root-keys/`（`network-root-mldsa65.pem`）與 `/etc/boreas-lab/ia-keys/`（`identity-authority-mldsa65.pem`），目錄 `0700`、檔案 `0600`。這是本實驗網路的離線簽發根，請離線保管；後續追加 Edge 時複用同一目錄，不要每次換根；
- 設定預設包含 `[addressing].dynamic = true`、動態池 `10.20.50.0/26`（租約取自 `10.20.50.10`–`10.20.50.40`）、完整動態 `[hop]` 材料、Edge 的 `device-mldsa65-private`，以及啟用的 `[business]`（UDP `51820`，含覆蓋 `10.20.0.0/16` 的簽章 `RouteGrant`）。使用 `--static` 時 Core 為 `dynamic = false` 且 pool 為空，兩份設定都不含動態 `[hop]` 束，Edge 改用 `address = "10.20.3.7/32"` 與簽章靜態指派。`issue-dynamic-edge` 僅適用於動態 Core。
- 狀態簽章私鑰位於 `/etc/boreas-lab/status-keys/`（`status-signer-mldsa65.pem`，`0600`），用於[續期狀態快照](#續期狀態快照core-每-24-小時必須執行)；
- 不加 `--advertise` 時只監聽 `127.0.0.1`，僅供單機試用。

跨主機部署時用 `--advertise` 寫明 Edge 實際連線的位址，無需再手動修改 `core.toml` 與 `edge.toml`：

```sh
# Direct
sudo boreas config provision-core /etc/boreas-lab --advertise direct://203.0.113.10:7443
# WSS
sudo boreas config provision-core /etc/boreas-lab --advertise wss://vpn.example.com/tunnel \
  --certificate-chain fullchain.pem --private-key privkey.pem
```

該位址會寫入簽章的 Core 端點、`[[listen]]` 與之後簽發的每台 Edge，Core 在所有網卡上監聽同一連接埠。Core 位於 CDN 或連接埠轉發之後、本機連接埠不同時，再加 `--port <本機連接埠>`。單 Core 部署事後手動改 `[[listen]]` 與 `endpoint` 仍可運作，但簽章端點不會隨之改變；多 Core 中繼會核對簽章端點，不能手動改。

> **實驗材料範圍**：不帶任何複用選項時，`provision-core` 預設產生隨機根 + IdentityAuthority + 狀態簽發私鑰（落盤到 `root-keys/`/`ia-keys/`/`status-keys/` 供後續 `issue-*-edge`/`renew-status` 複用），並使用歷史實驗室預設參數（`net_id = 52…52`、Core 槽位 1、`10.20.0.0/16`、bootstrap 位址 `10.20.3.7`、池 `10.20.50.10`–`10.20.50.40`）；`--net-id`/`--core-id`/`--overlay-prefix`/`--static-address`/`--pool-range` 可參數化產生的網路，`--static` 產生純靜態 Core，同根重建用 `--reuse-keys-from` 等複用選項（見下文）。全部材料預設 24 小時後失效，屆時須重新產生並重新分發；以 `--validity-hours <N>`（最長 8784）延長，適合功能驗證與整合測試。正式網路請用原生 v4 簽發入口（`provision-core`/`provision-mesh`，或網路管理員向 v4 欄位簽發材料）；舊離線網路 CA 的 `boreas pki` 簽發流程已於 P0-3 退役。

#### 可選參數與同根重建

`provision-core` 另接受以下原生選項（完整語法以 `boreas config --help` 為準）：

- `--net-id <32hex>`：網路 ID（32 位非零十六進位；預設歷史實驗室值 `5252…52`）。
- `--core-id <1..16>`：Core 槽位 ID，範圍 1..16（預設 1）。
- `--overlay-prefix <A.B.C.D/16>`：overlay 網段，**必須是 RFC1918 的 `/16`**（預設 `10.20.0.0/16`）；選定網段會簽入 policy 並綁定到新身分。
- `--static-address <ipv4>`：產生 Core 所指名的 bootstrap 範例 Edge 的固定位址（預設 `10.20.3.7`），須為 overlay 內可用位址且非 Core VIP；與 `issue-dynamic-edge --static-address`（給追加 Edge 簽發）不同——這裡只決定範例 Edge。
- `--pool-range <first>-<last>`：動態池首末位址（如 `10.20.50.10-10.20.50.40`，預設即此範圍）；必須是同一 overlay `/24` 內遞增的可用位址，且不得包含 Core VIP 或 bootstrap 靜態位址。
- `--static`：產生純靜態 Core（`dynamic = false`、池為空）與相符的靜態範例 Edge，不帶動態束與裝置簽章私鑰；之後給靜態 Core 追加靜態 Edge 用 `issue-static-edge` + `admit-edge`（預留儲存說明見下文）。
- `--reuse-keys-from <舊 provision 輸出目錄>`：同根重建時複用既有的 root + IdentityAuthority + 狀態簽發三套私鑰（all-or-nothing：要麼用 `--reuse-keys-from`，要麼同時給出 `--root-keys-dir`/`--ia-keys-dir`/`--status-keys-dir`；寫入前校驗目錄/檔案非 symlink、`0600`、ML-DSA-65 與三把互不相同，舊 `core.toml` 存在時還校驗三把公鑰正是該 Core 根簽 bundle 授權的；root pin 不變，狀態目錄裡既有的 manifest checkpoint 絕不覆寫，故同根重建須指向新鮮的狀態目錄）。重建範例：

  ```sh
  sudo boreas config provision-core /etc/boreas-lab --reuse-keys-from /etc/boreas-lab
  ```
- 產生的 `edge.toml` 是**範例 bootstrap Edge 文件，不是 admission record**：只有該首台命名 Edge 由 Core 文件指名接入；其餘 Edge 必須用 `issue-dynamic-edge`（動態 Core）或 `issue-static-edge`（動態/靜態 Core 簽靜態 Edge，含靜態預留儲存）簽發後經 `admit-edge` 登記（見下文），不能把範例檔當作登記記錄。

#### 多 Core 拓撲（`provision-mesh`）

多台 Core 請用原生 `provision-mesh` 一次簽發（支援 2–16 台 Core 共用同一 NetworkRoot + IdentityAuthority，狀態私鑰按核分別落盤；設定單檔上限為 1 MiB，16 台全互聯也放得下）：

```sh
sudo boreas config provision-mesh /etc/boreas-mesh --state-base /var/lib/boreas \
  --core 1:203.0.113.11:19501 --core 2:203.0.113.12:19502
```

其中 `--state-base` 只能是執行時期狀態根 `/var/lib/boreas`，每個 `--core <id>:<host-ip>:<port>` 給出一台 Core 的 ID 與對外可達端點（簽章 Endpoints locator）。產物為 `<out>/core-<id>.toml`（及每台預設一台範例 `edge-<id>.toml`，`--no-edge` 可關），checkpoint 預置於 `/var/lib/boreas/v4/<net-hex>/core/core-<id>`，共享的 root/IA 離線私鑰在 `<out>/root-keys/`、`<out>/ia-keys/`，每台 Core 的狀態簽發私鑰在 `<out>/status-keys/core-<id>/`。續期某台 Core 的狀態快照時，`renew-status` 的 `--signing-dir` 指向該核專屬目錄（`<out>/status-keys/core-<id>`）：

```sh
sudo boreas config renew-status /etc/boreas-mesh/core-1.toml --signing-dir /etc/boreas-mesh/status-keys/core-1
```

其餘 mesh 選項（每核位址段 `--range`、中繼授權 `--relay`、有效期，以及 `[limits]` 的 `--limits-sessions`/`--limits-streams-per-session`/`--limits-buffer-bytes`）見 `boreas config --help`；mesh 範例 Edge 同樣只是 bootstrap 範例，不是 admission record，其餘 Edge 仍須 `issue-dynamic-edge`/`issue-static-edge` + `admit-edge`。

### 續期狀態快照（Core 每 24 小時必須執行）

Core 只在持有有效的簽章狀態快照時接受 Edge，協定規定一份快照最長 24 小時，與 `--validity-hours` 無關。到期前在 Core 主機上執行：

```sh
sudo boreas config renew-status /etc/boreas-lab/core.toml --signing-dir /etc/boreas-lab
```

命令簽發並驗證下一份快照，寫入 Core 狀態目錄。執行中的 Core 幾秒內自動採用，無需重啟，也不影響在線 Edge。剩餘不足 6 小時時 Core 每小時在日誌中提醒一次；過期後 Core 保持執行但拒絕所有 Edge，續期後自動恢復。過期狀態下啟動 Core 會直接報錯退出，續期後再啟動即可。

`--signing-dir` 只需要 `status-keys/`：它只能簽狀態快照，可以留在 Core 主機上供排程使用；`root-keys/` 與 `ia-keys/` 仍應離線保管。建議用 systemd 定時執行：

```ini
# /etc/systemd/system/boreas-status.service
[Service]
Type=oneshot
ExecStart=/usr/local/bin/boreas config renew-status /etc/boreas-lab/core.toml --signing-dir /etc/boreas-lab

# /etc/systemd/system/boreas-status.timer
[Timer]
OnCalendar=*-*-* 00/8:00:00
Persistent=true

[Install]
WantedBy=timers.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now boreas-status.timer
```

舊版本產生的網路沒有保存狀態簽章私鑰，無法續期，須用新版本重新產生一次：先停止 Core，移走舊的 Core 狀態目錄，再執行 `provision-core`。

### 追加簽發新的動態 Edge（不換根、不重啟 Core）

已有一台按上一步產生的 Core 時，可用同一套離線根/IA 金鑰再簽發新的動態 Edge，無需換根、**Core 無需為純動態 Edge 修改 `static` 列表，也無需重啟 Core**（只要 Core 的 directory/fence/epoch 未變）：

```sh
# --signing-dir 可直接指向 provision-core 的輸出目錄（自動識別 root-keys/ 與 ia-keys/），
# 也可指向扁平放著 4 個 PEM 的目錄，或用 --root-keys-dir/--ia-keys-dir 分別指定。
sudo boreas config issue-dynamic-edge /etc/boreas-lab/core.toml /etc/boreas-lab/edges \
  --signing-dir /etc/boreas-lab --device-id 17
# 可選：--validity-hours 24 --lease-ttl-seconds 300（僅限與 Core 相同；預設即繼承 Core TTL） --udp-port 51820 --force

# 在 Core 主機上登記這台 Edge（Core 可保持運行）：
sudo boreas config admit-edge /etc/boreas-lab/core.toml /etc/boreas-lab/edges/edge-17.admission.toml
```

**必須執行 `admit-edge`**：Core 文件只指名一台 Edge，其餘 Edge 要先登記才能接入。`edge-<device-id>.admission.toml` 只含公開的已簽章物件、不含私鑰；`admit-edge` 會完整驗簽後寫入 Core 狀態目錄，運行中的 Core 會在該 Edge 下次連線時讀取，無需重啟。刪除登記檔只會阻止新連線；撤銷仍須使用簽章撤銷。

Edge 檔案預設為**極簡格式**：只有 `endpoint`、`[credential].private`、`[trust]`（靜態位址另加一行 `address`），全部簽章材料與裝置私鑰打包在 `bvc2:` 憑據中，因此整個檔案都要按私鑰保管。`--full-materials` 輸出逐項展開的舊格式；既有完整格式可用 `boreas config minimize-edge <edge.toml> <新檔案>` 轉換。不寫 `--udp-port` 表示允許 overlay 成員間的全部 IPv4 流量。

加 `--static-address 10.20.3.20` 可簽發**靜態位址** Edge（動態 Core 專用路徑）：檔案只多一行 `address`，同樣需要 `admit-edge`。對靜態 Core（或在動態 Core 上走預留儲存路徑）用 `issue-static-edge`。位址必須在 overlay 網段內，且不能與位址池、Core 或其他裝置衝突。同一裝置換網路後會立即接管自己的位址，其他裝置不能接管。

輸出為 `<out-dir>/edge-<device-id>.toml`（檔案 `0600`、目錄 `0700`；已存在時預設報錯，`--force` 才覆寫）。簽發時會校驗 signing 根公鑰 pin 與 Core `[trust].root-pin` 完全一致、4 個私鑰檔案均為 `0600` 且非 symlink，並在進程內對產生檔案跑真實 `load` + `Material::from_config` + `provision(now_us)` 驗簽，通過才寫盤。產生的 Edge 頂層無 `address`，`RouteGrant` 的 `subject_node_id` 等於 `--device-id`。

跨機使用實驗設定時，把改好的 `edge.toml` 安全複製到 Edge（內含該 Edge 私鑰）並設為 `0600`：

```sh
sudo install -m 0600 -o root -g root edge.toml /etc/boreas/edge.toml
```

然後直接跳到[第 4 節：驗證、啟動與連通性測試](#4-驗證啟動與連通性測試)。

---

## 2. Core 設定

在 Core 建立 `/etc/boreas/core.toml`，把 `<...>` 換成同一網路簽發的真實材料。

### 2.1 靜態預留範例

```toml
version = 4
instance = "core-a"

[node]
role = "core"
private = "<core-private-credential>"
certificate = "<core-hop-certificate-pem>"
root-grant = "<signed-core-grant>"
revocation-grant = "<signed-revocation-grant>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64 位小寫十六進位網路根指紋>"
policy = "<base64 簽章策略 TBS>"

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"

[addressing]
dynamic = false
pool = []
static = ["10.20.1.20/32=edge-a"]

[routing]
accept-overlay = false
accept = []
advertise = []

[enrollment]
enabled = false

[limits]
sessions = 256
streams-per-session = 64
buffer-bytes = 33554432
```

需要控制證據時，在同一檔案加入 `[core.control]`。`[[listen]].address` 是 Core 本機綁定 socket，`advertise` 是 Edge 實際撥號使用的 locator。

### 2.2 啟用動態位址池

將 `[addressing]` 改為：

```toml
[addressing]
dynamic = true
pool = ["10.20.50.0/26"]
static = ["10.20.1.20/32=edge-a"]
```

動態模式下，Core 的 `[hop]` 除了常規 named-hop 材料外，還必須包含完整 **21 鍵動態材料束**（根簽地址目錄 `directory` 與雙簽、allocator `fence` 與雙簽、`device-identity`、`issuer-authorization` 與雙簽、`allocator-epoch`、5 個租約時長秒數、`issuer-epoch`、`directory-head-sequence/hash`、`fence-head-sequence/digest`）。

### 2.3 啟用 `[business]` 轉發

在 Core 與 Edge 設定檔末尾都加上以下區塊（依業務調整連接埠；ACL 按服務連接埠放行（允許客戶端隨機來源連接埠存取已授權服務埠，回程按已放行流的四元組精確匹配））：

```toml
[business]
enabled = true
allowed-udp-ports = [51820]
allowed-tcp-ports = []
renew-before-seconds = 8
route-grant = "<base64 RouteGrant envelope>"
route-grant-authorization = "<base64 root authorization candidate>"
route-grant-mldsa65 = "<lowercase hex root-auth ML-DSA-65 signature>"
```

`route-grant*` 四鍵為可選的簽章路由授權組，使用時四鍵必須齊全，由 RouteAuthority 離線簽發。

---

## 3. Edge 設定

### 3.1 靜態位址 Edge

在 Edge 建立 `/etc/boreas/edge.toml`：

```toml
version = 4
instance = "edge-a"
endpoint = "direct://203.0.113.10:7443"
address = "10.20.1.20/32"

[credential]
private = "<edge-private-credential>"
certificate = "<edge-certificate-pem>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64 位小寫十六進位網路根指紋>"
policy = "<base64 簽章策略 TBS>"

[hop]
roots = "<base64 roots bundle>"
identity-ca = "<identity CA certificate PEM>"
policy-mldsa65 = "<小寫 hex 簽名>"
core-id = 1
core-generation = 1
core-hop = "<base64 core-hop TBS>"
core-hop-mldsa65 = "<小寫 hex 簽名>"
access = "<base64 initial-access TBS>"
access-mldsa65 = "<小寫 hex 簽名>"
edge-device-id = 2
edge-identity-generation = 1
core-operational = "<base64 Core operational grant>"
operational-mldsa65 = "<小寫 hex 簽名>"
edge-hop = "<base64 edge-hop TBS>"
edge-hop-mldsa65 = "<小寫 hex 簽名>"
static-assignment = "<base64 static assignment TBS>"
static-assignment-mldsa65 = "<小寫 hex 簽名>"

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
route-grant-authorization = "<base64 root authorization candidate>"
route-grant-mldsa65 = "<小寫 hex 簽名>"
```

Core `[addressing].static` 恰好一條，只能是 provision 時指名的首個命名 Edge 的 attach/bootstrap 切片（`"10.20.1.20/32=edge-a"`，`=` 後是小寫 device 標籤如 `edge-a`，不是數字 `[hop].edge-device-id`）；它不是實際靜態 Edge 的 allowlist。實際靜態 Edge 的位址由其簽章 `static-assignment` 決定，並經 `admit-edge` 的 admission record 接入（Core 對記錄重驗簽後才認）；只有首台命名 Edge 的頂層 `address` 還須與這條 bootstrap 記錄一致。

### 3.2 動態租約 Edge

與靜態 Edge 的差異：

- **省略**頂層 `address`，**不寫** `[hop]` 的 `static-assignment` / `static-assignment-mldsa65`；
- `[hop]` 寫入完整 21 鍵動態材料束（綁定同一網路、目標 Core、Edge `device_id` 與代際）；
- `[credential]` 增加兩個用於動態租約 ACK 持有證明簽章的私鑰（PKCS#8 PEM，公鑰須與 `device-identity` 相符）：

```toml
[credential]
private = "<edge-hop-private-credential>"
certificate = "<edge-certificate-pem>"
device-mldsa65-private = "<device-mldsa65-pkcs8-pem>"
```

啟動後，Core 的進程級位址池 owner 從簽章位址目錄分配租約；Edge 驗證租約與使用許可、用裝置私鑰簽 `SignedAck`、把 Active 客戶端狀態持久化至 `DurableStore`，安裝 TUN 位址與已授權路由，並按 `renew-before-seconds` 自動續租。標準離線預簽發部署保持 `[enrollment].enabled = false`。

---

## 4. 驗證、啟動與連通性測試

### 4.1 結構校驗與啟動前檢查

`root-pin`、策略簽章、憑據與位址材料必須來自同一網路。`boreas config check` 只做**結構校驗**（不驗簽、不啟動）；簽章驗算在 `boreas <path>` 啟動時進行。

```sh
sudo boreas config check /etc/boreas/core.toml
sudo boreas config check /etc/boreas/edge.toml
sudo boreas config show /etc/boreas/core.toml --redacted
```

> `check` JSON 可能包含 `config_hash`（敏感等值指紋），請僅保留在本機，不要貼到公開日誌或工單。

啟動前確認：

1. Core 防火牆放行 TCP `7443`；
2. Edge 能連到 Core `advertise` 位址（`nc -vz 203.0.113.10 7443`）；
3. 兩台機器系統時間準確（NTP 同步）；
4. `/dev/net/tun` 可讀寫、`ip` 命令可用。

### 4.2 啟動 Core 與 Edge

先啟動 Core，再啟動 Edge：

```sh
# Core（快速實驗設定則用 /etc/boreas-lab/core.toml）
sudo boreas /etc/boreas/core.toml

# Edge（另一個終端）
sudo boreas /etc/boreas/edge.toml
```

在 Edge 上檢查已安裝的隧道位址與路由（正式預設介面名為 `boreas0` 這類名稱，而非 `tun0`）：

```sh
ip -4 -o address show scope global
ip -4 route show 10.20.0.0/16
```

### 4.3 驗證加密 UDP 轉發與 ACL

以下方式與本倉庫 CI 的雙 network namespace 核心 TUN E2E 相同。把 `<edge-lease-ip>` 換成 Edge 上看到的隧道 IPv4。

在 **Core** 上啟動 UDP echo 服務（綁定 `10.20.1.1:51820`）：

```sh
python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.20.1.1", 51820))
print("echo listening on 10.20.1.1:51820", flush=True)
while True:
    data, addr = s.recvfrom(2048)
    s.sendto(b"ECHO:" + data, addr)
PY
```

在 **Edge** 上用**綁定租約 IP 與授權連接埠**的 socket 發包：

```sh
EDGE_IP=<edge-lease-ip> python3 - <<'PY'
import os, socket
edge_ip = os.environ["EDGE_IP"]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((edge_ip, 51820))
s.settimeout(8)
ok = 0
for i in range(5):
    s.sendto(f"ping-{i}".encode(), ("10.20.1.1", 51820))
    data, _ = s.recvfrom(2048)
    if data.startswith(b"ECHO:"):
        ok += 1
print(f"ECHO_OK={ok}/5")
PY
```

看到 `ECHO_OK=5/5` 代表傳輸、內層 TLS、HELLO/ATTACH、（動態時）ADDRESS 分配與簽章 ACK、TUN/路由安裝、PQ E2E 加密 BUSINESS 與 ACL 全鏈路打通。用未授權連接埠（例如 `9999`）發包則不應收到回包。

---

## 5. systemd 常駐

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
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

Edge 將 `ExecStart` 改為 `/usr/local/bin/boreas /etc/boreas/edge.toml`。

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now boreas
sudo systemctl status boreas
journalctl -u boreas -f
```

root 執行時狀態根位於 `/var/lib/boreas/v4/<network-hex>/<core|edge>/<instance>`（`0700`）。不要在正式 unit 設定 `BOREAS_BUSINESS_TEST_DURATION_SECS`（那是測試限時退出參數）。

## 6. WSS 模式

Core listener 設 `transport = "wss"`，`address` 為本機 TLS socket，`advertise` 寫 `wss://域名/路徑` 並提供 PEM `certificate-chain` / `private-key`；Edge `endpoint` 路徑與 `advertise` 相同。`fallback-page = true` 提供內建瀏覽器頁面；`random-path` 僅 WSS 可寫 `false`（或不寫）。完整步驟見 [WSS 雙機教程](wss.zh-TW.md)。

## 7. 常見問題

- **設定權限錯誤：** 目錄 `0700`、檔案 `0600`、屬主為執行使用者（通常 root）；Edge 使用單一檔案路徑。
- **動態分配失敗：** 檢查 Core `dynamic = true` 且 `pool` 非空、雙端 21 鍵動態束完整且同屬一組 directory/fence/epoch、Edge 兩個 device 私鑰與 `device-identity` 相符、系統時鐘準確。
- **Core 報 `signed status snapshot has expired`：** 執行 [`renew-status`](#續期狀態快照core-每-24-小時必須執行) 後再啟動。
- **Edge 一直重連：** 連線中斷、CDN 或 Core 不可用時 Edge 不退出，日誌中的 `connection lost`、`connection failed` 行給出具體錯誤與下次重試時間。憑證、簽章或撤銷類錯誤不會重試。
- **`attachment is not valid yet`：** Edge 時鐘比 Core 慢 60 秒以上，同步時間後自動恢復。
- **`the server certificate is not trusted`：** Edge 使用系統 CA（Debian/Ubuntu 需安裝 `ca-certificates`）；自簽 CA 以環境變數 `SSL_CERT_FILE` 指定。
- **隧道已連但業務無回包：** 兩端皆設 `business.enabled = true`；確認目的連接埠在 `allowed-udp-ports` 內（來源連接埠可用隨機埠，ACL 會自動放行對應回程）；以 `ip -4 addr` / `ip -4 route` 確認隧道位址與路由。
- **找不到 TUN 或 `ip`：** `sudo modprobe tun` 並安裝 `iproute2`。

多 Edge 與多 Core 拓撲見 [Core 拓撲教程](linux-core-mesh-topology.zh-TW.md)。
## 線上邀請入網

- `boreas invite create <core.toml> --mode static --address <ipv4/32>` 在純靜態 Core（`provision-core --static`）與動態 Core 上均可簽發；`--mode dynamic` 需要動態 Core 位址池，純靜態 Core 上會被拒絕。簽署金鑰預設取自 `<core.toml 目錄>`（`provision-core` 的 `root-keys/` 與 `ia-keys/`）。
- 線上入網的 Edge 由簽發 Core 自動准入（靜態邀請另寫靜態預留），無需再跑 `admit-edge`；執行 `boreas enroll <link> --output edge.toml` 後直接 `boreas edge.toml`（或 `enroll ... --start`）。
- `enroll` 會比對產物的 root pin（`pin`）與 network ID（`net`）是否與邀請連結一致，不一致直接拒絕且不寫檔。
