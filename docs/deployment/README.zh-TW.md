# 兩台 Linux 主機互連：從零開始

> **pre10 源码契约：** 非 CDN 一律使用默认 `direct`，绝不使用外层 TLS/WSS。下方示例选择 Direct，不需要 `BOREAS_TLS_NAME`、`BOREAS_WS_HOST`、`outer.pem`、`outer.key` 或 `outer-ca.pem`。仅真实 CDN 入口/回源链路可显式设置 `BOREAS_TRANSPORT=cdn-wss`，此时客户端须设置 TLS 名、回源端须安装外层服务端材料。裸 `wss` 被拒绝；历史 pre.9 二进制不实现该新契约，两端必须使用配套源码构建。

[简体中文](README.md) · 繁體中文 · [English](README.en.md)

這份教學只做一件事：**讓 Core 和 Edge 能透過 `10.20.1.1`、`10.20.1.2` 互相存取。** 你不需要先懂 TLS、PKI、TUN 或 Rust；遇到這些名詞時，會說明它在這裡是做什麼的。

- 適用版本：**`v0.1.0-pre.9` x86-64 Linux**，兩台機器使用同一個二進位檔。
- 主流程：Direct TCP + 已認證加密的非 TLS PQ hop/E2E，不經過 CDN，不需要購買網域名稱。
- 管理方式：systemd。不要和舊版 `pre.3` 的手動命令混用。
- 專案仍是開發預覽。請用可重裝的測試機，保留雲端主控台等帶外管理入口；不要先拿正式伺服器試驗。

> **完成標誌**：兩端狀態裡 `daemon_connected` 和 `status_fresh` 都為 `true`，而且雙向 `ping` 都成功。只看 `systemctl` 顯示 `active` 不算完成。

<a id="workflow"></a>

## 0. 先分清兩台機器和三個位址

| 名稱 | 它是什麼 | 本教學的值 |
| --- | --- | --- |
| Core | 有公網 IP、等待 Edge 接入的機器 | 隧道 IP：`10.20.1.1` |
| Edge | 主動連接 Core 的機器，可以在 NAT 後面 | 隧道 IP：`10.20.1.2` |
| Core 公網 IP | Edge 建立連線時存取的真實位址 | 範例：`203.0.113.10`，**必須替換** |
| 隧道 IP | 連線建立後，兩台機器互訪使用的位址 | 就是上面的 `10.20.1.x` |
| 憑證名稱 | Edge 用來核對 Core 憑證的名字 | 範例：`boreas.internal`，依教學簽發即可 |

本教學最終得到：

```text
Edge                                              Core
10.20.1.2  ── 加密隧道 ──> 203.0.113.10:8443 ──> 10.20.1.1
```

一般上網流量不走這條隧道。Boreas 只添加到對端隧道 IP 的一條路由，不改預設路由或系統 DNS。

### 開始前檢查

**Core：**

1. 在雲端平台安全群組和本機防火牆中，允許 Edge 存取 **TCP 8443**。不需要開放 UDP。
2. 確認 SSH 不依賴 `10.20.1.0/24` 網段，避免和範例隧道位址衝突。

**Core 和 Edge 都執行：**

```sh
uname -m
ls -l /dev/net/tun
date -u
systemctl --version | head -n 1
```

`uname -m` 應輸出 `x86_64`。如果 `/dev/net/tun` 不存在，可嘗試 `sudo modprobe tun`；容器/VPS 若仍沒有這個裝置，需要服務商開啟 TUN，繼續複製命令也解決不了。

程式還需要 `curl`、`ip`、`ping`、`readelf`、`sha256sum`。Debian/Ubuntu 可安裝：

```sh
sudo apt-get update
sudo apt-get install -y curl iproute2 iputils-ping binutils coreutils ca-certificates
```

## 1. 下載程式（Core 和 Edge 都執行）

發布頁依 CPU 架構命名的 `tar.gz` 是基礎 CLI 套件，**不是本教學需要的帶網路功能的二進位檔**。請下載名稱帶 `pq768` 的獨立二進位檔；教學另下載同版本原始碼封存檔，只是為了使用其中的安裝腳本。

```sh
sudo -i
umask 077
mkdir -p /root/boreas-download
cd /root/boreas-download

BASE=https://github.com/Lanlan13-14/Boreas/releases/download/v0.1.0-pre.9
BIN=boreas-linux-x86_64-musl-pq768
curl -fLO "$BASE/$BIN"
curl -fLO "$BASE/SHA256SUMS-0.1.0-pre.9"
curl -fLO "$BASE/boreas-0.1.0-pre.9-source.tar.gz"
# 只校驗本教學下載的兩個檔案，不因清單裡其他未下載檔案而報錯
grep -E '  (boreas-linux-x86_64-musl-pq768|boreas-0\.1\.0-pre\.8-source\.tar\.gz)$' \
  SHA256SUMS-0.1.0-pre.9 | sha256sum -c -
install -m 0755 "$BIN" /usr/local/bin/boreas
boreas doctor
```

校驗結果中，二進位檔和原始碼封存檔都應顯示 `OK`；`doctor` 應包含 `"daemon":true`、`"tls_backend":true` 和 `"networking":true`。

> SHA-256 檢查只能發現下載損壞或與發布清單不一致，不能替代軟體來源審核。不要執行來源不明的二進位檔，也不要使用 `curl ... | sh`。

<a id="offline-issuance"></a>

## 2. 簽發連線所需的材料（只在 Core 或一台獨立簽發機執行）

可以把 Core 當作測試用簽發機，使用剛安裝的同一個 `boreas`。`ca/` 是整個網路的管理鑰匙：**不要複製到 Edge，不要提交到 Git，也不要上傳到雲端硬碟。**

先在 Core 上建立私有工作目錄，並產生一個網路 ID：

```sh
sudo -i
umask 077
mkdir -p /root/boreas-pki
cd /root/boreas-pki
NET_ID=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
printf '%s\n' "$NET_ID" > ./net-id
printf 'NET_ID=%s\n' "$NET_ID"
```

記下輸出的 32 位十六進位 `NET_ID`（不要包含前面的 `NET_ID=`），後面兩台機器都要用。然後執行：

<a id="network-policy"></a>

```sh
boreas pki init-ca --ca-dir ./ca --net-id "$NET_ID" --validity-days 365

# Core：身分效期 365 天；憑證名稱與後面的 boreas.internal 對應
boreas pki issue-node --ca-dir ./ca --out-dir ./core --role core \
  --home-core 1 --vip-octet 1 --generation 1 --validity-hours 8760 \
  --outer-san boreas.internal

# Edge：不需要 WSS 伺服器端憑證
boreas pki issue-node --ca-dir ./ca --out-dir ./edge --role edge \
  --home-core 1 --vip-octet 2 --generation 1 --validity-hours 8760

# 網路授權狀態每天需要更新一次；見「日常維護」
boreas pki sign-status --ca-dir ./ca --out ./status.signed \
  --sequence 1 --ttl-seconds 86400

# 簽章網路策略：規定本網路使用 10.20.0.0/16
boreas pki sign-policy --ca-dir ./ca --out-dir ./policy-issued \
  --sequence 1 --ttl-seconds 31536000

cp ./status.signed ./core/status.signed
cp ./status.signed ./edge/status.signed
cp ./core/local.signed ./edge/peer.signed
cp ./edge/local.signed ./core/peer.signed

boreas pki verify-bundle --material-dir ./core --require-peer
boreas pki verify-bundle --material-dir ./edge --require-peer
```

兩次驗包都應顯示 `"status":"ok"`。Core 的本機／對端節點 ID 是 `1/2`，Edge 是 `2/1`。

### 這些檔案是什麼？

- `identity.key`：本機私鑰。Core 和 Edge 各有一份，**絕不能互相複製**。
- `local.signed`：本機已簽章的身分。
- `peer.signed`：允許連線的對端身分，不是對端私鑰。
- `outer.pem` / `outer.key`：Core 的 WSS 憑證和私鑰。
- `outer-ca.pem`：Edge 用來信任 Core 私有憑證的 CA 公鑰憑證。
- `status.signed`：網路授權狀態，範例效期為 24 小時。
- `policy/`：本網路允許使用哪個網段的簽章規則。

如果你使用獨立簽發機，只需把下面的 `core/`、`edge/` 等輸出安全地傳到對應機器；不要把整個工作目錄發給兩端。

## 3. 準備兩台機器的設定

下面分 Core 和 Edge 操作。路徑、檔名、權限不要隨意省略：安裝器會拒絕不安全的材料目錄。

### 3.1 Core

在 Core 的 `/root/boreas-pki` 中執行：

```sh
install -d -m 0700 /root/boreas-stage/material /root/boreas-stage/policy /root/boreas-stage/pins
cp ./core/* /root/boreas-stage/material/
cp /root/boreas-download/boreas-linux-x86_64-musl-pq768 /root/boreas-stage/boreas
install -m 0600 ./policy-issued/tbs.cbor /root/boreas-stage/policy/policy.tbs
install -m 0600 ./policy-issued/ed25519.sig /root/boreas-stage/policy/policy.ed25519.sig
install -m 0600 ./policy-issued/mldsa65.sig /root/boreas-stage/policy/policy.mldsa65.sig
install -m 0600 ./policy-issued/root-ed25519.der /root/boreas-stage/pins/root.ed25519.der
install -m 0600 ./policy-issued/root-mldsa65.der /root/boreas-stage/pins/root.mldsa65.der
```

在 Core 建立 `/root/boreas-stage/node.toml`，先把 `net_id` 那一行換成你實際的 32 位值：

```toml
version = 2

[node]
net_id = "把這裡替換成你的網路ID"
role = "core"
home_core_id = 1
vip_octet = 1
node_id = 1
identity_generation = 1
security_mode = "e2e-required"
suite = "pq768"

[paths]
identity_key = "/root/boreas-stage/material/identity.key"
roots = ["/root/boreas-stage/material/roots.cbor"]
state_dir = "/opt/boreas/state"

[uplink]
primary = "boreas.internal:8443"
paths = 1
probe_paths = 0

[limits]
ipv6 = false
advertise_routes = false
accept_routes = false
edge_direct = false
allow_edges = true
default_route = false
```

### 3.2 Edge

**在簽發機（本教學中的 Core）打包只給 Edge 的檔案：**

```sh
cd /root/boreas-pki
install -d -m 0700 /root/boreas-edge-export/material /root/boreas-edge-export/policy-issued
cp -a ./edge/. /root/boreas-edge-export/material/
cp -a ./policy-issued/. /root/boreas-edge-export/policy-issued/
tar -C /root -czf /root/boreas-edge-export.tar.gz boreas-edge-export
```

把這個壓縮檔安全地傳到 Edge 的 `/root/`。可以用 `scp`、雲端主控台檔案傳輸等你已有的安全工具；**壓縮檔不能包含 `ca/` 或 `core/`**。

例如你已在自己的電腦上設定好 SSH，可執行（替換兩個公網位址）：

```sh
# 僅範例，在自己的電腦執行；也可直接用 scp 從 Core 傳到 Edge
scp root@Core公網IP:/root/boreas-edge-export.tar.gz ./
scp ./boreas-edge-export.tar.gz root@Edge公網IP:/root/
```

然後在 Edge 解包並準備目錄：

```sh
sudo -i
umask 077
install -d -m 0700 /root/boreas-stage/material /root/boreas-stage/policy /root/boreas-stage/pins
tar -C /root -xzf /root/boreas-edge-export.tar.gz
cp /root/boreas-edge-export/material/* /root/boreas-stage/material/
cp /root/boreas-download/boreas-linux-x86_64-musl-pq768 /root/boreas-stage/boreas
install -m 0600 /root/boreas-edge-export/policy-issued/tbs.cbor /root/boreas-stage/policy/policy.tbs
install -m 0600 /root/boreas-edge-export/policy-issued/ed25519.sig /root/boreas-stage/policy/policy.ed25519.sig
install -m 0600 /root/boreas-edge-export/policy-issued/mldsa65.sig /root/boreas-stage/policy/policy.mldsa65.sig
install -m 0600 /root/boreas-edge-export/policy-issued/root-ed25519.der /root/boreas-stage/pins/root.ed25519.der
install -m 0600 /root/boreas-edge-export/policy-issued/root-mldsa65.der /root/boreas-stage/pins/root.mldsa65.der
```

在 Edge 建立 `/root/boreas-stage/node.toml`，同樣替換 `net_id`：

```toml
version = 2

[node]
net_id = "把這裡替換成你的網路ID"
role = "edge"
home_core_id = 1
vip_octet = 2
node_id = 2
identity_generation = 1
security_mode = "e2e-required"
suite = "pq768"

[paths]
identity_key = "/root/boreas-stage/material/identity.key"
roots = ["/root/boreas-stage/material/roots.cbor"]
state_dir = "/opt/boreas/state"

[uplink]
primary = "boreas.internal:8443"
paths = 1
probe_paths = 0

[limits]
ipv6 = false
advertise_routes = false
accept_routes = false
edge_direct = false
allow_edges = false
default_route = false
```

最後在兩台機器執行：

```sh
chown -R root:root /root/boreas-stage
find /root/boreas-stage -type d -exec chmod 0700 {} \;
find /root/boreas-stage -type f -exec chmod 0600 {} \;
/usr/local/bin/boreas config-check /root/boreas-stage/node.toml
```

設定檢查通過只說明檔案格式正確；身分是否相符、連接埠是否能連、隧道是否可用，要到啟動後驗證。

## 4. 取得安裝腳本（Core 和 Edge 都執行）

安裝腳本必須和二進位檔來自同一個 `pre.9` 提交。不要從其他分支或舊標籤拿腳本混用。

```sh
cd /root
cp /root/boreas-download/boreas-0.1.0-pre.9-source.tar.gz ./
```

第 1 步已校驗過二進位檔和原始碼封存檔；如果檔案沒有變化，可以直接解壓：

```sh
cd /root
tar -xzf boreas-0.1.0-pre.9-source.tar.gz
cd boreas-0.1.0-pre.9
```

後續安裝命令都在這個原始碼目錄執行。

## 5. 安裝（Core 和 Edge 都執行）

這裡的「一鍵安裝」只是把已經準備好的檔案安裝到 `/opt/boreas`，**不會下載、簽發材料或啟動服務**。先預演，確認通過後再正式安裝。

在目前原始碼目錄執行：

```sh
# 兩台機器都填入同一個 32 位網路 ID（不要加引號以外內容）
NET_ID=你的網路ID

STAGE=/root/boreas-stage
DIGEST=$(sha256sum "$STAGE/boreas" | cut -d' ' -f1)
RELEASE_ID=pre9-first-install

install_boreas() {
  sh tools/deploy/one-click.sh \
    --stage "$STAGE" --network-id "$NET_ID" --sha256 "$DIGEST" \
    --release "$RELEASE_ID" --service systemd --accept-legacy-service "$@"
}

install_boreas --dry-run
```

沒有報錯後再執行：

```sh
install_boreas --apply
cat /opt/boreas/active
boreas doctor
```

`/opt/boreas/active` 應輸出 `pre9-first-install`。此命令會安裝 systemd 服務，但暫不啟動。它使用的是倉庫現有的 root 開發服務範本，只適合預覽測試。

## 6. 告訴程式本機是 Core 還是 Edge

`boreas.env` 寫本機的連線參數，不要填 `/32`，也不要把 Core 和 Edge 兩份內容合併。

先建立檔案（Core 和 Edge 都執行）：

```sh
install -d -m 0700 -o root -g root /etc/boreas
install -m 0600 -o root -g root /dev/null /etc/boreas/boreas.env
```

**Core** 的 `/etc/boreas/boreas.env`：

```ini
BOREAS_TRANSPORT=direct
BOREAS_ROLE=core
BOREAS_VIP=10.20.1.1
BOREAS_PEER_VIP=10.20.1.2
BOREAS_LISTEN=0.0.0.0:8443
BOREAS_TUN_NAME=btun0
BOREAS_MTU=1360
```

**Edge** 的 `/etc/boreas/boreas.env`，把第一處位址換成 Core 的真實公網 IP：

```ini
BOREAS_TRANSPORT=direct
BOREAS_ROLE=edge
BOREAS_VIP=10.20.1.2
BOREAS_PEER_VIP=10.20.1.1
BOREAS_CONNECT=203.0.113.10:8443
BOREAS_WS_HOST=boreas.internal:8443
BOREAS_TUN_NAME=btun0
BOREAS_MTU=1360
```

最容易填錯的三項：

- `BOREAS_CONNECT` 是 **Core 公網 IP + 連接埠**，不是 `10.20.1.1`。
- `BOREAS_TLS_NAME` 必須和簽發 Core 時 `--outer-san` 的名稱一致，不能帶連接埠。
- `BOREAS_WS_HOST` 可以帶連接埠；本教學不需要公網 DNS 解析 `boreas.internal`。

啟動腳本會自行建立 `btun0` 和隧道位址。**不要提前手動建立 `btun0`。**

<a id="verify-and-maintain"></a>

## 7. 啟動並驗證

### 先啟動 Core

```sh
systemctl daemon-reload
systemctl start boreas.service
systemctl status boreas.service --no-pager
ss -ltnp 'sport = :8443'
journalctl -u boreas.service -n 50 --no-pager
```

確認 `8443` 正在監聽、日誌沒有錯誤後，再啟動 Edge。

### 再啟動 Edge

```sh
systemctl daemon-reload
systemctl start boreas.service
systemctl status boreas.service --no-pager
journalctl -u boreas.service -n 50 --no-pager
```

### 兩端分別檢查狀態

```sh
boreas ctl status --socket /opt/boreas/state/control.sock
ip -4 addr show dev btun0
ip -4 route show
```

正常狀態應包含：

```text
"daemon_connected":true
"security_mode":"e2e-required"
"status_fresh":true
```

### 最後做雙向測試

Edge 執行：

```sh
ping -c 4 -I 10.20.1.2 10.20.1.1
```

Core 執行：

```sh
ping -c 4 -I 10.20.1.1 10.20.1.2
```

兩邊都收到回覆，才算部署成功。再查看一次 `boreas ctl status`，`tx_packets`、`rx_packets` 應比剛才增加。

現在可以在 Edge 上嘗試 `ssh 使用者@10.20.1.1`。前提是 Core 的 SSH 服務確實在執行、監聽該位址，且主機防火牆允許隧道介面上的連線。

全部通過後，若需要開機啟動，再在兩台機器執行：

```sh
systemctl enable boreas.service
```

## 8. 連不上時，按這個順序查

先在出問題的機器看日誌，不要連續重啟碰運氣：

```sh
journalctl -u boreas.service -n 100 --no-pager
boreas ctl status --socket /opt/boreas/state/control.sock
```

| 你看到的情況 | 先做什麼 |
| --- | --- |
| `config-check` 報錯 | 檢查 `net_id` 是否為同一個 32 位十六進位值；Core/Edge 的 `role`、`vip_octet`、`node_id` 是否與上表一致 |
| 安裝器說摘要不符 | 重新下載 pre.9 二進位檔；確認 `boreas` 來自 `boreas-linux-x86_64-musl-pq768`，不是基礎 CLI 壓縮檔 |
| 安裝器說路徑或權限不安全 | 不要 `chmod -R 777`。確認 `/root/boreas-stage` 為 root 所有、目錄 `0700`、檔案 `0600`，且沒有軟連結 |
| Core 沒監聽 8443 | 看 Core 日誌；檢查 `BOREAS_LISTEN=0.0.0.0:8443`，並確認連接埠沒有被其他程式佔用 |
| Edge 連線逾時 | 查 Core 雲端安全群組和防火牆是否允許 TCP 8443；檢查 Edge 的 `BOREAS_CONNECT` 是否填了 Core 的真實公網 IP |
| 出現 `outer handshake`、憑證或 SAN 錯誤 | 檢查 Core 的 `outer.pem`/`outer.key`、Edge 的 `outer-ca.pem` 是否都在各自的 `material/`；`BOREAS_TLS_NAME` 必須是 `boreas.internal`，不能帶連接埠 |
| `daemon_connected:false` | 檢查兩端網路 ID、材料交換是否正確：Core 的 `peer.signed` 來自 Edge，Edge 的來自 Core；兩端時間是否準確 |
| `status_fresh:false` | 狀態快照已過期。按下一節簽發新序號並更新兩端的 `status.signed` |
| 提示 `btun0`、位址或路由已存在 | 先 `systemctl stop boreas.service`，查明是誰建立的；不要強行覆蓋既有網路設定 |
| 已連線但只有一個方向能 `ping` | 兩端都執行 `ip -4 addr show dev btun0` 和 `ip -4 route get 對端隧道IP`；檢查主機防火牆是否攔截 ICMP |

靜態 OpenSSL 在某些主機上找不到系統 CA 路徑時，可在 `boreas.env` 增加：

```ini
SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
```

僅當該檔案確實存在時使用，例如先執行 `ls -l /etc/ssl/certs/ca-certificates.crt`。私有 CA 已隨材料提供，但仍不能靠刪除 CA 檔案或關閉憑證驗證來解決錯誤。

## 9. 日常維護：憑證、授權狀態、重啟和停用

### 每天更新授權狀態

本教學把 `status.signed` 的效期設為 24 小時。**這是目前協定的限制，不是可以省略的建議。** 過期後隧道會停止承載業務流量。

在簽發機上、舊狀態過期前執行（序號必須遞增）：

```sh
cd /root/boreas-pki
boreas pki sign-status --ca-dir ./ca --out ./status-2.signed \
  --sequence 2 --ttl-seconds 86400
```

把同一個新檔案分發到兩台機器。假設已把 `status-2.signed` 放在目標機的 `/root/`，執行：

```sh
RELEASE_ID=$(cat /opt/boreas/active)
install -m 0600 -o root -g root /root/status-2.signed \
  "/opt/boreas/releases/$RELEASE_ID/materials/status.signed.new"
mv "/opt/boreas/releases/$RELEASE_ID/materials/status.signed.new" \
  "/opt/boreas/releases/$RELEASE_ID/materials/status.signed"
boreas ctl status --socket /opt/boreas/state/control.sock
```

確認 `status_sequence` 已更新、`status_fresh:true`。下次使用序號 `3`，不要重複使用 `2`，也不要降低序號。**不要刪除 `/opt/boreas/state` 裡的狀態檔案來繞過檢查。**

如果準備長期使用，應把簽發、審核和安全分發安排成受控的維運流程；私鑰所在的 `ca/` 不應放在排程任務都能直接讀取的連網伺服器上。

### 身分到期或重新安裝

本教學簽發的節點身分效期是 365 天，CA 也是 365 天。到期前需要按變更流程續簽；涉及根金鑰、網路策略或版本切換時，先讀[策略與狀態說明](POLICY-STATE.md)，不要直接覆蓋舊材料。

同一個安裝 `RELEASE_ID` 只接受完全相同的輸入。修改二進位檔、設定、策略或材料後重新安裝時，使用新的 ID，例如 `pre9-second-install`，並重做預演和雙向驗收。

### 重啟、停止、解除安裝前該知道的事

```sh
systemctl restart boreas.service   # 修改 boreas.env 後重啟
systemctl stop boreas.service      # 停止隧道
systemctl disable boreas.service   # 取消開機啟動
```

正常停止後，啟動腳本會清理自己添加的隧道位址和路由。保留 `/opt/boreas/state`，不要把它當快取刪除。倉庫的安裝器沒有提供通用一鍵解除安裝命令；清理現有部署前先備份並核對實際檔案。

## 10. 選用：其他連線方式和進階部署

### 不用 WSS，改用 TCP 直連

兩端同時把 `BOREAS_TRANSPORT=cdn-wss` 改為 `BOREAS_TRANSPORT=direct`，再重啟並重新驗收。Core 仍需放行 TCP 8443。

`direct` 沒有外層 TLS 和 WebSocket，不能經過 CDN；Boreas 自己的認證與加密仍然啟用。不要為了「能連上」而在一端 WSS、另一端 direct——兩端必須一致。

### 使用公共 CA 或 CDN

Core 材料目錄中的 `outer.pem` 和 `outer.key` 必須是實際公網服務使用的完整憑證鏈與私鑰；Edge 的 `BOREAS_TLS_NAME` 填憑證 DNS SAN 中的網域名稱。公共 CA 場景通常不需要分發 `outer-ca.pem`，使用系統信任根即可。

CDN／反向代理必須支援 WebSocket、正確的 Host/SNI 和路徑 `/tunnel`，並設定合適的連線逾時。安裝器不會替你申請網域憑證、設定 DNS 或 CDN。更換這些元件後，要重新驗證，而不是只檢查連接埠是否開放。

### 多 Core、私有 DNS、非特權執行

這些不是雙機教學裡的開關：

- [多 Core 拓撲](linux-core-mesh-topology.zh-TW.md)：使用獨立的 `boreas node mesh-run`、拓撲檔案和材料配置。
- [私有 DNS](../engineering/dns-daemon-deployment.md)：需要另外簽發和安裝區資料；雙機互連不要求它。
- [離線雙簽 systemd 服務](VERIFIED-SERVICE.md)：適用於需要發布簽章、非特權執行和就緒失敗回退的部署；不要與本教學的 root 開發服務混裝。

## 術語速查

| 名詞 | 在本教學裡的意思 |
| --- | --- |
| Core / Edge | 等待接入的一端 / 主動連線的一端 |
| VIP、隧道 IP | Boreas 分配給節點的內網位址，不是公網 IP |
| WSS | TLS 加 WebSocket；用來承載加密連線，不是另一種組網協定 |
| CA、憑證 | 給節點身分或 WSS 服務簽章、供對端核驗身分的材料 |
| `peer.signed` | 對端被允許接入的公開身分，不包含對端私鑰 |
| TUN、`btun0` | Linux 用來把隧道 IP 封包交給 Boreas 的虛擬網卡 |
| 狀態快照 | 帶效期和序號的授權資訊，防止舊授權無限期使用 |
| 網路策略 | 本網路允許使用哪些位址的簽章規則 |
| pin | 提前儲存的根公鑰，用於核對網路策略的簽章者 |
