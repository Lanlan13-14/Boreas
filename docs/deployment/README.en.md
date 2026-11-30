# Connect Two Linux Hosts: From Zero

> **pre10 source contract:** Non-CDN connections use `direct` (the default), never outer TLS/WSS. The snippets below use Direct, so `BOREAS_TLS_NAME`, `BOREAS_WS_HOST`, `outer.pem`, `outer.key` and `outer-ca.pem` are not needed. Only an actual CDN ingress/origin leg may explicitly use `BOREAS_TRANSPORT=cdn-wss`, with a client TLS name and origin credentials. Bare `wss` is rejected. Older pre.9 binaries do not implement this new contract; use matching source/builds on both hosts.

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · English

This guide has one goal: **let Core and Edge reach each other using `10.20.1.1` and `10.20.1.2`.** You do not need to understand TLS, PKI, TUN, or Rust up front; each term is explained briefly where you first use it.

- Version: **`v0.1.0-pre.9` on x86-64 Linux**, using the same binary on both hosts.
- Main path: Direct TCP plus authenticated/encrypted TLS-less PQ hop and E2E, no CDN, no domain purchase required.
- Service manager: systemd. Do not mix this with manual commands from older `pre.3`.
- Boreas is a development preview. Use rebuildable test hosts and keep out-of-band console access, not a production machine.

> **When you are done**: both hosts report `"daemon_connected":true` and `"status_fresh":true`, and two-way `ping` works. `systemctl` saying `active` alone is not enough.

<a id="workflow"></a>

## 0. Keep the Two Hosts and Three Addresses Straight

| Term | What it is | Value in this guide |
| --- | --- | --- |
| Core | Public server waiting for Edge to connect | Tunnel IP: `10.20.1.1` |
| Edge | Machine dialing Core; can be behind NAT | Tunnel IP: `10.20.1.2` |
| Core public IP | Real address Edge dials to connect | Example: `203.0.113.10`, **must replace** |
| Tunnel IP | Private IP used to reach the peer after connecting | `10.20.1.x` above |
| Certificate name | Name Edge checks on Core's certificate | Example: `boreas.internal` (issued below) |

Target layout:

```text
Edge                                              Core
10.20.1.2  ── encrypted tunnel ──> 203.0.113.10:8443 ──> 10.20.1.1
```

Regular internet traffic does not go through this tunnel. Boreas adds only one route to the peer's tunnel IP and leaves your default route and system DNS alone.

### Before you start

**On Core:**

1. Allow inbound **TCP 8443** from Edge in both your cloud security group and host firewall. UDP is not needed.
2. Make sure SSH does not use `10.20.1.0/24`, so the tunnel IP does not conflict.

**On both Core and Edge:**

```sh
uname -m
ls -l /dev/net/tun
date -u
systemctl --version | head -n 1
```

`uname -m` should print `x86_64`. If `/dev/net/tun` is missing, try `sudo modprobe tun`. On containers or VPSs that still lack `/dev/net/tun`, your provider must enable TUN before continuing.

You also need `curl`, `ip`, `ping`, `readelf`, and `sha256sum`. On Debian/Ubuntu:

```sh
sudo apt-get update
sudo apt-get install -y curl iproute2 iputils-ping binutils coreutils ca-certificates
```

## 1. Download the Program (Run on Both Core and Edge)

The architecture `.tar.gz` files on the release page are basic CLI packages, **not the full networking binary for this guide**. Download the standalone binary with `pq768` in its name; we also download the matching source archive only for its install scripts.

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
# Verify only the two downloaded files so missing unrelated assets do not fail the check
grep -E '  (boreas-linux-x86_64-musl-pq768|boreas-0\.1\.0-pre\.8-source\.tar\.gz)$' \
  SHA256SUMS-0.1.0-pre.9 | sha256sum -c -
install -m 0755 "$BIN" /usr/local/bin/boreas
boreas doctor
```

Both downloaded files should print `OK`. `boreas doctor` should include `"daemon":true`, `"tls_backend":true`, and `"networking":true`.

> SHA-256 only detects corrupted downloads or mismatches against the checksum file; it does not prove who built an untrusted file. Never run untrusted binaries or pipe remote scripts to a shell.

<a id="offline-issuance"></a>

## 2. Issue Keys and Certificates (Run Only on Core or a Separate Issuer)

For testing, you can run this on Core using the `boreas` you just installed. Keep `ca/` private: **do not copy it to Edge, commit it to Git, or upload it anywhere.**

Create a private working directory and generate a network ID:

```sh
sudo -i
umask 077
mkdir -p /root/boreas-pki
cd /root/boreas-pki
NET_ID=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
printf '%s\n' "$NET_ID" > ./net-id
printf 'NET_ID=%s\n' "$NET_ID"
```

Save the 32-hex-character `NET_ID` value (without `NET_ID=`); both hosts need the exact same string. Then issue the materials:

<a id="network-policy"></a>

```sh
boreas pki init-ca --ca-dir ./ca --net-id "$NET_ID" --validity-days 365

# Core: 365-day identity; certificate name matches boreas.internal below
boreas pki issue-node --ca-dir ./ca --out-dir ./core --role core \
  --home-core 1 --vip-octet 1 --generation 1 --validity-hours 8760 \
  --outer-san boreas.internal

# Edge: does not need a WSS server certificate
boreas pki issue-node --ca-dir ./ca --out-dir ./edge --role edge \
  --home-core 1 --vip-octet 2 --generation 1 --validity-hours 8760

# Status snapshots expire after 24 hours; see Routine Maintenance
boreas pki sign-status --ca-dir ./ca --out ./status.signed \
  --sequence 1 --ttl-seconds 86400

# Signed network policy: allows the 10.20.0.0/16 overlay prefix
boreas pki sign-policy --ca-dir ./ca --out-dir ./policy-issued \
  --sequence 1 --ttl-seconds 31536000

cp ./status.signed ./core/status.signed
cp ./status.signed ./edge/status.signed
cp ./core/local.signed ./edge/peer.signed
cp ./edge/local.signed ./core/peer.signed

boreas pki verify-bundle --material-dir ./core --require-peer
boreas pki verify-bundle --material-dir ./edge --require-peer
```

Both `verify-bundle` commands should print `"status":"ok"`. Core's local/peer node IDs are `1/2`, and Edge's are `2/1`.

### What are these files?

- `identity.key`: private identity key for one host. **Never copy it between Core and Edge.**
- `local.signed`: signed identity of this host.
- `peer.signed`: signed public identity of the allowed peer (not the peer's private key).
- `outer.pem` / `outer.key`: Core's WSS certificate and private key.
- `outer-ca.pem`: CA certificate that Edge uses to verify Core's private certificate.
- `status.signed`: short-lived authorization snapshot (24 hours in this guide).
- `policy/`: signed network prefix policy.

If you use a separate issuer machine, transfer only `core/` or `edge/` to the matching host; never transfer `ca/` to Edge.

## 3. Prepare Files and Config on Both Hosts

Keep directory ownership as `root`, directory permissions as `0700`, and file permissions as `0600`. The installer rejects unsafe permissions or extra files.

### 3.1 Core

Run in `/root/boreas-pki` on Core:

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

Create `/root/boreas-stage/node.toml` on Core and replace `net_id` with your 32-hex value:

```toml
version = 2

[node]
net_id = "REPLACE_WITH_YOUR_NET_ID"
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

**On the issuer host (Core in this guide), package only Edge's files:**

```sh
cd /root/boreas-pki
install -d -m 0700 /root/boreas-edge-export/material /root/boreas-edge-export/policy-issued
cp -a ./edge/. /root/boreas-edge-export/material/
cp -a ./policy-issued/. /root/boreas-edge-export/policy-issued/
tar -C /root -czf /root/boreas-edge-export.tar.gz boreas-edge-export
```

Transfer `/root/boreas-edge-export.tar.gz` to Edge's `/root/` using `scp` or another secure file transfer tool. **Never include `ca/` or `core/`.**

Example from your local computer if both servers are reachable over SSH:

```sh
# Example only; or scp directly from Core to Edge
scp root@CORE_PUBLIC_IP:/root/boreas-edge-export.tar.gz ./
scp ./boreas-edge-export.tar.gz root@EDGE_PUBLIC_IP:/root/
```

On Edge, unpack the files and set up staging:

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

Create `/root/boreas-stage/node.toml` on Edge and replace `net_id` with the same 32-hex value:

```toml
version = 2

[node]
net_id = "REPLACE_WITH_YOUR_NET_ID"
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

Then run on **both hosts**:

```sh
chown -R root:root /root/boreas-stage
find /root/boreas-stage -type d -exec chmod 0700 {} \;
find /root/boreas-stage -type f -exec chmod 0600 {} \;
/usr/local/bin/boreas config-check /root/boreas-stage/node.toml
```

Passing `config-check` only checks syntax and required fields; actual identity matching and connectivity are checked after starting the service.

## 4. Unpack the Install Scripts (Run on Both Core and Edge)

The install scripts must match the `pre.9` release. Do not mix scripts from older tags or other branches.

```sh
cd /root
cp /root/boreas-download/boreas-0.1.0-pre.9-source.tar.gz ./
tar -xzf boreas-0.1.0-pre.9-source.tar.gz
cd boreas-0.1.0-pre.9
```

Run the installation commands below from this directory.

## 5. Install (Run on Both Core and Edge)

"One-click install" only installs the files you already prepared into `/opt/boreas`. **It does not download binaries, issue keys, or start the service.** Run `--dry-run` first, then `--apply`.

```sh
# Enter the same 32-hex network ID on both hosts
NET_ID=REPLACE_WITH_YOUR_NET_ID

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

If there are no errors, run:

```sh
install_boreas --apply
cat /opt/boreas/active
boreas doctor
```

`/opt/boreas/active` should print `pre9-first-install`. This installs the development root systemd unit without starting it yet.

## 6. Configure Role and Connection Settings (`boreas.env`)

`boreas.env` configures this host's role and runtime endpoints. Do not add `/32` to the IPs, and do not combine Core and Edge settings into one file.

Create the file on **both hosts**:

```sh
install -d -m 0700 -o root -g root /etc/boreas
install -m 0600 -o root -g root /dev/null /etc/boreas/boreas.env
```

**Core** `/etc/boreas/boreas.env`:

```ini
BOREAS_TRANSPORT=direct
BOREAS_ROLE=core
BOREAS_VIP=10.20.1.1
BOREAS_PEER_VIP=10.20.1.2
BOREAS_LISTEN=0.0.0.0:8443
BOREAS_TUN_NAME=btun0
BOREAS_MTU=1360
```

**Edge** `/etc/boreas/boreas.env` (replace `203.0.113.10` with Core's real public IP):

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

Three common mistakes to avoid:

- `BOREAS_CONNECT` is **Core's public IP:port**, not `10.20.1.1`.
- For explicit CDN WSS only, `BOREAS_TLS_NAME` must match Core's `--outer-san` (`boreas.internal`) without a port.
- `BOREAS_WS_HOST` may include `:8443`; `boreas.internal` does not need public DNS resolution here.

The wrapper script creates `btun0`, assigns your VIP, and adds the `/32` peer route automatically. **Do not create `btun0` manually in advance.**

<a id="verify-and-maintain"></a>

## 7. Start and Verify

### Start Core first

```sh
systemctl daemon-reload
systemctl start boreas.service
systemctl status boreas.service --no-pager
ss -ltnp 'sport = :8443'
journalctl -u boreas.service -n 50 --no-pager
```

Wait until TCP `8443` is listening and there are no errors in the log, then start Edge.

### Start Edge

```sh
systemctl daemon-reload
systemctl start boreas.service
systemctl status boreas.service --no-pager
journalctl -u boreas.service -n 50 --no-pager
```

### Check status and routes on both hosts

```sh
boreas ctl status --socket /opt/boreas/state/control.sock
ip -4 addr show dev btun0
ip -4 route show
```

Look for these values in the status output:

```text
"daemon_connected":true
"security_mode":"e2e-required"
"status_fresh":true
```

### Test two-way ping

On Edge:

```sh
ping -c 4 -I 10.20.1.2 10.20.1.1
```

On Core:

```sh
ping -c 4 -I 10.20.1.1 10.20.1.2
```

When both directions reply and `tx_packets`/`rx_packets` increase in `boreas ctl status`, the tunnel is working.

You can now try `ssh USER@10.20.1.1` from Edge, provided SSH is running on Core and allowed on `btun0`.

After verification passes, enable start-on-boot if desired:

```sh
systemctl enable boreas.service
```

## 8. Troubleshooting Order

Read logs on the failing host first instead of restarting in a loop:

```sh
journalctl -u boreas.service -n 100 --no-pager
boreas ctl status --socket /opt/boreas/state/control.sock
```

| Symptom | Check first |
| --- | --- |
| `config-check` fails | Verify `net_id` is the exact same 32-hex string and `role`, `vip_octet`, `node_id` match Core (`1`) and Edge (`2`) |
| Installer reports SHA-256 mismatch | Re-download and verify `boreas-linux-x86_64-musl-pq768`, not a basic CLI tarball |
| Installer rejects paths or permissions | Do not run `chmod -R 777`. Ensure `/root/boreas-stage` is owned by root, directories are `0700`, files are `0600`, and no symlinks exist |
| Core is not listening on 8443 | Check Core logs, `BOREAS_LISTEN=0.0.0.0:8443`, and whether another process already uses port `8443` |
| Edge connection times out | Check Core cloud security group and host firewall for TCP `8443`, and confirm `BOREAS_CONNECT` uses Core's real public IP |
| `outer handshake`, cert, or SAN error | Confirm `outer.pem`/`outer.key` are in Core's `material/`, `outer-ca.pem` is in Edge's `material/`, and `BOREAS_TLS_NAME` is `boreas.internal` without a port |
| `daemon_connected:false` | Check `net_id`, confirm `peer.signed` was swapped (Core has Edge's, Edge has Core's), and check UTC clocks on both hosts |
| `status_fresh:false` | `status.signed` expired. Issue the next sequence number and update both hosts (see Routine Maintenance) |
| Error saying `btun0`, address, or route already exists | Run `systemctl stop boreas.service` and find out what created it; do not force-overwrite existing routes |
| Connected, but `ping` works in only one direction | Check `ip -4 addr show dev btun0` and `ip -4 route get PEER_TUNNEL_IP` on both hosts, and check host firewall ICMP rules |

If a static OpenSSL build cannot locate system CA certificates on a host where `/etc/ssl/certs/ca-certificates.crt` exists, you can add to `boreas.env`:

```ini
SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
```

Verify that file exists first (`ls -l /etc/ssl/certs/ca-certificates.crt`). Never fix certificate errors by deleting CA files or disabling verification.

## 9. Routine Maintenance: Status Snapshots, Restarts, Stopping

### Renew `status.signed` every 24 hours

This guide sets `status.signed` to a 24-hour lifetime. **That is an enforced protocol limit in this version, not an optional recommendation.** Once expired, Boreas stops forwarding traffic.

Before expiration, run on the issuer machine with an incremented sequence number:

```sh
cd /root/boreas-pki
boreas pki sign-status --ca-dir ./ca --out ./status-2.signed \
  --sequence 2 --ttl-seconds 86400
```

Copy the exact same `status-2.signed` to `/root/` on both hosts and apply atomically:

```sh
RELEASE_ID=$(cat /opt/boreas/active)
install -m 0600 -o root -g root /root/status-2.signed \
  "/opt/boreas/releases/$RELEASE_ID/materials/status.signed.new"
mv "/opt/boreas/releases/$RELEASE_ID/materials/status.signed.new" \
  "/opt/boreas/releases/$RELEASE_ID/materials/status.signed"
boreas ctl status --socket /opt/boreas/state/control.sock
```

Verify `status_sequence` incremented and `"status_fresh":true`. Next time use `--sequence 3`; never reuse or lower a sequence number. **Do not delete files under `/opt/boreas/state` to bypass checks.**

For long-term operation, keep `ca/` offline rather than letting automated cron jobs on an internet-facing server read CA private keys.

### Expiring identities or reinstalling

The guide issues 365-day node identities and a 365-day CA. Read [Policy and State](POLICY-STATE.md) before changing root keys, network policy, or downgrading versions.

Reusing the same `RELEASE_ID` only works if every input byte is identical. When changing binaries, config, policy, or materials, pick a new ID such as `pre9-second-install`, re-run `--dry-run`, `--apply`, restart, and re-verify.

### Restarting, stopping, and cleanup

```sh
systemctl restart boreas.service   # after editing boreas.env
systemctl stop boreas.service      # stop tunnel
systemctl disable boreas.service   # disable start on boot
```

On clean stop, the wrapper removes only the address and `/32` route it added. Keep `/opt/boreas/state`; do not treat it as disposable cache. The repository installer does not ship a generic uninstall script; back up and inspect files before removing a deployment manually.

## 10. Optional: Direct TCP, Public CAs, and Advanced Modes

### Direct TCP (default, non-CDN)

Set `BOREAS_TRANSPORT=direct` in `/etc/boreas/boreas.env` on **both** hosts, restart, and re-verify. Core still needs TCP `8443` open.

`direct` removes outer TLS and WebSocket, cannot go through a CDN, and still runs Boreas authentication and encryption. Both ends must use the same transport mode.

### Public CA or CDN

Place the full certificate chain (`outer.pem`) and private key (`outer.key`) in Core's `material/`, and set `BOREAS_TLS_NAME` on Edge to a DNS SAN covered by that certificate. Edge normally uses system OpenSSL roots without `outer-ca.pem`.

Any CDN or reverse proxy must support WebSockets, forward the expected Host/SNI and `/tunnel` path, and keep idle timeouts high enough. The installer does not request certificates or configure DNS/CDNs. Re-verify connectivity after changing those components.

### Multiple Cores, Private DNS, Unprivileged Service

These are separate workflows, not switches inside the two-host guide:

- [Multiple-Core Topology](linux-core-mesh-topology.en.md): uses `boreas node mesh-run`, topology files, and its own material layout.
- [Private DNS](../engineering/dns-daemon-deployment.md): requires issuing and installing signed zone files; unnecessary if tunnel IPs are enough.
- [Offline Dual-Signed systemd Service](VERIFIED-SERVICE.md): for release-signed, unprivileged execution and readiness rollback; do not mix it with the root development service here.

## Glossary

| Term | Meaning in this guide |
| --- | --- |
| Core / Edge | Listener host / dialing host |
| VIP, Tunnel IP | Private IP assigned to a Boreas node, not its public IP |
| WSS | TLS plus WebSocket used to carry Boreas traffic |
| CA, Certificate | Signing and identity files used to authenticate nodes or WSS |
| `peer.signed` | Signed public identity of the peer, not its private key |
| TUN, `btun0` | Virtual Linux network interface handing tunnel packets to Boreas |
| Status snapshot | Short-lived, numbered authorization state (`status.signed`) |
| Network policy | Signed rules restricting which overlay subnet the network may use |
| Pin | Pre-provisioned root public key used to verify network policy |
