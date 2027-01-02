# Boreas v4 two-host deployment and verification

This guide deploys Boreas v4 between two Linux hosts: a Core providing the encrypted entry point, address-pool and route management, and an Edge connecting to it using a private tunnel address. Both **static address assignment** and **dynamic pool leasing** are supported; application traffic runs over the `[business]` data plane.

```text
Edge (static 10.20.1.20 or dynamic lease 10.20.50.x) ───── encrypted tunnel ───── Core (VIP 10.20.1.1)
                                                                                    direct://203.0.113.10:7443
```

## 1. Prepare hosts and binary

Both hosts need:

- Linux with the TUN module loaded and `/dev/net/tun` present (`ls -l /dev/net/tun`);
- `iproute2` (`ip`), used by Boreas to install addresses and routes transactionally;
- a `boreas` binary for the host CPU architecture built with the `openssl-inner-tls` feature (required for dynamic signatures, ML-DSA-65 and PQ E2E).

```sh
sudo install -m 0755 boreas /usr/local/bin/boreas
boreas --version
sudo modprobe tun 2>/dev/null || true
ls -l /dev/net/tun
```

Configuration permission rules are strict:

- the parent directory must be mode `0700`, owned by root (or the effective user running Boreas);
- a single TOML file must be `0600` (an Edge accepts a single file, not directory shards);
- no path component may be an unsafe symlink.

```sh
sudo install -d -m 0700 /etc/boreas
```

### Optional: built-in lab bundle generator

To bring up dynamic leasing plus the encrypted data plane quickly in a lab on a Linux `openssl-inner-tls` binary, generate a complete self-consistent bundle:

```sh
# Defaults use the historical lab profile: net_id = 52...52 and Core instance = "default";
# --net-id / --core-id / --overlay-prefix / --static-address / --pool-range parameterize the network (below).
# When <core-state-dir> is omitted, the generator writes the pre-pinned Core
# state directly to the production state root
# /var/lib/boreas/v4/52525252525252525252525252525252/core/default
# and tightens the whole directory chain to 0700 (no manual path math or chmod chain).
sudo boreas config provision-core /etc/boreas-lab --port 7443
```

The legacy two-positional form is still accepted: `boreas config provision-core <out-dir> <core-state-dir> [options]`, but an explicit `<core-state-dir>` must equal the production path above or the command fails with `E_PROVISION_STATE_PATH_MISMATCH` and prints the expected path (it never silently writes to a directory the runtime does not read). `--force` allows overwriting existing `core.toml`/`edge.toml` and key files; by default nothing is overwritten.

Outputs:

- `/etc/boreas-lab/core.toml` and `/etc/boreas-lab/edge.toml` (files `0600`, directory `0700`), created with `create_new` (use a fresh directory if they already exist);
- pre-created Core checkpoints and revocation-log state in `/var/lib/boreas/v4/52525252525252525252525252525252/core/default` (owner is the invoking user — root under `sudo` — whole chain `0700`);
- this run's lab root and IdentityAuthority private keys in `/etc/boreas-lab/root-keys/` (`network-root-mldsa65.pem`) and `/etc/boreas-lab/ia-keys/` (`identity-authority-mldsa65.pem`), directories `0700`, files `0600`. These are this lab network's offline signing keys: keep them offline and reuse the same directory for later Edges instead of rotating roots;
- Configuration contains `[addressing].dynamic = true` by default, pool `10.20.50.0/26` (leases `10.20.50.10`–`10.20.50.40`), the complete dynamic `[hop]` material, the Edge's `device-mldsa65-private`, and `[business]` enabled for UDP `51820` with a signed `RouteGrant` for `10.20.0.0/16`. With `--static`, the Core has `dynamic = false` and an empty pool, neither config carries the dynamic `[hop]` bundle, and the Edge uses `address = "10.20.3.7/32"` with a signed static assignment. `issue-dynamic-edge` only works with a dynamic Core.
- the status signer's private key in `/etc/boreas-lab/status-keys/` (`status-signer-mldsa65.pem`, `0600`), used to [renew the status snapshot](#renewing-the-status-snapshot-required-every-24-hours);
- without `--advertise` the Core listens on `127.0.0.1` only, for trying it out on one host.

For two hosts, name the address Edges really connect to with `--advertise`; `core.toml` and `edge.toml` then need no editing:

```sh
# Direct
sudo boreas config provision-core /etc/boreas-lab --advertise direct://203.0.113.10:7443
# WSS
sudo boreas config provision-core /etc/boreas-lab --advertise wss://vpn.example.com/tunnel \
  --certificate-chain fullchain.pem --private-key privkey.pem
```

The address goes into the signed Core endpoints, `[[listen]]` and every Edge issued later, and the Core listens on that port on all interfaces. Add `--port <local port>` if the Core sits behind a CDN or port forward and listens on a different one. With a single Core, editing `[[listen]]` and `endpoint` by hand still works, but the signed endpoints do not follow; multi-Core relay checks them, so do not edit there.

> **Lab-material scope:** without any reuse options, `provision-core` defaults to a fresh random root + IdentityAuthority + status signer (persisted under `root-keys/`/`ia-keys/`/`status-keys/` for later `issue-*-edge`/`renew-status` use) with the historical lab defaults (`net_id = 52…52`, Core slot 1, `10.20.0.0/16`, bootstrap address `10.20.3.7`, pool `10.20.50.10`–`10.20.50.40`); `--net-id`/`--core-id`/`--overlay-prefix`/`--static-address`/`--pool-range` parameterize the generated network, `--static` generates a static-only Core, and same-root rebuilds reuse keys via `--reuse-keys-from` etc. (below). All material expires after 24 hours by default and must then be generated and distributed again; extend that with `--validity-hours <N>` (at most 8784). It is intended for functional verification and integration testing. For production, use the native v4 issuance entry points (`provision-core`/`provision-mesh`, or material issued by the network administrator into the v4 fields); the legacy offline network-CA `boreas pki` flow retired in P0-3.

#### Optional parameters and same-root rebuilds

`provision-core` also accepts these native options (full syntax: `boreas config --help`):

- `--net-id <32hex>`: network ID (32 hex digits, non-zero; default historical lab value `5252…52`).
- `--core-id <1..16>`: Core slot ID, 1..16 (default 1).
- `--overlay-prefix <A.B.C.D/16>`: the overlay network, which **must be an RFC1918 `/16`** (default `10.20.0.0/16`); the chosen network is signed into the policy and bound into the fresh identities.
- `--static-address <ipv4>`: fixed address of the bootstrap sample Edge named by the generated Core (default `10.20.3.7`); must be a usable overlay address other than the Core VIP. Distinct from `issue-dynamic-edge --static-address`, which signs an *additional* Edge.
- `--pool-range <first>-<last>`: dynamic pool first/last addresses (e.g. `10.20.50.10-10.20.50.40`, the default); must be an ascending range of usable addresses within one overlay `/24`, excluding the Core VIP and the bootstrap static address.
- `--static`: generate a static-only Core (`dynamic = false`, empty pool) with its matching static sample Edge, without the dynamic bundle or device signing key; add further static Edges to a static Core with `issue-static-edge` + `admit-edge` (reservation store: see below).
- `--reuse-keys-from <prior provision output dir>`: for a same-root rebuild, reuse the existing root + IdentityAuthority + status-signer keys (all-or-nothing: either `--reuse-keys-from`, or all of `--root-keys-dir`/`--ia-keys-dir`/`--status-keys-dir`; verified before writing — non-symlink dirs/files, `0600`, ML-DSA-65, pairwise distinct, and, when a prior `core.toml` exists, that all three public keys are exactly those authorized by that Core's root-signed bundle; the root pin is preserved and an existing manifest checkpoint in the state directory is never overwritten, so point a same-root rebuild at a fresh state dir). Rebuild example:

  ```sh
  sudo boreas config provision-core /etc/boreas-lab --reuse-keys-from /etc/boreas-lab
  ```
- The generated `edge.toml` is a **sample bootstrap Edge document, not an admission record**: only that first named Edge is admitted by virtue of being named in the Core document; every other Edge must be issued with `issue-dynamic-edge` (dynamic Core) or `issue-static-edge` (static Edge on a dynamic or static Core, with the static reservation store) and installed with `admit-edge` (below) — do not treat the sample file as an admission record.

#### Multi-Core topology (`provision-mesh`)

For several Cores, issue them in one step with the native `provision-mesh` (2–16 Cores under one shared NetworkRoot + IdentityAuthority; status keys are stored per Core; single-file config budget is 1 MiB):

```sh
sudo boreas config provision-mesh /etc/boreas-mesh --state-base /var/lib/boreas \
  --core 1:203.0.113.11:19501 --core 2:203.0.113.12:19502
```

`--state-base` must be the runtime state root `/var/lib/boreas`, and each `--core <id>:<host-ip>:<port>` gives one Core's ID and publicly reachable endpoint (the signed Endpoints locator). Outputs are `<out>/core-<id>.toml` (plus one sample `edge-<id>.toml` per Core by default; `--no-edge` disables it), checkpoints pre-pinned under `/var/lib/boreas/v4/<net-hex>/core/core-<id>`, the shared offline root/IA private keys under `<out>/root-keys/` and `<out>/ia-keys/`, and each Core's status-signer private key under `<out>/status-keys/core-<id>/`. To renew one Core's status snapshot, point `renew-status --signing-dir` at that Core's own directory (`<out>/status-keys/core-<id>`):

```sh
sudo boreas config renew-status /etc/boreas-mesh/core-1.toml --signing-dir /etc/boreas-mesh/status-keys/core-1
```

Other mesh options (per-Core ranges `--range`, relay grants `--relay`, validity, and the `[limits]` flags `--limits-sessions`/`--limits-streams-per-session`/`--limits-buffer-bytes`) are listed by `boreas config --help`. As with `provision-core`, a mesh sample Edge is only a bootstrap sample, not an admission record; further Edges still need `issue-dynamic-edge`/`issue-static-edge` + `admit-edge`.

### Renewing the status snapshot (required every 24 hours)

A Core accepts Edges only while it holds a current signed status snapshot, and the protocol limits one to 24 hours regardless of `--validity-hours`. Before it expires, run on the Core host:

```sh
sudo boreas config renew-status /etc/boreas-lab/core.toml --signing-dir /etc/boreas-lab
```

This signs and verifies the next snapshot and installs it in the Core state directory. A running Core takes it over within seconds, without a restart and without disturbing connected Edges. With less than 6 hours left the Core logs a reminder every hour. After expiry it keeps running but refuses every Edge until a renewal arrives. A Core started with an expired snapshot exits with an error; renew it and start again.

`--signing-dir` only needs `status-keys/`. That key can sign nothing but status snapshots, so it may stay on the Core host for a scheduled job, while `root-keys/` and `ia-keys/` belong offline. A systemd timer does it:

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

Networks generated by older versions did not keep the status signer's key and cannot be renewed. Generate them once more: stop the Core, move its old state directory away and run `provision-core`.

### Issuing another dynamic Edge (no root rotation, no Core restart)

With a Core generated above, reuse the same offline root/IA keys to issue additional dynamic Edges. The Core needs **no `static` entry for pure dynamic Edges and no restart** (as long as its directory/fence/epoch are unchanged):

```sh
# --signing-dir may point straight at the provision-core output directory
# (root-keys/ and ia-keys/ are auto-detected), at a flat directory holding
# the four PEMs, or be replaced by --root-keys-dir/--ia-keys-dir.
sudo boreas config issue-dynamic-edge /etc/boreas-lab/core.toml /etc/boreas-lab/edges \
  --signing-dir /etc/boreas-lab --device-id 17
# Optional: --validity-hours 24 --lease-ttl-seconds 300 (must match Core TTL if given; by default inherits Core TTL) --udp-port 51820 --force

# On the Core host, admit this Edge (the Core may keep running):
sudo boreas config admit-edge /etc/boreas-lab/core.toml /etc/boreas-lab/edges/edge-17.admission.toml
```

**`admit-edge` is required.** The Core document names exactly one Edge; every other Edge must be admitted before it can connect. `edge-<device-id>.admission.toml` holds public signed objects only, no private key. `admit-edge` verifies it completely and stores it in the Core state directory; a running Core reads it on that Edge's next connection. Deleting the record only stops new connections; revocation still needs a signed revocation.

The Edge file is **minimal** by default: `endpoint`, `[credential].private` and `[trust]` (plus one `address` line when static). All signed material and the device keys are packed into the `bvc2:` credential, so treat the whole file as a private key. `--full-materials` writes the spelled-out form, and `boreas config minimize-edge <edge.toml> <new-file>` converts an existing file. Without `--udp-port`, all IPv4 traffic between overlay members is allowed.

Add `--static-address 10.20.3.20` to issue an Edge with a **static address** (dynamic-Core path): its document has one extra `address` line and needs `admit-edge` as well. For a static Core (or the reservation-store path on a dynamic Core) use `issue-static-edge`. The address must be inside the overlay and must not clash with the pool, the Core or another device. A device that returns from another network takes over its own address at once; no other device can.

Output is `<out-dir>/edge-<device-id>.toml` (file `0600`, directory `0700`; an existing file is an error unless `--force`). Issuance checks that the signing root pin equals the Core `[trust].root-pin`, that all four private-key files are `0600` and non-symlink, and self-verifies the result in-process (`load` + `Material::from_config` + `provision(now_us)`) before writing anything. The new Edge has no top-level `address`, and its `RouteGrant` `subject_node_id` equals `--device-id`.

For cross-host lab testing, copy `edge.toml` to the Edge securely (it contains private keys) and set mode `0600` and owner `root`:

```sh
sudo install -m 0600 -o root -g root edge.toml /etc/boreas/edge.toml
```

Then jump to [section 4: validate, start and verify](#4-validate-start-and-verify).

---

## 2. Configure the Core

Create `/etc/boreas/core.toml` on the Core and replace `<...>` with real material issued for the same network.

### 2.1 Static reservation example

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
root-pin = "<64 lowercase hex network root fingerprint>"
policy = "<base64 signed policy TBS>"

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

Add `[core.control]` when the network supplies control evidence (signed manifest, grants, revokers, key bindings, status, fence, etc.). `[[listen]].address` is Core's local bind socket; `advertise` is the locator Edges dial.

### 2.2 Enable dynamic address leasing

Replace `[addressing]` with:

```toml
[addressing]
dynamic = true
pool = ["10.20.50.0/26"]
static = ["10.20.1.20/32=edge-a"]
```

With dynamic leasing enabled, Core's `[hop]` also carries the complete **21-key signed dynamic bundle** alongside its normal named-hop material: root-signed address `directory` (+ dual signatures), allocator `fence` (+ dual signatures), `device-identity`, `issuer-authorization` (+ dual signatures), `allocator-epoch`, five lease duration fields in seconds, `issuer-epoch`, and the pinned `directory-head-sequence/hash` and `fence-head-sequence/digest` anti-rollback heads.

### 2.3 Enable `[business]` forwarding

Append this block to **both** `core.toml` and `edge.toml` (adjust ports to your service; the ACL admits client traffic from any non-zero source port to allowed service ports and tracks admitted request flows for return traffic):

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

The four `route-grant*` keys are an optional all-four-or-none group of signed route-authorization material issued by RouteAuthority.

---

## 3. Configure the Edge

### 3.1 Static-address Edge

Create `/etc/boreas/edge.toml` on the Edge:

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
root-pin = "<64 lowercase hex network root fingerprint>"
policy = "<base64 signed policy TBS>"

[hop]
roots = "<base64 roots bundle>"
identity-ca = "<identity CA certificate PEM>"
policy-mldsa65 = "<lowercase hex signature>"
core-id = 1
core-generation = 1
core-hop = "<base64 core-hop TBS>"
core-hop-mldsa65 = "<lowercase hex signature>"
access = "<base64 initial-access TBS>"
access-mldsa65 = "<lowercase hex signature>"
edge-device-id = 2
edge-identity-generation = 1
core-operational = "<base64 Core operational grant>"
operational-mldsa65 = "<lowercase hex signature>"
edge-hop = "<base64 edge-hop TBS>"
edge-hop-mldsa65 = "<lowercase hex signature>"
static-assignment = "<base64 static assignment TBS>"
static-assignment-mldsa65 = "<lowercase hex signature>"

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
route-grant-mldsa65 = "<lowercase hex signature>"
```

Core's `[addressing].static` holds exactly one entry — the attach/bootstrap slice of the first named Edge chosen at provision time (`"10.20.1.20/32=edge-a"`; the part after `=` is a lowercase device label such as `edge-a`, not the numeric signed `[hop].edge-device-id`). It is not an allowlist of actual static Edges: an Edge's actual static address is decided by its signed `static-assignment` together with the Core's admission record (installed via `admit-edge`); only the first named Edge's top-level `address` must additionally match this bootstrap entry.

### 3.2 Dynamic-lease Edge

Differences from a static Edge:

- **omit** top-level `address`, and **omit** `static-assignment` and `static-assignment-mldsa65` from `[hop]`;
- include the complete 21-key dynamic `[hop]` bundle bound to the same network, target Core, Edge `device_id` and identity generation;
- add the two device signing private keys to `[credential]` (PKCS#8 PEM, public keys matching `device-identity`), used to sign ACK proofs of possession:

```toml
[credential]
private = "<edge-hop-private-credential>"
certificate = "<edge-certificate-pem>"
device-mldsa65-private = "<device-mldsa65-pkcs8-pem>"
```

At startup the Core's process-wide pool owner allocates a lease from its signed address directory. The Edge verifies the lease and use permit, signs `SignedAck` with its device keys, persists its Active client state durably, installs the TUN lease address and authorized routes, and renews automatically according to `renew-before-seconds`.

Keep `[enrollment].enabled = false` for standard offline-provisioned deployments.

---

## 4. Validate, start and verify

### 4.1 Structural check and preflight

`root-pin`, policy signatures, credentials and address material must all belong to the same network. `boreas config check` validates **structure only** (it does not verify signatures or start a node); cryptographic verification runs at `boreas <path>` startup.

```sh
sudo boreas config check /etc/boreas/core.toml
sudo boreas config check /etc/boreas/edge.toml
sudo boreas config show /etc/boreas/core.toml --redacted
```

> `check` JSON may include `config_hash`, which is a secret-equality oracle. Keep it local; do not paste it into public tickets or logs.

Before starting:

1. Allow Core's TCP listener port (`7443` in the example) through the host firewall and cloud security group;
2. Verify the Edge can reach Core's `advertise` address (`nc -vz 203.0.113.10 7443`);
3. Ensure both hosts have accurate system time (NTP), since validity windows and lease checks use trusted UTC;
4. Confirm `/dev/net/tun` is writable and `ip` is installed.

### 4.2 Start Core and Edge

Start Core first, then Edge (run in the foreground initially to watch logs):

```sh
# On Core (use /etc/boreas-lab/core.toml if you used the lab generator)
sudo boreas /etc/boreas/core.toml

# On Edge, in another terminal
sudo boreas /etc/boreas/edge.toml
```

On the Edge, inspect installed TUN addresses and routes (production interfaces are named `boreas0`, `boreas1`, ... rather than `tun*`):

```sh
ip -4 -o address show scope global
ip -4 route show 10.20.0.0/16
```

You should see the Core overlay VIP (for Core ID 1 under the default policy: `10.20.1.1`) and the Edge's own tunnel address (static example `10.20.1.20`, or a dynamic lease in `10.20.50.10`–`10.20.50.40`) on the `boreas*` interface, plus the overlay route pointing to that interface.

### 4.3 Verify encrypted UDP forwarding and ACLs

This test mirrors the repository's real two-netns kernel-TUN CI acceptance. Replace `<edge-lease-ip>` with the tunnel IPv4 shown on the Edge.

On **Core**, run a UDP echo server bound to Core's overlay VIP `10.20.1.1:51820`:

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

On **Edge**, run a client socket **bound to the lease IP and authorized port**:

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

Seeing `ECHO_OK=5/5` proves outer transport, named inner TLS, HELLO/ATTACH, (for dynamic mode) ADDRESS allocation and signed ACK, TUN address/route installation, PQ E2E encrypted BUSINESS transport and ACL admission all worked end to end. Sending from an unauthorized port such as `9999` should produce **no** echo reply.

---

## 5. systemd service

Create `/etc/systemd/system/boreas.service` on each host, changing only the config path in `ExecStart`:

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

On Edge use `/usr/local/bin/boreas /etc/boreas/edge.toml` (or `/etc/boreas-lab/edge.toml` for the lab file).

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now boreas
sudo systemctl status boreas
journalctl -u boreas -f
```

Operational notes:

- Running as root, per-node state lives under `/var/lib/boreas/v4/<network-hex>/<core|edge>/<instance>` (`0700`), including durable lease client state and pool lease state;
- do **not** set `BOREAS_BUSINESS_TEST_DURATION_SECS` in production units — it is a test-only timer that stops the BUSINESS loop after N seconds;
- after changing configuration or certificates, run `sudo systemctl restart boreas`.

## 6. WSS mode

Set Core's listener `transport = "wss"`, bind `address` to the local TLS port, set `advertise = "wss://vpn.example.com/tunnel"`, and supply PEM `certificate-chain` and `private-key`. Set Edge `endpoint` to the exact same URL (`wss://vpn.example.com/tunnel`).

- `fallback-page = true` serves a built-in page to ordinary browser GET/HEAD requests without `Upgrade` (useful for checking TLS and port reachability); the tunnel uses the WebSocket upgrade path.
- `random-path` is accepted only as `false` (or omitted) on WSS; `true`, or any value on Direct, is refused by schema validation.

See the [WSS deployment guide](wss.en.md) for DNS, certificates and full verification steps.

## 7. Troubleshooting

- **Permission errors on config:** ensure directory `0700`, file `0600`, owned by the runtime user (normally root); pass a single file path on Edge.
- **`check` unknown key or group errors:** follow the JSON `code` and `path`; the dynamic bundle is 21 all-or-nothing keys; `route-grant*` is an all-four group; static Edges must not carry dynamic-bundle keys or `device-*-private`.
- **`check` passes but startup reports material/signature errors:** `check` does not verify signatures. Replace every `<...>` with real issued material, embed PEM/base64 contents (not file paths), use padded standard base64 and lowercase hex, keep `root-pin` 64 lowercase hex chars, and sync system clocks.
- **Dynamic lease allocation fails:** check Core `addressing.dynamic = true` with a non-empty `pool`, matching 21-key dynamic bundles from the same directory/fence/epoch on both ends, Edge device private keys matching `device-identity`, and accurate time.
- **Core reports `signed status snapshot has expired`:** run [`renew-status`](#renewing-the-status-snapshot-required-every-24-hours), then start it again.
- **Edge keeps reconnecting:** an Edge does not exit when its connection, the CDN or the Core is down. The `connection lost` and `connection failed` lines in its log give the error and the time of the next attempt. Certificate, signature and revocation errors are not retried.
- **`attachment is not valid yet`:** the Edge clock is more than 60 seconds behind the Core; it recovers once the time is synchronized.
- **`the server certificate is not trusted`:** the Edge uses the CAs of the host (install `ca-certificates` on Debian/Ubuntu); name a private CA with the environment variable `SSL_CERT_FILE`.
- **Connection timeout or WSS failure:** `advertise` and `endpoint` must match host/port/path; TCP port must be reachable; for WSS check certificate SAN, chain and Upgrade proxying.
- **Session connects but UDP test gets no replies:** both configs must have `business.enabled = true`; make sure the destination port is in `allowed-udp-ports` (random client source ports are allowed, and only replies to admitted request flows pass the reverse check); verify TUN address and `10.20.0.0/16` route with `ip`.
- **Missing TUN or `ip` errors:** `sudo modprobe tun`, verify `/dev/net/tun`, and install `iproute2`.

For multi-Edge and multi-Core layouts see the [Core topology guide](linux-core-mesh-topology.en.md).
## Online invite enrollment

- `boreas invite create <core.toml> --mode static --address <ipv4/32>` works on both a static-only Core (`provision-core --static`) and a dynamic Core; `--mode dynamic` needs a dynamic Core pool and is rejected on a static-only Core (the error points to `--mode static --address ...`). Signing keys default to the `<core.toml directory>` (`root-keys/` and `ia-keys/` from `provision-core`).
- An online-enrolled Edge is automatically admitted on the issuing Core (a static reservation is recorded for static invites), so no separate `admit-edge` is required; run `boreas enroll <link> --output edge.toml`, then `boreas edge.toml` (or `enroll ... --start`).
- `enroll` verifies the artifact's root pin (`pin`) and network ID (`net`) against the invite link and refuses mismatches without writing the output file.
