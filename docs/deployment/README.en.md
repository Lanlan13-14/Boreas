# Boreas v4 two-host deployment

This guide connects two Linux hosts with a Boreas v4 tunnel. The Core provides a listener and the Edge connects to it.

```text
Edge 10.20.1.20 ───── encrypted tunnel ───── Core 10.20.1.1
                                                 direct://203.0.113.10:7443
```

## 1. Prepare the hosts

Both hosts need Linux and `/dev/net/tun`. Allow the Edge to reach the Core listener; this example uses TCP port `7443`. Install a Boreas binary built for the host architecture with `openssl-inner-tls` enabled:

```sh
sudo install -m 0755 boreas /usr/local/bin/boreas
boreas --version
```

## 2. Configure the Core

Create `/etc/boreas/core.toml` on the Core and replace the example values with material issued for the network:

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
root-pin = "<64 lowercase hex network root fingerprint>"
policy = "<base64 signed policy>"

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

Add `[core.control]` to the same file when the network supplies control evidence; see the [configuration reference](../config/README.en.md). `[[listen]].address` is the local bind address and `advertise` is used by Edge. **The data plane is not wired yet:** Edge refuses any non-empty `[routing].accept`/`advertise` or `accept-overlay = true` with `E_RUNTIME_ROUTE_AUTHORITY` (no independently verified `RouteGrant`/`RouteOwnership`); Core does not turn these fields into live route announcements. The empty-array values below are safe structural defaults, not proof of working Edge-to-Edge forwarding.

## 3. Configure the Edge

Create `/etc/boreas/edge.toml` on the Edge:

```toml
version = 4
instance = "edge-a"
endpoint = "direct://203.0.113.10:7443"
address = "10.20.1.20/32"

[credential]
private = "<edge-private-credential>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64 lowercase hex network root fingerprint>"
policy = "<base64 signed policy>"

[routing]
accept-overlay = false
accept = []
advertise = []
```

`[addressing].static` is a reservation table using `"address/32=device-name"` (for example `"10.20.1.20/32=edge-a"`); the suffix is a lowercase device label, not the numeric signed `[hop].edge-device-id`. Static assignments are what the current named-material path supports. Although the schema accepts `[addressing].pool` and `dynamic = true`, no ADDRESS allocator/lease owner is wired: an Edge without a static `address` is refused at startup. Likewise, enrollment settings can pass structural validation but `enabled = true` is refused by the current startup material path. See the [full v4 config field guide](../config/README.en.md) before deploying; schema-valid does not imply operational.

## 4. Validate and start

The `root-pin`, policy signatures, Core/Edge credentials, and address assignment must be issued for the same network. The placeholder values above are examples, not usable credentials. First run structure-only validation (`check` does not verify signatures, credential encodings, authorization or runtime readiness); signatures are decoded (Material::from_config) and cryptographically verified (provision(now_us)) at `boreas <path>` startup:

```sh
boreas config check /etc/boreas/core.toml
boreas config check /etc/boreas/edge.toml
boreas config show /etc/boreas/core.toml --redacted
boreas config digest /etc/boreas/core.toml
```

`check` failures are JSON (`{"errors":[...]}` without echoing input); fix by error code and field path. `show` requires the explicit `--redacted` flag (refused before reading the file otherwise) and lets you inspect the role, listener, address, and routes without displaying private keys. `digest` prints `sha256:<hex>` over the canonicalized document including the real bytes of every secret; it is an equality oracle for secrets — never publish or exfiltrate it, keep it local for change records. A passing `check` means structure-only validation, not verified signatures or a runnable node. Core `address` is its local bind socket; `advertise` and the Edge `endpoint` are the reachable address used for dialing.

Before startup, allow TCP `7443` through the Core firewall, verify the Edge can route to the advertised address, and make `/dev/net/tun` available. Start the Core first, then the Edge:

```sh
sudo boreas /etc/boreas/core.toml
sudo boreas /etc/boreas/edge.toml
```

## 5. systemd

Use the same service unit on both hosts and change the configuration path:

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

Use `/etc/boreas/edge.toml` in the Edge `ExecStart`.

## 6. Use the tunnel addresses

Use the assigned overlay address to reach allowed SSH, database, or internal HTTP services:

```sh
ssh user@10.20.1.1
```

## WSS mode

Set the Core listener to `transport = "wss"`, bind its local `address`, set the advertised `wss://host/path`, and provide PEM chain/key content. The Edge endpoint uses the same path. An optional built-in page answers ordinary browser GET/HEAD without an Upgrade header; the WebSocket tunnel uses the configured path. See the [full WSS tutorial](wss.en.md) for DNS, certificates, both configurations, validation and troubleshooting.

## Troubleshooting

- **Config check fails:** replace placeholders with network-issued values and check TOML key spelling.
- **Edge times out:** compare Core `advertise` with Edge `endpoint` including host, port and path; allow the listener port in firewalls.
- **TLS fails:** check certificate SAN, validity, full chain and private-key match.
- **Session is connected but a target is unreachable:** compare signed static assignments and both `[routing].accept` lists.
- **TUN is missing:** enable Linux TUN support and give the service access to `/dev/net/tun`.

See [Core and multi-Core topology](linux-core-mesh-topology.en.md) for additional nodes.
