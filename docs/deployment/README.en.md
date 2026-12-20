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

Add `[core.control]` to the same file when the network supplies control evidence. See the [configuration reference](../config/README.en.md) for its fields. `[[listen]].address` is the local bind address; `advertise` is the address used by Edge nodes.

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
root-pin = "<network-root-pin>"
policy = "<signed-network-policy>"

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]
advertise = []
```

Each Edge has its own private credential and signed static-address assignment. The Edge's `address` and Core's `[addressing].static` entry must match.

## 4. Validate and start

The `root-pin`, policy signatures, Core/Edge credentials, and address assignment must be issued for the same network. The placeholder values above are examples, not usable credentials. Check both files before starting:

```sh
boreas config check /etc/boreas/core.toml
boreas config check /etc/boreas/edge.toml
boreas config show /etc/boreas/core.toml --redacted
boreas config digest /etc/boreas/core.toml
```

`check` reports the configuration path that needs attention. `show --redacted` lets you inspect the role, listener, address, and routes without displaying private keys. `digest` records the canonical configuration. Core `address` is its local bind socket; `advertise` and the Edge `endpoint` are the reachable address used for dialing.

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

Set the Core listener to `transport = "wss"`, bind its local `address`, set the advertised `wss://host/path`, and provide PEM chain/key content. The Edge endpoint uses the same path. An optional built-in page answers ordinary browser GET `/`; the WebSocket tunnel uses the configured path. See the [full WSS tutorial](wss.en.md) for DNS, certificates, both configurations, validation and troubleshooting.

## Troubleshooting

- **Config check fails:** replace placeholders with network-issued values and check TOML key spelling.
- **Edge times out:** compare Core `advertise` with Edge `endpoint` including host, port and path; allow the listener port in firewalls.
- **TLS fails:** check certificate SAN, validity, full chain and private-key match.
- **Session is connected but a target is unreachable:** compare signed static assignments and both `[routing].accept` lists.
- **TUN is missing:** enable Linux TUN support and give the service access to `/dev/net/tun`.

See [Core and multi-Core topology](linux-core-mesh-topology.en.md) for additional nodes.
