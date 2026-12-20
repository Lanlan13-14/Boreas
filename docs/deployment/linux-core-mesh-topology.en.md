# Boreas v4 Core topology

This page describes a Core as the network entry point and the connection from each Edge to its selected Core. The user-facing topology uses one Core with multiple Edges; each Edge connects to the Core named by its `endpoint`.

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

A Core needs an accessible listener, Core node material, network trust material, address settings and routing policy. Single-listener Direct example:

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

`[core.control]` contains signed public control material supplied by the network administrator. Set `advertise` to a host name or IP address reachable by the other nodes.

## Edge

The network administrator issues a signed static address assignment for each Edge. Configure the same address in the Edge's `address` and the Core's `[addressing].static` table.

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

For WSS, set the Core listener transport to `wss` and provide its certificate chain and key. Use the same path in the Edge `wss://` endpoint.

## Deployment order

1. Prepare the Core configuration, trust material and listener port.
2. Create a separate configuration for each Edge and set the published Core address.
3. Run `boreas config check <config.toml>` on each host.
4. Start the Core, then start the Edges.
5. Test tunnel addresses and the configured routes.

See [configuration reference](../config/README.en.md), [two-host deployment](README.en.md), and [installation](INSTALL.en.md).
