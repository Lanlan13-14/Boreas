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
root-pin = "<64 lowercase hex network root fingerprint>"
policy = "<base64 signed policy>"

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
static = ["10.20.1.20/32=edge-a", "10.20.1.21/32=edge-b"]

[routing]
accept-overlay = false
accept = []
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
root-pin = "<64 lowercase hex network root fingerprint>"
policy = "<base64 signed policy>"

[routing]
accept-overlay = false
accept = []
advertise = []
```

## WSS mode

Set the listener's `transport` to `wss`, bind `address` to the Core TLS socket, and set `advertise` to the WSS URL reachable by Edges. Supply `certificate-chain` and `private-key`; the Edge `endpoint` path must match the `advertise` URL path; there is no usable `random-path` control (WSS `false` only; `true` refused; any value on Direct refused). Set `fallback-page = true` only when browsers should receive the built-in page (commonly probed at `/`). See the complete [WSS setup guide](wss.en.md) for DNS, certificates, both node configs and troubleshooting.

## Multi-Core topology

A Core-to-Core mesh is not created by adding another Edge URL. Each Core needs its own Core identity and authorized `[core.control]` peer entry, with peer-hop and peer evidence plus matching fence/revocation state issued by the network authority. Use the offline PKI commands `core-request`, `core-authorize` and `core-sign-lsa` shown by `boreas pki --help`; their arguments describe the actual request, authorized peer grant and signed link-state advertisement formats. Keep each Core's private credential local, distribute the corresponding signed public evidence, and use one v4 config per Core. Start required Cores before Edges and inspect reconciliation/LSA readiness before relying on cross-Core routes. An Edge `endpoint` selects one Core; listing addresses does not provide automatic failover.

## Per-node rollout

1. Prepare a unique Core identity and network-issued control material for every Core.
2. Reserve a unique static overlay address per Edge and issue the matching signed permit.
3. Keep private credentials on their own nodes; distribute signed public evidence.
4. Run `boreas config check` on every file.
5. Open each advertised TCP port, start Cores, then Edges.
6. `[routing]` is schema-only for now: Edge startup refuses non-empty route intent without `RouteGrant`/`RouteOwnership` (`E_RUNTIME_ROUTE_AUTHORITY`), and Core does not advertise configured routes live. Do not use this guide as a claim that Edge-to-Edge forwarding works.

See the [configuration reference](../config/README.en.md), [WSS guide](wss.en.md), [two-host deployment](README.en.md), and [installation](INSTALL.en.md).


## Generating Core mesh material

Give every Core its own private credential, Core ID and generation. In the new Core's protected environment run `boreas pki core-request ...`; send only the public request to the offline network CA. The CA runs `core-authorize` to issue roots/grant, then the new Core runs `core-sign-lsa` to create public link-state evidence. The [identity-material guide](../enrollment/README.en.md) has exact sample arguments and explanations. Never copy private keys with the request or LSA. Put peer-hop, peer, fence, revocation and generation-matched evidence into every Core's `[core.control]`, check every file, start Core nodes and inspect reconciliation/LSA state before starting Edges.
