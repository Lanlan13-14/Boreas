# Boreas v4 Core topology

This guide explains Core as a network entry point, how Edges attach to a Core, and how static assignments and dynamic address pools are configured in multi-node layouts.

```text
                    ┌──────────────┐
                    │    Core A    │
                    │ 10.20.1.1    │
                    └───┬──────┬───┘
                        │      │
                    Edge 1  Edge 2
                  static/pool  static/pool
```

## One Core and address assignment

A Core supplies listeners, network trust, address allocation and routing policy. Each Edge selects its Core through `endpoint`.

### Static address mode

- Core `[addressing]`: `dynamic = false`, reserving one unique `/32` per Edge in `static`, e.g. `static = ["10.20.1.20/32=edge-a", "10.20.1.21/32=edge-b"]` (the text after `=` is a lowercase device label).
- Each Edge sets `address = "10.20.1.20/32"` (or `.21`) and carries its own credentials plus the signed `static-assignment` covering that address in `[hop]`.

### Dynamic pool mode

- Configure Core:

```toml
[addressing]
dynamic = true
pool = ["10.20.50.0/26"]
static = ["10.20.1.20/32=edge-a"]
```

- Core's process-wide `DynamicPoolRuntime` pool owner is opened once per Core process (backed by persistent on-disk allocator state under Core's state root) and serves lease allocation, signed ACK, renewal, release, quarantine and reclamation.
- Each dynamic Edge omits top-level `address` and `static-assignment*`, carries the complete 21-key signed dynamic `[hop]` bundle bound to its own `device_id` / `identity_generation`, and sets `[credential].device-ed25519-private` and `device-mldsa65-private`.
- A Core may keep static reservations while also offering a dynamic pool; static reservations must not overlap pool CIDRs (`E_STATIC_IN_POOL`).
- Give every Edge its own credential and device identity — never share `device-identity` or private keys across Edges.

## Core configuration structure example (Direct)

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
dynamic = true
pool = ["10.20.50.0/26"]
static = ["10.20.1.20/32=edge-a"]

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
route-grant-authorization = "<base64 root authorization>"
route-grant-ed25519 = "<lowercase hex signature>"
route-grant-mldsa65 = "<lowercase hex signature>"
```

Add `[core.control]` with network-issued signed manifest, grants, revokers, key bindings, status and fence evidence, and `[hop]` with Core's role-specific named-hop and dynamic-address material; see the [configuration reference](../config/README.en.md).

## Edge configuration structure example

A static Edge writes `address` and `static-assignment*`; a dynamic Edge omits them and supplies its dynamic bundle and device private keys. Common fields:

```toml
version = 4
instance = "edge-a"
endpoint = "direct://203.0.113.10:7443"
# Static Edges set their unique /32 here; dynamic Edges omit it:
# address = "10.20.1.20/32"

[credential]
private = "<edge-private-credential>"
# Dynamic Edges also set device-ed25519-private and device-mldsa65-private.

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64 lowercase hex network root fingerprint>"
policy = "<base64 signed policy>"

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
route-grant-authorization = "<base64 root authorization>"
route-grant-ed25519 = "<lowercase hex signature>"
route-grant-mldsa65 = "<lowercase hex signature>"
```

## WSS mode

Set the listener's `transport = "wss"`, bind `address` to the Core TLS port, set `advertise` to `wss://hostname/path`, and provide PEM `certificate-chain` / `private-key`. Each connecting Edge uses `endpoint = "wss://hostname/path"` with the exact same path.

- `fallback-page = true` serves the built-in page to ordinary browser GET/HEAD requests (useful for checking DNS, TLS and port reachability) separately from WebSocket tunnel upgrades.
- `random-path` accepts `false` (or omission) on WSS only; `true`, or any value on Direct, is refused.

See the [WSS guide](wss.en.md) for DNS, certificates and verification.

## Multi-Core control material and topology

Multi-Core is not created merely by listing several addresses in Edge `endpoint`. Each Core needs its own Core identity, unique Core ID and network-authorized peer/peer-hop, fence and revocation evidence at matching generations. Endpoints locate peers; signed evidence authorizes membership.

Offline PKI flow:

```sh
boreas pki core-request /secure/core-b-private 00112233445566778899aabbccddeeff 12 7 30
boreas pki core-authorize /secure/offline-ca /secure/previous-roots.pem core.request /out/authorized-roots.pem 12
boreas pki core-sign-lsa /secure/core-b-private /etc/boreas/roots.pem /out/core-b.lsa 7 1 300 11:12:500
```

Check exact syntax with `boreas pki --help` and the [identity-material guide](../enrollment/README.en.md). Keep private keys on their own Core and distribute only signed public grants/LSAs and `[core.control]` evidence.

- At startup Core binds its listener(s) once and, for multi-member directories, drives the reconciliation scheduler until the startup gate proves `synchronized` before serving peers; single-member directories pass the single-member gate directly.
- An Edge config selects one Core `endpoint`; it does not imply automatic failover from a list of addresses. Use explicit instance/operational failover procedures where required.
- Cross-Core business route distribution, shared dynamic-pool consensus across Cores, and concurrent multi-session BUSINESS pumps are tracked as engineering items in the [engineering backlog](../engineering/dynamic-business-dataplane-backlog.md) — do not equate control-plane reconciliation with cross-Core LAN forwarding acceptance.

## Per-node rollout and verification

1. Prepare unique Core identities, listeners, `[core.control]` evidence and choose static reservations, a dynamic pool, or both.
2. Issue separate credentials and distinct `device_id` values per Edge: `static-assignment` for static Edges, or `device-identity`, device private keys and matching dynamic bundles for dynamic Edges.
3. Set consistent `[business]` allowed ports and `RouteGrant` material on Core and Edges, matching socket port binding to the ACL semantics.
4. Keep files `0600` and directories `0700`; run `boreas config check <file>` on every file.
5. Allow listener TCP ports through firewalls; start Cores first, then Edges.
6. On each Edge, locate its `boreas*` interface and tunnel IPv4 with `ip -4 -o address show scope global`, then verify encrypted echo to the Core VIP using a socket bound to that IP and an allowed source port as shown in [two-host deployment §4.3](README.en.md#43-verify-encrypted-udp-forwarding-and-acls).

See the [configuration reference](../config/README.en.md), [WSS guide](wss.en.md), [two-host deployment](README.en.md), and [installation](INSTALL.en.md).
