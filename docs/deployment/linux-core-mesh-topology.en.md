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

- Core `[addressing]`: `dynamic = false`; `static` holds exactly one entry — only the attach/bootstrap slice of the first named Edge chosen when the Core was provisioned, e.g. `static = ["10.20.1.20/32=edge-a"]` (the text after `=` is a lowercase device label). It is not an allowlist of actual static Edges; do not list every Edge in `static`.
- Each static Edge sets its own `address` (e.g. `"10.20.1.20/32"`) and carries its own credentials plus the signed `static-assignment` covering that address in `[hop]`; the actual static address is decided by that signed `static-assignment` together with the Core's admission record (installed via `admit-edge`). Only the first named Edge's `address` must also match the single `[addressing].static` bootstrap entry; further static Edges are issued with `boreas config issue-static-edge <core.toml> <out> --static-address <ip> --signing-dir <dir> --device-id <n>` (for both dynamic and static Cores): it atomically reserves address and device in the Core state's static reservation store (the Core TOML's single named reservation stays untouched), and the returned admission record must still be installed with `admit-edge` before the running Core re-verifies reservation and signed assignment and admits it. A static-only Core is generated with `provision-core --static`.

### Dynamic pool mode

- Configure Core:

```toml
[addressing]
dynamic = true
pool = ["10.20.50.0/26"]
static = ["10.20.1.20/32=edge-a"]
```

- Core's process-wide `DynamicPoolRuntime` pool owner is opened once per Core process (backed by persistent on-disk allocator state under Core's state root) and serves lease allocation, signed ACK, renewal, release, quarantine and reclamation.
- Each dynamic Edge omits top-level `address` and `static-assignment*`, carries the complete 21-key signed dynamic `[hop]` bundle bound to its own `device_id` / `identity_generation`, and sets `[credential].device-mldsa65-private`.
- A Core may keep its single bootstrap static entry (`[addressing].static`, naming only the first Edge) while also offering a dynamic pool; that bootstrap address must not overlap pool CIDRs (`E_STATIC_IN_POOL`). Further static Edges get their addresses from signed `static-assignment` + admission records, not from `[addressing].static`.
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
# Dynamic Edges also set device-mldsa65-private.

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
route-grant-mldsa65 = "<lowercase hex signature>"
```

## WSS mode

Set the listener's `transport = "wss"`, bind `address` to the Core TLS port, set `advertise` to `wss://hostname/path`, and provide PEM `certificate-chain` / `private-key`. Each connecting Edge uses `endpoint = "wss://hostname/path"` with the exact same path.

- `fallback-page = true` serves the built-in page to ordinary browser GET/HEAD requests (useful for checking DNS, TLS and port reachability) separately from WebSocket tunnel upgrades.
- `random-path` accepts `false` (or omission) on WSS only; `true`, or any value on Direct, is refused.

See the [WSS guide](wss.en.md) for DNS, certificates and verification.

## Multi-Core control material and topology

Multi-Core is not created merely by listing several addresses in Edge `endpoint`. Each Core needs its own Core identity, unique Core ID and network-authorized peer/peer-hop, fence and revocation evidence at matching generations. Endpoints locate peers; signed evidence authorizes membership.

The legacy offline PKI mesh commands are retired (exit 2). Issue a mesh natively with `provision-core` (one Core, see the [two-host deployment](README.en.md)) or `provision-mesh` (every Core in one step):

```sh
sudo boreas config provision-mesh /etc/boreas-mesh --state-base /var/lib/boreas \
  --core 1:203.0.113.11:19501 --core 2:203.0.113.12:19502
```

`provision-mesh` puts **2–16 Cores** under one shared NetworkRoot + IdentityAuthority (1 MiB per-config-file limit, matching `[core.control]`'s `CORE_CONTROL_MAX`). `--state-base` must be the runtime state root `/var/lib/boreas`; each `--core <id>:<host-ip>:<port>` is one Core's ID and public endpoint. It writes `<out>/core-<id>.toml` plus a sample `edge-<id>.toml` per Core (`--no-edge` to skip; the sample is a bootstrap document only, not an admission record — further Edges still need `issue-dynamic-edge`/`issue-static-edge` + `admit-edge`), pre-pins checkpoints under `/var/lib/boreas/v4/<net-hex>/core/core-<id>`, keeps the shared root/IA private keys under `<out>/root-keys/` and `<out>/ia-keys/`, and each Core's status-signer private key under `<out>/status-keys/core-<id>/`. Each Core's status snapshot lasts at most 24 hours regardless of `--validity-hours` (renewal: see the [renewal section of the two-host deployment](README.en.md#renewing-the-status-snapshot-required-every-24-hours)); renew one Core by pointing `--signing-dir` at its own directory:

```sh
sudo boreas config renew-status /etc/boreas-mesh/core-1.toml --signing-dir /etc/boreas-mesh/status-keys/core-1
```

`[limits]` is editable in the Core config (`sessions`/`streams-per-session`/`buffer-bytes`, or `--limits-*` flags at `provision-mesh` time; restart the Core to apply): `sessions` is enforced only on the BUSINESS-enabled multi-session Core (a slot is reserved before ATTACH, further Edges are refused at the limit); `streams-per-session` is negotiated via HELLO (the Core additionally clips to the peer's advertisement); `buffer-bytes` is the per-session receive/buffering budget: HELLO scales `conn_window`/`stream_window`/lane ceilings from it and the negotiated values become the session credit-ledger ceilings (32 MiB baseline unchanged). Static issuance is supported: both dynamic and static Cores use `issue-static-edge` (static reservation store + signed assignment), and `provision-core --static` generates a static-only Core; but a signature does not register itself — `admit-edge` remains required (see Static address mode above). Check exact syntax with `boreas config --help` and the [identity-material guide](../enrollment/README.en.md). Keep private keys on their own Core and distribute only signed public grants/LSAs and `[core.control]` evidence.

- At startup Core binds its listener(s) once and, for multi-member directories, drives the reconciliation scheduler until the startup gate proves `synchronized` before serving peers; single-member directories pass the single-member gate directly.
- An Edge config selects one Core `endpoint`; it does not imply automatic failover from a list of addresses. Use explicit instance/operational failover procedures where required.
- Cross-Core business route distribution, shared dynamic-pool consensus across Cores, and concurrent multi-session BUSINESS pumps are not yet closed — do not equate control-plane reconciliation with cross-Core LAN forwarding acceptance.

## Per-node rollout and verification

1. Prepare unique Core identities, listeners, `[core.control]` evidence and choose static addressing (signed `static-assignment` + admission records; `[addressing].static` holds only the first named Edge bootstrap), a dynamic pool, or both.
2. Issue separate credentials and distinct `device_id` values per Edge: a signed `static-assignment` plus an `admit-edge` admission record for static Edges (do not add a per-Edge reservation to Core `[addressing].static` — it holds only the provisioned first-Edge bootstrap), or `device-identity`, device private keys and matching dynamic bundles for dynamic Edges. Issue static Edges with `issue-static-edge` (both Core modes, with the static reservation store) and admit them with `admit-edge`; a signed `static-assignment` alone does not admit an Edge.
3. Set consistent `[business]` allowed ports and `RouteGrant` material on Core and Edges, matching socket port binding to the ACL semantics.
4. Keep files `0600` and directories `0700`; run `boreas config check <file>` on every file.
5. Allow listener TCP ports through firewalls; start Cores first, then Edges.
6. On each Edge, locate its `boreas*` interface and tunnel IPv4 with `ip -4 -o address show scope global`, then verify encrypted echo to the Core VIP using a socket bound to that IP and an allowed source port as shown in [two-host deployment §4.3](README.en.md#43-verify-encrypted-udp-forwarding-and-acls).

See the [configuration reference](../config/README.en.md), [WSS guide](wss.en.md), [two-host deployment](README.en.md), and [installation](INSTALL.en.md).

> **Legacy offline PKI CLI retired (P0-3):** `boreas pki init-ca, sign-policy, issue-node, sign-status, verify-bundle, core-request, core-authorize, core-sign-lsa, stage-pool-migration, verify-pool-migration` now exit `2` at dispatch and print the native-v4 migration path (`boreas <v4-config.toml>`, or `boreas migrate inspect` / `boreas migrate plan` for legacy configs). The retained command is `boreas pki verify-policy` (offline ML-DSA-65 policy verification; see `boreas pki --help`). Signed material is issued to the v4 fields described above by the network administrator; run the node from its native v4 config.
