# node.toml v3: independent node config, explicit migration and live state

The v3 schema is independent of legacy `Config`. It does **not** relax v2's
mandatory Uplink or fill one with a dummy value. Keep v1/v2 files for old daemon
profiles; the unified `node run` owner consumes only an explicit v3 document.
Static checks do not activate a node, load keys, verify signatures or open TUNs.

## Thin Edge

```toml
version = 3
materials = "/etc/boreas/materials"
state-dir = "/var/lib/boreas/node"
bootstrap = ["direct://192.0.2.10:7443", "wss://bootstrap.example.net/boreas"]
selection = "nearest-healthy"

[tun]
name = "boreas0"
mtu = 1360
```

The one/multiple bootstrap URLs are untrusted discovery locators. A thin Edge
requires no `role`, Core graph, source/relay/destination selection, path ordering,
Uplink or inbound listener. Its actual role, network, permanent VIP, identity
generation and SPKI come only from verified signed material. `nearest-healthy`
is selection policy, never permission to attach to an arbitrary discovered Core.

`materials` and `state-dir` must be distinct absolute normalized paths. Materials
hold signed originals, public root/policy pins and the local private identity
key; state holds durable anti-replay/attachment ledgers, not replaceable cache.
Provision all material under the same signed network/root/policy before startup.
Never reset state to recover from a rollback/conflict refusal.

## Core and explicit transport

```toml
version = 3
materials = "/etc/boreas/materials"
state-dir = "/var/lib/boreas/node"
bootstrap = ["wss://directory.example.net/boreas"]
selection = "nearest-healthy"

[tun]
name = "boreas0"

[[listen]]
address = "0.0.0.0:7443"
transport = "direct"
kind = "control"
advertise = ["direct://192.0.2.10:7443"]

[[neighbors]]
identity = "/etc/boreas/pins/core-2.signed"
endpoints = ["direct://192.0.2.11:7443", "wss://core-2.example.net/boreas"]
```

A signed Core requires explicit ingress. Neighbor `identity` references the raw
signed NodeIdentity pin, not a filename assertion of membership. Endpoints are
locator candidates, **not** CorePeer authorization. Runtime verifies signed
membership, identity, current status/revocation and actual authenticated inner
SPKI before admission; unverified TOML must never populate a trusted Directory.
An endpoint change grants no role, VIP, relay right or attachment authority.

- `direct://IP:port` requires a numeric IP and nonzero explicit port. No bare
  host:port guessing, TLS, WebSocket, implicit DNS or port-443 promotion.
- `wss://domain/path` explicitly means CDN ingress/origin. Use the existing WSS
  endpoint/redirect implementation, retain TLS name + Host, and reject clear
  `ws://`/`http://` downgrade. No failed-WSS-to-Direct fallback is authorized.
- Listener `transport = "cdn-wss"` uses separately provisioned `outer.pem` and
  `outer.key` in materials. A Direct listener never loads/enables outer TLS even
  when those files exist. The listener's advertised transport must agree.
- Core control/business listener kinds are distinct. A configured business
  listener is not proof its owned circuit service is installed or healthy.
- Optional `recovery = ["direct://IP:port"]` addresses a **separate public
  trust/status retrieval protocol**. It does not authenticate membership, issue
  leases, enumerate a private Directory or enable business while status is stale.

Every config declares version 1, 2 or 3; unknown fields and layout mismatches are
rejected. v3 enforces a 64 KiB document cap, bounded bootstrap/recovery/listener/
neighbor lists, unique bootstrap/listener references, pq768 + e2e-required,
TUN name/MTU and bounded connection/memory limits. Safe loaders refuse symlinks,
nonregular files and group/world access; Unix also checks owner/link count.
The runtime independently checks the actual material/state directory permissions
and cryptographic contents. Config validity is not runtime readiness.

## Explicit migration: a candidate, never activation

The original interface remains available:

```text
boreas config-migrate old-v1.toml
```

It prints canonical v2 on stdout and never overwrites source. To move v1 **or**
v2 to the independent v3 schema, first write a complete explicit v3 template,
set both files mode 0600, and use:

```text
boreas config-check /etc/boreas/node-v3.template.toml
boreas config-migrate /etc/boreas/old.toml --to-v3 /etc/boreas/node-v3.template.toml --confirm SAVE
```

The v3 form emits redacted JSON with only the new candidate **basename** and
`applied:false`, `activated:false`. The private file lives under
`$XDG_CONFIG_HOME/boreas/candidates` or `$HOME/.config/boreas/candidates`; that root
must already exist and pass safe ancestry checks. It is create-new, mode 0600,
file+directory synced, never a rewrite of installed config. Existing v2 endpoint
candidate naming/storage is reused; do not infer content version from basename.
The API does not stop/start/reload a service, open keys or edit replay ledgers.

A complete target is necessary: v2's host:port cannot reveal Direct versus CDN,
new bootstrap service, signed neighbor pins, listen addresses or material layout.
Legacy path counts are intentionally not copied to the new runtime. Unsupported
legacy DNS/routes/IPv6/direct-grant features, hop-only/pq1024 security intent and
`allow_edges` self-authorization are refused rather than silently discarded.
Thin Edge templates with listeners/Core graph are refused. The candidate records
old public identity assertions as review comments, never as signed authority.

Before installation, the operator must verify that target signed materials
preserve the intended network, independent root pin/policy, local NodeID,
generation and permanent VIP, and that durable history has a compatible
transition. A syntactically valid new material directory is not proof of identity
continuity. Migration makes no claim of cryptographic/automatic material
conversion. Retain rollback material and old state; do not copy unverified TOML
identity claims into Directory. Install the reviewed candidate explicitly only
after that check, then start `boreas node run --config /etc/boreas/node.toml`.

Rust surface (`config::migration`):

```rust
pub struct MigrationOptions { pub target: config::v3::NodeConfig }
pub struct MigrationCandidate { pub basename: String, pub document: NodeConfig }
pub fn migrate_v2_to_v3(source: &Path, options: MigrationOptions,
    capabilities: RuntimeCapabilities) -> Result<MigrationCandidate, String>;
pub fn migrate_legacy_to_v3(source: &Path, options: MigrationOptions,
    capabilities: RuntimeCapabilities) -> Result<MigrationCandidate, String>;
pub fn to_v3_toml(config: &NodeConfig) -> Result<String, String>;
```

## Live lifecycle state and verified launch

`config::state::StateServer` is a separate owner-only bounded Linux query socket
at `state-dir/node.sock`. The real node owner publishes signed role, actual
worker/listener/circuit counts, actual real-TUN ownership and one of `starting`,
`recovering`, `waiting-route`, `running`, `stopping`. Default state is explicitly
unknown/starting/zero/not-real-TUN. `running` cannot be published with no circuit,
no worker or no real TUN. No route is a live recoverable control-plane condition,
not a fatal cold-start error and not a false business-ready assertion.

```text
boreas node state --socket /var/lib/boreas/node/node.sock
```

The schema is exactly `boreas-node-state-v3`. Query failures return an error, not
cached/fabricated connectivity; JSON contains no private paths/endpoints. Both
ends check same UID via Linux SO_PEERCRED. Messages, clients, worker and exchange
time are bounded. Shutdown cancels/joins the single worker and removes only its
own socket inode; restart safely handles a stale owned socket. This is
operational data, not a route permit or cryptographic attestation of readiness.

The verified supervisor accepts only exact
`{version}/boreas node run --config <absolute normalized path>` paired with
`--ready-expected-schema boreas-node-state-v3`. Legacy `daemon serve|connect`
remains paired only with `boreas-node-state-v1`; profiles cannot exchange schemas.
Unknown schemas, extra new-owner flags and virtual/max-duration test modes are
refused. Sealed executable verification, peer PID credentials, bounded challenge,
real TUN/worker readiness and supervisor-only systemd notification remain intact.
V3 release manifests must declare the matching supported state schema; allowing a
config document does not automatically authorize a new release or an update.

Parent CLI/runtime integration owns the timing of live-state publication and
readiness challenge response. Merely constructing these adapters does not imply
an operational multi-node lifecycle, successful attachment or passed netns gate.
