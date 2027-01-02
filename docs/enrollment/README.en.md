# Boreas v4 identity and network materials

A Core and its Edge nodes share a network ID, a pinned root fingerprint, and a signed network policy. Each node also receives its own private identity and role-specific grants from the network administrator.

## Material set

| Material | Purpose | Used by |
|---|---|---|
| Network ID | Identifies the overlay network | Core and Edge |
| Root pin | Binds trust to the network root key | Core and Edge |
| Signed policy | Carries the network's signed policy | Core and Edge |
| Node credential | Identifies one node and its role | The individual node |
| Core grants | Authorize Core-specific control functions | Core |
| Control evidence | Signed manifest, grants, revokers, key bindings, status and fence data | Core |

The network administrator issues the materials and provides each node with the values for its v4 configuration. Keep private credentials on their node. Public signed evidence belongs in the Core `[core.control]` table.

## Configuration locations

Edge:

`[hop]` contains the network roots, identity CA, signed policy, Core hop, initial access, Core operational grant, Edge hop and static-address assignment. Field names and encodings are in the [configuration contract](../config-v4-contract.en.md).

```toml
[credential]
private = "<edge-private-credential>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<network-root-fingerprint-64-lowercase-hex>"
policy = "<signed-policy-base64>"
```

Core:

```toml
[node]
role = "core"
private = "<core-private-credential>"
root-grant = "<signed-core-grant>"
revocation-grant = "<signed-revocation-grant>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<network-root-fingerprint-64-lowercase-hex>"
policy = "<signed-policy-base64>"

[core.control]
manifest = "<signed-manifest-base64>"
manifest-mldsa65 = "<signature-hex>"
grants = ["<signed-grant-base64>"]
revokers = ["<signed-revoker-base64>"]
key-bindings = ["<signed-key-binding-base64>"]
status = ["<signed-status-base64>"]
peer-hops = []
peers = []
fence = "<signed-fence-base64>"
```

Use the encoding and signatures supplied by the issuer. Example strings above are placeholders, not usable key material. Do not copy private credentials into ticket systems, chat, or source control.

Core mesh membership evidence is issued by the network administrator into `[core.control]`. The legacy offline request/authorize/LSA CLI commands (`core-request`, `core-authorize`, `core-sign-lsa`) are retired (exit 2; see the retirement note at the end of this document). Keep private material on its node; distribute only signed public evidence.

Keep private material on its node; distribute only signed public evidence. Each Core has a unique identity and generation-consistent peer/fence/revocation evidence.

## Verify a signed policy (retained command)

```sh
boreas pki verify-policy --tbs-file <policy.tbs> --mldsa65-signature-file <policy.mldsa65.sig> --net-id <32HEX> --root-mldsa65-der <root.mldsa65.der>
```

`verify-policy` cryptographically verifies a network-policy candidate against an independently supplied ML-DSA-65 root pin. The retired `verify-bundle` material-directory check has no CLI successor: the native v4 runtime cryptographically verifies the signed material embedded in the v4 config at startup (`boreas <v4-config.toml>`).

## Material issuance

Signed roots, policies and node credentials are issued by the network administrator into the v4 fields above. The legacy `init-ca` / `sign-policy` / `issue-node` / `sign-status` CLI commands are retired (exit 2); see the retirement note below.

## Related guides

- [Configuration reference](../config/README.en.md)
- [Configuration contract](../config-v4-contract.en.md)
- [Two-host deployment](../deployment/README.en.md)


## Legacy offline provisioning commands (retired)

The former offline CA workflow (`init-ca`, `issue-node`, `sign-status`) is retired together with the other legacy PKI subcommands listed below. Do not script them; provision native v4 configs instead.

### Native issuance entry points (production)

- One Core: `boreas config provision-core <out-dir> [--advertise <endpoint>] [--overlay-prefix <RFC1918 /16>]`. `--overlay-prefix` must be an RFC1918 `/16` (default `10.20.0.0/16`), signed into the policy and bound into the fresh identities. The generated `edge.toml` is a sample bootstrap Edge document, **not an admission record**: only the first Edge named in the Core document is admitted that way; every other Edge is issued with `issue-dynamic-edge` (dynamic Core) or `issue-static-edge` (static Edge on a dynamic or static Core, with the static reservation store) and installed with `admit-edge`.
- Online static invites: `boreas invite create <core.toml> --mode static --address <ipv4/32>` enrolls a fixed-address Edge against a static-only Core (`provision-core --static`) or a dynamic Core (signing keys default to `<core.toml directory>`'s `root-keys/`/`ia-keys/`; pass `--signing-dir <dir>` to override); `--mode dynamic` requires a dynamic Core pool and is rejected on a static-only Core. Online-enrolled Edges are admitted automatically by the issuing Core (with a static reservation for static invites) — no separate `admit-edge`; run `boreas enroll <link> --output edge.toml`, then `boreas edge.toml` (or `--start`). `enroll` verifies the artifact's root pin (`pin`) and network ID (`net`) against the link and refuses mismatches.
- Same-root rebuild / reuse of an existing root system: add `--reuse-keys-from <prior provision output dir>` to reuse the existing root + IdentityAuthority + status-signer keys (all-or-nothing; or pass `--root-keys-dir`/`--ia-keys-dir`/`--status-keys-dir` individually — verified before writing, root pin preserved, existing manifest checkpoints never overwritten). Do not rotate the root on every rebuild.
- `boreas config provision-mesh <out-dir> --state-base /var/lib/boreas --core <id>:<host-ip>:<port> ...` (2–16 Cores under one shared NetworkRoot + IdentityAuthority; `--state-base` must be `/var/lib/boreas`). Sample Edges are bootstrap examples, not admission records.
- Status snapshots: each Core's signed status snapshot lasts at most 24 hours regardless of `--validity-hours`; renew it before expiry with `boreas config renew-status <core.toml> --signing-dir <dir>` (a running Core picks it up automatically). For a single Core, `--signing-dir` is the provision output directory; in a mesh each Core uses its own `<out>/status-keys/core-<id>` directory (see [two-host deployment](../deployment/README.en.md)).

## Dynamic-address and BUSINESS route authorization material

A static Edge's address authority is the signed `static-assignment` (`[hop].static-assignment*`), admitted on the Core by an admission record (`admit-edge`, re-verified per connection). Core `[addressing].static` is not an allowlist of actual static Edges — it holds exactly one entry, the attach/bootstrap slice of the first named Edge chosen at provision time; further static Edges are never written there. Dynamic leases use a separate set of offline-issued objects: `AddressDirectory` (pool CIDR and allocator epoch), the 121-byte allocator `Fence` statement, the Edge's `DeviceIdentity` envelope, ML-DSA-65-signed IdentityAuthority `issuer-authorization`, lease duration parameters, epochs, and independently pinned directory/fence heads — corresponding to the 21 dynamic `[hop]` keys (see [configuration reference](../config/README.en.md)). A dynamic Edge also holds the device signing private key matching `device-identity` (`device-mldsa65-private`) for ACK proofs of possession.

Installing overlay routes requires a RouteAuthority-signed `RouteGrant` and its root authorization (the four-key `[business].route-grant` group). Keep root and issuer signing keys offline; ship each node only its own private keys and public signed evidence. `boreas config provision-core` can generate a self-consistent lab root and sample bundle (its `edge.toml` is a bootstrap sample, not an admission record). Static issuance is supported: both dynamic and static Cores use `boreas config issue-static-edge <core.toml> <out> --static-address <ip> --signing-dir <dir> --device-id <n>` (static reservation store + signed assignment), and `provision-core --static` generates a static-only Core; but a signature does not register itself — an admission record installed via `admit-edge` is still required. `[addressing].static` still holds only the provisioned first bootstrap Edge, not an allowlist of all static Edges.

> **Legacy offline PKI CLI retired (P0-3):** `boreas pki init-ca, sign-policy, issue-node, sign-status, verify-bundle, core-request, core-authorize, core-sign-lsa, stage-pool-migration, verify-pool-migration` now exit `2` at dispatch and print the native-v4 migration path (`boreas <v4-config.toml>`, or `boreas migrate inspect` / `boreas migrate plan` for legacy configs). The retained command is `boreas pki verify-policy` (offline ML-DSA-65 policy verification; see `boreas pki --help`). Signed material is issued to the v4 fields described above by the network administrator; run the node from its native v4 config.
