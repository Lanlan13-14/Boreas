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
manifest-ed25519 = "<signature-hex>"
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

The offline PKI commands build a Core request, authorize it, and sign link-state evidence. Generate request/private material in the new Core's protected environment:

```sh
boreas pki core-request /secure/core-b-private 00112233445566778899aabbccddeeff 12 7 30
```

Arguments: private directory, network ID, Core ID, issuer generation and validity days. Send only the public `core.request` to the offline CA. The CA authorizes it against prior roots:

```sh
boreas pki core-authorize /secure/offline-ca /secure/previous-roots.pem core.request /out/authorized-roots.pem 12
```

The authorized Core then signs an LSA using its private material and authorized roots:

```sh
boreas pki core-sign-lsa /secure/core-b-private /etc/boreas/roots.pem /out/core-b.lsa 7 1 300 11:12:500
```

Arguments: private directory, roots, output path, Core generation, increasing sequence, TTL seconds and optional `peer:rtt-ms:loss-ppm` observations. Keep private material on its node; distribute signed public grants and LSA through matching `[core.control]` data. Each Core has a unique identity and generation-consistent peer/fence/revocation evidence. Verify a peer bundle with `boreas pki verify-bundle --material-dir <DIR> --roots <FILE> --require-peer`.

## Verify a material bundle

Verify a signed node-material bundle in a directory layout accepted by the CLI:

```sh
boreas pki verify-bundle --material-dir /etc/boreas/materials --roots /etc/boreas/roots.pem --require-peer
```

`--material-dir` points to the bundle, `--roots` supplies public roots for signature checks, and `--require-peer` requires peer evidence. Run `boreas pki --help` for the available subcommands in the current build. PKI commands require the `openssl-inner-tls` feature and OpenSSL 3.6 or newer.


## Commands that generate PKI material

Run these commands in the offline CA environment; choose IDs, generation and validity according to the network policy:

```sh
boreas pki init-ca --ca-dir /secure/offline-ca --net-id <32HEX> --generation 1 --validity-days 365
boreas pki sign-policy --ca-dir /secure/offline-ca --out-dir /out/policy --sequence 1 --ttl-seconds 3600 --overlay-prefix 10.20.0.0/16
boreas pki issue-node --ca-dir /secure/offline-ca --out-dir /out/edge-a --role edge --home-core 1 --vip-octet 20 --generation 1 --validity-hours 720
boreas pki sign-status --ca-dir /secure/offline-ca --out /out/status --sequence 1 --ttl-seconds 3600
boreas pki verify-bundle --material-dir /out/edge-a --roots /out/roots.pem
```

`init-ca` creates the root key and initial roots; `sign-policy` issues network policy and overlay prefixes; `issue-node` creates a node pack for the selected role, Core and VIP suffix; `sign-status` signs sequenced network status; `verify-bundle` checks the result. These use the implemented CLI's real flags. Keep CA keys offline and deliver only each node's own credential; put signed public values in that node's v4 fields. Run `boreas pki --help` for additional flags.

## Related guides

- [Configuration reference](../config/README.en.md)
- [Configuration contract](../config-v4-contract.en.md)
- [Two-host deployment](../deployment/README.en.md)


## Commands that create new material

The following commands create outputs; directory naming is the operator's choice. Restrict each private directory and keep it off the public Core/Edge hosts until that node needs its credential:

```sh
boreas pki init-ca --ca-dir /secure/offline-ca --net-id <32HEX> --generation 1 --validity-days 365
boreas pki issue-node --ca-dir /secure/offline-ca --out-dir /out/edge-a --role edge --home-core 1 --vip-octet 20 --generation 1 --validity-hours 720
boreas pki sign-status --ca-dir /secure/offline-ca --out /out/status.signed --sequence 1 --ttl-seconds 3600
```

`init-ca` creates offline root material and initial roots; `issue-node` creates a node identity/material pack (the Core ID and final VIP octet are explicit); `sign-status` signs network status. Replace example IDs, generation, network ID, and lifetime with policy-assigned values. Exact options and all other signing commands are listed by `boreas pki --help`. Keep CA private keys offline, copy only the node's credential to that node, and put public signed records in the corresponding v4 fields. Run `verify-bundle` before deployment.

## Dynamic-address and BUSINESS route authorization material

A static Edge's address authority is the signed `static-assignment` (`[hop].static-assignment*`). Dynamic leases use a separate set of offline-issued objects: `AddressDirectory` (pool CIDR and allocator epoch), the 121-byte allocator `Fence` statement, the Edge's `DeviceIdentity` envelope, dual-signed IdentityAuthority `issuer-authorization`, lease duration parameters, epochs, and independently pinned directory/fence heads — corresponding to the 21 dynamic `[hop]` keys (see [configuration reference](../config/README.en.md)). A dynamic Edge also holds the two device signing private keys matching `device-identity` (`device-ed25519-private`, `device-mldsa65-private`) for ACK proofs of possession.

Installing overlay routes requires a RouteAuthority-signed `RouteGrant` and its root authorization (the four-key `[business].route-grant` group). Keep root and issuer signing keys offline; ship each node only its own private keys and public signed evidence. `boreas config provision-core` can generate a self-consistent lab root and sample bundle; see the [engineering backlog](../engineering/dynamic-business-dataplane-backlog.md) for production bulk-signing CLI items.
