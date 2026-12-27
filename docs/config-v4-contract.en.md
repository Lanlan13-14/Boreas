# Boreas v4 Configuration Contract

Boreas uses one TOML file per node. A file starts with `version = 4`. Edge files have a top-level `endpoint`; Core files have `[node]` and one or more `[[listen]]` entries.

## Edge

```toml
version = 4
instance = "edge-a"
endpoint = "direct://203.0.113.10:7443"
address = "10.20.1.20/32"

[credential]
private = "<edge-private-credential>"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "<64-lowercase-hex network-root fingerprint>"
policy = "<signed-policy-base64>"

[hop]
roots = "<roots-bundle-base64>"
identity-ca = "<identity-ca-certificate-pem>"
policy-ed25519 = "<policy-signature-hex>"
policy-mldsa65 = "<policy-signature-hex>"
core-id = 1
core-generation = 1
core-hop = "<core-hop-tbs-base64>"
core-hop-ed25519 = "<core-hop-signature-hex>"
core-hop-mldsa65 = "<core-hop-signature-hex>"
access = "<initial-access-tbs-base64>"
access-ed25519 = "<access-signature-hex>"
access-mldsa65 = "<access-signature-hex>"
edge-device-id = 2
edge-identity-generation = 1
core-operational = "<core-operational-grant-base64>"
operational-ed25519 = "<operational-signature-hex>"
operational-mldsa65 = "<operational-signature-hex>"
edge-hop = "<edge-hop-tbs-base64>"
edge-hop-ed25519 = "<edge-hop-signature-hex>"
edge-hop-mldsa65 = "<edge-hop-signature-hex>"
static-assignment = "<static-assignment-tbs-base64>"
static-assignment-ed25519 = "<assignment-signature-hex>"
static-assignment-mldsa65 = "<assignment-signature-hex>"

[routing]
accept-overlay = false
accept = []
advertise = []
```

An Edge's `endpoint` uses `direct://IP:port` (IP literal only) or `wss://host[:port]/path` (hostname or IP). DNS/CNAME, multi-IP TCP racing, WSS HTTP redirects and listener options are documented in the [detailed v4 configuration reference](config/README.en.md). A static Edge uses a network-admin-issued IPv4 `/32` `address` plus matching `static-assignment` material. A dynamic Edge omits top-level `address` and `static-assignment*`, supplies the complete 21-key signed dynamic `[hop]` bundle (directory, fence, device identity, issuer authorization, epochs, lease durations and pinned anti-rollback heads), and provides matching `device-ed25519-private` / `device-mldsa65-private` keys in `[credential]`.

## Core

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
root-pin = "<64-lowercase-hex network-root fingerprint>"
policy = "<signed-policy-base64>"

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
```

An Edge's `endpoint` uses `direct://IP:port` (IP literal only) or `wss://host[:port]/path` (hostname or IP). DNS/CNAME, multi-IP TCP racing, WSS HTTP redirects and listener options are documented in the [detailed v4 configuration reference](config/README.en.md). Edge uses a network-admin-issued static IPv4 `/32` and matching assignment material.

## Listeners and Core control

Each `[[listen]]` entry selects `direct` or `wss`, a local bind address, and an advertised locator. A Core supports one or two listeners, at most one per transport. Direct and WSS use separate sockets. A WSS listener also requires `certificate-chain` and `private-key`. The optional `[core.control]` table carries signed manifest, grant, revoker, key-binding, status, peer-hop, peer, and fence evidence supplied by the network administrator.

## Addressing, BUSINESS and routing

A Core enables dynamic leasing with `[addressing].dynamic = true` and a non-empty canonical `pool` (IPv4 CIDRs, host bits zero, prefix `8..=32`, at most 16 and pairwise disjoint). Its process-wide pool owner handles allocation, ACK, renewal, release and quarantine cleanup; static reservations cannot overlap the pool. Static mode uses `dynamic = false` and `static = ["<ip>/32=<device>"]` matching the Edge's `address` and signed assignment.

`[business]` on Core and Edge enables the post-ATTACH encrypted IPv4 UDP/TCP data plane (default `enabled = true`). With `allowed-udp-ports` and `allowed-tcp-ports` both empty (the default), all non-fragmented IPv4 traffic between overlay members is allowed; any listed port makes both a strict allow-list (each port `1..=65535`, up to 64 per list). That ACL admits any non-zero source port to a listed service port `P` and only admits exact reverse flows of admitted requests (tracked in a bounded flow table), denying unrequested destination ports and spoofed replies; unlisted ports/protocols and IP fragments are not forwarded. `renew-before-seconds` (default `20`, range `1..=3600`) controls proactive lease renewal.

`route-grant`, `route-grant-authorization`, `route-grant-ed25519` and `route-grant-mldsa65` form an optional four-key signed route-authorization group issued by RouteAuthority. `RouteGrant` dual signatures and root authorization are verified at runtime to derive route plans. `[routing].accept` / `advertise` (canonical IPv4 prefixes `8..=32`, up to 64 each) and `accept-overlay` express local route intent alongside verified `RouteGrant` authorization; `allow-default = true` and `0.0.0.0/0` remain refused. Addresses and routes are installed, rolled back and cleaned up by a session-bound Linux guard.

`[enrollment]` online mode couples `enabled = true`, `mode = "online"`, `[node].enrollment-grant` and the journal/OID/TTL fields; standard offline-provisioned deployments keep `enabled = false`.

## Configuration commands

```sh
boreas config check /etc/boreas/node.toml
boreas config show /etc/boreas/node.toml --redacted
boreas config digest /etc/boreas/node.toml
boreas /etc/boreas/node.toml
```

`check` validates the TOML structure, field names, and types. `show --redacted` displays the parsed configuration with secret values redacted. `digest` prints its canonical digest. Start the node by passing the configuration path as the only positional argument.

To generate a fresh isolated lab bundle (one dynamic Core plus one dynamic Edge, with a newly generated test root — lab use only): `boreas config provision-core <out-dir> <core-state-dir> [--port <port>]` (Linux `openssl-inner-tls` builds only; `<core-state-dir>` must match the Core's actual state root).
