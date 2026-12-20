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
accept-overlay = true
accept = ["10.20.0.0/16"]
advertise = []
```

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
static = ["10.20.1.1/32=1"]

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]
advertise = []

[enrollment]
enabled = false
```

An Edge receives its static address assignment from the network administrator. The same address must be reserved under the Core's `[addressing].static` table. Core and Edge use the same network ID, root pin, and signed policy; each node has its own credential and signed hop materials.

## Listeners and Core control

Each `[[listen]]` entry selects `direct` or `wss`, a local bind address, and an advertised locator. A Core supports one or two listeners, at most one per transport. Direct and WSS use separate sockets. A WSS listener also requires `certificate-chain` and `private-key`. The optional `[core.control]` table carries signed manifest, grant, revoker, key-binding, status, peer-hop, peer, and fence evidence supplied by the network administrator.

## Routing and enrollment

`[routing].accept` and `[routing].advertise` list IPv4 prefixes. The `[enrollment]` table stores its enablement settings and issuance parameters.

## Configuration commands

```sh
boreas config check /etc/boreas/node.toml
boreas config show /etc/boreas/node.toml --redacted
boreas config digest /etc/boreas/node.toml
boreas /etc/boreas/node.toml
```

`check` validates the TOML structure, field names, and types. `show --redacted` displays the parsed configuration with secret values redacted. `digest` prints its canonical digest. Start the node by passing the configuration path as the only positional argument.
