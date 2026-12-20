# Boreas v4 Configuration Reference

A v4 configuration starts with `version = 4`. A top-level `endpoint` identifies an Edge; `[node]` identifies a Core. Each node stores its own private credential.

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
policy-ed25519 = "<policy-signature-lowercase-hex>"
policy-mldsa65 = "<policy-signature-lowercase-hex>"
core-id = 1
core-generation = 1
core-hop = "<core-hop-tbs-base64>"
core-hop-ed25519 = "<core-hop-signature-lowercase-hex>"
core-hop-mldsa65 = "<core-hop-signature-lowercase-hex>"
access = "<initial-access-tbs-base64>"
access-ed25519 = "<access-signature-lowercase-hex>"
access-mldsa65 = "<access-signature-lowercase-hex>"
edge-device-id = 2
edge-identity-generation = 1
core-operational = "<core-operational-grant-base64>"
operational-ed25519 = "<operational-signature-lowercase-hex>"
operational-mldsa65 = "<operational-signature-lowercase-hex>"
edge-hop = "<edge-hop-tbs-base64>"
edge-hop-ed25519 = "<edge-hop-signature-lowercase-hex>"
edge-hop-mldsa65 = "<edge-hop-signature-lowercase-hex>"
static-assignment = "<static-assignment-tbs-base64>"
static-assignment-ed25519 = "<assignment-signature-lowercase-hex>"
static-assignment-mldsa65 = "<assignment-signature-lowercase-hex>"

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

The network administrator issues a signed static address assignment for each Edge. Keep the Edge `address` and Core `[addressing].static` entry consistent.

## WSS fallback page

A WSS listener may set `fallback-page = true`. For an HTTP GET or HEAD request to `/`, Core returns its compiled static page. Edge still connects to the configured `/tunnel` path and performs the ordinary WebSocket handshake. The page reads no external files, executes no scripts, proxies no requests and creates no tunnel session; it does not replace identity or network authorization. Disabled by default. See the [full deployment tutorial](../deployment/wss.en.md).

## Listeners and Core control material

Each `[[listen]]` selects `direct` or `wss`, a local bind address, and an advertised endpoint. A Core accepts one or two listeners, at most one per transport; Direct and WSS use separate sockets. A WSS listener also needs `certificate-chain` and `private-key`. Place public signed manifest, grant, revoker, key-binding, status, peer-hop, peer, and fence evidence in `[core.control]`.

## Routing and enrollment

`[routing].accept` and `[routing].advertise` contain IPv4 prefixes. `[enrollment]` stores enrollment and issuance settings.

## Configuration commands

```sh
boreas config check /etc/boreas/node.toml
boreas config show /etc/boreas/node.toml --redacted
boreas config digest /etc/boreas/node.toml
boreas /etc/boreas/node.toml
```

`check` validates the configuration structure. `show --redacted` prints a sanitized view; `digest` prints the canonical digest. Start a node with its configuration path as the only argument.

## Further reading

- [Configuration contract](../config-v4-contract.en.md)
- [Core and Edge deployment](../deployment/README.en.md)
- [Identity materials](../enrollment/README.en.md)
