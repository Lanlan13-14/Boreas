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

## Verify a material bundle

The CLI can verify a node's material bundle when the bundle is arranged in the format it accepts:

```sh
boreas pki verify-bundle --material-dir /etc/boreas/materials
```

Offline PKI commands are built with `openssl-inner-tls` and OpenSSL 3.6 or newer. See `boreas pki --help` for the commands available in that build.

## Related guides

- [Configuration reference](../config/README.en.md)
- [Configuration contract](../config-v4-contract.en.md)
- [Two-host deployment](../deployment/README.en.md)
