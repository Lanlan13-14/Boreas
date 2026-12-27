# Boreas

<p align="center">
  <img src="docs/assets/boreas-logo.svg" alt="Boreas logo" width="128" height="128">
</p>

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · [English](README.en.md)

Boreas connects Linux hosts across separate networks through an encrypted virtual IP network. A Core provides a reachable network entry together with address and route management; Edge nodes connect to it and communicate using private tunnel addresses.

```text
Edge host ───────── encrypted tunnel ───────── Core
```

## Features

- Carries IPv4 traffic through Linux TUN interfaces over Direct TCP or WebSocket Secure (WSS).
- Supports static address assignments as well as dynamic leases managed by a Core process-wide pool owner: signed allocation and acknowledgement, durable client state, automatic renewal, release and lifecycle cleanup.
- Runs an encrypted business data plane when enabled in `[business]`: E2E-encrypted IPv4 UDP/TCP traffic, port-based ACLs, and overlay routes installed and managed from signed `RouteGrant` authorization.
- Uses per-node credentials and Ed25519 + ML-DSA-65 dual-signed network policy and identity material, with WSS hostnames, certificates, HTTP redirects and an optional built-in browser fallback page.

Boreas v4 uses versioned TOML configuration for Core and Edge nodes. A Core defines its listeners, network trust, static reservations or dynamic pool, routing policy and `[core.control]` evidence. Each Edge defines its Core `endpoint`, node credential, static `address` or dynamic-address material, and `[business]` / `[routing]` policy.

## Quick start

- [Linux two-host deployment and verification](docs/deployment/README.en.md): material preparation, Core/Edge configuration, startup, tunnel addressing and UDP/TCP connectivity checks.
- [v4 configuration reference](docs/config/README.en.md): every major field, dynamic address material, `[business]` ACL, `RouteGrant` and `[routing]`.
- [Core, multi-Edge and multi-Core topology](docs/deployment/linux-core-mesh-topology.en.md)

## Documentation

- [Documentation index](docs/README.en.md)
- [Feature and module guide](docs/guide.en.md)
- [Configuration contract](docs/config-v4-contract.en.md)
- [Configuration reference](docs/config/README.en.md)
- [Linux host deployment](docs/deployment/README.en.md)
- [Installation](docs/deployment/INSTALL.en.md)
- [Identity and network materials](docs/enrollment/README.en.md)
- [Upgrade](docs/upgrade/README.en.md)
- [Releases](docs/releases/README.en.md)
- [Protocol documents](docs/protocol/)
- [Engineering implementation backlog (for developers)](docs/engineering/dynamic-business-dataplane-backlog.md)
- [License](LICENSE)
