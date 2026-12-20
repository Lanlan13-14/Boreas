# Boreas v4

[简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md) · [English](README.en.md)

Boreas connects Linux hosts across separate networks through an encrypted virtual IP network. A Core provides a reachable network entry; Edge nodes connect to it and communicate using private tunnel addresses.

```text
Edge host ───────── encrypted tunnel ───────── Core
```

## What it does

- Carries IPv4 traffic through Linux TUN interfaces.
- Connects Core and Edge nodes over Direct TCP or WebSocket Secure (WSS).
- Uses per-node credentials, signed network policy, static address assignments, and route selection.
- Provides private tunnel addresses for host-to-host IPv4 connectivity.

Boreas v4 uses authenticated network and transport components. Each Core or Edge node is described by a versioned TOML configuration. Core configuration defines listeners, network trust, static address assignments, and routes. Edge configuration defines its Core endpoint, node credential, signed address assignment, and routes.

## Documentation

- [Documentation index](docs/README.en.md)
- [Configuration contract](docs/config-v4-contract.en.md)
- [Configuration reference](docs/config/README.en.md)
- [Linux host deployment](docs/deployment/README.en.md)
- [Installation](docs/deployment/INSTALL.en.md)
- [Identity and network materials](docs/enrollment/README.en.md)
- [Upgrade](docs/upgrade/README.en.md)
- [Releases](docs/releases/README.en.md)
- [Protocol documents](docs/protocol/)
- [License](LICENSE)
