# Boreas

<p align="center">
  <img src="docs/assets/boreas-logo.svg" alt="Boreas logo" width="128" height="128">
</p>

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

Boreas v4 is built around authenticated network and transport components, with Core and Edge nodes described by versioned configuration. A Core defines its listeners, network trust, static addressing, and routes. Each Edge defines its Core endpoint, node credential, signed address assignment, and routes.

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
