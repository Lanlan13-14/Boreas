# Boreas

Boreas connects Linux hosts across separate networks through an encrypted virtual IP network. A Core provides a reachable network entry; Edge nodes connect to it and communicate using private tunnel addresses.

```text
Edge host ───────── encrypted tunnel ───────── Core
```

## What it does

- Carries IPv4 traffic through Linux TUN interfaces.
- Connects Core and Edge nodes over Direct TCP or WebSocket Secure (WSS).
- Uses per-node credentials, signed network policy, static address assignments, and route selection.
- Provides private tunnel addresses for host-to-host IPv4 connectivity.

Each node uses a TOML configuration with `version = 4`. An Edge configuration identifies its Core endpoint and local credentials. A Core configuration defines its listeners, network trust, address pool, and routing policy.

## Documentation

- [Documentation index](docs/README.md)
- [Configuration contract](docs/config-v4-contract.zh-CN.md)
- [Configuration reference](docs/config/README.md)
- [Linux host deployment](docs/deployment/README.md)
- [Installation](docs/deployment/INSTALL.md)
- [Identity and network materials](docs/enrollment/README.md)
- [Upgrade](docs/upgrade/README.md)
- [Releases](docs/releases/README.md)
- [Protocol documents](docs/protocol/)
- [License](LICENSE)
