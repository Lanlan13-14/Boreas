# Boreas

<p align="center">
  <img src="assets/boreas-logo.svg" alt="Boreas logo" width="128" height="128">
</p>

[简体中文](../README.zh-CN.md) · [繁體中文](../README.zh-TW.md) · [English](../README.en.md)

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

- [Feature and module guide](guide.en.md): detailed entry points for tunnels, WSS, DNS, TUN, mesh, credentials, CLI and internal modules.
- [Documentation index](README.en.md)
- [Configuration contract](config-v4-contract.en.md)
- [Configuration reference](config/README.en.md)
- [Linux host deployment](deployment/README.en.md)
- [WSS mode: hostname, TLS, Core/Edge configuration and troubleshooting](deployment/wss.en.md)
- [Installation](deployment/INSTALL.en.md)
- [Identity and network materials](enrollment/README.en.md)
- [Upgrade](upgrade/README.en.md)
- [Releases](releases/README.en.md)
- [Protocol documents](protocol/)
- [License](../LICENSE)

---

[Simplified Chinese index](README.md) · [繁體中文索引](README.zh-TW.md)
