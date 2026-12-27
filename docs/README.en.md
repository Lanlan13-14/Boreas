# Boreas v4 Documentation

[简体中文](../README.zh-CN.md) · [繁體中文](../README.zh-TW.md) · [English](../README.en.md)

Boreas connects Linux hosts across separate networks through an encrypted virtual IP network. A Core provides the network entry; Edges connect to it and use private tunnel addresses.

```text
Edge host ───────── encrypted tunnel ───────── Core
```

## Implemented capability

- IPv4 forwarding through Linux TUN on Core–Edge sessions.
- Direct TCP and WSS transports.
- Static address assignments and signed dynamic leases owned, persisted and renewed by a Core process.
- With `[business]` explicitly enabled, E2E-encrypted UDP/TCP forwarding constrained by port ACLs and signed `RouteGrant` material.

**Evidence scope:** Linux CI passed a full Core/Edge process flow in two network namespaces with kernel TUN, dynamic addressing, signed route material and UDP echo. Production release gates are tracked separately by the engineering team; see the engineering backlog for broader topology and platform work.

## Documentation

- [Project overview](../README.en.md)
- [Feature and module guide](guide.en.md)
- [Feature and module guide](guide.en.md): tunnels, WSS, TUN, dynamic addressing, `[business]`, mesh and CLI.
- [Configuration contract](config-v4-contract.en.md)
- [Configuration reference](config/README.en.md)
- [Linux two-host deployment and verification](deployment/README.en.md)
- [Core topology](deployment/linux-core-mesh-topology.en.md)
- [WSS setup](deployment/wss.en.md)
- [Installation](deployment/INSTALL.en.md)
- [Identity and network materials](enrollment/README.en.md)
- [Upgrade](upgrade/README.en.md)
- [Releases](releases/README.en.md)
- [Protocol documents](protocol/)
- [Engineering backlog: broader ADDRESS/BUSINESS closure](engineering/dynamic-business-dataplane-backlog.md)
- [License](../LICENSE)

---

[Simplified Chinese index](README.md) · [繁體中文索引](README.zh-TW.md)
