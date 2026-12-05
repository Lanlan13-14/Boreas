# Node v3 production lifecycle

简体中文部署指南：[Node v3：统一节点部署指南](NODE_V3.zh-CN.md)。该页说明材料布局、监听器、TUN、服务安装与验收，并标明当前发布所缺少的公开签发入口。

`node run` is the long-lived Linux runtime, not `mesh-run`. Use a build with
`openssl-inner-tls`, `pq768` and `e2e-required`. Direct is raw TCP with the
project's authenticated PQ hop/E2E channels; only explicit `cdn-wss` ingress
uses outer TLS. An endpoint URL does not authorize a Core.

## Offline and online material boundary

Keep NetworkRoot and IdentityAuthority private keys offline. Provision each
node's own `local.signed`, `identity.key` (ML-DSA PEM) and
`identity.ed25519.key` (Ed25519 PEM). Independently install
`root-ed25519.der`, `root-mldsa65.der`, `roots.cbor`, `network-policy.tbs`,
`network-policy.ed25519.sig`, `network-policy.mldsa65.sig`, and an initially
fresh `status.signed`. Root membership is a separate `membership.signed`:
Core startup may carry it, while a thin Edge obtains it through bootstrap.

A Core additionally holds only its scoped root-delegated
`core.ed25519.key` / `core.mldsa65.key` DER pair. The single StatusSigner owner
may additionally hold `status.ed25519.key` / `status.mldsa65.key` DER.
These keys are not interchangeable. An Edge has no Core or status keys.
Private files must be regular, single-link, mode 0600, readable by the service
UID; parent directories must not be group/other writable or symlinked.

The persistent state directory is 0700 and service-UID-owned. Never erase,
copy backwards, share concurrently, or reinitialize it during update: it
contains anti-replay watermarks, revocations, attachment epochs and exclusive
signer journals. Failed fork/rollback checks are deliberately fail-closed.

## Thin Edge configuration

```toml
version = 3
materials = '/etc/boreas/materials'
state-dir = '/var/lib/boreas/state'
bootstrap = ['direct://192.0.2.1:7400', 'direct://192.0.2.2:7400']
recovery = ['direct://192.0.2.1:7405']
[tun]
name = 'boreas0'
mtu = 1360
```

No configured Core identity/SPKI, peer list, uplink or topology is required.
Bootstrap returns signed self-only originals. Local pins/current grants and
fresh status are required before any authenticated directory or attachment
use. The Edge publishes its own signed identity through bounded prelude,
obtains a two-party attachment, renews it and opens outbound receive lanes.
A Core cannot dial through an Edge's NAT using an unsigned locator.

## Core ingress

Add explicit listeners to the same document. All advertised addresses must
be reachable through that listener and match its explicit transport class:

```toml
[[listen]]
kind = 'bootstrap'
address = '0.0.0.0:7400'
advertise = ['direct://192.0.2.1:7400']
[[listen]]
kind = 'control'
address = '0.0.0.0:7401'
advertise = ['direct://192.0.2.1:7401']
[[listen]]
kind = 'business'
address = '0.0.0.0:7402'
advertise = ['direct://192.0.2.1:7402']
[[listen]]
kind = 'attachment'
address = '0.0.0.0:7403'
advertise = ['direct://192.0.2.1:7403']
[[listen]]
kind = 'identity-prelude'
address = '0.0.0.0:7404'
advertise = ['direct://192.0.2.1:7404']
[[listen]]
kind = 'recovery'
address = '0.0.0.0:7405'
```

Directory, business, attachment and prelude URLs are signed with distinct
service purposes. A directory URL must not be reused as attachment authority.
For CDN set `transport = 'cdn-wss'` and advertise the exact `wss://` hostname
and request path. Provision the existing outer origin certificate/key and
appropriate client CA. Public recovery remains Direct-only and returns only
Roots/Policy/Status; it cannot grant data-plane access.

## Service installation and signed update

From an independently trusted copy of deployment tools, as administrator:

```sh
./tools/deploy/install-v3.sh /absolute/independently-trusted/boreas-supervisor
```

This installs the existing authenticated release framework, not an unsigned
candidate and does not start the service. It refuses an existing deployment
rather than overwriting it. Install `/etc/boreas/node.toml`, service-readable
private materials and `/etc/boreas/service.env` first. Provision the persistent
TUN as administrator, owned by the `boreas` service UID, MTU 1360, no PI/vnet
header, one queue; set the signed local VIP, link UP and explicit desired
remote VIP routes. `node run` never grants itself CAP_NET_ADMIN and never
silently creates a replacement TUN.

Independently pin release verification keys/net/root/asset under
`/etc/boreas/release-trust`, then use installed `stage-verified-release` with
signed manifest, two signatures, asset and minimum sequence. It reuses the
verified store, sealed execution and readiness protocol; v1 and v3 schema
contracts are explicitly whitelisted. No TLS download/checksum can replace
release signatures. The node reports ready only after a real TUN and current
confirmed business routes exist. A failed candidate must not overwrite live
persistent state. Do not reinstall or reset the store to roll back.

## State and migration

```sh
sudo -u boreas boreas node state --socket /var/lib/boreas/state/node.sock
```

The query requires the same UID, a private socket and peer credentials.
`recovering` means missing fresh current identity authority;
`waiting-route` means no confirmed business route; `running` requires real
TUN workers and routes. These are actual owner counters, not TOML assertions.

Use `config-migrate <source> --to-v3 <template> --confirm SAVE` to validate and
atomically save a v3 document with backup. Unsupported old DNS/IPv6/subnet
intent is rejected rather than guessed. Back up configuration and state
before a planned migration; never restore stale anti-replay state over a node
that has already used newer epochs. Existing daemon/diagnostic profiles remain
separate, not aliases for the v3 lifecycle.
