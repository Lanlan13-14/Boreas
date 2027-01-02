# Boreas feature and module guide

This guide maps user tasks to configuration, tutorials, CLI entry points and implementation modules. Use the deployment guides for complete host examples; values in examples such as `<...>` are placeholders and must be replaced with issued material or local addresses.

## Set up a Core and Edge tunnel

1. Install the Linux binary and prepare `/dev/net/tun` using [Installation](deployment/INSTALL.en.md).
2. Follow [two-host deployment](deployment/README.en.md) to configure Core and Edge with static assignments or dynamic pool leases, `[business]` data plane, and startup order.
3. For WSS, use [the WSS deployment guide](deployment/wss.en.md): DNS, certificate chain/private key, Core listener, Edge endpoint, browser fallback page and troubleshooting.
4. For more nodes or multiple Core peers, use [Core topology](deployment/linux-core-mesh-topology.en.md).
5. Validate each file with `boreas config check <file>` and inspect safe output with `boreas config show <file> --redacted` before starting `sudo boreas <file>`.

## Configuration and signed material

- [Configuration reference](config/README.en.md): Core/Edge fields, listeners, credentials, trust, addressing, routes, DNS and limits.
- [v4 contract](config-v4-contract.en.md): schema, canonicalization, signed records and validation rules.
- [Core example](config/core.example.toml), [Edge example](config/edge.example.toml): structural examples; replace all sample keys and policy records.
- [Enrollment and PKI](enrollment/README.en.md): root pin, policy, node identity, address assignment, Core grants and control evidence.
- `boreas config provision-core <out-dir> [<core-state-dir>] [--advertise <endpoint>] [--port <port>] [--validity-hours <N>] [--static]` (Linux `openssl-inner-tls`) generates a self-contained **lab-only** Core + Edge bundle with a freshly generated root. Dynamic leasing remains the default; `--static` generates a static-only Core and matching static Edge without the dynamic address bundle or device signing key. `issue-dynamic-edge` still requires a dynamic Core; for a static Core, issue further static Edges with `boreas config issue-static-edge <core.toml> <out-dir> --static-address <ipv4> --signing-dir <dir> --device-id <u16>`: it atomically reserves the address in the Core state's reservation store (the Core TOML's single named reservation stays untouched), then install the returned admission record with `admit-edge`; the running Core re-verifies reservation and signed assignment before admitting.
- `boreas config renew-status <core.toml> --signing-dir <dir>` renews the Core's status snapshot, needed at least every 24 hours; a running Core takes it over by itself. See the [deployment guide](deployment/README.en.md#renewing-the-status-snapshot-required-every-24-hours).
- Use `boreas pki --help` for the command-specific syntax of offline CA creation, certificate and policy signing, pack inspection, verification, Core requests/authorization and LSA signing. The relevant PKI build uses the `openssl-inner-tls` feature and OpenSSL 3.6+ ML-DSA-65 support.

```sh
boreas config check /etc/boreas/node.toml
boreas config show /etc/boreas/node.toml --redacted
boreas config digest /etc/boreas/node.toml
```

`check` validates a v4 file; `show --redacted` displays useful fields without private keys; `digest` reports a digest of canonical configuration. The runtime entry point is one config path: `boreas <config>`.

## Transport, packet path and TUN

- **Direct TCP:** configure a `direct` listener and a reachable `direct://host:port` endpoint.
- **WSS:** configure TLS certificate/private key and an advertised `wss://host/path`; the Edge uses the same path. The optional browser page handles ordinary HTTP separately from authenticated WebSocket tunnel upgrades.
- **Keepalive and endpoint rules:** see [endpoint and redirect behavior](engineering/ws-redirects.md).
- **Tunnel records:** `boreas-crypto` implements authenticated encrypted records and frames; it is an internal library called by transports.
- **Linux TUN and routes:** [TUN operations](engineering/tun-linux.md) covers `/dev/net/tun`, route setup and cleanup. Route planning lives in `boreas-tun::v4_route_plan`; only authorized overlay prefixes should be accepted.
- **MTU, fragmentation, batching:** packet size and bounded packet processing are described in [batch design](engineering/bounded-batch-optimization.md) and [data plane](engineering/data-plane-design.md).

## DNS

DNS functionality is split across packet parsing/service adapters, upstreams, service policy, authority and replica state, and runtime dispatch in `crates/boreas-dns`. Read [DNS deployment](engineering/dns-daemon-deployment.md) and [DNS runtime review](engineering/dns-runtime-review.md). Modules include `dns_packet_service`, `dns_runtime`, `dns_replica`, `dns_dispatch`, `dns_service_policy` and `secure_upstream`. A listener alone does not configure a DNS service: DNS behavior needs the matching network-issued service policy and runtime inputs.

### Set up DNS forwarding

Place the Core DNS service address and signed DNS service policy from the network administrator into the Core control materials. Define allowed zones/upstream addresses in that policy. On the Core, confirm the policy loads, start the DNS daemon, then verify an allowed name and a denied name separately with `dig @<core-dns-ip> <name> A`. Use TCP as well as UDP for large responses (`dig +tcp @<core-dns-ip> <name> A`). The DNS deployment guide covers listener binding, upstream setup, ACLs and logs. `secure_upstream` provides encrypted upstream adapters; it does not create trust anchors or policy on its own.

## Core mesh, identity, sessions and revocation

- **One Core and multiple Edges:** separate Edge credentials and address assignments; see [Core topology](deployment/linux-core-mesh-topology.en.md).
- **Core mesh:** each Core requires its own Core identity and network-authorized peer-hop, peer, fence and revocation evidence at matching generations. Endpoint strings locate peers; signed evidence authorizes membership. Use `boreas pki --help` for exact request/authorization/LSA command syntax.
- **HELLO and ATTACH:** the named inner TLS identity is validated before role/capability negotiation and session attachment. Use material issued for that specific Core or Edge.
- **Revocation and reconciliation:** signed fences and owner/reconciliation state control acceptance; see protocol documents under `docs/protocol/` and [handshake-stage evidence](engineering/handshake-stage-evidence.md).
- **Static and dynamic addressing:** static Edges set `address`, match Core `[addressing].static` and carry signed `static-assignment`; dynamic Edges omit `address` and receive a lease from Core's process-wide `DynamicPoolRuntime` owner. After grant-only ATTACH on the same connection, Edge opens the ADDRESS lane and drives ALLOCATE → ASSIGN → SignedAck (device-key PoP) → AckResult, persists its Active client state, and renews/releases automatically when `[business]` is enabled (`renew-before-seconds`). Both sides must carry the complete 21-key signed dynamic bundle with pinned anti-rollback heads; `pool` alone never authorizes a lease.
- **BUSINESS data plane and `RouteGrant`:** `[business]` is off by default; with `enabled = true` and non-empty allowed UDP/TCP ports, Core and Edge establish a PQ E2E-encrypted BUSINESS session after TUN setup. ACLs match session overlay IPs, protocol and ports (each listed port `P` currently maps to bidirectional `sport=P,dport=P` rules, so client source ports must match too). The four-key `route-grant` group carries RouteAuthority-signed authorization verified at runtime to build route plans. Kernel interfaces are named `boreas*`; verify traffic with the CI-equivalent UDP echo test in [two-host deployment §4.3](deployment/README.en.md#43-verify-encrypted-udp-forwarding-and-acls).
- **Failover and convergence:** `boreas-tunnel::failover` plus `v4_reconcile` coordinate ownership and revocation checkpoints. See protocol docs under `docs/protocol/`; a local cache is not global authority.

## CLI and crate map

| Entry/module | Responsibility | Usage |
|---|---|---|
| `boreas <config>` | Start v4 Core or Edge runtime | Deployment guides |
| `boreas config check/show/digest` | Validate, inspect redacted config, report digest | Configuration section above |
| `boreas pki ...` | Offline CA, identities and signed network evidence | `boreas pki --help`; enrollment guide |
| `boreas status/menu/console` | Status and local operator interface | `boreas help` for supported flags |
| `boreas node/daemon/ctl` | Service and socket control entry points | Run each subcommand's `--help`; verify its platform and config contract |
| `boreas update-check/update` | Check and apply signed update flow | Subcommand `--help`; [upgrade guide](upgrade/README.en.md) |
| `boreas-supervisor` | Service readiness, drain, sandbox and update staging library | `crates/boreas-supervisor` and deployment docs; library modules are not automatically CLI commands |
| `boreas-proto` | Public messages, DNS and signed-record types | Protocol docs; not a standalone daemon |
| `boreas-pki` | Signed objects, identity/address validation and persistence | PKI CLI and protocol docs |
| `boreas-crypto` | Keys, authenticated records and frames | Internal library used by transport/runtime |
| `boreas-tunnel` | Transport, WSS, session, mesh and packet adapters | Called by CLI runtime |
| `boreas-tun` | Platform TUN and route adapters | Platform docs; runtime support depends on build features and OS |
| `boreas-dns` | DNS wire, policies, upstream, authority and runtime | DNS docs and network service policy |

## Operations and development

- [Upgrade](upgrade/README.en.md): replace binaries and restart the service.
- [Release packages](releases/README.en.md): package names and channels.
- [Protocol reference](protocol/): messages, sessions, identity and revocation.
- TUN/sandbox and CI engineering pages are implementation/operator references; they do not enable a runtime feature by themselves.
