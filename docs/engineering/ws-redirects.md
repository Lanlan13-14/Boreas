# WS/WSS HTTP upgrade redirects (Milestone A2)

## Scope and security boundary

The blocking `boreas-tunnel::LinkClient` follows **301, 302, 307 and 308** only
while negotiating the HTTP/1.1 WebSocket upgrade. A valid, unique, nonempty
`Location` is mandatory. Other status codes (including 300/303/304/305), duplicate
Location fields, malformed HTTP/URLs, credentials, fragments and unsupported
schemes fail closed. No cookies, Authorization or userinfo are forwarded.

Every redirect discards the old connection, including unread response bodies,
and creates a fresh TCP connection and WebSocket nonce. Only a fully validated
101 response can start the authenticated PQ hop/session exchange. There is no
redirect/retry path after 101, no application replay, and no change to Boreas
wire formats, keys, peer authorization or E2E confirmation. The low-level
`ws::client_handshake[_tcp]` API has no dialer and continues to reject redirects;
redirect following is a LinkClient responsibility.

At most **five redirects** (six HTTP upgrade requests) are accepted. Canonical
URLs are checked for cycles; the independent hop limit also bounds alternate
spellings and changing queries. DNS, all TCP connects, outer TLS, redirects,
inner authentication and SessionHello/Accept share the caller's original
absolute deadline. Each live socket has its own joined shutdown watchdog.
Windows continues to reject production handshakes without hard cancellation;
this change does not weaken that platform gate.

`https` and `http` Location schemes mean `wss` and `ws`, respectively. WSS can
never redirect to WS/HTTP. An explicitly configured WS client can upgrade to
WSS/HTTPS **only with a configured verified outer-TLS connector**; absence or
failure of TLS never falls back to plaintext. Direct TCP is not WebSocket and
never invokes URL redirect handling.

## Four independent endpoint concerns

| Concern | Meaning | Default from URL | Legacy `ClientTarget` |
| --- | --- | --- | --- |
| URL | Logical scheme, host, effective port, path and query; redirect base/origin | Explicit URL | Scheme from LinkClient constructor; authority from `ws_host`; target from `path` |
| Dial route | Actual TCP destination; may be an origin IP or private test route | Resolve URL host/port | `address` |
| `WS_HOST` | HTTP Host authority only (optional port); **not a URL** | URL authority, including non-default port | `ws_host` |
| `TLS_NAME` | Outer certificate reference identity and DNS SNI; **no scheme, path or port** | URL host | `tls_server_name` |

The Host value is canonicalized at construction, in `Endpoint::cdn_wss` and
`WsEndpoint::with_overrides`. The port is omitted when it is the scheme default
(443 for wss, 80 for ws), per RFC 6455 section 4.1; a non-default port is kept.
`front.test:443` and `front.test` therefore produce the same header and compare
equal in the endpoint-matching checks. This is the Host authority only; it never
changes the TLS server name or the dial address.

Outer TLS remains TLS 1.3 only, both directions. The client offers ALPN
`http/1.1`; the acceptor selects it when offered and otherwise completes the
handshake without ALPN. ALPN is never required for the upgrade.

An IP TLS identity is checked against an IP SAN, and is not DNS SNI. IPv6 URL
and Host authorities use brackets (`[::1]:8443`); the TLS identity uses `::1`.
ASCII DNS names are canonicalized; international names must be supplied as
punycode. Percent-encoded path/query bytes remain encoded and are never decoded
into HTTP delimiters. URL parsing requires syntactically valid percent escapes.

Legacy APIs are unchanged (`connect`, `connect_until`, `connect_tcp`,
`connect_preconnected`, `connect_preconnected_until`). They now obtain the same
redirect behavior through `ClientTarget::endpoint`. Existing split dial versus
handshake error classification remains: a redirect dial error occurs during the
handshake, not during the initial pre-TLS dial. The legacy preconnected method
without an Instant still has its already-documented dial/call gap; callers that
need an exact end-to-end budget use the `_until` entry point.

**Same URL origin** means equal normalized scheme, host and effective port.
Same-origin redirects retain explicit dial/Host/TLS overrides. A change to any
origin component permanently clears **all three** overrides. The new TCP dial,
Host, SNI and certificate identity come from the redirected URL. A later return
to the old origin does not restore old overrides. In particular, do not keep an
initial `TLS_NAME` across a cross-domain redirect to bypass hostname checks.

The origin is the logical URL, not the certificate name or private dial IP. A
server may explicitly redirect to another host or IP; as with ordinary redirect
clients, the configured endpoint is trusted to choose a route. There is no new
SSRF/private-address allowlist. Callers needing network egress restrictions
must apply their network policy/resolver in addition to normal TLS validation.

## Path/query rules

The parser accepts absolute URLs, scheme-relative authorities (`//new:8443`),
absolute paths, relative paths with RFC 3986 dot-segment removal, and query-only
references. Repeated slashes and escaped delimiters are retained.

Boreas intentionally preserves an explicit tunnel path if Location supplies
**no new path**, including authority-only redirects. An absent query also
retains the current query in that case. An explicit `/` is a new path and clears
an absent query. Examples from `wss://old:8443/custom/tunnel?token=1`:

| Location | Next target |
| --- | --- |
| `https://new:9443` | `wss://new:9443/custom/tunnel?token=1` |
| `//new:9443?token=2` | `wss://new:9443/custom/tunnel?token=2` |
| `https://new:9443/` | `wss://new:9443/` |
| `../next?q=2` | `wss://old:8443/next?q=2` |
| `?q=2` | `wss://old:8443/custom/tunnel?q=2` |

The request-target remains bounded by the existing 1024-byte WS limit, the URL
reference by 2048 bytes, and HTTP heads/field counts by existing parser limits.

## Reusable API / future node v3

`WsUrl` owns validated canonical URL identity and resolution of relative
references. `WsEndpoint` adds optional dial, Host and TLS overrides without
coupling parsing to DNS/TLS/config schemas. `RedirectChain` owns per-attempt
loop/limit state. `WsEndpointResolver` resolves only host/port under a deadline;
it cannot rewrite HTTP/TLS identities. The default system resolver bounds
unfinished libc DNS workers at eight and dial candidates at sixteen; a timed
out libc resolver cannot be cancelled portably, but cannot spawn unbounded
threads. Node v3 can feed a real URL into `connect_endpoint[_until]` without
changing ClientTarget or existing wire formats. These URL types live in
`ws_endpoint.rs` and use the `WsEndpoint` / `WsEndpointError` /
`WsEndpointResolver` names. They do not classify Direct versus provisioned CDN:
that independent transport metadata belongs to `endpoint::Endpoint` and
`EndpointTransport` in the transport-boundary integration slice.

```rust,ignore
let endpoint = WsEndpoint::parse("wss://cdn.example:8443/custom/tunnel?q=1")?
    .with_overrides(Some(origin_ip), Some("cdn.example:8443"), Some("cdn.example"))?;
let client = LinkClient::new(verified_outer_tls, authenticated_inner);
let session = client.connect_endpoint(&endpoint, policy, timeout)?;
// Explicit plaintext WS, optionally allowing a verified HTTPS upgrade:
let ws = LinkClient::new_ws(Some(verified_outer_tls), authenticated_inner);
```

## Caller audit / integration ownership

Audit commands (run over production sources and then the whole tree):
`rg -n 'connect_tcp|connect_preconnected|capturefd|capture_fd' crates` and
`rg -n 'transport_socket|with_socket_observer|try_clone|as_raw_fd' crates/boreas-cli/src crates/boreas-tunnel/src`.
There are no `capturefd`/`capture_fd` matches. All five production split-dial
call sites are migrated; remaining connection matches in `runtime.rs`, `e2e.rs`
and integration tests are the implementation or test fixtures, not additional
production owners.

| Production owner | Readiness / deadline / fd ownership after handshake | Cancellation during redirects |
| --- | --- | --- |
| `daemon.rs::run_connect_loop` (Direct and CDN WSS, including initial backup) | `session.transport_socket()` is retained in `HopLink::_socket`; `fd` names that owned clone through E2E and business polling, never the consumed initial TCP fd | `with_socket_observer` refreshes `SocketCancellation`; a joined status/policy/identity watcher latches cancellation, and its original authority fault wins over induced I/O failure |
| `daemon.rs::dial_standby_link` | The same final-session `HopLink` ownership, including standby health and later promotion | Every attempt registers its own owned, replaceable cancellation registry before dialing; `StandbyManager::close` latches cancellation and joins, including a stop between redirect sockets. The registry is retired before publication; a stopped attempt cannot publish or count as a protocol rejection |
| `linux_daemon/multi_active.rs::Endpoint::connect_hop` | Outbound `Hop::Edge` obtains the final session socket and re-registers it before E2E/readiness use; inbound Core keeps its accepted socket | One immutable client is shared, but its observer resolves the exact registered attempt by worker `ThreadId`, never a global latest socket. `Cohort::register` replaces owned clones under the attempt lock and rejects a cancelled cohort/lost lane; sibling lanes remain independent |
| `linux_daemon/private_dns_replica.rs::run` | `hop.transport_socket()` supplies the retained socket/fd for E2E, DNS confirmation, business and deadline guards | The observer refreshes the owned cancellation registry for each redirect. A joined scoped `Gate::handshake` watcher checks **both** source generations, pinned status sequence, signed policy and DNS pin; local denial cannot turn into primary-to-backup path loss |
| `mesh_probe.rs::dial_for` (business/routed and directory profiles) | `session.transport_socket()` becomes `Adjacency.socket` before probe/LSA/revocation exchange, directory sync or downstream route polling | The observer refreshes `SocketCancellation` while scoped `with_live_dial` monitors status, policy and local/remote identity/scoped-revocation mailboxes. A local authority failure wins over transport shutdown and never permits route fallback |

`mesh_route.rs`, `mesh_packet.rs`, mesh relay/probe submodules and CLI
`mesh_runtime.rs` delegate outbound transport ownership to `dial_for`; none has
an independent split-dial capture left. Their pre-handshake `try_clone` sites in
`accept_for`, `accept_directory_member` and `accept_routed_business` are
**server-side accepted connections**: HTTP redirects are client-only, and those
server APIs never switch the accepted socket. Likewise daemon ingress retains
its accepted socket, not a redirectable client socket.

CLI `node.rs::connect_backend` uses the high-level `LinkClient::connect` and
retains only the resulting session; it has no independent raw fd, poller or
external cancellation registry to migrate. Direct mode uses the same final
session/observer APIs, with no TLS, WebSocket or redirect interpretation.

Admission credit ownership and pre-authentication fallback classification are
unchanged. Only the initial raw TCP dial may advance a configured primary to a
backup; a redirect dial fails inside the handshake and cannot enter that
classifier. Cancellation registries retain owned `TcpStream`s, not borrowed raw
fd numbers. Synchronous owners clear their registration after joining the
handshake watcher; final poll/guard owners keep the final session clone alive.
A cancelled registration cannot be resurrected by a later observer callback.
Pending DNS/TCP dial work has no connected socket to shut down and is bounded
by the existing original absolute transport deadline; no prompt cancellation
claim is made for libc DNS itself.

No transport/wire algorithm, endpoint classification, node-v3 URL schema or
explicit WS CLI switch is changed by this migration. Production CDN routing and
the independent >=500 Mbps performance/release gate remain outside this audit.

## Regression evidence

Unit coverage: URL components, defaults/IPv6, relative paths and query-only
references, authority-only path inheritance, malformed inputs, userinfo,
fragments, downgrades, origin override clearing, canonical loops/hop limits and
expired resolution. Real OpenSSL integration coverage uses loopback TCP,
independent first/second certificates, SNI callbacks, Host assertions, trusted
CA/wrong-second-hostname rejection, fresh socket/nonces, all four statuses,
invalid/missing/duplicate Location, unsupported 3xx, explicit WS and verified
WS-to-WSS upgrade. A full redirected WSS -> PQ hop -> E2E confirmation test
transfers an exact multi-frame business payload once; redirectors receive no
inner or business bytes.

Production-caller evidence is in the existing explicitly dispatched
`transport-boundary.yml` workflow. Run
[46454381762](https://github.com/Lanlan13-14/Boreas/actions/runs/46454381762)
on commit `666767c78a8f59757f7d0fcfec62b8327c71e68d` passed workspace/default
and backend all-target clippy, all unit/integration tests, the three new real
MeshProbe redirect cases, and the two real standby cases. Privileged namespace
steps passed ordinary Direct/CDN data, redirected single-lane daemon data,
redirected two-lane multi-active loss/replacement with surviving business,
and private-DNS redirected UDP/TCP plus pin-withdrawal interruption during the
second real ClientHello (no backup selection). These fixtures use actual signed
PKI, PQ hop and E2E authorization; the Python fixture is only a TLS redirect
front door/byte bridge, not a substitute for those protocols.

The existing `ws-redirect.yml` security run
[46451612314](https://github.com/Lanlan13-14/Boreas/actions/runs/46451612314)
on `63f066f83b6a72fd87827ca6c048d0334a1ceb26` passed its 12 real TLS/WS
security integrations and default/backend runtime suites. This is protocol,
owned-socket cancellation and namespace integrity evidence, **not** passage of
the separate >=500 Mbps production performance gate.

Local Boreas compilation/execution is intentionally prohibited for this work;
Rust tests, clippy and formatting run only in GitHub Actions. No dependency or
Cargo.lock change is needed. This is not a claim of production CDN availability
or completion of later milestones.
