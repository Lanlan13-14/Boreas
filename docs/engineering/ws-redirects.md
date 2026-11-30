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

* `runtime.rs`: all five legacy connection entry points plus new URL entry
  points converge on the guarded redirect loop; direct path remains separate.
* `mesh_probe.rs`: initial `connect_tcp` plus `connect_preconnected_until`
  automatically follows redirects under its existing absolute budget. Its
  `Adjacency.socket` must be obtained **after** the handshake from
  `session.transport_socket()`, not from the preconnected TCP clone.
* `mesh_route.rs`, `mesh_packet.rs` and mesh probe submodules delegate their
  transport to the above LinkClient seam; no mesh wire/config edits are needed.
* **Socket-handle migration is an integration requirement:** `mesh_probe.rs`
  around its outbound `let socket = tcp.try_clone()`, CLI `daemon.rs` around
  `let fd = tcp.as_raw_fd()`, `private_dns_replica.rs` around its pre-handshake
  clone, and multi-active/standby cancellation registries capture the initial
  connection. Redirects create a different socket. After successful handshake
  use `session.transport_socket()` for polling/guards/fd and refresh cancellation
  registrations. Cancellation during the redirect handshake additionally uses
  `LinkClient::with_socket_observer`, called before TLS for the initial and every
  redirected socket. Install/replace an owned clone and reject already-cancelled
  attempts in this nonblocking callback; a pre-dial clone alone cannot cancel a
  later redirected socket. These mesh/CLI files are integration-owned
  and intentionally not edited in the A2 worktree. Do not claim redirected mesh
  event-loop readiness or prompt external cancellation until migrated.
* CLI `node.rs`, `daemon.rs` (including Linux daemon multi-active/private DNS),
  `mesh_probe.rs` and `mesh_runtime.rs` build ClientTarget / LinkClient and inherit
  WSS redirect support. They do not yet expose a node-v3 URL configuration field
  or an explicit WS CLI switch. Those deployment/schema concerns stay with the
  transport/primary integration slice; this change does not silently reinterpret
  existing CLI endpoint strings as URLs or change direct/CDN policy.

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

Local Boreas compilation/execution is intentionally prohibited for this work;
run Rust tests and clippy only in GitHub Actions. Commands in the existing
`ci.yml` and `rust-tls.yml` cover these additions without new dependencies or a
Cargo.lock change. This is loopback protocol/security evidence, not a claim of
production CDN availability or completion of later milestones.
