# Changelog

## Unreleased: Next P1

**Upgrade Cores before Edges.** A new Edge advertises a larger window that older Cores refuse; older Edges keep working with a new Core.

### Behavior changes

* `[business]` is on by default. With no port lists, all non-fragmented IPv4 traffic between overlay members is allowed; list ports to restrict it, or set `enabled = false`.
* Edges other than the one named in the Core document must be admitted with `boreas config admit-edge`. A running Core picks the record up without a restart.
* `issue-dynamic-edge` writes a minimal document with a bundled `bvc1:` credential; `--full-materials` keeps the old form and `minimize-edge` converts existing files. Without `--udp-port` no port restriction is written.
* `provision-core --static` generates a static-only Core and matching static Edge; the default remains dynamic. `issue-dynamic-edge` still requires a dynamic Core; `boreas config issue-static-edge` adds further static Edges to a static Core, atomically reserving address+device in the Core state's reservation store (the Core TOML keeps its single named reservation) and writing the admission record to install with `admit-edge`.
* A Core waits for Edges without a limit instead of exiting after 60 seconds, and keeps running while its status snapshot is expired, refusing Edges until it is renewed.
* Edges request 24 h attachments instead of 300 s, still capped by every signed window behind them. Revocation remains checked live by the Core.

### Added

* One Core serves many Edges at once over a single TUN, including Edge-to-Edge traffic, and keeps running when sessions end. Its data plane uses several threads.
* `boreas config renew-status` signs the Core's next status snapshot; a running Core takes it over without a restart and asks for it six hours ahead.
* `provision-core --advertise` signs the `direct://` or `wss://` address Edges really connect to, and `--validity-hours` extends the 24 h default lifetime of the material. TLS certificates follow it, also in `issue-dynamic-edge`.
* An Edge logs every lost connection and failed attempt with its error and the time of the next one.
* `issue-dynamic-edge --static-address` issues static Edges. Any number can be online next to dynamic ones, and each keeps its address across reconnects. On a static Core, `issue-static-edge` is the matching entry point.
* A Core stops cleanly on SIGTERM and SIGINT, and reports refused connections on stderr by error code.
* Edges re-authenticate automatically after expiry, connection loss or a Core restart. Refused attachments stay terminal.
* Without a `RouteGrant`, the overlay route comes from the root-signed network policy; other prefixes still need a grant.

### Fixed

* The status snapshot of a provisioned Core expired after 30 minutes and could not be renewed. An expired, an invalid and an absent snapshot are now reported as different errors.
* An Edge exited when a CDN or a restarted Core cut its connection, answered with a 5xx status, or could not be resolved or reached.
* An Edge whose clock was slightly behind the Core, as after a reboot, refused its attachment and exited. Up to 60 seconds are tolerated now, and beyond that it retries.
* Release builds found no CA certificates and refused every WSS server without `SSL_CERT_FILE`. They also looked for `openssl.cnf` in a directory of the build machine.
* A Core could not start a second time on its own state.
* Every session ended after 300 seconds and the Edge process exited.
* An Edge renewed its lease only once per session, and lease confirmation failed once an epoch reached 24.
* A static Edge could connect only once.
* A device that died while attaching, or lost its state, could be refused forever as a replay.

### Performance

* TCP through one tunnel: 1.3 to about 1300-1500 Mbit/s on a local link, 0.4 to about 129 Mbit/s at 50 ms RTT. See `docs/engineering/next-p1-status.zh-CN.md` for method and limits.

## v0.1.0-pre.16 (candidate; not released until merged)

### Optional CDN static fallback

* Add an explicitly opt-in immutable HTML fallback on Core CDN-WSS listeners only: `daemon serve --wss-fallback`, `BOREAS_WSS_FALLBACK=1`, or v3 `[[listen]].wss-fallback = true` for a CDN Business listener. Reuse the existing outer TLS certificate/listener; no Nginx, dynamic file path, external resource, backend API or HTTP reverse proxy is introduced. Default behavior remains unchanged and Direct/Edge/non-Business configurations fail closed.
* Preserve valid RFC6455 upgrades ahead of ordinary HTTP routing, preserve bytes coalesced after the HTTP head for the original WebSocket state machine, and replace per-byte TLS HTTP reads with bounded chunked reads. Normal fallback responses never create an authenticated session or terminate the listener.
* Serve a source-generated immutable identity response and matching HEAD response, with no per-request disk read, response allocation or compression. Deliberately implement only GET/HEAD, bounded identity negotiation, CSP, nosniff, no framing and close-delimited one-request connections; no partial conditional-request/compression stack or test-only public HTTP bypass.
* Add real-TLS malformed/oversized/slow-header probes, a real authenticated WSS-after-page regression, and full daemon/netns fallback-plus-TUN verification. These tests do not measure static-response RPS, hostile-flood capacity, or public-CDN/WAN performance. Passing evidence belongs to the exact verified commit; this entry alone is not a test result.

## v0.1.0-pre.11 (candidate; not released until merged)

### Unified node lifecycle

* Add the Linux `node run` owner with one real persistent TUN, bounded per-destination authenticated E2E workers, independent control/recovery work, complete cancellation and current-epoch packet fencing. Core nodes can be both endpoints and blind relays; thin Edges have no inbound listener or configured peer map.
* Bootstrap from untrusted locators using pinned roots, signed Core membership, scoped signed service endpoints, durable original-object ingestion and current status. Signed directory synchronization distributes identities, topology, attachments and withdrawals without turning a URL into authority.
* Keep Root/IdentityAuthority private keys offline. Online CoreOperational and the single StatusSigner have separate scoped durable journals, crash-safe high-watermarks and fail-closed replay/fork handling. Signed status, endpoints, LSA and two-party Edge attachments renew at runtime.
* Maintain Edge-initiated NAT receive lanes and migrate via a new authenticated circuit/attachment epoch after Core loss. Retain independent recovery when business routes are absent; recovery cannot grant data-plane authority.

### Deployment and verification

* Add strict v3 configuration, explicit legacy migration with backup, and same-UID `node state` queries reporting actual owner/TUN/circuit facts. Reuse dual-signed release admission, sealed execution, private durable state and bounded real-node readiness instead of an unsigned deployment path.
* Coalesce packet wakeups, retain complete epoch-bound datagrams on bounded backpressure, and drive blind relays incrementally without allocating watchdog threads for every data fragment. Authorization, framing, ciphertext offsets and cancellation remain enforced.
* The candidate acceptance workflow exercises real non-root processes in isolated Linux network namespaces, Direct and TLS-terminating CDN-facing WSS, automatic routing, renewal, Core loss, static sealed-node readiness and signed rollback. Every measured mode/Core/direction requires the median of three single-flow receive samples to reach 500 decimal Mbps. A test definition is not a claim that a pending run passed.
* Isolated proxy evidence is not public-CDN or independent-machine evidence. See `docs/deployment/NODE_V3.md` for material boundaries, explicit transport selection and operational prerequisites.

## v0.1.0-pre.10

### Transport and correctness

* Default to explicit Direct TCP without outer TLS. CDN origin ingress and CDN-facing WSS egress are classified explicitly as endpoints; mesh probes, signed-topology synchronization and routed business use the same boundary. Hop and E2E continue using the existing authenticated TLS-less PQ-WG protocol.
* Follow only handshake-time HTTP 301/302/307/308 WS redirects with bounded hops/loop detection, relative and absolute Location handling, new TCP/SNI/certificate/Host identities, and no WSS downgrade or business replay. Production readiness and live cancellation follow the final owned socket, not an earlier descriptor.
* Do not discard an authenticated mesh packet when the TUN write returns EAGAIN. Retain the exact packet, recheck live authority before each retry, wait for writability under the original deadline, and reject short packet writes.
* Drain the host TUN fairly even when inbound plaintext frames are already complete. The real default-ring regression records old-predicate 33 drops versus repaired-predicate zero without changing `txqueuelen`. Delayed overload stress still has residual loss; do not interpret this local fix as a zero-retransmission guarantee. Detailed positive and negative experiments are retained in `docs/engineering/pre10-validation.md`.

### Steady-state implementation

* Reuse independent AES-256-GCM contexts per stream direction, including authenticated update records, retaining nonce reservation, short-write ciphertext continuation and bad-tag failure semantics.
* Fetch WS masking entropy in dedicated thread-local batches, invalidate after fork, fail closed on entropy failure, and leave unrelated random callers unbuffered.
* Attempt one already-nonblocking queued inbound progress step without a duplicate readiness poll; preserve bounded fairness and idle/deadline waits. Paired syscall profiles show fewer polls, not a claimed speedup. Jumbo MTU, receiver GRO and toolchain experiments remain research, not defaults.

### Validation and compatibility

* Require every independent full-duplex Direct / isolated CDN-WSS × GSO-off/on × single/four-flow × direction median to meet 500 decimal Mbps in three interleaved repetitions. Missing evidence and skipped jobs fail the merge gate.
* Protocol BWG3 is unchanged. CLI/deployment transport `wss` is intentionally rejected as ambiguous; existing CDN deployments must explicitly change it to `cdn-wss`. Direct deployments remove irrelevant TLS name/Host overrides.
* Isolated WSS fixtures are not a public CDN or independent-machine result. Public two-machine and multi-Core deployment validation remain separately identified in the validation report.

## v0.1.0-pre.9

Previous prerelease baseline. See the tagged source and release assets; this changelog does not retroactively invent measurements.
