# Node v3 release acceptance

## Hard gates

Every final candidate must pass the `B / Node v3 runtime` workflow on its exact source SHA. No prior green revision substitutes for it. The workflow runs real non-root OS processes, real network namespaces and persistent kernel TUN devices, not an in-process transport mock.

- Three Core nodes and one listening-free thin Edge. The Edge starts with its own identity and the configured bootstrap locator, not a prepopulated remote identity directory.
- Authenticated self-bootstrap, pinned roots, durable signed-object ingestion, current status and signed service endpoints precede business admission.
- Single TUN dispatch to each Core plus reverse Core-to-NAT-Edge circuits.
- Direct TCP carries the proprietary PQ hop protocol; it has no outer TLS. Only explicitly signed CDN WSS ingress selects outer TLS/WebSocket. Core-to-Core hops remain Direct.
- Direct and isolated CDN-facing WSS each measure three Core destinations, both directions, three 5-second receiver-side iperf3 samples. **Every direction's median must be at least 500 Mbps.** CPU and individual samples are printed. Cold establishment/recovery probes are separate from steady-state throughput.
- The node continues past the initial short status/LSA/endpoint/attachment lifetimes; offline root delegations remain valid for the complete test. Losing the original Core must produce a usable new attachment and reverse NAT circuit.
- A separate real static build runs the thin Edge as a verified, sealed release under the supervisor, then checks bounded authenticated readiness, invalid dual signatures, a correctly signed failing candidate, automatic retained-release restart, and a newer correctly signed release.

## Signed lease renewal

A renewable AttachmentLease sequence is still a strictly increasing node-global anti-replay counter. The critical `ATTACHMENT_CIRCUIT_EPOCH_EXTENSION` binds a stable circuit epoch and start time inside the **same exact dual-signed TBS**. Only healthy uninterrupted renewal to the same Core/identity/grant preserves this circuit epoch. Restart, expiration, target change or failed recovery consumes a fresh epoch. Legacy leases without this extension retain the original sequence-as-epoch behavior.

Every continued circuit still requires the current fresh status, current valid dual-signed lease, current identities/membership, and the original selected route. The extension does not authorize forwarding on an expired original or across a new attachment. Receive lanes and route permits share this stable binding; changed target/path/identity or actual circuit epoch invalidates them.

## Evidence boundaries

The isolated CDN fixture uses a real TLS-terminating reverse proxy with independently verified source TLS and records actual WebSocket 101 upgrades. It is **not a public CDN measurement**. Public CDN behavior and deployment-specific routing remain separately unverified unless an explicit external evidence run is attached.

Do not describe the release as accepted until all final-SHA jobs, full feature regressions, deployment checks, and both performance matrices are green. Never waive the independent registry/range-based security audit because a reduced library configuration disables a subsystem.
