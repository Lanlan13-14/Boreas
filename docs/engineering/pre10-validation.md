# Milestone A — pre10 transport repair and measurement

## Scope and release gate

This PR is Milestone A only. Unified nodes, node.toml v3, distributed attachment leases and automatic directory renewal belong to a fresh Milestone B branch after pre10 is merged/released; B targets pre11.

Work in progress: do not merge or release until all tests and mandatory evidence below have been collected. No speedup or root cause is claimed from a static audit.

## Baseline

- Base main: `778eb02da1d2ce1148b9f0d9814b38ed997d6630`.
- pre9: `99e23b1c53c2d0cdf24b7df6d332cdc775f4f85c`.
- `git diff pre9 origin/main -- crates tools Cargo.toml Cargo.lock` is empty before this PR.
- Repository backup was made before implementation.

## Validation plan / current evidence

- Add opt-in alternating off/on real Linux TUN/netns telemetry. Inner sender retransmits are separate from all-TCP namespace SNMP counters and outer socket TCP_INFO. Never infer outer retransmits by subtracting unrelated totals.
- Capture ordinary TUN checksum bytes without rewriting them, failed writes (including partial/EAGAIN/Interrupted), interface/qdisc drops, TCP timeout/checksum counters and process CPU inside business windows.
- Single and four application flows; small and near-MTU writes; full duplex; three interleaved repetitions for each GSO state and transport.
- WSS over the disposable veth pair is **not a public CDN test**. It is an isolated outer-TLS/WS path for control comparisons only.
- Original public dual-host fixture currently times out during SSH banner exchange. This is not repository permission failure, and public CDN validation remains outstanding rather than silently simulated.
- No local Boreas binary execution or local Rust compilation. Python measurement tooling and shell syntax checks run locally; Rust/real-kernel checks run on Actions.

## Correctness invariants

Keep hop/E2E PQ authentication, authorization, replay protection, nonce reservation, update, short-write continuation and authenticated close fail-closed. Do not repair arbitrary inbound transport checksums, enlarge default queues, swallow TUN writes, remove a crypto layer or enable experimental jumbo/GRO/LTO globally.

## Merge/release procedure

1. Finish A1 root-cause evidence and minimal fix/regression; integrate WS redirect, explicit CDN transport boundary and independently committed crypto optimizations.
2. Verify exact PR head on all applicable mandatory checks, without bypassing failures/skips/conflicts.
3. Merge main, delete merged branches, publish pre10 from the merged commit using the existing verified release pipeline; verify asset digests and presence of A1/A2.
4. Start B on a new branch based on merged main. Merge/delete/release pre11 only after B acceptance.

## Rollback

Retain pre9 assets and a verified configuration/material/state backup. Roll back only to a build compatible with the persisted identity/policy/status high-watermarks; never delete durable state or lower the authorization floor to make a rollback work.
