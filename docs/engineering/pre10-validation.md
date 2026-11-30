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

## Measured baseline loss (not a repaired candidate)

[Raw diagnostic run](https://github.com/Lanlan13-14/Boreas/actions/runs/46440098909), exact source `161c12d2a5590581c965ccb411460f144323d477` (see artifact `candidate-sha.txt` for the authoritative full SHA), 72 six-second full-duplex windows on netns with netem 35 ms. No queue capacities were changed. Compact window records are in [pre10-baseline-windows.json](pre10-baseline-windows.json).

Every window with inner retransmits also recorded local TUN TX drops. All 72 windows recorded zero TCP input checksum errors, and daemon TUN read/write errors were zero. For example Direct/GSO-off round 3, Core→Edge near-MTU single flow recorded 202 inner retransmits and 202 local `btun0.tx_dropped`, with zero outer qdisc drops and zero TCP timeout increments. The known Linux TUN `ptr_ring_produce()` full path frees the outbound skb and increments TX drops even though userspace never had an opportunity to read it. A successful host-injection write therefore does not measure this opposite-direction loss.

The full-duplex stress also provoked TX drops with GSO on. It is therefore incorrect to claim GSO-on universally fixes the loss. The observed failure is local host→TUN-read queue overflow; scheduling/burst pacing interventions still require controlled A/B validation. General network head-of-line RTOs remain a separate possible condition, not the demonstrated cause of these windows. These delayed stress throughput figures are not the no-delay >=500 Mbps merge gate.

## Completed baseline performance and syscall measurements

The strict gate [baseline run](https://github.com/Lanlan13-14/Boreas/actions/runs/46448324557) passed all 16 independent cells at production source `489e040` (before the pending A1 fairness fix), AMD EPYC 9V74 80-Core Processor, four logical CPUs on the shared runner. Three interleaved GSO off/on repetitions, full duplex, no netem, single/four flows, payload verification. Independent median ranges: Direct 1138–1266 Mbps, isolated nginx CDN-facing WSS 690–806 Mbps. These are baseline measurements, **not final-candidate performance** and not public-CDN throughput. Machine, binary/source digests and all samples: [pre10-performance-baseline.json](pre10-performance-baseline.json).

[Real-daemon syscall profile](https://github.com/Lanlan13-14/Boreas/actions/runs/46450823667) (instrumented, not a speed gate): Direct endpoints each made about 15.8k `poll` calls, roughly 15% of measured syscall time; isolated WSS about 15.3k, roughly 13%. Keep handshake/deadline/idle and fault waits unless a measured production-state-machine change proves them redundant. Paired `fq` pacing reduced many drops but did not eliminate the loss or identify a universal fix; do not install it as a disguised queue workaround.

All locally executable release-tool tests currently pass: 131 tests, one documented platform-specific skip. Feature-gated Rust tests and true kernel TUN tests are run on Actions, not on this Android host.

## Minimal repair, regression and negative experiments

The daemon's buffered-inbound branch previously checked TUN readiness only when a prefetched frame was **incomplete**. Thirty-two already-complete inbound steps could therefore bypass an already-ready host ring. Yield between complete packet/crypto operations after eight completed inbound packets when the TUN is ready and output is not blocked. Do not grow the ring, queue bytes, or ignore output backpressure. [True kernel regression](https://github.com/Lanlan13-14/Boreas/actions/runs/46455358607): default `txqueuelen=500`, identical burst arrivals, old predicate causes **33 TX drops**, new predicate **0**; an automated old-predicate negative control must fail.

Queued transport progress is already nonblocking. Remove its redundant pre-step zero-time readiness poll, keep a bounded first progress attempt, retain additional-step fairness and the no-progress combined idle wait. In the **separate-target-directory** paired [run 46460964598](https://github.com/Lanlan13-14/Boreas/actions/runs/46460964598), total endpoint poll calls were Direct **29482→18232** (-38.2%) and isolated WSS **26082→19901** (-23.7%). This is a syscall count result, not an uninstrumented speed claim.

An early fairness-only stress run did not show improvement; its shared-target build order makes the exact component identity unsuitable for a final A/B claim. Preserve that negative observation, but supersede its numeric comparison with [isolated-build run 46460964598](https://github.com/Lanlan13-14/Boreas/actions/runs/46460964598): in 48 matched delayed full-duplex windows, baseline **25516 inner retransmits / 69442 TUN TX drops**, candidate **15478 / 46289**. The [fixed offered-load run 46460964684](https://github.com/Lanlan13-14/Boreas/actions/runs/46460964684), four mode/GSO fixtures per load, recorded zero retransmits/drops on both versions at 100 Mbps per direction; at 200 Mbps baseline 10119/13636 versus candidate 6607/12131, at 400 Mbps 32030/60180 versus 24385/47271. These are workload-specific, finite improvements, not zero retransmissions at arbitrary load. The deterministic regression proves the scheduling bug, not an infinite-rate service guarantee. All new A/B and poll builds use disjoint target directories to prevent cross-worktree dependency fingerprint reuse.

Separately fix a confirmed mesh defect: an inbound authenticated datagram was silently discarded on TUN `EAGAIN`. Retain and retry the same packet after writability, recheck live authorization each attempt, keep the original deadline, and fail closed on a short packet write. This branch does not claim that defect caused the ordinary daemon benchmark.

## Correctness invariants

Keep hop/E2E PQ authentication, authorization, replay protection, nonce reservation, update, short-write continuation and authenticated close fail-closed. Do not repair arbitrary inbound transport checksums, enlarge default queues, swallow TUN writes, remove a crypto layer or enable experimental jumbo/GRO/LTO globally.

## Merge/release procedure

1. Finish A1 root-cause evidence and minimal fix/regression; integrate WS redirect, explicit CDN transport boundary and independently committed crypto optimizations.
2. Verify exact PR head on all applicable mandatory checks, without bypassing failures/skips/conflicts.
3. Merge main, delete merged branches, publish pre10 from the merged commit using the existing verified release pipeline; verify asset digests and presence of A1/A2.
4. Start B on a new branch based on merged main. Merge/delete/release pre11 only after B acceptance.

## Rollback

Retain pre9 assets and a verified configuration/material/state backup. Roll back only to a build compatible with the persisted identity/policy/status high-watermarks; never delete durable state or lower the authorization floor to make a rollback work.
