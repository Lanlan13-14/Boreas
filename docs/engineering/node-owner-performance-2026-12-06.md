# Node owner performance: backpressure and readiness (2026-12-06)

## Scope and reproducibility

[KNOWN] Branch: `perf/dataplane-startup-20261206`; original baseline `c4cac6bfc9ce4d09632801e6209a2dd7f579904b`. No main merge, no local compilation and no external host access. All Rust/native compilation and device tests ran in GitHub Actions. Commits use `Lanlan13-14 <174582049+Lanlan13-14@users.noreply.github.com>`.

[KNOWN] Two independently tested changes:

1. `b0be4ab`: `RuntimeOwner::tick` no longer counts retrying a full worker channel as progress. `wait` stops requesting TUN `POLLIN` while a whole outbound datagram is retained; reverse `POLLOUT` and the owner eventfd remain enabled. `f362343` repairs the verification workflow's handling of inherited formatting, without disabling Clippy warnings. Independently accepted [run 47593872570](https://github.com/Lanlan13-14/Boreas/actions/runs/47593872570).
2. `3865492daf4c31d691f9256f9b20ca4b1270f933`: the actual CLI and `NodeOwner::run_until` replace unconditional 1 ms timed parking after no-progress turns with descriptor readiness. Control submissions and completed circuit announcements notify the same owner eventfd immediately after successful queue publication. Independently accepted [run 47595438391](https://github.com/Lanlan13-14/Boreas/actions/runs/47595438391).

[KNOWN] Production changes are confined to `node_runtime/{owner,node,dispatch}.rs` and the final idle wait in `boreas-cli/src/node_v3.rs`. Tests and tools add real-descriptor regressions, a negative control, paired CPU measurement, and an opt-in actual-node screen. Existing production diagnostics remain unchanged; no per-packet logging, buffer/queue enlargement, crypto changes or congestion-control changes were added.

## Root causes and quantitative reasoning

[KNOWN] In the old owner, a full `sync_channel` leaves one retained datagram. Every retry set `advanced=true` before attempting `try_send`. The caller therefore never parked, repeatedly validating and rejecting the same packet. Merely clearing that boolean would be insufficient: the TUN could remain readable even though the owner cannot consume another packet, making `poll` immediately return again.

[COMPUTED] With no useful progress, the old loop consumes approximately one running CPU second per wall second. The unchanged 10 ms bounded wait limits an otherwise silent blocked owner to approximately 100 timeout wakeups/second, while actual channel capacity, incoming packets and control publication wake it sooner. Real-descriptor measurements below confirm the reduction, rather than estimating useful throughput from loop count.

[KNOWN] After fixing the spin, the actual CLI still used `park_timeout(1 ms)` rather than its existing readiness seam. A newly arriving TUN packet or worker output could not interrupt that timer. The owner also performs bounded channel dispatch, worker reaping and generation checks on each such wake.

[COMPUTED] An independently arriving packet under a 1 ms timer can incur up to roughly 1 ms scheduling delay per idle handoff (about 0.5 ms average only under a uniform arrival-phase assumption). Readiness removes this artificial timer wait, not TCP handshake RTT or kernel congestion-control slow start. A 1 Gbit/s path at 68 ms RTT has BDP `1e9 * .068 / 8 = 8,500,000 bytes`; this change does not manufacture that congestion/receive window. No arbitrary initial cwnd, unbounded queue or application retransmission is introduced.

## Test results

[KNOWN] Final implementation run **47595438391: success**, including default workspace tests, backend-enabled crypto/PKI/tunnel/CLI regressions, strict Clippy after the repository's established formatting normalization, old-code negative control, real TUN backpressure and reverse-progress/retirement checks, paired actual-node screen, and real nonroot three-Core/thin-Edge Direct plus isolated CDN-WSS throughput/renewal/failure-migration acceptance.

[KNOWN] At the exact same implementation SHA, Linux real TUN [47595438370](https://github.com/Lanlan13-14/Boreas/actions/runs/47595438370) and dependency security [47595438369](https://github.com/Lanlan13-14/Boreas/actions/runs/47595438369) also succeeded. No unrelated long-running workflow was triggered, so none needed cancellation. Publishing, cross-platform packaging, full release promotion and unrelated device matrices were not dispatched.

[KNOWN] Initial run 47593347068 failed strict lint on existing compact formatting in `runtime_publisher/journal.rs`; its Rust test suites passed. The workflow now follows existing CI behavior (`cargo fmt --all` before strict Clippy), preserving the full formatter diff as evidence instead of suppressing a warning or rewriting unrelated source in this branch. Both subsequent implementation runs succeeded. The performance fix did not fail twice.

### Blocked-owner negative control and CPU

[KNOWN] The original baseline is rebuilt with the identical test module only; the unchanged assertion fails on old code and passes on the candidate. A real TUN remains readable, the worker channel is full, and the retained packet stays byte-identical. Reverse packets still deliver, opening one channel slot wakes the owner, FIFO order is verified, and retirement discards the old pending packet.

[COMPUTED] Three alternating 300 ms release-profile samples in final run: baseline approximately **978k–982k ticks**, candidate **30 ticks**. Median thread CPU `0.299982 s -> 0.001140 s`, **99.62% reduction**. The independently accepted first run measured **99.87%**. These are blocked-owner results, not whole-system or Go-comparison percentages.

### Same-runner actual node screen

[KNOWN] Baseline for this second independent change is accepted `f362343e48d374db419db0be1fa0e3c593f3a390`, not an old release. Same test fixture, two alternating orders (baseline/candidate, then candidate/baseline), four nonroot production nodes, single TCP stream, 4 s transfer, no omitted startup interval. The first receiver reporting interval is approximately 1.000–1.003 s. Circuits are already established: this is application first-interval delivery, **not cold authenticated-handshake latency**. High-RTT profile uses 34 ms `netem` egress delay per endpoint; it is an emulated path, not an Internet/CDN observation. Defaults, including queue limits and kernel congestion control, remain unchanged.

| Profile / direction | Receiver Mbps baseline -> candidate | First receiver interval Mbps baseline -> candidate | Four-node CPU s/GiB baseline -> candidate |
|---|---:|---:|---:|
| Low RTT / Edge -> Core | 1386.94 -> 2591.87 | 1372.92 -> 2615.67 | 13.35 -> 9.59 |
| Low RTT / Core -> Edge | 1359.27 -> 2604.46 | 1316.82 -> 2637.02 | 13.62 -> 9.51 |
| Emulated 68 ms / Edge -> Core | 86.89 -> 119.30 | 31.96 -> 44.00 | 120.37 -> 67.67 |
| Emulated 68 ms / Core -> Edge | 109.55 -> 145.48 | 36.67 -> 56.06 | 92.10 -> 57.07 |

[COMPUTED] Table cells are medians of two samples, not best-case samples. Low-RTT throughput improves **86.9% / 91.6%**, first interval **90.5% / 100.3%**, CPU s/GiB falls **28.2% / 30.1%**. Aggregate idle CPU for the four nodes over 2 s changes from median **1.325 s to 1.240 s**. Full-load absolute CPU rises because more work is completed; no same-throughput CPU claim is made.

[KNOWN] High-RTT evidence is noisy: baseline Edge -> Core samples are **124.90 and 48.89 Mbps**, candidate **117.49 and 121.11 Mbps**; reverse baseline **150.17 and 68.93**, candidate **134.21 and 156.74**. Candidate does not beat baseline in every pair. The reported high-RTT medians are a short screen, not statistical proof or a universal ramp guarantee. All raw intervals, process CPU deltas and logs are retained in `node-screen.json` and the four `screen-*` directories.

[KNOWN] The separate unchanged throughput gate tests three Core destinations, two directions and three repetitions each, with at least 500 Mbps median required in every cell. [COMPUTED] Final per-cell medians range **1993.84–2566.86 Mbps Direct** and **1555.41–1852.16 Mbps isolated CDN-WSS**. These are final candidate results; different runs are not a paired performance comparison.

## Safety, traffic budget and limits of the conclusion

[KNOWN] Packet validation, per-direction authorization, current route/generation fencing, signed authority and revocation checks, AEAD nonce/counter/key-usage limits, PQ algorithms, TLS verification, channel admission limits and existing I/O deadlines are unchanged. The retained datagram is retried only within its current local route generation; it is not replayed into a replacement circuit. A blocked outbound path continues inbound delivery. The existing 10 ms maximum wait bounds stop/control-liveness rechecks; queued control and handshake completion now wake immediately. No new plaintext cache or cross-session sharing exists.

[COMPUTED] This branch adds **zero production prewarming/probe bytes/day**, so incremental warm-up traffic is `0 <= 250,000,000 bytes/day`, even using decimal MB. It adds no periodic bandwidth probe, warm-up scheduler or persistently resettable allowance. Existing protocol/control/keepalive traffic is not relabeled as prewarming; this is not a measurement of all existing control traffic. CI load-test transfers are isolated namespace test payloads, not deployed daily prewarming.

[KNOWN] No VLESS or other Go implementation was run alongside this branch. Therefore neither "CPU significantly below Go" nor "VLESS-class limit speed" is established. There is also no mathematical hardware maximum, cold-handshake latency distribution, multi-day prewarming implementation, long-duration WAN certification or same-rate CPU comparison in these results. Those targets are not converted into claimed achievements by the unit tests or short screen.

[INFERRED] The defensible result is narrower and concrete: eliminate a reproducible backpressure spin, remove timer-induced handoff latency, improve measured first-interval/short-transfer throughput and CPU cost per delivered GiB in this CI environment, while preserving the tested safety and lifecycle contracts.
