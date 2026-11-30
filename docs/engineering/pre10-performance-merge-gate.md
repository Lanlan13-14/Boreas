# Pre10 strict performance merge gate

Required check: **Pre10 performance merge gate** (`pre10-perfgate.yml`).
Repository branch protection must require this check; a workflow cannot grant
itself branch-protection authority. No PR, merge or release is performed here.

## Acceptance contract

* Direct PQ-WG and **isolated CDN-facing WSS** are independent profiles. WSS
  traverses a real nginx TLS-terminating WebSocket reverse proxy at
  `192.0.2.3:8443`, re-encrypting to the verified origin at `192.0.2.1:8443`.
  There is no public CDN, WAN, Internet route, or physical-link claim.
* Per transport: GSO **off, on, off, on, off, on**, exactly three repetitions
  per setting, no retries/sample deletion. Every setting measures both
  directions simultaneously; application single-flow and four-flow rounds are
  separate. These are application sockets, not four TLS circuits.
* Each round continuously offers 64 KiB application writes for eight seconds
  after all streams finish verified warmup. Count only measured bytes. Goodput
  denominator: actual sender business start through receiver final EOF,
  including drain. Both sides share the same kernel monotonic clock. Digest
  exchange, key provisioning and daemon startup are excluded. Actual duplex
  overlap must be at least 7.5 seconds. The probe is an additive duration-based
  adapter using `netns_overlay_perf.py` payload and integrity/control helpers;
  existing diagnostic modes and denominators are unchanged.
* All **16 independent cells** (2 transports × 2 GSO × 2 flow counts × 2
  directions) must have median **>= 500 decimal Mbps**. No sum of directions,
  cross-flow averaging, best trial, relative-only test or CPU-model waiver.
  A 600 Mbps result on EPYC 7003 can pass; 499.999 Mbps cannot. 1000 Mbps is
  neither required nor a promised performance level.
* A 128-byte syscall stress test, a 35 ms delayed probe, first-second delivery
  count, and the legacy short connectivity probe cannot satisfy this gate.
  The legacy smoke's separate 0.001 Mbps connectivity bound does not feed this
  gate and does not weaken its hard-coded 500 Mbps floor.
* No queue, buffer, congestion-control, crypto, packet-path or authorization
  setting is tuned. GSO is the sole production performance switch varied.
  Ambient smoke/netem/rootfs/test overrides are rejected.

## Provenance and fail-closed behavior

The CI builds **once** for this exact candidate SHA, with `cargo --locked`,
`openssl-inner-tls`, repository Rust bindings/lockfile, and static native
OpenSSL. Its source commit/archive digest and reduced options are read from
`tools/dependencies/openssl-review.json`; no duplicate hard-coded native pin
is introduced. The canonical `fetch-openssl.sh` and
`verify-openssl-build.sh` run before the binary is built. This remains the
reviewed **4.1.1-dev snapshot**, not an assertion that 4.1.1 is released or an
independent CVE waiver. Build/runtime verifier files have recorded digests;
`readelf` rejects accidental shared libssl/libcrypto linkage.

The former crypto run `46440476958`, source
`4c5243e488445e3d1ef65c4c5e99d3d3c1c227d0`, is **not** accepted as this
candidate's binary: its source differs from the requested `778eb02` baseline
and from any integrated pre10 candidate. Reusing it as an exact-commit merge
result would be false. The focused build avoids rerunning the huge backend
integration suite while retaining the dependency verifier. Existing
`pre10-retransmit.yml` remains an unrelated delay diagnostic.

A missing sample/direction/flow, corrupt or unverified per-flow SHA/count,
SHA mismatch, missing actual conditions, bad CPU scope/PID/executable,
incomplete business window, netem, missing actual 101 upgrade, fixture
failure, skipped/cancelled job or incomplete prerequisite blocks merging.
Nginx's actual version/build configuration is recorded; the proxy uses the
runner's distro TLS, while Boreas uses the reviewed static native pin.

## CPU and actual-condition evidence

`host.json`: CPU models, logical CPUs, affinity, kernel, lscpu, cgroup quota
and accounting, nginx build/version and explicit topology/measurement scope.
Each trial saves before/after `ip -details -statistics link`, routes, `tc -s
qdisc`, `ss -tin`, relevant read-only sysctls and `ethtool -k` state.

Every direction records daemon `/proc/PID/stat` ticks immediately before
business start and after final receive EOF. PID starttime plus executable
device/inode are revalidated, never substituted with wrapper CPU. CPU scope
is process-thread-group aggregate for **the concurrent full-duplex business
window**, not whole-job/startup/idle/lifetime CPU and not an attribution of
CPU uniquely to one direction. Snapshot read spans and boundary slack are
bounded to 100 ms. CPU percentages use one logical CPU = 100%; multi-threaded
processes may exceed 100%. Missing evidence fails closed; there is no
invented CPU utilization budget.

`raw-trials.json` plus worker JSON/logs preserve all observed bytes, per-flow
SHA-256, aggregate commitments, raw CPU ticks and nanosecond timestamps.
`validated-trials.json` adds independently recomputed rates/CPU utilization.
`summary.json` gives all raw rates, min, max, median, Q1, Q3 and IQR, using
`statistics.quantiles(n=4, method="inclusive")`. Failed trials retain logs
and cannot be silently discarded.

**Capacity interpretation:** both real Boreas daemons run on the same runner
and kernel; the WSS proxy additionally shares that machine. Bidirectional
crypto/forwarding and probe processes compete for this CPU and scheduler.
A low result is a real failure of this controlled merge profile, not proof
that a single physical link or a two-host deployment has the same limit.
No cross-direction sum or comparison to nominal veth speed hides this fact.

## Integration and execution

Only new files are added. Neither production Rust nor
`netns_daemon_smoke.sh`, `netns_overlay_perf.py`, nor existing workflows are
modified. Cherry-pick this gate commit after the production pre10 fixes and
run the new workflow on the resulting exact candidate. Workflow push trigger
is isolated to `test/pre10-perfgate`; manual and main-target PR runs are also
supported. No existing primary worktree, PR or release is modified.

The exec-only adapter uses the final **`direct` / `cdn-wss`** transport contract
and forwards existing smoke arguments verbatim except for CDN Edge
`--connect 192.0.2.3:8443`. This is an explicit real isolated proxy endpoint,
not a relabelled origin. The final boundary uses `cdn-wss`; plain `wss` is
never used. If an integrated boundary additionally requires the original
planned flag, set `BOREAS_PERFGATE_CDN_FLAG=--cdn-endpoint`; there is no retry
or fallback. The hook waits for actual connection and checks the proxy/origin
HTTP 101 record. The pre-boundary baseline is not a valid CDN-facing candidate.

Manual dispatch optionally accepts an exact `candidate_sha`. It checks out
that candidate separately, builds its own source and canonical dependencies,
and invokes its own smoke script via `--source-root`. This allows validating
the main engineer's final integrated candidate without cherry-picking any
production commits into this exclusive tool branch. Empty input, push and PR
runs always use their own event SHA, never a moving branch name. Manual
results for a different candidate are not a PR's merge attestation.

CI command (after its focused build):

```sh
sudo --preserve-env=BOREAS_OPENSSL_BIN,OPENSSL_CONF \
  python3 tools/release/pre10_perf_gate.py \
    --source-root /absolute/path/exact-candidate-checkout \
    --binary /absolute/path/boreas \
    --binary-sha256 EXACT_64_HEX_BINARY_SHA \
    --expected-sha EXACT_40_HEX_CHECKOUT_SHA \
    --build-manifest /absolute/path/manifest.json \
    --output /absolute/path/fresh-results
```

Local verification is Python/shell only; it never compiles or executes Boreas:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s tools/release -p test_pre10_perf_gate.py -v
bash -n tools/release/pre10_perf_build.sh tools/release/pre10_perf_hook.sh
shellcheck tools/release/pre10_perf_build.sh tools/release/pre10_perf_hook.sh
```

The test suite includes exact-boundary acceptance, below-floor rejection,
slow-CPU/non-1000 acceptance, median-vs-best-trial and direction-summing
regressions, insufficient/duplicate/nonalternating samples, bad SHA/scope,
missing flow/direction/CPU/conditions, a false CDN label/upgrade, short stress
or artificial-delay rejection, and pure-Python socket integrity tests for
single/multiple flows using existing probe helpers. Synthetic numbers in
these tests are not measured Boreas performance.
