#!/usr/bin/env bash
# Single-variable poll change vs the exact fairness-only source parent.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true ]] || { echo 'CI only' >&2; exit 2; }
ROOT="$PWD"
BEFORE=fbfb4c8de979308ec7223b51c1836d1ea459ae87
git worktree add /tmp/a1-poll-before "$BEFORE"
CARGO_TARGET_DIR="$ROOT/target-a1-poll-before" cargo build --manifest-path /tmp/a1-poll-before/Cargo.toml --locked --release -p boreas-cli --features openssl-inner-tls
cp target-a1-poll-before/release/boreas evidence/boreas-poll-before
printf '%s\n' "$BEFORE" > evidence/poll-before-sha.txt
chmod +x tools/release/pre10_strace_exec.sh
for variant in poll-before candidate; do
  for transport in direct cdn-wss; do
    out="$ROOT/evidence/syscalls/$variant/$transport"
    mkdir -p "$out"
    sudo --preserve-env=BOREAS_OPENSSL_BIN,OPENSSL_CONF env \
      BOREAS_PROFILE_OUT="$out" BOREAS_PROFILE_BINARY="$ROOT/evidence/boreas-$variant" \
      BOREAS_NETNS_TRANSPORT="$transport" BOREAS_NETNS_TCPV4_GSO=0 \
      BOREAS_NETNS_EDGE_LIFETIME_SECONDS=33 BOREAS_DIAGNOSTIC_TIMING=1 BOREAS_PERF_BYTES=16777216 \
      bash tools/release/netns_daemon_smoke.sh "$ROOT/tools/release/pre10_strace_exec.sh" 2>&1 | tee "$out/fixture.log"
  done
done
