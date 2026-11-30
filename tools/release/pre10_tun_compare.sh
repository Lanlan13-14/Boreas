#!/usr/bin/env bash
# CI-only paired delayed loss diagnostic; neither queues nor buffers are tuned.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true ]] || { echo 'CI only' >&2; exit 2; }
ROOT="$PWD"
for repetition in 1 2; do
  if [[ "$repetition" == 1 ]]; then order='baseline candidate'; else order='candidate baseline'; fi
  for variant in $order; do
    for transport in direct cdn-wss; do
      for gso in 0 1; do
        out="$ROOT/evidence/$variant/${repetition}-${transport}-gso${gso}"
        mkdir -p "$out"
        sudo --preserve-env=BOREAS_OPENSSL_BIN,OPENSSL_CONF env \
          BOREAS_RETRANSMIT_EVIDENCE="$out" \
          BOREAS_NETNS_HOOK="$ROOT/tools/release/netns_retransmit_hook.sh" BOREAS_NETNS_HOOK_VERSION=1 \
          BOREAS_NETNS_EDGE_LIFETIME_SECONDS=45 BOREAS_DIAGNOSTIC_TIMING=1 \
          BOREAS_NETNS_TRANSPORT="$transport" BOREAS_NETNS_TCPV4_GSO="$gso" \
          BOREAS_NETEM_RTT_MS=35 BOREAS_MAX_PING_MS=200 BOREAS_PERF_BYTES=16777216 \
          bash tools/release/netns_daemon_smoke.sh "$ROOT/evidence/boreas-$variant" 2>&1 | tee "$out/fixture.log"
      done
    done
  done
done
