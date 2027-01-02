#!/usr/bin/env bash
# Fail closed before network namespaces, TUNs, or processes can be created.
echo 'RETIRED: netns_daemon_smoke.sh depends on retired legacy PKI and daemon commands; refusing to run.' >&2
exit 2
# RETIRED (P0-3): this script drives retired legacy v1-v3 PKI/daemon CLI entries
# (see crates/boreas-cli/src/main.rs LEGACY_PKI_RETIRED_SUBCOMMANDS). Kept for
# history; do not wire into CI.
# End-to-end Linux network-namespace verification of the real `boreas` binary:
#   1. Offline PKI provisioning (`boreas pki init-ca` + `issue-node` + `verify-bundle`)
#   2. Two isolated Linux network namespaces (`boreas-core-ns`, `boreas-edge-ns`)
#      connected by a veth pair (`192.0.2.1/24` <-> `192.0.2.2/24`)
#   3. Real `/dev/net/tun` interfaces (`btun0`, `10.20.1.1/32` <-> `10.20.1.2/32`)
#   4. Real `boreas daemon serve` + `boreas daemon connect`: Direct TCP by
#      default, or explicitly classified CDN WSS with BOREAS_NETNS_TRANSPORT=cdn-wss, then
#      authenticated PQ-WG hop and E2E circuits + `PacketPath`
#      (the candidate's PQ-WG protocol is not inner TLS/mTLS).
#   5. Real kernel ICMP latency and an 8 MiB integrity/throughput probe across
#      the overlay + `boreas ctl status` packet counters with `0% packet loss`.
#      These are loopback-veth development measurements, not public-path SLA.
# Opt-in alternative for step 5's TCP probe (ICMP checks stay enabled):
#   BOREAS_NETNS_MULTISTREAM=1 BOREAS_NETEM_RTT_MS=200 BOREAS_MAX_PING_MS=450 \
#   BOREAS_NETEM_RATE_MBIT=100 BOREAS_NETNS_EDGE_LIFETIME_SECONDS=180 \
#     bash tools/release/netns_daemon_smoke.sh /path/to/the/candidate/boreas
# Runs warm 1-stream and then warm 4-stream rounds, full duplex in each round.
# Direct multi-active fixture, using the same signed PKI/TUN setup and binary:
#   BOREAS_NETNS_E2E_ACTIVE_LANES=4 bash tools/release/netns_daemon_smoke.sh /path/to/boreas
# Observes separate established TCP sockets and checks bidirectional byte
# integrity across persistent and fresh application TCP flows. Removes one
# transport and checks continuity, fresh authentication, and no old-flow replay.
# Set BOREAS_MULTISTREAM_BYTES for total measured bytes per direction per round
# (32 MiB by default); BOREAS_PERF_TIMEOUT_SECONDS bounds each worker/round.
set -euo pipefail

BIN="${1:?usage: netns_daemon_smoke.sh <path-to-boreas-binary>}"
BIN="$(realpath "$BIN")"
PERF_SCRIPT="$(realpath "$(dirname "${BASH_SOURCE[0]}")/netns_overlay_perf.py")"
# Transport is explicit on both daemons; credential presence never selects it.
TRANSPORT="${BOREAS_NETNS_TRANSPORT:-direct}"
case "$TRANSPORT" in
  cdn-wss|direct) ;;
  *) echo 'ERROR: BOREAS_NETNS_TRANSPORT must be cdn-wss or direct' >&2; exit 1 ;;
esac
WSS_FALLBACK="${BOREAS_TEST_WSS_FALLBACK:-0}"
case "$WSS_FALLBACK" in
  0) WSS_FALLBACK_ARGS=() ;;
  1) [[ "$TRANSPORT" == cdn-wss ]] || { echo 'ERROR: WSS fallback test requires cdn-wss' >&2; exit 1; }
     WSS_FALLBACK_ARGS=(--wss-fallback) ;;
  *) echo 'ERROR: BOREAS_TEST_WSS_FALLBACK must be 0 or 1' >&2; exit 1 ;;
esac
TUN_MTU="${BOREAS_TUN_MTU:-1360}"
TUN_GSO_ARGS=()
WAN_TUNED="${BOREAS_NETNS_WAN_TUNED:-0}"
case "$WAN_TUNED" in
  0) ;;
  1) ;;
  *) echo 'ERROR: BOREAS_NETNS_WAN_TUNED must be 0 or 1' >&2; exit 1 ;;
esac
case "${BOREAS_NETNS_TCPV4_GSO:-0}" in
  0) ;;
  1) TUN_GSO_ARGS=(--tun-tcpv4-gso) ;;
  *) echo 'ERROR: BOREAS_NETNS_TCPV4_GSO must be 0 or 1' >&2; exit 1 ;;
esac
ACTIVE_LANES="${BOREAS_NETNS_E2E_ACTIVE_LANES:-0}"
ACTIVE_LANE_ARGS=()
case "$ACTIVE_LANES" in
  0) ;;
  2|3|4) ACTIVE_LANE_ARGS=(--e2e-active-lanes "$ACTIVE_LANES") ;;
  *) echo 'ERROR: BOREAS_NETNS_E2E_ACTIVE_LANES must be 0, 2, 3 or 4' >&2; exit 1 ;;
esac
PRIVATE_DNS="${BOREAS_NETNS_PRIVATE_DNS:-0}"
PUBLIC_DNS="${BOREAS_NETNS_PUBLIC_DNS:-0}"
PUBLIC_DNS_CASE="${BOREAS_NETNS_PUBLIC_DNS_CASE:-good}"
case "$PUBLIC_DNS" in
  0|doh|dot) ;;
  *) echo 'ERROR: BOREAS_NETNS_PUBLIC_DNS must be 0, doh, or dot' >&2; exit 1 ;;
esac
if [[ "$PUBLIC_DNS" != 0 ]]; then
  case "$PUBLIC_DNS_CASE" in
    good|wrong-ca|wrong-san|no-grant) ;;
    *) echo 'ERROR: invalid public DNS fixture case' >&2; exit 1 ;;
  esac
  if [[ -n "${BOREAS_NETNS_HOOK:-}" || -n "${BOREAS_ROOTFS:-}" || -n "${BOREAS_PERF_BYTES:-}" ]]; then
    echo 'ERROR: public DNS fixture excludes routing hooks, alternate rootfs and performance probes' >&2
    exit 1
  fi
  PRIVATE_DNS=1 # Reuse signed private DNS, TCP, and the same Edge VIP route.
fi
DNS_REPLICAS="${BOREAS_NETNS_DNS_REPLICAS:-0}"
case "$DNS_REPLICAS" in
  0) ;;
  1) [[ "$PRIVATE_DNS" == 1 && -z "${BOREAS_NETNS_HOOK:-}" ]] || {
       echo 'ERROR: DNS replica fixture requires private DNS without routing hooks' >&2; exit 1;
     } ;;
  *) echo 'ERROR: BOREAS_NETNS_DNS_REPLICAS must be 0 or 1' >&2; exit 1 ;;
esac
if [[ "$PUBLIC_DNS" != 0 && "$DNS_REPLICAS" != 0 ]]; then
  echo "ERROR: public forwarding and DNS replicas are separate fixtures" >&2; exit 1
fi
if [[ "$DNS_REPLICAS" != 0 && "$TRANSPORT" != cdn-wss ]]; then
  echo 'ERROR: DNS replica security cases require WSS and its outer TLS credentials' >&2; exit 1
fi
if [[ "$ACTIVE_LANES" != 0 && ( "$PRIVATE_DNS" != 0 || ${#TUN_GSO_ARGS[@]} != 0 ||
    "${BOREAS_NETNS_MULTISTREAM:-0}" != 0 || -n "${BOREAS_NETEM_RTT_MS:-}" ||
    -n "${BOREAS_NETNS_HOOK:-}" ) ]]; then
  echo 'ERROR: multi-active fixture is separate from DNS, GSO, netem, performance and routing hooks' >&2
  exit 1
fi
if [[ "$ACTIVE_LANES" != 0 ]]; then
  # More room for slow CI provisioning, but each application probe is bounded.
  export BOREAS_NETNS_EDGE_LIFETIME_SECONDS=60
fi
if [[ "$PRIVATE_DNS" != 0 && "$PRIVATE_DNS" != 1 ]]; then
  echo 'ERROR: BOREAS_NETNS_PRIVATE_DNS must be 0 or 1' >&2
  exit 1
fi
if [[ "$PRIVATE_DNS" == 1 && ( "${BOREAS_NETNS_MULTISTREAM:-0}" != 0 || -n "${BOREAS_NETEM_RTT_MS:-}" || ${#TUN_GSO_ARGS[@]} != 0 ) ]]; then
  echo 'ERROR: DNS netns slice excludes GSO, performance and netem' >&2
  exit 1
fi
if [[ "${BOREAS_NETNS_MULTISTREAM:-0}" != 0 ]]; then
  if [[ "$BOREAS_NETNS_MULTISTREAM" != 1 || ! "${BOREAS_NETEM_RTT_MS:-}" =~ ^[1-9][0-9]{0,3}$ ]]; then
    echo 'ERROR: BOREAS_NETNS_MULTISTREAM=1 requires positive BOREAS_NETEM_RTT_MS (one-way ms)' >&2
    exit 1
  fi
  # The existing ping floor proves the impairment and its ceiling still applies.
  echo 'multistream_scope=same-candidate-overlay-application-tcp;not-tls-circuit-count'
fi
# This is a test-fixture lifetime, not a TLS or authorization timeout. Keep
# routine sanity runs short; explicit long samples get a separate bounded
# wall-clock budget. The Core outlives the Edge for orderly teardown.
EDGE_LIFETIME_SECONDS="${BOREAS_NETNS_EDGE_LIFETIME_SECONDS:-33}"
if [[ ! "$EDGE_LIFETIME_SECONDS" =~ ^[1-9][0-9]{0,2}$ ]] || \
   (( EDGE_LIFETIME_SECONDS < 33 || EDGE_LIFETIME_SECONDS > 660 )); then
  echo 'ERROR: BOREAS_NETNS_EDGE_LIFETIME_SECONDS must be a canonical integer in 33..660' >&2
  exit 1
fi
if [[ "$PRIVATE_DNS" == 1 ]]; then
  # Time for the idle timer and pin-withdrawal probes, independent of the
  # lifetime configured for other fixtures.
  TUN_MTU=1280
  EDGE_LIFETIME_SECONDS=45
fi
CORE_LIFETIME_SECONDS=$(( EDGE_LIFETIME_SECONDS + 2 ))
# The test harness, not the daemon, creates the explicitly provisioned fixture.
# No NetworkRoot private key is read or copied by the daemon.
STATE_OWNER_UID="${BOREAS_TEST_STATE_OWNER_UID:-$(id -u)}"
[[ "$STATE_OWNER_UID" =~ ^[0-9]+$ ]] || {
  echo 'ERROR: test state owner UID must be numeric' >&2
  exit 1
}
if [[ ! "$TUN_MTU" =~ ^[0-9]+$ ]] || (( TUN_MTU < 1280 || TUN_MTU > 1400 )); then
  echo 'ERROR: BOREAS_TUN_MTU must be 1280..1400' >&2
  exit 1
fi
export BOREAS_NETNS_HOOK_PROTOCOL=1
if [[ -n "${BOREAS_NETNS_HOOK:-}" ]]; then
  [[ "${BOREAS_NETNS_HOOK_VERSION:-}" == 1 && "$BOREAS_NETNS_HOOK" = /* && -f "$BOREAS_NETNS_HOOK" ]] || {
    echo 'ERROR: routing hook requires an absolute regular file and version 1' >&2
    exit 1
  }
fi
run_hook() {
  if [[ -n "${BOREAS_NETNS_HOOK:-}" ]]; then
    bash "$BOREAS_NETNS_HOOK" "$1" "$CORE_NS" "$EDGE_NS" "$WORK"
  fi
}

# --- Startup/handshake stage timing (diagnostic collection only) -------------
# One monotonic timestamp is read per phase from `/proc/uptime` by a shell
# builtin: no timer process is spawned per poll, so the existing wait loops and
# their bounds are untouched. Values are harness observation latency from a
# launch to an observed boundary, never crypto/CPU service time, and no budget
# is asserted. `ctl` probes emit only an availability/connected classification:
# raw status and error text are discarded, so no path list or key material is
# dumped. Missing clock evidence is `unmeasured` and never turns a gate green.
STARTUP_TIMING_LINES=()
STARTUP_TIMINGS_REPORTED=0

mono_ms() { # $1=destination variable; empty and nonzero on unreadable clock
  local uptime fraction
  if ! read -r uptime _ < /proc/uptime 2>/dev/null; then
    printf -v "$1" '%s' ''
    return 1
  fi
  if [[ ! "$uptime" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
    printf -v "$1" '%s' ''
    return 1
  fi
  [[ "$uptime" == *.* ]] || uptime="$uptime.0"
  fraction="${uptime#*.}000"
  printf -v "$1" '%d' "$(( 10#${uptime%%.*} * 1000 + 10#${fraction:0:3} ))"
}

record_stage() { # $1=stage $2=start ms $3=end ms $4=result|- (not asserted)
  local elapsed=unmeasured
  if [[ -n "$2" && -n "$3" ]] && (( $3 >= $2 )); then
    elapsed=$(( $3 - $2 ))
  fi
  STARTUP_TIMING_LINES+=("stage_${1}_elapsed_ms=${elapsed}")
  [[ "$4" == - ]] || STARTUP_TIMING_LINES+=("stage_${1}_result=${4}")
}

probe_ctl_state() { # $1=stage $2=label $3=socket; classification only
  local output state rc=0
  output="$("$BIN" ctl status --socket "$3" 2>/dev/null)" || rc=$?
  if (( rc != 0 )); then
    state="unavailable:ctl-exit-${rc}"
  elif [[ "$output" == *'"daemon_connected":true'* ]]; then
    state=available-connected
  else
    state=available-not-connected
  fi
  STARTUP_TIMING_LINES+=("stage_${1}_${2}_ctl=${state}")
}

report_startup_timings() {
  if (( STARTUP_TIMINGS_REPORTED )); then
    return 0
  fi
  STARTUP_TIMINGS_REPORTED=1
  local line
  echo "--- startup/handshake stage timing (harness-observed boundaries) ---"
  echo 'startup_timing_source=linux-proc-uptime-monotonic-shell-builtin'
  echo 'startup_timing_scope=harness-observation-latency;not-crypto-or-cpu-service-time'
  echo "startup_timing_stage_lines=${#STARTUP_TIMING_LINES[@]}"
  for line in "${STARTUP_TIMING_LINES[@]}"; do
    printf '%s\n' "$line"
  done
  echo 'startup_timing_connected_wait_scope=fixed-harness-poll-window;not-total-handshake-or-crypto-time'
  echo 'startup_timing_threshold=none-asserted'
}

# --- Opt-in daemon handshake, I/O and TUN diagnostics -----------------------
# The binary emits fixed-format, non-secret stderr lines only when
# BOREAS_DIAGNOSTIC_TIMING=1 (the controlled diagnostic job sets it).
# On success the harness never prints `core.err`/`edge.err`, so without this
# filter the summaries would stay invisible. Only the fixed schemas below
# with bounded decimal values are copied to stdout, prefixed with the static
# node label. This filtered copy discards every other
# stderr line (errors, paths, key material) and every unknown phase or malformed
# value; the existing failure path is unchanged and may still print raw daemon
# logs. This is collection only: it does not gate, retry or extend any wait, and
# emits nothing unless the exact opt-in value is present.
DIAGNOSTIC_TIMING_PHASES='outer_tls|ws_handshake|inner_tls|session_handshake|confirmation|circuit_open|e2e_tls|circuit_accept|e2e_tls_accept'
DIAGNOSTIC_TIMING_PATTERN='^boreas-diagnostic-timing phase=('"$DIAGNOSTIC_TIMING_PHASES"') elapsed_us=[0-9]{1,20}$'
DIAGNOSTIC_IO_PATTERN='^boreas-io-timing max_outbound_us=[0-9]{1,20} max_inbound_us=[0-9]{1,20} outbound_ge_1ms=[0-9]{1,20} inbound_ge_1ms=[0-9]{1,20}$'
DIAGNOSTIC_TUN_PATTERN='^boreas-tun-forwarding checked_reads=[0-9]{1,20} empty_reads=[0-9]{1,20} read_errors=[0-9]{1,20} reused_writes=[0-9]{1,20} write_errors=[0-9]{1,20}$'
DIAGNOSTIC_STALL_PATTERN='^boreas-inbound-stalls source=(buffered|socket) steps_ge_1ms=[0-9]{1,20} outer_read_us=[0-9]{1,20} outer_write_or_flush_us=[0-9]{1,20} outside_outer_us=[0-9]{1,20} tun_ready_after=[0-9]{1,20} tun_unknown_after=[0-9]{1,20}$'
DIAGNOSTIC_GSO_PATTERN='^boreas-tun-gso read_syscalls=[0-9]{1,20} aggregate_reads=[0-9]{1,20} delivered_segments=[0-9]{1,20}$'
DIAGNOSTIC_TUN_ERROR_PATTERN='^boreas-tun-write-errors would_block=[0-9]{1,20} partial=[0-9]{1,20} interrupted=[0-9]{1,20}$'
DIAGNOSTIC_TIMING_REPORTED=0

report_diagnostic_timing() {
  if (( DIAGNOSTIC_TIMING_REPORTED )) || [[ "${BOREAS_DIAGNOSTIC_TIMING:-}" != 1 ]]; then
    return 0
  fi
  DIAGNOSTIC_TIMING_REPORTED=1
  local node log line
  for node in core edge; do
    log="$WORK/$node.err"
    [[ -f "$log" ]] || continue
    while IFS= read -r line || [[ -n "$line" ]]; do
      if [[ "$line" =~ $DIAGNOSTIC_TIMING_PATTERN || "$line" =~ $DIAGNOSTIC_IO_PATTERN ||
            "$line" =~ $DIAGNOSTIC_TUN_PATTERN || "$line" =~ $DIAGNOSTIC_STALL_PATTERN ||
            "$line" =~ $DIAGNOSTIC_GSO_PATTERN || "$line" =~ $DIAGNOSTIC_TUN_ERROR_PATTERN ]]; then
        printf '%s %s\n' "$node" "$line"
      fi
    done < "$log"
  done
  return 0
}

FAILURES=()
record_failure() {
  FAILURES+=("$1")
}
report_daemon_state() {
  local label socket status log spec
  echo "--- daemon state ---" >&2
  for spec in "Core:$CORE_STATE/control.sock" "Edge:$EDGE_STATE/control.sock"; do
    label="${spec%%:*}"
    socket="${spec#*:}"
    if status="$("$BIN" ctl status --socket "$socket" 2>&1)"; then
      echo "$label ctl status: $status" >&2
    else
      echo "$label ctl status unavailable: $status" >&2
    fi
  done
  for log in "$WORK/core.out" "$WORK/core.err" "$WORK/edge.out" "$WORK/edge.err"; do
    if [[ -s "$log" ]]; then
      echo "--- $log ---" >&2
      cat "$log" >&2 || true
    fi
  done
  return 0
}
report_failure_evidence() {
  local log
  echo "--- failure evidence ---" >&2
  report_diagnostic_timing
  report_daemon_state
  for log in "$WORK/ping.log" "$WORK"/perf-*.log; do
    if [[ -s "$log" ]]; then
      echo "--- $log ---" >&2
      cat "$log" >&2 || true
    fi
  done
  report_ss_evidence
  report_underlay_telemetry
  return 0
}

# --- Daemon resource evidence (read-only /proc, no threshold asserted) --------
# Both daemons must be measured as the real exec'd processes, never the
# `ip netns exec`/`unshare`/`bash -c` wrapper chain nor the short-lived probe
# workers: only the recorded `$!` PIDs are candidates, and every sample re-checks
# `/proc/<pid>/stat` starttime ticks plus the `/proc/<pid>/exe` name and inode.
# Unverified becomes `unmeasured`, never counted. Read-only /proc: no sysctl,
# route or qdisc change, no key material, numbers only. No CPU/RSS threshold is
# asserted (no accepted budget exists) and missing evidence never fails the smoke.
RESOURCE_INTERVAL_MS=100
RESOURCE_SAMPLER_PID=""
RESOURCE_SUMMARY=""
RESOURCE_SAMPLER_ERR=""
RESOURCE_STOP_FILE=""

# One bounded background child. It exits on the stop sentinel or on its own
# sample/time deadline, then prints the derived summary (numbers only).
start_resource_sampler() { # $1=core exec pid|- $2=edge exec pid|-
  RESOURCE_SUMMARY="$WORK/resource-summary.txt"
  RESOURCE_SAMPLER_ERR="$WORK/resource-sampler.err"
  RESOURCE_STOP_FILE="$WORK/resource-sampler.stop"
  RESOURCE_SAMPLER_PID=""
  rm -f "$RESOURCE_STOP_FILE" "$RESOURCE_SUMMARY"
  python3 - "$1" "$2" "$RESOURCE_STOP_FILE" "$RESOURCE_INTERVAL_MS" "$BIN" \
    >"$RESOURCE_SUMMARY" 2>"$RESOURCE_SAMPLER_ERR" <<'PY' &
import os
import sys
import time

core_pid, edge_pid, stop_path, interval_ms, binary = sys.argv[1:6]
# Bounded: 500 samples or 45 s, whichever comes first. The stop sentinel ends
# the loop within one interval, so a normal probe reaches neither bound.
interval = max(1, int(interval_ms)) / 1000.0
MAX_SAMPLES, MAX_SECONDS = 500, 45.0
FIELDS = {"utime": 14, "stime": 15, "starttime": 22, "rss_pages": 24}


def sysconf(name):
    """No fallback: a fabricated tick rate or page size would fake the units."""
    try:
        value = int(os.sysconf(name))
    except (AttributeError, OSError, ValueError):
        return None
    return value if value > 0 else None


def read_stat(pid):
    """utime/stime ticks, starttime ticks and resident pages for one PID.
    Parsing starts after the last ') ' because `comm` may contain spaces."""
    try:
        raw = open("/proc/%s/stat" % pid, "rb").read().decode("ascii", "replace")
    except OSError:
        return None
    head = raw.rfind(")")
    if head < 0:
        return None
    fields = raw[head + 2:].split()
    try:
        return {key: int(fields[number - 3]) for key, number in FIELDS.items()}
    except (IndexError, ValueError):
        return None


def exe_identity(pid):
    """Kernel-reported executable of this PID: (basename, device, inode)."""
    try:
        link = os.readlink("/proc/%s/exe" % pid)
        info = os.stat("/proc/%s/exe" % pid)
    except OSError:
        return None
    return (os.path.basename(link), info.st_dev, info.st_ino)


def start_identity(pid):
    """Identity token; (None, reason) is unmeasured and never a substituted PID."""
    if pid == "-":
        return None, "recorded-exec-pid-missing"
    entry, ident = read_stat(pid), exe_identity(pid)
    if entry is None or ident is None:
        return None, "recorded-exec-pid-stat-or-exe-unreadable"
    try:
        want = os.stat(binary)
    except OSError:
        return None, "tested-binary-stat-unreadable"
    if ident[1:] != (want.st_dev, want.st_ino):
        # A same-name impostor and an in-rootfs install copy both fail here: only
        # the tested binary image itself may be reported as measured, so a rootfs
        # run reports `unmeasured` rather than being accepted by name.
        return None, "recorded-exec-pid-is-not-the-tested-binary-inode"
    return (entry["starttime"], ident), None


def snapshot(pid, token):
    """Re-verifies starttime and exe name/inode on every single sample."""
    entry, ident = read_stat(pid), exe_identity(pid)
    if entry is None or ident is None or (entry["starttime"], ident) != token:
        return None
    return {"utime": entry["utime"], "stime": entry["stime"],
            "rss_kb": entry["rss_pages"] * PAGE_BYTES // 1024}


def uptime():
    with open("/proc/uptime", encoding="ascii") as handle:
        return float(handle.read().split()[0])


CLK_TCK, PAGE_BYTES = sysconf("SC_CLK_TCK"), sysconf("SC_PAGE_SIZE")
core_token, core_problem = start_identity(core_pid)
edge_token, edge_problem = start_identity(edge_pid)
if CLK_TCK is None or PAGE_BYTES is None:
    core_problem = core_problem or "sysconf-unavailable"
    edge_problem = edge_problem or "sysconf-unavailable"
rows = []
if core_problem is None or edge_problem is None:
    deadline = uptime() + MAX_SECONDS
    while len(rows) < MAX_SAMPLES:
        now = uptime()
        rows.append({"t": now,
                     "core": None if core_problem else snapshot(core_pid, core_token),
                     "edge": None if edge_problem else snapshot(edge_pid, edge_token)})
        if now >= deadline or os.path.exists(stop_path):
            break
        time.sleep(interval)


def summarise(label, pid, token, problem):
    if problem is not None:
        return ["%s_evidence_status=unmeasured" % label,
                "%s_evidence_detail=%s" % (label, problem)], False
    picks = [row[label] for row in rows if row[label] is not None]
    if len(picks) != len(rows) or len(picks) < 2:
        # Every sample must re-verify starttime and exe inode; a partially
        # verified window is unmeasured instead of being counted as evidence.
        return ["%s_evidence_status=unmeasured" % label,
                "%s_evidence_detail=unverified-samples:%d-of-%d" % (label, len(picks), len(rows))], False
    window = rows[-1]["t"] - rows[0]["t"]
    ticks = (picks[-1]["utime"] + picks[-1]["stime"]) - (picks[0]["utime"] + picks[0]["stime"])
    if window <= 0 or ticks < 0:
        return ["%s_evidence_status=unmeasured" % label,
                "%s_evidence_detail=clock-or-counter-regression" % label], False
    return ["%s_evidence_status=measured" % label,
            "%s_daemon_pid=%s" % (label, pid),
            "%s_daemon_starttime_ticks=%d" % (label, token[0]),
            "%s_window_seconds=%.3f" % (label, window),
            "%s_samples=%d" % (label, len(picks)),
            "%s_cpu_ticks=%d" % (label, ticks),
            "%s_cpu_seconds=%.3f" % (label, ticks / CLK_TCK),
            "%s_cpu_percent_of_one_cpu=%.2f" % (label, ticks / CLK_TCK / window * 100),
            "%s_rss_peak_kb=%d" % (label, max(row["rss_kb"] for row in picks))], True


core_lines, core_ok = summarise("core", core_pid, core_token, core_problem)
edge_lines, edge_ok = summarise("edge", edge_pid, edge_token, edge_problem)
summary = ["--- daemon resource evidence (bidirectional overlay probe window) ---",
           "resource_evidence_source=linux-proc-stat-read-only",
           "resource_evidence_status=%s" % ("measured" if core_ok and edge_ok else "unmeasured")]
if not (core_ok and edge_ok):
    summary.append("resource_evidence_detail=see-per-daemon-detail")
summary += ["resource_sampling_interval_ms=%d" % int(round(interval * 1000)),
            "resource_clock_ticks_per_second=%s" % CLK_TCK,
            "resource_page_size_bytes=%s" % PAGE_BYTES,
            "resource_samples=%d" % len(rows)]
if rows:
    summary.append("resource_window_seconds=%.3f" % (rows[-1]["t"] - rows[0]["t"]))
summary += core_lines + edge_lines
summary += ["resource_cpu_scope=process-thread-group-aggregate",
            "resource_rss_scope=sampled-window-peak-not-kernel-lifetime-peak",
            "resource_threshold=none-asserted"]
print("\n".join(summary))
PY
  RESOURCE_SAMPLER_PID=$!
}

# Stop through the sentinel and join the child: the sampler is never signalled,
# so no PID that could have been reused (for example after daemon exit) is hit.
stop_resource_sampler() {
  [[ -n "$RESOURCE_SAMPLER_PID" ]] || return 0
  : > "$RESOURCE_STOP_FILE" 2>/dev/null || true
  wait "$RESOURCE_SAMPLER_PID" 2>/dev/null || true
  RESOURCE_SAMPLER_PID=""
}

# Reported, never graded: no accepted CPU/RSS budget exists for this workload, so
# missing or unverified resource evidence does not fail the functional smoke.
report_resource_evidence() {
  if [[ -s "$RESOURCE_SUMMARY" ]]; then
    cat "$RESOURCE_SUMMARY"
    return 0
  fi
  echo "--- daemon resource evidence (bidirectional overlay probe window) ---"
  echo "resource_evidence_status=unmeasured"
  echo "resource_evidence_detail=sampler-produced-no-summary"
  echo "resource_sampling_interval_ms=$RESOURCE_INTERVAL_MS"
  echo "resource_threshold=none-asserted"
  if [[ -s "$RESOURCE_SAMPLER_ERR" ]]; then
    echo "--- resource sampler diagnostics ---" >&2
    cat "$RESOURCE_SAMPLER_ERR" >&2 || true
  fi
  return 0
}

WORK="$(mktemp -d /tmp/boreas-netns-e2e.XXXXXX)"
chmod 0700 "$WORK"
CORE_NS="boreas-core-$$"
EDGE_NS="boreas-edge-$$"
HOST_CORE="bc-$$"
HOST_EDGE="be-$$"
CORE_NS_CREATED=0
EDGE_NS_CREATED=0
VETH_CREATED=0

# --- Underlay TCP kernel telemetry (read-only `ss -tin`, collection only) -----
# Brackets the bidirectional probe with two namespace-scoped snapshots. `ss`
# runs inside each already-created disposable namespace, so it reads that
# namespace's own /proc and cannot observe the host or the other namespace.
# Only sockets of the fixed underlay pair are kept (Core listens on
# 192.0.2.1:8443; Edge dials it from 192.0.2.2) together with their raw TCP_INFO
# continuation line: rtt/rttvar, retransmits, cwnd, bytes_acked/bytes_received,
# delivery rate and the remaining kernel fields. This adds no sysctl, qdisc,
# route or interface change, changes no transfer/ping/deadline/byte/key/security
# state, retries nothing and asserts no threshold. A partial or failed capture is
# still emitted and never turns an assertion green.
SS_UNDERLAY_FILTER='192\.0\.2\.[12]:8443'
SS_CAPTURE_ERR="$WORK/ss-capture.err"
SS_REPORTED=0

capture_ss_snapshot() { # $1=phase: before|after
  local phase="$1" spec label ns raw out rc kept status
  for spec in "core:$CORE_NS" "edge:$EDGE_NS"; do
    label="${spec%%:*}"
    ns="${spec#*:}"
    raw="$WORK/ss-$phase-$label.raw"
    out="$WORK/ss-$phase-$label.log"
    : > "$raw"
    : > "$out"
    rc=0
    if ! command -v ss >/dev/null 2>&1; then
      rc=127
    elif command -v timeout >/dev/null 2>&1; then
      # `ss` is kernel-backed and normally returns immediately, but the call is
      # bounded anyway so a wedged netlink read cannot stall the probe window.
      timeout 5 ip netns exec "$ns" ss -tin >"$raw" 2>>"$SS_CAPTURE_ERR" || rc=$?
    else
      # Never make an optional diagnostic an unbounded wait.
      rc=127
    fi
    kept="$(SS_UNDERLAY_FILTER="$SS_UNDERLAY_FILTER" awk '
        /^[[:space:]]/ { if (keep) print; next }
        { keep = ($0 ~ ENVIRON["SS_UNDERLAY_FILTER"]) }
        keep { print }
      ' "$raw" 2>>"$SS_CAPTURE_ERR")" || kept=""
    if [[ -n "$kept" ]]; then
      printf '%s\n' "$kept" > "$out"
      status=measured
    elif (( rc == 0 )); then
      # ss succeeded but no socket matched the fixed underlay pair.
      status=no-matching-socket
    else
      status="unmeasured:ss-exit-$rc"
    fi
    printf '%s\n' "$status" > "$WORK/ss-$phase-$label.status"
  done
  return 0
}

report_ss_evidence() {
  local phase label path status_file status count line
  if (( SS_REPORTED )); then
    return 0
  fi
  SS_REPORTED=1
  echo "--- underlay TCP kernel telemetry (ss -tin, namespace scoped) ---"
  echo "ss_evidence_source=linux-iproute2-ss-tin-read-only-proc"
  echo "ss_underlay_peer_filter=core-192.0.2.1:8443,edge-192.0.2.2->192.0.2.1:8443"
  echo "ss_field_scope=kernel-tcpinfo-of-underlay-outer-tls;not-cross-tls-layer-latency-attribution"
  for phase in before after; do
    for label in core edge; do
      path="$WORK/ss-$phase-$label.log"
      status_file="$WORK/ss-$phase-$label.status"
      status=unmeasured:no-snapshot
      if [[ -s "$status_file" ]]; then
        status="$(<"$status_file")"
      fi
      count=0
      if [[ -s "$path" ]]; then
        count="$(awk 'END { print NR }' "$path")"
      fi
      echo "ss_${phase}_${label}_status=$status"
      echo "ss_${phase}_${label}_captured_lines=$count"
      if (( count > 0 )); then
        echo "--- ss $phase $label (raw kernel lines: socket line + TCP_INFO) ---"
        while IFS= read -r line; do
          printf '  %s\n' "$line"
        done < "$path"
      fi
    done
  done
  if [[ -s "$SS_CAPTURE_ERR" ]]; then
    echo "--- ss capture diagnostics ---"
    while IFS= read -r line; do
      printf '  %s\n' "$line"
    done < "$SS_CAPTURE_ERR"
  fi
  echo "ss_threshold=none-asserted"
  return 0
}

# --- Periodic underlay trajectory telemetry (diagnostic only) ----------------
# Two bounded samplers run inside the disposable namespaces from before the
# daemons start until the probe window closes. Every 250 ms each records
# `ss -tin` TCP_INFO for the fixed underlay pair (bytes_acked/received, cwnd,
# rto, retrans); every fourth tick it also records `tc -s qdisc` drops/backlog
# and `ip -s link` TUN drops. This covers a run that never connects, where the
# before/after probe snapshots above have no socket to report. It is read-only
# inside the namespace and changes no sysctl, qdisc, route, interface, transfer,
# ping, deadline, byte-count, key or security state, asserts no threshold, never
# retries and is never acceptance.
TELEMETRY_INTERVAL_MS=250
TELEMETRY_MAX_SECONDS=60
TELEMETRY_SAMPLER_PIDS=()
TELEMETRY_STOP_FILE="$WORK/underlay-telemetry.stop"
TELEMETRY_REPORTED=0

_start_underlay_telemetry() { # $1=label $2=namespace $3=underlay device
  local label="$1" ns="$2" dev="$3"
  local out="$WORK/underlay-telemetry-$label.ndjson"
  local err="$WORK/underlay-telemetry-$label.err"
  : > "$out"
  : > "$err"
  ip netns exec "$ns" python3 "$PERF_SCRIPT" sample \
    "$label" "$dev" btun0 "$TELEMETRY_INTERVAL_MS" "$TELEMETRY_MAX_SECONDS" \
    "$TELEMETRY_STOP_FILE" >"$out" 2>"$err" &
  TELEMETRY_SAMPLER_PIDS+=("$!")
}

start_underlay_telemetry_samplers() {
  _start_underlay_telemetry core "$CORE_NS" veth-core
  _start_underlay_telemetry edge "$EDGE_NS" veth-edge
}

# Stop through the sentinel and join: no possibly-reused PID is signalled.
stop_underlay_telemetry_samplers() {
  local pid
  [[ ${#TELEMETRY_SAMPLER_PIDS[@]} -gt 0 ]] || return 0
  : > "$TELEMETRY_STOP_FILE" 2>/dev/null || true
  for pid in "${TELEMETRY_SAMPLER_PIDS[@]}"; do
    wait "$pid" 2>/dev/null || true
  done
  TELEMETRY_SAMPLER_PIDS=()
}

report_underlay_telemetry() {
  local label path err line
  if (( TELEMETRY_REPORTED )); then
    return 0
  fi
  TELEMETRY_REPORTED=1
  stop_underlay_telemetry_samplers
  echo "--- periodic underlay trajectory telemetry (diagnostic only, never acceptance) ---"
  echo 'underlay_telemetry_source=namespace-periodic-ss-tin+tc-qdisc+ip-link'
  echo "underlay_telemetry_interval_ms=$TELEMETRY_INTERVAL_MS"
  echo "underlay_telemetry_bound_seconds=$TELEMETRY_MAX_SECONDS"
  echo 'underlay_telemetry_field_scope=kernel-underlay-outer-tls;not-overlay-e2e-or-application-latency'
  echo 'underlay_telemetry_threshold=none-asserted'
  echo 'underlay_telemetry_acceptance=never'
  for label in core edge; do
    path="$WORK/underlay-telemetry-$label.ndjson"
    if [[ -s "$path" ]]; then
      if ! python3 "$PERF_SCRIPT" summarize "$label" "$path"; then
        echo "underlay_telemetry_${label}_status=unmeasured"
        echo "underlay_telemetry_${label}_detail=summarizer-failed"
      fi
    else
      echo "underlay_telemetry_${label}_status=unmeasured"
      echo "underlay_telemetry_${label}_detail=no-sampler-output"
    fi
    err="$WORK/underlay-telemetry-$label.err"
    if [[ -s "$err" ]]; then
      echo "--- underlay telemetry $label sampler diagnostics ---"
      while IFS= read -r line; do
        printf '  %s\n' "$line"
      done < "$err"
    fi
  done
  return 0
}

cleanup() {
  set +e
  # Emit any stage evidence not already reported (for example a signal-terminated
  # run). Guarded, so normal and failed exits never duplicate the block.
  report_startup_timings
  # Stop the bounded resource sampler through its sentinel and join it; never
  # signal a PID that could have been reused.
  stop_resource_sampler
  stop_underlay_telemetry_samplers
  # Only signal live child jobs, never stale PIDs from already-waited pidfiles.
  # Reap them before deleting WORK: their private mounts must be gone first.
  local pid
  for pid in $(jobs -pr); do
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  if (( VETH_CREATED )); then
    ip link del "$HOST_CORE" 2>/dev/null || true
    ip link del "$HOST_EDGE" 2>/dev/null || true
  fi
  if (( CORE_NS_CREATED )); then ip netns del "$CORE_NS" 2>/dev/null || true; fi
  if (( EDGE_NS_CREATED )); then ip netns del "$EDGE_NS" 2>/dev/null || true; fi
  if [[ -n "${REPLICA_NS:-}" ]]; then ip netns del "$REPLICA_NS" 2>/dev/null || true; fi
  # Safety net for exits before the explicit reports below: the guarded filter
  # never duplicates lines and reads the daemon logs only while WORK still exists.
  report_diagnostic_timing
  report_underlay_telemetry
  rm -rf -- "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'report_startup_timings; echo "ERROR: netns smoke failed at line $LINENO" >&2; for log in "$WORK/core.err" "$WORK/edge.err"; do if [[ -f "$log" ]]; then cat "$log" >&2; fi; done' ERR

# Validate all mount destinations before either child starts. Never follow a
# rootfs symlink into the host when preparing privileged bind-mount targets.
if [[ -n "${BOREAS_ROOTFS:-}" ]]; then
  BOREAS_ROOTFS="$(realpath -e -- "$BOREAS_ROOTFS")"
  [[ "$BOREAS_ROOTFS" != / && -d "$BOREAS_ROOTFS" ]] || {
    echo 'ERROR: BOREAS_ROOTFS must be a non-root directory' >&2
    exit 1
  }
  for relative in sys dev dev/net tmp "${WORK#/}"; do
    destination="$BOREAS_ROOTFS/$relative"
    [[ ! -L "$destination" ]] || { echo "ERROR: symlink mount path: $destination" >&2; exit 1; }
    if [[ -e "$destination" && ! -d "$destination" ]]; then
      echo "ERROR: non-directory mount path: $destination" >&2
      exit 1
    fi
    mkdir -p -- "$destination"
  done
  # The CI rootfs is unpacked as the runner user; inside chroot its `/`
  # and `/tmp` must satisfy the same ancestor checks as a real rootfs.
  chown 0:0 -- "$BOREAS_ROOTFS" "$BOREAS_ROOTFS/tmp"
  chmod 0755 -- "$BOREAS_ROOTFS"
  chmod 1777 -- "$BOREAS_ROOTFS/tmp"
  for device in net/tun urandom; do
    destination="$BOREAS_ROOTFS/dev/$device"
    [[ ! -L "$destination" ]] && { [[ ! -e "$destination" ]] || [[ -f "$destination" || -c "$destination" ]]; } || {
      echo "ERROR: unsafe device mount target: $destination" >&2
      exit 1
    }
    if [[ ! -e "$destination" ]]; then : > "$destination"; fi
    [[ -c "/dev/$device" ]] || { echo "ERROR: missing host /dev/$device" >&2; exit 1; }
  done
fi

# LinuxTunDevice sets MTU through sysfs. A network namespace alone retains
# the host sysfs view; remount it in a private mount namespace after setns.
# BOREAS_ROOTFS optionally runs the same static binary inside an unpacked
# OpenWrt userland. The host kernel is still explicitly outside that claim.
run_node() {
  local ns="$1"
  shift
  if [[ -n "${BOREAS_ROOTFS:-}" ]]; then
    exec ip netns exec "$ns" unshare --mount --propagation private \
      bash -e -c 'mount --make-rprivate /; mount -t sysfs sysfs "$1/sys"; mount --bind /dev/net/tun "$1/dev/net/tun"; mount --bind /dev/urandom "$1/dev/urandom"; mount --bind "$2" "$1$2"; exec chroot "$1" /usr/local/bin/boreas "${@:4}"' \
      boreas-node "$BOREAS_ROOTFS" "$WORK" "$@"
  fi
  exec ip netns exec "$ns" unshare --mount --propagation private \
    bash -e -c 'mount --make-rprivate /; umount -l /sys; mount -t sysfs sysfs /sys; exec "$@"' boreas-node "$@"
}

CA_DIR="$WORK/ca"
CORE_MAT="$WORK/core-mat"
EDGE_MAT="$WORK/edge-mat"
CORE_STATE="$WORK/core-state"
EDGE_STATE="$WORK/edge-state"
mkdir -p "$CORE_STATE" "$EDGE_STATE"
chmod 0700 "$CORE_STATE" "$EDGE_STATE"

# One offline test CA for the identity/status bundle and the policy root pins.
TEST_NET_ID='0123456789abcdef0123456789abcdef'
"$BIN" pki init-ca --ca-dir "$CA_DIR" --net-id "$TEST_NET_ID" --validity-days 30
POLICY_FIXTURE_DIR="$WORK/policy-operator"
mkdir -m 0700 "$POLICY_FIXTURE_DIR"
POLICY_OPENSSL_BIN="${BOREAS_OPENSSL_BIN:-}"
if [[ -n "$POLICY_OPENSSL_BIN" ]]; then
  command -v "$POLICY_OPENSSL_BIN" >/dev/null 2>&1 || {
    echo 'ERROR: pinned OpenSSL ML-DSA-65 is required for the policy fixture' >&2
    exit 1
  }
  # Preserve the independent policy encoder and signer in CI, using only the
  # fixture CA's root keys. The node state below receives public files only.
  (
    umask 077
    for alg in ed25519 mldsa65; do
      "$POLICY_OPENSSL_BIN" pkey -inform DER -in "$CA_DIR/root.$alg.key" \
        -out "$POLICY_FIXTURE_DIR/root-$alg.pem"
    done
  )
  POLICY_NOW_US="$(($(date +%s) * 1000000))"
  # The real target signer backdates issuance by one second. In the cutover
  # fixture make the independently signed source strictly older even on a
  # fast runner, without sleeping or changing the actual rollback check.
  if [[ ${BOREAS_NETNS_POOL_CUTOVER:-0} == 1 ]]; then
    POLICY_NOW_US=$((POLICY_NOW_US - 5000000))
  fi
  BOREAS_OPENSSL_BIN="$POLICY_OPENSSL_BIN" python3 "$(dirname "$PERF_SCRIPT")/network_policy_test_fixture.py" \
    --out-dir "$POLICY_FIXTURE_DIR" --net-id "$TEST_NET_ID" --sequence 1 \
    --issued-at-us "$POLICY_NOW_US" --expires-us "$((POLICY_NOW_US + 3600000000))"
  rm -f -- "$POLICY_FIXTURE_DIR/root-ed25519.pem" "$POLICY_FIXTURE_DIR/root-mldsa65.pem"
else
  "$BIN" pki sign-policy --ca-dir "$CA_DIR" --out-dir "$POLICY_FIXTURE_DIR" \
    --sequence 1 --ttl-seconds 3600 >/dev/null
fi
for spec in "core:$CORE_STATE" "edge:$EDGE_STATE"; do
  label="${spec%%:*}"
  state="${spec#*:}"
  for name in tbs.cbor ed25519.sig mldsa65.sig root-ed25519.der root-mldsa65.der; do
    source="$POLICY_FIXTURE_DIR/$name"
    [[ -f "$source" && ! -L "$source" ]] || {
      echo "ERROR: missing or unsafe $name policy fixture" >&2
      exit 1
    }
    install -m 0600 -o "$STATE_OWNER_UID" "$source" "$state/$name" || exit 1
  done
  POLICY_ARGS=(
    --network-policy-tbs "$state/tbs.cbor"
    --network-policy-ed25519-signature "$state/ed25519.sig"
    --network-policy-mldsa65-signature "$state/mldsa65.sig"
    --network-root-ed25519-der "$state/root-ed25519.der"
    --network-root-mldsa65-der "$state/root-mldsa65.der"
    --network-policy-state-file "$state/network-policy.state"
    --network-policy-state-owner-uid "$STATE_OWNER_UID"
  )
  if [[ "$label" == core ]]; then
    CORE_POLICY_ARGS=("${POLICY_ARGS[@]}")
  else
    EDGE_POLICY_ARGS=("${POLICY_ARGS[@]}")
  fi
done

CORE_DNS_ARGS=()
EDGE_DNS_ARGS=()
DNS_FIXTURE="$(dirname "$PERF_SCRIPT")/netns_private_dns_fixture.py"
if [[ "$PRIVATE_DNS" == 1 ]]; then
  DNS_DIR="$WORK/dns-objects"
  DNS_PIN="$WORK/dns-current.pin"
  PUBLIC_GRANT=()
  if [[ "$PUBLIC_DNS" != 0 && "$PUBLIC_DNS_CASE" != no-grant ]]; then
    PUBLIC_GRANT=(--public-forward)
  fi
  python3 "$DNS_FIXTURE" "$CA_DIR" "$POLICY_FIXTURE_DIR/tbs.cbor" "$DNS_DIR" "$DNS_PIN" "$TEST_NET_ID" "${PUBLIC_GRANT[@]}"
  cp -- "$DNS_PIN" "$WORK/dns-edge.pin"
  chmod 0400 "$DNS_PIN" "$WORK/dns-edge.pin" "$DNS_DIR"/*
  CORE_DNS_ARGS=(--private-dns-dir "$DNS_DIR" --private-dns-pin "$DNS_PIN")
  EDGE_DNS_ARGS=(--private-dns-dir "$DNS_DIR" --private-dns-pin "$WORK/dns-edge.pin")
fi
if [[ "$PUBLIC_DNS" != 0 ]]; then
  PUBLIC_DNS_FIXTURE="$(dirname "$PERF_SCRIPT")/netns_public_dns_fixture.py"
  UPSTREAM_DIR="$WORK/dns-upstream"
  TRUST_CASE="$PUBLIC_DNS_CASE"
  (umask 077; python3 "$PUBLIC_DNS_FIXTURE" prepare "$PUBLIC_DNS" "$TRUST_CASE" "$UPSTREAM_DIR")
  CORE_DNS_ARGS+=(--public-dns-upstream "$UPSTREAM_DIR/upstream.toml")
  EDGE_DNS_ARGS+=(--public-dns-client)
fi

# The test CA lasts 30 days; avoid the 720-hour node default extending past
# its issuer because these nodes are issued after the CA.
"$BIN" pki issue-node \
  --ca-dir "$CA_DIR" \
  --out-dir "$CORE_MAT" \
  --role core \
  --home-core 1 \
  --vip-octet 1 \
  --validity-hours 12 \
  --outer-san "wss.boreas.test"

"$BIN" pki issue-node \
  --ca-dir "$CA_DIR" \
  --out-dir "$EDGE_MAT" \
  --role edge \
  --home-core 1 \
  --vip-octet 2 \
  --validity-hours 12

cp "$CORE_MAT/local.signed" "$EDGE_MAT/peer.signed"
cp "$EDGE_MAT/local.signed" "$CORE_MAT/peer.signed"

"$BIN" pki verify-bundle --material-dir "$CORE_MAT" --require-peer
"$BIN" pki verify-bundle --material-dir "$EDGE_MAT" --require-peer

# Keep credentials in both profiles: explicit direct must not accidentally use
# WSS merely because outer credentials are present. WSS requires these inputs.
test -s "$CORE_MAT/outer.pem"
test -s "$CORE_MAT/outer.key"
test -s "$EDGE_MAT/outer-ca.pem"
printf 'smoke_transport=%s\n' "$TRANSPORT"

cat > "$WORK/core.toml" <<EOF
version = 2
[node]
net_id = "0123456789abcdef0123456789abcdef"
role = "core"
home_core_id = 1
vip_octet = 1
node_id = 1
identity_generation = 1
security_mode = "e2e-required"
suite = "pq768"
[paths]
identity_key = "$CORE_MAT/identity.key"
roots = ["$CORE_MAT/roots.cbor"]
state_dir = "$CORE_STATE"
[uplink]
primary = "wss.boreas.test:8443"
paths = 4
probe_paths = 1
EOF
chmod 0600 "$WORK/core.toml"

cat > "$WORK/edge.toml" <<EOF
version = 2
[node]
net_id = "0123456789abcdef0123456789abcdef"
role = "edge"
home_core_id = 1
vip_octet = 2
node_id = 2
identity_generation = 1
security_mode = "e2e-required"
suite = "pq768"
[paths]
identity_key = "$EDGE_MAT/identity.key"
roots = ["$EDGE_MAT/roots.cbor"]
state_dir = "$EDGE_STATE"
[uplink]
primary = "wss.boreas.test:8443"
paths = 4
probe_paths = 1
EOF
chmod 0600 "$WORK/edge.toml"
if [[ "$PRIVATE_DNS" == 1 ]]; then
  for label in core edge; do
    printf '\n[dns]\nzone = "private.boreas.test"\nlisten_vip = "10.20.0.53"\ntcp = true\n' >> "$WORK/$label.toml"
  done
fi


# Create isolated network namespaces and underlay veth link.
ip netns add "$CORE_NS"
CORE_NS_CREATED=1
ip netns add "$EDGE_NS"
EDGE_NS_CREATED=1
# This candidate negotiates IPv4 only. Disable automatic IPv6 link-local/DAD
# traffic in these disposable namespaces before any interfaces are brought up.
for ns in "$CORE_NS" "$EDGE_NS"; do
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.default.disable_ipv6=1
done
ip link add "$HOST_CORE" type veth peer name "$HOST_EDGE"
VETH_CREATED=1
ip link set "$HOST_CORE" netns "$CORE_NS"
ip link set "$HOST_EDGE" netns "$EDGE_NS"
ip netns exec "$CORE_NS" ip link set "$HOST_CORE" name veth-core
ip netns exec "$EDGE_NS" ip link set "$HOST_EDGE" name veth-edge

ip netns exec "$CORE_NS" ip link set lo up
ip netns exec "$CORE_NS" ip addr add 192.0.2.1/24 dev veth-core
ip netns exec "$CORE_NS" ip link set veth-core up

ip netns exec "$EDGE_NS" ip link set lo up
ip netns exec "$EDGE_NS" ip addr add 192.0.2.2/24 dev veth-edge
ip netns exec "$EDGE_NS" ip link set veth-edge up

if [[ ${BOREAS_NETNS_POOL_CUTOVER:-0} == 1 ]]; then
  source "$(dirname "$PERF_SCRIPT")/netns_pool_cutover.sh"
  # Inherit ERR inside the fixture functions so a failed assertion prints
  # the live daemon errors before EXIT removes the namespaces and logs.
  set -E
  pool_cutover_matrix "$POLICY_FIXTURE_DIR"
  exit 0
fi

if [[ "$DNS_REPLICAS" == 1 ]]; then
  # Sources the dedicated cases after ordinary PKI, policy and netns setup.
  source "$(dirname "$PERF_SCRIPT")/netns_dns_replica.sh"
  dns_replica_matrix
  exit 0
fi

run_hook setup

if [[ "$PUBLIC_DNS" != 0 ]]; then
  # Both underlay interfaces join only these disposable namespaces, with no
  # default route. The upstream binds to Core loopback, never host loopback.
  for ns in "$CORE_NS" "$EDGE_NS"; do
    default_routes=$(ip -n "$ns" route show default)
    if [[ -n "$default_routes" ]]; then
      echo "ERROR: unexpected default route in $ns" >&2
      exit 1
    fi
  done
  ip netns exec "$CORE_NS" python3 "$PUBLIC_DNS_FIXTURE" upstream "$PUBLIC_DNS" "$TRUST_CASE" "$UPSTREAM_DIR" \
    > "$UPSTREAM_DIR/server.log" 2>&1 &
  upstream_pid=$!
  for _ in $(seq 1 80); do
    if [[ -f "$UPSTREAM_DIR/ready" ]]; then break; fi
    if ! kill -0 "$upstream_pid" 2>/dev/null; then break; fi
    sleep 0.05
  done
  if [[ ! -f "$UPSTREAM_DIR/ready" ]]; then
    cat "$UPSTREAM_DIR/server.log" >&2
    echo 'ERROR: public DNS loopback upstream not ready' >&2
    exit 1
  fi
fi

# Optional netem impairment is scoped to the two disposable underlay devices.
# No host qdisc or global sysctl is touched.
#
# The delay is installed on BOTH underlay devices, and a round trip crosses each
# device once, so the effective base RTT is twice the per-device one-way delay.
# Earlier logs labelled the per-device value as "RTT", which understated the real
# base RTT by half. Both numbers are printed so the evidence names what it is, and
# the measured overlay ping is required to land near the effective RTT (see the
# ping check) so a run where netem silently failed to apply cannot pass.
if [[ -n "${BOREAS_NETEM_RTT_MS:-}" ]]; then
  if ! [[ "${BOREAS_NETEM_RTT_MS}" =~ ^[0-9]+$ ]]; then
    echo "ERROR: BOREAS_NETEM_RTT_MS must be an integer number of milliseconds" >&2
    exit 1
  fi
  for spec in "$CORE_NS:veth-core" "$EDGE_NS:veth-edge"; do
    ns="${spec%%:*}"
    dev="${spec##*:}"
    if [[ "$WAN_TUNED" == 1 && "${BOREAS_NETEM_RATE_MBIT:-unlimited}" == unlimited ]]; then
      # A finite large queue can hold the delay line without the default
      # 1000-packet queue acting as an accidental bandwidth cap.
      ip netns exec "$ns" tc qdisc add dev "$dev" root handle 1: netem \
        limit 32768 delay "${BOREAS_NETEM_RTT_MS}ms" loss "${BOREAS_NETEM_LOSS_PERCENT:-0}%"
    else
      ip netns exec "$ns" tc qdisc add dev "$dev" root handle 1: netem \
        delay "${BOREAS_NETEM_RTT_MS}ms" loss "${BOREAS_NETEM_LOSS_PERCENT:-0}%" \
        rate "${BOREAS_NETEM_RATE_MBIT:-1000}mbit"
    fi
  done
  NETEM_EFFECTIVE_RTT_MS=$(( BOREAS_NETEM_RTT_MS * 2 ))
  echo "netem_one_way_per_device_ms=${BOREAS_NETEM_RTT_MS}"
  echo "netem_devices=2"
  echo "netem_effective_rtt_ms=${NETEM_EFFECTIVE_RTT_MS}"
  # Floor: the measured average must reach at least 60% of the effective RTT, so
  # the impairment is shown to be in effect. The existing ceiling still bounds it.
  export BOREAS_MIN_PING_MS=$(( NETEM_EFFECTIVE_RTT_MS * 60 / 100 ))
fi

if [[ "$WAN_TUNED" == 1 ]]; then
  # Configuration applies to both overlay TCP and underlay TCP sockets created
  # in these disposable namespaces. The advertised window is still dynamic.
  for spec in "$CORE_NS:veth-core" "$EDGE_NS:veth-edge"; do
    ns="${spec%%:*}"
    dev="${spec##*:}"
    if ! ip netns exec "$ns" sysctl -w net.ipv4.tcp_congestion_control=bbr; then
      echo 'ERROR: BBR is unavailable on this runner; refusing to benchmark with another algorithm' >&2
      exit 1
    fi
    ip netns exec "$ns" sysctl -w 'net.ipv4.tcp_rmem=4096 33554432 33554432' \
      'net.ipv4.tcp_wmem=4096 33554432 33554432' net.ipv4.tcp_moderate_rcvbuf=1
    for key in tcp_rmem tcp_wmem; do
      read -r minimum initial maximum < <(ip netns exec "$ns" sysctl -n "net.ipv4.$key")
      [[ "$minimum" == 4096 && "$initial" == 33554432 && "$maximum" == 33554432 ]]
    done
    [[ "$(ip netns exec "$ns" sysctl -n net.ipv4.tcp_congestion_control)" == bbr ]]
    [[ "$(ip netns exec "$ns" sysctl -n net.ipv4.tcp_moderate_rcvbuf)" == 1 ]]
    if [[ -n "${BOREAS_NETEM_RTT_MS:-}" ]]; then
      ip netns exec "$ns" tc qdisc add dev "$dev" parent 1:1 handle 2: fq limit 32768
    else
      ip netns exec "$ns" tc qdisc add dev "$dev" root fq
    fi
    printf 'tcp_benchmark_namespace=%s congestion=bbr pacing=fq auto_buffer_default_and_max_bytes=33554432\n' "$ns"
    ip netns exec "$ns" tc qdisc show dev "$dev"
  done
  if [[ -n "${BOREAS_NETEM_RTT_MS:-}" ]]; then
    printf 'netem_rate_mbit=%s\n' "${BOREAS_NETEM_RATE_MBIT:-unlimited}"
  fi
fi

# Bounded diagnostic sampling starts before the daemons so a run that never
# connects still leaves underlay transport evidence; it gates nothing.
start_underlay_telemetry_samplers

# Opt-in caller regression: real 307 followed by a fresh WSS connection.
# Preserve the logical Host/SNI and bridge /tunnel to the real PQ/E2E daemon.
CORE_LISTEN_PORT=8443
if [[ "${BOREAS_NETNS_WS_REDIRECT:-0}" == 1 ]]; then
  [[ "$TRANSPORT" == cdn-wss ]] || { echo 'redirect fixture requires cdn-wss' >&2; exit 1; }
  CORE_LISTEN_PORT=9443
  ip netns exec "$CORE_NS" python3 "$(dirname "$PERF_SCRIPT")/netns_ws_redirect_fixture.py" \
    --address 192.0.2.1 --material "$CORE_MAT" --ready "$WORK/redirect.ready" \
    --log "$WORK/redirect.log" >"$WORK/redirect.out" 2>"$WORK/redirect.err" &
  for _ in $(seq 1 80); do [[ -f "$WORK/redirect.ready" ]] && break; sleep 0.05; done
  test -f "$WORK/redirect.ready"
fi

# Start Core daemon inside CORE_NS (creates real /dev/net/tun `btun0`).
mono_ms CORE_LAUNCH_MS || CORE_LAUNCH_MS=''
run_node "$CORE_NS" "$BIN" daemon serve \
  --transport "$TRANSPORT" --ws-path "${BOREAS_TEST_WS_PATH:-/tunnel}" \
  --config "$WORK/core.toml" \
  --material-dir "$CORE_MAT" \
  --status-state-file "$CORE_STATE/status.state" \
  --status-state-owner-uid "$STATE_OWNER_UID" \
  "${CORE_POLICY_ARGS[@]}" "${CORE_DNS_ARGS[@]}" \
  --listen "192.0.2.1:${CORE_LISTEN_PORT:-8443}" "${WSS_FALLBACK_ARGS[@]}" \
  --tun-name "btun0" "${TUN_GSO_ARGS[@]}" "${ACTIVE_LANE_ARGS[@]}" \
  --mtu "$TUN_MTU" \
  --max-seconds "$CORE_LIFETIME_SECONDS" \
  > "$WORK/core.out" 2> "$WORK/core.err" &
echo $! > "$WORK/core.pid"

if [[ "$PUBLIC_DNS" != 0 && "$PUBLIC_DNS_CASE" == no-grant ]]; then
  for _ in $(seq 1 80); do
    if ! kill -0 "$(<"$WORK/core.pid")" 2>/dev/null; then break; fi
    sleep 0.05
  done
  if kill -0 "$(<"$WORK/core.pid")" 2>/dev/null || wait "$(<"$WORK/core.pid")"; then
    echo 'ERROR: Core must refuse public DNS without its signed grant' >&2
    exit 1
  fi
  grep -F 'this Core generation lacks a current DNS PublicForward grant' "$WORK/core.err"
  touch "$UPSTREAM_DIR/probe-done"
  if ! wait "$upstream_pid"; then
    cat "$UPSTREAM_DIR/server.log" >&2
    exit 1
  fi
  [[ ! -e "$UPSTREAM_DIR/wire.log" ]]
  echo "public_dns[$PUBLIC_DNS/no-grant]=startup_rejected_without_upstream"
  exit 0
fi

# Wait for Core `btun0` to appear, then assign permanent VIP 10.20.1.1 and peer route.
CORE_TUN_STATE=timeout
for _ in $(seq 1 80); do
  if ip netns exec "$CORE_NS" ip link show btun0 >/dev/null 2>&1; then
    CORE_TUN_STATE=observed
    break
  fi
  sleep 0.05
done
mono_ms CORE_TUN_MS || CORE_TUN_MS=''
record_stage core_launch_to_tun_observed "$CORE_LAUNCH_MS" "$CORE_TUN_MS" "$CORE_TUN_STATE"
probe_ctl_state core_tun_observed core "$CORE_STATE/control.sock"
ip netns exec "$CORE_NS" ip addr add 10.20.1.1/32 dev btun0
ip netns exec "$CORE_NS" ip link set btun0 up
ip netns exec "$CORE_NS" ip route add 10.20.1.2/32 dev btun0
if [[ "$WSS_FALLBACK" == 1 ]]; then
  # This is a separate browser connection, before the real Edge tunnel starts.
  # It verifies the same daemon/certificate and proves no listener exit.
  ip netns exec "$EDGE_NS" python3 "$(dirname "$PERF_SCRIPT")/netns_wss_fallback_probe.py" \
    --ca "$EDGE_MAT/outer-ca.pem" \
    --asset "$(dirname "$PERF_SCRIPT")/../../crates/boreas-tunnel/assets/wss-fallback.html" \
    --address 192.0.2.1 --port "${CORE_LISTEN_PORT:-8443}"
  kill -0 "$(<"$WORK/core.pid")"
  [[ -f "$WORK/core.err" ]]
  ! grep -F 'local ingress failure' "$WORK/core.err"
fi

# Start Edge daemon inside EDGE_NS (creates real /dev/net/tun `btun0` and dials 192.0.2.1:8443).
mono_ms EDGE_LAUNCH_MS || EDGE_LAUNCH_MS=''
run_node "$EDGE_NS" "$BIN" daemon connect \
  --transport "$TRANSPORT" --ws-path "${BOREAS_TEST_EDGE_WS_PATH:-${BOREAS_TEST_WS_PATH:-/tunnel}}" \
  --config "$WORK/edge.toml" \
  --material-dir "$EDGE_MAT" \
  --status-state-file "$EDGE_STATE/status.state" \
  --status-state-owner-uid "$STATE_OWNER_UID" \
  "${EDGE_POLICY_ARGS[@]}" "${EDGE_DNS_ARGS[@]}" \
  --connect "192.0.2.1:8443" \
  --tls-name "wss.boreas.test" \
  --ws-host "wss.boreas.test:8443" \
  --tun-name "btun0" "${TUN_GSO_ARGS[@]}" "${ACTIVE_LANE_ARGS[@]}" \
  --mtu "$TUN_MTU" \
  --max-seconds "$EDGE_LIFETIME_SECONDS" \
  > "$WORK/edge.out" 2> "$WORK/edge.err" &
echo $! > "$WORK/edge.pid"

EDGE_TUN_STATE=timeout
for _ in $(seq 1 80); do
  if ip netns exec "$EDGE_NS" ip link show btun0 >/dev/null 2>&1; then
    EDGE_TUN_STATE=observed
    break
  fi
  sleep 0.05
done
mono_ms EDGE_TUN_MS || EDGE_TUN_MS=''
record_stage edge_launch_to_tun_observed "$EDGE_LAUNCH_MS" "$EDGE_TUN_MS" "$EDGE_TUN_STATE"
probe_ctl_state edge_tun_observed edge "$EDGE_STATE/control.sock"
ip netns exec "$EDGE_NS" ip addr add 10.20.1.2/32 dev btun0
ip netns exec "$EDGE_NS" ip link set btun0 up
ip netns exec "$EDGE_NS" ip route add 10.20.1.1/32 dev btun0
if [[ "$PRIVATE_DNS" == 1 ]]; then
  # Force the full signed answer to span multiple TCP segments.
  ip -n "$EDGE_NS" route add 10.20.0.53/32 dev btun0 src 10.20.1.2 advmss 600
fi

run_hook ready

# Wait until `boreas ctl status` reports `daemon_connected:true` on both nodes.
# Timing and ctl-state probes bracket this fixed loop at its boundaries only:
# the poll count, interval and daemon deadlines stay exactly as before.
probe_ctl_state connected_wait_start core "$CORE_STATE/control.sock"
probe_ctl_state connected_wait_start edge "$EDGE_STATE/control.sock"
mono_ms CONNECTED_WAIT_START_MS || CONNECTED_WAIT_START_MS=''
CONNECTED=0
CONNECTED_POLLS=100
if [[ "$ACTIVE_LANES" != 0 ]]; then CONNECTED_POLLS=920; fi
for _ in $(seq 1 "$CONNECTED_POLLS"); do
  if "$BIN" ctl status --socket "$EDGE_STATE/control.sock" 2>/dev/null | grep -q '"daemon_connected":true' &&
     { [[ "$ACTIVE_LANES" == 0 ]] || "$BIN" ctl status --socket "$CORE_STATE/control.sock" 2>/dev/null | grep -q '"daemon_connected":true'; }; then
    CONNECTED=1
    break
  fi
  sleep 0.05
done
mono_ms CONNECTED_WAIT_END_MS || CONNECTED_WAIT_END_MS=''
CONNECTED_RESULT=failure
if [[ "$CONNECTED" -eq 1 ]]; then
  CONNECTED_RESULT=success
fi
record_stage edge_launch_to_connected "$EDGE_LAUNCH_MS" "$CONNECTED_WAIT_END_MS" "$CONNECTED_RESULT"
record_stage edge_tun_to_connected "$EDGE_TUN_MS" "$CONNECTED_WAIT_END_MS" "$CONNECTED_RESULT"
record_stage connected_wait "$CONNECTED_WAIT_START_MS" "$CONNECTED_WAIT_END_MS" "$CONNECTED_RESULT"
probe_ctl_state connected_result core "$CORE_STATE/control.sock"
probe_ctl_state connected_result edge "$EDGE_STATE/control.sock"
report_startup_timings
if [[ "$CONNECTED" -ne 1 ]]; then
  report_diagnostic_timing
  echo "ERROR: Edge daemon never reached connected state" >&2
  report_failure_evidence
  exit 1
fi

if [[ "$PUBLIC_DNS" != 0 ]]; then
  if ! ip netns exec "$EDGE_NS" python3 "$PUBLIC_DNS_FIXTURE" probe "$PUBLIC_DNS" "$TRUST_CASE" "$UPSTREAM_DIR" ||
     ! wait "$upstream_pid"; then
    cat "$UPSTREAM_DIR/server.log" >&2
    report_failure_evidence
    exit 1
  fi
  for ns in "$CORE_NS" "$EDGE_NS"; do
    udp_sockets=$(ip netns exec "$ns" ss -Huan)
    dns_listeners=$(ip netns exec "$ns" ss -Hltn 'sport = :53')
    if [[ -n "$udp_sockets" || -n "$dns_listeners" ]]; then
      printf 'ERROR: unexpected DNS sockets in %s\n%s\n%s\n' "$ns" "$udp_sockets" "$dns_listeners" >&2
      exit 1
    fi
  done
  if [[ "$TRUST_CASE" == good ]]; then
    echo "public_dns[$PUBLIC_DNS/$TRUST_CASE]=authenticated_udp_tcp_no_leak_no_fallback"
  else
    echo "public_dns[$PUBLIC_DNS/$TRUST_CASE]=tls_rejected_before_query_no_fallback"
  fi
  exit 0
fi

if [[ "$PRIVATE_DNS" == 1 ]]; then
  if ! ip netns exec "$EDGE_NS" python3 "$DNS_FIXTURE" probe; then
    report_failure_evidence
    exit 1
  fi
  # The query client has already closed its UDP socket. Neither daemon needs
  # a kernel UDP socket or a kernel TCP listener for the reserved DNS VIP.
  for ns in "$CORE_NS" "$EDGE_NS"; do
    udp_sockets=$(ip netns exec "$ns" ss -Huan)
    dns_listeners=$(ip netns exec "$ns" ss -Hltn 'sport = :53')
    if [[ -n "$udp_sockets" || -n "$dns_listeners" ]]; then
      echo "ERROR: unexpected kernel UDP socket or TCP/53 listener in $ns" >&2
      printf '%s\n' "$udp_sockets" "$dns_listeners" >&2
      exit 1
    fi
  done
  echo 'private_dns_socket_audit=no_udp_socket_or_tcp53_listener_observed'
  ip netns exec "$EDGE_NS" ping -c 2 -W 2 -I 10.20.1.2 10.20.1.1
  # Keep an established DNS TCP stream across pin withdrawal. The client
  # exits on its own bounded timeout if the gate or signaling fails.
  ip netns exec "$EDGE_NS" python3 "$DNS_FIXTURE" withdrawal \
    "$WORK/dns-client-ready" "$WORK/dns-client-withdrawn" &
  dns_client_pid=$!
  for _ in $(seq 1 60); do
    if [[ -f "$WORK/dns-client-ready" ]]; then break; fi
    sleep 0.05
  done
  if [[ ! -f "$WORK/dns-client-ready" ]]; then
    echo 'ERROR: DNS TCP stream not established before pin withdrawal' >&2
    exit 1
  fi
  # Withdraw the independently mounted pin while the circuit is active.
  # A successful clean exit is wrong; require a real DNS invalidation reason.
  mv "$DNS_PIN" "$DNS_PIN.withdrawn"
  for _ in $(seq 1 60); do
    if ! kill -0 "$(<"$WORK/core.pid")" 2>/dev/null; then break; fi
    sleep 0.05
  done
  if kill -0 "$(<"$WORK/core.pid")" 2>/dev/null; then
    echo 'ERROR: Core did not halt after DNS pin withdrawal' >&2
    exit 1
  fi
  if wait "$(<"$WORK/core.pid")"; then
    echo 'ERROR: DNS pin withdrawal reported a clean Core exit' >&2
    exit 1
  fi
  if [[ "$(<"$WORK/core.err")" != *'private DNS authorization lost'* ]]; then
    echo 'ERROR: missing Core DNS invalidation reason' >&2
    exit 1
  fi
  echo 'private_dns_pin_withdrawal=core_halted_fail_closed'
  touch "$WORK/dns-client-withdrawn"
  wait "$dns_client_pid"
  exit 0
fi

if [[ "$ACTIVE_LANES" != 0 ]]; then
  snapshot_lanes() {
    local role state
    for role in core edge; do
      state="$CORE_STATE"
      if [[ "$role" == edge ]]; then state="$EDGE_STATE"; fi
      "$BIN" ctl status --socket "$state/control.sock" > "$WORK/$role-active-$1.json" || return
    done
  }
  await_probe() {
    for _ in $(seq 1 500); do
      if [[ -f "$WORK/$1" ]]; then return; fi
      if ! kill -0 "$probe_server" "$probe_client" 2>/dev/null; then break; fi
      sleep 0.02
    done
    echo "ERROR: multi-active probe did not complete phase $1" >&2
    return 1
  }
  edge_underlay_sockets() {
    timeout 5 ip netns exec "$EDGE_NS" ss -Hnte state established dst 192.0.2.1:8443 |
      python3 -c 'import re, sys
sockets = []
for line in sys.stdin:
    # Socket cookie distinguishes actual kernel sockets even if a source port is reused.
    port = re.search(r"\b192\.0\.2\.2:([0-9]+)\b", line).group(1)
    cookie = re.search(r"\bsk:([0-9a-f]+)\b", line).group(1)
    sockets.append(f"{port} {cookie}")
for row in sorted(sockets):
    print(row)'
  }
  snapshot_lanes initial
  edge_underlay_sockets > "$WORK/underlay-initial"
  [[ "$(wc -l < "$WORK/underlay-initial")" -eq "$ACTIVE_LANES" ]]
  echo "distinct_established_underlay_sockets=$ACTIVE_LANES"
  PROBE="$(dirname "$PERF_SCRIPT")/netns_multi_active_probe.py"
  ip netns exec "$CORE_NS" timeout 45 python3 "$PROBE" serve 10.20.1.1 10.20.1.2 "$ACTIVE_LANES" "$WORK" &
  probe_server=$!
  probe_ready=0
  for _ in $(seq 1 80); do
    if ip netns exec "$CORE_NS" ss -Hltn sport = :18082 | grep -Fq '10.20.1.1:18082'; then
      probe_ready=1
      break
    fi
    sleep 0.05
  done
  (( probe_ready )) || { echo 'ERROR: multi-active probe listener did not start' >&2; exit 1; }
  ip netns exec "$EDGE_NS" timeout 45 python3 "$PROBE" exercise 10.20.1.2 10.20.1.1 "$ACTIVE_LANES" "$WORK" &
  probe_client=$!
  await_probe baseline-done
  snapshot_lanes baseline

  # Block only *new* Edge SYNs at the Core veth during the degraded phase.
  # Original application connections can progress only on surviving underlay
  # sockets, regardless of how promptly the daemon attempts to dial again.
  ip netns exec "$CORE_NS" tc qdisc add dev veth-core clsact
  ip netns exec "$CORE_NS" tc filter add dev veth-core ingress protocol ip pref 10 flower \
    src_ip 192.0.2.2 dst_ip 192.0.2.1 ip_proto tcp dst_port 8443 tcp_flags 0x02/0x12 action drop
  read -r local_port socket_cookie < "$WORK/underlay-initial"
  [[ "$local_port" =~ ^[0-9]+$ && "$socket_cookie" =~ ^[0-9a-f]+$ ]]
  # Apply SOCK_DESTROY only to one fixture-owned underlay TCP connection,
  # once on each side so neither kernel waits for a retransmit timeout.
  timeout 5 ip netns exec "$EDGE_NS" ss -K src "192.0.2.2:$local_port" dst 192.0.2.1:8443
  timeout 5 ip netns exec "$CORE_NS" ss -K src 192.0.2.1:8443 dst "192.0.2.2:$local_port"
  python_status_check() {
    python3 - "$ACTIVE_LANES" "$WORK" "$1" <<'PYNETNS'
import json
from pathlib import Path
import sys

count, work, phase = int(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]

def load(role, name):
    return json.loads((work / f"{role}-active-{name}.json").read_text())

def bars(status, metric, ready):
    assert status[metric] == ready, status
    assert status["daemon_connected"] and status["status_fresh"], status
    assert status["security_mode"] == "e2e-required" and status["path_epoch"] == 1, status
    assert status["failover_events"] == 0 and status["standby_ready"] is False, status
    lanes = status["multi_active_lanes"]
    assert [row["lane"] for row in lanes] == list(range(1, count + 1)), lanes
    assert sum(row["ready"] for row in lanes) == ready, lanes
    return lanes

def progressed(before, after):
    return all(after[key] > before[key] for key in ("rx_packets", "tx_packets"))

losses, generations = [], []
for role, metric in (("core", "inbound_connections"), ("edge", "outbound_upstreams")):
    initial = bars(load(role, "initial"), metric, count)
    baseline = bars(load(role, "baseline"), metric, count)
    assert all(row["generation"] == 1 for row in initial + baseline), (initial, baseline)
    # Counters start at zero, but the initial snapshot need not precede all SYNs in future fixtures.
    assert all(min(row["rx_packets"], row["tx_packets"]) > 0 for row in baseline), baseline
    degraded = bars(load(role, "degraded"), metric, count - 1)
    missing, = (i for i, row in enumerate(degraded) if not row["ready"])
    assert all(row["generation"] == 1 for row in degraded), degraded
    losses.append(missing)
    if phase != "degraded":
        after = bars(load(role, "survivors"), metric, count - 1)
        assert not after[missing]["ready"] and all(row["generation"] == 1 for row in after), after
        assert all(progressed(row, after[i]) for i, row in enumerate(degraded) if i != missing), after
    if phase in ("replaced", "fresh"):
        restored = bars(load(role, "replaced"), metric, count)
        assert restored[missing]["generation"] > 1, restored
        assert all(row["generation"] == 1 for i, row in enumerate(restored) if i != missing), restored
        generations.append(restored[missing]["generation"])
    if phase == "fresh":
        tested = bars(load(role, "fresh"), metric, count)
        assert [row["generation"] for row in tested] == [row["generation"] for row in restored], tested
        assert progressed(restored[missing], tested[missing]), (restored, tested)
assert losses[0] == losses[1], losses
if generations:
    assert generations[0] == generations[1], generations
print(losses[0] + 1)
PYNETNS
  }
  wait_for_lanes() {
    for _ in $(seq 1 350); do
      if snapshot_lanes "$1" && python_status_check "$1" > "$WORK/$1.next" 2> "$WORK/lane-status.err"; then
        return
      fi
      sleep 0.04
    done
    cat "$WORK/lane-status.err" >&2
    echo "ERROR: multi-active status did not reach $1" >&2
    return 1
  }
  wait_for_lanes degraded
  edge_underlay_sockets > "$WORK/underlay-degraded"
  python3 - "$WORK" "$local_port" <<'PYNETNS'
from pathlib import Path
import sys
work = Path(sys.argv[1])
before = (work / "underlay-initial").read_text().splitlines()
after = (work / "underlay-degraded").read_text().splitlines()
assert len(set(before)) == len(before), before
assert after == [row for row in before if row.split()[0] != sys.argv[2]], (before, after)
PYNETNS
  mv -- "$WORK/degraded.next" "$WORK/degraded"
  await_probe degraded-done
  snapshot_lanes survivors
  python_status_check survivors >/dev/null
  echo 'multi_active_lane_loss=healthy_circuit_forwarding'

  ip netns exec "$CORE_NS" tc qdisc del dev veth-core clsact
  wait_for_lanes replaced
  edge_underlay_sockets > "$WORK/underlay-replaced"
  python3 - "$WORK" <<'PYNETNS'
from pathlib import Path
import sys
work = Path(sys.argv[1])
survivors = set((work / "underlay-degraded").read_text().splitlines())
restored = set((work / "underlay-replaced").read_text().splitlines())
assert survivors < restored and len(restored) == len(survivors) + 1, (survivors, restored)
new_socket, = restored - survivors
initial_cookies = {row.split()[1] for row in (work / "underlay-initial").read_text().splitlines()}
assert new_socket.split()[1] not in initial_cookies, (new_socket, initial_cookies)
PYNETNS
  mv -- "$WORK/replaced.next" "$WORK/replaced"
  wait "$probe_client"
  wait "$probe_server"
  [[ -f "$WORK/fresh-done" && -f "$WORK/finish" && ! -e "$WORK/lost-delivered" ]]
  snapshot_lanes fresh
  python_status_check fresh >/dev/null
  echo 'multi_active_lane_replacement=fresh_authenticated_circuit'
  if [[ "${BOREAS_NETNS_WS_REDIRECT:-0}" == 1 ]]; then
    python3 -c 'import pathlib,sys; rows=pathlib.Path(sys.argv[1]).read_text().splitlines(); expected=int(sys.argv[2])+1; assert rows.count("redirect") >= expected; assert rows.count("forward") >= expected; print("redirect_multi_active=all-initial-and-replacement-lanes-used-fresh-wss-sockets")' "$WORK/redirect.log" "$ACTIVE_LANES"
  fi
  exit 0
fi

# Exercise sparse ICMP traffic and reject the former fixed 25 ms polling delay.
# A packet-loss or latency failure is recorded but does not prevent the
# full-duplex probe from running; the final exit remains nonzero.
if [[ "${BOREAS_TEST_WS_IDLE_SECONDS:-0}" != 0 ]]; then
  echo "=== idle WSS keepalive then resume (${BOREAS_TEST_WS_IDLE_SECONDS}s) ==="
  sleep "$BOREAS_TEST_WS_IDLE_SECONDS"
  kill -0 "$(<"$WORK/core.pid")" "$(<"$WORK/edge.pid")"
fi
PING_FAILED=0
if ! ip netns exec "$EDGE_NS" ping -c 10 -i 0.1 -W 2 -I 10.20.1.2 10.20.1.1 | tee "$WORK/ping.log"; then
  PING_FAILED=1
  echo "WARNING: overlay ping exited nonzero; preserving its output as failure evidence" >&2
fi
if ! python3 - "$WORK/ping.log" <<'PY'
import os
import re
import sys

limit = float(os.environ.get("BOREAS_MAX_PING_MS", "15.0"))
# Optional floor. Set only when netem is applied, to prove the impairment took
# effect; unset for the unimpaired smoke, which keeps its ceiling-only check.
floor_text = os.environ.get("BOREAS_MIN_PING_MS", "").strip()
floor = float(floor_text) if floor_text else None

text = open(sys.argv[1], encoding="utf-8").read()
problems = []

loss_match = re.search(r"([0-9]+(?:\.[0-9]+)?)% packet loss", text)
if loss_match is None:
    problems.append("could not parse ping packet-loss statistics")
else:
    loss = float(loss_match.group(1))
    print(f"overlay_ping_loss_percent={loss:.3f}")
    if loss != 0:
        problems.append(f"overlay packet loss {loss:.3f}% exceeds 0%")

match = re.search(r"= ([0-9.]+)/([0-9.]+)/([0-9.]+)/[0-9.]+ ms", text)
if match is None:
    print("overlay_ping_average_ms=unavailable")
    print("overlay_ping_max_ms=unavailable")
    problems.append("could not parse ping RTT statistics")
else:
    minimum, average, maximum = map(float, match.groups())
    print(f"overlay_ping_average_ms={average:.3f}")
    print(f"overlay_ping_max_ms={maximum:.3f}")
    if floor is not None and average < floor:
        problems.append(
            f"overlay RTT avg={average:.3f} ms is below the {floor:.3f} ms impairment floor; netem did not take effect"
        )
    if average > limit or maximum > limit:
        problems.append(
            f"overlay RTT avg={average:.3f} ms max={maximum:.3f} ms exceeds {limit:.3f} ms regression bound"
        )

if problems:
    for problem in problems:
        print(f"overlay_ping_failure: {problem}", file=sys.stderr)
    raise SystemExit(1)
PY
then
  PING_FAILED=1
fi
if (( PING_FAILED )); then
  record_failure "overlay ping: packet loss or latency regression bound failed"
  report_daemon_state
fi

run_multistream_round() {
  local flows="$1" ready=0 failed=0 worker label
  local -a pids=() labels=(receiver-core receiver-edge sender-edge sender-core)
  local -a directions=(edge_to_core core_to_edge edge_to_core core_to_edge)
  echo "multistream_round_application_streams_per_direction=$flows"
  ip netns exec "$CORE_NS" python3 "$PERF_SCRIPT" multistream-receive "$flows" 10.20.1.1 \
    > "$WORK/multistream-receiver-core.log" 2>&1 &
  pids+=("$!")
  ip netns exec "$EDGE_NS" python3 "$PERF_SCRIPT" multistream-receive "$flows" 10.20.1.2 \
    > "$WORK/multistream-receiver-edge.log" 2>&1 &
  pids+=("$!")
  for _ in $(seq 1 40); do
    if ip netns exec "$CORE_NS" ss -Hltn sport = :18082 | grep -Fq '10.20.1.1:18082' &&
       ip netns exec "$EDGE_NS" ss -Hltn sport = :18082 | grep -Fq '10.20.1.2:18082'; then
      ready=1
      break
    fi
    sleep 0.05
  done
  if (( ready )); then
    ip netns exec "$EDGE_NS" python3 "$PERF_SCRIPT" multistream-send "$flows" 10.20.1.2 10.20.1.1 \
      > "$WORK/multistream-sender-edge.log" 2>&1 &
    pids+=("$!")
    ip netns exec "$CORE_NS" python3 "$PERF_SCRIPT" multistream-send "$flows" 10.20.1.1 10.20.1.2 \
      > "$WORK/multistream-sender-core.log" 2>&1 &
    pids+=("$!")
  else
    echo 'ERROR: both multistream receivers did not reach TCP LISTEN' >&2
    return 2  # EXIT cleanup reaps the live workers.
  fi
  for worker in "${!pids[@]}"; do
    label="${labels[$worker]}"
    if ! wait "${pids[$worker]}"; then
      echo "ERROR: multistream $label exited nonzero" >&2
      failed=1
    fi
    echo "--- multistream $flows ${directions[$worker]} $label ---"
    cat "$WORK/multistream-$label.log" || failed=1
  done
  return "$failed"
}

if [[ "${BOREAS_NETNS_MULTISTREAM:-0}" == 1 ]]; then
  # One daemon pair / one candidate / one netem profile. No throughput floor
  # from the legacy probe is applied to this opt-in receiver-window evidence.
  # Attempt both bounded rounds so a failure doesn't hide the other sample.
  for flows in 1 4; do
    multistream_rc=0
    run_multistream_round "$flows" || multistream_rc=$?
    if (( multistream_rc == 2 )); then
      report_failure_evidence
      exit 1
    elif (( multistream_rc != 0 )); then
      record_failure "application TCP probe with $flows stream(s) per direction failed"
    fi
  done
  stop_underlay_telemetry_samplers
  report_underlay_telemetry
else
# The sampling window brackets the probe: it opens immediately before the four
# probe workers start and closes after all four have been reaped. Only the
# recorded `$!` PIDs (the wrapper chain that ends in `exec` of the daemon) are
# candidates; the sampler verifies starttime and exe identity on every sample and
# reports `unmeasured` when that evidence does not hold, so no wrapper, probe
# worker or recycled PID can be reported as the daemon.
start_resource_sampler "$(cat "$WORK/core.pid")" "$(cat "$WORK/edge.pid")"

# The kernel TCP telemetry window opens on the same established underlay pair and
# is captured before the first probe worker starts.
capture_ss_snapshot before

# Send 8 MiB in each direction at the same time and authenticate both payloads
# with independent SHA-256 digests. This exercises full-duplex progress rather
# than only a one-way throughput happy path; it is not a public-network SLA.
ip netns exec "$CORE_NS" python3 "$PERF_SCRIPT" receive 10.20.1.1 10.20.1.2 > "$WORK/perf-receiver-core.log" 2>&1 &
echo $! > "$WORK/perf-receiver-core.pid"
ip netns exec "$EDGE_NS" python3 "$PERF_SCRIPT" receive 10.20.1.2 10.20.1.1 > "$WORK/perf-receiver-edge.log" 2>&1 &
echo $! > "$WORK/perf-receiver-edge.pid"
# Both listeners must actually be bound before either sender starts. A fixed
# sleep made slow runner scheduling look like transport connection failure.
probe_listeners_ready=0
for _ in $(seq 1 40); do
  if ip netns exec "$CORE_NS" ss -Hltn sport = :18080 | grep -q '10\.20\.1\.1:18080' &&
     ip netns exec "$EDGE_NS" ss -Hltn sport = :18080 | grep -q '10\.20\.1\.2:18080'; then
    probe_listeners_ready=1
    break
  fi
  sleep 0.05
done
if (( ! probe_listeners_ready )); then
  echo 'ERROR: probe infrastructure: both receivers did not reach TCP LISTEN' >&2
  report_failure_evidence
  exit 1
fi
ip netns exec "$EDGE_NS" python3 "$PERF_SCRIPT" send 10.20.1.2 10.20.1.1 > "$WORK/perf-sender-edge.log" 2>&1 &
echo $! > "$WORK/perf-sender-edge.pid"
ip netns exec "$CORE_NS" python3 "$PERF_SCRIPT" send 10.20.1.1 10.20.1.2 > "$WORK/perf-sender-core.log" 2>&1 &
echo $! > "$WORK/perf-sender-core.pid"
PERF_WORKER_FAILED=0
if ! wait "$(cat "$WORK/perf-sender-edge.pid")"; then
  echo "ERROR: edge_to_core sender exited nonzero" >&2
  PERF_WORKER_FAILED=1
fi
if ! wait "$(cat "$WORK/perf-sender-core.pid")"; then
  echo "ERROR: core_to_edge sender exited nonzero" >&2
  PERF_WORKER_FAILED=1
fi
if ! wait "$(cat "$WORK/perf-receiver-core.pid")"; then
  echo "ERROR: core receiver exited nonzero" >&2
  PERF_WORKER_FAILED=1
fi
if ! wait "$(cat "$WORK/perf-receiver-edge.pid")"; then
  echo "ERROR: edge receiver exited nonzero" >&2
  PERF_WORKER_FAILED=1
fi
# All four probe workers are reaped, so the transfer is complete: snapshot the
# same underlay sockets again, then close the sampling window through the
# sentinel and join the child before any later exit, and report the measured
# CPU/RSS evidence (no threshold applied).
capture_ss_snapshot after
stop_underlay_telemetry_samplers
stop_resource_sampler
report_resource_evidence
report_ss_evidence
report_underlay_telemetry
if (( PERF_WORKER_FAILED )); then
  # Do not treat a sender's JSON as valid throughput when either worker in
  # that direction failed (for example on a digest or socket error).
  echo "ERROR: overlay perf worker failed; measured throughput is not accepted" >&2
  report_failure_evidence
  exit 1
fi

PERF_RESULT=0
python3 - "$WORK/perf-sender-edge.log" "$WORK/perf-receiver-core.log" \
  "$WORK/perf-sender-core.log" "$WORK/perf-receiver-edge.log" <<'PY' || PERF_RESULT=$?
import json
import math
import os
import re
import sys

labels = ("edge_to_core", "core_to_edge")
minimum = float(os.environ.get("BOREAS_MIN_THROUGHPUT_MBPS", "3.0"))
expected_bytes = int(os.environ.get("BOREAS_PERF_BYTES", str(8 * 1024 * 1024)))
failures = []

for label, sender_path, receiver_path in zip(labels, sys.argv[1::2], sys.argv[2::2]):
    try:
        with open(sender_path, encoding="utf-8") as source:
            result = json.load(source)
        with open(receiver_path, encoding="utf-8") as source:
            receiver = json.load(source)
        if not isinstance(result, dict) or not isinstance(receiver, dict):
            raise ValueError("sender and receiver must each report one JSON object")
    except (OSError, ValueError) as exc:
        print(f"overlay_throughput_{label}_mbps=unavailable")
        failures.append(f"{label} has no complete paired measurement: {exc}")
        continue
    digest = result.get("sha256")
    if (receiver.get("role") != "receiver" or receiver.get("bytes") != expected_bytes
        or not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        or receiver.get("sha256") != digest):
        print(f"overlay_throughput_{label}_mbps=unavailable")
        failures.append(f"{label} receiver byte count or SHA-256 evidence did not match")
        continue
    print(f"overlay_{label}_receiver_integrity=verified")

    # Receiver-only diagnostics; never feed these into the throughput gate.
    # The per-worker JSON files are removed by the fixture's cleanup.
    first_second_status = receiver.get("first_second_status")
    first_second_bytes = receiver.get("first_second_bytes")
    if (first_second_status in ("complete", "incomplete")
        and type(first_second_bytes) is int and 0 < first_second_bytes <= expected_bytes):
        print(f"overlay_{label}_first_second_status={first_second_status}")
        print(f"overlay_{label}_first_second_bytes={first_second_bytes}")
    else:
        print(f"overlay_{label}_first_second_status=unavailable")
        print(f"overlay_{label}_first_second_bytes=unavailable")

    # Optional diagnostic fields never replace the end-to-end regression bound.
    for field in ("connect_seconds", "send_seconds", "digest_seconds", "payload_send_mbps"):
        value = result.get(field)
        if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0:
            print(f"overlay_{label}_{field}={value:.6f}")
        elif field in result:
            print(f"overlay_{label}_{field}=unavailable")
    throughput = result.get("throughput_mbps")
    measured = (
        isinstance(throughput, (int, float))
        and not isinstance(throughput, bool)
        and math.isfinite(throughput)
    )
    if measured:
        print(f"overlay_throughput_{label}_mbps={throughput:.3f}")
    else:
        print(f"overlay_throughput_{label}_mbps=unavailable")
        failures.append(f"{label} has no valid throughput measurement")
    if result.get("bytes") != expected_bytes:
        failures.append(f"{label} transferred {result.get('bytes')} bytes, expected {expected_bytes}")
    if measured and throughput < minimum:
        failures.append(
            f"{label} throughput {throughput:.3f} Mbps is below {minimum:.3f} Mbps regression bound"
        )

# Both direction lines above are printed before any threshold failure exits.
if failures:
    for failure in failures:
        print(f"overlay_perf_failure: {failure}", file=sys.stderr)
    raise SystemExit(1)
PY
if (( PERF_RESULT != 0 )); then
  record_failure 'overlay full-duplex throughput/integrity assertion failed'
  # A diagnostic run still reaps the bounded daemons so their I/O summaries
  # are available on failure. Ordinary smoke keeps the immediate failure path.
  if [[ "${BOREAS_DIAGNOSTIC_TIMING:-}" != 1 ]]; then
    echo "ERROR: ${FAILURES[-1]}" >&2
    report_failure_evidence
    exit 1
  fi
fi

fi  # legacy one-flow probe

CTL_FAILED=0
if CORE_CTL="$("$BIN" ctl status --socket "$CORE_STATE/control.sock" 2>&1)"; then
  echo "Core live ctl: $CORE_CTL"
else
  CTL_FAILED=1
  echo "ERROR: Core ctl status failed: $CORE_CTL" >&2
fi
if EDGE_CTL="$("$BIN" ctl status --socket "$EDGE_STATE/control.sock" 2>&1)"; then
  echo "Edge live ctl: $EDGE_CTL"
else
  CTL_FAILED=1
  echo "ERROR: Edge ctl status failed: $EDGE_CTL" >&2
fi
if (( CTL_FAILED )); then
  record_failure "control status query failed"
fi

DAEMON_FAILED=0
if ! wait "$(cat "$WORK/edge.pid")"; then
  echo "ERROR: Edge daemon exited nonzero" >&2
  DAEMON_FAILED=1
fi
if ! wait "$(cat "$WORK/core.pid")"; then
  echo "ERROR: Core daemon exited nonzero" >&2
  DAEMON_FAILED=1
fi
if (( DAEMON_FAILED )); then
  record_failure "daemon process exited nonzero"
fi

echo " Core exit summary: $(cat "$WORK/core.out")"
echo " Edge exit summary: $(cat "$WORK/edge.out")"
if ! grep -q '"status":"ok"' "$WORK/core.out"; then
  record_failure "Core daemon did not report status ok"
fi
if ! grep -q '"status":"ok"' "$WORK/edge.out"; then
  record_failure "Edge daemon did not report status ok"
fi
if (( ${#FAILURES[@]} > 0 )); then
  echo "ERROR: netns smoke failed ${#FAILURES[@]} assertion(s):" >&2
  for failure in "${FAILURES[@]}"; do
    echo "  - $failure" >&2
  done
  report_failure_evidence
  exit 1
fi
report_diagnostic_timing
if [[ "${BOREAS_NETNS_WS_REDIRECT:-0}" == 1 ]]; then
  python3 -c 'import pathlib,sys; rows=pathlib.Path(sys.argv[1]).read_text().splitlines(); assert rows.count("redirect") >= int(sys.argv[2]); assert rows.count("forward") >= int(sys.argv[2]); print("redirect_callers=real-wss-pq-e2e-final-socket-business-passed")' "$WORK/redirect.log" "$(( ACTIVE_LANES == 0 ? 1 : ACTIVE_LANES ))"
fi
run_hook verify
if [[ "${BOREAS_NETNS_MULTISTREAM:-0}" == 1 ]]; then
  echo 'REAL NETNS PQ768 E2E OVERLAY PING + SAME-CANDIDATE APPLICATION STREAM PROBE SUCCEEDED'
else
  echo "REAL NETNS PQ768 E2E OVERLAY PING + THROUGHPUT SUCCEEDED"
fi
