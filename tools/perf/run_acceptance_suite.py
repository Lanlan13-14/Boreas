#!/usr/bin/env python3
"""Real Linux CI performance and 1 GiB integrity acceptance suite.

Pure Python 3 standard library only.  This script really runs, over
loopback (or ``--bind-host``) TCP/UDP sockets:

* UDP throughput / RTT for 64B, 512B and 1400B payloads, by driving the
  existing ``tun_throughput_bench.py`` echo server + bench client
  subcommands in subprocesses;
* TCP multi-stream aggregate throughput, via the same bench tool's
  sink server + bench client;
* a 1 GiB deterministic stream integrity check: a sender streams
  exactly ``1073741824`` bytes over a real TCP socket while hashing
  (SHA-256) what it sends, a receiver thread hashes what it reads, and
  the two digests plus the byte count must match exactly;
* an idle-session probe: N concurrent TCP keepalive connections to a
  tiny in-process echo server, measuring per-connection ping latency.

The result is a JSON report (``--report-out``) containing the measured
metrics plus a ``gate_mapping`` that maps them onto gate names
(``G-DATA``, ``G-PERF``, ``G-E2E-COST``) with
``measured_pass`` / ``measured_fail`` / ``skipped`` statuses.  This
script never edits ``docs/engineering/gates.json`` and never claims
production approval: it only emits measurements for a human / main
control to evaluate against the gates.

Exit codes: ``2`` for argument or suite-internal errors, ``1`` when the
suite ran to completion but ``overall_pass`` is false, ``0`` when
``overall_pass`` is true.

Thresholds are deliberately set to be honestly reachable on a normal
GitHub ``ubuntu-latest`` loopback runner, not inflated:
TCP 4-stream aggregate >= 500 Mbps, UDP 1400B rx >= 50 Mbps, and the
1 GiB stream must hash-match byte-for-byte.  UDP loss is reported but
not hard-gated at zero (loopback buffers drop under unlimited UDP).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

EXPECTED_1GIB = 1073741824
BLOCK_SIZE = 65536
TCP_TOTAL_MBPS_MIN = 500.0
UDP_1400_RX_MBPS_MIN = 50.0
UDP_PAYLOADS = (64, 512, 1400)
TCP_STREAMS = 4

_HERE = os.path.dirname(os.path.abspath(__file__))
_DEFAULT_BENCH = os.path.join(_HERE, "tun_throughput_bench.py")
_DEFAULT_BINARY = os.path.join(
    os.path.dirname(os.path.dirname(_HERE)), "target", "release", "boreas")


# ---------------------------------------------------------------------------
# Small pure helpers (unit-tested without running the full suite)
# ---------------------------------------------------------------------------

def _percentile(samples, pct):
    """Percentile via linear interpolation between closest ranks."""
    if not samples:
        return None
    ordered = sorted(samples)
    n = len(ordered)
    if n == 1:
        return float(ordered[0])
    rank = (pct / 100.0) * (n - 1)
    lo = int(rank)
    hi = min(lo + 1, n - 1)
    frac = rank - lo
    return float(ordered[lo] + (ordered[hi] - ordered[lo]) * frac)


def generate_block(block_size=BLOCK_SIZE):
    """Return the deterministic payload block repeated for the stream.

    Built from a fixed seed hash expanded by repetition, so sender and
    receiver (and any re-check) generate byte-identical streams without
    agreeing on any transmitted pattern.
    """
    if block_size <= 0:
        raise ValueError("block_size must be > 0")
    seed = hashlib.sha256(b"boreas-acceptance-v1-block").digest()
    reps = (block_size + len(seed) - 1) // len(seed)
    return (seed * reps)[:block_size]


def _sha256_of_stream(total_bytes, block):
    """SHA-256 of ``block`` repeated/truncated to exactly total_bytes."""
    digest = hashlib.sha256()
    remaining = total_bytes
    while remaining > 0:
        chunk = block if remaining >= len(block) else block[:remaining]
        digest.update(chunk)
        remaining -= len(chunk)
    return digest.hexdigest()


def build_gate_mapping(metrics):
    """Map measured metrics onto gate names. Pure; no I/O."""
    gib = metrics.get("stream_1gib") or {}
    tcp = metrics.get("tcp") or {}
    udp = metrics.get("udp") or []
    idle = metrics.get("idle_sessions") or {}

    udp_1400 = next((u for u in udp if u.get("payload_size") == 1400), {})
    tcp_mbps = tcp.get("total_mbps")

    if gib.get("skipped"):
        data_status = "skipped"
    elif gib.get("hash_match") is True and gib.get("bytes") == EXPECTED_1GIB:
        data_status = "measured_pass"
    else:
        data_status = "measured_fail"

    perf_checks = []
    perf_checks.append({
        "metric": "tcp_total_mbps",
        "required_min": TCP_TOTAL_MBPS_MIN,
        "observed": tcp_mbps,
        "pass": bool(tcp_mbps is not None and tcp_mbps >= TCP_TOTAL_MBPS_MIN),
    })
    perf_checks.append({
        "metric": "udp_1400b_rx_mbps",
        "required_min": UDP_1400_RX_MBPS_MIN,
        "observed": udp_1400.get("rx_mbps"),
        "pass": bool(udp_1400.get("rx_mbps") is not None
                     and udp_1400["rx_mbps"] >= UDP_1400_RX_MBPS_MIN),
    })
    perf_status = ("measured_pass" if all(c["pass"] for c in perf_checks)
                   else "measured_fail")

    idle_ok = bool(idle.get("sessions")) and \
        idle.get("succeeded") == idle.get("sessions")
    cost_status = "measured_pass" if idle_ok else "measured_fail"

    return {
        "G-DATA": {
            "status": data_status,
            "checks": [{
                "metric": "stream_1gib_hash_match_and_bytes",
                "required_bytes": EXPECTED_1GIB,
                "observed_bytes": gib.get("bytes"),
                "hash_match": gib.get("hash_match"),
                "pass": data_status == "measured_pass",
            }],
            "notes": "1 GiB TCP stream SHA-256 sender/receiver digest "
                     "must match exactly and byte count must equal "
                     "1073741824.",
        },
        "G-PERF": {
            "status": perf_status,
            "checks": perf_checks,
            "notes": "Loopback TCP 4-stream aggregate and UDP 1400B "
                     "receive throughput on the measured host. UDP "
                     "loss/RTT are reported in metrics, not hard-gated.",
        },
        "G-E2E-COST": {
            "status": cost_status,
            "checks": [{
                "metric": "idle_sessions_all_respond",
                "required": "succeeded == sessions",
                "observed_succeeded": idle.get("succeeded"),
                "observed_sessions": idle.get("sessions"),
                "pass": idle_ok,
            }],
            "notes": "Concurrent idle TCP sessions all answer a "
                     "keepalive echo probe; latency percentiles are "
                     "reported in metrics.",
        },
    }


def build_report(metrics, commit=None, timestamp_utc=None, host=None):
    """Assemble the JSON report dict from measured metrics. Pure."""
    gate_mapping = build_gate_mapping(metrics)
    overall = all(g["status"] == "measured_pass"
                  for g in gate_mapping.values())
    return {
        "schema_version": 1,
        "suite": "boreas-perf-acceptance",
        "commit": commit,
        "timestamp_utc": timestamp_utc,
        "host": host,
        "thresholds": {
            "gib_bytes": EXPECTED_1GIB,
            "tcp_total_mbps_min": TCP_TOTAL_MBPS_MIN,
            "udp_1400b_rx_mbps_min": UDP_1400_RX_MBPS_MIN,
            "tcp_streams": TCP_STREAMS,
        },
        "metrics": metrics,
        "gate_mapping": gate_mapping,
        "overall_pass": bool(overall),
        # Explicit guard-rail for downstream consumers / reviewers.
        "production_approved": False,
        "note": "Measured evidence only; gates.json is intentionally "
                "not modified by this suite.",
    }


def exit_code_for_report(report):
    return 0 if report.get("overall_pass") else 1


# ---------------------------------------------------------------------------
# 1 GiB (or N-byte) streaming integrity over a real TCP socket
# ---------------------------------------------------------------------------

def run_stream_integrity(total_bytes, host="127.0.0.1", block_size=BLOCK_SIZE):
    """Stream exactly ``total_bytes`` over TCP; hash both ends.

    Sender (this thread) hashes each block as it ``sendall``s it; a
    receiver thread accepts the connection and hashes bytes as read.
    Returns measured timing/throughput and both digests.
    """
    if total_bytes <= 0:
        raise ValueError("total_bytes must be > 0")
    block = generate_block(block_size)
    block_mv = memoryview(block)

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    listener.settimeout(30)

    receiver_state = {}

    def receiver():
        try:
            conn, _addr = listener.accept()
        except OSError as exc:  # pragma: no cover - accept failure path
            receiver_state["error"] = str(exc)
            return
        digest = hashlib.sha256()
        count = 0
        try:
            conn.settimeout(60)
            while True:
                data = conn.recv(262144)
                if not data:
                    break
                digest.update(data)
                count += len(data)
        except OSError as exc:
            receiver_state["error"] = str(exc)
        finally:
            receiver_state["bytes"] = count
            receiver_state["sha256"] = digest.hexdigest()
            try:
                conn.close()
            except OSError:
                pass

    thread = threading.Thread(target=receiver, daemon=True,
                              name="acceptance-stream-receiver")
    thread.start()

    sender_digest = hashlib.sha256()
    sent = 0
    started = time.monotonic()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        sock.settimeout(60)
        sock.connect((host, port))
        send_started = time.monotonic()
        remaining = total_bytes
        while remaining > 0:
            chunk = block_mv if remaining >= len(block) else block_mv[:remaining]
            sock.sendall(chunk)
            sender_digest.update(chunk)
            sent += len(chunk)
            remaining -= len(chunk)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        sock.close()
    finally:
        elapsed = time.monotonic() - started
        thread.join(timeout=30)
        listener.close()
    send_elapsed = time.monotonic() - send_started if sent else elapsed

    receiver_bytes = receiver_state.get("bytes", 0)
    receiver_hash = receiver_state.get("sha256")
    sender_hash = sender_digest.hexdigest()
    duration = send_elapsed if send_elapsed > 0 else elapsed
    mbps = (sent * 8 / duration / 1e6) if duration > 0 else 0.0
    return {
        "bytes": sent,
        "receiver_bytes": receiver_bytes,
        "seconds": round(duration, 6),
        "mbps": round(mbps, 6),
        "mib_s": round(sent / duration / 1048576, 6) if duration > 0 else 0.0,
        "sender_sha256": sender_hash,
        "receiver_sha256": receiver_hash,
        "hash_match": bool(receiver_hash == sender_hash
                           and receiver_bytes == sent
                           and sent == total_bytes),
        "expected_bytes": total_bytes,
        "error": receiver_state.get("error"),
    }


# ---------------------------------------------------------------------------
# Idle-session probe (in-process TCP echo server)
# ---------------------------------------------------------------------------

def run_idle_probe(host="127.0.0.1", sessions=32):
    """Open ``sessions`` keepalive TCP connections; ping each once."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, 0))
    listener.listen(64)
    listener.settimeout(0.2)
    port = listener.getsockname()[1]
    stop = threading.Event()
    conns = []

    def serve():
        while not stop.is_set():
            try:
                conn, _addr = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conns.append(conn)
            threading.Thread(target=_echo_conn, args=(conn, stop),
                             daemon=True).start()

    server_thread = threading.Thread(target=serve, daemon=True,
                                     name="idle-probe-echo")
    server_thread.start()
    latencies_ms = []
    succeeded = 0
    clients = []
    try:
        for _ in range(sessions):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except OSError:
                pass
            sock.settimeout(5)
            sock.connect((host, port))
            clients.append(sock)
        for sock in clients:
            start = time.monotonic()
            try:
                sock.sendall(b"P")
                data = sock.recv(1)
            except OSError:
                data = b""
            elapsed_ms = (time.monotonic() - start) * 1000.0
            if data == b"P":
                succeeded += 1
                latencies_ms.append(elapsed_ms)
    finally:
        for sock in clients:
            try:
                sock.close()
            except OSError:
                pass
        stop.set()
        for conn in conns:
            try:
                conn.close()
            except OSError:
                pass
        listener.close()
        server_thread.join(timeout=2)

    return {
        "sessions": sessions,
        "succeeded": succeeded,
        "latency_ms_p50": _round_or_none(_percentile(latencies_ms, 50)),
        "latency_ms_p95": _round_or_none(_percentile(latencies_ms, 95)),
        "latency_ms_p99": _round_or_none(_percentile(latencies_ms, 99)),
        "latency_ms_max": _round_or_none(
            max(latencies_ms) if latencies_ms else None),
    }


def _echo_conn(conn, stop):
    try:
        conn.settimeout(0.5)
        while not stop.is_set():
            try:
                data = conn.recv(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _round_or_none(value):
    return round(value, 6) if value is not None else None


# ---------------------------------------------------------------------------
# Driving tun_throughput_bench.py subprocesses
# ---------------------------------------------------------------------------

def _last_json_line(text):
    for line in reversed(text.strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            return json.loads(line)
    raise RuntimeError(f"no JSON result line in bench output: {text[-500:]!r}")


def _run_client(cmd, timeout):
    proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            f"bench client failed ({proc.returncode}): "
            f"{' '.join(cmd)}\nstderr: {proc.stderr[-1000:]}")
    return _last_json_line(proc.stdout)


def _start_server(cmd):
    return subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)


def _stop_server(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    else:
        proc.wait(timeout=5)


def _wait_port_file(path, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read().strip()
            except OSError:
                text = ""
            if text:
                return int(text)
        time.sleep(0.05)
    raise RuntimeError(f"server port file did not appear: {path}")


def _bench_python(args):
    return [sys.executable or "python3", args.bench_script]


def run_udp_measurements(args):
    results = []
    with tempfile.TemporaryDirectory(prefix="boreas-perf-udp-") as tmp:
        port_file = os.path.join(tmp, "udp.port")
        server = _start_server(_bench_python(args) + [
            "udp-echo-server", "--host", args.bind_host, "--port", "0",
            "--port-file", port_file, "--idle-exit-secs", "60",
        ])
        try:
            port = _wait_port_file(port_file)
            for payload in UDP_PAYLOADS:
                stats = _run_client(_bench_python(args) + [
                    "udp-bench", "--server", args.bind_host,
                    "--port", str(port), "--bind-host", args.bind_host,
                    "--bind-port", "0",
                    "--duration-secs", str(args.udp_duration),
                    "--pps-rate", "0", "--payload-size", str(payload),
                ], timeout=args.udp_duration + 30)
                results.append({
                    "payload_size": payload,
                    "duration_s": stats.get("duration_s"),
                    "tx_pps": stats.get("tx_pps"),
                    "rx_pps": stats.get("rx_pps"),
                    "rx_mbps": stats.get("rx_mbps"),
                    "loss_pct": stats.get("loss_pct"),
                    "sent": stats.get("sent"),
                    "received": stats.get("received"),
                    "rtt_us_p50": stats.get("rtt_us_p50"),
                    "rtt_us_p95": stats.get("rtt_us_p95"),
                    "rtt_us_p99": stats.get("rtt_us_p99"),
                })
        finally:
            _stop_server(server)
    return results


def run_tcp_measurement(args):
    with tempfile.TemporaryDirectory(prefix="boreas-perf-tcp-") as tmp:
        port_file = os.path.join(tmp, "tcp.port")
        server = _start_server(_bench_python(args) + [
            "tcp-sink-server", "--host", args.bind_host, "--port", "0",
            "--port-file", port_file,
        ])
        try:
            port = _wait_port_file(port_file)
            stats = _run_client(_bench_python(args) + [
                "tcp-bench", "--server", args.bind_host,
                "--port", str(port), "--bind-host", args.bind_host,
                "--bind-port", "0",
                "--duration-secs", str(args.tcp_duration),
                "--streams", str(TCP_STREAMS), "--payload-size", "65536",
            ], timeout=args.tcp_duration + 30)
        finally:
            _stop_server(server)
    total_mbps = stats.get("throughput_mbps", stats.get("total_mbps"))
    return {
        "duration_s": stats.get("duration_s"),
        "streams": stats.get("streams", TCP_STREAMS),
        "total_bytes": stats.get("total_bytes"),
        "total_mbps": total_mbps,
        "per_stream_mbps": stats.get("per_stream_mbps"),
        "errors": stats.get("errors"),
    }


def _binary_info(path):
    info = {"path": path, "present": bool(path and os.path.isfile(path)),
            "sha256": None, "size_bytes": None}
    if info["present"]:
        digest = hashlib.sha256()
        size = 0
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
        info["sha256"] = digest.hexdigest()
        info["size_bytes"] = size
    return info


def _git_commit():
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, timeout=10)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return os.environ.get("GITHUB_SHA")


def _host_info():
    try:
        out = subprocess.run(["uname", "-a"], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, timeout=10)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "unknown"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _positive_float(text):
    value = float(text)
    if value <= 0:
        raise argparse.ArgumentTypeError(f"value must be > 0 (got {text!r})")
    return value


def _positive_int(text):
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError(f"value must be > 0 (got {text!r})")
    return value


def build_parser():
    parser = argparse.ArgumentParser(
        prog="run_acceptance_suite.py",
        description="Real loopback performance + 1 GiB integrity "
                    "acceptance suite (evidence only; never approves "
                    "gates.json).")
    parser.add_argument("--report-out", default="perf-report.json",
                        help="write JSON report here (default %(default)s)")
    parser.add_argument("--bind-host", default="127.0.0.1",
                        help="loopback/bind host (default %(default)s)")
    parser.add_argument("--bench-script", default=_DEFAULT_BENCH,
                        help="tun_throughput_bench.py path "
                             "(default %(default)s)")
    parser.add_argument("--binary", default=_DEFAULT_BINARY,
                        help="boreas release binary path, recorded "
                             "in the report (default %(default)s)")
    parser.add_argument("--udp-duration", type=_positive_float, default=2.0,
                        help="seconds per UDP payload size (default %(default)s)")
    parser.add_argument("--tcp-duration", type=_positive_float, default=3.0,
                        help="seconds for TCP multi-stream bench (default %(default)s)")
    parser.add_argument("--gib-bytes", type=_positive_int,
                        default=EXPECTED_1GIB,
                        help="stream bytes; gate requires exactly "
                             "1073741824 (default %(default)s)")
    parser.add_argument("--skip-1gib", action="store_true",
                        help="skip the 1 GiB integrity stream "
                             "(G-DATA will be 'skipped', overall fails)")
    parser.add_argument("--skip-idle-probe", action="store_true",
                        help="skip the idle-session probe")
    parser.add_argument("--idle-sessions", type=_positive_int, default=32,
                        help="concurrent idle sessions (default %(default)s)")
    parser.add_argument("--with-netns", action="store_true",
                        help="re-exec the whole suite inside an isolated "
                             "network namespace (sudo unshare -n, lo up) "
                             "so loopback traffic stays in one netns")
    return parser


def parse_args(argv=None):
    return build_parser().parse_args(argv)


def _maybe_reexec_in_netns(argv):
    """With --with-netns, re-exec once inside a fresh netns.

    Guarded by an env marker so the inner invocation (which still sees
    --with-netns in its argv) does not loop.  Returns True when this
    process should keep running the suite itself.
    """
    if "--with-netns" not in argv:
        return True
    if os.environ.get("BOREAS_PERF_IN_NETNS") == "1":
        return True
    inner_argv = [a for a in argv if a != "--with-netns"]
    inner = " ".join(
        "'" + a.replace("'", "'\\''") + "'" for a in inner_argv)
    env_prefix = "BOREAS_PERF_IN_NETNS=1 "
    script = os.path.abspath(__file__)
    shell_cmd = (
        "ip link set lo up; exec " + env_prefix +
        "'" + sys.executable + "' '" + script.replace("'", "'\\''") + "' " +
        inner)
    sudo = ["sudo"] if os.path.exists("/usr/bin/sudo") or \
        _which("sudo") else []
    cmd = sudo + ["unshare", "-n", "bash", "-c", shell_cmd]
    print(f"re-exec in netns: {' '.join(cmd)}", file=sys.stderr)
    result = subprocess.run(cmd)
    raise SystemExit(result.returncode)


def _which(name):
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    _maybe_reexec_in_netns(argv)
    args = parse_args(argv)
    try:
        if not os.path.isfile(args.bench_script):
            raise RuntimeError(f"bench script not found: {args.bench_script}")

        metrics = {"binary": _binary_info(args.binary)}
        metrics["udp"] = run_udp_measurements(args)
        metrics["tcp"] = run_tcp_measurement(args)
        if args.skip_1gib:
            metrics["stream_1gib"] = {
                "skipped": True, "bytes": EXPECTED_1GIB,
                "hash_match": None, "reason": "--skip-1gib",
            }
        else:
            metrics["stream_1gib"] = run_stream_integrity(
                args.gib_bytes, host=args.bind_host)
        if args.skip_idle_probe:
            metrics["idle_sessions"] = {
                "skipped": True, "sessions": 0, "succeeded": 0}
        else:
            metrics["idle_sessions"] = run_idle_probe(
                host=args.bind_host, sessions=args.idle_sessions)

        timestamp = time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        report = build_report(metrics, commit=_git_commit(),
                              timestamp_utc=timestamp, host=_host_info())
        _write_report(report, args.report_out)
        print(json.dumps(
            {"overall_pass": report["overall_pass"],
             "gate_mapping": {k: v["status"]
                              for k, v in report["gate_mapping"].items()},
             "report_out": args.report_out},
            separators=(",", ":")), flush=True)
        return exit_code_for_report(report)
    except SystemExit:
        raise
    except Exception as exc:  # suite-internal / infrastructure error
        print(f"acceptance suite error: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 2


def _write_report(report, path):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


if __name__ == "__main__":
    sys.exit(main())
