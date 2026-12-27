#!/usr/bin/env python3
"""TUN throughput / latency benchmark tool (Python 3 standard library only).

No external traffic generator (iperf3 etc.) is required: every sender and
receiver below is implemented directly with ``socket`` + ``select.poll``.

Subcommands
-----------
udp-echo-server  UDP echo server (for use at the far end of a TUN path).
udp-bench        UDP throughput / PPS / RTT client.
tcp-sink-server  TCP sink server (aliases: tcp-echo-server; receives+discards).
tcp-bench        Multi-stream TCP throughput client.

Typical loopback smoke test (no TUN needed)::

    python3 tun_throughput_bench.py udp-echo-server --host 127.0.0.1 --port 0 \
        --port-file /tmp/echo.port &
    python3 tun_throughput_bench.py udp-bench --server 127.0.0.1 \
        --port $(cat /tmp/echo.port) --bind-host 127.0.0.1 --bind-port 0 \
        --duration-secs 1 --pps-rate 500 --payload-size 128

On a real Linux host the same commands run unchanged inside the relevant
network namespaces (or pass ``--netns <name>`` with privileges so the tool
calls ``setns(2)`` before binding), pointing ``--server``/``--bind-host`` at
the TUN interface addresses, e.g. ``--bind-host 10.0.0.2 --server 10.0.0.1``.

RTT percentile algorithm: linear interpolation between closest ranks
(``rank = p/100 * (n-1)`` over the sorted samples); ``None`` when there are
no RTT samples.

The last line printed to stdout by every subcommand is a single compact
JSON object.  ``--report-out`` (clients only) writes that same JSON object
to the given file; nothing is written to any hard-coded path by default.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import json
import math
import os
import select
import signal
import socket
import struct
import sys
import threading
import time

_MAX_UDP_PAYLOAD = 65507  # 65535 - 20 (IPv4) - 8 (UDP)
_HEADER_LEN = 16  # 8-byte sequence number + 8-byte send timestamp (us)
_RECV_BUF = 65535
_SOCK_BUF = 16 * 1024 * 1024  # requested; kernel may clamp/double it


# ---------------------------------------------------------------------------
# Small helpers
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
    lo = int(math.floor(rank))
    hi = min(lo + 1, n - 1)
    frac = rank - lo
    return float(ordered[lo] + (ordered[hi] - ordered[lo]) * frac)


def _set_socket_buffers(sock):
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, _SOCK_BUF)
        except OSError:
            pass  # best effort only


def _enter_netns(name):
    """Best-effort setns(2) into ``name`` (or /run/netns/<name>).

    Intended for privileged runs on a real Linux host; failures are reported
    on stderr and execution continues in the current namespace (e.g. when
    the caller already runs inside the target namespace).
    """
    if not name:
        return
    path = name if "/" in name else os.path.join("/run/netns", name)
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as exc:
        print(f"warning: cannot open netns {path!r}: {exc}", file=sys.stderr)
        return
    try:
        libname = ctypes.util.find_library("c") or "libc.so.6"
        libc = ctypes.CDLL(libname, use_errno=True)
        if libc.setns(fd, 0) != 0:  # CLONE_NEWNET == 0
            err = ctypes.get_errno()
            print(f"warning: setns({path!r}) failed: {os.strerror(err)}",
                  file=sys.stderr)
    except (OSError, AttributeError) as exc:
        print(f"warning: setns unavailable for {path!r}: {exc}", file=sys.stderr)
    finally:
        os.close(fd)


def _write_port_file(path, port):
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(f"{port}\n")
            fh.flush()


def _emit(stats, report_out=None):
    """Write optional report file, then print compact JSON as last line."""
    line = json.dumps(stats, separators=(",", ":"))
    if report_out:
        parent = os.path.dirname(os.path.abspath(report_out))
        os.makedirs(parent, exist_ok=True)
        with open(report_out, "w", encoding="utf-8") as fh:
            fh.write(line + "\n")
    print(line, flush=True)


def _install_stop_handler(stop_event):
    def _handler(signum, frame):  # noqa: ARG001 - signal signature
        stop_event.set()

    signal.signal(signal.SIGTERM, _handler)
    signal.signal(signal.SIGINT, _handler)


# ---------------------------------------------------------------------------
# UDP echo server
# ---------------------------------------------------------------------------

def run_udp_echo_server(args):
    _enter_netns(args.netns)
    stop = threading.Event()
    _install_stop_handler(stop)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    _set_socket_buffers(sock)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    except OSError:
        pass
    sock.bind((args.host, args.port))
    sock.setblocking(False)
    _write_port_file(args.port_file, sock.getsockname()[1])

    poller = select.poll()
    poller.register(sock, select.POLLIN)
    buf = bytearray(_RECV_BUF)
    view = memoryview(buf)
    received = 0
    sent = 0
    last_rx = time.monotonic()

    try:
        while not stop.is_set():
            if args.max_packets > 0 and received >= args.max_packets:
                break
            timeout_ms = 100
            if args.idle_exit_secs > 0:
                remaining = args.idle_exit_secs - (time.monotonic() - last_rx)
                if remaining <= 0:
                    break
                timeout_ms = min(timeout_ms, max(0, int(remaining * 1000)))
            try:
                events = poller.poll(timeout_ms)
            except InterruptedError:
                continue
            if not events:
                continue
            while not stop.is_set():
                try:
                    n, addr = sock.recvfrom_into(view)
                except BlockingIOError:
                    break
                except InterruptedError:
                    continue
                except OSError:
                    break
                received += 1
                last_rx = time.monotonic()
                # Echo back verbatim; briefly wait for writability if needed.
                for _ in range(100):
                    try:
                        sock.sendto(view[:n], addr)
                        sent += 1
                        break
                    except BlockingIOError:
                        select.select([], [sock], [], 0.005)
                    except InterruptedError:
                        continue
                    except OSError:
                        break
                if args.max_packets > 0 and received >= args.max_packets:
                    break
    finally:
        sock.close()

    print(json.dumps(
        {"role": "udp-echo-server", "received": received, "sent": sent},
        separators=(",", ":")), flush=True)
    return 0


# ---------------------------------------------------------------------------
# UDP bench client
# ---------------------------------------------------------------------------

def run_udp_bench(args):
    _enter_netns(args.netns)
    if args.payload_size < _HEADER_LEN:
        raise ValueError(
            f"--payload-size must be >= {_HEADER_LEN} (got {args.payload_size})")
    if args.payload_size > _MAX_UDP_PAYLOAD:
        raise ValueError(
            f"--payload-size must be <= {_MAX_UDP_PAYLOAD} (got {args.payload_size})")

    payload = bytearray(args.payload_size)
    trailer = b"\xab" * max(0, args.payload_size - _HEADER_LEN)
    payload[_HEADER_LEN:] = trailer
    payload_mv = memoryview(payload)
    recv_buf = bytearray(_RECV_BUF)
    recv_mv = memoryview(recv_buf)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    _set_socket_buffers(sock)
    sock.bind((args.bind_host, args.bind_port))
    sock.setblocking(False)
    server_addr = (args.server, args.port)
    # Connected UDP: route lookup is done once by connect(), the send hot
    # path becomes a bare send() with no per-packet address parsing (also
    # filters replies to the bench peer only).
    try:
        sock.connect(server_addr)
    except OSError:
        pass  # disconnected fallback below still works via sendto()

    if args.pps_rate > 0:
        # Deadline scheduler: at elapsed t the sender must have emitted
        # roughly t*pps packets.  Capping each burst keeps the actual rate
        # close to the target without naive fixed-sleep drift.
        burst_cap = max(1, int(args.pps_rate * 0.01) + 1)  # ~10 ms chunk
        idle_slice = 0.002
    else:
        # Unlimited mode: short bursts followed by non-blocking reply drain.
        # Sending 256 packets blind overflowed both sides on echo benchmarks and
        # collapsed rx throughput via kernel UDP queue drops.
        burst_cap = 16
        idle_slice = 0.0002

    poller = select.poll()
    poller.register(sock, select.POLLIN | select.POLLOUT)

    received = 0
    dup = 0
    rtt_samples = []
    seen_seqs = set()
    send_error = 0

    start = time.monotonic()
    deadline = start + args.duration_secs
    send_end = deadline  # exact end of the sending window (tx_pps basis)
    seq = 0  # also the authoritative sent count (increments only on send)

    def drain_rx(limit=100000):
        nonlocal received, dup
        drained = 0
        while drained < limit:
            drained += 1
            try:
                n = sock.recv_into(recv_mv)
            except BlockingIOError:
                return
            except InterruptedError:
                continue
            except OSError:
                return
            if n < _HEADER_LEN:
                continue
            rseq, ts_us = struct.unpack_from("!QQ", recv_buf, 0)
            # `seq` is the count of packets already handed to sendto in
            # this process, so a genuine reply always has rseq < seq.
            # Anything else is stray/foreign traffic and is ignored.
            if rseq >= seq:
                continue
            if rseq in seen_seqs:
                dup += 1
                continue
            seen_seqs.add(rseq)
            received += 1
            now_us = time.time_ns() // 1000
            rtt = now_us - ts_us
            if 0 <= rtt < 10_000_000:  # drop absurd/out-of-order samples
                rtt_samples.append(rtt)

    try:
        while True:
            now = time.monotonic()
            if now >= deadline:
                break

            target = None
            if args.pps_rate > 0:
                elapsed = now - start
                target = int(elapsed * args.pps_rate)
                if target > seq:
                    to_send = min(burst_cap, target - seq)
                else:
                    to_send = 0
            else:
                to_send = burst_cap

            sent_this_round = 0
            while sent_this_round < to_send:
                if time.monotonic() >= deadline:
                    break
                struct.pack_into("!QQ", payload, 0, seq,
                                 time.time_ns() // 1000)
                try:
                    sock.send(payload_mv)
                except BlockingIOError:
                    # Send buffer full.  Unlimited mode: never sleep here --
                    # immediately drain queued replies (non-blocking, until
                    # BlockingIOError) to free the peer/path, then retry the
                    # same sequence number.  Rate-limited mode keeps the old
                    # bounded writability wait so pacing is undisturbed.
                    if args.pps_rate <= 0:
                        drain_rx()
                    else:
                        select.select([], [sock], [], 0.002)
                        drain_rx()
                    continue
                except InterruptedError:
                    continue
                except OSError:
                    send_error += 1
                    continue
                seq += 1
                sent_this_round += 1
                # Unlimited mode: do NOT interleave reply draining into the
                # send burst -- each recvfrom_into costs as much as a send
                # on loopback and would halve tx_pps.  Replies are collected
                # after the burst / at the deadline (they stay queued in the
                # enlarged receive buffer in the meantime).

            # Non-blocking drain after every burst in both modes (never blocks).
            drain_rx(limit=1024)

            if to_send == 0:
                # Nothing due yet: wait briefly for the next deadline or a
                # reply, then recompute elapsed-based target (drift-free).
                wait_s = idle_slice
                if args.pps_rate > 0:
                    remaining = (seq + 1) / args.pps_rate - (time.monotonic() - start)
                    wait_s = min(wait_s, max(0.0002, remaining))
                try:
                    poller.poll(int(wait_s * 1000))
                except InterruptedError:
                    pass
                drain_rx()
    finally:
        send_end = time.monotonic()
        # Final drain (unlimited mode collects replies only here): gather
        # queued replies until the socket goes quiet or the grace expires.
        # Hard-capped in both time and passes so a continuously-filling
        # socket (saturated echo peer) can never hang the client.  This
        # drain time is NOT part of the sending window: tx_pps/rx_pps are
        # computed over [start, send_end] only (see stats below), so the
        # post-send grace cannot dilute the measured send rate.
        drain_rx()
        drain_deadline = time.monotonic() + (0.5 if args.pps_rate <= 0 else 0.3)
        for _ in range(20):
            if time.monotonic() >= drain_deadline:
                break
            try:
                events = poller.poll(20)
            except InterruptedError:
                continue
            drain_rx()
            if not events:
                break
        sock.close()

    # `seq` already counts only successful sendto calls (send_error kept
    # separate), so sent = seq and lost = sent - received stays coherent.
    sent = seq
    lost = max(0, sent - received)
    # Rate basis = the exact sending window [start, send_end].  The final
    # drain grace above is deliberately excluded so tx_pps reflects pure
    # send-path speed (duration_s reports that same sending window).
    duration_s = send_end - start
    if duration_s <= 0:
        duration_s = args.duration_secs
    loss_pct = (lost * 100.0 / sent) if sent else 0.0

    stats = {
        "sent": sent,
        "received": received,
        "lost": lost,
        "loss_pct": round(loss_pct, 4),
        "dup": dup,
        "duration_s": round(duration_s, 6),
        "tx_pps": round(sent / duration_s, 3) if duration_s else 0.0,
        "rx_pps": round(received / duration_s, 3) if duration_s else 0.0,
        "rx_mbps": round(received * args.payload_size * 8 / duration_s / 1e6, 6)
        if duration_s else 0.0,
        "rtt_us_p50": _percentile(rtt_samples, 50),
        "rtt_us_p95": _percentile(rtt_samples, 95),
        "rtt_us_p99": _percentile(rtt_samples, 99),
        "send_error": send_error,
    }
    _emit(stats, args.report_out)
    return 0


# ---------------------------------------------------------------------------
# TCP sink server + bench client
# ---------------------------------------------------------------------------

def run_tcp_sink_server(args):
    _enter_netns(args.netns)
    stop = threading.Event()
    _install_stop_handler(stop)
    lock = threading.Lock()
    total_bytes = 0
    connections = 0
    clients = []
    started = time.monotonic()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    except OSError:
        pass
    server.bind((args.host, args.port))
    server.listen(64)
    server.settimeout(0.2)
    _write_port_file(args.port_file, server.getsockname()[1])

    def handle(conn):
        nonlocal total_bytes
        try:
            conn.settimeout(0.5)
            while not stop.is_set():
                try:
                    data = conn.recv(256 * 1024)
                except socket.timeout:
                    continue
                except InterruptedError:
                    continue
                except OSError:
                    break
                if not data:
                    break
                with lock:
                    total_bytes += len(data)
        finally:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            conn.close()

    try:
        while not stop.is_set():
            try:
                conn, _addr = server.accept()
            except socket.timeout:
                continue
            except InterruptedError:
                continue
            except OSError:
                break
            with lock:
                connections += 1
            clients.append(conn)
            thread = threading.Thread(
                target=handle, args=(conn,), daemon=True)
            thread.start()
    finally:
        for conn in clients:
            try:
                conn.close()
            except OSError:
                pass
        server.close()

    elapsed = time.monotonic() - started
    with lock:
        total_snapshot = total_bytes
        conn_snapshot = connections
    total_mbps = (total_snapshot * 8 / elapsed / 1e6) if elapsed > 0 else 0.0
    print(json.dumps(
        {"role": "tcp-sink-server",
         "total_bytes": total_snapshot,
         "total_mbps": round(total_mbps, 6),
         "connections": conn_snapshot},
        separators=(",", ":")), flush=True)
    return 0


def run_tcp_bench(args):
    _enter_netns(args.netns)
    if args.payload_size <= 0:
        raise ValueError("--payload-size must be > 0")
    if args.streams <= 0:
        raise ValueError("--streams must be > 0")

    chunk = bytes(args.payload_size)
    lock = threading.Lock()
    total_sent = 0
    errors = []
    stop_at = time.monotonic() + args.duration_secs

    def worker():
        nonlocal total_sent
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        try:
            if args.bind_host:
                sock.bind((args.bind_host, args.bind_port))
            sock.connect((args.server, args.port))
            view = memoryview(chunk)
            while time.monotonic() < stop_at:
                # sendall on a memoryview slice is zero-copy per syscall.
                sock.sendall(view)
                with lock:
                    total_sent += len(chunk)
        except (OSError, BrokenPipeError) as exc:  # server vanished, etc.
            with lock:
                errors.append(str(exc))
        finally:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()

    threads = [threading.Thread(target=worker, daemon=True,
                                name=f"tcp-bench-{i}")
               for i in range(args.streams)]
    start = time.monotonic()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    duration_s = time.monotonic() - start
    if duration_s <= 0:
        duration_s = args.duration_secs

    with lock:
        total_snapshot = total_sent
    throughput_mbps = total_snapshot * 8 / duration_s / 1e6
    stats = {
        "duration_s": round(duration_s, 6),
        "streams": args.streams,
        "total_bytes": total_snapshot,
        "throughput_mbps": round(throughput_mbps, 6),
        "per_stream_mbps": round(throughput_mbps / args.streams, 6)
        if args.streams else 0.0,
        "errors": len(errors),
    }
    _emit(stats, args.report_out)
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _positive_float(text):
    value = float(text)
    if value <= 0:
        raise argparse.ArgumentTypeError(
            f"value must be > 0 (got {text!r})")
    return value


def _non_negative_float(text):
    value = float(text)
    if value < 0:
        raise argparse.ArgumentTypeError(
            f"value must be >= 0 (got {text!r})")
    return value


def _port(text):
    value = int(text)
    if not 0 <= value <= 65535:
        raise argparse.ArgumentTypeError(
            f"port must be in 0..65535 (got {text!r})")
    return value


def _positive_int(text):
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError(f"value must be > 0 (got {text!r})")
    return value


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="tun_throughput_bench.py",
        description="TUN TCP/UDP throughput & latency benchmark "
                    "(pure Python 3 standard library).")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("udp-echo-server",
                       help="UDP echo server (far end of the TUN path)")
    p.add_argument("--host", default="0.0.0.0", help="bind address (default %(default)s)")
    p.add_argument("--port", type=_port, default=0,
                   help="UDP port; 0 picks an ephemeral port (default %(default)s)")
    p.add_argument("--port-file",
                   help="write the actual bound port to this file")
    p.add_argument("--max-packets", type=int, default=0,
                   help="exit after N packets (0 = unlimited, default %(default)s)")
    p.add_argument("--idle-exit-secs", type=_non_negative_float, default=30.0,
                   help="exit after this many seconds without traffic, "
                        "0 disables (default %(default)s)")
    p.add_argument("--netns", help="enter network namespace (see /run/netns/<name>) "
                                     "before binding, if privileged")

    p = sub.add_parser("udp-bench",
                       help="UDP throughput / PPS / RTT benchmark client")
    p.add_argument("--server", required=True, help="server IP")
    p.add_argument("--port", type=_port, required=True, help="server UDP port")
    p.add_argument("--bind-host", default="0.0.0.0",
                   help="local bind IP (default %(default)s)")
    p.add_argument("--bind-port", type=_port, default=0,
                   help="local source port; 0 = random (default %(default)s)")
    p.add_argument("--duration-secs", type=_positive_float, required=True,
                   help="test duration in seconds (> 0)")
    p.add_argument("--pps-rate", type=int, default=0,
                   help="target packets/sec; <= 0 = unlimited (default %(default)s)")
    p.add_argument("--payload-size", type=_positive_int, required=True,
                   help=f"UDP payload bytes ({_HEADER_LEN}..{_MAX_UDP_PAYLOAD})")
    p.add_argument("--report-out", help="also write result JSON to this file")
    p.add_argument("--netns", help="enter network namespace before binding")

    for name, help_text in (
            ("tcp-sink-server", "TCP sink server (receives and discards)"),
            ("tcp-echo-server", "alias of tcp-sink-server")):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--host", default="0.0.0.0", help="bind address (default %(default)s)")
        p.add_argument("--port", type=_port, default=0,
                       help="TCP port; 0 picks an ephemeral port (default %(default)s)")
        p.add_argument("--port-file",
                       help="write the actual bound port to this file")
        p.add_argument("--idle-exit-secs", type=_non_negative_float, default=30.0,
                       help="accepted for symmetry/stale-process safety; the sink "
                            "runs until SIGTERM/SIGINT (default %(default)s)")
        p.add_argument("--netns", help="enter network namespace before binding")

    p = sub.add_parser("tcp-bench",
                       help="multi-stream TCP throughput benchmark client")
    p.add_argument("--server", required=True, help="server IP")
    p.add_argument("--port", type=_port, required=True, help="server TCP port")
    p.add_argument("--bind-host", default="0.0.0.0",
                   help="local bind IP (default %(default)s)")
    p.add_argument("--bind-port", type=_port, default=0,
                   help="local source port; 0 = random (default %(default)s)")
    p.add_argument("--duration-secs", type=_positive_float, required=True,
                   help="test duration in seconds (> 0)")
    p.add_argument("--streams", type=_positive_int, default=1,
                   help="parallel connections (default %(default)s)")
    p.add_argument("--payload-size", type=_positive_int, default=65536,
                   help="send chunk size in bytes (default %(default)s)")
    p.add_argument("--report-out", help="also write result JSON to this file")
    p.add_argument("--netns", help="enter network namespace before binding")

    return parser


def main(argv=None):
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "udp-echo-server":
            return run_udp_echo_server(args)
        if args.command == "udp-bench":
            return run_udp_bench(args)
        if args.command in ("tcp-sink-server", "tcp-echo-server"):
            return run_tcp_sink_server(args)
        if args.command == "tcp-bench":
            return run_tcp_bench(args)
        parser.error(f"unknown command: {args.command}")  # pragma: no cover
        return 2
    except ValueError as exc:
        parser.error(str(exc))
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
