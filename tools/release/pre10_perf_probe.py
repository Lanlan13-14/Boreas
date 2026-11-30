#!/usr/bin/env python3
"""Duration-based bulk probe using netns_overlay_perf integrity/control primitives.

No changes to the diagnostic probe or its denominators. 64 KiB application
writes, eight seconds of continuous offered load, independent directions.
The gate denominator is sender business start through receiver final EOF
(same kernel CLOCK_MONOTONIC), including drain but not setup/digest reply.
"""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import sys
import time

import netns_overlay_perf as legacy
from pre10_perf_common import DURATION_SECONDS, cpu_snapshot, dump, require

PORT = 18089
TIMEOUT = 40
PRIME = b"boreas-perfgate-v1\0"


def transfer(connections, receive, start_ns):
    flows = len(connections)
    counts = [0] * flows
    hashes = [hashlib.sha256() for _ in range(flows)]
    payloads = [legacy._multistream_payload(i) for i in range(flows)]
    active = {connection: flow for flow, connection in connections.items()}
    for connection in active:
        connection.setblocking(False)
    deadline = start_ns + int(TIMEOUT * 1e9)
    cpu_start = None
    if not receive:
        while time.monotonic_ns() < start_ns:
            time.sleep(min(.001, max(0, (start_ns-time.monotonic_ns()) / 1e9)))
        cpu_start = cpu_snapshot()
    begin = time.monotonic_ns() if not receive else None
    first = None
    stop = begin + int(DURATION_SECONDS * 1e9) if not receive else None
    while active:
        now = time.monotonic_ns()
        require(now < deadline, "business transfer deadline expired")
        if not receive and now >= stop:
            end = time.monotonic_ns()  # before FIN; receiver EOF cannot precede this
            for connection in active:
                connection.shutdown(socket.SHUT_WR)
            break
        reads, writes, _ = select.select(active if receive else [],
                                         [] if receive else active, [], .05)
        for connection in reads if receive else writes:
            flow = active[connection]
            try:
                if receive:
                    data = connection.recv(65536)
                    if not data:
                        del active[connection]
                        continue
                    if first is None:
                        first = time.monotonic_ns()
                    taken = len(data)
                else:
                    if time.monotonic_ns() >= stop:
                        break
                    offset = counts[flow] % 65536
                    data = payloads[flow][offset:]
                    taken = connection.send(data)
                    require(taken > 0, "sender made no progress")
            except BlockingIOError:
                continue
            counts[flow] += taken
            hashes[flow].update(data[:taken])
    if receive:
        end = time.monotonic_ns()
    cpu_end = cpu_snapshot() if receive else None
    result, evidence = legacy._multistream_evidence(counts, hashes)
    result.update(role="receiver" if receive else "sender", application_write_bytes=65536,
                  business_start_ns=begin, business_end_ns=end, first_payload_ns=first)
    if receive:
        result["cpu_end"] = cpu_end
    else:
        result["cpu_start"] = cpu_start
    return result, evidence


def worker(role, local, peer, flows, output, ready):
    start_ns = int(os.environ["BOREAS_PERFGATE_START_NS"])
    deadline = time.monotonic_ns() + int(TIMEOUT * 1e9)
    receive = role == "receive"
    with ExitStack() as stack:
        connections = {}
        if receive:
            listener = stack.enter_context(socket.socket())
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((local, PORT))
            listener.listen(flows)
            listener.settimeout(TIMEOUT)
            Path(ready).touch()
            for _ in range(flows):
                connection, _ = listener.accept()
                stack.enter_context(connection)
                prime = legacy._multistream_read(connection, len(PRIME) + 1, deadline)
                flow = prime[-1]
                require(prime[:-1] == PRIME and flow < flows and flow not in connections,
                        "invalid flow identity")
                require(legacy._multistream_read(connection, 65536, deadline) ==
                        legacy._multistream_payload(flow), "warmup mismatch")
                connections[flow] = connection
            for connection in connections.values():
                legacy._multistream_write(connection, PRIME, deadline)
        else:
            for flow in range(flows):
                connection = stack.enter_context(socket.socket())
                connection.settimeout(TIMEOUT)
                connection.bind((local, 0))
                connection.connect((peer, PORT))
                connections[flow] = connection
                legacy._multistream_write(connection, PRIME + bytes([flow]) +
                                          bytes(legacy._multistream_payload(flow)), deadline)
            for connection in connections.values():
                require(legacy._multistream_read(connection, len(PRIME), deadline) == PRIME,
                        "invalid warmup acknowledgment")
        result, evidence = transfer(connections, receive, start_ns)
        if receive:
            legacy._multistream_write(connections[0], evidence, deadline)
        else:
            reported = legacy._multistream_read(connections[0], len(evidence), deadline)
            legacy._multistream_verify(evidence, reported)
            result["integrity_verified"] = True
        dump(output, result)


if __name__ == "__main__":
    role, local, peer, flows, output, ready = sys.argv[1:]
    require(role in ("receive", "send") and flows in ("1", "4"), "bad worker arguments")
    worker(role, local, peer, int(flows), output, ready)
