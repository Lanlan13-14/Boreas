#!/usr/bin/env python3
"""Strict pre10 gate primitives. No tuning, crypto bypass or threshold override."""
import hashlib
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import time

FLOOR_MBPS = 500
DURATION_SECONDS = 8
REPETITIONS = 3
CPU_SCOPE = "verified-process-thread-group/business-window"
TOPOLOGY = "same-kernel-two-daemons-full-duplex-veth-not-physical-link"
TRANSPORTS = ("direct", "wss-cdn-facing-isolated")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def number(value):
    return type(value) in (int, float) and math.isfinite(value)


def dump(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")
    temporary.replace(path)


def run(*args):
    return subprocess.check_output(args, text=True, timeout=15).strip()


def proc(pid, binary):
    """Thread-group aggregate ticks, not wrapper/task CPU; detect PID reuse."""
    root = Path("/proc") / str(pid)
    stat = (root / "stat").read_text().rsplit(") ", 1)[1].split()
    actual, expected = (root / "exe").stat(), Path(binary).stat()
    require((actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino),
            "CPU process is not the tested executable inode")
    require(stat[0] not in ("Z", "X"), "CPU process exited")
    return {"pid": int(pid), "start_ticks": int(stat[19]),
            "device": actual.st_dev, "inode": actual.st_ino,
            "ticks": int(stat[11]) + int(stat[12]),
            "rss_bytes": int(stat[21]) * os.sysconf("SC_PAGE_SIZE")}


def cpu_snapshot():
    binary = os.environ["BOREAS_PERFGATE_BINARY"]
    pids = json.loads(os.environ["BOREAS_PERFGATE_PIDS"])
    before = time.monotonic_ns()
    return {"scope": CPU_SCOPE, "hz": os.sysconf("SC_CLK_TCK"),
            "processes": {name: proc(pid, binary) for name, pid in pids.items()},
            "before_ns": before, "after_ns": time.monotonic_ns()}


def cpu_result(start, end, begin, finish):
    require(start["scope"] == end["scope"] == CPU_SCOPE, "bad CPU scope")
    require(type(start["hz"]) is int and start["hz"] > 0 and
            start["hz"] == end["hz"], "bad CPU clock units")
    require(0 <= begin - start["after_ns"] <= 100_000_000 and
            0 <= end["before_ns"] - finish <= 100_000_000,
            "CPU snapshots do not bracket the business window closely")
    require(start["before_ns"] <= start["after_ns"] <= begin < finish <=
            end["before_ns"] <= end["after_ns"], "bad CPU business clock")
    require(0 < start["after_ns"] - start["before_ns"] <= 100_000_000 and
            0 < end["after_ns"] - end["before_ns"] <= 100_000_000,
            "CPU sample read span is outside business scope")
    seconds = (end["after_ns"] - start["before_ns"]) / 1e9
    result = {}
    require(set(start["processes"]) == set(end["processes"]) == {"core", "edge"},
            "missing daemon CPU")
    for name, first in start["processes"].items():
        last = end["processes"][name]
        for key in ("pid", "start_ticks", "device", "inode"):
            require(type(first[key]) is int and first[key] > 0 and
                    first[key] == last[key], "CPU PID/executable identity changed")
        ticks = last["ticks"] - first["ticks"]
        require(type(ticks) is int and ticks >= 0, "bad CPU counter")
        result[name] = {"cpu_seconds": ticks / start["hz"],
                        "percent_one_logical_cpu": 100 * ticks / start["hz"] / seconds,
                        "window_seconds": seconds}
    return result


def host_conditions():
    cpuinfo = Path("/proc/cpuinfo").read_text()
    models = sorted({line.split(":", 1)[1].strip() for line in cpuinfo.splitlines()
                     if line.startswith(("model name", "Hardware"))})
    require(bool(models) and all(models), "missing CPU model")
    cgroup = {}
    for name in ("cpu.max", "cpu.stat", "cpuset.cpus.effective"):
        path = Path("/sys/fs/cgroup") / name
        if path.exists():
            cgroup[name] = path.read_text().strip()
    return {"cpu_models": models, "logical_cpus": os.cpu_count(),
            "affinity": sorted(os.sched_getaffinity(0)), "kernel": run("uname", "-a"),
            "lscpu": run("lscpu", "--json"), "cgroup": cgroup,
            "topology": TOPOLOGY, "physical_link_measurement": False,
            "bidirectional_rates_are_never_summed": True,
            "queue_changes": False, "crypto_disabled": False,
            "artificial_delay_ms": 0, "application_write_bytes": 65536}


def aggregate(trials, expected_sha, expected_binary_sha, conditions):
    require(len(expected_sha) == 40 and all(c in "0123456789abcdef" for c in expected_sha),
            "bad expected source SHA")
    require(len(expected_binary_sha) == 64 and
            all(c in "0123456789abcdef" for c in expected_binary_sha), "bad binary SHA")
    require(conditions["topology"] == TOPOLOGY and conditions["cpu_models"] and
            all(type(x) is str and x.strip() for x in conditions["cpu_models"]) and
            conditions["affinity"] and conditions["logical_cpus"] > 0 and
            conditions["kernel"] and conditions["lscpu"] and
            conditions["physical_link_measurement"] is False and
            conditions["bidirectional_rates_are_never_summed"] is True and
            conditions["queue_changes"] is False and conditions["crypto_disabled"] is False and
            conditions["artificial_delay_ms"] == 0 and
            conditions["application_write_bytes"] == 65536, "bad/missing actual conditions")
    expected_order = [(transport, repetition, gso) for transport in TRANSPORTS
                      for repetition in range(1, REPETITIONS + 1) for gso in (0, 1)]
    require([(t["transport"], t["repetition"], t["gso"]) for t in trials] == expected_order,
            "insufficient, duplicate or nonalternating trials")
    cells = {}
    for trial in trials:
        require(trial["source_sha"] == expected_sha and
                trial["binary_sha256"] == expected_binary_sha, "bad trial SHA")
        require(trial["smoke_returncode"] == 0, "fixture/smoke failed")
        evidence = trial["conditions"]
        require(set(evidence) == {"before", "after"}, "missing namespace conditions")
        for when in evidence.values():
            require(set(when) == {"core", "edge"}, "missing endpoint conditions")
            for endpoint in when.values():
                require(all(endpoint[k] for k in ("links", "qdisc", "tcp", "routes", "sysctls")),
                        "missing actual network conditions")
                require("netem" not in endpoint["qdisc"], "artificial delay/shaping forbidden")
        if trial["transport"] != "direct":
            require(trial["cdn"]["scope"] == "isolated-tls-terminating-websocket-reverse-proxy-not-public-cdn"
                    and trial["cdn"]["explicit_endpoint"] is True
                    and trial["cdn"]["upgrade_101_count"] >= 1, "missing actual CDN-facing WS upgrade")
        rounds = trial["rounds"]
        require([r["application_streams"] for r in rounds] == [1, 4], "missing single/multi flow")
        for round_ in rounds:
            require(set(round_["directions"]) == {"edge-to-core", "core-to-edge"}, "missing direction")
            windows = []
            for direction, pair in round_["directions"].items():
                sent, received = pair["sender"], pair["receiver"]
                flows = round_["application_streams"]
                require(sent["role"] == "sender" and received["role"] == "receiver" and
                        sent["application_streams"] == received["application_streams"] == flows,
                        "bad flow/role scope")
                require(sent["integrity_verified"] is True, "SHA not verified")
                require(sent["bytes"] == received["bytes"] > 0 and
                        sent["aggregate_sha256"] == received["aggregate_sha256"] and
                        len(sent["aggregate_sha256"]) == 64 and
                        all(c in "0123456789abcdef" for c in sent["aggregate_sha256"]),
                        "aggregate SHA/count mismatch")
                require(len(sent["flows"]) == len(received["flows"]) == flows, "missing per-flow evidence")
                for i, (a, b) in enumerate(zip(sent["flows"], received["flows"])):
                    require(a == b and a["id"] == i and type(a["bytes"]) is int and a["bytes"] > 0
                            and len(a["sha256"]) == 64 and
                            all(c in "0123456789abcdef" for c in a["sha256"]), "per-flow SHA/count mismatch")
                require(sum(f["bytes"] for f in sent["flows"]) == sent["bytes"], "byte sum mismatch")
                begin, stop, end = sent["business_start_ns"], sent["business_end_ns"], received["business_end_ns"]
                require(all(type(v) is int for v in (begin, stop, end)) and
                        DURATION_SECONDS <= (stop - begin) / 1e9 <= DURATION_SECONDS + 5 and
                        end >= stop and 0 <= end - stop <= 10e9, "not sustained business load")
                require(0 <= received["first_payload_ns"] - begin <= 2e9,
                        "invalid receiver business window")
                require(sent["application_write_bytes"] == received["application_write_bytes"] == 65536,
                        "small-send/syscall stress is not a gate sample")
                seconds = (end - begin) / 1e9
                rate = sent["bytes"] * 8 / seconds / 1e6
                require(number(rate) and rate > 0, "missing throughput")
                cpu = cpu_result(sent["cpu_start"], received["cpu_end"], begin, end)
                pair["computed"] = {"mbps": rate, "seconds": seconds, "cpu": cpu}
                windows.append((begin, stop))
                key = (trial["transport"], trial["gso"], flows, direction)
                cells.setdefault(key, []).append(rate)
            overlap = min(w[1] for w in windows) - max(w[0] for w in windows)
            require(overlap >= (DURATION_SECONDS - .5) * 1e9, "not measured full duplex")
    summary = []
    for key, rates in sorted(cells.items()):
        require(len(rates) == REPETITIONS, "insufficient cell samples")
        q1, _, q3 = statistics.quantiles(rates, n=4, method="inclusive")
        median = statistics.median(rates)
        summary.append(dict(zip(("transport", "gso", "application_streams", "direction"), key),
                            samples=rates, minimum=min(rates), maximum=max(rates), median=median,
                            q1=q1, q3=q3, iqr=q3-q1, passed=median >= FLOOR_MBPS))
    require(len(summary) == 16, "missing gate cells")
    return {"schema": 1, "source_sha": expected_sha, "binary_sha256": expected_binary_sha,
            "floor_mbps": FLOOR_MBPS, "repetitions": REPETITIONS,
            "quantiles": "statistics.quantiles(n=4,method=inclusive)",
            "passed": all(cell["passed"] for cell in summary), "cells": summary}
