#!/usr/bin/env python3
"""CI-only paired actual node screen against independently accepted parent."""
import json
import os
from pathlib import Path
import re
import statistics
import subprocess


def run(command, **kwargs):
    return subprocess.run(command, check=True, text=True, **kwargs)


def main():
    assert os.environ.get("GITHUB_ACTIONS") == "true", "CI compilation only"
    root = Path.cwd()
    evidence = root / "evidence"
    base = Path(os.environ["RUNNER_TEMP"]) / "event-baseline"
    parent = "f362343e48d374db419db0be1fa0e3c593f3a390"
    run(["git", "worktree", "add", "--detach", str(base), parent])
    run(["cargo", "build", "--manifest-path", str(base / "Cargo.toml"), "--release",
         "--locked", "-p", "boreas-cli", "--features", "openssl-inner-tls"])
    binary = base / "target/release/boreas"
    result = run(["cargo", "test", "--locked", "-p", "boreas-tunnel", "--features",
                  "openssl-inner-tls", "--test", "mesh_probe_live", "--no-run",
                  "--message-format=json"], stdout=subprocess.PIPE)
    tests = [row["executable"] for line in result.stdout.splitlines()
             if (row := json.loads(line)).get("reason") == "compiler-artifact" and row.get("executable")]
    assert len(tests) == 1
    summary = []
    for repetition in range(2):
        order = ("baseline", "candidate") if repetition == 0 else ("candidate", "baseline")
        for version in order:
            output = evidence / f"screen-{repetition}-{version}"
            output.mkdir()
            node = binary if version == "baseline" else root / "target/release/boreas"
            command = ["sudo", "--preserve-env=GITHUB_ACTIONS,BOREAS_OPENSSL_BIN,OPENSSL_CONF", "env",
                       "BOREAS_NODE_SCREEN=" + str(output), "BOREAS_NODE_BINARY=" + str(node),
                       tests[0], "--ignored", "--exact", "node_process::node_v3_process_thin_edge_lifecycle_and_perf_gate",
                       "--nocapture", "--test-threads=1"]
            result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            (output / "fixture.log").write_text(result.stdout)
            assert result.returncode == 0 and "running 1 test" in result.stdout, result.stdout[-8000:]
            cpu_rows = re.findall(r"NODE_SCREEN profile=(\S+) reverse=(\S+) endpoint_cpu_seconds=([\d.]+)", result.stdout)
            idle = float(re.search(r"NODE_SCREEN idle_cpu_seconds=([\d.]+)", result.stdout).group(1))
            for profile, reverse, cpu in cpu_rows:
                client = json.loads((output / f"{profile}-{reverse}-client.json").read_text())
                server = json.loads((output / f"{profile}-{reverse}-server.json").read_text())
                receiver = client if reverse == "true" else server
                first = receiver["intervals"][0]["sum"]
                assert first.get("sender") is False and first["seconds"] >= 0.5
                received = client["end"]["sum_received"]
                summary.append({"repetition": repetition, "version": version, "profile": profile,
                                "reverse": reverse, "first_interval_bytes": first["bytes"],
                                "first_interval_seconds": first["seconds"],
                                "receiver_mbps": received["bits_per_second"] / 1e6,
                                "four_node_cpu_seconds": float(cpu), "idle_cpu_seconds": idle})
    report = {"baseline": parent, "samples": summary,
              "scope": "two paired screens; receiver first interval ~1s; established circuits, not cold handshake; no Go comparator"}
    (evidence / "node-screen.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    for profile in ("low-rtt", "rtt68ms"):
        for reverse in ("false", "true"):
            rows = [r for r in summary if r["profile"] == profile and r["reverse"] == reverse]
            old = statistics.median(r["receiver_mbps"] for r in rows if r["version"] == "baseline")
            new = statistics.median(r["receiver_mbps"] for r in rows if r["version"] == "candidate")
            assert new >= old * 0.8, (profile, reverse, old, new)


if __name__ == "__main__":
    main()
