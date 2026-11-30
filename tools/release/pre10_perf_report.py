#!/usr/bin/env python3
"""Render evidence only; never changes exit status of the actual gate."""
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
print("## Pre10 strict performance gate")
print("\n500 Mbps per independent direction, GSO profile and flow-count median; three repetitions.")
print("\nTwo daemons and the TLS reverse proxy share one runner/kernel. Not a physical link or public CDN SLA.")
if (root / "host.json").exists():
    host = json.loads((root / "host.json").read_text())
    print("\nCPU: " + ", ".join(host["cpu_models"]))
if (root / "summary.json").exists():
    result = json.loads((root / "summary.json").read_text())
    print("\nCandidate: `" + result["source_sha"] + "` / binary `" + result["binary_sha256"] + "`")
    print("\n|Transport|GSO|Flows|Direction|Trials Mbps|Min|Median|Max|IQR|Result|")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for c in result["cells"]:
        print(f'|{c["transport"]}|{c["gso"]}|{c["application_streams"]}|{c["direction"]}|'
              + ", ".join(f"{v:.2f}" for v in c["samples"]) +
              f'|{c["minimum"]:.2f}|{c["median"]:.2f}|{c["maximum"]:.2f}|{c["iqr"]:.2f}|'
              + ("PASS" if c["passed"] else "BLOCK") + "|")
else:
    print("\n**BLOCKED: no complete validated matrix. No throughput claim.**")
if (root / "gate-failure.json").exists():
    print("\nFailure: `" + json.loads((root / "gate-failure.json").read_text())["error"].replace("`", "'") + "`")
print("\nRaw flow digests, monotonic intervals, verified daemon CPU and actual namespace conditions are retained as artifacts.")
