#!/usr/bin/env python3
"""CI-only same-runner owner backpressure proof, including old-code failure."""
import json
import os
from pathlib import Path
import re
import statistics
import subprocess

ROOT = Path.cwd()
EVIDENCE = ROOT / "evidence"
TEST = "node_runtime::owner::backpressure_tests::"


def run(args, *, cwd=ROOT, capture=False):
    return subprocess.run(args, cwd=cwd, check=True, text=True,
                          stdout=subprocess.PIPE if capture else None)


def build(tree):
    result = run(["cargo", "test", "--release", "--locked", "-p", "boreas-tunnel",
                  "--features", "openssl-inner-tls", "--lib", "--no-run",
                  "--message-format=json"], cwd=tree, capture=True)
    executables = [row["executable"] for line in result.stdout.splitlines()
                   if (row := json.loads(line)).get("reason") == "compiler-artifact"
                   and row.get("executable")]
    assert len(executables) == 1, executables
    return executables[0]


def isolated(binary, name, output, expected=0):
    command = ["sudo", "--preserve-env=GITHUB_ACTIONS,BOREAS_OPENSSL_BIN,OPENSSL_CONF",
               "timeout", "20", "unshare", "--net", "--mount", "--fork", "sh", "-ec",
               'mount --make-rprivate /; mount -t sysfs sysfs /sys; '
               'ip link set lo up; sysctl -qw net.ipv6.conf.all.disable_ipv6=1; '
               'exec "$1" "$2" --ignored --exact --nocapture --test-threads=1',
               "fixture", binary, TEST + name]
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT)
    output.write_text(result.stdout)
    print(result.stdout, flush=True)
    assert "running 1 test" in result.stdout, "zero-test false success"
    if expected == 0:
        assert result.returncode == 0, output
    else:
        assert result.returncode != 0 and "a full retained packet is not progress" in result.stdout, output
    return result.stdout


def main():
    assert os.environ.get("GITHUB_ACTIONS") == "true", "CI compilation only"
    EVIDENCE.mkdir(exist_ok=True)
    baseline = Path(os.environ["RUNNER_TEMP"]) / "owner-baseline"
    run(["git", "worktree", "add", "--detach", str(baseline), os.environ["BASELINE"]])
    relative = Path("crates/boreas-tunnel/src/node_runtime/owner.rs")
    test_path = Path("crates/boreas-tunnel/src/node_runtime/owner/backpressure_tests.rs")
    (baseline / test_path).parent.mkdir(parents=True, exist_ok=True)
    (baseline / test_path).write_bytes((ROOT / test_path).read_bytes())
    with (baseline / relative).open("a") as target:
        target.write("\n#[cfg(test)]\nmod backpressure_tests;\n")
    (EVIDENCE / "baseline-test-only.patch").write_text(
        run(["git", "diff", "--binary"], cwd=baseline, capture=True).stdout)
    old = build(baseline)
    candidate = build(ROOT)
    regression = "full_worker_parks_without_losing_capacity_wake_or_reverse_progress"
    isolated(old, regression, EVIDENCE / "negative-control.log", expected=1)
    isolated(candidate, regression, EVIDENCE / "regression.log")
    samples = {"baseline": [], "candidate": []}
    for repetition in range(3):
        order = ("baseline", "candidate") if repetition % 2 == 0 else ("candidate", "baseline")
        for version in order:
            text = isolated(old if version == "baseline" else candidate,
                            "blocked_owner_cpu_diagnostic",
                            EVIDENCE / f"cpu-{repetition}-{version}.log")
            match = re.search(r"blocked_owner ticks=(\d+) wall_seconds=([\d.]+) cpu_seconds=([\d.]+)", text)
            assert match, text
            ticks, wall, cpu = match.groups()
            samples[version].append({"ticks": int(ticks), "wall_seconds": float(wall), "cpu_seconds": float(cpu)})
    old_cpu = statistics.median(row["cpu_seconds"] for row in samples["baseline"])
    new_cpu = statistics.median(row["cpu_seconds"] for row in samples["candidate"])
    report = {"samples": samples, "cpu_reduction_percent": 100 * (1 - new_cpu / old_cpu),
              "scope": "blocked real TUN owner only; not useful-byte goodput or Go comparison"}
    (EVIDENCE / "blocked-owner-cpu.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    assert new_cpu < old_cpu / 2, "blocked owner must use less than half baseline CPU"
    assert all(row["ticks"] <= 100 for row in samples["candidate"]), "candidate still spins"


if __name__ == "__main__":
    main()
