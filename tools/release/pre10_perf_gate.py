#!/usr/bin/env python3
"""Fail-closed 500 Mbps merge gate. Must run as root on a disposable CI runner."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from pre10_perf_common import TRANSPORTS, aggregate, dump, host_conditions, require, run
from pre10_perf_hook import cleanup

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent


def sha256(path):
    return hashlib.file_digest(Path(path).open("rb"), "sha256").hexdigest()


def execute(args):
    require(os.geteuid() == 0, "requires isolated Linux runner root/netns privileges")
    forbidden = [name for name in os.environ if name.startswith("BOREAS_") and
                 not name.startswith("BOREAS_PERFGATE_") and name != "BOREAS_OPENSSL_BIN"]
    require(not forbidden, "ambient fixture overrides forbidden: " + ", ".join(forbidden))
    require(re.fullmatch("[0-9a-f]{40}", args.expected_sha), "bad source SHA")
    root = Path(args.source_root).resolve(strict=True)
    sha = run("git", "-c", "safe.directory=" + str(root), "-C", str(root), "rev-parse", "HEAD")
    require(sha == args.expected_sha, "checkout differs from candidate SHA")
    require(not run("git", "-c", "safe.directory=" + str(root), "-C", str(root), "status",
                    "--porcelain", "--untracked-files=no"),
            "tracked candidate files are dirty")
    binary = Path(args.binary).resolve(strict=True)
    require(sha256(binary) == args.binary_sha256, "binary SHA mismatch")
    build = json.loads(Path(args.build_manifest).read_text())
    require(build["source_sha"] == args.expected_sha and
            build["binary_sha256"] == args.binary_sha256, "binary is not exact candidate")
    review = json.loads((root / "tools/dependencies/openssl-review.json").read_text())
    require(build["openssl_commit"] == review.get("fixed_commit", {}).get("sha", "openssl-" + review["version"]) and
            build["openssl_archive_sha256"] == review.get("fixed_commit", {}).get("archive_sha256", review["configuration_review"]["release_sha256"]) and
            build["openssl_verified"] is True and
            build["crypto_features"] == "openssl-inner-tls" and
            build["cargo_locked"] is True, "missing reviewed OpenSSL/locked crypto build")
    require(sorted(build["openssl_options"]) ==
            sorted(review["configuration_review"]["required_options"]), "OpenSSL option drift")
    evidence_dir = Path(args.build_manifest).resolve().parent
    for name, digest in build["evidence_sha256"].items():
        require(Path(name).name == name and sha256(evidence_dir / name) == digest,
                "build verifier evidence missing/corrupt")
    require(set(build["evidence_sha256"]) == {"openssl-build.txt", "openssl-runtime.txt"},
            "missing build/runtime verification")
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    dump(output / "build-manifest.json", build)
    conditions = host_conditions()
    conditions["nginx_version"] = subprocess.run(["nginx", "-V"], text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True).stdout
    dump(output / "host.json", conditions)
    os.environ["BOREAS_PERFGATE_BINARY"] = str(binary)
    trials = []
    failed = False
    for transport in TRANSPORTS:
        for repetition in (1, 2, 3):
            for gso in (0, 1):
                directory = output / f"{transport}-r{repetition}-gso{gso}"
                directory.mkdir()
                env = os.environ.copy()
                env.update(BOREAS_NETNS_TRANSPORT="direct" if transport == "direct" else "cdn-wss",
                           BOREAS_NETNS_TCPV4_GSO=str(gso), BOREAS_NETNS_WAN_TUNED="0",
                           BOREAS_NETNS_EDGE_LIFETIME_SECONDS="75",
                           BOREAS_MIN_THROUGHPUT_MBPS="0.001",  # legacy connectivity only, NOT the gate
                           BOREAS_NETNS_HOOK=str(HERE / "pre10_perf_hook.sh"),
                           BOREAS_NETNS_HOOK_VERSION="1", BOREAS_PERF_TIMEOUT_SECONDS="30",
                           BOREAS_PERFGATE_TRIAL_DIR=str(directory))
                os.environ["BOREAS_NETNS_TRANSPORT"] = env["BOREAS_NETNS_TRANSPORT"]
                log = directory / "smoke.log"
                try:
                    with log.open("w") as handle:
                        result = subprocess.run(["timeout", "--kill-after=5s", "150s", "bash",
                            str(root / "tools/release/netns_daemon_smoke.sh"), str(HERE / "pre10_perf_exec.py")],
                            env=env, stdout=handle, stderr=subprocess.STDOUT, timeout=160)
                    require(result.returncode == 0, "smoke failed; see raw log")
                    trial = json.loads((directory / "business.json").read_text())
                    trial.update(transport=transport, repetition=repetition, gso=gso,
                                 source_sha=args.expected_sha, binary_sha256=args.binary_sha256,
                                 smoke_returncode=result.returncode)
                    if transport != "direct":
                        access = directory / "nginx-access.log"
                        lines = access.read_text().splitlines() if access.exists() else []
                        trial["cdn"] = {"scope": "isolated-tls-terminating-websocket-reverse-proxy-not-public-cdn",
                                        "explicit_endpoint": True,
                                        "upgrade_101_count": sum(line.lower() == "101 websocket 101" for line in lines)}
                    trials.append(trial)
                    dump(directory / "trial.json", trial)
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    failed = True
                    dump(directory / "failure.json", {"error": str(error), "transport": transport,
                                                       "repetition": repetition, "gso": gso})
                finally:
                    cleanup(directory)
                    dump(output / "raw-trials.json", trials)
    require(not failed, "at least one trial failed; no missing sample may be dropped")
    summary = aggregate(trials, args.expected_sha, args.binary_sha256, conditions)
    dump(output / "summary.json", summary)
    dump(output / "validated-trials.json", trials)
    print(json.dumps(summary, indent=2, sort_keys=True))
    require(summary["passed"], "median below hard 500 Mbps floor; merge blocked")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", default=str(ROOT))
    parser.add_argument("--binary", required=True)
    parser.add_argument("--binary-sha256", required=True)
    parser.add_argument("--expected-sha", required=True)
    parser.add_argument("--build-manifest", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    try:
        execute(args)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        dump(Path(args.output) / "gate-failure.json", {"passed": False, "error": str(error)})
        print("MERGE BLOCKED: " + str(error), file=sys.stderr)
        return 1
    print("MERGE GATE PASSED: all sixteen independent medians >= 500 Mbps")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
