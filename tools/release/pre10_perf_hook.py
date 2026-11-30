#!/usr/bin/env python3
"""Disposable namespace hooks; TLS termination plus re-encrypted WSS upstream."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

from pre10_perf_common import dump, proc, require, run

HERE = Path(__file__).resolve().parent


def wait_until(predicate, deadline, message):
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(.025)
    raise ValueError(message)


def conditions(names):
    result = {}
    for label, ns in zip(("core", "edge"), names):
        def nsrun(*args):
            return run("ip", "netns", "exec", ns, *args)
        result[label] = {"links": nsrun("ip", "-details", "-statistics", "link", "show"),
                         "qdisc": nsrun("tc", "-s", "qdisc", "show"),
                         "tcp": nsrun("ss", "-tin"),
                         "routes": nsrun("ip", "route", "show", "table", "all"),
                         "sysctls": nsrun("sysctl", "net.ipv4.tcp_congestion_control",
                                          "net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem",
                                          "net.core.rmem_max", "net.core.wmem_max"),
                         "offloads": nsrun("ethtool", "-k", "veth-" + label)}
        require("netem" not in result[label]["qdisc"], "netem forbidden in hard gate")
    return result


def setup(names, work, output):
    if os.environ["BOREAS_NETNS_TRANSPORT"] != "cdn-wss":
        return
    core, _ = names
    # Both endpoints have no default route. The front end has a distinct
    # namespace-local veth address, terminates outer TLS, forwards the actual
    # WebSocket upgrade, verifies the origin TLS certificate and cannot decrypt
    # PQ-WG E2E payloads. This is NOT a public CDN measurement.
    subprocess.run(["ip", "-n", core, "addr", "add", "192.0.2.3/24", "dev", "veth-core"], check=True)
    nginx = shutil.which("nginx")
    require(nginx is not None, "nginx required for isolated CDN-facing WSS fixture")
    config = output / "nginx.conf"
    config.write_text(f'''daemon off;
master_process off;
worker_processes 1;
pid {output}/nginx.pid;
error_log {output}/nginx-error.log notice;
events {{ worker_connections 64; }}
http {{
  log_format evidence '$status $http_upgrade $upstream_status';
  access_log {output}/nginx-access.log evidence;
  server {{
    listen 192.0.2.3:8443 ssl;
    server_name wss.boreas.test;
    ssl_protocols TLSv1.3;
    ssl_certificate {work}/core-mat/outer.pem;
    ssl_certificate_key {work}/core-mat/outer.key;
    location /tunnel {{
      proxy_pass https://192.0.2.1:8443;
      proxy_http_version 1.1;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection upgrade;
      proxy_set_header Host wss.boreas.test:8443;
      proxy_ssl_server_name on;
      proxy_ssl_name wss.boreas.test;
      proxy_ssl_verify on;
      proxy_ssl_trusted_certificate {work}/edge-mat/outer-ca.pem;
      proxy_ssl_protocols TLSv1.3;
      proxy_buffering off;
      proxy_request_buffering off;
      proxy_read_timeout 180s;
      proxy_send_timeout 180s;
    }}
  }}
}}
''')
    # nginx is restricted to the disposable Core network namespace. A wrapper
    # PID is never used for daemon CPU evidence (only the actual boreas inode).
    log = (output / "nginx-launch.log").open("w")
    process = subprocess.Popen(["ip", "netns", "exec", core, nginx, "-p", str(output),
                                "-c", str(config)], stdout=log, stderr=subprocess.STDOUT)
    dump(output / "proxy.json", {"pid": process.pid,
        "start_ticks": int(Path(f"/proc/{process.pid}/stat").read_text().rsplit(") ", 1)[1].split()[19])})
    wait_until(lambda: "192.0.2.3:8443" in run("ip", "netns", "exec", core, "ss", "-ltn"),
               time.monotonic()+5, "isolated proxy did not listen")


def ready(names, work, output):
    binary = os.environ["BOREAS_PERFGATE_BINARY"]
    pids = {name: int((work / (name + ".pid")).read_text()) for name in ("core", "edge")}
    deadline = time.monotonic() + 5
    for name, pid in pids.items():
        while True:
            try:
                proc(pid, binary)
                break
            except (OSError, ValueError):
                require(time.monotonic() < deadline, "daemon exec identity unavailable")
                time.sleep(.025)
    os.environ["BOREAS_PERFGATE_PIDS"] = json.dumps(pids)
    def connected():
        try:
            statuses = [json.loads(run(binary, "ctl", "status", "--socket", str(work / (name + "-state/control.sock"))))
                        for name in pids]
            return all(status.get("daemon_connected") is True for status in statuses)
        except (OSError, ValueError, subprocess.SubprocessError):
            return False
    wait_until(connected, time.monotonic()+10, "daemons not connected before gate")
    snapshots = {"before": conditions(names)}
    rounds = []
    for flows in (1, 4):
        # All four workers use the same kernel monotonic clock. Each sender
        # measures its actual start, and reducer verifies duplex overlap.
        os.environ["BOREAS_PERFGATE_START_NS"] = str(time.monotonic_ns() + 2_000_000_000)
        workers = []
        def launch(role, label, local, peer):
            file = output / f"{flows}-{role}-{label}.json"
            marker = output / f"{flows}-{label}.ready"
            log = (output / f"{flows}-{role}-{label}.log").open("w")
            process = subprocess.Popen(["ip", "netns", "exec", names[0 if label == "core" else 1],
                "python3", str(HERE / "pre10_perf_probe.py"), role, local, peer, str(flows),
                str(file), str(marker)], stdout=log, stderr=subprocess.STDOUT)
            workers.append((process, log, file))
        try:
            launch("receive", "core", "10.20.1.1", "10.20.1.2")
            launch("receive", "edge", "10.20.1.2", "10.20.1.1")
            wait_until(lambda: all((output / f"{flows}-{label}.ready").exists() for label in pids),
                       time.monotonic()+3, "probe receivers not ready")
            launch("send", "edge", "10.20.1.2", "10.20.1.1")
            launch("send", "core", "10.20.1.1", "10.20.1.2")
            deadline = time.monotonic() + 45
            for process, _, _ in workers:
                require(process.wait(timeout=max(.1, deadline-time.monotonic())) == 0,
                        "business worker failed (raw logs retained)")
            data = [json.loads(path.read_text()) for _, _, path in workers]
            rounds.append({"application_streams": flows, "directions": {
                "edge-to-core": {"sender": data[2], "receiver": data[0]},
                "core-to-edge": {"sender": data[3], "receiver": data[1]}}})
        finally:
            for process, log, _ in workers:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=3)
                log.close()
    snapshots["after"] = conditions(names)
    dump(output / "business.json", {"rounds": rounds, "conditions": snapshots})


def cleanup(output):
    path = output / "proxy.json"
    if path.exists():
        token = json.loads(path.read_text())
        pid = token["pid"]
        try:
            start = int(Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19])
            if start == token["start_ticks"]:
                os.kill(pid, signal.SIGTERM)
        except FileNotFoundError:
            pass
        except ProcessLookupError:
            pass


if __name__ == "__main__":
    phase, core, edge, directory = sys.argv[1:]
    output = Path(os.environ["BOREAS_PERFGATE_TRIAL_DIR"])
    if phase == "setup":
        setup((core, edge), Path(directory), output)
    elif phase == "ready":
        ready((core, edge), Path(directory), output)
    elif phase not in ("verify", "cleanup"):
        raise SystemExit("unknown hook phase")
    if phase == "cleanup":
        cleanup(output)
