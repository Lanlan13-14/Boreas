#!/usr/bin/env python3
"""CI-only production TCP pacing control; do not alter any network queues."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from netns_retransmit_probe import snapshot, cpu, run

phase, core, edge, work = sys.argv[1:]
if phase != 'ready':
    raise SystemExit(0)
out = Path(os.environ['BOREAS_RETRANSMIT_EVIDENCE'])
out.mkdir(parents=True, exist_ok=True)
pids = {name: int(Path(work, name + '.pid').read_text()) for name in ('core', 'edge')}
servers = []
try:
    for ns, address in ((core, '10.20.1.1'), (edge, '10.20.1.2')):
        servers.append(subprocess.Popen(['ip', 'netns', 'exec', ns, 'iperf3', '-s', '-B', address, '-p', '18085'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    deadline = time.monotonic() + 5
    while not all('18085' in run(ns, 'ss', '-Hltn', 'sport = :18085') for ns in (core, edge)):
        if time.monotonic() >= deadline:
            raise RuntimeError('listeners not ready')
        time.sleep(.01)
    # Aggregate 100/200/400 Mbps per direction: 4 fixed-rate TCP senders.
    # 1 ms userspace pacing, Linux/socket/TUN defaults unchanged. These are
    # load sweeps, not evidence of a hard real-time or no-drop guarantee.
    for rate in (100, 200, 400):
        label = f'rate{rate}'
        before = {ns: snapshot(ns) for ns in (core, edge)}
        c0 = {n: cpu(pid) for n, pid in pids.items()}
        clients, files = [], []
        started = time.monotonic()
        try:
            for ns, target, direction in ((edge, '10.20.1.1', 'e2c'), (core, '10.20.1.2', 'c2e')):
                file = (out / f'{label}-{direction}.json').open('w')
                files.append(file)
                clients.append(subprocess.Popen(['ip', 'netns', 'exec', ns, 'iperf3', '-c', target, '-p', '18085', '-P', '4', '-b', f'{rate // 4}M', '--pacing-timer', '1000', '-t', '6', '-l', '1310', '-J'], stdout=file, stderr=subprocess.PIPE))
            for client in clients:
                _, err = client.communicate(timeout=20)
                assert client.returncode == 0, err.decode()[:1000]
            meta = {'requested_total_mbps_per_direction': rate, 'flows': 4, 'send_length': 1310, 'pacing_profile': 'unchanged', 'window_seconds': time.monotonic() - started, 'clock_ticks': os.sysconf('SC_CLK_TCK'), 'cpu_before': c0, 'cpu_after': {n: cpu(pid) for n, pid in pids.items()}, 'before': before, 'after': {ns: snapshot(ns) for ns in (core, edge)}}
            (out / f'{label}-telemetry.json').write_text(json.dumps(meta, indent=2))
            print('A1_CONTROLLED_LOAD', rate, flush=True)
        finally:
            for client in clients:
                if client.poll() is None:
                    client.terminate()
                    client.wait(timeout=5)
            for file in files:
                file.close()
finally:
    for server in servers:
        server.terminate()
        server.wait(timeout=5)
