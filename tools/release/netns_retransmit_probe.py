#!/usr/bin/env python3
"""Bounded, opt-in inner/outer TCP loss diagnostics in disposable netns only."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time


def run(ns, *args):
    return subprocess.check_output(['ip', 'netns', 'exec', ns, *args], text=True, timeout=10)


def snapshot(ns):
    return {name: run(ns, *args) for name, args in {
        'links': ('ip', '-s', '-j', 'link', 'show'),
        'qdisc': ('tc', '-s', '-j', 'qdisc', 'show'),
        'tcp': ('ss', '-tin'),
        'snmp': ('cat', '/proc/net/snmp'),
        'netstat': ('cat', '/proc/net/netstat'),
    }.items()}


def cpu(pid):
    stat = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return {'ticks': int(stat[11]) + int(stat[12]), 'starttime': int(stat[19])}


def main():
    phase, core, edge, work = sys.argv[1:]
    if phase != 'ready':
        return
    out = Path(os.environ['BOREAS_RETRANSMIT_EVIDENCE'])
    out.mkdir(parents=True, exist_ok=True)
    processes = {name: int(Path(work, name+'.pid').read_text()) for name in ('core', 'edge')}
    servers = []
    samples = []
    stop = threading.Event()
    try:
        for ns, address in ((core, '10.20.1.1'), (edge, '10.20.1.2')):
            servers.append(subprocess.Popen(['ip', 'netns', 'exec', ns, 'iperf3', '-s', '-B', address, '-p', '18085'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        deadline = time.monotonic() + 5
        while not all('18085' in run(ns, 'ss', '-Hltn', 'sport = :18085') for ns in (core, edge)):
            if time.monotonic() >= deadline:
                raise RuntimeError('iperf listeners did not start')
            stop.wait(.05)
        # Long enough to trigger a congested window; 1 and 4 application flows,
        # with small and near-MTU sends as separate rounds. Never change queues.
        profiles = ('noqueue', 'fq', 'noqueue', 'fq') if os.environ.get('BOREAS_TUN_PACING_EXPERIMENT') == '1' else ('unchanged',)
        for profile_index, profile in enumerate(profiles):
            if profile != 'unchanged':
                for ns in (core, edge):
                    if profile == 'fq':
                        run(ns, 'tc', 'qdisc', 'replace', 'dev', 'btun0', 'root', 'fq')
                    else:
                        # Only disposable test interfaces, restoring noqueue.
                        subprocess.run(['ip','netns','exec',ns,'tc','qdisc','del','dev','btun0','root'], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for flows, length in ((1, 128), (1, 1310), (4, 1310)):
                measure_round(core, edge, out, processes, samples, stop, profile_index, profile, flows, length)
        (out/'tcp-samples.json').write_text(json.dumps(samples))
    finally:
        for s in servers:
            s.terminate()
            s.wait(timeout=5)


def measure_round(core, edge, out, processes, samples, stop, profile_index, profile, flows, length):
    label = f'p{flows}-l{length}' if profile == 'unchanged' else f'{profile_index}-{profile}-p{flows}-l{length}'
    before = {ns: snapshot(ns) for ns in (core, edge)}
    before_cpu = {n: cpu(p) for n, p in processes.items()}
    start = time.monotonic()
    clients, files = [], []
    try:
        for ns, target, direction in ((edge, '10.20.1.1', 'e2c'), (core, '10.20.1.2', 'c2e')):
            f = (out / f'{label}-{direction}.json').open('w')
            files.append(f)
            clients.append(subprocess.Popen(['ip', 'netns', 'exec', ns, 'iperf3', '-c', target, '-p', '18085', '-t', '6', '-P', str(flows), '-l', str(length), '-J'], stdout=f, stderr=subprocess.PIPE))
        while any(c.poll() is None for c in clients):
            if time.monotonic() - start > 30:
                raise RuntimeError('bounded iperf timeout')
            samples.append({'round': label, 'elapsed': time.monotonic()-start, 'core': run(core, 'ss', '-tin'), 'edge': run(edge, 'ss', '-tin')})
            stop.wait(.25)
        for c in clients:
            if c.returncode:
                raise RuntimeError(c.communicate()[1].decode()[:1000])
        elapsed = time.monotonic()-start
        after_cpu = {n: cpu(p) for n, p in processes.items()}
        for n in processes:
            if before_cpu[n]['starttime'] != after_cpu[n]['starttime']:
                raise RuntimeError('daemon restarted in business window')
        result = {'scope': 'same-kernel-netns-not-public-CDN', 'pacing_profile': profile, 'flows': flows, 'send_length': length, 'window_seconds': elapsed, 'clock_ticks': os.sysconf('SC_CLK_TCK'), 'cpu_before': before_cpu, 'cpu_after': after_cpu, 'before': before, 'after': {ns: snapshot(ns) for ns in (core, edge)}}
        (out / (label+'-telemetry.json')).write_text(json.dumps(result, indent=2))
        print('BOREAS_RETRANSMIT_WINDOW', label, elapsed, flush=True)
    finally:
        for c in clients:
            if c.poll() is None:
                c.terminate()
                c.wait(timeout=5)
        for f in files:
            f.close()


if __name__ == '__main__':
    main()
