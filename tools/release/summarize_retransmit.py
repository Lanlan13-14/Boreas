#!/usr/bin/env python3
"""Summarize *measured* iperf windows; absent data never becomes zero."""
import json
from pathlib import Path
import statistics
import sys


def counters(text, section):
    lines = text.splitlines()
    for a, b in zip(lines, lines[1:]):
        if a.startswith(section + ':') and b.startswith(section + ':'):
            return dict(zip(a.split()[1:], map(int, b.split()[1:])))
    return {}


def summarize(root):
    groups = {}
    for path in sorted(Path(root).glob('*/*-telemetry.json')):
        meta = json.loads(path.read_text())
        trial, mode = path.parent.name.split('-', 1)
        transport, gso = mode.rsplit('-', 1)
        for direction, ns_index, process in [('e2c', 1, 'edge'), ('c2e', 0, 'core')]:
            report = json.loads(path.with_name(path.stem.removesuffix('-telemetry')+'-'+direction+'.json').read_text())
            if 'error' in report:
                raise ValueError(f'{path}: iperf failed: {report["error"]}')
            end = report['end']
            sent, received = end['sum_sent'], end['sum_received']
            ns = list(meta['before'])[ns_index]
            before, after = meta['before'][ns], meta['after'][ns]
            net_before, net_after = counters(before['netstat'], 'TcpExt'), counters(after['netstat'], 'TcpExt')
            snmp_before, snmp_after = counters(before['snmp'], 'Tcp'), counters(after['snmp'], 'Tcp')
            delta = lambda a, b, k: None if k not in a or k not in b else b[k]-a[k]
            links_before = {i['ifname']: i.get('stats64', i.get('stats', {})) for i in json.loads(before['links'])}
            links_after = {i['ifname']: i.get('stats64', i.get('stats', {})) for i in json.loads(after['links'])}
            drops = {}
            for name in ('btun0', 'veth-core', 'veth-edge'):
                if name in links_before and name in links_after:
                    drops[name] = {d: delta(links_before[name][d], links_after[name][d], 'dropped') for d in ('rx', 'tx')}
            qdiscs_before = {(q['dev'],q['handle']): q for q in json.loads(before['qdisc'])}
            qdiscs_after = {(q['dev'],q['handle']): q for q in json.loads(after['qdisc'])}
            row = {'pacing_profile': meta.get('pacing_profile', 'unchanged'), 'trial': trial, 'transport': transport, 'gso': gso, 'direction': direction, 'flows': meta['flows'], 'length': meta['send_length'], 'mbps': received['bits_per_second']/1e6, 'inner_retransmits': sent['retransmits'], 'inner_retransmit_scope': 'iperf-sender', 'system_retransmits_all_tcp': delta(snmp_before, snmp_after, 'RetransSegs'), 'tcp_timeouts_all_tcp': delta(net_before,net_after,'TCPTimeouts'), 'tcp_input_checksum_errors_all_tcp': delta(snmp_before,snmp_after,'InCsumErrors'), 'interface_drops': drops, 'qdisc_drops': {str(k): delta(qdiscs_before[k],v,'drops') for k,v in qdiscs_after.items() if k in qdiscs_before}, 'process_one_cpu_percent': (meta['cpu_after'][process]['ticks']-meta['cpu_before'][process]['ticks'])/meta['clock_ticks']/meta['window_seconds']*100}
            print(json.dumps(row))
            key=(transport,gso,direction,meta['flows'],meta['send_length'],row['pacing_profile'])
            groups.setdefault(key,[]).append(row)
    for key, rows in groups.items():
        speeds=[r['mbps'] for r in rows]
        q=statistics.quantiles(speeds,n=4) if len(speeds)>=2 else [None]*3
        print(json.dumps({'summary': key, 'n': len(rows), 'median_mbps': statistics.median(speeds), 'min_mbps': min(speeds), 'max_mbps': max(speeds), 'iqr_mbps': None if q[0] is None else q[2]-q[0], 'retransmits': [r['inner_retransmits'] for r in rows]}))
    if not groups:
        raise ValueError('No completed measurement windows')


if __name__ == '__main__':
    summarize(sys.argv[1])
