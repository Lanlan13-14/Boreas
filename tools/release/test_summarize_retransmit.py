import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO

spec = importlib.util.spec_from_file_location('summary', Path(__file__).with_name('summarize_retransmit.py'))
summary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(summary)


class RetransmitSummary(unittest.TestCase):
    def test_counter_parser_never_invents_missing_zero(self):
        self.assertEqual(summary.counters('Tcp: RetransSegs InCsumErrors\nTcp: 12 3\n', 'Tcp'), {'RetransSegs': 12, 'InCsumErrors': 3})
        self.assertEqual(summary.counters('Tcp: RetransSegs\n', 'Tcp'), {})

    def test_two_directions_use_sender_namespace_and_measured_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp, '1-direct-gso0')
            root.mkdir()
            snap = {'links': '[]', 'qdisc': '[]', 'snmp': 'Tcp: RetransSegs InCsumErrors\nTcp: 0 0', 'netstat': 'TcpExt: TCPTimeouts\nTcpExt: 0'}
            after = dict(snap, snmp='Tcp: RetransSegs InCsumErrors\nTcp: 7 2')
            meta = {'flows': 1, 'send_length': 128, 'window_seconds': 2, 'clock_ticks': 100, 'cpu_before': {n: {'ticks': 10} for n in ('core', 'edge')}, 'cpu_after': {n: {'ticks': 110} for n in ('core', 'edge')}, 'before': {'core': snap, 'edge': snap}, 'after': {'core': after, 'edge': after}}
            (root/'p1-l128-telemetry.json').write_text(json.dumps(meta))
            for direction, retrans in [('e2c', 11), ('c2e', 22)]:
                report = {'end': {'sum_sent': {'retransmits': retrans}, 'sum_received': {'bits_per_second': 9000000}}}
                (root/f'p1-l128-{direction}.json').write_text(json.dumps(report))
            out = StringIO()
            with redirect_stdout(out):
                summary.summarize(tmp)
            rows = [json.loads(s) for s in out.getvalue().splitlines()]
            self.assertEqual([r['inner_retransmits'] for r in rows[:2]], [11, 22])
            self.assertEqual(rows[0]['mbps'], 9)
            self.assertEqual(rows[0]['process_one_cpu_percent'], 50)
            self.assertEqual(rows[0]['system_retransmits_all_tcp'], 7)
            self.assertIsNone(rows[2]['iqr_mbps'])

    def test_empty_evidence_is_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, 'No completed'):
                summary.summarize(tmp)


if __name__ == '__main__':
    unittest.main()
