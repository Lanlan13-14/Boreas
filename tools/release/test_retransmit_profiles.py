import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import summarize_retransmit as summary

class PacingTests(unittest.TestCase):
    def test_profiles_and_hyphenated_modes_remain_separate(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            base = root / '1-direct-gso0'
            base.mkdir()
            snap = {'links': '[]', 'qdisc': '[]', 'snmp': '', 'netstat': ''}
            meta = {'flows': 1, 'send_length': 128, 'window_seconds': 2, 'clock_ticks': 100,
                    'cpu_before': {n: {'ticks': 1} for n in ('core', 'edge')},
                    'cpu_after': {n: {'ticks': 101} for n in ('core', 'edge')},
                    'before': {'core': snap, 'edge': snap}, 'after': {'core': snap, 'edge': snap}}
            (base/'p1-l128-telemetry.json').write_text(json.dumps(meta))
            for direction in ('e2c', 'c2e'):
                (base/f'p1-l128-{direction}.json').write_text(json.dumps({'end': {
                    'sum_sent': {'retransmits': 0}, 'sum_received': {'bits_per_second': 1000000}}}))
            other = root / '2-cdn-wss-gso0'
            other.mkdir()
            for f in base.iterdir():
                (other / f.name).write_bytes(f.read_bytes())
            for directory, profile in ((base, 'fq'), (other, 'default')):
                p = directory / 'p1-l128-telemetry.json'
                if not p.exists():
                    p = next(directory.glob('*-telemetry.json'))
                meta = json.loads(p.read_text())
                meta['pacing_profile'] = profile
                p.write_text(json.dumps(meta))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                summary.summarize(root)
            rows = [json.loads(s) for s in output.getvalue().splitlines()]
            groups = [r for r in rows if 'summary' in r]
            self.assertEqual({r['summary'][0] for r in groups}, {'direct', 'cdn-wss'})
            self.assertEqual({r['summary'][-1] for r in groups}, {'fq', 'default'})

if __name__ == '__main__':
    unittest.main()
