#!/usr/bin/env python3
"""CI-only negative control: revert only the old buffered scheduling predicate.

The unchanged production unit test must fail with the original complete-frame
bypass. This is a deterministic scheduler regression, NOT a no-drop stress claim.
"""
from pathlib import Path
import os
import subprocess

if os.environ.get('GITHUB_ACTIONS') != 'true':
    raise SystemExit('CI only')
path = Path('crates/boreas-cli/src/daemon.rs')
source = path.read_text()
# Run after cargo fmt, matching a structural token rather than its whitespace.
needle = 'completed >= TUN_FAIR_INBOUND_QUANTUM || '
assert source.count(needle) == 1, 'scheduler predicate changed; update negative control'
# Keep argument referenced for deny(warnings), without changing old semantics.
mutant = source.replace(needle, 'completed == usize::MAX || ')
try:
    path.write_text(mutant)
    result = subprocess.run(['cargo', 'test', '--locked', '-p', 'boreas-cli',
                             '--features', 'openssl-inner-tls', '--bin', 'boreas',
                             'daemon::linux_daemon::watchdog_tests::tun_fairness_complete_prefetch_yields_after_bounded_quantum',
                             '--', '--exact', '--nocapture'], capture_output=True, text=True)
    Path('evidence/old-scheduler-negative-control.log').write_text(result.stdout + result.stderr)
    assert result.returncode != 0, 'old complete-frame bypass unexpectedly passed'
    assert 'test result: FAILED. 0 passed; 1 failed;' in result.stdout, 'not a regression assertion failure'
finally:
    path.write_text(source)
print('OLD scheduler fails the exact regression assertion; production source restored')
