#!/usr/bin/env python3
"""Unit tests for run_acceptance_suite.py.

Covers argument parsing, threshold/gate-mapping logic, JSON report
schema, and a small-scale (1 MiB) real TCP stream hash check plus the
idle-session probe on loopback.  The full 1 GiB run is exercised only
by the manual CI workflow (``--skip-1gib`` exists for quick checks).

Run:  python3 tools/perf/test_run_acceptance_suite.py -v
"""

import hashlib
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import run_acceptance_suite as suite  # noqa: E402


def _passing_metrics():
    return {
        "udp": [{"payload_size": 1400, "rx_mbps": 120.0, "tx_pps": 1.0,
                 "rx_pps": 1.0, "loss_pct": 0.0, "rtt_us_p50": 100.0}],
        "tcp": {"total_mbps": 1800.0},
        "stream_1gib": {"bytes": suite.EXPECTED_1GIB, "hash_match": True},
        "idle_sessions": {"sessions": 32, "succeeded": 32},
    }


class ArgumentParsingTest(unittest.TestCase):
    def test_defaults(self):
        args = suite.parse_args([])
        self.assertEqual(args.report_out, "perf-report.json")
        self.assertEqual(args.bind_host, "127.0.0.1")
        self.assertEqual(args.gib_bytes, 1073741824)
        self.assertFalse(args.skip_1gib)
        self.assertFalse(args.with_netns)

    def test_skip_flags_and_overrides(self):
        args = suite.parse_args(
            ["--skip-1gib", "--report-out", "/tmp/r.json",
             "--udp-duration", "0.5", "--with-netns",
             "--bind-host", "127.0.0.1"])
        self.assertTrue(args.skip_1gib)
        self.assertTrue(args.with_netns)
        self.assertEqual(args.report_out, "/tmp/r.json")
        self.assertEqual(args.udp_duration, 0.5)

    def test_nonpositive_duration_rejected(self):
        with self.assertRaises(SystemExit):
            suite.parse_args(["--udp-duration", "0"])

    def test_nonpositive_gib_bytes_rejected(self):
        with self.assertRaises(SystemExit):
            suite.parse_args(["--gib-bytes", "-1"])

    def test_unknown_flag_rejected(self):
        with self.assertRaises(SystemExit):
            suite.parse_args(["--no-such-flag"])


class StreamLogicTest(unittest.TestCase):
    def test_block_is_deterministic_and_sized(self):
        block = suite.generate_block(65536)
        self.assertEqual(len(block), 65536)
        self.assertEqual(block, suite.generate_block(65536))

    def test_sha256_of_stream_matches_manual(self):
        block = suite.generate_block(1024)
        expected = hashlib.sha256(block * 3 + block[:10]).hexdigest()
        self.assertEqual(suite._sha256_of_stream(1024 * 3 + 10, block),
                         expected)

    def test_small_stream_hash_match_over_real_socket(self):
        # 1 MiB real TCP stream; sender/receiver digests must agree.
        result = suite.run_stream_integrity(1024 * 1024)
        self.assertEqual(result["bytes"], 1024 * 1024)
        self.assertEqual(result["receiver_bytes"], 1024 * 1024)
        self.assertTrue(result["hash_match"], result)
        self.assertEqual(result["sender_sha256"],
                         result["receiver_sha256"])
        self.assertGreater(result["mbps"], 0)

    def test_small_block_size_stream(self):
        result = suite.run_stream_integrity(100000, block_size=1024)
        self.assertTrue(result["hash_match"], result)
        self.assertEqual(result["expected_bytes"], 100000)


class IdleProbeTest(unittest.TestCase):
    def test_idle_probe_all_succeed(self):
        result = suite.run_idle_probe(sessions=8)
        self.assertEqual(result["sessions"], 8)
        self.assertEqual(result["succeeded"], 8)
        self.assertIsNotNone(result["latency_ms_p50"])


class GateMappingTest(unittest.TestCase):
    def test_all_pass(self):
        report = suite.build_report(
            _passing_metrics(), commit="abc123",
            timestamp_utc="2026-01-01T00:00:00Z", host="Linux test")
        self.assertTrue(report["overall_pass"])
        self.assertEqual(suite.exit_code_for_report(report), 0)
        for name in ("G-DATA", "G-PERF", "G-E2E-COST"):
            self.assertEqual(report["gate_mapping"][name]["status"],
                             "measured_pass")

    def test_tcp_below_threshold_fails_perf(self):
        metrics = _passing_metrics()
        metrics["tcp"] = {"total_mbps": 100.0}
        gate = suite.build_gate_mapping(metrics)
        self.assertEqual(gate["G-PERF"]["status"], "measured_fail")

    def test_udp_below_threshold_fails_perf(self):
        metrics = _passing_metrics()
        metrics["udp"] = [{"payload_size": 1400, "rx_mbps": 10.0}]
        gate = suite.build_gate_mapping(metrics)
        self.assertEqual(gate["G-PERF"]["status"], "measured_fail")

    def test_hash_mismatch_fails_data(self):
        metrics = _passing_metrics()
        metrics["stream_1gib"] = {"bytes": suite.EXPECTED_1GIB,
                                  "hash_match": False}
        gate = suite.build_gate_mapping(metrics)
        self.assertEqual(gate["G-DATA"]["status"], "measured_fail")

    def test_wrong_byte_count_fails_data(self):
        metrics = _passing_metrics()
        metrics["stream_1gib"] = {"bytes": 123, "hash_match": True}
        gate = suite.build_gate_mapping(metrics)
        self.assertEqual(gate["G-DATA"]["status"], "measured_fail")

    def test_skipped_1gib_is_not_pass(self):
        metrics = _passing_metrics()
        metrics["stream_1gib"] = {"skipped": True, "bytes":
                                  suite.EXPECTED_1GIB, "hash_match": None}
        report = suite.build_report(metrics)
        self.assertEqual(report["gate_mapping"]["G-DATA"]["status"],
                         "skipped")
        self.assertFalse(report["overall_pass"])
        self.assertEqual(suite.exit_code_for_report(report), 1)

    def test_idle_failure_fails_cost_gate(self):
        metrics = _passing_metrics()
        metrics["idle_sessions"] = {"sessions": 32, "succeeded": 30}
        gate = suite.build_gate_mapping(metrics)
        self.assertEqual(gate["G-E2E-COST"]["status"], "measured_fail")

    def test_report_never_claims_approval(self):
        report = suite.build_report(_passing_metrics())
        self.assertIs(report["production_approved"], False)


class ReportSchemaTest(unittest.TestCase):
    def test_schema_keys_and_json_roundtrip(self):
        report = suite.build_report(
            _passing_metrics(), commit="deadbeef",
            timestamp_utc="2026-01-01T00:00:00Z", host="Linux x86_64")
        for key in ("schema_version", "commit", "timestamp_utc", "host",
                    "metrics", "gate_mapping", "overall_pass"):
            self.assertIn(key, report)
        self.assertEqual(report["commit"], "deadbeef")
        self.assertEqual(report["thresholds"]["gib_bytes"], 1073741824)
        self.assertEqual(report["thresholds"]["tcp_total_mbps_min"], 500.0)
        self.assertEqual(report["thresholds"]["udp_1400b_rx_mbps_min"], 50.0)
        encoded = json.dumps(report)
        self.assertEqual(json.loads(encoded)["overall_pass"], True)

    def test_write_report_creates_file(self):
        import tempfile
        report = suite.build_report(_passing_metrics(), commit="c1")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "nested", "perf-report.json")
            suite._write_report(report, path)
            with open(path, encoding="utf-8") as fh:
                loaded = json.load(fh)
            self.assertEqual(loaded["commit"], "c1")
            self.assertTrue(loaded["overall_pass"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
