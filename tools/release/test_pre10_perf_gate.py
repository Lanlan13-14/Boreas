#!/usr/bin/env python3
"""Gate contract tests use synthetic evidence/Python sockets, never Boreas/Rust."""
import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from pre10_perf_common import CPU_SCOPE, TOPOLOGY, TRANSPORTS, aggregate, cpu_result, proc
import pre10_perf_probe as probe

SHA = "a" * 40
BINARY = "b" * 64


def snapshot(before, after, ticks):
    return {"scope": CPU_SCOPE, "before_ns": before, "after_ns": after, "hz": 100,
            "processes": {name: {"pid": index + 1, "start_ticks": 100, "device": 10,
                                  "inode": 20, "ticks": ticks, "rss_bytes": 4096}
                          for index, name in enumerate(("core", "edge"))}}


def fixture(rate=600):
    conditions = {"cpu_models": ["AMD EPYC 7763"], "logical_cpus": 4, "affinity": [0, 1],
                  "kernel": "Linux", "lscpu": "{}", "topology": TOPOLOGY,
                  "physical_link_measurement": False, "queue_changes": False,
                  "bidirectional_rates_are_never_summed": True, "crypto_disabled": False,
                  "artificial_delay_ms": 0, "application_write_bytes": 65536}
    network = {k: "actual" for k in ("links", "qdisc", "tcp", "routes", "sysctls")}
    trials = []
    for transport in TRANSPORTS:
        for repetition in (1, 2, 3):
            for gso in (0, 1):
                rounds = []
                for flows in (1, 4):
                    count = int(rate * 8.01 * 1e6 / 8) // flows
                    evidence = {"application_streams": flows, "application_write_bytes": 65536,
                        "bytes": count * flows, "aggregate_sha256": "c" * 64,
                        "flows": [{"id": i, "bytes": count, "sha256": "d" * 64} for i in range(flows)]}
                    sender = dict(evidence, role="sender", integrity_verified=True,
                                  business_start_ns=1_000_000_000, business_end_ns=9_000_000_000,
                                  cpu_start=snapshot(998_000_000, 999_000_000, 100))
                    receiver = dict(evidence, role="receiver", first_payload_ns=1_001_000_000,
                                    business_end_ns=9_010_000_000,
                                    cpu_end=snapshot(9_011_000_000, 9_012_000_000, 800))
                    rounds.append({"application_streams": flows, "directions": {
                        "edge-to-core": {"sender": copy.deepcopy(sender), "receiver": copy.deepcopy(receiver)},
                        "core-to-edge": {"sender": copy.deepcopy(sender), "receiver": copy.deepcopy(receiver)}}})
                trials.append({"transport": transport, "repetition": repetition, "gso": gso,
                    "source_sha": SHA, "binary_sha256": BINARY, "smoke_returncode": 0,
                    "conditions": {when: {name: copy.deepcopy(network) for name in ("core", "edge")}
                                   for when in ("before", "after")}, "rounds": rounds,
                    "cdn": {"scope": "isolated-tls-terminating-websocket-reverse-proxy-not-public-cdn",
                            "explicit_endpoint": True, "upgrade_101_count": 1}})
    return trials, conditions


class GateTests(unittest.TestCase):
    def check(self, trials=None, host=None):
        if trials is None:
            trials, host = fixture()
        return aggregate(trials, SHA, BINARY, host)

    def test_600_passes_all_16_cells(self):
        result = self.check()
        self.assertTrue(result["passed"])
        self.assertEqual(len(result["cells"]), 16)
        self.assertEqual(result["cells"][0]["iqr"], 0)

    def test_500_is_inclusive(self):
        trials, host = fixture(500)
        self.assertTrue(self.check(trials, host)["passed"])

    def test_499_999_blocks_even_fast_cpu(self):
        trials, host = fixture(499.999)
        host["cpu_models"] = ["Very fast CPU"]
        self.assertFalse(self.check(trials, host)["passed"])

    def test_slow_cpu_not_required_to_reach_1000(self):
        self.assertTrue(self.check()["passed"])

    def test_directions_never_sum(self):
        trials, host = fixture(300)
        self.assertFalse(self.check(trials, host)["passed"])

    def test_median_not_best_trial_or_average(self):
        trials, host = fixture(400)
        for trial in trials:
            if trial["repetition"] == 3:
                for round_ in trial["rounds"]:
                    for pair in round_["directions"].values():
                        for role in ("sender", "receiver"):
                            data = pair[role]
                            data["bytes"] *= 10
                            for flow in data["flows"]:
                                flow["bytes"] *= 10
        self.assertFalse(self.check(trials, host)["passed"])

    def test_missing_duplicate_or_bad_order_fails(self):
        for mutate in (lambda t: t.pop(), lambda t: t.append(t[0]), lambda t: t.reverse()):
            trials, host = fixture()
            mutate(trials)
            with self.assertRaises(ValueError):
                self.check(trials, host)

    def test_bad_expected_sha(self):
        trials, host = fixture()
        with self.assertRaises(ValueError):
            aggregate(trials, "main", BINARY, host)

    def test_missing_scope_sha_integrity_and_clock_fail_closed(self):
        def pair(trials):
            return trials[0]["rounds"][0]["directions"]["edge-to-core"]
        mutations = [
            lambda t, h: t[0].update(source_sha="f" * 40),
            lambda t, h: t[0].update(binary_sha256="f" * 64),
            lambda t, h: t[0].update(smoke_returncode=1),
            lambda t, h: h.update(cpu_models=[]),
            lambda t, h: h.update(affinity=[]),
            lambda t, h: h.update(queue_changes=True),
            lambda t, h: h.update(artificial_delay_ms=35),
            lambda t, h: h.update(crypto_disabled=True),
            lambda t, h: pair(t)["sender"].update(integrity_verified=False),
            lambda t, h: pair(t)["receiver"].update(aggregate_sha256="e" * 64),
            lambda t, h: pair(t)["sender"]["flows"][0].update(sha256="0" * 64),
            lambda t, h: pair(t)["sender"].update(application_write_bytes=128),
            lambda t, h: pair(t)["sender"].update(business_end_ns=1_035_000_000),
            lambda t, h: pair(t)["receiver"].update(first_payload_ns=0),
            lambda t, h: pair(t)["sender"]["cpu_start"].update(scope="whole-fixture"),
            lambda t, h: pair(t)["sender"]["cpu_start"].update(hz=0),
            lambda t, h: pair(t)["receiver"]["cpu_end"]["processes"]["core"].update(inode=21),
            lambda t, h: pair(t)["receiver"]["cpu_end"]["processes"]["edge"].update(start_ticks=101),
            lambda t, h: pair(t)["receiver"]["cpu_end"]["processes"].pop("edge"),
            lambda t, h: pair(t)["receiver"]["cpu_end"].update(before_ns=10_000_000_000),
            lambda t, h: t[6]["cdn"].update(upgrade_101_count=0),
            lambda t, h: t[6]["cdn"].update(explicit_endpoint=False),
            lambda t, h: t[0]["conditions"]["before"]["core"].update(qdisc="netem delay 35ms"),
        ]
        for index, mutate in enumerate(mutations):
            with self.subTest(case=index):
                trials, host = fixture()
                mutate(trials, host)
                with self.assertRaises((ValueError, KeyError, TypeError)):
                    self.check(trials, host)

    def test_missing_flow_direction_or_data_fails(self):
        for mutation in (lambda r: r["directions"].pop("core-to-edge"),
                         lambda r: r["directions"]["edge-to-core"].pop("receiver"),
                         lambda r: r.update(application_streams=2)):
            trials, host = fixture()
            mutation(trials[0]["rounds"][0])
            with self.assertRaises((ValueError, KeyError)):
                self.check(trials, host)

    def test_cpu_snapshot_rejects_impostor_executable(self):
        with self.assertRaises(ValueError):
            proc(os.getpid(), "/bin/sh")

    def test_iqr_inclusive_and_raw_trials_preserved(self):
        trials, host = fixture()
        target = [t for t in trials if t["transport"] == "direct" and t["gso"] == 0]
        for trial, scale in zip(target, (1, 2, 3)):
            pair = trial["rounds"][0]["directions"]["edge-to-core"]
            for role in ("sender", "receiver"):
                pair[role]["bytes"] *= scale
                pair[role]["flows"][0]["bytes"] *= scale
        cell = self.check(trials, host)["cells"][1]  # alphabetical core-to-edge first
        self.assertEqual(cell["samples"], [600, 1200, 1800])
        self.assertEqual(cell["median"], 1200)
        self.assertEqual(cell["iqr"], 600)

    def test_python_socket_bulk_integrity_using_existing_primitives(self):
        for flows in (1, 4):
            with self.subTest(flows=flows):
                pairs = [socket.socketpair() for _ in range(flows)]
                results = {}
                errors = []
                def receive():
                    try:
                        results["receiver"] = probe.transfer({i: p[1] for i, p in enumerate(pairs)}, True, start)
                    except BaseException as error:
                        errors.append(error)
                start = time.monotonic_ns() + 30_000_000
                with patch.object(probe, "DURATION_SECONDS", .1), patch.object(probe, "cpu_snapshot", return_value={}):
                    thread = threading.Thread(target=receive)
                    thread.start()
                    sent, frame = probe.transfer({i: p[0] for i, p in enumerate(pairs)}, False, start)
                    thread.join(3)
                    self.assertFalse(thread.is_alive())
                    self.assertFalse(errors)
                    received, reported = results["receiver"]
                    probe.legacy._multistream_verify(frame, reported)
                    self.assertGreater(sent["bytes"], 0)
                    self.assertEqual(sent["flows"], received["flows"])
                    self.assertLessEqual(sent["business_end_ns"], received["business_end_ns"])
                for a, b in pairs:
                    a.close()
                    b.close()


if __name__ == "__main__":
    unittest.main()
