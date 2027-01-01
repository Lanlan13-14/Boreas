import json
from pathlib import Path
import unittest

from tools.candidate_bindings import (
    ROOT_AUTHORIZATION_CANDIDATE_VERSION,
    ROOT_AUTHORIZATION_DOMAIN,
    BindingError,
    parse_e2e_record,
    parse_root_authorization,
)

VECTORS = Path(__file__).resolve().parents[2] / "docs/protocol/vectors/security-bindings-candidate-v2.json"

class CandidateBindingVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads(VECTORS.read_text(encoding="utf-8"))

    def test_e2e_vectors(self):
        for v in self.vectors["e2e"]:
            with self.subTest(v=v["name"]):
                raw = bytes.fromhex(v["raw_hex"])
                if v["expected"] == "accept":
                    self.assertEqual(parse_e2e_record(raw)["message_type"], v["message_type"])
                else:
                    with self.assertRaises(BindingError) as cm: parse_e2e_record(raw)
                    self.assertEqual(cm.exception.category, v["failure"])

    def test_root_vectors(self):
        for v in self.vectors["root_authorization"]:
            with self.subTest(v=v["name"]):
                raw = bytes.fromhex(v["raw_hex"])
                if v["expected"] == "accept":
                    parsed = parse_root_authorization(raw)
                    self.assertEqual(parsed["purpose"], v["purpose"])
                else:
                    with self.assertRaises(BindingError) as cm: parse_root_authorization(raw)
                    self.assertEqual(cm.exception.category, v["failure"])

    def test_root_v2_layout_and_v1_rejection(self):
        # v2 ML-DSA-65 only: 13 keys 0..12, version 2, param=1 at key 5,
        # no Ed25519 DER field anywhere in the decoded result.
        self.assertEqual(ROOT_AUTHORIZATION_CANDIDATE_VERSION, 2)
        self.assertEqual(
            ROOT_AUTHORIZATION_DOMAIN, b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE-V2\0"
        )
        valid = next(
            v for v in self.vectors["root_authorization"] if v["expected"] == "accept"
        )
        parsed = parse_root_authorization(bytes.fromhex(valid["raw_hex"]))
        self.assertEqual(parsed["version"], 2)
        self.assertEqual(parsed["mldsa_parameter_set"], 1)
        self.assertNotIn("ed25519_der_hex", parsed)
        # Explicit old-v1 rejection: the v1 14-key dual Ed25519+ML-DSA layout
        # (Ed DER at key 5, param at 6, scope at 8) and a 13-key candidate
        # stamped schema version 1 are both rejected, never reinterpreted.
        v1 = bytes.fromhex(
            "ae 0001 0150 03030303030303030303030303030303 024101 0304 0401"
            " 054101 0601 074102 0847 a2008101018102 090a 0a14 0b01 0cf4 0d80"
        )
        with self.assertRaises(BindingError) as cm:
            parse_root_authorization(v1)
        self.assertEqual(cm.exception.category, "root_fields")
        v1_versioned = bytes.fromhex(
            "ad 0001 0150 03030303030303030303030303030303 024101 0304 0401"
            " 0501 064102 0747 a2008101018102 080a 0914 0a01 0bf4 0c80"
        )
        with self.assertRaises(BindingError) as cm:
            parse_root_authorization(v1_versioned)
        self.assertEqual(cm.exception.category, "root_version")

    def test_root_bounded_malformed_inputs(self):
        cases = [
            (b"\x00" * 16385, "root_too_large"),
            (b"\xb1", "root_map_too_large"),  # declared map size 17; reject before iterating
            (b"\x99\x01\x01", "root_scope_too_large"),  # declared array size 257
            (b"\xbf", "root_cbor_indefinite_or_reserved"),
            (b"\xa2\x00\x00\x00\x01", "root_map_keys"),  # duplicate key
            (b"\x81" * 9 + b"\x00", "root_cbor_truncated_or_depth"),
        ]
        for raw, category in cases:
            with self.subTest(category=category):
                with self.assertRaises(BindingError) as cm:
                    parse_root_authorization(raw)
                self.assertEqual(cm.exception.category, category)

if __name__ == "__main__": unittest.main()
