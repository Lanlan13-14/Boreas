"""Unit tests for the standalone Boreas vector verifier."""
import importlib.util
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).resolve().parents[1] / "verify_vectors.py"
SPEC = importlib.util.spec_from_file_location("verify_vectors", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
verify_vectors = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify_vectors)


class AppHeaderTests(unittest.TestCase):
    def test_accepts_all_header_kinds_and_zero_body(self):
        for kind, name in ((1, "Control"), (2, "HopIpBatch"), (3, "RelayCircuit")):
            with self.subTest(kind=name):
                raw = bytes((3, kind, 0, 0, 0, 0, 0, 0))
                if kind == 1:
                    with self.assertRaises(verify_vectors.Reject) as caught:
                        verify_vectors.parse_app_header(raw)
                    self.assertEqual(caught.exception.category, "empty_control")
                else:
                    parsed = verify_vectors.parse_app_header(raw)
                    self.assertEqual(parsed["kind"], name)
                    self.assertEqual(parsed["body_len"], 0)

    def test_accepts_maximum_body_length(self):
        raw = bytes.fromhex("0302000000010000")
        self.assertEqual(verify_vectors.parse_app_header(raw)["body_len"], 65536)

    def test_rejects_wrong_size_and_invalid_fields(self):
        cases = (
            (bytes.fromhex("03030000000000"), "invalid_length"),
            (bytes.fromhex("0203000000000000"), "bad_version"),
            (bytes.fromhex("0304000000000000"), "unknown_kind"),
            (bytes.fromhex("0303000100000000"), "bad_flags"),
            (bytes.fromhex("0303000000010001"), "body_too_large"),
            (bytes.fromhex("0301000000000000"), "empty_control"),
        )
        for raw, category in cases:
            with self.subTest(category=category):
                with self.assertRaises(verify_vectors.Reject) as caught:
                    verify_vectors.parse_app_header(raw)
                self.assertEqual(caught.exception.category, category)


class StrictCBORTests(unittest.TestCase):
    def test_accepts_supported_item_types(self):
        vectors = (
            "00",          # unsigned integer
            "20",          # negative integer
            "4100",        # byte string
            "6161",        # UTF-8 text
            "80",          # empty array
            "a0",          # empty map
            "a201000200",  # canonical integer-keyed map
        )
        for encoded in vectors:
            with self.subTest(encoded=encoded):
                self.assertEqual(verify_vectors.parse_cbor(bytes.fromhex(encoded)), "canonical_item")

    def test_rejects_non_shortest_arguments(self):
        for encoded in ("1801", "1900ff", "1a0000ffff", "1b00000000ffffffff"):
            with self.subTest(encoded=encoded):
                self.assertRejects(encoded, "non_shortest")

    def test_rejects_duplicate_or_noncanonical_map_order(self):
        for encoded in ("a201000101", "a202000100", "a2616200616100"):
            with self.subTest(encoded=encoded):
                self.assertRejects(encoded, "duplicate_or_key_order")

    def test_rejects_unsupported_indefinite_float_simple_and_tag(self):
        for encoded in ("9fff", "5fff", "f90000", "f4", "c000"):
            with self.subTest(encoded=encoded):
                category = "unsupported_indefinite" if encoded in ("9fff", "5fff") else "unsupported_float_simple_tag"
                self.assertRejects(encoded, category)

    def test_rejects_bad_text_and_trailing_bytes(self):
        self.assertRejects("61ff", "invalid_utf8")
        self.assertRejects("0000", "trailing_bytes")

    def test_rejects_truncation_and_limits(self):
        self.assertRejects("4100", "length_limit", max_len=1)
        self.assertRejects("8100", "depth_limit", max_depth=0)
        self.assertRejects("4200", "truncated")
        self.assertRejects("18", "truncated")
        self.assertRejects("1c", "unsupported_reserved")

    def assertRejects(self, encoded, category, **kwargs):
        with self.assertRaises(verify_vectors.Reject) as caught:
            verify_vectors.parse_cbor(bytes.fromhex(encoded), **kwargs)
        self.assertEqual(caught.exception.category, category)


class ManagementObjectTests(unittest.TestCase):
    def test_candidate_management_fixture_matches_typed_decoder(self):
        fixture_path = Path(__file__).resolve().parents[2] / "docs/protocol/vectors/management-objects-candidate-v2.json"
        import json
        document = json.loads(fixture_path.read_text(encoding="utf-8"))
        self.assertEqual(verify_vectors.verify_management_document(document), [])

    def test_default_cbor_parser_has_hard_depth_cap(self):
        deeply_nested = bytes.fromhex("81" * 40 + "00")
        with self.assertRaises(verify_vectors.Reject) as caught:
            verify_vectors.parse_cbor(deeply_nested)
        self.assertEqual(caught.exception.category, "depth_limit")


    def test_signature_input_uses_exact_raw_bytes(self):
        vector = {
            "id": "sig", "kind": "signature_input", "object_type": 1,
            "schema_version": 1, "raw_tbs_hex": "616263", "valid": True,
            "expected_hex": "424f524541532d4d474d542d4f424a454354000001010000000000000003616263",
        }
        self.assertIsNone(verify_vectors._management_vector(vector, 0))
        vector["expected_hex"] = "00"
        self.assertIn("signature input", verify_vectors._management_vector(vector, 0))

    def test_rejects_cross_type_and_unknown_critical_extension(self):
        fixture_path = Path(__file__).resolve().parents[2] / "docs/protocol/vectors/management-objects-candidate-v2.json"
        import json
        document = json.loads(fixture_path.read_text(encoding="utf-8"))
        node_fixture = next(
            vector for vector in document["vectors"]
            if vector.get("id") == "node-identity-minimal-valid"
        )
        # Start from a generator-produced, canonical NodeIdentity TBS and alter
        # only the encoded envelope object_type (key 1), retaining its body.
        cross_type = bytearray.fromhex(node_fixture["raw_tbs_hex"])
        self.assertEqual(cross_type[:5], bytes.fromhex("ab00020101"))
        cross_type[4] = 2  # AttachmentLease type with a NodeIdentity body.
        with self.assertRaises(verify_vectors.Reject) as caught:
            verify_vectors.parse_management_tbs(bytes(cross_type))
        self.assertEqual(caught.exception.category, "invalid_field")

        critical_fixture = next(
            vector for vector in document["vectors"]
            if vector.get("id") == "unknown-critical-extension"
        )
        with self.assertRaises(verify_vectors.Reject) as caught:
            verify_vectors.parse_management_tbs(bytes.fromhex(critical_fixture["raw_tbs_hex"]))
        self.assertEqual(caught.exception.category, critical_fixture["expected_error"])


class NodeIdentityV2Tests(unittest.TestCase):
    """v2 ML-DSA-only: NodeIdentity body keys 0..11, key 11 is scope; no Ed25519 key."""

    def fixture(self):
        import json
        fixture_path = Path(__file__).resolve().parents[2] / "docs/protocol/vectors/management-objects-candidate-v2.json"
        return json.loads(fixture_path.read_text(encoding="utf-8"))

    def tbs_hex(self):
        document = self.fixture()
        return next(
            vector for vector in document["vectors"]
            if vector.get("id") == "node-identity-minimal-valid"
        )["raw_tbs_hex"]

    def test_v2_body_has_no_ed25519_key_and_scope_at_key_11(self):
        tbs = bytes.fromhex(self.tbs_hex())
        self.assertEqual(len(tbs), 103)
        decoded = verify_vectors.parse_management_tbs(tbs)
        self.assertNotIn("identity_pub_ed25519_hex", decoded)
        self.assertEqual(decoded["subject"], ["Node", 2])
        self.assertEqual(decoded["seq"], 1)

    def test_v1_schema_version_is_rejected_with_version_error(self):
        # v1 envelope: schema_version byte 2 -> 1 (canonical CBOR 00 02 -> 00 01).
        tbs = bytes.fromhex(self.tbs_hex())
        v1 = tbs.replace(bytes.fromhex("ab0002"), bytes.fromhex("ab0001"), 1)
        self.assertNotEqual(v1, tbs)
        with self.assertRaises(verify_vectors.Reject) as caught:
            verify_vectors.parse_management_tbs(v1)
        self.assertEqual(caught.exception.category, "unsupported_schema_version")

    def test_v1_shaped_13_field_body_is_rejected(self):
        # v2-stamped body with the v1 13-field shape (Ed25519 key at 11,
        # scope at 12) must not be rescued: re-encode body as 13 pairs.
        # Minimal byte surgery on the canonical fixture: body map header
        # 09ac (key 9, map(12)) -> 09ad (map(13)) and insert key 12 empty
        # bytes (0c40) before the extensions key 0a80. Order stays canonical.
        tbs = bytes.fromhex(self.tbs_hex())
        self.assertIn(bytes.fromhex("09ac"), tbs)
        self.assertIn(bytes.fromhex("0b400a80"), tbs)
        stale = tbs.replace(bytes.fromhex("09ac"), bytes.fromhex("09ad"), 1)
        stale = stale.replace(bytes.fromhex("0b400a80"), bytes.fromhex("0b40" + "0c40" + "0a80"), 1)
        with self.assertRaises(verify_vectors.Reject) as caught:
            verify_vectors.parse_management_tbs(stale)
        self.assertEqual(caught.exception.category, "invalid_field")

    def test_v1_format_document_is_rejected(self):
        document = self.fixture()
        errors = verify_vectors.verify_management_document(dict(document, format="boreas-management-object-tbs-v1"))
        self.assertTrue(any("boreas-management-object-tbs-v2" in e and "v1" in e for e in errors), errors)


class FixtureValidationTests(unittest.TestCase):
    def test_rejects_expected_result_mismatch(self):
        fixture = {
            "status": "candidate-not-frozen",
            "format": "boreas-proto-fixed-vectors-v1",
            "app_header": [],
            "cbor": [
                {"id": "lie", "input_hex": "00", "valid": False,
                 "expected": {"error": "malformed_input"}}
            ],
            "limits": {
                "depth_test_value_hex": "8100", "max_depth": 0,
                "depth_expected_error": "depth_limit",
                "length_test_value_hex": "4100", "max_len": 1,
                "length_expected_error": "length_limit",
            },
        }
        errors = verify_vectors.verify_document(fixture)
        self.assertTrue(any("unexpectedly accepted" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
