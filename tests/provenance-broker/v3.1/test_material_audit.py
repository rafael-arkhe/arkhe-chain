"""Mutation checks for the material auditor, not runtime integration tests."""

import ast
import copy
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location(
    "material_audit", ROOT / "scripts/validate_provenance_broker.py"
)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

VALIDATOR_SCRIPTS = (
    ROOT / "scripts/validate_provenance_broker.py",
    ROOT / "scripts/validate_provenance_broker_v2.py",
    ROOT / "scripts/validate_provenance_extraction_run.py",
)


class MaterialAuditMutations(unittest.TestCase):
    def setUp(self):
        self.profile = audit.load(ROOT / "schemas/provenance-broker/profile-v1.json")
        self.fixture = audit.load(Path(__file__).parent / "fixtures/P-02.json")

    def test_rejects_extended_snapshot_validity(self):
        f = copy.deepcopy(self.fixture)
        f["expected_output"]["snapshot"]["valid_until"] += 1
        with self.assertRaises(ValueError):
            audit.audit(f, self.profile)

    def test_rejects_payload_bytes_not_bound_to_source(self):
        f = copy.deepcopy(self.fixture)
        f["expected_output"]["released_payload"]["chunks"][0]["bytes_hex"] = "00"
        with self.assertRaises(ValueError):
            audit.audit(f, self.profile)

    def test_rejects_superseded_chunk_in_chunks_only_payload(self):
        f = audit.load(Path(__file__).parent / "fixtures/P-05.json")
        f["expected_output"]["released_payload"]["chunks"].append(
            copy.deepcopy(self.fixture["expected_output"]["released_payload"]["chunks"][1])
        )
        with self.assertRaises(ValueError):
            audit.audit(f, self.profile)

    def test_rejects_changed_policy_without_binding_update(self):
        f = copy.deepcopy(self.fixture)
        f["policy"]["max_decision_ttl_ms"] += 1
        with self.assertRaises(ValueError):
            audit.audit(f, self.profile)

    def test_rejects_unpinned_signing_key(self):
        f = copy.deepcopy(self.fixture)
        f["anchors"]["public_key_hex"] = "00" * 32
        with self.assertRaises(ValueError):
            audit.audit(f, self.profile)

    def test_rejects_payload_on_negative_decision(self):
        f = audit.load(Path(__file__).parent / "fixtures/N-07.json")
        f["expected_output"]["released_payload"] = copy.deepcopy(
            self.fixture["expected_output"]["released_payload"]
        )
        with self.assertRaises(ValueError):
            audit.audit(f, self.profile)

    def test_rejects_tampered_policy_digest(self):
        f = copy.deepcopy(self.fixture)
        f["policy_digest"] = "00" * 32
        with self.assertRaises(ValueError):
            audit.audit(f, self.profile)

    def test_rejects_tampered_chunk_bytes_hex(self):
        f = copy.deepcopy(self.fixture)
        f["chunks"][0]["bytes_hex"] = "00"
        with self.assertRaises(ValueError):
            audit.audit(f, self.profile)

    def test_rejects_unicode_nfc_collision_in_load(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "nfc_collision.json"
            path.write_text('{"\u00e9": 1, "e\u0301": 2}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                audit.load(path)

    def test_rejects_whitespace_in_hex_fields(self):
        for bad_hex in ("00 01", " 00", "00\n", "00\t01", "0", "AA"):
            with self.subTest(bad_hex=bad_hex), self.assertRaises(ValueError):
                audit._parse_strict_hex(bad_hex)

        with self.assertRaises(ValueError):
            audit._parse_strict_hex("00" * 16, expected_bytes=32)

        f = copy.deepcopy(self.fixture)
        orig = f["chunks"][0]["bytes_hex"]
        f["chunks"][0]["bytes_hex"] = orig[:2] + " " + orig[2:]
        with self.assertRaises(ValueError):
            audit.audit(f, self.profile)

    def test_no_bare_assert_statements_in_provenance_validators(self):
        for script_path in VALIDATOR_SCRIPTS:
            with self.subTest(script=script_path.name):
                tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
                assert_lines = [
                    node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)
                ]
                self.assertEqual(
                    assert_lines,
                    [],
                    f"{script_path.name} ainda contém ast.Assert nas linhas: {assert_lines}",
                )


if __name__ == "__main__":
    unittest.main()
