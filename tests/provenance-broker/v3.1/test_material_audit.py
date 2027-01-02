"""Mutation checks for the material auditor, not runtime integration tests."""

import ast
import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location(
    "material_audit", ROOT / "scripts/validate_provenance_broker.py"
)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

PROVENANCE_SCRIPTS = (
    "scripts/validate_provenance_broker.py",
    "scripts/validate_provenance_broker_v2.py",
    "scripts/validate_provenance_extraction_run.py",
    "scripts/compare_provenance_broker.py",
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


class ProvenanceScriptsAstGuard(unittest.TestCase):
    def test_no_assert_statements_in_provenance_scripts(self):
        for rel in PROVENANCE_SCRIPTS:
            with self.subTest(script=rel):
                source = (ROOT / rel).read_text(encoding="utf-8")
                tree = ast.parse(source, filename=rel)
                assert_lines = sorted(
                    node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)
                )
                self.assertEqual(
                    assert_lines,
                    [],
                    f"{rel} contém instruções `assert` proibidas sob python -O nas linhas: {assert_lines}",
                )


class MaterialAuditHardening(unittest.TestCase):
    def setUp(self):
        self.profile = audit.load(ROOT / "schemas/provenance-broker/profile-v1.json")
        self.fixture = audit.load(Path(__file__).parent / "fixtures/P-02.json")

    def _load_json_text(self, raw_text: str):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "sample.json"
            path.write_text(raw_text, encoding="utf-8")
            return audit.load(path)

    def test_python_optimize_flag_still_rejects_mutated_fixture(self):
        probe = (
            "import copy, importlib.util, sys; from pathlib import Path; "
            "root = Path(sys.argv[1]); "
            "spec = importlib.util.spec_from_file_location('m', root / 'scripts/validate_provenance_broker.py'); "
            "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); "
            "profile = mod.load(root / 'schemas/provenance-broker/profile-v1.json'); "
            "fixture = mod.load(root / 'tests/provenance-broker/v3.1/fixtures/P-02.json'); "
            "fixture['expected_output']['snapshot']['valid_until'] += 1; "
            "mod.audit(fixture, profile)"
        )
        run = subprocess.run(
            [sys.executable, "-O", "-c", probe, str(ROOT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(
            run.returncode,
            0,
            "audit() deve rejeitar fixture mutado mesmo sob python -O",
        )
        self.assertIn("ValueError", run.stderr)

    def test_load_rejects_utf8_bom(self):
        with self.assertRaises(ValueError):
            self._load_json_text("\ufeff" + json.dumps({"ok": 1}))

    def test_load_rejects_non_nfc_unicode_string(self):
        with self.assertRaises(ValueError):
            self._load_json_text(json.dumps({"label": "cafe\u0301"}, ensure_ascii=False))

    def test_load_rejects_escaped_non_nfc_unicode_string(self):
        with self.assertRaises(ValueError):
            self._load_json_text('{"label":"cafe\\u0301"}')

    def test_load_rejects_non_nfc_json_key(self):
        with self.assertRaises(ValueError):
            self._load_json_text('{"cafe\\u0301":1}')

    def test_load_rejects_nfc_colliding_json_keys(self):
        with self.assertRaises(ValueError):
            self._load_json_text('{"caf\\u00e9":1,"cafe\\u0301":2}')

    def test_audit_rejects_uppercase_hex_in_source_bytes(self):
        f = copy.deepcopy(self.fixture)
        f["chunks"][0]["source_bytes_hex"] = f["chunks"][0]["source_bytes_hex"].upper()
        self.assertNotEqual(
            f["chunks"][0]["source_bytes_hex"], self.fixture["chunks"][0]["source_bytes_hex"]
        )
        with self.assertRaises(ValueError):
            audit.audit(f, self.profile)

    def test_audit_rejects_whitespace_in_hex(self):
        f = copy.deepcopy(self.fixture)
        f["chunks"][0]["source_bytes_hex"] = " " + f["chunks"][0]["source_bytes_hex"] + "\n"
        with self.assertRaises(ValueError):
            audit.audit(f, self.profile)

    def test_audit_rejects_uppercase_hex_in_signature(self):
        f = copy.deepcopy(self.fixture)
        f["observations"]["bundle"]["signature_hex"] = f["observations"]["bundle"][
            "signature_hex"
        ].upper()
        self.assertNotEqual(
            f["observations"]["bundle"]["signature_hex"],
            self.fixture["observations"]["bundle"]["signature_hex"],
        )
        with self.assertRaises(ValueError):
            audit.audit(f, self.profile)

    def test_audit_rejects_uppercase_hex_in_proof_sibling(self):
        f = copy.deepcopy(self.fixture)
        f["chunks"][0]["proof"]["steps"][0]["hash"] = f["chunks"][0]["proof"]["steps"][0][
            "hash"
        ].upper()
        self.assertNotEqual(
            f["chunks"][0]["proof"]["steps"][0]["hash"],
            self.fixture["chunks"][0]["proof"]["steps"][0]["hash"],
        )
        with self.assertRaises(ValueError):
            audit.audit(f, self.profile)


if __name__ == "__main__":
    unittest.main()
