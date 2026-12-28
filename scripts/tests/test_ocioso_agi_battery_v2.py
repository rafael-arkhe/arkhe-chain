"""Testes unitarios da bateria v2 (verifica fechamento de AUD-02, AUD-04 e AUD-05)."""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MOD_PATH = REPO_ROOT / "ops" / "gpu" / "build_ocioso_agi_battery_v2.py"
ORACLE_PATH = REPO_ROOT / "ops" / "gpu" / "copresence_oracle.py"
FIXTURES_PATH = REPO_ROOT / "eval" / "fixtures" / "actiongate_l2_copresence_v1.json"

spec = importlib.util.spec_from_file_location("build_ocioso_agi_battery_v2", MOD_PATH)
assert spec and spec.loader
v2 = importlib.util.module_from_spec(spec)
sys.modules["build_ocioso_agi_battery_v2"] = v2
spec.loader.exec_module(v2)


class TestOciosoAgiBatteryV2(unittest.TestCase):
    def test_command_under_limit_and_no_secrets(self) -> None:
        cmd = v2.build_command()
        self.assertLessEqual(len(cmd), v2.MAX_OCIOSO_CMD_LEN)
        self.assertNotIn("oc_", cmd)
        self.assertNotIn("apt-get", cmd)
        self.assertNotIn("pip install", cmd)

    def test_run_local_verifies_single_oracle_brier_split_and_per_seed_logs(self) -> None:
        expected_oracle_sha = hashlib.sha256(ORACLE_PATH.read_bytes()).hexdigest()
        expected_fixtures_sha = hashlib.sha256(FIXTURES_PATH.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            data = v2.run_local(out)
            self.assertEqual(data["schema"], "arkhe-ocioso-agi-battery/v2")
            self.assertFalse(data["authority"])
            self.assertFalse(data["capability_demonstrated"])
            self.assertFalse(data["agi_established"])

            # AUD-02: single canonical oracle verified by SHA-256
            prov = data["oracle_provenance"]
            self.assertTrue(prov["hashes_match"])
            self.assertEqual(prov["oracle_source_sha256"], expected_oracle_sha)
            self.assertEqual(prov["fixtures_source_sha256"], expected_fixtures_sha)
            cop = data["hcadg_copresence_t01_t10"]
            self.assertEqual((cop["passed"], cop["total"], cop["fp"], cop["fn"]), (10, 10, 0, 0))

            # Explicit limitations preserved (AUD-01/03/06/07)
            lim = data["limitations"]
            self.assertTrue(lim["synthetic_fixtures_only"])
            self.assertTrue(lim["synthetic_dataset_only"])
            self.assertFalse(lim["manifest_signed_by_third_party"])
            self.assertEqual(lim["independent_reproduction"], "PENDING")

            # AUD-04 & AUD-05
            if data.get("torch_available"):
                self.assertTrue(data["all_determinism_exact"])
                recs = data["multiseed_eval"]["per_seed_records"]
                self.assertEqual(len(recs), 5)
                self.assertTrue((out / "per_seed.jsonl").is_file())
                for rec in recs:
                    self.assertIn("top_label_brier_id", rec["metrics"])
                    self.assertIn("multiclass_brier_id", rec["metrics"])
                    self.assertIn("top_label_brier_ood", rec["metrics"])
                    self.assertIn("multiclass_brier_ood", rec["metrics"])
                    seed_sha = rec.pop("seed_sha256")
                    canon = json.dumps(rec, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
                    self.assertEqual(hashlib.sha256(canon).hexdigest(), seed_sha)
                    rec["seed_sha256"] = seed_sha

    def test_parse_strict_json_and_embedded_strict_loads_reject_f01_vectors(self) -> None:
        """Teste consumidor fail-first (F0.1): parse_strict_json e _strict_loads embutido permanecem stdlib-only e rejeitam vetores F0.1."""
        mod_source = MOD_PATH.read_text(encoding="utf-8")
        self.assertNotIn("verify_federation_contract", mod_source)

        rendered = v2.render_v2_source()
        self.assertNotIn("verify_federation_contract", rendered)
        tree = ast.parse(rendered)
        extracted_nodes: list[ast.stmt] = [
            node
            for node in tree.body
            if isinstance(node, (ast.Import, ast.ImportFrom))
            or (isinstance(node, ast.FunctionDef) and node.name == "_strict_loads")
        ]
        self.assertTrue(
            any(isinstance(n, ast.FunctionDef) and n.name == "_strict_loads" for n in extracted_nodes),
            "_strict_loads nao encontrado em render_v2_source()",
        )
        isolated_ns: dict[str, object] = {}
        exec(compile(ast.Module(body=extracted_nodes, type_ignores=[]), "<render_v2_source>", "exec"), isolated_ns)
        embedded_strict_loads = isolated_ns["_strict_loads"]
        assert callable(embedded_strict_loads)

        parsers = (
            ("parse_strict_json", v2.parse_strict_json),
            ("embedded._strict_loads", embedded_strict_loads),
        )
        f01_vectors = (
            ('{"price_brl": NaN}', "nao finito"),
            ('{"price_brl": Infinity}', "nao finito"),
            ('{"price_brl": -Infinity}', "nao finito"),
            ('{"price_brl": 1e309}', "nao finito"),
            ('{"price_brl": -1e309}', "nao finito"),
            ('{"a": 1, "a": 2}', "duplicada"),
            ('{"caf\\u00e9": 1, "cafe\\u0301": 2}', "NFC"),
            ('{"\\ud800": 1}', "UTF-8"),
            ('{"status": "\\ud800"}', "UTF-8"),
            ('{"fixtures": [{"status": "\\ud800"}]}', "UTF-8"),
            ('{"status": "\ud800"}', "UTF-8"),
        )
        for parser_name, parser_fn in parsers:
            valid = parser_fn('{"caf\\u00e9": 1.25, "fixtures": [{"ok": true}]}')
            self.assertEqual(valid, {"café": 1.25, "fixtures": [{"ok": True}]})
            for raw, expected_msg in f01_vectors:
                with self.subTest(parser=parser_name, payload=raw):
                    with self.assertRaises(ValueError) as ctx:
                        parser_fn(raw)
                    self.assertIn(expected_msg, str(ctx.exception))
            with self.subTest(parser=parser_name, payload="non-str"):
                with self.assertRaises(ValueError):
                    parser_fn(123)


if __name__ == "__main__":
    unittest.main()
