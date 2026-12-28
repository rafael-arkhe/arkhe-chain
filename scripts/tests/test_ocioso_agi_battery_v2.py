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

    def test_f01_strict_json_rejects_overflow_nfc_and_surrogates_in_local_and_embedded_parsers(
        self,
    ) -> None:
        """Teste fail-first (AACA/F0.1): parse_strict_json delega ao helper compartilhado e _strict_loads embutido rejeita os 5 vetores F0.1."""
        for removed_helper in ("_reject_non_finite_constant", "_reject_duplicate_keys"):
            self.assertFalse(
                hasattr(v2, removed_helper),
                f"helper JSON F0.1 duplicado ainda presente em build_ocioso_agi_battery_v2.py: {removed_helper}",
            )

        # Extrai os imports de topo e a função _strict_loads diretamente do código gerado por render_v2_source()
        source = v2.render_v2_source()
        tree = ast.parse(source)
        extracted_nodes: list[ast.stmt] = [
            node
            for node in tree.body
            if isinstance(node, (ast.Import, ast.ImportFrom))
            or (isinstance(node, ast.FunctionDef) and node.name == "_strict_loads")
        ]
        self.assertTrue(
            any(isinstance(n, ast.FunctionDef) and n.name == "_strict_loads" for n in extracted_nodes),
            "funcao _strict_loads nao encontrada em render_v2_source()",
        )
        ns: dict[str, object] = {}
        exec(compile(ast.Module(body=extracted_nodes, type_ignores=[]), "<render_v2_source>", "exec"), ns)
        embedded_strict_loads = ns["_strict_loads"]
        assert callable(embedded_strict_loads)

        # Sanity check positivo no parser embutido
        self.assertEqual(embedded_strict_loads('{"ok": true, "n": 42}'), {"ok": True, "n": 42})

        f01_vectors = (
            ("overflow_pos", '{"price_brl": 1e309}', "nao finito"),
            ("overflow_neg", '{"price_brl": -1e309}', "nao finito"),
            ("nfc_collision", '{"caf\\u00e9": 1, "cafe\\u0301": 2}', "NFC"),
            ("surrogate_key", '{"\\ud800": 1}', "UTF-8"),
            ("surrogate_value", '{"status": "\\ud800"}', "UTF-8"),
        )
        for label, raw_payload, expected_fragment in f01_vectors:
            with self.subTest(entrypoint="parse_strict_json", vector=label):
                with self.assertRaises(ValueError) as ctx:
                    v2.parse_strict_json(raw_payload)
                self.assertIn(expected_fragment, str(ctx.exception))

            with self.subTest(entrypoint="embedded_strict_loads", vector=label):
                with self.assertRaises(ValueError) as emb_ctx:
                    embedded_strict_loads(raw_payload)
                self.assertIn(expected_fragment, str(emb_ctx.exception))


if __name__ == "__main__":
    unittest.main()
