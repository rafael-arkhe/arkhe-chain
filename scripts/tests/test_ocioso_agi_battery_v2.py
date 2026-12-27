"""Testes unitarios da bateria v2 (verifica fechamento de AUD-02, AUD-04 e AUD-05)."""
from __future__ import annotations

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


if __name__ == "__main__":
    unittest.main()
