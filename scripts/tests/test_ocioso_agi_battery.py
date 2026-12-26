"""Testes unitarios e smoke test local para ops/gpu/build_ocioso_agi_battery.py."""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MOD_PATH = REPO_ROOT / "ops" / "gpu" / "build_ocioso_agi_battery.py"

spec = importlib.util.spec_from_file_location("build_ocioso_agi_battery", MOD_PATH)
assert spec and spec.loader
battery = importlib.util.module_from_spec(spec)
sys.modules["build_ocioso_agi_battery"] = battery
spec.loader.exec_module(battery)


class TestOciosoAgiBattery(unittest.TestCase):
    def test_command_under_8000_chars_and_no_secrets(self) -> None:
        payload = battery.build_payload("RTX 3090", 24, 10)
        cmd = payload["comando"]
        self.assertLessEqual(len(cmd), battery.MAX_OCIOSO_CMD_LEN)
        self.assertNotIn("oc_", battery.BATTERY_SOURCE)
        self.assertNotIn("apt-get", cmd)
        self.assertNotIn("pip install", cmd)
        self.assertEqual(payload["imagem"], "pytorch/pytorch:2.4.1-cuda12.4-cudnn9-runtime")

    def test_emit_writes_payload_and_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            rc = battery.main(["--mode", "emit", "--output-dir", str(out)])
            self.assertEqual(rc, 0)
            self.assertTrue((out / "payload.json").is_file())
            self.assertTrue((out / "command.txt").is_file())
            data = json.loads((out / "payload.json").read_text(encoding="utf-8"))
            self.assertLessEqual(data["command_length"], 8000)

    def test_run_local_executes_and_verifies_sha256_and_zero_fp_fn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            data = battery.run_local(out)
            self.assertEqual(data["schema"], "arkhe-ocioso-agi-battery/v1")
            self.assertFalse(data["authority"])
            self.assertFalse(data["capability_demonstrated"])
            self.assertFalse(data["agi_established"])
            cop = data["hcadg_copresence_t01_t10"]
            self.assertEqual(cop["passed"], 10)
            self.assertEqual(cop["total"], 10)
            self.assertEqual(cop["fp"], 0)
            self.assertEqual(cop["fn"], 0)
            self.assertEqual(len(data["payload_sha256"]), 64)
            if data.get("torch_available"):
                self.assertTrue(data["all_determinism_exact"])
                self.assertEqual(len(data["multiseed_eval"]["seeds"]), 5)
            self.assertTrue((out / "metrics.json").is_file())


if __name__ == "__main__":
    unittest.main()
