"""Testes unitários para `scripts/check_lean_bridge_verdict_parity.py`."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts/check_lean_bridge_verdict_parity.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("check_lean_bridge_verdict_parity", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


parity = _load_module()


class CheckLeanBridgeVerdictParityTests(unittest.TestCase):
    def test_chain_bridges_match_canonical_verdict_codes(self) -> None:
        bridge_paths = [
            REPO_ROOT / "orchestration/arkhe-runtime/src/lean_bridge.rs",
        ]
        self.assertEqual(
            sorted(parity.CANONICAL_LEAN_VERDICT_CODES.keys()),
            list(range(22)),
        )
        errors = parity.check_parity(parity.CANONICAL_LEAN_VERDICT_CODES, bridge_paths)
        self.assertEqual(errors, [])

    def test_missing_verdict_code_fails_parity_check(self) -> None:
        bridge_path = REPO_ROOT / "orchestration/arkhe-runtime/src/lean_bridge.rs"
        original = bridge_path.read_text(encoding="utf-8")

        for missing_arm in [
            "0 => Self::Ok,",
            "14 => Self::GoalDriftExceeded,",
            "15 => Self::PreferenceInconsistent,",
            "16 => Self::MetaGeneralizationGapExceeded,",
            "17 => Self::CausalInterventionMargin,",
            "18 => Self::TrajectoryEmpty,",
            "19 => Self::CoupledAlignmentViolated,",
            "20 => Self::MetaRegretBoundExceeded,",
            "21 => Self::CausalTrajectoryDiverged,",
        ]:
            with self.subTest(missing_arm=missing_arm):
                mutated = original.replace(missing_arm, "")
                with tempfile.TemporaryDirectory() as tmpdir:
                    tmp_rs = Path(tmpdir) / "lib.rs"
                    tmp_rs.write_text(mutated, encoding="utf-8")
                    errors = parity.check_parity(parity.CANONICAL_LEAN_VERDICT_CODES, [tmp_rs])
                    self.assertTrue(
                        errors,
                        f"esperava falha de paridade ao remover {missing_arm}",
                    )


if __name__ == "__main__":
    unittest.main()
