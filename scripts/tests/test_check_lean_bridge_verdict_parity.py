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
    def test_bundle_abi_exposes_all_27_verdict_codes(self) -> None:
        expected_codes, expected_py_consts, _ = parity.load_bundle_verdict_codes(REPO_ROOT)
        self.assertEqual(sorted(expected_codes.keys()), list(range(27)))
        self.assertEqual(expected_codes[18], "ERR_SPECTRAL_NORM")
        self.assertEqual(expected_codes[22], "ERR_CERT_ENVELOPE")
        self.assertEqual(expected_codes[23], "ERR_TRAJECTORY_EMPTY")
        self.assertEqual(expected_codes[26], "ERR_CAUSAL_TRAJECTORY")
        self.assertEqual(expected_py_consts[18], "AGI_ERR_SPECTRAL_NORM")
        self.assertEqual(expected_py_consts[23], "AGI_ERR_TRAJECTORY_EMPTY")
        self.assertFalse(hasattr(parity, "CANONICAL_LEAN_VERDICT_CODES"))

    def test_chain_bridges_and_python_validators_match_bundle_abi(self) -> None:
        expected_codes, expected_py_consts, _ = parity.load_bundle_verdict_codes(REPO_ROOT)
        bridge_paths = [
            REPO_ROOT / "orchestration/arkhe-runtime/src/lean_bridge.rs",
        ]
        py_paths = [
            REPO_ROOT / "python/arkhe-validators/src/arkhe_validators/agi_validators.py",
        ]
        self.assertEqual(parity.check_parity(expected_codes, bridge_paths), [])
        self.assertEqual(
            parity.check_python_parity(expected_codes, py_paths, expected_py_consts),
            [],
        )

    def test_missing_rust_verdict_code_fails_parity_check(self) -> None:
        expected_codes, _, _ = parity.load_bundle_verdict_codes(REPO_ROOT)
        bridge_path = REPO_ROOT / "orchestration/arkhe-runtime/src/lean_bridge.rs"
        original = bridge_path.read_text(encoding="utf-8")

        for missing_arm in [
            "0 => Self::Ok,",
            "18 => Self::SpectralNormExceeded,",
            "19 => Self::LipschitzBoundExceeded,",
            "20 => Self::IbpRadiusExceeded,",
            "21 => Self::MetaDriftExceeded,",
            "22 => Self::CertificateEnvelopeInvalid,",
            "23 => Self::TrajectoryEmpty,",
            "24 => Self::CoupledAlignmentViolated,",
            "25 => Self::MetaRegretBoundExceeded,",
            "26 => Self::CausalTrajectoryDiverged,",
        ]:
            with self.subTest(missing_arm=missing_arm):
                mutated = original.replace(missing_arm, "")
                with tempfile.TemporaryDirectory() as tmpdir:
                    tmp_rs = Path(tmpdir) / "lib.rs"
                    tmp_rs.write_text(mutated, encoding="utf-8")
                    errors = parity.check_parity(expected_codes, [tmp_rs])
                    self.assertTrue(
                        errors,
                        f"esperava falha de paridade ao remover {missing_arm}",
                    )

    def test_divergent_python_verdict_code_fails_parity_check(self) -> None:
        expected_codes, expected_py_consts, _ = parity.load_bundle_verdict_codes(REPO_ROOT)
        py_path = REPO_ROOT / "python/arkhe-validators/src/arkhe_validators/agi_validators.py"
        original = py_path.read_text(encoding="utf-8")

        swapped = original.replace(
            "AGI_ERR_SPECTRAL_NORM = 18", "AGI_ERR_SPECTRAL_NORM = 23", 1
        ).replace(
            "AGI_ERR_TRAJECTORY_EMPTY = 23", "AGI_ERR_TRAJECTORY_EMPTY = 18", 1
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_py = Path(tmpdir) / "agi_validators.py"
            tmp_py.write_text(swapped, encoding="utf-8")
            errors = parity.check_python_parity(expected_codes, [tmp_py], expected_py_consts)
            self.assertTrue(errors, "esperava falha de paridade ao inverter 18 e 23")

            colliding = original.replace(
                "AGI_ERR_SPECTRAL_NORM = 18", "AGI_ERR_SPECTRAL_NORM = 22", 1
            )
            tmp_py.write_text(colliding, encoding="utf-8")
            with self.assertRaises(ValueError):
                parity.check_python_parity(expected_codes, [tmp_py], expected_py_consts)


if __name__ == "__main__":
    unittest.main()
