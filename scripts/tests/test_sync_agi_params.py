"""Testes unitários para scripts/sync_agi_params.py (verificação fail-closed do bundle formal)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SYNC_SCRIPT = ROOT / "scripts" / "sync_agi_params.py"


class SyncAgiParamsTests(unittest.TestCase):
    def test_check_passes_on_repository(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SYNC_SCRIPT), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("ok:", proc.stdout)

    def test_check_fails_closed_on_bundle_hash_mismatch(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock_dst = tmp_root / "formal" / "bundle.lock.json"
            lock_dst.parent.mkdir(parents=True, exist_ok=True)
            lock = json.loads((ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8"))

            vendor_src = ROOT / lock["cache_path"]
            vendor_dst = tmp_root / lock["cache_path"]
            vendor_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(vendor_src, vendor_dst)

            # Adultera o digest esperado no lockfile
            lock["bundle_sha256"] = "0" * 64
            lock_dst.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")

            loaded_lock = sync_agi_params.load_lockfile(lock_dst)
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: SHA-256"):
                sync_agi_params.load_verified_bundle_files(tmp_root, loaded_lock)

    def test_check_fails_closed_on_tampered_tarball_bytes(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock_dst = tmp_root / "formal" / "bundle.lock.json"
            lock_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / "formal" / "bundle.lock.json", lock_dst)

            lock = sync_agi_params.load_lockfile(lock_dst)
            vendor_dst = tmp_root / lock["cache_path"]
            vendor_dst.parent.mkdir(parents=True, exist_ok=True)
            vendor_dst.write_bytes(b"corrupted-tarball-payload")

            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: SHA-256"):
                sync_agi_params.load_verified_bundle_files(tmp_root, lock)

    def test_check_verifies_lean_kernel_params_drift(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock = json.loads((ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8"))
            for rel in (
                "formal/bundle.lock.json",
                lock["cache_path"],
                "verification/artifacts/arkhe_verify_invariants.wasm",
                "verification/artifacts/arkhe_verify_invariants.sha256.json",
                "orchestration/arkhe-runtime/src/lean_bridge.rs",
                "verification/crates/arkhe-verify-core/src/agi_invariants.rs",
            ):
                dst = tmp_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, dst)

            self.assertEqual(sync_agi_params.main(["--generate", "--root", str(tmp_root)]), 0)
            self.assertEqual(sync_agi_params.main(["--check", "--root", str(tmp_root)]), 0)

            lean_params = tmp_root / "formal" / "lean-llm-agi" / "AGIKernelParams.lean"
            lean_params.write_text(
                lean_params.read_text(encoding="utf-8").replace(
                    "def CONTRACTION_FACTOR_NAT : Nat := 900000",
                    "def CONTRACTION_FACTOR_NAT : Nat := 500000",
                ),
                encoding="utf-8",
            )
            self.assertEqual(sync_agi_params.main(["--check", "--root", str(tmp_root)]), 1)

    def test_verdict_parity_detects_drift_in_python_and_rust(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        lock = sync_agi_params.load_lockfile(ROOT / "formal" / "bundle.lock.json")
        bundle_files = sync_agi_params.load_verified_bundle_files(ROOT, lock)
        verdicts = sync_agi_params.parse_agi_kernel_verdicts(bundle_files["agi_kernel_abi.json"])
        self.assertEqual([v["code"] for v in verdicts], list(range(27)))
        self.assertEqual(verdicts[18]["name"], "ERR_SPECTRAL_NORM")
        self.assertEqual(verdicts[22]["name"], "ERR_CERT_ENVELOPE")
        self.assertEqual(verdicts[23]["name"], "ERR_TRAJECTORY_EMPTY")
        self.assertEqual(verdicts[26]["name"], "ERR_CAUSAL_TRAJECTORY")

        # Rejeita códigos duplicados ou não contíguos em agi_kernel_abi.json
        non_contiguous = {"verdicts": [dict(verdicts[0]), dict(verdicts[2])]}
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED:.*contíguos"):
            sync_agi_params.parse_agi_kernel_verdicts(json.dumps(non_contiguous).encode("utf-8"))

        # Mutação em lean_bridge.rs (from_raw ou From<BridgeAgiVerdictCode>) deve falhar
        bridge_src = (ROOT / "orchestration/arkhe-runtime/src/lean_bridge.rs").read_text(
            encoding="utf-8"
        )
        for bad_replacement in (
            ("18 => Self::SpectralNormExceeded,", "18 => Self::TrajectoryEmpty,"),
            (
                "BridgeAgiVerdictCode::SpectralNormExceeded => Self::SpectralNormExceeded,",
                "BridgeAgiVerdictCode::SpectralNormExceeded => Self::Unknown(18),",
            ),
        ):
            with self.subTest(bad_replacement=bad_replacement[0]):
                if bad_replacement[0] not in bridge_src:
                    continue
                with tempfile.TemporaryDirectory() as tmpdir:
                    tmp_rs = Path(tmpdir) / "lean_bridge.rs"
                    tmp_rs.write_text(
                        bridge_src.replace(bad_replacement[0], bad_replacement[1], 1),
                        encoding="utf-8",
                    )
                    errors = sync_agi_params.verify_lean_bridge_verdict_parity(tmp_rs, verdicts)
                    self.assertTrue(errors)

        # Mutação em agi_invariants.rs deve falhar
        inv_src = (ROOT / "verification/crates/arkhe-verify-core/src/agi_invariants.rs").read_text(
            encoding="utf-8"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_inv = Path(tmpdir) / "agi_invariants.rs"
            tmp_inv.write_text(
                inv_src.replace(
                    "pub const CODE_ERR_SPECTRAL_NORM: u8 = 18;",
                    "pub const CODE_ERR_SPECTRAL_NORM: u8 = 22;",
                    1,
                ),
                encoding="utf-8",
            )
            errors = sync_agi_params.verify_agi_invariants_verdict_parity(tmp_inv, verdicts)
            self.assertTrue(errors)

    def _base_valid_params(self) -> dict[str, float]:
        return {
            "safety_floor": 0.8,
            "utility_floor": 0.7,
            "robustness_floor": 0.5,
            "explainability_center": 0.5,
            "explainability_max_variance": 0.1,
            "capability_ceiling": 1.0,
            "max_step_delta": 0.1,
            "perturbation_tolerance": 0.25,
            "sharp_warmup_perturbation_tolerance": 0.5,
            "small_ensemble_explore_perturbation_tolerance": 0.35,
            "rsi_decay_rate": 0.5,
            "rsi_max_score_drop": 0.15,
            "kernel_contraction_factor": 0.9,
            "kernel_max_safety_drop": 0.05,
            "kernel_max_utility_drop": 0.05,
            "perturbation_budget": 0.05,
            "max_weight_norm": 25.0,
            "min_sech2_alive_frac": 0.05,
            "max_goal_drift": 0.05,
            "preference_consistency_floor": 0.85,
            "meta_max_generalization_gap": 0.1,
            "causal_intervention_max_error": 0.05,
            "max_spectral_norm": 2.51,
            "max_lipschitz_bound": 10.0,
            "max_ibp_radius": 0.5,
            "max_meta_drift": 5.0,
        }

    def test_parse_agi_params_rejects_unsatisfiable_contraction_and_excessive_safety_drop(
        self,
    ) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        valid = self._base_valid_params()
        parsed = sync_agi_params.parse_agi_params(json.dumps(valid).encode("utf-8"))
        self.assertEqual(str(parsed["kernel_contraction_factor"]), "0.9")
        self.assertEqual(str(parsed["kernel_max_safety_drop"]), "0.05")
        self.assertEqual(str(parsed["rsi_decay_rate"]), "0.5")
        self.assertEqual(str(parsed["rsi_max_score_drop"]), "0.15")

        bad_contraction = dict(valid, kernel_contraction_factor=0.5, max_step_delta=0.1)
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED:.*insatisfazíveis"):
            sync_agi_params.parse_agi_params(json.dumps(bad_contraction).encode("utf-8"))

        bad_safety_drop = dict(valid, kernel_max_safety_drop=0.15)
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED:.*kernel_max_safety_drop"):
            sync_agi_params.parse_agi_params(json.dumps(bad_safety_drop).encode("utf-8"))


if __name__ == "__main__":
    unittest.main()
