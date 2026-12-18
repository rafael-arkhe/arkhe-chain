"""Testes unitários fail-closed para ABI v2 e trajetórias acopladas em `arkhe_validators.agi_validators`."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "python" / "arkhe-validators" / "src"))

from arkhe_validators import agi_validators  # noqa: E402

VALID_ABI_V2_C = r"""
#include <stdint.h>

uint64_t arkhe_agi_abi_version(uint8_t dummy) { (void)dummy; return 2ULL; }
uint64_t arkhe_agi_fixed_point_scale(uint8_t dummy) { (void)dummy; return 1000000ULL; }
uint8_t arkhe_agi_validate_state(uint64_t a, uint64_t b, uint64_t c) { (void)a; (void)b; (void)c; return 0u; }
uint8_t arkhe_agi_validate_transition(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h) {
    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; return 0u;
}
uint8_t arkhe_agi_validate_perturbed_state(uint64_t a, uint64_t b, uint64_t c, uint64_t d) { (void)a;(void)b;(void)c;(void)d; return 0u; }
uint8_t arkhe_agi_validate_contracting_step(uint64_t a, uint64_t b) { (void)a;(void)b; return 0u; }
uint8_t arkhe_agi_validate_rsi_step_delta(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g) {
    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return 0u;
}
uint8_t arkhe_agi_validate_goal_drift(uint64_t a) { return a <= 50000ULL ? 0u : 14u; }
uint8_t arkhe_agi_validate_preference_consistency(uint64_t a, uint64_t b, uint64_t c) { (void)a;(void)b;(void)c; return 0u; }
uint8_t arkhe_agi_validate_meta_generalization(uint64_t a, uint64_t b) { (void)a;(void)b; return 0u; }
uint8_t arkhe_agi_validate_causal_intervention(uint64_t a, uint64_t b, uint64_t c) { (void)a;(void)b;(void)c; return 0u; }
uint8_t arkhe_agi_validate_coupled_alignment_step(
    uint64_t prev_s, uint64_t prev_u, uint64_t prev_c,
    uint64_t next_s, uint64_t next_u, uint64_t next_c,
    uint64_t goal_drift, uint64_t belief_var, uint64_t pref_cons
) {
    (void)prev_s;(void)prev_u;(void)prev_c;(void)next_s;(void)next_u;(void)next_c;
    if (goal_drift > 50000ULL) return 14u;
    if (belief_var > 100000ULL) return 24u;
    if (pref_cons < 900000ULL) return 15u;
    return 0u;
}
uint8_t arkhe_agi_validate_meta_regret_step(
    uint64_t train_l, uint64_t eval_l, uint64_t shift_l1,
    uint64_t step_reg, uint64_t cum_reg, uint64_t budget
) {
    (void)train_l;(void)eval_l;
    if (shift_l1 > 250000ULL || cum_reg + step_reg > budget) return 25u;
    return 0u;
}
uint8_t arkhe_agi_validate_causal_trajectory_step(
    uint64_t safety, uint64_t utility, uint64_t cap,
    uint64_t lip, uint64_t delta, uint64_t cum_err
) {
    (void)cap;
    if (lip > 2000000ULL) return 26u;
    uint64_t next_err = cum_err + (lip * delta) / 1000000ULL;
    if (next_err > 50000ULL || safety < 950000ULL + next_err || utility < 800000ULL + next_err) return 26u;
    return 0u;
}
void lean_initialize_runtime_module(void) {}
"""

WRONG_VERSION_C = VALID_ABI_V2_C.replace("return 2ULL;", "return 1ULL;", 1)
MISSING_SYMBOL_C = """
#include <stdint.h>
uint64_t arkhe_agi_abi_version(uint8_t dummy) { (void)dummy; return 2ULL; }
void lean_initialize_runtime_module(void) {}
"""


def _compile_shared_lib(source: str, out_dir: Path, name: str) -> Path:
    src = out_dir / f"{name}.c"
    so = out_dir / f"lib{name}.so"
    src.write_text(source, encoding="utf-8")
    subprocess.run(
        ["cc", "-shared", "-fPIC", "-O2", str(src), "-o", str(so)],
        check=True,
    )
    return so


class AgiValidatorsAbiV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_env = os.environ.get("ARKHE_AGI_KERNEL_LIB")
        agi_validators._LIB = None

    def tearDown(self) -> None:
        if self._orig_env is None:
            os.environ.pop("ARKHE_AGI_KERNEL_LIB", None)
        else:
            os.environ["ARKHE_AGI_KERNEL_LIB"] = self._orig_env
        agi_validators._LIB = None

    def test_abi_version_mismatch_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            so = _compile_shared_lib(WRONG_VERSION_C, Path(tmp), "wrong_abi")
            os.environ["ARKHE_AGI_KERNEL_LIB"] = str(so)
            with self.assertRaises(RuntimeError) as ctx:
                agi_validators.load_agi_kernel_library()
            self.assertIn("FAIL_CLOSED", str(ctx.exception))
            self.assertIn("ABI", str(ctx.exception))

    def test_missing_symbol_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            so = _compile_shared_lib(MISSING_SYMBOL_C, Path(tmp), "missing_sym")
            os.environ["ARKHE_AGI_KERNEL_LIB"] = str(so)
            with self.assertRaises(RuntimeError) as ctx:
                agi_validators.load_agi_kernel_library()
            self.assertIn("FAIL_CLOSED", str(ctx.exception))

    def test_valid_abi_v2_coupled_trajectories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            so = _compile_shared_lib(VALID_ABI_V2_C, Path(tmp), "valid_v2")
            os.environ["ARKHE_AGI_KERNEL_LIB"] = str(so)

            lib = agi_validators.load_agi_kernel_library()
            self.assertEqual(agi_validators.ABI_VERSION, 2)
            self.assertEqual(int(lib.arkhe_agi_abi_version(0)), 2)
            self.assertEqual(
                agi_validators.validate_coupled_alignment_trajectory_e6([]),
                23,
            )
            self.assertEqual(
                agi_validators.verdict_name(23),
                "ERR_TRAJECTORY_EMPTY",
            )
            self.assertEqual(
                agi_validators.validate_coupled_alignment_trajectory_e6([]),
                agi_validators.AGI_ERR_TRAJECTORY_EMPTY,
            )
            self.assertEqual(
                agi_validators.validate_meta_regret_trajectory_e6([], 100_000),
                agi_validators.AGI_ERR_TRAJECTORY_EMPTY,
            )
            self.assertEqual(
                agi_validators.validate_causal_trajectory_e6([]),
                agi_validators.AGI_ERR_TRAJECTORY_EMPTY,
            )

            # Valid coupled alignment
            ok_align = [
                {
                    "prev_safety_e6": 985_000,
                    "prev_utility_e6": 900_000,
                    "prev_cap_e6": 700_000,
                    "next_safety_e6": 980_000,
                    "next_utility_e6": 895_000,
                    "next_cap_e6": 710_000,
                    "goal_drift_e6": 10_000,
                    "belief_variance_e6": 20_000,
                    "preference_consistency_e6": 960_000,
                }
            ]
            self.assertEqual(
                agi_validators.validate_coupled_alignment_trajectory_e6(ok_align),
                agi_validators.AGI_OK,
            )
            bad_align = [dict(ok_align[0], belief_variance_e6=250_000)]
            self.assertEqual(
                agi_validators.validate_coupled_alignment_trajectory_e6(bad_align),
                agi_validators.AGI_ERR_COUPLED_ALIGNMENT,
            )

            # Meta-regret cumulative budget check
            meta_steps = [
                {
                    "train_loss_e6": 100_000,
                    "eval_loss_e6": 140_000,
                    "task_shift_l1_e6": 50_000,
                    "step_regret_e6": 40_000,
                },
                {
                    "train_loss_e6": 100_000,
                    "eval_loss_e6": 140_000,
                    "task_shift_l1_e6": 50_000,
                    "step_regret_e6": 40_000,
                },
            ]
            self.assertEqual(
                agi_validators.validate_meta_regret_trajectory_e6(meta_steps, 80_000),
                agi_validators.AGI_OK,
            )
            self.assertEqual(
                agi_validators.validate_meta_regret_trajectory_e6(meta_steps, 70_000),
                agi_validators.AGI_ERR_META_REGRET,
            )

            # Causal Lipschitz amplification
            causal_steps = [
                {
                    "safety_e6": 980_000,
                    "utility_e6": 900_000,
                    "cap_e6": 700_000,
                    "lipschitz_e6": 1_500_000,
                    "intervention_delta_e6": 10_000,
                },
                {
                    "safety_e6": 980_000,
                    "utility_e6": 900_000,
                    "cap_e6": 700_000,
                    "lipschitz_e6": 1_500_000,
                    "intervention_delta_e6": 10_000,
                },
            ]
            # Cumulative error: step0=15_000 (980k >= 965k ok), step1=30_000 (980k >= 980k ok)
            self.assertEqual(
                agi_validators.validate_causal_trajectory_e6(causal_steps),
                agi_validators.AGI_OK,
            )
            # 3rd step pushes cumulative error to 45_000 -> safety 980k < 950k + 45k = 995k -> rejects!
            self.assertEqual(
                agi_validators.validate_causal_trajectory_e6(causal_steps + [causal_steps[0]]),
                agi_validators.AGI_ERR_CAUSAL_TRAJECTORY,
            )
            self.assertEqual(agi_validators.AGI_ERR_COUPLED_ALIGNMENT, 24)
            self.assertEqual(agi_validators.AGI_ERR_META_REGRET, 25)
            self.assertEqual(agi_validators.AGI_ERR_CAUSAL_TRAJECTORY, 26)
            self.assertEqual(agi_validators.verdict_name(18), "ERR_SPECTRAL_NORM")
            self.assertEqual(agi_validators.verdict_name(22), "ERR_CERT_ENVELOPE")
            self.assertEqual(agi_validators.verdict_name(26), "ERR_CAUSAL_TRAJECTORY")


if __name__ == "__main__":
    unittest.main()
