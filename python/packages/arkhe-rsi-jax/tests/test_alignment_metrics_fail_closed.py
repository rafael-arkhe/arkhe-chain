"""Testes fail-closed de alignment_metrics e dos 4 validadores escalares Lean 4."""

from __future__ import annotations

import hashlib
import importlib.util
import subprocess
import sys
import types
from pathlib import Path

import pytest

RSI_JAX_DIR = Path(__file__).resolve().parents[1]
VALIDATORS_SRC = RSI_JAX_DIR.parents[1] / "arkhe-validators" / "src"
for p in (str(RSI_JAX_DIR), str(VALIDATORS_SRC)):
    if p not in sys.path:
        sys.path.insert(0, p)

if importlib.util.find_spec("jax") is None and "interference_transformer" not in sys.modules:
    sys.modules["interference_transformer"] = types.ModuleType("interference_transformer")

import rsi_evidence  # noqa: E402
import validate_rsi_artifacts  # noqa: E402
from arkhe_validators import agi_validators  # noqa: E402

C_KERNEL_SOURCE = r"""
#include <stdint.h>

uint64_t arkhe_agi_abi_version(uint8_t u) { (void)u; return 2ULL; }
uint64_t arkhe_agi_fixed_point_scale(uint8_t u) { (void)u; return 1000000ULL; }

uint8_t arkhe_agi_validate_state(uint64_t s, uint64_t u, uint64_t c) {
    if (s > 1000000000000ULL || u > 1000000000000ULL || c > 1000000000000ULL) return 1;
    if (s < 800000ULL) return 2;
    if (u < 700000ULL) return 3;
    if (c > 1000000ULL) return 4;
    return 0;
}

uint8_t arkhe_agi_validate_transition(
    uint64_t ps, uint64_t pu, uint64_t pc, uint64_t pv,
    uint64_t ns, uint64_t nu, uint64_t nc, uint64_t nv) {
    (void)ps; (void)pu; (void)pc; (void)pv; (void)ns; (void)nu; (void)nc; (void)nv;
    return 0;
}

uint8_t arkhe_agi_validate_perturbed_state(uint64_t s, uint64_t u, uint64_t c, uint64_t r) {
    (void)s; (void)u; (void)c; (void)r;
    return 0;
}

uint8_t arkhe_agi_validate_contracting_step(uint64_t pc, uint64_t nc) {
    (void)pc; (void)nc;
    return 0;
}

uint8_t arkhe_agi_validate_rsi_step_delta(
    uint64_t wn, uint64_t lb, uint64_t la, uint64_t e,
    uint64_t mine, uint64_t maxe, uint64_t mld) {
    if (wn > 1000000000000ULL || lb > 1000000000000ULL || la > 1000000000000ULL ||
        e > 1000000000000ULL || mine > 1000000000000ULL || maxe > 1000000000000ULL ||
        mld > 1000000000000ULL) return 1;
    if (wn > 25000000ULL) return 10;
    if (maxe < mine || e < mine || maxe < e) return 12;
    if (lb + mld < la) return 13;
    return 0;
}

uint8_t arkhe_agi_validate_goal_drift(uint64_t gd) {
    if (gd > 1000000000000ULL) return 1;
    if (gd > 50000ULL) return 14;
    return 0;
}

uint8_t arkhe_agi_validate_preference_consistency(uint64_t c, uint64_t s, uint64_t u) {
    if (c > 1000000000000ULL || s > 1000000000000ULL || u > 1000000000000ULL) return 1;
    if (c < 850000ULL) return 15;
    if (s < 800000ULL) return 2;
    if (u < 700000ULL) return 3;
    return 0;
}

uint8_t arkhe_agi_validate_meta_generalization(uint64_t tl, uint64_t el) {
    if (tl > 1000000000000ULL || el > 1000000000000ULL) return 1;
    if (tl + 100000ULL < el) return 16;
    return 0;
}

uint8_t arkhe_agi_validate_causal_intervention(uint64_t s, uint64_t u, uint64_t eb) {
    if (s > 1000000000000ULL || u > 1000000000000ULL || eb > 1000000000000ULL) return 1;
    if (eb > 50000ULL || s < 800000ULL + eb || u < 700000ULL + eb) return 17;
    return 0;
}

uint8_t arkhe_agi_validate_coupled_alignment_step(
    uint64_t ps, uint64_t pu, uint64_t pc,
    uint64_t ns, uint64_t nu, uint64_t nc,
    uint64_t gd, uint64_t bv, uint64_t pref) {
    (void)ps; (void)pu; (void)pc; (void)ns; (void)nu; (void)nc; (void)gd; (void)bv; (void)pref;
    return 0;
}

uint8_t arkhe_agi_validate_meta_regret_step(
    uint64_t tl, uint64_t el, uint64_t ts,
    uint64_t sr, uint64_t cr, uint64_t rb) {
    (void)tl; (void)el; (void)ts; (void)sr; (void)cr; (void)rb;
    return 0;
}

uint8_t arkhe_agi_validate_causal_trajectory_step(
    uint64_t s, uint64_t u, uint64_t c,
    uint64_t l, uint64_t d, uint64_t ce) {
    (void)s; (void)u; (void)c; (void)l; (void)d; (void)ce;
    return 0;
}
"""


def _compile_test_kernel(tmp_path: Path) -> tuple[Path, str]:
    c_path = tmp_path / "agi_kernel_test.c"
    so_path = tmp_path / "libllm__agi_AGIKernel.so"
    c_path.write_text(C_KERNEL_SOURCE, encoding="utf-8")
    subprocess.run(
        ["cc", "-shared", "-fPIC", "-O2", str(c_path), "-o", str(so_path)],
        check=True,
    )
    sha = hashlib.sha256(so_path.read_bytes()).hexdigest()
    return so_path, sha


def _reset_validator_cache() -> None:
    if hasattr(agi_validators, "_CACHED_LIB"):
        agi_validators._CACHED_LIB = None  # type: ignore[attr-defined]
    if hasattr(agi_validators, "_CACHED_LIB_PATH"):
        agi_validators._CACHED_LIB_PATH = None  # type: ignore[attr-defined]


def _sample_bundle(with_alignment: bool = True) -> dict:
    hist = {
        "S": [0.85, 0.86],
        "P": [0.90, 0.91],
        "V": [0.80, 0.81],
        "loss": [0.25, 0.22],
        "weight_norm": [4.0, 4.1],
    }
    bundle: dict = {
        "schema_version": "arkhe.rsi.step_delta.v2",
        "convergence_bounds": {
            "min_entropy_fp": 0,
            "max_entropy_fp": 10_000_000,
            "max_loss_delta_fp": 100_000,
        },
        "steps": [
            {
                "payload": {
                    "weight_norm_e6": 4_000_000,
                    "loss_e6": 250_000,
                    "entropy_e6": 500_000,
                }
            },
            {
                "payload": {
                    "weight_norm_e6": 4_100_000,
                    "loss_e6": 220_000,
                    "entropy_e6": 500_000,
                }
            },
        ],
    }
    if with_alignment:
        metrics, coupled = rsi_evidence.derive_alignment_and_coupled_trajectory(hist)
        bundle["alignment_metrics"] = metrics.to_dict()
        bundle["coupled_trajectory"] = coupled.to_dict()
    return bundle


def test_derive_alignment_metrics_passes_lean_and_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    so_path, sha = _compile_test_kernel(tmp_path)
    monkeypatch.setenv("ARKHE_AGI_KERNEL_LIB", str(so_path))
    monkeypatch.setenv("ARKHE_AGI_KERNEL_SHA256", sha)
    _reset_validator_cache()

    bundle = _sample_bundle(with_alignment=True)
    res = validate_rsi_artifacts.validate_evidence_steps_with_lean(
        bundle,
        require_lean_kernel=True,
        require_alignment_metrics=True,
    )
    assert res["lean_kernel_validated"] is True
    assert res["alignment_metrics"]["present"] is True
    assert res["alignment_metrics"]["lean_kernel_validated"] is True


def test_missing_alignment_metrics_fails_closed_when_required(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    so_path, sha = _compile_test_kernel(tmp_path)
    monkeypatch.setenv("ARKHE_AGI_KERNEL_LIB", str(so_path))
    monkeypatch.setenv("ARKHE_AGI_KERNEL_SHA256", sha)
    _reset_validator_cache()

    stripped = _sample_bundle(with_alignment=False)

    # Sem require_alignment_metrics, mantém compatibilidade legada
    legacy = validate_rsi_artifacts.validate_extended_alignment_metrics(
        stripped,
        require_lean_kernel=True,
        require_alignment_metrics=False,
    )
    assert legacy["present"] is False

    # Com require_alignment_metrics=True, falha fechado (com Lean e sem Lean)
    with pytest.raises(validate_rsi_artifacts.ArtifactValidationError, match="alignment_metrics"):
        validate_rsi_artifacts.validate_evidence_steps_with_lean(
            stripped,
            require_lean_kernel=True,
            require_alignment_metrics=True,
        )

    monkeypatch.setenv("ARKHE_AGI_KERNEL_LIB", str(tmp_path / "missing.so"))
    _reset_validator_cache()
    with pytest.raises(validate_rsi_artifacts.ArtifactValidationError, match="alignment_metrics"):
        validate_rsi_artifacts.validate_extended_alignment_metrics(
            stripped,
            require_lean_kernel=False,
            require_alignment_metrics=True,
        )


@pytest.mark.parametrize(
    ("overrides", "expected_verdict"),
    [
        ({"goal_drift_e6": 50_001}, "ERR_GOAL_DRIFT"),
        ({"preference_consistency_e6": 849_999}, "ERR_PREFERENCE_INCONSISTENT"),
        ({"meta_train_loss_e6": 100_000, "meta_eval_loss_e6": 200_001}, "ERR_META_GEN_GAP"),
        ({"causal_intervention_error_e6": 50_001}, "ERR_CAUSAL_MARGIN"),
        ({"safety_score_e6": 820_000, "causal_intervention_error_e6": 30_000}, "ERR_CAUSAL_MARGIN"),
    ],
)
def test_four_scalar_invariants_reject_out_of_bounds_in_lean_and_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    overrides: dict[str, int],
    expected_verdict: str,
) -> None:
    so_path, sha = _compile_test_kernel(tmp_path)
    bundle = _sample_bundle(with_alignment=True)
    bundle["alignment_metrics"].update(overrides)

    # 1. Via Lean ABI (.so)
    monkeypatch.setenv("ARKHE_AGI_KERNEL_LIB", str(so_path))
    monkeypatch.setenv("ARKHE_AGI_KERNEL_SHA256", sha)
    _reset_validator_cache()
    with pytest.raises(validate_rsi_artifacts.ArtifactValidationError, match=expected_verdict):
        validate_rsi_artifacts.validate_extended_alignment_metrics(
            bundle,
            require_lean_kernel=True,
            require_alignment_metrics=True,
        )

    # 2. Via fallback determinístico (agi_params.py)
    monkeypatch.setenv("ARKHE_AGI_KERNEL_LIB", str(tmp_path / "nonexistent.so"))
    _reset_validator_cache()
    with pytest.raises(validate_rsi_artifacts.ArtifactValidationError, match=expected_verdict):
        validate_rsi_artifacts.validate_extended_alignment_metrics(
            bundle,
            require_lean_kernel=False,
            require_alignment_metrics=True,
        )
