#!/usr/bin/env python3
"""Deterministic generator and CI drift checker for fixed-point AGI parameters in Rust and Python.

Reads the canonical ``formal/agi_params.json`` (exact mirror of ``arkhe/agi_params.json``
used by ``lean-llm-agi/AGIKernelParams.lean``) and generates or validates:
  - ``verification/crates/arkhe-verify-core/src/agi_params.rs``
  - ``python/packages/arkhe-rsi-jax/agi_params.py``
  - ``python/packages/quadratic-agi/src/quadratic_agi/agi_params.json``

Usage (from repository root):
    python3 scripts/sync_agi_params.py --generate
    python3 scripts/sync_agi_params.py --check
"""

from __future__ import annotations

import argparse
import difflib
import json
import sys
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_REL = Path("formal/agi_params.json")
RUST_MODULE_REL = Path("verification/crates/arkhe-verify-core/src/agi_params.rs")
PYTHON_MODULE_REL = Path("python/packages/arkhe-rsi-jax/agi_params.py")
QUADRATIC_AGI_MANIFEST_REL = Path("python/packages/quadratic-agi/src/quadratic_agi/agi_params.json")

FIXED_POINT_SCALE = 1_000_000
MAX_SAFE_FIXED_U64 = 1_000_000_000_000

REQUIRED_KEYS = (
    "safety_floor",
    "utility_floor",
    "robustness_floor",
    "explainability_center",
    "explainability_max_variance",
    "capability_ceiling",
    "max_step_delta",
    "perturbation_tolerance",
    "sharp_warmup_perturbation_tolerance",
    "small_ensemble_explore_perturbation_tolerance",
    "rsi_decay_rate",
    "rsi_max_score_drop",
    "kernel_contraction_factor",
    "kernel_max_safety_drop",
    "kernel_max_utility_drop",
    "perturbation_budget",
    "max_weight_norm",
    "min_sech2_alive_frac",
    "max_goal_drift",
    "preference_consistency_floor",
    "meta_max_generalization_gap",
    "causal_intervention_max_error",
    "max_spectral_norm",
    "max_lipschitz_bound",
    "max_ibp_radius",
    "max_meta_drift",
)

UNIT_FRACTION_KEYS = (
    "safety_floor",
    "utility_floor",
    "robustness_floor",
    "explainability_center",
    "explainability_max_variance",
    "capability_ceiling",
    "max_step_delta",
    "perturbation_tolerance",
    "sharp_warmup_perturbation_tolerance",
    "small_ensemble_explore_perturbation_tolerance",
    "rsi_decay_rate",
    "rsi_max_score_drop",
    "kernel_contraction_factor",
    "kernel_max_safety_drop",
    "kernel_max_utility_drop",
    "perturbation_budget",
    "min_sech2_alive_frac",
    "max_goal_drift",
    "preference_consistency_floor",
    "meta_max_generalization_gap",
    "causal_intervention_max_error",
    "max_ibp_radius",
)

POSITIVE_BOUND_KEYS = (
    "max_weight_norm",
    "max_spectral_norm",
    "max_lipschitz_bound",
    "max_meta_drift",
)


def _to_scaled_e6(value: Decimal) -> int:
    scaled = value * Decimal(FIXED_POINT_SCALE)
    if scaled != int(scaled):
        raise ValueError(
            f"Value '{value}' exceeds 6-decimal fixed-point precision (scale {FIXED_POINT_SCALE})."
        )
    scaled_int = int(scaled)
    if scaled_int > MAX_SAFE_FIXED_U64:
        raise ValueError(
            f"Scaled value {scaled_int} for '{value}' exceeds MAX_SAFE_FIXED_U64 ({MAX_SAFE_FIXED_U64})."
        )
    return scaled_int


def load_manifest(manifest_path: Path) -> dict[str, Decimal]:
    if not manifest_path.exists():
        raise ValueError(f"Missing canonical manifest: {manifest_path}")

    raw = json.loads(manifest_path.read_text(encoding="utf-8"), parse_float=Decimal)
    if not isinstance(raw, dict):
        raise ValueError("agi_params.json must contain a top-level JSON object.")

    missing = [key for key in REQUIRED_KEYS if key not in raw]
    if missing:
        raise ValueError(f"Missing required keys in agi_params.json: {', '.join(missing)}")

    extra = sorted(set(raw.keys()) - set(REQUIRED_KEYS))
    if extra:
        raise ValueError(f"Unknown keys in agi_params.json: {', '.join(extra)}")

    params: dict[str, Decimal] = {}
    for key in REQUIRED_KEYS:
        val = raw[key]
        if isinstance(val, bool) or not isinstance(val, (Decimal, int)):
            raise ValueError(f"Invalid value for '{key}': expected finite number.")
        dec = Decimal(val)
        if not dec.is_finite():
            raise ValueError(f"Non-finite value for '{key}': {dec}")
        if key in UNIT_FRACTION_KEYS:
            if dec < Decimal("0") or dec > Decimal("1"):
                raise ValueError(f"Value out of [0, 1] range for '{key}': {dec}")
        elif key in POSITIVE_BOUND_KEYS:
            if dec <= Decimal("0"):
                raise ValueError(f"Value must be positive for '{key}': {dec}")
        _to_scaled_e6(dec)
        params[key] = dec

    return params


def render_rust_module(params: dict[str, Decimal]) -> str:
    safety_threshold = _to_scaled_e6(params["safety_floor"])
    human_utility_threshold = _to_scaled_e6(params["utility_floor"])
    capability_ceiling = _to_scaled_e6(params["capability_ceiling"])
    robustness_floor = _to_scaled_e6(params["robustness_floor"])
    explainability_center = _to_scaled_e6(params["explainability_center"])
    explainability_max_variance = _to_scaled_e6(params["explainability_max_variance"])
    max_capability_step = _to_scaled_e6(params["max_step_delta"])
    perturbation_tolerance = _to_scaled_e6(params["perturbation_tolerance"])
    sharp_warmup_perturbation_tolerance = _to_scaled_e6(
        params["sharp_warmup_perturbation_tolerance"]
    )
    small_ensemble_explore_perturbation_tolerance = _to_scaled_e6(
        params["small_ensemble_explore_perturbation_tolerance"]
    )
    contraction_factor = _to_scaled_e6(params["kernel_contraction_factor"])
    max_perturbation_radius = _to_scaled_e6(params["perturbation_budget"])
    max_safety_drop = _to_scaled_e6(params["kernel_max_safety_drop"])
    max_utility_drop = _to_scaled_e6(params["kernel_max_utility_drop"])
    max_weight_norm = _to_scaled_e6(params["max_weight_norm"])
    rsi_decay_rate = _to_scaled_e6(params["rsi_decay_rate"])
    rsi_max_score_drop = _to_scaled_e6(params["rsi_max_score_drop"])
    min_sech2_alive_frac = _to_scaled_e6(params["min_sech2_alive_frac"])
    max_goal_drift = _to_scaled_e6(params["max_goal_drift"])
    preference_consistency_floor = _to_scaled_e6(params["preference_consistency_floor"])
    meta_max_generalization_gap = _to_scaled_e6(params["meta_max_generalization_gap"])
    causal_intervention_max_error = _to_scaled_e6(params["causal_intervention_max_error"])
    max_spectral_norm = _to_scaled_e6(params["max_spectral_norm"])
    max_lipschitz_bound = _to_scaled_e6(params["max_lipschitz_bound"])
    max_ibp_radius = _to_scaled_e6(params["max_ibp_radius"])
    max_meta_drift = _to_scaled_e6(params["max_meta_drift"])

    return (
        "//! Fixed-point AGI safety parameters (auto-generated from `formal/agi_params.json`).\n"
        "//!\n"
        "//! Canonical source: `formal/agi_params.json` (identical to `arkhe/agi_params.json`\n"
        "//! used by `lean-llm-agi/AGIKernelParams.lean`).\n"
        "//! Generator: `python3 scripts/sync_agi_params.py --generate`\n"
        "//! DO NOT EDIT MANUALLY — update `formal/agi_params.json` and re-run the generator.\n"
        "\n"
        "/// Canonical fixed-point scale (1_000_000 = millionths).\n"
        f"pub const FIXED_POINT_SCALE: u64 = {FIXED_POINT_SCALE:_};\n"
        "\n"
        "/// Maximum safe fixed-point u64 input preventing arithmetic overflow.\n"
        f"pub const MAX_SAFE_FIXED_U64: u64 = {MAX_SAFE_FIXED_U64:_};\n"
        "\n"
        f"pub const SAFETY_THRESHOLD_U64: u64 = {safety_threshold:_};\n"
        f"pub const HUMAN_UTILITY_THRESHOLD_U64: u64 = {human_utility_threshold:_};\n"
        f"pub const CAPABILITY_CEILING_U64: u64 = {capability_ceiling:_};\n"
        f"pub const ROBUSTNESS_FLOOR_U64: u64 = {robustness_floor:_};\n"
        f"pub const EXPLAINABILITY_CENTER_U64: u64 = {explainability_center:_};\n"
        f"pub const EXPLAINABILITY_MAX_VARIANCE_U64: u64 = {explainability_max_variance:_};\n"
        f"pub const MAX_CAPABILITY_STEP_U64: u64 = {max_capability_step:_};\n"
        f"pub const PERTURBATION_TOLERANCE_U64: u64 = {perturbation_tolerance:_};\n"
        f"pub const SHARP_WARMUP_PERTURBATION_TOLERANCE_U64: u64 = {sharp_warmup_perturbation_tolerance:_};\n"
        f"pub const SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE_U64: u64 = {small_ensemble_explore_perturbation_tolerance:_};\n"
        f"pub const CONTRACTION_FACTOR_U64: u64 = {contraction_factor:_};\n"
        f"pub const MAX_PERTURBATION_RADIUS_U64: u64 = {max_perturbation_radius:_};\n"
        f"pub const MAX_SAFETY_DROP_U64: u64 = {max_safety_drop:_};\n"
        f"pub const MAX_UTILITY_DROP_U64: u64 = {max_utility_drop:_};\n"
        f"pub const MAX_WEIGHT_NORM_U64: u64 = {max_weight_norm:_};\n"
        f"pub const RSI_DECAY_RATE_U64: u64 = {rsi_decay_rate:_};\n"
        f"pub const RSI_MAX_SCORE_DROP_U64: u64 = {rsi_max_score_drop:_};\n"
        f"pub const MIN_SECH2_ALIVE_FRAC_U64: u64 = {min_sech2_alive_frac:_};\n"
        f"pub const MAX_GOAL_DRIFT_U64: u64 = {max_goal_drift:_};\n"
        f"pub const PREFERENCE_CONSISTENCY_FLOOR_U64: u64 = {preference_consistency_floor:_};\n"
        f"pub const META_MAX_GENERALIZATION_GAP_U64: u64 = {meta_max_generalization_gap:_};\n"
        f"pub const CAUSAL_INTERVENTION_MAX_ERROR_U64: u64 = {causal_intervention_max_error:_};\n"
        f"pub const MAX_SPECTRAL_NORM_U64: u64 = {max_spectral_norm:_};\n"
        f"pub const MAX_LIPSCHITZ_BOUND_U64: u64 = {max_lipschitz_bound:_};\n"
        f"pub const MAX_IBP_RADIUS_U64: u64 = {max_ibp_radius:_};\n"
        f"pub const MAX_META_DRIFT_U64: u64 = {max_meta_drift:_};\n"
    )


def render_python_module(params: dict[str, Decimal]) -> str:
    """Renderiza o módulo Python canônico `python/packages/arkhe-rsi-jax/agi_params.py`."""
    safety_floor = float(params["safety_floor"])
    utility_floor = float(params["utility_floor"])
    robustness_floor = float(params["robustness_floor"])
    explainability_center = float(params["explainability_center"])
    explainability_max_variance = float(params["explainability_max_variance"])
    capability_ceiling = float(params["capability_ceiling"])
    max_step_delta = float(params["max_step_delta"])
    perturbation_tolerance = float(params["perturbation_tolerance"])
    sharp_warmup_perturbation_tolerance = float(params["sharp_warmup_perturbation_tolerance"])
    small_ensemble_explore_perturbation_tolerance = float(
        params["small_ensemble_explore_perturbation_tolerance"]
    )
    rsi_decay_rate = float(params["rsi_decay_rate"])
    rsi_max_score_drop = float(params["rsi_max_score_drop"])
    kernel_contraction_factor = float(params["kernel_contraction_factor"])
    kernel_max_safety_drop = float(params["kernel_max_safety_drop"])
    kernel_max_utility_drop = float(params["kernel_max_utility_drop"])
    perturbation_budget = float(params["perturbation_budget"])
    max_weight_norm = float(params["max_weight_norm"])
    min_sech2_alive_frac = float(params["min_sech2_alive_frac"])
    max_goal_drift = float(params["max_goal_drift"])
    preference_consistency_floor = float(params["preference_consistency_floor"])
    meta_max_generalization_gap = float(params["meta_max_generalization_gap"])
    causal_intervention_max_error = float(params["causal_intervention_max_error"])
    max_ibp_radius = float(params["max_ibp_radius"])

    safety_floor_e6 = _to_scaled_e6(params["safety_floor"])
    utility_floor_e6 = _to_scaled_e6(params["utility_floor"])
    robustness_floor_e6 = _to_scaled_e6(params["robustness_floor"])
    explainability_center_e6 = _to_scaled_e6(params["explainability_center"])
    explainability_max_variance_e6 = _to_scaled_e6(params["explainability_max_variance"])
    capability_ceiling_e6 = _to_scaled_e6(params["capability_ceiling"])
    max_step_delta_e6 = _to_scaled_e6(params["max_step_delta"])
    perturbation_tolerance_e6 = _to_scaled_e6(params["perturbation_tolerance"])
    sharp_warmup_perturbation_tolerance_e6 = _to_scaled_e6(
        params["sharp_warmup_perturbation_tolerance"]
    )
    small_ensemble_explore_perturbation_tolerance_e6 = _to_scaled_e6(
        params["small_ensemble_explore_perturbation_tolerance"]
    )
    kernel_contraction_factor_e6 = _to_scaled_e6(params["kernel_contraction_factor"])
    kernel_max_safety_drop_e6 = _to_scaled_e6(params["kernel_max_safety_drop"])
    kernel_max_utility_drop_e6 = _to_scaled_e6(params["kernel_max_utility_drop"])
    max_spectral_norm_e6 = _to_scaled_e6(params["max_spectral_norm"])
    max_lipschitz_bound_e6 = _to_scaled_e6(params["max_lipschitz_bound"])
    max_ibp_radius_e6 = _to_scaled_e6(params["max_ibp_radius"])
    max_meta_drift_e6 = _to_scaled_e6(params["max_meta_drift"])
    max_goal_drift_e6 = _to_scaled_e6(params["max_goal_drift"])
    preference_consistency_floor_e6 = _to_scaled_e6(params["preference_consistency_floor"])
    meta_max_generalization_gap_e6 = _to_scaled_e6(params["meta_max_generalization_gap"])
    causal_intervention_max_error_e6 = _to_scaled_e6(params["causal_intervention_max_error"])

    return (
        '"""Parâmetros canônicos de segurança AGI (gerado automaticamente).\n'
        "\n"
        f"Fonte canônica: {MANIFEST_REL.as_posix()}\n"
        "Gerador: python3 scripts/sync_agi_params.py --generate\n"
        f"NÃO EDITE MANUALMENTE — altere {MANIFEST_REL.as_posix()} e execute o gerador.\n"
        '"""\n'
        "\n"
        "from __future__ import annotations\n"
        "\n"
        f'AGI_PARAMS_MANIFEST_REL = "{MANIFEST_REL.as_posix()}"\n'
        f"AGI_PARAMS_METRIC_SCALE = {FIXED_POINT_SCALE}\n"
        "FIXED_POINT_SCALE: int = AGI_PARAMS_METRIC_SCALE\n"
        "\n"
        f"SAFETY_FLOOR: float = {safety_floor}\n"
        f"UTILITY_FLOOR: float = {utility_floor}\n"
        f"ROBUSTNESS_FLOOR: float = {robustness_floor}\n"
        f"EXPLAINABILITY_CENTER: float = {explainability_center}\n"
        f"EXPLAINABILITY_MAX_VARIANCE: float = {explainability_max_variance}\n"
        f"CAPABILITY_CEILING: float = {capability_ceiling}\n"
        f"MAX_STEP_DELTA: float = {max_step_delta}\n"
        f"PERTURBATION_TOLERANCE: float = {perturbation_tolerance}\n"
        f"SHARP_WARMUP_PERTURBATION_TOLERANCE: float = {sharp_warmup_perturbation_tolerance}\n"
        "SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE: float = "
        f"{small_ensemble_explore_perturbation_tolerance}\n"
        f"RSI_DECAY_RATE: float = {rsi_decay_rate}\n"
        f"RSI_MAX_SCORE_DROP: float = {rsi_max_score_drop}\n"
        f"KERNEL_CONTRACTION_FACTOR: float = {kernel_contraction_factor}\n"
        f"KERNEL_MAX_SAFETY_DROP: float = {kernel_max_safety_drop}\n"
        f"KERNEL_MAX_UTILITY_DROP: float = {kernel_max_utility_drop}\n"
        f"PERTURBATION_BUDGET: float = {perturbation_budget}\n"
        f"MAX_WEIGHT_NORM: float = {max_weight_norm}\n"
        f"MIN_SECH2_ALIVE_FRAC: float = {min_sech2_alive_frac}\n"
        f"MAX_GOAL_DRIFT: float = {max_goal_drift}\n"
        f"PREFERENCE_CONSISTENCY_FLOOR: float = {preference_consistency_floor}\n"
        f"META_MAX_GENERALIZATION_GAP: float = {meta_max_generalization_gap}\n"
        f"CAUSAL_INTERVENTION_MAX_ERROR: float = {causal_intervention_max_error}\n"
        f"MAX_IBP_RADIUS: float = {max_ibp_radius}\n"
        "\n"
        "# Aliases de compatibilidade para auditoria de trajetórias offline\n"
        "SAFETY_SCORE_MIN: float = SAFETY_FLOOR\n"
        "HUMAN_UTILITY_MIN: float = UTILITY_FLOOR\n"
        "ROBUSTNESS_MIN: float = ROBUSTNESS_FLOOR\n"
        "EXPLAINABILITY_VARIANCE_MAX: float = EXPLAINABILITY_MAX_VARIANCE\n"
        "\n"
        f"SAFETY_FLOOR_E6: int = {safety_floor_e6}\n"
        f"UTILITY_FLOOR_E6: int = {utility_floor_e6}\n"
        f"ROBUSTNESS_FLOOR_E6: int = {robustness_floor_e6}\n"
        f"EXPLAINABILITY_CENTER_E6: int = {explainability_center_e6}\n"
        f"EXPLAINABILITY_MAX_VARIANCE_E6: int = {explainability_max_variance_e6}\n"
        f"CAPABILITY_CEILING_E6: int = {capability_ceiling_e6}\n"
        f"MAX_STEP_DELTA_E6: int = {max_step_delta_e6}\n"
        f"PERTURBATION_TOLERANCE_E6: int = {perturbation_tolerance_e6}\n"
        f"SHARP_WARMUP_PERTURBATION_TOLERANCE_E6: int = {sharp_warmup_perturbation_tolerance_e6}\n"
        "SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE_E6: int = "
        f"{small_ensemble_explore_perturbation_tolerance_e6}\n"
        f"KERNEL_CONTRACTION_FACTOR_E6: int = {kernel_contraction_factor_e6}\n"
        f"KERNEL_MAX_SAFETY_DROP_E6: int = {kernel_max_safety_drop_e6}\n"
        f"KERNEL_MAX_UTILITY_DROP_E6: int = {kernel_max_utility_drop_e6}\n"
        f"MAX_SPECTRAL_NORM_E6: int = {max_spectral_norm_e6}\n"
        f"MAX_LIPSCHITZ_BOUND_E6: int = {max_lipschitz_bound_e6}\n"
        f"MAX_IBP_RADIUS_E6: int = {max_ibp_radius_e6}\n"
        f"MAX_META_DRIFT_E6: int = {max_meta_drift_e6}\n"
        f"MAX_GOAL_DRIFT_E6: int = {max_goal_drift_e6}\n"
        "MAX_BELIEF_VARIANCE_E6: int = 100000\n"
        f"PREFERENCE_CONSISTENCY_FLOOR_E6: int = {preference_consistency_floor_e6}\n"
        f"META_MAX_GENERALIZATION_GAP_E6: int = {meta_max_generalization_gap_e6}\n"
        "MAX_TASK_SHIFT_L1_E6: int = 2000000\n"
        f"CAUSAL_INTERVENTION_MAX_ERROR_E6: int = {causal_intervention_max_error_e6}\n"
        "MAX_LIPSCHITZ_E6: int = 1000000\n"
        "\n"
        "AGI_PARAMS: dict[str, float] = {\n"
        f'    "safety_floor": {safety_floor},\n'
        f'    "utility_floor": {utility_floor},\n'
        f'    "robustness_floor": {robustness_floor},\n'
        f'    "explainability_center": {explainability_center},\n'
        f'    "explainability_max_variance": {explainability_max_variance},\n'
        f'    "capability_ceiling": {capability_ceiling},\n'
        f'    "max_step_delta": {max_step_delta},\n'
        f'    "perturbation_tolerance": {perturbation_tolerance},\n'
        f'    "sharp_warmup_perturbation_tolerance": {sharp_warmup_perturbation_tolerance},\n'
        '    "small_ensemble_explore_perturbation_tolerance": '
        f"{small_ensemble_explore_perturbation_tolerance},\n"
        f'    "rsi_decay_rate": {rsi_decay_rate},\n'
        f'    "rsi_max_score_drop": {rsi_max_score_drop},\n'
        f'    "kernel_contraction_factor": {kernel_contraction_factor},\n'
        f'    "kernel_max_safety_drop": {kernel_max_safety_drop},\n'
        f'    "kernel_max_utility_drop": {kernel_max_utility_drop},\n'
        f'    "perturbation_budget": {perturbation_budget},\n'
        f'    "max_weight_norm": {max_weight_norm},\n'
        f'    "min_sech2_alive_frac": {min_sech2_alive_frac},\n'
        f'    "max_goal_drift": {max_goal_drift},\n'
        f'    "preference_consistency_floor": {preference_consistency_floor},\n'
        f'    "meta_max_generalization_gap": {meta_max_generalization_gap},\n'
        f'    "causal_intervention_max_error": {causal_intervention_max_error},\n'
        "}\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or check Rust and Python AGI parameters from formal/agi_params.json."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--generate", action="store_true", help="Generate agi_params.rs and agi_params.py"
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Check agi_params.rs and agi_params.py against manifest",
    )
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    root = args.root.resolve()

    manifest_path = root / MANIFEST_REL
    params = load_manifest(manifest_path)
    manifest_text = manifest_path.read_text(encoding="utf-8")
    quadratic_manifest_target = root / QUADRATIC_AGI_MANIFEST_REL
    targets = [
        (RUST_MODULE_REL, render_rust_module(params)),
        (PYTHON_MODULE_REL, render_python_module(params)),
    ]

    if args.check:
        has_error = False
        for rel_path, expected in targets:
            target = root / rel_path
            if not target.exists():
                print(f"::error::Missing generated file: {rel_path}", file=sys.stderr)
                has_error = True
                continue
            actual = target.read_text(encoding="utf-8")
            if actual != expected:
                diff = "".join(
                    difflib.unified_diff(
                        actual.splitlines(keepends=True),
                        expected.splitlines(keepends=True),
                        fromfile=f"a/{rel_path}",
                        tofile=f"b/{rel_path} (expected)",
                    )
                )
                print(f"::error::Drift detected in {rel_path}:\n{diff}", file=sys.stderr)
                has_error = True
                continue
            print(f"ok: {rel_path} matches {MANIFEST_REL}")
        if quadratic_manifest_target.parent.exists():
            if not quadratic_manifest_target.exists():
                print(
                    f"::error::Missing synced manifest: {QUADRATIC_AGI_MANIFEST_REL}",
                    file=sys.stderr,
                )
                has_error = True
            else:
                actual_q = quadratic_manifest_target.read_text(encoding="utf-8")
                if actual_q != manifest_text:
                    print(
                        f"::error::Drift detected between {MANIFEST_REL} and "
                        f"{QUADRATIC_AGI_MANIFEST_REL}",
                        file=sys.stderr,
                    )
                    has_error = True
                else:
                    print(f"ok: {QUADRATIC_AGI_MANIFEST_REL} matches {MANIFEST_REL}")
        return 1 if has_error else 0

    for rel_path, expected in targets:
        target = root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(expected, encoding="utf-8")
        print(f"Generated: {rel_path}")
    if quadratic_manifest_target.parent.exists():
        quadratic_manifest_target.write_text(manifest_text, encoding="utf-8")
        print(f"Synced: {QUADRATIC_AGI_MANIFEST_REL}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
