#!/usr/bin/env python3
"""Deterministic generator and CI drift checker for fixed-point AGI parameters in Rust.

Reads the canonical ``formal/agi_params.json`` (exact mirror of ``arkhe/agi_params.json``
used by ``lean-llm-agi/AGIKernelParams.lean``) and generates or validates:
  - ``verification/crates/arkhe-verify-core/src/agi_params.rs``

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
QUADRATIC_AGI_MANIFEST_REL = Path(
    "python/packages/quadratic-agi/src/quadratic_agi/agi_params.json"
)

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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or check Rust fixed-point AGI parameters from formal/agi_params.json."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--generate", action="store_true", help="Generate agi_params.rs")
    mode.add_argument("--check", action="store_true", help="Check agi_params.rs against manifest")
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    root = args.root.resolve()

    manifest_path = root / MANIFEST_REL
    params = load_manifest(manifest_path)
    expected = render_rust_module(params)
    target = root / RUST_MODULE_REL
    manifest_text = manifest_path.read_text(encoding="utf-8")
    quadratic_manifest_target = root / QUADRATIC_AGI_MANIFEST_REL

    if args.check:
        if not target.exists():
            print(f"::error::Missing generated file: {RUST_MODULE_REL}", file=sys.stderr)
            return 1
        actual = target.read_text(encoding="utf-8")
        if actual != expected:
            diff = "".join(
                difflib.unified_diff(
                    actual.splitlines(keepends=True),
                    expected.splitlines(keepends=True),
                    fromfile=f"a/{RUST_MODULE_REL}",
                    tofile=f"b/{RUST_MODULE_REL} (expected)",
                )
            )
            print(f"::error::Drift detected in {RUST_MODULE_REL}:\n{diff}", file=sys.stderr)
            return 1
        if quadratic_manifest_target.parent.exists():
            if not quadratic_manifest_target.exists():
                print(
                    f"::error::Missing synced manifest: {QUADRATIC_AGI_MANIFEST_REL}",
                    file=sys.stderr,
                )
                return 1
            actual_q = quadratic_manifest_target.read_text(encoding="utf-8")
            if actual_q != manifest_text:
                print(
                    f"::error::Drift detected between {MANIFEST_REL} and {QUADRATIC_AGI_MANIFEST_REL}",
                    file=sys.stderr,
                )
                return 1
        print(f"ok: {RUST_MODULE_REL} matches {MANIFEST_REL}")
        return 0

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(expected, encoding="utf-8")
    print(f"Generated: {RUST_MODULE_REL}")
    if quadratic_manifest_target.parent.exists():
        quadratic_manifest_target.write_text(manifest_text, encoding="utf-8")
        print(f"Synced: {QUADRATIC_AGI_MANIFEST_REL}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
