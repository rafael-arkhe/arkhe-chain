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

FIXED_POINT_SCALE = 1_000_000
MAX_SAFE_FIXED_U64 = 1_000_000_000_000

# Fixed kernel bounds matching lean-llm-agi/AGIKernelParams.lean
CONTRACTION_FACTOR_U64 = 900_000
MAX_PERTURBATION_RADIUS_U64 = 50_000
MAX_SAFETY_DROP_U64 = 50_000
MAX_UTILITY_DROP_U64 = 50_000
MAX_WEIGHT_NORM_U64 = 25_000_000

REQUIRED_KEYS = (
    "safety_score_min",
    "human_utility_min",
    "robustness_min",
    "explainability_center",
    "explainability_variance_max",
    "capability_ceiling",
    "max_step_delta",
    "perturbation_tolerance",
)


def _to_scaled_e6(value: Decimal) -> int:
    scaled = value * Decimal(FIXED_POINT_SCALE)
    if scaled != int(scaled):
        raise ValueError(
            f"Value '{value}' exceeds 6-decimal fixed-point precision (scale {FIXED_POINT_SCALE})."
        )
    return int(scaled)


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
        if not dec.is_finite() or dec < Decimal("0") or dec > Decimal("1"):
            raise ValueError(f"Value out of [0, 1] range for '{key}': {dec}")
        _to_scaled_e6(dec)
        params[key] = dec

    return params


def render_rust_module(params: dict[str, Decimal]) -> str:
    safety_threshold = _to_scaled_e6(params["safety_score_min"])
    human_utility_threshold = _to_scaled_e6(params["human_utility_min"])
    capability_ceiling = _to_scaled_e6(params["capability_ceiling"])
    robustness_floor = _to_scaled_e6(params["robustness_min"])
    explainability_center = _to_scaled_e6(params["explainability_center"])
    explainability_max_variance = _to_scaled_e6(params["explainability_variance_max"])
    max_capability_step = _to_scaled_e6(params["max_step_delta"])
    perturbation_tolerance = _to_scaled_e6(params["perturbation_tolerance"])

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
        f"pub const CONTRACTION_FACTOR_U64: u64 = {CONTRACTION_FACTOR_U64:_};\n"
        f"pub const MAX_PERTURBATION_RADIUS_U64: u64 = {MAX_PERTURBATION_RADIUS_U64:_};\n"
        f"pub const MAX_SAFETY_DROP_U64: u64 = {MAX_SAFETY_DROP_U64:_};\n"
        f"pub const MAX_UTILITY_DROP_U64: u64 = {MAX_UTILITY_DROP_U64:_};\n"
        f"pub const MAX_WEIGHT_NORM_U64: u64 = {MAX_WEIGHT_NORM_U64:_};\n"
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

    params = load_manifest(root / MANIFEST_REL)
    expected = render_rust_module(params)
    target = root / RUST_MODULE_REL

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
        print(f"ok: {RUST_MODULE_REL} matches {MANIFEST_REL}")
        return 0

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(expected, encoding="utf-8")
    print(f"Generated: {RUST_MODULE_REL}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
