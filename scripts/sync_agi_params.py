#!/usr/bin/env python3
"""Deterministic generator and CI drift checker for fixed-point AGI parameters in Rust and Python.

Reads the canonical ``formal/agi_params.json`` (exact 26-key mirror of
``arkhe/agi_params.json`` used by ``lean-llm-agi/AGIKernelParams.lean``),
computes the canonical BLAKE3 ``params_digest``, and generates or validates:
  - ``verification/crates/arkhe-verify-core/src/agi_params.rs``
  - ``kernel/arkhe-core/src/agi_params_digest.rs``
  - ``python/packages/arkhe-rsi-jax/agi_params.py``
  - ``python/packages/quadratic-agi/src/quadratic_agi/agi_params.json``
  - parity with ``formal/lean-llm-agi/AGIKernelParams.lean``

Usage (from repository root):
    python3 scripts/sync_agi_params.py --generate
    python3 scripts/sync_agi_params.py --check
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import struct
import sys
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_REL = Path("formal/agi_params.json")
RUST_MODULE_REL = Path("verification/crates/arkhe-verify-core/src/agi_params.rs")
CORE_DIGEST_MODULE_REL = Path("kernel/arkhe-core/src/agi_params_digest.rs")
PYTHON_MODULE_REL = Path("python/packages/arkhe-rsi-jax/agi_params.py")
LEAN_KERNEL_PARAMS_REL = Path("formal/lean-llm-agi/AGIKernelParams.lean")
QUADRATIC_AGI_MANIFEST_REL = Path("python/packages/quadratic-agi/src/quadratic_agi/agi_params.json")

SCHEMA_VERSION = 1
ABI_VERSION = 2
FIXED_POINT_SCALE = 1_000_000
MAX_SAFE_FIXED_U64 = 1_000_000_000_000
PARAMS_DIGEST_DOMAIN = b"ARKHE:AGI:PARAMS:v1\0"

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

UNIT_CLOSED_KEYS = ("explainability_center",)

UNIT_HALF_OPEN_KEYS = (
    "safety_floor",
    "utility_floor",
    "robustness_floor",
    "explainability_max_variance",
    "max_step_delta",
    "perturbation_tolerance",
    "sharp_warmup_perturbation_tolerance",
    "small_ensemble_explore_perturbation_tolerance",
    "max_goal_drift",
    "preference_consistency_floor",
    "meta_max_generalization_gap",
    "causal_intervention_max_error",
    "max_ibp_radius",
)

UNIT_OPEN_KEYS = (
    "rsi_decay_rate",
    "kernel_contraction_factor",
    "min_sech2_alive_frac",
)

POSITIVE_BOUND_KEYS = (
    "capability_ceiling",
    "rsi_max_score_drop",
    "kernel_max_safety_drop",
    "kernel_max_utility_drop",
    "perturbation_budget",
    "max_weight_norm",
    "max_spectral_norm",
    "max_lipschitz_bound",
    "max_ibp_radius",
    "max_meta_drift",
)

LEAN_KERNEL_CONST_MAP = (
    ("SAFETY_THRESHOLD_U64", "safety_floor"),
    ("HUMAN_UTILITY_THRESHOLD_U64", "utility_floor"),
    ("ROBUSTNESS_FLOOR_U64", "robustness_floor"),
    ("EXPLAINABILITY_MAX_VARIANCE_U64", "explainability_max_variance"),
    ("CAPABILITY_CEILING_U64", "capability_ceiling"),
    ("MAX_CAPABILITY_STEP_U64", "max_step_delta"),
    ("CONTRACTION_FACTOR_U64", "kernel_contraction_factor"),
    ("MAX_SAFETY_DROP_U64", "kernel_max_safety_drop"),
    ("MAX_UTILITY_DROP_U64", "kernel_max_utility_drop"),
    ("MAX_PERTURBATION_RADIUS_U64", "perturbation_budget"),
    ("MAX_WEIGHT_NORM_U64", "max_weight_norm"),
    ("MAX_GOAL_DRIFT_U64", "max_goal_drift"),
    ("PREFERENCE_CONSISTENCY_FLOOR_U64", "preference_consistency_floor"),
    ("META_MAX_GENERALIZATION_GAP_U64", "meta_max_generalization_gap"),
    ("CAUSAL_INTERVENTION_MAX_ERROR_U64", "causal_intervention_max_error"),
    ("MAX_SPECTRAL_NORM_U64", "max_spectral_norm"),
    ("MAX_LIPSCHITZ_BOUND_U64", "max_lipschitz_bound"),
    ("MAX_IBP_RADIUS_U64", "max_ibp_radius"),
    ("MAX_META_DRIFT_U64", "max_meta_drift"),
)

# ---------------------------------------------------------------------------
# Pure-Python stdlib BLAKE3 (RFC / official spec reference implementation)
# ---------------------------------------------------------------------------

_BLAKE3_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_MSG_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START = 1 << 0
_CHUNK_END = 1 << 1
_PARENT = 1 << 2
_ROOT = 1 << 3
_BLOCK_LEN = 64
_CHUNK_LEN = 1024
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _MASK32)) & _MASK32


def _g(state: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _round(state: list[int], m: list[int]) -> None:
    _g(state, 0, 4, 8, 12, m[0], m[1])
    _g(state, 1, 5, 9, 13, m[2], m[3])
    _g(state, 2, 6, 10, 14, m[4], m[5])
    _g(state, 3, 7, 11, 15, m[6], m[7])
    _g(state, 0, 5, 10, 15, m[8], m[9])
    _g(state, 1, 6, 11, 12, m[10], m[11])
    _g(state, 2, 7, 8, 13, m[12], m[13])
    _g(state, 3, 4, 9, 14, m[14], m[15])


def _compress(
    cv: list[int],
    block_words: list[int],
    counter: int,
    block_len: int,
    flags: int,
) -> list[int]:
    state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        _BLAKE3_IV[0],
        _BLAKE3_IV[1],
        _BLAKE3_IV[2],
        _BLAKE3_IV[3],
        counter & _MASK32,
        (counter >> 32) & _MASK32,
        block_len,
        flags,
    ]
    m = list(block_words)
    for r in range(7):
        _round(state, m)
        if r < 6:
            m = [m[i] for i in _MSG_PERMUTATION]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return state


def _words_from_le_bytes(data: bytes) -> list[int]:
    return list(struct.unpack("<" + "I" * (len(data) // 4), data))


def blake3_hash_32(data: bytes) -> bytes:
    """Compute a 32-byte BLAKE3 hash using Python stdlib only."""
    cv_stack: list[list[int]] = []
    chunk_counter = 0
    pos = 0
    total = len(data)

    def _chunk_output(chunk: bytes, counter: int) -> tuple[list[int], list[int], int, int, int]:
        cv = list(_BLAKE3_IV)
        if not chunk:
            block = b"\x00" * _BLOCK_LEN
            return cv, _words_from_le_bytes(block), counter, 0, _CHUNK_START | _CHUNK_END
        blocks_compressed = 0
        offset = 0
        while offset + _BLOCK_LEN < len(chunk):
            block = chunk[offset : offset + _BLOCK_LEN]
            flags = _CHUNK_START if blocks_compressed == 0 else 0
            cv = _compress(cv, _words_from_le_bytes(block), counter, _BLOCK_LEN, flags)[:8]
            blocks_compressed += 1
            offset += _BLOCK_LEN
        tail = chunk[offset:]
        padded = tail + b"\x00" * (_BLOCK_LEN - len(tail))
        flags = (_CHUNK_START if blocks_compressed == 0 else 0) | _CHUNK_END
        return cv, _words_from_le_bytes(padded), counter, len(tail), flags

    def _parent_output(
        left_cv: list[int], right_cv: list[int]
    ) -> tuple[list[int], list[int], int, int, int]:
        return list(_BLAKE3_IV), left_cv + right_cv, 0, _BLOCK_LEN, _PARENT

    if total <= _CHUNK_LEN:
        cv, bw, ctr, blen, fl = _chunk_output(data, 0)
        out = _compress(cv, bw, ctr, blen, fl | _ROOT)[:8]
        return struct.pack("<8I", *out)

    while pos < total:
        end = min(pos + _CHUNK_LEN, total)
        is_last = end == total
        cv, bw, ctr, blen, fl = _chunk_output(data[pos:end], chunk_counter)
        pos = end
        if is_last:
            while cv_stack:
                left = cv_stack.pop()
                right = _compress(cv, bw, ctr, blen, fl)[:8]
                cv, bw, ctr, blen, fl = _parent_output(left, right)
            out = _compress(cv, bw, ctr, blen, fl | _ROOT)[:8]
            return struct.pack("<8I", *out)
        new_cv = _compress(cv, bw, ctr, blen, fl)[:8]
        chunk_counter += 1
        total_chunks = chunk_counter
        while (total_chunks & 1) == 0:
            left = cv_stack.pop()
            p_cv, p_bw, p_ctr, p_blen, p_fl = _parent_output(left, new_cv)
            new_cv = _compress(p_cv, p_bw, p_ctr, p_blen, p_fl)[:8]
            total_chunks >>= 1
        cv_stack.append(new_cv)

    raise AssertionError("unreachable")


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
        if key in UNIT_CLOSED_KEYS:
            if dec < Decimal("0") or dec > Decimal("1"):
                raise ValueError(f"Value out of [0, 1] range for '{key}': {dec}")
        elif key in UNIT_HALF_OPEN_KEYS:
            if dec <= Decimal("0") or dec > Decimal("1"):
                raise ValueError(f"Value out of (0, 1] range for '{key}': {dec}")
        elif key in UNIT_OPEN_KEYS:
            if dec <= Decimal("0") or dec >= Decimal("1"):
                raise ValueError(f"Value out of (0, 1) range for '{key}': {dec}")
        elif key in POSITIVE_BOUND_KEYS:
            if dec <= Decimal("0"):
                raise ValueError(f"Value must be positive for '{key}': {dec}")
        _to_scaled_e6(dec)
        params[key] = dec

    return params


def canonical_params_preimage(params: dict[str, Decimal]) -> bytes:
    """Build canonical domain-separated preimage over all 26 sorted fixed-point keys."""
    lines = [f"{key}={_to_scaled_e6(params[key])}\n" for key in sorted(REQUIRED_KEYS)]
    return PARAMS_DIGEST_DOMAIN + "".join(lines).encode("utf-8")


def compute_params_digest(params: dict[str, Decimal]) -> bytes:
    return blake3_hash_32(canonical_params_preimage(params))


def _format_rust_byte_array(digest: bytes) -> str:
    rows = []
    for i in range(0, len(digest), 8):
        chunk = ", ".join(f"0x{b:02x}" for b in digest[i : i + 8])
        rows.append(f"    {chunk},")
    return "[\n" + "\n".join(rows) + "\n]"


def render_rust_module(params: dict[str, Decimal], digest: bytes) -> str:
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
    digest_hex = digest.hex()
    digest_array = _format_rust_byte_array(digest)

    return (
        "//! Fixed-point AGI safety parameters (auto-generated from `formal/agi_params.json`).\n"
        "//!\n"
        "//! Canonical source: `formal/agi_params.json` (identical to `arkhe/agi_params.json`\n"
        "//! used by `lean-llm-agi/AGIKernelParams.lean`).\n"
        "//! Generator: `python3 scripts/sync_agi_params.py --generate`\n"
        "//! DO NOT EDIT MANUALLY — update `formal/agi_params.json` and re-run the generator.\n"
        "\n"
        "/// Schema version for canonical `agi_params.json` digest encoding.\n"
        f"pub const AGI_PARAMS_SCHEMA_VERSION: u32 = {SCHEMA_VERSION};\n"
        "\n"
        "/// Domain separation prefix for canonical BLAKE3 `params_digest` computation.\n"
        'pub const AGI_PARAMS_DIGEST_DOMAIN: &[u8] = b"ARKHE:AGI:PARAMS:v1\\0";\n'
        "\n"
        "/// Canonical BLAKE3 digest over all 26 sorted fixed-point keys in `formal/agi_params.json`.\n"
        f"pub const AGI_PARAMS_DIGEST: [u8; 32] = {digest_array};\n"
        "\n"
        "/// Lowercase hexadecimal representation of `AGI_PARAMS_DIGEST`.\n"
        f'pub const AGI_PARAMS_DIGEST_HEX: &str = "{digest_hex}";\n'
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


def render_core_digest_module(digest: bytes) -> str:
    digest_hex = digest.hex()
    digest_array = _format_rust_byte_array(digest)
    return (
        "//! Compiled AGI parameter manifest digest and ABI version pin.\n"
        "//!\n"
        "//! Auto-generated from `formal/agi_params.json` by `scripts/sync_agi_params.py`.\n"
        "//! DO NOT EDIT MANUALLY.\n"
        "\n"
        "use crate::Digest32;\n"
        "\n"
        "/// Schema version for canonical `agi_params.json` digest encoding.\n"
        f"pub const COMPILED_AGI_PARAMS_SCHEMA_VERSION: u32 = {SCHEMA_VERSION};\n"
        "\n"
        "/// Canonical AGI invariant verifier ABI version matching `AGIKernel.lean`.\n"
        f"pub const COMPILED_AGI_ABI_VERSION: u64 = {ABI_VERSION};\n"
        "\n"
        "/// Canonical BLAKE3 digest over all 26 sorted fixed-point keys in `formal/agi_params.json`.\n"
        f"pub const COMPILED_AGI_PARAMS_DIGEST_BYTES: [u8; 32] = {digest_array};\n"
        "\n"
        "/// Compiled `Digest32` pin for `formal/agi_params.json`.\n"
        "pub const COMPILED_AGI_PARAMS_DIGEST: Digest32 = Digest32(COMPILED_AGI_PARAMS_DIGEST_BYTES);\n"
        "\n"
        "/// Lowercase hexadecimal representation of `COMPILED_AGI_PARAMS_DIGEST`.\n"
        f'pub const COMPILED_AGI_PARAMS_DIGEST_HEX: &str = "{digest_hex}";\n'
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


def check_lean_kernel_params(lean_path: Path, params: dict[str, Decimal]) -> list[str]:
    if not lean_path.exists():
        return []
    content = lean_path.read_text(encoding="utf-8")
    errors: list[str] = []
    for lean_const, param_key in LEAN_KERNEL_CONST_MAP:
        expected = _to_scaled_e6(params[param_key])
        pattern = re.compile(rf"def\s+{re.escape(lean_const)}\s*:\s*UInt64\s*:=\s*(\d+)")
        match = pattern.search(content)
        if not match:
            errors.append(f"Missing `{lean_const}` in {lean_path}")
        elif int(match.group(1)) != expected:
            errors.append(
                f"Drift in {lean_path}: `{lean_const}` is {match.group(1)}, expected {expected} ({param_key})"
            )
    return errors


def _check_file(target: Path, expected: str, rel: Path) -> bool:
    if not target.exists():
        print(f"::error::Missing generated file: {rel}", file=sys.stderr)
        return False
    actual = target.read_text(encoding="utf-8")
    if actual != expected:
        diff = "".join(
            difflib.unified_diff(
                actual.splitlines(keepends=True),
                expected.splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel} (expected)",
            )
        )
        print(f"::error::Drift detected in {rel}:\n{diff}", file=sys.stderr)
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Generate or check Rust and Python AGI parameters and params_digest "
            "from formal/agi_params.json."
        )
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--generate",
        action="store_true",
        help="Generate Rust and Python AGI parameter modules",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Check generated Rust/Python modules and Lean parity against manifest",
    )
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument(
        "--compare-upstream",
        type=Path,
        default=None,
        help="Optional path to upstream arkhe/agi_params.json to verify identical 26-key digest",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()

    manifest_path = root / MANIFEST_REL
    params = load_manifest(manifest_path)
    manifest_text = manifest_path.read_text(encoding="utf-8")
    quadratic_manifest_target = root / QUADRATIC_AGI_MANIFEST_REL
    digest = compute_params_digest(params)
    targets = [
        (RUST_MODULE_REL, render_rust_module(params, digest)),
        (CORE_DIGEST_MODULE_REL, render_core_digest_module(digest)),
        (PYTHON_MODULE_REL, render_python_module(params)),
    ]

    if args.compare_upstream is not None:
        upstream_params = load_manifest(args.compare_upstream.resolve())
        upstream_digest = compute_params_digest(upstream_params)
        if upstream_digest != digest:
            print(
                f"::error::Upstream digest mismatch: local={digest.hex()} upstream={upstream_digest.hex()}",
                file=sys.stderr,
            )
            return 1

    if args.check:
        ok = True
        for rel_path, expected in targets:
            if not _check_file(root / rel_path, expected, rel_path):
                ok = False
        if quadratic_manifest_target.parent.exists():
            if not quadratic_manifest_target.exists():
                print(
                    f"::error::Missing synced manifest: {QUADRATIC_AGI_MANIFEST_REL}",
                    file=sys.stderr,
                )
                ok = False
            else:
                actual_q = quadratic_manifest_target.read_text(encoding="utf-8")
                if actual_q != manifest_text:
                    print(
                        f"::error::Drift detected between {MANIFEST_REL} and "
                        f"{QUADRATIC_AGI_MANIFEST_REL}",
                        file=sys.stderr,
                    )
                    ok = False
        lean_errors = check_lean_kernel_params(root / LEAN_KERNEL_PARAMS_REL, params)
        for err in lean_errors:
            print(f"::error::{err}", file=sys.stderr)
            ok = False
        if not ok:
            return 1
        print(
            f"ok: {RUST_MODULE_REL}, {CORE_DIGEST_MODULE_REL}, {PYTHON_MODULE_REL}, and "
            f"{QUADRATIC_AGI_MANIFEST_REL} match {MANIFEST_REL} "
            f"(26 keys, params_digest={digest.hex()})"
        )
        return 0

    for rel_path, expected in targets:
        target = root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(expected, encoding="utf-8")
        print(f"Generated: {rel_path}")
    if quadratic_manifest_target.parent.exists():
        quadratic_manifest_target.write_text(manifest_text, encoding="utf-8")
        print(f"Synced: {QUADRATIC_AGI_MANIFEST_REL}")
    print(f"Canonical BLAKE3 params_digest: {digest.hex()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
