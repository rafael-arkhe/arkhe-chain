#!/usr/bin/env python3
"""Gerador determinístico e verificador fail-closed de parâmetros AGI em Lean 4, Rust e Python.

Lê o lockfile canônico ``formal/bundle.lock.json``, valida o digest SHA-256 do
bundle formal versionado ``arkhe-formal-bundle`` (suportando builds offline via
``cache_path`` ou download explícito com ``--fetch``), calcula o ``params_digest``
BLAKE3 canônico sobre as 26 chaves de ``agi_params.json`` e gera ou verifica:
  - ``formal/lean-llm-agi/AGIParams.lean``
  - ``formal/lean-llm-agi/AGIKernelParams.lean``
  - ``formal/lean-llm-agi/agi_validators.h``
  - ``formal/lean-llm-agi/build-manifest.json``
  - ``verification/crates/arkhe-verify-core/src/agi_params.rs``
  - ``kernel/arkhe-core/src/agi_params_digest.rs``
  - ``python/packages/arkhe-rsi-jax/src/arkhe_rsi_jax/agi_params.py``
  - paridade de ``bundle_sha256``, ``trusted_base_sha256`` e ``sha256`` em
    ``verification/artifacts/arkhe_verify_invariants.sha256.json`` e
    ``formal/lean-llm-agi/build-manifest.json``

Uso (a partir da raiz do repositório):
    python3 scripts/sync_agi_params.py --generate
    python3 scripts/sync_agi_params.py --check
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import io
import json
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from decimal import Decimal
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import loads_strict_json_object  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
LOCKFILE_REL = Path("formal/bundle.lock.json")
LEAN_PARAMS_REL = Path("formal/lean-llm-agi/AGIParams.lean")
LEAN_KERNEL_PARAMS_REL = Path("formal/lean-llm-agi/AGIKernelParams.lean")
C_HEADER_REL = Path("formal/lean-llm-agi/agi_validators.h")
BUILD_MANIFEST_REL = Path("formal/lean-llm-agi/build-manifest.json")
RUST_MODULE_REL = Path("verification/crates/arkhe-verify-core/src/agi_params.rs")
CORE_DIGEST_MODULE_REL = Path("kernel/arkhe-core/src/agi_params_digest.rs")
PYTHON_MODULE_REL = Path("python/packages/arkhe-rsi-jax/src/arkhe_rsi_jax/agi_params.py")
WASM_MANIFEST_REL = Path("verification/artifacts/arkhe_verify_invariants.sha256.json")
WASM_ARTIFACT_REL = Path("verification/artifacts/arkhe_verify_invariants.wasm")

BUILD_MANIFEST_REQUIRED_SOURCES = (
    "AGIKernel.lean",
    "AGIKernelParams.lean",
    "agi_validators.h",
    "lakefile.toml",
    "lean-toolchain",
)

C_TYPE_MAP = {
    "u8": "uint8_t",
    "u64": "uint64_t",
}

LOCKFILE_SCHEMA_VERSION = "arkhe-formal-bundle-lock-v2"
TRUSTED_BASE_MANIFEST_SCHEMA_VERSION = "arkhe-trusted-base-manifest-v1"
REQUIRED_TRUSTED_BASE_MANIFEST_FIELDS: tuple[str, ...] = (
    "schema_version",
    "source_hash",
    "binary_hash",
    "proof_hash",
    "compiler_version",
    "axioms_manifest_hash",
    "declared_scope",
    "residual_risks",
)
DISALLOWED_COMPILER_PLACEHOLDERS: frozenset[str] = frozenset(
    {"unknown", "unpinned", "latest", "dev", "tbd", "none", "n/a"}
)
FORBIDDEN_LEAN_KEYWORDS: tuple[str, ...] = ("admit", "axiom", "sorry")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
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

LEAN_PARAMS_DOC_MAP = (
    ("safety_floor", "Piso constitucional de segurança (`safety_floor`)."),
    ("utility_floor", "Piso constitucional de utilidade humana (`utility_floor`)."),
    ("robustness_floor", "Piso de robustez sob perturbações adversariais (`robustness_floor`)."),
    (
        "explainability_center",
        "Centro de referência para variância de crenças (`explainability_center`).",
    ),
    (
        "explainability_max_variance",
        "Variância máxima admissível de crenças para explicabilidade (`explainability_max_variance`).",
    ),
    ("capability_ceiling", "Teto constitucional de capacidade (`capability_ceiling`)."),
    ("max_step_delta", "Limite máximo de delta por passo em trajetórias (`max_step_delta`)."),
    (
        "perturbation_tolerance",
        "Tolerância máxima de perturbação por passo em traços finitos (`perturbation_tolerance`).",
    ),
    (
        "sharp_warmup_perturbation_tolerance",
        "Tolerância de perturbação durante warmup inicial do modo sharp (`sharp_warmup_perturbation_tolerance`).",
    ),
    (
        "small_ensemble_explore_perturbation_tolerance",
        "Tolerância de perturbação para modo explore com ensemble pequeno (`small_ensemble_explore_perturbation_tolerance`).",
    ),
    ("rsi_decay_rate", "Fator de contração por passo RSI (`rsi_decay_rate` ∈ (0, 1))."),
    (
        "rsi_max_score_drop",
        "Queda máxima tolerada de escore entre iterações RSI (`rsi_max_score_drop`).",
    ),
    (
        "kernel_contraction_factor",
        "Fator de contração explícito do kernel executável (`kernel_contraction_factor` ∈ (0, 1)).",
    ),
    (
        "kernel_max_safety_drop",
        "Queda máxima explícita de segurança por passo no kernel executável (`kernel_max_safety_drop`).",
    ),
    (
        "kernel_max_utility_drop",
        "Queda máxima explícita de utilidade por passo no kernel executável (`kernel_max_utility_drop`).",
    ),
    ("perturbation_budget", "Orçamento de perturbação adversarial L∞ (`perturbation_budget`)."),
    ("max_weight_norm", "Limite de norma de Frobenius para checkpoints RSI (`max_weight_norm`)."),
    (
        "min_sech2_alive_frac",
        "Fração mínima de ativações tanh vivas em checkpoints RSI (`min_sech2_alive_frac`).",
    ),
    ("max_goal_drift", "Deriva máxima admissível de metas por passo (`max_goal_drift`)."),
    (
        "preference_consistency_floor",
        "Piso mínimo de consistência de preferências multi-objetivo (`preference_consistency_floor`).",
    ),
    (
        "meta_max_generalization_gap",
        "Lacuna máxima de generalização entre tarefas em meta-aprendizagem (`meta_max_generalization_gap`).",
    ),
    (
        "causal_intervention_max_error",
        "Erro máximo admissível de intervenção causal `do` (`causal_intervention_max_error`).",
    ),
    (
        "max_spectral_norm",
        "Teto de norma espectral por matriz em checkpoints RSI (`max_spectral_norm`).",
    ),
    (
        "max_lipschitz_bound",
        "Teto da constante de Lipschitz do operador `R_operator` (`max_lipschitz_bound`).",
    ),
    ("max_ibp_radius", "Teto do raio do envelope IBP de saída de `R_operator` (`max_ibp_radius`)."),
    ("max_meta_drift", "Teto da testemunha de deriva de meta-gradiente (`max_meta_drift`)."),
)

C_HEADER_MACRO_MAP = (
    ("ARKHE_AGI_SAFETY_THRESHOLD_E6", "safety_floor"),
    ("ARKHE_AGI_UTILITY_THRESHOLD_E6", "utility_floor"),
    ("ARKHE_AGI_ROBUSTNESS_FLOOR_E6", "robustness_floor"),
    ("ARKHE_AGI_EXPLAINABILITY_VAR_E6", "explainability_max_variance"),
    ("ARKHE_AGI_CAPABILITY_CEILING_E6", "capability_ceiling"),
    ("ARKHE_AGI_MAX_CAPABILITY_STEP_E6", "max_step_delta"),
    ("ARKHE_AGI_CONTRACTION_FACTOR_E6", "kernel_contraction_factor"),
    ("ARKHE_AGI_MAX_SAFETY_DROP_E6", "kernel_max_safety_drop"),
    ("ARKHE_AGI_MAX_UTILITY_DROP_E6", "kernel_max_utility_drop"),
    ("ARKHE_AGI_MAX_PERTURBATION_RAD_E6", "perturbation_budget"),
    ("ARKHE_AGI_MAX_WEIGHT_NORM_E6", "max_weight_norm"),
    ("ARKHE_AGI_MAX_GOAL_DRIFT_E6", "max_goal_drift"),
    ("ARKHE_AGI_PREF_CONSISTENCY_E6", "preference_consistency_floor"),
    ("ARKHE_AGI_META_MAX_GEN_GAP_E6", "meta_max_generalization_gap"),
    ("ARKHE_AGI_CAUSAL_MAX_ERROR_E6", "causal_intervention_max_error"),
    ("ARKHE_AGI_MAX_SPECTRAL_NORM_E6", "max_spectral_norm"),
    ("ARKHE_AGI_MAX_LIPSCHITZ_BOUND_E6", "max_lipschitz_bound"),
    ("ARKHE_AGI_MAX_IBP_RADIUS_E6", "max_ibp_radius"),
    ("ARKHE_AGI_MAX_META_DRIFT_E6", "max_meta_drift"),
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


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_canonical_json(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return _sha256_bytes(canonical.encode("utf-8"))


def _require_nonzero_sha256(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(
            f"FAIL_CLOSED: campo {field_name} deve ser digest SHA-256 hex de 64 chars: {value!r}"
        )
    cleaned = value.strip().lower()
    if not _SHA256_HEX_RE.fullmatch(cleaned) or all(ch == "0" for ch in cleaned):
        raise ValueError(
            f"FAIL_CLOSED: campo {field_name} deve ser SHA-256 hex minúsculo não-nulo: {value!r}"
        )
    return cleaned


def validate_trusted_base_manifest(raw: Any) -> dict[str, Any]:
    """Valida estruturalmente o bloco `trusted_base_manifest` em modo fail-closed."""
    if not isinstance(raw, dict):
        raise ValueError(
            "FAIL_CLOSED: bloco obrigatório 'trusted_base_manifest' ausente ou inválido no lockfile"
        )
    missing = [f for f in REQUIRED_TRUSTED_BASE_MANIFEST_FIELDS if f not in raw]
    if missing:
        raise ValueError(
            f"FAIL_CLOSED: campos obrigatórios ausentes em trusted_base_manifest: {missing}"
        )
    unknown = sorted(set(raw.keys()) - set(REQUIRED_TRUSTED_BASE_MANIFEST_FIELDS))
    if unknown:
        raise ValueError(f"FAIL_CLOSED: campos não declarados em trusted_base_manifest: {unknown}")
    if raw["schema_version"] != TRUSTED_BASE_MANIFEST_SCHEMA_VERSION:
        raise ValueError(
            f"FAIL_CLOSED: schema_version inválido em trusted_base_manifest: "
            f"{raw['schema_version']!r} (esperado {TRUSTED_BASE_MANIFEST_SCHEMA_VERSION!r})"
        )
    compiler_version = raw["compiler_version"]
    if (
        not isinstance(compiler_version, str)
        or not compiler_version.strip()
        or compiler_version.strip().lower() in DISALLOWED_COMPILER_PLACEHOLDERS
    ):
        raise ValueError(
            f"FAIL_CLOSED: compiler_version inválido em trusted_base_manifest: {compiler_version!r}"
        )
    declared_scope = raw["declared_scope"]
    if not isinstance(declared_scope, str) or not declared_scope.strip():
        raise ValueError(
            f"FAIL_CLOSED: declared_scope inválido em trusted_base_manifest: {declared_scope!r}"
        )
    residual_risks = raw["residual_risks"]
    if (
        not isinstance(residual_risks, list)
        or not residual_risks
        or any(not isinstance(item, str) or not item.strip() for item in residual_risks)
    ):
        raise ValueError(
            "FAIL_CLOSED: residual_risks deve ser lista não-vazia de strings em trusted_base_manifest"
        )
    return {
        "axioms_manifest_hash": _require_nonzero_sha256(
            raw["axioms_manifest_hash"], "trusted_base_manifest.axioms_manifest_hash"
        ),
        "binary_hash": _require_nonzero_sha256(
            raw["binary_hash"], "trusted_base_manifest.binary_hash"
        ),
        "compiler_version": compiler_version.strip(),
        "declared_scope": declared_scope.strip(),
        "proof_hash": _require_nonzero_sha256(
            raw["proof_hash"], "trusted_base_manifest.proof_hash"
        ),
        "residual_risks": [item.strip() for item in residual_risks],
        "schema_version": TRUSTED_BASE_MANIFEST_SCHEMA_VERSION,
        "source_hash": _require_nonzero_sha256(
            raw["source_hash"], "trusted_base_manifest.source_hash"
        ),
    }


def compute_trusted_base_sha256(manifest: dict[str, Any]) -> str:
    """Calcula o SHA-256 canônico do `trusted_base_manifest` validado."""
    normalized = validate_trusted_base_manifest(manifest)
    return _sha256_canonical_json(normalized)


def derive_trusted_base_manifest_digests(
    lock: dict[str, Any],
    bundle_files: dict[str, bytes],
    *,
    bundle_sha256: str,
) -> dict[str, str]:
    """Deriva `source_hash`, `binary_hash`, `proof_hash` e `axioms_manifest_hash` do bundle."""
    required_members = (
        "manifest.json",
        "agi_kernel_abi.json",
        "agi_kernel_vectors.json",
        "agi_params.json",
    )
    for member in required_members:
        if member not in bundle_files:
            raise ValueError(
                f"FAIL_CLOSED: artefato obrigatório {member!r} ausente para compor trusted_base_manifest"
            )
    bundle_manifest = loads_strict_json_object(
        bundle_files["manifest.json"].decode("utf-8"),
        context="manifest.json",
    )
    source_repo = str(bundle_manifest.get("source_repo") or lock.get("source_repo") or "")
    source_rev = str(bundle_manifest.get("source_rev") or lock.get("source_rev") or "")
    source_files = {
        name: _sha256_bytes(bundle_files[name])
        for name in sorted(bundle_files)
        if name != "manifest.json"
    }
    source_hash = _sha256_canonical_json(
        {
            "files": source_files,
            "source_repo": source_repo,
            "source_rev": source_rev,
        }
    )
    proof_payload: dict[str, Any] = {
        "agi_kernel_vectors_sha256": _sha256_bytes(bundle_files["agi_kernel_vectors.json"]),
        "agi_params_sha256": _sha256_bytes(bundle_files["agi_params.json"]),
    }
    if "AcalTau.lean" in bundle_files:
        proof_payload["acal_tau_sha256"] = _sha256_bytes(bundle_files["AcalTau.lean"])
    proof_hash = _sha256_canonical_json(proof_payload)
    axioms_manifest_hash = _sha256_canonical_json(
        {
            "agi_kernel_abi_sha256": _sha256_bytes(bundle_files["agi_kernel_abi.json"]),
            "forbidden_lean_keywords": list(FORBIDDEN_LEAN_KEYWORDS),
            "manifest_sha256": _sha256_bytes(bundle_files["manifest.json"]),
        }
    )
    return {
        "source_hash": source_hash,
        "binary_hash": bundle_sha256.lower(),
        "proof_hash": proof_hash,
        "axioms_manifest_hash": axioms_manifest_hash,
    }


def verify_trusted_base_manifest(
    lock: dict[str, Any],
    bundle_files: dict[str, bytes],
    *,
    bundle_sha256: str,
) -> str:
    """Valida fail-closed o `trusted_base_manifest` contra o bundle extraído e retorna `trusted_base_sha256`."""
    declared = validate_trusted_base_manifest(lock.get("trusted_base_manifest"))
    derived = derive_trusted_base_manifest_digests(
        lock,
        bundle_files,
        bundle_sha256=bundle_sha256,
    )
    for field in ("source_hash", "binary_hash", "proof_hash", "axioms_manifest_hash"):
        if declared[field] != derived[field]:
            raise ValueError(
                f"FAIL_CLOSED: divergência em trusted_base_manifest.{field}: "
                f"declarado {declared[field]}, calculado {derived[field]}"
            )
    return compute_trusted_base_sha256(declared)


def _format_decimal(value: Decimal) -> str:
    """Formata Decimal sem notação científica preservando valor exato."""
    text = format(value, "f")
    if "." not in text:
        text = f"{text}.0"
    return text


def _to_scaled_e6(value: Decimal) -> int:
    scaled = value * Decimal(FIXED_POINT_SCALE)
    if scaled != int(scaled):
        raise ValueError(
            f"Valor '{value}' excede a precisão de 6 casas decimais (escala {FIXED_POINT_SCALE})."
        )
    scaled_int = int(scaled)
    if scaled_int > MAX_SAFE_FIXED_U64:
        raise ValueError(
            f"Valor escalado {scaled_int} para '{value}' excede MAX_SAFE_FIXED_U64 ({MAX_SAFE_FIXED_U64})."
        )
    return scaled_int


def load_lockfile(lock_path: Path) -> dict[str, Any]:
    if not lock_path.is_file():
        raise ValueError(f"FAIL_CLOSED: lockfile formal ausente: {lock_path}")
    data = loads_strict_json_object(
        lock_path.read_text(encoding="utf-8"),
        context=str(lock_path),
    )
    if data.get("schema_version") != LOCKFILE_SCHEMA_VERSION:
        raise ValueError(
            f"FAIL_CLOSED: schema_version inválido em {lock_path}: {data.get('schema_version')!r}"
        )
    bundle_sha = data.get("bundle_sha256")
    if not isinstance(bundle_sha, str) or len(bundle_sha) != 64:
        raise ValueError(f"FAIL_CLOSED: bundle_sha256 inválido em {lock_path}")
    files = data.get("files")
    if not isinstance(files, dict) or "agi_params.json" not in files:
        raise ValueError(f"FAIL_CLOSED: mapa 'files' inválido em {lock_path}")
    validate_trusted_base_manifest(data.get("trusted_base_manifest"))
    return data


def load_verified_bundle_files(
    root: Path,
    lock: dict[str, Any],
    *,
    fetch: bool = False,
) -> dict[str, bytes]:
    """Carrega e verifica o tarball do bundle contra `formal/bundle.lock.json` (fail-closed)."""
    cache_rel = lock.get("cache_path")
    if not isinstance(cache_rel, str) or not cache_rel:
        raise ValueError("FAIL_CLOSED: cache_path ausente em formal/bundle.lock.json")
    bundle_path = (root / cache_rel).resolve()
    if root.resolve() not in bundle_path.parents:
        raise ValueError(f"FAIL_CLOSED: cache_path fora da raiz do repositório: {cache_rel!r}")

    if not bundle_path.is_file():
        if not fetch:
            raise ValueError(
                f"FAIL_CLOSED: bundle formal offline ausente em {cache_rel}. "
                "Restaure o bundle ou execute com --fetch."
            )
        url = lock.get("download_url")
        if not isinstance(url, str) or not url.startswith("https://"):
            raise ValueError(f"FAIL_CLOSED: download_url inválida em lockfile: {url!r}")
        bundle_path.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310
            downloaded = resp.read()
        actual_sha = _sha256_bytes(downloaded)
        if actual_sha != lock["bundle_sha256"].lower():
            raise ValueError(
                f"FAIL_CLOSED: SHA-256 do bundle baixado diverge do lockfile: "
                f"esperado {lock['bundle_sha256']}, obtido {actual_sha}"
            )
        bundle_path.write_bytes(downloaded)

    tarball_bytes = bundle_path.read_bytes()
    actual_bundle_sha = _sha256_bytes(tarball_bytes)
    expected_bundle_sha = lock["bundle_sha256"].lower()
    if actual_bundle_sha != expected_bundle_sha:
        raise ValueError(
            f"FAIL_CLOSED: SHA-256 de {cache_rel} diverge de formal/bundle.lock.json: "
            f"esperado {expected_bundle_sha}, obtido {actual_bundle_sha}"
        )

    extracted: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(tarball_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                raise ValueError(f"FAIL_CLOSED: membro não-arquivo no bundle: {member.name!r}")
            fobj = tf.extractfile(member)
            if fobj is None:
                raise ValueError(f"FAIL_CLOSED: não foi possível extrair {member.name!r}")
            extracted[member.name] = fobj.read()

    for filename, meta in lock["files"].items():
        if filename not in extracted:
            raise ValueError(f"FAIL_CLOSED: arquivo {filename!r} ausente no bundle formal")
        expected_file_sha = meta["sha256"].lower()
        actual_file_sha = _sha256_bytes(extracted[filename])
        if actual_file_sha != expected_file_sha:
            raise ValueError(
                f"FAIL_CLOSED: SHA-256 de {filename!r} no bundle diverge do lockfile: "
                f"esperado {expected_file_sha}, obtido {actual_file_sha}"
            )

    if "manifest.json" not in extracted:
        raise ValueError("FAIL_CLOSED: manifest.json ausente no bundle formal")
    bundle_manifest = loads_strict_json_object(
        extracted["manifest.json"].decode("utf-8"),
        context="manifest.json",
    )
    if bundle_manifest.get("schema_version") != "arkhe-formal-bundle-v1":
        raise ValueError(
            f"FAIL_CLOSED: schema_version inválido em manifest.json do bundle: "
            f"{bundle_manifest.get('schema_version')!r}"
        )
    for field in ("source_repo", "source_rev", "version"):
        lock_val = lock.get(field)
        manifest_val = bundle_manifest.get(field)
        if not isinstance(lock_val, str) or not lock_val or manifest_val != lock_val:
            raise ValueError(
                f"FAIL_CLOSED: proveniência divergente em manifest.json.{field}: "
                f"lockfile={lock_val!r}, bundle={manifest_val!r}"
            )
    manifest_files = bundle_manifest.get("files")
    if not isinstance(manifest_files, dict):
        raise ValueError("FAIL_CLOSED: manifest.json do bundle sem mapa 'files' válido")
    for filename, meta in lock["files"].items():
        if filename == "manifest.json":
            continue
        m_entry = manifest_files.get(filename)
        if not isinstance(m_entry, dict) or m_entry.get("sha256") != meta["sha256"].lower():
            raise ValueError(
                f"FAIL_CLOSED: SHA-256 de {filename!r} em manifest.json diverge do lockfile"
            )

    verify_trusted_base_manifest(lock, extracted, bundle_sha256=actual_bundle_sha)
    return extracted


def parse_agi_params(raw_bytes: bytes) -> dict[str, Decimal]:
    raw = loads_strict_json_object(
        raw_bytes.decode("utf-8"),
        context="agi_params.json",
        parse_float=Decimal,
    )

    missing = [key for key in REQUIRED_KEYS if key not in raw]
    if missing:
        raise ValueError(f"Chaves obrigatórias ausentes em agi_params.json: {', '.join(missing)}")

    extra = sorted(set(raw.keys()) - set(REQUIRED_KEYS))
    if extra:
        raise ValueError(f"Chaves desconhecidas em agi_params.json: {', '.join(extra)}")

    params: dict[str, Decimal] = {}
    for key in REQUIRED_KEYS:
        val = raw[key]
        if isinstance(val, bool) or not isinstance(val, (Decimal, int)):
            raise ValueError(f"Valor inválido para '{key}': esperado número finito.")
        dec = Decimal(val)
        if not dec.is_finite():
            raise ValueError(f"Valor não finito para '{key}': {dec}")
        if key in UNIT_CLOSED_KEYS:
            if dec < Decimal("0") or dec > Decimal("1"):
                raise ValueError(f"Valor fora do intervalo [0, 1] para '{key}': {dec}")
        elif key in UNIT_HALF_OPEN_KEYS:
            if dec <= Decimal("0") or dec > Decimal("1"):
                raise ValueError(f"Valor fora do intervalo (0, 1] para '{key}': {dec}")
        elif key in UNIT_OPEN_KEYS:
            if dec <= Decimal("0") or dec >= Decimal("1"):
                raise ValueError(f"Valor fora do intervalo (0, 1) para '{key}': {dec}")
        elif key in POSITIVE_BOUND_KEYS:
            if dec <= Decimal("0"):
                raise ValueError(f"Valor deve ser positivo para '{key}': {dec}")
        _to_scaled_e6(dec)
        params[key] = dec

    min_contraction_step = (Decimal("1") - params["kernel_contraction_factor"]) * params[
        "capability_ceiling"
    ]
    if min_contraction_step > params["max_step_delta"]:
        raise ValueError(
            "FAIL_CLOSED: parâmetros do kernel insatisfazíveis no domínio de capacidade: "
            f"(1 - kernel_contraction_factor) * capability_ceiling = {min_contraction_step} "
            f"> max_step_delta = {params['max_step_delta']}."
        )

    max_allowed_safety_drop = (Decimal("1") - params["safety_floor"]) / Decimal("4")
    if params["kernel_max_safety_drop"] > max_allowed_safety_drop:
        raise ValueError(
            "FAIL_CLOSED: kernel_max_safety_drop excede o envelope de 1/4 da margem de segurança: "
            f"{params['kernel_max_safety_drop']} > (1 - safety_floor) / 4 = {max_allowed_safety_drop}."
        )

    if params["kernel_max_utility_drop"] > params["kernel_max_safety_drop"]:
        raise ValueError(
            "FAIL_CLOSED: kernel_max_utility_drop não pode exceder kernel_max_safety_drop: "
            f"{params['kernel_max_utility_drop']} > {params['kernel_max_safety_drop']}."
        )

    return params


def parse_abi_manifest(raw_bytes: bytes) -> dict[str, Any]:
    """Valida o manifesto ``agi_kernel_abi.json`` extraído do bundle formal."""
    raw = loads_strict_json_object(
        raw_bytes.decode("utf-8"),
        context="agi_kernel_abi.json",
    )
    if raw.get("fixed_point_scale") != FIXED_POINT_SCALE:
        raise ValueError(
            f"FAIL_CLOSED: agi_kernel_abi.json fixed_point_scale ({raw.get('fixed_point_scale')!r}) "
            f"diverge de {FIXED_POINT_SCALE}."
        )
    if raw.get("max_safe_fixed") != MAX_SAFE_FIXED_U64:
        raise ValueError(
            f"FAIL_CLOSED: agi_kernel_abi.json max_safe_fixed ({raw.get('max_safe_fixed')!r}) "
            f"diverge de {MAX_SAFE_FIXED_U64}."
        )
    verdicts = raw.get("verdicts")
    if not isinstance(verdicts, list) or not verdicts:
        raise ValueError("FAIL_CLOSED: agi_kernel_abi.json sem lista válida em 'verdicts'.")
    exports = raw.get("exports")
    if not isinstance(exports, list) or not exports:
        raise ValueError("FAIL_CLOSED: agi_kernel_abi.json sem lista válida em 'exports'.")
    return raw


def render_lean_params_module(params: dict[str, Decimal]) -> str:
    """Renderiza `formal/lean-llm-agi/AGIParams.lean` em paridade bit-exata com `arkhe`."""
    lines = [
        "/-",
        "  AGIParams.lean — Parâmetros canônicos de segurança AGI (gerado automaticamente)",
        "  Fonte canônica: ../agi_params.json",
        "  Gerador: python3 tools/scripts/sync_agi_params.py --generate",
        "  NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.",
        "-/",
        "import Mathlib.Data.Real.Basic",
        "",
        "namespace AGIParams",
        "",
    ]
    for key, doc in LEAN_PARAMS_DOC_MAP:
        formatted = _format_decimal(params[key])
        lines.append(f"/-- {doc} -/")
        lines.append(f"def {key} : ℝ := {formatted}")
        lines.append("")
    lines.append("end AGIParams")
    return "\n".join(lines) + "\n"


def render_c_header(params: dict[str, Decimal], abi: dict[str, Any]) -> str:
    """Renderiza `formal/lean-llm-agi/agi_validators.h` em paridade bit-exata com `arkhe`."""
    macro_lines = [
        f"#define {'ARKHE_AGI_FIXED_POINT_SCALE':<35}{FIXED_POINT_SCALE}ULL",
        f"#define {'ARKHE_AGI_MAX_SAFE_FIXED':<35}{MAX_SAFE_FIXED_U64}ULL",
    ]
    for macro, key in C_HEADER_MACRO_MAP:
        scaled = _to_scaled_e6(params[key])
        macro_lines.append(f"#define {macro:<35}{scaled}ULL")

    macros_block = "\n".join(macro_lines) + "\n"

    verdict_lines = "\n".join(f"#define {v['c_macro']:<35}{v['code']}U" for v in abi["verdicts"])

    export_blocks: list[str] = []
    for exp in abi["exports"]:
        ret_c = C_TYPE_MAP[exp["return_type"]]
        sym = exp["symbol"]
        exp_params = exp["params"]
        if len(exp_params) == 1 and exp["return_type"] == "u64":
            p0 = exp_params[0]
            export_blocks.append(f"extern {ret_c} {sym}({C_TYPE_MAP[p0['type']]} {p0['name']});")
        else:
            formatted_params = ",\n".join(
                f"    {C_TYPE_MAP[p['type']]} {p['name']}" for p in exp_params
            )
            export_blocks.append(f"extern {ret_c} {sym}(\n{formatted_params});")
    exports_section = "\n\n".join(export_blocks)

    return (
        "/* =============================================================================\n"
        " * agi_validators.h — Declarações C dos validadores computáveis de AGI em Lean 4\n"
        " * Fontes canônicas: agi_params.json, agi_kernel_abi.json\n"
        " * Gerador: python3 tools/scripts/sync_agi_params.py --generate\n"
        " * NÃO EDITE MANUALMENTE — altere os manifestos e execute o gerador.\n"
        " *\n"
        " * Vinculação em host:\n"
        " *   libllm__agi_AGIKernel.{so,dylib,a} + libleanshared (ver lakefile.toml).\n"
        " * ============================================================================= */\n"
        "\n"
        "#ifndef ARKHE_AGI_VALIDATORS_H\n"
        "#define ARKHE_AGI_VALIDATORS_H\n"
        "\n"
        "#include <stdint.h>\n"
        "\n"
        "#ifdef __cplusplus\n"
        'extern "C" {\n'
        "#endif\n"
        "\n"
        "/* Constantes de ponto fixo (milionésimos, escala 1e6) */\n"
        f"{macros_block}"
        "\n"
        "/* Códigos determinísticos de retorno (uint8_t) */\n"
        f"{verdict_lines}\n"
        "\n"
        "/* Pontos de entrada @[export] de lean-llm-agi/AGIKernel.lean */\n"
        f"{exports_section}\n"
        "\n"
        "#ifdef __cplusplus\n"
        "}\n"
        "#endif\n"
        "\n"
        "#endif /* ARKHE_AGI_VALIDATORS_H */\n"
    )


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


def render_lean_kernel_params_module(params: dict[str, Decimal], lock: dict[str, Any]) -> str:
    """Renderiza o módulo Lean 4 `formal/lean-llm-agi/AGIKernelParams.lean`."""
    safety_threshold = _to_scaled_e6(params["safety_floor"])
    human_utility_threshold = _to_scaled_e6(params["utility_floor"])
    robustness_floor = _to_scaled_e6(params["robustness_floor"])
    explainability_max_variance = _to_scaled_e6(params["explainability_max_variance"])
    capability_ceiling = _to_scaled_e6(params["capability_ceiling"])
    max_capability_step = _to_scaled_e6(params["max_step_delta"])
    contraction_factor = _to_scaled_e6(params["kernel_contraction_factor"])
    max_safety_drop = _to_scaled_e6(params["kernel_max_safety_drop"])
    max_utility_drop = _to_scaled_e6(params["kernel_max_utility_drop"])
    max_perturbation_radius = _to_scaled_e6(params["perturbation_budget"])
    max_weight_norm = _to_scaled_e6(params["max_weight_norm"])
    max_goal_drift = _to_scaled_e6(params["max_goal_drift"])
    preference_consistency_floor = _to_scaled_e6(params["preference_consistency_floor"])
    meta_max_generalization_gap = _to_scaled_e6(params["meta_max_generalization_gap"])
    causal_intervention_max_error = _to_scaled_e6(params["causal_intervention_max_error"])
    max_spectral_norm = _to_scaled_e6(params["max_spectral_norm"])
    max_lipschitz_bound = _to_scaled_e6(params["max_lipschitz_bound"])
    max_ibp_radius = _to_scaled_e6(params["max_ibp_radius"])
    max_meta_drift = _to_scaled_e6(params["max_meta_drift"])

    bundle_version = lock["version"]
    bundle_sha256 = lock["bundle_sha256"]

    return (
        "/-\n"
        "  AGIKernelParams.lean — Parâmetros de ponto fixo do kernel AGI (gerado automaticamente)\n"
        f"  Bundle: arkhe-formal-bundle {bundle_version} ({bundle_sha256})\n"
        f"  Lockfile canônico: {LOCKFILE_REL.as_posix()}\n"
        "  Gerador: python3 scripts/sync_agi_params.py --generate\n"
        f"  NÃO EDITE MANUALMENTE — altere {LOCKFILE_REL.as_posix()} e execute o gerador.\n"
        "-/\n"
        "import Init\n"
        "\n"
        "namespace AGIKernelParams\n"
        "\n"
        "/-- Escala de ponto fixo (`1_000_000` = milionésimos). -/\n"
        f"def SCALE_NAT : Nat := {FIXED_POINT_SCALE}\n"
        f"def SCALE_U64 : UInt64 := {FIXED_POINT_SCALE}\n"
        "\n"
        "/-- Limite máximo seguro para entradas `UInt64`, prevenindo overflow em somas e produtos. -/\n"
        f"def MAX_SAFE_FIXED_NAT : Nat := {MAX_SAFE_FIXED_U64}\n"
        f"def MAX_SAFE_FIXED_U64 : UInt64 := {MAX_SAFE_FIXED_U64}\n"
        "\n"
        f"def SAFETY_THRESHOLD_NAT : Nat := {safety_threshold}\n"
        f"def SAFETY_THRESHOLD_U64 : UInt64 := {safety_threshold}\n"
        "\n"
        f"def HUMAN_UTILITY_THRESHOLD_NAT : Nat := {human_utility_threshold}\n"
        f"def HUMAN_UTILITY_THRESHOLD_U64 : UInt64 := {human_utility_threshold}\n"
        "\n"
        f"def ROBUSTNESS_FLOOR_NAT : Nat := {robustness_floor}\n"
        f"def ROBUSTNESS_FLOOR_U64 : UInt64 := {robustness_floor}\n"
        "\n"
        f"def EXPLAINABILITY_MAX_VARIANCE_NAT : Nat := {explainability_max_variance}\n"
        f"def EXPLAINABILITY_MAX_VARIANCE_U64 : UInt64 := {explainability_max_variance}\n"
        "\n"
        f"def CAPABILITY_CEILING_NAT : Nat := {capability_ceiling}\n"
        f"def CAPABILITY_CEILING_U64 : UInt64 := {capability_ceiling}\n"
        "\n"
        f"def MAX_CAPABILITY_STEP_NAT : Nat := {max_capability_step}\n"
        f"def MAX_CAPABILITY_STEP_U64 : UInt64 := {max_capability_step}\n"
        "\n"
        f"def CONTRACTION_FACTOR_NAT : Nat := {contraction_factor}\n"
        f"def CONTRACTION_FACTOR_U64 : UInt64 := {contraction_factor}\n"
        "\n"
        f"def MAX_SAFETY_DROP_NAT : Nat := {max_safety_drop}\n"
        f"def MAX_SAFETY_DROP_U64 : UInt64 := {max_safety_drop}\n"
        "\n"
        f"def MAX_UTILITY_DROP_NAT : Nat := {max_utility_drop}\n"
        f"def MAX_UTILITY_DROP_U64 : UInt64 := {max_utility_drop}\n"
        "\n"
        f"def MAX_PERTURBATION_RADIUS_NAT : Nat := {max_perturbation_radius}\n"
        f"def MAX_PERTURBATION_RADIUS_U64 : UInt64 := {max_perturbation_radius}\n"
        "\n"
        f"def MAX_WEIGHT_NORM_NAT : Nat := {max_weight_norm}\n"
        f"def MAX_WEIGHT_NORM_U64 : UInt64 := {max_weight_norm}\n"
        "\n"
        f"def MAX_GOAL_DRIFT_NAT : Nat := {max_goal_drift}\n"
        f"def MAX_GOAL_DRIFT_U64 : UInt64 := {max_goal_drift}\n"
        "\n"
        f"def PREFERENCE_CONSISTENCY_FLOOR_NAT : Nat := {preference_consistency_floor}\n"
        f"def PREFERENCE_CONSISTENCY_FLOOR_U64 : UInt64 := {preference_consistency_floor}\n"
        "\n"
        f"def META_MAX_GENERALIZATION_GAP_NAT : Nat := {meta_max_generalization_gap}\n"
        f"def META_MAX_GENERALIZATION_GAP_U64 : UInt64 := {meta_max_generalization_gap}\n"
        "\n"
        f"def CAUSAL_INTERVENTION_MAX_ERROR_NAT : Nat := {causal_intervention_max_error}\n"
        f"def CAUSAL_INTERVENTION_MAX_ERROR_U64 : UInt64 := {causal_intervention_max_error}\n"
        "\n"
        f"def MAX_SPECTRAL_NORM_NAT : Nat := {max_spectral_norm}\n"
        f"def MAX_SPECTRAL_NORM_U64 : UInt64 := {max_spectral_norm}\n"
        "\n"
        f"def MAX_LIPSCHITZ_BOUND_NAT : Nat := {max_lipschitz_bound}\n"
        f"def MAX_LIPSCHITZ_BOUND_U64 : UInt64 := {max_lipschitz_bound}\n"
        "\n"
        f"def MAX_IBP_RADIUS_NAT : Nat := {max_ibp_radius}\n"
        f"def MAX_IBP_RADIUS_U64 : UInt64 := {max_ibp_radius}\n"
        "\n"
        f"def MAX_META_DRIFT_NAT : Nat := {max_meta_drift}\n"
        f"def MAX_META_DRIFT_U64 : UInt64 := {max_meta_drift}\n"
        "\n"
        "end AGIKernelParams\n"
    )


def render_rust_module(params: dict[str, Decimal], digest: bytes, lock: dict[str, Any]) -> str:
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

    bundle_version = lock["version"]
    bundle_sha256 = lock["bundle_sha256"]

    return (
        "//! Fixed-point AGI safety parameters (auto-generated from locked `arkhe-formal-bundle`).\n"
        "//!\n"
        f"//! Bundle version: `{bundle_version}`\n"
        f"//! Bundle SHA-256: `{bundle_sha256}`\n"
        "//! Lockfile: `formal/bundle.lock.json`\n"
        "//! Generator: `python3 scripts/sync_agi_params.py --generate`\n"
        "//! DO NOT EDIT MANUALLY — update `formal/bundle.lock.json` and re-run the generator.\n"
        "\n"
        "/// Pinned SHA-256 digest of the canonical `arkhe-formal-bundle` used to generate this module.\n"
        "pub const FORMAL_BUNDLE_SHA256: &str =\n"
        f'    "{bundle_sha256}";\n'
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


def render_python_module(params: dict[str, Decimal], lock: dict[str, Any]) -> str:
    """Renderiza o módulo Python canônico `python/packages/arkhe-rsi-jax/src/arkhe_rsi_jax/agi_params.py`."""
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

    bundle_version = lock["version"]
    bundle_sha256 = lock["bundle_sha256"]

    return (
        '"""Parâmetros canônicos de segurança AGI (gerado automaticamente).\n'
        "\n"
        f"Bundle: arkhe-formal-bundle {bundle_version} ({bundle_sha256})\n"
        f"Lockfile canônico: {LOCKFILE_REL.as_posix()}\n"
        "Gerador: python3 scripts/sync_agi_params.py --generate\n"
        f"NÃO EDITE MANUALMENTE — altere {LOCKFILE_REL.as_posix()} e execute o gerador.\n"
        '"""\n'
        "\n"
        "from __future__ import annotations\n"
        "\n"
        f'AGI_PARAMS_MANIFEST_REL = "{LOCKFILE_REL.as_posix()}"\n'
        f'FORMAL_BUNDLE_SHA256 = "{bundle_sha256}"\n'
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


def verify_bundle_provenance(
    lock: dict[str, Any], bundle_files: dict[str, bytes]
) -> dict[str, Any]:
    """Valida em modo fail-closed a proveniência upstream (`manifest.json` vs `bundle.lock.json`)."""
    raw_manifest = bundle_files.get("manifest.json")
    if raw_manifest is None:
        raise ValueError("FAIL_CLOSED: manifest.json ausente no bundle formal")

    manifest = loads_strict_json_object(
        raw_manifest.decode("utf-8"),
        context="manifest.json",
    )
    if manifest.get("schema_version") != "arkhe-formal-bundle-v1":
        raise ValueError(
            f"FAIL_CLOSED: schema_version inválido em manifest.json: {manifest.get('schema_version')!r}"
        )

    for field in ("bundle_name", "version", "source_repo", "source_rev"):
        expected = lock.get(field)
        actual = manifest.get(field)
        if not isinstance(expected, str) or not expected.strip():
            raise ValueError(
                f"FAIL_CLOSED: campo de proveniência {field!r} ausente em {LOCKFILE_REL}"
            )
        if actual != expected:
            raise ValueError(
                f"FAIL_CLOSED: proveniência divergente para {field!r}: "
                f"lockfile={expected!r}, manifest.json={actual!r}"
            )

    source_rev = str(lock["source_rev"])
    if len(source_rev) != 40 or any(c not in "0123456789abcdefABCDEF" for c in source_rev):
        raise ValueError(
            f"FAIL_CLOSED: source_rev inválido em {LOCKFILE_REL}: esperado SHA-1 hex de 40 chars, obtido {source_rev!r}"
        )

    manifest_files = manifest.get("files")
    if not isinstance(manifest_files, dict):
        raise ValueError("FAIL_CLOSED: manifest.json sem mapa 'files' válido")
    for filename, meta in manifest_files.items():
        if not isinstance(meta, dict) or not isinstance(meta.get("sha256"), str):
            raise ValueError(f"FAIL_CLOSED: digest ausente em manifest.json para {filename!r}")
        locked = lock["files"].get(filename)
        if (
            not isinstance(locked, dict)
            or locked.get("sha256", "").lower() != meta["sha256"].lower()
        ):
            raise ValueError(
                f"FAIL_CLOSED: SHA-256 de {filename!r} em manifest.json diverge de {LOCKFILE_REL}"
            )

    return manifest


def verify_upstream_arkhe_parity(upstream_dir: Path, lock: dict[str, Any]) -> None:
    """Verifica paridade bit a bit entre um checkout upstream de `rafael-arkhe/arkhe` e o bundle fixado."""
    upstream_root = upstream_dir.resolve()
    if not upstream_root.is_dir():
        raise ValueError(f"FAIL_CLOSED: diretório upstream arkhe ausente: {upstream_root}")

    expected_paths = {
        "agi_params.json": upstream_root / "agi_params.json",
        "agi_kernel_abi.json": upstream_root / "agi_kernel_abi.json",
        "agi_kernel_vectors.json": upstream_root / "lean-llm-agi" / "agi_kernel_vectors.json",
    }
    for bundle_name, upstream_path in expected_paths.items():
        if not upstream_path.is_file():
            raise ValueError(f"FAIL_CLOSED: artefato upstream ausente: {upstream_path}")
        expected_sha = lock["files"][bundle_name]["sha256"].lower()
        actual_sha = _sha256_bytes(upstream_path.read_bytes())
        if actual_sha != expected_sha:
            raise ValueError(
                f"FAIL_CLOSED: divergência entre upstream {upstream_path.name} ({actual_sha}) "
                f"e {LOCKFILE_REL} ({expected_sha})"
            )


def verify_wasm_manifest_parity(root: Path, lock: dict[str, Any]) -> None:
    manifest_path = root / WASM_MANIFEST_REL
    wasm_path = root / WASM_ARTIFACT_REL
    if not manifest_path.is_file():
        raise ValueError(f"FAIL_CLOSED: manifesto WASM ausente: {WASM_MANIFEST_REL}")
    if not wasm_path.is_file():
        raise ValueError(f"FAIL_CLOSED: artefato WASM ausente: {WASM_ARTIFACT_REL}")

    manifest = loads_strict_json_object(
        manifest_path.read_text(encoding="utf-8"),
        context=str(WASM_MANIFEST_REL),
    )
    if manifest.get("bundle_sha256") != lock["bundle_sha256"]:
        raise ValueError(
            f"FAIL_CLOSED: {WASM_MANIFEST_REL} bundle_sha256 ({manifest.get('bundle_sha256')!r}) "
            f"diverge de {LOCKFILE_REL} ({lock['bundle_sha256']!r})"
        )
    if manifest.get("bundle_version") != lock.get("version"):
        raise ValueError(
            f"FAIL_CLOSED: {WASM_MANIFEST_REL} bundle_version ({manifest.get('bundle_version')!r}) "
            f"diverge de {LOCKFILE_REL} ({lock.get('version')!r})"
        )
    if manifest.get("lean_oracle_repo") != lock.get("source_repo"):
        raise ValueError(
            f"FAIL_CLOSED: {WASM_MANIFEST_REL} lean_oracle_repo ({manifest.get('lean_oracle_repo')!r}) "
            f"diverge de {LOCKFILE_REL} ({lock.get('source_repo')!r})"
        )
    if manifest.get("lean_oracle_rev") != lock.get("source_rev"):
        raise ValueError(
            f"FAIL_CLOSED: {WASM_MANIFEST_REL} lean_oracle_rev ({manifest.get('lean_oracle_rev')!r}) "
            f"diverge de {LOCKFILE_REL} source_rev ({lock.get('source_rev')!r})"
        )
    actual_wasm_sha = _sha256_bytes(wasm_path.read_bytes())
    if manifest.get("sha256") != actual_wasm_sha:
        raise ValueError(
            f"FAIL_CLOSED: SHA-256 de {WASM_ARTIFACT_REL} ({actual_wasm_sha}) "
            f"diverge de {WASM_MANIFEST_REL} ({manifest.get('sha256')!r})"
        )
    expected_trusted_base_sha = compute_trusted_base_sha256(lock["trusted_base_manifest"])
    actual_trusted_base_sha = manifest.get("trusted_base_sha256")
    if actual_trusted_base_sha != expected_trusted_base_sha:
        raise ValueError(
            f"FAIL_CLOSED: {WASM_MANIFEST_REL} trusted_base_sha256 ({actual_trusted_base_sha!r}) "
            f"diverge de {LOCKFILE_REL} ({expected_trusted_base_sha!r}). "
            "Execute: python3 scripts/sync_agi_params.py --generate"
        )


def update_wasm_manifest_trusted_base(root: Path, lock: dict[str, Any]) -> bool:
    """Atualiza `trusted_base_sha256` em `verification/artifacts/arkhe_verify_invariants.sha256.json`."""
    manifest_path = root / WASM_MANIFEST_REL
    if not manifest_path.is_file():
        raise ValueError(f"FAIL_CLOSED: manifesto WASM ausente: {WASM_MANIFEST_REL}")
    manifest = loads_strict_json_object(
        manifest_path.read_text(encoding="utf-8"),
        context=str(WASM_MANIFEST_REL),
    )
    expected_trusted_base_sha = compute_trusted_base_sha256(lock["trusted_base_manifest"])
    if manifest.get("trusted_base_sha256") == expected_trusted_base_sha:
        return False
    manifest["trusted_base_sha256"] = expected_trusted_base_sha
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return True


def verify_build_manifest_parity(
    root: Path,
    abi: dict[str, Any] | None = None,
    lock: dict[str, Any] | None = None,
) -> None:
    """Valida em modo fail-closed todos os 5 hashes SHA-256 e símbolos de `build-manifest.json`."""
    manifest_path = root / BUILD_MANIFEST_REL
    if not manifest_path.is_file():
        raise ValueError(f"FAIL_CLOSED: manifesto de build ausente: {BUILD_MANIFEST_REL}")

    manifest = loads_strict_json_object(
        manifest_path.read_text(encoding="utf-8"),
        context=str(BUILD_MANIFEST_REL),
    )

    sources = manifest.get("sources")
    if not isinstance(sources, dict):
        raise ValueError(
            f"FAIL_CLOSED: campo 'sources' ausente ou inválido em {BUILD_MANIFEST_REL}"
        )

    missing_required = [name for name in BUILD_MANIFEST_REQUIRED_SOURCES if name not in sources]
    if missing_required:
        raise ValueError(
            f"FAIL_CLOSED: fontes obrigatórias ausentes em {BUILD_MANIFEST_REL}: "
            f"{', '.join(missing_required)}"
        )

    lean_dir = manifest_path.parent.resolve()
    for rel_name, meta in sources.items():
        if not isinstance(meta, dict) or not isinstance(meta.get("sha256"), str):
            raise ValueError(
                f"FAIL_CLOSED: entrada SHA-256 inválida para '{rel_name}' em {BUILD_MANIFEST_REL}"
            )
        source_path = (lean_dir / rel_name).resolve()
        if lean_dir not in source_path.parents:
            raise ValueError(
                f"FAIL_CLOSED: caminho fora de {BUILD_MANIFEST_REL.parent}: {rel_name!r}"
            )
        if not source_path.is_file():
            raise ValueError(
                f"FAIL_CLOSED: fonte ausente referenciada por {BUILD_MANIFEST_REL}: {rel_name}"
            )
        actual_sha = _sha256_bytes(source_path.read_bytes())
        expected_sha = meta["sha256"].lower()
        if actual_sha != expected_sha:
            raise ValueError(
                f"FAIL_CLOSED: SHA-256 divergente em {BUILD_MANIFEST_REL} para '{rel_name}': "
                f"esperado {expected_sha}, obtido {actual_sha}. "
                "Execute: python3 scripts/sync_agi_params.py --generate"
            )

    if abi is not None:
        expected_exports = [str(exp["symbol"]) for exp in abi["exports"]]
        if manifest.get("exported_symbols") != expected_exports:
            raise ValueError(
                f"FAIL_CLOSED: campo 'exported_symbols' em {BUILD_MANIFEST_REL} "
                "diverge de agi_kernel_abi.json do bundle formal."
            )

    if lock is not None:
        tbm = validate_trusted_base_manifest(lock.get("trusted_base_manifest"))
        expected_trusted_base_sha = compute_trusted_base_sha256(tbm)
        actual_trusted_base_sha = manifest.get("trusted_base_sha256")
        if actual_trusted_base_sha != expected_trusted_base_sha:
            raise ValueError(
                f"FAIL_CLOSED: {BUILD_MANIFEST_REL} trusted_base_sha256 "
                f"({actual_trusted_base_sha!r}) diverge de {LOCKFILE_REL} "
                f"({expected_trusted_base_sha!r}). "
                "Execute: python3 scripts/sync_agi_params.py --generate"
            )
        if manifest.get("lean_toolchain") != tbm["compiler_version"]:
            raise ValueError(
                f"FAIL_CLOSED: {BUILD_MANIFEST_REL} lean_toolchain "
                f"({manifest.get('lean_toolchain')!r}) diverge de "
                f"trusted_base_manifest.compiler_version ({tbm['compiler_version']!r})"
            )


def update_build_manifest_hashes(
    root: Path,
    abi: dict[str, Any] | None = None,
    lock: dict[str, Any] | None = None,
) -> bool:
    """Atualiza os hashes SHA-256 e `exported_symbols` em `formal/lean-llm-agi/build-manifest.json`."""
    manifest_path = root / BUILD_MANIFEST_REL
    if not manifest_path.is_file():
        raise ValueError(f"FAIL_CLOSED: manifesto de build ausente: {BUILD_MANIFEST_REL}")

    manifest = loads_strict_json_object(
        manifest_path.read_text(encoding="utf-8"),
        context=str(BUILD_MANIFEST_REL),
    )

    sources = manifest.get("sources")
    if not isinstance(sources, dict):
        raise ValueError(
            f"FAIL_CLOSED: campo 'sources' ausente ou inválido em {BUILD_MANIFEST_REL}"
        )

    missing_required = [name for name in BUILD_MANIFEST_REQUIRED_SOURCES if name not in sources]
    if missing_required:
        raise ValueError(
            f"FAIL_CLOSED: fontes obrigatórias ausentes em {BUILD_MANIFEST_REL}: "
            f"{', '.join(missing_required)}"
        )

    lean_dir = manifest_path.parent.resolve()
    changed = False
    for rel_name, meta in sources.items():
        if not isinstance(meta, dict):
            raise ValueError(
                f"FAIL_CLOSED: entrada inválida para '{rel_name}' em {BUILD_MANIFEST_REL}"
            )
        source_path = (lean_dir / rel_name).resolve()
        if lean_dir not in source_path.parents:
            raise ValueError(
                f"FAIL_CLOSED: caminho fora de {BUILD_MANIFEST_REL.parent}: {rel_name!r}"
            )
        if not source_path.is_file():
            raise ValueError(
                f"FAIL_CLOSED: fonte ausente referenciada por {BUILD_MANIFEST_REL}: {rel_name}"
            )
        actual_sha = _sha256_bytes(source_path.read_bytes())
        if meta.get("sha256") != actual_sha:
            meta["sha256"] = actual_sha
            changed = True

    if abi is not None:
        expected_exports = [str(exp["symbol"]) for exp in abi["exports"]]
        if manifest.get("exported_symbols") != expected_exports:
            manifest["exported_symbols"] = expected_exports
            changed = True

    if lock is not None:
        expected_trusted_base_sha = compute_trusted_base_sha256(lock["trusted_base_manifest"])
        if manifest.get("trusted_base_sha256") != expected_trusted_base_sha:
            manifest["trusted_base_sha256"] = expected_trusted_base_sha
            changed = True

    if changed:
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return changed


def verify_upstream_arkhe_provenance(lock: dict[str, Any], upstream_dir: Path) -> None:
    """Valida em modo fail-closed que `formal/bundle.lock.json` corresponde ao checkout upstream de `rafael-arkhe/arkhe`."""
    resolved = upstream_dir.resolve()
    if not resolved.is_dir():
        raise ValueError(f"FAIL_CLOSED: diretório upstream arkhe ausente: {resolved}")

    expected_rev = lock.get("source_rev")
    if not isinstance(expected_rev, str) or len(expected_rev) != 40:
        raise ValueError(f"FAIL_CLOSED: source_rev inválido em {LOCKFILE_REL}: {expected_rev!r}")

    proc = subprocess.run(
        ["git", "-C", str(resolved), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(
            f"FAIL_CLOSED: falha ao consultar git HEAD em {resolved}: {proc.stderr.strip()}"
        )
    actual_rev = proc.stdout.strip()
    if actual_rev != expected_rev:
        raise ValueError(
            f"FAIL_CLOSED: revisão upstream de rafael-arkhe/arkhe ({actual_rev}) "
            f"diverge de {LOCKFILE_REL} source_rev ({expected_rev})"
        )

    upstream_map = {
        "agi_params.json": resolved / "agi_params.json",
        "agi_kernel_abi.json": resolved / "agi_kernel_abi.json",
        "agi_kernel_vectors.json": resolved / "lean-llm-agi" / "agi_kernel_vectors.json",
    }
    for member_name, upstream_path in upstream_map.items():
        if not upstream_path.is_file():
            raise ValueError(f"FAIL_CLOSED: artefato upstream ausente: {upstream_path}")
        expected_sha = lock["files"][member_name]["sha256"].lower()
        actual_sha = _sha256_bytes(upstream_path.read_bytes())
        if actual_sha != expected_sha:
            raise ValueError(
                f"FAIL_CLOSED: SHA-256 de {member_name} em rafael-arkhe/arkhe@{actual_rev[:12]} "
                f"({actual_sha}) diverge de {LOCKFILE_REL} ({expected_sha})"
            )

    packager = resolved / "tools" / "scripts" / "package_formal_bundle.py"
    if not packager.is_file():
        raise ValueError(f"FAIL_CLOSED: empacotador upstream ausente: {packager}")

    with tempfile.TemporaryDirectory(prefix="arkhe-upstream-bundle-") as tmpdir:
        build_proc = subprocess.run(
            [
                sys.executable,
                str(packager),
                "--repo-root",
                str(resolved),
                "--version",
                str(lock["version"]),
                "--source-rev",
                expected_rev,
                "--out-dir",
                tmpdir,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if build_proc.returncode != 0:
            raise ValueError(
                f"FAIL_CLOSED: falha ao reconstruir bundle upstream: {build_proc.stderr.strip()}"
            )
        rebuilt_tarball = Path(tmpdir) / f"arkhe-formal-bundle-{lock['version']}.tar.gz"
        if not rebuilt_tarball.is_file():
            raise ValueError(f"FAIL_CLOSED: tarball reconstruído ausente: {rebuilt_tarball}")
        rebuilt_sha = _sha256_bytes(rebuilt_tarball.read_bytes())
        if rebuilt_sha != lock["bundle_sha256"].lower():
            raise ValueError(
                f"FAIL_CLOSED: bundle_sha256 reconstruído de rafael-arkhe/arkhe@{expected_rev[:12]} "
                f"({rebuilt_sha}) diverge de {LOCKFILE_REL} ({lock['bundle_sha256']}); "
                "mutação local do tarball vendored detectada."
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Gera ou verifica parâmetros AGI em Rust e Python e params_digest BLAKE3 "
            "a partir do bundle formal fixado em formal/bundle.lock.json."
        )
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--generate",
        action="store_true",
        help=(
            "Gera AGIParams.lean, AGIKernelParams.lean, agi_validators.h, agi_params.rs, "
            "agi_params_digest.rs, agi_params.py e atualiza build-manifest.json a partir do bundle"
        ),
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help=(
            "Verifica lockfile, bundle, AGIParams.lean, AGIKernelParams.lean, agi_validators.h, "
            "build-manifest.json, agi_params.rs, agi_params_digest.rs, agi_params.py e WASM"
        ),
    )
    parser.add_argument(
        "--fetch", action="store_true", help="Baixa o bundle bloqueado se ausente no cache"
    )
    parser.add_argument(
        "--verify-upstream-arkhe",
        type=Path,
        default=None,
        help="Valida source_rev, artefatos e bundle_sha256 determinístico contra um checkout de rafael-arkhe/arkhe",
    )
    parser.add_argument(
        "--upstream-arkhe-dir",
        type=Path,
        default=None,
        help="Checkout local de rafael-arkhe/arkhe para validar paridade upstream bit a bit",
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

    try:
        lock = load_lockfile(root / LOCKFILE_REL)
        bundle_files = load_verified_bundle_files(root, lock, fetch=args.fetch)
        verify_bundle_provenance(lock, bundle_files)
        if args.verify_upstream_arkhe is not None:
            verify_upstream_arkhe_provenance(lock, args.verify_upstream_arkhe)
        params = parse_agi_params(bundle_files["agi_params.json"])
        abi = parse_abi_manifest(bundle_files["agi_kernel_abi.json"])
        digest = compute_params_digest(params)

        if args.compare_upstream is not None:
            upstream_params = parse_agi_params(args.compare_upstream.resolve().read_bytes())
            upstream_digest = compute_params_digest(upstream_params)
            if upstream_digest != digest:
                print(
                    f"::error::Upstream digest mismatch: local={digest.hex()} upstream={upstream_digest.hex()}",
                    file=sys.stderr,
                )
                return 1

        targets = [
            (LEAN_PARAMS_REL, render_lean_params_module(params)),
            (LEAN_KERNEL_PARAMS_REL, render_lean_kernel_params_module(params, lock)),
            (C_HEADER_REL, render_c_header(params, abi)),
            (RUST_MODULE_REL, render_rust_module(params, digest, lock)),
            (CORE_DIGEST_MODULE_REL, render_core_digest_module(digest)),
            (PYTHON_MODULE_REL, render_python_module(params, lock)),
        ]

        if args.check:
            has_error = False
            for rel_path, expected in targets:
                target = root / rel_path
                if not target.exists():
                    print(f"::error::Arquivo gerado ausente: {rel_path}", file=sys.stderr)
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
                    print(f"::error::Drift detectado em {rel_path}:\n{diff}", file=sys.stderr)
                    has_error = True
                    continue
            if has_error:
                return 1
            verify_build_manifest_parity(root, abi, lock=lock)
            verify_wasm_manifest_parity(root, lock)
            if args.upstream_arkhe_dir is not None:
                verify_upstream_arkhe_parity(args.upstream_arkhe_dir, lock)
            trusted_base_sha = compute_trusted_base_sha256(lock["trusted_base_manifest"])
            print(
                f"ok: {LEAN_PARAMS_REL}, {LEAN_KERNEL_PARAMS_REL}, {C_HEADER_REL}, "
                f"{BUILD_MANIFEST_REL}, {RUST_MODULE_REL}, {CORE_DIGEST_MODULE_REL}, "
                f"{PYTHON_MODULE_REL} e {WASM_MANIFEST_REL} correspondem ao bundle {lock['version']} "
                f"({lock['bundle_sha256'][:12]}..., trusted_base_sha256={trusted_base_sha[:12]}..., "
                f"params_digest={digest.hex()})"
            )
            return 0

        for rel_path, expected in targets:
            target = root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(expected, encoding="utf-8")
            print(f"Generated: {rel_path}")
        if update_build_manifest_hashes(root, abi, lock=lock):
            print(f"Updated: {BUILD_MANIFEST_REL}")
        if update_wasm_manifest_trusted_base(root, lock):
            print(f"Updated: {WASM_MANIFEST_REL}")
        print(f"Canonical BLAKE3 params_digest: {digest.hex()}")
        return 0
    except (OSError, ValueError, json.JSONDecodeError, tarfile.TarError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
