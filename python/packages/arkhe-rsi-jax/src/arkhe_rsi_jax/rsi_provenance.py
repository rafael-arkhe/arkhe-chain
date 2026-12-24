"""Shared provenance and hyperparameter metadata builders for arkhe-rsi-jax.

Centralizes git commit resolution, UTC timestamps, runtime package versions,
and standardized provenance/hyperparameter envelopes for ``arkhe_rsi_v3_1.py``,
``arkhe_rsi_v3_3.py``, and ``interference_transformer.py``.
"""

from __future__ import annotations

import hashlib
import math
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from arkhe_rsi_jax import rsi_evidence
from arkhe_rsi_jax._canonical_jcs import canonical_jcs_bytes

PROVENANCE_SCHEMA_VERSION = rsi_evidence.PROVENANCE_SCHEMA_VERSION
FAMILY_SCOPE_PER_SUITE = "per_suite"
REQUIRED_PAIRED_CI_FIELDS = frozenset(
    {
        "ci_95_low",
        "ci_95_high",
        "ci_adjusted_low",
        "ci_adjusted_high",
        "ci_adjusted_level",
    }
)

NEURAL_STABILITY_SCHEMA_VERSION = "arkhe.rsi.neural_stability_summary.v1"
NEURAL_STABILITY_GATE_ID = "A-G8"
NEURAL_STABILITY_INVARIANTS = ("AACA-I6", "SEAM-S2")
NEURAL_STABILITY_ALGORITHMS = ("A19", "A20", "A21", "A22")
NEURAL_STABILITY_VERIFICATION_METHODS = (
    "TORCHLEAN_VJP",
    "PARAMETERIZED_ATTENTION_ABSTRACT_INTERPRETATION",
)
NEURAL_STABILITY_PROPERTY_ID = "arkhe.rsi.transformer.vjp_attention_stability.v1"
NEURAL_STABILITY_DIGEST_DOMAIN = "ARKHE:RSI:NEURAL_STABILITY_SUMMARY:v1"
NEURAL_STABILITY_ASSUMPTIONS = (
    "single_head_scaled_dot_product_attention",
    "pre_clipping_raw_vjp_subblock_norms",
    "deterministic_jax_prng_evaluation",
)

DEFAULT_MIN_ATTENTION_ENTROPY = 0.05
DEFAULT_MAX_ABS_PRE_SOFTMAX_LOGIT = 25.0
DEFAULT_MAX_VJP_ATTN_TO_MEMBRANE_RATIO = 100.0
DEFAULT_MAX_SUBBLOCK_VJP_NORM = 1000.0

NEURAL_STABILITY_SUMMARY_KEYS: frozenset[str] = frozenset(
    {
        "algorithms_covered",
        "artifact_hash",
        "assumptions",
        "attention_head_count",
        "attention_perturbation_radius",
        "derived_epistemic_state",
        "gate_id",
        "invariants",
        "max_allowed_attention_drift",
        "max_attention_drift",
        "metrics",
        "property_id",
        "schema_version",
        "thresholds",
        "verification_methods",
        "verified",
        "verifier_version",
        "violation_codes",
        "vjp_soundness_bound",
    }
)
NEURAL_STABILITY_METRIC_KEYS: frozenset[str] = frozenset(
    {
        "max_abs_pre_softmax_logit",
        "max_attn_vjp_norm",
        "max_clipped_grad_norm",
        "max_membrane_vjp_norm",
        "max_raw_grad_norm",
        "max_vjp_attn_to_membrane_ratio",
        "min_attention_entropy",
        "non_finite_count",
        "seq_len",
    }
)
NEURAL_STABILITY_THRESHOLD_KEYS: frozenset[str] = frozenset(
    {
        "max_abs_pre_softmax_logit",
        "max_attn_vjp_norm",
        "max_membrane_vjp_norm",
        "max_vjp_attn_to_membrane_ratio",
        "min_attention_entropy",
    }
)
PLACEHOLDER_SENTINELS: frozenset[str] = frozenset(
    {
        "todo",
        "tbd",
        "n/a",
        "na",
        "placeholder",
        "fixme",
        "xxx",
        "unknown",
        "unset",
        "none",
        "null",
    }
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_PLACEHOLDER_TOKEN_RE = re.compile(r"(?<![a-z0-9])(?:todo|tbd|placeholder|fixme|n/a)(?![a-z0-9])")


def _reject_placeholder_str(value: str, *, field_name: str, source: str) -> str:
    """Rejeita valores placeholder/sentinela em campos textuais do contrato fechado F0.1."""
    normalized = unicodedata.normalize("NFC", value).strip()
    lowered = normalized.lower()
    if lowered in PLACEHOLDER_SENTINELS or _PLACEHOLDER_TOKEN_RE.search(lowered) is not None:
        raise ValueError(
            f"{source}: campo '{field_name}' contém valor placeholder não permitido "
            f"(esquema fechado F0.1): {value!r}"
        )
    return normalized


def _require_finite_number(value: Any, *, field_name: str, source: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(
            f"{source}: campo '{field_name}' deve ser numérico finito (recebido: {value!r})"
        )
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{source}: campo '{field_name}' deve ser finito (recebido: {value!r})")
    return num


def _require_positive_int(value: Any, *, field_name: str, source: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(
            f"{source}: campo '{field_name}' deve ser inteiro >= 1 (recebido: {value!r})"
        )
    return int(value)


def validate_paired_summary_contract(
    paired: Any,
    *,
    expected_n_tests: int | None = None,
    source: str = "<paired>",
    level_tol: float = 1e-6,
) -> dict[str, Any]:
    """Valida o contrato estatístico fail-closed do bloco ``paired`` de ablação.

    Garante separação explícita entre o IC nominal de 95% (``ci_95_low``/``ci_95_high``)
    e o IC ajustado por Bonferroni (``ci_adjusted_low``/``ci_adjusted_high``/
    ``ci_adjusted_level``), bem como alinhamento estrito ``n_comparisons == n_tests``.
    """
    if not isinstance(paired, Mapping):
        raise ValueError(f"{source}: bloco 'paired' deve ser um mapeamento JSON")

    alpha = _require_finite_number(paired.get("alpha"), field_name="alpha", source=source)
    if not (0.0 < alpha < 1.0):
        raise ValueError(f"{source}: 'alpha' deve estar em (0, 1) (recebido: {alpha!r})")

    n_comparisons = _require_positive_int(
        paired.get("n_comparisons"), field_name="n_comparisons", source=source
    )
    n_tests = _require_positive_int(paired.get("n_tests"), field_name="n_tests", source=source)
    if n_comparisons != n_tests:
        raise ValueError(
            f"{source}: n_comparisons ({n_comparisons}) diverge de n_tests ({n_tests})"
        )
    if expected_n_tests is not None and n_tests != int(expected_n_tests):
        raise ValueError(
            f"{source}: n_tests ({n_tests}) diverge do tamanho da suíte ({int(expected_n_tests)})"
        )

    expected_alpha_adjusted = alpha / n_tests
    alpha_adjusted = _require_finite_number(
        paired.get("alpha_adjusted"), field_name="alpha_adjusted", source=source
    )
    if not math.isclose(alpha_adjusted, expected_alpha_adjusted, rel_tol=1e-6, abs_tol=1e-9):
        raise ValueError(
            f"{source}: alpha_adjusted ({alpha_adjusted}) diverge de alpha / n_tests "
            f"({expected_alpha_adjusted})"
        )

    missing_ci = sorted(k for k in REQUIRED_PAIRED_CI_FIELDS if k not in paired)
    if missing_ci:
        raise ValueError(f"{source}: campos de IC obrigatórios ausentes: {missing_ci}")

    ci_95_low = _require_finite_number(paired["ci_95_low"], field_name="ci_95_low", source=source)
    ci_95_high = _require_finite_number(
        paired["ci_95_high"], field_name="ci_95_high", source=source
    )
    if ci_95_low > ci_95_high:
        raise ValueError(f"{source}: ci_95_low ({ci_95_low}) > ci_95_high ({ci_95_high})")

    ci_adjusted_low = _require_finite_number(
        paired["ci_adjusted_low"], field_name="ci_adjusted_low", source=source
    )
    ci_adjusted_high = _require_finite_number(
        paired["ci_adjusted_high"], field_name="ci_adjusted_high", source=source
    )
    if ci_adjusted_low > ci_adjusted_high:
        raise ValueError(
            f"{source}: ci_adjusted_low ({ci_adjusted_low}) > ci_adjusted_high ({ci_adjusted_high})"
        )

    ci_adjusted_level = _require_finite_number(
        paired["ci_adjusted_level"], field_name="ci_adjusted_level", source=source
    )
    expected_level = 1.0 - expected_alpha_adjusted
    if not math.isclose(ci_adjusted_level, expected_level, rel_tol=1e-6, abs_tol=level_tol):
        raise ValueError(
            f"{source}: ci_adjusted_level ({ci_adjusted_level:.8f}) diverge de "
            f"1 - alpha / n_tests ({expected_level:.8f})"
        )

    return {
        "alpha": alpha,
        "alpha_adjusted": alpha_adjusted,
        "n_comparisons": n_comparisons,
        "n_tests": n_tests,
        "ci_95_low": ci_95_low,
        "ci_95_high": ci_95_high,
        "ci_adjusted_low": ci_adjusted_low,
        "ci_adjusted_high": ci_adjusted_high,
        "ci_adjusted_level": ci_adjusted_level,
    }


@dataclass(frozen=True)
class TransformerStabilityThresholds:
    """Limiares determinísticos fail-closed para estabilidade VJP e de atenção (A19–A22)."""

    min_attention_entropy: float = DEFAULT_MIN_ATTENTION_ENTROPY
    max_abs_pre_softmax_logit: float = DEFAULT_MAX_ABS_PRE_SOFTMAX_LOGIT
    max_vjp_attn_to_membrane_ratio: float = DEFAULT_MAX_VJP_ATTN_TO_MEMBRANE_RATIO
    max_attn_vjp_norm: float = DEFAULT_MAX_SUBBLOCK_VJP_NORM
    max_membrane_vjp_norm: float = DEFAULT_MAX_SUBBLOCK_VJP_NORM

    def __post_init__(self) -> None:
        min_ent = _require_finite_number(
            self.min_attention_entropy,
            field_name="min_attention_entropy",
            source="TransformerStabilityThresholds",
        )
        max_logit = _require_finite_number(
            self.max_abs_pre_softmax_logit,
            field_name="max_abs_pre_softmax_logit",
            source="TransformerStabilityThresholds",
        )
        max_ratio = _require_finite_number(
            self.max_vjp_attn_to_membrane_ratio,
            field_name="max_vjp_attn_to_membrane_ratio",
            source="TransformerStabilityThresholds",
        )
        max_attn = _require_finite_number(
            self.max_attn_vjp_norm,
            field_name="max_attn_vjp_norm",
            source="TransformerStabilityThresholds",
        )
        max_mem = _require_finite_number(
            self.max_membrane_vjp_norm,
            field_name="max_membrane_vjp_norm",
            source="TransformerStabilityThresholds",
        )
        if min_ent <= 0.0:
            raise ValueError("min_attention_entropy deve ser estritamente positivo")
        if max_logit <= 0.0:
            raise ValueError("max_abs_pre_softmax_logit deve ser estritamente positivo")
        if max_ratio <= 0.0:
            raise ValueError("max_vjp_attn_to_membrane_ratio deve ser estritamente positivo")
        if max_attn <= 0.0 or max_mem <= 0.0:
            raise ValueError("limiares de norma VJP por subbloco devem ser estritamente positivos")

    def to_dict(self) -> dict[str, float]:
        return {
            "max_abs_pre_softmax_logit": float(self.max_abs_pre_softmax_logit),
            "max_attn_vjp_norm": float(self.max_attn_vjp_norm),
            "max_membrane_vjp_norm": float(self.max_membrane_vjp_norm),
            "max_vjp_attn_to_membrane_ratio": float(self.max_vjp_attn_to_membrane_ratio),
            "min_attention_entropy": float(self.min_attention_entropy),
        }

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any],
        *,
        source: str = "<thresholds>",
    ) -> TransformerStabilityThresholds:
        if not isinstance(raw, Mapping):
            raise ValueError(f"{source}: 'thresholds' deve ser um objeto JSON")
        unknown_keys = sorted(set(raw.keys()) - NEURAL_STABILITY_THRESHOLD_KEYS)
        if unknown_keys:
            raise ValueError(
                f"{source}: chaves desconhecidas não permitidas em 'thresholds' "
                f"(esquema fechado F0.1): {unknown_keys}"
            )
        return cls(
            min_attention_entropy=_require_finite_number(
                raw.get("min_attention_entropy"),
                field_name="thresholds.min_attention_entropy",
                source=source,
            ),
            max_abs_pre_softmax_logit=_require_finite_number(
                raw.get("max_abs_pre_softmax_logit"),
                field_name="thresholds.max_abs_pre_softmax_logit",
                source=source,
            ),
            max_vjp_attn_to_membrane_ratio=_require_finite_number(
                raw.get("max_vjp_attn_to_membrane_ratio"),
                field_name="thresholds.max_vjp_attn_to_membrane_ratio",
                source=source,
            ),
            max_attn_vjp_norm=_require_finite_number(
                raw.get("max_attn_vjp_norm"),
                field_name="thresholds.max_attn_vjp_norm",
                source=source,
            ),
            max_membrane_vjp_norm=_require_finite_number(
                raw.get("max_membrane_vjp_norm"),
                field_name="thresholds.max_membrane_vjp_norm",
                source=source,
            ),
        )


def evaluate_transformer_stability(
    *,
    min_attention_entropy: float,
    max_abs_pre_softmax_logit: float,
    max_attn_vjp_norm: float,
    max_membrane_vjp_norm: float,
    max_vjp_attn_to_membrane_ratio: float,
    non_finite_count: int = 0,
    thresholds: TransformerStabilityThresholds | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Avalia métricas de estabilidade VJP/atenção contra limiares fail-closed."""
    lim = thresholds or TransformerStabilityThresholds()
    violations: list[str] = []

    numeric_values = (
        min_attention_entropy,
        max_abs_pre_softmax_logit,
        max_attn_vjp_norm,
        max_membrane_vjp_norm,
        max_vjp_attn_to_membrane_ratio,
    )
    if (
        isinstance(non_finite_count, bool)
        or not isinstance(non_finite_count, int)
        or non_finite_count != 0
        or any(
            isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v))
            for v in numeric_values
        )
    ):
        violations.append("NON_FINITE_STABILITY_METRIC")
    else:
        if float(min_attention_entropy) < lim.min_attention_entropy:
            violations.append("ATTENTION_ENTROPY_COLLAPSE")
        if float(max_abs_pre_softmax_logit) > lim.max_abs_pre_softmax_logit:
            violations.append("PRE_SOFTMAX_LOGIT_SATURATION")
        if float(max_vjp_attn_to_membrane_ratio) > lim.max_vjp_attn_to_membrane_ratio:
            violations.append("VJP_SUBBLOCK_RATIO_EXPLOSION")
        if (
            float(max_attn_vjp_norm) > lim.max_attn_vjp_norm
            or float(max_membrane_vjp_norm) > lim.max_membrane_vjp_norm
        ):
            violations.append("VJP_SUBBLOCK_NORM_EXPLOSION")

    ordered = tuple(sorted(set(violations)))
    return len(ordered) == 0, ordered


@dataclass(frozen=True)
class TransformerStabilityDiagnostics:
    """Contrato estruturado de diagnósticos VJP e de atenção do Transformer de interferência."""

    max_raw_grad_norm: float
    max_clipped_grad_norm: float
    non_finite_count: int
    min_attention_entropy: float
    max_abs_pre_softmax_logit: float
    max_attn_vjp_norm: float
    max_membrane_vjp_norm: float
    max_vjp_attn_to_membrane_ratio: float
    seq_len: int
    attention_head_count: int = 1
    stable: bool = True
    violation_codes: tuple[str, ...] = ()

    @classmethod
    def from_metrics(
        cls,
        *,
        max_raw_grad_norm: float,
        max_clipped_grad_norm: float,
        non_finite_count: int,
        min_attention_entropy: float,
        max_abs_pre_softmax_logit: float,
        max_attn_vjp_norm: float,
        max_membrane_vjp_norm: float,
        max_vjp_attn_to_membrane_ratio: float,
        seq_len: int,
        attention_head_count: int = 1,
        thresholds: TransformerStabilityThresholds | None = None,
    ) -> TransformerStabilityDiagnostics:
        stable, violations = evaluate_transformer_stability(
            min_attention_entropy=min_attention_entropy,
            max_abs_pre_softmax_logit=max_abs_pre_softmax_logit,
            max_attn_vjp_norm=max_attn_vjp_norm,
            max_membrane_vjp_norm=max_membrane_vjp_norm,
            max_vjp_attn_to_membrane_ratio=max_vjp_attn_to_membrane_ratio,
            non_finite_count=non_finite_count,
            thresholds=thresholds,
        )
        return cls(
            max_raw_grad_norm=float(max_raw_grad_norm),
            max_clipped_grad_norm=float(max_clipped_grad_norm),
            non_finite_count=int(non_finite_count),
            min_attention_entropy=float(min_attention_entropy),
            max_abs_pre_softmax_logit=float(max_abs_pre_softmax_logit),
            max_attn_vjp_norm=float(max_attn_vjp_norm),
            max_membrane_vjp_norm=float(max_membrane_vjp_norm),
            max_vjp_attn_to_membrane_ratio=float(max_vjp_attn_to_membrane_ratio),
            seq_len=int(seq_len),
            attention_head_count=int(attention_head_count),
            stable=stable,
            violation_codes=violations,
        )

    @classmethod
    def aggregate(
        cls,
        items: Sequence[TransformerStabilityDiagnostics],
        *,
        thresholds: TransformerStabilityThresholds | None = None,
    ) -> TransformerStabilityDiagnostics:
        if not items:
            raise ValueError("aggregate exige ao menos um TransformerStabilityDiagnostics")
        return cls.from_metrics(
            max_raw_grad_norm=max(d.max_raw_grad_norm for d in items),
            max_clipped_grad_norm=max(d.max_clipped_grad_norm for d in items),
            non_finite_count=sum(d.non_finite_count for d in items),
            min_attention_entropy=min(d.min_attention_entropy for d in items),
            max_abs_pre_softmax_logit=max(d.max_abs_pre_softmax_logit for d in items),
            max_attn_vjp_norm=max(d.max_attn_vjp_norm for d in items),
            max_membrane_vjp_norm=max(d.max_membrane_vjp_norm for d in items),
            max_vjp_attn_to_membrane_ratio=max(d.max_vjp_attn_to_membrane_ratio for d in items),
            seq_len=max(d.seq_len for d in items),
            attention_head_count=max(d.attention_head_count for d in items),
            thresholds=thresholds,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "attention_head_count": int(self.attention_head_count),
            "max_abs_pre_softmax_logit": float(self.max_abs_pre_softmax_logit),
            "max_attn_vjp_norm": float(self.max_attn_vjp_norm),
            "max_clipped_grad_norm": float(self.max_clipped_grad_norm),
            "max_membrane_vjp_norm": float(self.max_membrane_vjp_norm),
            "max_raw_grad_norm": float(self.max_raw_grad_norm),
            "max_vjp_attn_to_membrane_ratio": float(self.max_vjp_attn_to_membrane_ratio),
            "min_attention_entropy": float(self.min_attention_entropy),
            "non_finite_count": int(self.non_finite_count),
            "seq_len": int(self.seq_len),
            "stable": bool(self.stable),
            "violation_codes": list(self.violation_codes),
        }

    def __getitem__(self, key: str) -> Any:
        data = self.to_dict()
        if key not in data:
            raise KeyError(key)
        return data[key]


def _normalized_attention_drift(min_attention_entropy: float, seq_len: int) -> float:
    max_entropy = math.log(max(int(seq_len), 2))
    if max_entropy <= 0.0:
        return 1.0
    deficit = 1.0 - (float(min_attention_entropy) / max_entropy)
    return max(0.0, min(1.0, deficit))


def compute_neural_stability_artifact_hash(
    *,
    property_id: str,
    assumptions: Sequence[str],
    verifier_version: str,
    metrics: Mapping[str, Any],
    thresholds: Mapping[str, Any],
) -> str:
    """Computa SHA-256 canônico (UTF-8 -> NFC -> JCS / RFC 8785) e separado por domínio para o Seam S2 / A-G8."""
    payload = {
        "assumptions": list(assumptions),
        "domain": NEURAL_STABILITY_DIGEST_DOMAIN,
        "gate_id": NEURAL_STABILITY_GATE_ID,
        "metrics": dict(metrics),
        "property_id": str(property_id),
        "schema_version": NEURAL_STABILITY_SCHEMA_VERSION,
        "thresholds": dict(thresholds),
        "verifier_version": str(verifier_version),
    }
    return hashlib.sha256(canonical_jcs_bytes(payload)).hexdigest()


def build_neural_stability_summary(
    diagnostics: TransformerStabilityDiagnostics,
    *,
    thresholds: TransformerStabilityThresholds | None = None,
    script_version: str = "interference-transformer-v1",
    property_id: str = NEURAL_STABILITY_PROPERTY_ID,
    assumptions: Sequence[str] = NEURAL_STABILITY_ASSUMPTIONS,
) -> dict[str, Any]:
    """Constrói o bloco ``neural_stability_summary`` compatível com o contrato A-G8 (AACA-I6)."""
    lim = thresholds or TransformerStabilityThresholds()
    verified, violations = evaluate_transformer_stability(
        min_attention_entropy=diagnostics.min_attention_entropy,
        max_abs_pre_softmax_logit=diagnostics.max_abs_pre_softmax_logit,
        max_attn_vjp_norm=diagnostics.max_attn_vjp_norm,
        max_membrane_vjp_norm=diagnostics.max_membrane_vjp_norm,
        max_vjp_attn_to_membrane_ratio=diagnostics.max_vjp_attn_to_membrane_ratio,
        non_finite_count=diagnostics.non_finite_count,
        thresholds=lim,
    )
    verifier_version = f"arkhe-rsi-jax/{script_version}"
    metrics: dict[str, Any] = {
        "max_abs_pre_softmax_logit": float(diagnostics.max_abs_pre_softmax_logit),
        "max_attn_vjp_norm": float(diagnostics.max_attn_vjp_norm),
        "max_clipped_grad_norm": float(diagnostics.max_clipped_grad_norm),
        "max_membrane_vjp_norm": float(diagnostics.max_membrane_vjp_norm),
        "max_raw_grad_norm": float(diagnostics.max_raw_grad_norm),
        "max_vjp_attn_to_membrane_ratio": float(diagnostics.max_vjp_attn_to_membrane_ratio),
        "min_attention_entropy": float(diagnostics.min_attention_entropy),
        "non_finite_count": int(diagnostics.non_finite_count),
        "seq_len": int(diagnostics.seq_len),
    }
    thresholds_dict = lim.to_dict()
    artifact_hash = compute_neural_stability_artifact_hash(
        property_id=property_id,
        assumptions=assumptions,
        verifier_version=verifier_version,
        metrics=metrics,
        thresholds=thresholds_dict,
    )
    max_attention_drift = _normalized_attention_drift(
        diagnostics.min_attention_entropy,
        diagnostics.seq_len,
    )
    max_allowed_attention_drift = _normalized_attention_drift(
        lim.min_attention_entropy,
        diagnostics.seq_len,
    )
    return {
        "algorithms_covered": list(NEURAL_STABILITY_ALGORITHMS),
        "artifact_hash": artifact_hash,
        "assumptions": list(assumptions),
        "attention_head_count": int(diagnostics.attention_head_count),
        "attention_perturbation_radius": "0.01",
        "derived_epistemic_state": "EMPIRICALLY_BOUNDED" if verified else "REJECTED",
        "gate_id": NEURAL_STABILITY_GATE_ID,
        "invariants": list(NEURAL_STABILITY_INVARIANTS),
        "max_allowed_attention_drift": f"{max_allowed_attention_drift:.6f}",
        "max_attention_drift": f"{max_attention_drift:.6f}",
        "metrics": metrics,
        "property_id": str(property_id),
        "schema_version": NEURAL_STABILITY_SCHEMA_VERSION,
        "thresholds": thresholds_dict,
        "verification_methods": list(NEURAL_STABILITY_VERIFICATION_METHODS),
        "verified": bool(verified),
        "verifier_version": verifier_version,
        "violation_codes": list(violations),
        "vjp_soundness_bound": f"{float(diagnostics.max_vjp_attn_to_membrane_ratio):.6f}",
    }


def validate_neural_stability_summary_contract(
    summary: Any,
    *,
    policy_thresholds: TransformerStabilityThresholds | None = None,
    source: str = "<neural_stability_summary>",
) -> dict[str, Any]:
    """Valida o bloco ``neural_stability_summary`` em modo estritamente fail-closed (A-G8 / AACA-I6)."""
    if not isinstance(summary, Mapping):
        raise ValueError(f"{source}: bloco 'neural_stability_summary' deve ser um objeto JSON")

    unknown_summary_keys = sorted(set(summary.keys()) - NEURAL_STABILITY_SUMMARY_KEYS)
    if unknown_summary_keys:
        raise ValueError(
            f"{source}: chaves desconhecidas não permitidas em 'neural_stability_summary' "
            f"(esquema fechado F0.1): {unknown_summary_keys}"
        )

    if summary.get("schema_version") != NEURAL_STABILITY_SCHEMA_VERSION:
        raise ValueError(
            f"{source}: schema_version inválido {summary.get('schema_version')!r} "
            f"(esperado: {NEURAL_STABILITY_SCHEMA_VERSION!r})"
        )
    if summary.get("gate_id") != NEURAL_STABILITY_GATE_ID:
        raise ValueError(
            f"{source}: gate_id inválido {summary.get('gate_id')!r} "
            f"(esperado: {NEURAL_STABILITY_GATE_ID!r})"
        )

    invariants = summary.get("invariants")
    if (
        not isinstance(invariants, list)
        or any(not isinstance(item, str) or not item.strip() for item in invariants)
        or not set(NEURAL_STABILITY_INVARIANTS).issubset(set(invariants))
    ):
        raise ValueError(
            f"{source}: 'invariants' deve conter {list(NEURAL_STABILITY_INVARIANTS)} "
            f"(recebido: {invariants!r})"
        )
    for idx, inv_item in enumerate(invariants):
        _reject_placeholder_str(inv_item, field_name=f"invariants[{idx}]", source=source)

    property_id = summary.get("property_id")
    if not isinstance(property_id, str) or not property_id.strip():
        raise ValueError(f"{source}: campo 'property_id' obrigatório ausente ou vazio (Seam S2)")
    _reject_placeholder_str(property_id, field_name="property_id", source=source)

    assumptions = summary.get("assumptions")
    if (
        not isinstance(assumptions, list)
        or len(assumptions) == 0
        or any(not isinstance(item, str) or not item.strip() for item in assumptions)
    ):
        raise ValueError(
            f"{source}: campo 'assumptions' deve ser uma lista não vazia de strings (Seam S2)"
        )
    for idx, item in enumerate(assumptions):
        _reject_placeholder_str(item, field_name=f"assumptions[{idx}]", source=source)

    verifier_version = summary.get("verifier_version")
    if not isinstance(verifier_version, str) or not verifier_version.strip():
        raise ValueError(f"{source}: campo 'verifier_version' obrigatório ausente ou vazio")
    _reject_placeholder_str(verifier_version, field_name="verifier_version", source=source)

    for optional_str_field in (
        "attention_perturbation_radius",
        "max_allowed_attention_drift",
        "max_attention_drift",
        "vjp_soundness_bound",
    ):
        if optional_str_field in summary:
            opt_val = summary[optional_str_field]
            if not isinstance(opt_val, str) or not opt_val.strip():
                raise ValueError(
                    f"{source}: campo '{optional_str_field}' deve ser string não vazia "
                    f"(recebido: {opt_val!r})"
                )
            _reject_placeholder_str(opt_val, field_name=optional_str_field, source=source)

    for optional_list_field in ("algorithms_covered", "verification_methods"):
        if optional_list_field in summary:
            opt_list = summary[optional_list_field]
            if not isinstance(opt_list, list) or any(
                not isinstance(item, str) or not item.strip() for item in opt_list
            ):
                raise ValueError(
                    f"{source}: campo '{optional_list_field}' deve ser lista de strings não vazias"
                )
            for idx, item in enumerate(opt_list):
                _reject_placeholder_str(
                    item, field_name=f"{optional_list_field}[{idx}]", source=source
                )

    artifact_hash = summary.get("artifact_hash")
    if not isinstance(artifact_hash, str) or not _SHA256_HEX_RE.fullmatch(artifact_hash):
        raise ValueError(
            f"{source}: campo 'artifact_hash' deve ser SHA-256 hexadecimal de 64 caracteres "
            f"(recebido: {artifact_hash!r})"
        )

    head_count = _require_positive_int(
        summary.get("attention_head_count"),
        field_name="attention_head_count",
        source=source,
    )

    raw_metrics = summary.get("metrics")
    if not isinstance(raw_metrics, Mapping):
        raise ValueError(f"{source}: campo 'metrics' deve ser um objeto JSON")
    unknown_metric_keys = sorted(set(raw_metrics.keys()) - NEURAL_STABILITY_METRIC_KEYS)
    if unknown_metric_keys:
        raise ValueError(
            f"{source}: chaves desconhecidas não permitidas em 'metrics' "
            f"(esquema fechado F0.1): {unknown_metric_keys}"
        )

    min_entropy = _require_finite_number(
        raw_metrics.get("min_attention_entropy"),
        field_name="metrics.min_attention_entropy",
        source=source,
    )
    max_logit = _require_finite_number(
        raw_metrics.get("max_abs_pre_softmax_logit"),
        field_name="metrics.max_abs_pre_softmax_logit",
        source=source,
    )
    max_attn_vjp = _require_finite_number(
        raw_metrics.get("max_attn_vjp_norm"),
        field_name="metrics.max_attn_vjp_norm",
        source=source,
    )
    max_mem_vjp = _require_finite_number(
        raw_metrics.get("max_membrane_vjp_norm"),
        field_name="metrics.max_membrane_vjp_norm",
        source=source,
    )
    max_vjp_ratio = _require_finite_number(
        raw_metrics.get("max_vjp_attn_to_membrane_ratio"),
        field_name="metrics.max_vjp_attn_to_membrane_ratio",
        source=source,
    )
    max_raw_gn = _require_finite_number(
        raw_metrics.get("max_raw_grad_norm"),
        field_name="metrics.max_raw_grad_norm",
        source=source,
    )
    max_clip_gn = _require_finite_number(
        raw_metrics.get("max_clipped_grad_norm"),
        field_name="metrics.max_clipped_grad_norm",
        source=source,
    )
    seq_len = _require_positive_int(
        raw_metrics.get("seq_len"),
        field_name="metrics.seq_len",
        source=source,
    )
    non_finite_count = raw_metrics.get("non_finite_count")
    if isinstance(non_finite_count, bool) or not isinstance(non_finite_count, int):
        raise ValueError(
            f"{source}: campo 'metrics.non_finite_count' deve ser inteiro "
            f"(recebido: {non_finite_count!r})"
        )

    reported_thresholds = TransformerStabilityThresholds.from_mapping(
        summary.get("thresholds"),
        source=source,
    )
    policy = policy_thresholds or TransformerStabilityThresholds()
    if reported_thresholds.min_attention_entropy < policy.min_attention_entropy:
        raise ValueError(
            f"{source}: thresholds.min_attention_entropy "
            f"({reported_thresholds.min_attention_entropy}) abaixo da política mínima "
            f"({policy.min_attention_entropy})"
        )
    if reported_thresholds.max_abs_pre_softmax_logit > policy.max_abs_pre_softmax_logit:
        raise ValueError(
            f"{source}: thresholds.max_abs_pre_softmax_logit "
            f"({reported_thresholds.max_abs_pre_softmax_logit}) acima da política máxima "
            f"({policy.max_abs_pre_softmax_logit})"
        )
    if reported_thresholds.max_vjp_attn_to_membrane_ratio > policy.max_vjp_attn_to_membrane_ratio:
        raise ValueError(
            f"{source}: thresholds.max_vjp_attn_to_membrane_ratio "
            f"({reported_thresholds.max_vjp_attn_to_membrane_ratio}) acima da política máxima "
            f"({policy.max_vjp_attn_to_membrane_ratio})"
        )
    if reported_thresholds.max_attn_vjp_norm > policy.max_attn_vjp_norm:
        raise ValueError(
            f"{source}: thresholds.max_attn_vjp_norm "
            f"({reported_thresholds.max_attn_vjp_norm}) acima da política máxima "
            f"({policy.max_attn_vjp_norm})"
        )
    if reported_thresholds.max_membrane_vjp_norm > policy.max_membrane_vjp_norm:
        raise ValueError(
            f"{source}: thresholds.max_membrane_vjp_norm "
            f"({reported_thresholds.max_membrane_vjp_norm}) acima da política máxima "
            f"({policy.max_membrane_vjp_norm})"
        )

    expected_hash = compute_neural_stability_artifact_hash(
        property_id=property_id,
        assumptions=assumptions,
        verifier_version=verifier_version,
        metrics=raw_metrics,
        thresholds=summary["thresholds"],
    )
    if artifact_hash != expected_hash:
        raise ValueError(
            f"{source}: divergência de artifact_hash SHA-256 (esperado: {expected_hash}, "
            f"recebido: {artifact_hash})"
        )

    effective_thresholds = TransformerStabilityThresholds(
        min_attention_entropy=max(
            reported_thresholds.min_attention_entropy, policy.min_attention_entropy
        ),
        max_abs_pre_softmax_logit=min(
            reported_thresholds.max_abs_pre_softmax_logit, policy.max_abs_pre_softmax_logit
        ),
        max_vjp_attn_to_membrane_ratio=min(
            reported_thresholds.max_vjp_attn_to_membrane_ratio,
            policy.max_vjp_attn_to_membrane_ratio,
        ),
        max_attn_vjp_norm=min(reported_thresholds.max_attn_vjp_norm, policy.max_attn_vjp_norm),
        max_membrane_vjp_norm=min(
            reported_thresholds.max_membrane_vjp_norm, policy.max_membrane_vjp_norm
        ),
    )

    recomputed_ok, violations = evaluate_transformer_stability(
        min_attention_entropy=min_entropy,
        max_abs_pre_softmax_logit=max_logit,
        max_attn_vjp_norm=max_attn_vjp,
        max_membrane_vjp_norm=max_mem_vjp,
        max_vjp_attn_to_membrane_ratio=max_vjp_ratio,
        non_finite_count=non_finite_count,
        thresholds=effective_thresholds,
    )
    if not recomputed_ok:
        raise ValueError(
            f"{source}: estabilidade VJP/atenção violada (fail-closed): {list(violations)}"
        )

    if summary.get("verified") is not True:
        raise ValueError(
            f"{source}: campo 'verified' deve ser True (recebido: {summary.get('verified')!r})"
        )

    reported_violations = summary.get("violation_codes")
    if not isinstance(reported_violations, list) or len(reported_violations) != 0:
        raise ValueError(
            f"{source}: 'violation_codes' não vazio em relatório aprovado: {reported_violations!r}"
        )

    epistemic_state = summary.get("derived_epistemic_state")
    if epistemic_state not in ("EMPIRICALLY_BOUNDED", "PROBABILISTICALLY_VERIFIED"):
        raise ValueError(
            f"{source}: derived_epistemic_state inválido para artefato empírico "
            f"(recebido: {epistemic_state!r})"
        )

    return {
        "artifact_hash": artifact_hash,
        "attention_head_count": head_count,
        "derived_epistemic_state": epistemic_state,
        "gate_id": NEURAL_STABILITY_GATE_ID,
        "max_abs_pre_softmax_logit": max_logit,
        "max_attn_vjp_norm": max_attn_vjp,
        "max_clipped_grad_norm": max_clip_gn,
        "max_membrane_vjp_norm": max_mem_vjp,
        "max_raw_grad_norm": max_raw_gn,
        "max_vjp_attn_to_membrane_ratio": max_vjp_ratio,
        "min_attention_entropy": min_entropy,
        "seq_len": seq_len,
        "verified": True,
    }


def get_git_commit(repo_dir: str | Path | None = None) -> str:
    """Resolve current git HEAD commit SHA, degrading gracefully to 'unknown'."""
    return rsi_evidence.get_git_commit(repo_dir)


def utc_timestamp_now() -> str:
    """Return current UTC ISO-8601 timestamp ending in 'Z'."""
    return rsi_evidence.utc_timestamp_now()


def collect_runtime_versions(
    *,
    jax_module: Any = None,
    numpy_module: Any = None,
    extra_packages: Sequence[str] = (),
) -> dict[str, str]:
    """Collect sorted runtime software versions for provenance records."""
    return rsi_evidence.collect_runtime_versions(
        jax_module=jax_module,
        numpy_module=numpy_module,
        extra_packages=extra_packages,
    )


def build_provenance(
    *,
    git_commit: str | None = None,
    timestamp_utc: str | None = None,
    versions: Mapping[str, Any] | None = None,
    jax_module: Any = None,
    numpy_module: Any = None,
    extra_packages: Sequence[str] = (),
    repo_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Build a standardized provenance block with git_commit, timestamp_utc, and versions."""
    resolved_versions = (
        collect_runtime_versions(
            jax_module=jax_module,
            numpy_module=numpy_module,
            extra_packages=extra_packages,
        )
        if versions is None
        else {str(k): str(v) for k, v in sorted(versions.items())}
    )
    return {
        "git_commit": get_git_commit(repo_dir) if git_commit is None else str(git_commit),
        "timestamp_utc": utc_timestamp_now() if timestamp_utc is None else str(timestamp_utc),
        "versions": resolved_versions,
    }


def build_training_hyperparams(
    *,
    seed: int,
    dim: int,
    n_samples: int,
    pert: float,
    steps: int,
    lr: float,
    mode: str,
    optimizer: str,
    clip_norm: float,
    eig_jitter: float,
    train_key_mode: str,
    weight_decay: float,
    max_weight_norm: float,
    warmup_steps: int,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a standardized hyperparameter record for RSI training scripts."""
    record: dict[str, Any] = {
        "seed": int(seed),
        "dim": int(dim),
        "n_samples": int(n_samples),
        "pert": float(pert),
        "steps": int(steps),
        "lr": float(lr),
        "mode": str(mode),
        "optimizer": str(optimizer),
        "clip_norm": float(clip_norm),
        "eig_jitter": float(eig_jitter),
        "train_key_mode": str(train_key_mode),
        "weight_decay": float(weight_decay),
        "max_weight_norm": float(max_weight_norm),
        "warmup_steps": int(warmup_steps),
    }
    if extra:
        record.update(extra)
    return dict(sorted(record.items()))


def build_training_metadata(
    *,
    script_version: str,
    hyperparams: Mapping[str, Any],
    git_commit: str | None = None,
    timestamp_utc: str | None = None,
    versions: Mapping[str, Any] | None = None,
    jax_module: Any = None,
    numpy_module: Any = None,
    repo_dir: str | Path | None = None,
    initial_model_sha256: str | None = None,
    harness_sha256: str | None = None,
    seeds: Sequence[int] | None = None,
    compute_cost: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a validated ``rsi_training_metadata`` provenance envelope."""
    prov = build_provenance(
        git_commit=git_commit,
        timestamp_utc=timestamp_utc,
        versions=versions,
        jax_module=jax_module,
        numpy_module=numpy_module,
        repo_dir=repo_dir,
    )
    payload_fields: dict[str, Any] = {}
    if initial_model_sha256 is not None:
        payload_fields["initial_model_sha256"] = str(initial_model_sha256)
    if harness_sha256 is not None:
        payload_fields["harness_sha256"] = str(harness_sha256)
    if seeds is not None:
        payload_fields["seeds"] = [int(s) for s in seeds]
    elif "seed" in hyperparams:
        payload_fields["seeds"] = [int(hyperparams["seed"])]
    if compute_cost is not None:
        payload_fields["compute_cost"] = {
            "estimated_flops": float(compute_cost["estimated_flops"]),
            "wall_clock_seconds": float(compute_cost["wall_clock_seconds"]),
        }
    return rsi_evidence.build_provenance_envelope(
        artifact_kind="rsi_training_metadata",
        script_version=script_version,
        hyperparams=hyperparams,
        payload_fields=payload_fields or None,
        git_commit=prov["git_commit"],
        timestamp_utc=prov["timestamp_utc"],
        versions=prov["versions"],
    )


def build_interference_hyperparams(
    *,
    steps: int,
    batch_size: int,
    eval_n: int,
    lr: float,
    max_grad_norm: float,
    seq_len: int,
    alpha: float,
    alpha_adjusted: float | None = None,
    n_comparisons: int | None = None,
    bootstrap_resamples: int,
    bootstrap_seed: int,
    family_scope: str = FAMILY_SCOPE_PER_SUITE,
    suite_comparisons: Mapping[str, int] | None = None,
    weight_decay: float = 0.0,
    max_weight_norm: float = 0.0,
    warmup_steps: int = 0,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a standardized hyperparameter record for interference_transformer.py."""
    record: dict[str, Any] = {
        "steps": int(steps),
        "batch_size": int(batch_size),
        "eval_n": int(eval_n),
        "lr": float(lr),
        "max_grad_norm": float(max_grad_norm),
        "seq_len": int(seq_len),
        "alpha": float(alpha),
        "family_scope": str(family_scope),
        "bootstrap_resamples": int(bootstrap_resamples),
        "bootstrap_seed": int(bootstrap_seed),
        "weight_decay": float(weight_decay),
        "max_weight_norm": float(max_weight_norm),
        "warmup_steps": int(warmup_steps),
    }
    if alpha_adjusted is not None:
        record["alpha_adjusted"] = float(alpha_adjusted)
    if n_comparisons is not None:
        record["n_comparisons"] = int(n_comparisons)
    if suite_comparisons is not None:
        record["suite_comparisons"] = {
            str(suite_name): int(count) for suite_name, count in sorted(suite_comparisons.items())
        }
    if extra:
        record.update(extra)
    return dict(sorted(record.items()))


def build_interference_report(
    *,
    status: str,
    suite: str,
    seeds: Sequence[int],
    hyperparams: Mapping[str, Any],
    suites: Mapping[str, Any],
    regimes: Sequence[Mapping[str, Any]],
    non_finite_count: int,
    neural_stability_summary: Mapping[str, Any] | None = None,
    script_version: str = "interference-transformer-v1",
    error: Mapping[str, Any] | None = None,
    git_commit: str | None = None,
    timestamp_utc: str | None = None,
    versions: Mapping[str, Any] | None = None,
    jax_module: Any = None,
    numpy_module: Any = None,
    repo_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Build a validated ``interference_ablation_report`` envelope with embedded provenance."""
    prov = build_provenance(
        git_commit=git_commit,
        timestamp_utc=timestamp_utc,
        versions=versions,
        jax_module=jax_module,
        numpy_module=numpy_module,
        repo_dir=repo_dir,
    )
    payload_fields: dict[str, Any] = {
        "status": str(status),
        "suite": str(suite),
        "seeds": [int(s) for s in seeds],
        "non_finite_count": int(non_finite_count),
        "suites": dict(suites),
        "regimes": list(regimes),
        "provenance": prov,
    }
    if neural_stability_summary is not None:
        payload_fields["neural_stability_summary"] = dict(neural_stability_summary)
    if error is not None:
        payload_fields["error"] = dict(error)
    return rsi_evidence.build_provenance_envelope(
        artifact_kind="interference_ablation_report",
        script_version=script_version,
        hyperparams=hyperparams,
        payload_fields=payload_fields,
        git_commit=prov["git_commit"],
        timestamp_utc=prov["timestamp_utc"],
        versions=prov["versions"],
    )


def write_provenance_json(path: str | Path, envelope: Mapping[str, Any]) -> Path:
    """Validate and write a canonical JSON provenance envelope to disk."""
    return rsi_evidence.write_provenance_envelope(path, envelope)
