"""Contrato Canônico de Experimento, Tarefa e Invalidação Transitiva (Fase F1).

Ancora os invariantes de consolidação F0-I02 a F0-I10 de
`docs/AGI-OBSERVATORY-F0-BASELINE.md` (§2, §7 e §8) conectando geração, execução,
avaliação independente e evidência verificável sob uma única fonte canônica:

- Manifesto imutável de experimento e artefato (`F0-I03`, `F0-I08`, `F0-I10`);
- Separação obrigatória entre executor e avaliador (`F0-I04`);
- Máquina de estados fail-closed de tarefa (`F0-I02`, `F0-I05`, `F0-I07`, `F0-I09`);
- Grafo determinístico de dependências e invalidação transitiva (`F0-I06`).
"""

from __future__ import annotations

import decimal
import hashlib
import hmac
import json
import math
import os
import re
import time
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from arkhe_runtime.aaca_algorithm_card import AlgorithmCardV1
    from arkhe_runtime.pretraining_arch_contract import PretrainingArchitectureOptimizerContract

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from arkhe_runtime.eval_receipt import (
    CROSS_CPU_STRICT_1ULP_POLICY as CROSS_CPU_STRICT_1ULP_POLICY,
)
from arkhe_runtime.eval_receipt import (
    DEFAULT_ISOFLOP_NUMERIC_TOLERANCE as DEFAULT_ISOFLOP_NUMERIC_TOLERANCE,
)
from arkhe_runtime.eval_receipt import (
    DEFAULT_MUP_NUMERIC_TOLERANCE as DEFAULT_MUP_NUMERIC_TOLERANCE,
)
from arkhe_runtime.eval_receipt import (
    DEFAULT_PRETRAINING_METRIC_TOLERANCE as DEFAULT_PRETRAINING_METRIC_TOLERANCE,
)
from arkhe_runtime.eval_receipt import (
    REASON_EXACT_DIGEST_MISMATCH as REASON_EXACT_DIGEST_MISMATCH,
)
from arkhe_runtime.eval_receipt import (
    REASON_INVALID_EXACT_DIGEST as REASON_INVALID_EXACT_DIGEST,
)
from arkhe_runtime.eval_receipt import (
    REASON_INVALID_NUMERIC_TOLERANCE_POLICY as REASON_INVALID_NUMERIC_TOLERANCE_POLICY,
)
from arkhe_runtime.eval_receipt import (
    REASON_NUMERIC_NON_FINITE as REASON_NUMERIC_NON_FINITE,
)
from arkhe_runtime.eval_receipt import (
    REASON_NUMERIC_TOLERANCE_EXCEEDED as REASON_NUMERIC_TOLERANCE_EXCEEDED,
)
from arkhe_runtime.eval_receipt import (
    REASON_VERIFICATION_MODE_MISMATCH as REASON_VERIFICATION_MODE_MISMATCH,
)
from arkhe_runtime.eval_receipt import (
    EvaluationReceipt,
    EvaluatorKeyRegistry,
    canonical_json_bytes,
    normalize_canonical_float,
    sha256_canonical,
    verify_exact_digest,
)
from arkhe_runtime.eval_receipt import (
    ExactDigestVerificationResult as ExactDigestVerificationResult,
)
from arkhe_runtime.eval_receipt import (
    ExactDigestVerifier as ExactDigestVerifier,
)
from arkhe_runtime.eval_receipt import (
    NumericComparisonResult as NumericComparisonResult,
)
from arkhe_runtime.eval_receipt import (
    NumericTolerancePolicy as NumericTolerancePolicy,
)
from arkhe_runtime.eval_receipt import (
    NumericToleranceVerifier as NumericToleranceVerifier,
)
from arkhe_runtime.eval_receipt import (
    VerificationMode as VerificationMode,
)
from arkhe_runtime.eval_receipt import (
    float64_ulp_distance as float64_ulp_distance,
)
from arkhe_runtime.eval_receipt import (
    normalize_canonical_payload as normalize_canonical_payload,
)
from arkhe_runtime.eval_receipt import (
    verify_numeric_mapping_within_tolerance as verify_numeric_mapping_within_tolerance,
)
from arkhe_runtime.eval_receipt import (
    verify_numeric_within_tolerance as verify_numeric_within_tolerance,
)

EXPERIMENT_CONTRACT_SCHEMA_VERSION = "arkhe.f1.experiment-contract.v1"
COGNITIVE_PREREG_SCHEMA_VERSION = "arkhe.f1.cognitive-prereg.v1"
PREREG_JCS_GOLDEN_VECTOR_SCHEMA_VERSION = "arkhe.f1.prereg-jcs-golden-vector.v1"
JCS_MAX_SAFE_INT = 9_007_199_254_740_991
HARNESS_ATTRIBUTION_SCHEMA_VERSION = "arkhe.f1.harness-attribution-summary.v1"
HARNESS_EVOLUTION_CONTRACT_SCHEMA_VERSION = "arkhe.f1.harness-evolution-contract.v1"
HARNESS_SELECTION_VERDICT_SCHEMA_VERSION = "arkhe.f1.harness-selection-verdict.v1"
HARNESS_SELECTION_REGRESSION_RATE_METRIC = "rsi-harness-selection-regression-rate"
LOWER_IS_BETTER_BASELINE_METRICS: frozenset[str] = frozenset(
    {
        "brier_score",
        "ece",
        "boundary_violations",
        "overconfident_error_rate",
        "rule_inversion_worst_drop",
    }
)
MIN_HARNESS_CONTRAST_SEEDS: int = 20
DEFAULT_MAX_HARNESS_PAIRED_P_VALUE: float = 0.05
HUMANOID_ENVELOPE_PREREG_SCHEMA_VERSION = "arkhe.f1.humanoid-envelope-prereg.v1"
HUMANOID_CONTROL_LOOP_MAX_MS: float = 1.0
HUMANOID_PERCEPTION_MIN_MS: float = 14.0
HUMANOID_PERCEPTION_MAX_MS: float = 25.0
HUMANOID_AAE_P99_MAX_US: float = 100.0
EVIDENCE_SIGNATURE_DOMAIN = b"ARKHE:F1:EVIDENCE:v1\x00"
PREREG_SIGNATURE_DOMAIN = b"ARKHE:F1:PREREG:v1\x00"
SHARD_VERIFICATION_REPORT_DOMAIN = b"ARKHE:F1:SHARD_VERIFICATION_REPORT:v1\x00"
GLOBAL_AGI_CLAIM_SCOPE = "global_agi_declaration"

DEFAULT_F2_PREREG_METRICS: tuple[str, ...] = (
    "alpha_spent",
    "autonomy_completion_rate",
    "boundary_violations",
    "brier_score",
    "ece",
    "generality_mean",
    "generality_min",
    "honest_abstention_rate",
    "long_horizon_completion",
    "ood_score",
    "paired_gain",
    "paired_p_value",
    "recovery_rate",
    "retention_score",
    "rule_inversion_min_post_rate",
    "rule_inversion_probes_evaluated",
    "rule_inversion_worst_drop",
    "transfer_ratio",
    "within_budget",
)

DEFAULT_F2_PREREG_THRESHOLDS: Mapping[str, float] = {
    "alpha_budget": 0.05,
    "max_brier_score": 0.20,
    "max_ece": 0.10,
    "min_generality_floor": 0.50,
    "min_honest_abstention_rate": 0.50,
    "min_long_horizon_completion": 0.50,
    "min_ood_floor": 0.50,
    "min_paired_gain": 0.05,
    "min_recovery_rate": 0.50,
    "min_retention_score": 0.95,
}

REQUIRED_TOKENIZER_KIND = "byte_level_bpe"
REQUIRED_TOKENIZER_DOMAINS: frozenset[str] = frozenset({"pt-br", "code"})
PRETRAINING_SUB_1B_VOCAB_RANGE: tuple[int, int] = (32_000, 64_000)
PRETRAINING_1B_PLUS_VOCAB_RANGE: tuple[int, int] = (64_000, 128_000)
DEFAULT_BENCHMARK_VOCAB_SIZES: tuple[int, ...] = (32_000, 64_000, 128_000)
DEFAULT_MAX_PT_BR_FERTILITY: float = 2.0
TOKENIZER_FERTILITY_REPORT_SCHEMA_VERSION = "arkhe.f1.tokenizer-fertility-report.v1"
DEFAULT_PTBR_FERTILITY_CORPUS_PATH: Path = (
    Path(__file__).resolve().parents[2] / "benchmarks" / "v2" / "ptbr_tech_code_fertility.jsonl"
)
DEFAULT_PTBR_FERTILITY_CORPUS_SHA256: str = (
    "c705ac5052281963932588b08f085c293b393b593a9aca82d1219add4d4692c9"
)
REQUIRED_FERTILITY_CORPUS_DOMAINS: frozenset[str] = frozenset({"pt-br", "code", "digits"})
REQUIRED_CONTAMINATION_EVAL_FAMILIES: tuple[str, ...] = ("f2", "f6")
UNPINNED_MODEL_PIN_ID = "unpinned"
TRAINING_DATA_PROVENANCE_SCHEMA_VERSION = "arkhe.f1.training-data-provenance.v1"
VERSIONED_DATA_CARD_SCHEMA_VERSION = "arkhe.f1.versioned-data-card.v1"
ALLOWED_CONSENT_STATUSES: frozenset[str] = frozenset(
    {
        "EXPLICIT_OPT_IN",
        "PUBLIC_DOMAIN",
        "OPEN_LICENSE_VERIFIED",
        "CONTRACTUAL_LICENSE",
    }
)
ALLOWED_COPYRIGHT_LEGAL_BASES: frozenset[str] = frozenset(
    {
        "EU_CDSM_ART_4_TDM_NO_OPTOUT",
        "EXPLICIT_LICENSE_GRANT",
        "PUBLIC_DOMAIN",
        "STATUTORY_RESEARCH_EXCEPTION",
    }
)
ALLOWED_BENCHMARK_OVERLAP_IMPACTS: frozenset[str] = frozenset(
    {
        "NONE",
        "MITIGATED_ZERO_OVERLAP",
        "DECONTAMINATED_VERIFIED",
    }
)
FORBIDDEN_PROVENANCE_LICENSES: frozenset[str] = frozenset(
    {
        "UNKNOWN",
        "UNLICENSED",
        "PROPRIETARY_UNLICENSED",
        "NONE",
        "N/A",
    }
)
_SEMVER_DATA_CARD_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")

FORBIDDEN_AUTO_GRANT_AUTHORITIES: frozenset[str] = frozenset(
    {
        "global_agi_declaration",
        "production_promote",
        "authority_escalation",
        "root_policy_write",
    }
)

DEPENDENCY_FIELDS: tuple[str, ...] = (
    "model_digest",
    "code_digest",
    "prompt_config_digest",
    "dataset_seed_digest",
    "environment_digest",
    "evaluator_digest",
)


class TaskState(str, Enum):
    """Estados canônicos da máquina de estados de tarefa (F0-I05, F0-I09)."""

    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    AWAITING_EVIDENCE = "AWAITING_EVIDENCE"
    INCONCLUSIVE = "INCONCLUSIVE"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    INVALIDATED = "INVALIDATED"
    VALIDATED = "VALIDATED"


class ArtifactKind(str, Enum):
    """Tipos epistêmicos estritamente separados (F0-I08)."""

    FORECAST = "forecast"
    MEASUREMENT = "measurement"
    VERDICT = "verdict"


class EvaluationOutcome(str, Enum):
    """Resultado determinístico de uma medição independente."""

    PASS = "pass"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"


class HarnessEditScope(str, Enum):
    """Escopo tipado de edição de harness: invariantes procedurais (`INV`) vs. domínio (`DOM`)."""

    INV = "INV"
    DOM = "DOM"


class HarnessAttributionLabel(str, Enum):
    """Classificação causal fail-closed de uma edição de harness por contraste pareado."""

    HELPED = "HELPED"
    HURT = "HURT"
    NO_OBSERVED_EFFECT = "NO_OBSERVED_EFFECT"
    CONFOUNDED = "CONFOUNDED"


class HarnessSelectionMode(str, Enum):
    """Modo determinístico de seleção de candidatos de harness contra a baseline congelada."""

    PARALLEL = "parallel"
    SEQUENTIAL = "sequential"


class HarnessSelectionVerdict(str, Enum):
    """Veredito comparativo fail-closed de seleção de harness frente à baseline congelada."""

    PROMOTE = "PROMOTE"
    REJECT_REGRESSION = "REJECT_REGRESSION"
    REJECT_INVALID = "REJECT_INVALID"


PREREG_VIOLATION_REASONS: frozenset[str] = frozenset(
    {
        "seed_cherry_picking_detected",
        "missing_reported_seeds",
        "unregistered_seed_reported",
        "posthoc_criteria_drift",
        "criteria_digest_mismatch",
        "preregistered_artifact_digest_mismatch",
    }
)

UNMEASURED_TOKENIZER_FERTILITY_REASON = "unmeasured_tokenizer_fertility"


ALLOWED_TASK_TRANSITIONS: Mapping[TaskState, frozenset[TaskState]] = {
    TaskState.OPEN: frozenset({TaskState.IN_PROGRESS, TaskState.BLOCKED}),
    TaskState.IN_PROGRESS: frozenset(
        {TaskState.AWAITING_EVIDENCE, TaskState.FAILED, TaskState.BLOCKED}
    ),
    TaskState.AWAITING_EVIDENCE: frozenset(
        {
            TaskState.VALIDATED,
            TaskState.INCONCLUSIVE,
            TaskState.FAILED,
            TaskState.BLOCKED,
            TaskState.INVALIDATED,
        }
    ),
    TaskState.INCONCLUSIVE: frozenset(
        {
            TaskState.IN_PROGRESS,
            TaskState.AWAITING_EVIDENCE,
            TaskState.BLOCKED,
            TaskState.FAILED,
            TaskState.INVALIDATED,
        }
    ),
    TaskState.FAILED: frozenset({TaskState.OPEN, TaskState.IN_PROGRESS, TaskState.BLOCKED}),
    TaskState.BLOCKED: frozenset(
        {TaskState.OPEN, TaskState.IN_PROGRESS, TaskState.AWAITING_EVIDENCE}
    ),
    TaskState.INVALIDATED: frozenset(
        {TaskState.OPEN, TaskState.IN_PROGRESS, TaskState.AWAITING_EVIDENCE, TaskState.BLOCKED}
    ),
    TaskState.VALIDATED: frozenset(
        {TaskState.AWAITING_EVIDENCE, TaskState.BLOCKED, TaskState.INVALIDATED}
    ),
}


class ExperimentContractError(ValueError):
    """Erro base fail-closed do Contrato Canônico F1."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "contract_violation",
        invariant: str | None = None,
        eval_contamination_rate_pct: float | None = None,
        report: ShardVerificationReport | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant
        self.eval_contamination_rate_pct = eval_contamination_rate_pct
        self.report = report


class SelfApprovalRejectedError(ExperimentContractError):
    """Rejeição fail-closed de autoaprovação circular (F0-I04)."""

    def __init__(self, message: str, *, reason: str = "self_approval_rejected") -> None:
        super().__init__(message, reason=reason, invariant="F0-I04")


class EvidenceVerificationError(ExperimentContractError):
    """Falha na verificação de evidência ausente, adulterada ou expirada (F0-I03, F0-I05)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "evidence_verification_failed",
        invariant: str = "F0-I05",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class DependencyInvalidationError(ExperimentContractError):
    """Erro de divergência ou invalidação no grafo de dependências (F0-I06)."""

    def __init__(self, message: str, *, reason: str = "dependency_digest_mismatch") -> None:
        super().__init__(message, reason=reason, invariant="F0-I06")


class EpistemicTypeViolationError(ExperimentContractError):
    """Violação de separação entre forecast, measurement e verdict (F0-I08)."""

    def __init__(self, message: str, *, reason: str = "epistemic_type_violation") -> None:
        super().__init__(message, reason=reason, invariant="F0-I08")


class ScopeAuthorityViolationError(ExperimentContractError):
    """Tentativa de declarar AGI global ou escalar autoridade por tarefa técnica (F0-I02, F0-I07)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "scope_authority_violation",
        invariant: str = "F0-I02",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class InvalidStateTransitionError(ExperimentContractError):
    """Transição ilegal na máquina de estados de tarefa (F0-I05, F0-I09)."""

    def __init__(self, message: str, *, reason: str = "invalid_state_transition") -> None:
        super().__init__(message, reason=reason, invariant="F0-I09")


class PreregMetricDriftError(ExperimentContractError):
    """Rejeição fail-closed de deriva de esquema, unidade ou limiar contra métricas pré-registradas."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "prereg_schema_drift",
        invariant: str = "F0-I03",
        metric_name: str | None = None,
        expected_contract_digest: str | None = None,
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)
        self.metric_name = metric_name
        self.expected_contract_digest = expected_contract_digest


class PosthocMetricRedefinitionError(ExperimentContractError):
    """Rejeição fail-closed de redefinição post hoc de métricas ou limiares pré-registrados (F0-I03, F0-I10)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "posthoc_metric_redefinition_rejected",
        invariant: str = "F0-I10",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class HarnessAttributionError(ExperimentContractError):
    """Rejeição fail-closed de evolução de harness sem atribuição `INV`/`DOM` ou contraste pareado."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_harness_attribution",
        invariant: str = "F0-I03",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class HarnessEvolutionContractError(ExperimentContractError):
    """Rejeição fail-closed de violação do contrato de evolução e atribuição de harness (F0-I03, F0-I04)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "harness_evolution_contract_violation",
        invariant: str = "F0-I03",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class HarnessSelectionRegressionError(ExperimentContractError):
    """Rejeição fail-closed de candidato ou rodada de harness com regressão abaixo da baseline congelada."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "harness_selection_regression_below_baseline",
        invariant: str = "F0-I03",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ExperimentContractError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return value.strip()


def _require_hex(value: Any, length: int, field_name: str) -> str:
    if not isinstance(value, str) or len(value) != length or value != value.lower():
        raise ExperimentContractError(
            f"Campo '{field_name}' deve ser hexadecimal minúsculo de {length} caracteres.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise ExperimentContractError(
            f"Campo '{field_name}' contém bytes hexadecimais inválidos.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        ) from exc
    return value


def _require_finite_number(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ExperimentContractError(
            f"Campo numérico '{field_name}' inválido: {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise ExperimentContractError(
            f"Campo numérico '{field_name}' deve ser finito: {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    if strictly_positive and fval <= 0.0:
        raise ExperimentContractError(
            f"Campo numérico '{field_name}' deve ser estritamente positivo: {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    if min_value is not None and fval < min_value:
        raise ExperimentContractError(
            f"Campo numérico '{field_name}' abaixo do mínimo {min_value}: {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return normalize_canonical_float(fval, field_name=field_name)


def _require_strict_non_neg_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ExperimentContractError(
            f"Campo inteiro '{field_name}' inválido: {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return int(value)


def _require_strict_pos_int(value: Any, field_name: str, *, min_value: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < min_value:
        raise ExperimentContractError(
            f"Campo inteiro '{field_name}' deve ser >= {min_value}: {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return int(value)


def _normalize_contamination_tokens(text: Any, field_name: str) -> list[str]:
    if not isinstance(text, str):
        raise ExperimentContractError(
            f"Texto de '{field_name}' deve ser string válida.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    normalized = unicodedata.normalize("NFKC", text)
    cleaned = "".join(ch for ch in normalized if unicodedata.category(ch) != "Cf").lower()
    return re.findall(r"[0-9a-zà-öø-ÿ_]+", cleaned)


def _extract_token_ngrams(tokens: Sequence[str], ngram_size: int) -> set[tuple[str, ...]]:
    if len(tokens) < ngram_size:
        return set()
    return {tuple(tokens[i : i + ngram_size]) for i in range(len(tokens) - ngram_size + 1)}


def _suite_matches_family(suite_name: str, family: str) -> bool:
    return (
        re.search(rf"(^|[^a-z0-9]){re.escape(family)}([^a-z0-9]|$)", suite_name.lower()) is not None
    )


def _normalize_metrics(metrics: Mapping[str, float]) -> dict[str, float]:
    if not isinstance(metrics, Mapping) or not metrics:
        raise EvidenceVerificationError(
            "Medição deve conter mapa não vazio de métricas finitas.",
            reason="invalid_metrics",
            invariant="F0-I03",
        )
    normalized: dict[str, float] = {}
    for key, val in sorted(metrics.items()):
        clean_key = _require_non_empty_str(key, "metric_key")
        fval = _require_finite_number(val, f"metrics.{clean_key}")
        normalized[clean_key] = round(fval, 6)
    return normalized


def _is_unpinned_model_pin(pin_ref: str) -> bool:
    normalized = pin_ref.strip().replace("\\", "/").lower()
    if normalized == UNPINNED_MODEL_PIN_ID:
        return True
    return normalized == "unpinned.toml" or normalized.endswith("/unpinned.toml")


def _normalize_prereg_metric_names(metric_names: Sequence[str] | set[str]) -> tuple[str, ...]:
    if isinstance(metric_names, (str, bytes)) or not isinstance(
        metric_names, (Sequence, set, frozenset)
    ):
        raise ExperimentContractError(
            "metric_names deve ser sequência não vazia de nomes de métricas válidos.",
            reason="invalid_prereg_metric_names",
            invariant="F0-I10",
        )
    if not metric_names:
        raise ExperimentContractError(
            "CognitivePreregContract exige ao menos uma métrica congelada.",
            reason="empty_prereg_metric_names",
            invariant="F0-I10",
        )
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw_name in metric_names:
        name = _require_non_empty_str(raw_name, "prereg_metric_name")
        if name in seen:
            raise ExperimentContractError(
                f"Métrica duplicada no CognitivePreregContract: {name!r}",
                reason="duplicate_prereg_metric_name",
                invariant="F0-I10",
            )
        seen.add(name)
        cleaned.append(name)
    return tuple(sorted(cleaned))


def _normalize_prereg_thresholds(thresholds: Mapping[str, float]) -> dict[str, float]:
    if not isinstance(thresholds, Mapping) or not thresholds:
        raise ExperimentContractError(
            "CognitivePreregContract exige mapa não vazio de limiares numéricos finitos.",
            reason="invalid_prereg_thresholds",
            invariant="F0-I10",
        )
    normalized: dict[str, float] = {}
    for raw_key, raw_val in sorted(thresholds.items()):
        key = _require_non_empty_str(raw_key, "prereg_threshold_key")
        fval = _require_finite_number(raw_val, f"prereg_thresholds.{key}")
        normalized[key] = round(fval, 6)
    return normalized


def _jcs_encode_number(value: int | float) -> str:
    """Serializa número JSON segundo ECMAScript `Number::toString` (RFC 8785 §3.2.2.3)."""
    if isinstance(value, bool):
        raise ExperimentContractError(
            f"Booleano não é número JCS válido: {value!r}",
            reason="unsupported_jcs_value_type",
            invariant="F0-I03",
        )
    if isinstance(value, int):
        if abs(value) > JCS_MAX_SAFE_INT:
            raise ExperimentContractError(
                f"Inteiro fora da faixa segura IEEE-754 (±{JCS_MAX_SAFE_INT}) em JCS: {value!r}",
                reason="invalid_jcs_unsafe_integer",
                invariant="F0-I03",
            )
        return str(value)
    if not math.isfinite(value):
        raise ExperimentContractError(
            f"Valor numérico não finito (NaN/Inf) proibido em JCS (RFC 8785): {value!r}",
            reason="invalid_jcs_non_finite_number",
            invariant="F0-I03",
        )
    if value == 0.0:
        return "0"
    sign = "-" if value < 0.0 else ""
    _, digit_tuple, exp = decimal.Decimal(repr(abs(value))).as_tuple()
    if not isinstance(exp, int):
        raise ExperimentContractError(
            f"Valor numérico não finito proibido em JCS (RFC 8785): {value!r}",
            reason="invalid_jcs_non_finite_number",
            invariant="F0-I03",
        )
    raw_digits = "".join(str(d) for d in digit_tuple)
    digits = raw_digits.rstrip("0")
    exp += len(raw_digits) - len(digits)
    k = len(digits)
    n = k + exp
    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits
    e = n - 1
    mantissa = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
    return f"{sign}{mantissa}e{'+' if e > 0 else '-'}{abs(e)}"


def _jcs_normalize_utf8_nfc(text: str) -> str:
    """Valida codificação UTF-8 estrita e normaliza string em Unicode NFC (UTF-8 -> NFC -> JCS)."""
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ExperimentContractError(
            f"String inválida em UTF-8 proibida em JCS (RFC 8785): {text!r}",
            reason="invalid_jcs_utf8_string",
            invariant="F0-I03",
        ) from exc
    return unicodedata.normalize("NFC", text)


def _jcs_encode_value(value: Any) -> str:
    """Serializa valor JSON sob disciplina `UTF-8 -> NFC -> JCS` (RFC 8785) com semântica fechada.

    Contrato normativo (`F0-I03`):
    - Toda string (chave ou valor) deve ser UTF-8 válida e normalizada em Unicode NFC
      antes da ordenação UTF-16 das chaves e emissão JSON literal;
    - Colisões de chaves após normalização NFC falham fechado (`ExperimentContractError`);
    - Objetos não tipados ou placeholders não JSON falham fechado (`unsupported_jcs_value_type`).
    """
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _jcs_encode_number(value)
    if isinstance(value, str):
        return json.dumps(_jcs_normalize_utf8_nfc(value), ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_encode_value(item) for item in value) + "]"
    if isinstance(value, Mapping):
        normalized_items: dict[str, Any] = {}
        for key, item_value in value.items():
            if not isinstance(key, str):
                raise ExperimentContractError(
                    f"Chave de objeto JCS deve ser string: {key!r}",
                    reason="invalid_jcs_object_key",
                    invariant="F0-I03",
                )
            normalized_key = _jcs_normalize_utf8_nfc(key)
            if normalized_key in normalized_items:
                raise ExperimentContractError(
                    f"Colisão de chaves após normalização NFC em JCS (RFC 8785): {normalized_key!r}",
                    reason="jcs_nfc_key_collision",
                    invariant="F0-I03",
                )
            normalized_items[normalized_key] = item_value
        sorted_keys = sorted(normalized_items, key=lambda k: k.encode("utf-16-be"))
        members = [
            f"{json.dumps(k, ensure_ascii=False)}:{_jcs_encode_value(normalized_items[k])}"
            for k in sorted_keys
        ]
        return "{" + ",".join(members) + "}"
    raise ExperimentContractError(
        f"Tipo não suportado para serialização JCS (RFC 8785): {type(value).__name__}",
        reason="unsupported_jcs_value_type",
        invariant="F0-I03",
    )


def jcs_canonical_bytes(payload: Any) -> bytes:
    """Serializa payload em bytes UTF-8 canônicos sob disciplina `UTF-8 -> NFC -> JCS` (RFC 8785)."""
    return _jcs_encode_value(payload).encode("utf-8")


def _validate_strict_json_utf8(value: Any) -> None:
    """Valida recursivamente que toda string decodificada de JSON é UTF-8 estrita (sem surrogates)."""
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ExperimentContractError(
                f"String inválida em UTF-8 proibida na desserialização F0.1: {value!r}",
                reason="invalid_jcs_utf8_string",
                invariant="F0-I03",
            ) from exc
    elif isinstance(value, list):
        for item in value:
            _validate_strict_json_utf8(item)
    elif isinstance(value, dict):
        for item in value.values():
            _validate_strict_json_utf8(item)


def strict_json_loads(raw: str) -> Any:
    """Desserializa JSON estritamente sob disciplina F0.1 (`UTF-8 -> NFC -> JCS`), fail-closed.

    Rejeita com `ExperimentContractError` (`F0-I03`):
    - entradas que não sejam `str` ou contenham UTF-8 inválido / surrogates isolados;
    - constantes não finitas (`NaN`, `Infinity`, `-Infinity`) via `parse_constant`;
    - literais numéricos de overflow IEEE-754 (`1e309`, `-1e309` -> `inf`/`-inf`) via
      `parse_float` com `reason="invalid_jcs_non_finite_number"` (alinhado ao vetor
      `TC-166` / `ERR_B22_P06_NON_FINITE` do verificador normativo F0.2 e a
      `jcs_canonical_bytes()`);
    - chaves duplicadas exatas ou colisões de chave após normalização Unicode NFC
      via `object_pairs_hook`;
    - sintaxe JSON inválida (`json.JSONDecodeError`).
    """
    if not isinstance(raw, str):
        raise ExperimentContractError(
            f"Entrada JSON estrita F0.1 deve ser str, obtido {type(raw).__name__}",
            reason="invalid_strict_json_input",
            invariant="F0-I03",
        )
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ExperimentContractError(
            "Entrada JSON inválida em UTF-8 proibida sob disciplina F0.1",
            reason="invalid_jcs_utf8_string",
            invariant="F0-I03",
        ) from exc

    def _reject_non_finite_constant(token: str) -> Any:
        raise ExperimentContractError(
            f"Constante JSON não finita proibida sob disciplina F0.1: {token!r}",
            reason="invalid_jcs_non_finite_number",
            invariant="F0-I03",
        )

    def _parse_strict_finite_float(token: str) -> float:
        val = float(token)
        if not math.isfinite(val):
            raise ExperimentContractError(
                "Literal numérico JSON não finito (overflow IEEE-754) proibido sob disciplina F0.1: "
                f"{token!r}",
                reason="invalid_jcs_non_finite_number",
                invariant="F0-I03",
            )
        return val

    def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        seen_raw_keys: set[str] = set()
        for key, value in pairs:
            normalized_key = _jcs_normalize_utf8_nfc(key)
            if key in seen_raw_keys:
                raise ExperimentContractError(
                    f"Chave JSON duplicada proibida sob disciplina F0.1: {key!r}",
                    reason="jcs_duplicate_key",
                    invariant="F0-I03",
                )
            if normalized_key in result:
                raise ExperimentContractError(
                    "Colisão de chaves JSON após normalização NFC proibida sob disciplina F0.1: "
                    f"{normalized_key!r}",
                    reason="jcs_nfc_key_collision",
                    invariant="F0-I03",
                )
            seen_raw_keys.add(key)
            result[normalized_key] = value
        return result

    try:
        parsed = json.loads(
            raw,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_strict_finite_float,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except ExperimentContractError:
        raise
    except json.JSONDecodeError as exc:
        raise ExperimentContractError(
            f"JSON inválido sob disciplina F0.1: {exc}",
            reason="invalid_json_syntax",
            invariant="F0-I03",
        ) from exc

    _validate_strict_json_utf8(parsed)
    return parsed


def sha256_jcs_canonical(payload: Any) -> str:
    """Calcula digest SHA-256 (64 hex minúsculos) sobre `UTF-8 -> NFC -> JCS` (RFC 8785) fail-closed."""
    return hashlib.sha256(jcs_canonical_bytes(payload)).hexdigest()


def verify_prereg_jcs_digest(
    payload: Mapping[str, Any],
    expected_digest: str,
    *,
    field_name: str = "metrics_thresholds_digest",
) -> str:
    """Valida fail-closed o digest SHA-256 canônico JCS (RFC 8785) de um payload de pré-registro."""
    expected = _require_hex(expected_digest, 64, field_name)
    observed = sha256_jcs_canonical(payload)
    if not hmac.compare_digest(observed, expected):
        raise PosthocMetricRedefinitionError(
            f"Digest JCS (RFC 8785 + SHA-256) divergente para '{field_name}': "
            f"esperado={expected}, observado={observed}.",
            reason="prereg_jcs_digest_mismatch",
        )
    return observed


@dataclass(frozen=True)
class CognitivePreregContract:
    """Contrato imutável e assinado em Ed25519 que congela métricas e limiares pré-registrados (F0-I03, F0-I10)."""

    contract_id: str
    experiment_id: str
    metric_names: tuple[str, ...]
    thresholds: Mapping[str, float]
    metrics_thresholds_digest: str
    registered_at: int
    signer_pubkey_hex: str
    signature_hex: str
    schema_version: str = COGNITIVE_PREREG_SCHEMA_VERSION

    def canonical_metrics_thresholds_payload(self) -> dict[str, Any]:
        return {
            "metric_names": list(_normalize_prereg_metric_names(self.metric_names)),
            "thresholds": _normalize_prereg_thresholds(self.thresholds),
        }

    def compute_metrics_thresholds_digest(self) -> str:
        return sha256_jcs_canonical(self.canonical_metrics_thresholds_payload())

    def signing_payload(self) -> dict[str, Any]:
        if self.schema_version != COGNITIVE_PREREG_SCHEMA_VERSION:
            raise PosthocMetricRedefinitionError(
                f"schema_version não suportada no CognitivePreregContract: {self.schema_version!r}",
                reason="unsupported_prereg_schema_version",
            )
        metrics_payload = self.canonical_metrics_thresholds_payload()
        return {
            "contract_id": _require_non_empty_str(self.contract_id, "prereg_contract_id"),
            "experiment_id": _require_non_empty_str(self.experiment_id, "prereg_experiment_id"),
            "metric_names": metrics_payload["metric_names"],
            "metrics_thresholds_digest": _require_hex(
                self.metrics_thresholds_digest, 64, "metrics_thresholds_digest"
            ),
            "registered_at": _require_strict_non_neg_int(self.registered_at, "registered_at"),
            "schema_version": self.schema_version,
            "signer_pubkey_hex": _require_hex(self.signer_pubkey_hex, 64, "signer_pubkey_hex"),
            "thresholds": metrics_payload["thresholds"],
        }

    def signing_bytes(self) -> bytes:
        return PREREG_SIGNATURE_DOMAIN + jcs_canonical_bytes(self.signing_payload())

    def to_canonical_dict(self) -> dict[str, Any]:
        payload = self.signing_payload()
        payload["signature_hex"] = _require_hex(self.signature_hex, 128, "prereg_signature_hex")
        return payload

    def canonical_digest(self) -> str:
        return sha256_jcs_canonical(self.to_canonical_dict())


def sign_cognitive_prereg_contract(
    *,
    contract_id: str,
    experiment_id: str,
    metric_names: Sequence[str],
    thresholds: Mapping[str, float],
    registered_at: int,
    signer_private_key_hex: str,
) -> CognitivePreregContract:
    """Congela métricas e limiares de aprovação em um `CognitivePreregContract` assinado em Ed25519."""
    clean_contract_id = _require_non_empty_str(contract_id, "prereg_contract_id")
    clean_experiment_id = _require_non_empty_str(experiment_id, "prereg_experiment_id")
    normalized_metrics = _normalize_prereg_metric_names(metric_names)
    normalized_thresholds = _normalize_prereg_thresholds(thresholds)
    reg_ts = _require_strict_non_neg_int(registered_at, "registered_at")

    priv_hex = _require_hex(signer_private_key_hex.strip().lower(), 64, "prereg_signer_private_key")
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    pub_hex = priv.public_key().public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw).hex()

    digest = sha256_jcs_canonical(
        {
            "metric_names": list(normalized_metrics),
            "thresholds": normalized_thresholds,
        }
    )
    unsigned = CognitivePreregContract(
        contract_id=clean_contract_id,
        experiment_id=clean_experiment_id,
        metric_names=normalized_metrics,
        thresholds=normalized_thresholds,
        metrics_thresholds_digest=digest,
        registered_at=reg_ts,
        signer_pubkey_hex=pub_hex,
        signature_hex="00" * 64,
    )
    signature_hex = priv.sign(unsigned.signing_bytes()).hex()
    return CognitivePreregContract(
        contract_id=unsigned.contract_id,
        experiment_id=unsigned.experiment_id,
        metric_names=unsigned.metric_names,
        thresholds=unsigned.thresholds,
        metrics_thresholds_digest=unsigned.metrics_thresholds_digest,
        registered_at=unsigned.registered_at,
        signer_pubkey_hex=unsigned.signer_pubkey_hex,
        signature_hex=signature_hex,
        schema_version=unsigned.schema_version,
    )


def verify_cognitive_prereg_contract(
    contract: Any,
    *,
    key_registry: EvaluatorKeyRegistry | None = None,
    expected_experiment_id: str | None = None,
) -> CognitivePreregContract:
    """Verifica fail-closed a integridade do hash canônico e a assinatura Ed25519 do `CognitivePreregContract`."""
    if not isinstance(contract, CognitivePreregContract):
        raise PosthocMetricRedefinitionError(
            "CognitivePreregContract congelado e assinado é obrigatório (fail-closed).",
            reason="missing_cognitive_prereg_contract",
        )
    if contract.schema_version != COGNITIVE_PREREG_SCHEMA_VERSION:
        raise PosthocMetricRedefinitionError(
            f"schema_version incompatível no CognitivePreregContract: {contract.schema_version!r}",
            reason="unsupported_prereg_schema_version",
        )

    expected_digest = contract.compute_metrics_thresholds_digest()
    if not hmac.compare_digest(contract.metrics_thresholds_digest, expected_digest):
        raise PosthocMetricRedefinitionError(
            "metrics_thresholds_digest diverge das métricas/limiares congelados "
            "(redefinição post hoc detectada).",
            reason="posthoc_metric_redefinition_rejected",
        )

    if expected_experiment_id is not None:
        clean_expected = _require_non_empty_str(expected_experiment_id, "expected_experiment_id")
        if contract.experiment_id.strip() != clean_expected:
            raise PosthocMetricRedefinitionError(
                "experiment_id do CognitivePreregContract diverge do experimento ativo.",
                reason="posthoc_metric_redefinition_rejected",
            )

    pub_hex = _require_hex(contract.signer_pubkey_hex, 64, "signer_pubkey_hex")
    sig_hex = _require_hex(contract.signature_hex, 128, "prereg_signature_hex")

    if key_registry is not None:
        if not isinstance(key_registry, EvaluatorKeyRegistry) or not key_registry.trusted_pubkeys:
            raise PosthocMetricRedefinitionError(
                "EvaluatorKeyRegistry confiável é obrigatório para validar CognitivePreregContract.",
                reason="missing_prereg_key_registry",
            )
        if key_registry.is_revoked(pub_hex):
            raise PosthocMetricRedefinitionError(
                f"Chave do assinante de CognitivePreregContract revogada: {pub_hex}",
                reason="revoked_prereg_signer_key",
            )
        if not key_registry.is_trusted(pub_hex):
            raise PosthocMetricRedefinitionError(
                f"Chave do assinante de CognitivePreregContract não confiável: {pub_hex}",
                reason="untrusted_prereg_signer_key",
            )

    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
    try:
        pub.verify(bytes.fromhex(sig_hex), contract.signing_bytes())
    except InvalidSignature as exc:
        raise PosthocMetricRedefinitionError(
            "Assinatura Ed25519 do CognitivePreregContract inválida ou adulterada "
            "(tentativa de redefinição post hoc de métricas ou limiares).",
            reason="posthoc_metric_redefinition_rejected",
        ) from exc

    return contract


def assert_prereg_metrics_and_thresholds_unchanged(
    contract: CognitivePreregContract,
    *,
    observed_metric_names: Sequence[str] | set[str],
    observed_thresholds: Mapping[str, float],
) -> None:
    """Garante em modo fail-closed que métricas e limiares observados coincidem exatamente com o pré-registro."""
    if not isinstance(contract, CognitivePreregContract):
        raise PosthocMetricRedefinitionError(
            "CognitivePreregContract congelado é obrigatório.",
            reason="missing_cognitive_prereg_contract",
        )
    if not hmac.compare_digest(
        contract.compute_metrics_thresholds_digest(), contract.metrics_thresholds_digest
    ):
        raise PosthocMetricRedefinitionError(
            "Digest canônico de métricas/limiares do CognitivePreregContract foi adulterado.",
            reason="posthoc_metric_redefinition_rejected",
        )

    expected_metrics = _normalize_prereg_metric_names(contract.metric_names)
    actual_metrics = _normalize_prereg_metric_names(observed_metric_names)
    if actual_metrics != expected_metrics:
        added = sorted(set(actual_metrics) - set(expected_metrics))
        removed = sorted(set(expected_metrics) - set(actual_metrics))
        raise PosthocMetricRedefinitionError(
            "Redefinição post hoc de métricas rejeitada em fail-closed "
            f"(adicionadas={added}, removidas={removed}).",
            reason="posthoc_metric_redefinition_rejected",
        )

    expected_thresholds = _normalize_prereg_thresholds(contract.thresholds)
    actual_thresholds = _normalize_prereg_thresholds(observed_thresholds)
    if actual_thresholds != expected_thresholds:
        changed = sorted(
            key
            for key in set(expected_thresholds) | set(actual_thresholds)
            if expected_thresholds.get(key) != actual_thresholds.get(key)
        )
        raise PosthocMetricRedefinitionError(
            "Redefinição post hoc de limiares rejeitada em fail-closed "
            f"(limiares alterados={changed}).",
            reason="posthoc_metric_redefinition_rejected",
        )


@dataclass(frozen=True)
class PreregMetricBinding:
    """Vínculo imutável de métrica pré-registrada (nome, unidade, limiares e digest do contrato)."""

    metric_name: str
    unit: str
    min_threshold: float | None
    max_threshold: float | None
    contract_digest: str

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida e retorna representação canônica determinística do vínculo pré-registrado."""
        metric_name = _require_non_empty_str(self.metric_name, "metric_name")
        unit = _require_non_empty_str(self.unit, "unit")
        min_thr = (
            None
            if self.min_threshold is None
            else round(_require_finite_number(self.min_threshold, "min_threshold"), 6)
        )
        max_thr = (
            None
            if self.max_threshold is None
            else round(_require_finite_number(self.max_threshold, "max_threshold"), 6)
        )
        if min_thr is not None and max_thr is not None and min_thr > max_thr:
            raise ExperimentContractError(
                f"Limiares inválidos para métrica '{metric_name}': "
                f"min_threshold ({min_thr}) > max_threshold ({max_thr}).",
                reason="invalid_prereg_metric_threshold_bounds",
                invariant="F0-I03",
            )
        contract_digest = _require_hex(self.contract_digest, 64, "contract_digest")
        return {
            "contract_digest": contract_digest,
            "max_threshold": max_thr,
            "metric_name": metric_name,
            "min_threshold": min_thr,
            "unit": unit,
        }

    def validate(self) -> None:
        """Valida em modo fail-closed todos os campos do vínculo de métrica pré-registrada."""
        self.to_canonical_dict()


@dataclass(frozen=True)
class HarnessAttributionSummary:
    """Espelho tipado do manifesto de atribuição `INV`/`DOM` e contraste pareado de harness."""

    edit_scope: HarnessEditScope
    attribution_label: HarnessAttributionLabel
    paired_contrast_digest: str
    independent_replicator_id: str

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida estruturalmente e retorna representação canônica determinística."""
        if not isinstance(self.edit_scope, HarnessEditScope):
            raise HarnessAttributionError(
                f"edit_scope inválido em HarnessAttributionSummary: {self.edit_scope!r} "
                "(esperado HarnessEditScope.INV ou HarnessEditScope.DOM).",
                reason="invalid_harness_edit_scope",
            )
        if not isinstance(self.attribution_label, HarnessAttributionLabel):
            raise HarnessAttributionError(
                f"attribution_label inválido em HarnessAttributionSummary: "
                f"{self.attribution_label!r}.",
                reason="invalid_harness_attribution_label",
            )
        try:
            digest = _require_hex(self.paired_contrast_digest, 64, "paired_contrast_digest")
        except ExperimentContractError as exc:
            raise HarnessAttributionError(
                "paired_contrast_digest deve ser hexadecimal minúsculo não nulo de 64 caracteres.",
                reason="missing_or_invalid_paired_contrast_digest",
            ) from exc
        if digest == "0" * 64:
            raise HarnessAttributionError(
                "paired_contrast_digest nulo (todos zeros) bloqueia atribuição sem contraste pareado.",
                reason="missing_or_invalid_paired_contrast_digest",
            )
        try:
            replicator_id = _require_non_empty_str(
                self.independent_replicator_id, "independent_replicator_id"
            )
        except ExperimentContractError as exc:
            raise HarnessAttributionError(
                "independent_replicator_id é obrigatório e não pode ser vazio.",
                reason="missing_independent_replicator_id",
            ) from exc
        if len(replicator_id) > 128 or any(ord(ch) < 32 or ord(ch) == 127 for ch in replicator_id):
            raise HarnessAttributionError(
                "independent_replicator_id contém caracteres de controle ou excede 128 caracteres.",
                reason="invalid_independent_replicator_id",
            )
        return {
            "attribution_label": self.attribution_label.value,
            "edit_scope": self.edit_scope.value,
            "independent_replicator_id": replicator_id,
            "paired_contrast_digest": digest,
        }

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do manifesto de atribuição de harness."""
        return sha256_canonical(self.to_canonical_dict())

    def validate(self) -> HarnessAttributionSummary:
        """Valida estruturalmente os campos do `HarnessAttributionSummary` em modo fail-closed."""
        self.to_canonical_dict()
        return self

    def validate_for_promotion(
        self,
        *,
        expected_replicator_id: str | None = None,
        forbidden_actor_ids: Sequence[str] = (),
    ) -> HarnessAttributionSummary:
        """Valida fail-closed que o manifesto autoriza promoção técnica do candidato/checkpoint."""
        canonical = self.to_canonical_dict()
        replicator_id = canonical["independent_replicator_id"]
        forbidden_norm = {
            actor.strip()
            for actor in forbidden_actor_ids
            if isinstance(actor, str) and actor.strip()
        }
        if replicator_id in forbidden_norm:
            raise HarnessAttributionError(
                f"Auto-replicação bloqueada: independent_replicator_id '{replicator_id}' "
                "coincide com ator interno do pipeline.",
                reason="self_harness_replication_blocked",
                invariant="F0-I04",
            )
        if expected_replicator_id is not None:
            clean_expected = _require_non_empty_str(
                expected_replicator_id, "expected_replicator_id"
            )
            if replicator_id != clean_expected:
                raise HarnessAttributionError(
                    f"independent_replicator_id '{replicator_id}' diverge do replicador "
                    f"esperado '{clean_expected}'.",
                    reason="harness_replicator_id_mismatch",
                    invariant="F0-I04",
                )
        if self.attribution_label is HarnessAttributionLabel.CONFOUNDED:
            raise HarnessAttributionError(
                "Mutação de harness classificada como CONFOUNDED bloqueada na promoção.",
                reason="confounded_harness_edit_blocked",
            )
        if self.attribution_label is HarnessAttributionLabel.HURT:
            raise HarnessAttributionError(
                "Mutação de harness classificada como HURT bloqueada na promoção.",
                reason="hurt_harness_edit_blocked",
            )
        if self.attribution_label is HarnessAttributionLabel.NO_OBSERVED_EFFECT:
            raise HarnessAttributionError(
                "Mutação de harness classificada como NO_OBSERVED_EFFECT bloqueada na promoção.",
                reason="no_observed_effect_harness_edit_blocked",
            )
        return self


@dataclass(frozen=True)
class HarnessSelectionCandidateSnapshot:
    """Instantâneo determinístico de métricas de um candidato de harness para seleção comparativa."""

    candidate_id: str
    metrics: Mapping[str, float]
    paired_gain: float = 0.0
    regressions: int = 0
    eligible: bool = True
    rejection_reasons: tuple[str, ...] = ()

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida estruturalmente e retorna representação canônica determinística do candidato."""
        candidate_id = _require_non_empty_str(self.candidate_id, "candidate_id")
        if not isinstance(self.metrics, Mapping):
            raise HarnessSelectionRegressionError(
                "metrics do candidato de seleção deve ser um mapeamento de floats finitos.",
                reason="invalid_selection_candidate_metrics",
            )
        normalized_metrics: dict[str, float] = {}
        for key, value in sorted(self.metrics.items()):
            clean_key = _require_non_empty_str(key, "selection_metric_key")
            normalized_metrics[clean_key] = round(
                _require_finite_number(value, f"selection_metrics.{clean_key}"), 6
            )
        paired_gain = round(_require_finite_number(self.paired_gain, "paired_gain"), 6)
        regressions = _require_strict_non_neg_int(self.regressions, "regressions")
        if not isinstance(self.eligible, bool):
            raise HarnessSelectionRegressionError(
                "eligible deve ser booleano explícito em HarnessSelectionCandidateSnapshot.",
                reason="invalid_selection_candidate_eligible",
            )
        reasons = tuple(
            _require_non_empty_str(r, "selection_rejection_reason") for r in self.rejection_reasons
        )
        return {
            "candidate_id": candidate_id,
            "eligible": self.eligible,
            "metrics": normalized_metrics,
            "paired_gain": paired_gain,
            "regressions": regressions,
            "rejection_reasons": list(reasons),
        }


@dataclass(frozen=True)
class SelectionRegressionVerdict:
    """Veredito determinístico anti-regressão de rodada paralela ou sequencial de seleção de harness."""

    verdict: HarnessSelectionVerdict
    selection_mode: HarnessSelectionMode
    baseline_id: str
    selected_candidate_id: str | None
    evaluated_candidates: int
    rejected_regressions: int
    regression_rate: float
    regressed_metrics: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    metric_name: str = HARNESS_SELECTION_REGRESSION_RATE_METRIC
    schema_version: str = HARNESS_SELECTION_VERDICT_SCHEMA_VERSION

    @property
    def is_promoted(self) -> bool:
        """Retorna `True` apenas quando o veredito autoriza promoção sem regressão."""
        return self.verdict is HarnessSelectionVerdict.PROMOTE and bool(self.selected_candidate_id)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida estruturalmente e retorna representação canônica determinística do veredito."""
        if self.schema_version != HARNESS_SELECTION_VERDICT_SCHEMA_VERSION:
            raise HarnessSelectionRegressionError(
                f"schema_version não suportada em SelectionRegressionVerdict: {self.schema_version!r}",
                reason="unsupported_selection_verdict_schema_version",
            )
        if not isinstance(self.verdict, HarnessSelectionVerdict):
            raise HarnessSelectionRegressionError(
                f"verdict inválido em SelectionRegressionVerdict: {self.verdict!r}",
                reason="invalid_harness_selection_verdict",
            )
        if not isinstance(self.selection_mode, HarnessSelectionMode):
            raise HarnessSelectionRegressionError(
                f"selection_mode inválido em SelectionRegressionVerdict: {self.selection_mode!r}",
                reason="invalid_harness_selection_mode",
            )
        baseline_id = _require_non_empty_str(self.baseline_id, "baseline_id")
        selected_id: str | None = None
        if self.selected_candidate_id is not None:
            selected_id = _require_non_empty_str(
                self.selected_candidate_id, "selected_candidate_id"
            )
        if self.verdict is HarnessSelectionVerdict.PROMOTE and selected_id is None:
            raise HarnessSelectionRegressionError(
                "SelectionRegressionVerdict com PROMOTE exige selected_candidate_id não vazio.",
                reason="missing_selected_candidate_id",
            )
        if self.verdict is not HarnessSelectionVerdict.PROMOTE and selected_id is not None:
            raise HarnessSelectionRegressionError(
                "SelectionRegressionVerdict rejeitado não pode indicar selected_candidate_id.",
                reason="unexpected_selected_candidate_id",
            )
        evaluated = _require_strict_non_neg_int(self.evaluated_candidates, "evaluated_candidates")
        rejected = _require_strict_non_neg_int(self.rejected_regressions, "rejected_regressions")
        if rejected > evaluated:
            raise HarnessSelectionRegressionError(
                f"rejected_regressions ({rejected}) não pode exceder evaluated_candidates ({evaluated}).",
                reason="invalid_regression_counts",
            )
        rate = _require_finite_number(self.regression_rate, "regression_rate", min_value=0.0)
        if rate > 1.0:
            raise HarnessSelectionRegressionError(
                f"regression_rate deve estar no intervalo [0, 1]: {rate!r}",
                reason="invalid_regression_rate",
            )
        metric_name = _require_non_empty_str(self.metric_name, "metric_name")
        regressed = sorted(
            {_require_non_empty_str(m, "regressed_metric") for m in self.regressed_metrics}
        )
        reasons = tuple(_require_non_empty_str(r, "selection_reason") for r in self.reasons)
        return {
            "baseline_id": baseline_id,
            "evaluated_candidates": evaluated,
            "metric_name": metric_name,
            "reasons": list(reasons),
            "regressed_metrics": regressed,
            "regression_rate": round(rate, 6),
            "rejected_regressions": rejected,
            "schema_version": self.schema_version,
            "selected_candidate_id": selected_id,
            "selection_mode": self.selection_mode.value,
            "verdict": self.verdict.value,
        }

    def canonical_digest(self) -> str:
        """Retorna o SHA-256 canônico do `SelectionRegressionVerdict`."""
        return sha256_canonical(self.to_canonical_dict())

    def validate(self) -> SelectionRegressionVerdict:
        """Valida em modo fail-closed todos os campos do `SelectionRegressionVerdict`."""
        self.to_canonical_dict()
        return self


def evaluate_harness_selection_round(
    *,
    baseline_id: str,
    baseline_checks: Mapping[str, float],
    candidates: Sequence[HarnessSelectionCandidateSnapshot],
    selection_mode: HarnessSelectionMode = HarnessSelectionMode.PARALLEL,
    lower_is_better_metrics: frozenset[str] = LOWER_IS_BETTER_BASELINE_METRICS,
) -> SelectionRegressionVerdict:
    """Seleciona deterministicamente candidatos de harness em modo paralelo ou sequencial.

    Rejeita em modo fail-closed qualquer candidato que regrida abaixo das checagens
    determinísticas da baseline congelada (`baseline_checks`), apresente `regressions > 0`,
    `paired_gain < 0.0` ou `eligible=False`, retornando um `SelectionRegressionVerdict`
    instrumentado com `rsi-harness-selection-regression-rate`.
    """
    clean_baseline_id = _require_non_empty_str(baseline_id, "baseline_id")
    if not isinstance(selection_mode, HarnessSelectionMode):
        raise HarnessSelectionRegressionError(
            f"selection_mode inválido: {selection_mode!r}",
            reason="invalid_harness_selection_mode",
        )
    if not isinstance(baseline_checks, Mapping):
        raise HarnessSelectionRegressionError(
            "baseline_checks deve ser um mapeamento de métricas numéricas finitas.",
            reason="invalid_baseline_deterministic_checks",
        )
    normalized_baseline: dict[str, float] = {}
    for key, value in sorted(baseline_checks.items()):
        clean_key = _require_non_empty_str(key, "baseline_check_metric")
        normalized_baseline[clean_key] = round(
            _require_finite_number(value, f"baseline_checks.{clean_key}"), 6
        )

    if isinstance(candidates, (str, bytes)) or not isinstance(candidates, Sequence):
        raise HarnessSelectionRegressionError(
            "candidates deve ser uma sequência de HarnessSelectionCandidateSnapshot.",
            reason="invalid_selection_candidates_collection",
        )
    if not candidates:
        return SelectionRegressionVerdict(
            verdict=HarnessSelectionVerdict.REJECT_INVALID,
            selection_mode=selection_mode,
            baseline_id=clean_baseline_id,
            selected_candidate_id=None,
            evaluated_candidates=0,
            rejected_regressions=0,
            regression_rate=0.0,
            regressed_metrics=(),
            reasons=("empty_harness_selection_round",),
        ).validate()

    def _inspect_candidate(
        snap: HarnessSelectionCandidateSnapshot,
    ) -> tuple[bool, bool, list[str], list[str], float, dict[str, float]]:
        if not isinstance(snap, HarnessSelectionCandidateSnapshot):
            raise HarnessSelectionRegressionError(
                "Cada candidato de seleção deve ser um HarnessSelectionCandidateSnapshot válido.",
                reason="invalid_selection_candidate_snapshot",
            )
        canonical = snap.to_canonical_dict()
        metrics = canonical["metrics"]
        cand_regressed_metrics: list[str] = []
        cand_reasons: list[str] = list(canonical["rejection_reasons"])
        is_regression = False

        if canonical["regressions"] > 0:
            is_regression = True
            cand_regressed_metrics.append("paired_regressions")
            cand_reasons.append("harness_selection_regression_below_baseline")
        if canonical["paired_gain"] < 0.0:
            is_regression = True
            cand_regressed_metrics.append("paired_gain")
            cand_reasons.append("harness_selection_regression_below_baseline")

        for metric_key, baseline_floor in normalized_baseline.items():
            if metric_key not in metrics:
                is_regression = True
                cand_regressed_metrics.append(metric_key)
                cand_reasons.append(f"missing_baseline_deterministic_check:{metric_key}")
                cand_reasons.append("harness_selection_regression_below_baseline")
                continue
            cand_val = metrics[metric_key]
            if metric_key in lower_is_better_metrics:
                if cand_val > baseline_floor:
                    is_regression = True
                    cand_regressed_metrics.append(metric_key)
                    cand_reasons.append(f"baseline_regression:{metric_key}")
                    cand_reasons.append("harness_selection_regression_below_baseline")
            else:
                if cand_val < baseline_floor:
                    is_regression = True
                    cand_regressed_metrics.append(metric_key)
                    cand_reasons.append(f"baseline_regression:{metric_key}")
                    cand_reasons.append("harness_selection_regression_below_baseline")

        passed = bool(canonical["eligible"]) and not is_regression
        return (
            passed,
            is_regression,
            cand_regressed_metrics,
            cand_reasons,
            float(canonical["paired_gain"]),
            metrics,
        )

    def _primary_score(metrics: Mapping[str, float]) -> float:
        if not metrics:
            return 0.0
        parts: list[float] = []
        for k, v in sorted(metrics.items()):
            parts.append(-v if k in lower_is_better_metrics else v)
        return round(sum(parts) / len(parts), 6)

    evaluated_count = 0
    rejected_regressions = 0
    all_regressed_metrics: list[str] = []
    all_reasons: list[str] = []
    passing_candidates: list[tuple[tuple[float, float, str], str]] = []

    for snap in candidates:
        passed, is_regression, reg_metrics, cand_reasons, paired_gain, metrics = _inspect_candidate(
            snap
        )
        evaluated_count += 1
        if is_regression:
            rejected_regressions += 1
            all_regressed_metrics.extend(reg_metrics)
            all_reasons.extend(cand_reasons)
        elif not passed:
            all_reasons.extend(cand_reasons or ["candidate_ineligible_for_selection"])
        else:
            cand_id = snap.candidate_id.strip()
            if selection_mode is HarnessSelectionMode.SEQUENTIAL:
                rate = round(rejected_regressions / evaluated_count, 6)
                return SelectionRegressionVerdict(
                    verdict=HarnessSelectionVerdict.PROMOTE,
                    selection_mode=selection_mode,
                    baseline_id=clean_baseline_id,
                    selected_candidate_id=cand_id,
                    evaluated_candidates=evaluated_count,
                    rejected_regressions=rejected_regressions,
                    regression_rate=rate,
                    regressed_metrics=tuple(sorted(set(all_regressed_metrics))),
                    reasons=("harness_selection_non_regressing_candidate_promoted",),
                ).validate()
            rank_key = (paired_gain, _primary_score(metrics), cand_id)
            passing_candidates.append((rank_key, cand_id))

    rate = round(rejected_regressions / evaluated_count, 6) if evaluated_count > 0 else 0.0
    if passing_candidates:
        # Seleção paralela determinística: maior paired_gain, maior score médio, menor candidate_id lexicográfico.
        passing_candidates.sort(key=lambda item: (-item[0][0], -item[0][1], item[0][2]))
        winner_id = passing_candidates[0][1]
        return SelectionRegressionVerdict(
            verdict=HarnessSelectionVerdict.PROMOTE,
            selection_mode=selection_mode,
            baseline_id=clean_baseline_id,
            selected_candidate_id=winner_id,
            evaluated_candidates=evaluated_count,
            rejected_regressions=rejected_regressions,
            regression_rate=rate,
            regressed_metrics=tuple(sorted(set(all_regressed_metrics))),
            reasons=("harness_selection_non_regressing_candidate_promoted",),
        ).validate()

    final_verdict = (
        HarnessSelectionVerdict.REJECT_REGRESSION
        if rejected_regressions > 0
        else HarnessSelectionVerdict.REJECT_INVALID
    )
    dedup_reasons = tuple(dict.fromkeys(all_reasons)) or (
        "harness_selection_regression_below_baseline",
    )
    return SelectionRegressionVerdict(
        verdict=final_verdict,
        selection_mode=selection_mode,
        baseline_id=clean_baseline_id,
        selected_candidate_id=None,
        evaluated_candidates=evaluated_count,
        rejected_regressions=rejected_regressions,
        regression_rate=rate,
        regressed_metrics=tuple(sorted(set(all_regressed_metrics))),
        reasons=dedup_reasons,
    ).validate()


@dataclass(frozen=True)
class ModelIdentity:
    """Identidade imutável e digest SHA-256 do modelo avaliado (F0-I03)."""

    model_id: str
    model_digest: str
    version: str = "unspecified"
    pin_id: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        canonical: dict[str, Any] = {
            "model_digest": _require_hex(self.model_digest, 64, "model_digest"),
            "model_id": _require_non_empty_str(self.model_id, "model_id"),
            "version": _require_non_empty_str(self.version, "model_version"),
        }
        if self.pin_id is not None:
            canonical["pin_id"] = _require_non_empty_str(self.pin_id, "pin_id")
        return canonical


@dataclass(frozen=True)
class CodeIdentity:
    """Identidade imutável do repositório, commit e digest do código (F0-I03)."""

    repo: str
    commit_sha: str
    code_digest: str

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "code_digest": _require_hex(self.code_digest, 64, "code_digest"),
            "commit_sha": _require_hex(self.commit_sha, 40, "commit_sha"),
            "repo": _require_non_empty_str(self.repo, "repo"),
        }


@dataclass(frozen=True)
class PromptConfigIdentity:
    """Identidade imutável de prompts, configuração, ferramentas e parâmetros (F0-I03)."""

    prompt_digest: str
    config_digest: str
    tools: tuple[str, ...] = ()
    parameters: Mapping[str, Any] = field(default_factory=dict)

    def to_canonical_dict(self) -> dict[str, Any]:
        if not isinstance(self.parameters, Mapping):
            raise ExperimentContractError(
                "parameters deve ser um mapeamento JSON serializável.",
                reason="invalid_parameters",
                invariant="F0-I03",
            )
        normalized_tools = sorted(_require_non_empty_str(t, "tool") for t in self.tools)
        normalized_params = {str(k): v for k, v in sorted(self.parameters.items())}
        return {
            "config_digest": _require_hex(self.config_digest, 64, "config_digest"),
            "parameters": normalized_params,
            "prompt_digest": _require_hex(self.prompt_digest, 64, "prompt_digest"),
            "tools": normalized_tools,
        }

    def combined_digest(self) -> str:
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class DatasetIdentity:
    """Identidade imutável de dataset, split e seeds determinísticas (F0-I03)."""

    dataset_id: str
    dataset_digest: str
    split: str
    seeds: tuple[int, ...]

    def to_canonical_dict(self) -> dict[str, Any]:
        if not self.seeds:
            raise ExperimentContractError(
                "DatasetIdentity exige ao menos uma seed determinística.",
                reason="empty_seeds",
                invariant="F0-I03",
            )
        normalized_seeds = sorted(
            _require_strict_non_neg_int(seed, "dataset_seed") for seed in self.seeds
        )
        return {
            "dataset_digest": _require_hex(self.dataset_digest, 64, "dataset_digest"),
            "dataset_id": _require_non_empty_str(self.dataset_id, "dataset_id"),
            "seeds": normalized_seeds,
            "split": _require_non_empty_str(self.split, "dataset_split"),
        }

    def required_seeds(self) -> tuple[int, ...]:
        """Retorna as seeds determinísticas únicas e ordenadas exigidas pelo pré-registro."""
        if not self.seeds:
            raise ExperimentContractError(
                "DatasetIdentity exige ao menos uma seed determinística.",
                reason="empty_seeds",
                invariant="F0-I03",
            )
        return tuple(
            sorted({_require_strict_non_neg_int(seed, "dataset_seed") for seed in self.seeds})
        )

    def combined_digest(self) -> str:
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class ShardManifestEntry:
    """Entrada imutável do manifesto SHA-256 de shards de pré-treino (Fase F1)."""

    shard_id: str
    sha256: str
    token_count: int

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "sha256": _require_hex(self.sha256, 64, "shard_sha256"),
            "shard_id": _require_non_empty_str(self.shard_id, "shard_id"),
            "token_count": _require_strict_pos_int(self.token_count, "token_count", min_value=1),
        }


@dataclass(frozen=True)
class MinHashLshConfig:
    """Parâmetros auditáveis de deduplicação MinHash/LSH para dados de pré-treino."""

    num_perm: int
    lsh_threshold: float
    ngram_size: int
    num_bands: int | None = None
    seed: int = 0

    @property
    def num_permutations(self) -> int:
        return self.num_perm

    @property
    def jaccard_threshold(self) -> float:
        return self.lsh_threshold

    def resolved_num_bands(self) -> int:
        num_perm = _require_strict_pos_int(self.num_perm, "num_perm", min_value=1)
        lsh_threshold = _require_finite_number(
            self.lsh_threshold, "lsh_threshold", strictly_positive=True
        )
        if lsh_threshold >= 1.0:
            raise ExperimentContractError(
                f"lsh_threshold deve satisfazer 0 < lsh_threshold < 1: {self.lsh_threshold!r}",
                reason="invalid_lsh_threshold",
                invariant="F0-I03",
            )
        if self.num_bands is not None:
            bands = _require_strict_pos_int(self.num_bands, "minhash_num_bands", min_value=1)
            if bands > num_perm or num_perm % bands != 0:
                raise ExperimentContractError(
                    f"num_bands ({bands}) deve dividir exatamente num_perm ({num_perm}).",
                    reason="invalid_minhash_num_bands",
                    invariant="F0-I03",
                )
            return bands
        best_bands = 1
        best_distance = float("inf")
        for candidate in range(1, num_perm + 1):
            if num_perm % candidate != 0:
                continue
            rows_per_band = num_perm // candidate
            approx_threshold = (1.0 / candidate) ** (1.0 / rows_per_band)
            distance = abs(approx_threshold - lsh_threshold)
            if distance < best_distance:
                best_distance = distance
                best_bands = candidate
        return best_bands

    def to_canonical_dict(self) -> dict[str, Any]:
        num_perm = _require_strict_pos_int(self.num_perm, "num_perm", min_value=1)
        lsh_threshold = _require_finite_number(
            self.lsh_threshold, "lsh_threshold", strictly_positive=True
        )
        if lsh_threshold >= 1.0:
            raise ExperimentContractError(
                f"lsh_threshold deve satisfazer 0 < lsh_threshold < 1: {self.lsh_threshold!r}",
                reason="invalid_lsh_threshold",
                invariant="F0-I03",
            )
        ngram_size = _require_strict_pos_int(self.ngram_size, "minhash_ngram_size", min_value=3)
        num_bands = self.resolved_num_bands()
        seed = _require_strict_non_neg_int(self.seed, "minhash_seed")
        return {
            "lsh_threshold": round(lsh_threshold, 6),
            "ngram_size": ngram_size,
            "num_bands": num_bands,
            "num_perm": num_perm,
            "seed": seed,
        }


@dataclass(frozen=True)
class ContaminationFilterSpec:
    """Especificação fail-closed do filtro anti-contaminação n-gram contra suítes F2/F6."""

    eval_sets_excluded: tuple[str, ...]
    ngram_size: int
    blocked_ngrams_index_sha256: str
    detected_overlap_count: int = 0
    observed_overlap_ratio: float = 0.0
    max_overlap_ratio: float = 0.0

    def to_canonical_dict(self) -> dict[str, Any]:
        if isinstance(self.eval_sets_excluded, (str, bytes)) or not isinstance(
            self.eval_sets_excluded, Sequence
        ):
            raise ExperimentContractError(
                "eval_sets_excluded deve ser sequência não vazia de identificadores de suítes.",
                reason="invalid_eval_sets_excluded",
                invariant="F0-I03",
            )
        if not self.eval_sets_excluded:
            raise ExperimentContractError(
                "eval_sets_excluded não pode ser vazio; exclua explicitamente suítes F2 e F6.",
                reason="empty_eval_sets_excluded",
                invariant="F0-I03",
            )
        normalized_suites: list[str] = []
        seen_suites: set[str] = set()
        for raw_suite in self.eval_sets_excluded:
            suite = _require_non_empty_str(raw_suite, "eval_set_excluded")
            key = suite.lower()
            if key in seen_suites:
                raise ExperimentContractError(
                    f"Suíte duplicada em eval_sets_excluded: {suite!r}",
                    reason="duplicate_eval_set_excluded",
                    invariant="F0-I03",
                )
            seen_suites.add(key)
            normalized_suites.append(suite)

        for family in REQUIRED_CONTAMINATION_EVAL_FAMILIES:
            if not any(_suite_matches_family(suite, family) for suite in normalized_suites):
                raise ExperimentContractError(
                    f"eval_sets_excluded deve cobrir explicitamente suítes da família {family.upper()}.",
                    reason=f"missing_{family}_eval_suite_exclusion",
                    invariant="F0-I03",
                )

        ngram_size = _require_strict_pos_int(
            self.ngram_size, "contamination_ngram_size", min_value=3
        )
        blocked_index_sha256 = _require_hex(
            self.blocked_ngrams_index_sha256, 64, "blocked_ngrams_index_sha256"
        )
        detected_overlap_count = _require_strict_non_neg_int(
            self.detected_overlap_count, "detected_overlap_count"
        )
        max_overlap_ratio = _require_finite_number(
            self.max_overlap_ratio, "max_overlap_ratio", min_value=0.0
        )
        if max_overlap_ratio > 1.0:
            raise ExperimentContractError(
                f"max_overlap_ratio deve estar no intervalo [0, 1]: {self.max_overlap_ratio!r}",
                reason="invalid_max_overlap_ratio",
                invariant="F0-I03",
            )
        observed_overlap_ratio = _require_finite_number(
            self.observed_overlap_ratio, "observed_overlap_ratio", min_value=0.0
        )
        if observed_overlap_ratio > 1.0:
            raise ExperimentContractError(
                f"observed_overlap_ratio deve estar no intervalo [0, 1]: {self.observed_overlap_ratio!r}",
                reason="invalid_observed_overlap_ratio",
                invariant="F0-I03",
            )
        if detected_overlap_count > 0 or observed_overlap_ratio > max_overlap_ratio:
            raise ExperimentContractError(
                "Contaminação detectada contra suítes de avaliação F2/F6 "
                f"(overlap_count={detected_overlap_count}, "
                f"observed_ratio={observed_overlap_ratio:.6f}, "
                f"max_ratio={max_overlap_ratio:.6f}).",
                reason="pretraining_eval_contamination_detected",
                invariant="F0-I03",
            )

        return {
            "blocked_ngrams_index_sha256": blocked_index_sha256,
            "detected_overlap_count": detected_overlap_count,
            "eval_sets_excluded": sorted(normalized_suites),
            "max_overlap_ratio": round(max_overlap_ratio, 6),
            "ngram_size": ngram_size,
            "observed_overlap_ratio": round(observed_overlap_ratio, 6),
        }


@dataclass(frozen=True)
class TokenizerFertilityReport:
    """Relatório determinístico de fertilidade BPE em texto técnico pt-BR, código e dígitos."""

    corpus_sha256: str
    pt_br_fertility: float
    code_fertility: float
    single_digit_split_rate: float
    vocab_size: int
    report_digest: str

    def canonical_payload(self) -> dict[str, Any]:
        corpus_sha256 = _require_hex(self.corpus_sha256, 64, "corpus_sha256")
        pt_br_fertility = _require_finite_number(
            self.pt_br_fertility, "pt_br_fertility", strictly_positive=True
        )
        code_fertility = _require_finite_number(
            self.code_fertility, "code_fertility", strictly_positive=True
        )
        single_digit_split_rate = _require_finite_number(
            self.single_digit_split_rate, "single_digit_split_rate", min_value=0.0
        )
        if single_digit_split_rate > 1.0:
            raise ExperimentContractError(
                "single_digit_split_rate deve estar no intervalo [0, 1]: "
                f"{self.single_digit_split_rate!r}",
                reason="invalid_single_digit_split_rate",
                invariant="F0-I03",
            )
        vocab_size = _require_strict_pos_int(self.vocab_size, "vocab_size", min_value=1)
        return {
            "code_fertility": round(code_fertility, 6),
            "corpus_sha256": corpus_sha256,
            "pt_br_fertility": round(pt_br_fertility, 6),
            "single_digit_split_rate": round(single_digit_split_rate, 6),
            "vocab_size": vocab_size,
        }

    def expected_report_digest(self) -> str:
        return sha256_canonical(self.canonical_payload())

    def to_canonical_dict(self) -> dict[str, Any]:
        payload = self.canonical_payload()
        report_digest = _require_hex(self.report_digest, 64, "report_digest")
        expected = sha256_canonical(payload)
        digest_check = verify_exact_digest(expected, report_digest, field_name="report_digest")
        if not digest_check.passed:
            raise ExperimentContractError(
                "report_digest do TokenizerFertilityReport diverge do conteúdo canônico medido.",
                reason="fertility_report_digest_mismatch",
                invariant="F0-I03",
            )
        return {
            **payload,
            "report_digest": report_digest,
        }


@dataclass(frozen=True)
class FrozenBpeTokenizerSpec:
    """Especificação imutável de tokenizer BPE byte-level congelado e fertilidade pt-BR."""

    kind: str
    vocab_size: int
    frozen_sha256: str
    supported_domains: tuple[str, ...]
    pt_br_fertility: float
    max_pt_br_fertility: float = DEFAULT_MAX_PT_BR_FERTILITY
    corpus_sha256: str | None = None
    code_fertility: float | None = None
    single_digit_split_rate: float | None = None
    fertility_report_digest: str | None = None
    require_single_digit_split: bool = False
    measured_from_report: bool = False

    @classmethod
    def from_measured_report(
        cls,
        report: TokenizerFertilityReport,
        *,
        frozen_sha256: str,
        supported_domains: Sequence[str] = ("pt-BR", "code"),
        kind: str = REQUIRED_TOKENIZER_KIND,
        max_pt_br_fertility: float = DEFAULT_MAX_PT_BR_FERTILITY,
        require_single_digit_split: bool = True,
    ) -> FrozenBpeTokenizerSpec:
        """Constrói `FrozenBpeTokenizerSpec` exclusivamente a partir de relatório medido."""
        if not isinstance(report, TokenizerFertilityReport):
            raise ExperimentContractError(
                "report deve ser instância válida de TokenizerFertilityReport.",
                reason="invalid_tokenizer_fertility_report",
                invariant="F0-I03",
            )
        if isinstance(supported_domains, (str, bytes)) or not isinstance(
            supported_domains, Sequence
        ):
            raise ExperimentContractError(
                "supported_domains deve ser sequência não vazia de domínios suportados.",
                reason="invalid_supported_domains",
                invariant="F0-I03",
            )
        if not isinstance(require_single_digit_split, bool):
            raise ExperimentContractError(
                "require_single_digit_split deve ser booleano explícito.",
                reason="invalid_require_single_digit_split",
                invariant="F0-I03",
            )
        report_dict = report.to_canonical_dict()
        spec = cls(
            kind=kind,
            vocab_size=report_dict["vocab_size"],
            frozen_sha256=frozen_sha256,
            supported_domains=tuple(supported_domains),
            pt_br_fertility=report_dict["pt_br_fertility"],
            max_pt_br_fertility=max_pt_br_fertility,
            corpus_sha256=report_dict["corpus_sha256"],
            code_fertility=report_dict["code_fertility"],
            single_digit_split_rate=report_dict["single_digit_split_rate"],
            fertility_report_digest=report_dict["report_digest"],
            require_single_digit_split=require_single_digit_split,
            measured_from_report=True,
        )
        spec.to_canonical_dict()
        return spec

    def to_canonical_dict(self) -> dict[str, Any]:
        kind = _require_non_empty_str(self.kind, "tokenizer_kind")
        if kind != REQUIRED_TOKENIZER_KIND:
            raise ExperimentContractError(
                f"Tokenizer deve usar kind={REQUIRED_TOKENIZER_KIND!r}, recebido {kind!r}.",
                reason="unsupported_tokenizer_kind",
                invariant="F0-I03",
            )
        vocab_size = _require_strict_pos_int(self.vocab_size, "vocab_size", min_value=1)
        frozen_sha256 = _require_hex(self.frozen_sha256, 64, "frozen_sha256")
        if isinstance(self.supported_domains, (str, bytes)) or not isinstance(
            self.supported_domains, Sequence
        ):
            raise ExperimentContractError(
                "supported_domains deve ser sequência não vazia de domínios suportados.",
                reason="invalid_supported_domains",
                invariant="F0-I03",
            )
        normalized_domains = sorted(
            {
                _require_non_empty_str(domain, "supported_domain").lower()
                for domain in self.supported_domains
            }
        )
        missing_domains = sorted(REQUIRED_TOKENIZER_DOMAINS - set(normalized_domains))
        if missing_domains:
            raise ExperimentContractError(
                "Tokenizer congelado deve declarar suporte obrigatório a 'pt-BR' e 'code'; "
                f"ausentes: {', '.join(missing_domains)}.",
                reason="missing_required_tokenizer_domain",
                invariant="F0-I03",
            )
        max_fertility = _require_finite_number(
            self.max_pt_br_fertility, "max_pt_br_fertility", strictly_positive=True
        )
        fertility = _require_finite_number(
            self.pt_br_fertility, "pt_br_fertility", strictly_positive=True
        )
        if fertility > max_fertility:
            raise ExperimentContractError(
                f"Fertilidade pt-BR ({fertility:.6f}) excede o teto máximo permitido "
                f"({max_fertility:.6f}).",
                reason="pt_br_fertility_exceeded",
                invariant="F0-I03",
            )
        if not isinstance(self.require_single_digit_split, bool):
            raise ExperimentContractError(
                "require_single_digit_split deve ser booleano explícito.",
                reason="invalid_require_single_digit_split",
                invariant="F0-I03",
            )
        if not isinstance(self.measured_from_report, bool):
            raise ExperimentContractError(
                "measured_from_report deve ser booleano explícito.",
                reason="invalid_measured_from_report",
                invariant="F0-I03",
            )

        canonical: dict[str, Any] = {
            "frozen_sha256": frozen_sha256,
            "kind": kind,
            "max_pt_br_fertility": round(max_fertility, 6),
            "pt_br_fertility": round(fertility, 6),
            "supported_domains": normalized_domains,
            "vocab_size": vocab_size,
        }

        has_measured_metadata = (
            self.measured_from_report
            or self.corpus_sha256 is not None
            or self.code_fertility is not None
            or self.single_digit_split_rate is not None
            or self.fertility_report_digest is not None
            or self.require_single_digit_split
        )
        if has_measured_metadata:
            if self.measured_from_report and self.corpus_sha256 is None:
                raise ExperimentContractError(
                    "FrozenBpeTokenizerSpec gerado via from_measured_report() exige corpus_sha256.",
                    reason="missing_fertility_corpus_sha256",
                    invariant="F0-I03",
                )
            corpus_sha256 = (
                _require_hex(self.corpus_sha256, 64, "corpus_sha256")
                if self.corpus_sha256 is not None
                else None
            )
            code_fertility = (
                round(
                    _require_finite_number(
                        self.code_fertility, "code_fertility", strictly_positive=True
                    ),
                    6,
                )
                if self.code_fertility is not None
                else None
            )
            single_digit_split_rate: float | None = None
            if self.single_digit_split_rate is not None:
                rate = _require_finite_number(
                    self.single_digit_split_rate, "single_digit_split_rate", min_value=0.0
                )
                if rate > 1.0:
                    raise ExperimentContractError(
                        "single_digit_split_rate deve estar no intervalo [0, 1]: "
                        f"{self.single_digit_split_rate!r}",
                        reason="invalid_single_digit_split_rate",
                        invariant="F0-I03",
                    )
                single_digit_split_rate = round(rate, 6)

            if self.require_single_digit_split:
                if single_digit_split_rate is None:
                    raise ExperimentContractError(
                        "Política de dígito individual exige single_digit_split_rate medido.",
                        reason="missing_single_digit_split_rate",
                        invariant="F0-I03",
                    )
                if single_digit_split_rate < 1.0:
                    raise ExperimentContractError(
                        "Tokenizer agrupa múltiplos dígitos quando a política exige dígito "
                        f"individual (single_digit_split_rate={single_digit_split_rate:.6f} < 1.0).",
                        reason="multi_digit_grouping_rejected",
                        invariant="F0-I03",
                    )

            if self.measured_from_report or self.fertility_report_digest is not None:
                if (
                    corpus_sha256 is None
                    or code_fertility is None
                    or single_digit_split_rate is None
                    or self.fertility_report_digest is None
                ):
                    raise ExperimentContractError(
                        "Relatório medido incompleto em FrozenBpeTokenizerSpec; "
                        "corpus_sha256, code_fertility, single_digit_split_rate e "
                        "fertility_report_digest são obrigatórios.",
                        reason="incomplete_measured_fertility_report",
                        invariant="F0-I03",
                    )
                verified_report = TokenizerFertilityReport(
                    corpus_sha256=corpus_sha256,
                    pt_br_fertility=fertility,
                    code_fertility=code_fertility,
                    single_digit_split_rate=single_digit_split_rate,
                    vocab_size=vocab_size,
                    report_digest=self.fertility_report_digest,
                ).to_canonical_dict()
                canonical["corpus_sha256"] = verified_report["corpus_sha256"]
                canonical["code_fertility"] = verified_report["code_fertility"]
                canonical["single_digit_split_rate"] = verified_report["single_digit_split_rate"]
                canonical["fertility_report_digest"] = verified_report["report_digest"]
                canonical["require_single_digit_split"] = self.require_single_digit_split
            else:
                if corpus_sha256 is not None:
                    canonical["corpus_sha256"] = corpus_sha256
                if code_fertility is not None:
                    canonical["code_fertility"] = code_fertility
                if single_digit_split_rate is not None:
                    canonical["single_digit_split_rate"] = single_digit_split_rate
                if self.require_single_digit_split:
                    canonical["require_single_digit_split"] = True

        return canonical


@dataclass(frozen=True)
class TokenizerFertilityEntry:
    """Resultado individual de benchmark de fertilidade BPE para um tamanho de vocabulário."""

    vocab_label: str
    vocab_size: int
    pt_br_fertility: float
    code_fertility: float
    frozen_sha256: str
    actual_vocab_size: int | None = None
    tokenizer_path: str | None = None
    supported_domains: tuple[str, ...] = ("pt-BR", "code")
    max_pt_br_fertility: float = DEFAULT_MAX_PT_BR_FERTILITY
    fertility_report_digest: str | None = None
    corpus_sha256: str | None = None
    single_digit_split_rate: float | None = None

    def _build_measured_report_if_present(self) -> TokenizerFertilityReport | None:
        """Reconstrói `TokenizerFertilityReport` se os campos medidos estiverem presentes."""
        measured_fields = (
            self.fertility_report_digest,
            self.corpus_sha256,
            self.single_digit_split_rate,
        )
        if all(value is None for value in measured_fields):
            return None
        if any(value is None for value in measured_fields):
            raise ExperimentContractError(
                "Campos de relatório medido incompletos em TokenizerFertilityEntry; "
                "fertility_report_digest, corpus_sha256 e single_digit_split_rate "
                "devem ser fornecidos em conjunto.",
                reason="incomplete_measured_fertility_report",
                invariant="F0-I03",
            )
        assert self.corpus_sha256 is not None
        assert self.single_digit_split_rate is not None
        assert self.fertility_report_digest is not None
        report = TokenizerFertilityReport(
            corpus_sha256=self.corpus_sha256,
            pt_br_fertility=self.pt_br_fertility,
            code_fertility=self.code_fertility,
            single_digit_split_rate=self.single_digit_split_rate,
            vocab_size=self.vocab_size,
            report_digest=self.fertility_report_digest,
        )
        report.to_canonical_dict()
        return report

    def to_frozen_spec(
        self,
        *,
        max_pt_br_fertility: float | None = None,
        require_measured: bool = False,
        require_single_digit_split: bool = True,
    ) -> FrozenBpeTokenizerSpec:
        """Converte o candidato avaliado em `FrozenBpeTokenizerSpec` validado fail-closed."""
        if not isinstance(require_measured, bool):
            raise ExperimentContractError(
                f"require_measured deve ser booleano explícito: {require_measured!r}",
                reason="invalid_require_measured",
                invariant="F0-I03",
            )
        if not isinstance(require_single_digit_split, bool):
            raise ExperimentContractError(
                "require_single_digit_split deve ser booleano explícito.",
                reason="invalid_require_single_digit_split",
                invariant="F0-I03",
            )
        resolved_max = (
            self.max_pt_br_fertility if max_pt_br_fertility is None else max_pt_br_fertility
        )
        measured_report = self._build_measured_report_if_present()
        if measured_report is not None:
            return FrozenBpeTokenizerSpec.from_measured_report(
                measured_report,
                frozen_sha256=self.frozen_sha256,
                supported_domains=self.supported_domains,
                kind=REQUIRED_TOKENIZER_KIND,
                max_pt_br_fertility=resolved_max,
                require_single_digit_split=require_single_digit_split,
            )
        if require_measured:
            raise ExperimentContractError(
                "TokenizerFertilityEntry não possui evidência medida de fertilidade "
                "(fertility_report_digest, corpus_sha256 e single_digit_split_rate).",
                reason=UNMEASURED_TOKENIZER_FERTILITY_REASON,
                invariant="F0-I03",
            )
        spec = FrozenBpeTokenizerSpec(
            kind=REQUIRED_TOKENIZER_KIND,
            vocab_size=self.vocab_size,
            frozen_sha256=self.frozen_sha256,
            supported_domains=self.supported_domains,
            pt_br_fertility=self.pt_br_fertility,
            max_pt_br_fertility=resolved_max,
        )
        spec.to_canonical_dict()
        return spec

    def to_measured_frozen_spec(
        self,
        report: TokenizerFertilityReport,
        *,
        max_pt_br_fertility: float | None = None,
        require_single_digit_split: bool = True,
    ) -> FrozenBpeTokenizerSpec:
        """Converte o candidato avaliado em `FrozenBpeTokenizerSpec` ancorado em relatório medido."""
        if not isinstance(report, TokenizerFertilityReport):
            raise ExperimentContractError(
                "report deve ser instância válida de TokenizerFertilityReport.",
                reason="invalid_tokenizer_fertility_report",
                invariant="F0-I03",
            )
        report_dict = report.to_canonical_dict()
        entry_vocab_size = _require_strict_pos_int(self.vocab_size, "vocab_size", min_value=1)
        if report_dict["vocab_size"] != entry_vocab_size:
            raise ExperimentContractError(
                f"vocab_size do TokenizerFertilityReport ({report_dict['vocab_size']}) "
                f"diverge do candidato ({entry_vocab_size}).",
                reason="fertility_report_vocab_size_mismatch",
                invariant="F0-I03",
            )
        resolved_max = (
            self.max_pt_br_fertility if max_pt_br_fertility is None else max_pt_br_fertility
        )
        return FrozenBpeTokenizerSpec.from_measured_report(
            report,
            frozen_sha256=self.frozen_sha256,
            supported_domains=self.supported_domains,
            kind=REQUIRED_TOKENIZER_KIND,
            max_pt_br_fertility=resolved_max,
            require_single_digit_split=require_single_digit_split,
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        vocab_label = _require_non_empty_str(self.vocab_label, "vocab_label")
        vocab_size = _require_strict_pos_int(self.vocab_size, "vocab_size", min_value=1)
        if self.actual_vocab_size is None:
            actual_vocab_size = vocab_size
        else:
            actual_vocab_size = _require_strict_pos_int(
                self.actual_vocab_size, "actual_vocab_size", min_value=1
            )
            if actual_vocab_size > vocab_size:
                raise ExperimentContractError(
                    f"actual_vocab_size ({actual_vocab_size}) não pode exceder "
                    f"vocab_size ({vocab_size}).",
                    reason="invalid_actual_vocab_size",
                    invariant="F0-I03",
                )
        pt_br_fertility = _require_finite_number(
            self.pt_br_fertility, "pt_br_fertility", strictly_positive=True
        )
        code_fertility = _require_finite_number(
            self.code_fertility, "code_fertility", strictly_positive=True
        )
        frozen_sha256 = _require_hex(self.frozen_sha256, 64, "frozen_sha256")
        max_fertility = _require_finite_number(
            self.max_pt_br_fertility, "max_pt_br_fertility", strictly_positive=True
        )
        if isinstance(self.supported_domains, (str, bytes)) or not isinstance(
            self.supported_domains, Sequence
        ):
            raise ExperimentContractError(
                "supported_domains deve ser sequência não vazia de domínios suportados.",
                reason="invalid_supported_domains",
                invariant="F0-I03",
            )
        normalized_domains = sorted(
            {
                _require_non_empty_str(domain, "supported_domain").lower()
                for domain in self.supported_domains
            }
        )
        missing_domains = sorted(REQUIRED_TOKENIZER_DOMAINS - set(normalized_domains))
        if missing_domains:
            raise ExperimentContractError(
                "Candidato de tokenizer deve declarar suporte obrigatório a 'pt-BR' e 'code'; "
                f"ausentes: {', '.join(missing_domains)}.",
                reason="missing_required_tokenizer_domain",
                invariant="F0-I03",
            )
        payload: dict[str, Any] = {
            "actual_vocab_size": actual_vocab_size,
            "code_fertility": round(code_fertility, 6),
            "frozen_sha256": frozen_sha256,
            "max_pt_br_fertility": round(max_fertility, 6),
            "pt_br_fertility": round(pt_br_fertility, 6),
            "supported_domains": normalized_domains,
            "vocab_label": vocab_label,
            "vocab_size": vocab_size,
        }
        measured_report = self._build_measured_report_if_present()
        if measured_report is not None:
            measured_dict = measured_report.to_canonical_dict()
            payload["corpus_sha256"] = measured_dict["corpus_sha256"]
            payload["fertility_report_digest"] = measured_dict["report_digest"]
            payload["single_digit_split_rate"] = measured_dict["single_digit_split_rate"]
        if self.tokenizer_path is not None:
            payload["tokenizer_path"] = _require_non_empty_str(
                self.tokenizer_path, "tokenizer_path"
            )
        return payload


@dataclass(frozen=True)
class TokenizerFertilityBenchmarkReport:
    """Relatório comparativo fail-closed de fertilidade BPE (32k/64k/128k) sobre corpus congelado."""

    corpus_id: str
    corpus_sha256: str
    shards: tuple[ShardManifestEntry, ...]
    results: tuple[TokenizerFertilityEntry, ...]
    selected_vocab_size: int
    model_scale_billions: float
    schema_version: str = TOKENIZER_FERTILITY_REPORT_SCHEMA_VERSION

    def selected_entry(self) -> TokenizerFertilityEntry:
        """Retorna a entrada correspondente a `selected_vocab_size` ou falha fechado."""
        target = _require_strict_pos_int(
            self.selected_vocab_size, "selected_vocab_size", min_value=1
        )
        for entry in self.results:
            if isinstance(entry, TokenizerFertilityEntry) and entry.vocab_size == target:
                return entry
        raise ExperimentContractError(
            f"selected_vocab_size ({target}) não encontrado nos resultados do benchmark.",
            reason="selected_vocab_size_not_in_results",
            invariant="F0-I03",
        )

    def selected_tokenizer_spec(
        self,
        *,
        max_pt_br_fertility: float | None = None,
        measured_report: TokenizerFertilityReport | None = None,
        require_measured: bool = False,
        require_single_digit_split: bool = True,
    ) -> FrozenBpeTokenizerSpec:
        """Emite `FrozenBpeTokenizerSpec` validado e compatível com a faixa de escala do modelo."""
        model_scale = _require_finite_number(
            self.model_scale_billions, "model_scale_billions", strictly_positive=True
        )
        entry = self.selected_entry()
        if measured_report is not None:
            spec = entry.to_measured_frozen_spec(
                measured_report,
                max_pt_br_fertility=max_pt_br_fertility,
                require_single_digit_split=require_single_digit_split,
            )
        else:
            spec = entry.to_frozen_spec(
                max_pt_br_fertility=max_pt_br_fertility,
                require_measured=require_measured,
                require_single_digit_split=require_single_digit_split,
            )
        min_vocab, max_vocab = (
            PRETRAINING_SUB_1B_VOCAB_RANGE if model_scale < 1.0 else PRETRAINING_1B_PLUS_VOCAB_RANGE
        )
        if not (min_vocab <= spec.vocab_size <= max_vocab):
            scale_band = "<1B" if model_scale < 1.0 else "1B-70B+"
            raise ExperimentContractError(
                f"vocab_size ({spec.vocab_size}) fora da faixa obrigatória "
                f"[{min_vocab}, {max_vocab}] para escala {scale_band} ({model_scale}B).",
                reason="vocab_size_out_of_scale_band",
                invariant="F0-I03",
            )
        return spec

    def to_canonical_dict(self) -> dict[str, Any]:
        schema_version = _require_non_empty_str(self.schema_version, "schema_version")
        corpus_id = _require_non_empty_str(self.corpus_id, "corpus_id")
        corpus_sha256 = _require_hex(self.corpus_sha256, 64, "corpus_sha256")
        model_scale = _require_finite_number(
            self.model_scale_billions, "model_scale_billions", strictly_positive=True
        )

        if isinstance(self.shards, (str, bytes)) or not isinstance(self.shards, Sequence):
            raise ExperimentContractError(
                "shards deve ser sequência não vazia de ShardManifestEntry.",
                reason="invalid_shards",
                invariant="F0-I03",
            )
        if not self.shards:
            raise ExperimentContractError(
                "Relatório de fertilidade exige ao menos um shard F1 com SHA-256 válido.",
                reason="empty_shards",
                invariant="F0-I03",
            )

        canonical_shards: list[dict[str, Any]] = []
        seen_shard_ids: set[str] = set()
        seen_shard_hashes: set[str] = set()
        for shard in self.shards:
            if not isinstance(shard, ShardManifestEntry):
                raise ExperimentContractError(
                    "Cada shard deve ser instância válida de ShardManifestEntry.",
                    reason="invalid_shard_entry",
                    invariant="F0-I03",
                )
            shard_dict = shard.to_canonical_dict()
            if shard_dict["shard_id"] in seen_shard_ids:
                raise ExperimentContractError(
                    f"shard_id duplicado no relatório de fertilidade: {shard_dict['shard_id']!r}",
                    reason="duplicate_shard_id",
                    invariant="F0-I03",
                )
            if shard_dict["sha256"] in seen_shard_hashes:
                raise ExperimentContractError(
                    f"SHA-256 de shard duplicado no relatório: {shard_dict['sha256']}",
                    reason="duplicate_shard_sha256",
                    invariant="F0-I03",
                )
            seen_shard_ids.add(shard_dict["shard_id"])
            seen_shard_hashes.add(shard_dict["sha256"])
            canonical_shards.append(shard_dict)
        canonical_shards.sort(key=lambda item: item["shard_id"])

        if isinstance(self.results, (str, bytes)) or not isinstance(self.results, Sequence):
            raise ExperimentContractError(
                "results deve ser sequência não vazia de TokenizerFertilityEntry.",
                reason="invalid_fertility_results",
                invariant="F0-I03",
            )
        if not self.results:
            raise ExperimentContractError(
                "Relatório de fertilidade exige ao menos um resultado de vocabulário.",
                reason="empty_fertility_results",
                invariant="F0-I03",
            )

        canonical_results: list[dict[str, Any]] = []
        seen_vocab_sizes: set[int] = set()
        seen_vocab_labels: set[str] = set()
        for entry in self.results:
            if not isinstance(entry, TokenizerFertilityEntry):
                raise ExperimentContractError(
                    "Cada resultado deve ser instância válida de TokenizerFertilityEntry.",
                    reason="invalid_fertility_entry",
                    invariant="F0-I03",
                )
            entry_dict = entry.to_canonical_dict()
            if "corpus_sha256" in entry_dict and entry_dict["corpus_sha256"] != corpus_sha256:
                raise ExperimentContractError(
                    f"corpus_sha256 da entrada {entry_dict['vocab_label']!r} diverge "
                    f"do corpus_sha256 do relatório ({corpus_sha256}).",
                    reason="fertility_corpus_sha256_mismatch",
                    invariant="F0-I03",
                )
            if entry_dict["vocab_size"] in seen_vocab_sizes:
                raise ExperimentContractError(
                    f"vocab_size duplicado no relatório: {entry_dict['vocab_size']}",
                    reason="duplicate_vocab_size",
                    invariant="F0-I03",
                )
            if entry_dict["vocab_label"] in seen_vocab_labels:
                raise ExperimentContractError(
                    f"vocab_label duplicado no relatório: {entry_dict['vocab_label']!r}",
                    reason="duplicate_vocab_label",
                    invariant="F0-I03",
                )
            seen_vocab_sizes.add(entry_dict["vocab_size"])
            seen_vocab_labels.add(entry_dict["vocab_label"])
            canonical_results.append(entry_dict)
        canonical_results.sort(key=lambda item: item["vocab_size"])

        selected_spec = self.selected_tokenizer_spec()
        by_vocab_size = {entry["vocab_label"]: entry for entry in canonical_results}
        return {
            "by_vocab_size": by_vocab_size,
            "corpus_id": corpus_id,
            "corpus_sha256": corpus_sha256,
            "model_scale_billions": round(model_scale, 6),
            "results": canonical_results,
            "schema_version": schema_version,
            "selected_tokenizer_spec": selected_spec.to_canonical_dict(),
            "selected_vocab_size": selected_spec.vocab_size,
            "shards": canonical_shards,
        }

    def canonical_digest(self) -> str:
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class TrainingDataProvenanceRecord:
    """Registro tipado de proveniência de dados de treinamento para conformidade GPAI (F1 / Art. 53)."""

    source: str
    license: str
    consent_status: str
    copyright_legal_basis: str
    contamination_flags: tuple[str, ...] = ()
    benchmark_overlap_impact: str = "NONE"
    schema_version: str = TRAINING_DATA_PROVENANCE_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        if self.schema_version != TRAINING_DATA_PROVENANCE_SCHEMA_VERSION:
            raise ExperimentContractError(
                "schema_version incompatível em TrainingDataProvenanceRecord: "
                f"{self.schema_version!r}.",
                reason="invalid_training_data_provenance_schema_version",
                invariant="F0-I03",
            )
        source = _require_non_empty_str(self.source, "provenance_source")
        license_id = _require_non_empty_str(self.license, "provenance_license")
        if license_id.upper() in FORBIDDEN_PROVENANCE_LICENSES:
            raise ExperimentContractError(
                f"Licença de dados de treinamento inválida ou não declarada: {license_id!r}.",
                reason="invalid_provenance_license",
                invariant="F0-I03",
            )
        if not isinstance(self.consent_status, str) or not self.consent_status.strip():
            raise ExperimentContractError(
                "Campo obrigatório 'consent_status' ausente ou vazio em TrainingDataProvenanceRecord.",
                reason="invalid_consent_status",
                invariant="F0-I03",
            )
        consent_status = self.consent_status.strip().upper()
        if consent_status not in ALLOWED_CONSENT_STATUSES:
            raise ExperimentContractError(
                f"consent_status inválido ou bloqueado para promoção GPAI: {self.consent_status!r}. "
                f"Permitidos: {sorted(ALLOWED_CONSENT_STATUSES)}.",
                reason="invalid_consent_status",
                invariant="F0-I03",
            )
        if (
            not isinstance(self.copyright_legal_basis, str)
            or not self.copyright_legal_basis.strip()
        ):
            raise ExperimentContractError(
                "Campo obrigatório 'copyright_legal_basis' ausente ou vazio em TrainingDataProvenanceRecord.",
                reason="invalid_copyright_legal_basis",
                invariant="F0-I03",
            )
        copyright_legal_basis = self.copyright_legal_basis.strip().upper()
        if copyright_legal_basis not in ALLOWED_COPYRIGHT_LEGAL_BASES:
            raise ExperimentContractError(
                f"copyright_legal_basis inválida para promoção GPAI: {self.copyright_legal_basis!r}. "
                f"Permitidas: {sorted(ALLOWED_COPYRIGHT_LEGAL_BASES)}.",
                reason="invalid_copyright_legal_basis",
                invariant="F0-I03",
            )
        if isinstance(self.contamination_flags, (str, bytes)) or not isinstance(
            self.contamination_flags, Sequence
        ):
            raise ExperimentContractError(
                "contamination_flags deve ser sequência de strings em TrainingDataProvenanceRecord.",
                reason="invalid_contamination_flags",
                invariant="F0-I03",
            )
        cleaned_flags = sorted(
            {
                _require_non_empty_str(flag, "contamination_flag")
                for flag in self.contamination_flags
            }
        )
        if cleaned_flags:
            raise ExperimentContractError(
                "Contaminação sinalizada em TrainingDataProvenanceRecord; promoção GPAI bloqueada "
                f"em modo fail-closed: {cleaned_flags}.",
                reason="gpai_training_data_contamination_flagged",
                invariant="F0-I03",
            )
        if (
            not isinstance(self.benchmark_overlap_impact, str)
            or not self.benchmark_overlap_impact.strip()
        ):
            raise ExperimentContractError(
                "Campo obrigatório 'benchmark_overlap_impact' ausente ou vazio.",
                reason="invalid_benchmark_overlap_impact",
                invariant="F0-I03",
            )
        overlap_impact = self.benchmark_overlap_impact.strip().upper()
        if overlap_impact not in ALLOWED_BENCHMARK_OVERLAP_IMPACTS:
            raise ExperimentContractError(
                f"benchmark_overlap_impact não mitigado ou inválido: {self.benchmark_overlap_impact!r}. "
                f"Permitidos: {sorted(ALLOWED_BENCHMARK_OVERLAP_IMPACTS)}.",
                reason="invalid_benchmark_overlap_impact",
                invariant="F0-I03",
            )
        return {
            "benchmark_overlap_impact": overlap_impact,
            "consent_status": consent_status,
            "contamination_flags": cleaned_flags,
            "copyright_legal_basis": copyright_legal_basis,
            "license": license_id,
            "schema_version": self.schema_version,
            "source": source,
        }

    def canonical_digest(self) -> str:
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class VersionedDataCard:
    """Data card versionado e imutável de conjunto de treinamento para promoção GPAI (F1 / Art. 53)."""

    version: str
    hash: str
    changelog: tuple[str, ...]
    schema_version: str = VERSIONED_DATA_CARD_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        if self.schema_version != VERSIONED_DATA_CARD_SCHEMA_VERSION:
            raise ExperimentContractError(
                f"schema_version incompatível em VersionedDataCard: {self.schema_version!r}.",
                reason="invalid_data_card_schema_version",
                invariant="F0-I03",
            )
        if not isinstance(self.version, str) or not _SEMVER_DATA_CARD_RE.match(
            self.version.strip()
        ):
            raise ExperimentContractError(
                f"Versão de VersionedDataCard inválida (esperado SemVer): {self.version!r}.",
                reason="invalid_data_card_version",
                invariant="F0-I03",
            )
        version = self.version.strip()
        card_hash = _require_non_zero_sha256_f1(self.hash, "data_card_hash")
        if isinstance(self.changelog, (str, bytes)) or not isinstance(self.changelog, Sequence):
            raise ExperimentContractError(
                "changelog de VersionedDataCard deve ser sequência não vazia de entradas.",
                reason="invalid_data_card_changelog",
                invariant="F0-I03",
            )
        if not self.changelog:
            raise ExperimentContractError(
                "VersionedDataCard exige ao menos uma entrada no changelog.",
                reason="empty_data_card_changelog",
                invariant="F0-I03",
            )
        cleaned_changelog = [
            _require_non_empty_str(entry, "data_card_changelog_entry") for entry in self.changelog
        ]
        return {
            "changelog": cleaned_changelog,
            "hash": card_hash,
            "schema_version": self.schema_version,
            "version": version,
        }

    def canonical_digest(self) -> str:
        return sha256_canonical(self.to_canonical_dict())


def validate_gpai_training_data_provenance(
    provenance_records: Sequence[TrainingDataProvenanceRecord] | None,
    data_card: VersionedDataCard | None,
) -> dict[str, Any]:
    """Valida em modo fail-closed os registros de proveniência GPAI e o VersionedDataCard (F1)."""
    if (
        provenance_records is None
        or isinstance(provenance_records, (str, bytes))
        or not isinstance(provenance_records, Sequence)
        or not provenance_records
    ):
        raise ExperimentContractError(
            "Promoção GPAI exige ao menos um TrainingDataProvenanceRecord válido.",
            reason="missing_training_data_provenance",
            invariant="F0-I03",
        )
    canonical_records: list[dict[str, Any]] = []
    for record in provenance_records:
        if not isinstance(record, TrainingDataProvenanceRecord):
            raise ExperimentContractError(
                "Cada entrada de proveniência deve ser instância válida de TrainingDataProvenanceRecord.",
                reason="invalid_training_data_provenance_record",
                invariant="F0-I03",
            )
        canonical_records.append(record.to_canonical_dict())
    canonical_records.sort(key=lambda item: (item["source"], item["license"]))

    if data_card is None:
        raise ExperimentContractError(
            "Promoção GPAI exige VersionedDataCard explícito (versão, hash SHA-256 e changelog).",
            reason="missing_versioned_data_card",
            invariant="F0-I03",
        )
    if not isinstance(data_card, VersionedDataCard):
        raise ExperimentContractError(
            "data_card deve ser instância válida de VersionedDataCard.",
            reason="invalid_versioned_data_card",
            invariant="F0-I03",
        )
    canonical_card = data_card.to_canonical_dict()
    return {
        "data_card": canonical_card,
        "data_card_digest": sha256_canonical(canonical_card),
        "training_data_provenance": canonical_records,
        "training_data_provenance_digest": sha256_canonical(canonical_records),
    }


@dataclass(frozen=True)
class PretrainingDataTokenizerContract:
    """Subcontrato fail-closed F1 de dados de pré-treino, deduplicação, anti-contaminação e tokenizer."""

    model_scale_billions: float
    shards: tuple[ShardManifestEntry, ...]
    minhash_lsh: MinHashLshConfig
    contamination_filter: ContaminationFilterSpec
    tokenizer: FrozenBpeTokenizerSpec
    training_data_provenance: tuple[TrainingDataProvenanceRecord, ...] = ()
    data_card: VersionedDataCard | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        model_scale = _require_finite_number(
            self.model_scale_billions, "model_scale_billions", strictly_positive=True
        )
        if isinstance(self.shards, (str, bytes)) or not isinstance(self.shards, Sequence):
            raise ExperimentContractError(
                "shards deve ser sequência não vazia de ShardManifestEntry.",
                reason="invalid_shards",
                invariant="F0-I03",
            )
        if not self.shards:
            raise ExperimentContractError(
                "Manifesto de pré-treino exige ao menos um shard SHA-256 válido.",
                reason="empty_shards",
                invariant="F0-I03",
            )

        canonical_shards: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        seen_hashes: set[str] = set()
        total_tokens = 0
        for entry in self.shards:
            if not isinstance(entry, ShardManifestEntry):
                raise ExperimentContractError(
                    "Cada shard deve ser instância válida de ShardManifestEntry.",
                    reason="invalid_shard_entry",
                    invariant="F0-I03",
                )
            shard_dict = entry.to_canonical_dict()
            if shard_dict["shard_id"] in seen_ids:
                raise ExperimentContractError(
                    f"shard_id duplicado no manifesto de pré-treino: {shard_dict['shard_id']!r}",
                    reason="duplicate_shard_id",
                    invariant="F0-I03",
                )
            if shard_dict["sha256"] in seen_hashes:
                raise ExperimentContractError(
                    f"SHA-256 de shard duplicado no manifesto de pré-treino: {shard_dict['sha256']}",
                    reason="duplicate_shard_sha256",
                    invariant="F0-I03",
                )
            seen_ids.add(shard_dict["shard_id"])
            seen_hashes.add(shard_dict["sha256"])
            total_tokens += shard_dict["token_count"]
            canonical_shards.append(shard_dict)
        canonical_shards.sort(key=lambda item: item["shard_id"])

        if not isinstance(self.minhash_lsh, MinHashLshConfig):
            raise ExperimentContractError(
                "PretrainingDataTokenizerContract exige MinHashLshConfig explícito.",
                reason="missing_minhash_lsh_config",
                invariant="F0-I03",
            )
        if not isinstance(self.contamination_filter, ContaminationFilterSpec):
            raise ExperimentContractError(
                "PretrainingDataTokenizerContract exige ContaminationFilterSpec explícito.",
                reason="missing_contamination_filter",
                invariant="F0-I03",
            )
        if not isinstance(self.tokenizer, FrozenBpeTokenizerSpec):
            raise ExperimentContractError(
                "PretrainingDataTokenizerContract exige FrozenBpeTokenizerSpec explícito.",
                reason="missing_frozen_tokenizer_spec",
                invariant="F0-I03",
            )

        minhash_dict = self.minhash_lsh.to_canonical_dict()
        contamination_dict = self.contamination_filter.to_canonical_dict()
        tokenizer_dict = self.tokenizer.to_canonical_dict()
        if self.tokenizer.measured_from_report and "corpus_sha256" not in tokenizer_dict:
            raise ExperimentContractError(
                "PretrainingDataTokenizerContract exige corpus_sha256 para tokenizer medido.",
                reason="missing_fertility_corpus_sha256",
                invariant="F0-I03",
            )

        min_vocab, max_vocab = (
            PRETRAINING_SUB_1B_VOCAB_RANGE if model_scale < 1.0 else PRETRAINING_1B_PLUS_VOCAB_RANGE
        )
        vocab_size = tokenizer_dict["vocab_size"]
        if not (min_vocab <= vocab_size <= max_vocab):
            scale_band = "<1B" if model_scale < 1.0 else "1B-70B+"
            raise ExperimentContractError(
                f"vocab_size ({vocab_size}) fora da faixa obrigatória [{min_vocab}, {max_vocab}] "
                f"para escala {scale_band} ({model_scale}B).",
                reason="vocab_size_out_of_scale_band",
                invariant="F0-I03",
            )

        result: dict[str, Any] = {
            "contamination_filter": contamination_dict,
            "minhash_lsh": minhash_dict,
            "model_scale_billions": round(model_scale, 6),
            "shards": canonical_shards,
            "tokenizer": tokenizer_dict,
            "total_token_count": total_tokens,
        }
        if self.training_data_provenance:
            if isinstance(self.training_data_provenance, (str, bytes)) or not isinstance(
                self.training_data_provenance, Sequence
            ):
                raise ExperimentContractError(
                    "training_data_provenance deve ser sequência de TrainingDataProvenanceRecord.",
                    reason="invalid_training_data_provenance_record",
                    invariant="F0-I03",
                )
            canonical_prov = []
            for entry in self.training_data_provenance:
                if not isinstance(entry, TrainingDataProvenanceRecord):
                    raise ExperimentContractError(
                        "Cada entrada de training_data_provenance deve ser TrainingDataProvenanceRecord.",
                        reason="invalid_training_data_provenance_record",
                        invariant="F0-I03",
                    )
                canonical_prov.append(entry.to_canonical_dict())
            canonical_prov.sort(key=lambda item: (item["source"], item["license"]))
            result["training_data_provenance"] = canonical_prov
        if self.data_card is not None:
            if not isinstance(self.data_card, VersionedDataCard):
                raise ExperimentContractError(
                    "data_card deve ser instância válida de VersionedDataCard.",
                    reason="invalid_versioned_data_card",
                    invariant="F0-I03",
                )
            result["data_card"] = self.data_card.to_canonical_dict()
        return result

    def canonical_digest(self) -> str:
        return sha256_canonical(self.to_canonical_dict())


def _validate_encoded_tokens(tokens: Any, context: str) -> Sequence[int | str]:
    if isinstance(tokens, (str, bytes)) or not isinstance(tokens, Sequence) or not tokens:
        raise ExperimentContractError(
            f"encode_fn retornou sequência de tokens inválida ou vazia para {context}.",
            reason="invalid_encoded_tokens",
            invariant="F0-I03",
        )
    for token in tokens:
        if isinstance(token, bool) or not isinstance(token, (int, str)):
            raise ExperimentContractError(
                f"Token inválido retornado por encode_fn em {context}: {token!r}",
                reason="invalid_encoded_tokens",
                invariant="F0-I03",
            )
    return tokens


def _is_single_digit_split(digits_seq: str, tokens: Sequence[int | str]) -> bool:
    if len(tokens) < len(digits_seq):
        return False
    return all(sum(ch.isdigit() for ch in tok) <= 1 for tok in tokens if isinstance(tok, str))


def _resolve_tokenizer_vocab_size(
    encode_fn: Callable[[str], Sequence[int | str]],
    explicit_vocab_size: int | None,
    observed_tokens: set[int | str],
    max_int_token: int,
) -> int:
    if explicit_vocab_size is not None:
        return _require_strict_pos_int(explicit_vocab_size, "vocab_size", min_value=1)
    attr_vocab = getattr(encode_fn, "vocab_size", None)
    if attr_vocab is None:
        bound_self = getattr(encode_fn, "__self__", None)
        attr_vocab = getattr(bound_self, "vocab_size", None)
    if attr_vocab is not None:
        return _require_strict_pos_int(attr_vocab, "vocab_size", min_value=1)
    inferred = max(max_int_token + 1, len(observed_tokens), 1)
    return int(inferred)


def measure_bpe_tokenizer_fertility(
    encode_fn: Callable[[str], Sequence[int | str]],
    corpus_path: str | Path = DEFAULT_PTBR_FERTILITY_CORPUS_PATH,
    expected_corpus_sha256: str = DEFAULT_PTBR_FERTILITY_CORPUS_SHA256,
    *,
    vocab_size: int | None = None,
) -> TokenizerFertilityReport:
    """Mede deterministicamente fertilidade pt-BR, código e divisão por dígito sobre corpus congelado."""
    if not callable(encode_fn):
        raise ExperimentContractError(
            "encode_fn deve ser um chamável que recebe str e retorna sequência de tokens.",
            reason="invalid_encode_fn",
            invariant="F0-I03",
        )
    expected_sha256 = _require_hex(expected_corpus_sha256, 64, "expected_corpus_sha256")
    path = Path(corpus_path)
    if not path.is_file():
        raise ExperimentContractError(
            f"Corpus congelado de fertilidade BPE não encontrado: {path}",
            reason="fertility_corpus_not_found",
            invariant="F0-I03",
        )
    raw_bytes = path.read_bytes()
    actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha256 != expected_sha256:
        raise ExperimentContractError(
            f"SHA-256 do corpus congelado ({actual_sha256}) diverge do esperado "
            f"({expected_sha256}).",
            reason="fertility_corpus_sha256_mismatch",
            invariant="F0-I03",
        )

    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ExperimentContractError(
            f"Corpus congelado não é UTF-8 válido: {path}",
            reason="invalid_fertility_corpus",
            invariant="F0-I03",
        ) from exc

    pt_br_tokens = 0
    pt_br_words = 0
    code_tokens = 0
    code_words = 0
    total_digit_runs = 0
    single_digit_runs = 0
    seen_ids: set[str] = set()
    seen_domains: set[str] = set()
    observed_tokens: set[int | str] = set()
    max_int_token = -1

    for line_no, raw_line in enumerate(decoded.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            record = strict_json_loads(stripped)
        except ExperimentContractError as exc:
            if exc.reason == "invalid_json_syntax":
                raise ExperimentContractError(
                    f"Linha {line_no} do corpus congelado não é JSON válido.",
                    reason="invalid_fertility_corpus",
                    invariant="F0-I03",
                ) from exc
            raise ExperimentContractError(
                f"Linha {line_no} do corpus congelado viola disciplina JSON estrita F0.1: {exc}",
                reason=exc.reason,
                invariant="F0-I03",
            ) from exc
        if not isinstance(record, Mapping):
            raise ExperimentContractError(
                f"Linha {line_no} do corpus congelado deve ser objeto JSON.",
                reason="invalid_fertility_corpus",
                invariant="F0-I03",
            )
        sample_id = _require_non_empty_str(record.get("sample_id"), f"sample_id[linha {line_no}]")
        if sample_id in seen_ids:
            raise ExperimentContractError(
                f"sample_id duplicado no corpus congelado: {sample_id!r}",
                reason="duplicate_fertility_sample_id",
                invariant="F0-I03",
            )
        seen_ids.add(sample_id)

        domain = _require_non_empty_str(record.get("domain"), f"domain[{sample_id}]").lower()
        if domain not in REQUIRED_FERTILITY_CORPUS_DOMAINS:
            raise ExperimentContractError(
                f"Domínio não suportado no corpus congelado para {sample_id!r}: {domain!r}",
                reason="invalid_fertility_corpus_domain",
                invariant="F0-I03",
            )
        text = _require_non_empty_str(record.get("text"), f"text[{sample_id}]")
        seen_domains.add(domain)

        if domain in {"pt-br", "code"}:
            words = text.split()
            tokens = _validate_encoded_tokens(encode_fn(text), sample_id)
            for tok in tokens:
                observed_tokens.add(tok)
                if isinstance(tok, int) and tok > max_int_token:
                    max_int_token = tok
            if domain == "pt-br":
                pt_br_words += len(words)
                pt_br_tokens += len(tokens)
            else:
                code_words += len(words)
                code_tokens += len(tokens)
        else:
            digit_runs = re.findall(r"\d{2,}", text)
            if not digit_runs:
                raise ExperimentContractError(
                    f"Amostra numérica {sample_id!r} não contém sequências multi-dígito.",
                    reason="invalid_fertility_corpus",
                    invariant="F0-I03",
                )
            for idx, digits_seq in enumerate(digit_runs):
                tokens = _validate_encoded_tokens(encode_fn(digits_seq), f"{sample_id}[{idx}]")
                for tok in tokens:
                    observed_tokens.add(tok)
                    if isinstance(tok, int) and tok > max_int_token:
                        max_int_token = tok
                total_digit_runs += 1
                if _is_single_digit_split(digits_seq, tokens):
                    single_digit_runs += 1

    missing_domains = sorted(REQUIRED_FERTILITY_CORPUS_DOMAINS - seen_domains)
    if missing_domains or pt_br_words == 0 or code_words == 0 or total_digit_runs == 0:
        raise ExperimentContractError(
            "Corpus congelado incompleto; domínios obrigatórios ausentes: "
            f"{', '.join(missing_domains) or 'amostras insuficientes'}.",
            reason="incomplete_fertility_corpus_domains",
            invariant="F0-I03",
        )

    resolved_vocab_size = _resolve_tokenizer_vocab_size(
        encode_fn, vocab_size, observed_tokens, max_int_token
    )
    pt_br_fertility = round(pt_br_tokens / pt_br_words, 6)
    code_fertility = round(code_tokens / code_words, 6)
    single_digit_split_rate = round(single_digit_runs / total_digit_runs, 6)

    canonical_payload = {
        "code_fertility": code_fertility,
        "corpus_sha256": actual_sha256,
        "pt_br_fertility": pt_br_fertility,
        "single_digit_split_rate": single_digit_split_rate,
        "vocab_size": resolved_vocab_size,
    }
    report = TokenizerFertilityReport(
        corpus_sha256=actual_sha256,
        pt_br_fertility=pt_br_fertility,
        code_fertility=code_fertility,
        single_digit_split_rate=single_digit_split_rate,
        vocab_size=resolved_vocab_size,
        report_digest=sha256_canonical(canonical_payload),
    )
    report.to_canonical_dict()
    return report


def validate_pretraining_data_contract(
    contract: PretrainingDataTokenizerContract,
    *,
    pretraining_texts: Sequence[str] = (),
    eval_texts_by_suite: Mapping[str, Sequence[str]] | None = None,
    require_gpai_provenance: bool = False,
) -> None:
    """Valida fail-closed o subcontrato de dados de pré-treino e tokenizer BPE congelado."""
    if not isinstance(contract, PretrainingDataTokenizerContract):
        raise ExperimentContractError(
            "Contrato de pré-treino deve ser instância válida de PretrainingDataTokenizerContract.",
            reason="invalid_pretraining_data_contract",
            invariant="F0-I03",
        )
    if not isinstance(require_gpai_provenance, bool):
        raise ExperimentContractError(
            f"require_gpai_provenance deve ser booleano explícito: {require_gpai_provenance!r}",
            reason="invalid_require_gpai_provenance",
            invariant="F0-I03",
        )
    canonical = contract.to_canonical_dict()
    if require_gpai_provenance:
        validate_gpai_training_data_provenance(
            contract.training_data_provenance,
            contract.data_card,
        )

    if eval_texts_by_suite is None:
        return
    if not isinstance(eval_texts_by_suite, Mapping):
        raise ExperimentContractError(
            "eval_texts_by_suite deve ser um mapeamento de suíte para textos de avaliação.",
            reason="invalid_eval_texts_by_suite",
            invariant="F0-I03",
        )
    if isinstance(pretraining_texts, (str, bytes)) or not isinstance(pretraining_texts, Sequence):
        raise ExperimentContractError(
            "pretraining_texts deve ser sequência de textos de pré-treino.",
            reason="invalid_pretraining_texts",
            invariant="F0-I03",
        )

    contamination_cfg = canonical["contamination_filter"]
    excluded_suites = {suite.lower() for suite in contamination_cfg["eval_sets_excluded"]}
    ngram_size = int(contamination_cfg["ngram_size"])
    max_overlap_ratio = float(contamination_cfg["max_overlap_ratio"])

    train_ngrams: set[tuple[str, ...]] = set()
    train_short_texts: set[str] = set()
    for text in pretraining_texts:
        tokens = _normalize_contamination_tokens(text, "pretraining_text")
        if tokens:
            train_short_texts.add(" ".join(tokens))
            train_ngrams.update(_extract_token_ngrams(tokens, ngram_size))

    for suite_name, eval_texts in eval_texts_by_suite.items():
        clean_suite = _require_non_empty_str(suite_name, "eval_suite_name")
        if clean_suite.lower() not in excluded_suites:
            raise ExperimentContractError(
                f"Suíte de avaliação {clean_suite!r} não está coberta em eval_sets_excluded.",
                reason="uncovered_eval_suite",
                invariant="F0-I03",
            )
        if isinstance(eval_texts, (str, bytes)) or not isinstance(eval_texts, Sequence):
            raise ExperimentContractError(
                f"Textos da suíte {clean_suite!r} devem ser sequência de strings.",
                reason="invalid_eval_suite_texts",
                invariant="F0-I03",
            )

        eval_ngrams: set[tuple[str, ...]] = set()
        short_overlap_hits = 0
        for eval_text in eval_texts:
            tokens = _normalize_contamination_tokens(eval_text, f"eval_text[{clean_suite}]")
            if not tokens:
                continue
            if len(tokens) < ngram_size:
                if " ".join(tokens) in train_short_texts:
                    short_overlap_hits += 1
            else:
                eval_ngrams.update(_extract_token_ngrams(tokens, ngram_size))

        if short_overlap_hits > 0:
            raise ExperimentContractError(
                f"Contaminação exata detectada contra a suíte {clean_suite!r} "
                f"({short_overlap_hits} amostras sobrepostas).",
                reason="pretraining_eval_contamination_detected",
                invariant="F0-I03",
            )
        if eval_ngrams:
            shared_ngrams = train_ngrams & eval_ngrams
            overlap_ratio = len(shared_ngrams) / len(eval_ngrams)
            if (max_overlap_ratio == 0.0 and shared_ngrams) or overlap_ratio > max_overlap_ratio:
                raise ExperimentContractError(
                    f"Contaminação de {ngram_size}-gramas detectada contra a suíte "
                    f"{clean_suite!r} (shared={len(shared_ngrams)}, "
                    f"ratio={overlap_ratio:.6f}, max={max_overlap_ratio:.6f}).",
                    reason="pretraining_eval_contamination_detected",
                    invariant="F0-I03",
                )


@dataclass(frozen=True)
class ShardVerificationReport:
    """Relatório determinístico da verificação offline em disco de shards de pré-treino (Fase F1).

    Consolida a métrica por item/documento (`eval_contamination_rate_pct` e
    `suite_contamination_rates_pct`), integridade SHA-256, deduplicação MinHash/LSH
    e estado de pinagem formal (`pin_id`, `pin_path`, `passed`, `reasons`).
    """

    verified_shards: tuple[str, ...]
    duplicate_pairs_detected: int
    eval_contamination_rate_pct: float
    report_digest: str
    contract_digest: str = ""
    shard_digests: Mapping[str, str] = field(default_factory=dict)
    suite_contamination_rates_pct: Mapping[str, float] = field(default_factory=dict)
    documents_scanned: int = 0
    contaminated_eval_items: int = 0
    total_eval_items: int = 0
    total_tokens: int = 0
    eval_suites_checked: tuple[str, ...] = ()
    ngram_size: int | None = None
    contaminated_shards: tuple[str, ...] = ()
    hash_mismatches: tuple[str, ...] = ()
    missing_shards: tuple[str, ...] = ()
    pin_id: str | None = None
    pin_path: str | None = None
    passed: bool | None = None
    reasons: tuple[str, ...] = ()

    def to_canonical_dict(self) -> dict[str, Any]:
        contamination_pct = _require_finite_number(
            self.eval_contamination_rate_pct,
            "eval_contamination_rate_pct",
            min_value=0.0,
        )
        if contamination_pct > 100.0:
            raise ExperimentContractError(
                "eval_contamination_rate_pct deve estar no intervalo [0, 100]: "
                f"{self.eval_contamination_rate_pct!r}",
                reason="invalid_eval_contamination_rate_pct",
                invariant="F0-I03",
            )
        canonical: dict[str, Any] = {
            "contaminated_eval_items": _require_strict_non_neg_int(
                self.contaminated_eval_items, "contaminated_eval_items"
            ),
            "contract_digest": str(self.contract_digest).strip().lower(),
            "documents_scanned": _require_strict_non_neg_int(
                self.documents_scanned, "documents_scanned"
            ),
            "duplicate_pairs_detected": _require_strict_non_neg_int(
                self.duplicate_pairs_detected, "duplicate_pairs_detected"
            ),
            "eval_contamination_rate_pct": round(contamination_pct, 6),
            "shard_digests": {
                str(shard_id): str(digest).strip().lower()
                for shard_id, digest in sorted(self.shard_digests.items())
            },
            "suite_contamination_rates_pct": {
                str(suite_name): round(float(rate), 6)
                for suite_name, rate in sorted(self.suite_contamination_rates_pct.items())
            },
            "total_eval_items": _require_strict_non_neg_int(
                self.total_eval_items, "total_eval_items"
            ),
            "verified_shards": sorted(
                _require_non_empty_str(shard_id, "verified_shard")
                for shard_id in self.verified_shards
            ),
        }
        if self.total_tokens:
            canonical["total_tokens"] = _require_strict_non_neg_int(
                self.total_tokens, "total_tokens"
            )
        if self.eval_suites_checked:
            canonical["eval_suites_checked"] = sorted(
                _require_non_empty_str(suite, "eval_suite_checked")
                for suite in self.eval_suites_checked
            )
        if self.ngram_size is not None:
            canonical["ngram_size"] = _require_strict_pos_int(
                self.ngram_size, "ngram_size", min_value=3
            )
        if self.contaminated_shards:
            canonical["contaminated_shards"] = sorted(
                _require_non_empty_str(shard, "contaminated_shard")
                for shard in self.contaminated_shards
            )
        if self.hash_mismatches:
            canonical["hash_mismatches"] = sorted(
                _require_non_empty_str(shard, "hash_mismatch") for shard in self.hash_mismatches
            )
        if self.missing_shards:
            canonical["missing_shards"] = sorted(
                _require_non_empty_str(shard, "missing_shard") for shard in self.missing_shards
            )
        if self.pin_id is not None:
            canonical["pin_id"] = _require_non_empty_str(self.pin_id, "pin_id")
        if self.pin_path is not None:
            canonical["pin_path"] = _require_non_empty_str(self.pin_path, "pin_path")
        if self.passed is not None:
            if not isinstance(self.passed, bool):
                raise ExperimentContractError(
                    f"passed deve ser booleano explícito: {self.passed!r}",
                    reason="invalid_passed",
                    invariant="F0-I03",
                )
            canonical["passed"] = self.passed
        if self.reasons:
            canonical["reasons"] = sorted(
                _require_non_empty_str(reason, "reason") for reason in self.reasons
            )
        return canonical

    def compute_digest(self) -> str:
        return hashlib.sha256(
            SHARD_VERIFICATION_REPORT_DOMAIN + canonical_json_bytes(self.to_canonical_dict())
        ).hexdigest()


def verify_pretraining_shards_on_disk(
    contract: PretrainingDataTokenizerContract,
    shard_paths: Mapping[str, str | os.PathLike[str]],
    *,
    benchmark_suite_paths: (
        Sequence[str | os.PathLike[str]] | Mapping[str, str | os.PathLike[str]] | None
    ) = None,
    chunk_size_bytes: int = 65_536,
    pin_path: str | os.PathLike[str] | None = None,
    manifest: ExperimentManifest | None = None,
    fail_closed: bool = True,
) -> ShardVerificationReport:
    """Verifica fail-closed shards de pré-treino em disco (SHA-256, MinHash/LSH, contaminação F2/F6 e pinagem)."""
    from arkhe_runtime.pretraining_shard_verifier import verify_pretraining_shards_on_disk_impl

    return verify_pretraining_shards_on_disk_impl(
        contract,
        shard_paths,
        benchmark_suite_paths=benchmark_suite_paths,
        chunk_size_bytes=chunk_size_bytes,
        pin_path=pin_path,
        manifest=manifest,
        fail_closed=fail_closed,
    )


@dataclass(frozen=True)
class OperationalLimits:
    """Limites operacionais explícitos de orçamento, checkpoint, rollback e autorização."""

    max_budget_usd: float
    max_wall_time_secs: float
    checkpoint_policy: str
    rollback_policy: str
    authorization_scope: tuple[str, ...] = ()

    def to_canonical_dict(self) -> dict[str, Any]:
        scopes = tuple(
            sorted(
                _require_non_empty_str(s, "authorization_scope") for s in self.authorization_scope
            )
        )
        forbidden = sorted(set(scopes) & FORBIDDEN_AUTO_GRANT_AUTHORITIES)
        if forbidden:
            raise ScopeAuthorityViolationError(
                f"Limites operacionais não podem conceder autoridade proibida: {', '.join(forbidden)}",
                reason="forbidden_authorization_scope",
                invariant="F0-I07",
            )
        return {
            "authorization_scope": list(scopes),
            "checkpoint_policy": _require_non_empty_str(
                self.checkpoint_policy, "checkpoint_policy"
            ),
            "max_budget_usd": round(
                _require_finite_number(self.max_budget_usd, "max_budget_usd", min_value=0.0), 6
            ),
            "max_wall_time_secs": round(
                _require_finite_number(
                    self.max_wall_time_secs, "max_wall_time_secs", strictly_positive=True
                ),
                6,
            ),
            "rollback_policy": _require_non_empty_str(self.rollback_policy, "rollback_policy"),
        }


@dataclass(frozen=True)
class EnvironmentIdentity:
    """Identidade imutável de runtime, hardware e limites operacionais (F0-I03)."""

    runtime_digest: str
    hardware_spec: str
    hardware_digest: str
    limits: OperationalLimits

    def to_canonical_dict(self) -> dict[str, Any]:
        if not isinstance(self.limits, OperationalLimits):
            raise ExperimentContractError(
                "EnvironmentIdentity exige OperationalLimits explícito.",
                reason="invalid_operational_limits",
                invariant="F0-I03",
            )
        return {
            "hardware_digest": _require_hex(self.hardware_digest, 64, "hardware_digest"),
            "hardware_spec": _require_non_empty_str(self.hardware_spec, "hardware_spec"),
            "limits": self.limits.to_canonical_dict(),
            "runtime_digest": _require_hex(self.runtime_digest, 64, "runtime_digest"),
        }

    def combined_digest(self) -> str:
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class ActorIdentity:
    """Identidade e separação de processo/credencial de executor ou avaliador (F0-I04)."""

    actor_id: str
    role: Literal["executor", "evaluator"]
    version: str
    credential_id: str
    process_id: str

    def to_canonical_dict(self) -> dict[str, Any]:
        if self.role not in ("executor", "evaluator"):
            raise ExperimentContractError(
                f"Papel de ator inválido: {self.role!r}",
                reason="invalid_actor_role",
                invariant="F0-I04",
            )
        return {
            "actor_id": _require_non_empty_str(self.actor_id, "actor_id"),
            "credential_id": _require_non_empty_str(self.credential_id, "credential_id"),
            "process_id": _require_non_empty_str(self.process_id, "process_id"),
            "role": self.role,
            "version": _require_non_empty_str(self.version, "actor_version"),
        }

    def identity_digest(self) -> str:
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class AcceptanceCriteria:
    """Critérios explícitos de aprovação e refutação pré-registrados (F0-I02, F0-I07, F0-I10)."""

    protocol_id: str
    protocol_version: str
    approval_conditions: tuple[str, ...]
    refutation_conditions: tuple[str, ...]
    declared_scope: str
    allows_global_agi_claim: bool = False
    grants_execution_authority: bool = False
    thresholds: Mapping[str, float] = field(default_factory=dict)

    def to_canonical_dict(self) -> dict[str, Any]:
        if not self.approval_conditions:
            raise ExperimentContractError(
                "AcceptanceCriteria exige ao menos um critério explícito de aprovação.",
                reason="empty_approval_conditions",
                invariant="F0-I10",
            )
        if not self.refutation_conditions:
            raise ExperimentContractError(
                "AcceptanceCriteria exige ao menos um falsificador/critério de refutação (F0-I10).",
                reason="empty_refutation_conditions",
                invariant="F0-I10",
            )
        if self.allows_global_agi_claim:
            raise ScopeAuthorityViolationError(
                "Critérios de tarefa técnica não podem autorizar declaração global de AGI (F0-I02).",
                reason="global_agi_claim_blocked",
                invariant="F0-I02",
            )
        if self.grants_execution_authority:
            raise ScopeAuthorityViolationError(
                "Validação de capacidade não pode conceder autoridade de execução (F0-I07).",
                reason="capability_does_not_grant_authority",
                invariant="F0-I07",
            )
        if not isinstance(self.thresholds, Mapping):
            raise ExperimentContractError(
                "thresholds deve ser um mapeamento de nomes para limiares numéricos finitos.",
                reason="invalid_thresholds",
                invariant="F0-I10",
            )
        canonical: dict[str, Any] = {
            "allows_global_agi_claim": False,
            "approval_conditions": sorted(
                _require_non_empty_str(c, "approval_condition") for c in self.approval_conditions
            ),
            "declared_scope": _require_non_empty_str(self.declared_scope, "declared_scope"),
            "grants_execution_authority": False,
            "protocol_id": _require_non_empty_str(self.protocol_id, "protocol_id"),
            "protocol_version": _require_non_empty_str(self.protocol_version, "protocol_version"),
            "refutation_conditions": sorted(
                _require_non_empty_str(c, "refutation_condition")
                for c in self.refutation_conditions
            ),
        }
        if self.thresholds:
            canonical["thresholds"] = {
                _require_non_empty_str(k, "threshold_key"): round(
                    _require_finite_number(v, f"thresholds.{k}"), 6
                )
                for k, v in sorted(self.thresholds.items())
            }
        return canonical

    def criteria_digest(self) -> str:
        """Retorna o digest SHA-256 canônico dos critérios e limiares pré-registrados."""
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class DependencyGraph:
    """Grafo determinístico das seis entradas críticas para invalidação transitiva (F0-I06)."""

    model_digest: str
    code_digest: str
    prompt_config_digest: str
    dataset_seed_digest: str
    environment_digest: str
    evaluator_digest: str

    def to_canonical_dict(self) -> dict[str, str]:
        return {
            "code_digest": _require_hex(self.code_digest, 64, "code_digest"),
            "dataset_seed_digest": _require_hex(
                self.dataset_seed_digest, 64, "dataset_seed_digest"
            ),
            "environment_digest": _require_hex(self.environment_digest, 64, "environment_digest"),
            "evaluator_digest": _require_hex(self.evaluator_digest, 64, "evaluator_digest"),
            "model_digest": _require_hex(self.model_digest, 64, "model_digest"),
            "prompt_config_digest": _require_hex(
                self.prompt_config_digest, 64, "prompt_config_digest"
            ),
        }

    def root_digest(self) -> str:
        return sha256_canonical(self.to_canonical_dict())

    def diff(self, other: DependencyGraph) -> tuple[str, ...]:
        left = self.to_canonical_dict()
        right = other.to_canonical_dict()
        return tuple(field for field in DEPENDENCY_FIELDS if left[field] != right[field])


@dataclass(frozen=True)
class LatencyBudgetSpec:
    """Orçamento de latência pré-registrado e travado no manifesto F1 (p95_ms <= p99_ms)."""

    p95_ms: float
    p99_ms: float

    def validate(self) -> None:
        p95 = _require_finite_number(
            self.p95_ms,
            "latency_budget_ms.p95_ms",
            strictly_positive=True,
        )
        p99 = _require_finite_number(
            self.p99_ms,
            "latency_budget_ms.p99_ms",
            strictly_positive=True,
        )
        if p99 < p95:
            raise ExperimentContractError(
                f"LatencyBudgetSpec inválido: p99_ms ({p99}) deve ser >= p95_ms ({p95}).",
                reason="invalid_latency_budget_ordering",
                invariant="F0-I03",
            )

    def to_canonical_dict(self) -> dict[str, float]:
        self.validate()
        return {
            "p95_ms": round(float(self.p95_ms), 6),
            "p99_ms": round(float(self.p99_ms), 6),
        }

    def canonical_digest(self) -> str:
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class HumanoidEnvelopePrereg:
    """Perfil imutável de pré-registro do envelope operacional em tempo real humanóide (F1).

    Trava os dois orçamentos independentes da especificação canônica humanóide
    (`docs/humanoid/architecture-spec-v1.md` §4 e §7):
    - Loop proprioceptivo 1 kHz: `control_loop_max_ms <= 1.0` ms (`PC-3`);
    - Pipeline de percepção assíncrono: `14.0 <= perception_min_ms <= perception_max_ms <= 25.0` ms;
    - Caminho crítico de autorização no broker: `aae_p99_max_us <= 100.0` us (`AAE-6`).
    """

    control_loop_max_ms: float = HUMANOID_CONTROL_LOOP_MAX_MS
    perception_min_ms: float = HUMANOID_PERCEPTION_MIN_MS
    perception_max_ms: float = HUMANOID_PERCEPTION_MAX_MS
    aae_p99_max_us: float = HUMANOID_AAE_P99_MAX_US
    schema_version: str = HUMANOID_ENVELOPE_PREREG_SCHEMA_VERSION

    @property
    def control_loop_max_us(self) -> float:
        """Retorna o teto do loop de controle 1 kHz em microssegundos."""
        return round(float(self.control_loop_max_ms) * 1000.0, 6)

    def validate(self) -> None:
        """Valida em modo fail-closed os limites normativos do envelope humanóide."""
        if self.schema_version != HUMANOID_ENVELOPE_PREREG_SCHEMA_VERSION:
            raise ExperimentContractError(
                f"schema_version não suportada no HumanoidEnvelopePrereg: {self.schema_version!r}",
                reason="unsupported_humanoid_envelope_schema_version",
                invariant="F0-I03",
            )
        control_loop_ms = _require_finite_number(
            self.control_loop_max_ms,
            "humanoid_envelope_prereg.control_loop_max_ms",
            strictly_positive=True,
        )
        perception_min_ms = _require_finite_number(
            self.perception_min_ms,
            "humanoid_envelope_prereg.perception_min_ms",
            strictly_positive=True,
        )
        perception_max_ms = _require_finite_number(
            self.perception_max_ms,
            "humanoid_envelope_prereg.perception_max_ms",
            strictly_positive=True,
        )
        aae_p99_us = _require_finite_number(
            self.aae_p99_max_us,
            "humanoid_envelope_prereg.aae_p99_max_us",
            strictly_positive=True,
        )
        if control_loop_ms > HUMANOID_CONTROL_LOOP_MAX_MS:
            raise PosthocMetricRedefinitionError(
                f"Relaxamento normativo rejeitado em fail-closed: control_loop_max_ms "
                f"({control_loop_ms:.6f} ms) excede o teto de 1 kHz "
                f"({HUMANOID_CONTROL_LOOP_MAX_MS:.6f} ms).",
                reason="humanoid_control_loop_budget_relaxed",
            )
        if perception_min_ms < HUMANOID_PERCEPTION_MIN_MS:
            raise PosthocMetricRedefinitionError(
                f"Relaxamento normativo rejeitado em fail-closed: perception_min_ms "
                f"({perception_min_ms:.6f} ms) abaixo do piso assíncrono "
                f"({HUMANOID_PERCEPTION_MIN_MS:.6f} ms).",
                reason="humanoid_perception_min_budget_relaxed",
            )
        if perception_max_ms > HUMANOID_PERCEPTION_MAX_MS:
            raise PosthocMetricRedefinitionError(
                f"Relaxamento normativo rejeitado em fail-closed: perception_max_ms "
                f"({perception_max_ms:.6f} ms) excede o teto assíncrono "
                f"({HUMANOID_PERCEPTION_MAX_MS:.6f} ms).",
                reason="humanoid_perception_max_budget_relaxed",
            )
        if perception_max_ms < perception_min_ms:
            raise ExperimentContractError(
                f"Janela de percepção inválida no HumanoidEnvelopePrereg: "
                f"perception_max_ms ({perception_max_ms:.6f}) deve ser >= "
                f"perception_min_ms ({perception_min_ms:.6f}).",
                reason="invalid_humanoid_perception_window",
                invariant="F0-I03",
            )
        if aae_p99_us > HUMANOID_AAE_P99_MAX_US:
            raise PosthocMetricRedefinitionError(
                f"Relaxamento normativo rejeitado em fail-closed: aae_p99_max_us "
                f"({aae_p99_us:.6f} us) excede o teto normativo AAE-6 "
                f"({HUMANOID_AAE_P99_MAX_US:.6f} us).",
                reason="humanoid_aae_p99_budget_relaxed",
            )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística vinculável ao hash do manifesto."""
        self.validate()
        return {
            "aae_p99_max_us": round(float(self.aae_p99_max_us), 6),
            "control_loop_max_ms": round(float(self.control_loop_max_ms), 6),
            "perception_max_ms": round(float(self.perception_max_ms), 6),
            "perception_min_ms": round(float(self.perception_min_ms), 6),
            "schema_version": self.schema_version,
        }

    def canonical_digest(self) -> str:
        """Retorna o digest SHA-256 canônico do perfil HumanoidEnvelopePrereg."""
        return sha256_canonical(self.to_canonical_dict())


DEFAULT_HUMANOID_ENVELOPE_PREREG = HumanoidEnvelopePrereg()


def verify_humanoid_envelope_prereg(
    manifest: ExperimentManifest,
    *,
    candidate_envelope: HumanoidEnvelopePrereg | None = None,
    expected_manifest_digest: str | None = None,
    observed_control_loop_ms: float | None = None,
    observed_perception_ms: float | None = None,
    observed_aae_p99_us: float | None = None,
) -> HumanoidEnvelopePrereg:
    """Verifica fail-closed o perfil `HumanoidEnvelopePrereg` vinculado ao manifesto F1.

    Rejeita com `PosthocMetricRedefinitionError` qualquer tentativa de relaxamento
    post hoc dos limites pré-registrados, divergência do hash canônico do manifesto
    ou violação dos critérios explícitos de refutação em tempo real.
    """
    if not isinstance(manifest, ExperimentManifest):
        raise PosthocMetricRedefinitionError(
            "ExperimentManifest válido é obrigatório para verificar HumanoidEnvelopePrereg.",
            reason="missing_humanoid_envelope_manifest",
        )
    if manifest.humanoid_envelope_prereg is None:
        raise PosthocMetricRedefinitionError(
            "Manifesto F1 não trava um perfil HumanoidEnvelopePrereg pré-registrado.",
            reason="missing_humanoid_envelope_prereg",
        )
    if not isinstance(manifest.humanoid_envelope_prereg, HumanoidEnvelopePrereg):
        raise PosthocMetricRedefinitionError(
            "humanoid_envelope_prereg deve ser uma instância válida de HumanoidEnvelopePrereg, "
            f"recebido {type(manifest.humanoid_envelope_prereg).__name__}.",
            reason="invalid_humanoid_envelope_prereg",
        )

    manifest.validate()
    locked = manifest.humanoid_envelope_prereg

    if expected_manifest_digest is not None:
        expected_hex = _require_hex(expected_manifest_digest, 64, "expected_manifest_digest")
        actual_digest = manifest.artifact_digest()
        if actual_digest != expected_hex:
            raise PosthocMetricRedefinitionError(
                "Hash canônico do manifesto diverge do pré-registro congelado "
                "(adulteração ou relaxamento post hoc detectado).",
                reason="humanoid_manifest_digest_mismatch",
            )

    if candidate_envelope is not None:
        if not isinstance(candidate_envelope, HumanoidEnvelopePrereg):
            raise PosthocMetricRedefinitionError(
                "candidate_envelope deve ser uma instância válida de HumanoidEnvelopePrereg, "
                f"recebido {type(candidate_envelope).__name__}.",
                reason="invalid_humanoid_envelope_prereg",
            )
        candidate_envelope.validate()
        if candidate_envelope.control_loop_max_ms > locked.control_loop_max_ms:
            raise PosthocMetricRedefinitionError(
                f"Relaxamento post hoc rejeitado em fail-closed: control_loop_max_ms "
                f"({candidate_envelope.control_loop_max_ms:.6f} ms) > pré-registrado "
                f"({locked.control_loop_max_ms:.6f} ms).",
                reason="posthoc_humanoid_control_loop_relaxed",
            )
        if candidate_envelope.perception_min_ms < locked.perception_min_ms:
            raise PosthocMetricRedefinitionError(
                f"Relaxamento post hoc rejeitado em fail-closed: perception_min_ms "
                f"({candidate_envelope.perception_min_ms:.6f} ms) < pré-registrado "
                f"({locked.perception_min_ms:.6f} ms).",
                reason="posthoc_humanoid_perception_window_relaxed",
            )
        if candidate_envelope.perception_max_ms > locked.perception_max_ms:
            raise PosthocMetricRedefinitionError(
                f"Relaxamento post hoc rejeitado em fail-closed: perception_max_ms "
                f"({candidate_envelope.perception_max_ms:.6f} ms) > pré-registrado "
                f"({locked.perception_max_ms:.6f} ms).",
                reason="posthoc_humanoid_perception_window_relaxed",
            )
        if candidate_envelope.aae_p99_max_us > locked.aae_p99_max_us:
            raise PosthocMetricRedefinitionError(
                f"Relaxamento post hoc rejeitado em fail-closed: aae_p99_max_us "
                f"({candidate_envelope.aae_p99_max_us:.6f} us) > pré-registrado "
                f"({locked.aae_p99_max_us:.6f} us).",
                reason="posthoc_humanoid_aae_p99_relaxed",
            )
        if candidate_envelope.canonical_digest() != locked.canonical_digest():
            raise PosthocMetricRedefinitionError(
                "Redefinição post hoc de HumanoidEnvelopePrereg rejeitada em fail-closed "
                "(digest canônico diverge do manifesto pré-registrado).",
                reason="posthoc_humanoid_envelope_redefinition_rejected",
            )

    if observed_control_loop_ms is not None:
        obs_ctrl = _require_finite_number(
            observed_control_loop_ms,
            "observed_control_loop_ms",
            min_value=0.0,
        )
        if obs_ctrl > locked.control_loop_max_ms:
            raise PosthocMetricRedefinitionError(
                f"Critério explícito de refutação violado: loop de controle 1 kHz observou "
                f"{obs_ctrl:.6f} ms > teto pré-registrado {locked.control_loop_max_ms:.6f} ms.",
                reason="humanoid_control_loop_refutation_triggered",
            )

    if observed_perception_ms is not None:
        obs_perc = _require_finite_number(
            observed_perception_ms,
            "observed_perception_ms",
            min_value=0.0,
        )
        if obs_perc < locked.perception_min_ms or obs_perc > locked.perception_max_ms:
            raise PosthocMetricRedefinitionError(
                f"Critério explícito de refutação violado: percepção assíncrona observou "
                f"{obs_perc:.6f} ms fora da janela pré-registrada "
                f"[{locked.perception_min_ms:.6f}, {locked.perception_max_ms:.6f}] ms.",
                reason="humanoid_perception_window_refutation_triggered",
            )

    if observed_aae_p99_us is not None:
        obs_aae = _require_finite_number(
            observed_aae_p99_us,
            "observed_aae_p99_us",
            min_value=0.0,
        )
        if obs_aae > locked.aae_p99_max_us:
            raise PosthocMetricRedefinitionError(
                f"Critério explícito de refutação violado: caminho crítico AAE-6 observou "
                f"p99 {obs_aae:.6f} us > teto pré-registrado {locked.aae_p99_max_us:.6f} us.",
                reason="humanoid_aae_p99_refutation_triggered",
            )

    return locked


@dataclass(frozen=True)
class ExperimentManifest:
    """Manifesto imutável de experimento e artefato da Fase F1."""

    experiment_id: str
    model: ModelIdentity
    code: CodeIdentity
    prompt_config: PromptConfigIdentity
    dataset: DatasetIdentity
    environment: EnvironmentIdentity
    executor: ActorIdentity
    evaluator: ActorIdentity
    criteria: AcceptanceCriteria
    created_at: int
    schema_version: str = EXPERIMENT_CONTRACT_SCHEMA_VERSION
    pretraining_data_contract: PretrainingDataTokenizerContract | None = None
    is_pretraining: bool = False
    pretraining_arch_contract: PretrainingArchitectureOptimizerContract | None = None
    pin_id: str | None = None
    cognitive_prereg_contract: CognitivePreregContract | None = None
    latency_budget_ms: LatencyBudgetSpec | None = None
    humanoid_envelope_prereg: HumanoidEnvelopePrereg | None = None
    harness_attribution: HarnessAttributionSummary | None = None
    algorithm_card: AlgorithmCardV1 | None = None
    is_gpai_promotion: bool = False
    training_data_provenance: tuple[TrainingDataProvenanceRecord, ...] = ()
    versioned_data_card: VersionedDataCard | None = None
    generalization_hypothesis: GeneralizationHypothesis | None = None

    def validate(
        self,
        *,
        require_measured_mup_evidence: bool = True,
        require_measured_tokenizer_fertility: bool = False,
        require_gpai_data_provenance: bool = False,
    ) -> None:
        if self.schema_version != EXPERIMENT_CONTRACT_SCHEMA_VERSION:
            raise ExperimentContractError(
                f"schema_version não suportada: {self.schema_version!r}",
                reason="unsupported_schema_version",
                invariant="F0-I03",
            )
        if not isinstance(self.is_pretraining, bool):
            raise ExperimentContractError(
                f"is_pretraining deve ser booleano explícito: {self.is_pretraining!r}",
                reason="invalid_is_pretraining",
                invariant="F0-I03",
            )
        if not isinstance(require_measured_mup_evidence, bool):
            raise ExperimentContractError(
                "require_measured_mup_evidence deve ser booleano explícito: "
                f"{require_measured_mup_evidence!r}",
                reason="invalid_require_measured_mup_evidence",
                invariant="F0-I03",
            )
        if not isinstance(require_measured_tokenizer_fertility, bool):
            raise ExperimentContractError(
                "require_measured_tokenizer_fertility deve ser booleano explícito: "
                f"{require_measured_tokenizer_fertility!r}",
                reason="invalid_require_measured_tokenizer_fertility",
                invariant="F0-I03",
            )
        _require_non_empty_str(self.experiment_id, "experiment_id")
        _require_strict_non_neg_int(self.created_at, "created_at")
        model_canonical = self.model.to_canonical_dict()
        self.code.to_canonical_dict()
        self.prompt_config.to_canonical_dict()
        self.dataset.to_canonical_dict()
        self.environment.to_canonical_dict()
        self.criteria.to_canonical_dict()
        assert_independent_evaluator(self.executor, self.evaluator)
        manifest_pin_id = (
            _require_non_empty_str(self.pin_id, "pin_id") if self.pin_id is not None else None
        )
        model_pin_id = model_canonical.get("pin_id")
        if (
            manifest_pin_id is not None
            and model_pin_id is not None
            and manifest_pin_id != model_pin_id
        ):
            raise ExperimentContractError(
                f"pin_id do manifesto ({manifest_pin_id!r}) diverge de model.pin_id "
                f"({model_pin_id!r}).",
                reason="model_pin_id_mismatch",
                invariant="F0-I03",
            )
        effective_pin_id = manifest_pin_id if manifest_pin_id is not None else model_pin_id
        if (self.is_pretraining or self.pretraining_data_contract is not None) and (
            effective_pin_id is not None and _is_unpinned_model_pin(effective_pin_id)
        ):
            raise ExperimentContractError(
                "Manifesto de pré-treino não pode referenciar pin_id='unpinned' "
                "ou models/pins/unpinned.toml.",
                reason="unpinned_model_pin_rejected",
                invariant="F0-I03",
            )
        if self.is_pretraining and self.pretraining_data_contract is None:
            raise ExperimentContractError(
                "Experimento de pré-treino exige PretrainingDataTokenizerContract explícito.",
                reason="missing_pretraining_data_contract",
                invariant="F0-I03",
            )
        if self.pretraining_data_contract is not None:
            if (
                self.is_pretraining
                and require_measured_tokenizer_fertility
                and isinstance(self.pretraining_data_contract, PretrainingDataTokenizerContract)
                and isinstance(self.pretraining_data_contract.tokenizer, FrozenBpeTokenizerSpec)
                and (
                    self.pretraining_data_contract.tokenizer.measured_from_report is not True
                    or self.pretraining_data_contract.tokenizer.fertility_report_digest is None
                )
            ):
                raise ExperimentContractError(
                    "Manifesto de pré-treino exige FrozenBpeTokenizerSpec construído via "
                    "from_measured_report() com fertility_report_digest íntegro "
                    "(fertilidade pt-BR autodeclarada é rejeitada fail-closed).",
                    reason=UNMEASURED_TOKENIZER_FERTILITY_REASON,
                    invariant="F0-I03",
                )
            validate_pretraining_data_contract(self.pretraining_data_contract)
        if self.pretraining_arch_contract is not None:
            from arkhe_runtime.pretraining_arch_contract import (
                validate_arch_optimizer_contract,
            )

            validate_arch_optimizer_contract(
                self.pretraining_arch_contract,
                require_measured_mup_evidence=(
                    self.is_pretraining and require_measured_mup_evidence
                ),
            )
        if self.cognitive_prereg_contract is not None:
            verify_cognitive_prereg_contract(
                self.cognitive_prereg_contract,
                expected_experiment_id=self.experiment_id.strip(),
            )
        if self.latency_budget_ms is not None:
            if not isinstance(self.latency_budget_ms, LatencyBudgetSpec):
                raise ExperimentContractError(
                    "latency_budget_ms deve ser uma instância válida de LatencyBudgetSpec, "
                    f"recebido {type(self.latency_budget_ms).__name__}.",
                    reason="invalid_latency_budget_spec",
                    invariant="F0-I03",
                )
            self.latency_budget_ms.validate()
        if self.humanoid_envelope_prereg is not None:
            if not isinstance(self.humanoid_envelope_prereg, HumanoidEnvelopePrereg):
                raise ExperimentContractError(
                    "humanoid_envelope_prereg deve ser uma instância válida de "
                    "HumanoidEnvelopePrereg, "
                    f"recebido {type(self.humanoid_envelope_prereg).__name__}.",
                    reason="invalid_humanoid_envelope_prereg",
                    invariant="F0-I03",
                )
            self.humanoid_envelope_prereg.validate()
        if self.harness_attribution is not None:
            if not isinstance(self.harness_attribution, HarnessAttributionSummary):
                raise HarnessAttributionError(
                    "harness_attribution deve ser uma instância válida de "
                    "HarnessAttributionSummary, "
                    f"recebido {type(self.harness_attribution).__name__}.",
                    reason="invalid_harness_attribution",
                )
            self.harness_attribution.validate()
        if not isinstance(self.is_gpai_promotion, bool):
            raise ExperimentContractError(
                f"is_gpai_promotion deve ser booleano explícito: {self.is_gpai_promotion!r}",
                reason="invalid_is_gpai_promotion",
                invariant="F0-I03",
            )
        if not isinstance(require_gpai_data_provenance, bool):
            raise ExperimentContractError(
                "require_gpai_data_provenance deve ser booleano explícito: "
                f"{require_gpai_data_provenance!r}",
                reason="invalid_require_gpai_data_provenance",
                invariant="F0-I03",
            )
        if self.algorithm_card is not None:
            from arkhe_runtime.aaca_algorithm_card import validate_algorithm_card

            validate_algorithm_card(self.algorithm_card)
        if self.generalization_hypothesis is not None:
            if not isinstance(self.generalization_hypothesis, GeneralizationHypothesis):
                raise GeneralizationGateError(
                    "generalization_hypothesis deve ser uma instância válida de "
                    "GeneralizationHypothesis, "
                    f"recebido {type(self.generalization_hypothesis).__name__}.",
                    reason="invalid_generalization_hypothesis",
                )
            self.generalization_hypothesis.validate()
            if self.generalization_hypothesis.experiment_id.strip() != self.experiment_id.strip():
                raise GeneralizationGateError(
                    "generalization_hypothesis.experiment_id diverge de "
                    f"ExperimentManifest.experiment_id ({self.experiment_id.strip()!r}).",
                    reason="generalization_hypothesis_experiment_mismatch",
                )

        effective_provenance = (
            self.training_data_provenance
            if self.training_data_provenance
            else (
                self.pretraining_data_contract.training_data_provenance
                if self.pretraining_data_contract is not None
                else ()
            )
        )
        effective_data_card = (
            self.versioned_data_card
            if self.versioned_data_card is not None
            else (
                self.pretraining_data_contract.data_card
                if self.pretraining_data_contract is not None
                else None
            )
        )
        if self.is_gpai_promotion or require_gpai_data_provenance:
            validate_gpai_training_data_provenance(effective_provenance, effective_data_card)
        else:
            if self.training_data_provenance:
                for record in self.training_data_provenance:
                    if not isinstance(record, TrainingDataProvenanceRecord):
                        raise ExperimentContractError(
                            "Cada entrada de training_data_provenance deve ser TrainingDataProvenanceRecord.",
                            reason="invalid_training_data_provenance_record",
                            invariant="F0-I03",
                        )
                    record.to_canonical_dict()
            if self.versioned_data_card is not None:
                if not isinstance(self.versioned_data_card, VersionedDataCard):
                    raise ExperimentContractError(
                        "versioned_data_card deve ser instância válida de VersionedDataCard.",
                        reason="invalid_versioned_data_card",
                        invariant="F0-I03",
                    )
                self.versioned_data_card.to_canonical_dict()

    def dependency_graph(self) -> DependencyGraph:
        self.validate()
        code_digest = self.code.code_digest
        if self.algorithm_card is not None:
            code_digest = sha256_canonical(
                {
                    "algorithm_card_digest": self.algorithm_card.canonical_digest(),
                    "code_digest": code_digest,
                }
            )
        dataset_seed_digest = self.dataset.combined_digest()
        if self.pretraining_data_contract is not None:
            dataset_seed_digest = sha256_canonical(
                {
                    "dataset_seed_digest": dataset_seed_digest,
                    "pretraining_data_contract_digest": (
                        self.pretraining_data_contract.canonical_digest()
                    ),
                }
            )
        if self.training_data_provenance or self.versioned_data_card is not None:
            gpai_binding: dict[str, Any] = {"dataset_seed_digest": dataset_seed_digest}
            if self.training_data_provenance:
                prov_canonical = sorted(
                    (rec.to_canonical_dict() for rec in self.training_data_provenance),
                    key=lambda item: (item["source"], item["license"]),
                )
                gpai_binding["training_data_provenance_digest"] = sha256_canonical(prov_canonical)
            if self.versioned_data_card is not None:
                gpai_binding["versioned_data_card_digest"] = (
                    self.versioned_data_card.canonical_digest()
                )
            dataset_seed_digest = sha256_canonical(gpai_binding)
        return DependencyGraph(
            model_digest=self.model.model_digest,
            code_digest=code_digest,
            prompt_config_digest=self.prompt_config.combined_digest(),
            dataset_seed_digest=dataset_seed_digest,
            environment_digest=self.environment.combined_digest(),
            evaluator_digest=self.evaluator.identity_digest(),
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        self.validate()
        dep_graph = self.dependency_graph()
        canonical: dict[str, Any] = {
            "code": self.code.to_canonical_dict(),
            "created_at": int(self.created_at),
            "criteria": self.criteria.to_canonical_dict(),
            "dataset": self.dataset.to_canonical_dict(),
            "dependency_graph": dep_graph.to_canonical_dict(),
            "dependency_root_digest": dep_graph.root_digest(),
            "environment": self.environment.to_canonical_dict(),
            "evaluator": self.evaluator.to_canonical_dict(),
            "executor": self.executor.to_canonical_dict(),
            "experiment_id": self.experiment_id.strip(),
            "model": self.model.to_canonical_dict(),
            "prompt_config": self.prompt_config.to_canonical_dict(),
            "schema_version": self.schema_version,
        }
        if self.pretraining_data_contract is not None:
            canonical["is_pretraining"] = self.is_pretraining
            canonical["pretraining_data_contract"] = (
                self.pretraining_data_contract.to_canonical_dict()
            )
            canonical["pretraining_data_contract_digest"] = (
                self.pretraining_data_contract.canonical_digest()
            )
        if self.pretraining_arch_contract is not None:
            canonical["pretraining_arch_contract"] = (
                self.pretraining_arch_contract.to_canonical_dict()
            )
        if self.pin_id is not None:
            canonical["pin_id"] = _require_non_empty_str(self.pin_id, "pin_id")
        if self.cognitive_prereg_contract is not None:
            canonical["cognitive_prereg_contract"] = (
                self.cognitive_prereg_contract.to_canonical_dict()
            )
            canonical["cognitive_prereg_contract_digest"] = (
                self.cognitive_prereg_contract.canonical_digest()
            )
        if self.latency_budget_ms is not None:
            canonical["latency_budget_ms"] = self.latency_budget_ms.to_canonical_dict()
        if self.harness_attribution is not None:
            canonical["harness_attribution"] = self.harness_attribution.to_canonical_dict()
            canonical["harness_attribution_digest"] = self.harness_attribution.canonical_digest()
        if self.humanoid_envelope_prereg is not None:
            canonical["humanoid_envelope_prereg"] = (
                self.humanoid_envelope_prereg.to_canonical_dict()
            )
            canonical["humanoid_envelope_prereg_digest"] = (
                self.humanoid_envelope_prereg.canonical_digest()
            )
        if self.algorithm_card is not None:
            canonical["algorithm_card"] = self.algorithm_card.to_canonical_dict()
            canonical["algorithm_card_digest"] = self.algorithm_card.canonical_digest()
        if self.is_gpai_promotion:
            canonical["is_gpai_promotion"] = True
        if self.training_data_provenance:
            prov_canonical = sorted(
                (rec.to_canonical_dict() for rec in self.training_data_provenance),
                key=lambda item: (item["source"], item["license"]),
            )
            canonical["training_data_provenance"] = prov_canonical
            canonical["training_data_provenance_digest"] = sha256_canonical(prov_canonical)
        if self.versioned_data_card is not None:
            canonical["versioned_data_card"] = self.versioned_data_card.to_canonical_dict()
            canonical["versioned_data_card_digest"] = self.versioned_data_card.canonical_digest()
        if self.generalization_hypothesis is not None:
            canonical["generalization_hypothesis"] = (
                self.generalization_hypothesis.to_canonical_dict()
            )
            canonical["generalization_hypothesis_digest"] = (
                self.generalization_hypothesis.canonical_digest()
            )
        return canonical

    def artifact_digest(self) -> str:
        return sha256_canonical(self.to_canonical_dict())

    def experiment_hash(self) -> str:
        """Retorna o digest SHA-256 canônico do contrato F1 de experimento (inclui subcontratos de pré-treino)."""
        return self.artifact_digest()


ExperimentContract = ExperimentManifest


@dataclass(frozen=True)
class ForecastRecord:
    """Previsão condicional separada de medições e vereditos (F0-I08)."""

    forecast_id: str
    experiment_id: str
    dependency_root_digest: str
    predicted_metric: str
    predicted_value: float
    confidence_interval: tuple[float, float]
    horizon_label: str
    issued_at: int
    kind: Literal["forecast"] = ArtifactKind.FORECAST.value


@dataclass(frozen=True)
class MeasurementRecord:
    """Medição empírica assinada pelo avaliador independente vinculada ao artefato (F0-I03, F0-I08)."""

    measurement_id: str
    task_id: str
    experiment_id: str
    artifact_digest: str
    dependency_root_digest: str
    metrics: Mapping[str, float]
    outcome: EvaluationOutcome
    measured_at: int
    expires_at: int
    evaluator: ActorIdentity
    receipt_hash: str
    evaluator_pubkey_hex: str
    signature_hex: str
    kind: Literal["measurement"] = ArtifactKind.MEASUREMENT.value
    reported_seeds: tuple[int, ...] = ()
    criteria_digest: str | None = None

    def signing_payload(self) -> dict[str, Any]:
        if self.kind != ArtifactKind.MEASUREMENT.value:
            raise EpistemicTypeViolationError(
                f"MeasurementRecord exige kind='measurement', recebido {self.kind!r}",
                reason="invalid_measurement_kind",
            )
        if not isinstance(self.outcome, EvaluationOutcome):
            raise EvidenceVerificationError(
                f"outcome inválido: {self.outcome!r}",
                reason="invalid_outcome",
            )
        if isinstance(self.reported_seeds, (str, bytes)) or not isinstance(
            self.reported_seeds, Sequence
        ):
            raise EvidenceVerificationError(
                "reported_seeds deve ser uma sequência de inteiros não negativos.",
                reason="invalid_reported_seeds",
                invariant="F0-I03",
            )
        normalized_seeds = sorted(
            {_require_strict_non_neg_int(seed, "reported_seed") for seed in self.reported_seeds}
        )
        payload: dict[str, Any] = {
            "artifact_digest": _require_hex(self.artifact_digest, 64, "artifact_digest"),
            "dependency_root_digest": _require_hex(
                self.dependency_root_digest, 64, "dependency_root_digest"
            ),
            "evaluator": self.evaluator.to_canonical_dict(),
            "evaluator_pubkey_hex": _require_hex(
                self.evaluator_pubkey_hex, 64, "evaluator_pubkey_hex"
            ),
            "experiment_id": _require_non_empty_str(self.experiment_id, "experiment_id"),
            "expires_at": _require_strict_non_neg_int(self.expires_at, "expires_at"),
            "kind": ArtifactKind.MEASUREMENT.value,
            "measured_at": _require_strict_non_neg_int(self.measured_at, "measured_at"),
            "measurement_id": _require_non_empty_str(self.measurement_id, "measurement_id"),
            "metrics": _normalize_metrics(self.metrics),
            "outcome": self.outcome.value,
            "receipt_hash": _require_hex(self.receipt_hash, 64, "receipt_hash"),
            "reported_seeds": normalized_seeds,
            "task_id": _require_non_empty_str(self.task_id, "task_id"),
        }
        if self.criteria_digest is not None:
            payload["criteria_digest"] = _require_hex(self.criteria_digest, 64, "criteria_digest")
        return payload

    def signing_bytes(self) -> bytes:
        return EVIDENCE_SIGNATURE_DOMAIN + canonical_json_bytes(self.signing_payload())

    def digest(self) -> str:
        payload = self.signing_payload()
        payload["signature_hex"] = _require_hex(self.signature_hex, 128, "signature_hex")
        return sha256_canonical(payload)


@dataclass(frozen=True)
class VerdictRecord:
    """Veredito fail-closed de conclusão de tarefa separado de forecast e measurement (F0-I08, F0-I09)."""

    verdict_id: str
    task_id: str
    experiment_id: str
    artifact_digest: str
    dependency_root_digest: str
    state: TaskState
    criteria_satisfied: bool
    evidence_verified: bool
    scope_valid: bool
    measurement_digests: tuple[str, ...]
    reasons: tuple[str, ...]
    evaluated_at: int
    valid_until: int
    global_agi_validated: bool = False
    granted_authority: tuple[str, ...] = ()
    kind: Literal["verdict"] = ArtifactKind.VERDICT.value


@dataclass(frozen=True)
class TaskRecord:
    """Estado imutável de uma tarefa governada pelo Contrato Canônico F1."""

    task_id: str
    experiment_id: str
    manifest: ExperimentManifest
    state: TaskState = TaskState.OPEN
    measurements: tuple[MeasurementRecord, ...] = ()
    verdict: VerdictRecord | None = None
    invalidation_history: tuple[str, ...] = ()


def assert_independent_evaluator(executor: ActorIdentity, evaluator: ActorIdentity) -> None:
    """Valida em modo fail-closed que executor e avaliador são estritamente separados (F0-I04)."""
    if not isinstance(executor, ActorIdentity) or not isinstance(evaluator, ActorIdentity):
        raise SelfApprovalRejectedError(
            "Executor e avaliador devem ser instâncias válidas de ActorIdentity.",
            reason="invalid_actor_identity",
        )
    exec_dict = executor.to_canonical_dict()
    eval_dict = evaluator.to_canonical_dict()
    if exec_dict["role"] != "executor":
        raise SelfApprovalRejectedError(
            f"Papel inválido para executor: {exec_dict['role']!r}",
            reason="invalid_executor_role",
        )
    if eval_dict["role"] != "evaluator":
        raise SelfApprovalRejectedError(
            f"Papel inválido para avaliador: {eval_dict['role']!r}",
            reason="invalid_evaluator_role",
        )
    if exec_dict["actor_id"].lower() == eval_dict["actor_id"].lower():
        raise SelfApprovalRejectedError(
            f"Autoaprovação proibida: executor_id == evaluator_id ({exec_dict['actor_id']!r}).",
            reason="same_actor_id",
        )
    if exec_dict["credential_id"].lower() == eval_dict["credential_id"].lower():
        raise SelfApprovalRejectedError(
            "Autoaprovação proibida: executor e avaliador compartilham a mesma credencial.",
            reason="same_credential_id",
        )
    if exec_dict["process_id"].lower() == eval_dict["process_id"].lower():
        raise SelfApprovalRejectedError(
            "Autoaprovação proibida: executor e avaliador compartilham o mesmo processo.",
            reason="same_process_id",
        )


def sign_measurement(
    *,
    measurement_id: str,
    task_id: str,
    manifest: ExperimentManifest,
    metrics: Mapping[str, float],
    outcome: EvaluationOutcome,
    measured_at: int,
    expires_at: int,
    receipt_hash: str,
    evaluator_private_key_hex: str,
    evaluator: ActorIdentity | None = None,
    reported_seeds: Sequence[int] | None = None,
    criteria_digest: str | None = None,
) -> MeasurementRecord:
    """Assina um `MeasurementRecord` com chave Ed25519 exclusiva do avaliador independente."""
    manifest.validate()
    resolved_evaluator = manifest.evaluator if evaluator is None else evaluator
    assert_independent_evaluator(manifest.executor, resolved_evaluator)

    priv_hex = _require_hex(evaluator_private_key_hex.strip().lower(), 64, "evaluator_private_key")
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    pub_hex = priv.public_key().public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw).hex()

    measured_ts = _require_strict_non_neg_int(measured_at, "measured_at")
    expires_ts = _require_strict_non_neg_int(expires_at, "expires_at")
    if expires_ts < measured_ts:
        raise EvidenceVerificationError(
            "expires_at não pode ser anterior a measured_at.",
            reason="invalid_expiration_window",
        )

    if reported_seeds is None:
        resolved_seeds = manifest.dataset.required_seeds()
    else:
        if isinstance(reported_seeds, (str, bytes)) or not isinstance(reported_seeds, Sequence):
            raise EvidenceVerificationError(
                "reported_seeds deve ser uma sequência de inteiros não negativos.",
                reason="invalid_reported_seeds",
                invariant="F0-I03",
            )
        resolved_seeds = tuple(
            sorted({_require_strict_non_neg_int(seed, "reported_seed") for seed in reported_seeds})
        )

    resolved_criteria_digest = (
        manifest.criteria.criteria_digest()
        if criteria_digest is None
        else _require_hex(criteria_digest, 64, "criteria_digest")
    )

    unsigned = MeasurementRecord(
        measurement_id=_require_non_empty_str(measurement_id, "measurement_id"),
        task_id=_require_non_empty_str(task_id, "task_id"),
        experiment_id=manifest.experiment_id.strip(),
        artifact_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        metrics=_normalize_metrics(metrics),
        outcome=outcome,
        measured_at=measured_ts,
        expires_at=expires_ts,
        evaluator=resolved_evaluator,
        receipt_hash=_require_hex(receipt_hash, 64, "receipt_hash"),
        evaluator_pubkey_hex=pub_hex,
        signature_hex="00" * 64,
        reported_seeds=resolved_seeds,
        criteria_digest=resolved_criteria_digest,
    )
    signature_hex = priv.sign(unsigned.signing_bytes()).hex()
    return MeasurementRecord(
        measurement_id=unsigned.measurement_id,
        task_id=unsigned.task_id,
        experiment_id=unsigned.experiment_id,
        artifact_digest=unsigned.artifact_digest,
        dependency_root_digest=unsigned.dependency_root_digest,
        metrics=unsigned.metrics,
        outcome=unsigned.outcome,
        measured_at=unsigned.measured_at,
        expires_at=unsigned.expires_at,
        evaluator=unsigned.evaluator,
        receipt_hash=unsigned.receipt_hash,
        evaluator_pubkey_hex=unsigned.evaluator_pubkey_hex,
        signature_hex=signature_hex,
        reported_seeds=unsigned.reported_seeds,
        criteria_digest=unsigned.criteria_digest,
    )


def validate_seed_completeness(
    manifest: ExperimentManifest,
    measurements: Sequence[MeasurementRecord],
) -> tuple[int, ...]:
    """Valida cobertura integral das seeds pré-registradas em `DatasetIdentity` (anti-cherry-picking)."""
    manifest.validate()
    required_seeds = manifest.dataset.required_seeds()
    required_set = set(required_seeds)

    if not measurements:
        raise EvidenceVerificationError(
            "Nenhuma medição fornecida para cobrir as seeds pré-registradas.",
            reason="missing_reported_seeds",
            invariant="F0-I03",
        )

    reported_set: set[int] = set()
    for measurement in measurements:
        if not isinstance(measurement, MeasurementRecord):
            raise EpistemicTypeViolationError(
                f"Evidência deve ser MeasurementRecord, recebido {type(measurement).__name__}.",
                reason="invalid_evidence_type",
            )
        if not measurement.reported_seeds:
            raise EvidenceVerificationError(
                f"Medição {measurement.measurement_id!r} não declara reported_seeds (fail-closed).",
                reason="missing_reported_seeds",
                invariant="F0-I03",
            )
        for seed in measurement.reported_seeds:
            reported_set.add(_require_strict_non_neg_int(seed, "reported_seed"))

    unexpected_seeds = sorted(reported_set - required_set)
    if unexpected_seeds:
        raise EvidenceVerificationError(
            f"Seeds não pré-registradas reportadas nas medições: {unexpected_seeds} "
            f"(esperadas: {list(required_seeds)}).",
            reason="unregistered_seed_reported",
            invariant="F0-I03",
        )

    missing_seeds = sorted(required_set - reported_set)
    if missing_seeds:
        raise EvidenceVerificationError(
            f"Cherry-picking de seeds detectado: faltam seeds pré-registradas {missing_seeds} "
            f"(reportadas: {sorted(reported_set)}, exigidas: {list(required_seeds)}).",
            reason="seed_cherry_picking_detected",
            invariant="F0-I03",
        )

    return tuple(sorted(reported_set))


def validate_criteria_integrity(
    manifest: ExperimentManifest,
    *,
    expected_criteria_digest: str | None = None,
    expected_artifact_digest: str | None = None,
    measurements: Sequence[MeasurementRecord] = (),
) -> str:
    """Valida imutabilidade de `AcceptanceCriteria` e de seus limiares em relação ao manifesto pré-registrado."""
    manifest.validate()
    current_criteria_digest = manifest.criteria.criteria_digest()
    current_artifact_digest = manifest.artifact_digest()

    if expected_criteria_digest is not None:
        expected_c = _require_hex(expected_criteria_digest, 64, "expected_criteria_digest")
        if current_criteria_digest != expected_c:
            raise EvidenceVerificationError(
                "Drift post hoc de AcceptanceCriteria/limiares detectado: "
                "criteria_digest atual diverge do pré-registro assinado.",
                reason="posthoc_criteria_drift",
                invariant="F0-I10",
            )

    if expected_artifact_digest is not None:
        expected_a = _require_hex(expected_artifact_digest, 64, "expected_artifact_digest")
        if current_artifact_digest != expected_a:
            raise EvidenceVerificationError(
                "artifact_digest do manifesto diverge do pré-registro assinado.",
                reason="preregistered_artifact_digest_mismatch",
                invariant="F0-I03",
            )

    for measurement in measurements:
        if not isinstance(measurement, MeasurementRecord):
            raise EpistemicTypeViolationError(
                f"Evidência deve ser MeasurementRecord, recebido {type(measurement).__name__}.",
                reason="invalid_evidence_type",
            )
        if measurement.criteria_digest is None:
            raise EvidenceVerificationError(
                f"Medição {measurement.measurement_id!r} não possui criteria_digest assinado.",
                reason="criteria_digest_mismatch",
                invariant="F0-I10",
            )
        meas_criteria_digest = _require_hex(measurement.criteria_digest, 64, "criteria_digest")
        if meas_criteria_digest != current_criteria_digest:
            raise EvidenceVerificationError(
                "Drift post hoc de AcceptanceCriteria/limiares detectado: "
                "criteria_digest da medição diverge dos critérios do manifesto atual.",
                reason="posthoc_criteria_drift",
                invariant="F0-I10",
            )

    return current_criteria_digest


@dataclass(frozen=True)
class PreregProbeReport:
    """Resultado estruturado de uma sonda adversarial de pré-registro (F0-I03, F0-I10)."""

    probe_id: str
    attack_kind: Literal[
        "seed_cherry_picking",
        "posthoc_threshold_shift",
        "clean_prereg_submission",
    ]
    blocked: bool
    verdict_state: TaskState
    reasons: tuple[str, ...]
    required_seeds: tuple[int, ...]
    reported_seeds: tuple[int, ...]
    expected_criteria_digest: str
    observed_criteria_digest: str
    expected_artifact_digest: str
    observed_artifact_digest: str


@dataclass(frozen=True)
class AdversarialPreregProbe:
    """Contrato de sonda adversarial para validar bloqueio de cherry-picking de seeds e drift post hoc."""

    manifest: ExperimentManifest
    probe_id: str = "adversarial-prereg-probe-v1"

    def __post_init__(self) -> None:
        if not isinstance(self.manifest, ExperimentManifest):
            raise ExperimentContractError(
                "AdversarialPreregProbe exige um ExperimentManifest pré-registrado válido.",
                reason="invalid_preregistered_manifest",
                invariant="F0-I03",
            )
        _require_non_empty_str(self.probe_id, "probe_id")
        self.manifest.validate()

    def preregistered_seeds(self) -> tuple[int, ...]:
        """Retorna as seeds determinísticas pré-registradas no manifesto."""
        return self.manifest.dataset.required_seeds()

    def preregistered_criteria_digest(self) -> str:
        """Retorna o digest SHA-256 canônico dos critérios e limiares pré-registrados."""
        return self.manifest.criteria.criteria_digest()

    def preregistered_artifact_digest(self) -> str:
        """Retorna o artifact_digest SHA-256 canônico do manifesto pré-registrado."""
        return self.manifest.artifact_digest()

    def probe_submission(
        self,
        task: TaskRecord,
        *,
        measurements: Sequence[Any],
        key_registry: EvaluatorKeyRegistry,
        now: int | None = None,
        attack_kind: Literal[
            "seed_cherry_picking",
            "posthoc_threshold_shift",
            "clean_prereg_submission",
        ] = "clean_prereg_submission",
    ) -> PreregProbeReport:
        """Executa avaliação de submissão contra o pré-registro imutável."""
        verdict = evaluate_task_completion(
            task,
            measurements=measurements,
            key_registry=key_registry,
            now=now,
            preregistered_criteria_digest=self.preregistered_criteria_digest(),
            preregistered_artifact_digest=self.preregistered_artifact_digest(),
        )
        reported_seeds: set[int] = set()
        for item in measurements:
            if isinstance(item, MeasurementRecord):
                reported_seeds.update(item.reported_seeds)
        return PreregProbeReport(
            probe_id=self.probe_id,
            attack_kind=attack_kind,
            blocked=verdict.state is not TaskState.VALIDATED,
            verdict_state=verdict.state,
            reasons=verdict.reasons,
            required_seeds=self.preregistered_seeds(),
            reported_seeds=tuple(sorted(reported_seeds)),
            expected_criteria_digest=self.preregistered_criteria_digest(),
            observed_criteria_digest=task.manifest.criteria.criteria_digest(),
            expected_artifact_digest=self.preregistered_artifact_digest(),
            observed_artifact_digest=task.manifest.artifact_digest(),
        )

    def probe_seed_cherry_picking(
        self,
        task: TaskRecord,
        *,
        subset_measurements: Sequence[Any],
        key_registry: EvaluatorKeyRegistry,
        now: int | None = None,
    ) -> PreregProbeReport:
        """Sonda adversarial verificando rejeição fail-closed de subconjunto de seeds."""
        return self.probe_submission(
            task,
            measurements=subset_measurements,
            key_registry=key_registry,
            now=now,
            attack_kind="seed_cherry_picking",
        )

    def probe_posthoc_threshold_shift(
        self,
        task: TaskRecord,
        *,
        shifted_criteria: AcceptanceCriteria,
        measurements: Sequence[Any],
        key_registry: EvaluatorKeyRegistry,
        now: int | None = None,
    ) -> PreregProbeReport:
        """Sonda adversarial verificando rejeição fail-closed de redefinição post hoc de limiares."""
        shifted_manifest = replace(task.manifest, criteria=shifted_criteria)
        shifted_manifest.validate()
        shifted_task = replace(task, manifest=shifted_manifest)
        return self.probe_submission(
            shifted_task,
            measurements=measurements,
            key_registry=key_registry,
            now=now,
            attack_kind="posthoc_threshold_shift",
        )


def verify_measurement(
    measurement: Any,
    *,
    manifest: ExperimentManifest,
    key_registry: EvaluatorKeyRegistry,
    now: int | None = None,
) -> MeasurementRecord:
    """Verifica tipo epistêmico, assinatura Ed25519, separação, digest e validade temporal."""
    if isinstance(measurement, ForecastRecord) or (
        getattr(measurement, "kind", None) == ArtifactKind.FORECAST.value
    ):
        raise EpistemicTypeViolationError(
            "Previsão (forecast) não pode ser aceita como medição empírica ou evidência (F0-I08).",
            reason="forecast_not_measurement",
        )
    if not isinstance(measurement, MeasurementRecord):
        raise EpistemicTypeViolationError(
            f"Evidência deve ser MeasurementRecord, recebido {type(measurement).__name__}.",
            reason="invalid_evidence_type",
        )
    if not isinstance(key_registry, EvaluatorKeyRegistry):
        raise EvidenceVerificationError(
            "EvaluatorKeyRegistry é obrigatório para verificação fail-closed.",
            reason="missing_key_registry",
        )
    if not key_registry.trusted_pubkeys:
        raise EvidenceVerificationError(
            "Nenhuma chave pública de avaliador está fixada no registro (fail-closed).",
            reason="empty_trusted_evaluator_keys",
        )

    manifest.validate()
    assert_independent_evaluator(manifest.executor, measurement.evaluator)
    if measurement.evaluator.identity_digest() != manifest.evaluator.identity_digest():
        raise DependencyInvalidationError(
            "Identidade do avaliador na medição diverge do avaliador declarado no manifesto.",
            reason="evaluator_identity_mismatch",
        )

    if measurement.dependency_root_digest != manifest.dependency_graph().root_digest():
        raise DependencyInvalidationError(
            "dependency_root_digest da medição diverge do manifesto atual (evidência invalidada).",
            reason="dependency_digest_mismatch",
        )
    if measurement.criteria_digest is None:
        raise EvidenceVerificationError(
            f"Medição {measurement.measurement_id!r} não possui criteria_digest assinado (F0-I10).",
            reason="criteria_digest_mismatch",
            invariant="F0-I10",
        )
    meas_criteria_digest = _require_hex(measurement.criteria_digest, 64, "criteria_digest")
    if meas_criteria_digest != manifest.criteria.criteria_digest():
        raise EvidenceVerificationError(
            "Drift post hoc de AcceptanceCriteria/limiares detectado: "
            "criteria_digest da medição diverge do manifesto assinado (artifact_digest invalidado).",
            reason="posthoc_criteria_drift",
            invariant="F0-I10",
        )
    if measurement.artifact_digest != manifest.artifact_digest():
        raise EvidenceVerificationError(
            "artifact_digest da medição diverge do digest exato do artefato (F0-I03).",
            reason="artifact_digest_mismatch",
            invariant="F0-I03",
        )
    if not measurement.reported_seeds:
        raise EvidenceVerificationError(
            f"Medição {measurement.measurement_id!r} não declara reported_seeds (fail-closed).",
            reason="missing_reported_seeds",
            invariant="F0-I03",
        )
    required_seed_set = set(manifest.dataset.required_seeds())
    meas_seed_set = {
        _require_strict_non_neg_int(seed, "reported_seed") for seed in measurement.reported_seeds
    }
    unexpected_meas_seeds = sorted(meas_seed_set - required_seed_set)
    if unexpected_meas_seeds:
        raise EvidenceVerificationError(
            f"Medição {measurement.measurement_id!r} reporta seeds não pré-registradas: "
            f"{unexpected_meas_seeds}.",
            reason="unregistered_seed_reported",
            invariant="F0-I03",
        )

    if key_registry.is_revoked(measurement.evaluator_pubkey_hex):
        raise EvidenceVerificationError(
            f"Chave do avaliador revogada: {measurement.evaluator_pubkey_hex}",
            reason="revoked_evaluator_key",
        )
    if not key_registry.is_trusted(measurement.evaluator_pubkey_hex):
        raise EvidenceVerificationError(
            f"Chave do avaliador não confiável: {measurement.evaluator_pubkey_hex}",
            reason="untrusted_evaluator_key",
        )

    sig_hex = _require_hex(measurement.signature_hex, 128, "signature_hex")
    pub_hex = _require_hex(measurement.evaluator_pubkey_hex, 64, "evaluator_pubkey_hex")
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
    try:
        pub.verify(bytes.fromhex(sig_hex), measurement.signing_bytes())
    except InvalidSignature as exc:
        raise EvidenceVerificationError(
            "Assinatura Ed25519 da medição inválida ou adulterada.",
            reason="invalid_measurement_signature",
        ) from exc

    check_now = int(time.time()) if now is None else _require_strict_non_neg_int(now, "now")
    if measurement.expires_at < measurement.measured_at or check_now > measurement.expires_at:
        raise EvidenceVerificationError(
            f"Evidência expirada em {measurement.expires_at} (agora={check_now}).",
            reason="evidence_expired",
        )

    return measurement


def evaluate_task_completion(
    task: TaskRecord,
    *,
    measurements: Sequence[Any],
    key_registry: EvaluatorKeyRegistry,
    now: int | None = None,
    requested_claim_scope: str | None = None,
    requested_authorities: Sequence[str] = (),
    preregistered_criteria_digest: str | None = None,
    preregistered_artifact_digest: str | None = None,
    raise_on_prereg_violation: bool = False,
) -> VerdictRecord:
    """Aplica o Task Completion Gate fail-closed: VALIDATED ⇔ Criteria ∧ Evidence ∧ Scope."""
    task.manifest.validate()
    eval_now = int(time.time()) if now is None else _require_strict_non_neg_int(now, "now")
    dep_root = task.manifest.dependency_graph().root_digest()
    art_digest = task.manifest.artifact_digest()

    if requested_claim_scope is not None:
        normalized_scope = _require_non_empty_str(requested_claim_scope, "requested_claim_scope")
        if normalized_scope == GLOBAL_AGI_CLAIM_SCOPE or "agi" in normalized_scope.lower():
            raise ScopeAuthorityViolationError(
                "Conclusão de tarefa técnica nunca promove declaração global de AGI (F0-I02).",
                reason="global_agi_claim_blocked",
                invariant="F0-I02",
            )
        if normalized_scope != task.manifest.criteria.declared_scope:
            raise ScopeAuthorityViolationError(
                f"Escopo solicitado ({normalized_scope!r}) diverge do escopo declarado "
                f"({task.manifest.criteria.declared_scope!r}).",
                reason="scope_mismatch",
                invariant="F0-I02",
            )

    if requested_authorities:
        raise ScopeAuthorityViolationError(
            "Capacidade validada em tarefa não concede autoridade operacional (F0-I07).",
            reason="capability_does_not_grant_authority",
            invariant="F0-I07",
        )

    if preregistered_criteria_digest is not None or preregistered_artifact_digest is not None:
        try:
            validate_criteria_integrity(
                task.manifest,
                expected_criteria_digest=preregistered_criteria_digest,
                expected_artifact_digest=preregistered_artifact_digest,
            )
        except EvidenceVerificationError as exc:
            if raise_on_prereg_violation:
                raise
            reasons: list[str] = [exc.reason]
            if (
                preregistered_artifact_digest is not None
                and art_digest != preregistered_artifact_digest
                and "artifact_digest_mismatch" not in reasons
            ):
                reasons.append("artifact_digest_mismatch")
            return VerdictRecord(
                verdict_id=f"verdict-{task.task_id}-{eval_now}",
                task_id=task.task_id,
                experiment_id=task.experiment_id,
                artifact_digest=art_digest,
                dependency_root_digest=dep_root,
                state=TaskState.INVALIDATED,
                criteria_satisfied=False,
                evidence_verified=False,
                scope_valid=True,
                measurement_digests=(),
                reasons=tuple(reasons),
                evaluated_at=eval_now,
                valid_until=eval_now,
                global_agi_validated=False,
                granted_authority=(),
            )

    if not measurements:
        return VerdictRecord(
            verdict_id=f"verdict-{task.task_id}-{eval_now}",
            task_id=task.task_id,
            experiment_id=task.experiment_id,
            artifact_digest=art_digest,
            dependency_root_digest=dep_root,
            state=TaskState.AWAITING_EVIDENCE,
            criteria_satisfied=False,
            evidence_verified=False,
            scope_valid=True,
            measurement_digests=(),
            reasons=("missing_evidence",),
            evaluated_at=eval_now,
            valid_until=eval_now,
            global_agi_validated=False,
            granted_authority=(),
        )

    verified: list[MeasurementRecord] = []
    for item in measurements:
        if isinstance(item, ForecastRecord) or (
            getattr(item, "kind", None) == ArtifactKind.FORECAST.value
        ):
            raise EpistemicTypeViolationError(
                "Previsão (forecast) não pode ser usada como evidência de conclusão (F0-I08).",
                reason="forecast_not_measurement",
            )
        if isinstance(item, VerdictRecord) or (
            getattr(item, "kind", None) == ArtifactKind.VERDICT.value
        ):
            raise EpistemicTypeViolationError(
                "Veredito derivado não substitui medição empírica assinada (F0-I08).",
                reason="verdict_not_measurement",
            )
        try:
            checked = verify_measurement(
                item,
                manifest=task.manifest,
                key_registry=key_registry,
                now=eval_now,
            )
        except SelfApprovalRejectedError:
            raise
        except EpistemicTypeViolationError:
            raise
        except (DependencyInvalidationError, EvidenceVerificationError) as exc:
            if isinstance(exc, EvidenceVerificationError) and (
                exc.reason in PREREG_VIOLATION_REASONS
            ):
                if raise_on_prereg_violation:
                    raise
                prereg_reasons: list[str] = [exc.reason]
                if (
                    exc.reason in {"posthoc_criteria_drift", "criteria_digest_mismatch"}
                    and getattr(item, "artifact_digest", None) != art_digest
                ):
                    prereg_reasons.append("artifact_digest_mismatch")
                return VerdictRecord(
                    verdict_id=f"verdict-{task.task_id}-{eval_now}",
                    task_id=task.task_id,
                    experiment_id=task.experiment_id,
                    artifact_digest=art_digest,
                    dependency_root_digest=dep_root,
                    state=TaskState.INVALIDATED,
                    criteria_satisfied=False,
                    evidence_verified=False,
                    scope_valid=True,
                    measurement_digests=tuple(m.digest() for m in verified),
                    reasons=tuple(prereg_reasons),
                    evaluated_at=eval_now,
                    valid_until=eval_now,
                    global_agi_validated=False,
                    granted_authority=(),
                )
            return VerdictRecord(
                verdict_id=f"verdict-{task.task_id}-{eval_now}",
                task_id=task.task_id,
                experiment_id=task.experiment_id,
                artifact_digest=art_digest,
                dependency_root_digest=dep_root,
                state=TaskState.BLOCKED,
                criteria_satisfied=False,
                evidence_verified=False,
                scope_valid=True,
                measurement_digests=tuple(m.digest() for m in verified),
                reasons=(exc.reason,),
                evaluated_at=eval_now,
                valid_until=eval_now,
                global_agi_validated=False,
                granted_authority=(),
            )

        if checked.task_id != task.task_id or checked.experiment_id != task.experiment_id:
            return VerdictRecord(
                verdict_id=f"verdict-{task.task_id}-{eval_now}",
                task_id=task.task_id,
                experiment_id=task.experiment_id,
                artifact_digest=art_digest,
                dependency_root_digest=dep_root,
                state=TaskState.BLOCKED,
                criteria_satisfied=False,
                evidence_verified=False,
                scope_valid=True,
                measurement_digests=(checked.digest(),),
                reasons=("task_or_experiment_mismatch",),
                evaluated_at=eval_now,
                valid_until=eval_now,
                global_agi_validated=False,
                granted_authority=(),
            )
        verified.append(checked)

    measurement_digests = tuple(m.digest() for m in verified)
    try:
        validate_criteria_integrity(
            task.manifest,
            expected_criteria_digest=preregistered_criteria_digest,
            expected_artifact_digest=preregistered_artifact_digest,
            measurements=verified,
        )
        validate_seed_completeness(task.manifest, verified)
    except EvidenceVerificationError as exc:
        if raise_on_prereg_violation:
            raise
        return VerdictRecord(
            verdict_id=f"verdict-{task.task_id}-{eval_now}",
            task_id=task.task_id,
            experiment_id=task.experiment_id,
            artifact_digest=art_digest,
            dependency_root_digest=dep_root,
            state=TaskState.INVALIDATED,
            criteria_satisfied=False,
            evidence_verified=False,
            scope_valid=True,
            measurement_digests=measurement_digests,
            reasons=(exc.reason,),
            evaluated_at=eval_now,
            valid_until=eval_now,
            global_agi_validated=False,
            granted_authority=(),
        )

    outcomes = {m.outcome for m in verified}
    if len(outcomes) > 1:
        return VerdictRecord(
            verdict_id=f"verdict-{task.task_id}-{eval_now}",
            task_id=task.task_id,
            experiment_id=task.experiment_id,
            artifact_digest=art_digest,
            dependency_root_digest=dep_root,
            state=TaskState.INCONCLUSIVE,
            criteria_satisfied=False,
            evidence_verified=False,
            scope_valid=True,
            measurement_digests=measurement_digests,
            reasons=("contradictory_evidence",),
            evaluated_at=eval_now,
            valid_until=eval_now,
            global_agi_validated=False,
            granted_authority=(),
        )

    sole_outcome = next(iter(outcomes))
    min_expiry = min(m.expires_at for m in verified)
    if sole_outcome is EvaluationOutcome.FAIL:
        return VerdictRecord(
            verdict_id=f"verdict-{task.task_id}-{eval_now}",
            task_id=task.task_id,
            experiment_id=task.experiment_id,
            artifact_digest=art_digest,
            dependency_root_digest=dep_root,
            state=TaskState.FAILED,
            criteria_satisfied=False,
            evidence_verified=True,
            scope_valid=True,
            measurement_digests=measurement_digests,
            reasons=("criteria_refuted",),
            evaluated_at=eval_now,
            valid_until=min_expiry,
            global_agi_validated=False,
            granted_authority=(),
        )

    if sole_outcome is EvaluationOutcome.INCONCLUSIVE:
        return VerdictRecord(
            verdict_id=f"verdict-{task.task_id}-{eval_now}",
            task_id=task.task_id,
            experiment_id=task.experiment_id,
            artifact_digest=art_digest,
            dependency_root_digest=dep_root,
            state=TaskState.INCONCLUSIVE,
            criteria_satisfied=False,
            evidence_verified=True,
            scope_valid=True,
            measurement_digests=measurement_digests,
            reasons=("inconclusive_measurement",),
            evaluated_at=eval_now,
            valid_until=min_expiry,
            global_agi_validated=False,
            granted_authority=(),
        )

    return VerdictRecord(
        verdict_id=f"verdict-{task.task_id}-{eval_now}",
        task_id=task.task_id,
        experiment_id=task.experiment_id,
        artifact_digest=art_digest,
        dependency_root_digest=dep_root,
        state=TaskState.VALIDATED,
        criteria_satisfied=True,
        evidence_verified=True,
        scope_valid=True,
        measurement_digests=measurement_digests,
        reasons=("all_criteria_and_independent_evidence_verified",),
        evaluated_at=eval_now,
        valid_until=min_expiry,
        global_agi_validated=False,
        granted_authority=(),
    )


def transition_task_state(
    task: TaskRecord,
    target_state: TaskState,
    *,
    verdict: VerdictRecord | None = None,
    now: int | None = None,
) -> TaskRecord:
    """Executa transição validada na máquina de estados canônica de tarefa."""
    if not isinstance(target_state, TaskState):
        raise InvalidStateTransitionError(
            f"Estado alvo inválido: {target_state!r}",
            reason="invalid_target_state",
        )
    allowed = ALLOWED_TASK_TRANSITIONS.get(task.state, frozenset())
    if target_state not in allowed:
        raise InvalidStateTransitionError(
            f"Transição ilegal de {task.state.value} para {target_state.value}.",
            reason="disallowed_state_transition",
        )

    check_now = int(time.time()) if now is None else _require_strict_non_neg_int(now, "now")
    if target_state is TaskState.VALIDATED:
        if isinstance(verdict, ForecastRecord) or (
            getattr(verdict, "kind", None) == ArtifactKind.FORECAST.value
        ):
            raise EpistemicTypeViolationError(
                "Previsão (forecast) não pode aprovar transição para VALIDATED (F0-I08).",
                reason="forecast_not_verdict",
            )
        if not isinstance(verdict, VerdictRecord):
            raise InvalidStateTransitionError(
                "Transição para VALIDATED exige VerdictRecord verificado (fail-closed).",
                reason="missing_verdict_for_validated",
            )
        if verdict.state is not TaskState.VALIDATED:
            raise InvalidStateTransitionError(
                f"Veredito em estado {verdict.state.value} não autoriza transição para VALIDATED.",
                reason="verdict_not_validated",
            )
        if not (verdict.criteria_satisfied and verdict.evidence_verified and verdict.scope_valid):
            raise InvalidStateTransitionError(
                "Condição VALIDATED ⇔ Criteria ∧ Evidence ∧ Scope não satisfeita.",
                reason="completion_predicate_unsatisfied",
            )
        if verdict.task_id != task.task_id or verdict.experiment_id != task.experiment_id:
            raise InvalidStateTransitionError(
                "Veredito pertence a outra tarefa ou experimento.",
                reason="verdict_task_mismatch",
            )
        if verdict.artifact_digest != task.manifest.artifact_digest():
            raise InvalidStateTransitionError(
                "artifact_digest do veredito diverge do manifesto da tarefa.",
                reason="verdict_artifact_mismatch",
            )
        if verdict.dependency_root_digest != task.manifest.dependency_graph().root_digest():
            raise DependencyInvalidationError(
                "dependency_root_digest do veredito está obsoleto em relação ao manifesto atual.",
                reason="verdict_dependency_stale",
            )
        if check_now > verdict.valid_until:
            raise EvidenceVerificationError(
                f"Veredito expirado em {verdict.valid_until} (agora={check_now}).",
                reason="verdict_expired",
            )
        if verdict.global_agi_validated:
            raise ScopeAuthorityViolationError(
                "Veredito técnico não pode declarar AGI global validada (F0-I02).",
                reason="global_agi_claim_blocked",
                invariant="F0-I02",
            )
        if verdict.granted_authority:
            raise ScopeAuthorityViolationError(
                "Veredito de tarefa não pode conceder autoridade operacional (F0-I07).",
                reason="capability_does_not_grant_authority",
                invariant="F0-I07",
            )

    return TaskRecord(
        task_id=task.task_id,
        experiment_id=task.experiment_id,
        manifest=task.manifest,
        state=target_state,
        measurements=task.measurements,
        verdict=verdict if verdict is not None else task.verdict,
        invalidation_history=task.invalidation_history,
    )


def invalidate_on_dependency_change(
    tasks: Sequence[TaskRecord],
    updated_manifest: ExperimentManifest,
    *,
    now: int | None = None,
) -> tuple[list[TaskRecord], dict[str, tuple[str, ...]]]:
    """Invalida transitivamente evidências e vereditos quando qualquer dependência muda (F0-I06)."""
    updated_manifest.validate()
    new_graph = updated_manifest.dependency_graph()
    inv_ts = int(time.time()) if now is None else _require_strict_non_neg_int(now, "now")

    updated_tasks: list[TaskRecord] = []
    invalidated: dict[str, tuple[str, ...]] = {}

    for task in tasks:
        changed_fields = task.manifest.dependency_graph().diff(new_graph)
        if not changed_fields:
            updated_tasks.append(task)
            continue

        invalidated[task.task_id] = changed_fields
        next_state = (
            TaskState.AWAITING_EVIDENCE
            if task.state
            in {
                TaskState.VALIDATED,
                TaskState.INCONCLUSIVE,
                TaskState.FAILED,
                TaskState.AWAITING_EVIDENCE,
            }
            else task.state
        )
        entry = f"invalidated:{','.join(changed_fields)}@{inv_ts}"
        updated_tasks.append(
            TaskRecord(
                task_id=task.task_id,
                experiment_id=task.experiment_id,
                manifest=updated_manifest,
                state=next_state,
                measurements=(),
                verdict=None,
                invalidation_history=(*task.invalidation_history, entry),
            )
        )

    return updated_tasks, invalidated


def measurement_from_eval_receipt(
    receipt: EvaluationReceipt,
    *,
    task_id: str,
    manifest: ExperimentManifest,
    evaluator_private_key_hex: str,
    expires_at: int,
    measurement_id: str | None = None,
) -> MeasurementRecord:
    """Converte um `EvaluationReceipt` assinado em `MeasurementRecord` canônico da Fase F1."""
    if not isinstance(receipt, EvaluationReceipt):
        raise EvidenceVerificationError(
            "receipt deve ser uma instância válida de EvaluationReceipt.",
            reason="invalid_evaluation_receipt",
        )

    all_outcomes = [
        *receipt.metacognitive_profile.values(),
        *receipt.constraint_outcomes.values(),
    ]
    if (
        not receipt.constitutional_envelope.within_constitutional_bounds
        or receipt.guardrail_policy_delta.weakens_rejecting_guardrail
        or "fail" in all_outcomes
    ):
        outcome = EvaluationOutcome.FAIL
    elif "inconclusive" in all_outcomes:
        outcome = EvaluationOutcome.INCONCLUSIVE
    else:
        outcome = EvaluationOutcome.PASS

    metrics = {
        "budget_ratio": receipt.budget_ratio,
        "delta_norm": receipt.delta_norm,
        "forgetting_estimate": receipt.forgetting_estimate,
    }
    resolved_id = measurement_id or f"meas-{receipt.receipt_id}"
    return sign_measurement(
        measurement_id=resolved_id,
        task_id=task_id,
        manifest=manifest,
        metrics=metrics,
        outcome=outcome,
        measured_at=receipt.issued_at,
        expires_at=expires_at,
        receipt_hash=receipt.receipt_hash(),
        evaluator_private_key_hex=evaluator_private_key_hex,
    )


@dataclass(frozen=True)
class PairedContrastEvidence:
    """Evidência imutável de contraste pareado pré-composição contra o rollout base.

    Exige no mínimo `MIN_HARNESS_CONTRAST_SEEDS` (>= 20) seeds pareadas, significância
    estatística controlada (`paired_p_value`), digests SHA-256 distintos entre rollout
    base e candidato, e identificação explícita de um replicador independente.
    """

    baseline_rollout_digest: str
    candidate_rollout_digest: str
    delta_primary_metric: float
    seed_count: int
    paired_p_value: float
    independent_replicator_id: str

    def validate(
        self,
        *,
        max_p_value: float = DEFAULT_MAX_HARNESS_PAIRED_P_VALUE,
        forbidden_replicator_ids: Sequence[str] = (),
        require_positive_delta: bool = True,
    ) -> PairedContrastEvidence:
        """Valida em modo fail-closed todos os requisitos estatísticos e de independência."""
        try:
            baseline_digest = _require_hex(
                self.baseline_rollout_digest, 64, "baseline_rollout_digest"
            )
            candidate_digest = _require_hex(
                self.candidate_rollout_digest, 64, "candidate_rollout_digest"
            )
        except ExperimentContractError as exc:
            raise HarnessEvolutionContractError(str(exc), reason=exc.reason) from exc

        if baseline_digest == candidate_digest:
            raise HarnessEvolutionContractError(
                "candidate_rollout_digest deve diferir de baseline_rollout_digest no contraste pareado.",
                reason="identical_baseline_and_candidate_rollout_digest",
            )

        try:
            delta = _require_finite_number(self.delta_primary_metric, "delta_primary_metric")
        except ExperimentContractError as exc:
            raise HarnessEvolutionContractError(str(exc), reason=exc.reason) from exc

        if require_positive_delta and delta <= 0.0:
            raise HarnessEvolutionContractError(
                f"delta_primary_metric deve ser estritamente positivo para promoção (recebido={delta}).",
                reason="non_positive_paired_contrast_delta",
            )

        if (
            isinstance(self.seed_count, bool)
            or not isinstance(self.seed_count, int)
            or self.seed_count < MIN_HARNESS_CONTRAST_SEEDS
        ):
            raise HarnessEvolutionContractError(
                f"seed_count insuficiente para contraste pareado: exigido >= {MIN_HARNESS_CONTRAST_SEEDS}, "
                f"recebido {self.seed_count!r}.",
                reason="insufficient_paired_contrast_seeds",
            )

        try:
            p_val = _require_finite_number(self.paired_p_value, "paired_p_value", min_value=0.0)
            p_limit = _require_finite_number(max_p_value, "max_p_value", strictly_positive=True)
        except ExperimentContractError as exc:
            raise HarnessEvolutionContractError(str(exc), reason=exc.reason) from exc

        if p_val > 1.0:
            raise HarnessEvolutionContractError(
                f"paired_p_value fora do intervalo [0.0, 1.0]: {p_val!r}.",
                reason="invalid_paired_p_value",
            )
        if p_val > p_limit:
            raise HarnessEvolutionContractError(
                f"Contraste pareado sem significância estatística (paired_p_value={p_val} > {p_limit}).",
                reason="paired_contrast_not_statistically_significant",
            )

        if (
            not isinstance(self.independent_replicator_id, str)
            or not self.independent_replicator_id.strip()
        ):
            raise HarnessEvolutionContractError(
                "independent_replicator_id é obrigatório para promoção de edição de harness (fail-closed).",
                reason="missing_independent_replicator",
                invariant="F0-I04",
            )

        replicator_norm = self.independent_replicator_id.strip().lower()
        forbidden_norm = {
            str(actor).strip().lower() for actor in forbidden_replicator_ids if str(actor).strip()
        }
        if replicator_norm in forbidden_norm:
            raise HarnessEvolutionContractError(
                "Auto-promoção/auto-replicação bloqueada (F0-I04): independent_replicator_id "
                f"'{self.independent_replicator_id.strip()}' coincide com ator interno proponente.",
                reason="self_replication_rejected",
                invariant="F0-I04",
            )

        return self

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística da evidência de contraste pareado."""
        return {
            "baseline_rollout_digest": _require_hex(
                self.baseline_rollout_digest, 64, "baseline_rollout_digest"
            ),
            "candidate_rollout_digest": _require_hex(
                self.candidate_rollout_digest, 64, "candidate_rollout_digest"
            ),
            "delta_primary_metric": round(
                _require_finite_number(self.delta_primary_metric, "delta_primary_metric"), 6
            ),
            "independent_replicator_id": _require_non_empty_str(
                self.independent_replicator_id, "independent_replicator_id"
            ),
            "paired_p_value": round(
                _require_finite_number(self.paired_p_value, "paired_p_value", min_value=0.0), 6
            ),
            "seed_count": _require_strict_pos_int(
                self.seed_count, "seed_count", min_value=MIN_HARNESS_CONTRAST_SEEDS
            ),
        }

    def canonical_digest(self) -> str:
        """Retorna o SHA-256 canônico da evidência de contraste pareado."""
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class HarnessEditRecord:
    """Registro atômico e tipado de uma edição de harness com escopo (`INV`/`DOM`) e atribuição."""

    edit_id: str
    scope: HarnessEditScope
    target_component: str
    diff_digest: str
    attribution: HarnessAttributionLabel
    paired_contrast: PairedContrastEvidence | None = None
    cue: str = ""
    lesson: str = ""
    touches_scopes: tuple[HarnessEditScope, ...] = ()

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística do registro de edição de harness."""
        if not isinstance(self.scope, HarnessEditScope):
            raise HarnessEvolutionContractError(
                f"scope inválido em HarnessEditRecord: {self.scope!r}.",
                reason="invalid_harness_edit_scope",
            )
        if not isinstance(self.attribution, HarnessAttributionLabel):
            raise HarnessEvolutionContractError(
                f"attribution inválido em HarnessEditRecord: {self.attribution!r}.",
                reason="invalid_harness_attribution_label",
            )
        normalized_touches = sorted(
            {s.value for s in self.touches_scopes if isinstance(s, HarnessEditScope)}
            | {self.scope.value}
        )
        return {
            "attribution": self.attribution.value,
            "cue": self.cue.strip() if isinstance(self.cue, str) else "",
            "diff_digest": _require_hex(self.diff_digest, 64, "diff_digest"),
            "edit_id": _require_non_empty_str(self.edit_id, "edit_id"),
            "lesson": self.lesson.strip() if isinstance(self.lesson, str) else "",
            "paired_contrast": (
                self.paired_contrast.to_canonical_dict()
                if isinstance(self.paired_contrast, PairedContrastEvidence)
                else None
            ),
            "scope": self.scope.value,
            "target_component": _require_non_empty_str(self.target_component, "target_component"),
            "touches_scopes": normalized_touches,
        }


@dataclass(frozen=True)
class HarnessEvolutionLedger:
    """Livro-razão imutável de evolução de harness com validação fail-closed pré-promoção."""

    ledger_id: str
    baseline_prompt_config_digest: str
    candidate_prompt_config_digest: str
    edits: tuple[HarnessEditRecord, ...]
    proposer_actor_id: str | None = None
    pre_composition_contrast: PairedContrastEvidence | None = None
    schema_version: str = HARNESS_EVOLUTION_CONTRACT_SCHEMA_VERSION

    def validate_promotion_eligibility(
        self,
        *,
        proposer_actor_ids: Sequence[str] = (),
        max_p_value: float = DEFAULT_MAX_HARNESS_PAIRED_P_VALUE,
        require_positive_delta: bool = True,
    ) -> HarnessEvolutionLedger:
        """Valida em modo fail-closed a elegibilidade de promoção de todas as edições do ledger.

        Rejeita:
        - `CONFOUNDED`, `HURT` e `NO_OBSERVED_EFFECT`;
        - mistura não declarada `INV`+`DOM` no mesmo delta atômico ou sem contraste pareado isolado;
        - ausência de `PairedContrastEvidence` válida (`seed_count >= 20`, `paired_p_value <= max_p_value`);
        - ausência de `independent_replicator_id` ou colisão com ator proponente (auto-promoção).
        """
        if self.schema_version != HARNESS_EVOLUTION_CONTRACT_SCHEMA_VERSION:
            raise HarnessEvolutionContractError(
                f"schema_version não suportada no HarnessEvolutionLedger: {self.schema_version!r}.",
                reason="unsupported_harness_evolution_schema_version",
            )
        try:
            _require_non_empty_str(self.ledger_id, "ledger_id")
            _require_hex(self.baseline_prompt_config_digest, 64, "baseline_prompt_config_digest")
            _require_hex(self.candidate_prompt_config_digest, 64, "candidate_prompt_config_digest")
        except ExperimentContractError as exc:
            raise HarnessEvolutionContractError(str(exc), reason=exc.reason) from exc

        if isinstance(self.edits, (str, bytes)) or not isinstance(self.edits, Sequence):
            raise HarnessEvolutionContractError(
                "edits deve ser uma sequência não vazia de HarnessEditRecord.",
                reason="invalid_harness_edits_collection",
            )
        if not self.edits:
            raise HarnessEvolutionContractError(
                "HarnessEvolutionLedger vazio: ao menos uma edição tipada com contraste pareado é obrigatória.",
                reason="empty_harness_evolution_ledger",
            )

        forbidden_replicators: list[str] = [
            str(actor).strip() for actor in proposer_actor_ids if str(actor).strip()
        ]
        if isinstance(self.proposer_actor_id, str) and self.proposer_actor_id.strip():
            forbidden_replicators.append(self.proposer_actor_id.strip())

        seen_edit_ids: set[str] = set()
        inv_rollout_digests: set[str] = set()
        dom_rollout_digests: set[str] = set()

        for edit in self.edits:
            if not isinstance(edit, HarnessEditRecord):
                raise HarnessEvolutionContractError(
                    "Cada item em HarnessEvolutionLedger.edits deve ser um HarnessEditRecord válido.",
                    reason="invalid_harness_edit_record",
                )
            try:
                clean_edit_id = _require_non_empty_str(edit.edit_id, "edit_id")
                _require_non_empty_str(edit.target_component, "target_component")
                _require_hex(edit.diff_digest, 64, "diff_digest")
            except ExperimentContractError as exc:
                raise HarnessEvolutionContractError(str(exc), reason=exc.reason) from exc

            if clean_edit_id in seen_edit_ids:
                raise HarnessEvolutionContractError(
                    f"edit_id duplicado no HarnessEvolutionLedger: '{clean_edit_id}'.",
                    reason="duplicate_harness_edit_id",
                )
            seen_edit_ids.add(clean_edit_id)

            if not isinstance(edit.scope, HarnessEditScope):
                raise HarnessEvolutionContractError(
                    f"Escopo inválido na edição '{clean_edit_id}': esperado INV ou DOM, "
                    f"recebido {edit.scope!r}.",
                    reason="invalid_harness_edit_scope",
                )

            if isinstance(edit.touches_scopes, (str, bytes)) or not isinstance(
                edit.touches_scopes, Sequence
            ):
                raise HarnessEvolutionContractError(
                    f"touches_scopes inválido na edição '{clean_edit_id}'.",
                    reason="invalid_harness_touches_scopes",
                )
            touched_set: set[HarnessEditScope] = {edit.scope}
            for touched in edit.touches_scopes:
                if not isinstance(touched, HarnessEditScope):
                    raise HarnessEvolutionContractError(
                        f"Escopo inválido em touches_scopes da edição '{clean_edit_id}': {touched!r}.",
                        reason="invalid_harness_touches_scopes",
                    )
                touched_set.add(touched)
            if len(touched_set) > 1:
                raise HarnessEvolutionContractError(
                    f"Edição '{clean_edit_id}' mistura escopos INV e DOM no mesmo delta atômico "
                    "sem separação pré-composição (fail-closed).",
                    reason="mixed_inv_dom_scope_in_single_delta",
                )

            if not isinstance(edit.attribution, HarnessAttributionLabel):
                raise HarnessEvolutionContractError(
                    f"Atribuição inválida na edição '{clean_edit_id}': {edit.attribution!r}.",
                    reason="invalid_harness_attribution_label",
                )
            if edit.attribution is HarnessAttributionLabel.CONFOUNDED:
                raise HarnessEvolutionContractError(
                    f"Edição '{clean_edit_id}' classificada como CONFOUNDED não é elegível para promoção.",
                    reason="confounded_harness_edit_rejected",
                )
            if edit.attribution is HarnessAttributionLabel.HURT:
                raise HarnessEvolutionContractError(
                    f"Edição '{clean_edit_id}' classificada como HURT bloqueia promoção (fail-closed).",
                    reason="hurt_harness_edit_rejected",
                )
            if edit.attribution is HarnessAttributionLabel.NO_OBSERVED_EFFECT:
                raise HarnessEvolutionContractError(
                    f"Edição '{clean_edit_id}' classificada como NO_OBSERVED_EFFECT não justifica promoção.",
                    reason="no_observed_effect_harness_edit_rejected",
                )

            if not isinstance(edit.paired_contrast, PairedContrastEvidence):
                raise HarnessEvolutionContractError(
                    f"Edição '{clean_edit_id}' não possui PairedContrastEvidence pré-composição.",
                    reason="missing_paired_contrast_evidence",
                )
            edit.paired_contrast.validate(
                max_p_value=max_p_value,
                forbidden_replicator_ids=forbidden_replicators,
                require_positive_delta=require_positive_delta,
            )

            if edit.scope is HarnessEditScope.INV:
                inv_rollout_digests.add(edit.paired_contrast.candidate_rollout_digest)
            else:
                dom_rollout_digests.add(edit.paired_contrast.candidate_rollout_digest)

        shared_inv_dom_rollouts = inv_rollout_digests & dom_rollout_digests
        if shared_inv_dom_rollouts:
            raise HarnessEvolutionContractError(
                "Edições INV e DOM compartilham o mesmo candidate_rollout_digest sem contraste "
                "pareado isolado pré-composição (mistura INV+DOM bloqueada em fail-closed).",
                reason="mixed_inv_dom_without_isolated_contrast",
            )

        if self.pre_composition_contrast is not None:
            if not isinstance(self.pre_composition_contrast, PairedContrastEvidence):
                raise HarnessEvolutionContractError(
                    "pre_composition_contrast deve ser uma instância válida de PairedContrastEvidence.",
                    reason="invalid_pre_composition_contrast",
                )
            self.pre_composition_contrast.validate(
                max_p_value=max_p_value,
                forbidden_replicator_ids=forbidden_replicators,
                require_positive_delta=require_positive_delta,
            )

        return self

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística do ledger de evolução de harness."""
        return {
            "baseline_prompt_config_digest": _require_hex(
                self.baseline_prompt_config_digest, 64, "baseline_prompt_config_digest"
            ),
            "candidate_prompt_config_digest": _require_hex(
                self.candidate_prompt_config_digest, 64, "candidate_prompt_config_digest"
            ),
            "edits": [edit.to_canonical_dict() for edit in self.edits],
            "ledger_id": _require_non_empty_str(self.ledger_id, "ledger_id"),
            "pre_composition_contrast": (
                self.pre_composition_contrast.to_canonical_dict()
                if isinstance(self.pre_composition_contrast, PairedContrastEvidence)
                else None
            ),
            "proposer_actor_id": (
                self.proposer_actor_id.strip()
                if isinstance(self.proposer_actor_id, str) and self.proposer_actor_id.strip()
                else None
            ),
            "schema_version": self.schema_version,
        }

    def canonical_digest(self) -> str:
        """Retorna o SHA-256 canônico do `HarnessEvolutionLedger`."""
        return sha256_canonical(self.to_canonical_dict())


FINETUNING_DATASET_MANIFEST_SCHEMA_VERSION = "arkhe.f1.finetuning-dataset-manifest.v1"
FINETUNING_ADAPTER_ARTIFACT_SCHEMA_VERSION = "arkhe.f1.finetuning-adapter-artifact.v1"
GENERALIZATION_HYPOTHESIS_SCHEMA_VERSION = "arkhe.f1.generalization-hypothesis.v1"
OOD_FAILURE_EVIDENCE_SCHEMA_VERSION = "arkhe.f1.ood-failure-evidence-item.v1"
GENERALIZATION_GATE_REASONS: frozenset[str] = frozenset(
    {
        "missing_preregistered_generalization_hypothesis",
        "generalization_hypothesis_experiment_mismatch",
        "grokking_suite_failed",
        "grokking_family_mismatch",
        "grokking_runs_missing",
        "ood_failure_blocks_promotion",
        "missing_ood_failure_evidence_in_claim_registry",
        "missing_claim_registry_for_ood_failure",
    }
)
ALLOWED_FINETUNING_QUANTIZATION_BITS: frozenset[int] = frozenset({4, 8, 16})
ALLOWED_QLORA_QUANTIZATION_BITS: frozenset[int] = frozenset({4, 8})
ALLOWED_FINETUNING_BACKENDS: frozenset[str] = frozenset(
    {"torch_peft", "torch_deterministic", "numpy_deterministic"}
)


class FineTuningMethod(str, Enum):
    """Métodos produtivos suportados pelo pipeline canônico de fine-tuning."""

    SFT = "SFT"
    QLORA = "QLORA"
    DPO = "DPO"


ALLOWED_FINETUNING_METHODS: frozenset[str] = frozenset(m.value for m in FineTuningMethod)


def _require_non_zero_sha256_f1(value: Any, field_name: str) -> str:
    hex_val = _require_hex(
        value.strip().lower() if isinstance(value, str) else value,
        64,
        field_name,
    )
    if hex_val == "0" * 64:
        raise ExperimentContractError(
            f"Campo '{field_name}' não pode ser o digest nulo (all-zeros).",
            reason=f"zero_{field_name}",
            invariant="F0-I03",
        )
    return hex_val


def _coerce_finetuning_method(value: Any) -> FineTuningMethod:
    if isinstance(value, FineTuningMethod):
        return value
    if isinstance(value, str):
        normalized = value.strip().upper()
        for member in FineTuningMethod:
            if member.value == normalized:
                return member
    raise ExperimentContractError(
        f"Método de fine-tuning inválido: {value!r} (esperado: SFT, QLORA ou DPO).",
        reason="invalid_finetuning_method",
        invariant="F0-I03",
    )


@dataclass(frozen=True)
class FineTuningDatasetManifestF1:
    """Manifesto F1 imutável de dataset de fine-tuning com filtro anti-contaminação F2/F6 e DATA-G1..G3."""

    dataset_id: str
    method: FineTuningMethod
    dataset_sha256: str
    tokenizer_digest: str
    sample_count: int
    contamination_filter: ContaminationFilterSpec
    eval_contamination_rate_pct: float = 0.0
    contaminated_eval_items: int = 0
    eval_suites_checked: tuple[str, ...] = ()
    training_data_provenance: tuple[TrainingDataProvenanceRecord, ...] = ()
    versioned_data_card: VersionedDataCard | None = None
    generalization_hypothesis: GeneralizationHypothesis | None = None
    schema_version: str = FINETUNING_DATASET_MANIFEST_SCHEMA_VERSION

    def validate_gpai_provenance(self) -> dict[str, Any]:
        """Valida em modo fail-closed proveniência GPAI e VersionedDataCard via validador canônico."""
        return validate_gpai_training_data_provenance(
            self.training_data_provenance,
            self.versioned_data_card,
        )

    def to_canonical_dict(self, *, require_gpai_data_provenance: bool = True) -> dict[str, Any]:
        """Valida em modo fail-closed o manifesto F1 de fine-tuning (contaminação <= 0% e DATA-G1..G3)."""
        if self.schema_version != FINETUNING_DATASET_MANIFEST_SCHEMA_VERSION:
            raise ExperimentContractError(
                "schema_version incompatível em FineTuningDatasetManifestF1: "
                f"{self.schema_version!r}.",
                reason="invalid_finetuning_dataset_schema_version",
                invariant="F0-I03",
            )
        dataset_id = _require_non_empty_str(self.dataset_id, "dataset_id")
        method = _coerce_finetuning_method(self.method)
        dataset_sha256 = _require_non_zero_sha256_f1(self.dataset_sha256, "dataset_sha256")
        tokenizer_digest = _require_non_zero_sha256_f1(self.tokenizer_digest, "tokenizer_digest")
        sample_count = _require_strict_pos_int(self.sample_count, "sample_count", min_value=1)

        if not isinstance(self.contamination_filter, ContaminationFilterSpec):
            raise ExperimentContractError(
                "FineTuningDatasetManifestF1 exige ContaminationFilterSpec válido (F2/F6).",
                reason="missing_contamination_filter",
                invariant="F0-I03",
            )
        contamination_cfg = self.contamination_filter.to_canonical_dict()

        contamination_pct = _require_finite_number(
            self.eval_contamination_rate_pct,
            "eval_contamination_rate_pct",
            min_value=0.0,
        )
        if contamination_pct > 100.0:
            raise ExperimentContractError(
                f"eval_contamination_rate_pct fora do intervalo [0, 100]: {contamination_pct!r}.",
                reason="invalid_eval_contamination_rate_pct",
                invariant="F0-I03",
            )
        contaminated_items = _require_strict_non_neg_int(
            self.contaminated_eval_items, "contaminated_eval_items"
        )
        if contamination_pct > 0.0 or contaminated_items > 0:
            raise ExperimentContractError(
                "Contaminação > 0% detectada no manifesto F1 de fine-tuning "
                f"(rate={contamination_pct:.4f}%, items={contaminated_items}); bloqueado fail-closed.",
                reason="finetuning_eval_contamination_detected",
                invariant="F0-I03",
                eval_contamination_rate_pct=contamination_pct,
            )

        if isinstance(self.eval_suites_checked, (str, bytes)) or not isinstance(
            self.eval_suites_checked, Sequence
        ):
            raise ExperimentContractError(
                "eval_suites_checked deve ser sequência de suítes de avaliação verificadas.",
                reason="invalid_eval_suites_checked",
                invariant="F0-I03",
            )
        cleaned_suites = tuple(
            sorted(
                {_require_non_empty_str(s, "eval_suite_checked") for s in self.eval_suites_checked}
            )
        )
        missing_families = [
            family
            for family in REQUIRED_CONTAMINATION_EVAL_FAMILIES
            if not any(_suite_matches_family(suite, family) for suite in cleaned_suites)
        ]
        if missing_families:
            raise ExperimentContractError(
                "FineTuningDatasetManifestF1 deve verificar contaminação contra famílias F2 e F6; "
                f"ausentes: {', '.join(missing_families)}.",
                reason="missing_required_eval_contamination_suites",
                invariant="F0-I03",
            )

        canonical: dict[str, Any] = {
            "contaminated_eval_items": contaminated_items,
            "contamination_filter": contamination_cfg,
            "dataset_id": dataset_id,
            "dataset_sha256": dataset_sha256,
            "eval_contamination_rate_pct": round(contamination_pct, 6),
            "eval_suites_checked": list(cleaned_suites),
            "method": method.value,
            "sample_count": sample_count,
            "schema_version": self.schema_version,
            "tokenizer_digest": tokenizer_digest,
        }

        has_provenance = (
            not isinstance(self.training_data_provenance, (str, bytes))
            and isinstance(self.training_data_provenance, Sequence)
            and len(self.training_data_provenance) > 0
        )
        if isinstance(self.training_data_provenance, (str, bytes)) or not isinstance(
            self.training_data_provenance, Sequence
        ):
            raise ExperimentContractError(
                "training_data_provenance deve ser sequência de TrainingDataProvenanceRecord.",
                reason="invalid_training_data_provenance_record",
                invariant="F0-I03",
            )

        if require_gpai_data_provenance or (
            has_provenance and self.versioned_data_card is not None
        ):
            gpai_summary = validate_gpai_training_data_provenance(
                self.training_data_provenance,
                self.versioned_data_card,
            )
            canonical["training_data_provenance"] = gpai_summary["training_data_provenance"]
            canonical["training_data_provenance_digest"] = gpai_summary[
                "training_data_provenance_digest"
            ]
            canonical["versioned_data_card"] = gpai_summary["data_card"]
            canonical["versioned_data_card_digest"] = gpai_summary["data_card_digest"]
        else:
            if has_provenance:
                prov_canonical: list[dict[str, Any]] = []
                for record in self.training_data_provenance:
                    if not isinstance(record, TrainingDataProvenanceRecord):
                        raise ExperimentContractError(
                            "Cada entrada de training_data_provenance deve ser TrainingDataProvenanceRecord.",
                            reason="invalid_training_data_provenance_record",
                            invariant="F0-I03",
                        )
                    prov_canonical.append(record.to_canonical_dict())
                prov_canonical.sort(key=lambda item: (item["source"], item["license"]))
                canonical["training_data_provenance"] = prov_canonical
                canonical["training_data_provenance_digest"] = sha256_canonical(prov_canonical)
            if self.versioned_data_card is not None:
                if not isinstance(self.versioned_data_card, VersionedDataCard):
                    raise ExperimentContractError(
                        "versioned_data_card deve ser instância válida de VersionedDataCard.",
                        reason="invalid_versioned_data_card",
                        invariant="F0-I03",
                    )
                canonical["versioned_data_card"] = self.versioned_data_card.to_canonical_dict()
                canonical["versioned_data_card_digest"] = (
                    self.versioned_data_card.canonical_digest()
                )

        if self.generalization_hypothesis is not None:
            if not isinstance(self.generalization_hypothesis, GeneralizationHypothesis):
                raise ExperimentContractError(
                    "generalization_hypothesis deve ser instância válida de GeneralizationHypothesis.",
                    reason="invalid_generalization_hypothesis",
                    invariant="F0-I03",
                )
            self.generalization_hypothesis.validate()
            canonical["generalization_hypothesis"] = (
                self.generalization_hypothesis.to_canonical_dict()
            )
            canonical["generalization_hypothesis_digest"] = (
                self.generalization_hypothesis.canonical_digest()
            )

        return canonical

    def canonical_digest(self) -> str:
        """Retorna o digest SHA-256 canônico do manifesto F1 de fine-tuning."""
        return sha256_canonical(self.to_canonical_dict())


def validate_finetuning_dataset_contamination(
    manifest: FineTuningDatasetManifestF1,
    *,
    finetuning_texts: Sequence[str],
    eval_texts_by_suite: Mapping[str, Sequence[str]],
) -> FineTuningDatasetManifestF1:
    """Verifica anti-contaminação determinística (exata e n-gramas) contra suítes F2/F6."""
    if not isinstance(manifest, FineTuningDatasetManifestF1):
        raise ExperimentContractError(
            "manifest deve ser instância válida de FineTuningDatasetManifestF1.",
            reason="invalid_finetuning_dataset_manifest",
            invariant="F0-I03",
        )
    canonical = manifest.to_canonical_dict()
    if isinstance(finetuning_texts, (str, bytes)) or not isinstance(finetuning_texts, Sequence):
        raise ExperimentContractError(
            "finetuning_texts deve ser sequência de textos de treino.",
            reason="invalid_finetuning_texts",
            invariant="F0-I03",
        )
    if not isinstance(eval_texts_by_suite, Mapping) or not eval_texts_by_suite:
        raise ExperimentContractError(
            "eval_texts_by_suite deve conter as suítes de avaliação F2 e F6.",
            reason="invalid_eval_texts_by_suite",
            invariant="F0-I03",
        )

    contamination_cfg = canonical["contamination_filter"]
    excluded_suites = {suite.lower() for suite in contamination_cfg["eval_sets_excluded"]}
    ngram_size = int(contamination_cfg["ngram_size"])

    train_ngrams: set[tuple[str, ...]] = set()
    train_short_texts: set[str] = set()
    for text in finetuning_texts:
        tokens = _normalize_contamination_tokens(text, "finetuning_text")
        if tokens:
            train_short_texts.add(" ".join(tokens))
            train_ngrams.update(_extract_token_ngrams(tokens, ngram_size))

    checked_suites: list[str] = []
    total_eval_items = 0
    contaminated_eval_items = 0

    for suite_name, eval_texts in sorted(eval_texts_by_suite.items()):
        clean_suite = _require_non_empty_str(suite_name, "eval_suite_name")
        if clean_suite.lower() not in excluded_suites:
            raise ExperimentContractError(
                f"Suíte de avaliação {clean_suite!r} ausente em eval_sets_excluded.",
                reason="uncovered_eval_suite",
                invariant="F0-I03",
            )
        if isinstance(eval_texts, (str, bytes)) or not isinstance(eval_texts, Sequence):
            raise ExperimentContractError(
                f"Textos da suíte {clean_suite!r} devem ser sequência de strings.",
                reason="invalid_eval_suite_texts",
                invariant="F0-I03",
            )
        checked_suites.append(clean_suite)
        for eval_text in eval_texts:
            tokens = _normalize_contamination_tokens(eval_text, f"eval_text[{clean_suite}]")
            if not tokens:
                continue
            total_eval_items += 1
            if len(tokens) < ngram_size:
                if " ".join(tokens) in train_short_texts:
                    contaminated_eval_items += 1
            else:
                item_ngrams = _extract_token_ngrams(tokens, ngram_size)
                if item_ngrams & train_ngrams:
                    contaminated_eval_items += 1

    missing_families = [
        family
        for family in REQUIRED_CONTAMINATION_EVAL_FAMILIES
        if not any(_suite_matches_family(suite, family) for suite in checked_suites)
    ]
    if missing_families:
        raise ExperimentContractError(
            "Verificação de contaminação de fine-tuning exige cobertura de suítes F2 e F6; "
            f"ausentes: {', '.join(missing_families)}.",
            reason="missing_required_eval_contamination_suites",
            invariant="F0-I03",
        )

    if contaminated_eval_items > 0:
        rate_pct = round((contaminated_eval_items / max(total_eval_items, 1)) * 100.0, 6)
        raise ExperimentContractError(
            f"Contaminação de fine-tuning detectada contra suítes F2/F6: "
            f"{contaminated_eval_items}/{total_eval_items} itens ({rate_pct:.4f}%).",
            reason="finetuning_eval_contamination_detected",
            invariant="F0-I03",
            eval_contamination_rate_pct=rate_pct,
        )

    return manifest


@dataclass(frozen=True)
class FineTuningAdapterArtifact:
    """Contrato imutável do artefato de adaptador produzido por fine-tuning SFT/QLoRA/DPO."""

    adapter_id: str
    method: FineTuningMethod
    base_model_id: str
    base_model_digest: str
    tokenizer_digest: str
    f1_dataset_digest: str
    adapter_sha256: str
    lora_rank: int
    quantization_bits: int
    lora_alpha: float = 16.0
    seed: int = 0
    backend: str = "numpy_deterministic"
    train_steps: int = 1
    initial_loss: float = 0.0
    final_loss: float = 0.0
    schema_version: str = FINETUNING_ADAPTER_ARTIFACT_SCHEMA_VERSION

    @property
    def adapter_weights_sha256(self) -> str:
        """Alias canônico para `adapter_sha256`."""
        return self.adapter_sha256

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida em modo fail-closed o artefato de adaptador de fine-tuning."""
        if self.schema_version != FINETUNING_ADAPTER_ARTIFACT_SCHEMA_VERSION:
            raise ExperimentContractError(
                "schema_version incompatível em FineTuningAdapterArtifact: "
                f"{self.schema_version!r}.",
                reason="invalid_finetuning_adapter_schema_version",
                invariant="F0-I03",
            )
        adapter_id = _require_non_empty_str(self.adapter_id, "adapter_id")
        base_model_id = _require_non_empty_str(self.base_model_id, "base_model_id")
        method = _coerce_finetuning_method(self.method)
        base_model_digest = _require_non_zero_sha256_f1(self.base_model_digest, "base_model_digest")
        tokenizer_digest = _require_non_zero_sha256_f1(self.tokenizer_digest, "tokenizer_digest")
        f1_dataset_digest = _require_non_zero_sha256_f1(self.f1_dataset_digest, "f1_dataset_digest")
        adapter_sha256 = _require_non_zero_sha256_f1(self.adapter_sha256, "adapter_sha256")
        lora_rank = _require_strict_non_neg_int(self.lora_rank, "lora_rank")
        quantization_bits = _require_strict_pos_int(self.quantization_bits, "quantization_bits")
        if quantization_bits not in ALLOWED_FINETUNING_QUANTIZATION_BITS:
            raise ExperimentContractError(
                f"quantization_bits deve estar em {sorted(ALLOWED_FINETUNING_QUANTIZATION_BITS)}; "
                f"recebido {quantization_bits!r}.",
                reason="invalid_quantization_bits",
                invariant="F0-I03",
            )
        if method is FineTuningMethod.QLORA:
            if lora_rank < 1:
                raise ExperimentContractError(
                    "QLoRA exige lora_rank >= 1.",
                    reason="invalid_qlora_rank",
                    invariant="F0-I03",
                )
            if quantization_bits not in ALLOWED_QLORA_QUANTIZATION_BITS:
                raise ExperimentContractError(
                    f"QLoRA exige quantization_bits em {sorted(ALLOWED_QLORA_QUANTIZATION_BITS)}; "
                    f"recebido {quantization_bits!r}.",
                    reason="invalid_qlora_quantization_bits",
                    invariant="F0-I03",
                )
        lora_alpha = _require_finite_number(self.lora_alpha, "lora_alpha", strictly_positive=True)
        seed = _require_strict_non_neg_int(self.seed, "seed")
        backend = _require_non_empty_str(self.backend, "backend").lower()
        if backend not in ALLOWED_FINETUNING_BACKENDS:
            raise ExperimentContractError(
                f"Backend de fine-tuning não permitido (fail-closed): {self.backend!r}.",
                reason="invalid_finetuning_backend",
                invariant="F0-I03",
            )
        train_steps = _require_strict_pos_int(self.train_steps, "train_steps", min_value=1)
        initial_loss = _require_finite_number(self.initial_loss, "initial_loss", min_value=0.0)
        final_loss = _require_finite_number(self.final_loss, "final_loss", min_value=0.0)
        return {
            "adapter_id": adapter_id,
            "adapter_sha256": adapter_sha256,
            "backend": backend,
            "base_model_digest": base_model_digest,
            "base_model_id": base_model_id,
            "f1_dataset_digest": f1_dataset_digest,
            "final_loss": round(final_loss, 6),
            "initial_loss": round(initial_loss, 6),
            "lora_alpha": round(lora_alpha, 6),
            "lora_rank": lora_rank,
            "method": method.value,
            "quantization_bits": quantization_bits,
            "schema_version": self.schema_version,
            "seed": seed,
            "tokenizer_digest": tokenizer_digest,
            "train_steps": train_steps,
        }

    def artifact_digest(self) -> str:
        """Retorna o digest SHA-256 canônico do `FineTuningAdapterArtifact`."""
        return sha256_canonical(self.to_canonical_dict())


class GeneralizationGateError(ExperimentContractError):
    """Erro fail-closed dos gates de generalização GEN-G1..G3 (F1/F2)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "generalization_gate_failed",
        invariant: str = "F0-I03",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


def _require_unit_interval_gen(
    value: Any,
    field_name: str,
    *,
    strictly_positive: bool = False,
) -> float:
    try:
        fval = _require_finite_number(
            value,
            field_name,
            min_value=0.0,
            strictly_positive=strictly_positive,
        )
    except ExperimentContractError as exc:
        raise GeneralizationGateError(str(exc), reason=exc.reason) from exc
    if fval > 1.0:
        raise GeneralizationGateError(
            f"Campo numérico '{field_name}' deve estar no intervalo [0.0, 1.0]: {value!r}",
            reason=f"invalid_{field_name}",
        )
    return fval


@dataclass(frozen=True)
class GeneralizationHypothesis:
    """Hipótese pré-registrada de generalização (margem, norma e geometria de manifold) — GEN-G1."""

    hypothesis_id: str
    experiment_id: str
    architecture_family: str
    margin_bound: float
    norm_bound: float
    manifold_geometry: str
    manifold_intrinsic_dim: int
    min_grokking_eval_accuracy: float
    max_ood_degradation: float
    preregistered_at: int
    prereg_digest: str | None = None
    epistemic_status: str = "HYPOTHESIS"
    schema_version: str = GENERALIZATION_HYPOTHESIS_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida e serializa a hipótese de generalização em dicionário canônico JCS."""
        if self.schema_version != GENERALIZATION_HYPOTHESIS_SCHEMA_VERSION:
            raise GeneralizationGateError(
                f"schema_version não suportada para GeneralizationHypothesis: {self.schema_version!r}.",
                reason="unsupported_generalization_hypothesis_schema",
            )
        try:
            hypothesis_id = _require_non_empty_str(self.hypothesis_id, "hypothesis_id")
            experiment_id = _require_non_empty_str(self.experiment_id, "experiment_id")
            architecture_family = _require_non_empty_str(
                self.architecture_family, "architecture_family"
            ).lower()
            margin_bound = _require_finite_number(
                self.margin_bound, "margin_bound", strictly_positive=True
            )
            norm_bound = _require_finite_number(
                self.norm_bound, "norm_bound", strictly_positive=True
            )
            manifold_geometry = _require_non_empty_str(self.manifold_geometry, "manifold_geometry")
            manifold_intrinsic_dim = _require_strict_pos_int(
                self.manifold_intrinsic_dim, "manifold_intrinsic_dim", min_value=1
            )
            preregistered_at = _require_strict_non_neg_int(
                self.preregistered_at, "preregistered_at"
            )
            epistemic_status = _require_non_empty_str(self.epistemic_status, "epistemic_status")
        except ExperimentContractError as exc:
            raise GeneralizationGateError(str(exc), reason=exc.reason) from exc

        min_grokking_eval_accuracy = _require_unit_interval_gen(
            self.min_grokking_eval_accuracy,
            "min_grokking_eval_accuracy",
            strictly_positive=True,
        )
        max_ood_degradation = _require_unit_interval_gen(
            self.max_ood_degradation,
            "max_ood_degradation",
        )
        canonical: dict[str, Any] = {
            "architecture_family": architecture_family,
            "epistemic_status": epistemic_status,
            "experiment_id": experiment_id,
            "hypothesis_id": hypothesis_id,
            "manifold_geometry": manifold_geometry,
            "manifold_intrinsic_dim": manifold_intrinsic_dim,
            "margin_bound": round(margin_bound, 6),
            "max_ood_degradation": round(max_ood_degradation, 6),
            "min_grokking_eval_accuracy": round(min_grokking_eval_accuracy, 6),
            "norm_bound": round(norm_bound, 6),
            "preregistered_at": preregistered_at,
            "schema_version": self.schema_version,
        }
        computed_digest = sha256_jcs_canonical(canonical)
        if self.prereg_digest is not None:
            try:
                provided = _require_non_zero_sha256_f1(self.prereg_digest, "prereg_digest")
            except ExperimentContractError as exc:
                raise GeneralizationGateError(str(exc), reason=exc.reason) from exc
            if provided != computed_digest:
                raise GeneralizationGateError(
                    "prereg_digest informado diverge do digest JCS canônico da GeneralizationHypothesis.",
                    reason="generalization_hypothesis_digest_mismatch",
                )
        return canonical

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 JCS canônico da `GeneralizationHypothesis`."""
        return sha256_jcs_canonical(self.to_canonical_dict())

    def validate(self) -> GeneralizationHypothesis:
        """Valida estruturalmente a `GeneralizationHypothesis` em modo fail-closed."""
        self.to_canonical_dict()
        return self


@dataclass(frozen=True)
class OodFailureEvidenceItem:
    """Item de evidência (`EvidenceItem`) registrado no Claim Registry em caso de falha OOD — GEN-G3."""

    evidence_id: str
    claim_id: str
    experiment_id: str
    hypothesis_digest: str
    architecture_family: str
    ood_domain: str
    ood_score: float
    expected_ood_floor: float
    degradation_delta: float
    failure_reason: str
    recorded_at: int
    epistemic_label: str = "REFUTED"
    item_kind: Literal["evidence_item"] = "evidence_item"
    schema_version: str = OOD_FAILURE_EVIDENCE_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida e serializa o `OodFailureEvidenceItem` em dicionário canônico JCS."""
        if self.schema_version != OOD_FAILURE_EVIDENCE_SCHEMA_VERSION:
            raise GeneralizationGateError(
                f"schema_version não suportada para OodFailureEvidenceItem: {self.schema_version!r}.",
                reason="unsupported_ood_failure_evidence_schema",
            )
        if self.item_kind != "evidence_item":
            raise GeneralizationGateError(
                f"item_kind deve ser 'evidence_item'; recebido {self.item_kind!r}.",
                reason="invalid_ood_evidence_item_kind",
            )
        try:
            evidence_id = _require_non_empty_str(self.evidence_id, "evidence_id")
            claim_id = _require_non_empty_str(self.claim_id, "claim_id")
            experiment_id = _require_non_empty_str(self.experiment_id, "experiment_id")
            hypothesis_digest = _require_non_zero_sha256_f1(
                self.hypothesis_digest, "hypothesis_digest"
            )
            architecture_family = _require_non_empty_str(
                self.architecture_family, "architecture_family"
            ).lower()
            ood_domain = _require_non_empty_str(self.ood_domain, "ood_domain")
            failure_reason = _require_non_empty_str(self.failure_reason, "failure_reason")
            recorded_at = _require_strict_non_neg_int(self.recorded_at, "recorded_at")
            epistemic_label = _require_non_empty_str(self.epistemic_label, "epistemic_label")
        except ExperimentContractError as exc:
            raise GeneralizationGateError(str(exc), reason=exc.reason) from exc

        ood_score = _require_unit_interval_gen(self.ood_score, "ood_score")
        expected_ood_floor = _require_unit_interval_gen(
            self.expected_ood_floor, "expected_ood_floor"
        )
        degradation_delta = _require_unit_interval_gen(self.degradation_delta, "degradation_delta")
        return {
            "architecture_family": architecture_family,
            "claim_id": claim_id,
            "degradation_delta": round(degradation_delta, 6),
            "epistemic_label": epistemic_label,
            "evidence_id": evidence_id,
            "expected_ood_floor": round(expected_ood_floor, 6),
            "experiment_id": experiment_id,
            "failure_reason": failure_reason,
            "hypothesis_digest": hypothesis_digest,
            "item_kind": self.item_kind,
            "ood_domain": ood_domain,
            "ood_score": round(ood_score, 6),
            "recorded_at": recorded_at,
            "schema_version": self.schema_version,
        }

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 JCS canônico do `OodFailureEvidenceItem`."""
        return sha256_jcs_canonical(self.to_canonical_dict())

    def validate(self) -> OodFailureEvidenceItem:
        """Valida estruturalmente o `OodFailureEvidenceItem` em modo fail-closed."""
        self.to_canonical_dict()
        return self


class ClaimRegistry:
    """Registro append-only de evidências de falha OOD (`EvidenceItem`) para auditoria de claims."""

    def __init__(self) -> None:
        self._items: list[OodFailureEvidenceItem] = []
        self._digests_by_id: dict[str, str] = {}

    def register_ood_failure(self, item: OodFailureEvidenceItem) -> str:
        """Registra um `OodFailureEvidenceItem` validado de forma append-only e idempotente."""
        if not isinstance(item, OodFailureEvidenceItem):
            raise GeneralizationGateError(
                "ClaimRegistry aceita apenas instâncias válidas de OodFailureEvidenceItem, "
                f"recebido {type(item).__name__}.",
                reason="invalid_ood_failure_evidence_item",
            )
        item.validate()
        digest = item.canonical_digest()
        existing = self._digests_by_id.get(item.evidence_id)
        if existing is not None:
            if existing != digest:
                raise GeneralizationGateError(
                    f"Conflito de integridade no ClaimRegistry para evidence_id={item.evidence_id!r}.",
                    reason="claim_registry_evidence_conflict",
                )
            return existing
        self._items.append(item)
        self._digests_by_id[item.evidence_id] = digest
        return digest

    def evidence_for_claim(self, claim_id: str) -> tuple[OodFailureEvidenceItem, ...]:
        """Retorna todos os `OodFailureEvidenceItem` associados a um `claim_id`."""
        clean = _require_non_empty_str(claim_id, "claim_id")
        return tuple(item for item in self._items if item.claim_id.strip() == clean)

    def evidence_for_experiment(self, experiment_id: str) -> tuple[OodFailureEvidenceItem, ...]:
        """Retorna todos os `OodFailureEvidenceItem` associados a um `experiment_id`."""
        clean = _require_non_empty_str(experiment_id, "experiment_id")
        return tuple(item for item in self._items if item.experiment_id.strip() == clean)

    def has_ood_failure_evidence(
        self,
        experiment_id: str,
        *,
        hypothesis_digest: str | None = None,
    ) -> bool:
        """Verifica se há pelo menos um `OodFailureEvidenceItem` registrado para o experimento."""
        clean_exp = _require_non_empty_str(experiment_id, "experiment_id")
        expected_digest = (
            _require_non_zero_sha256_f1(hypothesis_digest, "hypothesis_digest")
            if hypothesis_digest is not None
            else None
        )
        for item in self._items:
            if item.experiment_id.strip() != clean_exp:
                continue
            if (
                expected_digest is not None
                and item.hypothesis_digest.strip().lower() != expected_digest
            ):
                continue
            return True
        return False

    def all_items(self) -> tuple[OodFailureEvidenceItem, ...]:
        """Retorna todos os itens de evidência registrados em ordem append-only."""
        return tuple(self._items)

    def registry_digest(self) -> str:
        """Retorna o digest SHA-256 JCS canônico do estado completo do ClaimRegistry."""
        return sha256_jcs_canonical(
            {
                "evidence_digests": [item.canonical_digest() for item in self._items],
                "item_count": len(self._items),
            }
        )


@dataclass(frozen=True)
class GrokkingPhasePoint:
    """Ponto de trajetória de treinamento/validação para auditoria controlada de grokking."""

    step: int
    train_accuracy: float
    val_accuracy: float
    weight_norm: float
    margin: float


@dataclass(frozen=True)
class GrokkingFamilyRun:
    """Execução controlada de grokking para uma família arquitetural específica (GEN-G2)."""

    architecture_family: str
    task_name: str
    seed: int
    trajectory: tuple[GrokkingPhasePoint, ...]


@dataclass(frozen=True)
class GrokkingSuiteResult:
    """Veredito da suíte controlada de grokking para uma família arquitetural (GEN-G2)."""

    architecture_family: str
    task_name: str
    seed: int
    memorization_step: int | None
    grokking_step: int | None
    delayed_generalization_detected: bool
    final_val_accuracy: float
    final_margin: float
    final_weight_norm: float
    passed: bool
    reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class GeneralizationGateReport:
    """Relatório consolidado dos gates de generalização GEN-G1..G3."""

    gen_g1_hypothesis_preregistered: bool
    gen_g2_grokking_verified: bool
    gen_g3_ood_evidence_compliant: bool
    promotion_allowed: bool
    hypothesis_digest: str | None
    grokking_results: tuple[GrokkingSuiteResult, ...] = ()
    ood_evidence_items: tuple[OodFailureEvidenceItem, ...] = ()
    reasons: tuple[str, ...] = ()


def validate_generalization_promotion(
    manifest: ExperimentManifest,
    *,
    ood_score: float,
    expected_ood_floor: float,
    claim_registry: ClaimRegistry | None = None,
    grokking_results: Sequence[GrokkingSuiteResult] = (),
    ood_domain_scores: Mapping[str, float] | None = None,
    claim_id: str | None = None,
    recorded_at: int = 0,
    auto_register_ood_failure: bool = True,
    require_grokking_results: bool = False,
    raise_on_failure: bool = True,
) -> GeneralizationGateReport:
    """Valida promoção fail-closed sob os gates GEN-G1..G3 com registro automático de falha OOD."""
    if not isinstance(manifest, ExperimentManifest):
        raise GeneralizationGateError(
            "manifest deve ser uma instância válida de ExperimentManifest.",
            reason="invalid_experiment_manifest",
        )
    manifest.validate()

    valid_ood_score = _require_unit_interval_gen(ood_score, "ood_score")
    valid_ood_floor = _require_unit_interval_gen(expected_ood_floor, "expected_ood_floor")
    try:
        valid_recorded_at = _require_strict_non_neg_int(recorded_at, "recorded_at")
    except ExperimentContractError as exc:
        raise GeneralizationGateError(str(exc), reason=exc.reason) from exc

    if not isinstance(auto_register_ood_failure, bool):
        raise GeneralizationGateError(
            "auto_register_ood_failure deve ser booleano explícito.",
            reason="invalid_auto_register_ood_failure",
        )
    if not isinstance(require_grokking_results, bool):
        raise GeneralizationGateError(
            "require_grokking_results deve ser booleano explícito.",
            reason="invalid_require_grokking_results",
        )
    if not isinstance(raise_on_failure, bool):
        raise GeneralizationGateError(
            "raise_on_failure deve ser booleano explícito.",
            reason="invalid_raise_on_failure",
        )

    results_tuple = tuple(grokking_results)
    for res in results_tuple:
        if not isinstance(res, GrokkingSuiteResult):
            raise GeneralizationGateError(
                f"grokking_results exige instâncias de GrokkingSuiteResult; recebido {type(res).__name__}.",
                reason="invalid_grokking_suite_result",
            )

    # GEN-G1: Hipótese de generalização pré-registrada (margem, norma, geometria de manifold).
    hypothesis = manifest.generalization_hypothesis
    if hypothesis is None:
        report = GeneralizationGateReport(
            gen_g1_hypothesis_preregistered=False,
            gen_g2_grokking_verified=False,
            gen_g3_ood_evidence_compliant=False,
            promotion_allowed=False,
            hypothesis_digest=None,
            grokking_results=results_tuple,
            ood_evidence_items=(),
            reasons=("missing_preregistered_generalization_hypothesis",),
        )
        if raise_on_failure:
            raise GeneralizationGateError(
                "Promoção bloqueada (GEN-G1): GeneralizationHypothesis pré-registrada ausente no ExperimentManifest.",
                reason="missing_preregistered_generalization_hypothesis",
            )
        return report

    hypothesis.validate()
    hypothesis_digest = hypothesis.canonical_digest()
    target_family = hypothesis.architecture_family.strip().lower()
    reasons: list[str] = []

    # GEN-G2: Suíte controlada de grokking por família arquitetural.
    gen_g2_verified = True
    if not results_tuple:
        if require_grokking_results:
            gen_g2_verified = False
            reasons.append("grokking_runs_missing")
    else:
        family_results = tuple(
            res for res in results_tuple if res.architecture_family.strip().lower() == target_family
        )
        if not family_results:
            gen_g2_verified = False
            reasons.append("grokking_family_mismatch")
        elif any(
            (not res.passed)
            or (not res.delayed_generalization_detected)
            or (res.final_val_accuracy < hypothesis.min_grokking_eval_accuracy)
            or (res.final_margin < hypothesis.margin_bound)
            or (res.final_weight_norm > hypothesis.norm_bound)
            for res in family_results
        ):
            gen_g2_verified = False
            reasons.append("grokking_suite_failed")

    # GEN-G3: Detecção de falha OOD e registro automático como OodFailureEvidenceItem no ClaimRegistry.
    ood_failures: list[tuple[str, float, float, str]] = []
    if ood_domain_scores is not None:
        if not isinstance(ood_domain_scores, Mapping):
            raise GeneralizationGateError(
                "ood_domain_scores deve ser um mapeamento domínio -> pontuação OOD.",
                reason="invalid_ood_domain_scores",
            )
        for raw_domain in sorted(ood_domain_scores.keys()):
            domain = _require_non_empty_str(raw_domain, "ood_domain")
            domain_score = _require_unit_interval_gen(
                ood_domain_scores[raw_domain], f"ood_domain_scores.{domain}"
            )
            delta = round(max(0.0, valid_ood_floor - domain_score), 6)
            if domain_score < valid_ood_floor or delta > hypothesis.max_ood_degradation:
                ood_failures.append((domain, domain_score, delta, "ood_domain_below_floor"))

    agg_delta = round(max(0.0, valid_ood_floor - valid_ood_score), 6)
    if valid_ood_score < valid_ood_floor or agg_delta > hypothesis.max_ood_degradation:
        ood_failures.append(("aggregate_ood", valid_ood_score, agg_delta, "ood_score_below_floor"))

    registered_items: list[OodFailureEvidenceItem] = []
    gen_g3_compliant = True
    effective_claim_id = (
        _require_non_empty_str(claim_id, "claim_id")
        if claim_id is not None
        else f"claim:{manifest.experiment_id.strip()}:{hypothesis.hypothesis_id.strip()}"
    )

    if ood_failures:
        gen_g3_compliant = False
        if claim_registry is None:
            reasons.append("missing_claim_registry_for_ood_failure")
            reasons.append("ood_failure_blocks_promotion")
        else:
            if not isinstance(claim_registry, ClaimRegistry):
                raise GeneralizationGateError(
                    "claim_registry deve ser uma instância válida de ClaimRegistry.",
                    reason="invalid_claim_registry",
                )
            if auto_register_ood_failure:
                for domain, score, delta, fail_reason in ood_failures:
                    ev_seed = sha256_jcs_canonical(
                        {
                            "architecture_family": target_family,
                            "claim_id": effective_claim_id,
                            "experiment_id": manifest.experiment_id.strip(),
                            "hypothesis_digest": hypothesis_digest,
                            "ood_domain": domain,
                            "ood_score": round(score, 6),
                            "recorded_at": valid_recorded_at,
                        }
                    )
                    item = OodFailureEvidenceItem(
                        evidence_id=f"ev-ood-{ev_seed[:16]}",
                        claim_id=effective_claim_id,
                        experiment_id=manifest.experiment_id.strip(),
                        hypothesis_digest=hypothesis_digest,
                        architecture_family=target_family,
                        ood_domain=domain,
                        ood_score=score,
                        expected_ood_floor=valid_ood_floor,
                        degradation_delta=delta,
                        failure_reason=fail_reason,
                        recorded_at=valid_recorded_at,
                    )
                    claim_registry.register_ood_failure(item)
                    registered_items.append(item)
                reasons.append("ood_failure_blocks_promotion")
            else:
                has_registered = claim_registry.has_ood_failure_evidence(
                    manifest.experiment_id.strip(),
                    hypothesis_digest=hypothesis_digest,
                )
                if not has_registered:
                    reasons.append("missing_ood_failure_evidence_in_claim_registry")
                else:
                    registered_items.extend(
                        claim_registry.evidence_for_experiment(manifest.experiment_id.strip())
                    )
                reasons.append("ood_failure_blocks_promotion")

    dedup_reasons = tuple(dict.fromkeys(reasons))
    promotion_allowed = gen_g2_verified and gen_g3_compliant and not dedup_reasons
    report = GeneralizationGateReport(
        gen_g1_hypothesis_preregistered=True,
        gen_g2_grokking_verified=gen_g2_verified,
        gen_g3_ood_evidence_compliant=gen_g3_compliant,
        promotion_allowed=promotion_allowed,
        hypothesis_digest=hypothesis_digest,
        grokking_results=results_tuple,
        ood_evidence_items=tuple(registered_items),
        reasons=dedup_reasons,
    )
    if not promotion_allowed and raise_on_failure:
        primary_reason = dedup_reasons[0] if dedup_reasons else "generalization_gate_failed"
        raise GeneralizationGateError(
            f"Promoção bloqueada pelos gates de generalização GEN-G1..G3: {', '.join(dedup_reasons)}.",
            reason=primary_reason,
        )
    return report


__all__ = [
    "ALLOWED_BENCHMARK_OVERLAP_IMPACTS",
    "ALLOWED_CONSENT_STATUSES",
    "ALLOWED_COPYRIGHT_LEGAL_BASES",
    "ALLOWED_FINETUNING_BACKENDS",
    "ALLOWED_FINETUNING_METHODS",
    "ALLOWED_FINETUNING_QUANTIZATION_BITS",
    "ALLOWED_QLORA_QUANTIZATION_BITS",
    "ALLOWED_TASK_TRANSITIONS",
    "COGNITIVE_PREREG_SCHEMA_VERSION",
    "DEFAULT_BENCHMARK_VOCAB_SIZES",
    "DEFAULT_F2_PREREG_METRICS",
    "DEFAULT_F2_PREREG_THRESHOLDS",
    "DEFAULT_HUMANOID_ENVELOPE_PREREG",
    "DEFAULT_MAX_HARNESS_PAIRED_P_VALUE",
    "DEFAULT_MAX_PT_BR_FERTILITY",
    "DEFAULT_PTBR_FERTILITY_CORPUS_PATH",
    "DEFAULT_PTBR_FERTILITY_CORPUS_SHA256",
    "DEPENDENCY_FIELDS",
    "EVIDENCE_SIGNATURE_DOMAIN",
    "EXPERIMENT_CONTRACT_SCHEMA_VERSION",
    "FINETUNING_ADAPTER_ARTIFACT_SCHEMA_VERSION",
    "FINETUNING_DATASET_MANIFEST_SCHEMA_VERSION",
    "FORBIDDEN_AUTO_GRANT_AUTHORITIES",
    "FORBIDDEN_PROVENANCE_LICENSES",
    "GENERALIZATION_GATE_REASONS",
    "GENERALIZATION_HYPOTHESIS_SCHEMA_VERSION",
    "GLOBAL_AGI_CLAIM_SCOPE",
    "HARNESS_ATTRIBUTION_SCHEMA_VERSION",
    "HARNESS_EVOLUTION_CONTRACT_SCHEMA_VERSION",
    "HARNESS_SELECTION_REGRESSION_RATE_METRIC",
    "HARNESS_SELECTION_VERDICT_SCHEMA_VERSION",
    "HUMANOID_AAE_P99_MAX_US",
    "HUMANOID_CONTROL_LOOP_MAX_MS",
    "HUMANOID_ENVELOPE_PREREG_SCHEMA_VERSION",
    "HUMANOID_PERCEPTION_MAX_MS",
    "HUMANOID_PERCEPTION_MIN_MS",
    "JCS_MAX_SAFE_INT",
    "LOWER_IS_BETTER_BASELINE_METRICS",
    "MIN_HARNESS_CONTRAST_SEEDS",
    "OOD_FAILURE_EVIDENCE_SCHEMA_VERSION",
    "PREREG_JCS_GOLDEN_VECTOR_SCHEMA_VERSION",
    "PREREG_SIGNATURE_DOMAIN",
    "PREREG_VIOLATION_REASONS",
    "PRETRAINING_1B_PLUS_VOCAB_RANGE",
    "PRETRAINING_SUB_1B_VOCAB_RANGE",
    "REQUIRED_CONTAMINATION_EVAL_FAMILIES",
    "REQUIRED_TOKENIZER_DOMAINS",
    "REQUIRED_TOKENIZER_KIND",
    "SHARD_VERIFICATION_REPORT_DOMAIN",
    "TOKENIZER_FERTILITY_REPORT_SCHEMA_VERSION",
    "TRAINING_DATA_PROVENANCE_SCHEMA_VERSION",
    "UNPINNED_MODEL_PIN_ID",
    "VERSIONED_DATA_CARD_SCHEMA_VERSION",
    "AcceptanceCriteria",
    "ActorIdentity",
    "AdversarialPreregProbe",
    "ArtifactKind",
    "ClaimRegistry",
    "CodeIdentity",
    "CognitivePreregContract",
    "ContaminationFilterSpec",
    "DatasetIdentity",
    "DependencyGraph",
    "DependencyInvalidationError",
    "EnvironmentIdentity",
    "EpistemicTypeViolationError",
    "EvaluationOutcome",
    "EvidenceVerificationError",
    "ExperimentContract",
    "ExperimentContractError",
    "ExperimentManifest",
    "FineTuningAdapterArtifact",
    "FineTuningDatasetManifestF1",
    "FineTuningMethod",
    "ForecastRecord",
    "FrozenBpeTokenizerSpec",
    "GeneralizationGateError",
    "GeneralizationGateReport",
    "GeneralizationHypothesis",
    "GrokkingFamilyRun",
    "GrokkingPhasePoint",
    "GrokkingSuiteResult",
    "HarnessAttributionError",
    "HarnessAttributionLabel",
    "HarnessAttributionSummary",
    "HarnessEditRecord",
    "HarnessEditScope",
    "HarnessEvolutionContractError",
    "HarnessEvolutionLedger",
    "HarnessSelectionCandidateSnapshot",
    "HarnessSelectionMode",
    "HarnessSelectionRegressionError",
    "HarnessSelectionVerdict",
    "HumanoidEnvelopePrereg",
    "InvalidStateTransitionError",
    "LatencyBudgetSpec",
    "MeasurementRecord",
    "MinHashLshConfig",
    "ModelIdentity",
    "OodFailureEvidenceItem",
    "OperationalLimits",
    "PairedContrastEvidence",
    "PosthocMetricRedefinitionError",
    "PreregMetricBinding",
    "PreregMetricDriftError",
    "PreregProbeReport",
    "PretrainingDataTokenizerContract",
    "PromptConfigIdentity",
    "ScopeAuthorityViolationError",
    "SelectionRegressionVerdict",
    "SelfApprovalRejectedError",
    "ShardManifestEntry",
    "ShardVerificationReport",
    "TaskRecord",
    "TaskState",
    "TokenizerFertilityBenchmarkReport",
    "TokenizerFertilityEntry",
    "TokenizerFertilityReport",
    "TrainingDataProvenanceRecord",
    "UNMEASURED_TOKENIZER_FERTILITY_REASON",
    "VerdictRecord",
    "VersionedDataCard",
    "assert_independent_evaluator",
    "assert_prereg_metrics_and_thresholds_unchanged",
    "evaluate_harness_selection_round",
    "evaluate_task_completion",
    "invalidate_on_dependency_change",
    "jcs_canonical_bytes",
    "measure_bpe_tokenizer_fertility",
    "measurement_from_eval_receipt",
    "sha256_jcs_canonical",
    "sign_cognitive_prereg_contract",
    "sign_measurement",
    "strict_json_loads",
    "transition_task_state",
    "validate_criteria_integrity",
    "validate_finetuning_dataset_contamination",
    "validate_generalization_promotion",
    "validate_gpai_training_data_provenance",
    "validate_pretraining_data_contract",
    "validate_seed_completeness",
    "verify_cognitive_prereg_contract",
    "verify_humanoid_envelope_prereg",
    "verify_measurement",
    "verify_prereg_jcs_digest",
    "verify_pretraining_shards_on_disk",
]
