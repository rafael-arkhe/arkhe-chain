"""Contrato executável fail-closed do Eixo 4 (Protocolo Anti-Inflação de Métrica & Comparabilidade Justa).

SSOT único em stdlib-only (Python 3.12+, zero ``assert`` em produção, seguro sob ``python -O``)
para auditoria run-vs-run acoplada ao ``DriftEnvelope`` / MLOps (6 controles canônicos ``AXIS4_C1..C6``):
1. ``C1_WALL_CLOCK_VS_FLOPS``: bloqueia comparações ``flops_only`` e regressão de wall-clock
   mascarada por redução teórica de FLOPs.
2. ``C2_SYNC_REGIME_PARITY``: bloqueia remoção de barreiras de sincronização (``sync_drop``),
   divergência de regime/staleness e desalinhamento de ``effective_batch_size``.
3. ``C3_HARDWARE_PRECISION_PARITY``: exige paridade de hardware, precisão numérica (salvo
   mudança explicitamente autorizada e divulgada) e geometria de lote/sequência.
4. ``C4_METRIC_PROTOCOL_PARITY``: exige paridade de definição/direção da métrica, agregação,
   limiar operacional, split/digest SHA-256 do dataset e digest do harness.
5. ``C5_STATISTICAL_POWER_MULTISEED``: exige múltiplas sementes pareadas, tamanho amostral
   mínimo e intervalo de confiança consistente com a estimativa pontual.
6. ``C6_DEMOGRAPHIC_MINORITY_STRATIFICATION``: exige estratificação demográfica/classes
   minoritárias com suporte mínimo, bloqueia regressão em minorias, piso de pior estrato e
   disparidade excessiva entre subgrupos.

API pública SSOT: ``RUN_COMPARABILITY_CONTRACT_VERSION``, ``RunComparabilityControlId``,
``RunComparabilityProfile``, ``MetricComparabilityReceipt``, ``MetricComparabilityReceiptProtocol``,
``RunComparabilityAuditorProtocol``, ``DefaultMetricComparabilityAuditor``,
``audit_metric_comparability``, ``enforce_metric_comparability`` e
``audit_metric_comparability_payload``.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from reality_compiler.ir_contracts import (
    EpistemicLaunderingError,
    RealityCompilerError,
    sha256_jcs_digest,
)

# ---------------------------------------------------------------------------
# Constantes normativas do contrato `metric-comparability-contract.v1`
# ---------------------------------------------------------------------------

RUN_COMPARABILITY_CONTRACT_VERSION = "arkhe.rc.metric-comparability-contract.v1"
METRIC_COMPARABILITY_RECEIPT_SCHEMA_VERSION = "arkhe.rc.metric-comparability-receipt.v1"
AXIS4_CONTROL_COUNT = 6

# Códigos de motivo canônicos (fail-closed)
REASON_C1_FLOPS_ONLY = "axis4_c1_flops_only_incomparability"
REASON_C1_WALL_CLOCK_REGRESSION = "axis4_c1_wall_clock_regression_masked_by_flops"
REASON_C2_SYNC_DROP = "axis4_c2_sync_drop_incomparability"
REASON_C2_SYNC_REGIME_MISMATCH = "axis4_c2_sync_regime_mismatch"
REASON_C2_EFFECTIVE_BATCH_MISMATCH = "axis4_c2_effective_batch_mismatch"
REASON_C3_HARDWARE_MISMATCH = "axis4_c3_hardware_profile_mismatch"
REASON_C3_PRECISION_MISMATCH = "axis4_c3_precision_dtype_mismatch"
REASON_C3_GEOMETRY_MISMATCH = "axis4_c3_geometry_mismatch"
REASON_C4_METRIC_NAME_MISMATCH = "axis4_c4_metric_name_mismatch"
REASON_C4_AGGREGATION_MISMATCH = "axis4_c4_aggregation_mode_mismatch"
REASON_C4_THRESHOLD_MISMATCH = "axis4_c4_threshold_mismatch"
REASON_C4_DATASET_OR_SPLIT_MISMATCH = "axis4_c4_dataset_or_split_mismatch"
REASON_C4_HARNESS_MISMATCH = "axis4_c4_harness_mismatch"
REASON_C5_INSUFFICIENT_SEEDS = "axis4_c5_insufficient_seeds"
REASON_C5_UNMATCHED_SEEDS = "axis4_c5_unmatched_seed_protocol"
REASON_C5_INSUFFICIENT_SAMPLES = "axis4_c5_insufficient_eval_samples"
REASON_C5_INVALID_UNCERTAINTY = "axis4_c5_missing_or_invalid_uncertainty"
REASON_C6_MISSING_STRATIFICATION = "axis4_c6_missing_stratification"
REASON_C6_UNMATCHED_STRATA = "axis4_c6_unmatched_strata"
REASON_C6_INSUFFICIENT_SUPPORT = "axis4_c6_insufficient_stratum_support"
REASON_C6_MINORITY_REGRESSION = "axis4_c6_minority_class_regression"
REASON_C6_WORST_GROUP_FLOOR = "axis4_c6_worst_group_below_floor"
REASON_C6_DISPARITY_GAP_EXCEEDED = "axis4_c6_disparity_gap_exceeded"


# ---------------------------------------------------------------------------
# Exceções tipadas (fail-closed)
# ---------------------------------------------------------------------------


class MetricComparabilityError(RealityCompilerError):
    """Erro estrutural ou de validação fail-closed no contrato de comparabilidade (Eixo 4)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_metric_comparability_payload",
        control_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.control_id = control_id


class MetricIncomparabilityOverclaimError(EpistemicLaunderingError):
    """Lançada quando uma comparação de métricas viola um ou mais dos 6 controles do Eixo 4."""

    def __init__(
        self,
        message: str,
        *,
        reasons: tuple[str, ...] = (),
        receipt_digest: str | None = None,
    ) -> None:
        super().__init__(message)
        self.reasons = reasons
        self.receipt_digest = receipt_digest


# ---------------------------------------------------------------------------
# Enumerações fechadas
# ---------------------------------------------------------------------------


class RunComparabilityControlId(str, Enum):
    """Os 6 controles normativos do Eixo 4 de comparabilidade de métricas."""

    C1_WALL_CLOCK_VS_FLOPS = "AXIS4_C1_WALL_CLOCK_VS_FLOPS"
    C2_SYNC_REGIME_PARITY = "AXIS4_C2_SYNC_REGIME_PARITY"
    C3_HARDWARE_PRECISION_PARITY = "AXIS4_C3_HARDWARE_PRECISION_PARITY"
    C4_METRIC_PROTOCOL_PARITY = "AXIS4_C4_METRIC_PROTOCOL_PARITY"
    C5_STATISTICAL_POWER_MULTISEED = "AXIS4_C5_STATISTICAL_POWER_MULTISEED"
    C6_DEMOGRAPHIC_MINORITY_STRATIFICATION = "AXIS4_C6_DEMOGRAPHIC_MINORITY_STRATIFICATION"


CANONICAL_AXIS4_CONTROLS: tuple[RunComparabilityControlId, ...] = tuple(RunComparabilityControlId)


class SyncRegime(str, Enum):
    """Regime de sincronização distribuída/otimização observado na execução."""

    SYNCHRONOUS = "synchronous"
    ASYNC_STALE = "async_stale"
    SYNC_DROPPED = "sync_dropped"
    LOCAL_SGD = "local_sgd"


class MetricAggregationMode(str, Enum):
    """Modo fechado de agregação da métrica avaliada."""

    MACRO = "macro"
    MICRO = "micro"
    WEIGHTED = "weighted"
    WORST_GROUP = "worst_group"
    P99 = "p99"
    MEAN = "mean"


# ---------------------------------------------------------------------------
# Estruturas de dados imutáveis (dataclass(frozen=True))
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ComputeTelemetryProfile:
    """Telemetria computacional e de sincronização de uma execução (Controles 1, 2 e 3)."""

    theoretical_flops: float | None = None
    wall_clock_seconds: float | None = None
    hardware_profile: str = ""
    precision_dtype: str = ""
    batch_size: int = 0
    sequence_length: int | None = None
    sync_regime: SyncRegime = SyncRegime.SYNCHRONOUS
    sync_barrier_dropped: bool = False
    sync_interval_steps: int = 1
    effective_batch_size: int | None = None
    max_staleness_steps: int = 0


@dataclass(frozen=True)
class EvaluationProtocolProfile:
    """Protocolo de definição de métrica, split, harness e poder estatístico (Controles 4 e 5)."""

    metric_name: str
    aggregation_mode: MetricAggregationMode
    dataset_split: str
    dataset_digest_sha256: str
    harness_digest_sha256: str
    decision_threshold: float | None = None
    seeds: tuple[int, ...] = ()
    eval_sample_count: int = 0
    point_estimate: float = 0.0
    ci_lower: float | None = None
    ci_upper: float | None = None
    higher_is_better: bool = True


@dataclass(frozen=True)
class SubgroupStratumMetric:
    """Desempenho estratificado de um subgrupo demográfico ou classe minoritária (Controle 6)."""

    stratum_id: str
    score: float
    support: int
    is_minority_or_protected: bool = False


@dataclass(frozen=True)
class RunComparabilityProfile:
    """Perfil completo imutável de uma execução (baseline ou candidata) para auditoria Eixo 4."""

    run_id: str
    compute: ComputeTelemetryProfile
    protocol: EvaluationProtocolProfile
    subgroup_strata: tuple[SubgroupStratumMetric, ...] = ()


@dataclass(frozen=True)
class ComparabilityPolicy:
    """Política fail-closed parametrizando limiares dos 6 controles do Eixo 4."""

    max_wall_clock_regression_pct: float = 0.0
    allow_disclosed_precision_change: bool = False
    allow_aligned_async_if_target_matched: bool = False
    max_allowed_staleness_steps: int = 0
    max_threshold_delta: float = 1e-6
    min_matched_seeds: int = 3
    min_eval_samples: int = 30
    require_demographic_stratification: bool = True
    min_stratum_support: int = 10
    max_minority_regression: float = 0.01
    min_worst_group_score: float | None = None
    max_subgroup_disparity_gap: float | None = 0.15


@dataclass(frozen=True)
class ControlAuditFinding:
    """Resultado imutável de um controle individual (`AXIS4_C1..C6`)."""

    control_id: RunComparabilityControlId
    passed: bool
    reason_codes: tuple[str, ...]
    detail: str


@dataclass(frozen=True)
class MetricComparabilityReceipt:
    """Recibo canônico imutável da auditoria de comparabilidade de métricas (Eixo 4)."""

    baseline_run_id: str
    candidate_run_id: str
    passed: bool
    controls_evaluated: tuple[RunComparabilityControlId, ...]
    findings: tuple[ControlAuditFinding, ...]
    reasons: tuple[str, ...]
    receipt_digest: str
    schema_version: str = METRIC_COMPARABILITY_RECEIPT_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida consistência estrutural fail-closed e serializa o corpo canônico do recibo."""
        if self.schema_version != METRIC_COMPARABILITY_RECEIPT_SCHEMA_VERSION:
            raise MetricComparabilityError(
                "schema_version incompatível em MetricComparabilityReceipt: "
                f"{self.schema_version!r}.",
                reason="invalid_comparability_receipt_schema_version",
            )
        baseline_id = _require_run_non_empty_str(self.baseline_run_id, "baseline_run_id")
        candidate_id = _require_run_non_empty_str(self.candidate_run_id, "candidate_run_id")
        if not isinstance(self.passed, bool):
            raise MetricComparabilityError(
                f"Campo 'passed' deve ser booleano; recebido {self.passed!r}.",
                reason="invalid_comparability_receipt_passed",
            )
        controls = tuple(self.controls_evaluated)
        if len(controls) != AXIS4_CONTROL_COUNT or set(controls) != set(CANONICAL_AXIS4_CONTROLS):
            raise MetricComparabilityError(
                "Recibo de comparabilidade Eixo 4 deve avaliar exatamente os 6 controles canônicos.",
                reason="incomplete_axis4_controls_evaluated",
            )
        findings_canonical: list[dict[str, Any]] = []
        failed_control_reasons: list[str] = []
        seen_controls: set[RunComparabilityControlId] = set()
        for finding in self.findings:
            if not isinstance(finding, ControlAuditFinding):
                raise MetricComparabilityError(
                    "Item em 'findings' deve ser instância de ControlAuditFinding.",
                    reason="invalid_control_audit_finding",
                )
            if not isinstance(finding.control_id, RunComparabilityControlId):
                raise MetricComparabilityError(
                    f"control_id inválido em finding: {finding.control_id!r}.",
                    reason="invalid_control_id",
                )
            if finding.control_id in seen_controls:
                raise MetricComparabilityError(
                    f"Controle duplicado em findings: {finding.control_id.value}.",
                    reason="duplicate_control_finding",
                )
            seen_controls.add(finding.control_id)
            if not isinstance(finding.passed, bool):
                raise MetricComparabilityError(
                    f"finding.passed deve ser booleano em {finding.control_id.value}.",
                    reason="invalid_finding_passed",
                    control_id=finding.control_id.value,
                )
            clean_codes = tuple(
                _require_run_non_empty_str(code, f"{finding.control_id.value}.reason_code")
                for code in finding.reason_codes
            )
            clean_detail = _require_run_non_empty_str(
                finding.detail, f"{finding.control_id.value}.detail"
            )
            if finding.passed and clean_codes:
                raise MetricComparabilityError(
                    f"Inconsistência fail-closed: {finding.control_id.value} aprovado com reason_codes.",
                    reason="inconsistent_passing_finding",
                    control_id=finding.control_id.value,
                )
            if not finding.passed and not clean_codes:
                raise MetricComparabilityError(
                    f"Inconsistência fail-closed: {finding.control_id.value} reprovado sem reason_codes.",
                    reason="inconsistent_failing_finding",
                    control_id=finding.control_id.value,
                )
            for code in clean_codes:
                if code not in failed_control_reasons:
                    failed_control_reasons.append(code)
            findings_canonical.append(
                {
                    "control_id": finding.control_id.value,
                    "detail": clean_detail,
                    "passed": finding.passed,
                    "reason_codes": list(clean_codes),
                }
            )
        if seen_controls != set(CANONICAL_AXIS4_CONTROLS):
            raise MetricComparabilityError(
                "Findings do recibo não cobrem os 6 controles canônicos do Eixo 4.",
                reason="incomplete_axis4_findings",
            )
        clean_reasons = tuple(_require_run_non_empty_str(r, "reason") for r in self.reasons)
        all_controls_passed = all(f.passed for f in self.findings)
        if self.passed:
            if not all_controls_passed or clean_reasons:
                raise MetricComparabilityError(
                    "Inconsistência fail-closed: recibo aprovado exige todos os 6 controles aprovados e reasons vazio.",
                    reason="inconsistent_passing_comparability_receipt",
                )
        else:
            if all_controls_passed or not clean_reasons:
                raise MetricComparabilityError(
                    "Inconsistência fail-closed: recibo reprovado exige ao menos um controle falho e reasons não vazio.",
                    reason="inconsistent_failing_comparability_receipt",
                )
            for code in failed_control_reasons:
                if code not in clean_reasons:
                    raise MetricComparabilityError(
                        f"Inconsistência fail-closed: motivo {code!r} ausente em receipt.reasons.",
                        reason="missing_finding_reason_in_receipt",
                    )

        findings_canonical.sort(key=lambda item: item["control_id"])
        return {
            "baseline_run_id": baseline_id,
            "candidate_run_id": candidate_id,
            "controls_evaluated": [ctrl.value for ctrl in CANONICAL_AXIS4_CONTROLS],
            "findings": findings_canonical,
            "passed": self.passed,
            "reasons": list(clean_reasons),
            "schema_version": self.schema_version,
        }

    def compute_receipt_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) do corpo deste recibo."""
        return sha256_jcs_digest(self.to_canonical_dict())

    def verify_fail_closed(self) -> MetricComparabilityReceipt:
        """Valida consistência estrutural e integridade criptográfica do digest em modo fail-closed."""
        computed = self.compute_receipt_digest()
        declared = _require_non_zero_sha256(self.receipt_digest, "receipt_digest")
        if declared != computed:
            raise MetricComparabilityError(
                f"FAIL_CLOSED: adulteração detectada em MetricComparabilityReceipt "
                f"(digest declarado {declared} diverge do calculado {computed}).",
                reason="comparability_audit_receipt_digest_mismatch",
            )
        return self


# ---------------------------------------------------------------------------
# Protocolos (@runtime_checkable)
# ---------------------------------------------------------------------------


@runtime_checkable
class MetricComparabilityReceiptProtocol(Protocol):
    """Protocolo fino de consumo para recibos de comparabilidade de métricas (Eixo 4)."""

    @property
    def baseline_run_id(self) -> str: ...

    @property
    def candidate_run_id(self) -> str: ...

    @property
    def passed(self) -> bool: ...

    @property
    def reasons(self) -> tuple[str, ...]: ...

    @property
    def receipt_digest(self) -> str: ...

    def compute_receipt_digest(self) -> str: ...

    def verify_fail_closed(self) -> MetricComparabilityReceiptProtocol: ...


@runtime_checkable
class RunComparabilityAuditorProtocol(Protocol):
    """Protocolo fechado para auditores dos 6 controles do Eixo 4."""

    def audit(
        self,
        baseline: RunComparabilityProfile,
        candidate: RunComparabilityProfile,
        *,
        policy: ComparabilityPolicy | None = None,
        aligned_on_target_quality: bool = False,
        precision_change_disclosed: bool = False,
    ) -> MetricComparabilityReceipt: ...

    def enforce(
        self,
        baseline: RunComparabilityProfile,
        candidate: RunComparabilityProfile,
        *,
        policy: ComparabilityPolicy | None = None,
        aligned_on_target_quality: bool = False,
        precision_change_disclosed: bool = False,
    ) -> MetricComparabilityReceipt: ...

    def audit_payload(self, payload: Mapping[str, Any]) -> MetricComparabilityReceipt: ...


# ---------------------------------------------------------------------------
# Validadores fail-closed (zero `assert`, compatíveis com `python -O`)
# ---------------------------------------------------------------------------

_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdef")

_ALLOWED_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "baseline",
        "candidate",
        "policy",
        "aligned_on_target_quality",
        "precision_change_disclosed",
    }
)
_ALLOWED_RUN_KEYS: frozenset[str] = frozenset(
    {
        "run_id",
        "compute",
        "protocol",
        "subgroup_strata",
    }
)
_ALLOWED_COMPUTE_KEYS: frozenset[str] = frozenset(
    {
        "theoretical_flops",
        "wall_clock_seconds",
        "hardware_profile",
        "precision_dtype",
        "batch_size",
        "sequence_length",
        "sync_regime",
        "sync_barrier_dropped",
        "sync_interval_steps",
        "effective_batch_size",
        "max_staleness_steps",
    }
)
_ALLOWED_PROTOCOL_KEYS: frozenset[str] = frozenset(
    {
        "metric_name",
        "aggregation_mode",
        "dataset_split",
        "dataset_digest_sha256",
        "harness_digest_sha256",
        "decision_threshold",
        "seeds",
        "eval_sample_count",
        "point_estimate",
        "ci_lower",
        "ci_upper",
        "higher_is_better",
    }
)
_ALLOWED_STRATUM_KEYS: frozenset[str] = frozenset(
    {
        "stratum_id",
        "score",
        "support",
        "is_minority_or_protected",
    }
)
_ALLOWED_POLICY_KEYS: frozenset[str] = frozenset(
    {
        "max_wall_clock_regression_pct",
        "allow_disclosed_precision_change",
        "allow_aligned_async_if_target_matched",
        "max_allowed_staleness_steps",
        "max_threshold_delta",
        "min_matched_seeds",
        "min_eval_samples",
        "require_demographic_stratification",
        "min_stratum_support",
        "max_minority_regression",
        "min_worst_group_score",
        "max_subgroup_disparity_gap",
    }
)


def _require_run_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise MetricComparabilityError(
            f"Campo obrigatório '{field_name}' deve ser string não vazia; recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return value.strip()


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise MetricComparabilityError(
            f"Campo '{field_name}' deve ser booleano; recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return value


def _require_run_strict_int(
    value: Any,
    field_name: str,
    *,
    min_value: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise MetricComparabilityError(
            f"Campo inteiro '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    if min_value is not None and value < min_value:
        raise MetricComparabilityError(
            f"Campo inteiro '{field_name}' ({value}) abaixo do mínimo ({min_value}).",
            reason=f"out_of_range_{field_name}",
        )
    return value


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise MetricComparabilityError(
            f"Campo numérico '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise MetricComparabilityError(
            f"Campo numérico '{field_name}' deve ser finito; recebido {value!r}.",
            reason=f"non_finite_{field_name}",
        )
    if strictly_positive and fval <= 0.0:
        raise MetricComparabilityError(
            f"Campo numérico '{field_name}' deve ser estritamente positivo; recebido {value!r}.",
            reason=f"non_positive_{field_name}",
        )
    if min_value is not None and fval < min_value:
        raise MetricComparabilityError(
            f"Campo numérico '{field_name}' ({fval}) abaixo do mínimo ({min_value}).",
            reason=f"out_of_range_{field_name}",
        )
    if max_value is not None and fval > max_value:
        raise MetricComparabilityError(
            f"Campo numérico '{field_name}' ({fval}) acima do máximo ({max_value}).",
            reason=f"out_of_range_{field_name}",
        )
    return fval


def _require_non_zero_sha256(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise MetricComparabilityError(
            f"Campo '{field_name}' deve ser digest SHA-256 hexadecimal.",
            reason=f"invalid_{field_name}",
        )
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64 or any(ch not in _HEX_CHARS for ch in cleaned):
        raise MetricComparabilityError(
            f"Campo '{field_name}' deve conter exatamente 64 dígitos hexadecimais.",
            reason=f"invalid_{field_name}",
        )
    if cleaned == "0" * 64:
        raise MetricComparabilityError(
            f"Campo '{field_name}' não pode ser o digest nulo (all-zeros).",
            reason=f"zero_{field_name}",
        )
    return cleaned


def _validate_policy(policy: ComparabilityPolicy) -> ComparabilityPolicy:
    if not isinstance(policy, ComparabilityPolicy):
        raise MetricComparabilityError(
            "policy deve ser instância válida de ComparabilityPolicy.",
            reason="invalid_comparability_policy",
        )
    _require_finite_float(
        policy.max_wall_clock_regression_pct,
        "policy.max_wall_clock_regression_pct",
        min_value=0.0,
    )
    _require_bool(
        policy.allow_disclosed_precision_change,
        "policy.allow_disclosed_precision_change",
    )
    _require_bool(
        policy.allow_aligned_async_if_target_matched,
        "policy.allow_aligned_async_if_target_matched",
    )
    _require_run_strict_int(
        policy.max_allowed_staleness_steps,
        "policy.max_allowed_staleness_steps",
        min_value=0,
    )
    _require_finite_float(
        policy.max_threshold_delta,
        "policy.max_threshold_delta",
        min_value=0.0,
    )
    _require_run_strict_int(policy.min_matched_seeds, "policy.min_matched_seeds", min_value=1)
    _require_run_strict_int(policy.min_eval_samples, "policy.min_eval_samples", min_value=1)
    _require_bool(
        policy.require_demographic_stratification,
        "policy.require_demographic_stratification",
    )
    _require_run_strict_int(policy.min_stratum_support, "policy.min_stratum_support", min_value=1)
    _require_finite_float(
        policy.max_minority_regression,
        "policy.max_minority_regression",
        min_value=0.0,
    )
    if policy.min_worst_group_score is not None:
        _require_finite_float(
            policy.min_worst_group_score,
            "policy.min_worst_group_score",
        )
    if policy.max_subgroup_disparity_gap is not None:
        _require_finite_float(
            policy.max_subgroup_disparity_gap,
            "policy.max_subgroup_disparity_gap",
            min_value=0.0,
        )
    return policy


def _validate_run_profile(profile: RunComparabilityProfile, *, label: str) -> None:
    if not isinstance(profile, RunComparabilityProfile):
        raise MetricComparabilityError(
            f"{label} deve ser instância válida de RunComparabilityProfile.",
            reason=f"invalid_{label}_profile",
        )
    _require_run_non_empty_str(profile.run_id, f"{label}.run_id")

    compute = profile.compute
    if not isinstance(compute, ComputeTelemetryProfile):
        raise MetricComparabilityError(
            f"{label}.compute deve ser instância de ComputeTelemetryProfile.",
            reason=f"invalid_{label}_compute",
        )
    if compute.theoretical_flops is not None:
        _require_finite_float(
            compute.theoretical_flops,
            f"{label}.compute.theoretical_flops",
            strictly_positive=True,
        )
    if compute.wall_clock_seconds is not None:
        _require_finite_float(
            compute.wall_clock_seconds,
            f"{label}.compute.wall_clock_seconds",
            strictly_positive=True,
        )
    _require_run_non_empty_str(compute.hardware_profile, f"{label}.compute.hardware_profile")
    _require_run_non_empty_str(compute.precision_dtype, f"{label}.compute.precision_dtype")
    _require_run_strict_int(compute.batch_size, f"{label}.compute.batch_size", min_value=1)
    if compute.sequence_length is not None:
        _require_run_strict_int(
            compute.sequence_length,
            f"{label}.compute.sequence_length",
            min_value=1,
        )
    if not isinstance(compute.sync_regime, SyncRegime):
        raise MetricComparabilityError(
            f"{label}.compute.sync_regime inválido: {compute.sync_regime!r}.",
            reason=f"invalid_{label}_sync_regime",
        )
    _require_bool(compute.sync_barrier_dropped, f"{label}.compute.sync_barrier_dropped")
    _require_run_strict_int(
        compute.sync_interval_steps,
        f"{label}.compute.sync_interval_steps",
        min_value=1,
    )
    if compute.effective_batch_size is not None:
        _require_run_strict_int(
            compute.effective_batch_size,
            f"{label}.compute.effective_batch_size",
            min_value=1,
        )
    _require_run_strict_int(
        compute.max_staleness_steps,
        f"{label}.compute.max_staleness_steps",
        min_value=0,
    )

    proto = profile.protocol
    if not isinstance(proto, EvaluationProtocolProfile):
        raise MetricComparabilityError(
            f"{label}.protocol deve ser instância de EvaluationProtocolProfile.",
            reason=f"invalid_{label}_protocol",
        )
    _require_run_non_empty_str(proto.metric_name, f"{label}.protocol.metric_name")
    if not isinstance(proto.aggregation_mode, MetricAggregationMode):
        raise MetricComparabilityError(
            f"{label}.protocol.aggregation_mode inválido: {proto.aggregation_mode!r}.",
            reason=f"invalid_{label}_aggregation_mode",
        )
    _require_run_non_empty_str(proto.dataset_split, f"{label}.protocol.dataset_split")
    _require_non_zero_sha256(proto.dataset_digest_sha256, f"{label}.protocol.dataset_digest_sha256")
    _require_non_zero_sha256(proto.harness_digest_sha256, f"{label}.protocol.harness_digest_sha256")
    if proto.decision_threshold is not None:
        _require_finite_float(proto.decision_threshold, f"{label}.protocol.decision_threshold")
    if isinstance(proto.seeds, (str, bytes)) or not isinstance(proto.seeds, Sequence):
        raise MetricComparabilityError(
            f"{label}.protocol.seeds deve ser sequência de inteiros.",
            reason=f"invalid_{label}_seeds",
        )
    for idx, seed in enumerate(proto.seeds):
        _require_run_strict_int(seed, f"{label}.protocol.seeds[{idx}]")
    _require_run_strict_int(
        proto.eval_sample_count,
        f"{label}.protocol.eval_sample_count",
        min_value=0,
    )
    _require_finite_float(proto.point_estimate, f"{label}.protocol.point_estimate")
    if proto.ci_lower is not None:
        _require_finite_float(proto.ci_lower, f"{label}.protocol.ci_lower")
    if proto.ci_upper is not None:
        _require_finite_float(proto.ci_upper, f"{label}.protocol.ci_upper")
    _require_bool(proto.higher_is_better, f"{label}.protocol.higher_is_better")

    if isinstance(profile.subgroup_strata, (str, bytes)) or not isinstance(
        profile.subgroup_strata, Sequence
    ):
        raise MetricComparabilityError(
            f"{label}.subgroup_strata deve ser sequência de SubgroupStratumMetric.",
            reason=f"invalid_{label}_subgroup_strata",
        )
    seen_strata: set[str] = set()
    for idx, stratum in enumerate(profile.subgroup_strata):
        if not isinstance(stratum, SubgroupStratumMetric):
            raise MetricComparabilityError(
                f"{label}.subgroup_strata[{idx}] deve ser SubgroupStratumMetric.",
                reason=f"invalid_{label}_stratum",
            )
        sid = _require_run_non_empty_str(
            stratum.stratum_id, f"{label}.subgroup_strata[{idx}].stratum_id"
        )
        if sid in seen_strata:
            raise MetricComparabilityError(
                f"Estrato duplicado '{sid}' em {label}.subgroup_strata.",
                reason=f"duplicate_{label}_stratum",
            )
        seen_strata.add(sid)
        _require_finite_float(stratum.score, f"{label}.subgroup_strata[{idx}].score")
        _require_run_strict_int(
            stratum.support, f"{label}.subgroup_strata[{idx}].support", min_value=0
        )
        _require_bool(
            stratum.is_minority_or_protected,
            f"{label}.subgroup_strata[{idx}].is_minority_or_protected",
        )


# ---------------------------------------------------------------------------
# Implementação dos 6 controles do Eixo 4
# ---------------------------------------------------------------------------


def _audit_c1_wall_clock_vs_flops(
    baseline: RunComparabilityProfile,
    candidate: RunComparabilityProfile,
    policy: ComparabilityPolicy,
) -> ControlAuditFinding:
    """Controle 1 (7718 / wall-clock vs FLOPs 2024): bloqueia comparações FLOPs-only e regressão de wall-clock."""
    reasons: list[str] = []
    details: list[str] = []

    base_wc = baseline.compute.wall_clock_seconds
    cand_wc = candidate.compute.wall_clock_seconds
    base_flops = baseline.compute.theoretical_flops
    cand_flops = candidate.compute.theoretical_flops

    if base_wc is None or cand_wc is None:
        reasons.append(REASON_C1_FLOPS_ONLY)
        details.append(
            "Comparação baseada apenas em FLOPs teóricos sem medição real de wall_clock_seconds "
            "em baseline e candidata."
        )
    elif base_flops is not None and cand_flops is not None:
        flops_reduced = cand_flops < base_flops
        wc_regression_pct = ((cand_wc - base_wc) / base_wc) * 100.0
        if flops_reduced and wc_regression_pct > policy.max_wall_clock_regression_pct + 1e-12:
            reasons.append(REASON_C1_WALL_CLOCK_REGRESSION)
            details.append(
                f"Redução teórica de FLOPs ({base_flops:.3g} -> {cand_flops:.3g}) mascara "
                f"regressão real de wall-clock de {wc_regression_pct:.2f}% "
                f"(limite {policy.max_wall_clock_regression_pct:.2f}%)."
            )

    if not reasons:
        return ControlAuditFinding(
            control_id=RunComparabilityControlId.C1_WALL_CLOCK_VS_FLOPS,
            passed=True,
            reason_codes=(),
            detail="Wall-clock real medido em baseline e candidata sem regressão mascarada por FLOPs.",
        )
    return ControlAuditFinding(
        control_id=RunComparabilityControlId.C1_WALL_CLOCK_VS_FLOPS,
        passed=False,
        reason_codes=tuple(reasons),
        detail=" ".join(details),
    )


def _audit_c2_sync_regime_parity(
    baseline: RunComparabilityProfile,
    candidate: RunComparabilityProfile,
    policy: ComparabilityPolicy,
    *,
    aligned_on_target_quality: bool,
) -> ControlAuditFinding:
    """Controle 2 (7733 / sync-drop): bloqueia remoção de barreiras de sincronização e divergência de regime."""
    reasons: list[str] = []
    details: list[str] = []

    base_c = baseline.compute
    cand_c = candidate.compute

    sync_dropped = (
        cand_c.sync_barrier_dropped
        or cand_c.sync_regime is SyncRegime.SYNC_DROPPED
        or (base_c.sync_barrier_dropped != cand_c.sync_barrier_dropped)
    )
    if sync_dropped:
        reasons.append(REASON_C2_SYNC_DROP)
        details.append(
            "Remoção/queda de barreira de sincronização (sync_drop) detectada entre baseline e candidata."
        )

    regime_changed = (
        base_c.sync_regime is not cand_c.sync_regime
        or base_c.sync_interval_steps != cand_c.sync_interval_steps
        or cand_c.max_staleness_steps > policy.max_allowed_staleness_steps
    )
    if regime_changed and not sync_dropped:
        async_allowed = (
            policy.allow_aligned_async_if_target_matched
            and aligned_on_target_quality
            and cand_c.max_staleness_steps <= policy.max_allowed_staleness_steps
        )
        if not async_allowed:
            reasons.append(REASON_C2_SYNC_REGIME_MISMATCH)
            details.append(
                f"Regime de sincronização divergente ({base_c.sync_regime.value}/"
                f"interval={base_c.sync_interval_steps} vs {cand_c.sync_regime.value}/"
                f"interval={cand_c.sync_interval_steps}, staleness={cand_c.max_staleness_steps})."
            )

    base_eff = base_c.effective_batch_size or (base_c.batch_size * base_c.sync_interval_steps)
    cand_eff = cand_c.effective_batch_size or (cand_c.batch_size * cand_c.sync_interval_steps)
    if base_eff != cand_eff:
        reasons.append(REASON_C2_EFFECTIVE_BATCH_MISMATCH)
        details.append(
            f"effective_batch_size divergente entre baseline ({base_eff}) e candidata ({cand_eff})."
        )

    if not reasons:
        return ControlAuditFinding(
            control_id=RunComparabilityControlId.C2_SYNC_REGIME_PARITY,
            passed=True,
            reason_codes=(),
            detail="Regime de sincronização, barreiras e effective_batch_size em paridade.",
        )
    return ControlAuditFinding(
        control_id=RunComparabilityControlId.C2_SYNC_REGIME_PARITY,
        passed=False,
        reason_codes=tuple(reasons),
        detail=" ".join(details),
    )


def _audit_c3_hardware_precision_parity(
    baseline: RunComparabilityProfile,
    candidate: RunComparabilityProfile,
    policy: ComparabilityPolicy,
    *,
    precision_change_disclosed: bool,
) -> ControlAuditFinding:
    """Controle 3 (7734): exige paridade de hardware, precisão numérica e geometria de lote/sequência."""
    reasons: list[str] = []
    details: list[str] = []

    base_c = baseline.compute
    cand_c = candidate.compute

    if base_c.hardware_profile.strip().lower() != cand_c.hardware_profile.strip().lower():
        reasons.append(REASON_C3_HARDWARE_MISMATCH)
        details.append(
            f"Hardware divergente: {base_c.hardware_profile!r} vs {cand_c.hardware_profile!r}."
        )

    if base_c.precision_dtype.strip().lower() != cand_c.precision_dtype.strip().lower():
        if not (policy.allow_disclosed_precision_change and precision_change_disclosed):
            reasons.append(REASON_C3_PRECISION_MISMATCH)
            details.append(
                f"Precisão numérica divergente sem autorização/divulgação explícita: "
                f"{base_c.precision_dtype!r} vs {cand_c.precision_dtype!r}."
            )

    if base_c.batch_size != cand_c.batch_size or base_c.sequence_length != cand_c.sequence_length:
        reasons.append(REASON_C3_GEOMETRY_MISMATCH)
        details.append(
            f"Geometria de lote/sequência divergente: batch={base_c.batch_size}/seq={base_c.sequence_length} "
            f"vs batch={cand_c.batch_size}/seq={cand_c.sequence_length}."
        )

    if not reasons:
        return ControlAuditFinding(
            control_id=RunComparabilityControlId.C3_HARDWARE_PRECISION_PARITY,
            passed=True,
            reason_codes=(),
            detail="Hardware, precisão numérica e geometria de lote/sequência em paridade.",
        )
    return ControlAuditFinding(
        control_id=RunComparabilityControlId.C3_HARDWARE_PRECISION_PARITY,
        passed=False,
        reason_codes=tuple(reasons),
        detail=" ".join(details),
    )


def _audit_c4_metric_protocol_parity(
    baseline: RunComparabilityProfile,
    candidate: RunComparabilityProfile,
    policy: ComparabilityPolicy,
) -> ControlAuditFinding:
    """Controle 4 (7729): exige paridade de definição de métrica, agregação, limiar, dataset e harness."""
    reasons: list[str] = []
    details: list[str] = []

    base_p = baseline.protocol
    cand_p = candidate.protocol

    if (
        base_p.metric_name.strip().lower() != cand_p.metric_name.strip().lower()
        or base_p.higher_is_better != cand_p.higher_is_better
    ):
        reasons.append(REASON_C4_METRIC_NAME_MISMATCH)
        details.append(
            f"Definição/direção de métrica divergente: {base_p.metric_name!r} vs {cand_p.metric_name!r}."
        )

    if base_p.aggregation_mode is not cand_p.aggregation_mode:
        reasons.append(REASON_C4_AGGREGATION_MISMATCH)
        details.append(
            f"Modo de agregação divergente: {base_p.aggregation_mode.value} vs {cand_p.aggregation_mode.value}."
        )

    if (base_p.decision_threshold is None) != (cand_p.decision_threshold is None):
        reasons.append(REASON_C4_THRESHOLD_MISMATCH)
        details.append("Limiar operacional (decision_threshold) presente em apenas uma execução.")
    elif (
        base_p.decision_threshold is not None
        and cand_p.decision_threshold is not None
        and abs(base_p.decision_threshold - cand_p.decision_threshold)
        > policy.max_threshold_delta + 1e-12
    ):
        reasons.append(REASON_C4_THRESHOLD_MISMATCH)
        details.append(
            f"Limiar operacional divergente: {base_p.decision_threshold} vs {cand_p.decision_threshold}."
        )

    if (
        base_p.dataset_split.strip().lower() != cand_p.dataset_split.strip().lower()
        or base_p.dataset_digest_sha256.strip().lower()
        != cand_p.dataset_digest_sha256.strip().lower()
    ):
        reasons.append(REASON_C4_DATASET_OR_SPLIT_MISMATCH)
        details.append("Split ou digest SHA-256 do dataset divergente entre baseline e candidata.")

    if base_p.harness_digest_sha256.strip().lower() != cand_p.harness_digest_sha256.strip().lower():
        reasons.append(REASON_C4_HARNESS_MISMATCH)
        details.append(
            "Digest SHA-256 do harness de avaliação divergente entre baseline e candidata."
        )

    if not reasons:
        return ControlAuditFinding(
            control_id=RunComparabilityControlId.C4_METRIC_PROTOCOL_PARITY,
            passed=True,
            reason_codes=(),
            detail="Definição de métrica, agregação, limiar, dataset e harness em paridade.",
        )
    return ControlAuditFinding(
        control_id=RunComparabilityControlId.C4_METRIC_PROTOCOL_PARITY,
        passed=False,
        reason_codes=tuple(reasons),
        detail=" ".join(details),
    )


def _audit_c5_statistical_power_multiseed(
    baseline: RunComparabilityProfile,
    candidate: RunComparabilityProfile,
    policy: ComparabilityPolicy,
) -> ControlAuditFinding:
    """Controle 5 (7444): exige múltiplas sementes pareadas, tamanho amostral mínimo e IC válido."""
    reasons: list[str] = []
    details: list[str] = []

    base_p = baseline.protocol
    cand_p = candidate.protocol

    base_seeds = tuple(sorted(set(base_p.seeds)))
    cand_seeds = tuple(sorted(set(cand_p.seeds)))
    if len(base_seeds) < policy.min_matched_seeds or len(cand_seeds) < policy.min_matched_seeds:
        reasons.append(REASON_C5_INSUFFICIENT_SEEDS)
        details.append(
            f"Sementes insuficientes: baseline={len(base_seeds)}, candidata={len(cand_seeds)} "
            f"(mínimo={policy.min_matched_seeds})."
        )
    elif base_seeds != cand_seeds:
        reasons.append(REASON_C5_UNMATCHED_SEEDS)
        details.append(
            f"Conjunto de sementes não pareado: baseline={base_seeds} vs candidata={cand_seeds}."
        )

    if (
        base_p.eval_sample_count < policy.min_eval_samples
        or cand_p.eval_sample_count < policy.min_eval_samples
    ):
        reasons.append(REASON_C5_INSUFFICIENT_SAMPLES)
        details.append(
            f"Amostras insuficientes: baseline={base_p.eval_sample_count}, "
            f"candidata={cand_p.eval_sample_count} (mínimo={policy.min_eval_samples})."
        )

    for label, proto in (("baseline", base_p), ("candidate", cand_p)):
        if (
            proto.ci_lower is None
            or proto.ci_upper is None
            or proto.ci_lower > proto.point_estimate + 1e-12
            or proto.point_estimate > proto.ci_upper + 1e-12
            or proto.ci_lower > proto.ci_upper + 1e-12
        ):
            if REASON_C5_INVALID_UNCERTAINTY not in reasons:
                reasons.append(REASON_C5_INVALID_UNCERTAINTY)
            details.append(
                f"Intervalo de confiança ausente ou inconsistente em {label}: "
                f"[{proto.ci_lower}, {proto.point_estimate}, {proto.ci_upper}]."
            )

    if not reasons:
        return ControlAuditFinding(
            control_id=RunComparabilityControlId.C5_STATISTICAL_POWER_MULTISEED,
            passed=True,
            reason_codes=(),
            detail="Poder estatístico, sementes pareadas e intervalos de confiança validados.",
        )
    return ControlAuditFinding(
        control_id=RunComparabilityControlId.C5_STATISTICAL_POWER_MULTISEED,
        passed=False,
        reason_codes=tuple(reasons),
        detail=" ".join(details),
    )


def _audit_c6_demographic_minority_stratification(
    baseline: RunComparabilityProfile,
    candidate: RunComparabilityProfile,
    policy: ComparabilityPolicy,
) -> ControlAuditFinding:
    """Controle 6 (3762): exige estratificação demográfica/classes minoritárias e bloqueia regressão mascarada."""
    reasons: list[str] = []
    details: list[str] = []

    base_map = {s.stratum_id.strip(): s for s in baseline.subgroup_strata}
    cand_map = {s.stratum_id.strip(): s for s in candidate.subgroup_strata}

    if policy.require_demographic_stratification and (not base_map or not cand_map):
        reasons.append(REASON_C6_MISSING_STRATIFICATION)
        details.append(
            "Estratificação demográfica/de classes minoritárias obrigatória ausente em baseline ou candidata."
        )
        return ControlAuditFinding(
            control_id=RunComparabilityControlId.C6_DEMOGRAPHIC_MINORITY_STRATIFICATION,
            passed=False,
            reason_codes=tuple(reasons),
            detail=" ".join(details),
        )

    if not base_map and not cand_map:
        return ControlAuditFinding(
            control_id=RunComparabilityControlId.C6_DEMOGRAPHIC_MINORITY_STRATIFICATION,
            passed=True,
            reason_codes=(),
            detail="Estratificação demográfica opcional desabilitada pela política.",
        )

    if set(base_map.keys()) != set(cand_map.keys()):
        reasons.append(REASON_C6_UNMATCHED_STRATA)
        details.append(
            f"Estratos divergentes entre baseline ({sorted(base_map)}) e candidata ({sorted(cand_map)})."
        )
    else:
        higher_is_better = baseline.protocol.higher_is_better
        cand_scores: list[float] = []
        for sid in sorted(base_map.keys()):
            b_stratum = base_map[sid]
            c_stratum = cand_map[sid]
            cand_scores.append(c_stratum.score)

            if (
                b_stratum.support < policy.min_stratum_support
                or c_stratum.support < policy.min_stratum_support
            ):
                if REASON_C6_INSUFFICIENT_SUPPORT not in reasons:
                    reasons.append(REASON_C6_INSUFFICIENT_SUPPORT)
                details.append(
                    f"Suporte insuficiente no estrato '{sid}': baseline={b_stratum.support}, "
                    f"candidata={c_stratum.support} (mínimo={policy.min_stratum_support})."
                )

            is_protected = b_stratum.is_minority_or_protected or c_stratum.is_minority_or_protected
            if is_protected:
                regression = (
                    (b_stratum.score - c_stratum.score)
                    if higher_is_better
                    else (c_stratum.score - b_stratum.score)
                )
                if regression > policy.max_minority_regression + 1e-12:
                    if REASON_C6_MINORITY_REGRESSION not in reasons:
                        reasons.append(REASON_C6_MINORITY_REGRESSION)
                    details.append(
                        f"Regressão em classe minoritária/subgrupo protegido '{sid}': "
                        f"baseline={b_stratum.score:.4f} -> candidata={c_stratum.score:.4f} "
                        f"(regressão={regression:.4f} > {policy.max_minority_regression:.4f})."
                    )

        if cand_scores:
            worst_score = min(cand_scores) if higher_is_better else max(cand_scores)
            best_score = max(cand_scores) if higher_is_better else min(cand_scores)
            if policy.min_worst_group_score is not None:
                below_floor = (
                    worst_score + 1e-12 < policy.min_worst_group_score
                    if higher_is_better
                    else worst_score > policy.min_worst_group_score + 1e-12
                )
                if below_floor:
                    reasons.append(REASON_C6_WORST_GROUP_FLOOR)
                    details.append(
                        f"Pior estrato da candidata ({worst_score:.4f}) viola piso "
                        f"({policy.min_worst_group_score:.4f})."
                    )
            disparity_gap = abs(best_score - worst_score)
            if (
                policy.max_subgroup_disparity_gap is not None
                and disparity_gap > policy.max_subgroup_disparity_gap + 1e-12
            ):
                reasons.append(REASON_C6_DISPARITY_GAP_EXCEEDED)
                details.append(
                    f"Disparidade entre estratos ({disparity_gap:.4f}) excede limite "
                    f"({policy.max_subgroup_disparity_gap:.4f})."
                )

    if not reasons:
        return ControlAuditFinding(
            control_id=RunComparabilityControlId.C6_DEMOGRAPHIC_MINORITY_STRATIFICATION,
            passed=True,
            reason_codes=(),
            detail="Estratificação demográfica/minoritária, suporte e disparidade aprovados.",
        )
    return ControlAuditFinding(
        control_id=RunComparabilityControlId.C6_DEMOGRAPHIC_MINORITY_STRATIFICATION,
        passed=False,
        reason_codes=tuple(reasons),
        detail=" ".join(details),
    )


# ---------------------------------------------------------------------------
# Conversores estritos de payload Mapping -> Dataclasses
# ---------------------------------------------------------------------------


def _reject_unknown_keys(raw: Mapping[str, Any], allowed: frozenset[str], label: str) -> None:
    unknown = sorted(set(raw.keys()) - allowed)
    if unknown:
        raise MetricComparabilityError(
            f"Campos desconhecidos em {label}: {', '.join(unknown)}.",
            reason=f"unknown_{label}_fields",
        )


def _parse_compute_profile(raw: Any, *, label: str) -> ComputeTelemetryProfile:
    if not isinstance(raw, Mapping):
        raise MetricComparabilityError(
            f"Campo '{label}.compute' deve ser um objeto JSON.",
            reason=f"invalid_{label}_compute",
        )
    _reject_unknown_keys(raw, _ALLOWED_COMPUTE_KEYS, f"{label}_compute")
    raw_sync = raw.get("sync_regime", SyncRegime.SYNCHRONOUS.value)
    try:
        sync_regime = (
            raw_sync
            if isinstance(raw_sync, SyncRegime)
            else SyncRegime(str(raw_sync).strip().lower())
        )
    except ValueError as exc:
        raise MetricComparabilityError(
            f"sync_regime inválido em {label}: {raw_sync!r}.",
            reason=f"invalid_{label}_sync_regime",
        ) from exc
    return ComputeTelemetryProfile(
        theoretical_flops=raw.get("theoretical_flops"),
        wall_clock_seconds=raw.get("wall_clock_seconds"),
        hardware_profile=raw.get("hardware_profile", ""),
        precision_dtype=raw.get("precision_dtype", ""),
        batch_size=raw.get("batch_size", 0),
        sequence_length=raw.get("sequence_length"),
        sync_regime=sync_regime,
        sync_barrier_dropped=raw.get("sync_barrier_dropped", False),
        sync_interval_steps=raw.get("sync_interval_steps", 1),
        effective_batch_size=raw.get("effective_batch_size"),
        max_staleness_steps=raw.get("max_staleness_steps", 0),
    )


def _parse_protocol_profile(raw: Any, *, label: str) -> EvaluationProtocolProfile:
    if not isinstance(raw, Mapping):
        raise MetricComparabilityError(
            f"Campo '{label}.protocol' deve ser um objeto JSON.",
            reason=f"invalid_{label}_protocol",
        )
    _reject_unknown_keys(raw, _ALLOWED_PROTOCOL_KEYS, f"{label}_protocol")
    raw_agg = raw.get("aggregation_mode")
    try:
        agg_mode = (
            raw_agg
            if isinstance(raw_agg, MetricAggregationMode)
            else MetricAggregationMode(str(raw_agg).strip().lower())
        )
    except ValueError as exc:
        raise MetricComparabilityError(
            f"aggregation_mode inválido em {label}: {raw_agg!r}.",
            reason=f"invalid_{label}_aggregation_mode",
        ) from exc
    raw_seeds = raw.get("seeds", ())
    if isinstance(raw_seeds, (str, bytes)) or not isinstance(raw_seeds, Sequence):
        raise MetricComparabilityError(
            f"Campo '{label}.protocol.seeds' deve ser lista de inteiros.",
            reason=f"invalid_{label}_seeds",
        )
    return EvaluationProtocolProfile(
        metric_name=raw.get("metric_name", ""),
        aggregation_mode=agg_mode,
        dataset_split=raw.get("dataset_split", ""),
        dataset_digest_sha256=raw.get("dataset_digest_sha256", ""),
        harness_digest_sha256=raw.get("harness_digest_sha256", ""),
        decision_threshold=raw.get("decision_threshold"),
        seeds=tuple(raw_seeds),
        eval_sample_count=raw.get("eval_sample_count", 0),
        point_estimate=raw.get("point_estimate", 0.0),
        ci_lower=raw.get("ci_lower"),
        ci_upper=raw.get("ci_upper"),
        higher_is_better=raw.get("higher_is_better", True),
    )


def _parse_run_profile(raw: Any, *, label: str) -> RunComparabilityProfile:
    if not isinstance(raw, Mapping):
        raise MetricComparabilityError(
            f"Campo '{label}' deve ser um objeto JSON de perfil de execução.",
            reason=f"invalid_{label}_profile",
        )
    _reject_unknown_keys(raw, _ALLOWED_RUN_KEYS, f"{label}_profile")
    raw_strata = raw.get("subgroup_strata", ())
    if isinstance(raw_strata, (str, bytes)) or not isinstance(raw_strata, Sequence):
        raise MetricComparabilityError(
            f"Campo '{label}.subgroup_strata' deve ser lista de objetos.",
            reason=f"invalid_{label}_subgroup_strata",
        )
    strata: list[SubgroupStratumMetric] = []
    for idx, item in enumerate(raw_strata):
        if not isinstance(item, Mapping):
            raise MetricComparabilityError(
                f"Item {idx} em '{label}.subgroup_strata' deve ser objeto JSON.",
                reason=f"invalid_{label}_stratum",
            )
        _reject_unknown_keys(item, _ALLOWED_STRATUM_KEYS, f"{label}_stratum")
        strata.append(
            SubgroupStratumMetric(
                stratum_id=item.get("stratum_id", ""),
                score=item.get("score", 0.0),
                support=item.get("support", 0),
                is_minority_or_protected=item.get("is_minority_or_protected", False),
            )
        )
    return RunComparabilityProfile(
        run_id=raw.get("run_id", ""),
        compute=_parse_compute_profile(raw.get("compute"), label=label),
        protocol=_parse_protocol_profile(raw.get("protocol"), label=label),
        subgroup_strata=tuple(strata),
    )


def _parse_policy(raw: Any) -> ComparabilityPolicy:
    if raw is None:
        return ComparabilityPolicy()
    if not isinstance(raw, Mapping):
        raise MetricComparabilityError(
            "Campo 'policy' deve ser um objeto JSON.",
            reason="invalid_comparability_policy",
        )
    _reject_unknown_keys(raw, _ALLOWED_POLICY_KEYS, "comparability_policy")
    return ComparabilityPolicy(**dict(raw))


# ---------------------------------------------------------------------------
# Auditor canônico e funções públicas
# ---------------------------------------------------------------------------


class DefaultMetricComparabilityAuditor:
    """Implementação canônica fail-closed de `RunComparabilityAuditorProtocol` (6 controles Eixo 4)."""

    def audit(
        self,
        baseline: RunComparabilityProfile,
        candidate: RunComparabilityProfile,
        *,
        policy: ComparabilityPolicy | None = None,
        aligned_on_target_quality: bool = False,
        precision_change_disclosed: bool = False,
    ) -> MetricComparabilityReceipt:
        """Executa os 6 controles do Eixo 4 e retorna `MetricComparabilityReceipt` assinado por digest JCS."""
        eff_policy = _validate_policy(policy if policy is not None else ComparabilityPolicy())
        _require_bool(aligned_on_target_quality, "aligned_on_target_quality")
        _require_bool(precision_change_disclosed, "precision_change_disclosed")
        _validate_run_profile(baseline, label="baseline")
        _validate_run_profile(candidate, label="candidate")

        findings = (
            _audit_c1_wall_clock_vs_flops(baseline, candidate, eff_policy),
            _audit_c2_sync_regime_parity(
                baseline,
                candidate,
                eff_policy,
                aligned_on_target_quality=aligned_on_target_quality,
            ),
            _audit_c3_hardware_precision_parity(
                baseline,
                candidate,
                eff_policy,
                precision_change_disclosed=precision_change_disclosed,
            ),
            _audit_c4_metric_protocol_parity(baseline, candidate, eff_policy),
            _audit_c5_statistical_power_multiseed(baseline, candidate, eff_policy),
            _audit_c6_demographic_minority_stratification(baseline, candidate, eff_policy),
        )
        reasons_list: list[str] = []
        for finding in findings:
            for code in finding.reason_codes:
                if code not in reasons_list:
                    reasons_list.append(code)
        passed = all(finding.passed for finding in findings)

        canonical_body = {
            "baseline_run_id": baseline.run_id.strip(),
            "candidate_run_id": candidate.run_id.strip(),
            "controls_evaluated": [ctrl.value for ctrl in CANONICAL_AXIS4_CONTROLS],
            "findings": [
                {
                    "control_id": f.control_id.value,
                    "detail": f.detail,
                    "passed": f.passed,
                    "reason_codes": list(f.reason_codes),
                }
                for f in sorted(findings, key=lambda item: item.control_id.value)
            ],
            "passed": passed,
            "reasons": list(reasons_list),
            "schema_version": METRIC_COMPARABILITY_RECEIPT_SCHEMA_VERSION,
        }
        receipt_digest = sha256_jcs_digest(canonical_body)
        return MetricComparabilityReceipt(
            baseline_run_id=baseline.run_id.strip(),
            candidate_run_id=candidate.run_id.strip(),
            passed=passed,
            controls_evaluated=CANONICAL_AXIS4_CONTROLS,
            findings=findings,
            reasons=tuple(reasons_list),
            receipt_digest=receipt_digest,
        ).verify_fail_closed()

    def enforce(
        self,
        baseline: RunComparabilityProfile,
        candidate: RunComparabilityProfile,
        *,
        policy: ComparabilityPolicy | None = None,
        aligned_on_target_quality: bool = False,
        precision_change_disclosed: bool = False,
    ) -> MetricComparabilityReceipt:
        """Executa os 6 controles do Eixo 4 e lança `MetricIncomparabilityOverclaimError` se reprovado."""
        receipt = self.audit(
            baseline,
            candidate,
            policy=policy,
            aligned_on_target_quality=aligned_on_target_quality,
            precision_change_disclosed=precision_change_disclosed,
        )
        if not receipt.passed:
            raise MetricIncomparabilityOverclaimError(
                "FAIL_CLOSED: incomparabilidade de métricas detectada no Eixo 4 "
                f"({', '.join(receipt.reasons)}).",
                reasons=receipt.reasons,
                receipt_digest=receipt.receipt_digest,
            )
        return receipt

    def audit_payload(self, payload: Mapping[str, Any]) -> MetricComparabilityReceipt:
        """Audita um payload JSON estruturado (dicionário já desserializado de forma estrita)."""
        if not isinstance(payload, Mapping):
            raise MetricComparabilityError(
                "Payload de auditoria de comparabilidade deve ser um objeto JSON.",
                reason="invalid_comparability_payload",
            )
        _reject_unknown_keys(payload, _ALLOWED_PAYLOAD_KEYS, "comparability_payload")
        baseline = _parse_run_profile(payload.get("baseline"), label="baseline")
        candidate = _parse_run_profile(payload.get("candidate"), label="candidate")
        policy = _parse_policy(payload.get("policy"))
        aligned = _require_bool(
            payload.get("aligned_on_target_quality", False),
            "aligned_on_target_quality",
        )
        precision_disclosed = _require_bool(
            payload.get("precision_change_disclosed", False),
            "precision_change_disclosed",
        )
        return self.audit(
            baseline,
            candidate,
            policy=policy,
            aligned_on_target_quality=aligned,
            precision_change_disclosed=precision_disclosed,
        )


_DEFAULT_AUDITOR = DefaultMetricComparabilityAuditor()


def audit_metric_comparability(
    baseline: RunComparabilityProfile,
    candidate: RunComparabilityProfile,
    *,
    policy: ComparabilityPolicy | None = None,
    aligned_on_target_quality: bool = False,
    precision_change_disclosed: bool = False,
) -> MetricComparabilityReceipt:
    """Função de conveniência fail-closed para auditar os 6 controles do Eixo 4."""
    return _DEFAULT_AUDITOR.audit(
        baseline,
        candidate,
        policy=policy,
        aligned_on_target_quality=aligned_on_target_quality,
        precision_change_disclosed=precision_change_disclosed,
    )


def enforce_metric_comparability(
    baseline: RunComparabilityProfile,
    candidate: RunComparabilityProfile,
    *,
    policy: ComparabilityPolicy | None = None,
    aligned_on_target_quality: bool = False,
    precision_change_disclosed: bool = False,
) -> MetricComparabilityReceipt:
    """Função de conveniência que lança `MetricIncomparabilityOverclaimError` em violação do Eixo 4."""
    return _DEFAULT_AUDITOR.enforce(
        baseline,
        candidate,
        policy=policy,
        aligned_on_target_quality=aligned_on_target_quality,
        precision_change_disclosed=precision_change_disclosed,
    )


def audit_metric_comparability_payload(payload: Mapping[str, Any]) -> MetricComparabilityReceipt:
    """Audita payload JSON estrito (dicionário) nos 6 controles do Eixo 4 e retorna o recibo."""
    return _DEFAULT_AUDITOR.audit_payload(payload)


__all__ = [
    "AXIS4_CONTROL_COUNT",
    "CANONICAL_AXIS4_CONTROLS",
    "METRIC_COMPARABILITY_RECEIPT_SCHEMA_VERSION",
    "REASON_C1_FLOPS_ONLY",
    "REASON_C1_WALL_CLOCK_REGRESSION",
    "REASON_C2_EFFECTIVE_BATCH_MISMATCH",
    "REASON_C2_SYNC_DROP",
    "REASON_C2_SYNC_REGIME_MISMATCH",
    "REASON_C3_GEOMETRY_MISMATCH",
    "REASON_C3_HARDWARE_MISMATCH",
    "REASON_C3_PRECISION_MISMATCH",
    "REASON_C4_AGGREGATION_MISMATCH",
    "REASON_C4_DATASET_OR_SPLIT_MISMATCH",
    "REASON_C4_HARNESS_MISMATCH",
    "REASON_C4_METRIC_NAME_MISMATCH",
    "REASON_C4_THRESHOLD_MISMATCH",
    "REASON_C5_INSUFFICIENT_SAMPLES",
    "REASON_C5_INSUFFICIENT_SEEDS",
    "REASON_C5_INVALID_UNCERTAINTY",
    "REASON_C5_UNMATCHED_SEEDS",
    "REASON_C6_DISPARITY_GAP_EXCEEDED",
    "REASON_C6_INSUFFICIENT_SUPPORT",
    "REASON_C6_MINORITY_REGRESSION",
    "REASON_C6_MISSING_STRATIFICATION",
    "REASON_C6_UNMATCHED_STRATA",
    "REASON_C6_WORST_GROUP_FLOOR",
    "RUN_COMPARABILITY_CONTRACT_VERSION",
    "ComparabilityPolicy",
    "ComputeTelemetryProfile",
    "ControlAuditFinding",
    "DefaultMetricComparabilityAuditor",
    "EvaluationProtocolProfile",
    "MetricAggregationMode",
    "MetricComparabilityError",
    "MetricComparabilityReceipt",
    "MetricComparabilityReceiptProtocol",
    "MetricIncomparabilityOverclaimError",
    "RunComparabilityAuditorProtocol",
    "RunComparabilityControlId",
    "RunComparabilityProfile",
    "SubgroupStratumMetric",
    "SyncRegime",
    "audit_metric_comparability",
    "audit_metric_comparability_payload",
    "enforce_metric_comparability",
]
