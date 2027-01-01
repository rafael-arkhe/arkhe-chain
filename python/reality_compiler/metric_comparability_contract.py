"""Contrato executável fail-closed do Eixo 4 (Protocolo Anti-Inflação de Métrica & Comparabilidade Justa).

SSOT único em stdlib-only (Python 3.12+, zero ``assert`` em produção, seguro sob ``python -O``)
que unifica os adaptadores granulares (``7718/7733/7734/7729/7444/app16042024/s25123762``) e a
auditoria run-vs-run acoplada ao ``DriftEnvelope`` / MLOps (6 controles canônicos ``AXIS4_C1..C6``),
todos emitindo o mesmo recibo canônico ``MetricComparabilityReceipt`` com digest SHA-256 JCS:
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
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, NoReturn, Protocol, TypeVar, runtime_checkable

from reality_compiler.ir_contracts import (
    EpistemicLaunderingError,
    RealityCompilerError,
    sha256_jcs_digest,
)

# ---------------------------------------------------------------------------
# Constantes normativas do contrato `metric-comparability-contract.v1`
# ---------------------------------------------------------------------------

METRIC_COMPARABILITY_CONTRACT_VERSION = "metric-comparability-contract.v1"
AXIS_4_REFERENCE = (
    "Eixo 4 — Protocolo Anti-Inflação de Métrica & Comparabilidade Justa "
    "(7718/7733/7734/7729/7444/app16042024/s25123762)"
)
REQUIRED_CONFUSION_MATRIX_KEYS: frozenset[str] = frozenset({"tp", "fp", "tn", "fn"})


# ---------------------------------------------------------------------------
# Exceções tipadas (fail-closed)
# ---------------------------------------------------------------------------


class MetricInflationError(EpistemicLaunderingError):
    """Lançada quando uma métrica ou promoção incorre em inflação epistêmica bloqueada pelo Eixo 4."""

    def __init__(
        self,
        message: str,
        *,
        reason: str | None = None,
        control_id: ComparabilityControlId | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.control_id = control_id


class BenchmarkComparabilityError(RealityCompilerError):
    """Lançada quando há violação de comparabilidade direta entre configurações/tabelas ou de schema estrito."""

    def __init__(
        self,
        message: str,
        *,
        reason: str | None = None,
        control_id: ComparabilityControlId | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.control_id = control_id


# ---------------------------------------------------------------------------
# Enumerações fechadas
# ---------------------------------------------------------------------------


class ComparabilityControlId(str, Enum):
    """Identificadores fechados dos 6 controles obrigatórios do Eixo 4."""

    GRANULARITY_HOLDOUT_7718 = "AXIS4-C1-GRANULARITY-HOLDOUT-7718"
    DOMAIN_BARRIER_SPLIT_7733_7734 = "AXIS4-C2-DOMAIN-BARRIER-SPLIT-7733-7734"
    ALARM_RELIABILITY_7729 = "AXIS4-C3-ALARM-RELIABILITY-7729"
    SYNC_SUBSET_GROUND_TRUTH_7444 = "AXIS4-C4-SYNC-SUBSET-GROUND-TRUTH-7444"
    BENCHMARK_RUNTIME_APP16042024 = "AXIS4-C5-BENCHMARK-RUNTIME-APP16042024"
    SUBGROUP_CONFUSION_S25123762 = "AXIS4-C6-SUBGROUP-CONFUSION-S25123762"


class EvaluationGranularity(str, Enum):
    """Granularidade espacial da unidade avaliada (Controle 1 — 7718)."""

    TILES = "tiles"
    WHOLE_FRAMES = "whole_frames"


class DomainGeneralizationClaim(str, Enum):
    """Escopo reivindicado de generalização sob mudança de domínio (Controle 2 — 7733/7734)."""

    ZERO_SHOT = "zero_shot"
    IN_DOMAIN = "in_domain"
    DOMAIN_ADAPTED = "domain_adapted"
    COMPOSITE_DOMAIN_TRANSFER = "composite_domain_transfer"


class GroundTruthReferenceType(str, Enum):
    """Natureza da referência de verdade terrestre usada na avaliação (Controle 4 — 7444 §5.2)."""

    SHARED_MAP_ODOMETRY_AGREEMENT = "SHARED_MAP_ODOMETRY_AGREEMENT"
    INDEPENDENT_GROUND_TRUTH = "INDEPENDENT_GROUND_TRUTH"


class ComputeReportingMode(str, Enum):
    """Modo de reporte de custo computacional/latência em benchmarks (Controle 5 — app16042024)."""

    FLOPS_ONLY = "flops_only"
    WALL_CLOCK_PROFILE = "wall_clock_profile"


# ---------------------------------------------------------------------------
# Estruturas de dados imutáveis (dataclass(frozen=True))
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GranularityHoldoutSpec:
    """Especificação imutável do Controle 1: granularidade espacial e holdout temporal (7718)."""

    evaluation_id: str
    baseline_granularity: EvaluationGranularity
    candidate_granularity: EvaluationGranularity
    spatial_parity_verified: bool
    same_location_temporal_holdout: bool
    baseline_score: float
    candidate_score: float


@dataclass(frozen=True)
class DomainBarrierSplitSpec:
    """Especificação imutável do Controle 2: domínio composto vs. zero-shot e splits purgados (7733/7734)."""

    evaluation_id: str
    generalization_claim: DomainGeneralizationClaim
    domain_barriers: tuple[str, ...]
    composite_domain_barrier: bool
    purged_block_split: bool
    identifier_leakage_checked: bool
    purge_gap_samples: int = 0


@dataclass(frozen=True)
class AlarmReliabilitySpec:
    """Especificação imutável do Controle 3: confiabilidade de alarme vs. F1 e gating (7729)."""

    evaluation_id: str
    f1_score: float
    false_alarms_per_hour: float | None
    gating_enabled: bool
    baseline_false_alarms_per_hour: float | None = None
    max_false_alarms_per_hour: float | None = None


@dataclass(frozen=True)
class SyncSubsetGroundTruthSpec:
    """Especificação imutável do Controle 4: descarte de sincronização e verdade terrestre independente (7444)."""

    evaluation_id: str
    baseline_evaluated_subset_hash: str
    candidate_evaluated_subset_hash: str
    baseline_sync_drop_rate: float
    candidate_sync_drop_rate: float
    ground_truth_reference_type: GroundTruthReferenceType
    claims_independent_ground_truth: bool = False
    direct_ranking_claimed: bool = True


@dataclass(frozen=True)
class BenchmarkRuntimeSpec:
    """Especificação imutável do Controle 5: paridade de benchmark e latência real wall-clock (app16042024)."""

    evaluation_id: str
    baseline_epochs: int
    candidate_epochs: int
    baseline_augmentations: tuple[str, ...]
    candidate_augmentations: tuple[str, ...]
    baseline_distillation: str
    candidate_distillation: str
    baseline_hardware_profile: str
    candidate_hardware_profile: str
    compute_reporting_mode: ComputeReportingMode
    wall_clock_latency_ms: float | None
    throughput_items_per_sec: float | None
    peak_memory_mb: float | None
    direct_table_ranking_claimed: bool = True


@dataclass(frozen=True)
class SubgroupConfusionSpec:
    """Especificação imutável do Controle 6: estratificação demográfica e matriz de classe minoritária (s25123762)."""

    evaluation_id: str
    subgroup_metrics: Mapping[str, Mapping[str, float]]
    minority_class_name: str
    minority_class_confusion_matrix: Mapping[str, int]


# ---------------------------------------------------------------------------
# Protocolo fechado da interface do auditor granular (adaptadores finos)
# ---------------------------------------------------------------------------


@runtime_checkable
class MetricComparabilityAuditorProtocol(Protocol):
    """Protocolo fechado para auditores fail-closed dos 6 controles granulares do Eixo 4."""

    def audit_granularity_holdout(
        self, spec: GranularityHoldoutSpec
    ) -> MetricComparabilityReceipt: ...

    def audit_domain_barrier_split(
        self, spec: DomainBarrierSplitSpec
    ) -> MetricComparabilityReceipt: ...

    def audit_alarm_reliability(self, spec: AlarmReliabilitySpec) -> MetricComparabilityReceipt: ...

    def audit_sync_subset_ground_truth(
        self, spec: SyncSubsetGroundTruthSpec
    ) -> MetricComparabilityReceipt: ...

    def audit_benchmark_runtime(self, spec: BenchmarkRuntimeSpec) -> MetricComparabilityReceipt: ...

    def audit_subgroup_confusion(
        self, spec: SubgroupConfusionSpec
    ) -> MetricComparabilityReceipt: ...


# ---------------------------------------------------------------------------
# Helpers estritos de validação fail-closed (zero `assert`)
# ---------------------------------------------------------------------------

_EnumT = TypeVar("_EnumT", bound=Enum)

_GRANULARITY_HOLDOUT_KEYS: frozenset[str] = frozenset(
    {
        "evaluation_id",
        "baseline_granularity",
        "candidate_granularity",
        "spatial_parity_verified",
        "same_location_temporal_holdout",
        "baseline_score",
        "candidate_score",
    }
)

_DOMAIN_BARRIER_SPLIT_KEYS: frozenset[str] = frozenset(
    {
        "evaluation_id",
        "generalization_claim",
        "domain_barriers",
        "composite_domain_barrier",
        "purged_block_split",
        "identifier_leakage_checked",
        "purge_gap_samples",
    }
)

_ALARM_RELIABILITY_KEYS: frozenset[str] = frozenset(
    {
        "evaluation_id",
        "f1_score",
        "false_alarms_per_hour",
        "gating_enabled",
        "baseline_false_alarms_per_hour",
        "max_false_alarms_per_hour",
    }
)

_SYNC_SUBSET_GROUND_TRUTH_KEYS: frozenset[str] = frozenset(
    {
        "evaluation_id",
        "baseline_evaluated_subset_hash",
        "candidate_evaluated_subset_hash",
        "baseline_sync_drop_rate",
        "candidate_sync_drop_rate",
        "ground_truth_reference_type",
        "claims_independent_ground_truth",
        "direct_ranking_claimed",
    }
)

_BENCHMARK_RUNTIME_KEYS: frozenset[str] = frozenset(
    {
        "evaluation_id",
        "baseline_epochs",
        "candidate_epochs",
        "baseline_augmentations",
        "candidate_augmentations",
        "baseline_distillation",
        "candidate_distillation",
        "baseline_hardware_profile",
        "candidate_hardware_profile",
        "compute_reporting_mode",
        "wall_clock_latency_ms",
        "throughput_items_per_sec",
        "peak_memory_mb",
        "direct_table_ranking_claimed",
    }
)

_SUBGROUP_CONFUSION_KEYS: frozenset[str] = frozenset(
    {
        "evaluation_id",
        "subgroup_metrics",
        "minority_class_name",
        "minority_class_confusion_matrix",
    }
)


def _raise_validation_error(
    error_cls: type[RealityCompilerError],
    message: str,
    *,
    reason: str | None = None,
) -> NoReturn:
    if issubclass(error_cls, MetricComparabilityError):
        raise error_cls(message, reason=reason or "invalid_metric_comparability_payload")
    raise error_cls(message)


def _reject_extra_keys(
    payload: Any,
    allowed_keys: frozenset[str],
    context: str,
    *,
    error_cls: type[RealityCompilerError] = BenchmarkComparabilityError,
    reason: str | None = None,
) -> Mapping[str, Any]:
    if not isinstance(payload, Mapping):
        _raise_validation_error(
            error_cls,
            f"FAIL_CLOSED: {context} deve ser um mapeamento (Mapping); "
            f"recebido {type(payload).__name__}.",
            reason=reason or f"invalid_{context}",
        )
    non_str_keys = [key for key in payload if not isinstance(key, str)]
    if non_str_keys:
        _raise_validation_error(
            error_cls,
            f"FAIL_CLOSED: {context} contém chaves não-string: {non_str_keys!r}.",
            reason=reason or f"invalid_{context}",
        )
    extra_keys = sorted(set(payload.keys()) - allowed_keys)
    if extra_keys:
        _raise_validation_error(
            error_cls,
            f"FAIL_CLOSED: {context} rejeita chaves extras não declaradas: {extra_keys}.",
            reason=reason or f"unknown_{context}_fields",
        )
    return payload


def _require_mapping_field(payload: Mapping[str, Any], key: str, context: str) -> Any:
    if key not in payload:
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: campo obrigatório {key!r} ausente em {context}."
        )
    return payload[key]


def _require_non_empty_str(
    value: Any,
    field_name: str,
    *,
    error_cls: type[RealityCompilerError] = BenchmarkComparabilityError,
) -> str:
    if not isinstance(value, str) or not value.strip():
        _raise_validation_error(
            error_cls,
            f"FAIL_CLOSED: campo {field_name!r} deve ser string não vazia; recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return value.strip()


def _require_strict_bool(
    value: Any,
    field_name: str,
    *,
    error_cls: type[RealityCompilerError] = BenchmarkComparabilityError,
) -> bool:
    if type(value) is not bool:
        _raise_validation_error(
            error_cls,
            f"FAIL_CLOSED: campo {field_name!r} deve ser booleano estrito (bool); "
            f"recebido {value!r} ({type(value).__name__}).",
            reason=f"invalid_{field_name}",
        )
    return value


def _require_strict_int(
    value: Any,
    field_name: str,
    *,
    min_value: int | None = None,
    error_cls: type[RealityCompilerError] = BenchmarkComparabilityError,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        _raise_validation_error(
            error_cls,
            f"FAIL_CLOSED: campo {field_name!r} deve ser inteiro estrito (não booleano); "
            f"recebido {value!r} ({type(value).__name__}).",
            reason=f"invalid_{field_name}",
        )
    if min_value is not None and value < min_value:
        _raise_validation_error(
            error_cls,
            f"FAIL_CLOSED: campo {field_name!r} deve ser >= {min_value}; recebido {value}.",
            reason=f"out_of_range_{field_name}",
        )
    return value


def _require_finite_number(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
    strictly_positive: bool = False,
    error_cls: type[RealityCompilerError] = BenchmarkComparabilityError,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _raise_validation_error(
            error_cls,
            f"FAIL_CLOSED: campo {field_name!r} deve ser número finito (não booleano); "
            f"recebido {value!r} ({type(value).__name__}).",
            reason=f"invalid_{field_name}",
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        _raise_validation_error(
            error_cls,
            f"FAIL_CLOSED: campo {field_name!r} rejeita valor não-finito (NaN/Infinity): {value!r}.",
            reason=f"non_finite_{field_name}",
        )
    if strictly_positive and numeric <= 0.0:
        _raise_validation_error(
            error_cls,
            f"FAIL_CLOSED: campo {field_name!r} deve ser estritamente positivo (> 0); "
            f"recebido {numeric}.",
            reason=f"non_positive_{field_name}",
        )
    if min_value is not None and numeric < min_value:
        _raise_validation_error(
            error_cls,
            f"FAIL_CLOSED: campo {field_name!r} deve ser >= {min_value}; recebido {numeric}.",
            reason=f"out_of_range_{field_name}",
        )
    if max_value is not None and numeric > max_value:
        _raise_validation_error(
            error_cls,
            f"FAIL_CLOSED: campo {field_name!r} deve ser <= {max_value}; recebido {numeric}.",
            reason=f"out_of_range_{field_name}",
        )
    return numeric


def _require_enum(value: Any, enum_cls: type[_EnumT], field_name: str) -> _EnumT:
    if not isinstance(value, enum_cls):
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: campo {field_name!r} deve ser {enum_cls.__name__}; recebido {value!r}."
        )
    return value


def _coerce_enum(value: Any, enum_cls: type[_EnumT], field_name: str) -> _EnumT:
    if isinstance(value, enum_cls):
        return value
    if isinstance(value, str):
        try:
            return enum_cls(value)
        except ValueError as exc:
            raise BenchmarkComparabilityError(
                f"FAIL_CLOSED: valor {value!r} inválido para {field_name!r} ({enum_cls.__name__})."
            ) from exc
    raise BenchmarkComparabilityError(
        f"FAIL_CLOSED: campo {field_name!r} deve ser {enum_cls.__name__} ou string válida; "
        f"recebido {value!r}."
    )


def _require_str_tuple(
    value: Any,
    field_name: str,
    *,
    allow_empty: bool = False,
) -> tuple[str, ...]:
    if not isinstance(value, tuple):
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: campo {field_name!r} deve ser tuple[str, ...]; "
            f"recebido {type(value).__name__}."
        )
    if not allow_empty and not value:
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: campo {field_name!r} não pode ser tupla vazia."
        )
    normalized: list[str] = []
    for idx, item in enumerate(value):
        normalized.append(_require_non_empty_str(item, f"{field_name}[{idx}]"))
    return tuple(normalized)


def _coerce_str_tuple(
    value: Any,
    field_name: str,
    *,
    allow_empty: bool = False,
) -> tuple[str, ...]:
    if isinstance(value, list):
        return _require_str_tuple(tuple(value), field_name, allow_empty=allow_empty)
    return _require_str_tuple(value, field_name, allow_empty=allow_empty)


# ---------------------------------------------------------------------------
# Parsers estritos de payload (rejeitam chaves extras)
# ---------------------------------------------------------------------------


def parse_granularity_holdout_spec(payload: Mapping[str, Any]) -> GranularityHoldoutSpec:
    """Constrói ``GranularityHoldoutSpec`` a partir de payload estrito (rejeita chaves extras)."""
    data = _reject_extra_keys(payload, _GRANULARITY_HOLDOUT_KEYS, "GranularityHoldoutSpec")
    return GranularityHoldoutSpec(
        evaluation_id=_require_non_empty_str(
            _require_mapping_field(data, "evaluation_id", "GranularityHoldoutSpec"),
            "evaluation_id",
        ),
        baseline_granularity=_coerce_enum(
            _require_mapping_field(data, "baseline_granularity", "GranularityHoldoutSpec"),
            EvaluationGranularity,
            "baseline_granularity",
        ),
        candidate_granularity=_coerce_enum(
            _require_mapping_field(data, "candidate_granularity", "GranularityHoldoutSpec"),
            EvaluationGranularity,
            "candidate_granularity",
        ),
        spatial_parity_verified=_require_strict_bool(
            _require_mapping_field(data, "spatial_parity_verified", "GranularityHoldoutSpec"),
            "spatial_parity_verified",
        ),
        same_location_temporal_holdout=_require_strict_bool(
            _require_mapping_field(
                data, "same_location_temporal_holdout", "GranularityHoldoutSpec"
            ),
            "same_location_temporal_holdout",
        ),
        baseline_score=_require_finite_number(
            _require_mapping_field(data, "baseline_score", "GranularityHoldoutSpec"),
            "baseline_score",
            min_value=0.0,
            max_value=1.0,
        ),
        candidate_score=_require_finite_number(
            _require_mapping_field(data, "candidate_score", "GranularityHoldoutSpec"),
            "candidate_score",
            min_value=0.0,
            max_value=1.0,
        ),
    )


def parse_domain_barrier_split_spec(payload: Mapping[str, Any]) -> DomainBarrierSplitSpec:
    """Constrói ``DomainBarrierSplitSpec`` a partir de payload estrito (rejeita chaves extras)."""
    data = _reject_extra_keys(payload, _DOMAIN_BARRIER_SPLIT_KEYS, "DomainBarrierSplitSpec")
    purge_gap_raw = data.get("purge_gap_samples", 0)
    return DomainBarrierSplitSpec(
        evaluation_id=_require_non_empty_str(
            _require_mapping_field(data, "evaluation_id", "DomainBarrierSplitSpec"),
            "evaluation_id",
        ),
        generalization_claim=_coerce_enum(
            _require_mapping_field(data, "generalization_claim", "DomainBarrierSplitSpec"),
            DomainGeneralizationClaim,
            "generalization_claim",
        ),
        domain_barriers=_coerce_str_tuple(
            _require_mapping_field(data, "domain_barriers", "DomainBarrierSplitSpec"),
            "domain_barriers",
            allow_empty=True,
        ),
        composite_domain_barrier=_require_strict_bool(
            _require_mapping_field(data, "composite_domain_barrier", "DomainBarrierSplitSpec"),
            "composite_domain_barrier",
        ),
        purged_block_split=_require_strict_bool(
            _require_mapping_field(data, "purged_block_split", "DomainBarrierSplitSpec"),
            "purged_block_split",
        ),
        identifier_leakage_checked=_require_strict_bool(
            _require_mapping_field(data, "identifier_leakage_checked", "DomainBarrierSplitSpec"),
            "identifier_leakage_checked",
        ),
        purge_gap_samples=_require_strict_int(
            purge_gap_raw,
            "purge_gap_samples",
            min_value=0,
        ),
    )


def parse_alarm_reliability_spec(payload: Mapping[str, Any]) -> AlarmReliabilitySpec:
    """Constrói ``AlarmReliabilitySpec`` a partir de payload estrito (rejeita chaves extras)."""
    data = _reject_extra_keys(payload, _ALARM_RELIABILITY_KEYS, "AlarmReliabilitySpec")
    faph_raw = data.get("false_alarms_per_hour")
    baseline_faph_raw = data.get("baseline_false_alarms_per_hour")
    max_faph_raw = data.get("max_false_alarms_per_hour")
    return AlarmReliabilitySpec(
        evaluation_id=_require_non_empty_str(
            _require_mapping_field(data, "evaluation_id", "AlarmReliabilitySpec"),
            "evaluation_id",
        ),
        f1_score=_require_finite_number(
            _require_mapping_field(data, "f1_score", "AlarmReliabilitySpec"),
            "f1_score",
            min_value=0.0,
            max_value=1.0,
        ),
        false_alarms_per_hour=(
            None
            if faph_raw is None
            else _require_finite_number(faph_raw, "false_alarms_per_hour", min_value=0.0)
        ),
        gating_enabled=_require_strict_bool(
            _require_mapping_field(data, "gating_enabled", "AlarmReliabilitySpec"),
            "gating_enabled",
        ),
        baseline_false_alarms_per_hour=(
            None
            if baseline_faph_raw is None
            else _require_finite_number(
                baseline_faph_raw, "baseline_false_alarms_per_hour", min_value=0.0
            )
        ),
        max_false_alarms_per_hour=(
            None
            if max_faph_raw is None
            else _require_finite_number(max_faph_raw, "max_false_alarms_per_hour", min_value=0.0)
        ),
    )


def parse_sync_subset_ground_truth_spec(payload: Mapping[str, Any]) -> SyncSubsetGroundTruthSpec:
    """Constrói ``SyncSubsetGroundTruthSpec`` a partir de payload estrito (rejeita chaves extras)."""
    data = _reject_extra_keys(payload, _SYNC_SUBSET_GROUND_TRUTH_KEYS, "SyncSubsetGroundTruthSpec")
    return SyncSubsetGroundTruthSpec(
        evaluation_id=_require_non_empty_str(
            _require_mapping_field(data, "evaluation_id", "SyncSubsetGroundTruthSpec"),
            "evaluation_id",
        ),
        baseline_evaluated_subset_hash=_require_non_empty_str(
            _require_mapping_field(
                data, "baseline_evaluated_subset_hash", "SyncSubsetGroundTruthSpec"
            ),
            "baseline_evaluated_subset_hash",
        ),
        candidate_evaluated_subset_hash=_require_non_empty_str(
            _require_mapping_field(
                data, "candidate_evaluated_subset_hash", "SyncSubsetGroundTruthSpec"
            ),
            "candidate_evaluated_subset_hash",
        ),
        baseline_sync_drop_rate=_require_finite_number(
            _require_mapping_field(data, "baseline_sync_drop_rate", "SyncSubsetGroundTruthSpec"),
            "baseline_sync_drop_rate",
            min_value=0.0,
            max_value=1.0,
        ),
        candidate_sync_drop_rate=_require_finite_number(
            _require_mapping_field(data, "candidate_sync_drop_rate", "SyncSubsetGroundTruthSpec"),
            "candidate_sync_drop_rate",
            min_value=0.0,
            max_value=1.0,
        ),
        ground_truth_reference_type=_coerce_enum(
            _require_mapping_field(
                data, "ground_truth_reference_type", "SyncSubsetGroundTruthSpec"
            ),
            GroundTruthReferenceType,
            "ground_truth_reference_type",
        ),
        claims_independent_ground_truth=_require_strict_bool(
            data.get("claims_independent_ground_truth", False),
            "claims_independent_ground_truth",
        ),
        direct_ranking_claimed=_require_strict_bool(
            data.get("direct_ranking_claimed", True),
            "direct_ranking_claimed",
        ),
    )


def parse_benchmark_runtime_spec(payload: Mapping[str, Any]) -> BenchmarkRuntimeSpec:
    """Constrói ``BenchmarkRuntimeSpec`` a partir de payload estrito (rejeita chaves extras)."""
    data = _reject_extra_keys(payload, _BENCHMARK_RUNTIME_KEYS, "BenchmarkRuntimeSpec")
    latency_raw = data.get("wall_clock_latency_ms")
    throughput_raw = data.get("throughput_items_per_sec")
    memory_raw = data.get("peak_memory_mb")
    return BenchmarkRuntimeSpec(
        evaluation_id=_require_non_empty_str(
            _require_mapping_field(data, "evaluation_id", "BenchmarkRuntimeSpec"),
            "evaluation_id",
        ),
        baseline_epochs=_require_strict_int(
            _require_mapping_field(data, "baseline_epochs", "BenchmarkRuntimeSpec"),
            "baseline_epochs",
            min_value=1,
        ),
        candidate_epochs=_require_strict_int(
            _require_mapping_field(data, "candidate_epochs", "BenchmarkRuntimeSpec"),
            "candidate_epochs",
            min_value=1,
        ),
        baseline_augmentations=_coerce_str_tuple(
            _require_mapping_field(data, "baseline_augmentations", "BenchmarkRuntimeSpec"),
            "baseline_augmentations",
            allow_empty=True,
        ),
        candidate_augmentations=_coerce_str_tuple(
            _require_mapping_field(data, "candidate_augmentations", "BenchmarkRuntimeSpec"),
            "candidate_augmentations",
            allow_empty=True,
        ),
        baseline_distillation=_require_non_empty_str(
            _require_mapping_field(data, "baseline_distillation", "BenchmarkRuntimeSpec"),
            "baseline_distillation",
        ),
        candidate_distillation=_require_non_empty_str(
            _require_mapping_field(data, "candidate_distillation", "BenchmarkRuntimeSpec"),
            "candidate_distillation",
        ),
        baseline_hardware_profile=_require_non_empty_str(
            _require_mapping_field(data, "baseline_hardware_profile", "BenchmarkRuntimeSpec"),
            "baseline_hardware_profile",
        ),
        candidate_hardware_profile=_require_non_empty_str(
            _require_mapping_field(data, "candidate_hardware_profile", "BenchmarkRuntimeSpec"),
            "candidate_hardware_profile",
        ),
        compute_reporting_mode=_coerce_enum(
            _require_mapping_field(data, "compute_reporting_mode", "BenchmarkRuntimeSpec"),
            ComputeReportingMode,
            "compute_reporting_mode",
        ),
        wall_clock_latency_ms=(
            None
            if latency_raw is None
            else _require_finite_number(
                latency_raw, "wall_clock_latency_ms", strictly_positive=True
            )
        ),
        throughput_items_per_sec=(
            None
            if throughput_raw is None
            else _require_finite_number(
                throughput_raw, "throughput_items_per_sec", strictly_positive=True
            )
        ),
        peak_memory_mb=(
            None
            if memory_raw is None
            else _require_finite_number(memory_raw, "peak_memory_mb", strictly_positive=True)
        ),
        direct_table_ranking_claimed=_require_strict_bool(
            data.get("direct_table_ranking_claimed", True),
            "direct_table_ranking_claimed",
        ),
    )


def parse_subgroup_confusion_spec(payload: Mapping[str, Any]) -> SubgroupConfusionSpec:
    """Constrói ``SubgroupConfusionSpec`` a partir de payload estrito (rejeita chaves extras)."""
    data = _reject_extra_keys(payload, _SUBGROUP_CONFUSION_KEYS, "SubgroupConfusionSpec")
    raw_subgroups = _require_mapping_field(data, "subgroup_metrics", "SubgroupConfusionSpec")
    if not isinstance(raw_subgroups, Mapping):
        raise BenchmarkComparabilityError(
            "FAIL_CLOSED: campo 'subgroup_metrics' deve ser um mapeamento (Mapping)."
        )
    frozen_subgroups: dict[str, Mapping[str, float]] = {}
    for group_name, metrics_map in raw_subgroups.items():
        clean_group = _require_non_empty_str(group_name, "subgroup_metrics.key")
        if not isinstance(metrics_map, Mapping):
            raise BenchmarkComparabilityError(
                f"FAIL_CLOSED: métricas do subgrupo {clean_group!r} devem ser um mapeamento."
            )
        clean_metrics: dict[str, float] = {}
        for metric_name, metric_value in metrics_map.items():
            clean_metric = _require_non_empty_str(
                metric_name, f"subgroup_metrics[{clean_group!r}].key"
            )
            clean_metrics[clean_metric] = _require_finite_number(
                metric_value, f"subgroup_metrics[{clean_group!r}][{clean_metric!r}]"
            )
        frozen_subgroups[clean_group] = MappingProxyType(clean_metrics)

    raw_cm = _require_mapping_field(
        data, "minority_class_confusion_matrix", "SubgroupConfusionSpec"
    )
    checked_cm = _reject_extra_keys(
        raw_cm,
        REQUIRED_CONFUSION_MATRIX_KEYS,
        "minority_class_confusion_matrix",
    )
    frozen_cm: dict[str, int] = {}
    for key, count in checked_cm.items():
        frozen_cm[key] = _require_strict_int(
            count,
            f"minority_class_confusion_matrix[{key!r}]",
            min_value=0,
        )

    return SubgroupConfusionSpec(
        evaluation_id=_require_non_empty_str(
            _require_mapping_field(data, "evaluation_id", "SubgroupConfusionSpec"),
            "evaluation_id",
        ),
        subgroup_metrics=MappingProxyType(frozen_subgroups),
        minority_class_name=_require_non_empty_str(
            _require_mapping_field(data, "minority_class_name", "SubgroupConfusionSpec"),
            "minority_class_name",
        ),
        minority_class_confusion_matrix=MappingProxyType(frozen_cm),
    )


# ---------------------------------------------------------------------------
# Implementação dos 6 validadores fail-closed (Eixo 4)
# ---------------------------------------------------------------------------


def audit_granularity_holdout(spec: GranularityHoldoutSpec) -> MetricComparabilityReceipt:
    """Controle 1 (7718): bloqueia ``tiles`` vs. ``whole_frames`` sem paridade espacial e exige holdout temporal."""
    if not isinstance(spec, GranularityHoldoutSpec):
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: esperado GranularityHoldoutSpec; recebido {type(spec).__name__}."
        )
    eval_id = _require_non_empty_str(spec.evaluation_id, "evaluation_id")
    baseline_gran = _require_enum(
        spec.baseline_granularity, EvaluationGranularity, "baseline_granularity"
    )
    candidate_gran = _require_enum(
        spec.candidate_granularity, EvaluationGranularity, "candidate_granularity"
    )
    spatial_parity = _require_strict_bool(spec.spatial_parity_verified, "spatial_parity_verified")
    temporal_holdout = _require_strict_bool(
        spec.same_location_temporal_holdout, "same_location_temporal_holdout"
    )
    baseline_score = _require_finite_number(
        spec.baseline_score, "baseline_score", min_value=0.0, max_value=1.0
    )
    candidate_score = _require_finite_number(
        spec.candidate_score, "candidate_score", min_value=0.0, max_value=1.0
    )

    if baseline_gran is not candidate_gran and not spatial_parity:
        raise MetricInflationError(
            f"FAIL_CLOSED: inflação de granularidade bloqueada em {eval_id!r} (7718) — "
            f"comparação/promoção entre {baseline_gran.value!r} e {candidate_gran.value!r} "
            "exige spatial_parity_verified=True.",
            reason=REASON_LIT_GRANULARITY_HOLDOUT_7718,
            control_id=ComparabilityControlId.GRANULARITY_HOLDOUT_7718,
        )

    if not temporal_holdout:
        raise MetricInflationError(
            f"FAIL_CLOSED: vazamento espacial/temporal bloqueado em {eval_id!r} (7718) — "
            "avaliação exige same_location_temporal_holdout=True.",
            reason=REASON_LIT_GRANULARITY_HOLDOUT_7718,
            control_id=ComparabilityControlId.GRANULARITY_HOLDOUT_7718,
        )

    return _build_granular_comparability_receipt(
        control_id=ComparabilityControlId.GRANULARITY_HOLDOUT_7718,
        evaluation_id=eval_id,
        summary=(
            f"Controle 1 (7718) aprovado para {eval_id}: "
            f"{baseline_gran.value} vs {candidate_gran.value} "
            f"(spatial_parity={spatial_parity}, temporal_holdout=True, "
            f"scores={baseline_score:.4f}->{candidate_score:.4f})."
        ),
    )


def audit_domain_barrier_split(spec: DomainBarrierSplitSpec) -> MetricComparabilityReceipt:
    """Controle 2 (7733/7734): bloqueia ``zero_shot`` sob barreiras compostas e exige splits purgados sem vazamento."""
    if not isinstance(spec, DomainBarrierSplitSpec):
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: esperado DomainBarrierSplitSpec; recebido {type(spec).__name__}."
        )
    eval_id = _require_non_empty_str(spec.evaluation_id, "evaluation_id")
    claim = _require_enum(
        spec.generalization_claim, DomainGeneralizationClaim, "generalization_claim"
    )
    barriers = _require_str_tuple(spec.domain_barriers, "domain_barriers", allow_empty=True)
    composite_barrier = _require_strict_bool(
        spec.composite_domain_barrier, "composite_domain_barrier"
    )
    purged_split = _require_strict_bool(spec.purged_block_split, "purged_block_split")
    id_leakage_checked = _require_strict_bool(
        spec.identifier_leakage_checked, "identifier_leakage_checked"
    )
    purge_gap = _require_strict_int(spec.purge_gap_samples, "purge_gap_samples", min_value=0)

    has_composite_barriers = composite_barrier or len(barriers) >= 2
    if claim is DomainGeneralizationClaim.ZERO_SHOT and has_composite_barriers:
        raise MetricInflationError(
            f"FAIL_CLOSED: alegação 'zero_shot' bloqueada em {eval_id!r} (7733) — "
            f"barreiras compostas de domínio detectadas ({list(barriers)}) impedem "
            "alegação zero_shot sem decomposição/adaptação explícita.",
            reason=REASON_LIT_DOMAIN_BARRIER_SPLIT_7733_7734,
            control_id=ComparabilityControlId.DOMAIN_BARRIER_SPLIT_7733_7734,
        )

    if not purged_split:
        raise MetricInflationError(
            f"FAIL_CLOSED: split não purgado bloqueado em {eval_id!r} (7734) — "
            "exigido purged_block_split=True.",
            reason=REASON_LIT_DOMAIN_BARRIER_SPLIT_7733_7734,
            control_id=ComparabilityControlId.DOMAIN_BARRIER_SPLIT_7733_7734,
        )

    if not id_leakage_checked:
        raise MetricInflationError(
            f"FAIL_CLOSED: verificação de vazamento de identificador ausente em {eval_id!r} (7734) — "
            "exigido identifier_leakage_checked=True.",
            reason=REASON_LIT_DOMAIN_BARRIER_SPLIT_7733_7734,
            control_id=ComparabilityControlId.DOMAIN_BARRIER_SPLIT_7733_7734,
        )

    return _build_granular_comparability_receipt(
        control_id=ComparabilityControlId.DOMAIN_BARRIER_SPLIT_7733_7734,
        evaluation_id=eval_id,
        summary=(
            f"Controle 2 (7733/7734) aprovado para {eval_id}: "
            f"claim={claim.value}, barriers={len(barriers)}, "
            f"purged_block_split=True (gap={purge_gap}), identifier_leakage_checked=True."
        ),
    )


def audit_alarm_reliability(spec: AlarmReliabilitySpec) -> MetricComparabilityReceipt:
    """Controle 3 (7729): bloqueia promoção por F1 sem ``false_alarms_per_hour`` e remoção de gating que infla alarmes."""
    if not isinstance(spec, AlarmReliabilitySpec):
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: esperado AlarmReliabilitySpec; recebido {type(spec).__name__}."
        )
    eval_id = _require_non_empty_str(spec.evaluation_id, "evaluation_id")
    f1 = _require_finite_number(spec.f1_score, "f1_score", min_value=0.0, max_value=1.0)
    gating_enabled = _require_strict_bool(spec.gating_enabled, "gating_enabled")

    if spec.false_alarms_per_hour is None:
        raise MetricInflationError(
            f"FAIL_CLOSED: promoção por F1 ({f1:.4f}) bloqueada em {eval_id!r} (7729) — "
            "métrica operacional obrigatória 'false_alarms_per_hour' ausente.",
            reason=REASON_LIT_ALARM_RELIABILITY_7729,
            control_id=ComparabilityControlId.ALARM_RELIABILITY_7729,
        )
    faph = _require_finite_number(
        spec.false_alarms_per_hour, "false_alarms_per_hour", min_value=0.0
    )

    baseline_faph: float | None = None
    if spec.baseline_false_alarms_per_hour is not None:
        baseline_faph = _require_finite_number(
            spec.baseline_false_alarms_per_hour,
            "baseline_false_alarms_per_hour",
            min_value=0.0,
        )

    max_faph: float | None = None
    if spec.max_false_alarms_per_hour is not None:
        max_faph = _require_finite_number(
            spec.max_false_alarms_per_hour,
            "max_false_alarms_per_hour",
            min_value=0.0,
        )

    if max_faph is not None and faph > max_faph:
        raise MetricInflationError(
            f"FAIL_CLOSED: taxa de falsos alarmes excede teto operacional em {eval_id!r} (7729) — "
            f"false_alarms_per_hour={faph:.4f} > max_false_alarms_per_hour={max_faph:.4f}.",
            reason=REASON_LIT_ALARM_RELIABILITY_7729,
            control_id=ComparabilityControlId.ALARM_RELIABILITY_7729,
        )

    if not gating_enabled:
        if baseline_faph is None:
            raise MetricInflationError(
                f"FAIL_CLOSED: remoção de gating bloqueada em {eval_id!r} (7729) — "
                "exige baseline_false_alarms_per_hour auditável para comprovar ausência de inflação.",
                reason=REASON_LIT_ALARM_RELIABILITY_7729,
                control_id=ComparabilityControlId.ALARM_RELIABILITY_7729,
            )
        if faph > baseline_faph:
            raise MetricInflationError(
                f"FAIL_CLOSED: remoção de gating inflou falsos alarmes em {eval_id!r} (7729) — "
                f"false_alarms_per_hour={faph:.4f} > baseline={baseline_faph:.4f}.",
                reason=REASON_LIT_ALARM_RELIABILITY_7729,
                control_id=ComparabilityControlId.ALARM_RELIABILITY_7729,
            )

    return _build_granular_comparability_receipt(
        control_id=ComparabilityControlId.ALARM_RELIABILITY_7729,
        evaluation_id=eval_id,
        summary=(
            f"Controle 3 (7729) aprovado para {eval_id}: "
            f"f1={f1:.4f}, false_alarms_per_hour={faph:.4f}, gating_enabled={gating_enabled}."
        ),
    )


def audit_sync_subset_ground_truth(spec: SyncSubsetGroundTruthSpec) -> MetricComparabilityReceipt:
    """Controle 4 (7444 §5.3.1/§5.2): bloqueia ranking direto com subset/sync divergente e distingue verdade terrestre."""
    if not isinstance(spec, SyncSubsetGroundTruthSpec):
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: esperado SyncSubsetGroundTruthSpec; recebido {type(spec).__name__}."
        )
    eval_id = _require_non_empty_str(spec.evaluation_id, "evaluation_id")
    baseline_hash = _require_non_empty_str(
        spec.baseline_evaluated_subset_hash, "baseline_evaluated_subset_hash"
    )
    candidate_hash = _require_non_empty_str(
        spec.candidate_evaluated_subset_hash, "candidate_evaluated_subset_hash"
    )
    baseline_drop = _require_finite_number(
        spec.baseline_sync_drop_rate,
        "baseline_sync_drop_rate",
        min_value=0.0,
        max_value=1.0,
    )
    candidate_drop = _require_finite_number(
        spec.candidate_sync_drop_rate,
        "candidate_sync_drop_rate",
        min_value=0.0,
        max_value=1.0,
    )
    gt_ref = _require_enum(
        spec.ground_truth_reference_type,
        GroundTruthReferenceType,
        "ground_truth_reference_type",
    )
    claims_independent_gt = _require_strict_bool(
        spec.claims_independent_ground_truth, "claims_independent_ground_truth"
    )
    direct_ranking = _require_strict_bool(spec.direct_ranking_claimed, "direct_ranking_claimed")

    if direct_ranking:
        if baseline_hash != candidate_hash:
            raise BenchmarkComparabilityError(
                f"FAIL_CLOSED: ranking direto bloqueado em {eval_id!r} (7444 §5.3.1) — "
                f"evaluated_subset_hash diverge entre configurações "
                f"({baseline_hash!r} != {candidate_hash!r}).",
                reason=REASON_LIT_SYNC_SUBSET_GROUND_TRUTH_7444,
                control_id=ComparabilityControlId.SYNC_SUBSET_GROUND_TRUTH_7444,
            )
        if not math.isclose(baseline_drop, candidate_drop, rel_tol=0.0, abs_tol=1e-9):
            raise BenchmarkComparabilityError(
                f"FAIL_CLOSED: ranking direto bloqueado em {eval_id!r} (7444 §5.3.1) — "
                f"sync_drop_rate diverge entre configurações "
                f"({baseline_drop:.6f} != {candidate_drop:.6f}).",
                reason=REASON_LIT_SYNC_SUBSET_GROUND_TRUTH_7444,
                control_id=ComparabilityControlId.SYNC_SUBSET_GROUND_TRUTH_7444,
            )

    if claims_independent_gt and gt_ref is GroundTruthReferenceType.SHARED_MAP_ODOMETRY_AGREEMENT:
        raise MetricInflationError(
            f"FAIL_CLOSED: lavagem de verdade terrestre bloqueada em {eval_id!r} (7444 §5.2) — "
            "SHARED_MAP_ODOMETRY_AGREEMENT não pode ser promovido como INDEPENDENT_GROUND_TRUTH.",
            reason=REASON_LIT_SYNC_SUBSET_GROUND_TRUTH_7444,
            control_id=ComparabilityControlId.SYNC_SUBSET_GROUND_TRUTH_7444,
        )

    return _build_granular_comparability_receipt(
        control_id=ComparabilityControlId.SYNC_SUBSET_GROUND_TRUTH_7444,
        evaluation_id=eval_id,
        summary=(
            f"Controle 4 (7444 §5.3.1/§5.2) aprovado para {eval_id}: "
            f"subset_hash={baseline_hash}, sync_drop_rate={baseline_drop:.4f}, "
            f"reference_type={gt_ref.value}."
        ),
    )


def audit_benchmark_runtime(spec: BenchmarkRuntimeSpec) -> MetricComparabilityReceipt:
    """Controle 5 (app16042024): exige paridade de treino/hardware entre tabelas e perfil wall-clock real."""
    if not isinstance(spec, BenchmarkRuntimeSpec):
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: esperado BenchmarkRuntimeSpec; recebido {type(spec).__name__}."
        )
    eval_id = _require_non_empty_str(spec.evaluation_id, "evaluation_id")
    baseline_epochs = _require_strict_int(spec.baseline_epochs, "baseline_epochs", min_value=1)
    candidate_epochs = _require_strict_int(spec.candidate_epochs, "candidate_epochs", min_value=1)
    baseline_augs = _require_str_tuple(
        spec.baseline_augmentations, "baseline_augmentations", allow_empty=True
    )
    candidate_augs = _require_str_tuple(
        spec.candidate_augmentations, "candidate_augmentations", allow_empty=True
    )
    baseline_distill = _require_non_empty_str(spec.baseline_distillation, "baseline_distillation")
    candidate_distill = _require_non_empty_str(
        spec.candidate_distillation, "candidate_distillation"
    )
    baseline_hw = _require_non_empty_str(
        spec.baseline_hardware_profile, "baseline_hardware_profile"
    )
    candidate_hw = _require_non_empty_str(
        spec.candidate_hardware_profile, "candidate_hardware_profile"
    )
    compute_mode = _require_enum(
        spec.compute_reporting_mode, ComputeReportingMode, "compute_reporting_mode"
    )
    direct_table_ranking = _require_strict_bool(
        spec.direct_table_ranking_claimed, "direct_table_ranking_claimed"
    )

    if compute_mode is ComputeReportingMode.FLOPS_ONLY:
        raise MetricInflationError(
            f"FAIL_CLOSED: modo 'flops_only' rejeitado em {eval_id!r} (app16042024) — "
            "exigidos wall_clock_latency_ms, throughput_items_per_sec e peak_memory_mb.",
            reason=REASON_LIT_BENCHMARK_RUNTIME_APP16042024,
            control_id=ComparabilityControlId.BENCHMARK_RUNTIME_APP16042024,
        )

    missing_runtime_fields = [
        name
        for name, val in (
            ("wall_clock_latency_ms", spec.wall_clock_latency_ms),
            ("throughput_items_per_sec", spec.throughput_items_per_sec),
            ("peak_memory_mb", spec.peak_memory_mb),
        )
        if val is None
    ]
    if missing_runtime_fields:
        raise MetricInflationError(
            f"FAIL_CLOSED: perfil de latência real incompleto em {eval_id!r} (app16042024) — "
            f"campos obrigatórios ausentes: {missing_runtime_fields}.",
            reason=REASON_LIT_BENCHMARK_RUNTIME_APP16042024,
            control_id=ComparabilityControlId.BENCHMARK_RUNTIME_APP16042024,
        )

    latency_ms = _require_finite_number(
        spec.wall_clock_latency_ms, "wall_clock_latency_ms", strictly_positive=True
    )
    throughput = _require_finite_number(
        spec.throughput_items_per_sec, "throughput_items_per_sec", strictly_positive=True
    )
    peak_mem = _require_finite_number(spec.peak_memory_mb, "peak_memory_mb", strictly_positive=True)

    if direct_table_ranking:
        mismatches: list[str] = []
        if baseline_epochs != candidate_epochs:
            mismatches.append(f"epochs ({baseline_epochs} != {candidate_epochs})")
        if tuple(sorted(baseline_augs)) != tuple(sorted(candidate_augs)):
            mismatches.append(f"augmentations ({list(baseline_augs)} != {list(candidate_augs)})")
        if baseline_distill != candidate_distill:
            mismatches.append(f"distillation ({baseline_distill!r} != {candidate_distill!r})")
        if baseline_hw != candidate_hw:
            mismatches.append(f"hardware_profile ({baseline_hw!r} != {candidate_hw!r})")
        if mismatches:
            raise BenchmarkComparabilityError(
                f"FAIL_CLOSED: ranking direto entre tabelas de artigos bloqueado em {eval_id!r} "
                f"(app16042024) — falta de paridade em: {', '.join(mismatches)}.",
                reason=REASON_LIT_BENCHMARK_RUNTIME_APP16042024,
                control_id=ComparabilityControlId.BENCHMARK_RUNTIME_APP16042024,
            )

    return _build_granular_comparability_receipt(
        control_id=ComparabilityControlId.BENCHMARK_RUNTIME_APP16042024,
        evaluation_id=eval_id,
        summary=(
            f"Controle 5 (app16042024) aprovado para {eval_id}: "
            f"epochs={baseline_epochs}, hw={baseline_hw}, "
            f"latency_ms={latency_ms:.3f}, throughput={throughput:.3f}/s, "
            f"peak_memory_mb={peak_mem:.2f}."
        ),
    )


def audit_subgroup_confusion(spec: SubgroupConfusionSpec) -> MetricComparabilityReceipt:
    """Controle 6 (s25123762): exige ``subgroup_metrics`` não vazio e matriz de confusão de classe minoritária auditável."""
    if not isinstance(spec, SubgroupConfusionSpec):
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: esperado SubgroupConfusionSpec; recebido {type(spec).__name__}."
        )
    eval_id = _require_non_empty_str(spec.evaluation_id, "evaluation_id")
    minority_name = _require_non_empty_str(spec.minority_class_name, "minority_class_name")

    if not isinstance(spec.subgroup_metrics, Mapping):
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: 'subgroup_metrics' em {eval_id!r} deve ser Mapping."
        )
    if not spec.subgroup_metrics:
        raise MetricInflationError(
            f"FAIL_CLOSED: estratificação demográfica ausente em {eval_id!r} (s25123762) — "
            "'subgroup_metrics' não pode estar vazio.",
            reason=REASON_LIT_SUBGROUP_CONFUSION_S25123762,
            control_id=ComparabilityControlId.SUBGROUP_CONFUSION_S25123762,
        )

    subgroup_count = 0
    for group_name, metrics_map in spec.subgroup_metrics.items():
        clean_group = _require_non_empty_str(group_name, "subgroup_metrics.key")
        if not isinstance(metrics_map, Mapping):
            raise BenchmarkComparabilityError(
                f"FAIL_CLOSED: métricas do subgrupo {clean_group!r} em {eval_id!r} devem ser Mapping."
            )
        if not metrics_map:
            raise MetricInflationError(
                f"FAIL_CLOSED: subgrupo {clean_group!r} em {eval_id!r} (s25123762) "
                "não pode ter dicionário de métricas vazio.",
                reason=REASON_LIT_SUBGROUP_CONFUSION_S25123762,
                control_id=ComparabilityControlId.SUBGROUP_CONFUSION_S25123762,
            )
        for metric_name, metric_val in metrics_map.items():
            clean_metric = _require_non_empty_str(
                metric_name, f"subgroup_metrics[{clean_group!r}].key"
            )
            _require_finite_number(
                metric_val, f"subgroup_metrics[{clean_group!r}][{clean_metric!r}]"
            )
        subgroup_count += 1

    cm_raw = _reject_extra_keys(
        spec.minority_class_confusion_matrix,
        REQUIRED_CONFUSION_MATRIX_KEYS,
        "minority_class_confusion_matrix",
    )
    missing_cm_keys = sorted(REQUIRED_CONFUSION_MATRIX_KEYS - set(cm_raw.keys()))
    if missing_cm_keys:
        raise MetricInflationError(
            f"FAIL_CLOSED: matriz de confusão da classe minoritária {minority_name!r} "
            f"em {eval_id!r} (s25123762) incompleta/não auditável — chaves ausentes: {missing_cm_keys}.",
            reason=REASON_LIT_SUBGROUP_CONFUSION_S25123762,
            control_id=ComparabilityControlId.SUBGROUP_CONFUSION_S25123762,
        )

    tp = _require_strict_int(cm_raw["tp"], "minority_class_confusion_matrix['tp']", min_value=0)
    fp = _require_strict_int(cm_raw["fp"], "minority_class_confusion_matrix['fp']", min_value=0)
    tn = _require_strict_int(cm_raw["tn"], "minority_class_confusion_matrix['tn']", min_value=0)
    fn = _require_strict_int(cm_raw["fn"], "minority_class_confusion_matrix['fn']", min_value=0)

    total_support = tp + fp + tn + fn
    minority_positive_support = tp + fn
    if total_support <= 0 or minority_positive_support <= 0:
        raise MetricInflationError(
            f"FAIL_CLOSED: matriz de confusão da classe minoritária {minority_name!r} "
            f"em {eval_id!r} (s25123762) sem suporte positivo auditável "
            f"(tp={tp}, fp={fp}, tn={tn}, fn={fn}).",
            reason=REASON_LIT_SUBGROUP_CONFUSION_S25123762,
            control_id=ComparabilityControlId.SUBGROUP_CONFUSION_S25123762,
        )

    return _build_granular_comparability_receipt(
        control_id=ComparabilityControlId.SUBGROUP_CONFUSION_S25123762,
        evaluation_id=eval_id,
        summary=(
            f"Controle 6 (s25123762) aprovado para {eval_id}: "
            f"subgroups={subgroup_count}, minority_class={minority_name}, "
            f"confusion=(tp={tp}, fp={fp}, tn={tn}, fn={fn})."
        ),
    )


class MetricComparabilityAuditor:
    """Auditor canônico fail-closed que implementa ``MetricComparabilityAuditorProtocol``."""

    def audit_granularity_holdout(self, spec: GranularityHoldoutSpec) -> MetricComparabilityReceipt:
        return audit_granularity_holdout(spec)

    def audit_domain_barrier_split(
        self, spec: DomainBarrierSplitSpec
    ) -> MetricComparabilityReceipt:
        return audit_domain_barrier_split(spec)

    def audit_alarm_reliability(self, spec: AlarmReliabilitySpec) -> MetricComparabilityReceipt:
        return audit_alarm_reliability(spec)

    def audit_sync_subset_ground_truth(
        self, spec: SyncSubsetGroundTruthSpec
    ) -> MetricComparabilityReceipt:
        return audit_sync_subset_ground_truth(spec)

    def audit_benchmark_runtime(self, spec: BenchmarkRuntimeSpec) -> MetricComparabilityReceipt:
        return audit_benchmark_runtime(spec)

    def audit_subgroup_confusion(self, spec: SubgroupConfusionSpec) -> MetricComparabilityReceipt:
        return audit_subgroup_confusion(spec)


def audit_metric_comparability_suite(
    *,
    granularity: GranularityHoldoutSpec,
    domain_split: DomainBarrierSplitSpec,
    alarm_reliability: AlarmReliabilitySpec,
    sync_ground_truth: SyncSubsetGroundTruthSpec,
    benchmark_runtime: BenchmarkRuntimeSpec,
    subgroup_confusion: SubgroupConfusionSpec,
    auditor: MetricComparabilityAuditorProtocol | None = None,
) -> tuple[MetricComparabilityReceipt, ...]:
    """Executa todos os 6 controles granulares fail-closed do Eixo 4 e retorna os 6 recibos JCS."""
    resolved_auditor: MetricComparabilityAuditorProtocol = (
        MetricComparabilityAuditor() if auditor is None else auditor
    )
    if not isinstance(resolved_auditor, MetricComparabilityAuditorProtocol):
        raise BenchmarkComparabilityError(
            "FAIL_CLOSED: auditor fornecido não satisfaz MetricComparabilityAuditorProtocol."
        )
    return (
        resolved_auditor.audit_granularity_holdout(granularity),
        resolved_auditor.audit_domain_barrier_split(domain_split),
        resolved_auditor.audit_alarm_reliability(alarm_reliability),
        resolved_auditor.audit_sync_subset_ground_truth(sync_ground_truth),
        resolved_auditor.audit_benchmark_runtime(benchmark_runtime),
        resolved_auditor.audit_subgroup_confusion(subgroup_confusion),
    )


# ===========================================================================
# Extensão Run-vs-Run & Acoplamento DriftEnvelope / MLOps (Eixo 4 — C1..C6)
# ===========================================================================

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

# Códigos de motivo canônicos dos 6 controles da literatura (Bloco A -> Bloco B)
REASON_LIT_GRANULARITY_HOLDOUT_7718 = "axis4_lit_granularity_holdout_7718"
REASON_LIT_DOMAIN_BARRIER_SPLIT_7733_7734 = "axis4_lit_domain_barrier_split_7733_7734"
REASON_LIT_ALARM_RELIABILITY_7729 = "axis4_lit_alarm_reliability_7729"
REASON_LIT_SYNC_SUBSET_GROUND_TRUTH_7444 = "axis4_lit_sync_subset_ground_truth_7444"
REASON_LIT_BENCHMARK_RUNTIME_APP16042024 = "axis4_lit_benchmark_runtime_app16042024"
REASON_LIT_SUBGROUP_CONFUSION_S25123762 = "axis4_lit_subgroup_confusion_s25123762"

LITERATURE_CONTROL_REASON_MAP: Mapping[ComparabilityControlId, str] = MappingProxyType(
    {
        ComparabilityControlId.GRANULARITY_HOLDOUT_7718: REASON_LIT_GRANULARITY_HOLDOUT_7718,
        ComparabilityControlId.DOMAIN_BARRIER_SPLIT_7733_7734: (
            REASON_LIT_DOMAIN_BARRIER_SPLIT_7733_7734
        ),
        ComparabilityControlId.ALARM_RELIABILITY_7729: REASON_LIT_ALARM_RELIABILITY_7729,
        ComparabilityControlId.SYNC_SUBSET_GROUND_TRUTH_7444: (
            REASON_LIT_SYNC_SUBSET_GROUND_TRUTH_7444
        ),
        ComparabilityControlId.BENCHMARK_RUNTIME_APP16042024: (
            REASON_LIT_BENCHMARK_RUNTIME_APP16042024
        ),
        ComparabilityControlId.SUBGROUP_CONFUSION_S25123762: (
            REASON_LIT_SUBGROUP_CONFUSION_S25123762
        ),
    }
)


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

GRANULAR_TO_CANONICAL_CONTROL_MAP: Mapping[ComparabilityControlId, RunComparabilityControlId] = (
    MappingProxyType(
        {
            ComparabilityControlId.GRANULARITY_HOLDOUT_7718: (
                RunComparabilityControlId.C4_METRIC_PROTOCOL_PARITY
            ),
            ComparabilityControlId.DOMAIN_BARRIER_SPLIT_7733_7734: (
                RunComparabilityControlId.C5_STATISTICAL_POWER_MULTISEED
            ),
            ComparabilityControlId.ALARM_RELIABILITY_7729: (
                RunComparabilityControlId.C4_METRIC_PROTOCOL_PARITY
            ),
            ComparabilityControlId.SYNC_SUBSET_GROUND_TRUTH_7444: (
                RunComparabilityControlId.C2_SYNC_REGIME_PARITY
            ),
            ComparabilityControlId.BENCHMARK_RUNTIME_APP16042024: (
                RunComparabilityControlId.C1_WALL_CLOCK_VS_FLOPS
            ),
            ComparabilityControlId.SUBGROUP_CONFUSION_S25123762: (
                RunComparabilityControlId.C6_DEMOGRAPHIC_MINORITY_STRATIFICATION
            ),
        }
    )
)


def _build_granular_comparability_receipt(
    *,
    control_id: ComparabilityControlId,
    evaluation_id: str,
    summary: str,
) -> MetricComparabilityReceipt:
    """Emite o recibo canônico único `MetricComparabilityReceipt` (JCS) a partir de um adaptador granular."""
    primary_ctrl = GRANULAR_TO_CANONICAL_CONTROL_MAP[control_id]
    baseline_id = f"{evaluation_id}:baseline"
    candidate_id = f"{evaluation_id}:candidate"
    findings = tuple(
        ControlAuditFinding(
            control_id=ctrl,
            passed=True,
            reason_codes=(),
            detail=(
                f"[{control_id.value}] {summary}"
                if ctrl is primary_ctrl
                else (
                    f"Escopo isolado do adaptador {control_id.value} ({evaluation_id}): "
                    f"controle {ctrl.value} sem violação neste adaptador."
                )
            ),
        )
        for ctrl in CANONICAL_AXIS4_CONTROLS
    )
    canonical_body = {
        "baseline_run_id": baseline_id,
        "candidate_run_id": candidate_id,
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
        "passed": True,
        "reasons": [],
        "schema_version": METRIC_COMPARABILITY_RECEIPT_SCHEMA_VERSION,
    }
    receipt_digest = sha256_jcs_digest(canonical_body)
    return MetricComparabilityReceipt(
        baseline_run_id=baseline_id,
        candidate_run_id=candidate_id,
        passed=True,
        controls_evaluated=CANONICAL_AXIS4_CONTROLS,
        findings=findings,
        reasons=(),
        receipt_digest=receipt_digest,
    ).verify_fail_closed()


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
class LiteratureControlsBundle:
    """Pacote imutável opcional dos 6 controles da literatura (Bloco A) acoplados ao payload do Bloco B."""

    granularity: GranularityHoldoutSpec | None = None
    domain_split: DomainBarrierSplitSpec | None = None
    alarm_reliability: AlarmReliabilitySpec | None = None
    sync_ground_truth: SyncSubsetGroundTruthSpec | None = None
    benchmark_runtime: BenchmarkRuntimeSpec | None = None
    subgroup_confusion: SubgroupConfusionSpec | None = None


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
    literature_controls_evaluated: tuple[ComparabilityControlId, ...] = ()
    literature_receipts: tuple[MetricComparabilityReceipt, ...] = ()
    literature_rejection_reasons: tuple[str, ...] = ()

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida consistência estrutural fail-closed e serializa o corpo canônico do recibo."""
        if self.schema_version != METRIC_COMPARABILITY_RECEIPT_SCHEMA_VERSION:
            raise MetricComparabilityError(
                "schema_version incompatível em MetricComparabilityReceipt: "
                f"{self.schema_version!r}.",
                reason="invalid_comparability_receipt_schema_version",
            )
        baseline_id = _require_non_empty_str(
            self.baseline_run_id, "baseline_run_id", error_cls=MetricComparabilityError
        )
        candidate_id = _require_non_empty_str(
            self.candidate_run_id, "candidate_run_id", error_cls=MetricComparabilityError
        )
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
                _require_non_empty_str(
                    code,
                    f"{finding.control_id.value}.reason_code",
                    error_cls=MetricComparabilityError,
                )
                for code in finding.reason_codes
            )
            clean_detail = _require_non_empty_str(
                finding.detail,
                f"{finding.control_id.value}.detail",
                error_cls=MetricComparabilityError,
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
        clean_reasons = tuple(
            _require_non_empty_str(r, "reason", error_cls=MetricComparabilityError)
            for r in self.reasons
        )
        lit_controls = tuple(self.literature_controls_evaluated)
        seen_lit_controls: set[ComparabilityControlId] = set()
        for lit_ctrl in lit_controls:
            if not isinstance(lit_ctrl, ComparabilityControlId):
                raise MetricComparabilityError(
                    f"literature_controls_evaluated contém controle inválido: {lit_ctrl!r}.",
                    reason="invalid_literature_control_id",
                )
            if lit_ctrl in seen_lit_controls:
                raise MetricComparabilityError(
                    f"Controle da literatura duplicado no recibo: {lit_ctrl.value}.",
                    reason="duplicate_literature_control_id",
                )
            seen_lit_controls.add(lit_ctrl)

        lit_receipts_canonical: list[dict[str, Any]] = []
        seen_lit_receipt_digests: set[str] = set()
        for lit_rcpt in self.literature_receipts:
            if not isinstance(lit_rcpt, MetricComparabilityReceipt):
                raise MetricComparabilityError(
                    "Item em 'literature_receipts' deve ser MetricComparabilityReceipt.",
                    reason="invalid_literature_receipt",
                )
            if (
                lit_rcpt.literature_controls_evaluated
                or lit_rcpt.literature_receipts
                or lit_rcpt.literature_rejection_reasons
            ):
                raise MetricComparabilityError(
                    "Recibo granular da literatura não pode aninhar literature_controls.",
                    reason="nested_literature_receipt_forbidden",
                )
            lit_rcpt.verify_fail_closed()
            if not lit_rcpt.passed:
                raise MetricComparabilityError(
                    f"Recibo da literatura {lit_rcpt.baseline_run_id} com passed=False proibido.",
                    reason="invalid_literature_receipt_passed",
                )
            lit_digest = lit_rcpt.receipt_digest.strip().lower()
            if lit_digest in seen_lit_receipt_digests:
                raise MetricComparabilityError(
                    f"Recibo da literatura duplicado para digest {lit_digest}.",
                    reason="duplicate_literature_receipt",
                )
            seen_lit_receipt_digests.add(lit_digest)
            lit_receipts_canonical.append(
                {
                    "baseline_run_id": lit_rcpt.baseline_run_id.strip(),
                    "candidate_run_id": lit_rcpt.candidate_run_id.strip(),
                    "passed": True,
                    "receipt_digest": lit_digest,
                    "schema_version": lit_rcpt.schema_version,
                }
            )

        clean_lit_rejections = tuple(
            _require_non_empty_str(
                code, "literature_rejection_reason", error_cls=MetricComparabilityError
            )
            for code in self.literature_rejection_reasons
        )
        if not lit_controls and (lit_receipts_canonical or clean_lit_rejections):
            raise MetricComparabilityError(
                "Inconsistência fail-closed: resultados de literature_controls presentes sem "
                "literature_controls_evaluated.",
                reason="inconsistent_literature_controls_receipt",
            )
        if lit_controls and (
            len(lit_receipts_canonical) + len(clean_lit_rejections) != len(lit_controls)
        ):
            raise MetricComparabilityError(
                "Inconsistência fail-closed: soma de literature_receipts e "
                "literature_rejection_reasons diverge de literature_controls_evaluated.",
                reason="inconsistent_literature_controls_count",
            )

        all_controls_passed = all(f.passed for f in self.findings)
        all_literature_passed = len(clean_lit_rejections) == 0
        if self.passed:
            if not all_controls_passed or not all_literature_passed or clean_reasons:
                raise MetricComparabilityError(
                    "Inconsistência fail-closed: recibo aprovado exige todos os controles "
                    "aprovados e reasons vazio.",
                    reason="inconsistent_passing_comparability_receipt",
                )
        else:
            if (all_controls_passed and all_literature_passed) or not clean_reasons:
                raise MetricComparabilityError(
                    "Inconsistência fail-closed: recibo reprovado exige ao menos um controle "
                    "falho e reasons não vazio.",
                    reason="inconsistent_failing_comparability_receipt",
                )
            for code in failed_control_reasons:
                if code not in clean_reasons:
                    raise MetricComparabilityError(
                        f"Inconsistência fail-closed: motivo {code!r} ausente em receipt.reasons.",
                        reason="missing_finding_reason_in_receipt",
                    )
            for code in clean_lit_rejections:
                if code not in clean_reasons:
                    raise MetricComparabilityError(
                        f"Inconsistência fail-closed: motivo de literatura {code!r} ausente em "
                        "receipt.reasons.",
                        reason="missing_literature_reason_in_receipt",
                    )

        findings_canonical.sort(key=lambda item: item["control_id"])
        canonical_dict: dict[str, Any] = {
            "baseline_run_id": baseline_id,
            "candidate_run_id": candidate_id,
            "controls_evaluated": [ctrl.value for ctrl in CANONICAL_AXIS4_CONTROLS],
            "findings": findings_canonical,
            "passed": self.passed,
            "reasons": list(clean_reasons),
            "schema_version": self.schema_version,
        }
        if lit_controls:
            lit_receipts_canonical.sort(
                key=lambda item: (item["receipt_digest"], item["baseline_run_id"])
            )
            canonical_dict["literature_controls_evaluated"] = sorted(
                ctrl.value for ctrl in lit_controls
            )
            canonical_dict["literature_receipts"] = lit_receipts_canonical
            canonical_dict["literature_rejection_reasons"] = list(clean_lit_rejections)
        return canonical_dict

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
        literature_controls: LiteratureControlsBundle | None = None,
        literature_auditor: MetricComparabilityAuditorProtocol | None = None,
    ) -> MetricComparabilityReceipt: ...

    def enforce(
        self,
        baseline: RunComparabilityProfile,
        candidate: RunComparabilityProfile,
        *,
        policy: ComparabilityPolicy | None = None,
        aligned_on_target_quality: bool = False,
        precision_change_disclosed: bool = False,
        literature_controls: LiteratureControlsBundle | None = None,
        literature_auditor: MetricComparabilityAuditorProtocol | None = None,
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
        "literature_controls",
    }
)
_ALLOWED_LITERATURE_CONTROLS_KEYS: frozenset[str] = frozenset(
    {
        "granularity",
        "domain_split",
        "alarm_reliability",
        "sync_ground_truth",
        "benchmark_runtime",
        "subgroup_confusion",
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
    _require_finite_number(
        policy.max_wall_clock_regression_pct,
        "policy.max_wall_clock_regression_pct",
        min_value=0.0,
        error_cls=MetricComparabilityError,
    )
    _require_strict_bool(
        policy.allow_disclosed_precision_change,
        "policy.allow_disclosed_precision_change",
        error_cls=MetricComparabilityError,
    )
    _require_strict_bool(
        policy.allow_aligned_async_if_target_matched,
        "policy.allow_aligned_async_if_target_matched",
        error_cls=MetricComparabilityError,
    )
    _require_strict_int(
        policy.max_allowed_staleness_steps,
        "policy.max_allowed_staleness_steps",
        min_value=0,
        error_cls=MetricComparabilityError,
    )
    _require_finite_number(
        policy.max_threshold_delta,
        "policy.max_threshold_delta",
        min_value=0.0,
        error_cls=MetricComparabilityError,
    )
    _require_strict_int(
        policy.min_matched_seeds,
        "policy.min_matched_seeds",
        min_value=1,
        error_cls=MetricComparabilityError,
    )
    _require_strict_int(
        policy.min_eval_samples,
        "policy.min_eval_samples",
        min_value=1,
        error_cls=MetricComparabilityError,
    )
    _require_strict_bool(
        policy.require_demographic_stratification,
        "policy.require_demographic_stratification",
        error_cls=MetricComparabilityError,
    )
    _require_strict_int(
        policy.min_stratum_support,
        "policy.min_stratum_support",
        min_value=1,
        error_cls=MetricComparabilityError,
    )
    _require_finite_number(
        policy.max_minority_regression,
        "policy.max_minority_regression",
        min_value=0.0,
        error_cls=MetricComparabilityError,
    )
    if policy.min_worst_group_score is not None:
        _require_finite_number(
            policy.min_worst_group_score,
            "policy.min_worst_group_score",
            error_cls=MetricComparabilityError,
        )
    if policy.max_subgroup_disparity_gap is not None:
        _require_finite_number(
            policy.max_subgroup_disparity_gap,
            "policy.max_subgroup_disparity_gap",
            min_value=0.0,
            error_cls=MetricComparabilityError,
        )
    return policy


def _validate_run_profile(profile: RunComparabilityProfile, *, label: str) -> None:
    if not isinstance(profile, RunComparabilityProfile):
        raise MetricComparabilityError(
            f"{label} deve ser instância válida de RunComparabilityProfile.",
            reason=f"invalid_{label}_profile",
        )
    _require_non_empty_str(profile.run_id, f"{label}.run_id", error_cls=MetricComparabilityError)

    compute = profile.compute
    if not isinstance(compute, ComputeTelemetryProfile):
        raise MetricComparabilityError(
            f"{label}.compute deve ser instância de ComputeTelemetryProfile.",
            reason=f"invalid_{label}_compute",
        )
    if compute.theoretical_flops is not None:
        _require_finite_number(
            compute.theoretical_flops,
            f"{label}.compute.theoretical_flops",
            strictly_positive=True,
            error_cls=MetricComparabilityError,
        )
    if compute.wall_clock_seconds is not None:
        _require_finite_number(
            compute.wall_clock_seconds,
            f"{label}.compute.wall_clock_seconds",
            strictly_positive=True,
            error_cls=MetricComparabilityError,
        )
    _require_non_empty_str(
        compute.hardware_profile,
        f"{label}.compute.hardware_profile",
        error_cls=MetricComparabilityError,
    )
    _require_non_empty_str(
        compute.precision_dtype,
        f"{label}.compute.precision_dtype",
        error_cls=MetricComparabilityError,
    )
    _require_strict_int(
        compute.batch_size,
        f"{label}.compute.batch_size",
        min_value=1,
        error_cls=MetricComparabilityError,
    )
    if compute.sequence_length is not None:
        _require_strict_int(
            compute.sequence_length,
            f"{label}.compute.sequence_length",
            min_value=1,
            error_cls=MetricComparabilityError,
        )
    if not isinstance(compute.sync_regime, SyncRegime):
        raise MetricComparabilityError(
            f"{label}.compute.sync_regime inválido: {compute.sync_regime!r}.",
            reason=f"invalid_{label}_sync_regime",
        )
    _require_strict_bool(
        compute.sync_barrier_dropped,
        f"{label}.compute.sync_barrier_dropped",
        error_cls=MetricComparabilityError,
    )
    _require_strict_int(
        compute.sync_interval_steps,
        f"{label}.compute.sync_interval_steps",
        min_value=1,
        error_cls=MetricComparabilityError,
    )
    if compute.effective_batch_size is not None:
        _require_strict_int(
            compute.effective_batch_size,
            f"{label}.compute.effective_batch_size",
            min_value=1,
            error_cls=MetricComparabilityError,
        )
    _require_strict_int(
        compute.max_staleness_steps,
        f"{label}.compute.max_staleness_steps",
        min_value=0,
        error_cls=MetricComparabilityError,
    )

    proto = profile.protocol
    if not isinstance(proto, EvaluationProtocolProfile):
        raise MetricComparabilityError(
            f"{label}.protocol deve ser instância de EvaluationProtocolProfile.",
            reason=f"invalid_{label}_protocol",
        )
    _require_non_empty_str(
        proto.metric_name, f"{label}.protocol.metric_name", error_cls=MetricComparabilityError
    )
    if not isinstance(proto.aggregation_mode, MetricAggregationMode):
        raise MetricComparabilityError(
            f"{label}.protocol.aggregation_mode inválido: {proto.aggregation_mode!r}.",
            reason=f"invalid_{label}_aggregation_mode",
        )
    _require_non_empty_str(
        proto.dataset_split, f"{label}.protocol.dataset_split", error_cls=MetricComparabilityError
    )
    _require_non_zero_sha256(proto.dataset_digest_sha256, f"{label}.protocol.dataset_digest_sha256")
    _require_non_zero_sha256(proto.harness_digest_sha256, f"{label}.protocol.harness_digest_sha256")
    if proto.decision_threshold is not None:
        _require_finite_number(
            proto.decision_threshold,
            f"{label}.protocol.decision_threshold",
            error_cls=MetricComparabilityError,
        )
    if isinstance(proto.seeds, (str, bytes)) or not isinstance(proto.seeds, Sequence):
        raise MetricComparabilityError(
            f"{label}.protocol.seeds deve ser sequência de inteiros.",
            reason=f"invalid_{label}_seeds",
        )
    for idx, seed in enumerate(proto.seeds):
        _require_strict_int(
            seed, f"{label}.protocol.seeds[{idx}]", error_cls=MetricComparabilityError
        )
    _require_strict_int(
        proto.eval_sample_count,
        f"{label}.protocol.eval_sample_count",
        min_value=0,
        error_cls=MetricComparabilityError,
    )
    _require_finite_number(
        proto.point_estimate,
        f"{label}.protocol.point_estimate",
        error_cls=MetricComparabilityError,
    )
    if proto.ci_lower is not None:
        _require_finite_number(
            proto.ci_lower, f"{label}.protocol.ci_lower", error_cls=MetricComparabilityError
        )
    if proto.ci_upper is not None:
        _require_finite_number(
            proto.ci_upper, f"{label}.protocol.ci_upper", error_cls=MetricComparabilityError
        )
    _require_strict_bool(
        proto.higher_is_better,
        f"{label}.protocol.higher_is_better",
        error_cls=MetricComparabilityError,
    )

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
        sid = _require_non_empty_str(
            stratum.stratum_id,
            f"{label}.subgroup_strata[{idx}].stratum_id",
            error_cls=MetricComparabilityError,
        )
        if sid in seen_strata:
            raise MetricComparabilityError(
                f"Estrato duplicado '{sid}' em {label}.subgroup_strata.",
                reason=f"duplicate_{label}_stratum",
            )
        seen_strata.add(sid)
        _require_finite_number(
            stratum.score,
            f"{label}.subgroup_strata[{idx}].score",
            error_cls=MetricComparabilityError,
        )
        _require_strict_int(
            stratum.support,
            f"{label}.subgroup_strata[{idx}].support",
            min_value=0,
            error_cls=MetricComparabilityError,
        )
        _require_strict_bool(
            stratum.is_minority_or_protected,
            f"{label}.subgroup_strata[{idx}].is_minority_or_protected",
            error_cls=MetricComparabilityError,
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


def _parse_compute_profile(raw: Any, *, label: str) -> ComputeTelemetryProfile:
    _reject_extra_keys(
        raw, _ALLOWED_COMPUTE_KEYS, f"{label}_compute", error_cls=MetricComparabilityError
    )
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
    _reject_extra_keys(
        raw, _ALLOWED_PROTOCOL_KEYS, f"{label}_protocol", error_cls=MetricComparabilityError
    )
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
    _reject_extra_keys(
        raw, _ALLOWED_RUN_KEYS, f"{label}_profile", error_cls=MetricComparabilityError
    )
    raw_strata = raw.get("subgroup_strata", ())
    if isinstance(raw_strata, (str, bytes)) or not isinstance(raw_strata, Sequence):
        raise MetricComparabilityError(
            f"Campo '{label}.subgroup_strata' deve ser lista de objetos.",
            reason=f"invalid_{label}_subgroup_strata",
        )
    strata: list[SubgroupStratumMetric] = []
    for item in raw_strata:
        _reject_extra_keys(
            item, _ALLOWED_STRATUM_KEYS, f"{label}_stratum", error_cls=MetricComparabilityError
        )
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
    _reject_extra_keys(
        raw, _ALLOWED_POLICY_KEYS, "comparability_policy", error_cls=MetricComparabilityError
    )
    return ComparabilityPolicy(**dict(raw))


def _parse_literature_controls(raw: Any) -> LiteratureControlsBundle | None:
    if raw is None:
        return None
    data = _reject_extra_keys(
        raw,
        _ALLOWED_LITERATURE_CONTROLS_KEYS,
        "literature_controls",
        error_cls=MetricComparabilityError,
    )
    if not data:
        raise MetricComparabilityError(
            "FAIL_CLOSED: seção 'literature_controls' não pode ser objeto vazio.",
            reason="empty_literature_controls",
        )
    parsers: tuple[tuple[str, Any], ...] = (
        ("granularity", parse_granularity_holdout_spec),
        ("domain_split", parse_domain_barrier_split_spec),
        ("alarm_reliability", parse_alarm_reliability_spec),
        ("sync_ground_truth", parse_sync_subset_ground_truth_spec),
        ("benchmark_runtime", parse_benchmark_runtime_spec),
        ("subgroup_confusion", parse_subgroup_confusion_spec),
    )
    parsed: dict[str, Any] = {}
    for key, parser_fn in parsers:
        if key in data:
            try:
                parsed[key] = parser_fn(data[key])
            except BenchmarkComparabilityError as exc:
                raise MetricComparabilityError(
                    f"Schema inválido em literature_controls.{key}: {exc}",
                    reason=f"invalid_literature_controls_{key}",
                ) from exc
    return LiteratureControlsBundle(**parsed)


def _evaluate_literature_controls(
    bundle: LiteratureControlsBundle,
    auditor: MetricComparabilityAuditorProtocol | None = None,
) -> tuple[
    tuple[ComparabilityControlId, ...],
    tuple[MetricComparabilityReceipt, ...],
    tuple[str, ...],
]:
    if not isinstance(bundle, LiteratureControlsBundle):
        raise MetricComparabilityError(
            "literature_controls deve ser instância válida de LiteratureControlsBundle.",
            reason="invalid_literature_controls",
        )
    resolved_auditor: MetricComparabilityAuditorProtocol = (
        MetricComparabilityAuditor() if auditor is None else auditor
    )
    if not isinstance(resolved_auditor, MetricComparabilityAuditorProtocol):
        raise MetricComparabilityError(
            "literature_auditor fornecido não satisfaz MetricComparabilityAuditorProtocol.",
            reason="invalid_literature_auditor",
        )
    active_checks: list[tuple[ComparabilityControlId, Any, Any]] = []
    if bundle.granularity is not None:
        active_checks.append(
            (
                ComparabilityControlId.GRANULARITY_HOLDOUT_7718,
                bundle.granularity,
                resolved_auditor.audit_granularity_holdout,
            )
        )
    if bundle.domain_split is not None:
        active_checks.append(
            (
                ComparabilityControlId.DOMAIN_BARRIER_SPLIT_7733_7734,
                bundle.domain_split,
                resolved_auditor.audit_domain_barrier_split,
            )
        )
    if bundle.alarm_reliability is not None:
        active_checks.append(
            (
                ComparabilityControlId.ALARM_RELIABILITY_7729,
                bundle.alarm_reliability,
                resolved_auditor.audit_alarm_reliability,
            )
        )
    if bundle.sync_ground_truth is not None:
        active_checks.append(
            (
                ComparabilityControlId.SYNC_SUBSET_GROUND_TRUTH_7444,
                bundle.sync_ground_truth,
                resolved_auditor.audit_sync_subset_ground_truth,
            )
        )
    if bundle.benchmark_runtime is not None:
        active_checks.append(
            (
                ComparabilityControlId.BENCHMARK_RUNTIME_APP16042024,
                bundle.benchmark_runtime,
                resolved_auditor.audit_benchmark_runtime,
            )
        )
    if bundle.subgroup_confusion is not None:
        active_checks.append(
            (
                ComparabilityControlId.SUBGROUP_CONFUSION_S25123762,
                bundle.subgroup_confusion,
                resolved_auditor.audit_subgroup_confusion,
            )
        )
    if not active_checks:
        raise MetricComparabilityError(
            "FAIL_CLOSED: LiteratureControlsBundle deve especificar ao menos um controle.",
            reason="empty_literature_controls",
        )

    controls_evaluated: list[ComparabilityControlId] = []
    receipts: list[MetricComparabilityReceipt] = []
    rejection_reasons: list[str] = []
    for control_id, spec, audit_fn in active_checks:
        controls_evaluated.append(control_id)
        try:
            receipt = audit_fn(spec)
        except MetricInflationError as exc:
            rejection_reasons.append(exc.reason or LITERATURE_CONTROL_REASON_MAP[control_id])
        except BenchmarkComparabilityError as exc:
            if exc.control_id is not None or exc.reason is not None:
                rejection_reasons.append(exc.reason or LITERATURE_CONTROL_REASON_MAP[control_id])
            else:
                raise MetricComparabilityError(
                    f"Schema inválido em {control_id.value}: {exc}",
                    reason=f"invalid_{control_id.value.lower()}",
                    control_id=control_id.value,
                ) from exc
        else:
            receipts.append(receipt)
    return tuple(controls_evaluated), tuple(receipts), tuple(rejection_reasons)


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
        literature_controls: LiteratureControlsBundle | None = None,
        literature_auditor: MetricComparabilityAuditorProtocol | None = None,
    ) -> MetricComparabilityReceipt:
        """Executa os 6 controles do Eixo 4 e retorna `MetricComparabilityReceipt` assinado por digest JCS."""
        eff_policy = _validate_policy(policy if policy is not None else ComparabilityPolicy())
        _require_strict_bool(
            aligned_on_target_quality,
            "aligned_on_target_quality",
            error_cls=MetricComparabilityError,
        )
        _require_strict_bool(
            precision_change_disclosed,
            "precision_change_disclosed",
            error_cls=MetricComparabilityError,
        )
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

        lit_controls_evaluated: tuple[ComparabilityControlId, ...] = ()
        lit_receipts: tuple[MetricComparabilityReceipt, ...] = ()
        lit_rejection_reasons: tuple[str, ...] = ()
        if literature_controls is not None:
            (
                lit_controls_evaluated,
                lit_receipts,
                lit_rejection_reasons,
            ) = _evaluate_literature_controls(literature_controls, literature_auditor)
            for code in lit_rejection_reasons:
                if code not in reasons_list:
                    reasons_list.append(code)

        passed = all(finding.passed for finding in findings) and len(lit_rejection_reasons) == 0

        draft_receipt = MetricComparabilityReceipt(
            baseline_run_id=baseline.run_id.strip(),
            candidate_run_id=candidate.run_id.strip(),
            passed=passed,
            controls_evaluated=CANONICAL_AXIS4_CONTROLS,
            findings=findings,
            reasons=tuple(reasons_list),
            receipt_digest="0" * 64,
            literature_controls_evaluated=lit_controls_evaluated,
            literature_receipts=lit_receipts,
            literature_rejection_reasons=lit_rejection_reasons,
        )
        receipt_digest = draft_receipt.compute_receipt_digest()
        return MetricComparabilityReceipt(
            baseline_run_id=draft_receipt.baseline_run_id,
            candidate_run_id=draft_receipt.candidate_run_id,
            passed=draft_receipt.passed,
            controls_evaluated=draft_receipt.controls_evaluated,
            findings=draft_receipt.findings,
            reasons=draft_receipt.reasons,
            receipt_digest=receipt_digest,
            literature_controls_evaluated=draft_receipt.literature_controls_evaluated,
            literature_receipts=draft_receipt.literature_receipts,
            literature_rejection_reasons=draft_receipt.literature_rejection_reasons,
        ).verify_fail_closed()

    def enforce(
        self,
        baseline: RunComparabilityProfile,
        candidate: RunComparabilityProfile,
        *,
        policy: ComparabilityPolicy | None = None,
        aligned_on_target_quality: bool = False,
        precision_change_disclosed: bool = False,
        literature_controls: LiteratureControlsBundle | None = None,
        literature_auditor: MetricComparabilityAuditorProtocol | None = None,
    ) -> MetricComparabilityReceipt:
        """Executa os 6 controles do Eixo 4 e lança `MetricIncomparabilityOverclaimError` se reprovado."""
        receipt = self.audit(
            baseline,
            candidate,
            policy=policy,
            aligned_on_target_quality=aligned_on_target_quality,
            precision_change_disclosed=precision_change_disclosed,
            literature_controls=literature_controls,
            literature_auditor=literature_auditor,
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
        _reject_extra_keys(
            payload,
            _ALLOWED_PAYLOAD_KEYS,
            "comparability_payload",
            error_cls=MetricComparabilityError,
        )
        baseline = _parse_run_profile(payload.get("baseline"), label="baseline")
        candidate = _parse_run_profile(payload.get("candidate"), label="candidate")
        policy = _parse_policy(payload.get("policy"))
        aligned = _require_strict_bool(
            payload.get("aligned_on_target_quality", False),
            "aligned_on_target_quality",
            error_cls=MetricComparabilityError,
        )
        precision_disclosed = _require_strict_bool(
            payload.get("precision_change_disclosed", False),
            "precision_change_disclosed",
            error_cls=MetricComparabilityError,
        )
        literature_controls = _parse_literature_controls(payload.get("literature_controls"))
        return self.audit(
            baseline,
            candidate,
            policy=policy,
            aligned_on_target_quality=aligned,
            precision_change_disclosed=precision_disclosed,
            literature_controls=literature_controls,
        )


_DEFAULT_AUDITOR = DefaultMetricComparabilityAuditor()


def audit_metric_comparability(
    baseline: RunComparabilityProfile,
    candidate: RunComparabilityProfile,
    *,
    policy: ComparabilityPolicy | None = None,
    aligned_on_target_quality: bool = False,
    precision_change_disclosed: bool = False,
    literature_controls: LiteratureControlsBundle | None = None,
    literature_auditor: MetricComparabilityAuditorProtocol | None = None,
) -> MetricComparabilityReceipt:
    """Função de conveniência fail-closed para auditar os 6 controles do Eixo 4."""
    return _DEFAULT_AUDITOR.audit(
        baseline,
        candidate,
        policy=policy,
        aligned_on_target_quality=aligned_on_target_quality,
        precision_change_disclosed=precision_change_disclosed,
        literature_controls=literature_controls,
        literature_auditor=literature_auditor,
    )


def enforce_metric_comparability(
    baseline: RunComparabilityProfile,
    candidate: RunComparabilityProfile,
    *,
    policy: ComparabilityPolicy | None = None,
    aligned_on_target_quality: bool = False,
    precision_change_disclosed: bool = False,
    literature_controls: LiteratureControlsBundle | None = None,
    literature_auditor: MetricComparabilityAuditorProtocol | None = None,
) -> MetricComparabilityReceipt:
    """Função de conveniência que lança `MetricIncomparabilityOverclaimError` em violação do Eixo 4."""
    return _DEFAULT_AUDITOR.enforce(
        baseline,
        candidate,
        policy=policy,
        aligned_on_target_quality=aligned_on_target_quality,
        precision_change_disclosed=precision_change_disclosed,
        literature_controls=literature_controls,
        literature_auditor=literature_auditor,
    )


def audit_metric_comparability_payload(payload: Mapping[str, Any]) -> MetricComparabilityReceipt:
    """Audita payload JSON estrito (dicionário) nos 6 controles do Eixo 4 e retorna o recibo."""
    return _DEFAULT_AUDITOR.audit_payload(payload)


__all__ = [
    "AXIS_4_REFERENCE",
    "METRIC_COMPARABILITY_CONTRACT_VERSION",
    "REQUIRED_CONFUSION_MATRIX_KEYS",
    "AlarmReliabilitySpec",
    "BenchmarkComparabilityError",
    "BenchmarkRuntimeSpec",
    "ComparabilityControlId",
    "ComputeReportingMode",
    "DomainBarrierSplitSpec",
    "DomainGeneralizationClaim",
    "EvaluationGranularity",
    "GRANULAR_TO_CANONICAL_CONTROL_MAP",
    "GranularityHoldoutSpec",
    "GroundTruthReferenceType",
    "MetricComparabilityAuditor",
    "MetricComparabilityAuditorProtocol",
    "MetricInflationError",
    "SubgroupConfusionSpec",
    "SyncSubsetGroundTruthSpec",
    "audit_alarm_reliability",
    "audit_benchmark_runtime",
    "audit_domain_barrier_split",
    "audit_granularity_holdout",
    "audit_metric_comparability_suite",
    "audit_subgroup_confusion",
    "audit_sync_subset_ground_truth",
    "parse_alarm_reliability_spec",
    "parse_benchmark_runtime_spec",
    "parse_domain_barrier_split_spec",
    "parse_granularity_holdout_spec",
    "parse_subgroup_confusion_spec",
    "parse_sync_subset_ground_truth_spec",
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
    "LITERATURE_CONTROL_REASON_MAP",
    "REASON_LIT_ALARM_RELIABILITY_7729",
    "REASON_LIT_BENCHMARK_RUNTIME_APP16042024",
    "REASON_LIT_DOMAIN_BARRIER_SPLIT_7733_7734",
    "REASON_LIT_GRANULARITY_HOLDOUT_7718",
    "REASON_LIT_SUBGROUP_CONFUSION_S25123762",
    "REASON_LIT_SYNC_SUBSET_GROUND_TRUTH_7444",
    "RUN_COMPARABILITY_CONTRACT_VERSION",
    "ComparabilityPolicy",
    "ComputeTelemetryProfile",
    "ControlAuditFinding",
    "DefaultMetricComparabilityAuditor",
    "EvaluationProtocolProfile",
    "LiteratureControlsBundle",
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
