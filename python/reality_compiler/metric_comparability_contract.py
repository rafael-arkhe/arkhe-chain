"""Contrato executável fail-closed do Eixo 4 (Protocolo Anti-Inflação de Métrica & Comparabilidade Justa).

Cobre os 6 controles obrigatórios em stdlib-only (Python 3.12+, zero ``assert`` em produção):
1. Granularidade & holdout temporal (``7718``): bloqueia comparação/promoção entre ``tiles`` e
   ``whole_frames`` sem paridade espacial e exige ``same_location_temporal_holdout=True``.
2. Domínio composto vs. zero-shot & splits purgados (``7733``, ``7734``): bloqueia alegação
   ``zero_shot`` sob barreiras compostas de domínio e exige ``purged_block_split=True`` e
   ``identifier_leakage_checked=True``.
3. Alarme por confiabilidade vs. F1 (``7729``): bloqueia promoção por F1 sem
   ``false_alarms_per_hour`` e rejeita remoção de gating que infla falsos alarmes.
4. Descarte de sincronização & verdade terrestre independente (``7444`` §5.3.1/§5.2): bloqueia
   ranking direto quando ``evaluated_subset_hash`` ou ``sync_drop_rate`` diferem entre
   configurações e distingue ``SHARED_MAP_ODOMETRY_AGREEMENT`` de ``INDEPENDENT_GROUND_TRUTH``.
5. Comparabilidade de benchmarks & latência real (``app16042024``): bloqueia ranking entre
   tabelas de artigos sem paridade de ``epochs``/``augmentations``/``distillation``/``hardware_profile``
   e rejeita ``flops_only``, exigindo ``wall_clock_latency_ms``, ``throughput_items_per_sec``
   e ``peak_memory_mb``.
6. Estratificação demográfica & classes minoritárias (``s25123762``): exige ``subgroup_metrics``
   não vazio e ``minority_class_confusion_matrix`` auditável.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, TypeVar, runtime_checkable

from reality_compiler.ir_contracts import (
    EpistemicLaunderingError,
    RealityCompilerError,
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


class BenchmarkComparabilityError(RealityCompilerError):
    """Lançada quando há violação de comparabilidade direta entre configurações/tabelas ou de schema estrito."""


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


@dataclass(frozen=True)
class ComparabilityAuditReceipt:
    """Recibo imutável e auditável emitido após aprovação fail-closed de um controle do Eixo 4."""

    control_id: ComparabilityControlId
    evaluation_id: str
    allowed: bool
    summary: str
    ground_truth_reference_type: GroundTruthReferenceType | None = None
    contract_version: str = METRIC_COMPARABILITY_CONTRACT_VERSION
    reference_standard: str = AXIS_4_REFERENCE


# ---------------------------------------------------------------------------
# Protocolo fechado da interface do auditor (Commit 1)
# ---------------------------------------------------------------------------


@runtime_checkable
class MetricComparabilityAuditorProtocol(Protocol):
    """Protocolo fechado para auditores fail-closed dos 6 controles do Eixo 4."""

    def audit_granularity_holdout(
        self, spec: GranularityHoldoutSpec
    ) -> ComparabilityAuditReceipt: ...

    def audit_domain_barrier_split(
        self, spec: DomainBarrierSplitSpec
    ) -> ComparabilityAuditReceipt: ...

    def audit_alarm_reliability(self, spec: AlarmReliabilitySpec) -> ComparabilityAuditReceipt: ...

    def audit_sync_subset_ground_truth(
        self, spec: SyncSubsetGroundTruthSpec
    ) -> ComparabilityAuditReceipt: ...

    def audit_benchmark_runtime(self, spec: BenchmarkRuntimeSpec) -> ComparabilityAuditReceipt: ...

    def audit_subgroup_confusion(
        self, spec: SubgroupConfusionSpec
    ) -> ComparabilityAuditReceipt: ...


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


def _reject_extra_keys(
    payload: Any,
    allowed_keys: frozenset[str],
    context: str,
) -> Mapping[str, Any]:
    if not isinstance(payload, Mapping):
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: {context} deve ser um mapeamento (Mapping); "
            f"recebido {type(payload).__name__}."
        )
    non_str_keys = [key for key in payload if not isinstance(key, str)]
    if non_str_keys:
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: {context} contém chaves não-string: {non_str_keys!r}."
        )
    extra_keys = sorted(set(payload.keys()) - allowed_keys)
    if extra_keys:
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: {context} rejeita chaves extras não declaradas: {extra_keys}."
        )
    return payload


def _require_mapping_field(payload: Mapping[str, Any], key: str, context: str) -> Any:
    if key not in payload:
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: campo obrigatório {key!r} ausente em {context}."
        )
    return payload[key]


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: campo {field_name!r} deve ser string não vazia; recebido {value!r}."
        )
    return value.strip()


def _require_strict_bool(value: Any, field_name: str) -> bool:
    if type(value) is not bool:
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: campo {field_name!r} deve ser booleano estrito (bool); "
            f"recebido {value!r} ({type(value).__name__})."
        )
    return value


def _require_strict_int(
    value: Any,
    field_name: str,
    *,
    min_value: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: campo {field_name!r} deve ser inteiro estrito (não booleano); "
            f"recebido {value!r} ({type(value).__name__})."
        )
    if min_value is not None and value < min_value:
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: campo {field_name!r} deve ser >= {min_value}; recebido {value}."
        )
    return value


def _require_finite_number(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: campo {field_name!r} deve ser número finito (não booleano); "
            f"recebido {value!r} ({type(value).__name__})."
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: campo {field_name!r} rejeita valor não-finito (NaN/Infinity): {value!r}."
        )
    if strictly_positive and numeric <= 0.0:
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: campo {field_name!r} deve ser estritamente positivo (> 0); "
            f"recebido {numeric}."
        )
    if min_value is not None and numeric < min_value:
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: campo {field_name!r} deve ser >= {min_value}; recebido {numeric}."
        )
    if max_value is not None and numeric > max_value:
        raise BenchmarkComparabilityError(
            f"FAIL_CLOSED: campo {field_name!r} deve ser <= {max_value}; recebido {numeric}."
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


def audit_granularity_holdout(spec: GranularityHoldoutSpec) -> ComparabilityAuditReceipt:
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
            "exige spatial_parity_verified=True."
        )

    if not temporal_holdout:
        raise MetricInflationError(
            f"FAIL_CLOSED: vazamento espacial/temporal bloqueado em {eval_id!r} (7718) — "
            "avaliação exige same_location_temporal_holdout=True."
        )

    return ComparabilityAuditReceipt(
        control_id=ComparabilityControlId.GRANULARITY_HOLDOUT_7718,
        evaluation_id=eval_id,
        allowed=True,
        summary=(
            f"Controle 1 (7718) aprovado para {eval_id}: "
            f"{baseline_gran.value} vs {candidate_gran.value} "
            f"(spatial_parity={spatial_parity}, temporal_holdout=True, "
            f"scores={baseline_score:.4f}->{candidate_score:.4f})."
        ),
    )


def audit_domain_barrier_split(spec: DomainBarrierSplitSpec) -> ComparabilityAuditReceipt:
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
            "alegação zero_shot sem decomposição/adaptação explícita."
        )

    if not purged_split:
        raise MetricInflationError(
            f"FAIL_CLOSED: split não purgado bloqueado em {eval_id!r} (7734) — "
            "exigido purged_block_split=True."
        )

    if not id_leakage_checked:
        raise MetricInflationError(
            f"FAIL_CLOSED: verificação de vazamento de identificador ausente em {eval_id!r} (7734) — "
            "exigido identifier_leakage_checked=True."
        )

    return ComparabilityAuditReceipt(
        control_id=ComparabilityControlId.DOMAIN_BARRIER_SPLIT_7733_7734,
        evaluation_id=eval_id,
        allowed=True,
        summary=(
            f"Controle 2 (7733/7734) aprovado para {eval_id}: "
            f"claim={claim.value}, barriers={len(barriers)}, "
            f"purged_block_split=True (gap={purge_gap}), identifier_leakage_checked=True."
        ),
    )


def audit_alarm_reliability(spec: AlarmReliabilitySpec) -> ComparabilityAuditReceipt:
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
            "métrica operacional obrigatória 'false_alarms_per_hour' ausente."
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
            f"false_alarms_per_hour={faph:.4f} > max_false_alarms_per_hour={max_faph:.4f}."
        )

    if not gating_enabled:
        if baseline_faph is None:
            raise MetricInflationError(
                f"FAIL_CLOSED: remoção de gating bloqueada em {eval_id!r} (7729) — "
                "exige baseline_false_alarms_per_hour auditável para comprovar ausência de inflação."
            )
        if faph > baseline_faph:
            raise MetricInflationError(
                f"FAIL_CLOSED: remoção de gating inflou falsos alarmes em {eval_id!r} (7729) — "
                f"false_alarms_per_hour={faph:.4f} > baseline={baseline_faph:.4f}."
            )

    return ComparabilityAuditReceipt(
        control_id=ComparabilityControlId.ALARM_RELIABILITY_7729,
        evaluation_id=eval_id,
        allowed=True,
        summary=(
            f"Controle 3 (7729) aprovado para {eval_id}: "
            f"f1={f1:.4f}, false_alarms_per_hour={faph:.4f}, gating_enabled={gating_enabled}."
        ),
    )


def audit_sync_subset_ground_truth(spec: SyncSubsetGroundTruthSpec) -> ComparabilityAuditReceipt:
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
                f"({baseline_hash!r} != {candidate_hash!r})."
            )
        if not math.isclose(baseline_drop, candidate_drop, rel_tol=0.0, abs_tol=1e-9):
            raise BenchmarkComparabilityError(
                f"FAIL_CLOSED: ranking direto bloqueado em {eval_id!r} (7444 §5.3.1) — "
                f"sync_drop_rate diverge entre configurações "
                f"({baseline_drop:.6f} != {candidate_drop:.6f})."
            )

    if claims_independent_gt and gt_ref is GroundTruthReferenceType.SHARED_MAP_ODOMETRY_AGREEMENT:
        raise MetricInflationError(
            f"FAIL_CLOSED: lavagem de verdade terrestre bloqueada em {eval_id!r} (7444 §5.2) — "
            "SHARED_MAP_ODOMETRY_AGREEMENT não pode ser promovido como INDEPENDENT_GROUND_TRUTH."
        )

    return ComparabilityAuditReceipt(
        control_id=ComparabilityControlId.SYNC_SUBSET_GROUND_TRUTH_7444,
        evaluation_id=eval_id,
        allowed=True,
        ground_truth_reference_type=gt_ref,
        summary=(
            f"Controle 4 (7444 §5.3.1/§5.2) aprovado para {eval_id}: "
            f"subset_hash={baseline_hash}, sync_drop_rate={baseline_drop:.4f}, "
            f"reference_type={gt_ref.value}."
        ),
    )


def audit_benchmark_runtime(spec: BenchmarkRuntimeSpec) -> ComparabilityAuditReceipt:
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
            "exigidos wall_clock_latency_ms, throughput_items_per_sec e peak_memory_mb."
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
            f"campos obrigatórios ausentes: {missing_runtime_fields}."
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
                f"(app16042024) — falta de paridade em: {', '.join(mismatches)}."
            )

    return ComparabilityAuditReceipt(
        control_id=ComparabilityControlId.BENCHMARK_RUNTIME_APP16042024,
        evaluation_id=eval_id,
        allowed=True,
        summary=(
            f"Controle 5 (app16042024) aprovado para {eval_id}: "
            f"epochs={baseline_epochs}, hw={baseline_hw}, "
            f"latency_ms={latency_ms:.3f}, throughput={throughput:.3f}/s, "
            f"peak_memory_mb={peak_mem:.2f}."
        ),
    )


def audit_subgroup_confusion(spec: SubgroupConfusionSpec) -> ComparabilityAuditReceipt:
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
            "'subgroup_metrics' não pode estar vazio."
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
                "não pode ter dicionário de métricas vazio."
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
            f"em {eval_id!r} (s25123762) incompleta/não auditável — chaves ausentes: {missing_cm_keys}."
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
            f"(tp={tp}, fp={fp}, tn={tn}, fn={fn})."
        )

    return ComparabilityAuditReceipt(
        control_id=ComparabilityControlId.SUBGROUP_CONFUSION_S25123762,
        evaluation_id=eval_id,
        allowed=True,
        summary=(
            f"Controle 6 (s25123762) aprovado para {eval_id}: "
            f"subgroups={subgroup_count}, minority_class={minority_name}, "
            f"confusion=(tp={tp}, fp={fp}, tn={tn}, fn={fn})."
        ),
    )


class MetricComparabilityAuditor:
    """Auditor canônico fail-closed que implementa ``MetricComparabilityAuditorProtocol``."""

    def audit_granularity_holdout(self, spec: GranularityHoldoutSpec) -> ComparabilityAuditReceipt:
        return audit_granularity_holdout(spec)

    def audit_domain_barrier_split(self, spec: DomainBarrierSplitSpec) -> ComparabilityAuditReceipt:
        return audit_domain_barrier_split(spec)

    def audit_alarm_reliability(self, spec: AlarmReliabilitySpec) -> ComparabilityAuditReceipt:
        return audit_alarm_reliability(spec)

    def audit_sync_subset_ground_truth(
        self, spec: SyncSubsetGroundTruthSpec
    ) -> ComparabilityAuditReceipt:
        return audit_sync_subset_ground_truth(spec)

    def audit_benchmark_runtime(self, spec: BenchmarkRuntimeSpec) -> ComparabilityAuditReceipt:
        return audit_benchmark_runtime(spec)

    def audit_subgroup_confusion(self, spec: SubgroupConfusionSpec) -> ComparabilityAuditReceipt:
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
) -> tuple[ComparabilityAuditReceipt, ...]:
    """Executa todos os 6 controles fail-closed do Eixo 4 e retorna os 6 recibos auditáveis."""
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


__all__ = [
    "AXIS_4_REFERENCE",
    "METRIC_COMPARABILITY_CONTRACT_VERSION",
    "REQUIRED_CONFUSION_MATRIX_KEYS",
    "AlarmReliabilitySpec",
    "BenchmarkComparabilityError",
    "BenchmarkRuntimeSpec",
    "ComparabilityAuditReceipt",
    "ComparabilityControlId",
    "ComputeReportingMode",
    "DomainBarrierSplitSpec",
    "DomainGeneralizationClaim",
    "EvaluationGranularity",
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
]
