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

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Protocol, runtime_checkable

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
    "MetricComparabilityAuditorProtocol",
    "MetricInflationError",
    "SubgroupConfusionSpec",
    "SyncSubsetGroundTruthSpec",
]
