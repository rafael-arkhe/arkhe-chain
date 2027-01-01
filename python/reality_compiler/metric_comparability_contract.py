"""Contrato normativo fail-closed de comparabilidade de métricas (Eixo 4 — 6 controles).

Define no domínio do Reality Compiler (100% stdlib, zero ``assert`` em produção,
compatível com ``python -O``) as interfaces, enumerações fechadas, estruturas de
dados imutáveis (``dataclass(frozen=True)``) e protocolos para os 6 controles do
Eixo 4 de comparabilidade empírica:

1. ``AXIS4_C1_WALL_CLOCK_VS_FLOPS`` (7718 / wall-clock vs FLOPs 2024): bloqueia
   comparações baseadas apenas em FLOPs teóricos sem tempo real de relógio
   (``wall_clock_seconds``) e bloqueia regressões de wall-clock mascaradas por
   redução teórica de FLOPs;
2. ``AXIS4_C2_SYNC_REGIME_PARITY`` (7733 / sync-drop): bloqueia comparações
   incompatíveis quando barreiras de sincronização são removidas ou relaxadas
   (``sync_barrier_dropped``, ``SYNC_DROPPED``, ``ASYNC_STALE``, ``LOCAL_SGD``,
   divergência de ``sync_interval_steps`` ou ``effective_batch_size``);
3. ``AXIS4_C3_HARDWARE_PRECISION_PARITY`` (7734): exige paridade de perfil de
   hardware, precisão numérica (``precision_dtype``) e geometria de lote/sequência;
4. ``AXIS4_C4_METRIC_PROTOCOL_PARITY`` (7729): exige paridade de definição da
   métrica, modo de agregação, limiar operacional, split/digest do dataset e
   digest do harness de avaliação;
5. ``AXIS4_C5_STATISTICAL_POWER_MULTISEED`` (7444): exige múltiplas sementes
   pareadas, tamanho amostral mínimo e intervalos de incerteza válidos;
6. ``AXIS4_C6_DEMOGRAPHIC_MINORITY_STRATIFICATION`` (3762): exige estratificação
   demográfica e de classes minoritárias, suporte mínimo por estrato e bloqueio
   de ganho agregado que mascare regressão em minorias ou disparidade excessiva.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from reality_compiler.ir_contracts import (
    EpistemicLaunderingError,
    RealityCompilerError,
)

# ---------------------------------------------------------------------------
# Constantes normativas do contrato `metric-comparability-contract.v1`
# ---------------------------------------------------------------------------

METRIC_COMPARABILITY_CONTRACT_VERSION = "arkhe.rc.metric-comparability-contract.v1"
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


class ComparabilityControlId(str, Enum):
    """Os 6 controles normativos do Eixo 4 de comparabilidade de métricas."""

    C1_WALL_CLOCK_VS_FLOPS = "AXIS4_C1_WALL_CLOCK_VS_FLOPS"
    C2_SYNC_REGIME_PARITY = "AXIS4_C2_SYNC_REGIME_PARITY"
    C3_HARDWARE_PRECISION_PARITY = "AXIS4_C3_HARDWARE_PRECISION_PARITY"
    C4_METRIC_PROTOCOL_PARITY = "AXIS4_C4_METRIC_PROTOCOL_PARITY"
    C5_STATISTICAL_POWER_MULTISEED = "AXIS4_C5_STATISTICAL_POWER_MULTISEED"
    C6_DEMOGRAPHIC_MINORITY_STRATIFICATION = "AXIS4_C6_DEMOGRAPHIC_MINORITY_STRATIFICATION"


CANONICAL_AXIS4_CONTROLS: tuple[ComparabilityControlId, ...] = tuple(ComparabilityControlId)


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

    control_id: ComparabilityControlId
    passed: bool
    reason_codes: tuple[str, ...]
    detail: str


@dataclass(frozen=True)
class MetricComparabilityReceipt:
    """Recibo canônico imutável da auditoria de comparabilidade de métricas (Eixo 4)."""

    baseline_run_id: str
    candidate_run_id: str
    passed: bool
    controls_evaluated: tuple[ComparabilityControlId, ...]
    findings: tuple[ControlAuditFinding, ...]
    reasons: tuple[str, ...]
    receipt_digest: str
    schema_version: str = METRIC_COMPARABILITY_RECEIPT_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o recibo em dicionário canônico (implementado no passo de implementação)."""
        raise NotImplementedError("to_canonical_dict será implementado no Commit 2.")

    def compute_receipt_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) deste recibo."""
        raise NotImplementedError("compute_receipt_digest será implementado no Commit 2.")

    def verify_fail_closed(self) -> MetricComparabilityReceipt:
        """Valida consistência estrutural e integridade do digest em modo fail-closed."""
        raise NotImplementedError("verify_fail_closed será implementado no Commit 2.")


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
class MetricComparabilityAuditorProtocol(Protocol):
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
