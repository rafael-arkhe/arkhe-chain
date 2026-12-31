"""Contrato epistêmico fail-closed para Manutenção Preditiva (PdM) na Indústria 4.0.

Ancorado na revisão sistemática PRISMA 2020 de:
``Arez, Navas & Gaspar, Appl. Sci. 2026, 16(10), 4882`` (123 estudos).

Define no domínio do Reality Compiler (stdlib-only, zero ``assert`` em produção):
- Enumerações fechadas separando contextos laboratoriais/benchmarks (``GENERIC_BENCHMARK_CMAPSS``,
  ``MANUFACTURING_LAB``) de validação longitudinal em campo e domínios críticos
  (``LONGITUDINAL_FIELD``, ``CRITICAL_DOMAIN_MARITIME``);
- Separação normativa entre métricas laboratoriais (``accuracy``, ``recall``, ``precision``,
  ``f1``, ``rmse``) e KPIs operacionais/de negócio (``mttr_hours``,
  ``operational_efficiency_delta``);
- Exigência de divulgação XAI auditável (``PdmXaiDisclosure``) para domínios críticos;
- Trava epistêmica fail-closed ``PdmEpistemicOverclaimError(EpistemicLaunderingError)``
  reutilizando ``DataOrigin`` e ``EpistemicLaunderingError`` de ``reality_compiler.ir_contracts``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Protocol, runtime_checkable

from reality_compiler.ir_contracts import (
    DataOrigin,
    EpistemicLaunderingError,
    RealityCompilerError,
)

# ---------------------------------------------------------------------------
# Constantes normativas do contrato `pdm-epistemic-contract.v1`
# ---------------------------------------------------------------------------

PDM_CONTRACT_VERSION = "pdm-epistemic-contract.v1"
AREZ_2026_REFERENCE = (
    "Arez, Navas & Gaspar, Appl. Sci. 2026, 16(10), 4882 (PRISMA 2020, 123 studies)"
)
MIN_LONGITUDINAL_FIELD_DAYS = 30


# ---------------------------------------------------------------------------
# Exceções tipadas (fail-closed)
# ---------------------------------------------------------------------------


class PdmEpistemicOverclaimError(EpistemicLaunderingError):
    """Lançada quando há overclaim epistêmico entre benchmark laboratorial e prontidão/operação em campo ou domínio crítico."""


class PdmSchemaValidationError(RealityCompilerError):
    """Lançada quando parâmetros estruturais, tipos ou valores numéricos do contrato PdM violam o schema fechado."""


# ---------------------------------------------------------------------------
# Enumerações fechadas
# ---------------------------------------------------------------------------


class PdmDatasetContext(str, Enum):
    """Contexto epistêmico do conjunto de dados usado para avaliar um modelo de PdM."""

    GENERIC_BENCHMARK_CMAPSS = "generic_benchmark_cmapss"
    MANUFACTURING_LAB = "manufacturing_lab"
    LONGITUDINAL_FIELD = "longitudinal_field"
    CRITICAL_DOMAIN_MARITIME = "critical_domain_maritime"


class PdmTaskOutput(str, Enum):
    """Tipo de saída preditiva/diagnóstica produzida pelo modelo de Manutenção Preditiva."""

    FAILURE_PREDICTION = "failure_prediction"
    FAULT_DETECTION = "fault_detection"
    RUL_ESTIMATION = "rul_estimation"


class PdmClaimScope(str, Enum):
    """Escopo epistêmico reivindicado por um modelo, relatório ou promoção de PdM."""

    LAB_BENCHMARK_ONLY = "LAB_BENCHMARK_ONLY"
    OPERATIONAL_FIELD_READY = "OPERATIONAL_FIELD_READY"
    CRITICAL_DOMAIN_DEPLOYMENT = "CRITICAL_DOMAIN_DEPLOYMENT"


LAB_ONLY_DATASET_CONTEXTS: frozenset[PdmDatasetContext] = frozenset(
    {
        PdmDatasetContext.GENERIC_BENCHMARK_CMAPSS,
        PdmDatasetContext.MANUFACTURING_LAB,
    }
)

FIELD_VALIDATED_DATASET_CONTEXTS: frozenset[PdmDatasetContext] = frozenset(
    {
        PdmDatasetContext.LONGITUDINAL_FIELD,
        PdmDatasetContext.CRITICAL_DOMAIN_MARITIME,
    }
)

OPERATIONAL_CLAIM_SCOPES: frozenset[PdmClaimScope] = frozenset(
    {
        PdmClaimScope.OPERATIONAL_FIELD_READY,
        PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT,
    }
)

LAB_METRIC_NAMES: frozenset[str] = frozenset(
    {"accuracy", "recall", "precision", "f1", "rmse"}
)

OPERATIONAL_KPI_NAMES: frozenset[str] = frozenset(
    {"mttr_hours", "operational_efficiency_delta"}
)

ALLOWED_FIELD_ORIGINS: frozenset[DataOrigin] = frozenset(
    {
        DataOrigin.SENSOR,
        DataOrigin.EXPERIMENT,
    }
)

FORBIDDEN_OPAQUE_XAI_METHODS: frozenset[str] = frozenset(
    {
        "none",
        "n/a",
        "na",
        "black_box",
        "black-box",
        "blackbox",
        "opaque",
        "unknown",
    }
)

PDM_DATASET_DEFAULT_ORIGIN: Mapping[PdmDatasetContext, DataOrigin] = MappingProxyType(
    {
        PdmDatasetContext.GENERIC_BENCHMARK_CMAPSS: DataOrigin.SIMULATION,
        PdmDatasetContext.MANUFACTURING_LAB: DataOrigin.EXPERIMENT,
        PdmDatasetContext.LONGITUDINAL_FIELD: DataOrigin.SENSOR,
        PdmDatasetContext.CRITICAL_DOMAIN_MARITIME: DataOrigin.SENSOR,
    }
)


# ---------------------------------------------------------------------------
# Estruturas de dados imutáveis (dataclass(frozen=True))
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PdmMetricReport:
    """Relatório imutável separando métricas laboratoriais de KPIs operacionais/de negócio."""

    # Métricas laboratoriais / de benchmark
    accuracy: float | None = None
    recall: float | None = None
    precision: float | None = None
    f1: float | None = None
    rmse: float | None = None

    # KPIs operacionais e de negócio (exigidos para promoção operacional)
    mttr_hours: float | None = None
    operational_efficiency_delta: float | None = None

    @property
    def lab_metrics_present(self) -> tuple[str, ...]:
        """Retorna os nomes das métricas laboratoriais preenchidas."""
        fields = (
            ("accuracy", self.accuracy),
            ("recall", self.recall),
            ("precision", self.precision),
            ("f1", self.f1),
            ("rmse", self.rmse),
        )
        return tuple(name for name, value in fields if value is not None)

    @property
    def operational_kpis_present(self) -> tuple[str, ...]:
        """Retorna os nomes dos KPIs operacionais preenchidos."""
        fields = (
            ("mttr_hours", self.mttr_hours),
            ("operational_efficiency_delta", self.operational_efficiency_delta),
        )
        return tuple(name for name, value in fields if value is not None)

    @property
    def missing_operational_kpis(self) -> tuple[str, ...]:
        """Retorna os KPIs operacionais obrigatórios ausentes."""
        fields = (
            ("mttr_hours", self.mttr_hours),
            ("operational_efficiency_delta", self.operational_efficiency_delta),
        )
        return tuple(name for name, value in fields if value is None)


@dataclass(frozen=True)
class PdmXaiDisclosure:
    """Divulgação imutável e auditável de Explainable AI (XAI) para domínios críticos de PdM."""

    method: str
    auditable_artifact_uri: str
    human_operator_reviewed: bool
    feature_attribution_summary: tuple[str, ...] = ()


@dataclass(frozen=True)
class PdmEpistemicAssessment:
    """Resultado imutável e auditável da verificação da fronteira epistêmica PdM."""

    model_or_report_id: str
    dataset_context: PdmDatasetContext
    task_output: PdmTaskOutput
    data_origin: DataOrigin
    claimed_scope: PdmClaimScope
    metrics: PdmMetricReport
    xai_disclosure: PdmXaiDisclosure | None
    longitudinal_field_days: int
    allowed: bool
    boundary_note: str
    reference_standard: str = AREZ_2026_REFERENCE


@runtime_checkable
class PdmEpistemicBoundaryProtocol(Protocol):
    """Protocolo fechado para aplicadores da fronteira epistêmica PdM Indústria 4.0."""

    def __call__(
        self,
        *,
        model_or_report_id: str,
        dataset_context: PdmDatasetContext,
        task_output: PdmTaskOutput,
        claimed_scope: PdmClaimScope,
        metrics: PdmMetricReport,
        data_origin: DataOrigin | None = None,
        longitudinal_field_days: int = 0,
        xai_disclosure: PdmXaiDisclosure | None = None,
    ) -> PdmEpistemicAssessment: ...


def enforce_pdm_epistemic_boundary(
    *,
    model_or_report_id: str,
    dataset_context: PdmDatasetContext,
    task_output: PdmTaskOutput,
    claimed_scope: PdmClaimScope,
    metrics: PdmMetricReport,
    data_origin: DataOrigin | None = None,
    longitudinal_field_days: int = 0,
    xai_disclosure: PdmXaiDisclosure | None = None,
) -> PdmEpistemicAssessment:
    """Aplica a fronteira epistêmica fail-closed de PdM Indústria 4.0 (Arez et al. 2026)."""
    raise NotImplementedError(
        "Interface do contrato PdM definida; implementação pendente no commit subsequente."
    )


__all__ = [
    "ALLOWED_FIELD_ORIGINS",
    "AREZ_2026_REFERENCE",
    "FIELD_VALIDATED_DATASET_CONTEXTS",
    "FORBIDDEN_OPAQUE_XAI_METHODS",
    "LAB_METRIC_NAMES",
    "LAB_ONLY_DATASET_CONTEXTS",
    "MIN_LONGITUDINAL_FIELD_DAYS",
    "OPERATIONAL_CLAIM_SCOPES",
    "OPERATIONAL_KPI_NAMES",
    "PDM_CONTRACT_VERSION",
    "PDM_DATASET_DEFAULT_ORIGIN",
    "PdmClaimScope",
    "PdmDatasetContext",
    "PdmEpistemicAssessment",
    "PdmEpistemicBoundaryProtocol",
    "PdmEpistemicOverclaimError",
    "PdmMetricReport",
    "PdmSchemaValidationError",
    "PdmTaskOutput",
    "PdmXaiDisclosure",
    "enforce_pdm_epistemic_boundary",
]
