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

import math
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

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

LAB_METRIC_NAMES: frozenset[str] = frozenset({"accuracy", "recall", "precision", "f1", "rmse"})

OPERATIONAL_KPI_NAMES: frozenset[str] = frozenset({"mttr_hours", "operational_efficiency_delta"})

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


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PdmSchemaValidationError(
            f"Campo {field_name!r} deve ser string não vazia; recebido {value!r}."
        )
    return value.strip()


def _require_strict_non_negative_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PdmSchemaValidationError(
            f"Campo {field_name!r} deve ser inteiro >= 0 (não booleano); recebido {value!r}."
        )
    return value


def _validate_optional_finite_metric(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PdmSchemaValidationError(
            f"Métrica {field_name!r} deve ser número finito (não booleano); recebido {value!r}."
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise PdmSchemaValidationError(
            f"Métrica {field_name!r} rejeita valor não-finito (NaN/Infinity): {value!r}."
        )
    if min_value is not None and numeric < min_value:
        raise PdmSchemaValidationError(
            f"Métrica {field_name!r} deve ser >= {min_value}; recebido {numeric}."
        )
    if max_value is not None and numeric > max_value:
        raise PdmSchemaValidationError(
            f"Métrica {field_name!r} deve ser <= {max_value}; recebido {numeric}."
        )
    return numeric


def _validate_metric_report(metrics: PdmMetricReport) -> None:
    if not isinstance(metrics, PdmMetricReport):
        raise PdmSchemaValidationError(
            f"Campo 'metrics' deve ser PdmMetricReport; recebido {type(metrics).__name__}."
        )

    _validate_optional_finite_metric(metrics.accuracy, "accuracy", min_value=0.0, max_value=1.0)
    _validate_optional_finite_metric(metrics.recall, "recall", min_value=0.0, max_value=1.0)
    _validate_optional_finite_metric(metrics.precision, "precision", min_value=0.0, max_value=1.0)
    _validate_optional_finite_metric(metrics.f1, "f1", min_value=0.0, max_value=1.0)
    _validate_optional_finite_metric(metrics.rmse, "rmse", min_value=0.0)
    _validate_optional_finite_metric(metrics.mttr_hours, "mttr_hours", min_value=0.0)
    _validate_optional_finite_metric(
        metrics.operational_efficiency_delta,
        "operational_efficiency_delta",
    )

    if not metrics.lab_metrics_present and not metrics.operational_kpis_present:
        raise PdmSchemaValidationError(
            "PdmMetricReport não pode estar vazio: informe ao menos uma métrica laboratorial ou KPI operacional."
        )


def _validate_auditable_xai_disclosure(
    xai_disclosure: PdmXaiDisclosure | None,
    report_id: str,
) -> PdmXaiDisclosure:
    if xai_disclosure is None:
        raise PdmEpistemicOverclaimError(
            f"FAIL_CLOSED: relatório {report_id!r} exige divulgação XAI auditável "
            "(PdmXaiDisclosure) para domínio crítico."
        )
    if not isinstance(xai_disclosure, PdmXaiDisclosure):
        raise PdmSchemaValidationError(
            f"Campo 'xai_disclosure' deve ser PdmXaiDisclosure; recebido {type(xai_disclosure).__name__}."
        )

    if not isinstance(xai_disclosure.method, str) or not xai_disclosure.method.strip():
        raise PdmEpistemicOverclaimError(
            f"FAIL_CLOSED: divulgação XAI em {report_id!r} sem método explicável válido."
        )
    method_norm = xai_disclosure.method.strip().lower()
    if method_norm in FORBIDDEN_OPAQUE_XAI_METHODS:
        raise PdmEpistemicOverclaimError(
            f"FAIL_CLOSED: método XAI opaco/proibido {xai_disclosure.method!r} em {report_id!r} "
            "não satisfaz auditabilidade para domínio crítico."
        )

    if (
        not isinstance(xai_disclosure.auditable_artifact_uri, str)
        or not xai_disclosure.auditable_artifact_uri.strip()
    ):
        raise PdmEpistemicOverclaimError(
            f"FAIL_CLOSED: divulgação XAI em {report_id!r} exige 'auditable_artifact_uri' não vazio."
        )

    if xai_disclosure.human_operator_reviewed is not True:
        raise PdmEpistemicOverclaimError(
            f"FAIL_CLOSED: divulgação XAI em {report_id!r} exige revisão humana auditada "
            "(human_operator_reviewed=True) em domínio crítico."
        )

    attributions = xai_disclosure.feature_attribution_summary
    if (
        not isinstance(attributions, tuple)
        or not attributions
        or not all(isinstance(item, str) and item.strip() for item in attributions)
    ):
        raise PdmEpistemicOverclaimError(
            f"FAIL_CLOSED: divulgação XAI em {report_id!r} exige tupla não vazia de "
            "atribuições de sinais/features ('feature_attribution_summary')."
        )

    return xai_disclosure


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
    report_id = _require_non_empty_str(model_or_report_id, "model_or_report_id")
    if not isinstance(dataset_context, PdmDatasetContext):
        raise PdmSchemaValidationError(f"dataset_context inválido: {dataset_context!r}.")
    if not isinstance(task_output, PdmTaskOutput):
        raise PdmSchemaValidationError(f"task_output inválido: {task_output!r}.")
    if not isinstance(claimed_scope, PdmClaimScope):
        raise PdmSchemaValidationError(f"claimed_scope inválido: {claimed_scope!r}.")

    _validate_metric_report(metrics)
    field_days = _require_strict_non_negative_int(
        longitudinal_field_days, "longitudinal_field_days"
    )

    resolved_origin = (
        PDM_DATASET_DEFAULT_ORIGIN[dataset_context] if data_origin is None else data_origin
    )
    if not isinstance(resolved_origin, DataOrigin):
        raise PdmSchemaValidationError(f"data_origin inválido: {resolved_origin!r}.")

    if xai_disclosure is not None and not isinstance(xai_disclosure, PdmXaiDisclosure):
        raise PdmSchemaValidationError(
            f"xai_disclosure inválido: esperado PdmXaiDisclosure, recebido {type(xai_disclosure).__name__}."
        )

    # 1) Anti-lavagem de DataOrigin para benchmark simulado C-MAPSS
    if (
        dataset_context is PdmDatasetContext.GENERIC_BENCHMARK_CMAPSS
        and resolved_origin in ALLOWED_FIELD_ORIGINS
    ):
        raise PdmEpistemicOverclaimError(
            f"FAIL_CLOSED: relatório {report_id!r} tentou rotular benchmark simulado "
            f"{dataset_context.value!r} com origem empírica de campo ({resolved_origin.value!r})."
        )

    # 2) Fronteira fail-closed para promoção operacional ou deploy em domínio crítico
    if claimed_scope in OPERATIONAL_CLAIM_SCOPES:
        if dataset_context in LAB_ONLY_DATASET_CONTEXTS:
            raise PdmEpistemicOverclaimError(
                f"FAIL_CLOSED: overclaim epistêmico bloqueado em {report_id!r} — evidência de "
                f"{dataset_context.value!r} não pode sustentar {claimed_scope.value} sem "
                "validação longitudinal em campo."
            )

        if resolved_origin not in ALLOWED_FIELD_ORIGINS:
            raise PdmEpistemicOverclaimError(
                f"FAIL_CLOSED: overclaim epistêmico bloqueado em {report_id!r} — origem "
                f"{resolved_origin.value!r} não sustenta {claimed_scope.value} "
                "(exige sensor/experimento em campo)."
            )

        if field_days < MIN_LONGITUDINAL_FIELD_DAYS:
            raise PdmEpistemicOverclaimError(
                f"FAIL_CLOSED: validação longitudinal insuficiente em {report_id!r} — "
                f"registrados {field_days} dias em campo, mínimo exigido é "
                f"{MIN_LONGITUDINAL_FIELD_DAYS} dias para {claimed_scope.value}."
            )

        missing_kpis = metrics.missing_operational_kpis
        if missing_kpis:
            raise PdmEpistemicOverclaimError(
                f"FAIL_CLOSED: promoção para {claimed_scope.value} em {report_id!r} bloqueada — "
                f"KPIs operacionais obrigatórios ausentes: {list(missing_kpis)} "
                "(métricas laboratoriais isoladas não autorizam promoção operacional)."
            )

    # 3) Exigência de XAI auditável para domínios críticos
    requires_xai = claimed_scope is PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT or (
        dataset_context is PdmDatasetContext.CRITICAL_DOMAIN_MARITIME
        and claimed_scope in OPERATIONAL_CLAIM_SCOPES
    )
    if requires_xai:
        _validate_auditable_xai_disclosure(xai_disclosure, report_id)

    return PdmEpistemicAssessment(
        model_or_report_id=report_id,
        dataset_context=dataset_context,
        task_output=task_output,
        data_origin=resolved_origin,
        claimed_scope=claimed_scope,
        metrics=metrics,
        xai_disclosure=xai_disclosure,
        longitudinal_field_days=field_days,
        allowed=True,
        boundary_note=(
            f"Escopo {claimed_scope.value} autorizado para {dataset_context.value} "
            f"(saída={task_output.value}, origem={resolved_origin.value}, "
            f"campo_longitudinal={field_days}d)."
        ),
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
