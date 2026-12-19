"""Contratos e ajustador determinístico de curvas IsoFLOP e Gate F4.

Define os contratos imutáveis de entrada/saída e a interface fail-closed para:
- Ajuste determinístico de parábolas IsoFLOP por degrau da escada obrigatória
  `50M -> 200M -> 500M` (e degraus adicionais opcionais);
- Ajuste de leis de potência log-log para alocação ótima de parâmetros e tokens
  (`N*(C)`, `D*(C)`, `L*(C)`);
- Extrapolação para alvos `1B–8B` (local-first) e `70B+` (frontier) nos regimes
  `COMPUTE_OPTIMAL` e `INFERENCE_OPTIMAL`;
- Emissão automática de `ForecastRecord` F4 congelado acoplado ao
  `ExperimentManifest` F1 e bloqueio fail-closed (Gate F4) de runs-alvo sem a
  escada `50M -> 200M -> 500M`.

Implementação planejada em Python puro (sem novas dependências externas),
preservando os invariantes `F0-I02`, `F0-I03`, `F0-I06`, `F0-I07`, `F0-I08` e
`F0-I10`.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Literal

from arkhe_runtime.experiment_contract import (
    ArtifactKind,
    ExperimentContractError,
    ExperimentManifest,
    ForecastRecord,
)

ISOFLOP_SCALING_FITTER_VERSION = "arkhe.f4.isoflop-scaling-fitter.v1"

REQUIRED_ISOFLOP_LADDER_SCALES_M: tuple[int, ...] = (50, 200, 500)
TARGET_RUN_LADDER_GATE_MIN_PARAMS: int = 1_000_000_000
FLOPS_PER_PARAM_TOKEN: float = 6.0
DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE: float = 0.05
DEFAULT_ISOFLOP_CONFIDENCE_LEVEL: float = 0.95
MIN_POINTS_PER_ISOFLOP_RUNG: int = 3


class AllocationRegime(str, Enum):
    """Regime de alocação parâmetros/tokens para o alvo de pré-treinamento."""

    COMPUTE_OPTIMAL = "compute_optimal"
    INFERENCE_OPTIMAL = "inference_optimal"


class IsoFlopGateStatus(str, Enum):
    """Resultado determinístico do Gate F4 de pré-lançamento IsoFLOP."""

    APPROVED_CONDITIONAL = "APPROVED_CONDITIONAL"
    BLOCKED = "BLOCKED"


class IsoFlopScalingError(ExperimentContractError):
    """Erro fail-closed do ajustador IsoFLOP ou do Gate F4."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "isoflop_scaling_violation",
        invariant: str = "F0-I08",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


@dataclass(frozen=True)
class IsoFlopPoint:
    """Observação empírica de um ponto `(N, D, L)` em uma curva IsoFLOP."""

    params: int
    tokens: int
    validation_loss: float
    run_id: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o ponto IsoFLOP em dicionário canônico determinístico."""
        raise NotImplementedError


@dataclass(frozen=True)
class IsoFlopRungSpec:
    """Degrau IsoFLOP de compute fixo contendo medições em múltiplos tamanhos `N`."""

    rung_scale_m: int
    compute_flops: float
    points: tuple[IsoFlopPoint, ...]
    rung_label: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o degrau IsoFLOP em dicionário canônico determinístico."""
        raise NotImplementedError


@dataclass(frozen=True)
class IsoFlopTargetSpec:
    """Especificação do run-alvo (`1B–8B` ou `70B+`) para extrapolação e Gate F4."""

    target_params: int
    allocation_regime: AllocationRegime = AllocationRegime.INFERENCE_OPTIMAL
    target_tokens_per_param: float | None = None
    inference_overtrain_multiplier: float | None = None
    target_scale_label: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a especificação do alvo em dicionário canônico determinístico."""
        raise NotImplementedError


@dataclass(frozen=True)
class IsoFlopRungOptimum:
    """Ótimo ajustado de parâmetros, tokens e perda mínima em um degrau IsoFLOP."""

    rung_scale_m: int
    compute_flops: float
    optimal_params: int
    optimal_tokens: int
    optimal_tokens_per_param: float
    min_validation_loss: float
    quadratic_curvature_a: float
    r_squared: float
    point_count: int

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o ótimo do degrau em dicionário canônico determinístico."""
        raise NotImplementedError


@dataclass(frozen=True)
class IsoFlopPowerLawFit:
    """Leis de potência log-log ajustadas sobre os ótimos da escada IsoFLOP."""

    alpha_params: float
    coeff_params: float
    alpha_tokens: float
    coeff_tokens: float
    alpha_loss: float
    coeff_loss: float
    residual_std_log_loss: float
    mean_curvature_a: float
    rung_count: int

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o ajuste de lei de potência em dicionário canônico determinístico."""
        raise NotImplementedError


@dataclass(frozen=True)
class IsoFlopTargetAllocation:
    """Alocação extrapolada de parâmetros/tokens e perda prevista para o alvo."""

    allocation_regime: AllocationRegime
    target_scale_label: str
    target_params: int
    target_tokens: int
    target_tokens_per_param: float
    target_compute_flops: float
    compute_optimal_params_at_budget: int
    compute_optimal_tokens_at_budget: int
    compute_optimal_tokens_per_param: float
    overtrain_multiplier: float
    predicted_validation_loss: float
    loss_lower_bound: float
    loss_upper_bound: float
    confidence_level: float

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a alocação-alvo em dicionário canônico determinístico."""
        raise NotImplementedError


@dataclass(frozen=True)
class IsoFlopScalingForecast:
    """Artefato F4 congelado contendo o ajuste IsoFLOP e o `ForecastRecord` F1."""

    schema_version: str
    forecast_record: ForecastRecord
    frozen_digest: str
    experiment_id: str
    dependency_root_digest: str
    ladder_scales_m: tuple[int, ...]
    rung_optima: tuple[IsoFlopRungOptimum, ...]
    scaling_law: IsoFlopPowerLawFit
    target_allocation: IsoFlopTargetAllocation
    issued_at: int
    valid_until: int
    frozen: bool = True
    artifact_kind: Literal["forecast"] = ArtifactKind.FORECAST.value
    evidence_class: str = "conditional_forecast_not_evidence"
    counts_as_evidence: bool = False
    can_trigger_promotion: bool = False
    can_grant_authority: bool = False
    operational_authority_granted: bool = False
    global_agi_validated: bool = False

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o forecast IsoFLOP congelado (sem o próprio `frozen_digest`)."""
        raise NotImplementedError


@dataclass(frozen=True)
class IsoFlopGateDecision:
    """Decisão determinística do Gate F4 para liberação condicional de run-alvo."""

    status: IsoFlopGateStatus
    allowed: bool
    experiment_id: str
    dependency_root_digest: str
    target_params: int
    ladder_scales_m: tuple[int, ...]
    forecast_id: str
    frozen_digest: str
    reasons: tuple[str, ...] = ()
    counts_as_evidence: bool = False
    can_trigger_promotion: bool = False
    can_grant_authority: bool = False
    global_agi_validated: bool = False


def fit_isoflop_rung_optimum(
    rung: IsoFlopRungSpec,
    *,
    compute_consistency_tolerance: float = DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE,
) -> IsoFlopRungOptimum:
    """Ajusta a parábola IsoFLOP `L(log N)` de um degrau e retorna seu ótimo."""
    raise NotImplementedError


def fit_isoflop_scaling_and_emit_forecast(
    *,
    manifest: ExperimentManifest,
    ladder_rungs: Sequence[IsoFlopRungSpec],
    target: IsoFlopTargetSpec,
    forecast_id: str,
    issued_at: int,
    valid_until: int,
    confidence_level: float = DEFAULT_ISOFLOP_CONFIDENCE_LEVEL,
    compute_consistency_tolerance: float = DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE,
) -> IsoFlopScalingForecast:
    """Ajusta a escada IsoFLOP `50M -> 200M -> 500M` e emite o `ForecastRecord` F4 congelado."""
    raise NotImplementedError


def verify_isoflop_scaling_forecast(
    forecast: IsoFlopScalingForecast,
    *,
    manifest: ExperimentManifest,
    now: int | None = None,
) -> None:
    """Verifica integridade, digest congelado, validade temporal e acoplamento F1."""
    raise NotImplementedError


def evaluate_isoflop_f4_gate(
    *,
    manifest: ExperimentManifest,
    target: IsoFlopTargetSpec,
    ladder_rungs: Sequence[IsoFlopRungSpec],
    frozen_forecast: IsoFlopScalingForecast | None,
    target_run_started_at: int,
    compute_consistency_tolerance: float = DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE,
) -> IsoFlopGateDecision:
    """Executa o Gate F4 fail-closed exigindo escada `50M -> 200M -> 500M` e forecast congelado."""
    raise NotImplementedError


__all__ = [
    "DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE",
    "DEFAULT_ISOFLOP_CONFIDENCE_LEVEL",
    "FLOPS_PER_PARAM_TOKEN",
    "ISOFLOP_SCALING_FITTER_VERSION",
    "MIN_POINTS_PER_ISOFLOP_RUNG",
    "REQUIRED_ISOFLOP_LADDER_SCALES_M",
    "TARGET_RUN_LADDER_GATE_MIN_PARAMS",
    "AllocationRegime",
    "IsoFlopGateDecision",
    "IsoFlopGateStatus",
    "IsoFlopPoint",
    "IsoFlopPowerLawFit",
    "IsoFlopRungOptimum",
    "IsoFlopRungSpec",
    "IsoFlopScalingError",
    "IsoFlopScalingForecast",
    "IsoFlopTargetAllocation",
    "IsoFlopTargetSpec",
    "evaluate_isoflop_f4_gate",
    "fit_isoflop_rung_optimum",
    "fit_isoflop_scaling_and_emit_forecast",
    "verify_isoflop_scaling_forecast",
]
