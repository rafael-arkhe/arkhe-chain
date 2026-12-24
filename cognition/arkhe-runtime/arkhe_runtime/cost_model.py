"""Modelo de custo energético e contrato termodinâmico D02 (`AACA-D02-EXP-001`).

Fornece:
1. `Plan` e `CostModel` para avaliação de orçamento energético (TWh) e piso de MFU.
2. Contrato fail-closed **D02 (`AACA-D02-EXP-001`)** para medição e auditoria de
   eficiência termodinâmica sob fronteira energética explicitamente declarada:
   - `EnergyBoundaryScope` e `EnergyBoundarySpec`;
   - `IPW` (*Intelligence Per Watt*: `task_score / watts_avg` e `task_score_per_joule`);
   - Dois eixos ortogonais não colapsáveis: `epiplexity_per_joule` e
     `empowerment_per_joule`;
   - Disciplina epistêmica (`global_agi_validated = False`, `measurement_regime`
     explícito) e digest canônico `manifest_digest_sha256` em `UTF-8 -> NFC -> RFC 8785 JCS`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

D02_EXPERIMENT_ID = "AACA-D02-EXP-001"
D02_SCHEMA_VERSION = "arkhe.aaca.d02.thermodynamic-efficiency.v1"
D02_DIGEST_CANONICALIZATION = "UTF-8->NFC->JCS-RFC8785"
DEFAULT_ENERGY_CONSISTENCY_RTOL = 1e-3
DEFAULT_ENERGY_CONSISTENCY_ATOL = 1e-6
DEFAULT_D02_SEEDS: tuple[int, ...] = (101, 202, 303, 404, 505)
DEFAULT_D02_REGIMES: tuple[str, ...] = (
    "baseline_uncompressed",
    "efficiency_optimized",
    "random_noise_policy",
)


class ThermodynamicEfficiencyError(ValueError):
    """Erro fail-closed de violação do contrato termodinâmico D02 (`AACA-D02-EXP-001`)."""

    def __init__(self, message: str, *, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


class EnergyBoundaryScope(str, Enum):
    """Enum fechado de fronteira energética física/operacional declarada."""

    CHIP_ONLY = "CHIP_ONLY"
    NODE_PSU = "NODE_PSU"
    RACK_WITH_COOLING = "RACK_WITH_COOLING"
    LIFECYCLE_EMBODIED = "LIFECYCLE_EMBODIED"


class EnergyMeasurementMethod(str, Enum):
    """Enum fechado de método de medição de potência/energia."""

    RAPL_COUNTER = "rapl_counter"
    NVML_POWER = "nvml_power"
    WALL_METER = "wall_meter"
    CALIBRATED_SIMULATION = "calibrated_simulation"


class MeasurementRegime(str, Enum):
    """Regime epistêmico explícito da medição energética (sem mascarar simulação como silício)."""

    IN_MEMORY_CALIBRATED_SIMULATION = "IN_MEMORY_CALIBRATED_SIMULATION"
    HARDWARE_TELEMETRY = "HARDWARE_TELEMETRY"


@dataclass(frozen=True)
class EnergyBoundarySpec:
    """Especificação fail-closed de fronteira energética declarada."""

    scope: EnergyBoundaryScope
    measurement_method: EnergyMeasurementMethod
    watts_avg: float
    duration_ms: float
    joules_total: float
    consistency_rtol: float = DEFAULT_ENERGY_CONSISTENCY_RTOL
    consistency_atol: float = DEFAULT_ENERGY_CONSISTENCY_ATOL

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError("Interface D02 pendente de implementação no Commit 2")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EnergyBoundarySpec:
        raise NotImplementedError("Interface D02 pendente de implementação no Commit 2")


@dataclass(frozen=True)
class ThermodynamicEfficiencyMetrics:
    """Métricas termodinâmicas por execução (regime × seed) com eixos ortogonais preservados."""

    regime_name: str
    seed: int
    task_score: float
    ipw_score: float
    task_score_per_joule: float
    epiplexity_bits: float
    epiplexity_per_joule: float
    empowerment_bits: float
    empowerment_per_joule: float
    compute_budget_ops: int
    energy_boundary: EnergyBoundarySpec
    epiplexity_axis_label: str = "epiplexity_per_joule"
    empowerment_axis_label: str = "empowerment_per_joule"
    axes_collapsed: bool = False

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError("Interface D02 pendente de implementação no Commit 2")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ThermodynamicEfficiencyMetrics:
        raise NotImplementedError("Interface D02 pendente de implementação no Commit 2")


@dataclass(frozen=True)
class D02RegimeSummary:
    """Resumo agregado multi-seed por regime no experimento `AACA-D02-EXP-001`."""

    regime_name: str
    seed_count: int
    mean_task_score: float
    mean_ipw_score: float
    mean_task_score_per_joule: float
    mean_epiplexity_per_joule: float
    mean_empowerment_per_joule: float
    mean_watts_avg: float
    mean_joules_total: float

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError("Interface D02 pendente de implementação no Commit 2")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> D02RegimeSummary:
        raise NotImplementedError("Interface D02 pendente de implementação no Commit 2")


@dataclass(frozen=True)
class D02ExperimentManifest:
    """Manifesto canônico verificável do experimento D02 (`AACA-D02-EXP-001`)."""

    experiment_id: str
    schema_version: str
    canonicalization: str
    measurement_regime: MeasurementRegime
    energy_boundary_scope: EnergyBoundaryScope
    seeds: tuple[int, ...]
    runs: tuple[ThermodynamicEfficiencyMetrics, ...]
    regime_summaries: tuple[D02RegimeSummary, ...]
    global_agi_validated: bool = False
    manifest_digest_sha256: str = ""

    def canonical_payload(self) -> dict[str, Any]:
        raise NotImplementedError("Interface D02 pendente de implementação no Commit 2")

    def compute_digest(self) -> str:
        raise NotImplementedError("Interface D02 pendente de implementação no Commit 2")

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError("Interface D02 pendente de implementação no Commit 2")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> D02ExperimentManifest:
        raise NotImplementedError("Interface D02 pendente de implementação no Commit 2")


@dataclass(frozen=True)
class D02VerificationResult:
    """Resultado estruturado da verificação fail-closed de evidência D02."""

    experiment_id: str
    manifest_digest_sha256: str
    measurement_regime: MeasurementRegime
    energy_boundary_scope: EnergyBoundaryScope
    regime_count: int
    seed_count: int
    run_count: int
    epiplexity_axis_verified: bool
    empowerment_axis_verified: bool
    global_agi_validated: bool


@runtime_checkable
class D02ThermodynamicVerifierProtocol(Protocol):
    """Protocolo canônico de verificação fail-closed para evidências D02."""

    def verify_d02_efficiency_evidence(
        self,
        evidence: D02ExperimentManifest | Mapping[str, Any],
    ) -> D02VerificationResult: ...


def verify_d02_thermodynamic_efficiency_evidence(
    evidence: D02ExperimentManifest | Mapping[str, Any],
) -> D02VerificationResult:
    """Valida fail-closed um manifesto ou payload JSON do experimento D02 (`AACA-D02-EXP-001`)."""
    raise NotImplementedError("Interface D02 pendente de implementação no Commit 2")


def run_d02_thermodynamic_experiment(
    *,
    seeds: Sequence[int] = DEFAULT_D02_SEEDS,
    energy_boundary_scope: EnergyBoundaryScope = EnergyBoundaryScope.NODE_PSU,
    compute_budget_ops: int = 4096,
    horizon_steps: int = 256,
) -> D02ExperimentManifest:
    """Executa deterministicamente o experimento real `AACA-D02-EXP-001` em múltiplas seeds."""
    raise NotImplementedError("Interface D02 pendente de implementação no Commit 2")


@dataclass
class Plan:
    name: str
    operations: int  # e.g. estimated FLOPs or token count
    energy_cost: float = 0.0  # TWh or Wh
    expected_mfu: float = 0.0  # Model Flops Utilization (0.0 to 1.0)


class CostModel:
    """
    Cost Model that calculates energy (TWh) and MFU constraints
    for the scheduler. The scheduler rejects plans that violate
    the energy budget or fall below the MFU floor.
    """

    def __init__(self, energy_budget_twh: float, min_mfu: float):
        self.energy_budget_twh = energy_budget_twh
        self.min_mfu = min_mfu

        # Current accumulated energy usage
        self.current_energy_usage_twh = 0.0

    def evaluate_plan(self, plan: Plan) -> bool:
        """
        Evaluates a plan against the cost constraints.
        Returns True if the plan is acceptable, False otherwise.
        """
        if plan.expected_mfu < self.min_mfu:
            return False

        if self.current_energy_usage_twh + plan.energy_cost > self.energy_budget_twh:
            return False

        return True

    def commit_plan(self, plan: Plan) -> None:
        """
        Commits the plan, adding its cost to the current usage.
        Raises ValueError if the plan exceeds the budget.
        """
        if not self.evaluate_plan(plan):
            raise ValueError(f"Plan {plan.name} rejected by CostModel constraints.")

        self.current_energy_usage_twh += plan.energy_cost

    def verify_d02_efficiency_evidence(
        self,
        evidence: D02ExperimentManifest | Mapping[str, Any],
    ) -> D02VerificationResult:
        """Verifica fail-closed a evidência termodinâmica D02 acoplada ao modelo de custo."""
        return verify_d02_thermodynamic_efficiency_evidence(evidence)
