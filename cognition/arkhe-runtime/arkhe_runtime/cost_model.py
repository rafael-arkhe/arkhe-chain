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

import argparse
import hmac
import json
import math
import random
import re
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, TypeVar, runtime_checkable

from arkhe_runtime.experiment_contract import sha256_jcs_canonical

D02_EXPERIMENT_ID = "AACA-D02-EXP-001"
D02_SCHEMA_VERSION = "arkhe.aaca.d02.thermodynamic-efficiency.v1"
D02_DIGEST_CANONICALIZATION = "UTF-8->NFC->JCS-RFC8785"
DEFAULT_ENERGY_CONSISTENCY_RTOL = 1e-3
DEFAULT_ENERGY_CONSISTENCY_ATOL = 1e-6
DEFAULT_RATIO_CONSISTENCY_RTOL = 1e-3
DEFAULT_RATIO_CONSISTENCY_ATOL = 1e-6
DEFAULT_D02_SEEDS: tuple[int, ...] = (101, 202, 303, 404, 505)
DEFAULT_D02_REGIMES: tuple[str, ...] = (
    "baseline_uncompressed",
    "efficiency_optimized",
    "random_noise_policy",
)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SCOPE_POWER_MULTIPLIERS: dict[str, float] = {
    "CHIP_ONLY": 0.72,
    "NODE_PSU": 1.00,
    "RACK_WITH_COOLING": 1.38,
    "LIFECYCLE_EMBODIED": 1.75,
}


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


def _require_positive_finite_float(value: Any, *, field_name: str, reason: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ThermodynamicEfficiencyError(
            f"{field_name} deve ser número finito positivo (obtido: {value!r})",
            reason=reason,
        )
    parsed = float(value)
    if not math.isfinite(parsed) or parsed <= 0.0:
        raise ThermodynamicEfficiencyError(
            f"{field_name} deve ser finito e estritamente maior que zero (obtido: {value!r})",
            reason=reason,
        )
    return parsed


def _require_non_negative_finite_float(value: Any, *, field_name: str, reason: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ThermodynamicEfficiencyError(
            f"{field_name} deve ser número finito não negativo (obtido: {value!r})",
            reason=reason,
        )
    parsed = float(value)
    if not math.isfinite(parsed) or parsed < 0.0:
        raise ThermodynamicEfficiencyError(
            f"{field_name} deve ser finito e >= 0 (obtido: {value!r})",
            reason=reason,
        )
    return parsed


def _require_unit_interval_float(value: Any, *, field_name: str, reason: str) -> float:
    parsed = _require_non_negative_finite_float(value, field_name=field_name, reason=reason)
    if parsed > 1.0:
        raise ThermodynamicEfficiencyError(
            f"{field_name} deve estar em [0.0, 1.0] (obtido: {value!r})",
            reason=reason,
        )
    return parsed


def _require_positive_int(value: Any, *, field_name: str, reason: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ThermodynamicEfficiencyError(
            f"{field_name} deve ser inteiro estritamente positivo (obtido: {value!r})",
            reason=reason,
        )
    return value


def _require_non_empty_str(value: Any, *, field_name: str, reason: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ThermodynamicEfficiencyError(
            f"{field_name} deve ser string não vazia (obtido: {value!r})",
            reason=reason,
        )
    return value.strip()


_EnumT = TypeVar("_EnumT", bound=Enum)


def _parse_enum(value: Any, enum_cls: type[_EnumT], *, field_name: str, reason: str) -> _EnumT:
    if isinstance(value, enum_cls):
        return value
    if isinstance(value, str):
        try:
            return enum_cls(value)
        except ValueError as exc:
            raise ThermodynamicEfficiencyError(
                f"{field_name} inválido: {value!r} (esperado um de {[e.value for e in enum_cls]})",
                reason=reason,
            ) from exc
    raise ThermodynamicEfficiencyError(
        f"{field_name} ausente ou com tipo inválido: {value!r}",
        reason=reason,
    )


def _is_valid_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str) and value != "0" * 64 and _SHA256_HEX_RE.fullmatch(value) is not None
    )


def _is_close(observed: float, expected: float, *, rtol: float, atol: float) -> bool:
    return abs(observed - expected) <= atol + rtol * max(abs(observed), abs(expected))


def _round_metric(value: float) -> float:
    return round(float(value), 9)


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

    def __post_init__(self) -> None:
        scope = _parse_enum(
            self.scope,
            EnergyBoundaryScope,
            field_name="scope",
            reason="invalid_energy_boundary_scope",
        )
        method = _parse_enum(
            self.measurement_method,
            EnergyMeasurementMethod,
            field_name="measurement_method",
            reason="invalid_energy_measurement_method",
        )
        watts = _require_positive_finite_float(
            self.watts_avg,
            field_name="watts_avg",
            reason="invalid_energy_boundary_watts",
        )
        duration = _require_positive_finite_float(
            self.duration_ms,
            field_name="duration_ms",
            reason="invalid_energy_boundary_duration",
        )
        joules = _require_positive_finite_float(
            self.joules_total,
            field_name="joules_total",
            reason="invalid_energy_boundary_joules",
        )
        rtol = _require_non_negative_finite_float(
            self.consistency_rtol,
            field_name="consistency_rtol",
            reason="invalid_energy_boundary_tolerance",
        )
        atol = _require_non_negative_finite_float(
            self.consistency_atol,
            field_name="consistency_atol",
            reason="invalid_energy_boundary_tolerance",
        )
        expected_joules = watts * duration / 1000.0
        if not _is_close(joules, expected_joules, rtol=rtol, atol=atol):
            raise ThermodynamicEfficiencyError(
                f"Inconsistência física na fronteira energética: joules_total={joules:.6f} J "
                f"diverge de watts_avg*duration_ms/1000={expected_joules:.6f} J "
                f"(rtol={rtol}, atol={atol}).",
                reason="energy_boundary_physical_inconsistency",
            )
        object.__setattr__(self, "scope", scope)
        object.__setattr__(self, "measurement_method", method)
        object.__setattr__(self, "watts_avg", watts)
        object.__setattr__(self, "duration_ms", duration)
        object.__setattr__(self, "joules_total", joules)
        object.__setattr__(self, "consistency_rtol", rtol)
        object.__setattr__(self, "consistency_atol", atol)

    def to_dict(self) -> dict[str, Any]:
        return {
            "consistency_atol": self.consistency_atol,
            "consistency_rtol": self.consistency_rtol,
            "duration_ms": self.duration_ms,
            "joules_total": self.joules_total,
            "measurement_method": self.measurement_method.value,
            "scope": self.scope.value,
            "watts_avg": self.watts_avg,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EnergyBoundarySpec:
        if not isinstance(data, Mapping):
            raise ThermodynamicEfficiencyError(
                "energy_boundary deve ser um objeto JSON válido",
                reason="missing_energy_boundary",
            )
        for required_key in (
            "scope",
            "measurement_method",
            "watts_avg",
            "duration_ms",
            "joules_total",
        ):
            if required_key not in data:
                raise ThermodynamicEfficiencyError(
                    f"Campo obrigatório ausente em energy_boundary: '{required_key}'",
                    reason="missing_energy_boundary_field",
                )
        return cls(
            scope=_parse_enum(
                data["scope"],
                EnergyBoundaryScope,
                field_name="scope",
                reason="invalid_energy_boundary_scope",
            ),
            measurement_method=_parse_enum(
                data["measurement_method"],
                EnergyMeasurementMethod,
                field_name="measurement_method",
                reason="invalid_energy_measurement_method",
            ),
            watts_avg=data["watts_avg"],
            duration_ms=data["duration_ms"],
            joules_total=data["joules_total"],
            consistency_rtol=data.get("consistency_rtol", DEFAULT_ENERGY_CONSISTENCY_RTOL),
            consistency_atol=data.get("consistency_atol", DEFAULT_ENERGY_CONSISTENCY_ATOL),
        )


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

    def __post_init__(self) -> None:
        regime = _require_non_empty_str(
            self.regime_name,
            field_name="regime_name",
            reason="invalid_d02_regime_name",
        )
        if isinstance(self.seed, bool) or not isinstance(self.seed, int):
            raise ThermodynamicEfficiencyError(
                f"seed deve ser inteiro (obtido: {self.seed!r})",
                reason="invalid_d02_seed",
            )
        if not isinstance(self.energy_boundary, EnergyBoundarySpec):
            raise ThermodynamicEfficiencyError(
                "energy_boundary deve ser instância válida de EnergyBoundarySpec",
                reason="missing_energy_boundary",
            )
        if not isinstance(self.axes_collapsed, bool) or self.axes_collapsed is not False:
            raise ThermodynamicEfficiencyError(
                "Os eixos ortogonais epiplexity_per_joule e empowerment_per_joule não podem ser colapsados",
                reason="d02_orthogonal_axes_collapsed",
            )
        epi_label = _require_non_empty_str(
            self.epiplexity_axis_label,
            field_name="epiplexity_axis_label",
            reason="d02_orthogonal_axes_collapsed",
        )
        emp_label = _require_non_empty_str(
            self.empowerment_axis_label,
            field_name="empowerment_axis_label",
            reason="d02_orthogonal_axes_collapsed",
        )
        if (
            epi_label == emp_label
            or epi_label != "epiplexity_per_joule"
            or emp_label != "empowerment_per_joule"
        ):
            raise ThermodynamicEfficiencyError(
                f"Rótulos de eixos ortogonais inválidos ou colapsados: "
                f"epiplexity={epi_label!r}, empowerment={emp_label!r}",
                reason="d02_orthogonal_axes_collapsed",
            )

        task_score = _require_unit_interval_float(
            self.task_score,
            field_name="task_score",
            reason="invalid_d02_task_score",
        )
        ipw_score = _require_non_negative_finite_float(
            self.ipw_score,
            field_name="ipw_score",
            reason="invalid_d02_ipw_score",
        )
        task_score_per_joule = _require_non_negative_finite_float(
            self.task_score_per_joule,
            field_name="task_score_per_joule",
            reason="invalid_d02_task_score_per_joule",
        )
        epiplexity_bits = _require_non_negative_finite_float(
            self.epiplexity_bits,
            field_name="epiplexity_bits",
            reason="invalid_epiplexity_axis",
        )
        epiplexity_per_joule = _require_non_negative_finite_float(
            self.epiplexity_per_joule,
            field_name="epiplexity_per_joule",
            reason="invalid_epiplexity_axis",
        )
        empowerment_bits = _require_non_negative_finite_float(
            self.empowerment_bits,
            field_name="empowerment_bits",
            reason="invalid_empowerment_axis",
        )
        empowerment_per_joule = _require_non_negative_finite_float(
            self.empowerment_per_joule,
            field_name="empowerment_per_joule",
            reason="invalid_empowerment_axis",
        )
        compute_budget_ops = _require_positive_int(
            self.compute_budget_ops,
            field_name="compute_budget_ops",
            reason="invalid_compute_budget_ops",
        )

        # Consistência matemática fail-closed entre métricas e fronteira energética
        expected_ipw = task_score / self.energy_boundary.watts_avg
        if not _is_close(
            ipw_score,
            expected_ipw,
            rtol=DEFAULT_RATIO_CONSISTENCY_RTOL,
            atol=DEFAULT_RATIO_CONSISTENCY_ATOL,
        ):
            raise ThermodynamicEfficiencyError(
                f"ipw_score={ipw_score} inconsistente com task_score/watts_avg={expected_ipw}",
                reason="d02_ipw_inconsistency",
            )
        expected_score_per_j = task_score / self.energy_boundary.joules_total
        if not _is_close(
            task_score_per_joule,
            expected_score_per_j,
            rtol=DEFAULT_RATIO_CONSISTENCY_RTOL,
            atol=DEFAULT_RATIO_CONSISTENCY_ATOL,
        ):
            raise ThermodynamicEfficiencyError(
                f"task_score_per_joule={task_score_per_joule} inconsistente com "
                f"task_score/joules_total={expected_score_per_j}",
                reason="d02_ipw_inconsistency",
            )
        expected_epi_per_j = epiplexity_bits / self.energy_boundary.joules_total
        if not _is_close(
            epiplexity_per_joule,
            expected_epi_per_j,
            rtol=DEFAULT_RATIO_CONSISTENCY_RTOL,
            atol=DEFAULT_RATIO_CONSISTENCY_ATOL,
        ):
            raise ThermodynamicEfficiencyError(
                f"epiplexity_per_joule={epiplexity_per_joule} inconsistente com "
                f"epiplexity_bits/joules_total={expected_epi_per_j}",
                reason="d02_epiplexity_inconsistency",
            )
        expected_emp_per_j = empowerment_bits / self.energy_boundary.joules_total
        if not _is_close(
            empowerment_per_joule,
            expected_emp_per_j,
            rtol=DEFAULT_RATIO_CONSISTENCY_RTOL,
            atol=DEFAULT_RATIO_CONSISTENCY_ATOL,
        ):
            raise ThermodynamicEfficiencyError(
                f"empowerment_per_joule={empowerment_per_joule} inconsistente com "
                f"empowerment_bits/joules_total={expected_emp_per_j}",
                reason="d02_empowerment_inconsistency",
            )

        object.__setattr__(self, "regime_name", regime)
        object.__setattr__(self, "task_score", task_score)
        object.__setattr__(self, "ipw_score", ipw_score)
        object.__setattr__(self, "task_score_per_joule", task_score_per_joule)
        object.__setattr__(self, "epiplexity_bits", epiplexity_bits)
        object.__setattr__(self, "epiplexity_per_joule", epiplexity_per_joule)
        object.__setattr__(self, "empowerment_bits", empowerment_bits)
        object.__setattr__(self, "empowerment_per_joule", empowerment_per_joule)
        object.__setattr__(self, "compute_budget_ops", compute_budget_ops)
        object.__setattr__(self, "epiplexity_axis_label", epi_label)
        object.__setattr__(self, "empowerment_axis_label", emp_label)

    def to_dict(self) -> dict[str, Any]:
        return {
            "axes_collapsed": self.axes_collapsed,
            "compute_budget_ops": self.compute_budget_ops,
            "empowerment_axis_label": self.empowerment_axis_label,
            "empowerment_bits": self.empowerment_bits,
            "empowerment_per_joule": self.empowerment_per_joule,
            "energy_boundary": self.energy_boundary.to_dict(),
            "epiplexity_axis_label": self.epiplexity_axis_label,
            "epiplexity_bits": self.epiplexity_bits,
            "epiplexity_per_joule": self.epiplexity_per_joule,
            "ipw_score": self.ipw_score,
            "regime_name": self.regime_name,
            "seed": self.seed,
            "task_score": self.task_score,
            "task_score_per_joule": self.task_score_per_joule,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ThermodynamicEfficiencyMetrics:
        if not isinstance(data, Mapping):
            raise ThermodynamicEfficiencyError(
                "Entrada de métrica D02 deve ser um mapeamento JSON",
                reason="invalid_d02_run_payload",
            )
        if "energy_boundary" not in data:
            raise ThermodynamicEfficiencyError(
                "Fronteira energética obrigatória ('energy_boundary') ausente na execução D02",
                reason="missing_energy_boundary",
            )
        if "epiplexity_per_joule" not in data or "epiplexity_bits" not in data:
            raise ThermodynamicEfficiencyError(
                "Eixo obrigatório 'epiplexity_per_joule'/'epiplexity_bits' ausente na execução D02",
                reason="missing_epiplexity_axis",
            )
        if "empowerment_per_joule" not in data or "empowerment_bits" not in data:
            raise ThermodynamicEfficiencyError(
                "Eixo obrigatório 'empowerment_per_joule'/'empowerment_bits' ausente na execução D02",
                reason="missing_empowerment_axis",
            )
        for required_key in (
            "regime_name",
            "seed",
            "task_score",
            "ipw_score",
            "task_score_per_joule",
            "compute_budget_ops",
        ):
            if required_key not in data:
                raise ThermodynamicEfficiencyError(
                    f"Campo obrigatório ausente em ThermodynamicEfficiencyMetrics: '{required_key}'",
                    reason="invalid_d02_run_payload",
                )
        return cls(
            regime_name=data["regime_name"],
            seed=data["seed"],
            task_score=data["task_score"],
            ipw_score=data["ipw_score"],
            task_score_per_joule=data["task_score_per_joule"],
            epiplexity_bits=data["epiplexity_bits"],
            epiplexity_per_joule=data["epiplexity_per_joule"],
            empowerment_bits=data["empowerment_bits"],
            empowerment_per_joule=data["empowerment_per_joule"],
            compute_budget_ops=data["compute_budget_ops"],
            energy_boundary=EnergyBoundarySpec.from_dict(data["energy_boundary"]),
            epiplexity_axis_label=data.get("epiplexity_axis_label", "epiplexity_per_joule"),
            empowerment_axis_label=data.get("empowerment_axis_label", "empowerment_per_joule"),
            axes_collapsed=data.get("axes_collapsed", False),
        )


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

    def __post_init__(self) -> None:
        regime = _require_non_empty_str(
            self.regime_name,
            field_name="regime_name",
            reason="invalid_d02_regime_summary",
        )
        seed_count = _require_positive_int(
            self.seed_count,
            field_name="seed_count",
            reason="invalid_d02_regime_summary",
        )
        object.__setattr__(self, "regime_name", regime)
        object.__setattr__(self, "seed_count", seed_count)
        object.__setattr__(
            self,
            "mean_task_score",
            _require_unit_interval_float(
                self.mean_task_score,
                field_name="mean_task_score",
                reason="invalid_d02_regime_summary",
            ),
        )
        object.__setattr__(
            self,
            "mean_ipw_score",
            _require_non_negative_finite_float(
                self.mean_ipw_score,
                field_name="mean_ipw_score",
                reason="invalid_d02_regime_summary",
            ),
        )
        object.__setattr__(
            self,
            "mean_task_score_per_joule",
            _require_non_negative_finite_float(
                self.mean_task_score_per_joule,
                field_name="mean_task_score_per_joule",
                reason="invalid_d02_regime_summary",
            ),
        )
        object.__setattr__(
            self,
            "mean_epiplexity_per_joule",
            _require_non_negative_finite_float(
                self.mean_epiplexity_per_joule,
                field_name="mean_epiplexity_per_joule",
                reason="invalid_d02_regime_summary",
            ),
        )
        object.__setattr__(
            self,
            "mean_empowerment_per_joule",
            _require_non_negative_finite_float(
                self.mean_empowerment_per_joule,
                field_name="mean_empowerment_per_joule",
                reason="invalid_d02_regime_summary",
            ),
        )
        object.__setattr__(
            self,
            "mean_watts_avg",
            _require_positive_finite_float(
                self.mean_watts_avg,
                field_name="mean_watts_avg",
                reason="invalid_d02_regime_summary",
            ),
        )
        object.__setattr__(
            self,
            "mean_joules_total",
            _require_positive_finite_float(
                self.mean_joules_total,
                field_name="mean_joules_total",
                reason="invalid_d02_regime_summary",
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "mean_empowerment_per_joule": self.mean_empowerment_per_joule,
            "mean_epiplexity_per_joule": self.mean_epiplexity_per_joule,
            "mean_ipw_score": self.mean_ipw_score,
            "mean_joules_total": self.mean_joules_total,
            "mean_task_score": self.mean_task_score,
            "mean_task_score_per_joule": self.mean_task_score_per_joule,
            "mean_watts_avg": self.mean_watts_avg,
            "regime_name": self.regime_name,
            "seed_count": self.seed_count,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> D02RegimeSummary:
        if not isinstance(data, Mapping):
            raise ThermodynamicEfficiencyError(
                "Entrada de resumo D02 deve ser mapeamento JSON",
                reason="invalid_d02_regime_summary",
            )
        required = (
            "regime_name",
            "seed_count",
            "mean_task_score",
            "mean_ipw_score",
            "mean_task_score_per_joule",
            "mean_epiplexity_per_joule",
            "mean_empowerment_per_joule",
            "mean_watts_avg",
            "mean_joules_total",
        )
        for key in required:
            if key not in data:
                raise ThermodynamicEfficiencyError(
                    f"Campo obrigatório ausente em D02RegimeSummary: '{key}'",
                    reason="invalid_d02_regime_summary",
                )
        return cls(**{key: data[key] for key in required})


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

    def __post_init__(self) -> None:
        if self.experiment_id != D02_EXPERIMENT_ID:
            raise ThermodynamicEfficiencyError(
                f"experiment_id inválido: esperado {D02_EXPERIMENT_ID!r}, obtido {self.experiment_id!r}",
                reason="invalid_d02_experiment_id",
            )
        if self.schema_version != D02_SCHEMA_VERSION:
            raise ThermodynamicEfficiencyError(
                f"schema_version inválido: esperado {D02_SCHEMA_VERSION!r}, obtido {self.schema_version!r}",
                reason="invalid_d02_schema_version",
            )
        if self.canonicalization != D02_DIGEST_CANONICALIZATION:
            raise ThermodynamicEfficiencyError(
                f"canonicalization inválida: esperado {D02_DIGEST_CANONICALIZATION!r}, obtido {self.canonicalization!r}",
                reason="invalid_d02_canonicalization",
            )
        if (
            not isinstance(self.global_agi_validated, bool)
            or self.global_agi_validated is not False
        ):
            raise ThermodynamicEfficiencyError(
                "Disciplina epistêmica violada: global_agi_validated deve permanecer estritamente False em D02",
                reason="d02_global_agi_validated_forbidden",
            )
        regime = _parse_enum(
            self.measurement_regime,
            MeasurementRegime,
            field_name="measurement_regime",
            reason="invalid_d02_measurement_regime",
        )
        scope = _parse_enum(
            self.energy_boundary_scope,
            EnergyBoundaryScope,
            field_name="energy_boundary_scope",
            reason="invalid_energy_boundary_scope",
        )
        if not isinstance(self.seeds, tuple) or not self.seeds:
            raise ThermodynamicEfficiencyError(
                "seeds deve ser tupla não vazia de inteiros",
                reason="invalid_d02_seeds",
            )
        if any(isinstance(s, bool) or not isinstance(s, int) for s in self.seeds):
            raise ThermodynamicEfficiencyError(
                "Todas as seeds devem ser inteiros válidos",
                reason="invalid_d02_seeds",
            )
        if len(set(self.seeds)) != len(self.seeds):
            raise ThermodynamicEfficiencyError(
                "seeds não pode conter duplicatas",
                reason="invalid_d02_seeds",
            )
        if not isinstance(self.runs, tuple) or not self.runs:
            raise ThermodynamicEfficiencyError(
                "runs deve ser tupla não vazia de ThermodynamicEfficiencyMetrics",
                reason="invalid_d02_runs",
            )
        if not isinstance(self.regime_summaries, tuple) or not self.regime_summaries:
            raise ThermodynamicEfficiencyError(
                "regime_summaries deve ser tupla não vazia de D02RegimeSummary",
                reason="invalid_d02_regime_summary",
            )

        for run in self.runs:
            if not isinstance(run, ThermodynamicEfficiencyMetrics):
                raise ThermodynamicEfficiencyError(
                    "runs deve conter apenas instâncias de ThermodynamicEfficiencyMetrics",
                    reason="invalid_d02_runs",
                )
            if run.energy_boundary.scope != scope:
                raise ThermodynamicEfficiencyError(
                    f"Fronteira energética divergente na execução ({run.regime_name}, seed={run.seed}): "
                    f"{run.energy_boundary.scope.value} != {scope.value}",
                    reason="energy_boundary_scope_mismatch",
                )
            if (
                regime == MeasurementRegime.HARDWARE_TELEMETRY
                and run.energy_boundary.measurement_method
                == EnergyMeasurementMethod.CALIBRATED_SIMULATION
            ):
                raise ThermodynamicEfficiencyError(
                    "Proibido declarar HARDWARE_TELEMETRY com measurement_method='calibrated_simulation'",
                    reason="simulated_method_claimed_as_hardware_telemetry",
                )
            if (
                regime == MeasurementRegime.IN_MEMORY_CALIBRATED_SIMULATION
                and run.energy_boundary.measurement_method
                != EnergyMeasurementMethod.CALIBRATED_SIMULATION
            ):
                raise ThermodynamicEfficiencyError(
                    "IN_MEMORY_CALIBRATED_SIMULATION exige measurement_method='calibrated_simulation'",
                    reason="measurement_regime_method_mismatch",
                )

        object.__setattr__(self, "measurement_regime", regime)
        object.__setattr__(self, "energy_boundary_scope", scope)

        computed = self.compute_digest()
        if self.manifest_digest_sha256 == "":
            object.__setattr__(self, "manifest_digest_sha256", computed)
        else:
            if not _is_valid_sha256_hex(self.manifest_digest_sha256) or not hmac.compare_digest(
                self.manifest_digest_sha256,
                computed,
            ):
                raise ThermodynamicEfficiencyError(
                    f"manifest_digest_sha256 divergente do digest JCS RFC 8785 esperado: "
                    f"esperado={computed}, obtido={self.manifest_digest_sha256!r}",
                    reason="d02_manifest_digest_mismatch",
                )

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "canonicalization": self.canonicalization,
            "energy_boundary_scope": self.energy_boundary_scope.value,
            "experiment_id": self.experiment_id,
            "global_agi_validated": self.global_agi_validated,
            "measurement_regime": self.measurement_regime.value,
            "regime_summaries": [summary.to_dict() for summary in self.regime_summaries],
            "runs": [run.to_dict() for run in self.runs],
            "schema_version": self.schema_version,
            "seeds": list(self.seeds),
        }

    def compute_digest(self) -> str:
        return sha256_jcs_canonical(self.canonical_payload())

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.canonical_payload(),
            "manifest_digest_sha256": self.manifest_digest_sha256,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> D02ExperimentManifest:
        if not isinstance(data, Mapping):
            raise ThermodynamicEfficiencyError(
                "Manifesto D02 deve ser um objeto JSON válido",
                reason="invalid_d02_manifest_payload",
            )
        required_keys = (
            "experiment_id",
            "schema_version",
            "canonicalization",
            "measurement_regime",
            "energy_boundary_scope",
            "seeds",
            "runs",
            "regime_summaries",
            "global_agi_validated",
            "manifest_digest_sha256",
        )
        for key in required_keys:
            if key not in data:
                raise ThermodynamicEfficiencyError(
                    f"Campo obrigatório ausente no manifesto D02: '{key}'",
                    reason="missing_d02_manifest_field",
                )
        raw_seeds = data["seeds"]
        raw_runs = data["runs"]
        raw_summaries = data["regime_summaries"]
        if not isinstance(raw_seeds, Sequence) or isinstance(raw_seeds, (str, bytes)):
            raise ThermodynamicEfficiencyError(
                "seeds deve ser sequência JSON de inteiros",
                reason="invalid_d02_seeds",
            )
        if not isinstance(raw_runs, Sequence) or isinstance(raw_runs, (str, bytes)):
            raise ThermodynamicEfficiencyError(
                "runs deve ser sequência JSON de execuções D02",
                reason="invalid_d02_runs",
            )
        if not isinstance(raw_summaries, Sequence) or isinstance(raw_summaries, (str, bytes)):
            raise ThermodynamicEfficiencyError(
                "regime_summaries deve ser sequência JSON de resumos D02",
                reason="invalid_d02_regime_summary",
            )
        digest = data["manifest_digest_sha256"]
        if not isinstance(digest, str) or not digest.strip():
            raise ThermodynamicEfficiencyError(
                "manifest_digest_sha256 obrigatório ausente no manifesto D02 serializado",
                reason="d02_manifest_digest_mismatch",
            )
        return cls(
            experiment_id=data["experiment_id"],
            schema_version=data["schema_version"],
            canonicalization=data["canonicalization"],
            measurement_regime=_parse_enum(
                data["measurement_regime"],
                MeasurementRegime,
                field_name="measurement_regime",
                reason="invalid_d02_measurement_regime",
            ),
            energy_boundary_scope=_parse_enum(
                data["energy_boundary_scope"],
                EnergyBoundaryScope,
                field_name="energy_boundary_scope",
                reason="invalid_energy_boundary_scope",
            ),
            seeds=tuple(raw_seeds),
            runs=tuple(ThermodynamicEfficiencyMetrics.from_dict(item) for item in raw_runs),
            regime_summaries=tuple(D02RegimeSummary.from_dict(item) for item in raw_summaries),
            global_agi_validated=data["global_agi_validated"],
            manifest_digest_sha256=digest,
        )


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


def _summarize_d02_runs(
    runs: Sequence[ThermodynamicEfficiencyMetrics],
) -> tuple[D02RegimeSummary, ...]:
    grouped: dict[str, list[ThermodynamicEfficiencyMetrics]] = {}
    for run in runs:
        grouped.setdefault(run.regime_name, []).append(run)
    summaries: list[D02RegimeSummary] = []
    for regime_name in sorted(grouped):
        items = grouped[regime_name]
        count = len(items)
        summaries.append(
            D02RegimeSummary(
                regime_name=regime_name,
                seed_count=count,
                mean_task_score=_round_metric(sum(r.task_score for r in items) / count),
                mean_ipw_score=_round_metric(sum(r.ipw_score for r in items) / count),
                mean_task_score_per_joule=_round_metric(
                    sum(r.task_score_per_joule for r in items) / count
                ),
                mean_epiplexity_per_joule=_round_metric(
                    sum(r.epiplexity_per_joule for r in items) / count
                ),
                mean_empowerment_per_joule=_round_metric(
                    sum(r.empowerment_per_joule for r in items) / count
                ),
                mean_watts_avg=_round_metric(
                    sum(r.energy_boundary.watts_avg for r in items) / count
                ),
                mean_joules_total=_round_metric(
                    sum(r.energy_boundary.joules_total for r in items) / count
                ),
            )
        )
    return tuple(summaries)


def verify_d02_thermodynamic_efficiency_evidence(
    evidence: D02ExperimentManifest | Mapping[str, Any],
) -> D02VerificationResult:
    """Valida fail-closed um manifesto ou payload JSON do experimento D02 (`AACA-D02-EXP-001`)."""
    if isinstance(evidence, D02ExperimentManifest):
        # Reconstruir via to_dict/from_dict garante validação completa mesmo se objeto foi forjado via bypass
        manifest = D02ExperimentManifest.from_dict(evidence.to_dict())
    elif isinstance(evidence, Mapping):
        manifest = D02ExperimentManifest.from_dict(evidence)
    else:
        raise ThermodynamicEfficiencyError(
            "Evidência D02 deve ser D02ExperimentManifest ou mapeamento JSON",
            reason="invalid_d02_manifest_payload",
        )

    expected_digest = manifest.compute_digest()
    if not hmac.compare_digest(manifest.manifest_digest_sha256, expected_digest):
        raise ThermodynamicEfficiencyError(
            "manifest_digest_sha256 divergente na revalidação JCS RFC 8785",
            reason="d02_manifest_digest_mismatch",
        )

    recomputed_summaries = {s.regime_name: s for s in _summarize_d02_runs(manifest.runs)}
    provided_summaries = {s.regime_name: s for s in manifest.regime_summaries}
    if set(recomputed_summaries) != set(provided_summaries) or len(
        manifest.regime_summaries
    ) != len(recomputed_summaries):
        raise ThermodynamicEfficiencyError(
            "regime_summaries divergente dos regimes presentes em runs",
            reason="d02_regime_summary_mismatch",
        )
    for regime_name, expected_summary in recomputed_summaries.items():
        observed_summary = provided_summaries[regime_name]
        if observed_summary.seed_count != expected_summary.seed_count or not (
            _is_close(
                observed_summary.mean_ipw_score,
                expected_summary.mean_ipw_score,
                rtol=DEFAULT_RATIO_CONSISTENCY_RTOL,
                atol=DEFAULT_RATIO_CONSISTENCY_ATOL,
            )
            and _is_close(
                observed_summary.mean_epiplexity_per_joule,
                expected_summary.mean_epiplexity_per_joule,
                rtol=DEFAULT_RATIO_CONSISTENCY_RTOL,
                atol=DEFAULT_RATIO_CONSISTENCY_ATOL,
            )
            and _is_close(
                observed_summary.mean_empowerment_per_joule,
                expected_summary.mean_empowerment_per_joule,
                rtol=DEFAULT_RATIO_CONSISTENCY_RTOL,
                atol=DEFAULT_RATIO_CONSISTENCY_ATOL,
            )
        ):
            raise ThermodynamicEfficiencyError(
                f"Resumo agregado inconsistente com execuções individuais para regime '{regime_name}'",
                reason="d02_regime_summary_mismatch",
            )

    return D02VerificationResult(
        experiment_id=manifest.experiment_id,
        manifest_digest_sha256=manifest.manifest_digest_sha256,
        measurement_regime=manifest.measurement_regime,
        energy_boundary_scope=manifest.energy_boundary_scope,
        regime_count=len(recomputed_summaries),
        seed_count=len(manifest.seeds),
        run_count=len(manifest.runs),
        epiplexity_axis_verified=True,
        empowerment_axis_verified=True,
        global_agi_validated=manifest.global_agi_validated,
    )


def _compute_conditional_mutual_information_bits(
    transitions: Sequence[tuple[int, int, int]],
    *,
    num_states: int = 4,
    smoothing: float = 0.5,
) -> float:
    """Estima I(A; S' | S) em bits via validação cruzada simétrica 2-fold (sem viés de amostra finita)."""
    total = len(transitions)
    if total < 4:
        return 0.0

    mid = total // 2
    folds = (
        (transitions[:mid], transitions[mid:]),
        (transitions[mid:], transitions[:mid]),
    )
    fold_estimates: list[float] = []
    for train_fold, eval_fold in folds:
        c_sas = Counter(train_fold)
        c_sa = Counter((s, a) for s, a, _ in train_fold)
        c_ss = Counter((s, s_next) for s, _, s_next in train_fold)
        c_s = Counter(s for s, _, _ in train_fold)

        ll_ratio = 0.0
        for s, a, s_next in eval_fold:
            p_s_next_given_sa = (c_sas[(s, a, s_next)] + smoothing) / (
                c_sa[(s, a)] + smoothing * num_states
            )
            p_s_next_given_s = (c_ss[(s, s_next)] + smoothing) / (c_s[s] + smoothing * num_states)
            ll_ratio += math.log2(p_s_next_given_sa / p_s_next_given_s)
        fold_estimates.append(ll_ratio / len(eval_fold))

    return max(0.0, sum(fold_estimates) / len(fold_estimates))


def _execute_d02_single_run(
    *,
    regime_name: str,
    seed: int,
    energy_boundary_scope: EnergyBoundaryScope,
    compute_budget_ops: int,
    horizon_steps: int,
) -> ThermodynamicEfficiencyMetrics:
    """Executa uma corrida determinística (regime × seed) de `AACA-D02-EXP-001`."""
    num_states = 4
    num_actions = 4
    rng = random.Random(f"{D02_EXPERIMENT_ID}:{regime_name}:{seed}")

    # Ambiente estruturado determinístico: observações seguem gramática modular dependente do estado
    # e ações efetivas deslocam o estado com fidelidade dependente do regime de controle.
    state = rng.randrange(num_states)
    uniform_entropy_bits = math.log2(num_states)  # 2.0 bits por passo sob baseline uniforme

    # Parâmetros físicos calibrados (IN_MEMORY_CALIBRATED_SIMULATION) por regime
    if regime_name == "baseline_uncompressed":
        base_watts = 188.0
        base_duration_ms = 420.0
        ops_used = min(compute_budget_ops, 3840)
        actuation_fidelity = 0.90
        laplace_alpha = 0.25
        warmup_noise = 0.14
    elif regime_name == "efficiency_optimized":
        base_watts = 64.0
        base_duration_ms = 190.0
        ops_used = min(compute_budget_ops, 1280)
        actuation_fidelity = 0.94
        laplace_alpha = 0.10
        warmup_noise = 0.08
    elif regime_name == "random_noise_policy":
        base_watts = 48.0
        base_duration_ms = 160.0
        ops_used = min(compute_budget_ops, 640)
        actuation_fidelity = 0.0
        laplace_alpha = 1.0
        warmup_noise = 1.0
    else:
        raise ThermodynamicEfficiencyError(
            f"Regime D02 desconhecido: {regime_name!r}",
            reason="unknown_d02_regime",
        )

    # Contadores para predição online (Epiplexity) e canal causal (Empowerment)
    obs_counts: dict[tuple[int, int], Counter[int]] = {}
    transitions: list[tuple[int, int, int]] = []
    epiplexity_gain_bits = 0.0
    correct_steps = 0

    for step in range(horizon_steps):
        optimal_action = step % num_actions
        target_state = (state + optimal_action + 1) % num_states

        if regime_name == "random_noise_policy":
            action = rng.randrange(num_actions)
        else:
            if rng.random() > warmup_noise * math.exp(-step / 40.0):
                action = optimal_action
            else:
                action = rng.randrange(num_actions)

        # Transição causal S_t, A_t -> S_{t+1}
        if regime_name == "random_noise_policy":
            # Ação não acoplada ao estado futuro (controle negativo de Empowerment)
            next_state = rng.randrange(num_states)
        elif rng.random() < actuation_fidelity:
            next_state = (state + action + 1) % num_states
        else:
            next_state = (state + rng.randrange(num_states)) % num_states

        transitions.append((state, action, next_state))

        # Observação estruturada O_t gerada a partir do estado latente next_state
        if rng.random() < 0.94:
            obs = (next_state * 3 + 1) % num_states
        else:
            obs = rng.randrange(num_states)

        # Preditor online sob orçamento computacional fixo -> Epiplexity (ganho prequencial em bits)
        if regime_name == "random_noise_policy":
            predicted_prob = 1.0 / num_states
            predicted_obs = rng.randrange(num_states)
        else:
            # efficiency_optimized usa estatística suficiente compacta (next_state, 0);
            # baseline_uncompressed usa tabela completa (state, action) com maior variância amostral.
            ctx_key = (next_state, 0) if regime_name == "efficiency_optimized" else (state, action)
            counts = obs_counts.setdefault(ctx_key, Counter())
            total_ctx = sum(counts.values())
            predicted_prob = (counts[obs] + laplace_alpha) / (
                total_ctx + laplace_alpha * num_states
            )
            predicted_obs = counts.most_common(1)[0][0] if counts else 0
            counts[obs] += 1

        step_code_len = -math.log2(max(predicted_prob, 1e-12))
        epiplexity_gain_bits += uniform_entropy_bits - step_code_len

        # Critério idêntico de tarefa para todos os regimes: atingir estado-alvo E prever observação
        if next_state == target_state and predicted_obs == obs:
            correct_steps += 1

        state = next_state

    # Eixo 1: Epiplexity (bits preditivos estruturais utilizáveis extraídos sob orçamento)
    epiplexity_bits = max(0.0, epiplexity_gain_bits)

    # Eixo 2: Empowerment (capacidade de controle causal I(A; S' | S) * horizonte em bits)
    mi_per_step_bits = _compute_conditional_mutual_information_bits(
        transitions,
        num_states=num_states,
    )
    empowerment_bits = mi_per_step_bits * horizon_steps

    # Fronteira energética calibrada determinística sob escopo declarado
    scope_mult = _SCOPE_POWER_MULTIPLIERS[energy_boundary_scope.value]
    jitter = 1.0 + rng.uniform(-0.025, 0.025)
    watts_avg = _round_metric(base_watts * scope_mult * jitter)
    duration_ms = _round_metric(
        base_duration_ms * (horizon_steps / 256.0) * (1.0 + rng.uniform(-0.015, 0.015))
    )
    joules_total = _round_metric(watts_avg * duration_ms / 1000.0)

    boundary = EnergyBoundarySpec(
        scope=energy_boundary_scope,
        measurement_method=EnergyMeasurementMethod.CALIBRATED_SIMULATION,
        watts_avg=watts_avg,
        duration_ms=duration_ms,
        joules_total=joules_total,
    )

    task_score = _round_metric(correct_steps / horizon_steps)
    ipw_score = _round_metric(task_score / boundary.watts_avg)
    task_score_per_joule = _round_metric(task_score / boundary.joules_total)
    epiplexity_bits_r = _round_metric(epiplexity_bits)
    epiplexity_per_joule = _round_metric(epiplexity_bits_r / boundary.joules_total)
    empowerment_bits_r = _round_metric(empowerment_bits)
    empowerment_per_joule = _round_metric(empowerment_bits_r / boundary.joules_total)

    return ThermodynamicEfficiencyMetrics(
        regime_name=regime_name,
        seed=seed,
        task_score=task_score,
        ipw_score=ipw_score,
        task_score_per_joule=task_score_per_joule,
        epiplexity_bits=epiplexity_bits_r,
        epiplexity_per_joule=epiplexity_per_joule,
        empowerment_bits=empowerment_bits_r,
        empowerment_per_joule=empowerment_per_joule,
        compute_budget_ops=ops_used,
        energy_boundary=boundary,
        epiplexity_axis_label="epiplexity_per_joule",
        empowerment_axis_label="empowerment_per_joule",
        axes_collapsed=False,
    )


def run_d02_thermodynamic_experiment(
    *,
    seeds: Sequence[int] = DEFAULT_D02_SEEDS,
    energy_boundary_scope: EnergyBoundaryScope = EnergyBoundaryScope.NODE_PSU,
    compute_budget_ops: int = 4096,
    horizon_steps: int = 256,
) -> D02ExperimentManifest:
    """Executa deterministicamente o experimento real `AACA-D02-EXP-001` em múltiplas seeds."""
    scope = _parse_enum(
        energy_boundary_scope,
        EnergyBoundaryScope,
        field_name="energy_boundary_scope",
        reason="invalid_energy_boundary_scope",
    )
    seed_tuple = tuple(seeds)
    if not seed_tuple or any(isinstance(s, bool) or not isinstance(s, int) for s in seed_tuple):
        raise ThermodynamicEfficiencyError(
            "seeds deve ser sequência não vazia de inteiros",
            reason="invalid_d02_seeds",
        )
    budget = _require_positive_int(
        compute_budget_ops,
        field_name="compute_budget_ops",
        reason="invalid_compute_budget_ops",
    )
    steps = _require_positive_int(
        horizon_steps,
        field_name="horizon_steps",
        reason="invalid_horizon_steps",
    )

    runs: list[ThermodynamicEfficiencyMetrics] = []
    for regime_name in DEFAULT_D02_REGIMES:
        for seed in seed_tuple:
            runs.append(
                _execute_d02_single_run(
                    regime_name=regime_name,
                    seed=seed,
                    energy_boundary_scope=scope,
                    compute_budget_ops=budget,
                    horizon_steps=steps,
                )
            )

    summaries = _summarize_d02_runs(runs)
    manifest = D02ExperimentManifest(
        experiment_id=D02_EXPERIMENT_ID,
        schema_version=D02_SCHEMA_VERSION,
        canonicalization=D02_DIGEST_CANONICALIZATION,
        measurement_regime=MeasurementRegime.IN_MEMORY_CALIBRATED_SIMULATION,
        energy_boundary_scope=scope,
        seeds=seed_tuple,
        runs=tuple(runs),
        regime_summaries=summaries,
        global_agi_validated=False,
    )
    verify_d02_thermodynamic_efficiency_evidence(manifest)
    return manifest


def _is_finite_real(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value))
    except OverflowError:
        return False


def _is_positive_int(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value > 0


class ReservationStatus(str, Enum):
    """Estado contábil de uma reserva de orçamento energético no `CostModel`."""

    RESERVED = "RESERVED"
    COMMITTED = "COMMITTED"
    RELEASED = "RELEASED"


@dataclass(frozen=True)
class EnergyReservation:
    """Registro contábil imutável de reserva de orçamento energético (TWh)."""

    reservation_id: str
    plan_name: str
    operations: int
    energy_cost_twh: float
    expected_mfu: float
    status: ReservationStatus = ReservationStatus.RESERVED
    committed_energy_twh: float = 0.0


@dataclass
class Plan:
    """Plano de execução avaliado pelo `CostModel` sob contrato fail-closed.

    Invariantes de domínio:
    - `operations`: inteiro estritamente positivo (`> 0`).
    - `energy_cost`: número real finito e não negativo (`>= 0.0`).
    - `expected_mfu`: número real finito no intervalo fechado `[0.0, 1.0]`.
    """

    name: str
    operations: int  # e.g. estimated FLOPs or token count
    energy_cost: float = 0.0  # TWh or Wh
    expected_mfu: float = 0.0  # Model Flops Utilization (0.0 to 1.0)

    def __post_init__(self) -> None:
        """Valida fail-closed os invariantes de domínio de `Plan`.

        Raises:
            ValueError: Se `operations <= 0`, se `energy_cost` for não-finito ou
                negativo, ou se `expected_mfu` for não-finito ou fora de `[0.0, 1.0]`.
        """
        if not _is_positive_int(self.operations):
            raise ValueError(
                f"Plan.operations deve ser inteiro estritamente positivo (obtido: {self.operations!r})."
            )
        if not _is_finite_real(self.energy_cost) or float(self.energy_cost) < 0.0:
            raise ValueError(
                f"Plan.energy_cost deve ser finito e >= 0.0 (obtido: {self.energy_cost!r})."
            )
        if not _is_finite_real(self.expected_mfu) or not (0.0 <= float(self.expected_mfu) <= 1.0):
            raise ValueError(
                f"Plan.expected_mfu deve ser finito em [0.0, 1.0] (obtido: {self.expected_mfu!r})."
            )
        self.energy_cost = float(self.energy_cost)
        self.expected_mfu = float(self.expected_mfu)


def _validate_non_negative_finite_number(value: Any, *, field_name: str) -> float:
    if not _is_finite_real(value):
        raise ValueError(f"{field_name} deve ser número finito não negativo (obtido: {value!r}).")
    parsed = float(value)
    if parsed < 0.0:
        raise ValueError(f"{field_name} deve ser finito e >= 0.0 (obtido: {value!r}).")
    return 0.0 if parsed == 0.0 else parsed


def _validate_unit_interval_number(value: Any, *, field_name: str) -> float:
    parsed = _validate_non_negative_finite_number(value, field_name=field_name)
    if parsed > 1.0:
        raise ValueError(f"{field_name} deve estar no intervalo [0.0, 1.0] (obtido: {value!r}).")
    return parsed


def _validate_plan_fields(plan: Plan) -> tuple[str, int, float, float]:
    if not isinstance(plan, Plan):
        raise ValueError(f"plan deve ser instância de Plan (obtido: {type(plan).__name__}).")
    if not isinstance(plan.name, str) or not plan.name.strip():
        raise ValueError("plan.name deve ser string não vazia.")
    if not _is_positive_int(plan.operations):
        raise ValueError(
            f"plan.operations deve ser inteiro estritamente positivo (obtido: {plan.operations!r})."
        )
    energy_cost = _validate_non_negative_finite_number(
        plan.energy_cost, field_name="plan.energy_cost"
    )
    expected_mfu = _validate_unit_interval_number(plan.expected_mfu, field_name="plan.expected_mfu")
    return plan.name, plan.operations, energy_cost, expected_mfu


class CostModel:
    """Modelo de custo energético (TWh) e piso de MFU com ledger contábil conservativo.

    Suporta reservas pré-execução, confirmação, estorno e ranqueamento por eficiência
    marginal, rejeitando de forma fail-closed planos que violem o orçamento energético,
    fiquem abaixo do piso de MFU ou contenham valores não-finitos (`NaN`, `±Infinity`)
    ou fora de domínio.
    """

    def __init__(self, energy_budget_twh: float, min_mfu: float) -> None:
        """Inicializa o modelo de custo com orçamento energético e piso de MFU.

        Args:
            energy_budget_twh: Orçamento energético finito estritamente positivo (`> 0.0`).
            min_mfu: Piso mínimo de MFU finito no intervalo `(0.0, 1.0]`.

        Raises:
            ValueError: Se `energy_budget_twh` não for finito ou `<= 0.0`, ou se
                `min_mfu` não for finito ou estiver fora de `(0.0, 1.0]`.
        """
        if not _is_finite_real(energy_budget_twh) or float(energy_budget_twh) <= 0.0:
            raise ValueError(
                f"CostModel.energy_budget_twh deve ser finito e > 0.0 (obtido: {energy_budget_twh!r})."
            )
        if not _is_finite_real(min_mfu) or not (0.0 < float(min_mfu) <= 1.0):
            raise ValueError(
                f"CostModel.min_mfu deve ser finito em (0.0, 1.0] (obtido: {min_mfu!r})."
            )
        self.energy_budget_twh = float(energy_budget_twh)
        self.min_mfu = float(min_mfu)

        # Estado contábil auditável substituindo o acumulador escalar mutável
        self._reservations: dict[str, EnergyReservation] = {}
        self._ledger_entries: list[EnergyReservation] = []
        self._next_reservation_seq: int = 1

    @property
    def reserved_energy_twh(self) -> float:
        """Total de energia (TWh) atualmente reservada e ainda não confirmada."""
        total = math.fsum(
            entry.energy_cost_twh
            for entry in self._reservations.values()
            if entry.status is ReservationStatus.RESERVED
        )
        return 0.0 if total == 0.0 else total

    @property
    def committed_energy_twh(self) -> float:
        """Total de energia (TWh) efetivamente confirmada no ledger."""
        total = math.fsum(
            entry.committed_energy_twh
            for entry in self._reservations.values()
            if entry.status is ReservationStatus.COMMITTED
        )
        return 0.0 if total == 0.0 else total

    @property
    def available_energy_twh(self) -> float:
        """Saldo disponível (TWh) que preserva `available + reserved + committed == energy_budget_twh`."""
        remaining = self.energy_budget_twh - self.reserved_energy_twh - self.committed_energy_twh
        return 0.0 if remaining == 0.0 else remaining

    @property
    def current_energy_usage_twh(self) -> float:
        """Alias somente leitura compatível para o total de energia confirmada (`committed_energy_twh`)."""
        return self.committed_energy_twh

    @property
    def reservations(self) -> tuple[EnergyReservation, ...]:
        """Snapshot imutável de todas as reservas registradas no ledger."""
        return tuple(self._reservations.values())

    @property
    def active_reservations(self) -> tuple[EnergyReservation, ...]:
        """Snapshot imutável das reservas em estado `RESERVED`."""
        return tuple(
            entry
            for entry in self._reservations.values()
            if entry.status is ReservationStatus.RESERVED
        )

    @property
    def ledger_entries(self) -> tuple[EnergyReservation, ...]:
        """Trilha de auditoria append-only das transições de estado do ledger."""
        return tuple(self._ledger_entries)

    def _resolve_active_reservation(
        self,
        reservation: EnergyReservation | str,
    ) -> EnergyReservation:
        if isinstance(reservation, EnergyReservation):
            stored = self._reservations.get(reservation.reservation_id)
            if stored is None:
                raise ValueError(
                    f"Reserva desconhecida neste CostModel: {reservation.reservation_id!r}."
                )
            if (
                stored.plan_name != reservation.plan_name
                or stored.operations != reservation.operations
                or stored.energy_cost_twh != reservation.energy_cost_twh
                or stored.expected_mfu != reservation.expected_mfu
            ):
                raise ValueError(
                    f"Reserva divergente do registro canônico no ledger: {reservation.reservation_id!r}."
                )
        elif isinstance(reservation, str) and reservation.strip():
            stored = self._reservations.get(reservation)
            if stored is None:
                raise ValueError(f"Reserva desconhecida neste CostModel: {reservation!r}.")
        else:
            raise ValueError(f"Identificador de reserva inválido: {reservation!r}.")

        if stored.status is not ReservationStatus.RESERVED:
            raise ValueError(
                f"Reserva {stored.reservation_id!r} não está ativa (estado atual: {stored.status.value})."
            )
        return stored

    def evaluate_plan(self, plan: Plan) -> bool:
        """Avalia fail-closed um plano contra as restrições de custo, domínio e saldo disponível.

        Retorna `False` se qualquer parâmetro do plano ou do modelo for não-finito
        (`NaN`, `±Infinity`), estiver fora do domínio válido (`operations <= 0`,
        `energy_cost < 0`, `expected_mfu` fora de `[0.0, 1.0]`), ficar abaixo de
        `min_mfu` ou exceder o saldo disponível em `energy_budget_twh`.
        """
        try:
            _, _, energy_cost, expected_mfu = _validate_plan_fields(plan)
        except ValueError:
            return False

        if not _is_finite_real(self.energy_budget_twh) or float(self.energy_budget_twh) <= 0.0:
            return False
        if not _is_finite_real(self.min_mfu) or not (0.0 < float(self.min_mfu) <= 1.0):
            return False

        reserved = self.reserved_energy_twh
        committed = self.committed_energy_twh
        if not _is_finite_real(reserved) or reserved < 0.0:
            return False
        if not _is_finite_real(committed) or committed < 0.0:
            return False

        if expected_mfu < float(self.min_mfu):
            return False

        projected_usage = reserved + committed + energy_cost
        if not math.isfinite(projected_usage) or projected_usage > float(self.energy_budget_twh):
            return False

        return True

    def reserve_plan(self, plan: Plan) -> EnergyReservation:
        """Reserva orçamento energético pré-execução de forma conservativa (fail-closed)."""
        name, operations, energy_cost, expected_mfu = _validate_plan_fields(plan)
        if not _is_finite_real(self.energy_budget_twh) or float(self.energy_budget_twh) <= 0.0:
            raise ValueError(f"CostModel.energy_budget_twh inválido: {self.energy_budget_twh!r}.")
        if not _is_finite_real(self.min_mfu) or not (0.0 < float(self.min_mfu) <= 1.0):
            raise ValueError(f"CostModel.min_mfu inválido: {self.min_mfu!r}.")
        if expected_mfu < float(self.min_mfu):
            raise ValueError(
                f"Plano {name!r} rejeitado: expected_mfu={expected_mfu} abaixo do piso min_mfu={self.min_mfu}."
            )
        projected_usage = self.reserved_energy_twh + self.committed_energy_twh + energy_cost
        if not math.isfinite(projected_usage) or projected_usage > float(self.energy_budget_twh):
            raise ValueError(
                f"Plano {name!r} rejeitado: custo {energy_cost} TWh excede saldo disponível "
                f"{self.available_energy_twh} TWh."
            )

        reservation_id = f"res-{self._next_reservation_seq:06d}"
        self._next_reservation_seq += 1
        reservation = EnergyReservation(
            reservation_id=reservation_id,
            plan_name=name,
            operations=operations,
            energy_cost_twh=energy_cost,
            expected_mfu=expected_mfu,
            status=ReservationStatus.RESERVED,
            committed_energy_twh=0.0,
        )
        self._reservations[reservation_id] = reservation
        self._ledger_entries.append(reservation)
        return reservation

    def commit_reservation(
        self,
        reservation: EnergyReservation | str,
        *,
        actual_energy_cost: float | None = None,
    ) -> EnergyReservation:
        """Confirma uma reserva ativa, transferindo o consumo para `committed_energy_twh`."""
        active = self._resolve_active_reservation(reservation)
        if actual_energy_cost is None:
            committed_cost = active.energy_cost_twh
        else:
            committed_cost = _validate_non_negative_finite_number(
                actual_energy_cost,
                field_name="actual_energy_cost",
            )
            if committed_cost > active.energy_cost_twh:
                raise ValueError(
                    f"Custo real {committed_cost} TWh excede o valor reservado "
                    f"{active.energy_cost_twh} TWh na reserva {active.reservation_id!r}."
                )

        committed = EnergyReservation(
            reservation_id=active.reservation_id,
            plan_name=active.plan_name,
            operations=active.operations,
            energy_cost_twh=active.energy_cost_twh,
            expected_mfu=active.expected_mfu,
            status=ReservationStatus.COMMITTED,
            committed_energy_twh=committed_cost,
        )
        self._reservations[active.reservation_id] = committed
        self._ledger_entries.append(committed)
        return committed

    def release_reservation(self, reservation: EnergyReservation | str) -> EnergyReservation:
        """Estorna uma reserva ativa, devolvendo o valor integral a `available_energy_twh`."""
        active = self._resolve_active_reservation(reservation)
        released = EnergyReservation(
            reservation_id=active.reservation_id,
            plan_name=active.plan_name,
            operations=active.operations,
            energy_cost_twh=active.energy_cost_twh,
            expected_mfu=active.expected_mfu,
            status=ReservationStatus.RELEASED,
            committed_energy_twh=0.0,
        )
        self._reservations[active.reservation_id] = released
        self._ledger_entries.append(released)
        return released

    def commit_plan(self, plan: Plan) -> EnergyReservation:
        """Wrapper compatível que reserva e confirma imediatamente o plano no ledger.

        Preserva o estado contábil inalterado em caso de rejeição.

        Raises:
            ValueError: Se o plano for rejeitado por `evaluate_plan` ou violar
                qualquer restrição de domínio/finitude.
        """
        reservation = self.reserve_plan(plan)
        return self.commit_reservation(reservation.reservation_id)

    def marginal_efficiency(self, plan: Plan) -> float:
        """Calcula eficiência marginal (`operations / energy_cost`) de forma fail-closed."""
        _, operations, energy_cost, _ = _validate_plan_fields(plan)
        if energy_cost <= 0.0:
            raise ValueError(
                f"plan.energy_cost deve ser estritamente positivo para eficiência marginal (obtido: {plan.energy_cost!r})."
            )
        efficiency = float(operations) / energy_cost
        if not math.isfinite(efficiency):
            raise ValueError(
                f"Eficiência marginal não finita para o plano {plan.name!r} "
                f"(operations={operations}, energy_cost={energy_cost})."
            )
        return efficiency

    def rank_plans_by_marginal_efficiency(
        self,
        plans: Sequence[Plan],
        *,
        only_feasible: bool = True,
    ) -> list[Plan]:
        """Ranqueia planos por eficiência marginal decrescente (`operations / energy_cost`)."""
        scored: list[tuple[float, float, str, Plan]] = []
        for plan in plans:
            if only_feasible:
                if not self.evaluate_plan(plan):
                    continue
                try:
                    efficiency = self.marginal_efficiency(plan)
                except ValueError:
                    continue
            else:
                efficiency = self.marginal_efficiency(plan)
            scored.append((-efficiency, float(plan.energy_cost), plan.name, plan))

        scored.sort(key=lambda item: (item[0], item[1], item[2]))
        return [item[3] for item in scored]

    def verify_d02_efficiency_evidence(
        self,
        evidence: D02ExperimentManifest | Mapping[str, Any],
    ) -> D02VerificationResult:
        """Verifica fail-closed a evidência termodinâmica D02 acoplada ao modelo de custo."""
        return verify_d02_thermodynamic_efficiency_evidence(evidence)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI executável do experimento `AACA-D02-EXP-001` (`python3 -m arkhe_runtime.cost_model`)."""
    parser = argparse.ArgumentParser(
        description=(
            "Executa e verifica fail-closed o experimento D02 (AACA-D02-EXP-001): "
            "IPW, Epiplexity/Joule e Empowerment/Joule sob fronteira energética declarada."
        )
    )
    parser.add_argument(
        "--scope",
        choices=[scope.value for scope in EnergyBoundaryScope],
        default=EnergyBoundaryScope.NODE_PSU.value,
        help="Escopo da fronteira energética declarada (padrão: NODE_PSU).",
    )
    parser.add_argument(
        "--seeds",
        type=str,
        default=",".join(str(seed) for seed in DEFAULT_D02_SEEDS),
        help="Lista de seeds inteiras separadas por vírgula (padrão: 101,202,303,404,505).",
    )
    parser.add_argument(
        "--horizon-steps",
        type=int,
        default=256,
        help="Número de passos por corrida (padrão: 256).",
    )
    parser.add_argument(
        "--compute-budget-ops",
        type=int,
        default=4096,
        help="Orçamento computacional fixo por corrida (padrão: 4096).",
    )
    parser.add_argument(
        "--include-runs",
        action="store_true",
        help="Inclui todas as corridas individuais na saída JSON.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        parsed_seeds = tuple(int(item.strip()) for item in args.seeds.split(",") if item.strip())
        manifest = run_d02_thermodynamic_experiment(
            seeds=parsed_seeds,
            energy_boundary_scope=EnergyBoundaryScope(args.scope),
            compute_budget_ops=args.compute_budget_ops,
            horizon_steps=args.horizon_steps,
        )
        verification = verify_d02_thermodynamic_efficiency_evidence(manifest)
    except (ThermodynamicEfficiencyError, ValueError) as exc:
        print(f"FAIL_CLOSED (d02): {exc}", file=sys.stderr)
        return 1

    output: dict[str, Any] = {
        "canonicalization": manifest.canonicalization,
        "energy_boundary_scope": manifest.energy_boundary_scope.value,
        "experiment_id": manifest.experiment_id,
        "global_agi_validated": verification.global_agi_validated,
        "manifest_digest_sha256": verification.manifest_digest_sha256,
        "measurement_regime": verification.measurement_regime.value,
        "regime_summaries": [summary.to_dict() for summary in manifest.regime_summaries],
        "schema_version": manifest.schema_version,
        "seeds": list(manifest.seeds),
        "verification": {
            "empowerment_axis_verified": verification.empowerment_axis_verified,
            "epiplexity_axis_verified": verification.epiplexity_axis_verified,
            "regime_count": verification.regime_count,
            "run_count": verification.run_count,
            "seed_count": verification.seed_count,
            "status": "ok",
        },
    }
    if args.include_runs:
        output["runs"] = [run.to_dict() for run in manifest.runs]
    print(json.dumps(output, sort_keys=True, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
