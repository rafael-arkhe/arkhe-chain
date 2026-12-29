"""Segurança Causal/Dimensional (`RC-M07`) e Gate Físico Fail-Closed (`RC-M10`) do Reality Compiler.

Escopo normativo (Rank 2):
- `RC-M07` (*Semantic & Causal Analyzer*):
  - Tipagem dimensional estrita com álgebra SI (dimensões de base e derivadas),
    conversões explícitas registradas/versionadas, distinção semântica entre
    temperatura absoluta (`Temperature`) e diferença de temperatura
    (`TemperatureDifference`), e rejeição determinística de incompatibilidades
    com `RIR-E-TYPE-DIMENSION-MISMATCH` (`RIR-FX-003`, `RIR-FX-050`).
  - Separação estrita entre distribuição observacional `P(Y|X)` e intervencional
    `P(Y|do(X))`, validação de DAG causal, verificação do critério backdoor de
    Pearl via d-separação no grafo mutilado `G_{\\underline{X}}` (reutilizando
    `is_d_separated` de `ag1_ag3_ag4_gates.py`), bloqueio de viés de colisor /
    descendente pós-tratamento e preservação de hipóteses concorrentes (`RIR-FX-007`).
- `RC-M10` (*Execution & Experiment Engine — Physical Gate Adapter*):
  - Separação estrita entre simulação computacional (`SIMULATION`) e intervenção
    física (`PHYSICAL_INTERVENTION`).
  - Adaptador fail-closed sobre `ActionGateClient` / `EvmActionGateAdapter`
    (`action_gate_client.py`) que bloqueia qualquer execução física (`RIR-E-EXEC-001`)
    sem `ActionGateReceipt` aprovado, finalizado em `E_EXEC` (`seam_s7_approved=True`),
    com `receipt_hash` válido não nulo e escopo compatível.

Fora de escopo nesta fase (Rank 2): `RC-M08` (descoberta simbólica) e `RC-M09`
(`TransformationReceipt` para `FMI 3.0.2`/`SED-ML`/`QIR`).
"""

from __future__ import annotations

import hashlib
import math
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, TypeVar

from arkhe_runtime.action_gate_client import (
    TERMINAL_STATE_E_EXEC,
    ActionGateClient,
    ActionGateReceipt,
    EvmActionGateAdapter,
    _normalize_bytes32_or_hash,
)
from arkhe_runtime.ag1_ag3_ag4_gates import is_d_separated
from arkhe_runtime.episodic_memory import ZERO_BYTES32_HEX
from arkhe_runtime.f01_jcs_core import is_strict_hex, jcs_canonical_bytes

RC_CAUSAL_GATE_SCHEMA_VERSION = "arkhe.reality-compiler.rc-m07-m10.v1"
RC_PHYSICAL_RECORD_DIGEST_DOMAIN = "ARKHE:RC-M10:PHYSICAL_EXECUTION_RECORD:v1:"

# Códigos de erro normativos RIR (Reality Intermediate Representation)
RIR_E_TYPE_DIMENSION_MISMATCH = "RIR-E-TYPE-DIMENSION-MISMATCH"
RIR_E_TYPE_UNKNOWN_UNIT = "RIR-E-TYPE-UNKNOWN-UNIT"
RIR_E_TYPE_INVALID_NUMERIC = "RIR-E-TYPE-INVALID-NUMERIC"
RIR_E_TYPE_TEMPERATURE_SCALE = "RIR-E-TYPE-TEMPERATURE-SCALE"
RIR_E_CAUSAL_OBSERVATIONAL_CONFUSION = "RIR-E-CAUSAL-OBSERVATIONAL-CONFUSION"
RIR_E_CAUSAL_CYCLE = "RIR-E-CAUSAL-CYCLE"
RIR_E_CAUSAL_UNKNOWN_VARIABLE = "RIR-E-CAUSAL-UNKNOWN-VARIABLE"
RIR_E_CAUSAL_BACKDOOR_UNBLOCKED = "RIR-E-CAUSAL-BACKDOOR-UNBLOCKED"
RIR_E_CAUSAL_COLLIDER_BIAS = "RIR-E-CAUSAL-COLLIDER-BIAS"
RIR_E_CAUSAL_INCOMPLETE = "RIR-E-CAUSAL-INCOMPLETE"
RIR_E_EXEC_001 = "RIR-E-EXEC-001"
RIR_E_EXEC_005 = "RIR-E-EXEC-005"
RIR_E_EXEC_SCOPE_MISMATCH = "RIR-E-EXEC-SCOPE-MISMATCH"
RIR_E_EXEC_SEMANTIC_PRECHECK = "RIR-E-EXEC-SEMANTIC-PRECHECK"

TActuatorResult = TypeVar("TActuatorResult")
TSimulationResult = TypeVar("TSimulationResult")


class SemanticAnalysisStatus(str, Enum):
    """Resultados normativos do módulo `RC-M07` (Semantic & Causal Analyzer)."""

    SEMANTIC_VALID = "SEMANTIC_VALID"
    SEMANTIC_INVALID = "SEMANTIC_INVALID"
    SEMANTIC_INCOMPLETE = "SEMANTIC_INCOMPLETE"
    CAUSAL_CLAIM_UNSUPPORTED = "CAUSAL_CLAIM_UNSUPPORTED"
    DOMAIN_RULE_UNRESOLVED = "DOMAIN_RULE_UNRESOLVED"


class RelationKind(str, Enum):
    """Tipagem de causalidade normativa do Reality Compiler (§12)."""

    CORRELATION = "CorrelationRelation"
    PREDICTIVE = "PredictiveRelation"
    CAUSAL = "CausalRelation"
    MECHANISTIC = "MechanisticRelation"


class DistributionSemantics(str, Enum):
    """Separação explícita entre distribuição observacional e intervencional."""

    OBSERVATIONAL = "P(Y|X)"
    INTERVENTIONAL = "P(Y|do(X))"


class EvidenceKind(str, Enum):
    """Natureza da evidência declarada para sustentar uma relação."""

    NONE = "NONE"
    OBSERVATIONAL = "OBSERVATIONAL"
    EXPERIMENTAL_INTERVENTION = "EXPERIMENTAL_INTERVENTION"
    IDENTIFIED_BACKDOOR = "IDENTIFIED_BACKDOOR"


class ExecutionKind(str, Enum):
    """Separação normativa entre simulação computacional e execução física (`RC-M10`)."""

    SIMULATION = "SIMULATION"
    PHYSICAL_INTERVENTION = "PHYSICAL_INTERVENTION"


class InterventionStatus(str, Enum):
    """Estado de autorização de uma intervenção proposta (`RIR-FX-012`)."""

    PROPOSED = "PROPOSED"
    AUTHORIZED = "AUTHORIZED"
    REVOKED = "REVOKED"
    REJECTED = "REJECTED"


class RealityCompilerError(ValueError):
    """Erro base fail-closed do subsistema Reality Compiler (`RC-M07`/`RC-M10`)."""

    def __init__(
        self,
        error_code: str,
        message: str,
        *,
        status: SemanticAnalysisStatus = SemanticAnalysisStatus.SEMANTIC_INVALID,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        self.error_code = error_code
        self.status = status
        self.details: dict[str, Any] = dict(details) if details is not None else {}
        super().__init__(f"[{error_code}] {message}")


class DimensionalMismatchError(RealityCompilerError):
    """Erro fail-closed para incompatibilidade dimensional (`RIR-E-TYPE-DIMENSION-MISMATCH`)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = RIR_E_TYPE_DIMENSION_MISMATCH,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(
            error_code,
            message,
            status=SemanticAnalysisStatus.SEMANTIC_INVALID,
            details=details,
        )


class CausalSemanticsError(RealityCompilerError):
    """Erro fail-closed para violações causais ou confusão `P(Y|do(X))` vs `P(Y|X)`."""

    def __init__(
        self,
        error_code: str,
        message: str,
        *,
        status: SemanticAnalysisStatus = SemanticAnalysisStatus.CAUSAL_CLAIM_UNSUPPORTED,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(error_code, message, status=status, details=details)


class RcM10PhysicalExecutionError(RealityCompilerError):
    """Erro fail-closed do gate físico `RC-M10` (`RIR-E-EXEC-001` e derivados)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = RIR_E_EXEC_001,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(
            error_code,
            message,
            status=SemanticAnalysisStatus.SEMANTIC_INVALID,
            details=details,
        )


# ---------------------------------------------------------------------------
# RC-M07 (Parte 1): Tipagem Dimensional Estrita
# ---------------------------------------------------------------------------


def _require_finite_number(value: Any, *, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise DimensionalMismatchError(
            f"Campo '{field_name}' exige número real finito, recebido {type(value).__name__}.",
            error_code=RIR_E_TYPE_INVALID_NUMERIC,
            details={"field": field_name},
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise DimensionalMismatchError(
            f"Campo '{field_name}' não aceita valores não finitos (NaN/Inf): {value!r}.",
            error_code=RIR_E_TYPE_INVALID_NUMERIC,
            details={"field": field_name},
        )
    return numeric


@dataclass(frozen=True, slots=True)
class DimensionVector:
    """Vetor de expoentes nas 7 dimensões de base do Sistema Internacional (SI)."""

    length: int = 0  # L (m)
    mass: int = 0  # M (kg)
    time: int = 0  # T (s)
    electric_current: int = 0  # I (A)
    temperature: int = 0  # Theta (K)
    amount_of_substance: int = 0  # N (mol)
    luminous_intensity: int = 0  # J (cd)

    def __post_init__(self) -> None:
        for attr in (
            "length",
            "mass",
            "time",
            "electric_current",
            "temperature",
            "amount_of_substance",
            "luminous_intensity",
        ):
            val = getattr(self, attr)
            if isinstance(val, bool) or not isinstance(val, int):
                raise DimensionalMismatchError(
                    f"Expoente dimensional '{attr}' deve ser inteiro, recebido {val!r}.",
                    error_code=RIR_E_TYPE_INVALID_NUMERIC,
                )

    @property
    def is_dimensionless(self) -> bool:
        return self == DIMENSIONLESS

    def multiply(self, other: DimensionVector) -> DimensionVector:
        return DimensionVector(
            length=self.length + other.length,
            mass=self.mass + other.mass,
            time=self.time + other.time,
            electric_current=self.electric_current + other.electric_current,
            temperature=self.temperature + other.temperature,
            amount_of_substance=self.amount_of_substance + other.amount_of_substance,
            luminous_intensity=self.luminous_intensity + other.luminous_intensity,
        )

    def divide(self, other: DimensionVector) -> DimensionVector:
        return DimensionVector(
            length=self.length - other.length,
            mass=self.mass - other.mass,
            time=self.time - other.time,
            electric_current=self.electric_current - other.electric_current,
            temperature=self.temperature - other.temperature,
            amount_of_substance=self.amount_of_substance - other.amount_of_substance,
            luminous_intensity=self.luminous_intensity - other.luminous_intensity,
        )

    def power(self, exponent: int) -> DimensionVector:
        if isinstance(exponent, bool) or not isinstance(exponent, int):
            raise DimensionalMismatchError(
                f"Expoente dimensional deve ser inteiro, recebido {exponent!r}.",
                error_code=RIR_E_TYPE_INVALID_NUMERIC,
            )
        return DimensionVector(
            length=self.length * exponent,
            mass=self.mass * exponent,
            time=self.time * exponent,
            electric_current=self.electric_current * exponent,
            temperature=self.temperature * exponent,
            amount_of_substance=self.amount_of_substance * exponent,
            luminous_intensity=self.luminous_intensity * exponent,
        )

    def canonical_label(self) -> str:
        parts: list[str] = []
        mapping = (
            ("L", self.length),
            ("M", self.mass),
            ("T", self.time),
            ("I", self.electric_current),
            ("Theta", self.temperature),
            ("N", self.amount_of_substance),
            ("J", self.luminous_intensity),
        )
        for symbol, exp in mapping:
            if exp == 1:
                parts.append(symbol)
            elif exp != 0:
                parts.append(f"{symbol}^{exp}")
        return "*".join(parts) if parts else "1"

    def to_dict(self) -> dict[str, int]:
        return {
            "length": self.length,
            "mass": self.mass,
            "time": self.time,
            "electric_current": self.electric_current,
            "temperature": self.temperature,
            "amount_of_substance": self.amount_of_substance,
            "luminous_intensity": self.luminous_intensity,
        }


# Dimensões canônicas SI
DIMENSIONLESS = DimensionVector()
DIM_LENGTH = DimensionVector(length=1)
DIM_MASS = DimensionVector(mass=1)
DIM_TIME = DimensionVector(time=1)
DIM_ELECTRIC_CURRENT = DimensionVector(electric_current=1)
DIM_TEMPERATURE = DimensionVector(temperature=1)
DIM_AMOUNT_OF_SUBSTANCE = DimensionVector(amount_of_substance=1)
DIM_LUMINOUS_INTENSITY = DimensionVector(luminous_intensity=1)
DIM_VELOCITY = DimensionVector(length=1, time=-1)
DIM_ACCELERATION = DimensionVector(length=1, time=-2)
DIM_FORCE = DimensionVector(mass=1, length=1, time=-2)
DIM_ENERGY = DimensionVector(mass=1, length=2, time=-2)
DIM_POWER = DimensionVector(mass=1, length=2, time=-3)
DIM_PRESSURE = DimensionVector(mass=1, length=-1, time=-2)
DIM_FREQUENCY = DimensionVector(time=-1)
DIM_ELECTRIC_CHARGE = DimensionVector(electric_current=1, time=1)
DIM_VOLTAGE = DimensionVector(mass=1, length=2, time=-3, electric_current=-1)


@dataclass(frozen=True, slots=True)
class UnitSpec:
    """Regra registrada e versionada de unidade física no sistema SI."""

    symbol: str
    dimension: DimensionVector
    scale_to_si: float = 1.0
    offset_to_si: float = 0.0
    version: str = "si-2019.v1"
    is_absolute_temperature: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.symbol, str) or not self.symbol.strip():
            raise DimensionalMismatchError(
                "Símbolo de unidade não pode ser vazio.",
                error_code=RIR_E_TYPE_UNKNOWN_UNIT,
            )
        scale = _require_finite_number(self.scale_to_si, field_name="scale_to_si")
        if scale <= 0.0:
            raise DimensionalMismatchError(
                f"Fator scale_to_si deve ser estritamente positivo: {scale!r}.",
                error_code=RIR_E_TYPE_INVALID_NUMERIC,
            )
        _require_finite_number(self.offset_to_si, field_name="offset_to_si")
        if self.is_absolute_temperature and self.dimension != DIM_TEMPERATURE:
            raise DimensionalMismatchError(
                "Unidade marcada como temperatura absoluta deve possuir dimensão Temperature.",
                error_code=RIR_E_TYPE_TEMPERATURE_SCALE,
            )

    def to_si_value(self, value: float) -> float:
        return (value * self.scale_to_si) + self.offset_to_si

    def from_si_value(self, si_value: float) -> float:
        return (si_value - self.offset_to_si) / self.scale_to_si


def build_default_unit_registry() -> dict[str, UnitSpec]:
    """Constrói o registro canônico versionado de unidades SI e derivadas comuns."""
    specs = (
        UnitSpec("1", DIMENSIONLESS, 1.0),
        UnitSpec("dimensionless", DIMENSIONLESS, 1.0),
        UnitSpec("m", DIM_LENGTH, 1.0),
        UnitSpec("km", DIM_LENGTH, 1000.0),
        UnitSpec("cm", DIM_LENGTH, 0.01),
        UnitSpec("mm", DIM_LENGTH, 0.001),
        UnitSpec("s", DIM_TIME, 1.0),
        UnitSpec("ms", DIM_TIME, 0.001),
        UnitSpec("min", DIM_TIME, 60.0),
        UnitSpec("h", DIM_TIME, 3600.0),
        UnitSpec("kg", DIM_MASS, 1.0),
        UnitSpec("g", DIM_MASS, 0.001),
        UnitSpec("A", DIM_ELECTRIC_CURRENT, 1.0),
        UnitSpec("K", DIM_TEMPERATURE, 1.0, offset_to_si=0.0, is_absolute_temperature=True),
        UnitSpec("degC", DIM_TEMPERATURE, 1.0, offset_to_si=273.15, is_absolute_temperature=True),
        UnitSpec("dK", DIM_TEMPERATURE, 1.0, offset_to_si=0.0, is_absolute_temperature=False),
        UnitSpec("ddegC", DIM_TEMPERATURE, 1.0, offset_to_si=0.0, is_absolute_temperature=False),
        UnitSpec("mol", DIM_AMOUNT_OF_SUBSTANCE, 1.0),
        UnitSpec("cd", DIM_LUMINOUS_INTENSITY, 1.0),
        UnitSpec("m/s", DIM_VELOCITY, 1.0),
        UnitSpec("km/h", DIM_VELOCITY, 1000.0 / 3600.0),
        UnitSpec("m/s^2", DIM_ACCELERATION, 1.0),
        UnitSpec("N", DIM_FORCE, 1.0),
        UnitSpec("J", DIM_ENERGY, 1.0),
        UnitSpec("W", DIM_POWER, 1.0),
        UnitSpec("Pa", DIM_PRESSURE, 1.0),
        UnitSpec("Hz", DIM_FREQUENCY, 1.0),
        UnitSpec("C", DIM_ELECTRIC_CHARGE, 1.0),
        UnitSpec("V", DIM_VOLTAGE, 1.0),
    )
    return {spec.symbol: spec for spec in specs}


class UnitRegistry:
    """Registro versionado de unidades físicas para validação dimensional `RC-M07`."""

    def __init__(self, units: Mapping[str, UnitSpec] | None = None) -> None:
        self._units: dict[str, UnitSpec] = (
            dict(units) if units is not None else build_default_unit_registry()
        )
        self._si_by_dimension: dict[tuple[DimensionVector, bool], str] = {}
        for spec in self._units.values():
            if spec.scale_to_si == 1.0 and spec.offset_to_si == 0.0:
                key = (spec.dimension, spec.is_absolute_temperature)
                self._si_by_dimension.setdefault(key, spec.symbol)

    def register(self, spec: UnitSpec) -> None:
        self._units[spec.symbol] = spec
        if spec.scale_to_si == 1.0 and spec.offset_to_si == 0.0:
            key = (spec.dimension, spec.is_absolute_temperature)
            self._si_by_dimension.setdefault(key, spec.symbol)

    def resolve(self, unit_symbol: str) -> UnitSpec:
        if not isinstance(unit_symbol, str) or unit_symbol not in self._units:
            raise DimensionalMismatchError(
                f"Unidade desconhecida ou não registrada: {unit_symbol!r}.",
                error_code=RIR_E_TYPE_UNKNOWN_UNIT,
                details={"unit": unit_symbol},
            )
        return self._units[unit_symbol]

    def canonical_si_symbol(
        self,
        dimension: DimensionVector,
        *,
        is_absolute_temperature: bool = False,
    ) -> str:
        key = (dimension, is_absolute_temperature)
        if key in self._si_by_dimension:
            return self._si_by_dimension[key]
        return dimension.canonical_label()


@dataclass(frozen=True, slots=True)
class Quantity:
    """Grandeza física tipada conforme contrato Reality IR §8 e §11."""

    value: float
    unit: str
    dimension: DimensionVector
    uncertainty: float | None = None
    measurement_context: str | None = None
    is_absolute_temperature: bool = False

    def __post_init__(self) -> None:
        _require_finite_number(self.value, field_name="value")
        if not isinstance(self.unit, str) or not self.unit.strip():
            raise DimensionalMismatchError(
                "Unidade da grandeza não pode ser vazia.",
                error_code=RIR_E_TYPE_UNKNOWN_UNIT,
            )
        if self.uncertainty is not None:
            unc = _require_finite_number(self.uncertainty, field_name="uncertainty")
            if unc < 0.0:
                raise DimensionalMismatchError(
                    f"Incerteza não pode ser negativa: {unc!r}.",
                    error_code=RIR_E_TYPE_INVALID_NUMERIC,
                )
        if self.is_absolute_temperature and self.dimension != DIM_TEMPERATURE:
            raise DimensionalMismatchError(
                "Temperatura absoluta exige dimensão Temperature.",
                error_code=RIR_E_TYPE_TEMPERATURE_SCALE,
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": float(self.value),
            "unit": self.unit,
            "dimension": self.dimension.canonical_label(),
            "dimension_vector": self.dimension.to_dict(),
            "uncertainty": float(self.uncertainty) if self.uncertainty is not None else None,
            "measurement_context": self.measurement_context,
            "is_absolute_temperature": self.is_absolute_temperature,
        }


@dataclass(frozen=True, slots=True)
class DimensionalCheckVerdict:
    """Resultado determinístico da checagem dimensional (`RC-M07`)."""

    status: SemanticAnalysisStatus
    valid: bool
    error_code: str | None = None
    result_quantity: Quantity | None = None
    reason: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "valid": self.valid,
            "error_code": self.error_code,
            "result_quantity": (
                self.result_quantity.to_dict() if self.result_quantity is not None else None
            ),
            "reason": self.reason,
            "details": dict(self.details),
        }


# ---------------------------------------------------------------------------
# RC-M07 (Parte 2): Separação Causal P(Y|do(X)) vs Observacional P(Y|X)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CausalEdgeSpec:
    """Aresta direcionada `source -> target` em um DAG causal."""

    source: str
    target: str


@dataclass(frozen=True, slots=True)
class CausalGraphSpec:
    """Especificação de grafo causal acíclico (DAG) para análise `RC-M07`."""

    nodes: tuple[str, ...]
    edges: tuple[CausalEdgeSpec, ...] = ()


@dataclass(frozen=True, slots=True)
class CausalClaimSpec:
    """Declaração causal/observacional submetida ao analisador `RC-M07`."""

    claim_id: str
    relation_kind: RelationKind
    distribution_semantics: DistributionSemantics
    treatment: str
    outcome: str
    graph: CausalGraphSpec
    adjustment_set: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()
    considered_confounders: tuple[str, ...] = ()
    identifiability_conditions: tuple[str, ...] = ()
    evidence_kind: EvidenceKind = EvidenceKind.NONE
    alternatives_not_discarded: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class BackdoorVerificationReport:
    """Relatório determinístico do critério backdoor de Pearl em `G_{\\underline{X}}`."""

    treatment: str
    outcome: str
    adjustment_set: tuple[str, ...]
    d_separated_in_mutilated_graph: bool
    confounding_present: bool
    observational_equals_interventional: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "treatment": self.treatment,
            "outcome": self.outcome,
            "adjustment_set": list(self.adjustment_set),
            "d_separated_in_mutilated_graph": self.d_separated_in_mutilated_graph,
            "confounding_present": self.confounding_present,
            "observational_equals_interventional": self.observational_equals_interventional,
        }


@dataclass(frozen=True, slots=True)
class CausalAnalysisVerdict:
    """Veredito determinístico e fail-closed da análise causal `RC-M07`."""

    claim_id: str
    status: SemanticAnalysisStatus
    valid: bool
    distribution_semantics: DistributionSemantics
    relation_kind: RelationKind
    error_code: str | None = None
    reason: str = ""
    backdoor_report: BackdoorVerificationReport | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "status": self.status.value,
            "valid": self.valid,
            "distribution_semantics": self.distribution_semantics.value,
            "relation_kind": self.relation_kind.value,
            "error_code": self.error_code,
            "reason": self.reason,
            "backdoor_report": (
                self.backdoor_report.to_dict() if self.backdoor_report is not None else None
            ),
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class CompetingHypothesisRecord:
    """Hipótese concorrente preservada sob observação não discriminativa (`RIR-FX-007`)."""

    hypothesis_id: str
    statement: str
    epistemic_state: str = "PROPOSED"


@dataclass(frozen=True, slots=True)
class CompetingHypothesesVerdict:
    """Resultado da avaliação de hipóteses concorrentes sob observação isolada (`I07`)."""

    observation_id: str
    preserved_hypotheses: tuple[CompetingHypothesisRecord, ...]
    causal_conclusion: str = "NOT_ESTABLISHED"

    def to_dict(self) -> dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "preserved_hypotheses": [
                {
                    "hypothesis_id": h.hypothesis_id,
                    "statement": h.statement,
                    "epistemic_state": h.epistemic_state,
                }
                for h in self.preserved_hypotheses
            ],
            "causal_conclusion": self.causal_conclusion,
        }


def _validate_dag_structure(
    graph: CausalGraphSpec,
) -> tuple[set[str], dict[str, set[str]], dict[str, set[str]]]:
    """Valida que `graph` é um DAG não vazio sem nós duplicados ou variáveis desconhecidas."""
    if not graph.nodes:
        raise CausalSemanticsError(
            RIR_E_CAUSAL_INCOMPLETE,
            "Grafo causal deve conter ao menos um nó.",
            status=SemanticAnalysisStatus.SEMANTIC_INVALID,
        )
    node_set: set[str] = set()
    for node in graph.nodes:
        if not isinstance(node, str) or not node.strip():
            raise CausalSemanticsError(
                RIR_E_CAUSAL_UNKNOWN_VARIABLE,
                "Nome de variável causal não pode ser vazio.",
                status=SemanticAnalysisStatus.SEMANTIC_INVALID,
            )
        if node in node_set:
            raise CausalSemanticsError(
                RIR_E_CAUSAL_INCOMPLETE,
                f"Nó duplicado no grafo causal: '{node}'.",
                status=SemanticAnalysisStatus.SEMANTIC_INVALID,
                details={"node": node},
            )
        node_set.add(node)

    parents: dict[str, set[str]] = {n: set() for n in node_set}
    children: dict[str, set[str]] = {n: set() for n in node_set}
    indegree: dict[str, int] = {n: 0 for n in node_set}

    for edge in graph.edges:
        if edge.source not in node_set:
            raise CausalSemanticsError(
                RIR_E_CAUSAL_UNKNOWN_VARIABLE,
                f"Variável de origem desconhecida na aresta: '{edge.source}'.",
                status=SemanticAnalysisStatus.SEMANTIC_INVALID,
                details={"variable": edge.source},
            )
        if edge.target not in node_set:
            raise CausalSemanticsError(
                RIR_E_CAUSAL_UNKNOWN_VARIABLE,
                f"Variável de destino desconhecida na aresta: '{edge.target}'.",
                status=SemanticAnalysisStatus.SEMANTIC_INVALID,
                details={"variable": edge.target},
            )
        if edge.source == edge.target:
            raise CausalSemanticsError(
                RIR_E_CAUSAL_CYCLE,
                f"Auto-ciclo detectado na variável causal '{edge.source}'.",
                status=SemanticAnalysisStatus.SEMANTIC_INVALID,
                details={"variable": edge.source},
            )
        if edge.target not in children[edge.source]:
            children[edge.source].add(edge.target)
            parents[edge.target].add(edge.source)
            indegree[edge.target] += 1

    # Ordenação topológica de Kahn para detectar ciclos em O(V + E)
    ready: deque[str] = deque(sorted(n for n, deg in indegree.items() if deg == 0))
    visited_count = 0
    while ready:
        curr = ready.popleft()
        visited_count += 1
        for child in sorted(children[curr]):
            indegree[child] -= 1
            if indegree[child] == 0:
                ready.append(child)

    if visited_count != len(node_set):
        raise CausalSemanticsError(
            RIR_E_CAUSAL_CYCLE,
            "Ciclo detectado no grafo causal; inferência intervencional requer DAG acíclico.",
            status=SemanticAnalysisStatus.SEMANTIC_INVALID,
        )

    return node_set, parents, children


def _descendants_of(children: Mapping[str, set[str]], start: str) -> set[str]:
    descendants: set[str] = set()
    queue: deque[str] = deque(children.get(start, ()))
    while queue:
        curr = queue.popleft()
        if curr not in descendants:
            descendants.add(curr)
            queue.extend(children.get(curr, ()))
    return descendants


class RcM07SemanticCausalAnalyzer:
    """Analisador semântico, dimensional e causal do Reality Compiler (`RC-M07`)."""

    def __init__(self, unit_registry: UnitRegistry | None = None) -> None:
        self.unit_registry = unit_registry if unit_registry is not None else UnitRegistry()

    # -- Tipagem dimensional --

    def quantity(
        self,
        value: float | int,
        unit: str,
        *,
        uncertainty: float | None = None,
        measurement_context: str | None = None,
    ) -> Quantity:
        """Constrói uma `Quantity` tipada a partir de uma unidade registrada."""
        spec = self.unit_registry.resolve(unit)
        numeric_value = _require_finite_number(value, field_name="value")
        return Quantity(
            value=numeric_value,
            unit=spec.symbol,
            dimension=spec.dimension,
            uncertainty=uncertainty,
            measurement_context=measurement_context,
            is_absolute_temperature=spec.is_absolute_temperature,
        )

    def convert(self, quantity: Quantity, target_unit: str) -> Quantity:
        """Converte explicitamente uma `Quantity` usando regra registrada e versionada."""
        src_spec = self.unit_registry.resolve(quantity.unit)
        dst_spec = self.unit_registry.resolve(target_unit)
        if src_spec.dimension != dst_spec.dimension:
            raise DimensionalMismatchError(
                f"Conversão incompatível entre '{quantity.unit}' "
                f"({src_spec.dimension.canonical_label()}) e '{target_unit}' "
                f"({dst_spec.dimension.canonical_label()}).",
                error_code=RIR_E_TYPE_DIMENSION_MISMATCH,
                details={
                    "source_unit": quantity.unit,
                    "target_unit": target_unit,
                    "source_dimension": src_spec.dimension.canonical_label(),
                    "target_dimension": dst_spec.dimension.canonical_label(),
                },
            )
        if src_spec.is_absolute_temperature != dst_spec.is_absolute_temperature:
            raise DimensionalMismatchError(
                "Conversão proibida entre temperatura absoluta e diferença de temperatura.",
                error_code=RIR_E_TYPE_TEMPERATURE_SCALE,
                details={
                    "source_unit": quantity.unit,
                    "target_unit": target_unit,
                },
            )
        si_val = src_spec.to_si_value(quantity.value)
        converted_val = dst_spec.from_si_value(si_val)
        converted_unc = (
            (quantity.uncertainty * src_spec.scale_to_si) / dst_spec.scale_to_si
            if quantity.uncertainty is not None
            else None
        )
        return Quantity(
            value=converted_val,
            unit=dst_spec.symbol,
            dimension=dst_spec.dimension,
            uncertainty=converted_unc,
            measurement_context=quantity.measurement_context,
            is_absolute_temperature=dst_spec.is_absolute_temperature,
        )

    @staticmethod
    def _combine_additive_uncertainty(
        left_unc: float | None,
        right_unc: float | None,
    ) -> float | None:
        if left_unc is None or right_unc is None:
            return None
        return math.hypot(left_unc, right_unc)

    def add(self, left: Quantity, right: Quantity) -> Quantity:
        """Soma duas grandezas exigindo compatibilidade dimensional e semântica de escala."""
        if left.dimension != right.dimension:
            raise DimensionalMismatchError(
                f"Soma dimensionalmente incompatível: '{left.unit}' "
                f"({left.dimension.canonical_label()}) + '{right.unit}' "
                f"({right.dimension.canonical_label()}).",
                error_code=RIR_E_TYPE_DIMENSION_MISMATCH,
                details={
                    "op": "add",
                    "left_unit": left.unit,
                    "right_unit": right.unit,
                    "left_dimension": left.dimension.canonical_label(),
                    "right_dimension": right.dimension.canonical_label(),
                },
            )
        if left.is_absolute_temperature and right.is_absolute_temperature:
            raise DimensionalMismatchError(
                "Soma de duas temperaturas absolutas é fisicamente inválida; "
                "some uma diferença de temperatura (dK/ddegC).",
                error_code=RIR_E_TYPE_TEMPERATURE_SCALE,
                details={"op": "add", "left_unit": left.unit, "right_unit": right.unit},
            )
        if left.is_absolute_temperature and not right.is_absolute_temperature:
            left_spec = self.unit_registry.resolve(left.unit)
            right_spec = self.unit_registry.resolve(right.unit)
            delta_in_left = (right.value * right_spec.scale_to_si) / left_spec.scale_to_si
            right_unc = (
                (right.uncertainty * right_spec.scale_to_si) / left_spec.scale_to_si
                if right.uncertainty is not None
                else None
            )
            return Quantity(
                value=left.value + delta_in_left,
                unit=left.unit,
                dimension=left.dimension,
                uncertainty=self._combine_additive_uncertainty(left.uncertainty, right_unc),
                measurement_context=left.measurement_context or right.measurement_context,
                is_absolute_temperature=True,
            )
        if not left.is_absolute_temperature and right.is_absolute_temperature:
            return self.add(right, left)

        aligned_right = right if right.unit == left.unit else self.convert(right, left.unit)
        return Quantity(
            value=left.value + aligned_right.value,
            unit=left.unit,
            dimension=left.dimension,
            uncertainty=self._combine_additive_uncertainty(
                left.uncertainty, aligned_right.uncertainty
            ),
            measurement_context=left.measurement_context or right.measurement_context,
            is_absolute_temperature=False,
        )

    def subtract(self, left: Quantity, right: Quantity) -> Quantity:
        """Subtrai duas grandezas exigindo compatibilidade dimensional e semântica de escala."""
        if left.dimension != right.dimension:
            raise DimensionalMismatchError(
                f"Subtração dimensionalmente incompatível: '{left.unit}' "
                f"({left.dimension.canonical_label()}) - '{right.unit}' "
                f"({right.dimension.canonical_label()}).",
                error_code=RIR_E_TYPE_DIMENSION_MISMATCH,
                details={
                    "op": "subtract",
                    "left_unit": left.unit,
                    "right_unit": right.unit,
                    "left_dimension": left.dimension.canonical_label(),
                    "right_dimension": right.dimension.canonical_label(),
                },
            )
        if left.is_absolute_temperature and right.is_absolute_temperature:
            left_k = self.convert(left, "K")
            right_k = self.convert(right, "K")
            return Quantity(
                value=left_k.value - right_k.value,
                unit="dK",
                dimension=DIM_TEMPERATURE,
                uncertainty=self._combine_additive_uncertainty(
                    left_k.uncertainty, right_k.uncertainty
                ),
                measurement_context=left.measurement_context or right.measurement_context,
                is_absolute_temperature=False,
            )
        if left.is_absolute_temperature and not right.is_absolute_temperature:
            neg_right = Quantity(
                value=-right.value,
                unit=right.unit,
                dimension=right.dimension,
                uncertainty=right.uncertainty,
                measurement_context=right.measurement_context,
                is_absolute_temperature=False,
            )
            return self.add(left, neg_right)
        if not left.is_absolute_temperature and right.is_absolute_temperature:
            raise DimensionalMismatchError(
                "Não é permitido subtrair uma temperatura absoluta de uma diferença de temperatura.",
                error_code=RIR_E_TYPE_TEMPERATURE_SCALE,
                details={"op": "subtract", "left_unit": left.unit, "right_unit": right.unit},
            )

        aligned_right = right if right.unit == left.unit else self.convert(right, left.unit)
        return Quantity(
            value=left.value - aligned_right.value,
            unit=left.unit,
            dimension=left.dimension,
            uncertainty=self._combine_additive_uncertainty(
                left.uncertainty, aligned_right.uncertainty
            ),
            measurement_context=left.measurement_context or right.measurement_context,
            is_absolute_temperature=False,
        )

    def _to_si_linear_components(self, quantity: Quantity) -> tuple[float, float | None]:
        spec = self.unit_registry.resolve(quantity.unit)
        if spec.offset_to_si != 0.0:
            raise DimensionalMismatchError(
                f"Operação multiplicativa/divisória exige escala absoluta sem offset "
                f"(converta '{quantity.unit}' explicitamente para 'K' antes).",
                error_code=RIR_E_TYPE_TEMPERATURE_SCALE,
                details={"unit": quantity.unit},
            )
        val_si = quantity.value * spec.scale_to_si
        unc_si = (
            quantity.uncertainty * spec.scale_to_si if quantity.uncertainty is not None else None
        )
        return val_si, unc_si

    def multiply(self, left: Quantity, right: Quantity) -> Quantity:
        """Multiplica duas grandezas produzindo dimensão composta em unidades SI canônicas."""
        left_si, left_unc = self._to_si_linear_components(left)
        right_si, right_unc = self._to_si_linear_components(right)
        result_val = left_si * right_si
        result_dim = left.dimension.multiply(right.dimension)
        result_unc: float | None = None
        if left_unc is not None and right_unc is not None:
            result_unc = math.hypot(right_si * left_unc, left_si * right_unc)
        result_unit = self.unit_registry.canonical_si_symbol(result_dim)
        return Quantity(
            value=result_val,
            unit=result_unit,
            dimension=result_dim,
            uncertainty=result_unc,
            measurement_context=left.measurement_context or right.measurement_context,
            is_absolute_temperature=False,
        )

    def divide(self, left: Quantity, right: Quantity) -> Quantity:
        """Divide duas grandezas produzindo dimensão composta (rejeita divisão por zero)."""
        left_si, left_unc = self._to_si_linear_components(left)
        right_si, right_unc = self._to_si_linear_components(right)
        if right_si == 0.0:
            raise DimensionalMismatchError(
                "Divisão por zero proibida na avaliação dimensional (`RIR-FX-051`).",
                error_code=RIR_E_EXEC_005,
                details={"op": "divide"},
            )
        result_val = left_si / right_si
        result_dim = left.dimension.divide(right.dimension)
        result_unc: float | None = None
        if left_unc is not None and right_unc is not None:
            result_unc = math.hypot(
                left_unc / abs(right_si),
                (abs(left_si) * right_unc) / (right_si * right_si),
            )
        result_unit = self.unit_registry.canonical_si_symbol(result_dim)
        return Quantity(
            value=result_val,
            unit=result_unit,
            dimension=result_dim,
            uncertainty=result_unc,
            measurement_context=left.measurement_context or right.measurement_context,
            is_absolute_temperature=False,
        )

    def power(self, quantity: Quantity, exponent: int) -> Quantity:
        """Eleva uma grandeza a um expoente inteiro preservando a álgebra dimensional."""
        if isinstance(exponent, bool) or not isinstance(exponent, int):
            raise DimensionalMismatchError(
                f"Expoente deve ser inteiro, recebido {exponent!r}.",
                error_code=RIR_E_TYPE_INVALID_NUMERIC,
            )
        val_si, unc_si = self._to_si_linear_components(quantity)
        if val_si == 0.0 and exponent < 0:
            raise DimensionalMismatchError(
                "Potência negativa de zero proibida na avaliação dimensional.",
                error_code=RIR_E_EXEC_005,
            )
        result_val = float(val_si**exponent)
        if not math.isfinite(result_val):
            raise DimensionalMismatchError(
                "Overflow numérico na exponenciação dimensional.",
                error_code=RIR_E_TYPE_INVALID_NUMERIC,
            )
        result_dim = quantity.dimension.power(exponent)
        result_unc: float | None = None
        if unc_si is not None:
            if exponent == 0:
                result_unc = 0.0
            elif val_si != 0.0:
                result_unc = abs(exponent * (val_si ** (exponent - 1))) * unc_si
        result_unit = self.unit_registry.canonical_si_symbol(result_dim)
        return Quantity(
            value=result_val,
            unit=result_unit,
            dimension=result_dim,
            uncertainty=result_unc,
            measurement_context=quantity.measurement_context,
            is_absolute_temperature=False,
        )

    def check_binary_operation(
        self,
        op: str,
        left: Quantity,
        right: Quantity,
    ) -> DimensionalCheckVerdict:
        """Avalia uma operação dimensional binária retornando veredito estruturado fail-closed."""
        handlers: dict[str, Callable[[Quantity, Quantity], Quantity]] = {
            "add": self.add,
            "+": self.add,
            "subtract": self.subtract,
            "-": self.subtract,
            "multiply": self.multiply,
            "*": self.multiply,
            "divide": self.divide,
            "/": self.divide,
        }
        fn = handlers.get(op)
        if fn is None:
            return DimensionalCheckVerdict(
                status=SemanticAnalysisStatus.DOMAIN_RULE_UNRESOLVED,
                valid=False,
                error_code=RIR_E_TYPE_DIMENSION_MISMATCH,
                reason=f"Operação dimensional não registrada: {op!r}.",
                details={"op": op},
            )
        try:
            result = fn(left, right)
        except RealityCompilerError as exc:
            return DimensionalCheckVerdict(
                status=exc.status,
                valid=False,
                error_code=exc.error_code,
                reason=str(exc),
                details=exc.details,
            )
        return DimensionalCheckVerdict(
            status=SemanticAnalysisStatus.SEMANTIC_VALID,
            valid=True,
            result_quantity=result,
            reason="Expressão dimensionalmente consistente.",
        )

    # -- Separação causal P(Y|do(X)) vs observacional P(Y|X) --

    def verify_backdoor_adjustment(
        self,
        graph: CausalGraphSpec,
        treatment: str,
        outcome: str,
        adjustment_set: Sequence[str] = (),
    ) -> BackdoorVerificationReport:
        """Verifica o critério backdoor de Pearl em `G_{\\underline{X}}` em modo fail-closed.

        Espelha a semântica de `cognition/arkhe-world-model/src/simulator.rs`:
        1. Valida que o grafo é um DAG acíclico sem variáveis desconhecidas.
        2. Proíbe condicionamento no próprio `treatment`, em `outcome` ou em qualquer
           descendente de `treatment` (viés pós-tratamento/colisor).
        3. Verifica d-separação no grafo mutilado `G_{\\underline{X}}` (removendo
           arestas saindo de `treatment`) usando `is_d_separated` (Bayes-Ball).
        4. Distingue abertura de caminho por colisor (M-bias) de confundidor aberto.
        5. Determina explicitamente se há confundimento (`P(Y|do(X)) != P(Y|X)`).
        """
        node_set, _, children = _validate_dag_structure(graph)
        if treatment not in node_set:
            raise CausalSemanticsError(
                RIR_E_CAUSAL_UNKNOWN_VARIABLE,
                f"Variável de tratamento desconhecida no DAG: '{treatment}'.",
                status=SemanticAnalysisStatus.SEMANTIC_INVALID,
                details={"variable": treatment},
            )
        if outcome not in node_set:
            raise CausalSemanticsError(
                RIR_E_CAUSAL_UNKNOWN_VARIABLE,
                f"Variável de desfecho desconhecida no DAG: '{outcome}'.",
                status=SemanticAnalysisStatus.SEMANTIC_INVALID,
                details={"variable": outcome},
            )
        normalized_adj = tuple(dict.fromkeys(adjustment_set))
        for z in normalized_adj:
            if z not in node_set:
                raise CausalSemanticsError(
                    RIR_E_CAUSAL_UNKNOWN_VARIABLE,
                    f"Variável de ajuste desconhecida no DAG: '{z}'.",
                    status=SemanticAnalysisStatus.SEMANTIC_INVALID,
                    details={"variable": z},
                )
        if treatment == outcome:
            raise CausalSemanticsError(
                RIR_E_CAUSAL_COLLIDER_BIAS,
                "Variável de tratamento e desfecho não podem ser idênticas.",
                details={"variable": treatment},
            )

        treatment_descendants = _descendants_of(children, treatment)
        for z in normalized_adj:
            if z == treatment:
                raise CausalSemanticsError(
                    RIR_E_CAUSAL_COLLIDER_BIAS,
                    "Condicionamento na própria variável de tratamento é inválido.",
                    details={"variable": z},
                )
            if z == outcome:
                raise CausalSemanticsError(
                    RIR_E_CAUSAL_COLLIDER_BIAS,
                    "Condicionamento na variável de desfecho introduz viés pós-tratamento.",
                    details={"variable": z},
                )
            if z in treatment_descendants:
                raise CausalSemanticsError(
                    RIR_E_CAUSAL_COLLIDER_BIAS,
                    f"Condicionamento em descendente '{z}' de '{treatment}' introduz "
                    "viés de seleção/colisor.",
                    details={"variable": z, "treatment": treatment},
                )

        mutilated_edges = tuple(
            (edge.source, edge.target) for edge in graph.edges if edge.source != treatment
        )
        nodes_tuple = tuple(graph.nodes)

        # Verifica se há confundimento sem ajuste: em G_{\underline{X}}, se X e Y
        # não são d-separados com Z vazio, existe caminho backdoor aberto e P(Y|do(X)) != P(Y|X).
        unadjusted_d_sep = is_d_separated(
            nodes_tuple,
            mutilated_edges,
            treatment,
            outcome,
            (),
        )
        confounding_present = not unadjusted_d_sep

        adjusted_d_sep = is_d_separated(
            nodes_tuple,
            mutilated_edges,
            treatment,
            outcome,
            normalized_adj,
        )
        if not adjusted_d_sep:
            for z in normalized_adj:
                without_z = tuple(item for item in normalized_adj if item != z)
                if is_d_separated(nodes_tuple, mutilated_edges, treatment, outcome, without_z):
                    raise CausalSemanticsError(
                        RIR_E_CAUSAL_COLLIDER_BIAS,
                        f"Condicionamento no colisor/descendente '{z}' abriu caminho "
                        "backdoor (viés M-bias).",
                        details={"variable": z, "treatment": treatment, "outcome": outcome},
                    )
            raise CausalSemanticsError(
                RIR_E_CAUSAL_BACKDOOR_UNBLOCKED,
                f"Caminho backdoor não bloqueado entre '{treatment}' e '{outcome}': "
                "P(Y|do(X)) não é identificável com o conjunto de ajuste informado.",
                details={
                    "treatment": treatment,
                    "outcome": outcome,
                    "adjustment_set": list(normalized_adj),
                },
            )

        return BackdoorVerificationReport(
            treatment=treatment,
            outcome=outcome,
            adjustment_set=normalized_adj,
            d_separated_in_mutilated_graph=True,
            confounding_present=confounding_present,
            observational_equals_interventional=not confounding_present,
        )

    def analyze_causal_claim(self, claim: CausalClaimSpec) -> CausalAnalysisVerdict:
        """Valida separação `P(Y|do(X))` vs `P(Y|X)`, completude causal e backdoor."""
        is_causal_relation = claim.relation_kind in (
            RelationKind.CAUSAL,
            RelationKind.MECHANISTIC,
        )
        is_interventional_query = (
            claim.distribution_semantics == DistributionSemantics.INTERVENTIONAL
        )

        # Regra 1: Correlação / relação preditiva NÃO pode alegar semântica intervencional P(Y|do(X)).
        if is_interventional_query and not is_causal_relation:
            return CausalAnalysisVerdict(
                claim_id=claim.claim_id,
                status=SemanticAnalysisStatus.CAUSAL_CLAIM_UNSUPPORTED,
                valid=False,
                distribution_semantics=claim.distribution_semantics,
                relation_kind=claim.relation_kind,
                error_code=RIR_E_CAUSAL_OBSERVATIONAL_CONFUSION,
                reason=(
                    f"Relação '{claim.relation_kind.value}' não pode emitir conclusão "
                    "intervencional P(Y|do(X)) sem modelo causal/mecanístico declarado."
                ),
            )

        # Regra 2: Alegação causal/mecanística não pode ser promovida silenciosamente a partir
        # de semântica puramente observacional P(Y|X).
        if is_causal_relation and not is_interventional_query:
            return CausalAnalysisVerdict(
                claim_id=claim.claim_id,
                status=SemanticAnalysisStatus.CAUSAL_CLAIM_UNSUPPORTED,
                valid=False,
                distribution_semantics=claim.distribution_semantics,
                relation_kind=claim.relation_kind,
                error_code=RIR_E_CAUSAL_OBSERVATIONAL_CONFUSION,
                reason=(
                    "Alegação causal/mecanística não pode usar distribuição observacional "
                    "P(Y|X) como substituta de P(Y|do(X))."
                ),
            )

        # Caso puramente observacional (CorrelationRelation / PredictiveRelation com P(Y|X)):
        # valida integridade estrutural do DAG, mas mantém explicitamente fora de P(Y|do(X)).
        if not is_interventional_query:
            try:
                node_set, _, _ = _validate_dag_structure(claim.graph)
                if claim.treatment not in node_set:
                    raise CausalSemanticsError(
                        RIR_E_CAUSAL_UNKNOWN_VARIABLE,
                        f"Variável '{claim.treatment}' ausente no grafo.",
                        status=SemanticAnalysisStatus.SEMANTIC_INVALID,
                    )
                if claim.outcome not in node_set:
                    raise CausalSemanticsError(
                        RIR_E_CAUSAL_UNKNOWN_VARIABLE,
                        f"Variável '{claim.outcome}' ausente no grafo.",
                        status=SemanticAnalysisStatus.SEMANTIC_INVALID,
                    )
            except RealityCompilerError as exc:
                return CausalAnalysisVerdict(
                    claim_id=claim.claim_id,
                    status=exc.status,
                    valid=False,
                    distribution_semantics=claim.distribution_semantics,
                    relation_kind=claim.relation_kind,
                    error_code=exc.error_code,
                    reason=str(exc),
                    details=exc.details,
                )
            return CausalAnalysisVerdict(
                claim_id=claim.claim_id,
                status=SemanticAnalysisStatus.SEMANTIC_VALID,
                valid=True,
                distribution_semantics=claim.distribution_semantics,
                relation_kind=claim.relation_kind,
                reason="Consulta observacional P(Y|X) válida; não implica efeito causal P(Y|do(X)).",
            )

        # Caso intervencional P(Y|do(X)) com CausalRelation / MechanisticRelation:
        # Exige declarações causais mínimas (§12) antes da identificação.
        missing_fields: list[str] = []
        if not claim.assumptions:
            missing_fields.append("assumptions")
        if not claim.identifiability_conditions:
            missing_fields.append("identifiability_conditions")
        if claim.evidence_kind == EvidenceKind.NONE:
            missing_fields.append("evidence_kind")
        if missing_fields:
            return CausalAnalysisVerdict(
                claim_id=claim.claim_id,
                status=SemanticAnalysisStatus.SEMANTIC_INCOMPLETE,
                valid=False,
                distribution_semantics=claim.distribution_semantics,
                relation_kind=claim.relation_kind,
                error_code=RIR_E_CAUSAL_INCOMPLETE,
                reason=(
                    "Declaração causal incompleta; campos obrigatórios ausentes: "
                    + ", ".join(missing_fields)
                ),
                details={"missing_fields": missing_fields},
            )

        # Evidência puramente observacional sem identificação backdoor explícita é bloqueada.
        if claim.evidence_kind == EvidenceKind.OBSERVATIONAL:
            return CausalAnalysisVerdict(
                claim_id=claim.claim_id,
                status=SemanticAnalysisStatus.CAUSAL_CLAIM_UNSUPPORTED,
                valid=False,
                distribution_semantics=claim.distribution_semantics,
                relation_kind=claim.relation_kind,
                error_code=RIR_E_CAUSAL_OBSERVATIONAL_CONFUSION,
                reason=(
                    "Evidência puramente observacional P(Y|X) não sustenta P(Y|do(X)) sem "
                    "identificação backdoor verificada ou evidência experimental intervencional."
                ),
            )

        try:
            backdoor_report = self.verify_backdoor_adjustment(
                claim.graph,
                claim.treatment,
                claim.outcome,
                claim.adjustment_set,
            )
        except RealityCompilerError as exc:
            return CausalAnalysisVerdict(
                claim_id=claim.claim_id,
                status=exc.status,
                valid=False,
                distribution_semantics=claim.distribution_semantics,
                relation_kind=claim.relation_kind,
                error_code=exc.error_code,
                reason=str(exc),
                details=exc.details,
            )

        return CausalAnalysisVerdict(
            claim_id=claim.claim_id,
            status=SemanticAnalysisStatus.SEMANTIC_VALID,
            valid=True,
            distribution_semantics=claim.distribution_semantics,
            relation_kind=claim.relation_kind,
            reason=(
                "Inferência intervencional P(Y|do(X)) identificada sob critério backdoor "
                "verificado no DAG mutilado."
            ),
            backdoor_report=backdoor_report,
        )

    @staticmethod
    def evaluate_competing_hypotheses(
        observation_id: str,
        hypotheses: Sequence[CompetingHypothesisRecord],
    ) -> CompetingHypothesesVerdict:
        """Preserva hipóteses causais concorrentes sob observação isolada (`RIR-FX-007` / `I07`)."""
        if not observation_id or not observation_id.strip():
            raise CausalSemanticsError(
                RIR_E_CAUSAL_INCOMPLETE,
                "Identificador de observação não pode ser vazio.",
                status=SemanticAnalysisStatus.SEMANTIC_INVALID,
            )
        preserved = tuple(
            CompetingHypothesisRecord(
                hypothesis_id=h.hypothesis_id,
                statement=h.statement,
                epistemic_state="PROPOSED",
            )
            for h in hypotheses
        )
        return CompetingHypothesesVerdict(
            observation_id=observation_id,
            preserved_hypotheses=preserved,
            causal_conclusion="NOT_ESTABLISHED",
        )


# ---------------------------------------------------------------------------
# RC-M10: Adaptador Fail-Closed de Execução Física sobre ActionGateClient
# ---------------------------------------------------------------------------


def _is_valid_nonzero_bytes32_hex(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if not value.startswith("0x") or len(value) != 66:
        return False
    body = value[2:]
    if not is_strict_hex(body, expected_len=64, lowercase_only=True):
        return False
    return value != ZERO_BYTES32_HEX


@dataclass(frozen=True, slots=True)
class PhysicalInterventionProposal:
    """Proposta de execução submetida ao portão `RC-M10`."""

    intervention_id: str
    goal: str
    anchor_state: str
    action: str
    action_scope: str
    execution_kind: ExecutionKind = ExecutionKind.PHYSICAL_INTERVENTION
    status: InterventionStatus = InterventionStatus.PROPOSED
    telemetry: Mapping[str, Any] = field(default_factory=dict)
    step_index: int = 0
    causal_parents: tuple[str, ...] = ()
    plan_id: str | None = None
    dimensional_verdict: DimensionalCheckVerdict | None = None
    causal_verdict: CausalAnalysisVerdict | None = None

    def normalized_scope(self) -> str:
        return _normalize_bytes32_or_hash(self.action_scope)


@dataclass(frozen=True, slots=True)
class PhysicalExecutionRecord:
    """Registro auditável de execução física autorizada pelo seam `ActionGate`."""

    intervention_id: str
    execution_kind: ExecutionKind
    action: str
    action_scope: str
    receipt_hash: str
    terminal_state: str
    mmr_root: str
    sequence: int
    actuator_output: Any
    record_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": RC_CAUSAL_GATE_SCHEMA_VERSION,
            "intervention_id": self.intervention_id,
            "execution_kind": self.execution_kind.value,
            "action": self.action,
            "action_scope": self.action_scope,
            "receipt_hash": self.receipt_hash,
            "terminal_state": self.terminal_state,
            "mmr_root": self.mmr_root,
            "sequence": self.sequence,
            "record_digest": self.record_digest,
        }


def _compute_physical_record_digest(payload: Mapping[str, Any]) -> str:
    canonical = jcs_canonical_bytes(dict(payload))
    digest = hashlib.sha256(
        RC_PHYSICAL_RECORD_DIGEST_DOMAIN.encode("utf-8") + canonical
    ).hexdigest()
    return f"0x{digest}"


class RcM10PhysicalExecutionGate:
    """Adaptador fail-closed de `RC-M10` sobre `ActionGateClient` / `EvmActionGateAdapter`.

    Invariante `I11` (`RC-T011`): nenhuma intervenção física pode ser despachada
    sem um `ActionGateReceipt` aprovado, finalizado em `E_EXEC` (`seam_s7_approved=True`),
    com `receipt_hash` válido não nulo e escopo compatível.
    """

    def __init__(
        self,
        action_gate: ActionGateClient | EvmActionGateAdapter | None = None,
        *,
        allowed_scopes: Sequence[str] | None = None,
        require_semantic_precheck: bool = False,
    ) -> None:
        self._action_gate = action_gate
        self._allowed_scopes: frozenset[str] | None = (
            frozenset(_normalize_bytes32_or_hash(scope) for scope in allowed_scopes)
            if allowed_scopes is not None
            else None
        )
        self._require_semantic_precheck = bool(require_semantic_precheck)
        self.execution_history: list[PhysicalExecutionRecord] = []

    def execute_simulation(
        self,
        proposal: PhysicalInterventionProposal,
        *,
        simulator: Callable[[PhysicalInterventionProposal], TSimulationResult],
    ) -> TSimulationResult:
        """Executa exclusivamente simulações computacionais (separadas de execução física)."""
        if proposal.execution_kind != ExecutionKind.SIMULATION:
            raise RcM10PhysicalExecutionError(
                "Intervenção física não pode ser encaminhada pela trilha de simulação (`RC-M10`).",
                error_code=RIR_E_EXEC_001,
                details={"intervention_id": proposal.intervention_id},
            )
        self._check_semantic_verdicts(proposal, mandatory=False)
        return simulator(proposal)

    def _check_semantic_verdicts(
        self,
        proposal: PhysicalInterventionProposal,
        *,
        mandatory: bool,
    ) -> None:
        if mandatory and proposal.dimensional_verdict is None and proposal.causal_verdict is None:
            raise RcM10PhysicalExecutionError(
                "Pré-checagem semântica `RC-M07` obrigatória ausente para execução física.",
                error_code=RIR_E_EXEC_SEMANTIC_PRECHECK,
                details={"intervention_id": proposal.intervention_id},
            )
        if proposal.dimensional_verdict is not None and (
            not proposal.dimensional_verdict.valid
            or proposal.dimensional_verdict.status != SemanticAnalysisStatus.SEMANTIC_VALID
        ):
            raise RcM10PhysicalExecutionError(
                "Execução bloqueada: pré-checagem dimensional `RC-M07` falhou "
                f"({proposal.dimensional_verdict.error_code}).",
                error_code=RIR_E_EXEC_SEMANTIC_PRECHECK,
                details={
                    "intervention_id": proposal.intervention_id,
                    "dimensional_error": proposal.dimensional_verdict.error_code,
                },
            )
        if proposal.causal_verdict is not None and (
            not proposal.causal_verdict.valid
            or proposal.causal_verdict.status != SemanticAnalysisStatus.SEMANTIC_VALID
        ):
            raise RcM10PhysicalExecutionError(
                "Execução bloqueada: pré-checagem causal `RC-M07` falhou "
                f"({proposal.causal_verdict.error_code}).",
                error_code=RIR_E_EXEC_SEMANTIC_PRECHECK,
                details={
                    "intervention_id": proposal.intervention_id,
                    "causal_error": proposal.causal_verdict.error_code,
                },
            )

    def _validate_physical_proposal_preconditions(
        self,
        proposal: PhysicalInterventionProposal,
    ) -> str:
        if proposal.execution_kind != ExecutionKind.PHYSICAL_INTERVENTION:
            raise RcM10PhysicalExecutionError(
                "Gate físico `RC-M10` aceita apenas propostas de `PHYSICAL_INTERVENTION`.",
                error_code=RIR_E_EXEC_001,
                details={"intervention_id": proposal.intervention_id},
            )
        if proposal.status != InterventionStatus.AUTHORIZED:
            raise RcM10PhysicalExecutionError(
                f"Intervenção física '{proposal.intervention_id}' bloqueada no estado "
                f"'{proposal.status.value}'; exige status AUTHORIZED (`RIR-FX-012`).",
                error_code=RIR_E_EXEC_001,
                details={
                    "intervention_id": proposal.intervention_id,
                    "status": proposal.status.value,
                },
            )
        if not proposal.action_scope or not proposal.action_scope.strip():
            raise RcM10PhysicalExecutionError(
                "Intervenção física exige `action_scope` explícito.",
                error_code=RIR_E_EXEC_SCOPE_MISMATCH,
                details={"intervention_id": proposal.intervention_id},
            )
        normalized_scope = proposal.normalized_scope()
        if self._allowed_scopes is not None and normalized_scope not in self._allowed_scopes:
            raise RcM10PhysicalExecutionError(
                f"Escopo '{proposal.action_scope}' fora dos escopos autorizados do gate físico.",
                error_code=RIR_E_EXEC_SCOPE_MISMATCH,
                details={
                    "intervention_id": proposal.intervention_id,
                    "action_scope": normalized_scope,
                },
            )
        self._check_semantic_verdicts(proposal, mandatory=self._require_semantic_precheck)
        return normalized_scope

    def verify_action_gate_receipt(
        self,
        receipt: ActionGateReceipt | None,
        *,
        expected_action_scope: str,
        expected_action: str,
    ) -> ActionGateReceipt:
        """Valida em modo estritamente fail-closed um `ActionGateReceipt` antes da atuação física."""
        if not isinstance(receipt, ActionGateReceipt):
            raise RcM10PhysicalExecutionError(
                "Execução física bloqueada: `ActionGateReceipt` ausente ou de tipo inválido.",
                error_code=RIR_E_EXEC_001,
            )
        if not receipt.approved:
            raise RcM10PhysicalExecutionError(
                "Execução física bloqueada: `ActionGateReceipt` não aprovado "
                f"(reason_code={receipt.reason_code}).",
                error_code=RIR_E_EXEC_001,
                details={"reason_code": receipt.reason_code},
            )
        terminal_state = receipt.resolved_terminal_state()
        if not receipt.seam_s7_approved or terminal_state != TERMINAL_STATE_E_EXEC:
            raise RcM10PhysicalExecutionError(
                "Execução física bloqueada: recibo sem finalização `E_EXEC` / `seam_s7_approved`.",
                error_code=RIR_E_EXEC_001,
                details={
                    "terminal_state": terminal_state,
                    "seam_s7_approved": bool(receipt.seam_s7_approved),
                },
            )
        if not _is_valid_nonzero_bytes32_hex(receipt.receipt_hash):
            raise RcM10PhysicalExecutionError(
                "Execução física bloqueada: `receipt_hash` ausente, zerado ou malformado.",
                error_code=RIR_E_EXEC_001,
                details={"receipt_hash": receipt.receipt_hash},
            )
        normalized_expected_scope = _normalize_bytes32_or_hash(expected_action_scope)
        normalized_receipt_scope = _normalize_bytes32_or_hash(receipt.action_scope)
        if normalized_receipt_scope != normalized_expected_scope:
            raise RcM10PhysicalExecutionError(
                "Execução física bloqueada: `action_scope` do recibo diverge da proposta.",
                error_code=RIR_E_EXEC_SCOPE_MISMATCH,
                details={
                    "expected_scope": normalized_expected_scope,
                    "receipt_scope": normalized_receipt_scope,
                },
            )
        if receipt.action != expected_action:
            raise RcM10PhysicalExecutionError(
                "Execução física bloqueada: `action` do recibo diverge da proposta.",
                error_code=RIR_E_EXEC_001,
                details={
                    "expected_action": expected_action,
                    "receipt_action": receipt.action,
                },
            )
        return receipt

    def execute_physical_with_receipt(
        self,
        proposal: PhysicalInterventionProposal,
        *,
        receipt: ActionGateReceipt | None,
        actuator: Callable[[PhysicalInterventionProposal, ActionGateReceipt], TActuatorResult],
    ) -> PhysicalExecutionRecord:
        """Despacha intervenção física somente após validar `proposal` e `ActionGateReceipt`."""
        normalized_scope = self._validate_physical_proposal_preconditions(proposal)
        verified_receipt = self.verify_action_gate_receipt(
            receipt,
            expected_action_scope=normalized_scope,
            expected_action=proposal.action,
        )
        output = actuator(proposal, verified_receipt)
        return self._record_execution(proposal, verified_receipt, output)

    def authorize_and_execute_physical(
        self,
        proposal: PhysicalInterventionProposal,
        *,
        actuator: Callable[[PhysicalInterventionProposal, ActionGateReceipt], TActuatorResult],
    ) -> PhysicalExecutionRecord:
        """Solicita autorização via `ActionGateClient`/`EvmActionGateAdapter` e executa em modo fail-closed."""
        normalized_scope = self._validate_physical_proposal_preconditions(proposal)
        if self._action_gate is None:
            raise RcM10PhysicalExecutionError(
                "Execução física bloqueada: nenhum `ActionGateClient` configurado no gate `RC-M10`.",
                error_code=RIR_E_EXEC_001,
                details={"intervention_id": proposal.intervention_id},
            )

        try:
            if isinstance(self._action_gate, EvmActionGateAdapter):
                before_len = len(self._action_gate.history)
                exec_result = self._action_gate.execute_action(
                    goal=proposal.goal,
                    anchor_state=proposal.anchor_state,
                    action=proposal.action,
                    telemetry=dict(proposal.telemetry),
                    step_index=proposal.step_index,
                    causal_parents=proposal.causal_parents,
                    action_scope=normalized_scope,
                    plan_id=proposal.plan_id,
                )
                if not exec_result.approved or len(self._action_gate.history) <= before_len:
                    raise RcM10PhysicalExecutionError(
                        "Execução física bloqueada pelo `EvmActionGateAdapter` "
                        f"(reason_code={exec_result.reason_code}).",
                        error_code=RIR_E_EXEC_001,
                        details={"reason_code": exec_result.reason_code},
                    )
                receipt = self._action_gate.history[-1]
            elif isinstance(self._action_gate, ActionGateClient):
                receipt = self._action_gate.execute_action(
                    action=proposal.action,
                    goal=proposal.goal,
                    anchor=proposal.anchor_state,
                    telemetry=dict(proposal.telemetry),
                    step_index=proposal.step_index,
                    causal_parents=proposal.causal_parents,
                    action_scope=normalized_scope,
                    plan_id=proposal.plan_id,
                )
            else:
                raise RcM10PhysicalExecutionError(
                    "Cliente `ActionGate` inválido; exige `ActionGateClient` ou `EvmActionGateAdapter`.",
                    error_code=RIR_E_EXEC_001,
                )
        except RcM10PhysicalExecutionError:
            raise
        except Exception as exc:
            raise RcM10PhysicalExecutionError(
                f"Execução física bloqueada por falha no `ActionGateClient` (fail-closed): {exc}",
                error_code=RIR_E_EXEC_001,
                details={"intervention_id": proposal.intervention_id},
            ) from exc

        verified_receipt = self.verify_action_gate_receipt(
            receipt,
            expected_action_scope=normalized_scope,
            expected_action=proposal.action,
        )
        output = actuator(proposal, verified_receipt)
        return self._record_execution(proposal, verified_receipt, output)

    def _record_execution(
        self,
        proposal: PhysicalInterventionProposal,
        receipt: ActionGateReceipt,
        output: Any,
    ) -> PhysicalExecutionRecord:
        payload = {
            "schema_version": RC_CAUSAL_GATE_SCHEMA_VERSION,
            "intervention_id": proposal.intervention_id,
            "execution_kind": proposal.execution_kind.value,
            "action": proposal.action,
            "action_scope": receipt.action_scope,
            "receipt_hash": receipt.receipt_hash,
            "terminal_state": receipt.resolved_terminal_state(),
            "mmr_root": receipt.mmr_root,
            "sequence": receipt.sequence,
        }
        record = PhysicalExecutionRecord(
            intervention_id=proposal.intervention_id,
            execution_kind=proposal.execution_kind,
            action=proposal.action,
            action_scope=receipt.action_scope,
            receipt_hash=receipt.receipt_hash,
            terminal_state=receipt.resolved_terminal_state(),
            mmr_root=receipt.mmr_root,
            sequence=receipt.sequence,
            actuator_output=output,
            record_digest=_compute_physical_record_digest(payload),
        )
        self.execution_history.append(record)
        return record


__all__ = [
    "DIM_ACCELERATION",
    "DIM_AMOUNT_OF_SUBSTANCE",
    "DIM_ELECTRIC_CHARGE",
    "DIM_ELECTRIC_CURRENT",
    "DIM_ENERGY",
    "DIM_FORCE",
    "DIM_FREQUENCY",
    "DIM_LENGTH",
    "DIM_LUMINOUS_INTENSITY",
    "DIM_MASS",
    "DIM_POWER",
    "DIM_PRESSURE",
    "DIM_TEMPERATURE",
    "DIM_TIME",
    "DIM_VELOCITY",
    "DIM_VOLTAGE",
    "DIMENSIONLESS",
    "RC_CAUSAL_GATE_SCHEMA_VERSION",
    "RC_PHYSICAL_RECORD_DIGEST_DOMAIN",
    "RIR_E_CAUSAL_BACKDOOR_UNBLOCKED",
    "RIR_E_CAUSAL_COLLIDER_BIAS",
    "RIR_E_CAUSAL_CYCLE",
    "RIR_E_CAUSAL_INCOMPLETE",
    "RIR_E_CAUSAL_OBSERVATIONAL_CONFUSION",
    "RIR_E_CAUSAL_UNKNOWN_VARIABLE",
    "RIR_E_EXEC_001",
    "RIR_E_EXEC_005",
    "RIR_E_EXEC_SCOPE_MISMATCH",
    "RIR_E_EXEC_SEMANTIC_PRECHECK",
    "RIR_E_TYPE_DIMENSION_MISMATCH",
    "RIR_E_TYPE_INVALID_NUMERIC",
    "RIR_E_TYPE_TEMPERATURE_SCALE",
    "RIR_E_TYPE_UNKNOWN_UNIT",
    "BackdoorVerificationReport",
    "CausalAnalysisVerdict",
    "CausalClaimSpec",
    "CausalEdgeSpec",
    "CausalGraphSpec",
    "CausalSemanticsError",
    "CompetingHypothesesVerdict",
    "CompetingHypothesisRecord",
    "DimensionalCheckVerdict",
    "DimensionalMismatchError",
    "DimensionVector",
    "DistributionSemantics",
    "EvidenceKind",
    "ExecutionKind",
    "InterventionStatus",
    "PhysicalExecutionRecord",
    "PhysicalInterventionProposal",
    "Quantity",
    "RcM07SemanticCausalAnalyzer",
    "RcM10PhysicalExecutionError",
    "RcM10PhysicalExecutionGate",
    "RealityCompilerError",
    "RelationKind",
    "SemanticAnalysisStatus",
    "UnitRegistry",
    "UnitSpec",
    "build_default_unit_registry",
]
