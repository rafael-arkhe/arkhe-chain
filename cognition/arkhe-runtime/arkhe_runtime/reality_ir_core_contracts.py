"""Contratos, tipos fechados, dimensões SI e protocolos do núcleo Reality IR (`RC-M01..RC-M06`).

Este módulo define exclusivamente a superfície contratual stdlib-only do núcleo
Reality IR & Epistemic Parser sob disciplina estritamente *fail-closed*
(`RC-I01..RC-I06`):

- Enums epistemológicos fechados (`Observation`, `Model`, `Hypothesis`,
  `Assumption`, `Inference`, `Prediction`, `Intervention`, `Evidence`, `Unknown`);
- Dimensões SI (`DimensionVector` com expoentes inteiros exatos);
- Extensões isoladas de ontologia (`RealityIR.Core`, `RealityIR.Physical`,
  `RealityIR.Quantum`, `RealityIR.Biological`, `RealityIR.Cognitive`,
  `RealityIR.Information`, `RealityIR.Causal`, `RealityIR.Mathematical`);
- Exceções determinísticas *fail-closed* mapeadas aos invariantes `RC-I01..RC-I06`;
- Protocolos públicos de `ObservationGateway`, `CalibrationEngine`,
  `EpistemicParser`, `OntologyRegistry` e `HypothesisGenerator`.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.f01_jcs_core import (
    JCS_MAX_SAFE_INT,
    is_strict_sha256_hex,
    normalize_utf8_nfc,
)

# =============================================================================
# Constantes Canônicas Reality IR
# =============================================================================

REALITY_IR_SCHEMA_VERSION: str = "1.0.0"
REALITY_IR_CANON_PROFILE: str = "RFC8785-JCS-NFC"

SI_BASE_DIMENSION_NAMES: tuple[str, ...] = (
    "length",
    "mass",
    "time",
    "electric_current",
    "temperature",
    "amount_of_substance",
    "luminous_intensity",
)


# =============================================================================
# Códigos de Erro Canônicos e Exceções Fail-Closed (`RC-I01..RC-I06`)
# =============================================================================


class RealityIRErrorCode(str, Enum):
    """Códigos de erro canônicos *fail-closed* do núcleo Reality IR."""

    ERR_OBSERVATION_MUTATION = "ERR_OBSERVATION_MUTATION"
    ERR_OBSERVATION_REINTERPRETATION = "ERR_OBSERVATION_REINTERPRETATION"
    ERR_OBSERVATION_NOT_FOUND = "ERR_OBSERVATION_NOT_FOUND"
    ERR_OBSERVATION_INTEGRITY_MISMATCH = "ERR_OBSERVATION_INTEGRITY_MISMATCH"
    ERR_CALIBRATION_REQUIRED = "ERR_CALIBRATION_REQUIRED"
    ERR_CALIBRATION_INVALID_PARAMETER = "ERR_CALIBRATION_INVALID_PARAMETER"
    ERR_UNCERTAINTY_INVALID = "ERR_UNCERTAINTY_INVALID"
    ERR_RESOLUTION_INVALID = "ERR_RESOLUTION_INVALID"
    ERR_SI_UNIT_INVALID = "ERR_SI_UNIT_INVALID"
    ERR_DIMENSIONAL_MISMATCH = "ERR_DIMENSIONAL_MISMATCH"
    ERR_DIMENSION_EXPONENT_INVALID = "ERR_DIMENSION_EXPONENT_INVALID"
    ERR_EPISTEMIC_LAUNDERING = "ERR_EPISTEMIC_LAUNDERING"
    ERR_SYNTHETIC_AS_EMPIRICAL = "ERR_SYNTHETIC_AS_EMPIRICAL"
    ERR_ONTOLOGY_NAMESPACE_COLLISION = "ERR_ONTOLOGY_NAMESPACE_COLLISION"
    ERR_ONTOLOGY_SILENT_OVERWRITE = "ERR_ONTOLOGY_SILENT_OVERWRITE"
    ERR_ONTOLOGY_SYMBOL_ISOLATION = "ERR_ONTOLOGY_SYMBOL_ISOLATION"
    ERR_ONTOLOGY_UNKNOWN_NAMESPACE = "ERR_ONTOLOGY_UNKNOWN_NAMESPACE"
    ERR_HYPOTHESIS_ASSUMPTIONS_REQUIRED = "ERR_HYPOTHESIS_ASSUMPTIONS_REQUIRED"
    ERR_HYPOTHESIS_FALSIFICATION_REQUIRED = "ERR_HYPOTHESIS_FALSIFICATION_REQUIRED"
    ERR_HYPOTHESIS_VERSION_CONFLICT = "ERR_HYPOTHESIS_VERSION_CONFLICT"
    ERR_HYPOTHESIS_COMPETING_REQUIRED = "ERR_HYPOTHESIS_COMPETING_REQUIRED"
    ERR_REALITY_IR_SCHEMA_VIOLATION = "ERR_REALITY_IR_SCHEMA_VIOLATION"
    ERR_REALITY_IR_SERIALIZATION = "ERR_REALITY_IR_SERIALIZATION"
    ERR_REALITY_IR_CAUSAL_INTEGRITY = "ERR_REALITY_IR_CAUSAL_INTEGRITY"


class RealityIRError(ValueError):
    """Exceção base determinística *fail-closed* do núcleo Reality IR."""

    def __init__(
        self,
        message: str,
        *,
        error_code: RealityIRErrorCode | str = RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
        invariant: str = "RC-I06",
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code: str = (
            error_code.value if isinstance(error_code, RealityIRErrorCode) else str(error_code)
        )
        self.invariant: str = invariant
        self.details: dict[str, Any] = dict(details) if details is not None else {}


class ObservationIntegrityError(RealityIRError):
    """Violação de imutabilidade ou reinterpretação silenciosa de observação (`RC-I01`)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: RealityIRErrorCode = RealityIRErrorCode.ERR_OBSERVATION_REINTERPRETATION,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message, error_code=error_code, invariant="RC-I01", details=details)


class CalibrationError(RealityIRError):
    """Violação de calibração, unidade SI, resolução ou incerteza finita (`RC-I02`)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: RealityIRErrorCode = RealityIRErrorCode.ERR_CALIBRATION_REQUIRED,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message, error_code=error_code, invariant="RC-I02", details=details)


class DimensionalMismatchError(RealityIRError):
    """Violação de consistência dimensional ou expoente SI inválido (`RC-I02` / `RC-I06`)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: RealityIRErrorCode = RealityIRErrorCode.ERR_DIMENSIONAL_MISMATCH,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message, error_code=error_code, invariant="RC-I02", details=details)


class EpistemicLaunderingError(RealityIRError):
    """Bloqueio mecânico contra *epistemic laundering* (`RC-I03`)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: RealityIRErrorCode = RealityIRErrorCode.ERR_EPISTEMIC_LAUNDERING,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message, error_code=error_code, invariant="RC-I03", details=details)


class OntologyIsolationError(RealityIRError):
    """Violação de isolamento de namespace ou sobrescrita silenciosa na ontologia (`RC-I04`)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: RealityIRErrorCode = RealityIRErrorCode.ERR_ONTOLOGY_NAMESPACE_COLLISION,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message, error_code=error_code, invariant="RC-I04", details=details)


class HypothesisAuditError(RealityIRError):
    """Violação de auditabilidade, premissas ou critérios de falsificação (`RC-I05`)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: RealityIRErrorCode = RealityIRErrorCode.ERR_HYPOTHESIS_ASSUMPTIONS_REQUIRED,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message, error_code=error_code, invariant="RC-I05", details=details)


class RealityIRSerializationError(RealityIRError):
    """Violação de serialização canônica JCS RFC 8785 ou JSON estrito (`RC-I06`)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: RealityIRErrorCode = RealityIRErrorCode.ERR_REALITY_IR_SERIALIZATION,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message, error_code=error_code, invariant="RC-I06", details=details)


# =============================================================================
# Enums Epistemológicos, de Origem, Ontologia e Causalidade Fechados
# =============================================================================


class EpistemicKind(str, Enum):
    """Taxonomia epistemológica fechada do Reality IR (`RC-I03`)."""

    OBSERVATION = "Observation"
    MODEL = "Model"
    HYPOTHESIS = "Hypothesis"
    ASSUMPTION = "Assumption"
    INFERENCE = "Inference"
    PREDICTION = "Prediction"
    INTERVENTION = "Intervention"
    EVIDENCE = "Evidence"
    UNKNOWN = "Unknown"


EMPIRICAL_EPISTEMIC_KINDS: frozenset[EpistemicKind] = frozenset(
    {
        EpistemicKind.OBSERVATION,
        EpistemicKind.EVIDENCE,
    }
)

NON_EMPIRICAL_EPISTEMIC_KINDS: frozenset[EpistemicKind] = frozenset(
    {
        EpistemicKind.MODEL,
        EpistemicKind.HYPOTHESIS,
        EpistemicKind.ASSUMPTION,
        EpistemicKind.INFERENCE,
        EpistemicKind.PREDICTION,
        EpistemicKind.INTERVENTION,
        EpistemicKind.UNKNOWN,
    }
)


class DataOrigin(str, Enum):
    """Origem declarada de um registro ou afirmação no Reality IR."""

    EMPIRICAL_SENSOR = "EMPIRICAL_SENSOR"
    SYNTHETIC = "SYNTHETIC"
    SIMULATED = "SIMULATED"
    DERIVED = "DERIVED"
    UNKNOWN_ORIGIN = "UNKNOWN_ORIGIN"


NON_EMPIRICAL_DATA_ORIGINS: frozenset[DataOrigin] = frozenset(
    {
        DataOrigin.SYNTHETIC,
        DataOrigin.SIMULATED,
        DataOrigin.DERIVED,
        DataOrigin.UNKNOWN_ORIGIN,
    }
)


class OntologyNamespace(str, Enum):
    """Namespaces fechados e isolados de extensões de ontologia `RealityIR.*` (`RC-I04`)."""

    CORE = "RealityIR.Core"
    PHYSICAL = "RealityIR.Physical"
    QUANTUM = "RealityIR.Quantum"
    BIOLOGICAL = "RealityIR.Biological"
    COGNITIVE = "RealityIR.Cognitive"
    INFORMATION = "RealityIR.Information"
    CAUSAL = "RealityIR.Causal"
    MATHEMATICAL = "RealityIR.Mathematical"


class CausalRelationKind(str, Enum):
    """Tipos fechados de arestas causais e epistêmicas na AST do Reality IR."""

    CAUSES = "CAUSES"
    INTERVENES_ON = "INTERVENES_ON"
    INFLUENCES = "INFLUENCES"
    CONDITIONED_ON = "CONDITIONED_ON"
    CORRELATES_WITH = "CORRELATES_WITH"
    SUPPORTS = "SUPPORTS"
    FALSIFIES = "FALSIFIES"


# =============================================================================
# Validadores Auxiliares Fail-Closed (Sem Uso de `assert`)
# =============================================================================


def _require_non_empty_str(
    value: Any,
    field_name: str,
    *,
    error_cls: type[RealityIRError] = RealityIRError,
    error_code: RealityIRErrorCode = RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise error_cls(
            f"Campo '{field_name}' deve ser string não vazia.",
            error_code=error_code,
            details={"field": field_name},
        )
    return normalize_utf8_nfc(value)


def _require_exact_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise DimensionalMismatchError(
            f"Expoente dimensional '{field_name}' deve ser int exato, obtido {type(value).__name__}.",
            error_code=RealityIRErrorCode.ERR_DIMENSION_EXPONENT_INVALID,
            details={"field": field_name, "type": type(value).__name__},
        )
    if abs(value) > JCS_MAX_SAFE_INT:
        raise DimensionalMismatchError(
            f"Expoente dimensional '{field_name}' excede faixa segura IEEE-754: {value}.",
            error_code=RealityIRErrorCode.ERR_DIMENSION_EXPONENT_INVALID,
            details={"field": field_name, "value": value},
        )
    return value


def _require_finite_number(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    strictly_positive: bool = False,
    error_cls: type[RealityIRError] = CalibrationError,
    error_code: RealityIRErrorCode = RealityIRErrorCode.ERR_CALIBRATION_INVALID_PARAMETER,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise error_cls(
            f"Campo numérico '{field_name}' deve ser int ou float finito, obtido {type(value).__name__}.",
            error_code=error_code,
            details={"field": field_name, "type": type(value).__name__},
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise error_cls(
            f"Campo numérico '{field_name}' não pode ser NaN ou Inf: {value!r}.",
            error_code=error_code,
            details={"field": field_name, "value": repr(value)},
        )
    if strictly_positive and numeric <= 0.0:
        raise error_cls(
            f"Campo numérico '{field_name}' deve ser estritamente positivo (> 0), obtido {numeric}.",
            error_code=error_code,
            details={"field": field_name, "value": numeric},
        )
    if min_value is not None and numeric < min_value:
        raise error_cls(
            f"Campo numérico '{field_name}' deve ser >= {min_value}, obtido {numeric}.",
            error_code=error_code,
            details={"field": field_name, "value": numeric, "min_value": min_value},
        )
    return numeric


# =============================================================================
# Dimensões SI (`DimensionVector` com Expoentes Inteiros Exatos)
# =============================================================================


@dataclass(frozen=True)
class DimensionVector:
    """Vetor de dimensões de base do SI com expoentes inteiros exatos (`L, M, T, I, Θ, N, J`)."""

    length: int = 0
    mass: int = 0
    time: int = 0
    electric_current: int = 0
    temperature: int = 0
    amount_of_substance: int = 0
    luminous_intensity: int = 0

    def __post_init__(self) -> None:
        for name in SI_BASE_DIMENSION_NAMES:
            _require_exact_int(getattr(self, name), name)

    @property
    def is_dimensionless(self) -> bool:
        """Retorna True se todos os 7 expoentes SI forem zero."""
        return all(getattr(self, name) == 0 for name in SI_BASE_DIMENSION_NAMES)

    def __mul__(self, other: DimensionVector) -> DimensionVector:
        if not isinstance(other, DimensionVector):
            raise DimensionalMismatchError(
                f"Multiplicação dimensional requer DimensionVector, obtido {type(other).__name__}.",
                error_code=RealityIRErrorCode.ERR_DIMENSIONAL_MISMATCH,
            )
        return DimensionVector(
            length=self.length + other.length,
            mass=self.mass + other.mass,
            time=self.time + other.time,
            electric_current=self.electric_current + other.electric_current,
            temperature=self.temperature + other.temperature,
            amount_of_substance=self.amount_of_substance + other.amount_of_substance,
            luminous_intensity=self.luminous_intensity + other.luminous_intensity,
        )

    def __truediv__(self, other: DimensionVector) -> DimensionVector:
        if not isinstance(other, DimensionVector):
            raise DimensionalMismatchError(
                f"Divisão dimensional requer DimensionVector, obtido {type(other).__name__}.",
                error_code=RealityIRErrorCode.ERR_DIMENSIONAL_MISMATCH,
            )
        return DimensionVector(
            length=self.length - other.length,
            mass=self.mass - other.mass,
            time=self.time - other.time,
            electric_current=self.electric_current - other.electric_current,
            temperature=self.temperature - other.temperature,
            amount_of_substance=self.amount_of_substance - other.amount_of_substance,
            luminous_intensity=self.luminous_intensity - other.luminous_intensity,
        )

    def __pow__(self, exponent: int) -> DimensionVector:
        exp = _require_exact_int(exponent, "exponent")
        return DimensionVector(
            length=self.length * exp,
            mass=self.mass * exp,
            time=self.time * exp,
            electric_current=self.electric_current * exp,
            temperature=self.temperature * exp,
            amount_of_substance=self.amount_of_substance * exp,
            luminous_intensity=self.luminous_intensity * exp,
        )

    def to_dict(self) -> dict[str, int]:
        """Serializa o vetor dimensional em dicionário canônico de expoentes inteiros."""
        return {name: getattr(self, name) for name in SI_BASE_DIMENSION_NAMES}

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> DimensionVector:
        """Constrói `DimensionVector` de forma estrita, rejeitando campos desconhecidos ou ausentes."""
        if not isinstance(raw, Mapping):
            raise DimensionalMismatchError(
                f"DimensionVector requer mapeamento, obtido {type(raw).__name__}.",
                error_code=RealityIRErrorCode.ERR_DIMENSION_EXPONENT_INVALID,
            )
        expected = set(SI_BASE_DIMENSION_NAMES)
        actual = set(raw.keys())
        if actual != expected:
            missing = sorted(expected - actual)
            extra = sorted(actual - expected)
            raise DimensionalMismatchError(
                f"Chaves inválidas em DimensionVector (ausentes={missing}, extras={extra}).",
                error_code=RealityIRErrorCode.ERR_DIMENSION_EXPONENT_INVALID,
                details={"missing": missing, "extra": extra},
            )
        return cls(
            length=raw["length"],
            mass=raw["mass"],
            time=raw["time"],
            electric_current=raw["electric_current"],
            temperature=raw["temperature"],
            amount_of_substance=raw["amount_of_substance"],
            luminous_intensity=raw["luminous_intensity"],
        )


# Vetores SI canônicos frequentes
DIMENSIONLESS = DimensionVector()
DIM_LENGTH = DimensionVector(length=1)
DIM_MASS = DimensionVector(mass=1)
DIM_TIME = DimensionVector(time=1)
DIM_CURRENT = DimensionVector(electric_current=1)
DIM_TEMPERATURE = DimensionVector(temperature=1)
DIM_AMOUNT = DimensionVector(amount_of_substance=1)
DIM_LUMINOUS_INTENSITY = DimensionVector(luminous_intensity=1)
DIM_VELOCITY = DimensionVector(length=1, time=-1)
DIM_ACCELERATION = DimensionVector(length=1, time=-2)
DIM_FORCE = DimensionVector(mass=1, length=1, time=-2)
DIM_ENERGY = DimensionVector(mass=1, length=2, time=-2)


# =============================================================================
# Estruturas Imutáveis do Domínio (`RC-M01..RC-M06`)
# =============================================================================


@dataclass(frozen=True)
class CalibrationCertificate:
    """Certificado e parâmetros de calibração obrigatórios para medições (`RC-I02`)."""

    certificate_id: str
    instrument_id: str
    si_unit: str
    dimension: DimensionVector
    resolution: float
    uncertainty: float
    calibrated_at_utc: str
    valid_until_utc: str
    scale_factor: float = 1.0
    offset: float = 0.0
    parameters: tuple[tuple[str, float], ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str(
            self.certificate_id,
            "certificate_id",
            error_cls=CalibrationError,
            error_code=RealityIRErrorCode.ERR_CALIBRATION_REQUIRED,
        )
        _require_non_empty_str(
            self.instrument_id,
            "instrument_id",
            error_cls=CalibrationError,
            error_code=RealityIRErrorCode.ERR_CALIBRATION_REQUIRED,
        )
        _require_non_empty_str(
            self.si_unit,
            "si_unit",
            error_cls=CalibrationError,
            error_code=RealityIRErrorCode.ERR_SI_UNIT_INVALID,
        )
        if not isinstance(self.dimension, DimensionVector):
            raise CalibrationError(
                "Certificado de calibração exige DimensionVector válido.",
                error_code=RealityIRErrorCode.ERR_DIMENSIONAL_MISMATCH,
            )
        _require_finite_number(
            self.resolution,
            "resolution",
            strictly_positive=True,
            error_cls=CalibrationError,
            error_code=RealityIRErrorCode.ERR_RESOLUTION_INVALID,
        )
        _require_finite_number(
            self.uncertainty,
            "uncertainty",
            min_value=0.0,
            error_cls=CalibrationError,
            error_code=RealityIRErrorCode.ERR_UNCERTAINTY_INVALID,
        )
        _require_non_empty_str(
            self.calibrated_at_utc,
            "calibrated_at_utc",
            error_cls=CalibrationError,
            error_code=RealityIRErrorCode.ERR_CALIBRATION_REQUIRED,
        )
        _require_non_empty_str(
            self.valid_until_utc,
            "valid_until_utc",
            error_cls=CalibrationError,
            error_code=RealityIRErrorCode.ERR_CALIBRATION_REQUIRED,
        )
        _require_finite_number(
            self.scale_factor,
            "scale_factor",
            error_cls=CalibrationError,
            error_code=RealityIRErrorCode.ERR_CALIBRATION_INVALID_PARAMETER,
        )
        _require_finite_number(
            self.offset,
            "offset",
            error_cls=CalibrationError,
            error_code=RealityIRErrorCode.ERR_CALIBRATION_INVALID_PARAMETER,
        )
        if not isinstance(self.parameters, tuple):
            raise CalibrationError(
                "Parâmetros de calibração devem ser tupla imutável de pares (chave, valor).",
                error_code=RealityIRErrorCode.ERR_CALIBRATION_INVALID_PARAMETER,
            )
        seen_keys: set[str] = set()
        for pair in self.parameters:
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise CalibrationError(
                    "Cada parâmetro de calibração deve ser um par (str, float).",
                    error_code=RealityIRErrorCode.ERR_CALIBRATION_INVALID_PARAMETER,
                )
            key, val = pair
            norm_key = _require_non_empty_str(
                key,
                "parameters.key",
                error_cls=CalibrationError,
                error_code=RealityIRErrorCode.ERR_CALIBRATION_INVALID_PARAMETER,
            )
            if norm_key in seen_keys:
                raise CalibrationError(
                    f"Parâmetro de calibração duplicado: {norm_key!r}.",
                    error_code=RealityIRErrorCode.ERR_CALIBRATION_INVALID_PARAMETER,
                )
            seen_keys.add(norm_key)
            _require_finite_number(
                val,
                f"parameters.{norm_key}",
                error_cls=CalibrationError,
                error_code=RealityIRErrorCode.ERR_CALIBRATION_INVALID_PARAMETER,
            )


@dataclass(frozen=True)
class CalibratedMeasurement:
    """Medição calibrada imutável com unidade SI, dimensão, resolução e incerteza finita (`RC-I02`)."""

    value: float
    si_unit: str
    dimension: DimensionVector
    resolution: float
    uncertainty: float
    calibration_certificate_id: str
    raw_value: float | None = None

    def __post_init__(self) -> None:
        _require_finite_number(
            self.value,
            "value",
            error_cls=CalibrationError,
            error_code=RealityIRErrorCode.ERR_CALIBRATION_INVALID_PARAMETER,
        )
        _require_non_empty_str(
            self.si_unit,
            "si_unit",
            error_cls=CalibrationError,
            error_code=RealityIRErrorCode.ERR_SI_UNIT_INVALID,
        )
        if not isinstance(self.dimension, DimensionVector):
            raise CalibrationError(
                "CalibratedMeasurement exige DimensionVector válido.",
                error_code=RealityIRErrorCode.ERR_DIMENSIONAL_MISMATCH,
            )
        _require_finite_number(
            self.resolution,
            "resolution",
            strictly_positive=True,
            error_cls=CalibrationError,
            error_code=RealityIRErrorCode.ERR_RESOLUTION_INVALID,
        )
        _require_finite_number(
            self.uncertainty,
            "uncertainty",
            min_value=0.0,
            error_cls=CalibrationError,
            error_code=RealityIRErrorCode.ERR_UNCERTAINTY_INVALID,
        )
        _require_non_empty_str(
            self.calibration_certificate_id,
            "calibration_certificate_id",
            error_cls=CalibrationError,
            error_code=RealityIRErrorCode.ERR_CALIBRATION_REQUIRED,
        )
        if self.raw_value is not None:
            _require_finite_number(
                self.raw_value,
                "raw_value",
                error_cls=CalibrationError,
                error_code=RealityIRErrorCode.ERR_CALIBRATION_INVALID_PARAMETER,
            )


@dataclass(frozen=True)
class RawObservationRecord:
    """Registro imutável de observação bruta ancorado por hash SHA-256 JCS (`RC-I01`)."""

    observation_id: str
    source_id: str
    captured_at_utc: str
    origin: DataOrigin
    raw_payload_jcs_sha256: str
    raw_payload_canonical_json: str
    measurement: CalibratedMeasurement | None = None
    metadata: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str(
            self.observation_id,
            "observation_id",
            error_cls=ObservationIntegrityError,
            error_code=RealityIRErrorCode.ERR_OBSERVATION_INTEGRITY_MISMATCH,
        )
        _require_non_empty_str(
            self.source_id,
            "source_id",
            error_cls=ObservationIntegrityError,
            error_code=RealityIRErrorCode.ERR_OBSERVATION_INTEGRITY_MISMATCH,
        )
        _require_non_empty_str(
            self.captured_at_utc,
            "captured_at_utc",
            error_cls=ObservationIntegrityError,
            error_code=RealityIRErrorCode.ERR_OBSERVATION_INTEGRITY_MISMATCH,
        )
        if not isinstance(self.origin, DataOrigin):
            raise ObservationIntegrityError(
                f"Origem inválida para observação: {self.origin!r}.",
                error_code=RealityIRErrorCode.ERR_OBSERVATION_INTEGRITY_MISMATCH,
            )
        if not is_strict_sha256_hex(self.raw_payload_jcs_sha256, allow_zero=False):
            raise ObservationIntegrityError(
                "Digest SHA-256 JCS da carga bruta deve ser hexadecimal estrito de 64 caracteres.",
                error_code=RealityIRErrorCode.ERR_OBSERVATION_INTEGRITY_MISMATCH,
            )
        _require_non_empty_str(
            self.raw_payload_canonical_json,
            "raw_payload_canonical_json",
            error_cls=ObservationIntegrityError,
            error_code=RealityIRErrorCode.ERR_OBSERVATION_INTEGRITY_MISMATCH,
        )
        if self.measurement is not None and not isinstance(self.measurement, CalibratedMeasurement):
            raise CalibrationError(
                "Medição associada à observação deve ser CalibratedMeasurement.",
                error_code=RealityIRErrorCode.ERR_CALIBRATION_REQUIRED,
            )


@dataclass(frozen=True)
class OntologyExtensionSpec:
    """Especificação imutável de uma extensão de ontologia `RealityIR.*` (`RC-I04`)."""

    namespace: OntologyNamespace
    version: str
    symbols: tuple[str, ...]
    schema_digest_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.namespace, OntologyNamespace):
            raise OntologyIsolationError(
                f"Namespace de ontologia inválido: {self.namespace!r}.",
                error_code=RealityIRErrorCode.ERR_ONTOLOGY_UNKNOWN_NAMESPACE,
            )
        _require_non_empty_str(
            self.version,
            "version",
            error_cls=OntologyIsolationError,
            error_code=RealityIRErrorCode.ERR_ONTOLOGY_SYMBOL_ISOLATION,
        )
        if not isinstance(self.symbols, tuple) or not self.symbols:
            raise OntologyIsolationError(
                "Extensão de ontologia deve declarar tupla não vazia de símbolos qualificados.",
                error_code=RealityIRErrorCode.ERR_ONTOLOGY_SYMBOL_ISOLATION,
            )
        expected_prefix = f"{self.namespace.value}."
        seen: set[str] = set()
        for sym in self.symbols:
            norm_sym = _require_non_empty_str(
                sym,
                "symbols[]",
                error_cls=OntologyIsolationError,
                error_code=RealityIRErrorCode.ERR_ONTOLOGY_SYMBOL_ISOLATION,
            )
            if not norm_sym.startswith(expected_prefix) or len(norm_sym) <= len(expected_prefix):
                raise OntologyIsolationError(
                    f"Símbolo {norm_sym!r} viola isolamento do namespace {self.namespace.value!r}.",
                    error_code=RealityIRErrorCode.ERR_ONTOLOGY_SYMBOL_ISOLATION,
                    details={"symbol": norm_sym, "namespace": self.namespace.value},
                )
            if norm_sym in seen:
                raise OntologyIsolationError(
                    f"Símbolo duplicado na extensão {self.namespace.value!r}: {norm_sym!r}.",
                    error_code=RealityIRErrorCode.ERR_ONTOLOGY_NAMESPACE_COLLISION,
                    details={"symbol": norm_sym, "namespace": self.namespace.value},
                )
            seen.add(norm_sym)
        if not is_strict_sha256_hex(self.schema_digest_sha256, allow_zero=False):
            raise OntologyIsolationError(
                "schema_digest_sha256 deve ser SHA-256 hexadecimal estrito de 64 caracteres.",
                error_code=RealityIRErrorCode.ERR_ONTOLOGY_SYMBOL_ISOLATION,
            )


@dataclass(frozen=True)
class CompetingHypothesis:
    """Hipótese concorrente explicitamente versionada e falsificável (`RC-I05`)."""

    hypothesis_id: str
    version: int
    namespace: OntologyNamespace
    claim: str
    assumptions: tuple[str, ...]
    falsification_criteria: tuple[str, ...]
    supporting_observation_ids: tuple[str, ...] = ()
    competing_with_ids: tuple[str, ...] = ()
    epistemic_kind: EpistemicKind = EpistemicKind.HYPOTHESIS
    digest_sha256: str = ""

    def __post_init__(self) -> None:
        _require_non_empty_str(
            self.hypothesis_id,
            "hypothesis_id",
            error_cls=HypothesisAuditError,
            error_code=RealityIRErrorCode.ERR_HYPOTHESIS_VERSION_CONFLICT,
        )
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise HypothesisAuditError(
                f"Versão da hipótese deve ser inteiro >= 1, obtido {self.version!r}.",
                error_code=RealityIRErrorCode.ERR_HYPOTHESIS_VERSION_CONFLICT,
            )
        if not isinstance(self.namespace, OntologyNamespace):
            raise HypothesisAuditError(
                f"Namespace inválido para hipótese: {self.namespace!r}.",
                error_code=RealityIRErrorCode.ERR_ONTOLOGY_UNKNOWN_NAMESPACE,
            )
        _require_non_empty_str(
            self.claim,
            "claim",
            error_cls=HypothesisAuditError,
            error_code=RealityIRErrorCode.ERR_HYPOTHESIS_ASSUMPTIONS_REQUIRED,
        )
        if not isinstance(self.assumptions, tuple) or not self.assumptions:
            raise HypothesisAuditError(
                "Hipótese exige ao menos uma premissa explícita em 'assumptions'.",
                error_code=RealityIRErrorCode.ERR_HYPOTHESIS_ASSUMPTIONS_REQUIRED,
            )
        for item in self.assumptions:
            _require_non_empty_str(
                item,
                "assumptions[]",
                error_cls=HypothesisAuditError,
                error_code=RealityIRErrorCode.ERR_HYPOTHESIS_ASSUMPTIONS_REQUIRED,
            )
        if not isinstance(self.falsification_criteria, tuple) or not self.falsification_criteria:
            raise HypothesisAuditError(
                "Hipótese exige ao menos um critério explícito em 'falsification_criteria'.",
                error_code=RealityIRErrorCode.ERR_HYPOTHESIS_FALSIFICATION_REQUIRED,
            )
        for item in self.falsification_criteria:
            _require_non_empty_str(
                item,
                "falsification_criteria[]",
                error_cls=HypothesisAuditError,
                error_code=RealityIRErrorCode.ERR_HYPOTHESIS_FALSIFICATION_REQUIRED,
            )
        if self.epistemic_kind is not EpistemicKind.HYPOTHESIS:
            raise EpistemicLaunderingError(
                f"CompetingHypothesis deve ter epistemic_kind=Hypothesis, obtido {self.epistemic_kind!r}.",
                error_code=RealityIRErrorCode.ERR_EPISTEMIC_LAUNDERING,
            )
        if self.digest_sha256 and not is_strict_sha256_hex(self.digest_sha256, allow_zero=False):
            raise HypothesisAuditError(
                "digest_sha256 da hipótese deve ser SHA-256 hexadecimal estrito.",
                error_code=RealityIRErrorCode.ERR_HYPOTHESIS_VERSION_CONFLICT,
            )


@dataclass(frozen=True)
class EpistemicClaimNode:
    """Nó tipado (epistemológico e dimensional) da AST do Reality IR (`RC-I03` / `RC-I06`)."""

    node_id: str
    kind: EpistemicKind
    namespace: OntologyNamespace
    statement: str
    origin: DataOrigin
    dimension: DimensionVector | None = None
    measurement: CalibratedMeasurement | None = None
    source_observation_ids: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()
    falsification_criteria: tuple[str, ...] = ()
    parent_node_ids: tuple[str, ...] = ()
    ontology_symbols: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str(self.node_id, "node_id")
        if not isinstance(self.kind, EpistemicKind):
            raise RealityIRError(
                f"Tipo epistemológico inválido: {self.kind!r}.",
                error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
            )
        if not isinstance(self.namespace, OntologyNamespace):
            raise OntologyIsolationError(
                f"Namespace inválido para nó AST: {self.namespace!r}.",
                error_code=RealityIRErrorCode.ERR_ONTOLOGY_UNKNOWN_NAMESPACE,
            )
        _require_non_empty_str(self.statement, "statement")
        if not isinstance(self.origin, DataOrigin):
            raise RealityIRError(
                f"DataOrigin inválido para nó AST: {self.origin!r}.",
                error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
            )
        if self.dimension is not None and not isinstance(self.dimension, DimensionVector):
            raise DimensionalMismatchError(
                "Campo 'dimension' deve ser DimensionVector ou None.",
                error_code=RealityIRErrorCode.ERR_DIMENSIONAL_MISMATCH,
            )
        if self.measurement is not None:
            if not isinstance(self.measurement, CalibratedMeasurement):
                raise CalibrationError(
                    "Campo 'measurement' deve ser CalibratedMeasurement ou None.",
                    error_code=RealityIRErrorCode.ERR_CALIBRATION_REQUIRED,
                )
            if self.dimension is not None and self.dimension != self.measurement.dimension:
                raise DimensionalMismatchError(
                    "Dimensão do nó diverge da dimensão da medição calibrada associada.",
                    error_code=RealityIRErrorCode.ERR_DIMENSIONAL_MISMATCH,
                )


@dataclass(frozen=True)
class CausalEdge:
    """Aresta causal/epistêmica tipada da AST do Reality IR (`RC-I06`)."""

    edge_id: str
    source_node_id: str
    target_node_id: str
    relation: CausalRelationKind
    intervention_controlled: bool = False

    def __post_init__(self) -> None:
        _require_non_empty_str(self.edge_id, "edge_id")
        _require_non_empty_str(self.source_node_id, "source_node_id")
        _require_non_empty_str(self.target_node_id, "target_node_id")
        if self.source_node_id == self.target_node_id:
            raise RealityIRError(
                f"Auto-laço causal proibido na aresta {self.edge_id!r} ({self.source_node_id!r}).",
                error_code=RealityIRErrorCode.ERR_REALITY_IR_CAUSAL_INTEGRITY,
                invariant="RC-I06",
            )
        if not isinstance(self.relation, CausalRelationKind):
            raise RealityIRError(
                f"Relação causal inválida: {self.relation!r}.",
                error_code=RealityIRErrorCode.ERR_REALITY_IR_CAUSAL_INTEGRITY,
                invariant="RC-I06",
            )
        if not isinstance(self.intervention_controlled, bool):
            raise RealityIRError(
                "Campo 'intervention_controlled' deve ser booleano.",
                error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
                invariant="RC-I06",
            )


@dataclass(frozen=True)
class RealityIRDocument:
    """AST tipada (epistemológica, dimensional e causal) do Reality IR (`RC-M06` / `RC-I06`)."""

    document_id: str
    namespaces: tuple[OntologyNamespace, ...]
    nodes: tuple[EpistemicClaimNode, ...]
    edges: tuple[CausalEdge, ...] = ()
    hypotheses: tuple[CompetingHypothesis, ...] = ()
    schema_version: str = field(default=REALITY_IR_SCHEMA_VERSION)

    def __post_init__(self) -> None:
        _require_non_empty_str(self.document_id, "document_id")
        if self.schema_version != REALITY_IR_SCHEMA_VERSION:
            raise RealityIRSerializationError(
                f"Versão de schema Reality IR não suportada: {self.schema_version!r}.",
                error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
            )
        if not isinstance(self.namespaces, tuple) or not self.namespaces:
            raise RealityIRError(
                "RealityIRDocument deve declarar ao menos um OntologyNamespace.",
                error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
            )
        for ns in self.namespaces:
            if not isinstance(ns, OntologyNamespace):
                raise OntologyIsolationError(
                    f"Namespace inválido em RealityIRDocument: {ns!r}.",
                    error_code=RealityIRErrorCode.ERR_ONTOLOGY_UNKNOWN_NAMESPACE,
                )
        declared_ns = set(self.namespaces)
        node_ids: set[str] = set()
        for node in self.nodes:
            if not isinstance(node, EpistemicClaimNode):
                raise RealityIRError(
                    "Todos os elementos de 'nodes' devem ser EpistemicClaimNode.",
                    error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
                )
            if node.node_id in node_ids:
                raise RealityIRError(
                    f"node_id duplicado na AST Reality IR: {node.node_id!r}.",
                    error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
                )
            if node.namespace not in declared_ns:
                raise OntologyIsolationError(
                    f"Nó {node.node_id!r} usa namespace não declarado {node.namespace.value!r}.",
                    error_code=RealityIRErrorCode.ERR_ONTOLOGY_SYMBOL_ISOLATION,
                )
            node_ids.add(node.node_id)
        edge_ids: set[str] = set()
        for edge in self.edges:
            if not isinstance(edge, CausalEdge):
                raise RealityIRError(
                    "Todos os elementos de 'edges' devem ser CausalEdge.",
                    error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
                )
            if edge.edge_id in edge_ids:
                raise RealityIRError(
                    f"edge_id duplicado na AST Reality IR: {edge.edge_id!r}.",
                    error_code=RealityIRErrorCode.ERR_REALITY_IR_CAUSAL_INTEGRITY,
                )
            if edge.source_node_id not in node_ids or edge.target_node_id not in node_ids:
                raise RealityIRError(
                    f"Aresta causal {edge.edge_id!r} referencia nó inexistente "
                    f"({edge.source_node_id!r} -> {edge.target_node_id!r}).",
                    error_code=RealityIRErrorCode.ERR_REALITY_IR_CAUSAL_INTEGRITY,
                )
            edge_ids.add(edge.edge_id)
        for hyp in self.hypotheses:
            if not isinstance(hyp, CompetingHypothesis):
                raise RealityIRError(
                    "Todos os elementos de 'hypotheses' devem ser CompetingHypothesis.",
                    error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
                )
            if hyp.namespace not in declared_ns:
                raise OntologyIsolationError(
                    f"Hipótese {hyp.hypothesis_id!r} usa namespace não declarado {hyp.namespace.value!r}.",
                    error_code=RealityIRErrorCode.ERR_ONTOLOGY_SYMBOL_ISOLATION,
                )


# =============================================================================
# Protocolos Públicos (`RC-M01..RC-M05`)
# =============================================================================


@runtime_checkable
class ObservationGateway(Protocol):
    """Protocolo do gateway imutável de ingestão de observações (`RC-M01` / `RC-I01`)."""

    def ingest(
        self,
        *,
        observation_id: str,
        source_id: str,
        captured_at_utc: str,
        raw_payload: Mapping[str, Any],
        origin: DataOrigin = DataOrigin.EMPIRICAL_SENSOR,
        measurement: CalibratedMeasurement | None = None,
        metadata: Mapping[str, str] | None = None,
    ) -> RawObservationRecord:
        """Ingere uma observação bruta de forma imutável ancorada em SHA-256 JCS."""
        ...

    def get_observation(self, observation_id: str) -> RawObservationRecord:
        """Retorna o registro imutável de uma observação previamente ingerida."""
        ...

    def verify_integrity(self, observation_id: str) -> bool:
        """Verifica que o snapshot armazenado preserva o hash SHA-256 JCS original."""
        ...

    def has_observation(self, observation_id: str) -> bool:
        """Indica se uma observação existe no gateway."""
        ...


@runtime_checkable
class CalibrationEngine(Protocol):
    """Protocolo do motor de medição e calibração SI (`RC-M02` / `RC-I02`)."""

    def register_certificate(self, certificate: CalibrationCertificate) -> CalibrationCertificate:
        """Registra certificado de calibração com unidade SI, resolução e incerteza finita."""
        ...

    def get_certificate(self, certificate_id: str) -> CalibrationCertificate:
        """Recupera certificado de calibração registrado."""
        ...

    def calibrate(
        self,
        *,
        certificate_id: str,
        raw_value: float,
        extra_uncertainty: float = 0.0,
    ) -> CalibratedMeasurement:
        """Aplica calibração fail-closed produzindo `CalibratedMeasurement` com incerteza finita."""
        ...


@runtime_checkable
class EpistemicParser(Protocol):
    """Protocolo do parser epistemológico anti-lavagem (`RC-M03` / `RC-I03`)."""

    def parse_claim(
        self,
        *,
        node_id: str,
        declared_kind: EpistemicKind,
        namespace: OntologyNamespace,
        statement: str,
        origin: DataOrigin,
        source_kind: EpistemicKind | None = None,
        dimension: DimensionVector | None = None,
        measurement: CalibratedMeasurement | None = None,
        source_observation_ids: Sequence[str] = (),
        assumptions: Sequence[str] = (),
        falsification_criteria: Sequence[str] = (),
        parent_node_ids: Sequence[str] = (),
        ontology_symbols: Sequence[str] = (),
    ) -> EpistemicClaimNode:
        """Valida e converte uma afirmação em `EpistemicClaimNode`, bloqueando *epistemic laundering*."""
        ...

    def reclassify_node(
        self,
        node: EpistemicClaimNode,
        *,
        target_kind: EpistemicKind,
        new_node_id: str | None = None,
    ) -> EpistemicClaimNode:
        """Valida transição de tipo epistemológico, bloqueando promoções indevidas para Observation/Evidence."""
        ...


@runtime_checkable
class OntologyRegistry(Protocol):
    """Protocolo do registro isolado de extensões de ontologia `RealityIR.*` (`RC-M04` / `RC-I04`)."""

    def register_extension(self, extension: OntologyExtensionSpec) -> OntologyExtensionSpec:
        """Registra uma extensão `RealityIR.*`, rejeitando colisões e sobrescrita silenciosa."""
        ...

    def get_extension(self, namespace: OntologyNamespace) -> OntologyExtensionSpec:
        """Obtém a especificação registrada para um namespace."""
        ...

    def resolve_symbol(self, qualified_symbol: str) -> OntologyNamespace:
        """Resolve símbolo qualificado garantindo pertencimento exclusivo a um único namespace."""
        ...


@runtime_checkable
class HypothesisGenerator(Protocol):
    """Protocolo do gerador e versionador de hipóteses concorrentes (`RC-M05` / `RC-I05`)."""

    def generate(
        self,
        *,
        hypothesis_id: str,
        namespace: OntologyNamespace,
        claim: str,
        assumptions: Sequence[str],
        falsification_criteria: Sequence[str],
        supporting_observation_ids: Sequence[str] = (),
        competing_with_ids: Sequence[str] = (),
    ) -> CompetingHypothesis:
        """Gera a versão inicial (v1) de uma hipótese auditável e falsificável."""
        ...

    def revise(
        self,
        *,
        hypothesis_id: str,
        claim: str,
        assumptions: Sequence[str],
        falsification_criteria: Sequence[str],
        supporting_observation_ids: Sequence[str] = (),
        competing_with_ids: Sequence[str] = (),
    ) -> CompetingHypothesis:
        """Cria nova versão monotônica imutável de uma hipótese existente preservando histórico."""
        ...

    def get_history(self, hypothesis_id: str) -> tuple[CompetingHypothesis, ...]:
        """Retorna todas as versões imutáveis registradas para uma hipótese."""
        ...


__all__ = [
    "DIMENSIONLESS",
    "DIM_ACCELERATION",
    "DIM_AMOUNT",
    "DIM_CURRENT",
    "DIM_ENERGY",
    "DIM_FORCE",
    "DIM_LENGTH",
    "DIM_LUMINOUS_INTENSITY",
    "DIM_MASS",
    "DIM_TEMPERATURE",
    "DIM_TIME",
    "DIM_VELOCITY",
    "EMPIRICAL_EPISTEMIC_KINDS",
    "NON_EMPIRICAL_DATA_ORIGINS",
    "NON_EMPIRICAL_EPISTEMIC_KINDS",
    "REALITY_IR_CANON_PROFILE",
    "REALITY_IR_SCHEMA_VERSION",
    "SI_BASE_DIMENSION_NAMES",
    "CalibratedMeasurement",
    "CalibrationCertificate",
    "CalibrationEngine",
    "CalibrationError",
    "CausalEdge",
    "CausalRelationKind",
    "CompetingHypothesis",
    "DataOrigin",
    "DimensionVector",
    "DimensionalMismatchError",
    "EpistemicClaimNode",
    "EpistemicKind",
    "EpistemicLaunderingError",
    "EpistemicParser",
    "HypothesisAuditError",
    "HypothesisGenerator",
    "ObservationGateway",
    "ObservationIntegrityError",
    "OntologyExtensionSpec",
    "OntologyIsolationError",
    "OntologyNamespace",
    "OntologyRegistry",
    "RawObservationRecord",
    "RealityIRDocument",
    "RealityIRError",
    "RealityIRErrorCode",
    "RealityIRSerializationError",
]
