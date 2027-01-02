"""Alinhamento normativo do Reality IR v0 (`arkhe.reality-ir`) e canonicalização `RIR-C14N-2`.

Derivado de `RIR-TRACEABILITY-MATRIX-v0.2` para o pacote `arkhe.reality_ir.v0`.
Implementado exclusivamente com a biblioteca padrão do Python 3.12+.

Nota de governança (`architecture-registry.toml`):
O enum correspondente ao `EpistemicState` do contrato `arkhe.reality_ir.v0` é
nomeado `RealityIrEpistemicState` em Python para respeitar o AST guard do
repositório; os nomes canônicos `EpistemicState` são preservados integralmente
nos artefatos JSON Schema draft 2020-12 e `proto3`.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from enum import Enum
from typing import Any, Protocol, runtime_checkable

# ---------------------------------------------------------------------------
# Constantes normativas do contrato
# ---------------------------------------------------------------------------

REALITY_IR_FORMAT: str = "arkhe.reality-ir"
REALITY_IR_FORMAT_VERSION: str = "0"
RIR_C14N_2_PROFILE: str = "RIR-C14N-2"
RIR_C14N_2_DOMAIN_SEPARATOR: str = "arkhe.reality-ir.v0:RIR-C14N-2"
REALITY_IR_SCHEMA_ID: str = "https://arkhe.example/schemas/reality-ir/v0/reality_ir.schema.json"
REALITY_IR_JSON_SCHEMA_DRAFT: str = "https://json-schema.org/draft/2020-12/schema"
REALITY_IR_PROTO_PACKAGE: str = "arkhe.reality_ir.v0"
REALITY_IR_TRACEABILITY_MATRIX_VERSION: str = "RIR-TRACEABILITY-MATRIX-v0.2"

REALITY_IR_REQUIRED_TOP_LEVEL_FIELDS: tuple[str, ...] = (
    "format",
    "format_version",
    "canonicalization_profile",
    "header",
    "semantic_contract",
    "provenance",
)

REALITY_IR_COLLECTION_NAMES: tuple[str, ...] = (
    "domain_registry",
    "entities",
    "state_variables",
    "relations",
    "equations",
    "constraints",
    "causal_structure",
    "observations",
    "hypotheses",
    "assumptions",
    "inferences",
    "predictions",
    "interventions",
    "evidence",
    "validity_conditions",
)

_ALLOWED_DIGEST_ALGORITHMS: dict[str, int] = {
    "sha256": 64,
    "sha384": 96,
    "sha512": 128,
    "sha3_256": 64,
    "sha3_512": 128,
    "blake2b": 128,
    "blake2s": 64,
}
_LOWERCASE_HEX_RE: re.Pattern[str] = re.compile(r"\A[0-9a-f]+\Z", flags=re.ASCII)

_ALLOWED_ROOT_FIELDS: frozenset[str] = frozenset(
    {
        "format",
        "format_version",
        "canonicalization_profile",
        "header",
        "semantic_contract",
        "provenance",
        "uncertainty_model",
        "extensions",
        "collection_presence",
        *REALITY_IR_COLLECTION_NAMES,
    }
)
_ALLOWED_HEADER_FIELDS: frozenset[str] = frozenset(
    {
        "document_id",
        "title",
        "created_at",
        "epistemic_state",
        "validation_state",
        "source_digest",
    }
)
_ALLOWED_SEMANTIC_CONTRACT_FIELDS: frozenset[str] = frozenset(
    {
        "domain",
        "scope",
        "strict_additional_properties",
        "belnap_four_valued",
        "require_intervention_authorization",
    }
)
_ALLOWED_PROVENANCE_FIELDS: frozenset[str] = frozenset(
    {
        "producer",
        "traceability_matrix_version",
        "input_digests",
        "canonical_digest",
    }
)
_ALLOWED_UNCERTAINTY_MODEL_FIELDS: frozenset[str] = frozenset({"profile", "specs"})
_ALLOWED_UNCERTAINTY_SPEC_FIELDS: frozenset[str] = frozenset(
    {"spec_id", "kind", "description", "parameters"}
)
_ALLOWED_DIGEST_FIELDS: frozenset[str] = frozenset({"algorithm", "hex", "domain_separator"})
_ALLOWED_DIMENSION_FIELDS: frozenset[str] = frozenset(
    {
        "length",
        "mass",
        "time",
        "electric_current",
        "thermodynamic_temperature",
        "amount_of_substance",
        "luminous_intensity",
    }
)
_ALLOWED_NUMERIC_VALUE_FIELDS: frozenset[str] = frozenset(
    {"kind", "integer_exact", "numerator", "denominator", "decimal_exact", "float64"}
)
_ALLOWED_QUANTITY_FIELDS: frozenset[str] = frozenset(
    {"value", "dimensions", "unit", "uncertainty_ref"}
)


# ---------------------------------------------------------------------------
# Exceções tipadas (fail-closed)
# ---------------------------------------------------------------------------


class RealityIrError(ValueError):
    """Erro base para violações de contrato do Reality IR v0."""


class RealityIrSchemaError(RealityIrError):
    """Erro estrutural ou de esquema (ex.: campo desconhecido ou tipo inválido)."""


class RealityIrSemanticError(RealityIrError):
    """Erro de validação semântica fail-closed (Belnap, autorização, numéricos)."""


class RealityIrCanonicalizationError(RealityIrError):
    """Erro durante a canonicalização determinística RIR-C14N-2."""


# ---------------------------------------------------------------------------
# 7 Enums canônicos + CollectionPresence
# ---------------------------------------------------------------------------


class RealityIrEpistemicState(str, Enum):
    """Estado epistêmico canônico (`EpistemicState` em `arkhe.reality_ir.v0`)."""

    UNASSESSED = "UNASSESSED"
    PROPOSED = "PROPOSED"
    SUPPORTED_WITHIN_SCOPE = "SUPPORTED_WITHIN_SCOPE"
    CONTRADICTED = "CONTRADICTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    RESTRICTED = "RESTRICTED"
    RETIRED = "RETIRED"


class ValidationState(str, Enum):
    """Estado de validação formal/empírica do documento ou item."""

    NOT_VALIDATED = "NOT_VALIDATED"
    VALID = "VALID"
    INVALID = "INVALID"
    INCONCLUSIVE = "INCONCLUSIVE"


class EvidenceTruth(str, Enum):
    """Valor de verdade de evidência na lógica de Belnap (4 valores)."""

    TRUE_ONLY = "TRUE_ONLY"
    FALSE_ONLY = "FALSE_ONLY"
    BOTH = "BOTH"
    NEITHER = "NEITHER"


class NumericKind(str, Enum):
    """Tipo de representação numérica exata ou IEEE-754 finita."""

    INTEGER = "INTEGER"
    RATIONAL = "RATIONAL"
    DECIMAL_EXACT = "DECIMAL_EXACT"
    FLOAT64 = "FLOAT64"


class UncertaintyProfile(str, Enum):
    """Perfil global de incerteza declarado no documento."""

    EXACT = "EXACT"
    INTERVAL = "INTERVAL"
    PROBABILISTIC = "PROBABILISTIC"
    MEASUREMENT = "MEASUREMENT"
    EPISTEMIC = "EPISTEMIC"
    STRUCTURAL = "STRUCTURAL"
    MIXED = "MIXED"


class UncertaintyKind(str, Enum):
    """Tipo específico de incerteza de uma especificação individual."""

    EXACT = "EXACT"
    INTERVAL = "INTERVAL"
    PROBABILISTIC = "PROBABILISTIC"
    MEASUREMENT = "MEASUREMENT"
    EPISTEMIC = "EPISTEMIC"
    STRUCTURAL = "STRUCTURAL"


class InterventionStatus(str, Enum):
    """Ciclo de vida auditável de uma intervenção causal."""

    PROPOSED = "PROPOSED"
    AUTHORIZED = "AUTHORIZED"
    EXECUTING = "EXECUTING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    UNCONFIRMED = "UNCONFIRMED"


class CollectionPresence(str, Enum):
    """Presença explícita de cada uma das 15 coleções do Reality IR v0."""

    ABSENT = "ABSENT"
    EMPTY = "EMPTY"
    PRESENT = "PRESENT"


# ---------------------------------------------------------------------------
# Utilitários internos de validação
# ---------------------------------------------------------------------------


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_non_empty_str(value: Any, field_name: str, *, semantic: bool = False) -> str:
    if not isinstance(value, str) or not value.strip():
        exc_cls = RealityIrSemanticError if semantic else RealityIrSchemaError
        raise exc_cls(f"Campo '{field_name}' deve ser string não vazia.")
    return value


def _check_allowed_keys(
    mapping: Mapping[str, Any],
    allowed: frozenset[str],
    context: str,
) -> None:
    if not isinstance(mapping, Mapping):
        raise RealityIrSchemaError(f"Objeto '{context}' deve ser um mapeamento JSON.")
    unknown = sorted(k for k in mapping if k not in allowed)
    if unknown:
        raise RealityIrSchemaError(
            f"Campos desconhecidos em '{context}' (additionalProperties=false): {unknown}"
        )


def _parse_enum(
    enum_cls: type[Enum],
    raw: Any,
    field_name: str,
) -> Any:
    if isinstance(raw, enum_cls):
        return raw
    if not isinstance(raw, str):
        raise RealityIrSchemaError(
            f"Campo '{field_name}' deve ser string válida de {enum_cls.__name__}."
        )
    try:
        return enum_cls(raw)
    except ValueError as exc:
        raise RealityIrSchemaError(
            f"Valor inválido '{raw}' para {enum_cls.__name__} em '{field_name}'."
        ) from exc


def _normalize_decimal_exact(raw: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise RealityIrSemanticError("Campo 'decimal_exact' deve ser string decimal não vazia.")
    try:
        dec = Decimal(raw.strip())
    except InvalidOperation as exc:
        raise RealityIrSemanticError(f"Valor decimal exato inválido: '{raw}'.") from exc
    if not dec.is_finite():
        raise RealityIrSemanticError(f"Valor 'decimal_exact' deve ser finito, recebido: '{raw}'.")
    if dec == 0:
        return "0"
    normalized = dec.normalize()
    sign, digits, exponent = normalized.as_tuple()
    if not isinstance(exponent, int):
        raise RealityIrSemanticError(f"Valor 'decimal_exact' não-finito: '{raw}'.")
    digit_str = "".join(str(d) for d in digits)
    prefix = "-" if sign else ""
    if exponent >= 0:
        return f"{prefix}{digit_str}{'0' * exponent}"
    point_pos = len(digit_str) + exponent
    if point_pos > 0:
        return f"{prefix}{digit_str[:point_pos]}.{digit_str[point_pos:]}"
    return f"{prefix}0.{'0' * (-point_pos)}{digit_str}"


def _canonicalize_nfc_str(value: str) -> str:
    return unicodedata.normalize("NFC", value)


# ---------------------------------------------------------------------------
# Dataclasses imutáveis do modelo de dados
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class JsonValue:
    """Valor JSON tipado e imutável para `ExtensionMap` (rejeita NaN/Inf)."""

    kind: str
    value: (
        None | bool | int | float | str | tuple[JsonValue, ...] | tuple[tuple[str, JsonValue], ...]
    ) = None

    @classmethod
    def from_python(cls, raw: Any) -> JsonValue:
        """Converte um valor Python nativo em `JsonValue` tipado (fail-closed)."""
        if isinstance(raw, JsonValue):
            return raw
        if raw is None:
            return cls(kind="null", value=None)
        if isinstance(raw, bool):
            return cls(kind="bool", value=raw)
        if _is_exact_int(raw):
            return cls(kind="integer", value=raw)
        if isinstance(raw, float):
            if not math.isfinite(raw):
                raise RealityIrSemanticError(
                    "JsonValue rejeita float não-finito (NaN/Inf) em extensões."
                )
            normalized_float = 0.0 if raw == 0.0 else raw
            return cls(kind="number", value=normalized_float)
        if isinstance(raw, str):
            return cls(kind="string", value=raw)
        if isinstance(raw, (list, tuple)):
            return cls(kind="array", value=tuple(cls.from_python(item) for item in raw))
        if isinstance(raw, Mapping):
            items: list[tuple[str, JsonValue]] = []
            for key, val in raw.items():
                if not isinstance(key, str):
                    raise RealityIrSchemaError("Chaves de objeto em JsonValue devem ser strings.")
                items.append((key, cls.from_python(val)))
            items.sort(key=lambda pair: pair[0])
            return cls(kind="object", value=tuple(items))
        raise RealityIrSchemaError(f"Tipo não suportado em JsonValue: {type(raw).__name__}.")

    def to_python(self) -> Any:
        """Converte o `JsonValue` de volta para primitivo Python JSON-serializável."""
        if self.kind == "null":
            return None
        if self.kind == "bool":
            if not isinstance(self.value, bool):
                raise RealityIrSchemaError("JsonValue(kind='bool') requer valor booleano.")
            return self.value
        if self.kind == "integer":
            if not _is_exact_int(self.value):
                raise RealityIrSchemaError("JsonValue(kind='integer') requer inteiro exato.")
            return self.value
        if self.kind == "number":
            if not isinstance(self.value, (int, float)) or isinstance(self.value, bool):
                raise RealityIrSchemaError("JsonValue(kind='number') requer número finito.")
            as_float = float(self.value)
            if not math.isfinite(as_float):
                raise RealityIrSemanticError("JsonValue rejeita float não-finito (NaN/Inf).")
            return 0.0 if as_float == 0.0 else as_float
        if self.kind == "string":
            if not isinstance(self.value, str):
                raise RealityIrSchemaError("JsonValue(kind='string') requer string.")
            return self.value
        if self.kind == "array":
            if not isinstance(self.value, tuple):
                raise RealityIrSchemaError("JsonValue(kind='array') requer tupla de JsonValue.")
            return [
                item.to_python() if isinstance(item, JsonValue) else item for item in self.value
            ]
        if self.kind == "object":
            if not isinstance(self.value, tuple):
                raise RealityIrSchemaError("JsonValue(kind='object') requer tupla de pares.")
            result: dict[str, Any] = {}
            for pair in self.value:
                if (
                    not isinstance(pair, tuple)
                    or len(pair) != 2
                    or not isinstance(pair[0], str)
                    or not isinstance(pair[1], JsonValue)
                ):
                    raise RealityIrSchemaError("Entrada inválida em JsonValue(kind='object').")
                result[pair[0]] = pair[1].to_python()
            return result
        raise RealityIrSchemaError(f"Tipo JsonValue desconhecido: '{self.kind}'.")


@dataclass(frozen=True, slots=True)
class ExtensionMap:
    """Mapa imutável e determinístico de extensões (`str -> JsonValue`)."""

    entries: tuple[tuple[str, JsonValue], ...] = ()

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | ExtensionMap | None) -> ExtensionMap:
        """Constrói um `ExtensionMap` imutável e ordenado a partir de um mapeamento."""
        if raw is None:
            return cls()
        if isinstance(raw, ExtensionMap):
            return raw
        if not isinstance(raw, Mapping):
            raise RealityIrSchemaError("Campo 'extensions' deve ser um objeto JSON.")
        items: list[tuple[str, JsonValue]] = []
        for key, val in raw.items():
            if not isinstance(key, str) or not key.strip():
                raise RealityIrSchemaError("Chaves em ExtensionMap devem ser strings não vazias.")
            items.append((key, JsonValue.from_python(val)))
        items.sort(key=lambda pair: pair[0])
        return cls(entries=tuple(items))

    def to_dict(self) -> dict[str, Any]:
        """Serializa `ExtensionMap` em dicionário ordenado por chave."""
        return {key: val.to_python() for key, val in sorted(self.entries, key=lambda p: p[0])}


@dataclass(frozen=True, slots=True)
class Digest:
    """Resumo criptográfico canônico com separador de domínio obrigatório."""

    algorithm: str
    hex: str
    domain_separator: str

    def validate(self, context: str = "digest") -> None:
        """Valida algoritmo, hex lowercase e separador de domínio obrigatório."""
        alg = _require_non_empty_str(self.algorithm, f"{context}.algorithm").lower()
        if alg not in _ALLOWED_DIGEST_ALGORITHMS:
            raise RealityIrSchemaError(
                f"Algoritmo de digest não suportado em '{context}': '{self.algorithm}'."
            )
        if self.algorithm != alg:
            raise RealityIrSchemaError(
                f"Algoritmo de digest em '{context}' deve estar em minúsculas: '{self.algorithm}'."
            )
        if not isinstance(self.hex, str) or not _LOWERCASE_HEX_RE.fullmatch(self.hex):
            raise RealityIrSchemaError(
                f"Campo '{context}.hex' deve ser hexadecimal em minúsculas válido."
            )
        expected_len = _ALLOWED_DIGEST_ALGORITHMS[alg]
        if len(self.hex) != expected_len:
            raise RealityIrSchemaError(
                f"Campo '{context}.hex' para '{alg}' deve ter {expected_len} caracteres hex, "
                f"recebido {len(self.hex)}."
            )
        _require_non_empty_str(
            self.domain_separator,
            f"{context}.domain_separator",
            semantic=True,
        )

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | Digest, context: str = "digest") -> Digest:
        """Constrói e valida um `Digest` a partir de mapeamento JSON."""
        if isinstance(raw, Digest):
            raw.validate(context)
            return raw
        _check_allowed_keys(raw, _ALLOWED_DIGEST_FIELDS, context)
        for req in ("algorithm", "hex", "domain_separator"):
            if req not in raw:
                raise RealityIrSchemaError(f"Campo obrigatório '{context}.{req}' ausente.")
        digest = cls(
            algorithm=raw["algorithm"],
            hex=raw["hex"],
            domain_separator=raw["domain_separator"],
        )
        digest.validate(context)
        return digest

    def to_dict(self) -> dict[str, str]:
        """Serializa `Digest` para dicionário JSON."""
        self.validate()
        return {
            "algorithm": self.algorithm,
            "hex": self.hex,
            "domain_separator": self.domain_separator,
        }


@dataclass(frozen=True, slots=True)
class DimensionVector:
    """Vetor de expoentes inteiros exatos nas 7 dimensões base do SI."""

    length: int = 0
    mass: int = 0
    time: int = 0
    electric_current: int = 0
    thermodynamic_temperature: int = 0
    amount_of_substance: int = 0
    luminous_intensity: int = 0

    def validate(self, context: str = "dimensions") -> None:
        """Valida que os 7 expoentes SI são inteiros exatos (rejeita `bool`)."""
        for field_name in (
            "length",
            "mass",
            "time",
            "electric_current",
            "thermodynamic_temperature",
            "amount_of_substance",
            "luminous_intensity",
        ):
            val = getattr(self, field_name)
            if not _is_exact_int(val):
                raise RealityIrSchemaError(
                    f"Expoente dimensional '{context}.{field_name}' deve ser inteiro exato."
                )

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any] | DimensionVector | None,
        context: str = "dimensions",
    ) -> DimensionVector:
        """Constrói e valida `DimensionVector` a partir de mapeamento JSON."""
        if raw is None:
            return cls()
        if isinstance(raw, DimensionVector):
            raw.validate(context)
            return raw
        _check_allowed_keys(raw, _ALLOWED_DIMENSION_FIELDS, context)
        vec = cls(
            length=raw.get("length", 0),
            mass=raw.get("mass", 0),
            time=raw.get("time", 0),
            electric_current=raw.get("electric_current", 0),
            thermodynamic_temperature=raw.get("thermodynamic_temperature", 0),
            amount_of_substance=raw.get("amount_of_substance", 0),
            luminous_intensity=raw.get("luminous_intensity", 0),
        )
        vec.validate(context)
        return vec

    def to_dict(self) -> dict[str, int]:
        """Serializa `DimensionVector` com todas as 7 dimensões SI."""
        self.validate()
        return {
            "length": self.length,
            "mass": self.mass,
            "time": self.time,
            "electric_current": self.electric_current,
            "thermodynamic_temperature": self.thermodynamic_temperature,
            "amount_of_substance": self.amount_of_substance,
            "luminous_intensity": self.luminous_intensity,
        }


@dataclass(frozen=True, slots=True)
class NumericValue:
    """Valor numérico exato (`INTEGER`, `RATIONAL`, `DECIMAL_EXACT`) ou `FLOAT64` finito."""

    kind: NumericKind
    integer_exact: int | None = None
    numerator: int | None = None
    denominator: int | None = None
    decimal_exact: str | None = None
    float64: float | None = None

    def validate(self, context: str = "numeric_value") -> None:
        """Valida invariantes fail-closed do `NumericValue`."""
        kind = _parse_enum(NumericKind, self.kind, f"{context}.kind")
        if kind is NumericKind.INTEGER:
            if not _is_exact_int(self.integer_exact):
                raise RealityIrSemanticError(
                    f"'{context}' com kind=INTEGER requer 'integer_exact' inteiro exato."
                )
            if (
                self.numerator is not None
                or self.denominator is not None
                or self.decimal_exact is not None
                or self.float64 is not None
            ):
                raise RealityIrSchemaError(
                    f"'{context}' com kind=INTEGER não pode definir campos de outros tipos."
                )
        elif kind is NumericKind.RATIONAL:
            if not _is_exact_int(self.numerator) or not _is_exact_int(self.denominator):
                raise RealityIrSemanticError(
                    f"'{context}' com kind=RATIONAL requer 'numerator' e 'denominator' inteiros."
                )
            if self.denominator == 0:
                raise RealityIrSemanticError(
                    f"'{context}' com kind=RATIONAL rejeita denominador zero (fail-closed)."
                )
            if (
                self.integer_exact is not None
                or self.decimal_exact is not None
                or self.float64 is not None
            ):
                raise RealityIrSchemaError(
                    f"'{context}' com kind=RATIONAL não pode definir campos de outros tipos."
                )
        elif kind is NumericKind.DECIMAL_EXACT:
            if self.decimal_exact is None:
                raise RealityIrSemanticError(
                    f"'{context}' com kind=DECIMAL_EXACT requer 'decimal_exact'."
                )
            _normalize_decimal_exact(self.decimal_exact)
            if (
                self.integer_exact is not None
                or self.numerator is not None
                or self.denominator is not None
                or self.float64 is not None
            ):
                raise RealityIrSchemaError(
                    f"'{context}' com kind=DECIMAL_EXACT não pode definir campos de outros tipos."
                )
        elif kind is NumericKind.FLOAT64:
            if (
                self.float64 is None
                or isinstance(self.float64, bool)
                or not isinstance(self.float64, (int, float))
            ):
                raise RealityIrSemanticError(
                    f"'{context}' com kind=FLOAT64 requer 'float64' numérico."
                )
            if not math.isfinite(float(self.float64)):
                raise RealityIrSemanticError(
                    f"'{context}' com kind=FLOAT64 rejeita valor não-finito (NaN/±Inf)."
                )
            if (
                self.integer_exact is not None
                or self.numerator is not None
                or self.denominator is not None
                or self.decimal_exact is not None
            ):
                raise RealityIrSchemaError(
                    f"'{context}' com kind=FLOAT64 não pode definir campos de outros tipos."
                )

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any] | NumericValue,
        context: str = "numeric_value",
    ) -> NumericValue:
        """Constrói e valida `NumericValue` a partir de mapeamento JSON."""
        if isinstance(raw, NumericValue):
            raw.validate(context)
            return raw
        _check_allowed_keys(raw, _ALLOWED_NUMERIC_VALUE_FIELDS, context)
        if "kind" not in raw:
            raise RealityIrSchemaError(f"Campo obrigatório '{context}.kind' ausente.")
        kind = _parse_enum(NumericKind, raw["kind"], f"{context}.kind")
        val = cls(
            kind=kind,
            integer_exact=raw.get("integer_exact"),
            numerator=raw.get("numerator"),
            denominator=raw.get("denominator"),
            decimal_exact=raw.get("decimal_exact"),
            float64=raw.get("float64"),
        )
        val.validate(context)
        return val

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa `NumericValue` em forma canônica RIR-C14N-2 sem perda de precisão."""
        self.validate()
        if self.kind is NumericKind.INTEGER:
            return {
                "kind": NumericKind.INTEGER.value,
                "integer_exact": self.integer_exact,
            }
        if self.kind is NumericKind.RATIONAL:
            num = int(self.numerator) if self.numerator is not None else 0
            den = int(self.denominator) if self.denominator is not None else 1
            if den < 0:
                num = -num
                den = -den
            divisor = math.gcd(abs(num), den)
            num //= divisor
            den //= divisor
            return {
                "kind": NumericKind.RATIONAL.value,
                "numerator": num,
                "denominator": den,
            }
        if self.kind is NumericKind.DECIMAL_EXACT:
            canonical_dec = _normalize_decimal_exact(self.decimal_exact or "")
            return {
                "kind": NumericKind.DECIMAL_EXACT.value,
                "decimal_exact": canonical_dec,
            }
        as_float = float(self.float64) if self.float64 is not None else 0.0
        if as_float == 0.0:
            as_float = 0.0
        return {
            "kind": NumericKind.FLOAT64.value,
            "float64": as_float,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serializa `NumericValue` preservando os campos ativos."""
        self.validate()
        if self.kind is NumericKind.INTEGER:
            return {
                "kind": NumericKind.INTEGER.value,
                "integer_exact": self.integer_exact,
            }
        if self.kind is NumericKind.RATIONAL:
            return {
                "kind": NumericKind.RATIONAL.value,
                "numerator": self.numerator,
                "denominator": self.denominator,
            }
        if self.kind is NumericKind.DECIMAL_EXACT:
            return {
                "kind": NumericKind.DECIMAL_EXACT.value,
                "decimal_exact": self.decimal_exact,
            }
        as_float = float(self.float64) if self.float64 is not None else 0.0
        return {
            "kind": NumericKind.FLOAT64.value,
            "float64": 0.0 if as_float == 0.0 else as_float,
        }


@dataclass(frozen=True, slots=True)
class Quantity:
    """Grandeza física ou lógica com valor numérico, dimensão SI e referência de incerteza."""

    value: NumericValue
    dimensions: DimensionVector = field(default_factory=DimensionVector)
    unit: str = "1"
    uncertainty_ref: str | None = None

    def validate(self, context: str = "quantity") -> None:
        """Valida valor numérico, dimensões SI, unidade e referência de incerteza."""
        if not isinstance(self.value, NumericValue):
            raise RealityIrSchemaError(f"'{context}.value' deve ser NumericValue.")
        self.value.validate(f"{context}.value")
        if not isinstance(self.dimensions, DimensionVector):
            raise RealityIrSchemaError(f"'{context}.dimensions' deve ser DimensionVector.")
        self.dimensions.validate(f"{context}.dimensions")
        _require_non_empty_str(self.unit, f"{context}.unit")
        if self.uncertainty_ref is not None:
            _require_non_empty_str(self.uncertainty_ref, f"{context}.uncertainty_ref")

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any] | Quantity,
        context: str = "quantity",
    ) -> Quantity:
        """Constrói e valida `Quantity` a partir de mapeamento JSON."""
        if isinstance(raw, Quantity):
            raw.validate(context)
            return raw
        _check_allowed_keys(raw, _ALLOWED_QUANTITY_FIELDS, context)
        if "value" not in raw:
            raise RealityIrSchemaError(f"Campo obrigatório '{context}.value' ausente.")
        qty = cls(
            value=NumericValue.from_mapping(raw["value"], f"{context}.value"),
            dimensions=DimensionVector.from_mapping(raw.get("dimensions"), f"{context}.dimensions"),
            unit=raw.get("unit", "1"),
            uncertainty_ref=raw.get("uncertainty_ref"),
        )
        qty.validate(context)
        return qty

    def to_dict(self, *, canonical: bool = False) -> dict[str, Any]:
        """Serializa `Quantity` para dicionário JSON."""
        self.validate()
        result: dict[str, Any] = {
            "value": self.value.to_canonical_dict() if canonical else self.value.to_dict(),
            "dimensions": self.dimensions.to_dict(),
            "unit": self.unit,
        }
        if self.uncertainty_ref is not None:
            result["uncertainty_ref"] = self.uncertainty_ref
        return result


@dataclass(frozen=True, slots=True)
class DocumentHeader:
    """Cabeçalho normativo do documento Reality IR v0."""

    document_id: str
    title: str
    created_at: str
    epistemic_state: RealityIrEpistemicState = RealityIrEpistemicState.UNASSESSED
    validation_state: ValidationState = ValidationState.NOT_VALIDATED
    source_digest: Digest | None = None

    def validate(self) -> None:
        """Valida os campos obrigatórios e enums do cabeçalho."""
        _require_non_empty_str(self.document_id, "header.document_id")
        _require_non_empty_str(self.title, "header.title")
        _require_non_empty_str(self.created_at, "header.created_at")
        _parse_enum(RealityIrEpistemicState, self.epistemic_state, "header.epistemic_state")
        _parse_enum(ValidationState, self.validation_state, "header.validation_state")
        if self.source_digest is not None:
            self.source_digest.validate("header.source_digest")

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | DocumentHeader) -> DocumentHeader:
        """Constrói e valida `DocumentHeader` a partir de mapeamento JSON."""
        if isinstance(raw, DocumentHeader):
            raw.validate()
            return raw
        _check_allowed_keys(raw, _ALLOWED_HEADER_FIELDS, "header")
        for req in ("document_id", "title", "created_at"):
            if req not in raw:
                raise RealityIrSchemaError(f"Campo obrigatório 'header.{req}' ausente.")
        source_digest = (
            Digest.from_mapping(raw["source_digest"], "header.source_digest")
            if raw.get("source_digest") is not None
            else None
        )
        header = cls(
            document_id=raw["document_id"],
            title=raw["title"],
            created_at=raw["created_at"],
            epistemic_state=_parse_enum(
                RealityIrEpistemicState,
                raw.get("epistemic_state", RealityIrEpistemicState.UNASSESSED),
                "header.epistemic_state",
            ),
            validation_state=_parse_enum(
                ValidationState,
                raw.get("validation_state", ValidationState.NOT_VALIDATED),
                "header.validation_state",
            ),
            source_digest=source_digest,
        )
        header.validate()
        return header

    def to_dict(self) -> dict[str, Any]:
        """Serializa `DocumentHeader` para dicionário JSON."""
        self.validate()
        data: dict[str, Any] = {
            "document_id": self.document_id,
            "title": self.title,
            "created_at": self.created_at,
            "epistemic_state": self.epistemic_state.value,
            "validation_state": self.validation_state.value,
        }
        if self.source_digest is not None:
            data["source_digest"] = self.source_digest.to_dict()
        return data


@dataclass(frozen=True, slots=True)
class SemanticContract:
    """Contrato semântico que governa o escopo e as invariantes do documento."""

    domain: str
    scope: str
    strict_additional_properties: bool = True
    belnap_four_valued: bool = True
    require_intervention_authorization: bool = True

    def validate(self) -> None:
        """Valida o contrato semântico."""
        _require_non_empty_str(self.domain, "semantic_contract.domain")
        _require_non_empty_str(self.scope, "semantic_contract.scope")
        for flag_name in (
            "strict_additional_properties",
            "belnap_four_valued",
            "require_intervention_authorization",
        ):
            if not isinstance(getattr(self, flag_name), bool):
                raise RealityIrSchemaError(
                    f"Campo 'semantic_contract.{flag_name}' deve ser booleano."
                )

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | SemanticContract) -> SemanticContract:
        """Constrói e valida `SemanticContract` a partir de mapeamento JSON."""
        if isinstance(raw, SemanticContract):
            raw.validate()
            return raw
        _check_allowed_keys(raw, _ALLOWED_SEMANTIC_CONTRACT_FIELDS, "semantic_contract")
        for req in ("domain", "scope"):
            if req not in raw:
                raise RealityIrSchemaError(f"Campo obrigatório 'semantic_contract.{req}' ausente.")
        contract = cls(
            domain=raw["domain"],
            scope=raw["scope"],
            strict_additional_properties=raw.get("strict_additional_properties", True),
            belnap_four_valued=raw.get("belnap_four_valued", True),
            require_intervention_authorization=raw.get("require_intervention_authorization", True),
        )
        contract.validate()
        return contract

    def to_dict(self) -> dict[str, Any]:
        """Serializa `SemanticContract` para dicionário JSON."""
        self.validate()
        return {
            "domain": self.domain,
            "scope": self.scope,
            "strict_additional_properties": self.strict_additional_properties,
            "belnap_four_valued": self.belnap_four_valued,
            "require_intervention_authorization": self.require_intervention_authorization,
        }


@dataclass(frozen=True, slots=True)
class ProvenanceRecord:
    """Registro de proveniência e rastreabilidade do documento."""

    producer: str
    traceability_matrix_version: str = REALITY_IR_TRACEABILITY_MATRIX_VERSION
    input_digests: tuple[Digest, ...] = ()
    canonical_digest: Digest | None = None

    def validate(self) -> None:
        """Valida proveniência e digests associados."""
        _require_non_empty_str(self.producer, "provenance.producer")
        _require_non_empty_str(
            self.traceability_matrix_version,
            "provenance.traceability_matrix_version",
        )
        for idx, digest in enumerate(self.input_digests):
            if not isinstance(digest, Digest):
                raise RealityIrSchemaError(
                    f"Campo 'provenance.input_digests[{idx}]' deve ser Digest."
                )
            digest.validate(f"provenance.input_digests[{idx}]")
        if self.canonical_digest is not None:
            self.canonical_digest.validate("provenance.canonical_digest")

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | ProvenanceRecord) -> ProvenanceRecord:
        """Constrói e valida `ProvenanceRecord` a partir de mapeamento JSON."""
        if isinstance(raw, ProvenanceRecord):
            raw.validate()
            return raw
        _check_allowed_keys(raw, _ALLOWED_PROVENANCE_FIELDS, "provenance")
        if "producer" not in raw:
            raise RealityIrSchemaError("Campo obrigatório 'provenance.producer' ausente.")
        raw_inputs = raw.get("input_digests", ())
        if not isinstance(raw_inputs, (list, tuple)):
            raise RealityIrSchemaError("Campo 'provenance.input_digests' deve ser lista.")
        inputs = tuple(
            Digest.from_mapping(item, f"provenance.input_digests[{idx}]")
            for idx, item in enumerate(raw_inputs)
        )
        canonical_digest = (
            Digest.from_mapping(raw["canonical_digest"], "provenance.canonical_digest")
            if raw.get("canonical_digest") is not None
            else None
        )
        record = cls(
            producer=raw["producer"],
            traceability_matrix_version=raw.get(
                "traceability_matrix_version",
                REALITY_IR_TRACEABILITY_MATRIX_VERSION,
            ),
            input_digests=inputs,
            canonical_digest=canonical_digest,
        )
        record.validate()
        return record

    def to_dict(self, *, include_canonical_digest: bool = True) -> dict[str, Any]:
        """Serializa `ProvenanceRecord` para dicionário JSON."""
        self.validate()
        data: dict[str, Any] = {
            "producer": self.producer,
            "traceability_matrix_version": self.traceability_matrix_version,
            "input_digests": [digest.to_dict() for digest in self.input_digests],
        }
        if include_canonical_digest and self.canonical_digest is not None:
            data["canonical_digest"] = self.canonical_digest.to_dict()
        return data


@dataclass(frozen=True, slots=True)
class UncertaintySpec:
    """Especificação individual de incerteza referenciável por `uncertainty_ref`."""

    spec_id: str
    kind: UncertaintyKind
    description: str = ""
    parameters: ExtensionMap = field(default_factory=ExtensionMap)

    def validate(self, context: str = "uncertainty_spec") -> None:
        """Valida a especificação de incerteza."""
        _require_non_empty_str(self.spec_id, f"{context}.spec_id")
        _parse_enum(UncertaintyKind, self.kind, f"{context}.kind")
        if not isinstance(self.description, str):
            raise RealityIrSchemaError(f"Campo '{context}.description' deve ser string.")
        if not isinstance(self.parameters, ExtensionMap):
            raise RealityIrSchemaError(f"Campo '{context}.parameters' deve ser ExtensionMap.")

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any] | UncertaintySpec,
        context: str = "uncertainty_spec",
    ) -> UncertaintySpec:
        """Constrói e valida `UncertaintySpec` a partir de mapeamento JSON."""
        if isinstance(raw, UncertaintySpec):
            raw.validate(context)
            return raw
        _check_allowed_keys(raw, _ALLOWED_UNCERTAINTY_SPEC_FIELDS, context)
        for req in ("spec_id", "kind"):
            if req not in raw:
                raise RealityIrSchemaError(f"Campo obrigatório '{context}.{req}' ausente.")
        spec = cls(
            spec_id=raw["spec_id"],
            kind=_parse_enum(UncertaintyKind, raw["kind"], f"{context}.kind"),
            description=raw.get("description", ""),
            parameters=ExtensionMap.from_mapping(raw.get("parameters")),
        )
        spec.validate(context)
        return spec

    def to_dict(self) -> dict[str, Any]:
        """Serializa `UncertaintySpec` para dicionário JSON."""
        self.validate()
        return {
            "spec_id": self.spec_id,
            "kind": self.kind.value,
            "description": self.description,
            "parameters": self.parameters.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class UncertaintyModel:
    """Modelo de incerteza do documento Reality IR v0."""

    profile: UncertaintyProfile = UncertaintyProfile.EXACT
    specs: tuple[UncertaintySpec, ...] = ()

    def validate(self) -> None:
        """Valida o perfil e a unicidade de `spec_id` das especificações."""
        _parse_enum(UncertaintyProfile, self.profile, "uncertainty_model.profile")
        seen_ids: set[str] = set()
        for idx, spec in enumerate(self.specs):
            if not isinstance(spec, UncertaintySpec):
                raise RealityIrSchemaError(
                    f"Campo 'uncertainty_model.specs[{idx}]' deve ser UncertaintySpec."
                )
            spec.validate(f"uncertainty_model.specs[{idx}]")
            if spec.spec_id in seen_ids:
                raise RealityIrSemanticError(
                    f"Identificador duplicado em uncertainty_model.specs: '{spec.spec_id}'."
                )
            seen_ids.add(spec.spec_id)

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any] | UncertaintyModel | None,
    ) -> UncertaintyModel:
        """Constrói e valida `UncertaintyModel` a partir de mapeamento JSON."""
        if raw is None:
            return cls()
        if isinstance(raw, UncertaintyModel):
            raw.validate()
            return raw
        _check_allowed_keys(raw, _ALLOWED_UNCERTAINTY_MODEL_FIELDS, "uncertainty_model")
        raw_specs = raw.get("specs", ())
        if not isinstance(raw_specs, (list, tuple)):
            raise RealityIrSchemaError("Campo 'uncertainty_model.specs' deve ser lista.")
        specs = tuple(
            UncertaintySpec.from_mapping(item, f"uncertainty_model.specs[{idx}]")
            for idx, item in enumerate(raw_specs)
        )
        model = cls(
            profile=_parse_enum(
                UncertaintyProfile,
                raw.get("profile", UncertaintyProfile.EXACT),
                "uncertainty_model.profile",
            ),
            specs=specs,
        )
        model.validate()
        return model

    def to_dict(self) -> dict[str, Any]:
        """Serializa `UncertaintyModel` para dicionário JSON."""
        self.validate()
        return {
            "profile": self.profile.value,
            "specs": [spec.to_dict() for spec in self.specs],
        }


@dataclass(frozen=True, slots=True)
class CollectionPresenceMap:
    """Mapa explícito de `CollectionPresence` para todas as 15 coleções."""

    domain_registry: CollectionPresence = CollectionPresence.ABSENT
    entities: CollectionPresence = CollectionPresence.ABSENT
    state_variables: CollectionPresence = CollectionPresence.ABSENT
    relations: CollectionPresence = CollectionPresence.ABSENT
    equations: CollectionPresence = CollectionPresence.ABSENT
    constraints: CollectionPresence = CollectionPresence.ABSENT
    causal_structure: CollectionPresence = CollectionPresence.ABSENT
    observations: CollectionPresence = CollectionPresence.ABSENT
    hypotheses: CollectionPresence = CollectionPresence.ABSENT
    assumptions: CollectionPresence = CollectionPresence.ABSENT
    inferences: CollectionPresence = CollectionPresence.ABSENT
    predictions: CollectionPresence = CollectionPresence.ABSENT
    interventions: CollectionPresence = CollectionPresence.ABSENT
    evidence: CollectionPresence = CollectionPresence.ABSENT
    validity_conditions: CollectionPresence = CollectionPresence.ABSENT

    def validate(self) -> None:
        """Valida que todas as 15 entradas são valores válidos de `CollectionPresence`."""
        for name in REALITY_IR_COLLECTION_NAMES:
            _parse_enum(CollectionPresence, getattr(self, name), f"collection_presence.{name}")

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any] | CollectionPresenceMap | None,
    ) -> CollectionPresenceMap:
        """Constrói `CollectionPresenceMap` a partir de mapeamento JSON."""
        if raw is None:
            return cls()
        if isinstance(raw, CollectionPresenceMap):
            raw.validate()
            return raw
        _check_allowed_keys(raw, frozenset(REALITY_IR_COLLECTION_NAMES), "collection_presence")
        parsed: dict[str, CollectionPresence] = {}
        for name in REALITY_IR_COLLECTION_NAMES:
            parsed[name] = _parse_enum(
                CollectionPresence,
                raw.get(name, CollectionPresence.ABSENT),
                f"collection_presence.{name}",
            )
        return cls(**parsed)

    def to_dict(self) -> dict[str, str]:
        """Serializa o mapa explícito de presença para todas as 15 coleções."""
        self.validate()
        return {name: getattr(self, name).value for name in REALITY_IR_COLLECTION_NAMES}


@dataclass(frozen=True, slots=True)
class RealityIRDocument:
    """Documento raiz normativo `arkhe.reality-ir` v0."""

    header: DocumentHeader
    semantic_contract: SemanticContract
    provenance: ProvenanceRecord
    format: str = REALITY_IR_FORMAT
    format_version: str = REALITY_IR_FORMAT_VERSION
    canonicalization_profile: str = RIR_C14N_2_PROFILE
    uncertainty_model: UncertaintyModel = field(default_factory=UncertaintyModel)
    extensions: ExtensionMap = field(default_factory=ExtensionMap)
    collection_presence: CollectionPresenceMap = field(default_factory=CollectionPresenceMap)
    domain_registry: tuple[dict[str, Any], ...] = ()
    entities: tuple[dict[str, Any], ...] = ()
    state_variables: tuple[dict[str, Any], ...] = ()
    relations: tuple[dict[str, Any], ...] = ()
    equations: tuple[dict[str, Any], ...] = ()
    constraints: tuple[dict[str, Any], ...] = ()
    causal_structure: tuple[dict[str, Any], ...] = ()
    observations: tuple[dict[str, Any], ...] = ()
    hypotheses: tuple[dict[str, Any], ...] = ()
    assumptions: tuple[dict[str, Any], ...] = ()
    inferences: tuple[dict[str, Any], ...] = ()
    predictions: tuple[dict[str, Any], ...] = ()
    interventions: tuple[dict[str, Any], ...] = ()
    evidence: tuple[dict[str, Any], ...] = ()
    validity_conditions: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True, slots=True)
class CanonicalizationResult:
    """Resultado determinístico da canonicalização `RIR-C14N-2`."""

    profile: str
    canonical_bytes: bytes
    digest: Digest


@dataclass(frozen=True, slots=True)
class ValidationReport:
    """Relatório estruturado produzido pela validação fail-closed."""

    valid: bool
    format: str
    format_version: str
    canonicalization_profile: str
    checked_collections: tuple[str, ...]
    digest: Digest


# ---------------------------------------------------------------------------
# Protocolos públicos
# ---------------------------------------------------------------------------


@runtime_checkable
class RealityIrCanonicalizer(Protocol):
    """Protocolo para canonicalizadores determinísticos do Reality IR v0."""

    def canonicalize(
        self,
        document: RealityIRDocument | Mapping[str, Any],
    ) -> CanonicalizationResult:
        """Canonicaliza um documento em bytes UTF-8 determinísticos e computa seu `Digest`."""
        ...


@runtime_checkable
class RealityIrValidator(Protocol):
    """Protocolo para validadores semânticos e de esquema fail-closed."""

    def validate(
        self,
        payload_or_doc: RealityIRDocument | Mapping[str, Any],
    ) -> ValidationReport:
        """Valida um documento ou payload JSON em modo fail-closed."""
        ...


@runtime_checkable
class RealityIrContractExporter(Protocol):
    """Protocolo para exportação dos contratos JSON Schema draft 2020-12 e `proto3`."""

    def export_json_schema(self) -> dict[str, Any]:
        """Retorna o JSON Schema draft 2020-12 canônico do Reality IR v0."""
        ...

    def export_proto3(self) -> str:
        """Retorna a definição `proto3` canônica de `package arkhe.reality_ir.v0`."""
        ...


# ---------------------------------------------------------------------------
# Validação semântica e normalização de itens de coleções
# ---------------------------------------------------------------------------


def _validate_and_normalize_json_tree(value: Any, context: str) -> Any:
    """Valida recursivamente valores JSON e normaliza strings em NFC."""
    if value is None or isinstance(value, bool):
        return value
    if _is_exact_int(value):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise RealityIrSemanticError(
                f"Valor float não-finito (NaN/±Inf) proibido em '{context}'."
            )
        return 0.0 if value == 0.0 else value
    if isinstance(value, str):
        return _canonicalize_nfc_str(value)
    if isinstance(value, Enum):
        return _canonicalize_nfc_str(str(value.value))
    if isinstance(value, Quantity):
        return value.to_dict(canonical=True)
    if isinstance(value, NumericValue):
        return value.to_canonical_dict()
    if isinstance(value, DimensionVector):
        return value.to_dict()
    if isinstance(value, Digest):
        return value.to_dict()
    if isinstance(value, ExtensionMap):
        return _validate_and_normalize_json_tree(value.to_dict(), context)
    if isinstance(value, JsonValue):
        return _validate_and_normalize_json_tree(value.to_python(), context)
    if isinstance(value, (list, tuple)):
        return [
            _validate_and_normalize_json_tree(item, f"{context}[{idx}]")
            for idx, item in enumerate(value)
        ]
    if isinstance(value, Mapping):
        normalized: dict[str, Any] = {}
        for key in sorted(value.keys()):
            if not isinstance(key, str):
                raise RealityIrSchemaError(f"Chave não-string em '{context}': {key!r}.")
            normalized[_canonicalize_nfc_str(key)] = _validate_and_normalize_json_tree(
                value[key],
                f"{context}.{key}",
            )
        return normalized
    raise RealityIrSchemaError(f"Tipo não serializável em '{context}': {type(value).__name__}.")


def _validate_collection_item(
    collection_name: str,
    item: Any,
    idx: int,
    declared_uncertainty_ids: frozenset[str],
    *,
    canonical: bool,
) -> dict[str, Any]:
    """Valida um item individual de uma das 15 coleções em modo fail-closed."""
    context = f"{collection_name}[{idx}]"
    if not isinstance(item, Mapping):
        raise RealityIrSchemaError(f"Item '{context}' deve ser um objeto JSON.")

    epistemic_state: RealityIrEpistemicState | None = None
    if "epistemic_state" in item and item["epistemic_state"] is not None:
        epistemic_state = _parse_enum(
            RealityIrEpistemicState,
            item["epistemic_state"],
            f"{context}.epistemic_state",
        )

    if "validation_state" in item and item["validation_state"] is not None:
        _parse_enum(ValidationState, item["validation_state"], f"{context}.validation_state")

    evidence_truth: EvidenceTruth | None = None
    if "evidence_truth" in item and item["evidence_truth"] is not None:
        evidence_truth = _parse_enum(
            EvidenceTruth,
            item["evidence_truth"],
            f"{context}.evidence_truth",
        )

    # Disciplina epistêmica de Belnap (4 valores):
    # BOTH (contradição) não pode coexistir com SUPPORTED_WITHIN_SCOPE
    # (deve ser CONTRADICTED ou INCONCLUSIVE).
    if evidence_truth is EvidenceTruth.BOTH and epistemic_state is not None:
        if epistemic_state not in (
            RealityIrEpistemicState.CONTRADICTED,
            RealityIrEpistemicState.INCONCLUSIVE,
        ):
            raise RealityIrSemanticError(
                f"Contradição epistêmica Belnap em '{context}': evidence_truth=BOTH não pode "
                f"carregar epistemic_state={epistemic_state.value} "
                f"(use CONTRADICTED ou INCONCLUSIVE)."
            )

    # Governança fail-closed de intervenções:
    # EXECUTING e COMPLETED exigem referência explícita de autorização.
    status_key: str | None = None
    if collection_name == "interventions" and "status" in item:
        status_key = "status"
    elif "intervention_status" in item:
        status_key = "intervention_status"

    if status_key is not None and item[status_key] is not None:
        status = _parse_enum(InterventionStatus, item[status_key], f"{context}.{status_key}")
        if status in (InterventionStatus.EXECUTING, InterventionStatus.COMPLETED):
            auth_ref = item.get("authorization_ref")
            if not isinstance(auth_ref, str) or not auth_ref.strip():
                raise RealityIrSemanticError(
                    f"Intervenção '{context}' com status={status.value} exige "
                    "'authorization_ref' explícita e não vazia (fail-closed)."
                )

    # Validação de Quantity, NumericValue e Digest incorporados
    normalized_item: dict[str, Any] = {}
    for key in sorted(item.keys()):
        if not isinstance(key, str):
            raise RealityIrSchemaError(f"Chave não-string em '{context}'.")
        raw_val = item[key]
        if key == "quantity" and raw_val is not None:
            qty = Quantity.from_mapping(raw_val, f"{context}.quantity")
            if (
                qty.uncertainty_ref is not None
                and declared_uncertainty_ids
                and qty.uncertainty_ref not in declared_uncertainty_ids
            ):
                raise RealityIrSemanticError(
                    f"Referência '{qty.uncertainty_ref}' em '{context}.quantity.uncertainty_ref' "
                    "não declarada em uncertainty_model.specs."
                )
            normalized_item[key] = qty.to_dict(canonical=canonical)
        elif (
            key == "numeric_value"
            and raw_val is not None
            or (
                key == "value"
                and isinstance(raw_val, (NumericValue, Mapping))
                and (isinstance(raw_val, NumericValue) or "kind" in raw_val)
            )
        ):
            num_val = NumericValue.from_mapping(raw_val, f"{context}.{key}")
            normalized_item[key] = num_val.to_canonical_dict() if canonical else num_val.to_dict()
        elif key == "digest" and raw_val is not None:
            digest = Digest.from_mapping(raw_val, f"{context}.digest")
            normalized_item[key] = digest.to_dict()
        elif key == "dimensions" and raw_val is not None:
            dims = DimensionVector.from_mapping(raw_val, f"{context}.dimensions")
            normalized_item[key] = dims.to_dict()
        else:
            normalized_item[_canonicalize_nfc_str(key)] = _validate_and_normalize_json_tree(
                raw_val,
                f"{context}.{key}",
            )

    return normalized_item


def _validate_collections_and_presence(
    presence_map: CollectionPresenceMap,
    raw_collections: Mapping[str, Any],
    *,
    is_raw_payload: bool,
    declared_uncertainty_ids: frozenset[str],
    canonical: bool,
) -> dict[str, list[dict[str, Any]]]:
    """Valida a consistência entre `CollectionPresence` e o conteúdo das 15 coleções."""
    presence_map.validate()
    validated_collections: dict[str, list[dict[str, Any]]] = {}

    for col_name in REALITY_IR_COLLECTION_NAMES:
        presence: CollectionPresence = getattr(presence_map, col_name)
        has_key = col_name in raw_collections
        raw_value = raw_collections.get(col_name)

        if presence is CollectionPresence.ABSENT:
            if is_raw_payload and has_key and raw_value is not None:
                raise RealityIrSemanticError(
                    f"Inconsistência de CollectionPresence: coleção '{col_name}' declarada "
                    "como ABSENT não pode estar presente no payload."
                )
            if not is_raw_payload and raw_value:
                raise RealityIrSemanticError(
                    f"Inconsistência de CollectionPresence: coleção '{col_name}' declarada "
                    "como ABSENT contém itens."
                )
            continue

        if presence is CollectionPresence.EMPTY:
            if is_raw_payload and has_key and raw_value is not None:
                if not isinstance(raw_value, (list, tuple)):
                    raise RealityIrSchemaError(f"Coleção '{col_name}' deve ser uma lista.")
                if len(raw_value) > 0:
                    raise RealityIrSemanticError(
                        f"Inconsistência de CollectionPresence: coleção '{col_name}' declarada "
                        f"como EMPTY contém {len(raw_value)} item(ns)."
                    )
            elif not is_raw_payload and raw_value:
                raise RealityIrSemanticError(
                    f"Inconsistência de CollectionPresence: coleção '{col_name}' declarada "
                    "como EMPTY contém itens."
                )
            validated_collections[col_name] = []
            continue

        # CollectionPresence.PRESENT
        if raw_value is None or (is_raw_payload and not has_key):
            raise RealityIrSemanticError(
                f"Inconsistência de CollectionPresence: coleção '{col_name}' declarada "
                "como PRESENT está ausente."
            )
        if not isinstance(raw_value, (list, tuple)):
            raise RealityIrSchemaError(f"Coleção '{col_name}' deve ser uma lista.")
        if len(raw_value) == 0:
            raise RealityIrSemanticError(
                f"Inconsistência de CollectionPresence: coleção '{col_name}' declarada "
                "como PRESENT está vazia."
            )

        validated_items = [
            _validate_collection_item(
                col_name,
                item,
                idx,
                declared_uncertainty_ids,
                canonical=canonical,
            )
            for idx, item in enumerate(raw_value)
        ]
        if canonical:
            validated_items.sort(
                key=lambda item: (
                    str(item.get("id", "")),
                    json.dumps(
                        item,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                        allow_nan=False,
                    ),
                )
            )
        validated_collections[col_name] = validated_items

    return validated_collections


# ---------------------------------------------------------------------------
# Serialização e desserialização
# ---------------------------------------------------------------------------


def document_to_dict(document: RealityIRDocument) -> dict[str, Any]:
    """Serializa um `RealityIRDocument` para um dicionário JSON-compatível."""
    if not isinstance(document, RealityIRDocument):
        raise RealityIrSchemaError("Esperado objeto RealityIRDocument.")
    document.header.validate()
    document.semantic_contract.validate()
    document.provenance.validate()
    document.uncertainty_model.validate()
    document.collection_presence.validate()

    raw_collections = {name: getattr(document, name) for name in REALITY_IR_COLLECTION_NAMES}
    declared_ids = frozenset(spec.spec_id for spec in document.uncertainty_model.specs)
    validated_collections = _validate_collections_and_presence(
        document.collection_presence,
        raw_collections,
        is_raw_payload=False,
        declared_uncertainty_ids=declared_ids,
        canonical=False,
    )

    payload: dict[str, Any] = {
        "format": document.format,
        "format_version": document.format_version,
        "canonicalization_profile": document.canonicalization_profile,
        "header": document.header.to_dict(),
        "semantic_contract": document.semantic_contract.to_dict(),
        "provenance": document.provenance.to_dict(),
        "uncertainty_model": document.uncertainty_model.to_dict(),
        "extensions": document.extensions.to_dict(),
        "collection_presence": document.collection_presence.to_dict(),
    }
    for col_name, items in validated_collections.items():
        payload[col_name] = items
    return payload


def document_from_dict(payload: Mapping[str, Any]) -> RealityIRDocument:
    """Desserializa e valida estruturalmente e semanticamente um payload em `RealityIRDocument`."""
    _check_allowed_keys(payload, _ALLOWED_ROOT_FIELDS, "root")
    for req in REALITY_IR_REQUIRED_TOP_LEVEL_FIELDS:
        if req not in payload:
            raise RealityIrSchemaError(f"Campo obrigatório de topo '{req}' ausente.")

    fmt = _require_non_empty_str(payload["format"], "format")
    if fmt != REALITY_IR_FORMAT:
        raise RealityIrSchemaError(
            f"Campo 'format' inválido: esperado '{REALITY_IR_FORMAT}', recebido '{fmt}'."
        )
    fmt_ver = _require_non_empty_str(payload["format_version"], "format_version")
    if fmt_ver != REALITY_IR_FORMAT_VERSION:
        raise RealityIrSchemaError(
            f"Campo 'format_version' inválido: esperado '{REALITY_IR_FORMAT_VERSION}', "
            f"recebido '{fmt_ver}'."
        )
    profile = _require_non_empty_str(
        payload["canonicalization_profile"],
        "canonicalization_profile",
    )
    if profile != RIR_C14N_2_PROFILE:
        raise RealityIrSchemaError(
            f"Campo 'canonicalization_profile' inválido: esperado '{RIR_C14N_2_PROFILE}', "
            f"recebido '{profile}'."
        )

    header = DocumentHeader.from_mapping(payload["header"])
    semantic_contract = SemanticContract.from_mapping(payload["semantic_contract"])
    provenance = ProvenanceRecord.from_mapping(payload["provenance"])
    uncertainty_model = UncertaintyModel.from_mapping(payload.get("uncertainty_model"))
    extensions = ExtensionMap.from_mapping(payload.get("extensions"))

    if "collection_presence" in payload and payload["collection_presence"] is not None:
        presence_map = CollectionPresenceMap.from_mapping(payload["collection_presence"])
    else:
        inferred: dict[str, CollectionPresence] = {}
        for col_name in REALITY_IR_COLLECTION_NAMES:
            if col_name not in payload or payload[col_name] is None:
                inferred[col_name] = CollectionPresence.ABSENT
            elif isinstance(payload[col_name], (list, tuple)) and len(payload[col_name]) == 0:
                inferred[col_name] = CollectionPresence.EMPTY
            else:
                inferred[col_name] = CollectionPresence.PRESENT
        presence_map = CollectionPresenceMap(**inferred)

    declared_ids = frozenset(spec.spec_id for spec in uncertainty_model.specs)
    validated_collections = _validate_collections_and_presence(
        presence_map,
        payload,
        is_raw_payload=True,
        declared_uncertainty_ids=declared_ids,
        canonical=False,
    )

    collection_kwargs: dict[str, tuple[dict[str, Any], ...]] = {
        col_name: tuple(validated_collections.get(col_name, []))
        for col_name in REALITY_IR_COLLECTION_NAMES
    }

    return RealityIRDocument(
        format=fmt,
        format_version=fmt_ver,
        canonicalization_profile=profile,
        header=header,
        semantic_contract=semantic_contract,
        provenance=provenance,
        uncertainty_model=uncertainty_model,
        extensions=extensions,
        collection_presence=presence_map,
        **collection_kwargs,
    )


# ---------------------------------------------------------------------------
# Canonicalização RIR-C14N-2 e Digest
# ---------------------------------------------------------------------------


def compute_rir_c14n_2_digest(
    canonical_bytes: bytes,
    *,
    domain_separator: str = RIR_C14N_2_DOMAIN_SEPARATOR,
    algorithm: str = "sha256",
) -> Digest:
    """Calcula o `Digest` criptográfico com separador de domínio para bytes canônicos."""
    if not isinstance(canonical_bytes, (bytes, bytearray)):
        raise RealityIrCanonicalizationError("canonical_bytes deve ser do tipo bytes.")
    sep = _require_non_empty_str(domain_separator, "domain_separator", semantic=True)
    alg = _require_non_empty_str(algorithm, "algorithm").lower()
    if alg not in _ALLOWED_DIGEST_ALGORITHMS:
        raise RealityIrCanonicalizationError(f"Algoritmo de digest não suportado: '{algorithm}'.")

    hasher = hashlib.new(alg)
    hasher.update(sep.encode("utf-8"))
    hasher.update(b"\x00")
    hasher.update(canonical_bytes)
    digest = Digest(algorithm=alg, hex=hasher.hexdigest(), domain_separator=sep)
    digest.validate("rir_c14n_2_digest")
    return digest


def _build_canonical_payload(document: RealityIRDocument) -> dict[str, Any]:
    """Constrói a representação canônica determinística `RIR-C14N-2` de um `RealityIRDocument`."""
    if document.format != REALITY_IR_FORMAT:
        raise RealityIrSchemaError(
            f"Campo 'format' inválido: esperado '{REALITY_IR_FORMAT}', recebido '{document.format}'."
        )
    if document.format_version != REALITY_IR_FORMAT_VERSION:
        raise RealityIrSchemaError(
            f"Campo 'format_version' inválido: esperado '{REALITY_IR_FORMAT_VERSION}', "
            f"recebido '{document.format_version}'."
        )
    if document.canonicalization_profile != RIR_C14N_2_PROFILE:
        raise RealityIrSchemaError(
            f"Campo 'canonicalization_profile' inválido: esperado '{RIR_C14N_2_PROFILE}', "
            f"recebido '{document.canonicalization_profile}'."
        )

    document.header.validate()
    document.semantic_contract.validate()
    document.provenance.validate()
    document.uncertainty_model.validate()
    document.collection_presence.validate()

    declared_ids = frozenset(spec.spec_id for spec in document.uncertainty_model.specs)
    raw_collections = {name: getattr(document, name) for name in REALITY_IR_COLLECTION_NAMES}
    canonical_collections = _validate_collections_and_presence(
        document.collection_presence,
        raw_collections,
        is_raw_payload=False,
        declared_uncertainty_ids=declared_ids,
        canonical=True,
    )

    provenance_dict = document.provenance.to_dict(include_canonical_digest=False)
    provenance_dict["input_digests"] = sorted(
        provenance_dict["input_digests"],
        key=lambda d: (d["algorithm"], d["domain_separator"], d["hex"]),
    )

    uncertainty_dict = document.uncertainty_model.to_dict()
    uncertainty_dict["specs"] = sorted(
        uncertainty_dict["specs"],
        key=lambda s: s["spec_id"],
    )

    canonical_obj: dict[str, Any] = {
        "format": document.format,
        "format_version": document.format_version,
        "canonicalization_profile": document.canonicalization_profile,
        "header": document.header.to_dict(),
        "semantic_contract": document.semantic_contract.to_dict(),
        "provenance": provenance_dict,
        "uncertainty_model": uncertainty_dict,
        "extensions": document.extensions.to_dict(),
        "collection_presence": document.collection_presence.to_dict(),
    }
    for col_name in REALITY_IR_COLLECTION_NAMES:
        if col_name in canonical_collections:
            canonical_obj[col_name] = canonical_collections[col_name]

    return _validate_and_normalize_json_tree(canonical_obj, "root")


def canonicalize_rir_c14n_2(
    document: RealityIRDocument | Mapping[str, Any],
) -> CanonicalizationResult:
    """Canonicaliza um documento Reality IR v0 segundo o perfil `RIR-C14N-2`."""
    if isinstance(document, RealityIRDocument):
        doc = document
    elif isinstance(document, Mapping):
        doc = document_from_dict(document)
    else:
        raise RealityIrSchemaError(
            "canonicalize_rir_c14n_2 requer RealityIRDocument ou mapeamento JSON."
        )

    canonical_obj = _build_canonical_payload(doc)
    try:
        canonical_text = json.dumps(
            canonical_obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise RealityIrCanonicalizationError(
            f"Falha ao serializar bytes canônicos RIR-C14N-2: {exc}"
        ) from exc

    canonical_bytes = canonical_text.encode("utf-8")
    digest = compute_rir_c14n_2_digest(
        canonical_bytes,
        domain_separator=RIR_C14N_2_DOMAIN_SEPARATOR,
        algorithm="sha256",
    )
    return CanonicalizationResult(
        profile=RIR_C14N_2_PROFILE,
        canonical_bytes=canonical_bytes,
        digest=digest,
    )


# ---------------------------------------------------------------------------
# Validação fail-closed
# ---------------------------------------------------------------------------


def validate_reality_ir_v0(
    payload_or_doc: RealityIRDocument | Mapping[str, Any],
) -> ValidationReport:
    """Valida um documento ou dicionário Reality IR v0 em modo fail-closed."""
    if isinstance(payload_or_doc, RealityIRDocument):
        doc = payload_or_doc
    elif isinstance(payload_or_doc, Mapping):
        doc = document_from_dict(payload_or_doc)
    else:
        raise RealityIrSchemaError(
            "validate_reality_ir_v0 requer RealityIRDocument ou mapeamento JSON."
        )

    c14n_result = canonicalize_rir_c14n_2(doc)
    return ValidationReport(
        valid=True,
        format=doc.format,
        format_version=doc.format_version,
        canonicalization_profile=doc.canonicalization_profile,
        checked_collections=REALITY_IR_COLLECTION_NAMES,
        digest=c14n_result.digest,
    )


# ---------------------------------------------------------------------------
# Exportadores canônicos: JSON Schema draft 2020-12 e proto3
# ---------------------------------------------------------------------------


def export_json_schema() -> dict[str, Any]:
    """Exporta o contrato JSON Schema draft 2020-12 canônico de `arkhe.reality-ir` v0."""
    collection_presence_props = {
        name: {"$ref": "#/$defs/CollectionPresence"} for name in REALITY_IR_COLLECTION_NAMES
    }
    collection_props: dict[str, Any] = {}
    for name in REALITY_IR_COLLECTION_NAMES:
        if name == "interventions":
            item_ref = "#/$defs/InterventionItem"
        elif name == "evidence":
            item_ref = "#/$defs/EvidenceItem"
        else:
            item_ref = "#/$defs/CollectionItem"
        collection_props[name] = {
            "type": "array",
            "items": {"$ref": item_ref},
        }

    return {
        "$schema": REALITY_IR_JSON_SCHEMA_DRAFT,
        "$id": REALITY_IR_SCHEMA_ID,
        "title": "RealityIRDocument",
        "description": (
            "Contrato normativo Reality IR v0 (arkhe.reality-ir, RIR-C14N-2) "
            "derivado de RIR-TRACEABILITY-MATRIX-v0.2."
        ),
        "type": "object",
        "additionalProperties": False,
        "required": list(REALITY_IR_REQUIRED_TOP_LEVEL_FIELDS),
        "properties": {
            "format": {"const": REALITY_IR_FORMAT},
            "format_version": {"const": REALITY_IR_FORMAT_VERSION},
            "canonicalization_profile": {"const": RIR_C14N_2_PROFILE},
            "header": {"$ref": "#/$defs/DocumentHeader"},
            "semantic_contract": {"$ref": "#/$defs/SemanticContract"},
            "provenance": {"$ref": "#/$defs/ProvenanceRecord"},
            "uncertainty_model": {"$ref": "#/$defs/UncertaintyModel"},
            "extensions": {"$ref": "#/$defs/ExtensionMap"},
            "collection_presence": {"$ref": "#/$defs/CollectionPresenceMap"},
            **collection_props,
        },
        "$defs": {
            "EpistemicState": {
                "type": "string",
                "enum": [e.value for e in RealityIrEpistemicState],
            },
            "ValidationState": {
                "type": "string",
                "enum": [e.value for e in ValidationState],
            },
            "EvidenceTruth": {
                "type": "string",
                "enum": [e.value for e in EvidenceTruth],
            },
            "NumericKind": {
                "type": "string",
                "enum": [e.value for e in NumericKind],
            },
            "UncertaintyProfile": {
                "type": "string",
                "enum": [e.value for e in UncertaintyProfile],
            },
            "UncertaintyKind": {
                "type": "string",
                "enum": [e.value for e in UncertaintyKind],
            },
            "InterventionStatus": {
                "type": "string",
                "enum": [e.value for e in InterventionStatus],
            },
            "CollectionPresence": {
                "type": "string",
                "enum": [e.value for e in CollectionPresence],
            },
            "JsonValue": {
                "oneOf": [
                    {"type": "null"},
                    {"type": "boolean"},
                    {"type": "integer"},
                    {"type": "number"},
                    {"type": "string"},
                    {"type": "array", "items": {"$ref": "#/$defs/JsonValue"}},
                    {
                        "type": "object",
                        "additionalProperties": {"$ref": "#/$defs/JsonValue"},
                    },
                ]
            },
            "ExtensionMap": {
                "type": "object",
                "additionalProperties": {"$ref": "#/$defs/JsonValue"},
            },
            "Digest": {
                "type": "object",
                "additionalProperties": False,
                "required": ["algorithm", "hex", "domain_separator"],
                "properties": {
                    "algorithm": {
                        "type": "string",
                        "enum": sorted(_ALLOWED_DIGEST_ALGORITHMS.keys()),
                    },
                    "hex": {"type": "string", "pattern": "^[0-9a-f]+$"},
                    "domain_separator": {"type": "string", "minLength": 1},
                },
            },
            "DimensionVector": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "length": {"type": "integer"},
                    "mass": {"type": "integer"},
                    "time": {"type": "integer"},
                    "electric_current": {"type": "integer"},
                    "thermodynamic_temperature": {"type": "integer"},
                    "amount_of_substance": {"type": "integer"},
                    "luminous_intensity": {"type": "integer"},
                },
            },
            "NumericValue": {
                "type": "object",
                "additionalProperties": False,
                "required": ["kind"],
                "properties": {
                    "kind": {"$ref": "#/$defs/NumericKind"},
                    "integer_exact": {"type": "integer"},
                    "numerator": {"type": "integer"},
                    "denominator": {"type": "integer"},
                    "decimal_exact": {"type": "string", "minLength": 1},
                    "float64": {"type": "number"},
                },
            },
            "Quantity": {
                "type": "object",
                "additionalProperties": False,
                "required": ["value"],
                "properties": {
                    "value": {"$ref": "#/$defs/NumericValue"},
                    "dimensions": {"$ref": "#/$defs/DimensionVector"},
                    "unit": {"type": "string", "minLength": 1},
                    "uncertainty_ref": {"type": ["string", "null"], "minLength": 1},
                },
            },
            "DocumentHeader": {
                "type": "object",
                "additionalProperties": False,
                "required": ["document_id", "title", "created_at"],
                "properties": {
                    "document_id": {"type": "string", "minLength": 1},
                    "title": {"type": "string", "minLength": 1},
                    "created_at": {"type": "string", "minLength": 1},
                    "epistemic_state": {"$ref": "#/$defs/EpistemicState"},
                    "validation_state": {"$ref": "#/$defs/ValidationState"},
                    "source_digest": {"$ref": "#/$defs/Digest"},
                },
            },
            "SemanticContract": {
                "type": "object",
                "additionalProperties": False,
                "required": ["domain", "scope"],
                "properties": {
                    "domain": {"type": "string", "minLength": 1},
                    "scope": {"type": "string", "minLength": 1},
                    "strict_additional_properties": {"type": "boolean"},
                    "belnap_four_valued": {"type": "boolean"},
                    "require_intervention_authorization": {"type": "boolean"},
                },
            },
            "ProvenanceRecord": {
                "type": "object",
                "additionalProperties": False,
                "required": ["producer"],
                "properties": {
                    "producer": {"type": "string", "minLength": 1},
                    "traceability_matrix_version": {"type": "string", "minLength": 1},
                    "input_digests": {
                        "type": "array",
                        "items": {"$ref": "#/$defs/Digest"},
                    },
                    "canonical_digest": {"$ref": "#/$defs/Digest"},
                },
            },
            "UncertaintySpec": {
                "type": "object",
                "additionalProperties": False,
                "required": ["spec_id", "kind"],
                "properties": {
                    "spec_id": {"type": "string", "minLength": 1},
                    "kind": {"$ref": "#/$defs/UncertaintyKind"},
                    "description": {"type": "string"},
                    "parameters": {"$ref": "#/$defs/ExtensionMap"},
                },
            },
            "UncertaintyModel": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "profile": {"$ref": "#/$defs/UncertaintyProfile"},
                    "specs": {
                        "type": "array",
                        "items": {"$ref": "#/$defs/UncertaintySpec"},
                    },
                },
            },
            "CollectionPresenceMap": {
                "type": "object",
                "additionalProperties": False,
                "required": list(REALITY_IR_COLLECTION_NAMES),
                "properties": collection_presence_props,
            },
            "CollectionItem": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "minLength": 1},
                    "epistemic_state": {"$ref": "#/$defs/EpistemicState"},
                    "validation_state": {"$ref": "#/$defs/ValidationState"},
                    "evidence_truth": {"$ref": "#/$defs/EvidenceTruth"},
                    "quantity": {"$ref": "#/$defs/Quantity"},
                    "digest": {"$ref": "#/$defs/Digest"},
                },
            },
            "EvidenceItem": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "minLength": 1},
                    "evidence_truth": {"$ref": "#/$defs/EvidenceTruth"},
                    "epistemic_state": {"$ref": "#/$defs/EpistemicState"},
                    "validation_state": {"$ref": "#/$defs/ValidationState"},
                    "quantity": {"$ref": "#/$defs/Quantity"},
                    "digest": {"$ref": "#/$defs/Digest"},
                },
            },
            "InterventionItem": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "minLength": 1},
                    "status": {"$ref": "#/$defs/InterventionStatus"},
                    "authorization_ref": {"type": "string", "minLength": 1},
                    "epistemic_state": {"$ref": "#/$defs/EpistemicState"},
                    "quantity": {"$ref": "#/$defs/Quantity"},
                },
            },
        },
    }


def export_proto3() -> str:
    """Exporta o contrato `proto3` canônico de `package arkhe.reality_ir.v0`."""
    return (
        'syntax = "proto3";\n'
        "\n"
        f"package {REALITY_IR_PROTO_PACKAGE};\n"
        "\n"
        "// Contrato normativo Reality IR v0 (arkhe.reality-ir, RIR-C14N-2)\n"
        f"// Derivado de {REALITY_IR_TRACEABILITY_MATRIX_VERSION}.\n"
        "\n"
        "enum EpistemicState {\n"
        "  EPISTEMIC_STATE_UNSPECIFIED = 0;\n"
        "  UNASSESSED = 1;\n"
        "  PROPOSED = 2;\n"
        "  SUPPORTED_WITHIN_SCOPE = 3;\n"
        "  CONTRADICTED = 4;\n"
        "  INCONCLUSIVE = 5;\n"
        "  RESTRICTED = 6;\n"
        "  RETIRED = 7;\n"
        "}\n"
        "\n"
        "enum ValidationState {\n"
        "  VALIDATION_STATE_UNSPECIFIED = 0;\n"
        "  NOT_VALIDATED = 1;\n"
        "  VALID = 2;\n"
        "  INVALID = 3;\n"
        "  VALIDATION_INCONCLUSIVE = 4;\n"
        "}\n"
        "\n"
        "enum EvidenceTruth {\n"
        "  EVIDENCE_TRUTH_UNSPECIFIED = 0;\n"
        "  TRUE_ONLY = 1;\n"
        "  FALSE_ONLY = 2;\n"
        "  BOTH = 3;\n"
        "  NEITHER = 4;\n"
        "}\n"
        "\n"
        "enum NumericKind {\n"
        "  NUMERIC_KIND_UNSPECIFIED = 0;\n"
        "  INTEGER = 1;\n"
        "  RATIONAL = 2;\n"
        "  DECIMAL_EXACT = 3;\n"
        "  FLOAT64 = 4;\n"
        "}\n"
        "\n"
        "enum UncertaintyProfile {\n"
        "  UNCERTAINTY_PROFILE_UNSPECIFIED = 0;\n"
        "  UNCERTAINTY_PROFILE_EXACT = 1;\n"
        "  UNCERTAINTY_PROFILE_INTERVAL = 2;\n"
        "  UNCERTAINTY_PROFILE_PROBABILISTIC = 3;\n"
        "  UNCERTAINTY_PROFILE_MEASUREMENT = 4;\n"
        "  UNCERTAINTY_PROFILE_EPISTEMIC = 5;\n"
        "  UNCERTAINTY_PROFILE_STRUCTURAL = 6;\n"
        "  UNCERTAINTY_PROFILE_MIXED = 7;\n"
        "}\n"
        "\n"
        "enum UncertaintyKind {\n"
        "  UNCERTAINTY_KIND_UNSPECIFIED = 0;\n"
        "  UNCERTAINTY_KIND_EXACT = 1;\n"
        "  UNCERTAINTY_KIND_INTERVAL = 2;\n"
        "  UNCERTAINTY_KIND_PROBABILISTIC = 3;\n"
        "  UNCERTAINTY_KIND_MEASUREMENT = 4;\n"
        "  UNCERTAINTY_KIND_EPISTEMIC = 5;\n"
        "  UNCERTAINTY_KIND_STRUCTURAL = 6;\n"
        "}\n"
        "\n"
        "enum InterventionStatus {\n"
        "  INTERVENTION_STATUS_UNSPECIFIED = 0;\n"
        "  INTERVENTION_PROPOSED = 1;\n"
        "  AUTHORIZED = 2;\n"
        "  EXECUTING = 3;\n"
        "  COMPLETED = 4;\n"
        "  FAILED = 5;\n"
        "  CANCELLED = 6;\n"
        "  UNCONFIRMED = 7;\n"
        "}\n"
        "\n"
        "enum CollectionPresence {\n"
        "  COLLECTION_PRESENCE_UNSPECIFIED = 0;\n"
        "  ABSENT = 1;\n"
        "  EMPTY = 2;\n"
        "  PRESENT = 3;\n"
        "}\n"
        "\n"
        "message JsonValue {\n"
        "  oneof kind {\n"
        "    bool null_value = 1;\n"
        "    bool bool_value = 2;\n"
        "    int64 integer_value = 3;\n"
        "    double number_value = 4;\n"
        "    string string_value = 5;\n"
        "    JsonArray array_value = 6;\n"
        "    JsonObject object_value = 7;\n"
        "  }\n"
        "}\n"
        "\n"
        "message JsonArray {\n"
        "  repeated JsonValue items = 1;\n"
        "}\n"
        "\n"
        "message JsonObject {\n"
        "  map<string, JsonValue> fields = 1;\n"
        "}\n"
        "\n"
        "message ExtensionMap {\n"
        "  map<string, JsonValue> entries = 1;\n"
        "}\n"
        "\n"
        "message Digest {\n"
        "  string algorithm = 1;\n"
        "  string hex = 2;\n"
        "  string domain_separator = 3;\n"
        "}\n"
        "\n"
        "message DimensionVector {\n"
        "  sint32 length = 1;\n"
        "  sint32 mass = 2;\n"
        "  sint32 time = 3;\n"
        "  sint32 electric_current = 4;\n"
        "  sint32 thermodynamic_temperature = 5;\n"
        "  sint32 amount_of_substance = 6;\n"
        "  sint32 luminous_intensity = 7;\n"
        "}\n"
        "\n"
        "message NumericValue {\n"
        "  NumericKind kind = 1;\n"
        "  sint64 integer_exact = 2;\n"
        "  sint64 numerator = 3;\n"
        "  sint64 denominator = 4;\n"
        "  string decimal_exact = 5;\n"
        "  double float64 = 6;\n"
        "}\n"
        "\n"
        "message Quantity {\n"
        "  NumericValue value = 1;\n"
        "  DimensionVector dimensions = 2;\n"
        "  string unit = 3;\n"
        "  string uncertainty_ref = 4;\n"
        "}\n"
        "\n"
        "message DocumentHeader {\n"
        "  string document_id = 1;\n"
        "  string title = 2;\n"
        "  string created_at = 3;\n"
        "  EpistemicState epistemic_state = 4;\n"
        "  ValidationState validation_state = 5;\n"
        "  Digest source_digest = 6;\n"
        "}\n"
        "\n"
        "message SemanticContract {\n"
        "  string domain = 1;\n"
        "  string scope = 2;\n"
        "  bool strict_additional_properties = 3;\n"
        "  bool belnap_four_valued = 4;\n"
        "  bool require_intervention_authorization = 5;\n"
        "}\n"
        "\n"
        "message ProvenanceRecord {\n"
        "  string producer = 1;\n"
        "  string traceability_matrix_version = 2;\n"
        "  repeated Digest input_digests = 3;\n"
        "  Digest canonical_digest = 4;\n"
        "}\n"
        "\n"
        "message UncertaintySpec {\n"
        "  string spec_id = 1;\n"
        "  UncertaintyKind kind = 2;\n"
        "  string description = 3;\n"
        "  ExtensionMap parameters = 4;\n"
        "}\n"
        "\n"
        "message UncertaintyModel {\n"
        "  UncertaintyProfile profile = 1;\n"
        "  repeated UncertaintySpec specs = 2;\n"
        "}\n"
        "\n"
        "message CollectionPresenceMap {\n"
        "  CollectionPresence domain_registry = 1;\n"
        "  CollectionPresence entities = 2;\n"
        "  CollectionPresence state_variables = 3;\n"
        "  CollectionPresence relations = 4;\n"
        "  CollectionPresence equations = 5;\n"
        "  CollectionPresence constraints = 6;\n"
        "  CollectionPresence causal_structure = 7;\n"
        "  CollectionPresence observations = 8;\n"
        "  CollectionPresence hypotheses = 9;\n"
        "  CollectionPresence assumptions = 10;\n"
        "  CollectionPresence inferences = 11;\n"
        "  CollectionPresence predictions = 12;\n"
        "  CollectionPresence interventions = 13;\n"
        "  CollectionPresence evidence = 14;\n"
        "  CollectionPresence validity_conditions = 15;\n"
        "}\n"
        "\n"
        "message CollectionRecord {\n"
        "  string id = 1;\n"
        "  EpistemicState epistemic_state = 2;\n"
        "  ValidationState validation_state = 3;\n"
        "  EvidenceTruth evidence_truth = 4;\n"
        "  InterventionStatus intervention_status = 5;\n"
        "  string authorization_ref = 6;\n"
        "  Quantity quantity = 7;\n"
        "  Digest digest = 8;\n"
        "  ExtensionMap payload = 9;\n"
        "}\n"
        "\n"
        "message RealityIRDocument {\n"
        "  string format = 1;\n"
        "  string format_version = 2;\n"
        "  string canonicalization_profile = 3;\n"
        "  DocumentHeader header = 4;\n"
        "  SemanticContract semantic_contract = 5;\n"
        "  ProvenanceRecord provenance = 6;\n"
        "  UncertaintyModel uncertainty_model = 7;\n"
        "  ExtensionMap extensions = 8;\n"
        "  CollectionPresenceMap collection_presence = 9;\n"
        "  repeated CollectionRecord domain_registry = 10;\n"
        "  repeated CollectionRecord entities = 11;\n"
        "  repeated CollectionRecord state_variables = 12;\n"
        "  repeated CollectionRecord relations = 13;\n"
        "  repeated CollectionRecord equations = 14;\n"
        "  repeated CollectionRecord constraints = 15;\n"
        "  repeated CollectionRecord causal_structure = 16;\n"
        "  repeated CollectionRecord observations = 17;\n"
        "  repeated CollectionRecord hypotheses = 18;\n"
        "  repeated CollectionRecord assumptions = 19;\n"
        "  repeated CollectionRecord inferences = 20;\n"
        "  repeated CollectionRecord predictions = 21;\n"
        "  repeated CollectionRecord interventions = 22;\n"
        "  repeated CollectionRecord evidence = 23;\n"
        "  repeated CollectionRecord validity_conditions = 24;\n"
        "}\n"
    )


# ---------------------------------------------------------------------------
# Implementações concretas dos protocolos públicos
# ---------------------------------------------------------------------------


class RirC14n2Canonicalizer:
    """Implementação padrão do protocolo `RealityIrCanonicalizer`."""

    def canonicalize(
        self,
        document: RealityIRDocument | Mapping[str, Any],
    ) -> CanonicalizationResult:
        return canonicalize_rir_c14n_2(document)


class RealityIrV0Validator:
    """Implementação padrão do protocolo `RealityIrValidator`."""

    def validate(
        self,
        payload_or_doc: RealityIRDocument | Mapping[str, Any],
    ) -> ValidationReport:
        return validate_reality_ir_v0(payload_or_doc)


class RealityIrV0ContractExporter:
    """Implementação padrão do protocolo `RealityIrContractExporter`."""

    def export_json_schema(self) -> dict[str, Any]:
        return export_json_schema()

    def export_proto3(self) -> str:
        return export_proto3()


__all__ = [
    "REALITY_IR_COLLECTION_NAMES",
    "REALITY_IR_FORMAT",
    "REALITY_IR_FORMAT_VERSION",
    "REALITY_IR_JSON_SCHEMA_DRAFT",
    "REALITY_IR_PROTO_PACKAGE",
    "REALITY_IR_REQUIRED_TOP_LEVEL_FIELDS",
    "REALITY_IR_SCHEMA_ID",
    "REALITY_IR_TRACEABILITY_MATRIX_VERSION",
    "RIR_C14N_2_DOMAIN_SEPARATOR",
    "RIR_C14N_2_PROFILE",
    "CanonicalizationResult",
    "CollectionPresence",
    "CollectionPresenceMap",
    "Digest",
    "DimensionVector",
    "DocumentHeader",
    "EvidenceTruth",
    "ExtensionMap",
    "InterventionStatus",
    "JsonValue",
    "NumericKind",
    "NumericValue",
    "ProvenanceRecord",
    "Quantity",
    "RealityIRDocument",
    "RealityIrCanonicalizationError",
    "RealityIrCanonicalizer",
    "RealityIrContractExporter",
    "RealityIrEpistemicState",
    "RealityIrError",
    "RealityIrSchemaError",
    "RealityIrSemanticError",
    "RealityIrV0ContractExporter",
    "RealityIrV0Validator",
    "RealityIrValidator",
    "RirC14n2Canonicalizer",
    "SemanticContract",
    "UncertaintyKind",
    "UncertaintyModel",
    "UncertaintyProfile",
    "UncertaintySpec",
    "ValidationReport",
    "ValidationState",
    "canonicalize_rir_c14n_2",
    "compute_rir_c14n_2_digest",
    "document_from_dict",
    "document_to_dict",
    "export_json_schema",
    "export_proto3",
    "validate_reality_ir_v0",
]
