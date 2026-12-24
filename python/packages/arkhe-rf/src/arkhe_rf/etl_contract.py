"""Contrato de interface canônico para pipelines ETL/ELT determinísticos do `arkhe_rf`.

Centraliza os validadores fail-closed (`ELTContractError`, `validate_column_identifier`,
`validate_sha256_hex`), os contratos de schema e qualidade (`ColumnContract`,
`QualityInvariant`), o manifesto imutável (`FeatureDatasetManifest`) com suporte
a linhagem encadeada e o protocolo de estágio (`FeaturePipelineStage`).
"""

from __future__ import annotations

import decimal
import hashlib
import json
import math
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol, runtime_checkable

ETL_MANIFEST_SCHEMA_VERSION = "1.0.0"
JCS_MAX_SAFE_INT = (1 << 53) - 1

_VALID_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

ColumnDType = Literal["float", "int", "string", "bool"]
_SUPPORTED_COLUMN_DTYPES: frozenset[str] = frozenset({"float", "int", "string", "bool"})
_NUMERIC_COLUMN_DTYPES: frozenset[str] = frozenset({"float", "int"})


class ELTContractError(ValueError):
    """Erro de violação fail-closed do contrato de dados ETL/ELT."""


def validate_column_identifier(name: str, *, field_name: str = "coluna") -> str:
    """Valida um identificador de coluna SQL seguro para uso em contratos ETL/ELT."""
    if not isinstance(name, str) or not _VALID_IDENTIFIER_RE.match(name):
        raise ELTContractError(
            f"Identificador inválido para {field_name}: {name!r}. "
            "Use apenas letras ASCII, dígitos e '_' iniciando por letra ou '_'."
        )
    return name


def validate_sha256_hex(digest: str, *, field_name: str = "digest") -> str:
    """Valida que um digest SHA-256 possui 64 caracteres hexadecimais minúsculos."""
    if not isinstance(digest, str) or not _SHA256_HEX_RE.match(digest):
        raise ELTContractError(
            f"{field_name} deve ser um digest SHA-256 hexadecimal minúsculo de 64 caracteres; "
            f"recebido: {digest!r}"
        )
    return digest


def _jcs_normalize_utf8_nfc(text: str) -> str:
    """Valida codificação UTF-8 estrita e normaliza string em Unicode NFC (UTF-8 -> NFC -> JCS)."""
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ELTContractError(
            f"String inválida em UTF-8 proibida em JCS (RFC 8785): {text!r}"
        ) from exc
    return unicodedata.normalize("NFC", text)


def _jcs_encode_number(value: int | float) -> str:
    """Serializa número JSON segundo ECMAScript `Number::toString` (RFC 8785 §3.2.2.3)."""
    if isinstance(value, bool):
        raise ELTContractError(f"Booleano não é número JCS válido: {value!r}")
    if isinstance(value, int):
        if abs(value) > JCS_MAX_SAFE_INT:
            raise ELTContractError(
                f"Inteiro fora da faixa segura IEEE-754 (±{JCS_MAX_SAFE_INT}) em JCS: {value!r}"
            )
        return str(value)
    if not math.isfinite(value):
        raise ELTContractError(
            f"Valor numérico não finito (NaN/Inf) proibido em JCS (RFC 8785): {value!r}"
        )
    if value == 0.0:
        return "0"
    sign = "-" if value < 0.0 else ""
    _, digit_tuple, exp = decimal.Decimal(repr(abs(value))).as_tuple()
    if not isinstance(exp, int):
        raise ELTContractError(
            f"Valor numérico não finito proibido em JCS (RFC 8785): {value!r}"
        )
    raw_digits = "".join(str(d) for d in digit_tuple)
    digits = raw_digits.rstrip("0")
    exp += len(raw_digits) - len(digits)
    k = len(digits)
    n = k + exp
    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits
    e = n - 1
    mantissa = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
    return f"{sign}{mantissa}e{'+' if e > 0 else '-'}{abs(e)}"


def _jcs_encode_value(value: Any) -> str:
    """Serializa valor JSON sob disciplina `UTF-8 -> NFC -> JCS` (RFC 8785) fail-closed.

    Invariantes (F0.1/F0.2):
    - Toda string (chave ou valor) deve ser UTF-8 válida e normalizada em Unicode NFC;
    - Números não finitos (`NaN`, `±Inf`) e inteiros fora de ±(2^53 - 1) falham fechado;
    - Colisões de chaves após normalização NFC falham fechado (`ELTContractError`);
    - Chaves de objeto devem ser strings ordenadas por unidades de código UTF-16-BE.
    """
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _jcs_encode_number(value)
    if isinstance(value, str):
        return json.dumps(_jcs_normalize_utf8_nfc(value), ensure_ascii=False, allow_nan=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_encode_value(item) for item in value) + "]"
    if isinstance(value, Mapping):
        normalized_items: dict[str, Any] = {}
        for key, item_value in value.items():
            if not isinstance(key, str):
                raise ELTContractError(f"Chave de objeto JCS deve ser string: {key!r}")
            normalized_key = _jcs_normalize_utf8_nfc(key)
            if normalized_key in normalized_items:
                raise ELTContractError(
                    f"Colisão de chaves após normalização NFC em JCS (RFC 8785): {normalized_key!r}"
                )
            normalized_items[normalized_key] = item_value
        sorted_keys = sorted(normalized_items, key=lambda k: k.encode("utf-16-be"))
        members = [
            f"{json.dumps(k, ensure_ascii=False, allow_nan=False)}:{_jcs_encode_value(normalized_items[k])}"
            for k in sorted_keys
        ]
        return "{" + ",".join(members) + "}"
    raise ELTContractError(
        f"Tipo não suportado para serialização JCS (RFC 8785): {type(value).__name__}"
    )


def canonical_jcs_bytes(payload: Any) -> bytes:
    """Serializa payload em bytes UTF-8 canônicos sob disciplina `UTF-8 -> NFC -> JCS` (RFC 8785)."""
    return _jcs_encode_value(payload).encode("utf-8")


@dataclass(frozen=True)
class ColumnContract:
    """Contrato explícito de schema e faixa numérica para uma coluna tabular."""

    name: str
    dtype: ColumnDType
    nullable: bool = False
    min_value: float | None = None
    max_value: float | None = None

    def __post_init__(self) -> None:
        validate_column_identifier(self.name, field_name="ColumnContract.name")
        if self.dtype not in _SUPPORTED_COLUMN_DTYPES:
            raise ELTContractError(
                f"dtype não suportado em ColumnContract({self.name!r}): {self.dtype!r}. "
                f"Use um de: {sorted(_SUPPORTED_COLUMN_DTYPES)}."
            )
        if not isinstance(self.nullable, bool):
            raise ELTContractError(
                f"`nullable` em ColumnContract({self.name!r}) deve ser bool; recebido: {self.nullable!r}"
            )
        if self.min_value is not None:
            if self.dtype not in _NUMERIC_COLUMN_DTYPES:
                raise ELTContractError(
                    f"`min_value` só é permitido para colunas numéricas; "
                    f"coluna {self.name!r} tem dtype={self.dtype!r}."
                )
            if (
                isinstance(self.min_value, bool)
                or not isinstance(self.min_value, (int, float))
                or not math.isfinite(float(self.min_value))
            ):
                raise ELTContractError(
                    f"`min_value` em ColumnContract({self.name!r}) deve ser número finito; "
                    f"recebido: {self.min_value!r}"
                )
        if self.max_value is not None:
            if self.dtype not in _NUMERIC_COLUMN_DTYPES:
                raise ELTContractError(
                    f"`max_value` só é permitido para colunas numéricas; "
                    f"coluna {self.name!r} tem dtype={self.dtype!r}."
                )
            if (
                isinstance(self.max_value, bool)
                or not isinstance(self.max_value, (int, float))
                or not math.isfinite(float(self.max_value))
            ):
                raise ELTContractError(
                    f"`max_value` em ColumnContract({self.name!r}) deve ser número finito; "
                    f"recebido: {self.max_value!r}"
                )
        if (
            self.min_value is not None
            and self.max_value is not None
            and float(self.min_value) > float(self.max_value)
        ):
            raise ELTContractError(
                f"Intervalo inválido em ColumnContract({self.name!r}): "
                f"min_value ({self.min_value}) > max_value ({self.max_value})."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o contrato de coluna em dicionário determinístico."""
        return {
            "name": self.name,
            "dtype": self.dtype,
            "nullable": self.nullable,
            "min_value": float(self.min_value) if self.min_value is not None else None,
            "max_value": float(self.max_value) if self.max_value is not None else None,
        }


@dataclass(frozen=True)
class QualityInvariant:
    """Invariantes tabulares de qualidade (chave primária, unicidade e schema drift)."""

    primary_key: tuple[str, ...] = ()
    unique_columns: tuple[str, ...] = ()
    allow_extra_columns: bool = True
    min_row_count: int = 1

    def __post_init__(self) -> None:
        validated_pk = tuple(
            validate_column_identifier(col, field_name="QualityInvariant.primary_key")
            for col in self.primary_key
        )
        if len(set(validated_pk)) != len(validated_pk):
            raise ELTContractError("`primary_key` não pode conter colunas duplicadas.")
        object.__setattr__(self, "primary_key", validated_pk)

        validated_unique = tuple(
            validate_column_identifier(col, field_name="QualityInvariant.unique_columns")
            for col in self.unique_columns
        )
        if len(set(validated_unique)) != len(validated_unique):
            raise ELTContractError("`unique_columns` não pode conter colunas duplicadas.")
        object.__setattr__(self, "unique_columns", validated_unique)

        if not isinstance(self.allow_extra_columns, bool):
            raise ELTContractError("`allow_extra_columns` deve ser bool.")
        if (
            isinstance(self.min_row_count, bool)
            or not isinstance(self.min_row_count, int)
            or self.min_row_count < 1
        ):
            raise ELTContractError(
                f"`min_row_count` deve ser um inteiro >= 1; recebido: {self.min_row_count!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa as invariantes de qualidade em dicionário determinístico."""
        return {
            "primary_key": list(self.primary_key),
            "unique_columns": list(self.unique_columns),
            "allow_extra_columns": self.allow_extra_columns,
            "min_row_count": self.min_row_count,
        }


@dataclass(frozen=True)
class FeatureDatasetManifest:
    """Manifesto imutável com digests SHA-256 verificáveis e linhagem do dataset de features."""

    input_sha256: str
    output_sha256: str
    schema_version: str
    row_count: int
    stage_names: tuple[str, ...] = ()
    parent_manifest_sha256: str | None = None
    upstream_stage: str | None = None

    def __post_init__(self) -> None:
        validate_sha256_hex(self.input_sha256, field_name="input_sha256")
        validate_sha256_hex(self.output_sha256, field_name="output_sha256")
        if not isinstance(self.schema_version, str) or not self.schema_version.strip():
            raise ELTContractError("schema_version deve ser uma string não vazia.")
        if isinstance(self.row_count, bool) or not isinstance(self.row_count, int) or self.row_count < 0:
            raise ELTContractError(f"row_count deve ser um inteiro >= 0; recebido: {self.row_count!r}")
        if not isinstance(self.stage_names, tuple) or any(
            not isinstance(name, str) or not name.strip() for name in self.stage_names
        ):
            raise ELTContractError("stage_names deve ser uma tupla de nomes de estágios não vazios.")
        if self.parent_manifest_sha256 is not None:
            validate_sha256_hex(self.parent_manifest_sha256, field_name="parent_manifest_sha256")
        if self.upstream_stage is not None:
            if not isinstance(self.upstream_stage, str) or not self.upstream_stage.strip():
                raise ELTContractError("upstream_stage deve ser uma string não vazia quando informado.")
            if self.parent_manifest_sha256 is None:
                raise ELTContractError(
                    "upstream_stage exige `parent_manifest_sha256` para preservar linhagem fail-closed."
                )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o manifesto para um dicionário determinístico pronto para JSON."""
        payload: dict[str, Any] = {
            "input_sha256": self.input_sha256,
            "output_sha256": self.output_sha256,
            "schema_version": self.schema_version,
            "row_count": self.row_count,
            "stage_names": list(self.stage_names),
        }
        if self.parent_manifest_sha256 is not None:
            payload["parent_manifest_sha256"] = self.parent_manifest_sha256
        if self.upstream_stage is not None:
            payload["upstream_stage"] = self.upstream_stage
        return payload

    def manifest_sha256(self) -> str:
        """Calcula o digest SHA-256 canônico deste manifesto para encadeamento downstream."""
        encoded = json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


@runtime_checkable
class FeaturePipelineStage(Protocol):
    """Protocolo para um estágio determinístico do pipeline ETL/ELT de features."""

    @property
    def name(self) -> str:
        """Identificador estável do estágio no manifesto de proveniência."""
        ...

    def transform(self, records: Sequence[Mapping[str, Any]]) -> tuple[dict[str, Any], ...]:
        """Transforma uma sequência de registros de entrada em registros normalizados."""
        ...


@dataclass(frozen=True)
class FeaturePipelineResult:
    """Resultado imutável de uma execução completa do pipeline ETL/ELT."""

    records: tuple[dict[str, Any], ...]
    manifest: FeatureDatasetManifest


__all__ = [
    "ColumnContract",
    "ColumnDType",
    "ELTContractError",
    "ETL_MANIFEST_SCHEMA_VERSION",
    "FeatureDatasetManifest",
    "FeaturePipelineResult",
    "FeaturePipelineStage",
    "JCS_MAX_SAFE_INT",
    "QualityInvariant",
    "canonical_jcs_bytes",
    "validate_column_identifier",
    "validate_sha256_hex",
]
