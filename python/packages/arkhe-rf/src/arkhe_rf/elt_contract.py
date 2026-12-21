"""Contrato de interface para extração ELT tabular em larga escala no `arkhe_rf`.

Estende e reexporta o contrato canônico definido em :mod:`arkhe_rf.etl_contract`
(`ColumnContract`, `QualityInvariant`, `ELTContractError`, validadores SHA-256),
adicionando especificação tabular, manifesto Parquet com linhagem encadeada
(`parent_manifest_sha256`, `upstream_stage`) e o protocolo `TabularFeatureExtractor`
com interoperabilidade Arrow/Polars.
"""

from __future__ import annotations

import hashlib
import json
import math
import struct
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from .etl_contract import (
    ColumnContract,
    ColumnDType,
    ELTContractError,
    FeatureDatasetManifest,
    QualityInvariant,
    validate_column_identifier,
    validate_sha256_hex,
)

ELT_MANIFEST_SCHEMA_VERSION = "arkhe.rf.elt.parquet.v1"

NormalizationMethod = Literal["zscore", "minmax"]


def compute_file_sha256(path: str | Path, *, chunk_size: int = 65536) -> str:
    """Calcula o digest SHA-256 de um arquivo em streaming com memória constante."""
    file_path = Path(path)
    if not file_path.is_file():
        raise ELTContractError(f"Arquivo inexistente para cálculo de SHA-256: {file_path}")

    hasher = hashlib.sha256()
    with file_path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_canonical_features_sha256(
    normalized_columns: Sequence[str],
    rows: Iterable[Sequence[float]],
) -> tuple[str, int]:
    """Calcula digest SHA-256 determinístico sobre linhas de features normalizadas.

    Cada valor é validado como finito (fail-closed contra NaN/Inf), normaliza `-0.0`
    para `+0.0` e é serializado em IEEE-754 float64 big-endian após o cabeçalho
    canônico dos nomes de colunas.

    Returns:
        Tupla `(features_sha256, row_count)`.
    """
    cols = tuple(
        validate_column_identifier(col, field_name="normalized_columns") for col in normalized_columns
    )
    if not cols:
        raise ELTContractError("`normalized_columns` não pode ser vazio.")

    hasher = hashlib.sha256()
    header_bytes = json.dumps(list(cols), separators=(",", ":")).encode("utf-8")
    hasher.update(struct.pack(">I", len(header_bytes)))
    hasher.update(header_bytes)

    expected_width = len(cols)
    row_count = 0
    for row in rows:
        if len(row) != expected_width:
            raise ELTContractError(
                f"Largura de linha incompatível: esperado {expected_width}, obtido {len(row)}."
            )
        for value in row:
            num = float(value)
            if not math.isfinite(num):
                raise ELTContractError("Valor não finito (NaN/Inf) encontrado nas features normalizadas.")
            if num == 0.0:
                num = 0.0
            hasher.update(struct.pack(">d", num))
        row_count += 1

    if row_count == 0:
        raise ELTContractError("Nenhuma linha de feature disponível para cálculo de digest.")

    hasher.update(struct.pack(">Q", row_count))
    return hasher.hexdigest(), row_count


@dataclass(frozen=True)
class TabularFeatureSpec:
    """Especificação determinística para extração, validação de contrato e normalização tabular."""

    feature_columns: tuple[str, ...]
    order_by: tuple[str, ...] = ()
    normalization: NormalizationMethod = "zscore"
    normalized_prefix: str = "norm_"
    epsilon: float = 1e-12
    column_contracts: tuple[ColumnContract, ...] = ()
    quality_invariant: QualityInvariant | None = None
    parent_manifest_sha256: str | None = None
    upstream_stage: str | None = None

    def __post_init__(self) -> None:
        if not self.feature_columns:
            raise ELTContractError("`feature_columns` deve conter ao menos uma coluna.")

        validated_features = tuple(
            validate_column_identifier(col, field_name="feature_columns") for col in self.feature_columns
        )
        if len(set(validated_features)) != len(validated_features):
            raise ELTContractError("`feature_columns` não pode conter colunas duplicadas.")
        object.__setattr__(self, "feature_columns", validated_features)

        validated_order = tuple(
            validate_column_identifier(col, field_name="order_by") for col in self.order_by
        )
        if len(set(validated_order)) != len(validated_order):
            raise ELTContractError("`order_by` não pode conter colunas duplicadas.")
        object.__setattr__(self, "order_by", validated_order)

        if self.normalization not in ("zscore", "minmax"):
            raise ELTContractError(
                f"Método de normalização não suportado: {self.normalization!r}. Use 'zscore' ou 'minmax'."
            )

        validate_column_identifier(f"{self.normalized_prefix}col", field_name="normalized_prefix")
        if not math.isfinite(self.epsilon) or self.epsilon <= 0.0:
            raise ELTContractError("`epsilon` deve ser um float finito e estritamente positivo.")

        contracts = tuple(self.column_contracts)
        seen_contracts: set[str] = set()
        for contract in contracts:
            if not isinstance(contract, ColumnContract):
                raise ELTContractError(
                    f"`column_contracts` deve conter apenas ColumnContract; recebido: {contract!r}"
                )
            if contract.name in seen_contracts:
                raise ELTContractError(
                    f"`column_contracts` não pode conter coluna duplicada: {contract.name!r}"
                )
            seen_contracts.add(contract.name)
        object.__setattr__(self, "column_contracts", contracts)

        if self.quality_invariant is not None and not isinstance(self.quality_invariant, QualityInvariant):
            raise ELTContractError(
                f"`quality_invariant` deve ser QualityInvariant ou None; recebido: {self.quality_invariant!r}"
            )

        if self.parent_manifest_sha256 is not None:
            validate_sha256_hex(self.parent_manifest_sha256, field_name="parent_manifest_sha256")
        if self.upstream_stage is not None:
            if not isinstance(self.upstream_stage, str) or not self.upstream_stage.strip():
                raise ELTContractError("`upstream_stage` deve ser uma string não vazia quando informado.")
            if self.parent_manifest_sha256 is None:
                raise ELTContractError(
                    "`upstream_stage` exige `parent_manifest_sha256` para preservar linhagem fail-closed."
                )

    @property
    def normalized_columns(self) -> tuple[str, ...]:
        """Nomes determinísticos das colunas normalizadas emitidas."""
        return tuple(f"{self.normalized_prefix}{col}" for col in self.feature_columns)


@dataclass(frozen=True)
class ParquetFeatureManifest:
    """Manifesto verificável da execução ELT Parquet -> features normalizadas com linhagem."""

    schema_version: str
    backend: str
    input_path: str
    output_path: str
    input_sha256: str
    output_sha256: str
    features_sha256: str
    row_count: int
    feature_columns: tuple[str, ...]
    normalized_columns: tuple[str, ...]
    normalization: NormalizationMethod
    stats: dict[str, dict[str, float]] = field(default_factory=dict)
    parent_manifest_sha256: str | None = None
    upstream_stage: str | None = None

    def __post_init__(self) -> None:
        if not self.schema_version:
            raise ELTContractError("`schema_version` não pode ser vazio.")
        if not self.backend:
            raise ELTContractError("`backend` não pode ser vazio.")
        validate_sha256_hex(self.input_sha256, field_name="input_sha256")
        validate_sha256_hex(self.output_sha256, field_name="output_sha256")
        validate_sha256_hex(self.features_sha256, field_name="features_sha256")
        if self.row_count <= 0:
            raise ELTContractError("`row_count` deve ser estritamente positivo.")
        if not self.feature_columns or len(self.feature_columns) != len(self.normalized_columns):
            raise ELTContractError(
                "`feature_columns` e `normalized_columns` devem ser não vazios e ter o mesmo tamanho."
            )
        if self.parent_manifest_sha256 is not None:
            validate_sha256_hex(self.parent_manifest_sha256, field_name="parent_manifest_sha256")
        if self.upstream_stage is not None:
            if not isinstance(self.upstream_stage, str) or not self.upstream_stage.strip():
                raise ELTContractError("`upstream_stage` deve ser uma string não vazia quando informado.")
            if self.parent_manifest_sha256 is None:
                raise ELTContractError(
                    "`upstream_stage` exige `parent_manifest_sha256` para preservar linhagem fail-closed."
                )

    def to_dict(self) -> dict[str, Any]:
        """Converte o manifesto para dicionário serializável em JSON."""
        return {
            "schema_version": self.schema_version,
            "backend": self.backend,
            "input_path": self.input_path,
            "output_path": self.output_path,
            "input_sha256": self.input_sha256,
            "output_sha256": self.output_sha256,
            "features_sha256": self.features_sha256,
            "row_count": self.row_count,
            "feature_columns": list(self.feature_columns),
            "normalized_columns": list(self.normalized_columns),
            "normalization": self.normalization,
            "stats": {col: dict(col_stats) for col, col_stats in sorted(self.stats.items())},
            "parent_manifest_sha256": self.parent_manifest_sha256,
            "upstream_stage": self.upstream_stage,
        }

    def to_json(self) -> str:
        """Serializa o manifesto em JSON canônico (chaves ordenadas)."""
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    def manifest_sha256(self) -> str:
        """Calcula o digest SHA-256 canônico deste manifesto Parquet."""
        return hashlib.sha256(self.to_json().encode("utf-8")).hexdigest()


@runtime_checkable
class TabularFeatureExtractor(Protocol):
    """Contrato para extratores ELT tabulares Parquet -> features normalizadas e Arrow/Polars."""

    @property
    def backend_name(self) -> str:
        """Identificador canônico do backend ELT (ex.: `duckdb`)."""
        ...

    def extract_parquet(
        self,
        input_parquet: str | Path,
        output_parquet: str | Path,
        spec: TabularFeatureSpec,
        *,
        upstream_manifest: FeatureDatasetManifest | None = None,
    ) -> ParquetFeatureManifest:
        """Ingere Parquet, valida contrato/invariantes, normaliza features e emite manifesto SHA-256."""
        ...

    def verify_manifest(
        self,
        manifest: ParquetFeatureManifest,
        *,
        expected_parent_manifest_sha256: str | None = None,
    ) -> bool:
        """Verifica integridade fail-closed do Parquet, digest das features e linhagem upstream."""
        ...

    def to_arrow_table(self, parquet_path: str | Path) -> Any:
        """Materializa Parquet emitido como `pyarrow.Table` zero-copy via DuckDB (`rel.arrow()`)."""
        ...

    def to_polars_dataframe(self, parquet_path: str | Path) -> Any:
        """Carrega Parquet emitido como `polars.DataFrame` quando o extra `analytics` está instalado."""
        ...


__all__ = [
    "ColumnContract",
    "ColumnDType",
    "ELT_MANIFEST_SCHEMA_VERSION",
    "ELTContractError",
    "FeatureDatasetManifest",
    "NormalizationMethod",
    "ParquetFeatureManifest",
    "QualityInvariant",
    "TabularFeatureExtractor",
    "TabularFeatureSpec",
    "compute_canonical_features_sha256",
    "compute_file_sha256",
    "validate_column_identifier",
    "validate_sha256_hex",
]
