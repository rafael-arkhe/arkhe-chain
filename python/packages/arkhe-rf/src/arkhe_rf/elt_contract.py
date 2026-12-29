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
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

import numpy as np

from .etl_contract import (
    ColumnContract,
    ColumnDType,
    ELTContractError,
    FeatureDatasetManifest,
    QualityInvariant,
    _jcs_normalize_utf8_nfc,
    canonical_jcs_bytes,
    validate_column_identifier,
    validate_sha256_hex,
)

ELT_MANIFEST_SCHEMA_VERSION = "arkhe.rf.elt.parquet.v1"
REASON_REJECTED_LEAKAGE = "REJECTED_LEAKAGE"

NormalizationMethod = Literal["zscore", "minmax"]


@dataclass(frozen=True)
class SplitContract:
    """Contrato fail-closed de partição treino/avaliação para prevenção de vazamento de dados."""

    split_column: str
    train_label: str = "train"
    time_column: str | None = None
    group_column: str | None = None

    def __post_init__(self) -> None:
        validate_column_identifier(self.split_column, field_name="SplitContract.split_column")
        if not isinstance(self.train_label, str) or not self.train_label.strip():
            raise ELTContractError("`train_label` em SplitContract deve ser uma string não vazia.")
        if self.time_column is not None:
            validate_column_identifier(self.time_column, field_name="SplitContract.time_column")
            if self.time_column == self.split_column:
                raise ELTContractError("`time_column` em SplitContract não pode ser igual a `split_column`.")
        if self.group_column is not None:
            validate_column_identifier(self.group_column, field_name="SplitContract.group_column")
            if self.group_column == self.split_column:
                raise ELTContractError("`group_column` em SplitContract não pode ser igual a `split_column`.")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o contrato de partição em dicionário determinístico."""
        return {
            "split_column": self.split_column,
            "train_label": self.train_label,
            "time_column": self.time_column,
            "group_column": self.group_column,
        }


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
    split_contract: SplitContract | None = None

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

        if self.split_contract is not None and not isinstance(self.split_contract, SplitContract):
            raise ELTContractError(
                f"`split_contract` deve ser SplitContract ou None; recebido: {self.split_contract!r}"
            )

    @property
    def normalized_columns(self) -> tuple[str, ...]:
        """Nomes determinísticos das colunas normalizadas emitidas."""
        return tuple(f"{self.normalized_prefix}{col}" for col in self.feature_columns)


def _validate_manifest_stats(stats: Any) -> None:
    """Valida fail-closed `ParquetFeatureManifest.stats` contra NaN/±Inf e colisão pós-NFC."""
    if not isinstance(stats, Mapping):
        raise ELTContractError(
            f"`stats` em ParquetFeatureManifest deve ser um mapeamento; recebido: {type(stats).__name__}"
        )
    seen_cols: set[str] = set()
    for col_name, col_stats in stats.items():
        if not isinstance(col_name, str):
            raise ELTContractError(
                f"Chave de coluna em `ParquetFeatureManifest.stats` deve ser string; recebido: {col_name!r}"
            )
        norm_col = _jcs_normalize_utf8_nfc(col_name)
        if norm_col in seen_cols:
            raise ELTContractError(
                f"Colisão de chaves após normalização NFC em `ParquetFeatureManifest.stats`: {norm_col!r}"
            )
        seen_cols.add(norm_col)

        if not isinstance(col_stats, Mapping):
            raise ELTContractError(
                f"Estatísticas da coluna {col_name!r} em `ParquetFeatureManifest.stats` devem ser mapeamento."
            )
        seen_metrics: set[str] = set()
        for metric_name, metric_val in col_stats.items():
            if not isinstance(metric_name, str):
                raise ELTContractError(
                    f"Nome de métrica em `ParquetFeatureManifest.stats[{col_name!r}]` deve ser string; "
                    f"recebido: {metric_name!r}"
                )
            norm_metric = _jcs_normalize_utf8_nfc(metric_name)
            if norm_metric in seen_metrics:
                raise ELTContractError(
                    f"Colisão de chaves após normalização NFC em "
                    f"`ParquetFeatureManifest.stats[{col_name!r}]`: {norm_metric!r}"
                )
            seen_metrics.add(norm_metric)
            if (
                isinstance(metric_val, bool)
                or not isinstance(metric_val, (int, float))
                or not math.isfinite(float(metric_val))
            ):
                raise ELTContractError(
                    f"Valor não finito ou inválido em `ParquetFeatureManifest.stats[{col_name!r}][{metric_name!r}]`: "
                    f"{metric_val!r} (NaN/±Inf proibidos)."
                )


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
    split_contract: SplitContract | None = None
    fit_row_count: int | None = None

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
        if self.split_contract is not None and not isinstance(self.split_contract, SplitContract):
            raise ELTContractError(
                f"`split_contract` deve ser SplitContract ou None; recebido: {self.split_contract!r}"
            )
        if self.fit_row_count is not None:
            if (
                isinstance(self.fit_row_count, bool)
                or not isinstance(self.fit_row_count, int)
                or self.fit_row_count <= 0
                or self.fit_row_count > self.row_count
            ):
                raise ELTContractError(
                    "`fit_row_count` deve ser um inteiro entre 1 e `row_count`; "
                    f"recebido: {self.fit_row_count!r} (row_count={self.row_count})."
                )
        _validate_manifest_stats(self.stats)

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
            "split_contract": self.split_contract.to_dict() if self.split_contract is not None else None,
            "fit_row_count": self.fit_row_count,
        }

    def to_json(self) -> str:
        """Serializa o manifesto em JSON canônico `UTF-8 -> NFC -> JCS` (RFC 8785)."""
        return canonical_jcs_bytes(self.to_dict()).decode("utf-8")

    def manifest_sha256(self) -> str:
        """Calcula o digest SHA-256 canônico (`UTF-8 -> NFC -> JCS`) deste manifesto Parquet."""
        return hashlib.sha256(canonical_jcs_bytes(self.to_dict())).hexdigest()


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


def _validate_split_vector(
    values: np.ndarray | Sequence[Any], expected_len: int, *, field_name: str
) -> np.ndarray:
    """Valida vetor auxiliar de partição (grupos/timestamps) em modo fail-closed."""
    arr = np.asarray(values)
    if arr.ndim != 1 or len(arr) != expected_len:
        raise ELTContractError(
            f"{REASON_REJECTED_LEAKAGE}: `{field_name}` deve ser 1D com tamanho {expected_len}; "
            f"recebido shape={arr.shape}."
        )
    if arr.dtype == object and any(item is None for item in arr.tolist()):
        raise ELTContractError(f"{REASON_REJECTED_LEAKAGE}: `{field_name}` contém valor(es) None.")
    if np.issubdtype(arr.dtype, np.floating) and not np.all(np.isfinite(arr)):
        raise ELTContractError(f"{REASON_REJECTED_LEAKAGE}: `{field_name}` contém valor(es) NaN/Inf.")
    return arr


def _resolve_test_count(total_count: int, test_size: float | int, *, context: str) -> int:
    """Resolve e valida `n_test` em modo fail-closed sem dependências externas."""
    if isinstance(test_size, bool):
        raise ELTContractError(f"`test_size` inválido para {context}: {test_size!r}.")
    if isinstance(test_size, float):
        if not math.isfinite(test_size) or not (0.0 < test_size < 1.0):
            raise ELTContractError(f"`test_size` inválido para {context}: {test_size!r}.")
        n_test = max(1, int(round(total_count * test_size)))
    elif isinstance(test_size, int):
        n_test = test_size
    else:
        raise ELTContractError(f"`test_size` inválido para {context}: {test_size!r}.")
    if n_test <= 0 or n_test >= total_count:
        raise ELTContractError(
            f"`test_size` produziu partição degenerada em {context} (total={total_count}, n_test={n_test})."
        )
    return n_test


def split_train_test_indices(
    X: np.ndarray,
    y: np.ndarray,
    *,
    test_size: float | int = 0.25,
    seed: int = 0,
    groups: np.ndarray | Sequence[Any] | None = None,
    timestamps: np.ndarray | Sequence[Any] | None = None,
) -> tuple[np.ndarray, np.ndarray, str]:
    """Seleciona índices treino/teste em NumPy puro com suporte a split por grupo e/ou temporal fail-closed.

    Estratégias suportadas:
      - `stratified_random`: quando `groups` e `timestamps` são `None`.
      - `temporal`: corte determinístico ordenado por `timestamps` (`mergesort`).
      - `temporal_group`: corte temporal determinístico com verificação fail-closed de
        disjuntividade de `groups` entre treino e teste.
      - `group`: partição disjunta por `groups` usando `np.random.default_rng(seed)`.
    """
    X_arr = np.asarray(X)
    y_arr = np.asarray(y)
    if X_arr.ndim == 0 or y_arr.ndim != 1:
        raise ELTContractError(
            f"`X` (ndim={X_arr.ndim}) deve ser >=1D e `y` (ndim={y_arr.ndim}) deve ser 1D."
        )
    n_samples = len(y_arr)
    if len(X_arr) != n_samples or n_samples < 2:
        raise ELTContractError(f"`X` ({len(X_arr)}) e `y` ({n_samples}) devem ter o mesmo tamanho (>= 2).")

    rng = np.random.default_rng(seed)

    if groups is None and timestamps is None:
        n_test = _resolve_test_count(n_samples, test_size, context="split estratificado")
        n_train = n_samples - n_test
        classes, counts = np.unique(y_arr, return_counts=True)
        if len(classes) == 1:
            perm = rng.permutation(n_samples)
            return perm[:n_train].astype(int), perm[n_train:].astype(int), "stratified_random"
        if np.any(counts < 2):
            raise ELTContractError(
                "Split estratificado exige ao menos 2 amostras por classe para preservar treino e teste."
            )
        if n_test < len(classes) or n_train < len(classes):
            raise ELTContractError(
                f"Partição estratificada degenerada: n_classes={len(classes)}, "
                f"n_train={n_train}, n_test={n_test}."
            )

        exact = counts * (n_test / n_samples)
        alloc = np.clip(np.floor(exact).astype(int), 1, counts - 1)
        rem = n_test - int(alloc.sum())
        while rem > 0:
            order = np.argsort(-(exact - alloc), kind="mergesort")
            progressed = False
            for idx in order:
                if rem == 0:
                    break
                if alloc[idx] < counts[idx] - 1:
                    alloc[idx] += 1
                    rem -= 1
                    progressed = True
            if not progressed:
                break
        while rem < 0:
            order = np.argsort(exact - alloc, kind="mergesort")
            progressed = False
            for idx in order:
                if rem == 0:
                    break
                if alloc[idx] > 1:
                    alloc[idx] -= 1
                    rem += 1
                    progressed = True
            if not progressed:
                break

        train_parts: list[np.ndarray] = []
        test_parts: list[np.ndarray] = []
        for cls, c_test in zip(classes, alloc):
            cls_idx = rng.permutation(np.flatnonzero(y_arr == cls))
            test_parts.append(cls_idx[: int(c_test)])
            train_parts.append(cls_idx[int(c_test) :])

        train_idx = rng.permutation(np.concatenate(train_parts)).astype(int)
        test_idx = rng.permutation(np.concatenate(test_parts)).astype(int)
        return train_idx, test_idx, "stratified_random"

    grp = _validate_split_vector(groups, n_samples, field_name="groups") if groups is not None else None
    ts = (
        _validate_split_vector(timestamps, n_samples, field_name="timestamps")
        if timestamps is not None
        else None
    )

    if ts is not None:
        n_test = _resolve_test_count(n_samples, test_size, context="corte temporal")
        order = np.argsort(ts, kind="mergesort")
        n_train = n_samples - n_test
        train_idx = np.asarray(order[:n_train], dtype=int)
        test_idx = np.asarray(order[n_train:], dtype=int)

        if ts[train_idx].max() > ts[test_idx].min():
            raise ELTContractError(
                f"{REASON_REJECTED_LEAKAGE}: violação temporal detectada no corte determinístico."
            )

        if grp is not None:
            overlap = set(grp[train_idx].tolist()) & set(grp[test_idx].tolist())
            if overlap:
                raise ELTContractError(
                    f"{REASON_REJECTED_LEAKAGE}: sobreposição de grupo entre treino e teste no corte "
                    f"temporal: {sorted(overlap, key=str)!r}."
                )
            return train_idx, test_idx, "temporal_group"
        return train_idx, test_idx, "temporal"

    assert grp is not None
    unique_groups = np.unique(grp)
    if len(unique_groups) < 2:
        raise ELTContractError(
            f"{REASON_REJECTED_LEAKAGE}: `groups` precisa de ao menos 2 grupos distintos para split disjunto."
        )
    n_test_groups = _resolve_test_count(len(unique_groups), test_size, context="split por grupo")
    shuffled_groups = unique_groups[rng.permutation(len(unique_groups))]
    test_group_set = set(shuffled_groups[:n_test_groups].tolist())
    is_test = np.array([item in test_group_set for item in grp.tolist()], dtype=bool)
    train_idx = np.flatnonzero(~is_test).astype(int)
    test_idx = np.flatnonzero(is_test).astype(int)

    overlap = set(grp[train_idx].tolist()) & set(grp[test_idx].tolist())
    if overlap:
        raise ELTContractError(
            f"{REASON_REJECTED_LEAKAGE}: sobreposição de grupo detectada entre treino e teste: "
            f"{sorted(overlap, key=str)!r}."
        )
    return train_idx, test_idx, "group"


__all__ = [
    "ColumnContract",
    "ColumnDType",
    "ELT_MANIFEST_SCHEMA_VERSION",
    "ELTContractError",
    "FeatureDatasetManifest",
    "NormalizationMethod",
    "ParquetFeatureManifest",
    "QualityInvariant",
    "REASON_REJECTED_LEAKAGE",
    "SplitContract",
    "TabularFeatureExtractor",
    "TabularFeatureSpec",
    "canonical_jcs_bytes",
    "compute_canonical_features_sha256",
    "compute_file_sha256",
    "split_train_test_indices",
    "validate_column_identifier",
    "validate_sha256_hex",
]
