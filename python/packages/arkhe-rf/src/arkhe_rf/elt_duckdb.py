"""Backend ELT tabular baseado em DuckDB com contrato de schema e interoperabilidade Arrow/Polars.

Ingere arquivos Parquet em larga escala, valida schema (`ColumnContract`),
invariantes de qualidade (`QualityInvariant`) e integridade numérica em modo
fail-closed antes da materialização, normaliza features tabulares (`zscore` ou
`minmax`) diretamente em SQL DuckDB, propaga linhagem encadeada
(`parent_manifest_sha256`, `upstream_stage`) e expõe materialização zero-copy
para Apache Arrow (`rel.arrow()`) e Polars.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import duckdb

from .elt_contract import (
    ELT_MANIFEST_SCHEMA_VERSION,
    REASON_REJECTED_LEAKAGE,
    ColumnContract,
    ColumnDType,
    ELTContractError,
    FeatureDatasetManifest,
    ParquetFeatureManifest,
    SplitContract,
    TabularFeatureExtractor,
    TabularFeatureSpec,
    compute_canonical_features_sha256,
    compute_file_sha256,
    validate_column_identifier,
)

_INT_DUCKDB_TYPES: frozenset[str] = frozenset(
    {
        "TINYINT",
        "SMALLINT",
        "INTEGER",
        "BIGINT",
        "HUGEINT",
        "UTINYINT",
        "USMALLINT",
        "UINTEGER",
        "UBIGINT",
        "UHUGEINT",
        "INT1",
        "INT2",
        "INT4",
        "INT8",
        "INT16",
        "INT32",
        "INT64",
        "INT128",
        "UINT8",
        "UINT16",
        "UINT32",
        "UINT64",
        "UINT128",
    }
)
_FLOAT_DUCKDB_TYPES: frozenset[str] = frozenset({"FLOAT", "DOUBLE", "REAL", "FLOAT4", "FLOAT8"})
_STRING_DUCKDB_TYPES: frozenset[str] = frozenset({"VARCHAR", "TEXT", "STRING", "CHAR", "BPCHAR"})
_BOOL_DUCKDB_TYPES: frozenset[str] = frozenset({"BOOLEAN", "BOOL"})


def _duckdb_type_matches(actual_type: str, expected: ColumnDType) -> bool:
    """Verifica se um tipo SQL DuckDB satisfaz o dtype lógico do `ColumnContract`."""
    normalized = actual_type.strip().upper()
    if expected == "int":
        return normalized in _INT_DUCKDB_TYPES
    if expected == "float":
        return (
            normalized in _FLOAT_DUCKDB_TYPES or normalized == "DECIMAL" or normalized.startswith("DECIMAL(")
        )
    if expected == "string":
        return normalized in _STRING_DUCKDB_TYPES
    if expected == "bool":
        return normalized in _BOOL_DUCKDB_TYPES
    return False


def _is_duckdb_numeric_type(actual_type: str) -> bool:
    """Retorna True apenas para tipos SQL DuckDB estritamente numéricos (int/float/decimal)."""
    return _duckdb_type_matches(actual_type, "int") or _duckdb_type_matches(actual_type, "float")


def _quote_ident(name: str) -> str:
    """Escapa identificador validado para SQL DuckDB."""
    validated = validate_column_identifier(name)
    return f'"{validated}"'


def _escape_sql_path(path: Path) -> str:
    """Escapa caminho de arquivo para literal string em SQL DuckDB."""
    return str(path.resolve()).replace("'", "''")


def _escape_sql_literal(value: str) -> str:
    """Escapa literal string para uso seguro em consultas SQL DuckDB."""
    return value.replace("'", "''")


def _iter_cursor_rows(
    cursor: duckdb.DuckDBPyConnection,
    *,
    batch_size: int = 4096,
) -> Iterator[tuple[Any, ...]]:
    """Itera sobre resultados DuckDB em lotes para manter uso de memória limitado."""
    while True:
        batch = cursor.fetchmany(batch_size)
        if not batch:
            break
        yield from batch


def _validate_column_contract(
    conn: duckdb.DuckDBPyConnection,
    src_sql: str,
    available_types: dict[str, str],
    contract: ColumnContract,
) -> None:
    """Valida um `ColumnContract` contra o Parquet de entrada em modo fail-closed."""
    if contract.name not in available_types:
        raise ELTContractError(
            f"Schema drift detectado: coluna contratada {contract.name!r} ausente no Parquet de entrada."
        )

    actual_type = available_types[contract.name]
    if not _duckdb_type_matches(actual_type, contract.dtype):
        raise ELTContractError(
            f"Schema drift de tipo na coluna {contract.name!r}: esperado {contract.dtype!r}, "
            f"encontrado tipo DuckDB {actual_type!r}."
        )

    qcol = _quote_ident(contract.name)
    if not contract.nullable:
        null_row = conn.execute(
            f"SELECT COUNT(*) FILTER (WHERE {qcol} IS NULL) FROM read_parquet('{src_sql}')"
        ).fetchone()
        null_count = int(null_row[0]) if null_row is not None else 0
        if null_count > 0:
            raise ELTContractError(
                f"Violação de nulidade na coluna {contract.name!r}: "
                f"{null_count} valor(es) NULL encontrado(s) com nullable=False."
            )

    if contract.dtype == "float":
        nonfinite_row = conn.execute(
            f"SELECT COUNT(*) FILTER (WHERE {qcol} IS NOT NULL "
            f"AND (isnan(CAST({qcol} AS DOUBLE)) OR isinf(CAST({qcol} AS DOUBLE)))) "
            f"FROM read_parquet('{src_sql}')"
        ).fetchone()
        nonfinite_count = int(nonfinite_row[0]) if nonfinite_row is not None else 0
        if nonfinite_count > 0:
            raise ELTContractError(f"Coluna {contract.name!r} contém {nonfinite_count} valor(es) NaN/Inf.")

    if contract.min_value is not None:
        below_row = conn.execute(
            f"SELECT COUNT(*) FILTER (WHERE {qcol} IS NOT NULL "
            f"AND CAST({qcol} AS DOUBLE) < ({float(contract.min_value)!r}::DOUBLE)) "
            f"FROM read_parquet('{src_sql}')"
        ).fetchone()
        below_count = int(below_row[0]) if below_row is not None else 0
        if below_count > 0:
            raise ELTContractError(
                f"Violação de faixa na coluna {contract.name!r}: {below_count} valor(es) "
                f"abaixo de min_value={contract.min_value}."
            )

    if contract.max_value is not None:
        above_row = conn.execute(
            f"SELECT COUNT(*) FILTER (WHERE {qcol} IS NOT NULL "
            f"AND CAST({qcol} AS DOUBLE) > ({float(contract.max_value)!r}::DOUBLE)) "
            f"FROM read_parquet('{src_sql}')"
        ).fetchone()
        above_count = int(above_row[0]) if above_row is not None else 0
        if above_count > 0:
            raise ELTContractError(
                f"Violação de faixa na coluna {contract.name!r}: {above_count} valor(es) "
                f"acima de max_value={contract.max_value}."
            )


def _validate_quality_invariant(
    conn: duckdb.DuckDBPyConnection,
    src_sql: str,
    available_types: dict[str, str],
    row_count: int,
    spec: TabularFeatureSpec,
) -> None:
    """Valida `QualityInvariant` (chave primária, unicidade, schema drift e contagem mínima)."""
    invariant = spec.quality_invariant
    if invariant is None:
        return

    if row_count < invariant.min_row_count:
        raise ELTContractError(
            f"Contagem de linhas ({row_count}) inferior ao mínimo contratado "
            f"min_row_count={invariant.min_row_count}."
        )

    if not invariant.allow_extra_columns:
        split_cols: set[str] = set()
        if spec.split_contract is not None:
            split_cols.add(spec.split_contract.split_column)
            if spec.split_contract.time_column is not None:
                split_cols.add(spec.split_contract.time_column)
            if spec.split_contract.group_column is not None:
                split_cols.add(spec.split_contract.group_column)
        allowed_columns = (
            {contract.name for contract in spec.column_contracts}
            | set(spec.feature_columns)
            | set(spec.order_by)
            | set(invariant.primary_key)
            | set(invariant.unique_columns)
            | split_cols
        )
        extra_columns = sorted(set(available_types) - allowed_columns)
        if extra_columns:
            raise ELTContractError(
                f"Schema drift detectado: colunas extras não permitidas no Parquet: {extra_columns}"
            )

    if invariant.primary_key:
        missing_pk = [col for col in invariant.primary_key if col not in available_types]
        if missing_pk:
            raise ELTContractError(f"Colunas de primary_key ausentes no Parquet de entrada: {missing_pk}")

        null_pred = " OR ".join(f"{_quote_ident(col)} IS NULL" for col in invariant.primary_key)
        pk_null_row = conn.execute(
            f"SELECT COUNT(*) FILTER (WHERE {null_pred}) FROM read_parquet('{src_sql}')"
        ).fetchone()
        pk_nulls = int(pk_null_row[0]) if pk_null_row is not None else 0
        if pk_nulls > 0:
            raise ELTContractError(
                f"Violação de primary_key {invariant.primary_key}: {pk_nulls} linha(s) com valor NULL."
            )

        pk_cols_sql = ", ".join(_quote_ident(col) for col in invariant.primary_key)
        dup_pk_row = conn.execute(
            f"SELECT COUNT(*) FROM ("
            f"SELECT {pk_cols_sql} FROM read_parquet('{src_sql}') "
            f"GROUP BY {pk_cols_sql} HAVING COUNT(*) > 1)"
        ).fetchone()
        dup_pk_count = int(dup_pk_row[0]) if dup_pk_row is not None else 0
        if dup_pk_count > 0:
            raise ELTContractError(
                f"Violação de unicidade em primary_key {invariant.primary_key}: "
                f"{dup_pk_count} chave(s) duplicada(s)."
            )

    for unique_col in invariant.unique_columns:
        if unique_col not in available_types:
            raise ELTContractError(f"Coluna de unique_columns ausente no Parquet de entrada: {unique_col!r}")
        qcol = _quote_ident(unique_col)
        dup_row = conn.execute(
            f"SELECT COUNT(*) FROM ("
            f"SELECT {qcol} FROM read_parquet('{src_sql}') "
            f"WHERE {qcol} IS NOT NULL GROUP BY {qcol} HAVING COUNT(*) > 1)"
        ).fetchone()
        dup_count = int(dup_row[0]) if dup_row is not None else 0
        if dup_count > 0:
            raise ELTContractError(
                f"Violação de unicidade na coluna {unique_col!r}: {dup_count} valor(es) duplicado(s)."
            )


def _validate_split_contract(
    conn: duckdb.DuckDBPyConnection,
    src_sql: str,
    available_types: dict[str, str],
    split_contract: SplitContract,
) -> int:
    """Valida contrato de partição em DuckDB (fail-closed) e retorna a contagem de linhas de treino."""
    split_col = split_contract.split_column
    if split_col not in available_types:
        raise ELTContractError(f"Coluna de partição {split_col!r} ausente no Parquet de entrada.")
    if not _duckdb_type_matches(available_types[split_col], "string"):
        raise ELTContractError(
            f"Schema drift de tipo na coluna de partição {split_col!r}: "
            f"esperado string, encontrado {available_types[split_col]!r}."
        )

    qsplit = _quote_ident(split_col)
    train_sql = _escape_sql_literal(split_contract.train_label)

    counts_row = conn.execute(
        f"SELECT "
        f"COUNT(*) FILTER (WHERE {qsplit} IS NULL), "
        f"COUNT(*) FILTER (WHERE {qsplit} = '{train_sql}'), "
        f"COUNT(*) FILTER (WHERE {qsplit} IS NOT NULL AND {qsplit} <> '{train_sql}') "
        f"FROM read_parquet('{src_sql}')"
    ).fetchone()
    assert counts_row is not None
    null_splits = int(counts_row[0])
    fit_row_count = int(counts_row[1])
    eval_row_count = int(counts_row[2])

    if null_splits > 0:
        raise ELTContractError(
            f"{REASON_REJECTED_LEAKAGE}: coluna de partição {split_col!r} contém "
            f"{null_splits} valor(es) NULL."
        )
    if fit_row_count <= 0:
        raise ELTContractError(
            f"{REASON_REJECTED_LEAKAGE}: nenhuma linha encontrada com "
            f"{split_col}={split_contract.train_label!r} para ajuste de estatísticas."
        )

    if split_contract.group_column is not None:
        group_col = split_contract.group_column
        if group_col not in available_types:
            raise ELTContractError(f"Coluna de grupo {group_col!r} ausente no Parquet de entrada.")
        qgroup = _quote_ident(group_col)
        null_group_row = conn.execute(
            f"SELECT COUNT(*) FILTER (WHERE {qgroup} IS NULL) FROM read_parquet('{src_sql}')"
        ).fetchone()
        null_groups = int(null_group_row[0]) if null_group_row is not None else 0
        if null_groups > 0:
            raise ELTContractError(
                f"{REASON_REJECTED_LEAKAGE}: coluna de grupo {group_col!r} contém "
                f"{null_groups} valor(es) NULL."
            )
        if eval_row_count > 0:
            overlap_row = conn.execute(
                f"SELECT COUNT(*) FROM ("
                f"SELECT DISTINCT {qgroup} FROM read_parquet('{src_sql}') "
                f"WHERE {qsplit} = '{train_sql}' "
                f"INTERSECT "
                f"SELECT DISTINCT {qgroup} FROM read_parquet('{src_sql}') "
                f"WHERE {qsplit} <> '{train_sql}'"
                f")"
            ).fetchone()
            overlap_count = int(overlap_row[0]) if overlap_row is not None else 0
            if overlap_count > 0:
                raise ELTContractError(
                    f"{REASON_REJECTED_LEAKAGE}: sobreposição de grupo detectada na coluna "
                    f"{group_col!r} ({overlap_count} chave(s) compartilhada(s) entre "
                    f"{split_contract.train_label!r} e avaliação)."
                )

    if split_contract.time_column is not None:
        time_col = split_contract.time_column
        if time_col not in available_types:
            raise ELTContractError(f"Coluna temporal {time_col!r} ausente no Parquet de entrada.")
        qtime = _quote_ident(time_col)
        null_time_row = conn.execute(
            f"SELECT COUNT(*) FILTER (WHERE {qtime} IS NULL) FROM read_parquet('{src_sql}')"
        ).fetchone()
        null_times = int(null_time_row[0]) if null_time_row is not None else 0
        if null_times > 0:
            raise ELTContractError(
                f"{REASON_REJECTED_LEAKAGE}: coluna temporal {time_col!r} contém {null_times} valor(es) NULL."
            )
        if _duckdb_type_matches(available_types[time_col], "float"):
            nonfinite_time_row = conn.execute(
                f"SELECT COUNT(*) FILTER ("
                f"WHERE isnan(CAST({qtime} AS DOUBLE)) OR isinf(CAST({qtime} AS DOUBLE))) "
                f"FROM read_parquet('{src_sql}')"
            ).fetchone()
            nonfinite_times = int(nonfinite_time_row[0]) if nonfinite_time_row is not None else 0
            if nonfinite_times > 0:
                raise ELTContractError(
                    f"{REASON_REJECTED_LEAKAGE}: coluna temporal {time_col!r} contém "
                    f"{nonfinite_times} valor(es) NaN/Inf."
                )
        if eval_row_count > 0:
            temporal_row = conn.execute(
                f"SELECT "
                f"MAX({qtime}) FILTER (WHERE {qsplit} = '{train_sql}'), "
                f"MIN({qtime}) FILTER (WHERE {qsplit} <> '{train_sql}'), "
                f"(MAX({qtime}) FILTER (WHERE {qsplit} = '{train_sql}') "
                f"> MIN({qtime}) FILTER (WHERE {qsplit} <> '{train_sql}')) "
                f"FROM read_parquet('{src_sql}')"
            ).fetchone()
            assert temporal_row is not None
            max_train_time, min_eval_time, temporal_violation = temporal_row
            if bool(temporal_violation):
                raise ELTContractError(
                    f"{REASON_REJECTED_LEAKAGE}: violação temporal detectada na coluna "
                    f"{time_col!r}: MAX({split_contract.train_label!r})={max_train_time!r} > "
                    f"MIN(avaliação)={min_eval_time!r}."
                )

    return fit_row_count


def _resolve_lineage(
    spec: TabularFeatureSpec,
    upstream_manifest: FeatureDatasetManifest | None,
) -> tuple[str | None, str | None]:
    """Resolve e valida linhagem encadeada `upstream -> downstream` em modo fail-closed."""
    if upstream_manifest is None:
        return spec.parent_manifest_sha256, spec.upstream_stage

    upstream_sha = upstream_manifest.manifest_sha256()
    if spec.parent_manifest_sha256 is not None and spec.parent_manifest_sha256 != upstream_sha:
        raise ELTContractError(
            "Divergência de linhagem upstream: `spec.parent_manifest_sha256` não corresponde "
            "ao `upstream_manifest.manifest_sha256()`."
        )

    stage = spec.upstream_stage
    if stage is None:
        stage = upstream_manifest.stage_names[-1] if upstream_manifest.stage_names else "etl_pipeline"
    return upstream_sha, stage


class DuckDBTabularFeatureExtractor:
    """Extrator ELT tabular implementado sobre DuckDB para Parquet -> features normalizadas."""

    def __init__(self, *, threads: int | None = None, batch_size: int = 4096) -> None:
        if threads is not None and threads <= 0:
            raise ELTContractError("`threads` deve ser um inteiro positivo quando informado.")
        if batch_size <= 0:
            raise ELTContractError("`batch_size` deve ser um inteiro positivo.")
        self._threads = threads
        self._batch_size = batch_size

    @property
    def backend_name(self) -> str:
        """Identificador canônico deste backend ELT."""
        return "duckdb"

    def _connect(self) -> duckdb.DuckDBPyConnection:
        conn = duckdb.connect(database=":memory:")
        if self._threads is not None:
            conn.execute(f"PRAGMA threads={int(self._threads)}")
        return conn

    def extract_parquet(
        self,
        input_parquet: str | Path,
        output_parquet: str | Path,
        spec: TabularFeatureSpec,
        *,
        upstream_manifest: FeatureDatasetManifest | None = None,
    ) -> ParquetFeatureManifest:
        """Ingere Parquet, valida contrato/invariantes, normaliza features e emite manifesto SHA-256."""
        src = Path(input_parquet)
        dst = Path(output_parquet)

        if not src.is_file():
            raise ELTContractError(f"Arquivo Parquet de entrada não encontrado: {src}")

        parent_manifest_sha256, upstream_stage = _resolve_lineage(spec, upstream_manifest)
        input_sha256 = compute_file_sha256(src)
        dst.parent.mkdir(parents=True, exist_ok=True)

        src_sql = _escape_sql_path(src)
        dst_sql = _escape_sql_path(dst)

        conn = self._connect()
        try:
            schema_rows = conn.execute(f"DESCRIBE SELECT * FROM read_parquet('{src_sql}')").fetchall()
            available_types: dict[str, str] = {str(row[0]): str(row[1]).upper() for row in schema_rows}
            available_set = set(available_types)

            missing_features = [c for c in spec.feature_columns if c not in available_set]
            if missing_features:
                raise ELTContractError(
                    f"Colunas de features ausentes no Parquet de entrada: {missing_features}"
                )

            missing_order = [c for c in spec.order_by if c not in available_set]
            if missing_order:
                raise ELTContractError(
                    f"Colunas de ordenação ausentes no Parquet de entrada: {missing_order}"
                )

            collisions = [c for c in spec.normalized_columns if c in available_set]
            if collisions:
                raise ELTContractError(
                    f"Colunas normalizadas colidem com colunas já existentes na entrada: {collisions}"
                )

            count_row = conn.execute(f"SELECT COUNT(*) FROM read_parquet('{src_sql}')").fetchone()
            row_count = int(count_row[0]) if count_row is not None else 0
            if row_count <= 0:
                raise ELTContractError("Parquet de entrada não contém linhas para extração ELT.")

            # Validação de contratos explícitos de colunas (schema drift, nulidade, faixas).
            for contract in spec.column_contracts:
                _validate_column_contract(conn, src_sql, available_types, contract)

            # Rejeita schema drift de tipo em colunas de features antes de qualquer CAST para DOUBLE.
            for col in spec.feature_columns:
                actual_type = available_types[col]
                if not _is_duckdb_numeric_type(actual_type):
                    raise ELTContractError(
                        f"Schema drift de tipo na coluna de feature {col!r}: "
                        f"esperado tipo numérico, encontrado {actual_type!r}."
                    )

            # Validação de invariantes de qualidade (PK, unicidade, colunas extras, min_row_count).
            _validate_quality_invariant(conn, src_sql, available_types, row_count, spec)

            # Validação fail-closed contra NULL, NaN e Inf nas colunas de features.
            bad_checks = [
                (
                    f"COUNT(*) FILTER (WHERE {_quote_ident(col)} IS NULL "
                    f"OR isnan(CAST({_quote_ident(col)} AS DOUBLE)) "
                    f"OR isinf(CAST({_quote_ident(col)} AS DOUBLE)))"
                )
                for col in spec.feature_columns
            ]
            bad_counts = conn.execute(
                f"SELECT {', '.join(bad_checks)} FROM read_parquet('{src_sql}')"
            ).fetchone()
            assert bad_counts is not None
            for col, bad_n in zip(spec.feature_columns, bad_counts, strict=True):
                if int(bad_n) > 0:
                    raise ELTContractError(
                        f"Coluna {col!r} contém {int(bad_n)} valor(es) NULL/NaN/Inf; "
                        "extração ELT abortada em modo fail-closed."
                    )

            fit_where_clause = ""
            fit_row_count = row_count
            if spec.split_contract is not None:
                fit_row_count = _validate_split_contract(conn, src_sql, available_types, spec.split_contract)
                qsplit = _quote_ident(spec.split_contract.split_column)
                train_sql = _escape_sql_literal(spec.split_contract.train_label)
                fit_where_clause = f" WHERE {qsplit} = '{train_sql}'"

            stats: dict[str, dict[str, float]] = {}
            norm_exprs: list[str] = []

            if spec.normalization == "zscore":
                agg_parts = []
                for col in spec.feature_columns:
                    qcol = _quote_ident(col)
                    agg_parts.append(f"AVG(CAST({qcol} AS DOUBLE))")
                    agg_parts.append(f"STDDEV_POP(CAST({qcol} AS DOUBLE))")
                agg_row = conn.execute(
                    f"SELECT {', '.join(agg_parts)} FROM read_parquet('{src_sql}'){fit_where_clause}"
                ).fetchone()
                assert agg_row is not None

                for idx, (col, norm_col) in enumerate(
                    zip(spec.feature_columns, spec.normalized_columns, strict=True)
                ):
                    mean_val = float(agg_row[2 * idx])
                    std_val = float(agg_row[2 * idx + 1])
                    stats[col] = {"mean": mean_val, "std": std_val}
                    qcol = _quote_ident(col)
                    qnorm = _quote_ident(norm_col)
                    if std_val < spec.epsilon:
                        norm_exprs.append(f"0.0::DOUBLE AS {qnorm}")
                    else:
                        norm_exprs.append(
                            f"((CAST({qcol} AS DOUBLE) - ({mean_val!r}::DOUBLE)) "
                            f"/ ({std_val!r}::DOUBLE)) AS {qnorm}"
                        )
            else:
                agg_parts = []
                for col in spec.feature_columns:
                    qcol = _quote_ident(col)
                    agg_parts.append(f"MIN(CAST({qcol} AS DOUBLE))")
                    agg_parts.append(f"MAX(CAST({qcol} AS DOUBLE))")
                agg_row = conn.execute(
                    f"SELECT {', '.join(agg_parts)} FROM read_parquet('{src_sql}'){fit_where_clause}"
                ).fetchone()
                assert agg_row is not None

                for idx, (col, norm_col) in enumerate(
                    zip(spec.feature_columns, spec.normalized_columns, strict=True)
                ):
                    min_val = float(agg_row[2 * idx])
                    max_val = float(agg_row[2 * idx + 1])
                    span = max_val - min_val
                    stats[col] = {"min": min_val, "max": max_val}
                    qcol = _quote_ident(col)
                    qnorm = _quote_ident(norm_col)
                    if span < spec.epsilon:
                        norm_exprs.append(f"0.0::DOUBLE AS {qnorm}")
                    else:
                        norm_exprs.append(
                            f"((CAST({qcol} AS DOUBLE) - ({min_val!r}::DOUBLE)) "
                            f"/ ({span!r}::DOUBLE)) AS {qnorm}"
                        )

            order_clause = ""
            if spec.order_by:
                order_cols = ", ".join(_quote_ident(c) for c in spec.order_by)
                order_clause = f" ORDER BY {order_cols}"

            select_sql = f"SELECT *, {', '.join(norm_exprs)} FROM read_parquet('{src_sql}'){order_clause}"
            conn.execute(f"COPY ({select_sql}) TO '{dst_sql}' (FORMAT PARQUET, COMPRESSION ZSTD)")

            output_sha256 = compute_file_sha256(dst)

            norm_select = ", ".join(_quote_ident(c) for c in spec.normalized_columns)
            cursor = conn.execute(f"SELECT {norm_select} FROM read_parquet('{dst_sql}')")
            features_sha256, emitted_rows = compute_canonical_features_sha256(
                spec.normalized_columns,
                _iter_cursor_rows(cursor, batch_size=self._batch_size),
            )
            if emitted_rows != row_count:
                raise ELTContractError(
                    f"Divergência de contagem de linhas emitidas: esperado {row_count}, "
                    f"obtido {emitted_rows}."
                )

            return ParquetFeatureManifest(
                schema_version=ELT_MANIFEST_SCHEMA_VERSION,
                backend=self.backend_name,
                input_path=str(src),
                output_path=str(dst),
                input_sha256=input_sha256,
                output_sha256=output_sha256,
                features_sha256=features_sha256,
                row_count=emitted_rows,
                feature_columns=spec.feature_columns,
                normalized_columns=spec.normalized_columns,
                normalization=spec.normalization,
                stats=stats,
                parent_manifest_sha256=parent_manifest_sha256,
                upstream_stage=upstream_stage,
                split_contract=spec.split_contract,
                fit_row_count=fit_row_count,
            )
        finally:
            conn.close()

    def verify_manifest(
        self,
        manifest: ParquetFeatureManifest,
        *,
        expected_parent_manifest_sha256: str | None = None,
    ) -> bool:
        """Verifica em modo fail-closed o arquivo Parquet, o digest das features e a linhagem."""
        if (
            expected_parent_manifest_sha256 is not None
            and manifest.parent_manifest_sha256 != expected_parent_manifest_sha256
        ):
            return False

        dst = Path(manifest.output_path)
        if not dst.is_file():
            return False

        try:
            actual_output_sha256 = compute_file_sha256(dst)
        except ELTContractError:
            return False

        if actual_output_sha256 != manifest.output_sha256:
            return False

        dst_sql = _escape_sql_path(dst)
        conn = self._connect()
        try:
            schema_rows = conn.execute(f"DESCRIBE SELECT * FROM read_parquet('{dst_sql}')").fetchall()
            available_set = {row[0] for row in schema_rows}
            if not set(manifest.normalized_columns).issubset(available_set):
                return False

            norm_select = ", ".join(_quote_ident(c) for c in manifest.normalized_columns)
            cursor = conn.execute(f"SELECT {norm_select} FROM read_parquet('{dst_sql}')")
            actual_features_sha256, actual_rows = compute_canonical_features_sha256(
                manifest.normalized_columns,
                _iter_cursor_rows(cursor, batch_size=self._batch_size),
            )
            return actual_rows == manifest.row_count and actual_features_sha256 == manifest.features_sha256
        except (duckdb.Error, ELTContractError):
            return False
        finally:
            conn.close()

    def to_arrow_table(self, parquet_path: str | Path) -> Any:
        """Materializa Parquet emitido como `pyarrow.Table` zero-copy via DuckDB (`rel.arrow()`)."""
        try:
            import pyarrow  # noqa: F401  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover
            raise ImportError(
                "PyArrow opcional não está instalado para materialização Arrow "
                "(instale o extra 'arkhe-rf[analytics]')."
            ) from exc

        path = Path(parquet_path)
        if not path.is_file():
            raise ELTContractError(f"Arquivo Parquet inexistente: {path}")

        escaped = _escape_sql_path(path)
        conn = self._connect()
        try:
            rel = conn.sql(f"SELECT * FROM read_parquet('{escaped}')")
            arrow_obj: Any = rel.arrow()
            if hasattr(arrow_obj, "read_all"):
                return arrow_obj.read_all()
            return arrow_obj
        finally:
            conn.close()

    def to_polars_dataframe(self, parquet_path: str | Path) -> Any:
        """Carrega Parquet emitido como `polars.DataFrame` quando `polars` está instalado."""
        try:
            import polars as pl  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover
            raise ImportError(
                "Polars opcional não está instalado para materialização de DataFrame "
                "(instale o extra 'arkhe-rf[analytics]')."
            ) from exc

        path = Path(parquet_path)
        if not path.is_file():
            raise ELTContractError(f"Arquivo Parquet inexistente: {path}")
        return pl.read_parquet(path)


def _assert_protocol_conformance() -> None:
    """Garantia estática/em tempo de importação de aderência ao protocolo."""
    assert isinstance(DuckDBTabularFeatureExtractor(), TabularFeatureExtractor)


__all__ = [
    "DuckDBTabularFeatureExtractor",
]
