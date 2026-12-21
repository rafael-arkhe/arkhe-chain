"""Backend ELT tabular baseado em DuckDB (com interoperabilidade opcional Polars).

Ingere arquivos Parquet em larga escala, valida integridade numérica em modo
fail-closed, normaliza features tabulares (`zscore` ou `minmax`) diretamente em
SQL DuckDB, emite Parquet normalizado e produz `ParquetFeatureManifest` com
digests SHA-256 verificáveis.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import duckdb

from .elt_contract import (
    ELT_MANIFEST_SCHEMA_VERSION,
    ELTContractError,
    ParquetFeatureManifest,
    TabularFeatureExtractor,
    TabularFeatureSpec,
    compute_canonical_features_sha256,
    compute_file_sha256,
    validate_column_identifier,
)


def _quote_ident(name: str) -> str:
    """Escapa identificador validado para SQL DuckDB."""
    validated = validate_column_identifier(name)
    return f'"{validated}"'


def _escape_sql_path(path: Path) -> str:
    """Escapa caminho de arquivo para literal string em SQL DuckDB."""
    return str(path.resolve()).replace("'", "''")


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
    ) -> ParquetFeatureManifest:
        """Ingere Parquet, normaliza features via DuckDB e emite manifesto SHA-256."""
        src = Path(input_parquet)
        dst = Path(output_parquet)

        if not src.is_file():
            raise ELTContractError(f"Arquivo Parquet de entrada não encontrado: {src}")

        input_sha256 = compute_file_sha256(src)
        dst.parent.mkdir(parents=True, exist_ok=True)

        src_sql = _escape_sql_path(src)
        dst_sql = _escape_sql_path(dst)

        conn = self._connect()
        try:
            schema_rows = conn.execute(f"DESCRIBE SELECT * FROM read_parquet('{src_sql}')").fetchall()
            available_columns = [row[0] for row in schema_rows]
            available_set = set(available_columns)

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

            stats: dict[str, dict[str, float]] = {}
            norm_exprs: list[str] = []

            if spec.normalization == "zscore":
                agg_parts = []
                for col in spec.feature_columns:
                    qcol = _quote_ident(col)
                    agg_parts.append(f"AVG(CAST({qcol} AS DOUBLE))")
                    agg_parts.append(f"STDDEV_POP(CAST({qcol} AS DOUBLE))")
                agg_row = conn.execute(
                    f"SELECT {', '.join(agg_parts)} FROM read_parquet('{src_sql}')"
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
                    f"SELECT {', '.join(agg_parts)} FROM read_parquet('{src_sql}')"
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
            )
        finally:
            conn.close()

    def verify_manifest(self, manifest: ParquetFeatureManifest) -> bool:
        """Verifica em modo fail-closed o arquivo Parquet emitido e o digest das features."""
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

    def to_polars_dataframe(self, parquet_path: str | Path) -> Any:
        """Carrega Parquet emitido como `polars.DataFrame` quando `polars` está instalado."""
        try:
            import polars as pl
        except ImportError as exc:  # pragma: no cover
            raise ImportError("Polars opcional não está instalado para materialização de DataFrame.") from exc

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
