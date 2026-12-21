"""Testes de consumidor para a camada ELT tabular DuckDB -> Parquet com SHA-256."""

from __future__ import annotations

from pathlib import Path

import duckdb
import pytest

from arkhe_rf.elt_contract import (
    ELT_MANIFEST_SCHEMA_VERSION,
    ELTContractError,
    TabularFeatureExtractor,
    TabularFeatureSpec,
    compute_file_sha256,
)
from arkhe_rf.elt_duckdb import DuckDBTabularFeatureExtractor


def _write_rf_fixture_parquet(path: Path) -> None:
    """Grava fixture tabular RF/ELF em Parquet via DuckDB."""
    conn = duckdb.connect(database=":memory:")
    try:
        escaped = str(path.resolve()).replace("'", "''")
        conn.execute(
            f"""
            COPY (
                SELECT * FROM (VALUES
                    (3, 1992500000.0, 22.0, -90.0, 4.0, 7.83),
                    (1, 1992500000.0, 12.0, -95.0, 2.0, 7.83),
                    (2, 1992500000.0, 17.0, -92.5, 3.0, 7.83),
                    (4, 1992500000.0, 27.0, -87.5, 5.0, 7.83)
                ) AS t(frame_id, center_freq_hz, snr_db, noise_floor_db, num_peaks, constant_col)
            ) TO '{escaped}' (FORMAT PARQUET)
            """
        )
    finally:
        conn.close()


def test_duckdb_elt_emits_verified_parquet_manifest(tmp_path: Path) -> None:
    """Valida ingestão Parquet -> normalização DuckDB -> manifesto SHA-256 verificável."""
    input_parquet = tmp_path / "rf_frames.parquet"
    output_parquet = tmp_path / "rf_features_norm.parquet"
    _write_rf_fixture_parquet(input_parquet)

    extractor = DuckDBTabularFeatureExtractor(threads=1)
    assert isinstance(extractor, TabularFeatureExtractor)
    assert extractor.backend_name == "duckdb"

    spec = TabularFeatureSpec(
        feature_columns=("snr_db", "noise_floor_db", "num_peaks", "constant_col"),
        order_by=("frame_id",),
        normalization="zscore",
    )

    manifest = extractor.extract_parquet(input_parquet, output_parquet, spec)

    assert manifest.schema_version == ELT_MANIFEST_SCHEMA_VERSION
    assert manifest.backend == "duckdb"
    assert manifest.row_count == 4
    assert manifest.input_sha256 == compute_file_sha256(input_parquet)
    assert manifest.output_sha256 == compute_file_sha256(output_parquet)
    assert len(manifest.features_sha256) == 64
    assert manifest.normalized_columns == (
        "norm_snr_db",
        "norm_noise_floor_db",
        "norm_num_peaks",
        "norm_constant_col",
    )
    assert extractor.verify_manifest(manifest) is True

    # Verifica normalização determinística e ordem por frame_id.
    conn = duckdb.connect(database=":memory:")
    try:
        escaped = str(output_parquet.resolve()).replace("'", "''")
        rows = conn.execute(
            f"""
            SELECT frame_id, norm_snr_db, norm_constant_col
            FROM read_parquet('{escaped}')
            """
        ).fetchall()
    finally:
        conn.close()

    assert [row[0] for row in rows] == [1, 2, 3, 4]
    norm_snr = [float(row[1]) for row in rows]
    assert sum(norm_snr) == pytest.approx(0.0, abs=1e-12)
    # Coluna constante deve normalizar de forma estável para 0.0 (sem NaN/Inf).
    assert all(float(row[2]) == 0.0 for row in rows)

    # Reexecução em outro destino deve preservar exatamente `features_sha256`.
    output_parquet_2 = tmp_path / "rf_features_norm_repeat.parquet"
    manifest_2 = extractor.extract_parquet(input_parquet, output_parquet_2, spec)
    assert manifest_2.features_sha256 == manifest.features_sha256
    assert extractor.verify_manifest(manifest_2) is True

    # Adulteração no Parquet emitido deve falhar a verificação (fail-closed).
    output_parquet.write_bytes(output_parquet.read_bytes() + b"\x00")
    assert extractor.verify_manifest(manifest) is False


def test_duckdb_elt_minmax_normalization(tmp_path: Path) -> None:
    """Valida normalização minmax no intervalo [0, 1] com manifesto íntegro."""
    input_parquet = tmp_path / "rf_frames.parquet"
    output_parquet = tmp_path / "rf_features_minmax.parquet"
    _write_rf_fixture_parquet(input_parquet)

    extractor = DuckDBTabularFeatureExtractor(threads=1)
    spec = TabularFeatureSpec(
        feature_columns=("snr_db", "constant_col"),
        order_by=("frame_id",),
        normalization="minmax",
    )

    manifest = extractor.extract_parquet(input_parquet, output_parquet, spec)
    assert manifest.normalization == "minmax"
    assert manifest.stats["snr_db"] == {"min": 12.0, "max": 27.0}
    assert extractor.verify_manifest(manifest) is True

    conn = duckdb.connect(database=":memory:")
    try:
        escaped = str(output_parquet.resolve()).replace("'", "''")
        vals = [
            float(r[0]) for r in conn.execute(f"SELECT norm_snr_db FROM read_parquet('{escaped}')").fetchall()
        ]
    finally:
        conn.close()

    assert vals[0] == pytest.approx(0.0, abs=1e-12)
    assert vals[-1] == pytest.approx(1.0, abs=1e-12)


def test_duckdb_elt_rejects_missing_column_and_nan_fail_closed(tmp_path: Path) -> None:
    """Garante rejeição fail-closed para coluna ausente, NaN e identificadores inválidos."""
    extractor = DuckDBTabularFeatureExtractor()

    with pytest.raises(ELTContractError):
        TabularFeatureSpec(feature_columns=("snr_db; DROP TABLE x",))

    input_parquet = tmp_path / "rf_frames.parquet"
    _write_rf_fixture_parquet(input_parquet)

    bad_spec = TabularFeatureSpec(feature_columns=("inexistente",))
    with pytest.raises(ELTContractError, match="ausentes"):
        extractor.extract_parquet(input_parquet, tmp_path / "out.parquet", bad_spec)

    nan_parquet = tmp_path / "nan_frames.parquet"
    conn = duckdb.connect(database=":memory:")
    try:
        escaped = str(nan_parquet.resolve()).replace("'", "''")
        conn.execute(
            f"""
            COPY (
                SELECT 1 AS frame_id, CAST('nan' AS DOUBLE) AS snr_db
            ) TO '{escaped}' (FORMAT PARQUET)
            """
        )
    finally:
        conn.close()

    with pytest.raises(ELTContractError, match="NULL/NaN/Inf"):
        extractor.extract_parquet(
            nan_parquet,
            tmp_path / "out_nan.parquet",
            TabularFeatureSpec(feature_columns=("snr_db",)),
        )
