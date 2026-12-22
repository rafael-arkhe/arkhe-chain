"""Testes de consumidor para a camada ELT tabular DuckDB -> Parquet com SHA-256."""

from __future__ import annotations

import importlib
import os
import re
from pathlib import Path
from typing import Any

import duckdb
import numpy as np
import pytest

from arkhe_rf.elt_contract import (
    ELT_MANIFEST_SCHEMA_VERSION,
    ColumnContract,
    ELTContractError,
    QualityInvariant,
    TabularFeatureExtractor,
    TabularFeatureSpec,
    compute_file_sha256,
)
from arkhe_rf.elt_duckdb import DuckDBTabularFeatureExtractor
from arkhe_rf.etl_pipeline import FeatureValidationStage, build_default_rf_etl_pipeline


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


def _write_etl_records_to_parquet(records: tuple[dict[str, object], ...], path: Path) -> None:
    """Materializa colunas escalares emitidas pelo pipeline ETL em Parquet via DuckDB."""
    conn = duckdb.connect(database=":memory:")
    try:
        conn.execute(
            """
            CREATE TABLE etl_features (
                record_id VARCHAR,
                center_freq_hz DOUBLE,
                sample_rate_hz DOUBLE,
                snr_db DOUBLE,
                noise_floor_db DOUBLE,
                num_peaks BIGINT
            )
            """
        )
        conn.executemany(
            "INSERT INTO etl_features VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    str(row["record_id"]),
                    float(row["center_freq_hz"]),  # type: ignore[arg-type]
                    float(row["sample_rate_hz"]),  # type: ignore[arg-type]
                    float(row["snr_db"]),  # type: ignore[arg-type]
                    float(row["noise_floor_db"]),  # type: ignore[arg-type]
                    int(row["num_peaks"]),  # type: ignore[arg-type]
                )
                for row in records
            ],
        )
        escaped = str(path.resolve()).replace("'", "''")
        conn.execute(f"COPY etl_features TO '{escaped}' (FORMAT PARQUET)")
    finally:
        conn.close()


def test_elt_rejects_schema_drift_and_preserves_upstream_lineage(tmp_path: Path) -> None:
    """Garante rejeição fail-closed de schema drift/invariantes e preservação da linhagem ETL -> ELT."""
    # 1) Executa pipeline ETL upstream real e vincula ao ELT downstream.
    sample_rate = 4e6
    n = int(sample_rate * 0.005)
    t = np.arange(n) / sample_rate
    rng = np.random.default_rng(77)
    iq_1 = 0.5 * np.exp(2j * np.pi * 200e3 * t) + 0.01 * (
        rng.standard_normal(n) + 1j * rng.standard_normal(n)
    )
    iq_2 = 0.3 * np.exp(2j * np.pi * (-300e3) * t) + 0.01 * (
        rng.standard_normal(n) + 1j * rng.standard_normal(n)
    )

    etl_dir = tmp_path / "etl_upstream"
    etl_result = build_default_rf_etl_pipeline().run_and_write_manifest(
        [
            {
                "record_id": "rf-002",
                "iq": iq_2,
                "sample_rate": sample_rate,
                "center_freq": 1992.5e6,
                "fft_size": 512,
            },
            {
                "record_id": "rf-001",
                "iq": iq_1,
                "sample_rate": sample_rate,
                "center_freq": 1992.5e6,
                "fft_size": 512,
            },
        ],
        etl_dir,
    )
    upstream_parquet = tmp_path / "etl_features.parquet"
    _write_etl_records_to_parquet(etl_result.records, upstream_parquet)

    extractor = DuckDBTabularFeatureExtractor(threads=1)
    valid_spec = TabularFeatureSpec(
        feature_columns=("snr_db", "noise_floor_db", "num_peaks"),
        order_by=("record_id",),
        normalization="zscore",
        column_contracts=(
            ColumnContract(name="record_id", dtype="string", nullable=False),
            ColumnContract(name="center_freq_hz", dtype="float", nullable=False, min_value=0.0),
            ColumnContract(name="sample_rate_hz", dtype="float", nullable=False, min_value=1.0),
            ColumnContract(name="snr_db", dtype="float", nullable=False, min_value=-50.0, max_value=150.0),
            ColumnContract(
                name="noise_floor_db", dtype="float", nullable=False, min_value=-200.0, max_value=50.0
            ),
            ColumnContract(name="num_peaks", dtype="int", nullable=False, min_value=0, max_value=1024),
        ),
        quality_invariant=QualityInvariant(
            primary_key=("record_id",),
            unique_columns=("record_id",),
            allow_extra_columns=False,
            min_row_count=2,
        ),
    )

    output_parquet = tmp_path / "elt_curated.parquet"
    manifest = extractor.extract_parquet(
        upstream_parquet,
        output_parquet,
        valid_spec,
        upstream_manifest=etl_result.manifest,
    )

    expected_parent_sha = etl_result.manifest.manifest_sha256()
    assert expected_parent_sha == compute_file_sha256(etl_dir / "manifest.json")
    assert manifest.parent_manifest_sha256 == expected_parent_sha
    assert manifest.upstream_stage == FeatureValidationStage.name
    assert manifest.to_dict()["parent_manifest_sha256"] == expected_parent_sha
    assert manifest.to_dict()["upstream_stage"] == FeatureValidationStage.name
    assert extractor.verify_manifest(manifest, expected_parent_manifest_sha256=expected_parent_sha) is True
    assert extractor.verify_manifest(manifest, expected_parent_manifest_sha256="0" * 64) is False

    # 2) Divergência de linhagem entre spec e upstream_manifest deve falhar (fail-closed).
    mismatched_lineage_spec = TabularFeatureSpec(
        feature_columns=("snr_db",),
        parent_manifest_sha256="a" * 64,
        upstream_stage="outra_etapa",
    )
    with pytest.raises(ELTContractError, match="Divergência de linhagem"):
        extractor.extract_parquet(
            upstream_parquet,
            tmp_path / "out_mismatch.parquet",
            mismatched_lineage_spec,
            upstream_manifest=etl_result.manifest,
        )

    # 3) Schema drift de tipo: coluna numérica recebida como VARCHAR ('22.0') deve ser rejeitada
    # em vez de sofrer CAST(col AS DOUBLE) cego.
    drift_type_parquet = tmp_path / "drift_type.parquet"
    conn = duckdb.connect(database=":memory:")
    try:
        escaped = str(drift_type_parquet.resolve()).replace("'", "''")
        conn.execute(
            f"""
            COPY (
                SELECT 'rf-001' AS record_id, '22.0' AS snr_db
            ) TO '{escaped}' (FORMAT PARQUET)
            """
        )
    finally:
        conn.close()

    with pytest.raises(ELTContractError, match="Schema drift de tipo"):
        extractor.extract_parquet(
            drift_type_parquet,
            tmp_path / "out_drift_type.parquet",
            TabularFeatureSpec(
                feature_columns=("snr_db",),
                column_contracts=(ColumnContract(name="snr_db", dtype="float", nullable=False),),
            ),
        )

    # Mesmo sem ColumnContract explícito, feature_columns não numéricas devem ser rejeitadas.
    with pytest.raises(ELTContractError, match="Schema drift de tipo"):
        extractor.extract_parquet(
            drift_type_parquet,
            tmp_path / "out_drift_type_implicit.parquet",
            TabularFeatureSpec(feature_columns=("snr_db",)),
        )

    # 4) Schema drift de coluna extra quando allow_extra_columns=False.
    with pytest.raises(ELTContractError, match="colunas extras"):
        extractor.extract_parquet(
            upstream_parquet,
            tmp_path / "out_extra.parquet",
            TabularFeatureSpec(
                feature_columns=("snr_db",),
                quality_invariant=QualityInvariant(allow_extra_columns=False),
            ),
        )

    # 5) Violação de nulidade em coluna contratada (nullable=False).
    null_col_parquet = tmp_path / "null_col.parquet"
    conn = duckdb.connect(database=":memory:")
    try:
        escaped = str(null_col_parquet.resolve()).replace("'", "''")
        conn.execute(
            f"""
            COPY (
                SELECT * FROM (VALUES
                    ('rf-001', 15.0::DOUBLE),
                    (CAST(NULL AS VARCHAR), 18.0::DOUBLE)
                ) AS t(record_id, snr_db)
            ) TO '{escaped}' (FORMAT PARQUET)
            """
        )
    finally:
        conn.close()

    with pytest.raises(ELTContractError, match="nulidade"):
        extractor.extract_parquet(
            null_col_parquet,
            tmp_path / "out_null.parquet",
            TabularFeatureSpec(
                feature_columns=("snr_db",),
                column_contracts=(ColumnContract(name="record_id", dtype="string", nullable=False),),
            ),
        )

    # 6) Violação de faixa (min_value / max_value).
    with pytest.raises(ELTContractError, match="acima de max_value"):
        extractor.extract_parquet(
            upstream_parquet,
            tmp_path / "out_range.parquet",
            TabularFeatureSpec(
                feature_columns=("snr_db",),
                column_contracts=(
                    ColumnContract(name="snr_db", dtype="float", nullable=False, max_value=-100.0),
                ),
            ),
        )

    # 7) Violação de unicidade em primary_key.
    dup_pk_parquet = tmp_path / "dup_pk.parquet"
    conn = duckdb.connect(database=":memory:")
    try:
        escaped = str(dup_pk_parquet.resolve()).replace("'", "''")
        conn.execute(
            f"""
            COPY (
                SELECT * FROM (VALUES
                    ('rf-001', 15.0::DOUBLE),
                    ('rf-001', 18.0::DOUBLE)
                ) AS t(record_id, snr_db)
            ) TO '{escaped}' (FORMAT PARQUET)
            """
        )
    finally:
        conn.close()

    with pytest.raises(ELTContractError, match="unicidade em primary_key"):
        extractor.extract_parquet(
            dup_pk_parquet,
            tmp_path / "out_dup_pk.parquet",
            TabularFeatureSpec(
                feature_columns=("snr_db",),
                quality_invariant=QualityInvariant(primary_key=("record_id",)),
            ),
        )


def _is_ci_or_strict_analytics_env() -> bool:
    """Retorna True quando o ambiente exige falha explícita para o extra `analytics`."""
    truthy = {"1", "true", "yes", "on"}
    return any(
        os.environ.get(var, "").strip().lower() in truthy
        for var in ("CI", "GITHUB_ACTIONS", "ARKHE_REQUIRE_ANALYTICS")
    )


def _import_analytics_modules() -> tuple[Any, Any]:
    """Importa `pyarrow` e `polars` bloqueando skip silencioso em CI ou instalação parcial."""
    loaded: dict[str, Any] = {}
    missing: list[str] = []

    for mod_name in ("pyarrow", "polars"):
        try:
            loaded[mod_name] = importlib.import_module(mod_name)
        except ImportError:
            missing.append(mod_name)

    if not missing:
        return loaded["pyarrow"], loaded["polars"]

    missing_csv = ", ".join(missing)
    strict_required = _is_ci_or_strict_analytics_env() or bool(loaded)
    if strict_required:
        pytest.fail(
            f"Dependências do extra `analytics` ausentes ({missing_csv}) em ambiente de CI/estrito; "
            "skip silencioso bloqueado. Instale com `uv sync --package arkhe-rf --extra analytics --group dev`."
        )

    pytest.skip(
        f"Dependências opcionais do extra `analytics` ausentes localmente ({missing_csv}); "
        "instale com `uv sync --package arkhe-rf --extra analytics --group dev`."
    )


def test_elt_arrow_polars_roundtrip_consumer(tmp_path: Path) -> None:
    """Valida interoperabilidade real zero-copy Arrow (`rel.arrow()`) e Polars DataFrame."""
    pa, pl = _import_analytics_modules()

    input_parquet = tmp_path / "rf_frames.parquet"
    output_parquet = tmp_path / "rf_features_arrow_polars.parquet"
    _write_rf_fixture_parquet(input_parquet)

    extractor = DuckDBTabularFeatureExtractor(threads=1)
    spec = TabularFeatureSpec(
        feature_columns=("snr_db", "noise_floor_db"),
        order_by=("frame_id",),
        normalization="minmax",
        column_contracts=(
            ColumnContract(name="frame_id", dtype="int", nullable=False, min_value=1),
            ColumnContract(name="snr_db", dtype="float", nullable=False, min_value=0.0, max_value=100.0),
            ColumnContract(
                name="noise_floor_db", dtype="float", nullable=False, min_value=-150.0, max_value=0.0
            ),
        ),
        quality_invariant=QualityInvariant(primary_key=("frame_id",), min_row_count=4),
    )

    manifest = extractor.extract_parquet(input_parquet, output_parquet, spec)
    assert extractor.verify_manifest(manifest) is True

    arrow_table = extractor.to_arrow_table(output_parquet)
    polars_df = extractor.to_polars_dataframe(output_parquet)

    assert isinstance(arrow_table, pa.Table)
    assert isinstance(polars_df, pl.DataFrame)
    assert arrow_table.num_rows == manifest.row_count == polars_df.height == 4
    assert arrow_table.column_names == polars_df.columns
    assert "norm_snr_db" in arrow_table.column_names
    assert "norm_noise_floor_db" in polars_df.columns

    # Paridade de valores entre Arrow -> Polars zero-copy e Polars read_parquet direto.
    from_arrow_df = pl.from_arrow(arrow_table)
    assert isinstance(from_arrow_df, pl.DataFrame)
    assert from_arrow_df["frame_id"].to_list() == [1, 2, 3, 4]
    assert polars_df["frame_id"].to_list() == [1, 2, 3, 4]
    assert from_arrow_df["norm_snr_db"].to_list() == pytest.approx(
        polars_df["norm_snr_db"].to_list(), abs=1e-12
    )
    assert polars_df["norm_snr_db"].to_list()[0] == pytest.approx(0.0, abs=1e-12)
    assert polars_df["norm_snr_db"].to_list()[-1] == pytest.approx(1.0, abs=1e-12)

    with pytest.raises(ELTContractError, match="inexistente"):
        extractor.to_arrow_table(tmp_path / "nao_existe.parquet")
    with pytest.raises(ELTContractError, match="inexistente"):
        extractor.to_polars_dataframe(tmp_path / "nao_existe.parquet")


def test_elt_arrow_polars_blocks_silent_skip_in_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    """Garante que ausência de pyarrow/polars em CI falhe explicitamente em vez de dar skip."""
    monkeypatch.setenv("CI", "true")

    def _raise_missing(name: str, package: str | None = None) -> Any:
        if name in {"pyarrow", "polars"}:
            raise ModuleNotFoundError(f"No module named '{name}'", name=name)
        return importlib.import_module(name, package)

    monkeypatch.setattr(importlib, "import_module", _raise_missing)

    with pytest.raises(pytest.fail.Exception, match="skip silencioso bloqueado"):
        _import_analytics_modules()


def test_ci_workflows_declare_arkhe_rf_analytics_extra() -> None:
    """Garante que ci.yml, python-monorepo-ci.yml e pyproject.toml ativem o extra `analytics`."""
    import tomllib

    repo_root = Path(__file__).resolve().parents[4]
    ci_yml = repo_root / ".github" / "workflows" / "ci.yml"
    monorepo_yml = repo_root / ".github" / "workflows" / "python-monorepo-ci.yml"
    root_pyproject = repo_root / "pyproject.toml"

    assert ci_yml.is_file(), f"Workflow ausente: {ci_yml}"
    assert monorepo_yml.is_file(), f"Workflow ausente: {monorepo_yml}"
    assert root_pyproject.is_file(), f"Manifesto raiz ausente: {root_pyproject}"

    ci_text = ci_yml.read_text(encoding="utf-8")
    arkhe_rf_job_match = re.search(
        r"(?ms)^  arkhe-rf-tests:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|\Z)",
        ci_text,
    )
    assert arkhe_rf_job_match is not None, "Job `arkhe-rf-tests` não encontrado em ci.yml"
    arkhe_rf_job_block = arkhe_rf_job_match.group(1)
    assert re.search(
        r'uv_sync_args:\s*"[^"]*--package arkhe-rf[^"]*--extra analytics[^"]*"',
        arkhe_rf_job_block,
    ), "Job `arkhe-rf-tests` em .github/workflows/ci.yml deve incluir `--extra analytics` em `uv_sync_args`."

    monorepo_text = monorepo_yml.read_text(encoding="utf-8")
    matrix_entry_match = re.search(
        r"(?ms)- package:\s*arkhe-rf\n(.*?)(?=^\s+- package:|\n\s+steps:|\Z)",
        monorepo_text,
    )
    assert matrix_entry_match is not None, (
        "Entrada `package: arkhe-rf` não encontrada em python-monorepo-ci.yml"
    )
    matrix_entry_block = matrix_entry_match.group(1)
    assert re.search(r'^\s+extra:\s*"?analytics"?\s*$', matrix_entry_block, re.MULTILINE), (
        'Entrada `arkhe-rf` em .github/workflows/python-monorepo-ci.yml deve declarar `extra: "analytics"`.'
    )

    uv_workspace_job_match = re.search(
        r"(?ms)^  uv-workspace-and-native:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|\Z)",
        monorepo_text,
    )
    assert uv_workspace_job_match is not None, (
        "Job `uv-workspace-and-native` não encontrado em python-monorepo-ci.yml"
    )
    uv_sync_lines = [
        line.strip() for line in uv_workspace_job_match.group(1).splitlines() if "uv sync --frozen" in line
    ]
    assert uv_sync_lines, "Nenhum comando `uv sync --frozen` encontrado em uv-workspace-and-native"
    for sync_line in uv_sync_lines:
        assert "--extra analytics" in sync_line, (
            "Comando `uv sync --frozen` em `uv-workspace-and-native` deve incluir `--extra analytics`: "
            f"{sync_line}"
        )

    pyproject_data = tomllib.loads(root_pyproject.read_text(encoding="utf-8"))
    opt_deps = pyproject_data.get("project", {}).get("optional-dependencies", {})
    analytics_deps = opt_deps.get("analytics", [])
    assert "arkhe-rf[analytics]" in analytics_deps, (
        'pyproject.toml raiz deve declarar `analytics = ["arkhe-rf[analytics]"]` em '
        "[project.optional-dependencies]."
    )
