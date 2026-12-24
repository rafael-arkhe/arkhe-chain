"""Testes consumidores do pipeline ETL/ELT determinístico e do manifesto SHA-256."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import numpy as np
import pytest

from arkhe_rf.etl_contract import (
    ETL_MANIFEST_SCHEMA_VERSION,
    ELTContractError,
    FeatureDatasetManifest,
    FeaturePipelineStage,
    canonical_jcs_bytes,
)
from arkhe_rf.etl_pipeline import (
    DeterministicFeatureETLPipeline,
    FeatureValidationStage,
    SpectralFeatureExtractStage,
    build_default_rf_etl_pipeline,
    canonical_json_bytes,
    compute_canonical_sha256,
    verify_feature_manifest,
)


def _make_deterministic_iq_fixture() -> list[dict[str, object]]:
    """Gera uma fixture determinística com dois frames IQ sintéticos."""
    sample_rate = 4e6
    n = int(sample_rate * 0.005)
    t = np.arange(n) / sample_rate

    rng_a = np.random.default_rng(101)
    iq_a = 0.5 * np.exp(2j * np.pi * 250e3 * t) + 0.01 * (
        rng_a.standard_normal(n) + 1j * rng_a.standard_normal(n)
    )

    rng_b = np.random.default_rng(202)
    iq_b = 0.4 * np.exp(2j * np.pi * (-350e3) * t) + 0.01 * (
        rng_b.standard_normal(n) + 1j * rng_b.standard_normal(n)
    )

    # Ordem deliberadamente invertida para verificar ordenação determinística por record_id.
    return [
        {
            "record_id": "frame-002",
            "iq": iq_b,
            "sample_rate": sample_rate,
            "center_freq": 1992.5e6,
            "fft_size": 512,
        },
        {
            "record_id": "frame-001",
            "iq": iq_a,
            "sample_rate": sample_rate,
            "center_freq": 1992.5e6,
            "fft_size": 512,
        },
    ]


def test_feature_manifest_digest_matches_deterministic_etl_output(tmp_path: Path) -> None:
    """Dois runs consecutivos sobre a mesma fixture produzem o mesmo output_sha256 verificável."""
    fixture = _make_deterministic_iq_fixture()
    pipeline = build_default_rf_etl_pipeline()

    run_1 = pipeline.run_and_write_manifest(fixture, tmp_path / "run1")
    run_2 = pipeline.run_and_write_manifest(fixture, tmp_path / "run2")

    assert run_1.manifest == run_2.manifest
    assert run_1.manifest.input_sha256 == run_2.manifest.input_sha256
    assert run_1.manifest.output_sha256 == run_2.manifest.output_sha256
    assert run_1.manifest.schema_version == ETL_MANIFEST_SCHEMA_VERSION
    assert run_1.manifest.row_count == 2
    assert run_1.manifest.stage_names == (
        SpectralFeatureExtractStage.name,
        FeatureValidationStage.name,
    )
    assert [row["record_id"] for row in run_1.records] == ["frame-001", "frame-002"]

    # Validação independente do digest gravado em disco.
    features_bytes = (tmp_path / "run1" / "features.json").read_bytes()
    manifest_json = json.loads((tmp_path / "run1" / "manifest.json").read_text(encoding="utf-8"))
    assert hashlib.sha256(features_bytes).hexdigest() == run_1.manifest.output_sha256
    assert manifest_json["output_sha256"] == run_1.manifest.output_sha256
    assert manifest_json["row_count"] == 2
    assert verify_feature_manifest(run_1.records, run_1.manifest) is True

    # Qualquer adulteração nos registros deve falhar na verificação do manifesto (fail-closed).
    tampered = [dict(row) for row in run_1.records]
    tampered[0]["snr_db"] = float(tampered[0]["snr_db"]) + 1.0
    assert verify_feature_manifest(tampered, run_1.manifest) is False


def test_pipeline_stages_satisfy_contract_protocol_and_reject_invalid_manifest() -> None:
    assert isinstance(SpectralFeatureExtractStage(), FeaturePipelineStage)
    assert isinstance(FeatureValidationStage(), FeaturePipelineStage)

    with pytest.raises(ValueError, match="input_sha256"):
        FeatureDatasetManifest(
            input_sha256="nao-e-sha256",
            output_sha256="0" * 64,
            schema_version="1.0.0",
            row_count=0,
        )

    with pytest.raises(ValueError, match="row_count"):
        FeatureDatasetManifest(
            input_sha256="0" * 64,
            output_sha256="f" * 64,
            schema_version="1.0.0",
            row_count=-1,
        )

    with pytest.raises(ValueError, match="ao menos um estágio"):
        DeterministicFeatureETLPipeline(stages=())


def test_etl_manifest_sha256_links_upstream_to_elt_contract(tmp_path: Path) -> None:
    """Verifica paridade entre `manifest_sha256()`, `manifest.json` e contrato ELT downstream."""
    from arkhe_rf.elt_contract import (
        ELTContractError,
        TabularFeatureSpec,
        compute_file_sha256,
    )

    fixture = _make_deterministic_iq_fixture()
    pipeline = build_default_rf_etl_pipeline()
    out_dir = tmp_path / "etl_out"
    result = pipeline.run_and_write_manifest(fixture, out_dir)

    manifest_file_sha = compute_file_sha256(out_dir / "manifest.json")
    assert result.manifest.manifest_sha256() == manifest_file_sha

    spec = TabularFeatureSpec(
        feature_columns=("snr_db", "noise_floor_db"),
        order_by=("record_id",),
        parent_manifest_sha256=result.manifest.manifest_sha256(),
        upstream_stage=result.manifest.stage_names[-1],
    )
    assert spec.parent_manifest_sha256 == manifest_file_sha
    assert spec.upstream_stage == FeatureValidationStage.name

    with pytest.raises(ELTContractError, match="parent_manifest_sha256"):
        TabularFeatureSpec(
            feature_columns=("snr_db",),
            upstream_stage=FeatureValidationStage.name,
        )


def test_etl_manifest_nfc_jcs_determinism_and_key_collision() -> None:
    """Falha se _canonicalize_value ou FeatureDatasetManifest perderem NFC/JCS ou aceitarem colisão."""
    nfc_stage = "extra\u00e7\u00e3o_espectral"
    nfd_stage = "extrac\u0327a\u0303o_espectral"
    assert nfc_stage != nfd_stage

    manifest_nfc = FeatureDatasetManifest(
        input_sha256="1" * 64,
        output_sha256="2" * 64,
        schema_version="vers\u00e3o-1.0",
        row_count=3,
        stage_names=(nfc_stage,),
        parent_manifest_sha256="3" * 64,
        upstream_stage="est\u00e1gio_pai",
    )
    manifest_nfd = FeatureDatasetManifest(
        input_sha256="1" * 64,
        output_sha256="2" * 64,
        schema_version="versa\u0303o-1.0",
        row_count=3,
        stage_names=(nfd_stage,),
        parent_manifest_sha256="3" * 64,
        upstream_stage="esta\u0301gio_pai",
    )
    assert manifest_nfc.manifest_sha256() == manifest_nfd.manifest_sha256()

    # _canonicalize_value / canonical_json_bytes deve normalizar chaves e valores para NFC antes de JCS.
    payload_nfc = {"caf\u00e9": "a\u00e7\u00e3o", "valor": 1.5}
    payload_nfd = {"cafe\u0301": "ac\u0327a\u0303o", "valor": 1.5}
    assert canonical_json_bytes(payload_nfc) == canonical_json_bytes(payload_nfd)
    assert compute_canonical_sha256(payload_nfc) == compute_canonical_sha256(payload_nfd)
    assert canonical_json_bytes(payload_nfc) == canonical_jcs_bytes(payload_nfc)

    # Colisão de chaves pós-NFC deve ser rejeitada fail-closed.
    with pytest.raises(ELTContractError, match="Colisão de chaves"):
        canonical_json_bytes({"caf\u00e9": 1, "cafe\u0301": 2})

    # Valores não finitos (NaN / Inf) devem ser rejeitados fail-closed.
    with pytest.raises(ELTContractError, match="não finito"):
        canonical_jcs_bytes({"x": float("nan")})
    with pytest.raises(ValueError, match="não finito"):
        canonical_json_bytes({"x": float("inf")})
