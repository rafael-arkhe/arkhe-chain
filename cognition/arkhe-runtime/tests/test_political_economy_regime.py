"""Testes consumidores e de integração fail-closed do gate POL-G2 (Identificação de Regime Econômico)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime import viability_observatory as vo
from arkhe_runtime.experiment_contract import (
    ArtifactKind,
    ForecastRecord,
    sha256_jcs_canonical,
)
from arkhe_runtime.political_economy_observatory import (
    POL_G2_EVIDENCE_SCHEMA,
    POL_G2_REQUIRED_DIMENSIONS,
    POL_G2_SCHEMA_VERSION,
    EconomicRegimeKind,
    EconomicRegimeObservation,
    MeasurementInstrument,
    PoliticalEconomyRegimeError,
    identify_economic_regime_pol_g2,
)
from arkhe_runtime.viability_observatory import ForecastMisuseError

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_PATH = (
    REPO_ROOT / "schemas/release-evidence/political-economy-regime-observation.v1.schema.json"
)
VERIFIER_SCRIPT = REPO_ROOT / "scripts/verify_release_evidence.py"

VALID_COMMIT_SHA = "cebf25e00ac253fb63615bc8073fb97ac382f1a7"
VALID_WORKLOAD_ID = "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0"
VALID_TCB_MANIFEST_SHA256 = "b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012"
VALID_OBSERVED_AT_UTC = "2026-12-20T12:00:00Z"


def _make_valid_instrument(**overrides: Any) -> MeasurementInstrument:
    payload: dict[str, Any] = {
        "instrument_id": "ibge-pnad-ai-panel-v1",
        "source_uri": "https://dados.gov.br/conjuntos-dados/pnad-continua-automacao-2026",
        "methodology": "Painel longitudinal trimestral ponderado por setor CNAE e ocupação CBO.",
        "cadence_days": 90,
        "unit": "ratio_and_yoy_delta",
        "uncertainty_bps": 350,
        "collection_window_utc": "2026-09-01T00:00:00Z/2026-12-01T00:00:00Z",
    }
    payload.update(overrides)
    return MeasurementInstrument(**payload)


def _make_valid_dimensions(**overrides: float) -> dict[str, float]:
    dims: dict[str, float] = {
        "adoption": 0.42,
        "employment": 0.03,
        "wages": 0.02,
        "concentration": 0.31,
    }
    dims.update(overrides)
    return dims


def _make_forecast_record() -> ForecastRecord:
    return ForecastRecord(
        forecast_id="forecast-pol-g2-2026q4",
        experiment_id="exp-pol-g2-01",
        dependency_root_digest=VALID_WORKLOAD_ID,
        predicted_metric="adoption",
        predicted_value=0.61,
        confidence_interval=(0.50, 0.72),
        horizon_label="4q_forward",
        issued_at=1_797_768_000,
    )


def test_pol_g2_fails_closed_without_declared_measurement_instrument() -> None:
    """POL-G2 deve falhar fechado quando MeasurementInstrument está ausente, incompleto ou com placeholder."""
    dims = _make_valid_dimensions()

    with pytest.raises(PoliticalEconomyRegimeError) as exc_none:
        identify_economic_regime_pol_g2(
            observation_id="obs-pol-g2-missing-instrument",
            dimensions=dims,
            instrument=None,
            observed_at_utc=VALID_OBSERVED_AT_UTC,
        )
    assert exc_none.value.reason == "missing_measurement_instrument"

    with pytest.raises(PoliticalEconomyRegimeError):
        identify_economic_regime_pol_g2(
            observation_id="obs-pol-g2-dict-instrument",
            dimensions=dims,
            instrument={"instrument_id": "raw-dict-not-typed"},  # type: ignore[arg-type]
            observed_at_utc=VALID_OBSERVED_AT_UTC,
        )

    for bad_field, bad_value in [
        ("instrument_id", "TODO"),
        ("instrument_id", "placeholder-instrument"),
        ("source_uri", "http://example.com/fake"),
        ("source_uri", "ftp://invalid.scheme/data"),
        ("methodology", "TBD"),
        ("cadence_days", 0),
        ("cadence_days", True),
        ("unit", "n/a"),
        ("uncertainty_bps", -1),
        ("uncertainty_bps", 10_001),
        ("collection_window_utc", "2026-12-01T00:00:00Z/2026-09-01T00:00:00Z"),
        ("collection_window_utc", "not-a-window"),
    ]:
        bad_instrument = _make_valid_instrument(**{bad_field: bad_value})
        with pytest.raises(PoliticalEconomyRegimeError):
            identify_economic_regime_pol_g2(
                observation_id=f"obs-pol-g2-bad-{bad_field}",
                dimensions=dims,
                instrument=bad_instrument,
                observed_at_utc=VALID_OBSERVED_AT_UTC,
            )


def test_pol_g2_rejects_forecast_masquerading_as_observed_regime() -> None:
    """POL-G2 deve rejeitar qualquer ForecastRecord ou artefato kind='forecast' como regime observado (F0-I08)."""
    instrument = _make_valid_instrument()
    dims = _make_valid_dimensions()
    forecast = _make_forecast_record()

    with pytest.raises((ForecastMisuseError, PoliticalEconomyRegimeError)) as exc_kind:
        identify_economic_regime_pol_g2(
            observation_id="obs-pol-g2-forecast-kind",
            dimensions=dims,
            instrument=instrument,
            observed_at_utc=VALID_OBSERVED_AT_UTC,
            artifact_kind=ArtifactKind.FORECAST,
        )
    assert exc_kind.value.invariant == "F0-I08"

    with pytest.raises((ForecastMisuseError, PoliticalEconomyRegimeError)):
        identify_economic_regime_pol_g2(
            observation_id="obs-pol-g2-forecast-dimensions",
            dimensions=forecast,
            instrument=instrument,
            observed_at_utc=VALID_OBSERVED_AT_UTC,
        )

    with pytest.raises((ForecastMisuseError, PoliticalEconomyRegimeError)):
        identify_economic_regime_pol_g2(
            observation_id="obs-pol-g2-forecast-source-artifact",
            dimensions=dims,
            instrument=instrument,
            observed_at_utc=VALID_OBSERVED_AT_UTC,
            source_artifacts=(forecast,),
        )

    with pytest.raises((ForecastMisuseError, PoliticalEconomyRegimeError)):
        identify_economic_regime_pol_g2(
            observation_id="obs-pol-g2-forecast-mapping-source",
            dimensions=dims,
            instrument=instrument,
            observed_at_utc=VALID_OBSERVED_AT_UTC,
            source_artifacts=({"kind": "forecast", "predicted_value": 0.8},),
        )


def test_pol_g2_requires_all_four_dimensions_adoption_employment_wages_concentration() -> None:
    """POL-G2 deve exigir estritamente as 4 dimensões obrigatórias sem omissões nem chaves extras."""
    instrument = _make_valid_instrument()

    for missing_dim in POL_G2_REQUIRED_DIMENSIONS:
        partial_dims = _make_valid_dimensions()
        partial_dims.pop(missing_dim)
        with pytest.raises(PoliticalEconomyRegimeError) as exc_missing:
            identify_economic_regime_pol_g2(
                observation_id=f"obs-pol-g2-missing-{missing_dim}",
                dimensions=partial_dims,
                instrument=instrument,
                observed_at_utc=VALID_OBSERVED_AT_UTC,
            )
        assert missing_dim in str(exc_missing.value)

    extra_dims = _make_valid_dimensions()
    extra_dims["gdp_projection"] = 0.5
    with pytest.raises(PoliticalEconomyRegimeError):
        identify_economic_regime_pol_g2(
            observation_id="obs-pol-g2-extra-dim",
            dimensions=extra_dims,
            instrument=instrument,
            observed_at_utc=VALID_OBSERVED_AT_UTC,
        )

    for bad_dims in [
        _make_valid_dimensions(adoption=1.5),
        _make_valid_dimensions(concentration=-0.1),
        _make_valid_dimensions(wages=float("nan")),
        _make_valid_dimensions(employment=float("inf")),
        {**_make_valid_dimensions(), "adoption": True},  # type: ignore[dict-item]
    ]:
        with pytest.raises(PoliticalEconomyRegimeError):
            identify_economic_regime_pol_g2(
                observation_id="obs-pol-g2-bad-dim-value",
                dimensions=bad_dims,
                instrument=instrument,
                observed_at_utc=VALID_OBSERVED_AT_UTC,
            )


def test_pol_g2_classifies_regimes_and_canonicalizes_jcs_nfc() -> None:
    """Verifica classificação determinística de regimes e paridade NFC/NFD via sha256_jcs_canonical."""
    nfc_method = unicodedata.normalize(
        "NFC", "Amostragem estatística contínua de adoção e salários."
    )
    nfd_method = unicodedata.normalize("NFD", nfc_method)
    assert nfc_method != nfd_method

    obs_nfc = identify_economic_regime_pol_g2(
        observation_id="obs-pol-g2-diffusion-01",
        dimensions=_make_valid_dimensions(
            adoption=0.45,
            employment=0.04,
            wages=0.03,
            concentration=0.30,
        ),
        instrument=_make_valid_instrument(methodology=nfc_method),
        observed_at_utc=VALID_OBSERVED_AT_UTC,
    )
    obs_nfd = identify_economic_regime_pol_g2(
        observation_id="obs-pol-g2-diffusion-01",
        dimensions=_make_valid_dimensions(
            adoption=0.45,
            employment=0.04,
            wages=0.03,
            concentration=0.30,
        ),
        instrument=_make_valid_instrument(methodology=nfd_method),
        observed_at_utc=VALID_OBSERVED_AT_UTC,
    )

    assert isinstance(obs_nfc, EconomicRegimeObservation)
    assert obs_nfc.schema_version == POL_G2_SCHEMA_VERSION
    assert obs_nfc.artifact_kind == ArtifactKind.MEASUREMENT.value
    assert obs_nfc.counts_as_forecast is False
    assert obs_nfc.can_grant_authority is False
    assert obs_nfc.regime_kind == EconomicRegimeKind.DIFFUSION_AUGMENTATION
    assert obs_nfc.observation_digest == sha256_jcs_canonical(obs_nfc.to_canonical_payload())
    assert obs_nfc.observation_digest == obs_nfd.observation_digest

    obs_shock = identify_economic_regime_pol_g2(
        observation_id="obs-pol-g2-concentration-01",
        dimensions=_make_valid_dimensions(concentration=0.72),
        instrument=_make_valid_instrument(),
        observed_at_utc=VALID_OBSERVED_AT_UTC,
    )
    assert obs_shock.regime_kind == EconomicRegimeKind.CONCENTRATION_SHOCK

    obs_displacement = identify_economic_regime_pol_g2(
        observation_id="obs-pol-g2-displacement-01",
        dimensions=_make_valid_dimensions(adoption=0.55, employment=-0.08, wages=-0.02),
        instrument=_make_valid_instrument(),
        observed_at_utc=VALID_OBSERVED_AT_UTC,
    )
    assert obs_displacement.regime_kind == EconomicRegimeKind.DISPLACEMENT_TRANSITION

    obs_indeterminate = identify_economic_regime_pol_g2(
        observation_id="obs-pol-g2-indeterminate-01",
        dimensions=_make_valid_dimensions(),
        instrument=_make_valid_instrument(uncertainty_bps=3000),
        observed_at_utc=VALID_OBSERVED_AT_UTC,
    )
    assert obs_indeterminate.regime_kind == EconomicRegimeKind.INDETERMINATE


def test_pol_g2_schema_is_closed_draft_2020_12() -> None:
    """Garante que o schema Draft 2020-12 de POL-G2 existe e é fechado em todos os níveis."""
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["additionalProperties"] is False
    assert schema["properties"]["schema"]["const"] == POL_G2_EVIDENCE_SCHEMA
    assert schema["properties"]["artifact_kind"]["const"] == "measurement"
    assert schema["properties"]["counts_as_forecast"]["const"] is False
    assert "trusted_base_manifest" in schema["required"]
    assert schema["properties"]["trusted_base_manifest"] == {
        "$ref": "./trusted-base-manifest.v1.schema.json"
    }
    assert schema["properties"]["dimensions"]["additionalProperties"] is False
    assert set(schema["properties"]["dimensions"]["required"]) == set(POL_G2_REQUIRED_DIMENSIONS)
    assert schema["properties"]["measurement_instrument"]["additionalProperties"] is False
    assert set(schema["properties"]["measurement_instrument"]["required"]) == {
        "instrument_id",
        "source_uri",
        "methodology",
        "cadence_days",
        "unit",
        "uncertainty_bps",
        "collection_window_utc",
    }
    # Garante re-export enxuto de compatibilidade em viability_observatory.py apontando para o módulo canônico.
    assert vo.EconomicRegimeKind is EconomicRegimeKind
    assert vo.MeasurementInstrument is MeasurementInstrument
    assert vo.EconomicRegimeObservation is EconomicRegimeObservation
    assert vo.PoliticalEconomyRegimeError is PoliticalEconomyRegimeError
    assert vo.identify_economic_regime_pol_g2 is identify_economic_regime_pol_g2


def _make_valid_tcb_manifest(**overrides: Any) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "schema": "arkhe-trusted-base-manifest/v1",
        "gate_id": "POL-G2",
        "source_hash": VALID_WORKLOAD_ID,
        "binary_hash": VALID_TCB_MANIFEST_SHA256,
        "proof_hash": VALID_WORKLOAD_ID,
        "compiler_version": "python-3.12.3",
        "trusted_keys": [
            {
                "key_id": "observatory-cosign-key-01",
                "algorithm": "cosign-oidc-ecdsa-p256",
                "public_key_sha256": VALID_WORKLOAD_ID,
            }
        ],
        "tau_classification": "DERIVADO",
    }
    manifest.update(overrides)
    return manifest


def _build_signed_evidence_bundle(
    obs: EconomicRegimeObservation,
    bundle_dir: Path,
    *,
    filename: str = "pol-g2-evidence.json",
    overrides: dict[str, Any] | None = None,
    include_tcb: bool = True,
) -> Path:
    """Constrói um pacote assinado compatível com scripts/verify_release_evidence.py."""
    import base64

    payload: dict[str, Any] = {
        "schema": POL_G2_EVIDENCE_SCHEMA,
        "authority": False,
        "gate": "political_economy_regime",
        "gate_code": "POL-G2",
        "artifact_kind": obs.artifact_kind,
        "counts_as_forecast": obs.counts_as_forecast,
        "release_tag": "v0.1.0-rc.1",
        "commit_sha": VALID_COMMIT_SHA,
        "ci_run_id": "99887771",
        "synthetic": False,
        "observation_id": obs.observation_id,
        "regime_kind": obs.regime_kind.value,
        "dimensions": obs.dimensions,
        "measurement_instrument": obs.instrument.to_canonical_dict(),
        "source_artifact_digests": list(obs.source_artifact_digests),
        "observation_digest": obs.observation_digest,
        "observed_at_utc": obs.observed_at_utc,
        "executed_at_utc": "2026-12-20T12:05:00Z",
    }
    if include_tcb:
        payload["trusted_base_manifest"] = _make_valid_tcb_manifest()
    if overrides:
        payload.update(overrides)

    canonical_bytes = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    payload_sha256 = hashlib.sha256(canonical_bytes).hexdigest()

    cosign_name = f"{filename}.sigstore.json"
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": filename, "digest": {"sha256": payload_sha256}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {},
    }
    cosign_bundle = {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"certificate": {"rawBytes": ""}},
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(json.dumps(statement).encode("utf-8")).decode("ascii"),
            "signatures": [],
        },
    }
    (bundle_dir / cosign_name).write_text(json.dumps(cosign_bundle), encoding="utf-8")

    payload["signature"] = {
        "schema": "arkhe-evidence-signature/v1",
        "signature_scheme": "cosign-oidc-bundle-v0.3",
        "payload_sha256": payload_sha256,
        "signer_identity": "economist@independent-observatory.org",
        "signed_at_utc": "2026-12-20T12:06:00Z",
        "git_commit": VALID_COMMIT_SHA,
        "workload_id": VALID_WORKLOAD_ID,
        "trusted_base_manifest_sha256": VALID_TCB_MANIFEST_SHA256,
        "oidc_issuer": "https://token.actions.githubusercontent.com",
        "certificate_identity": "economist@independent-observatory.org",
        "cosign_bundle_path": cosign_name,
    }
    bundle_path = bundle_dir / filename
    bundle_path.write_text(json.dumps(payload), encoding="utf-8")
    return bundle_path


def test_pol_g2_offline_verifier_integration_accepts_valid_and_rejects_tampered(
    tmp_path: Path,
) -> None:
    """Valida integração ponta a ponta com scripts/verify_release_evidence.py em processo TCB isolado."""
    obs = identify_economic_regime_pol_g2(
        observation_id="obs-pol-g2-verifier-01",
        dimensions=_make_valid_dimensions(),
        instrument=_make_valid_instrument(),
        observed_at_utc=VALID_OBSERVED_AT_UTC,
    )
    valid_path = _build_signed_evidence_bundle(obs, tmp_path, filename="valid-pol-g2.json")

    proc_ok = subprocess.run(
        [sys.executable, str(VERIFIER_SCRIPT), "--bundle", str(valid_path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    report_ok = json.loads(proc_ok.stdout)
    assert proc_ok.returncode == 0, report_ok
    assert report_ok["ok"] is True
    assert report_ok["gate"] == "political_economy_regime"
    assert report_ok["gate_id"] == "POL-G2"
    assert report_ok["trusted_base_manifest_verified"] is True

    # Ausência de trusted_base_manifest deve falhar fechado no verificador offline.
    no_tcb_path = _build_signed_evidence_bundle(
        obs,
        tmp_path,
        filename="missing-tcb-pol-g2.json",
        include_tcb=False,
    )
    proc_no_tcb = subprocess.run(
        [sys.executable, str(VERIFIER_SCRIPT), "--bundle", str(no_tcb_path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    report_no_tcb = json.loads(proc_no_tcb.stdout)
    assert proc_no_tcb.returncode == 1
    assert report_no_tcb["ok"] is False
    assert "EVIDENCE_TCB_MANIFEST_MISSING" in report_no_tcb["error_codes"]

    # trusted_base_manifest com gate_id divergente deve falhar fechado.
    bad_tcb_gate_path = _build_signed_evidence_bundle(
        obs,
        tmp_path,
        filename="bad-tcb-gate-pol-g2.json",
        overrides={"trusted_base_manifest": _make_valid_tcb_manifest(gate_id="POL-G1")},
    )
    proc_bad_tcb = subprocess.run(
        [sys.executable, str(VERIFIER_SCRIPT), "--bundle", str(bad_tcb_gate_path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    report_bad_tcb = json.loads(proc_bad_tcb.stdout)
    assert proc_bad_tcb.returncode == 1
    assert report_bad_tcb["ok"] is False
    assert "EVIDENCE_TCB_GATE_ID_MISMATCH" in report_bad_tcb["error_codes"]

    # Schema legado do PR #2088 deve ser rejeitado como não suportado.
    legacy_path = _build_signed_evidence_bundle(
        obs,
        tmp_path,
        filename="legacy-schema-pol-g2.json",
        overrides={"schema": "arkhe-evidence-political-economy-regime/v1"},
        include_tcb=False,
    )
    proc_legacy = subprocess.run(
        [sys.executable, str(VERIFIER_SCRIPT), "--bundle", str(legacy_path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    report_legacy = json.loads(proc_legacy.stdout)
    assert proc_legacy.returncode == 1
    assert report_legacy["ok"] is False
    assert "EVIDENCE_SCHEMA_UNSUPPORTED" in report_legacy["error_codes"]

    # Forecast disfarçado deve falhar fechado no verificador offline.
    bad_forecast_path = _build_signed_evidence_bundle(
        obs,
        tmp_path,
        filename="bad-forecast-pol-g2.json",
        overrides={"artifact_kind": "forecast", "counts_as_forecast": True},
    )
    proc_bad = subprocess.run(
        [sys.executable, str(VERIFIER_SCRIPT), "--bundle", str(bad_forecast_path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    report_bad = json.loads(proc_bad.stdout)
    assert proc_bad.returncode == 1
    assert report_bad["ok"] is False
    assert "EVIDENCE_POL_G2_FORECAST_MASQUERADE_FORBIDDEN" in report_bad["error_codes"]

    # Digest adulterado deve falhar fechado no verificador offline.
    tampered_path = _build_signed_evidence_bundle(
        obs,
        tmp_path,
        filename="tampered-digest-pol-g2.json",
        overrides={"observation_digest": "f" * 64},
    )
    proc_tampered = subprocess.run(
        [sys.executable, str(VERIFIER_SCRIPT), "--bundle", str(tampered_path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    report_tampered = json.loads(proc_tampered.stdout)
    assert proc_tampered.returncode == 1
    assert report_tampered["ok"] is False
    assert "EVIDENCE_POL_G2_DIGEST_INVALID" in report_tampered["error_codes"]


def test_pol_g2_runtime_canonical_source_is_political_economy_observatory() -> None:
    """Garante que a fonte canônica de POL-G2 é political_economy_observatory com re-exports por identidade."""
    import arkhe_runtime.political_economy_observatory as peo
    import arkhe_runtime.viability_observatory as vo

    canonical_symbols = (
        "POL_G2_SCHEMA_VERSION",
        "POL_G2_EVIDENCE_SCHEMA",
        "POL_G2_REQUIRED_DIMENSIONS",
        "EconomicRegimeKind",
        "MeasurementInstrument",
        "EconomicRegimeObservation",
        "PoliticalEconomyRegimeError",
        "identify_economic_regime_pol_g2",
    )

    assert peo.identify_economic_regime_pol_g2.__module__ == (
        "arkhe_runtime.political_economy_observatory"
    )
    for class_name in (
        "EconomicRegimeKind",
        "MeasurementInstrument",
        "EconomicRegimeObservation",
        "PoliticalEconomyRegimeError",
    ):
        assert getattr(peo, class_name).__module__ == (
            "arkhe_runtime.political_economy_observatory"
        )

    for symbol_name in canonical_symbols:
        assert symbol_name in peo.__all__
        assert symbol_name in vo.__all__
        assert getattr(vo, symbol_name) is getattr(peo, symbol_name)
