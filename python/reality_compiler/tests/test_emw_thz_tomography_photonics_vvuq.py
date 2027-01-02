"""Testes de consumidor e validação fail-closed VVUQ para `emw_thz_tomography_photonics` (Frentes 9–11).

Verifica:
- Mapeamento explícito por frente ao contrato monolítico SSOT em `rafael-arkhe/arkhe-os`
  (`ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1`, cobrindo Frentes 9–11 e `THZ-TP-I01..I06`)
  via `FRONT_TO_CANONICAL_CONTRACT_ID` e `canonical_contract_id_for_front(front)`
  (`resolve_canonical_contract_id`), além de depreciação explícita dos símbolos legados
  do par modular removido;
- Frente 9: bloqueio de confocal cromático como Radon THz-CT, `OPTICAL_LSPR`/`OPTICAL_SPP`
  em metais THz, lentes difrativas planares/meta-guias como metassuperfícies subwavelength,
  DL-CT (`CNN-PGD`/`X-CTReNet`) sem contenção e prontidão clínica para PoC 2x2 / 780 nm;
- Frente 10: bloqueio de promoção de guias/anéis poliméricos THz `abstract-only` e
  preservação da separação do escopo óptico telecom CPO/TFLN (`3GLRNV1z9q4`);
- Frente 11: bloqueio de promoção de simulação `abstract-only` de QCL THz VO2 (~41 GHz DBR /
  ~9 GHz VO2) a epitaxia fabricada, temperatura ambiente ou qualificação `H4+`;
- Anti-laundering (`FORBIDDEN_PROMOTION_SOURCES`, numérico-vs-numérico, tokens de solver em
  experimento) e verificação AST de zero `assert` no módulo de produção (seguro sob `-O`).
"""

from __future__ import annotations

import ast
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

_PYTHON_ROOT = str(Path(__file__).resolve().parents[2])
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

import reality_compiler.emw_thz_tomography_photonics_contracts as thz_contracts_mod  # noqa: E402
from reality_compiler.emw_thz_tomography_photonics_contracts import (  # noqa: E402
    EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID,
    EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_IDS,
    EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID,
    FRONT_9_NARRATIVE_REVIEW_ENVELOPE,
    FRONT_10_POLYMER_ABSTRACT_ONLY_ENVELOPE,
    FRONT_11_VO2_QCL_ABSTRACT_SIM_ENVELOPE,
    FRONT_TO_CANONICAL_CONTRACT_ID,
    ThzMetasurfaceTomographyEnvelope,
    ThzPolymerWaveguideEnvelope,
    ThzTomographyPhotonicsArtifact,
    ThzTomographyPhotonicsBackend,
    ThzTomographyPhotonicsFront,
    ThzTomographyPhotonicsMapperProtocol,
    ThzTomographyPhotonicsValidator,
    ThzTomographyPhotonicsValidatorProtocol,
    ThzTomographyPhotonicsVvuqVerdict,
    Vo2TunedThzQclEnvelope,
    canonical_contract_id_for_front,
    resolve_canonical_contract_id,
    sha256_jcs_digest,
)
from reality_compiler.ir_contracts import (  # noqa: E402
    FORBIDDEN_PROMOTION_SOURCES,
    CalibrationMetadata,
    DataOrigin,
    DimensionalMismatchError,
    EpistemicCategory,
    EpistemicLaunderingError,
    EpistemicMaturity,
    ObservationGateway,
    OntologyValidationError,
)


def _make_front9_review_artifact(
    *,
    artifact_id: str = "thz-tomo-f9-review-01",
    envelope: ThzMetasurfaceTomographyEnvelope | None = None,
) -> ThzTomographyPhotonicsArtifact:
    return ThzTomographyPhotonicsArtifact(
        artifact_id=artifact_id,
        front=ThzTomographyPhotonicsFront.FRONT_9_THZ_METASURFACE_TOMOGRAPHY,
        backend=ThzTomographyPhotonicsBackend.NARRATIVE_REVIEW_SYNTHESIS,
        origin=DataOrigin.THEORETICAL,
        epistemic_category=EpistemicCategory.MODEL,
        maturity=EpistemicMaturity.TESTED,
        envelope=envelope or FRONT_9_NARRATIVE_REVIEW_ENVELOPE,
        source_id="narrative-review-thz-metasurface-2026",
        reference_id="REF-THZ-METASURFACE-TOMOGRAPHY-REVIEW-2026",
    )


def _make_front9_exp_artifact(
    *,
    artifact_id: str = "thz-tomo-f9-exp-01",
    metric_value: float = 1.02,
    metric_unit: str = "THz",
    source_id: str = "lab-menlo-terak15-thz-ct",
) -> ThzTomographyPhotonicsArtifact:
    env = ThzMetasurfaceTomographyEnvelope(
        structure_class="METALLIC_THZ",
        material_system="Au-Polyimide-THz",
        optical_element_taxonomy="SUBWAVELENGTH_META_ATOM_METASURFACE",
        claimed_as_subwavelength_metasurface=True,
        resonance_mechanism="SPOOF_SPP",
        f_min_thz=0.4,
        f_max_thz=1.6,
        physical_acquisition_mode="RADON_THZ_CT",
        claimed_modality="RADON_THZ_CT",
        demonstration_scope="QUALIFIED_MULTI_ANGLE_THZ_CT",
        clinical_or_industrial_ct_ready=True,
        dl_reconstruction_used=False,
        dl_architecture_family="NONE",
        dl_uncertainty_quantification_present=False,
        dl_ood_detection_enabled=False,
        dl_physics_consistency_enforced=False,
        dl_human_in_the_loop_required=False,
        dl_hallucination_risk_disclosed=False,
        metric_name="center_frequency_thz",
        metric_value=metric_value,
        metric_uncertainty=0.04,
        metric_unit=metric_unit,
    )
    return ThzTomographyPhotonicsArtifact(
        artifact_id=artifact_id,
        front=ThzTomographyPhotonicsFront.FRONT_9_THZ_METASURFACE_TOMOGRAPHY,
        backend=ThzTomographyPhotonicsBackend.THZ_TDS_TOMOGRAPHY_EXPERIMENTAL,
        origin=DataOrigin.EXPERIMENT,
        epistemic_category=EpistemicCategory.OBSERVATION,
        maturity=EpistemicMaturity.IMPLEMENTED,
        envelope=env,
        source_id=source_id,
        reference_id="REF-ARKHE-THZ-RADON-CT-LAB-2026",
        sample_fabrication_id="FAB-HRSI-METASURFACE-2026-09A",
        observed_at_utc="2026-12-31T10:00:00Z",
        calibration=CalibrationMetadata(
            instrument_id="menlo-terak15-gold-mirror-09",
            calibrated_at_utc="2026-12-31T09:00:00Z",
            certificate_ref="cert-thz-tomo-2026-009",
        ),
    )


def _make_front10_abstract_artifact(
    *,
    artifact_id: str = "thz-poly-f10-abstract-01",
    envelope: ThzPolymerWaveguideEnvelope | None = None,
) -> ThzTomographyPhotonicsArtifact:
    return ThzTomographyPhotonicsArtifact(
        artifact_id=artifact_id,
        front=ThzTomographyPhotonicsFront.FRONT_10_THZ_POLYMER_WAVEGUIDE_RING,
        backend=ThzTomographyPhotonicsBackend.ABSTRACT_ONLY_SUMMARY,
        origin=DataOrigin.THEORETICAL,
        epistemic_category=EpistemicCategory.MODEL,
        maturity=EpistemicMaturity.TESTED,
        envelope=envelope or FRONT_10_POLYMER_ABSTRACT_ONLY_ENVELOPE,
        source_id="abstract-only-polymer-ring-2026",
        reference_id="ABSTRACT-ONLY-THZ-POLYMER-RING-2026",
    )


def _make_front10_exp_artifact(
    *,
    artifact_id: str = "thz-poly-f10-exp-01",
    metric_value: float = 0.58,
) -> ThzTomographyPhotonicsArtifact:
    env = ThzPolymerWaveguideEnvelope(
        polymer_material="TOPAS-COC",
        structure_type="HIGH_Q_POLYMER_RING_RESONATOR",
        bibliographic_completeness="INDEPENDENT_LAB_REPORT",
        f_min_thz=0.25,
        f_max_thz=0.90,
        q_factor_measured=1450.0,
        insertion_loss_db_per_cm=0.42,
        tuning_range_ghz=12.5,
        raw_spectra_archived=True,
        fabrication_tolerance_um=8.0,
        thz_component_ready=True,
        optical_telecom_cpo_tfln_scope_claimed=False,
        metric_name="center_frequency_thz",
        metric_value=metric_value,
        metric_uncertainty=0.03,
        metric_unit="THz",
    )
    return ThzTomographyPhotonicsArtifact(
        artifact_id=artifact_id,
        front=ThzTomographyPhotonicsFront.FRONT_10_THZ_POLYMER_WAVEGUIDE_RING,
        backend=ThzTomographyPhotonicsBackend.THZ_TDS_WAVEGUIDE_EXPERIMENTAL,
        origin=DataOrigin.EXPERIMENT,
        epistemic_category=EpistemicCategory.OBSERVATION,
        maturity=EpistemicMaturity.IMPLEMENTED,
        envelope=env,
        source_id="lab-menlo-terak15-polymer-wg",
        reference_id="REF-ARKHE-THZ-POLYMER-LAB-2026",
        sample_fabrication_id="FAB-TOPAS-RING-2026-10A",
        observed_at_utc="2026-12-31T11:00:00Z",
        calibration=CalibrationMetadata(
            instrument_id="menlo-terak15-wg-bench-10",
            calibrated_at_utc="2026-12-31T10:00:00Z",
            certificate_ref="cert-thz-poly-2026-010",
        ),
    )


def _make_front11_sim_artifact(
    *,
    artifact_id: str = "thz-qcl-f11-sim-01",
    envelope: Vo2TunedThzQclEnvelope | None = None,
) -> ThzTomographyPhotonicsArtifact:
    return ThzTomographyPhotonicsArtifact(
        artifact_id=artifact_id,
        front=ThzTomographyPhotonicsFront.FRONT_11_VO2_TUNED_THZ_QCL,
        backend=ThzTomographyPhotonicsBackend.ABSTRACT_ONLY_NUMERICAL_SIMULATION,
        origin=DataOrigin.SIMULATION,
        epistemic_category=EpistemicCategory.PREDICTION,
        maturity=EpistemicMaturity.TESTED,
        envelope=envelope or FRONT_11_VO2_QCL_ABSTRACT_SIM_ENVELOPE,
        source_id="comsol-fem-vo2-qcl-abstract-sim",
        reference_id="ABSTRACT-ONLY-VO2-THZ-QCL-2026",
    )


def _make_front11_exp_artifact(
    *,
    artifact_id: str = "thz-qcl-f11-exp-01",
    vo2_continuous_tuning_ghz: float = 8.4,
) -> ThzTomographyPhotonicsArtifact:
    env = Vo2TunedThzQclEnvelope(
        bibliographic_completeness="INDEPENDENT_LAB_REPORT",
        f_min_thz=2.96,
        f_max_thz=3.04,
        asymmetric_dbr_discrete_tuning_ghz=39.5,
        second_order_grating_output_coupler=True,
        vo2_continuous_tuning_ghz=vo2_continuous_tuning_ghz,
        epitaxy_fabricated=True,
        epitaxy_wafer_id="WAFER-MBE-GAAS-QCL-2026-11B",
        operating_temperature_k=45.0,
        room_temperature_claimed=False,
        smsr_measured_db=26.5,
        electrical_switching_hysteresis_characterized=True,
        thermal_runaway_bounded=True,
        h4_plus_hardware_qualified=True,
        metric_name="vo2_continuous_tuning_ghz",
        metric_value=vo2_continuous_tuning_ghz,
        metric_uncertainty=0.3,
        metric_unit="GHz",
    )
    return ThzTomographyPhotonicsArtifact(
        artifact_id=artifact_id,
        front=ThzTomographyPhotonicsFront.FRONT_11_VO2_TUNED_THZ_QCL,
        backend=ThzTomographyPhotonicsBackend.CRYOGENIC_QCL_FTIR_EXPERIMENTAL,
        origin=DataOrigin.EXPERIMENT,
        epistemic_category=EpistemicCategory.OBSERVATION,
        maturity=EpistemicMaturity.IMPLEMENTED,
        envelope=env,
        source_id="lab-bruker-vertex80v-cryo-qcl",
        reference_id="REF-ARKHE-VO2-QCL-CRYO-LAB-2026",
        sample_fabrication_id="FAB-GAAS-ALGAAS-QCL-VO2-2026-11",
        observed_at_utc="2026-12-31T12:00:00Z",
        calibration=CalibrationMetadata(
            instrument_id="bruker-vertex80v-cryo-ftir-11",
            calibrated_at_utc="2026-12-31T11:00:00Z",
            certificate_ref="cert-thz-qcl-2026-011",
        ),
    )


# ---------------------------------------------------------------------------
# Teste consumidor obrigatório (Guardrail Mecânico — PR C)
# ---------------------------------------------------------------------------


def test_front_to_canonical_contract_id_matches_arkhe_os_ssot() -> None:
    """Garante paridade por frente com o contrato monolítico SSOT em `arkhe-os`."""
    assert EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID == "ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1"
    assert EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_IDS == ("ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1",)
    assert set(FRONT_TO_CANONICAL_CONTRACT_ID.keys()) == set(ThzTomographyPhotonicsFront)

    # Símbolos legados do par modular removido não constam em __all__ e emitem DeprecationWarning
    for legacy_symbol in (
        "EMW_THZ_TOMOGRAPHY_CONTRACT_ID",
        "EMW_THZ_WAVEGUIDE_QCL_CONTRACT_ID",
    ):
        assert legacy_symbol not in thz_contracts_mod.__all__
        with pytest.warns(DeprecationWarning, match=legacy_symbol):
            deprecated_value = getattr(thz_contracts_mod, legacy_symbol)
        assert deprecated_value == EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID

    # Mapa deve ser imutável (MappingProxyType)
    with pytest.raises(TypeError):
        FRONT_TO_CANONICAL_CONTRACT_ID[
            ThzTomographyPhotonicsFront.FRONT_9_THZ_METASURFACE_TOMOGRAPHY
        ] = "mutated"  # type: ignore[index]

    # Lookup fail-closed para chaves inválidas ou strings brutas
    with pytest.raises(OntologyValidationError):
        canonical_contract_id_for_front("front_inexistente")  # type: ignore[arg-type]
    with pytest.raises(OntologyValidationError):
        resolve_canonical_contract_id("front_9_thz_metasurface_tomography")  # type: ignore[arg-type]

    validator = ThzTomographyPhotonicsValidator()
    cases = (
        (
            ThzTomographyPhotonicsFront.FRONT_9_THZ_METASURFACE_TOMOGRAPHY,
            EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID,
            _make_front9_review_artifact(),
            _make_front9_exp_artifact(),
            0.2,
        ),
        (
            ThzTomographyPhotonicsFront.FRONT_10_THZ_POLYMER_WAVEGUIDE_RING,
            EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID,
            _make_front10_abstract_artifact(),
            _make_front10_exp_artifact(),
            0.2,
        ),
        (
            ThzTomographyPhotonicsFront.FRONT_11_VO2_TUNED_THZ_QCL,
            EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID,
            _make_front11_sim_artifact(),
            _make_front11_exp_artifact(),
            1.0,
        ),
    )

    for front, expected_contract_id, num_artifact, exp_artifact, max_delta in cases:
        assert canonical_contract_id_for_front(front) == expected_contract_id
        assert resolve_canonical_contract_id(front) == expected_contract_id

        num_node = validator.to_physical_measurement_node(num_artifact)
        exp_node = validator.to_physical_measurement_node(exp_artifact)
        assert json.loads(num_node.metadata_jcs)["contract_id"] == expected_contract_id
        assert json.loads(exp_node.metadata_jcs)["contract_id"] == expected_contract_id

        res = validator.compare_numerical_vs_experimental(
            num_artifact,
            exp_artifact,
            max_metric_delta=max_delta,
        )
        assert res.verdict is ThzTomographyPhotonicsVvuqVerdict.CONSISTENT_WITHIN_ENVELOPE
        base_payload = {
            "profile_id": EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID,
            "contract_id": expected_contract_id,
            "numerical_artifact_id": num_artifact.artifact_id,
            "experimental_artifact_id": exp_artifact.artifact_id,
            "front": front.value,
            "numerical_backend": num_artifact.backend.value,
            "experimental_backend": exp_artifact.backend.value,
            "metric_name": res.metric_name,
            "metric_unit": res.metric_unit,
            "metric_delta": res.metric_delta,
            "combined_metric_uncertainty": res.combined_metric_uncertainty,
            "effective_tolerance": res.effective_tolerance,
            "verdict": res.verdict.value,
            "reasons": list(res.reasons),
        }
        assert res.comparison_digest_sha256 == sha256_jcs_digest(base_payload)

    # Quando o checkout irmão `arkhe-os` existir localmente, confirma paridade direta com o SSOT em disco
    sibling_contracts_dir = Path(__file__).resolve().parents[4] / "arkhe-os" / "docs" / "contracts"
    if sibling_contracts_dir.is_dir():
        for contract_id in EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_IDS:
            schema_path = sibling_contracts_dir / f"{contract_id}.json"
            assert schema_path.is_file(), f"Contrato SSOT ausente em arkhe-os: {schema_path}"
            schema_doc = json.loads(schema_path.read_text(encoding="utf-8"))
            assert schema_doc["x-arkhe-contract"]["contract_id"] == contract_id
            assert schema_doc["properties"]["contract_id"]["const"] == contract_id
        for removed_name in (
            "ARKHE-EMW-THZ-TOMOGRAPHY-v0.1.json",
            "ARKHE-EMW-THZ-WAVEGUIDE-QCL-v0.1.json",
        ):
            assert not (sibling_contracts_dir / removed_name).exists(), (
                f"Contrato modular removido não deve coexistir em arkhe-os: {removed_name}"
            )


# ---------------------------------------------------------------------------
# Testes de domínio fail-closed (Frentes 9, 10 e 11)
# ---------------------------------------------------------------------------


def test_front9_rejects_confocal_as_radon_optical_lspr_and_unbounded_dl_ct() -> None:
    """Rejeita violações físicas e epistêmicas da Frente 9."""
    validator = ThzTomographyPhotonicsValidator()

    # Confocal cromático como RADON_THZ_CT
    bad_confocal = ThzMetasurfaceTomographyEnvelope(
        **{
            **FRONT_9_NARRATIVE_REVIEW_ENVELOPE.__dict__,
            "physical_acquisition_mode": "CHROMATIC_CONFOCAL_DEPTH_SECTIONING",
            "claimed_modality": "RADON_THZ_CT",
        }
    )
    with pytest.raises(OntologyValidationError, match="THZ-TP-I02"):
        validator.validate_artifact(_make_front9_review_artifact(envelope=bad_confocal))

    # OPTICAL_LSPR em estrutura metálica THz
    bad_lspr = ThzMetasurfaceTomographyEnvelope(
        **{
            **FRONT_9_NARRATIVE_REVIEW_ENVELOPE.__dict__,
            "structure_class": "METALLIC_THZ",
            "resonance_mechanism": "OPTICAL_LSPR",
        }
    )
    with pytest.raises(OntologyValidationError, match="THZ-TP-I01"):
        validator.validate_artifact(_make_front9_review_artifact(envelope=bad_lspr))

    # DL-CT (X-CTReNet) sem quantificação de incerteza
    bad_dl = ThzMetasurfaceTomographyEnvelope(
        **{
            **FRONT_9_NARRATIVE_REVIEW_ENVELOPE.__dict__,
            "dl_architecture_family": "X_CTRENET",
            "dl_uncertainty_quantification_present": False,
        }
    )
    with pytest.raises(OntologyValidationError, match="THZ-TP-I03"):
        validator.validate_artifact(_make_front9_review_artifact(envelope=bad_dl))


def test_front10_and_front11_reject_abstract_only_promotions_and_cpo_encroachment() -> None:
    """Rejeita promoção abstract-only nas Frentes 10–11 e invasão do escopo CPO/TFLN."""
    validator = ThzTomographyPhotonicsValidator()

    # Frente 10: abstract-only com thz_component_ready=True
    bad_poly_ready = ThzPolymerWaveguideEnvelope(
        **{**FRONT_10_POLYMER_ABSTRACT_ONLY_ENVELOPE.__dict__, "thz_component_ready": True}
    )
    with pytest.raises(EpistemicLaunderingError, match="THZ-TP-I04"):
        validator.validate_artifact(_make_front10_abstract_artifact(envelope=bad_poly_ready))

    # Frente 10: invasão do escopo óptico telecom CPO/TFLN
    bad_poly_cpo = ThzPolymerWaveguideEnvelope(
        **{
            **FRONT_10_POLYMER_ABSTRACT_ONLY_ENVELOPE.__dict__,
            "optical_telecom_cpo_tfln_scope_claimed": True,
        }
    )
    with pytest.raises(OntologyValidationError, match="THZ-TP-I05"):
        validator.validate_artifact(_make_front10_abstract_artifact(envelope=bad_poly_cpo))

    # Frente 11: simulação abstract-only de QCL VO2 promovida a H4+
    bad_qcl_h4 = Vo2TunedThzQclEnvelope(
        **{**FRONT_11_VO2_QCL_ABSTRACT_SIM_ENVELOPE.__dict__, "h4_plus_hardware_qualified": True}
    )
    with pytest.raises(EpistemicLaunderingError, match="THZ-TP-I04"):
        validator.validate_artifact(_make_front11_sim_artifact(envelope=bad_qcl_h4))


def test_anti_laundering_promotion_vvuq_and_zero_assert_in_production_module() -> None:
    """Verifica promoção controlada, bloqueio numérico-vs-numérico, protocolos e 0 `assert`."""
    validator = ThzTomographyPhotonicsValidator()
    assert isinstance(validator, ThzTomographyPhotonicsMapperProtocol)
    assert isinstance(validator, ThzTomographyPhotonicsValidatorProtocol)

    # Promoção experimental legítima com RawObservationRecord
    exp_f11 = _make_front11_exp_artifact()
    gateway = ObservationGateway()
    obs = gateway.ingest(
        source_id=exp_f11.source_id,
        payload=exp_f11.envelope.to_physical_measurement_payload(),
        observed_at_utc=datetime(2026, 12, 31, 12, 0, tzinfo=UTC),
    )
    promoted = validator.promote_to_empirical_evidence(exp_f11, observation_record=obs)
    assert promoted.category is EpistemicCategory.EVIDENCE
    assert (
        json.loads(promoted.metadata_jcs)["contract_id"] == EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID
    )

    # Rejeita promoção de artefatos numéricos/abstract-only e FORBIDDEN_PROMOTION_SOURCES
    with pytest.raises(EpistemicLaunderingError):
        validator.promote_to_empirical_evidence(
            _make_front11_sim_artifact(), observation_record=obs
        )

    for forbidden_cat in FORBIDDEN_PROMOTION_SOURCES:
        bad_cat = ThzTomographyPhotonicsArtifact(
            **{**exp_f11.__dict__, "epistemic_category": forbidden_cat}
        )
        with pytest.raises(EpistemicLaunderingError):
            validator.promote_to_empirical_evidence(bad_cat, observation_record=obs)

    # Rejeita numérico-vs-numérico e unidade incompatível na comparação VVUQ
    f9_num = _make_front9_review_artifact()
    with pytest.raises(EpistemicLaunderingError, match="numérico-vs-numérico"):
        validator.compare_numerical_vs_experimental(f9_num, _make_front9_review_artifact())

    f9_exp_ghz = _make_front9_exp_artifact(metric_unit="GHz")
    with pytest.raises(DimensionalMismatchError):
        validator.compare_numerical_vs_experimental(f9_num, f9_exp_ghz)

    # Verificação AST de 0 `assert` no módulo de produção
    module_path = Path(__file__).resolve().parents[1] / "emw_thz_tomography_photonics_contracts.py"
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == []
