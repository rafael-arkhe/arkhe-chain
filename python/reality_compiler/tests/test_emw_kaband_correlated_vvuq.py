"""Testes de consumidor e validação fail-closed VVUQ para o perfil `emw_kaband_correlated_phases`.

Verifica:
- Frente 5 (Antena MTM Banda Ka, doi:10.3390/s25113545): banda [26.5, 40.0] GHz,
  passividade (|S11|^2 + |S21|^2 <= 1, VSWR >= 1, ganho <= diretividade, S11 <= 0 dB),
  bloqueio de promoção de CST/HFSS/FEM/FDTD para câmara/VNA com particulado real e
  exigência de `real_particulate_reference_lot` não-placeholder em evidência experimental;
- Frente 6 (Altermagnetos C4 sem espelhos, arXiv:2612.45355v1): `mirror_planes_absent=True`,
  `c4t_symmetry_protected=True`, `|M_net| <= 0.05 mu_B/f.u.`, diretores nemáticos em [0, 180)
  e bloqueio de promoção de DFT/tight-binding/teoria para ARPES/INS em monocristal;
- Frente 7 (CDW histerética em grafeno romboédrico hexacamada, arXiv:2612.47233v1):
  `N=6`, `T <= T_c` (`7.6 K`, regime criogênico `<= 20 K`), declaração obrigatória da
  omissão de FM competitivo / superestimação de `B_perp = 7.4 T`,
  `room_temperature_device_ready=False` e bloqueio de promoção de GL/SK/DFT para
  STM/nanoARPES/Raman;
- Bloqueio de todas as origens não-experimentais, `FORBIDDEN_PROMOTION_SOURCES`, spoofing
  de origem/backend, metadados sintéticos ocultos e comparação VVUQ numérico-vs-numérico;
- Verificação AST de zero `assert` em `emw_kaband_correlated_contracts.py` (seguro sob `-O`).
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

from reality_compiler import emw_kaband_correlated_contracts as emw_kaband_module  # noqa: E402
from reality_compiler.emw_kaband_correlated_contracts import (  # noqa: E402
    CDW_REFERENCE_B_PERP_T,
    CDW_REFERENCE_LAMBDA_Q,
    CDW_REFERENCE_QX_RECIPROCAL,
    CDW_REFERENCE_TC_K,
    DIM_FREQUENCY,
    DIM_TEMPERATURE,
    EMW_CORRELATED_PHASES_CONTRACT_ID,
    EMW_KABAND_CORRELATED_CONTRACT_IDS,
    EMW_KABAND_CORRELATED_PROFILE_ID,
    EMW_KABAND_MTM_ANTENNA_CONTRACT_ID,
    FRONT_TO_CANONICAL_CONTRACT_ID,
    HASSAN_2025_KA_BAND_MTM_CST_ENVELOPE,
    HASSAN_2025_SENSORS_DOI,
    HEXALAYER_GRAPHENE_LAYERS,
    MAZUMDAR_2026_ALPHA_MNO2_THEORY_ENVELOPE,
    MAZUMDAR_2026_ARXIV_ID,
    PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
    YAN_2026_ARXIV_ID,
    YAN_2026_HEXALAYER_CDW_GL_SK_DFT_ENVELOPE,
    C4AltermagnetEnvelope,
    KaBandCorrelatedArtifact,
    KaBandCorrelatedBackend,
    KaBandCorrelatedFront,
    KaBandCorrelatedMapperProtocol,
    KaBandCorrelatedValidator,
    KaBandCorrelatedValidatorProtocol,
    KaBandCorrelatedVvuqVerdict,
    KaBandMtmAntennaEnvelope,
    RhombohedralHexalayerCdwEnvelope,
    canonical_contract_id_for_front,
    resolve_canonical_contract_id,
    sha256_jcs_digest,
)
from reality_compiler.ir_contracts import (  # noqa: E402
    FORBIDDEN_PROMOTION_SOURCES,
    CalibrationMetadata,
    DataOrigin,
    DimensionalMismatchError,
    EdgeRelation,
    EpistemicCategory,
    EpistemicLaunderingError,
    EpistemicMaturity,
    EpistemicParser,
    ObservationGateway,
    OntologyValidationError,
    RealityExtension,
    RealityIREdge,
    RealityIRGraph,
    canonicalize_jcs,
)

# ---------------------------------------------------------------------------
# Fábricas de artefatos canônicos — Frentes 5, 6 e 7
# ---------------------------------------------------------------------------


def _make_front5_sim_artifact(
    *,
    artifact_id: str = "ka-mtm-cst-hassan2025-01",
    backend: KaBandCorrelatedBackend = KaBandCorrelatedBackend.CST_FULL_WAVE,
    origin: DataOrigin = DataOrigin.SIMULATION,
    category: EpistemicCategory = EpistemicCategory.PREDICTION,
    envelope: KaBandMtmAntennaEnvelope | None = None,
    metadata_jcs: str = "{}",
) -> KaBandCorrelatedArtifact:
    return KaBandCorrelatedArtifact(
        artifact_id=artifact_id,
        front=KaBandCorrelatedFront.FRONT_5_KA_BAND_MTM_ANTENNA,
        backend=backend,
        origin=origin,
        epistemic_category=category,
        maturity=EpistemicMaturity.TESTED,
        envelope=envelope or HASSAN_2025_KA_BAND_MTM_CST_ENVELOPE,
        source_id="cst-studio-kaband-mtm-solver",
        reference_id=HASSAN_2025_SENSORS_DOI,
        metadata_jcs=metadata_jcs,
    )


def _make_front5_exp_artifact(
    *,
    artifact_id: str = "ka-mtm-vna-chamber-exp-01",
    origin: DataOrigin = DataOrigin.EXPERIMENT,
    category: EpistemicCategory = EpistemicCategory.OBSERVATION,
    real_particulate_reference_lot: str | None = "NIST-SRM-1648a-PbCdHg-2026",
    resonant_frequency_ghz: float = 32.55,
    metric_value: float | None = None,
    metric_unit: str = "GHz",
    metadata_jcs: str = "{}",
) -> KaBandCorrelatedArtifact:
    resolved_val = resonant_frequency_ghz if metric_value is None else metric_value
    env = KaBandMtmAntennaEnvelope(
        f_low_ghz=27.6,
        f_high_ghz=38.4,
        resonant_frequency_ghz=resonant_frequency_ghz,
        freq_uncertainty_ghz=0.20,
        s11_mag_sq=0.03,
        s21_mag_sq=0.0,
        return_loss_db=-15.2,
        vswr_at_resonance=1.42,
        realized_gain_dbi=4.9,
        directivity_dbi=5.8,
        radiation_efficiency=0.84,
        total_efficiency=0.79,
        metric_name="resonant_frequency_ghz",
        metric_value=resolved_val,
        metric_uncertainty=0.20,
        metric_unit=metric_unit,
        target_toxic_metals=("Pb", "Hg", "Cd"),
        particulate_sensing_medium="aerosol_chamber_real_toxic_metal_particulate",
        real_particulate_reference_lot=real_particulate_reference_lot,
    )
    return KaBandCorrelatedArtifact(
        artifact_id=artifact_id,
        front=KaBandCorrelatedFront.FRONT_5_KA_BAND_MTM_ANTENNA,
        backend=KaBandCorrelatedBackend.ANECHOIC_CHAMBER_VNA_PARTICULATE,
        origin=origin,
        epistemic_category=category,
        maturity=EpistemicMaturity.IMPLEMENTED,
        envelope=env,
        source_id="lab-anechoic-vna-pna-x-40ghz",
        reference_id=HASSAN_2025_SENSORS_DOI,
        observed_at_utc="2026-12-31T08:00:00Z",
        calibration=CalibrationMetadata(
            instrument_id="keysight-pna-x-n5247b-solt-40ghz",
            calibrated_at_utc="2026-12-31T07:00:00Z",
            certificate_ref="cert-vna-kaband-2026-005",
        ),
        metadata_jcs=metadata_jcs,
    )


def _make_front6_theory_artifact(
    *,
    artifact_id: str = "altermagnet-c4-dft-mazumdar2026-01",
    backend: KaBandCorrelatedBackend = KaBandCorrelatedBackend.DFT_BAND_MAGNON,
    origin: DataOrigin = DataOrigin.THEORETICAL,
    category: EpistemicCategory = EpistemicCategory.MODEL,
    envelope: C4AltermagnetEnvelope | None = None,
) -> KaBandCorrelatedArtifact:
    return KaBandCorrelatedArtifact(
        artifact_id=artifact_id,
        front=KaBandCorrelatedFront.FRONT_6_C4_MIRRORLESS_ALTERMAGNET,
        backend=backend,
        origin=origin,
        epistemic_category=category,
        maturity=EpistemicMaturity.TESTED,
        envelope=envelope or MAZUMDAR_2026_ALPHA_MNO2_THEORY_ENVELOPE,
        source_id="vasp-soc-c4-altermagnet-band-magnon",
        reference_id=MAZUMDAR_2026_ARXIV_ID,
    )


def _make_front6_exp_artifact(
    *,
    artifact_id: str = "altermagnet-c4-arpes-exp-01",
    backend: KaBandCorrelatedBackend = KaBandCorrelatedBackend.ARPES_SINGLE_CRYSTAL,
    origin: DataOrigin = DataOrigin.EXPERIMENT,
    category: EpistemicCategory = EpistemicCategory.OBSERVATION,
    electronic_nematic_director_deg: float = 25.0,
    metadata_jcs: str = "{}",
) -> KaBandCorrelatedArtifact:
    env = C4AltermagnetEnvelope(
        material_formula="alpha-MnO2",
        magnetic_space_group="P4_2'/mnm'",
        mirror_planes_absent=True,
        c4t_symmetry_protected=True,
        net_magnetization_mu_b_per_fu=0.01,
        electronic_nematic_director_deg=electronic_nematic_director_deg,
        magnonic_nematic_director_deg=60.5,
        spin_splitting_mev=112.0,
        magnon_chirality_splitting_mev=8.1,
        temperature_k=15.0,
        metric_name="electronic_nematic_director_deg",
        metric_value=electronic_nematic_director_deg,
        metric_uncertainty=1.8,
        metric_unit="deg",
    )
    return KaBandCorrelatedArtifact(
        artifact_id=artifact_id,
        front=KaBandCorrelatedFront.FRONT_6_C4_MIRRORLESS_ALTERMAGNET,
        backend=backend,
        origin=origin,
        epistemic_category=category,
        maturity=EpistemicMaturity.IMPLEMENTED,
        envelope=env,
        source_id="beamline-spin-arpes-single-crystal-01",
        reference_id=MAZUMDAR_2026_ARXIV_ID,
        observed_at_utc="2026-12-31T08:30:00Z",
        calibration=CalibrationMetadata(
            instrument_id="sls-cophee-spin-arpes",
            calibrated_at_utc="2026-12-31T07:30:00Z",
            certificate_ref="cert-arpes-2026-006",
        ),
        metadata_jcs=metadata_jcs,
    )


def _make_front7_theory_artifact(
    *,
    artifact_id: str = "hexalayer-cdw-gl-sk-dft-yan2026-01",
    backend: KaBandCorrelatedBackend = KaBandCorrelatedBackend.GL_MODEL,
    origin: DataOrigin = DataOrigin.THEORETICAL,
    category: EpistemicCategory = EpistemicCategory.MODEL,
    envelope: RhombohedralHexalayerCdwEnvelope | None = None,
) -> KaBandCorrelatedArtifact:
    return KaBandCorrelatedArtifact(
        artifact_id=artifact_id,
        front=KaBandCorrelatedFront.FRONT_7_RHOMBOHEDRAL_HEXALAYER_CDW,
        backend=backend,
        origin=origin,
        epistemic_category=category,
        maturity=EpistemicMaturity.TESTED,
        envelope=envelope or YAN_2026_HEXALAYER_CDW_GL_SK_DFT_ENVELOPE,
        source_id="gl-sk-dft-hexalayer-cdw-solver",
        reference_id=YAN_2026_ARXIV_ID,
    )


def _make_front7_exp_artifact(
    *,
    artifact_id: str = "hexalayer-cdw-stm-cryo-exp-01",
    backend: KaBandCorrelatedBackend = KaBandCorrelatedBackend.STM_CRYO_EXPERIMENTAL,
    origin: DataOrigin = DataOrigin.EXPERIMENT,
    category: EpistemicCategory = EpistemicCategory.OBSERVATION,
    tc_k: float = 7.4,
    temperature_k: float = 4.2,
    metadata_jcs: str = "{}",
) -> KaBandCorrelatedArtifact:
    env = RhombohedralHexalayerCdwEnvelope(
        layer_count=HEXALAYER_GRAPHENE_LAYERS,
        temperature_k=temperature_k,
        critical_temperature_tc_k=tc_k,
        cdw_phase_claimed_active=True,
        hysteretic_switching_claimed=True,
        critical_b_perp_t=6.2,
        electron_phonon_coupling_lambda_q=CDW_REFERENCE_LAMBDA_Q,
        supercell_wavevector_qx_reciprocal=CDW_REFERENCE_QX_RECIPROCAL,
        competing_fm_omitted=False,
        critical_b_perp_overestimation_disclosed=True,
        room_temperature_device_ready=False,
        metric_name="critical_temperature_tc_k",
        metric_value=tc_k,
        metric_uncertainty=0.3,
        metric_unit="K",
    )
    return KaBandCorrelatedArtifact(
        artifact_id=artifact_id,
        front=KaBandCorrelatedFront.FRONT_7_RHOMBOHEDRAL_HEXALAYER_CDW,
        backend=backend,
        origin=origin,
        epistemic_category=category,
        maturity=EpistemicMaturity.IMPLEMENTED,
        envelope=env,
        source_id="lab-cryo-stm-dilution-fridge-01",
        reference_id=YAN_2026_ARXIV_ID,
        observed_at_utc="2026-12-31T09:00:00Z",
        calibration=CalibrationMetadata(
            instrument_id="cernox-ruo2-cryo-stm-head",
            calibrated_at_utc="2026-12-31T08:00:00Z",
            certificate_ref="cert-cryo-stm-2026-007",
        ),
        metadata_jcs=metadata_jcs,
    )


# ---------------------------------------------------------------------------
# Guardrail 1: Bloqueio fail-closed de promoção simulação/teoria -> EVIDENCE
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "artifact",
    [
        _make_front5_sim_artifact(backend=KaBandCorrelatedBackend.CST_FULL_WAVE),
        _make_front5_sim_artifact(backend=KaBandCorrelatedBackend.HFSS_FULL_WAVE),
        _make_front5_sim_artifact(backend=KaBandCorrelatedBackend.FEM_FULL_WAVE),
        _make_front5_sim_artifact(backend=KaBandCorrelatedBackend.FDTD_FULL_WAVE),
        _make_front6_theory_artifact(backend=KaBandCorrelatedBackend.DFT_BAND_MAGNON),
        _make_front6_theory_artifact(backend=KaBandCorrelatedBackend.TIGHT_BINDING_MODEL),
        _make_front6_theory_artifact(backend=KaBandCorrelatedBackend.THEORETICAL_SYMMETRY_MODEL),
        _make_front7_theory_artifact(backend=KaBandCorrelatedBackend.GL_MODEL),
        _make_front7_theory_artifact(backend=KaBandCorrelatedBackend.SK_TIGHT_BINDING),
        _make_front7_theory_artifact(backend=KaBandCorrelatedBackend.DFT_CDW_MODEL),
    ],
)
def test_blocks_numerical_and_theoretical_promotion_to_empirical_evidence_across_fronts_5_to_7(
    artifact: KaBandCorrelatedArtifact,
) -> None:
    """Simulações full-wave (F5), DFT/tight-binding (F6) e GL/SK/DFT (F7) nunca promovem a EVIDENCE."""
    validator = KaBandCorrelatedValidator()
    parser = EpistemicParser()

    # Mapeamento honesto como MODEL/PREDICTION em RealityExtension.PHYSICAL é aceito
    node = validator.to_physical_measurement_node(artifact)
    assert node.extension is RealityExtension.PHYSICAL
    assert node.symbol_type == PHYSICAL_MEASUREMENT_SYMBOL_TYPE
    assert node.origin is artifact.origin
    assert node.category is artifact.epistemic_category

    # Promoção a EVIDENCE experimental falha fail-closed no validador e no EpistemicParser
    with pytest.raises(EpistemicLaunderingError):
        validator.promote_to_empirical_evidence(artifact)

    with pytest.raises(EpistemicLaunderingError):
        parser.promote_node(node, EpistemicCategory.EVIDENCE)


# ---------------------------------------------------------------------------
# Testes negativos físicos — Frente 5 (Antena MTM Banda Ka)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"f_low_ghz": 24.0},  # abaixo de 26.5 GHz
        {"f_high_ghz": 42.0},  # acima de 40.0 GHz
        {"f_low_ghz": 35.0, "f_high_ghz": 30.0},  # f_high <= f_low
        {"resonant_frequency_ghz": 39.5},  # fora de [27.5, 38.5]
        {"s11_mag_sq": 0.65, "s21_mag_sq": 0.45},  # |S11|^2 + |S21|^2 > 1
        {"return_loss_db": 0.5},  # return_loss_db > 0 dB (não-passivo)
        {"vswr_at_resonance": 0.95},  # VSWR < 1
        {"realized_gain_dbi": 6.5, "directivity_dbi": 6.0},  # ganho > diretividade
        {"radiation_efficiency": 0.80, "total_efficiency": 0.85},  # total > radiation
    ],
)
def test_front5_rejects_ka_band_and_passivity_violations(overrides: dict[str, object]) -> None:
    """Rejeita violações de banda Ka [26.5, 40.0] GHz e passividade eletromagnética na Frente 5."""
    base: dict[str, object] = {
        "f_low_ghz": 27.5,
        "f_high_ghz": 38.5,
        "resonant_frequency_ghz": 32.4,
        "freq_uncertainty_ghz": 0.15,
        "s11_mag_sq": 0.02,
        "s21_mag_sq": 0.0,
        "return_loss_db": -17.0,
        "vswr_at_resonance": 1.33,
        "realized_gain_dbi": 5.2,
        "directivity_dbi": 6.0,
        "radiation_efficiency": 0.88,
        "total_efficiency": 0.83,
        "metric_name": "resonant_frequency_ghz",
        "metric_value": 32.4,
        "metric_uncertainty": 0.15,
        "metric_unit": "GHz",
    }
    base.update(overrides)
    with pytest.raises(ValueError):
        KaBandMtmAntennaEnvelope(**base)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "bad_lot",
    [
        None,
        "TBD",
        "N/A",
        "placeholder-lot-01",
        "simulated_dust_proxy",
    ],
)
def test_front5_experimental_requires_non_placeholder_real_particulate_reference_lot(
    bad_lot: str | None,
) -> None:
    """Evidência experimental da Frente 5 falha fail-closed sem lote certificado real de particulado."""
    validator = KaBandCorrelatedValidator()
    artifact = _make_front5_exp_artifact(real_particulate_reference_lot=bad_lot)
    with pytest.raises(OntologyValidationError, match="real_particulate_reference_lot"):
        validator.validate_artifact(artifact)


# ---------------------------------------------------------------------------
# Testes negativos físicos — Frente 6 (Altermagnetos C4 sem espelhos)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"mirror_planes_absent": False},
        {"c4t_symmetry_protected": False},
        {"net_magnetization_mu_b_per_fu": 0.06},
        {"net_magnetization_mu_b_per_fu": -0.051},
        {"electronic_nematic_director_deg": -0.1},
        {"electronic_nematic_director_deg": 180.0},
        {"magnonic_nematic_director_deg": 180.0},
        {"magnonic_nematic_director_deg": 210.0},
        {"spin_splitting_mev": -1.0},
    ],
)
def test_front6_rejects_c4_mirrorless_altermagnet_violations(
    overrides: dict[str, object],
) -> None:
    """Rejeita planos de espelho presentes, falta de C4T, |M_net| > 0.05 e diretores fora de [0, 180)."""
    base: dict[str, object] = {
        "material_formula": "alpha-MnO2",
        "magnetic_space_group": "P4_2'/mnm'",
        "mirror_planes_absent": True,
        "c4t_symmetry_protected": True,
        "net_magnetization_mu_b_per_fu": 0.0,
        "electronic_nematic_director_deg": 24.5,
        "magnonic_nematic_director_deg": 61.0,
        "spin_splitting_mev": 115.0,
        "magnon_chirality_splitting_mev": 8.4,
        "temperature_k": 0.0,
        "metric_name": "electronic_nematic_director_deg",
        "metric_value": 24.5,
        "metric_uncertainty": 1.5,
        "metric_unit": "deg",
    }
    base.update(overrides)
    with pytest.raises(ValueError):
        C4AltermagnetEnvelope(**base)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Testes negativos físicos — Frente 7 (CDW criogênica grafeno hexacamada)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"layer_count": 5},  # N != 6
        {"layer_count": True},  # bool rejeitado
        {"stacking_order": "BERNAL_ABABAB"},  # empilhamento não romboédrico
        {"temperature_k": 8.0, "critical_temperature_tc_k": 7.6, "cdw_phase_claimed_active": True},
        {"temperature_k": 25.0, "cdw_phase_claimed_active": False},  # > 20 K (fora criogênico)
        {"critical_temperature_tc_k": 21.0},  # Tc > 20 K
        {"competing_fm_omitted": True, "critical_b_perp_overestimation_disclosed": False},
        {"room_temperature_device_ready": True},  # proibido em regime criogênico
    ],
)
def test_front7_rejects_cryogenic_cdw_and_fm_disclosure_violations(
    overrides: dict[str, object],
) -> None:
    """Rejeita N != 6, T > Tc, T > 20 K, FM omitido sem declaração de B_perp e room_temperature_device_ready=True."""
    base: dict[str, object] = {
        "layer_count": HEXALAYER_GRAPHENE_LAYERS,
        "temperature_k": 4.2,
        "critical_temperature_tc_k": CDW_REFERENCE_TC_K,
        "cdw_phase_claimed_active": True,
        "hysteretic_switching_claimed": True,
        "critical_b_perp_t": CDW_REFERENCE_B_PERP_T,
        "electron_phonon_coupling_lambda_q": CDW_REFERENCE_LAMBDA_Q,
        "supercell_wavevector_qx_reciprocal": CDW_REFERENCE_QX_RECIPROCAL,
        "competing_fm_omitted": True,
        "critical_b_perp_overestimation_disclosed": True,
        "room_temperature_device_ready": False,
        "metric_name": "critical_temperature_tc_k",
        "metric_value": CDW_REFERENCE_TC_K,
        "metric_uncertainty": 0.4,
        "metric_unit": "K",
    }
    base.update(overrides)
    with pytest.raises(ValueError):
        RhombohedralHexalayerCdwEnvelope(**base)  # type: ignore[arg-type]


def test_front7_numerical_backend_requires_mandatory_fm_omission_disclosure() -> None:
    """Modelos GL/SK/DFT da Frente 7 exigem declaração obrigatória de omissão de FM e B_perp."""
    validator = KaBandCorrelatedValidator()
    env_no_fm_flag = RhombohedralHexalayerCdwEnvelope(
        layer_count=HEXALAYER_GRAPHENE_LAYERS,
        temperature_k=4.2,
        critical_temperature_tc_k=CDW_REFERENCE_TC_K,
        cdw_phase_claimed_active=True,
        hysteretic_switching_claimed=True,
        critical_b_perp_t=CDW_REFERENCE_B_PERP_T,
        electron_phonon_coupling_lambda_q=CDW_REFERENCE_LAMBDA_Q,
        supercell_wavevector_qx_reciprocal=CDW_REFERENCE_QX_RECIPROCAL,
        competing_fm_omitted=False,
        critical_b_perp_overestimation_disclosed=False,
        room_temperature_device_ready=False,
        metric_name="critical_temperature_tc_k",
        metric_value=CDW_REFERENCE_TC_K,
        metric_uncertainty=0.4,
        metric_unit="K",
    )
    artifact = _make_front7_theory_artifact(
        backend=KaBandCorrelatedBackend.DFT_CDW_MODEL,
        envelope=env_no_fm_flag,
    )
    with pytest.raises(OntologyValidationError, match="competing_fm_omitted"):
        validator.validate_artifact(artifact)


# ---------------------------------------------------------------------------
# Anti-laundering: origens proibidas, FORBIDDEN_PROMOTION_SOURCES, spoofing e metadados
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "forbidden_origin",
    [
        DataOrigin.SIMULATION,
        DataOrigin.THEORETICAL,
        DataOrigin.SYNTHETIC,
        DataOrigin.DERIVED,
        DataOrigin.UNKNOWN,
    ],
)
def test_blocks_all_non_experimental_origins_from_empirical_promotion(
    forbidden_origin: DataOrigin,
) -> None:
    """Rejeita fail-closed SIMULATION, THEORETICAL, SYNTHETIC, DERIVED e UNKNOWN em promoção a EVIDENCE."""
    validator = KaBandCorrelatedValidator()
    artifact = _make_front5_sim_artifact(
        origin=forbidden_origin,
        category=EpistemicCategory.MODEL,
    )
    with pytest.raises(EpistemicLaunderingError):
        validator.promote_to_empirical_evidence(artifact)


@pytest.mark.parametrize(
    "source_category", sorted(FORBIDDEN_PROMOTION_SOURCES, key=lambda c: c.value)
)
def test_blocks_all_forbidden_promotion_sources_even_with_experimental_origin(
    source_category: EpistemicCategory,
) -> None:
    """Nenhuma categoria em FORBIDDEN_PROMOTION_SOURCES pode ser promovida a EVIDENCE experimental."""
    validator = KaBandCorrelatedValidator()
    gateway = ObservationGateway()
    artifact = _make_front6_exp_artifact(
        origin=DataOrigin.EXPERIMENT,
        category=source_category,
    )
    raw = gateway.ingest(
        source_id=artifact.source_id,
        payload=artifact.envelope.to_physical_measurement_payload(),
        observed_at_utc=datetime(2026, 12, 31, 8, 30, 0, tzinfo=UTC),
    )
    with pytest.raises(EpistemicLaunderingError):
        validator.promote_to_empirical_evidence(artifact, observation_record=raw)


@pytest.mark.parametrize(
    ("front", "backend", "envelope"),
    [
        (
            KaBandCorrelatedFront.FRONT_5_KA_BAND_MTM_ANTENNA,
            KaBandCorrelatedBackend.CST_FULL_WAVE,
            HASSAN_2025_KA_BAND_MTM_CST_ENVELOPE,
        ),
        (
            KaBandCorrelatedFront.FRONT_5_KA_BAND_MTM_ANTENNA,
            KaBandCorrelatedBackend.HFSS_FULL_WAVE,
            HASSAN_2025_KA_BAND_MTM_CST_ENVELOPE,
        ),
        (
            KaBandCorrelatedFront.FRONT_6_C4_MIRRORLESS_ALTERMAGNET,
            KaBandCorrelatedBackend.DFT_BAND_MAGNON,
            MAZUMDAR_2026_ALPHA_MNO2_THEORY_ENVELOPE,
        ),
        (
            KaBandCorrelatedFront.FRONT_6_C4_MIRRORLESS_ALTERMAGNET,
            KaBandCorrelatedBackend.TIGHT_BINDING_MODEL,
            MAZUMDAR_2026_ALPHA_MNO2_THEORY_ENVELOPE,
        ),
        (
            KaBandCorrelatedFront.FRONT_7_RHOMBOHEDRAL_HEXALAYER_CDW,
            KaBandCorrelatedBackend.GL_MODEL,
            YAN_2026_HEXALAYER_CDW_GL_SK_DFT_ENVELOPE,
        ),
        (
            KaBandCorrelatedFront.FRONT_7_RHOMBOHEDRAL_HEXALAYER_CDW,
            KaBandCorrelatedBackend.SK_TIGHT_BINDING,
            YAN_2026_HEXALAYER_CDW_GL_SK_DFT_ENVELOPE,
        ),
    ],
)
@pytest.mark.parametrize("spoofed_origin", [DataOrigin.EXPERIMENT, DataOrigin.SENSOR])
def test_blocks_numerical_backends_spoofing_experimental_origin(
    front: KaBandCorrelatedFront,
    backend: KaBandCorrelatedBackend,
    envelope: object,
    spoofed_origin: DataOrigin,
) -> None:
    """Spoofing de origem (EXPERIMENT/SENSOR) em backends numéricos/teóricos falha fail-closed."""
    validator = KaBandCorrelatedValidator()
    spoofed = KaBandCorrelatedArtifact(
        artifact_id=f"spoof-{backend.value}-{spoofed_origin.value}",
        front=front,
        backend=backend,
        origin=spoofed_origin,
        epistemic_category=EpistemicCategory.OBSERVATION,
        maturity=EpistemicMaturity.TESTED,
        envelope=envelope,  # type: ignore[arg-type]
        source_id="spoofed-source",
        reference_id=HASSAN_2025_SENSORS_DOI,
    )
    with pytest.raises(EpistemicLaunderingError):
        validator.validate_artifact(spoofed)
    with pytest.raises(EpistemicLaunderingError):
        validator.promote_to_empirical_evidence(spoofed)


@pytest.mark.parametrize(
    "tainted_meta",
    [
        {"solver": "Ansys-HFSS-2025"},
        {"measurement_or_solver_engine": "CST-Studio-Suite-KaBand"},
        {"model": "tight-binding"},
        {"solver": "ginzburg-landau"},
        {"origin": "simulation"},
        {"is_synthetic": True},
    ],
)
def test_blocks_hidden_solver_or_synthetic_metadata_on_experimental_artifact(
    tainted_meta: dict[str, object],
) -> None:
    """Metadados ocultando solver numérico ou origem sintética em artefato experimental são bloqueados."""
    validator = KaBandCorrelatedValidator()
    tainted = _make_front5_exp_artifact(metadata_jcs=canonicalize_jcs(tainted_meta))
    with pytest.raises(EpistemicLaunderingError):
        validator.validate_artifact(tainted)


def test_blocks_cross_front_backend_and_envelope_mismatch() -> None:
    """Bloqueia incompatibilidade entre frente, backend e tipo de envelope."""
    validator = KaBandCorrelatedValidator()
    wrong_backend = KaBandCorrelatedArtifact(
        artifact_id="wrong-backend-01",
        front=KaBandCorrelatedFront.FRONT_5_KA_BAND_MTM_ANTENNA,
        backend=KaBandCorrelatedBackend.DFT_BAND_MAGNON,
        origin=DataOrigin.THEORETICAL,
        epistemic_category=EpistemicCategory.MODEL,
        maturity=EpistemicMaturity.TESTED,
        envelope=HASSAN_2025_KA_BAND_MTM_CST_ENVELOPE,
        source_id="wrong-backend",
        reference_id=HASSAN_2025_SENSORS_DOI,
    )
    with pytest.raises(OntologyValidationError):
        validator.validate_artifact(wrong_backend)

    wrong_envelope = KaBandCorrelatedArtifact(
        artifact_id="wrong-envelope-01",
        front=KaBandCorrelatedFront.FRONT_6_C4_MIRRORLESS_ALTERMAGNET,
        backend=KaBandCorrelatedBackend.DFT_BAND_MAGNON,
        origin=DataOrigin.THEORETICAL,
        epistemic_category=EpistemicCategory.MODEL,
        maturity=EpistemicMaturity.TESTED,
        envelope=YAN_2026_HEXALAYER_CDW_GL_SK_DFT_ENVELOPE,
        source_id="wrong-envelope",
        reference_id=MAZUMDAR_2026_ARXIV_ID,
    )
    with pytest.raises(OntologyValidationError):
        validator.validate_artifact(wrong_envelope)


# ---------------------------------------------------------------------------
# Promoção legítima experimental + RealityIRGraph + Comparação VVUQ
# ---------------------------------------------------------------------------


def test_legitimate_experimental_promotion_and_reality_ir_graph_integration() -> None:
    """Promoção legítima experimental (Frentes 5 e 7) exige RawObservationRecord e integra RealityIRGraph."""
    validator = KaBandCorrelatedValidator()
    gateway = ObservationGateway()

    f5_exp = _make_front5_exp_artifact()
    with pytest.raises(EpistemicLaunderingError, match="RawObservationRecord"):
        validator.promote_to_empirical_evidence(f5_exp, observation_record=None)

    raw_f5 = gateway.ingest(
        source_id=f5_exp.source_id,
        payload=f5_exp.envelope.to_physical_measurement_payload(),
        observed_at_utc=datetime(2026, 12, 31, 8, 0, 0, tzinfo=UTC),
    )
    ev_f5 = validator.promote_to_empirical_evidence(f5_exp, observation_record=raw_f5)
    assert ev_f5.category is EpistemicCategory.EVIDENCE
    assert ev_f5.extension is RealityExtension.PHYSICAL
    assert ev_f5.origin is DataOrigin.EXPERIMENT
    assert ev_f5.is_synthetic is False
    assert ev_f5.observation_digest_sha256 == raw_f5.raw_digest_sha256

    qty_f5 = validator.to_measurement_quantity(f5_exp)
    assert qty_f5.dimension == DIM_FREQUENCY

    f7_exp = _make_front7_exp_artifact()
    qty_f7 = validator.to_measurement_quantity(f7_exp)
    assert qty_f7.dimension == DIM_TEMPERATURE

    f5_sim = _make_front5_sim_artifact()
    sim_node = validator.to_physical_measurement_node(f5_sim)
    graph = RealityIRGraph(
        graph_id="graph-emw-kaband-correlated-01",
        active_extensions=frozenset({RealityExtension.PHYSICAL}),
        nodes=(sim_node, ev_f5),
        edges=(
            RealityIREdge(
                source_id=ev_f5.node_id,
                target_id=sim_node.node_id,
                relation=EdgeRelation.SUPPORTS,
            ),
        ),
    )
    prov = graph.to_prov_dm()
    assert prov["entity"][f"rc:node/{sim_node.node_id}"]["rc:origin"] == "simulation"
    assert prov["entity"][f"rc:node/{ev_f5.node_id}"]["rc:epistemicCategory"] == "EVIDENCE"


def test_vvuq_comparison_consistent_discrepant_and_rejects_numerical_vs_numerical() -> None:
    """Compara simulação/teoria vs experimento nas Frentes 5–7 e bloqueia numérico-vs-numérico."""
    validator = KaBandCorrelatedValidator()

    # Frente 5: CST (32.4 GHz) vs VNA câmara (32.55 GHz) -> consistente
    f5_cst = _make_front5_sim_artifact()
    f5_hfss = _make_front5_sim_artifact(
        artifact_id="ka-mtm-hfss-01",
        backend=KaBandCorrelatedBackend.HFSS_FULL_WAVE,
    )
    f5_exp = _make_front5_exp_artifact(resonant_frequency_ghz=32.55)
    res_f5 = validator.compare_numerical_vs_experimental(f5_cst, f5_exp, max_metric_delta=0.5)
    assert res_f5.verdict is KaBandCorrelatedVvuqVerdict.CONSISTENT_WITHIN_ENVELOPE
    assert res_f5.metric_delta == pytest.approx(0.15)
    assert len(res_f5.comparison_digest_sha256) == 64

    # Frente 6: DFT (24.5 deg) vs ARPES (45.0 deg) -> discrepante
    f6_dft = _make_front6_theory_artifact()
    f6_exp_far = _make_front6_exp_artifact(electronic_nematic_director_deg=45.0)
    res_f6 = validator.compare_numerical_vs_experimental(f6_dft, f6_exp_far, max_metric_delta=2.0)
    assert res_f6.verdict is KaBandCorrelatedVvuqVerdict.DISCREPANT_OUT_OF_ENVELOPE
    assert len(res_f6.reasons) == 1

    # Frente 7: GL (Tc=7.6 K) vs STM criogênico (Tc=7.4 K) -> consistente
    f7_gl = _make_front7_theory_artifact()
    f7_exp = _make_front7_exp_artifact(tc_k=7.4, temperature_k=4.2)
    res_f7 = validator.compare_numerical_vs_experimental(f7_gl, f7_exp, max_metric_delta=0.5)
    assert res_f7.verdict is KaBandCorrelatedVvuqVerdict.CONSISTENT_WITHIN_ENVELOPE

    # Rejeita numérico-vs-numérico (CST vs HFSS)
    with pytest.raises(EpistemicLaunderingError, match="numérico-vs-numérico"):
        validator.compare_numerical_vs_experimental(f5_cst, f5_hfss)

    # Rejeita frentes incompatíveis (Frente 5 sim vs Frente 6 exp)
    with pytest.raises(OntologyValidationError):
        validator.compare_numerical_vs_experimental(f5_cst, f6_exp_far)

    # Rejeita unidade incompatível (GHz vs dB na Frente 5)
    f5_exp_db = _make_front5_exp_artifact(metric_value=-15.2, metric_unit="dB")
    with pytest.raises(DimensionalMismatchError):
        validator.compare_numerical_vs_experimental(f5_cst, f5_exp_db)


def test_canonical_contract_id_matches_arkhe_os_modular_ssot_per_front() -> None:
    """Garante alinhamento por frente ao par modular SSOT de `arkhe-os` e depreciação do símbolo legado."""
    deleted_monolithic_id = "ARKHE-EMW-" + "KABAND-CORRELATED-PHASES-v0.1"
    deleted_monolithic_symbol = "EMW_KABAND_CORRELATED_" + "CONTRACT_ID"

    assert EMW_KABAND_MTM_ANTENNA_CONTRACT_ID == "ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1"
    assert EMW_CORRELATED_PHASES_CONTRACT_ID == "ARKHE-EMW-CORRELATED-PHASES-v0.1"
    assert EMW_KABAND_CORRELATED_CONTRACT_IDS == (
        "ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1",
        "ARKHE-EMW-CORRELATED-PHASES-v0.1",
    )
    assert set(FRONT_TO_CANONICAL_CONTRACT_ID.keys()) == set(KaBandCorrelatedFront)
    assert deleted_monolithic_id not in FRONT_TO_CANONICAL_CONTRACT_ID.values()
    assert deleted_monolithic_symbol not in emw_kaband_module.__all__

    with pytest.raises(TypeError):
        FRONT_TO_CANONICAL_CONTRACT_ID[KaBandCorrelatedFront.FRONT_5_KA_BAND_MTM_ANTENNA] = (
            "mutated"  # type: ignore[index]
        )

    with pytest.raises(OntologyValidationError):
        canonical_contract_id_for_front("front_inexistente")  # type: ignore[arg-type]

    with pytest.raises(OntologyValidationError):
        resolve_canonical_contract_id("front_5_ka_band_mtm_antenna")  # type: ignore[arg-type]

    validator = KaBandCorrelatedValidator()
    cases = (
        (
            KaBandCorrelatedFront.FRONT_5_KA_BAND_MTM_ANTENNA,
            EMW_KABAND_MTM_ANTENNA_CONTRACT_ID,
            _make_front5_sim_artifact(),
            _make_front5_exp_artifact(resonant_frequency_ghz=32.55),
            0.5,
        ),
        (
            KaBandCorrelatedFront.FRONT_6_C4_MIRRORLESS_ALTERMAGNET,
            EMW_CORRELATED_PHASES_CONTRACT_ID,
            _make_front6_theory_artifact(),
            _make_front6_exp_artifact(electronic_nematic_director_deg=45.0),
            2.0,
        ),
        (
            KaBandCorrelatedFront.FRONT_7_RHOMBOHEDRAL_HEXALAYER_CDW,
            EMW_CORRELATED_PHASES_CONTRACT_ID,
            _make_front7_theory_artifact(),
            _make_front7_exp_artifact(tc_k=7.4, temperature_k=4.2),
            0.5,
        ),
    )

    for front, expected_contract_id, num_artifact, exp_artifact, max_delta in cases:
        assert canonical_contract_id_for_front(front) == expected_contract_id
        assert resolve_canonical_contract_id(front) == expected_contract_id
        assert expected_contract_id != deleted_monolithic_id

        num_node = validator.to_physical_measurement_node(num_artifact)
        exp_node = validator.to_physical_measurement_node(exp_artifact)
        num_meta = json.loads(num_node.metadata_jcs)
        exp_meta = json.loads(exp_node.metadata_jcs)
        assert num_meta["contract_id"] == expected_contract_id
        assert exp_meta["contract_id"] == expected_contract_id
        assert num_meta["contract_id"] != deleted_monolithic_id
        assert exp_meta["contract_id"] != deleted_monolithic_id
        assert deleted_monolithic_id not in num_node.metadata_jcs
        assert deleted_monolithic_id not in exp_node.metadata_jcs

        res = validator.compare_numerical_vs_experimental(
            num_artifact,
            exp_artifact,
            max_metric_delta=max_delta,
        )
        base_payload = {
            "profile_id": EMW_KABAND_CORRELATED_PROFILE_ID,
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
        assert res.comparison_digest_sha256 != sha256_jcs_digest(
            {**base_payload, "contract_id": deleted_monolithic_id}
        )

    with pytest.warns(DeprecationWarning, match=deleted_monolithic_symbol):
        deprecated_value = getattr(emw_kaband_module, deleted_monolithic_symbol)
    assert deprecated_value == EMW_KABAND_CORRELATED_CONTRACT_IDS

    with pytest.raises(AttributeError):
        _ = emw_kaband_module.NON_EXISTENT_EMW_SYMBOL

    pkg_root = Path(__file__).resolve().parents[1]
    for rel_name in ("emw_kaband_correlated_contracts.py", "__init__.py", "README.md"):
        source_text = (pkg_root / rel_name).read_text(encoding="utf-8")
        assert deleted_monolithic_id not in source_text

    contracts_tree = ast.parse(
        (pkg_root / "emw_kaband_correlated_contracts.py").read_text(encoding="utf-8")
    )
    string_literals = [
        node.value
        for node in ast.walk(contracts_tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    assert deleted_monolithic_id not in string_literals


# ---------------------------------------------------------------------------
# Protocolos e verificação AST de 0 `assert` no módulo de produção
# ---------------------------------------------------------------------------


def test_protocols_and_zero_assert_in_production_module() -> None:
    """Valida protocolos runtime_checkable e garante 0 usos de `assert` em produção (seguro sob `-O`)."""
    validator = KaBandCorrelatedValidator()
    assert isinstance(validator, KaBandCorrelatedMapperProtocol)
    assert isinstance(validator, KaBandCorrelatedValidatorProtocol)
    assert EMW_KABAND_CORRELATED_PROFILE_ID == "emw_kaband_correlated_phases"

    module_path = Path(__file__).resolve().parents[1] / "emw_kaband_correlated_contracts.py"
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == []
