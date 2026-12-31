"""Testes de consumidor e validação fail-closed VVUQ para o perfil `emw_spintronics_magnonics`.

Verifica:
- Bloqueio fail-closed de promoção de registros numéricos/teóricos MSP e EOSP (Frente 3 —
  Bastardis & Kachkachi, arXiv:2612.45213v1) e FEM 2D / MuMax+ 3D (Frente 4 — Memarzadeh et al.,
  arXiv:2612.45516v1) a `EpistemicCategory.EVIDENCE` FMR experimental;
- Bloqueio de todas as origens não-experimentais (`SIMULATION`, `THEORETICAL`, `SYNTHETIC`,
  `DERIVED`, `UNKNOWN`), categorias em `FORBIDDEN_PROMOTION_SOURCES`, spoofing de origem em
  backends numéricos e metadados sintéticos ocultos;
- Mapeamento estrito para `RealityExtension.PHYSICAL` (`PhysicalMeasurement`) validado pelo
  shape SHACL fechado e integrado a `ObservationGateway` + `RealityIRGraph` (`PROV-DM`);
- Comparação VVUQ determinística entre envelopes numéricos (MSP/EOSP, FEM 2D/MuMax+ 3D) e
  medições experimentais FMR/BLS, incluindo rejeição de numérico-vs-numérico e divergência térmica.
"""

from __future__ import annotations

import ast
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

_PYTHON_ROOT = str(Path(__file__).resolve().parents[2])
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

from reality_compiler.emw_spintronics_contracts import (  # noqa: E402
    BASTARDIS_2026_EOSP_NUTATION_ENVELOPE,
    BASTARDIS_2026_MSP_NUTATION_ENVELOPE,
    BASTARDIS_KACHKACHI_ARXIV_ID,
    DIM_FREQUENCY,
    DIM_MAGNETIC_FIELD,
    EMW_SPINTRONICS_MAGNONICS_PROFILE_ID,
    MEMARZADEH_2026_FEM2D_SAF_ENVELOPE,
    MEMARZADEH_2026_MUMAX3D_SAF_ENVELOPE,
    MEMARZADEH_ET_AL_ARXIV_ID,
    PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
    MagneticRegime,
    SpinDynamicsEnvelope,
    SpintronicsBackend,
    SpintronicsFront,
    SpintronicsMagnonicsArtifact,
    SpintronicsMagnonicsValidator,
    SpintronicsMapperProtocol,
    SpintronicsValidatorProtocol,
    SpintronicsVvuqVerdict,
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


def _make_msp_artifact(
    *,
    origin: DataOrigin = DataOrigin.SIMULATION,
    category: EpistemicCategory = EpistemicCategory.PREDICTION,
    backend: SpintronicsBackend = SpintronicsBackend.MSP_ATOMISTIC,
    envelope: SpinDynamicsEnvelope | None = None,
    metadata_jcs: str = "{}",
) -> SpintronicsMagnonicsArtifact:
    return SpintronicsMagnonicsArtifact(
        artifact_id="msp-bastardis2026-nutation-01",
        front=SpintronicsFront.FRONT_3_NANOMAGNET_NUTATION,
        regime=MagneticRegime.NANOMAGNET_INERTIAL_NUTATION,
        backend=backend,
        origin=origin,
        epistemic_category=category,
        maturity=EpistemicMaturity.TESTED,
        envelope=envelope or BASTARDIS_2026_MSP_NUTATION_ENVELOPE,
        source_id="msp-atomistic-inertial-llg-solver",
        reference_id=BASTARDIS_KACHKACHI_ARXIV_ID,
        metadata_jcs=metadata_jcs,
    )


def _make_eosp_artifact(
    *,
    origin: DataOrigin = DataOrigin.THEORETICAL,
    category: EpistemicCategory = EpistemicCategory.MODEL,
    envelope: SpinDynamicsEnvelope | None = None,
) -> SpintronicsMagnonicsArtifact:
    return SpintronicsMagnonicsArtifact(
        artifact_id="eosp-bastardis2026-nutation-01",
        front=SpintronicsFront.FRONT_3_NANOMAGNET_NUTATION,
        regime=MagneticRegime.NANOMAGNET_INERTIAL_NUTATION,
        backend=SpintronicsBackend.EOSP_EFFECTIVE,
        origin=origin,
        epistemic_category=category,
        maturity=EpistemicMaturity.TESTED,
        envelope=envelope or BASTARDIS_2026_EOSP_NUTATION_ENVELOPE,
        source_id="eosp-effective-macrospin-solver",
        reference_id=BASTARDIS_KACHKACHI_ARXIV_ID,
    )


def _make_fem2d_saf_artifact(
    *,
    origin: DataOrigin = DataOrigin.SIMULATION,
    category: EpistemicCategory = EpistemicCategory.PREDICTION,
    regime: MagneticRegime = MagneticRegime.SAF_COFEB,
    envelope: SpinDynamicsEnvelope | None = None,
) -> SpintronicsMagnonicsArtifact:
    return SpintronicsMagnonicsArtifact(
        artifact_id="fem2d-memarzadeh2026-saf-01",
        front=SpintronicsFront.FRONT_4_SAF_SFM_SPIN_WAVES,
        regime=regime,
        backend=SpintronicsBackend.FEM_2D,
        origin=origin,
        epistemic_category=category,
        maturity=EpistemicMaturity.TESTED,
        envelope=envelope or MEMARZADEH_2026_FEM2D_SAF_ENVELOPE,
        source_id="fem2d-cofeb-saf-dispersion",
        reference_id=MEMARZADEH_ET_AL_ARXIV_ID,
    )


def _make_mumax3d_saf_artifact(
    *,
    origin: DataOrigin = DataOrigin.SIMULATION,
    category: EpistemicCategory = EpistemicCategory.MODEL,
    regime: MagneticRegime = MagneticRegime.SAF_COFEB,
    envelope: SpinDynamicsEnvelope | None = None,
) -> SpintronicsMagnonicsArtifact:
    return SpintronicsMagnonicsArtifact(
        artifact_id="mumax3d-memarzadeh2026-saf-01",
        front=SpintronicsFront.FRONT_4_SAF_SFM_SPIN_WAVES,
        regime=regime,
        backend=SpintronicsBackend.MUMAX_PLUS_3D,
        origin=origin,
        epistemic_category=category,
        maturity=EpistemicMaturity.TESTED,
        envelope=envelope or MEMARZADEH_2026_MUMAX3D_SAF_ENVELOPE,
        source_id="mumax-plus-3d-cofeb-saf",
        reference_id=MEMARZADEH_ET_AL_ARXIV_ID,
    )


def _make_experimental_fmr_saf_artifact(
    *,
    artifact_id: str = "fmr-cofeb-saf-exp-01",
    front: SpintronicsFront = SpintronicsFront.FRONT_4_SAF_SFM_SPIN_WAVES,
    regime: MagneticRegime = MagneticRegime.SAF_COFEB,
    backend: SpintronicsBackend = SpintronicsBackend.FMR_EXPERIMENTAL,
    origin: DataOrigin = DataOrigin.EXPERIMENT,
    category: EpistemicCategory = EpistemicCategory.OBSERVATION,
    envelope: SpinDynamicsEnvelope | None = None,
    metadata_jcs: str = "{}",
) -> SpintronicsMagnonicsArtifact:
    resolved_env = envelope or SpinDynamicsEnvelope(
        freq_min_ghz=2.0,
        freq_max_ghz=28.0,
        freq_uncertainty_ghz=0.20,
        resonance_freq_ghz=14.9,
        resonance_uncertainty_ghz=0.30,
        applied_field_mt=120.0,
        damping_alpha=0.0085,
        temperature_k=300.0,
        metric_name="acoustic_fmr_frequency",
        metric_value=14.9,
        metric_uncertainty=0.30,
        metric_unit="GHz",
    )
    return SpintronicsMagnonicsArtifact(
        artifact_id=artifact_id,
        front=front,
        regime=regime,
        backend=backend,
        origin=origin,
        epistemic_category=category,
        maturity=EpistemicMaturity.IMPLEMENTED,
        envelope=resolved_env,
        source_id="lab-vna-fmr-bench-cofeb-01",
        reference_id=MEMARZADEH_ET_AL_ARXIV_ID,
        observed_at_utc="2026-12-31T06:00:00Z",
        calibration=CalibrationMetadata(
            instrument_id="vna-fmr-keysight-p5008b",
            calibrated_at_utc="2026-12-31T05:00:00Z",
            certificate_ref="cert-fmr-2026-004",
        ),
        metadata_jcs=metadata_jcs,
    )


# ---------------------------------------------------------------------------
# Guardrail 1: Teste consumidor obrigatório
# ---------------------------------------------------------------------------


def test_blocks_msp_eosp_and_fem2d_promotion_to_fmr_evidence() -> None:
    """Registros MSP, EOSP (Frente 3) e FEM 2D / MuMax+ 3D (Frente 4) nunca podem ser promovidos a EVIDENCE FMR."""
    validator = SpintronicsMagnonicsValidator()
    parser = EpistemicParser()

    msp_artifact = _make_msp_artifact()
    eosp_artifact = _make_eosp_artifact()
    fem2d_artifact = _make_fem2d_saf_artifact()
    mumax3d_artifact = _make_mumax3d_saf_artifact()

    # 1. Mapeamento honesto como MODEL/PREDICTION na extensão PHYSICAL é permitido
    for artifact in (msp_artifact, eosp_artifact, fem2d_artifact, mumax3d_artifact):
        node = validator.to_physical_measurement_node(artifact)
        assert node.extension is RealityExtension.PHYSICAL
        assert node.symbol_type == PHYSICAL_MEASUREMENT_SYMBOL_TYPE
        assert node.origin is artifact.origin
        assert node.category is artifact.epistemic_category

        # 2. Tentativa de promoção a EVIDENCE FMR experimental falha fail-closed no validador
        with pytest.raises(EpistemicLaunderingError):
            validator.promote_to_fmr_evidence(artifact)

        # 3. Tentativa de promoção direta no EpistemicParser também falha fail-closed
        with pytest.raises(EpistemicLaunderingError):
            parser.promote_node(node, EpistemicCategory.EVIDENCE)


# ---------------------------------------------------------------------------
# Bloqueios fail-closed: origens proibidas, FORBIDDEN_PROMOTION_SOURCES, spoofing e metadados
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
def test_blocks_non_experimental_origins_from_fmr_evidence(
    forbidden_origin: DataOrigin,
) -> None:
    """Rejeita fail-closed SIMULATION, THEORETICAL, SYNTHETIC, DERIVED e UNKNOWN em promoção a EVIDENCE FMR."""
    validator = SpintronicsMagnonicsValidator()
    artifact = _make_fem2d_saf_artifact(
        origin=forbidden_origin,
        category=EpistemicCategory.MODEL,
    )

    with pytest.raises(EpistemicLaunderingError):
        validator.promote_to_fmr_evidence(artifact)


@pytest.mark.parametrize(
    "source_category", sorted(FORBIDDEN_PROMOTION_SOURCES, key=lambda c: c.value)
)
def test_blocks_all_forbidden_promotion_sources_even_with_experimental_origin(
    source_category: EpistemicCategory,
) -> None:
    """Nenhuma categoria em FORBIDDEN_PROMOTION_SOURCES pode ser promovida a EVIDENCE FMR experimental."""
    validator = SpintronicsMagnonicsValidator()
    gateway = ObservationGateway()
    artifact = _make_experimental_fmr_saf_artifact(
        origin=DataOrigin.EXPERIMENT,
        category=source_category,
    )
    raw = gateway.ingest(
        source_id=artifact.source_id,
        payload=artifact.envelope.to_physical_measurement_payload(),
        observed_at_utc=datetime(2026, 12, 31, 6, 0, 0, tzinfo=UTC),
    )

    with pytest.raises(EpistemicLaunderingError):
        validator.promote_to_fmr_evidence(artifact, observation_record=raw)


@pytest.mark.parametrize(
    ("backend", "front", "regime", "envelope"),
    [
        (
            SpintronicsBackend.MSP_ATOMISTIC,
            SpintronicsFront.FRONT_3_NANOMAGNET_NUTATION,
            MagneticRegime.NANOMAGNET_INERTIAL_NUTATION,
            BASTARDIS_2026_MSP_NUTATION_ENVELOPE,
        ),
        (
            SpintronicsBackend.EOSP_EFFECTIVE,
            SpintronicsFront.FRONT_3_NANOMAGNET_NUTATION,
            MagneticRegime.NANOMAGNET_INERTIAL_NUTATION,
            BASTARDIS_2026_EOSP_NUTATION_ENVELOPE,
        ),
        (
            SpintronicsBackend.FEM_2D,
            SpintronicsFront.FRONT_4_SAF_SFM_SPIN_WAVES,
            MagneticRegime.SAF_COFEB,
            MEMARZADEH_2026_FEM2D_SAF_ENVELOPE,
        ),
        (
            SpintronicsBackend.MUMAX_PLUS_3D,
            SpintronicsFront.FRONT_4_SAF_SFM_SPIN_WAVES,
            MagneticRegime.SAF_COFEB,
            MEMARZADEH_2026_MUMAX3D_SAF_ENVELOPE,
        ),
    ],
)
@pytest.mark.parametrize("spoofed_origin", [DataOrigin.EXPERIMENT, DataOrigin.SENSOR])
def test_blocks_numerical_backends_spoofing_experimental_origin(
    backend: SpintronicsBackend,
    front: SpintronicsFront,
    regime: MagneticRegime,
    envelope: SpinDynamicsEnvelope,
    spoofed_origin: DataOrigin,
) -> None:
    """Backends numéricos (MSP, EOSP, FEM 2D, MuMax+ 3D) declarando EXPERIMENT/SENSOR falham fail-closed."""
    validator = SpintronicsMagnonicsValidator()
    spoofed = SpintronicsMagnonicsArtifact(
        artifact_id=f"spoof-{backend.value}-{spoofed_origin.value}",
        front=front,
        regime=regime,
        backend=backend,
        origin=spoofed_origin,
        epistemic_category=EpistemicCategory.OBSERVATION,
        maturity=EpistemicMaturity.TESTED,
        envelope=envelope,
        source_id="spoofed-source",
        reference_id=MEMARZADEH_ET_AL_ARXIV_ID,
    )

    with pytest.raises(EpistemicLaunderingError):
        validator.validate_artifact(spoofed)

    with pytest.raises(EpistemicLaunderingError):
        validator.promote_to_fmr_evidence(spoofed)


@pytest.mark.parametrize(
    "tainted_meta",
    [
        {"origin": "simulation", "solver": "mumax+"},
        {"solver": "fem_2d"},
        {"model": "eosp"},
        {"is_synthetic": True},
    ],
)
def test_blocks_hidden_numerical_metadata_on_fmr_artifact(
    tainted_meta: dict[str, object],
) -> None:
    """Metadados ocultando origem simulada ou solver numérico em artefato FMR são bloqueados."""
    validator = SpintronicsMagnonicsValidator()
    gateway = ObservationGateway()
    tainted = _make_experimental_fmr_saf_artifact(
        metadata_jcs=canonicalize_jcs(tainted_meta),
    )
    raw = gateway.ingest(
        source_id=tainted.source_id,
        payload=tainted.envelope.to_physical_measurement_payload(),
        observed_at_utc=datetime(2026, 12, 31, 6, 0, 0, tzinfo=UTC),
    )

    with pytest.raises(EpistemicLaunderingError):
        validator.validate_artifact(tainted)

    with pytest.raises(EpistemicLaunderingError):
        validator.promote_to_fmr_evidence(tainted, observation_record=raw)


def test_blocks_front_mismatch_and_missing_inertial_relaxation_for_msp_eosp() -> None:
    """Bloqueia incompatibilidade frente/backend, frente/regime e MSP/EOSP sem inertial_relaxation_fs."""
    validator = SpintronicsMagnonicsValidator()

    # FEM 2D tentando declarar Frente 3 (nutação)
    wrong_front = SpintronicsMagnonicsArtifact(
        artifact_id="mismatch-front-01",
        front=SpintronicsFront.FRONT_3_NANOMAGNET_NUTATION,
        regime=MagneticRegime.NANOMAGNET_INERTIAL_NUTATION,
        backend=SpintronicsBackend.FEM_2D,
        origin=DataOrigin.SIMULATION,
        epistemic_category=EpistemicCategory.MODEL,
        maturity=EpistemicMaturity.TESTED,
        envelope=BASTARDIS_2026_MSP_NUTATION_ENVELOPE,
        source_id="fem2d-wrong-front",
        reference_id=BASTARDIS_KACHKACHI_ARXIV_ID,
    )
    with pytest.raises(OntologyValidationError):
        validator.validate_artifact(wrong_front)

    # MSP da Frente 3 sem inertial_relaxation_fs explícito
    env_no_tau = SpinDynamicsEnvelope(
        freq_min_ghz=450.0,
        freq_max_ghz=1450.0,
        freq_uncertainty_ghz=5.0,
        resonance_freq_ghz=980.0,
        resonance_uncertainty_ghz=8.0,
        applied_field_mt=100.0,
        damping_alpha=0.05,
        temperature_k=0.0,
        metric_name="nutation_resonance_frequency",
        metric_value=980.0,
        metric_uncertainty=8.0,
        metric_unit="GHz",
        inertial_relaxation_fs=None,
    )
    msp_no_tau = _make_msp_artifact(envelope=env_no_tau)
    with pytest.raises(OntologyValidationError, match="inertial_relaxation_fs"):
        validator.validate_artifact(msp_no_tau)


# ---------------------------------------------------------------------------
# Promoção legítima FMR/BLS + projeção dimensional SI + RealityIRGraph
# ---------------------------------------------------------------------------


def test_fmr_experimental_promotion_requires_observation_record_and_succeeds() -> None:
    """Promoção legítima de FMR experimental (OBSERVATION -> EVIDENCE) exige RawObservationRecord íntegro."""
    validator = SpintronicsMagnonicsValidator()
    gateway = ObservationGateway()
    fmr_artifact = _make_experimental_fmr_saf_artifact(
        backend=SpintronicsBackend.FMR_EXPERIMENTAL,
        origin=DataOrigin.SENSOR,
        category=EpistemicCategory.OBSERVATION,
    )

    # Sem RawObservationRecord -> falha fail-closed
    with pytest.raises(EpistemicLaunderingError, match="RawObservationRecord"):
        validator.promote_to_fmr_evidence(fmr_artifact, observation_record=None)

    raw = gateway.ingest(
        source_id=fmr_artifact.source_id,
        payload=fmr_artifact.envelope.to_physical_measurement_payload(),
        observed_at_utc=datetime(2026, 12, 31, 6, 0, 0, tzinfo=UTC),
    )
    evidence_node = validator.promote_to_fmr_evidence(
        fmr_artifact,
        observation_record=raw,
        target_maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
    )
    assert evidence_node.category is EpistemicCategory.EVIDENCE
    assert evidence_node.maturity is EpistemicMaturity.VERIFIED_IN_SCOPE
    assert evidence_node.extension is RealityExtension.PHYSICAL
    assert evidence_node.symbol_type == PHYSICAL_MEASUREMENT_SYMBOL_TYPE
    assert evidence_node.origin is DataOrigin.SENSOR
    assert evidence_node.is_synthetic is False
    assert evidence_node.observation_digest_sha256 == raw.raw_digest_sha256

    # Projeção dimensional SI (ressonância em GHz, campo em mT, métrica em GHz)
    res_qty, field_qty, metric_qty = validator.to_measurement_quantities(fmr_artifact)
    assert res_qty.dimension == DIM_FREQUENCY
    assert field_qty.dimension == DIM_MAGNETIC_FIELD
    assert metric_qty.dimension == DIM_FREQUENCY
    assert field_qty.value == pytest.approx(120.0)


# ---------------------------------------------------------------------------
# Comparação VVUQ: MSP/EOSP e FEM 2D/MuMax+ 3D contra FMR/BLS experimental
# ---------------------------------------------------------------------------


def test_vvuq_comparison_front3_and_front4_consistent_discrepant_and_thermal_mismatch() -> None:
    """Compara FEM 2D/MuMax+ 3D (Frente 4) e MSP (Frente 3) contra medições FMR experimentais."""
    validator = SpintronicsMagnonicsValidator()

    # Caso 1 (Frente 4): FEM 2D SAF CoFeB (14.6 GHz) vs FMR experimental (14.9 GHz) -> consistente
    fem2d = _make_fem2d_saf_artifact()
    fmr_ok = _make_experimental_fmr_saf_artifact()
    res_ok = validator.compare_numerical_vs_fmr(
        fem2d,
        fmr_ok,
        max_resonance_shift_ghz=1.0,
        max_metric_delta=1.0,
        max_temperature_delta_k=5.0,
    )
    assert res_ok.verdict is SpintronicsVvuqVerdict.CONSISTENT_WITHIN_ENVELOPE
    assert res_ok.overlap_bandwidth_ghz == pytest.approx(26.0)
    assert res_ok.resonance_shift_ghz == pytest.approx(0.3)
    assert res_ok.temperature_delta_k == pytest.approx(0.0)
    assert len(res_ok.comparison_digest_sha256) == 64

    # Mesmo após comparação consistente, FEM 2D permanece bloqueado para EVIDENCE FMR
    with pytest.raises(EpistemicLaunderingError):
        validator.promote_to_fmr_evidence(fem2d)

    # Caso 2 (Frente 3): MSP a 0 K (980 GHz) vs FMR a 300 K (920 GHz) -> discrepante (ressonância + T)
    msp = _make_msp_artifact()
    fmr_front3_300k = _make_experimental_fmr_saf_artifact(
        artifact_id="fmr-nutation-exp-300k-01",
        front=SpintronicsFront.FRONT_3_NANOMAGNET_NUTATION,
        regime=MagneticRegime.NANOMAGNET_INERTIAL_NUTATION,
        envelope=SpinDynamicsEnvelope(
            freq_min_ghz=450.0,
            freq_max_ghz=1450.0,
            freq_uncertainty_ghz=10.0,
            resonance_freq_ghz=920.0,
            resonance_uncertainty_ghz=10.0,
            applied_field_mt=100.0,
            damping_alpha=0.06,
            temperature_k=300.0,
            metric_name="nutation_resonance_frequency",
            metric_value=920.0,
            metric_uncertainty=10.0,
            metric_unit="GHz",
            inertial_relaxation_fs=160.0,
        ),
    )
    res_bad = validator.compare_numerical_vs_fmr(
        msp,
        fmr_front3_300k,
        max_resonance_shift_ghz=15.0,
        max_metric_delta=15.0,
        max_temperature_delta_k=20.0,
    )
    assert res_bad.verdict is SpintronicsVvuqVerdict.DISCREPANT_OUT_OF_ENVELOPE
    assert res_bad.temperature_delta_k == pytest.approx(300.0)
    assert len(res_bad.reasons) >= 3


def test_vvuq_comparison_rejects_numerical_vs_numerical_and_mismatches_and_integrates_graph() -> (
    None
):
    """Bloqueia comparação numérico-vs-numérico (MSP vs EOSP, FEM 2D vs MuMax+ 3D) e valida RealityIRGraph."""
    validator = SpintronicsMagnonicsValidator()
    msp = _make_msp_artifact()
    eosp = _make_eosp_artifact()
    fem2d = _make_fem2d_saf_artifact()
    mumax3d = _make_mumax3d_saf_artifact()
    fmr_saf = _make_experimental_fmr_saf_artifact()

    # Numérico vs numérico nunca substitui FMR experimental
    with pytest.raises(EpistemicLaunderingError):
        validator.compare_numerical_vs_fmr(msp, eosp)
    with pytest.raises(EpistemicLaunderingError):
        validator.compare_numerical_vs_fmr(fem2d, mumax3d)

    # Frente incompatível (MSP Frente 3 vs FMR Frente 4)
    with pytest.raises(OntologyValidationError):
        validator.compare_numerical_vs_fmr(msp, fmr_saf)

    # Unidade incompatível (GHz vs mT)
    fmr_mt = _make_experimental_fmr_saf_artifact(
        artifact_id="fmr-saf-mt-01",
        envelope=SpinDynamicsEnvelope(
            freq_min_ghz=2.0,
            freq_max_ghz=28.0,
            freq_uncertainty_ghz=0.2,
            resonance_freq_ghz=14.9,
            resonance_uncertainty_ghz=0.3,
            applied_field_mt=120.0,
            damping_alpha=0.0085,
            temperature_k=300.0,
            metric_name="acoustic_fmr_frequency",
            metric_value=120.0,
            metric_uncertainty=1.0,
            metric_unit="mT",
        ),
    )
    with pytest.raises(DimensionalMismatchError):
        validator.compare_numerical_vs_fmr(fem2d, fmr_mt)

    # Integração determinística no RealityIRGraph na extensão PHYSICAL
    gateway = ObservationGateway()
    raw = gateway.ingest(
        source_id=fmr_saf.source_id,
        payload=fmr_saf.envelope.to_physical_measurement_payload(),
        observed_at_utc=datetime(2026, 12, 31, 6, 0, 0, tzinfo=UTC),
    )
    num_node = validator.to_physical_measurement_node(mumax3d)
    ev_node = validator.promote_to_fmr_evidence(fmr_saf, observation_record=raw)
    graph = RealityIRGraph(
        graph_id="graph-emw-spintronics-magnonics-01",
        active_extensions=frozenset({RealityExtension.PHYSICAL}),
        nodes=(num_node, ev_node),
        edges=(
            RealityIREdge(
                source_id=ev_node.node_id,
                target_id=num_node.node_id,
                relation=EdgeRelation.SUPPORTS,
            ),
        ),
    )
    prov = graph.to_prov_dm()
    assert f"rc:node/{num_node.node_id}" in prov["entity"]
    assert f"rc:node/{ev_node.node_id}" in prov["entity"]
    assert prov["entity"][f"rc:node/{num_node.node_id}"]["rc:origin"] == "simulation"
    assert prov["entity"][f"rc:node/{ev_node.node_id}"]["rc:epistemicCategory"] == "EVIDENCE"


# ---------------------------------------------------------------------------
# Contratos numéricos, protocolos e higiene de produção (zero `assert`)
# ---------------------------------------------------------------------------


def test_protocols_envelope_invariants_and_zero_assert_in_production_module() -> None:
    """Valida protocolos runtime_checkable, invariantes de SpinDynamicsEnvelope e ausência de `assert`."""
    validator = SpintronicsMagnonicsValidator()
    assert isinstance(validator, SpintronicsMapperProtocol)
    assert isinstance(validator, SpintronicsValidatorProtocol)
    assert EMW_SPINTRONICS_MAGNONICS_PROFILE_ID == "emw_spintronics_magnonics"

    # Ressonância fora da banda [freq_min_ghz, freq_max_ghz]
    with pytest.raises(ValueError):
        SpinDynamicsEnvelope(
            freq_min_ghz=2.0,
            freq_max_ghz=28.0,
            freq_uncertainty_ghz=0.1,
            resonance_freq_ghz=35.0,
            resonance_uncertainty_ghz=0.2,
            applied_field_mt=120.0,
            damping_alpha=0.008,
            temperature_k=300.0,
            metric_name="acoustic_fmr_frequency",
            metric_value=14.6,
            metric_uncertainty=0.25,
            metric_unit="GHz",
        )

    # Gilbert damping fora de (0, 1] ou temperatura negativa ou NaN
    with pytest.raises(ValueError):
        SpinDynamicsEnvelope(
            freq_min_ghz=2.0,
            freq_max_ghz=28.0,
            freq_uncertainty_ghz=0.1,
            resonance_freq_ghz=14.6,
            resonance_uncertainty_ghz=0.2,
            applied_field_mt=120.0,
            damping_alpha=0.0,
            temperature_k=300.0,
            metric_name="acoustic_fmr_frequency",
            metric_value=14.6,
            metric_uncertainty=0.25,
            metric_unit="GHz",
        )

    with pytest.raises(ValueError):
        SpinDynamicsEnvelope(
            freq_min_ghz=2.0,
            freq_max_ghz=28.0,
            freq_uncertainty_ghz=0.1,
            resonance_freq_ghz=14.6,
            resonance_uncertainty_ghz=0.2,
            applied_field_mt=120.0,
            damping_alpha=0.01,
            temperature_k=-1.0,
            metric_name="acoustic_fmr_frequency",
            metric_value=14.6,
            metric_uncertainty=0.25,
            metric_unit="GHz",
        )

    # Zero `assert` em código de produção (seguro sob `python -O`)
    module_path = Path(__file__).resolve().parents[1] / "emw_spintronics_contracts.py"
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == []
