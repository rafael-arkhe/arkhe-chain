"""Testes de consumidor e validação fail-closed VVUQ para o perfil `emw_thz_pcm_aist`.

Verifica:
- Bloqueio fail-closed de promoção de envelopes numéricos CST/FEM (`DataOrigin.SIMULATION`)
  e teóricos (`DataOrigin.THEORETICAL`) a `EpistemicCategory.EVIDENCE` experimental;
- Bloqueio de todas as categorias em `FORBIDDEN_PROMOTION_SOURCES` e falsificação de origem
  no backend `CST_FEM`;
- Mapeamento estrito para `RealityExtension.PHYSICAL` (`PhysicalMeasurement`) validado pelo
  shape SHACL fechado e integrado a `ObservationGateway` + `RealityIRGraph`;
- Comparação VVUQ entre envelopes numéricos CST/FEM (Remon et al. 2026: MMPA 4.01-10.52 THz /
  RAB=89.61% e PCR>80% em 2.84-6.28 THz) e envelopes experimentais VNA/THz-TDS.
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

from reality_compiler.canonical_ids import loads_strict_json_object  # noqa: E402
from reality_compiler.emw_thz_contracts import (  # noqa: E402
    ALLOWED_MF2_DIELECTRIC_SPACERS,
    DIM_FREQUENCY,
    EMW_THZ_PCM_AIST_PROFILE_ID,
    PCM_AIST_STOICHIOMETRY,
    PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
    REMON_2026_DOI,
    REMON_2026_MMPA_NUMERICAL_ENVELOPE,
    REMON_2026_PCR_NUMERICAL_ENVELOPE,
    EmwAcquisitionBackend,
    EmwOperatingMode,
    EmwThzPcmAistArtifact,
    EmwThzPcmAistMapperProtocol,
    EmwThzPcmAistValidator,
    EmwThzPcmAistValidatorProtocol,
    Mf2DielectricSpacer,
    PcmAistPhaseState,
    SpectralEnvelope,
    VvuqEnvelopeVerdict,
)
from reality_compiler.ir_contracts import (  # noqa: E402
    DIMENSIONLESS,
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


def _make_cst_mmpa_artifact(
    *,
    origin: DataOrigin = DataOrigin.SIMULATION,
    category: EpistemicCategory = EpistemicCategory.PREDICTION,
    backend: EmwAcquisitionBackend = EmwAcquisitionBackend.CST_FEM,
    metadata_jcs: str = "{}",
) -> EmwThzPcmAistArtifact:
    return EmwThzPcmAistArtifact(
        artifact_id="cst-remon2026-mmpa-01",
        mode=EmwOperatingMode.MMPA,
        pcm_phase=PcmAistPhaseState.AMORPHOUS,
        backend=backend,
        origin=origin,
        epistemic_category=category,
        maturity=EpistemicMaturity.TESTED,
        envelope=REMON_2026_MMPA_NUMERICAL_ENVELOPE,
        source_id="cst-studio-fem-remon-2026",
        reference_doi=REMON_2026_DOI,
        metadata_jcs=metadata_jcs,
    )


def _make_cst_pcr_artifact(
    *,
    origin: DataOrigin = DataOrigin.SIMULATION,
    category: EpistemicCategory = EpistemicCategory.MODEL,
) -> EmwThzPcmAistArtifact:
    return EmwThzPcmAistArtifact(
        artifact_id="cst-remon2026-pcr-01",
        mode=EmwOperatingMode.PCR,
        pcm_phase=PcmAistPhaseState.CRYSTALLINE,
        backend=EmwAcquisitionBackend.CST_FEM,
        origin=origin,
        epistemic_category=category,
        maturity=EpistemicMaturity.TESTED,
        envelope=REMON_2026_PCR_NUMERICAL_ENVELOPE,
        source_id="cst-studio-fem-remon-2026",
        reference_doi=REMON_2026_DOI,
    )


def _make_experimental_vna_artifact(
    *,
    artifact_id: str = "vna-aist-mmpa-exp-01",
    mode: EmwOperatingMode = EmwOperatingMode.MMPA,
    pcm_phase: PcmAistPhaseState = PcmAistPhaseState.AMORPHOUS,
    backend: EmwAcquisitionBackend = EmwAcquisitionBackend.THZ_TDS,
    origin: DataOrigin = DataOrigin.EXPERIMENT,
    category: EpistemicCategory = EpistemicCategory.OBSERVATION,
    envelope: SpectralEnvelope | None = None,
    metadata_jcs: str = "{}",
) -> EmwThzPcmAistArtifact:
    resolved_env = envelope or SpectralEnvelope(
        freq_min_thz=4.12,
        freq_max_thz=10.38,
        freq_uncertainty_thz=0.08,
        metric_name="relative_absorption_bandwidth",
        metric_value=86.34,
        metric_uncertainty=1.2,
        metric_unit="%",
    )
    return EmwThzPcmAistArtifact(
        artifact_id=artifact_id,
        mode=mode,
        pcm_phase=pcm_phase,
        backend=backend,
        origin=origin,
        epistemic_category=category,
        maturity=EpistemicMaturity.IMPLEMENTED,
        envelope=resolved_env,
        source_id="lab-thz-tds-bench-01",
        observed_at_utc="2026-12-30T02:00:00Z",
        calibration=CalibrationMetadata(
            instrument_id="thz-tds-menlo-k15",
            calibrated_at_utc="2026-12-30T01:00:00Z",
            certificate_ref="cert-thz-2026-001",
        ),
        reference_doi=REMON_2026_DOI,
        metadata_jcs=metadata_jcs,
    )


# ---------------------------------------------------------------------------
# Guardrail 1: Teste consumidor obrigatório
# ---------------------------------------------------------------------------


def test_aist_stoichiometry_and_mf2_dielectric_enum() -> None:
    """Garante estequiometria Ag5In5Sb60Te30 e enum fechado MF2 (MgF2/CaF2/SrF2/BaF2) fail-closed."""
    validator = EmwThzPcmAistValidator()

    # 1. Estequiometria canônica e enum fechado dos quatro fluoretos físicos
    assert PCM_AIST_STOICHIOMETRY == "Ag5In5Sb60Te30"
    assert [member.value for member in Mf2DielectricSpacer] == ["MgF2", "CaF2", "SrF2", "BaF2"]
    assert ALLOWED_MF2_DIELECTRIC_SPACERS == frozenset({"MgF2", "CaF2", "SrF2", "BaF2"})

    # 2. A string divergente Ag3In4Sb76Te17 não pode existir no módulo de contrato
    module_source = (Path(__file__).resolve().parents[1] / "emw_thz_contracts.py").read_text(
        encoding="utf-8"
    )
    assert "Ag3In4Sb76Te17" not in module_source
    assert "Ag5In5Sb60Te30" in module_source

    # 3. Aceita os quatro fluoretos físicos e propaga estequiometria/dielétrico para o EpistemicNode
    for spacer in Mf2DielectricSpacer:
        artifact = EmwThzPcmAistArtifact(
            artifact_id=f"cst-remon2026-mmpa-{spacer.value.lower()}",
            mode=EmwOperatingMode.MMPA,
            pcm_phase=PcmAistPhaseState.AMORPHOUS,
            backend=EmwAcquisitionBackend.CST_FEM,
            origin=DataOrigin.SIMULATION,
            epistemic_category=EpistemicCategory.PREDICTION,
            maturity=EpistemicMaturity.TESTED,
            envelope=REMON_2026_MMPA_NUMERICAL_ENVELOPE,
            source_id="cst-studio-fem-remon-2026",
            pcm_stoichiometry=PCM_AIST_STOICHIOMETRY,
            dielectric_material=spacer,
            reference_doi=REMON_2026_DOI,
        )
        node = validator.to_physical_measurement_node(artifact)
        node_meta = loads_strict_json_object(node.metadata_jcs, context="node.metadata_jcs")
        assert node_meta["pcm_stoichiometry"] == "Ag5In5Sb60Te30"
        assert node_meta["dielectric_material"] == spacer.value

    # 4. Rejeita fail-closed o literal genérico 'MF2' no enum, no artefato e em metadata_jcs
    with pytest.raises(ValueError):
        Mf2DielectricSpacer("MF2")

    with pytest.raises(ValueError, match="dielectric_material"):
        EmwThzPcmAistArtifact(
            artifact_id="cst-bad-mf2-generic",
            mode=EmwOperatingMode.MMPA,
            pcm_phase=PcmAistPhaseState.AMORPHOUS,
            backend=EmwAcquisitionBackend.CST_FEM,
            origin=DataOrigin.SIMULATION,
            epistemic_category=EpistemicCategory.PREDICTION,
            maturity=EpistemicMaturity.TESTED,
            envelope=REMON_2026_MMPA_NUMERICAL_ENVELOPE,
            source_id="cst-studio-fem-remon-2026",
            dielectric_material="MF2",  # type: ignore[arg-type]
        )

    bad_meta_mf2 = _make_cst_mmpa_artifact(
        metadata_jcs=canonicalize_jcs({"dielectric_material": "MF2"}),
    )
    with pytest.raises(OntologyValidationError, match="dielectric_material"):
        validator.validate_artifact(bad_meta_mf2)

    # 5. Rejeita fail-closed estequiometria divergente Ag3In4Sb76Te17 no artefato e em metadata_jcs
    with pytest.raises(ValueError, match="pcm_stoichiometry"):
        EmwThzPcmAistArtifact(
            artifact_id="cst-bad-stoich",
            mode=EmwOperatingMode.MMPA,
            pcm_phase=PcmAistPhaseState.AMORPHOUS,
            backend=EmwAcquisitionBackend.CST_FEM,
            origin=DataOrigin.SIMULATION,
            epistemic_category=EpistemicCategory.PREDICTION,
            maturity=EpistemicMaturity.TESTED,
            envelope=REMON_2026_MMPA_NUMERICAL_ENVELOPE,
            source_id="cst-studio-fem-remon-2026",
            pcm_stoichiometry="Ag3In4Sb76Te17",
        )

    bad_meta_stoich = _make_cst_mmpa_artifact(
        metadata_jcs=canonicalize_jcs({"pcm_stoichiometry": "Ag3In4Sb76Te17"}),
    )
    with pytest.raises(OntologyValidationError, match="pcm_stoichiometry"):
        validator.validate_artifact(bad_meta_stoich)


def test_reality_ir_blocks_cst_simulation_promotion_to_empirical_evidence() -> None:
    """Envelope CST/FEM (`DataOrigin.SIMULATION`) nunca pode ser promovido a `EVIDENCE` experimental."""
    validator = EmwThzPcmAistValidator()
    parser = EpistemicParser()

    mmpa_cst = _make_cst_mmpa_artifact(
        origin=DataOrigin.SIMULATION,
        category=EpistemicCategory.PREDICTION,
    )
    pcr_cst = _make_cst_pcr_artifact(
        origin=DataOrigin.SIMULATION,
        category=EpistemicCategory.MODEL,
    )

    # 1. Mapeamento honesto como PREDICTION/MODEL na extensão PHYSICAL é permitido
    mmpa_node = validator.to_physical_measurement_node(mmpa_cst)
    pcr_node = validator.to_physical_measurement_node(pcr_cst)
    assert mmpa_node.extension is RealityExtension.PHYSICAL
    assert mmpa_node.symbol_type == PHYSICAL_MEASUREMENT_SYMBOL_TYPE
    assert mmpa_node.origin is DataOrigin.SIMULATION
    assert mmpa_node.is_synthetic is True
    assert pcr_node.category is EpistemicCategory.MODEL

    # 2. Tentativa de promoção a EVIDENCE experimental via validador falha fail-closed
    with pytest.raises(EpistemicLaunderingError, match="simulation"):
        validator.promote_to_experimental_evidence(mmpa_cst)

    with pytest.raises(EpistemicLaunderingError, match="simulation"):
        validator.promote_to_experimental_evidence(pcr_cst)

    # 3. Tentativa de promoção direta no EpistemicParser também falha fail-closed
    with pytest.raises(EpistemicLaunderingError):
        parser.promote_node(mmpa_node, EpistemicCategory.EVIDENCE)

    with pytest.raises(EpistemicLaunderingError):
        parser.promote_node(pcr_node, EpistemicCategory.EVIDENCE)


# ---------------------------------------------------------------------------
# Bloqueios fail-closed para THEORETICAL, origens proibidas e FORBIDDEN_PROMOTION_SOURCES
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
def test_blocks_non_experimental_origins_including_theoretical_from_evidence(
    forbidden_origin: DataOrigin,
) -> None:
    """Rejeita fail-closed SIMULATION, THEORETICAL, SYNTHETIC, DERIVED e UNKNOWN em promoção a EVIDENCE."""
    validator = EmwThzPcmAistValidator()
    artifact = _make_cst_mmpa_artifact(
        origin=forbidden_origin,
        category=EpistemicCategory.MODEL,
    )

    with pytest.raises(EpistemicLaunderingError):
        validator.promote_to_experimental_evidence(artifact)


@pytest.mark.parametrize(
    "source_category", sorted(FORBIDDEN_PROMOTION_SOURCES, key=lambda c: c.value)
)
def test_blocks_all_forbidden_promotion_sources_even_with_experimental_origin(
    source_category: EpistemicCategory,
) -> None:
    """Nenhuma categoria em FORBIDDEN_PROMOTION_SOURCES pode ser promovida a EVIDENCE experimental."""
    validator = EmwThzPcmAistValidator()
    gateway = ObservationGateway()
    artifact = _make_experimental_vna_artifact(
        origin=DataOrigin.EXPERIMENT,
        category=source_category,
    )
    raw = gateway.ingest(
        source_id=artifact.source_id,
        payload=artifact.envelope.to_physical_measurement_payload(),
        observed_at_utc=datetime(2026, 12, 30, 2, 0, 0, tzinfo=UTC),
    )

    with pytest.raises(EpistemicLaunderingError):
        validator.promote_to_experimental_evidence(artifact, observation_record=raw)


@pytest.mark.parametrize(
    "spoofed_origin",
    [DataOrigin.EXPERIMENT, DataOrigin.SENSOR],
)
def test_blocks_cst_fem_backend_spoofing_experimental_origin(spoofed_origin: DataOrigin) -> None:
    """Backend numérico CST_FEM tentando declarar origem EXPERIMENT ou SENSOR é bloqueado fail-closed."""
    validator = EmwThzPcmAistValidator()
    spoofed = _make_cst_mmpa_artifact(
        origin=spoofed_origin,
        category=EpistemicCategory.OBSERVATION,
        backend=EmwAcquisitionBackend.CST_FEM,
    )

    with pytest.raises(EpistemicLaunderingError):
        validator.validate_artifact(spoofed)

    with pytest.raises(EpistemicLaunderingError):
        validator.promote_to_experimental_evidence(spoofed)


def test_blocks_hidden_synthetic_metadata_on_experimental_artifact() -> None:
    """Metadados ocultando origem simulada/sintética em artefato VNA/THz-TDS são bloqueados."""
    validator = EmwThzPcmAistValidator()
    gateway = ObservationGateway()
    tainted = _make_experimental_vna_artifact(
        metadata_jcs=canonicalize_jcs({"origin": "simulation", "solver": "cst"}),
    )
    raw = gateway.ingest(
        source_id=tainted.source_id,
        payload=tainted.envelope.to_physical_measurement_payload(),
        observed_at_utc=datetime(2026, 12, 30, 2, 0, 0, tzinfo=UTC),
    )

    with pytest.raises(EpistemicLaunderingError):
        validator.validate_artifact(tainted)

    with pytest.raises(EpistemicLaunderingError):
        validator.promote_to_experimental_evidence(tainted, observation_record=raw)


def test_experimental_promotion_requires_observation_record_and_succeeds_with_integrity() -> None:
    """Promoção legítima de VNA/THz-TDS (OBSERVATION -> EVIDENCE) exige RawObservationRecord íntegro."""
    validator = EmwThzPcmAistValidator()
    gateway = ObservationGateway()
    exp_artifact = _make_experimental_vna_artifact(
        backend=EmwAcquisitionBackend.VNA,
        origin=DataOrigin.SENSOR,
        category=EpistemicCategory.OBSERVATION,
    )

    # Sem RawObservationRecord -> falha fail-closed
    with pytest.raises(EpistemicLaunderingError, match="RawObservationRecord"):
        validator.promote_to_experimental_evidence(exp_artifact, observation_record=None)

    raw = gateway.ingest(
        source_id=exp_artifact.source_id,
        payload=exp_artifact.envelope.to_physical_measurement_payload(),
        observed_at_utc=datetime(2026, 12, 30, 2, 0, 0, tzinfo=UTC),
    )
    evidence_node = validator.promote_to_experimental_evidence(
        exp_artifact,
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

    # Projeção dimensional SI (grandeza adimensional + largura de banda em THz)
    metric_qty, bw_qty = validator.to_measurement_quantities(exp_artifact)
    assert metric_qty.dimension == DIMENSIONLESS
    assert bw_qty.dimension == DIM_FREQUENCY
    assert bw_qty.unit_label == "THz"
    assert bw_qty.value == pytest.approx(exp_artifact.envelope.bandwidth_thz)


# ---------------------------------------------------------------------------
# Comparação VVUQ: Envelopes numéricos CST/FEM vs experimentais VNA/THz-TDS
# ---------------------------------------------------------------------------


def test_vvuq_comparison_remon_2026_mmpa_and_pcr_consistent_and_discrepant() -> None:
    """Compara envelopes numéricos CST/FEM (Remon 2026 MMPA e PCR) contra medições VNA/THz-TDS."""
    validator = EmwThzPcmAistValidator()

    # Caso 1: MMPA consistente dentro da tolerância (4.01-10.52 THz / RAB 89.61% vs 4.12-10.38 THz / 86.34%)
    num_mmpa = _make_cst_mmpa_artifact()
    exp_mmpa_ok = _make_experimental_vna_artifact()
    res_ok = validator.compare_numerical_vs_experimental(
        num_mmpa,
        exp_mmpa_ok,
        max_band_shift_thz=0.5,
        max_metric_delta=5.0,
    )
    assert res_ok.verdict is VvuqEnvelopeVerdict.CONSISTENT_WITHIN_ENVELOPE
    assert res_ok.overlap_bandwidth_thz == pytest.approx(10.38 - 4.12)
    assert len(res_ok.comparison_digest_sha256) == 64

    # Mesmo após comparação consistente, o artefato CST/FEM continua bloqueado para EVIDENCE
    with pytest.raises(EpistemicLaunderingError):
        validator.promote_to_experimental_evidence(num_mmpa)

    # Caso 2: PCR discrepante (deslocamento severo de banda e queda de PCR para 62%)
    num_pcr = _make_cst_pcr_artifact()
    exp_pcr_bad = _make_experimental_vna_artifact(
        artifact_id="vna-aist-pcr-exp-bad-01",
        mode=EmwOperatingMode.PCR,
        pcm_phase=PcmAistPhaseState.CRYSTALLINE,
        backend=EmwAcquisitionBackend.VNA,
        envelope=SpectralEnvelope(
            freq_min_thz=3.70,
            freq_max_thz=5.40,
            freq_uncertainty_thz=0.05,
            metric_name="polarization_conversion_ratio_min",
            metric_value=62.0,
            metric_uncertainty=1.5,
            metric_unit="%",
        ),
    )
    res_bad = validator.compare_numerical_vs_experimental(
        num_pcr,
        exp_pcr_bad,
        max_band_shift_thz=0.4,
        max_metric_delta=8.0,
    )
    assert res_bad.verdict is VvuqEnvelopeVerdict.DISCREPANT_OUT_OF_ENVELOPE
    assert len(res_bad.reasons) >= 2


def test_vvuq_comparison_rejects_numerical_vs_numerical_and_mode_or_unit_mismatch() -> None:
    """Bloqueia comparação numérico-vs-numérico, divergência de modo/fase e incompatibilidade de unidade."""
    validator = EmwThzPcmAistValidator()
    num_mmpa = _make_cst_mmpa_artifact()
    num_mmpa_2 = _make_cst_mmpa_artifact(origin=DataOrigin.THEORETICAL)
    exp_mmpa = _make_experimental_vna_artifact()
    exp_pcr = _make_experimental_vna_artifact(
        artifact_id="vna-pcr-01",
        mode=EmwOperatingMode.PCR,
        pcm_phase=PcmAistPhaseState.CRYSTALLINE,
        envelope=SpectralEnvelope(
            freq_min_thz=2.90,
            freq_max_thz=6.20,
            freq_uncertainty_thz=0.05,
            metric_name="polarization_conversion_ratio_min",
            metric_value=81.0,
            metric_uncertainty=1.0,
            metric_unit="%",
        ),
    )

    # Numérico vs numérico não é validação experimental
    with pytest.raises(EpistemicLaunderingError):
        validator.compare_numerical_vs_experimental(num_mmpa, num_mmpa_2)

    # Modo/fase incompatíveis (MMPA vs PCR)
    with pytest.raises(OntologyValidationError):
        validator.compare_numerical_vs_experimental(num_mmpa, exp_pcr)

    # Unidade incompatível (% vs 1)
    exp_ratio = _make_experimental_vna_artifact(
        artifact_id="vna-mmpa-ratio-01",
        envelope=SpectralEnvelope(
            freq_min_thz=4.10,
            freq_max_thz=10.40,
            freq_uncertainty_thz=0.05,
            metric_name="relative_absorption_bandwidth",
            metric_value=0.86,
            metric_uncertainty=0.01,
            metric_unit="1",
        ),
    )
    with pytest.raises(DimensionalMismatchError):
        validator.compare_numerical_vs_experimental(num_mmpa, exp_ratio)

    # Integração determinística no RealityIRGraph na extensão PHYSICAL
    gateway = ObservationGateway()
    raw = gateway.ingest(
        source_id=exp_mmpa.source_id,
        payload=exp_mmpa.envelope.to_physical_measurement_payload(),
        observed_at_utc=datetime(2026, 12, 30, 2, 0, 0, tzinfo=UTC),
    )
    num_node = validator.to_physical_measurement_node(num_mmpa)
    ev_node = validator.promote_to_experimental_evidence(exp_mmpa, observation_record=raw)
    graph = RealityIRGraph(
        graph_id="graph-emw-thz-pcm-aist-01",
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
    """Valida protocolos runtime_checkable, invariantes de SpectralEnvelope e ausência de `assert`."""
    validator = EmwThzPcmAistValidator()
    assert isinstance(validator, EmwThzPcmAistMapperProtocol)
    assert isinstance(validator, EmwThzPcmAistValidatorProtocol)
    assert EMW_THZ_PCM_AIST_PROFILE_ID == "emw_thz_pcm_aist"

    # Rejeita limites invertidos, incerteza negativa e valores não-finitos
    with pytest.raises(ValueError):
        SpectralEnvelope(
            freq_min_thz=10.52,
            freq_max_thz=4.01,
            freq_uncertainty_thz=0.05,
            metric_name="relative_absorption_bandwidth",
            metric_value=89.61,
            metric_uncertainty=0.5,
        )
    with pytest.raises(ValueError):
        SpectralEnvelope(
            freq_min_thz=4.01,
            freq_max_thz=10.52,
            freq_uncertainty_thz=-0.01,
            metric_name="relative_absorption_bandwidth",
            metric_value=89.61,
            metric_uncertainty=0.5,
        )
    with pytest.raises(ValueError):
        SpectralEnvelope(
            freq_min_thz=float("nan"),
            freq_max_thz=10.52,
            freq_uncertainty_thz=0.05,
            metric_name="relative_absorption_bandwidth",
            metric_value=89.61,
            metric_uncertainty=0.5,
        )

    # Zero `assert` em código de produção (seguro sob `python -O`)
    module_path = Path(__file__).resolve().parents[1] / "emw_thz_contracts.py"
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == []
