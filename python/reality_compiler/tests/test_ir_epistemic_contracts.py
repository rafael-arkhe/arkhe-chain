"""Testes de consumidor e integração do núcleo Reality IR, Proveniência & Anti-Epistemic Laundering.

Cobre os casos normativos ``RC-T001``, ``RC-T002``, ``RC-T004``, ``RC-T005``, ``RC-T013`` e ``RC-T016`` (positivos e negativos fail-closed)
dos subsistemas ``RC-M01``, ``RC-M02``, ``RC-M03``, ``RC-M04`` e ``RC-M06``.
"""

from __future__ import annotations

import math
import sys
from datetime import UTC, datetime
from fractions import Fraction
from pathlib import Path

import pytest

_PYTHON_ROOT = str(Path(__file__).resolve().parents[2])
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

from reality_compiler.ir_contracts import (  # noqa: E402
    DIM_LENGTH,
    DIM_TIME,
    DIM_VELOCITY,
    DIMENSIONLESS,
    PROV_DM_SPEC_URI,
    RO_CRATE_1_3_CONTEXT,
    RO_CRATE_1_3_SPEC_URI,
    CalibrationMetadata,
    CanonicalizationError,
    DataOrigin,
    DimensionalMismatchError,
    DimensionVector,
    EdgeRelation,
    EpistemicCategory,
    EpistemicLaunderingError,
    EpistemicMaturity,
    EpistemicNode,
    EpistemicParser,
    MeasurementEngine,
    MeasurementQuantity,
    ObservationGateway,
    ObservationIntegrityError,
    OntologyRegistry,
    OntologyValidationError,
    ProvenanceActivity,
    ProvenanceAgent,
    RawObservationRecord,
    RealityExtension,
    RealityIREdge,
    RealityIRGraph,
    ShaclNodeShape,
    ShaclPropertyConstraint,
    ShaclShapeValidator,
    canonicalize_jcs,
    sha256_jcs_digest,
)

# ---------------------------------------------------------------------------
# RC-T001: Separação epistêmica estrita e bloqueio de epistemic laundering
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source_cat",
    [
        EpistemicCategory.UNKNOWN,
        EpistemicCategory.HYPOTHESIS,
        EpistemicCategory.INFERENCE,
        EpistemicCategory.PREDICTION,
        EpistemicCategory.MODEL,
        EpistemicCategory.ASSUMPTION,
    ],
)
@pytest.mark.parametrize(
    "target_cat",
    [
        EpistemicCategory.OBSERVATION,
        EpistemicCategory.EVIDENCE,
    ],
)
def test_rc_t001_epistemic_separation_blocks_laundering(
    source_cat: EpistemicCategory,
    target_cat: EpistemicCategory,
) -> None:
    """Promoção silenciosa de UNKNOWN/HYPOTHESIS/INFERENCE/PREDICTION/MODEL para OBSERVATION/EVIDENCE falha fail-closed."""
    assert len(EpistemicCategory) == 9
    assert len(EpistemicMaturity) == 6

    parser = EpistemicParser()

    # Caminho 1: tentativa de promoção direta durante parse_node
    with pytest.raises(EpistemicLaunderingError):
        parser.parse_node(
            node_id=f"launder-{source_cat.value.lower()}-to-{target_cat.value.lower()}",
            category=target_cat,
            maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
            extension=RealityExtension.CORE,
            symbol_type="GenericEntity",
            payload={"label": "tentativa de lavagem epistêmica"},
            origin=DataOrigin.DERIVED,
            source_category=source_cat,
        )

    # Caminho 2: criação válida na categoria original seguida de tentativa de promote_node
    node = parser.parse_node(
        node_id=f"node-{source_cat.value.lower()}",
        category=source_cat,
        maturity=EpistemicMaturity.SPECIFICATION_READY,
        extension=RealityExtension.CORE,
        symbol_type="GenericEntity",
        payload={"label": "afirmação não observacional"},
        origin=DataOrigin.THEORETICAL,
    )
    assert node.category is source_cat

    with pytest.raises(EpistemicLaunderingError):
        parser.promote_node(node, target_cat)


def test_rc_t001_valid_observation_to_evidence_promotion_succeeds() -> None:
    """Promoção legítima de OBSERVATION empírica não-sintética para EVIDENCE é aceita."""
    gateway = ObservationGateway()
    raw = gateway.ingest(
        source_id="sensor-thermo-01",
        payload={"value": 298.15, "uncertainty": 0.05, "unit": "K"},
        observed_at_utc=datetime(2026, 12, 29, 10, 0, 0, tzinfo=UTC),
    )
    parser = EpistemicParser()
    obs_node = parser.parse_node(
        node_id="obs-temp-01",
        category=EpistemicCategory.OBSERVATION,
        maturity=EpistemicMaturity.IMPLEMENTED,
        extension=RealityExtension.PHYSICAL,
        symbol_type="PhysicalMeasurement",
        payload={"value": 298.15, "uncertainty": 0.05, "unit": "K"},
        origin=DataOrigin.SENSOR,
        observation_record=raw,
    )
    ev_node = parser.promote_node(
        obs_node,
        EpistemicCategory.EVIDENCE,
        target_maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
    )
    assert ev_node.category is EpistemicCategory.EVIDENCE
    assert ev_node.maturity is EpistemicMaturity.VERIFIED_IN_SCOPE
    assert ev_node.observation_digest_sha256 == raw.raw_digest_sha256


# ---------------------------------------------------------------------------
# RC-T002: Dados sintéticos ou simulados não podem ser rotulados como OBSERVATION/EVIDENCE
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "target_cat",
    [EpistemicCategory.OBSERVATION, EpistemicCategory.EVIDENCE],
)
def test_rc_t002_synthetic_data_cannot_be_labeled_observation(
    target_cat: EpistemicCategory,
) -> None:
    """Dado sintético ou simulado rotulado como OBSERVATION ou EVIDENCE é rejeitado fail-closed."""
    parser = EpistemicParser()

    # Flag explícita is_synthetic=True
    with pytest.raises(EpistemicLaunderingError):
        parser.parse_node(
            node_id="synth-flag",
            category=target_cat,
            maturity=EpistemicMaturity.TESTED,
            extension=RealityExtension.PHYSICAL,
            symbol_type="PhysicalMeasurement",
            payload={"value": 9.81, "uncertainty": 0.01, "unit": "m/s^2"},
            origin=DataOrigin.SENSOR,
            is_synthetic=True,
        )

    # Origem declarada como "simulation"
    with pytest.raises(EpistemicLaunderingError):
        parser.parse_node(
            node_id="synth-origin",
            category=target_cat,
            maturity=EpistemicMaturity.TESTED,
            extension=RealityExtension.PHYSICAL,
            symbol_type="PhysicalMeasurement",
            payload={"value": 9.81, "uncertainty": 0.01, "unit": "m/s^2"},
            origin="simulation",
        )

    # Origem sintética escondida dentro do payload ou metadata
    with pytest.raises(EpistemicLaunderingError):
        parser.parse_node(
            node_id="synth-metadata",
            category=target_cat,
            maturity=EpistemicMaturity.TESTED,
            extension=RealityExtension.CORE,
            symbol_type="GenericEntity",
            payload={"label": "simulacao"},
            origin=DataOrigin.EXPERIMENT,
            metadata={"origin": "simulation"},
        )

    # Construção direta do dataclass também deve ser fail-closed
    with pytest.raises(EpistemicLaunderingError):
        EpistemicNode(
            node_id="synth-direct",
            category=target_cat,
            maturity=EpistemicMaturity.TESTED,
            extension=RealityExtension.CORE,
            symbol_type="GenericEntity",
            payload_jcs='{"label":"direto"}',
            origin=DataOrigin.SIMULATION,
            is_synthetic=False,
        )

    # Dado simulado rotulado honestamente como PREDICTION ou MODEL é permitido
    honest_node = parser.parse_node(
        node_id="honest-sim-pred",
        category=EpistemicCategory.PREDICTION,
        maturity=EpistemicMaturity.TESTED,
        extension=RealityExtension.PHYSICAL,
        symbol_type="PhysicalMeasurement",
        payload={"value": 9.81, "uncertainty": 0.01, "unit": "m/s^2"},
        origin="simulation",
        is_synthetic=True,
    )
    assert honest_node.category is EpistemicCategory.PREDICTION
    assert honest_node.is_synthetic is True


# ---------------------------------------------------------------------------
# RC-T004 (RC-I04): Proveniência completa e imutabilidade no ObservationGateway
# ---------------------------------------------------------------------------


def test_rc_t004_provenance_completeness_and_observation_immutability() -> None:
    """Rejeita proveniência ausente (source_id vazio) e detecta adulteração pós-ingestão fail-closed."""
    gateway = ObservationGateway()
    original_payload = {"z_temp": 300.0, "a_sensor": "pt100", "readings": [1, 2, 3]}
    observed_at = datetime(2026, 12, 29, 12, 30, 0, tzinfo=UTC)

    # Negativo (fail-closed): proveniência (source_id) ausente ou em branco é rejeitada
    with pytest.raises(ObservationIntegrityError, match="source_id"):
        gateway.ingest(
            source_id="   ",
            payload=original_payload,
            observed_at_utc=observed_at,
        )

    record = gateway.ingest(
        source_id="lab-bench-01",
        payload=original_payload,
        observed_at_utc=observed_at,
        metadata={"site": "sp-01"},
        observation_id="obs-bench-001",
    )

    # Digest deve bater com o RFC 8785 JCS independentemente da ordem de chaves
    reordered_payload = {"readings": [1, 2, 3], "a_sensor": "pt100", "z_temp": 300.0}
    assert record.raw_digest_sha256 == sha256_jcs_digest(reordered_payload)
    assert record.observed_at_utc == "2026-12-29T12:30:00Z"
    assert gateway.verify_integrity(record, candidate_payload=reordered_payload) is True

    # Mutar o dicionário do chamador pós-ingestão não altera o snapshot armazenado
    original_payload["z_temp"] = 999.9
    original_payload["readings"].append(4)
    stored = gateway.get_record("obs-bench-001")
    assert stored.raw_digest_sha256 == record.raw_digest_sha256

    # Verificar o payload mutado contra o registro imutável falha fail-closed
    with pytest.raises(ObservationIntegrityError):
        gateway.verify_integrity(stored, candidate_payload=original_payload)

    # Registro adulterado manualmente (digest divergente) falha fail-closed
    tampered_record = RawObservationRecord(
        observation_id=record.observation_id,
        source_id=record.source_id,
        observed_at_utc=record.observed_at_utc,
        raw_payload_jcs='{"a_sensor":"pt100","readings":[1,2,3],"z_temp":999}',
        raw_digest_sha256=record.raw_digest_sha256,
        metadata_jcs=record.metadata_jcs,
    )
    with pytest.raises(ObservationIntegrityError):
        gateway.verify_integrity(tampered_record)

    # Tentar sobrescrever o mesmo observation_id com payload diferente falha fail-closed
    with pytest.raises(ObservationIntegrityError):
        gateway.ingest(
            source_id="lab-bench-01",
            payload={"z_temp": 301.0},
            observed_at_utc=observed_at,
            observation_id="obs-bench-001",
        )


# ---------------------------------------------------------------------------
# RC-T005 (RC-I05): Preservação de incerteza e análise dimensional SI
# ---------------------------------------------------------------------------


def test_rc_t005_uncertainty_preservation_and_dimensional_analysis() -> None:
    """Soma de metro + segundo falha com DimensionalMismatchError; produto/razão/potência propagam dimensão e sigma."""
    engine = MeasurementEngine()
    cal = CalibrationMetadata(
        instrument_id="laser-interferometer-01",
        calibrated_at_utc="2026-12-01T00:00:00Z",
        calibration_factor=1.0,
        offset=0.0,
        certificate_ref="ISO-17025-2026-001",
    )

    distance = MeasurementQuantity(
        value=10.0,
        uncertainty=0.2,
        dimension=DIM_LENGTH,
        unit_label="m",
        resolution=0.01,
        calibration=cal,
    )
    delta_distance = MeasurementQuantity(
        value=5.0,
        uncertainty=0.3,
        dimension=DIM_LENGTH,
        unit_label="m",
    )
    duration = MeasurementQuantity(
        value=2.0,
        uncertainty=0.1,
        dimension=DIM_TIME,
        unit_label="s",
    )

    # Negativo: metro + segundo e metro - segundo falham fail-closed
    with pytest.raises(DimensionalMismatchError):
        engine.add(distance, duration)
    with pytest.raises(DimensionalMismatchError):
        engine.sub(distance, duration)

    # Positivo: soma e subtração compatíveis propagam sigma em quadratura
    total_dist = engine.add(distance, delta_distance)
    assert total_dist.dimension == DIM_LENGTH
    assert math.isclose(total_dist.value, 15.0)
    assert math.isclose(total_dist.uncertainty, math.sqrt(0.2**2 + 0.3**2))

    diff_dist = engine.sub(distance, delta_distance)
    assert diff_dist.dimension == DIM_LENGTH
    assert math.isclose(diff_dist.value, 5.0)
    assert math.isclose(diff_dist.uncertainty, math.sqrt(0.2**2 + 0.3**2))

    # Positivo: divisão distância / tempo -> velocidade (m/s)
    velocity = engine.div(distance, duration)
    assert velocity.dimension == DIM_VELOCITY
    assert math.isclose(velocity.value, 5.0)
    expected_v_sigma = 5.0 * math.sqrt((0.2 / 10.0) ** 2 + (0.1 / 2.0) ** 2)
    assert math.isclose(velocity.uncertainty, expected_v_sigma, rel_tol=1e-12)

    # Positivo: produto distância * tempo -> m*s
    prod = engine.mul(distance, duration)
    assert prod.dimension == DimensionVector(length=Fraction(1), time=Fraction(1))
    assert math.isclose(prod.value, 20.0)
    expected_p_sigma = 20.0 * math.sqrt((0.2 / 10.0) ** 2 + (0.1 / 2.0) ** 2)
    assert math.isclose(prod.uncertainty, expected_p_sigma, rel_tol=1e-12)

    # Positivo: potência distância^2 -> área (m^2)
    area = engine.pow(distance, 2)
    assert area.dimension == DimensionVector(length=Fraction(2))
    assert math.isclose(area.value, 100.0)
    assert math.isclose(area.uncertainty, abs(2.0 * 10.0) * 0.2, rel_tol=1e-12)

    # Negativo: incerteza negativa ou divisão por zero rejeitados fail-closed
    with pytest.raises(ValueError):
        MeasurementQuantity(value=1.0, uncertainty=-0.01, dimension=DIMENSIONLESS)
    with pytest.raises(ZeroDivisionError):
        engine.div(distance, MeasurementQuantity(value=0.0, uncertainty=0.01, dimension=DIM_TIME))


# ---------------------------------------------------------------------------
# RC-T013 (RC-I13): Isolamento de extensões ontológicas e validação SHACL-like
# ---------------------------------------------------------------------------


def test_rc_t013_domain_isolation_ontology_extension_and_shacl_validation() -> None:
    """Extensão não ativa, vazamento de símbolos entre extensões ou violação SHACL falham fail-closed."""
    registry = OntologyRegistry(load_defaults=True)
    validator = ShaclShapeValidator(registry)
    parser = EpistemicParser()

    active_physical_only = frozenset({RealityExtension.CORE, RealityExtension.PHYSICAL})

    # Caso positivo: PhysicalMeasurement válido sob extensão ativa
    valid_phys = parser.parse_node(
        node_id="phys-01",
        category=EpistemicCategory.OBSERVATION,
        maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
        extension=RealityExtension.PHYSICAL,
        symbol_type="PhysicalMeasurement",
        payload={"value": 12.5, "uncertainty": 0.1, "unit": "m"},
        origin=DataOrigin.SENSOR,
    )
    report = validator.validate_node(valid_phys, active_physical_only)
    assert report.conforms is True
    assert report.violations == ()

    # Negativo 1: nó usa extensão Quantum que não está ativa
    quantum_node = parser.parse_node(
        node_id="q-01",
        category=EpistemicCategory.MODEL,
        maturity=EpistemicMaturity.IMPLEMENTED,
        extension=RealityExtension.QUANTUM,
        symbol_type="QuantumState",
        payload={"hilbert_dim": 2, "purity": 0.99},
        origin=DataOrigin.THEORETICAL,
    )
    with pytest.raises(OntologyValidationError):
        validator.validate_node(quantum_node, active_physical_only)

    # Negativo 2: vazamento de símbolo QuantumState declarado falsamente sob RealityIR.Physical
    leaked_symbol_node = parser.parse_node(
        node_id="leak-01",
        category=EpistemicCategory.MODEL,
        maturity=EpistemicMaturity.IMPLEMENTED,
        extension=RealityExtension.PHYSICAL,
        symbol_type="QuantumState",
        payload={"hilbert_dim": 2, "purity": 0.99},
        origin=DataOrigin.THEORETICAL,
    )
    with pytest.raises(OntologyValidationError, match="Vazamento de símbolo"):
        validator.validate_node(leaked_symbol_node, active_physical_only)

    # Negativo 3: violação de shape SHACL (incerteza negativa + campo obrigatório ausente + campo extra)
    invalid_shacl_node = parser.parse_node(
        node_id="phys-bad",
        category=EpistemicCategory.HYPOTHESIS,
        maturity=EpistemicMaturity.SPECIFICATION_READY,
        extension=RealityExtension.PHYSICAL,
        symbol_type="PhysicalMeasurement",
        payload={"value": 12.5, "uncertainty": -1.0, "extra_field": True},
        origin=DataOrigin.THEORETICAL,
    )
    with pytest.raises(OntologyValidationError):
        validator.validate_node(invalid_shacl_node, active_physical_only)

    # Modo diagnóstico (fail_closed=False) retorna relatório estruturado com violações
    diag_report = validator.validate_node(
        invalid_shacl_node, active_physical_only, fail_closed=False
    )
    assert diag_report.conforms is False
    assert len(diag_report.violations) >= 3

    # Extensão customizada com shape incompatível é rejeitada fail-closed
    with pytest.raises(OntologyValidationError):
        registry.register_extension(
            RealityExtension.BIOLOGICAL,
            symbols=("CustomAssay",),
            shapes=(
                ShaclNodeShape(
                    shape_id="rc:shape:mismatch",
                    extension=RealityExtension.COGNITIVE,
                    target_symbol_type="CustomAssay",
                    properties=(
                        ShaclPropertyConstraint(path="id", expected_type="str", min_count=1),
                    ),
                ),
            ),
        )


# ---------------------------------------------------------------------------
# RC-T016 (RC-I16): Metadados de reprodutibilidade — Reality IR JCS, PROV-DM e RO-Crate 1.3
# ---------------------------------------------------------------------------


def test_rc_t016_reproducibility_metadata_jcs_prov_dm_and_ro_crate_13() -> None:
    """Canonicalização JCS determinística independente de ordem, exportação PROV-DM e manifesto RO-Crate 1.3."""
    gateway = ObservationGateway()
    parser = EpistemicParser()

    raw_obs = gateway.ingest(
        source_id="sensor-pendulum-01",
        payload={"unit": "s", "value": 2.01, "uncertainty": 0.02},
        observed_at_utc="2026-12-29T15:00:00Z",
    )

    node_obs_a = parser.parse_node(
        node_id="n1-obs",
        category=EpistemicCategory.OBSERVATION,
        maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
        extension=RealityExtension.PHYSICAL,
        symbol_type="PhysicalMeasurement",
        payload={"unit": "s", "value": 2.01, "uncertainty": 0.02},
        origin=DataOrigin.SENSOR,
        observation_record=raw_obs,
    )
    node_obs_b = parser.parse_node(
        node_id="n1-obs",
        category=EpistemicCategory.OBSERVATION,
        maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
        extension=RealityExtension.PHYSICAL,
        symbol_type="PhysicalMeasurement",
        payload={"uncertainty": 0.02, "value": 2.01, "unit": "s"},
        origin=DataOrigin.SENSOR,
        observation_record=raw_obs,
    )

    node_model = parser.parse_node(
        node_id="n2-model",
        category=EpistemicCategory.MODEL,
        maturity=EpistemicMaturity.TESTED,
        extension=RealityExtension.CAUSAL,
        symbol_type="CausalMechanism",
        payload={"effect": "period", "cause": "length", "identifiable": True},
        origin=DataOrigin.THEORETICAL,
        source_id="compiler-agent-01",
    )

    edge = RealityIREdge(
        source_id="n1-obs",
        target_id="n2-model",
        relation=EdgeRelation.SUPPORTS,
    )
    agent = ProvenanceAgent(agent_id="compiler-agent-01", name="Reality Compiler v0.1")
    activity = ProvenanceActivity(
        activity_id="act-001",
        label="Compile Pendulum Experiment",
        started_at_utc="2026-12-29T15:00:01Z",
        ended_at_utc="2026-12-29T15:00:02Z",
        agent_id="compiler-agent-01",
    )

    active_exts = frozenset(
        {RealityExtension.CORE, RealityExtension.PHYSICAL, RealityExtension.CAUSAL}
    )

    # Dois grafos equivalentes construídos com ordem distinta de nós e chaves
    graph_1 = RealityIRGraph(
        graph_id="graph-pendulum-001",
        active_extensions=active_exts,
        nodes=(node_obs_a, node_model),
        edges=(edge,),
        agents=(agent,),
        activities=(activity,),
        created_at_utc="2026-12-29T15:00:02Z",
        title="Pendulum Reality IR",
    )
    graph_2 = RealityIRGraph(
        graph_id="graph-pendulum-001",
        active_extensions=frozenset(
            {RealityExtension.CAUSAL, RealityExtension.PHYSICAL, RealityExtension.CORE}
        ),
        nodes=(node_model, node_obs_b),
        edges=(edge,),
        agents=(agent,),
        activities=(activity,),
        created_at_utc="2026-12-29T15:00:02Z",
        title="Pendulum Reality IR",
    )

    assert graph_1.to_canonical_jcs() == graph_2.to_canonical_jcs()
    assert graph_1.canonical_digest_sha256 == graph_2.canonical_digest_sha256
    assert len(graph_1.canonical_digest_sha256) == 64

    # RFC 8785 rejeita NaN / Infinity fail-closed
    with pytest.raises(CanonicalizationError):
        canonicalize_jcs({"bad": float("nan")})
    with pytest.raises(CanonicalizationError):
        canonicalize_jcs({"bad": float("inf")})

    # Exportação W3C PROV-DM
    prov = graph_1.to_prov_dm()
    for required_section in (
        "entity",
        "activity",
        "agent",
        "wasDerivedFrom",
        "wasGeneratedBy",
        "wasAttributedTo",
    ):
        assert required_section in prov
        assert len(prov[required_section]) >= 1
    assert "rc:node/n1-obs" in prov["entity"]
    assert "rc:node/n2-model" in prov["entity"]
    assert (
        prov["entity"]["rc:graph/graph-pendulum-001"]["rc:canonicalDigestSha256"]
        == graph_1.canonical_digest_sha256
    )

    # Exportação RO-Crate 1.3
    ro_crate = graph_1.to_ro_crate_1_3()
    assert ro_crate["@context"] == RO_CRATE_1_3_CONTEXT
    graph_items = {item["@id"]: item for item in ro_crate["@graph"]}
    assert "ro-crate-metadata.json" in graph_items
    assert graph_items["ro-crate-metadata.json"]["conformsTo"] == {"@id": RO_CRATE_1_3_SPEC_URI}
    assert "./" in graph_items
    assert graph_items["./"]["sha256"] == graph_1.canonical_digest_sha256
    assert graph_items["reality-ir.jcs.json"]["sha256"] == graph_1.canonical_digest_sha256
    assert graph_items["provenance.prov.json"]["conformsTo"] == {"@id": PROV_DM_SPEC_URI}
    assert graph_items["#node/n1-obs"]["observationDigestSha256"] == raw_obs.raw_digest_sha256
