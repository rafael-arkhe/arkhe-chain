"""Testes consumidores fail-closed para ``ExperimentalNanophotonicsProfile`` (loop ``DSqVlhPf-uU``).

Valida o mapeamento normativo das 5 camadas epistêmicas de ``ExperimentalEvidenceTier``
para ``EpistemicCategory``, ``DataOrigin``, ``RealityIR.Physical`` e ``RealityIR.Quantum``,
garantindo rejeição fail-closed de *epistemic laundering* entre revisão de literatura,
simulação numérica (FEM), substrato de teste e dispositivo fabricado (clássico e quântico).
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

_PYTHON_ROOT = str(Path(__file__).resolve().parents[2])
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

from reality_compiler.ir_contracts import (  # noqa: E402
    EXPERIMENTAL_NANOPHOTONICS_PROFILE_ID,
    EXPERIMENTAL_NANOPHOTONICS_SUPPORTED_EXTENSIONS,
    EXPERIMENTAL_NANOPHOTONICS_TIER_SPECS,
    DataOrigin,
    EdgeRelation,
    EpistemicCategory,
    EpistemicLaunderingError,
    EpistemicMaturity,
    EpistemicNode,
    EpistemicParser,
    ExperimentalEvidenceTier,
    ExperimentalNanophotonicsProfile,
    ExperimentalNanophotonicsProfileProtocol,
    ObservationGateway,
    ObservationIntegrityError,
    OntologyRegistry,
    OntologyValidationError,
    RawObservationRecord,
    RealityExtension,
    RealityIREdge,
    RealityIRGraph,
)

# ---------------------------------------------------------------------------
# 1. Contrato de interface das 5 camadas epistêmicas (DSqVlhPf-uU)
# ---------------------------------------------------------------------------


def test_exp_qnp_five_tiers_contract_and_protocol_conformance() -> None:
    """Confirma exatamente 5 camadas epistêmicas com ranks monotônicos e conformidade de protocolo."""
    profile = ExperimentalNanophotonicsProfile()
    assert isinstance(profile, ExperimentalNanophotonicsProfileProtocol)
    assert profile.profile_id == EXPERIMENTAL_NANOPHOTONICS_PROFILE_ID
    assert profile.supported_extensions == EXPERIMENTAL_NANOPHOTONICS_SUPPORTED_EXTENSIONS
    assert profile.supported_extensions == frozenset(
        {RealityExtension.PHYSICAL, RealityExtension.QUANTUM}
    )

    tiers = list(ExperimentalEvidenceTier)
    assert len(tiers) == 5
    assert set(EXPERIMENTAL_NANOPHOTONICS_TIER_SPECS.keys()) == set(tiers)

    ranks = [profile.get_tier_spec(tier).epistemic_rank for tier in tiers]
    assert ranks == [1, 2, 3, 4, 5]

    # Camada desconhecida ou tipo inválido falha fail-closed
    with pytest.raises(EpistemicLaunderingError):
        profile.get_tier_spec("fabricated_device_magic")
    with pytest.raises(EpistemicLaunderingError):
        profile.get_tier_spec(123)  # type: ignore[arg-type]


def test_exp_qnp_ontology_registration_preserves_default_domain_isolation() -> None:
    """Registrar a ontologia do perfil não altera o OntologyRegistry padrão (RC-I13)."""
    default_registry = OntologyRegistry(load_defaults=True)
    assert not default_registry.is_symbol_allowed(
        RealityExtension.PHYSICAL,
        "NanophotonicFemSimulation",
        frozenset({RealityExtension.PHYSICAL}),
    )

    profile = ExperimentalNanophotonicsProfile()
    profile_registry = OntologyRegistry(load_defaults=True)
    profile.register_ontology(profile_registry)

    assert profile_registry.is_symbol_allowed(
        RealityExtension.PHYSICAL,
        "NanophotonicFemSimulation",
        frozenset({RealityExtension.PHYSICAL}),
    )
    assert profile_registry.is_symbol_allowed(
        RealityExtension.QUANTUM,
        "NanophotonicQuantumDeviceMeasurement",
        frozenset({RealityExtension.QUANTUM}),
    )
    # Registro padrão permanece isolado
    assert not default_registry.is_symbol_allowed(
        RealityExtension.PHYSICAL,
        "NanophotonicFemSimulation",
        frozenset({RealityExtension.PHYSICAL}),
    )


# ---------------------------------------------------------------------------
# 2. Caminhos positivos das 5 camadas + validação SHACL + grafo RealityIR
# ---------------------------------------------------------------------------


def test_exp_qnp_all_five_tiers_valid_roundtrip_and_provenance_graph() -> None:
    """Valida criação, validação SHACL, promoção intra-camada e exportação JCS/PROV-DM/RO-Crate."""
    gateway = ObservationGateway()
    profile = ExperimentalNanophotonicsProfile(parser=EpistemicParser())
    registry = OntologyRegistry(load_defaults=True)
    profile.register_ontology(registry)

    # Camada 1: Revisão de literatura
    lit_node = profile.parse_node(
        node_id="qnp-lit-01",
        tier=ExperimentalEvidenceTier.LITERATURE_REVIEW,
        category=EpistemicCategory.ASSUMPTION,
        maturity=EpistemicMaturity.SPECIFICATION_READY,
        extension=RealityExtension.PHYSICAL,
        symbol_type="NanophotonicLiteratureClaim",
        payload={
            "doi_or_ref": "10.1038/s41566-024-00001-x",
            "metric_name": "loaded_q_factor",
            "reported_value": 1.2e6,
            "unit": "1",
        },
        origin=DataOrigin.THEORETICAL,
        source_id="lit-review-dsqvlhpf",
    )
    assert lit_node.is_synthetic is False
    assert profile.extract_node_tier(lit_node) is ExperimentalEvidenceTier.LITERATURE_REVIEW
    assert profile.validate_node(lit_node, registry).conforms is True

    # Camada 2: Simulação numérica FEM
    fem_node = profile.parse_node(
        node_id="qnp-fem-01",
        tier=ExperimentalEvidenceTier.NUMERICAL_SIMULATION_FEM,
        category=EpistemicCategory.PREDICTION,
        maturity=EpistemicMaturity.IMPLEMENTED,
        extension=RealityExtension.PHYSICAL,
        symbol_type="NanophotonicFemSimulation",
        payload={
            "solver": "COMSOL-RF-6.2",
            "mesh_ref": "mesh-ring-resonator-v3",
            "metric_name": "loaded_q_factor",
            "simulated_value": 9.5e5,
            "unit": "1",
        },
        origin=DataOrigin.SIMULATION,
        source_id="fem-worker-01",
    )
    assert fem_node.is_synthetic is True
    assert profile.extract_node_tier(fem_node) is ExperimentalEvidenceTier.NUMERICAL_SIMULATION_FEM
    assert profile.validate_node(fem_node, registry).conforms is True

    # Camada 3: Caracterização em substrato de teste
    sub_payload = {
        "substrate_lot_id": "SIN-TEST-COUPON-2026-A",
        "metric_name": "propagation_loss",
        "value": 0.18,
        "uncertainty": 0.02,
        "unit": "dB/cm",
    }
    sub_obs = gateway.ingest(
        source_id="ellipsometer-bench-01",
        payload=sub_payload,
        observed_at_utc=datetime(2026, 12, 30, 9, 0, 0, tzinfo=UTC),
    )
    sub_node = profile.parse_node(
        node_id="qnp-sub-01",
        tier=ExperimentalEvidenceTier.TEST_SUBSTRATE_CHARACTERIZATION,
        category=EpistemicCategory.OBSERVATION,
        maturity=EpistemicMaturity.TESTED,
        extension=RealityExtension.PHYSICAL,
        symbol_type="NanophotonicTestSubstrateMeasurement",
        payload=sub_payload,
        origin=DataOrigin.SENSOR,
        observation_record=sub_obs,
    )
    assert sub_node.is_synthetic is False
    assert sub_node.observation_digest_sha256 == sub_obs.raw_digest_sha256
    assert profile.validate_node(sub_node, registry).conforms is True

    # Camada 4: Dispositivo fabricado — caracterização clássica (OBSERVATION -> EVIDENCE válida)
    dev_phys_payload = {
        "device_id": "ring-sin-chip04-d12",
        "wafer_run_id": "FAB-RUN-2026-W52",
        "metric_name": "loaded_q_factor",
        "value": 8.4e5,
        "uncertainty": 2.5e4,
        "unit": "1",
    }
    dev_phys_obs = gateway.ingest(
        source_id="tunable-laser-bench-02",
        payload=dev_phys_payload,
        observed_at_utc=datetime(2026, 12, 30, 10, 0, 0, tzinfo=UTC),
    )
    dev_phys_obs_node = profile.parse_node(
        node_id="qnp-dev-phys-01",
        tier=ExperimentalEvidenceTier.FABRICATED_DEVICE_CLASSICAL,
        category=EpistemicCategory.OBSERVATION,
        maturity=EpistemicMaturity.TESTED,
        extension=RealityExtension.PHYSICAL,
        symbol_type="NanophotonicFabricatedDeviceMeasurement",
        payload=dev_phys_payload,
        origin=DataOrigin.EXPERIMENT,
        observation_record=dev_phys_obs,
    )
    dev_phys_ev_node = profile.promote_node(
        dev_phys_obs_node,
        EpistemicCategory.EVIDENCE,
        target_maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
    )
    assert dev_phys_ev_node.category is EpistemicCategory.EVIDENCE
    assert dev_phys_ev_node.maturity is EpistemicMaturity.VERIFIED_IN_SCOPE
    assert profile.validate_node(dev_phys_ev_node, registry).conforms is True

    # Camada 5: Dispositivo fabricado — caracterização quântica (OBSERVATION -> EVIDENCE válida)
    dev_q_payload = {
        "device_id": "ring-sin-chip04-d12",
        "wafer_run_id": "FAB-RUN-2026-W52",
        "observable": "g2_zero_delay",
        "value": 0.032,
        "uncertainty": 0.004,
        "unit": "1",
    }
    dev_q_obs = gateway.ingest(
        source_id="snspd-cryo-bench-01",
        payload=dev_q_payload,
        observed_at_utc=datetime(2026, 12, 30, 11, 0, 0, tzinfo=UTC),
    )
    dev_q_obs_node = profile.parse_node(
        node_id="qnp-dev-q-01",
        tier=ExperimentalEvidenceTier.FABRICATED_DEVICE_QUANTUM,
        category=EpistemicCategory.OBSERVATION,
        maturity=EpistemicMaturity.TESTED,
        extension=RealityExtension.QUANTUM,
        symbol_type="NanophotonicQuantumDeviceMeasurement",
        payload=dev_q_payload,
        origin=DataOrigin.EXPERIMENT,
        observation_record=dev_q_obs,
    )
    dev_q_ev_node = profile.promote_node(
        dev_q_obs_node,
        EpistemicCategory.EVIDENCE,
        target_maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
    )
    assert dev_q_ev_node.category is EpistemicCategory.EVIDENCE
    assert profile.validate_node(dev_q_ev_node, registry).conforms is True

    # Integração ponta a ponta com RealityIRGraph (JCS, PROV-DM, RO-Crate 1.3)
    graph = RealityIRGraph(
        graph_id="dsqvlhpf-exp-qnp-graph-001",
        active_extensions=frozenset({RealityExtension.PHYSICAL, RealityExtension.QUANTUM}),
        nodes=(lit_node, fem_node, sub_node, dev_phys_ev_node, dev_q_ev_node),
        edges=(
            RealityIREdge(
                source_id="qnp-fem-01",
                target_id="qnp-dev-phys-01",
                relation=EdgeRelation.PREDICTS,
            ),
            RealityIREdge(
                source_id="qnp-dev-phys-01",
                target_id="qnp-dev-q-01",
                relation=EdgeRelation.SUPPORTS,
            ),
        ),
        created_at_utc="2026-12-30T11:05:00Z",
        title="Experimental Quantum Nanophotonics IR",
    )
    prov = graph.to_prov_dm()
    ro_crate = graph.to_ro_crate_1_3()
    assert len(graph.canonical_digest_sha256) == 64
    assert "rc:node/qnp-dev-q-01" in prov["entity"]
    assert any(item["@id"] == "#node/qnp-fem-01" for item in ro_crate["@graph"])
    meta_dev_q = json.loads(dev_q_ev_node.metadata_jcs)
    assert meta_dev_q["profile_id"] == EXPERIMENTAL_NANOPHOTONICS_PROFILE_ID
    assert meta_dev_q["evidence_tier"] == "fabricated_device_quantum"
    assert meta_dev_q["evidence_tier_rank"] == 5


# ---------------------------------------------------------------------------
# 3. Bloqueios fail-closed de epistemic laundering: FEM
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "forbidden_category",
    [EpistemicCategory.OBSERVATION, EpistemicCategory.EVIDENCE],
)
def test_exp_qnp_fem_simulation_cannot_be_labeled_observation_or_evidence(
    forbidden_category: EpistemicCategory,
) -> None:
    """Simulação FEM nunca pode ser rotulada como OBSERVATION ou EVIDENCE."""
    profile = ExperimentalNanophotonicsProfile()
    with pytest.raises(EpistemicLaunderingError):
        profile.parse_node(
            node_id="fem-launder-cat",
            tier=ExperimentalEvidenceTier.NUMERICAL_SIMULATION_FEM,
            category=forbidden_category,
            maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
            extension=RealityExtension.PHYSICAL,
            symbol_type="NanophotonicFemSimulation",
            payload={
                "solver": "COMSOL",
                "mesh_ref": "m1",
                "metric_name": "q",
                "simulated_value": 1e6,
                "unit": "1",
            },
            origin=DataOrigin.SIMULATION,
        )


@pytest.mark.parametrize(
    "forbidden_origin",
    [DataOrigin.EXPERIMENT, DataOrigin.SENSOR, DataOrigin.THEORETICAL, DataOrigin.DERIVED],
)
def test_exp_qnp_fem_simulation_rejects_non_synthetic_origins_and_false_flag(
    forbidden_origin: DataOrigin,
) -> None:
    """Simulação FEM rejeita origens empíricas/teóricas e rejeita is_synthetic=False explícito."""
    profile = ExperimentalNanophotonicsProfile()
    with pytest.raises(EpistemicLaunderingError):
        profile.parse_node(
            node_id="fem-launder-origin",
            tier=ExperimentalEvidenceTier.NUMERICAL_SIMULATION_FEM,
            category=EpistemicCategory.PREDICTION,
            maturity=EpistemicMaturity.IMPLEMENTED,
            extension=RealityExtension.PHYSICAL,
            symbol_type="NanophotonicFemSimulation",
            payload={
                "solver": "Lumerical-FDTD",
                "mesh_ref": "m2",
                "metric_name": "transmission",
                "simulated_value": 0.94,
                "unit": "1",
            },
            origin=forbidden_origin,
        )

    with pytest.raises(EpistemicLaunderingError):
        profile.parse_node(
            node_id="fem-launder-flag",
            tier=ExperimentalEvidenceTier.NUMERICAL_SIMULATION_FEM,
            category=EpistemicCategory.PREDICTION,
            maturity=EpistemicMaturity.IMPLEMENTED,
            extension=RealityExtension.PHYSICAL,
            symbol_type="NanophotonicFemSimulation",
            payload={
                "solver": "Lumerical-FDTD",
                "mesh_ref": "m2",
                "metric_name": "transmission",
                "simulated_value": 0.94,
                "unit": "1",
            },
            origin=DataOrigin.SIMULATION,
            is_synthetic=False,
        )


@pytest.mark.parametrize(
    "target_tier",
    [
        ExperimentalEvidenceTier.TEST_SUBSTRATE_CHARACTERIZATION,
        ExperimentalEvidenceTier.FABRICATED_DEVICE_CLASSICAL,
        ExperimentalEvidenceTier.FABRICATED_DEVICE_QUANTUM,
    ],
)
def test_exp_qnp_fem_cannot_be_promoted_to_substrate_or_fabricated_device(
    target_tier: ExperimentalEvidenceTier,
) -> None:
    """Bloqueia epistemic laundering de FEM para substrato de teste ou dispositivo fabricado."""
    gateway = ObservationGateway()
    profile = ExperimentalNanophotonicsProfile()

    fem_node = profile.parse_node(
        node_id="fem-base",
        tier=ExperimentalEvidenceTier.NUMERICAL_SIMULATION_FEM,
        category=EpistemicCategory.MODEL,
        maturity=EpistemicMaturity.IMPLEMENTED,
        extension=RealityExtension.PHYSICAL,
        symbol_type="NanophotonicFemSimulation",
        payload={
            "solver": "COMSOL",
            "mesh_ref": "m3",
            "metric_name": "q",
            "simulated_value": 1e6,
            "unit": "1",
        },
        origin=DataOrigin.SIMULATION,
    )

    with pytest.raises(EpistemicLaunderingError):
        profile.promote_node(
            fem_node,
            EpistemicCategory.OBSERVATION,
            target_tier=target_tier,
        )

    obs = gateway.ingest(
        source_id="bench-fake",
        payload={"value": 1e6, "uncertainty": 10.0, "unit": "1"},
        observed_at_utc="2026-12-30T12:00:00Z",
    )
    target_ext = (
        RealityExtension.QUANTUM
        if target_tier is ExperimentalEvidenceTier.FABRICATED_DEVICE_QUANTUM
        else RealityExtension.PHYSICAL
    )
    with pytest.raises(EpistemicLaunderingError):
        profile.parse_node(
            node_id="fem-to-empirical-source-tier",
            tier=target_tier,
            category=EpistemicCategory.OBSERVATION,
            maturity=EpistemicMaturity.TESTED,
            extension=target_ext,
            symbol_type="PhysicalMeasurement"
            if target_ext is RealityExtension.PHYSICAL
            else "QuantumState",
            payload={"value": 1e6, "uncertainty": 10.0, "unit": "1"},
            origin=DataOrigin.EXPERIMENT,
            source_tier=ExperimentalEvidenceTier.NUMERICAL_SIMULATION_FEM,
            observation_record=obs,
        )


# ---------------------------------------------------------------------------
# 4. Bloqueios fail-closed de epistemic laundering: Revisão de Literatura
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "forbidden_category",
    [EpistemicCategory.OBSERVATION, EpistemicCategory.EVIDENCE],
)
def test_exp_qnp_literature_review_cannot_be_observation_or_evidence(
    forbidden_category: EpistemicCategory,
) -> None:
    """Revisão de literatura não pode ser rotulada como OBSERVATION ou EVIDENCE local."""
    profile = ExperimentalNanophotonicsProfile()
    with pytest.raises(EpistemicLaunderingError):
        profile.parse_node(
            node_id="lit-launder-cat",
            tier=ExperimentalEvidenceTier.LITERATURE_REVIEW,
            category=forbidden_category,
            maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
            extension=RealityExtension.QUANTUM,
            symbol_type="NanophotonicQuantumLiteratureClaim",
            payload={
                "doi_or_ref": "10.1103/PhysRevLett.130.000001",
                "observable": "g2_zero_delay",
                "reported_value": 0.01,
                "unit": "1",
            },
            origin=DataOrigin.THEORETICAL,
        )


@pytest.mark.parametrize(
    "target_tier",
    [
        ExperimentalEvidenceTier.TEST_SUBSTRATE_CHARACTERIZATION,
        ExperimentalEvidenceTier.FABRICATED_DEVICE_CLASSICAL,
        ExperimentalEvidenceTier.FABRICATED_DEVICE_QUANTUM,
    ],
)
def test_exp_qnp_literature_review_cannot_be_promoted_to_empirical_tiers(
    target_tier: ExperimentalEvidenceTier,
) -> None:
    """Bloqueia epistemic laundering de revisão de literatura para substrato ou dispositivo fabricado."""
    profile = ExperimentalNanophotonicsProfile()
    lit_node = profile.parse_node(
        node_id="lit-base",
        tier=ExperimentalEvidenceTier.LITERATURE_REVIEW,
        category=EpistemicCategory.HYPOTHESIS,
        maturity=EpistemicMaturity.SPECIFICATION_READY,
        extension=RealityExtension.PHYSICAL,
        symbol_type="NanophotonicLiteratureClaim",
        payload={
            "doi_or_ref": "10.1038/s41566-025-00002-y",
            "metric_name": "insertion_loss",
            "reported_value": 0.4,
            "unit": "dB",
        },
        origin=DataOrigin.DERIVED,
    )

    with pytest.raises(EpistemicLaunderingError):
        profile.promote_node(
            lit_node,
            EpistemicCategory.EVIDENCE,
            target_tier=target_tier,
        )

    # Origem experimental declarada sob revisão de literatura também falha
    with pytest.raises(EpistemicLaunderingError):
        profile.parse_node(
            node_id="lit-origin-exp",
            tier=ExperimentalEvidenceTier.LITERATURE_REVIEW,
            category=EpistemicCategory.ASSUMPTION,
            maturity=EpistemicMaturity.SPECIFICATION_READY,
            extension=RealityExtension.PHYSICAL,
            symbol_type="NanophotonicLiteratureClaim",
            payload={
                "doi_or_ref": "10.1038/s41566-025-00002-y",
                "metric_name": "insertion_loss",
                "reported_value": 0.4,
                "unit": "dB",
            },
            origin=DataOrigin.EXPERIMENT,
        )


# ---------------------------------------------------------------------------
# 5. Bloqueios fail-closed de epistemic laundering: Substrato de Teste
# ---------------------------------------------------------------------------


def test_exp_qnp_test_substrate_cannot_be_laundered_as_fabricated_device_or_quantum() -> None:
    """Substrato de teste não pode virar EVIDENCE, não pode usar RealityIR.Quantum nem promover para dispositivo fabricado."""
    gateway = ObservationGateway()
    profile = ExperimentalNanophotonicsProfile()

    sub_payload = {
        "substrate_lot_id": "SUB-COUPON-09",
        "metric_name": "refractive_index",
        "value": 1.996,
        "uncertainty": 0.002,
        "unit": "1",
    }
    sub_obs = gateway.ingest(
        source_id="ellipsometer-09",
        payload=sub_payload,
        observed_at_utc="2026-12-30T12:15:00Z",
    )

    # 1. Substrato de teste sem RawObservationRecord falha fail-closed (RC-I04)
    with pytest.raises(EpistemicLaunderingError, match="RawObservationRecord"):
        profile.parse_node(
            node_id="sub-no-obs",
            tier=ExperimentalEvidenceTier.TEST_SUBSTRATE_CHARACTERIZATION,
            category=EpistemicCategory.OBSERVATION,
            maturity=EpistemicMaturity.TESTED,
            extension=RealityExtension.PHYSICAL,
            symbol_type="NanophotonicTestSubstrateMeasurement",
            payload=sub_payload,
            origin=DataOrigin.SENSOR,
            observation_record=None,
        )

    # 2. Substrato de teste rotulado como EVIDENCE de dispositivo falha fail-closed
    with pytest.raises(EpistemicLaunderingError):
        profile.parse_node(
            node_id="sub-as-evidence",
            tier=ExperimentalEvidenceTier.TEST_SUBSTRATE_CHARACTERIZATION,
            category=EpistemicCategory.EVIDENCE,
            maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
            extension=RealityExtension.PHYSICAL,
            symbol_type="NanophotonicTestSubstrateMeasurement",
            payload=sub_payload,
            origin=DataOrigin.SENSOR,
            observation_record=sub_obs,
        )

    # 3. Substrato de teste declarado sob RealityIR.Quantum falha fail-closed
    with pytest.raises(OntologyValidationError):
        profile.parse_node(
            node_id="sub-as-quantum",
            tier=ExperimentalEvidenceTier.TEST_SUBSTRATE_CHARACTERIZATION,
            category=EpistemicCategory.OBSERVATION,
            maturity=EpistemicMaturity.TESTED,
            extension=RealityExtension.QUANTUM,
            symbol_type="NanophotonicTestSubstrateMeasurement",
            payload=sub_payload,
            origin=DataOrigin.SENSOR,
            observation_record=sub_obs,
        )

    # 4. Nó legítimo de substrato de teste não pode ser promovido para EVIDENCE nem para dispositivo fabricado
    sub_node = profile.parse_node(
        node_id="sub-valid",
        tier=ExperimentalEvidenceTier.TEST_SUBSTRATE_CHARACTERIZATION,
        category=EpistemicCategory.OBSERVATION,
        maturity=EpistemicMaturity.TESTED,
        extension=RealityExtension.PHYSICAL,
        symbol_type="NanophotonicTestSubstrateMeasurement",
        payload=sub_payload,
        origin=DataOrigin.SENSOR,
        observation_record=sub_obs,
    )

    with pytest.raises(EpistemicLaunderingError):
        profile.promote_node(sub_node, EpistemicCategory.EVIDENCE)

    with pytest.raises(EpistemicLaunderingError):
        profile.promote_node(
            sub_node,
            EpistemicCategory.EVIDENCE,
            target_tier=ExperimentalEvidenceTier.FABRICATED_DEVICE_CLASSICAL,
        )

    with pytest.raises(EpistemicLaunderingError):
        profile.promote_node(
            sub_node,
            EpistemicCategory.EVIDENCE,
            target_tier=ExperimentalEvidenceTier.FABRICATED_DEVICE_QUANTUM,
        )

    # 5. Derivação via source_tier=TEST_SUBSTRATE_CHARACTERIZATION -> FABRICATED_DEVICE_* falha
    with pytest.raises(EpistemicLaunderingError):
        profile.parse_node(
            node_id="sub-to-dev",
            tier=ExperimentalEvidenceTier.FABRICATED_DEVICE_CLASSICAL,
            category=EpistemicCategory.EVIDENCE,
            maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
            extension=RealityExtension.PHYSICAL,
            symbol_type="NanophotonicFabricatedDeviceMeasurement",
            payload={
                "device_id": "chip-01",
                "wafer_run_id": "W52",
                "metric_name": "refractive_index",
                "value": 1.996,
                "uncertainty": 0.002,
                "unit": "1",
            },
            origin=DataOrigin.EXPERIMENT,
            source_tier=ExperimentalEvidenceTier.TEST_SUBSTRATE_CHARACTERIZATION,
            observation_record=sub_obs,
        )


# ---------------------------------------------------------------------------
# 6. Bloqueios fail-closed: Dispositivo Fabricado Clássico vs Quântico e Fronteiras
# ---------------------------------------------------------------------------


def test_exp_qnp_fabricated_device_classical_vs_quantum_and_tamper_guards() -> None:
    """Separa estritamente RealityIR.Physical vs RealityIR.Quantum, rejeita synthetic/spoofing/tamper."""
    gateway = ObservationGateway()
    profile = ExperimentalNanophotonicsProfile()

    phys_payload = {
        "device_id": "chip-04-d12",
        "wafer_run_id": "FAB-W52",
        "metric_name": "extinction_ratio",
        "value": 24.5,
        "uncertainty": 0.3,
        "unit": "dB",
    }
    phys_obs = gateway.ingest(
        source_id="osa-bench-04",
        payload=phys_payload,
        observed_at_utc="2026-12-30T13:00:00Z",
    )

    # 1. Dispositivo clássico não pode declarar RealityIR.Quantum
    with pytest.raises(OntologyValidationError):
        profile.parse_node(
            node_id="dev-phys-wrong-ext",
            tier=ExperimentalEvidenceTier.FABRICATED_DEVICE_CLASSICAL,
            category=EpistemicCategory.OBSERVATION,
            maturity=EpistemicMaturity.TESTED,
            extension=RealityExtension.QUANTUM,
            symbol_type="NanophotonicFabricatedDeviceMeasurement",
            payload=phys_payload,
            origin=DataOrigin.EXPERIMENT,
            observation_record=phys_obs,
        )

    # 2. Dispositivo quântico não pode declarar RealityIR.Physical
    with pytest.raises(OntologyValidationError):
        profile.parse_node(
            node_id="dev-q-wrong-ext",
            tier=ExperimentalEvidenceTier.FABRICATED_DEVICE_QUANTUM,
            category=EpistemicCategory.OBSERVATION,
            maturity=EpistemicMaturity.TESTED,
            extension=RealityExtension.PHYSICAL,
            symbol_type="NanophotonicQuantumDeviceMeasurement",
            payload=phys_payload,
            origin=DataOrigin.EXPERIMENT,
            observation_record=phys_obs,
        )

    # 3. Dispositivo clássico não pode ser promovido para dispositivo quântico
    phys_node = profile.parse_node(
        node_id="dev-phys-ok",
        tier=ExperimentalEvidenceTier.FABRICATED_DEVICE_CLASSICAL,
        category=EpistemicCategory.OBSERVATION,
        maturity=EpistemicMaturity.TESTED,
        extension=RealityExtension.PHYSICAL,
        symbol_type="NanophotonicFabricatedDeviceMeasurement",
        payload=phys_payload,
        origin=DataOrigin.EXPERIMENT,
        observation_record=phys_obs,
    )
    with pytest.raises(EpistemicLaunderingError):
        profile.promote_node(
            phys_node,
            EpistemicCategory.EVIDENCE,
            target_tier=ExperimentalEvidenceTier.FABRICATED_DEVICE_QUANTUM,
        )

    # 4. Dado sintético oculto em metadata ou payload é rejeitado em dispositivo fabricado
    with pytest.raises(EpistemicLaunderingError):
        profile.parse_node(
            node_id="dev-hidden-synth",
            tier=ExperimentalEvidenceTier.FABRICATED_DEVICE_QUANTUM,
            category=EpistemicCategory.EVIDENCE,
            maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
            extension=RealityExtension.QUANTUM,
            symbol_type="NanophotonicQuantumDeviceMeasurement",
            payload={
                "device_id": "chip-04-d12",
                "wafer_run_id": "FAB-W52",
                "observable": "hom_visibility",
                "value": 0.98,
                "uncertainty": 0.01,
                "unit": "1",
            },
            origin=DataOrigin.EXPERIMENT,
            observation_record=phys_obs,
            metadata={"origin": "simulation"},
        )

    # 5. Extensão fora de Physical/Quantum (ex.: Core, Cognitive) é rejeitada fail-closed
    with pytest.raises(OntologyValidationError):
        profile.parse_node(
            node_id="dev-wrong-core-ext",
            tier=ExperimentalEvidenceTier.LITERATURE_REVIEW,
            category=EpistemicCategory.MODEL,
            maturity=EpistemicMaturity.SPECIFICATION_READY,
            extension=RealityExtension.CORE,
            symbol_type="GenericEntity",
            payload={"label": "fora de escopo"},
            origin=DataOrigin.THEORETICAL,
        )

    # 6. Symbol spoofing: usar símbolo FEM sob camada de dispositivo fabricado falha fail-closed
    with pytest.raises(EpistemicLaunderingError, match="símbolo"):
        profile.parse_node(
            node_id="dev-symbol-spoof",
            tier=ExperimentalEvidenceTier.FABRICATED_DEVICE_CLASSICAL,
            category=EpistemicCategory.OBSERVATION,
            maturity=EpistemicMaturity.TESTED,
            extension=RealityExtension.PHYSICAL,
            symbol_type="NanophotonicFemSimulation",
            payload=phys_payload,
            origin=DataOrigin.EXPERIMENT,
            observation_record=phys_obs,
        )

    # 7. Conflito de metadata["evidence_tier"] com tier declarado falha fail-closed
    with pytest.raises(EpistemicLaunderingError, match="Conflito de metadados"):
        profile.parse_node(
            node_id="dev-meta-conflict",
            tier=ExperimentalEvidenceTier.FABRICATED_DEVICE_CLASSICAL,
            category=EpistemicCategory.OBSERVATION,
            maturity=EpistemicMaturity.TESTED,
            extension=RealityExtension.PHYSICAL,
            symbol_type="NanophotonicFabricatedDeviceMeasurement",
            payload=phys_payload,
            origin=DataOrigin.EXPERIMENT,
            observation_record=phys_obs,
            metadata={"evidence_tier": "numerical_simulation_fem"},
        )

    # 8. RawObservationRecord adulterado é rejeitado fail-closed (ObservationIntegrityError)
    tampered_obs = RawObservationRecord(
        observation_id=phys_obs.observation_id,
        source_id=phys_obs.source_id,
        observed_at_utc=phys_obs.observed_at_utc,
        raw_payload_jcs='{"tampered":true}',
        raw_digest_sha256=phys_obs.raw_digest_sha256,
        metadata_jcs=phys_obs.metadata_jcs,
    )
    with pytest.raises(ObservationIntegrityError):
        profile.parse_node(
            node_id="dev-tampered-obs",
            tier=ExperimentalEvidenceTier.FABRICATED_DEVICE_CLASSICAL,
            category=EpistemicCategory.OBSERVATION,
            maturity=EpistemicMaturity.TESTED,
            extension=RealityExtension.PHYSICAL,
            symbol_type="NanophotonicFabricatedDeviceMeasurement",
            payload=phys_payload,
            origin=DataOrigin.EXPERIMENT,
            observation_record=tampered_obs,
        )

    # 9. validate_node detecta EpistemicNode forjado manualmente fora do perfil
    forged_node = EpistemicNode(
        node_id="forged-sub-evidence",
        category=EpistemicCategory.EVIDENCE,
        maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
        extension=RealityExtension.PHYSICAL,
        symbol_type="NanophotonicTestSubstrateMeasurement",
        payload_jcs=json.dumps(
            {
                "substrate_lot_id": "S1",
                "metric_name": "loss",
                "value": 0.1,
                "uncertainty": 0.01,
                "unit": "dB/cm",
            }
        ),
        origin=DataOrigin.SENSOR,
        is_synthetic=False,
        observation_digest_sha256=phys_obs.raw_digest_sha256,
        metadata_jcs='{"evidence_tier":"test_substrate_characterization"}',
    )
    registry = OntologyRegistry(load_defaults=True)
    profile.register_ontology(registry)
    with pytest.raises(EpistemicLaunderingError):
        profile.validate_node(forged_node, registry)
