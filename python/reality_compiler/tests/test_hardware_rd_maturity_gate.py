"""Testes consumidores e negativos fail-closed do portão de maturidade Hardware R&D (`H0–H6` / `H01–H05`).

Valida:
- Teste consumidor obrigatório ``test_rejects_simulated_data_at_h4_h6`` garantindo que dados
  simulados, sintéticos, teóricos, derivados ou desconhecidos jamais avancem nos estados físicos
  ``H4–H6``;
- Fechamento dos catálogos ``H01–H05`` (5 domínios) e ``H0–H6`` (7 estados) sobre
  ``RealityExtension.PHYSICAL`` com reuso direto de ``EpistemicCategory`` e ``DataOrigin`` de
  ``reality_compiler.ir_contracts``;
- Transições válidas completas ``H0 -> H1 -> H2 -> H3 -> H4 -> H5 -> H6`` com integração a
  ``ObservationGateway`` e emissão determinística de ``HardwareRdTransitionReceipt``;
- Bloqueio fail-closed de epistemic laundering em ``H0–H3``, spoofing de metadados em ``H4–H6``,
  verificação circular em ``H5–H6``, saltos/regressões de estado e ausência de ``assert`` em
  código de produção (segurança sob ``python -O``).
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

from reality_compiler.hardware_rd_maturity import (  # noqa: E402
    ALLOWED_PHYSICAL_ORIGINS,
    CANONICAL_HARDWARE_RD_DOMAINS,
    CANONICAL_HARDWARE_RD_STATES,
    COMPUTATIONAL_RESEARCH_STATES,
    EXPECTED_HARDWARE_RD_DOMAIN_COUNT,
    EXPECTED_HARDWARE_RD_STATE_COUNT,
    FORBIDDEN_PHYSICAL_ORIGINS,
    HARDWARE_RD_MATURITY_SCHEMA_VERSION,
    HARDWARE_RD_STATE_ORDER,
    PHYSICAL_TESTING_STATES,
    HardwareRdDomain,
    HardwareRdEpistemicViolationError,
    HardwareRdEvidenceArtifact,
    HardwareRdMaturityGate,
    HardwareRdMaturityGateProtocol,
    HardwareRdMaturityState,
    HardwareRdMaturityStateMachine,
    HardwareRdPhaseKind,
    HardwareRdSchemaValidationError,
    HardwareRdStateMachineProtocol,
    HardwareRdTransitionError,
)
from reality_compiler.ir_contracts import (  # noqa: E402
    DataOrigin,
    EpistemicCategory,
    EpistemicLaunderingError,
    EpistemicMaturity,
    ObservationGateway,
    RawObservationRecord,
    RealityExtension,
)


def _make_physical_observation(observation_id: str = "obs-bench-001") -> RawObservationRecord:
    gateway = ObservationGateway()
    return gateway.ingest(
        observation_id=observation_id,
        source_id="bench-instrument-01",
        payload={"measured_db": -18.4, "temp_k": 296.15},
        observed_at_utc=datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC),
        metadata={"instrument": "vna-calibrated", "origin": "experiment"},
    )


def _advance_to_h3(domain: HardwareRdDomain) -> HardwareRdMaturityStateMachine:
    sm = HardwareRdMaturityStateMachine(domain=domain)
    sm.advance(
        HardwareRdEvidenceArtifact(
            artifact_id=f"{domain.value.lower()}-h0",
            domain=domain,
            target_state=HardwareRdMaturityState.H0,
            origin=DataOrigin.THEORETICAL,
            epistemic_category=EpistemicCategory.HYPOTHESIS,
            epistemic_maturity=EpistemicMaturity.SPECIFICATION_READY,
            source_id="theory-team",
        )
    )
    sm.advance(
        HardwareRdEvidenceArtifact(
            artifact_id=f"{domain.value.lower()}-h1",
            domain=domain,
            target_state=HardwareRdMaturityState.H1,
            origin=DataOrigin.SIMULATION,
            epistemic_category=EpistemicCategory.MODEL,
            epistemic_maturity=EpistemicMaturity.IMPLEMENTED,
            source_id="sim-solver-v1",
        )
    )
    sm.advance(
        HardwareRdEvidenceArtifact(
            artifact_id=f"{domain.value.lower()}-h2",
            domain=domain,
            target_state=HardwareRdMaturityState.H2,
            origin=DataOrigin.SIMULATION,
            epistemic_category=EpistemicCategory.PREDICTION,
            epistemic_maturity=EpistemicMaturity.TESTED,
            source_id="vvuq-runner",
        )
    )
    sm.advance(
        HardwareRdEvidenceArtifact(
            artifact_id=f"{domain.value.lower()}-h3",
            domain=domain,
            target_state=HardwareRdMaturityState.H3,
            origin=DataOrigin.DERIVED,
            epistemic_category=EpistemicCategory.MODEL,
            epistemic_maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
            source_id="design-freeze-board",
        )
    )
    return sm


def _make_valid_physical_artifact(
    domain: HardwareRdDomain,
    state: HardwareRdMaturityState,
    *,
    origin: DataOrigin = DataOrigin.EXPERIMENT,
    category: EpistemicCategory | None = None,
    maturity: EpistemicMaturity = EpistemicMaturity.VERIFIED_IN_SCOPE,
    source_id: str = "bench-lab-alpha",
    independent_verifier_id: str | None = "independent-qa-lab-beta",
    observation_record: RawObservationRecord | None = None,
    metadata_jcs: str = "{}",
) -> HardwareRdEvidenceArtifact:
    resolved_category = category or (
        EpistemicCategory.EVIDENCE
        if state is HardwareRdMaturityState.H6
        else EpistemicCategory.OBSERVATION
    )
    resolved_obs = (
        observation_record
        if observation_record is not None
        else _make_physical_observation(f"obs-{domain.value.lower()}-{state.value.lower()}")
    )
    return HardwareRdEvidenceArtifact(
        artifact_id=f"{domain.value.lower()}-{state.value.lower()}",
        domain=domain,
        target_state=state,
        origin=origin,
        epistemic_category=resolved_category,
        epistemic_maturity=maturity,
        source_id=source_id,
        observation_record=resolved_obs,
        independent_verifier_id=independent_verifier_id,
        metadata_jcs=metadata_jcs,
    )


def test_rejects_simulated_data_at_h4_h6() -> None:
    """Teste consumidor obrigatório: dados simulados ou não empíricos são rejeitados fail-closed em H4–H6."""
    gate = HardwareRdMaturityGate()
    obs = _make_physical_observation("obs-simulated-attempt")

    for physical_state in (
        HardwareRdMaturityState.H4,
        HardwareRdMaturityState.H5,
        HardwareRdMaturityState.H6,
    ):
        for forbidden_origin in (
            DataOrigin.SIMULATION,
            DataOrigin.SYNTHETIC,
            DataOrigin.THEORETICAL,
            DataOrigin.DERIVED,
            DataOrigin.UNKNOWN,
        ):
            artifact = HardwareRdEvidenceArtifact(
                artifact_id=f"spoof-{physical_state.value.lower()}-{forbidden_origin.value}",
                domain=HardwareRdDomain.H03,
                target_state=physical_state,
                origin=forbidden_origin,
                epistemic_category=EpistemicCategory.EVIDENCE,
                epistemic_maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
                source_id="sim-cluster-01",
                observation_record=obs,
                independent_verifier_id="independent-auditor-01",
            )
            with pytest.raises(HardwareRdEpistemicViolationError) as exc_info:
                gate.validate_artifact(artifact)
            assert isinstance(exc_info.value, EpistemicLaunderingError)
            assert "FAIL_CLOSED:" in str(exc_info.value)

    # Verifica que a máquina de estados em H3 não avança nem muta o histórico ao receber SIMULATION em H4
    sm = _advance_to_h3(HardwareRdDomain.H01)
    assert sm.current_state is HardwareRdMaturityState.H3
    history_len_before = len(sm.history)

    simulated_h4 = HardwareRdEvidenceArtifact(
        artifact_id="h01-h4-simulated-blocked",
        domain=HardwareRdDomain.H01,
        target_state=HardwareRdMaturityState.H4,
        origin=DataOrigin.SIMULATION,
        epistemic_category=EpistemicCategory.PREDICTION,
        epistemic_maturity=EpistemicMaturity.TESTED,
        source_id="rtl-simulator",
        observation_record=obs,
    )
    with pytest.raises(HardwareRdEpistemicViolationError):
        sm.advance(simulated_h4)

    assert sm.current_state is HardwareRdMaturityState.H3
    assert len(sm.history) == history_len_before

    # Avança legitimamente para H4 e verifica bloqueio de SIMULATION em H5 e H6
    sm.advance(_make_valid_physical_artifact(HardwareRdDomain.H01, HardwareRdMaturityState.H4))
    assert sm.current_state is HardwareRdMaturityState.H4

    with pytest.raises(HardwareRdEpistemicViolationError):
        sm.advance(
            HardwareRdEvidenceArtifact(
                artifact_id="h01-h5-simulated-blocked",
                domain=HardwareRdDomain.H01,
                target_state=HardwareRdMaturityState.H5,
                origin=DataOrigin.SIMULATION,
                epistemic_category=EpistemicCategory.OBSERVATION,
                epistemic_maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
                source_id="hil-sim",
                observation_record=obs,
                independent_verifier_id="qa-verifier",
            )
        )
    assert sm.current_state is HardwareRdMaturityState.H4

    sm.advance(_make_valid_physical_artifact(HardwareRdDomain.H01, HardwareRdMaturityState.H5))
    assert sm.current_state is HardwareRdMaturityState.H5

    with pytest.raises(HardwareRdEpistemicViolationError):
        sm.advance(
            HardwareRdEvidenceArtifact(
                artifact_id="h01-h6-simulated-blocked",
                domain=HardwareRdDomain.H01,
                target_state=HardwareRdMaturityState.H6,
                origin=DataOrigin.SIMULATION,
                epistemic_category=EpistemicCategory.EVIDENCE,
                epistemic_maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
                source_id="digital-twin",
                observation_record=obs,
                independent_verifier_id="qa-verifier",
            )
        )
    assert sm.current_state is HardwareRdMaturityState.H5


def test_catalog_completeness_h01_h05_and_h0_h6() -> None:
    assert len(HardwareRdDomain) == EXPECTED_HARDWARE_RD_DOMAIN_COUNT == 5
    assert len(CANONICAL_HARDWARE_RD_DOMAINS) == 5
    assert {d.value for d in HardwareRdDomain} == {"H01", "H02", "H03", "H04", "H05"}

    assert len(HardwareRdMaturityState) == EXPECTED_HARDWARE_RD_STATE_COUNT == 7
    assert len(CANONICAL_HARDWARE_RD_STATES) == 7
    assert tuple(s.value for s in HARDWARE_RD_STATE_ORDER) == (
        "H0",
        "H1",
        "H2",
        "H3",
        "H4",
        "H5",
        "H6",
    )

    assert COMPUTATIONAL_RESEARCH_STATES == {
        HardwareRdMaturityState.H0,
        HardwareRdMaturityState.H1,
        HardwareRdMaturityState.H2,
        HardwareRdMaturityState.H3,
    }
    assert PHYSICAL_TESTING_STATES == {
        HardwareRdMaturityState.H4,
        HardwareRdMaturityState.H5,
        HardwareRdMaturityState.H6,
    }
    assert ALLOWED_PHYSICAL_ORIGINS == {DataOrigin.EXPERIMENT, DataOrigin.SENSOR}
    assert DataOrigin.SIMULATION in FORBIDDEN_PHYSICAL_ORIGINS
    assert DataOrigin.SYNTHETIC in FORBIDDEN_PHYSICAL_ORIGINS

    for spec in CANONICAL_HARDWARE_RD_DOMAINS.values():
        assert spec.target_extension is RealityExtension.PHYSICAL
        assert len(spec.physical_bench_examples) >= 1

    for idx, state in enumerate(HARDWARE_RD_STATE_ORDER):
        state_spec = CANONICAL_HARDWARE_RD_STATES[state]
        assert state_spec.order == idx
        if state in PHYSICAL_TESTING_STATES:
            assert state_spec.phase_kind is HardwareRdPhaseKind.PHYSICAL_TESTING
            assert state_spec.requires_physical_test is True
            assert state_spec.requires_observation_record is True
        else:
            assert state_spec.phase_kind is HardwareRdPhaseKind.COMPUTATIONAL_RESEARCH
            assert state_spec.requires_physical_test is False


@pytest.mark.parametrize("domain", list(HardwareRdDomain))
def test_full_valid_lifecycle_h0_to_h6_all_domains(domain: HardwareRdDomain) -> None:
    gate = HardwareRdMaturityGate()
    sm = _advance_to_h3(domain)
    assert isinstance(gate, HardwareRdMaturityGateProtocol)
    assert isinstance(sm, HardwareRdStateMachineProtocol)

    r4 = sm.advance(
        _make_valid_physical_artifact(
            domain,
            HardwareRdMaturityState.H4,
            origin=DataOrigin.EXPERIMENT,
            category=EpistemicCategory.OBSERVATION,
            maturity=EpistemicMaturity.TESTED,
            independent_verifier_id=None,
        )
    )
    r5 = sm.advance(
        _make_valid_physical_artifact(
            domain,
            HardwareRdMaturityState.H5,
            origin=DataOrigin.SENSOR,
            category=EpistemicCategory.OBSERVATION,
            maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
        )
    )
    r6 = sm.advance(
        _make_valid_physical_artifact(
            domain,
            HardwareRdMaturityState.H6,
            origin=DataOrigin.EXPERIMENT,
            category=EpistemicCategory.EVIDENCE,
            maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
        )
    )

    assert sm.current_state is HardwareRdMaturityState.H6
    assert len(sm.history) == 7
    assert tuple(r.to_state for r in sm.history) == HARDWARE_RD_STATE_ORDER
    assert r4.physical_evidence_verified is True
    assert r5.physical_evidence_verified is True
    assert r6.physical_evidence_verified is True
    assert r6.schema_version == HARDWARE_RD_MATURITY_SCHEMA_VERSION
    assert r6.target_extension is RealityExtension.PHYSICAL
    assert len(r6.receipt_digest_sha256) == 64

    # Determinismo do digest ao reavaliar a mesma transição
    re_eval = gate.evaluate_transition(
        HardwareRdMaturityState.H5,
        _make_valid_physical_artifact(
            domain,
            HardwareRdMaturityState.H6,
            origin=DataOrigin.EXPERIMENT,
            category=EpistemicCategory.EVIDENCE,
            maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
            observation_record=_make_physical_observation(f"obs-{domain.value.lower()}-h6"),
        ),
    )
    assert re_eval.receipt_digest_sha256 == r6.receipt_digest_sha256


def test_rejects_metadata_spoofing_at_h4_h6() -> None:
    gate = HardwareRdMaturityGate()
    spoofed_payloads = (
        '{"is_synthetic": true}',
        '{"synthetic": true}',
        '{"simulated": true}',
        '{"origin": "simulation"}',
        '{"nested": {"origin": "mock"}}',
    )
    for metadata_jcs in spoofed_payloads:
        artifact = _make_valid_physical_artifact(
            HardwareRdDomain.H02,
            HardwareRdMaturityState.H4,
            origin=DataOrigin.EXPERIMENT,
            category=EpistemicCategory.OBSERVATION,
            metadata_jcs=metadata_jcs,
        )
        with pytest.raises(HardwareRdEpistemicViolationError):
            gate.validate_artifact(artifact)


def test_rejects_missing_observation_and_circular_verification_at_h4_h6() -> None:
    gate = HardwareRdMaturityGate()

    # Sem RawObservationRecord em H4 -> bloqueio fail-closed
    missing_obs = HardwareRdEvidenceArtifact(
        artifact_id="h04-h4-no-obs",
        domain=HardwareRdDomain.H04,
        target_state=HardwareRdMaturityState.H4,
        origin=DataOrigin.EXPERIMENT,
        epistemic_category=EpistemicCategory.OBSERVATION,
        epistemic_maturity=EpistemicMaturity.TESTED,
        source_id="sca-bench",
        observation_record=None,
    )
    with pytest.raises(HardwareRdSchemaValidationError):
        gate.validate_artifact(missing_obs)

    # Sem verificador independente em H5 -> bloqueio fail-closed
    missing_verifier = _make_valid_physical_artifact(
        HardwareRdDomain.H04,
        HardwareRdMaturityState.H5,
        independent_verifier_id=None,
    )
    with pytest.raises(HardwareRdEpistemicViolationError):
        gate.validate_artifact(missing_verifier)

    # Verificação circular (source_id == independent_verifier_id) em H6 -> bloqueio fail-closed
    circular = _make_valid_physical_artifact(
        HardwareRdDomain.H05,
        HardwareRdMaturityState.H6,
        source_id="lab-robotics-01",
        independent_verifier_id="LAB-ROBOTICS-01",
    )
    with pytest.raises(HardwareRdEpistemicViolationError):
        gate.validate_artifact(circular)

    # H6 exige estritamente EpistemicCategory.EVIDENCE (rejeita OBSERVATION)
    h6_obs_only = _make_valid_physical_artifact(
        HardwareRdDomain.H05,
        HardwareRdMaturityState.H6,
        category=EpistemicCategory.OBSERVATION,
    )
    with pytest.raises(HardwareRdEpistemicViolationError):
        gate.validate_artifact(h6_obs_only)


def test_rejects_epistemic_laundering_in_computational_phase_and_invalid_transitions() -> None:
    gate = HardwareRdMaturityGate()

    # Epistemic laundering em H1/H3: SIMULATION não pode reivindicar OBSERVATION/EVIDENCE
    laundered_h3 = HardwareRdEvidenceArtifact(
        artifact_id="h03-h3-laundered",
        domain=HardwareRdDomain.H03,
        target_state=HardwareRdMaturityState.H3,
        origin=DataOrigin.SIMULATION,
        epistemic_category=EpistemicCategory.EVIDENCE,
        epistemic_maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
        source_id="cst-fem",
    )
    with pytest.raises(HardwareRdEpistemicViolationError):
        gate.validate_artifact(laundered_h3)

    # Maturidade FALSIFIED rejeitada em H4
    falsified_h4 = _make_valid_physical_artifact(
        HardwareRdDomain.H02,
        HardwareRdMaturityState.H4,
        maturity=EpistemicMaturity.FALSIFIED,
    )
    with pytest.raises(HardwareRdEpistemicViolationError):
        gate.validate_artifact(falsified_h4)

    # Extensão ontológica errada (CORE em vez de PHYSICAL) rejeitada
    wrong_ext = HardwareRdEvidenceArtifact(
        artifact_id="h01-h0-wrong-ext",
        domain=HardwareRdDomain.H01,
        target_state=HardwareRdMaturityState.H0,
        origin=DataOrigin.THEORETICAL,
        epistemic_category=EpistemicCategory.HYPOTHESIS,
        epistemic_maturity=EpistemicMaturity.SPECIFICATION_READY,
        source_id="theory-team",
        target_extension=RealityExtension.CORE,
    )
    with pytest.raises(HardwareRdSchemaValidationError):
        gate.validate_artifact(wrong_ext)

    # Transições inválidas: início fora de H0, salto de estado, regressão e domínio trocado
    sm = HardwareRdMaturityStateMachine(domain=HardwareRdDomain.H02)
    with pytest.raises(HardwareRdTransitionError):
        sm.advance(
            HardwareRdEvidenceArtifact(
                artifact_id="h02-skip-h0",
                domain=HardwareRdDomain.H02,
                target_state=HardwareRdMaturityState.H1,
                origin=DataOrigin.SIMULATION,
                epistemic_category=EpistemicCategory.MODEL,
                epistemic_maturity=EpistemicMaturity.IMPLEMENTED,
                source_id="sim-v1",
            )
        )
    assert sm.current_state is None

    # Artefato de outro domínio rejeitado pela máquina vinculada a H02
    with pytest.raises(HardwareRdSchemaValidationError):
        sm.advance(
            HardwareRdEvidenceArtifact(
                artifact_id="h01-wrong-domain",
                domain=HardwareRdDomain.H01,
                target_state=HardwareRdMaturityState.H0,
                origin=DataOrigin.THEORETICAL,
                epistemic_category=EpistemicCategory.HYPOTHESIS,
                epistemic_maturity=EpistemicMaturity.SPECIFICATION_READY,
                source_id="theory-team",
            )
        )

    # Avança até H6 e confirma bloqueio de avanço após estado terminal
    sm_done = _advance_to_h3(HardwareRdDomain.H05)
    sm_done.advance(_make_valid_physical_artifact(HardwareRdDomain.H05, HardwareRdMaturityState.H4))
    sm_done.advance(_make_valid_physical_artifact(HardwareRdDomain.H05, HardwareRdMaturityState.H5))
    sm_done.advance(_make_valid_physical_artifact(HardwareRdDomain.H05, HardwareRdMaturityState.H6))
    with pytest.raises(HardwareRdTransitionError):
        sm_done.advance(
            _make_valid_physical_artifact(HardwareRdDomain.H05, HardwareRdMaturityState.H6)
        )


def test_production_module_has_no_assert_and_reuses_ir_contracts_enums() -> None:
    module_path = Path(__file__).resolve().parents[1] / "hardware_rd_maturity.py"
    tree = ast.parse(module_path.read_text(encoding="utf-8"))

    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == [], "Código de produção não pode usar `assert` (inseguro sob python -O)."

    class_names = {node.name for node in ast.walk(tree) if isinstance(node, ast.ClassDef)}
    assert "EpistemicCategory" not in class_names
    assert "DataOrigin" not in class_names
    assert "RealityExtension" not in class_names
