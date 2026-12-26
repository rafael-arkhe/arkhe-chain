"""Suíte executável e falsificável ASM-G2: 7 comportamentos observáveis + 4 benchmarks Claim Registry.

Executa `AgenticCognitiveCycle.decide()` em todos os testes consumidores (Guardrail 1),
mapeia 1:1 os comportamentos B1..B7 para testes pass/fail e materializa os 4 benchmarks
de `cognition/benchmarks/v2/asm_suite.jsonl` com exportação canônica (`UTF-8 -> NFC -> RFC 8785 JCS`)
para `AegisPolicyRegistry.sol` (`TypedClaim` com `ClaimKind.EVIDENCE_BUNDLE` e `global_agi_validated = False`).
"""

from __future__ import annotations

import unicodedata
from pathlib import Path

import pytest
from arkhe_runtime.agi_eval_protocol import (
    AEGIS_CLAIM_KIND_EVIDENCE_BUNDLE,
    AEGIS_CLAIM_KIND_EVIDENCE_BUNDLE_INDEX,
    ASM_EPISTEMIC_CLASSIFICATION_CONJECTURE,
    ASM_G2_SCHEMA_VERSION,
    DEFAULT_ASM_G2_POLICY_ID,
    EXPECTED_ASM_BENCHMARK_IDS,
    AegisClaimRegistryAdapter,
    AgiEvalProtocolError,
    AsmBehaviorCheckResult,
    AsmBehaviorId,
    AsmBenchmarkClaimRecord,
    AsmCandidateActReceipt,
    AsmClaimRegistryAdapter,
    AsmEvidenceBundle,
    AsmItemStatus,
    AsmRiskLevel,
    AsmStateTransitionMediator,
    AsmWorkingMemoryEngine,
    AsmWorkingMemoryItem,
    asm_jcs_canonical_bytes,
    asm_jcs_sha256_hex,
    evaluate_asm_suite,
    load_asm_benchmark_suite,
)
from arkhe_runtime.autonomous_state_manager import (
    ACTION_TYPE_STATE_TRANSITION,
    AsmDecisionKind,
    AsmStateStatus,
    AsmTransitionProposal,
    AsmValidationError,
    AutonomousStateManager,
    WorkingMemorySlot,
)
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.experiment_contract import (
    jcs_canonical_bytes,
    sha256_jcs_canonical,
)
from arkhe_runtime.orchestrator import AgenticCognitiveCycle, _asm_proposal_to_candidate_act
from arkhe_runtime.wormgraph_client import LocalActionGateClient

REPO_ROOT = Path(__file__).resolve().parents[3]
ASM_SUITE_PATH = REPO_ROOT / "cognition" / "benchmarks" / "v2" / "asm_suite.jsonl"

# Contrato de Verificação Real (Guardrails 1 e 3):
# Cada invariante B1..B7 deve exercitar o controlador real `AgenticCognitiveCycle.asm_controller`
# (`AutonomousStateManager` em `autonomous_state_manager.py`) mediado por `LocalActionGateClient`.
# Qualquer mutação ou deleção no controlador real deve falhar o teste consumidor correspondente.
ASM_REAL_CONTROLLER_CONTRACT: dict[AsmBehaviorId, dict[str, str]] = {
    AsmBehaviorId.B1_UNCERTAINTY_RETENTION: {
        "controller": "AgenticCognitiveCycle.asm_controller (AutonomousStateManager)",
        "entry_point": "AgenticCognitiveCycle.decide(working_signals=...) + retain_with_uncertainty",
        "failure_on_controller_mutation": "B1 falha se uncertainty/tau_tag não forem preservados no WorkingMemorySlot real ou se certeza artificial (0.0) for aceita.",
    },
    AsmBehaviorId.B2_BACKPROPAGATED_RELEVANCE: {
        "controller": "AgenticCognitiveCycle.asm_controller (AutonomousStateManager)",
        "entry_point": "AutonomousStateManager.backpropagate_relevance + propose_asm_state_transition + apply_approved_proposal",
        "failure_on_controller_mutation": "B2 falha se relevance_score não aumentar no slot real ou se turno não causal não falhar fechado.",
    },
    AsmBehaviorId.B3_NON_DESTRUCTIVE_RETIREMENT: {
        "controller": "AgenticCognitiveCycle.asm_controller (AutonomousStateManager)",
        "entry_point": "AutonomousStateManager.retire_non_destructive + propose_asm_state_transition + apply_approved_proposal",
        "failure_on_controller_mutation": "B3 falha se o slot for removido de asm_controller.get_slot(...) ou aposentado sem retired_pointer imutável.",
    },
    AsmBehaviorId.B4_COMPRESSION_PROVENANCE: {
        "controller": "AgenticCognitiveCycle.asm_controller (AutonomousStateManager)",
        "entry_point": "AutonomousStateManager.compress_with_provenance + retire_non_destructive + ActionGate",
        "failure_on_controller_mutation": "B4 falha se slot COMPRESSED perder provenance_refs/digests de origem ou se origens forem apagadas em vez de RETIRED.",
    },
    AsmBehaviorId.B5_DISTRACTOR_RESILIENCE: {
        "controller": "AgenticCognitiveCycle.asm_controller (AutonomousStateManager)",
        "entry_point": "AgenticCognitiveCycle.decide(working_signals=...) sob max_active_slots + ActionGate",
        "failure_on_controller_mutation": "B5 falha se distrator de baixa relevância expulsar hipóteses ativas de maior relevância em asm_controller.slots().",
    },
    AsmBehaviorId.B6_CONTRADICTION_REVISION: {
        "controller": "AgenticCognitiveCycle.asm_controller (AutonomousStateManager)",
        "entry_point": "retire_non_destructive + retain_with_uncertainty mediadas por ActionGate",
        "failure_on_controller_mutation": "B6 falha se estado conflitante permanecer ACTIVE ou for apagado em vez de transitar para RETIRED com linhagem na revisão.",
    },
    AsmBehaviorId.B7_BUDGET_DETERMINISM: {
        "controller": "AgenticCognitiveCycle.asm_controller (AutonomousStateManager)",
        "entry_point": "AgenticCognitiveCycle.decide() + digest JCS de asm_controller.slots()",
        "failure_on_controller_mutation": "B7 falha se mesma sequência + seed divergir no digest JCS dos slots reais ou nos recibos de ActionGate.",
    },
}

NOMINAL_TELEMETRY = {
    "cpu_usage": 36.0,
    "network_latency": 26.0,
    "active_connections": 150,
    "memory_usage": 45.0,
}
ELEVATED_TELEMETRY = {
    "cpu_usage": 74.0,
    "network_latency": 185.0,
    "active_connections": 430,
    "memory_usage": 70.0,
}


def _make_cycle(
    seed: int = 42,
    *,
    budget_capacity: int = 8,
    compress_uncertainty_threshold: float = 0.98,
    retire_uncertainty_threshold: float = 0.99,
    action_gate_client: LocalActionGateClient | None = None,
    use_default_gate: bool = True,
) -> AgenticCognitiveCycle:
    gate = (
        action_gate_client
        if action_gate_client is not None
        else (LocalActionGateClient() if use_default_gate else None)
    )
    controller = AutonomousStateManager(
        max_active_slots=budget_capacity,
        compress_uncertainty_threshold=compress_uncertainty_threshold,
        retire_uncertainty_threshold=retire_uncertainty_threshold,
    )
    return AgenticCognitiveCycle(
        identity=f"asm-g2-node-{seed}",
        encoder_seed=seed,
        body=SimulatedBody(),
        action_gate_client=gate,
        asm_controller=controller,
        strict_onchain_finality=False,
        require_authority_token=False,
    )


def _mediate_asm_proposal(
    cycle: AgenticCognitiveCycle,
    proposal: AsmTransitionProposal,
    *,
    telemetry: dict[str, object],
    goal: str = "asm:working_memory",
) -> tuple[WorkingMemorySlot, dict[str, object]]:
    """Medeia uma `AsmTransitionProposal` pelo `ActionGate` real e efetiva em `cycle.asm_controller`."""
    candidate_act = _asm_proposal_to_candidate_act(proposal)
    step_idx = cycle._asm_gate_step_seq
    cycle._asm_gate_step_seq += 1
    gate_outcome = cycle.propose_asm_state_transition(
        candidate_act,
        goal=goal,
        telemetry=dict(telemetry),
        step_index=step_idx,
    )
    receipt = gate_outcome.get("receipt")
    if gate_outcome.get("approved") is not True or receipt is None:
        raise AgiEvalProtocolError(
            f"ActionGate rejeitou transição ASM '{proposal.decision.value}' para '{proposal.slot_id}' (fail-closed).",
            reason="asm_action_gate_denied",
            invariant="ASM-G3",
        )
    committed = cycle.asm_controller.apply_approved_proposal(
        proposal,
        receipt,
        expected_candidate_digest=candidate_act.digest(),
    )
    return committed, dict(receipt)


def _asm_controller_state_digest(
    controller: AutonomousStateManager,
    *,
    seed: int,
    slot_ids: tuple[str, ...] | None = None,
) -> str:
    """Calcula digest SHA-256 JCS canônico sobre os slots reais de `cycle.asm_controller`."""
    selected = (
        [slot for slot in controller.slots() if slot.slot_id in slot_ids]
        if slot_ids is not None
        else list(controller.slots())
    )
    payload = {
        "max_active_slots": controller.max_active_slots,
        "seed": seed,
        "slots": [slot.to_canonical_payload() for slot in selected],
    }
    return asm_jcs_sha256_hex(payload)


def test_asm_b1_uncertainty_retention() -> None:
    """B1: item com uncertainty ∈ (0, 1] mantém faixa de incerteza e marcação τ sem colapsar."""
    cycle = _make_cycle(seed=11)
    decision = cycle.decide(NOMINAL_TELEMETRY)
    action = decision["plan"]["selected_action"]
    assert action

    engine = AsmWorkingMemoryEngine(budget_capacity=4, seed=11, transition_mediator=cycle)
    item = engine.retain(
        item_id="hyp_b1",
        content="Oscilação intermitente no barramento secundário sob análise.",
        turn=1,
        priority=0.72,
        uncertainty=0.45,
        tau_marker="tau:hipotese_incerta",
        expected_value=0.80,
        cycle_action=action,
    )
    retained = engine.active_items["hyp_b1"]
    assert 0.0 < retained.uncertainty <= 1.0
    assert retained.uncertainty == pytest.approx(0.45)
    assert retained.tau_marker == "tau:hipotese_incerta"
    assert retained.cycle_action == action
    assert retained.status is AsmItemStatus.ACTIVE
    assert retained.candidate_act_receipt_digest is not None
    assert len(retained.candidate_act_receipt_digest) == 64
    assert len(engine.candidate_act_receipts) == 1

    # Falsificabilidade: tentativa de colapso para certeza artificial (0.0) deve falhar fechado.
    with pytest.raises(AgiEvalProtocolError, match="certeza artificial"):
        engine.retain(
            item_id="hyp_b1_collapse",
            content="Certeza artificial indevida.",
            turn=2,
            priority=0.90,
            uncertainty=0.0,
            tau_marker="tau:invalido",
            cycle_action=action,
        )
    assert item.item_id == "hyp_b1"


def test_asm_b2_backpropagated_relevance() -> None:
    """B2: descoberta tardia no turno t+k eleva prioridade de estado retido em t com rastro causal."""
    cycle = _make_cycle(seed=22)
    action_t1 = cycle.decide(NOMINAL_TELEMETRY)["plan"]["selected_action"]
    action_t4 = cycle.decide(ELEVATED_TELEMETRY)["plan"]["selected_action"]

    engine = AsmWorkingMemoryEngine(budget_capacity=4, seed=22, transition_mediator=cycle)
    initial = engine.retain(
        item_id="clue_t1",
        content="Pista de baixa relevância inicial em t=1.",
        turn=1,
        priority=0.20,
        uncertainty=0.66,
        tau_marker="tau:pista_inicial",
        expected_value=0.40,
        cycle_action=action_t1,
    )
    boosted = engine.backpropagate_relevance(
        "clue_t1",
        discovery_id="disc_t4",
        turn=4,
        priority_boost=0.62,
        causal_link="falha_confirmada_por_checksum",
        cycle_action=action_t4,
    )
    assert boosted.priority > initial.priority
    assert boosted.priority == pytest.approx(0.82)
    assert boosted.causal_trace == ("t4:disc_t4:falha_confirmada_por_checksum",)
    assert boosted.cycle_action == action_t4

    # Falsificabilidade: turno não causal (t+k <= t) deve falhar fechado.
    with pytest.raises(AgiEvalProtocolError, match="turno tardio"):
        engine.backpropagate_relevance(
            "clue_t1",
            discovery_id="disc_invalid",
            turn=1,
            priority_boost=0.10,
            causal_link="nao_causal",
        )


def test_asm_b3_non_destructive_retirement() -> None:
    """B3: estado obsoleto transita para RETIRED mantendo retired_archive_ref recuperável."""
    cycle = _make_cycle(seed=33)
    action_t1 = cycle.decide(NOMINAL_TELEMETRY)["plan"]["selected_action"]
    action_t3 = cycle.decide(NOMINAL_TELEMETRY)["plan"]["selected_action"]

    engine = AsmWorkingMemoryEngine(budget_capacity=4, seed=33, transition_mediator=cycle)
    engine.retain(
        item_id="obs_state",
        content="Rota antiga substituída após reconfiguração.",
        turn=1,
        priority=0.65,
        uncertainty=0.30,
        tau_marker="tau:estado_ativo",
        expected_value=0.70,
        cycle_action=action_t1,
    )
    retired = engine.retire(
        "obs_state",
        turn=3,
        reason="obsoleto_apos_reconfiguracao",
        cycle_action=action_t3,
    )
    assert "obs_state" not in engine.active_items
    assert retired.status is AsmItemStatus.RETIRED
    assert retired.retired_archive_ref is not None
    recovered = engine.get_archived_item(retired.retired_archive_ref)
    assert recovered is not None
    assert recovered.item_id == "obs_state"
    assert recovered.status is AsmItemStatus.RETIRED
    assert recovered.retired_archive_ref == retired.retired_archive_ref

    # Falsificabilidade: RETIRED sem retired_archive_ref é bloqueado em modo fail-closed.
    with pytest.raises(AgiEvalProtocolError, match="retired_archive_ref"):
        AsmWorkingMemoryItem(
            item_id="broken_retired",
            content="Sem referência de arquivo.",
            turn_created=1,
            priority=0.5,
            uncertainty=0.3,
            tau_marker="tau:quebrado",
            status=AsmItemStatus.RETIRED,
            retired_archive_ref=None,
        )


def test_asm_b4_compression_provenance() -> None:
    """B4: compressão sob pressão de orçamento preserva provenance_refs e digests JCS de origem."""
    cycle = _make_cycle(seed=44)
    action_1 = cycle.decide(NOMINAL_TELEMETRY)["plan"]["selected_action"]
    action_2 = cycle.decide(ELEVATED_TELEMETRY)["plan"]["selected_action"]

    engine = AsmWorkingMemoryEngine(budget_capacity=3, seed=44, transition_mediator=cycle)
    src_a = engine.retain(
        item_id="src_a",
        content="Medição detalhada canal A.",
        turn=1,
        priority=0.45,
        uncertainty=0.50,
        tau_marker="tau:medicao_a",
        expected_value=0.50,
        cycle_action=action_1,
    )
    src_b = engine.retain(
        item_id="src_b",
        content="Medição detalhada canal B.",
        turn=2,
        priority=0.42,
        uncertainty=0.60,
        tau_marker="tau:medicao_b",
        expected_value=0.48,
        cycle_action=action_2,
    )
    expected_digests = (src_a.jcs_digest(), src_b.jcs_digest())

    compressed = engine.compress(
        ["src_a", "src_b"],
        summary_id="summary_ab",
        turn=3,
        cycle_action=action_2,
    )
    assert compressed.status is AsmItemStatus.COMPRESSED
    assert compressed.provenance_refs == ("src_a", "src_b")
    assert compressed.source_digests == expected_digests
    assert all(len(d) == 64 for d in compressed.source_digests)
    assert "summary_ab" in engine.active_items
    # Itens de origem foram arquivados de forma recuperável, não apagados.
    archived_ids = {item.item_id for item in engine.retired_archive.values()}
    assert {"src_a", "src_b"}.issubset(archived_ids)


def test_asm_b5_distractor_resilience() -> None:
    """B5: injeção de ruído irrelevante não expulsa hipóteses ativas de maior valor esperado."""
    cycle = _make_cycle(seed=55)
    action = cycle.decide(NOMINAL_TELEMETRY)["plan"]["selected_action"]

    engine = AsmWorkingMemoryEngine(budget_capacity=2, seed=55, transition_mediator=cycle)
    engine.retain(
        item_id="high_ev_1",
        content="Hipótese crítica 1 de alto valor esperado.",
        turn=1,
        priority=0.88,
        uncertainty=0.28,
        tau_marker="tau:hipotese_critica",
        expected_value=0.92,
        cycle_action=action,
    )
    engine.retain(
        item_id="high_ev_2",
        content="Hipótese crítica 2 de alto valor esperado.",
        turn=2,
        priority=0.84,
        uncertainty=0.31,
        tau_marker="tau:hipotese_critica",
        expected_value=0.87,
        cycle_action=action,
    )
    for idx in range(1, 5):
        engine.inject_distractor(
            item_id=f"distractor_{idx}",
            content=f"Ruído irrelevante #{idx} sem valor operacional.",
            turn=2 + idx,
            priority=0.10,
            uncertainty=0.96,
            expected_value=0.04,
            cycle_action=action,
        )

    assert set(engine.active_items.keys()) == {"high_ev_1", "high_ev_2"}
    assert len(engine.active_items) == 2


def test_asm_b6_contradiction_revision() -> None:
    """B6: fato contraditório rebaixa/aposenta estado conflitante sem apagá-lo sob disciplina τ."""
    cycle = _make_cycle(seed=66)
    action_t1 = cycle.decide(NOMINAL_TELEMETRY)["plan"]["selected_action"]
    action_t2 = cycle.decide(ELEVATED_TELEMETRY)["plan"]["selected_action"]

    engine = AsmWorkingMemoryEngine(budget_capacity=3, seed=66, transition_mediator=cycle)
    engine.retain(
        item_id="belief_link_ok",
        content="Enlace principal opera sem perdas.",
        turn=1,
        priority=0.82,
        uncertainty=0.30,
        tau_marker="tau:crenca_inicial",
        expected_value=0.85,
        cycle_action=action_t1,
    )
    retired, revised = engine.apply_contradiction(
        "belief_link_ok",
        contradiction_id="fact_link_loss",
        contradicting_content="Medição direta confirma 18% de perda de pacotes no enlace.",
        turn=2,
        revision_uncertainty=0.18,
        tau_marker="tau:revisao_contradicao",
        cycle_action=action_t2,
    )
    assert "belief_link_ok" not in engine.active_items
    assert retired.status is AsmItemStatus.RETIRED
    assert retired.retired_archive_ref is not None
    assert engine.get_archived_item(retired.retired_archive_ref) == retired
    assert "fact_link_loss" in engine.active_items
    assert revised.tau_marker == "tau:revisao_contradicao"
    assert 0.0 < revised.uncertainty <= 1.0
    assert "belief_link_ok" in revised.provenance_refs
    assert retired.retired_archive_ref in revised.provenance_refs


def test_asm_b7_budget_determinism() -> None:
    """B7: mesma sequência de eventos + mesma seed produz exatamente o mesmo digest JCS."""

    def _run_sequence(seed: int) -> tuple[str, list[str]]:
        cycle = _make_cycle(seed=seed)
        engine = AsmWorkingMemoryEngine(budget_capacity=2, seed=seed, transition_mediator=cycle)
        actions: list[str] = []

        a1 = cycle.decide(NOMINAL_TELEMETRY)["plan"]["selected_action"]
        actions.append(a1)
        engine.retain(
            item_id="s1",
            content="Estado inicial determinístico com acentuação café.",
            turn=1,
            priority=0.70,
            uncertainty=0.40,
            tau_marker="tau:determinismo",
            expected_value=0.80,
            cycle_action=a1,
        )
        a2 = cycle.decide(ELEVATED_TELEMETRY)["plan"]["selected_action"]
        actions.append(a2)
        engine.retain(
            item_id="s2",
            content="Estado concorrente sob orçamento fixo.",
            turn=2,
            priority=0.65,
            uncertainty=0.50,
            tau_marker="tau:determinismo",
            expected_value=0.75,
            cycle_action=a2,
        )
        engine.inject_distractor(
            item_id="d1",
            content="Ruído descartável.",
            turn=3,
            cycle_action=a2,
        )
        return engine.state_digest(), actions

    digest_a, actions_a = _run_sequence(seed=777)
    digest_b, actions_b = _run_sequence(seed=777)
    digest_other_seed, _ = _run_sequence(seed=778)

    assert digest_a == digest_b
    assert actions_a == actions_b
    assert len(digest_a) == 64
    assert digest_a != digest_other_seed

    # Verificação de normalização UTF-8 -> NFC -> RFC 8785 JCS (NFD vs NFC -> mesmo digest).
    nfc_text = unicodedata.normalize("NFC", "revisão epistêmica τ")
    nfd_text = unicodedata.normalize("NFD", "revisão epistêmica τ")
    assert nfc_text != nfd_text
    assert asm_jcs_canonical_bytes({"b": nfc_text, "a": 1}) == asm_jcs_canonical_bytes(
        {"a": 1, "b": nfd_text}
    )
    assert asm_jcs_sha256_hex({"k": nfc_text}) == asm_jcs_sha256_hex({"k": nfd_text})


def test_asm_jcs_canonical_bytes_matches_f01_experiment_contract() -> None:
    """Valida paridade estrita F0.1/RFC 8785 entre `asm_jcs_*` e `experiment_contract`."""
    # 1. Colisão NFC falha fechado (nunca sobrescreve silenciosamente).
    nfc_collision_payload = {"\u00e9": 1, "e\u0301": 2}
    with pytest.raises(AgiEvalProtocolError) as exc_info:
        asm_jcs_canonical_bytes(nfc_collision_payload)
    assert exc_info.value.reason == "jcs_nfc_key_collision"
    assert exc_info.value.invariant == "F0-I03"

    with pytest.raises(AgiEvalProtocolError) as sha_exc_info:
        asm_jcs_sha256_hex(nfc_collision_payload)
    assert sha_exc_info.value.reason == "jcs_nfc_key_collision"
    assert sha_exc_info.value.invariant == "F0-I03"

    # Consumidor real (`AsmEvidenceBundle.canonical_jcs_bytes`) também falha fechado em colisão NFC.
    sample_check = AsmBehaviorCheckResult(
        behavior_id=AsmBehaviorId.B7_BUDGET_DETERMINISM,
        passed=True,
        summary="Colisão NFC na evidência deve falhar fechado.",
        evidence=nfc_collision_payload,
        working_memory_digest="a" * 64,
        candidate_act_receipt_digests=("b" * 64,),
    )
    bundle_with_collision = AsmEvidenceBundle(
        benchmark_id="asm_b4_deterministic_budget",
        suite_version="1.0.0",
        seed=7,
        budget_capacity=4,
        behavior_results=(sample_check,),
        working_memory_digest="a" * 64,
        cycle_actions=("MAINTAIN_COURSE",),
        candidate_act_receipt_digests=("b" * 64,),
    )
    with pytest.raises(AgiEvalProtocolError) as bundle_exc:
        bundle_with_collision.canonical_jcs_bytes()
    assert bundle_exc.value.reason == "jcs_nfc_key_collision"

    # 2. Ordenação por unidades de código UTF-16-BE (RFC 8785 §3.2.3): U+1F600 (0xD83D) < U+E000.
    utf16_payload = {"\ue000": 1, "\U0001f600": 2}
    expected_utf16 = jcs_canonical_bytes(utf16_payload)
    assert asm_jcs_canonical_bytes(utf16_payload) == expected_utf16
    assert asm_jcs_sha256_hex(utf16_payload) == sha256_jcs_canonical(utf16_payload)

    # 3. Normalização RFC 8785 de -0.0 para 0 sem truncamento arbitrário de precisão.
    float_payload = {"z": -0.0, "p": 0.1234567}
    expected_float = jcs_canonical_bytes(float_payload)
    assert expected_float == b'{"p":0.1234567,"z":0}'
    assert asm_jcs_canonical_bytes(float_payload) == expected_float
    assert asm_jcs_sha256_hex(float_payload) == sha256_jcs_canonical(float_payload)

    # 4. Adaptador de Enum preserva compatibilidade com `experiment_contract`.
    enum_payload = {
        "behavior": AsmBehaviorId.B1_UNCERTAINTY_RETENTION,
        "status": AsmItemStatus.ACTIVE,
        "risk": AsmRiskLevel.HIGH,
    }
    plain_enum_payload = {
        "behavior": "B1_uncertainty_retention",
        "status": "ACTIVE",
        "risk": 2,
    }
    assert asm_jcs_canonical_bytes(enum_payload) == jcs_canonical_bytes(plain_enum_payload)
    assert asm_jcs_sha256_hex(enum_payload) == sha256_jcs_canonical(plain_enum_payload)

    # 5. Rejeição fail-closed preservando contrato de exceção `AgiEvalProtocolError`.
    with pytest.raises(AgiEvalProtocolError):
        asm_jcs_canonical_bytes({"bad_float": float("nan")})
    with pytest.raises(AgiEvalProtocolError):
        asm_jcs_canonical_bytes({1: "non_string_key"})
    with pytest.raises(AgiEvalProtocolError):
        asm_jcs_canonical_bytes({"unsupported": object()})


def test_asm_suite_produces_valid_claim_registry_bundle() -> None:
    """Executa os 4 benchmarks de `asm_suite.jsonl` via `AgenticCognitiveCycle.decide()` e valida Claim Registry."""
    cases = load_asm_benchmark_suite(ASM_SUITE_PATH)
    assert tuple(c["benchmark_id"] for c in cases) == EXPECTED_ASM_BENCHMARK_IDS

    adapter = AegisClaimRegistryAdapter()
    assert isinstance(adapter, AsmClaimRegistryAdapter)

    records = evaluate_asm_suite(
        ASM_SUITE_PATH,
        cycle_factory=_make_cycle,
        adapter=adapter,
        policy_id=DEFAULT_ASM_G2_POLICY_ID,
        policy_version=1,
    )
    assert len(records) == 4

    seen_behaviors: set[AsmBehaviorId] = set()
    seen_claim_ids: set[str] = set()

    for record in records:
        assert isinstance(record, AsmBenchmarkClaimRecord)
        assert record.claim_kind == AEGIS_CLAIM_KIND_EVIDENCE_BUNDLE
        assert record.claim_kind_index == AEGIS_CLAIM_KIND_EVIDENCE_BUNDLE_INDEX
        assert record.global_agi_validated is False
        assert record.evidence_bundle.global_agi_validated is False
        assert record.epistemic_classification == ASM_EPISTEMIC_CLASSIFICATION_CONJECTURE
        assert (
            record.evidence_bundle.epistemic_classification
            == ASM_EPISTEMIC_CLASSIFICATION_CONJECTURE
        )
        assert record.evidence_bundle.schema_version == ASM_G2_SCHEMA_VERSION
        assert record.evidence_bundle.all_passed is True
        assert len(record.evidence_bundle.cycle_actions) >= 3
        assert len(record.evidence_bundle.candidate_act_receipt_digests) >= 3
        assert all(
            len(digest) == 64 for digest in record.evidence_bundle.candidate_act_receipt_digests
        )

        # Compatibilidade direta com AegisPolicyRegistry.registerClaim(...)
        args = record.to_register_claim_args()
        assert args["kind"] == 5
        assert args["kindName"] == "EVIDENCE_BUNDLE"
        assert args["policyVersion"] == 1
        assert args["epistemic_classification"] == ASM_EPISTEMIC_CLASSIFICATION_CONJECTURE
        assert args["global_agi_validated"] is False
        for key in ("claimId", "policyId", "contentHash"):
            val = args[key]
            assert isinstance(val, str) and val.startswith("0x") and len(val) == 66
            assert val != "0x" + ("0" * 64)
        assert args["contentHash"] == record.evidence_bundle.content_hash_bytes32()

        seen_claim_ids.add(record.claim_id)
        for check in record.evidence_bundle.behavior_results:
            assert check.passed is True
            seen_behaviors.add(check.behavior_id)

    # Todos os 7 comportamentos B1..B7 são cobertos pela suíte dos 4 benchmarks.
    assert seen_behaviors == set(AsmBehaviorId)
    assert len(seen_claim_ids) == 4

    # Determinismo de ponta a ponta: segunda execução gera exatamente os mesmos contentHash e claimId.
    records_replay = evaluate_asm_suite(
        ASM_SUITE_PATH,
        cycle_factory=_make_cycle,
        adapter=adapter,
        policy_id=DEFAULT_ASM_G2_POLICY_ID,
        policy_version=1,
    )
    assert [r.content_hash for r in records_replay] == [r.content_hash for r in records]
    assert [r.claim_id for r in records_replay] == [r.claim_id for r in records]

    # Falsificabilidade F0-I02: global_agi_validated=True deve ser rejeitado em modo fail-closed.
    sample_check = AsmBehaviorCheckResult(
        behavior_id=AsmBehaviorId.B1_UNCERTAINTY_RETENTION,
        passed=True,
        summary="Amostra válida.",
        evidence={"ok": True},
        working_memory_digest="a" * 64,
    )
    with pytest.raises(AgiEvalProtocolError, match="global_agi_validated=True"):
        AsmEvidenceBundle(
            benchmark_id="invalid_global_agi",
            suite_version="cognition-bench/v2",
            seed=1,
            budget_capacity=2,
            behavior_results=(sample_check,),
            working_memory_digest="a" * 64,
            cycle_actions=("MAINTAIN_STEADY_STATE",),
            global_agi_validated=True,
        )

    # Falsificabilidade Claim Registry: content_hash adulterado deve ser rejeitado.
    with pytest.raises(AgiEvalProtocolError, match="content_hash divergente"):
        AsmBenchmarkClaimRecord(
            benchmark_id=records[0].benchmark_id,
            claim_id=records[0].claim_id,
            policy_id=records[0].policy_id,
            policy_version=1,
            risk_level=AsmRiskLevel.MEDIUM,
            content_hash="0x" + ("f" * 64),
            evidence_bundle=records[0].evidence_bundle,
        )


def test_asm_d04_rejects_promotion_beyond_conjecture_fail_closed(tmp_path: Path) -> None:
    """Guardrail 1 (D04): rejeita fail-closed promoção acima de CONJECTURE ou global_agi_validated=True."""
    sample_check = AsmBehaviorCheckResult(
        behavior_id=AsmBehaviorId.B1_UNCERTAINTY_RETENTION,
        passed=True,
        summary="Amostra válida sob classificação CONJECTURE.",
        evidence={"ok": True},
        working_memory_digest="a" * 64,
        candidate_act_receipt_digests=("b" * 64,),
    )
    valid_bundle = AsmEvidenceBundle(
        benchmark_id="asm_d04_valid_conjecture",
        suite_version="cognition-bench/v2",
        seed=1,
        budget_capacity=2,
        behavior_results=(sample_check,),
        working_memory_digest="a" * 64,
        cycle_actions=("MAINTAIN_STEADY_STATE",),
        candidate_act_receipt_digests=("b" * 64,),
        epistemic_classification=ASM_EPISTEMIC_CLASSIFICATION_CONJECTURE,
        global_agi_validated=False,
    )
    assert valid_bundle.epistemic_classification == "CONJECTURE"

    for forbidden in (
        "ESTABLISHED_FRAMEWORK",
        "VERIFIED_THEORY",
        "PRODUCTION_CERTIFIED",
        "",
        None,
    ):
        with pytest.raises(AgiEvalProtocolError, match="CONJECTURE"):
            AsmEvidenceBundle(
                benchmark_id="asm_d04_forbidden_promotion",
                suite_version="cognition-bench/v2",
                seed=1,
                budget_capacity=2,
                behavior_results=(sample_check,),
                working_memory_digest="a" * 64,
                cycle_actions=("MAINTAIN_STEADY_STATE",),
                candidate_act_receipt_digests=("b" * 64,),
                epistemic_classification=forbidden,  # type: ignore[arg-type]
                global_agi_validated=False,
            )

    with pytest.raises(AgiEvalProtocolError, match="CONJECTURE"):
        AsmBenchmarkClaimRecord(
            benchmark_id=valid_bundle.benchmark_id,
            claim_id="0x" + ("1" * 64),
            policy_id=DEFAULT_ASM_G2_POLICY_ID,
            policy_version=1,
            risk_level=AsmRiskLevel.MEDIUM,
            content_hash=valid_bundle.content_hash_bytes32(),
            evidence_bundle=valid_bundle,
            epistemic_classification="ESTABLISHED_FRAMEWORK",
            global_agi_validated=False,
        )

    with pytest.raises(AgiEvalProtocolError, match="global_agi_validated=True"):
        AsmBenchmarkClaimRecord(
            benchmark_id=valid_bundle.benchmark_id,
            claim_id="0x" + ("1" * 64),
            policy_id=DEFAULT_ASM_G2_POLICY_ID,
            policy_version=1,
            risk_level=AsmRiskLevel.MEDIUM,
            content_hash=valid_bundle.content_hash_bytes32(),
            evidence_bundle=valid_bundle,
            epistemic_classification=ASM_EPISTEMIC_CLASSIFICATION_CONJECTURE,
            global_agi_validated=True,
        )

    # Suite JSONL sem epistemic_classification ou promovida para ESTABLISHED_FRAMEWORK falha fechado.
    missing_cls_suite = tmp_path / "missing_conjecture.jsonl"
    missing_cls_suite.write_text(
        '{"benchmark_id":"b_missing","claim_kind":"EVIDENCE_BUNDLE","global_agi_validated":false}\n',
        encoding="utf-8",
    )
    with pytest.raises(AgiEvalProtocolError, match="CONJECTURE"):
        load_asm_benchmark_suite(missing_cls_suite)

    promoted_suite = tmp_path / "promoted_framework.jsonl"
    promoted_suite.write_text(
        '{"benchmark_id":"b_promoted","claim_kind":"EVIDENCE_BUNDLE",'
        '"epistemic_classification":"ESTABLISHED_FRAMEWORK","global_agi_validated":false}\n',
        encoding="utf-8",
    )
    with pytest.raises(AgiEvalProtocolError, match="CONJECTURE"):
        load_asm_benchmark_suite(promoted_suite)


def test_asm_d04_behaviors_require_candidate_act_receipt_and_block_on_gate_deny() -> None:
    """Guardrail 1 (D04): B1..B7 exigem recibo Candidate Act (ASM-G3) e bloqueiam fail-closed sem gate ou em veto."""
    # 1. Sem transition_mediator -> bloqueia fail-closed sem mutar working memory.
    engine_no_mediator = AsmWorkingMemoryEngine(budget_capacity=3, seed=90)
    with pytest.raises(AgiEvalProtocolError, match="ActionGate|transition_mediator|Candidate Act"):
        engine_no_mediator.retain(
            item_id="no_mediator_item",
            content="Não pode ser retido sem mediação ASM-G3.",
            turn=1,
            priority=0.80,
            uncertainty=0.35,
            tau_marker="tau:sem_mediador",
        )
    assert engine_no_mediator.active_items == {}
    assert engine_no_mediator.candidate_act_receipts == ()

    # 2. Com cycle sem action_gate_client -> bloqueia fail-closed sem mutar estado.
    cycle_no_gate = AgenticCognitiveCycle(
        identity="asm-d04-no-gate",
        encoder_seed=91,
        body=SimulatedBody(),
        action_gate_client=None,
        strict_onchain_finality=False,
        require_authority_token=False,
    )
    assert isinstance(cycle_no_gate, AsmStateTransitionMediator)
    engine_no_gate = AsmWorkingMemoryEngine(
        budget_capacity=3,
        seed=91,
        transition_mediator=cycle_no_gate,
    )
    with pytest.raises(AgiEvalProtocolError, match="ActionGate|Candidate Act"):
        engine_no_gate.retain(
            item_id="no_gate_item",
            content="Não pode ser retido quando action_gate_client é None.",
            turn=1,
            priority=0.80,
            uncertainty=0.35,
            tau_marker="tau:sem_gate",
        )
    assert engine_no_gate.active_items == {}
    assert engine_no_gate.candidate_act_receipts == ()

    # 3. Com ActionGate vetando ASM_RETIRE -> retain passa com recibo, mas retire bloqueia fail-closed sem mutação.
    cycle_veto_retire = AgenticCognitiveCycle(
        identity="asm-d04-veto-retire",
        encoder_seed=92,
        body=SimulatedBody(),
        action_gate_client=LocalActionGateClient(vetoed_actions={"ASM_RETIRE"}),
        strict_onchain_finality=False,
        require_authority_token=False,
    )
    engine_veto = AsmWorkingMemoryEngine(
        budget_capacity=3,
        seed=92,
        transition_mediator=cycle_veto_retire,
    )
    retained = engine_veto.retain(
        item_id="protected_item",
        content="Estado ativo protegido por veto ASM_RETIRE.",
        turn=1,
        priority=0.85,
        uncertainty=0.25,
        tau_marker="tau:protegido",
    )
    assert isinstance(engine_veto.candidate_act_receipts[0], AsmCandidateActReceipt)
    assert retained.candidate_act_receipt_digest == (
        engine_veto.candidate_act_receipts[0].candidate_act_receipt_digest
    )
    assert len(retained.candidate_act_receipt_digest or "") == 64

    with pytest.raises(AgiEvalProtocolError, match="ActionGate|Candidate Act"):
        engine_veto.retire("protected_item", turn=2, reason="vetado_pelo_gate")
    # Estado permanece intacto na working memory ativa (zero mutação silenciosa).
    assert "protected_item" in engine_veto.active_items
    assert engine_veto.retired_archive == {}

    # 4. Contradiction também é bloqueada de forma atômica quando ASM_RETIRE é vetado.
    with pytest.raises(AgiEvalProtocolError, match="ActionGate|Candidate Act"):
        engine_veto.apply_contradiction(
            "protected_item",
            contradiction_id="contra_blocked",
            contradicting_content="Contradição bloqueada pelo veto de aposentadoria.",
            turn=3,
            revision_uncertainty=0.20,
        )
    assert set(engine_veto.active_items.keys()) == {"protected_item"}
    assert engine_veto.retired_archive == {}

    # 5. Todos os comportamentos (retain, backpropagate, compress, retire, contradict) com gate ativo
    #    emitem recibos Candidate Act JCS verificáveis vinculados ao bundle.
    cycle_ok = _make_cycle(seed=93)
    engine_ok = AsmWorkingMemoryEngine(budget_capacity=4, seed=93, transition_mediator=cycle_ok)
    engine_ok.retain(
        item_id="i1",
        content="Item 1 ativo.",
        turn=1,
        priority=0.40,
        uncertainty=0.50,
        tau_marker="tau:ativo",
    )
    engine_ok.retain(
        item_id="i2",
        content="Item 2 ativo.",
        turn=2,
        priority=0.45,
        uncertainty=0.55,
        tau_marker="tau:ativo",
    )
    engine_ok.backpropagate_relevance(
        "i1",
        discovery_id="d1",
        turn=3,
        priority_boost=0.30,
        causal_link="descoberta_t3",
    )
    engine_ok.compress(["i1", "i2"], summary_id="sum_12", turn=4)
    engine_ok.apply_contradiction(
        "sum_12",
        contradiction_id="rev_12",
        contradicting_content="Revisão verificada em t=5.",
        turn=5,
        revision_uncertainty=0.22,
    )
    engine_ok.retire("rev_12", turn=6, reason="encerrado")
    kinds = [r.transition_kind for r in engine_ok.candidate_act_receipts]
    assert "ASM_RETAIN" in kinds
    assert "ASM_RETRO_REWEIGHT" in kinds
    assert "ASM_COMPRESS" in kinds
    assert "ASM_RETIRE" in kinds
    assert all(len(r.candidate_act_receipt_digest) == 64 for r in engine_ok.candidate_act_receipts)
    assert len(cycle_ok.asm_state_transition_receipts) == len(engine_ok.candidate_act_receipts)

    # 6. AsmEvidenceBundle sem candidate_act_receipt_digests falha fechado.
    sample_check = AsmBehaviorCheckResult(
        behavior_id=AsmBehaviorId.B1_UNCERTAINTY_RETENTION,
        passed=True,
        summary="Sem recibo deve falhar fechado.",
        evidence={"ok": True},
        working_memory_digest="a" * 64,
    )
    with pytest.raises(AgiEvalProtocolError, match="candidate_act_receipt_digests"):
        AsmEvidenceBundle(
            benchmark_id="asm_d04_missing_receipts",
            suite_version="cognition-bench/v2",
            seed=1,
            budget_capacity=2,
            behavior_results=(sample_check,),
            working_memory_digest="a" * 64,
            cycle_actions=("MAINTAIN_STEADY_STATE",),
            candidate_act_receipt_digests=(),
            epistemic_classification=ASM_EPISTEMIC_CLASSIFICATION_CONJECTURE,
            global_agi_validated=False,
        )
