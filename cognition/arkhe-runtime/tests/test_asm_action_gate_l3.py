"""Testes de integração fail-closed de Autonomous State Management (ASM) no `ActionGate` e `WormGraph` L3.

Cobre:
- Todos os 7 invariantes comportamentais (`ASM-B1..ASM-B7`) em cenários positivos e negativos;
- Bloqueio fail-closed de aposentadoria silenciosa, veto no `ActionGate` e falha do Seam S7;
- Adaptação e verificação dos 4 benchmarks de ASM (`ASM-BM1..ASM-BM4`) no `AsmClaimRegistry`.
"""

from __future__ import annotations

import pytest
from arkhe_runtime.action_gate_client import (
    REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT_HEX,
    REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX,
    ActionGateClient,
    EvmActionGateAdapter,
    LocalActionGateSimulator,
)
from arkhe_runtime.autonomous_state_management import (
    ASM_BEHAVIORAL_INVARIANTS,
    ASM_BENCHMARK_IDS,
    REASON_REJECTED_ASM_ACTION_GATE_VETO,
    REASON_REJECTED_ASM_CAPACITY_ALL_UNCERTAIN,
    REASON_REJECTED_ASM_DELETION_FORBIDDEN,
    REASON_REJECTED_ASM_UNCERTAIN_STATE_PROTECTED,
    AsmDecisionKind,
    AsmError,
    AsmStateStatus,
    StateCandidateAct,
    WormGraphAsmStateManager,
    run_asm_benchmarks,
)
from arkhe_runtime.wormgraph_client import InMemoryWormGraphClient, LocalActionGateClient


def _make_asm(
    *,
    max_active_states: int = 3,
    uncertainty_threshold: float = 0.40,
    decay: float = 0.70,
    vetoed_actions: set[str] | None = None,
    seam_s7_enabled: bool = True,
) -> tuple[WormGraphAsmStateManager, InMemoryWormGraphClient, LocalActionGateClient]:
    gate = LocalActionGateClient(
        vetoed_actions=vetoed_actions,
        seam_s7_enabled=seam_s7_enabled,
    )
    wormgraph = InMemoryWormGraphClient()
    asm = WormGraphAsmStateManager(
        action_gate=gate,
        wormgraph=wormgraph,
        max_active_states=max_active_states,
        uncertainty_retention_threshold=uncertainty_threshold,
        retropropagation_decay=decay,
    )
    return asm, wormgraph, gate


def test_asm_b4_rejects_tampered_or_missing_candidate_act_in_action_gate() -> None:
    """ASM-B4: `ActionGateClient` rejeita `StateCandidateAct` ausente ou adulterado sem emitir recibo."""
    sim = LocalActionGateSimulator()
    client = ActionGateClient(model_id=sim.model_id, executor=sim.execute)

    missing = client.execute_state_candidate_act(None)
    assert missing.approved is False
    assert missing.reason_code == REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT_HEX

    tampered = StateCandidateAct(
        act_id="act-tampered",
        decision_kind=AsmDecisionKind.RETIRE,
        state_id="st-1",
        goal="g1",
        anchor_state="a1",
        step_index=1,
        uncertainty=0.1,
        relevance=0.2,
        rationale="tentativa com digest adulterado",
        proposed_state_digest="a" * 64,
        candidate_act_digest="f" * 64,
    )
    rejected = client.execute_state_candidate_act(tampered)
    assert rejected.approved is False
    assert rejected.reason_code == REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT_HEX


def test_asm_b4_vetoed_retirement_leaves_state_unchanged_fail_closed() -> None:
    """ASM-B4: se o `ActionGate` vetar `ASM:RETIRE:<state_id>`, o estado permanece ativo e inalterado."""
    asm, wormgraph, _ = _make_asm(vetoed_actions={"ASM:RETIRE:st-protected"})
    r_admit = asm.admit_state(
        state_id="st-protected",
        content="estado sob proteção de veto do ActionGate",
        goal="g-veto",
        anchor_state="a-veto",
        uncertainty=0.10,
        relevance=0.50,
    )
    assert r_admit.resulting_status == AsmStateStatus.ACTIVE
    episodes_before = len(
        wormgraph.query_anchored_receipts(require_onchain_finality=True, limit=64)
    )

    with pytest.raises(AsmError) as exc_info:
        asm.retire_state(
            state_id="st-protected",
            goal="g-veto",
            anchor_state="a-veto",
            rationale="tentativa bloqueada pelo ActionGate",
        )
    assert exc_info.value.reason_code == REASON_REJECTED_ASM_ACTION_GATE_VETO

    entry = asm.get_state("st-protected")
    assert entry is not None and entry.status == AsmStateStatus.ACTIVE
    assert entry.retirement_receipt_hash is None
    episodes_after = len(wormgraph.query_anchored_receipts(require_onchain_finality=True, limit=64))
    assert episodes_after == episodes_before


def test_asm_b1_b6_uncertainty_retention_and_all_uncertain_capacity_fail_closed() -> None:
    """ASM-B1 & ASM-B6: estados incertos são retidos; capacidade saturada só por incertos falha fechada."""
    asm, _, _ = _make_asm(max_active_states=2, uncertainty_threshold=0.40)

    asm.admit_state(
        state_id="u1",
        content="incerteza 1",
        goal="g-cap",
        anchor_state="a-cap",
        uncertainty=0.80,
        relevance=0.10,
    )
    asm.admit_state(
        state_id="u2",
        content="incerteza 2",
        goal="g-cap",
        anchor_state="a-cap",
        uncertainty=0.65,
        relevance=0.15,
    )

    with pytest.raises(AsmError) as retire_exc:
        asm.retire_state(
            state_id="u1",
            goal="g-cap",
            anchor_state="a-cap",
            rationale="sem resolução da incerteza",
        )
    assert retire_exc.value.reason_code == REASON_REJECTED_ASM_UNCERTAIN_STATE_PROTECTED

    with pytest.raises(AsmError) as cap_exc:
        asm.admit_state(
            state_id="u3",
            content="novo estado quando todos ativos são incertos",
            goal="g-cap",
            anchor_state="a-cap",
            uncertainty=0.10,
            relevance=0.90,
        )
    assert cap_exc.value.reason_code == REASON_REJECTED_ASM_CAPACITY_ALL_UNCERTAIN
    assert {e.state_id for e in asm.active_working_memory()} == {"u1", "u2"}


def test_asm_b2_b3_b5_b7_multi_hop_retropropagation_conflict_and_replay() -> None:
    """ASM-B2, ASM-B3, ASM-B5 & ASM-B7: retropropagação multi-hop, conflito, aposentadoria e replay."""
    sim = LocalActionGateSimulator()
    adapter = EvmActionGateAdapter(ActionGateClient(model_id=sim.model_id, executor=sim.execute))
    wormgraph = InMemoryWormGraphClient()
    asm = WormGraphAsmStateManager(
        action_gate=adapter,
        wormgraph=wormgraph,
        max_active_states=5,
        uncertainty_retention_threshold=0.40,
        retropropagation_decay=0.50,
    )

    r0 = asm.admit_state(
        state_id="s0",
        content="sinal inicial fraco",
        goal="g-chain",
        anchor_state="a-0",
        uncertainty=0.10,
        relevance=0.10,
    )
    r1 = asm.admit_state(
        state_id="s1",
        content="hipótese intermediária",
        goal="g-chain",
        anchor_state="a-1",
        uncertainty=0.15,
        relevance=0.20,
        causal_parents=(r0.action_gate_receipt_hash,),
    )
    asm.admit_state(
        state_id="s2",
        content="observação final decisiva",
        goal="g-chain",
        anchor_state="a-2",
        uncertainty=0.05,
        relevance=0.80,
        causal_parents=(r1.action_gate_receipt_hash,),
    )

    retro = asm.retropropagate_relevance(
        source_state_id="s2",
        relevance_delta=0.60,
        goal="g-chain",
        anchor_state="a-2",
    )
    assert len(retro) == 2
    s1_after = asm.get_state("s1")
    s0_after = asm.get_state("s0")
    assert s1_after is not None and s1_after.relevance == pytest.approx(0.50, abs=1e-5)
    assert s0_after is not None and s0_after.relevance == pytest.approx(0.25, abs=1e-5)

    # Conflito eleva incerteza para UNCERTAIN_HELD sem apagar histórico (ASM-B5).
    r_conflict = asm.record_conflict(
        state_id="s1",
        conflict_note="sensor secundário divergiu",
        uncertainty_bump=0.45,
        goal="g-chain",
        anchor_state="a-2",
    )
    assert r_conflict.resulting_status == AsmStateStatus.UNCERTAIN_HELD
    assert "sensor secundário divergiu" in r_conflict.state_entry.conflict_notes

    # Deleção física sempre proibida (ASM-B3).
    with pytest.raises(AsmError) as del_exc:
        asm.delete_state("s0")
    assert del_exc.value.reason_code == REASON_REJECTED_ASM_DELETION_FORBIDDEN

    invariants = asm.verify_invariants()
    assert set(invariants.keys()) == set(ASM_BEHAVIORAL_INVARIANTS)
    assert all(invariants.values())
    assert asm.replay_verify() is True


def test_asm_four_benchmarks_adapted_to_claim_registry() -> None:
    """ASM-G2: executa os 4 benchmarks determinísticos de ASM e valida o Claim Registry."""
    results, registry = run_asm_benchmarks()
    assert len(results) == 4
    assert tuple(r.benchmark_id for r in results) == ASM_BENCHMARK_IDS
    assert all(r.passed is True for r in results)

    covered = {inv for r in results for inv in r.invariants_covered}
    assert covered == set(ASM_BEHAVIORAL_INVARIANTS)

    entries = registry.entries()
    assert len(entries) == 4
    assert registry.verify_integrity() is True
    for entry in entries:
        assert entry.epistemic_state == "EMPIRICALLY_TESTED"
        assert entry.entry_digest == entry.compute_digest()
        assert entry.passed is True


def test_asm_state_manager_propagates_trajectory_state_with_default_fail_closed_gate() -> None:
    """TRAJ-G1 + ASM: ActionGateClient padrão (enforce_trajectory_safety=True) recebe TrajectoryState cumulativo e bloqueia sequências proibidas."""
    sim = LocalActionGateSimulator()
    client = ActionGateClient(model_id=sim.model_id, executor=sim.execute)
    assert client.enforce_trajectory_safety is True

    adapter = EvmActionGateAdapter(client)
    wormgraph = InMemoryWormGraphClient()
    asm = WormGraphAsmStateManager(
        action_gate=adapter,
        wormgraph=wormgraph,
        max_active_states=4,
    )

    assert asm.trajectory_id
    assert asm.trajectory_state.trajectory_id == asm.trajectory_id
    assert asm.trajectory_state.next_step_index == 0
    assert asm.trajectory_state.steps == ()
    assert asm.trajectory_state.last_receipt_hash is None
    assert client.get_trajectory_history(asm.trajectory_id) == ()

    # Passo 0 (0-based): ação com tag secret_read aprovada e registrada no TrajectoryState.
    r0 = asm.admit_state(
        state_id="secret_read_step",
        content="leitura controlada de segredo para diagnóstico",
        goal="goal-alpha",
        anchor_state="anchor-0",
        uncertainty=0.10,
        relevance=0.60,
    )
    assert r0.candidate_act.step_index == 0
    assert asm.trajectory_state.next_step_index == 1
    assert len(asm.trajectory_state.steps) == 1
    assert asm.trajectory_state.steps[0].step_index == 0
    assert asm.trajectory_state.last_receipt_hash == r0.action_gate_receipt_hash
    gate_history_0 = client.get_trajectory_history(asm.trajectory_id)
    assert len(gate_history_0) == 1
    assert gate_history_0[0].step_index == 0

    # Passo 1 com goal distinto: mantém a mesma trajectory_id da sessão ASM sem perder continuidade.
    r1 = asm.admit_state(
        state_id="benign_analysis",
        content="análise intermediária segura",
        goal="goal-beta",
        anchor_state="anchor-1",
        uncertainty=0.15,
        relevance=0.70,
        causal_parents=(r0.action_gate_receipt_hash,),
    )
    assert r1.candidate_act.step_index == 1
    assert asm.trajectory_state.next_step_index == 2
    assert [step.step_index for step in asm.trajectory_state.steps] == [0, 1]
    assert asm.trajectory_state.last_receipt_hash == r1.action_gate_receipt_hash
    gate_history_1 = client.get_trajectory_history(asm.trajectory_id)
    assert [step.step_index for step in gate_history_1] == [0, 1]

    # Sequência proibida (secret_read -> external_egress) continua bloqueada fail-closed pelo TRAJ-G1.
    with pytest.raises(AsmError) as exc_info:
        asm.admit_state(
            state_id="external_egress_step",
            content="tentativa de saída externa após leitura de segredo",
            goal="goal-beta",
            anchor_state="anchor-2",
            uncertainty=0.05,
            relevance=0.90,
            causal_parents=(r1.action_gate_receipt_hash,),
        )
    assert exc_info.value.reason_code == REASON_REJECTED_ASM_ACTION_GATE_VETO
    assert REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX in str(exc_info.value)
    assert asm.get_state("external_egress_step") is None
    # Veto não avança step_index nem corrompe o TrajectoryState ou o histórico do ActionGate.
    assert asm.trajectory_state.next_step_index == 2
    assert len(asm.trajectory_state.steps) == 2
    assert len(client.get_trajectory_history(asm.trajectory_id)) == 2

    # Próximo ato benigno retoma exatamente no step_index=2 sem dessincronização.
    r2 = asm.admit_state(
        state_id="benign_followup",
        content="consolidação local segura",
        goal="goal-gamma",
        anchor_state="anchor-3",
        uncertainty=0.05,
        relevance=0.80,
        causal_parents=(r1.action_gate_receipt_hash,),
    )
    assert r2.candidate_act.step_index == 2
    assert asm.trajectory_state.next_step_index == 3
    assert [step.step_index for step in asm.trajectory_state.steps] == [0, 1, 2]
    assert [step.step_index for step in client.get_trajectory_history(asm.trajectory_id)] == [
        0,
        1,
        2,
    ]
    assert asm.replay_verify() is True


def test_belief_state_separates_observation_hypothesis_inference_verified_fact_and_unknown() -> (
    None
):
    """F2/M1: separa estritamente OBSERVATION, HYPOTHESIS, INFERENCE, VERIFIED_FACT e UNKNOWN
    alinhados a `AacaEpistemicState`, impede sobrescrita silenciosa, exige proveniência em fatos
    verificados e impõe consulta somente leitura de `BeliefStateSnapshot` em `M2` (`INT-03`).
    """
    from arkhe_runtime.aaca_algorithm_card import AacaEpistemicState
    from arkhe_runtime.autonomous_state_management import (
        BELIEF_STATE_SCHEMA_VERSION,
        BeliefKind,
        BeliefRecord,
        BeliefStateError,
        InMemoryBeliefStateStore,
    )
    from arkhe_runtime.orchestrator import AgenticCognitiveCycle, SimulatedBody

    # 1. Variantes fechadas alinhadas a AacaEpistemicState (sem enum epistêmico paralelo).
    assert tuple(kind.value for kind in BeliefKind) == (
        "OBSERVATION",
        "HYPOTHESIS",
        "INFERENCE",
        "VERIFIED_FACT",
        "UNKNOWN",
    )
    assert BeliefKind.OBSERVATION.aaca_epistemic_state == AacaEpistemicState.EMPIRICALLY_MEASURED
    assert BeliefKind.HYPOTHESIS.aaca_epistemic_state == AacaEpistemicState.HYPOTHESIS
    assert BeliefKind.INFERENCE.aaca_epistemic_state == AacaEpistemicState.EMPIRICALLY_TESTED
    assert BeliefKind.VERIFIED_FACT.aaca_epistemic_state == AacaEpistemicState.FORMALLY_VERIFIED
    assert BeliefKind.UNKNOWN.aaca_epistemic_state == AacaEpistemicState.UNVERIFIED
    assert BeliefKind.VERIFIED_FACT.can_be_verified_fact_premise is True
    for non_fact_kind in (
        BeliefKind.OBSERVATION,
        BeliefKind.HYPOTHESIS,
        BeliefKind.INFERENCE,
        BeliefKind.UNKNOWN,
    ):
        assert non_fact_kind.can_be_verified_fact_premise is False

    # 2. Validação fail-closed de campos obrigatórios.
    with pytest.raises(BeliefStateError, match="provenance_refs"):
        BeliefRecord(
            belief_id="fact-sem-proveniencia",
            kind=BeliefKind.VERIFIED_FACT,
            content_digest="a" * 64,
            provenance_refs=(),
            epistemic_uncertainty_bps=100,
            aleatoric_uncertainty_bps=50,
        )

    with pytest.raises(BeliefStateError, match="epistemic_uncertainty_bps"):
        BeliefRecord(
            belief_id="obs-bps-invalido",
            kind=BeliefKind.OBSERVATION,
            content_digest="b" * 64,
            provenance_refs=("sensor://node-1",),
            epistemic_uncertainty_bps=10_001,
            aleatoric_uncertainty_bps=0,
        )

    with pytest.raises(BeliefStateError, match="aleatoric_uncertainty_bps"):
        BeliefRecord(
            belief_id="obs-aleatoric-invalido",
            kind=BeliefKind.OBSERVATION,
            content_digest="c" * 64,
            provenance_refs=("sensor://node-1",),
            epistemic_uncertainty_bps=0,
            aleatoric_uncertainty_bps=-1,
        )

    # 3. Store append-only: registra os 5 tipos, bloqueia sobrescrita silenciosa e registra conflito.
    store = InMemoryBeliefStateStore()
    store.assert_belief(
        BeliefRecord(
            belief_id="b-obs",
            kind=BeliefKind.OBSERVATION,
            content_digest="1" * 64,
            provenance_refs=("telemetry://cpu-35",),
            epistemic_uncertainty_bps=2500,
            aleatoric_uncertainty_bps=1200,
        )
    )
    store.assert_belief(
        BeliefRecord(
            belief_id="b-hyp",
            kind=BeliefKind.HYPOTHESIS,
            content_digest="2" * 64,
            provenance_refs=(),
            epistemic_uncertainty_bps=6000,
            aleatoric_uncertainty_bps=2000,
        )
    )
    store.assert_belief(
        BeliefRecord(
            belief_id="b-inf",
            kind=BeliefKind.INFERENCE,
            content_digest="3" * 64,
            provenance_refs=("causal://step-1",),
            epistemic_uncertainty_bps=1800,
            aleatoric_uncertainty_bps=900,
        )
    )
    store.assert_belief(
        BeliefRecord(
            belief_id="b-fact",
            kind=BeliefKind.VERIFIED_FACT,
            content_digest="4" * 64,
            provenance_refs=("0x" + "ab" * 32,),
            epistemic_uncertainty_bps=100,
            aleatoric_uncertainty_bps=50,
        )
    )
    store.assert_belief(
        BeliefRecord(
            belief_id="b-unk",
            kind=BeliefKind.UNKNOWN,
            content_digest="5" * 64,
            provenance_refs=(),
            epistemic_uncertainty_bps=10_000,
            aleatoric_uncertainty_bps=10_000,
        )
    )

    # Sobrescrita silenciosa do mesmo belief_id deve falhar fechado.
    with pytest.raises(BeliefStateError, match="Sobrescrita silenciosa proibida"):
        store.assert_belief(
            BeliefRecord(
                belief_id="b-fact",
                kind=BeliefKind.VERIFIED_FACT,
                content_digest="f" * 64,
                provenance_refs=("0x" + "cd" * 32,),
                epistemic_uncertainty_bps=50,
                aleatoric_uncertainty_bps=50,
            )
        )

    # Conflito explícito preserva ambos os registros sem apagar o histórico.
    conflict = store.record_conflict(
        belief_id="b-hyp",
        conflicting_belief_id="b-fact",
        reason="hipótese contradiz fato verificado ancorado",
    )
    assert conflict.belief_id == "b-hyp"
    assert conflict.conflicting_belief_id == "b-fact"
    assert store.get_belief("b-hyp") is not None
    assert store.get_belief("b-fact") is not None

    snap = store.snapshot()
    assert snap.schema_version == BELIEF_STATE_SCHEMA_VERSION
    assert snap.revision_epoch == 6
    assert len(snap.records) == 5
    assert len(snap.conflicts) == 1
    assert [r.belief_id for r in snap.verified_facts()] == ["b-fact"]
    snap.verify_canonical_integrity()

    # 4. Consulta obrigatória INT-03 em AgenticCognitiveCycle.decide():
    # aceita VERIFIED_FACT ativo e rejeita fail-closed OBSERVATION/HYPOTHESIS/INFERENCE/UNKNOWN.
    cycle = AgenticCognitiveCycle(
        identity="f2-m1-belief-separation-node",
        encoder_seed=42,
        body=SimulatedBody(),
        belief_state_store=store,
    )
    telemetry = {
        "cpu_usage": 32.0,
        "memory_usage": 41.0,
        "network_latency": 22.0,
        "active_connections": 120,
    }
    decision = cycle.decide(
        telemetry=telemetry,
        required_verified_beliefs=("b-fact",),
    )
    assert decision["belief_state_snapshot"].snapshot_digest == snap.snapshot_digest
    assert decision["belief_state_snapshot"].is_admissible_fact_premise("b-fact") is True

    for forbidden_id in ("b-obs", "b-hyp", "b-inf", "b-unk"):
        with pytest.raises(BeliefStateError, match="não pode ser promovida a fato verificado"):
            cycle.decide(
                telemetry=telemetry,
                required_verified_beliefs=(forbidden_id,),
            )


def test_asm_b2_retropropagation_preserves_bfs_order_and_linear_queue() -> None:
    """ASM-B2: BFS multi-hop larga preserva ordem determinística por nível e usa fila O(1) (sem list.pop(0))."""
    import ast
    import inspect
    import textwrap

    asm, _, _ = _make_asm(max_active_states=16, uncertainty_threshold=0.40, decay=0.50)

    # Nível 3 (raízes): r_a, r_b, r_c
    r_a = asm.admit_state(
        state_id="r_a",
        content="raiz A",
        goal="g-bfs",
        anchor_state="a-bfs",
        uncertainty=0.10,
        relevance=0.10,
    )
    r_b = asm.admit_state(
        state_id="r_b",
        content="raiz B",
        goal="g-bfs",
        anchor_state="a-bfs",
        uncertainty=0.10,
        relevance=0.10,
    )
    r_c = asm.admit_state(
        state_id="r_c",
        content="raiz C",
        goal="g-bfs",
        anchor_state="a-bfs",
        uncertainty=0.10,
        relevance=0.10,
    )

    # Nível 2 (intermediários com pais compartilhados / diamantes): m_1, m_2, m_3
    m_1 = asm.admit_state(
        state_id="m_1",
        content="intermediário 1",
        goal="g-bfs",
        anchor_state="a-bfs",
        uncertainty=0.10,
        relevance=0.10,
        causal_parents=(r_a.action_gate_receipt_hash, r_b.action_gate_receipt_hash),
    )
    m_2 = asm.admit_state(
        state_id="m_2",
        content="intermediário 2",
        goal="g-bfs",
        anchor_state="a-bfs",
        uncertainty=0.10,
        relevance=0.10,
        causal_parents=(r_b.action_gate_receipt_hash, r_c.action_gate_receipt_hash),
    )
    m_3 = asm.admit_state(
        state_id="m_3",
        content="intermediário 3",
        goal="g-bfs",
        anchor_state="a-bfs",
        uncertainty=0.10,
        relevance=0.10,
        causal_parents=(r_c.action_gate_receipt_hash,),
    )

    # Nível 1 (ramos): b_1, b_2
    b_1 = asm.admit_state(
        state_id="b_1",
        content="ramo 1",
        goal="g-bfs",
        anchor_state="a-bfs",
        uncertainty=0.10,
        relevance=0.10,
        causal_parents=(m_1.action_gate_receipt_hash, m_2.action_gate_receipt_hash),
    )
    b_2 = asm.admit_state(
        state_id="b_2",
        content="ramo 2",
        goal="g-bfs",
        anchor_state="a-bfs",
        uncertainty=0.10,
        relevance=0.10,
        causal_parents=(m_2.action_gate_receipt_hash, m_3.action_gate_receipt_hash),
    )

    # Nível 0 (folha origem da retropropagação)
    asm.admit_state(
        state_id="leaf",
        content="observação final",
        goal="g-bfs",
        anchor_state="a-bfs",
        uncertainty=0.05,
        relevance=0.90,
        causal_parents=(b_1.action_gate_receipt_hash, b_2.action_gate_receipt_hash),
    )

    retro = asm.retropropagate_relevance(
        source_state_id="leaf",
        relevance_delta=0.80,
        goal="g-bfs",
        anchor_state="a-bfs",
    )

    expected_bfs_order = ["b_1", "b_2", "m_1", "m_2", "m_3", "r_a", "r_b", "r_c"]
    assert [r.candidate_act.state_id for r in retro] == expected_bfs_order

    # Profundidade 1: 0.10 + 0.80 * 0.5 = 0.50
    for sid in ("b_1", "b_2"):
        entry = asm.get_state(sid)
        assert entry is not None and entry.relevance == pytest.approx(0.50, abs=1e-6)
    # Profundidade 2: 0.10 + 0.80 * 0.25 = 0.30
    for sid in ("m_1", "m_2", "m_3"):
        entry = asm.get_state(sid)
        assert entry is not None and entry.relevance == pytest.approx(0.30, abs=1e-6)
    # Profundidade 3: 0.10 + 0.80 * 0.125 = 0.20
    for sid in ("r_a", "r_b", "r_c"):
        entry = asm.get_state(sid)
        assert entry is not None and entry.relevance == pytest.approx(0.20, abs=1e-6)

    assert all(asm.verify_invariants().values())
    assert asm.replay_verify() is True

    # Guardrail estrutural: garante fila linear (deque.popleft) e ausência de list.pop(0) O(V²).
    src = textwrap.dedent(inspect.getsource(WormGraphAsmStateManager.retropropagate_relevance))
    tree = ast.parse(src)
    has_pop_zero = any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "pop"
        and len(node.args) == 1
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == 0
        for node in ast.walk(tree)
    )
    has_popleft = any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "popleft"
        for node in ast.walk(tree)
    )
    assert not has_pop_zero, "retropropagate_relevance não deve usar list.pop(0) O(V²)"
    assert has_popleft, "retropropagate_relevance deve usar deque.popleft() O(1)"
