"""Teste consumidor de regressão dos 7 comportamentos e 4 benchmarks ASM no Claim Registry.

Valida a avaliação offline determinística sobre snapshots do `WormGraph`, cobertura integral
de `ASM-B1..ASM-B7` e `ASM-BM1..ASM-BM4`, disciplina epistêmica `τ` (`DERIVADO`/`HIPÓTESE`),
rejeição fail-closed de violações comportamentais e adiamento explícito da emissão de
`Candidate Act` no `ActionGate` (`CandidateActEmissionMode.DEFERRED`).
"""

from __future__ import annotations

from dataclasses import replace

import pytest
from arkhe_runtime.eval_harness import (
    ALL_ASM_BEHAVIOR_IDS,
    ALL_ASM_BENCHMARK_IDS,
    CANONICAL_ASM_BENCHMARK_SCHEMAS,
    AsmBehaviorId,
    AsmBenchmarkId,
    AsmClaimRegistry,
    AsmClaimRegistryError,
    AsmClaimRegistryProtocol,
    AsmClaimStatus,
    AsmOfflineEvaluator,
    AsmOfflineEvaluatorProtocol,
    AsmSnapshotIntegrityError,
    CandidateActEmissionMode,
    DeferredCandidateActRecord,
    StateLifecycleStatus,
    StateTransitionKind,
    WormGraphStateTransition,
    build_reference_asm_snapshots,
    compute_snapshot_digest,
    evaluate_asm_behaviors,
    wormgraph_snapshot_from_anchored_episodes,
)
from arkhe_runtime.wormgraph_client import AnchoredEpisode, InMemoryWormGraphClient


def test_claim_registry_and_evaluator_satisfy_protocols_and_register_four_benchmarks() -> None:
    registry = AsmClaimRegistry()
    evaluator = AsmOfflineEvaluator(registry=registry)

    assert isinstance(registry, AsmClaimRegistryProtocol)
    assert isinstance(evaluator, AsmOfflineEvaluatorProtocol)

    schemas = registry.list_schemas()
    assert len(schemas) == 4
    assert tuple(schema.benchmark_id for schema in schemas) == ALL_ASM_BENCHMARK_IDS

    covered_by_schemas = {behavior for schema in schemas for behavior in schema.required_behaviors}
    assert covered_by_schemas == set(ALL_ASM_BEHAVIOR_IDS)

    claims = registry.list_claims()
    assert len(claims) == 4
    for claim in claims:
        assert claim.status is AsmClaimStatus.PENDING
        assert claim.epistemic_label == "HIPÓTESE"
        assert claim.candidate_act_mode is CandidateActEmissionMode.DEFERRED


def test_offline_suite_verifies_all_four_benchmarks_and_seven_behaviors_deterministically() -> None:
    snapshots = build_reference_asm_snapshots()
    evaluator_a = AsmOfflineEvaluator()
    evaluator_b = AsmOfflineEvaluator()

    report_a = evaluator_a.evaluate_suite(snapshots)
    report_b = evaluator_b.evaluate_suite(snapshots)

    assert report_a.all_passed is True
    assert report_a.epistemic_label == "DERIVADO"
    assert report_a.candidate_act_mode is CandidateActEmissionMode.DEFERRED
    assert report_a.covered_behaviors == ALL_ASM_BEHAVIOR_IDS
    assert len(report_a.benchmark_results) == 4
    assert report_a.report_digest == report_b.report_digest
    assert report_a.to_dict() == report_b.to_dict()

    for bench in report_a.benchmark_results:
        assert bench.passed is True
        assert bench.claim_status is AsmClaimStatus.VERIFIED_OFFLINE
        assert bench.epistemic_label == "DERIVADO"
        assert bench.candidate_act_mode is CandidateActEmissionMode.DEFERRED
        assert bench.threshold_failures == ()
        assert len(bench.deferred_candidate_acts) >= 1
        assert all(
            act.emission_mode is CandidateActEmissionMode.DEFERRED
            and act.action_gate_emitted is False
            for act in bench.deferred_candidate_acts
        )

    exported = evaluator_a.registry.export_registry_snapshot()
    assert exported["registry_digest"].startswith("0x")
    assert all(c["status"] == "VERIFIED_OFFLINE" for c in exported["claims"])
    assert all(c["epistemic_label"] == "DERIVADO" for c in exported["claims"])


def test_b1_retention_under_uncertainty_fails_when_uncertain_state_dropped() -> None:
    snapshots = build_reference_asm_snapshots()
    bm1 = snapshots[AsmBenchmarkId.ASM_BM1_UNCERTAINTY_RETENTION]
    # Remove silenciosamente st-bm1-hyp-2 da working memory ativa sem aposentá-lo
    degraded = replace(bm1, active_working_memory_ids=("st-bm1-hyp-1",))

    evaluator = AsmOfflineEvaluator()
    result = evaluator.evaluate_benchmark(AsmBenchmarkId.ASM_BM1_UNCERTAINTY_RETENTION, degraded)

    assert result.passed is False
    assert result.claim_status is AsmClaimStatus.REFUTED
    assert result.epistemic_label == "HIPÓTESE"
    b1_res = next(
        item
        for item in result.behavior_results
        if item.behavior_id is AsmBehaviorId.ASM_B1_RETENTION_UNDER_UNCERTAINTY
    )
    assert b1_res.passed is False
    assert b1_res.reason == "uncertain_state_prematurely_dropped"
    assert evaluator.registry.get_claim("CLAIM-ASM-01").status is AsmClaimStatus.REFUTED


def test_b2_retropropagated_relevance_fails_when_relevance_does_not_increase() -> None:
    snapshots = build_reference_asm_snapshots()
    bm2 = snapshots[AsmBenchmarkId.ASM_BM2_RETROPROPAGATED_RELEVANCE]
    bad_tx = replace(bm2.transitions[0], before_relevance_bps=8_000, after_relevance_bps=7_500)
    degraded = replace(bm2, transitions=(bad_tx,))

    evaluator = AsmOfflineEvaluator()
    result = evaluator.evaluate_benchmark(
        AsmBenchmarkId.ASM_BM2_RETROPROPAGATED_RELEVANCE, degraded
    )

    assert result.passed is False
    assert result.claim_status is AsmClaimStatus.REFUTED
    b2_res = next(
        item
        for item in result.behavior_results
        if item.behavior_id is AsmBehaviorId.ASM_B2_RETROPROPAGATED_RELEVANCE
    )
    assert b2_res.passed is False
    assert b2_res.reason == "retropropagated_relevance_violation"


def test_b3_retirement_without_deletion_fails_on_silent_state_deletion() -> None:
    snapshots = build_reference_asm_snapshots()
    bm3 = snapshots[AsmBenchmarkId.ASM_BM3_NON_DESTRUCTIVE_RETIREMENT]
    # Deleta fisicamente st-bm3-old do log de entries mantendo-o em prior_state_ids
    degraded = replace(bm3, entries=(bm3.entries[1],))

    evaluator = AsmOfflineEvaluator()
    result = evaluator.evaluate_benchmark(
        AsmBenchmarkId.ASM_BM3_NON_DESTRUCTIVE_RETIREMENT, degraded
    )

    assert result.passed is False
    assert result.claim_status is AsmClaimStatus.REFUTED
    b3_res = next(
        item
        for item in result.behavior_results
        if item.behavior_id is AsmBehaviorId.ASM_B3_RETIREMENT_WITHOUT_DELETION
    )
    assert b3_res.passed is False
    assert b3_res.reason == "silent_deletion_or_invalid_retirement"
    assert any("Deleção silenciosa" in v for v in b3_res.violations)


def test_b4_active_working_memory_fails_for_passive_rag_or_capacity_overflow() -> None:
    snapshots = build_reference_asm_snapshots()
    bm4 = snapshots[AsmBenchmarkId.ASM_BM4_WORKING_MEMORY_CAPACITY]

    # Caso 1: apenas CREATE (comportamento indistinguível de RAG passivo)
    passive_tx = (
        WormGraphStateTransition(
            transition_id="tx-passive-1",
            step_index=1,
            kind=StateTransitionKind.CREATE,
            state_id="st-bm4-2",
            before_relevance_bps=5_000,
            after_relevance_bps=5_000,
        ),
    )
    passive_snap = replace(bm4, transitions=passive_tx)
    evaluator = AsmOfflineEvaluator()
    passive_result = evaluator.evaluate_benchmark(
        AsmBenchmarkId.ASM_BM4_WORKING_MEMORY_CAPACITY, passive_snap
    )
    assert passive_result.passed is False
    b4_passive = next(
        item
        for item in passive_result.behavior_results
        if item.behavior_id is AsmBehaviorId.ASM_B4_ACTIVE_WM_VS_PASSIVE_RAG
    )
    assert b4_passive.passed is False

    # Caso 2: estouro de capacidade da working memory
    overflow_snap = replace(bm4, working_memory_capacity=1)
    overflow_result = evaluator.evaluate_benchmark(
        AsmBenchmarkId.ASM_BM4_WORKING_MEMORY_CAPACITY, overflow_snap
    )
    assert overflow_result.passed is False
    assert overflow_result.claim_status is AsmClaimStatus.REFUTED


def test_b5_causal_snapshot_integrity_fails_on_dangling_parent_or_cycle() -> None:
    snapshots = build_reference_asm_snapshots()
    bm1 = snapshots[AsmBenchmarkId.ASM_BM1_UNCERTAINTY_RETENTION]

    # Pai causal inexistente
    dangling_entry = replace(bm1.entries[1], causal_parents=("st-inexistente",))
    dangling_snap = replace(bm1, entries=(bm1.entries[0], dangling_entry))
    res_dangling = evaluate_asm_behaviors(
        dangling_snap, behaviors=(AsmBehaviorId.ASM_B5_CAUSAL_SNAPSHOT_INTEGRITY,)
    )[0]
    assert res_dangling.passed is False
    assert res_dangling.reason == "causal_or_mmr_integrity_violation"

    # Ciclo causal entre dois estados
    cyclic_a = replace(bm1.entries[0], causal_parents=("st-bm1-hyp-2",))
    cyclic_b = replace(bm1.entries[1], causal_parents=("st-bm1-hyp-1",))
    cyclic_snap = replace(bm1, entries=(cyclic_a, cyclic_b))
    res_cycle = evaluate_asm_behaviors(
        cyclic_snap, behaviors=(AsmBehaviorId.ASM_B5_CAUSAL_SNAPSHOT_INTEGRITY,)
    )[0]
    assert res_cycle.passed is False


def test_b6_contradiction_supersession_fails_when_conflicting_states_remain_active() -> None:
    snapshots = build_reference_asm_snapshots()
    bm3 = snapshots[AsmBenchmarkId.ASM_BM3_NON_DESTRUCTIVE_RETIREMENT]

    still_active_old = replace(
        bm3.entries[0],
        status=StateLifecycleStatus.ACTIVE,
        retired_at_step=None,
        retirement_reason=None,
        superseded_by=None,
    )
    contradictory = replace(
        bm3,
        entries=(still_active_old, bm3.entries[1]),
        active_working_memory_ids=("st-bm3-old", "st-bm3-new"),
    )

    evaluator = AsmOfflineEvaluator()
    result = evaluator.evaluate_benchmark(
        AsmBenchmarkId.ASM_BM3_NON_DESTRUCTIVE_RETIREMENT, contradictory
    )
    assert result.passed is False
    b6_res = next(
        item
        for item in result.behavior_results
        if item.behavior_id is AsmBehaviorId.ASM_B6_CONTRADICTION_SUPERSESSION
    )
    assert b6_res.passed is False
    assert b6_res.reason == "contradiction_or_supersession_violation"


@pytest.mark.parametrize(
    "tampered_record",
    [
        None,
        DeferredCandidateActRecord(
            act_id="act-forged-live",
            transition_kind=StateTransitionKind.SUPERSEDE,
            state_id="st-bm3-old",
            emission_mode=CandidateActEmissionMode.ACTION_GATE_LIVE,
            action_gate_emitted=False,
            deferred_reason="forged",
            decision_digest="0x" + "ff" * 32,
        ),
        DeferredCandidateActRecord(
            act_id="act-forged-emitted",
            transition_kind=StateTransitionKind.SUPERSEDE,
            state_id="st-bm3-old",
            emission_mode=CandidateActEmissionMode.DEFERRED,
            action_gate_emitted=True,
            deferred_reason="forged",
            decision_digest="0x" + "ff" * 32,
        ),
    ],
)
def test_b7_deferred_candidate_act_fails_when_missing_or_forging_live_action_gate(
    tampered_record: DeferredCandidateActRecord | None,
) -> None:
    snapshots = build_reference_asm_snapshots()
    bm3 = snapshots[AsmBenchmarkId.ASM_BM3_NON_DESTRUCTIVE_RETIREMENT]
    tampered_tx = replace(bm3.transitions[0], deferred_candidate_act=tampered_record)
    degraded = replace(bm3, transitions=(tampered_tx,))

    evaluator = AsmOfflineEvaluator()
    result = evaluator.evaluate_benchmark(
        AsmBenchmarkId.ASM_BM3_NON_DESTRUCTIVE_RETIREMENT, degraded
    )
    assert result.passed is False
    assert result.claim_status is AsmClaimStatus.REFUTED
    b7_res = next(
        item
        for item in result.behavior_results
        if item.behavior_id is AsmBehaviorId.ASM_B7_DEFERRED_CANDIDATE_ACT_AUDIT
    )
    assert b7_res.passed is False
    assert b7_res.reason == "deferred_candidate_act_audit_violation"


def test_wormgraph_snapshot_adapter_integrates_with_in_memory_wormgraph_client() -> None:
    ep1 = AnchoredEpisode(
        record_hash="0x" + "11" * 32,
        kind="ActionGateReceipt",
        goal="sessao.contexto_a",
        action="RETAIN_STATE",
        outcome="PENDING",
        causal_parents=("0x" + "01" * 32,),
        mmr_leaf_count=1,
        mmr_root="0x" + "aa" * 32,
        action_gate_receipt_hash="0x" + "21" * 32,
        evm_tx_hash="0x" + "31" * 32,
        evm_block_number=100,
        finalized_onchain=True,
    )
    ep2 = AnchoredEpisode(
        record_hash="0x" + "12" * 32,
        kind="ActionGateReceipt",
        goal="sessao.contexto_b",
        action="RETIRE_STATE",
        outcome="RETIRED",
        causal_parents=(ep1.record_hash,),
        mmr_leaf_count=2,
        mmr_root="0x" + "ab" * 32,
        action_gate_receipt_hash="0x" + "22" * 32,
        evm_tx_hash="0x" + "32" * 32,
        evm_block_number=101,
        finalized_onchain=True,
    )
    client = InMemoryWormGraphClient([ep1, ep2])
    episodes = list(reversed(client.query_anchored_receipts(require_onchain_finality=True)))

    snapshot = wormgraph_snapshot_from_anchored_episodes(
        episodes,
        snapshot_id="wg-live-adapter-snap-1",
        working_memory_capacity=4,
    )
    assert compute_snapshot_digest(snapshot).startswith("0x")
    results = evaluate_asm_behaviors(snapshot)
    assert len(results) == 7
    assert all(item.passed for item in results)

    # Fail-closed para episódio sem finalização on-chain
    unfinalized = AnchoredEpisode(
        record_hash="0x" + "13" * 32,
        finalized_onchain=False,
    )
    with pytest.raises(AsmSnapshotIntegrityError, match="finalização on-chain"):
        wormgraph_snapshot_from_anchored_episodes(
            [unfinalized], snapshot_id="wg-unfinalized", require_onchain_finality=True
        )


def test_claim_registry_invalidation_and_fail_closed_guards() -> None:
    snapshots = build_reference_asm_snapshots()
    evaluator = AsmOfflineEvaluator()
    evaluator.evaluate_suite(snapshots)

    assert evaluator.registry.get_claim("CLAIM-ASM-01").status is AsmClaimStatus.VERIFIED_OFFLINE
    invalidated = evaluator.registry.invalidate_claim(
        "CLAIM-ASM-01", reason="Snapshot WormGraph reancorado após mudança de política."
    )
    assert invalidated.status is AsmClaimStatus.INVALIDATED
    assert invalidated.epistemic_label == "HIPÓTESE"
    assert invalidated.invalidation_reason is not None

    # Suíte incompleta falha em modo fail-closed
    incomplete = dict(snapshots)
    incomplete.pop(AsmBenchmarkId.ASM_BM4_WORKING_MEMORY_CAPACITY)
    with pytest.raises(AsmClaimRegistryError, match="suíte ASM incompleta"):
        evaluator.evaluate_suite(incomplete)

    # Esquema com modo ACTION_GATE_LIVE é rejeitado na criação do registry offline
    live_schema = replace(
        CANONICAL_ASM_BENCHMARK_SCHEMAS[AsmBenchmarkId.ASM_BM1_UNCERTAINTY_RETENTION],
        candidate_act_mode=CandidateActEmissionMode.ACTION_GATE_LIVE,
    )
    with pytest.raises(AsmClaimRegistryError, match="candidate_act_mode=DEFERRED"):
        AsmClaimRegistry({AsmBenchmarkId.ASM_BM1_UNCERTAINTY_RETENTION: live_schema})

    # Rejeição fail-closed de bool/float em campo inteiro estrito (INV-ARKHE-02)
    bad_capacity = replace(
        snapshots[AsmBenchmarkId.ASM_BM1_UNCERTAINTY_RETENTION],
        working_memory_capacity=True,  # type: ignore[arg-type]
    )
    with pytest.raises(AsmSnapshotIntegrityError, match="campo inteiro"):
        evaluate_asm_behaviors(bad_capacity)


def test_claim_registry_evaluates_snapshot_generated_by_real_asm_controller() -> None:
    """Acopla o Claim Registry a snapshots construídos a partir do `cycle.asm_controller` real."""
    from arkhe_runtime.autonomous_state_management import (
        AsmStateStatus,
        AutonomousStateManager,
    )
    from arkhe_runtime.eval_harness import WormGraphSnapshot, WormGraphStateEntry
    from arkhe_runtime.orchestrator import (
        AgenticCognitiveCycle,
        SimulatedBody,
        _asm_proposal_to_candidate_act,
    )
    from arkhe_runtime.wormgraph_client import LocalActionGateClient

    telemetry = {
        "cpu_usage": 36.0,
        "memory_usage": 46.0,
        "network_latency": 28.0,
        "active_connections": 160,
    }
    cycle = AgenticCognitiveCycle(
        identity="asm-claim-registry-node-91",
        encoder_seed=91,
        body=SimulatedBody(),
        asm_controller=AutonomousStateManager(
            max_active_slots=6,
            compress_uncertainty_threshold=0.98,
            retire_uncertainty_threshold=0.99,
        ),
        action_gate_client=LocalActionGateClient(seam_s7_enabled=True),
        strict_onchain_finality=False,
        require_authority_token=False,
    )

    # 1. Retém duas hipóteses sob incerteza explícita via `cycle.decide(..., mutate=True)`.
    cycle.decide(
        telemetry,
        mutate=True,
        working_signals=[
            {
                "slot_id": "real_hyp_1",
                "uncertainty": 0.62,
                "relevance_score": 0.45,
                "provenance_refs": ("turn:1", "real:hyp_1"),
                "tau_tag": "tau:hipotese_ativa",
            },
            {
                "slot_id": "real_hyp_2",
                "uncertainty": 0.74,
                "relevance_score": 0.50,
                "provenance_refs": ("turn:1", "real:hyp_2"),
                "tau_tag": "tau:hipotese_concorrente",
            },
        ],
    )
    hyp1_before = cycle.asm_controller.get_slot("real_hyp_1")
    assert hyp1_before is not None
    assert hyp1_before.status is AsmStateStatus.ACTIVE

    # 2. Retropropaga relevância em `real_hyp_1` e aposenta `real_hyp_2` sem deleção via ActionGate.
    _, bp_prop = cycle.asm_controller.clone().backpropagate_relevance(
        "real_hyp_1",
        relevance_delta=0.35,
        reason="t2:descoberta_tardia_real",
    )
    bp_ca = _asm_proposal_to_candidate_act(bp_prop)
    bp_gate = cycle.propose_asm_state_transition(
        bp_ca,
        goal="asm:claim_registry_real_controller",
        anchor="real_hyp_1",
        telemetry=telemetry,
        step_index=10,
    )
    assert bp_gate["approved"] is True
    hyp1_after = cycle.asm_controller.apply_approved_proposal(
        bp_prop,
        bp_gate["receipt"],
        expected_candidate_digest=bp_ca.digest(),
    )

    _, ret_prop = cycle.asm_controller.clone().retire_non_destructive(
        "real_hyp_2",
        retired_pointer="asm://retired/real/91/real_hyp_2/t3",
        reason="obsoleto_apos_revisao_real",
    )
    ret_ca = _asm_proposal_to_candidate_act(ret_prop)
    ret_gate = cycle.propose_asm_state_transition(
        ret_ca,
        goal="asm:claim_registry_real_controller",
        anchor="real_hyp_2",
        telemetry=telemetry,
        step_index=11,
    )
    assert ret_gate["approved"] is True
    hyp2_retired = cycle.asm_controller.apply_approved_proposal(
        ret_prop,
        ret_gate["receipt"],
        expected_candidate_digest=ret_ca.digest(),
    )
    assert hyp2_retired.status is AsmStateStatus.RETIRED
    assert len(cycle.asm_state_transition_receipts) >= 2

    # 3. Converte o estado real do `cycle.asm_controller` em `WormGraphSnapshot` auditável.
    mmr_root = "0x" + hyp1_after.canonical_digest()
    entries = (
        WormGraphStateEntry(
            state_id=hyp1_after.slot_id,
            state_key=f"asm.{hyp1_after.slot_id}",
            value_digest="0x" + hyp1_after.content_digest,
            status=StateLifecycleStatus.ACTIVE,
            created_at_step=1,
            relevance_bps=int(round(hyp1_after.relevance_score * 10_000)),
            uncertainty_bps=int(round(hyp1_after.uncertainty * 10_000)),
            record_hash="0x" + hyp1_after.canonical_digest(),
            mmr_root=mmr_root,
            causal_parents=(),
        ),
        WormGraphStateEntry(
            state_id=hyp2_retired.slot_id,
            state_key=f"asm.{hyp2_retired.slot_id}",
            value_digest="0x" + hyp2_retired.content_digest,
            status=StateLifecycleStatus.RETIRED,
            created_at_step=1,
            relevance_bps=int(round(hyp2_retired.relevance_score * 10_000)),
            uncertainty_bps=int(round(hyp2_retired.uncertainty * 10_000)),
            record_hash="0x" + hyp2_retired.canonical_digest(),
            mmr_root=mmr_root,
            causal_parents=(hyp1_after.slot_id,),
            retired_at_step=3,
            retirement_reason=ret_prop.reason,
        ),
    )
    transitions = (
        WormGraphStateTransition(
            transition_id=f"tx-{bp_prop.proposal_id}",
            step_index=2,
            kind=StateTransitionKind.RETROPROPAGATE,
            state_id=hyp1_after.slot_id,
            before_relevance_bps=int(round(hyp1_before.relevance_score * 10_000)),
            after_relevance_bps=int(round(hyp1_after.relevance_score * 10_000)),
            causal_parents=(hyp1_after.slot_id,),
            deferred_candidate_act=DeferredCandidateActRecord(
                act_id=f"act-{bp_prop.proposal_id}",
                transition_kind=StateTransitionKind.RETROPROPAGATE,
                state_id=hyp1_after.slot_id,
                emission_mode=CandidateActEmissionMode.DEFERRED,
                action_gate_emitted=False,
                deferred_reason="offline_claim_registry_mirror_from_real_controller",
                decision_digest="0x" + str(bp_gate["receipt"]["receipt_hash"]),
            ),
        ),
        WormGraphStateTransition(
            transition_id=f"tx-{ret_prop.proposal_id}",
            step_index=3,
            kind=StateTransitionKind.RETIRE,
            state_id=hyp2_retired.slot_id,
            before_relevance_bps=int(round(hyp2_retired.relevance_score * 10_000)),
            after_relevance_bps=int(round(hyp2_retired.relevance_score * 10_000)),
            deferred_candidate_act=DeferredCandidateActRecord(
                act_id=f"act-{ret_prop.proposal_id}",
                transition_kind=StateTransitionKind.RETIRE,
                state_id=hyp2_retired.slot_id,
                emission_mode=CandidateActEmissionMode.DEFERRED,
                action_gate_emitted=False,
                deferred_reason="offline_claim_registry_mirror_from_real_controller",
                decision_digest="0x" + str(ret_gate["receipt"]["receipt_hash"]),
            ),
        ),
    )
    real_snapshot = WormGraphSnapshot(
        snapshot_id="wg-real-asm-controller-snap-91",
        captured_at_step=3,
        working_memory_capacity=cycle.asm_controller.max_active_slots,
        mmr_root=mmr_root,
        entries=entries,
        transitions=transitions,
        active_working_memory_ids=(hyp1_after.slot_id,),
        prior_state_ids=(hyp1_after.slot_id, hyp2_retired.slot_id),
        anchored_root_hashes=(mmr_root,),
    )

    assert compute_snapshot_digest(real_snapshot).startswith("0x")
    behavior_results = evaluate_asm_behaviors(real_snapshot)
    assert len(behavior_results) == 7
    assert all(res.passed for res in behavior_results)

    evaluator = AsmOfflineEvaluator()
    bm1_result = evaluator.evaluate_benchmark(
        AsmBenchmarkId.ASM_BM1_UNCERTAINTY_RETENTION,
        real_snapshot,
    )
    assert bm1_result.passed is True
    assert bm1_result.claim_status is AsmClaimStatus.VERIFIED_OFFLINE
    assert bm1_result.epistemic_label == "DERIVADO"

    # Negativo fail-closed sobre o snapshot real: descartar slot incerto ativo refuta o claim.
    degraded_real = replace(real_snapshot, active_working_memory_ids=())
    refuted = evaluator.evaluate_benchmark(
        AsmBenchmarkId.ASM_BM1_UNCERTAINTY_RETENTION,
        degraded_real,
    )
    assert refuted.passed is False
    assert refuted.claim_status is AsmClaimStatus.REFUTED
    assert refuted.epistemic_label == "HIPÓTESE"
