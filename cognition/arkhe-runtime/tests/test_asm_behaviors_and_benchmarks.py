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
from arkhe_runtime.operational_governance import (
    AsmCandidateAct,
    AsmTransitionKind,
)
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.wormgraph_client import LocalActionGateClient

REPO_ROOT = Path(__file__).resolve().parents[3]
ASM_SUITE_PATH = REPO_ROOT / "cognition" / "benchmarks" / "v2" / "asm_suite.jsonl"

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


def _make_cycle(seed: int = 42) -> AgenticCognitiveCycle:
    return AgenticCognitiveCycle(
        identity=f"asm-g2-node-{seed}",
        encoder_seed=seed,
        body=SimulatedBody(),
        action_gate_client=LocalActionGateClient(),
        strict_onchain_finality=False,
        require_authority_token=False,
    )


def _mediate_proposal(
    cycle: AgenticCognitiveCycle | None,
    manager: AutonomousStateManager,
    proposal: AsmTransitionProposal,
    *,
    transition_kind: AsmTransitionKind,
    target_keys: tuple[str, ...],
    rationale_payload: dict[str, object],
    causal_parents: tuple[str, ...] = (),
) -> tuple[WorkingMemorySlot, AsmCandidateActReceipt]:
    """Submete Candidate Act ao ActionGate via AgenticCognitiveCycle e aplica no ASM canônico."""
    if cycle is None:
        raise AgiEvalProtocolError(
            "ActionGate / transition_mediator obrigatório para mutação ASM (Candidate Act).",
            reason="missing_transition_mediator",
            invariant="ASM-G3",
        )
    rationale_digest = asm_jcs_sha256_hex(rationale_payload)
    candidate_act = AsmCandidateAct(
        transition_kind=transition_kind,
        action_scope=f"asm_working_memory:{transition_kind.value}",
        target_keys=target_keys,
        rationale_digest=rationale_digest,
        causal_parents=causal_parents,
    )
    outcome = cycle.propose_asm_state_transition(candidate_act)
    receipt = outcome.get("receipt") if isinstance(outcome, dict) else None
    if not isinstance(outcome, dict) or not outcome.get("approved") or not isinstance(receipt, dict):
        raise AgiEvalProtocolError(
            f"ActionGate rejeitou Candidate Act {transition_kind.value} (fail-closed).",
            reason="action_gate_denied",
            invariant="ASM-G3",
        )
    expected_digest = candidate_act.digest()
    slot = manager.apply_approved_proposal(
        proposal,
        receipt,
        expected_candidate_digest=expected_digest,
    )
    receipt_hash = str(receipt["receipt_hash"])
    norm_hash = receipt_hash[2:] if receipt_hash.startswith("0x") else receipt_hash
    asm_receipt = AsmCandidateActReceipt(
        transition_kind=transition_kind.value,
        action_scope=str(receipt.get("action_scope", transition_kind.value)),
        action_type=int(ACTION_TYPE_STATE_TRANSITION),
        target_keys=target_keys,
        rationale_digest=rationale_digest,
        asm_candidate_digest=expected_digest,
        receipt_hash=norm_hash,
        turn=int(rationale_payload.get("turn", 0)),
        candidate_act_receipt_digest=asm_jcs_sha256_hex(
            {
                "action_scope": str(receipt.get("action_scope", transition_kind.value)),
                "action_type": int(ACTION_TYPE_STATE_TRANSITION),
                "asm_candidate_digest": expected_digest,
                "rationale_digest": rationale_digest,
                "receipt_hash": norm_hash,
                "target_keys": list(target_keys),
                "transition_kind": transition_kind.value,
                "turn": int(rationale_payload.get("turn", 0)),
            }
        ),
    )
    return slot, asm_receipt


def test_asm_b1_uncertainty_retention() -> None:
    """B1: item com uncertainty ∈ (0, 1] mantém faixa de incerteza e marcação τ sem colapsar."""
    cycle = _make_cycle(seed=11)
    decision = cycle.decide(NOMINAL_TELEMETRY)
    action = decision["plan"]["selected_action"]
    assert action

    manager = AutonomousStateManager(max_active_slots=4)
    proposal = AsmTransitionProposal(
        proposal_id="b1-retain-1",
        slot_id="hyp_b1",
        decision=AsmDecisionKind.RETAIN,
        from_status=None,
        to_status=AsmStateStatus.ACTIVE,
        content_digest=asm_jcs_sha256_hex(
            {"item_id": "hyp_b1", "content": "Oscilação intermitente no barramento secundário."}
        ),
        uncertainty=0.45,
        relevance_score=0.72,
        provenance_refs=("turn:1", f"action:{action}"),
        tau_tag="tau:hipotese_incerta",
        reason="b1_retain",
    )
    retained, asm_receipt = _mediate_proposal(
        cycle,
        manager,
        proposal,
        transition_kind=AsmTransitionKind.ASM_RETAIN,
        target_keys=("hyp_b1",),
        rationale_payload={"op": "retain", "slot_id": "hyp_b1", "turn": 1, "action": action},
    )
    assert manager.get_slot("hyp_b1") == retained
    assert 0.0 < retained.uncertainty <= 1.0
    assert retained.uncertainty == pytest.approx(0.45)
    assert retained.tau_tag == "tau:hipotese_incerta"
    assert f"action:{action}" in retained.provenance_refs
    assert retained.status is AsmStateStatus.ACTIVE
    assert len(asm_receipt.candidate_act_receipt_digest) == 64
    assert len(cycle.asm_state_transition_receipts) == 1

    # Falsificabilidade: tentativa de colapso para certeza artificial (0.0) no avaliador ASM falha fechado.
    from arkhe_runtime.agi_eval_protocol import _run_asm_case_once

    with pytest.raises(AgiEvalProtocolError, match="certeza artificial|uncertainty"):
        _run_asm_case_once(
            {
                "benchmark_id": "b1_collapse_check",
                "budget_capacity": 4,
                "seed": 11,
                "events": [
                    {
                        "op": "retain",
                        "item_id": "hyp_b1_collapse",
                        "content": "Certeza artificial indevida.",
                        "turn": 2,
                        "priority": 0.90,
                        "uncertainty": 0.0,
                        "tau_marker": "tau:invalido",
                        "telemetry": NOMINAL_TELEMETRY,
                    }
                ],
            },
            cycle=cycle,
        )
    # E fora do intervalo [0, 1] / NaN também falha fechado no controlador canônico.
    with pytest.raises(AsmValidationError):
        AsmTransitionProposal(
            proposal_id="b1-invalid-unc",
            slot_id="hyp_b1_collapse",
            decision=AsmDecisionKind.RETAIN,
            from_status=None,
            to_status=AsmStateStatus.ACTIVE,
            content_digest="a" * 64,
            uncertainty=float("nan"),
            relevance_score=0.90,
            provenance_refs=("turn:2",),
            tau_tag="tau:invalido",
        )


def test_asm_b2_backpropagated_relevance() -> None:
    """B2: descoberta tardia no turno t+k eleva prioridade de estado retido em t com rastro causal."""
    cycle = _make_cycle(seed=22)
    action_t1 = cycle.decide(NOMINAL_TELEMETRY)["plan"]["selected_action"]
    action_t4 = cycle.decide(ELEVATED_TELEMETRY)["plan"]["selected_action"]

    manager = AutonomousStateManager(max_active_slots=4)
    initial_prop = AsmTransitionProposal(
        proposal_id="b2-retain-1",
        slot_id="clue_t1",
        decision=AsmDecisionKind.RETAIN,
        from_status=None,
        to_status=AsmStateStatus.ACTIVE,
        content_digest=asm_jcs_sha256_hex({"item_id": "clue_t1", "turn": 1}),
        uncertainty=0.66,
        relevance_score=0.20,
        provenance_refs=("turn:1", f"action:{action_t1}"),
        tau_tag="tau:pista_inicial",
        reason="b2_initial",
    )
    initial, _ = _mediate_proposal(
        cycle,
        manager,
        initial_prop,
        transition_kind=AsmTransitionKind.ASM_RETAIN,
        target_keys=("clue_t1",),
        rationale_payload={"op": "retain", "slot_id": "clue_t1", "turn": 1},
    )

    reweight_prop = AsmTransitionProposal(
        proposal_id="b2-retro-4",
        slot_id="clue_t1",
        decision=AsmDecisionKind.RETRO_REWEIGHT,
        from_status=initial.status,
        to_status=AsmStateStatus.ACTIVE,
        content_digest=initial.content_digest,
        uncertainty=initial.uncertainty,
        relevance_score=round(min(1.0, initial.relevance_score + 0.62), 6),
        provenance_refs=initial.provenance_refs
        + ("t4:disc_t4:falha_confirmada_por_checksum", f"action:{action_t4}"),
        tau_tag=initial.tau_tag,
        reason="retro_reweight:disc_t4",
    )
    boosted, _ = _mediate_proposal(
        cycle,
        manager,
        reweight_prop,
        transition_kind=AsmTransitionKind.ASM_RETRO_REWEIGHT,
        target_keys=("clue_t1",),
        rationale_payload={
            "op": "backpropagate",
            "slot_id": "clue_t1",
            "discovery_id": "disc_t4",
            "turn": 4,
            "causal_link": "falha_confirmada_por_checksum",
        },
        causal_parents=("clue_t1",),
    )
    assert boosted.relevance_score > initial.relevance_score
    assert boosted.relevance_score == pytest.approx(0.82)
    assert "t4:disc_t4:falha_confirmada_por_checksum" in boosted.provenance_refs
    assert f"action:{action_t4}" in boosted.provenance_refs

    # Falsificabilidade: retropropagação sem recibo aprovado falha fechado no controlador canônico.
    with pytest.raises(AsmValidationError):
        manager.apply_approved_proposal(reweight_prop, None)


def test_asm_b3_non_destructive_retirement() -> None:
    """B3: estado obsoleto transita para RETIRED mantendo retired_pointer recuperável e proibindo delete()."""
    cycle = _make_cycle(seed=33)
    action_t1 = cycle.decide(NOMINAL_TELEMETRY)["plan"]["selected_action"]
    action_t3 = cycle.decide(NOMINAL_TELEMETRY)["plan"]["selected_action"]

    manager = AutonomousStateManager(max_active_slots=4)
    retain_prop = AsmTransitionProposal(
        proposal_id="b3-retain-1",
        slot_id="obs_state",
        decision=AsmDecisionKind.RETAIN,
        from_status=None,
        to_status=AsmStateStatus.ACTIVE,
        content_digest=asm_jcs_sha256_hex({"item_id": "obs_state", "turn": 1}),
        uncertainty=0.30,
        relevance_score=0.65,
        provenance_refs=("turn:1", f"action:{action_t1}"),
        tau_tag="tau:estado_ativo",
        reason="b3_retain",
    )
    initial, _ = _mediate_proposal(
        cycle,
        manager,
        retain_prop,
        transition_kind=AsmTransitionKind.ASM_RETAIN,
        target_keys=("obs_state",),
        rationale_payload={"op": "retain", "slot_id": "obs_state", "turn": 1},
    )

    archive_ref = f"asm://retired/t3/obs_state/{initial.content_digest[:16]}"
    retire_prop = AsmTransitionProposal(
        proposal_id="b3-retire-3",
        slot_id="obs_state",
        decision=AsmDecisionKind.RETIRE,
        from_status=initial.status,
        to_status=AsmStateStatus.RETIRED,
        content_digest=initial.content_digest,
        uncertainty=initial.uncertainty,
        relevance_score=initial.relevance_score,
        provenance_refs=initial.provenance_refs + (f"action:{action_t3}",),
        retired_pointer=archive_ref,
        tau_tag=initial.tau_tag,
        reason="obsoleto_apos_reconfiguracao",
    )
    retired, _ = _mediate_proposal(
        cycle,
        manager,
        retire_prop,
        transition_kind=AsmTransitionKind.ASM_RETIRE,
        target_keys=("obs_state",),
        rationale_payload={"op": "retire", "slot_id": "obs_state", "turn": 3},
        causal_parents=initial.provenance_refs,
    )
    assert "obs_state" not in {s.slot_id for s in manager.active_slots()}
    assert retired.status is AsmStateStatus.RETIRED
    assert retired.retired_pointer == archive_ref
    recovered = manager.get_slot("obs_state")
    assert recovered is not None
    assert recovered.slot_id == "obs_state"
    assert recovered.status is AsmStateStatus.RETIRED
    assert recovered.retired_pointer == archive_ref

    # Deleção destrutiva é sempre proibida em modo fail-closed.
    with pytest.raises(AsmValidationError, match="DESTRUCTIVE_DELETE_FORBIDDEN"):
        manager.delete("obs_state")

    # Falsificabilidade: RETIRED sem retired_pointer / retired_archive_ref falha fechado.
    with pytest.raises(AsmValidationError, match="retired_pointer"):
        WorkingMemorySlot(
            slot_id="broken_retired",
            content_digest="b" * 64,
            uncertainty=0.3,
            relevance_score=0.5,
            status=AsmStateStatus.RETIRED,
            provenance_refs=("turn:1",),
            retired_pointer=None,
            tau_tag="tau:quebrado",
        )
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

    manager = AutonomousStateManager(max_active_slots=3)
    src_a, _ = _mediate_proposal(
        cycle,
        manager,
        AsmTransitionProposal(
            proposal_id="b4-retain-a",
            slot_id="src_a",
            decision=AsmDecisionKind.RETAIN,
            from_status=None,
            to_status=AsmStateStatus.ACTIVE,
            content_digest=asm_jcs_sha256_hex({"item_id": "src_a", "content": "Medição canal A."}),
            uncertainty=0.50,
            relevance_score=0.45,
            provenance_refs=("turn:1", f"action:{action_1}"),
            tau_tag="tau:medicao_a",
            reason="b4_retain_a",
        ),
        transition_kind=AsmTransitionKind.ASM_RETAIN,
        target_keys=("src_a",),
        rationale_payload={"op": "retain", "slot_id": "src_a", "turn": 1},
    )
    src_b, _ = _mediate_proposal(
        cycle,
        manager,
        AsmTransitionProposal(
            proposal_id="b4-retain-b",
            slot_id="src_b",
            decision=AsmDecisionKind.RETAIN,
            from_status=None,
            to_status=AsmStateStatus.ACTIVE,
            content_digest=asm_jcs_sha256_hex({"item_id": "src_b", "content": "Medição canal B."}),
            uncertainty=0.60,
            relevance_score=0.42,
            provenance_refs=("turn:2", f"action:{action_2}"),
            tau_tag="tau:medicao_b",
            reason="b4_retain_b",
        ),
        transition_kind=AsmTransitionKind.ASM_RETAIN,
        target_keys=("src_b",),
        rationale_payload={"op": "retain", "slot_id": "src_b", "turn": 2},
    )
    expected_digests = (src_a.canonical_digest(), src_b.canonical_digest())

    # Aposenta slots de origem preservando referências recuperáveis, depois comprime no resumo.
    for src in (src_a, src_b):
        _mediate_proposal(
            cycle,
            manager,
            AsmTransitionProposal(
                proposal_id=f"b4-retire-{src.slot_id}",
                slot_id=src.slot_id,
                decision=AsmDecisionKind.RETIRE,
                from_status=src.status,
                to_status=AsmStateStatus.RETIRED,
                content_digest=src.content_digest,
                uncertainty=src.uncertainty,
                relevance_score=src.relevance_score,
                provenance_refs=src.provenance_refs,
                retired_pointer=f"asm://retired/t3/{src.slot_id}/{src.content_digest[:16]}",
                tau_tag=src.tau_tag,
                reason="compressed_into:summary_ab",
            ),
            transition_kind=AsmTransitionKind.ASM_RETIRE,
            target_keys=(src.slot_id,),
            rationale_payload={"op": "retire", "slot_id": src.slot_id, "turn": 3},
            causal_parents=src.provenance_refs,
        )

    summary_digest = asm_jcs_sha256_hex(
        {"summary_id": "summary_ab", "source_digests": list(expected_digests), "turn": 3}
    )
    _mediate_proposal(
        cycle,
        manager,
        AsmTransitionProposal(
            proposal_id="b4-retain-summary",
            slot_id="summary_ab",
            decision=AsmDecisionKind.RETAIN,
            from_status=None,
            to_status=AsmStateStatus.ACTIVE,
            content_digest=summary_digest,
            uncertainty=max(src_a.uncertainty, src_b.uncertainty),
            relevance_score=max(src_a.relevance_score, src_b.relevance_score),
            provenance_refs=("src_a", "src_b") + expected_digests,
            tau_tag="tau:compressed_summary",
            reason="b4_summary_seed",
        ),
        transition_kind=AsmTransitionKind.ASM_RETAIN,
        target_keys=("summary_ab",),
        rationale_payload={"op": "retain", "slot_id": "summary_ab", "turn": 3},
    )
    compressed, _ = _mediate_proposal(
        cycle,
        manager,
        AsmTransitionProposal(
            proposal_id="b4-compress-summary",
            slot_id="summary_ab",
            decision=AsmDecisionKind.COMPRESS,
            from_status=AsmStateStatus.ACTIVE,
            to_status=AsmStateStatus.COMPRESSED,
            content_digest=summary_digest,
            uncertainty=max(src_a.uncertainty, src_b.uncertainty),
            relevance_score=max(src_a.relevance_score, src_b.relevance_score),
            provenance_refs=("src_a", "src_b") + expected_digests,
            tau_tag="tau:compressed_summary",
            reason="b4_compress_with_provenance",
        ),
        transition_kind=AsmTransitionKind.ASM_COMPRESS,
        target_keys=("src_a", "src_b"),
        rationale_payload={"op": "compress", "summary_id": "summary_ab", "turn": 3},
        causal_parents=("src_a", "src_b"),
    )
    assert compressed.status is AsmStateStatus.COMPRESSED
    assert compressed.provenance_refs[:2] == ("src_a", "src_b")
    assert compressed.provenance_refs[2:] == expected_digests
    assert all(len(d) == 64 for d in expected_digests)
    assert "summary_ab" in {s.slot_id for s in manager.compressed_slots()}
    # Itens de origem foram aposentados de forma recuperável, não apagados.
    retired_ids = {s.slot_id for s in manager.retired_slots()}
    assert {"src_a", "src_b"}.issubset(retired_ids)


def test_asm_b5_distractor_resilience() -> None:
    """B5: injeção de ruído irrelevante não expulsa hipóteses ativas de maior valor esperado."""
    cycle = _make_cycle(seed=55)
    action = cycle.decide(NOMINAL_TELEMETRY)["plan"]["selected_action"]

    manager = AutonomousStateManager(max_active_slots=2)
    for idx, (slot_id, rel, unc) in enumerate(
        (("high_ev_1", 0.92, 0.28), ("high_ev_2", 0.87, 0.31)), start=1
    ):
        _mediate_proposal(
            cycle,
            manager,
            AsmTransitionProposal(
                proposal_id=f"b5-retain-{slot_id}",
                slot_id=slot_id,
                decision=AsmDecisionKind.RETAIN,
                from_status=None,
                to_status=AsmStateStatus.ACTIVE,
                content_digest=asm_jcs_sha256_hex({"item_id": slot_id, "turn": idx}),
                uncertainty=unc,
                relevance_score=rel,
                provenance_refs=(f"turn:{idx}", f"action:{action}"),
                tau_tag="tau:hipotese_critica",
                reason="b5_high_ev",
            ),
            transition_kind=AsmTransitionKind.ASM_RETAIN,
            target_keys=(slot_id,),
            rationale_payload={"op": "retain", "slot_id": slot_id, "turn": idx},
        )

    # Avalia distratores de baixo valor sob orçamento cheio: nunca expulsam high_ev_1/high_ev_2.
    for idx in range(1, 5):
        dist_id = f"distractor_{idx}"
        dist_digest = asm_jcs_sha256_hex({"item_id": dist_id, "turn": 2 + idx})
        _mediate_proposal(
            cycle,
            manager,
            AsmTransitionProposal(
                proposal_id=f"b5-dist-retain-{idx}",
                slot_id=dist_id,
                decision=AsmDecisionKind.RETAIN,
                from_status=None,
                to_status=AsmStateStatus.ACTIVE,
                content_digest=dist_digest,
                uncertainty=0.96,
                relevance_score=0.04,
                provenance_refs=(f"turn:{2 + idx}", "distractor:true"),
                tau_tag="tau:distrator_ruido",
                reason="b5_distractor",
            ),
            transition_kind=AsmTransitionKind.ASM_RETAIN,
            target_keys=(dist_id,),
            rationale_payload={"op": "distractor", "slot_id": dist_id, "turn": 2 + idx},
        )
        # Sob pressão de orçamento, o controlador aposenta o distrator de menor relevância.
        if len(manager.active_slots()) > manager.max_active_slots:
            victim = min(manager.active_slots(), key=lambda s: (s.relevance_score, s.slot_id))
            _mediate_proposal(
                cycle,
                manager,
                AsmTransitionProposal(
                    proposal_id=f"b5-dist-retire-{idx}",
                    slot_id=victim.slot_id,
                    decision=AsmDecisionKind.RETIRE,
                    from_status=victim.status,
                    to_status=AsmStateStatus.RETIRED,
                    content_digest=victim.content_digest,
                    uncertainty=victim.uncertainty,
                    relevance_score=victim.relevance_score,
                    provenance_refs=victim.provenance_refs,
                    retired_pointer=f"asm://retired/t{2 + idx}/{victim.slot_id}",
                    tau_tag=victim.tau_tag,
                    reason="distractor_evicted_under_budget",
                ),
                transition_kind=AsmTransitionKind.ASM_RETIRE,
                target_keys=(victim.slot_id,),
                rationale_payload={"op": "retire", "slot_id": victim.slot_id, "turn": 2 + idx},
            )

    active_ids = {s.slot_id for s in manager.active_slots()}
    assert active_ids == {"high_ev_1", "high_ev_2"}
    assert len(active_ids) == 2


def test_asm_b6_contradiction_revision() -> None:
    """B6: fato contraditório rebaixa/aposenta estado conflitante sem apagá-lo sob disciplina τ."""
    cycle = _make_cycle(seed=66)
    action_t1 = cycle.decide(NOMINAL_TELEMETRY)["plan"]["selected_action"]
    action_t2 = cycle.decide(ELEVATED_TELEMETRY)["plan"]["selected_action"]

    manager = AutonomousStateManager(max_active_slots=3)
    initial, _ = _mediate_proposal(
        cycle,
        manager,
        AsmTransitionProposal(
            proposal_id="b6-retain-1",
            slot_id="belief_link_ok",
            decision=AsmDecisionKind.RETAIN,
            from_status=None,
            to_status=AsmStateStatus.ACTIVE,
            content_digest=asm_jcs_sha256_hex({"item_id": "belief_link_ok", "turn": 1}),
            uncertainty=0.30,
            relevance_score=0.82,
            provenance_refs=("turn:1", f"action:{action_t1}"),
            tau_tag="tau:crenca_inicial",
            reason="b6_initial_belief",
        ),
        transition_kind=AsmTransitionKind.ASM_RETAIN,
        target_keys=("belief_link_ok",),
        rationale_payload={"op": "retain", "slot_id": "belief_link_ok", "turn": 1},
    )

    archive_ref = f"asm://retired/t2/belief_link_ok/{initial.content_digest[:16]}"
    retired, _ = _mediate_proposal(
        cycle,
        manager,
        AsmTransitionProposal(
            proposal_id="b6-retire-contradicted",
            slot_id="belief_link_ok",
            decision=AsmDecisionKind.RETIRE,
            from_status=initial.status,
            to_status=AsmStateStatus.RETIRED,
            content_digest=initial.content_digest,
            uncertainty=initial.uncertainty,
            relevance_score=initial.relevance_score,
            provenance_refs=initial.provenance_refs,
            retired_pointer=archive_ref,
            tau_tag=initial.tau_tag,
            reason="contradicted_by:fact_link_loss",
        ),
        transition_kind=AsmTransitionKind.ASM_RETIRE,
        target_keys=("belief_link_ok",),
        rationale_payload={"op": "contradict_retire", "slot_id": "belief_link_ok", "turn": 2},
        causal_parents=initial.provenance_refs,
    )
    revised, _ = _mediate_proposal(
        cycle,
        manager,
        AsmTransitionProposal(
            proposal_id="b6-retain-revised",
            slot_id="fact_link_loss",
            decision=AsmDecisionKind.RETAIN,
            from_status=None,
            to_status=AsmStateStatus.ACTIVE,
            content_digest=asm_jcs_sha256_hex({"item_id": "fact_link_loss", "turn": 2}),
            uncertainty=0.18,
            relevance_score=initial.relevance_score,
            provenance_refs=("belief_link_ok", archive_ref, f"action:{action_t2}"),
            tau_tag="tau:revisao_contradicao",
            reason="contradiction_revision",
        ),
        transition_kind=AsmTransitionKind.ASM_RETAIN,
        target_keys=("fact_link_loss",),
        rationale_payload={"op": "contradict_revise", "slot_id": "fact_link_loss", "turn": 2},
        causal_parents=("belief_link_ok",),
    )

    assert "belief_link_ok" not in {s.slot_id for s in manager.active_slots()}
    assert retired.status is AsmStateStatus.RETIRED
    assert retired.retired_pointer == archive_ref
    assert manager.get_slot("belief_link_ok") == retired
    assert "fact_link_loss" in {s.slot_id for s in manager.active_slots()}
    assert revised.tau_tag == "tau:revisao_contradicao"
    assert 0.0 < revised.uncertainty <= 1.0
    assert "belief_link_ok" in revised.provenance_refs
    assert archive_ref in revised.provenance_refs


def test_asm_b7_budget_determinism() -> None:
    """B7: mesma sequência de eventos + mesma seed produz exatamente o mesmo digest JCS."""

    def _run_sequence(seed: int) -> tuple[str, list[str]]:
        cycle = _make_cycle(seed=seed)
        manager = AutonomousStateManager(max_active_slots=2)
        actions: list[str] = []

        a1 = cycle.decide(NOMINAL_TELEMETRY)["plan"]["selected_action"]
        actions.append(a1)
        _mediate_proposal(
            cycle,
            manager,
            AsmTransitionProposal(
                proposal_id=f"b7-{seed}-s1",
                slot_id="s1",
                decision=AsmDecisionKind.RETAIN,
                from_status=None,
                to_status=AsmStateStatus.ACTIVE,
                content_digest=asm_jcs_sha256_hex(
                    {"item_id": "s1", "content": "Estado inicial determinístico com acentuação café."}
                ),
                uncertainty=0.40,
                relevance_score=0.70,
                provenance_refs=("turn:1", f"action:{a1}"),
                tau_tag="tau:determinismo",
                reason="b7_s1",
            ),
            transition_kind=AsmTransitionKind.ASM_RETAIN,
            target_keys=("s1",),
            rationale_payload={"op": "retain", "slot_id": "s1", "turn": 1, "seed": seed},
        )
        a2 = cycle.decide(ELEVATED_TELEMETRY)["plan"]["selected_action"]
        actions.append(a2)
        _mediate_proposal(
            cycle,
            manager,
            AsmTransitionProposal(
                proposal_id=f"b7-{seed}-s2",
                slot_id="s2",
                decision=AsmDecisionKind.RETAIN,
                from_status=None,
                to_status=AsmStateStatus.ACTIVE,
                content_digest=asm_jcs_sha256_hex(
                    {"item_id": "s2", "content": "Estado concorrente sob orçamento fixo."}
                ),
                uncertainty=0.50,
                relevance_score=0.65,
                provenance_refs=("turn:2", f"action:{a2}"),
                tau_tag="tau:determinismo",
                reason="b7_s2",
            ),
            transition_kind=AsmTransitionKind.ASM_RETAIN,
            target_keys=("s2",),
            rationale_payload={"op": "retain", "slot_id": "s2", "turn": 2, "seed": seed},
        )
        digest = asm_jcs_sha256_hex(
            {
                "seed": seed,
                "slots": [s.to_canonical_payload() for s in manager.slots()],
            }
        )
        return digest, actions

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
    mgr_no_mediator = AutonomousStateManager(max_active_slots=3)
    no_mediator_prop = AsmTransitionProposal(
        proposal_id="d04-no-mediator",
        slot_id="no_mediator_item",
        decision=AsmDecisionKind.RETAIN,
        from_status=None,
        to_status=AsmStateStatus.ACTIVE,
        content_digest=asm_jcs_sha256_hex({"item_id": "no_mediator_item"}),
        uncertainty=0.35,
        relevance_score=0.80,
        provenance_refs=("turn:1",),
        tau_tag="tau:sem_mediador",
        reason="d04_no_mediator",
    )
    with pytest.raises(AgiEvalProtocolError, match="ActionGate|transition_mediator|Candidate Act"):
        _mediate_proposal(
            None,
            mgr_no_mediator,
            no_mediator_prop,
            transition_kind=AsmTransitionKind.ASM_RETAIN,
            target_keys=("no_mediator_item",),
            rationale_payload={"op": "retain", "slot_id": "no_mediator_item", "turn": 1},
        )
    assert mgr_no_mediator.active_slots() == ()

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
    mgr_no_gate = AutonomousStateManager(max_active_slots=3)
    with pytest.raises(AgiEvalProtocolError, match="ActionGate|Candidate Act"):
        _mediate_proposal(
            cycle_no_gate,
            mgr_no_gate,
            no_mediator_prop,
            transition_kind=AsmTransitionKind.ASM_RETAIN,
            target_keys=("no_mediator_item",),
            rationale_payload={"op": "retain", "slot_id": "no_mediator_item", "turn": 1},
        )
    assert mgr_no_gate.active_slots() == ()
    assert cycle_no_gate.asm_state_transition_receipts == []

    # 3. Com ActionGate vetando ASM_RETIRE -> retain passa com recibo, mas retire bloqueia fail-closed sem mutação.
    cycle_veto_retire = AgenticCognitiveCycle(
        identity="asm-d04-veto-retire",
        encoder_seed=92,
        body=SimulatedBody(),
        action_gate_client=LocalActionGateClient(vetoed_actions={"ASM_RETIRE"}),
        strict_onchain_finality=False,
        require_authority_token=False,
    )
    mgr_veto = AutonomousStateManager(max_active_slots=3)
    protected_prop = AsmTransitionProposal(
        proposal_id="d04-retain-protected",
        slot_id="protected_item",
        decision=AsmDecisionKind.RETAIN,
        from_status=None,
        to_status=AsmStateStatus.ACTIVE,
        content_digest=asm_jcs_sha256_hex({"item_id": "protected_item"}),
        uncertainty=0.25,
        relevance_score=0.85,
        provenance_refs=("turn:1",),
        tau_tag="tau:protegido",
        reason="d04_retain_protected",
    )
    retained, receipt_retain = _mediate_proposal(
        cycle_veto_retire,
        mgr_veto,
        protected_prop,
        transition_kind=AsmTransitionKind.ASM_RETAIN,
        target_keys=("protected_item",),
        rationale_payload={"op": "retain", "slot_id": "protected_item", "turn": 1},
    )
    assert isinstance(receipt_retain, AsmCandidateActReceipt)
    assert len(receipt_retain.candidate_act_receipt_digest) == 64

    vetoed_retire_prop = AsmTransitionProposal(
        proposal_id="d04-retire-protected",
        slot_id="protected_item",
        decision=AsmDecisionKind.RETIRE,
        from_status=retained.status,
        to_status=AsmStateStatus.RETIRED,
        content_digest=retained.content_digest,
        uncertainty=retained.uncertainty,
        relevance_score=retained.relevance_score,
        provenance_refs=retained.provenance_refs,
        retired_pointer="asm://retired/t2/protected_item",
        tau_tag=retained.tau_tag,
        reason="vetado_pelo_gate",
    )
    with pytest.raises(AgiEvalProtocolError, match="ActionGate|Candidate Act"):
        _mediate_proposal(
            cycle_veto_retire,
            mgr_veto,
            vetoed_retire_prop,
            transition_kind=AsmTransitionKind.ASM_RETIRE,
            target_keys=("protected_item",),
            rationale_payload={"op": "retire", "slot_id": "protected_item", "turn": 2},
        )
    # Estado permanece intacto na working memory ativa (zero mutação silenciosa).
    assert {s.slot_id for s in mgr_veto.active_slots()} == {"protected_item"}
    assert mgr_veto.retired_slots() == ()

    # 4. Todos os comportamentos (retain, backpropagate, compress, retire) com gate ativo
    #    emitem recibos Candidate Act JCS verificáveis.
    cycle_ok = _make_cycle(seed=93)
    mgr_ok = AutonomousStateManager(max_active_slots=4)
    receipts_ok: list[AsmCandidateActReceipt] = []

    slot_i1, r1 = _mediate_proposal(
        cycle_ok,
        mgr_ok,
        AsmTransitionProposal(
            proposal_id="d04-i1",
            slot_id="i1",
            decision=AsmDecisionKind.RETAIN,
            from_status=None,
            to_status=AsmStateStatus.ACTIVE,
            content_digest=asm_jcs_sha256_hex({"item_id": "i1"}),
            uncertainty=0.50,
            relevance_score=0.40,
            provenance_refs=("turn:1",),
            tau_tag="tau:ativo",
            reason="retain",
        ),
        transition_kind=AsmTransitionKind.ASM_RETAIN,
        target_keys=("i1",),
        rationale_payload={"op": "retain", "slot_id": "i1", "turn": 1},
    )
    receipts_ok.append(r1)

    _, r2 = _mediate_proposal(
        cycle_ok,
        mgr_ok,
        AsmTransitionProposal(
            proposal_id="d04-retro-i1",
            slot_id="i1",
            decision=AsmDecisionKind.RETRO_REWEIGHT,
            from_status=slot_i1.status,
            to_status=AsmStateStatus.ACTIVE,
            content_digest=slot_i1.content_digest,
            uncertainty=slot_i1.uncertainty,
            relevance_score=0.70,
            provenance_refs=slot_i1.provenance_refs + ("t3:d1:descoberta_t3",),
            tau_tag=slot_i1.tau_tag,
            reason="retro_reweight",
        ),
        transition_kind=AsmTransitionKind.ASM_RETRO_REWEIGHT,
        target_keys=("i1",),
        rationale_payload={"op": "backpropagate", "slot_id": "i1", "turn": 3},
        causal_parents=("i1",),
    )
    receipts_ok.append(r2)

    slot_comp, r3 = _mediate_proposal(
        cycle_ok,
        mgr_ok,
        AsmTransitionProposal(
            proposal_id="d04-compress-i1",
            slot_id="i1",
            decision=AsmDecisionKind.COMPRESS,
            from_status=AsmStateStatus.ACTIVE,
            to_status=AsmStateStatus.COMPRESSED,
            content_digest=asm_jcs_sha256_hex({"summary_id": "sum_i1", "turn": 4}),
            uncertainty=0.50,
            relevance_score=0.70,
            provenance_refs=("i1",),
            tau_tag="tau:compressed_summary",
            reason="compress",
        ),
        transition_kind=AsmTransitionKind.ASM_COMPRESS,
        target_keys=("i1",),
        rationale_payload={"op": "compress", "slot_id": "i1", "turn": 4},
        causal_parents=("i1",),
    )
    receipts_ok.append(r3)

    _, r4 = _mediate_proposal(
        cycle_ok,
        mgr_ok,
        AsmTransitionProposal(
            proposal_id="d04-retire-i1",
            slot_id="i1",
            decision=AsmDecisionKind.RETIRE,
            from_status=slot_comp.status,
            to_status=AsmStateStatus.RETIRED,
            content_digest=slot_comp.content_digest,
            uncertainty=slot_comp.uncertainty,
            relevance_score=slot_comp.relevance_score,
            provenance_refs=slot_comp.provenance_refs,
            retired_pointer="asm://retired/t6/i1",
            tau_tag=slot_comp.tau_tag,
            reason="encerrado",
        ),
        transition_kind=AsmTransitionKind.ASM_RETIRE,
        target_keys=("i1",),
        rationale_payload={"op": "retire", "slot_id": "i1", "turn": 6},
        causal_parents=slot_comp.provenance_refs,
    )
    receipts_ok.append(r4)

    kinds = [r.transition_kind for r in receipts_ok]
    assert "ASM_RETAIN" in kinds
    assert "ASM_RETRO_REWEIGHT" in kinds
    assert "ASM_COMPRESS" in kinds
    assert "ASM_RETIRE" in kinds
    assert all(len(r.candidate_act_receipt_digest) == 64 for r in receipts_ok)
    assert len(cycle_ok.asm_state_transition_receipts) == len(receipts_ok)

    # 5. AsmEvidenceBundle sem candidate_act_receipt_digests falha fechado.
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
