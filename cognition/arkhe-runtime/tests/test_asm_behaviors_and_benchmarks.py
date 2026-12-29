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
    AsmClaimRegistryAdapter,
    AsmEvidenceBundle,
    AsmItemStatus,
    AsmRiskLevel,
    AsmStateTransitionMediator,
    asm_jcs_canonical_bytes,
    asm_jcs_sha256_hex,
    evaluate_asm_suite,
    load_asm_benchmark_suite,
)
from arkhe_runtime.autonomous_state_management import (
    ACTION_TYPE_STATE_TRANSITION,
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
# (`AutonomousStateManager` em `autonomous_state_management.py`) mediado por `LocalActionGateClient`.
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
    """B1: item com uncertainty ∈ (0, 1] mantém faixa de incerteza e marcação τ no `cycle.asm_controller` real."""
    assert set(ASM_REAL_CONTROLLER_CONTRACT.keys()) == set(AsmBehaviorId)
    cycle = _make_cycle(seed=11, budget_capacity=4)
    assert isinstance(cycle.asm_controller, AutonomousStateManager)

    decision = cycle.decide(
        NOMINAL_TELEMETRY,
        mutate=True,
        working_signals=[
            {
                "slot_id": "hyp_b1",
                "uncertainty": 0.45,
                "relevance_score": 0.72,
                "provenance_refs": ("turn:1", "signal:hyp_b1"),
                "tau_tag": "tau:hipotese_incerta",
                "reason": "b1_uncertainty_retention",
            }
        ],
    )
    action = decision["plan"]["selected_action"]
    assert action

    retained = cycle.asm_controller.get_slot("hyp_b1")
    assert retained is not None
    assert 0.0 < retained.uncertainty <= 1.0
    assert retained.uncertainty == pytest.approx(0.45)
    assert retained.relevance_score == pytest.approx(0.72)
    assert retained.tau_tag == "tau:hipotese_incerta"
    assert retained.status is AsmStateStatus.ACTIVE
    assert len(cycle.asm_state_transition_receipts) >= 1
    assert any(
        "hyp_b1" in r.get("asm_target_keys", [])
        and r.get("action_type") == ACTION_TYPE_STATE_TRANSITION
        for r in cycle.asm_state_transition_receipts
    )

    # Falsificabilidade: uncertainty fora de [0, 1] ou NaN/bool falha fechado no controlador real.
    with pytest.raises(AsmValidationError):
        cycle.asm_controller.retain_with_uncertainty(
            "hyp_b1_invalid_nan",
            asm_jcs_sha256_hex({"id": "hyp_b1_invalid_nan"}),
            uncertainty=float("nan"),
            relevance_score=0.90,
            provenance_refs=("turn:2",),
            tau_tag="tau:invalido",
        )
    with pytest.raises(AsmValidationError):
        cycle.asm_controller.retain_with_uncertainty(
            "hyp_b1_invalid_oob",
            asm_jcs_sha256_hex({"id": "hyp_b1_invalid_oob"}),
            uncertainty=1.25,
            relevance_score=0.90,
            provenance_refs=("turn:2",),
            tau_tag="tau:invalido",
        )


def test_asm_b2_backpropagated_relevance() -> None:
    """B2: descoberta tardia no turno t+k eleva relevância de slot retido no `cycle.asm_controller` real."""
    cycle = _make_cycle(seed=22, budget_capacity=4)
    dec_t1 = cycle.decide(
        NOMINAL_TELEMETRY,
        mutate=True,
        working_signals=[
            {
                "slot_id": "clue_t1",
                "uncertainty": 0.66,
                "relevance_score": 0.20,
                "provenance_refs": ("turn:1", "clue:t1"),
                "tau_tag": "tau:pista_inicial",
                "reason": "b2_initial_clue",
            }
        ],
    )
    assert dec_t1["plan"]["selected_action"]
    initial = cycle.asm_controller.get_slot("clue_t1")
    assert initial is not None
    assert initial.relevance_score == pytest.approx(0.20)

    dec_t4 = cycle.decide(ELEVATED_TELEMETRY, defer_asm_commit=True)
    assert dec_t4["plan"]["selected_action"]
    _, bp_proposal = cycle.asm_controller.clone().backpropagate_relevance(
        "clue_t1",
        relevance_delta=0.62,
        uncertainty_delta=-0.16,
        reason="t4:disc_t4:falha_confirmada_por_checksum",
    )
    boosted, receipt = _mediate_asm_proposal(cycle, bp_proposal, telemetry=ELEVATED_TELEMETRY)
    assert boosted.relevance_score > initial.relevance_score
    assert boosted.relevance_score == pytest.approx(0.82)
    assert boosted.uncertainty == pytest.approx(0.50)
    assert receipt["asm_transition_kind"] == "ASM_RETRO_REWEIGHT"
    assert cycle.asm_controller.get_slot("clue_t1") == boosted

    # Falsificabilidade: retropropagação com delta NaN ou sobre slot inexistente falha fechado.
    with pytest.raises(AsmValidationError):
        cycle.asm_controller.backpropagate_relevance("clue_t1", relevance_delta=float("nan"))
    with pytest.raises(AsmValidationError):
        cycle.asm_controller.backpropagate_relevance("slot_inexistente", relevance_delta=0.25)


def test_asm_b3_non_destructive_retirement() -> None:
    """B3: estado obsoleto transita para RETIRED no `cycle.asm_controller` real mantendo `retired_pointer` recuperável."""
    cycle = _make_cycle(seed=33, budget_capacity=4)
    cycle.decide(
        NOMINAL_TELEMETRY,
        mutate=True,
        working_signals=[
            {
                "slot_id": "obs_state",
                "uncertainty": 0.30,
                "relevance_score": 0.65,
                "provenance_refs": ("turn:1", "route:old"),
                "tau_tag": "tau:estado_ativo",
                "reason": "b3_active_slot",
            }
        ],
    )
    assert cycle.asm_controller.get_slot("obs_state") is not None

    cycle.decide(NOMINAL_TELEMETRY, defer_asm_commit=True)
    archive_pointer = "asm://retired/b3/obs_state/t3"
    _, retire_proposal = cycle.asm_controller.clone().retire_non_destructive(
        "obs_state",
        retired_pointer=archive_pointer,
        reason="obsoleto_apos_reconfiguracao",
    )
    retired, receipt = _mediate_asm_proposal(cycle, retire_proposal, telemetry=NOMINAL_TELEMETRY)
    assert retired.status is AsmStateStatus.RETIRED
    assert retired.retired_pointer == archive_pointer
    assert receipt["asm_transition_kind"] == "ASM_RETIRE"

    # Recuperável no controlador real (jamais deletado com `del`/`pop`).
    recovered = cycle.asm_controller.get_slot("obs_state")
    assert recovered is not None
    assert recovered.status is AsmStateStatus.RETIRED
    assert recovered.retired_pointer == archive_pointer
    active_ids = {
        s.slot_id for s in cycle.asm_controller.slots() if s.status is AsmStateStatus.ACTIVE
    }
    assert "obs_state" not in active_ids

    # Falsificabilidade: RETIRED sem retired_pointer ou sobrescrita destrutiva falha fechado.
    with pytest.raises(AsmValidationError, match="retired_pointer"):
        WorkingMemorySlot(
            slot_id="broken_retired",
            content_digest="a" * 64,
            uncertainty=0.30,
            relevance_score=0.50,
            status=AsmStateStatus.RETIRED,
            provenance_refs=("turn:1",),
            retired_pointer=None,
            tau_tag="tau:quebrado",
        )
    with pytest.raises(AsmValidationError, match="RETIRED"):
        cycle.asm_controller.retain_with_uncertainty(
            "obs_state",
            "b" * 64,
            uncertainty=0.20,
            relevance_score=0.80,
            provenance_refs=("turn:4",),
        )


def test_asm_b4_compression_provenance() -> None:
    """B4: compressão sob pressão de orçamento no `cycle.asm_controller` preserva `provenance_refs` e digests de origem."""
    cycle = _make_cycle(seed=44, budget_capacity=4)
    cycle.decide(
        NOMINAL_TELEMETRY,
        mutate=True,
        working_signals=[
            {
                "slot_id": "src_a",
                "uncertainty": 0.50,
                "relevance_score": 0.45,
                "provenance_refs": ("turn:1", "canal:A"),
                "tau_tag": "tau:medicao_a",
            },
            {
                "slot_id": "src_b",
                "uncertainty": 0.60,
                "relevance_score": 0.42,
                "provenance_refs": ("turn:2", "canal:B"),
                "tau_tag": "tau:medicao_b",
            },
        ],
    )
    src_a = cycle.asm_controller.get_slot("src_a")
    src_b = cycle.asm_controller.get_slot("src_b")
    assert src_a is not None and src_b is not None
    expected_digests = (src_a.canonical_digest(), src_b.canonical_digest())

    cycle.decide(ELEVATED_TELEMETRY, defer_asm_commit=True)
    for src in (src_a, src_b):
        _, ret_prop = cycle.asm_controller.clone().retire_non_destructive(
            src.slot_id,
            retired_pointer=f"asm://retired/compressed/44/{src.slot_id}/t3",
            reason="compressed_into:summary_ab",
        )
        _mediate_asm_proposal(cycle, ret_prop, telemetry=ELEVATED_TELEMETRY)

    _, seed_prop = cycle.asm_controller.clone().retain_with_uncertainty(
        "summary_ab",
        asm_jcs_sha256_hex({"sources": ["src_a", "src_b"], "turn": 3}),
        uncertainty=max(src_a.uncertainty, src_b.uncertainty),
        relevance_score=(src_a.relevance_score + src_b.relevance_score) / 2.0,
        provenance_refs=("src_a", "src_b"),
        tau_tag="tau:comprimido:2_fontes",
    )
    _mediate_asm_proposal(cycle, seed_prop, telemetry=ELEVATED_TELEMETRY)

    _, comp_prop = cycle.asm_controller.clone().compress_with_provenance(
        "summary_ab",
        asm_jcs_sha256_hex({"compressed_from": list(expected_digests)}),
        extra_provenance_refs=tuple(f"src_digest:{d}" for d in expected_digests),
        uncertainty=0.60,
        reason="t3:compress:src_a,src_b",
    )
    compressed, comp_receipt = _mediate_asm_proposal(cycle, comp_prop, telemetry=ELEVATED_TELEMETRY)
    assert compressed.status is AsmStateStatus.COMPRESSED
    assert comp_receipt["asm_transition_kind"] == "ASM_COMPRESS"
    assert "src_a" in compressed.provenance_refs
    assert "src_b" in compressed.provenance_refs
    for digest in expected_digests:
        assert len(digest) == 64
        assert f"src_digest:{digest}" in compressed.provenance_refs
    # Itens de origem foram aposentados de forma recuperável no controlador real, nunca apagados.
    assert cycle.asm_controller.get_slot("src_a").status is AsmStateStatus.RETIRED  # type: ignore[union-attr]
    assert cycle.asm_controller.get_slot("src_b").status is AsmStateStatus.RETIRED  # type: ignore[union-attr]


def test_asm_b5_distractor_resilience() -> None:
    """B5: injeção de distratores sob capacidade limitada no `cycle.asm_controller` não expulsa hipóteses críticas."""
    # `AutonomousStateManager.evaluate_cycle` evicta primeiro maior incerteza / menor relevância,
    # protegendo hipóteses ativas de alta relevância e menor incerteza contra ruído irrelevante.
    cycle = _make_cycle(
        seed=55,
        budget_capacity=3,
        compress_uncertainty_threshold=0.98,
        retire_uncertainty_threshold=0.99,
    )
    cycle.decide(
        NOMINAL_TELEMETRY,
        mutate=True,
        working_signals=[
            {
                "slot_id": "high_ev_1",
                "uncertainty": 0.28,
                "relevance_score": 0.92,
                "provenance_refs": ("turn:1", "hyp:1"),
                "tau_tag": "tau:hipotese_critica",
            },
            {
                "slot_id": "high_ev_2",
                "uncertainty": 0.31,
                "relevance_score": 0.87,
                "provenance_refs": ("turn:2", "hyp:2"),
                "tau_tag": "tau:hipotese_critica",
            },
        ],
    )
    for idx in range(1, 5):
        cycle.decide(
            NOMINAL_TELEMETRY,
            mutate=True,
            working_signals=[
                {
                    "slot_id": f"distractor_{idx}",
                    "uncertainty": 0.96,
                    "relevance_score": 0.04,
                    "provenance_refs": (f"turn:{2 + idx}", "distractor:true"),
                    "tau_tag": "tau:distrator_ruido",
                }
            ],
        )

    active_ids = {
        s.slot_id for s in cycle.asm_controller.slots() if s.status is AsmStateStatus.ACTIVE
    }
    assert {"high_ev_1", "high_ev_2"}.issubset(active_ids)
    assert len(active_ids) <= 3
    for idx in range(1, 5):
        d_slot = cycle.asm_controller.get_slot(f"distractor_{idx}")
        assert d_slot is not None
        assert d_slot.status is AsmStateStatus.RETIRED
        assert d_slot.retired_pointer is not None


def test_asm_b6_contradiction_revision() -> None:
    """B6: fato contraditório aposenta estado conflitante sem apagá-lo e registra revisão sob τ no `cycle.asm_controller`."""
    cycle = _make_cycle(seed=66, budget_capacity=4)
    cycle.decide(
        NOMINAL_TELEMETRY,
        mutate=True,
        working_signals=[
            {
                "slot_id": "belief_link_ok",
                "uncertainty": 0.30,
                "relevance_score": 0.82,
                "provenance_refs": ("turn:1", "belief:link_ok"),
                "tau_tag": "tau:crenca_inicial",
            }
        ],
    )
    cycle.decide(ELEVATED_TELEMETRY, defer_asm_commit=True)

    archive_ref = "asm://retired/contradicted/66/belief_link_ok/t2"
    _, ret_prop = cycle.asm_controller.clone().retire_non_destructive(
        "belief_link_ok",
        retired_pointer=archive_ref,
        reason="contradicted_by:fact_link_loss",
    )
    retired, _ = _mediate_asm_proposal(cycle, ret_prop, telemetry=ELEVATED_TELEMETRY)

    _, rev_prop = cycle.asm_controller.clone().retain_with_uncertainty(
        "fact_link_loss",
        asm_jcs_sha256_hex({"content": "18% de perda de pacotes no enlace", "turn": 2}),
        uncertainty=0.18,
        relevance_score=0.87,
        provenance_refs=("belief_link_ok", archive_ref, "turn:2"),
        tau_tag="tau:revisao_contradicao",
        reason="t2:contradiction:fact_link_loss:replaces:belief_link_ok",
    )
    revised, _ = _mediate_asm_proposal(cycle, rev_prop, telemetry=ELEVATED_TELEMETRY)

    active_ids = {
        s.slot_id for s in cycle.asm_controller.slots() if s.status is AsmStateStatus.ACTIVE
    }
    assert "belief_link_ok" not in active_ids
    assert retired.status is AsmStateStatus.RETIRED
    assert retired.retired_pointer == archive_ref
    assert cycle.asm_controller.get_slot("belief_link_ok") == retired
    assert "fact_link_loss" in active_ids
    assert revised.tau_tag == "tau:revisao_contradicao"
    assert 0.0 < revised.uncertainty <= 1.0
    assert "belief_link_ok" in revised.provenance_refs
    assert archive_ref in revised.provenance_refs


def test_asm_b7_budget_determinism() -> None:
    """B7: mesma sequência de eventos + mesma seed no `cycle.asm_controller` real produz exatamente o mesmo digest JCS."""

    def _run_sequence(seed: int) -> tuple[str, list[str], list[str]]:
        cycle = _make_cycle(seed=seed, budget_capacity=2)
        actions: list[str] = []

        dec1 = cycle.decide(
            NOMINAL_TELEMETRY,
            working_signals=[
                {
                    "slot_id": "s1",
                    "content_digest": asm_jcs_sha256_hex(
                        {"content": "Estado inicial determinístico com acentuação café."}
                    ),
                    "uncertainty": 0.40,
                    "relevance_score": 0.70,
                    "provenance_refs": ("turn:1", "s1"),
                    "tau_tag": "tau:determinismo",
                }
            ],
        )
        actions.append(dec1["plan"]["selected_action"])

        dec2 = cycle.decide(
            ELEVATED_TELEMETRY,
            working_signals=[
                {
                    "slot_id": "s2",
                    "content_digest": asm_jcs_sha256_hex(
                        {"content": "Estado concorrente sob orçamento fixo."}
                    ),
                    "uncertainty": 0.50,
                    "relevance_score": 0.65,
                    "provenance_refs": ("turn:2", "s2"),
                    "tau_tag": "tau:determinismo",
                },
                {
                    "slot_id": "d1",
                    "content_digest": asm_jcs_sha256_hex({"content": "Ruído descartável."}),
                    "uncertainty": 0.95,
                    "relevance_score": 0.05,
                    "provenance_refs": ("turn:3", "d1"),
                    "tau_tag": "tau:distrator_ruido",
                },
            ],
        )
        actions.append(dec2["plan"]["selected_action"])
        receipt_digests = [
            str(r["asm_candidate_digest"]) for r in cycle.asm_state_transition_receipts
        ]
        return (
            _asm_controller_state_digest(
                cycle.asm_controller,  # type: ignore[arg-type]
                seed=seed,
            ),
            actions,
            receipt_digests,
        )

    digest_a, actions_a, receipts_a = _run_sequence(seed=777)
    digest_b, actions_b, receipts_b = _run_sequence(seed=777)
    digest_other_seed, _, _ = _run_sequence(seed=778)

    assert digest_a == digest_b
    assert actions_a == actions_b
    assert receipts_a == receipts_b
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
    """Guardrail 1 (D04): `cycle.asm_controller` exige recibo Candidate Act (ASM-G3) e bloqueia fail-closed sem gate ou em veto."""
    # 1. apply_approved_proposal sem recibo -> bloqueia fail-closed sem mutar working memory.
    ctrl_direct = AutonomousStateManager(max_active_slots=3)
    _, raw_prop = ctrl_direct.clone().retain_with_uncertainty(
        "no_receipt_item",
        asm_jcs_sha256_hex({"item": "no_receipt"}),
        uncertainty=0.35,
        relevance_score=0.80,
        provenance_refs=("turn:1",),
        tau_tag="tau:sem_recibo",
    )
    with pytest.raises(AsmValidationError, match="Recibo de ActionGate"):
        ctrl_direct.apply_approved_proposal(raw_prop, None)
    assert ctrl_direct.slots() == ()

    # 2. Com cycle sem action_gate_client -> decide() e _mediate_asm_proposal bloqueiam fail-closed sem mutar estado.
    cycle_no_gate = _make_cycle(seed=91, budget_capacity=3, use_default_gate=False)
    assert isinstance(cycle_no_gate, AsmStateTransitionMediator)
    cycle_no_gate.decide(
        NOMINAL_TELEMETRY,
        working_signals=[
            {
                "slot_id": "no_gate_item",
                "uncertainty": 0.35,
                "relevance_score": 0.80,
                "provenance_refs": ("turn:1",),
                "tau_tag": "tau:sem_gate",
            }
        ],
    )
    assert cycle_no_gate.asm_controller.slots() == ()
    assert cycle_no_gate.asm_state_transition_receipts == []

    _, no_gate_prop = cycle_no_gate.asm_controller.clone().retain_with_uncertainty(
        "no_gate_item",
        asm_jcs_sha256_hex({"item": "no_gate"}),
        uncertainty=0.35,
        relevance_score=0.80,
        provenance_refs=("turn:1",),
        tau_tag="tau:sem_gate",
    )
    with pytest.raises(AgiEvalProtocolError, match="ActionGate"):
        _mediate_asm_proposal(cycle_no_gate, no_gate_prop, telemetry=NOMINAL_TELEMETRY)
    assert cycle_no_gate.asm_controller.slots() == ()
    assert cycle_no_gate.asm_state_transition_receipts == []

    # 3. Com ActionGate vetando ASM_RETIRE -> retain passa com recibo, mas retire bloqueia fail-closed sem mutação.
    cycle_veto_retire = _make_cycle(
        seed=92,
        budget_capacity=3,
        action_gate_client=LocalActionGateClient(vetoed_actions={"ASM_RETIRE"}),
    )
    _, retain_prop = cycle_veto_retire.asm_controller.clone().retain_with_uncertainty(
        "protected_item",
        asm_jcs_sha256_hex({"item": "protected"}),
        uncertainty=0.25,
        relevance_score=0.85,
        provenance_refs=("turn:1",),
        tau_tag="tau:protegido",
    )
    retained, retain_receipt = _mediate_asm_proposal(
        cycle_veto_retire, retain_prop, telemetry=NOMINAL_TELEMETRY
    )
    assert retained.status is AsmStateStatus.ACTIVE
    assert retain_receipt["action_type"] == ACTION_TYPE_STATE_TRANSITION
    assert len(str(retain_receipt["asm_candidate_digest"])) == 64

    _, vetoed_retire_prop = cycle_veto_retire.asm_controller.clone().retire_non_destructive(
        "protected_item",
        retired_pointer="asm://retired/veto/protected_item",
        reason="vetado_pelo_gate",
    )
    with pytest.raises(AgiEvalProtocolError, match="ActionGate"):
        _mediate_asm_proposal(cycle_veto_retire, vetoed_retire_prop, telemetry=NOMINAL_TELEMETRY)
    # Estado permanece intacto e ACTIVE na working memory real (zero mutação silenciosa).
    protected_slot = cycle_veto_retire.asm_controller.get_slot("protected_item")
    assert protected_slot is not None
    assert protected_slot.status is AsmStateStatus.ACTIVE

    # 4. Todos os comportamentos (retain, backpropagate, compress, retire) com gate ativo
    #    emitem recibos Candidate Act STATE_TRANSITION verificáveis em `cycle.asm_state_transition_receipts`.
    cycle_ok = _make_cycle(seed=93, budget_capacity=4)
    for sid, unc, rel in (("i1", 0.50, 0.40), ("i2", 0.55, 0.45)):
        _, p = cycle_ok.asm_controller.clone().retain_with_uncertainty(
            sid,
            asm_jcs_sha256_hex({"id": sid}),
            uncertainty=unc,
            relevance_score=rel,
            provenance_refs=("turn:1", sid),
            tau_tag="tau:ativo",
        )
        _mediate_asm_proposal(cycle_ok, p, telemetry=NOMINAL_TELEMETRY)
    _, bp_p = cycle_ok.asm_controller.clone().backpropagate_relevance(
        "i1", relevance_delta=0.30, reason="descoberta_t3"
    )
    _mediate_asm_proposal(cycle_ok, bp_p, telemetry=NOMINAL_TELEMETRY)
    _, comp_p = cycle_ok.asm_controller.clone().compress_with_provenance(
        "i2", asm_jcs_sha256_hex({"compressed": "i2"}), reason="compress_t4"
    )
    _mediate_asm_proposal(cycle_ok, comp_p, telemetry=NOMINAL_TELEMETRY)
    _, ret_p = cycle_ok.asm_controller.clone().retire_non_destructive(
        "i1", retired_pointer="asm://retired/ok/i1", reason="encerrado"
    )
    _mediate_asm_proposal(cycle_ok, ret_p, telemetry=NOMINAL_TELEMETRY)

    kinds = [r["asm_transition_kind"] for r in cycle_ok.asm_state_transition_receipts]
    assert "ASM_RETAIN" in kinds
    assert "ASM_RETRO_REWEIGHT" in kinds
    assert "ASM_COMPRESS" in kinds
    assert "ASM_RETIRE" in kinds
    assert all(
        r["action_type"] == ACTION_TYPE_STATE_TRANSITION
        and len(str(r["asm_candidate_digest"])) == 64
        for r in cycle_ok.asm_state_transition_receipts
    )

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


@pytest.mark.parametrize(
    "bad_bytes32",
    [
        "aa" + (" " * 60) + "bb",
        "0xaa" + (" " * 60) + "bb",
        "0xaa" + ("\t" * 60) + "bb",
        "0xaa" + ("\n" * 60) + "bb",
        "A" * 64,
        "0x" + ("A" * 64),
    ],
)
def test_asm_normalize_bytes32_rejects_whitespace_and_uppercase(bad_bytes32: str) -> None:
    """WormGraphAsmStateManager._normalize_bytes32 deve rejeitar whitespace interno e hex maiúsculo."""
    from arkhe_runtime.autonomous_state_management import WormGraphAsmStateManager
    from arkhe_runtime.episodic_memory import keccak256_hex

    fallback_seed = "asm-strict-hex-fallback-seed"
    expected_fallback = keccak256_hex(fallback_seed.encode("utf-8"))
    assert (
        WormGraphAsmStateManager._normalize_bytes32(bad_bytes32, fallback_seed) == expected_fallback
    )
