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
    AsmWorkingMemoryEngine,
    AsmWorkingMemoryItem,
    asm_jcs_canonical_bytes,
    asm_jcs_sha256_hex,
    evaluate_asm_suite,
    load_asm_benchmark_suite,
)
from arkhe_runtime.embodiment import SimulatedBody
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


def test_asm_b1_uncertainty_retention() -> None:
    """B1: item com uncertainty ∈ (0, 1] mantém faixa de incerteza e marcação τ sem colapsar."""
    cycle = _make_cycle(seed=11)
    decision = cycle.decide(NOMINAL_TELEMETRY)
    action = decision["plan"]["selected_action"]
    assert action

    engine = AsmWorkingMemoryEngine(budget_capacity=4, seed=11)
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

    engine = AsmWorkingMemoryEngine(budget_capacity=4, seed=22)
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

    engine = AsmWorkingMemoryEngine(budget_capacity=4, seed=33)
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

    engine = AsmWorkingMemoryEngine(budget_capacity=3, seed=44)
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

    engine = AsmWorkingMemoryEngine(budget_capacity=2, seed=55)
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

    engine = AsmWorkingMemoryEngine(budget_capacity=3, seed=66)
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
        engine = AsmWorkingMemoryEngine(budget_capacity=2, seed=seed)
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
        assert record.evidence_bundle.schema_version == ASM_G2_SCHEMA_VERSION
        assert record.evidence_bundle.all_passed is True
        assert len(record.evidence_bundle.cycle_actions) >= 3

        # Compatibilidade direta com AegisPolicyRegistry.registerClaim(...)
        args = record.to_register_claim_args()
        assert args["kind"] == 5
        assert args["kindName"] == "EVIDENCE_BUNDLE"
        assert args["policyVersion"] == 1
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
