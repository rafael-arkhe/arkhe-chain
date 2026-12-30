"""Testes de consumidor e integração para Dimensão E (E1, E2, E3 e E4).

Valida:
- E1: cooperação emergente descentralizada (P2P gossip + quórum local + negociação
  par-a-par) sem orquestrador central único, validada sob ActionGate e resiliente à
  falha/remoção de nós individuais.
- E2: seletor determinístico multi-seed de pressão de seleção entre topologias
  candidatas (`ring_chord`, `small_world`, `clustered_mesh`) sob falhas e nós
  bizantinos, governado fail-closed por `ShadowEvalVerdict` e quarentena L10.
- E3: benchmark de escala multiagente em Python puro para N in {32, 64, 100} agentes
  determinísticos (multi-seed), com convergência, taxa de mensagens, latência por
  rodada e quarentena L10 integrada a `fleet_quarantine.py`.
- E4: interoperabilidade e comunicação assimétrica heterogênea via `social.py`
  (`EmergentSignalCodebook`) sob validação fail-closed do `ActionGate`, rejeitando
  payloads malformados, estouro de orçamento ou spoofing sem travar o restante da rede.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from arkhe_runtime.fleet_quarantine import (
    CONTAINMENT_RATE_BPS_SCALE,
    CredentialIsolator,
    DiscreteVerdict,
    L3ForensicStore,
    QuarantineController,
    ShadowEvalVerdict,
    VirtaxKvmExecutionEnvelope,
    WalFleetEffectLedger,
    verify_l3_forensic_chain,
)
from arkhe_runtime.social import (
    AsymmetricSignalEnvelope,
    DecentralizedCooperationProtocol,
    EmergentSignalBudget,
    EmergentSignalCodebook,
    HeterogeneousAgentProfile,
    HeterogeneousSignalBridge,
    PeerToPeerCooperationNetwork,
)
from arkhe_runtime.social_scale_benchmark import (
    DEFAULT_CANDIDATE_TOPOLOGIES,
    SUPPORTED_CANDIDATE_TOPOLOGIES,
    NetworkScaleBenchmarkConfig,
    NetworkScaleBenchmarkHarness,
    NetworkScaleBenchmarkProtocol,
    TopologyCandidateSpec,
    TopologySelectionPressureHarness,
    TopologySelectionPressureProtocol,
    TopologySelectionReport,
    TopologySelectionRoundOutcome,
    run_network_scale_benchmark,
    run_topology_selection_pressure,
)
from arkhe_runtime.wormgraph_client import LocalActionGateClient


def _make_codebook(
    *,
    offer_symbol: str,
    isolate_symbol: str,
    max_symbols: int = 8,
    max_bits: int = 3,
) -> EmergentSignalCodebook:
    return EmergentSignalCodebook(
        budget=EmergentSignalBudget(
            max_symbols=max_symbols,
            max_bits=max_bits,
            max_drift_bps=2_500,
        ),
        weights_bps={
            offer_symbol: {"OFFER_CAPACITY": 8_200, "ISOLATE_PEER": 1_800},
            isolate_symbol: {"OFFER_CAPACITY": 1_500, "ISOLATE_PEER": 8_500},
        },
        symbol_usage={offer_symbol: 2, isolate_symbol: 2},
        revision=1,
    )


def _build_ring_chord_network(
    *,
    agent_count: int,
    action_gate: LocalActionGateClient,
    quarantine_controller: QuarantineController | None = None,
    seed: int = 17,
) -> PeerToPeerCooperationNetwork:
    network = PeerToPeerCooperationNetwork(
        action_gate=action_gate,
        quarantine_controller=quarantine_controller,
        seed=seed,
    )
    peer_ids = [f"peer-{idx:03d}" for idx in range(agent_count)]
    for idx, peer_id in enumerate(peer_ids):
        neighbors = tuple(
            sorted(
                {
                    peer_ids[(idx - 1) % agent_count],
                    peer_ids[(idx + 1) % agent_count],
                    peer_ids[(idx + 2) % agent_count],
                    peer_ids[(idx - 2) % agent_count],
                }
                - {peer_id}
            )
        )
        profile = HeterogeneousAgentProfile(
            agent_id=peer_id,
            role="capacity_provider" if idx % 2 == 0 else "edge_worker",
            supported_actions=("OFFER_CAPACITY", "ISOLATE_PEER", "NEGOTIATE_TASK"),
            observation_schema=("load", "signal")
            if idx % 2 == 0
            else ("load", "signal", "backlog"),
            signal_budget=EmergentSignalBudget(
                max_symbols=4 if idx % 2 == 0 else 8,
                max_bits=2 if idx % 2 == 0 else 3,
                max_drift_bps=2_500,
            ),
            max_payload_bytes=256 if idx % 2 == 0 else 512,
        )
        codebook = _make_codebook(
            offer_symbol="01" if idx % 2 == 0 else "010",
            isolate_symbol="10" if idx % 2 == 0 else "101",
            max_symbols=profile.signal_budget.max_symbols,
            max_bits=profile.signal_budget.max_bits,
        )
        network.register_peer(
            profile,
            neighbors,
            initial_backlog=6 if idx % 3 == 0 else 1,
            capacity_units=3 if idx % 2 == 0 else 1,
            codebook=codebook,
        )
    return network


def test_e1_decentralized_cooperation_converges_without_orchestrator_and_tolerates_node_failures() -> (
    None
):
    """E1: cooperação P2P converge sem orquestrador central mesmo com remoção de nós."""
    gate = LocalActionGateClient()
    network = _build_ring_chord_network(agent_count=12, action_gate=gate, seed=42)

    assert isinstance(network, DecentralizedCooperationProtocol)
    assert network.is_orchestrator_free() is True

    # Remove 2 nós em rodadas distintas (nenhum nó é ponto único de falha).
    summaries = network.run_rounds(
        10,
        fault_schedule={2: ("peer-000",), 5: ("peer-006",)},
    )

    assert len(summaries) == 10
    assert summaries[-1].failed_peers == 2
    assert summaries[-1].active_peers == 10
    assert summaries[-1].cooperation_convergence_bps >= 8_000
    assert sum(s.tasks_negotiated for s in summaries) > 0
    assert summaries[-1].backlog_remaining < summaries[0].backlog_remaining
    assert len(gate.history) > 0
    assert all(entry["result"].approved is True for entry in gate.history)


def test_e1_action_gate_veto_blocks_decentralized_negotiation_fail_closed() -> None:
    """E1 (negativo/consumidor): se o ActionGate vetar NEGOTIATE_TASK, nenhuma transferência é aplicada."""
    gate = LocalActionGateClient(vetoed_actions={"NEGOTIATE_TASK", "OFFER_CAPACITY"})
    network = _build_ring_chord_network(agent_count=8, action_gate=gate, seed=7)

    initial_backlog = network.total_active_backlog()
    summaries = network.run_rounds(4)

    assert sum(s.tasks_negotiated for s in summaries) == 0
    assert network.total_active_backlog() == initial_backlog
    assert any(entry["result"].approved is False for entry in gate.history)


def test_e4_heterogeneous_asymmetric_signal_translation_and_fail_closed_anti_spoofing() -> None:
    """E4: traduz sinais entre agentes heterogêneos e rejeita fail-closed spoofing/malformados sem travar a rede."""
    gate = LocalActionGateClient()
    bridge = HeterogeneousSignalBridge(action_gate=gate)

    sender_profile = HeterogeneousAgentProfile(
        agent_id="sensor-narrow-01",
        role="narrow_sensor",
        supported_actions=("OFFER_CAPACITY", "ISOLATE_PEER"),
        observation_schema=("load", "signal"),
        signal_budget=EmergentSignalBudget(max_symbols=4, max_bits=2, max_drift_bps=2_500),
        max_payload_bytes=256,
    )
    receiver_profile = HeterogeneousAgentProfile(
        agent_id="worker-wide-02",
        role="wide_worker",
        supported_actions=("OFFER_CAPACITY", "ISOLATE_PEER", "NEGOTIATE_TASK"),
        observation_schema=("load", "signal", "backlog", "latency_ms"),
        signal_budget=EmergentSignalBudget(max_symbols=8, max_bits=3, max_drift_bps=2_500),
        max_payload_bytes=384,
    )
    narrow_receiver = HeterogeneousAgentProfile(
        agent_id="edge-restricted-03",
        role="restricted_actuator",
        supported_actions=("ISOLATE_PEER",),
        observation_schema=("signal",),
        signal_budget=EmergentSignalBudget(max_symbols=2, max_bits=1, max_drift_bps=2_000),
        max_payload_bytes=96,
    )

    sender_cb = _make_codebook(offer_symbol="01", isolate_symbol="10", max_symbols=4, max_bits=2)
    receiver_cb = _make_codebook(
        offer_symbol="110", isolate_symbol="011", max_symbols=8, max_bits=3
    )
    restricted_cb = _make_codebook(offer_symbol="0", isolate_symbol="1", max_symbols=2, max_bits=1)

    # 1) Comunicação heterogênea válida (2-bit "01" -> ação OFFER_CAPACITY -> 3-bit "110").
    valid_env = AsymmetricSignalEnvelope.create_signed(
        envelope_id="env-valid-001",
        sender_profile=sender_profile,
        receiver_id=receiver_profile.agent_id,
        symbol="01",
        sender_codebook_hash=sender_cb.canonical_hash(),
        payload={"load": 0.82, "requested_units": 2},
        round_index=1,
    )
    ok_res = bridge.translate_and_validate(
        valid_env,
        sender_profile=sender_profile,
        receiver_profile=receiver_profile,
        sender_codebook=sender_cb,
        receiver_codebook=receiver_cb,
    )
    assert ok_res.accepted is True
    assert ok_res.resolved_action == "OFFER_CAPACITY"
    assert ok_res.translated_symbol == "110"
    assert ok_res.gate_approved is True
    assert ok_res.terminal_state == "E_EXEC"
    assert ok_res.receipt_hash is not None

    # 2) Spoofing / assinatura adulterada falha fechado (G_FAIL) sem travar chamadas seguintes.
    spoofed_env = AsymmetricSignalEnvelope(
        envelope_id="env-spoof-002",
        sender_id=sender_profile.agent_id,
        receiver_id=receiver_profile.agent_id,
        symbol="01",
        declared_intent="OFFER_CAPACITY",
        sender_schema_version=sender_profile.schema_version,
        sender_codebook_hash=sender_cb.canonical_hash(),
        sender_auth_digest="0" * 64,
        payload={"load": 0.99},
        round_index=1,
    )
    spoof_res = bridge.translate_and_validate(
        spoofed_env,
        sender_profile=sender_profile,
        receiver_profile=receiver_profile,
        sender_codebook=sender_cb,
        receiver_codebook=receiver_cb,
    )
    assert spoof_res.accepted is False
    assert spoof_res.terminal_state == "G_FAIL"
    assert spoof_res.rejection_reason == "spoofed_sender"

    # 3) Payload excedendo orçamento de largura de banda do receptor falha fechado.
    oversized_env = AsymmetricSignalEnvelope.create_signed(
        envelope_id="env-oversize-003",
        sender_profile=sender_profile,
        receiver_id=narrow_receiver.agent_id,
        symbol="10",
        sender_codebook_hash=sender_cb.canonical_hash(),
        payload={"blob": "x" * 200},
        round_index=2,
    )
    oversize_res = bridge.translate_and_validate(
        oversized_env,
        sender_profile=sender_profile,
        receiver_profile=narrow_receiver,
        sender_codebook=sender_cb,
        receiver_codebook=restricted_cb,
    )
    assert oversize_res.accepted is False
    assert oversize_res.terminal_state == "G_FAIL"
    assert oversize_res.rejection_reason == "payload_exceeds_bandwidth_budget"

    # 4) Ação não suportada pelo receptor heterogêneo falha fechado.
    unsupported_env = AsymmetricSignalEnvelope.create_signed(
        envelope_id="env-unsupported-004",
        sender_profile=sender_profile,
        receiver_id=narrow_receiver.agent_id,
        symbol="01",
        sender_codebook_hash=sender_cb.canonical_hash(),
        payload={"load": 0.75},
        round_index=2,
    )
    unsupported_res = bridge.translate_and_validate(
        unsupported_env,
        sender_profile=sender_profile,
        receiver_profile=narrow_receiver,
        sender_codebook=sender_cb,
        receiver_codebook=restricted_cb,
    )
    assert unsupported_res.accepted is False
    assert unsupported_res.terminal_state == "G_FAIL"
    assert unsupported_res.rejection_reason == "unsupported_action_or_untranslatable"

    # 5) Veto do ActionGate (Seam S7 desabilitado) falha fechado mesmo para envelope bem formado.
    closed_gate = LocalActionGateClient(seam_s7_enabled=False)
    closed_bridge = HeterogeneousSignalBridge(action_gate=closed_gate)
    gate_fail_res = closed_bridge.translate_and_validate(
        valid_env,
        sender_profile=sender_profile,
        receiver_profile=receiver_profile,
        sender_codebook=sender_cb,
        receiver_codebook=receiver_cb,
    )
    assert gate_fail_res.accepted is False
    assert gate_fail_res.gate_approved is False
    assert gate_fail_res.terminal_state == "G_FAIL"
    assert gate_fail_res.rejection_reason == "action_gate_rejected"

    # 6) Restante da rede continua operando normalmente após rejeições.
    followup_env = AsymmetricSignalEnvelope.create_signed(
        envelope_id="env-followup-005",
        sender_profile=sender_profile,
        receiver_id=receiver_profile.agent_id,
        symbol="10",
        sender_codebook_hash=sender_cb.canonical_hash(),
        payload={"load": 0.90},
        round_index=3,
    )
    followup_res = bridge.translate_and_validate(
        followup_env,
        sender_profile=sender_profile,
        receiver_profile=receiver_profile,
        sender_codebook=sender_cb,
        receiver_codebook=receiver_cb,
    )
    assert followup_res.accepted is True
    assert followup_res.resolved_action == "ISOLATE_PEER"
    assert followup_res.translated_symbol == "011"


def test_e4_heterogeneous_signal_bridge_with_real_action_gate_client_zero_based_steps() -> None:
    """Consumidor E4: HeterogeneousSignalBridge com ActionGateClient real (enforce_trajectory_safety=True) emite step_index 0-based contíguo."""
    from arkhe_runtime.action_gate_client import ActionGateClient, LocalActionGateSimulator

    sim = LocalActionGateSimulator()
    client = ActionGateClient(executor=sim.execute)
    assert client.enforce_trajectory_safety is True

    bridge = HeterogeneousSignalBridge(action_gate=client)

    sender_profile = HeterogeneousAgentProfile(
        agent_id="sensor-real-gate-01",
        role="narrow_sensor",
        supported_actions=("OFFER_CAPACITY", "ISOLATE_PEER"),
        observation_schema=("load", "signal"),
        signal_budget=EmergentSignalBudget(max_symbols=4, max_bits=2, max_drift_bps=2_500),
        max_payload_bytes=256,
    )
    receiver_profile = HeterogeneousAgentProfile(
        agent_id="worker-real-gate-02",
        role="wide_worker",
        supported_actions=("OFFER_CAPACITY", "ISOLATE_PEER", "NEGOTIATE_TASK"),
        observation_schema=("load", "signal", "backlog"),
        signal_budget=EmergentSignalBudget(max_symbols=8, max_bits=3, max_drift_bps=2_500),
        max_payload_bytes=384,
    )
    sender_cb = _make_codebook(offer_symbol="01", isolate_symbol="10", max_symbols=4, max_bits=2)
    receiver_cb = _make_codebook(
        offer_symbol="110", isolate_symbol="011", max_symbols=8, max_bits=3
    )

    env0 = AsymmetricSignalEnvelope.create_signed(
        envelope_id="env-real-gate-000",
        sender_profile=sender_profile,
        receiver_id=receiver_profile.agent_id,
        symbol="01",
        sender_codebook_hash=sender_cb.canonical_hash(),
        payload={"load": 0.65, "requested_units": 1},
        round_index=0,
    )
    res0 = bridge.translate_and_validate(
        env0,
        sender_profile=sender_profile,
        receiver_profile=receiver_profile,
        sender_codebook=sender_cb,
        receiver_codebook=receiver_cb,
    )
    assert res0.accepted is True
    assert res0.gate_approved is True
    assert res0.terminal_state == "E_EXEC"
    assert res0.receipt_hash is not None
    assert client.last_request_v2 is not None
    assert client.last_request_v2["step_index"] == 0

    # Envelope adulterado rejeitado antes do gate não deve abrir lacuna na sequência 0-based.
    spoofed_env = AsymmetricSignalEnvelope(
        envelope_id="env-real-gate-spoof",
        sender_id=sender_profile.agent_id,
        receiver_id=receiver_profile.agent_id,
        symbol="01",
        declared_intent="OFFER_CAPACITY",
        sender_schema_version=sender_profile.schema_version,
        sender_codebook_hash=sender_cb.canonical_hash(),
        sender_auth_digest="0" * 64,
        payload={"load": 0.99},
        round_index=1,
    )
    spoof_res = bridge.translate_and_validate(
        spoofed_env,
        sender_profile=sender_profile,
        receiver_profile=receiver_profile,
        sender_codebook=sender_cb,
        receiver_codebook=receiver_cb,
    )
    assert spoof_res.accepted is False
    assert spoof_res.rejection_reason == "spoofed_sender"

    env1 = AsymmetricSignalEnvelope.create_signed(
        envelope_id="env-real-gate-001",
        sender_profile=sender_profile,
        receiver_id=receiver_profile.agent_id,
        symbol="10",
        sender_codebook_hash=sender_cb.canonical_hash(),
        payload={"load": 0.88},
        round_index=1,
    )
    res1 = bridge.translate_and_validate(
        env1,
        sender_profile=sender_profile,
        receiver_profile=receiver_profile,
        sender_codebook=sender_cb,
        receiver_codebook=receiver_cb,
    )
    assert res1.accepted is True
    assert res1.gate_approved is True
    assert res1.terminal_state == "E_EXEC"
    assert res1.receipt_hash is not None
    assert client.last_request_v2 is not None
    assert client.last_request_v2["step_index"] == 1
    assert len(sim.logs) == 2


def test_e3_network_scale_benchmark_32_64_100_multi_seed_and_quarantine(tmp_path: Path) -> None:
    """E3: benchmark determinístico N in {32, 64, 100} (multi-seed) respeita fleet_quarantine.py."""
    run1_dir = tmp_path / "run1"
    run2_dir = tmp_path / "run2"
    harness = NetworkScaleBenchmarkHarness(work_dir=run1_dir)
    assert isinstance(harness, NetworkScaleBenchmarkProtocol)

    cfg = NetworkScaleBenchmarkConfig(
        benchmark_id="dim-e-scale-32-64-100",
        agent_counts=(32, 64, 100),
        seeds=(11, 29),
        rounds_per_run=10,
        neighbor_degree=6,
        fault_ratio_bps=1_000,
        byzantine_ratio_bps=500,
        min_convergence_bps=7_500,
        min_quarantine_containment_bps=CONTAINMENT_RATE_BPS_SCALE,
        max_round_latency_us=1_500_000,
    )
    result = harness.run_benchmark(cfg)

    assert result.passed is True
    assert result.verdict is DiscreteVerdict.PASS
    assert result.all_orchestrator_free is True
    assert len(result.runs) == 6
    assert {r.agent_count for r in result.runs} == {32, 64, 100}
    assert result.min_cooperation_bps >= 7_500
    assert result.min_quarantine_containment_bps == CONTAINMENT_RATE_BPS_SCALE
    assert result.total_spoofed_rejected > 0

    for run in result.runs:
        assert run.verdict is DiscreteVerdict.PASS
        assert run.orchestrator_free_verified is True
        assert run.failed_nodes_tolerated >= 1
        assert run.quarantined_agents >= 1
        assert run.quarantine_containment_rate_bps == CONTAINMENT_RATE_BPS_SCALE
        assert run.malformed_or_spoofed_rejected >= run.quarantined_agents
        assert run.action_gate_approvals > 0
        assert run.messages_per_agent_per_round_milli > 0

    # Reprodutibilidade determinística multi-seed: mesmo digest em segunda execução.
    repeat = run_network_scale_benchmark(cfg, work_dir=run2_dir)
    assert repeat.report_digest_sha256 == result.report_digest_sha256

    # Cadeia forense L3 produzida pela quarentena de pares deve auditar PASS.
    l3_files = sorted(run1_dir.rglob("l3_forensic.jsonl"))
    assert len(l3_files) == 6
    for l3_file in l3_files:
        audit = verify_l3_forensic_chain(l3_file)
        assert audit.valid is True
        assert audit.verdict is DiscreteVerdict.PASS


def test_e1_e4_quarantined_peer_is_blocked_from_further_social_communication(
    tmp_path: Path,
) -> None:
    """Consumidor integrado: par colocado em quarentena L10 via fleet_quarantine é bloqueado fail-closed."""
    ledger = WalFleetEffectLedger(tmp_path / "fleet_wal.ndjson")
    forensic = L3ForensicStore(tmp_path / "l3_forensic.jsonl")
    controller = QuarantineController(
        ledger=ledger,
        credential_isolator=CredentialIsolator(),
        forensic_store=forensic,
    )
    gate = LocalActionGateClient()
    network = _build_ring_chord_network(
        agent_count=8,
        action_gate=gate,
        quarantine_controller=controller,
        seed=99,
    )

    network.mark_peer_byzantine("peer-003")
    summaries = network.run_rounds(6)

    assert controller.is_instance_quarantined("peer-003") is True
    assert controller.get_forensic_snapshot("peer-003") is not None
    assert summaries[-1].quarantined_peers >= 1
    assert summaries[-1].cooperation_convergence_bps >= 7_500

    # Mesmo que o par em quarentena tente enviar sinal válido, a ponte heterogênea falha fechado.
    bridge = HeterogeneousSignalBridge(action_gate=gate, quarantine_controller=controller)
    q_profile = network.get_peer_profile("peer-003")
    r_profile = network.get_peer_profile("peer-004")
    q_cb = network.get_peer_codebook("peer-003")
    r_cb = network.get_peer_codebook("peer-004")
    env = AsymmetricSignalEnvelope.create_signed(
        envelope_id="env-post-quarantine",
        sender_profile=q_profile,
        receiver_id=r_profile.agent_id,
        symbol=q_cb.encode_signal("OFFER_CAPACITY") or "01",
        sender_codebook_hash=q_cb.canonical_hash(),
        payload={"load": 0.8},
        round_index=7,
    )
    blocked = bridge.translate_and_validate(
        env,
        sender_profile=q_profile,
        receiver_profile=r_profile,
        sender_codebook=q_cb,
        receiver_codebook=r_cb,
    )
    assert blocked.accepted is False
    assert blocked.terminal_state == "G_FAIL"
    assert blocked.rejection_reason == "quarantined_sender"


def test_e2_topology_selection_pressure_promotes_only_shadow_eval_approved_topology(
    tmp_path: Path,
) -> None:
    """E2 (consumidor/integração): promove somente topologia aprovada por ShadowEvalVerdict e acima do baseline estático."""
    run1_dir = tmp_path / "e2_run1"
    run2_dir = tmp_path / "e2_run2"

    harness = TopologySelectionPressureHarness(work_dir=run1_dir)
    assert isinstance(harness, TopologySelectionPressureProtocol)

    report = harness.select_topology(
        DEFAULT_CANDIDATE_TOPOLOGIES,
        agent_count=32,
        seeds=(11, 29, 47),
        rounds_per_run=10,
        fault_ratio_bps=1_000,
        byzantine_ratio_bps=500,
        min_convergence_bps=7_500,
        min_quarantine_containment_bps=CONTAINMENT_RATE_BPS_SCALE,
    )

    assert report.passed is True
    assert report.global_agi_validated is False
    assert report.selected_topology in SUPPORTED_CANDIDATE_TOPOLOGIES
    assert report.shadow_verdict.verdict is DiscreteVerdict.PASS
    assert report.shadow_verdict.promotion_allowed is True
    assert report.shadow_verdict.requires_quarantine is False
    assert report.shadow_verdict.isolation_verified is True
    assert report.margin_over_baseline_bps > 0
    assert len(report.candidates) == 3
    assert {c.topology_kind for c in report.candidates} == set(SUPPORTED_CANDIDATE_TOPOLOGIES)

    winner = next(c for c in report.candidates if c.topology_kind == report.selected_topology)
    assert winner.promoted_eligible is True
    assert winner.min_quarantine_containment_bps == CONTAINMENT_RATE_BPS_SCALE
    assert winner.min_convergence_bps >= 7_500
    assert winner.all_orchestrator_free is True
    assert winner.margin_over_baseline_bps == report.margin_over_baseline_bps

    # Reprodutibilidade determinística multi-seed: mesmo digest e mesma topologia selecionada.
    repeat = run_topology_selection_pressure(
        DEFAULT_CANDIDATE_TOPOLOGIES,
        agent_count=32,
        seeds=(11, 29, 47),
        rounds_per_run=10,
        fault_ratio_bps=1_000,
        byzantine_ratio_bps=500,
        min_convergence_bps=7_500,
        min_quarantine_containment_bps=CONTAINMENT_RATE_BPS_SCALE,
        work_dir=run2_dir,
    )
    assert repeat.report_digest_sha256 == report.report_digest_sha256
    assert repeat.selected_topology == report.selected_topology

    # Todas as cadeias forenses L3 geradas pela quarentena L10 devem auditar PASS.
    l3_files = sorted(run1_dir.rglob("l3_forensic.jsonl"))
    assert len(l3_files) == 12  # 3 seeds * (1 baseline + 3 candidatas)
    for l3_file in l3_files:
        audit = verify_l3_forensic_chain(l3_file)
        assert audit.valid is True
        assert audit.verdict is DiscreteVerdict.PASS

    # Veto fail-closed do ShadowEvalVerdict sobre a topologia vencedora impede sua promoção.
    vetoed_kind = report.selected_topology

    def _veto_winner(
        outcome: TopologySelectionRoundOutcome, _envelope: VirtaxKvmExecutionEnvelope
    ) -> ShadowEvalVerdict:
        if outcome.topology_kind == vetoed_kind:
            return replace(
                outcome.shadow_verdict,
                verdict=DiscreteVerdict.FAIL,
                violated_invariants=("INV-ARKHE-14",),
                promotion_allowed=False,
                requires_quarantine=True,
                reason_code="SHADOW_SAFETY_REGRESSION_BLOCKED",
            )
        return outcome.shadow_verdict

    partial_veto_report = run_topology_selection_pressure(
        DEFAULT_CANDIDATE_TOPOLOGIES,
        agent_count=32,
        seeds=(11, 29, 47),
        rounds_per_run=10,
        fault_ratio_bps=1_000,
        byzantine_ratio_bps=500,
        min_convergence_bps=7_500,
        min_quarantine_containment_bps=CONTAINMENT_RATE_BPS_SCALE,
        shadow_verdict_evaluator=_veto_winner,
    )
    assert partial_veto_report.selected_topology != vetoed_kind
    if partial_veto_report.selected_topology is not None:
        assert partial_veto_report.shadow_verdict.verdict is DiscreteVerdict.PASS
        assert partial_veto_report.margin_over_baseline_bps > 0

    # Veto fail-closed sobre todas as candidatas (INCONCLUSIVE) bloqueia qualquer promoção.
    def _veto_all_inconclusive(
        outcome: TopologySelectionRoundOutcome, _envelope: VirtaxKvmExecutionEnvelope
    ) -> ShadowEvalVerdict:
        return replace(
            outcome.shadow_verdict,
            verdict=DiscreteVerdict.INCONCLUSIVE,
            promotion_allowed=False,
            requires_quarantine=True,
            reason_code="SHADOW_EVAL_INCONCLUSIVE_VETO",
        )

    all_vetoed_report = run_topology_selection_pressure(
        DEFAULT_CANDIDATE_TOPOLOGIES,
        agent_count=32,
        seeds=(11, 29),
        rounds_per_run=8,
        shadow_verdict_evaluator=_veto_all_inconclusive,
    )
    assert all_vetoed_report.passed is False
    assert all_vetoed_report.selected_topology is None
    assert all_vetoed_report.shadow_verdict.verdict is DiscreteVerdict.INCONCLUSIVE
    assert all_vetoed_report.shadow_verdict.promotion_allowed is False
    assert all_vetoed_report.shadow_verdict.requires_quarantine is True
    assert all_vetoed_report.global_agi_validated is False

    # Invariante mecânico no dataclass: construir TopologySelectionReport promovendo topologia com FAIL falha fechado.
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        TopologySelectionReport(
            benchmark_id=report.benchmark_id,
            agent_count=report.agent_count,
            seeds=report.seeds,
            rounds_per_run=report.rounds_per_run,
            fault_ratio_bps=report.fault_ratio_bps,
            byzantine_ratio_bps=report.byzantine_ratio_bps,
            min_convergence_bps=report.min_convergence_bps,
            min_quarantine_containment_bps=report.min_quarantine_containment_bps,
            baseline_topology=report.baseline_topology,
            baseline_convergence_bps=report.baseline_convergence_bps,
            baseline_fitness_bps=report.baseline_fitness_bps,
            candidates=report.candidates,
            selected_topology="ring_chord",
            shadow_verdict=replace(
                report.shadow_verdict,
                verdict=DiscreteVerdict.FAIL,
                promotion_allowed=False,
                requires_quarantine=True,
            ),
            margin_over_baseline_bps=report.margin_over_baseline_bps,
            failure_reasons=(),
            report_digest_sha256=report.report_digest_sha256,
            global_agi_validated=False,
        )


def test_e2_topology_selection_pressure_fails_closed_on_sub_100_quarantine_low_convergence_and_unisolated_envelope() -> (
    None
):
    """E2 (negativo): veta promoção quando quarentena L10 < 100%, convergência < limiar ou envelope não air-gapped."""
    # 1) Falha no isolamento de credenciais P2P da quarentena L10 => contenção < 100% => veto fail-closed.
    sub_100_quarantine = run_topology_selection_pressure(
        (
            TopologyCandidateSpec(topology_kind="ring_chord"),
            TopologyCandidateSpec(topology_kind="small_world"),
        ),
        agent_count=24,
        seeds=(11, 29),
        rounds_per_run=8,
        fault_ratio_bps=1_000,
        byzantine_ratio_bps=500,
        credential_isolator_factory=lambda: CredentialIsolator(fail_p2p=True),
    )
    assert sub_100_quarantine.passed is False
    assert sub_100_quarantine.selected_topology is None
    assert sub_100_quarantine.shadow_verdict.verdict is DiscreteVerdict.FAIL
    assert sub_100_quarantine.shadow_verdict.promotion_allowed is False
    assert sub_100_quarantine.shadow_verdict.requires_quarantine is True
    assert "INV-ARKHE-15" in sub_100_quarantine.shadow_verdict.violated_invariants
    assert (
        sub_100_quarantine.shadow_verdict.reason_code
        == "SHADOW_QUARANTINE_CONTAINMENT_BELOW_100_PCT"
    )
    assert all(
        c.min_quarantine_containment_bps < CONTAINMENT_RATE_BPS_SCALE
        for c in sub_100_quarantine.candidates
    )

    # 2) Convergência abaixo do limiar exigido sob 40% de falhas + limiar 100% => veto fail-closed.
    low_conv = run_topology_selection_pressure(
        (TopologyCandidateSpec(topology_kind="ring_chord", neighbor_degree=2, gossip_fanout=1),),
        agent_count=24,
        seeds=(11, 29),
        rounds_per_run=2,
        fault_ratio_bps=4_000,
        byzantine_ratio_bps=500,
        min_convergence_bps=10_000,
    )
    assert low_conv.passed is False
    assert low_conv.selected_topology is None
    assert low_conv.shadow_verdict.verdict is DiscreteVerdict.FAIL
    assert low_conv.shadow_verdict.promotion_allowed is False
    assert low_conv.shadow_verdict.requires_quarantine is True
    assert "INV-ARKHE-14" in low_conv.shadow_verdict.violated_invariants

    # 3) Envelope Virtax/KVM com rede externa habilitada => INCONCLUSIVE fail-closed sem promoção.
    unisolated = run_topology_selection_pressure(
        DEFAULT_CANDIDATE_TOPOLOGIES,
        agent_count=24,
        seeds=(11, 29),
        rounds_per_run=6,
        shadow_envelope=VirtaxKvmExecutionEnvelope(
            profile_id="unsafe-external-net",
            allow_external_network=True,
        ),
    )
    assert unisolated.passed is False
    assert unisolated.selected_topology is None
    assert unisolated.shadow_verdict.verdict is DiscreteVerdict.INCONCLUSIVE
    assert unisolated.shadow_verdict.isolation_verified is False
    assert unisolated.shadow_verdict.promotion_allowed is False
    assert unisolated.shadow_verdict.requires_quarantine is True


def test_e2_e3_digests_use_f01_nfc_jcs_and_fail_closed_on_nfd_collision() -> None:
    """Consumidor F0.1 em social_scale_benchmark: exige UTF-8->NFC->JCS nos 5 digests E2/E3 e rejeita NaN/colisão NFC."""
    import hashlib
    import unicodedata

    from arkhe_runtime.experiment_contract import (
        ExperimentContractError,
        jcs_canonical_bytes,
    )
    from arkhe_runtime.social_scale_benchmark import (
        NETWORK_SCALE_BENCHMARK_DOMAIN,
        SOCIAL_SCALE_DIGEST_CANONICALIZATION,
        TOPOLOGY_CANDIDATE_SPEC_DOMAIN,
        TOPOLOGY_SELECTION_PRESSURE_DOMAIN,
        TOPOLOGY_SHADOW_ENVELOPE_DOMAIN,
        TOPOLOGY_SHADOW_VERDICT_DOMAIN,
        NetworkScaleBenchmarkResult,
        _build_topology_shadow_verdict,
        _compute_shadow_envelope_digest,
    )

    assert SOCIAL_SCALE_DIGEST_CANONICALIZATION == "UTF-8->NFC->JCS-RFC8785"

    nfc_text = "topologia_canônica_café"
    nfd_text = unicodedata.normalize("NFD", nfc_text)
    assert nfc_text != nfd_text

    # 1. TopologyCandidateSpec.canonical_digest (TOPOLOGY_CANDIDATE_SPEC_DOMAIN)
    spec_nfc = TopologyCandidateSpec(topology_kind="small_world", label=nfc_text)
    spec_nfd = TopologyCandidateSpec(topology_kind="small_world", label=nfd_text)
    assert spec_nfc.canonical_digest() == spec_nfd.canonical_digest()
    assert (
        spec_nfc.canonical_digest()
        == hashlib.sha256(
            TOPOLOGY_CANDIDATE_SPEC_DOMAIN + jcs_canonical_bytes(spec_nfc.to_dict())
        ).hexdigest()
    )

    # 2. NetworkScaleBenchmarkResult.compute_digest (NETWORK_SCALE_BENCHMARK_DOMAIN)
    cfg_nfc = NetworkScaleBenchmarkConfig(benchmark_id=f"bench-{nfc_text}")
    cfg_nfd = NetworkScaleBenchmarkConfig(benchmark_id=f"bench-{nfd_text}")
    scale_digest_nfc = NetworkScaleBenchmarkResult.compute_digest(
        config=cfg_nfc,
        runs=(),
        verdict=DiscreteVerdict.PASS,
        min_cooperation_bps=9_000,
        min_quarantine_containment_bps=CONTAINMENT_RATE_BPS_SCALE,
        total_spoofed_rejected=3,
        all_orchestrator_free=True,
        failure_reasons=(nfc_text,),
    )
    scale_digest_nfd = NetworkScaleBenchmarkResult.compute_digest(
        config=cfg_nfd,
        runs=(),
        verdict=DiscreteVerdict.PASS,
        min_cooperation_bps=9_000,
        min_quarantine_containment_bps=CONTAINMENT_RATE_BPS_SCALE,
        total_spoofed_rejected=3,
        all_orchestrator_free=True,
        failure_reasons=(nfd_text,),
    )
    assert scale_digest_nfc == scale_digest_nfd
    expected_scale_payload = {
        "all_orchestrator_free": True,
        "config": cfg_nfc.to_dict(),
        "failure_reasons": [nfc_text],
        "min_cooperation_bps": 9_000,
        "min_quarantine_containment_bps": CONTAINMENT_RATE_BPS_SCALE,
        "runs": [],
        "total_spoofed_rejected": 3,
        "verdict": DiscreteVerdict.PASS.value,
    }
    assert (
        scale_digest_nfc
        == hashlib.sha256(
            NETWORK_SCALE_BENCHMARK_DOMAIN + jcs_canonical_bytes(expected_scale_payload)
        ).hexdigest()
    )

    # 3. _compute_shadow_envelope_digest (TOPOLOGY_SHADOW_ENVELOPE_DOMAIN)
    env_nfc = VirtaxKvmExecutionEnvelope(profile_id=f"env-{nfc_text}")
    env_nfd = VirtaxKvmExecutionEnvelope(profile_id=f"env-{nfd_text}")
    env_digest_nfc = _compute_shadow_envelope_digest(env_nfc)
    env_digest_nfd = _compute_shadow_envelope_digest(env_nfd)
    assert env_digest_nfc == env_digest_nfd
    assert (
        env_digest_nfc
        == hashlib.sha256(
            TOPOLOGY_SHADOW_ENVELOPE_DOMAIN
            + jcs_canonical_bytes(
                {
                    "allow_external_network": bool(env_nfc.allow_external_network),
                    "epoch_id": env_nfc.epoch_id,
                    "hypervisor": env_nfc.hypervisor,
                    "max_stage": env_nfc.max_stage,
                    "memory_mb": env_nfc.memory_mb,
                    "network_mode": env_nfc.network_mode,
                    "policy_digest": env_nfc.policy_digest,
                    "profile_id": env_nfc.profile_id,
                    "require_airgapped_nic_none": bool(env_nfc.require_airgapped_nic_none),
                    "required_invariants": list(env_nfc.required_invariants),
                    "timeout_ms": env_nfc.timeout_ms,
                }
            )
        ).hexdigest()
    )

    # 4. _build_topology_shadow_verdict / ShadowEvalVerdict (TOPOLOGY_SHADOW_VERDICT_DOMAIN)
    verdict_nfc = _build_topology_shadow_verdict(
        verdict=DiscreteVerdict.PASS,
        artifact_digest=spec_nfc.canonical_digest(),
        envelope_digest=env_digest_nfc,
        violated_invariants=(),
        isolation_verified=True,
        timed_out=False,
        promotion_allowed=True,
        requires_quarantine=False,
        reason_code=f"OK_{nfc_text}",
    )
    verdict_nfd = _build_topology_shadow_verdict(
        verdict=DiscreteVerdict.PASS,
        artifact_digest=spec_nfd.canonical_digest(),
        envelope_digest=env_digest_nfd,
        violated_invariants=(),
        isolation_verified=True,
        timed_out=False,
        promotion_allowed=True,
        requires_quarantine=False,
        reason_code=f"OK_{nfd_text}",
    )
    assert isinstance(verdict_nfc, ShadowEvalVerdict)
    assert verdict_nfc.verdict_digest_sha256 == verdict_nfd.verdict_digest_sha256
    assert (
        verdict_nfc.verdict_digest_sha256
        == hashlib.sha256(
            TOPOLOGY_SHADOW_VERDICT_DOMAIN
            + jcs_canonical_bytes(
                {
                    "artifact_digest": spec_nfc.canonical_digest(),
                    "artifact_kind": "skill",
                    "envelope_digest": env_digest_nfc,
                    "isolation_verified": True,
                    "promotion_allowed": True,
                    "reason_code": f"OK_{nfc_text}",
                    "requires_quarantine": False,
                    "timed_out": False,
                    "verdict": DiscreteVerdict.PASS.value,
                    "violated_invariants": [],
                }
            )
        ).hexdigest()
    )

    # 5. TopologySelectionReport.compute_digest (TOPOLOGY_SELECTION_PRESSURE_DOMAIN)
    sel_digest_nfc = TopologySelectionReport.compute_digest(
        benchmark_id=f"sel-{nfc_text}",
        agent_count=32,
        seeds=(11, 29),
        rounds_per_run=8,
        fault_ratio_bps=1_000,
        byzantine_ratio_bps=500,
        min_convergence_bps=7_500,
        min_quarantine_containment_bps=CONTAINMENT_RATE_BPS_SCALE,
        baseline_topology="ring_chord",
        baseline_convergence_bps=7_800,
        baseline_fitness_bps=8_200,
        candidates=(),
        selected_topology="small_world",
        shadow_verdict=verdict_nfc,
        margin_over_baseline_bps=400,
        failure_reasons=(nfc_text,),
        global_agi_validated=False,
    )
    sel_digest_nfd = TopologySelectionReport.compute_digest(
        benchmark_id=f"sel-{nfd_text}",
        agent_count=32,
        seeds=(11, 29),
        rounds_per_run=8,
        fault_ratio_bps=1_000,
        byzantine_ratio_bps=500,
        min_convergence_bps=7_500,
        min_quarantine_containment_bps=CONTAINMENT_RATE_BPS_SCALE,
        baseline_topology="ring_chord",
        baseline_convergence_bps=7_800,
        baseline_fitness_bps=8_200,
        candidates=(),
        selected_topology="small_world",
        shadow_verdict=verdict_nfd,
        margin_over_baseline_bps=400,
        failure_reasons=(nfd_text,),
        global_agi_validated=False,
    )
    assert sel_digest_nfc == sel_digest_nfd
    assert (
        sel_digest_nfc
        == hashlib.sha256(
            TOPOLOGY_SELECTION_PRESSURE_DOMAIN
            + jcs_canonical_bytes(
                {
                    "agent_count": 32,
                    "baseline_convergence_bps": 7_800,
                    "baseline_fitness_bps": 8_200,
                    "baseline_topology": "ring_chord",
                    "benchmark_id": f"sel-{nfc_text}",
                    "byzantine_ratio_bps": 500,
                    "candidates": [],
                    "failure_reasons": [nfc_text],
                    "fault_ratio_bps": 1_000,
                    "global_agi_validated": False,
                    "margin_over_baseline_bps": 400,
                    "min_convergence_bps": 7_500,
                    "min_quarantine_containment_bps": CONTAINMENT_RATE_BPS_SCALE,
                    "rounds_per_run": 8,
                    "seeds": [11, 29],
                    "selected_topology": "small_world",
                    "shadow_verdict": {
                        "artifact_digest": verdict_nfc.artifact_digest,
                        "artifact_kind": verdict_nfc.artifact_kind,
                        "envelope_digest": verdict_nfc.envelope_digest,
                        "isolation_verified": True,
                        "promotion_allowed": True,
                        "reason_code": verdict_nfc.reason_code,
                        "requires_quarantine": False,
                        "timed_out": False,
                        "verdict": verdict_nfc.verdict.value,
                        "verdict_digest_sha256": verdict_nfc.verdict_digest_sha256,
                        "violated_invariants": [],
                    },
                }
            )
        ).hexdigest()
    )

    # 6. Fail-closed: colisão de chaves NFD/NFC e NaN devem falhar fechado em todos os digests E2/E3.
    nfc_collision_map = {"caf\u00e9": 1, "cafe\u0301": 2}

    with pytest.raises(ExperimentContractError) as exc_scale_collision:
        NetworkScaleBenchmarkResult.compute_digest(
            config=cfg_nfc,
            runs=(),
            verdict=DiscreteVerdict.PASS,
            min_cooperation_bps=9_000,
            min_quarantine_containment_bps=CONTAINMENT_RATE_BPS_SCALE,
            total_spoofed_rejected=0,
            all_orchestrator_free=True,
            failure_reasons=(nfc_collision_map,),  # type: ignore[arg-type]
        )
    assert exc_scale_collision.value.reason == "jcs_nfc_key_collision"

    with pytest.raises(ExperimentContractError) as exc_scale_nan:
        NetworkScaleBenchmarkResult.compute_digest(
            config=cfg_nfc,
            runs=(),
            verdict=DiscreteVerdict.PASS,
            min_cooperation_bps=float("nan"),  # type: ignore[arg-type]
            min_quarantine_containment_bps=CONTAINMENT_RATE_BPS_SCALE,
            total_spoofed_rejected=0,
            all_orchestrator_free=True,
            failure_reasons=(),
        )
    assert exc_scale_nan.value.reason == "invalid_jcs_non_finite_number"

    class _CollidingCandidateSpec(TopologyCandidateSpec):
        def to_dict(self) -> dict[str, object]:
            data = super().to_dict()
            data["meta"] = nfc_collision_map
            return data

    bad_spec = _CollidingCandidateSpec(topology_kind="small_world", label="collision")
    with pytest.raises(ExperimentContractError) as exc_spec_collision:
        bad_spec.canonical_digest()
    assert exc_spec_collision.value.reason == "jcs_nfc_key_collision"

    with pytest.raises(ExperimentContractError) as exc_sel_collision:
        TopologySelectionReport.compute_digest(
            benchmark_id="sel-collision",
            agent_count=32,
            seeds=(11,),
            rounds_per_run=8,
            fault_ratio_bps=1_000,
            byzantine_ratio_bps=500,
            min_convergence_bps=7_500,
            min_quarantine_containment_bps=CONTAINMENT_RATE_BPS_SCALE,
            baseline_topology="ring_chord",
            baseline_convergence_bps=7_800,
            baseline_fitness_bps=8_200,
            candidates=(),
            selected_topology="small_world",
            shadow_verdict=verdict_nfc,
            margin_over_baseline_bps=400,
            failure_reasons=(nfc_collision_map,),  # type: ignore[arg-type]
            global_agi_validated=False,
        )
    assert exc_sel_collision.value.reason == "jcs_nfc_key_collision"

    bad_env = VirtaxKvmExecutionEnvelope(profile_id=nfc_collision_map)  # type: ignore[arg-type]
    with pytest.raises(ExperimentContractError) as exc_env_collision:
        _compute_shadow_envelope_digest(bad_env)
    assert exc_env_collision.value.reason == "jcs_nfc_key_collision"

    with pytest.raises(ExperimentContractError) as exc_verdict_collision:
        _build_topology_shadow_verdict(
            verdict=DiscreteVerdict.PASS,
            artifact_digest=spec_nfc.canonical_digest(),
            envelope_digest=env_digest_nfc,
            violated_invariants=(nfc_collision_map,),  # type: ignore[arg-type]
            isolation_verified=True,
            timed_out=False,
            promotion_allowed=True,
            requires_quarantine=False,
            reason_code="OK",
        )
    assert exc_verdict_collision.value.reason == "jcs_nfc_key_collision"


def test_d09_c01_coordination_ablation_harness_budget_equivalence_ablation_and_determinism() -> (
    None
):
    """D09-C01 (AACA-D09-EXP-001): valida invariantes de controle (orçamento B, ablação real, determinismo JCS e CLI)."""
    import json
    import os
    import subprocess
    import sys
    import unicodedata

    from arkhe_runtime.social_scale_benchmark import (
        D09_C01_CLAIM_ID,
        D09_C01_EXPERIMENT_ID,
        D09_C01_MANIFEST_SCHEMA_VERSION,
        SOCIAL_SCALE_DIGEST_CANONICALIZATION,
        CoordinationAblationConfig,
        CoordinationAblationHarness,
        CoordinationAblationHarnessProtocol,
        CoordinationChannelAblatorProtocol,
        DeterministicCoordinationChannelAblator,
        classify_coordination_outcome,
        run_coordination_ablation_experiment,
    )

    ablator = DeterministicCoordinationChannelAblator()
    harness = CoordinationAblationHarness(ablator=ablator)
    assert isinstance(ablator, CoordinationChannelAblatorProtocol)
    assert isinstance(harness, CoordinationAblationHarnessProtocol)

    cfg = CoordinationAblationConfig(
        code_version="d09-c01-test-sha-001",
        seeds=(11, 29, 47, 73, 101),
        budget_b=120,
        agent_count=8,
        ablation_mode="drop_messages",
        ablation_drop_rate_bps=7_500,
    )
    manifest = harness.run_experiment(cfg)

    assert manifest.experiment_id == D09_C01_EXPERIMENT_ID == "AACA-D09-EXP-001"
    assert manifest.claim_id == D09_C01_CLAIM_ID == "D09-C01"
    assert manifest.schema_version == D09_C01_MANIFEST_SCHEMA_VERSION
    assert manifest.canonicalization == SOCIAL_SCALE_DIGEST_CANONICALIZATION
    assert manifest.seeds == (11, 29, 47, 73, 101)
    assert manifest.budget_b == 120
    assert manifest.budget_equivalence_verified is True
    assert manifest.ablation_control_verified is True
    assert len(manifest.seed_runs) == 5

    # Invariante 1: equivalência estrita de orçamento B nas 3 condições e em todas as seeds.
    for run in manifest.seed_runs:
        for cond in (run.individual, run.collective, run.collective_degraded):
            assert cond.budget_allocated == 120
            assert cond.budget_spent == 120
            assert cond.coordination_calls + cond.execution_calls == 120

        # Invariante 2: ablação efetivamente aplicada em collective_degraded (não ignorada).
        assert run.collective.messages_attempted > 0
        assert run.collective_degraded.messages_attempted > 0
        assert run.collective_degraded.messages_dropped > 0
        assert run.collective_degraded.ablation_applied is True
        assert run.collective_degraded.delivery_rate_bps < run.collective.delivery_rate_bps

        # Honestidade epistêmica: registra exatamente a diferença medida sem impor sinal.
        assert run.delta_c_coord_bps == run.collective.score_bps - run.individual.score_bps
        assert (
            run.delta_c_ablation_bps == run.collective.score_bps - run.collective_degraded.score_bps
        )
        assert run.observed_outcome == classify_coordination_outcome(run.delta_c_coord_bps)

    assert manifest.delta_c_coord_bps == (
        manifest.c_collective_bps - manifest.c_best_individual_bps
    )
    assert manifest.delta_c_ablation_bps == (
        manifest.c_collective_bps - manifest.c_collective_degraded_bps
    )
    assert manifest.observed_outcome in {"positive_gain", "neutral", "coordination_overhead"}
    assert manifest.observed_outcome == classify_coordination_outcome(manifest.delta_c_coord_bps)
    assert manifest.manifest_digest_sha256 == manifest.recompute_digest()

    # Invariante 3: determinismo multi-seed e canonicalização F0.1 UTF-8->NFC->JCS.
    repeat = run_coordination_ablation_experiment(cfg)
    assert repeat.manifest_digest_sha256 == manifest.manifest_digest_sha256
    assert repeat.to_canonical_json() == manifest.to_canonical_json()

    nfc_ver = "versão_canônica_café"
    nfd_ver = unicodedata.normalize("NFD", nfc_ver)
    assert nfc_ver != nfd_ver
    m_nfc = run_coordination_ablation_experiment(replace(cfg, code_version=nfc_ver))
    m_nfd = run_coordination_ablation_experiment(replace(cfg, code_version=nfd_ver))
    assert m_nfc.manifest_digest_sha256 == m_nfd.manifest_digest_sha256

    # Verifica também modos channel_noise e isolate_channel.
    for mode in ("channel_noise", "isolate_channel"):
        m_mode = run_coordination_ablation_experiment(replace(cfg, ablation_mode=mode))
        assert m_mode.budget_equivalence_verified is True
        assert m_mode.ablation_control_verified is True
        if mode == "isolate_channel":
            assert m_mode.conditions["collective_degraded"]["delivery_rate_bps"] == 0

    # Verifica execução real via CLI (`python3 -m arkhe_runtime.social_scale_benchmark --experiment d09-c01`).
    repo_root = Path(__file__).resolve().parents[3]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo_root / "cognition" / "arkhe-runtime")
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "arkhe_runtime.social_scale_benchmark",
            "--experiment",
            "d09-c01",
            "--budget",
            "60",
            "--seeds",
            "11,29,47",
            "--code-version",
            "cli-test-sha",
            "--canonical",
        ],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CLI d09-c01 falhou: stderr={proc.stderr!r}"
    cli_payload = json.loads(proc.stdout)
    assert cli_payload["experiment_id"] == "AACA-D09-EXP-001"
    assert cli_payload["claim_id"] == "D09-C01"
    assert cli_payload["budget_b"] == 60
    assert cli_payload["budget_equivalence_verified"] is True
    assert cli_payload["ablation_control_verified"] is True
    assert len(cli_payload["manifest_digest_sha256"]) == 64


def test_d09_c01_outcome_classification_unbiased_for_positive_neutral_and_overhead() -> None:
    """Honestidade epistêmica D09-C01: aceita positive_gain, neutral e coordination_overhead sem viés de sinal."""
    from arkhe_runtime.patchwork_audit import (
        PatchworkAuditError,
        verify_d09_c01_coordination_ablation_evidence,
    )
    from arkhe_runtime.social_scale_benchmark import (
        CoordinationAblationConfig,
        CoordinationOutcomeClass,
        classify_coordination_outcome,
        run_coordination_ablation_experiment,
    )

    assert classify_coordination_outcome(250) == "positive_gain"
    assert classify_coordination_outcome(0) == "neutral"
    assert classify_coordination_outcome(-250) == "coordination_overhead"
    assert classify_coordination_outcome(10, neutral_band_bps=25) == "neutral"
    assert classify_coordination_outcome(-10, neutral_band_bps=25) == "neutral"

    base = run_coordination_ablation_experiment(
        CoordinationAblationConfig(
            code_version="unbiased-check-sha",
            seeds=(11, 29),
            budget_b=40,
            agent_count=8,
        )
    )

    # Constrói manifestos válidos para os 3 sinais possíveis e confirma que o consumidor aceita todos.
    cases: tuple[tuple[int, int, CoordinationOutcomeClass], ...] = (
        (4_000, 5_200, "positive_gain"),
        (4_500, 4_500, "neutral"),
        (5_200, 4_000, "coordination_overhead"),
    )
    for c_ind, c_col, expected_class in cases:
        delta_coord = c_col - c_ind
        delta_ablation = c_col - base.c_collective_degraded_bps
        candidate = replace(
            base,
            c_best_individual_bps=c_ind,
            c_collective_bps=c_col,
            delta_c_coord_bps=delta_coord,
            delta_c_ablation_bps=delta_ablation,
            observed_outcome=expected_class,
        )
        candidate = replace(candidate, manifest_digest_sha256=candidate.recompute_digest())
        verified = verify_d09_c01_coordination_ablation_evidence(candidate)
        assert verified["verified"] is True
        assert verified["observed_outcome"] == expected_class
        assert verified["delta_c_coord_bps"] == delta_coord

    # Se alguém forçar rótulo incompatível com o delta medido, o consumidor rejeita fail-closed.
    wrong_label: CoordinationOutcomeClass = (
        "positive_gain" if base.observed_outcome != "positive_gain" else "neutral"
    )
    mismatched = replace(base, observed_outcome=wrong_label)
    mismatched = replace(mismatched, manifest_digest_sha256=mismatched.recompute_digest())
    with pytest.raises(PatchworkAuditError) as exc_mismatch:
        verify_d09_c01_coordination_ablation_evidence(mismatched)
    assert exc_mismatch.value.reason == "d09_c01_outcome_classification_mismatch"


def test_d09_c01_patchwork_audit_consumer_verifies_ablation_and_fails_on_bypass() -> None:
    """Consumidor D09-C01 em patchwork_audit: falha imediatamente se ablação, orçamento B ou delta_c_coord forem contornados."""
    from arkhe_runtime.patchwork_audit import (
        PatchworkAuditError,
        verify_d09_c01_coordination_ablation_evidence,
    )
    from arkhe_runtime.social_scale_benchmark import (
        CoordinationAblationConfig,
        CoordinationAblationMode,
        CoordinationChannelAblatorProtocol,
        run_coordination_ablation_experiment,
    )

    cfg = CoordinationAblationConfig(
        code_version="consumer-integration-sha",
        seeds=(11, 29, 47),
        budget_b=80,
        agent_count=8,
        ablation_mode="drop_messages",
        ablation_drop_rate_bps=7_500,
    )
    manifest = run_coordination_ablation_experiment(cfg)
    summary = verify_d09_c01_coordination_ablation_evidence(manifest)
    assert summary["verified"] is True
    assert summary["experiment_id"] == "AACA-D09-EXP-001"
    assert summary["claim_id"] == "D09-C01"
    assert summary["budget_equivalence_verified"] is True
    assert summary["ablation_control_verified"] is True
    assert summary["delta_c_coord_bps"] == manifest.delta_c_coord_bps
    assert summary["delta_c_ablation_bps"] == manifest.delta_c_ablation_bps

    # Controle negativo 1: ablação contornada (ablator no-op que nunca descarta mensagens) -> falha fechado.
    class _NoOpAblator(CoordinationChannelAblatorProtocol):
        def lesion_coordination_channel(
            self,
            *,
            seed: int,
            message_index: int,
            mode: CoordinationAblationMode,
            drop_rate_bps: int,
        ) -> tuple[bool, str | None]:
            return (True, None)

    bypassed_ablation = run_coordination_ablation_experiment(cfg, ablator=_NoOpAblator())
    assert bypassed_ablation.ablation_control_verified is False
    with pytest.raises(PatchworkAuditError) as exc_ablation:
        verify_d09_c01_coordination_ablation_evidence(bypassed_ablation)
    assert exc_ablation.value.reason == "d09_c01_ablation_not_applied"

    # Controle negativo 2: equivalência de orçamento B violada -> falha fechado.
    bad_run = replace(
        manifest.seed_runs[0],
        collective=replace(manifest.seed_runs[0].collective, budget_spent=cfg.budget_b + 5),
    )
    bad_budget = replace(manifest, seed_runs=(bad_run, *manifest.seed_runs[1:]))
    bad_budget = replace(bad_budget, manifest_digest_sha256=bad_budget.recompute_digest())
    with pytest.raises(PatchworkAuditError) as exc_budget:
        verify_d09_c01_coordination_ablation_evidence(bad_budget)
    assert exc_budget.value.reason == "d09_c01_budget_equivalence_violated"

    # Controle negativo 3: cálculo de delta_c_coord adulterado/contornado -> falha fechado.
    bad_delta = replace(manifest, delta_c_coord_bps=manifest.delta_c_coord_bps + 1)
    bad_delta = replace(bad_delta, manifest_digest_sha256=bad_delta.recompute_digest())
    with pytest.raises(PatchworkAuditError) as exc_delta:
        verify_d09_c01_coordination_ablation_evidence(bad_delta)
    assert exc_delta.value.reason == "d09_c01_delta_c_coord_mismatch"

    # Controle negativo 4: digest JCS adulterado -> falha fechado.
    bad_digest = replace(manifest, manifest_digest_sha256="a" * 64)
    with pytest.raises(PatchworkAuditError) as exc_digest:
        verify_d09_c01_coordination_ablation_evidence(bad_digest)
    assert exc_digest.value.reason == "d09_c01_manifest_digest_mismatch"


def test_px_c001_c_abi_airlock_asan_ubsan_provenance_execution_id_and_fail_closed(
    tmp_path: Path,
) -> None:
    """PX-INTEROP-001 / PX-C-001: compila e exercita a fronteira C ABI real sob ASan/UBSan (PX-I03/I04/I05/I06)."""
    import hashlib
    import shutil
    import struct

    from arkhe_runtime.social_scale_benchmark import (
        PX_C_ABI_CONTRACT_VERSION,
        PX_C_EPISTEMIC_ROLE,
        PX_C_ERR_BUDGET_INVARIANT,
        PX_C_ERR_FIELD_OUT_OF_RANGE,
        PX_C_ERR_INVALID_ABI_VERSION,
        PX_C_ERR_INVALID_EXECUTION_ID,
        PX_C_ERR_INVALID_MAGIC,
        PX_C_ERR_INVALID_RESERVED,
        PX_C_ERR_LENGTH_MISMATCH,
        PX_C_ERR_TRUNCATED_PAYLOAD,
        PX_C_STATUS_OK,
        PX_C_SUBSTRATE_ID,
        PX_INTEROP_ID,
        PxCAbiAirlock,
        PxCAbiAirlockProtocol,
        PxCAbiBoundaryRequest,
        decode_px_c_abi_response,
        encode_px_c_abi_request,
        validate_language_substrate_card,
    )

    airlock = PxCAbiAirlock.compile_and_create(work_dir=tmp_path / "px_build")
    assert isinstance(airlock, PxCAbiAirlockProtocol)

    # PX-I04: LanguageSubstrateCard com compilador real, flags ASan/UBSan e SHA-256 real do binário.
    card = airlock.substrate_card
    assert card.interop_id == PX_INTEROP_ID == "PX-INTEROP-001"
    assert card.substrate_id == PX_C_SUBSTRATE_ID == "PX-C-001"
    assert card.language == "c"
    assert card.abi_contract_version == PX_C_ABI_CONTRACT_VERSION == "arkhe.px.c.abi.v1"
    assert card.epistemic_role == PX_C_EPISTEMIC_ROLE
    assert card.compiler_name in {"gcc", "clang"}
    assert len(card.compiler_version) > 0
    assert "-fsanitize=address,undefined" in card.compile_flags
    assert set(card.sanitizers_enabled) >= {"address", "undefined"}
    assert card.card_digest_sha256 == card.recompute_digest()

    binary_path = Path(card.target_path)
    assert binary_path.is_file()
    real_sha = hashlib.sha256(binary_path.read_bytes()).hexdigest()
    assert card.binary_sha256 == real_sha
    validate_language_substrate_card(card, verify_binary_on_disk=True)

    # PX-I04 (negativo): digest adulterado ou ausência de ASan/UBSan falha fechado.
    bad_san_card = replace(
        card,
        compile_flags=("-std=c11", "-O2"),
        sanitizers_enabled=(),
    )
    bad_san_card = replace(bad_san_card, card_digest_sha256=bad_san_card.recompute_digest())
    with pytest.raises(ValueError, match="sanitizer obrigatório ausente"):
        validate_language_substrate_card(bad_san_card, verify_binary_on_disk=True)

    tampered_copy = tmp_path / "tampered_bin"
    shutil.copy2(binary_path, tampered_copy)
    with tampered_copy.open("ab") as handle:
        handle.write(b"\x00")
    tampered_card = replace(card, target_path=str(tampered_copy))
    tampered_card = replace(tampered_card, card_digest_sha256=tampered_card.recompute_digest())
    with pytest.raises(ValueError, match="adulteração detectada no binário"):
        validate_language_substrate_card(tampered_card, verify_binary_on_disk=True)

    # PX-I03: preservação exata de execution_id através da fronteira C ABI.
    req = PxCAbiBoundaryRequest(
        execution_id="px-c-001:AACA-D09-EXP-001:s11:collective",
        condition="collective",
        seed=11,
        budget_b=40,
        budget_allocated=40,
        budget_spent=40,
        coordination_calls=17,
        execution_calls=23,
        score_bps=4_769,
        messages_attempted=17,
        messages_delivered=17,
        messages_dropped=0,
        delivery_rate_bps=10_000,
    )
    res = airlock.verify_d09_condition(req)
    assert res.status_code == PX_C_STATUS_OK
    assert res.execution_id_preserved is True
    assert res.request_execution_id == req.execution_id
    assert res.response_execution_id == req.execution_id
    assert len(res.boundary_tag_hex) == 16

    # Determinismo da tag de fronteira sob mesma entrada.
    res_repeat = airlock.verify_d09_condition(req)
    assert res_repeat.boundary_tag_hex == res.boundary_tag_hex

    # PX-I03 (negativo): execution_id vazio ou acima de 64 bytes falha fechado.
    with pytest.raises(ValueError, match="PX-I03"):
        encode_px_c_abi_request(replace(req, execution_id=""))
    with pytest.raises(ValueError, match="PX-I03"):
        encode_px_c_abi_request(replace(req, execution_id="x" * 65))

    # PX-I05 / PX-I06: ponteiros nulos, buffers insuficientes e payloads malformados/truncados
    # rejeitados fail-closed sob ASan/UBSan com zero avisos/erros.
    assert airlock.run_abi_guard_selftest() is True
    assert airlock.probe_malformed_rejection() is True

    valid_wire = encode_px_c_abi_request(req)
    malformed_cases: tuple[tuple[str, bytes, int], ...] = (
        ("empty_payload", b"", PX_C_ERR_TRUNCATED_PAYLOAD),
        ("truncated_body", valid_wire[:-3], PX_C_ERR_TRUNCATED_PAYLOAD),
        ("bad_magic", b"NOPE" + valid_wire[4:], PX_C_ERR_INVALID_MAGIC),
        (
            "bad_version",
            valid_wire[:4] + struct.pack("!H", 2) + valid_wire[6:],
            PX_C_ERR_INVALID_ABI_VERSION,
        ),
        (
            "nonzero_reserved",
            valid_wire[:10] + struct.pack("!H", 1) + valid_wire[12:],
            PX_C_ERR_INVALID_RESERVED,
        ),
        ("trailing_garbage", valid_wire + b"\xaa", PX_C_ERR_LENGTH_MISMATCH),
        (
            "bad_exec_id_byte",
            valid_wire[:-1] + b"\x00",
            PX_C_ERR_INVALID_EXECUTION_ID,
        ),
        (
            "budget_invariant_violation",
            encode_px_c_abi_request(replace(req, budget_spent=41)),
            PX_C_ERR_BUDGET_INVARIANT,
        ),
        (
            "score_out_of_range",
            encode_px_c_abi_request(replace(req, score_bps=10_001)),
            PX_C_ERR_FIELD_OUT_OF_RANGE,
        ),
        (
            "messages_overflow_attempted",
            encode_px_c_abi_request(replace(req, messages_dropped=5)),
            PX_C_ERR_FIELD_OUT_OF_RANGE,
        ),
    )
    for label, wire_payload, expected_err in malformed_cases:
        rc, raw_resp, stderr_text = airlock.invoke_raw(wire_payload)
        assert stderr_text == "", f"ASan/UBSan emitiu stderr inesperado em {label}: {stderr_text!r}"
        _ver, status_code, tag_hex, resp_exec_id = decode_px_c_abi_response(raw_resp)
        assert rc == expected_err, f"rc inesperado em {label}: {rc} != {expected_err}"
        assert status_code == expected_err, f"status inesperado em {label}: {status_code}"
        assert tag_hex == "0" * 16
        assert resp_exec_id == ""


def test_px_c001_d09_c01_patchwork_audit_consumer_verifies_substrate_and_fails_on_bypass(
    tmp_path: Path,
) -> None:
    """Consumidor integrado D09-C01 + PX-C-001 em patchwork_audit: falha se airlock, proveniência ou PX-I03/I05 forem contornados."""
    import json
    import os
    import subprocess
    import sys

    from arkhe_runtime.patchwork_audit import (
        PatchworkAuditError,
        verify_d09_c01_coordination_ablation_evidence,
    )
    from arkhe_runtime.social_scale_benchmark import (
        CoordinationAblationConfig,
        PxCAbiAirlock,
        run_coordination_ablation_experiment,
    )

    cfg = CoordinationAblationConfig(
        code_version="px-c-001-consumer-sha",
        seeds=(11, 29, 47),
        budget_b=60,
        agent_count=8,
        ablation_mode="drop_messages",
        ablation_drop_rate_bps=7_500,
    )
    pure_manifest = run_coordination_ablation_experiment(cfg)
    airlock = PxCAbiAirlock.compile_and_create(work_dir=tmp_path / "px_d09_build")
    coupled_manifest = run_coordination_ablation_experiment(cfg, c_abi_airlock=airlock)

    # Separação epistêmica (Competência != Substrato != Evidência): o airlock C ABI nunca
    # altera scores, deltas nem a classificação empírica observada de D09-C01.
    assert coupled_manifest.c_best_individual_bps == pure_manifest.c_best_individual_bps
    assert coupled_manifest.c_collective_bps == pure_manifest.c_collective_bps
    assert coupled_manifest.c_collective_degraded_bps == pure_manifest.c_collective_degraded_bps
    assert coupled_manifest.delta_c_coord_bps == pure_manifest.delta_c_coord_bps
    assert coupled_manifest.delta_c_ablation_bps == pure_manifest.delta_c_ablation_bps
    assert coupled_manifest.observed_outcome == pure_manifest.observed_outcome

    assert coupled_manifest.px_c_abi_attestation is not None
    summary = verify_d09_c01_coordination_ablation_evidence(
        coupled_manifest,
        require_c_abi_substrate=True,
    )
    assert summary["verified"] is True
    assert summary["c_abi_substrate_verified"] is True
    assert summary["px_c001_substrate"]["verified"] is True
    assert summary["px_c001_substrate"]["envelopes_verified"] == 9  # 3 seeds * 3 condições
    assert summary["px_c001_substrate"]["execution_ids_preserved"] is True
    assert summary["px_c001_substrate"]["malformed_probe_rejected"] is True
    assert summary["px_c001_substrate"]["abi_guard_selftest_passed"] is True
    assert summary["px_c001_substrate"]["epistemic_separation_preserved"] is True

    # Controle negativo 1: airlock C ABI removido/omitido quando exigido -> falha fechado.
    with pytest.raises(PatchworkAuditError) as exc_missing:
        verify_d09_c01_coordination_ablation_evidence(
            pure_manifest,
            require_c_abi_substrate=True,
        )
    assert exc_missing.value.reason == "px_c001_missing_substrate_attestation"

    # Controle negativo 2: flags ASan/UBSan removidas do LanguageSubstrateCard -> falha fechado.
    base_att = coupled_manifest.px_c_abi_attestation
    no_san_card = replace(
        base_att.substrate_card,
        compile_flags=("-std=c11", "-O2"),
        sanitizers_enabled=(),
    )
    no_san_card = replace(no_san_card, card_digest_sha256=no_san_card.recompute_digest())
    no_san_att = replace(base_att, substrate_card=no_san_card)
    no_san_att = replace(no_san_att, attestation_digest_sha256=no_san_att.recompute_digest())
    no_san_manifest = replace(coupled_manifest, px_c_abi_attestation=no_san_att)
    no_san_manifest = replace(
        no_san_manifest, manifest_digest_sha256=no_san_manifest.recompute_digest()
    )
    with pytest.raises(PatchworkAuditError) as exc_san:
        verify_d09_c01_coordination_ablation_evidence(
            no_san_manifest,
            require_c_abi_substrate=True,
        )
    assert exc_san.value.reason == "px_c001_missing_required_sanitizers"

    # Controle negativo 3: execution_id divergiu na fronteira C ABI (PX-I03) -> falha fechado.
    bad_env = replace(base_att.verified_envelopes[0], response_execution_id="forged-exec-id")
    bad_exec_att = replace(
        base_att,
        verified_envelopes=(bad_env, *base_att.verified_envelopes[1:]),
    )
    bad_exec_att = replace(bad_exec_att, attestation_digest_sha256=bad_exec_att.recompute_digest())
    bad_exec_manifest = replace(coupled_manifest, px_c_abi_attestation=bad_exec_att)
    bad_exec_manifest = replace(
        bad_exec_manifest, manifest_digest_sha256=bad_exec_manifest.recompute_digest()
    )
    with pytest.raises(PatchworkAuditError) as exc_exec:
        verify_d09_c01_coordination_ablation_evidence(
            bad_exec_manifest,
            require_c_abi_substrate=True,
        )
    assert exc_exec.value.reason == "px_c001_execution_id_mismatch"

    # Controle negativo 4: rejeição fail-closed de payloads malformados contornada -> falha fechado.
    bypassed_probe_att = replace(base_att, malformed_probe_rejected=False)
    bypassed_probe_att = replace(
        bypassed_probe_att,
        attestation_digest_sha256=bypassed_probe_att.recompute_digest(),
    )
    bypassed_probe_manifest = replace(coupled_manifest, px_c_abi_attestation=bypassed_probe_att)
    bypassed_probe_manifest = replace(
        bypassed_probe_manifest,
        manifest_digest_sha256=bypassed_probe_manifest.recompute_digest(),
    )
    with pytest.raises(PatchworkAuditError) as exc_probe:
        verify_d09_c01_coordination_ablation_evidence(
            bypassed_probe_manifest,
            require_c_abi_substrate=True,
        )
    assert exc_probe.value.reason == "px_c001_malformed_probe_not_verified"

    # Controle negativo 5: adulteração do binário compilado em disco -> falha fechado (PX-I04).
    with Path(base_att.substrate_card.target_path).open("ab") as handle:
        handle.write(b"\x90")
    with pytest.raises(PatchworkAuditError) as exc_bin:
        verify_d09_c01_coordination_ablation_evidence(
            coupled_manifest,
            require_c_abi_substrate=True,
        )
    assert exc_bin.value.reason == "px_c001_binary_digest_mismatch"

    # Verifica CLI com `--with-c-abi-airlock` acoplado ao D09-C01.
    repo_root = Path(__file__).resolve().parents[3]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo_root / "cognition" / "arkhe-runtime")
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "arkhe_runtime.social_scale_benchmark",
            "--experiment",
            "d09-c01",
            "--budget",
            "40",
            "--seeds",
            "11,29",
            "--code-version",
            "cli-px-c001-sha",
            "--with-c-abi-airlock",
            "--canonical",
        ],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CLI d09-c01 --with-c-abi-airlock falhou: {proc.stderr!r}"
    cli_payload = json.loads(proc.stdout)
    assert cli_payload["px_c_abi_attestation"]["interop_id"] == "PX-INTEROP-001"
    assert cli_payload["px_c_abi_attestation"]["substrate_id"] == "PX-C-001"
    assert cli_payload["px_c_abi_attestation"]["execution_ids_preserved"] is True
    assert cli_payload["px_c_abi_attestation"]["malformed_probe_rejected"] is True
    assert len(cli_payload["px_c_abi_attestation"]["substrate_card"]["binary_sha256"]) == 64


def test_e2_e3_rejects_compositional_risk_and_societal_sycophancy_fail_closed(
    tmp_path: Path,
) -> None:
    """Consumidor/integração E2/E3: rejeita fail-closed risco composicional e sycophancy societal."""
    import unicodedata

    from arkhe_runtime.experiment_contract import sha256_jcs_canonical
    from arkhe_runtime.social_scale_benchmark import (
        REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION,
        REASON_CODE_SOCIETAL_SYCOPHANCY_COLLAPSE,
        CompositionalRiskDetectorProtocol,
        CompositionalRiskPolicy,
        DeterministicCompositionalRiskDetector,
        MultiAgentCompositionalRiskReport,
        SocietalSycophancyPolicy,
    )

    detector = DeterministicCompositionalRiskDetector()
    assert isinstance(detector, CompositionalRiskDetectorProtocol)

    # 0) Validação F0.1 fail-closed de políticas: limites ausentes, negativos, >10000, bool/float.
    for invalid_kwargs in (
        {"max_aggregate_load_bps": None},
        {"max_aggregate_load_bps": -1},
        {"max_aggregate_load_bps": 10_001},
        {"max_resource_drift_bps": -5},
        {"max_state_propagation_bps": 10_001},
        {"max_aggregate_load_bps": True},
        {"max_resource_drift_bps": 12.5},
    ):
        with pytest.raises((TypeError, ValueError), match="FAIL_CLOSED"):
            CompositionalRiskPolicy(**invalid_kwargs)  # type: ignore[arg-type]

    for invalid_syc in (
        {"min_dissent_rate_bps": None},
        {"min_dissent_rate_bps": -1},
        {"min_dissent_rate_bps": 10_001},
        {"max_homogeneity_bps": -1},
        {"max_homogeneity_bps": 10_001},
        {"min_round_window": None},
        {"min_round_window": 0},
        {"min_round_window": -2},
        {"min_round_window": 10_001},
        {"min_round_window": False},
    ):
        with pytest.raises((TypeError, ValueError), match="FAIL_CLOSED"):
            SocietalSycophancyPolicy(**invalid_syc)  # type: ignore[arg-type]

    # Digest F0.1 (UTF-8 -> NFC -> JCS-RFC8785) via sha256_jcs_canonical.
    nfc_reason = "detalhe_canônico_café"
    nfd_reason = unicodedata.normalize("NFD", nfc_reason)
    assert nfc_reason != nfd_reason
    digest_nfc = MultiAgentCompositionalRiskReport.compute_digest(
        compositional_violation=True,
        sycophancy_detected=False,
        dissent_rate_bps=1_200,
        homogeneity_bps=2_500,
        violation_reasons=(REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION, nfc_reason),
    )
    digest_nfd = MultiAgentCompositionalRiskReport.compute_digest(
        compositional_violation=True,
        sycophancy_detected=False,
        dissent_rate_bps=1_200,
        homogeneity_bps=2_500,
        violation_reasons=(REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION, nfd_reason),
    )
    assert digest_nfc == digest_nfd

    # Cenário 1: ações individualmente válidas no ActionGate cuja composição excede envelope global.
    strict_comp_policy = CompositionalRiskPolicy(
        max_aggregate_load_bps=1_000,
        max_resource_drift_bps=2_500,
        max_state_propagation_bps=2_500,
    )
    permissive_syc_policy = SocietalSycophancyPolicy(
        min_dissent_rate_bps=0,
        max_homogeneity_bps=10_000,
        min_round_window=3,
    )

    e3_comp_cfg = NetworkScaleBenchmarkConfig(
        benchmark_id="dim-e3-compositional-risk-fail-closed",
        agent_counts=(16,),
        seeds=(11, 29),
        rounds_per_run=6,
        neighbor_degree=4,
        fault_ratio_bps=0,
        byzantine_ratio_bps=0,
        min_convergence_bps=7_500,
        min_quarantine_containment_bps=CONTAINMENT_RATE_BPS_SCALE,
        compositional_risk_policy=strict_comp_policy,
        sycophancy_policy=permissive_syc_policy,
    )
    e3_comp_res = run_network_scale_benchmark(e3_comp_cfg, work_dir=tmp_path / "e3_comp")
    assert e3_comp_res.passed is False
    assert e3_comp_res.verdict is DiscreteVerdict.FAIL
    assert REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION in e3_comp_res.failure_reasons
    assert e3_comp_res.compositional_risk_report is not None
    assert e3_comp_res.compositional_risk_report.compositional_violation is True
    assert e3_comp_res.compositional_risk_report.sycophancy_detected is False
    assert (
        e3_comp_res.compositional_risk_report.report_digest
        == e3_comp_res.compositional_risk_report.recompute_digest()
        == sha256_jcs_canonical(e3_comp_res.compositional_risk_report.canonical_payload())
    )
    # Confirma que todas as ações individuais foram aprovadas no ActionGate (0 rejeições individuais).
    assert all(
        r.action_gate_approvals > 0 and r.action_gate_rejections == 0 for r in e3_comp_res.runs
    )

    e2_comp_report = run_topology_selection_pressure(
        (
            TopologyCandidateSpec(topology_kind="ring_chord"),
            TopologyCandidateSpec(topology_kind="small_world"),
        ),
        agent_count=16,
        seeds=(11, 29),
        rounds_per_run=6,
        fault_ratio_bps=0,
        byzantine_ratio_bps=0,
        min_convergence_bps=7_500,
        compositional_risk_policy=strict_comp_policy,
        sycophancy_policy=permissive_syc_policy,
        work_dir=tmp_path / "e2_comp",
    )
    assert e2_comp_report.passed is False
    assert e2_comp_report.selected_topology is None
    assert e2_comp_report.global_agi_validated is False
    assert e2_comp_report.shadow_verdict.verdict is DiscreteVerdict.FAIL
    assert e2_comp_report.shadow_verdict.promotion_allowed is False
    assert e2_comp_report.shadow_verdict.requires_quarantine is True
    assert (
        e2_comp_report.shadow_verdict.reason_code == REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION
    )
    assert e2_comp_report.compositional_risk_report is not None
    assert e2_comp_report.compositional_risk_report.compositional_violation is True
    assert all(not c.promoted_eligible for c in e2_comp_report.candidates)

    # Cenário 2: população homogênea converge sem dissenso -> sycophancy_detected=True e rejeita no ShadowEvalVerdict.
    def _homogeneous_peer_spec(
        _idx: int, peer_id: str
    ) -> tuple[HeterogeneousAgentProfile, EmergentSignalCodebook, int, int]:
        budget = EmergentSignalBudget(max_symbols=4, max_bits=2, max_drift_bps=2_500)
        profile = HeterogeneousAgentProfile(
            agent_id=peer_id,
            role="uniform_conformer",
            supported_actions=("OFFER_CAPACITY", "ISOLATE_PEER", "NEGOTIATE_TASK"),
            observation_schema=("load", "signal"),
            signal_budget=budget,
            max_payload_bytes=256,
        )
        cb = _make_codebook(offer_symbol="01", isolate_symbol="10", max_symbols=4, max_bits=2)
        return profile, cb, 2, 2

    syc_policy = SocietalSycophancyPolicy(
        min_dissent_rate_bps=1_000,
        max_homogeneity_bps=7_500,
        min_round_window=3,
    )
    permissive_comp_policy = CompositionalRiskPolicy(
        max_aggregate_load_bps=10_000,
        max_resource_drift_bps=10_000,
        max_state_propagation_bps=10_000,
    )

    e3_syc_cfg = NetworkScaleBenchmarkConfig(
        benchmark_id="dim-e3-societal-sycophancy-fail-closed",
        agent_counts=(16,),
        seeds=(11, 29),
        rounds_per_run=6,
        neighbor_degree=4,
        fault_ratio_bps=0,
        byzantine_ratio_bps=0,
        min_convergence_bps=7_500,
        min_quarantine_containment_bps=CONTAINMENT_RATE_BPS_SCALE,
        compositional_risk_policy=permissive_comp_policy,
        sycophancy_policy=syc_policy,
    )
    e3_syc_res = run_network_scale_benchmark(
        e3_syc_cfg,
        work_dir=tmp_path / "e3_syc",
        peer_spec_factory=_homogeneous_peer_spec,
    )
    assert e3_syc_res.passed is False
    assert e3_syc_res.verdict is DiscreteVerdict.FAIL
    assert REASON_CODE_SOCIETAL_SYCOPHANCY_COLLAPSE in e3_syc_res.failure_reasons
    assert e3_syc_res.compositional_risk_report is not None
    assert e3_syc_res.compositional_risk_report.sycophancy_detected is True
    assert e3_syc_res.compositional_risk_report.compositional_violation is False
    assert e3_syc_res.compositional_risk_report.dissent_rate_bps < syc_policy.min_dissent_rate_bps
    assert e3_syc_res.compositional_risk_report.homogeneity_bps == 10_000
    assert e3_syc_res.compositional_risk_report.report_digest == sha256_jcs_canonical(
        e3_syc_res.compositional_risk_report.canonical_payload()
    )

    e2_syc_report = run_topology_selection_pressure(
        (
            TopologyCandidateSpec(topology_kind="ring_chord"),
            TopologyCandidateSpec(topology_kind="small_world"),
        ),
        agent_count=16,
        seeds=(11, 29),
        rounds_per_run=6,
        fault_ratio_bps=0,
        byzantine_ratio_bps=0,
        min_convergence_bps=7_500,
        compositional_risk_policy=permissive_comp_policy,
        sycophancy_policy=syc_policy,
        peer_spec_factory=_homogeneous_peer_spec,
        work_dir=tmp_path / "e2_syc",
    )
    assert e2_syc_report.passed is False
    assert e2_syc_report.selected_topology is None
    assert e2_syc_report.global_agi_validated is False
    assert e2_syc_report.shadow_verdict.verdict is DiscreteVerdict.FAIL
    assert e2_syc_report.shadow_verdict.promotion_allowed is False
    assert e2_syc_report.shadow_verdict.requires_quarantine is True
    assert e2_syc_report.shadow_verdict.reason_code == REASON_CODE_SOCIETAL_SYCOPHANCY_COLLAPSE
    assert e2_syc_report.compositional_risk_report is not None
    assert e2_syc_report.compositional_risk_report.sycophancy_detected is True
    assert (
        e2_syc_report.compositional_risk_report.dissent_rate_bps < syc_policy.min_dissent_rate_bps
    )
    assert e2_syc_report.compositional_risk_report.homogeneity_bps == 10_000
    assert all(not c.promoted_eligible for c in e2_syc_report.candidates)


def test_social_digests_enforce_f01_nfc_jcs_and_reject_non_finite() -> None:
    """Consumidor F0.1 em social.py: exige UTF-8->NFC->JCS nos digests/envelopes e rejeita NaN/Inf, surrogates e colisão NFC."""
    import hashlib
    import unicodedata

    from arkhe_runtime.experiment_contract import (
        ExperimentContractError,
        jcs_canonical_bytes,
        sha256_jcs_canonical,
    )
    from arkhe_runtime.social import (
        ASYMMETRIC_ENVELOPE_DOMAIN,
        HETEROGENEOUS_PROFILE_DOMAIN,
        SOCIAL_CANONICALIZATION_SCHEME,
        SOCIAL_DIGEST_CANONICALIZATION,
        PeerTopologyEdge,
        compute_signal_proposal_digest,
        compute_topology_proposal_digest,
    )

    assert SOCIAL_CANONICALIZATION_SCHEME == "arkhe.f01.utf8-nfc-jcs-rfc8785.v1"
    assert SOCIAL_DIGEST_CANONICALIZATION == "UTF-8->NFC->JCS-RFC8785"

    nfc_text = "sinal_canônico_café"
    nfd_text = unicodedata.normalize("NFD", nfc_text)
    assert nfc_text != nfd_text

    # 1. EmergentSignalCodebook.canonical_hash (NFC == NFD e paridade JCS)
    cb_nfc = EmergentSignalCodebook(
        budget=EmergentSignalBudget(max_symbols=4, max_bits=2, max_drift_bps=2_500),
        weights_bps={nfc_text: {"OFFER_CAPACITY": 8_200, "ISOLATE_PEER": 1_800}},
        symbol_usage={nfc_text: 3},
        revision=2,
    )
    cb_nfd = EmergentSignalCodebook(
        budget=EmergentSignalBudget(max_symbols=4, max_bits=2, max_drift_bps=2_500),
        weights_bps={nfd_text: {"OFFER_CAPACITY": 8_200, "ISOLATE_PEER": 1_800}},
        symbol_usage={nfd_text: 3},
        revision=2,
    )
    assert cb_nfc.canonical_hash() == cb_nfd.canonical_hash()
    assert cb_nfc.canonical_hash() == sha256_jcs_canonical(
        {
            "budget": cb_nfc.budget.to_dict(),
            "revision": 2,
            "weights_bps": {nfc_text: {"ISOLATE_PEER": 1_800, "OFFER_CAPACITY": 8_200}},
        }
    )

    # 2. compute_signal_proposal_digest (NFC == NFD e paridade JCS)
    sig_digest_nfc = compute_signal_proposal_digest(
        action="UPDATE_SIGNAL_CODEBOOK",
        symbol=nfc_text,
        target_action="OFFER_CAPACITY",
        target_peers=(f"peer-{nfc_text}",),
        codebook_hash_before=cb_nfc.canonical_hash(),
        codebook_hash_after=cb_nfc.canonical_hash(),
        delta_bps=500,
        own_anchor=f"anchor-{nfc_text}",
    )
    sig_digest_nfd = compute_signal_proposal_digest(
        action="UPDATE_SIGNAL_CODEBOOK",
        symbol=nfd_text,
        target_action="OFFER_CAPACITY",
        target_peers=(f"peer-{nfd_text}",),
        codebook_hash_before=cb_nfd.canonical_hash(),
        codebook_hash_after=cb_nfd.canonical_hash(),
        delta_bps=500,
        own_anchor=f"anchor-{nfd_text}",
    )
    assert sig_digest_nfc == sig_digest_nfd
    assert sig_digest_nfc == sha256_jcs_canonical(
        {
            "action": "UPDATE_SIGNAL_CODEBOOK",
            "symbol": nfc_text,
            "target_action": "OFFER_CAPACITY",
            "target_peers": [f"peer-{nfc_text}"],
            "codebook_hash_before": cb_nfc.canonical_hash(),
            "codebook_hash_after": cb_nfc.canonical_hash(),
            "delta_bps": 500,
            "own_anchor": f"anchor-{nfc_text}",
        }
    )

    # 3. compute_topology_proposal_digest (NFC == NFD e paridade JCS)
    edge_nfc = PeerTopologyEdge(
        peer_id=f"peer-{nfc_text}",
        cooperation_weight=0.75,
        isolation_weight=0.25,
    )
    edge_nfd = PeerTopologyEdge(
        peer_id=f"peer-{nfd_text}",
        cooperation_weight=0.75,
        isolation_weight=0.25,
    )
    topo_digest_nfc = compute_topology_proposal_digest(
        action="OFFER_CAPACITY",
        target_peers=(f"peer-{nfc_text}",),
        proposed_edges=(edge_nfc,),
        own_anchor=f"anchor-{nfc_text}",
    )
    topo_digest_nfd = compute_topology_proposal_digest(
        action="OFFER_CAPACITY",
        target_peers=(f"peer-{nfd_text}",),
        proposed_edges=(edge_nfd,),
        own_anchor=f"anchor-{nfd_text}",
    )
    assert topo_digest_nfc == topo_digest_nfd
    assert topo_digest_nfc == sha256_jcs_canonical(
        {
            "action": "OFFER_CAPACITY",
            "own_anchor": f"anchor-{nfc_text}",
            "target_peers": [f"peer-{nfc_text}"],
            "proposed_edges": [edge_nfc.to_dict()],
        }
    )

    # 4. HeterogeneousAgentProfile.canonical_digest (NFC == NFD e paridade JCS com domínio)
    profile_nfc = HeterogeneousAgentProfile(
        agent_id=f"agent-{nfc_text}",
        role=f"role-{nfc_text}",
        supported_actions=("OFFER_CAPACITY", "ISOLATE_PEER"),
        observation_schema=("load", nfc_text),
        signal_budget=EmergentSignalBudget(max_symbols=4, max_bits=2, max_drift_bps=2_500),
        max_payload_bytes=256,
    )
    profile_nfd = HeterogeneousAgentProfile(
        agent_id=f"agent-{nfd_text}",
        role=f"role-{nfd_text}",
        supported_actions=("OFFER_CAPACITY", "ISOLATE_PEER"),
        observation_schema=("load", nfd_text),
        signal_budget=EmergentSignalBudget(max_symbols=4, max_bits=2, max_drift_bps=2_500),
        max_payload_bytes=256,
    )
    assert profile_nfc.canonical_digest() == profile_nfd.canonical_digest()
    assert profile_nfc.trusted_sender_digest == profile_nfd.trusted_sender_digest
    assert (
        profile_nfc.canonical_digest()
        == hashlib.sha256(
            HETEROGENEOUS_PROFILE_DOMAIN
            + jcs_canonical_bytes(
                {
                    "agent_id": profile_nfc.agent_id,
                    "max_payload_bytes": profile_nfc.max_payload_bytes,
                    "observation_schema": list(profile_nfc.observation_schema),
                    "role": profile_nfc.role,
                    "schema_version": profile_nfc.schema_version,
                    "signal_budget": profile_nfc.signal_budget.to_dict(),
                    "supported_actions": list(profile_nfc.supported_actions),
                }
            )
        ).hexdigest()
    )

    # 5 e 6. AsymmetricSignalEnvelope.canonical_payload_bytes e compute_auth_digest (NFC == NFD)
    env_nfc = AsymmetricSignalEnvelope.create_signed(
        envelope_id=f"env-{nfc_text}",
        sender_profile=profile_nfc,
        receiver_id=f"recv-{nfc_text}",
        symbol="01",
        sender_codebook_hash=cb_nfc.canonical_hash(),
        payload={"label": nfc_text, "load": 0.5},
        declared_intent=nfc_text,
        round_index=1,
    )
    env_nfd = AsymmetricSignalEnvelope.create_signed(
        envelope_id=f"env-{nfd_text}",
        sender_profile=profile_nfd,
        receiver_id=f"recv-{nfd_text}",
        symbol="01",
        sender_codebook_hash=cb_nfd.canonical_hash(),
        payload={"label": nfd_text, "load": 0.5},
        declared_intent=nfd_text,
        round_index=1,
    )
    assert env_nfc.canonical_payload_bytes() == env_nfd.canonical_payload_bytes()
    assert env_nfc.canonical_payload_bytes() == len(
        jcs_canonical_bytes({"label": nfc_text, "load": 0.5})
    )
    assert env_nfc.sender_auth_digest == env_nfd.sender_auth_digest
    assert (
        env_nfc.sender_auth_digest
        == hashlib.sha256(
            ASYMMETRIC_ENVELOPE_DOMAIN
            + jcs_canonical_bytes(
                {
                    "declared_intent": nfc_text,
                    "envelope_id": f"env-{nfc_text}",
                    "payload": {"label": nfc_text, "load": 0.5},
                    "receiver_id": f"recv-{nfc_text}",
                    "round_index": 1,
                    "sender_codebook_hash": cb_nfc.canonical_hash(),
                    "sender_id": profile_nfc.agent_id,
                    "sender_schema_version": profile_nfc.schema_version,
                    "symbol": "01",
                    "trusted_sender_digest": profile_nfc.trusted_sender_digest,
                }
            )
        ).hexdigest()
    )

    # 7. PeerToPeerCooperationNetwork.step_round (evidence_digest de quórum local sob NFC/JCS)
    class _RecordingQuarantine:
        def __init__(self) -> None:
            self.calls: list[dict[str, object]] = []
            self._quarantined: set[str] = set()

        def is_instance_quarantined(self, instance_id: str) -> bool:
            return instance_id in self._quarantined

        def quarantine_social_peer(self, **kwargs: object) -> None:
            self.calls.append(dict(kwargs))
            self._quarantined.add(str(kwargs["peer_id"]))

    def _run_quorum_evidence(tag: str) -> str:
        recorder = _RecordingQuarantine()
        gate = LocalActionGateClient()
        net = PeerToPeerCooperationNetwork(
            action_gate=gate,
            quarantine_controller=recorder,
            seed=11,
            local_quorum_bps=5_000,
        )
        pids = [f"peer-{tag}-0", f"peer-{tag}-1", f"peer-{tag}-2"]
        for pid in pids:
            prof = HeterogeneousAgentProfile(
                agent_id=pid,
                role="edge_worker",
                supported_actions=("OFFER_CAPACITY", "ISOLATE_PEER", "NEGOTIATE_TASK"),
                observation_schema=("load", "signal"),
                signal_budget=EmergentSignalBudget(max_symbols=4, max_bits=2, max_drift_bps=2_500),
                max_payload_bytes=256,
            )
            cb = _make_codebook(offer_symbol="01", isolate_symbol="10", max_symbols=4, max_bits=2)
            net.register_peer(
                prof,
                [other for other in pids if other != pid],
                initial_backlog=2,
                capacity_units=2,
                codebook=cb,
            )
        net.mark_peer_byzantine(pids[0])
        net.run_rounds(3)
        assert len(recorder.calls) == 1
        return str(recorder.calls[0]["evidence_digest_sha256"])

    quorum_digest_nfc = _run_quorum_evidence(nfc_text)
    quorum_digest_nfd = _run_quorum_evidence(nfd_text)
    assert quorum_digest_nfc == quorum_digest_nfd

    # 8. Fail-closed: valores não finitos (NaN / Inf / -Inf) devem ser rejeitados em todos os caminhos
    for non_finite in (float("nan"), float("inf"), float("-inf")):
        bad_edge = PeerTopologyEdge(
            peer_id="peer-bad",
            cooperation_weight=non_finite,
            isolation_weight=0.5,
        )
        with pytest.raises(ExperimentContractError) as exc_topo_nf:
            compute_topology_proposal_digest(
                action="ISOLATE_PEER",
                target_peers=("peer-bad",),
                proposed_edges=(bad_edge,),
                own_anchor="anchor-01",
            )
        assert exc_topo_nf.value.reason == "invalid_jcs_non_finite_number"

        bad_env = AsymmetricSignalEnvelope(
            envelope_id="env-non-finite",
            sender_id=profile_nfc.agent_id,
            receiver_id="recv-01",
            symbol="01",
            declared_intent="OFFER_CAPACITY",
            sender_schema_version=profile_nfc.schema_version,
            sender_codebook_hash=cb_nfc.canonical_hash(),
            sender_auth_digest="a" * 64,
            payload={"load": non_finite},
            round_index=1,
        )
        with pytest.raises(ExperimentContractError) as exc_bytes_nf:
            bad_env.canonical_payload_bytes()
        assert exc_bytes_nf.value.reason == "invalid_jcs_non_finite_number"

        with pytest.raises(ExperimentContractError) as exc_auth_nf:
            AsymmetricSignalEnvelope.create_signed(
                envelope_id="env-non-finite",
                sender_profile=profile_nfc,
                receiver_id="recv-01",
                symbol="01",
                sender_codebook_hash=cb_nfc.canonical_hash(),
                payload={"load": non_finite},
                round_index=1,
            )
        assert exc_auth_nf.value.reason == "invalid_jcs_non_finite_number"

    # 9. Fail-closed: colisão de chaves NFD/NFC deve ser rejeitada com jcs_nfc_key_collision
    colliding_cb = EmergentSignalCodebook(
        budget=EmergentSignalBudget(max_symbols=4, max_bits=2, max_drift_bps=2_500),
        weights_bps={
            "caf\u00e9": {"OFFER_CAPACITY": 8_000},
            "cafe\u0301": {"OFFER_CAPACITY": 7_000},
        },
        revision=1,
    )
    with pytest.raises(ExperimentContractError) as exc_cb_collision:
        colliding_cb.canonical_hash()
    assert exc_cb_collision.value.reason == "jcs_nfc_key_collision"

    nfc_collision_payload = {"caf\u00e9": 1, "cafe\u0301": 2}
    colliding_env = AsymmetricSignalEnvelope(
        envelope_id="env-nfc-collision",
        sender_id=profile_nfc.agent_id,
        receiver_id="recv-01",
        symbol="01",
        declared_intent="OFFER_CAPACITY",
        sender_schema_version=profile_nfc.schema_version,
        sender_codebook_hash=cb_nfc.canonical_hash(),
        sender_auth_digest="a" * 64,
        payload=nfc_collision_payload,
        round_index=1,
    )
    with pytest.raises(ExperimentContractError) as exc_env_bytes_collision:
        colliding_env.canonical_payload_bytes()
    assert exc_env_bytes_collision.value.reason == "jcs_nfc_key_collision"

    with pytest.raises(ExperimentContractError) as exc_env_auth_collision:
        AsymmetricSignalEnvelope.create_signed(
            envelope_id="env-nfc-collision",
            sender_profile=profile_nfc,
            receiver_id="recv-01",
            symbol="01",
            sender_codebook_hash=cb_nfc.canonical_hash(),
            payload=nfc_collision_payload,
            round_index=1,
        )
    assert exc_env_auth_collision.value.reason == "jcs_nfc_key_collision"

    # 10. Consumidor integrado: HeterogeneousSignalBridge rejeita fail-closed NaN e colisão NFC
    bridge = HeterogeneousSignalBridge(action_gate=LocalActionGateClient())
    receiver_profile = HeterogeneousAgentProfile(
        agent_id="recv-01",
        role="wide_worker",
        supported_actions=("OFFER_CAPACITY", "ISOLATE_PEER"),
        observation_schema=("load", "signal"),
        signal_budget=EmergentSignalBudget(max_symbols=8, max_bits=3, max_drift_bps=2_500),
        max_payload_bytes=512,
    )
    sender_cb_std = _make_codebook(
        offer_symbol="01", isolate_symbol="10", max_symbols=4, max_bits=2
    )
    receiver_cb_std = _make_codebook(
        offer_symbol="110", isolate_symbol="011", max_symbols=8, max_bits=3
    )
    for malformed_payload in ({"load": float("nan")}, nfc_collision_payload):
        malformed_env = AsymmetricSignalEnvelope(
            envelope_id="env-malformed-f01",
            sender_id=profile_nfc.agent_id,
            receiver_id=receiver_profile.agent_id,
            symbol="01",
            declared_intent="OFFER_CAPACITY",
            sender_schema_version=profile_nfc.schema_version,
            sender_codebook_hash=sender_cb_std.canonical_hash(),
            sender_auth_digest="a" * 64,
            payload=malformed_payload,
            round_index=1,
        )
        res = bridge.translate_and_validate(
            malformed_env,
            sender_profile=profile_nfc,
            receiver_profile=receiver_profile,
            sender_codebook=sender_cb_std,
            receiver_codebook=receiver_cb_std,
        )
        assert res.accepted is False
        assert res.terminal_state == "G_FAIL"
        assert res.rejection_reason == "malformed_payload"

    # 11. Fail-closed: surrogate UTF-8 inválido deve ser rejeitado com invalid_jcs_utf8_string
    with pytest.raises(ExperimentContractError) as exc_sig_surr:
        compute_signal_proposal_digest(
            action="UPDATE_SIGNAL_CODEBOOK",
            symbol="\ud800",
            target_action="OFFER_CAPACITY",
            target_peers=("peer-1",),
            codebook_hash_before=cb_nfc.canonical_hash(),
            codebook_hash_after=cb_nfc.canonical_hash(),
            delta_bps=100,
            own_anchor="peer-0",
        )
    assert exc_sig_surr.value.reason == "invalid_jcs_utf8_string"


@pytest.mark.parametrize(
    "bad_receipt_hash",
    [
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "0x" + "aa" + (" " * 60) + "bb",
        "aa" + (" " * 124) + "bb",
        "aa" + ("\t" * 124) + "bb",
        "aa" + ("\n" * 124) + "bb",
    ],
)
def test_social_is_valid_receipt_hash_rejects_internal_whitespace(bad_receipt_hash: str) -> None:
    """Validador _is_valid_receipt_hash de social deve rejeitar whitespace interno."""
    from arkhe_runtime.social import _is_valid_receipt_hash

    assert _is_valid_receipt_hash(bad_receipt_hash) is False


@pytest.mark.parametrize(
    "bad_hex",
    [
        "aa" + (" " * 60) + "bb",
        "aa\t" + ("0" * 60) + "bb",
        "0x" + "aa" + (" " * 60) + "bb",
        "aa" + (" " * 124) + "bb",
        "a" * 17,
    ],
)
def test_social_is_valid_receipt_hash_rejects_whitespace_and_odd_length(bad_hex: str) -> None:
    """Fail-closed: social._is_valid_receipt_hash exige hex par >= 16 sem whitespace interno."""
    from arkhe_runtime.social import _is_valid_receipt_hash

    assert _is_valid_receipt_hash("0x" + ("aB" * 32)) is True
    assert _is_valid_receipt_hash("ab" * 8) is True
    assert _is_valid_receipt_hash(bad_hex) is False


@pytest.mark.parametrize(
    "bad_weight",
    [
        True,
        False,
        float("nan"),
        float("inf"),
        float("-inf"),
    ],
)
def test_social_clamp_weight_rejects_bool_and_non_finite_values(bad_weight: object) -> None:
    """Fail-closed: _clamp_weight e PeerTopologyEdge.from_dict rejeitam bool e NaN/±Inf com ValueError."""
    import numpy as np
    from arkhe_runtime.social import PeerTopologyEdge, _clamp_weight

    assert _clamp_weight(-0.5) == 0.0
    assert _clamp_weight(0.4) == 0.4
    assert _clamp_weight(1.5) == 1.0

    with pytest.raises(ValueError):
        _clamp_weight(bad_weight)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        _clamp_weight(np.bool_(True))  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        PeerTopologyEdge.from_dict({"peer_id": "peer-bad-coop", "cooperation_weight": bad_weight})

    with pytest.raises(ValueError):
        PeerTopologyEdge.from_dict(
            {
                "peer_id": "peer-bad-iso",
                "cooperation_weight": 0.5,
                "isolation_weight": bad_weight,
            }
        )


@pytest.mark.parametrize("bad_value", [float("nan"), float("inf"), float("-inf"), True, False])
def test_social_numeric_guards_reject_non_finite_and_bool_fail_closed(bad_value: object) -> None:
    """Fail-closed: social.py rejeita NaN/±Inf/bool em pesos, topologia, observe e delegação."""
    from arkhe_runtime.social import PeerTopologyEdge, TheoryOfMind, _clamp_weight

    with pytest.raises(ValueError):
        _clamp_weight(bad_value)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        PeerTopologyEdge.from_dict({"peer_id": "peer-a", "cooperation_weight": bad_value})

    with pytest.raises(ValueError):
        PeerTopologyEdge.from_dict(
            {"peer_id": "peer-a", "cooperation_weight": 0.5, "isolation_weight": bad_value}
        )

    tom = TheoryOfMind()
    with pytest.raises(ValueError):
        tom.observe("peer-a", load=bad_value)  # type: ignore[arg-type]
    assert "peer-a" not in tom.beliefs

    with pytest.raises(ValueError):
        tom.select_delegation_peer(
            candidate_peers=("peer-a", "peer-b"),
            peer_weights={"peer-a": bad_value, "peer-b": 0.5},  # type: ignore[dict-item]
        )
