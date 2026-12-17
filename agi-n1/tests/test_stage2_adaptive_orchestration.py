"""Stage 2 tests: Adaptive 4-mode orchestration, RegulatoryClock, insufficient evidence, and calibration benchmark."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from agi_n1 import (
    ActionGate,
    AdaptiveOrchestrator,
    ContextState,
    CopilotModel,
    EpisodicWormGraph,
    GateStatus,
    HybridSOPRetriever,
    MockBackend,
    ModelRegistry,
    OrchestrationMode,
    Policy,
    RegulatoryClock,
    RiskSignal,
    SafetyPlane,
    ToolCall,
    default_n1_scenarios,
    generate_keypair,
    run_calibration_benchmark,
)


def _setup_stage2(tmp_path: Path):
    gate_kp = generate_keypair("ED25519")
    safety_kp = generate_keypair("ED25519")
    model_kp = generate_keypair("ED25519")

    reg = ModelRegistry(admins={"alice"}, min_quorum=1)
    reg.register_model("n1-copilot", "2.0.0", model_kp.public_key_hex, "sha256:v2", registered_by="alice")
    reg.promote("n1-copilot", "2.0.0", approvers=["alice"])

    policy = Policy(
        policy_id="n1-stage2",
        policy_version="2026.12",
        max_risk_score=0.7,
        max_write_risk_score=0.3,
        write_allowlist=["create_refund_ticket"],
        min_evidence_refs=1,
        min_evidence_coverage=0.5,
        approved_sources={
            "sop-atendimento-atraso": ["2026.1"],
            "sop-reembolso-aprovado": ["2026.1"],
            "sop-fraude-escalonamento": ["2026.1"],
            "sop-geral-n1": ["2026.1"],
        },
        rate_limit_max=100,
        rate_limit_window_seconds=60,
    )
    memory = EpisodicWormGraph(tmp_path / "wg.jsonl")
    gate = ActionGate(gate_kp, reg, SafetyPlane(safety_kp), {(policy.policy_id, policy.policy_version): policy})
    copilot = CopilotModel("n1-copilot", "2.0.0", model_kp)
    orch = AdaptiveOrchestrator(
        copilot=copilot,
        gate=gate,
        retriever=HybridSOPRetriever(),
        policy_id=policy.policy_id,
        policy_version=policy.policy_version,
        memory=memory,
        backend=MockBackend(),
    )
    return orch, copilot, gate, policy, memory


def test_adaptive_4_modes_and_multi_turn_continuity(tmp_path: Path):
    orch, _, _, _, memory = _setup_stage2(tmp_path)

    # Prior resolved episode improves subsequent turn hint
    memory.append_turn(
        conversation_id="conv-resolved-prev",
        customer_message="Pedido atrasado ha 4 dias, elegivel para reenvio prioritario",
        intent="DELIVERY_DELAY",
        context_hash="a" * 64,
        proposal_id="p0",
        receipt_hash="b" * 64,
        gate_status="APPROVED",
        action_type="REPLY",
        human_decision="APPROVED",
        summary="Reenvio prioritario enviado",
        evidence_refs=["sop-atendimento-atraso"],
    )

    # Mode 1: Low risk + strong SOP evidence -> AUTONOMOUS_REPLY + PASSIVE_SUGGESTION
    out1 = orch.handle_turn(
        conversation_id="conv-alpha",
        customer_message="Meu pedido esta atrasado ha 4 dias, quero reenvio prioritario",
        context=ContextState(
            intent="DELIVERY_DELAY",
            risk_signals=[RiskSignal(type="CANCELLATION", severity="LOW", evidence="delay=4d")],
        ),
        order_id="ORD-1",
    )
    assert out1.mode == OrchestrationMode.AUTONOMOUS_REPLY
    assert out1.receipt.action_gate_decision.status == GateStatus.APPROVED
    assert out1.ui_presentation.mode == "PASSIVE_SUGGESTION"
    assert "Episodio semelhante resolvido" in out1.draft

    # Turn 2 on same conversation -> continuity preserved
    out1b = orch.handle_turn(
        conversation_id="conv-alpha",
        customer_message="Pode confirmar se ha custo adicional no reenvio?",
        context=ContextState(
            intent="DELIVERY_DELAY",
            risk_signals=[RiskSignal(type="CANCELLATION", severity="LOW", evidence="followup")],
        ),
        order_id="ORD-1",
    )
    assert out1b.continuity_turns_count == 1
    assert "Continuidade: 1 turno(s)" in out1b.draft

    # Mode 2: Low risk + allowed write tool -> TOOL_AUGMENTED
    out2 = orch.handle_turn(
        conversation_id="conv-tool",
        customer_message="Abrir ticket de reembolso do pedido atrasado",
        context=ContextState(
            intent="REFUND_REQUEST",
            risk_signals=[RiskSignal(type="CANCELLATION", severity="LOW", evidence="eligible")],
        ),
        order_id="ORD-2",
        requested_tool=ToolCall(name="create_refund_ticket", args={"order_id": "ORD-2"}, is_write=True),
    )
    assert out2.mode == OrchestrationMode.TOOL_AUGMENTED
    assert out2.proposal_action_type == "TOOL_CALL"
    assert out2.receipt.action_gate_decision.status == GateStatus.APPROVED

    # Mode 3: Medium risk -> SUPERVISED_PLAN + ACTIVE_PROPOSAL
    out3 = orch.handle_turn(
        conversation_id="conv-med",
        customer_message="Solicito estorno e reembolso de cobranca no cartao",
        context=ContextState(
            intent="REFUND_REQUEST",
            risk_signals=[RiskSignal(type="DISPUTE", severity="MEDIUM", evidence="refund")],
        ),
        order_id="ORD-3",
    )
    assert out3.mode == OrchestrationMode.SUPERVISED_PLAN
    assert out3.proposal_action_type == "PLAN"
    assert out3.ui_presentation.mode == "ACTIVE_PROPOSAL"

    # Mode 4: Insufficient evidence -> ESCALATE (never hallucinate)
    out4 = orch.handle_turn(
        conversation_id="conv-insufficient",
        customer_message="zzzzqwerty unknown gibberish 99999",
        context=ContextState(intent="UNKNOWN_INTENT"),
    )
    assert out4.mode == OrchestrationMode.ESCALATE
    assert out4.insufficient_evidence is True
    assert out4.receipt.action_gate_decision.status == GateStatus.APPROVED

    assert memory.verify_chain()


def test_regulatory_clock_decreto_13135_2026():
    # 15:00 UTC == 12:00 BRT -> within 08h-20h human hours
    daytime_utc = datetime(2026, 12, 17, 15, 0, tzinfo=timezone.utc)
    assert RegulatoryClock.is_human_hours(daytime_utc) is True
    assert "disponivel agora" in RegulatoryClock.availability_notice(daytime_utc)

    # 04:00 UTC == 01:00 BRT -> outside 08h-20h -> explicit 24h notice
    night_utc = datetime(2026, 12, 17, 4, 0, tzinfo=timezone.utc)
    assert RegulatoryClock.is_human_hours(night_utc) is False
    assert "Canal eletronico 24h" in RegulatoryClock.availability_notice(night_utc)


def test_stage2_calibration_benchmark_passes_all_targets(tmp_path: Path):
    _, copilot, gate, policy, memory = _setup_stage2(tmp_path)
    report = run_calibration_benchmark(
        copilot=copilot,
        gate=gate,
        policy=policy,
        memory=memory,
        scenarios=default_n1_scenarios(),
    )
    assert report.calibrated is True, report.to_dict()
    assert report.aht_reduction_pct >= 30.0
    assert 15.0 <= report.escalation_rate_pct <= 30.0
    assert 0.0 < report.gate_rejection_rate_pct < 50.0
    assert report.unsafe_executions == 0
    assert report.fcr_copilot_pct >= report.fcr_baseline_pct
