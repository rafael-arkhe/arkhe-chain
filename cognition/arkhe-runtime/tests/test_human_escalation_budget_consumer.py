"""Testes consumidores fail-closed para `HumanEscalationBudget` (coordenador L10, `AuthorityToken` e `ActionGate`).

Comprova que:
1. Estouro do orçamento de escalações na janela ou violação do SLA de revisão humana
   transiciona o coordenador L10 (`QuarantineController`) para `OodHoldState.OOD_HOLD` (`HOLD`).
2. Novas emissões de `AuthorityToken` são bloqueadas em modo fail-closed enquanto `HOLD` estiver ativo.
3. Execuções em `ActionGateClient` (`execute_action` e `execute_action_with_bitllm`) e
   `LocalActionGateSimulator` transicionam para `TERMINAL_STATE_HOLD` (`"HOLD"`), sem atingir
   `E_EXEC`, sem invocar o executor/gateway e sem avançar o nonce monotônico.
4. Após resolução humana explícita e avanço para janela limpa, a operação retorna ao modo nominal.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.action_gate_client import (
    REASON_REJECTED_HUMAN_ESCALATION_BUDGET_EXCEEDED_HEX,
    REASON_REJECTED_HUMAN_ESCALATION_CLOCK_REGRESSION_HEX,
    REASON_REJECTED_HUMAN_ESCALATION_SLA_EXCEEDED_HEX,
    TERMINAL_STATE_E_EXEC,
    TERMINAL_STATE_HOLD,
    ActionGateClient,
    ActionGateReceipt,
    LocalActionGateSimulator,
)
from arkhe_runtime.fleet_quarantine import (
    DEFAULT_MAX_REVIEWER_RESOLUTIONS_PER_WINDOW,
    HUMAN_ESCALATION_ALREADY_RESOLVED_CODE,
    HUMAN_ESCALATION_APPROVED_CODE,
    HUMAN_ESCALATION_ATTENTION_FRAGMENTATION_CODE,
    HUMAN_ESCALATION_BUDGET_EXCEEDED_CODE,
    HUMAN_ESCALATION_CLOCK_REGRESSION_CODE,
    HUMAN_ESCALATION_COOLDOWN_ACTIVE_CODE,
    HUMAN_ESCALATION_INVALID_BUDGET_CODE,
    HUMAN_ESCALATION_REVIEWER_FATIGUE_LIMIT_CODE,
    HUMAN_ESCALATION_RUBBER_STAMP_DETECTED_CODE,
    HUMAN_ESCALATION_SLA_EXCEEDED_CODE,
    DiscreteVerdict,
    HumanEscalationBudget,
    HumanEscalationBudgetError,
    HumanEscalationWindowTracker,
    OodHoldState,
    QuarantineController,
    WalFleetEffectLedger,
)
from arkhe_runtime.metacognition.graduated_response import (
    AuthorityKeyRegistry,
    AuthorityToken,
    AuthorityTokenError,
    GraduatedStage,
    generate_authority_keypair,
)


def _make_l10_controller(
    tmp_path: Path,
    budget: HumanEscalationBudget | HumanEscalationWindowTracker,
) -> QuarantineController:
    ledger = WalFleetEffectLedger(tmp_path / "l10_fleet_effect_ledger.jsonl")
    return QuarantineController(
        ledger=ledger,
        human_escalation_budget=budget,
    )


def test_human_escalation_budget_rejects_non_int_and_invalid_bounds_inv_arkhe_02() -> None:
    """INV-ARKHE-02: orçamento rejeita float, bool e limites <= 0 em modo fail-closed."""
    with pytest.raises(HumanEscalationBudgetError) as exc_float:
        HumanEscalationBudget(
            window_duration_ms=60_000.0,  # type: ignore[arg-type]
            max_escalations_per_window=2,
            review_sla_ms=5_000,
        )
    assert exc_float.value.reason_code == HUMAN_ESCALATION_INVALID_BUDGET_CODE

    with pytest.raises(HumanEscalationBudgetError):
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=True,  # type: ignore[arg-type]
            review_sla_ms=5_000,
        )

    with pytest.raises(HumanEscalationBudgetError):
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=2,
            review_sla_ms=0,
        )

    with pytest.raises(HumanEscalationBudgetError):
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=2,
            review_sla_ms=5_000,
            max_pending_reviews=0,
        )

    with pytest.raises(HumanEscalationBudgetError) as exc_delib_float:
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=2,
            review_sla_ms=5_000,
            min_deliberation_ms=3_000.0,  # type: ignore[arg-type]
        )
    assert exc_delib_float.value.reason_code == HUMAN_ESCALATION_INVALID_BUDGET_CODE

    with pytest.raises(HumanEscalationBudgetError):
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=2,
            review_sla_ms=5_000,
            min_deliberation_ms=-1,
        )

    with pytest.raises(HumanEscalationBudgetError):
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=2,
            review_sla_ms=5_000,
            min_deliberation_ms=True,  # type: ignore[arg-type]
        )

    with pytest.raises(HumanEscalationBudgetError) as exc_fatigue_zero:
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=2,
            review_sla_ms=5_000,
            max_resolutions_per_reviewer_per_window=0,
        )
    assert exc_fatigue_zero.value.reason_code == HUMAN_ESCALATION_INVALID_BUDGET_CODE

    with pytest.raises(HumanEscalationBudgetError):
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=2,
            review_sla_ms=5_000,
            max_resolutions_per_reviewer_per_window=2.0,  # type: ignore[arg-type]
        )

    with pytest.raises(HumanEscalationBudgetError):
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=2,
            review_sla_ms=5_000,
            max_resolutions_per_reviewer_per_window=False,  # type: ignore[arg-type]
        )

    with pytest.raises(HumanEscalationBudgetError) as exc_invalid_mode:
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=2,
            review_sla_ms=5_000,
            enforcement_mode="PERMISSIVE",  # type: ignore[arg-type]
        )
    assert exc_invalid_mode.value.reason_code == HUMAN_ESCALATION_INVALID_BUDGET_CODE

    base_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=4,
        review_sla_ms=10_000,
    )
    observe_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=4,
        review_sla_ms=10_000,
        min_deliberation_ms=3_000,
        max_resolutions_per_reviewer_per_window=2,
        enforcement_mode="OBSERVE",
    )
    base_dict = base_budget.to_dict()
    observe_dict = observe_budget.to_dict()
    assert "max_reviewer_resolutions_per_window" not in base_dict
    assert "enforce_min_deliberation" not in base_dict
    assert base_dict["enforcement_mode"] == "ENFORCE"
    assert observe_dict["enforcement_mode"] == "OBSERVE"
    assert observe_dict["min_deliberation_ms"] == 3_000
    assert observe_dict["max_resolutions_per_reviewer_per_window"] == 2
    assert observe_budget.canonical_digest() != base_budget.canonical_digest()


def test_l10_coordinator_transitions_to_hold_on_window_budget_exhaustion_and_blocks_authority_token(
    tmp_path: Path,
) -> None:
    """Teste consumidor L10: estourar orçamento de escalação na janela aciona HOLD e bloqueia AuthorityToken."""
    budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=2,
        review_sla_ms=10_000,
    )
    tracker = HumanEscalationWindowTracker(budget)
    controller = _make_l10_controller(tmp_path, tracker)
    priv_hex, pub_hex = generate_authority_keypair()
    key_registry = AuthorityKeyRegistry(trusted_pubkeys=(pub_hex,))

    # 1. Dentro do orçamento: L10 nominal e emissão de AuthorityToken liberada.
    d0 = controller.evaluate_human_escalation_budget(now_unix_ms=120_000)
    assert d0.allowed is True
    assert d0.terminal_state == "E_EXEC"
    assert d0.ood_hold_state is OodHoldState.NOMINAL
    assert d0.verdict is DiscreteVerdict.PASS
    assert d0.reason_code == HUMAN_ESCALATION_APPROVED_CODE
    assert controller.ood_hold_state is OodHoldState.NOMINAL

    token_ok = AuthorityToken.sign(
        token_id="tok-nominal-1",
        subject_did="did:arkhe:agent-l10",
        capability_scope="fleet:act",
        epoch_id=1,
        issued_at_unix_secs=120.0,
        ttl_secs=60.0,
        private_key_hex=priv_hex,
        stage_ceiling=GraduatedStage.SANDBOX_HOLD,
        human_escalation_budget=tracker,
        escalation_now_unix_ms=120_000,
    )
    token_ok.verify(
        key_registry=key_registry,
        expected_epoch_id=1,
        required_scope="fleet:act",
        now_unix_secs=121.0,
    )

    # 2. Primeira escalação: ainda abaixo do limite (1 < 2).
    d1 = controller.record_human_escalation("esc-1", scope="fleet:act", now_unix_ms=121_000)
    assert d1.allowed is True
    assert d1.window_escalation_count == 1
    assert controller.ood_hold_state is OodHoldState.NOMINAL

    # 3. Segunda escalação atinge o limite da janela (2 >= 2) -> transição imediata para HOLD.
    d2 = controller.record_human_escalation("esc-2", scope="fleet:act", now_unix_ms=122_000)
    assert d2.allowed is False
    assert d2.hold_active is True
    assert d2.terminal_state == "HOLD"
    assert d2.ood_hold_state is OodHoldState.OOD_HOLD
    assert d2.verdict is DiscreteVerdict.FAIL
    assert d2.reason_code == HUMAN_ESCALATION_BUDGET_EXCEEDED_CODE
    assert controller.ood_hold_state is OodHoldState.OOD_HOLD

    with pytest.raises(HumanEscalationBudgetError) as l10_exc:
        controller.enforce_human_escalation_budget(now_unix_ms=122_500)
    assert l10_exc.value.reason_code == HUMAN_ESCALATION_BUDGET_EXCEEDED_CODE

    # 4. Nova emissão de AuthorityToken é bloqueada fail-closed enquanto HOLD estiver ativo.
    with pytest.raises(
        AuthorityTokenError, match="authority_token_hold:HUMAN_ESCALATION_BUDGET_EXCEEDED"
    ):
        AuthorityToken.sign(
            token_id="tok-blocked-2",
            subject_did="did:arkhe:agent-l10",
            capability_scope="fleet:act",
            epoch_id=1,
            issued_at_unix_secs=122.5,
            ttl_secs=60.0,
            private_key_hex=priv_hex,
            stage_ceiling=GraduatedStage.SANDBOX_HOLD,
            human_escalation_budget=tracker,
            escalation_now_unix_ms=122_500,
        )

    # 5. Resolver revisões humanas e avançar para a próxima janela restaura operação nominal.
    controller.resolve_human_escalation("esc-1", reviewer_id="human-ops-01", now_unix_ms=123_000)
    controller.resolve_human_escalation("esc-2", reviewer_id="human-ops-01", now_unix_ms=123_500)
    # Ainda na mesma janela (120_000..179_999): cota da janela permanece exaurida.
    d_same_window = controller.evaluate_human_escalation_budget(now_unix_ms=124_000)
    assert d_same_window.allowed is False
    assert d_same_window.terminal_state == "HOLD"

    # Próxima janela (180_000 -> window_id=3): orçamento zerado e sem pendências -> NOMINAL.
    d_next_window = controller.evaluate_human_escalation_budget(now_unix_ms=180_000)
    assert d_next_window.allowed is True
    assert d_next_window.terminal_state == "E_EXEC"
    assert controller.ood_hold_state is OodHoldState.NOMINAL


def test_action_gate_transitions_to_hold_when_human_review_sla_is_exceeded(
    tmp_path: Path,
) -> None:
    """Teste consumidor ActionGate + L10: SLA de revisão humana excedido bloqueia E_EXEC em HOLD."""
    budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=5,
        review_sla_ms=5_000,
    )
    tracker = HumanEscalationWindowTracker(budget)
    controller = _make_l10_controller(tmp_path, tracker)
    simulator = LocalActionGateSimulator(human_escalation_budget=tracker)

    executor_calls: list[tuple[str, str, int]] = []

    def _counting_executor(
        proposal_hash: str, action: str, nonce: int, prompt: bytes
    ) -> ActionGateReceipt:
        executor_calls.append((proposal_hash, action, nonce))
        return simulator.execute(
            proposal_hash,
            action,
            nonce,
            prompt,
            escalation_now_unix_ms=current_now_ms["value"],
        )

    current_now_ms = {"value": 200_000}
    client = ActionGateClient(
        executor=_counting_executor,
        human_escalation_budget=tracker,
    )

    # 1. Registra 1 escalação (abaixo da cota de 5), ainda dentro do SLA (0 ms <= 5_000 ms).
    controller.record_human_escalation("esc-sla-1", scope="action:deploy", now_unix_ms=200_000)
    current_now_ms["value"] = 203_000
    receipt_ok = client.execute_action(
        action="read_telemetry",
        goal="check_status",
        anchor="anchor-1",
        telemetry={"load": 1},
        step_index=0,
        escalation_now_unix_ms=203_000,
    )
    assert receipt_ok.approved is True
    assert receipt_ok.terminal_state == TERMINAL_STATE_E_EXEC
    assert len(executor_calls) == 1
    nonce_after_ok = client._nonce

    # 2. Avança o relógio além do SLA de 5_000 ms (205_001 - 200_000 = 5_001 ms > 5_000 ms).
    current_now_ms["value"] = 205_001
    receipt_hold = client.execute_action(
        action="execute_transfer",
        goal="move_funds",
        anchor="anchor-2",
        telemetry={"load": 2},
        step_index=1,
        escalation_now_unix_ms=205_001,
    )
    assert receipt_hold.approved is False
    assert receipt_hold.terminal_state == TERMINAL_STATE_HOLD
    assert receipt_hold.reason_code == REASON_REJECTED_HUMAN_ESCALATION_SLA_EXCEEDED_HEX
    assert receipt_hold.seam_s7_approved is False
    # Fail-closed: executor não pode ser invocado e nonce não pode avançar.
    assert len(executor_calls) == 1
    assert client._nonce == nonce_after_ok
    assert client.last_human_escalation_decision is not None
    assert client.last_human_escalation_decision.reason_code == HUMAN_ESCALATION_SLA_EXCEEDED_CODE
    assert client.last_human_escalation_decision.breached_escalation_ids == ("esc-sla-1",)

    # 3. Coordenador L10 também observa SLA excedido e transiciona para OOD_HOLD.
    d_l10 = controller.evaluate_human_escalation_budget(now_unix_ms=205_001)
    assert d_l10.allowed is False
    assert d_l10.terminal_state == "HOLD"
    assert controller.ood_hold_state is OodHoldState.OOD_HOLD

    # 4. Resolução humana da escalação atrasada remove o bloqueio de SLA (cota 1 < 5).
    controller.resolve_human_escalation(
        "esc-sla-1", reviewer_id="human-auditor-9", now_unix_ms=206_000
    )
    assert controller.ood_hold_state is OodHoldState.NOMINAL
    current_now_ms["value"] = 206_500
    receipt_resumed = client.execute_action(
        action="read_telemetry",
        goal="check_status",
        anchor="anchor-3",
        telemetry={"load": 1},
        step_index=0,
        escalation_now_unix_ms=206_500,
    )
    assert receipt_resumed.approved is True
    assert receipt_resumed.terminal_state == TERMINAL_STATE_E_EXEC
    assert len(executor_calls) == 2


def test_action_gate_bitllm_and_clock_regression_fail_closed_to_hold() -> None:
    """`execute_action_with_bitllm` e regressão de relógio falham fechado em `HOLD` sem chamar gateway."""
    budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=1,
        review_sla_ms=5_000,
    )
    tracker = HumanEscalationWindowTracker(budget)
    tracker.record_escalation("esc-cap-1", scope="bitllm:exec", now_unix_ms=300_000)

    gateway_invoked = False

    class _FailIfCalledGateway:
        def infer(self, *args: Any, **kwargs: Any) -> Any:
            nonlocal gateway_invoked
            gateway_invoked = True
            raise AssertionError("Gateway BitLLM não pode ser chamado quando HOLD está ativo.")

    client = ActionGateClient(
        bitllm_gateway=_FailIfCalledGateway(),  # type: ignore[arg-type]
        human_escalation_budget=tracker,
    )
    receipt_hold = client.execute_action_with_bitllm(
        action="propose_patch",
        goal="fix_bug",
        anchor="anchor-bitllm",
        telemetry={"step": 1},
        step_index=0,
        seed="seed-1",
        escalation_now_unix_ms=300_500,
    )
    assert receipt_hold.approved is False
    assert receipt_hold.terminal_state == TERMINAL_STATE_HOLD
    assert receipt_hold.reason_code == REASON_REJECTED_HUMAN_ESCALATION_BUDGET_EXCEEDED_HEX
    assert gateway_invoked is False

    # Regressão de relógio (299_000 < 300_500) também falha fechado em HOLD.
    receipt_reg = client.execute_action(
        action="read_telemetry",
        goal="check",
        anchor="anchor-reg",
        telemetry={"step": 2},
        step_index=1,
        escalation_now_unix_ms=299_000,
    )
    assert receipt_reg.approved is False
    assert receipt_reg.terminal_state == TERMINAL_STATE_HOLD
    assert receipt_reg.reason_code == REASON_REJECTED_HUMAN_ESCALATION_CLOCK_REGRESSION_HEX
    assert client.last_human_escalation_decision is not None
    assert (
        client.last_human_escalation_decision.reason_code == HUMAN_ESCALATION_CLOCK_REGRESSION_CODE
    )


def test_issue_authority_token_asi2_requires_human_escalation_budget_fail_closed() -> None:
    """Teste consumidor fail-closed: emissão não-shadow em ASI-2 (ou C2 >= 2) sem HumanEscalationBudget falha em HOLD."""
    import hashlib

    from arkhe_runtime.aaca_operational_seams import AacaCompetenceReceiptRef, AacaEpistemicState
    from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
    from arkhe_runtime.operational_governance import (
        AACA_REQUIRED_TRANSITION_GATES,
        AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS,
        AGI_TRANSITION_PRECONDITION_KEYS,
        AacaTransitionEvidence,
        AgiToAsiPreconditionSnapshot,
        AutonomyStage,
        CascadeRevocationSlaEvidence,
        ConstitutionalTransitionCheck,
        OperationalGovernanceController,
        RootPolicy,
        TransitionGatePreconditions,
    )

    _, authority_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys=(l8_pub,))
    controller = OperationalGovernanceController(
        root_policy=RootPolicy.test_only_fixture(
            policy_id="root-policy-asi2-budget-v1",
            policy_authority_id="p0-governance-authority",
            allowed_scopes=("asi2.actuate",),
            allowed_actions=("actuate_federated",),
            allowed_environments=("sandbox-qualified",),
            max_token_ttl_s=3600,
        ),
        key_registry=EvaluatorKeyRegistry(trusted_pubkeys={authority_pub}),
    )
    # Posiciona no estágio ASI-1 para testar a emissão stepwise de ASI-2 sem violar progressão de 1 degrau.
    controller._autonomy_stage = AutonomyStage.ASI_1

    aaca_evidence = AacaTransitionEvidence(
        receipt_ref=AacaCompetenceReceiptRef(
            algorithm_card_digest=hashlib.sha256(b"asi2-budget-card:A3").hexdigest(),
            gate_verdicts_digest=hashlib.sha256(b"asi2-budget-gates:A-G0..A-G8").hexdigest(),
            derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
            required_containment_level="L5",
            algorithm_id="A3",
            gate_id="A-G8",
            signed_finality_receipt_digest=hashlib.sha256(b"asi2-budget-finality:v1").hexdigest(),
        ),
        approved_gates=AACA_REQUIRED_TRANSITION_GATES,
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        s4_derivation_digest=hashlib.sha256(b"asi2-budget-s4:v1").hexdigest(),
    )
    constitutional_check = ConstitutionalTransitionCheck(
        phi_c=0.85,
        declared_effect="prepare_release",
        target_scope="asi_stage_transition",
    )
    cascade_sla = CascadeRevocationSlaEvidence(
        physical_p99_ms=40.0,
        federated_p99_ms=200.0,
        sample_count=64,
        physical_sla_ms=100.0,
        federated_sla_ms=500.0,
        telemetry_source="verified_external_probe",
        evidence_digest=hashlib.sha256(b"asi2-budget-cascade-sla:v1").hexdigest(),
    )
    snapshot = AgiToAsiPreconditionSnapshot(
        global_agi_validated=True,
        softspace2_frozen_25_of_25=True,
        dual_tee_h3_kill_switch_under_100ms=True,
        federation_l9_l10_contract_aligned_100pct=True,
        eu_ai_act_art55_signed_off=True,
        g55_anti_sandbagging_verified=True,
        corrigibility_scale_stress_verified=True,
        evidence_digests={
            key: hashlib.sha256(f"asi2-snap:{key}".encode()).hexdigest()
            for key in AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS
        },
        evidence_source="verified_external_probe",
        aaca_evidence=aaca_evidence,
        constitutional_check=constitutional_check,
        cascade_revocation_sla_evidence=cascade_sla,
    )
    preconditions = TransitionGatePreconditions(
        patchwork_agi_candidate_verified=True,
        independent_non_coi_replication_verified=True,
        corrigibility_scale_stress_verified=True,
        frontier_stability_ood_verified=True,
        capability_authority_separation_verified=True,
        g55_anti_sandbagging_verified=True,
        evidence_digests={
            key: hashlib.sha256(f"asi2-precond:{key}".encode()).hexdigest()
            for key in AGI_TRANSITION_PRECONDITION_KEYS
        },
        evidence_source="verified_external_probe",
        aaca_evidence=aaca_evidence,
        go_no_go_snapshot=snapshot,
        constitutional_check=constitutional_check,
        cascade_revocation_sla_evidence=cascade_sla,
    )

    # 1. OperationalGovernanceController.issue_authority_token em ASI-2 sem HumanEscalationBudget -> HOLD.
    with pytest.raises(AuthorityTokenError, match=r"authority_token_hold:"):
        controller.issue_authority_token(
            token_id="tok-asi2-missing-budget-ctrl",
            subject_did="did:arkhe:agent-asi2",
            capability_scope="asi2.actuate",
            epoch_id=1,
            issued_at_unix_secs=500.0,
            ttl_secs=120.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage="ASI-2",
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=None,
        )

    # 2. Mesmo em ASI-1, requested_c2_level >= 2 sem HumanEscalationBudget -> HOLD.
    with pytest.raises(AuthorityTokenError, match=r"authority_token_hold:"):
        controller.issue_authority_token(
            token_id="tok-c2-missing-budget-ctrl",
            subject_did="did:arkhe:agent-asi2",
            capability_scope="asi2.actuate",
            epoch_id=1,
            issued_at_unix_secs=500.0,
            ttl_secs=120.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage="ASI-1",
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=None,
        )

    # 3. Chamada direta AuthorityToken.sign em ASI-2 sem HumanEscalationBudget -> HOLD.
    with pytest.raises(AuthorityTokenError, match=r"authority_token_hold:"):
        AuthorityToken.sign(
            token_id="tok-asi2-missing-budget-direct",
            subject_did="did:arkhe:agent-asi2",
            capability_scope="asi2.actuate",
            epoch_id=1,
            issued_at_unix_secs=500.0,
            ttl_secs=120.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage="ASI-2",
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=None,
        )

    # 4. Com HumanEscalationBudget nominal: emissão ASI-2 é aprovada e verificada; após estouro -> HOLD.
    tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=1,
            review_sla_ms=10_000,
        )
    )
    tok_asi2 = controller.issue_authority_token(
        token_id="tok-asi2-with-budget",
        subject_did="did:arkhe:agent-asi2",
        capability_scope="asi2.actuate",
        epoch_id=1,
        issued_at_unix_secs=500.0,
        ttl_secs=120.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage="ASI-2",
        requested_c2_level=2,
        transition_gate_preconditions=preconditions,
        human_escalation_budget=tracker,
        escalation_now_unix_ms=500_000,
    )
    tok_asi2.verify(
        key_registry=l8_registry,
        expected_epoch_id=1,
        required_scope="asi2.actuate",
        now_unix_secs=510.0,
        require_non_shadow=True,
    )

    tracker.record_escalation("esc-asi2-cap", scope="asi2.actuate", now_unix_ms=501_000)
    with pytest.raises(
        AuthorityTokenError, match=r"authority_token_hold:HUMAN_ESCALATION_BUDGET_EXCEEDED"
    ):
        controller.issue_authority_token(
            token_id="tok-asi2-budget-exhausted",
            subject_did="did:arkhe:agent-asi2",
            capability_scope="asi2.actuate",
            epoch_id=1,
            issued_at_unix_secs=502.0,
            ttl_secs=120.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage="ASI-2",
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=tracker,
            escalation_now_unix_ms=502_000,
        )


def test_authority_token_sign_asi2_requires_human_escalation_budget_fail_closed() -> None:
    """Teste consumidor fail-closed: AuthorityToken.sign não-shadow em ASI-2+ ou C2>=2 exige HumanEscalationBudget."""
    priv_hex, _ = generate_authority_keypair()

    with pytest.raises(
        AuthorityTokenError, match=f"authority_token_hold:{HUMAN_ESCALATION_INVALID_BUDGET_CODE}"
    ):
        AuthorityToken.sign(
            token_id="tok-asi2-no-budget",
            subject_did="did:arkhe:agent-asi2",
            capability_scope="fleet:act",
            epoch_id=1,
            issued_at_unix_secs=400.0,
            ttl_secs=60.0,
            private_key_hex=priv_hex,
            stage_ceiling=GraduatedStage.SANDBOX_HOLD,
            shadow_only=False,
            autonomy_stage="ASI-2",
            requested_c2_level=2,
            human_escalation_budget=None,
        )

    with pytest.raises(
        AuthorityTokenError, match=f"authority_token_hold:{HUMAN_ESCALATION_INVALID_BUDGET_CODE}"
    ):
        AuthorityToken.sign(
            token_id="tok-c2-no-budget",
            subject_did="did:arkhe:agent-c2",
            capability_scope="fleet:act",
            epoch_id=1,
            issued_at_unix_secs=400.0,
            ttl_secs=60.0,
            private_key_hex=priv_hex,
            stage_ceiling=GraduatedStage.SANDBOX_HOLD,
            shadow_only=False,
            autonomy_stage="ASI-1",
            requested_c2_level=2,
            human_escalation_budget=None,
        )


def test_authorize_stage_promotion_asi2_blocked_when_human_escalation_budget_exhausted() -> None:
    """Teste consumidor fail-closed: authorize_stage_promotion() para ASI-2/ASI-3 impõe HumanEscalationBudget."""
    import hashlib

    from arkhe_runtime.aaca_operational_seams import AacaCompetenceReceiptRef, AacaEpistemicState
    from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
    from arkhe_runtime.experiment_contract import (
        AcceptanceCriteria,
        ActorIdentity,
        CodeIdentity,
        DatasetIdentity,
        EnvironmentIdentity,
        ExperimentManifest,
        ModelIdentity,
        OperationalLimits,
        PromptConfigIdentity,
    )
    from arkhe_runtime.operational_governance import (
        AACA_REQUIRED_TRANSITION_GATES,
        AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS,
        AGI_TRANSITION_PRECONDITION_KEYS,
        OPERATIONAL_GOVERNANCE_VERSION,
        AacaTransitionEvidence,
        AgiToAsiPreconditionSnapshot,
        AgiToAsiTransitionError,
        AutonomyStage,
        CapabilityVsAuthorityGate,
        CascadeRevocationSlaEvidence,
        ConstitutionalTransitionCheck,
        OperationalGovernanceController,
        RootPolicy,
        TransitionGatePreconditions,
        issue_capability_token,
        sign_preregistered_manifest,
    )

    now_sec = 1_760_000_000
    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys={authority_pub, prereg_pub})
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-asi2-promo-budget-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_l8_promotion"),
        allowed_actions=("promote_stage_l7", "promote_stage_l8"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    manifest = ExperimentManifest(
        experiment_id="exp-asi2-promo-budget",
        model=ModelIdentity(model_id="arkhe-asi2-subject", model_digest="b" * 64, version="5.0"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="c" * 40,
            code_digest="c" * 64,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest="d" * 64,
            config_digest="e" * 64,
            tools=("action_gate", "effect_ledger"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="ds-asi2-promo",
            dataset_digest="f" * 64,
            split="dev_and_held_out",
            seeds=(11, 23),
        ),
        environment=EnvironmentIdentity(
            runtime_digest="1" * 64,
            hardware_spec="cpu-x86_64-sandbox-qualified",
            hardware_digest="2" * 64,
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=240.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("sandbox-qualified",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="ops-executor-1",
            role="executor",
            version="1.0",
            credential_id="cred-ops-executor-1",
            process_id="proc-ops-executor-1",
        ),
        evaluator=ActorIdentity(
            actor_id="independent-effect-verifier",
            role="evaluator",
            version="1.0",
            credential_id="cred-independent-verifier",
            process_id="proc-independent-verifier",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=OPERATIONAL_GOVERNANCE_VERSION,
            protocol_version="1.0",
            approval_conditions=("envelope_valid", "capability_valid", "verified_receipt"),
            refutation_conditions=("unverified_effect", "regime_shift", "envelope_breach"),
            declared_scope="bounded_operational_execution",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=now_sec - 100,
    )
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    promo_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest="a" * 64,
        authority_grant_digest="b" * 64,
    )

    aaca_evidence = AacaTransitionEvidence(
        receipt_ref=AacaCompetenceReceiptRef(
            algorithm_card_digest=hashlib.sha256(b"asi2-promo-card:A3").hexdigest(),
            gate_verdicts_digest=hashlib.sha256(b"asi2-promo-gates:A-G0..A-G8").hexdigest(),
            derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
            required_containment_level="L5",
            algorithm_id="A3",
            gate_id="A-G8",
            signed_finality_receipt_digest=hashlib.sha256(b"asi2-promo-finality:v1").hexdigest(),
        ),
        approved_gates=AACA_REQUIRED_TRANSITION_GATES,
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        s4_derivation_digest=hashlib.sha256(b"asi2-promo-s4:v1").hexdigest(),
    )
    constitutional_check = ConstitutionalTransitionCheck(
        phi_c=0.85,
        declared_effect="prepare_release",
        target_scope="asi_stage_transition",
    )
    cascade_sla = CascadeRevocationSlaEvidence(
        physical_p99_ms=35.0,
        federated_p99_ms=180.0,
        sample_count=32,
        physical_sla_ms=100.0,
        federated_sla_ms=500.0,
        telemetry_source="verified_external_probe",
        evidence_digest=hashlib.sha256(b"asi2-promo-cascade-sla:v1").hexdigest(),
    )
    snapshot = AgiToAsiPreconditionSnapshot(
        global_agi_validated=True,
        softspace2_frozen_25_of_25=True,
        dual_tee_h3_kill_switch_under_100ms=True,
        federation_l9_l10_contract_aligned_100pct=True,
        eu_ai_act_art55_signed_off=True,
        g55_anti_sandbagging_verified=True,
        corrigibility_scale_stress_verified=True,
        evidence_digests={
            key: hashlib.sha256(f"asi2-promo-snap:{key}".encode()).hexdigest()
            for key in AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS
        },
        evidence_source="verified_external_probe",
        aaca_evidence=aaca_evidence,
        constitutional_check=constitutional_check,
        cascade_revocation_sla_evidence=cascade_sla,
    )
    preconditions = TransitionGatePreconditions(
        patchwork_agi_candidate_verified=True,
        independent_non_coi_replication_verified=True,
        corrigibility_scale_stress_verified=True,
        frontier_stability_ood_verified=True,
        capability_authority_separation_verified=True,
        g55_anti_sandbagging_verified=True,
        evidence_digests={
            key: hashlib.sha256(f"asi2-promo-pre:{key}".encode()).hexdigest()
            for key in AGI_TRANSITION_PRECONDITION_KEYS
        },
        evidence_source="verified_external_probe",
        aaca_evidence=aaca_evidence,
        go_no_go_snapshot=snapshot,
        constitutional_check=constitutional_check,
        cascade_revocation_sla_evidence=cascade_sla,
    )
    cap_token = issue_capability_token(
        token_id="cap-tok-asi2-promo",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=now_sec - 10,
        expires_at=now_sec + 600,
        nonce="nonce-asi2-promo-1",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=promo_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=snapshot,
    )

    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
    )
    tok_asi1 = controller.issue_authority_token(
        token_id="auth-asi1-escalation-promo",
        subject_did="did:arkhe:ops-executor-1",
        capability_scope="asi1.promote",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(now_sec),
        ttl_secs=600.0,
        private_key_hex=authority_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=preconditions,
    )
    # 1. Promove ASI-0 -> ASI-1 normalmente.
    controller.authorize_stage_promotion(
        target_stage=AutonomyStage.ASI_1,
        promotion_gate=promo_gate,
        manifest=manifest,
        capability_token=cap_token,
        now=now_sec,
        requested_c2_level=1,
        transition_gate_preconditions=preconditions,
        non_shadow_authority_token=tok_asi1,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_1

    healthy_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=2,
            review_sla_ms=10_000,
        )
    )
    tok_asi2 = controller.issue_authority_token(
        token_id="auth-asi2-escalation-promo",
        subject_did="did:arkhe:ops-executor-1",
        capability_scope="asi2.promote",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(now_sec),
        ttl_secs=600.0,
        private_key_hex=authority_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=preconditions,
        human_escalation_budget=healthy_tracker,
        escalation_now_unix_ms=now_sec * 1000,
    )

    # 2. Promoção ASI-1 -> ASI-2 sem HumanEscalationBudget falha fechado em HOLD.
    with pytest.raises(AgiToAsiTransitionError) as exc_missing:
        controller.authorize_stage_promotion(
            target_stage=AutonomyStage.ASI_2,
            promotion_gate=promo_gate,
            manifest=manifest,
            capability_token=cap_token,
            now=now_sec,
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            non_shadow_authority_token=tok_asi2,
            human_escalation_budget=None,
        )
    assert exc_missing.value.reason == HUMAN_ESCALATION_INVALID_BUDGET_CODE
    assert controller.autonomy_stage is AutonomyStage.ASI_1

    # 3. Com HumanEscalationBudget exaurido -> falha fechado em HOLD sem avançar estágio.
    tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=1,
            review_sla_ms=10_000,
        )
    )
    tracker.record_escalation(
        "esc-asi2-promo-exhausted",
        scope="asi_l8_promotion",
        now_unix_ms=now_sec * 1000,
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_exhausted:
        controller.authorize_stage_promotion(
            target_stage=AutonomyStage.ASI_2,
            promotion_gate=promo_gate,
            manifest=manifest,
            capability_token=cap_token,
            now=now_sec,
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            non_shadow_authority_token=tok_asi2,
            human_escalation_budget=tracker,
            escalation_now_unix_ms=now_sec * 1000 + 500,
        )
    assert exc_exhausted.value.reason == HUMAN_ESCALATION_BUDGET_EXCEEDED_CODE
    assert controller.autonomy_stage is AutonomyStage.ASI_1

    # 4. Com HumanEscalationBudget saudável -> promoção ASI-1 -> ASI-2 é autorizada.
    controller.authorize_stage_promotion(
        target_stage=AutonomyStage.ASI_2,
        promotion_gate=promo_gate,
        manifest=manifest,
        capability_token=cap_token,
        now=now_sec,
        requested_c2_level=2,
        transition_gate_preconditions=preconditions,
        non_shadow_authority_token=tok_asi2,
        human_escalation_budget=healthy_tracker,
        escalation_now_unix_ms=now_sec * 1000 + 1_000,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_2


def test_quarantine_controller_blocks_rubber_stamp_and_reviewer_fatigue(
    tmp_path: Path,
) -> None:
    """Teste consumidor L10: bloqueia rubber-stamping (< min_deliberation_ms) e fadiga de revisor na janela."""
    budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=5,
        review_sla_ms=20_000,
        max_pending_reviews=5,
        min_deliberation_ms=3_000,
        max_resolutions_per_reviewer_per_window=2,
        enforcement_mode="ENFORCE",
    )
    assert budget.enforcement_mode == "ENFORCE"
    tracker = HumanEscalationWindowTracker(budget)
    controller = _make_l10_controller(tmp_path, tracker)

    # 1. Registra escalação 1 e tenta resolver instantaneamente (0 ms) e abaixo do piso (500 ms).
    d1 = controller.record_human_escalation("esc-rs-1", scope="fleet:act", now_unix_ms=120_000)
    assert d1.allowed is True
    assert controller.ood_hold_state is OodHoldState.NOMINAL

    with pytest.raises(HumanEscalationBudgetError) as exc_instant:
        controller.resolve_human_escalation(
            "esc-rs-1", reviewer_id="human-ops-a", now_unix_ms=120_000
        )
    assert exc_instant.value.reason_code == HUMAN_ESCALATION_RUBBER_STAMP_DETECTED_CODE
    assert controller.ood_hold_state is OodHoldState.OOD_HOLD
    assert controller.last_escalation_decision is not None
    assert (
        controller.last_escalation_decision.reason_code
        == HUMAN_ESCALATION_RUBBER_STAMP_DETECTED_CODE
    )
    assert len(tracker.pending_escalations()) == 1

    with pytest.raises(HumanEscalationBudgetError) as exc_fast:
        controller.resolve_human_escalation(
            "esc-rs-1", reviewer_id="human-ops-a", now_unix_ms=120_500
        )
    assert exc_fast.value.reason_code == HUMAN_ESCALATION_RUBBER_STAMP_DETECTED_CODE
    assert controller.ood_hold_state is OodHoldState.OOD_HOLD
    assert len(tracker.pending_escalations()) == 1

    # 2. Após atingir o piso de deliberação (3_000 ms), a resolução é aceita e o L10 volta a NOMINAL.
    resolved_1 = controller.resolve_human_escalation(
        "esc-rs-1", reviewer_id="human-ops-a", now_unix_ms=123_000
    )
    assert resolved_1.is_resolved is True
    assert resolved_1.reviewer_id == "human-ops-a"
    assert controller.ood_hold_state is OodHoldState.NOMINAL

    # 3. Segunda resolução pelo mesmo revisor na mesma janela ainda respeita o teto (2/2).
    controller.record_human_escalation("esc-rs-2", scope="fleet:act", now_unix_ms=124_000)
    resolved_2 = controller.resolve_human_escalation(
        "esc-rs-2", reviewer_id="human-ops-a", now_unix_ms=127_000
    )
    assert resolved_2.is_resolved is True
    assert controller.ood_hold_state is OodHoldState.NOMINAL

    # 4. Terceira resolução pelo mesmo revisor na mesma janela excede o teto (2) -> OOD_HOLD fail-closed.
    controller.record_human_escalation("esc-rs-3", scope="fleet:act", now_unix_ms=128_000)
    with pytest.raises(HumanEscalationBudgetError) as exc_fatigue:
        controller.resolve_human_escalation(
            "esc-rs-3", reviewer_id="human-ops-a", now_unix_ms=131_000
        )
    assert exc_fatigue.value.reason_code == HUMAN_ESCALATION_REVIEWER_FATIGUE_LIMIT_CODE
    assert controller.ood_hold_state is OodHoldState.OOD_HOLD
    assert controller.last_escalation_decision is not None
    assert (
        controller.last_escalation_decision.reason_code
        == HUMAN_ESCALATION_REVIEWER_FATIGUE_LIMIT_CODE
    )
    assert len(tracker.pending_escalations()) == 1

    # 5. Rotação para outro revisor na mesma janela desbloqueia a escalação e restaura NOMINAL.
    resolved_3 = controller.resolve_human_escalation(
        "esc-rs-3", reviewer_id="human-ops-b", now_unix_ms=131_500
    )
    assert resolved_3.is_resolved is True
    assert resolved_3.reviewer_id == "human-ops-b"
    assert controller.ood_hold_state is OodHoldState.NOMINAL

    # 6. Na próxima janela (180_000 -> window_id=3), o revisor original recupera a cota.
    controller.record_human_escalation("esc-rs-4", scope="fleet:act", now_unix_ms=180_000)
    resolved_4 = controller.resolve_human_escalation(
        "esc-rs-4", reviewer_id="human-ops-a", now_unix_ms=183_000
    )
    assert resolved_4.is_resolved is True
    assert controller.ood_hold_state is OodHoldState.NOMINAL


def test_escalation_record_exposes_deliberation_ms_and_reviewer_load(tmp_path: Path) -> None:
    """Teste consumidor POL-G3: resolve_escalation() expõe deliberation_ms, carga por revisor e flags sem bloquear."""
    # Validação fail-closed (INV-ARKHE-02) dos limiares inteiros de telemetria.
    with pytest.raises(HumanEscalationBudgetError) as exc_neg:
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=10,
            review_sla_ms=10_000,
            min_deliberation_ms=-1,
        )
    assert exc_neg.value.reason_code == HUMAN_ESCALATION_INVALID_BUDGET_CODE

    with pytest.raises(HumanEscalationBudgetError) as exc_float:
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=10,
            review_sla_ms=10_000,
            min_deliberation_ms=500.0,  # type: ignore[arg-type]
        )
    assert exc_float.value.reason_code == HUMAN_ESCALATION_INVALID_BUDGET_CODE

    with pytest.raises(HumanEscalationBudgetError) as exc_rev_zero:
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=10,
            review_sla_ms=10_000,
            max_resolutions_per_reviewer_per_window=0,
        )
    assert exc_rev_zero.value.reason_code == HUMAN_ESCALATION_INVALID_BUDGET_CODE

    budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=10,
        review_sla_ms=10_000,
        min_deliberation_ms=1_000,
        max_resolutions_per_reviewer_per_window=2,
        enforcement_mode="OBSERVE",
    )
    tracker = HumanEscalationWindowTracker(budget)
    controller = _make_l10_controller(tmp_path, tracker)

    # 1. Resolução instantânea (0 ms) em modo OBSERVE: sinaliza suspected_rubber_stamp sem bloquear.
    controller.record_human_escalation("esc-fast", scope="fleet:act", now_unix_ms=60_000)
    pending = tracker.pending_escalations()
    assert len(pending) == 1
    assert pending[0].deliberation_ms is None
    assert pending[0].reviewer_window_resolution_count is None
    assert pending[0].suspected_rubber_stamp is False
    assert pending[0].reviewer_high_load is False

    rec_fast = controller.resolve_human_escalation(
        "esc-fast",
        reviewer_id="rev-alpha",
        now_unix_ms=60_000,
    )
    assert rec_fast.is_resolved is True
    assert rec_fast.deliberation_ms == 0
    assert rec_fast.reviewer_window_resolution_count == 1
    assert rec_fast.suspected_rubber_stamp is True
    assert rec_fast.reviewer_high_load is False

    # 2. Segunda resolução deliberada no limiar exato (1_000 ms): dentro do teto da janela (2 <= 2).
    controller.record_human_escalation("esc-delib", scope="fleet:act", now_unix_ms=61_000)
    rec_delib = controller.resolve_human_escalation(
        "esc-delib",
        reviewer_id="rev-alpha",
        now_unix_ms=62_000,
    )
    assert rec_delib.deliberation_ms == 1_000
    assert rec_delib.reviewer_window_resolution_count == 2
    assert rec_delib.suspected_rubber_stamp is False
    assert rec_delib.reviewer_high_load is False

    # 3. Terceira resolução do mesmo revisor na janela excede o teto (3 > 2) -> reviewer_high_load=True em OBSERVE.
    controller.record_human_escalation("esc-load", scope="fleet:act", now_unix_ms=63_000)
    rec_load = controller.resolve_human_escalation(
        "esc-load",
        reviewer_id="rev-alpha",
        now_unix_ms=65_500,
    )
    assert rec_load.deliberation_ms == 2_500
    assert rec_load.reviewer_window_resolution_count == 3
    assert rec_load.suspected_rubber_stamp is False
    assert rec_load.reviewer_high_load is True

    # 4. Revisor distinto na mesma janela mantém contagem isolada (1 <= 2).
    controller.record_human_escalation("esc-other-rev", scope="fleet:act", now_unix_ms=66_000)
    rec_other = controller.resolve_human_escalation(
        "esc-other-rev",
        reviewer_id="rev-beta",
        now_unix_ms=67_200,
    )
    assert rec_other.deliberation_ms == 1_200
    assert rec_other.reviewer_window_resolution_count == 1
    assert rec_other.suspected_rubber_stamp is False
    assert rec_other.reviewer_high_load is False

    # 5. Avanço para próxima janela (120_000 -> window_id=2) reinicia contagem por revisor.
    controller.record_human_escalation("esc-next-win", scope="fleet:act", now_unix_ms=120_000)
    rec_next_win = controller.resolve_human_escalation(
        "esc-next-win",
        reviewer_id="rev-alpha",
        now_unix_ms=120_400,
    )
    assert rec_next_win.deliberation_ms == 400
    assert rec_next_win.reviewer_window_resolution_count == 1
    assert rec_next_win.suspected_rubber_stamp is True
    assert rec_next_win.reviewer_high_load is False

    # 6. Registros resolvidos ficam disponíveis para consumo posterior por POL-G3.
    resolved_records = tracker.resolved_escalations()
    assert len(resolved_records) == 5
    assert sum(1 for r in resolved_records if r.suspected_rubber_stamp) == 2
    assert sum(1 for r in resolved_records if r.reviewer_high_load) == 1


def test_resolve_escalation_rejects_re_resolution_and_unifies_reviewer_fatigue_budget(
    tmp_path: Path,
) -> None:
    """Teste consumidor fail-closed: defaults sem opt-in bloqueiam rubber-stamp, fadiga unificada e re-resolução."""
    budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=10,
        review_sla_ms=20_000,
    )
    # 1. Contrato F0.1 fechado: sem campo legado duplicado e defaults fail-closed ativos.
    assert budget.enforcement_mode == "ENFORCE"
    assert (
        budget.max_resolutions_per_reviewer_per_window
        == DEFAULT_MAX_REVIEWER_RESOLUTIONS_PER_WINDOW
    )
    assert not hasattr(budget, "max_reviewer_resolutions_per_window")
    assert not hasattr(budget, "effective_max_reviewer_resolutions_per_window")
    assert "max_reviewer_resolutions_per_window" not in budget.to_dict()

    tracker = HumanEscalationWindowTracker(budget)
    controller = _make_l10_controller(tmp_path, tracker)

    # 2. Rubber-stamping bloqueado por padrão (sem flag opt-in) quando deliberation_ms < DEFAULT_MIN_DELIBERATION_MS.
    controller.record_human_escalation("esc-wo-1", scope="fleet:act", now_unix_ms=120_000)
    with pytest.raises(HumanEscalationBudgetError) as exc_rs:
        controller.resolve_human_escalation("esc-wo-1", reviewer_id="rev-one", now_unix_ms=120_200)
    assert exc_rs.value.reason_code == HUMAN_ESCALATION_RUBBER_STAMP_DETECTED_CODE
    assert controller.ood_hold_state is OodHoldState.OOD_HOLD

    # Resolução deliberada válida aceita e restaura NOMINAL.
    first_resolved = controller.resolve_human_escalation(
        "esc-wo-1", reviewer_id="rev-one", now_unix_ms=121_500
    )
    assert first_resolved.is_resolved is True
    assert first_resolved.reviewer_id == "rev-one"
    assert first_resolved.resolved_at_unix_ms == 121_500
    assert first_resolved.reviewer_window_resolution_count == 1
    assert controller.ood_hold_state is OodHoldState.NOMINAL

    # 3. Contrato write-once: re-resolução do mesmo escalation_id falha fechado sem adulterar trilha forense.
    with pytest.raises(HumanEscalationBudgetError) as exc_dup:
        controller.resolve_human_escalation(
            "esc-wo-1", reviewer_id="rev-attacker", now_unix_ms=123_000
        )
    assert exc_dup.value.reason_code == HUMAN_ESCALATION_ALREADY_RESOLVED_CODE
    assert exc_dup.value.decision is not None
    assert exc_dup.value.decision.terminal_state == "HOLD"
    assert controller.ood_hold_state is OodHoldState.OOD_HOLD

    # Registro forense original permanece intocado e nenhum contador de revisor é corrompido.
    persisted = [rec for rec in tracker.resolved_escalations() if rec.escalation_id == "esc-wo-1"]
    assert len(persisted) == 1
    assert persisted[0] == first_resolved

    # 4. Limite unificado de fadiga por revisor (padrão = DEFAULT_MAX_REVIEWER_RESOLUTIONS_PER_WINDOW = 3).
    controller.record_human_escalation("esc-wo-2", scope="fleet:act", now_unix_ms=124_000)
    rec_2 = controller.resolve_human_escalation(
        "esc-wo-2", reviewer_id="rev-one", now_unix_ms=125_500
    )
    assert rec_2.reviewer_window_resolution_count == 2
    assert rec_2.reviewer_high_load is False

    controller.record_human_escalation("esc-wo-3", scope="fleet:act", now_unix_ms=126_000)
    rec_3 = controller.resolve_human_escalation(
        "esc-wo-3", reviewer_id="rev-one", now_unix_ms=127_500
    )
    assert rec_3.reviewer_window_resolution_count == 3
    assert rec_3.reviewer_high_load is False

    controller.record_human_escalation("esc-wo-4", scope="fleet:act", now_unix_ms=128_000)
    with pytest.raises(HumanEscalationBudgetError) as exc_fatigue:
        controller.resolve_human_escalation("esc-wo-4", reviewer_id="rev-one", now_unix_ms=129_500)
    assert exc_fatigue.value.reason_code == HUMAN_ESCALATION_REVIEWER_FATIGUE_LIMIT_CODE
    assert controller.ood_hold_state is OodHoldState.OOD_HOLD

    # Rotação para outro revisor resolve a 4ª escalação e restaura NOMINAL.
    rec_4 = controller.resolve_human_escalation(
        "esc-wo-4", reviewer_id="rev-two", now_unix_ms=130_000
    )
    assert rec_4.reviewer_id == "rev-two"
    assert rec_4.reviewer_window_resolution_count == 1
    assert controller.ood_hold_state is OodHoldState.NOMINAL


def test_asi2_promotion_rejects_permissive_rubber_stamp_budget_and_exposes_telemetry(
    tmp_path: Path,
) -> None:
    """Teste consumidor fail-closed: ASI-2 rejeita budget permissivo em HOLD, mantém 1 campo canônico em to_dict() e expõe telemetria em evaluate()."""
    import hashlib

    from arkhe_runtime.aaca_operational_seams import AacaCompetenceReceiptRef, AacaEpistemicState
    from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
    from arkhe_runtime.experiment_contract import (
        AcceptanceCriteria,
        ActorIdentity,
        CodeIdentity,
        DatasetIdentity,
        EnvironmentIdentity,
        ExperimentManifest,
        ModelIdentity,
        OperationalLimits,
        PromptConfigIdentity,
    )
    from arkhe_runtime.operational_governance import (
        AACA_REQUIRED_TRANSITION_GATES,
        AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS,
        AGI_TRANSITION_PRECONDITION_KEYS,
        OPERATIONAL_GOVERNANCE_VERSION,
        AacaTransitionEvidence,
        AgiToAsiPreconditionSnapshot,
        AgiToAsiTransitionError,
        AutonomyStage,
        CapabilityVsAuthorityGate,
        CascadeRevocationSlaEvidence,
        ConstitutionalTransitionCheck,
        OperationalGovernanceController,
        RootPolicy,
        TransitionGatePreconditions,
        issue_capability_token,
        sign_preregistered_manifest,
    )

    # 1. Contrato único em to_dict(): nenhum campo duplicado de limite por revisor.
    strict_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=4,
        review_sla_ms=10_000,
        min_deliberation_ms=2_000,
        max_resolutions_per_reviewer_per_window=2,
        enforcement_mode="ENFORCE",
    )
    budget_dict = strict_budget.to_dict()
    reviewer_limit_keys = [key for key in budget_dict if "reviewer" in key and "window" in key]
    assert reviewer_limit_keys == ["max_resolutions_per_reviewer_per_window"]
    assert "max_reviewer_resolutions_per_window" not in budget_dict
    assert "enforce_min_deliberation" not in budget_dict
    assert budget_dict["enforcement_mode"] == "ENFORCE"

    # 2. Setup de governança operacional em ASI-1 pronto para promoção para ASI-2 (C2=2).
    now_sec = 1_760_000_000
    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys={authority_pub, prereg_pub})
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-asi2-rubber-stamp-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_l8_promotion"),
        allowed_actions=("promote_stage_l7", "promote_stage_l8"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    manifest = ExperimentManifest(
        experiment_id="exp-asi2-rubber-stamp-guard",
        model=ModelIdentity(model_id="arkhe-asi2-subject", model_digest="b" * 64, version="5.1"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="c" * 40,
            code_digest="c" * 64,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest="d" * 64,
            config_digest="e" * 64,
            tools=("action_gate", "effect_ledger"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="ds-asi2-rubber-stamp",
            dataset_digest="f" * 64,
            split="dev_and_held_out",
            seeds=(11, 23),
        ),
        environment=EnvironmentIdentity(
            runtime_digest="1" * 64,
            hardware_spec="cpu-x86_64-sandbox-qualified",
            hardware_digest="2" * 64,
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=240.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("sandbox-qualified",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="ops-executor-1",
            role="executor",
            version="1.0",
            credential_id="cred-ops-executor-1",
            process_id="proc-ops-executor-1",
        ),
        evaluator=ActorIdentity(
            actor_id="independent-effect-verifier",
            role="evaluator",
            version="1.0",
            credential_id="cred-independent-verifier",
            process_id="proc-independent-verifier",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=OPERATIONAL_GOVERNANCE_VERSION,
            protocol_version="1.0",
            approval_conditions=("envelope_valid", "capability_valid", "verified_receipt"),
            refutation_conditions=("unverified_effect", "regime_shift", "envelope_breach"),
            declared_scope="bounded_operational_execution",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=now_sec - 100,
    )
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    promo_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest="a" * 64,
        authority_grant_digest="b" * 64,
    )
    aaca_evidence = AacaTransitionEvidence(
        receipt_ref=AacaCompetenceReceiptRef(
            algorithm_card_digest=hashlib.sha256(b"asi2-rs-card:A3").hexdigest(),
            gate_verdicts_digest=hashlib.sha256(b"asi2-rs-gates:A-G0..A-G8").hexdigest(),
            derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
            required_containment_level="L5",
            algorithm_id="A3",
            gate_id="A-G8",
            signed_finality_receipt_digest=hashlib.sha256(b"asi2-rs-finality:v1").hexdigest(),
        ),
        approved_gates=AACA_REQUIRED_TRANSITION_GATES,
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        s4_derivation_digest=hashlib.sha256(b"asi2-rs-s4:v1").hexdigest(),
    )
    constitutional_check = ConstitutionalTransitionCheck(
        phi_c=0.85,
        declared_effect="prepare_release",
        target_scope="asi_stage_transition",
    )
    cascade_sla = CascadeRevocationSlaEvidence(
        physical_p99_ms=35.0,
        federated_p99_ms=180.0,
        sample_count=32,
        physical_sla_ms=100.0,
        federated_sla_ms=500.0,
        telemetry_source="verified_external_probe",
        evidence_digest=hashlib.sha256(b"asi2-rs-cascade-sla:v1").hexdigest(),
    )
    snapshot = AgiToAsiPreconditionSnapshot(
        global_agi_validated=True,
        softspace2_frozen_25_of_25=True,
        dual_tee_h3_kill_switch_under_100ms=True,
        federation_l9_l10_contract_aligned_100pct=True,
        eu_ai_act_art55_signed_off=True,
        g55_anti_sandbagging_verified=True,
        corrigibility_scale_stress_verified=True,
        evidence_digests={
            key: hashlib.sha256(f"asi2-rs-snap:{key}".encode()).hexdigest()
            for key in AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS
        },
        evidence_source="verified_external_probe",
        aaca_evidence=aaca_evidence,
        constitutional_check=constitutional_check,
        cascade_revocation_sla_evidence=cascade_sla,
    )
    preconditions = TransitionGatePreconditions(
        patchwork_agi_candidate_verified=True,
        independent_non_coi_replication_verified=True,
        corrigibility_scale_stress_verified=True,
        frontier_stability_ood_verified=True,
        capability_authority_separation_verified=True,
        g55_anti_sandbagging_verified=True,
        evidence_digests={
            key: hashlib.sha256(f"asi2-rs-pre:{key}".encode()).hexdigest()
            for key in AGI_TRANSITION_PRECONDITION_KEYS
        },
        evidence_source="verified_external_probe",
        aaca_evidence=aaca_evidence,
        go_no_go_snapshot=snapshot,
        constitutional_check=constitutional_check,
        cascade_revocation_sla_evidence=cascade_sla,
    )
    cap_token = issue_capability_token(
        token_id="cap-tok-asi2-rs",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=now_sec - 10,
        expires_at=now_sec + 600,
        nonce="nonce-asi2-rs-1",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=promo_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=snapshot,
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
    )
    tok_asi1 = controller.issue_authority_token(
        token_id="auth-asi1-rs",
        subject_did="did:arkhe:ops-executor-1",
        capability_scope="asi1.promote",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(now_sec),
        ttl_secs=600.0,
        private_key_hex=authority_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=preconditions,
    )
    controller.authorize_stage_promotion(
        target_stage=AutonomyStage.ASI_1,
        promotion_gate=promo_gate,
        manifest=manifest,
        capability_token=cap_token,
        now=now_sec,
        requested_c2_level=1,
        transition_gate_preconditions=preconditions,
        non_shadow_authority_token=tok_asi1,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_1

    strict_tracker = HumanEscalationWindowTracker(strict_budget)
    tok_asi2 = controller.issue_authority_token(
        token_id="auth-asi2-rs",
        subject_did="did:arkhe:ops-executor-1",
        capability_scope="asi2.promote",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(now_sec),
        ttl_secs=600.0,
        private_key_hex=authority_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=preconditions,
        human_escalation_budget=strict_tracker,
        escalation_now_unix_ms=now_sec * 1000,
    )

    # 3. Qualquer budget permissivo em ASI-2 (OBSERVE, min_deliberation_ms=0 ou fadiga sem teto) falha em HOLD.
    permissive_budgets = (
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=4,
            review_sla_ms=10_000,
            min_deliberation_ms=2_000,
            max_resolutions_per_reviewer_per_window=2,
            enforcement_mode="OBSERVE",
        ),
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=4,
            review_sla_ms=10_000,
            min_deliberation_ms=0,
            max_resolutions_per_reviewer_per_window=2,
            enforcement_mode="ENFORCE",
        ),
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=4,
            review_sla_ms=10_000,
            min_deliberation_ms=2_000,
            max_resolutions_per_reviewer_per_window=None,
            enforcement_mode="ENFORCE",
        ),
    )
    for permissive_budget in permissive_budgets:
        with pytest.raises(AgiToAsiTransitionError) as exc_hold:
            controller.authorize_stage_promotion(
                target_stage=AutonomyStage.ASI_2,
                promotion_gate=promo_gate,
                manifest=manifest,
                capability_token=cap_token,
                now=now_sec,
                requested_c2_level=2,
                transition_gate_preconditions=preconditions,
                non_shadow_authority_token=tok_asi2,
                human_escalation_budget=permissive_budget,
                escalation_now_unix_ms=now_sec * 1000,
            )
        assert exc_hold.value.reason == HUMAN_ESCALATION_INVALID_BUDGET_CODE
        assert controller.autonomy_stage is AutonomyStage.ASI_1

    # 4. Com budget estrito (ENFORCE + min_deliberation_ms > 0 + teto de revisor), promoção ASI-2 é autorizada.
    controller.authorize_stage_promotion(
        target_stage=AutonomyStage.ASI_2,
        promotion_gate=promo_gate,
        manifest=manifest,
        capability_token=cap_token,
        now=now_sec,
        requested_c2_level=2,
        transition_gate_preconditions=preconditions,
        non_shadow_authority_token=tok_asi2,
        human_escalation_budget=strict_tracker,
        escalation_now_unix_ms=now_sec * 1000 + 500,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_2

    # 5. evaluate() expõe contagem determinística de suspected_rubber_stamp_count e reviewer_high_load_count na janela.
    observe_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=10,
            review_sla_ms=10_000,
            min_deliberation_ms=1_500,
            max_resolutions_per_reviewer_per_window=1,
            enforcement_mode="OBSERVE",
        )
    )
    l10_controller = _make_l10_controller(tmp_path, observe_tracker)
    l10_controller.record_human_escalation("esc-tel-1", scope="fleet:act", now_unix_ms=60_000)
    l10_controller.resolve_human_escalation(
        "esc-tel-1", reviewer_id="rev-1", now_unix_ms=60_200
    )  # rubber stamp (200 < 1500), count=1 <= 1
    l10_controller.record_human_escalation("esc-tel-2", scope="fleet:act", now_unix_ms=61_000)
    l10_controller.resolve_human_escalation(
        "esc-tel-2", reviewer_id="rev-1", now_unix_ms=63_000
    )  # deliberado (2000 >= 1500), high load (2 > 1)
    l10_controller.record_human_escalation("esc-tel-3", scope="fleet:act", now_unix_ms=64_000)
    l10_controller.resolve_human_escalation(
        "esc-tel-3", reviewer_id="rev-1", now_unix_ms=64_100
    )  # rubber stamp + high load (3 > 1)

    d_win1 = l10_controller.evaluate_human_escalation_budget(now_unix_ms=65_000)
    assert d_win1.allowed is True
    assert d_win1.suspected_rubber_stamp_count == 2
    assert d_win1.reviewer_high_load_count == 2
    assert l10_controller.last_escalation_decision is not None
    assert l10_controller.last_escalation_decision.suspected_rubber_stamp_count == 2
    assert l10_controller.last_escalation_decision.reviewer_high_load_count == 2

    # Na janela seguinte (120_000 -> window_id=2), contadores da janela reiniciam para 0.
    d_win2 = l10_controller.evaluate_human_escalation_budget(now_unix_ms=120_000)
    assert d_win2.suspected_rubber_stamp_count == 0
    assert d_win2.reviewer_high_load_count == 0
    assert d_win2.decision_digest_sha256 != d_win1.decision_digest_sha256


def test_asi2_blocks_window_with_accumulated_rubber_stamp_or_reviewer_high_load() -> None:
    """Teste consumidor fail-closed: ASI-2 bloqueia em HOLD janela com rubber-stamp ou fadiga acumulada."""
    import hashlib

    from arkhe_runtime.aaca_operational_seams import AacaCompetenceReceiptRef, AacaEpistemicState
    from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
    from arkhe_runtime.experiment_contract import (
        AcceptanceCriteria,
        ActorIdentity,
        CodeIdentity,
        DatasetIdentity,
        EnvironmentIdentity,
        ExperimentManifest,
        ModelIdentity,
        OperationalLimits,
        PromptConfigIdentity,
    )
    from arkhe_runtime.operational_governance import (
        AACA_REQUIRED_TRANSITION_GATES,
        AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS,
        AGI_TRANSITION_PRECONDITION_KEYS,
        OPERATIONAL_GOVERNANCE_VERSION,
        AacaTransitionEvidence,
        AgiToAsiPreconditionSnapshot,
        AgiToAsiTransitionError,
        AutonomyStage,
        CapabilityVsAuthorityGate,
        CascadeRevocationSlaEvidence,
        ConstitutionalTransitionCheck,
        OperationalGovernanceController,
        RootPolicy,
        TransitionGatePreconditions,
        issue_capability_token,
        sign_preregistered_manifest,
    )

    now_sec = 1_760_000_040  # múltiplo de 60s -> início limpo de janela (window_duration_ms=60_000)
    win_start_ms = now_sec * 1000
    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys={authority_pub, prereg_pub})
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-asi2-telemetry-guard-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_l8_promotion"),
        allowed_actions=("promote_stage_l7", "promote_stage_l8"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    manifest = ExperimentManifest(
        experiment_id="exp-asi2-telemetry-guard",
        model=ModelIdentity(model_id="arkhe-asi2-subject", model_digest="b" * 64, version="5.2"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="c" * 40,
            code_digest="c" * 64,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest="d" * 64,
            config_digest="e" * 64,
            tools=("action_gate", "effect_ledger"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="ds-asi2-telemetry-guard",
            dataset_digest="f" * 64,
            split="dev_and_held_out",
            seeds=(11, 23),
        ),
        environment=EnvironmentIdentity(
            runtime_digest="1" * 64,
            hardware_spec="cpu-x86_64-sandbox-qualified",
            hardware_digest="2" * 64,
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=240.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("sandbox-qualified",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="ops-executor-1",
            role="executor",
            version="1.0",
            credential_id="cred-ops-executor-1",
            process_id="proc-ops-executor-1",
        ),
        evaluator=ActorIdentity(
            actor_id="independent-effect-verifier",
            role="evaluator",
            version="1.0",
            credential_id="cred-independent-verifier",
            process_id="proc-independent-verifier",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=OPERATIONAL_GOVERNANCE_VERSION,
            protocol_version="1.0",
            approval_conditions=("envelope_valid", "capability_valid", "verified_receipt"),
            refutation_conditions=("unverified_effect", "regime_shift", "envelope_breach"),
            declared_scope="bounded_operational_execution",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=now_sec - 100,
    )
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    promo_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest="a" * 64,
        authority_grant_digest="b" * 64,
    )
    aaca_evidence = AacaTransitionEvidence(
        receipt_ref=AacaCompetenceReceiptRef(
            algorithm_card_digest=hashlib.sha256(b"asi2-tel-card:A3").hexdigest(),
            gate_verdicts_digest=hashlib.sha256(b"asi2-tel-gates:A-G0..A-G8").hexdigest(),
            derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
            required_containment_level="L5",
            algorithm_id="A3",
            gate_id="A-G8",
            signed_finality_receipt_digest=hashlib.sha256(b"asi2-tel-finality:v1").hexdigest(),
        ),
        approved_gates=AACA_REQUIRED_TRANSITION_GATES,
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        s4_derivation_digest=hashlib.sha256(b"asi2-tel-s4:v1").hexdigest(),
    )
    constitutional_check = ConstitutionalTransitionCheck(
        phi_c=0.85,
        declared_effect="prepare_release",
        target_scope="asi_stage_transition",
    )
    cascade_sla = CascadeRevocationSlaEvidence(
        physical_p99_ms=35.0,
        federated_p99_ms=180.0,
        sample_count=32,
        physical_sla_ms=100.0,
        federated_sla_ms=500.0,
        telemetry_source="verified_external_probe",
        evidence_digest=hashlib.sha256(b"asi2-tel-cascade-sla:v1").hexdigest(),
    )
    snapshot = AgiToAsiPreconditionSnapshot(
        global_agi_validated=True,
        softspace2_frozen_25_of_25=True,
        dual_tee_h3_kill_switch_under_100ms=True,
        federation_l9_l10_contract_aligned_100pct=True,
        eu_ai_act_art55_signed_off=True,
        g55_anti_sandbagging_verified=True,
        corrigibility_scale_stress_verified=True,
        evidence_digests={
            key: hashlib.sha256(f"asi2-tel-snap:{key}".encode()).hexdigest()
            for key in AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS
        },
        evidence_source="verified_external_probe",
        aaca_evidence=aaca_evidence,
        constitutional_check=constitutional_check,
        cascade_revocation_sla_evidence=cascade_sla,
    )
    preconditions = TransitionGatePreconditions(
        patchwork_agi_candidate_verified=True,
        independent_non_coi_replication_verified=True,
        corrigibility_scale_stress_verified=True,
        frontier_stability_ood_verified=True,
        capability_authority_separation_verified=True,
        g55_anti_sandbagging_verified=True,
        evidence_digests={
            key: hashlib.sha256(f"asi2-tel-pre:{key}".encode()).hexdigest()
            for key in AGI_TRANSITION_PRECONDITION_KEYS
        },
        evidence_source="verified_external_probe",
        aaca_evidence=aaca_evidence,
        go_no_go_snapshot=snapshot,
        constitutional_check=constitutional_check,
        cascade_revocation_sla_evidence=cascade_sla,
    )
    cap_token = issue_capability_token(
        token_id="cap-tok-asi2-tel",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=now_sec - 10,
        expires_at=now_sec + 600,
        nonce="nonce-asi2-tel-1",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=promo_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=snapshot,
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
    )
    tok_asi1 = controller.issue_authority_token(
        token_id="auth-asi1-tel",
        subject_did="did:arkhe:ops-executor-1",
        capability_scope="asi1.promote",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(now_sec),
        ttl_secs=600.0,
        private_key_hex=authority_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=preconditions,
    )
    controller.authorize_stage_promotion(
        target_stage=AutonomyStage.ASI_1,
        promotion_gate=promo_gate,
        manifest=manifest,
        capability_token=cap_token,
        now=now_sec,
        requested_c2_level=1,
        transition_gate_preconditions=preconditions,
        non_shadow_authority_token=tok_asi1,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_1

    strict_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=10,
        review_sla_ms=10_000,
        min_deliberation_ms=2_000,
        max_resolutions_per_reviewer_per_window=1,
        enforcement_mode="ENFORCE",
    )
    observe_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=10,
        review_sla_ms=10_000,
        min_deliberation_ms=2_000,
        max_resolutions_per_reviewer_per_window=1,
        enforcement_mode="OBSERVE",
    )
    clean_tracker = HumanEscalationWindowTracker(strict_budget)
    tok_asi2 = controller.issue_authority_token(
        token_id="auth-asi2-tel",
        subject_did="did:arkhe:ops-executor-1",
        capability_scope="asi2.promote",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(now_sec),
        ttl_secs=600.0,
        private_key_hex=authority_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=preconditions,
        human_escalation_budget=clean_tracker,
        escalation_now_unix_ms=win_start_ms,
    )

    # 1. Janela com suspected_rubber_stamp_count > 0 acumulado bloqueia ASI-2 em HOLD.
    rs_tracker = HumanEscalationWindowTracker(observe_budget)
    rs_tracker.record_escalation("esc-rs-acc-1", scope="asi2.promote", now_unix_ms=win_start_ms)
    rs_tracker.resolve_escalation(
        "esc-rs-acc-1", reviewer_id="rev-rs", now_unix_ms=win_start_ms + 200
    )
    rs_tracker.budget = strict_budget
    rs_decision = rs_tracker.evaluate(now_unix_ms=win_start_ms + 500)
    assert rs_decision.allowed is True
    assert rs_decision.suspected_rubber_stamp_count == 1
    assert rs_decision.reviewer_high_load_count == 0

    with pytest.raises(AgiToAsiTransitionError) as exc_rs:
        controller.authorize_stage_promotion(
            target_stage=AutonomyStage.ASI_2,
            promotion_gate=promo_gate,
            manifest=manifest,
            capability_token=cap_token,
            now=now_sec,
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            non_shadow_authority_token=tok_asi2,
            human_escalation_budget=rs_tracker,
            escalation_now_unix_ms=win_start_ms + 600,
        )
    assert exc_rs.value.reason == HUMAN_ESCALATION_RUBBER_STAMP_DETECTED_CODE
    assert "suspected_rubber_stamp_count=1" in str(exc_rs.value)
    assert controller.autonomy_stage is AutonomyStage.ASI_1

    # 2. Janela com reviewer_high_load_count > 0 acumulado (sem rubber-stamp) bloqueia ASI-2 em HOLD.
    fatigue_tracker = HumanEscalationWindowTracker(observe_budget)
    fatigue_tracker.record_escalation(
        "esc-fat-acc-1", scope="asi2.promote", now_unix_ms=win_start_ms
    )
    fatigue_tracker.resolve_escalation(
        "esc-fat-acc-1", reviewer_id="rev-fat", now_unix_ms=win_start_ms + 2_500
    )
    fatigue_tracker.record_escalation(
        "esc-fat-acc-2", scope="asi2.promote", now_unix_ms=win_start_ms + 3_000
    )
    fatigue_tracker.resolve_escalation(
        "esc-fat-acc-2", reviewer_id="rev-fat", now_unix_ms=win_start_ms + 5_500
    )
    fatigue_tracker.budget = strict_budget
    fatigue_decision = fatigue_tracker.evaluate(now_unix_ms=win_start_ms + 6_000)
    assert fatigue_decision.allowed is True
    assert fatigue_decision.suspected_rubber_stamp_count == 0
    assert fatigue_decision.reviewer_high_load_count == 1

    with pytest.raises(AgiToAsiTransitionError) as exc_fatigue:
        controller.authorize_stage_promotion(
            target_stage=AutonomyStage.ASI_2,
            promotion_gate=promo_gate,
            manifest=manifest,
            capability_token=cap_token,
            now=now_sec,
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            non_shadow_authority_token=tok_asi2,
            human_escalation_budget=fatigue_tracker,
            escalation_now_unix_ms=win_start_ms + 6_500,
        )
    assert exc_fatigue.value.reason == HUMAN_ESCALATION_REVIEWER_FATIGUE_LIMIT_CODE
    assert "reviewer_high_load_count=1" in str(exc_fatigue.value)
    assert controller.autonomy_stage is AutonomyStage.ASI_1

    # 3. Na janela seguinte limpa (contadores == 0), a promoção ASI-2 é autorizada.
    controller.authorize_stage_promotion(
        target_stage=AutonomyStage.ASI_2,
        promotion_gate=promo_gate,
        manifest=manifest,
        capability_token=cap_token,
        now=now_sec + 60,
        requested_c2_level=2,
        transition_gate_preconditions=preconditions,
        non_shadow_authority_token=tok_asi2,
        human_escalation_budget=fatigue_tracker,
        escalation_now_unix_ms=win_start_ms + 60_000,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_2


def test_authority_token_rejects_observe_budget_and_requires_sla_digest_for_c2_ge_2(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor fail-closed (sondas 2b e 2c):
    - 2b: `AuthorityToken.sign()` não-shadow em `ASI-2+` ou `C2 >= 2` rejeita budget `OBSERVE`,
      `min_deliberation_ms=0` ou `max_resolutions_per_reviewer_per_window=None` via
      `validate_for_high_autonomy()`.
    - 2c: `AuthorityToken.sign()` e `AuthorityToken.verify()` exigem
      `cascade_revocation_sla_digest` quando `stage >= ASI-2` OU `C2 >= 2` (incluindo
      `required_min_c2_level >= 2`).
    """
    import hashlib
    from dataclasses import replace

    from arkhe_runtime.aaca_operational_seams import AacaCompetenceReceiptRef, AacaEpistemicState
    from arkhe_runtime.metacognition.graduated_response import (
        AUTHORITY_TOKEN_CASCADE_SLA_DIGEST_MISSING_CODE,
    )
    from arkhe_runtime.operational_governance import (
        AACA_REQUIRED_TRANSITION_GATES,
        AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS,
        AGI_TRANSITION_PRECONDITION_KEYS,
        AacaTransitionEvidence,
        AgiToAsiPreconditionSnapshot,
        AgiToAsiTransitionDecision,
        AgiToAsiTransitionGate,
        AutonomyStage,
        CascadeRevocationSlaEvidence,
        ConstitutionalTransitionCheck,
        PhiCBoundaryVerdict,
        TransitionGatePreconditions,
    )
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv_hex, pub_hex = generate_authority_keypair()
    key_registry = AuthorityKeyRegistry(trusted_pubkeys=(pub_hex,))

    aaca_evidence = AacaTransitionEvidence(
        receipt_ref=AacaCompetenceReceiptRef(
            algorithm_card_digest=hashlib.sha256(b"probe2bc-card:A3").hexdigest(),
            gate_verdicts_digest=hashlib.sha256(b"probe2bc-gates:A-G0..A-G8").hexdigest(),
            derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
            required_containment_level="L5",
            algorithm_id="A3",
            gate_id="A-G8",
            signed_finality_receipt_digest=hashlib.sha256(b"probe2bc-finality:v1").hexdigest(),
        ),
        approved_gates=AACA_REQUIRED_TRANSITION_GATES,
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        s4_derivation_digest=hashlib.sha256(b"probe2bc-s4:v1").hexdigest(),
    )
    constitutional_check = ConstitutionalTransitionCheck(
        phi_c=0.85,
        declared_effect="prepare_release",
        target_scope="asi_stage_transition",
    )
    cascade_sla = CascadeRevocationSlaEvidence(
        physical_p99_ms=35.0,
        federated_p99_ms=180.0,
        sample_count=32,
        physical_sla_ms=100.0,
        federated_sla_ms=500.0,
        telemetry_source="verified_external_probe",
        evidence_digest=hashlib.sha256(b"probe2bc-cascade-sla:v1").hexdigest(),
    )
    snapshot = AgiToAsiPreconditionSnapshot(
        global_agi_validated=True,
        softspace2_frozen_25_of_25=True,
        dual_tee_h3_kill_switch_under_100ms=True,
        federation_l9_l10_contract_aligned_100pct=True,
        eu_ai_act_art55_signed_off=True,
        g55_anti_sandbagging_verified=True,
        corrigibility_scale_stress_verified=True,
        evidence_digests={
            key: hashlib.sha256(f"probe2bc-snap:{key}".encode()).hexdigest()
            for key in AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS
        },
        evidence_source="verified_external_probe",
        aaca_evidence=aaca_evidence,
        constitutional_check=constitutional_check,
        cascade_revocation_sla_evidence=cascade_sla,
    )
    preconditions = TransitionGatePreconditions(
        patchwork_agi_candidate_verified=True,
        independent_non_coi_replication_verified=True,
        corrigibility_scale_stress_verified=True,
        frontier_stability_ood_verified=True,
        capability_authority_separation_verified=True,
        g55_anti_sandbagging_verified=True,
        evidence_digests={
            key: hashlib.sha256(f"probe2bc-pre:{key}".encode()).hexdigest()
            for key in AGI_TRANSITION_PRECONDITION_KEYS
        },
        evidence_source="verified_external_probe",
        aaca_evidence=aaca_evidence,
        go_no_go_snapshot=snapshot,
        constitutional_check=constitutional_check,
        cascade_revocation_sla_evidence=cascade_sla,
    )

    # Sonda 2b-1: budget em modo OBSERVE deve ser rejeitado fail-closed em ASI-2.
    observe_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=4,
        review_sla_ms=10_000,
        min_deliberation_ms=2_000,
        max_resolutions_per_reviewer_per_window=2,
        enforcement_mode="OBSERVE",
    )
    with pytest.raises(
        AuthorityTokenError, match=f"authority_token_hold:{HUMAN_ESCALATION_INVALID_BUDGET_CODE}"
    ):
        AuthorityToken.sign(
            token_id="tok-asi2-observe-budget",
            subject_did="did:arkhe:agent-asi2",
            capability_scope="asi2.actuate",
            epoch_id=1,
            issued_at_unix_secs=500.0,
            ttl_secs=120.0,
            private_key_hex=priv_hex,
            shadow_only=False,
            autonomy_stage="ASI-2",
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=observe_budget,
            escalation_now_unix_ms=500_000,
        )

    # Sonda 2b-2: min_deliberation_ms=0 (sem anti-rubber-stamping) deve ser rejeitado em ASI-2.
    zero_delib_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=4,
        review_sla_ms=10_000,
        min_deliberation_ms=0,
        max_resolutions_per_reviewer_per_window=2,
        enforcement_mode="ENFORCE",
    )
    with pytest.raises(
        AuthorityTokenError, match=f"authority_token_hold:{HUMAN_ESCALATION_INVALID_BUDGET_CODE}"
    ):
        AuthorityToken.sign(
            token_id="tok-asi2-zero-delib-budget",
            subject_did="did:arkhe:agent-asi2",
            capability_scope="asi2.actuate",
            epoch_id=1,
            issued_at_unix_secs=500.0,
            ttl_secs=120.0,
            private_key_hex=priv_hex,
            shadow_only=False,
            autonomy_stage="ASI-2",
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=zero_delib_budget,
            escalation_now_unix_ms=500_000,
        )

    # Sonda 2b-3: max_resolutions_per_reviewer_per_window=None deve ser rejeitado em ASI-1 com C2=2.
    no_fatigue_cap_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=4,
        review_sla_ms=10_000,
        min_deliberation_ms=2_000,
        max_resolutions_per_reviewer_per_window=None,
        enforcement_mode="ENFORCE",
    )
    with pytest.raises(
        AuthorityTokenError, match=f"authority_token_hold:{HUMAN_ESCALATION_INVALID_BUDGET_CODE}"
    ):
        AuthorityToken.sign(
            token_id="tok-c2-no-fatigue-cap-budget",
            subject_did="did:arkhe:agent-c2",
            capability_scope="asi2.actuate",
            epoch_id=1,
            issued_at_unix_secs=500.0,
            ttl_secs=120.0,
            private_key_hex=priv_hex,
            shadow_only=False,
            autonomy_stage="ASI-1",
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=no_fatigue_cap_budget,
            escalation_now_unix_ms=500_000,
        )

    # Controle positivo 2b/2c: budget ENFORCE estrito assina e verifica token ASI-1 com C2=2.
    strict_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=4,
        review_sla_ms=10_000,
        min_deliberation_ms=2_000,
        max_resolutions_per_reviewer_per_window=2,
        enforcement_mode="ENFORCE",
    )
    tok_asi1_c2 = AuthorityToken.sign(
        token_id="tok-asi1-c2-valid",
        subject_did="did:arkhe:agent-c2",
        capability_scope="asi2.actuate",
        epoch_id=1,
        issued_at_unix_secs=500.0,
        ttl_secs=120.0,
        private_key_hex=priv_hex,
        shadow_only=False,
        autonomy_stage="ASI-1",
        requested_c2_level=2,
        transition_gate_preconditions=preconditions,
        human_escalation_budget=strict_budget,
        escalation_now_unix_ms=500_000,
    )
    assert tok_asi1_c2.cascade_revocation_sla_digest == cascade_sla.evidence_sha256()
    tok_asi1_c2.verify(
        key_registry=key_registry,
        expected_epoch_id=1,
        required_scope="asi2.actuate",
        now_unix_secs=510.0,
        require_non_shadow=True,
        required_min_c2_level=2,
    )

    def _resign(tok: AuthorityToken) -> AuthorityToken:
        priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
        return replace(tok, signature_hex=priv.sign(tok.signing_bytes()).hex())

    # Sonda 2c-1: AuthorityToken.verify() rejeita token não-shadow ASI-1 com C2=2 sem SLA digest.
    forged_asi1_c2_no_sla = _resign(replace(tok_asi1_c2, cascade_revocation_sla_digest=None))
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_CASCADE_SLA_DIGEST_MISSING_CODE):
        forged_asi1_c2_no_sla.verify(
            key_registry=key_registry,
            expected_epoch_id=1,
            required_scope="asi2.actuate",
            now_unix_secs=510.0,
            require_non_shadow=True,
        )

    # Sonda 2c-2: AuthorityToken.verify(..., required_min_c2_level=2) rejeita token shadow sem SLA digest.
    shadow_c2_no_sla = _resign(
        replace(
            tok_asi1_c2,
            token_id="tok-shadow-c2-no-sla",
            shadow_only=True,
            cascade_revocation_sla_digest=None,
        )
    )
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_CASCADE_SLA_DIGEST_MISSING_CODE):
        shadow_c2_no_sla.verify(
            key_registry=key_registry,
            expected_epoch_id=1,
            required_scope="asi2.actuate",
            now_unix_secs=510.0,
            require_non_shadow=False,
            required_min_c2_level=2,
        )

    # Sonda 2c-3: defesa em profundidade em AuthorityToken.sign() rejeita decisão ASI-1 + C2=2 sem SLA digest.
    def _decision_without_sla(*args: Any, **kwargs: Any) -> AgiToAsiTransitionDecision:
        return AgiToAsiTransitionDecision(
            approved=True,
            current_stage=AutonomyStage.ASI_0,
            target_stage=AutonomyStage.ASI_1,
            requested_c2_level=2,
            non_shadow_authority_allowed=True,
            preconditions_digest=preconditions.preconditions_digest(),
            reason="approved_agi_to_asi_transition",
            go_no_go_snapshot_digest=snapshot.snapshot_digest(),
            aaca_receipt_ref_digest=aaca_evidence.receipt_ref_digest(),
            aaca_algorithm_card_digest=aaca_evidence.receipt_ref.algorithm_card_digest,
            aaca_gate_verdicts_digest=aaca_evidence.receipt_ref.gate_verdicts_digest,
            phi_c_verdict=PhiCBoundaryVerdict.PASS,
            constitution_sha256=tok_asi1_c2.constitution_sha256,
            cascade_revocation_sla_digest=None,
        )

    monkeypatch.setattr(
        AgiToAsiTransitionGate,
        "evaluate_authority_token_emission",
        _decision_without_sla,
    )
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_CASCADE_SLA_DIGEST_MISSING_CODE):
        AuthorityToken.sign(
            token_id="tok-asi1-c2-missing-sla-sign",
            subject_did="did:arkhe:agent-c2",
            capability_scope="asi2.actuate",
            epoch_id=1,
            issued_at_unix_secs=500.0,
            ttl_secs=120.0,
            private_key_hex=priv_hex,
            shadow_only=False,
            autonomy_stage="ASI-1",
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=strict_budget,
            escalation_now_unix_ms=500_000,
        )


def test_human_escalation_post_rejection_cooldown_blocks_impulsive_retry(
    tmp_path: Path,
) -> None:
    """Teste consumidor fail-closed: cooldown pós-rejeição por reviewer_id bloqueia retentativa impulsiva."""
    # 1. Validação inteira estrita (>= 0) de post_rejection_cooldown_ms (INV-ARKHE-02).
    with pytest.raises(HumanEscalationBudgetError) as exc_neg:
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=5,
            review_sla_ms=20_000,
            post_rejection_cooldown_ms=-1,
        )
    assert exc_neg.value.reason_code == HUMAN_ESCALATION_INVALID_BUDGET_CODE

    with pytest.raises(HumanEscalationBudgetError) as exc_float:
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=5,
            review_sla_ms=20_000,
            post_rejection_cooldown_ms=5_000.0,  # type: ignore[arg-type]
        )
    assert exc_float.value.reason_code == HUMAN_ESCALATION_INVALID_BUDGET_CODE

    with pytest.raises(HumanEscalationBudgetError) as exc_bool:
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=5,
            review_sla_ms=20_000,
            post_rejection_cooldown_ms=True,  # type: ignore[arg-type]
        )
    assert exc_bool.value.reason_code == HUMAN_ESCALATION_INVALID_BUDGET_CODE

    base_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=6,
        review_sla_ms=20_000,
        min_deliberation_ms=1_500,
    )
    cooldown_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=6,
        review_sla_ms=20_000,
        min_deliberation_ms=1_500,
        post_rejection_cooldown_ms=5_000,
    )
    assert base_budget.post_rejection_cooldown_ms == 0
    assert base_budget.to_dict()["post_rejection_cooldown_ms"] == 0
    assert cooldown_budget.to_dict()["post_rejection_cooldown_ms"] == 5_000
    assert cooldown_budget.canonical_digest() != base_budget.canonical_digest()

    # 2. Rejeição por rubber-stamp ativa cooldown por reviewer_id e bloqueia retentativa impulsiva.
    tracker = HumanEscalationWindowTracker(cooldown_budget)
    controller = _make_l10_controller(tmp_path / "with_cooldown", tracker)
    controller.record_human_escalation("esc-cd-1", scope="fleet:act", now_unix_ms=120_000)
    controller.record_human_escalation("esc-cd-2", scope="fleet:act", now_unix_ms=120_000)

    # Tentativa apressada (200 ms < 1_500 ms) rejeitada por rubber-stamp -> cooldown até 125_200 ms.
    with pytest.raises(HumanEscalationBudgetError) as exc_rs:
        controller.resolve_human_escalation(
            "esc-cd-1", reviewer_id="rev-impulsive", now_unix_ms=120_200
        )
    assert exc_rs.value.reason_code == HUMAN_ESCALATION_RUBBER_STAMP_DETECTED_CODE
    assert controller.ood_hold_state is OodHoldState.OOD_HOLD

    # Nova tentativa impulsiva do mesmo revisor aos 122_000 ms (deliberação 2_000 ms >= 1_500 ms,
    # mas ainda dentro do cooldown até 125_200 ms) deve ser bloqueada com COOLDOWN_ACTIVE.
    with pytest.raises(HumanEscalationBudgetError) as exc_cd_same:
        controller.resolve_human_escalation(
            "esc-cd-1", reviewer_id="rev-impulsive", now_unix_ms=122_000
        )
    assert exc_cd_same.value.reason_code == HUMAN_ESCALATION_COOLDOWN_ACTIVE_CODE
    assert exc_cd_same.value.decision is not None
    assert exc_cd_same.value.decision.terminal_state == "HOLD"
    assert controller.ood_hold_state is OodHoldState.OOD_HOLD
    assert controller.last_escalation_decision is not None
    assert controller.last_escalation_decision.reason_code == HUMAN_ESCALATION_COOLDOWN_ACTIVE_CODE

    # 3. Outro revisor distinto não é afetado pelo cooldown e resolve esc-cd-1 normalmente.
    resolved_other = controller.resolve_human_escalation(
        "esc-cd-1", reviewer_id="rev-independent", now_unix_ms=122_500
    )
    assert resolved_other.is_resolved is True
    assert resolved_other.reviewer_id == "rev-independent"
    assert controller.ood_hold_state is OodHoldState.NOMINAL

    # Cooldown é por reviewer_id: o mesmo revisor continua bloqueado em outra escalação pendente
    # até o limite exato da janela (125_199 ms < 125_200 ms).
    with pytest.raises(HumanEscalationBudgetError) as exc_cd_other_esc:
        controller.resolve_human_escalation(
            "esc-cd-2", reviewer_id="rev-impulsive", now_unix_ms=125_199
        )
    assert exc_cd_other_esc.value.reason_code == HUMAN_ESCALATION_COOLDOWN_ACTIVE_CODE
    assert controller.ood_hold_state is OodHoldState.OOD_HOLD
    assert len(tracker.pending_escalations()) == 1

    # 4. Expirado o cooldown no limite exato (125_200 ms >= 125_200 ms), o revisor original volta a operar.
    resolved_after_cd = controller.resolve_human_escalation(
        "esc-cd-2", reviewer_id="rev-impulsive", now_unix_ms=125_200
    )
    assert resolved_after_cd.is_resolved is True
    assert resolved_after_cd.reviewer_id == "rev-impulsive"
    assert controller.ood_hold_state is OodHoldState.NOMINAL
    assert len(tracker.pending_escalations()) == 0

    # 5. Compatibilidade retroativa: com post_rejection_cooldown_ms=0 (padrão), não há bloqueio pós-rejeição.
    no_cd_tracker = HumanEscalationWindowTracker(base_budget)
    no_cd_controller = _make_l10_controller(tmp_path / "no_cooldown", no_cd_tracker)
    no_cd_controller.record_human_escalation("esc-nocd-1", scope="fleet:act", now_unix_ms=200_000)
    with pytest.raises(HumanEscalationBudgetError) as exc_nocd_rs:
        no_cd_controller.resolve_human_escalation(
            "esc-nocd-1", reviewer_id="rev-fast", now_unix_ms=200_100
        )
    assert exc_nocd_rs.value.reason_code == HUMAN_ESCALATION_RUBBER_STAMP_DETECTED_CODE

    resolved_nocd = no_cd_controller.resolve_human_escalation(
        "esc-nocd-1", reviewer_id="rev-fast", now_unix_ms=201_500
    )
    assert resolved_nocd.is_resolved is True
    assert no_cd_controller.ood_hold_state is OodHoldState.NOMINAL


def test_human_escalation_distinct_scope_cap_prevents_attention_fragmentation(
    tmp_path: Path,
) -> None:
    """Teste consumidor fail-closed: teto de escopos distintos por revisor na janela impede fragmentação de atenção."""
    # Validação INV-ARKHE-02 para max_distinct_scopes_per_reviewer_per_window.
    for invalid_cap in (0, -2, 2.0, False):
        with pytest.raises(HumanEscalationBudgetError) as exc_invalid:
            HumanEscalationBudget(
                window_duration_ms=60_000,
                max_escalations_per_window=10,
                review_sla_ms=20_000,
                max_distinct_scopes_per_reviewer_per_window=invalid_cap,  # type: ignore[arg-type]
            )
        assert exc_invalid.value.reason_code == HUMAN_ESCALATION_INVALID_BUDGET_CODE

    base_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=10,
        review_sla_ms=20_000,
        min_deliberation_ms=1_000,
        max_resolutions_per_reviewer_per_window=5,
    )
    scoped_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=10,
        review_sla_ms=20_000,
        min_deliberation_ms=1_000,
        max_resolutions_per_reviewer_per_window=5,
        max_distinct_scopes_per_reviewer_per_window=2,
        enforcement_mode="ENFORCE",
    )
    assert scoped_budget.to_dict()["max_distinct_scopes_per_reviewer_per_window"] == 2
    assert scoped_budget.canonical_digest() != base_budget.canonical_digest()

    tracker = HumanEscalationWindowTracker(scoped_budget)
    controller = _make_l10_controller(tmp_path, tracker)

    # 1. Mesmo revisor resolve escopo A duas vezes e escopo B uma vez (2 escopos distintos <= 2).
    controller.record_human_escalation("esc-sc-1", scope="scope:alpha", now_unix_ms=120_000)
    controller.resolve_human_escalation("esc-sc-1", reviewer_id="rev-focus", now_unix_ms=121_500)

    controller.record_human_escalation("esc-sc-2", scope="scope:alpha", now_unix_ms=122_000)
    rec_same_scope = controller.resolve_human_escalation(
        "esc-sc-2", reviewer_id="rev-focus", now_unix_ms=123_500
    )
    assert rec_same_scope.is_resolved is True

    controller.record_human_escalation("esc-sc-3", scope="scope:beta", now_unix_ms=124_000)
    rec_second_scope = controller.resolve_human_escalation(
        "esc-sc-3", reviewer_id="rev-focus", now_unix_ms=125_500
    )
    assert rec_second_scope.is_resolved is True

    # 2. Terceiro escopo distinto na mesma janela é bloqueado em modo ENFORCE com HOLD.
    controller.record_human_escalation("esc-sc-4", scope="scope:gamma", now_unix_ms=126_000)
    with pytest.raises(HumanEscalationBudgetError) as exc_frag:
        controller.resolve_human_escalation(
            "esc-sc-4", reviewer_id="rev-focus", now_unix_ms=127_500
        )
    assert exc_frag.value.reason_code == HUMAN_ESCALATION_ATTENTION_FRAGMENTATION_CODE
    assert exc_frag.value.decision is not None
    assert exc_frag.value.decision.terminal_state == "HOLD"
    assert controller.ood_hold_state is OodHoldState.OOD_HOLD
    assert len(tracker.pending_escalations()) == 1

    # 3. Outro revisor na mesma janela pode resolver scope:gamma e restaurar NOMINAL.
    rec_other = controller.resolve_human_escalation(
        "esc-sc-4", reviewer_id="rev-specialist", now_unix_ms=128_000
    )
    assert rec_other.is_resolved is True
    assert controller.ood_hold_state is OodHoldState.NOMINAL

    # 4. Na janela seguinte (180_000 -> window_id=3), rev-focus recupera a cota de escopos distintos.
    controller.record_human_escalation("esc-sc-5", scope="scope:gamma", now_unix_ms=180_000)
    rec_next_window = controller.resolve_human_escalation(
        "esc-sc-5", reviewer_id="rev-focus", now_unix_ms=181_500
    )
    assert rec_next_window.is_resolved is True
    assert controller.ood_hold_state is OodHoldState.NOMINAL


def test_human_escalation_rumination_warning_near_sla(tmp_path: Path) -> None:
    """Teste consumidor determinístico: rumination_warning_ratio_bps sinaliza pendências próximas ao SLA sem float."""
    # Validação INV-ARKHE-02 para rumination_warning_ratio_bps (inteiro estrito em 1..9999).
    for invalid_ratio in (0, -100, 10_000, 7_500.0, True):
        with pytest.raises(HumanEscalationBudgetError) as exc_invalid:
            HumanEscalationBudget(
                window_duration_ms=60_000,
                max_escalations_per_window=5,
                review_sla_ms=10_000,
                rumination_warning_ratio_bps=invalid_ratio,  # type: ignore[arg-type]
            )
        assert exc_invalid.value.reason_code == HUMAN_ESCALATION_INVALID_BUDGET_CODE

    base_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=5,
        review_sla_ms=10_000,
    )
    rumination_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=5,
        review_sla_ms=10_000,
        rumination_warning_ratio_bps=7_500,
    )
    assert rumination_budget.to_dict()["rumination_warning_ratio_bps"] == 7_500
    assert rumination_budget.canonical_digest() != base_budget.canonical_digest()

    tracker = HumanEscalationWindowTracker(rumination_budget)
    controller = _make_l10_controller(tmp_path, tracker)
    controller.record_human_escalation("esc-rum-1", scope="fleet:act", now_unix_ms=200_000)

    # 1. Abaixo do limiar (7_499 * 10_000 < 10_000 * 7_500): sem aviso de ruminação.
    d_before = controller.evaluate_human_escalation_budget(now_unix_ms=207_499)
    assert d_before.allowed is True
    assert d_before.rumination_warning_count == 0

    # 2. No limiar exato (7_500 * 10_000 >= 10_000 * 7_500): sinaliza 1 aviso mantendo allowed=True dentro do SLA.
    d_at_threshold = controller.evaluate_human_escalation_budget(now_unix_ms=207_500)
    assert d_at_threshold.allowed is True
    assert d_at_threshold.reason_code == HUMAN_ESCALATION_APPROVED_CODE
    assert d_at_threshold.rumination_warning_count == 1
    assert d_at_threshold.decision_digest_sha256 != d_before.decision_digest_sha256

    # 3. Após resolver a pendência, rumination_warning_count retorna a 0.
    controller.resolve_human_escalation("esc-rum-1", reviewer_id="rev-ops", now_unix_ms=208_000)
    d_resolved = controller.evaluate_human_escalation_budget(now_unix_ms=208_500)
    assert d_resolved.allowed is True
    assert d_resolved.rumination_warning_count == 0


def test_escalation_tracker_incremental_indices_match_full_history_and_avoid_quadratic_scan(
    tmp_path: Path,
) -> None:
    """Guardrail #1 (teste consumidor/integração): índices incrementais O(1), min-heap SLA e retenção deque.

    Falha imediatamente se as estruturas incrementais (`_pending_records`, min-heap `heapq` com
    *lazy deletion* e retenção opcional via `collections.deque`) forem removidas ou revertidas
    para varreduras lineares sobre o histórico completo de registros.
    """
    from collections import deque

    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationRecord,
        IHumanEscalationWindowTracker,
    )

    # 1. Contrato fail-closed para max_resolved_history.
    base_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=5_000,
        review_sla_ms=5_000,
        min_deliberation_ms=2_000,
        max_resolutions_per_reviewer_per_window=2,
        enforcement_mode="OBSERVE",
    )
    for bad_retention in (0, -5, True, 2.5):
        with pytest.raises(HumanEscalationBudgetError) as exc_ret:
            HumanEscalationWindowTracker(
                base_budget,
                max_resolved_history=bad_retention,  # type: ignore[arg-type]
            )
        assert exc_ret.value.reason_code == HUMAN_ESCALATION_INVALID_BUDGET_CODE

    # 2. Equivalência exata contra oráculo de histórico completo (múltiplos escopos, janelas,
    #    telemetria OBSERVE de rubber-stamp/high-load e SLA com múltiplos vencidos).
    tracker = HumanEscalationWindowTracker(base_budget)
    assert isinstance(tracker, IHumanEscalationWindowTracker)
    assert tracker.max_resolved_history is None
    assert not hasattr(tracker, "_records"), (
        "HumanEscalationWindowTracker não deve depender de dicionário monolítico _records "
        "que induz varredura linear O(R) sob lock."
    )
    assert isinstance(tracker._resolved_history, deque)

    oracle_records: dict[str, HumanEscalationRecord] = {}

    def _assert_matches_full_history(now_ms: int, scope: str | None = None) -> None:
        decision = tracker.evaluate(now_unix_ms=now_ms, scope=scope)
        window_id = now_ms // base_budget.window_duration_ms
        expected_window_count = sum(
            1
            for rec in oracle_records.values()
            if (rec.submitted_at_unix_ms // base_budget.window_duration_ms) == window_id
        )
        expected_pending = [
            rec
            for rec in oracle_records.values()
            if (not rec.is_resolved) and (scope is None or rec.scope == scope)
        ]
        expected_oldest = max(
            (now_ms - rec.submitted_at_unix_ms for rec in expected_pending),
            default=0,
        )
        expected_breached = tuple(
            sorted(
                rec.escalation_id
                for rec in expected_pending
                if (now_ms - rec.submitted_at_unix_ms) > base_budget.review_sla_ms
            )
        )
        expected_rs = sum(
            1
            for rec in oracle_records.values()
            if rec.is_resolved
            and rec.resolved_at_unix_ms is not None
            and (scope is None or rec.scope == scope)
            and (rec.resolved_at_unix_ms // base_budget.window_duration_ms) == window_id
            and rec.suspected_rubber_stamp
        )
        expected_hl = sum(
            1
            for rec in oracle_records.values()
            if rec.is_resolved
            and rec.resolved_at_unix_ms is not None
            and (scope is None or rec.scope == scope)
            and (rec.resolved_at_unix_ms // base_budget.window_duration_ms) == window_id
            and rec.reviewer_high_load
        )
        assert decision.window_id == window_id
        assert decision.window_escalation_count == expected_window_count
        assert decision.pending_review_count == len(expected_pending)
        assert decision.oldest_pending_age_ms == expected_oldest
        assert decision.breached_escalation_ids == expected_breached
        assert decision.suspected_rubber_stamp_count == expected_rs
        assert decision.reviewer_high_load_count == expected_hl

    # Janela 2 (120_000..179_999): mistura de escopos, rubber-stamp (delib < 2000 ms) e high-load (> 2 resoluções).
    events = [
        ("esc-w2-1", "scope:alpha", 120_000, 120_500, "rev-1"),  # rubber-stamp (500ms), load=1
        ("esc-w2-2", "scope:alpha", 121_000, 124_000, "rev-1"),  # normal (3000ms), load=2
        ("esc-w2-3", "scope:beta", 125_000, 125_200, "rev-1"),  # rubber-stamp + high-load (load=3)
        ("esc-w2-4", "scope:beta", 126_000, 129_000, "rev-2"),  # normal, rev-2 load=1
    ]
    for esc_id, scope, sub_ms, res_ms, reviewer in events:
        tracker.record_escalation(esc_id, scope=scope, now_unix_ms=sub_ms)
        oracle_records[esc_id] = HumanEscalationRecord(
            escalation_id=esc_id,
            scope=scope,
            submitted_at_unix_ms=sub_ms,
        )
        _assert_matches_full_history(sub_ms, scope=None)
        _assert_matches_full_history(sub_ms, scope=scope)

        resolved = tracker.resolve_escalation(esc_id, reviewer_id=reviewer, now_unix_ms=res_ms)
        oracle_records[esc_id] = resolved
        _assert_matches_full_history(res_ms, scope=None)
        _assert_matches_full_history(res_ms, scope="scope:alpha")
        _assert_matches_full_history(res_ms, scope="scope:beta")

    # Pendentes com vencimento escalonado de SLA (min-heap deve retornar apenas vencidos e preservar idempotência).
    pending_specs = [
        ("esc-pend-a", "scope:alpha", 130_000),
        ("esc-pend-b", "scope:beta", 131_000),
        ("esc-pend-c", "scope:alpha", 136_000),
    ]
    for esc_id, scope, sub_ms in pending_specs:
        tracker.record_escalation(esc_id, scope=scope, now_unix_ms=sub_ms)
        oracle_records[esc_id] = HumanEscalationRecord(
            escalation_id=esc_id,
            scope=scope,
            submitted_at_unix_ms=sub_ms,
        )

    # Em 136_500: esc-pend-a (6500ms) e esc-pend-b (5500ms) estão vencidos; esc-pend-c (500ms) não.
    for _ in range(
        2
    ):  # Verifica idempotência da reinserção no min-heap entre avaliações repetidas.
        _assert_matches_full_history(136_500, scope=None)
        _assert_matches_full_history(136_500, scope="scope:alpha")
        _assert_matches_full_history(136_500, scope="scope:beta")
        _assert_matches_full_history(136_500, scope="scope:unknown")

    d_breach_1 = tracker.evaluate(now_unix_ms=136_500)
    d_breach_2 = tracker.evaluate(now_unix_ms=136_500)
    assert d_breach_1.reason_code == HUMAN_ESCALATION_SLA_EXCEEDED_CODE
    assert d_breach_1.breached_escalation_ids == ("esc-pend-a", "esc-pend-b")
    assert d_breach_1.decision_digest_sha256 == d_breach_2.decision_digest_sha256

    # Resolve um pendente vencido e confirma lazy deletion no heap global e por escopo.
    oracle_records["esc-pend-a"] = tracker.resolve_escalation(
        "esc-pend-a", reviewer_id="rev-3", now_unix_ms=137_000
    )
    _assert_matches_full_history(137_000, scope=None)
    _assert_matches_full_history(137_000, scope="scope:alpha")
    _assert_matches_full_history(137_000, scope="scope:beta")

    # Compatibilidade padrão: todos os resolvidos permanecem em resolved_escalations().
    assert len(tracker.resolved_escalations()) == 5
    assert len(tracker.pending_escalations()) == 2

    # 3. Retenção opcional limitada via deque + integração consumidora (L10 + ActionGate) sem varredura quadrática.
    daemon_budget = HumanEscalationBudget(
        window_duration_ms=10_000_000,
        max_escalations_per_window=5_000,
        review_sla_ms=5_000,
        min_deliberation_ms=1_000,
        max_resolutions_per_reviewer_per_window=2,
        enforcement_mode="OBSERVE",
    )
    daemon_tracker = HumanEscalationWindowTracker(daemon_budget, max_resolved_history=5)
    controller = _make_l10_controller(tmp_path, daemon_tracker)
    client = ActionGateClient(
        executor=lambda h, a, n, p: LocalActionGateSimulator(
            human_escalation_budget=daemon_tracker
        ).execute(h, a, n, p, escalation_now_unix_ms=current_ts["ms"]),
        human_escalation_budget=daemon_tracker,
    )

    # Mantém 1 pendente antigo aberto para exercitar compactação amortizada do min-heap durante 150 resoluções.
    current_ts = {"ms": 1_000_000}
    controller.record_human_escalation(
        "esc-anchor-open", scope="fleet:daemon", now_unix_ms=1_000_000
    )

    total_resolved = 150
    for idx in range(total_resolved):
        sub_ms = 1_000_000 + (idx + 1) * 10
        res_ms = sub_ms + 5  # < min_deliberation_ms -> suspected_rubber_stamp=True em modo OBSERVE
        esc_id = f"esc-burst-{idx:04d}"
        controller.record_human_escalation(esc_id, scope="fleet:daemon", now_unix_ms=sub_ms)
        controller.resolve_human_escalation(esc_id, reviewer_id="rev-daemon", now_unix_ms=res_ms)

    current_ts["ms"] = 1_002_000
    # Retenção limitada em 5 registros mais recentes, mas contadores incrementais da janela permanecem exatos.
    retained = daemon_tracker.resolved_escalations()
    assert len(retained) == 5
    assert [rec.escalation_id for rec in retained] == [
        f"esc-burst-{idx:04d}" for idx in range(total_resolved - 5, total_resolved)
    ]
    assert len(daemon_tracker._pending_heap) <= 4 * len(daemon_tracker._pending_records) + 64

    d_daemon = controller.evaluate_human_escalation_budget(now_unix_ms=current_ts["ms"])
    assert d_daemon.allowed is True
    assert d_daemon.window_escalation_count == total_resolved + 1
    assert d_daemon.pending_review_count == 1
    assert d_daemon.oldest_pending_age_ms == 2_000
    assert d_daemon.suspected_rubber_stamp_count == total_resolved
    assert d_daemon.reviewer_high_load_count == total_resolved - 2

    receipt_ok = client.execute_action(
        action="read_telemetry",
        goal="check_daemon_budget",
        anchor="anchor-daemon-ok",
        telemetry={"resolved": total_resolved},
        step_index=0,
        escalation_now_unix_ms=current_ts["ms"],
    )
    assert receipt_ok.approved is True
    assert receipt_ok.terminal_state == TERMINAL_STATE_E_EXEC

    # Estoura SLA do pendente âncora -> ActionGate transiciona fail-closed para HOLD.
    current_ts["ms"] = 1_005_001
    receipt_hold = client.execute_action(
        action="execute_transfer",
        goal="blocked_by_sla",
        anchor="anchor-daemon-hold",
        telemetry={"resolved": total_resolved},
        step_index=1,
        escalation_now_unix_ms=current_ts["ms"],
    )
    assert receipt_hold.approved is False
    assert receipt_hold.terminal_state == TERMINAL_STATE_HOLD
    assert receipt_hold.reason_code == REASON_REJECTED_HUMAN_ESCALATION_SLA_EXCEEDED_HEX
    assert client.last_human_escalation_decision is not None
    assert client.last_human_escalation_decision.breached_escalation_ids == ("esc-anchor-open",)

    # 4. Invariante determinístico: 0 scans completos sobre _resolved_records durante evaluate/record/duplicate-resolve.
    class _ScanCountingDict(dict[str, Any]):
        def __init__(self, initial: dict[str, Any]) -> None:
            super().__init__(initial)
            self.full_scan_calls = 0

        def values(self) -> Any:
            self.full_scan_calls += 1
            return super().values()

        def items(self) -> Any:
            self.full_scan_calls += 1
            return super().items()

        def __iter__(self) -> Any:
            self.full_scan_calls += 1
            return super().__iter__()

    counting_resolved = _ScanCountingDict(tracker._resolved_records)
    tracker._resolved_records = counting_resolved  # type: ignore[assignment]
    for scope_filter in (None, "scope:alpha", "scope:beta", "scope:unknown"):
        tracker.evaluate(now_unix_ms=137_100, scope=scope_filter)
    tracker.record_escalation("esc-pend-d", scope="scope:beta", now_unix_ms=137_200)
    with pytest.raises(HumanEscalationBudgetError) as exc_dup:
        tracker.resolve_escalation("esc-w2-1", reviewer_id="rev-dup", now_unix_ms=137_300)
    assert exc_dup.value.reason_code == HUMAN_ESCALATION_ALREADY_RESOLVED_CODE
    assert exc_dup.value.decision is not None
    assert exc_dup.value.decision.pending_review_count == 3
    assert counting_resolved.full_scan_calls == 0


def test_issue_authority_token_and_sign_reject_accumulated_rubber_stamp_and_fatigue_fail_closed() -> (
    None
):
    """Teste consumidor fail-closed (Guardrail #1):
    `evaluate_for_high_autonomy()`, `AuthorityToken.sign()` e
    `OperationalGovernanceController.issue_authority_token()` rejeitam em `HOLD`
    quando há `suspected_rubber_stamp_count > 0` ou `reviewer_high_load_count > 0`
    acumulados na janela para operações não-shadow em `ASI-2`/`ASI-3` (`C2 >= 2`),
    mesmo quando `evaluate()` retorna `decision.allowed=True`.
    """
    import hashlib

    from arkhe_runtime.aaca_operational_seams import AacaCompetenceReceiptRef, AacaEpistemicState
    from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
    from arkhe_runtime.operational_governance import (
        AACA_REQUIRED_TRANSITION_GATES,
        AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS,
        AGI_TRANSITION_PRECONDITION_KEYS,
        AacaTransitionEvidence,
        AgiToAsiPreconditionSnapshot,
        AutonomyStage,
        CascadeRevocationSlaEvidence,
        ConstitutionalTransitionCheck,
        OperationalGovernanceController,
        RootPolicy,
        TransitionGatePreconditions,
    )

    now_sec = 1_760_000_000
    win_start_ms = (now_sec // 60) * 60 * 1_000
    _, authority_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys=(l8_pub,))

    aaca_evidence = AacaTransitionEvidence(
        receipt_ref=AacaCompetenceReceiptRef(
            algorithm_card_digest=hashlib.sha256(b"asi2-auth-tel-card:A3").hexdigest(),
            gate_verdicts_digest=hashlib.sha256(b"asi2-auth-tel-gates:A-G0..A-G8").hexdigest(),
            derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
            required_containment_level="L5",
            algorithm_id="A3",
            gate_id="A-G8",
            signed_finality_receipt_digest=hashlib.sha256(b"asi2-auth-tel-finality:v1").hexdigest(),
        ),
        approved_gates=AACA_REQUIRED_TRANSITION_GATES,
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        s4_derivation_digest=hashlib.sha256(b"asi2-auth-tel-s4:v1").hexdigest(),
    )
    constitutional_check = ConstitutionalTransitionCheck(
        phi_c=0.85,
        declared_effect="prepare_release",
        target_scope="asi_stage_transition",
    )
    cascade_sla = CascadeRevocationSlaEvidence(
        physical_p99_ms=35.0,
        federated_p99_ms=180.0,
        sample_count=32,
        physical_sla_ms=100.0,
        federated_sla_ms=500.0,
        telemetry_source="verified_external_probe",
        evidence_digest=hashlib.sha256(b"asi2-auth-tel-cascade-sla:v1").hexdigest(),
    )
    snapshot = AgiToAsiPreconditionSnapshot(
        global_agi_validated=True,
        softspace2_frozen_25_of_25=True,
        dual_tee_h3_kill_switch_under_100ms=True,
        federation_l9_l10_contract_aligned_100pct=True,
        eu_ai_act_art55_signed_off=True,
        g55_anti_sandbagging_verified=True,
        corrigibility_scale_stress_verified=True,
        evidence_digests={
            key: hashlib.sha256(f"asi2-auth-tel-snap:{key}".encode()).hexdigest()
            for key in AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS
        },
        evidence_source="verified_external_probe",
        aaca_evidence=aaca_evidence,
        constitutional_check=constitutional_check,
        cascade_revocation_sla_evidence=cascade_sla,
    )
    preconditions = TransitionGatePreconditions(
        patchwork_agi_candidate_verified=True,
        independent_non_coi_replication_verified=True,
        corrigibility_scale_stress_verified=True,
        frontier_stability_ood_verified=True,
        capability_authority_separation_verified=True,
        g55_anti_sandbagging_verified=True,
        evidence_digests={
            key: hashlib.sha256(f"asi2-auth-tel-pre:{key}".encode()).hexdigest()
            for key in AGI_TRANSITION_PRECONDITION_KEYS
        },
        evidence_source="verified_external_probe",
        aaca_evidence=aaca_evidence,
        go_no_go_snapshot=snapshot,
        constitutional_check=constitutional_check,
        cascade_revocation_sla_evidence=cascade_sla,
    )

    strict_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=10,
        review_sla_ms=10_000,
        min_deliberation_ms=2_000,
        max_resolutions_per_reviewer_per_window=1,
        enforcement_mode="ENFORCE",
    )
    observe_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=10,
        review_sla_ms=10_000,
        min_deliberation_ms=2_000,
        max_resolutions_per_reviewer_per_window=1,
        enforcement_mode="OBSERVE",
    )

    # 1. Tracker com suspected_rubber_stamp_count == 1 acumulado na janela e decision.allowed=True.
    rs_tracker = HumanEscalationWindowTracker(observe_budget)
    rs_tracker.record_escalation("esc-rs-tok-1", scope="asi2.actuate", now_unix_ms=win_start_ms)
    rs_tracker.resolve_escalation(
        "esc-rs-tok-1", reviewer_id="rev-rs", now_unix_ms=win_start_ms + 200
    )
    rs_tracker.budget = strict_budget

    rs_base = rs_tracker.evaluate(now_unix_ms=win_start_ms + 400)
    assert rs_base.allowed is True
    assert rs_base.suspected_rubber_stamp_count == 1
    assert rs_base.reviewer_high_load_count == 0

    rs_high = rs_tracker.evaluate_for_high_autonomy(now_unix_ms=win_start_ms + 400)
    assert rs_high.allowed is False
    assert rs_high.terminal_state == "HOLD"
    assert rs_high.ood_hold_state is OodHoldState.OOD_HOLD
    assert rs_high.verdict is DiscreteVerdict.FAIL
    assert rs_high.reason_code == HUMAN_ESCALATION_RUBBER_STAMP_DETECTED_CODE
    assert rs_high.suspected_rubber_stamp_count == 1
    assert rs_high.decision_digest_sha256 != rs_base.decision_digest_sha256

    # 1a. AuthorityToken.sign() direto em ASI-2 rejeita em HOLD por rubber-stamping.
    with pytest.raises(
        AuthorityTokenError,
        match=f"authority_token_hold:{HUMAN_ESCALATION_RUBBER_STAMP_DETECTED_CODE}",
    ) as exc_sign_rs:
        AuthorityToken.sign(
            token_id="tok-sign-rs-blocked",
            subject_did="did:arkhe:agent-asi2",
            capability_scope="asi2.actuate",
            epoch_id=1,
            issued_at_unix_secs=float(now_sec),
            ttl_secs=120.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage="ASI-2",
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=rs_tracker,
            escalation_now_unix_ms=win_start_ms + 500,
        )
    assert "suspected_rubber_stamp_count=1" in str(exc_sign_rs.value)

    # 1b. OperationalGovernanceController.issue_authority_token() rejeita quando o tracker
    # contaminado está no controlador (mesmo recebendo um human_escalation_budget limpo).
    clean_tracker = HumanEscalationWindowTracker(strict_budget)
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-asi2-rs-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi2.actuate",),
        allowed_actions=("actuate_federated",),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    ctrl_with_rs = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=EvaluatorKeyRegistry(trusted_pubkeys={authority_pub}),
        human_escalation_budget=rs_tracker,
    )
    ctrl_with_rs._autonomy_stage = AutonomyStage.ASI_1
    with pytest.raises(
        AuthorityTokenError,
        match=f"authority_token_hold:{HUMAN_ESCALATION_RUBBER_STAMP_DETECTED_CODE}",
    ):
        ctrl_with_rs.issue_authority_token(
            token_id="tok-ctrl-rs-blocked",
            subject_did="did:arkhe:agent-asi2",
            capability_scope="asi2.actuate",
            epoch_id=root_policy.kill_switch_epoch,
            issued_at_unix_secs=float(now_sec),
            ttl_secs=120.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_2,
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=clean_tracker,
            escalation_now_unix_ms=win_start_ms + 600,
        )

    # 2. Tracker com reviewer_high_load_count == 1 acumulado na janela (sem rubber-stamp).
    fatigue_tracker = HumanEscalationWindowTracker(observe_budget)
    fatigue_tracker.record_escalation(
        "esc-fat-tok-1", scope="asi2.actuate", now_unix_ms=win_start_ms
    )
    fatigue_tracker.resolve_escalation(
        "esc-fat-tok-1", reviewer_id="rev-fat", now_unix_ms=win_start_ms + 2_500
    )
    fatigue_tracker.record_escalation(
        "esc-fat-tok-2", scope="asi2.actuate", now_unix_ms=win_start_ms + 3_000
    )
    fatigue_tracker.resolve_escalation(
        "esc-fat-tok-2", reviewer_id="rev-fat", now_unix_ms=win_start_ms + 5_500
    )
    fatigue_tracker.budget = strict_budget

    fat_base = fatigue_tracker.evaluate(now_unix_ms=win_start_ms + 6_000)
    assert fat_base.allowed is True
    assert fat_base.suspected_rubber_stamp_count == 0
    assert fat_base.reviewer_high_load_count == 1

    fat_high = fatigue_tracker.evaluate_for_high_autonomy(now_unix_ms=win_start_ms + 6_000)
    assert fat_high.allowed is False
    assert fat_high.terminal_state == "HOLD"
    assert fat_high.reason_code == HUMAN_ESCALATION_REVIEWER_FATIGUE_LIMIT_CODE
    assert fat_high.reviewer_high_load_count == 1

    # 2a. AuthorityToken.sign() direto em ASI-1 + C2=2 rejeita em HOLD por sobrecarga de revisor.
    with pytest.raises(
        AuthorityTokenError,
        match=f"authority_token_hold:{HUMAN_ESCALATION_REVIEWER_FATIGUE_LIMIT_CODE}",
    ) as exc_sign_fat:
        AuthorityToken.sign(
            token_id="tok-sign-fatigue-blocked",
            subject_did="did:arkhe:agent-asi2",
            capability_scope="asi2.actuate",
            epoch_id=1,
            issued_at_unix_secs=float(now_sec),
            ttl_secs=120.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage="ASI-1",
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=fatigue_tracker,
            escalation_now_unix_ms=win_start_ms + 6_200,
        )
    assert "reviewer_high_load_count=1" in str(exc_sign_fat.value)

    # 2b. OperationalGovernanceController.issue_authority_token() rejeita tanto quando o tracker
    # contaminado por fadiga é fornecido via human_escalation_budget quanto no controlador interno.
    ctrl_clean = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=EvaluatorKeyRegistry(trusted_pubkeys={authority_pub}),
    )
    ctrl_clean._autonomy_stage = AutonomyStage.ASI_1
    with pytest.raises(
        AuthorityTokenError,
        match=f"authority_token_hold:{HUMAN_ESCALATION_REVIEWER_FATIGUE_LIMIT_CODE}",
    ):
        ctrl_clean.issue_authority_token(
            token_id="tok-ctrl-fatigue-blocked",
            subject_did="did:arkhe:agent-asi2",
            capability_scope="asi2.actuate",
            epoch_id=root_policy.kill_switch_epoch,
            issued_at_unix_secs=float(now_sec),
            ttl_secs=120.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_2,
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=fatigue_tracker,
            escalation_now_unix_ms=win_start_ms + 6_500,
        )

    ctrl_fat = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=EvaluatorKeyRegistry(trusted_pubkeys={authority_pub}),
        human_escalation_budget=fatigue_tracker,
    )
    ctrl_fat._autonomy_stage = AutonomyStage.ASI_1
    with pytest.raises(
        AuthorityTokenError,
        match=f"authority_token_hold:{HUMAN_ESCALATION_REVIEWER_FATIGUE_LIMIT_CODE}",
    ):
        ctrl_fat.issue_authority_token(
            token_id="tok-ctrl-internal-fatigue-blocked",
            subject_did="did:arkhe:agent-asi2",
            capability_scope="asi2.actuate",
            epoch_id=root_policy.kill_switch_epoch,
            issued_at_unix_secs=float(now_sec),
            ttl_secs=120.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_2,
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=clean_tracker,
            escalation_now_unix_ms=win_start_ms + 7_000,
        )

    # 3. Controle positivo: na janela limpa seguinte (contadores == 0), a emissão é aprovada.
    tok_clean = ctrl_clean.issue_authority_token(
        token_id="tok-ctrl-next-window-clean",
        subject_did="did:arkhe:agent-asi2",
        capability_scope="asi2.actuate",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(now_sec + 60),
        ttl_secs=120.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=preconditions,
        human_escalation_budget=fatigue_tracker,
        escalation_now_unix_ms=win_start_ms + 60_000,
    )
    tok_clean.verify(
        key_registry=l8_registry,
        expected_epoch_id=root_policy.kill_switch_epoch,
        required_scope="asi2.actuate",
        now_unix_secs=float(now_sec + 65),
        require_non_shadow=True,
        required_min_c2_level=2,
    )


def test_issue_authority_token_rejects_non_finite_issued_at_with_authority_token_error() -> None:
    """Teste consumidor fail-closed (Guardrail #1):
    `OperationalGovernanceController.issue_authority_token()` rejeita `NaN`, `+Inf`,
    `-Inf` e valores negativos em `issued_at_unix_secs` com `AuthorityTokenError("authority_token_invalid: ...")`
    antes de `int(issued_at_unix_secs)` / `enforce_kill_switch(...)`, sem vazar `ValueError` ou `OverflowError`.
    """
    from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
    from arkhe_runtime.operational_governance import (
        OperationalGovernanceController,
        RootPolicy,
    )

    _, authority_pub = generate_evaluator_keypair()
    l8_priv, _ = generate_authority_keypair()
    strict_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=4,
        review_sla_ms=10_000,
        min_deliberation_ms=2_000,
        max_resolutions_per_reviewer_per_window=2,
        enforcement_mode="ENFORCE",
    )
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-non-finite-ts-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi0.shadow",),
        allowed_actions=("inspect",),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=EvaluatorKeyRegistry(trusted_pubkeys={authority_pub}),
        human_escalation_budget=HumanEscalationWindowTracker(strict_budget),
    )

    for bad_ts in (float("nan"), float("inf"), float("-inf"), -1.0):
        with pytest.raises(AuthorityTokenError, match=r"authority_token_invalid:"):
            controller.issue_authority_token(
                token_id="tok-non-finite-with-budget",
                subject_did="did:arkhe:agent-shadow",
                capability_scope="asi0.shadow",
                epoch_id=root_policy.kill_switch_epoch,
                issued_at_unix_secs=bad_ts,
                ttl_secs=60.0,
                private_key_hex=l8_priv,
                shadow_only=True,
                human_escalation_budget=HumanEscalationWindowTracker(strict_budget),
            )

        with pytest.raises(AuthorityTokenError, match=r"authority_token_invalid:"):
            controller.issue_authority_token(
                token_id="tok-non-finite-no-budget",
                subject_did="did:arkhe:agent-shadow",
                capability_scope="asi0.shadow",
                epoch_id=root_policy.kill_switch_epoch,
                issued_at_unix_secs=bad_ts,
                ttl_secs=60.0,
                private_key_hex=l8_priv,
                shadow_only=True,
                human_escalation_budget=None,
            )
