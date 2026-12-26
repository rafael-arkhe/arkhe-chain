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
    HUMAN_ESCALATION_APPROVED_CODE,
    HUMAN_ESCALATION_BUDGET_EXCEEDED_CODE,
    HUMAN_ESCALATION_CLOCK_REGRESSION_CODE,
    HUMAN_ESCALATION_INVALID_BUDGET_CODE,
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
