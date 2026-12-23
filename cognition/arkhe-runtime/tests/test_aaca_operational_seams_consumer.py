"""Testes de consumidor e integração fail-closed dos Seams Operacionais AACA (S5 e S6).

Valida o acoplamento ponta a ponta entre:
- `aaca_operational_seams.py` (`AacaCompetenceReceiptRef`, `SeamS5ActionGateBinder`,
  `SeamS6EffectLedgerReconciler`),
- `operational_governance.py` (`OperationalEnvelope`, `OperationalGovernanceController`,
  `ActionGateRejectedError`, `EffectLedgerTransitionRecord`, contenção `HOLD`),
- `action_gate_client.py` (`ActionGateClient`, `EvmActionGateAdapter`, `LocalActionGateSimulator`),
- compatibilidade wire JSON do `Effect Ledger v1` com `orchestration/arkhe-runtime/src/effect_ledger.rs`.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from arkhe_runtime.aaca_operational_seams import (
    REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE,
    REASON_REJECTED_NO_ADMISSION,
    REASON_REJECTED_UNRECONCILED_FAILURE,
    AacaCompetenceReceiptRef,
    AacaEpistemicState,
    AacaOperationalSeamError,
    DefaultSeamS5ActionGateBinder,
    DefaultSeamS6EffectLedgerReconciler,
    SeamS5ActionGateBinder,
    SeamS6EffectLedgerReconciler,
    SeamS6ReconciliationStatus,
)
from arkhe_runtime.action_gate_client import (
    REASON_APPROVED_HEX,
    REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE_HEX,
    REASON_REJECTED_NO_ADMISSION_HEX,
    TERMINAL_STATE_E_EXEC,
    TERMINAL_STATE_G_FAIL,
    ActionGateClient,
    EvmActionGateAdapter,
    LocalActionGateSimulator,
)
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
    EFFECT_LEDGER_SCHEMA_VERSION,
    OPERATIONAL_GOVERNANCE_VERSION,
    ActionGateRejectedError,
    AuthorityStatus,
    ContainmentActiveError,
    ContainmentTrigger,
    EffectLedgerState,
    EffectLedgerTransitionError,
    EffectLedgerTransitionRecord,
    ExternalReceiptOutcome,
    OperationalActionRequest,
    OperationalEnvelope,
    OperationalGovernanceController,
    RootPolicy,
    UnverifiedEffectConfirmationError,
    issue_capability_token,
    sign_external_effect_receipt,
)

NOW = 1_760_000_000
_RUST_EFFECT_LEDGER_V1_WIRE_KEYS = {
    "fence",
    "from_state",
    "operation_id",
    "reason",
    "receipt_digest",
    "schema_version",
    "to_state",
}


def _hex64(ch: str) -> str:
    return ch * 64


def _make_manifest() -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-aaca-s5-s6-001",
        model=ModelIdentity(model_id="arkhe-aaca-a3", model_digest=_hex64("b"), version="1.0"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="c" * 40,
            code_digest=_hex64("c"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_hex64("d"),
            config_digest=_hex64("e"),
            tools=("action_gate", "effect_ledger"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="aaca-a3-calibration-v1",
            dataset_digest=_hex64("f"),
            split="dev_and_held_out",
            seeds=(11, 23),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=_hex64("1"),
            hardware_spec="cpu-x86_64-sandbox-qualified",
            hardware_digest=_hex64("2"),
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=240.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("sandbox-qualified",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="ops-executor-aaca",
            role="executor",
            version="1.0",
            credential_id="cred-ops-executor-aaca",
            process_id="proc-ops-executor-aaca",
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
            approval_conditions=("aaca_seam_s5", "aaca_seam_s6", "verified_receipt"),
            refutation_conditions=("no_admission", "epistemic_insufficient", "card_invalidated"),
            declared_scope="bounded_operational_execution",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=NOW - 100,
    )


def _make_governance_fixture(
    *,
    containment_level: str = "L2",
    require_aaca_receipt: bool = True,
    aaca_algorithm_id: str | None = "A3",
) -> dict[str, Any]:
    authority_priv, authority_pub = generate_evaluator_keypair()
    verifier_priv, verifier_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, verifier_pub])
    root_policy = RootPolicy(
        policy_id="root-policy-aaca-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified", "staging-qualified"),
        allowed_actions=("execute_aaca_policy", "dispatch_webhook"),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest()
    envelope = OperationalEnvelope(
        envelope_id="env-aaca-001",
        scope="bounded_operational_execution",
        qualified_environment="sandbox-qualified",
        allowed_actions=("execute_aaca_policy", "dispatch_webhook"),
        max_rate_per_minute=30.0,
        max_cost_usd=2.0,
        max_latency_ms=500.0,
        valid_from=NOW - 60,
        valid_until=NOW + 600,
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        containment_level=containment_level,  # type: ignore[arg-type]
        require_aaca_receipt=require_aaca_receipt,
        aaca_algorithm_id=aaca_algorithm_id,
    )
    token = issue_capability_token(
        token_id="tok-aaca-001",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-aaca",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("execute_aaca_policy", "dispatch_webhook"),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 30,
        expires_at=NOW + 600,
        nonce="nonce-aaca-001",
        issuer_private_key_hex=authority_priv,
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        require_aaca_receipt=require_aaca_receipt,
    )
    return {
        "authority_priv": authority_priv,
        "verifier_priv": verifier_priv,
        "registry": registry,
        "root_policy": root_policy,
        "manifest": manifest,
        "envelope": envelope,
        "token": token,
        "controller": controller,
    }


def _make_request(
    fixture: dict[str, Any],
    *,
    op_char: str = "a",
    prepare_id: str = "prep-aaca-001",
    idempotency_key: str = "idem-aaca-001",
    aaca_receipt: AacaCompetenceReceiptRef | None = None,
    containment_level: str | None = None,
    aaca_algorithm_id: str | None = "A3",
) -> OperationalActionRequest:
    return OperationalActionRequest(
        operation_id=_hex64(op_char),
        prepare_id=prepare_id,
        idempotency_key=idempotency_key,
        action="execute_aaca_policy",
        scope="bounded_operational_execution",
        environment="sandbox-qualified",
        actor_id="ops-executor-aaca",
        requested_at=NOW,
        estimated_cost_usd=0.25,
        estimated_latency_ms=45.0,
        current_rate_per_minute=2.0,
        payload_digest=_hex64("9"),
        manifest=fixture["manifest"],
        capability_token=fixture["token"],
        envelope=fixture["envelope"],
        aaca_competence_receipt=aaca_receipt,
        containment_level=containment_level,  # type: ignore[arg-type]
        aaca_algorithm_id=aaca_algorithm_id,
    )


def test_operational_governance_rejects_action_without_aaca_receipt_and_reconciles_effect_ledger() -> (
    None
):
    """Guardrail 1: rejeita ação sem recibo AACA, valida L0–L5 e reconcilia Effect Ledger v1."""
    fixture = _make_governance_fixture(containment_level="L2", aaca_algorithm_id="A3")
    controller: OperationalGovernanceController = fixture["controller"]

    # 1. Seam S5 fail-closed: ação operacional controlada por AACA sem recibo deve ser recusada.
    req_without_receipt = _make_request(
        fixture,
        op_char="a",
        prepare_id="prep-no-receipt",
        idempotency_key="idem-no-receipt",
        aaca_receipt=None,
    )
    with pytest.raises(ActionGateRejectedError) as exc_missing:
        controller.prepare_action(req_without_receipt, now=NOW)
    assert exc_missing.value.reason == REASON_REJECTED_NO_ADMISSION
    assert exc_missing.value.invariant == "AACA-S5"

    # 2. Seam S5 fail-closed: epistemic_state insuficiente para L2 (EMPIRICALLY_TESTED < EMPIRICALLY_CALIBRATED).
    weak_receipt = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("3"),
        gate_verdicts_digest=_hex64("4"),
        derived_epistemic_state=AacaEpistemicState.EMPIRICALLY_TESTED,
        required_containment_level="L1",
        algorithm_id="A3",
        gate_id="A-G2",
    )
    req_weak = _make_request(
        fixture,
        op_char="b",
        prepare_id="prep-weak",
        idempotency_key="idem-weak",
        aaca_receipt=weak_receipt,
        containment_level="L2",
    )
    with pytest.raises(ActionGateRejectedError) as exc_weak:
        controller.prepare_action(req_weak, now=NOW)
    assert exc_weak.value.reason == REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE
    assert exc_weak.value.invariant == "AACA-S5"

    # 3. Seam S5 aprovado: recibo AACA válido com EMPIRICALLY_CALIBRATED satisfaz L2.
    valid_receipt = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("5"),
        gate_verdicts_digest=_hex64("6"),
        derived_epistemic_state=AacaEpistemicState.EMPIRICALLY_CALIBRATED,
        required_containment_level="L2",
        algorithm_id="A3",
        gate_id="A-G2",
    )
    req_valid = _make_request(
        fixture,
        op_char="c",
        prepare_id="prep-valid",
        idempotency_key="idem-valid",
        aaca_receipt=valid_receipt,
        containment_level="L2",
    )
    decision = controller.prepare_action(req_valid, now=NOW)
    assert decision.approved is True
    assert decision.ledger_state == EffectLedgerState.PREPARE
    assert decision.aaca_receipt_ref == valid_receipt
    assert decision.aaca_binding_verdict is not None
    assert decision.aaca_binding_verdict.admitted is True

    # 4. Seam S6: Prepare -> Execute propaga algorithm_card_digest e gate_verdicts_digest mantendo wire Rust.
    exec_transition = controller.begin_execute(req_valid.operation_id, now=NOW + 1)
    assert exec_transition.from_state == EffectLedgerState.PREPARE
    assert exec_transition.to_state == EffectLedgerState.EXECUTE
    assert exec_transition.algorithm_card_digest == valid_receipt.algorithm_card_digest
    assert exec_transition.gate_verdicts_digest == valid_receipt.gate_verdicts_digest
    wire_payload = json.loads(exec_transition.to_canonical_json())
    assert set(wire_payload.keys()) == _RUST_EFFECT_LEDGER_V1_WIRE_KEYS
    assert wire_payload["schema_version"] == EFFECT_LEDGER_SCHEMA_VERSION
    provenance = exec_transition.to_aaca_provenance_dict()
    assert provenance["algorithm_card_digest"] == valid_receipt.algorithm_card_digest
    assert provenance["gate_verdicts_digest"] == valid_receipt.gate_verdicts_digest

    # 5. Seam S6: divergência / invalidação do cartão durante confirmação bloqueia Commit,
    #    transiciona para RECONCILIATION_REQUIRED e aciona HOLD em contenção.
    ext_receipt = sign_external_effect_receipt(
        receipt_id="ext-rcpt-001",
        operation_id=req_valid.operation_id,
        prepare_id=req_valid.prepare_id,
        idempotency_key=req_valid.idempotency_key,
        envelope_digest=decision.envelope_digest,
        result_digest=_hex64("7"),
        verifier_id="independent-effect-verifier",
        verified_at=NOW + 2,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=fixture["verifier_priv"],
    )
    with pytest.raises(UnverifiedEffectConfirmationError) as exc_reconcile:
        controller.confirm_external_effect(
            req_valid.operation_id,
            ext_receipt,
            now=NOW + 3,
            observed_algorithm_card_digest=_hex64("f"),
        )
    assert REASON_REJECTED_UNRECONCILED_FAILURE in exc_reconcile.value.reason
    assert controller.operation_state(req_valid.operation_id) == (
        EffectLedgerState.RECONCILIATION_REQUIRED
    )
    assert controller.authority_status == AuthorityStatus.HOLD
    assert controller.containment_events[-1].trigger == ContainmentTrigger.DIGEST_MISMATCH
    assert controller.transitions[-1].to_state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert controller.transitions[-1].algorithm_card_digest == valid_receipt.algorithm_card_digest
    assert controller.transitions[-1].gate_verdicts_digest == valid_receipt.gate_verdicts_digest
    assert controller.aaca_reconciliation_records[-1].status == (
        SeamS6ReconciliationStatus.DIGEST_DIVERGENCE
    )

    # 6. Após HOLD, nenhuma nova ação pode atravessar o ActionGate até recuperação verificável.
    req_after_hold = _make_request(
        fixture,
        op_char="d",
        prepare_id="prep-after-hold",
        idempotency_key="idem-after-hold",
        aaca_receipt=valid_receipt,
    )
    with pytest.raises(ContainmentActiveError):
        controller.prepare_action(req_after_hold, now=NOW + 4)


def test_seam_s6_card_invalidation_triggers_compensate_and_hold() -> None:
    """Invalidação explícita do cartão algorítmico dispara Compensate + HOLD via Seam S6."""
    fixture = _make_governance_fixture(containment_level="L4", aaca_algorithm_id="A19")
    controller: OperationalGovernanceController = fixture["controller"]
    receipt = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("a"),
        gate_verdicts_digest=_hex64("b"),
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        required_containment_level="L4",
        algorithm_id="A19",
        gate_id="A-G8",
    )
    req = _make_request(
        fixture,
        op_char="1",
        prepare_id="prep-l4-a19",
        idempotency_key="idem-l4-a19",
        aaca_receipt=receipt,
        containment_level="L4",
        aaca_algorithm_id="A19",
    )
    controller.prepare_action(req, now=NOW)
    controller.begin_execute(req.operation_id, now=NOW + 1)

    rec, transition = controller.reconcile_aaca_effect(
        req.operation_id,
        invalidated_card_digests=frozenset({receipt.algorithm_card_digest}),
        compensate_on_divergence=True,
        now=NOW + 2,
    )
    assert rec.reconciled is False
    assert rec.status == SeamS6ReconciliationStatus.CARD_INVALIDATED
    assert rec.requires_hold is True
    assert transition is not None
    assert transition.to_state == EffectLedgerState.COMPENSATE
    assert transition.algorithm_card_digest == receipt.algorithm_card_digest
    assert transition.gate_verdicts_digest == receipt.gate_verdicts_digest
    assert (
        set(json.loads(transition.to_canonical_json()).keys()) == _RUST_EFFECT_LEDGER_V1_WIRE_KEYS
    )
    assert controller.operation_state(req.operation_id) == EffectLedgerState.COMPENSATE
    assert controller.authority_status == AuthorityStatus.HOLD


def test_seam_s6_happy_path_commit_propagates_aaca_digests_and_keeps_rust_wire_parity() -> None:
    """Fluxo nominal Prepare -> Execute -> Commit propaga digests AACA sem quebrar schema Rust."""
    fixture = _make_governance_fixture(containment_level="L3", aaca_algorithm_id="A10")
    controller: OperationalGovernanceController = fixture["controller"]
    receipt = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("2"),
        gate_verdicts_digest=_hex64("3"),
        derived_epistemic_state=AacaEpistemicState.BOUNDED_VERIFIED,
        required_containment_level="L3",
        algorithm_id="A10",
        gate_id="A-G6",
    )
    req = _make_request(
        fixture,
        op_char="2",
        prepare_id="prep-l3-a10",
        idempotency_key="idem-l3-a10",
        aaca_receipt=receipt,
        containment_level="L3",
        aaca_algorithm_id="A10",
    )
    decision = controller.prepare_action(req, now=NOW)
    controller.begin_execute(req.operation_id, now=NOW + 1)
    ext_receipt = sign_external_effect_receipt(
        receipt_id="ext-rcpt-ok",
        operation_id=req.operation_id,
        prepare_id=req.prepare_id,
        idempotency_key=req.idempotency_key,
        envelope_digest=decision.envelope_digest,
        result_digest=_hex64("8"),
        verifier_id="independent-effect-verifier",
        verified_at=NOW + 2,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=fixture["verifier_priv"],
    )
    commit_transition = controller.confirm_external_effect(
        req.operation_id,
        ext_receipt,
        now=NOW + 3,
        observed_algorithm_card_digest=receipt.algorithm_card_digest,
        observed_gate_verdicts_digest=receipt.gate_verdicts_digest,
    )
    assert commit_transition.to_state == EffectLedgerState.COMMIT
    assert commit_transition.algorithm_card_digest == receipt.algorithm_card_digest
    assert commit_transition.gate_verdicts_digest == receipt.gate_verdicts_digest
    assert controller.authority_status == AuthorityStatus.ACTIVE
    assert set(json.loads(commit_transition.to_canonical_json()).keys()) == (
        _RUST_EFFECT_LEDGER_V1_WIRE_KEYS
    )


def test_action_gate_client_enforces_seam_s5_fail_closed_before_executor() -> None:
    """ActionGateClient bloqueia antes de invocar o executor quando recibo AACA falta ou é insuficiente."""
    sim = LocalActionGateSimulator()
    calls: list[str] = []

    def tracking_executor(proposal_hash: str, action: str, nonce: int, prompt: bytes) -> Any:
        calls.append(action)
        return sim.execute(proposal_hash, action, nonce, prompt)

    client = ActionGateClient(
        model_id=sim.model_id,
        executor=tracking_executor,
        require_aaca_receipt=True,
        default_containment_level="L4",
    )
    adapter = EvmActionGateAdapter(client)

    # Sem recibo AACA -> rejeição fail-closed sem acionar executor.
    rejected_missing = adapter.execute_action(
        goal="stabilize_cluster",
        anchor_state="state:ready",
        action="apply_aaca_a23_policy",
        telemetry={"cpu_usage": 0.25, "network_latency": 8.0},
        step_index=0,
    )
    assert rejected_missing.approved is False
    assert rejected_missing.reason_code == REASON_REJECTED_NO_ADMISSION_HEX
    assert rejected_missing.metadata["terminal_state"] == TERMINAL_STATE_G_FAIL
    assert calls == []

    # Com epistemic_state insuficiente para L4 -> rejeição fail-closed sem acionar executor.
    insufficient_receipt = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("7"),
        gate_verdicts_digest=_hex64("8"),
        derived_epistemic_state=AacaEpistemicState.BOUNDED_VERIFIED,
        required_containment_level="L3",
        algorithm_id="A23",
        gate_id="A-G8",
    )
    rejected_weak = adapter.execute_action(
        goal="stabilize_cluster",
        anchor_state="state:ready",
        action="apply_aaca_a23_policy",
        telemetry={"cpu_usage": 0.25, "network_latency": 8.0},
        step_index=1,
        aaca_competence_receipt=insufficient_receipt,
        containment_level="L4",
    )
    assert rejected_weak.approved is False
    assert rejected_weak.reason_code == REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE_HEX
    assert rejected_weak.metadata["terminal_state"] == TERMINAL_STATE_G_FAIL
    assert calls == []

    # Com FORMALLY_VERIFIED -> aprovado e digests propagados no ActionGateReceipt.
    formal_receipt = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("7"),
        gate_verdicts_digest=_hex64("8"),
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        required_containment_level="L4",
        algorithm_id="A23",
        gate_id="A-G8",
    )
    approved = adapter.execute_action(
        goal="stabilize_cluster",
        anchor_state="state:ready",
        action="apply_aaca_a23_policy",
        telemetry={"cpu_usage": 0.25, "network_latency": 8.0},
        step_index=2,
        aaca_competence_receipt=formal_receipt,
        containment_level="L4",
    )
    assert approved.approved is True
    assert approved.reason_code == REASON_APPROVED_HEX
    assert approved.metadata["terminal_state"] == TERMINAL_STATE_E_EXEC
    assert approved.metadata["aaca_algorithm_card_digest"] == formal_receipt.algorithm_card_digest
    assert approved.metadata["aaca_gate_verdicts_digest"] == formal_receipt.gate_verdicts_digest
    assert approved.metadata["aaca_epistemic_state"] == "FORMALLY_VERIFIED"
    assert approved.metadata["aaca_containment_level"] == "L4"
    assert calls == ["apply_aaca_a23_policy"]


def test_aaca_protocol_and_validation_invariants() -> None:
    """Protocolos runtime_checkable e invariantes fail-closed de validação dos digests e L0–L5."""
    assert isinstance(DefaultSeamS5ActionGateBinder(), SeamS5ActionGateBinder)
    assert isinstance(DefaultSeamS6EffectLedgerReconciler(), SeamS6EffectLedgerReconciler)

    with pytest.raises(AacaOperationalSeamError):
        AacaCompetenceReceiptRef(
            algorithm_card_digest="0" * 64,
            gate_verdicts_digest=_hex64("1"),
            derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
            required_containment_level="L1",
        )

    with pytest.raises(AacaOperationalSeamError):
        AacaCompetenceReceiptRef(
            algorithm_card_digest=_hex64("1"),
            gate_verdicts_digest=_hex64("2"),
            derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
            required_containment_level="L6",  # type: ignore[arg-type]
        )

    with pytest.raises(EffectLedgerTransitionError):
        EffectLedgerTransitionRecord(
            operation_id=_hex64("a"),
            from_state=EffectLedgerState.PREPARE,
            to_state=EffectLedgerState.EXECUTE,
            fence=1,
            algorithm_card_digest=_hex64("1"),
            gate_verdicts_digest=None,
        )
