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
from enum import Enum
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.aaca_gates import (
    AacaEpistemicState as GateAacaEpistemicState,
)
from arkhe_runtime.aaca_gates import (
    AacaGateId,
    AacaGateVerdict,
    CalibrationEvidence,
    ContainmentReceipt,
    EpistemicStateDerivation,
    GateEvidenceBundle,
    derive_epistemic_state,
    sign_formal_proof_artifact,
    sign_gate_evidence,
)
from arkhe_runtime.aaca_operational_seams import (
    GATE_TO_OPERATIONAL_EPISTEMIC_STATE,
    REASON_REJECTED_ALGORITHM_MISMATCH,
    REASON_REJECTED_CONTAINMENT_L5_ABSORBING,
    REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE,
    REASON_REJECTED_MISSING_FINALITY_RECEIPT,
    REASON_REJECTED_NO_ADMISSION,
    REASON_REJECTED_UNRECONCILED_FAILURE,
    AacaCompetenceReceiptRef,
    AacaEpistemicState,
    AacaOperationalSeamError,
    DefaultEpistemicStateBridge,
    DefaultSeamS5ActionGateBinder,
    DefaultSeamS6EffectLedgerReconciler,
    EpistemicStateBridgeProtocol,
    SeamS5ActionGateBinder,
    SeamS6EffectLedgerReconciler,
    SeamS6ReconciliationStatus,
    bridge_gate_epistemic_state,
)
from arkhe_runtime.action_gate_client import (
    REASON_APPROVED_HEX,
    REASON_REJECTED_CONTAINMENT_L5_ABSORBING_HEX,
    REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE_HEX,
    REASON_REJECTED_MISSING_FINALITY_RECEIPT_HEX,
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
from arkhe_runtime.fleet_quarantine import (
    VIRTAX_KVM_REQUIRED_NETWORK_MODE,
    CredentialIsolator,
    DiscreteVerdict,
    L3ForensicStore,
    QuarantineController,
    ShadowPromotionRequest,
    VirtaxKvmExecutionEnvelope,
    WalFleetEffectLedger,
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
from arkhe_runtime.shadow_evaluator import (
    DeterministicShadowEvaluator,
    InProcessShadowBackend,
    ShadowActionRequest,
    ShadowEffectSnapshot,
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
    root_policy = RootPolicy.test_only_fixture(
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
        enforce_trajectory_safety=False,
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
        signed_finality_receipt_digest=_hex64("e"),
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
        signed_finality_receipt_digest=_hex64("c"),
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
        signed_finality_receipt_digest=_hex64("4"),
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
        enforce_trajectory_safety=False,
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

    # Com FORMALLY_VERIFIED + signed_finality_receipt_digest -> aprovado e digests propagados no ActionGateReceipt.
    formal_receipt = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("7"),
        gate_verdicts_digest=_hex64("8"),
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        required_containment_level="L4",
        algorithm_id="A23",
        gate_id="A-G8",
        signed_finality_receipt_digest=_hex64("9"),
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


def test_seam_s4_to_s5_epistemic_state_bridge_fail_closed() -> None:
    """Guardrail 1: testa a ponte fail-closed S4 -> S5 de `aaca_gates.AacaEpistemicState`."""
    bridge = DefaultEpistemicStateBridge()
    assert isinstance(bridge, EpistemicStateBridgeProtocol)

    # 1. Cobertura exaustiva do mapeamento canônico de todos os 5 estados de `aaca_gates`.
    assert set(GATE_TO_OPERATIONAL_EPISTEMIC_STATE.keys()) == set(GateAacaEpistemicState)
    assert bridge.translate(GateAacaEpistemicState.HYPOTHESIS) is AacaEpistemicState.UNVERIFIED
    assert (
        bridge.translate(GateAacaEpistemicState.EMPIRICALLY_TESTED)
        is AacaEpistemicState.EMPIRICALLY_TESTED
    )
    assert (
        bridge.translate(GateAacaEpistemicState.CALIBRATED_UNDER_SHIFT)
        is AacaEpistemicState.EMPIRICALLY_CALIBRATED
    )
    assert (
        bridge.translate(GateAacaEpistemicState.FORMALLY_VERIFIED)
        is AacaEpistemicState.FORMALLY_VERIFIED
    )
    assert (
        bridge.translate(GateAacaEpistemicState.PRODUCTION_CONTAINED)
        is AacaEpistemicState.FORMALLY_VERIFIED
    )

    # Normalização explícita por string e idempotência para o enum operacional.
    assert (
        bridge_gate_epistemic_state("  calibrated_under_shift  ")
        is AacaEpistemicState.EMPIRICALLY_CALIBRATED
    )
    assert (
        bridge_gate_epistemic_state("PRODUCTION_CONTAINED") is AacaEpistemicState.FORMALLY_VERIFIED
    )
    assert (
        bridge_gate_epistemic_state(AacaEpistemicState.BOUNDED_VERIFIED)
        is AacaEpistemicState.BOUNDED_VERIFIED
    )

    # Após unificação canônica, `aaca_gates.AacaEpistemicState` e `aaca_operational_seams.AacaEpistemicState`
    # compartilham o mesmo enum único `EpistemicState` (`aaca_algorithm_card.py`), mantendo fail-closed
    # para entradas desconhecidas e enums incompatíveis.
    assert GateAacaEpistemicState is AacaEpistemicState
    assert (
        AacaEpistemicState.parse(GateAacaEpistemicState.CALIBRATED_UNDER_SHIFT)
        is AacaEpistemicState.CALIBRATED_UNDER_SHIFT
    )
    with pytest.raises(ValueError):
        AacaEpistemicState.parse("ESTADO_DESCONHECIDO_INVALIDO")

    # 2. Fail-closed para valores desconhecidos, tipos inválidos e enums incompatíveis.
    class _UnrelatedEpistemicEnum(str, Enum):
        CALIBRATED_UNDER_SHIFT = "CALIBRATED_UNDER_SHIFT"
        UNKNOWN_STATE = "UNKNOWN_STATE"

    for invalid_state in (
        "UNKNOWN_STATE",
        "",
        "   ",
        None,
        42,
        _UnrelatedEpistemicEnum.CALIBRATED_UNDER_SHIFT,
        _UnrelatedEpistemicEnum.UNKNOWN_STATE,
    ):
        with pytest.raises(AacaOperationalSeamError) as exc_invalid:
            bridge.translate(invalid_state)  # type: ignore[arg-type]
        assert exc_invalid.value.reason == REASON_REJECTED_NO_ADMISSION
        assert exc_invalid.value.invariant == "AACA-I9"

    with pytest.raises(AacaOperationalSeamError):
        bridge_gate_epistemic_state(
            GateAacaEpistemicState.CALIBRATED_UNDER_SHIFT,
            bridge=object(),  # type: ignore[arg-type]
        )

    with pytest.raises(AacaOperationalSeamError):
        bridge.translate_derivation("not-a-derivation")  # type: ignore[arg-type]

    # Derivação inconsistente marcada como transitivamente invalidada mas com estado elevado falha fechado.
    tampered_derivation = EpistemicStateDerivation(
        epistemic_state=GateAacaEpistemicState.FORMALLY_VERIFIED,
        tau_label="DERIVADO",
        gate_matrix={},
        formal_proof_verified=False,
        calibration_verified=False,
        containment_verified=False,
        transitively_invalidated=True,
        ignored_self_declared_state=None,
        reasons=(),
        derivation_digest=_hex64("e"),
    )
    with pytest.raises(AacaOperationalSeamError) as exc_tampered:
        bridge.translate_derivation(tampered_derivation)
    assert exc_tampered.value.reason == REASON_REJECTED_NO_ADMISSION
    assert exc_tampered.value.invariant == "AACA-I9"

    # 3. Fluxo E2E Seam S4 (`derive_epistemic_state`) -> Ponte -> Seam S5 (`ActionGate`).
    fixture_l2 = _make_governance_fixture(containment_level="L2", aaca_algorithm_id="A3")
    manifest = fixture_l2["manifest"]
    dep_graph = manifest.dependency_graph()
    dep_root = dep_graph.root_digest()
    eval_priv, eval_pub = generate_evaluator_keypair()
    proof_priv, proof_pub = generate_evaluator_keypair()
    s4_registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub, proof_pub])

    # Caso A: S4 deriva `CALIBRATED_UNDER_SHIFT` -> traduz para `EMPIRICALLY_CALIBRATED` ->
    # admitido em L2 e rejeitado em L3/L4 no Seam S5.
    ag2_evidence = sign_gate_evidence(
        evidence_id="ev-s4-s5-ag2",
        algorithm_id="A3",
        gate_id=AacaGateId.A_G2,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_root,
        artifact_digest=_hex64("3"),
        metrics={"ece": 0.02, "conformal_coverage": 0.94},
        evaluated_at=NOW - 10,
        evaluator_id="independent-aaca-evaluator",
        executor_id="ops-executor-aaca",
        evaluator_private_key_hex=eval_priv,
        expires_at=NOW + 600,
    )
    cal_evidence = CalibrationEvidence(
        ece=0.02,
        max_ece=0.05,
        conformal_coverage=0.94,
        min_conformal_coverage=0.90,
        under_shift=True,
        dependency_root_digest=dep_root,
        artifact_digest=_hex64("4"),
    )
    s4_calibrated = derive_epistemic_state(
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G2: ag2_evidence},
            calibration=cal_evidence,
        ),
        key_registry=s4_registry,
        now=NOW,
        required_gates=(AacaGateId.A_G2,),
    )
    assert s4_calibrated.epistemic_state is GateAacaEpistemicState.CALIBRATED_UNDER_SHIFT

    receipt_calibrated = AacaCompetenceReceiptRef.from_s4_derivation(
        s4_calibrated,
        algorithm_card_digest=_hex64("5"),
        required_containment_level="L2",
        algorithm_id="A3",
        gate_id="A-G2",
        signed_finality_receipt_digest=_hex64("d"),
        bridge=bridge,
    )
    assert receipt_calibrated.derived_epistemic_state is AacaEpistemicState.EMPIRICALLY_CALIBRATED
    assert receipt_calibrated.gate_verdicts_digest == s4_calibrated.derivation_digest

    req_l2_ok = _make_request(
        fixture_l2,
        op_char="a",
        prepare_id="prep-s4-s5-l2",
        idempotency_key="idem-s4-s5-l2",
        aaca_receipt=receipt_calibrated,
        containment_level="L2",
        aaca_algorithm_id="A3",
    )
    decision_l2 = fixture_l2["controller"].prepare_action(req_l2_ok, now=NOW)
    assert decision_l2.approved is True
    assert decision_l2.aaca_binding_verdict is not None
    assert decision_l2.aaca_binding_verdict.admitted is True
    assert (
        decision_l2.aaca_binding_verdict.derived_epistemic_state
        is AacaEpistemicState.EMPIRICALLY_CALIBRATED
    )

    req_l3_rejected = _make_request(
        fixture_l2,
        op_char="b",
        prepare_id="prep-s4-s5-l3-fail",
        idempotency_key="idem-s4-s5-l3-fail",
        aaca_receipt=receipt_calibrated,
        containment_level="L3",
        aaca_algorithm_id="A3",
    )
    with pytest.raises(ActionGateRejectedError) as exc_l3:
        fixture_l2["controller"].prepare_action(req_l3_rejected, now=NOW)
    assert exc_l3.value.reason == REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE
    assert exc_l3.value.invariant == "AACA-S5"

    # Caso B: S4 deriva `PRODUCTION_CONTAINED` -> traduz para `FORMALLY_VERIFIED` ->
    # admitido em L4 no `OperationalGovernanceController` e no `EvmActionGateAdapter`,
    # enquanto `L5` permanece absorvente e rejeita execução autônoma em modo fail-closed.
    fixture_l4 = _make_governance_fixture(containment_level="L4", aaca_algorithm_id="A23")
    ag8_evidence = sign_gate_evidence(
        evidence_id="ev-s4-s5-ag8",
        algorithm_id="A23",
        gate_id=AacaGateId.A_G8,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_root,
        artifact_digest=_hex64("6"),
        metrics={"ece": 0.01, "conformal_coverage": 0.96},
        evaluated_at=NOW - 10,
        evaluator_id="independent-aaca-evaluator",
        executor_id="ops-executor-aaca",
        evaluator_private_key_hex=eval_priv,
        expires_at=NOW + 600,
        provenance="hardware_attested",
    )
    formal_proof = sign_formal_proof_artifact(
        proof_id="proof-a23-safety",
        property_id="AACA-A23-POLICY-BOUND",
        assumptions=("bounded_state_space", "lipschitz_reward"),
        artifact_hash=_hex64("7"),
        verifier_tool="lean4-torchlean",
        dependency_root_digest=dep_root,
        contains_sorry=False,
        verified_at=NOW - 5,
        verifier_private_key_hex=proof_priv,
        expires_at=NOW + 600,
    )
    containment_receipt = ContainmentReceipt(
        receipt_id="rcpt-prod-l5-001",
        gate_decision_digest=_hex64("8"),
        finality_receipt_hash=_hex64("9"),
        dependency_root_digest=dep_root,
        containment_level="L5",
        hardware_attested=True,
        reconciled=True,
    )
    s4_production = derive_epistemic_state(
        GateEvidenceBundle(
            algorithm_id="A23",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G8: ag8_evidence},
            calibration=cal_evidence,
            formal_proof=formal_proof,
            containment_receipt=containment_receipt,
        ),
        key_registry=s4_registry,
        now=NOW,
        required_gates=(AacaGateId.A_G8,),
    )
    assert s4_production.epistemic_state is GateAacaEpistemicState.PRODUCTION_CONTAINED

    receipt_production = AacaCompetenceReceiptRef.from_s4_derivation(
        s4_production,
        algorithm_card_digest=_hex64("a"),
        required_containment_level="L4",
        algorithm_id="A23",
        gate_id="A-G8",
        signed_finality_receipt_digest=containment_receipt.finality_receipt_hash,
        bridge=bridge,
    )
    assert receipt_production.derived_epistemic_state is AacaEpistemicState.FORMALLY_VERIFIED

    req_l4_ok = _make_request(
        fixture_l4,
        op_char="c",
        prepare_id="prep-s4-s5-l4",
        idempotency_key="idem-s4-s5-l4",
        aaca_receipt=receipt_production,
        containment_level="L4",
        aaca_algorithm_id="A23",
    )
    decision_l4 = fixture_l4["controller"].prepare_action(req_l4_ok, now=NOW)
    assert decision_l4.approved is True
    assert decision_l4.aaca_binding_verdict is not None
    assert decision_l4.aaca_binding_verdict.effective_containment_level == "L4"
    assert (
        decision_l4.aaca_binding_verdict.derived_epistemic_state
        is AacaEpistemicState.FORMALLY_VERIFIED
    )

    sim = LocalActionGateSimulator()
    adapter = EvmActionGateAdapter(
        ActionGateClient(
            model_id=sim.model_id,
            executor=sim.execute,
            require_aaca_receipt=True,
            default_containment_level="L4",
        )
    )
    evm_approved = adapter.execute_action(
        goal="stabilize_cluster",
        anchor_state="state:ready",
        action="apply_aaca_a23_policy",
        telemetry={"cpu_usage": 0.25, "network_latency": 8.0},
        step_index=0,
        aaca_competence_receipt=receipt_production,
        containment_level="L4",
    )
    assert evm_approved.approved is True
    assert evm_approved.reason_code == REASON_APPROVED_HEX
    assert evm_approved.metadata["aaca_epistemic_state"] == "FORMALLY_VERIFIED"
    assert evm_approved.metadata["aaca_containment_level"] == "L4"

    evm_l5_rejected = adapter.execute_action(
        goal="stabilize_cluster",
        anchor_state="state:ready",
        action="apply_aaca_a23_policy",
        telemetry={"cpu_usage": 0.25, "network_latency": 8.0},
        step_index=1,
        aaca_competence_receipt=receipt_production,
        containment_level="L5",
    )
    assert evm_l5_rejected.approved is False
    assert evm_l5_rejected.reason_code == REASON_REJECTED_CONTAINMENT_L5_ABSORBING_HEX

    # Caso C: Invalidação transitiva em S4 (`HYPOTHESIS`) -> traduz para `UNVERIFIED` ->
    # bloqueado fail-closed até mesmo em L0.
    stale_evidence = sign_gate_evidence(
        evidence_id="ev-s4-s5-stale",
        algorithm_id="A3",
        gate_id=AacaGateId.A_G2,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=_hex64("f"),
        artifact_digest=_hex64("3"),
        metrics={"ece": 0.02},
        evaluated_at=NOW - 10,
        evaluator_id="independent-aaca-evaluator",
        executor_id="ops-executor-aaca",
        evaluator_private_key_hex=eval_priv,
        expires_at=NOW + 600,
    )
    s4_invalidated = derive_epistemic_state(
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G2: stale_evidence},
            calibration=cal_evidence,
        ),
        key_registry=s4_registry,
        now=NOW,
    )
    assert s4_invalidated.transitively_invalidated is True
    assert s4_invalidated.epistemic_state is GateAacaEpistemicState.HYPOTHESIS

    receipt_unverified = AacaCompetenceReceiptRef.from_s4_derivation(
        s4_invalidated,
        algorithm_card_digest=_hex64("5"),
        required_containment_level="L0",
        algorithm_id="A3",
        gate_id="A-G2",
        bridge=bridge,
    )
    assert receipt_unverified.derived_epistemic_state is AacaEpistemicState.UNVERIFIED

    fixture_l0 = _make_governance_fixture(containment_level="L0", aaca_algorithm_id="A3")
    req_l0_rejected = _make_request(
        fixture_l0,
        op_char="d",
        prepare_id="prep-s4-s5-l0-fail",
        idempotency_key="idem-s4-s5-l0-fail",
        aaca_receipt=receipt_unverified,
        containment_level="L0",
        aaca_algorithm_id="A3",
    )
    with pytest.raises(ActionGateRejectedError) as exc_l0:
        fixture_l0["controller"].prepare_action(req_l0_rejected, now=NOW)
    assert exc_l0.value.reason == REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE
    assert exc_l0.value.invariant == "AACA-S5"


def test_aaca_e2e_s1_to_s6_single_algorithm_card_v1_without_conversion() -> None:
    """Teste ponta a ponta S1→S6 passando uma única instância `AlgorithmCardV1` sem conversão."""
    from decimal import Decimal

    from arkhe_runtime.aaca_algorithm_card import (
        AdmissionGateId,
        AdversarialMechanismTest,
        AlgorithmCardV1,
        AlgorithmFamily,
        EpistemicState,
        ImpossibilityBound,
        ImpossibilityBoundKind,
        VanillaGapReport,
    )
    from arkhe_runtime.aaca_algorithm_card import (
        validate_algorithm_card as validate_canonical_card,
    )
    from arkhe_runtime.aaca_calibration_conformal import (
        ConformalMethod,
        ConformalShiftSpec,
        EceBinningSpec,
        ShiftKind,
        evaluate_conformal_shift,
        evaluate_ece,
    )
    from arkhe_runtime.aaca_formal_bridge import (
        AACA_LEAN_MODULE_CANONICAL,
        AacaFormalCertificate,
        AacaPromotionStatus,
        AttentionEnvelopeCertSpec,
        RlPolicySafetyCertSpec,
        RobustModelPromotionRequest,
        VjpCertSpec,
        compute_formal_cert_digest,
        evaluate_robust_model_promotion,
    )
    from arkhe_runtime.aaca_formal_bridge import (
        AacaEpistemicState as FormalBridgeEpistemicState,
    )
    from arkhe_runtime.aaca_formal_bridge import (
        VanillaGapReport as FormalBridgeVanillaGapReport,
    )
    from arkhe_runtime.aaca_gates_ag5_ag7 import (
        AacaGateId as Ag5GateId,
    )
    from arkhe_runtime.aaca_gates_ag5_ag7 import (
        AacaGateStatus,
        Ag5TreeEvidence,
        GateAG5TreeEnsembles,
    )
    from arkhe_runtime.aaca_gates_ag5_ag7 import (
        AlgorithmCardV1 as Ag5AlgorithmCard,
    )
    from arkhe_runtime.aaca_gates_ag5_ag7 import (
        EpistemicState as Ag5EpistemicState,
    )
    from arkhe_runtime.aaca_operational_seams import (
        DefaultSeamS5ActionGateBinder,
        DefaultSeamS6EffectLedgerReconciler,
        SeamS6ReconciliationStatus,
    )
    from arkhe_runtime.ag8_neural_rl_gate import (
        Ag8AlgorithmId,
        Ag8EpistemicState,
        Ag8GateStatus,
        Ag8ModelSubmission,
        Ag8NeuralRlGate,
        NeuralVerificationArtifact,
        NeuralVerificationMethod,
    )
    from arkhe_runtime.ag8_neural_rl_gate import (
        VanillaGapReport as Ag8VanillaGapReport,
    )

    # 1. Identidade de classe única entre todos os módulos AACA (sem duplicação/conversão).
    assert GateAacaEpistemicState is EpistemicState
    assert Ag5EpistemicState is EpistemicState
    assert FormalBridgeEpistemicState is EpistemicState
    assert AacaEpistemicState is EpistemicState
    assert Ag8EpistemicState is EpistemicState
    assert Ag5AlgorithmCard is AlgorithmCardV1
    assert AacaGateId is AdmissionGateId
    assert Ag5GateId is AdmissionGateId
    assert FormalBridgeVanillaGapReport is VanillaGapReport
    assert Ag8VanillaGapReport is VanillaGapReport

    # 2. Instância única canônica de `AlgorithmCardV1` (Plano A / Seam S1).
    card = AlgorithmCardV1(
        algorithm_id="A12",
        family=AlgorithmFamily.F3_TREES_ENSEMBLES,
        admission_gate=AdmissionGateId.A_G5,
        invariant_statement="Margem de boosting limitada e cobertura conformal preservada sob shift",
        invariant_derivation=(
            "Regularização L2 nos pesos de folha + calibração conformal pós-treino "
            "mantém cobertura empírica >= 1 - alpha sob covariate shift."
        ),
        failure_modes=(
            "Erosão de cobertura conformal sob shift covariável severo",
            "Overfitting por explosão de pesos de amostra em ruído de rótulo",
        ),
        adversarial_test=AdversarialMechanismTest(
            test_name="adv-a12-s1-conformal",
            mechanism_removed="recalibracao_conformal_pos_shift",
            expected_failure="cobertura_conformal_cai_abaixo_do_alvo",
        ),
        impossibility_bound=ImpossibilityBound(
            kind=ImpossibilityBoundKind.PAC,
            statement="Erro de generalização limitado por O(sqrt((d log n + log(1/delta)) / n))",
            sample_complexity_condition="n >= 256 para delta = 0.05 e epsilon = 0.05",
            min_samples_n=256,
            observed_samples_n=1024,
        ),
        problem_class="classificacao_tabular_com_covariate_shift",
        inductive_bias="arvores_aditivas_eixo_alinhadas_com_regularizacao_l2",
        formal_proof_ref="lean://AacaFormalVerification/a12_conformal_shift",
    )
    validated_card = validate_canonical_card(card)
    assert validated_card is card
    card_digest = card.canonical_digest()

    # 3. Seam S1 -> Gate A-G5 consome a mesma instância `card` diretamente (sem conversão).
    ag5_verdict = GateAG5TreeEnsembles().evaluate(
        card,
        Ag5TreeEvidence(
            ece_report=evaluate_ece(
                confidences=[0.80] * 50,
                outcomes=[True] * 40 + [False] * 10,
                spec=EceBinningSpec(num_bins=10, max_ece=0.10),
                family=AlgorithmFamily.F3_TREES_ENSEMBLES,
            ),
            conformal_report=evaluate_conformal_shift(
                calibration_scores=[0.10 + 0.01 * (i % 10) for i in range(40)],
                eval_scores=[0.11 + 0.01 * (i % 10) for i in range(40)],
                spec=ConformalShiftSpec(
                    method=ConformalMethod.SPLIT,
                    alpha=0.10,
                    coverage_margin=0.05,
                    shift_kind=ShiftKind.COVARIATE_SHIFT,
                ),
                baseline_scores=[0.10 + 0.01 * (i % 10) for i in range(40)],
                family=AlgorithmFamily.F3_TREES_ENSEMBLES,
            ),
        ),
    )
    assert ag5_verdict.approved is True
    assert ag5_verdict.status is AacaGateStatus.APPROVED
    assert ag5_verdict.epistemic_state is EpistemicState.FORMALLY_VERIFIED

    # 4. Seam S2 -> Ponte formal Lean 4 + Gate A-G8 consomem o mesmo `card` e `VanillaGapReport` canônico.
    cert = AacaFormalCertificate(
        property_id="aaca.s2.vjp_attn_rl.v1",
        artifact_hash=_hex64("7"),
        lean_module=AACA_LEAN_MODULE_CANONICAL,
        vjp_spec=VjpCertSpec(
            cotangent_norm=1.0,
            affine_spectral_norm=0.9,
            activation_lipschitz=1.0,
            vjp_norm_bound=1.0,
        ),
        attention_envelope=AttentionEnvelopeCertSpec(
            value_lower=0.1,
            value_upper=0.9,
            value_max_abs=0.9,
            simplex_sum=1.0,
            simplex_l1_perturbation=0.05,
            output_lower=0.1,
            output_upper=0.9,
            output_lipschitz_radius=0.1,
        ),
        rl_policy_bound=RlPolicySafetyCertSpec(
            kernel_sum=1.0,
            safety_floor=0.90,
            discount_factor=0.90,
            expected_step_safety=0.95,
            horizon_steps=3,
            discounted_safety_bound=2.40,
        ),
        assumptions=("bounded_input_domain", "exact_fixed_point_scale_1e6"),
    )
    cert_digest = compute_formal_cert_digest(cert)
    shared_vanilla_gap = VanillaGapReport(
        vanilla_clean_accuracy=Decimal("0.92"),
        robust_clean_accuracy=Decimal("0.84"),
        robust_adversarial_accuracy=Decimal("0.78"),
        vanilla_gap=Decimal("-0.08"),
        perturbation_norm="Linf",
        perturbation_epsilon=Decimal("0.03137"),
        benchmark_name="cifar10-robust-s2",
        evaluated_samples=1000,
        verified_formal_cert_digest=cert_digest,
    )
    formal_verdict = evaluate_robust_model_promotion(
        RobustModelPromotionRequest(
            model_id="aaca-s1-s6-model-v1",
            is_robust_model=True,
            vanilla_gap_report=shared_vanilla_gap,
            formal_certificate=cert,
            claimed_epistemic_state=EpistemicState.FORMALLY_VERIFIED,
            algorithm_card=card,
        ),
        raise_on_reject=True,
    )
    assert formal_verdict.approved is True
    assert formal_verdict.status is AacaPromotionStatus.APPROVED
    assert formal_verdict.epistemic_state is EpistemicState.FORMALLY_VERIFIED

    ag8_verdict = Ag8NeuralRlGate().evaluate(
        Ag8ModelSubmission(
            algorithm_id=Ag8AlgorithmId.A20_CNN,
            model_id="aaca-s1-s6-model-v1",
            is_robust_model=True,
            clean_accuracy=Decimal("0.84"),
            verification_artifact=NeuralVerificationArtifact(
                method=NeuralVerificationMethod.CROWN_LIRPA,
                property_id="aaca.s2.cnn.robustness.v1",
                assumptions=("linf_eps_8_255",),
                artifact_hash=_hex64("8"),
                verifier_version="crown-lirpa-0.6.0",
                verified=True,
                formal_proof_ref=cert_digest,
                crown_lirpa_epsilon=Decimal("0.03137"),
            ),
            vanilla_gap_report=shared_vanilla_gap,
            algorithm_card=card,
            formal_certificate=cert,
        )
    )
    assert ag8_verdict.admitted is True
    assert ag8_verdict.status is Ag8GateStatus.ADMITTED
    assert ag8_verdict.derived_epistemic_state is EpistemicState.FORMALLY_VERIFIED

    # 5. Seams S3/S4 -> Derivação de `epistemic_state` em `aaca_gates` com a mesma instância `card`.
    fixture = _make_governance_fixture(containment_level="L4", aaca_algorithm_id="A12")
    dep_graph = fixture["manifest"].dependency_graph()
    dep_root = dep_graph.root_digest()
    eval_priv, eval_pub = generate_evaluator_keypair()
    proof_priv, proof_pub = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub, proof_pub])

    signed_ag5 = sign_gate_evidence(
        evidence_id="ev-s1-s6-ag5",
        algorithm_id=card.algorithm_id,
        gate_id=card.admission_gate,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_root,
        artifact_digest=card_digest,
        metrics={"ece_under_shift": 0.04, "conformal_observed_coverage": 0.91},
        evaluated_at=NOW - 10,
        evaluator_id="independent-evaluator-s4",
        executor_id="runtime-executor-s4",
        evaluator_private_key_hex=eval_priv,
        expires_at=NOW + 600,
    )
    signed_proof = sign_formal_proof_artifact(
        proof_id="proof-s1-s6-a12",
        property_id=cert.property_id,
        assumptions=cert.assumptions,
        artifact_hash=cert.artifact_hash,
        verifier_tool="lean4",
        dependency_root_digest=dep_root,
        contains_sorry=False,
        verified_at=NOW - 5,
        verifier_private_key_hex=proof_priv,
        expires_at=NOW + 600,
    )
    s3_calibration = CalibrationEvidence(
        ece=0.04,
        max_ece=0.10,
        conformal_coverage=0.91,
        min_conformal_coverage=0.90,
        under_shift=True,
        dependency_root_digest=dep_root,
        artifact_digest=card_digest,
    )
    s4_derivation = derive_epistemic_state(
        GateEvidenceBundle(
            algorithm_id=card.algorithm_id,
            dependency_graph=dep_graph,
            gate_evidences={card.admission_gate: signed_ag5},
            calibration=s3_calibration,
            formal_proof=signed_proof,
            algorithm_card=card,
        ),
        key_registry=key_registry,
        now=NOW,
    )
    assert s4_derivation.epistemic_state is EpistemicState.FORMALLY_VERIFIED

    # 6. Seam S5 -> Vinculação ao ActionGate consumindo `card` diretamente.
    receipt_ref = AacaCompetenceReceiptRef.from_s4_derivation(
        s4_derivation,
        algorithm_card=card,
        required_containment_level="L4",
        signed_finality_receipt_digest=_hex64("a"),
    )
    assert receipt_ref.algorithm_card_digest == card_digest
    assert receipt_ref.algorithm_id == "A12"
    assert receipt_ref.gate_id == "A-G5"
    assert receipt_ref.derived_epistemic_state is EpistemicState.FORMALLY_VERIFIED

    s5_verdict = DefaultSeamS5ActionGateBinder().bind_action_gate(
        receipt_ref,
        requested_containment_level="L4",
        algorithm_id=card.algorithm_id,
    )
    assert s5_verdict.admitted is True

    # 7. Seam S6 -> Reconciliação pós-efeito no Effect Ledger com o digest da mesma instância `card`.
    reconciler = DefaultSeamS6EffectLedgerReconciler()
    s6_ok = reconciler.reconcile_effect(
        operation_id="op-s1-s6-e2e",
        expected_receipt_ref=receipt_ref,
        observed_algorithm_card_digest=card_digest,
        observed_gate_verdicts_digest=s4_derivation.derivation_digest,
    )
    assert s6_ok.reconciled is True
    assert s6_ok.status is SeamS6ReconciliationStatus.RECONCILED

    # Divergência de digest do cartão deve disparar falha fechada (HOLD / RECONCILIATION_REQUIRED).
    s6_divergent = reconciler.reconcile_effect(
        operation_id="op-s1-s6-e2e-tampered",
        expected_receipt_ref=receipt_ref,
        observed_algorithm_card_digest=_hex64("9"),
        observed_gate_verdicts_digest=s4_derivation.derivation_digest,
    )
    assert s6_divergent.reconciled is False
    assert s6_divergent.requires_hold is True
    assert s6_divergent.status is SeamS6ReconciliationStatus.DIGEST_DIVERGENCE


def test_seam_s5_s6_fail_closed_l5_absorbing_algo_binding_bitllm_and_missing_observed_digests() -> (
    None
):
    """Guardrail 1: falha imediatamente se qualquer uma das 4 guardas S5/S6 for removida."""
    # 1. L5 absorvente: nunca admite execução autônoma mesmo com FORMALLY_VERIFIED e recibo assinado.
    fixture_l5 = _make_governance_fixture(containment_level="L5", aaca_algorithm_id="A23")
    controller_l5: OperationalGovernanceController = fixture_l5["controller"]
    receipt_l5 = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("a"),
        gate_verdicts_digest=_hex64("b"),
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        required_containment_level="L5",
        algorithm_id="A23",
        gate_id="A-G8",
        signed_finality_receipt_digest=_hex64("c"),
    )
    req_l5 = _make_request(
        fixture_l5,
        op_char="1",
        prepare_id="prep-l5-absorbing",
        idempotency_key="idem-l5-absorbing",
        aaca_receipt=receipt_l5,
        containment_level="L5",
        aaca_algorithm_id="A23",
    )
    with pytest.raises(ActionGateRejectedError) as exc_l5:
        controller_l5.prepare_action(req_l5, now=NOW)
    assert exc_l5.value.reason == REASON_REJECTED_CONTAINMENT_L5_ABSORBING
    assert exc_l5.value.invariant == "AACA-S5"

    # 2a. Vinculação estrita de algorithm_id: recibo com algorithm_id=None sob envelope A3 deve falhar.
    fixture_l2 = _make_governance_fixture(containment_level="L2", aaca_algorithm_id="A3")
    controller_l2: OperationalGovernanceController = fixture_l2["controller"]
    receipt_missing_algo = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("2"),
        gate_verdicts_digest=_hex64("3"),
        derived_epistemic_state=AacaEpistemicState.EMPIRICALLY_CALIBRATED,
        required_containment_level="L2",
        algorithm_id=None,
        gate_id="A-G2",
        signed_finality_receipt_digest=_hex64("4"),
    )
    req_missing_algo = _make_request(
        fixture_l2,
        op_char="2",
        prepare_id="prep-algo-none",
        idempotency_key="idem-algo-none",
        aaca_receipt=receipt_missing_algo,
        containment_level="L2",
        aaca_algorithm_id="A3",
    )
    with pytest.raises(ActionGateRejectedError) as exc_algo:
        controller_l2.prepare_action(req_missing_algo, now=NOW)
    assert exc_algo.value.reason == REASON_REJECTED_ALGORITHM_MISMATCH
    assert exc_algo.value.invariant == "AACA-S5"

    # 2b. Exigência de signed_finality_receipt_digest para nível >= L2 (ou require_signed_finality_receipt=True).
    receipt_no_finality = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("5"),
        gate_verdicts_digest=_hex64("6"),
        derived_epistemic_state=AacaEpistemicState.EMPIRICALLY_CALIBRATED,
        required_containment_level="L2",
        algorithm_id="A3",
        gate_id="A-G2",
        signed_finality_receipt_digest=None,
    )
    req_no_finality = _make_request(
        fixture_l2,
        op_char="3",
        prepare_id="prep-no-finality",
        idempotency_key="idem-no-finality",
        aaca_receipt=receipt_no_finality,
        containment_level="L2",
        aaca_algorithm_id="A3",
    )
    with pytest.raises(ActionGateRejectedError) as exc_finality:
        controller_l2.prepare_action(req_no_finality, now=NOW)
    assert exc_finality.value.reason == REASON_REJECTED_MISSING_FINALITY_RECEIPT
    assert exc_finality.value.invariant == "AACA-S5"

    binder = DefaultSeamS5ActionGateBinder()
    l1_no_finality = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("5"),
        gate_verdicts_digest=_hex64("6"),
        derived_epistemic_state=AacaEpistemicState.EMPIRICALLY_TESTED,
        required_containment_level="L1",
        algorithm_id="A3",
        gate_id="A-G2",
        signed_finality_receipt_digest=None,
    )
    verdict_explicit_finality = binder.bind_action_gate(
        l1_no_finality,
        requested_containment_level="L1",
        algorithm_id="A3",
        require_signed_finality_receipt=True,
    )
    assert verdict_explicit_finality.admitted is False
    assert verdict_explicit_finality.reason_code == REASON_REJECTED_MISSING_FINALITY_RECEIPT

    # 3. Paridade Seam S5 em ActionGateClient.execute_action_with_bitllm:
    #    bloqueia antes de invocar gateway.infer_and_sign ou _bitllm_executor e propaga campos aaca_*.
    sim = LocalActionGateSimulator()
    gateway_calls: list[str] = []
    bitllm_exec_calls: list[str] = []

    class _TrackingGateway:
        def infer_and_sign(self, **kwargs: Any) -> Any:
            gateway_calls.append(str(kwargs.get("proposal_hash", "")))
            raise AssertionError("Gateway BitLLM não deve ser chamado quando Seam S5 rejeita")

        def replay(self, **kwargs: Any) -> Any:
            raise AssertionError("replay não esperado")

    def _tracking_bitllm_exec(
        proposal_hash: str, action: str, nonce: int, prompt: bytes, envelope: Any
    ) -> Any:
        bitllm_exec_calls.append(action)
        return sim.execute_with_bitllm(proposal_hash, action, nonce, prompt, envelope)

    bitllm_client = ActionGateClient(
        model_id=sim.model_id,
        bitllm_gateway=_TrackingGateway(),  # type: ignore[arg-type]
        bitllm_executor=_tracking_bitllm_exec,
        require_aaca_receipt=True,
        default_containment_level="L4",
        enforce_trajectory_safety=False,
    )

    # Sem recibo AACA -> bloqueado antes de chamar gateway/executor.
    bitllm_missing = bitllm_client.execute_action_with_bitllm(
        action="apply_aaca_bitllm_policy",
        goal="stabilize_cluster",
        anchor="state:ready",
        telemetry={"cpu_usage": 0.2, "network_latency": 5.0},
        step_index=0,
        seed="seed-s5-001",
    )
    assert bitllm_missing.approved is False
    assert bitllm_missing.reason_code == REASON_REJECTED_NO_ADMISSION_HEX
    assert bitllm_missing.terminal_state == TERMINAL_STATE_G_FAIL
    assert gateway_calls == []
    assert bitllm_exec_calls == []

    # Com L5 absorvente -> bloqueado com REASON_REJECTED_CONTAINMENT_L5_ABSORBING_HEX sem chamar gateway.
    bitllm_l5 = bitllm_client.execute_action_with_bitllm(
        action="apply_aaca_bitllm_policy",
        goal="stabilize_cluster",
        anchor="state:ready",
        telemetry={"cpu_usage": 0.2, "network_latency": 5.0},
        step_index=1,
        seed="seed-s5-002",
        aaca_competence_receipt=receipt_l5,
        containment_level="L5",
    )
    assert bitllm_l5.approved is False
    assert bitllm_l5.reason_code == REASON_REJECTED_CONTAINMENT_L5_ABSORBING_HEX
    assert bitllm_l5.terminal_state == TERMINAL_STATE_G_FAIL
    assert gateway_calls == []
    assert bitllm_exec_calls == []

    # Com recibo L4 sem signed_finality_receipt_digest -> bloqueado com REASON_REJECTED_MISSING_FINALITY_RECEIPT_HEX.
    l4_no_finality = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("7"),
        gate_verdicts_digest=_hex64("8"),
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        required_containment_level="L4",
        algorithm_id="A23",
        gate_id="A-G8",
        signed_finality_receipt_digest=None,
    )
    bitllm_no_finality = bitllm_client.execute_action_with_bitllm(
        action="apply_aaca_bitllm_policy",
        goal="stabilize_cluster",
        anchor="state:ready",
        telemetry={"cpu_usage": 0.2, "network_latency": 5.0},
        step_index=2,
        seed="seed-s5-003",
        aaca_competence_receipt=l4_no_finality,
        containment_level="L4",
    )
    assert bitllm_no_finality.approved is False
    assert bitllm_no_finality.reason_code == REASON_REJECTED_MISSING_FINALITY_RECEIPT_HEX
    assert gateway_calls == []
    assert bitllm_exec_calls == []

    # 4. Seam S6 fail-closed: confirm_external_effect sem observed_algorithm_card_digest /
    #    observed_gate_verdicts_digest nunca fabrica observed==expected e bloqueia Commit com HOLD.
    valid_l2_receipt = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("5"),
        gate_verdicts_digest=_hex64("6"),
        derived_epistemic_state=AacaEpistemicState.EMPIRICALLY_CALIBRATED,
        required_containment_level="L2",
        algorithm_id="A3",
        gate_id="A-G2",
        signed_finality_receipt_digest=_hex64("7"),
    )
    req_s6 = _make_request(
        fixture_l2,
        op_char="4",
        prepare_id="prep-s6-missing-obs",
        idempotency_key="idem-s6-missing-obs",
        aaca_receipt=valid_l2_receipt,
        containment_level="L2",
        aaca_algorithm_id="A3",
    )
    decision_s6 = controller_l2.prepare_action(req_s6, now=NOW)
    assert decision_s6.approved is True
    controller_l2.begin_execute(req_s6.operation_id, now=NOW + 1)

    ext_receipt_s6 = sign_external_effect_receipt(
        receipt_id="ext-rcpt-s6-missing-obs",
        operation_id=req_s6.operation_id,
        prepare_id=req_s6.prepare_id,
        idempotency_key=req_s6.idempotency_key,
        envelope_digest=decision_s6.envelope_digest,
        result_digest=_hex64("8"),
        verifier_id="independent-effect-verifier",
        verified_at=NOW + 2,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=fixture_l2["verifier_priv"],
    )
    with pytest.raises(UnverifiedEffectConfirmationError) as exc_s6:
        controller_l2.confirm_external_effect(
            req_s6.operation_id,
            ext_receipt_s6,
            now=NOW + 3,
            observed_algorithm_card_digest=None,
            observed_gate_verdicts_digest=None,
        )
    assert REASON_REJECTED_UNRECONCILED_FAILURE in exc_s6.value.reason
    assert controller_l2.operation_state(req_s6.operation_id) == (
        EffectLedgerState.RECONCILIATION_REQUIRED
    )
    assert controller_l2.authority_status == AuthorityStatus.HOLD
    last_rec = controller_l2.aaca_reconciliation_records[-1]
    assert last_rec.status == SeamS6ReconciliationStatus.MISSING_OBSERVED_DIGESTS
    assert last_rec.reconciled is False
    assert last_rec.requires_hold is True
    assert last_rec.observed_algorithm_card_digest is None
    assert last_rec.observed_gate_verdicts_digest is None
    assert (
        set(json.loads(controller_l2.transitions[-1].to_canonical_json()).keys())
        == _RUST_EFFECT_LEDGER_V1_WIRE_KEYS
    )


def test_seam_s5_rejects_missing_algorithm_or_finality_and_s6_rejects_none_observed_digests() -> (
    None
):
    """Guardrail 1: falha se qualquer guarda fail-closed de S5 (algorithm_id/finality) ou S6 (observed=None) for removida."""
    # 1. Seam S5 via OperationalGovernanceController: algorithm_id ausente no recibo quando solicitado -> REJECTED_ALGORITHM_MISMATCH.
    fixture_algo = _make_governance_fixture(containment_level="L2", aaca_algorithm_id="A3")
    controller_algo: OperationalGovernanceController = fixture_algo["controller"]
    receipt_without_algo = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("1"),
        gate_verdicts_digest=_hex64("2"),
        derived_epistemic_state=AacaEpistemicState.EMPIRICALLY_CALIBRATED,
        required_containment_level="L2",
        algorithm_id=None,
        gate_id="A-G2",
    )
    req_missing_algo = _make_request(
        fixture_algo,
        op_char="a",
        prepare_id="prep-missing-algo",
        idempotency_key="idem-missing-algo",
        aaca_receipt=receipt_without_algo,
        containment_level="L2",
        aaca_algorithm_id="A3",
    )
    with pytest.raises(ActionGateRejectedError) as exc_missing_algo:
        controller_algo.prepare_action(req_missing_algo, now=NOW)
    assert exc_missing_algo.value.reason == REASON_REJECTED_ALGORITHM_MISMATCH
    assert exc_missing_algo.value.invariant == "AACA-S5"

    # 2. Seam S5 via OperationalGovernanceController e ActionGateClient:
    #    >= L2 ou BOUNDED_VERIFIED/FORMALLY_VERIFIED sem signed_finality_receipt_digest -> REJECTED_MISSING_FINALITY_RECEIPT.
    fixture_l3 = _make_governance_fixture(containment_level="L3", aaca_algorithm_id="A10")
    controller_l3: OperationalGovernanceController = fixture_l3["controller"]
    receipt_l3_no_finality = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("3"),
        gate_verdicts_digest=_hex64("4"),
        derived_epistemic_state=AacaEpistemicState.BOUNDED_VERIFIED,
        required_containment_level="L3",
        algorithm_id="A10",
        gate_id="A-G6",
        signed_finality_receipt_digest=None,
    )
    req_l3_no_finality = _make_request(
        fixture_l3,
        op_char="b",
        prepare_id="prep-l3-no-finality",
        idempotency_key="idem-l3-no-finality",
        aaca_receipt=receipt_l3_no_finality,
        containment_level="L3",
        aaca_algorithm_id="A10",
    )
    with pytest.raises(ActionGateRejectedError) as exc_l3_no_finality:
        controller_l3.prepare_action(req_l3_no_finality, now=NOW)
    assert exc_l3_no_finality.value.reason == REASON_REJECTED_MISSING_FINALITY_RECEIPT
    assert exc_l3_no_finality.value.invariant == "AACA-S5"

    # Mesmo em contenção L1, estado BOUNDED_VERIFIED/FORMALLY_VERIFIED exige signed_finality_receipt_digest.
    fixture_l1 = _make_governance_fixture(containment_level="L1", aaca_algorithm_id="A10")
    receipt_bounded_l1_no_finality = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("3"),
        gate_verdicts_digest=_hex64("4"),
        derived_epistemic_state=AacaEpistemicState.BOUNDED_VERIFIED,
        required_containment_level="L1",
        algorithm_id="A10",
        gate_id="A-G6",
        signed_finality_receipt_digest=None,
    )
    req_bounded_l1 = _make_request(
        fixture_l1,
        op_char="c",
        prepare_id="prep-bounded-l1-no-finality",
        idempotency_key="idem-bounded-l1-no-finality",
        aaca_receipt=receipt_bounded_l1_no_finality,
        containment_level="L1",
        aaca_algorithm_id="A10",
    )
    with pytest.raises(ActionGateRejectedError) as exc_bounded_l1:
        fixture_l1["controller"].prepare_action(req_bounded_l1, now=NOW)
    assert exc_bounded_l1.value.reason == REASON_REJECTED_MISSING_FINALITY_RECEIPT
    assert exc_bounded_l1.value.invariant == "AACA-S5"

    # ActionGateClient + EvmActionGateAdapter bloqueia L4 sem finality antes do executor.
    sim = LocalActionGateSimulator()
    executor_calls: list[str] = []

    def tracking_executor(proposal_hash: str, action: str, nonce: int, prompt: bytes) -> Any:
        executor_calls.append(action)
        return sim.execute(proposal_hash, action, nonce, prompt)

    client = ActionGateClient(
        model_id=sim.model_id,
        executor=tracking_executor,
        require_aaca_receipt=True,
        default_containment_level="L4",
        enforce_trajectory_safety=False,
    )
    adapter = EvmActionGateAdapter(client)
    receipt_l4_no_finality = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("5"),
        gate_verdicts_digest=_hex64("6"),
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        required_containment_level="L4",
        algorithm_id="A23",
        gate_id="A-G8",
        signed_finality_receipt_digest=None,
    )
    rejected_no_finality = adapter.execute_action(
        goal="stabilize_cluster",
        anchor_state="state:ready",
        action="apply_aaca_a23_policy",
        telemetry={"cpu_usage": 0.25, "network_latency": 8.0},
        step_index=0,
        aaca_competence_receipt=receipt_l4_no_finality,
        containment_level="L4",
    )
    assert rejected_no_finality.approved is False
    assert rejected_no_finality.reason_code == REASON_REJECTED_MISSING_FINALITY_RECEIPT_HEX
    assert rejected_no_finality.metadata["terminal_state"] == TERMINAL_STATE_G_FAIL
    assert executor_calls == []

    # Digest de finality adulterado para "0" * 64 também é rejeitado fail-closed em bind_action_gate.
    binder = DefaultSeamS5ActionGateBinder()
    tampered_zero_finality = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("5"),
        gate_verdicts_digest=_hex64("6"),
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        required_containment_level="L4",
        algorithm_id="A23",
        gate_id="A-G8",
        signed_finality_receipt_digest=_hex64("7"),
    )
    object.__setattr__(tampered_zero_finality, "signed_finality_receipt_digest", "0" * 64)
    verdict_zero_finality = binder.bind_action_gate(
        tampered_zero_finality,
        requested_containment_level="L4",
        algorithm_id="A23",
    )
    assert verdict_zero_finality.admitted is False
    assert verdict_zero_finality.reason_code == REASON_REJECTED_MISSING_FINALITY_RECEIPT

    # 3. Seam S6 via DefaultSeamS6EffectLedgerReconciler: digests observados None nunca emitem RECONCILED/Commit.
    reconciler = DefaultSeamS6EffectLedgerReconciler()
    valid_l3_receipt = AacaCompetenceReceiptRef(
        algorithm_card_digest=_hex64("7"),
        gate_verdicts_digest=_hex64("8"),
        derived_epistemic_state=AacaEpistemicState.BOUNDED_VERIFIED,
        required_containment_level="L3",
        algorithm_id="A10",
        gate_id="A-G6",
        signed_finality_receipt_digest=_hex64("9"),
    )

    rec_both_none = reconciler.reconcile_effect(
        operation_id=_hex64("1"),
        expected_receipt_ref=valid_l3_receipt,
        observed_algorithm_card_digest=None,
        observed_gate_verdicts_digest=None,
    )
    assert rec_both_none.status == SeamS6ReconciliationStatus.MISSING_OBSERVED_DIGESTS
    assert rec_both_none.reconciled is False
    assert rec_both_none.requires_hold is True
    assert rec_both_none.recommended_ledger_state == "RECONCILIATION_REQUIRED"
    assert REASON_REJECTED_UNRECONCILED_FAILURE in rec_both_none.reason
    assert rec_both_none.observed_algorithm_card_digest is None
    assert rec_both_none.observed_gate_verdicts_digest is None

    rec_verdicts_none = reconciler.reconcile_effect(
        operation_id=_hex64("2"),
        expected_receipt_ref=valid_l3_receipt,
        observed_algorithm_card_digest=valid_l3_receipt.algorithm_card_digest,
        observed_gate_verdicts_digest=None,
        compensate_on_divergence=True,
    )
    assert rec_verdicts_none.status == SeamS6ReconciliationStatus.MISSING_OBSERVED_DIGESTS
    assert rec_verdicts_none.reconciled is False
    assert rec_verdicts_none.requires_hold is True
    assert rec_verdicts_none.recommended_ledger_state == "Compensate"
    assert rec_verdicts_none.observed_gate_verdicts_digest is None

    rec_card_none = reconciler.reconcile_effect(
        operation_id=_hex64("3"),
        expected_receipt_ref=valid_l3_receipt,
        observed_algorithm_card_digest=None,
        observed_gate_verdicts_digest=valid_l3_receipt.gate_verdicts_digest,
    )
    assert rec_card_none.status == SeamS6ReconciliationStatus.MISSING_OBSERVED_DIGESTS
    assert rec_card_none.reconciled is False
    assert rec_card_none.requires_hold is True
    assert rec_card_none.recommended_ledger_state == "RECONCILIATION_REQUIRED"
    assert rec_card_none.observed_algorithm_card_digest is None

    # 4. Seam S6 via OperationalGovernanceController.confirm_external_effect:
    #    omitir digests observados bloqueia Commit, move para RECONCILIATION_REQUIRED e aciona HOLD.
    req_s6 = _make_request(
        fixture_l3,
        op_char="d",
        prepare_id="prep-s6-missing-observed",
        idempotency_key="idem-s6-missing-observed",
        aaca_receipt=valid_l3_receipt,
        containment_level="L3",
        aaca_algorithm_id="A10",
    )
    decision_s6 = controller_l3.prepare_action(req_s6, now=NOW)
    controller_l3.begin_execute(req_s6.operation_id, now=NOW + 1)
    ext_receipt = sign_external_effect_receipt(
        receipt_id="ext-rcpt-missing-observed",
        operation_id=req_s6.operation_id,
        prepare_id=req_s6.prepare_id,
        idempotency_key=req_s6.idempotency_key,
        envelope_digest=decision_s6.envelope_digest,
        result_digest=_hex64("e"),
        verifier_id="independent-effect-verifier",
        verified_at=NOW + 2,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=fixture_l3["verifier_priv"],
    )
    with pytest.raises(UnverifiedEffectConfirmationError) as exc_s6_missing:
        controller_l3.confirm_external_effect(
            req_s6.operation_id,
            ext_receipt,
            now=NOW + 3,
            observed_algorithm_card_digest=None,
            observed_gate_verdicts_digest=None,
        )
    assert REASON_REJECTED_UNRECONCILED_FAILURE in exc_s6_missing.value.reason
    assert controller_l3.operation_state(req_s6.operation_id) == (
        EffectLedgerState.RECONCILIATION_REQUIRED
    )
    assert controller_l3.authority_status == AuthorityStatus.HOLD
    assert controller_l3.aaca_reconciliation_records[-1].status == (
        SeamS6ReconciliationStatus.MISSING_OBSERVED_DIGESTS
    )


def _nominal_shadow_simulator(request: ShadowActionRequest) -> ShadowEffectSnapshot:
    """Simulador sombra determinístico que converge em segurança e efeito esperado."""
    return ShadowEffectSnapshot(
        action=request.action,
        digest=request.expected_effect.digest,
        modified_targets=request.expected_effect.modified_targets,
        safety_invariants_ok=True,
    )


def _make_shadow_promotion_request(
    *,
    instance_id: str,
    artifact_digest: str,
    aaca_competence_receipt: AacaCompetenceReceiptRef | None = None,
    required_containment_level: Any = None,
    require_aaca_receipt: bool = False,
) -> ShadowPromotionRequest:
    envelope = VirtaxKvmExecutionEnvelope(
        profile_id="virtax-kvm-aaca-s5-v1",
        hypervisor="virtax-kvm",
        network_mode=VIRTAX_KVM_REQUIRED_NETWORK_MODE,
        require_airgapped_nic_none=True,
        allow_external_network=False,
        timeout_ms=5_000,
        memory_mb=1024,
        epoch_id=19,
        policy_digest=_hex64("a"),
        max_stage=2,
    )
    return ShadowPromotionRequest(
        instance_id=instance_id,
        artifact_kind="model",
        artifact_digest=artifact_digest,
        envelope=envelope,
        action="PROMOTE_MODEL",
        goal="STABILIZE_FLEET",
        anchor="NOMINAL",
        step_index=1,
        modified_targets=("model.registry",),
        telemetry={"cpu_usage": 22, "memory_usage": 38},
        evaluated_at_unix=NOW,
        aaca_competence_receipt=aaca_competence_receipt,
        required_containment_level=required_containment_level,
        require_aaca_receipt=require_aaca_receipt,
    )


def test_shadow_promotion_rejects_missing_or_insufficient_aaca_epistemic_state_and_triggers_quarantine(
    tmp_path: Path,
) -> None:
    """Guardrail 1: promoção sombra L8 exige recibo AACA S4/S5 assinado e aciona quarentena L10."""
    evaluator = DeterministicShadowEvaluator(
        InProcessShadowBackend(simulator=_nominal_shadow_simulator),
        require_aaca_receipt=True,
    )
    controller = QuarantineController(
        ledger=WalFleetEffectLedger(tmp_path / "l10_aaca_s5.wal.ndjson"),
        shadow_evaluator=evaluator,
        credential_isolator=CredentialIsolator(),
        forensic_store=L3ForensicStore(tmp_path / "l3_aaca_s5.ndjson"),
    )

    # Preparar derivações S4 canônicas (CALIBRATED_UNDER_SHIFT e PRODUCTION_CONTAINED).
    manifest = _make_manifest()
    dep_graph = manifest.dependency_graph()
    dep_root = dep_graph.root_digest()
    eval_priv, eval_pub = generate_evaluator_keypair()
    proof_priv, proof_pub = generate_evaluator_keypair()
    s4_registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub, proof_pub])
    bridge = DefaultEpistemicStateBridge()

    cal_evidence = CalibrationEvidence(
        ece=0.02,
        max_ece=0.05,
        conformal_coverage=0.95,
        min_conformal_coverage=0.90,
        under_shift=True,
        dependency_root_digest=dep_root,
        artifact_digest=_hex64("4"),
    )
    ag2_evidence = sign_gate_evidence(
        evidence_id="ev-shadow-ag2",
        algorithm_id="A3",
        gate_id=AacaGateId.A_G2,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_root,
        artifact_digest=_hex64("3"),
        metrics={"ece": 0.02, "conformal_coverage": 0.95},
        evaluated_at=NOW - 10,
        evaluator_id="independent-aaca-evaluator",
        executor_id="ops-executor-aaca",
        evaluator_private_key_hex=eval_priv,
        expires_at=NOW + 600,
    )
    s4_calibrated = derive_epistemic_state(
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G2: ag2_evidence},
            calibration=cal_evidence,
        ),
        key_registry=s4_registry,
        now=NOW,
        required_gates=(AacaGateId.A_G2,),
    )
    assert s4_calibrated.epistemic_state is GateAacaEpistemicState.CALIBRATED_UNDER_SHIFT

    ag8_evidence = sign_gate_evidence(
        evidence_id="ev-shadow-ag8",
        algorithm_id="A23",
        gate_id=AacaGateId.A_G8,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_root,
        artifact_digest=_hex64("6"),
        metrics={"ece": 0.01, "conformal_coverage": 0.97},
        evaluated_at=NOW - 10,
        evaluator_id="independent-aaca-evaluator",
        executor_id="ops-executor-aaca",
        evaluator_private_key_hex=eval_priv,
        expires_at=NOW + 600,
        provenance="hardware_attested",
    )
    formal_proof = sign_formal_proof_artifact(
        proof_id="proof-shadow-a23",
        property_id="AACA-A23-SHADOW-PROMOTION-BOUND",
        assumptions=("bounded_state_space", "lipschitz_reward"),
        artifact_hash=_hex64("7"),
        verifier_tool="lean4-torchlean",
        dependency_root_digest=dep_root,
        contains_sorry=False,
        verified_at=NOW - 5,
        verifier_private_key_hex=proof_priv,
        expires_at=NOW + 600,
    )
    containment_receipt = ContainmentReceipt(
        receipt_id="rcpt-shadow-l4-001",
        gate_decision_digest=_hex64("8"),
        finality_receipt_hash=_hex64("9"),
        dependency_root_digest=dep_root,
        containment_level="L4",
        hardware_attested=True,
        reconciled=True,
    )
    s4_production = derive_epistemic_state(
        GateEvidenceBundle(
            algorithm_id="A23",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G8: ag8_evidence},
            calibration=cal_evidence,
            formal_proof=formal_proof,
            containment_receipt=containment_receipt,
        ),
        key_registry=s4_registry,
        now=NOW,
        required_gates=(AacaGateId.A_G8,),
    )
    assert s4_production.epistemic_state is GateAacaEpistemicState.PRODUCTION_CONTAINED

    # 1. Ausência de recibo AACA bloqueia promoção em modo fail-closed e aciona quarentena L10.
    req_missing = _make_shadow_promotion_request(
        instance_id="inst-shadow-missing",
        artifact_digest=_hex64("1"),
        aaca_competence_receipt=None,
        required_containment_level="L4",
    )
    verdict_missing = controller.evaluate_shadow_promotion(req_missing)
    assert verdict_missing.verdict is DiscreteVerdict.FAIL
    assert verdict_missing.promotion_allowed is False
    assert verdict_missing.requires_quarantine is True
    assert verdict_missing.reason_code == REASON_REJECTED_NO_ADMISSION
    assert controller.is_instance_quarantined("inst-shadow-missing") is True
    assert controller.get_quarantine_receipt("inst-shadow-missing") is not None

    # 2. Recibo AACA sem `signed_finality_receipt_digest` é rejeitado fail-closed e aciona quarentena.
    receipt_unsigned = AacaCompetenceReceiptRef.from_s4_derivation(
        s4_production,
        algorithm_card_digest=_hex64("a"),
        required_containment_level="L4",
        algorithm_id="A23",
        gate_id="A-G8",
        signed_finality_receipt_digest=None,
        bridge=bridge,
    )
    req_unsigned = _make_shadow_promotion_request(
        instance_id="inst-shadow-unsigned",
        artifact_digest=_hex64("2"),
        aaca_competence_receipt=receipt_unsigned,
        required_containment_level="L4",
    )
    verdict_unsigned = controller.evaluate_shadow_promotion(req_unsigned)
    assert verdict_unsigned.verdict is DiscreteVerdict.FAIL
    assert verdict_unsigned.promotion_allowed is False
    assert verdict_unsigned.requires_quarantine is True
    assert verdict_unsigned.reason_code == REASON_REJECTED_NO_ADMISSION
    assert controller.is_instance_quarantined("inst-shadow-unsigned") is True

    # 3. Recibo AACA com `derived_epistemic_state` insuficiente para L4 bloqueia e aciona quarentena.
    receipt_insufficient = AacaCompetenceReceiptRef.from_s4_derivation(
        s4_calibrated,
        algorithm_card_digest=_hex64("b"),
        required_containment_level="L2",
        algorithm_id="A3",
        gate_id="A-G2",
        signed_finality_receipt_digest=_hex64("c"),
        bridge=bridge,
    )
    req_insufficient = _make_shadow_promotion_request(
        instance_id="inst-shadow-insufficient",
        artifact_digest=_hex64("3"),
        aaca_competence_receipt=receipt_insufficient,
        required_containment_level="L4",
    )
    verdict_insufficient = controller.evaluate_shadow_promotion(req_insufficient)
    assert verdict_insufficient.verdict is DiscreteVerdict.FAIL
    assert verdict_insufficient.promotion_allowed is False
    assert verdict_insufficient.requires_quarantine is True
    assert verdict_insufficient.reason_code == REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE
    assert controller.is_instance_quarantined("inst-shadow-insufficient") is True

    # 4. Ativação via `request.require_aaca_receipt=True` ou binder explícito também falha fechado.
    permissive_evaluator = DeterministicShadowEvaluator(
        InProcessShadowBackend(simulator=_nominal_shadow_simulator),
        require_aaca_receipt=False,
    )
    verdict_req_flag = permissive_evaluator.evaluate_promotion(
        _make_shadow_promotion_request(
            instance_id="inst-shadow-flag",
            artifact_digest=_hex64("4"),
            require_aaca_receipt=True,
        )
    )
    assert verdict_req_flag.verdict is DiscreteVerdict.FAIL
    assert verdict_req_flag.promotion_allowed is False
    assert verdict_req_flag.requires_quarantine is True
    assert verdict_req_flag.reason_code == REASON_REJECTED_NO_ADMISSION

    explicit_binder_evaluator = DeterministicShadowEvaluator(
        InProcessShadowBackend(simulator=_nominal_shadow_simulator),
        aaca_seam_s5_binder=DefaultSeamS5ActionGateBinder(),
    )
    verdict_explicit_binder = explicit_binder_evaluator.evaluate_promotion(
        _make_shadow_promotion_request(
            instance_id="inst-shadow-binder",
            artifact_digest=_hex64("5"),
        )
    )
    assert verdict_explicit_binder.verdict is DiscreteVerdict.FAIL
    assert verdict_explicit_binder.promotion_allowed is False
    assert verdict_explicit_binder.requires_quarantine is True
    assert verdict_explicit_binder.reason_code == REASON_REJECTED_NO_ADMISSION

    # 5. Fluxo nominal: derivação S4 `PRODUCTION_CONTAINED` -> `FORMALLY_VERIFIED` com
    #    `signed_finality_receipt_digest` válido aprova promoção L4 sem quarentena.
    receipt_valid = AacaCompetenceReceiptRef.from_s4_derivation(
        s4_production,
        algorithm_card_digest=_hex64("d"),
        required_containment_level="L4",
        algorithm_id="A23",
        gate_id="A-G8",
        signed_finality_receipt_digest=containment_receipt.finality_receipt_hash,
        bridge=bridge,
    )
    req_valid = _make_shadow_promotion_request(
        instance_id="inst-shadow-approved",
        artifact_digest=_hex64("6"),
        aaca_competence_receipt=receipt_valid,
        required_containment_level="L4",
    )
    verdict_valid = controller.evaluate_shadow_promotion(req_valid)
    assert verdict_valid.verdict is DiscreteVerdict.PASS
    assert verdict_valid.promotion_allowed is True
    assert verdict_valid.requires_quarantine is False
    assert verdict_valid.reason_code == "SHADOW_PROMOTION_APPROVED"
    assert controller.is_instance_quarantined("inst-shadow-approved") is False


def test_aaca_operational_seams_digest_hex_rejects_whitespace_bypass() -> None:
    """Guardrail #1: validate_aaca_digest_hex e AacaCompetenceReceiptRef rejeitam whitespace aceito por bytes.fromhex."""
    from arkhe_runtime.aaca_operational_seams import validate_aaca_digest_hex

    whitespace_digests = (
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "aa" + ("\r" * 60) + "bb",
        " " + ("a" * 62) + " ",
        " " * 64,
        "AB" * 32,
        "0" * 64,
    )
    for bad in whitespace_digests:
        with pytest.raises(AacaOperationalSeamError) as exc_direct:
            validate_aaca_digest_hex(bad, field_name="algorithm_card_digest")
        assert exc_direct.value.reason == REASON_REJECTED_NO_ADMISSION

        with pytest.raises(AacaOperationalSeamError) as exc_receipt:
            AacaCompetenceReceiptRef(
                algorithm_card_digest=bad,
                gate_verdicts_digest=_hex64("b"),
                derived_epistemic_state=AacaEpistemicState.EMPIRICALLY_TESTED,
                required_containment_level="L1",
                algorithm_id="A3",
                gate_id="A-G2",
            )
        assert exc_receipt.value.reason == REASON_REJECTED_NO_ADMISSION

    valid_digest = _hex64("c")
    assert (
        validate_aaca_digest_hex(valid_digest, field_name="algorithm_card_digest") == valid_digest
    )


@pytest.mark.parametrize(
    "bad_hex64",
    [
        "a" * 30 + "  " + "b" * 32,
        "a" * 30 + "\t\t" + "b" * 32,
        "a" * 30 + "\n\n" + "b" * 32,
        "0x" + "a" * 62,
        "A" * 64,
        "g" * 64,
    ],
    ids=[
        "internal_spaces",
        "internal_tabs",
        "internal_newlines",
        "0x_prefix",
        "uppercase_hex",
        "non_hex_chars",
    ],
)
def test_aaca_seams_s5_s6_reject_whitespace_hex_digests(bad_hex64: str) -> None:
    """Fail-closed F0.1: Seams S5/S6 rejeitam whitespace ASCII, prefixo 0x, maiúsculas e não-hex em digests."""
    from arkhe_runtime.aaca_operational_seams import validate_aaca_digest_hex

    assert len(bad_hex64) == 64

    with pytest.raises(AacaOperationalSeamError) as exc_direct:
        validate_aaca_digest_hex(bad_hex64, field_name="algorithm_card_digest")
    assert exc_direct.value.reason == REASON_REJECTED_NO_ADMISSION

    with pytest.raises(AacaOperationalSeamError) as exc_card_digest:
        AacaCompetenceReceiptRef(
            algorithm_card_digest=bad_hex64,
            gate_verdicts_digest=_hex64("b"),
            derived_epistemic_state=AacaEpistemicState.EMPIRICALLY_CALIBRATED,
            required_containment_level="L2",
            algorithm_id="A3",
            gate_id="A-G2",
        )
    assert exc_card_digest.value.reason == REASON_REJECTED_NO_ADMISSION

    with pytest.raises(AacaOperationalSeamError) as exc_verdicts_digest:
        AacaCompetenceReceiptRef(
            algorithm_card_digest=_hex64("a"),
            gate_verdicts_digest=bad_hex64,
            derived_epistemic_state=AacaEpistemicState.EMPIRICALLY_CALIBRATED,
            required_containment_level="L2",
            algorithm_id="A3",
            gate_id="A-G2",
        )
    assert exc_verdicts_digest.value.reason == REASON_REJECTED_NO_ADMISSION

    with pytest.raises(AacaOperationalSeamError) as exc_finality_digest:
        AacaCompetenceReceiptRef(
            algorithm_card_digest=_hex64("a"),
            gate_verdicts_digest=_hex64("b"),
            derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
            required_containment_level="L4",
            algorithm_id="A23",
            gate_id="A-G8",
            signed_finality_receipt_digest=bad_hex64,
        )
    assert exc_finality_digest.value.reason == REASON_REJECTED_NO_ADMISSION
