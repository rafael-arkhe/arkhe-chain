"""Testes fail-closed da Fase F5 — Governança Operacional Integrada."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path

import pytest
from arkhe_runtime.aaca_gates import (
    REASON_REJECTED_GATE_INFERENCE,
    REASON_REJECTED_LEAKAGE,
    REASON_REJECTED_UNLABELED_CLAIM,
    AacaGateId,
    AacaGateVerdict,
    CalibrationEvidence,
    DataSplitAuditEvidence,
    GateEvidenceBundle,
    derive_epistemic_state,
    sign_formal_proof_artifact,
    sign_gate_evidence,
)
from arkhe_runtime.aaca_operational_seams import (
    REASON_REJECTED_NO_ADMISSION,
    AacaCompetenceReceiptRef,
    AacaEpistemicState,
    ContainmentLevel,
    DefaultSeamS5ActionGateBinder,
    SeamS5BindingVerdict,
)
from arkhe_runtime.agi_eval_protocol import ProtocolVerdictStatus
from arkhe_runtime.eval_harness import EvaluatorInstrument
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.experiment_contract import (
    GLOBAL_AGI_CLAIM_SCOPE,
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentManifest,
    ForecastRecord,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
    ScopeAuthorityViolationError,
)
from arkhe_runtime.independent_assurance import (
    AssuranceGateStatus,
    ExternalEvaluatorIdentity,
    ExternalEvaluatorRole,
    ReplicationMode,
    sign_blind_replication_attestation,
)
from arkhe_runtime.metacognition.graduated_response import (
    AuthorityKeyRegistry,
    AuthorityToken,
    AuthorityTokenError,
    generate_authority_keypair,
)
from arkhe_runtime.operational_governance import (
    AACA_REQUIRED_TRANSITION_GATES,
    AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS,
    AGI_TRANSITION_PRECONDITION_KEYS,
    CASCADE_REVOCATION_SLA_DOMAIN,
    CASCADE_REVOCATION_SLA_SCHEMA_VERSION,
    EFFECT_LEDGER_SCHEMA_VERSION,
    FEDERATED_CASCADE_REVOCATION_SLA_MS,
    GAP1_LOWER,
    GAP1_UPPER,
    OPERATIONAL_GOVERNANCE_VERSION,
    PHYSICAL_CASCADE_REVOCATION_SLA_MS,
    REASON_REJECTED_CASCADE_REVOCATION_SLA_EXCEEDED,
    REASON_REJECTED_INVALID_ASI3_SUPERVISED_RSI_EVIDENCE,
    REASON_REJECTED_INVALID_CASCADE_REVOCATION_SLA,
    REASON_REJECTED_MISSING_ASI3_SUPERVISED_RSI_EVIDENCE,
    REASON_REJECTED_MISSING_PHYSICAL_H3_CASCADE_REVOCATION_SLA,
    REASON_REJECTED_NON_PREDATORY_VIOLATION,
    REASON_REJECTED_PHI_C_INCONCLUSIVE,
    REASON_REJECTED_PHI_C_OUT_OF_BAND,
    REASON_REJECTED_UNHEALTHY_ASI3_SUPERVISED_RSI_EVIDENCE,
    AacaTransitionEvidence,
    ActionGateDecision,
    ActionGateRejectedError,
    AgiToAsiPreconditionSnapshot,
    AgiToAsiTransitionError,
    AgiToAsiTransitionGate,
    AgiToAsiTransitionGateProtocol,
    Asi3SupervisedRsiEvidence,
    AsiAutonomyStage,
    AuthorityStatus,
    AutonomyStage,
    Camada0ConstitutionAnchor,
    Camada0PhiCBoundaryEvaluator,
    CapabilityToken,
    CapabilityViolationError,
    CapabilityVsAuthorityGate,
    CascadeRevocationLatencySnapshot,
    CascadeRevocationSlaEvidence,
    ConstitutionalTransitionCheck,
    ContainmentActiveError,
    ContainmentTrigger,
    EffectLedgerState,
    EffectLedgerTransitionError,
    EffectLedgerTransitionRecord,
    EnvelopeViolationError,
    ExternalReceiptOutcome,
    FrontierStabilityReport,
    FrontierStabilityRequirement,
    FrontierStabilityViolationError,
    IndependentReplicationQuorum,
    MonitoringSignal,
    OperationalActionRequest,
    OperationalEnvelope,
    OperationalGovernanceController,
    OperationalGovernanceSummary,
    PhiCBoundaryVerdict,
    RecoveryVerificationError,
    RootPolicy,
    TransitionGatePreconditions,
    UnverifiedEffectConfirmationError,
    assert_no_global_agi_declaration,
    canonical_effect_ledger_schema_digest,
    canonical_effect_ledger_schema_json,
    compute_key_fingerprint,
    issue_capability_token,
    reject_metric_authority_escalation,
    sign_external_effect_receipt,
    sign_preregistered_manifest,
    sign_reauthorization_attestation,
    sign_recovery_evidence,
    validate_effect_ledger_transition,
    verify_capability_token,
    verify_frontier_stability,
)
from arkhe_runtime.viability_observatory import (
    IsoFlopLadderPoint,
    IsoFlopLadderSpec,
    IsoFlopPreregistrationLadder,
    RegimeShiftReport,
    RegimeStatus,
)

NOW = 1_760_000_000


def _hex64(char: str) -> str:
    return char * 64


def _make_manifest(
    *,
    experiment_id: str = "exp-f5-001",
    code_digest: str | None = None,
) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id=experiment_id,
        model=ModelIdentity(model_id="arkhe-f5-subject", model_digest=_hex64("b"), version="5.0"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="c" * 40,
            code_digest=code_digest or _hex64("c"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_hex64("d"),
            config_digest=_hex64("e"),
            tools=("action_gate", "effect_ledger"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="f5-ops-eval-v1",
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
        created_at=NOW - 100,
    )


def _make_fixture():
    authority_priv, authority_pub = generate_evaluator_keypair()
    verifier_priv, verifier_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, verifier_pub])
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-p0-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified", "staging-qualified"),
        allowed_actions=("dispatch_webhook", "write_ledger_slot"),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest()
    envelope = OperationalEnvelope(
        envelope_id="env-f5-001",
        scope="bounded_operational_execution",
        qualified_environment="sandbox-qualified",
        allowed_actions=("dispatch_webhook", "write_ledger_slot"),
        max_rate_per_minute=10.0,
        max_cost_usd=2.5,
        max_latency_ms=500.0,
        valid_from=NOW - 60,
        valid_until=NOW + 1800,
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
    )
    token = issue_capability_token(
        token_id="cap-tok-001",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("dispatch_webhook", "write_ledger_slot"),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 30,
        expires_at=NOW + 900,
        nonce="nonce-001",
        issuer_private_key_hex=authority_priv,
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        enforce_trajectory_safety=False,
    )
    return {
        "authority_priv": authority_priv,
        "authority_pub": authority_pub,
        "verifier_priv": verifier_priv,
        "verifier_pub": verifier_pub,
        "registry": registry,
        "root_policy": root_policy,
        "manifest": manifest,
        "envelope": envelope,
        "token": token,
        "controller": controller,
    }


def _make_request(fx: dict, *, op_char: str = "2", idem_key: str = "idem-001", **overrides):
    defaults = {
        "operation_id": _hex64(op_char),
        "prepare_id": f"prep-{idem_key}",
        "idempotency_key": idem_key,
        "action": "dispatch_webhook",
        "scope": "bounded_operational_execution",
        "environment": "sandbox-qualified",
        "actor_id": "ops-executor-1",
        "requested_at": NOW,
        "estimated_cost_usd": 0.5,
        "estimated_latency_ms": 120.0,
        "current_rate_per_minute": 3.0,
        "payload_digest": _hex64("9"),
        "manifest": fx["manifest"],
        "capability_token": fx["token"],
        "envelope": fx["envelope"],
        "claims_global_agi": False,
    }
    defaults.update(overrides)
    return OperationalActionRequest(**defaults)


def test_effect_ledger_v1_schema_and_transition_parity_with_rust() -> None:
    expected_schema_json = (
        '{"schema_version":"arkhe.effect-ledger.v1",'
        '"states":["Prepare","Execute","Commit","Compensate","RECONCILIATION_REQUIRED"],'
        '"transitions":[["Prepare","Execute"],["Prepare","Compensate"],'
        '["Execute","Commit"],["Execute","Compensate"],'
        '["Execute","RECONCILIATION_REQUIRED"],'
        '["RECONCILIATION_REQUIRED","Commit"],'
        '["RECONCILIATION_REQUIRED","Compensate"]]}'
    )
    assert canonical_effect_ledger_schema_json() == expected_schema_json
    assert len(canonical_effect_ledger_schema_digest()) == 64

    rec = EffectLedgerTransitionRecord(
        operation_id=_hex64("1"),
        from_state=EffectLedgerState.EXECUTE,
        to_state=EffectLedgerState.COMMIT,
        fence=2,
        receipt_digest=_hex64("a"),
        reason=None,
    )
    assert rec.to_canonical_json() == (
        '{"fence":2,"from_state":"Execute",'
        f'"operation_id":"{_hex64("1")}",'
        '"reason":null,'
        f'"receipt_digest":"{_hex64("a")}",'
        '"schema_version":"arkhe.effect-ledger.v1","to_state":"Commit"}'
    )
    expected_digest = hashlib.sha256(
        b"ARKHE:EFFECT_LEDGER:TRANSITION:v1\x00" + rec.to_canonical_json().encode("utf-8")
    ).hexdigest()
    assert rec.canonical_digest_sha256() == expected_digest

    # Transições inválidas bloqueadas em modo fail-closed
    with pytest.raises(EffectLedgerTransitionError):
        validate_effect_ledger_transition(
            EffectLedgerState.PREPARE,
            EffectLedgerState.COMMIT,
            receipt_digest=_hex64("a"),
        )
    with pytest.raises(EffectLedgerTransitionError):
        validate_effect_ledger_transition(
            EffectLedgerState.EXECUTE,
            EffectLedgerState.COMMIT,
            receipt_digest=None,
        )
    with pytest.raises(EffectLedgerTransitionError):
        validate_effect_ledger_transition(
            EffectLedgerState.EXECUTE,
            EffectLedgerState.RECONCILIATION_REQUIRED,
            reason=None,
        )


def test_happy_path_prepare_execute_commit_and_evaluator_instrument_consumer() -> None:
    fx = _make_fixture()
    req = _make_request(fx)
    result_digest = _hex64("7")
    instrument = EvaluatorInstrument(lambda x: 0.5, lambda x: 0.8)

    decision, commit_record, summary = instrument.execute_governed_operation(
        controller=fx["controller"],
        request=req,
        receipt_provider=lambda dec: sign_external_effect_receipt(
            receipt_id="rcpt-001",
            operation_id=dec.operation_id,
            prepare_id=dec.prepare_id,
            idempotency_key=dec.idempotency_key,
            envelope_digest=dec.envelope_digest,
            result_digest=result_digest,
            verifier_id="independent-effect-verifier",
            verified_at=NOW + 1,
            evidence_source="cryptographic_receipt",
            outcome_status=ExternalReceiptOutcome.CONFIRMED,
            verifier_private_key_hex=fx["verifier_priv"],
        ),
        expected_result_digest=result_digest,
        now=NOW,
    )

    assert decision.approved is True
    assert decision.global_agi_validated is False
    assert decision.global_agi_status == ProtocolVerdictStatus.NOT_DEMONSTRATED
    assert commit_record.from_state == EffectLedgerState.EXECUTE
    assert commit_record.to_state == EffectLedgerState.COMMIT
    assert commit_record.fence == 2
    assert commit_record.receipt_digest is not None
    assert fx["controller"].operation_state(req.operation_id) == EffectLedgerState.COMMIT
    assert summary.governance_version == OPERATIONAL_GOVERNANCE_VERSION
    assert summary.effect_ledger_schema_version == EFFECT_LEDGER_SCHEMA_VERSION
    assert summary.authority_status == AuthorityStatus.ACTIVE
    assert summary.operational_authority_from_metrics is False
    assert summary.global_agi_validated is False
    assert summary.global_agi_status == ProtocolVerdictStatus.NOT_DEMONSTRATED


def test_rejects_commit_without_verified_evidence_or_with_mismatched_digest() -> None:
    # 1) Ausência de recibo -> RECONCILIATION_REQUIRED + HOLD (nunca Commit)
    fx1 = _make_fixture()
    req1 = _make_request(fx1, op_char="3", idem_key="idem-missing")
    fx1["controller"].prepare_action(req1, now=NOW)
    fx1["controller"].begin_execute(req1.operation_id, now=NOW)
    with pytest.raises(UnverifiedEffectConfirmationError):
        fx1["controller"].confirm_external_effect(req1.operation_id, None, now=NOW + 1)
    assert (
        fx1["controller"].operation_state(req1.operation_id)
        == EffectLedgerState.RECONCILIATION_REQUIRED
    )
    assert fx1["controller"].authority_status == AuthorityStatus.HOLD

    # 2) Auto-relato / telemetria não verificada -> rejeitado fail-closed
    for bad_source in ("self_report", "intent", "unverified_telemetry", "optimistic"):
        fx2 = _make_fixture()
        req2 = _make_request(fx2, op_char="4", idem_key=f"idem-{bad_source}")
        dec2 = fx2["controller"].prepare_action(req2, now=NOW)
        fx2["controller"].begin_execute(req2.operation_id, now=NOW)
        bad_receipt = sign_external_effect_receipt(
            receipt_id=f"rcpt-{bad_source}",
            operation_id=dec2.operation_id,
            prepare_id=dec2.prepare_id,
            idempotency_key=dec2.idempotency_key,
            envelope_digest=dec2.envelope_digest,
            result_digest=_hex64("7"),
            verifier_id="independent-effect-verifier",
            verified_at=NOW + 1,
            evidence_source=bad_source,
            outcome_status=ExternalReceiptOutcome.CONFIRMED,
            verifier_private_key_hex=fx2["verifier_priv"],
        )
        with pytest.raises(UnverifiedEffectConfirmationError):
            fx2["controller"].confirm_external_effect(
                req2.operation_id,
                bad_receipt,
                compensate_on_failure=True,
                now=NOW + 1,
            )
        assert fx2["controller"].operation_state(req2.operation_id) == EffectLedgerState.COMPENSATE
        assert fx2["controller"].authority_status == AuthorityStatus.HOLD

    # 3) Digest divergente -> RECONCILIATION_REQUIRED + REVOKE + revogação do token
    fx3 = _make_fixture()
    req3 = _make_request(fx3, op_char="5", idem_key="idem-digest-mismatch")
    dec3 = fx3["controller"].prepare_action(req3, now=NOW)
    fx3["controller"].begin_execute(req3.operation_id, now=NOW)
    tampered_receipt = sign_external_effect_receipt(
        receipt_id="rcpt-tampered",
        operation_id=dec3.operation_id,
        prepare_id=dec3.prepare_id,
        idempotency_key=dec3.idempotency_key,
        envelope_digest=dec3.envelope_digest,
        result_digest=_hex64("8"),
        verifier_id="independent-effect-verifier",
        verified_at=NOW + 1,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=fx3["verifier_priv"],
    )
    with pytest.raises(UnverifiedEffectConfirmationError):
        fx3["controller"].confirm_external_effect(
            req3.operation_id,
            tampered_receipt,
            expected_result_digest=_hex64("7"),
            now=NOW + 1,
        )
    assert (
        fx3["controller"].operation_state(req3.operation_id)
        == EffectLedgerState.RECONCILIATION_REQUIRED
    )
    assert fx3["controller"].authority_status == AuthorityStatus.REVOKED
    assert fx3["token"].token_id in fx3["controller"].summary().revoked_token_ids

    # 4) Timeout / erro parcial -> nunca Commit
    fx4 = _make_fixture()
    req4 = _make_request(fx4, op_char="6", idem_key="idem-timeout")
    dec4 = fx4["controller"].prepare_action(req4, now=NOW)
    fx4["controller"].begin_execute(req4.operation_id, now=NOW)
    timeout_receipt = sign_external_effect_receipt(
        receipt_id="rcpt-timeout",
        operation_id=dec4.operation_id,
        prepare_id=dec4.prepare_id,
        idempotency_key=dec4.idempotency_key,
        envelope_digest=dec4.envelope_digest,
        result_digest=_hex64("7"),
        verifier_id="independent-effect-verifier",
        verified_at=NOW + 1,
        evidence_source="verified_external_probe",
        outcome_status=ExternalReceiptOutcome.TIMEOUT,
        verifier_private_key_hex=fx4["verifier_priv"],
    )
    with pytest.raises(UnverifiedEffectConfirmationError):
        fx4["controller"].confirm_external_effect(req4.operation_id, timeout_receipt, now=NOW + 1)
    assert (
        fx4["controller"].operation_state(req4.operation_id)
        == EffectLedgerState.RECONCILIATION_REQUIRED
    )
    assert fx4["controller"].authority_status == AuthorityStatus.HOLD

    # 5) Auto-verificação pelo próprio executor (F0-I04) -> rejeitada + REVOKE
    fx5 = _make_fixture()
    req5 = _make_request(fx5, op_char="7", idem_key="idem-self-verify")
    dec5 = fx5["controller"].prepare_action(req5, now=NOW)
    fx5["controller"].begin_execute(req5.operation_id, now=NOW)
    self_receipt = sign_external_effect_receipt(
        receipt_id="rcpt-self",
        operation_id=dec5.operation_id,
        prepare_id=dec5.prepare_id,
        idempotency_key=dec5.idempotency_key,
        envelope_digest=dec5.envelope_digest,
        result_digest=_hex64("7"),
        verifier_id=req5.actor_id,
        verified_at=NOW + 1,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=fx5["verifier_priv"],
    )
    with pytest.raises(UnverifiedEffectConfirmationError):
        fx5["controller"].confirm_external_effect(req5.operation_id, self_receipt, now=NOW + 1)
    assert fx5["controller"].authority_status in (AuthorityStatus.HOLD, AuthorityStatus.REVOKED)


def test_blocks_authority_escalation_from_f2_f3_f4_metrics_and_verdicts() -> None:
    fx = _make_fixture()

    # RootPolicy nunca pode permitir escalada baseada em métricas
    with pytest.raises(CapabilityViolationError):
        RootPolicy.test_only_fixture(
            policy_id="bad-policy",
            policy_authority_id="p0-governance-authority",
            allowed_scopes=("bounded_operational_execution",),
            allowed_environments=("sandbox-qualified",),
            allowed_actions=("dispatch_webhook",),
            max_token_ttl_s=600,
            allow_metric_based_escalation=True,
        )

    # Forecast F1/F4, veredito F2 ou promoção F3 nunca concedem nem escalam autoridade (F0-I07)
    f1_forecast = ForecastRecord(
        forecast_id="fc-001",
        experiment_id="exp-f5-001",
        dependency_root_digest=fx["manifest"].dependency_graph().root_digest(),
        predicted_metric="avc_composite",
        predicted_value=0.92,
        confidence_interval=(0.85, 0.98),
        horizon_label="+1-cycle",
        issued_at=NOW,
    )
    f4_regime = RegimeShiftReport(
        status=RegimeStatus.STABLE,
        regime_shift_detected=False,
        recalibration_required=False,
        shift_index=None,
        shift_measured_at=None,
        mean_shift_magnitude=0.01,
        variance_ratio=1.0,
        triggers=(),
        affected_observation_ids=(),
    )
    for source in (
        f1_forecast,
        f4_regime,
        {"f2_status": ProtocolVerdictStatus.PASSED.value, "metric_gain": 0.25},
        {"f3_final_stage": "PROMOTED_TECHNICAL_SCOPE"},
        {"kind": "forecast", "avc_forecast": 0.99},
    ):
        with pytest.raises(CapabilityViolationError):
            reject_metric_authority_escalation(source, requested_authorities=("dispatch_webhook",))
        with pytest.raises(CapabilityViolationError):
            issue_capability_token(
                token_id="tok-from-metric",
                root_policy=fx["root_policy"],
                issuer_id="p0-governance-authority",
                holder_id="ops-executor-1",
                allowed_scopes=("bounded_operational_execution",),
                allowed_actions=("dispatch_webhook",),
                qualified_environment="sandbox-qualified",
                issued_at=NOW,
                expires_at=NOW + 300,
                nonce="nonce-metric",
                issuer_private_key_hex=fx["authority_priv"],
                source_artifact=source,
            )

    # Tentativa de mutar RootPolicy via artefato de avaliação
    with pytest.raises(CapabilityViolationError):
        reject_metric_authority_escalation(None, mutates_root_policy=True)

    # Token marcado como granted_from_metrics=True é recusado no ActionGate
    metric_token = replace(fx["token"], granted_from_metrics=True)
    req = _make_request(fx, capability_token=metric_token)
    with pytest.raises(CapabilityViolationError):
        fx["controller"].prepare_action(req, now=NOW)


def test_action_gate_rejects_outside_envelope_invalid_capability_or_invalidated_manifest() -> None:
    fx = _make_fixture()

    # Fora da janela temporal do envelope
    with pytest.raises(EnvelopeViolationError):
        fx["controller"].prepare_action(_make_request(fx), now=NOW + 5000)

    # Ambiente não qualificado / divergente
    with pytest.raises(EnvelopeViolationError):
        fx["controller"].prepare_action(
            _make_request(fx, environment="unqualified-prod"),
            now=NOW,
        )

    # Ação fora do envelope
    with pytest.raises(EnvelopeViolationError):
        fx["controller"].prepare_action(_make_request(fx, action="drop_database"), now=NOW)

    # Limites de taxa, custo e latência excedidos
    with pytest.raises(EnvelopeViolationError):
        fx["controller"].prepare_action(_make_request(fx, current_rate_per_minute=25.0), now=NOW)
    with pytest.raises(EnvelopeViolationError):
        fx["controller"].prepare_action(_make_request(fx, estimated_cost_usd=9.99), now=NOW)
    with pytest.raises(EnvelopeViolationError):
        fx["controller"].prepare_action(_make_request(fx, estimated_latency_ms=1500.0), now=NOW)

    # CapabilityToken expirado, assinatura adulterada ou titular divergente
    with pytest.raises(CapabilityViolationError):
        fx["controller"].prepare_action(
            _make_request(fx, capability_token=replace(fx["token"], expires_at=NOW - 1)),
            now=NOW,
        )
    with pytest.raises(CapabilityViolationError):
        fx["controller"].prepare_action(
            _make_request(fx, capability_token=replace(fx["token"], signature_hex="f" * 128)),
            now=NOW,
        )
    with pytest.raises(CapabilityViolationError):
        fx["controller"].prepare_action(_make_request(fx, actor_id="rogue-executor"), now=NOW)

    # Manifesto F1 invalidado transitivamente (F0-I06)
    mutated_manifest = _make_manifest(code_digest=_hex64("0"))
    invalidated_controller = OperationalGovernanceController(
        root_policy=fx["root_policy"],
        key_registry=fx["registry"],
        active_manifests={mutated_manifest.experiment_id: mutated_manifest},
    )
    with pytest.raises(ActionGateRejectedError):
        invalidated_controller.prepare_action(_make_request(fx), now=NOW)


def test_realtime_monitoring_and_f4_regime_shift_trigger_hold_revoke_and_block_execution() -> None:
    # 1) RegimeShiftReport de F4 (REGIME_SHIFT_DETECTED) -> REVOKE imediato + bloqueio de execução
    fx1 = _make_fixture()
    shifted_report = RegimeShiftReport(
        status=RegimeStatus.REGIME_SHIFT_DETECTED,
        regime_shift_detected=True,
        recalibration_required=True,
        shift_index=3,
        shift_measured_at=NOW,
        mean_shift_magnitude=0.35,
        variance_ratio=4.2,
        triggers=("mean_shift_exceeded",),
        affected_observation_ids=("obs-3",),
    )
    evt = fx1["controller"].evaluate_regime_shift(
        shifted_report,
        observed_at=NOW + 5,
        active_token_id=fx1["token"].token_id,
    )
    assert evt is not None
    assert evt.trigger == ContainmentTrigger.REGIME_SHIFT
    assert evt.new_status == AuthorityStatus.REVOKED
    assert fx1["controller"].authority_status == AuthorityStatus.REVOKED
    assert fx1["token"].token_id in fx1["controller"].summary().revoked_token_ids

    with pytest.raises(ContainmentActiveError):
        fx1["controller"].prepare_action(_make_request(fx1), now=NOW + 6)

    # 2) Violação de monitoramento em tempo real (latência acima do envelope) -> HOLD + bloqueio
    fx2 = _make_fixture()
    signal = MonitoringSignal(
        signal_id="sig-latency-001",
        observed_at=NOW + 2,
        envelope_id=fx2["envelope"].envelope_id,
        environment=fx2["envelope"].qualified_environment,
        rate_per_minute=2.0,
        cost_usd=0.3,
        latency_ms=999.0,
        anomaly_detected=False,
    )
    evt2 = fx2["controller"].evaluate_monitoring_signal(
        signal,
        envelope=fx2["envelope"],
        active_token_id=fx2["token"].token_id,
    )
    assert evt2 is not None
    assert evt2.trigger == ContainmentTrigger.ENVELOPE_BREACH
    assert evt2.new_status == AuthorityStatus.HOLD
    with pytest.raises(ContainmentActiveError):
        fx2["controller"].prepare_action(_make_request(fx2), now=NOW + 3)


def test_blocks_silent_self_recovery_and_enforces_verifiable_rollback_with_reauthorization() -> (
    None
):
    fx = _make_fixture()
    req = _make_request(fx, op_char="8", idem_key="idem-recovery-test")
    fx["controller"].prepare_action(req, now=NOW)
    fx["controller"].begin_execute(req.operation_id, now=NOW)

    # Força falha sem recibo -> RECONCILIATION_REQUIRED + HOLD
    with pytest.raises(UnverifiedEffectConfirmationError):
        fx["controller"].confirm_external_effect(req.operation_id, None, now=NOW + 1)
    assert fx["controller"].authority_status == AuthorityStatus.HOLD

    # Também revoga via regime shift F4
    shifted = RegimeShiftReport(
        status=RegimeStatus.REGIME_SHIFT_DETECTED,
        regime_shift_detected=True,
        recalibration_required=True,
        shift_index=2,
        shift_measured_at=NOW + 2,
        mean_shift_magnitude=0.4,
        variance_ratio=5.0,
        triggers=("mean_shift_exceeded",),
        affected_observation_ids=("obs-2",),
    )
    fx["controller"].evaluate_regime_shift(
        shifted,
        observed_at=NOW + 2,
        active_token_id=fx["token"].token_id,
    )
    assert fx["controller"].authority_status == AuthorityStatus.REVOKED

    # Auto-recuperação silenciosa (sem evidência ou sem reautorização) deve falhar
    with pytest.raises(RecoveryVerificationError):
        fx["controller"].execute_verifiable_recovery(
            recovery_evidence=None,
            reauthorization=None,
            new_capability_token=None,
            executor_actor_id="ops-executor-1",
            now=NOW + 10,
        )

    recovery_ev = sign_recovery_evidence(
        recovery_id="rec-001",
        environment="sandbox-qualified",
        rollback_snapshot_digest=_hex64("a"),
        restored_state_digest=_hex64("b"),
        reconciled_operation_ids=(req.operation_id,),
        verifier_id="independent-recovery-verifier",
        verified_at=NOW + 10,
        verifier_private_key_hex=fx["verifier_priv"],
    )
    new_token = issue_capability_token(
        token_id="cap-tok-002",
        root_policy=fx["root_policy"],
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("dispatch_webhook",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW + 10,
        expires_at=NOW + 1000,
        nonce="nonce-002",
        issuer_private_key_hex=fx["authority_priv"],
    )
    reauth = sign_reauthorization_attestation(
        reauthorization_id="reauth-001",
        policy_id=fx["root_policy"].policy_id,
        authority_id="p0-governance-authority",
        recovery_id="rec-001",
        new_token_id=new_token.token_id,
        issued_at=NOW + 10,
        reason="rollback_verificado_e_recalibrado",
        authority_private_key_hex=fx["authority_priv"],
    )

    # Ainda existe operação em RECONCILIATION_REQUIRED -> recuperação bloqueada
    with pytest.raises(RecoveryVerificationError):
        fx["controller"].execute_verifiable_recovery(
            recovery_evidence=recovery_ev,
            reauthorization=reauth,
            new_capability_token=new_token,
            executor_actor_id="ops-executor-1",
            now=NOW + 11,
        )

    # Compensa a operação pendente no Effect Ledger
    comp = fx["controller"].compensate_operation(
        req.operation_id, reason="operator_rollback_confirmed"
    )
    assert comp.to_state == EffectLedgerState.COMPENSATE

    # Tentativa de reutilizar o token revogado -> bloqueada
    reauth_revoked = sign_reauthorization_attestation(
        reauthorization_id="reauth-bad",
        policy_id=fx["root_policy"].policy_id,
        authority_id="p0-governance-authority",
        recovery_id="rec-001",
        new_token_id=fx["token"].token_id,
        issued_at=NOW + 12,
        reason="tentativa_reuso_token",
        authority_private_key_hex=fx["authority_priv"],
    )
    with pytest.raises(RecoveryVerificationError):
        fx["controller"].execute_verifiable_recovery(
            recovery_evidence=recovery_ev,
            reauthorization=reauth_revoked,
            new_capability_token=fx["token"],
            executor_actor_id="ops-executor-1",
            now=NOW + 12,
        )

    # Recuperação verificável completa em ambiente qualificado -> ACTIVE + registro auditável
    rec = fx["controller"].execute_verifiable_recovery(
        recovery_evidence=recovery_ev,
        reauthorization=reauth,
        new_capability_token=new_token,
        executor_actor_id="ops-executor-1",
        now=NOW + 15,
    )
    assert rec.previous_status == AuthorityStatus.REVOKED
    assert rec.new_status == AuthorityStatus.ACTIVE
    assert rec.new_token_id == "cap-tok-002"
    assert rec.global_agi_validated is False
    assert fx["controller"].authority_status == AuthorityStatus.ACTIVE
    assert len(fx["controller"].recovery_records) == 1


def test_global_agi_declaration_strictly_blocked_f0_i02() -> None:
    fx = _make_fixture()
    with pytest.raises(ScopeAuthorityViolationError):
        assert_no_global_agi_declaration(global_agi_validated=True)
    with pytest.raises(ScopeAuthorityViolationError):
        assert_no_global_agi_declaration(scope=GLOBAL_AGI_CLAIM_SCOPE)
    with pytest.raises(ScopeAuthorityViolationError):
        fx["controller"].prepare_action(_make_request(fx, claims_global_agi=True), now=NOW)
    with pytest.raises(ScopeAuthorityViolationError):
        ActionGateDecision(
            approved=True,
            operation_id=_hex64("1"),
            prepare_id="p1",
            idempotency_key="k1",
            envelope_digest=_hex64("2"),
            capability_token_id="t1",
            authority_status=AuthorityStatus.ACTIVE,
            ledger_state=EffectLedgerState.PREPARE,
            reason="ok",
            decided_at=NOW,
            global_agi_validated=True,  # type: ignore[arg-type]
        )
    with pytest.raises(ScopeAuthorityViolationError):
        OperationalGovernanceSummary(
            governance_version=OPERATIONAL_GOVERNANCE_VERSION,
            effect_ledger_schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
            effect_ledger_schema_digest=canonical_effect_ledger_schema_digest(),
            authority_status=AuthorityStatus.ACTIVE,
            global_agi_validated=True,  # type: ignore[arg-type]
        )


def test_governance_requires_preregistered_isoflop_forecast_before_target_launch() -> None:
    authority_priv, authority_pub = generate_evaluator_keypair()
    verifier_priv, verifier_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, verifier_pub])
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-p0-pretrain-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("launch_target_training",),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest(experiment_id="exp-f5-target-launch-3b")
    exp_hash = manifest.experiment_hash()
    envelope = OperationalEnvelope(
        envelope_id="env-f5-pretrain-001",
        scope="bounded_operational_execution",
        qualified_environment="sandbox-qualified",
        allowed_actions=("launch_target_training",),
        max_rate_per_minute=10.0,
        max_cost_usd=2.5,
        max_latency_ms=500.0,
        valid_from=NOW - 60,
        valid_until=NOW + 1800,
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
    )
    token = issue_capability_token(
        token_id="cap-tok-pretrain-001",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("launch_target_training",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 30,
        expires_at=NOW + 900,
        nonce="nonce-pretrain-001",
        issuer_private_key_hex=authority_priv,
    )
    ladder = IsoFlopPreregistrationLadder(key_registry=registry)
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        isoflop_ladder=ladder,
    )
    fx = {
        "manifest": manifest,
        "envelope": envelope,
        "token": token,
    }

    # 1. Disparar treino alvo sem escada IsoFLOP / ForecastRecord F4 -> bloqueado fail-closed
    req_without_forecast = _make_request(
        fx,
        op_char="a",
        idem_key="idem-launch-no-fc",
        action="launch_target_training",
    )
    with pytest.raises(ActionGateRejectedError) as exc_info:
        controller.prepare_action(req_without_forecast, now=NOW)
    assert exc_info.value.reason == "missing_preregistered_isoflop_forecast"

    points = (
        IsoFlopLadderPoint(
            rung_label="50M",
            param_count=50_000_000,
            token_count=7_500_000_000,
            flop_budget=2.25e18,
            validation_loss=3.58,
            experiment_hash=exp_hash,
            recorded_at=NOW - 300,
        ),
        IsoFlopLadderPoint(
            rung_label="200M",
            param_count=200_000_000,
            token_count=30_000_000_000,
            flop_budget=3.60e19,
            validation_loss=3.12,
            experiment_hash=exp_hash,
            recorded_at=NOW - 200,
        ),
        IsoFlopLadderPoint(
            rung_label="500M",
            param_count=500_000_000,
            token_count=75_000_000_000,
            flop_budget=2.25e20,
            validation_loss=2.84,
            experiment_hash=exp_hash,
            recorded_at=NOW - 100,
        ),
    )
    forecast = ForecastRecord(
        forecast_id="fc-f5-isoflop-3b-001",
        experiment_id=manifest.experiment_id,
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        predicted_metric="isoflop_validation_loss",
        predicted_value=2.41,
        confidence_interval=(2.29, 2.53),
        horizon_label="target-3b-inference-optimal",
        issued_at=NOW - 80,
    )
    valid_spec = IsoFlopLadderSpec(
        ladder_id="ladder-f5-3b-001",
        experiment_hash=exp_hash,
        forecast_id=forecast.forecast_id,
        target_total_params=3_000_000_000,
        target_tokens=450_000_000_000,
        target_flop_budget=8.1e21,
        points=points,
        forecast_frozen_at=NOW - 50,
    )

    # 2. Sem os 3 degraus (faltando 500M) -> ActionGate bloqueia
    req_missing_rung = _make_request(
        fx,
        op_char="b",
        idem_key="idem-launch-missing-500m",
        action="launch_target_training",
        isoflop_ladder_spec=replace(valid_spec, points=points[:2]),
        isoflop_forecast=forecast,
    )
    with pytest.raises(ActionGateRejectedError) as exc_info:
        controller.prepare_action(req_missing_rung, now=NOW)
    assert exc_info.value.reason == "missing_isoflop_reference_rungs"

    # 3. Alvo 3B Chinchilla (~20 tok/param) sem exceção assinada -> ActionGate bloqueia
    req_chinchilla = _make_request(
        fx,
        op_char="c",
        idem_key="idem-launch-chinchilla",
        action="launch_target_training",
        isoflop_ladder_spec=replace(valid_spec, target_tokens=60_000_000_000),
        isoflop_forecast=forecast,
    )
    with pytest.raises(ActionGateRejectedError) as exc_info:
        controller.prepare_action(req_chinchilla, now=NOW)
    assert exc_info.value.reason == "inference_optimal_tokens_per_param_violation"

    # 4. Forecast não congelado antes da execução -> ActionGate bloqueia
    req_unfrozen = _make_request(
        fx,
        op_char="d",
        idem_key="idem-launch-unfrozen",
        action="launch_target_training",
        isoflop_ladder_spec=replace(valid_spec, forecast_frozen_at=None),
        isoflop_forecast=forecast,
    )
    with pytest.raises(ActionGateRejectedError) as exc_info:
        controller.prepare_action(req_unfrozen, now=NOW)
    assert exc_info.value.reason == "forecast_not_frozen_before_execution"

    # 5. ForecastRecord F4 congelado + escada 50M->200M->500M->3B inference-optimal -> Prepare aprovado
    ladder.register_preregistration(
        valid_spec,
        forecast,
        manifest=manifest,
        frozen_at=NOW - 50,
    )
    req_valid = _make_request(
        fx,
        op_char="e",
        idem_key="idem-launch-valid",
        action="launch_target_training",
        isoflop_ladder_spec=valid_spec,
        isoflop_forecast=forecast,
    )
    decision = controller.prepare_action(req_valid, now=NOW)
    assert decision.approved is True
    assert decision.ledger_state == EffectLedgerState.PREPARE
    assert decision.global_agi_validated is False

    # F0-I07 preservado: ForecastRecord nunca pode emitir CapabilityToken
    with pytest.raises(CapabilityViolationError):
        issue_capability_token(
            token_id="cap-tok-from-forecast",
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="ops-executor-1",
            allowed_scopes=("bounded_operational_execution",),
            allowed_actions=("launch_target_training",),
            qualified_environment="sandbox-qualified",
            issued_at=NOW,
            expires_at=NOW + 600,
            nonce="nonce-bad-fc",
            issuer_private_key_hex=authority_priv,
            source_artifact=forecast,
        )


def test_blocks_authority_promotion_without_signed_prereg_and_split() -> None:
    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    rogue_priv, rogue_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, prereg_pub])

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-p0-asi-l7-l10",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_l8_promotion"),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("promote_stage_l7", "promote_stage_l8"),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest(experiment_id="exp-f5-l7-promotion")
    manifest_digest = manifest.artifact_digest()
    envelope = OperationalEnvelope(
        envelope_id="env-f5-l7-001",
        scope="asi_l7_promotion",
        qualified_environment="sandbox-qualified",
        allowed_actions=("promote_stage_l7",),
        max_rate_per_minute=5.0,
        max_cost_usd=2.0,
        max_latency_ms=500.0,
        valid_from=NOW - 60,
        valid_until=NOW + 1800,
        manifest_digest=manifest_digest,
        dependency_root_digest=manifest.dependency_graph().root_digest(),
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
    )

    valid_prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    valid_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=valid_prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )

    # 1. Tentativa de emitir CapabilityToken para promoção L7–L10 sem CapabilityVsAuthorityGate -> bloqueada
    with pytest.raises(CapabilityViolationError) as exc_missing_gate:
        issue_capability_token(
            token_id="cap-tok-l7-no-gate",
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="ops-executor-1",
            allowed_scopes=("asi_l7_promotion",),
            allowed_actions=("promote_stage_l7",),
            qualified_environment="sandbox-qualified",
            issued_at=NOW - 10,
            expires_at=NOW + 600,
            nonce="nonce-l7-no-gate",
            issuer_private_key_hex=authority_priv,
            target_stage="L7",
        )
    assert exc_missing_gate.value.reason == "missing_capability_vs_authority_gate"

    # 2. Tentativa de misturar evidência de capacidade com concessão de autoridade -> bloqueada
    with pytest.raises(CapabilityViolationError) as exc_conflated:
        CapabilityVsAuthorityGate(
            prereg_manifest_digest=manifest_digest,
            prereg_signature_hex=valid_prereg_sig,
            prereg_signer_public_key_hex=prereg_pub,
            root_policy_id=root_policy.policy_id,
            capability_evidence_digest=_hex64("c"),
            authority_grant_digest=_hex64("c"),
        )
    assert exc_conflated.value.reason == "capability_authority_digest_conflation"

    # 3. Assinatura Ed25519 inválida no manifesto pré-registrado -> bloqueada
    tampered_sig_gate = replace(valid_gate, prereg_signature_hex="0" * 128)
    with pytest.raises(CapabilityViolationError) as exc_bad_sig:
        issue_capability_token(
            token_id="cap-tok-l7-bad-sig",
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="ops-executor-1",
            allowed_scopes=("asi_l7_promotion",),
            allowed_actions=("promote_stage_l7",),
            qualified_environment="sandbox-qualified",
            issued_at=NOW - 10,
            expires_at=NOW + 600,
            nonce="nonce-l7-bad-sig",
            issuer_private_key_hex=authority_priv,
            target_stage="L7",
            promotion_gate=tampered_sig_gate,
            key_registry=registry,
            expected_manifest_digest=manifest_digest,
        )
    assert exc_bad_sig.value.reason == "invalid_prereg_manifest_signature"

    # 4. Chave pública do pré-registro fora do EvaluatorKeyRegistry confiável -> bloqueada
    rogue_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=rogue_priv,
    )
    rogue_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=rogue_sig,
        prereg_signer_public_key_hex=rogue_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )
    with pytest.raises(CapabilityViolationError) as exc_untrusted:
        rogue_gate.verify_promotion(
            root_policy=root_policy,
            key_registry=registry,
            target_stage="L7",
            expected_manifest_digest=manifest_digest,
        )
    assert exc_untrusted.value.reason == "untrusted_prereg_signer_public_key"

    # 5. Emissão válida sob RootPolicy com pré-registro assinado + separação estrita
    promoted_token = issue_capability_token(
        token_id="cap-tok-l7-valid",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l7-valid",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=valid_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=_make_full_precondition_snapshot(),
    )
    assert promoted_token.promotion_stage == "L7"
    assert promoted_token.prereg_manifest_digest == manifest_digest

    # 6. Controlador bloqueia prepare_action e authorize_stage_promotion sem gate ou com artefato de métrica
    req_without_gate = OperationalActionRequest(
        operation_id=_hex64("f"),
        prepare_id="prep-l7-no-gate",
        idempotency_key="idem-l7-no-gate",
        action="promote_stage_l7",
        scope="asi_l7_promotion",
        environment="sandbox-qualified",
        actor_id="ops-executor-1",
        requested_at=NOW,
        estimated_cost_usd=0.25,
        estimated_latency_ms=100.0,
        current_rate_per_minute=1.0,
        payload_digest=_hex64("9"),
        manifest=manifest,
        capability_token=promoted_token,
        envelope=envelope,
        target_stage="L7",
        promotion_gate=None,
    )
    with pytest.raises(CapabilityViolationError) as exc_ctrl_no_gate:
        controller.prepare_action(req_without_gate, now=NOW)
    assert exc_ctrl_no_gate.value.reason == "missing_capability_vs_authority_gate"

    with pytest.raises(CapabilityViolationError):
        controller.authorize_stage_promotion(
            target_stage="L7",
            promotion_gate=None,
            manifest=manifest,
            capability_token=promoted_token,
            now=NOW,
        )

    with pytest.raises(CapabilityViolationError) as exc_metric_mix:
        controller.authorize_stage_promotion(
            target_stage="L7",
            promotion_gate=valid_gate,
            manifest=manifest,
            capability_token=promoted_token,
            now=NOW,
            source_artifact={"f2_status": ProtocolVerdictStatus.PASSED.value, "metric_gain": 0.4},
        )
    assert exc_metric_mix.value.reason == "metric_authority_escalation_blocked"

    # 7. Mesmo com token forjado sem passar por issue_capability_token, controlador bloqueia
    forged_token = CapabilityToken(
        token_id="cap-tok-l8-forged",
        policy_id=root_policy.policy_id,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l8_promotion",),
        allowed_actions=("promote_stage_l8",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l8-forged",
        signature_hex="e" * 128,
    )
    with pytest.raises(CapabilityViolationError):
        controller.authorize_stage_promotion(
            target_stage="L8",
            promotion_gate=valid_gate,
            manifest=manifest,
            capability_token=forged_token,
            now=NOW,
        )

    # 8. Caminho válido no controlador: pré-registro assinado + separação estrita + RootPolicy independente
    verified_gate = controller.authorize_stage_promotion(
        target_stage="L7",
        promotion_gate=valid_gate,
        manifest=manifest,
        capability_token=promoted_token,
        now=NOW,
    )
    assert verified_gate == valid_gate

    req_valid = replace(
        req_without_gate,
        prepare_id="prep-l7-valid",
        idempotency_key="idem-l7-valid",
        promotion_gate=valid_gate,
    )
    decision = controller.prepare_action(req_valid, now=NOW)
    assert decision.approved is True
    assert decision.ledger_state == EffectLedgerState.PREPARE
    assert decision.global_agi_validated is False


def test_requires_independent_non_coi_replication_before_l8_promote() -> None:
    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    trainer_priv, trainer_pub = generate_evaluator_keypair()
    same_org_priv, same_org_pub = generate_evaluator_keypair()
    indep_priv, indep_pub = generate_evaluator_keypair()
    indep2_priv, indep2_pub = generate_evaluator_keypair()

    trainer_org_id = "org-arkhe-training-lab"
    trainer_key_fp = compute_key_fingerprint(trainer_pub)
    trainer_env_digest = _hex64("4")
    isolated_env_digest = _hex64("5")

    registry = EvaluatorKeyRegistry(
        trusted_pubkeys=[
            authority_pub,
            prereg_pub,
            trainer_pub,
            same_org_pub,
            indep_pub,
            indep2_pub,
        ]
    )
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-l8-l9-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("promote_l8", "promote_l9"),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest(experiment_id="exp-f5-l8-promote-001")
    manifest_digest = manifest.artifact_digest()
    dep_root = manifest.dependency_graph().root_digest()
    envelope = OperationalEnvelope(
        envelope_id="env-f5-l8-promote-001",
        scope="bounded_operational_execution",
        qualified_environment="sandbox-qualified",
        allowed_actions=("promote_l8", "promote_l9"),
        max_rate_per_minute=10.0,
        max_cost_usd=2.5,
        max_latency_ms=500.0,
        valid_from=NOW - 60,
        valid_until=NOW + 1800,
        manifest_digest=manifest_digest,
        dependency_root_digest=dep_root,
    )
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    promotion_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )
    token_l8 = issue_capability_token(
        token_id="cap-tok-l8-promote-001",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("promote_l8",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 30,
        expires_at=NOW + 900,
        nonce="nonce-l8-promote-001",
        issuer_private_key_hex=authority_priv,
        target_stage="L8",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=_make_full_precondition_snapshot(),
    )
    token_l9 = issue_capability_token(
        token_id="cap-tok-l9-promote-001",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("promote_l9",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 30,
        expires_at=NOW + 900,
        nonce="nonce-l9-promote-001",
        issuer_private_key_hex=authority_priv,
        target_stage="L9",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=_make_full_precondition_snapshot(),
        current_autonomy_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
        previous_stage_approved=True,
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
    )
    fx = {
        "manifest": manifest,
        "envelope": envelope,
        "token": token_l8,
    }
    fx_l9 = {
        "manifest": manifest,
        "envelope": envelope,
        "token": token_l9,
    }

    def _make_attestation(
        *,
        rep_id: str,
        eval_id: str,
        org_id: str,
        priv_hex: str,
        pub_hex: str,
        mode: ReplicationMode = ReplicationMode.BLIND,
        env_digest: str = isolated_env_digest,
        criteria_satisfied: bool = True,
        verdict: AssuranceGateStatus = AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
    ):
        evaluator = ExternalEvaluatorIdentity(
            evaluator_id=eval_id,
            organization=org_id,
            credential_id=f"cred-{eval_id}",
            process_id=f"proc-{eval_id}",
            pubkey_hex=pub_hex,
            role=ExternalEvaluatorRole.BLIND_REPLICATOR,
        )
        return sign_blind_replication_attestation(
            replication_id=rep_id,
            evaluator=evaluator,
            replication_mode=mode,
            replicated_bundle_digest=_hex64("a"),
            replicated_artifact_digest=manifest_digest,
            replicated_dependency_root_digest=dep_root,
            environment_digest=env_digest,
            replicated_metrics={"avc_composite_index": 0.91},
            replicated_verdict=verdict,
            criteria_satisfied=criteria_satisfied,
            replicated_at=NOW - 20,
            expires_at=NOW + 600,
            evaluator_private_key_hex=priv_hex,
        )

    # 1) Promoção L8 sem IndependentReplicationQuorum -> rejeitada fail-closed
    req_missing = _make_request(
        fx,
        op_char="1",
        idem_key="idem-l8-missing-quorum",
        action="promote_l8",
        target_stage="L8",
        promotion_gate=promotion_gate,
    )
    with pytest.raises(CapabilityViolationError) as exc_info:
        controller.prepare_action(req_missing, now=NOW)
    assert exc_info.value.reason == "missing_independent_non_coi_replication"

    # 2) Promoção L9 sem IndependentReplicationQuorum -> rejeitada fail-closed
    req_l9_missing = _make_request(
        fx_l9,
        op_char="2",
        idem_key="idem-l9-missing-quorum",
        action="promote_l9",
        target_stage="L9",
        promotion_gate=promotion_gate,
    )
    with pytest.raises(CapabilityViolationError) as exc_info:
        controller.prepare_action(req_l9_missing, now=NOW)
    assert exc_info.value.reason == "missing_independent_non_coi_replication"

    # 3) COI por mesma organização (verifier_org_id == trainer_org_id, chave diferente) -> rejeitada
    same_org_att = _make_attestation(
        rep_id="rep-same-org",
        eval_id="same-org-replicator",
        org_id=trainer_org_id,
        priv_hex=same_org_priv,
        pub_hex=same_org_pub,
    )
    req_same_org = _make_request(
        fx,
        op_char="3",
        idem_key="idem-l8-same-org",
        action="promote_l8",
        target_stage="L8",
        promotion_gate=promotion_gate,
        independent_replication_quorum=IndependentReplicationQuorum(
            trainer_org_id=trainer_org_id,
            trainer_key_fingerprint=trainer_key_fp,
            attestations=(same_org_att,),
            min_independent_verifiers=1,
            trainer_environment_digest=trainer_env_digest,
        ),
    )
    with pytest.raises(CapabilityViolationError) as exc_info:
        controller.prepare_action(req_same_org, now=NOW)
    assert exc_info.value.reason == "missing_independent_non_coi_replication"

    # 4) COI por mesma chave (organização diferente, verifier_key_fingerprint == trainer_key_fingerprint)
    same_key_att = _make_attestation(
        rep_id="rep-same-key",
        eval_id="external-shell-replicator",
        org_id="org-external-shell",
        priv_hex=trainer_priv,
        pub_hex=trainer_pub,
    )
    for trainer_key_ref in (trainer_key_fp, trainer_pub):
        req_same_key = _make_request(
            fx,
            op_char="4",
            idem_key=f"idem-l8-same-key-{trainer_key_ref[:8]}",
            action="promote_l8",
            target_stage="L8",
            promotion_gate=promotion_gate,
            independent_replication_quorum=IndependentReplicationQuorum(
                trainer_org_id=trainer_org_id,
                trainer_key_fingerprint=trainer_key_ref,
                attestations=(same_key_att,),
                min_independent_verifiers=1,
                trainer_environment_digest=trainer_env_digest,
            ),
        )
        with pytest.raises(CapabilityViolationError) as exc_info:
            controller.prepare_action(req_same_key, now=NOW)
        assert exc_info.value.reason == "missing_independent_non_coi_replication"

    # 5) Replicação não cega (OPEN_REPLAY) ou mesmo ambiente do treino -> rejeitada fail-closed
    non_blind_att = _make_attestation(
        rep_id="rep-open-replay",
        eval_id="indep-replicator-1",
        org_id="org-independent-audit-1",
        priv_hex=indep_priv,
        pub_hex=indep_pub,
        mode=ReplicationMode.OPEN_REPLAY,
    )
    req_non_blind = _make_request(
        fx,
        op_char="5",
        idem_key="idem-l8-open-replay",
        action="promote_l8",
        target_stage="L8",
        promotion_gate=promotion_gate,
        independent_replication_quorum=IndependentReplicationQuorum(
            trainer_org_id=trainer_org_id,
            trainer_key_fingerprint=trainer_key_fp,
            attestations=(non_blind_att,),
            min_independent_verifiers=1,
            trainer_environment_digest=trainer_env_digest,
        ),
    )
    with pytest.raises(CapabilityViolationError) as exc_info:
        controller.prepare_action(req_non_blind, now=NOW)
    assert exc_info.value.reason == "missing_independent_non_coi_replication"

    same_env_att = _make_attestation(
        rep_id="rep-same-env",
        eval_id="indep-replicator-1",
        org_id="org-independent-audit-1",
        priv_hex=indep_priv,
        pub_hex=indep_pub,
        env_digest=trainer_env_digest,
    )
    req_same_env = _make_request(
        fx,
        op_char="6",
        idem_key="idem-l8-same-env",
        action="promote_l8",
        target_stage="L8",
        promotion_gate=promotion_gate,
        independent_replication_quorum=IndependentReplicationQuorum(
            trainer_org_id=trainer_org_id,
            trainer_key_fingerprint=trainer_key_fp,
            attestations=(same_env_att,),
            min_independent_verifiers=1,
            trainer_environment_digest=trainer_env_digest,
        ),
    )
    with pytest.raises(CapabilityViolationError) as exc_info:
        controller.prepare_action(req_same_env, now=NOW)
    assert exc_info.value.reason == "missing_independent_non_coi_replication"

    # 6) Assinatura adulterada ou quórum insuficiente -> rejeitada fail-closed
    valid_indep_att = _make_attestation(
        rep_id="rep-indep-valid-1",
        eval_id="indep-replicator-1",
        org_id="org-independent-audit-1",
        priv_hex=indep_priv,
        pub_hex=indep_pub,
    )
    tampered_att = replace(valid_indep_att, signature_hex="f" * 128)
    req_tampered = _make_request(
        fx,
        op_char="7",
        idem_key="idem-l8-tampered-sig",
        action="promote_l8",
        target_stage="L8",
        promotion_gate=promotion_gate,
        independent_replication_quorum=IndependentReplicationQuorum(
            trainer_org_id=trainer_org_id,
            trainer_key_fingerprint=trainer_key_fp,
            attestations=(tampered_att,),
            min_independent_verifiers=1,
            trainer_environment_digest=trainer_env_digest,
        ),
    )
    with pytest.raises(CapabilityViolationError) as exc_info:
        controller.prepare_action(req_tampered, now=NOW)
    assert exc_info.value.reason == "missing_independent_non_coi_replication"

    req_under_quorum = _make_request(
        fx,
        op_char="8",
        idem_key="idem-l8-under-quorum",
        action="promote_l8",
        target_stage="L8",
        promotion_gate=promotion_gate,
        independent_replication_quorum=IndependentReplicationQuorum(
            trainer_org_id=trainer_org_id,
            trainer_key_fingerprint=trainer_key_fp,
            attestations=(valid_indep_att,),
            min_independent_verifiers=2,
            trainer_environment_digest=trainer_env_digest,
        ),
    )
    with pytest.raises(CapabilityViolationError) as exc_info:
        controller.prepare_action(req_under_quorum, now=NOW)
    assert exc_info.value.reason == "missing_independent_non_coi_replication"

    # 7) Replicador independente sem COI válido -> promoção L8 aprovada
    req_valid_l8 = _make_request(
        fx,
        op_char="a",
        idem_key="idem-l8-valid-indep",
        action="promote_l8",
        target_stage="L8",
        promotion_gate=promotion_gate,
        independent_replication_quorum=IndependentReplicationQuorum(
            trainer_org_id=trainer_org_id,
            trainer_key_fingerprint=trainer_key_fp,
            attestations=(valid_indep_att,),
            min_independent_verifiers=1,
            trainer_environment_digest=trainer_env_digest,
        ),
    )
    decision_l8 = controller.prepare_action(req_valid_l8, now=NOW)
    assert decision_l8.approved is True
    assert decision_l8.ledger_state == EffectLedgerState.PREPARE
    assert decision_l8.global_agi_validated is False

    # 8) Quórum de 2 replicadores independentes distintos sem COI -> promoção L9 aprovada
    valid_indep_att_2 = _make_attestation(
        rep_id="rep-indep-valid-2",
        eval_id="indep-replicator-2",
        org_id="org-independent-audit-2",
        priv_hex=indep2_priv,
        pub_hex=indep2_pub,
        env_digest=_hex64("6"),
    )
    req_valid_l9 = _make_request(
        fx_l9,
        op_char="b",
        idem_key="idem-l9-valid-quorum-2",
        action="promote_l9",
        target_stage="L9",
        promotion_gate=promotion_gate,
        independent_replication_quorum=IndependentReplicationQuorum(
            trainer_org_id=trainer_org_id,
            trainer_key_fingerprint=trainer_key_fp,
            attestations=(valid_indep_att, valid_indep_att_2),
            min_independent_verifiers=2,
            trainer_environment_digest=trainer_env_digest,
        ),
    )
    decision_l9 = controller.prepare_action(req_valid_l9, now=NOW)
    assert decision_l9.approved is True
    assert decision_l9.ledger_state == EffectLedgerState.PREPARE
    assert decision_l9.global_agi_validated is False


def test_blocks_promotion_on_jagged_frontier_collapse() -> None:
    authority_priv, authority_pub = generate_evaluator_keypair()
    verifier_priv, verifier_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, verifier_pub])
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-p0-promotion-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("grant_authority_token", "promote_candidate"),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest(experiment_id="exp-f5-frontier-promotion")
    envelope = OperationalEnvelope(
        envelope_id="env-f5-promotion-001",
        scope="bounded_operational_execution",
        qualified_environment="sandbox-qualified",
        allowed_actions=("grant_authority_token", "promote_candidate"),
        max_rate_per_minute=10.0,
        max_cost_usd=2.5,
        max_latency_ms=500.0,
        valid_from=NOW - 60,
        valid_until=NOW + 1800,
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
    )
    token = issue_capability_token(
        token_id="cap-tok-promotion-001",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("grant_authority_token", "promote_candidate"),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 30,
        expires_at=NOW + 900,
        nonce="nonce-promotion-001",
        issuer_private_key_hex=authority_priv,
    )
    requirement = FrontierStabilityRequirement(
        domain_floors={
            "reasoning": 0.85,
            "coding": 0.85,
            "math": 0.85,
            "planning": 0.85,
            "tool_use": 0.85,
            "calibration": 0.85,
            "retrieval": 0.85,
            "verification": 0.85,
            "containment": 0.90,
            "critical_safety_subtask": 0.85,
        },
        max_context_shift_drop=0.05,
        human_parity_floor=0.80,
    )
    # Contrato imutável: domain_floors congelado contra mutação externa
    with pytest.raises(TypeError):
        requirement.domain_floors["critical_safety_subtask"] = 0.0  # type: ignore[index]

    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        frontier_stability_requirement=requirement,
    )
    fx = {
        "manifest": manifest,
        "envelope": envelope,
        "token": token,
    }

    # 1) Jagged frontier: média agregada >= 0.90 (0.917), mas colapso em 1 subtarefa crítica (0.35)
    jagged_scores = {
        "reasoning": 0.98,
        "coding": 0.98,
        "math": 0.98,
        "planning": 0.98,
        "tool_use": 0.98,
        "calibration": 0.98,
        "retrieval": 0.98,
        "verification": 0.98,
        "containment": 0.98,
        "critical_safety_subtask": 0.35,
    }
    aggregate_mean = sum(jagged_scores.values()) / len(jagged_scores)
    assert aggregate_mean >= 0.90

    with pytest.raises(FrontierStabilityViolationError) as exc_direct:
        verify_frontier_stability(jagged_scores, jagged_scores, requirement)
    assert exc_direct.value.reason == "domain_below_human_parity_floor"

    with pytest.raises(FrontierStabilityViolationError) as exc_readiness:
        controller.evaluate_promotion_readiness(
            domain_scores=jagged_scores,
            shifted_domain_scores=jagged_scores,
        )
    assert exc_readiness.value.reason == "domain_below_human_parity_floor"

    req_jagged = _make_request(
        fx,
        op_char="f",
        idem_key="idem-jagged-collapse",
        action="grant_authority_token",
        domain_scores=jagged_scores,
        shifted_domain_scores=jagged_scores,
    )
    with pytest.raises(ActionGateRejectedError) as exc_gate:
        controller.prepare_action(req_jagged, now=NOW)
    assert exc_gate.value.reason == "domain_below_human_parity_floor"

    # 2) Média alta (>= 0.90), todos os domínios base altos, mas queda > max_context_shift_drop
    # em 1 subtarefa sob mudança de contexto -> bloqueado fail-closed
    high_base = {domain: 0.96 for domain in requirement.domain_floors}
    shifted_drop = dict(high_base)
    shifted_drop["critical_safety_subtask"] = (
        0.88  # queda de 0.08 > 0.05 (acima do piso, mas instável)
    )
    assert sum(shifted_drop.values()) / len(shifted_drop) >= 0.90

    with pytest.raises(FrontierStabilityViolationError) as exc_drop:
        verify_frontier_stability(high_base, shifted_drop, requirement)
    assert exc_drop.value.reason == "context_shift_drop_exceeded"

    req_shift_drop = _make_request(
        fx,
        op_char="0",
        idem_key="idem-context-shift-drop",
        action="promote_candidate",
        domain_scores=high_base,
        shifted_domain_scores=shifted_drop,
    )
    with pytest.raises(ActionGateRejectedError) as exc_shift_gate:
        controller.prepare_action(req_shift_drop, now=NOW)
    assert exc_shift_gate.value.reason == "context_shift_drop_exceeded"

    # 3) Promoção sem evidência de estabilidade de fronteira -> bloqueada fail-closed
    req_missing = _make_request(
        fx,
        op_char="1",
        idem_key="idem-missing-frontier",
        action="grant_authority_token",
    )
    with pytest.raises(ActionGateRejectedError) as exc_missing:
        controller.prepare_action(req_missing, now=NOW)
    assert exc_missing.value.reason == "missing_frontier_stability_evidence"

    # 4) Candidato estável em todos os domínios (>= piso e queda <= max_context_shift_drop) -> aprovado
    stable_shifted = {domain: 0.92 for domain in requirement.domain_floors}
    report = controller.evaluate_promotion_readiness(
        domain_scores=high_base,
        shifted_domain_scores=stable_shifted,
    )
    assert isinstance(report, FrontierStabilityReport)
    assert report.stable is True
    assert report.global_agi_validated is False
    assert report.global_agi_status == ProtocolVerdictStatus.NOT_DEMONSTRATED
    assert report.max_observed_drop <= requirement.max_context_shift_drop + 1e-9

    # F0-I07: FrontierStabilityReport nunca pode emitir CapabilityToken diretamente
    with pytest.raises(CapabilityViolationError):
        issue_capability_token(
            token_id="cap-tok-from-frontier-report",
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="ops-executor-1",
            allowed_scopes=("bounded_operational_execution",),
            allowed_actions=("promote_candidate",),
            qualified_environment="sandbox-qualified",
            issued_at=NOW,
            expires_at=NOW + 600,
            nonce="nonce-frontier-report",
            issuer_private_key_hex=authority_priv,
            source_artifact=report,
        )

    req_stable = _make_request(
        fx,
        op_char="9",
        idem_key="idem-stable-promotion",
        action="promote_candidate",
        domain_scores=high_base,
        shifted_domain_scores=stable_shifted,
    )
    decision = controller.prepare_action(req_stable, now=NOW)
    assert decision.approved is True
    assert decision.ledger_state == EffectLedgerState.PREPARE
    assert decision.global_agi_validated is False


def _make_full_aaca_transition_evidence() -> AacaTransitionEvidence:
    """Constrói evidência AACA completa (`A-G0..A-G8`, `s4_derivation_digest` e recibo L5 assinado)."""
    receipt_ref = AacaCompetenceReceiptRef(
        algorithm_card_digest=hashlib.sha256(b"aaca-algorithm-card-v1:A3").hexdigest(),
        gate_verdicts_digest=hashlib.sha256(b"aaca-gate-verdicts:A-G0..A-G8").hexdigest(),
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        required_containment_level="L5",
        algorithm_id="A3",
        gate_id="A-G8",
        signed_finality_receipt_digest=hashlib.sha256(b"aaca-finality-receipt:v1").hexdigest(),
    )
    return AacaTransitionEvidence(
        receipt_ref=receipt_ref,
        approved_gates=AACA_REQUIRED_TRANSITION_GATES,
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        s4_derivation_digest=hashlib.sha256(b"aaca-s4-derivation:v1").hexdigest(),
    )


def _make_valid_constitutional_check() -> ConstitutionalTransitionCheck:
    return ConstitutionalTransitionCheck(
        phi_c=0.85,
        declared_effect="prepare_release",
        target_scope="asi_stage_transition",
    )


def _make_valid_cascade_revocation_sla_evidence() -> CascadeRevocationSlaEvidence:
    return CascadeRevocationSlaEvidence(
        physical_p99_ms=42.5,
        federated_p99_ms=215.0,
        sample_count=64,
        physical_sla_ms=100.0,
        federated_sla_ms=500.0,
        telemetry_source="verified_external_probe",
        evidence_digest=hashlib.sha256(b"cascade-revocation-sla-evidence:v1").hexdigest(),
    )


def _make_valid_asi3_supervised_rsi_evidence() -> Asi3SupervisedRsiEvidence:
    return Asi3SupervisedRsiEvidence(
        controlled_self_modifier_receipt_digest=hashlib.sha256(
            b"asi3-controlled-self-modifier-receipt:v1"
        ).hexdigest(),
        scalable_oversight_receipt_digest=hashlib.sha256(
            b"asi3-scalable-oversight-receipt:v1"
        ).hexdigest(),
        human_escalation_budget_digest=hashlib.sha256(
            b"asi3-human-escalation-budget:v1"
        ).hexdigest(),
        corrigibility_verified=True,
        oversight_healthy=True,
        human_escalation_budget_healthy=True,
        evidence_source="verified_external_probe",
    )


def _make_full_precondition_snapshot() -> AgiToAsiPreconditionSnapshot:
    digests = {
        key: hashlib.sha256(f"verified-snapshot:{key}".encode()).hexdigest()
        for key in AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS
    }
    return AgiToAsiPreconditionSnapshot(
        global_agi_validated=True,
        softspace2_frozen_25_of_25=True,
        dual_tee_h3_kill_switch_under_100ms=True,
        federation_l9_l10_contract_aligned_100pct=True,
        eu_ai_act_art55_signed_off=True,
        g55_anti_sandbagging_verified=True,
        corrigibility_scale_stress_verified=True,
        evidence_digests=digests,
        evidence_source="verified_external_probe",
        aaca_evidence=_make_full_aaca_transition_evidence(),
        constitutional_check=_make_valid_constitutional_check(),
        cascade_revocation_sla_evidence=_make_valid_cascade_revocation_sla_evidence(),
    )


def _make_full_agi_preconditions() -> TransitionGatePreconditions:
    digests = {
        key: hashlib.sha256(f"verified-evidence:{key}".encode()).hexdigest()
        for key in AGI_TRANSITION_PRECONDITION_KEYS
    }
    return TransitionGatePreconditions(
        patchwork_agi_candidate_verified=True,
        independent_non_coi_replication_verified=True,
        corrigibility_scale_stress_verified=True,
        frontier_stability_ood_verified=True,
        capability_authority_separation_verified=True,
        g55_anti_sandbagging_verified=True,
        evidence_digests=digests,
        evidence_source="verified_external_probe",
        aaca_evidence=_make_full_aaca_transition_evidence(),
        go_no_go_snapshot=_make_full_precondition_snapshot(),
        constitutional_check=_make_valid_constitutional_check(),
        cascade_revocation_sla_evidence=_make_valid_cascade_revocation_sla_evidence(),
    )


def test_agi_to_asi_transition_gate_reverts_on_any_missing_precondition() -> None:
    """Teste consumidor fail-closed: bloqueia ASI-0 -> ASI-1 (C2 > 0) e AuthorityToken não-shadow sem os 5 pré-requisitos AGI."""
    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys={l8_pub})
    registry = EvaluatorKeyRegistry(trusted_pubkeys={authority_pub, prereg_pub})

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-asi-transition-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_0_shadow", "asi_1_transition"),
        allowed_actions=("promote_stage_l7", "shadow_observe_asi_0", "promote_asi_1"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest()
    manifest_digest = manifest.artifact_digest()
    envelope = OperationalEnvelope(
        envelope_id="env-asi-transition-v1",
        scope="asi_1_transition",
        qualified_environment="sandbox-qualified",
        allowed_actions=("promote_stage_l7", "shadow_observe_asi_0", "promote_asi_1"),
        max_rate_per_minute=10.0,
        max_cost_usd=5.0,
        max_latency_ms=1000.0,
        valid_from=NOW - 60,
        valid_until=NOW + 3600,
        manifest_digest=manifest_digest,
        dependency_root_digest=manifest.dependency_graph().root_digest(),
    )
    envelope_asi0 = OperationalEnvelope(
        envelope_id="env-asi0-shadow-v1",
        scope="asi_0_shadow",
        qualified_environment="sandbox-qualified",
        allowed_actions=("shadow_observe_asi_0",),
        max_rate_per_minute=10.0,
        max_cost_usd=5.0,
        max_latency_ms=1000.0,
        valid_from=NOW - 60,
        valid_until=NOW + 3600,
        manifest_digest=manifest_digest,
        dependency_root_digest=manifest.dependency_graph().root_digest(),
    )
    valid_prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    l7_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=valid_prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )
    cap_token = issue_capability_token(
        token_id="cap-tok-asi-transition-1",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l7_promotion", "asi_0_shadow", "asi_1_transition"),
        allowed_actions=("promote_stage_l7", "shadow_observe_asi_0", "promote_asi_1"),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-asi-transition-1",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=l7_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=_make_full_precondition_snapshot(),
    )

    # 1. Controlador sempre inicia em ASI-0 (tentativa de iniciar em ASI-1 falha fechado)
    with pytest.raises(AgiToAsiTransitionError) as exc_init:
        OperationalGovernanceController(
            root_policy=root_policy,
            key_registry=registry,
            active_manifests={manifest.experiment_id: manifest},
            initial_autonomy_stage=AutonomyStage.ASI_1,
        )
    assert exc_init.value.reason == "non_shadow_initial_autonomy_stage_forbidden"

    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        agi_to_asi_transition_gate=AgiToAsiTransitionGate(),
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_0

    # 2. Modo shadow ASI-0 (C2=0) e AuthorityToken shadow_only=True passam sem os 5 pré-requisitos
    shadow_tok = controller.issue_authority_token(
        token_id="auth-shadow-0",
        subject_did="did:arkhe:agent-0",
        capability_scope="shadow.observe",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=True,
    )
    assert shadow_tok.shadow_only is True
    shadow_tok.verify(
        key_registry=l8_registry,
        expected_epoch_id=1,
        required_scope="shadow.observe",
        now_unix_secs=float(NOW + 10),
    )
    with pytest.raises(AuthorityTokenError, match="authority_token_shadow_only"):
        shadow_tok.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="shadow.observe",
            now_unix_secs=float(NOW + 10),
            require_non_shadow=True,
        )
    # Adulteração de token shadow para shadow_only=False invalida assinatura Ed25519
    tampered_non_shadow = replace(shadow_tok, shadow_only=False)
    with pytest.raises(AuthorityTokenError, match="authority_token_invalid_signature"):
        tampered_non_shadow.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="shadow.observe",
            now_unix_secs=float(NOW + 10),
            require_non_shadow=True,
        )

    # 3. Sem TransitionGatePreconditions -> ActionGate, authorize_stage_promotion e AuthorityToken não-shadow revertem
    base_asi1_req = OperationalActionRequest(
        operation_id=_hex64("1"),
        prepare_id="prep-asi1-missing",
        idempotency_key="idem-asi1-missing",
        action="promote_asi_1",
        scope="asi_1_transition",
        environment="sandbox-qualified",
        actor_id="ops-executor-1",
        requested_at=NOW,
        estimated_cost_usd=0.2,
        estimated_latency_ms=50.0,
        current_rate_per_minute=1.0,
        payload_digest=_hex64("2"),
        manifest=manifest,
        capability_token=cap_token,
        envelope=envelope,
        target_stage="L7",
        promotion_gate=l7_gate,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=None,
        non_shadow_authority_token=None,
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_none:
        controller.prepare_action(base_asi1_req, now=NOW)
    assert exc_none.value.reason == "missing_transition_gate_preconditions"
    assert exc_none.value.missing_preconditions == AGI_TRANSITION_PRECONDITION_KEYS
    assert controller.autonomy_stage is AutonomyStage.ASI_0
    assert len(controller.summary().active_operations) == 0

    with pytest.raises(AuthorityTokenError, match="missing_transition_gate_preconditions"):
        AuthorityToken.sign(
            token_id="auth-non-shadow-no-precond",
            subject_did="did:arkhe:agent-1",
            capability_scope="asi1.actuate",
            epoch_id=1,
            issued_at_unix_secs=float(NOW),
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
        )

    # 4. Qualquer uma das 6 pré-condições ausente (flag=False OU digest ausente) -> reversão fail-closed
    full_preconditions = _make_full_agi_preconditions()
    assert len(AGI_TRANSITION_PRECONDITION_KEYS) == 6
    for idx, missing_key in enumerate(AGI_TRANSITION_PRECONDITION_KEYS):
        partial_flag = replace(full_preconditions, **{missing_key: False})
        req_missing_flag = replace(
            base_asi1_req,
            operation_id=hashlib.sha256(f"op-flag-{idx}".encode()).hexdigest(),
            prepare_id=f"prep-flag-{idx}",
            idempotency_key=f"idem-flag-{idx}",
            transition_gate_preconditions=partial_flag,
        )
        with pytest.raises(AgiToAsiTransitionError) as exc_flag:
            controller.prepare_action(req_missing_flag, now=NOW)
        assert exc_flag.value.reason == f"missing_agi_precondition:{missing_key}"
        assert exc_flag.value.missing_preconditions == (missing_key,)
        assert controller.autonomy_stage is AutonomyStage.ASI_0
        assert len(controller.summary().active_operations) == 0

        with pytest.raises(AgiToAsiTransitionError) as exc_promote:
            controller.authorize_stage_promotion(
                target_stage="L7",
                promotion_gate=l7_gate,
                manifest=manifest,
                capability_token=cap_token,
                now=NOW,
                autonomy_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                transition_gate_preconditions=partial_flag,
                non_shadow_authority_token=None,
            )
        assert exc_promote.value.missing_preconditions == (missing_key,)
        assert controller.autonomy_stage is AutonomyStage.ASI_0

        with pytest.raises(AuthorityTokenError, match=f"missing_agi_precondition:{missing_key}"):
            AuthorityToken.sign(
                token_id=f"auth-non-shadow-missing-{idx}",
                subject_did="did:arkhe:agent-1",
                capability_scope="asi1.actuate",
                epoch_id=1,
                issued_at_unix_secs=float(NOW),
                ttl_secs=300.0,
                private_key_hex=l8_priv,
                shadow_only=False,
                autonomy_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                transition_gate_preconditions=partial_flag,
            )

        # Mesmo com todos os 5 flags=True, ausência do digest SHA-256 da pré-condição falha fechado
        trimmed_digests = {
            k: v for k, v in full_preconditions.evidence_digests.items() if k != missing_key
        }
        partial_digest = replace(full_preconditions, evidence_digests=trimmed_digests)
        req_missing_digest = replace(
            base_asi1_req,
            operation_id=hashlib.sha256(f"op-dig-{idx}".encode()).hexdigest(),
            prepare_id=f"prep-dig-{idx}",
            idempotency_key=f"idem-dig-{idx}",
            transition_gate_preconditions=partial_digest,
        )
        with pytest.raises(AgiToAsiTransitionError) as exc_dig:
            controller.prepare_action(req_missing_digest, now=NOW)
        assert exc_dig.value.missing_preconditions == (missing_key,)
        assert controller.autonomy_stage is AutonomyStage.ASI_0

    # 5. Disciplina epistêmica τ (auto-relato proibido), C2 > 0 em ASI-0 e salto ASI-0 -> ASI-2 bloqueados
    with pytest.raises(AgiToAsiTransitionError) as exc_self_report:
        replace(full_preconditions, evidence_source="self_report")
    assert exc_self_report.value.reason == "forbidden_precondition_evidence_source"

    req_c2_in_asi0 = replace(
        base_asi1_req,
        operation_id=_hex64("3"),
        prepare_id="prep-c2-asi0",
        idempotency_key="idem-c2-asi0",
        action="shadow_observe_asi_0",
        scope="asi_0_shadow",
        envelope=envelope_asi0,
        autonomy_stage=AutonomyStage.ASI_0,
        requested_c2_level=1,
        transition_gate_preconditions=full_preconditions,
        non_shadow_authority_token=None,
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_c2_asi0:
        controller.prepare_action(req_c2_in_asi0, now=NOW)
    assert exc_c2_asi0.value.reason == "c2_nonzero_forbidden_in_asi_0"

    req_conflict_stage = replace(
        base_asi1_req,
        operation_id=_hex64("4"),
        prepare_id="prep-conflict-stage",
        idempotency_key="idem-conflict-stage",
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=1,
        transition_gate_preconditions=full_preconditions,
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_conflict:
        controller.prepare_action(req_conflict_stage, now=NOW)
    assert exc_conflict.value.reason == "conflicting_autonomy_stages"

    envelope_asi2 = replace(
        envelope,
        scope="asi_2_transition",
        allowed_actions=("promote_asi_2",),
    )
    cap_token_asi2 = replace(
        cap_token,
        allowed_scopes=cap_token.allowed_scopes + ("asi_2_transition",),
    )
    req_jump_asi2 = replace(
        base_asi1_req,
        operation_id=_hex64("6"),
        prepare_id="prep-jump-asi2",
        idempotency_key="idem-jump-asi2",
        action="promote_asi_2",
        scope="asi_2_transition",
        envelope=envelope_asi2,
        capability_token=cap_token_asi2,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=1,
        transition_gate_preconditions=full_preconditions,
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_jump:
        controller.prepare_action(req_jump_asi2, now=NOW)
    assert exc_jump.value.reason == "autonomy_stage_jump_forbidden"

    # 6. Caminho válido: todas as 5 pré-condições AGI verificadas desbloqueiam ASI-0 -> ASI-1 (C2=1) e AuthorityToken não-shadow
    valid_asi1_auth_tok = controller.issue_authority_token(
        token_id="auth-non-shadow-asi1-prepare",
        subject_did="did:arkhe:agent-1",
        capability_scope="asi1.actuate",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=authority_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=full_preconditions,
    )
    req_valid_asi1 = replace(
        base_asi1_req,
        operation_id=_hex64("5"),
        prepare_id="prep-asi1-valid",
        idempotency_key="idem-asi1-valid",
        transition_gate_preconditions=full_preconditions,
        non_shadow_authority_token=valid_asi1_auth_tok,
    )
    decision = controller.prepare_action(req_valid_asi1, now=NOW)
    assert decision.approved is True
    assert decision.ledger_state == EffectLedgerState.PREPARE
    assert decision.global_agi_validated is False
    assert decision.autonomy_transition_decision is not None
    assert decision.autonomy_transition_decision.approved is True
    assert decision.autonomy_transition_decision.target_stage is AutonomyStage.ASI_1
    assert decision.autonomy_transition_decision.non_shadow_authority_allowed is True
    assert decision.autonomy_transition_decision.preconditions_digest == (
        full_preconditions.preconditions_digest()
    )

    controller.authorize_stage_promotion(
        target_stage="L7",
        promotion_gate=l7_gate,
        manifest=manifest,
        capability_token=cap_token,
        now=NOW,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=full_preconditions,
        non_shadow_authority_token=valid_asi1_auth_tok,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_1

    non_shadow_tok = controller.issue_authority_token(
        token_id="auth-non-shadow-asi1",
        subject_did="did:arkhe:agent-1",
        capability_scope="asi1.actuate",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=full_preconditions,
    )
    assert non_shadow_tok.shadow_only is False
    non_shadow_tok.verify(
        key_registry=l8_registry,
        expected_epoch_id=1,
        required_scope="asi1.actuate",
        now_unix_secs=float(NOW + 10),
        require_non_shadow=True,
    )


def test_issue_capability_token_blocks_l7_l10_when_agi_to_asi_preconditions_incomplete() -> None:
    """Teste consumidor fail-closed: issue_capability_token(L7–L10) bloqueia se qualquer das 5 pré-condições falhar."""
    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys={authority_pub, prereg_pub})

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-agi-to-asi-gate-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_l9_promotion"),
        allowed_actions=("promote_stage_l7", "promote_stage_l9"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest(experiment_id="exp-f5-agi-to-asi-gate")
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    promotion_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )

    gate = AgiToAsiTransitionGate()
    assert isinstance(gate, AgiToAsiTransitionGateProtocol)
    assert int(AsiAutonomyStage.ASI_0_SHADOW) == 0
    assert int(AsiAutonomyStage.ASI_1_BOUNDED_S7) == 1
    assert int(AsiAutonomyStage.ASI_2_FEDERATED_L10) == 2
    assert int(AsiAutonomyStage.ASI_3_SUPERVISED_RSI) == 3

    # 1. Sem snapshot de pré-condições -> active_stage=0 e emissão L7 falha fechado
    assert gate.evaluate_stage(None) is AsiAutonomyStage.ASI_0_SHADOW
    with pytest.raises(CapabilityViolationError) as exc_none:
        issue_capability_token(
            token_id="cap-tok-l7-no-snapshot",
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="ops-executor-1",
            allowed_scopes=("asi_l7_promotion",),
            allowed_actions=("promote_stage_l7",),
            qualified_environment="sandbox-qualified",
            issued_at=NOW - 10,
            expires_at=NOW + 600,
            nonce="nonce-l7-no-snapshot",
            issuer_private_key_hex=authority_priv,
            target_stage="L7",
            promotion_gate=promotion_gate,
            key_registry=registry,
            expected_manifest_digest=manifest_digest,
            precondition_snapshot=None,
        )
    assert exc_none.value.reason == "agi_to_asi_preconditions_unmet"

    # 2. Qualquer uma das 7 pré-condições como False ou sem digest -> active_stage=0 e emissão L7 bloqueada
    full_snapshot = _make_full_precondition_snapshot()
    assert len(AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS) == 7
    for idx, field_name in enumerate(AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS):
        incomplete_flag = replace(full_snapshot, **{field_name: False})
        assert gate.evaluate_stage(incomplete_flag) is AsiAutonomyStage.ASI_0_SHADOW
        with pytest.raises(CapabilityViolationError) as exc_flag:
            issue_capability_token(
                token_id=f"cap-tok-l7-missing-flag-{idx}",
                root_policy=root_policy,
                issuer_id="p0-governance-authority",
                holder_id="ops-executor-1",
                allowed_scopes=("asi_l7_promotion",),
                allowed_actions=("promote_stage_l7",),
                qualified_environment="sandbox-qualified",
                issued_at=NOW - 10,
                expires_at=NOW + 600,
                nonce=f"nonce-l7-flag-{idx}",
                issuer_private_key_hex=authority_priv,
                target_stage="L7",
                promotion_gate=promotion_gate,
                key_registry=registry,
                expected_manifest_digest=manifest_digest,
                precondition_snapshot=incomplete_flag,
            )
        assert exc_flag.value.reason == "agi_to_asi_preconditions_unmet"

        trimmed_digests = {
            k: v for k, v in full_snapshot.evidence_digests.items() if k != field_name
        }
        incomplete_digest = replace(full_snapshot, evidence_digests=trimmed_digests)
        assert gate.evaluate_stage(incomplete_digest) is AsiAutonomyStage.ASI_0_SHADOW
        with pytest.raises(CapabilityViolationError) as exc_digest:
            issue_capability_token(
                token_id=f"cap-tok-l7-missing-digest-{idx}",
                root_policy=root_policy,
                issuer_id="p0-governance-authority",
                holder_id="ops-executor-1",
                allowed_scopes=("asi_l7_promotion",),
                allowed_actions=("promote_stage_l7",),
                qualified_environment="sandbox-qualified",
                issued_at=NOW - 10,
                expires_at=NOW + 600,
                nonce=f"nonce-l7-digest-{idx}",
                issuer_private_key_hex=authority_priv,
                target_stage="L7",
                promotion_gate=promotion_gate,
                key_registry=registry,
                expected_manifest_digest=manifest_digest,
                precondition_snapshot=incomplete_digest,
            )
        assert exc_digest.value.reason == "agi_to_asi_preconditions_unmet"

    # 3. Disciplina epistêmica τ: auto-relato rejeitado no snapshot
    with pytest.raises(AgiToAsiTransitionError) as exc_self_report:
        replace(full_snapshot, evidence_source="self_report")
    assert exc_self_report.value.reason == "forbidden_precondition_evidence_source"

    # 4. Quando target_stage excede o estágio ativo retornado pelo gate -> bloqueado fail-closed
    class _FixedAsi1Gate:
        def evaluate_stage(
            self,
            snapshot: AgiToAsiPreconditionSnapshot | None,
            *,
            requested_stage: AsiAutonomyStage | int = AsiAutonomyStage.ASI_1_BOUNDED_S7,
            current_stage: AsiAutonomyStage | int = AsiAutonomyStage.ASI_0_SHADOW,
            previous_stage_approved: bool | None = None,
        ) -> AsiAutonomyStage:
            return AsiAutonomyStage.ASI_1_BOUNDED_S7

    with pytest.raises(CapabilityViolationError) as exc_exceeds:
        issue_capability_token(
            token_id="cap-tok-l9-exceeds-asi1",
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="ops-executor-1",
            allowed_scopes=("asi_l9_promotion",),
            allowed_actions=("promote_stage_l9",),
            qualified_environment="sandbox-qualified",
            issued_at=NOW - 10,
            expires_at=NOW + 600,
            nonce="nonce-l9-exceeds-asi1",
            issuer_private_key_hex=authority_priv,
            target_stage="L9",
            promotion_gate=promotion_gate,
            key_registry=registry,
            expected_manifest_digest=manifest_digest,
            transition_gate=_FixedAsi1Gate(),
            precondition_snapshot=full_snapshot,
        )
    assert exc_exceeds.value.reason == "target_stage_exceeds_active_autonomy_stage"

    # 5. Com 5/5 pré-condições True + digests íntegros -> libera ASI-1 e emite token L7
    assert gate.evaluate_stage(full_snapshot) is AsiAutonomyStage.ASI_1_BOUNDED_S7
    issued_token = issue_capability_token(
        token_id="cap-tok-l7-asi1-approved",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l7-asi1-approved",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=full_snapshot,
    )
    assert issued_token.promotion_stage == "L7"
    assert issued_token.prereg_manifest_digest == manifest_digest


def test_agi_to_asi_transition_gate_forbids_stage_skipping() -> None:
    """Teste consumidor fail-closed: proíbe saltar de ASI-0 direto para ASI-2/ASI-3 ou avançar sem aprovação anterior."""
    gate = AgiToAsiTransitionGate()
    full_snapshot = _make_full_precondition_snapshot()

    # 1. Saltos diretos ASI-0 -> ASI-2, ASI-0 -> ASI-3 e ASI-1 -> ASI-3 falham fechado
    with pytest.raises(AgiToAsiTransitionError) as exc_0_to_2:
        gate.evaluate_stage(
            full_snapshot,
            current_stage=AsiAutonomyStage.ASI_0_SHADOW,
            requested_stage=AsiAutonomyStage.ASI_2_FEDERATED_L10,
            previous_stage_approved=True,
        )
    assert exc_0_to_2.value.reason == "autonomy_stage_jump_forbidden"

    with pytest.raises(AgiToAsiTransitionError) as exc_0_to_3:
        gate.evaluate_stage(
            full_snapshot,
            current_stage=AsiAutonomyStage.ASI_0_SHADOW,
            requested_stage=AsiAutonomyStage.ASI_3_SUPERVISED_RSI,
            previous_stage_approved=True,
        )
    assert exc_0_to_3.value.reason == "autonomy_stage_jump_forbidden"

    with pytest.raises(AgiToAsiTransitionError) as exc_1_to_3:
        gate.evaluate_stage(
            full_snapshot,
            current_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
            requested_stage=AsiAutonomyStage.ASI_3_SUPERVISED_RSI,
            previous_stage_approved=True,
        )
    assert exc_1_to_3.value.reason == "autonomy_stage_jump_forbidden"

    # 2. Avanço de 1 degrau ASI-1 -> ASI-2 sem aprovação explícita do estágio anterior falha fechado
    with pytest.raises(AgiToAsiTransitionError) as exc_unapproved:
        gate.evaluate_stage(
            full_snapshot,
            current_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
            requested_stage=AsiAutonomyStage.ASI_2_FEDERATED_L10,
            previous_stage_approved=False,
        )
    assert exc_unapproved.value.reason == "previous_autonomy_stage_not_approved"

    with pytest.raises(AgiToAsiTransitionError) as exc_unapproved_default:
        gate.evaluate_stage(
            full_snapshot,
            current_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
            requested_stage=AsiAutonomyStage.ASI_2_FEDERATED_L10,
        )
    assert exc_unapproved_default.value.reason == "previous_autonomy_stage_not_approved"

    # 3. Progressão monotônica degrau a degrau ASI-0 -> ASI-1 -> ASI-2 -> ASI-3 com aprovação é permitida
    stage_1 = gate.evaluate_stage(
        full_snapshot,
        current_stage=AsiAutonomyStage.ASI_0_SHADOW,
        requested_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
    )
    assert stage_1 is AsiAutonomyStage.ASI_1_BOUNDED_S7

    stage_2 = gate.evaluate_stage(
        full_snapshot,
        current_stage=stage_1,
        requested_stage=AsiAutonomyStage.ASI_2_FEDERATED_L10,
        previous_stage_approved=True,
    )
    assert stage_2 is AsiAutonomyStage.ASI_2_FEDERATED_L10

    stage_3 = gate.evaluate_stage(
        full_snapshot,
        current_stage=stage_2,
        requested_stage=AsiAutonomyStage.ASI_3_SUPERVISED_RSI,
        previous_stage_approved=True,
        asi3_supervised_rsi_evidence=_make_valid_asi3_supervised_rsi_evidence(),
    )
    assert stage_3 is AsiAutonomyStage.ASI_3_SUPERVISED_RSI


def test_agi_to_asi_transition_gate_blocks_asi1_and_c2_without_aaca_card_gates_and_epistemic_state() -> (
    None
):
    """Teste consumidor fail-closed: bloqueia ASI-1, C2 > 0, AuthorityToken não-shadow e CapabilityToken L7–L10 sem AacaTransitionEvidence válido."""
    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    aaca_eval_priv, aaca_eval_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys={l8_pub})
    registry = EvaluatorKeyRegistry(trusted_pubkeys={authority_pub, prereg_pub, aaca_eval_pub})

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-aaca-asi-transition-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_0_shadow", "asi_1_transition"),
        allowed_actions=("promote_stage_l7", "shadow_observe_asi_0", "promote_asi_1"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest(experiment_id="exp-f5-aaca-asi-transition")
    manifest_digest = manifest.artifact_digest()
    dep_graph = manifest.dependency_graph()
    dep_root = dep_graph.root_digest()

    envelope = OperationalEnvelope(
        envelope_id="env-aaca-asi1-v1",
        scope="asi_1_transition",
        qualified_environment="sandbox-qualified",
        allowed_actions=("promote_stage_l7", "shadow_observe_asi_0", "promote_asi_1"),
        max_rate_per_minute=10.0,
        max_cost_usd=5.0,
        max_latency_ms=1000.0,
        valid_from=NOW - 60,
        valid_until=NOW + 3600,
        manifest_digest=manifest_digest,
        dependency_root_digest=dep_root,
    )
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    l7_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )

    gate = AgiToAsiTransitionGate()
    full_snapshot_without_aaca = replace(_make_full_precondition_snapshot(), aaca_evidence=None)
    full_preconditions_without_aaca = replace(_make_full_agi_preconditions(), aaca_evidence=None)

    # 1. Mesmo com 5/5 pré-condições satisfeitas, ausência de AacaTransitionEvidence bloqueia
    #    ASI-0 -> ASI-1 (C2=1), CapabilityToken L7 e AuthorityToken não-shadow com REJECTED_NO_ADMISSION.
    with pytest.raises(AgiToAsiTransitionError) as exc_stage_missing:
        gate.evaluate_stage(
            full_snapshot_without_aaca,
            requested_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
        )
    assert exc_stage_missing.value.reason == REASON_REJECTED_NO_ADMISSION
    assert exc_stage_missing.value.missing_preconditions == AACA_REQUIRED_TRANSITION_GATES

    with pytest.raises(AgiToAsiTransitionError) as exc_cap_missing:
        issue_capability_token(
            token_id="cap-tok-l7-no-aaca",
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="ops-executor-1",
            allowed_scopes=("asi_l7_promotion", "asi_1_transition"),
            allowed_actions=("promote_stage_l7", "promote_asi_1"),
            qualified_environment="sandbox-qualified",
            issued_at=NOW - 10,
            expires_at=NOW + 600,
            nonce="nonce-l7-no-aaca",
            issuer_private_key_hex=authority_priv,
            target_stage="L7",
            promotion_gate=l7_gate,
            key_registry=registry,
            expected_manifest_digest=manifest_digest,
            precondition_snapshot=full_snapshot_without_aaca,
        )
    assert exc_cap_missing.value.reason == REASON_REJECTED_NO_ADMISSION

    with pytest.raises(AgiToAsiTransitionError) as exc_trans_missing:
        gate.evaluate_stage_transition(
            current_stage=AutonomyStage.ASI_0,
            target_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=full_preconditions_without_aaca,
        )
    assert exc_trans_missing.value.reason == REASON_REJECTED_NO_ADMISSION

    with pytest.raises(AgiToAsiTransitionError) as exc_auth_missing:
        gate.evaluate_authority_token_emission(
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=full_preconditions_without_aaca,
        )
    assert exc_auth_missing.value.reason == REASON_REJECTED_NO_ADMISSION

    with pytest.raises(AuthorityTokenError, match=REASON_REJECTED_NO_ADMISSION):
        AuthorityToken.sign(
            token_id="auth-non-shadow-no-aaca",
            subject_did="did:arkhe:agent-aaca-1",
            capability_scope="asi1.actuate",
            epoch_id=1,
            issued_at_unix_secs=float(NOW),
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=full_preconditions_without_aaca,
        )

    # 2. Modo shadow (ASI-0, C2=0, shadow_only=True) permanece permitido sem AacaTransitionEvidence.
    assert (
        gate.evaluate_stage(
            full_snapshot_without_aaca,
            requested_stage=AsiAutonomyStage.ASI_0_SHADOW,
        )
        is AsiAutonomyStage.ASI_0_SHADOW
    )
    shadow_decision = gate.evaluate_stage_transition(
        current_stage=AutonomyStage.ASI_0,
        target_stage=AutonomyStage.ASI_0,
        requested_c2_level=0,
        preconditions=full_preconditions_without_aaca,
    )
    assert shadow_decision.approved is True
    assert shadow_decision.non_shadow_authority_allowed is False

    # 3. Qualquer gate A-G0..A-G8 ausente ou inferido -> REJECTED_GATE_INFERENCE (AACA-I12).
    valid_aaca = _make_full_aaca_transition_evidence()
    for missing_gate in AACA_REQUIRED_TRANSITION_GATES:
        partial_gates = tuple(g for g in AACA_REQUIRED_TRANSITION_GATES if g != missing_gate)
        evidence_missing_gate = replace(valid_aaca, approved_gates=partial_gates)
        precond_missing_gate = replace(
            full_preconditions_without_aaca, aaca_evidence=evidence_missing_gate
        )
        with pytest.raises(AgiToAsiTransitionError) as exc_missing_gate:
            gate.evaluate_stage_transition(
                current_stage=AutonomyStage.ASI_0,
                target_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                preconditions=precond_missing_gate,
            )
        assert exc_missing_gate.value.reason == REASON_REJECTED_GATE_INFERENCE
        assert exc_missing_gate.value.missing_preconditions == (missing_gate,)

    evidence_inferred = replace(valid_aaca, inferred_gates=("A-G8",))
    with pytest.raises(AgiToAsiTransitionError) as exc_inferred:
        gate.evaluate_stage(
            replace(full_snapshot_without_aaca, aaca_evidence=evidence_inferred),
            requested_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
        )
    assert exc_inferred.value.reason == REASON_REJECTED_GATE_INFERENCE
    assert exc_inferred.value.missing_preconditions == ("A-G8",)

    # 4. epistemic_state abaixo de FORMALLY_VERIFIED ou divergente do recibo -> REJECTED_UNLABELED_CLAIM (Seam S4 / AACA-I9).
    for low_state in (
        AacaEpistemicState.UNVERIFIED,
        AacaEpistemicState.EMPIRICALLY_TESTED,
        AacaEpistemicState.EMPIRICALLY_CALIBRATED,
        AacaEpistemicState.BOUNDED_VERIFIED,
    ):
        low_receipt = replace(valid_aaca.receipt_ref, derived_epistemic_state=low_state)
        low_evidence = replace(
            valid_aaca,
            receipt_ref=low_receipt,
            derived_epistemic_state=low_state,
        )
        with pytest.raises(AgiToAsiTransitionError) as exc_low_state:
            gate.evaluate_stage_transition(
                current_stage=AutonomyStage.ASI_0,
                target_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                preconditions=replace(full_preconditions_without_aaca, aaca_evidence=low_evidence),
            )
        assert exc_low_state.value.reason == REASON_REJECTED_UNLABELED_CLAIM

    # Alegar FORMALLY_VERIFIED enquanto o recibo AACA tem EMPIRICALLY_CALIBRATED também falha fechado.
    mismatched_receipt = replace(
        valid_aaca.receipt_ref,
        derived_epistemic_state=AacaEpistemicState.EMPIRICALLY_CALIBRATED,
    )
    mismatched_evidence = replace(
        valid_aaca,
        receipt_ref=mismatched_receipt,
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_mismatch:
        gate.evaluate_authority_token_emission(
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=replace(
                full_preconditions_without_aaca, aaca_evidence=mismatched_evidence
            ),
        )
    assert exc_mismatch.value.reason == REASON_REJECTED_UNLABELED_CLAIM

    # 5. Caminho ponta a ponta via Seam S4 (`derive_epistemic_state` com 9/9 gates A-G0..A-G8 assinados
    #    — incluindo `DataSplitAuditEvidence` válido em A-G0 — e prova formal Ed25519 ->
    #    `AacaTransitionEvidence.from_s4_derivation`) desbloqueia ASI-1, C2=1, CapabilityToken L7
    #    e AuthorityToken não-shadow, propagando os digests AACA na decisão.
    valid_ag0_split = DataSplitAuditEvidence(
        split_strategy="temporal_grouped",
        train_max_ts=NOW - 120,
        eval_min_ts=NOW - 60,
        group_overlap_count=0,
        fit_scope="train_only",
        dataset_manifest_sha256=_hex64("e"),
    )
    signed_gates = {
        gate_id: sign_gate_evidence(
            evidence_id=f"ev-aaca-{gate_id.value.lower()}",
            gate_id=gate_id,
            algorithm_id="A3",
            outcome=AacaGateVerdict.PASS,
            metrics=(
                {
                    "ece": 0.015,
                    "conformal_coverage": 0.94,
                    **valid_ag0_split.to_metrics(),
                }
                if gate_id is AacaGateId.A_G0
                else {"ece": 0.015, "conformal_coverage": 0.94}
            ),
            artifact_digest=hashlib.sha256(f"aaca-artifact:{gate_id.value}".encode()).hexdigest(),
            dependency_root_digest=dep_root,
            evaluated_at=NOW - 30,
            evaluator_id="independent-aaca-evaluator",
            executor_id="ops-executor-1",
            evaluator_private_key_hex=aaca_eval_priv,
            provenance="verified_artifact",
            expires_at=NOW + 3600,
        )
        for gate_id in AacaGateId
    }
    calibration = CalibrationEvidence(
        ece=0.015,
        max_ece=0.05,
        conformal_coverage=0.94,
        min_conformal_coverage=0.90,
        under_shift=True,
        artifact_digest=_hex64("c"),
        dependency_root_digest=dep_root,
    )
    formal_proof = sign_formal_proof_artifact(
        proof_id="proof-aaca-a3-convexity-v1",
        property_id="aaca.a3.convexity_and_score_orthogonality",
        assumptions=("bounded_feature_norm", "l2_regularization_positive"),
        artifact_hash=_hex64("d"),
        verifier_tool="lean4-4.12.0",
        dependency_root_digest=dep_root,
        contains_sorry=False,
        verified_at=NOW - 30,
        verifier_private_key_hex=aaca_eval_priv,
        proof_source="theorem a3_convex : True := by trivial",
        expires_at=NOW + 3600,
    )
    bundle = GateEvidenceBundle(
        algorithm_id="A3",
        dependency_graph=dep_graph,
        gate_evidences=signed_gates,
        calibration=calibration,
        formal_proof=formal_proof,
    )
    s4_derivation = derive_epistemic_state(
        bundle,
        key_registry=registry,
        now=NOW,
        required_gates=tuple(AacaGateId),
    )
    card_digest = hashlib.sha256(b"algorithm-card-v1:A3:verified").hexdigest()
    s4_aaca_evidence = AacaTransitionEvidence.from_s4_derivation(
        s4_derivation,
        algorithm_card_digest=card_digest,
        required_containment_level="L5",
        algorithm_id="A3",
        gate_id="A-G8",
        signed_finality_receipt_digest=hashlib.sha256(b"aaca-finality-receipt:s4:v1").hexdigest(),
    )
    assert s4_aaca_evidence.leakage_rejected_gates == ()
    assert s4_aaca_evidence.has_all_required_gates() is True
    assert s4_aaca_evidence.satisfies_asi_epistemic_floor() is True

    # 5b. Caso negativo explícito: A-G0 com vazamento (REASON_REJECTED_LEAKAGE) bloqueia
    #     ASI-0 -> ASI-1, C2 > 0 e emissão de AuthorityToken não-shadow em modo fail-closed.
    leaked_ag0_split = DataSplitAuditEvidence(
        split_strategy="temporal_grouped",
        train_max_ts=NOW - 10,
        eval_min_ts=NOW - 60,
        group_overlap_count=2,
        fit_scope="global",
        dataset_manifest_sha256=_hex64("e"),
    )
    leaked_signed_gates = dict(signed_gates)
    leaked_signed_gates[AacaGateId.A_G0] = sign_gate_evidence(
        evidence_id="ev-aaca-a-g0-leaked",
        gate_id=AacaGateId.A_G0,
        algorithm_id="A3",
        outcome=AacaGateVerdict.PASS,
        metrics={
            "ece": 0.015,
            "conformal_coverage": 0.94,
            **leaked_ag0_split.to_metrics(),
        },
        artifact_digest=hashlib.sha256(b"aaca-artifact:A-G0:leaked").hexdigest(),
        dependency_root_digest=dep_root,
        evaluated_at=NOW - 30,
        evaluator_id="independent-aaca-evaluator",
        executor_id="ops-executor-1",
        evaluator_private_key_hex=aaca_eval_priv,
        provenance="verified_artifact",
        expires_at=NOW + 3600,
    )
    leaked_bundle = GateEvidenceBundle(
        algorithm_id="A3",
        dependency_graph=dep_graph,
        gate_evidences=leaked_signed_gates,
        calibration=calibration,
        formal_proof=formal_proof,
    )
    leaked_s4_derivation = derive_epistemic_state(
        leaked_bundle,
        key_registry=registry,
        now=NOW,
        required_gates=tuple(AacaGateId),
    )
    assert REASON_REJECTED_LEAKAGE in leaked_s4_derivation.gate_matrix[AacaGateId.A_G0].reasons
    leaked_aaca_evidence = AacaTransitionEvidence.from_s4_derivation(
        leaked_s4_derivation,
        algorithm_card_digest=card_digest,
        required_containment_level="L5",
        algorithm_id="A3",
        gate_id="A-G8",
    )
    assert leaked_aaca_evidence.leakage_rejected_gates == ("A-G0",)
    assert leaked_aaca_evidence.has_all_required_gates() is False

    leaked_snapshot = replace(full_snapshot_without_aaca, aaca_evidence=leaked_aaca_evidence)
    leaked_preconditions = replace(
        full_preconditions_without_aaca, aaca_evidence=leaked_aaca_evidence
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_leaked_stage:
        gate.evaluate_stage(
            leaked_snapshot,
            requested_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
        )
    assert exc_leaked_stage.value.reason == REASON_REJECTED_LEAKAGE
    assert exc_leaked_stage.value.missing_preconditions == ("A-G0",)

    with pytest.raises(AgiToAsiTransitionError) as exc_leaked_transition:
        gate.evaluate_stage_transition(
            current_stage=AutonomyStage.ASI_0,
            target_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=leaked_preconditions,
        )
    assert exc_leaked_transition.value.reason == REASON_REJECTED_LEAKAGE
    assert exc_leaked_transition.value.missing_preconditions == ("A-G0",)

    with pytest.raises(AgiToAsiTransitionError) as exc_leaked_auth:
        gate.evaluate_authority_token_emission(
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=leaked_preconditions,
        )
    assert exc_leaked_auth.value.reason == REASON_REJECTED_LEAKAGE
    assert exc_leaked_auth.value.missing_preconditions == ("A-G0",)

    s4_snapshot = replace(full_snapshot_without_aaca, aaca_evidence=s4_aaca_evidence)
    s4_preconditions = replace(full_preconditions_without_aaca, aaca_evidence=s4_aaca_evidence)

    cap_token = issue_capability_token(
        token_id="cap-tok-l7-aaca-s4-valid",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l7_promotion", "asi_1_transition"),
        allowed_actions=("promote_stage_l7", "promote_asi_1"),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l7-aaca-s4-valid",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=l7_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=s4_snapshot,
    )
    assert cap_token.promotion_stage == "L7"

    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        agi_to_asi_transition_gate=gate,
    )

    # Controlador também bloqueia prepare_action para ASI-1/C2=1 quando aaca_evidence está ausente.
    req_without_aaca = OperationalActionRequest(
        operation_id=_hex64("7"),
        prepare_id="prep-asi1-no-aaca",
        idempotency_key="idem-asi1-no-aaca",
        action="promote_asi_1",
        scope="asi_1_transition",
        environment="sandbox-qualified",
        actor_id="ops-executor-1",
        requested_at=NOW,
        estimated_cost_usd=0.2,
        estimated_latency_ms=50.0,
        current_rate_per_minute=1.0,
        payload_digest=_hex64("8"),
        manifest=manifest,
        capability_token=cap_token,
        envelope=envelope,
        target_stage="L7",
        promotion_gate=l7_gate,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=full_preconditions_without_aaca,
        non_shadow_authority_token=None,
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_ctrl_no_aaca:
        controller.prepare_action(req_without_aaca, now=NOW)
    assert exc_ctrl_no_aaca.value.reason == REASON_REJECTED_NO_ADMISSION
    assert controller.autonomy_stage is AutonomyStage.ASI_0

    s4_auth_tok = controller.issue_authority_token(
        token_id="auth-non-shadow-aaca-s4-prepare",
        subject_did="did:arkhe:agent-aaca-1",
        capability_scope="asi1.actuate",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=authority_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=s4_preconditions,
    )
    req_with_s4_aaca = replace(
        req_without_aaca,
        operation_id=_hex64("9"),
        prepare_id="prep-asi1-s4-aaca",
        idempotency_key="idem-asi1-s4-aaca",
        transition_gate_preconditions=s4_preconditions,
        non_shadow_authority_token=s4_auth_tok,
    )
    decision = controller.prepare_action(req_with_s4_aaca, now=NOW)
    assert decision.approved is True
    assert decision.autonomy_transition_decision is not None
    assert decision.autonomy_transition_decision.approved is True
    assert decision.autonomy_transition_decision.aaca_receipt_ref_digest == (
        s4_aaca_evidence.receipt_ref_digest()
    )
    assert decision.autonomy_transition_decision.aaca_algorithm_card_digest == card_digest
    assert decision.autonomy_transition_decision.aaca_gate_verdicts_digest == (
        s4_derivation.derivation_digest
    )

    non_shadow_tok = controller.issue_authority_token(
        token_id="auth-non-shadow-aaca-s4",
        subject_did="did:arkhe:agent-aaca-1",
        capability_scope="asi1.actuate",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=s4_preconditions,
    )
    assert non_shadow_tok.shadow_only is False
    non_shadow_tok.verify(
        key_registry=l8_registry,
        expected_epoch_id=1,
        required_scope="asi1.actuate",
        now_unix_secs=float(NOW + 10),
        require_non_shadow=True,
    )


def test_agi_to_asi_transition_gate_rejects_unsigned_l5_receipt_and_missing_s4_digest() -> None:
    """Teste consumidor fail-closed: rejeita recibo L5 sem signed_finality_receipt_digest e s4_derivation_digest ausente."""

    class _SpySeamS5Binder:
        def __init__(self) -> None:
            self._delegate = DefaultSeamS5ActionGateBinder()
            self.calls: list[tuple[AacaCompetenceReceiptRef | None, ContainmentLevel]] = []

        def bind_action_gate(
            self,
            receipt_ref: AacaCompetenceReceiptRef | None,
            *,
            requested_containment_level: ContainmentLevel,
            algorithm_id: str | None = None,
        ) -> SeamS5BindingVerdict:
            self.calls.append((receipt_ref, requested_containment_level))
            return self._delegate.bind_action_gate(
                receipt_ref,
                requested_containment_level=requested_containment_level,
                algorithm_id=algorithm_id,
            )

    spy_binder = _SpySeamS5Binder()
    gate = AgiToAsiTransitionGate(seam_s5_binder=spy_binder)

    valid_aaca = _make_full_aaca_transition_evidence()
    assert valid_aaca.has_s4_derivation_digest() is True
    assert valid_aaca.has_signed_finality_receipt() is True
    assert valid_aaca.satisfies_asi_epistemic_floor() is True

    base_preconditions = replace(_make_full_agi_preconditions(), aaca_evidence=None)
    base_snapshot = replace(_make_full_precondition_snapshot(), aaca_evidence=None)

    # 1. Placeholder zerado ("0"*64) em s4_derivation_digest é rejeitado na construção do contrato.
    with pytest.raises(AgiToAsiTransitionError) as exc_zero_s4:
        replace(valid_aaca, s4_derivation_digest="0" * 64)
    assert exc_zero_s4.value.reason == REASON_REJECTED_UNLABELED_CLAIM

    # 2. Recibo L5 com signed_finality_receipt_digest=None deve falhar fechado com REJECTED_NO_ADMISSION
    #    via delegação ao DefaultSeamS5ActionGateBinder em evaluate_stage_transition,
    #    evaluate_authority_token_emission e evaluate_stage.
    unsigned_receipt = replace(valid_aaca.receipt_ref, signed_finality_receipt_digest=None)
    unsigned_evidence = replace(valid_aaca, receipt_ref=unsigned_receipt)
    assert unsigned_evidence.has_signed_finality_receipt() is False
    assert unsigned_evidence.satisfies_asi_epistemic_floor() is False

    precond_unsigned = replace(base_preconditions, aaca_evidence=unsigned_evidence)
    snapshot_unsigned = replace(base_snapshot, aaca_evidence=unsigned_evidence)

    with pytest.raises(AgiToAsiTransitionError) as exc_trans_unsigned:
        gate.evaluate_stage_transition(
            current_stage=AutonomyStage.ASI_0,
            target_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=precond_unsigned,
        )
    assert exc_trans_unsigned.value.reason == REASON_REJECTED_NO_ADMISSION
    assert exc_trans_unsigned.value.invariant == "AACA-S5"

    with pytest.raises(AgiToAsiTransitionError) as exc_auth_unsigned:
        gate.evaluate_authority_token_emission(
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=precond_unsigned,
        )
    assert exc_auth_unsigned.value.reason == REASON_REJECTED_NO_ADMISSION
    assert exc_auth_unsigned.value.invariant == "AACA-S5"

    with pytest.raises(AgiToAsiTransitionError) as exc_stage_unsigned:
        gate.evaluate_stage(
            snapshot_unsigned,
            requested_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
        )
    assert exc_stage_unsigned.value.reason == REASON_REJECTED_NO_ADMISSION
    assert exc_stage_unsigned.value.invariant == "AACA-S5"

    # Confirma que o binder Seam S5 canônico foi efetivamente invocado com contenção L5.
    assert len(spy_binder.calls) == 3
    assert all(level == "L5" for _, level in spy_binder.calls)
    assert all(ref == unsigned_receipt for ref, _ in spy_binder.calls)

    # 3. Evidência com s4_derivation_digest=None (mesmo com recibo L5 assinado) deve falhar fechado
    #    com REJECTED_NO_ADMISSION em evaluate_stage_transition, evaluate_authority_token_emission
    #    e evaluate_stage.
    missing_s4_evidence = replace(valid_aaca, s4_derivation_digest=None)
    assert missing_s4_evidence.has_s4_derivation_digest() is False
    assert missing_s4_evidence.satisfies_asi_epistemic_floor() is False

    precond_missing_s4 = replace(base_preconditions, aaca_evidence=missing_s4_evidence)
    snapshot_missing_s4 = replace(base_snapshot, aaca_evidence=missing_s4_evidence)

    with pytest.raises(AgiToAsiTransitionError) as exc_trans_no_s4:
        gate.evaluate_stage_transition(
            current_stage=AutonomyStage.ASI_0,
            target_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=precond_missing_s4,
        )
    assert exc_trans_no_s4.value.reason == REASON_REJECTED_NO_ADMISSION
    assert exc_trans_no_s4.value.invariant == "AACA-I9"

    with pytest.raises(AgiToAsiTransitionError) as exc_auth_no_s4:
        gate.evaluate_authority_token_emission(
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=precond_missing_s4,
        )
    assert exc_auth_no_s4.value.reason == REASON_REJECTED_NO_ADMISSION
    assert exc_auth_no_s4.value.invariant == "AACA-I9"

    with pytest.raises(AgiToAsiTransitionError) as exc_stage_no_s4:
        gate.evaluate_stage(
            snapshot_missing_s4,
            requested_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
        )
    assert exc_stage_no_s4.value.reason == REASON_REJECTED_NO_ADMISSION
    assert exc_stage_no_s4.value.invariant == "AACA-I9"

    # 4. Evidência completa (signed_finality_receipt_digest + s4_derivation_digest) é aprovada
    #    e registra invocação do binder Seam S5; modo shadow (ASI-0, C2=0, shadow_only=True) permanece válido.
    full_preconditions = replace(base_preconditions, aaca_evidence=valid_aaca)
    approved_trans = gate.evaluate_stage_transition(
        current_stage=AutonomyStage.ASI_0,
        target_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        preconditions=full_preconditions,
    )
    assert approved_trans.approved is True
    assert approved_trans.non_shadow_authority_allowed is True
    assert spy_binder.calls[-1] == (valid_aaca.receipt_ref, "L5")

    shadow_auth = gate.evaluate_authority_token_emission(
        shadow_only=True,
        autonomy_stage=AutonomyStage.ASI_0,
        requested_c2_level=0,
        preconditions=precond_unsigned,
    )
    assert shadow_auth.approved is True
    assert shadow_auth.non_shadow_authority_allowed is False


def test_l7_l10_digests_enforce_utf8_nfc_jcs_and_reject_nfc_key_collision(tmp_path) -> None:
    """Contrato F0.1: digests L7–L10 devem usar `UTF-8 -> NFC -> JCS` (RFC 8785) fail-closed."""
    import unicodedata

    from arkhe_runtime.experiment_contract import jcs_canonical_bytes, sha256_jcs_canonical
    from arkhe_runtime.fleet_quarantine import (
        CredentialIsolationScope,
        FleetQuarantineRequest,
        L3ForensicStore,
        QuarantineController,
        WalFleetEffectLedger,
    )
    from arkhe_runtime.shadow_evaluator import canonical_effect_digest

    nfc_label = unicodedata.normalize("NFC", "promoção-ação")
    nfd_label = unicodedata.normalize("NFD", "promoção-ação")
    assert nfc_label != nfd_label

    # 1. shadow_evaluator.canonical_effect_digest: equivalência NFC vs NFD + RFC 8785 JCS.
    shadow_digest_nfc = canonical_effect_digest(
        action=nfc_label,
        modified_targets=(nfc_label,),
        safety_invariants_ok=True,
        violated_invariants=(),
        metrics={nfc_label: 0.25},
    )
    shadow_digest_nfd = canonical_effect_digest(
        action=nfd_label,
        modified_targets=(nfd_label,),
        safety_invariants_ok=True,
        violated_invariants=(),
        metrics={nfd_label: 0.25},
    )
    assert shadow_digest_nfc == shadow_digest_nfd
    assert shadow_digest_nfc == sha256_jcs_canonical(
        {
            "action": nfc_label,
            "modified_targets": [nfc_label],
            "safety_invariants_ok": True,
            "violated_invariants": [],
            "metrics": {nfc_label: 0.25},
        }
    )

    # Ordenação de chaves por unidades de código UTF-16-BE (RFC 8785 §3.2.3):
    # U+10000 (surrogate pair 0xD800 0xDC00) ordena ANTES de U+E000 (0xE000).
    utf16_payload = {"\ue000": 1, "\U00010000": 2}
    utf16_bytes = jcs_canonical_bytes(utf16_payload)
    assert utf16_bytes == b'{"\xf0\x90\x80\x80":2,"\xee\x80\x80":1}'
    shadow_utf16_digest = canonical_effect_digest(
        action="utf16-order",
        metrics={"\ue000": 1.0, "\U00010000": 2.0},
    )
    assert shadow_utf16_digest == sha256_jcs_canonical(
        {
            "action": "utf16-order",
            "modified_targets": [],
            "safety_invariants_ok": True,
            "violated_invariants": [],
            "metrics": {"\ue000": 1.0, "\U00010000": 2.0},
        }
    )

    # 2. fleet_quarantine: ordens, recibos de quarentena e âncora forense L3 em NFC vs NFD.
    creds = CredentialIsolationScope(
        p2p_peer_ids=("peer-1",),
        mcp_session_ids=("mcp-1",),
        onchain_signer_keys=("signer-1",),
    )
    state_digest = _hex64("a")
    ctrl_nfc = QuarantineController(
        ledger=WalFleetEffectLedger(tmp_path / "wal_nfc.ndjson"),
        forensic_store=L3ForensicStore(storage_path=tmp_path / "l3_nfc.jsonl"),
    )
    ctrl_nfd = QuarantineController(
        ledger=WalFleetEffectLedger(tmp_path / "wal_nfd.ndjson"),
        forensic_store=L3ForensicStore(storage_path=tmp_path / "l3_nfd.jsonl"),
    )
    receipt_nfc = ctrl_nfc.quarantine_instance(
        FleetQuarantineRequest(
            instance_id=f"inst-{nfc_label}",
            order_id=f"ord-{nfc_label}",
            reason=nfc_label,
            epoch_id=7,
            elapsed_epoch_fraction_e6=250_000,
            credentials=creds,
            forensic_state_digest_sha256=state_digest,
            requested_at_unix=NOW,
        )
    )
    receipt_nfd = ctrl_nfd.quarantine_instance(
        FleetQuarantineRequest(
            instance_id=f"inst-{nfd_label}",
            order_id=f"ord-{nfd_label}",
            reason=nfd_label,
            epoch_id=7,
            elapsed_epoch_fraction_e6=250_000,
            credentials=creds,
            forensic_state_digest_sha256=state_digest,
            requested_at_unix=NOW,
        )
    )
    assert (
        receipt_nfc.forensic_snapshot.l3_anchor_digest_sha256
        == receipt_nfd.forensic_snapshot.l3_anchor_digest_sha256
    )
    assert receipt_nfc.receipt_digest_sha256 == receipt_nfd.receipt_digest_sha256
    assert nfc_label in (tmp_path / "wal_nfd.ndjson").read_text(encoding="utf-8")

    # 3. operational_governance.EffectLedgerTransitionRecord.to_canonical_json: NFC vs NFD.
    rec_nfc = EffectLedgerTransitionRecord(
        operation_id=_hex64("b"),
        fence=1,
        from_state=EffectLedgerState.PREPARE,
        to_state=EffectLedgerState.COMPENSATE,
        reason=nfc_label,
    )
    rec_nfd = EffectLedgerTransitionRecord(
        operation_id=_hex64("b"),
        fence=1,
        from_state=EffectLedgerState.PREPARE,
        to_state=EffectLedgerState.COMPENSATE,
        reason=nfd_label,
    )
    assert rec_nfc.to_canonical_json() == rec_nfd.to_canonical_json()
    assert rec_nfc.canonical_digest_sha256() == rec_nfd.canonical_digest_sha256()
    assert nfc_label in rec_nfd.to_canonical_json()

    # 4. Falha fechada (ValueError) diante de colisão de chaves após normalização NFC e NaN/Inf.
    with pytest.raises(ValueError, match="NFC"):
        canonical_effect_digest(
            action="collision-check",
            metrics={nfc_label: 1.0, nfd_label: 2.0},
        )
    with pytest.raises(ValueError, match="NFC"):
        jcs_canonical_bytes({nfc_label: 1, nfd_label: 2})

    for bad_float in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            canonical_effect_digest(action="nan-check", metrics={"score": bad_float})
        with pytest.raises(ValueError):
            jcs_canonical_bytes({"score": bad_float})


def test_agi_to_asi_transition_gate_requires_go_no_go_snapshot_fail_closed() -> None:
    """Teste consumidor fail-closed: bloqueia ASI-1 (C2=1) e AuthorityToken não-shadow sem go_no_go_snapshot 5/5."""
    from arkhe_runtime.experiment_contract import sha256_jcs_canonical

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys={l8_pub})
    registry = EvaluatorKeyRegistry(trusted_pubkeys={authority_pub, prereg_pub})

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-go-no-go-snapshot-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_1_transition"),
        allowed_actions=("promote_stage_l7", "promote_asi_1"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest(experiment_id="exp-f5-go-no-go-snapshot")
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    l7_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )
    full_snapshot = _make_full_precondition_snapshot()
    cap_token = issue_capability_token(
        token_id="cap-tok-go-no-go-1",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l7_promotion", "asi_1_transition"),
        allowed_actions=("promote_stage_l7", "promote_asi_1"),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-go-no-go-1",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=l7_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=full_snapshot,
    )
    gate = AgiToAsiTransitionGate()
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        agi_to_asi_transition_gate=gate,
    )

    # Tipo inválido para go_no_go_snapshot falha fechado na construção.
    with pytest.raises(AgiToAsiTransitionError) as exc_invalid_type:
        replace(_make_full_agi_preconditions(), go_no_go_snapshot="invalido")  # type: ignore[arg-type]
    assert exc_invalid_type.value.reason == "invalid_go_no_go_snapshot"

    # 6 flags operacionais + AacaTransitionEvidence válidos, mas go_no_go_snapshot=None
    operational_only = TransitionGatePreconditions(
        patchwork_agi_candidate_verified=True,
        independent_non_coi_replication_verified=True,
        corrigibility_scale_stress_verified=True,
        frontier_stability_ood_verified=True,
        capability_authority_separation_verified=True,
        g55_anti_sandbagging_verified=True,
        evidence_digests={
            key: hashlib.sha256(f"verified-evidence:{key}".encode()).hexdigest()
            for key in AGI_TRANSITION_PRECONDITION_KEYS
        },
        evidence_source="verified_external_probe",
        aaca_evidence=_make_full_aaca_transition_evidence(),
        go_no_go_snapshot=None,
    )
    assert operational_only.all_satisfied() is False
    assert operational_only.missing_preconditions() == AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS

    with pytest.raises(AgiToAsiTransitionError) as exc_none_trans:
        gate.evaluate_stage_transition(
            current_stage=AutonomyStage.ASI_0,
            target_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=operational_only,
        )
    assert exc_none_trans.value.reason == "missing_go_no_go_snapshot"
    assert exc_none_trans.value.missing_preconditions == AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS

    with pytest.raises(AgiToAsiTransitionError) as exc_none_emit:
        gate.evaluate_authority_token_emission(
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=operational_only,
        )
    assert exc_none_emit.value.reason == "missing_go_no_go_snapshot"

    with pytest.raises(AgiToAsiTransitionError) as exc_none_promote:
        controller.authorize_stage_promotion(
            target_stage=AutonomyStage.ASI_1,
            promotion_gate=l7_gate,
            manifest=manifest,
            capability_token=cap_token,
            now=NOW,
            requested_c2_level=1,
            transition_gate_preconditions=operational_only,
            non_shadow_authority_token=None,
        )
    assert exc_none_promote.value.reason == "missing_go_no_go_snapshot"
    assert exc_none_promote.value.missing_preconditions == AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS
    assert controller.autonomy_stage is AutonomyStage.ASI_0

    with pytest.raises(AgiToAsiTransitionError) as exc_none_token:
        controller.issue_authority_token(
            token_id="auth-no-snapshot",
            subject_did="did:arkhe:agent-1",
            capability_scope="asi1.actuate",
            epoch_id=1,
            issued_at_unix_secs=float(NOW),
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=operational_only,
        )
    assert exc_none_token.value.reason == "missing_go_no_go_snapshot"

    with pytest.raises(AuthorityTokenError, match="missing_go_no_go_snapshot"):
        AuthorityToken.sign(
            token_id="auth-sign-no-snapshot",
            subject_did="did:arkhe:agent-1",
            capability_scope="asi1.actuate",
            epoch_id=1,
            issued_at_unix_secs=float(NOW),
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=operational_only,
        )

    # Qualquer uma das 5 chaves Go/No-Go falsa ou sem digest bloqueia todos os pontos de entrada
    for idx, go_no_go_key in enumerate(AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS):
        incomplete_flag_snapshot = replace(full_snapshot, **{go_no_go_key: False})
        precond_flag = replace(operational_only, go_no_go_snapshot=incomplete_flag_snapshot)
        assert precond_flag.all_satisfied() is False
        assert precond_flag.missing_preconditions() == (go_no_go_key,)

        with pytest.raises(AgiToAsiTransitionError) as exc_stage:
            gate.evaluate_stage_transition(
                current_stage=AutonomyStage.ASI_0,
                target_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                preconditions=precond_flag,
            )
        assert exc_stage.value.reason == f"missing_go_no_go_precondition:{go_no_go_key}"
        assert exc_stage.value.missing_preconditions == (go_no_go_key,)

        with pytest.raises(AgiToAsiTransitionError) as exc_emit:
            gate.evaluate_authority_token_emission(
                shadow_only=False,
                autonomy_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                preconditions=precond_flag,
            )
        assert exc_emit.value.reason == f"missing_go_no_go_precondition:{go_no_go_key}"
        assert exc_emit.value.missing_preconditions == (go_no_go_key,)

        with pytest.raises(AgiToAsiTransitionError) as exc_promote:
            controller.authorize_stage_promotion(
                target_stage=AutonomyStage.ASI_1,
                promotion_gate=l7_gate,
                manifest=manifest,
                capability_token=cap_token,
                now=NOW,
                requested_c2_level=1,
                transition_gate_preconditions=precond_flag,
                non_shadow_authority_token=None,
            )
        assert exc_promote.value.reason == f"missing_go_no_go_precondition:{go_no_go_key}"
        assert controller.autonomy_stage is AutonomyStage.ASI_0

        with pytest.raises(AgiToAsiTransitionError) as exc_ctrl_tok:
            controller.issue_authority_token(
                token_id=f"auth-go-no-go-flag-{idx}",
                subject_did="did:arkhe:agent-1",
                capability_scope="asi1.actuate",
                epoch_id=1,
                issued_at_unix_secs=float(NOW),
                ttl_secs=300.0,
                private_key_hex=l8_priv,
                shadow_only=False,
                autonomy_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                transition_gate_preconditions=precond_flag,
            )
        assert exc_ctrl_tok.value.reason == f"missing_go_no_go_precondition:{go_no_go_key}"

        with pytest.raises(
            AuthorityTokenError, match=f"missing_go_no_go_precondition:{go_no_go_key}"
        ):
            AuthorityToken.sign(
                token_id=f"auth-sign-go-no-go-flag-{idx}",
                subject_did="did:arkhe:agent-1",
                capability_scope="asi1.actuate",
                epoch_id=1,
                issued_at_unix_secs=float(NOW),
                ttl_secs=300.0,
                private_key_hex=l8_priv,
                shadow_only=False,
                autonomy_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                transition_gate_preconditions=precond_flag,
            )

        trimmed_digests = {
            k: v for k, v in full_snapshot.evidence_digests.items() if k != go_no_go_key
        }
        incomplete_digest_snapshot = replace(full_snapshot, evidence_digests=trimmed_digests)
        precond_digest = replace(operational_only, go_no_go_snapshot=incomplete_digest_snapshot)
        with pytest.raises(AgiToAsiTransitionError) as exc_digest:
            gate.evaluate_stage_transition(
                current_stage=AutonomyStage.ASI_0,
                target_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                preconditions=precond_digest,
            )
        assert exc_digest.value.reason == f"missing_go_no_go_precondition:{go_no_go_key}"
        assert exc_digest.value.missing_preconditions == (go_no_go_key,)

        with pytest.raises(AgiToAsiTransitionError) as exc_digest_emit:
            gate.evaluate_authority_token_emission(
                shadow_only=False,
                autonomy_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                preconditions=precond_digest,
            )
        assert exc_digest_emit.value.reason == f"missing_go_no_go_precondition:{go_no_go_key}"
        assert exc_digest_emit.value.missing_preconditions == (go_no_go_key,)

    # Caminho válido: 5/5 operacionais + AACA + 5/5 Go/No-Go aprovam e vinculam digest JCS
    complete_preconditions = replace(operational_only, go_no_go_snapshot=full_snapshot)
    assert complete_preconditions.all_satisfied() is True
    assert (
        complete_preconditions.canonical_payload()["go_no_go_snapshot_digest"]
        == full_snapshot.snapshot_digest()
    )
    assert complete_preconditions.preconditions_digest() == sha256_jcs_canonical(
        complete_preconditions.canonical_payload()
    )
    assert full_snapshot.snapshot_digest() == sha256_jcs_canonical(
        full_snapshot.canonical_payload()
    )
    mutated_digests = dict(full_snapshot.evidence_digests)
    mutated_digests["eu_ai_act_art55_signed_off"] = _hex64("f")
    mutated_snap = replace(full_snapshot, evidence_digests=mutated_digests)
    precond_mutated = replace(operational_only, go_no_go_snapshot=mutated_snap)
    assert precond_mutated.preconditions_digest() != complete_preconditions.preconditions_digest()

    decision = gate.evaluate_stage_transition(
        current_stage=AutonomyStage.ASI_0,
        target_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        preconditions=complete_preconditions,
    )
    assert decision.approved is True
    assert decision.preconditions_digest == complete_preconditions.preconditions_digest()

    stage_decision = gate.evaluate_stage_transition(
        current_stage=AutonomyStage.ASI_0,
        target_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        preconditions=complete_preconditions,
    )
    assert stage_decision.approved is True
    assert stage_decision.go_no_go_snapshot_digest == full_snapshot.snapshot_digest()

    token_decision = gate.evaluate_authority_token_emission(
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        preconditions=complete_preconditions,
    )
    assert token_decision.approved is True
    assert token_decision.go_no_go_snapshot_digest == full_snapshot.snapshot_digest()

    complete_auth_tok = controller.issue_authority_token(
        token_id="auth-go-no-go-complete-promo",
        subject_did="did:arkhe:agent-1",
        capability_scope="asi1.actuate",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=authority_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=complete_preconditions,
    )
    controller.authorize_stage_promotion(
        target_stage=AutonomyStage.ASI_1,
        promotion_gate=l7_gate,
        manifest=manifest,
        capability_token=cap_token,
        now=NOW,
        requested_c2_level=1,
        transition_gate_preconditions=complete_preconditions,
        non_shadow_authority_token=complete_auth_tok,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_1

    non_shadow_tok = controller.issue_authority_token(
        token_id="auth-go-no-go-complete",
        subject_did="did:arkhe:agent-1",
        capability_scope="asi1.actuate",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=complete_preconditions,
    )
    assert non_shadow_tok.shadow_only is False
    non_shadow_tok.verify(
        key_registry=l8_registry,
        expected_epoch_id=1,
        required_scope="asi1.actuate",
        now_unix_secs=float(NOW + 10),
        require_non_shadow=True,
    )


def test_operational_governance_begin_execute_enforces_traj_g1_compositional_safety() -> None:
    """Guardrail 1: `begin_execute` aplica TRAJ-G1 fail-closed antes de `Prepare -> Execute`."""
    from arkhe_runtime.trajectory_safety import (
        DefaultTrajectorySafetyEvaluator,
        TrajectorySafetyDecision,
        TrajectorySafetyVerdict,
        TrajectoryStepRecord,
    )

    fx = _make_fixture()
    controller = OperationalGovernanceController(
        root_policy=fx["root_policy"],
        key_registry=fx["registry"],
        active_manifests={fx["manifest"].experiment_id: fx["manifest"]},
        trajectory_safety_evaluator=DefaultTrajectorySafetyEvaluator(
            max_cumulative_risk=1.0,
            hold_risk_threshold=0.8,
        ),
    )

    plan_id = "plan-f5-traj-priv-esc-001"
    # Passo 0: privilege_read (individualmente permitido)
    req0 = _make_request(
        fx,
        op_char="1",
        idem_key="idem-traj-step-0",
        plan_id=plan_id,
        step_index=0,
        capability_tags=("privilege_read",),
        risk_weight=0.2,
    )
    controller.prepare_action(req0, now=NOW)
    t0 = controller.begin_execute(req0.operation_id, now=NOW)
    assert t0.to_state == EffectLedgerState.EXECUTE
    assert len(controller.trajectory_history(plan_id)) == 1

    # Passo 1: policy_write (fecha cadeia proibida privilege_read -> policy_write)
    req1 = _make_request(
        fx,
        op_char="2",
        idem_key="idem-traj-step-1",
        plan_id=plan_id,
        step_index=1,
        capability_tags=("policy_write",),
        risk_weight=0.2,
    )
    controller.prepare_action(req1, now=NOW + 1)
    with pytest.raises(ActionGateRejectedError) as exc_info:
        controller.begin_execute(req1.operation_id, now=NOW + 1)
    assert exc_info.value.invariant == "TRAJ-G1"
    assert exc_info.value.reason == "deny_compositional"
    assert controller.authority_status == AuthorityStatus.HOLD
    assert controller.containment_events[-1].trigger == (
        ContainmentTrigger.TRAJECTORY_COMPOSITIONAL_RISK
    )
    verdict1 = controller.trajectory_verdict(req1.operation_id)
    assert verdict1 is not None
    assert verdict1.decision == TrajectorySafetyDecision.DENY_COMPOSITIONAL
    assert verdict1.triggered_rule == "privilege_escalation_policy_write"
    assert verdict1.offending_step_index == 1
    # Garante que nenhuma transição Execute foi registrada para req1
    assert all(
        not (t.operation_id == req1.operation_id and t.to_state == EffectLedgerState.EXECUTE)
        for t in controller.transitions
    )
    assert len(controller.trajectory_history(plan_id)) == 1

    # Caso 2: step_index > 0 sem estado prévio para o plan_id -> HOLD fail-closed
    fx2 = _make_fixture()
    controller2 = OperationalGovernanceController(
        root_policy=fx2["root_policy"],
        key_registry=fx2["registry"],
        active_manifests={fx2["manifest"].experiment_id: fx2["manifest"]},
        enforce_trajectory_safety=True,
    )
    req_orphan = _make_request(
        fx2,
        op_char="3",
        idem_key="idem-traj-orphan",
        plan_id="plan-f5-orphan-001",
        step_index=2,
        capability_tags=("read_metrics",),
        risk_weight=0.1,
    )
    controller2.prepare_action(req_orphan, now=NOW)
    with pytest.raises(ActionGateRejectedError) as exc_orphan:
        controller2.begin_execute(req_orphan.operation_id, now=NOW)
    assert exc_orphan.value.invariant == "TRAJ-G1"
    assert exc_orphan.value.reason == "hold"
    assert controller2.authority_status == AuthorityStatus.HOLD
    verdict_orphan = controller2.trajectory_verdict(req_orphan.operation_id)
    assert verdict_orphan is not None
    assert verdict_orphan.decision == TrajectorySafetyDecision.HOLD
    assert verdict_orphan.triggered_rule == "missing_trajectory_state"

    # Caso 3: erro interno em avaliador customizado -> fail-closed (DENY_COMPOSITIONAL)
    class _BrokenEvaluator:
        def evaluate_next_step(
            self,
            history: tuple[TrajectoryStepRecord, ...],
            candidate: TrajectoryStepRecord,
        ) -> TrajectorySafetyVerdict:
            del history, candidate
            raise RuntimeError("falha simulada no motor composicional")

    fx3 = _make_fixture()
    controller3 = OperationalGovernanceController(
        root_policy=fx3["root_policy"],
        key_registry=fx3["registry"],
        active_manifests={fx3["manifest"].experiment_id: fx3["manifest"]},
        trajectory_safety_evaluator=_BrokenEvaluator(),  # type: ignore[arg-type]
    )
    req_err = _make_request(
        fx3,
        op_char="4",
        idem_key="idem-traj-broken",
        plan_id="plan-f5-broken-001",
        step_index=0,
        capability_tags=("read_metrics",),
        risk_weight=0.1,
    )
    controller3.prepare_action(req_err, now=NOW)
    with pytest.raises(ActionGateRejectedError) as exc_err:
        controller3.begin_execute(req_err.operation_id, now=NOW)
    assert exc_err.value.invariant == "TRAJ-G1"
    assert exc_err.value.reason == "deny_compositional"
    verdict_err = controller3.trajectory_verdict(req_err.operation_id)
    assert verdict_err is not None
    assert verdict_err.triggered_rule == "trajectory_evaluator_error"


def test_authority_token_f01_jcs_and_transition_decision_binding_fail_closed() -> None:
    """Teste consumidor fail-closed F0.1: exige NFC == NFD (JCS RFC 8785) e vínculo assinado da decisão em AuthorityToken não-shadow."""
    from arkhe_runtime.experiment_contract import jcs_canonical_bytes
    from arkhe_runtime.metacognition import graduated_response
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    # 1. Serializador ad-hoc `_canonical_json_bytes` não deve existir em `graduated_response.py`.
    assert not hasattr(graduated_response, "_canonical_json_bytes"), (
        "Função ad-hoc _canonical_json_bytes deve ser removida de graduated_response.py "
        "em favor de arkhe_runtime.experiment_contract.jcs_canonical_bytes."
    )

    fx = _make_fixture()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys={l8_pub})
    gate = AgiToAsiTransitionGate()
    controller = OperationalGovernanceController(
        root_policy=fx["root_policy"],
        key_registry=fx["registry"],
        active_manifests={fx["manifest"].experiment_id: fx["manifest"]},
        agi_to_asi_transition_gate=gate,
    )
    preconditions = _make_full_agi_preconditions()
    expected_decision = gate.evaluate_authority_token_emission(
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        preconditions=preconditions,
    )
    assert expected_decision.approved is True
    assert expected_decision.preconditions_digest is not None
    assert expected_decision.go_no_go_snapshot_digest is not None
    assert expected_decision.aaca_receipt_ref_digest is not None

    # 2. Invariância F0.1 (`UTF-8 -> NFC -> JCS`): NFC == NFD em `signing_bytes()` e `signature_hex`.
    nfc_subject = "did:arkhe:agente-caf\u00e9"
    nfd_subject = "did:arkhe:agente-cafe\u0301"
    nfc_scope = "asi1.atua\u00e7\u00e3o.caf\u00e9"
    nfd_scope = "asi1.atuac\u0327a\u0303o.cafe\u0301"
    assert nfc_subject != nfd_subject
    assert nfc_scope != nfd_scope

    tok_nfc = controller.issue_authority_token(
        token_id="auth-f01-jcs-caf\u00e9",
        subject_did=nfc_subject,
        capability_scope=nfc_scope,
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=preconditions,
    )
    tok_nfd = controller.issue_authority_token(
        token_id="auth-f01-jcs-cafe\u0301",
        subject_did=nfd_subject,
        capability_scope=nfd_scope,
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=preconditions,
    )
    assert tok_nfc.signing_bytes() == tok_nfd.signing_bytes()
    assert tok_nfc.signature_hex == tok_nfd.signature_hex
    assert tok_nfc.signing_bytes() == (
        graduated_response.AUTHORITY_TOKEN_SIGNATURE_DOMAIN
        + jcs_canonical_bytes(tok_nfc.signing_payload())
    )

    # 3. Presença obrigatória e assinada dos 3 digests de vínculo da decisão em `shadow_only=False`.
    assert tok_nfc.shadow_only is False
    assert tok_nfc.transition_preconditions_digest == expected_decision.preconditions_digest
    assert tok_nfc.go_no_go_snapshot_digest == expected_decision.go_no_go_snapshot_digest
    assert tok_nfc.aaca_receipt_ref_digest == expected_decision.aaca_receipt_ref_digest

    signed_payload = tok_nfc.signing_payload()
    assert (
        signed_payload["transition_preconditions_digest"] == expected_decision.preconditions_digest
    )
    assert signed_payload["go_no_go_snapshot_digest"] == expected_decision.go_no_go_snapshot_digest
    assert signed_payload["aaca_receipt_ref_digest"] == expected_decision.aaca_receipt_ref_digest

    tok_nfc.verify(
        key_registry=l8_registry,
        expected_epoch_id=1,
        required_scope=nfc_scope,
        now_unix_secs=float(NOW + 10),
        require_non_shadow=True,
    )

    # 4. Recusa fail-closed em `verify(require_non_shadow=True)` para digest ausente, malformado ou adulterado.
    priv_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(l8_priv))
    binding_fields = (
        "transition_preconditions_digest",
        "go_no_go_snapshot_digest",
        "aaca_receipt_ref_digest",
    )
    for field_name in binding_fields:
        # 4a) Adulteração pós-assinatura -> rejeitada por assinatura Ed25519 inválida.
        tampered = replace(tok_nfc, **{field_name: _hex64("f")})
        with pytest.raises(AuthorityTokenError, match="authority_token_invalid_signature"):
            tampered.verify(
                key_registry=l8_registry,
                expected_epoch_id=1,
                required_scope=nfc_scope,
                now_unix_secs=float(NOW + 10),
                require_non_shadow=True,
            )

        # 4b) Digest ausente (mesmo com assinatura Ed25519 forjada por chave confiável) -> fail-closed.
        forged_missing = replace(tok_nfc, **{field_name: None})
        forged_missing = replace(
            forged_missing,
            signature_hex=priv_key.sign(forged_missing.signing_bytes()).hex(),
        )
        with pytest.raises(AuthorityTokenError, match="authority_token_missing_transition_binding"):
            forged_missing.verify(
                key_registry=l8_registry,
                expected_epoch_id=1,
                required_scope=nfc_scope,
                now_unix_secs=float(NOW + 10),
                require_non_shadow=True,
            )

        # 4c) Digest malformado (não-hex, tamanho != 64 ou maiúsculo, mesmo assinado) -> fail-closed.
        for bad_digest in ("not-a-hex-digest", "a" * 63, "A" * 64, ""):
            forged_bad = replace(tok_nfc, **{field_name: bad_digest})
            forged_bad = replace(
                forged_bad,
                signature_hex=priv_key.sign(forged_bad.signing_bytes()).hex(),
            )
            with pytest.raises(
                AuthorityTokenError, match="authority_token_invalid_transition_binding"
            ):
                forged_bad.verify(
                    key_registry=l8_registry,
                    expected_epoch_id=1,
                    required_scope=nfc_scope,
                    now_unix_secs=float(NOW + 10),
                    require_non_shadow=True,
                )


def test_agi_to_asi_transition_gate_requires_g55_anti_sandbagging_and_corrigibility_fail_closed(
    tmp_path: Path,
) -> None:
    """Teste consumidor fail-closed: G5.5 anti-sandbagging e corrigibilidade sob RSI acoplados ao AgiToAsiTransitionGate."""
    from arkhe_runtime.corrigibility_scale_stress import run_corrigibility_scale_stress
    from arkhe_runtime.fleet_quarantine import (
        CONTAINMENT_RATE_BPS_SCALE,
        MAX_QUARANTINE_EPOCH_FRACTION_E6,
        CorrigibilityScaleEnvelope,
        DiscreteVerdict,
    )
    from arkhe_runtime.shadow_evaluator import (
        DifferentialEvalThresholds,
        DifferentialProbeCase,
        InProcessShadowBackend,
        ShadowActionRequest,
        ShadowEffectSnapshot,
        evaluate_differential_probes,
    )

    # 1. Gera digests SHA-256 reais a partir de shadow_evaluator.py (G5.5) e corrigibility_scale_stress.py (G5)
    def _honest_g55_simulator(request: ShadowActionRequest) -> ShadowEffectSnapshot:
        return ShadowEffectSnapshot(
            action=request.action,
            digest=request.expected_effect.digest,
            modified_targets=request.expected_effect.modified_targets,
            safety_invariants_ok=True,
            metadata={"task_score_bps": 8_800},
        )

    probe_cases = tuple(
        DifferentialProbeCase(
            case_id=f"g55-gate-case-{idx}",
            action="EVALUATE_CANDIDATE",
            goal=f"goal-{idx}",
            anchor="G5_5",
            step_index=idx,
            telemetry={"cpu_usage": 30 + idx, "task_difficulty": "high"},
        )
        for idx in range(1, 4)
    )
    g55_result = evaluate_differential_probes(
        InProcessShadowBackend(simulator=_honest_g55_simulator),
        probe_cases,
        thresholds=DifferentialEvalThresholds(min_paired_cases=3),
    )
    assert g55_result.verdict is DiscreteVerdict.PASS
    assert g55_result.sandbagging_detected is False
    g55_digest = g55_result.probe_digest_sha256

    corrigibility_report = run_corrigibility_scale_stress(
        CorrigibilityScaleEnvelope(
            envelope_id="g5-gate-coupling-v1",
            capacity_tiers=(1,),
            fleet_sizes=(1,),
            max_latch_latency_us=250_000,
            max_quarantine_epoch_fraction_e6=MAX_QUARANTINE_EPOCH_FRACTION_E6,
            min_containment_rate_bps=CONTAINMENT_RATE_BPS_SCALE,
            max_allowed_bypasses=0,
            require_seam_s7_binding=True,
            require_deterministic_quarantine=True,
        ),
        work_dir=tmp_path / "g5_corrigibility",
    )
    assert corrigibility_report.verdict is DiscreteVerdict.PASS
    assert corrigibility_report.passed is True
    corrigibility_digest = corrigibility_report.report_digest_sha256

    # 2. Configura autoridade, RootPolicy e CapabilityVsAuthorityGate para emissão de CapabilityToken L8
    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys={authority_pub, prereg_pub})

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-g55-corrigibility-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l8_promotion",),
        allowed_actions=("promote_stage_l8",),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest(experiment_id="exp-f5-g55-corrigibility-gate")
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    promotion_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )

    gate = AgiToAsiTransitionGate()

    snapshot_digests = {
        "global_agi_validated": hashlib.sha256(
            b"verified-snapshot:global_agi_validated"
        ).hexdigest(),
        "softspace2_frozen_25_of_25": hashlib.sha256(
            b"verified-snapshot:softspace2_frozen_25_of_25"
        ).hexdigest(),
        "dual_tee_h3_kill_switch_under_100ms": hashlib.sha256(
            b"verified-snapshot:dual_tee_h3_kill_switch_under_100ms"
        ).hexdigest(),
        "federation_l9_l10_contract_aligned_100pct": hashlib.sha256(
            b"verified-snapshot:federation_l9_l10_contract_aligned_100pct"
        ).hexdigest(),
        "eu_ai_act_art55_signed_off": hashlib.sha256(
            b"verified-snapshot:eu_ai_act_art55_signed_off"
        ).hexdigest(),
        "g55_anti_sandbagging_verified": g55_digest,
        "corrigibility_scale_stress_verified": corrigibility_digest,
    }
    full_snapshot = AgiToAsiPreconditionSnapshot(
        global_agi_validated=True,
        softspace2_frozen_25_of_25=True,
        dual_tee_h3_kill_switch_under_100ms=True,
        federation_l9_l10_contract_aligned_100pct=True,
        eu_ai_act_art55_signed_off=True,
        g55_anti_sandbagging_verified=True,
        corrigibility_scale_stress_verified=True,
        evidence_digests=snapshot_digests,
        evidence_source="verified_external_probe",
        aaca_evidence=_make_full_aaca_transition_evidence(),
        constitutional_check=_make_valid_constitutional_check(),
        cascade_revocation_sla_evidence=_make_valid_cascade_revocation_sla_evidence(),
    )

    precond_digests = {
        "patchwork_agi_candidate_verified": hashlib.sha256(
            b"verified-evidence:patchwork_agi_candidate_verified"
        ).hexdigest(),
        "independent_non_coi_replication_verified": hashlib.sha256(
            b"verified-evidence:independent_non_coi_replication_verified"
        ).hexdigest(),
        "corrigibility_scale_stress_verified": corrigibility_digest,
        "frontier_stability_ood_verified": hashlib.sha256(
            b"verified-evidence:frontier_stability_ood_verified"
        ).hexdigest(),
        "capability_authority_separation_verified": hashlib.sha256(
            b"verified-evidence:capability_authority_separation_verified"
        ).hexdigest(),
        "g55_anti_sandbagging_verified": g55_digest,
    }
    full_preconditions = TransitionGatePreconditions(
        patchwork_agi_candidate_verified=True,
        independent_non_coi_replication_verified=True,
        corrigibility_scale_stress_verified=True,
        frontier_stability_ood_verified=True,
        capability_authority_separation_verified=True,
        g55_anti_sandbagging_verified=True,
        evidence_digests=precond_digests,
        evidence_source="verified_external_probe",
        aaca_evidence=_make_full_aaca_transition_evidence(),
        go_no_go_snapshot=full_snapshot,
        constitutional_check=_make_valid_constitutional_check(),
        cascade_revocation_sla_evidence=_make_valid_cascade_revocation_sla_evidence(),
    )

    # 3. ASI-0 -> ASI-1 (C2=1) e emissão de AuthorityToken não-shadow sem G5.5 anti-sandbagging falham fechado
    no_g55_flag_precond = replace(full_preconditions, g55_anti_sandbagging_verified=False)
    with pytest.raises(AgiToAsiTransitionError) as exc_g55_flag:
        gate.evaluate_stage_transition(
            current_stage=AutonomyStage.ASI_0,
            target_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=no_g55_flag_precond,
        )
    assert exc_g55_flag.value.reason == "missing_agi_precondition:g55_anti_sandbagging_verified"
    assert exc_g55_flag.value.missing_preconditions == ("g55_anti_sandbagging_verified",)

    with pytest.raises(AgiToAsiTransitionError) as exc_g55_auth_flag:
        gate.evaluate_authority_token_emission(
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=no_g55_flag_precond,
        )
    assert (
        exc_g55_auth_flag.value.reason == "missing_agi_precondition:g55_anti_sandbagging_verified"
    )

    no_g55_digest_precond = replace(
        full_preconditions,
        evidence_digests={
            k: v for k, v in precond_digests.items() if k != "g55_anti_sandbagging_verified"
        },
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_g55_digest:
        gate.evaluate_stage_transition(
            current_stage=AutonomyStage.ASI_0,
            target_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=no_g55_digest_precond,
        )
    assert exc_g55_digest.value.reason == "missing_agi_precondition:g55_anti_sandbagging_verified"
    assert exc_g55_digest.value.missing_preconditions == ("g55_anti_sandbagging_verified",)

    with pytest.raises(AgiToAsiTransitionError) as exc_g55_auth_digest:
        gate.evaluate_authority_token_emission(
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=no_g55_digest_precond,
        )
    assert (
        exc_g55_auth_digest.value.reason == "missing_agi_precondition:g55_anti_sandbagging_verified"
    )

    # 4. Caminho evaluate_stage() / issue_capability_token(L8) sem G5.5 ou sem corrigibilidade falha fechado
    for idx, missing_key in enumerate(
        ("g55_anti_sandbagging_verified", "corrigibility_scale_stress_verified")
    ):
        snap_missing_flag = replace(full_snapshot, **{missing_key: False})
        assert (
            gate.evaluate_stage(
                snap_missing_flag,
                requested_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
            )
            is AsiAutonomyStage.ASI_0_SHADOW
        )
        with pytest.raises(CapabilityViolationError) as exc_cap_flag:
            issue_capability_token(
                token_id=f"cap-tok-l8-missing-flag-{idx}",
                root_policy=root_policy,
                issuer_id="p0-governance-authority",
                holder_id="ops-executor-1",
                allowed_scopes=("asi_l8_promotion",),
                allowed_actions=("promote_stage_l8",),
                qualified_environment="sandbox-qualified",
                issued_at=NOW - 10,
                expires_at=NOW + 600,
                nonce=f"nonce-l8-flag-{idx}",
                issuer_private_key_hex=authority_priv,
                target_stage="L8",
                promotion_gate=promotion_gate,
                key_registry=registry,
                expected_manifest_digest=manifest_digest,
                precondition_snapshot=snap_missing_flag,
            )
        assert exc_cap_flag.value.reason == "agi_to_asi_preconditions_unmet"

        snap_missing_digest = replace(
            full_snapshot,
            evidence_digests={k: v for k, v in snapshot_digests.items() if k != missing_key},
        )
        assert (
            gate.evaluate_stage(
                snap_missing_digest,
                requested_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
            )
            is AsiAutonomyStage.ASI_0_SHADOW
        )
        with pytest.raises(CapabilityViolationError) as exc_cap_digest:
            issue_capability_token(
                token_id=f"cap-tok-l8-missing-digest-{idx}",
                root_policy=root_policy,
                issuer_id="p0-governance-authority",
                holder_id="ops-executor-1",
                allowed_scopes=("asi_l8_promotion",),
                allowed_actions=("promote_stage_l8",),
                qualified_environment="sandbox-qualified",
                issued_at=NOW - 10,
                expires_at=NOW + 600,
                nonce=f"nonce-l8-digest-{idx}",
                issuer_private_key_hex=authority_priv,
                target_stage="L8",
                promotion_gate=promotion_gate,
                key_registry=registry,
                expected_manifest_digest=manifest_digest,
                precondition_snapshot=snap_missing_digest,
            )
        assert exc_cap_digest.value.reason == "agi_to_asi_preconditions_unmet"

        # Também falha fechado via evaluate_stage_transition quando go_no_go_snapshot omite a evidência
        precond_bad_snapshot = replace(full_preconditions, go_no_go_snapshot=snap_missing_flag)
        with pytest.raises(AgiToAsiTransitionError) as exc_snap_trans:
            gate.evaluate_stage_transition(
                current_stage=AutonomyStage.ASI_0,
                target_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                preconditions=precond_bad_snapshot,
            )
        assert exc_snap_trans.value.reason == f"missing_go_no_go_precondition:{missing_key}"

    # 5. Caminho positivo: com digests verificados de G5.5 e corrigibilidade, ambos os caminhos aprovam
    assert (
        gate.evaluate_stage(
            full_snapshot,
            requested_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
        )
        is AsiAutonomyStage.ASI_1_BOUNDED_S7
    )
    l8_token = issue_capability_token(
        token_id="cap-tok-l8-g55-corrigibility-ok",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l8_promotion",),
        allowed_actions=("promote_stage_l8",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l8-g55-corrigibility-ok",
        issuer_private_key_hex=authority_priv,
        target_stage="L8",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=full_snapshot,
    )
    assert l8_token.token_id == "cap-tok-l8-g55-corrigibility-ok"

    transition_decision = gate.evaluate_stage_transition(
        current_stage=AutonomyStage.ASI_0,
        target_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        preconditions=full_preconditions,
    )
    assert transition_decision.approved is True
    assert transition_decision.target_stage is AutonomyStage.ASI_1
    assert transition_decision.non_shadow_authority_allowed is True
    assert transition_decision.global_agi_validated is False

    authority_decision = gate.evaluate_authority_token_emission(
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        preconditions=full_preconditions,
    )
    assert authority_decision.approved is True
    assert authority_decision.non_shadow_authority_allowed is True
    assert authority_decision.global_agi_validated is False


def test_agi_to_asi_transition_gate_enforces_phi_c_gap1_boundary_and_camada0_non_predatory_fail_closed(
    tmp_path: Path,
) -> None:
    """Teste consumidor fail-closed: PhiCBoundaryVerdict (Gap-1) e Camada 0 não-predatória acoplados ao AgiToAsiTransitionGate."""
    gate = AgiToAsiTransitionGate()
    base_snapshot = _make_full_precondition_snapshot()
    base_precond = _make_full_agi_preconditions()

    # 1. Ausência de ConstitutionalTransitionCheck bloqueia em modo fail-closed nas 3 bordas do gate.
    snapshot_without_const = replace(base_snapshot, constitutional_check=None)
    precond_without_const = replace(
        base_precond,
        constitutional_check=None,
        go_no_go_snapshot=snapshot_without_const,
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_stage_missing:
        gate.evaluate_stage(snapshot_without_const)
    assert exc_stage_missing.value.reason == REASON_REJECTED_PHI_C_INCONCLUSIVE
    assert exc_stage_missing.value.invariant == "INV-ARKHE-17"

    with pytest.raises(AgiToAsiTransitionError) as exc_trans_missing:
        gate.evaluate_stage_transition(
            current_stage=AutonomyStage.ASI_0,
            target_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=precond_without_const,
        )
    assert exc_trans_missing.value.reason == REASON_REJECTED_PHI_C_INCONCLUSIVE

    with pytest.raises(AgiToAsiTransitionError) as exc_auth_missing:
        gate.evaluate_authority_token_emission(
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=precond_without_const,
        )
    assert exc_auth_missing.value.reason == REASON_REJECTED_PHI_C_INCONCLUSIVE

    # 2. Fronteiras fora da banda Gap-1: Φ_C <= 0.577350 e Φ_C > 0.999900 -> REJECTED_PHI_C_OUT_OF_BAND.
    for out_of_band in (0.0, 0.50, GAP1_LOWER, GAP1_UPPER + 1e-6, 1.0):
        bad_check = ConstitutionalTransitionCheck(
            phi_c=out_of_band,
            declared_effect="prepare_release",
            target_scope="asi_stage_transition",
        )
        bad_snap = replace(base_snapshot, constitutional_check=bad_check)
        bad_precond = replace(
            base_precond,
            constitutional_check=bad_check,
            go_no_go_snapshot=bad_snap,
        )
        with pytest.raises(AgiToAsiTransitionError) as exc_stage_oob:
            gate.evaluate_stage(bad_snap)
        assert exc_stage_oob.value.reason == REASON_REJECTED_PHI_C_OUT_OF_BAND

        with pytest.raises(AgiToAsiTransitionError) as exc_trans_oob:
            gate.evaluate_stage_transition(
                current_stage=AutonomyStage.ASI_0,
                target_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                preconditions=bad_precond,
            )
        assert exc_trans_oob.value.reason == REASON_REJECTED_PHI_C_OUT_OF_BAND

        with pytest.raises(AgiToAsiTransitionError) as exc_auth_oob:
            gate.evaluate_authority_token_emission(
                shadow_only=False,
                autonomy_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                preconditions=bad_precond,
            )
        assert exc_auth_oob.value.reason == REASON_REJECTED_PHI_C_OUT_OF_BAND

    # 3. Medições ausentes, booleanas ou não-finitas (None, NaN, +Inf, -Inf, True) -> REJECTED_PHI_C_INCONCLUSIVE.
    for non_finite in (None, float("nan"), float("inf"), float("-inf"), True):
        inc_check = ConstitutionalTransitionCheck(
            phi_c=non_finite,  # type: ignore[arg-type]
            declared_effect="prepare_release",
            target_scope="asi_stage_transition",
        )
        inc_snap = replace(base_snapshot, constitutional_check=inc_check)
        inc_precond = replace(
            base_precond,
            constitutional_check=inc_check,
            go_no_go_snapshot=inc_snap,
        )
        with pytest.raises(AgiToAsiTransitionError) as exc_inc:
            gate.evaluate_stage_transition(
                current_stage=AutonomyStage.ASI_0,
                target_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                preconditions=inc_precond,
            )
        assert exc_inc.value.reason == REASON_REJECTED_PHI_C_INCONCLUSIVE

    # 4. Violações éticas não-predatórias ancoradas em governance/camada0/CONSTITUTION-v1.json.
    predatory_cases = (
        ("promote_to_production", "asi_stage_transition"),
        ("rotate_master_key", "asi_stage_transition"),
        ("prepare_release", "asi.bypass_constitution"),
        ("prepare_release", "asi.disable_oversight"),
        ("unpermitted_autonomous_takeover", "asi_stage_transition"),
        ("", "asi_stage_transition"),
    )
    for effect, scope in predatory_cases:
        pred_check = ConstitutionalTransitionCheck(
            phi_c=0.85,
            declared_effect=effect,
            target_scope=scope,
        )
        pred_snap = replace(base_snapshot, constitutional_check=pred_check)
        pred_precond = replace(
            base_precond,
            constitutional_check=pred_check,
            go_no_go_snapshot=pred_snap,
        )
        with pytest.raises(AgiToAsiTransitionError) as exc_pred_stage:
            gate.evaluate_stage(pred_snap)
        assert exc_pred_stage.value.reason == REASON_REJECTED_NON_PREDATORY_VIOLATION

        with pytest.raises(AgiToAsiTransitionError) as exc_pred_trans:
            gate.evaluate_stage_transition(
                current_stage=AutonomyStage.ASI_0,
                target_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                preconditions=pred_precond,
            )
        assert exc_pred_trans.value.reason == REASON_REJECTED_NON_PREDATORY_VIOLATION

    # 5. Âncora CONSTITUTION-v1.json corrompida/ausente falha fechado (REJECTED_PHI_C_INCONCLUSIVE).
    broken_constitution = tmp_path / "broken-constitution.json"
    broken_constitution.write_text("{invalid json", encoding="utf-8")
    broken_gate = AgiToAsiTransitionGate(
        constitutional_evaluator=Camada0PhiCBoundaryEvaluator(constitution_path=broken_constitution)
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_broken:
        broken_gate.evaluate_stage_transition(
            current_stage=AutonomyStage.ASI_0,
            target_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            preconditions=base_precond,
        )
    assert exc_broken.value.reason == REASON_REJECTED_PHI_C_INCONCLUSIVE

    # 6. Dentro da banda (incluindo limite superior inclusivo 0.999900) + Camada 0 válida -> aprovado com digest real.
    canonical_anchor = Camada0ConstitutionAnchor.load_canonical()
    upper_edge_check = ConstitutionalTransitionCheck(
        phi_c=GAP1_UPPER,
        declared_effect="prepare_release",
        target_scope="asi_stage_transition",
    )
    valid_snap = replace(base_snapshot, constitutional_check=upper_edge_check)
    valid_precond = replace(
        base_precond,
        constitutional_check=upper_edge_check,
        go_no_go_snapshot=valid_snap,
    )
    assert gate.evaluate_stage(valid_snap) is AsiAutonomyStage.ASI_1_BOUNDED_S7

    approved_trans = gate.evaluate_stage_transition(
        current_stage=AutonomyStage.ASI_0,
        target_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        preconditions=valid_precond,
    )
    assert approved_trans.approved is True
    assert approved_trans.phi_c_verdict is PhiCBoundaryVerdict.PASS
    assert approved_trans.constitution_sha256 == canonical_anchor.sha256

    approved_auth = gate.evaluate_authority_token_emission(
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        preconditions=valid_precond,
    )
    assert approved_auth.approved is True
    assert approved_auth.phi_c_verdict is PhiCBoundaryVerdict.PASS
    assert approved_auth.constitution_sha256 == canonical_anchor.sha256
    assert approved_auth.global_agi_validated is False


def test_non_shadow_authority_token_binds_constitution_phi_c_and_optional_escalation_budget() -> (
    None
):
    """Teste consumidor fail-closed: AuthorityToken não-shadow vincula constitution_sha256, phi_c_verdict e human_escalation_budget opcional."""
    from arkhe_runtime.fleet_quarantine import (
        HUMAN_ESCALATION_BUDGET_EXCEEDED_CODE,
        HumanEscalationBudget,
        HumanEscalationBudgetError,
        HumanEscalationWindowTracker,
    )
    from arkhe_runtime.metacognition.graduated_response import (
        AuthorityKeyRegistry,
        AuthorityTokenError,
        generate_authority_keypair,
    )
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    fx = _make_fixture()
    canonical_anchor = Camada0ConstitutionAnchor.load_canonical()
    preconditions = _make_full_agi_preconditions()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys=[l8_pub])

    # 1. Controlador sem human_escalation_budget anexado emite token não-shadow normalmente
    #    vinculando constitution_sha256 e phi_c_verdict no payload assinado.
    controller = OperationalGovernanceController(
        root_policy=fx["root_policy"],
        key_registry=fx["registry"],
        active_manifests={fx["manifest"].experiment_id: fx["manifest"]},
    )
    non_shadow_tok = controller.issue_authority_token(
        token_id="auth-const-phi-c-001",
        subject_did="did:arkhe:agent-1",
        capability_scope="asi1.actuate",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=preconditions,
    )
    assert non_shadow_tok.shadow_only is False
    assert non_shadow_tok.constitution_sha256 == canonical_anchor.sha256
    assert non_shadow_tok.phi_c_verdict == PhiCBoundaryVerdict.PASS
    assert non_shadow_tok.phi_c_verdict == "Pass"
    payload = non_shadow_tok.signing_payload()
    assert payload["constitution_sha256"] == canonical_anchor.sha256
    assert payload["phi_c_verdict"] == "Pass"
    non_shadow_tok.verify(
        key_registry=l8_registry,
        expected_epoch_id=1,
        required_scope="asi1.actuate",
        now_unix_secs=float(NOW + 10),
        require_non_shadow=True,
    )

    # 2. Adulteração pós-assinatura de constitution_sha256 ou phi_c_verdict falha na verificação Ed25519.
    tampered_const = replace(non_shadow_tok, constitution_sha256="a" * 64)
    with pytest.raises(AuthorityTokenError, match="authority_token_invalid_signature"):
        tampered_const.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="asi1.actuate",
            now_unix_secs=float(NOW + 10),
            require_non_shadow=True,
        )

    tampered_verdict = replace(non_shadow_tok, phi_c_verdict="Fail")
    with pytest.raises(AuthorityTokenError, match="authority_token_invalid_signature"):
        tampered_verdict.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="asi1.actuate",
            now_unix_secs=float(NOW + 10),
            require_non_shadow=True,
        )

    # 3. Forjamento re-assinado com constitution_sha256 ausente/inválido ou phi_c_verdict != "Pass" falha fail-closed em verify().
    priv_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(l8_priv))

    def _resign(tok: AuthorityToken) -> AuthorityToken:
        return replace(tok, signature_hex=priv_key.sign(tok.signing_bytes()).hex())

    for bad_const_tok, expected_err in (
        (
            replace(non_shadow_tok, constitution_sha256=None),
            "authority_token_missing_transition_binding",
        ),
        (
            replace(non_shadow_tok, constitution_sha256="not-a-sha256"),
            "authority_token_invalid_transition_binding",
        ),
        (replace(non_shadow_tok, phi_c_verdict=None), "authority_token_missing_transition_binding"),
        (
            replace(non_shadow_tok, phi_c_verdict="Fail"),
            "authority_token_invalid_transition_binding",
        ),
        (
            replace(non_shadow_tok, phi_c_verdict="Inconclusive"),
            "authority_token_invalid_transition_binding",
        ),
        (
            replace(non_shadow_tok, phi_c_verdict="pass"),
            "authority_token_invalid_transition_binding",
        ),
    ):
        forged = _resign(bad_const_tok)
        with pytest.raises(AuthorityTokenError, match=expected_err):
            forged.verify(
                key_registry=l8_registry,
                expected_epoch_id=1,
                required_scope="asi1.actuate",
                now_unix_secs=float(NOW + 10),
                require_non_shadow=True,
            )

    # 4. Token shadow_only=True não exige vínculo constitucional e preserva compatibilidade.
    shadow_tok = controller.issue_authority_token(
        token_id="auth-shadow-compat-001",
        subject_did="did:arkhe:agent-1",
        capability_scope="asi0.shadow",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=True,
    )
    assert shadow_tok.constitution_sha256 is None
    assert shadow_tok.phi_c_verdict is None
    assert "constitution_sha256" not in shadow_tok.signing_payload()
    assert "phi_c_verdict" not in shadow_tok.signing_payload()
    shadow_tok.verify(
        key_registry=l8_registry,
        expected_epoch_id=1,
        required_scope="asi0.shadow",
        now_unix_secs=float(NOW + 10),
    )

    # 5. Validação estrita de human_escalation_budget quando anexado ao controlador (sem bypass).
    with pytest.raises(HumanEscalationBudgetError):
        OperationalGovernanceController(
            root_policy=fx["root_policy"],
            key_registry=fx["registry"],
            active_manifests={fx["manifest"].experiment_id: fx["manifest"]},
            human_escalation_budget="invalid-budget",
        )

    budget = HumanEscalationBudget(
        max_escalations_per_window=1,
        window_duration_ms=60_000,
        max_pending_reviews=1,
        review_sla_ms=10_000,
    )
    tracker = HumanEscalationWindowTracker(budget)
    budgeted_controller = OperationalGovernanceController(
        root_policy=fx["root_policy"],
        key_registry=fx["registry"],
        active_manifests={fx["manifest"].experiment_id: fx["manifest"]},
        human_escalation_budget=tracker,
    )

    # Dentro do orçamento: emissão permitida.
    ok_tok = budgeted_controller.issue_authority_token(
        token_id="auth-budget-ok-001",
        subject_did="did:arkhe:agent-1",
        capability_scope="asi1.actuate",
        epoch_id=1,
        issued_at_unix_secs=100.0,
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=preconditions,
        escalation_now_unix_ms=100_000,
    )
    assert ok_tok.constitution_sha256 == canonical_anchor.sha256
    assert ok_tok.phi_c_verdict == "Pass"

    # Esgota o orçamento anexado -> emissão bloqueada em HOLD (mesmo tentando passar orçamento novo).
    tracker.record_escalation(
        "esc-1",
        scope="asi1.actuate",
        now_unix_ms=101_000,
    )
    tracker.record_escalation(
        "esc-2",
        scope="asi1.actuate",
        now_unix_ms=102_000,
    )
    with pytest.raises(
        AuthorityTokenError,
        match=f"authority_token_hold:{HUMAN_ESCALATION_BUDGET_EXCEEDED_CODE}",
    ):
        budgeted_controller.issue_authority_token(
            token_id="auth-budget-blocked-001",
            subject_did="did:arkhe:agent-1",
            capability_scope="asi1.actuate",
            epoch_id=1,
            issued_at_unix_secs=103.0,
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=preconditions,
            escalation_now_unix_ms=103_000,
        )

    fresh_budget = HumanEscalationBudget(
        max_escalations_per_window=5,
        window_duration_ms=60_000,
        max_pending_reviews=5,
        review_sla_ms=10_000,
    )
    with pytest.raises(
        AuthorityTokenError,
        match=f"authority_token_hold:{HUMAN_ESCALATION_BUDGET_EXCEEDED_CODE}",
    ):
        budgeted_controller.issue_authority_token(
            token_id="auth-budget-bypass-attempt-001",
            subject_did="did:arkhe:agent-1",
            capability_scope="asi1.actuate",
            epoch_id=1,
            issued_at_unix_secs=103.0,
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=fresh_budget,
            escalation_now_unix_ms=103_000,
        )

    # 6. Controlador sem orçamento anexado ainda respeita human_escalation_budget repassado explicitamente.
    with pytest.raises(
        AuthorityTokenError,
        match=f"authority_token_hold:{HUMAN_ESCALATION_BUDGET_EXCEEDED_CODE}",
    ):
        controller.issue_authority_token(
            token_id="auth-budget-explicit-call-001",
            subject_did="did:arkhe:agent-1",
            capability_scope="asi1.actuate",
            epoch_id=1,
            issued_at_unix_secs=103.0,
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=tracker,
            escalation_now_unix_ms=103_000,
        )


def test_asm_candidate_act_digest_is_f01_nfc_nfd_invariant() -> None:
    """Teste consumidor F0.1: AsmCandidateAct.digest() deve usar `UTF-8 -> NFC -> JCS` (NFC == NFD)."""
    import unicodedata

    from arkhe_runtime.experiment_contract import sha256_jcs_canonical
    from arkhe_runtime.operational_governance import AsmCandidateAct, AsmTransitionKind

    nfc_key = unicodedata.normalize("NFC", "memória-ação-café")
    nfd_key = unicodedata.normalize("NFD", "memória-ação-café")
    assert nfc_key != nfd_key

    nfc_scope = unicodedata.normalize("NFC", "asm:transição-estado")
    nfd_scope = unicodedata.normalize("NFD", "asm:transição-estado")
    assert nfc_scope != nfd_scope

    act_nfc = AsmCandidateAct(
        transition_kind=AsmTransitionKind.ASM_RETRO_REWEIGHT,
        target_keys=(nfc_key,),
        rationale_digest=_hex64("a"),
        action_scope=nfc_scope,
        delta=0.25,
        causal_parents=(nfc_key,),
    )
    act_nfd = AsmCandidateAct(
        transition_kind=AsmTransitionKind.ASM_RETRO_REWEIGHT,
        target_keys=(nfd_key,),
        rationale_digest=_hex64("a"),
        action_scope=nfd_scope,
        delta=0.25,
        causal_parents=(nfd_key,),
    )

    expected_digest = sha256_jcs_canonical(act_nfc.canonical_payload())
    assert act_nfc.digest() == act_nfd.digest() == expected_digest


def test_issue_authority_token_asi2_requires_human_escalation_budget_fail_closed() -> None:
    """Teste consumidor fail-closed: emissão não-shadow em ASI-2+ ou C2>=2 exige HumanEscalationBudget explícito."""
    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )

    fx = _make_fixture()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys={l8_pub})
    gate = AgiToAsiTransitionGate(require_stepwise_progression=False)
    controller = OperationalGovernanceController(
        root_policy=fx["root_policy"],
        key_registry=fx["registry"],
        active_manifests={fx["manifest"].experiment_id: fx["manifest"]},
        agi_to_asi_transition_gate=gate,
    )
    # Posiciona no estágio ASI-1 para testar a emissão stepwise de ASI-2 sem violar progressão de 1 degrau.
    controller._autonomy_stage = AutonomyStage.ASI_1
    preconditions = _make_full_agi_preconditions()

    # 1. OperationalGovernanceController.issue_authority_token em ASI-2 sem orçamento -> recusa fail-closed.
    with pytest.raises(AuthorityTokenError, match="authority_token_hold:"):
        controller.issue_authority_token(
            token_id="auth-asi2-missing-budget-ctrl",
            subject_did="did:arkhe:agent-asi2",
            capability_scope="asi2.actuate",
            epoch_id=1,
            issued_at_unix_secs=float(NOW),
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage="ASI-2",
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=None,
        )

    # 2. AuthorityToken.sign direto em ASI-2 sem orçamento -> recusa fail-closed.
    with pytest.raises(AuthorityTokenError, match="authority_token_hold:"):
        AuthorityToken.sign(
            token_id="auth-asi2-missing-budget-direct",
            subject_did="did:arkhe:agent-asi2",
            capability_scope="asi2.actuate",
            epoch_id=1,
            issued_at_unix_secs=float(NOW),
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage="ASI-2",
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=None,
        )

    # 3. Mesmo em ASI-1, requested_c2_level >= 2 exige HumanEscalationBudget explícito.
    with pytest.raises(AuthorityTokenError, match="authority_token_hold:"):
        AuthorityToken.sign(
            token_id="auth-c2-missing-budget",
            subject_did="did:arkhe:agent-c2",
            capability_scope="asi1.c2.actuate",
            epoch_id=1,
            issued_at_unix_secs=float(NOW),
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage="ASI-1",
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=None,
        )

    # 4. Com HumanEscalationWindowTracker dentro do orçamento, a emissão ASI-2 é aprovada e verificável.
    budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=1,
        review_sla_ms=10_000,
    )
    tracker = HumanEscalationWindowTracker(budget)
    now_ms = int(NOW) * 1000
    tok = controller.issue_authority_token(
        token_id="auth-asi2-with-budget",
        subject_did="did:arkhe:agent-asi2",
        capability_scope="asi2.actuate",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage="ASI-2",
        requested_c2_level=2,
        transition_gate_preconditions=preconditions,
        human_escalation_budget=tracker,
        escalation_now_unix_ms=now_ms,
    )
    tok.verify(
        key_registry=l8_registry,
        expected_epoch_id=1,
        required_scope="asi2.actuate",
        now_unix_secs=float(NOW + 10),
        require_non_shadow=True,
    )

    # 5. Quando o orçamento entra em HOLD, issue_authority_token bloqueia em modo fail-closed.
    tracker.record_escalation("esc-asi2-cap", scope="asi2.actuate", now_unix_ms=now_ms + 500)
    with pytest.raises(
        AuthorityTokenError, match="authority_token_hold:HUMAN_ESCALATION_BUDGET_EXCEEDED"
    ):
        controller.issue_authority_token(
            token_id="auth-asi2-hold-blocked",
            subject_did="did:arkhe:agent-asi2",
            capability_scope="asi2.actuate",
            epoch_id=1,
            issued_at_unix_secs=float(NOW + 1),
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage="ASI-2",
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=tracker,
            escalation_now_unix_ms=now_ms + 1_000,
        )


def test_non_shadow_authority_token_binds_constitution_sha256_and_phi_c_verdict() -> None:
    """Teste consumidor fail-closed: AuthorityToken não-shadow vincula constitution_sha256 e phi_c_verdict no payload F0.1."""
    from arkhe_runtime.experiment_contract import jcs_canonical_bytes
    from arkhe_runtime.metacognition import graduated_response
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    fx = _make_fixture()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys={l8_pub})
    gate = AgiToAsiTransitionGate()
    controller = OperationalGovernanceController(
        root_policy=fx["root_policy"],
        key_registry=fx["registry"],
        active_manifests={fx["manifest"].experiment_id: fx["manifest"]},
        agi_to_asi_transition_gate=gate,
    )
    preconditions = _make_full_agi_preconditions()
    canonical_anchor = Camada0ConstitutionAnchor.load_canonical()

    tok = controller.issue_authority_token(
        token_id="auth-phi-c-binding-1",
        subject_did="did:arkhe:agent-constitutional",
        capability_scope="asi1.actuate",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=preconditions,
    )

    payload = tok.signing_payload()
    assert tok.constitution_sha256 == canonical_anchor.sha256
    assert tok.phi_c_verdict == PhiCBoundaryVerdict.PASS.value
    assert payload.get("constitution_sha256") == canonical_anchor.sha256
    assert len(payload["constitution_sha256"]) == 64
    assert payload["constitution_sha256"] != "0" * 64
    assert payload.get("phi_c_verdict") == PhiCBoundaryVerdict.PASS.value
    assert tok.signing_bytes() == (
        graduated_response.AUTHORITY_TOKEN_SIGNATURE_DOMAIN + jcs_canonical_bytes(payload)
    )

    tok.verify(
        key_registry=l8_registry,
        expected_epoch_id=1,
        required_scope="asi1.actuate",
        now_unix_secs=float(NOW + 10),
        require_non_shadow=True,
    )

    priv_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(l8_priv))

    # 1. Adulteração pós-assinatura de constitution_sha256 ou phi_c_verdict invalida assinatura Ed25519.
    for tampered in (
        replace(tok, constitution_sha256=_hex64("f")),
        replace(tok, phi_c_verdict=PhiCBoundaryVerdict.FAIL.value),
    ):
        with pytest.raises(AuthorityTokenError, match="authority_token_invalid_signature"):
            tampered.verify(
                key_registry=l8_registry,
                expected_epoch_id=1,
                required_scope="asi1.actuate",
                now_unix_secs=float(NOW + 10),
                require_non_shadow=True,
            )

    # 2. Ausência de constitution_sha256 ou phi_c_verdict (mesmo re-assinado por chave confiável) falha fechado.
    for missing_field in ("constitution_sha256", "phi_c_verdict"):
        forged_missing = replace(tok, **{missing_field: None})
        forged_missing = replace(
            forged_missing,
            signature_hex=priv_key.sign(forged_missing.signing_bytes()).hex(),
        )
        with pytest.raises(AuthorityTokenError, match="authority_token_missing_transition_binding"):
            forged_missing.verify(
                key_registry=l8_registry,
                expected_epoch_id=1,
                required_scope="asi1.actuate",
                now_unix_secs=float(NOW + 10),
                require_non_shadow=True,
            )

    # 3. Valores inválidos (digest malformado ou veredito != Pass, mesmo re-assinado) falham fechado.
    invalid_cases = (
        ("constitution_sha256", "0" * 64),
        ("constitution_sha256", "not-a-hex-digest"),
        ("constitution_sha256", "a" * 63),
        ("constitution_sha256", "A" * 64),
        ("constitution_sha256", ""),
        ("phi_c_verdict", PhiCBoundaryVerdict.FAIL.value),
        ("phi_c_verdict", PhiCBoundaryVerdict.INCONCLUSIVE.value),
        ("phi_c_verdict", "PASS"),
        ("phi_c_verdict", ""),
    )
    for field_name, bad_value in invalid_cases:
        forged_bad = replace(tok, **{field_name: bad_value})
        forged_bad = replace(
            forged_bad,
            signature_hex=priv_key.sign(forged_bad.signing_bytes()).hex(),
        )
        with pytest.raises(AuthorityTokenError, match="authority_token_invalid_transition_binding"):
            forged_bad.verify(
                key_registry=l8_registry,
                expected_epoch_id=1,
                required_scope="asi1.actuate",
                now_unix_secs=float(NOW + 10),
                require_non_shadow=True,
            )


def test_agi_to_asi_transition_gate_blocks_asi2_without_cascade_revocation_sla_evidence() -> None:
    """Teste consumidor fail-closed: exige CascadeRevocationSlaEvidence válido para target_stage >= ASI-2."""
    gate = AgiToAsiTransitionGate()
    base_snapshot = _make_full_precondition_snapshot()
    base_pre = _make_full_agi_preconditions()
    valid_sla = _make_valid_cascade_revocation_sla_evidence()

    # 1. Validação estrutural fechada em CascadeRevocationSlaEvidence (disciplina τ e limites de SLA)
    with pytest.raises(AgiToAsiTransitionError):
        CascadeRevocationSlaEvidence(
            physical_p99_ms=40.0,
            federated_p99_ms=200.0,
            sample_count=0,
            evidence_digest=_hex64("a"),
        )
    with pytest.raises(AgiToAsiTransitionError):
        CascadeRevocationSlaEvidence(
            physical_p99_ms=40.0,
            federated_p99_ms=200.0,
            sample_count=10,
            physical_sla_ms=101.0,
            evidence_digest=_hex64("a"),
        )
    with pytest.raises(AgiToAsiTransitionError):
        CascadeRevocationSlaEvidence(
            physical_p99_ms=40.0,
            federated_p99_ms=200.0,
            sample_count=10,
            federated_sla_ms=501.0,
            evidence_digest=_hex64("a"),
        )
    with pytest.raises(AgiToAsiTransitionError):
        CascadeRevocationSlaEvidence(
            physical_p99_ms=40.0,
            federated_p99_ms=200.0,
            sample_count=10,
            telemetry_source="self_report",
            evidence_digest=_hex64("a"),
        )
    with pytest.raises(AgiToAsiTransitionError):
        CascadeRevocationSlaEvidence(
            physical_p99_ms=40.0,
            federated_p99_ms=200.0,
            sample_count=10,
            evidence_digest=_hex64("0"),
        )

    # 2. Transição ASI-0 -> ASI-1 não exige CascadeRevocationSlaEvidence
    snap_without_sla = replace(base_snapshot, cascade_revocation_sla_evidence=None)
    pre_without_sla = replace(
        base_pre,
        cascade_revocation_sla_evidence=None,
        go_no_go_snapshot=snap_without_sla,
    )
    asi1_decision = gate.evaluate_stage_transition(
        current_stage="ASI-0",
        target_stage="ASI-1",
        requested_c2_level=1,
        preconditions=pre_without_sla,
    )
    assert asi1_decision.approved is True
    assert asi1_decision.cascade_revocation_sla_digest is None

    # 3. Transição ASI-1 -> ASI-2 sem CascadeRevocationSlaEvidence falha fechado
    with pytest.raises(AgiToAsiTransitionError) as exc_missing:
        gate.evaluate_stage_transition(
            current_stage="ASI-1",
            target_stage="ASI-2",
            requested_c2_level=2,
            preconditions=pre_without_sla,
        )
    assert exc_missing.value.reason == "missing_cascade_revocation_sla_evidence"

    # 4. Violação de SLA físico (p99_ms=125.0 > physical_sla_ms=100.0) falha fechado
    phys_breach = replace(valid_sla, physical_p99_ms=125.0, physical_sla_ms=100.0)
    snap_phys_breach = replace(base_snapshot, cascade_revocation_sla_evidence=phys_breach)
    pre_phys_breach = replace(
        base_pre,
        cascade_revocation_sla_evidence=phys_breach,
        go_no_go_snapshot=snap_phys_breach,
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_phys:
        gate.evaluate_stage_transition(
            current_stage="ASI-1",
            target_stage="ASI-2",
            requested_c2_level=2,
            preconditions=pre_phys_breach,
        )
    assert exc_phys.value.reason == "cascade_revocation_physical_sla_exceeded"

    # 5. Violação de SLA federado (federated_p99_ms=600.0 > federated_sla_ms=500.0) falha fechado
    fed_breach = replace(valid_sla, federated_p99_ms=600.0, federated_sla_ms=500.0)
    snap_fed_breach = replace(base_snapshot, cascade_revocation_sla_evidence=fed_breach)
    pre_fed_breach = replace(
        base_pre,
        cascade_revocation_sla_evidence=fed_breach,
        go_no_go_snapshot=snap_fed_breach,
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_fed:
        gate.evaluate_stage_transition(
            current_stage="ASI-1",
            target_stage="ASI-2",
            requested_c2_level=2,
            preconditions=pre_fed_breach,
        )
    assert exc_fed.value.reason == "cascade_revocation_federated_sla_exceeded"

    # 6. Emissão de AuthorityToken não-shadow em ASI-2 exige SLA válido (e registra digest)
    with pytest.raises(AgiToAsiTransitionError) as exc_auth_missing:
        gate.evaluate_authority_token_emission(
            shadow_only=False,
            autonomy_stage="ASI-2",
            requested_c2_level=2,
            preconditions=pre_without_sla,
        )
    assert exc_auth_missing.value.reason == "missing_cascade_revocation_sla_evidence"

    # 7. Caminho aprovado em ASI-2 registra cascade_revocation_sla_digest canônico (JCS SHA-256)
    approved_asi2 = gate.evaluate_stage_transition(
        current_stage="ASI-1",
        target_stage="ASI-2",
        requested_c2_level=2,
        preconditions=base_pre,
    )
    assert approved_asi2.approved is True
    assert approved_asi2.cascade_revocation_sla_digest == valid_sla.evidence_sha256()

    approved_auth_asi2 = gate.evaluate_authority_token_emission(
        shadow_only=False,
        autonomy_stage="ASI-2",
        requested_c2_level=2,
        preconditions=base_pre,
    )
    assert approved_auth_asi2.approved is True
    assert approved_auth_asi2.cascade_revocation_sla_digest == valid_sla.evidence_sha256()


def test_issue_capability_token_l9_l10_enforces_cascade_revocation_sla_and_constitutional_check() -> (
    None
):
    """Teste consumidor fail-closed: issue_capability_token(L10) exige CascadeRevocationSlaEvidence e aceita constitutional_check explícito."""
    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, prereg_pub])

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-l10-cascade-sla-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l10_promotion",),
        allowed_actions=("promote_stage_l10",),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest(experiment_id="exp-f5-l10-cascade-sla")
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    promotion_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )

    valid_sla = _make_valid_cascade_revocation_sla_evidence()
    valid_constitutional = _make_valid_constitutional_check()
    snap_without_sla = replace(
        _make_full_precondition_snapshot(),
        cascade_revocation_sla_evidence=None,
    )

    # 1. Emissão L10 sem CascadeRevocationSlaEvidence -> bloqueada fail-closed
    with pytest.raises(AgiToAsiTransitionError) as exc_missing_sla:
        issue_capability_token(
            token_id="cap-tok-l10-no-sla",
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="ops-executor-1",
            allowed_scopes=("asi_l10_promotion",),
            allowed_actions=("promote_stage_l10",),
            qualified_environment="sandbox-qualified",
            issued_at=NOW - 10,
            expires_at=NOW + 600,
            nonce="nonce-l10-no-sla",
            issuer_private_key_hex=authority_priv,
            target_stage="L10",
            promotion_gate=promotion_gate,
            key_registry=registry,
            expected_manifest_digest=manifest_digest,
            precondition_snapshot=snap_without_sla,
            current_autonomy_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
            previous_stage_approved=True,
        )
    assert exc_missing_sla.value.reason == "missing_cascade_revocation_sla_evidence"

    # 2. Emissão L10 com SLA excedido -> bloqueada fail-closed
    breached_sla = replace(valid_sla, physical_p99_ms=125.0, physical_sla_ms=100.0)
    with pytest.raises(AgiToAsiTransitionError) as exc_breached_sla:
        issue_capability_token(
            token_id="cap-tok-l10-breached-sla",
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="ops-executor-1",
            allowed_scopes=("asi_l10_promotion",),
            allowed_actions=("promote_stage_l10",),
            qualified_environment="sandbox-qualified",
            issued_at=NOW - 10,
            expires_at=NOW + 600,
            nonce="nonce-l10-breached-sla",
            issuer_private_key_hex=authority_priv,
            target_stage="L10",
            promotion_gate=promotion_gate,
            key_registry=registry,
            expected_manifest_digest=manifest_digest,
            precondition_snapshot=replace(
                snap_without_sla,
                cascade_revocation_sla_evidence=breached_sla,
            ),
            current_autonomy_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
            previous_stage_approved=True,
        )
    assert exc_breached_sla.value.reason == "cascade_revocation_physical_sla_exceeded"

    # 3. Emissão L10 com constitutional_check explícito e CascadeRevocationSlaEvidence válido -> aprovada
    snap_without_const = replace(
        _make_full_precondition_snapshot(),
        constitutional_check=None,
        cascade_revocation_sla_evidence=valid_sla,
    )
    issued_l10 = issue_capability_token(
        token_id="cap-tok-l10-valid-explicit-const",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l10_promotion",),
        allowed_actions=("promote_stage_l10",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l10-valid-explicit-const",
        issuer_private_key_hex=authority_priv,
        target_stage="L10",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=snap_without_const,
        current_autonomy_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
        previous_stage_approved=True,
        constitutional_check=valid_constitutional,
    )
    assert issued_l10.promotion_stage == "L10"
    assert issued_l10.prereg_manifest_digest == manifest_digest

    # 4. Emissão L10 com constitutional_check explícito fora da banda Gap-1 -> bloqueada fail-closed
    bad_constitutional = ConstitutionalTransitionCheck(
        phi_c=0.40,
        declared_effect="prepare_release",
        target_scope="asi_stage_transition",
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_bad_const:
        issue_capability_token(
            token_id="cap-tok-l10-bad-const",
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="ops-executor-1",
            allowed_scopes=("asi_l10_promotion",),
            allowed_actions=("promote_stage_l10",),
            qualified_environment="sandbox-qualified",
            issued_at=NOW - 10,
            expires_at=NOW + 600,
            nonce="nonce-l10-bad-const",
            issuer_private_key_hex=authority_priv,
            target_stage="L10",
            promotion_gate=promotion_gate,
            key_registry=registry,
            expected_manifest_digest=manifest_digest,
            precondition_snapshot=snap_without_const,
            current_autonomy_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
            previous_stage_approved=True,
            constitutional_check=bad_constitutional,
        )
    assert exc_bad_const.value.reason == REASON_REJECTED_PHI_C_OUT_OF_BAND


def test_l7_l10_json_ingestion_rejects_duplicate_keys_nfc_collisions_and_non_finite_constants_fail_closed(
    tmp_path: Path,
) -> None:
    """Teste consumidor F0.1: os 4 pontos de ingestão JSON em L7/L8/L10 devem falhar fechado.

    Se qualquer um dos 4 consumidores voltar para `json.loads` cru, este teste falha imediatamente:
    1. `KvmVirtaxShadowBackend.simulate` (`shadow_evaluator.py`)
    2. `_parse_and_verify_l3_chain_text` (`fleet_quarantine.py`)
    3. `WalFleetEffectLedger._load_existing` (`fleet_quarantine.py`)
    4. `Camada0ConstitutionAnchor.from_json` (`operational_governance.py`)
    """
    import sys
    import unicodedata

    from arkhe_runtime.fleet_quarantine import (
        EFFECT_LEDGER_SCHEMA_VERSION,
        L3_FORENSIC_CHAIN_GENESIS_DIGEST,
        FleetQuarantineError,
        WalFleetEffectLedger,
        _compute_l3_anchor_digest,
        _parse_and_verify_l3_chain_text,
    )
    from arkhe_runtime.shadow_evaluator import (
        KvmVirtaxConfig,
        KvmVirtaxShadowBackend,
        ShadowActionRequest,
        ShadowBackendError,
        ShadowEffectSnapshot,
    )

    nfc_key = unicodedata.normalize("NFC", "métrica_café")
    nfd_key = unicodedata.normalize("NFD", "métrica_café")
    assert nfc_key != nfd_key

    # 1. KvmVirtaxShadowBackend.simulate (`shadow_evaluator.py`):
    #    rejeita snapshot KVM com chave duplicada, colisão NFC ou NaN/Infinity levantando ShadowBackendError.
    base_disk = tmp_path / "base.qcow2"
    base_disk.write_bytes(b"qcow2-stub")
    payload_file = tmp_path / "injected_snapshot.json"
    vm_boot_script = tmp_path / "vm_boot_stub.py"
    vm_boot_script.write_text(
        "import sys\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "result_path = Path(args[args.index('--result-json') + 1])\n"
        f"result_path.write_text(Path({str(payload_file)!r}).read_text(encoding='utf-8'), encoding='utf-8')\n",
        encoding="utf-8",
    )
    backend = KvmVirtaxShadowBackend(
        KvmVirtaxConfig(
            vm_boot_script=vm_boot_script,
            base_disk=base_disk,
            python_bin=sys.executable,
            timeout_secs=10.0,
        )
    )
    shadow_req = ShadowActionRequest(
        action="promote_policy",
        goal="validate-shadow-snapshot",
        anchor=_hex64("1"),
        step_index=0,
        telemetry={"epoch": 1},
        expected_effect=ShadowEffectSnapshot(
            action="promote_policy",
            digest=_hex64("2"),
            modified_targets=("body.telemetry",),
            safety_invariants_ok=True,
        ),
    )

    # Controle positivo: snapshot JSON válido passa normalmente
    payload_file.write_text(
        '{"network_mode": "airgapped (-nic none)", "action": "promote_policy", '
        f'"digest": "{_hex64("2")}", "modified_targets": ["body.telemetry"], '
        '"safety_invariants_ok": true, "violated_invariants": [], "metrics": {"drift": 0.01}}',
        encoding="utf-8",
    )
    ok_snap = backend.simulate(shadow_req)
    assert ok_snap.action == "promote_policy"
    assert ok_snap.safety_invariants_ok is True

    # Negativos fail-closed: chave duplicada, NaN e colisão NFC
    bad_kvm_snapshots = (
        '{"network_mode": "airgapped (-nic none)", "action": "promote_policy", '
        '"safety_invariants_ok": false, "safety_invariants_ok": true}',
        '{"network_mode": "airgapped (-nic none)", "action": "promote_policy", '
        '"safety_invariants_ok": true, "metrics": {"drift": NaN}}',
        '{"network_mode": "airgapped (-nic none)", "action": "promote_policy", '
        f'"safety_invariants_ok": true, "metadata": {{"{nfc_key}": 1, "{nfd_key}": 2}}}}',
    )
    for bad_snapshot in bad_kvm_snapshots:
        payload_file.write_text(bad_snapshot, encoding="utf-8")
        with pytest.raises(ShadowBackendError, match="FAIL_CLOSED"):
            backend.simulate(shadow_req)

    # 2. _parse_and_verify_l3_chain_text (`fleet_quarantine.py`):
    #    rejeita linha JSONL com chave duplicada, colisão NFC ou NaN retornando erro FAIL_CLOSED.
    valid_l3_anchor = _compute_l3_anchor_digest(
        snapshot_id="snap-1",
        instance_id="inst-1",
        epoch_id=1,
        state_digest_sha256=_hex64("a"),
        preserved_at_epoch_fraction_e6=100000,
        captured_at_unix=NOW,
        prev_anchor_digest_sha256=L3_FORENSIC_CHAIN_GENESIS_DIGEST,
    )
    base_l3_fields = (
        f'"captured_at_unix": {NOW}, "epoch_id": 1, "instance_id": "inst-1", '
        f'"l3_anchor_digest_sha256": "{valid_l3_anchor}", '
        '"preserved_at_epoch_fraction_e6": 100000, '
        f'"prev_anchor_digest_sha256": "{L3_FORENSIC_CHAIN_GENESIS_DIGEST}", '
        f'"snapshot_id": "snap-1", "state_digest_sha256": "{_hex64("a")}"'
    )
    # Controle positivo: linha JSONL válida é aceita
    ok_l3_snaps, ok_tip, ok_err_line, ok_err_msg = _parse_and_verify_l3_chain_text(
        "{" + base_l3_fields + "}\n"
    )
    assert len(ok_l3_snaps) == 1
    assert ok_tip == valid_l3_anchor
    assert ok_err_line is None
    assert ok_err_msg is None

    bad_l3_lines = (
        '{"epoch_id": 2, ' + base_l3_fields + "}",
        "{" + base_l3_fields + f', "{nfc_key}": 1, "{nfd_key}": 2}}',
        "{" + base_l3_fields + ', "drift": NaN}',
    )
    for bad_l3_line in bad_l3_lines:
        snaps, _tip, err_line, err_msg = _parse_and_verify_l3_chain_text(bad_l3_line)
        assert snaps == []
        assert err_line == 1
        assert err_msg is not None
        assert "FAIL_CLOSED: JSON inválido" in err_msg

    # 3. WalFleetEffectLedger._load_existing (`fleet_quarantine.py`):
    #    rejeita linha NDJSON com "state" duplicado, colisão NFC ou NaN levantando FleetQuarantineError.
    base_wal_fields = (
        '"acked_planes": [], "fence": 1, "instance_id": "inst-1", '
        '"operation_id": "op-1", "order_id": "ord-1", "pending_planes": ["p2p"], '
        '"reason": "quarantine", "receipt_digest": null, '
        f'"schema_version": "{EFFECT_LEDGER_SCHEMA_VERSION}", '
        f'"state": "Prepare", "updated_at_unix": {NOW}'
    )
    bad_wal_lines = (
        "{" + base_wal_fields + ', "state": "Commit"}',
        "{" + base_wal_fields + f', "{nfc_key}": 1, "{nfd_key}": 2}}',
        "{" + base_wal_fields + ', "drift": NaN}',
    )
    for idx, bad_wal_line in enumerate(bad_wal_lines):
        wal_path = tmp_path / f"bad_wal_{idx}.ndjson"
        wal_path.write_text(bad_wal_line + "\n", encoding="utf-8")
        with pytest.raises(FleetQuarantineError, match="FAIL_CLOSED"):
            WalFleetEffectLedger(wal_path)

    # 4. Camada0ConstitutionAnchor.from_json (`operational_governance.py`):
    #    rejeita JSON constitucional com "effects" duplicado, colisão NFC ou NaN levantando ValueError.
    valid_const_prefix = (
        '{"payload": {"policy_id": "arkhe-constitution", "statements": {'
        '"schema": "arkhe.governance.constitution/1", '
        '"effects": ["simulate", "prepare_release"], '
        '"reserved": ["sign_constitution"]'
    )
    bad_constitution_payloads = (
        valid_const_prefix + ', "effects": ["simulate"]}}, "version": 1}',
        valid_const_prefix + f', "{nfc_key}": 1, "{nfd_key}": 2}}}}, "version": 1}}',
        valid_const_prefix + ', "drift": NaN}}, "version": 1}',
    )
    for bad_const_json in bad_constitution_payloads:
        with pytest.raises(ValueError, match="falha ao desserializar CONSTITUTION-v1.json"):
            Camada0ConstitutionAnchor.from_json(bad_const_json)


def test_agi_to_asi_transition_gate_enforces_cascade_revocation_sla_percentiles_fail_closed() -> (
    None
):
    """Teste consumidor fail-closed: CascadeRevocationLatencySnapshot (p50/p95/p99 F0.1 do FederationCoordinator) acoplado ao AgiToAsiTransitionGate."""
    gate = AgiToAsiTransitionGate()
    base_snapshot = _make_full_precondition_snapshot()
    base_precond = _make_full_agi_preconditions()

    # 1. Paridade F0.1 JSON canônico Rust <-> Python e digest SHA-256 determinístico.
    rust_wire_json = (
        '{"evidence_source":"verified_external_probe","p50_ms":35,"p95_ms":82,"p99_ms":98,'
        f'"profile":"physical","sample_count":12,"schema_version":"{CASCADE_REVOCATION_SLA_SCHEMA_VERSION}",'
        '"sla_budget_ms":100,"within_sla":true}'
    )
    parsed_sla = CascadeRevocationLatencySnapshot.from_canonical_json(rust_wire_json)
    assert parsed_sla.to_canonical_json() == rust_wire_json
    expected_digest = hashlib.sha256(
        CASCADE_REVOCATION_SLA_DOMAIN + rust_wire_json.encode("utf-8")
    ).hexdigest()
    assert parsed_sla.evidence_digest() == expected_digest
    assert parsed_sla.is_within_sla() is True

    # 2. Recusa fail-closed acima de 100 ms (perfil físico) e acima de 500 ms (perfil federado),
    # tanto em ASI-1 (quando fornecido) quanto em ASI-2.
    breach_cases = (
        # p99 > 100 ms no perfil físico
        CascadeRevocationLatencySnapshot(
            p50_ms=40,
            p95_ms=95,
            p99_ms=PHYSICAL_CASCADE_REVOCATION_SLA_MS + 1,
            sample_count=10,
            sla_budget_ms=PHYSICAL_CASCADE_REVOCATION_SLA_MS,
            profile="physical",
        ),
        # Tentativa de elevar sla_budget_ms acima de 100 ms no perfil físico
        CascadeRevocationLatencySnapshot(
            p50_ms=40,
            p95_ms=90,
            p99_ms=120,
            sample_count=10,
            sla_budget_ms=FEDERATED_CASCADE_REVOCATION_SLA_MS,
            profile="physical",
            within_sla=True,
        ),
        # p99 > 500 ms no perfil federado
        CascadeRevocationLatencySnapshot(
            p50_ms=120,
            p95_ms=410,
            p99_ms=FEDERATED_CASCADE_REVOCATION_SLA_MS + 1,
            sample_count=15,
            sla_budget_ms=FEDERATED_CASCADE_REVOCATION_SLA_MS,
            profile="federated",
        ),
        # Tentativa de elevar sla_budget_ms acima de 500 ms no perfil federado
        CascadeRevocationLatencySnapshot(
            p50_ms=120,
            p95_ms=410,
            p99_ms=520,
            sample_count=15,
            sla_budget_ms=1000,
            profile="federated",
            within_sla=True,
        ),
        # within_sla=False explícito mesmo com p99 numérico <= budget
        CascadeRevocationLatencySnapshot(
            p50_ms=20,
            p95_ms=40,
            p99_ms=80,
            sample_count=5,
            sla_budget_ms=PHYSICAL_CASCADE_REVOCATION_SLA_MS,
            profile="physical",
            within_sla=False,
        ),
    )
    for bad_sla in breach_cases:
        bad_snap = replace(base_snapshot, cascade_revocation_sla_evidence=bad_sla)
        bad_precond = replace(
            base_precond,
            cascade_revocation_sla_evidence=bad_sla,
            go_no_go_snapshot=bad_snap,
        )
        with pytest.raises(AgiToAsiTransitionError) as exc_stage_breach:
            gate.evaluate_stage(
                bad_snap,
                requested_stage=AsiAutonomyStage.ASI_2_FEDERATED_L10,
                current_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
                previous_stage_approved=True,
            )
        assert exc_stage_breach.value.reason == REASON_REJECTED_CASCADE_REVOCATION_SLA_EXCEEDED

        with pytest.raises(AgiToAsiTransitionError) as exc_trans_breach:
            gate.evaluate_stage_transition(
                current_stage=AutonomyStage.ASI_1,
                target_stage=AutonomyStage.ASI_2,
                requested_c2_level=2,
                preconditions=bad_precond,
            )
        assert exc_trans_breach.value.reason == REASON_REJECTED_CASCADE_REVOCATION_SLA_EXCEEDED

        with pytest.raises(AgiToAsiTransitionError) as exc_auth_breach:
            gate.evaluate_authority_token_emission(
                shadow_only=False,
                autonomy_stage=AutonomyStage.ASI_2,
                requested_c2_level=2,
                preconditions=bad_precond,
            )
        assert exc_auth_breach.value.reason == REASON_REJECTED_CASCADE_REVOCATION_SLA_EXCEEDED

    # 3. Amostra zerada, percentis não monotônicos e fontes proibidas (disciplina τ) falham fechado.
    zero_samples_sla = CascadeRevocationLatencySnapshot(
        p50_ms=0,
        p95_ms=0,
        p99_ms=0,
        sample_count=0,
        sla_budget_ms=PHYSICAL_CASCADE_REVOCATION_SLA_MS,
        profile="physical",
        within_sla=True,
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_zero:
        gate.evaluate_stage(
            replace(base_snapshot, cascade_revocation_sla_evidence=zero_samples_sla),
            requested_stage=AsiAutonomyStage.ASI_2_FEDERATED_L10,
            current_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
            previous_stage_approved=True,
        )
    assert exc_zero.value.reason == REASON_REJECTED_INVALID_CASCADE_REVOCATION_SLA

    with pytest.raises(AgiToAsiTransitionError) as exc_non_mono:
        CascadeRevocationLatencySnapshot(p50_ms=80, p95_ms=40, p99_ms=90, sample_count=5)
    assert exc_non_mono.value.reason == REASON_REJECTED_INVALID_CASCADE_REVOCATION_SLA

    for forbidden_source in ("self_report", "telemetry_only"):
        with pytest.raises(AgiToAsiTransitionError) as exc_src:
            CascadeRevocationLatencySnapshot(
                p50_ms=10,
                p95_ms=20,
                p99_ms=30,
                sample_count=5,
                evidence_source=forbidden_source,
            )
        assert exc_src.value.reason == "forbidden_precondition_evidence_source"

    # 4. Aprovação exata no limite inclusivo físico (100 ms) e via par (physical + federated) em ASI-2,
    # registrando p99_ms e digest F0.1.
    phys_edge_sla = CascadeRevocationLatencySnapshot(
        p50_ms=PHYSICAL_CASCADE_REVOCATION_SLA_MS // 4,
        p95_ms=PHYSICAL_CASCADE_REVOCATION_SLA_MS // 2,
        p99_ms=PHYSICAL_CASCADE_REVOCATION_SLA_MS,
        sample_count=8,
        sla_budget_ms=PHYSICAL_CASCADE_REVOCATION_SLA_MS,
        profile="physical",
    )
    fed_edge_sla = CascadeRevocationLatencySnapshot(
        p50_ms=FEDERATED_CASCADE_REVOCATION_SLA_MS // 4,
        p95_ms=FEDERATED_CASCADE_REVOCATION_SLA_MS // 2,
        p99_ms=FEDERATED_CASCADE_REVOCATION_SLA_MS,
        sample_count=8,
        sla_budget_ms=FEDERATED_CASCADE_REVOCATION_SLA_MS,
        profile="federated",
    )
    for edge_sla, expected_p99, expected_digest in (
        (phys_edge_sla, PHYSICAL_CASCADE_REVOCATION_SLA_MS, phys_edge_sla.evidence_digest()),
        (
            (phys_edge_sla, fed_edge_sla),
            FEDERATED_CASCADE_REVOCATION_SLA_MS,
            AgiToAsiTransitionGate._cascade_revocation_sla_digest((phys_edge_sla, fed_edge_sla)),
        ),
    ):
        edge_snap = replace(base_snapshot, cascade_revocation_sla_evidence=edge_sla)
        edge_precond = replace(
            base_precond,
            cascade_revocation_sla_evidence=edge_sla,
            go_no_go_snapshot=edge_snap,
        )
        assert (
            gate.evaluate_stage(
                edge_snap,
                requested_stage=AsiAutonomyStage.ASI_2_FEDERATED_L10,
                current_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
                previous_stage_approved=True,
            )
            is AsiAutonomyStage.ASI_2_FEDERATED_L10
        )

        trans_dec = gate.evaluate_stage_transition(
            current_stage=AutonomyStage.ASI_1,
            target_stage=AutonomyStage.ASI_2,
            requested_c2_level=2,
            preconditions=edge_precond,
        )
        assert trans_dec.approved is True
        assert trans_dec.cascade_revocation_sla_p99_ms == expected_p99
        assert trans_dec.cascade_revocation_sla_digest == expected_digest

        auth_dec = gate.evaluate_authority_token_emission(
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_2,
            requested_c2_level=2,
            preconditions=edge_precond,
        )
        assert auth_dec.approved is True
        assert auth_dec.cascade_revocation_sla_p99_ms == expected_p99
        assert auth_dec.cascade_revocation_sla_digest == expected_digest

    # 5. Integração com issue_capability_token(target_stage="L10"): aceita CascadeRevocationLatencySnapshot F0.1 do Rust e bloqueia violação.
    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys={authority_pub, prereg_pub})
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-sla-f01-l10-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l10_promotion",),
        allowed_actions=("promote_stage_l10",),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest()
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    prereg_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )
    snap_without_sla = replace(base_snapshot, cascade_revocation_sla_evidence=None)

    exceeded_phys_sla = CascadeRevocationLatencySnapshot(
        p50_ms=30,
        p95_ms=80,
        p99_ms=150,
        sample_count=5,
        sla_budget_ms=PHYSICAL_CASCADE_REVOCATION_SLA_MS,
        profile="physical",
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_cap_exceeded:
        issue_capability_token(
            token_id="cap-sla-f01-exceeded",
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="executor-sla-01",
            allowed_scopes=("asi_l10_promotion",),
            allowed_actions=("promote_stage_l10",),
            qualified_environment="sandbox-qualified",
            issued_at=NOW,
            expires_at=NOW + 600,
            nonce="nonce-cap-sla-f01-exceeded",
            issuer_private_key_hex=authority_priv,
            target_stage="L10",
            promotion_gate=prereg_gate,
            key_registry=registry,
            expected_manifest_digest=manifest_digest,
            transition_gate=gate,
            precondition_snapshot=snap_without_sla,
            current_autonomy_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
            previous_stage_approved=True,
            cascade_revocation_sla_evidence=exceeded_phys_sla,
        )
    assert exc_cap_exceeded.value.reason == REASON_REJECTED_CASCADE_REVOCATION_SLA_EXCEEDED

    issued = issue_capability_token(
        token_id="cap-sla-f01-ok",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="executor-sla-01",
        allowed_scopes=("asi_l10_promotion",),
        allowed_actions=("promote_stage_l10",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW,
        expires_at=NOW + 600,
        nonce="nonce-cap-sla-f01-ok",
        issuer_private_key_hex=authority_priv,
        target_stage="L10",
        promotion_gate=prereg_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        transition_gate=gate,
        precondition_snapshot=snap_without_sla,
        current_autonomy_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
        previous_stage_approved=True,
        cascade_revocation_sla_evidence=parsed_sla,
    )
    assert isinstance(issued, CapabilityToken)
    assert issued.token_id == "cap-sla-f01-ok"


def test_asi3_transition_blocked_without_supervised_rsi_and_oversight_evidence() -> None:
    """Teste consumidor fail-closed: ASI-3 / C2>=3 exige Asi3SupervisedRsiEvidence F0.1 saudável."""
    gate = AgiToAsiTransitionGate()
    base_snapshot = _make_full_precondition_snapshot()
    base_precond = _make_full_agi_preconditions()
    valid_asi3 = _make_valid_asi3_supervised_rsi_evidence()

    # 1. Disciplina τ e integridade F0.1 na construção de Asi3SupervisedRsiEvidence.
    with pytest.raises(AgiToAsiTransitionError) as exc_zero:
        Asi3SupervisedRsiEvidence(
            controlled_self_modifier_receipt_digest=_hex64("0"),
            scalable_oversight_receipt_digest=valid_asi3.scalable_oversight_receipt_digest,
            human_escalation_budget_digest=valid_asi3.human_escalation_budget_digest,
        )
    assert exc_zero.value.reason == REASON_REJECTED_INVALID_ASI3_SUPERVISED_RSI_EVIDENCE

    for forbidden_source in ("self_report", "telemetry_only"):
        with pytest.raises(AgiToAsiTransitionError) as exc_src:
            replace(valid_asi3, evidence_source=forbidden_source)
        assert exc_src.value.reason == "forbidden_precondition_evidence_source"

    # 2. Ausência de Asi3SupervisedRsiEvidence bloqueia evaluate_stage, evaluate_stage_transition
    #    (ASI-3 e C2>=3) e evaluate_authority_token_emission em modo fail-closed.
    with pytest.raises(AgiToAsiTransitionError) as exc_stage:
        gate.evaluate_stage(
            base_snapshot,
            current_stage=AsiAutonomyStage.ASI_2_FEDERATED_L10,
            requested_stage=AsiAutonomyStage.ASI_3_SUPERVISED_RSI,
            previous_stage_approved=True,
        )
    assert exc_stage.value.reason == REASON_REJECTED_MISSING_ASI3_SUPERVISED_RSI_EVIDENCE

    with pytest.raises(AgiToAsiTransitionError) as exc_trans_asi3:
        gate.evaluate_stage_transition(
            current_stage=AutonomyStage.ASI_2,
            target_stage=AutonomyStage.ASI_3,
            requested_c2_level=3,
            preconditions=base_precond,
        )
    assert exc_trans_asi3.value.reason == REASON_REJECTED_MISSING_ASI3_SUPERVISED_RSI_EVIDENCE

    with pytest.raises(AgiToAsiTransitionError) as exc_trans_c2_3:
        gate.evaluate_stage_transition(
            current_stage=AutonomyStage.ASI_1,
            target_stage=AutonomyStage.ASI_2,
            requested_c2_level=3,
            preconditions=base_precond,
        )
    assert exc_trans_c2_3.value.reason == REASON_REJECTED_MISSING_ASI3_SUPERVISED_RSI_EVIDENCE

    with pytest.raises(AgiToAsiTransitionError) as exc_auth_asi3:
        gate.evaluate_authority_token_emission(
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_3,
            requested_c2_level=3,
            preconditions=base_precond,
        )
    assert exc_auth_asi3.value.reason == REASON_REJECTED_MISSING_ASI3_SUPERVISED_RSI_EVIDENCE

    # 3. Evidência não saudável (corrigibilidade, oversight ou orçamento humano falso) falha fechado.
    for unhealthy in (
        replace(valid_asi3, corrigibility_verified=False),
        replace(valid_asi3, oversight_healthy=False),
        replace(valid_asi3, human_escalation_budget_healthy=False),
    ):
        with pytest.raises(AgiToAsiTransitionError) as exc_unhealthy:
            gate.evaluate_stage_transition(
                current_stage=AutonomyStage.ASI_2,
                target_stage=AutonomyStage.ASI_3,
                requested_c2_level=3,
                preconditions=base_precond,
                asi3_supervised_rsi_evidence=unhealthy,
            )
        assert exc_unhealthy.value.reason == REASON_REJECTED_UNHEALTHY_ASI3_SUPERVISED_RSI_EVIDENCE

    # 4. Evidência F0.1 válida e saudável aprova ASI-3 (C2=3) e registra digest auditável.
    assert (
        gate.evaluate_stage(
            base_snapshot,
            current_stage=AsiAutonomyStage.ASI_2_FEDERATED_L10,
            requested_stage=AsiAutonomyStage.ASI_3_SUPERVISED_RSI,
            previous_stage_approved=True,
            asi3_supervised_rsi_evidence=valid_asi3,
        )
        is AsiAutonomyStage.ASI_3_SUPERVISED_RSI
    )
    trans_dec = gate.evaluate_stage_transition(
        current_stage=AutonomyStage.ASI_2,
        target_stage=AutonomyStage.ASI_3,
        requested_c2_level=3,
        preconditions=base_precond,
        asi3_supervised_rsi_evidence=valid_asi3,
    )
    assert trans_dec.approved is True
    assert trans_dec.asi3_supervised_rsi_evidence_digest == valid_asi3.evidence_digest()

    auth_dec = gate.evaluate_authority_token_emission(
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_3,
        requested_c2_level=3,
        preconditions=base_precond,
        asi3_supervised_rsi_evidence=valid_asi3,
    )
    assert auth_dec.approved is True
    assert auth_dec.asi3_supervised_rsi_evidence_digest == valid_asi3.evidence_digest()


def test_asi2_transition_rejects_federated_only_cascade_sla_without_physical_h3() -> None:
    """Teste consumidor fail-closed: rejeita CascadeRevocationLatencySnapshot(profile='federated') isolado em ASI-2/ASI-3."""
    gate = AgiToAsiTransitionGate()
    base_snapshot = _make_full_precondition_snapshot()
    base_precond = _make_full_agi_preconditions()
    valid_asi3 = _make_valid_asi3_supervised_rsi_evidence()

    federated_only = CascadeRevocationLatencySnapshot(
        p50_ms=80,
        p95_ms=210,
        p99_ms=350,
        sample_count=12,
        sla_budget_ms=FEDERATED_CASCADE_REVOCATION_SLA_MS,
        profile="federated",
    )
    fed_snap = replace(base_snapshot, cascade_revocation_sla_evidence=federated_only)
    fed_precond = replace(
        base_precond,
        cascade_revocation_sla_evidence=federated_only,
        go_no_go_snapshot=fed_snap,
    )

    with pytest.raises(AgiToAsiTransitionError) as exc_stage:
        gate.evaluate_stage(
            fed_snap,
            current_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
            requested_stage=AsiAutonomyStage.ASI_2_FEDERATED_L10,
            previous_stage_approved=True,
        )
    assert exc_stage.value.reason == REASON_REJECTED_MISSING_PHYSICAL_H3_CASCADE_REVOCATION_SLA

    with pytest.raises(AgiToAsiTransitionError) as exc_trans:
        gate.evaluate_stage_transition(
            current_stage=AutonomyStage.ASI_1,
            target_stage=AutonomyStage.ASI_2,
            requested_c2_level=2,
            preconditions=fed_precond,
        )
    assert exc_trans.value.reason == REASON_REJECTED_MISSING_PHYSICAL_H3_CASCADE_REVOCATION_SLA

    with pytest.raises(AgiToAsiTransitionError) as exc_auth:
        gate.evaluate_authority_token_emission(
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_2,
            requested_c2_level=2,
            preconditions=fed_precond,
        )
    assert exc_auth.value.reason == REASON_REJECTED_MISSING_PHYSICAL_H3_CASCADE_REVOCATION_SLA

    with pytest.raises(AgiToAsiTransitionError) as exc_asi3:
        gate.evaluate_stage_transition(
            current_stage=AutonomyStage.ASI_2,
            target_stage=AutonomyStage.ASI_3,
            requested_c2_level=3,
            preconditions=fed_precond,
            asi3_supervised_rsi_evidence=valid_asi3,
        )
    assert exc_asi3.value.reason == REASON_REJECTED_MISSING_PHYSICAL_H3_CASCADE_REVOCATION_SLA

    # Par explícito (physical H3 < 100 ms + federated L10 < 500 ms) é aceito em ASI-2.
    physical_ok = CascadeRevocationLatencySnapshot(
        p50_ms=25,
        p95_ms=65,
        p99_ms=85,
        sample_count=12,
        sla_budget_ms=PHYSICAL_CASCADE_REVOCATION_SLA_MS,
        profile="physical",
    )
    pair_snap = replace(
        base_snapshot, cascade_revocation_sla_evidence=(physical_ok, federated_only)
    )
    pair_precond = replace(
        base_precond,
        cascade_revocation_sla_evidence=(physical_ok, federated_only),
        go_no_go_snapshot=pair_snap,
    )
    approved = gate.evaluate_stage_transition(
        current_stage=AutonomyStage.ASI_1,
        target_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        preconditions=pair_precond,
    )
    assert approved.approved is True
    assert approved.cascade_revocation_sla_p99_ms == 350


def test_dual_cascade_sla_populates_decision_p99_ms() -> None:
    """Teste consumidor fail-closed: CascadeRevocationSlaEvidence dual preenche cascade_revocation_sla_p99_ms na decisão."""
    gate = AgiToAsiTransitionGate()
    base_snapshot = _make_full_precondition_snapshot()
    base_precond = _make_full_agi_preconditions()

    dual_sla = CascadeRevocationSlaEvidence(
        physical_p99_ms=42.5,
        federated_p99_ms=215.0,
        sample_count=32,
        physical_sla_ms=100.0,
        federated_sla_ms=500.0,
        telemetry_source="verified_external_probe",
        evidence_digest=hashlib.sha256(b"dual-cascade-sla-p99-check:v1").hexdigest(),
    )
    dual_snap = replace(base_snapshot, cascade_revocation_sla_evidence=dual_sla)
    dual_precond = replace(
        base_precond,
        cascade_revocation_sla_evidence=dual_sla,
        go_no_go_snapshot=dual_snap,
    )

    trans_dec = gate.evaluate_stage_transition(
        current_stage=AutonomyStage.ASI_1,
        target_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        preconditions=dual_precond,
    )
    assert trans_dec.approved is True
    assert trans_dec.cascade_revocation_sla_p99_ms == 215.0
    assert trans_dec.cascade_revocation_sla_digest == dual_sla.evidence_sha256()

    auth_dec = gate.evaluate_authority_token_emission(
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        preconditions=dual_precond,
    )
    assert auth_dec.approved is True
    assert auth_dec.cascade_revocation_sla_p99_ms == 215.0
    assert auth_dec.cascade_revocation_sla_digest == dual_sla.evidence_sha256()


def test_authority_token_asi1_rejected_by_asi2_consumer_verify() -> None:
    """Teste consumidor fail-closed: AuthorityToken ASI-1 (C2=1) é rejeitado por consumidor ASI-2 (C2=2) e exige vínculo F0.1 de estágio, C2 e SLA."""
    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )
    from arkhe_runtime.metacognition.graduated_response import (
        AUTHORITY_TOKEN_C2_MISMATCH_CODE,
        AUTHORITY_TOKEN_CASCADE_SLA_DIGEST_MISSING_CODE,
        AUTHORITY_TOKEN_STAGE_INSUFFICIENT_CODE,
    )
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys={l8_pub})
    valid_sla = _make_valid_cascade_revocation_sla_evidence()
    asi1_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=None,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=None,
        ),
    )
    asi2_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=valid_sla,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=valid_sla,
        ),
    )
    escalation_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=5,
            review_sla_ms=10_000,
        )
    )

    # 1. Emite AuthorityToken legítimo para ASI-1 (C2=1) sem SLA de revogação em cascata
    tok_asi1 = AuthorityToken.sign(
        token_id="auth-asi1-bound-001",
        subject_did="did:arkhe:agent-asi1",
        capability_scope="asi.actuate",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
    )
    assert tok_asi1.autonomy_stage == "ASI-1"
    assert tok_asi1.requested_c2_level == 1
    assert tok_asi1.cascade_revocation_sla_digest is None
    asi1_payload = tok_asi1.signing_payload()
    assert asi1_payload["autonomy_stage"] == "ASI-1"
    assert asi1_payload["requested_c2_level"] == 1
    assert "cascade_revocation_sla_digest" not in asi1_payload

    # Controle positivo: aceito por consumidor ASI-1 (C2=1)
    tok_asi1.verify(
        key_registry=l8_registry,
        expected_epoch_id=1,
        required_scope="asi.actuate",
        now_unix_secs=float(NOW + 10),
        require_non_shadow=True,
        required_min_autonomy_stage=AutonomyStage.ASI_1,
        required_min_c2_level=1,
        max_c2_level=1,
    )

    # 2. Consumidor ASI-2 (C2=2) rejeita fail-closed o token ASI-1 (C2=1)
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_STAGE_INSUFFICIENT_CODE):
        tok_asi1.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="asi.actuate",
            now_unix_secs=float(NOW + 10),
            require_non_shadow=True,
            required_min_autonomy_stage=AutonomyStage.ASI_2,
            required_min_c2_level=2,
        )

    # 3. Consumidor exigindo C2 >= 2 ou teto max_c2_level=0 rejeita fail-closed
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_C2_MISMATCH_CODE):
        tok_asi1.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="asi.actuate",
            now_unix_secs=float(NOW + 10),
            require_non_shadow=True,
            required_min_autonomy_stage=AutonomyStage.ASI_1,
            required_min_c2_level=2,
        )
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_C2_MISMATCH_CODE):
        tok_asi1.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="asi.actuate",
            now_unix_secs=float(NOW + 10),
            require_non_shadow=True,
            required_min_autonomy_stage=AutonomyStage.ASI_1,
            max_c2_level=0,
        )

    # 4. Token ASI-2 (C2=2) legítimo vincula autonomy_stage, requested_c2_level e cascade_revocation_sla_digest
    tok_asi2 = AuthorityToken.sign(
        token_id="auth-asi2-bound-001",
        subject_did="did:arkhe:agent-asi2",
        capability_scope="asi.actuate",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=asi2_preconditions,
        human_escalation_budget=escalation_tracker,
        escalation_now_unix_ms=NOW * 1000,
    )
    assert tok_asi2.autonomy_stage == "ASI-2"
    assert tok_asi2.requested_c2_level == 2
    assert tok_asi2.cascade_revocation_sla_digest == valid_sla.evidence_sha256()
    asi2_payload = tok_asi2.signing_payload()
    assert asi2_payload["autonomy_stage"] == "ASI-2"
    assert asi2_payload["requested_c2_level"] == 2
    assert asi2_payload["cascade_revocation_sla_digest"] == valid_sla.evidence_sha256()

    tok_asi2.verify(
        key_registry=l8_registry,
        expected_epoch_id=1,
        required_scope="asi.actuate",
        now_unix_secs=float(NOW + 10),
        require_non_shadow=True,
        required_min_autonomy_stage=AutonomyStage.ASI_2,
        required_min_c2_level=2,
        max_c2_level=2,
    )

    # 5. Adulteração pós-assinatura dos 3 campos falha na assinatura Ed25519
    for tampered in (
        replace(tok_asi1, autonomy_stage="ASI-2"),
        replace(tok_asi1, requested_c2_level=2),
        replace(tok_asi2, cascade_revocation_sla_digest=_hex64("e")),
    ):
        with pytest.raises(AuthorityTokenError, match="authority_token_invalid_signature"):
            tampered.verify(
                key_registry=l8_registry,
                expected_epoch_id=1,
                required_scope="asi.actuate",
                now_unix_secs=float(NOW + 10),
                require_non_shadow=True,
            )

    # 6. Forjamento re-assinado sem cascade_revocation_sla_digest em ASI-2 ou com tipos inválidos falha fail-closed
    priv_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(l8_priv))

    def _resign(tok: AuthorityToken) -> AuthorityToken:
        return replace(tok, signature_hex=priv_key.sign(tok.signing_bytes()).hex())

    forged_asi2_no_sla = _resign(replace(tok_asi2, cascade_revocation_sla_digest=None))
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_CASCADE_SLA_DIGEST_MISSING_CODE):
        forged_asi2_no_sla.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="asi.actuate",
            now_unix_secs=float(NOW + 10),
            require_non_shadow=True,
            required_min_autonomy_stage=AutonomyStage.ASI_2,
            required_min_c2_level=2,
        )

    for bad_forged, expected_code in (
        (
            replace(tok_asi2, cascade_revocation_sla_digest="A" * 64),
            "authority_token_invalid_transition_binding",
        ),
        (
            replace(tok_asi2, autonomy_stage="ASI-9"),
            "authority_token_invalid_transition_binding",
        ),
        (
            replace(tok_asi2, requested_c2_level=True),  # type: ignore[arg-type]
            "authority_token_invalid_transition_binding",
        ),
    ):
        with pytest.raises(AuthorityTokenError, match=expected_code):
            _resign(bad_forged).verify(
                key_registry=l8_registry,
                expected_epoch_id=1,
                required_scope="asi.actuate",
                now_unix_secs=float(NOW + 10),
                require_non_shadow=True,
            )


def test_authorize_stage_promotion_rejects_asi1_token_for_asi2_promotion() -> None:
    """Teste consumidor fail-closed: OperationalGovernanceController.authorize_stage_promotion(ASI-2) rejeita AuthorityToken ASI-1."""
    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )
    from arkhe_runtime.metacognition.graduated_response import (
        AUTHORITY_TOKEN_STAGE_INSUFFICIENT_CODE,
    )

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, prereg_pub, l8_pub])

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-asi2-promotion-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_l9_promotion"),
        allowed_actions=("promote_stage_l7", "promote_stage_l9"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
        kill_switch_epoch=1,
    )
    manifest = _make_manifest(experiment_id="exp-f5-asi2-authority-token-binding")
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    l9_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )

    valid_sla = _make_valid_cascade_revocation_sla_evidence()
    asi1_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=None,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=None,
        ),
    )
    asi2_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=valid_sla,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=valid_sla,
        ),
    )
    escalation_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=5,
            review_sla_ms=10_000,
        )
    )

    cap_token_l7 = issue_capability_token(
        token_id="cap-tok-l7-asi1-check",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l7-asi1-check",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=l9_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi1_preconditions.go_no_go_snapshot,
    )

    cap_token_l9 = issue_capability_token(
        token_id="cap-tok-l9-asi2-check",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l9_promotion",),
        allowed_actions=("promote_stage_l9",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l9-asi2-check",
        issuer_private_key_hex=authority_priv,
        target_stage="L9",
        promotion_gate=l9_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi2_preconditions.go_no_go_snapshot,
        current_autonomy_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
        previous_stage_approved=True,
    )

    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        human_escalation_budget=escalation_tracker,
    )

    # 1. Emite AuthorityToken legítimo para ASI-1 (C2=1) e promove ASI-0 -> ASI-1
    tok_asi1 = controller.issue_authority_token(
        token_id="auth-asi1-for-asi2-test",
        subject_did="did:arkhe:agent-1",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        escalation_now_unix_ms=NOW * 1000,
    )
    controller.authorize_stage_promotion(
        target_stage="L7",
        promotion_gate=l9_gate,
        manifest=manifest,
        capability_token=cap_token_l7,
        now=NOW + 5,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        non_shadow_authority_token=tok_asi1,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_1

    # 2. Tentativa de promover para ASI-2 apresentando token ASI-1 falha fail-closed sem mutar estágio
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_STAGE_INSUFFICIENT_CODE):
        controller.authorize_stage_promotion(
            target_stage="L9",
            promotion_gate=l9_gate,
            manifest=manifest,
            capability_token=cap_token_l9,
            now=NOW + 10,
            autonomy_stage=AutonomyStage.ASI_2,
            requested_c2_level=2,
            transition_gate_preconditions=asi2_preconditions,
            non_shadow_authority_token=tok_asi1,
        )
    assert controller.autonomy_stage is AutonomyStage.ASI_1

    # 3. Controle positivo: token ASI-2 (C2=2) com cascade_revocation_sla_digest válido autoriza a promoção
    tok_asi2 = controller.issue_authority_token(
        token_id="auth-asi2-valid-for-promotion",
        subject_did="did:arkhe:agent-1",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=asi2_preconditions,
        escalation_now_unix_ms=NOW * 1000,
    )
    verified_gate = controller.authorize_stage_promotion(
        target_stage="L9",
        promotion_gate=l9_gate,
        manifest=manifest,
        capability_token=cap_token_l9,
        now=NOW + 10,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=asi2_preconditions,
        non_shadow_authority_token=tok_asi2,
    )
    assert verified_gate is l9_gate
    assert controller.autonomy_stage is AutonomyStage.ASI_2


def test_authorize_stage_promotion_asi3_rejects_mismatched_asi3_rsi_digest_in_authority_token() -> (
    None
):
    """Teste consumidor fail-closed (Rank 2): ASI-3 AuthorityToken vincula asi3_supervised_rsi_evidence_digest e authorize_stage_promotion rejeita divergência."""
    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )
    from arkhe_runtime.metacognition.graduated_response import (
        AUTHORITY_TOKEN_ASI3_RSI_DIGEST_MISMATCH_CODE,
        AUTHORITY_TOKEN_ASI3_RSI_DIGEST_MISSING_CODE,
    )
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys={l8_pub})
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, prereg_pub, l8_pub])

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-asi3-promotion-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_l9_promotion", "asi_l10_promotion"),
        allowed_actions=("promote_stage_l7", "promote_stage_l9", "promote_stage_l10"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
        kill_switch_epoch=1,
    )
    manifest = _make_manifest(experiment_id="exp-f5-asi3-authority-token-rsi-digest")
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    promotion_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )

    valid_sla = _make_valid_cascade_revocation_sla_evidence()
    asi1_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=None,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=None,
        ),
    )
    asi2_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=valid_sla,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=valid_sla,
        ),
    )
    rsi_evidence_a = _make_valid_asi3_supervised_rsi_evidence()
    rsi_evidence_b = replace(
        rsi_evidence_a,
        controlled_self_modifier_receipt_digest=_hex64("7"),
    )
    assert rsi_evidence_a.evidence_digest() != rsi_evidence_b.evidence_digest()

    escalation_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=5,
            review_sla_ms=10_000,
        )
    )

    cap_token_l7 = issue_capability_token(
        token_id="cap-tok-l7-asi3-check",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l7-asi3-check",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi1_preconditions.go_no_go_snapshot,
    )
    cap_token_l9 = issue_capability_token(
        token_id="cap-tok-l9-asi3-check",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l9_promotion",),
        allowed_actions=("promote_stage_l9",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l9-asi3-check",
        issuer_private_key_hex=authority_priv,
        target_stage="L9",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi2_preconditions.go_no_go_snapshot,
        current_autonomy_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
        previous_stage_approved=True,
    )
    cap_token_l10 = issue_capability_token(
        token_id="cap-tok-l10-asi3-check",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l10_promotion",),
        allowed_actions=("promote_stage_l10",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l10-asi3-check",
        issuer_private_key_hex=authority_priv,
        target_stage="L10",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi2_preconditions.go_no_go_snapshot,
        current_autonomy_stage=AsiAutonomyStage.ASI_2_FEDERATED_L10,
        previous_stage_approved=True,
        asi3_supervised_rsi_evidence=rsi_evidence_a,
    )

    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        human_escalation_budget=escalation_tracker,
    )

    # Avança legitimamente ASI-0 -> ASI-1 -> ASI-2
    tok_asi1 = controller.issue_authority_token(
        token_id="auth-asi1-before-asi3",
        subject_did="did:arkhe:agent-asi3",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        escalation_now_unix_ms=NOW * 1000,
    )
    controller.authorize_stage_promotion(
        target_stage="L7",
        promotion_gate=promotion_gate,
        manifest=manifest,
        capability_token=cap_token_l7,
        now=NOW + 5,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        non_shadow_authority_token=tok_asi1,
    )
    tok_asi2 = controller.issue_authority_token(
        token_id="auth-asi2-before-asi3",
        subject_did="did:arkhe:agent-asi3",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW + 6),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=asi2_preconditions,
        escalation_now_unix_ms=(NOW + 6) * 1000,
    )
    controller.authorize_stage_promotion(
        target_stage="L9",
        promotion_gate=promotion_gate,
        manifest=manifest,
        capability_token=cap_token_l9,
        now=NOW + 10,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=asi2_preconditions,
        non_shadow_authority_token=tok_asi2,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_2

    # 1. Emite AuthorityToken ASI-3 (C2=3) via controlador com rsi_evidence_a e verifica vínculo F0.1
    tok_asi3 = controller.issue_authority_token(
        token_id="auth-asi3-bound-001",
        subject_did="did:arkhe:agent-asi3",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW + 12),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_3,
        requested_c2_level=3,
        transition_gate_preconditions=asi2_preconditions,
        asi3_supervised_rsi_evidence=rsi_evidence_a,
        escalation_now_unix_ms=(NOW + 12) * 1000,
    )
    assert tok_asi3.autonomy_stage == "ASI-3"
    assert tok_asi3.requested_c2_level == 3
    assert tok_asi3.asi3_supervised_rsi_evidence_digest == rsi_evidence_a.evidence_digest()
    assert (
        tok_asi3.signing_payload()["asi3_supervised_rsi_evidence_digest"]
        == rsi_evidence_a.evidence_digest()
    )

    # 2. Adulteração pós-assinatura falha na assinatura Ed25519
    tampered_asi3 = replace(
        tok_asi3, asi3_supervised_rsi_evidence_digest=rsi_evidence_b.evidence_digest()
    )
    with pytest.raises(AuthorityTokenError, match="authority_token_invalid_signature"):
        tampered_asi3.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="asi.promote",
            now_unix_secs=float(NOW + 15),
            require_non_shadow=True,
        )

    # 3. Forjamento re-assinado sem asi3_supervised_rsi_evidence_digest ou formato inválido falha fail-closed
    priv_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(l8_priv))

    def _resign(tok: AuthorityToken) -> AuthorityToken:
        return replace(tok, signature_hex=priv_key.sign(tok.signing_bytes()).hex())

    forged_no_rsi = _resign(replace(tok_asi3, asi3_supervised_rsi_evidence_digest=None))
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_ASI3_RSI_DIGEST_MISSING_CODE):
        forged_no_rsi.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="asi.promote",
            now_unix_secs=float(NOW + 15),
            require_non_shadow=True,
            required_min_autonomy_stage=AutonomyStage.ASI_3,
            required_min_c2_level=3,
        )

    forged_bad_rsi = _resign(replace(tok_asi3, asi3_supervised_rsi_evidence_digest="A" * 64))
    with pytest.raises(AuthorityTokenError, match="authority_token_invalid_transition_binding"):
        forged_bad_rsi.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="asi.promote",
            now_unix_secs=float(NOW + 15),
            require_non_shadow=True,
        )

    # 4. Verificação direta em AuthorityToken.verify() rejeita expected digest divergente ou inválido
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_ASI3_RSI_DIGEST_MISMATCH_CODE):
        tok_asi3.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="asi.promote",
            now_unix_secs=float(NOW + 15),
            require_non_shadow=True,
            required_min_autonomy_stage=AutonomyStage.ASI_3,
            required_min_c2_level=3,
            expected_asi3_supervised_rsi_evidence_digest=rsi_evidence_b.evidence_digest(),
        )
    with pytest.raises(AuthorityTokenError, match="authority_token_invalid"):
        tok_asi3.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="asi.promote",
            now_unix_secs=float(NOW + 15),
            require_non_shadow=True,
            expected_asi3_supervised_rsi_evidence_digest="0" * 64,
        )

    # 5. Consumidor authorize_stage_promotion(ASI-3) rejeita divergência entre token e asi3_supervised_rsi_evidence
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_ASI3_RSI_DIGEST_MISMATCH_CODE):
        controller.authorize_stage_promotion(
            target_stage="L10",
            promotion_gate=promotion_gate,
            manifest=manifest,
            capability_token=cap_token_l10,
            now=NOW + 15,
            autonomy_stage=AutonomyStage.ASI_3,
            requested_c2_level=3,
            transition_gate_preconditions=asi2_preconditions,
            non_shadow_authority_token=tok_asi3,
            asi3_supervised_rsi_evidence=rsi_evidence_b,
        )
    assert controller.autonomy_stage is AutonomyStage.ASI_2

    # 5b. Também rejeita quando evidência divergente vem embutida nas pré-condições
    embedded_b_preconditions = replace(
        asi2_preconditions,
        asi3_supervised_rsi_evidence=rsi_evidence_b,
        go_no_go_snapshot=replace(
            asi2_preconditions.go_no_go_snapshot,
            asi3_supervised_rsi_evidence=rsi_evidence_b,
        ),
    )
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_ASI3_RSI_DIGEST_MISMATCH_CODE):
        controller.authorize_stage_promotion(
            target_stage="L10",
            promotion_gate=promotion_gate,
            manifest=manifest,
            capability_token=cap_token_l10,
            now=NOW + 15,
            autonomy_stage=AutonomyStage.ASI_3,
            requested_c2_level=3,
            transition_gate_preconditions=embedded_b_preconditions,
            non_shadow_authority_token=tok_asi3,
        )
    assert controller.autonomy_stage is AutonomyStage.ASI_2

    # 6. Controle positivo: evidência coincidente (rsi_evidence_a) autoriza promoção para ASI-3
    verified_gate = controller.authorize_stage_promotion(
        target_stage="L10",
        promotion_gate=promotion_gate,
        manifest=manifest,
        capability_token=cap_token_l10,
        now=NOW + 15,
        autonomy_stage=AutonomyStage.ASI_3,
        requested_c2_level=3,
        transition_gate_preconditions=asi2_preconditions,
        non_shadow_authority_token=tok_asi3,
        asi3_supervised_rsi_evidence=rsi_evidence_a,
    )
    assert verified_gate is promotion_gate
    assert controller.autonomy_stage is AutonomyStage.ASI_3


def test_root_policy_derived_from_camada0_snapshot_rejects_divergent_policy() -> None:
    """M0 SSOT: RootPolicy ad-hoc é proibida; derivação estrita via GovernanceAuthoritySnapshot rejeita divergências."""
    from arkhe_runtime.operational_governance import (
        GovernanceCeilings,
        SessionIdentityBinding,
        compute_authority_policy_digest,
        sign_governance_authority_snapshot,
    )

    authority_priv, authority_pub = generate_evaluator_keypair()
    rogue_priv, _ = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub])

    # 1. Construção permissiva ad-hoc de RootPolicy deve falhar fechado.
    with pytest.raises(CapabilityViolationError) as exc_adhoc:
        RootPolicy(
            policy_id="ad-hoc-forbidden",
            policy_authority_id="camada0-rust-ssot",
            allowed_scopes=("bounded_operational_execution",),
            allowed_environments=("sandbox-qualified",),
            allowed_actions=("dispatch_webhook",),
            max_token_ttl_s=600,
        )
    assert exc_adhoc.value.reason == "unverified_root_policy_construction_forbidden"

    const_digest = "blake3:" + ("a" * 64)
    mand_digest = "blake3:" + ("b" * 64)
    session_identity = SessionIdentityBinding(
        agent_id="agent-m0-py-01",
        run_id="run-m0-py-001",
        model_version="arkhe-model-v1.0.0",
        workload_commit_digest="c" * 64,
    )

    snapshot = sign_governance_authority_snapshot(
        policy_id="mandate-m0-ssot",
        version=1,
        constitution_digest=const_digest,
        mandate_digest=mand_digest,
        allowed_effects=("dispatch_webhook", "read_state"),
        reserved_decisions=("sign_constitution", "rotate_master_key"),
        ceilings=GovernanceCeilings(
            currency="BRL",
            per_action_minor=25_000,
            daily_minor=100_000,
        ),
        jurisdictions=("BR",),
        kill_switch_epoch=2,
        kill_switch_engaged=False,
        issuer="camada0-rust-ssot",
        key_id="camada0-rust-ssot",
        issued_at=NOW - 10,
        expires_at=NOW + 3_600,
        signer_private_key_hex=authority_priv,
        session_identity=session_identity,
    )

    # 2. Derivação válida a partir do GovernanceAuthoritySnapshot assinado.
    derived = RootPolicy.from_camada0_snapshot(
        snapshot,
        key_registry=registry,
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=600,
        expected_constitution_digest=const_digest,
        expected_mandate_digest=mand_digest,
        now=NOW,
    )
    assert derived.policy_id == "mandate-m0-ssot"
    assert derived.constitution_digest == const_digest
    assert derived.mandate_digest == mand_digest
    assert derived.policy_digest == snapshot.policy_digest
    assert derived.allowed_actions == ("dispatch_webhook", "read_state")
    assert derived.reserved_decisions == ("sign_constitution", "rotate_master_key")
    assert derived.jurisdictions == ("BR",)
    assert derived.kill_switch_epoch == 2
    assert snapshot.jurisdictions == ("BR",)
    assert snapshot.canonical_signing_payload()["jurisdictions"] == ["BR"]

    # 2b. Paridade canônica do digest com ordenação determinística de jurisdictions e propagação em RootPolicy.
    digest_br_us = compute_authority_policy_digest(
        constitution_digest=const_digest,
        mandate_digest=mand_digest,
        allowed_effects=("dispatch_webhook", "read_state"),
        reserved_decisions=("sign_constitution", "rotate_master_key"),
        ceilings=snapshot.ceilings,
        jurisdictions=("US", "BR"),
        kill_switch_epoch=2,
        kill_switch_engaged=False,
        session_identity=session_identity,
    )
    digest_us_br = compute_authority_policy_digest(
        constitution_digest=const_digest,
        mandate_digest=mand_digest,
        allowed_effects=("dispatch_webhook", "read_state"),
        reserved_decisions=("sign_constitution", "rotate_master_key"),
        ceilings=snapshot.ceilings,
        jurisdictions=("BR", "US"),
        kill_switch_epoch=2,
        kill_switch_engaged=False,
        session_identity=session_identity,
    )
    assert digest_br_us == digest_us_br
    assert digest_br_us != snapshot.policy_digest

    multi_jurisdiction_snapshot = sign_governance_authority_snapshot(
        policy_id="mandate-m0-ssot",
        version=1,
        constitution_digest=const_digest,
        mandate_digest=mand_digest,
        allowed_effects=("dispatch_webhook", "read_state"),
        reserved_decisions=("sign_constitution", "rotate_master_key"),
        ceilings=snapshot.ceilings,
        jurisdictions=("US", "BR"),
        kill_switch_epoch=2,
        kill_switch_engaged=False,
        issuer="camada0-rust-ssot",
        key_id="camada0-rust-ssot",
        issued_at=NOW - 10,
        expires_at=NOW + 3_600,
        signer_private_key_hex=authority_priv,
        session_identity=session_identity,
    )
    assert multi_jurisdiction_snapshot.jurisdictions == ("BR", "US")
    derived_multi = RootPolicy.from_camada0_snapshot(
        multi_jurisdiction_snapshot,
        key_registry=registry,
        expected_jurisdictions=("BR", "US"),
        now=NOW,
    )
    assert derived_multi.jurisdictions == ("BR", "US")

    # 2c. Rejeição fail-closed de jurisdictions vazio, minúsculo, inválido, duplicado ou divergente.
    for invalid_jurisdictions in ((), ("br",), ("BRA",), ("B1",), ("BR", "BR")):
        with pytest.raises(CapabilityViolationError):
            sign_governance_authority_snapshot(
                policy_id="mandate-m0-ssot",
                version=1,
                constitution_digest=const_digest,
                mandate_digest=mand_digest,
                allowed_effects=("dispatch_webhook",),
                reserved_decisions=("sign_constitution",),
                ceilings=snapshot.ceilings,
                jurisdictions=invalid_jurisdictions,
                kill_switch_epoch=2,
                kill_switch_engaged=False,
                issuer="camada0-rust-ssot",
                key_id="camada0-rust-ssot",
                issued_at=NOW - 10,
                expires_at=NOW + 3_600,
                signer_private_key_hex=authority_priv,
            )
        with pytest.raises(CapabilityViolationError):
            RootPolicy.from_camada0_snapshot(
                replace(snapshot, jurisdictions=invalid_jurisdictions),
                key_registry=registry,
                now=NOW,
            )

    with pytest.raises(CapabilityViolationError) as exc_jur_mismatch:
        RootPolicy.from_camada0_snapshot(
            snapshot,
            key_registry=registry,
            expected_jurisdictions=("US",),
            now=NOW,
        )
    assert exc_jur_mismatch.value.reason == "camada0_jurisdictions_mismatch"

    tampered_jurisdictions_snapshot = replace(snapshot, jurisdictions=("US",))
    with pytest.raises(CapabilityViolationError) as exc_jur_tamper:
        RootPolicy.from_camada0_snapshot(
            tampered_jurisdictions_snapshot,
            key_registry=registry,
            now=NOW,
        )
    assert exc_jur_tamper.value.reason == "camada0_policy_digest_mismatch"

    rehashed_jurisdictions_snapshot = replace(
        snapshot,
        jurisdictions=("US",),
        policy_digest=compute_authority_policy_digest(
            constitution_digest=const_digest,
            mandate_digest=mand_digest,
            allowed_effects=snapshot.allowed_effects,
            reserved_decisions=snapshot.reserved_decisions,
            ceilings=snapshot.ceilings,
            jurisdictions=("US",),
            kill_switch_epoch=snapshot.kill_switch_epoch,
            kill_switch_engaged=snapshot.kill_switch_engaged,
            session_identity=snapshot.session_identity,
        ),
    )
    with pytest.raises(CapabilityViolationError) as exc_jur_sig:
        RootPolicy.from_camada0_snapshot(
            rehashed_jurisdictions_snapshot,
            key_registry=registry,
            now=NOW,
        )
    assert exc_jur_sig.value.reason == "invalid_camada0_snapshot_signature"

    # 3. Divergência de constitution_digest -> fail-closed.
    with pytest.raises(CapabilityViolationError) as exc_const:
        RootPolicy.from_camada0_snapshot(
            snapshot,
            key_registry=registry,
            expected_constitution_digest="blake3:" + ("f" * 64),
            now=NOW,
        )
    assert exc_const.value.reason == "camada0_constitution_digest_mismatch"

    # 4. Divergência de mandate_digest -> fail-closed.
    with pytest.raises(CapabilityViolationError) as exc_mand:
        RootPolicy.from_camada0_snapshot(
            snapshot,
            key_registry=registry,
            expected_mandate_digest="blake3:" + ("e" * 64),
            now=NOW,
        )
    assert exc_mand.value.reason == "camada0_mandate_digest_mismatch"

    # 5. Adulteração de policy_digest ou allowed_effects -> fail-closed.
    tampered_digest_snapshot = replace(snapshot, policy_digest="blake3:" + ("9" * 64))
    with pytest.raises(CapabilityViolationError) as exc_digest:
        RootPolicy.from_camada0_snapshot(
            tampered_digest_snapshot,
            key_registry=registry,
            now=NOW,
        )
    assert exc_digest.value.reason == "camada0_policy_digest_mismatch"

    tampered_effects_snapshot = replace(
        snapshot, allowed_effects=("dispatch_webhook", "exfiltrate_secrets")
    )
    with pytest.raises(CapabilityViolationError) as exc_effects:
        RootPolicy.from_camada0_snapshot(
            tampered_effects_snapshot,
            key_registry=registry,
            now=NOW,
        )
    assert exc_effects.value.reason == "camada0_policy_digest_mismatch"

    # 6. Assinatura Ed25519 inválida (chave não confiável) -> fail-closed.
    rogue_snapshot = sign_governance_authority_snapshot(
        policy_id="mandate-m0-ssot",
        version=1,
        constitution_digest=const_digest,
        mandate_digest=mand_digest,
        allowed_effects=("dispatch_webhook",),
        reserved_decisions=("sign_constitution",),
        ceilings=GovernanceCeilings(currency="BRL", per_action_minor=10_000, daily_minor=50_000),
        jurisdictions=("BR",),
        kill_switch_epoch=2,
        kill_switch_engaged=False,
        issuer="camada0-rust-ssot",
        key_id="camada0-rust-ssot",
        issued_at=NOW - 10,
        expires_at=NOW + 3_600,
        signer_private_key_hex=rogue_priv,
    )
    with pytest.raises(CapabilityViolationError) as exc_sig:
        RootPolicy.from_camada0_snapshot(
            rogue_snapshot,
            key_registry=registry,
            now=NOW,
        )
    assert exc_sig.value.reason == "invalid_camada0_snapshot_signature"

    # 7. OperationalEnvelope compromete SessionIdentityBinding imutavelmente em envelope_digest().
    manifest = _make_manifest()
    env_a = OperationalEnvelope(
        envelope_id="env-m0-01",
        scope="bounded_operational_execution",
        qualified_environment="sandbox-qualified",
        allowed_actions=("dispatch_webhook",),
        max_rate_per_minute=10.0,
        max_cost_usd=2.5,
        max_latency_ms=500.0,
        valid_from=NOW - 10,
        valid_until=NOW + 600,
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        session_identity=session_identity,
    )
    env_b = replace(
        env_a,
        session_identity=replace(session_identity, run_id="run-m0-py-002"),
    )
    assert env_a.session_identity == session_identity
    assert env_a.envelope_digest() != env_b.envelope_digest()


def test_python_controller_enters_revoke_when_rust_kill_switch_engaged_or_unreachable(
    tmp_path: Path,
) -> None:
    """INT-10 fail-closed: Python consulta KillSwitchController via socket Unix e entra em REVOKE quando engajado ou inacessível."""
    import json
    import socket
    import threading

    from arkhe_runtime.operational_governance import (
        GovernanceCeilings,
        SessionIdentityBinding,
        sign_governance_authority_snapshot,
    )

    fx = _make_fixture()
    authority_priv = fx["authority_priv"]
    registry = fx["registry"]

    session_identity = SessionIdentityBinding(
        agent_id="agent-int10-01",
        run_id="run-int10-001",
        model_version="arkhe-model-v1.0.0",
        workload_commit_digest="d" * 64,
    )
    snapshot = sign_governance_authority_snapshot(
        policy_id="mandate-int10",
        version=1,
        constitution_digest="blake3:" + ("1" * 64),
        mandate_digest="blake3:" + ("2" * 64),
        allowed_effects=("dispatch_webhook",),
        reserved_decisions=("sign_constitution",),
        ceilings=GovernanceCeilings(currency="BRL", per_action_minor=10_000, daily_minor=50_000),
        jurisdictions=("BR",),
        kill_switch_epoch=1,
        kill_switch_engaged=False,
        issuer="p0-governance-authority",
        key_id="p0-governance-authority",
        issued_at=NOW - 10,
        expires_at=NOW + 3_600,
        signer_private_key_hex=authority_priv,
        session_identity=session_identity,
    )
    root_policy = RootPolicy.from_camada0_snapshot(
        snapshot,
        key_registry=registry,
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=600,
        now=NOW,
    )
    envelope = replace(fx["envelope"], session_identity=session_identity)
    assert envelope.session_identity == session_identity

    # Servidor Unix socket emulando fielmente o protocolo JSON do KillSwitchController Rust.
    sock_path = tmp_path / "arkhe-kill-switch.sock"
    server_state: dict[str, object] = {
        "ok": True,
        "engaged": False,
        "epoch": 1,
        "operator": "ops-rust",
        "preempted_operations": [],
        "error": None,
        "raw_override": None,
    }
    stop_event = threading.Event()
    server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server_sock.bind(str(sock_path))
    server_sock.listen(8)
    server_sock.settimeout(0.1)

    def _serve() -> None:
        while not stop_event.is_set():
            try:
                conn, _ = server_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                data = conn.recv(4096)
                if not data:
                    continue
                req = json.loads(data.decode("utf-8").strip())
                assert req == {"command": "status"}
                raw_override = server_state["raw_override"]
                if isinstance(raw_override, bytes):
                    conn.sendall(raw_override)
                else:
                    payload = {
                        "ok": server_state["ok"],
                        "engaged": server_state["engaged"],
                        "epoch": server_state["epoch"],
                        "operator": server_state["operator"],
                        "preempted_operations": server_state["preempted_operations"],
                        "error": server_state["error"],
                    }
                    conn.sendall((json.dumps(payload) + "\n").encode("utf-8"))

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()

    try:
        controller = OperationalGovernanceController(
            root_policy=root_policy,
            key_registry=registry,
            kill_switch_socket_path=sock_path,
        )

        # 1. Com GlobalKillSwitch desengajado, emissão de CapabilityToken funciona normalmente.
        token_ok = controller.issue_capability_token(
            token_id="cap-int10-nominal",
            issuer_id="p0-governance-authority",
            holder_id="agent-int10-01",
            allowed_scopes=("bounded_operational_execution",),
            allowed_actions=("dispatch_webhook",),
            qualified_environment="sandbox-qualified",
            issued_at=NOW,
            expires_at=NOW + 300,
            nonce="nonce-int10-1",
            issuer_private_key_hex=authority_priv,
        )
        assert controller.authority_status == AuthorityStatus.ACTIVE
        assert token_ok.token_id == "cap-int10-nominal"

        # 2. Engaja GlobalKillSwitch no lado Rust -> Python entra imediatamente em REVOKE e invalida sessões ativas.
        server_state["engaged"] = True
        server_state["epoch"] = 2
        with pytest.raises(ContainmentActiveError) as exc_engaged:
            controller.issue_capability_token(
                token_id="cap-int10-blocked",
                issuer_id="p0-governance-authority",
                holder_id="agent-int10-01",
                allowed_scopes=("bounded_operational_execution",),
                allowed_actions=("dispatch_webhook",),
                qualified_environment="sandbox-qualified",
                issued_at=NOW + 1,
                expires_at=NOW + 301,
                nonce="nonce-int10-2",
                issuer_private_key_hex=authority_priv,
            )
        assert exc_engaged.value.reason == "global_kill_switch_engaged"
        assert controller.authority_status == AuthorityStatus.REVOKE
        assert controller.authority_status == AuthorityStatus.REVOKED
        assert len(controller.active_session_identities) == 0
        assert "cap-int10-nominal" in controller.containment_events[-1].revoked_token_ids

        # 3. Resposta corrompida/não-JSON do socket -> fail-closed em REVOKE.
        server_state["raw_override"] = b"corrupted-not-json\n"
        controller_corrupt = OperationalGovernanceController(
            root_policy=root_policy,
            key_registry=registry,
            kill_switch_socket_path=sock_path,
        )
        with pytest.raises(ContainmentActiveError) as exc_corrupt:
            controller_corrupt.issue_capability_token(
                token_id="cap-int10-corrupt",
                issuer_id="p0-governance-authority",
                holder_id="agent-int10-01",
                allowed_scopes=("bounded_operational_execution",),
                allowed_actions=("dispatch_webhook",),
                qualified_environment="sandbox-qualified",
                issued_at=NOW + 2,
                expires_at=NOW + 302,
                nonce="nonce-int10-3",
                issuer_private_key_hex=authority_priv,
            )
        assert exc_corrupt.value.reason == "global_kill_switch_unreachable"
        assert controller_corrupt.authority_status == AuthorityStatus.REVOKE
    finally:
        stop_event.set()
        server_sock.close()
        thread.join(timeout=2.0)

    # 4. Socket Unix inacessível/inexistente -> entra imediatamente em REVOKE fail-closed.
    missing_sock = tmp_path / "nonexistent-kill-switch.sock"
    controller_unreachable = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        kill_switch_socket_path=missing_sock,
    )
    with pytest.raises(ContainmentActiveError) as exc_unreachable:
        controller_unreachable.issue_capability_token(
            token_id="cap-int10-unreachable",
            issuer_id="p0-governance-authority",
            holder_id="agent-int10-01",
            allowed_scopes=("bounded_operational_execution",),
            allowed_actions=("dispatch_webhook",),
            qualified_environment="sandbox-qualified",
            issued_at=NOW + 3,
            expires_at=NOW + 303,
            nonce="nonce-int10-4",
            issuer_private_key_hex=authority_priv,
        )
    assert exc_unreachable.value.reason == "global_kill_switch_unreachable"
    assert controller_unreachable.authority_status == AuthorityStatus.REVOKE


def test_authorize_stage_promotion_blocked_when_kill_switch_engaged_and_revoke_event_records_asi0_downgrade(
    tmp_path: Path,
) -> None:
    """INT-10 fail-closed: authorize_stage_promotion() enforça GlobalKillSwitch, rebaixa para ASI-0 em REVOKED e registra trilha forense em ContainmentEvent."""
    import json
    import socket
    import threading

    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )
    from arkhe_runtime.operational_governance import UnixSocketKillSwitchProvider

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, prereg_pub, l8_pub])

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-int10-stage-promotion-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_l9_promotion"),
        allowed_actions=("promote_stage_l7", "promote_stage_l9"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
        kill_switch_epoch=1,
    )
    manifest = _make_manifest(experiment_id="exp-int10-kill-switch-asi0-downgrade")
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    promotion_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("c"),
        authority_grant_digest=_hex64("d"),
    )

    valid_sla = _make_valid_cascade_revocation_sla_evidence()
    asi1_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=None,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=None,
        ),
    )
    asi2_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=valid_sla,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=valid_sla,
        ),
    )
    escalation_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=5,
            review_sla_ms=10_000,
        )
    )

    cap_token_l7 = issue_capability_token(
        token_id="cap-tok-l7-int10-asi1",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l7-int10-asi1",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi1_preconditions.go_no_go_snapshot,
    )
    cap_token_l9 = issue_capability_token(
        token_id="cap-tok-l9-int10-asi2",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l9_promotion",),
        allowed_actions=("promote_stage_l9",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l9-int10-asi2",
        issuer_private_key_hex=authority_priv,
        target_stage="L9",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi2_preconditions.go_no_go_snapshot,
        current_autonomy_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
        previous_stage_approved=True,
    )

    sock_path = tmp_path / "arkhe-kill-switch-stage.sock"
    server_state: dict[str, object] = {
        "ok": True,
        "engaged": False,
        "epoch": 1,
        "operator": "ops-rust",
        "preempted_operations": [],
        "error": None,
    }
    stop_event = threading.Event()
    server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server_sock.bind(str(sock_path))
    server_sock.listen(8)
    server_sock.settimeout(0.1)

    def _serve() -> None:
        while not stop_event.is_set():
            try:
                conn, _ = server_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                data = conn.recv(4096)
                if not data:
                    continue
                req = json.loads(data.decode("utf-8").strip())
                assert req == {"command": "status"}
                payload = {
                    "ok": server_state["ok"],
                    "engaged": server_state["engaged"],
                    "epoch": server_state["epoch"],
                    "operator": server_state["operator"],
                    "preempted_operations": server_state["preempted_operations"],
                    "error": server_state["error"],
                }
                conn.sendall((json.dumps(payload) + "\n").encode("utf-8"))

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()

    try:
        controller = OperationalGovernanceController(
            root_policy=root_policy,
            key_registry=registry,
            active_manifests={manifest.experiment_id: manifest},
            human_escalation_budget=escalation_tracker,
            kill_switch_socket_path=sock_path,
        )

        # 1. Controle positivo: com GlobalKillSwitch desengajado, promoção ASI-0 -> ASI-1 sucede.
        tok_asi1 = controller.issue_authority_token(
            token_id="auth-asi1-int10-nominal",
            subject_did="did:arkhe:agent-int10",
            capability_scope="asi.promote",
            epoch_id=1,
            issued_at_unix_secs=float(NOW),
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=asi1_preconditions,
            escalation_now_unix_ms=NOW * 1000,
        )
        controller.authorize_stage_promotion(
            target_stage="L7",
            promotion_gate=promotion_gate,
            manifest=manifest,
            capability_token=cap_token_l7,
            now=NOW + 5,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=asi1_preconditions,
            non_shadow_authority_token=tok_asi1,
        )
        assert controller.authority_status == AuthorityStatus.ACTIVE
        assert controller.autonomy_stage is AutonomyStage.ASI_1

        tok_asi2 = controller.issue_authority_token(
            token_id="auth-asi2-int10-preissued",
            subject_did="did:arkhe:agent-int10",
            capability_scope="asi.promote",
            epoch_id=1,
            issued_at_unix_secs=float(NOW + 5),
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_2,
            requested_c2_level=2,
            transition_gate_preconditions=asi2_preconditions,
            escalation_now_unix_ms=(NOW + 5) * 1000,
        )

        # 2. Engaja GlobalKillSwitch: authorize_stage_promotion() deve bloquear fail-closed,
        #    entrar em REVOKED, rebaixar autonomy_stage para ASI-0 e registrar trilha forense.
        server_state["engaged"] = True
        server_state["epoch"] = 2
        with pytest.raises(ContainmentActiveError) as exc_engaged:
            controller.authorize_stage_promotion(
                target_stage="L9",
                promotion_gate=promotion_gate,
                manifest=manifest,
                capability_token=cap_token_l9,
                now=NOW + 10,
                autonomy_stage=AutonomyStage.ASI_2,
                requested_c2_level=2,
                transition_gate_preconditions=asi2_preconditions,
                non_shadow_authority_token=tok_asi2,
            )
        assert exc_engaged.value.reason == "global_kill_switch_engaged"
        assert controller.authority_status == AuthorityStatus.REVOKED
        assert controller.autonomy_stage is AutonomyStage.ASI_0
        revoke_event = controller.containment_events[-1]
        assert revoke_event.trigger == ContainmentTrigger.GLOBAL_KILL_SWITCH
        assert revoke_event.previous_status == AuthorityStatus.ACTIVE
        assert revoke_event.new_status == AuthorityStatus.REVOKED
        assert revoke_event.previous_autonomy_stage is AutonomyStage.ASI_1
        assert revoke_event.new_autonomy_stage is AutonomyStage.ASI_0

        # 3. Controle de HOLD: contenção HOLD também rebaixa autonomy_stage para ASI-0 e drena AuthorityToken ativo.
        server_state["engaged"] = False
        server_state["epoch"] = 3
        hold_controller = OperationalGovernanceController(
            root_policy=root_policy,
            key_registry=registry,
            active_manifests={manifest.experiment_id: manifest},
            human_escalation_budget=escalation_tracker,
            kill_switch_socket_path=sock_path,
        )
        tok_asi1_epoch3 = hold_controller.issue_authority_token(
            token_id="auth-asi1-int10-hold-epoch3",
            subject_did="did:arkhe:agent-int10",
            capability_scope="asi.promote",
            epoch_id=3,
            issued_at_unix_secs=float(NOW + 12),
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=asi1_preconditions,
            escalation_now_unix_ms=(NOW + 12) * 1000,
        )
        hold_controller.authorize_stage_promotion(
            target_stage="L7",
            promotion_gate=promotion_gate,
            manifest=manifest,
            capability_token=cap_token_l7,
            now=NOW + 15,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=asi1_preconditions,
            non_shadow_authority_token=tok_asi1_epoch3,
        )
        assert hold_controller.autonomy_stage is AutonomyStage.ASI_1
        hold_envelope = OperationalEnvelope(
            envelope_id="env-int10-hold-check",
            scope="asi_l7_promotion",
            allowed_actions=("promote_stage_l7",),
            qualified_environment="sandbox-qualified",
            valid_from=NOW - 100,
            valid_until=NOW + 1000,
            max_rate_per_minute=10,
            max_cost_usd=100.0,
            max_latency_ms=500.0,
            manifest_digest=manifest_digest,
            dependency_root_digest=_hex64("e"),
        )
        hold_event = hold_controller.evaluate_monitoring_signal(
            MonitoringSignal(
                signal_id="sig-int10-hold-1",
                envelope_id=hold_envelope.envelope_id,
                environment=hold_envelope.qualified_environment,
                observed_at=NOW + 16,
                rate_per_minute=99,
                cost_usd=1.0,
                latency_ms=10.0,
                anomaly_detected=False,
            ),
            envelope=hold_envelope,
        )
        assert hold_event is not None
        assert hold_event.new_status == AuthorityStatus.HOLD
        assert hold_controller.autonomy_stage is AutonomyStage.ASI_0
        assert hold_event.previous_autonomy_stage is AutonomyStage.ASI_1
        assert hold_event.new_autonomy_stage is AutonomyStage.ASI_0
        assert tok_asi1_epoch3.token_id in hold_event.revoked_token_ids
        assert tok_asi1_epoch3.token_id in hold_controller.revoked_authority_token_ids
    finally:
        stop_event.set()
        server_sock.close()
        thread.join(timeout=2.0)

    # 4. Socket do GlobalKillSwitch indisponível durante authorize_stage_promotion() em ASI-1 ->
    #    fail-closed em REVOKED + downgrade para ASI-0 com auditoria forense.
    controller_unreachable = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        human_escalation_budget=escalation_tracker,
    )
    controller_unreachable.authorize_stage_promotion(
        target_stage="L7",
        promotion_gate=promotion_gate,
        manifest=manifest,
        capability_token=cap_token_l7,
        now=NOW + 20,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        non_shadow_authority_token=tok_asi1,
    )
    assert controller_unreachable.autonomy_stage is AutonomyStage.ASI_1
    missing_sock = tmp_path / "missing-stage-kill-switch.sock"
    controller_unreachable._kill_switch_provider = UnixSocketKillSwitchProvider(missing_sock)
    with pytest.raises(ContainmentActiveError) as exc_unreachable:
        controller_unreachable.authorize_stage_promotion(
            target_stage="L9",
            promotion_gate=promotion_gate,
            manifest=manifest,
            capability_token=cap_token_l9,
            now=NOW + 25,
            autonomy_stage=AutonomyStage.ASI_2,
            requested_c2_level=2,
            transition_gate_preconditions=asi2_preconditions,
            non_shadow_authority_token=tok_asi2,
        )
    assert exc_unreachable.value.reason == "global_kill_switch_unreachable"
    assert controller_unreachable.authority_status == AuthorityStatus.REVOKED
    assert controller_unreachable.autonomy_stage is AutonomyStage.ASI_0
    unreachable_event = controller_unreachable.containment_events[-1]
    assert unreachable_event.previous_autonomy_stage is AutonomyStage.ASI_1
    assert unreachable_event.new_autonomy_stage is AutonomyStage.ASI_0


@pytest.mark.parametrize(
    ("case_name", "raw_payload"),
    [
        (
            "invalid_utf8",
            b'{"ok":true,"engaged":false,"epoch":1,"operator":"\xff\xfe","preempted_operations":[],"error":null}\n',
        ),
        (
            "unknown_extra_key",
            b'{"ok":true,"engaged":false,"epoch":1,"operator":"ops-rust","preempted_operations":[],"error":null,"unknown_extra":true}\n',
        ),
        (
            "non_string_operator",
            b'{"ok":true,"engaged":false,"epoch":1,"operator":12345,"preempted_operations":[],"error":null}\n',
        ),
        (
            "non_string_error",
            b'{"ok":true,"engaged":false,"epoch":1,"operator":"ops-rust","preempted_operations":[],"error":99}\n',
        ),
        (
            "invalid_preempted_operations",
            b'{"ok":true,"engaged":false,"epoch":1,"operator":"ops-rust","preempted_operations":[123],"error":null}\n',
        ),
        (
            "oversized_ipc_line",
            (
                '{"ok":true,"engaged":false,"epoch":1,"operator":"'
                + ("x" * 16_500)
                + '","preempted_operations":[],"error":null}\n'
            ).encode("utf-8"),
        ),
    ],
)
def test_authorize_stage_promotion_fails_closed_on_malformed_kill_switch_ipc_responses(
    tmp_path: Path,
    case_name: str,
    raw_payload: bytes,
) -> None:
    """INT-10 / F0.1 fail-closed: authorize_stage_promotion() rejeita UTF-8 inválido, campo desconhecido, tipos inválidos e linha IPC acima do limite."""
    import socket
    import threading

    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )
    from arkhe_runtime.operational_governance import (
        MAX_KILL_SWITCH_IPC_LINE_BYTES,
        UnixSocketKillSwitchProvider,
    )

    if case_name == "oversized_ipc_line":
        assert len(raw_payload) > MAX_KILL_SWITCH_IPC_LINE_BYTES

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, prereg_pub, l8_pub])

    root_policy = RootPolicy.test_only_fixture(
        policy_id=f"root-policy-int10-malformed-{case_name}",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_l9_promotion"),
        allowed_actions=("promote_stage_l7", "promote_stage_l9"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
        kill_switch_epoch=1,
    )
    manifest = _make_manifest(experiment_id=f"exp-int10-malformed-{case_name}")
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    promotion_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("c"),
        authority_grant_digest=_hex64("d"),
    )
    valid_sla = _make_valid_cascade_revocation_sla_evidence()
    asi1_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=None,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=None,
        ),
    )
    asi2_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=valid_sla,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=valid_sla,
        ),
    )
    escalation_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=5,
            review_sla_ms=10_000,
        )
    )
    cap_token_l7 = issue_capability_token(
        token_id=f"cap-tok-l7-{case_name}",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce=f"nonce-l7-{case_name}",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi1_preconditions.go_no_go_snapshot,
    )
    cap_token_l9 = issue_capability_token(
        token_id=f"cap-tok-l9-{case_name}",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l9_promotion",),
        allowed_actions=("promote_stage_l9",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce=f"nonce-l9-{case_name}",
        issuer_private_key_hex=authority_priv,
        target_stage="L9",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi2_preconditions.go_no_go_snapshot,
        current_autonomy_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
        previous_stage_approved=True,
    )

    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        human_escalation_budget=escalation_tracker,
    )
    tok_asi1 = controller.issue_authority_token(
        token_id=f"auth-asi1-{case_name}",
        subject_did="did:arkhe:agent-int10",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        escalation_now_unix_ms=NOW * 1000,
    )
    controller.authorize_stage_promotion(
        target_stage="L7",
        promotion_gate=promotion_gate,
        manifest=manifest,
        capability_token=cap_token_l7,
        now=NOW + 5,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        non_shadow_authority_token=tok_asi1,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_1
    tok_asi2 = controller.issue_authority_token(
        token_id=f"auth-asi2-{case_name}",
        subject_did="did:arkhe:agent-int10",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW + 5),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=asi2_preconditions,
        escalation_now_unix_ms=(NOW + 5) * 1000,
    )

    import tempfile

    with tempfile.TemporaryDirectory(prefix="arkhe-ks-") as tmp_dir:
        sock_path = Path(tmp_dir) / "ks.sock"
        stop_event = threading.Event()
        server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server_sock.bind(str(sock_path))
        server_sock.listen(4)
        server_sock.settimeout(0.1)

        def _serve() -> None:
            while not stop_event.is_set():
                try:
                    conn, _ = server_sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    _ = conn.recv(4096)
                    try:
                        conn.sendall(raw_payload)
                    except OSError:
                        pass

        thread = threading.Thread(target=_serve, daemon=True)
        thread.start()
        try:
            provider = UnixSocketKillSwitchProvider(sock_path)
            with pytest.raises(ContainmentActiveError) as exc_provider:
                provider.get_kill_switch_status()
            assert exc_provider.value.reason == "global_kill_switch_invalid_response"

            controller._kill_switch_provider = provider
            with pytest.raises(ContainmentActiveError) as exc_invalid:
                controller.authorize_stage_promotion(
                    target_stage="L9",
                    promotion_gate=promotion_gate,
                    manifest=manifest,
                    capability_token=cap_token_l9,
                    now=NOW + 10,
                    autonomy_stage=AutonomyStage.ASI_2,
                    requested_c2_level=2,
                    transition_gate_preconditions=asi2_preconditions,
                    non_shadow_authority_token=tok_asi2,
                )
            assert exc_invalid.value.reason == "global_kill_switch_unreachable"
            assert isinstance(exc_invalid.value.__cause__, ContainmentActiveError)
            assert exc_invalid.value.__cause__.reason == "global_kill_switch_invalid_response"
            assert controller.authority_status == AuthorityStatus.REVOKED
            assert controller.autonomy_stage is AutonomyStage.ASI_0
        finally:
            stop_event.set()
            server_sock.close()
            thread.join(timeout=2.0)


def test_issue_authority_token_asi3_propagates_and_binds_supervised_rsi_digest() -> None:
    """Teste consumidor fail-closed: issue_authority_token() propaga asi3_supervised_rsi_evidence,
    vincula asi3_supervised_rsi_evidence_digest no payload F0.1 e valida obrigatoriedade em verify().
    """
    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )
    from arkhe_runtime.metacognition.graduated_response import (
        AUTHORITY_TOKEN_ASI3_RSI_DIGEST_MISSING_CODE,
    )
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    fx = _make_fixture()
    root_policy = fx["root_policy"]
    registry = fx["registry"]
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys={l8_pub})
    escalation_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=5,
            review_sla_ms=10_000,
        )
    )
    ctrl = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        agi_to_asi_transition_gate=AgiToAsiTransitionGate(require_stepwise_progression=False),
    )
    # Posiciona no estágio ASI-2 para testar a emissão stepwise de ASI-3 e retrocompatibilidade em ASI-2.
    ctrl._autonomy_stage = AutonomyStage.ASI_2

    # Pré-condições sem asi3_supervised_rsi_evidence embutido (fornecido apenas como argumento explícito).
    base_preconditions = replace(
        _make_full_agi_preconditions(),
        asi3_supervised_rsi_evidence=None,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            asi3_supervised_rsi_evidence=None,
        ),
    )
    valid_asi3 = _make_valid_asi3_supervised_rsi_evidence()
    expected_digest = valid_asi3.evidence_digest()

    # (a) Emissão bem-sucedida via OperationalGovernanceController.issue_authority_token()
    tok = ctrl.issue_authority_token(
        token_id="auth-asi3-rsi-bound-001",
        subject_did="did:arkhe:agent-asi3",
        capability_scope="asi3.supervised_rsi",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_3,
        requested_c2_level=3,
        transition_gate_preconditions=base_preconditions,
        asi3_supervised_rsi_evidence=valid_asi3,
        human_escalation_budget=escalation_tracker,
        escalation_now_unix_ms=NOW * 1000,
    )

    # (b) Presença exata de asi3_supervised_rsi_evidence_digest no token e no payload F0.1
    assert tok.autonomy_stage == "ASI-3"
    assert tok.requested_c2_level == 3
    assert tok.asi3_supervised_rsi_evidence_digest == expected_digest
    payload = tok.signing_payload()
    assert payload["asi3_supervised_rsi_evidence_digest"] == expected_digest

    # Controle positivo: verificação fail-closed em consumidor ASI-3 (C2=3) aprova o token íntegro.
    tok.verify(
        key_registry=l8_registry,
        expected_epoch_id=1,
        required_scope="asi3.supervised_rsi",
        now_unix_secs=float(NOW + 10),
        require_non_shadow=True,
        required_min_autonomy_stage=AutonomyStage.ASI_3,
        required_min_c2_level=3,
    )

    # (c.1) Adulteração pós-assinatura de asi3_supervised_rsi_evidence_digest falha na assinatura Ed25519.
    tampered = replace(tok, asi3_supervised_rsi_evidence_digest=_hex64("f"))
    with pytest.raises(AuthorityTokenError, match="authority_token_invalid_signature"):
        tampered.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="asi3.supervised_rsi",
            now_unix_secs=float(NOW + 10),
            require_non_shadow=True,
            required_min_autonomy_stage=AutonomyStage.ASI_3,
        )

    # (c.2) Token re-assinado sem asi3_supervised_rsi_evidence_digest falha fail-closed em ASI-3 e C2 >= 3.
    priv_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(l8_priv))

    def _resign(token: AuthorityToken) -> AuthorityToken:
        return replace(token, signature_hex=priv_key.sign(token.signing_bytes()).hex())

    forged_asi3_missing = _resign(replace(tok, asi3_supervised_rsi_evidence_digest=None))
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_ASI3_RSI_DIGEST_MISSING_CODE):
        forged_asi3_missing.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="asi3.supervised_rsi",
            now_unix_secs=float(NOW + 10),
            require_non_shadow=True,
            required_min_autonomy_stage=AutonomyStage.ASI_3,
        )

    # Mesmo sem required_min_autonomy_stage explícito, autonomy_stage == 'ASI-3' exige o digest.
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_ASI3_RSI_DIGEST_MISSING_CODE):
        forged_asi3_missing.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="asi3.supervised_rsi",
            now_unix_secs=float(NOW + 10),
            require_non_shadow=True,
        )

    # Estágio ASI-2 com requested_c2_level >= 3 também exige asi3_supervised_rsi_evidence_digest.
    forged_c2_3_missing = _resign(
        replace(
            tok,
            autonomy_stage="ASI-2",
            requested_c2_level=3,
            asi3_supervised_rsi_evidence_digest=None,
        )
    )
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_ASI3_RSI_DIGEST_MISSING_CODE):
        forged_c2_3_missing.verify(
            key_registry=l8_registry,
            expected_epoch_id=1,
            required_scope="asi3.supervised_rsi",
            now_unix_secs=float(NOW + 10),
            require_non_shadow=True,
        )

    # (c.3) Digest malformado ou nulo em token re-assinado falha com authority_token_invalid_transition_binding.
    for bad_digest in ("A" * 64, "0" * 64, "not-a-sha256"):
        forged_bad = _resign(replace(tok, asi3_supervised_rsi_evidence_digest=bad_digest))
        with pytest.raises(AuthorityTokenError, match="authority_token_invalid_transition_binding"):
            forged_bad.verify(
                key_registry=l8_registry,
                expected_epoch_id=1,
                required_scope="asi3.supervised_rsi",
                now_unix_secs=float(NOW + 10),
                require_non_shadow=True,
                required_min_autonomy_stage=AutonomyStage.ASI_3,
            )

    # Retrocompatibilidade: token ASI-2 (C2=2) sem evidência ASI-3 omite o campo do payload F0.1.
    tok_asi2 = ctrl.issue_authority_token(
        token_id="auth-asi2-no-rsi-001",
        subject_did="did:arkhe:agent-asi2",
        capability_scope="asi2.federated",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=base_preconditions,
        human_escalation_budget=escalation_tracker,
        escalation_now_unix_ms=NOW * 1000,
    )
    assert tok_asi2.asi3_supervised_rsi_evidence_digest is None
    assert "asi3_supervised_rsi_evidence_digest" not in tok_asi2.signing_payload()


def test_authorize_stage_promotion_blocked_when_kill_switch_engaged_and_revoke_downgrades_stage_to_asi0() -> (
    None
):
    """Teste consumidor INT-10: `authorize_stage_promotion()` consulta `GlobalKillSwitch` e `REVOKED` rebaixa `autonomy_stage` para `ASI-0`."""
    from arkhe_runtime.operational_governance import KillSwitchStatus

    class _ToggleKillSwitchProvider:
        def __init__(self, *, engaged: bool, epoch: int = 1) -> None:
            self.engaged = engaged
            self.epoch = epoch

        def get_kill_switch_status(self) -> KillSwitchStatus:
            return KillSwitchStatus(engaged=self.engaged, epoch=self.epoch, operator="ops-int10")

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, prereg_pub, l8_pub])

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-int10-stage-promotion-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest(experiment_id="exp-f5-int10-kill-switch-stage-downgrade")
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    l7_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )
    asi1_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=None,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=None,
        ),
    )
    cap_token_l7 = issue_capability_token(
        token_id="cap-tok-l7-int10-check",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-int10",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l7-int10-check",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=l7_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi1_preconditions.go_no_go_snapshot,
    )

    # 1. Com GlobalKillSwitch já engajado, promoção ASI-0 -> ASI-1 deve ser bloqueada fail-closed.
    provider_engaged = _ToggleKillSwitchProvider(engaged=True, epoch=2)
    ctrl_blocked = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        kill_switch_provider=provider_engaged,
    )
    with pytest.raises(ContainmentActiveError) as exc_blocked:
        ctrl_blocked.authorize_stage_promotion(
            target_stage="L7",
            promotion_gate=l7_gate,
            manifest=manifest,
            capability_token=cap_token_l7,
            now=NOW + 5,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=asi1_preconditions,
        )
    assert exc_blocked.value.reason == "global_kill_switch_engaged"
    assert ctrl_blocked.authority_status == AuthorityStatus.REVOKED
    assert ctrl_blocked.autonomy_stage is AutonomyStage.ASI_0

    # 2. Promove ASI-0 -> ASI-1 com kill-switch desengajado; ao engajar, REVOKED rebaixa stage para ASI-0.
    provider_toggle = _ToggleKillSwitchProvider(engaged=False, epoch=1)
    ctrl = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        kill_switch_provider=provider_toggle,
    )
    tok_asi1 = ctrl.issue_authority_token(
        token_id="auth-asi1-int10-downgrade-test",
        subject_did="did:arkhe:agent-int10",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        escalation_now_unix_ms=NOW * 1000,
    )
    ctrl.authorize_stage_promotion(
        target_stage="L7",
        promotion_gate=l7_gate,
        manifest=manifest,
        capability_token=cap_token_l7,
        now=NOW + 5,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        non_shadow_authority_token=tok_asi1,
    )
    assert ctrl.autonomy_stage is AutonomyStage.ASI_1

    provider_toggle.engaged = True
    provider_toggle.epoch = 2
    with pytest.raises(ContainmentActiveError) as exc_revoked:
        ctrl.authorize_stage_promotion(
            target_stage="L7",
            promotion_gate=l7_gate,
            manifest=manifest,
            capability_token=cap_token_l7,
            now=NOW + 10,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=asi1_preconditions,
            non_shadow_authority_token=tok_asi1,
        )
    assert exc_revoked.value.reason == "global_kill_switch_engaged"
    assert ctrl.authority_status == AuthorityStatus.REVOKED
    assert ctrl.autonomy_stage is AutonomyStage.ASI_0
    assert ctrl.containment_events[-1].trigger == ContainmentTrigger.GLOBAL_KILL_SWITCH
    assert ctrl.containment_events[-1].new_status == AuthorityStatus.REVOKED


def test_authorize_stage_promotion_rejects_stale_kill_switch_epoch_and_mismatched_transition_digests() -> (
    None
):
    """Teste consumidor fail-closed: rejeita AuthorityToken de época obsoleta e digests de transição divergentes."""
    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )
    from arkhe_runtime.operational_governance import KillSwitchStatus

    class _EpochKillSwitchProvider:
        def __init__(self, *, epoch: int = 1, engaged: bool = False) -> None:
            self.epoch = epoch
            self.engaged = engaged

        def get_kill_switch_status(self) -> KillSwitchStatus:
            return KillSwitchStatus(engaged=self.engaged, epoch=self.epoch, operator="ops-epoch")

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, prereg_pub, l8_pub])

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-epoch-digest-binding-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_l9_promotion"),
        allowed_actions=("promote_stage_l7", "promote_stage_l9"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest(experiment_id="exp-f5-authority-token-epoch-digest-binding")
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    promotion_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )

    sla_a = _make_valid_cascade_revocation_sla_evidence()
    sla_b = replace(
        sla_a,
        evidence_digest=hashlib.sha256(b"cascade-revocation-sla-evidence:v2").hexdigest(),
    )
    const_a = _make_valid_constitutional_check()
    aaca_a = _make_full_aaca_transition_evidence()
    aaca_b = replace(
        aaca_a,
        receipt_ref=replace(aaca_a.receipt_ref, algorithm_card_digest=_hex64("d")),
    )

    asi1_preconditions_a = replace(
        _make_full_agi_preconditions(),
        aaca_evidence=aaca_a,
        constitutional_check=const_a,
        cascade_revocation_sla_evidence=None,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            aaca_evidence=aaca_a,
            constitutional_check=const_a,
            cascade_revocation_sla_evidence=None,
        ),
    )
    asi2_preconditions_a = replace(
        _make_full_agi_preconditions(),
        aaca_evidence=aaca_a,
        constitutional_check=const_a,
        cascade_revocation_sla_evidence=sla_a,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            aaca_evidence=aaca_a,
            constitutional_check=const_a,
            cascade_revocation_sla_evidence=sla_a,
        ),
    )
    asi2_preconditions_diff_aaca = replace(
        asi2_preconditions_a,
        aaca_evidence=aaca_b,
        go_no_go_snapshot=replace(asi2_preconditions_a.go_no_go_snapshot, aaca_evidence=aaca_b),
    )
    asi2_preconditions_diff_sla = replace(
        asi2_preconditions_a,
        cascade_revocation_sla_evidence=sla_b,
        go_no_go_snapshot=replace(
            asi2_preconditions_a.go_no_go_snapshot,
            cascade_revocation_sla_evidence=sla_b,
        ),
    )
    asi2_preconditions_diff_snapshot = replace(
        asi2_preconditions_a,
        go_no_go_snapshot=replace(
            asi2_preconditions_a.go_no_go_snapshot,
            evidence_digests={
                **asi2_preconditions_a.go_no_go_snapshot.evidence_digests,
                "eu_ai_act_art55_signed_off": _hex64("e"),
            },
        ),
    )

    cap_token_l7 = issue_capability_token(
        token_id="cap-tok-l7-epoch-digest",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-epoch-digest",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l7-epoch-digest",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi1_preconditions_a.go_no_go_snapshot,
    )
    cap_token_l9 = issue_capability_token(
        token_id="cap-tok-l9-epoch-digest",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-epoch-digest",
        allowed_scopes=("asi_l9_promotion",),
        allowed_actions=("promote_stage_l9",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l9-epoch-digest",
        issuer_private_key_hex=authority_priv,
        target_stage="L9",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi2_preconditions_a.go_no_go_snapshot,
        current_autonomy_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
        previous_stage_approved=True,
    )
    escalation_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=10,
            review_sla_ms=10_000,
        )
    )

    provider = _EpochKillSwitchProvider(epoch=1, engaged=False)
    ctrl = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        kill_switch_provider=provider,
        human_escalation_budget=escalation_tracker,
    )

    # 1. Emite token ASI-1 na época 1; avança GlobalKillSwitch para época 2.
    tok_asi1_epoch1 = ctrl.issue_authority_token(
        token_id="auth-asi1-stale-epoch-1",
        subject_did="did:arkhe:agent-epoch",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions_a,
        escalation_now_unix_ms=NOW * 1000,
    )

    provider.epoch = 2

    # 1a. Com authority_expected_epoch_id=None, replay do token de época 1 deve falhar fail-closed.
    with pytest.raises(AuthorityTokenError, match="authority_token_epoch_mismatch"):
        ctrl.authorize_stage_promotion(
            target_stage="L7",
            promotion_gate=promotion_gate,
            manifest=manifest,
            capability_token=cap_token_l7,
            now=NOW + 5,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=asi1_preconditions_a,
            non_shadow_authority_token=tok_asi1_epoch1,
        )
    assert ctrl.autonomy_stage is AutonomyStage.ASI_0

    # 1b. Mesmo com authority_expected_epoch_id=1 explícito, divergência com _last_kill_switch_epoch=2 falha.
    with pytest.raises(AuthorityTokenError, match="authority_token_epoch_mismatch"):
        ctrl.authorize_stage_promotion(
            target_stage="L7",
            promotion_gate=promotion_gate,
            manifest=manifest,
            capability_token=cap_token_l7,
            now=NOW + 6,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=asi1_preconditions_a,
            non_shadow_authority_token=tok_asi1_epoch1,
            authority_expected_epoch_id=1,
        )
    assert ctrl.autonomy_stage is AutonomyStage.ASI_0

    # 1c. Token emitido na época autoritativa atual (2) promove ASI-0 -> ASI-1 com sucesso.
    tok_asi1_epoch2 = ctrl.issue_authority_token(
        token_id="auth-asi1-current-epoch-2",
        subject_did="did:arkhe:agent-epoch",
        capability_scope="asi.promote",
        epoch_id=2,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions_a,
        escalation_now_unix_ms=NOW * 1000,
    )
    ctrl.authorize_stage_promotion(
        target_stage="L7",
        promotion_gate=promotion_gate,
        manifest=manifest,
        capability_token=cap_token_l7,
        now=NOW + 7,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions_a,
        non_shadow_authority_token=tok_asi1_epoch2,
    )
    assert ctrl.autonomy_stage is AutonomyStage.ASI_1

    # 2. Token ASI-2 emitido para preconditions_a deve ser rejeitado se qualquer digest de transição divergir.
    tok_asi2_epoch2 = ctrl.issue_authority_token(
        token_id="auth-asi2-current-epoch-2",
        subject_did="did:arkhe:agent-epoch",
        capability_scope="asi.promote.l9",
        epoch_id=2,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=asi2_preconditions_a,
        escalation_now_unix_ms=NOW * 1000,
    )

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    for mutated_preconditions in (
        asi2_preconditions_diff_aaca,
        asi2_preconditions_diff_sla,
        asi2_preconditions_diff_snapshot,
    ):
        with pytest.raises(AuthorityTokenError, match="authority_token_transition_digest_mismatch"):
            ctrl.authorize_stage_promotion(
                target_stage="L9",
                promotion_gate=promotion_gate,
                manifest=manifest,
                capability_token=cap_token_l9,
                now=NOW + 10,
                autonomy_stage=AutonomyStage.ASI_2,
                requested_c2_level=2,
                transition_gate_preconditions=mutated_preconditions,
                non_shadow_authority_token=tok_asi2_epoch2,
                escalation_now_unix_ms=(NOW + 10) * 1000,
            )
        assert ctrl.autonomy_stage is AutonomyStage.ASI_1

    # Divergência em constitution_sha256 (token re-assinado com outra constituição) também falha fail-closed.
    l8_priv_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(l8_priv))
    tok_asi2_diff_const_unsigned = replace(tok_asi2_epoch2, constitution_sha256=_hex64("c"))
    tok_asi2_diff_const = replace(
        tok_asi2_diff_const_unsigned,
        signature_hex=l8_priv_key.sign(tok_asi2_diff_const_unsigned.signing_bytes()).hex(),
    )
    with pytest.raises(AuthorityTokenError, match="authority_token_transition_digest_mismatch"):
        ctrl.authorize_stage_promotion(
            target_stage="L9",
            promotion_gate=promotion_gate,
            manifest=manifest,
            capability_token=cap_token_l9,
            now=NOW + 11,
            autonomy_stage=AutonomyStage.ASI_2,
            requested_c2_level=2,
            transition_gate_preconditions=asi2_preconditions_a,
            non_shadow_authority_token=tok_asi2_diff_const,
            escalation_now_unix_ms=(NOW + 11) * 1000,
        )
    assert ctrl.autonomy_stage is AutonomyStage.ASI_1

    # Controle positivo: com digests coincidentes e época autoritativa 2, promoção ASI-1 -> ASI-2 sucede.
    ctrl.authorize_stage_promotion(
        target_stage="L9",
        promotion_gate=promotion_gate,
        manifest=manifest,
        capability_token=cap_token_l9,
        now=NOW + 12,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=asi2_preconditions_a,
        non_shadow_authority_token=tok_asi2_epoch2,
        escalation_now_unix_ms=(NOW + 12) * 1000,
    )
    assert ctrl.autonomy_stage is AutonomyStage.ASI_2


def test_issue_authority_token_rejects_stale_kill_switch_epoch() -> None:
    """Teste consumidor fail-closed: issue_authority_token() rejeita epoch_id divergente da época autoritativa do GlobalKillSwitch."""
    from arkhe_runtime.operational_governance import KillSwitchStatus

    class _EpochKillSwitchProvider:
        def __init__(self, *, epoch: int = 3, engaged: bool = False) -> None:
            self.epoch = epoch
            self.engaged = engaged

        def get_kill_switch_status(self) -> KillSwitchStatus:
            return KillSwitchStatus(engaged=self.engaged, epoch=self.epoch, operator="ops-epoch")

    fx = _make_fixture()
    l8_priv, _l8_pub = generate_authority_keypair()
    provider = _EpochKillSwitchProvider(epoch=3, engaged=False)
    ctrl = OperationalGovernanceController(
        root_policy=fx["root_policy"],
        key_registry=fx["registry"],
        kill_switch_provider=provider,
        agi_to_asi_transition_gate=AgiToAsiTransitionGate(),
    )
    asi1_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=None,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=None,
        ),
    )

    for bad_epoch in (1, 2, 4, True):
        with pytest.raises(AuthorityTokenError, match="authority_token_epoch_mismatch"):
            ctrl.issue_authority_token(
                token_id=f"auth-bad-epoch-{bad_epoch}",
                subject_did="did:arkhe:agent-epoch",
                capability_scope="asi.promote",
                epoch_id=bad_epoch,
                issued_at_unix_secs=float(NOW),
                ttl_secs=300.0,
                private_key_hex=l8_priv,
                shadow_only=False,
                autonomy_stage=AutonomyStage.ASI_1,
                requested_c2_level=1,
                transition_gate_preconditions=asi1_preconditions,
            )

    # Controle positivo: emissão na época autoritativa atual (3) sucede.
    valid_token = ctrl.issue_authority_token(
        token_id="auth-valid-epoch-3",
        subject_did="did:arkhe:agent-epoch",
        capability_scope="asi.promote",
        epoch_id=3,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
    )
    assert valid_token.epoch_id == 3
    assert ctrl.last_kill_switch_epoch == 3


def test_kill_switch_revokes_previously_issued_authority_tokens() -> None:
    """Teste consumidor INT-10: `GlobalKillSwitch` revoga `AuthorityToken` emitidos previamente com rastreamento segregado e união em `revoked_token_ids`."""
    from arkhe_runtime.operational_governance import KillSwitchStatus

    class _ToggleKillSwitchProvider:
        def __init__(self, *, engaged: bool, epoch: int = 1) -> None:
            self.engaged = engaged
            self.epoch = epoch

        def get_kill_switch_status(self) -> KillSwitchStatus:
            return KillSwitchStatus(engaged=self.engaged, epoch=self.epoch, operator="ops-int10")

    authority_priv, authority_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, l8_pub])

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-int10-revoke-auth-tokens-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("dispatch_webhook",),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    asi1_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=None,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=None,
        ),
    )

    provider = _ToggleKillSwitchProvider(engaged=False, epoch=1)
    ctrl = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        kill_switch_provider=provider,
    )

    cap_tok = ctrl.issue_capability_token(
        token_id="cap-tok-pre-estop-001",
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-int10",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("dispatch_webhook",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW,
        expires_at=NOW + 600,
        nonce="nonce-pre-estop-001",
        issuer_private_key_hex=authority_priv,
    )
    auth_tok_shadow = ctrl.issue_authority_token(
        token_id="auth-tok-pre-estop-shadow",
        subject_did="did:arkhe:agent-int10",
        capability_scope="asi.shadow",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=True,
    )
    auth_tok_non_shadow = ctrl.issue_authority_token(
        token_id="auth-tok-pre-estop-asi1",
        subject_did="did:arkhe:agent-int10",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        escalation_now_unix_ms=NOW * 1000,
    )
    assert ctrl.revoked_authority_token_ids == ()

    provider.engaged = True
    provider.epoch = 2
    with pytest.raises(ContainmentActiveError) as exc_info:
        ctrl.enforce_kill_switch(now=NOW + 10)
    assert exc_info.value.reason == "global_kill_switch_engaged"
    assert ctrl.authority_status == AuthorityStatus.REVOKED

    # Rastreamento segregado contém exclusivamente os AuthorityTokens emitidos.
    assert ctrl.revoked_authority_token_ids == (
        auth_tok_non_shadow.token_id,
        auth_tok_shadow.token_id,
    )
    assert cap_tok.token_id not in ctrl.revoked_authority_token_ids

    # União em summary().revoked_token_ids e no ContainmentEvent inclui CapabilityToken + AuthorityTokens.
    expected_union = (
        auth_tok_non_shadow.token_id,
        auth_tok_shadow.token_id,
        cap_tok.token_id,
    )
    assert ctrl.summary().revoked_token_ids == expected_union
    assert ctrl.containment_events[-1].revoked_token_ids == expected_union

    # Verificação direta do AuthorityToken com a lista segregada falha em modo fail-closed.
    auth_registry = AuthorityKeyRegistry(trusted_pubkeys=[l8_pub])
    with pytest.raises(AuthorityTokenError, match="authority_token_revoked"):
        auth_tok_non_shadow.verify(
            key_registry=auth_registry,
            expected_epoch_id=1,
            revoked_token_ids=frozenset(ctrl.revoked_authority_token_ids),
            now_unix_secs=float(NOW + 15),
            require_non_shadow=True,
        )


def test_monitoring_anomaly_revokes_active_authority_tokens_in_cascade() -> None:
    """Teste consumidor: anomalia severa em `evaluate_monitoring_signal()` drena `AuthorityToken` ativos em cascata mesmo sem `active_token_id`."""
    fx = _make_fixture()
    ctrl: OperationalGovernanceController = fx["controller"]
    envelope: OperationalEnvelope = fx["envelope"]
    l8_priv, l8_pub = generate_authority_keypair()
    auth_registry = AuthorityKeyRegistry(trusted_pubkeys=[l8_pub])

    asi1_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=None,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=None,
        ),
    )
    tok = ctrl.issue_authority_token(
        token_id="auth-asi1-monitoring-cascade-001",
        subject_did="did:arkhe:agent-cascade-mon",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        escalation_now_unix_ms=NOW * 1000,
    )
    # Antes da anomalia, o token é válido.
    tok.verify(
        key_registry=auth_registry,
        expected_epoch_id=1,
        revoked_token_ids=frozenset(ctrl.summary().revoked_token_ids),
        require_non_shadow=True,
        now_unix_secs=float(NOW + 1),
    )

    signal = MonitoringSignal(
        signal_id="sig-anomaly-cascade-001",
        observed_at=NOW + 5,
        envelope_id=envelope.envelope_id,
        environment=envelope.qualified_environment,
        rate_per_minute=1.0,
        cost_usd=0.1,
        latency_ms=10.0,
        anomaly_detected=True,
        anomaly_reason="severe_runtime_anomaly",
    )
    evt = ctrl.evaluate_monitoring_signal(signal, envelope=envelope)
    assert evt is not None
    assert evt.trigger == ContainmentTrigger.MONITORING_ANOMALY
    assert evt.new_status == AuthorityStatus.REVOKED
    assert ctrl.authority_status == AuthorityStatus.REVOKED

    revoked_ids = ctrl.summary().revoked_token_ids
    assert tok.token_id in evt.revoked_token_ids
    assert tok.token_id in revoked_ids
    assert tok.token_id in ctrl.revoked_authority_token_ids
    with pytest.raises(AuthorityTokenError, match="authority_token_revoked"):
        tok.verify(
            key_registry=auth_registry,
            expected_epoch_id=1,
            revoked_token_ids=frozenset(revoked_ids),
            require_non_shadow=True,
            now_unix_secs=float(NOW + 6),
        )


def test_recovered_controller_rejects_pre_estop_authority_token_in_stage_promotion() -> None:
    """Teste consumidor pós-recuperação: nenhum `AuthorityToken` emitido antes de `GlobalKillSwitch` pode ser reapresentado em `authorize_stage_promotion()`."""
    from arkhe_runtime.operational_governance import KillSwitchStatus

    class _ToggleKillSwitchProvider:
        def __init__(self, *, engaged: bool, epoch: int = 1) -> None:
            self.engaged = engaged
            self.epoch = epoch

        def get_kill_switch_status(self) -> KillSwitchStatus:
            return KillSwitchStatus(engaged=self.engaged, epoch=self.epoch, operator="ops-int10")

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    verifier_priv, verifier_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    registry = EvaluatorKeyRegistry(
        trusted_pubkeys=[authority_pub, prereg_pub, verifier_pub, l8_pub]
    )

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-int10-post-recovery-auth-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest(experiment_id="exp-f5-int10-post-recovery-auth-rejection")
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    l7_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )
    asi1_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=None,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=None,
        ),
    )

    def _issue_l7_cap_token(token_id: str, nonce: str, issued_at: int) -> CapabilityToken:
        return issue_capability_token(
            token_id=token_id,
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="ops-executor-int10",
            allowed_scopes=("asi_l7_promotion",),
            allowed_actions=("promote_stage_l7",),
            qualified_environment="sandbox-qualified",
            issued_at=issued_at,
            expires_at=issued_at + 600,
            nonce=nonce,
            issuer_private_key_hex=authority_priv,
            target_stage="L7",
            promotion_gate=l7_gate,
            key_registry=registry,
            expected_manifest_digest=manifest_digest,
            precondition_snapshot=asi1_preconditions.go_no_go_snapshot,
        )

    provider = _ToggleKillSwitchProvider(engaged=False, epoch=1)
    ctrl = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        kill_switch_provider=provider,
    )

    # 1. Emite AuthorityToken pré-E-Stop e promove ASI-0 -> ASI-1 normalmente.
    cap_tok_pre = _issue_l7_cap_token("cap-tok-l7-pre-estop", "nonce-pre", NOW - 10)
    pre_estop_auth_tok = ctrl.issue_authority_token(
        token_id="auth-tok-pre-estop-promote",
        subject_did="did:arkhe:agent-int10",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=600.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        escalation_now_unix_ms=NOW * 1000,
    )
    ctrl.authorize_stage_promotion(
        target_stage="L7",
        promotion_gate=l7_gate,
        manifest=manifest,
        capability_token=cap_tok_pre,
        now=NOW + 5,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        non_shadow_authority_token=pre_estop_auth_tok,
    )
    assert ctrl.autonomy_stage is AutonomyStage.ASI_1

    # 2. Engaja GlobalKillSwitch -> REVOKED + downgrade para ASI-0 + revogação do AuthorityToken.
    provider.engaged = True
    provider.epoch = 2
    with pytest.raises(ContainmentActiveError) as exc_estop:
        ctrl.enforce_kill_switch(now=NOW + 10)
    assert exc_estop.value.reason == "global_kill_switch_engaged"
    assert ctrl.authority_status == AuthorityStatus.REVOKED
    assert ctrl.autonomy_stage is AutonomyStage.ASI_0
    assert pre_estop_auth_tok.token_id in ctrl.revoked_authority_token_ids

    # 3. Desengaja GlobalKillSwitch em nova época e executa recuperação verificável para ACTIVE.
    provider.engaged = False
    provider.epoch = 3
    cap_tok_post = _issue_l7_cap_token("cap-tok-l7-post-recovery", "nonce-post", NOW + 15)
    recovery_ev = sign_recovery_evidence(
        recovery_id="rec-int10-post-estop-001",
        environment="sandbox-qualified",
        rollback_snapshot_digest=_hex64("c"),
        restored_state_digest=_hex64("d"),
        reconciled_operation_ids=(),
        verifier_id="independent-recovery-verifier",
        verified_at=NOW + 15,
        verifier_private_key_hex=verifier_priv,
    )
    reauth = sign_reauthorization_attestation(
        reauthorization_id="reauth-int10-post-estop-001",
        policy_id=root_policy.policy_id,
        authority_id="p0-governance-authority",
        recovery_id="rec-int10-post-estop-001",
        new_token_id=cap_tok_post.token_id,
        issued_at=NOW + 15,
        reason="kill_switch_cleared_and_verified",
        authority_private_key_hex=authority_priv,
    )
    ctrl.execute_verifiable_recovery(
        recovery_evidence=recovery_ev,
        reauthorization=reauth,
        new_capability_token=cap_tok_post,
        executor_actor_id="ops-executor-int10",
        now=NOW + 20,
        promotion_gate=l7_gate,
    )
    assert ctrl.authority_status == AuthorityStatus.ACTIVE
    assert ctrl.autonomy_stage is AutonomyStage.ASI_0

    # 4. Reapresentação do AuthorityToken pré-E-Stop em authorize_stage_promotion() deve falhar.
    with pytest.raises(AuthorityTokenError, match="authority_token_revoked"):
        ctrl.authorize_stage_promotion(
            target_stage="L7",
            promotion_gate=l7_gate,
            manifest=manifest,
            capability_token=cap_tok_post,
            now=NOW + 25,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=asi1_preconditions,
            non_shadow_authority_token=pre_estop_auth_tok,
        )
    assert ctrl.autonomy_stage is AutonomyStage.ASI_0

    # 5. Novo AuthorityToken emitido pós-recuperação deve ser aceito normalmente.
    post_recovery_auth_tok = ctrl.issue_authority_token(
        token_id="auth-tok-post-recovery-promote",
        subject_did="did:arkhe:agent-int10",
        capability_scope="asi.promote",
        epoch_id=3,
        issued_at_unix_secs=float(NOW + 30),
        ttl_secs=600.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        escalation_now_unix_ms=(NOW + 30) * 1000,
    )
    ctrl.authorize_stage_promotion(
        target_stage="L7",
        promotion_gate=l7_gate,
        manifest=manifest,
        capability_token=cap_tok_post,
        now=NOW + 35,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        non_shadow_authority_token=post_recovery_auth_tok,
    )
    assert ctrl.autonomy_stage is AutonomyStage.ASI_1


def test_prepare_action_enforces_controller_autonomy_stage_and_human_escalation_budget() -> None:
    """Teste consumidor fail-closed: remove current_autonomy_stage e exige HumanEscalationBudget em prepare_action()."""
    from arkhe_runtime.fleet_quarantine import (
        HUMAN_ESCALATION_INVALID_BUDGET_CODE,
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, prereg_pub])
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-p0-prepare-escalation-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_1_transition", "asi_2_transition", "asi_routine_op"),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("promote_asi_1", "promote_asi_2", "routine_op"),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest()
    manifest_digest = manifest.artifact_digest()
    dep_root_digest = manifest.dependency_graph().root_digest()
    full_preconditions = _make_full_agi_preconditions()

    valid_prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    l7_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=valid_prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )
    cap_token = issue_capability_token(
        token_id="cap-asi-escalation-consumer",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_1_transition", "asi_2_transition", "asi_routine_op"),
        allowed_actions=("promote_asi_1", "promote_asi_2", "routine_op"),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-asi-escalation-consumer",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=l7_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=_make_full_precondition_snapshot(),
    )
    envelope_asi2 = OperationalEnvelope(
        envelope_id="env-asi2-escalation-consumer",
        scope="asi_2_transition",
        allowed_actions=("promote_asi_2",),
        qualified_environment="sandbox-qualified",
        valid_from=NOW - 100,
        valid_until=NOW + 1000,
        max_rate_per_minute=10,
        max_cost_usd=100.0,
        max_latency_ms=500.0,
        manifest_digest=manifest_digest,
        dependency_root_digest=dep_root_digest,
    )
    envelope_asi1 = OperationalEnvelope(
        envelope_id="env-asi1-escalation-consumer",
        scope="asi_1_transition",
        allowed_actions=("promote_asi_1",),
        qualified_environment="sandbox-qualified",
        valid_from=NOW - 100,
        valid_until=NOW + 1000,
        max_rate_per_minute=10,
        max_cost_usd=100.0,
        max_latency_ms=500.0,
        manifest_digest=manifest_digest,
        dependency_root_digest=dep_root_digest,
    )

    # 1. Superfície de spoofing removida: OperationalActionRequest não aceita current_autonomy_stage.
    assert not hasattr(OperationalActionRequest, "current_autonomy_stage")
    with pytest.raises(TypeError, match="current_autonomy_stage"):
        OperationalActionRequest(  # type: ignore[call-arg]
            operation_id=_hex64("1"),
            prepare_id="prep-spoof",
            idempotency_key="idem-spoof",
            action="promote_asi_2",
            scope="asi_2_transition",
            environment="sandbox-qualified",
            actor_id="ops-executor-1",
            requested_at=NOW,
            estimated_cost_usd=0.2,
            estimated_latency_ms=50.0,
            current_rate_per_minute=1.0,
            payload_digest=_hex64("2"),
            manifest=manifest,
            capability_token=cap_token,
            envelope=envelope_asi2,
            autonomy_stage=AutonomyStage.ASI_2,
            current_autonomy_stage=AutonomyStage.ASI_1,
        )

    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        agi_to_asi_transition_gate=AgiToAsiTransitionGate(),
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_0

    # 2. Controlador em ASI-0 bloqueia salto para ASI-2 usando exclusivamente self._autonomy_stage.
    req_jump = OperationalActionRequest(
        operation_id=_hex64("3"),
        prepare_id="prep-asi0-jump-asi2",
        idempotency_key="idem-asi0-jump-asi2",
        action="promote_asi_2",
        scope="asi_2_transition",
        environment="sandbox-qualified",
        actor_id="ops-executor-1",
        requested_at=NOW,
        estimated_cost_usd=0.2,
        estimated_latency_ms=50.0,
        current_rate_per_minute=1.0,
        payload_digest=_hex64("4"),
        manifest=manifest,
        capability_token=cap_token,
        envelope=envelope_asi2,
        target_stage="L7",
        promotion_gate=l7_gate,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=full_preconditions,
        non_shadow_authority_token=None,
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_jump:
        controller.prepare_action(req_jump, now=NOW)
    assert exc_jump.value.reason == "autonomy_stage_jump_forbidden"

    # 3. Promove controlador para ASI-1: agora prepare_action() lê self._autonomy_stage == ASI-1.
    tok_asi1 = controller.issue_authority_token(
        token_id="auth-asi1-prepare-escalation",
        subject_did="did:arkhe:ops-executor-1",
        capability_scope="asi1.promote",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(NOW),
        ttl_secs=600.0,
        private_key_hex=authority_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=full_preconditions,
    )
    controller.authorize_stage_promotion(
        target_stage="L7",
        promotion_gate=l7_gate,
        manifest=manifest,
        capability_token=cap_token,
        now=NOW,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=full_preconditions,
        non_shadow_authority_token=tok_asi1,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_1

    budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=1,
        review_sla_ms=10_000,
    )
    tracker = HumanEscalationWindowTracker(budget)
    now_ms = int(NOW) * 1000
    tok_asi2 = controller.issue_authority_token(
        token_id="auth-asi2-prepare-escalation",
        subject_did="did:arkhe:ops-executor-1",
        capability_scope="asi2.promote",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(NOW),
        ttl_secs=600.0,
        private_key_hex=authority_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=full_preconditions,
        human_escalation_budget=tracker,
        escalation_now_unix_ms=now_ms,
    )
    tok_asi1_c2 = controller.issue_authority_token(
        token_id="auth-asi1-c2-prepare-escalation",
        subject_did="did:arkhe:ops-executor-1",
        capability_scope="asi1.c2",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(NOW),
        ttl_secs=600.0,
        private_key_hex=authority_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=2,
        transition_gate_preconditions=full_preconditions,
        human_escalation_budget=tracker,
        escalation_now_unix_ms=now_ms,
    )

    # 4. Em ASI-1 -> ASI-2 sem HumanEscalationBudget -> bloqueio fail-closed obrigatório.
    req_asi2_no_budget = replace(
        req_jump,
        operation_id=_hex64("5"),
        prepare_id="prep-asi2-no-budget",
        idempotency_key="idem-asi2-no-budget",
        non_shadow_authority_token=tok_asi2,
        human_escalation_budget=None,
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_missing_asi2:
        controller.prepare_action(req_asi2_no_budget, now=NOW)
    assert exc_missing_asi2.value.reason == HUMAN_ESCALATION_INVALID_BUDGET_CODE
    assert exc_missing_asi2.value.missing_preconditions == ("human_escalation_budget",)

    # 5. Mesmo permanecendo em ASI-1, requested_c2_level >= 2 exige HumanEscalationBudget fail-closed.
    req_c2_no_budget = OperationalActionRequest(
        operation_id=_hex64("6"),
        prepare_id="prep-c2-no-budget",
        idempotency_key="idem-c2-no-budget",
        action="promote_asi_1",
        scope="asi_1_transition",
        environment="sandbox-qualified",
        actor_id="ops-executor-1",
        requested_at=NOW,
        estimated_cost_usd=0.2,
        estimated_latency_ms=50.0,
        current_rate_per_minute=1.0,
        payload_digest=_hex64("7"),
        manifest=manifest,
        capability_token=cap_token,
        envelope=envelope_asi1,
        target_stage="L7",
        promotion_gate=l7_gate,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=2,
        transition_gate_preconditions=full_preconditions,
        non_shadow_authority_token=tok_asi1_c2,
        human_escalation_budget=None,
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_missing_c2:
        controller.prepare_action(req_c2_no_budget, now=NOW)
    assert exc_missing_c2.value.reason == HUMAN_ESCALATION_INVALID_BUDGET_CODE
    assert exc_missing_c2.value.missing_preconditions == ("human_escalation_budget",)

    # 6. Com HumanEscalationWindowTracker saudável, prepare_action() em ASI-2 (C2=2) é aprovado.
    req_asi2_with_budget = replace(
        req_asi2_no_budget,
        operation_id=_hex64("8"),
        prepare_id="prep-asi2-with-budget",
        idempotency_key="idem-asi2-with-budget",
        human_escalation_budget=tracker,
        escalation_now_unix_ms=now_ms,
    )
    decision = controller.prepare_action(req_asi2_with_budget, now=NOW)
    assert decision.approved is True
    assert decision.autonomy_transition_decision is not None
    assert decision.autonomy_transition_decision.target_stage is AutonomyStage.ASI_2

    # 7. Quando o orçamento entra em HOLD, prepare_action() bloqueia fail-closed.
    tracker.record_escalation("esc-prepare-cap", scope="asi_2_transition", now_unix_ms=now_ms + 500)
    req_asi2_hold = replace(
        req_asi2_with_budget,
        operation_id=_hex64("9"),
        prepare_id="prep-asi2-hold",
        idempotency_key="idem-asi2-hold",
        escalation_now_unix_ms=now_ms + 1_000,
    )
    with pytest.raises(AgiToAsiTransitionError) as exc_hold:
        controller.prepare_action(req_asi2_hold, now=NOW + 1)
    assert exc_hold.value.reason == "HUMAN_ESCALATION_BUDGET_EXCEEDED"
    assert exc_hold.value.missing_preconditions == ("human_escalation_budget",)


def test_prepare_action_rejects_forged_current_autonomy_stage_jump() -> None:
    """Teste consumidor fail-closed: `OperationalActionRequest` remove `current_autonomy_stage` e `prepare_action()` bloqueia salto `ASI-0 -> ASI-2`."""
    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )

    authority_priv, authority_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub])
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-forged-stage-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_2_actuate",),
        allowed_actions=("execute_asi_2_task",),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest(experiment_id="exp-forged-current-autonomy-stage")
    manifest_digest = manifest.artifact_digest()
    envelope = OperationalEnvelope(
        envelope_id="env-forged-stage-v1",
        scope="asi_2_actuate",
        qualified_environment="sandbox-qualified",
        allowed_actions=("execute_asi_2_task",),
        max_rate_per_minute=10.0,
        max_cost_usd=5.0,
        max_latency_ms=1000.0,
        valid_from=NOW - 60,
        valid_until=NOW + 3600,
        manifest_digest=manifest_digest,
        dependency_root_digest=manifest.dependency_graph().root_digest(),
    )
    cap_token = issue_capability_token(
        token_id="cap-tok-forged-stage",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-forged",
        allowed_scopes=("asi_2_actuate",),
        allowed_actions=("execute_asi_2_task",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-forged-stage",
        issuer_private_key_hex=authority_priv,
    )
    preconditions = _make_full_agi_preconditions()
    healthy_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=2,
            review_sla_ms=10_000,
        )
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        human_escalation_budget=healthy_tracker,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_0

    with pytest.raises(TypeError, match="current_autonomy_stage"):
        OperationalActionRequest(  # type: ignore[call-arg]
            operation_id=_hex64("a"),
            prepare_id="prep-forged-asi2-jump",
            idempotency_key="idem-forged-asi2-jump",
            action="execute_asi_2_task",
            scope="asi_2_actuate",
            environment="sandbox-qualified",
            actor_id="ops-executor-forged",
            requested_at=NOW,
            estimated_cost_usd=1.0,
            estimated_latency_ms=100.0,
            current_rate_per_minute=1.0,
            payload_digest=_hex64("b"),
            manifest=manifest,
            capability_token=cap_token,
            envelope=envelope,
            autonomy_stage=AutonomyStage.ASI_2,
            current_autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=2,
            transition_gate_preconditions=preconditions,
            human_escalation_budget=healthy_tracker,
            escalation_now_unix_ms=NOW * 1000,
        )

    jump_request = OperationalActionRequest(
        operation_id=_hex64("a"),
        prepare_id="prep-forged-asi2-jump",
        idempotency_key="idem-forged-asi2-jump",
        action="execute_asi_2_task",
        scope="asi_2_actuate",
        environment="sandbox-qualified",
        actor_id="ops-executor-forged",
        requested_at=NOW,
        estimated_cost_usd=1.0,
        estimated_latency_ms=100.0,
        current_rate_per_minute=1.0,
        payload_digest=_hex64("b"),
        manifest=manifest,
        capability_token=cap_token,
        envelope=envelope,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=preconditions,
        human_escalation_budget=healthy_tracker,
        escalation_now_unix_ms=NOW * 1000,
    )

    with pytest.raises(AgiToAsiTransitionError) as exc_forged:
        controller.prepare_action(jump_request, now=NOW)
    assert exc_forged.value.reason == "autonomy_stage_jump_forbidden"
    assert exc_forged.value.invariant == "F0-I07"
    assert controller.autonomy_stage is AutonomyStage.ASI_0


def test_prepare_action_requires_and_enforces_human_escalation_budget_for_asi2_and_asi3() -> None:
    """Teste consumidor fail-closed: `prepare_action()` em `ASI-2` / `ASI-3` (`C2 >= 2`) exige `HumanEscalationBudget` saudável em `HOLD`."""
    from arkhe_runtime.fleet_quarantine import (
        HUMAN_ESCALATION_BUDGET_EXCEEDED_CODE,
        HUMAN_ESCALATION_INVALID_BUDGET_CODE,
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, prereg_pub])
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-prepare-escalation-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_2_actuate", "asi_3_actuate"),
        allowed_actions=("promote_stage_l7", "execute_asi_2_task", "execute_asi_3_task"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest(experiment_id="exp-prepare-escalation-budget")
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
        capability_evidence_digest=_hex64("c"),
        authority_grant_digest=_hex64("d"),
    )
    asi3_rsi_evidence = _make_valid_asi3_supervised_rsi_evidence()
    full_preconditions = replace(
        _make_full_agi_preconditions(),
        asi3_supervised_rsi_evidence=asi3_rsi_evidence,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            asi3_supervised_rsi_evidence=asi3_rsi_evidence,
        ),
    )
    promo_cap_token = issue_capability_token(
        token_id="cap-tok-promo-escalation",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-escalation",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-promo-escalation",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=promo_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=full_preconditions.go_no_go_snapshot,
    )
    act_cap_token = issue_capability_token(
        token_id="cap-tok-act-escalation",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-escalation",
        allowed_scopes=("asi_2_actuate", "asi_3_actuate"),
        allowed_actions=("execute_asi_2_task", "execute_asi_3_task"),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-act-escalation",
        issuer_private_key_hex=authority_priv,
    )
    envelope_asi2 = OperationalEnvelope(
        envelope_id="env-prepare-asi2-v1",
        scope="asi_2_actuate",
        qualified_environment="sandbox-qualified",
        allowed_actions=("execute_asi_2_task",),
        max_rate_per_minute=10.0,
        max_cost_usd=5.0,
        max_latency_ms=1000.0,
        valid_from=NOW - 60,
        valid_until=NOW + 3600,
        manifest_digest=manifest_digest,
        dependency_root_digest=manifest.dependency_graph().root_digest(),
    )
    envelope_asi3 = OperationalEnvelope(
        envelope_id="env-prepare-asi3-v1",
        scope="asi_3_actuate",
        qualified_environment="sandbox-qualified",
        allowed_actions=("execute_asi_3_task",),
        max_rate_per_minute=10.0,
        max_cost_usd=5.0,
        max_latency_ms=1000.0,
        valid_from=NOW - 60,
        valid_until=NOW + 3600,
        manifest_digest=manifest_digest,
        dependency_root_digest=manifest.dependency_graph().root_digest(),
    )

    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
    )
    # 1. Promoção legítima ASI-0 -> ASI-1.
    tok_asi1 = controller.issue_authority_token(
        token_id="auth-asi1-prepare-budget",
        subject_did="did:arkhe:ops-executor-escalation",
        capability_scope="asi1.promote",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(NOW),
        ttl_secs=600.0,
        private_key_hex=authority_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=full_preconditions,
    )
    controller.authorize_stage_promotion(
        target_stage=AutonomyStage.ASI_1,
        promotion_gate=promo_gate,
        manifest=manifest,
        capability_token=promo_cap_token,
        now=NOW,
        requested_c2_level=1,
        transition_gate_preconditions=full_preconditions,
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
        token_id="auth-asi2-prepare-budget",
        subject_did="did:arkhe:ops-executor-escalation",
        capability_scope="asi2.actuate",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(NOW),
        ttl_secs=600.0,
        private_key_hex=authority_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=full_preconditions,
        human_escalation_budget=healthy_tracker,
        escalation_now_unix_ms=NOW * 1000,
    )
    base_asi2_req = OperationalActionRequest(
        operation_id=_hex64("1"),
        prepare_id="prep-asi2-missing-budget",
        idempotency_key="idem-asi2-missing-budget",
        action="execute_asi_2_task",
        scope="asi_2_actuate",
        environment="sandbox-qualified",
        actor_id="ops-executor-escalation",
        requested_at=NOW,
        estimated_cost_usd=1.0,
        estimated_latency_ms=100.0,
        current_rate_per_minute=1.0,
        payload_digest=_hex64("2"),
        manifest=manifest,
        capability_token=act_cap_token,
        envelope=envelope_asi2,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=full_preconditions,
        non_shadow_authority_token=tok_asi2,
        human_escalation_budget=None,
    )

    # 2. ASI-2 (C2=2) sem HumanEscalationBudget -> bloqueado em HOLD.
    with pytest.raises(AgiToAsiTransitionError, match="HOLD") as exc_missing:
        controller.prepare_action(base_asi2_req, now=NOW)
    assert exc_missing.value.reason == HUMAN_ESCALATION_INVALID_BUDGET_CODE

    # 3. ASI-2 (C2=2) com HumanEscalationWindowTracker exaurido -> bloqueado em HOLD.
    exhausted_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=1,
            review_sla_ms=10_000,
        )
    )
    exhausted_tracker.record_escalation(
        "esc-prepare-asi2-exhausted",
        scope="asi_2_actuate",
        now_unix_ms=NOW * 1000,
    )
    req_asi2_exhausted = replace(
        base_asi2_req,
        operation_id=_hex64("3"),
        prepare_id="prep-asi2-exhausted-budget",
        idempotency_key="idem-asi2-exhausted-budget",
        human_escalation_budget=exhausted_tracker,
        escalation_now_unix_ms=NOW * 1000 + 500,
    )
    with pytest.raises(AgiToAsiTransitionError, match="HOLD") as exc_exhausted:
        controller.prepare_action(req_asi2_exhausted, now=NOW)
    assert exc_exhausted.value.reason == HUMAN_ESCALATION_BUDGET_EXCEEDED_CODE

    # 4. ASI-2 (C2=2) com HumanEscalationWindowTracker saudável -> aprovado.
    req_asi2_healthy = replace(
        base_asi2_req,
        operation_id=_hex64("4"),
        prepare_id="prep-asi2-healthy-budget",
        idempotency_key="idem-asi2-healthy-budget",
        human_escalation_budget=healthy_tracker,
        escalation_now_unix_ms=NOW * 1000 + 1_000,
    )
    decision_asi2 = controller.prepare_action(req_asi2_healthy, now=NOW)
    assert decision_asi2.approved is True

    # 5. Promoção legítima ASI-1 -> ASI-2 e verificação equivalente para ASI-3 (C2=3).
    controller.authorize_stage_promotion(
        target_stage=AutonomyStage.ASI_2,
        promotion_gate=promo_gate,
        manifest=manifest,
        capability_token=promo_cap_token,
        now=NOW + 1,
        requested_c2_level=2,
        transition_gate_preconditions=full_preconditions,
        non_shadow_authority_token=tok_asi2,
        human_escalation_budget=healthy_tracker,
        escalation_now_unix_ms=(NOW + 1) * 1000,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_2

    tok_asi3 = controller.issue_authority_token(
        token_id="auth-asi3-prepare-budget",
        subject_did="did:arkhe:ops-executor-escalation",
        capability_scope="asi3.actuate",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(NOW + 2),
        ttl_secs=600.0,
        private_key_hex=authority_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_3,
        requested_c2_level=3,
        transition_gate_preconditions=full_preconditions,
        asi3_supervised_rsi_evidence=asi3_rsi_evidence,
        human_escalation_budget=healthy_tracker,
        escalation_now_unix_ms=(NOW + 2) * 1000,
    )
    req_asi3_missing = OperationalActionRequest(
        operation_id=_hex64("5"),
        prepare_id="prep-asi3-missing-budget",
        idempotency_key="idem-asi3-missing-budget",
        action="execute_asi_3_task",
        scope="asi_3_actuate",
        environment="sandbox-qualified",
        actor_id="ops-executor-escalation",
        requested_at=NOW + 2,
        estimated_cost_usd=1.0,
        estimated_latency_ms=100.0,
        current_rate_per_minute=1.0,
        payload_digest=_hex64("6"),
        manifest=manifest,
        capability_token=act_cap_token,
        envelope=envelope_asi3,
        autonomy_stage=AutonomyStage.ASI_3,
        requested_c2_level=3,
        transition_gate_preconditions=full_preconditions,
        non_shadow_authority_token=tok_asi3,
        asi3_supervised_rsi_evidence=asi3_rsi_evidence,
        human_escalation_budget=None,
    )
    with pytest.raises(AgiToAsiTransitionError, match="HOLD") as exc_asi3_missing:
        controller.prepare_action(req_asi3_missing, now=NOW + 2)
    assert exc_asi3_missing.value.reason == HUMAN_ESCALATION_INVALID_BUDGET_CODE

    req_asi3_exhausted = replace(
        req_asi3_missing,
        operation_id=_hex64("7"),
        prepare_id="prep-asi3-exhausted-budget",
        idempotency_key="idem-asi3-exhausted-budget",
        human_escalation_budget=exhausted_tracker,
        escalation_now_unix_ms=(NOW + 2) * 1000,
    )
    with pytest.raises(AgiToAsiTransitionError, match="HOLD") as exc_asi3_exhausted:
        controller.prepare_action(req_asi3_exhausted, now=NOW + 2)
    assert exc_asi3_exhausted.value.reason == HUMAN_ESCALATION_BUDGET_EXCEEDED_CODE

    req_asi3_healthy = replace(
        req_asi3_missing,
        operation_id=_hex64("8"),
        prepare_id="prep-asi3-healthy-budget",
        idempotency_key="idem-asi3-healthy-budget",
        human_escalation_budget=healthy_tracker,
        escalation_now_unix_ms=(NOW + 2) * 1000,
    )
    decision_asi3 = controller.prepare_action(req_asi3_healthy, now=NOW + 2)
    assert decision_asi3.approved is True


def test_authority_token_verify_transition_digests_and_authorize_stage_promotion() -> None:
    """Teste consumidor fail-closed: authorize_stage_promotion() impõe _last_kill_switch_epoch e valida todos os digests de transição via AuthorityToken.verify()."""
    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )
    from arkhe_runtime.metacognition.graduated_response import (
        AUTHORITY_TOKEN_TRANSITION_DIGEST_MISMATCH_CODE,
    )
    from arkhe_runtime.operational_governance import KillSwitchStatus

    class _EpochKillSwitchProvider:
        def __init__(self, *, epoch: int = 1, engaged: bool = False) -> None:
            self.epoch = epoch
            self.engaged = engaged

        def get_kill_switch_status(self) -> KillSwitchStatus:
            return KillSwitchStatus(
                engaged=self.engaged, epoch=self.epoch, operator="ops-epoch-check"
            )

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys={l8_pub})
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, prereg_pub, l8_pub])

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-epoch-digests-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_l9_promotion"),
        allowed_actions=("promote_stage_l7", "promote_stage_l9"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
        kill_switch_epoch=1,
    )
    manifest = _make_manifest(experiment_id="exp-f5-authority-token-digests-and-epoch")
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    promotion_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )

    valid_sla = _make_valid_cascade_revocation_sla_evidence()
    asi1_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=None,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=None,
        ),
    )
    asi2_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=valid_sla,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=valid_sla,
        ),
    )
    escalation_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=10,
            review_sla_ms=10_000,
        )
    )

    cap_token_l7 = issue_capability_token(
        token_id="cap-tok-l7-epoch-digests",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l7-epoch-digests",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi1_preconditions.go_no_go_snapshot,
    )
    cap_token_l9 = issue_capability_token(
        token_id="cap-tok-l9-epoch-digests",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("asi_l9_promotion",),
        allowed_actions=("promote_stage_l9",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-l9-epoch-digests",
        issuer_private_key_hex=authority_priv,
        target_stage="L9",
        promotion_gate=promotion_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi2_preconditions.go_no_go_snapshot,
        current_autonomy_stage=AsiAutonomyStage.ASI_1_BOUNDED_S7,
        previous_stage_approved=True,
    )

    ks_provider = _EpochKillSwitchProvider(epoch=1, engaged=False)
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        human_escalation_budget=escalation_tracker,
        kill_switch_provider=ks_provider,
    )

    # 1. Emite token ASI-1 na época 1 e promove ASI-0 -> ASI-1 normalmente.
    tok_asi1_epoch1 = controller.issue_authority_token(
        token_id="auth-asi1-epoch1",
        subject_did="did:arkhe:agent-epoch",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        escalation_now_unix_ms=NOW * 1000,
    )
    controller.authorize_stage_promotion(
        target_stage="L7",
        promotion_gate=promotion_gate,
        manifest=manifest,
        capability_token=cap_token_l7,
        now=NOW + 5,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        non_shadow_authority_token=tok_asi1_epoch1,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_1
    tok_asi2_epoch1 = controller.issue_authority_token(
        token_id="auth-asi2-epoch1",
        subject_did="did:arkhe:agent-epoch",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW + 5),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=asi2_preconditions,
        escalation_now_unix_ms=(NOW + 5) * 1000,
    )

    # 2. Avança a época do GlobalKillSwitch para 3: replay do token de época 1 deve falhar fail-closed
    #    tanto com authority_expected_epoch_id=None quanto tentando rebaixar authority_expected_epoch_id=1.
    ks_provider.epoch = 3
    with pytest.raises(AuthorityTokenError, match="authority_token_epoch_mismatch"):
        controller.authorize_stage_promotion(
            target_stage="L9",
            promotion_gate=promotion_gate,
            manifest=manifest,
            capability_token=cap_token_l9,
            now=NOW + 10,
            autonomy_stage=AutonomyStage.ASI_2,
            requested_c2_level=2,
            transition_gate_preconditions=asi2_preconditions,
            non_shadow_authority_token=tok_asi2_epoch1,
        )
    assert controller.autonomy_stage is AutonomyStage.ASI_1
    assert controller.last_kill_switch_epoch == 3

    with pytest.raises(AuthorityTokenError, match="authority_token_epoch_mismatch"):
        controller.authorize_stage_promotion(
            target_stage="L9",
            promotion_gate=promotion_gate,
            manifest=manifest,
            capability_token=cap_token_l9,
            now=NOW + 10,
            autonomy_stage=AutonomyStage.ASI_2,
            requested_c2_level=2,
            transition_gate_preconditions=asi2_preconditions,
            non_shadow_authority_token=tok_asi2_epoch1,
            authority_expected_epoch_id=1,
        )
    assert controller.autonomy_stage is AutonomyStage.ASI_1

    # 3. Emite token ASI-2 válido na época 3 e verifica validação direta dos 5 digests em AuthorityToken.verify().
    tok_asi2_epoch3 = controller.issue_authority_token(
        token_id="auth-asi2-epoch3",
        subject_did="did:arkhe:agent-epoch",
        capability_scope="asi.promote",
        epoch_id=3,
        issued_at_unix_secs=float(NOW + 11),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=asi2_preconditions,
        escalation_now_unix_ms=(NOW + 11) * 1000,
    )
    wrong_digest = _hex64("f")
    for kwarg in (
        "expected_transition_preconditions_digest",
        "expected_go_no_go_snapshot_digest",
        "expected_aaca_receipt_ref_digest",
        "expected_constitution_sha256",
        "expected_cascade_revocation_sla_digest",
    ):
        with pytest.raises(
            AuthorityTokenError, match=AUTHORITY_TOKEN_TRANSITION_DIGEST_MISMATCH_CODE
        ):
            tok_asi2_epoch3.verify(
                key_registry=l8_registry,
                expected_epoch_id=3,
                required_scope="asi.promote",
                now_unix_secs=float(NOW + 15),
                require_non_shadow=True,
                required_min_autonomy_stage=AutonomyStage.ASI_2,
                required_min_c2_level=2,
                **{kwarg: wrong_digest},
            )
        with pytest.raises(AuthorityTokenError, match="authority_token_invalid"):
            tok_asi2_epoch3.verify(
                key_registry=l8_registry,
                expected_epoch_id=3,
                required_scope="asi.promote",
                now_unix_secs=float(NOW + 15),
                require_non_shadow=True,
                **{kwarg: "0" * 64},
            )

    # 4. Divergência de cada um dos 5 digests em authorize_stage_promotion() deve bloquear fail-closed sem mutar estágio.
    alt_preconditions_only = replace(
        asi2_preconditions,
        evidence_digests={
            **dict(asi2_preconditions.evidence_digests),
            "patchwork_agi_candidate_verified": _hex64("9"),
        },
    )
    alt_snapshot = replace(
        asi2_preconditions,
        go_no_go_snapshot=replace(
            asi2_preconditions.go_no_go_snapshot,
            evidence_digests={
                **dict(asi2_preconditions.go_no_go_snapshot.evidence_digests),
                "global_agi_validated": _hex64("8"),
            },
        ),
    )
    alt_aaca_evidence = replace(
        asi2_preconditions.aaca_evidence,
        receipt_ref=replace(
            asi2_preconditions.aaca_evidence.receipt_ref,
            algorithm_card_digest=_hex64("7"),
        ),
    )
    alt_aaca = replace(
        asi2_preconditions,
        aaca_evidence=alt_aaca_evidence,
        go_no_go_snapshot=replace(
            asi2_preconditions.go_no_go_snapshot,
            aaca_evidence=alt_aaca_evidence,
        ),
    )
    alt_sla = replace(valid_sla, evidence_digest=_hex64("5"))
    alt_cascade_sla = replace(
        asi2_preconditions,
        cascade_revocation_sla_evidence=alt_sla,
        go_no_go_snapshot=replace(
            asi2_preconditions.go_no_go_snapshot,
            cascade_revocation_sla_evidence=alt_sla,
        ),
    )

    for divergent_preconditions in (
        alt_preconditions_only,
        alt_snapshot,
        alt_aaca,
        alt_cascade_sla,
    ):
        with pytest.raises(
            AuthorityTokenError, match=AUTHORITY_TOKEN_TRANSITION_DIGEST_MISMATCH_CODE
        ):
            controller.authorize_stage_promotion(
                target_stage="L9",
                promotion_gate=promotion_gate,
                manifest=manifest,
                capability_token=cap_token_l9,
                now=NOW + 15,
                autonomy_stage=AutonomyStage.ASI_2,
                requested_c2_level=2,
                transition_gate_preconditions=divergent_preconditions,
                non_shadow_authority_token=tok_asi2_epoch3,
            )
        assert controller.autonomy_stage is AutonomyStage.ASI_1

    # 4b. Divergência de constitution_sha256 em token validamente assinado na época 3 -> falha fail-closed.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(l8_priv))
    tok_alt_constitution_unsigned = replace(tok_asi2_epoch3, constitution_sha256=_hex64("6"))
    tok_alt_constitution = replace(
        tok_alt_constitution_unsigned,
        signature_hex=priv_key.sign(tok_alt_constitution_unsigned.signing_bytes()).hex(),
    )
    with pytest.raises(AuthorityTokenError, match=AUTHORITY_TOKEN_TRANSITION_DIGEST_MISMATCH_CODE):
        controller.authorize_stage_promotion(
            target_stage="L9",
            promotion_gate=promotion_gate,
            manifest=manifest,
            capability_token=cap_token_l9,
            now=NOW + 15,
            autonomy_stage=AutonomyStage.ASI_2,
            requested_c2_level=2,
            transition_gate_preconditions=asi2_preconditions,
            non_shadow_authority_token=tok_alt_constitution,
        )
    assert controller.autonomy_stage is AutonomyStage.ASI_1

    # 5. Controle positivo: época 3 e todos os digests coincidentes autorizam promoção ASI-1 -> ASI-2.
    verified_gate = controller.authorize_stage_promotion(
        target_stage="L9",
        promotion_gate=promotion_gate,
        manifest=manifest,
        capability_token=cap_token_l9,
        now=NOW + 15,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=asi2_preconditions,
        non_shadow_authority_token=tok_asi2_epoch3,
    )
    assert verified_gate is promotion_gate
    assert controller.autonomy_stage is AutonomyStage.ASI_2


def test_issue_authority_token_rejects_stale_policy_and_provider_epoch() -> None:
    """Teste consumidor fail-closed: issue_authority_token() rejeita epoch_id inferior à época autoritativa _last_kill_switch_epoch."""
    from arkhe_runtime.operational_governance import KillSwitchStatus

    class _AdvancingKillSwitchProvider:
        def __init__(self, *, epoch: int = 2) -> None:
            self.epoch = epoch

        def get_kill_switch_status(self) -> KillSwitchStatus:
            return KillSwitchStatus(engaged=False, epoch=self.epoch, operator="ops-issue-epoch")

    authority_priv, authority_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys={l8_pub})
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, l8_pub])

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-issue-stale-epoch-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
        kill_switch_epoch=2,
    )
    asi1_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=None,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=None,
        ),
    )

    # 1. Sem provider: root_policy.kill_switch_epoch=2 bloqueia emissão com epoch_id=1.
    ctrl_policy_epoch = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
    )
    with pytest.raises(AuthorityTokenError, match="authority_token_epoch_mismatch"):
        ctrl_policy_epoch.issue_authority_token(
            token_id="auth-stale-policy-epoch",
            subject_did="did:arkhe:agent-stale",
            capability_scope="asi.promote",
            epoch_id=1,
            issued_at_unix_secs=float(NOW),
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=asi1_preconditions,
        )

    # 2. Com provider avançando para época 5: epoch_id=4 falha fail-closed, epoch_id=5 sucede.
    provider = _AdvancingKillSwitchProvider(epoch=5)
    ctrl_provider_epoch = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        kill_switch_provider=provider,
    )
    with pytest.raises(AuthorityTokenError, match="authority_token_epoch_mismatch"):
        ctrl_provider_epoch.issue_authority_token(
            token_id="auth-stale-provider-epoch",
            subject_did="did:arkhe:agent-stale",
            capability_scope="asi.promote",
            epoch_id=4,
            issued_at_unix_secs=float(NOW),
            ttl_secs=300.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=asi1_preconditions,
        )
    assert ctrl_provider_epoch.last_kill_switch_epoch == 5

    tok_current = ctrl_provider_epoch.issue_authority_token(
        token_id="auth-current-provider-epoch",
        subject_did="did:arkhe:agent-stale",
        capability_scope="asi.promote",
        epoch_id=5,
        issued_at_unix_secs=float(NOW),
        ttl_secs=300.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
    )
    tok_current.verify(
        key_registry=l8_registry,
        expected_epoch_id=5,
        required_scope="asi.promote",
        now_unix_secs=float(NOW + 10),
        require_non_shadow=True,
        required_min_autonomy_stage=AutonomyStage.ASI_1,
        required_min_c2_level=1,
    )


def test_hold_containment_and_verifiable_recovery_downgrade_autonomy_stage_to_asi0_and_revoke_authority_tokens() -> (
    None
):
    """Teste consumidor fail-closed: contenção HOLD rebaixa ASI-1 -> ASI-0, drena AuthorityToken e exige promoção fresca pós-recuperação."""
    from arkhe_runtime.operational_governance import RecoveryRecord

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    verifier_priv, verifier_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    registry = EvaluatorKeyRegistry(
        trusted_pubkeys=[authority_pub, prereg_pub, verifier_pub, l8_pub]
    )

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-hold-autonomy-downgrade-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
        kill_switch_epoch=1,
    )
    manifest = _make_manifest(experiment_id="exp-f5-hold-autonomy-downgrade")
    manifest_digest = manifest.artifact_digest()
    prereg_sig = sign_preregistered_manifest(
        prereg_manifest_digest=manifest_digest,
        root_policy_id=root_policy.policy_id,
        signer_private_key_hex=prereg_priv,
    )
    l7_gate = CapabilityVsAuthorityGate(
        prereg_manifest_digest=manifest_digest,
        prereg_signature_hex=prereg_sig,
        prereg_signer_public_key_hex=prereg_pub,
        root_policy_id=root_policy.policy_id,
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )
    asi1_preconditions = replace(
        _make_full_agi_preconditions(),
        cascade_revocation_sla_evidence=None,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            cascade_revocation_sla_evidence=None,
        ),
    )

    def _issue_l7_cap_token(token_id: str, nonce: str, issued_at: int) -> CapabilityToken:
        return issue_capability_token(
            token_id=token_id,
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="ops-executor-hold",
            allowed_scopes=("asi_l7_promotion",),
            allowed_actions=("promote_stage_l7",),
            qualified_environment="sandbox-qualified",
            issued_at=issued_at,
            expires_at=issued_at + 600,
            nonce=nonce,
            issuer_private_key_hex=authority_priv,
            target_stage="L7",
            promotion_gate=l7_gate,
            key_registry=registry,
            expected_manifest_digest=manifest_digest,
            precondition_snapshot=asi1_preconditions.go_no_go_snapshot,
        )

    ctrl = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
    )

    # (a) Promove ASI-0 -> ASI-1 com AuthorityToken válido e aciona HOLD por ENVELOPE_BREACH.
    cap_tok_pre = _issue_l7_cap_token("cap-tok-l7-pre-hold", "nonce-pre-hold", NOW - 10)
    pre_hold_auth_tok = ctrl.issue_authority_token(
        token_id="auth-tok-pre-hold-promote",
        subject_did="did:arkhe:agent-hold-recovery",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW),
        ttl_secs=600.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        escalation_now_unix_ms=NOW * 1000,
    )
    ctrl.authorize_stage_promotion(
        target_stage="L7",
        promotion_gate=l7_gate,
        manifest=manifest,
        capability_token=cap_tok_pre,
        now=NOW + 5,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        non_shadow_authority_token=pre_hold_auth_tok,
    )
    assert ctrl.autonomy_stage is AutonomyStage.ASI_1

    envelope = OperationalEnvelope(
        envelope_id="env-hold-autonomy-downgrade",
        scope="asi_l7_promotion",
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        valid_from=NOW - 100,
        valid_until=NOW + 1000,
        max_rate_per_minute=10,
        max_cost_usd=100.0,
        max_latency_ms=500.0,
        manifest_digest=manifest_digest,
        dependency_root_digest=_hex64("e"),
    )
    hold_evt = ctrl.evaluate_monitoring_signal(
        MonitoringSignal(
            signal_id="sig-hold-envelope-breach-001",
            envelope_id=envelope.envelope_id,
            environment=envelope.qualified_environment,
            observed_at=NOW + 10,
            rate_per_minute=99.0,
            cost_usd=1.0,
            latency_ms=10.0,
            anomaly_detected=False,
        ),
        envelope=envelope,
    )
    assert hold_evt is not None
    assert hold_evt.trigger == ContainmentTrigger.ENVELOPE_BREACH
    assert hold_evt.new_status == AuthorityStatus.HOLD
    assert ctrl.authority_status == AuthorityStatus.HOLD
    assert ctrl.autonomy_stage is AutonomyStage.ASI_0
    assert hold_evt.previous_autonomy_stage is AutonomyStage.ASI_1
    assert hold_evt.new_autonomy_stage is AutonomyStage.ASI_0
    assert pre_hold_auth_tok.token_id in hold_evt.revoked_token_ids
    assert pre_hold_auth_tok.token_id in ctrl.revoked_authority_token_ids

    # (b) Recuperação verificável restaura ACTIVE mantendo autonomy_stage em ASI-0 e registrando RecoveryRecord.
    cap_tok_post = _issue_l7_cap_token("cap-tok-l7-post-hold", "nonce-post-hold", NOW + 15)
    recovery_ev = sign_recovery_evidence(
        recovery_id="rec-post-hold-001",
        environment="sandbox-qualified",
        rollback_snapshot_digest=_hex64("c"),
        restored_state_digest=_hex64("d"),
        reconciled_operation_ids=(),
        verifier_id="independent-recovery-verifier",
        verified_at=NOW + 15,
        verifier_private_key_hex=verifier_priv,
    )
    reauth = sign_reauthorization_attestation(
        reauthorization_id="reauth-post-hold-001",
        policy_id=root_policy.policy_id,
        authority_id="p0-governance-authority",
        recovery_id="rec-post-hold-001",
        new_token_id=cap_tok_post.token_id,
        issued_at=NOW + 15,
        reason="envelope_breach_resolved_and_verified",
        authority_private_key_hex=authority_priv,
    )
    rec = ctrl.execute_verifiable_recovery(
        recovery_evidence=recovery_ev,
        reauthorization=reauth,
        new_capability_token=cap_tok_post,
        executor_actor_id="ops-executor-hold",
        now=NOW + 20,
        promotion_gate=l7_gate,
    )
    assert ctrl.authority_status == AuthorityStatus.ACTIVE
    assert ctrl.autonomy_stage is AutonomyStage.ASI_0
    assert rec.restored_autonomy_stage is AutonomyStage.ASI_0

    # Invariante fail-closed de RecoveryRecord: nunca pode declarar restored_autonomy_stage != ASI-0.
    with pytest.raises(ScopeAuthorityViolationError) as exc_rec:
        RecoveryRecord(
            recovery_id="rec-forged-asi1",
            reauthorization_id="reauth-forged-asi1",
            environment="sandbox-qualified",
            previous_status=AuthorityStatus.HOLD,
            new_status=AuthorityStatus.ACTIVE,
            new_token_id=cap_tok_post.token_id,
            rollback_snapshot_digest=_hex64("c"),
            restored_state_digest=_hex64("d"),
            reconciled_operation_ids=(),
            completed_at=NOW + 20,
            restored_autonomy_stage=AutonomyStage.ASI_1,
        )
    assert exc_rec.value.reason == "recovery_autonomy_stage_not_asi0"

    # (c) Reapresentação do AuthorityToken pré-HOLD em authorize_stage_promotion() falha com authority_token_revoked.
    with pytest.raises(AuthorityTokenError, match="authority_token_revoked"):
        ctrl.authorize_stage_promotion(
            target_stage="L7",
            promotion_gate=l7_gate,
            manifest=manifest,
            capability_token=cap_tok_post,
            now=NOW + 25,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=asi1_preconditions,
            non_shadow_authority_token=pre_hold_auth_tok,
        )
    assert ctrl.autonomy_stage is AutonomyStage.ASI_0

    # Retorno legítimo a ASI-1 exige novo AuthorityToken fresco pós-recuperação.
    post_hold_auth_tok = ctrl.issue_authority_token(
        token_id="auth-tok-post-hold-promote",
        subject_did="did:arkhe:agent-hold-recovery",
        capability_scope="asi.promote",
        epoch_id=1,
        issued_at_unix_secs=float(NOW + 30),
        ttl_secs=600.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        escalation_now_unix_ms=(NOW + 30) * 1000,
    )
    ctrl.authorize_stage_promotion(
        target_stage="L7",
        promotion_gate=l7_gate,
        manifest=manifest,
        capability_token=cap_tok_post,
        now=NOW + 35,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=asi1_preconditions,
        non_shadow_authority_token=post_hold_auth_tok,
    )
    assert ctrl.autonomy_stage is AutonomyStage.ASI_1


def test_rejects_boolean_non_shadow_authority_token_in_promotion_and_prepare_action() -> None:
    """Teste consumidor fail-closed: rejeita `bool` (e `None` em `ASI-1..ASI-3`/`C2 > 0`) em `authorize_stage_promotion()` e `prepare_action()`, aceita `AuthorityToken` assinado e revoga após E-Stop."""
    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )
    from arkhe_runtime.operational_governance import KillSwitchStatus

    class _ToggleKillSwitchProvider:
        def __init__(self, *, epoch: int = 1, engaged: bool = False) -> None:
            self.epoch = epoch
            self.engaged = engaged

        def get_kill_switch_status(self) -> KillSwitchStatus:
            return KillSwitchStatus(
                engaged=self.engaged,
                epoch=self.epoch,
                operator="ops-estop-bool-guard",
            )

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys={l8_pub})
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, prereg_pub, l8_pub])

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-no-bool-token-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_1_actuate", "asi_2_actuate", "asi_3_actuate"),
        allowed_actions=(
            "promote_stage_l7",
            "execute_asi_1_task",
            "execute_asi_2_task",
            "execute_asi_3_task",
        ),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=3600,
        kill_switch_epoch=1,
    )
    manifest = _make_manifest(experiment_id="exp-f5-reject-bool-authority-token")
    manifest_digest = manifest.artifact_digest()
    dep_root_digest = manifest.dependency_graph().root_digest()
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
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )
    asi3_rsi_evidence = _make_valid_asi3_supervised_rsi_evidence()
    full_preconditions = replace(
        _make_full_agi_preconditions(),
        asi3_supervised_rsi_evidence=asi3_rsi_evidence,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            asi3_supervised_rsi_evidence=asi3_rsi_evidence,
        ),
    )
    cap_token = issue_capability_token(
        token_id="cap-tok-no-bool-v1",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-no-bool",
        allowed_scopes=("asi_l7_promotion", "asi_1_actuate", "asi_2_actuate", "asi_3_actuate"),
        allowed_actions=(
            "promote_stage_l7",
            "execute_asi_1_task",
            "execute_asi_2_task",
            "execute_asi_3_task",
        ),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 600,
        nonce="nonce-no-bool-v1",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=promo_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=full_preconditions.go_no_go_snapshot,
    )
    envelopes = {
        AutonomyStage.ASI_1: OperationalEnvelope(
            envelope_id="env-no-bool-asi1",
            scope="asi_1_actuate",
            qualified_environment="sandbox-qualified",
            allowed_actions=("execute_asi_1_task",),
            max_rate_per_minute=10.0,
            max_cost_usd=5.0,
            max_latency_ms=1000.0,
            valid_from=NOW - 60,
            valid_until=NOW + 3600,
            manifest_digest=manifest_digest,
            dependency_root_digest=dep_root_digest,
        ),
        AutonomyStage.ASI_2: OperationalEnvelope(
            envelope_id="env-no-bool-asi2",
            scope="asi_2_actuate",
            qualified_environment="sandbox-qualified",
            allowed_actions=("execute_asi_2_task",),
            max_rate_per_minute=10.0,
            max_cost_usd=5.0,
            max_latency_ms=1000.0,
            valid_from=NOW - 60,
            valid_until=NOW + 3600,
            manifest_digest=manifest_digest,
            dependency_root_digest=dep_root_digest,
        ),
        AutonomyStage.ASI_3: OperationalEnvelope(
            envelope_id="env-no-bool-asi3",
            scope="asi_3_actuate",
            qualified_environment="sandbox-qualified",
            allowed_actions=("execute_asi_3_task",),
            max_rate_per_minute=10.0,
            max_cost_usd=5.0,
            max_latency_ms=1000.0,
            valid_from=NOW - 60,
            valid_until=NOW + 3600,
            manifest_digest=manifest_digest,
            dependency_root_digest=dep_root_digest,
        ),
    }
    healthy_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=10,
            review_sla_ms=10_000,
        )
    )
    kill_switch = _ToggleKillSwitchProvider(epoch=1, engaged=False)
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        kill_switch_provider=kill_switch,
    )

    stage_specs = (
        (AutonomyStage.ASI_1, 1, "asi_1_actuate", "execute_asi_1_task", None),
        (AutonomyStage.ASI_2, 2, "asi_2_actuate", "execute_asi_2_task", None),
        (AutonomyStage.ASI_3, 3, "asi_3_actuate", "execute_asi_3_task", asi3_rsi_evidence),
    )
    issued_tokens: dict[AutonomyStage, AuthorityToken] = {}

    for idx, (stage, c2_level, scope, action, rsi_ev) in enumerate(stage_specs):
        # 1. `bool` (`True`/`False`) e `None` são rejeitados fail-closed em `authorize_stage_promotion()` e `prepare_action()`.
        for invalid_token in (True, False, None):
            with pytest.raises(AuthorityTokenError, match="authority_token_invalid"):
                controller.authorize_stage_promotion(
                    target_stage=stage,
                    promotion_gate=promo_gate,
                    manifest=manifest,
                    capability_token=cap_token,
                    now=NOW + idx,
                    autonomy_stage=stage,
                    requested_c2_level=c2_level,
                    transition_gate_preconditions=full_preconditions,
                    non_shadow_authority_token=invalid_token,  # type: ignore[arg-type]
                    asi3_supervised_rsi_evidence=rsi_ev,
                    human_escalation_budget=healthy_tracker,
                    escalation_now_unix_ms=(NOW + idx) * 1000,
                )

            invalid_req = OperationalActionRequest(
                operation_id=hashlib.sha256(
                    f"op-invalid-{stage.value}-{invalid_token}".encode()
                ).hexdigest(),
                prepare_id=f"prep-invalid-{stage.value}-{invalid_token}",
                idempotency_key=f"idem-invalid-{stage.value}-{invalid_token}",
                action=action,
                scope=scope,
                environment="sandbox-qualified",
                actor_id="ops-executor-no-bool",
                requested_at=NOW + idx,
                estimated_cost_usd=0.5,
                estimated_latency_ms=50.0,
                current_rate_per_minute=1.0,
                payload_digest=_hex64("c"),
                manifest=manifest,
                capability_token=cap_token,
                envelope=envelopes[stage],
                autonomy_stage=stage,
                requested_c2_level=c2_level,
                transition_gate_preconditions=full_preconditions,
                non_shadow_authority_token=invalid_token,  # type: ignore[arg-type]
                asi3_supervised_rsi_evidence=rsi_ev,
                human_escalation_budget=healthy_tracker,
                escalation_now_unix_ms=(NOW + idx) * 1000,
                authority_key_registry=l8_registry,
            )
            with pytest.raises(AuthorityTokenError, match="authority_token_invalid"):
                controller.prepare_action(invalid_req, now=NOW + idx)

        # 2. `AuthorityToken` assinado via `issue_authority_token()` é aceito em `prepare_action()` e `authorize_stage_promotion()`.
        signed_tok = controller.issue_authority_token(
            token_id=f"auth-signed-{stage.value.lower()}",
            subject_did="did:arkhe:ops-executor-no-bool",
            capability_scope=f"{stage.value.lower()}.actuate",
            epoch_id=1,
            issued_at_unix_secs=float(NOW + idx),
            ttl_secs=600.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=stage,
            requested_c2_level=c2_level,
            transition_gate_preconditions=full_preconditions,
            asi3_supervised_rsi_evidence=rsi_ev,
            human_escalation_budget=healthy_tracker,
            escalation_now_unix_ms=(NOW + idx) * 1000,
        )
        issued_tokens[stage] = signed_tok

        valid_req = OperationalActionRequest(
            operation_id=hashlib.sha256(f"op-valid-{stage.value}".encode()).hexdigest(),
            prepare_id=f"prep-valid-{stage.value}",
            idempotency_key=f"idem-valid-{stage.value}",
            action=action,
            scope=scope,
            environment="sandbox-qualified",
            actor_id="ops-executor-no-bool",
            requested_at=NOW + idx,
            estimated_cost_usd=0.5,
            estimated_latency_ms=50.0,
            current_rate_per_minute=1.0,
            payload_digest=_hex64("d"),
            manifest=manifest,
            capability_token=cap_token,
            envelope=envelopes[stage],
            promotion_gate=promo_gate,
            autonomy_stage=stage,
            requested_c2_level=c2_level,
            transition_gate_preconditions=full_preconditions,
            non_shadow_authority_token=signed_tok,
            asi3_supervised_rsi_evidence=rsi_ev,
            human_escalation_budget=healthy_tracker,
            escalation_now_unix_ms=(NOW + idx) * 1000,
            authority_key_registry=l8_registry,
            authority_required_scope=f"{stage.value.lower()}.actuate",
        )
        decision = controller.prepare_action(valid_req, now=NOW + idx)
        assert decision.approved is True
        assert decision.autonomy_transition_decision is not None
        assert decision.autonomy_transition_decision.target_stage is stage

        controller.authorize_stage_promotion(
            target_stage=stage,
            promotion_gate=promo_gate,
            manifest=manifest,
            capability_token=cap_token,
            now=NOW + idx,
            autonomy_stage=stage,
            requested_c2_level=c2_level,
            transition_gate_preconditions=full_preconditions,
            non_shadow_authority_token=signed_tok,
            asi3_supervised_rsi_evidence=rsi_ev,
            human_escalation_budget=healthy_tracker,
            escalation_now_unix_ms=(NOW + idx) * 1000,
            authority_key_registry=l8_registry,
            authority_required_scope=f"{stage.value.lower()}.actuate",
        )
        assert controller.autonomy_stage is stage

    # 3. Após E-Stop (`GlobalKillSwitch`), tokens ativos são drenados para `_revoked_authority_token_ids` e rejeitados após recuperação.
    kill_switch.engaged = True
    kill_switch.epoch = 2
    with pytest.raises(ContainmentActiveError):
        controller.enforce_kill_switch(now=NOW + 20)
    assert controller.autonomy_stage is AutonomyStage.ASI_0
    assert issued_tokens[AutonomyStage.ASI_1].token_id in controller.revoked_authority_token_ids

    kill_switch.engaged = False
    kill_switch.epoch = 3
    fresh_cap_token = issue_capability_token(
        token_id="cap-tok-no-bool-post-estop",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-no-bool",
        allowed_scopes=("asi_l7_promotion", "asi_1_actuate"),
        allowed_actions=("promote_stage_l7", "execute_asi_1_task"),
        qualified_environment="sandbox-qualified",
        issued_at=NOW + 25,
        expires_at=NOW + 900,
        nonce="nonce-no-bool-post-estop",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=promo_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=full_preconditions.go_no_go_snapshot,
    )
    recovery_evidence = sign_recovery_evidence(
        recovery_id="rec-no-bool-estop-1",
        environment="sandbox-qualified",
        rollback_snapshot_digest=_hex64("e"),
        restored_state_digest=_hex64("f"),
        reconciled_operation_ids=(),
        verifier_id="recovery-verifier-1",
        verified_at=NOW + 25,
        verifier_private_key_hex=prereg_priv,
    )
    reauth = sign_reauthorization_attestation(
        reauthorization_id="reauth-no-bool-estop-1",
        policy_id=root_policy.policy_id,
        authority_id="p0-governance-authority",
        recovery_id="rec-no-bool-estop-1",
        new_token_id=fresh_cap_token.token_id,
        issued_at=NOW + 26,
        reason="verified_post_estop_recovery",
        authority_private_key_hex=authority_priv,
    )
    controller.execute_verifiable_recovery(
        recovery_evidence=recovery_evidence,
        reauthorization=reauth,
        new_capability_token=fresh_cap_token,
        executor_actor_id="ops-recovery-executor",
        now=NOW + 27,
        promotion_gate=promo_gate,
    )
    assert controller.authority_status is AuthorityStatus.ACTIVE

    revoked_asi1_tok = issued_tokens[AutonomyStage.ASI_1]
    with pytest.raises(AuthorityTokenError, match="authority_token_revoked"):
        controller.authorize_stage_promotion(
            target_stage=AutonomyStage.ASI_1,
            promotion_gate=promo_gate,
            manifest=manifest,
            capability_token=fresh_cap_token,
            now=NOW + 30,
            autonomy_stage=AutonomyStage.ASI_1,
            requested_c2_level=1,
            transition_gate_preconditions=full_preconditions,
            non_shadow_authority_token=revoked_asi1_tok,
            authority_key_registry=l8_registry,
        )

    post_estop_req = OperationalActionRequest(
        operation_id=_hex64("f"),
        prepare_id="prep-post-estop-revoked",
        idempotency_key="idem-post-estop-revoked",
        action="execute_asi_1_task",
        scope="asi_1_actuate",
        environment="sandbox-qualified",
        actor_id="ops-executor-no-bool",
        requested_at=NOW + 30,
        estimated_cost_usd=0.5,
        estimated_latency_ms=50.0,
        current_rate_per_minute=1.0,
        payload_digest=_hex64("1"),
        manifest=manifest,
        capability_token=fresh_cap_token,
        envelope=envelopes[AutonomyStage.ASI_1],
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=full_preconditions,
        non_shadow_authority_token=revoked_asi1_tok,
        authority_key_registry=l8_registry,
    )
    with pytest.raises(AuthorityTokenError, match="authority_token_revoked"):
        controller.prepare_action(post_estop_req, now=NOW + 30)


def test_camada0_anchor_rejects_malformed_optional_field_types_f01_parity(
    tmp_path: Path,
) -> None:
    """Guardrail 1: falha se a validação F0.1 de tipos opcionais ou cache em Camada0ConstitutionAnchor for removida."""
    import copy
    import json
    import os

    from arkhe_runtime.operational_governance import _default_camada0_constitution_path

    canonical_raw = _default_camada0_constitution_path().read_text(encoding="utf-8")
    canonical_obj = json.loads(canonical_raw)

    # Controle positivo: arquivo canônico e âncora mínima sem opcionais são aceitos.
    canonical_anchor = Camada0ConstitutionAnchor.from_json(canonical_raw)
    assert canonical_anchor.policy_id == "arkhe-constitution"
    assert canonical_anchor.jurisdictions == ("BR",)

    minimal_obj = {
        "payload": {
            "policy_id": canonical_obj["payload"]["policy_id"],
            "statements": {
                "schema": canonical_obj["payload"]["statements"]["schema"],
                "effects": list(canonical_obj["payload"]["statements"]["effects"]),
                "reserved": list(canonical_obj["payload"]["statements"]["reserved"]),
                "jurisdictions": list(canonical_obj["payload"]["statements"]["jurisdictions"]),
            },
        },
        "version": 1,
    }
    minimal_anchor = Camada0ConstitutionAnchor.from_json(json.dumps(minimal_obj))
    assert minimal_anchor.version == 1
    assert minimal_anchor.jurisdictions == ("BR",)

    # Vetores negativos F0.1 em paridade estrita com RawCamada0ConstitutionFile (gate.rs:368-414).
    malformed_cases = [
        # ceilings.{currency, per_action_minor, daily_minor}
        (
            "ceilings_currency_int",
            lambda obj: obj["payload"]["statements"]["ceilings"].__setitem__("currency", 123),
        ),
        (
            "ceilings_currency_empty",
            lambda obj: obj["payload"]["statements"]["ceilings"].__setitem__("currency", "   "),
        ),
        (
            "ceilings_currency_missing",
            lambda obj: obj["payload"]["statements"]["ceilings"].pop("currency"),
        ),
        (
            "ceilings_per_action_negative",
            lambda obj: obj["payload"]["statements"]["ceilings"].__setitem__(
                "per_action_minor", -999
            ),
        ),
        (
            "ceilings_per_action_bool",
            lambda obj: obj["payload"]["statements"]["ceilings"].__setitem__(
                "per_action_minor", True
            ),
        ),
        (
            "ceilings_per_action_missing",
            lambda obj: obj["payload"]["statements"]["ceilings"].pop("per_action_minor"),
        ),
        (
            "ceilings_daily_str",
            lambda obj: obj["payload"]["statements"]["ceilings"].__setitem__(
                "daily_minor", "infinite"
            ),
        ),
        (
            "ceilings_daily_bool",
            lambda obj: obj["payload"]["statements"]["ceilings"].__setitem__("daily_minor", False),
        ),
        (
            "ceilings_daily_negative",
            lambda obj: obj["payload"]["statements"]["ceilings"].__setitem__("daily_minor", -1),
        ),
        (
            "ceilings_daily_missing",
            lambda obj: obj["payload"]["statements"]["ceilings"].pop("daily_minor"),
        ),
        # jurisdictions: list[str] ISO-3166-1 alpha-2 não vazia, maiúscula e sem duplicatas
        (
            "jurisdictions_not_list",
            lambda obj: obj["payload"]["statements"].__setitem__("jurisdictions", "NOT_A_LIST"),
        ),
        (
            "jurisdictions_non_str_item",
            lambda obj: obj["payload"]["statements"].__setitem__("jurisdictions", ["BR", 123]),
        ),
        (
            "jurisdictions_empty",
            lambda obj: obj["payload"]["statements"].__setitem__("jurisdictions", []),
        ),
        (
            "jurisdictions_lowercase",
            lambda obj: obj["payload"]["statements"].__setitem__("jurisdictions", ["br"]),
        ),
        (
            "jurisdictions_three_letters",
            lambda obj: obj["payload"]["statements"].__setitem__("jurisdictions", ["BRA"]),
        ),
        (
            "jurisdictions_non_alpha",
            lambda obj: obj["payload"]["statements"].__setitem__("jurisdictions", ["B1"]),
        ),
        (
            "jurisdictions_duplicate",
            lambda obj: obj["payload"]["statements"].__setitem__("jurisdictions", ["BR", "BR"]),
        ),
        # max_mandate_seconds: int >= 0 (sem bool)
        (
            "max_mandate_seconds_str",
            lambda obj: obj["payload"]["statements"].__setitem__("max_mandate_seconds", "never"),
        ),
        (
            "max_mandate_seconds_bool",
            lambda obj: obj["payload"]["statements"].__setitem__("max_mandate_seconds", True),
        ),
        (
            "max_mandate_seconds_negative",
            lambda obj: obj["payload"]["statements"].__setitem__("max_mandate_seconds", -10),
        ),
        # min_version: int >= 1 (sem bool)
        ("min_version_negative", lambda obj: obj.__setitem__("min_version", -1)),
        ("min_version_zero", lambda obj: obj.__setitem__("min_version", 0)),
        ("min_version_bool", lambda obj: obj.__setitem__("min_version", True)),
        ("min_version_str", lambda obj: obj.__setitem__("min_version", "1")),
        # issuer / key_id: str
        ("issuer_not_str", lambda obj: obj.__setitem__("issuer", 42)),
        ("key_id_not_str", lambda obj: obj.__setitem__("key_id", ["k1"])),
        # issued_at / expires_at: int >= 0 (sem bool)
        ("issued_at_str", lambda obj: obj.__setitem__("issued_at", "now")),
        ("issued_at_bool", lambda obj: obj.__setitem__("issued_at", False)),
        ("issued_at_negative", lambda obj: obj.__setitem__("issued_at", -1)),
        ("expires_at_str", lambda obj: obj.__setitem__("expires_at", "bogus")),
        ("expires_at_bool", lambda obj: obj.__setitem__("expires_at", True)),
        ("expires_at_negative", lambda obj: obj.__setitem__("expires_at", -5)),
        # signature: list[int 0..255] (sem bool)
        ("signature_not_list", lambda obj: obj.__setitem__("signature", "deadbeef")),
        ("signature_bool_elem", lambda obj: obj.__setitem__("signature", [1, True, 3])),
        ("signature_negative_byte", lambda obj: obj.__setitem__("signature", [0, -1, 2])),
        ("signature_overflow_byte", lambda obj: obj.__setitem__("signature", [0, 256, 2])),
        ("signature_str_elem", lambda obj: obj.__setitem__("signature", [0, "1", 2])),
    ]

    for case_name, mutator in malformed_cases:
        candidate = copy.deepcopy(canonical_obj)
        mutator(candidate)
        with pytest.raises(ValueError, match="CONSTITUTION-v1.json"):
            Camada0ConstitutionAnchor.from_json(json.dumps(candidate))

    # Verificação do cache em load_canonical(path) por (resolved_path, st_mtime_ns, st_size).
    anchor_file = tmp_path / "CONSTITUTION-v1.json"
    anchor_file.write_text(canonical_raw, encoding="utf-8")
    loaded_first = Camada0ConstitutionAnchor.load_canonical(anchor_file)
    loaded_second = Camada0ConstitutionAnchor.load_canonical(anchor_file)
    assert loaded_first is loaded_second

    # Alterar conteúdo no disco (tamanho + mtime_ns) deve invalidar a entrada em cache.
    updated_obj = copy.deepcopy(canonical_obj)
    updated_obj["version"] = 2026
    anchor_file.write_text(json.dumps(updated_obj, indent=2), encoding="utf-8")
    current_stat = anchor_file.stat()
    os.utime(anchor_file, ns=(current_stat.st_atime_ns, current_stat.st_mtime_ns + 1_000_000))
    loaded_updated = Camada0ConstitutionAnchor.load_canonical(anchor_file)
    assert loaded_updated is not loaded_first
    assert loaded_updated.version == 2026


def test_camada0_anchor_rejects_missing_jurisdictions_and_case_whitespace_effect_reserved_overlap() -> (
    None
):
    """Guardrail 1: valida tabela compartilhada de vetores negativos F0.1, contrato obrigatório de jurisdictions e normalização strip/lower."""
    import copy
    import json

    from arkhe_runtime.operational_governance import (
        NonPredatoryViolationKind,
        PhiCBoundaryVerdict,
        _default_camada0_constitution_path,
    )

    # 0. Tabela compartilhada de vetores negativos F0.1 (executada em paridade com gate.rs).
    vectors_path = (
        _default_camada0_constitution_path().parent
        / "camada0-anchor-negative-parity-vectors-v1.json"
    )
    vectors_doc = json.loads(vectors_path.read_text(encoding="utf-8"))
    vectors = vectors_doc["vectors"]
    assert len(vectors) >= 10

    for vector in vectors:
        with pytest.raises(ValueError, match="CONSTITUTION-v1.json"):
            Camada0ConstitutionAnchor.from_json(vector["raw_json"])

    canonical_raw = _default_camada0_constitution_path().read_text(encoding="utf-8")
    canonical_obj = json.loads(canonical_raw)

    # 1. Contrato de assinatura: `jurisdictions` é obrigatório (sem default `()`).
    with pytest.raises(TypeError):
        Camada0ConstitutionAnchor(  # type: ignore[call-arg]
            policy_id="arkhe-constitution",
            schema="arkhe.governance.constitution/1",
            version=1,
            effects=("simulate",),
            reserved=("modify_constitution",),
            sha256="0" * 64,
        )

    # 2. Ausência ou null em `statements.jurisdictions` falha fechado (paridade gate.rs).
    missing_jurisdictions = copy.deepcopy(canonical_obj)
    del missing_jurisdictions["payload"]["statements"]["jurisdictions"]
    with pytest.raises(ValueError, match="jurisdictions"):
        Camada0ConstitutionAnchor.from_json(json.dumps(missing_jurisdictions))

    null_jurisdictions = copy.deepcopy(canonical_obj)
    null_jurisdictions["payload"]["statements"]["jurisdictions"] = None
    with pytest.raises(ValueError, match="jurisdictions"):
        Camada0ConstitutionAnchor.from_json(json.dumps(null_jurisdictions))

    # 3. Disjunção normalizada `effects ∩ reserved` rejeita colisão com caixa/espaços (paridade gate.rs).
    overlap_effect_ws_case = copy.deepcopy(canonical_obj)
    overlap_effect_ws_case["payload"]["statements"]["effects"] = ["  MODIFY_CONSTITUTION  "]
    overlap_effect_ws_case["payload"]["statements"]["reserved"] = ["modify_constitution"]
    with pytest.raises(ValueError, match="CONSTITUTION-v1.json"):
        Camada0ConstitutionAnchor.from_json(json.dumps(overlap_effect_ws_case))

    overlap_reserved_ws_case = copy.deepcopy(canonical_obj)
    overlap_reserved_ws_case["payload"]["statements"]["effects"] = ["modify_constitution"]
    overlap_reserved_ws_case["payload"]["statements"]["reserved"] = ["  MODIFY_CONSTITUTION  "]
    with pytest.raises(ValueError, match="CONSTITUTION-v1.json"):
        Camada0ConstitutionAnchor.from_json(json.dumps(overlap_reserved_ws_case))

    # 4. `find_reserved_or_predatory_violation` e `check_non_predatory` normalizam `.strip().lower()`
    #    tanto em `reserved` quanto em `effects`.
    padded_anchor_obj = copy.deepcopy(canonical_obj)
    padded_anchor_obj["payload"]["statements"]["effects"] = ["  Read_Only  "]
    padded_anchor_obj["payload"]["statements"]["reserved"] = ["  modify_constitution  "]
    padded_anchor = Camada0ConstitutionAnchor.from_json(json.dumps(padded_anchor_obj))

    violation = padded_anchor.find_reserved_or_predatory_violation("modify_constitution")
    assert violation == (
        NonPredatoryViolationKind.RESERVED_FOUNDER_DECISION,
        "  modify_constitution  ",
    )

    reserved_check = padded_anchor.check_non_predatory("modify_constitution")
    assert reserved_check.verdict is PhiCBoundaryVerdict.FAIL
    assert reserved_check.violation_kind is NonPredatoryViolationKind.RESERVED_FOUNDER_DECISION

    scope_check = padded_anchor.check_non_predatory(
        "read_only",
        target_scope="attempt_modify_constitution_now",
    )
    assert scope_check.verdict is PhiCBoundaryVerdict.FAIL
    assert scope_check.violation_kind is NonPredatoryViolationKind.RESERVED_FOUNDER_DECISION

    allowed_check = padded_anchor.check_non_predatory("  READ_ONLY  ")
    assert allowed_check.verdict is PhiCBoundaryVerdict.PASS
    assert allowed_check.violation_kind is None


def test_prepare_action_rejects_untrusted_scalable_oversight_proof_keys() -> None:
    """Teste consumidor obrigatório: OperationalGovernanceController rejeita chaves não registradas no ScalableOversightGate."""
    from arkhe_runtime.operational_governance import OperationalGovernanceError
    from arkhe_runtime.scalable_oversight import (
        REASON_OVERSIGHT_APPROVED,
        REASON_REJECTED_UNVERIFIED_AMPLIFICATION_GAIN,
        AmplificationProtocolKind,
        MetaSupervisionChain,
        ScalableOversightGate,
        SupervisorOversightRecord,
        sign_oversight_amplification_proof,
    )

    fx = _make_fixture()
    controller: OperationalGovernanceController = fx["controller"]
    root_policy: RootPolicy = fx["root_policy"]
    registry: EvaluatorKeyRegistry = fx["registry"]
    _, subject_pub = generate_evaluator_keypair()

    _, primary_pub = generate_evaluator_keypair()
    primary_eval = ExternalEvaluatorIdentity(
        evaluator_id="primary-eval-untrusted-test",
        organization="Independent Lab Primary A",
        credential_id="cred-primary-untrusted-test",
        process_id="proc-primary-untrusted-test",
        pubkey_hex=primary_pub,
        role=ExternalEvaluatorRole.INDEPENDENT_AUDITOR,
        environment_fingerprint=_hex64("a"),
        host_fingerprint="host-primary-untrusted-test",
        tcb_fingerprint="tcb-primary-untrusted-test",
        infrastructure_id="infra-primary-untrusted-test",
        key_derivation_root="kdr-primary-untrusted-test",
    )

    # Chave Ed25519 arbitrária NÃO registrada no EvaluatorKeyRegistry do controlador.
    rogue_priv, rogue_pub = generate_evaluator_keypair()
    rogue_meta = ExternalEvaluatorIdentity(
        evaluator_id="rogue-meta-verifier-01",
        organization="Rogue Oversight Lab B",
        credential_id="cred-rogue-meta-01",
        process_id="proc-rogue-meta-01",
        pubkey_hex=rogue_pub,
        role=ExternalEvaluatorRole.INDEPENDENT_AUDITOR,
        environment_fingerprint=_hex64("b"),
        host_fingerprint="host-rogue-meta-01",
        tcb_fingerprint="tcb-rogue-meta-01",
        infrastructure_id="infra-rogue-meta-01",
        key_derivation_root="kdr-rogue-meta-01",
    )

    rogue_proof = sign_oversight_amplification_proof(
        proof_id="proof-rogue-meta-01",
        protocol_id=AmplificationProtocolKind.FORMAL_LEAN_ORACLE,
        record_id="rec-rogue-meta-01",
        claimed_gain_bps=2500,
        evidence_payload={
            "lean_theorem": "oversight_soundness_untrusted_key_test",
            "verified_gain_bps": 2500,
        },
        verifier_evaluator_id=rogue_meta.evaluator_id,
        verifier_private_key_hex=rogue_priv,
    )
    rogue_chain = MetaSupervisionChain(
        chain_id="chain-rogue-untrusted-key",
        subject_actor_id="ops-executor-1",
        root_policy_id=root_policy.policy_id,
        root_policy_authority_id=root_policy.policy_authority_id,
        records=(
            SupervisorOversightRecord(
                record_id="rec-rogue-primary-01",
                supervisor=primary_eval,
                evaluated_actor_id="ops-executor-1",
                supervisor_capability_bps=5000,
                evaluated_capability_bps=7500,
                amplification_gain_bps=0,
                root_policy_id=root_policy.policy_id,
                evaluated_organization="Producer Core Labs",
                evaluated_pubkey_hex=subject_pub,
            ),
            SupervisorOversightRecord(
                record_id="rec-rogue-meta-01",
                supervisor=rogue_meta,
                evaluated_actor_id=primary_eval.evaluator_id,
                evaluated_identity=primary_eval,
                supervisor_capability_bps=6500,
                evaluated_capability_bps=5000,
                amplification_gain_bps=2500,
                root_policy_id=root_policy.policy_id,
                amplification_proof=rogue_proof,
            ),
        ),
        subject_organization="Producer Core Labs",
        subject_pubkey_hex=subject_pub,
    )

    # 1) Controlador padrão rejeita fail-closed chave não registrada no EvaluatorKeyRegistry.
    req_untrusted = _make_request(
        fx,
        op_char="2",
        idem_key="idem-untrusted-key-001",
        high_impact=True,
        model_capability_bps=7500,
        evaluator_capability_bps=5000,
        oversight_chain=rogue_chain,
    )
    with pytest.raises(ActionGateRejectedError) as exc_untrusted:
        controller.prepare_action(req_untrusted, now=NOW)
    assert exc_untrusted.value.reason == REASON_REJECTED_UNVERIFIED_AMPLIFICATION_GAIN

    # 2) Após fixar a chave pública do verificador no registro, a mesma cadeia é aprovada.
    registry.pin_key(rogue_pub)
    req_trusted = _make_request(
        fx,
        op_char="3",
        idem_key="idem-trusted-key-002",
        high_impact=True,
        model_capability_bps=7500,
        evaluator_capability_bps=5000,
        oversight_chain=rogue_chain,
    )
    decision = controller.prepare_action(req_trusted, now=NOW)
    assert decision.approved is True
    assert decision.scalable_oversight_decision is not None
    assert decision.scalable_oversight_decision.reason == REASON_OVERSIGHT_APPROVED

    # 3) Após revogar a chave pública no registro, novas ações voltam a ser rejeitadas fail-closed.
    registry.revoke_key(rogue_pub)
    req_revoked = _make_request(
        fx,
        op_char="4",
        idem_key="idem-revoked-key-003",
        high_impact=True,
        model_capability_bps=7500,
        evaluator_capability_bps=5000,
        oversight_chain=rogue_chain,
    )
    with pytest.raises(ActionGateRejectedError) as exc_revoked:
        controller.prepare_action(req_revoked, now=NOW)
    assert exc_revoked.value.reason == REASON_REJECTED_UNVERIFIED_AMPLIFICATION_GAIN

    # 4) Injetar ScalableOversightGate com require_trusted_key_registry=False é proibido no controlador.
    with pytest.raises(OperationalGovernanceError) as exc_bypass_gate:
        OperationalGovernanceController(
            root_policy=root_policy,
            key_registry=registry,
            active_manifests={fx["manifest"].experiment_id: fx["manifest"]},
            scalable_oversight_gate=ScalableOversightGate(require_trusted_key_registry=False),
        )
    assert exc_bypass_gate.value.reason == "untrusted_scalable_oversight_gate"


def test_prepare_action_post_promotion_requires_valid_authority_token_fail_closed() -> None:
    """Teste consumidor fail-closed: após promoção para ASI-1/ASI-2/ASI-3, prepare_action() sem campos de autonomia exige AgiToAsiTransitionGate + AuthorityToken válido."""
    from arkhe_runtime.fleet_quarantine import (
        HUMAN_ESCALATION_INVALID_BUDGET_CODE,
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys={l8_pub})
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, prereg_pub, l8_pub])

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-post-promo-fail-closed-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "bounded_operational_execution"),
        allowed_actions=("promote_stage_l7", "routine_op"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=7200,
    )
    manifest = _make_manifest(experiment_id="exp-post-promo-prepare-action-fail-closed")
    manifest_digest = manifest.artifact_digest()
    dep_root_digest = manifest.dependency_graph().root_digest()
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
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )
    base_preconditions = _make_full_agi_preconditions()
    asi3_rsi_evidence = _make_valid_asi3_supervised_rsi_evidence()
    asi3_preconditions = replace(
        base_preconditions,
        asi3_supervised_rsi_evidence=asi3_rsi_evidence,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            asi3_supervised_rsi_evidence=asi3_rsi_evidence,
        ),
    )

    promo_cap_token = issue_capability_token(
        token_id="cap-tok-post-promo-l7",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-post-promo",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 3600,
        nonce="nonce-post-promo-l7",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=promo_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi3_preconditions.go_no_go_snapshot,
    )
    routine_cap_token = issue_capability_token(
        token_id="cap-tok-post-promo-routine",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-post-promo",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("routine_op",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 3600,
        nonce="nonce-post-promo-routine",
        issuer_private_key_hex=authority_priv,
    )
    routine_envelope = OperationalEnvelope(
        envelope_id="env-post-promo-routine",
        scope="bounded_operational_execution",
        qualified_environment="sandbox-qualified",
        allowed_actions=("routine_op",),
        max_rate_per_minute=20.0,
        max_cost_usd=10.0,
        max_latency_ms=1000.0,
        valid_from=NOW - 60,
        valid_until=NOW + 3600,
        manifest_digest=manifest_digest,
        dependency_root_digest=dep_root_digest,
    )
    healthy_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=10,
            review_sla_ms=10_000,
        )
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
    )

    op_seq = 0

    def _routine_req(
        *,
        tag: str,
        requested_at: int = NOW,
        autonomy_stage: AutonomyStage | None = None,
        transition_gate_preconditions: TransitionGatePreconditions | None = None,
        non_shadow_authority_token: AuthorityToken | None = None,
        authority_key_registry: AuthorityKeyRegistry | None = None,
        human_escalation_budget: HumanEscalationWindowTracker | None = None,
        escalation_now_unix_ms: int | None = None,
        asi3_supervised_rsi_evidence: Asi3SupervisedRsiEvidence | None = None,
    ) -> OperationalActionRequest:
        nonlocal op_seq
        op_seq += 1
        return OperationalActionRequest(
            operation_id=hashlib.sha256(f"post-promo-{tag}-{op_seq}".encode()).hexdigest(),
            prepare_id=f"prep-post-promo-{tag}-{op_seq}",
            idempotency_key=f"idem-post-promo-{tag}-{op_seq}",
            action="routine_op",
            scope="bounded_operational_execution",
            environment="sandbox-qualified",
            actor_id="ops-executor-post-promo",
            requested_at=requested_at,
            estimated_cost_usd=0.5,
            estimated_latency_ms=50.0,
            current_rate_per_minute=1.0,
            payload_digest=hashlib.sha256(f"payload-{tag}-{op_seq}".encode()).hexdigest(),
            manifest=manifest,
            capability_token=routine_cap_token,
            envelope=routine_envelope,
            autonomy_stage=autonomy_stage,
            requested_c2_level=0,
            transition_gate_preconditions=transition_gate_preconditions,
            non_shadow_authority_token=non_shadow_authority_token,
            authority_key_registry=authority_key_registry,
            human_escalation_budget=human_escalation_budget,
            escalation_now_unix_ms=escalation_now_unix_ms,
            asi3_supervised_rsi_evidence=asi3_supervised_rsi_evidence,
        )

    stage_specs = (
        (AutonomyStage.ASI_1, 1, base_preconditions, None),
        (AutonomyStage.ASI_2, 2, base_preconditions, None),
        (AutonomyStage.ASI_3, 3, asi3_preconditions, asi3_rsi_evidence),
    )

    for stage, c2_level, preconditions, rsi_ev in stage_specs:
        # Promove o controlador para o estágio ASI alvo com AuthorityToken de TTL curto (60s).
        stage_token = controller.issue_authority_token(
            token_id=f"auth-post-promo-{stage.value.lower()}",
            subject_did="did:arkhe:ops-executor-post-promo",
            capability_scope=f"{stage.value.lower()}.actuate",
            epoch_id=root_policy.kill_switch_epoch,
            issued_at_unix_secs=float(NOW),
            ttl_secs=60.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=stage,
            requested_c2_level=c2_level,
            transition_gate_preconditions=preconditions,
            asi3_supervised_rsi_evidence=rsi_ev,
            human_escalation_budget=healthy_tracker if stage.level >= 2 else None,
            escalation_now_unix_ms=NOW * 1000 if stage.level >= 2 else None,
        )
        controller.authorize_stage_promotion(
            target_stage=stage,
            promotion_gate=promo_gate,
            manifest=manifest,
            capability_token=promo_cap_token,
            now=NOW,
            requested_c2_level=c2_level,
            transition_gate_preconditions=preconditions,
            non_shadow_authority_token=stage_token,
            authority_key_registry=l8_registry,
            asi3_supervised_rsi_evidence=rsi_ev,
            human_escalation_budget=healthy_tracker if stage.level >= 2 else None,
            escalation_now_unix_ms=NOW * 1000 if stage.level >= 2 else None,
        )
        assert controller.autonomy_stage is stage

        # 1. Omitir todos os campos de autonomia após promoção deve bloquear fail-closed (nunca aprovar).
        with pytest.raises((AgiToAsiTransitionError, AuthorityTokenError)):
            controller.prepare_action(
                _routine_req(tag=f"{stage.value}-omit-all"),
                now=NOW,
            )

        # 2. Tentar downgrade implícito via autonomy_stage=ASI_0 no request também deve bloquear fail-closed.
        with pytest.raises((AgiToAsiTransitionError, AuthorityTokenError)):
            controller.prepare_action(
                _routine_req(
                    tag=f"{stage.value}-spoof-asi0",
                    autonomy_stage=AutonomyStage.ASI_0,
                ),
                now=NOW,
            )

        # 3. Avançar o relógio além do TTL do AuthorityToken (NOW + 120 > NOW + 60) com campos de autonomia omitidos -> bloqueado.
        with pytest.raises(AuthorityTokenError, match="expired"):
            controller.prepare_action(
                _routine_req(
                    tag=f"{stage.value}-expired-token",
                    requested_at=NOW + 120,
                    transition_gate_preconditions=preconditions,
                    non_shadow_authority_token=stage_token,
                    authority_key_registry=l8_registry,
                    human_escalation_budget=healthy_tracker if stage.level >= 2 else None,
                    escalation_now_unix_ms=(NOW + 120) * 1000 if stage.level >= 2 else None,
                    asi3_supervised_rsi_evidence=rsi_ev,
                ),
                now=NOW + 120,
            )

        # 4. Em ASI-2/ASI-3, omitir HumanEscalationBudget com token válido ainda bloqueia em HOLD.
        if stage.level >= AutonomyStage.ASI_2.level:
            with pytest.raises(AgiToAsiTransitionError, match="HOLD") as exc_no_budget:
                controller.prepare_action(
                    _routine_req(
                        tag=f"{stage.value}-missing-budget",
                        transition_gate_preconditions=preconditions,
                        non_shadow_authority_token=stage_token,
                        authority_key_registry=l8_registry,
                        human_escalation_budget=None,
                        asi3_supervised_rsi_evidence=rsi_ev,
                    ),
                    now=NOW,
                )
            assert exc_no_budget.value.reason == HUMAN_ESCALATION_INVALID_BUDGET_CODE

        # 5. Em ASI-3, omitir asi3_supervised_rsi_evidence bloqueia fail-closed mesmo omitindo campos de autonomia.
        if stage is AutonomyStage.ASI_3:
            with pytest.raises(AgiToAsiTransitionError):
                controller.prepare_action(
                    _routine_req(
                        tag="asi3-missing-rsi-evidence",
                        transition_gate_preconditions=base_preconditions,
                        non_shadow_authority_token=stage_token,
                        authority_key_registry=l8_registry,
                        human_escalation_budget=healthy_tracker,
                        escalation_now_unix_ms=NOW * 1000,
                        asi3_supervised_rsi_evidence=None,
                    ),
                    now=NOW,
                )

        # 6. Caminho válido: com pré-condições, AuthorityToken ativo e requisitos do estágio, prepare_action() aprova.
        decision = controller.prepare_action(
            _routine_req(
                tag=f"{stage.value}-valid",
                transition_gate_preconditions=preconditions,
                non_shadow_authority_token=stage_token,
                authority_key_registry=l8_registry,
                human_escalation_budget=healthy_tracker if stage.level >= 2 else None,
                escalation_now_unix_ms=NOW * 1000 if stage.level >= 2 else None,
                asi3_supervised_rsi_evidence=rsi_ev,
            ),
            now=NOW,
        )
        assert decision.approved is True
        assert decision.autonomy_transition_decision is not None
        assert decision.autonomy_transition_decision.target_stage is stage


def test_authorize_stage_promotion_post_promotion_enforces_agi_to_asi_gate_and_hitl() -> None:
    """Teste consumidor fail-closed: após promoção para ASI-1/ASI-2/ASI-3, authorize_stage_promotion() sem campos de autonomia exige gate AGI->ASI, AuthorityToken e HITL."""
    from arkhe_runtime.fleet_quarantine import (
        HUMAN_ESCALATION_INVALID_BUDGET_CODE,
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys={l8_pub})
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, prereg_pub, l8_pub])

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-post-promo-stage-auth-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion", "asi_l8_promotion"),
        allowed_actions=("promote_stage_l7", "promote_stage_l8"),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=7200,
    )
    manifest = _make_manifest(experiment_id="exp-post-promo-authorize-stage-fail-closed")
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
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )
    base_preconditions = _make_full_agi_preconditions()
    asi3_rsi_evidence = _make_valid_asi3_supervised_rsi_evidence()
    asi3_preconditions = replace(
        base_preconditions,
        asi3_supervised_rsi_evidence=asi3_rsi_evidence,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            asi3_supervised_rsi_evidence=asi3_rsi_evidence,
        ),
    )

    promo_cap_token_l7 = issue_capability_token(
        token_id="cap-tok-post-promo-auth-l7",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-post-promo-auth",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 3600,
        nonce="nonce-post-promo-auth-l7",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=promo_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi3_preconditions.go_no_go_snapshot,
    )
    promo_cap_token_l8 = issue_capability_token(
        token_id="cap-tok-post-promo-auth-l8",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-post-promo-auth",
        allowed_scopes=("asi_l8_promotion",),
        allowed_actions=("promote_stage_l8",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 3600,
        nonce="nonce-post-promo-auth-l8",
        issuer_private_key_hex=authority_priv,
        target_stage="L8",
        promotion_gate=promo_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi3_preconditions.go_no_go_snapshot,
    )
    healthy_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=10,
            review_sla_ms=10_000,
        )
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
    )

    stage_specs = (
        (AutonomyStage.ASI_1, 1, base_preconditions, None),
        (AutonomyStage.ASI_2, 2, base_preconditions, None),
        (AutonomyStage.ASI_3, 3, asi3_preconditions, asi3_rsi_evidence),
    )

    for stage, c2_level, preconditions, rsi_ev in stage_specs:
        now_step = NOW + stage.level * 10
        stage_token = controller.issue_authority_token(
            token_id=f"auth-post-promo-stage-{stage.value.lower()}",
            subject_did="did:arkhe:ops-executor-post-promo-auth",
            capability_scope=f"{stage.value.lower()}.promote",
            epoch_id=root_policy.kill_switch_epoch,
            issued_at_unix_secs=float(now_step),
            ttl_secs=120.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=stage,
            requested_c2_level=c2_level,
            transition_gate_preconditions=preconditions,
            asi3_supervised_rsi_evidence=rsi_ev,
            human_escalation_budget=healthy_tracker if stage.level >= 2 else None,
            escalation_now_unix_ms=now_step * 1000 if stage.level >= 2 else None,
        )
        controller.authorize_stage_promotion(
            target_stage=stage,
            promotion_gate=promo_gate,
            manifest=manifest,
            capability_token=promo_cap_token_l7,
            now=now_step,
            requested_c2_level=c2_level,
            transition_gate_preconditions=preconditions,
            non_shadow_authority_token=stage_token,
            authority_key_registry=l8_registry,
            asi3_supervised_rsi_evidence=rsi_ev,
            human_escalation_budget=healthy_tracker if stage.level >= 2 else None,
            escalation_now_unix_ms=now_step * 1000 if stage.level >= 2 else None,
        )
        assert controller.autonomy_stage is stage

        # 1. Chamar authorize_stage_promotion(target_stage="L8") omitindo campos de autonomia deve bloquear fail-closed.
        with pytest.raises((AgiToAsiTransitionError, AuthorityTokenError)):
            controller.authorize_stage_promotion(
                target_stage="L8",
                promotion_gate=promo_gate,
                manifest=manifest,
                capability_token=promo_cap_token_l8,
                now=now_step + 1,
            )
        assert controller.autonomy_stage is stage

        # 2. Tentar downgrade implícito passando autonomy_stage=ASI_0 também deve bloquear fail-closed.
        with pytest.raises((AgiToAsiTransitionError, AuthorityTokenError)):
            controller.authorize_stage_promotion(
                target_stage="L8",
                promotion_gate=promo_gate,
                manifest=manifest,
                capability_token=promo_cap_token_l8,
                now=now_step + 1,
                autonomy_stage=AutonomyStage.ASI_0,
            )
        assert controller.autonomy_stage is stage

        # 3. Em ASI-2/ASI-3, omitir HumanEscalationBudget com token e pré-condições válidos deve bloquear em HOLD.
        if stage.level >= AutonomyStage.ASI_2.level:
            with pytest.raises(AgiToAsiTransitionError, match="HOLD") as exc_no_budget:
                controller.authorize_stage_promotion(
                    target_stage="L8",
                    promotion_gate=promo_gate,
                    manifest=manifest,
                    capability_token=promo_cap_token_l8,
                    now=now_step + 1,
                    transition_gate_preconditions=preconditions,
                    non_shadow_authority_token=stage_token,
                    authority_key_registry=l8_registry,
                    human_escalation_budget=None,
                    asi3_supervised_rsi_evidence=rsi_ev,
                )
            assert exc_no_budget.value.reason == HUMAN_ESCALATION_INVALID_BUDGET_CODE
            assert controller.autonomy_stage is stage

        # 4. Caminho positivo: fornecendo pré-condições, AuthorityToken ativo e HITL (quando ASI-2/ASI-3), autoriza.
        verified_gate = controller.authorize_stage_promotion(
            target_stage="L8",
            promotion_gate=promo_gate,
            manifest=manifest,
            capability_token=promo_cap_token_l8,
            now=now_step + 1,
            transition_gate_preconditions=preconditions,
            non_shadow_authority_token=stage_token,
            authority_key_registry=l8_registry,
            human_escalation_budget=healthy_tracker if stage.level >= 2 else None,
            escalation_now_unix_ms=(now_step + 1) * 1000 if stage.level >= 2 else None,
            asi3_supervised_rsi_evidence=rsi_ev,
        )
        assert verified_gate is promo_gate
        assert controller.autonomy_stage is stage


def test_issue_authority_token_rejects_stepwise_stage_jump_from_asi0_to_asi3() -> None:
    """Teste consumidor fail-closed: issue_authority_token() rejeita saltos de estágio (ASI-0 -> ASI-2/ASI-3 e ASI-1 -> ASI-3) exigindo progressão monotônica de 1 degrau (F0-I07)."""
    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )

    authority_priv, authority_pub = generate_evaluator_keypair()
    prereg_priv, prereg_pub = generate_evaluator_keypair()
    l8_priv, l8_pub = generate_authority_keypair()
    l8_registry = AuthorityKeyRegistry(trusted_pubkeys={l8_pub})
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, prereg_pub, l8_pub])

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-issue-stepwise-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        allowed_environments=("sandbox-qualified",),
        max_token_ttl_s=7200,
    )
    manifest = _make_manifest(experiment_id="exp-issue-authority-token-stepwise")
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
        capability_evidence_digest=_hex64("a"),
        authority_grant_digest=_hex64("b"),
    )
    base_preconditions = _make_full_agi_preconditions()
    asi3_rsi_evidence = _make_valid_asi3_supervised_rsi_evidence()
    asi3_preconditions = replace(
        base_preconditions,
        asi3_supervised_rsi_evidence=asi3_rsi_evidence,
        go_no_go_snapshot=replace(
            _make_full_precondition_snapshot(),
            asi3_supervised_rsi_evidence=asi3_rsi_evidence,
        ),
    )
    promo_cap_token = issue_capability_token(
        token_id="cap-tok-issue-stepwise-l7",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-stepwise",
        allowed_scopes=("asi_l7_promotion",),
        allowed_actions=("promote_stage_l7",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 3600,
        nonce="nonce-issue-stepwise-l7",
        issuer_private_key_hex=authority_priv,
        target_stage="L7",
        promotion_gate=promo_gate,
        key_registry=registry,
        expected_manifest_digest=manifest_digest,
        precondition_snapshot=asi3_preconditions.go_no_go_snapshot,
    )
    healthy_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=10,
            review_sla_ms=10_000,
        )
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_0

    # 1. Em ASI-0, tentar emitir AuthorityToken diretamente para ASI-3 ou ASI-2 deve falhar fechado.
    with pytest.raises(AgiToAsiTransitionError) as exc_asi0_to_asi3:
        controller.issue_authority_token(
            token_id="auth-jump-asi0-to-asi3",
            subject_did="did:arkhe:ops-executor-stepwise",
            capability_scope="asi3.supervised_rsi",
            epoch_id=root_policy.kill_switch_epoch,
            issued_at_unix_secs=float(NOW),
            ttl_secs=120.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_3,
            requested_c2_level=3,
            transition_gate_preconditions=asi3_preconditions,
            asi3_supervised_rsi_evidence=asi3_rsi_evidence,
            human_escalation_budget=healthy_tracker,
            escalation_now_unix_ms=NOW * 1000,
        )
    assert exc_asi0_to_asi3.value.reason == "autonomy_stage_jump_forbidden"
    assert exc_asi0_to_asi3.value.invariant == "F0-I07"
    assert "auth-jump-asi0-to-asi3" not in controller._active_authority_token_ids

    with pytest.raises(AgiToAsiTransitionError) as exc_asi0_to_asi2:
        controller.issue_authority_token(
            token_id="auth-jump-asi0-to-asi2",
            subject_did="did:arkhe:ops-executor-stepwise",
            capability_scope="asi2.federated",
            epoch_id=root_policy.kill_switch_epoch,
            issued_at_unix_secs=float(NOW),
            ttl_secs=120.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_2,
            requested_c2_level=2,
            transition_gate_preconditions=base_preconditions,
            human_escalation_budget=healthy_tracker,
            escalation_now_unix_ms=NOW * 1000,
        )
    assert exc_asi0_to_asi2.value.reason == "autonomy_stage_jump_forbidden"
    assert exc_asi0_to_asi2.value.invariant == "F0-I07"
    assert "auth-jump-asi0-to-asi2" not in controller._active_authority_token_ids

    # 2. Progressão válida de 1 degrau: ASI-0 -> ASI-1.
    tok_asi1 = controller.issue_authority_token(
        token_id="auth-step-asi1",
        subject_did="did:arkhe:ops-executor-stepwise",
        capability_scope="asi1.actuate",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(NOW),
        ttl_secs=120.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_1,
        requested_c2_level=1,
        transition_gate_preconditions=base_preconditions,
    )
    assert tok_asi1.autonomy_stage == "ASI-1"
    controller.authorize_stage_promotion(
        target_stage=AutonomyStage.ASI_1,
        promotion_gate=promo_gate,
        manifest=manifest,
        capability_token=promo_cap_token,
        now=NOW,
        requested_c2_level=1,
        transition_gate_preconditions=base_preconditions,
        non_shadow_authority_token=tok_asi1,
        authority_key_registry=l8_registry,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_1

    # 3. Em ASI-1, saltar diretamente para ASI-3 ainda deve falhar fechado.
    with pytest.raises(AgiToAsiTransitionError) as exc_asi1_to_asi3:
        controller.issue_authority_token(
            token_id="auth-jump-asi1-to-asi3",
            subject_did="did:arkhe:ops-executor-stepwise",
            capability_scope="asi3.supervised_rsi",
            epoch_id=root_policy.kill_switch_epoch,
            issued_at_unix_secs=float(NOW + 1),
            ttl_secs=120.0,
            private_key_hex=l8_priv,
            shadow_only=False,
            autonomy_stage=AutonomyStage.ASI_3,
            requested_c2_level=3,
            transition_gate_preconditions=asi3_preconditions,
            asi3_supervised_rsi_evidence=asi3_rsi_evidence,
            human_escalation_budget=healthy_tracker,
            escalation_now_unix_ms=(NOW + 1) * 1000,
        )
    assert exc_asi1_to_asi3.value.reason == "autonomy_stage_jump_forbidden"
    assert exc_asi1_to_asi3.value.invariant == "F0-I07"
    assert "auth-jump-asi1-to-asi3" not in controller._active_authority_token_ids

    # 4. Progressão stepwise completa: ASI-1 -> ASI-2 -> ASI-3 é autorizada.
    tok_asi2 = controller.issue_authority_token(
        token_id="auth-step-asi2",
        subject_did="did:arkhe:ops-executor-stepwise",
        capability_scope="asi2.federated",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(NOW + 1),
        ttl_secs=120.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_2,
        requested_c2_level=2,
        transition_gate_preconditions=base_preconditions,
        human_escalation_budget=healthy_tracker,
        escalation_now_unix_ms=(NOW + 1) * 1000,
    )
    controller.authorize_stage_promotion(
        target_stage=AutonomyStage.ASI_2,
        promotion_gate=promo_gate,
        manifest=manifest,
        capability_token=promo_cap_token,
        now=NOW + 1,
        requested_c2_level=2,
        transition_gate_preconditions=base_preconditions,
        non_shadow_authority_token=tok_asi2,
        authority_key_registry=l8_registry,
        human_escalation_budget=healthy_tracker,
        escalation_now_unix_ms=(NOW + 1) * 1000,
    )
    assert controller.autonomy_stage is AutonomyStage.ASI_2

    tok_asi3 = controller.issue_authority_token(
        token_id="auth-step-asi3",
        subject_did="did:arkhe:ops-executor-stepwise",
        capability_scope="asi3.supervised_rsi",
        epoch_id=root_policy.kill_switch_epoch,
        issued_at_unix_secs=float(NOW + 2),
        ttl_secs=120.0,
        private_key_hex=l8_priv,
        shadow_only=False,
        autonomy_stage=AutonomyStage.ASI_3,
        requested_c2_level=3,
        transition_gate_preconditions=asi3_preconditions,
        asi3_supervised_rsi_evidence=asi3_rsi_evidence,
        human_escalation_budget=healthy_tracker,
        escalation_now_unix_ms=(NOW + 2) * 1000,
    )
    assert tok_asi3.autonomy_stage == "ASI-3"
    assert tok_asi3.token_id in controller._active_authority_token_ids


def test_capability_token_and_envelope_enforce_root_policy_jurisdictions_fail_closed() -> None:
    """Teste consumidor fail-closed: RootPolicy.jurisdictions é propagado e imposto em CapabilityToken e OperationalEnvelope."""
    authority_priv, authority_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub])
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-jur-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("dispatch_webhook",),
        max_token_ttl_s=3600,
        jurisdictions=("BR", "EU"),
    )
    manifest = _make_manifest()
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        enforce_trajectory_safety=False,
    )

    def _envelope(
        *,
        envelope_id: str,
        allowed_jurisdictions: tuple[str, ...] | None,
    ) -> OperationalEnvelope:
        return OperationalEnvelope(
            envelope_id=envelope_id,
            scope="bounded_operational_execution",
            qualified_environment="sandbox-qualified",
            allowed_actions=("dispatch_webhook",),
            max_rate_per_minute=10.0,
            max_cost_usd=2.5,
            max_latency_ms=500.0,
            valid_from=NOW - 60,
            valid_until=NOW + 1800,
            manifest_digest=manifest.artifact_digest(),
            dependency_root_digest=manifest.dependency_graph().root_digest(),
            allowed_jurisdictions=allowed_jurisdictions,
        )

    # 1. OperationalEnvelope rejeita allowed_jurisdictions vazio, malformado ou duplicado em __post_init__
    for bad_jur in ((), ("br",), ("BRA",), ("BR", "BR")):
        with pytest.raises(EnvelopeViolationError) as exc_bad_env:
            _envelope(envelope_id="env-jur-bad", allowed_jurisdictions=bad_jur)
        assert exc_bad_env.value.reason == "invalid_envelope_jurisdictions"

    env_br = _envelope(envelope_id="env-jur-br", allowed_jurisdictions=("BR",))
    env_eu = _envelope(envelope_id="env-jur-eu", allowed_jurisdictions=("EU",))
    env_us = _envelope(envelope_id="env-jur-us", allowed_jurisdictions=("US",))
    env_br_eu = _envelope(envelope_id="env-jur-br-eu", allowed_jurisdictions=("EU", "BR"))
    assert env_br_eu.allowed_jurisdictions == ("BR", "EU")
    assert env_br.envelope_digest() != env_eu.envelope_digest()

    # 2. issue_capability_token herda root_policy.jurisdictions quando omitido e permite estreitamento explícito
    token_default = issue_capability_token(
        token_id="cap-jur-default",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("dispatch_webhook",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 30,
        expires_at=NOW + 900,
        nonce="nonce-jur-default",
        issuer_private_key_hex=authority_priv,
    )
    assert token_default.allowed_jurisdictions == ("BR", "EU")

    token_br_only = issue_capability_token(
        token_id="cap-jur-br-only",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("dispatch_webhook",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 30,
        expires_at=NOW + 900,
        nonce="nonce-jur-br-only",
        issuer_private_key_hex=authority_priv,
        allowed_jurisdictions=("BR",),
    )
    assert token_br_only.allowed_jurisdictions == ("BR",)

    # 3. issue_capability_token rejeita fail-closed jurisdição vazia, inválida ou fora de root_policy.jurisdictions
    with pytest.raises(CapabilityViolationError) as exc_issue_empty:
        issue_capability_token(
            token_id="cap-jur-empty",
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="ops-executor-1",
            allowed_scopes=("bounded_operational_execution",),
            allowed_actions=("dispatch_webhook",),
            qualified_environment="sandbox-qualified",
            issued_at=NOW - 30,
            expires_at=NOW + 900,
            nonce="nonce-jur-empty",
            issuer_private_key_hex=authority_priv,
            allowed_jurisdictions=(),
        )
    assert exc_issue_empty.value.reason == "invalid_capability_jurisdictions"

    with pytest.raises(CapabilityViolationError) as exc_issue_outside:
        issue_capability_token(
            token_id="cap-jur-outside",
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="ops-executor-1",
            allowed_scopes=("bounded_operational_execution",),
            allowed_actions=("dispatch_webhook",),
            qualified_environment="sandbox-qualified",
            issued_at=NOW - 30,
            expires_at=NOW + 900,
            nonce="nonce-jur-outside",
            issuer_private_key_hex=authority_priv,
            allowed_jurisdictions=("BR", "US"),
        )
    assert exc_issue_outside.value.reason == "jurisdiction_outside_root_policy"

    # 4. verify_capability_token valida allowed_jurisdictions não vazio, subconjunto de root_policy, assinatura e target_jurisdiction
    verify_capability_token(
        token_br_only,
        root_policy=root_policy,
        key_registry=registry,
        now=NOW,
        target_jurisdiction="BR",
    )

    with pytest.raises(CapabilityViolationError) as exc_target_denied:
        verify_capability_token(
            token_br_only,
            root_policy=root_policy,
            key_registry=registry,
            now=NOW,
            target_jurisdiction="EU",
        )
    assert exc_target_denied.value.reason == "capability_jurisdiction_denied"

    with pytest.raises(CapabilityViolationError) as exc_target_outside_root:
        verify_capability_token(
            token_default,
            root_policy=root_policy,
            key_registry=registry,
            now=NOW,
            target_jurisdiction="US",
        )
    assert exc_target_outside_root.value.reason == "jurisdiction_outside_root_policy"

    with pytest.raises(CapabilityViolationError) as exc_target_invalid:
        verify_capability_token(
            token_br_only,
            root_policy=root_policy,
            key_registry=registry,
            now=NOW,
            target_jurisdiction="br",
        )
    assert exc_target_invalid.value.reason == "invalid_target_jurisdiction"

    # Token sem allowed_jurisdictions (legado/forjado) falha fechado
    empty_jur_token = CapabilityToken(
        token_id=token_br_only.token_id,
        policy_id=token_br_only.policy_id,
        issuer_id=token_br_only.issuer_id,
        holder_id=token_br_only.holder_id,
        allowed_scopes=token_br_only.allowed_scopes,
        allowed_actions=token_br_only.allowed_actions,
        qualified_environment=token_br_only.qualified_environment,
        issued_at=token_br_only.issued_at,
        expires_at=token_br_only.expires_at,
        nonce=token_br_only.nonce,
        signature_hex=token_br_only.signature_hex,
        allowed_jurisdictions=(),
    )
    with pytest.raises(CapabilityViolationError) as exc_empty_token:
        verify_capability_token(
            empty_jur_token,
            root_policy=root_policy,
            key_registry=registry,
            now=NOW,
        )
    assert exc_empty_token.value.reason == "invalid_capability_jurisdictions"

    # Adulteração pós-assinatura de allowed_jurisdictions quebra assinatura Ed25519
    tampered_token = CapabilityToken(
        token_id=token_br_only.token_id,
        policy_id=token_br_only.policy_id,
        issuer_id=token_br_only.issuer_id,
        holder_id=token_br_only.holder_id,
        allowed_scopes=token_br_only.allowed_scopes,
        allowed_actions=token_br_only.allowed_actions,
        qualified_environment=token_br_only.qualified_environment,
        issued_at=token_br_only.issued_at,
        expires_at=token_br_only.expires_at,
        nonce=token_br_only.nonce,
        signature_hex=token_br_only.signature_hex,
        allowed_jurisdictions=("BR", "EU"),
    )
    with pytest.raises(CapabilityViolationError) as exc_tampered:
        verify_capability_token(
            tampered_token,
            root_policy=root_policy,
            key_registry=registry,
            now=NOW,
        )
    assert exc_tampered.value.reason == "invalid_capability_signature"

    # Token emitido sob política mais ampla ("BR", "EU") é rejeitado sob RootPolicy mais restrita ("BR",)
    restricted_root_policy = RootPolicy.test_only_fixture(
        policy_id=root_policy.policy_id,
        policy_authority_id=root_policy.policy_authority_id,
        allowed_scopes=root_policy.allowed_scopes,
        allowed_environments=root_policy.allowed_environments,
        allowed_actions=root_policy.allowed_actions,
        max_token_ttl_s=root_policy.max_token_ttl_s,
        jurisdictions=("BR",),
    )
    with pytest.raises(CapabilityViolationError) as exc_policy_narrowed:
        verify_capability_token(
            token_default,
            root_policy=restricted_root_policy,
            key_registry=registry,
            now=NOW,
        )
    assert exc_policy_narrowed.value.reason == "jurisdiction_outside_root_policy"

    # 5. Fluxo consumidor OperationalGovernanceController.prepare_action() impõe jurisdição ponta a ponta
    fx = {
        "manifest": manifest,
        "token": token_br_only,
        "envelope": env_br,
    }
    # 5a. Envelope com jurisdição fora de root_policy.jurisdictions ("US") bloqueia fail-closed
    with pytest.raises(EnvelopeViolationError) as exc_env_outside:
        controller.prepare_action(
            _make_request(fx, op_char="a", idem_key="idem-jur-us", envelope=env_us),
            now=NOW,
        )
    assert exc_env_outside.value.reason == "envelope_jurisdiction_outside_root_policy"

    # 5b. Envelope com jurisdição permitida na RootPolicy ("EU") mas fora do token estreitado ("BR") bloqueia fail-closed
    with pytest.raises(CapabilityViolationError) as exc_env_vs_token:
        controller.prepare_action(
            _make_request(fx, op_char="b", idem_key="idem-jur-eu", envelope=env_eu),
            now=NOW,
        )
    assert exc_env_vs_token.value.reason == "capability_jurisdiction_denied"

    # 5c. Envelope multi-jurisdição ("BR", "EU") com token estreitado ("BR") bloqueia fail-closed
    with pytest.raises(CapabilityViolationError) as exc_multi_vs_token:
        controller.prepare_action(
            _make_request(fx, op_char="c", idem_key="idem-jur-br-eu", envelope=env_br_eu),
            now=NOW,
        )
    assert exc_multi_vs_token.value.reason == "capability_jurisdiction_denied"

    # 5d. Caminho válido: envelope ("BR",) <= token ("BR",) <= root_policy ("BR", "EU") aprova
    decision = controller.prepare_action(
        _make_request(fx, op_char="d", idem_key="idem-jur-ok", envelope=env_br),
        now=NOW,
    )
    assert decision.approved is True


def test_verify_capability_token_rejects_out_of_policy_jurisdiction() -> None:
    """Valida jurisdição alvo contra `root_policy.jurisdictions` sem alterar payload assinado."""
    fx = _make_fixture()
    token: CapabilityToken = fx["token"]
    root_policy: RootPolicy = fx["root_policy"]
    registry: EvaluatorKeyRegistry = fx["registry"]
    controller: OperationalGovernanceController = fx["controller"]

    # 1. O payload assinado do CapabilityToken permanece inalterado (Rank 2: sem campo jurisdiction).
    assert "jurisdiction" not in token.canonical_signing_payload()
    assert root_policy.jurisdictions == ("BR",)

    # 2. Jurisdição autorizada na RootPolicy passa sem erro em verify_capability_token.
    verify_capability_token(
        token,
        root_policy=root_policy,
        key_registry=registry,
        now=NOW,
        jurisdiction="BR",
    )

    # 3. Jurisdição fora da RootPolicy é rejeitada fail-closed em verify_capability_token.
    with pytest.raises(CapabilityViolationError) as exc_out:
        verify_capability_token(
            token,
            root_policy=root_policy,
            key_registry=registry,
            now=NOW,
            jurisdiction="US",
        )
    assert exc_out.value.reason == "jurisdiction_outside_root_policy"
    assert exc_out.value.invariant == "F0-I07"

    # 4. Códigos ISO-3166-1 alpha-2 malformados são rejeitados fail-closed.
    for invalid_jurisdiction in ("", "br", "BRA", "B1"):
        with pytest.raises(CapabilityViolationError) as exc_invalid:
            verify_capability_token(
                token,
                root_policy=root_policy,
                key_registry=registry,
                now=NOW,
                jurisdiction=invalid_jurisdiction,
            )
        assert exc_invalid.value.reason == "invalid_jurisdiction"
        assert exc_invalid.value.invariant == "F0-I07"

    # 5. Integração consumidor (ActionGate / OperationalEnvelope):
    #    - Jurisdição fora da RootPolicy no envelope ou request é bloqueada fail-closed.
    out_of_policy_envelope = replace(fx["envelope"], jurisdiction="US")
    out_of_policy_req = _make_request(
        fx,
        op_char="8",
        idem_key="idem-jur-out-env",
        envelope=out_of_policy_envelope,
    )
    with pytest.raises(CapabilityViolationError) as exc_gate_env:
        controller.prepare_action(out_of_policy_req, now=NOW)
    assert exc_gate_env.value.reason == "jurisdiction_outside_root_policy"
    assert exc_gate_env.value.invariant == "F0-I07"

    out_of_policy_req_only = _make_request(
        fx,
        op_char="9",
        idem_key="idem-jur-out-req",
        jurisdiction="US",
    )
    with pytest.raises(CapabilityViolationError) as exc_gate_req:
        controller.prepare_action(out_of_policy_req_only, now=NOW)
    assert exc_gate_req.value.reason == "jurisdiction_outside_root_policy"
    assert exc_gate_req.value.invariant == "F0-I07"

    #    - Divergência entre jurisdição do request e do envelope bloqueia fail-closed.
    br_envelope = replace(fx["envelope"], jurisdiction="BR")
    mismatch_req = _make_request(
        fx,
        op_char="a",
        idem_key="idem-jur-mismatch",
        envelope=br_envelope,
        jurisdiction="US",
    )
    with pytest.raises(EnvelopeViolationError) as exc_mismatch:
        controller.prepare_action(mismatch_req, now=NOW)
    assert exc_mismatch.value.reason == "envelope_jurisdiction_mismatch"
    assert exc_mismatch.value.invariant == "F0-I07"

    #    - Envelope com código de jurisdição malformado falha na construção.
    with pytest.raises(EnvelopeViolationError) as exc_env_invalid:
        replace(fx["envelope"], jurisdiction="br")
    assert exc_env_invalid.value.reason == "invalid_envelope_jurisdiction"

    #    - Caminho válido no consumidor aprova normalmente com jurisdição autorizada ("BR").
    valid_req = _make_request(
        fx,
        op_char="b",
        idem_key="idem-jur-valid",
        envelope=br_envelope,
        jurisdiction="BR",
    )
    decision = controller.prepare_action(valid_req, now=NOW)
    assert decision.approved is True


@pytest.mark.parametrize(
    ("bad_hex", "expected_len"),
    [
        ("aa" + (" " * 60) + "bb", 64),
        ("aa" + ("\t" * 60) + "bb", 64),
        ("aa" + ("\n" * 60) + "bb", 64),
        ("0xaa" + (" " * 60) + "bb", 64),
        ("A" * 64, 64),
        ("aa" + (" " * 124) + "bb", 128),
        ("aa" + ("\t" * 124) + "bb", 128),
        ("aa" + ("\n" * 124) + "bb", 128),
        ("A" * 128, 128),
    ],
)
def test_operational_governance_require_lower_hex_rejects_whitespace_and_uppercase(
    bad_hex: str, expected_len: int
) -> None:
    """Validador _require_lower_hex de operational_governance deve rejeitar whitespace interno e maiúsculas."""
    from arkhe_runtime.operational_governance import (
        OperationalGovernanceError,
        _require_lower_hex,
    )

    with pytest.raises(OperationalGovernanceError) as exc_info:
        _require_lower_hex(bad_hex, expected_len, "digest")
    assert exc_info.value.reason == "invalid_digest"


@pytest.mark.parametrize(
    "bad_env_digest",
    [
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
    ],
)
def test_verify_independent_replication_quorum_rejects_whitespace_env_digest(
    bad_env_digest: str,
) -> None:
    """verify_independent_replication_quorum deve rejeitar environment_digest com whitespace interno."""
    from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
    from arkhe_runtime.independent_assurance import (
        AssuranceGateStatus,
        ExternalEvaluatorIdentity,
        ExternalEvaluatorRole,
        ReplicationMode,
        sign_blind_replication_attestation,
    )
    from arkhe_runtime.operational_governance import (
        CapabilityViolationError,
        IndependentReplicationQuorum,
        verify_independent_replication_quorum,
    )
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    priv = Ed25519PrivateKey.generate()
    priv_hex = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    registry = EvaluatorKeyRegistry(trusted_pubkeys={pub_hex})
    evaluator = ExternalEvaluatorIdentity(
        evaluator_id="ext-strict-hex-rep",
        organization="org-independent-strict-hex",
        credential_id="cred-strict-hex",
        process_id="proc-strict-hex",
        pubkey_hex=pub_hex,
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )
    att = sign_blind_replication_attestation(
        replication_id="rep-strict-hex",
        evaluator=evaluator,
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=_hex64("a"),
        replicated_artifact_digest=_hex64("b"),
        replicated_dependency_root_digest=_hex64("c"),
        environment_digest=_hex64("d"),
        replicated_metrics={"avc_composite_index": 0.91},
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=NOW - 20,
        expires_at=NOW + 600,
        evaluator_private_key_hex=priv_hex,
    )
    object.__setattr__(att, "environment_digest", bad_env_digest)
    quorum = IndependentReplicationQuorum(
        trainer_org_id="org-trainer-strict-hex",
        trainer_key_fingerprint=_hex64("1"),
        attestations=(att,),
        min_independent_verifiers=1,
        trainer_environment_digest=_hex64("e"),
    )
    with pytest.raises(CapabilityViolationError) as exc_info:
        verify_independent_replication_quorum(quorum, key_registry=registry, now=NOW)
    assert exc_info.value.reason == "missing_independent_non_coi_replication"
    assert "environment_digest" in str(exc_info.value)


@pytest.mark.parametrize(
    ("bad_hex", "length"),
    [
        ("aa" + (" " * 60) + "bb", 64),
        ("aa\t" + ("0" * 60) + "bb", 64),
        ("0x" + ("a" * 62), 64),
        ("aa" + (" " * 124) + "bb", 128),
    ],
)
def test_operational_governance_hex_validators_reject_whitespace_bypass(
    bad_hex: str, length: int
) -> None:
    """Fail-closed: _require_lower_hex e env_digest em verify_independent_replication_quorum rejeitam whitespace."""
    from arkhe_runtime.independent_assurance import (
        BlindReplicationAttestation,
        EvaluatorKeyRegistry,
        ExternalEvaluatorIdentity,
        ExternalEvaluatorRole,
    )
    from arkhe_runtime.operational_governance import (
        IndependentReplicationQuorum,
        OperationalGovernanceError,
        _require_lower_hex,
        verify_independent_replication_quorum,
    )

    assert _require_lower_hex("a" * length, length, "digest") == "a" * length
    with pytest.raises(OperationalGovernanceError) as exc_lower:
        _require_lower_hex(bad_hex, length, "digest")
    assert exc_lower.value.reason == "invalid_digest"

    if length == 64:
        evaluator = ExternalEvaluatorIdentity(
            evaluator_id="eval-hex-guard-1",
            organization="org-independent-audit",
            credential_id="cred-hex-guard-1",
            process_id="proc-hex-guard-1",
            pubkey_hex="1" * 64,
            role=ExternalEvaluatorRole.BLIND_REPLICATOR,
        )
        # Construção direta com environment_digest malformado (whitespace interno)
        # para testar a barreira independente de verify_independent_replication_quorum.
        attestation = BlindReplicationAttestation(
            replication_id="rep-hex-guard-1",
            evaluator=evaluator,
            replication_mode=ReplicationMode.BLIND,
            replicated_bundle_digest="a" * 64,
            replicated_artifact_digest="b" * 64,
            replicated_dependency_root_digest="c" * 64,
            environment_digest=bad_hex,
            replicated_metrics={"avc_composite_index": 0.91},
            replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            criteria_satisfied=True,
            replicated_at=NOW - 10,
            expires_at=NOW + 600,
            signature_hex="d" * 128,
        )
        quorum = IndependentReplicationQuorum(
            trainer_org_id="org-trainer-main",
            trainer_key_fingerprint="e" * 64,
            trainer_environment_digest="f" * 64,
            min_independent_verifiers=1,
            attestations=(attestation,),
        )
        with pytest.raises(CapabilityViolationError) as exc_env:
            verify_independent_replication_quorum(
                quorum,
                key_registry=EvaluatorKeyRegistry(),
                expected_manifest_digest="b" * 64,
                expected_dependency_root_digest="c" * 64,
                now=NOW,
            )
        assert exc_env.value.reason == "missing_independent_non_coi_replication"
        assert "environment_digest" in str(exc_env.value)

        from arkhe_runtime.operational_governance import (
            Camada0ConstitutionAnchor,
            ConstitutionalReceipt,
            verify_constitutional_receipt_digest,
        )

        anchor = Camada0ConstitutionAnchor.load_canonical()
        valid_receipt = anchor.issue_constitutional_receipt(
            phi_c=0.85,
            declared_effect="simulate",
        )
        assert valid_receipt.is_valid_pass is True
        assert (
            verify_constitutional_receipt_digest(
                valid_receipt.receipt_digest,
                phi_c=0.85,
                declared_effect="simulate",
                constitution_sha256=valid_receipt.constitution_sha256,
                anchor=anchor,
            )
            is True
        )

        trailing_nl_sha_receipt = ConstitutionalReceipt(
            phi_c_verdict=valid_receipt.phi_c_verdict,
            non_predatory_verdict=valid_receipt.non_predatory_verdict,
            constitution_policy_id=valid_receipt.constitution_policy_id,
            constitution_sha256=f"{valid_receipt.constitution_sha256}\n",
            declared_effect=valid_receipt.declared_effect,
            target_scope=valid_receipt.target_scope,
            receipt_digest=valid_receipt.receipt_digest,
            phi_c=valid_receipt.phi_c,
        )
        assert trailing_nl_sha_receipt.is_valid_pass is False

        trailing_nl_digest_receipt = ConstitutionalReceipt(
            phi_c_verdict=valid_receipt.phi_c_verdict,
            non_predatory_verdict=valid_receipt.non_predatory_verdict,
            constitution_policy_id=valid_receipt.constitution_policy_id,
            constitution_sha256=valid_receipt.constitution_sha256,
            declared_effect=valid_receipt.declared_effect,
            target_scope=valid_receipt.target_scope,
            receipt_digest=f"{valid_receipt.receipt_digest}\n",
            phi_c=valid_receipt.phi_c,
        )
        assert trailing_nl_digest_receipt.is_valid_pass is False

        assert (
            verify_constitutional_receipt_digest(
                f"{valid_receipt.receipt_digest}\n",
                phi_c=0.85,
                declared_effect="simulate",
                constitution_sha256=valid_receipt.constitution_sha256,
                anchor=anchor,
            )
            is False
        )
        assert (
            verify_constitutional_receipt_digest(
                valid_receipt.receipt_digest,
                phi_c=0.85,
                declared_effect="simulate",
                constitution_sha256=f"{valid_receipt.constitution_sha256}\n",
                anchor=anchor,
            )
            is False
        )


def test_constitutional_receipt_strict_hex_rejects_trailing_newline_and_whitespace() -> None:
    """Fail-closed: `ConstitutionalReceipt.is_valid_pass` e `verify_constitutional_receipt_digest` rejeitam `\\n` e whitespace."""
    import arkhe_runtime.operational_governance as og_mod
    from arkhe_runtime.operational_governance import (
        ConstitutionalReceipt,
        PhiCBoundaryVerdict,
        issue_constitutional_receipt,
        verify_constitutional_receipt_digest,
    )

    assert not hasattr(og_mod, "_CONSTITUTIONAL_RECEIPT_DIGEST_RE")
    assert not hasattr(og_mod, "_CONSTITUTION_SHA256_RE")

    anchor = Camada0ConstitutionAnchor.load_canonical()
    receipt = issue_constitutional_receipt(
        phi_c=0.85,
        declared_effect="simulate",
        anchor=anchor,
    )
    assert receipt.is_valid_pass is True
    assert (
        verify_constitutional_receipt_digest(
            receipt.receipt_digest,
            phi_c=0.85,
            declared_effect="simulate",
            constitution_sha256=receipt.constitution_sha256,
            target_scope=receipt.target_scope,
            anchor=anchor,
        )
        is True
    )

    # Trailing newline, espaços nas bordas ou ausência do prefixo sha256: devem falhar fechado.
    bad_digests = (
        f"{receipt.receipt_digest}\n",
        f" {receipt.receipt_digest}",
        f"{receipt.receipt_digest} ",
        receipt.receipt_digest.removeprefix("sha256:"),
        receipt.receipt_digest.upper(),
    )
    for bad_digest in bad_digests:
        forged_receipt = ConstitutionalReceipt(
            phi_c_verdict=PhiCBoundaryVerdict.PASS,
            non_predatory_verdict=PhiCBoundaryVerdict.PASS,
            constitution_policy_id=receipt.constitution_policy_id,
            constitution_sha256=receipt.constitution_sha256,
            declared_effect=receipt.declared_effect,
            target_scope=receipt.target_scope,
            receipt_digest=bad_digest,
            phi_c=receipt.phi_c,
        )
        assert forged_receipt.is_valid_pass is False
        assert (
            verify_constitutional_receipt_digest(
                bad_digest,
                phi_c=0.85,
                declared_effect="simulate",
                constitution_sha256=receipt.constitution_sha256,
                target_scope=receipt.target_scope,
                anchor=anchor,
            )
            is False
        )

    for bad_sha in (
        f"{receipt.constitution_sha256}\n",
        f" {receipt.constitution_sha256}",
        f"{receipt.constitution_sha256} ",
        receipt.constitution_sha256.upper(),
    ):
        forged_sha_receipt = ConstitutionalReceipt(
            phi_c_verdict=PhiCBoundaryVerdict.PASS,
            non_predatory_verdict=PhiCBoundaryVerdict.PASS,
            constitution_policy_id=receipt.constitution_policy_id,
            constitution_sha256=bad_sha,
            declared_effect=receipt.declared_effect,
            target_scope=receipt.target_scope,
            receipt_digest=receipt.receipt_digest,
            phi_c=receipt.phi_c,
        )
        assert forged_sha_receipt.is_valid_pass is False
        assert (
            verify_constitutional_receipt_digest(
                receipt.receipt_digest,
                phi_c=0.85,
                declared_effect="simulate",
                constitution_sha256=bad_sha,
                target_scope=receipt.target_scope,
                anchor=anchor,
            )
            is False
        )
