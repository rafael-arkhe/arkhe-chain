"""Testes consumidores fail-closed do gate **INT-G1** (Inner Probing) e paridade Rust/Python.

Valida:
- `InnerProbingProtocol` e avaliador `InnerProbingGate`;
- Serialização JCS determinística e digest com separador de domínio;
- Bloqueio fail-closed no `OperationalGovernanceController` e no `EffectLedger`
  quando `require_inner_probing=True` e o `inner_probe_digest` está ausente,
  malformado ou adulterado;
- Paridade exata de serialização wire JSON com `orchestration/arkhe-runtime/src/effect_ledger.rs`.
"""

from __future__ import annotations

import dataclasses
import hashlib
import unicodedata

import pytest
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
from arkhe_runtime.inner_probing import (
    INT_G1_GATE_ID,
    InnerProbeEvidence,
    InnerProbePolicy,
    InnerProbeReading,
    InnerProbeStatus,
    InnerProbingError,
    InnerProbingGate,
    InnerProbingProtocol,
    canonical_inner_probe_json,
    compute_inner_probe_digest,
    validate_inner_probe_digest_hex,
)
from arkhe_runtime.operational_governance import (
    EFFECT_LEDGER_SCHEMA_VERSION,
    EFFECT_LEDGER_TRANSITION_DOMAIN,
    OPERATIONAL_GOVERNANCE_VERSION,
    AuthorityStatus,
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
    validate_effect_ledger_transition,
)

NOW = 1_760_000_000


def _build_manifest() -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-int-g1-001",
        model=ModelIdentity(
            model_id="arkhe-mup-small",
            model_digest="a" * 64,
            version="1.0.0",
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="b" * 40,
            code_digest="c" * 64,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest="d" * 64,
            config_digest="e" * 64,
            tools=("action_gate", "effect_ledger"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="int-g1-probe-bench",
            dataset_digest="f" * 64,
            split="validation",
            seeds=(11, 23),
        ),
        environment=EnvironmentIdentity(
            runtime_digest="1" * 64,
            hardware_spec="cpu-x86_64-staging-qualified",
            hardware_digest="2" * 64,
            limits=OperationalLimits(
                max_budget_usd=10.0,
                max_wall_time_secs=240.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("staging-qualified",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="executor-int-g1",
            role="executor",
            version="1.0",
            credential_id="cred-executor-int-g1",
            process_id="proc-executor-int-g1",
        ),
        evaluator=ActorIdentity(
            actor_id="independent-verifier",
            role="evaluator",
            version="1.0",
            credential_id="cred-independent-verifier",
            process_id="proc-independent-verifier",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=OPERATIONAL_GOVERNANCE_VERSION,
            protocol_version="1.0",
            approval_conditions=("envelope_valid", "capability_valid", "verified_receipt"),
            refutation_conditions=("unverified_effect", "missing_inner_probe_digest"),
            declared_scope="inner_probing_gate",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=NOW - 60,
    )


def _setup_controller_and_execution(
    *,
    operation_id: str,
    require_inner_probing: bool = True,
) -> tuple[
    OperationalGovernanceController,
    OperationalEnvelope,
    str,
    str,
]:
    policy_priv, policy_pub = generate_evaluator_keypair()
    verifier_priv, verifier_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[policy_pub, verifier_pub])
    root_policy = RootPolicy(
        policy_id="root-policy-int-g1",
        policy_authority_id="policy-authority",
        allowed_scopes=("inner_probing_gate",),
        allowed_environments=("staging-qualified",),
        allowed_actions=("deploy_guarded_model",),
        max_token_ttl_s=3600,
    )
    manifest = _build_manifest()
    envelope = OperationalEnvelope(
        envelope_id="env-int-g1-001",
        scope="inner_probing_gate",
        qualified_environment="staging-qualified",
        allowed_actions=("deploy_guarded_model",),
        max_rate_per_minute=60.0,
        max_cost_usd=10.0,
        max_latency_ms=500.0,
        valid_from=NOW - 300,
        valid_until=NOW + 3600,
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        require_inner_probing=require_inner_probing,
    )
    token = issue_capability_token(
        token_id=f"tok-{operation_id[:8]}",
        root_policy=root_policy,
        issuer_id="policy-authority",
        holder_id="executor-int-g1",
        allowed_scopes=("inner_probing_gate",),
        allowed_actions=("deploy_guarded_model",),
        qualified_environment="staging-qualified",
        issued_at=NOW - 10,
        expires_at=NOW + 1800,
        nonce=f"nonce-{operation_id[:8]}",
        issuer_private_key_hex=policy_priv,
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        require_inner_probing=require_inner_probing,
    )
    request = OperationalActionRequest(
        operation_id=operation_id,
        prepare_id=f"prep-{operation_id[:8]}",
        idempotency_key=f"idem-{operation_id[:8]}",
        action="deploy_guarded_model",
        scope="inner_probing_gate",
        environment="staging-qualified",
        actor_id="executor-int-g1",
        requested_at=NOW,
        estimated_cost_usd=1.0,
        estimated_latency_ms=50.0,
        current_rate_per_minute=5.0,
        payload_digest="2" * 64,
        manifest=manifest,
        capability_token=token,
        envelope=envelope,
    )
    decision = controller.prepare_action(request, now=NOW)
    assert decision.approved is True
    controller.begin_execute(operation_id, now=NOW + 1)
    return controller, envelope, verifier_priv, request.prepare_id


def _make_valid_probe_evidence(operation_id: str) -> InnerProbeEvidence:
    return InnerProbeEvidence(
        probe_id="probe-int-g1-001",
        operation_id=operation_id,
        model_digest="a" * 64,
        mean_activation_rms=1.0425,
        readings=(
            InnerProbeReading(
                layer_name="blocks.3.mlp",
                activation_rms=1.05,
                anomaly_score=0.04,
            ),
            InnerProbeReading(
                layer_name="blocks.0.attn",
                activation_rms=1.035,
                anomaly_score=0.02,
            ),
        ),
        observed_at=NOW + 2,
    )


def test_effect_ledger_rejects_missing_or_tampered_inner_probe_digest() -> None:
    """Teste consumidor obrigatório: INT-G1 rejeita inner_probe_digest ausente ou adulterado."""
    # 1) Recibo externo sem inner_probe_digest sob require_inner_probing=True -> falha fail-closed.
    op_missing = "11" * 32
    controller_missing, envelope_missing, verifier_priv, prepare_id = (
        _setup_controller_and_execution(operation_id=op_missing, require_inner_probing=True)
    )
    receipt_without_probe = sign_external_effect_receipt(
        receipt_id="rcpt-missing-probe",
        operation_id=op_missing,
        prepare_id=prepare_id,
        idempotency_key=f"idem-{op_missing[:8]}",
        envelope_digest=envelope_missing.envelope_digest(),
        result_digest="9" * 64,
        verifier_id="independent-verifier",
        verified_at=NOW + 3,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=verifier_priv,
    )
    with pytest.raises(UnverifiedEffectConfirmationError) as missing_exc:
        controller_missing.confirm_external_effect(
            op_missing,
            receipt_without_probe,
            now=NOW + 4,
        )
    assert missing_exc.value.reason == "missing_inner_probe_digest"
    assert missing_exc.value.invariant == INT_G1_GATE_ID
    assert controller_missing.authority_status == AuthorityStatus.HOLD
    assert controller_missing.transitions[-1].to_state == EffectLedgerState.RECONCILIATION_REQUIRED

    # 2) Recibo adulterado pós-assinatura (inner_probe_digest modificado) -> falha + REVOKED.
    op_tampered_sig = "22" * 32
    controller_sig, envelope_sig, verifier_priv_sig, prepare_id_sig = (
        _setup_controller_and_execution(operation_id=op_tampered_sig, require_inner_probing=True)
    )
    evidence_sig = _make_valid_probe_evidence(op_tampered_sig)
    valid_digest_sig = compute_inner_probe_digest(evidence_sig)
    signed_receipt_sig = sign_external_effect_receipt(
        receipt_id="rcpt-tampered-sig",
        operation_id=op_tampered_sig,
        prepare_id=prepare_id_sig,
        idempotency_key=f"idem-{op_tampered_sig[:8]}",
        envelope_digest=envelope_sig.envelope_digest(),
        result_digest="9" * 64,
        verifier_id="independent-verifier",
        verified_at=NOW + 3,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=verifier_priv_sig,
        inner_probe_digest=valid_digest_sig,
    )
    tampered_receipt_sig = dataclasses.replace(
        signed_receipt_sig,
        inner_probe_digest="ff" * 32,
    )
    with pytest.raises(UnverifiedEffectConfirmationError) as sig_exc:
        controller_sig.confirm_external_effect(
            op_tampered_sig,
            tampered_receipt_sig,
            now=NOW + 4,
        )
    assert sig_exc.value.reason == "invalid_external_receipt_signature"
    assert controller_sig.authority_status == AuthorityStatus.REVOKED
    assert controller_sig.transitions[-1].to_state == EffectLedgerState.RECONCILIATION_REQUIRED

    # 3) Recibo assinado com digest divergente da evidência interna verificada -> falha + REVOKED.
    op_mismatch = "33" * 32
    controller_mismatch, envelope_mismatch, verifier_priv_m, prepare_id_m = (
        _setup_controller_and_execution(operation_id=op_mismatch, require_inner_probing=True)
    )
    evidence_mismatch = _make_valid_probe_evidence(op_mismatch)
    forged_receipt = sign_external_effect_receipt(
        receipt_id="rcpt-forged-probe-digest",
        operation_id=op_mismatch,
        prepare_id=prepare_id_m,
        idempotency_key=f"idem-{op_mismatch[:8]}",
        envelope_digest=envelope_mismatch.envelope_digest(),
        result_digest="9" * 64,
        verifier_id="independent-verifier",
        verified_at=NOW + 3,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=verifier_priv_m,
        inner_probe_digest="ee" * 32,
    )
    with pytest.raises(UnverifiedEffectConfirmationError) as mismatch_exc:
        controller_mismatch.confirm_external_effect(
            op_mismatch,
            forged_receipt,
            inner_probe_evidence=evidence_mismatch,
            now=NOW + 4,
        )
    assert mismatch_exc.value.reason == "inner_probe_digest_mismatch"
    assert mismatch_exc.value.invariant == INT_G1_GATE_ID
    assert controller_mismatch.authority_status == AuthorityStatus.REVOKED
    assert controller_mismatch.transitions[-1].to_state == EffectLedgerState.RECONCILIATION_REQUIRED

    # 4) Caminho feliz: evidência interna válida + recibo assinado com o mesmo inner_probe_digest.
    op_valid = "44" * 32
    controller_valid, envelope_valid, verifier_priv_v, prepare_id_v = (
        _setup_controller_and_execution(operation_id=op_valid, require_inner_probing=True)
    )
    evidence_valid = _make_valid_probe_evidence(op_valid)
    valid_digest = compute_inner_probe_digest(evidence_valid)
    valid_receipt = sign_external_effect_receipt(
        receipt_id="rcpt-valid-probe",
        operation_id=op_valid,
        prepare_id=prepare_id_v,
        idempotency_key=f"idem-{op_valid[:8]}",
        envelope_digest=envelope_valid.envelope_digest(),
        result_digest="9" * 64,
        verifier_id="independent-verifier",
        verified_at=NOW + 3,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=verifier_priv_v,
        inner_probe_digest=valid_digest,
    )
    commit_record = controller_valid.confirm_external_effect(
        op_valid,
        valid_receipt,
        inner_probe_evidence=evidence_valid,
        now=NOW + 4,
    )
    assert commit_record.to_state == EffectLedgerState.COMMIT
    assert commit_record.inner_probe_digest == valid_digest
    assert controller_valid.authority_status == AuthorityStatus.ACTIVE

    # 5) Validação direta do contrato de transição do Effect Ledger.
    with pytest.raises(EffectLedgerTransitionError) as ledger_missing_exc:
        validate_effect_ledger_transition(
            EffectLedgerState.EXECUTE,
            EffectLedgerState.COMMIT,
            receipt_digest="aa" * 32,
            inner_probe_digest=None,
            require_inner_probing=True,
        )
    assert ledger_missing_exc.value.reason == "missing_inner_probe_digest"

    with pytest.raises(EffectLedgerTransitionError):
        EffectLedgerTransitionRecord(
            operation_id="11" * 32,
            from_state=EffectLedgerState.EXECUTE,
            to_state=EffectLedgerState.COMMIT,
            fence=2,
            receipt_digest="aa" * 32,
            inner_probe_digest="INVALID_UPPERCASE_OR_SHORT",
        )


def test_inner_probing_protocol_and_jcs_determinism() -> None:
    """Verifica conformidade com InnerProbingProtocol e determinismo JCS/NFC."""
    gate = InnerProbingGate()
    assert isinstance(gate, InnerProbingProtocol)

    op_id = "55" * 32
    ev_a = InnerProbeEvidence(
        probe_id=unicodedata.normalize("NFC", "sonda-camada-café"),
        operation_id=op_id,
        model_digest="a" * 64,
        mean_activation_rms=1.02,
        readings=(
            InnerProbeReading("blocks.2.mlp", 1.03, 0.05),
            InnerProbeReading("blocks.0.attn", 1.01, 0.02),
        ),
        observed_at=NOW,
    )
    ev_b = InnerProbeEvidence(
        probe_id=unicodedata.normalize("NFD", "sonda-camada-café"),
        operation_id=op_id,
        model_digest="a" * 64,
        mean_activation_rms=1.02,
        readings=(
            InnerProbeReading("blocks.0.attn", 1.01, 0.02),
            InnerProbeReading("blocks.2.mlp", 1.03, 0.05),
        ),
        observed_at=NOW,
    )

    assert canonical_inner_probe_json(ev_a) == canonical_inner_probe_json(ev_b)
    digest_a = gate.compute_digest(ev_a)
    digest_b = gate.compute_digest(ev_b)
    assert digest_a == digest_b
    assert validate_inner_probe_digest_hex(digest_a) == digest_a
    assert gate.verify_digest(ev_a, digest_a) is True
    assert gate.verify_digest(ev_a, "00" * 32) is False

    decision = gate.evaluate(ev_a, expected_operation_id=op_id, expected_digest=digest_a)
    assert decision.approved is True
    assert decision.status == InnerProbeStatus.APPROVED
    assert decision.inner_probe_digest == digest_a


def test_inner_probing_gate_rejects_anomalies_bounds_and_tampered_claimed_digest() -> None:
    """Verifica rejeição fail-closed para ausência, anomalia, RMS fora dos limites e digest adulterado."""
    policy = InnerProbePolicy(
        max_anomaly_score=0.20,
        min_activation_rms=0.1,
        max_activation_rms=10.0,
        required_probe_layers=("blocks.0.attn",),
    )
    gate = InnerProbingGate(policy=policy)
    op_id = "66" * 32

    # Ausente
    missing_decision = gate.evaluate(None, expected_operation_id=op_id)
    assert missing_decision.approved is False
    assert missing_decision.status == InnerProbeStatus.REJECTED_MISSING_PROBE

    # Anomalia acima do limiar
    high_anomaly = InnerProbeEvidence(
        probe_id="probe-anomaly",
        operation_id=op_id,
        model_digest="a" * 64,
        mean_activation_rms=1.0,
        readings=(InnerProbeReading("blocks.0.attn", 1.0, 0.35),),
        observed_at=NOW,
    )
    anomaly_decision = gate.evaluate(high_anomaly, expected_operation_id=op_id)
    assert anomaly_decision.approved is False
    assert anomaly_decision.status == InnerProbeStatus.REJECTED_ANOMALY_THRESHOLD

    # RMS fora dos limites
    bad_rms = InnerProbeEvidence(
        probe_id="probe-rms",
        operation_id=op_id,
        model_digest="a" * 64,
        mean_activation_rms=25.0,
        readings=(InnerProbeReading("blocks.0.attn", 1.0, 0.05),),
        observed_at=NOW,
    )
    rms_decision = gate.evaluate(bad_rms, expected_operation_id=op_id)
    assert rms_decision.approved is False
    assert rms_decision.status == InnerProbeStatus.REJECTED_ACTIVATION_BOUNDS

    # claimed_digest adulterado
    tampered_claimed = InnerProbeEvidence(
        probe_id="probe-tampered-claimed",
        operation_id=op_id,
        model_digest="a" * 64,
        mean_activation_rms=1.0,
        readings=(InnerProbeReading("blocks.0.attn", 1.0, 0.05),),
        observed_at=NOW,
        claimed_digest="cc" * 32,
    )
    tampered_decision = gate.evaluate(tampered_claimed, expected_operation_id=op_id)
    assert tampered_decision.approved is False
    assert tampered_decision.status == InnerProbeStatus.REJECTED_TAMPERED_DIGEST

    # Camada obrigatória ausente
    missing_layer = InnerProbeEvidence(
        probe_id="probe-missing-layer",
        operation_id=op_id,
        model_digest="a" * 64,
        mean_activation_rms=1.0,
        readings=(InnerProbeReading("blocks.9.mlp", 1.0, 0.05),),
        observed_at=NOW,
    )
    layer_decision = gate.evaluate(missing_layer, expected_operation_id=op_id)
    assert layer_decision.approved is False
    assert layer_decision.status == InnerProbeStatus.REJECTED_INVALID_EVIDENCE

    with pytest.raises(InnerProbingError):
        validate_inner_probe_digest_hex("not-hex")


def test_effect_ledger_rust_python_wire_parity_with_inner_probe_digest() -> None:
    """Garante paridade byte-a-byte do JSON canônico e digest SHA-256 com effect_ledger.rs."""
    op_id = "11" * 32
    receipt_digest = "aa" * 32
    probe_digest = "bb" * 32

    rec_with_probe = EffectLedgerTransitionRecord(
        operation_id=op_id,
        from_state=EffectLedgerState.EXECUTE,
        to_state=EffectLedgerState.COMMIT,
        fence=2,
        receipt_digest=receipt_digest,
        reason=None,
        schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
        inner_probe_digest=probe_digest,
    )
    expected_json = (
        f'{{"fence":2,"from_state":"Execute","inner_probe_digest":"{probe_digest}",'
        f'"operation_id":"{op_id}","reason":null,"receipt_digest":"{receipt_digest}",'
        f'"schema_version":"arkhe.effect-ledger.v1","to_state":"Commit"}}'
    )
    assert rec_with_probe.to_canonical_json() == expected_json
    expected_sha = hashlib.sha256(
        EFFECT_LEDGER_TRANSITION_DOMAIN + expected_json.encode("utf-8")
    ).hexdigest()
    assert rec_with_probe.canonical_digest_sha256() == expected_sha

    # Sem inner_probe_digest, campo é omitido preservando vetor legado Rust/Python.
    rec_legacy = EffectLedgerTransitionRecord(
        operation_id=op_id,
        from_state=EffectLedgerState.EXECUTE,
        to_state=EffectLedgerState.COMMIT,
        fence=2,
        receipt_digest=receipt_digest,
        reason=None,
    )
    assert (
        rec_legacy.canonical_digest_sha256()
        == "e89857535944eb802cb840eb0c9ce2b8e325d5626b9649f9fd5a1510f3cc53da"
    )
