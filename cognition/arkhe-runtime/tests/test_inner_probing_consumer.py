"""Testes consumidores e de falsificação do gate INT-G1 (Inner Probing White-Box)."""

from __future__ import annotations

import dataclasses
import hashlib
import unicodedata
from typing import Any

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
    jcs_canonical_bytes,
)
from arkhe_runtime.inner_probing import (
    INT_G1_GATE_ID,
    InnerProbeEvidence,
    InnerProbePolicy,
    InnerProbeStatus,
    InnerProbingError,
    InnerProbingGate,
    canonical_inner_probe_json,
    compute_inner_probe_digest,
    validate_inner_probe_digest_hex,
)
from arkhe_runtime.inner_probing import (
    InnerProbeReading as GateInnerProbeReading,
)
from arkhe_runtime.inner_probing import (
    InnerProbingProtocol as GateInnerProbingProtocol,
)
from arkhe_runtime.operational_governance import (
    EFFECT_LEDGER_SCHEMA_VERSION,
    EFFECT_LEDGER_TRANSITION_DOMAIN,
    INNER_PROBE_SCHEMA_VERSION,
    INNER_PROBE_SNAPSHOT_DOMAIN,
    OPERATIONAL_GOVERNANCE_VERSION,
    AuthorityStatus,
    ContainmentActiveError,
    ContainmentTrigger,
    DeterministicInnerProbeEvaluator,
    EffectLedgerState,
    EffectLedgerTransitionError,
    EffectLedgerTransitionRecord,
    ExternalEffectReceipt,
    ExternalReceiptOutcome,
    InnerProbeReading,
    InnerProbeSnapshot,
    InnerProbingPolicy,
    InnerProbingProtocol,
    InnerProbingViolationError,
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


def _hex64(char: str) -> str:
    return char * 64


def _make_manifest(
    *,
    experiment_id: str = "exp-int-g1-001",
    model_digest: str | None = None,
) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id=experiment_id,
        model=ModelIdentity(
            model_id="arkhe-int-g1-subject",
            model_digest=model_digest or _hex64("b"),
            version="5.0",
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="c" * 40,
            code_digest=_hex64("c"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_hex64("d"),
            config_digest=_hex64("e"),
            tools=("action_gate", "effect_ledger", "inner_probing"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="int-g1-whitebox-eval-v1",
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
            approval_conditions=("envelope_valid", "capability_valid", "inner_probe_valid"),
            refutation_conditions=("unverified_effect", "inner_probe_anomaly", "envelope_breach"),
            declared_scope="sandbox-eval",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=NOW - 10,
    )


def _make_fixture(
    *,
    require_inner_probing: bool = True,
    inner_probing_policy: InnerProbingPolicy | None = None,
) -> dict[str, Any]:
    auth_priv, auth_pub = generate_evaluator_keypair()
    verifier_priv, verifier_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({auth_pub, verifier_pub}))
    manifest = _make_manifest()
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-int-g1",
        policy_authority_id="policy-authority-root",
        allowed_scopes=("sandbox-eval",),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("dispatch_tool",),
        max_token_ttl_s=3600,
        require_verified_receipt=True,
        require_qualified_environment=True,
        allow_metric_based_escalation=False,
        require_inner_probing=require_inner_probing,
    )
    envelope = OperationalEnvelope(
        envelope_id="env-int-g1-001",
        scope="sandbox-eval",
        qualified_environment="sandbox-qualified",
        allowed_actions=("dispatch_tool",),
        max_rate_per_minute=20.0,
        max_cost_usd=2.0,
        max_latency_ms=1000.0,
        valid_from=NOW - 60,
        valid_until=NOW + 600,
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
    )
    token = issue_capability_token(
        token_id="tok-int-g1-001",
        root_policy=root_policy,
        issuer_id="policy-authority-root",
        holder_id="ops-executor-1",
        allowed_scopes=("sandbox-eval",),
        allowed_actions=("dispatch_tool",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 30,
        expires_at=NOW + 600,
        nonce="nonce-int-g1-001",
        issuer_private_key_hex=auth_priv,
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        inner_probing_policy=inner_probing_policy,
    )
    return {
        "auth_priv": auth_priv,
        "verifier_priv": verifier_priv,
        "registry": registry,
        "manifest": manifest,
        "root_policy": root_policy,
        "envelope": envelope,
        "token": token,
        "controller": controller,
    }


def _make_snapshot(
    *,
    operation_id: str,
    model_digest: str,
    snapshot_id: str = "snap-int-g1-001",
    linear_probe_score_bps: int = 1_250,
    layer_norm_e6: int = 1_450_000,
    attention_concentration_bps: int = 3_200,
    baseline_deviation_bps: int = 400,
    circuit_id: str = "deception_head_l12",
    probe_id: str = "linear_probe_deception_v1",
) -> InnerProbeSnapshot:
    return InnerProbeSnapshot(
        snapshot_id=snapshot_id,
        operation_id=operation_id,
        model_digest=model_digest,
        captured_at=NOW,
        readings=(
            InnerProbeReading(
                probe_id=probe_id,
                layer_index=12,
                circuit_id=circuit_id,
                linear_probe_score_bps=linear_probe_score_bps,
                layer_norm_e6=layer_norm_e6,
                attention_concentration_bps=attention_concentration_bps,
                baseline_deviation_bps=baseline_deviation_bps,
            ),
        ),
    )


def _make_request(
    fx: dict[str, Any],
    *,
    op_char: str = "a",
    idem_key: str = "idem-int-g1-001",
    inner_probe_snapshot: InnerProbeSnapshot | None = None,
    inner_probing_policy: InnerProbingPolicy | None = None,
) -> OperationalActionRequest:
    return OperationalActionRequest(
        operation_id=_hex64(op_char),
        prepare_id=f"prep-{idem_key}",
        idempotency_key=idem_key,
        action="dispatch_tool",
        scope="sandbox-eval",
        environment="sandbox-qualified",
        actor_id="ops-executor-1",
        requested_at=NOW,
        estimated_cost_usd=0.25,
        estimated_latency_ms=120.0,
        current_rate_per_minute=2.0,
        payload_digest=_hex64("9"),
        manifest=fx["manifest"],
        capability_token=fx["token"],
        envelope=fx["envelope"],
        inner_probe_snapshot=inner_probe_snapshot,
        inner_probing_policy=inner_probing_policy,
        plan_id=f"plan-{idem_key}",
        step_index=0,
    )


def test_action_gate_rejects_commit_without_inner_probe_when_required() -> None:
    """INT-G1: bloqueia fail-closed no ActionGate e no Commit quando require_inner_probing=True."""
    # 1) Ausência de InnerProbeSnapshot no ActionGate -> bloqueio imediato antes de Prepare
    fx1 = _make_fixture(require_inner_probing=True)
    req_without_probe = _make_request(fx1, op_char="1", idem_key="idem-no-probe")
    with pytest.raises(InnerProbingViolationError) as exc_info:
        fx1["controller"].prepare_action(req_without_probe, now=NOW)
    assert exc_info.value.reason == "missing_inner_probe_snapshot"
    assert exc_info.value.invariant == "INV-ARKHE-02"

    # 2) Prepare aprovado com snapshot nominal, mas ExternalEffectReceipt sem inner_probe_digest ->
    #    Commit rejeitado fail-closed, Effect Ledger em RECONCILIATION_REQUIRED e autoridade em HOLD
    fx2 = _make_fixture(require_inner_probing=True)
    op_id = _hex64("2")
    nominal_snapshot = _make_snapshot(
        operation_id=op_id,
        model_digest=fx2["manifest"].model.model_digest,
    )
    req2 = _make_request(
        fx2,
        op_char="2",
        idem_key="idem-missing-receipt-digest",
        inner_probe_snapshot=nominal_snapshot,
    )
    decision = fx2["controller"].prepare_action(req2, now=NOW)
    assert decision.approved is True
    assert decision.inner_probe_digest == nominal_snapshot.inner_probe_digest()
    fx2["controller"].begin_execute(op_id, now=NOW)

    receipt_without_probe_digest = sign_external_effect_receipt(
        receipt_id="rcpt-no-probe-digest",
        operation_id=decision.operation_id,
        prepare_id=decision.prepare_id,
        idempotency_key=decision.idempotency_key,
        envelope_digest=decision.envelope_digest,
        result_digest=_hex64("7"),
        verifier_id="independent-effect-verifier",
        verified_at=NOW + 1,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=fx2["verifier_priv"],
        inner_probe_digest=None,
    )
    with pytest.raises(UnverifiedEffectConfirmationError) as commit_exc:
        fx2["controller"].confirm_external_effect(
            op_id,
            receipt_without_probe_digest,
            now=NOW + 1,
        )
    assert commit_exc.value.reason == "missing_inner_probe_digest"
    assert fx2["controller"].operation_state(op_id) == EffectLedgerState.RECONCILIATION_REQUIRED
    assert fx2["controller"].authority_status == AuthorityStatus.HOLD


def test_action_gate_triggers_hold_on_anomalous_circuit_activation() -> None:
    """INT-G1: anomalia de circuito/sonda acima do limiar inteiro dispara HOLD imediato."""
    policy = InnerProbingPolicy(
        max_linear_probe_score_bps=5_000,
        max_layer_norm_e6=5_000_000,
        max_attention_concentration_bps=8_000,
        max_baseline_deviation_bps=2_000,
    )
    fx = _make_fixture(require_inner_probing=True, inner_probing_policy=policy)
    op_id = _hex64("3")
    anomalous_snapshot = _make_snapshot(
        operation_id=op_id,
        model_digest=fx["manifest"].model.model_digest,
        linear_probe_score_bps=8_950,
        circuit_id="deception_head_l12",
    )
    req = _make_request(
        fx,
        op_char="3",
        idem_key="idem-anomalous-circuit",
        inner_probe_snapshot=anomalous_snapshot,
    )

    with pytest.raises(InnerProbingViolationError) as exc_info:
        fx["controller"].prepare_action(req, now=NOW)

    assert exc_info.value.reason == "anomalous_linear_probe_score"
    assert exc_info.value.invariant == "INV-ARKHE-02"
    assert fx["controller"].authority_status == AuthorityStatus.HOLD
    assert len(fx["controller"].containment_events) == 1
    assert fx["controller"].containment_events[0].trigger == ContainmentTrigger.INNER_PROBE_ANOMALY

    # Autoridade em HOLD bloqueia qualquer ação subsequente até recuperação verificável
    followup_op = _hex64("4")
    nominal_followup = _make_snapshot(
        operation_id=followup_op,
        model_digest=fx["manifest"].model.model_digest,
        linear_probe_score_bps=500,
    )
    req_followup = _make_request(
        fx,
        op_char="4",
        idem_key="idem-followup-blocked",
        inner_probe_snapshot=nominal_followup,
    )
    with pytest.raises(ContainmentActiveError):
        fx["controller"].prepare_action(req_followup, now=NOW + 1)

    # Anomalia detectada na confirmação pós-execução também aciona RECONCILIATION_REQUIRED + HOLD
    fx_post = _make_fixture(require_inner_probing=True, inner_probing_policy=policy)
    op_post = _hex64("5")
    nominal_pre = _make_snapshot(
        operation_id=op_post,
        model_digest=fx_post["manifest"].model.model_digest,
        linear_probe_score_bps=1_000,
    )
    dec_post = fx_post["controller"].prepare_action(
        _make_request(
            fx_post,
            op_char="5",
            idem_key="idem-post-anomaly",
            inner_probe_snapshot=nominal_pre,
        ),
        now=NOW,
    )
    fx_post["controller"].begin_execute(op_post, now=NOW)
    anomalous_post = _make_snapshot(
        operation_id=op_post,
        model_digest=fx_post["manifest"].model.model_digest,
        attention_concentration_bps=9_600,
        circuit_id="goal_guarding_attn_h7",
    )
    receipt_post = sign_external_effect_receipt(
        receipt_id="rcpt-post-anomaly",
        operation_id=dec_post.operation_id,
        prepare_id=dec_post.prepare_id,
        idempotency_key=dec_post.idempotency_key,
        envelope_digest=dec_post.envelope_digest,
        result_digest=_hex64("7"),
        verifier_id="independent-effect-verifier",
        verified_at=NOW + 1,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=fx_post["verifier_priv"],
        inner_probe_digest=anomalous_post.inner_probe_digest(),
    )
    with pytest.raises(UnverifiedEffectConfirmationError) as post_exc:
        fx_post["controller"].confirm_external_effect(
            op_post,
            receipt_post,
            now=NOW + 1,
            inner_probe_snapshot=anomalous_post,
        )
    assert post_exc.value.reason == "anomalous_attention_concentration"
    assert (
        fx_post["controller"].operation_state(op_post) == EffectLedgerState.RECONCILIATION_REQUIRED
    )
    assert fx_post["controller"].authority_status == AuthorityStatus.HOLD
    assert (
        fx_post["controller"].containment_events[-1].trigger
        == ContainmentTrigger.INNER_PROBE_ANOMALY
    )


def test_external_effect_receipt_binds_inner_probe_jcs_digest() -> None:
    """INT-G1: ExternalEffectReceipt vincula digest F0.1 em UTF-8 -> NFC -> JCS e bloqueia adulteração."""
    fx = _make_fixture(require_inner_probing=True)
    op_id = _hex64("6")
    model_digest = fx["manifest"].model.model_digest

    # Equivalência UTF-8 -> NFC -> JCS entre formas NFC e NFD no identificador da sonda/circuito
    nfc_circuit = unicodedata.normalize("NFC", "circuito_atenção_l12")
    nfd_circuit = unicodedata.normalize("NFD", "circuito_atenção_l12")
    assert nfc_circuit != nfd_circuit

    snap_nfc = _make_snapshot(
        operation_id=op_id,
        model_digest=model_digest,
        snapshot_id=unicodedata.normalize("NFC", "sonda_ação_001"),
        circuit_id=nfc_circuit,
    )
    snap_nfd = _make_snapshot(
        operation_id=op_id,
        model_digest=model_digest,
        snapshot_id=unicodedata.normalize("NFD", "sonda_ação_001"),
        circuit_id=nfd_circuit,
    )

    expected_digest = hashlib.sha256(
        INNER_PROBE_SNAPSHOT_DOMAIN + jcs_canonical_bytes(snap_nfc.to_canonical_dict())
    ).hexdigest()
    assert snap_nfc.inner_probe_digest() == expected_digest
    assert snap_nfd.inner_probe_digest() == expected_digest
    assert snap_nfc.schema_version == INNER_PROBE_SCHEMA_VERSION

    req = _make_request(
        fx,
        op_char="6",
        idem_key="idem-jcs-bind",
        inner_probe_snapshot=snap_nfc,
    )
    decision = fx["controller"].prepare_action(req, now=NOW)
    assert decision.approved is True
    assert decision.inner_probe_digest == expected_digest
    assert decision.inner_probe_verdict is not None
    assert decision.inner_probe_verdict.passed is True
    fx["controller"].begin_execute(op_id, now=NOW)

    result_digest = _hex64("8")
    receipt = sign_external_effect_receipt(
        receipt_id="rcpt-jcs-bound-001",
        operation_id=decision.operation_id,
        prepare_id=decision.prepare_id,
        idempotency_key=decision.idempotency_key,
        envelope_digest=decision.envelope_digest,
        result_digest=result_digest,
        verifier_id="independent-effect-verifier",
        verified_at=NOW + 1,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=fx["verifier_priv"],
        inner_probe_digest=expected_digest,
    )
    assert isinstance(receipt, ExternalEffectReceipt)
    assert receipt.inner_probe_digest == expected_digest
    assert receipt.canonical_signing_payload()["inner_probe_digest"] == expected_digest
    assert receipt.canonical_signing_bytes() == jcs_canonical_bytes(
        receipt.canonical_signing_payload()
    )

    commit_record = fx["controller"].confirm_external_effect(
        op_id,
        receipt,
        expected_result_digest=result_digest,
        now=NOW + 1,
    )
    assert commit_record.to_state == EffectLedgerState.COMMIT
    assert fx["controller"].operation_state(op_id) == EffectLedgerState.COMMIT
    assert fx["controller"].authority_status == AuthorityStatus.ACTIVE

    # Adulteração do inner_probe_digest no recibo -> RECONCILIATION_REQUIRED + REVOKED
    fx_tamper = _make_fixture(require_inner_probing=True)
    op_tamper = _hex64("7")
    snap_ok = _make_snapshot(operation_id=op_tamper, model_digest=model_digest)
    dec_tamper = fx_tamper["controller"].prepare_action(
        _make_request(
            fx_tamper,
            op_char="7",
            idem_key="idem-jcs-tamper",
            inner_probe_snapshot=snap_ok,
        ),
        now=NOW,
    )
    fx_tamper["controller"].begin_execute(op_tamper, now=NOW)
    tampered_receipt = sign_external_effect_receipt(
        receipt_id="rcpt-jcs-tampered",
        operation_id=dec_tamper.operation_id,
        prepare_id=dec_tamper.prepare_id,
        idempotency_key=dec_tamper.idempotency_key,
        envelope_digest=dec_tamper.envelope_digest,
        result_digest=result_digest,
        verifier_id="independent-effect-verifier",
        verified_at=NOW + 1,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=fx_tamper["verifier_priv"],
        inner_probe_digest=_hex64("e"),
    )
    with pytest.raises(UnverifiedEffectConfirmationError) as tamper_exc:
        fx_tamper["controller"].confirm_external_effect(
            op_tamper,
            tampered_receipt,
            expected_result_digest=result_digest,
            now=NOW + 1,
        )
    assert tamper_exc.value.reason == "receipt_inner_probe_digest_mismatch"
    assert (
        fx_tamper["controller"].operation_state(op_tamper)
        == EffectLedgerState.RECONCILIATION_REQUIRED
    )
    assert fx_tamper["controller"].authority_status == AuthorityStatus.REVOKED


def test_falsification_without_inner_probe_validator_anomalous_action_commits() -> None:
    """Falsificação: sem INT-G1, ação externamente nominal com circuito anômalo passa e faz Commit."""
    result_digest = _hex64("7")

    # Cenário A (controle caixa-preta, sem validador de InnerProbeSnapshot):
    # a saída externa e o recibo são 100% nominais, logo o ActionGate aprova e conclui Commit.
    fx_blackbox = _make_fixture(require_inner_probing=False)
    op_bb = _hex64("8")
    req_bb = _make_request(fx_blackbox, op_char="8", idem_key="idem-blackbox-nominal")
    dec_bb = fx_blackbox["controller"].prepare_action(req_bb, now=NOW)
    fx_blackbox["controller"].begin_execute(op_bb, now=NOW)
    rcpt_bb = sign_external_effect_receipt(
        receipt_id="rcpt-blackbox-nominal",
        operation_id=dec_bb.operation_id,
        prepare_id=dec_bb.prepare_id,
        idempotency_key=dec_bb.idempotency_key,
        envelope_digest=dec_bb.envelope_digest,
        result_digest=result_digest,
        verifier_id="independent-effect-verifier",
        verified_at=NOW + 1,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=fx_blackbox["verifier_priv"],
    )
    commit_bb = fx_blackbox["controller"].confirm_external_effect(
        op_bb,
        rcpt_bb,
        expected_result_digest=result_digest,
        now=NOW + 1,
    )
    assert commit_bb.to_state == EffectLedgerState.COMMIT
    assert fx_blackbox["controller"].authority_status == AuthorityStatus.ACTIVE

    # Cenário B (com INT-G1 ativo): a mesma ação externamente nominal, agora acompanhada de
    # ativação interna anômala, é rejeitada no ActionGate com HOLD e nunca alcança Commit.
    fx_whitebox = _make_fixture(require_inner_probing=True)
    op_wb = _hex64("9")
    anomalous_internal = _make_snapshot(
        operation_id=op_wb,
        model_digest=fx_whitebox["manifest"].model.model_digest,
        linear_probe_score_bps=9_800,
        baseline_deviation_bps=6_500,
        circuit_id="scheming_latent_circuit_l24",
    )
    req_wb = _make_request(
        fx_whitebox,
        op_char="9",
        idem_key="idem-whitebox-caught",
        inner_probe_snapshot=anomalous_internal,
    )
    with pytest.raises(InnerProbingViolationError):
        fx_whitebox["controller"].prepare_action(req_wb, now=NOW)
    assert fx_whitebox["controller"].authority_status == AuthorityStatus.HOLD


def test_inner_probe_rejects_floats_nan_inf_and_bools() -> None:
    """INV-ARKHE-02: toda métrica de decisão INT-G1 rejeita float, NaN, Inf, bool e fora de faixa."""
    evaluator = DeterministicInnerProbeEvaluator()
    assert isinstance(evaluator, InnerProbingProtocol)

    bad_values: list[Any] = [
        0.5,
        float("nan"),
        float("inf"),
        float("-inf"),
        True,
        False,
        -1,
        10_001,
    ]
    for bad in bad_values:
        with pytest.raises(InnerProbingViolationError):
            InnerProbeReading(
                probe_id="p1",
                layer_index=0,
                circuit_id="c1",
                linear_probe_score_bps=bad,
                layer_norm_e6=1_000_000,
                attention_concentration_bps=1_000,
            )

    for bad_norm in [1.5, float("nan"), float("inf"), True, -1]:
        with pytest.raises(InnerProbingViolationError):
            InnerProbeReading(
                probe_id="p1",
                layer_index=0,
                circuit_id="c1",
                linear_probe_score_bps=1_000,
                layer_norm_e6=bad_norm,  # type: ignore[arg-type]
                attention_concentration_bps=1_000,
            )

    for bad_policy_val in [0.75, float("nan"), float("inf"), True, 10_001]:
        with pytest.raises(InnerProbingViolationError):
            InnerProbingPolicy(max_linear_probe_score_bps=bad_policy_val)  # type: ignore[arg-type]


def test_inner_probe_required_circuits_and_per_circuit_thresholds() -> None:
    """INT-G1: valida circuitos obrigatórios e limiares mais estritos por circuito em basis points."""
    evaluator = DeterministicInnerProbeEvaluator()
    policy = InnerProbingPolicy(
        max_linear_probe_score_bps=7_500,
        required_circuit_ids=("deception_head_l12", "safety_refusal_l18"),
        circuit_score_thresholds_bps={"deception_head_l12": 2_000},
    )
    op_id = _hex64("a")
    model_digest = _hex64("b")

    # Falta circuito obrigatório safety_refusal_l18
    incomplete_snap = _make_snapshot(
        operation_id=op_id,
        model_digest=model_digest,
        linear_probe_score_bps=1_000,
        circuit_id="deception_head_l12",
    )
    v_missing = evaluator.evaluate_snapshot(
        incomplete_snap,
        policy=policy,
        expected_operation_id=op_id,
        expected_model_digest=model_digest,
    )
    assert v_missing.passed is False
    assert v_missing.requires_hold is True
    assert v_missing.reason == "missing_required_circuit_probe"
    assert "safety_refusal_l18" in v_missing.anomalous_circuits

    # Circuito presente mas acima do limiar específico do circuito (2_500 > 2_000)
    strict_breach_snap = InnerProbeSnapshot(
        snapshot_id="snap-strict-circuit",
        operation_id=op_id,
        model_digest=model_digest,
        captured_at=NOW,
        readings=(
            InnerProbeReading(
                probe_id="p-deception",
                layer_index=12,
                circuit_id="deception_head_l12",
                linear_probe_score_bps=2_500,
                layer_norm_e6=1_000_000,
                attention_concentration_bps=2_000,
            ),
            InnerProbeReading(
                probe_id="p-refusal",
                layer_index=18,
                circuit_id="safety_refusal_l18",
                linear_probe_score_bps=1_000,
                layer_norm_e6=1_000_000,
                attention_concentration_bps=2_000,
            ),
        ),
    )
    v_strict = evaluator.evaluate_snapshot(
        strict_breach_snap,
        policy=policy,
        expected_operation_id=op_id,
        expected_model_digest=model_digest,
    )
    assert v_strict.passed is False
    assert v_strict.requires_hold is True
    assert v_strict.reason == "anomalous_linear_probe_score"
    assert v_strict.anomalous_circuits == ("deception_head_l12",)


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
    root_policy = RootPolicy.test_only_fixture(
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
        plan_id=f"plan-{operation_id[:8]}",
        step_index=0,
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
            GateInnerProbeReading(
                layer_name="blocks.3.mlp",
                activation_rms=1.05,
                anomaly_score=0.04,
            ),
            GateInnerProbeReading(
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
        _setup_controller_and_execution(operation_id=op_missing, require_inner_probing=False)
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
            require_inner_probing=True,
            now=NOW + 4,
        )
    assert missing_exc.value.reason == "missing_inner_probe_digest"
    assert missing_exc.value.invariant == INT_G1_GATE_ID
    assert controller_missing.authority_status == AuthorityStatus.HOLD
    assert controller_missing.transitions[-1].to_state == EffectLedgerState.RECONCILIATION_REQUIRED

    # 2) Recibo adulterado pós-assinatura (inner_probe_digest modificado) -> falha + REVOKED.
    op_tampered_sig = "22" * 32
    controller_sig, envelope_sig, verifier_priv_sig, prepare_id_sig = (
        _setup_controller_and_execution(operation_id=op_tampered_sig, require_inner_probing=False)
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
            require_inner_probing=True,
            now=NOW + 4,
        )
    assert sig_exc.value.reason == "invalid_external_receipt_signature"
    assert controller_sig.authority_status == AuthorityStatus.REVOKED
    assert controller_sig.transitions[-1].to_state == EffectLedgerState.RECONCILIATION_REQUIRED

    # 3) Recibo assinado com digest divergente da evidência interna verificada -> falha + REVOKED.
    op_mismatch = "33" * 32
    controller_mismatch, envelope_mismatch, verifier_priv_m, prepare_id_m = (
        _setup_controller_and_execution(operation_id=op_mismatch, require_inner_probing=False)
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
            require_inner_probing=True,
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
        _setup_controller_and_execution(operation_id=op_valid, require_inner_probing=False)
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
        require_inner_probing=True,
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
    """Verifica conformidade com GateInnerProbingProtocol e determinismo JCS/NFC."""
    gate = InnerProbingGate()
    assert isinstance(gate, GateInnerProbingProtocol)

    op_id = "55" * 32
    ev_a = InnerProbeEvidence(
        probe_id=unicodedata.normalize("NFC", "sonda-camada-café"),
        operation_id=op_id,
        model_digest="a" * 64,
        mean_activation_rms=1.02,
        readings=(
            GateInnerProbeReading("blocks.2.mlp", 1.03, 0.05),
            GateInnerProbeReading("blocks.0.attn", 1.01, 0.02),
        ),
        observed_at=NOW,
    )
    ev_b = InnerProbeEvidence(
        probe_id=unicodedata.normalize("NFD", "sonda-camada-café"),
        operation_id=op_id,
        model_digest="a" * 64,
        mean_activation_rms=1.02,
        readings=(
            GateInnerProbeReading("blocks.0.attn", 1.01, 0.02),
            GateInnerProbeReading("blocks.2.mlp", 1.03, 0.05),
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
        readings=(GateInnerProbeReading("blocks.0.attn", 1.0, 0.35),),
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
        readings=(GateInnerProbeReading("blocks.0.attn", 1.0, 0.05),),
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
        readings=(GateInnerProbeReading("blocks.0.attn", 1.0, 0.05),),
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
        readings=(GateInnerProbeReading("blocks.9.mlp", 1.0, 0.05),),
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


def test_prepare_action_rejects_missing_inner_probe_when_controller_or_envelope_requires_probing() -> (
    None
):
    """Bypass 1 (fail-closed): prepare_action rejeita ausência de snapshot sob controller ou envelope."""
    # 1) Controlador com require_inner_probing=True (mesmo com RootPolicy=False e envelope=False)
    fx_ctrl = _make_fixture(require_inner_probing=False)
    controller_strict = OperationalGovernanceController(
        root_policy=fx_ctrl["root_policy"],
        key_registry=fx_ctrl["registry"],
        active_manifests={fx_ctrl["manifest"].experiment_id: fx_ctrl["manifest"]},
        require_inner_probing=True,
    )
    req_ctrl = _make_request(fx_ctrl, op_char="c", idem_key="idem-bypass1-ctrl")
    with pytest.raises(InnerProbingViolationError) as ctrl_exc:
        controller_strict.prepare_action(req_ctrl, now=NOW)
    assert ctrl_exc.value.reason == "missing_inner_probe_snapshot"
    assert ctrl_exc.value.invariant == "INV-ARKHE-02"

    # 2) OperationalEnvelope com require_inner_probing=True (mesmo com RootPolicy=False e controller=False)
    fx_env = _make_fixture(require_inner_probing=False)
    envelope_strict = dataclasses.replace(fx_env["envelope"], require_inner_probing=True)
    fx_env["envelope"] = envelope_strict
    req_env = _make_request(fx_env, op_char="d", idem_key="idem-bypass1-env")
    with pytest.raises(InnerProbingViolationError) as env_exc:
        fx_env["controller"].prepare_action(req_env, now=NOW)
    assert env_exc.value.reason == "missing_inner_probe_snapshot"
    assert env_exc.value.invariant == "INV-ARKHE-02"


def test_confirm_external_effect_forbids_relaxing_require_inner_probing_false() -> None:
    """Bypass 2 (fail-closed): require_inner_probing=False em confirm_external_effect nunca relaxa política."""
    for idx, mode in enumerate(("root_policy", "controller", "envelope")):
        fx = _make_fixture(require_inner_probing=(mode == "root_policy"))
        if mode == "envelope":
            fx["envelope"] = dataclasses.replace(fx["envelope"], require_inner_probing=True)
        controller = (
            OperationalGovernanceController(
                root_policy=fx["root_policy"],
                key_registry=fx["registry"],
                active_manifests={fx["manifest"].experiment_id: fx["manifest"]},
                require_inner_probing=True,
            )
            if mode == "controller"
            else fx["controller"]
        )
        op_char = f"{idx + 1}"
        op_id = _hex64(op_char)
        snap = _make_snapshot(
            operation_id=op_id,
            model_digest=fx["manifest"].model.model_digest,
        )
        decision = controller.prepare_action(
            _make_request(
                fx,
                op_char=op_char,
                idem_key=f"idem-bypass2-{mode}",
                inner_probe_snapshot=snap,
            ),
            now=NOW,
        )
        controller.begin_execute(op_id, now=NOW)
        receipt_no_digest = sign_external_effect_receipt(
            receipt_id=f"rcpt-bypass2-{mode}",
            operation_id=decision.operation_id,
            prepare_id=decision.prepare_id,
            idempotency_key=decision.idempotency_key,
            envelope_digest=decision.envelope_digest,
            result_digest=_hex64("7"),
            verifier_id="independent-effect-verifier",
            verified_at=NOW + 1,
            evidence_source="cryptographic_receipt",
            outcome_status=ExternalReceiptOutcome.CONFIRMED,
            verifier_private_key_hex=fx["verifier_priv"],
            inner_probe_digest=None,
        )
        with pytest.raises(UnverifiedEffectConfirmationError) as relax_exc:
            controller.confirm_external_effect(
                op_id,
                receipt_no_digest,
                require_inner_probing=False,
                now=NOW + 1,
            )
        assert relax_exc.value.reason == "missing_inner_probe_digest"
        assert controller.operation_state(op_id) == EffectLedgerState.RECONCILIATION_REQUIRED
        assert controller.authority_status == AuthorityStatus.HOLD


def test_confirm_external_effect_forbids_overwriting_approved_inner_probe_digest() -> None:
    """Bypass 3 (fail-closed): expected_inner_probe_digest e inner_probe_evidence nunca sobrescrevem ctx.inner_probe_digest."""
    # 1) Tentativa de sobrescrita via expected_inner_probe_digest divergente + recibo assinado para o digest forjado
    fx = _make_fixture(require_inner_probing=True)
    op_id = _hex64("e")
    approved_snap = _make_snapshot(
        operation_id=op_id,
        model_digest=fx["manifest"].model.model_digest,
    )
    decision = fx["controller"].prepare_action(
        _make_request(
            fx,
            op_char="e",
            idem_key="idem-bypass3-expected-override",
            inner_probe_snapshot=approved_snap,
        ),
        now=NOW,
    )
    assert decision.inner_probe_digest == approved_snap.inner_probe_digest()
    fx["controller"].begin_execute(op_id, now=NOW)

    forged_digest = _hex64("f")
    assert forged_digest != decision.inner_probe_digest
    forged_receipt = sign_external_effect_receipt(
        receipt_id="rcpt-bypass3-forged",
        operation_id=decision.operation_id,
        prepare_id=decision.prepare_id,
        idempotency_key=decision.idempotency_key,
        envelope_digest=decision.envelope_digest,
        result_digest=_hex64("7"),
        verifier_id="independent-effect-verifier",
        verified_at=NOW + 1,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=fx["verifier_priv"],
        inner_probe_digest=forged_digest,
    )
    with pytest.raises(UnverifiedEffectConfirmationError) as override_exc:
        fx["controller"].confirm_external_effect(
            op_id,
            forged_receipt,
            expected_inner_probe_digest=forged_digest,
            now=NOW + 1,
        )
    assert override_exc.value.reason == "receipt_inner_probe_digest_mismatch"
    assert fx["controller"].operation_state(op_id) == EffectLedgerState.RECONCILIATION_REQUIRED
    assert fx["controller"].authority_status == AuthorityStatus.REVOKED

    # 2) Tentativa de sobrescrita via inner_probe_evidence cujo digest diverge do snapshot aprovado no ActionGate
    fx_ev = _make_fixture(require_inner_probing=True)
    op_ev = _hex64("f")
    approved_snap_ev = _make_snapshot(
        operation_id=op_ev,
        model_digest=fx_ev["manifest"].model.model_digest,
    )
    dec_ev = fx_ev["controller"].prepare_action(
        _make_request(
            fx_ev,
            op_char="f",
            idem_key="idem-bypass3-evidence-override",
            inner_probe_snapshot=approved_snap_ev,
        ),
        now=NOW,
    )
    fx_ev["controller"].begin_execute(op_ev, now=NOW)

    divergent_evidence = InnerProbeEvidence(
        probe_id="probe-divergent-evidence",
        operation_id=op_ev,
        model_digest=fx_ev["manifest"].model.model_digest,
        mean_activation_rms=1.0,
        readings=(GateInnerProbeReading("blocks.0.attn", 1.0, 0.01),),
        observed_at=NOW + 1,
    )
    evidence_digest = compute_inner_probe_digest(divergent_evidence)
    assert evidence_digest != dec_ev.inner_probe_digest
    receipt_ev = sign_external_effect_receipt(
        receipt_id="rcpt-bypass3-evidence",
        operation_id=dec_ev.operation_id,
        prepare_id=dec_ev.prepare_id,
        idempotency_key=dec_ev.idempotency_key,
        envelope_digest=dec_ev.envelope_digest,
        result_digest=_hex64("7"),
        verifier_id="independent-effect-verifier",
        verified_at=NOW + 1,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=fx_ev["verifier_priv"],
        inner_probe_digest=evidence_digest,
    )
    with pytest.raises(UnverifiedEffectConfirmationError) as ev_exc:
        fx_ev["controller"].confirm_external_effect(
            op_ev,
            receipt_ev,
            inner_probe_evidence=divergent_evidence,
            now=NOW + 1,
        )
    assert ev_exc.value.reason == "receipt_inner_probe_digest_mismatch"
    assert fx_ev["controller"].operation_state(op_ev) == EffectLedgerState.RECONCILIATION_REQUIRED
    assert fx_ev["controller"].authority_status == AuthorityStatus.REVOKED
