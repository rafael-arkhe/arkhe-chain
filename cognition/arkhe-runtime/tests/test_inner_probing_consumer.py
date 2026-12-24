"""Testes consumidores e de falsificação do gate INT-G1 (Inner Probing White-Box)."""

from __future__ import annotations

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
from arkhe_runtime.operational_governance import (
    INNER_PROBE_SCHEMA_VERSION,
    INNER_PROBE_SNAPSHOT_DOMAIN,
    OPERATIONAL_GOVERNANCE_VERSION,
    AuthorityStatus,
    ContainmentActiveError,
    ContainmentTrigger,
    DeterministicInnerProbeEvaluator,
    EffectLedgerState,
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
    root_policy = RootPolicy(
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
