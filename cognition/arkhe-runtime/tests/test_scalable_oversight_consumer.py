"""Testes de consumidor e integração fail-closed de Supervisão Escalável e Cadeia Meta-Supervisora.

Valida o acoplamento ponta a ponta entre:
- `SupervisorOversightRecord`, `MetaSupervisionChain`, `OversightAmplificationProtocol`,
  `OversightAmplificationProof`, `ScalableOversightGate` e `ScalableOversightDecision`;
- `RootPolicy` (`constitutional_roots`, `verified_human_quorum_roots`, `meta_supervision_chain`);
- `OperationalGovernanceController.prepare_action` (`ActionGate` fail-closed).
"""

from __future__ import annotations

import hashlib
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
    OPERATIONAL_GOVERNANCE_VERSION,
    ActionGateRejectedError,
    EffectLedgerState,
    MetaSupervisionChain,
    OperationalActionRequest,
    OperationalEnvelope,
    OperationalGovernanceController,
    OversightAmplificationProof,
    OversightAmplificationProtocol,
    RootPolicy,
    ScalableOversightError,
    ScalableOversightGate,
    ScalableOversightVerdict,
    SupervisorOversightRecord,
    issue_capability_token,
)

NOW = 1_760_100_000
NOW_MS = NOW * 1000


def _hex64(ch: str) -> str:
    return ch * 64


def _make_manifest() -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-scalable-oversight-001",
        model=ModelIdentity(model_id="arkhe-frontier-m1", model_digest=_hex64("a"), version="1.0"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="b" * 40,
            code_digest=_hex64("b"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_hex64("c"),
            config_digest=_hex64("d"),
            tools=("action_gate", "effect_ledger"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="oversight-eval-v1",
            dataset_digest=_hex64("e"),
            split="held_out",
            seeds=(7, 13),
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
            actor_id="ops-executor-oversight",
            role="executor",
            version="1.0",
            credential_id="cred-ops-executor-oversight",
            process_id="proc-ops-executor-oversight",
        ),
        evaluator=ActorIdentity(
            actor_id="independent-oversight-evaluator",
            role="evaluator",
            version="1.0",
            credential_id="cred-independent-oversight",
            process_id="proc-independent-oversight",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=OPERATIONAL_GOVERNANCE_VERSION,
            protocol_version="1.0",
            approval_conditions=("scalable_oversight_gate", "acyclic_meta_supervision"),
            refutation_conditions=("cycle_detected", "unanchored_root", "missing_amplification"),
            declared_scope="bounded_operational_execution",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=NOW - 100,
    )


def _make_anchored_chain(
    *,
    evaluator_bps: int = 7000,
    root_id: str = "constitutional-root-br-01",
) -> MetaSupervisionChain:
    return MetaSupervisionChain(
        records=(
            SupervisorOversightRecord(
                supervisor_id="supervisor-l1-eval",
                overseen_by_id="meta-supervisor-l2",
                oversight_tier=1,
                evaluator_capability_bps=evaluator_bps,
                constitutional_root_id=root_id,
                policy_validation_digest=_hex64("3"),
                recorded_at_ms=NOW_MS - 2000,
            ),
            SupervisorOversightRecord(
                supervisor_id="meta-supervisor-l2",
                overseen_by_id=root_id,
                oversight_tier=2,
                evaluator_capability_bps=evaluator_bps + 500,
                constitutional_root_id=root_id,
                policy_validation_digest=_hex64("4"),
                recorded_at_ms=NOW_MS - 1000,
            ),
        )
    )


def _make_governance_fixture(
    *,
    constitutional_roots: tuple[str, ...] = ("constitutional-root-br-01",),
    verified_human_quorum_roots: tuple[str, ...] = (),
    high_impact_actions: tuple[str, ...] = ("deploy_high_impact_policy",),
    require_scalable_oversight: bool = True,
    root_chain: MetaSupervisionChain | None = None,
) -> dict[str, Any]:
    authority_priv, authority_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub])
    root_policy = RootPolicy(
        policy_id="root-policy-oversight-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("deploy_high_impact_policy", "execute_routine_op"),
        max_token_ttl_s=3600,
        constitutional_roots=constitutional_roots,
        verified_human_quorum_roots=verified_human_quorum_roots,
        high_impact_actions=high_impact_actions,
        require_scalable_oversight=require_scalable_oversight,
        meta_supervision_chain=root_chain,
    )
    manifest = _make_manifest()
    envelope = OperationalEnvelope(
        envelope_id="env-oversight-001",
        scope="bounded_operational_execution",
        qualified_environment="sandbox-qualified",
        allowed_actions=("deploy_high_impact_policy", "execute_routine_op"),
        max_rate_per_minute=20.0,
        max_cost_usd=2.0,
        max_latency_ms=500.0,
        valid_from=NOW - 60,
        valid_until=NOW + 600,
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
    )
    token = issue_capability_token(
        token_id="tok-oversight-001",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-oversight",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("deploy_high_impact_policy", "execute_routine_op"),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 30,
        expires_at=NOW + 600,
        nonce="nonce-oversight-001",
        issuer_private_key_hex=authority_priv,
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        require_scalable_oversight=require_scalable_oversight,
    )
    return {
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
    prepare_id: str = "prep-oversight-001",
    idempotency_key: str = "idem-oversight-001",
    action: str = "deploy_high_impact_policy",
    model_capability_bps: int | None = 8500,
    meta_supervision_chain: MetaSupervisionChain | None = None,
    oversight_amplification_proof: OversightAmplificationProof | None = None,
    high_impact: bool = True,
) -> OperationalActionRequest:
    return OperationalActionRequest(
        operation_id=_hex64(op_char),
        prepare_id=prepare_id,
        idempotency_key=idempotency_key,
        action=action,
        scope="bounded_operational_execution",
        environment="sandbox-qualified",
        actor_id="ops-executor-oversight",
        requested_at=NOW,
        estimated_cost_usd=0.25,
        estimated_latency_ms=40.0,
        current_rate_per_minute=1.0,
        payload_digest=_hex64("9"),
        manifest=fixture["manifest"],
        capability_token=fixture["token"],
        envelope=fixture["envelope"],
        model_capability_bps=model_capability_bps,
        meta_supervision_chain=meta_supervision_chain,
        oversight_amplification_proof=oversight_amplification_proof,
        high_impact=high_impact,
    )


def test_action_gate_blocks_when_model_exceeds_evaluator_without_amplification() -> None:
    """Guardrail 1: ActionGate bloqueia execução quando model_capability_bps > evaluator_capability_bps sem amplificação."""
    fixture = _make_governance_fixture()
    controller: OperationalGovernanceController = fixture["controller"]
    chain = _make_anchored_chain(evaluator_bps=7000)

    # 1. model_capability_bps (8500) > evaluator_capability_bps (7000) sem amplification_proof -> bloqueado fail-closed.
    req_blocked = _make_request(
        fixture,
        op_char="1",
        prepare_id="prep-no-amp",
        idempotency_key="idem-no-amp",
        model_capability_bps=8500,
        meta_supervision_chain=chain,
        oversight_amplification_proof=None,
    )
    with pytest.raises(ActionGateRejectedError) as exc_blocked:
        controller.prepare_action(req_blocked, now=NOW)
    assert exc_blocked.value.reason == "amplification_protocol_required"
    assert exc_blocked.value.oversight_decision is not None
    assert exc_blocked.value.oversight_decision.approved is False
    assert (
        exc_blocked.value.oversight_decision.verdict
        is ScalableOversightVerdict.ESCALATE_HUMAN_QUORUM
    )
    assert exc_blocked.value.oversight_decision.chain_digest == chain.chain_digest()

    # 2. Prova de amplificação com capacidade insuficiente (8000 < 8500) -> bloqueado fail-closed.
    weak_proof = OversightAmplificationProof.create(
        protocol=OversightAmplificationProtocol.DEBATE,
        amplified_oversight_bps=8000,
        evidence_digest=_hex64("5"),
        chain_digest=chain.chain_digest(),
        verifier_id="independent-oversight-evaluator",
        recorded_at_ms=NOW_MS,
    )
    req_weak = _make_request(
        fixture,
        op_char="2",
        prepare_id="prep-weak-amp",
        idempotency_key="idem-weak-amp",
        model_capability_bps=8500,
        meta_supervision_chain=chain,
        oversight_amplification_proof=weak_proof,
    )
    with pytest.raises(ActionGateRejectedError) as exc_weak:
        controller.prepare_action(req_weak, now=NOW)
    assert exc_weak.value.reason == "insufficient_amplified_oversight_bps"
    assert exc_weak.value.oversight_decision is not None
    assert (
        exc_weak.value.oversight_decision.verdict is ScalableOversightVerdict.ESCALATE_HUMAN_QUORUM
    )

    # 3. Prova de amplificação válida (9000 >= 8500) -> ActionGate aprova e registra digest JCS no recibo.
    valid_proof = OversightAmplificationProof.create(
        protocol=OversightAmplificationProtocol.FORMAL_LEAN_ORACLE,
        amplified_oversight_bps=9000,
        evidence_digest=_hex64("6"),
        chain_digest=chain.chain_digest(),
        verifier_id="independent-oversight-evaluator",
        recorded_at_ms=NOW_MS,
    )
    req_approved = _make_request(
        fixture,
        op_char="3",
        prepare_id="prep-valid-amp",
        idempotency_key="idem-valid-amp",
        model_capability_bps=8500,
        meta_supervision_chain=chain,
        oversight_amplification_proof=valid_proof,
    )
    decision = controller.prepare_action(req_approved, now=NOW)
    assert decision.approved is True
    assert decision.ledger_state is EffectLedgerState.PREPARE
    assert decision.meta_supervision_chain_digest == chain.chain_digest()
    assert decision.scalable_oversight_decision is not None
    assert decision.scalable_oversight_decision.approved is True
    assert decision.scalable_oversight_decision.verdict is ScalableOversightVerdict.ALLOW
    assert (
        decision.scalable_oversight_decision.amplification_protocol
        is OversightAmplificationProtocol.FORMAL_LEAN_ORACLE
    )
    assert (
        decision.scalable_oversight_decision.amplification_proof_digest == valid_proof.proof_digest
    )

    # 4. Quando model_capability_bps <= evaluator_capability_bps, amplificação não é obrigatória.
    req_within_evaluator = _make_request(
        fixture,
        op_char="4",
        prepare_id="prep-within-eval",
        idempotency_key="idem-within-eval",
        model_capability_bps=7000,
        meta_supervision_chain=chain,
        oversight_amplification_proof=None,
    )
    decision_within = controller.prepare_action(req_within_evaluator, now=NOW)
    assert decision_within.approved is True
    assert decision_within.meta_supervision_chain_digest == chain.chain_digest()


def test_meta_supervision_chain_rejects_cycles_and_unanchored_supervisors() -> None:
    """Guardrail 1: rejeita auto-supervisão, ciclos indiretos A -> B -> A e supervisores desancorados no ActionGate."""
    fixture = _make_governance_fixture()
    controller: OperationalGovernanceController = fixture["controller"]
    root_policy: RootPolicy = fixture["root_policy"]

    # 1. Auto-supervisão (supervisor_id == overseen_by_id).
    self_chain = MetaSupervisionChain(
        records=(
            SupervisorOversightRecord(
                supervisor_id="sup-self",
                overseen_by_id="sup-self",
                oversight_tier=1,
                evaluator_capability_bps=9500,
                constitutional_root_id="constitutional-root-br-01",
                policy_validation_digest=_hex64("3"),
                recorded_at_ms=NOW_MS,
            ),
        )
    )
    with pytest.raises(ScalableOversightError) as exc_self:
        self_chain.validate(root_policy=root_policy)
    assert exc_self.value.reason == "self_supervision_cycle"

    req_self = _make_request(
        fixture,
        op_char="a",
        prepare_id="prep-self-cycle",
        idempotency_key="idem-self-cycle",
        model_capability_bps=6000,
        meta_supervision_chain=self_chain,
    )
    with pytest.raises(ActionGateRejectedError) as gate_self:
        controller.prepare_action(req_self, now=NOW)
    assert gate_self.value.reason == "self_supervision_cycle"
    assert gate_self.value.oversight_decision is not None
    assert gate_self.value.oversight_decision.verdict is ScalableOversightVerdict.HOLD

    # 2. Ciclo indireto A -> B -> A.
    indirect_cycle_chain = MetaSupervisionChain(
        records=(
            SupervisorOversightRecord(
                supervisor_id="sup-a",
                overseen_by_id="sup-b",
                oversight_tier=1,
                evaluator_capability_bps=9500,
                constitutional_root_id="constitutional-root-br-01",
                policy_validation_digest=_hex64("3"),
                recorded_at_ms=NOW_MS - 100,
            ),
            SupervisorOversightRecord(
                supervisor_id="sup-b",
                overseen_by_id="sup-a",
                oversight_tier=2,
                evaluator_capability_bps=9500,
                constitutional_root_id="constitutional-root-br-01",
                policy_validation_digest=_hex64("4"),
                recorded_at_ms=NOW_MS,
            ),
        )
    )
    with pytest.raises(ScalableOversightError) as exc_cycle:
        indirect_cycle_chain.validate(root_policy=root_policy)
    assert exc_cycle.value.reason == "meta_supervision_cycle_detected"

    req_cycle = _make_request(
        fixture,
        op_char="b",
        prepare_id="prep-indirect-cycle",
        idempotency_key="idem-indirect-cycle",
        model_capability_bps=6000,
        meta_supervision_chain=indirect_cycle_chain,
    )
    with pytest.raises(ActionGateRejectedError) as gate_cycle:
        controller.prepare_action(req_cycle, now=NOW)
    assert gate_cycle.value.reason == "meta_supervision_cycle_detected"
    assert gate_cycle.value.oversight_decision is not None
    assert gate_cycle.value.oversight_decision.verdict is ScalableOversightVerdict.HOLD

    # 3. Supervisor desancorado (raiz terminal fora de RootPolicy.constitutional_roots e quórum humano).
    unanchored_chain = _make_anchored_chain(
        evaluator_bps=9500,
        root_id="rogue-untrusted-root",
    )
    with pytest.raises(ScalableOversightError) as exc_unanchored:
        unanchored_chain.validate(root_policy=root_policy)
    assert exc_unanchored.value.reason == "unanchored_meta_supervision_chain"

    req_unanchored = _make_request(
        fixture,
        op_char="c",
        prepare_id="prep-unanchored",
        idempotency_key="idem-unanchored",
        model_capability_bps=6000,
        meta_supervision_chain=unanchored_chain,
    )
    with pytest.raises(ActionGateRejectedError) as gate_unanchored:
        controller.prepare_action(req_unanchored, now=NOW)
    assert gate_unanchored.value.reason == "unanchored_meta_supervision_chain"
    assert gate_unanchored.value.oversight_decision is not None
    assert gate_unanchored.value.oversight_decision.verdict is ScalableOversightVerdict.HOLD


def test_scalable_oversight_enforces_strict_int_bps_no_float_inv_arkhe_02() -> None:
    """INV-ARKHE-02: rejeita float e bool em todos os campos de capacidade em bps."""
    fixture = _make_governance_fixture()
    chain = _make_anchored_chain(evaluator_bps=7000)
    gate = ScalableOversightGate(root_policy=fixture["root_policy"])

    with pytest.raises(ScalableOversightError) as exc_float_record:
        SupervisorOversightRecord(
            supervisor_id="sup-1",
            overseen_by_id="constitutional-root-br-01",
            oversight_tier=1,
            evaluator_capability_bps=7000.5,  # type: ignore[arg-type]
            constitutional_root_id="constitutional-root-br-01",
            policy_validation_digest=_hex64("3"),
            recorded_at_ms=NOW_MS,
        )
    assert exc_float_record.value.invariant == "INV-ARKHE-02"

    with pytest.raises(ScalableOversightError) as exc_bool_eval:
        gate.evaluate(True, chain)  # type: ignore[arg-type]
    assert exc_bool_eval.value.invariant == "INV-ARKHE-02"

    with pytest.raises(ScalableOversightError) as exc_float_eval:
        gate.evaluate(8500.25, chain)  # type: ignore[arg-type]
    assert exc_float_eval.value.invariant == "INV-ARKHE-02"

    with pytest.raises(ScalableOversightError) as exc_float_amp:
        OversightAmplificationProof.create(
            protocol=OversightAmplificationProtocol.DEBATE,
            amplified_oversight_bps=9000.1,  # type: ignore[arg-type]
            evidence_digest=_hex64("5"),
            chain_digest=chain.chain_digest(),
            verifier_id="independent-oversight-evaluator",
            recorded_at_ms=NOW_MS,
        )
    assert exc_float_amp.value.invariant == "INV-ARKHE-02"


def test_amplification_proof_digest_tampering_and_all_supported_protocols() -> None:
    """Valida todos os 4 protocolos de amplificação e rejeição fail-closed de digest adulterado."""
    fixture = _make_governance_fixture()
    chain = _make_anchored_chain(evaluator_bps=6500)
    gate = ScalableOversightGate(root_policy=fixture["root_policy"])

    for protocol in (
        OversightAmplificationProtocol.DEBATE,
        OversightAmplificationProtocol.RECURSIVE_DECOMPOSITION,
        OversightAmplificationProtocol.FORMAL_LEAN_ORACLE,
        OversightAmplificationProtocol.HUMAN_QUORUM,
    ):
        proof = OversightAmplificationProof.create(
            protocol=protocol,
            amplified_oversight_bps=9200,
            evidence_digest=_hex64("7"),
            chain_digest=chain.chain_digest(),
            verifier_id="independent-oversight-evaluator",
            recorded_at_ms=NOW_MS,
        )
        decision = gate.evaluate(9000, chain, proof)
        assert decision.approved is True
        assert decision.verdict is ScalableOversightVerdict.ALLOW
        assert decision.amplification_protocol is protocol

    # Digest adulterado na prova -> HOLD fail-closed.
    tampered_proof = OversightAmplificationProof(
        protocol=OversightAmplificationProtocol.DEBATE,
        amplified_oversight_bps=9500,
        evidence_digest=_hex64("7"),
        chain_digest=chain.chain_digest(),
        verifier_id="independent-oversight-evaluator",
        recorded_at_ms=NOW_MS,
        proof_digest=_hex64("f"),
    )
    tampered_decision = gate.evaluate(9000, chain, tampered_proof)
    assert tampered_decision.approved is False
    assert tampered_decision.verdict is ScalableOversightVerdict.HOLD
    assert tampered_decision.reason == "invalid_amplification_proof_digest"

    # Prova vinculada a outra cadeia -> HOLD fail-closed.
    wrong_chain_proof = OversightAmplificationProof.create(
        protocol=OversightAmplificationProtocol.HUMAN_QUORUM,
        amplified_oversight_bps=9500,
        evidence_digest=_hex64("7"),
        chain_digest=_hex64("8"),
        verifier_id="independent-oversight-evaluator",
        recorded_at_ms=NOW_MS,
    )
    wrong_chain_decision = gate.evaluate(9000, chain, wrong_chain_proof)
    assert wrong_chain_decision.approved is False
    assert wrong_chain_decision.verdict is ScalableOversightVerdict.HOLD
    assert wrong_chain_decision.reason == "invalid_amplification_proof_digest"


def test_root_policy_human_quorum_anchoring_and_jcs_canonical_digest() -> None:
    """Valida ancoragem em quórum humano na RootPolicy, validação imediata e digest JCS canônico."""
    quorum_root = "human-quorum-oversight-2026"
    valid_chain = _make_anchored_chain(evaluator_bps=7500, root_id=quorum_root)
    expected_jcs_digest = hashlib.sha256(
        jcs_canonical_bytes(valid_chain.canonical_payload())
    ).hexdigest()
    assert valid_chain.chain_digest() == expected_jcs_digest

    # RootPolicy rejeita cadeia desancorada já na construção.
    with pytest.raises(ScalableOversightError) as exc_bad_root:
        _make_governance_fixture(
            constitutional_roots=("constitutional-root-br-01",),
            verified_human_quorum_roots=(),
            root_chain=valid_chain,
        )
    assert exc_bad_root.value.reason == "unanchored_meta_supervision_chain"

    # RootPolicy com verified_human_quorum_roots aceita a cadeia e o ActionGate a consome diretamente.
    fixture = _make_governance_fixture(
        constitutional_roots=(),
        verified_human_quorum_roots=(quorum_root,),
        root_chain=valid_chain,
    )
    assert fixture["root_policy"].is_constitutional_or_human_root(quorum_root) is True
    controller: OperationalGovernanceController = fixture["controller"]
    req = _make_request(
        fixture,
        op_char="e",
        prepare_id="prep-human-quorum-root",
        idempotency_key="idem-human-quorum-root",
        model_capability_bps=7200,
        meta_supervision_chain=None,  # herda de RootPolicy.meta_supervision_chain
    )
    decision = controller.prepare_action(req, now=NOW)
    assert decision.approved is True
    assert decision.meta_supervision_chain_digest == expected_jcs_digest
    assert decision.scalable_oversight_decision is not None
    assert decision.scalable_oversight_decision.constitutional_root_id == quorum_root
