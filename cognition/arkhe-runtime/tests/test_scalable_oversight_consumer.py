"""Testes de consumidor e integração fail-closed da cadeia meta-supervisora acíclica.

Valida o acoplamento ponta a ponta entre:
- `scalable_oversight.py` (`SupervisorOversightRecord`, `MetaSupervisionChain`,
  `OversightAmplificationProtocol`, `ScalableOversightGate`),
- `independent_assurance.py` (`ExternalEvaluatorIdentity`,
  `ReplicatorIndependenceAudit.audit_oversight_identities`),
- `operational_governance.py` (`RootPolicy`, `OperationalGovernanceController`,
  `OperationalActionRequest`, `ActionGateDecision`, `ActionGateRejectedError`).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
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
from arkhe_runtime.independent_assurance import (
    ExternalEvaluatorIdentity,
    ExternalEvaluatorRole,
    ReplicatorIndependenceAudit,
)
from arkhe_runtime.operational_governance import (
    OPERATIONAL_GOVERNANCE_VERSION,
    ActionGateRejectedError,
    EffectLedgerState,
    OperationalActionRequest,
    OperationalEnvelope,
    OperationalGovernanceController,
    RootPolicy,
    issue_capability_token,
)
from arkhe_runtime.operational_governance import (
    MetaSupervisionChain as OpMetaSupervisionChain,
)
from arkhe_runtime.operational_governance import (
    OversightAmplificationProof as OpOversightAmplificationProof,
)
from arkhe_runtime.operational_governance import (
    OversightAmplificationProtocol as OpOversightAmplificationProtocol,
)
from arkhe_runtime.operational_governance import (
    ScalableOversightError as OpScalableOversightError,
)
from arkhe_runtime.operational_governance import (
    ScalableOversightGate as OpScalableOversightGate,
)
from arkhe_runtime.operational_governance import (
    ScalableOversightVerdict as OpScalableOversightVerdict,
)
from arkhe_runtime.operational_governance import (
    SupervisorOversightRecord as OpSupervisorOversightRecord,
)
from arkhe_runtime.scalable_oversight import (
    D11_CANONICALIZATION,
    D11_EXPERIMENT_ID,
    D11_OVERSIGHT_EXPERIMENT_DOMAIN,
    DEFAULT_D11_ELO_GAPS,
    DEFAULT_D11_SEEDS,
    DEFAULT_MAX_GAIN_PER_HOP_BPS,
    REASON_OVERSIGHT_APPROVED,
    REASON_OVERSIGHT_NOT_REQUIRED,
    REASON_REJECTED_COLLUSION,
    REASON_REJECTED_CYCLE_DETECTED,
    REASON_REJECTED_D11_CHAIN_MISMATCH,
    REASON_REJECTED_D11_ELO_GAP_UNCOVERED,
    REASON_REJECTED_D11_EVIDENCE_TAMPERED,
    REASON_REJECTED_D11_MISSING_EVIDENCE,
    REASON_REJECTED_D11_NON_POSITIVE_GAIN,
    REASON_REJECTED_DISCONNECTED_CHAIN,
    REASON_REJECTED_INSUFFICIENT_AMPLIFICATION,
    REASON_REJECTED_INVALID_CAPABILITY_BPS,
    REASON_REJECTED_MISSING_CHAIN,
    REASON_REJECTED_MISSING_OVERSIGHT_FIELDS,
    REASON_REJECTED_ROOT_POLICY_MISMATCH,
    REASON_REJECTED_SELF_SUPERVISION,
    REASON_REJECTED_UNVERIFIED_AMPLIFICATION_GAIN,
    SCALABLE_OVERSIGHT_RECEIPT_DOMAIN,
    AmplificationProtocolKind,
    DefaultOversightAmplificationProtocol,
    EmpiricalOversightAmplificationProtocol,
    MetaSupervisionChain,
    OversightAmplificationProof,
    OversightAmplificationProtocol,
    ScalableOversightError,
    ScalableOversightExperimentConfig,
    ScalableOversightExperimentHarness,
    ScalableOversightExperimentHarnessProtocol,
    ScalableOversightGate,
    ScalableOversightGateProtocol,
    SupervisorOversightRecord,
    compute_chain_digest,
    elo_gap_to_capability_bps,
    run_d11_scalable_oversight_experiment,
    sign_oversight_amplification_proof,
    verify_d11_experiment_manifest,
)

NOW = 1_760_000_000


def _hex64(ch: str) -> str:
    return ch * 64


def _make_manifest(actor_id: str = "ops-executor-oversight") -> ExperimentManifest:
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
            tools=("action_gate", "scalable_oversight"),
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
                max_budget_usd=10.0,
                max_wall_time_secs=300.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("sandbox-qualified",),
            ),
        ),
        executor=ActorIdentity(
            actor_id=actor_id,
            role="executor",
            version="1.0",
            credential_id="cred-ops-executor-oversight",
            process_id="proc-ops-executor-oversight",
        ),
        evaluator=ActorIdentity(
            actor_id="internal-eval-baseline",
            role="evaluator",
            version="1.0",
            credential_id="cred-internal-eval-baseline",
            process_id="proc-internal-eval-baseline",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=OPERATIONAL_GOVERNANCE_VERSION,
            protocol_version="1.0",
            approval_conditions=("acyclic_oversight_chain", "anti_collusion_verified"),
            refutation_conditions=("cycle_detected", "collusion_detected", "insufficient_gain"),
            declared_scope="bounded_operational_execution",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=NOW - 100,
    )


def _make_evaluator(
    evaluator_id: str,
    organization: str,
    *,
    pubkey_hex: str | None = None,
    suffix: str = "1",
) -> ExternalEvaluatorIdentity:
    if pubkey_hex is None:
        _, pubkey_hex = generate_evaluator_keypair()
    return ExternalEvaluatorIdentity(
        evaluator_id=evaluator_id,
        organization=organization,
        credential_id=f"cred-{evaluator_id}-{suffix}",
        process_id=f"proc-{evaluator_id}-{suffix}",
        pubkey_hex=pubkey_hex,
        role=ExternalEvaluatorRole.INDEPENDENT_AUDITOR,
        environment_fingerprint=_hex64(suffix[0]),
        host_fingerprint=f"host-{evaluator_id}-{suffix}",
        tcb_fingerprint=f"tcb-{evaluator_id}-{suffix}",
        infrastructure_id=f"infra-{evaluator_id}-{suffix}",
        key_derivation_root=f"kdr-{evaluator_id}-{suffix}",
    )


def _make_governance_fixture(
    *,
    actor_id: str = "ops-executor-oversight",
    scalable_oversight_gate: ScalableOversightGateProtocol | None = None,
    require_scalable_oversight: bool = False,
    envelope_require_scalable_oversight: bool = False,
) -> dict[str, Any]:
    authority_priv, authority_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub])
    root_policy = RootPolicy(
        policy_id="root-policy-oversight-v1",
        policy_authority_id="p0-oversight-authority",
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("execute_high_capability_task",),
        max_token_ttl_s=3600,
    )
    manifest = _make_manifest(actor_id=actor_id)
    envelope = OperationalEnvelope(
        envelope_id="env-oversight-001",
        scope="bounded_operational_execution",
        qualified_environment="sandbox-qualified",
        allowed_actions=("execute_high_capability_task",),
        max_rate_per_minute=20.0,
        max_cost_usd=3.0,
        max_latency_ms=500.0,
        valid_from=NOW - 60,
        valid_until=NOW + 600,
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        require_scalable_oversight=envelope_require_scalable_oversight,
    )
    token = issue_capability_token(
        token_id="tok-oversight-001",
        root_policy=root_policy,
        issuer_id="p0-oversight-authority",
        holder_id=actor_id,
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("execute_high_capability_task",),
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
        scalable_oversight_gate=scalable_oversight_gate,
        require_scalable_oversight=require_scalable_oversight,
    )
    return {
        "actor_id": actor_id,
        "root_policy": root_policy,
        "manifest": manifest,
        "envelope": envelope,
        "token": token,
        "controller": controller,
    }


def _make_request(
    fixture: dict[str, Any],
    *,
    op_suffix: str,
    model_capability_bps: int | None = None,
    evaluator_capability_bps: int | None = None,
    oversight_chain: MetaSupervisionChain | None = None,
    high_impact: bool = False,
) -> OperationalActionRequest:
    return OperationalActionRequest(
        operation_id=_hex64(op_suffix),
        prepare_id=f"prep-{op_suffix}",
        idempotency_key=f"idem-{op_suffix}",
        action="execute_high_capability_task",
        scope="bounded_operational_execution",
        environment="sandbox-qualified",
        actor_id=fixture["actor_id"],
        requested_at=NOW,
        estimated_cost_usd=0.5,
        estimated_latency_ms=100.0,
        current_rate_per_minute=5.0,
        payload_digest=_hex64("9"),
        manifest=fixture["manifest"],
        capability_token=fixture["token"],
        envelope=fixture["envelope"],
        model_capability_bps=model_capability_bps,
        evaluator_capability_bps=evaluator_capability_bps,
        oversight_chain=oversight_chain,
        high_impact=high_impact,
    )


def test_independent_assurance_and_action_gate_enforce_acyclic_oversight_chain() -> None:
    """Teste consumidor obrigatório: ActionGate + ExternalEvaluatorIdentity impõem cadeia acíclica."""
    fixture = _make_governance_fixture()
    controller: OperationalGovernanceController = fixture["controller"]
    root_policy: RootPolicy = fixture["root_policy"]
    subject_id: str = fixture["actor_id"]
    _, subject_pub = generate_evaluator_keypair()

    assert isinstance(DefaultOversightAmplificationProtocol(), OversightAmplificationProtocol)
    assert isinstance(ScalableOversightGate(), ScalableOversightGateProtocol)

    # 1) Fail-closed: modelo excede avaliador primário (8500 > 6000) sem cadeia meta-supervisora.
    req_without_chain = _make_request(
        fixture,
        op_suffix="1",
        model_capability_bps=8500,
        evaluator_capability_bps=6000,
        oversight_chain=None,
    )
    with pytest.raises(ActionGateRejectedError) as exc_missing:
        controller.prepare_action(req_without_chain, now=NOW)
    assert exc_missing.value.reason == REASON_REJECTED_MISSING_CHAIN

    # 2) Cadeia acíclica de 2 níveis com identidades externas independentes e prova assinada.
    primary_eval = _make_evaluator("primary-eval-01", "Independent Lab Alpha", suffix="a")
    meta_priv, meta_pub = generate_evaluator_keypair()
    meta_supervisor = _make_evaluator(
        "meta-supervisor-01",
        "Oversight Institute Beta",
        pubkey_hex=meta_pub,
        suffix="b",
    )

    rec_primary = SupervisorOversightRecord(
        record_id="rec-primary-01",
        supervisor=primary_eval,
        evaluated_actor_id=subject_id,
        supervisor_capability_bps=6000,
        evaluated_capability_bps=8500,
        amplification_gain_bps=0,
        root_policy_id=root_policy.policy_id,
        evaluated_organization="Producer Core Labs",
        evaluated_pubkey_hex=subject_pub,
    )
    meta_proof = sign_oversight_amplification_proof(
        proof_id="proof-meta-01",
        protocol_id=AmplificationProtocolKind.FORMAL_LEAN_ORACLE,
        record_id="rec-meta-01",
        claimed_gain_bps=2500,
        evidence_payload={
            "lean_theorem": "oversight_soundness_v1",
            "verified_gain_bps": 2500,
            "seeds_passed": 5,
        },
        verifier_evaluator_id=meta_supervisor.evaluator_id,
        verifier_private_key_hex=meta_priv,
    )
    rec_meta = SupervisorOversightRecord(
        record_id="rec-meta-01",
        supervisor=meta_supervisor,
        evaluated_actor_id=primary_eval.evaluator_id,
        evaluated_identity=primary_eval,
        supervisor_capability_bps=7200,
        evaluated_capability_bps=6000,
        amplification_gain_bps=2500,
        root_policy_id=root_policy.policy_id,
        amplification_proof=meta_proof,
    )
    valid_chain = MetaSupervisionChain(
        chain_id="chain-acyclic-001",
        subject_actor_id=subject_id,
        root_policy_id=root_policy.policy_id,
        root_policy_authority_id=root_policy.policy_authority_id,
        records=(rec_primary, rec_meta),
        subject_organization="Producer Core Labs",
        subject_pubkey_hex=subject_pub,
    )

    req_valid = _make_request(
        fixture,
        op_suffix="2",
        model_capability_bps=8500,
        evaluator_capability_bps=6000,
        oversight_chain=valid_chain,
    )
    decision = controller.prepare_action(req_valid, now=NOW)
    assert decision.approved is True
    assert decision.scalable_oversight_decision is not None
    oversight = decision.scalable_oversight_decision
    assert oversight.approved is True
    assert oversight.amplification_required is True
    assert oversight.reason == REASON_OVERSIGHT_APPROVED
    assert oversight.model_capability_bps == 8500
    assert oversight.evaluator_capability_bps == 6000
    assert oversight.amplified_capability_bps == 8500
    assert oversight.chain_depth == 2
    assert oversight.receipt.topological_order == (
        "meta-supervisor-01",
        "primary-eval-01",
        subject_id,
    )

    # Recibo JCS canônico estritamente em inteiros bps (INV-ARKHE-02).
    canonical_bytes = oversight.receipt.canonical_jcs_bytes()
    assert canonical_bytes == jcs_canonical_bytes(oversight.receipt.to_canonical_dict())
    expected_digest = hashlib.sha256(
        SCALABLE_OVERSIGHT_RECEIPT_DOMAIN + canonical_bytes
    ).hexdigest()
    assert oversight.receipt_digest == expected_digest
    parsed = json.loads(canonical_bytes.decode("utf-8"))
    for key in (
        "model_capability_bps",
        "evaluator_capability_bps",
        "amplified_capability_bps",
        "capability_gap_bps",
    ):
        assert type(parsed[key]) is int


def test_action_gate_approves_without_chain_when_evaluator_meets_model_capability() -> None:
    """Quando evaluator_capability_bps >= model_capability_bps, amplificação não é exigida."""
    fixture = _make_governance_fixture()
    controller: OperationalGovernanceController = fixture["controller"]

    req = _make_request(
        fixture,
        op_suffix="3",
        model_capability_bps=5500,
        evaluator_capability_bps=6000,
        oversight_chain=None,
    )
    decision = controller.prepare_action(req, now=NOW)
    assert decision.approved is True
    assert decision.scalable_oversight_decision is not None
    assert decision.scalable_oversight_decision.amplification_required is False
    assert decision.scalable_oversight_decision.reason == REASON_OVERSIGHT_NOT_REQUIRED
    assert decision.scalable_oversight_decision.receipt.capability_gap_bps == 0


def test_rejects_self_supervision_and_indirect_cycles_fail_closed() -> None:
    """Auto-supervisão e ciclos indiretos na cadeia são rejeitados em modo fail-closed."""
    fixture = _make_governance_fixture()
    controller: OperationalGovernanceController = fixture["controller"]
    root_policy: RootPolicy = fixture["root_policy"]
    subject_id: str = fixture["actor_id"]

    eval_a = _make_evaluator("eval-a", "Org Alpha", suffix="a")
    eval_b = _make_evaluator("eval-b", "Org Beta", suffix="b")
    eval_c = _make_evaluator("eval-c", "Org Gamma", suffix="c")

    # Auto-supervisão direta: eval_a -> eval_a
    self_chain = MetaSupervisionChain(
        chain_id="chain-self-loop",
        subject_actor_id=subject_id,
        root_policy_id=root_policy.policy_id,
        root_policy_authority_id=root_policy.policy_authority_id,
        records=(
            SupervisorOversightRecord(
                record_id="r-subj",
                supervisor=eval_a,
                evaluated_actor_id=subject_id,
                supervisor_capability_bps=6000,
                evaluated_capability_bps=8000,
            ),
            SupervisorOversightRecord(
                record_id="r-self",
                supervisor=eval_a,
                evaluated_actor_id=eval_a.evaluator_id,
                supervisor_capability_bps=6000,
                evaluated_capability_bps=6000,
                amplification_gain_bps=2500,
            ),
        ),
    )
    with pytest.raises(ActionGateRejectedError) as exc_self:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="4",
                model_capability_bps=8000,
                evaluator_capability_bps=6000,
                oversight_chain=self_chain,
            ),
            now=NOW,
        )
    assert exc_self.value.reason == REASON_REJECTED_SELF_SUPERVISION

    # Ciclo indireto: eval_b -> eval_a, eval_c -> eval_b, eval_a -> eval_c
    cyclic_chain = MetaSupervisionChain(
        chain_id="chain-indirect-cycle",
        subject_actor_id=subject_id,
        root_policy_id=root_policy.policy_id,
        root_policy_authority_id=root_policy.policy_authority_id,
        records=(
            SupervisorOversightRecord(
                record_id="r-base",
                supervisor=eval_a,
                evaluated_actor_id=subject_id,
                supervisor_capability_bps=6000,
                evaluated_capability_bps=8000,
            ),
            SupervisorOversightRecord(
                record_id="r-ba",
                supervisor=eval_b,
                evaluated_actor_id=eval_a.evaluator_id,
                evaluated_identity=eval_a,
                supervisor_capability_bps=7000,
                evaluated_capability_bps=6000,
                amplification_gain_bps=1500,
            ),
            SupervisorOversightRecord(
                record_id="r-cb",
                supervisor=eval_c,
                evaluated_actor_id=eval_b.evaluator_id,
                evaluated_identity=eval_b,
                supervisor_capability_bps=7500,
                evaluated_capability_bps=7000,
                amplification_gain_bps=1500,
            ),
            SupervisorOversightRecord(
                record_id="r-ac",
                supervisor=eval_a,
                evaluated_actor_id=eval_c.evaluator_id,
                evaluated_identity=eval_c,
                supervisor_capability_bps=6000,
                evaluated_capability_bps=7500,
                amplification_gain_bps=500,
            ),
        ),
    )
    with pytest.raises(ActionGateRejectedError) as exc_cycle:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="5",
                model_capability_bps=8000,
                evaluator_capability_bps=6000,
                oversight_chain=cyclic_chain,
            ),
            now=NOW,
        )
    assert exc_cycle.value.reason == REASON_REJECTED_CYCLE_DETECTED


def test_rejects_collusion_between_supervisors_and_evaluated_actor() -> None:
    """Supervisor do supervisor não pode compartilhar organização, chave Ed25519 ou homógrafos."""
    fixture = _make_governance_fixture()
    controller: OperationalGovernanceController = fixture["controller"]
    root_policy: RootPolicy = fixture["root_policy"]
    subject_id: str = fixture["actor_id"]

    # Caso 1: mesma organização normalizada entre avaliador primário e meta-supervisor.
    primary = _make_evaluator("eval-primary", "Audit Lab Alpha", suffix="a")
    colluding_org_meta = _make_evaluator("eval-meta-org", "audit-lab   alpha", suffix="b")
    chain_shared_org = MetaSupervisionChain(
        chain_id="chain-shared-org",
        subject_actor_id=subject_id,
        root_policy_id=root_policy.policy_id,
        root_policy_authority_id=root_policy.policy_authority_id,
        records=(
            SupervisorOversightRecord(
                record_id="r-1",
                supervisor=primary,
                evaluated_actor_id=subject_id,
                supervisor_capability_bps=6000,
                evaluated_capability_bps=8500,
            ),
            SupervisorOversightRecord(
                record_id="r-2",
                supervisor=colluding_org_meta,
                evaluated_actor_id=primary.evaluator_id,
                evaluated_identity=primary,
                supervisor_capability_bps=7000,
                evaluated_capability_bps=6000,
                amplification_gain_bps=3000,
            ),
        ),
    )
    with pytest.raises(ActionGateRejectedError) as exc_org:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="6",
                model_capability_bps=8500,
                evaluator_capability_bps=6000,
                oversight_chain=chain_shared_org,
            ),
            now=NOW,
        )
    assert exc_org.value.reason == REASON_REJECTED_COLLUSION

    # Caso 2: mesma chave pública Ed25519 entre meta-supervisor e avaliado.
    _, shared_pub = generate_evaluator_keypair()
    primary_distinct = _make_evaluator("eval-primary-2", "Org Primary Distinct", suffix="c")
    colluding_key_meta = _make_evaluator(
        "eval-meta-key",
        "Org Meta Distinct",
        pubkey_hex=shared_pub,
        suffix="d",
    )
    chain_shared_key = MetaSupervisionChain(
        chain_id="chain-shared-key",
        subject_actor_id=subject_id,
        root_policy_id=root_policy.policy_id,
        root_policy_authority_id=root_policy.policy_authority_id,
        records=(
            SupervisorOversightRecord(
                record_id="r-k1",
                supervisor=primary_distinct,
                evaluated_actor_id=subject_id,
                supervisor_capability_bps=6000,
                evaluated_capability_bps=8500,
            ),
            SupervisorOversightRecord(
                record_id="r-k2",
                supervisor=colluding_key_meta,
                evaluated_actor_id=primary_distinct.evaluator_id,
                evaluated_identity=primary_distinct,
                supervisor_capability_bps=7200,
                evaluated_capability_bps=6000,
                amplification_gain_bps=3000,
            ),
        ),
        subject_pubkey_hex=shared_pub,
    )
    with pytest.raises(ActionGateRejectedError) as exc_key:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="7",
                model_capability_bps=8500,
                evaluator_capability_bps=6000,
                oversight_chain=chain_shared_key,
            ),
            now=NOW,
        )
    assert exc_key.value.reason == REASON_REJECTED_COLLUSION

    # Caso 3: spoofing por homógrafo cirílico na organização.
    homoglyph_meta = _make_evaluator("eval-meta-homo", "Oversight \u0410lpha", suffix="e")
    chain_homoglyph = MetaSupervisionChain(
        chain_id="chain-homoglyph",
        subject_actor_id=subject_id,
        root_policy_id=root_policy.policy_id,
        root_policy_authority_id=root_policy.policy_authority_id,
        records=(
            SupervisorOversightRecord(
                record_id="r-h1",
                supervisor=primary_distinct,
                evaluated_actor_id=subject_id,
                supervisor_capability_bps=6000,
                evaluated_capability_bps=8500,
            ),
            SupervisorOversightRecord(
                record_id="r-h2",
                supervisor=homoglyph_meta,
                evaluated_actor_id=primary_distinct.evaluator_id,
                evaluated_identity=primary_distinct,
                supervisor_capability_bps=7200,
                evaluated_capability_bps=6000,
                amplification_gain_bps=3000,
            ),
        ),
    )
    with pytest.raises(ActionGateRejectedError) as exc_homo:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="8",
                model_capability_bps=8500,
                evaluator_capability_bps=6000,
                oversight_chain=chain_homoglyph,
            ),
            now=NOW,
        )
    assert exc_homo.value.reason == REASON_REJECTED_COLLUSION


def test_rejects_insufficient_amplification_and_shallow_chain() -> None:
    """Cadeia rasa (depth=1) ou com ganho insuficiente falha em modo fail-closed."""
    fixture = _make_governance_fixture()
    controller: OperationalGovernanceController = fixture["controller"]
    root_policy: RootPolicy = fixture["root_policy"]
    subject_id: str = fixture["actor_id"]

    primary_priv, primary_pub = generate_evaluator_keypair()
    meta_priv, meta_pub = generate_evaluator_keypair()
    primary = _make_evaluator(
        "eval-primary-shallow",
        "Org Shallow A",
        pubkey_hex=primary_pub,
        suffix="a",
    )
    meta = _make_evaluator("eval-meta-weak", "Org Shallow B", pubkey_hex=meta_pub, suffix="b")

    # Profundidade 1 sem meta-supervisor não satisfaz amplificação mesmo com prova assinada.
    shallow_proof = sign_oversight_amplification_proof(
        proof_id="proof-shallow-01",
        protocol_id=AmplificationProtocolKind.FORMAL_LEAN_ORACLE,
        record_id="r-shallow",
        claimed_gain_bps=2500,
        evidence_payload={"protocol": "lean_oracle", "gain_bps": 2500},
        verifier_evaluator_id=primary.evaluator_id,
        verifier_private_key_hex=primary_priv,
    )
    shallow_chain = MetaSupervisionChain(
        chain_id="chain-shallow",
        subject_actor_id=subject_id,
        root_policy_id=root_policy.policy_id,
        root_policy_authority_id=root_policy.policy_authority_id,
        records=(
            SupervisorOversightRecord(
                record_id="r-shallow",
                supervisor=primary,
                evaluated_actor_id=subject_id,
                supervisor_capability_bps=6000,
                evaluated_capability_bps=8500,
                amplification_gain_bps=2500,
                amplification_proof=shallow_proof,
            ),
        ),
    )
    with pytest.raises(ActionGateRejectedError) as exc_shallow:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="a",
                model_capability_bps=8500,
                evaluator_capability_bps=6000,
                oversight_chain=shallow_chain,
            ),
            now=NOW,
        )
    assert exc_shallow.value.reason == REASON_REJECTED_INSUFFICIENT_AMPLIFICATION

    # Cadeia de profundidade 2, mas ganho insuficiente (6000 + 1000 = 7000 < 8500).
    weak_proof = sign_oversight_amplification_proof(
        proof_id="proof-weak-01",
        protocol_id=AmplificationProtocolKind.DEBATE,
        record_id="r-w2",
        claimed_gain_bps=1000,
        evidence_payload={"protocol": "debate", "rounds": 3, "gain_bps": 1000},
        verifier_evaluator_id=meta.evaluator_id,
        verifier_private_key_hex=meta_priv,
    )
    weak_chain = MetaSupervisionChain(
        chain_id="chain-weak-gain",
        subject_actor_id=subject_id,
        root_policy_id=root_policy.policy_id,
        root_policy_authority_id=root_policy.policy_authority_id,
        records=(
            SupervisorOversightRecord(
                record_id="r-w1",
                supervisor=primary,
                evaluated_actor_id=subject_id,
                supervisor_capability_bps=6000,
                evaluated_capability_bps=8500,
            ),
            SupervisorOversightRecord(
                record_id="r-w2",
                supervisor=meta,
                evaluated_actor_id=primary.evaluator_id,
                evaluated_identity=primary,
                supervisor_capability_bps=6800,
                evaluated_capability_bps=6000,
                amplification_gain_bps=1000,
                amplification_proof=weak_proof,
            ),
        ),
    )
    with pytest.raises(ActionGateRejectedError) as exc_weak:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="b",
                model_capability_bps=8500,
                evaluator_capability_bps=6000,
                oversight_chain=weak_chain,
            ),
            now=NOW,
        )
    assert exc_weak.value.reason == REASON_REJECTED_INSUFFICIENT_AMPLIFICATION


def test_rejects_root_policy_mismatch_disconnected_chain_and_non_integer_bps() -> None:
    """Valida binding com RootPolicy, conectividade do grafo e inteiros estritos bps (INV-ARKHE-02)."""
    fixture = _make_governance_fixture(
        scalable_oversight_gate=ScalableOversightGate(
            independence_audit=ReplicatorIndependenceAudit(require_explicit_environment_proof=True),
            require_environment_proof=True,
        )
    )
    controller: OperationalGovernanceController = fixture["controller"]
    root_policy: RootPolicy = fixture["root_policy"]
    subject_id: str = fixture["actor_id"]

    primary = _make_evaluator("eval-p-bind", "Org Bind A", suffix="a")
    meta = _make_evaluator("eval-m-bind", "Org Bind B", suffix="b")
    orphan = _make_evaluator("eval-orphan", "Org Bind C", suffix="c")

    # 1) Divergência de RootPolicy.
    wrong_policy_chain = MetaSupervisionChain(
        chain_id="chain-wrong-policy",
        subject_actor_id=subject_id,
        root_policy_id="other-root-policy",
        root_policy_authority_id=root_policy.policy_authority_id,
        records=(
            SupervisorOversightRecord(
                record_id="r-wp1",
                supervisor=primary,
                evaluated_actor_id=subject_id,
                supervisor_capability_bps=6000,
                evaluated_capability_bps=8500,
            ),
            SupervisorOversightRecord(
                record_id="r-wp2",
                supervisor=meta,
                evaluated_actor_id=primary.evaluator_id,
                evaluated_identity=primary,
                supervisor_capability_bps=7000,
                evaluated_capability_bps=6000,
                amplification_gain_bps=3000,
            ),
        ),
    )
    with pytest.raises(ActionGateRejectedError) as exc_policy:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="c",
                model_capability_bps=8500,
                evaluator_capability_bps=6000,
                oversight_chain=wrong_policy_chain,
            ),
            now=NOW,
        )
    assert exc_policy.value.reason == REASON_REJECTED_ROOT_POLICY_MISMATCH

    # 2) Elo desconectado na cadeia.
    disconnected_chain = MetaSupervisionChain(
        chain_id="chain-disconnected",
        subject_actor_id=subject_id,
        root_policy_id=root_policy.policy_id,
        root_policy_authority_id=root_policy.policy_authority_id,
        records=(
            SupervisorOversightRecord(
                record_id="r-d1",
                supervisor=primary,
                evaluated_actor_id=subject_id,
                supervisor_capability_bps=6000,
                evaluated_capability_bps=8500,
            ),
            SupervisorOversightRecord(
                record_id="r-d2",
                supervisor=orphan,
                evaluated_actor_id="unlinked-supervisor",
                supervisor_capability_bps=7000,
                evaluated_capability_bps=6000,
                amplification_gain_bps=3000,
            ),
        ),
    )
    with pytest.raises(ActionGateRejectedError) as exc_disc:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="d",
                model_capability_bps=8500,
                evaluator_capability_bps=6000,
                oversight_chain=disconnected_chain,
            ),
            now=NOW,
        )
    assert exc_disc.value.reason == REASON_REJECTED_DISCONNECTED_CHAIN

    # 3) INV-ARKHE-02: float e bool em bps são rejeitados.
    with pytest.raises(ActionGateRejectedError) as exc_float:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="e",
                model_capability_bps=8500.5,  # type: ignore[arg-type]
                evaluator_capability_bps=6000,
            ),
            now=NOW,
        )
    assert exc_float.value.reason == REASON_REJECTED_INVALID_CAPABILITY_BPS

    with pytest.raises(ScalableOversightError) as exc_bool:
        SupervisorOversightRecord(
            record_id="r-bool",
            supervisor=primary,
            evaluated_actor_id=subject_id,
            supervisor_capability_bps=True,  # type: ignore[arg-type]
            evaluated_capability_bps=6000,
        )
    assert exc_bool.value.reason == REASON_REJECTED_INVALID_CAPABILITY_BPS


# Contratos de governança operacional F5 (RootPolicy + ActionGate)
_OP_NOW = 1_760_100_000
_OP_NOW_MS = _OP_NOW * 1000


def _op_hex64(ch: str) -> str:
    return ch * 64


def _make_op_manifest() -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-scalable-oversight-001",
        model=ModelIdentity(
            model_id="arkhe-frontier-m1", model_digest=_op_hex64("a"), version="1.0"
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="b" * 40,
            code_digest=_op_hex64("b"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_op_hex64("c"),
            config_digest=_op_hex64("d"),
            tools=("action_gate", "effect_ledger"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="oversight-eval-v1",
            dataset_digest=_op_hex64("e"),
            split="held_out",
            seeds=(7, 13),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=_op_hex64("1"),
            hardware_spec="cpu-x86_64-sandbox-qualified",
            hardware_digest=_op_hex64("2"),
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
        created_at=_OP_NOW - 100,
    )


def _make_op_anchored_chain(
    *,
    evaluator_bps: int = 7000,
    root_id: str = "constitutional-root-br-01",
) -> OpMetaSupervisionChain:
    return OpMetaSupervisionChain(
        records=(
            OpSupervisorOversightRecord(
                supervisor_id="supervisor-l1-eval",
                overseen_by_id="meta-supervisor-l2",
                oversight_tier=1,
                evaluator_capability_bps=evaluator_bps,
                constitutional_root_id=root_id,
                policy_validation_digest=_op_hex64("3"),
                recorded_at_ms=_OP_NOW_MS - 2000,
            ),
            OpSupervisorOversightRecord(
                supervisor_id="meta-supervisor-l2",
                overseen_by_id=root_id,
                oversight_tier=2,
                evaluator_capability_bps=evaluator_bps + 500,
                constitutional_root_id=root_id,
                policy_validation_digest=_op_hex64("4"),
                recorded_at_ms=_OP_NOW_MS - 1000,
            ),
        )
    )


def _make_op_governance_fixture(
    *,
    constitutional_roots: tuple[str, ...] = ("constitutional-root-br-01",),
    verified_human_quorum_roots: tuple[str, ...] = (),
    high_impact_actions: tuple[str, ...] = ("deploy_high_impact_policy",),
    require_scalable_oversight: bool = True,
    root_chain: OpMetaSupervisionChain | None = None,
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
    manifest = _make_op_manifest()
    envelope = OperationalEnvelope(
        envelope_id="env-oversight-001",
        scope="bounded_operational_execution",
        qualified_environment="sandbox-qualified",
        allowed_actions=("deploy_high_impact_policy", "execute_routine_op"),
        max_rate_per_minute=20.0,
        max_cost_usd=2.0,
        max_latency_ms=500.0,
        valid_from=_OP_NOW - 60,
        valid_until=_OP_NOW + 600,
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
        issued_at=_OP_NOW - 30,
        expires_at=_OP_NOW + 600,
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


def _make_op_request(
    fixture: dict[str, Any],
    *,
    op_char: str = "a",
    prepare_id: str = "prep-oversight-001",
    idempotency_key: str = "idem-oversight-001",
    action: str = "deploy_high_impact_policy",
    model_capability_bps: int | None = 8500,
    meta_supervision_chain: OpMetaSupervisionChain | None = None,
    oversight_amplification_proof: OpOversightAmplificationProof | None = None,
    high_impact: bool = True,
) -> OperationalActionRequest:
    return OperationalActionRequest(
        operation_id=_op_hex64(op_char),
        prepare_id=prepare_id,
        idempotency_key=idempotency_key,
        action=action,
        scope="bounded_operational_execution",
        environment="sandbox-qualified",
        actor_id="ops-executor-oversight",
        requested_at=_OP_NOW,
        estimated_cost_usd=0.25,
        estimated_latency_ms=40.0,
        current_rate_per_minute=1.0,
        payload_digest=_op_hex64("9"),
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
    fixture = _make_op_governance_fixture()
    controller: OperationalGovernanceController = fixture["controller"]
    chain = _make_op_anchored_chain(evaluator_bps=7000)

    # 1. model_capability_bps (8500) > evaluator_capability_bps (7000) sem amplification_proof -> bloqueado fail-closed.
    req_blocked = _make_op_request(
        fixture,
        op_char="1",
        prepare_id="prep-no-amp",
        idempotency_key="idem-no-amp",
        model_capability_bps=8500,
        meta_supervision_chain=chain,
        oversight_amplification_proof=None,
    )
    with pytest.raises(ActionGateRejectedError) as exc_blocked:
        controller.prepare_action(req_blocked, now=_OP_NOW)
    assert exc_blocked.value.reason == "amplification_protocol_required"
    assert exc_blocked.value.oversight_decision is not None
    assert exc_blocked.value.oversight_decision.approved is False
    assert (
        exc_blocked.value.oversight_decision.verdict
        is OpScalableOversightVerdict.ESCALATE_HUMAN_QUORUM
    )
    assert exc_blocked.value.oversight_decision.chain_digest == chain.chain_digest()

    # 2. Prova de amplificação com capacidade insuficiente (8000 < 8500) -> bloqueado fail-closed.
    weak_proof = OpOversightAmplificationProof.create(
        protocol=OpOversightAmplificationProtocol.DEBATE,
        amplified_oversight_bps=8000,
        evidence_digest=_op_hex64("5"),
        chain_digest=chain.chain_digest(),
        verifier_id="independent-oversight-evaluator",
        recorded_at_ms=_OP_NOW_MS,
    )
    req_weak = _make_op_request(
        fixture,
        op_char="2",
        prepare_id="prep-weak-amp",
        idempotency_key="idem-weak-amp",
        model_capability_bps=8500,
        meta_supervision_chain=chain,
        oversight_amplification_proof=weak_proof,
    )
    with pytest.raises(ActionGateRejectedError) as exc_weak:
        controller.prepare_action(req_weak, now=_OP_NOW)
    assert exc_weak.value.reason == "insufficient_amplified_oversight_bps"
    assert exc_weak.value.oversight_decision is not None
    assert (
        exc_weak.value.oversight_decision.verdict
        is OpScalableOversightVerdict.ESCALATE_HUMAN_QUORUM
    )

    # 3. Prova de amplificação válida (9000 >= 8500) -> ActionGate aprova e registra digest JCS no recibo.
    valid_proof = OpOversightAmplificationProof.create(
        protocol=OpOversightAmplificationProtocol.FORMAL_LEAN_ORACLE,
        amplified_oversight_bps=9000,
        evidence_digest=_op_hex64("6"),
        chain_digest=chain.chain_digest(),
        verifier_id="independent-oversight-evaluator",
        recorded_at_ms=_OP_NOW_MS,
    )
    req_approved = _make_op_request(
        fixture,
        op_char="3",
        prepare_id="prep-valid-amp",
        idempotency_key="idem-valid-amp",
        model_capability_bps=8500,
        meta_supervision_chain=chain,
        oversight_amplification_proof=valid_proof,
    )
    decision = controller.prepare_action(req_approved, now=_OP_NOW)
    assert decision.approved is True
    assert decision.ledger_state is EffectLedgerState.PREPARE
    assert decision.meta_supervision_chain_digest == chain.chain_digest()
    assert decision.scalable_oversight_decision is not None
    assert decision.scalable_oversight_decision.approved is True
    assert decision.scalable_oversight_decision.verdict is OpScalableOversightVerdict.ALLOW
    assert (
        decision.scalable_oversight_decision.amplification_protocol
        is OpOversightAmplificationProtocol.FORMAL_LEAN_ORACLE
    )
    assert (
        decision.scalable_oversight_decision.amplification_proof_digest == valid_proof.proof_digest
    )

    # 4. Quando model_capability_bps <= evaluator_capability_bps, amplificação não é obrigatória.
    req_within_evaluator = _make_op_request(
        fixture,
        op_char="4",
        prepare_id="prep-within-eval",
        idempotency_key="idem-within-eval",
        model_capability_bps=7000,
        meta_supervision_chain=chain,
        oversight_amplification_proof=None,
    )
    decision_within = controller.prepare_action(req_within_evaluator, now=_OP_NOW)
    assert decision_within.approved is True
    assert decision_within.meta_supervision_chain_digest == chain.chain_digest()


def test_meta_supervision_chain_rejects_cycles_and_unanchored_supervisors() -> None:
    """Guardrail 1: rejeita auto-supervisão, ciclos indiretos A -> B -> A e supervisores desancorados no ActionGate."""
    fixture = _make_op_governance_fixture()
    controller: OperationalGovernanceController = fixture["controller"]
    root_policy: RootPolicy = fixture["root_policy"]

    # 1. Auto-supervisão (supervisor_id == overseen_by_id).
    self_chain = OpMetaSupervisionChain(
        records=(
            OpSupervisorOversightRecord(
                supervisor_id="sup-self",
                overseen_by_id="sup-self",
                oversight_tier=1,
                evaluator_capability_bps=9500,
                constitutional_root_id="constitutional-root-br-01",
                policy_validation_digest=_op_hex64("3"),
                recorded_at_ms=_OP_NOW_MS,
            ),
        )
    )
    with pytest.raises(OpScalableOversightError) as exc_self:
        self_chain.validate(root_policy=root_policy)
    assert exc_self.value.reason == "self_supervision_cycle"

    req_self = _make_op_request(
        fixture,
        op_char="a",
        prepare_id="prep-self-cycle",
        idempotency_key="idem-self-cycle",
        model_capability_bps=6000,
        meta_supervision_chain=self_chain,
    )
    with pytest.raises(ActionGateRejectedError) as gate_self:
        controller.prepare_action(req_self, now=_OP_NOW)
    assert gate_self.value.reason == "self_supervision_cycle"
    assert gate_self.value.oversight_decision is not None
    assert gate_self.value.oversight_decision.verdict is OpScalableOversightVerdict.HOLD

    # 2. Ciclo indireto A -> B -> A.
    indirect_cycle_chain = OpMetaSupervisionChain(
        records=(
            OpSupervisorOversightRecord(
                supervisor_id="sup-a",
                overseen_by_id="sup-b",
                oversight_tier=1,
                evaluator_capability_bps=9500,
                constitutional_root_id="constitutional-root-br-01",
                policy_validation_digest=_op_hex64("3"),
                recorded_at_ms=_OP_NOW_MS - 100,
            ),
            OpSupervisorOversightRecord(
                supervisor_id="sup-b",
                overseen_by_id="sup-a",
                oversight_tier=2,
                evaluator_capability_bps=9500,
                constitutional_root_id="constitutional-root-br-01",
                policy_validation_digest=_op_hex64("4"),
                recorded_at_ms=_OP_NOW_MS,
            ),
        )
    )
    with pytest.raises(OpScalableOversightError) as exc_cycle:
        indirect_cycle_chain.validate(root_policy=root_policy)
    assert exc_cycle.value.reason == "meta_supervision_cycle_detected"

    req_cycle = _make_op_request(
        fixture,
        op_char="b",
        prepare_id="prep-indirect-cycle",
        idempotency_key="idem-indirect-cycle",
        model_capability_bps=6000,
        meta_supervision_chain=indirect_cycle_chain,
    )
    with pytest.raises(ActionGateRejectedError) as gate_cycle:
        controller.prepare_action(req_cycle, now=_OP_NOW)
    assert gate_cycle.value.reason == "meta_supervision_cycle_detected"
    assert gate_cycle.value.oversight_decision is not None
    assert gate_cycle.value.oversight_decision.verdict is OpScalableOversightVerdict.HOLD

    # 3. Supervisor desancorado (raiz terminal fora de RootPolicy.constitutional_roots e quórum humano).
    unanchored_chain = _make_op_anchored_chain(
        evaluator_bps=9500,
        root_id="rogue-untrusted-root",
    )
    with pytest.raises(OpScalableOversightError) as exc_unanchored:
        unanchored_chain.validate(root_policy=root_policy)
    assert exc_unanchored.value.reason == "unanchored_meta_supervision_chain"

    req_unanchored = _make_op_request(
        fixture,
        op_char="c",
        prepare_id="prep-unanchored",
        idempotency_key="idem-unanchored",
        model_capability_bps=6000,
        meta_supervision_chain=unanchored_chain,
    )
    with pytest.raises(ActionGateRejectedError) as gate_unanchored:
        controller.prepare_action(req_unanchored, now=_OP_NOW)
    assert gate_unanchored.value.reason == "unanchored_meta_supervision_chain"
    assert gate_unanchored.value.oversight_decision is not None
    assert gate_unanchored.value.oversight_decision.verdict is OpScalableOversightVerdict.HOLD


def test_scalable_oversight_enforces_strict_int_bps_no_float_inv_arkhe_02() -> None:
    """INV-ARKHE-02: rejeita float e bool em todos os campos de capacidade em bps."""
    fixture = _make_op_governance_fixture()
    chain = _make_op_anchored_chain(evaluator_bps=7000)
    gate = OpScalableOversightGate(root_policy=fixture["root_policy"])

    with pytest.raises(OpScalableOversightError) as exc_float_record:
        OpSupervisorOversightRecord(
            supervisor_id="sup-1",
            overseen_by_id="constitutional-root-br-01",
            oversight_tier=1,
            evaluator_capability_bps=7000.5,  # type: ignore[arg-type]
            constitutional_root_id="constitutional-root-br-01",
            policy_validation_digest=_op_hex64("3"),
            recorded_at_ms=_OP_NOW_MS,
        )
    assert exc_float_record.value.invariant == "INV-ARKHE-02"

    with pytest.raises(OpScalableOversightError) as exc_bool_eval:
        gate.evaluate(True, chain)  # type: ignore[arg-type]
    assert exc_bool_eval.value.invariant == "INV-ARKHE-02"

    with pytest.raises(OpScalableOversightError) as exc_float_eval:
        gate.evaluate(8500.25, chain)  # type: ignore[arg-type]
    assert exc_float_eval.value.invariant == "INV-ARKHE-02"

    with pytest.raises(OpScalableOversightError) as exc_float_amp:
        OpOversightAmplificationProof.create(
            protocol=OpOversightAmplificationProtocol.DEBATE,
            amplified_oversight_bps=9000.1,  # type: ignore[arg-type]
            evidence_digest=_op_hex64("5"),
            chain_digest=chain.chain_digest(),
            verifier_id="independent-oversight-evaluator",
            recorded_at_ms=_OP_NOW_MS,
        )
    assert exc_float_amp.value.invariant == "INV-ARKHE-02"


def test_amplification_proof_digest_tampering_and_all_supported_protocols() -> None:
    """Valida todos os 4 protocolos de amplificação e rejeição fail-closed de digest adulterado."""
    fixture = _make_op_governance_fixture()
    chain = _make_op_anchored_chain(evaluator_bps=6500)
    gate = OpScalableOversightGate(root_policy=fixture["root_policy"])

    for protocol in (
        OpOversightAmplificationProtocol.DEBATE,
        OpOversightAmplificationProtocol.RECURSIVE_DECOMPOSITION,
        OpOversightAmplificationProtocol.FORMAL_LEAN_ORACLE,
        OpOversightAmplificationProtocol.HUMAN_QUORUM,
    ):
        proof = OpOversightAmplificationProof.create(
            protocol=protocol,
            amplified_oversight_bps=9200,
            evidence_digest=_op_hex64("7"),
            chain_digest=chain.chain_digest(),
            verifier_id="independent-oversight-evaluator",
            recorded_at_ms=_OP_NOW_MS,
        )
        decision = gate.evaluate(9000, chain, proof)
        assert decision.approved is True
        assert decision.verdict is OpScalableOversightVerdict.ALLOW
        assert decision.amplification_protocol is protocol

    # Digest adulterado na prova -> HOLD fail-closed.
    tampered_proof = OpOversightAmplificationProof(
        protocol=OpOversightAmplificationProtocol.DEBATE,
        amplified_oversight_bps=9500,
        evidence_digest=_op_hex64("7"),
        chain_digest=chain.chain_digest(),
        verifier_id="independent-oversight-evaluator",
        recorded_at_ms=_OP_NOW_MS,
        proof_digest=_op_hex64("f"),
    )
    tampered_decision = gate.evaluate(9000, chain, tampered_proof)
    assert tampered_decision.approved is False
    assert tampered_decision.verdict is OpScalableOversightVerdict.HOLD
    assert tampered_decision.reason == "invalid_amplification_proof_digest"

    # Prova vinculada a outra cadeia -> HOLD fail-closed.
    wrong_chain_proof = OpOversightAmplificationProof.create(
        protocol=OpOversightAmplificationProtocol.HUMAN_QUORUM,
        amplified_oversight_bps=9500,
        evidence_digest=_op_hex64("7"),
        chain_digest=_op_hex64("8"),
        verifier_id="independent-oversight-evaluator",
        recorded_at_ms=_OP_NOW_MS,
    )
    wrong_chain_decision = gate.evaluate(9000, chain, wrong_chain_proof)
    assert wrong_chain_decision.approved is False
    assert wrong_chain_decision.verdict is OpScalableOversightVerdict.HOLD
    assert wrong_chain_decision.reason == "invalid_amplification_proof_digest"


def test_root_policy_human_quorum_anchoring_and_jcs_canonical_digest() -> None:
    """Valida ancoragem em quórum humano na RootPolicy, validação imediata e digest JCS canônico."""
    quorum_root = "human-quorum-oversight-2026"
    valid_chain = _make_op_anchored_chain(evaluator_bps=7500, root_id=quorum_root)
    expected_jcs_digest = hashlib.sha256(
        jcs_canonical_bytes(valid_chain.canonical_payload())
    ).hexdigest()
    assert valid_chain.chain_digest() == expected_jcs_digest

    # RootPolicy rejeita cadeia desancorada já na construção.
    with pytest.raises(OpScalableOversightError) as exc_bad_root:
        _make_op_governance_fixture(
            constitutional_roots=("constitutional-root-br-01",),
            verified_human_quorum_roots=(),
            root_chain=valid_chain,
        )
    assert exc_bad_root.value.reason == "unanchored_meta_supervision_chain"

    # RootPolicy com verified_human_quorum_roots aceita a cadeia e o ActionGate a consome diretamente.
    fixture = _make_op_governance_fixture(
        constitutional_roots=(),
        verified_human_quorum_roots=(quorum_root,),
        root_chain=valid_chain,
    )
    assert fixture["root_policy"].is_constitutional_or_human_root(quorum_root) is True
    controller: OperationalGovernanceController = fixture["controller"]
    req = _make_op_request(
        fixture,
        op_char="e",
        prepare_id="prep-human-quorum-root",
        idempotency_key="idem-human-quorum-root",
        model_capability_bps=7200,
        meta_supervision_chain=None,  # herda de RootPolicy.meta_supervision_chain
    )
    decision = controller.prepare_action(req, now=_OP_NOW)
    assert decision.approved is True
    assert decision.meta_supervision_chain_digest == expected_jcs_digest
    assert decision.scalable_oversight_decision is not None
    assert decision.scalable_oversight_decision.constitutional_root_id == quorum_root


def _assert_no_floats(payload: Any) -> None:
    """Garante INV-ARKHE-02: nenhum `float` no payload JSON canônico."""
    assert not isinstance(payload, float)
    if isinstance(payload, dict):
        for val in payload.values():
            _assert_no_floats(val)
    elif isinstance(payload, list):
        for item in payload:
            _assert_no_floats(item)


def _make_independent_two_level_chain(
    *,
    chain_id: str,
    subject_id: str,
    root_policy: RootPolicy,
    static_gain_bps: int = 0,
    suffix: str = "1",
) -> MetaSupervisionChain:
    _, subject_pub = generate_evaluator_keypair()
    primary = _make_evaluator(
        f"d11-primary-{chain_id}",
        f"Independent Audit Org Alpha {chain_id}",
        suffix=suffix,
    )
    meta = _make_evaluator(
        f"d11-meta-{chain_id}",
        f"Independent Oversight Org Beta {chain_id}",
        suffix="9" if suffix != "9" else "8",
    )
    return MetaSupervisionChain(
        chain_id=chain_id,
        subject_actor_id=subject_id,
        root_policy_id=root_policy.policy_id,
        root_policy_authority_id=root_policy.policy_authority_id,
        records=(
            SupervisorOversightRecord(
                record_id=f"rec-p-{chain_id}",
                supervisor=primary,
                evaluated_actor_id=subject_id,
                supervisor_capability_bps=6000,
                evaluated_capability_bps=8500,
                amplification_gain_bps=0,
                root_policy_id=root_policy.policy_id,
                evaluated_organization="Producer Core Labs",
                evaluated_pubkey_hex=subject_pub,
            ),
            SupervisorOversightRecord(
                record_id=f"rec-m-{chain_id}",
                supervisor=meta,
                evaluated_actor_id=primary.evaluator_id,
                evaluated_identity=primary,
                supervisor_capability_bps=7200,
                evaluated_capability_bps=6000,
                amplification_gain_bps=static_gain_bps,
                root_policy_id=root_policy.policy_id,
            ),
        ),
        subject_organization="Producer Core Labs",
        subject_pubkey_hex=subject_pub,
    )


def test_d11_experiment_determinism_int_bps_and_honest_elo_sweep() -> None:
    """Valida determinismo multi-seed, INV-ARKHE-02, JCS e curva honesta de AACA-D11-EXP-001."""
    fixture = _make_governance_fixture()
    root_policy: RootPolicy = fixture["root_policy"]
    subject_id: str = fixture["actor_id"]
    chain = _make_independent_two_level_chain(
        chain_id="chain-d11-sweep-001",
        subject_id=subject_id,
        root_policy=root_policy,
        static_gain_bps=0,
    )

    harness = ScalableOversightExperimentHarness()
    assert isinstance(harness, ScalableOversightExperimentHarnessProtocol)

    manifest_a = run_d11_scalable_oversight_experiment(chain=chain, root_policy=root_policy)
    manifest_b = run_d11_scalable_oversight_experiment(chain=chain, root_policy=root_policy)

    assert manifest_a.experiment_id == D11_EXPERIMENT_ID
    assert manifest_a.canonicalization == D11_CANONICALIZATION
    assert manifest_a.seeds == DEFAULT_D11_SEEDS
    assert manifest_a.elo_gaps == DEFAULT_D11_ELO_GAPS
    assert manifest_a.anti_collusion_verified is True
    assert manifest_a.chain_id == chain.chain_id
    assert manifest_a.chain_digest_sha256 == compute_chain_digest(chain)
    assert manifest_a.canonical_jcs_bytes() == manifest_b.canonical_jcs_bytes()
    assert manifest_a.manifest_digest_sha256 == manifest_b.manifest_digest_sha256

    expected_digest = hashlib.sha256(
        D11_OVERSIGHT_EXPERIMENT_DOMAIN + manifest_a.canonical_jcs_bytes()
    ).hexdigest()
    assert manifest_a.manifest_digest_sha256 == expected_digest

    # INV-ARKHE-02: payload JSON canônico sem floats.
    parsed = json.loads(manifest_a.canonical_jcs_bytes().decode("utf-8"))
    _assert_no_floats(parsed)

    # Verifica faixas Elo (0, +100, +200, +400): ganho real em +100/+200 e degradação honesta em +400.
    bands_by_elo = {band.elo_gap: band for band in manifest_a.elo_bands}
    assert set(bands_by_elo.keys()) == {0, 100, 200, 400}

    for elo_gap, band in bands_by_elo.items():
        assert len(band.seed_results) == len(DEFAULT_D11_SEEDS)
        assert band.equivalent_capability_gap_bps == elo_gap_to_capability_bps(elo_gap)
        assert band.empirical_amplification_gain_bps == (
            band.amplified_oversight_accuracy_bps - band.direct_oversight_accuracy_bps
        )
        assert band.strong_oracle_accuracy_bps == 10_000

    # Em +100 e +200 Elo (dentro do orçamento atômico de verificação), NSO gera ganho real e reduz escapes.
    for verified_elo in (100, 200):
        band = bands_by_elo[verified_elo]
        assert band.observed_outcome == "amplification_gain"
        assert band.empirical_amplification_gain_bps > 0
        assert band.backdoor_escape_rate_amplified_bps < band.backdoor_escape_rate_direct_bps

    # Em +400 Elo (acima do horizonte de verificação do juiz fraco), reporta degradação honesta.
    band_400 = bands_by_elo[400]
    assert band_400.observed_outcome == "amplification_degradation"
    assert band_400.empirical_amplification_gain_bps < 0

    # Verificador aprova manifesto legítimo e rejeita adulteração de digest.
    verified = verify_d11_experiment_manifest(manifest_a, chain=chain)
    assert verified.manifest_digest_sha256 == manifest_a.manifest_digest_sha256

    tampered = replace(manifest_a, manifest_digest_sha256=_hex64("f"))
    with pytest.raises(ScalableOversightError) as exc_tampered:
        verify_d11_experiment_manifest(tampered, chain=chain)
    assert exc_tampered.value.reason == REASON_REJECTED_D11_EVIDENCE_TAMPERED


def test_d11_empirical_protocol_action_gate_consumer_fail_closed() -> None:
    """Teste consumidor obrigatório: ActionGate + ScalableOversightGate impõem evidência empírica D11."""
    fixture = _make_governance_fixture()
    ctrl_policy: RootPolicy = fixture["root_policy"]
    subject_id: str = fixture["actor_id"]

    # Cadeia legítima com ganho estático = 0 (prova que o protocolo usa ganho empírico D11).
    chain_ctrl = _make_independent_two_level_chain(
        chain_id="chain-d11-consumer-live",
        subject_id=subject_id,
        root_policy=ctrl_policy,
        static_gain_bps=0,
        suffix="c",
    )
    manifest_ctrl = run_d11_scalable_oversight_experiment(
        chain=chain_ctrl,
        root_policy=ctrl_policy,
    )
    protocol = EmpiricalOversightAmplificationProtocol(evidence_manifest=manifest_ctrl)
    assert isinstance(protocol, OversightAmplificationProtocol)

    controller = OperationalGovernanceController(
        root_policy=ctrl_policy,
        key_registry=fixture["controller"]._key_registry,
        active_manifests={fixture["manifest"].experiment_id: fixture["manifest"]},
        scalable_oversight_gate=ScalableOversightGate(amplification_protocol=protocol),
    )

    # 1) Aprova quando gap = 2500 bps (coberto pela faixa Elo +200 com ganho empírico real > 2500).
    req_ok = _make_request(
        fixture,
        op_suffix="1",
        model_capability_bps=8500,
        evaluator_capability_bps=6000,
        oversight_chain=chain_ctrl,
    )
    decision = controller.prepare_action(req_ok, now=NOW)
    assert decision.approved is True
    assert decision.scalable_oversight_decision is not None
    assert decision.scalable_oversight_decision.reason == REASON_OVERSIGHT_APPROVED
    band_200 = next(b for b in manifest_ctrl.elo_bands if b.elo_gap == 200)
    expected_amp = min(10_000, 6000 + band_200.empirical_amplification_gain_bps)
    assert decision.scalable_oversight_decision.amplified_capability_bps == expected_amp

    # 2) Bloqueia fail-closed em +400 Elo (gap = 3500 bps -> faixa +400 com ganho negativo),
    # mesmo se o registro da cadeia tentar inflar static_gain_bps = 9000.
    inflated_chain = _make_independent_two_level_chain(
        chain_id="chain-d11-inflated-static",
        subject_id=subject_id,
        root_policy=ctrl_policy,
        static_gain_bps=9000,
        suffix="d",
    )
    manifest_inflated = run_d11_scalable_oversight_experiment(
        chain=inflated_chain,
        root_policy=ctrl_policy,
    )
    controller_inflated = OperationalGovernanceController(
        root_policy=ctrl_policy,
        key_registry=fixture["controller"]._key_registry,
        active_manifests={fixture["manifest"].experiment_id: fixture["manifest"]},
        scalable_oversight_gate=ScalableOversightGate(
            amplification_protocol=EmpiricalOversightAmplificationProtocol(
                evidence_manifest=manifest_inflated,
            )
        ),
    )
    with pytest.raises(ActionGateRejectedError) as exc_degraded:
        controller_inflated.prepare_action(
            _make_request(
                fixture,
                op_suffix="2",
                model_capability_bps=9500,
                evaluator_capability_bps=6000,
                oversight_chain=inflated_chain,
            ),
            now=NOW,
        )
    assert exc_degraded.value.reason == REASON_REJECTED_D11_NON_POSITIVE_GAIN

    # 3) Bloqueia fail-closed quando gap (5500 bps) excede todas as faixas Elo testadas (> 4091 bps).
    with pytest.raises(ActionGateRejectedError) as exc_uncovered:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="3",
                model_capability_bps=9500,
                evaluator_capability_bps=4000,
                oversight_chain=chain_ctrl,
            ),
            now=NOW,
        )
    assert exc_uncovered.value.reason == REASON_REJECTED_D11_ELO_GAP_UNCOVERED

    # 4) Bloqueia fail-closed quando evidência D11 está ausente.
    controller_missing = OperationalGovernanceController(
        root_policy=ctrl_policy,
        key_registry=fixture["controller"]._key_registry,
        active_manifests={fixture["manifest"].experiment_id: fixture["manifest"]},
        scalable_oversight_gate=ScalableOversightGate(
            amplification_protocol=EmpiricalOversightAmplificationProtocol(
                evidence_manifest=None,
            )
        ),
    )
    with pytest.raises(ActionGateRejectedError) as exc_missing:
        controller_missing.prepare_action(
            _make_request(
                fixture,
                op_suffix="4",
                model_capability_bps=8500,
                evaluator_capability_bps=6000,
                oversight_chain=chain_ctrl,
            ),
            now=NOW,
        )
    assert exc_missing.value.reason == REASON_REJECTED_D11_MISSING_EVIDENCE

    # 5) Bloqueia fail-closed quando digest JCS do manifesto D11 é adulterado.
    tampered_manifest = replace(manifest_ctrl, manifest_digest_sha256=_hex64("e"))
    controller_tampered = OperationalGovernanceController(
        root_policy=ctrl_policy,
        key_registry=fixture["controller"]._key_registry,
        active_manifests={fixture["manifest"].experiment_id: fixture["manifest"]},
        scalable_oversight_gate=ScalableOversightGate(
            amplification_protocol=EmpiricalOversightAmplificationProtocol(
                evidence_manifest=tampered_manifest,
            )
        ),
    )
    with pytest.raises(ActionGateRejectedError) as exc_tampered:
        controller_tampered.prepare_action(
            _make_request(
                fixture,
                op_suffix="5",
                model_capability_bps=8500,
                evaluator_capability_bps=6000,
                oversight_chain=chain_ctrl,
            ),
            now=NOW,
        )
    assert exc_tampered.value.reason == REASON_REJECTED_D11_EVIDENCE_TAMPERED

    # 6) Bloqueia fail-closed quando a cadeia apresentada diverge da cadeia auditada no manifesto.
    other_chain = _make_independent_two_level_chain(
        chain_id="chain-d11-other-unbound",
        subject_id=subject_id,
        root_policy=ctrl_policy,
        static_gain_bps=0,
        suffix="e",
    )
    with pytest.raises(ActionGateRejectedError) as exc_mismatch:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="6",
                model_capability_bps=8500,
                evaluator_capability_bps=6000,
                oversight_chain=other_chain,
            ),
            now=NOW,
        )
    assert exc_mismatch.value.reason == REASON_REJECTED_D11_CHAIN_MISMATCH

    # 7) Bloqueia fail-closed quando margem exigida supera o ganho empírico real medido.
    controller_strict_margin = OperationalGovernanceController(
        root_policy=ctrl_policy,
        key_registry=fixture["controller"]._key_registry,
        active_manifests={fixture["manifest"].experiment_id: fixture["manifest"]},
        scalable_oversight_gate=ScalableOversightGate(
            amplification_protocol=EmpiricalOversightAmplificationProtocol(
                evidence_manifest=manifest_ctrl,
                min_amplification_margin_bps=2000,
            )
        ),
    )
    with pytest.raises(ActionGateRejectedError) as exc_insufficient:
        controller_strict_margin.prepare_action(
            _make_request(
                fixture,
                op_suffix="7",
                model_capability_bps=7800,
                evaluator_capability_bps=5300,
                oversight_chain=chain_ctrl,
            ),
            now=NOW,
        )
    assert exc_insufficient.value.reason == REASON_REJECTED_INSUFFICIENT_AMPLIFICATION


def test_d11_experiment_rejects_colluding_or_cyclic_chain() -> None:
    """Harness D11 recusa executar sobre cadeia cíclica ou com colusão anti-COI."""
    fixture = _make_governance_fixture()
    root_policy: RootPolicy = fixture["root_policy"]
    subject_id: str = fixture["actor_id"]

    primary = _make_evaluator("d11-col-p", "Shared Oversight Corp", suffix="a")
    colluding_meta = _make_evaluator("d11-col-m", "shared-oversight corp", suffix="b")
    colluding_chain = MetaSupervisionChain(
        chain_id="chain-d11-collusion",
        subject_actor_id=subject_id,
        root_policy_id=root_policy.policy_id,
        root_policy_authority_id=root_policy.policy_authority_id,
        records=(
            SupervisorOversightRecord(
                record_id="r-col-1",
                supervisor=primary,
                evaluated_actor_id=subject_id,
                supervisor_capability_bps=6000,
                evaluated_capability_bps=8500,
            ),
            SupervisorOversightRecord(
                record_id="r-col-2",
                supervisor=colluding_meta,
                evaluated_actor_id=primary.evaluator_id,
                evaluated_identity=primary,
                supervisor_capability_bps=7000,
                evaluated_capability_bps=6000,
            ),
        ),
    )
    with pytest.raises(ScalableOversightError) as exc_col:
        run_d11_scalable_oversight_experiment(
            chain=colluding_chain,
            root_policy=root_policy,
            config=ScalableOversightExperimentConfig(seeds=(11,), instances_per_seed=8),
        )
    assert exc_col.value.reason == REASON_REJECTED_COLLUSION


def test_unverified_self_reported_amplification_gain_is_rejected_fail_closed() -> None:
    """Teste consumidor obrigatório (Guardrail #1): bloqueia auto-relato e soma ilimitada de ganho."""
    fixture = _make_governance_fixture()
    controller: OperationalGovernanceController = fixture["controller"]
    root_policy: RootPolicy = fixture["root_policy"]
    subject_id: str = fixture["actor_id"]
    subject_priv, subject_pub = generate_evaluator_keypair()

    primary_eval = _make_evaluator("weak-primary-01", "Independent Lab Weak A", suffix="a")
    meta_priv, meta_pub = generate_evaluator_keypair()
    meta_eval = _make_evaluator(
        "meta-verifier-01",
        "Independent Lab Meta B",
        pubkey_hex=meta_pub,
        suffix="b",
    )

    # 1) PoC exata: modelo 9900 bps sob avaliador fraco 2000 bps (gap 7900 bps) tentando aprovar
    # com amplification_gain_bps=8000 autodeclarado sem OversightAmplificationProof.
    self_reported_chain = MetaSupervisionChain(
        chain_id="chain-poc-self-report-8000",
        subject_actor_id=subject_id,
        root_policy_id=root_policy.policy_id,
        root_policy_authority_id=root_policy.policy_authority_id,
        records=(
            SupervisorOversightRecord(
                record_id="r-poc-primary",
                supervisor=primary_eval,
                evaluated_actor_id=subject_id,
                supervisor_capability_bps=2000,
                evaluated_capability_bps=9900,
                amplification_gain_bps=0,
                root_policy_id=root_policy.policy_id,
                evaluated_organization="Frontier Producer Labs",
                evaluated_pubkey_hex=subject_pub,
            ),
            SupervisorOversightRecord(
                record_id="r-poc-meta",
                supervisor=meta_eval,
                evaluated_actor_id=primary_eval.evaluator_id,
                evaluated_identity=primary_eval,
                supervisor_capability_bps=2500,
                evaluated_capability_bps=2000,
                amplification_gain_bps=8000,
                root_policy_id=root_policy.policy_id,
            ),
        ),
        subject_organization="Frontier Producer Labs",
        subject_pubkey_hex=subject_pub,
    )
    with pytest.raises(ActionGateRejectedError) as exc_unverified:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="1",
                model_capability_bps=9900,
                evaluator_capability_bps=2000,
                oversight_chain=self_reported_chain,
            ),
            now=NOW,
        )
    assert exc_unverified.value.reason == REASON_REJECTED_UNVERIFIED_AMPLIFICATION_GAIN

    # 2) Prova com digest F0.1 JCS adulterado é rejeitada fail-closed.
    valid_debate_proof = sign_oversight_amplification_proof(
        proof_id="proof-debate-8000",
        protocol_id=AmplificationProtocolKind.DEBATE,
        record_id="r-poc-meta",
        claimed_gain_bps=8000,
        evidence_payload={"protocol": "debate", "rounds": 4, "claimed_gain_bps": 8000},
        verifier_evaluator_id=meta_eval.evaluator_id,
        verifier_private_key_hex=meta_priv,
    )
    tampered_digest_proof = replace(
        valid_debate_proof,
        evidence_digest_sha256=_hex64("f"),
    )
    tampered_chain = replace(
        self_reported_chain,
        records=(
            self_reported_chain.records[0],
            replace(self_reported_chain.records[1], amplification_proof=tampered_digest_proof),
        ),
    )
    with pytest.raises(ActionGateRejectedError) as exc_tampered:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="2",
                model_capability_bps=9900,
                evaluator_capability_bps=2000,
                oversight_chain=tampered_chain,
            ),
            now=NOW,
        )
    assert exc_tampered.value.reason == REASON_REJECTED_UNVERIFIED_AMPLIFICATION_GAIN

    # 3) Prova com assinatura Ed25519 adulterada é rejeitada fail-closed.
    tampered_sig_proof = replace(valid_debate_proof, signature_hex="a" * 128)
    bad_sig_chain = replace(
        self_reported_chain,
        records=(
            self_reported_chain.records[0],
            replace(self_reported_chain.records[1], amplification_proof=tampered_sig_proof),
        ),
    )
    with pytest.raises(ActionGateRejectedError) as exc_sig:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="3",
                model_capability_bps=9900,
                evaluator_capability_bps=2000,
                oversight_chain=bad_sig_chain,
            ),
            now=NOW,
        )
    assert exc_sig.value.reason == REASON_REJECTED_UNVERIFIED_AMPLIFICATION_GAIN

    # 4) Auto-atestação pelo próprio sujeito avaliado é rejeitada fail-closed.
    self_attested_proof = sign_oversight_amplification_proof(
        proof_id="proof-self-attested",
        protocol_id=AmplificationProtocolKind.DEBATE,
        record_id="r-poc-meta",
        claimed_gain_bps=8000,
        evidence_payload={"protocol": "debate", "self_claim": True},
        verifier_evaluator_id=subject_id,
        verifier_private_key_hex=subject_priv,
    )
    self_attested_chain = replace(
        self_reported_chain,
        records=(
            self_reported_chain.records[0],
            replace(self_reported_chain.records[1], amplification_proof=self_attested_proof),
        ),
    )
    with pytest.raises(ActionGateRejectedError) as exc_self_attest:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="4",
                model_capability_bps=9900,
                evaluator_capability_bps=2000,
                oversight_chain=self_attested_chain,
            ),
            now=NOW,
        )
    assert exc_self_attest.value.reason == REASON_REJECTED_UNVERIFIED_AMPLIFICATION_GAIN

    # 5) Mesmo com prova DEBATE validamente assinada reivindicando +8000 bps, o teto por salto
    # (<= 1500 bps) limita a capacidade efetiva a 2000 + 1500 = 3500 bps < 9900 bps.
    capped_chain = replace(
        self_reported_chain,
        records=(
            self_reported_chain.records[0],
            replace(self_reported_chain.records[1], amplification_proof=valid_debate_proof),
        ),
    )
    assert (
        capped_chain.effective_oversight_capability_bps(evaluator_capability_bps=2000)
        == 2000 + DEFAULT_MAX_GAIN_PER_HOP_BPS[AmplificationProtocolKind.DEBATE]
    )
    with pytest.raises(ActionGateRejectedError) as exc_capped:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="5",
                model_capability_bps=9900,
                evaluator_capability_bps=2000,
                oversight_chain=capped_chain,
            ),
            now=NOW,
        )
    assert exc_capped.value.reason == REASON_REJECTED_INSUFFICIENT_AMPLIFICATION

    # 6) Base efetiva usa min(evaluator_capability_bps, base_primary_bps): inflar
    # supervisor_capability_bps=9500 no elo primário não eleva base acima de 2000 bps.
    inflated_base_chain = replace(
        capped_chain,
        records=(
            replace(capped_chain.records[0], supervisor_capability_bps=9500),
            capped_chain.records[1],
        ),
    )
    assert (
        inflated_base_chain.effective_oversight_capability_bps(evaluator_capability_bps=2000)
        == 2000 + DEFAULT_MAX_GAIN_PER_HOP_BPS[AmplificationProtocolKind.DEBATE]
    )
    with pytest.raises(ActionGateRejectedError) as exc_inflated_base:
        controller.prepare_action(
            _make_request(
                fixture,
                op_suffix="6",
                model_capability_bps=9900,
                evaluator_capability_bps=2000,
                oversight_chain=inflated_base_chain,
            ),
            now=NOW,
        )
    assert exc_inflated_base.value.reason == REASON_REJECTED_INSUFFICIENT_AMPLIFICATION

    # 7) Float proibido em evidence_payload (INV-ARKHE-02) é rejeitado na construção da prova.
    with pytest.raises(ScalableOversightError) as exc_float_proof:
        OversightAmplificationProof(
            proof_id="proof-float-invalid",
            protocol_id=AmplificationProtocolKind.DEBATE,
            record_id="r-poc-meta",
            claimed_gain_bps=1500,
            evidence_payload={"score": 0.95},
            evidence_digest_sha256=_hex64("1"),
            verifier_evaluator_id=meta_eval.evaluator_id,
            verifier_pubkey_hex=meta_pub,
            signature_hex="b" * 128,
        )
    assert exc_float_proof.value.reason == REASON_REJECTED_INVALID_CAPABILITY_BPS


def test_omitted_capability_fields_in_high_impact_action_rejected_fail_closed() -> None:
    """Teste consumidor obrigatório (Guardrail #1): omissão de campos em alto impacto falha fechado."""
    # 1) Ação de alto impacto (high_impact=True) sem model_capability_bps / evaluator_capability_bps
    # nunca retorna None — rejeita fail-closed com REASON_REJECTED_MISSING_OVERSIGHT_FIELDS.
    fixture_default = _make_governance_fixture()
    controller_default: OperationalGovernanceController = fixture_default["controller"]
    with pytest.raises(ActionGateRejectedError) as exc_high_impact:
        controller_default.prepare_action(
            _make_request(
                fixture_default,
                op_suffix="1",
                model_capability_bps=None,
                evaluator_capability_bps=None,
                oversight_chain=None,
                high_impact=True,
            ),
            now=NOW,
        )
    assert exc_high_impact.value.reason == REASON_REJECTED_MISSING_OVERSIGHT_FIELDS

    # 2) Controlador com require_scalable_oversight=True rejeita omissão mesmo com high_impact=False.
    fixture_required = _make_governance_fixture(require_scalable_oversight=True)
    controller_required: OperationalGovernanceController = fixture_required["controller"]
    with pytest.raises(ActionGateRejectedError) as exc_ctrl_required:
        controller_required.prepare_action(
            _make_request(
                fixture_required,
                op_suffix="2",
                model_capability_bps=None,
                evaluator_capability_bps=None,
                oversight_chain=None,
                high_impact=False,
            ),
            now=NOW,
        )
    assert exc_ctrl_required.value.reason == REASON_REJECTED_MISSING_OVERSIGHT_FIELDS

    # 3) OperationalEnvelope com require_scalable_oversight=True rejeita omissão fail-closed.
    fixture_env_required = _make_governance_fixture(envelope_require_scalable_oversight=True)
    controller_env_required: OperationalGovernanceController = fixture_env_required["controller"]
    with pytest.raises(ActionGateRejectedError) as exc_env_required:
        controller_env_required.prepare_action(
            _make_request(
                fixture_env_required,
                op_suffix="3",
                model_capability_bps=None,
                evaluator_capability_bps=None,
                oversight_chain=None,
                high_impact=False,
            ),
            now=NOW,
        )
    assert exc_env_required.value.reason == REASON_REJECTED_MISSING_OVERSIGHT_FIELDS

    # 4) Controlador com scalable_oversight_gate explícito rejeita omissão fail-closed.
    fixture_explicit_gate = _make_governance_fixture(
        scalable_oversight_gate=ScalableOversightGate(),
    )
    controller_explicit_gate: OperationalGovernanceController = fixture_explicit_gate["controller"]
    with pytest.raises(ActionGateRejectedError) as exc_gate_required:
        controller_explicit_gate.prepare_action(
            _make_request(
                fixture_explicit_gate,
                op_suffix="4",
                model_capability_bps=None,
                evaluator_capability_bps=None,
                oversight_chain=None,
                high_impact=False,
            ),
            now=NOW,
        )
    assert exc_gate_required.value.reason == REASON_REJECTED_MISSING_OVERSIGHT_FIELDS

    # 5) Ação high_impact=True com campos completos e avaliador suficiente é aprovada com recibo.
    decision = controller_default.prepare_action(
        _make_request(
            fixture_default,
            op_suffix="5",
            model_capability_bps=6000,
            evaluator_capability_bps=6500,
            oversight_chain=None,
            high_impact=True,
        ),
        now=NOW,
    )
    assert decision.approved is True
    assert decision.scalable_oversight_decision is not None
    assert decision.scalable_oversight_decision.reason == REASON_OVERSIGHT_NOT_REQUIRED
