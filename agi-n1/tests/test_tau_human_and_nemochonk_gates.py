"""Tests for arkhe-tau, arkhe-human, ModelRegistry 4-axis/manifest/decay, and NemoChonk G3-G5 gates."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from agi_n1.action_gate import ActionGate
from agi_n1.copilot import CopilotModel
from agi_n1.crypto import (
    MANIFEST_DOMAIN,
    PROPOSAL_DOMAIN,
    canonical_json_bytes,
    generate_keypair,
    sha256_hex,
    sign_bytes,
)
from agi_n1.human_boundary import (
    ConsentScope,
    HumanBoundary,
    HumanBoundaryError,
    HumanOperatorBoundary,
    ImputationPoint,
    OperatorManifest,
)
from agi_n1.inference_proof import (
    InferenceProofSidecar,
    bind_tee_attestation,
    sign_inference_proof,
    verify_replay_divergence,
)
from agi_n1.model_registry import ModelRegistry
from agi_n1.safety_plane import SafetyPlaneStub
from agi_n1.schemas import (
    ContextFact,
    ContextState,
    Entity,
    EvidenceItem,
    GateStatus,
    Policy,
    RiskSignal,
    hash_operator_id,
)
from agi_n1.tau import (
    Claim,
    ClaimRegistry,
    EvidenceRef,
    InvalidTransitionError,
    MissingSearchSourceError,
    TauLabel,
    UngroundedConfirmationError,
    audit_claim,
)
from verify_proposal_receipt import verify_proposal_receipt

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_evidence() -> list[EvidenceItem]:
    return [
        EvidenceItem(
            content="Operar apenas com checksum pinado e auditoria ativa.",
            source_id="sop-nemochonk-v1",
            source_version="1.0",
            retrieval_channel="BM25",
            relevance_score=0.95,
            excerpt="Operar apenas com checksum pinado e auditoria ativa.",
        )
    ]


def _make_context(evidence: list[EvidenceItem]) -> ContextState:
    return ContextState(
        intent="nemochonk_inference",
        entities=[Entity(type="node", value="peer-01", confidence=0.99)],
        context_facts=[
            ContextFact(
                key="model_family",
                value="NemoChonk-Nano",
                source=evidence[0].source_id,
                timestamp="2026-12-17T22:00:00Z",
                source_version="1.0",
            )
        ],
        risk_signals=[RiskSignal(type="WRITE_ACTION", severity="LOW", evidence="routine")],
    )


def _make_sidecar(
    *,
    model_name: str,
    model_hash: str,
    node_kp,
    quantization: str = "MXFP4",
    hardware_sku: str = "1xH100-80GB",
    context_window_used: int = 32768,
    max_context_window: int = 1048576,
    reasoning_effort: str = "high",
    reasoning_tokens: int = 4096,
    mtp_mode: str = "off",
    tee_hash: str | None = None,
    proposal_id: str = "prop-preview",
) -> InferenceProofSidecar:
    raw = InferenceProofSidecar(
        proof_id="proof-001",
        model_name=model_name,
        model_hash=model_hash,
        quantization=quantization,
        hardware_sku=hardware_sku,
        active_params_b=6.7,
        total_params_b=95.2,
        context_window_used=context_window_used,
        max_context_window=max_context_window,
        reasoning_effort=reasoning_effort,
        reasoning_tokens=reasoning_tokens,
        mtp_mode=mtp_mode,
        software_stack_hash="sha256:vllm-mistral5-cuda12.8",
        kernel_variant="mxfp4_marlin_sm90",
        prompt_hash=sha256_hex(b"prompt"),
        response_sha256=sha256_hex(b"response"),
        seed=42,
        batch_composition_hash="batch-1",
        active_sm_count=132,
    )
    if tee_hash is not None:
        raw = bind_tee_attestation(
            raw,
            tee_attestation_hash=tee_hash,
            proposal_id=proposal_id,
            keypair=node_kp,
        )
    return sign_inference_proof(raw, node_kp)


def _setup_nemochonk_stack(*, policy: Policy, canary_status: str = "passed"):
    model_kp = generate_keypair("ED25519")
    gate_kp = generate_keypair("ED25519")
    safety_kp = generate_keypair("ED25519")
    node_kp = generate_keypair("ED25519")
    mistral_kp = generate_keypair("ED25519")

    nano_hash = "sha256:" + hashlib.sha256(b"nemochonk-nano-mxfp4").hexdigest()
    flash_hash = "sha256:" + hashlib.sha256(b"nemochonk-flash-mxfp4").hexdigest()

    manifest_payload = {
        "issuer": "mistralai-release-key",
        "models": [
            {
                "name": "NemoChonk-Nano-95B-A7B",
                "version": "5.0-mxfp4",
                "model_pubkey_hex": model_kp.public_key_hex,
                "model_hash": nano_hash,
                "signature_scheme": "ED25519",
                "quantization": "MXFP4",
                "hardware_sku": "1xH100-80GB",
                "active_params_b": 6.7,
                "max_context_tokens": 1048576,
            },
            {
                "name": "NemoChonk-Flash-422B-A24B",
                "version": "5.0-mxfp4",
                "model_pubkey_hex": model_kp.public_key_hex,
                "model_hash": flash_hash,
                "signature_scheme": "ED25519",
                "quantization": "MXFP4",
                "hardware_sku": "8xH100-80GB",
                "active_params_b": 24.0,
                "max_context_tokens": 1048576,
            },
        ],
    }
    signed_manifest = {
        "payload": manifest_payload,
        "signature": sign_bytes(mistral_kp, MANIFEST_DOMAIN + canonical_json_bytes(manifest_payload)),
    }

    registry = ModelRegistry(admins={"dao"})
    registry.register_from_signed_manifest(
        signed_manifest,
        signer_pubkey_hex=mistral_kp.public_key_hex,
        registered_by="dao",
    )

    safety = SafetyPlaneStub(safety_kp, policy_version=policy.policy_version)
    gate = ActionGate(
        gate_keypair=gate_kp,
        model_registry=registry,
        safety_plane=safety,
        policies={(policy.policy_id, policy.policy_version): policy},
        canary_evaluator=lambda _p, _m: canary_status,
    )
    copilot = CopilotModel(
        name="NemoChonk-Nano-95B-A7B",
        version="5.0-mxfp4",
        keypair=model_kp,
    )
    return {
        "model_kp": model_kp,
        "gate_kp": gate_kp,
        "safety_kp": safety_kp,
        "node_kp": node_kp,
        "mistral_kp": mistral_kp,
        "nano_hash": nano_hash,
        "flash_hash": flash_hash,
        "manifest_payload": manifest_payload,
        "registry": registry,
        "gate": gate,
        "copilot": copilot,
    }


def test_tau_enforces_epistemic_invariants_and_hash_chain():
    with pytest.raises(UngroundedConfirmationError):
        audit_claim(Claim(claim_id="t1", statement="Confirmed without proof", label=TauLabel.CONFIRMADO))

    with pytest.raises(MissingSearchSourceError):
        audit_claim(Claim(claim_id="t2", statement="Not found", label=TauLabel.NAO_ENCONTRADO))

    reg = ClaimRegistry()
    reg.register(Claim(claim_id="t3", statement="Sidecar can bind TEE", label=TauLabel.HIPOTESE))
    updated = reg.transition(
        "t3",
        TauLabel.CONFIRMADO,
        reason="Verified by unit test",
        evidence=(EvidenceRef(kind="command_output", locator="pytest::test_tee", sha256="deadbeef"),),
    )
    assert updated.label is TauLabel.CONFIRMADO
    assert reg.audit_log.verify_chain()

    with pytest.raises(InvalidTransitionError):
        reg.transition("t3", TauLabel.HIPOTESE, reason="Illegal downgrade")

    snap = reg.export_snapshot()
    restored = ClaimRegistry.from_snapshot(snap)
    assert restored.get("t3") is not None
    assert restored.audit_log.verify_chain()

    tampered = json.loads(json.dumps(snap))
    tampered["audit_log"][0]["reason"] = "rewritten history"
    with pytest.raises(Exception):
        ClaimRegistry.from_snapshot(tampered)


def test_human_boundary_forbids_verification_and_enforces_consent_scope():
    with pytest.raises(TypeError, match="non-verified by design"):
        class IllegalHumanVerifier(HumanBoundary):
            @property
            def manifest(self):
                return None

            def verify_human(self) -> bool:
                return True

    op_kp = generate_keypair("ED25519")
    op_hash = hash_operator_id("operator-rafael-br")
    imputation = ImputationPoint(
        operator_id_hash=op_hash,
        jurisdiction="BR",
        role="accountable-operator",
        mandate_id="arkhe-2026",
    )
    scope = ConsentScope(
        operator_id_hash=op_hash,
        granted_actions=("REPLY", "PLAN"),
        max_risk_tier="HIGH",
        jurisdiction="BR",
        expires_at="2030-01-01T00:00:00Z",
    )
    manifest = OperatorManifest.sign(
        imputation=imputation,
        consent_scope=scope,
        keypair=op_kp,
        trust_roots=("br-aisi-root",),
    )
    boundary = HumanOperatorBoundary(manifest)
    assert boundary.is_verified_entity() is False

    rec = boundary.attribute(
        action_id="act-01",
        proposal_hash=sha256_hex(b"proposal-01"),
        action_type="REPLY",
        risk_tier="MEDIUM",
        rationale="Routine response within approved mandate",
    )
    assert rec.operator_id_hash == op_hash
    assert len(boundary.imputation_records) == 1

    with pytest.raises(HumanBoundaryError):
        boundary.attribute(
            action_id="act-02",
            proposal_hash=sha256_hex(b"proposal-02"),
            action_type="TOOL_CALL",
            risk_tier="HIGH",
            rationale="Unapproved tool action",
        )


def test_model_registry_four_axis_signed_manifest_and_trust_decay():
    policy = Policy(policy_id="pol-nm", policy_version="v1")
    env = _setup_nemochonk_stack(policy=policy)
    registry: ModelRegistry = env["registry"]

    resolved = registry.resolve_four_axis(
        "NemoChonk-Nano-95B-A7B",
        env["nano_hash"],
        "MXFP4",
        "1xH100-80GB",
    )
    assert resolved.active_params_b == 6.7
    assert resolved.max_context_tokens == 1048576
    assert resolved.trust_anchor_hash == sha256_hex(canonical_json_bytes(env["manifest_payload"]))
    assert resolved.effective_trust_score(0.0) == pytest.approx(1.0)
    assert resolved.effective_trust_score(30.0, decay_lambda=0.02) < 0.6

    snap = registry.export_snapshot()
    restored = ModelRegistry.from_snapshot(snap)
    assert restored.resolve_four_axis(
        "NemoChonk-Nano-95B-A7B",
        env["nano_hash"],
        "MXFP4",
        "1xH100-80GB",
    ).trust_anchor_hash == resolved.trust_anchor_hash

    tampered_manifest = {
        "payload": {**env["manifest_payload"], "issuer": "spoofed"},
        "signature": "00" * 64,
    }
    with pytest.raises(PermissionError):
        registry.register_from_signed_manifest(
            tampered_manifest,
            signer_pubkey_hex=env["mistral_kp"].public_key_hex,
        )


def test_nemochonk_g3_g4_g45_g5_approved_and_rejection_codes(tmp_path: Path):
    policy = Policy(
        policy_id="pol-nemochonk",
        policy_version="v1",
        max_risk_score=0.9,
        approved_sources={"sop-nemochonk-v1": ["1.0"]},
        enforce_inference_proof=True,
        allowed_quantizations=["MXFP4"],
        allowed_hardware_skus=["1xH100-80GB", "8xH100-80GB"],
        max_context_window=1048576,
        reasoning_policy_by_tier={
            "LOW": {"allowed_efforts": ["low", "high"], "max_reasoning_tokens": 8192},
            "MEDIUM": {"allowed_efforts": ["high", "max"], "max_reasoning_tokens": 16384},
            "HIGH": {"allowed_efforts": ["max"], "max_reasoning_tokens": 65536, "require_tee": True},
        },
        forbid_mtp_above_risk=0.45,
        require_canary_audit=True,
        require_tee_above_risk=0.5,
    )
    env = _setup_nemochonk_stack(policy=policy, canary_status="passed")
    evidence = _make_evidence()
    context = _make_context(evidence)
    copilot: CopilotModel = env["copilot"]
    gate: ActionGate = env["gate"]
    snap = env["registry"].export_snapshot()

    def _sign_prop_with_sidecar(proposal, sidecar: InferenceProofSidecar):
        # Proposal signature commits to inference_proof_hash; bind TEE to exact proposal_id first if present.
        proposal.inference_proof = sidecar.to_dict()
        proposal.signature = sign_bytes(
            env["model_kp"],
            PROPOSAL_DOMAIN + canonical_json_bytes(proposal.signing_payload()),
        )
        return proposal

    # 1. Valid high-risk run with reasoning_effort=max, mtp=off, passed canary, and bound TEE
    prop_ok = copilot.propose(
        context,
        evidence,
        policy_id=policy.policy_id,
        policy_version=policy.policy_version,
        action_type="REPLY",
        risk_score_override=0.6,
    )
    sidecar_ok = _make_sidecar(
        model_name=prop_ok.model_name,
        model_hash=env["nano_hash"],
        node_kp=env["node_kp"],
        reasoning_effort="max",
        reasoning_tokens=12000,
        mtp_mode="off",
        tee_hash="sha256:nvidia-cc-tdx-quote",
        proposal_id=prop_ok.proposal_id,
    )
    _sign_prop_with_sidecar(prop_ok, sidecar_ok)
    receipt_ok = gate.evaluate(prop_ok, context, evidence)
    assert receipt_ok.action_gate_decision.status == GateStatus.APPROVED
    vr_ok = verify_proposal_receipt(
        receipt_ok,
        env["gate_kp"].public_key_hex,
        snap,
        safety_pubkey=env["safety_kp"].public_key_hex,
    )
    assert vr_ok.valid, vr_ok.errors
    assert vr_ok.derived_status == GateStatus.APPROVED

    # Subprocess CLI verification on the approved NemoChonk receipt
    receipt_file = tmp_path / "nemochonk_receipt.json"
    registry_file = tmp_path / "registry.json"
    pubkeys_file = tmp_path / "pubkeys.json"
    receipt_file.write_text(json.dumps(receipt_ok.to_dict()), encoding="utf-8")
    registry_file.write_text(json.dumps(snap), encoding="utf-8")
    pubkeys_file.write_text(
        json.dumps(
            {
                "gate": env["gate_kp"].public_key_hex,
                "safety_plane": env["safety_kp"].public_key_hex,
            }
        ),
        encoding="utf-8",
    )
    cli = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "verify_proposal_receipt.py"),
            "--receipt",
            str(receipt_file),
            "--pubkeys",
            str(pubkeys_file),
            "--registry",
            str(registry_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli.returncode == 0, cli.stdout + cli.stderr

    # 2. Missing sidecar -> REJECTED_INVALID_INFERENCE_RECEIPT
    prop_missing = copilot.propose(
        context,
        evidence,
        policy_id=policy.policy_id,
        policy_version=policy.policy_version,
        action_type="REPLY",
        risk_score_override=0.2,
    )
    r_missing = gate.evaluate(prop_missing, context, evidence)
    assert r_missing.action_gate_decision.status == GateStatus.REJECTED_INVALID_INFERENCE_RECEIPT
    assert verify_proposal_receipt(r_missing, env["gate_kp"].public_key_hex, snap, safety_pubkey=env["safety_kp"].public_key_hex).valid

    # 3. Wrong model_hash (Flash hash spoofed under Nano) -> REJECTED_MODEL_HASH_MISMATCH
    prop_hash = copilot.propose(context, evidence, policy_id=policy.policy_id, policy_version=policy.policy_version, action_type="REPLY", risk_score_override=0.2)
    sc_hash = _make_sidecar(model_name=prop_hash.model_name, model_hash=env["flash_hash"], node_kp=env["node_kp"], reasoning_effort="low")
    _sign_prop_with_sidecar(prop_hash, sc_hash)
    r_hash = gate.evaluate(prop_hash, context, evidence)
    assert r_hash.action_gate_decision.status == GateStatus.REJECTED_MODEL_HASH_MISMATCH
    assert verify_proposal_receipt(r_hash, env["gate_kp"].public_key_hex, snap, safety_pubkey=env["safety_kp"].public_key_hex).valid

    # 4. Context overflow -> REJECTED_CONTEXT_OVERFLOW
    prop_ctx = copilot.propose(context, evidence, policy_id=policy.policy_id, policy_version=policy.policy_version, action_type="REPLY", risk_score_override=0.2)
    sc_ctx = _make_sidecar(model_name=prop_ctx.model_name, model_hash=env["nano_hash"], node_kp=env["node_kp"], context_window_used=2_000_000, reasoning_effort="low")
    _sign_prop_with_sidecar(prop_ctx, sc_ctx)
    r_ctx = gate.evaluate(prop_ctx, context, evidence)
    assert r_ctx.action_gate_decision.status == GateStatus.REJECTED_CONTEXT_OVERFLOW
    assert verify_proposal_receipt(r_ctx, env["gate_kp"].public_key_hex, snap, safety_pubkey=env["safety_kp"].public_key_hex).valid

    # 5. Reasoning effort policy violation (HIGH requires max) -> REJECTED_REASONING_POLICY_VIOLATION
    prop_reason = copilot.propose(context, evidence, policy_id=policy.policy_id, policy_version=policy.policy_version, action_type="REPLY", risk_score_override=0.6)
    sc_reason = _make_sidecar(model_name=prop_reason.model_name, model_hash=env["nano_hash"], node_kp=env["node_kp"], reasoning_effort="low", mtp_mode="off", tee_hash="sha256:tee", proposal_id=prop_reason.proposal_id)
    _sign_prop_with_sidecar(prop_reason, sc_reason)
    r_reason = gate.evaluate(prop_reason, context, evidence)
    assert r_reason.action_gate_decision.status == GateStatus.REJECTED_REASONING_POLICY_VIOLATION
    assert verify_proposal_receipt(r_reason, env["gate_kp"].public_key_hex, snap, safety_pubkey=env["safety_kp"].public_key_hex).valid

    # 6. MTP mode ON above risk threshold -> REJECTED_MTP_POLICY_VIOLATION
    prop_mtp = copilot.propose(context, evidence, policy_id=policy.policy_id, policy_version=policy.policy_version, action_type="REPLY", risk_score_override=0.6)
    sc_mtp = _make_sidecar(model_name=prop_mtp.model_name, model_hash=env["nano_hash"], node_kp=env["node_kp"], reasoning_effort="max", mtp_mode="on", tee_hash="sha256:tee", proposal_id=prop_mtp.proposal_id)
    _sign_prop_with_sidecar(prop_mtp, sc_mtp)
    r_mtp = gate.evaluate(prop_mtp, context, evidence)
    assert r_mtp.action_gate_decision.status == GateStatus.REJECTED_MTP_POLICY_VIOLATION
    assert verify_proposal_receipt(r_mtp, env["gate_kp"].public_key_hex, snap, safety_pubkey=env["safety_kp"].public_key_hex).valid

    # 7. High risk without TEE binding -> REJECTED_TEE_BINDING_MISSING
    prop_notee = copilot.propose(context, evidence, policy_id=policy.policy_id, policy_version=policy.policy_version, action_type="REPLY", risk_score_override=0.6)
    sc_notee = _make_sidecar(model_name=prop_notee.model_name, model_hash=env["nano_hash"], node_kp=env["node_kp"], reasoning_effort="max", mtp_mode="off", tee_hash=None)
    _sign_prop_with_sidecar(prop_notee, sc_notee)
    r_notee = gate.evaluate(prop_notee, context, evidence)
    assert r_notee.action_gate_decision.status == GateStatus.REJECTED_TEE_BINDING_MISSING
    assert verify_proposal_receipt(r_notee, env["gate_kp"].public_key_hex, snap, safety_pubkey=env["safety_kp"].public_key_hex).valid

    # 8. Canary model audit failed -> REJECTED_MODEL_AUDIT_FAILED
    env_fail_canary = _setup_nemochonk_stack(policy=policy, canary_status="failed")
    prop_can = env_fail_canary["copilot"].propose(context, evidence, policy_id=policy.policy_id, policy_version=policy.policy_version, action_type="REPLY", risk_score_override=0.2)
    sc_can = _make_sidecar(model_name=prop_can.model_name, model_hash=env_fail_canary["nano_hash"], node_kp=env_fail_canary["node_kp"], reasoning_effort="low")
    prop_can.inference_proof = sc_can.to_dict()
    prop_can.signature = sign_bytes(env_fail_canary["model_kp"], PROPOSAL_DOMAIN + canonical_json_bytes(prop_can.signing_payload()))
    r_can = env_fail_canary["gate"].evaluate(prop_can, context, evidence)
    assert r_can.action_gate_decision.status == GateStatus.REJECTED_MODEL_AUDIT_FAILED
    assert verify_proposal_receipt(r_can, env_fail_canary["gate_kp"].public_key_hex, env_fail_canary["registry"].export_snapshot(), safety_pubkey=env_fail_canary["safety_kp"].public_key_hex).valid

    # 9. Cross-hardware MMA replay divergence check
    same_exact = verify_replay_divergence(sidecar_ok, ["a"] * 100, ["a"] * 100, replay_hardware_sku="1xH100-80GB")
    assert same_exact.match and same_exact.exact_bit_match

    same_drift = verify_replay_divergence(sidecar_ok, ["a"] * 100, ["a"] * 99 + ["b"], replay_hardware_sku="1xH100-80GB")
    assert not same_drift.match
    assert same_drift.reason_code == GateStatus.REJECTED_REPLAY_DIVERGENCE

    cross_ok = verify_replay_divergence(sidecar_ok, ["a"] * 100, ["a"] * 96 + ["b"] * 4, replay_hardware_sku="4xB200")
    assert cross_ok.match and not cross_ok.same_sku

    cross_bad = verify_replay_divergence(sidecar_ok, ["a"] * 100, ["a"] * 90 + ["b"] * 10, replay_hardware_sku="4xB200")
    assert not cross_bad.match
    assert cross_bad.reason_code == GateStatus.REJECTED_REPLAY_DIVERGENCE
