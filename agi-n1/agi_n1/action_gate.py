"""Fail-closed ActionGate (G1 -> G2 -> G3 -> Seam S1/G4) and receipt sealing."""

from __future__ import annotations

import math
from typing import Any

from .crypto import (
    AUDITOR_DOMAIN,
    PROPOSAL_DOMAIN,
    RECEIPT_DOMAIN,
    SAFETY_DOMAIN,
    KeyPair,
    canonical_json_bytes,
    sha256_hex,
    sign_bytes,
    utc_now_iso,
    verify_bytes,
)
from .inference_proof import InferenceProofSidecar
from .model_registry import ModelRecord, ModelRegistry
from .receipt_log import ReceiptLog
from .safety_plane import SafetyPlane
from .schemas import (
    ContextState,
    EvidenceItem,
    GateDecision,
    GateStatus,
    HumanDecision,
    Policy,
    Proposal,
    Receipt,
    SafetyDecision,
    hash_operator_id,
)

VALID_HUMAN_DECISIONS = ("APPROVED", "EDITED", "REJECTED", "ESCALATED")


def _risk_tier_for_score(risk_score: float) -> str:
    if risk_score >= 0.8:
        return "CRITICAL"
    if risk_score >= 0.5:
        return "HIGH"
    if risk_score >= 0.25:
        return "MEDIUM"
    return "LOW"


class ActionGate:
    """Pre-action governance gate executing G1-G5 fail-closed and sealing receipts."""

    def __init__(
        self,
        gate_keypair: KeyPair,
        model_registry: ModelRegistry,
        safety_plane: SafetyPlane,
        policies: dict[tuple[str, str], Policy],
        receipt_log: ReceiptLog | None = None,
        auditor_keypair: KeyPair | None = None,
        canary_evaluator: Any = None,
    ) -> None:
        self._gate_keypair = gate_keypair
        self.model_registry = model_registry
        self.safety_plane = safety_plane
        self.policies = dict(policies)
        self.receipt_log = receipt_log
        self._auditor_keypair = auditor_keypair
        self._canary_evaluator = canary_evaluator

    @property
    def auditor_public_key_hex(self) -> str | None:
        return self._auditor_keypair.public_key_hex if self._auditor_keypair is not None else None

    @property
    def auditor_signature_scheme(self) -> str | None:
        return self._auditor_keypair.scheme if self._auditor_keypair is not None else None

    @property
    def public_key_hex(self) -> str:
        return self._gate_keypair.public_key_hex

    @property
    def signature_scheme(self) -> str:
        return self._gate_keypair.scheme

    def _lookup_policy(self, policy_id: str, policy_version: str) -> Policy | None:
        return self.policies.get((policy_id, policy_version))

    @staticmethod
    def _evaluate_evidence(
        proposal: Proposal,
        evidence: list[EvidenceItem],
        policy: Policy | None,
    ) -> tuple[list[str], float]:
        if policy is None:
            return [], 0.0
        approved_items_by_id: dict[str, list[EvidenceItem]] = {}
        for item in evidence:
            allowed_versions = policy.approved_sources.get(item.source_id, [])
            if item.source_version in allowed_versions:
                approved_items_by_id.setdefault(item.source_id, []).append(item)

        approved_refs: list[str] = []
        seen_unique: list[str] = []
        for ref in proposal.evidence_refs:
            if ref not in seen_unique:
                seen_unique.append(ref)
            if ref in approved_items_by_id:
                approved_refs.append(ref)

        if not seen_unique:
            return approved_refs, 0.0
        approved_unique_count = sum(1 for ref in seen_unique if ref in approved_items_by_id)
        coverage = approved_unique_count / len(seen_unique)
        return approved_refs, round(coverage, 6)

    def _seal_receipt(
        self,
        *,
        proposal: Proposal,
        model_record: ModelRecord | None,
        policy: Policy | None,
        context_hash: str,
        ungrounded_facts_count: int,
        approved_evidence_refs: list[str],
        evidence_coverage: float,
        finite_risk_score: float | None,
        proposal_signing_payload: dict[str, Any] | None,
        safety_decision: SafetyDecision | None,
        status: str,
        reason_code: str,
        canary_audit_status: str | None = None,
    ) -> Receipt:
        sealed_at = utc_now_iso()
        policy_limits = (
            policy.limits_snapshot()
            if policy is not None
            else {
                "known": False,
                "policy_id": proposal.policy_id,
                "policy_version": proposal.policy_version,
            }
        )
        safety_dict = safety_decision.to_dict() if safety_decision is not None else None
        gate_decision = GateDecision(
            proposal_id=proposal.proposal_id,
            status=status,
            reason_code=reason_code,
            receipt_hash="",
            policy_id=proposal.policy_id,
            policy_version=proposal.policy_version,
            model_name=proposal.model_name,
            model_version=proposal.model_version,
            safety_plane_decision=safety_dict,
            evidence_coverage=evidence_coverage,
            risk_score=finite_risk_score,
            context_hash=context_hash,
            sealed_at=sealed_at,
        )
        receipt = Receipt(
            receipt_version="AGI-N1-v1",
            receipt_hash="",
            proposal_id=proposal.proposal_id,
            model_name=proposal.model_name,
            model_version=proposal.model_version,
            model_hash=model_record.model_hash if model_record is not None else "",
            policy_id=proposal.policy_id,
            policy_version=proposal.policy_version,
            policy_limits=policy_limits,
            action_type=proposal.action_type,
            is_write_action=bool(proposal.tool is not None and proposal.tool.is_write),
            tool_name=proposal.tool.name if proposal.tool is not None else None,
            context_hash=context_hash,
            ungrounded_facts_count=ungrounded_facts_count,
            evidence_refs=list(proposal.evidence_refs),
            approved_evidence_refs=approved_evidence_refs,
            evidence_coverage=evidence_coverage,
            risk_score=finite_risk_score,
            proposal_signature_scheme=proposal.signature_scheme,
            proposal_signature=proposal.signature,
            proposal_signing_payload=proposal_signing_payload,
            safety_plane_decision=safety_dict,
            action_gate_decision=gate_decision,
            sealed_at=sealed_at,
            gate_signature_scheme=self._gate_keypair.scheme,
            gate_signature="",
            auditor_signature=None,
            inference_proof=proposal.inference_proof,
            canary_audit_status=canary_audit_status,
        )
        digest = sha256_hex(canonical_json_bytes(receipt.body_for_hash()))
        receipt.receipt_hash = digest
        receipt.action_gate_decision.receipt_hash = digest
        receipt.gate_signature = sign_bytes(
            self._gate_keypair,
            RECEIPT_DOMAIN + bytes.fromhex(digest),
        )
        if self._auditor_keypair is not None:
            receipt.auditor_signature = sign_bytes(
                self._auditor_keypair,
                AUDITOR_DOMAIN + bytes.fromhex(digest) + b":" + receipt.gate_signature.encode("ascii"),
            )
        if self.receipt_log is not None:
            self.receipt_log.append_receipt(receipt)
        return receipt

    def evaluate(
        self,
        proposal: Proposal,
        context: ContextState,
        evidence: list[EvidenceItem],
    ) -> Receipt:
        """Verify G1 -> G2 -> G3 -> Seam S1/G4 fail-closed and return a sealed Receipt."""
        policy = self._lookup_policy(proposal.policy_id, proposal.policy_version)

        try:
            computed_context_hash = context.context_hash()
            ungrounded_count = context.ungrounded_facts_count()
        except Exception:
            return self._seal_receipt(
                proposal=proposal,
                model_record=None,
                policy=policy,
                context_hash=proposal.context_hash,
                ungrounded_facts_count=0,
                approved_evidence_refs=[],
                evidence_coverage=0.0,
                finite_risk_score=None,
                proposal_signing_payload=None,
                safety_decision=None,
                status=GateStatus.REJECTED_INDETERMINATE,
                reason_code="CONTEXT_CANONICALIZATION_FAILED",
            )

        if not isinstance(proposal.risk_score, (int, float)) or not math.isfinite(proposal.risk_score):
            return self._seal_receipt(
                proposal=proposal,
                model_record=None,
                policy=policy,
                context_hash=computed_context_hash,
                ungrounded_facts_count=ungrounded_count,
                approved_evidence_refs=[],
                evidence_coverage=0.0,
                finite_risk_score=None,
                proposal_signing_payload=None,
                safety_decision=None,
                status=GateStatus.REJECTED_INDETERMINATE,
                reason_code="NON_FINITE_RISK_SCORE",
            )

        try:
            signing_payload = proposal.signing_payload()
            canonical_proposal_bytes = canonical_json_bytes(signing_payload)
        except Exception:
            return self._seal_receipt(
                proposal=proposal,
                model_record=None,
                policy=policy,
                context_hash=computed_context_hash,
                ungrounded_facts_count=ungrounded_count,
                approved_evidence_refs=[],
                evidence_coverage=0.0,
                finite_risk_score=float(proposal.risk_score),
                proposal_signing_payload=None,
                safety_decision=None,
                status=GateStatus.REJECTED_INDETERMINATE,
                reason_code="PROPOSAL_CANONICALIZATION_FAILED",
            )

        approved_refs, evidence_coverage = self._evaluate_evidence(proposal, evidence, policy)

        # --- G1: Signature, context integrity, and pinned ModelRegistry resolution ---
        try:
            model_record = self.model_registry.resolve_version(
                proposal.model_name,
                proposal.model_version,
            )
        except KeyError:
            return self._seal_receipt(
                proposal=proposal,
                model_record=None,
                policy=policy,
                context_hash=computed_context_hash,
                ungrounded_facts_count=ungrounded_count,
                approved_evidence_refs=approved_refs,
                evidence_coverage=evidence_coverage,
                finite_risk_score=float(proposal.risk_score),
                proposal_signing_payload=signing_payload,
                safety_decision=None,
                status=GateStatus.REJECTED_INVALID_SIGNATURE,
                reason_code="MODEL_VERSION_NOT_FOUND",
            )

        if proposal.context_hash != computed_context_hash:
            return self._seal_receipt(
                proposal=proposal,
                model_record=model_record,
                policy=policy,
                context_hash=computed_context_hash,
                ungrounded_facts_count=ungrounded_count,
                approved_evidence_refs=approved_refs,
                evidence_coverage=evidence_coverage,
                finite_risk_score=float(proposal.risk_score),
                proposal_signing_payload=signing_payload,
                safety_decision=None,
                status=GateStatus.REJECTED_INVALID_SIGNATURE,
                reason_code="CONTEXT_HASH_MISMATCH",
            )

        sig_valid = (
            proposal.signature_scheme == model_record.signature_scheme
            and verify_bytes(
                model_record.model_pubkey_hex,
                PROPOSAL_DOMAIN + canonical_proposal_bytes,
                proposal.signature,
                proposal.signature_scheme,
            )
        )
        if not sig_valid:
            return self._seal_receipt(
                proposal=proposal,
                model_record=model_record,
                policy=policy,
                context_hash=computed_context_hash,
                ungrounded_facts_count=ungrounded_count,
                approved_evidence_refs=approved_refs,
                evidence_coverage=evidence_coverage,
                finite_risk_score=float(proposal.risk_score),
                proposal_signing_payload=signing_payload,
                safety_decision=None,
                status=GateStatus.REJECTED_INVALID_SIGNATURE,
                reason_code="INVALID_PROPOSAL_SIGNATURE",
            )

        # --- G2: Independent SafetyPlane signed veto (non-overridable) ---
        try:
            safety_decision = self.safety_plane.evaluate(proposal, context, policy)
            safety_sig_ok = verify_bytes(
                self.safety_plane.public_key_hex,
                SAFETY_DOMAIN + canonical_json_bytes(safety_decision.signing_payload()),
                safety_decision.signature,
                safety_decision.signature_scheme,
            )
        except Exception:
            return self._seal_receipt(
                proposal=proposal,
                model_record=model_record,
                policy=policy,
                context_hash=computed_context_hash,
                ungrounded_facts_count=ungrounded_count,
                approved_evidence_refs=approved_refs,
                evidence_coverage=evidence_coverage,
                finite_risk_score=float(proposal.risk_score),
                proposal_signing_payload=signing_payload,
                safety_decision=None,
                status=GateStatus.REJECTED_INDETERMINATE,
                reason_code="SAFETY_PLANE_UNAVAILABLE",
            )

        if not safety_sig_ok:
            return self._seal_receipt(
                proposal=proposal,
                model_record=model_record,
                policy=policy,
                context_hash=computed_context_hash,
                ungrounded_facts_count=ungrounded_count,
                approved_evidence_refs=approved_refs,
                evidence_coverage=evidence_coverage,
                finite_risk_score=float(proposal.risk_score),
                proposal_signing_payload=signing_payload,
                safety_decision=safety_decision,
                status=GateStatus.REJECTED_INDETERMINATE,
                reason_code="SAFETY_PLANE_INVALID_SIGNATURE",
            )

        if not safety_decision.approved:
            return self._seal_receipt(
                proposal=proposal,
                model_record=model_record,
                policy=policy,
                context_hash=computed_context_hash,
                ungrounded_facts_count=ungrounded_count,
                approved_evidence_refs=approved_refs,
                evidence_coverage=evidence_coverage,
                finite_risk_score=float(proposal.risk_score),
                proposal_signing_payload=signing_payload,
                safety_decision=safety_decision,
                status=GateStatus.REJECTED_SAFETY_VETO,
                reason_code=safety_decision.reason_code,
            )

        # --- G3: Risk policy & write allowlist ---
        if policy is None:
            return self._seal_receipt(
                proposal=proposal,
                model_record=model_record,
                policy=None,
                context_hash=computed_context_hash,
                ungrounded_facts_count=ungrounded_count,
                approved_evidence_refs=approved_refs,
                evidence_coverage=evidence_coverage,
                finite_risk_score=float(proposal.risk_score),
                proposal_signing_payload=signing_payload,
                safety_decision=safety_decision,
                status=GateStatus.REJECTED_POLICY_VIOLATION,
                reason_code="UNKNOWN_POLICY",
            )

        if proposal.action_type != "ESCALATE" and proposal.risk_score > policy.max_risk_score:
            return self._seal_receipt(
                proposal=proposal,
                model_record=model_record,
                policy=policy,
                context_hash=computed_context_hash,
                ungrounded_facts_count=ungrounded_count,
                approved_evidence_refs=approved_refs,
                evidence_coverage=evidence_coverage,
                finite_risk_score=float(proposal.risk_score),
                proposal_signing_payload=signing_payload,
                safety_decision=safety_decision,
                status=GateStatus.REJECTED_POLICY_VIOLATION,
                reason_code="RISK_SCORE_EXCEEDS_POLICY_LIMIT",
            )

        if proposal.action_type == "TOOL_CALL":
            if proposal.tool is None:
                return self._seal_receipt(
                    proposal=proposal,
                    model_record=model_record,
                    policy=policy,
                    context_hash=computed_context_hash,
                    ungrounded_facts_count=ungrounded_count,
                    approved_evidence_refs=approved_refs,
                    evidence_coverage=evidence_coverage,
                    finite_risk_score=float(proposal.risk_score),
                    proposal_signing_payload=signing_payload,
                    safety_decision=safety_decision,
                    status=GateStatus.REJECTED_POLICY_VIOLATION,
                    reason_code="MISSING_TOOL_CALL",
                )
            if proposal.tool.is_write and (
                proposal.tool.name not in policy.write_allowlist
                or proposal.risk_score > policy.max_write_risk_score
            ):
                return self._seal_receipt(
                    proposal=proposal,
                    model_record=model_record,
                    policy=policy,
                    context_hash=computed_context_hash,
                    ungrounded_facts_count=ungrounded_count,
                    approved_evidence_refs=approved_refs,
                    evidence_coverage=evidence_coverage,
                    finite_risk_score=float(proposal.risk_score),
                    proposal_signing_payload=signing_payload,
                    safety_decision=safety_decision,
                    status=GateStatus.REJECTED_POLICY_VIOLATION,
                    reason_code="WRITE_TOOL_NOT_ALLOWED",
                )

        # --- Seam S1 grounding + G4: Evidence coverage ---
        if ungrounded_count > 0 and proposal.action_type != "ESCALATE":
            return self._seal_receipt(
                proposal=proposal,
                model_record=model_record,
                policy=policy,
                context_hash=computed_context_hash,
                ungrounded_facts_count=ungrounded_count,
                approved_evidence_refs=approved_refs,
                evidence_coverage=evidence_coverage,
                finite_risk_score=float(proposal.risk_score),
                proposal_signing_payload=signing_payload,
                safety_decision=safety_decision,
                status=GateStatus.REJECTED_UNGROUNDED,
                reason_code="CONTEXT_FACTS_MISSING_SOURCE",
            )

        if proposal.action_type in ("REPLY", "PLAN"):
            all_refs_approved = len(approved_refs) == len(proposal.evidence_refs)
            if (
                len(approved_refs) < policy.min_evidence_refs
                or not all_refs_approved
                or evidence_coverage < policy.min_evidence_coverage
            ):
                return self._seal_receipt(
                    proposal=proposal,
                    model_record=model_record,
                    policy=policy,
                    context_hash=computed_context_hash,
                    ungrounded_facts_count=ungrounded_count,
                    approved_evidence_refs=approved_refs,
                    evidence_coverage=evidence_coverage,
                    finite_risk_score=float(proposal.risk_score),
                    proposal_signing_payload=signing_payload,
                    safety_decision=safety_decision,
                    status=GateStatus.REJECTED_INSUFFICIENT_EVIDENCE,
                    reason_code="INSUFFICIENT_OR_UNAPPROVED_EVIDENCE",
                )

        # --- G4/G4.5/G5: Inference Proof Sidecar, Canary Audit & TEE Binding ---
        canary_status: str | None = None
        if self._canary_evaluator is not None:
            canary_status = str(self._canary_evaluator(proposal, model_record))
        elif policy.require_canary_audit or proposal.inference_proof is not None:
            canary_status = "not_audited"

        needs_inference_checks = any(
            [
                proposal.inference_proof is not None,
                policy.enforce_inference_proof,
                bool(policy.allowed_quantizations),
                bool(policy.allowed_hardware_skus),
                policy.max_context_window is not None,
                bool(policy.reasoning_policy_by_tier),
                policy.forbid_mtp_above_risk is not None,
                policy.require_canary_audit,
                policy.require_tee_binding,
                policy.require_tee_above_risk is not None,
                canary_status == "failed",
            ]
        )

        if needs_inference_checks:
            inf_err = self._evaluate_inference_gates(
                proposal=proposal,
                model_record=model_record,
                policy=policy,
                canary_status=canary_status,
            )
            if inf_err is not None:
                err_status, err_reason = inf_err
                return self._seal_receipt(
                    proposal=proposal,
                    model_record=model_record,
                    policy=policy,
                    context_hash=computed_context_hash,
                    ungrounded_facts_count=ungrounded_count,
                    approved_evidence_refs=approved_refs,
                    evidence_coverage=evidence_coverage,
                    finite_risk_score=float(proposal.risk_score),
                    proposal_signing_payload=signing_payload,
                    safety_decision=safety_decision,
                    status=err_status,
                    reason_code=err_reason,
                    canary_audit_status=canary_status,
                )

        return self._seal_receipt(
            proposal=proposal,
            model_record=model_record,
            policy=policy,
            context_hash=computed_context_hash,
            ungrounded_facts_count=ungrounded_count,
            approved_evidence_refs=approved_refs,
            evidence_coverage=evidence_coverage,
            finite_risk_score=float(proposal.risk_score),
            proposal_signing_payload=signing_payload,
            safety_decision=safety_decision,
            status=GateStatus.APPROVED,
            reason_code="ALL_GATES_PASSED",
            canary_audit_status=canary_status,
        )

    @staticmethod
    def _evaluate_inference_gates(
        *,
        proposal: Proposal,
        model_record: ModelRecord,
        policy: Policy,
        canary_status: str | None,
    ) -> tuple[str, str] | None:
        sidecar: InferenceProofSidecar | None = None
        tier = _risk_tier_for_score(float(proposal.risk_score))
        tier_rule = policy.reasoning_policy_by_tier.get(tier, {})
        tier_requires_tee = bool(tier_rule.get("require_tee", False))

        requires_sidecar = any(
            [
                policy.enforce_inference_proof,
                bool(policy.allowed_quantizations),
                bool(policy.allowed_hardware_skus),
                policy.max_context_window is not None,
                bool(policy.reasoning_policy_by_tier),
                policy.forbid_mtp_above_risk is not None,
                policy.require_tee_binding,
                policy.require_tee_above_risk is not None and proposal.risk_score >= policy.require_tee_above_risk,
                tier_requires_tee,
            ]
        )

        if proposal.inference_proof is None:
            if requires_sidecar:
                return GateStatus.REJECTED_INVALID_INFERENCE_RECEIPT, "MISSING_INFERENCE_PROOF_SIDECAR"
        else:
            try:
                sidecar = InferenceProofSidecar.from_dict(proposal.inference_proof)
            except Exception:
                return GateStatus.REJECTED_INVALID_INFERENCE_RECEIPT, "MALFORMED_INFERENCE_PROOF_SIDECAR"

            if not sidecar.verify_signature():
                return GateStatus.REJECTED_INVALID_INFERENCE_RECEIPT, "INVALID_INFERENCE_PROOF_SIGNATURE"

            if sidecar.model_name != proposal.model_name or sidecar.model_hash != model_record.model_hash:
                return GateStatus.REJECTED_MODEL_HASH_MISMATCH, "INFERENCE_MODEL_HASH_MISMATCH"

            if model_record.quantization != "unspecified" and sidecar.quantization != model_record.quantization:
                return GateStatus.REJECTED_MODEL_POLICY_MISMATCH, "MODEL_QUANTIZATION_MISMATCH"
            if model_record.hardware_sku != "unspecified" and sidecar.hardware_sku != model_record.hardware_sku:
                return GateStatus.REJECTED_MODEL_POLICY_MISMATCH, "MODEL_HARDWARE_SKU_MISMATCH"

            if policy.allowed_quantizations and sidecar.quantization not in policy.allowed_quantizations:
                return GateStatus.REJECTED_MODEL_POLICY_MISMATCH, "QUANTIZATION_NOT_ALLOWED"
            if policy.allowed_hardware_skus and sidecar.hardware_sku not in policy.allowed_hardware_skus:
                return GateStatus.REJECTED_MODEL_POLICY_MISMATCH, "HARDWARE_SKU_NOT_ALLOWED"

            if (
                sidecar.context_window_used > sidecar.max_context_window
                or (policy.max_context_window is not None and sidecar.context_window_used > policy.max_context_window)
                or (model_record.max_context_tokens is not None and sidecar.context_window_used > model_record.max_context_tokens)
            ):
                return GateStatus.REJECTED_CONTEXT_OVERFLOW, "CONTEXT_WINDOW_EXCEEDED"

            allowed_efforts = tier_rule.get("allowed_efforts")
            if allowed_efforts and sidecar.reasoning_effort not in allowed_efforts:
                return GateStatus.REJECTED_REASONING_POLICY_VIOLATION, "REASONING_EFFORT_NOT_ALLOWED"
            max_reasoning_tokens = tier_rule.get("max_reasoning_tokens")
            if max_reasoning_tokens is not None and sidecar.reasoning_tokens > int(max_reasoning_tokens):
                return GateStatus.REJECTED_REASONING_POLICY_VIOLATION, "REASONING_BUDGET_EXCEEDED"

            if (
                policy.forbid_mtp_above_risk is not None
                and proposal.risk_score >= policy.forbid_mtp_above_risk
                and sidecar.mtp_mode != "off"
            ):
                return GateStatus.REJECTED_MTP_POLICY_VIOLATION, "MTP_FORBIDDEN_AT_RISK_LEVEL"

        if canary_status == "failed" or (policy.require_canary_audit and canary_status != "passed"):
            return GateStatus.REJECTED_MODEL_AUDIT_FAILED, "CANARY_MODEL_AUDIT_FAILED"

        tee_required = (
            policy.require_tee_binding
            or (policy.require_tee_above_risk is not None and proposal.risk_score >= policy.require_tee_above_risk)
            or tier_requires_tee
        )
        has_tee_fields = sidecar is not None and (
            sidecar.tee_attestation_hash is not None or sidecar.attestation_binding is not None
        )
        if tee_required or has_tee_fields:
            if sidecar is None or not sidecar.verify_tee_binding(proposal.proposal_id):
                return GateStatus.REJECTED_TEE_BINDING_MISSING, "TEE_ATTESTATION_BINDING_INVALID_OR_MISSING"

        return None

    def record_human_decision(
        self,
        receipt: Receipt,
        decision: str,
        operator_id: str,
        *,
        edited_draft: str | None = None,
        time_to_decide_ms: int = 0,
        salt: str = "agi-n1-lgpd-salt",
    ) -> HumanDecision:
        """Record post-seal human operator action without modifying the sealed receipt."""
        if decision not in VALID_HUMAN_DECISIONS:
            raise ValueError(f"Invalid human decision: {decision}")
        if not operator_id:
            raise ValueError("operator_id is required")
        decided_at = utc_now_iso()
        human_decision = HumanDecision(
            receipt_hash=receipt.receipt_hash,
            decision=decision,
            edited_draft=edited_draft,
            decided_at=decided_at,
            decided_by_hash=hash_operator_id(operator_id, salt=salt),
            time_to_decide_ms=max(0, int(time_to_decide_ms)),
        )
        if self.receipt_log is not None:
            self.receipt_log.append_human_decision(human_decision)
        return human_decision
