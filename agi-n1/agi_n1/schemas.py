"""Seam contracts (S1-S4), policy, receipt, post-seal decision, and UI calibration."""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field
from typing import Any

from .crypto import canonical_json_bytes, sha256_hex


class GateStatus:
    """Canonical ActionGate status codes."""

    APPROVED = "APPROVED"
    REJECTED_INVALID_SIGNATURE = "REJECTED_INVALID_SIGNATURE"
    REJECTED_SAFETY_VETO = "REJECTED_SAFETY_VETO"
    REJECTED_POLICY_VIOLATION = "REJECTED_POLICY_VIOLATION"
    REJECTED_INSUFFICIENT_EVIDENCE = "REJECTED_INSUFFICIENT_EVIDENCE"
    REJECTED_UNGROUNDED = "REJECTED_UNGROUNDED"
    REJECTED_INDETERMINATE = "REJECTED_INDETERMINATE"
    REJECTED_INVALID_INFERENCE_RECEIPT = "REJECTED_INVALID_INFERENCE_RECEIPT"
    REJECTED_MODEL_POLICY_MISMATCH = "REJECTED_MODEL_POLICY_MISMATCH"
    REJECTED_MODEL_HASH_MISMATCH = "REJECTED_MODEL_HASH_MISMATCH"
    REJECTED_CONTEXT_OVERFLOW = "REJECTED_CONTEXT_OVERFLOW"
    REJECTED_REASONING_POLICY_VIOLATION = "REJECTED_REASONING_POLICY_VIOLATION"
    REJECTED_MTP_POLICY_VIOLATION = "REJECTED_MTP_POLICY_VIOLATION"
    REJECTED_MODEL_AUDIT_FAILED = "REJECTED_MODEL_AUDIT_FAILED"
    REJECTED_TEE_BINDING_MISSING = "REJECTED_TEE_BINDING_MISSING"
    REJECTED_REPLAY_DIVERGENCE = "REJECTED_REPLAY_DIVERGENCE"


# --- Seam S1: Perception -> Knowledge ---


@dataclass(frozen=True)
class Entity:
    type: str
    value: str
    confidence: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "value": self.value,
            "confidence": self.confidence,
        }


@dataclass(frozen=True)
class ContextFact:
    key: str
    value: Any
    source: str
    timestamp: str
    source_version: str

    def is_grounded(self) -> bool:
        return bool(self.source and self.source.strip() and self.timestamp and self.timestamp.strip())

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "value": self.value,
            "source": self.source,
            "timestamp": self.timestamp,
            "source_version": self.source_version,
        }


@dataclass(frozen=True)
class RiskSignal:
    type: str  # "FRAUD" | "DISPUTE" | "KYC" | "CANCELLATION" | "WRITE_ACTION"
    severity: str  # "LOW" | "MEDIUM" | "HIGH"
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "severity": self.severity,
            "evidence": self.evidence,
        }


@dataclass
class ContextState:
    intent: str
    entities: list[Entity] = field(default_factory=list)
    context_facts: list[ContextFact] = field(default_factory=list)
    risk_signals: list[RiskSignal] = field(default_factory=list)
    channel: str = "web"
    customer_tier: str = "standard"
    language: str = "pt-BR"
    consent_scope: list[str] = field(default_factory=list)
    pii_fields: dict[str, str] = field(default_factory=dict)

    def ungrounded_facts_count(self) -> int:
        return sum(1 for fact in self.context_facts if not fact.is_grounded())

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent": self.intent,
            "entities": [e.to_dict() for e in self.entities],
            "context_facts": [f.to_dict() for f in self.context_facts],
            "risk_signals": [r.to_dict() for r in self.risk_signals],
            "channel": self.channel,
            "customer_tier": self.customer_tier,
            "language": self.language,
            "consent_scope": sorted(self.consent_scope),
            "pii_fields": dict(sorted(self.pii_fields.items())),
        }

    def context_hash(self) -> str:
        """Return SHA-256 hex digest of the canonical ContextState."""
        return sha256_hex(canonical_json_bytes(self.to_dict()))


# --- Seam S2: Knowledge -> Orchestration ---


@dataclass(frozen=True)
class EvidenceItem:
    content: str
    source_id: str
    source_version: str
    retrieval_channel: str  # "DENSE" | "BM25" | "HYBRID"
    relevance_score: float
    excerpt: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "content": self.content,
            "source_id": self.source_id,
            "source_version": self.source_version,
            "retrieval_channel": self.retrieval_channel,
            "relevance_score": self.relevance_score,
            "excerpt": self.excerpt,
        }


# --- Seam S3: Orchestration -> Governance ---


@dataclass(frozen=True)
class ToolCall:
    name: str
    args: dict[str, Any] = field(default_factory=dict)
    is_write: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "args": self.args,
            "is_write": self.is_write,
        }


@dataclass(frozen=True)
class PlanStep:
    step_id: str
    description: str
    action_type: str  # "REPLY" | "TOOL_CALL" | "ESCALATE"
    requires_human_approval: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "description": self.description,
            "action_type": self.action_type,
            "requires_human_approval": self.requires_human_approval,
        }


@dataclass
class Proposal:
    proposal_id: str
    action_type: str  # "REPLY" | "TOOL_CALL" | "ESCALATE" | "PLAN"
    draft: str = ""
    tool: ToolCall | None = None
    plan: list[PlanStep] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    risk_score: float = 0.0
    policy_id: str = ""
    policy_version: str = ""
    model_name: str = ""
    model_version: str = ""
    context_hash: str = ""
    signature_scheme: str = "ED25519"
    signature: str = ""
    inference_proof: dict[str, Any] | None = None

    def signing_payload(self) -> dict[str, Any]:
        """Return canonical payload covered by the copilot's proposal signature."""
        payload: dict[str, Any] = {
            "proposal_id": self.proposal_id,
            "action_type": self.action_type,
            "draft": self.draft,
            "tool": self.tool.to_dict() if self.tool is not None else None,
            "plan": [step.to_dict() for step in self.plan],
            "evidence_refs": list(self.evidence_refs),
            "risk_score": self.risk_score,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "context_hash": self.context_hash,
            "signature_scheme": self.signature_scheme,
        }
        if self.inference_proof is not None:
            payload["inference_proof_hash"] = sha256_hex(canonical_json_bytes(self.inference_proof))
        return payload

    def to_dict(self) -> dict[str, Any]:
        payload = self.signing_payload()
        payload["signature"] = self.signature
        if self.inference_proof is not None:
            payload["inference_proof"] = self.inference_proof
        return payload


# --- Policy & SafetyPlane ---


@dataclass(frozen=True)
class Policy:
    policy_id: str
    policy_version: str
    max_risk_score: float = 0.7
    max_write_risk_score: float = 0.3
    write_allowlist: list[str] = field(default_factory=list)
    min_evidence_refs: int = 1
    min_evidence_coverage: float = 0.5
    approved_sources: dict[str, list[str]] = field(default_factory=dict)
    rate_limit_max: int = 60
    rate_limit_window_seconds: int = 60
    enforce_inference_proof: bool = False
    allowed_quantizations: list[str] = field(default_factory=list)
    allowed_hardware_skus: list[str] = field(default_factory=list)
    max_context_window: int | None = None
    reasoning_policy_by_tier: dict[str, dict[str, Any]] = field(default_factory=dict)
    forbid_mtp_above_risk: float | None = None
    require_canary_audit: bool = False
    require_tee_binding: bool = False
    require_tee_above_risk: float | None = None

    def limits_snapshot(self) -> dict[str, Any]:
        """Self-contained policy threshold snapshot embedded into sealed receipts."""
        snapshot: dict[str, Any] = {
            "known": True,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "max_risk_score": self.max_risk_score,
            "max_write_risk_score": self.max_write_risk_score,
            "write_allowlist": sorted(self.write_allowlist),
            "min_evidence_refs": self.min_evidence_refs,
            "min_evidence_coverage": self.min_evidence_coverage,
        }
        has_inference_policy = any(
            [
                self.enforce_inference_proof,
                bool(self.allowed_quantizations),
                bool(self.allowed_hardware_skus),
                self.max_context_window is not None,
                bool(self.reasoning_policy_by_tier),
                self.forbid_mtp_above_risk is not None,
                self.require_canary_audit,
                self.require_tee_binding,
                self.require_tee_above_risk is not None,
            ]
        )
        if has_inference_policy:
            snapshot["inference_policy"] = {
                "enforce_inference_proof": self.enforce_inference_proof,
                "allowed_quantizations": sorted(self.allowed_quantizations),
                "allowed_hardware_skus": sorted(self.allowed_hardware_skus),
                "max_context_window": self.max_context_window,
                "reasoning_policy_by_tier": self.reasoning_policy_by_tier,
                "forbid_mtp_above_risk": self.forbid_mtp_above_risk,
                "require_canary_audit": self.require_canary_audit,
                "require_tee_binding": self.require_tee_binding,
                "require_tee_above_risk": self.require_tee_above_risk,
            }
        return snapshot


@dataclass(frozen=True)
class SafetyDecision:
    proposal_id: str
    approved: bool
    reason_code: str
    veto_hash: str | None
    signature: str
    policy_version: str
    evaluated_at: str
    signature_scheme: str = "ED25519"

    def signing_payload(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "approved": self.approved,
            "reason_code": self.reason_code,
            "veto_hash": self.veto_hash,
            "policy_version": self.policy_version,
            "evaluated_at": self.evaluated_at,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "approved": self.approved,
            "reason_code": self.reason_code,
            "veto_hash": self.veto_hash,
            "signature": self.signature,
            "signature_scheme": self.signature_scheme,
            "policy_version": self.policy_version,
            "evaluated_at": self.evaluated_at,
        }


# --- Seam S4: Governance -> Execution ---


@dataclass
class GateDecision:
    proposal_id: str
    status: str
    reason_code: str
    receipt_hash: str
    policy_id: str
    policy_version: str
    model_name: str
    model_version: str
    safety_plane_decision: dict[str, Any] | None
    evidence_coverage: float
    risk_score: float | None
    context_hash: str
    sealed_at: str

    def to_dict(self, *, include_receipt_hash: bool = True) -> dict[str, Any]:
        data: dict[str, Any] = {
            "proposal_id": self.proposal_id,
            "status": self.status,
            "reason_code": self.reason_code,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "safety_plane_decision": self.safety_plane_decision,
            "evidence_coverage": self.evidence_coverage,
            "risk_score": self.risk_score,
            "context_hash": self.context_hash,
            "sealed_at": self.sealed_at,
        }
        if include_receipt_hash:
            data["receipt_hash"] = self.receipt_hash
        return data


@dataclass
class Receipt:
    receipt_version: str
    receipt_hash: str
    proposal_id: str
    model_name: str
    model_version: str
    model_hash: str
    policy_id: str
    policy_version: str
    policy_limits: dict[str, Any]
    action_type: str
    is_write_action: bool
    tool_name: str | None
    context_hash: str
    ungrounded_facts_count: int
    evidence_refs: list[str]
    approved_evidence_refs: list[str]
    evidence_coverage: float
    risk_score: float | None
    proposal_signature_scheme: str
    proposal_signature: str
    proposal_signing_payload: dict[str, Any] | None
    safety_plane_decision: dict[str, Any] | None
    action_gate_decision: GateDecision
    sealed_at: str
    gate_signature_scheme: str
    gate_signature: str
    auditor_signature: str | None = None
    inference_proof: dict[str, Any] | None = None
    canary_audit_status: str | None = None

    def body_for_hash(self) -> dict[str, Any]:
        """Return canonical receipt body excluding circular hash/signature fields."""
        body: dict[str, Any] = {
            "receipt_version": self.receipt_version,
            "proposal_id": self.proposal_id,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "model_hash": self.model_hash,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "policy_limits": self.policy_limits,
            "action_type": self.action_type,
            "is_write_action": self.is_write_action,
            "tool_name": self.tool_name,
            "context_hash": self.context_hash,
            "ungrounded_facts_count": self.ungrounded_facts_count,
            "evidence_refs": list(self.evidence_refs),
            "approved_evidence_refs": list(self.approved_evidence_refs),
            "evidence_coverage": self.evidence_coverage,
            "risk_score": self.risk_score,
            "proposal_signature_scheme": self.proposal_signature_scheme,
            "proposal_signature": self.proposal_signature,
            "proposal_signing_payload": self.proposal_signing_payload,
            "safety_plane_decision": self.safety_plane_decision,
            "action_gate_decision": self.action_gate_decision.to_dict(include_receipt_hash=False),
            "sealed_at": self.sealed_at,
            "gate_signature_scheme": self.gate_signature_scheme,
        }
        if self.inference_proof is not None:
            body["inference_proof"] = self.inference_proof
        if self.canary_audit_status is not None:
            body["canary_audit_status"] = self.canary_audit_status
        return body

    def to_dict(self) -> dict[str, Any]:
        body = self.body_for_hash()
        body["receipt_hash"] = self.receipt_hash
        body["action_gate_decision"] = self.action_gate_decision.to_dict(include_receipt_hash=True)
        body["gate_signature"] = self.gate_signature
        body["auditor_signature"] = self.auditor_signature
        return body


# --- Section 4.2: Post-seal HumanDecision ---


@dataclass(frozen=True)
class HumanDecision:
    receipt_hash: str
    decision: str  # "APPROVED" | "EDITED" | "REJECTED" | "ESCALATED"
    edited_draft: str | None
    decided_at: str
    decided_by_hash: str
    time_to_decide_ms: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_hash": self.receipt_hash,
            "decision": self.decision,
            "edited_draft": self.edited_draft,
            "decided_at": self.decided_at,
            "decided_by_hash": self.decided_by_hash,
            "time_to_decide_ms": self.time_to_decide_ms,
        }


def hash_operator_id(operator_id: str, salt: str = "agi-n1-lgpd-salt") -> str:
    """Hash human operator identifier for LGPD-compliant audit storage."""
    return hashlib.sha256(f"{salt}:{operator_id}".encode("utf-8")).hexdigest()


# --- Layer 5: Risk-calibrated UI presentation ---


@dataclass(frozen=True)
class PresentationSpec:
    mode: str  # "PASSIVE_SUGGESTION" | "ACTIVE_PROPOSAL" | "BLOCKED_ESCALATE" | "GATE_REJECTED"
    allow_direct_send: bool
    requires_explicit_approval: bool
    show_evidence: bool
    recommend_escalation: bool
    banner_message: str


def calibrate_presentation(risk_score: float, gate_status: str) -> PresentationSpec:
    """Calibrate Layer 5 UI presentation from risk_score and ActionGate status."""
    if gate_status != GateStatus.APPROVED:
        return PresentationSpec(
            mode="GATE_REJECTED",
            allow_direct_send=False,
            requires_explicit_approval=True,
            show_evidence=True,
            recommend_escalation=True,
            banner_message=f"Proposal blocked by ActionGate ({gate_status}); escalate or handle manually.",
        )
    if not math.isfinite(risk_score) or risk_score > 0.7:
        return PresentationSpec(
            mode="BLOCKED_ESCALATE",
            allow_direct_send=False,
            requires_explicit_approval=True,
            show_evidence=True,
            recommend_escalation=True,
            banner_message="High risk score: direct send disabled; escalate to human specialist.",
        )
    if risk_score >= 0.3:
        return PresentationSpec(
            mode="ACTIVE_PROPOSAL",
            allow_direct_send=False,
            requires_explicit_approval=True,
            show_evidence=True,
            recommend_escalation=False,
            banner_message="Medium risk score: explicit agent approval required after reviewing evidence.",
        )
    return PresentationSpec(
        mode="PASSIVE_SUGGESTION",
        allow_direct_send=True,
        requires_explicit_approval=False,
        show_evidence=True,
        recommend_escalation=False,
        banner_message="Low risk score: pre-filled draft ready for review, edit, or send.",
    )
