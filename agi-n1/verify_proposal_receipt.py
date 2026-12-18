"""Standalone external verifier for AGI-N1 sealed receipts.

Isolation invariant: this module MUST NOT import any module from ``agi_n1``
(copilot, action_gate, safety_plane, model_registry, or schemas). It verifies
sealed receipts using only the receipt payload, public keys, and a registry
snapshot or duck-typed resolver.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

PROPOSAL_DOMAIN = b"AGI-N1:PROPOSAL:v1:"
SAFETY_DOMAIN = b"AGI-N1:SAFETY:v1:"
RECEIPT_DOMAIN = b"AGI-N1:RECEIPT:v1:"
AUDITOR_DOMAIN = b"AGI-N1:AUDITOR:v1:"
INFERENCE_PROOF_DOMAIN = b"AGI-N1:INFERENCE_PROOF:v1:"
TEE_BINDING_DOMAIN = b"AGI-N1:TEE_BINDING:v1:"

SUPPORTED_SCHEMES = ("ED25519", "ECDSA_SECP256K1")
VALID_GATE_STATUSES = (
    "APPROVED",
    "REJECTED_INVALID_SIGNATURE",
    "REJECTED_SAFETY_VETO",
    "REJECTED_POLICY_VIOLATION",
    "REJECTED_INSUFFICIENT_EVIDENCE",
    "REJECTED_UNGROUNDED",
    "REJECTED_INDETERMINATE",
    "REJECTED_INVALID_INFERENCE_RECEIPT",
    "REJECTED_MODEL_POLICY_MISMATCH",
    "REJECTED_MODEL_HASH_MISMATCH",
    "REJECTED_CONTEXT_OVERFLOW",
    "REJECTED_REASONING_POLICY_VIOLATION",
    "REJECTED_MTP_POLICY_VIOLATION",
    "REJECTED_MODEL_AUDIT_FAILED",
    "REJECTED_TEE_BINDING_MISSING",
    "REJECTED_REPLAY_DIVERGENCE",
)


def _risk_tier_for_score(risk_score: float) -> str:
    if risk_score >= 0.8:
        return "CRITICAL"
    if risk_score >= 0.5:
        return "HIGH"
    if risk_score >= 0.25:
        return "MEDIUM"
    return "LOW"


def _sidecar_core_payload(proof: dict[str, Any]) -> dict[str, Any]:
    return {
        "proof_id": str(proof["proof_id"]),
        "model_name": str(proof["model_name"]),
        "model_hash": str(proof["model_hash"]),
        "quantization": str(proof["quantization"]),
        "hardware_sku": str(proof["hardware_sku"]),
        "active_params_b": round(float(proof["active_params_b"]), 4),
        "total_params_b": round(float(proof["total_params_b"]), 4),
        "context_window_used": int(proof["context_window_used"]),
        "max_context_window": int(proof["max_context_window"]),
        "reasoning_effort": str(proof["reasoning_effort"]),
        "reasoning_tokens": int(proof["reasoning_tokens"]),
        "mtp_mode": str(proof["mtp_mode"]),
        "software_stack_hash": str(proof["software_stack_hash"]),
        "kernel_variant": str(proof["kernel_variant"]),
        "prompt_hash": str(proof["prompt_hash"]),
        "response_sha256": str(proof["response_sha256"]),
        "seed": proof.get("seed"),
        "batch_composition_hash": str(proof.get("batch_composition_hash", "")),
        "active_sm_count": int(proof.get("active_sm_count", 0)),
    }


def _sidecar_signing_payload(proof: dict[str, Any]) -> dict[str, Any]:
    payload = _sidecar_core_payload(proof)
    payload.update(
        {
            "tee_attestation_hash": proof.get("tee_attestation_hash"),
            "attestation_binding": proof.get("attestation_binding"),
            "signer_pubkey_hex": str(proof.get("signer_pubkey_hex", "")),
            "signature_scheme": str(proof.get("signature_scheme", "ED25519")),
            "signed_at": str(proof.get("signed_at", "")),
        }
    )
    return payload
VALID_HUMAN_DECISIONS = ("APPROVED", "EDITED", "REJECTED", "ESCALATED")


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _verify_bytes(pubkey_hex: str, message: bytes, sig_hex: str, scheme: str) -> bool:
    if not pubkey_hex or not sig_hex or scheme not in SUPPORTED_SCHEMES:
        return False
    try:
        pub_bytes = bytes.fromhex(pubkey_hex)
        sig_bytes = bytes.fromhex(sig_hex)
    except ValueError:
        return False

    try:
        if scheme == "ED25519":
            pub = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
            pub.verify(sig_bytes, message)
            return True
        if scheme == "ECDSA_SECP256K1":
            pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), pub_bytes)
            pub.verify(sig_bytes, message, ec.ECDSA(hashes.SHA256()))
            return True
    except (InvalidSignature, ValueError, TypeError):
        return False
    return False


def _as_dict(obj: Any) -> dict[str, Any]:
    if isinstance(obj, dict):
        return obj
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        result = to_dict()
        if isinstance(result, dict):
            return result
    raise TypeError(f"Expected dict or object with .to_dict(), got {type(obj).__name__}")


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        raise ValueError(f"Timestamp must be timezone-aware ISO-8601: {ts!r}")
    return dt


def _is_64_hex(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        bytes.fromhex(value)
        return True
    except ValueError:
        return False


def _resolve_model(registry: Any, model_name: str, model_version: str) -> dict[str, Any] | None:
    if isinstance(registry, dict):
        versions = registry.get("versions", {})
        rec = versions.get(f"{model_name}@{model_version}")
        return dict(rec) if isinstance(rec, dict) else None

    resolver = getattr(registry, "resolve_version", None)
    if callable(resolver):
        try:
            rec = resolver(model_name, model_version)
        except KeyError:
            return None
        return _as_dict(rec)

    raise TypeError("registry must be a snapshot dict or expose .resolve_version(name, version)")


def _extract_pubkeys(
    pubkey: str | dict[str, Any],
    receipt_gate_scheme: str,
    safety_pubkey: str | None,
) -> tuple[str, str, str | None, str | None, str | None, str | None]:
    if isinstance(pubkey, str):
        return pubkey, receipt_gate_scheme, safety_pubkey, None, None, None
    if isinstance(pubkey, dict):
        gate_key = str(pubkey.get("gate", ""))
        gate_scheme = str(pubkey.get("gate_scheme") or receipt_gate_scheme)
        sp_key = safety_pubkey if safety_pubkey is not None else pubkey.get("safety_plane")
        sp_scheme = pubkey.get("safety_scheme")
        auditor_key = pubkey.get("auditor")
        auditor_scheme = pubkey.get("auditor_scheme")
        return gate_key, gate_scheme, sp_key, sp_scheme, auditor_key, auditor_scheme
    raise TypeError("pubkey must be a hex string or a keyring dict")


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    derived_status: str
    recorded_status: str
    errors: list[str] = field(default_factory=list)
    checks: dict[str, bool] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "derived_status": self.derived_status,
            "recorded_status": self.recorded_status,
            "errors": list(self.errors),
            "checks": dict(self.checks),
        }


def verify_human_decision(receipt: dict[str, Any] | Any, human_decision: dict[str, Any] | Any) -> VerificationResult:
    """Verify post-seal HumanDecision linkage and chronological ordering against sealed Receipt."""
    r = _as_dict(receipt)
    hd = _as_dict(human_decision)
    errors: list[str] = []
    checks: dict[str, bool] = {}

    receipt_hash = r.get("receipt_hash")
    hd_hash = hd.get("receipt_hash")
    hash_match = isinstance(receipt_hash, str) and receipt_hash == hd_hash
    checks["receipt_hash_match"] = hash_match
    if not hash_match:
        errors.append("HumanDecision.receipt_hash does not match sealed Receipt.receipt_hash")

    decision_ok = hd.get("decision") in VALID_HUMAN_DECISIONS
    checks["decision_enum"] = decision_ok
    if not decision_ok:
        errors.append(f"Invalid HumanDecision.decision: {hd.get('decision')!r}")

    operator_hash_ok = _is_64_hex(hd.get("decided_by_hash"))
    checks["lgpd_operator_hash"] = operator_hash_ok
    if not operator_hash_ok:
        errors.append("HumanDecision.decided_by_hash must be a 64-char SHA-256 hex digest")

    chronology_ok = False
    try:
        sealed_dt = _parse_iso(r["sealed_at"])
        decided_dt = _parse_iso(hd["decided_at"])
        chronology_ok = decided_dt >= sealed_dt
    except Exception as exc:
        errors.append(f"Invalid timestamp in post-seal verification: {exc}")
    checks["decided_after_seal"] = chronology_ok
    if not chronology_ok and not any("Invalid timestamp" in e for e in errors):
        errors.append("HumanDecision.decided_at precedes Receipt.sealed_at")

    recorded_status = str(r.get("action_gate_decision", {}).get("status", ""))
    return VerificationResult(
        valid=len(errors) == 0,
        derived_status=recorded_status,
        recorded_status=recorded_status,
        errors=errors,
        checks=checks,
    )


def verify_proposal_receipt(
    receipt: dict[str, Any] | Any,
    pubkey: str | dict[str, Any],
    registry: Any,
    *,
    safety_pubkey: str | None = None,
    human_decision: dict[str, Any] | Any | None = None,
) -> VerificationResult:
    """Independently verify a sealed Receipt and re-derive ActionGate status G1-G4."""
    r = _as_dict(receipt)
    errors: list[str] = []
    checks: dict[str, bool] = {}

    if r.get("receipt_version") != "AGI-N1-v1":
        errors.append(f"Unsupported receipt_version: {r.get('receipt_version')!r}")
        return VerificationResult(False, "INVALID_RECEIPT", "", errors, checks)

    gate_decision = r.get("action_gate_decision")
    if not isinstance(gate_decision, dict):
        errors.append("Missing action_gate_decision object")
        return VerificationResult(False, "INVALID_RECEIPT", "", errors, checks)

    recorded_status = str(gate_decision.get("status", ""))
    if recorded_status not in VALID_GATE_STATUSES:
        errors.append(f"Unknown gate status: {recorded_status!r}")
        return VerificationResult(False, "INVALID_RECEIPT", recorded_status, errors, checks)

    # 1. Recompute receipt_hash from canonical body (without circular hash/signature fields)
    gate_decision_body = {k: v for k, v in gate_decision.items() if k != "receipt_hash"}
    body_for_hash = {
        k: v
        for k, v in r.items()
        if k not in ("receipt_hash", "gate_signature", "auditor_signature", "action_gate_decision")
    }
    body_for_hash["action_gate_decision"] = gate_decision_body

    try:
        computed_receipt_hash = _sha256_hex(_canonical_json_bytes(body_for_hash))
    except (TypeError, ValueError) as exc:
        errors.append(f"Receipt body is not canonical JSON: {exc}")
        return VerificationResult(False, "INVALID_RECEIPT", recorded_status, errors, checks)

    hash_matches = (
        computed_receipt_hash == r.get("receipt_hash")
        and computed_receipt_hash == gate_decision.get("receipt_hash")
    )
    checks["receipt_hash_valid"] = hash_matches
    if not hash_matches:
        errors.append("receipt_hash mismatch against canonical receipt body")

    # 2. Verify ActionGate signature over receipt_hash
    gate_scheme = str(r.get("gate_signature_scheme", "ED25519"))
    gate_key, gate_scheme_resolved, sp_key, sp_scheme_override, auditor_key, auditor_scheme_override = _extract_pubkeys(
        pubkey, gate_scheme, safety_pubkey
    )
    gate_sig_raw = str(r.get("gate_signature", ""))
    gate_sig_ok = _verify_bytes(
        gate_key,
        RECEIPT_DOMAIN + bytes.fromhex(computed_receipt_hash),
        gate_sig_raw,
        gate_scheme_resolved,
    )
    checks["gate_signature_valid"] = gate_sig_ok
    if not gate_sig_ok:
        errors.append("Invalid ActionGate signature over receipt_hash")

    # 2b. Stage 3 optional auditor co-signature verification
    auditor_sig = r.get("auditor_signature")
    if auditor_sig is not None or auditor_key is not None:
        if auditor_sig is None:
            checks["auditor_signature_valid"] = False
            errors.append("Auditor public key provided but receipt lacks auditor_signature")
        elif not auditor_key:
            checks["auditor_signature_valid"] = False
            errors.append("Receipt carries auditor_signature but keyring lacks auditor public key")
        else:
            auditor_scheme = str(auditor_scheme_override or gate_scheme_resolved)
            auditor_ok = _verify_bytes(
                str(auditor_key),
                AUDITOR_DOMAIN + bytes.fromhex(computed_receipt_hash) + b":" + gate_sig_raw.encode("ascii"),
                str(auditor_sig),
                auditor_scheme,
            )
            checks["auditor_signature_valid"] = auditor_ok
            if not auditor_ok:
                errors.append("Invalid auditor co-signature over receipt_hash + gate_signature")

    # 3. Re-derive ActionGate decision G1 -> G2 -> G3 -> Seam S1/G4
    derived_status = _rederive_gate_status(
        r=r,
        recorded_status=recorded_status,
        registry=registry,
        sp_key=sp_key,
        sp_scheme_override=sp_scheme_override,
        checks=checks,
        errors=errors,
    )

    decision_match = derived_status == recorded_status
    checks["derived_decision_matches"] = decision_match
    if not decision_match:
        errors.append(
            f"Re-derived status {derived_status} does not match recorded status {recorded_status}"
        )

    if human_decision is not None:
        hd_result = verify_human_decision(r, human_decision)
        for k, v in hd_result.checks.items():
            checks[f"human_{k}"] = v
        errors.extend(hd_result.errors)

    return VerificationResult(
        valid=len(errors) == 0,
        derived_status=derived_status,
        recorded_status=recorded_status,
        errors=errors,
        checks=checks,
    )


def _rederive_gate_status(
    *,
    r: dict[str, Any],
    recorded_status: str,
    registry: Any,
    sp_key: str | None,
    sp_scheme_override: str | None,
    checks: dict[str, bool],
    errors: list[str],
) -> str:
    signing_payload = r.get("proposal_signing_payload")
    if signing_payload is None:
        if recorded_status == "REJECTED_INDETERMINATE":
            checks["g1_indeterminate_precheck"] = True
            return "REJECTED_INDETERMINATE"
        errors.append("Missing proposal_signing_payload for non-indeterminate receipt")
        return "REJECTED_INVALID_SIGNATURE"

    # --- G1: Pinned ModelRegistry resolution, context_hash binding, proposal signature ---
    model_name = str(r.get("model_name", ""))
    model_version = str(r.get("model_version", ""))
    model_record = _resolve_model(registry, model_name, model_version)
    if model_record is None:
        checks["g1_model_resolved"] = False
        return "REJECTED_INVALID_SIGNATURE"
    checks["g1_model_resolved"] = True

    if r.get("model_hash") and r.get("model_hash") != model_record.get("model_hash"):
        checks["g1_model_hash_match"] = False
        errors.append("Receipt model_hash differs from ModelRegistry record")
        return "REJECTED_INVALID_SIGNATURE"
    checks["g1_model_hash_match"] = True

    context_bound = signing_payload.get("context_hash") == r.get("context_hash")
    checks["g1_context_hash_bound"] = context_bound
    if not context_bound:
        return "REJECTED_INVALID_SIGNATURE"

    prop_scheme = str(r.get("proposal_signature_scheme", ""))
    scheme_ok = prop_scheme == model_record.get("signature_scheme")
    sig_ok = False
    if scheme_ok:
        sig_ok = _verify_bytes(
            str(model_record.get("model_pubkey_hex", "")),
            PROPOSAL_DOMAIN + _canonical_json_bytes(signing_payload),
            str(r.get("proposal_signature", "")),
            prop_scheme,
        )
    checks["g1_proposal_signature_valid"] = sig_ok
    if not sig_ok:
        return "REJECTED_INVALID_SIGNATURE"

    if r.get("inference_proof") is not None:
        proof_hash_ok = (
            signing_payload.get("inference_proof_hash")
            == _sha256_hex(_canonical_json_bytes(r["inference_proof"]))
        )
        checks["g1_inference_proof_bound"] = proof_hash_ok
        if not proof_hash_ok:
            errors.append("inference_proof_hash mismatch between signing payload and receipt")
            return "REJECTED_INVALID_SIGNATURE"

    # --- G2: Independent SafetyPlane signed veto (non-overridable) ---
    sp_decision = r.get("safety_plane_decision")
    if sp_decision is None:
        if recorded_status == "REJECTED_INDETERMINATE":
            checks["g2_safety_plane_indeterminate"] = True
            return "REJECTED_INDETERMINATE"
        errors.append("Missing safety_plane_decision after G1 passed")
        return "REJECTED_INDETERMINATE"

    if sp_key is not None:
        sp_scheme = str(sp_scheme_override or sp_decision.get("signature_scheme", "ED25519"))
        sp_payload = {
            "proposal_id": sp_decision.get("proposal_id"),
            "approved": sp_decision.get("approved"),
            "reason_code": sp_decision.get("reason_code"),
            "veto_hash": sp_decision.get("veto_hash"),
            "policy_version": sp_decision.get("policy_version"),
            "evaluated_at": sp_decision.get("evaluated_at"),
        }
        sp_sig_ok = _verify_bytes(
            sp_key,
            SAFETY_DOMAIN + _canonical_json_bytes(sp_payload),
            str(sp_decision.get("signature", "")),
            sp_scheme,
        )
        checks["g2_safety_signature_valid"] = sp_sig_ok
        if not sp_sig_ok:
            return "REJECTED_INDETERMINATE"

    try:
        sealed_dt = _parse_iso(str(r.get("sealed_at", "")))
        sp_dt = _parse_iso(str(sp_decision.get("evaluated_at", "")))
        sp_before_seal = sp_dt <= sealed_dt
    except Exception as exc:
        sp_before_seal = False
        errors.append(f"Invalid SafetyDecision/Receipt timestamp: {exc}")
    checks["g2_safety_before_seal"] = sp_before_seal
    if not sp_before_seal:
        errors.append("SafetyDecision.evaluated_at must not exceed Receipt.sealed_at")

    if not sp_decision.get("approved", False):
        expected_veto_hash = _sha256_hex(
            _canonical_json_bytes(
                {
                    "proposal_id": sp_decision.get("proposal_id"),
                    "reason_code": sp_decision.get("reason_code"),
                    "policy_version": sp_decision.get("policy_version"),
                    "evaluated_at": sp_decision.get("evaluated_at"),
                }
            )
        )
        veto_hash_ok = sp_decision.get("veto_hash") == expected_veto_hash
        checks["g2_veto_hash_valid"] = veto_hash_ok
        if not veto_hash_ok:
            errors.append("SafetyDecision veto_hash mismatch")
        return "REJECTED_SAFETY_VETO"

    if sp_decision.get("veto_hash") is not None:
        checks["g2_veto_hash_valid"] = False
        errors.append("Approved SafetyDecision must have null veto_hash")
    else:
        checks["g2_veto_hash_valid"] = True

    # --- G3: Risk policy & write allowlist ---
    policy_limits = r.get("policy_limits", {})
    if not isinstance(policy_limits, dict) or not policy_limits.get("known", False):
        checks["g3_policy_known"] = False
        return "REJECTED_POLICY_VIOLATION"
    checks["g3_policy_known"] = True

    risk_score = r.get("risk_score")
    if not isinstance(risk_score, (int, float)) or not math.isfinite(risk_score):
        checks["g3_risk_finite"] = False
        return "REJECTED_INDETERMINATE"
    checks["g3_risk_finite"] = True

    action_type = str(r.get("action_type", ""))
    max_risk = float(policy_limits["max_risk_score"])
    if action_type != "ESCALATE" and risk_score > max_risk:
        checks["g3_risk_within_limit"] = False
        return "REJECTED_POLICY_VIOLATION"
    checks["g3_risk_within_limit"] = True

    if action_type == "TOOL_CALL":
        tool_name = r.get("tool_name")
        is_write = bool(r.get("is_write_action", False))
        allowlist = set(policy_limits.get("write_allowlist", []))
        max_write_risk = float(policy_limits["max_write_risk_score"])
        if tool_name is None or (is_write and (tool_name not in allowlist or risk_score > max_write_risk)):
            checks["g3_write_scope_ok"] = False
            return "REJECTED_POLICY_VIOLATION"
    checks["g3_write_scope_ok"] = True

    # --- Seam S1 grounding + G4: Evidence coverage ---
    ungrounded_count = int(r.get("ungrounded_facts_count", 0))
    if ungrounded_count > 0 and action_type != "ESCALATE":
        checks["s1_facts_grounded"] = False
        return "REJECTED_UNGROUNDED"
    checks["s1_facts_grounded"] = True

    if action_type in ("REPLY", "PLAN"):
        evidence_refs = list(r.get("evidence_refs", []))
        approved_refs = list(r.get("approved_evidence_refs", []))
        coverage = float(r.get("evidence_coverage", 0.0))
        min_refs = int(policy_limits["min_evidence_refs"])
        min_cov = float(policy_limits["min_evidence_coverage"])
        g4_ok = (
            len(approved_refs) >= min_refs
            and len(approved_refs) == len(evidence_refs)
            and coverage >= min_cov
        )
        checks["g4_evidence_ok"] = g4_ok
        if not g4_ok:
            return "REJECTED_INSUFFICIENT_EVIDENCE"
    else:
        checks["g4_evidence_ok"] = True

    # --- G4/G4.5/G5: Inference Proof Sidecar, Canary Audit & TEE Binding ---
    inf_policy = policy_limits.get("inference_policy", {}) if isinstance(policy_limits, dict) else {}
    if not isinstance(inf_policy, dict):
        inf_policy = {}
    proof = r.get("inference_proof")
    canary_status = r.get("canary_audit_status")
    needs_inference_checks = bool(inf_policy) or proof is not None or canary_status == "failed"

    if needs_inference_checks:
        tier = _risk_tier_for_score(float(risk_score))
        reasoning_map = inf_policy.get("reasoning_policy_by_tier", {}) or {}
        tier_rule = reasoning_map.get(tier, {}) if isinstance(reasoning_map, dict) else {}
        tier_requires_tee = bool(tier_rule.get("require_tee", False))
        require_tee_above = inf_policy.get("require_tee_above_risk")
        requires_sidecar = any(
            [
                bool(inf_policy.get("enforce_inference_proof", False)),
                bool(inf_policy.get("allowed_quantizations")),
                bool(inf_policy.get("allowed_hardware_skus")),
                inf_policy.get("max_context_window") is not None,
                bool(reasoning_map),
                inf_policy.get("forbid_mtp_above_risk") is not None,
                bool(inf_policy.get("require_tee_binding", False)),
                require_tee_above is not None and float(risk_score) >= float(require_tee_above),
                tier_requires_tee,
            ]
        )

        if proof is None:
            if requires_sidecar:
                checks["g4_inference_proof_present"] = False
                return "REJECTED_INVALID_INFERENCE_RECEIPT"
        else:
            if not isinstance(proof, dict):
                checks["g4_inference_proof_valid"] = False
                return "REJECTED_INVALID_INFERENCE_RECEIPT"
            try:
                sig_payload = _sidecar_signing_payload(proof)
                core_payload = _sidecar_core_payload(proof)
            except Exception:
                checks["g4_inference_proof_valid"] = False
                return "REJECTED_INVALID_INFERENCE_RECEIPT"

            inf_sig_ok = _verify_bytes(
                str(proof.get("signer_pubkey_hex", "")),
                INFERENCE_PROOF_DOMAIN + _canonical_json_bytes(sig_payload),
                str(proof.get("signature", "")),
                str(proof.get("signature_scheme", "ED25519")),
            )
            checks["g4_inference_proof_valid"] = inf_sig_ok
            if not inf_sig_ok:
                return "REJECTED_INVALID_INFERENCE_RECEIPT"

            hash_match = (
                proof.get("model_name") == model_name
                and proof.get("model_hash") == model_record.get("model_hash")
            )
            checks["g4_inference_model_hash_match"] = hash_match
            if not hash_match:
                return "REJECTED_MODEL_HASH_MISMATCH"

            rec_quant = model_record.get("quantization")
            if rec_quant and rec_quant != "unspecified" and proof.get("quantization") != rec_quant:
                checks["g4_model_policy_match"] = False
                return "REJECTED_MODEL_POLICY_MISMATCH"
            rec_sku = model_record.get("hardware_sku")
            if rec_sku and rec_sku != "unspecified" and proof.get("hardware_sku") != rec_sku:
                checks["g4_model_policy_match"] = False
                return "REJECTED_MODEL_POLICY_MISMATCH"

            allowed_quants = inf_policy.get("allowed_quantizations") or []
            if allowed_quants and proof.get("quantization") not in allowed_quants:
                checks["g4_model_policy_match"] = False
                return "REJECTED_MODEL_POLICY_MISMATCH"
            allowed_skus = inf_policy.get("allowed_hardware_skus") or []
            if allowed_skus and proof.get("hardware_sku") not in allowed_skus:
                checks["g4_model_policy_match"] = False
                return "REJECTED_MODEL_POLICY_MISMATCH"
            checks["g4_model_policy_match"] = True

            ctx_used = int(proof["context_window_used"])
            max_ctx_sidecar = int(proof["max_context_window"])
            max_ctx_policy = inf_policy.get("max_context_window")
            max_ctx_model = model_record.get("max_context_tokens")
            if (
                ctx_used > max_ctx_sidecar
                or (max_ctx_policy is not None and ctx_used > int(max_ctx_policy))
                or (max_ctx_model is not None and ctx_used > int(max_ctx_model))
            ):
                checks["g4_context_within_limit"] = False
                return "REJECTED_CONTEXT_OVERFLOW"
            checks["g4_context_within_limit"] = True

            allowed_efforts = tier_rule.get("allowed_efforts")
            if allowed_efforts and proof.get("reasoning_effort") not in allowed_efforts:
                checks["g3_reasoning_policy_ok"] = False
                return "REJECTED_REASONING_POLICY_VIOLATION"
            max_r_tokens = tier_rule.get("max_reasoning_tokens")
            if max_r_tokens is not None and int(proof["reasoning_tokens"]) > int(max_r_tokens):
                checks["g3_reasoning_policy_ok"] = False
                return "REJECTED_REASONING_POLICY_VIOLATION"
            checks["g3_reasoning_policy_ok"] = True

            forbid_mtp = inf_policy.get("forbid_mtp_above_risk")
            if forbid_mtp is not None and float(risk_score) >= float(forbid_mtp) and proof.get("mtp_mode") != "off":
                checks["g3_mtp_policy_ok"] = False
                return "REJECTED_MTP_POLICY_VIOLATION"
            checks["g3_mtp_policy_ok"] = True

        require_canary = bool(inf_policy.get("require_canary_audit", False))
        if canary_status == "failed" or (require_canary and canary_status != "passed"):
            checks["g45_canary_audit_passed"] = False
            return "REJECTED_MODEL_AUDIT_FAILED"
        checks["g45_canary_audit_passed"] = True

        tee_required = (
            bool(inf_policy.get("require_tee_binding", False))
            or (require_tee_above is not None and float(risk_score) >= float(require_tee_above))
            or tier_requires_tee
        )
        has_tee_fields = isinstance(proof, dict) and (
            proof.get("tee_attestation_hash") is not None or proof.get("attestation_binding") is not None
        )
        if tee_required or has_tee_fields:
            if not isinstance(proof, dict) or not proof.get("tee_attestation_hash") or not proof.get("attestation_binding"):
                checks["g5_tee_binding_valid"] = False
                return "REJECTED_TEE_BINDING_MISSING"
            binding_payload = {
                "proposal_id": str(r.get("proposal_id", "")),
                "proof_id": str(proof["proof_id"]),
                "core_hash": _sha256_hex(_canonical_json_bytes(core_payload)),
                "response_sha256": str(proof["response_sha256"]),
                "tee_attestation_hash": proof.get("tee_attestation_hash"),
            }
            binding_ok = _verify_bytes(
                str(proof.get("signer_pubkey_hex", "")),
                TEE_BINDING_DOMAIN + _canonical_json_bytes(binding_payload),
                str(proof.get("attestation_binding", "")),
                str(proof.get("signature_scheme", "ED25519")),
            )
            checks["g5_tee_binding_valid"] = binding_ok
            if not binding_ok:
                return "REJECTED_TEE_BINDING_MISSING"

    return "APPROVED"


def verify_receipt_log_chain(
    log_path: str | Path,
    pubkey: str | dict[str, Any],
    registry: Any,
    *,
    safety_pubkey: str | None = None,
) -> dict[str, Any]:
    """Audit an append-only JSONL receipt log: chain links + every receipt + human decisions."""
    path = Path(log_path)
    errors: list[str] = []
    if not path.is_file():
        return {"valid": False, "receipts_checked": 0, "human_decisions_checked": 0, "errors": [f"Log file not found: {path}"]}

    expected_prev: str | None = None
    receipts_by_hash: dict[str, dict[str, Any]] = {}
    receipts_checked = 0
    human_checked = 0

    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"Line {lineno}: invalid JSON ({exc})")
            break

        rtype = entry.get("record_type")
        if rtype == "RECEIPT":
            if entry.get("prev_receipt_hash") != expected_prev:
                errors.append(
                    f"Line {lineno}: broken prev_receipt_hash chain "
                    f"(expected {expected_prev!r}, got {entry.get('prev_receipt_hash')!r})"
                )
            receipt_data = entry.get("receipt")
            if not isinstance(receipt_data, dict):
                errors.append(f"Line {lineno}: missing receipt dict")
                break
            res = verify_proposal_receipt(
                receipt_data,
                pubkey,
                registry,
                safety_pubkey=safety_pubkey,
            )
            receipts_checked += 1
            if not res.valid:
                errors.extend(f"Line {lineno} ({receipt_data.get('receipt_hash', '?')[:12]}): {e}" for e in res.errors)
            r_hash = str(receipt_data.get("receipt_hash", ""))
            receipts_by_hash[r_hash] = receipt_data
            expected_prev = r_hash
        elif rtype == "HUMAN_DECISION":
            hd = entry.get("human_decision")
            if not isinstance(hd, dict):
                errors.append(f"Line {lineno}: missing human_decision dict")
                continue
            r_hash = str(hd.get("receipt_hash", ""))
            parent_receipt = receipts_by_hash.get(r_hash)
            if parent_receipt is None:
                errors.append(f"Line {lineno}: HumanDecision references unknown receipt {r_hash!r}")
                continue
            hd_res = verify_human_decision(parent_receipt, hd)
            human_checked += 1
            if not hd_res.valid:
                errors.extend(f"Line {lineno} (HumanDecision): {e}" for e in hd_res.errors)
        else:
            errors.append(f"Line {lineno}: unknown record_type {rtype!r}")

    if receipts_checked == 0 and not errors:
        errors.append("Receipt log contains zero receipt records")

    return {
        "valid": len(errors) == 0,
        "receipts_checked": receipts_checked,
        "human_decisions_checked": human_checked,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify an AGI-N1 sealed proposal receipt or receipt JSONL log.")
    parser.add_argument("--receipt", default=None, help="Path to receipt JSON file.")
    parser.add_argument("--log", default=None, help="Path to append-only JSONL receipt log file.")
    parser.add_argument("--pubkeys", required=True, help="Path to keyring JSON file or hex key.")
    parser.add_argument("--registry", required=True, help="Path to ModelRegistry snapshot JSON.")
    parser.add_argument("--human-decision", default=None, help="Optional HumanDecision JSON file.")
    args = parser.parse_args(argv)

    if bool(args.receipt) == bool(args.log):
        parser.error("Provide exactly one of --receipt or --log.")

    with open(args.registry, "r", encoding="utf-8") as fh:
        registry_data = json.load(fh)
    try:
        with open(args.pubkeys, "r", encoding="utf-8") as fh:
            pubkeys_data = json.load(fh)
    except OSError:
        pubkeys_data = args.pubkeys

    if args.log is not None:
        log_report = verify_receipt_log_chain(args.log, pubkeys_data, registry_data)
        print(json.dumps(log_report, indent=2, sort_keys=True, ensure_ascii=False))
        return 0 if log_report["valid"] else 1

    with open(args.receipt, "r", encoding="utf-8") as fh:
        receipt_data = json.load(fh)

    human_data = None
    if args.human_decision is not None:
        with open(args.human_decision, "r", encoding="utf-8") as fh:
            human_data = json.load(fh)

    result = verify_proposal_receipt(
        receipt_data,
        pubkeys_data,
        registry_data,
        human_decision=human_data,
    )
    print(json.dumps(result.to_dict(), indent=2, sort_keys=True, ensure_ascii=False))
    return 0 if result.valid else 1


if __name__ == "__main__":
    sys.exit(main())
