"""NemoChonk / MXFP4 inference proof sidecar and TEE binding verification."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Sequence

from .crypto import (
    INFERENCE_PROOF_DOMAIN,
    TEE_BINDING_DOMAIN,
    KeyPair,
    canonical_json_bytes,
    sha256_hex,
    sign_bytes,
    utc_now_iso,
    verify_bytes,
)

VALID_REASONING_EFFORTS = ("low", "high", "max")
VALID_MTP_MODES = ("on", "off")


@dataclass(frozen=True)
class InferenceProofSidecar:
    """Signed execution metadata bridging BitLLM receipts and vLLM NemoChonk/MXFP4 kernels."""

    proof_id: str
    model_name: str
    model_hash: str
    quantization: str
    hardware_sku: str
    active_params_b: float
    total_params_b: float
    context_window_used: int
    max_context_window: int
    reasoning_effort: str
    reasoning_tokens: int
    mtp_mode: str
    software_stack_hash: str
    kernel_variant: str
    prompt_hash: str
    response_sha256: str
    seed: int | None = None
    batch_composition_hash: str = ""
    active_sm_count: int = 0
    tee_attestation_hash: str | None = None
    attestation_binding: str | None = None
    signer_pubkey_hex: str = ""
    signature_scheme: str = "ED25519"
    signature: str = ""
    signed_at: str = field(default_factory=utc_now_iso)

    def core_payload(self) -> dict[str, Any]:
        """Deterministic inference metadata payload used for TEE binding before signing."""
        return {
            "proof_id": self.proof_id,
            "model_name": self.model_name,
            "model_hash": self.model_hash,
            "quantization": self.quantization,
            "hardware_sku": self.hardware_sku,
            "active_params_b": round(float(self.active_params_b), 4),
            "total_params_b": round(float(self.total_params_b), 4),
            "context_window_used": int(self.context_window_used),
            "max_context_window": int(self.max_context_window),
            "reasoning_effort": self.reasoning_effort,
            "reasoning_tokens": int(self.reasoning_tokens),
            "mtp_mode": self.mtp_mode,
            "software_stack_hash": self.software_stack_hash,
            "kernel_variant": self.kernel_variant,
            "prompt_hash": self.prompt_hash,
            "response_sha256": self.response_sha256,
            "seed": self.seed,
            "batch_composition_hash": self.batch_composition_hash,
            "active_sm_count": int(self.active_sm_count),
        }

    def core_hash(self) -> str:
        return sha256_hex(canonical_json_bytes(self.core_payload()))

    def signing_payload(self) -> dict[str, Any]:
        payload = self.core_payload()
        payload.update(
            {
                "tee_attestation_hash": self.tee_attestation_hash,
                "attestation_binding": self.attestation_binding,
                "signer_pubkey_hex": self.signer_pubkey_hex,
                "signature_scheme": self.signature_scheme,
                "signed_at": self.signed_at,
            }
        )
        return payload

    def sidecar_hash(self) -> str:
        return sha256_hex(canonical_json_bytes(self.to_dict()))

    def tee_binding_payload(self, proposal_id: str) -> dict[str, Any]:
        return {
            "proposal_id": proposal_id,
            "proof_id": self.proof_id,
            "core_hash": self.core_hash(),
            "response_sha256": self.response_sha256,
            "tee_attestation_hash": self.tee_attestation_hash,
        }

    def verify_signature(self) -> bool:
        if not self.signer_pubkey_hex or not self.signature:
            return False
        return verify_bytes(
            self.signer_pubkey_hex,
            INFERENCE_PROOF_DOMAIN + canonical_json_bytes(self.signing_payload()),
            self.signature,
            self.signature_scheme,
        )

    def verify_tee_binding(self, proposal_id: str, tee_pubkey_hex: str | None = None) -> bool:
        if not self.tee_attestation_hash or not self.attestation_binding:
            return False
        pubkey = tee_pubkey_hex or self.signer_pubkey_hex
        if not pubkey:
            return False
        return verify_bytes(
            pubkey,
            TEE_BINDING_DOMAIN + canonical_json_bytes(self.tee_binding_payload(proposal_id)),
            self.attestation_binding,
            self.signature_scheme,
        )

    def to_dict(self) -> dict[str, Any]:
        data = self.signing_payload()
        data["signature"] = self.signature
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "InferenceProofSidecar":
        return cls(
            proof_id=str(data["proof_id"]),
            model_name=str(data["model_name"]),
            model_hash=str(data["model_hash"]),
            quantization=str(data["quantization"]),
            hardware_sku=str(data["hardware_sku"]),
            active_params_b=float(data["active_params_b"]),
            total_params_b=float(data["total_params_b"]),
            context_window_used=int(data["context_window_used"]),
            max_context_window=int(data["max_context_window"]),
            reasoning_effort=str(data["reasoning_effort"]),
            reasoning_tokens=int(data["reasoning_tokens"]),
            mtp_mode=str(data["mtp_mode"]),
            software_stack_hash=str(data["software_stack_hash"]),
            kernel_variant=str(data["kernel_variant"]),
            prompt_hash=str(data["prompt_hash"]),
            response_sha256=str(data["response_sha256"]),
            seed=data.get("seed"),
            batch_composition_hash=str(data.get("batch_composition_hash", "")),
            active_sm_count=int(data.get("active_sm_count", 0)),
            tee_attestation_hash=data.get("tee_attestation_hash"),
            attestation_binding=data.get("attestation_binding"),
            signer_pubkey_hex=str(data.get("signer_pubkey_hex", "")),
            signature_scheme=str(data.get("signature_scheme", "ED25519")),
            signature=str(data.get("signature", "")),
            signed_at=str(data.get("signed_at") or utc_now_iso()),
        )


def bind_tee_attestation(
    sidecar: InferenceProofSidecar,
    *,
    tee_attestation_hash: str,
    proposal_id: str,
    keypair: KeyPair,
) -> InferenceProofSidecar:
    """Attach a cryptographic TEE-to-inference correlation binding to a sidecar."""
    if not tee_attestation_hash.strip():
        raise ValueError("tee_attestation_hash cannot be empty")
    with_tee = replace(
        sidecar,
        tee_attestation_hash=tee_attestation_hash,
        signature_scheme=keypair.scheme,
    )
    binding_sig = sign_bytes(
        keypair,
        TEE_BINDING_DOMAIN + canonical_json_bytes(with_tee.tee_binding_payload(proposal_id)),
    )
    return replace(with_tee, attestation_binding=binding_sig)


def sign_inference_proof(sidecar: InferenceProofSidecar, keypair: KeyPair) -> InferenceProofSidecar:
    """Sign an InferenceProofSidecar with the inference node's keypair."""
    prepared = replace(
        sidecar,
        signer_pubkey_hex=keypair.public_key_hex,
        signature_scheme=keypair.scheme,
        signature="",
    )
    sig = sign_bytes(
        keypair,
        INFERENCE_PROOF_DOMAIN + canonical_json_bytes(prepared.signing_payload()),
    )
    return replace(prepared, signature=sig)


@dataclass(frozen=True)
class ReplayVerdict:
    """Result of comparing an original run against a replay under SKU-aware tolerances."""

    match: bool
    exact_bit_match: bool
    same_sku: bool
    divergent_tokens: int
    total_tokens: int
    divergence_ratio: float
    tolerance: float
    reason_code: str


def _normalize_tokens(tokens: Sequence[str] | str) -> list[str]:
    if isinstance(tokens, str):
        return tokens.split()
    return [str(t) for t in tokens]


def verify_replay_divergence(
    original: InferenceProofSidecar,
    original_tokens: Sequence[str] | str,
    replay_tokens: Sequence[str] | str,
    *,
    replay_hardware_sku: str,
    max_divergence_same_sku: float = 0.0,
    max_divergence_cross_sku: float = 0.05,
) -> ReplayVerdict:
    """Check replay reproducibility respecting MMA accumulation cross-SKU hardware physics."""
    orig = _normalize_tokens(original_tokens)
    rep = _normalize_tokens(replay_tokens)
    total = max(len(orig), len(rep), 1)
    overlap = min(len(orig), len(rep))
    mismatches = sum(1 for i in range(overlap) if orig[i] != rep[i]) + abs(len(orig) - len(rep))
    ratio = mismatches / total
    same_sku = replay_hardware_sku == original.hardware_sku
    tolerance = max_divergence_same_sku if same_sku else max_divergence_cross_sku
    exact_bit_match = mismatches == 0
    within_tolerance = ratio <= tolerance

    if within_tolerance:
        reason = "REPLAY_EXACT_MATCH" if exact_bit_match else "REPLAY_WITHIN_CROSS_SKU_TOLERANCE"
    else:
        reason = "REJECTED_REPLAY_DIVERGENCE"

    return ReplayVerdict(
        match=within_tolerance,
        exact_bit_match=exact_bit_match,
        same_sku=same_sku,
        divergent_tokens=mismatches,
        total_tokens=total,
        divergence_ratio=round(ratio, 6),
        tolerance=tolerance,
        reason_code=reason,
    )
