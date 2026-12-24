"""Módulo unificado de atestação do ecossistema Arkhe apoiado por `arkhe-native`.

Centraliza:
- Contrato RFC-0002 com CBOR canônico, Ed25519 e ML-DSA-65 (`contract`, `evaluator`);
- Gate de autorização assinado (`gate`);
- Construção e verificação de bundles WormGraph/OVB (`bundle`);
- Pipeline multi-esquema e co-atestação TEE WAVS/SGX (`co_attestation`);
- Adaptador opcional Solidity ABI / Keccak-256 (`solidity`, via extra `[solidity]`).
"""

from typing import Any

from .bundle import (
    BUNDLE_VERSION,
    OVB_SIGNATURE_DOMAIN,
    OvbSignature,
    OvbVerificationReport,
    build_wormgraph_node,
    canonical_agent_identity,
    compute_ovb_mmr_root,
    ovb_signing_message,
    sign_ovb_bundle,
    verify_ovb_bundle,
)
from .co_attestation import (
    APPROVED,
    CO_ATTESTATION_DOMAIN,
    CO_ATTESTATION_DOMAIN_V1,
    CO_ATTESTATION_DOMAIN_V2,
    PQ_STARK_DOMAIN,
    REJECTED_DEPRECATED_PROOF_SCHEME,
    REJECTED_INCOMPLETE_TRUSTED_BASE_MANIFEST,
    REJECTED_INVALID_PROOF,
    REJECTED_INVALID_TEE_ATTESTATION,
    REJECTED_MISSING_TEE_ATTESTATION,
    REJECTED_UNSUPPORTED_PROOF_SCHEME,
    CoAttestedProofBundle,
    MultiSchemeProverRelayer,
    ProofSchemeId,
    ProofSchemePolicy,
    ProofSchemeStatus,
    SchemeProofEnvelope,
    TrustedBaseManifest,
    WavsSgxTeeAttestation,
    derive_co_attestation_report_data,
    derive_co_attestation_report_data_v1,
    derive_co_attestation_report_data_with_domain,
    derive_co_attestation_report_data_with_workload,
)
from .contract import (
    AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED,
    AACA_EPISTEMIC_STATES,
    ACAL_PROVENANCE_HARDWARE_ATTESTED,
    ACAL_PROVENANCE_IN_MEMORY_SIMULATION,
    ACAL_PROVENANCE_VALUES,
    ACAL_TAU_LABELS,
    RFC0002_VERIFICATION_RECORD_V2_SCHEMA,
    SIG_ALG_ED25519,
    SIG_ALG_MLDSA65,
    SIGNATURE_ALGORITHM_ED25519,
    SIGNATURE_ALGORITHM_MLDSA65,
    SIGNED_ATTESTATION_SCHEMA,
    SUPPORTED_SIGNATURE_ALGORITHMS,
    Attestation,
    GateDecision,
    SignedAttestation,
    VerificationRecordV2,
    _require_native,
    canonicalize_rfc0002_object,
    derive_ed25519_public_key,
    evaluate_rfc0002_conformance,
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
)
from .evaluator import evaluate, evaluate_signed
from .gate import AuthorizationRejected, SignedAttestationGate


def __getattr__(name: str) -> Any:
    if name == "_native":
        return _require_native()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "_native",
    "AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED",
    "AACA_EPISTEMIC_STATES",
    "ACAL_PROVENANCE_HARDWARE_ATTESTED",
    "ACAL_PROVENANCE_IN_MEMORY_SIMULATION",
    "ACAL_PROVENANCE_VALUES",
    "ACAL_TAU_LABELS",
    "APPROVED",
    "Attestation",
    "AuthorizationRejected",
    "BUNDLE_VERSION",
    "CO_ATTESTATION_DOMAIN",
    "CO_ATTESTATION_DOMAIN_V1",
    "CO_ATTESTATION_DOMAIN_V2",
    "CoAttestedProofBundle",
    "GateDecision",
    "MultiSchemeProverRelayer",
    "OVB_SIGNATURE_DOMAIN",
    "OvbSignature",
    "OvbVerificationReport",
    "PQ_STARK_DOMAIN",
    "ProofSchemeId",
    "ProofSchemePolicy",
    "ProofSchemeStatus",
    "REJECTED_DEPRECATED_PROOF_SCHEME",
    "REJECTED_INCOMPLETE_TRUSTED_BASE_MANIFEST",
    "REJECTED_INVALID_PROOF",
    "REJECTED_INVALID_TEE_ATTESTATION",
    "REJECTED_MISSING_TEE_ATTESTATION",
    "REJECTED_UNSUPPORTED_PROOF_SCHEME",
    "RFC0002_VERIFICATION_RECORD_V2_SCHEMA",
    "SIG_ALG_ED25519",
    "SIG_ALG_MLDSA65",
    "SIGNATURE_ALGORITHM_ED25519",
    "SIGNATURE_ALGORITHM_MLDSA65",
    "SIGNED_ATTESTATION_SCHEMA",
    "SUPPORTED_SIGNATURE_ALGORITHMS",
    "SchemeProofEnvelope",
    "SignedAttestation",
    "SignedAttestationGate",
    "TrustedBaseManifest",
    "VerificationRecordV2",
    "WavsSgxTeeAttestation",
    "build_wormgraph_node",
    "canonical_agent_identity",
    "canonicalize_rfc0002_object",
    "compute_ovb_mmr_root",
    "derive_co_attestation_report_data",
    "derive_co_attestation_report_data_v1",
    "derive_co_attestation_report_data_with_domain",
    "derive_co_attestation_report_data_with_workload",
    "derive_ed25519_public_key",
    "evaluate",
    "evaluate_rfc0002_conformance",
    "evaluate_signed",
    "generate_ed25519_keypair",
    "generate_mldsa65_keypair",
    "ovb_signing_message",
    "sign_ovb_bundle",
    "verify_ovb_bundle",
]
