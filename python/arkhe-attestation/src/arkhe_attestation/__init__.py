"""Módulo unificado de atestação do ecossistema Arkhe apoiado por `arkhe-native`.

Centraliza:
- Contrato RFC-0002 com CBOR canônico, Ed25519 e ML-DSA-65 (`contract`, `evaluator`);
- Gate de autorização assinado (`gate`);
- Construção e verificação de bundles WormGraph/OVB (`bundle`);
- Adaptador opcional Solidity ABI / Keccak-256 (`solidity`, via extra `[solidity]`).
"""

from typing import Any

from .bundle import (
    BUNDLE_VERSION,
    build_wormgraph_node,
    canonical_agent_identity,
    compute_ovb_mmr_root,
    verify_ovb_bundle,
)
from .contract import (
    SIG_ALG_ED25519,
    SIG_ALG_MLDSA65,
    SIGNATURE_ALGORITHM_ED25519,
    SIGNATURE_ALGORITHM_MLDSA65,
    SIGNED_ATTESTATION_SCHEMA,
    SUPPORTED_SIGNATURE_ALGORITHMS,
    Attestation,
    GateDecision,
    SignedAttestation,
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
    "Attestation",
    "AuthorizationRejected",
    "BUNDLE_VERSION",
    "GateDecision",
    "SIG_ALG_ED25519",
    "SIG_ALG_MLDSA65",
    "SIGNATURE_ALGORITHM_ED25519",
    "SIGNATURE_ALGORITHM_MLDSA65",
    "SIGNED_ATTESTATION_SCHEMA",
    "SUPPORTED_SIGNATURE_ALGORITHMS",
    "SignedAttestation",
    "SignedAttestationGate",
    "build_wormgraph_node",
    "canonical_agent_identity",
    "canonicalize_rfc0002_object",
    "compute_ovb_mmr_root",
    "derive_ed25519_public_key",
    "evaluate",
    "evaluate_rfc0002_conformance",
    "evaluate_signed",
    "generate_ed25519_keypair",
    "generate_mldsa65_keypair",
    "verify_ovb_bundle",
]
