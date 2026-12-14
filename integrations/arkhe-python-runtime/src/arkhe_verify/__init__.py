"""Verificação offline MMR e gate de autorização assinado apoiados por `arkhe-native` e `arkhe-attestation`."""

from __future__ import annotations

from arkhe_attestation.gate import AuthorizationRejected, SignedAttestationGate
from arkhe_native import AKG_MMR_V2_PROFILE_ID, verify_mmr_v2_inclusion

from .perception import FusedPerceptionSnapshot, ObstacleDetection


class VerificationError(ValueError):
    """Erro determinístico levantado na validação de provas MMR."""


class MmrVerifier:
    """Verificador fail-closed `AKG-MMR-v2` apoiado diretamente pelo kernel Rust `arkhe-native`."""

    def __init__(self, _module_path: object = None) -> None:
        # Mantém parâmetro opcional apenas para compatibilidade de assinatura legada.
        pass

    def verify(self, leaf: bytes, proof: dict, trusted_root: bytes) -> bool:
        if not isinstance(leaf, (bytes, bytearray)):
            raise VerificationError("leaf must be bytes")
        if len(leaf) > 65536:
            raise VerificationError("proof request exceeds 64 KiB")
        if not isinstance(trusted_root, (bytes, bytearray)) or len(trusted_root) != 32:
            raise VerificationError("trusted_root must contain 32 bytes")
        if not isinstance(proof, dict):
            raise VerificationError("proof must be an AKG-MMR-v2 InclusionProof object")
        expected_keys = {"profile", "leaf_index", "total_leaves", "hashes", "directions"}
        if set(proof.keys()) != expected_keys:
            raise VerificationError("proof must contain exact AKG-MMR-v2 InclusionProof fields")
        if proof.get("profile") != AKG_MMR_V2_PROFILE_ID:
            raise VerificationError(f"unsupported MMR profile: expected {AKG_MMR_V2_PROFILE_ID}")
        leaf_index = proof["leaf_index"]
        total_leaves = proof["total_leaves"]
        if type(total_leaves) is not int or total_leaves <= 0:
            raise VerificationError("total_leaves must be a positive integer")
        if type(leaf_index) is not int or not 0 <= leaf_index < total_leaves:
            raise VerificationError("leaf_index must satisfy 0 <= leaf_index < total_leaves")
        hashes = proof["hashes"]
        directions = proof["directions"]
        if not isinstance(hashes, list) or not isinstance(directions, list):
            raise VerificationError("hashes and directions must be lists")
        if len(hashes) != len(directions):
            raise VerificationError("hashes and directions length mismatch")
        try:
            return bool(
                verify_mmr_v2_inclusion(
                    bytes(leaf),
                    leaf_index,
                    total_leaves,
                    hashes,
                    directions,
                    bytes(trusted_root).hex(),
                    AKG_MMR_V2_PROFILE_ID,
                )
            )
        except (ValueError, KeyError, TypeError) as error:
            raise VerificationError("invalid MMR proof encoding") from error


__all__ = [
    "MmrVerifier",
    "VerificationError",
    "SignedAttestationGate",
    "AuthorizationRejected",
    "FusedPerceptionSnapshot",
    "ObstacleDetection",
]
