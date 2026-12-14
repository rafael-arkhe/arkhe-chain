"""Verificação offline MMR e gate de autorização assinado apoiados por `arkhe-native` e `arkhe-attestation`."""

from __future__ import annotations

from arkhe_attestation.gate import AuthorizationRejected, SignedAttestationGate
from arkhe_native import mmr_v1_verify_proof

from .perception import FusedPerceptionSnapshot, ObstacleDetection


class VerificationError(ValueError):
    """Erro determinístico levantado na validação de provas MMR."""


class MmrVerifier:
    """Verificador MMR Profile v1 apoiado diretamente pelo kernel Rust `arkhe-native`."""

    def __init__(self, _module_path: object = None) -> None:
        # Mantém parâmetro opcional apenas para compatibilidade de assinatura legada.
        pass

    def verify(self, leaf: bytes, leaf_count: int, proof: list[dict], trusted_root: bytes) -> bool:
        if type(leaf_count) is not int or not 0 < leaf_count <= 0xFFFFFFFF:
            raise VerificationError("leaf_count must be a positive u32")
        if len(trusted_root) != 32:
            raise VerificationError("trusted_root must contain 32 bytes")
        if len(leaf) > 65536:
            raise VerificationError("proof request exceeds 64 KiB")
        try:
            return bool(mmr_v1_verify_proof(leaf, leaf_count, proof, trusted_root))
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
