"""Verificação offline MMR e gate de autorização assinado apoiados por `arkhe-native` e `arkhe-attestation`."""

from __future__ import annotations

from arkhe_attestation.gate import AuthorizationRejected, SignedAttestationGate
from arkhe_native import verify_mmr_v2_inclusion

from .perception import FusedPerceptionSnapshot, ObstacleDetection


class VerificationError(ValueError):
    """Erro determinístico levantado na validação de provas MMR."""


def _normalize_hash_hex(item: object) -> str:
    if isinstance(item, str):
        raw = bytes.fromhex(item)
    elif isinstance(item, (bytes, bytearray)):
        raw = bytes(item)
    elif isinstance(item, list):
        raw = bytes(item)
    else:
        raise VerificationError("each MMR proof hash must be a 32-byte sequence or hex string")
    if len(raw) != 32:
        raise VerificationError("each MMR proof hash must contain 32 bytes")
    return raw.hex()


class MmrVerifier:
    """Verificador `AKG-MMR-v2` apoiado diretamente pelo kernel Rust `arkhe-native`."""

    def __init__(self, _module_path: object = None) -> None:
        # Mantém parâmetro opcional apenas para compatibilidade de assinatura legada.
        pass

    def verify(self, leaf: bytes, proof: dict, trusted_root: bytes) -> bool:
        if not isinstance(proof, dict) or proof.get("profile") != "AKG-MMR-v2":
            raise VerificationError("proof must declare profile 'AKG-MMR-v2'")
        if len(trusted_root) != 32:
            raise VerificationError("trusted_root must contain 32 bytes")
        if len(leaf) > 65536:
            raise VerificationError("proof request exceeds 64 KiB")
        leaf_index = proof.get("leaf_index")
        total_leaves = proof.get("total_leaves")
        hashes = proof.get("hashes")
        directions = proof.get("directions")
        if type(total_leaves) is not int or total_leaves <= 0:
            raise VerificationError("total_leaves must be a positive integer")
        if type(leaf_index) is not int or not 0 <= leaf_index < total_leaves:
            raise VerificationError("leaf_index out of bounds for total_leaves")
        if not isinstance(hashes, list) or not isinstance(directions, list):
            raise VerificationError("hashes and directions must be lists")
        if len(hashes) != len(directions) or not all(isinstance(d, str) for d in directions):
            raise VerificationError("hashes and directions must have matching lengths")
        try:
            hashes_hex = [_normalize_hash_hex(h) for h in hashes]
            return bool(
                verify_mmr_v2_inclusion(
                    leaf,
                    leaf_index,
                    total_leaves,
                    hashes_hex,
                    directions,
                    trusted_root.hex(),
                    proof["profile"],
                )
            )
        except VerificationError:
            raise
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
