"""Adaptador fino de MMR (`AKG-MMR-v2`) sobre o SDK PyO3 canônico `arkhe_attestation.mmr`."""

from __future__ import annotations

from typing import Any

from arkhe_attestation import mmr as _arkhe_mmr


def leaf_hash(data: str | bytes) -> bytes:
    """Normaliza um registro em folha de 32 bytes (BLAKE3) para o MMR canônico."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    return _arkhe_mmr.blake3_digest(raw)


def peaks(leaves: list[bytes]) -> list[bytes]:
    return _arkhe_mmr.mmr_v2_peaks(leaves)


def root(leaves: list[bytes]) -> bytes:
    return _arkhe_mmr.mmr_v2_root(leaves)


def gen_proof(leaves: list[bytes], index: int) -> dict[str, Any]:
    """Gera prova de inclusão canônica `AKG-MMR-v2` via Rust `arkhe-verify-core`."""
    n = len(leaves)
    if not 0 <= index < n:
        raise IndexError(index)
    return _arkhe_mmr.mmr_v2_inclusion_proof(leaves, index)


def verify_proof(leaf: bytes, proof: dict[str, Any], expected_root: bytes) -> bool:
    """Verifica prova de inclusão `AKG-MMR-v2` em modo fail-closed via PyO3."""
    return _arkhe_mmr.mmr_v2_verify_inclusion_proof(leaf, proof, expected_root)
