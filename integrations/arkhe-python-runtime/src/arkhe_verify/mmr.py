"""Offline verification against a trusted root via canonical PyO3 `arkhe-verify-core`."""

from __future__ import annotations

import json
from pathlib import Path

from arkhe_attestation import mmr as _arkhe_mmr


class VerificationError(ValueError):
    pass


class MmrVerifier:
    """Verificador MMR canônico apoiado diretamente no binding PyO3 de `arkhe-verify-core`.

    O parâmetro opcional ``module_path`` é mantido apenas para compatibilidade com
    chamadores que ainda passam um caminho de módulo WASM; a verificação é sempre
    executada pelo kernel Rust canônico ``arkhe-verify-core`` sem divergência.
    """

    def __init__(self, module_path: str | Path | None = None):
        self.module_path = Path(module_path) if module_path is not None else None

    def verify(self, leaf: bytes, leaf_count: int, proof: list[dict], trusted_root: bytes) -> bool:
        if type(leaf_count) is not int or not 0 < leaf_count <= 0xFFFFFFFF:
            raise VerificationError("leaf_count must be a positive u32")
        if len(trusted_root) != 32:
            raise VerificationError("trusted_root must contain 32 bytes")
        payload = json.dumps(
            {
                "leaf": list(leaf),
                "leaf_count": leaf_count,
                "proof": proof,
                "root": list(trusted_root),
            },
            allow_nan=False,
        ).encode()
        if len(payload) > 65536:
            raise VerificationError("proof request exceeds 64 KiB")
        try:
            return _arkhe_mmr.mmr_v1_verify_proof(leaf, leaf_count, proof, trusted_root)
        except (TypeError, ValueError) as error:
            raise VerificationError("invalid MMR proof encoding") from error
