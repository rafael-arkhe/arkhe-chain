"""Serialização canônica determinística ``UTF-8 -> NFC -> JCS`` (RFC 8785 / ``F0-I03``).

Alinhada à semântica normativa de
``cognition/arkhe-runtime/arkhe_runtime/experiment_contract.py::jcs_canonical_bytes``:
- Validação UTF-8 estrita e normalização recursiva Unicode NFC em chaves e valores;
- Rejeição fail-closed de colisão de chaves após normalização NFC;
- Ordenação de chaves de objetos por code units UTF-16 (RFC 8785 §3.2.3);
- Serialização numérica ECMAScript ``Number::toString`` (RFC 8785 §3.2.2.3) com
  normalização ``-0.0 -> 0`` e rejeição de ``NaN``/``Inf`` e inteiros fora da
  faixa segura IEEE-754 (``±(2^53 - 1)``).
"""

from __future__ import annotations

from typing import Any

JCS_MAX_SAFE_INT = 9_007_199_254_740_991


class CanonicalJcsError(ValueError):
    """Erro determinístico fail-closed para violações de serialização JCS (RFC 8785 / F0-I03)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "jcs_canonicalization_error",
        invariant: str = "F0-I03",
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


def canonical_jcs_bytes(payload: Any) -> bytes:
    """Serializa payload em bytes UTF-8 canônicos sob disciplina ``UTF-8 -> NFC -> JCS`` (RFC 8785)."""
    raise NotImplementedError("canonical_jcs_bytes ainda não implementado (Commit 1: contrato)")


__all__ = [
    "JCS_MAX_SAFE_INT",
    "CanonicalJcsError",
    "canonical_jcs_bytes",
]
