"""Primitivas puras de stdlib para JSON estrito F0.1/F0.2 (UTF-8 -> NFC -> JCS).

Módulo compartilhado entre ``arkhe_melodic_pipeline.py``, ``preflight_check.py``
e ``audit_report.py`` sem dependências opcionais fora da biblioteca padrão.
"""

from __future__ import annotations

from typing import Any

__all__ = [
    "normalize_nfc_structure",
    "loads_strict_json",
    "dumps_strict_json",
    "canonical",
    "is_strict_int",
    "is_strict_finite_number",
]


def is_strict_int(value: Any) -> bool:
    """Retorna True somente se ``value`` for ``int`` estrito (rejeita ``bool``)."""
    raise NotImplementedError("Contrato F0.1/F0.2 pendente de implementação")


def is_strict_finite_number(value: Any) -> bool:
    """Retorna True somente se ``value`` for ``int``/``float`` finito (rejeita ``bool``)."""
    raise NotImplementedError("Contrato F0.1/F0.2 pendente de implementação")


def normalize_nfc_structure(obj: Any) -> Any:
    """Normaliza recursivamente estruturas JSON segundo o contrato UTF-8 -> NFC -> JCS.

    Contrato normativo (F0.1/F0.2):
    - Validação UTF-8 estrita e normalização Unicode NFC em chaves e strings;
    - Rejeição fail-closed de colisão de chaves após normalização NFC;
    - Rejeição fail-closed de floats não finitos (NaN, +Inf, -Inf).
    """
    raise NotImplementedError("Contrato F0.1/F0.2 pendente de implementação")


def loads_strict_json(raw: str | bytes | bytearray) -> Any:
    """Decodifica JSON em modo fail-closed sob disciplina F0.1 (UTF-8 -> NFC -> JCS).

    Rejeita com ValueError:
    - entrada que não seja texto/bytes UTF-8 estrito (incluindo surrogates isolados);
    - constantes não finitas (NaN, Infinity, -Infinity) e overflow para infinito;
    - chaves duplicadas e colisões de chaves após normalização Unicode NFC.
    """
    raise NotImplementedError("Contrato F0.1/F0.2 pendente de implementação")


def dumps_strict_json(
    obj: Any,
    *,
    indent: int | None = None,
    sort_keys: bool = True,
    separators: tuple[str, str] | None = (",", ":"),
) -> str:
    """Serializa JSON em modo fail-closed sob disciplina F0.1 (UTF-8 -> NFC -> JCS, allow_nan=False)."""
    raise NotImplementedError("Contrato F0.1/F0.2 pendente de implementação")


def canonical(obj: Any) -> str:
    """Serialização canônica (UTF-8 -> NFC -> JCS / RFC 8785, allow_nan=False).

    Rejeita valores não finitos (NaN/Infinity), strings UTF-8 inválidas e
    colisões de chaves após normalização Unicode NFC.
    """
    raise NotImplementedError("Contrato F0.1/F0.2 pendente de implementação")
