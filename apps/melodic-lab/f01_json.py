"""Primitivas puras de stdlib para JSON estrito F0.1/F0.2 (UTF-8 -> NFC -> JCS).

Módulo compartilhado entre ``arkhe_melodic_pipeline.py``, ``preflight_check.py``
e ``audit_report.py`` sem dependências opcionais fora da biblioteca padrão.
"""

from __future__ import annotations

import json
import math
import unicodedata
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
    return isinstance(value, int) and not isinstance(value, bool)


def is_strict_finite_number(value: Any) -> bool:
    """Retorna True somente se ``value`` for ``int``/``float`` finito (rejeita ``bool``)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _normalize_utf8_nfc_str(value: str) -> str:
    """Valida UTF-8 estrito (rejeita surrogates isolados) e normaliza em Unicode NFC."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"String inválida para UTF-8 estrito: {exc}") from exc
    return unicodedata.normalize("NFC", value)


def normalize_nfc_structure(obj: Any) -> Any:
    """Normaliza recursivamente estruturas JSON segundo o contrato UTF-8 -> NFC -> JCS.

    Contrato normativo (F0.1/F0.2):
    - Validação UTF-8 estrita e normalização Unicode NFC em chaves e strings;
    - Rejeição fail-closed de colisão de chaves após normalização NFC;
    - Rejeição fail-closed de floats não finitos (NaN, +Inf, -Inf).
    """
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError(
                f"Valor numérico não finito proibido em serialização canônica: {obj!r}"
            )
        return 0.0 if obj == 0.0 else obj
    if isinstance(obj, str):
        return _normalize_utf8_nfc_str(obj)
    if isinstance(obj, (list, tuple)):
        return [normalize_nfc_structure(item) for item in obj]
    if isinstance(obj, dict):
        normalized: dict[str, Any] = {}
        for raw_key, raw_val in obj.items():
            if not isinstance(raw_key, str):
                raise ValueError(
                    f"Chave JSON deve ser string UTF-8, recebido: {type(raw_key).__name__}"
                )
            norm_key = _normalize_utf8_nfc_str(raw_key)
            if norm_key in normalized:
                raise ValueError(f"Colisão de chave após normalização NFC: {norm_key!r}")
            normalized[norm_key] = normalize_nfc_structure(raw_val)
        return normalized
    raise TypeError(f"Tipo não suportado em serialização canônica JSON: {type(obj).__name__}")


def _reject_non_finite_json_constant(token: str) -> Any:
    """Rejeita constantes JSON não finitas (NaN, Infinity, -Infinity) sob F0.1."""
    raise ValueError(f"Constante JSON não finita proibida sob F0.1: {token!r}")


def _strict_json_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves duplicadas e colisões pós-NFC ao decodificar objetos JSON (F0.1)."""
    result: dict[str, Any] = {}
    for raw_key, raw_val in pairs:
        norm_key = _normalize_utf8_nfc_str(raw_key)
        if norm_key in result:
            raise ValueError(
                f"Chave JSON duplicada ou colisão pós-NFC proibida sob F0.1: {norm_key!r}"
            )
        result[norm_key] = raw_val
    return result


def loads_strict_json(raw: str | bytes | bytearray) -> Any:
    """Decodifica JSON em modo fail-closed sob disciplina F0.1 (UTF-8 -> NFC -> JCS).

    Rejeita com ValueError:
    - entrada que não seja texto/bytes UTF-8 estrito (incluindo surrogates isolados);
    - constantes não finitas (NaN, Infinity, -Infinity) e overflow para infinito;
    - chaves duplicadas e colisões de chaves após normalização Unicode NFC.
    """
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"Entrada JSON inválida para UTF-8 estrito: {exc}") from exc
    elif isinstance(raw, str):
        try:
            raw.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"Entrada JSON inválida para UTF-8 estrito: {exc}") from exc
        text = raw
    else:
        raise ValueError(f"Entrada JSON deve ser string UTF-8, recebido: {type(raw).__name__}")
    parsed = json.loads(
        text,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_strict_json_object_pairs_hook,
    )
    return normalize_nfc_structure(parsed)


def dumps_strict_json(
    obj: Any,
    *,
    indent: int | None = None,
    sort_keys: bool = True,
    separators: tuple[str, str] | None = (",", ":"),
) -> str:
    """Serializa JSON em modo fail-closed sob disciplina F0.1 (UTF-8 -> NFC -> JCS, allow_nan=False)."""
    normalized = normalize_nfc_structure(obj)
    dump_kwargs: dict[str, Any] = {
        "sort_keys": sort_keys,
        "ensure_ascii": False,
        "allow_nan": False,
    }
    if indent is not None:
        dump_kwargs["indent"] = indent
    elif separators is not None:
        dump_kwargs["separators"] = separators
    return json.dumps(normalized, **dump_kwargs)


def canonical(obj: Any) -> str:
    """Serialização canônica (UTF-8 -> NFC -> JCS / RFC 8785, allow_nan=False).

    Rejeita valores não finitos (NaN/Infinity), strings UTF-8 inválidas e
    colisões de chaves após normalização Unicode NFC.
    """
    return dumps_strict_json(obj, sort_keys=True, separators=(",", ":"))
