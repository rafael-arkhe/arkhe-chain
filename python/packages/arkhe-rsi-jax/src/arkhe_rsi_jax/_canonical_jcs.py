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

import decimal
import json
import math
import unicodedata
from collections.abc import Mapping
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


def _jcs_encode_number(value: int | float) -> str:
    """Serializa número JSON segundo ECMAScript ``Number::toString`` (RFC 8785 §3.2.2.3)."""
    if isinstance(value, bool):
        raise CanonicalJcsError(
            f"Booleano não é número JCS válido: {value!r}",
            reason="unsupported_jcs_value_type",
        )
    if isinstance(value, int):
        if abs(value) > JCS_MAX_SAFE_INT:
            raise CanonicalJcsError(
                f"Inteiro fora da faixa segura IEEE-754 (±{JCS_MAX_SAFE_INT}) em JCS: {value!r}",
                reason="invalid_jcs_unsafe_integer",
            )
        return str(value)
    if not math.isfinite(value):
        raise CanonicalJcsError(
            f"Valor numérico não finito (NaN/Inf) proibido em JCS (RFC 8785): {value!r}",
            reason="invalid_jcs_non_finite_number",
        )
    if value == 0.0:
        return "0"
    sign = "-" if value < 0.0 else ""
    _, digit_tuple, exp = decimal.Decimal(repr(abs(value))).as_tuple()
    if not isinstance(exp, int):
        raise CanonicalJcsError(
            f"Valor numérico não finito proibido em JCS (RFC 8785): {value!r}",
            reason="invalid_jcs_non_finite_number",
        )
    raw_digits = "".join(str(d) for d in digit_tuple)
    digits = raw_digits.rstrip("0")
    exp += len(raw_digits) - len(digits)
    k = len(digits)
    n = k + exp
    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits
    e = n - 1
    mantissa = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
    return f"{sign}{mantissa}e{'+' if e > 0 else '-'}{abs(e)}"


def _jcs_normalize_utf8_nfc(text: str) -> str:
    """Valida codificação UTF-8 estrita e normaliza string em Unicode NFC (UTF-8 -> NFC -> JCS)."""
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise CanonicalJcsError(
            f"String inválida em UTF-8 proibida em JCS (RFC 8785): {text!r}",
            reason="invalid_jcs_utf8_string",
        ) from exc
    return unicodedata.normalize("NFC", text)


def _jcs_encode_value(value: Any) -> str:
    """Serializa valor JSON sob disciplina ``UTF-8 -> NFC -> JCS`` (RFC 8785) com semântica fechada."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _jcs_encode_number(value)
    if isinstance(value, str):
        return json.dumps(_jcs_normalize_utf8_nfc(value), ensure_ascii=False, allow_nan=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_encode_value(item) for item in value) + "]"
    if isinstance(value, Mapping):
        normalized_items: dict[str, Any] = {}
        for key, item_value in value.items():
            if not isinstance(key, str):
                raise CanonicalJcsError(
                    f"Chave de objeto JCS deve ser string: {key!r}",
                    reason="invalid_jcs_object_key",
                )
            normalized_key = _jcs_normalize_utf8_nfc(key)
            if normalized_key in normalized_items:
                raise CanonicalJcsError(
                    f"Colisão de chaves após normalização NFC em JCS (RFC 8785): {normalized_key!r}",
                    reason="jcs_nfc_key_collision",
                )
            normalized_items[normalized_key] = item_value
        sorted_keys = sorted(normalized_items, key=lambda k: k.encode("utf-16-be"))
        members = [
            f"{json.dumps(k, ensure_ascii=False, allow_nan=False)}:{_jcs_encode_value(normalized_items[k])}"
            for k in sorted_keys
        ]
        return "{" + ",".join(members) + "}"
    raise CanonicalJcsError(
        f"Tipo não suportado para serialização JCS (RFC 8785): {type(value).__name__}",
        reason="unsupported_jcs_value_type",
    )


def canonical_jcs_bytes(payload: Any) -> bytes:
    """Serializa payload em bytes UTF-8 canônicos sob disciplina ``UTF-8 -> NFC -> JCS`` (RFC 8785)."""
    return _jcs_encode_value(payload).encode("utf-8")


def _reject_json_constant(constant: str) -> Any:
    """Rejeita constantes JSON não finitas (NaN/Infinity/-Infinity) em modo fail-closed."""
    raise CanonicalJcsError(
        f"Constante JSON não finita proibida (RFC 8259 / F0-I03): {constant!r}",
        reason="invalid_jcs_non_finite_number",
    )


def _parse_strict_finite_float(token: str) -> float:
    """Converte literal float JSON rejeitando overflow IEEE-754 (ex.: ``1e309``, ``-1e309``)."""
    value = float(token)
    if not math.isfinite(value):
        raise CanonicalJcsError(
            "Literal numérico JSON não finito (overflow IEEE-754) proibido (RFC 8259 / F0-I03): "
            f"{token!r}",
            reason="invalid_jcs_non_finite_number",
        )
    return value


def _validate_strict_utf8_tree(value: Any) -> None:
    """Valida UTF-8 estrito em O(N) tempo / O(D) espaço preservando strings NFD brutas."""
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise CanonicalJcsError(
                f"String inválida em UTF-8 proibida em JCS (RFC 8785): {value!r}",
                reason="invalid_jcs_utf8_string",
            ) from exc
        return
    if isinstance(value, list):
        for item in value:
            _validate_strict_utf8_tree(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                _validate_strict_utf8_tree(key)
            _validate_strict_utf8_tree(item)


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves duplicadas literais e colisões após normalização Unicode NFC."""
    result: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        normalized_key = _jcs_normalize_utf8_nfc(key)
        if normalized_key in seen_nfc:
            if seen_nfc[normalized_key] == key:
                raise CanonicalJcsError(
                    f"Chave JSON duplicada proibida (RFC 8785 / F0-I03): {key!r}",
                    reason="json_duplicate_key",
                )
            raise CanonicalJcsError(
                f"Colisão de chaves JSON após normalização NFC (RFC 8785 / F0-I03): "
                f"{seen_nfc[normalized_key]!r} vs {key!r} -> {normalized_key!r}",
                reason="jcs_nfc_key_collision",
            )
        seen_nfc[normalized_key] = key
        result[key] = value
    return result


def strict_json_loads(raw: str | bytes | bytearray) -> Any:
    """Decodifica JSON em modo fail-closed (RFC 8259 / RFC 8785 / ``F0-I03``).

    Contrato normativo:
    - Aceita ``str``, ``bytes`` ou ``bytearray`` (validando UTF-8 estrito na entrada e nos
      valores string decodificados contra *lone surrogates* ``\\ud800``..``\\udfff`` com
      ``CanonicalJcsError(reason="invalid_jcs_utf8_string")``, preservando strings NFD
      brutas na entrada e delegando normalização NFC a ``canonical_jcs_bytes()``);
    - Rejeita constantes numéricas não finitas (``NaN``, ``Infinity``, ``-Infinity``) e
      literais com *overflow* IEEE-754 (``1e309``, ``-1e309``) via ``parse_float`` com
      ``CanonicalJcsError(reason="invalid_jcs_non_finite_number")``;
    - Rejeita chaves duplicadas literais com
      ``CanonicalJcsError(reason="json_duplicate_key")``;
    - Rejeita colisões de chaves após normalização Unicode NFC com
      ``CanonicalJcsError(reason="jcs_nfc_key_collision")``.
    """
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise CanonicalJcsError(
                f"Payload JSON inválido em UTF-8 estrito: {exc}",
                reason="invalid_jcs_utf8_string",
            ) from exc
    elif isinstance(raw, str):
        try:
            raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise CanonicalJcsError(
                f"Payload JSON inválido em UTF-8 estrito: {exc}",
                reason="invalid_jcs_utf8_string",
            ) from exc
        text = raw
    else:
        raise TypeError(
            f"strict_json_loads espera str, bytes ou bytearray, recebido {type(raw).__name__}"
        )
    parsed = json.loads(
        text,
        object_pairs_hook=_strict_object_pairs_hook,
        parse_constant=_reject_json_constant,
        parse_float=_parse_strict_finite_float,
    )
    _validate_strict_utf8_tree(parsed)
    return parsed


__all__ = [
    "JCS_MAX_SAFE_INT",
    "CanonicalJcsError",
    "canonical_jcs_bytes",
    "strict_json_loads",
]
