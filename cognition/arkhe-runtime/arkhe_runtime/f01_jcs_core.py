"""Núcleo canônico stdlib F0.1 B27 (`UTF-8 -> NFC -> RFC 8785 JCS -> SHA-256`).

Fonte única sem dependências externas compartilhada entre `experiment_contract.py`
e `ops/merge_gate/readonly_actiongate.py`. Todas as validações são estritamente
*fail-closed* sob o invariante `F0-I03`:

- Rejeita entradas não textuais, UTF-8 inválido e surrogates UTF-16 isolados;
- Rejeita constantes não finitas (`NaN`, `Infinity`, `-Infinity`) e overflow IEEE-754;
- Rejeita inteiros fora da faixa segura IEEE-754 (`±9_007_199_254_740_991`);
- Rejeita chaves duplicadas exatas e colisões de chaves após normalização Unicode NFC;
- Serializa números segundo ECMAScript `Number::toString` (RFC 8785 §3.2.2.3) e ordena
  chaves de objetos por code units UTF-16 big-endian.
"""

from __future__ import annotations

import decimal
import hashlib
import json
import math
import unicodedata
from collections.abc import Collection, Mapping
from typing import Any

JCS_MAX_SAFE_INT = 9_007_199_254_740_991
STRICT_HEX_LOWER_CHARS: frozenset[str] = frozenset("0123456789abcdef")
STRICT_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")


class F01JcsCanonicalizationError(ValueError):
    """Erro fail-closed do núcleo canônico F0.1 B27 (`UTF-8 -> NFC -> JCS`)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "contract_violation",
        invariant: str = "F0-I03",
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


def normalize_utf8_nfc(text: str) -> str:
    """Valida codificação UTF-8 estrita e normaliza string em Unicode NFC (`UTF-8 -> NFC`)."""
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise F01JcsCanonicalizationError(
            f"String inválida em UTF-8 proibida em JCS (RFC 8785): {text!r}",
            reason="invalid_jcs_utf8_string",
            invariant="F0-I03",
        ) from exc
    return unicodedata.normalize("NFC", text)


def _jcs_encode_number(value: int | float) -> str:
    """Serializa número JSON segundo ECMAScript `Number::toString` (RFC 8785 §3.2.2.3)."""
    if isinstance(value, bool):
        raise F01JcsCanonicalizationError(
            f"Booleano não é número JCS válido: {value!r}",
            reason="unsupported_jcs_value_type",
            invariant="F0-I03",
        )
    if isinstance(value, int):
        if abs(value) > JCS_MAX_SAFE_INT:
            raise F01JcsCanonicalizationError(
                f"Inteiro fora da faixa segura IEEE-754 (±{JCS_MAX_SAFE_INT}) em JCS: {value!r}",
                reason="invalid_jcs_unsafe_integer",
                invariant="F0-I03",
            )
        return str(value)
    if not math.isfinite(value):
        raise F01JcsCanonicalizationError(
            f"Valor numérico não finito (NaN/Inf) proibido em JCS (RFC 8785): {value!r}",
            reason="invalid_jcs_non_finite_number",
            invariant="F0-I03",
        )
    if value == 0.0:
        return "0"
    sign = "-" if value < 0.0 else ""
    _, digit_tuple, exp = decimal.Decimal(repr(abs(value))).as_tuple()
    if not isinstance(exp, int):
        raise F01JcsCanonicalizationError(
            f"Valor numérico não finito proibido em JCS (RFC 8785): {value!r}",
            reason="invalid_jcs_non_finite_number",
            invariant="F0-I03",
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


def _jcs_encode_value(value: Any) -> str:
    """Serializa valor JSON sob disciplina `UTF-8 -> NFC -> JCS` (RFC 8785) com semântica fechada."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _jcs_encode_number(value)
    if isinstance(value, str):
        return json.dumps(normalize_utf8_nfc(value), ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_encode_value(item) for item in value) + "]"
    if isinstance(value, Mapping):
        normalized_items: dict[str, Any] = {}
        for key, item_value in value.items():
            if not isinstance(key, str):
                raise F01JcsCanonicalizationError(
                    f"Chave de objeto JCS deve ser string: {key!r}",
                    reason="invalid_jcs_object_key",
                    invariant="F0-I03",
                )
            normalized_key = normalize_utf8_nfc(key)
            if normalized_key in normalized_items:
                raise F01JcsCanonicalizationError(
                    f"Colisão de chaves após normalização NFC em JCS (RFC 8785): {normalized_key!r}",
                    reason="jcs_nfc_key_collision",
                    invariant="F0-I03",
                )
            normalized_items[normalized_key] = item_value
        sorted_keys = sorted(normalized_items, key=lambda k: k.encode("utf-16-be"))
        members = [
            f"{json.dumps(k, ensure_ascii=False)}:{_jcs_encode_value(normalized_items[k])}"
            for k in sorted_keys
        ]
        return "{" + ",".join(members) + "}"
    raise F01JcsCanonicalizationError(
        f"Tipo não suportado para serialização JCS (RFC 8785): {type(value).__name__}",
        reason="unsupported_jcs_value_type",
        invariant="F0-I03",
    )


def jcs_canonical_bytes(payload: Any) -> bytes:
    """Serializa payload em bytes UTF-8 canônicos sob disciplina `UTF-8 -> NFC -> JCS` (RFC 8785)."""
    return _jcs_encode_value(payload).encode("utf-8")


def _validate_strict_json_utf8(value: Any) -> None:
    """Valida recursivamente que toda string decodificada de JSON é UTF-8 estrita (sem surrogates)."""
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise F01JcsCanonicalizationError(
                f"String inválida em UTF-8 proibida na desserialização F0.1: {value!r}",
                reason="invalid_jcs_utf8_string",
                invariant="F0-I03",
            ) from exc
    elif isinstance(value, list):
        for item in value:
            _validate_strict_json_utf8(item)
    elif isinstance(value, dict):
        for item in value.values():
            _validate_strict_json_utf8(item)


def strict_json_loads(raw: str) -> Any:
    """Desserializa JSON estritamente sob disciplina F0.1 (`UTF-8 -> NFC -> JCS`), fail-closed."""
    if not isinstance(raw, str):
        raise F01JcsCanonicalizationError(
            f"Entrada JSON estrita F0.1 deve ser str, obtido {type(raw).__name__}",
            reason="invalid_strict_json_input",
            invariant="F0-I03",
        )
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise F01JcsCanonicalizationError(
            "Entrada JSON inválida em UTF-8 proibida sob disciplina F0.1",
            reason="invalid_jcs_utf8_string",
            invariant="F0-I03",
        ) from exc

    def _reject_non_finite_constant(token: str) -> Any:
        raise F01JcsCanonicalizationError(
            f"Constante JSON não finita proibida sob disciplina F0.1: {token!r}",
            reason="invalid_jcs_non_finite_number",
            invariant="F0-I03",
        )

    def _parse_strict_finite_float(token: str) -> float:
        val = float(token)
        if not math.isfinite(val):
            raise F01JcsCanonicalizationError(
                "Literal numérico JSON não finito (overflow IEEE-754) proibido sob disciplina F0.1: "
                f"{token!r}",
                reason="invalid_jcs_non_finite_number",
                invariant="F0-I03",
            )
        return val

    def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        seen_raw_keys: set[str] = set()
        for key, value in pairs:
            normalized_key = normalize_utf8_nfc(key)
            if key in seen_raw_keys:
                raise F01JcsCanonicalizationError(
                    f"Chave JSON duplicada proibida sob disciplina F0.1: {key!r}",
                    reason="jcs_duplicate_key",
                    invariant="F0-I03",
                )
            if normalized_key in result:
                raise F01JcsCanonicalizationError(
                    "Colisão de chaves JSON após normalização NFC proibida sob disciplina F0.1: "
                    f"{normalized_key!r}",
                    reason="jcs_nfc_key_collision",
                    invariant="F0-I03",
                )
            seen_raw_keys.add(key)
            result[normalized_key] = value
        return result

    try:
        parsed = json.loads(
            raw,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_strict_finite_float,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except F01JcsCanonicalizationError:
        raise
    except json.JSONDecodeError as exc:
        raise F01JcsCanonicalizationError(
            f"JSON inválido sob disciplina F0.1: {exc}",
            reason="invalid_json_syntax",
            invariant="F0-I03",
        ) from exc

    _validate_strict_json_utf8(parsed)
    return parsed


def is_strict_hex(
    value: Any,
    expected_len: int | None = None,
    *,
    length: int | None = None,
    allowed_lengths: Collection[int] | None = None,
    lowercase_only: bool = True,
    even_length: bool = True,
    allow_empty: bool = False,
    allow_0x_prefix: bool = False,
    allow_sha256_prefix: bool = False,
) -> bool:
    """Valida string hexadecimal estrita sob disciplina F0.1, rejeitando qualquer whitespace."""
    if not isinstance(value, str):
        return False
    body = value
    if allow_sha256_prefix and body.startswith("sha256:"):
        body = body[7:]
    elif allow_0x_prefix and body.startswith("0x"):
        body = body[2:]
    if expected_len is not None and length is not None and expected_len != length:
        return False
    target_len = expected_len if expected_len is not None else length
    if target_len is not None:
        if isinstance(target_len, bool) or not isinstance(target_len, int) or target_len <= 0:
            return False
        if len(body) != target_len:
            return False
    if allowed_lengths is not None and len(body) not in allowed_lengths:
        return False
    if not allow_empty and not body:
        return False
    if target_len is None and even_length and (len(body) % 2) != 0:
        return False
    charset = STRICT_HEX_LOWER_CHARS if lowercase_only else STRICT_HEX_CHARS
    return all(ch in charset for ch in body)


def is_strict_sha256_hex(
    value: Any,
    *,
    allow_zero: bool = True,
    lowercase_only: bool = True,
    allow_0x_prefix: bool = False,
    allow_sha256_prefix: bool = False,
) -> bool:
    """Valida digest SHA-256 hexadecimal estrito de 64 caracteres, rejeitando whitespace interno."""
    if not is_strict_hex(
        value,
        expected_len=64,
        lowercase_only=lowercase_only,
        allow_0x_prefix=allow_0x_prefix,
        allow_sha256_prefix=allow_sha256_prefix,
    ):
        return False
    if not allow_zero:
        body = value
        if allow_sha256_prefix and body.startswith("sha256:"):
            body = body[7:]
        elif allow_0x_prefix and body.startswith("0x"):
            body = body[2:]
        if body == "0" * 64:
            return False
    return True


def decode_strict_hex_bytes(
    value: Any,
    expected_bytes: int | None = None,
    *,
    expected_len: int | None = None,
    lowercase_only: bool = True,
    allow_empty: bool = False,
    allow_0x_prefix: bool = False,
    allow_sha256_prefix: bool = False,
    field_name: str = "hex",
    reason: str = "invalid_strict_hex",
) -> bytes:
    """Decodifica string hexadecimal estrita em `bytes` sob disciplina F0.1, fail-closed.

    Valida `value` via `is_strict_hex(...)` antes de invocar `bytes.fromhex(...)`,
    rejeitando whitespace interno/externo, prefixos não autorizados, comprimento inválido
    ou caracteres fora do conjunto permitido com `F01JcsCanonicalizationError`.
    """
    target_len: int | None = expected_len
    if expected_bytes is not None:
        if (
            isinstance(expected_bytes, bool)
            or not isinstance(expected_bytes, int)
            or expected_bytes < 0
            or (expected_bytes == 0 and not allow_empty)
        ):
            raise F01JcsCanonicalizationError(
                f"expected_bytes inválido para {field_name}: {expected_bytes!r}",
                reason=reason,
                invariant="F0-I03",
            )
        derived_len = expected_bytes * 2
        if target_len is not None and target_len != derived_len:
            raise F01JcsCanonicalizationError(
                f"Comprimento hexadecimal conflitante para {field_name}: "
                f"expected_bytes={expected_bytes} vs expected_len={target_len}",
                reason=reason,
                invariant="F0-I03",
            )
        target_len = derived_len
    elif target_len is not None and (
        isinstance(target_len, bool)
        or not isinstance(target_len, int)
        or target_len < 0
        or (target_len == 0 and not allow_empty)
        or (target_len % 2) != 0
    ):
        raise F01JcsCanonicalizationError(
            f"expected_len inválido para {field_name}: {target_len!r}",
            reason=reason,
            invariant="F0-I03",
        )

    strict_len = target_len if (target_len is not None and target_len > 0) else None
    if not is_strict_hex(
        value,
        expected_len=strict_len,
        lowercase_only=lowercase_only,
        even_length=True,
        allow_empty=allow_empty,
        allow_0x_prefix=allow_0x_prefix,
        allow_sha256_prefix=allow_sha256_prefix,
    ):
        raise F01JcsCanonicalizationError(
            f"Hexadecimal estrito inválido para {field_name} (tipo={type(value).__name__})",
            reason=reason,
            invariant="F0-I03",
        )

    body = value
    if allow_sha256_prefix and body.startswith("sha256:"):
        body = body[7:]
    elif allow_0x_prefix and body.startswith("0x"):
        body = body[2:]

    if target_len == 0 and body != "":
        raise F01JcsCanonicalizationError(
            f"Hexadecimal estrito inválido para {field_name}: esperado vazio",
            reason=reason,
            invariant="F0-I03",
        )

    return bytes.fromhex(body)


def parse_strict_hex_bytes(value: str, *, expected_bytes: int) -> bytes:
    """Valida e decodifica hexadecimal minúsculo estrito de tamanho fixo em `bytes`.

    Rejeita fail-closed (`F01JcsCanonicalizationError`, subclasse de `ValueError`)
    entradas não-string, `\\n`, whitespace interno/externo, maiúsculas, prefixos
    (`0x`/`sha256:`), caracteres não-hexadecimais ou comprimento diferente de
    `expected_bytes * 2`.
    """
    return decode_strict_hex_bytes(
        value,
        expected_bytes=expected_bytes,
        lowercase_only=True,
        allow_empty=False,
        allow_0x_prefix=False,
        allow_sha256_prefix=False,
    )


def require_strict_non_neg_int(
    value: Any,
    field_name: str = "value",
    *,
    min_value: int = 0,
    max_value: int | None = None,
    reason: str = "invalid_strict_non_neg_int",
) -> int:
    """Valida inteiro não-negativo estrito (rejeitando `bool` e fora da faixa), fail-closed."""
    if isinstance(min_value, bool) or not isinstance(min_value, int) or min_value < 0:
        raise F01JcsCanonicalizationError(
            f"min_value inválido para {field_name}: {min_value!r}",
            reason=reason,
            invariant="F0-I03",
        )
    if max_value is not None and (
        isinstance(max_value, bool) or not isinstance(max_value, int) or max_value < min_value
    ):
        raise F01JcsCanonicalizationError(
            f"max_value inválido para {field_name}: {max_value!r}",
            reason=reason,
            invariant="F0-I03",
        )
    if isinstance(value, bool) or not isinstance(value, int):
        raise F01JcsCanonicalizationError(
            f"{field_name} deve ser inteiro não-negativo estrito (sem bool), "
            f"obtido {type(value).__name__}: {value!r}",
            reason=reason,
            invariant="F0-I03",
        )
    if value < min_value or (max_value is not None and value > max_value):
        bounds = f"[{min_value}, {max_value}]" if max_value is not None else f">= {min_value}"
        raise F01JcsCanonicalizationError(
            f"{field_name} fora da faixa permitida ({bounds}): {value!r}",
            reason=reason,
            invariant="F0-I03",
        )
    return value


def require_finite_float(
    value: Any,
    field_name: str = "value",
    *,
    min_value: float | None = None,
    max_value: float | None = None,
    reason: str = "invalid_finite_float",
) -> float:
    """Valida escalar numérico finito (rejeitando `bool`, `NaN`, `Inf` e overflow), fail-closed."""
    min_bound: float | None = None
    if min_value is not None:
        if isinstance(min_value, bool) or not isinstance(min_value, (int, float)):
            raise F01JcsCanonicalizationError(
                f"min_value inválido para {field_name}: {min_value!r}",
                reason=reason,
                invariant="F0-I03",
            )
        try:
            min_bound = float(min_value)
        except OverflowError as exc:
            raise F01JcsCanonicalizationError(
                f"min_value excede limite finito de float para {field_name}: {min_value!r}",
                reason=reason,
                invariant="F0-I03",
            ) from exc
        if not math.isfinite(min_bound):
            raise F01JcsCanonicalizationError(
                f"min_value inválido para {field_name}: {min_value!r}",
                reason=reason,
                invariant="F0-I03",
            )

    max_bound: float | None = None
    if max_value is not None:
        if isinstance(max_value, bool) or not isinstance(max_value, (int, float)):
            raise F01JcsCanonicalizationError(
                f"max_value inválido para {field_name}: {max_value!r}",
                reason=reason,
                invariant="F0-I03",
            )
        try:
            max_bound = float(max_value)
        except OverflowError as exc:
            raise F01JcsCanonicalizationError(
                f"max_value excede limite finito de float para {field_name}: {max_value!r}",
                reason=reason,
                invariant="F0-I03",
            ) from exc
        if not math.isfinite(max_bound) or (min_bound is not None and max_bound < min_bound):
            raise F01JcsCanonicalizationError(
                f"max_value inválido para {field_name}: {max_value!r}",
                reason=reason,
                invariant="F0-I03",
            )

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise F01JcsCanonicalizationError(
            f"{field_name} deve ser número finito (sem bool), "
            f"obtido {type(value).__name__}: {value!r}",
            reason=reason,
            invariant="F0-I03",
        )
    try:
        numeric = float(value)
    except OverflowError as exc:
        raise F01JcsCanonicalizationError(
            f"{field_name} excede limite finito de float: {value!r}",
            reason=reason,
            invariant="F0-I03",
        ) from exc
    if not math.isfinite(numeric):
        raise F01JcsCanonicalizationError(
            f"{field_name} deve ser número finito (NaN/Inf proibido): {value!r}",
            reason=reason,
            invariant="F0-I03",
        )
    if (min_bound is not None and numeric < min_bound) or (
        max_bound is not None and numeric > max_bound
    ):
        if min_bound is not None and max_bound is not None:
            bounds = f"[{min_bound}, {max_bound}]"
        elif min_bound is not None:
            bounds = f">= {min_bound}"
        else:
            bounds = f"<= {max_bound}"
        raise F01JcsCanonicalizationError(
            f"{field_name} fora da faixa permitida ({bounds}): {value!r}",
            reason=reason,
            invariant="F0-I03",
        )
    return 0.0 if numeric == 0.0 else numeric


def require_finite_non_neg_float(
    value: Any,
    field_name: str = "value",
    *,
    min_value: float = 0.0,
    max_value: float | None = None,
    reason: str = "invalid_finite_non_neg_float",
) -> float:
    """Valida escalar numérico finito não-negativo (sem `bool`, `NaN`/`Inf`), fail-closed."""
    if isinstance(min_value, bool) or not isinstance(min_value, (int, float)):
        raise F01JcsCanonicalizationError(
            f"min_value inválido para {field_name}: {min_value!r}",
            reason=reason,
            invariant="F0-I03",
        )
    try:
        min_bound = float(min_value)
    except OverflowError as exc:
        raise F01JcsCanonicalizationError(
            f"min_value excede limite finito de float para {field_name}: {min_value!r}",
            reason=reason,
            invariant="F0-I03",
        ) from exc
    if not math.isfinite(min_bound) or min_bound < 0.0:
        raise F01JcsCanonicalizationError(
            f"min_value deve ser finito e >= 0.0 para {field_name}: {min_value!r}",
            reason=reason,
            invariant="F0-I03",
        )
    return require_finite_float(
        value,
        field_name,
        min_value=min_bound,
        max_value=max_value,
        reason=reason,
    )


def sha256_jcs_canonical(payload: Any) -> str:
    """Calcula digest SHA-256 (64 hex minúsculos) sobre `UTF-8 -> NFC -> JCS` (RFC 8785) fail-closed."""
    return hashlib.sha256(jcs_canonical_bytes(payload)).hexdigest()


__all__ = [
    "JCS_MAX_SAFE_INT",
    "STRICT_HEX_CHARS",
    "STRICT_HEX_LOWER_CHARS",
    "F01JcsCanonicalizationError",
    "decode_strict_hex_bytes",
    "is_strict_hex",
    "is_strict_sha256_hex",
    "jcs_canonical_bytes",
    "normalize_utf8_nfc",
    "parse_strict_hex_bytes",
    "require_finite_float",
    "require_finite_non_neg_float",
    "require_strict_non_neg_int",
    "sha256_jcs_canonical",
    "strict_json_loads",
]
