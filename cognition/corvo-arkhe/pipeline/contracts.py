"""Contratos de schema, redação LGPD de PII e linhagem encadeada do ETL corvo-arkhe.

Define as fronteiras fail-closed entre os estágios do pipeline:
- `NormalizedLineRecord`: contrato dos registros emitidos em `normalized.jsonl`.
- `AtomRecord`: contrato mínimo obrigatório validado antes da atestação WormGraph.
- `redact_pii_line`: redação determinística de CPF, CNPJ, e-mail e telefone.
- `StageLineageEntry` e `PipelineLineageManifest`: manifesto de linhagem SHA-256
  encadeado entre estágios (`out/lineage_manifest.json`).
"""

from __future__ import annotations

import decimal
import hashlib
import json
import math
import os
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, ClassVar, TypeGuard

LINEAGE_SCHEMA_VERSION = "corvo-arkhe.lineage.v1"
JCS_MAX_SAFE_INT = (1 << 53) - 1
VALID_VERDICTS = frozenset({"Allow", "Reject"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

# Variantes Unicode de hífen/travessão normalizadas para '-' antes da redação LGPD.
_PII_DASH_TRANSLATION = str.maketrans(
    {
        "\u2010": "-",  # HYPHEN
        "\u2011": "-",  # NON-BREAKING HYPHEN
        "\u2012": "-",  # FIGURE DASH
        "\u2013": "-",  # EN DASH
        "\u2014": "-",  # EM DASH
        "\u2015": "-",  # HORIZONTAL BAR
        "\u2212": "-",  # MINUS SIGN
        "\ufe58": "-",  # SMALL EM DASH
        "\ufe63": "-",  # SMALL HYPHEN-MINUS
        "\uff0d": "-",  # FULLWIDTH HYPHEN-MINUS
    }
)

# Redação LGPD determinística (ordem evita colisões entre padrões numéricos).
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CNPJ_FMT_RE = re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b")
_CNPJ_LABELED_RE = re.compile(r"(?i)(\bcnpj\s*[:=-]?\s*)\d{14}\b")
_CPF_FMT_RE = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")
_CPF_LABELED_RE = re.compile(r"(?i)(\bcpf\s*[:=-]?\s*)\d{11}\b")
_PHONE_RE = re.compile(
    r"(?<![\w-])"
    r"(?:"
    r"(?:\+55[\s-]?)?\(\d{2}\)\s*(?:9\s*)?\d{4}[-\s]?\d{4}"
    r"|\+55[\s-]?\d{2}[\s-]+(?:9\s*)?\d{4}[-\s]?\d{4}"
    r"|\+55\d{10,11}"
    r"|\d{2}[\s-]+9\d{4}[-\s]?\d{4}"
    r"|\d{2}[\s-]+\d{4}-\d{4}"
    r"|9\d{4}-\d{4}"
    r")"
    r"(?![\w-])"
)


class SchemaValidationError(ValueError):
    """Erro fail-closed para violação de contrato de schema ou linhagem."""


def _jcs_normalize_utf8_nfc(text: str) -> str:
    """Valida codificação UTF-8 estrita e normaliza string em Unicode NFC (UTF-8 -> NFC -> JCS)."""
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise SchemaValidationError(
            f"string inválida em UTF-8 proibida em JCS (RFC 8785): {text!r}"
        ) from exc
    return unicodedata.normalize("NFC", text)


def _jcs_encode_number(value: int | float) -> str:
    """Serializa número JSON segundo ECMAScript `Number::toString` (RFC 8785 §3.2.2.3)."""
    if isinstance(value, bool):
        raise SchemaValidationError(f"booleano não é número JCS válido: {value!r}")
    if isinstance(value, int):
        if abs(value) > JCS_MAX_SAFE_INT:
            raise SchemaValidationError(
                f"inteiro fora da faixa segura IEEE-754 (±{JCS_MAX_SAFE_INT}) em JCS: {value!r}"
            )
        return str(value)
    if not math.isfinite(value):
        raise SchemaValidationError(
            f"valor numérico não finito (NaN/Inf) proibido em JCS (RFC 8785): {value!r}"
        )
    if value == 0.0:
        return "0"
    sign = "-" if value < 0.0 else ""
    _, digit_tuple, exp = decimal.Decimal(repr(abs(value))).as_tuple()
    if not isinstance(exp, int):
        raise SchemaValidationError(
            f"valor numérico não finito proibido em JCS (RFC 8785): {value!r}"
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
        return json.dumps(_jcs_normalize_utf8_nfc(value), ensure_ascii=False, allow_nan=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_encode_value(item) for item in value) + "]"
    if isinstance(value, Mapping):
        normalized_items: dict[str, Any] = {}
        for key, item_value in value.items():
            if not isinstance(key, str):
                raise SchemaValidationError(f"chave de objeto JCS deve ser string: {key!r}")
            normalized_key = _jcs_normalize_utf8_nfc(key)
            if normalized_key in normalized_items:
                raise SchemaValidationError(
                    f"colisão de chaves após normalização NFC em JCS (RFC 8785): {normalized_key!r}"
                )
            normalized_items[normalized_key] = item_value
        sorted_keys = sorted(normalized_items, key=lambda k: k.encode("utf-16-be"))
        members = [
            f"{json.dumps(k, ensure_ascii=False, allow_nan=False)}:{_jcs_encode_value(normalized_items[k])}"
            for k in sorted_keys
        ]
        return "{" + ",".join(members) + "}"
    raise SchemaValidationError(
        f"tipo não suportado para serialização JCS (RFC 8785): {type(value).__name__}"
    )


def canonical_jcs_bytes(payload: Any) -> bytes:
    """Serializa payload em bytes UTF-8 canônicos sob disciplina `UTF-8 -> NFC -> JCS` (RFC 8785)."""
    return _jcs_encode_value(payload).encode("utf-8")


def _reject_json_constant(constant: str) -> Any:
    """Rejeita fail-closed constantes numéricas não finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise SchemaValidationError(
        f"constante numérica JSON não finita proibida sob F0.1: {constant!r}"
    )


def _parse_strict_finite_float(raw_number: str) -> float:
    """Converte literal float JSON rejeitando overflow não finito (ex.: `1e309`, `-1e309`)."""
    value = float(raw_number)
    if not math.isfinite(value):
        raise SchemaValidationError(
            f"constante numérica JSON não finita (overflow IEEE-754) proibida sob F0.1: {raw_number!r}"
        )
    return value


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Valida chaves JSON com normalização NFC e rejeição fail-closed de duplicatas/colisões."""
    obj: dict[str, Any] = {}
    for raw_key, value in pairs:
        norm_key = _jcs_normalize_utf8_nfc(raw_key)
        if norm_key in obj:
            raise SchemaValidationError(
                f"chave JSON duplicada ou colisão pós-NFC proibida sob F0.1: {norm_key!r}"
            )
        obj[norm_key] = value
    return obj


def _normalize_strict_utf8_value(value: Any) -> Any:
    """Garante UTF-8 estrito e normalização NFC em todas as strings decodificadas (rejeita surrogates isolados)."""
    if isinstance(value, str):
        return _jcs_normalize_utf8_nfc(value)
    if isinstance(value, list):
        return [_normalize_strict_utf8_value(item) for item in value]
    if isinstance(value, dict):
        return {key: _normalize_strict_utf8_value(item) for key, item in value.items()}
    return value


def _prepare_strict_json_value(value: Any) -> Any:
    """Valida e normaliza payload sob disciplina F0.1 antes da serialização JSON estrita."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise SchemaValidationError(
                f"valor numérico não finito (NaN/Inf) proibido sob F0.1: {value!r}"
            )
        return value
    if isinstance(value, str):
        return _jcs_normalize_utf8_nfc(value)
    if isinstance(value, (list, tuple)):
        return [_prepare_strict_json_value(item) for item in value]
    if isinstance(value, Mapping):
        normalized_obj: dict[str, Any] = {}
        for raw_key, item_value in value.items():
            if not isinstance(raw_key, str):
                raise SchemaValidationError(f"chave de objeto JSON deve ser string: {raw_key!r}")
            norm_key = _jcs_normalize_utf8_nfc(raw_key)
            if norm_key in normalized_obj:
                raise SchemaValidationError(
                    f"colisão de chaves após normalização NFC proibida sob F0.1: {norm_key!r}"
                )
            normalized_obj[norm_key] = _prepare_strict_json_value(item_value)
        return normalized_obj
    raise SchemaValidationError(
        f"tipo não suportado para serialização JSON estrita sob F0.1: {type(value).__name__}"
    )


def loads_strict_json(raw: str) -> Any:
    """Decodifica JSON sob disciplina F0.1 na fronteira de entrada.

    Invariantes fail-closed aplicados na decodificação:
    - UTF-8 estrito (rejeita surrogates isolados literais ou escapados como `\\ud800`);
    - Números finitos IEEE-754 (rejeita `NaN`, `Infinity`, `-Infinity` e overflow como `1e309`/`-1e309`);
    - Normalização Unicode NFC de todas as chaves e valores string decodificados;
    - Rejeição de chaves duplicadas e colisões pós-NFC.
    """
    if not isinstance(raw, str):
        raise SchemaValidationError("entrada de loads_strict_json deve ser string")
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise SchemaValidationError(f"entrada JSON inválida em UTF-8: {exc}") from exc
    try:
        parsed = json.loads(
            raw,
            parse_constant=_reject_json_constant,
            parse_float=_parse_strict_finite_float,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except json.JSONDecodeError as exc:
        raise SchemaValidationError(f"JSON inválido: {exc}") from exc
    return _normalize_strict_utf8_value(parsed)


def dumps_strict_json(
    payload: Any,
    *,
    indent: int | None = None,
    sort_keys: bool = False,
    separators: tuple[str, str] | None = None,
    ensure_ascii: bool = False,
) -> str:
    """Serializa payload em JSON estrito (`allow_nan=False`, UTF-8 -> NFC, anti-colisão)."""
    prepared = _prepare_strict_json_value(payload)
    try:
        return json.dumps(
            prepared,
            ensure_ascii=ensure_ascii,
            allow_nan=False,
            indent=indent,
            sort_keys=sort_keys,
            separators=separators,
        )
    except (TypeError, ValueError) as exc:
        raise SchemaValidationError(f"falha na serialização JSON estrita sob F0.1: {exc}") from exc


def _reject_unknown_keys(
    data: Mapping[str, Any],
    allowed_keys: frozenset[str],
    *,
    record_name: str,
) -> None:
    """Valida semântica fechada de chaves: UTF-8 estrito, sem colisão pós-NFC e sem chaves desconhecidas."""
    normalized_keys: set[str] = set()
    for raw_key in data:
        if not isinstance(raw_key, str):
            raise SchemaValidationError(f"chave inválida em {record_name}: {raw_key!r}")
        norm_key = _jcs_normalize_utf8_nfc(raw_key)
        if norm_key in normalized_keys:
            raise SchemaValidationError(
                f"colisão de chaves após normalização NFC em {record_name}: {norm_key!r}"
            )
        normalized_keys.add(norm_key)
    unknown = sorted(normalized_keys - allowed_keys)
    if unknown:
        raise SchemaValidationError(
            f"chaves desconhecidas ou placeholders rejeitados em {record_name}: {unknown}"
        )


def _is_strict_int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_non_empty_str(data: Mapping[str, Any], field: str) -> str:
    if field not in data:
        raise SchemaValidationError(f"campo obrigatório ausente: {field}")
    value = data[field]
    if not isinstance(value, str) or not value.strip():
        raise SchemaValidationError(f"campo '{field}' deve ser string não vazia")
    return value


def _require_str_list(data: Mapping[str, Any], field: str) -> tuple[str, ...]:
    if field not in data:
        raise SchemaValidationError(f"campo obrigatório ausente: {field}")
    value = data[field]
    if not isinstance(value, list):
        raise SchemaValidationError(f"campo '{field}' deve ser lista de strings")
    items: list[str] = []
    for idx, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            raise SchemaValidationError(f"campo '{field}[{idx}]' deve ser string não vazia")
        items.append(item)
    return tuple(items)


def is_placeholder_sha256(value: Any) -> bool:
    """Indica se `value` é um digest SHA-256 placeholder trivial.

    Reconhece digests hexadecimais de 64 caracteres (com ou sem prefixo
    `sha256:`) compostos por um único dígito repetido (ex.: `0000...`,
    `aaaa...`, `ffff...`) ou por padrões periódicos curtos de período divisor
    de 64 (ex.: `ab` * 32, `abcd` * 16, `deadbeef` * 8, `0123456789abcdef` * 4).
    """
    if not isinstance(value, str):
        return False
    candidate = value.strip().lower()
    if candidate.startswith("sha256:"):
        candidate = candidate[len("sha256:") :]
    if not _SHA256_RE.fullmatch(candidate):
        return False
    if len(set(candidate)) == 1:
        return True
    return any(candidate == candidate[:period] * (64 // period) for period in (2, 4, 8, 16))


def _require_sha256(value: Any, field: str) -> str:
    if not isinstance(value, str) or _SHA256_RE.fullmatch(value) is None:
        raise SchemaValidationError(
            f"campo '{field}' deve ser hash SHA-256 hexadecimal de 64 chars"
        )
    if is_placeholder_sha256(value):
        raise SchemaValidationError(
            f"campo '{field}' rejeita digest SHA-256 placeholder trivial: {value!r}"
        )
    return value


def normalize_for_pii_redaction(text: str) -> str:
    """Normaliza texto para redação LGPD anti-bypass sob F0.1 (`UTF-8 -> NFC`).

    Remove caracteres Unicode invisíveis de categoria `Cf` (como `\\u200b`,
    `\\u200c`, `\\u200d`, `\\u2060`, `\\ufeff`, `\\u00ad`), converte variantes de
    hífen/travessão (`\\u2013`, `\\u2014`, etc.) para `-` e converte espaços
    Unicode `Zs` (como NBSP `\\u00a0`) para espaço ASCII.
    """
    if not isinstance(text, str):
        raise SchemaValidationError("entrada de normalize_for_pii_redaction deve ser string")
    nfc = _jcs_normalize_utf8_nfc(text)
    cleaned_chars: list[str] = []
    for ch in nfc:
        cat = unicodedata.category(ch)
        if cat == "Cf":
            continue
        if cat == "Zs":
            cleaned_chars.append(" ")
        else:
            cleaned_chars.append(ch)
    return "".join(cleaned_chars).translate(_PII_DASH_TRANSLATION)


def redact_pii_line(text: str) -> tuple[str, int]:
    """Redige PII (e-mail, CNPJ, CPF e telefone) de forma determinística.

    Normaliza previamente o texto com `normalize_for_pii_redaction` para impedir
    bypass por caracteres `Cf`, variantes de travessão e NBSP.
    Retorna `(texto_redigido, total_redacoes)`.
    """
    if not isinstance(text, str):
        raise SchemaValidationError("entrada de redact_pii_line deve ser string")

    normalized = normalize_for_pii_redaction(text)

    total = 0
    redacted, count = _EMAIL_RE.subn("[REDACTED_EMAIL]", normalized)
    total += count

    redacted, count = _CNPJ_FMT_RE.subn("[REDACTED_CNPJ]", redacted)
    total += count
    redacted, count = _CNPJ_LABELED_RE.subn(r"\1[REDACTED_CNPJ]", redacted)
    total += count

    redacted, count = _CPF_FMT_RE.subn("[REDACTED_CPF]", redacted)
    total += count
    redacted, count = _CPF_LABELED_RE.subn(r"\1[REDACTED_CPF]", redacted)
    total += count

    redacted, count = _PHONE_RE.subn("[REDACTED_PHONE]", redacted)
    total += count

    return redacted, total


@dataclass(frozen=True)
class NormalizedLineRecord:
    """Contrato estrito de um registro em `out/corpus/normalized.jsonl`."""

    ALLOWED_KEYS: ClassVar[frozenset[str]] = frozenset(
        {"ln", "epoch", "text", "topics", "sens", "moves", "fp"}
    )

    ln: int
    epoch: int
    text: str
    topics: tuple[str, ...]
    sens: tuple[str, ...]
    moves: tuple[str, ...]
    fp: bool

    def __post_init__(self) -> None:
        if not _is_strict_int(self.ln) or self.ln < 1:
            raise SchemaValidationError("campo 'ln' deve ser inteiro >= 1")
        if not _is_strict_int(self.epoch) or not (0 <= self.epoch <= 9):
            raise SchemaValidationError("campo 'epoch' deve ser inteiro entre 0 e 9")
        if not isinstance(self.text, str) or not self.text.strip():
            raise SchemaValidationError("campo 'text' deve ser string não vazia")
        if not isinstance(self.fp, bool):
            raise SchemaValidationError("campo 'fp' deve ser booleano")
        for field_name in ("topics", "sens", "moves"):
            seq = getattr(self, field_name)
            if not isinstance(seq, tuple) or any(
                not isinstance(item, str) or not item.strip() for item in seq
            ):
                raise SchemaValidationError(f"campo '{field_name}' deve conter strings não vazias")

    @classmethod
    def from_dict(cls, data: Any) -> NormalizedLineRecord:
        if not isinstance(data, Mapping):
            raise SchemaValidationError("registro normalized deve ser objeto JSON")
        _reject_unknown_keys(data, cls.ALLOWED_KEYS, record_name="NormalizedLineRecord")
        ln = data.get("ln")
        if not _is_strict_int(ln) or ln < 1:
            raise SchemaValidationError("campo 'ln' deve ser inteiro >= 1")
        epoch = data.get("epoch")
        if not _is_strict_int(epoch) or not (0 <= epoch <= 9):
            raise SchemaValidationError("campo 'epoch' deve ser inteiro entre 0 e 9")
        text = _require_non_empty_str(data, "text")
        topics = _require_str_list(data, "topics")
        sens = _require_str_list(data, "sens")
        moves = _require_str_list(data, "moves")
        if "fp" not in data or not isinstance(data["fp"], bool):
            raise SchemaValidationError("campo 'fp' deve ser booleano")
        return cls(
            ln=ln,
            epoch=epoch,
            text=text,
            topics=topics,
            sens=sens,
            moves=moves,
            fp=data["fp"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ln": self.ln,
            "epoch": self.epoch,
            "text": self.text,
            "topics": list(self.topics),
            "sens": list(self.sens),
            "moves": list(self.moves),
            "fp": self.fp,
        }


@dataclass(frozen=True)
class AtomRecord:
    """Contrato estrito de um átomo em `atoms.jsonl` e `atoms.restricted.jsonl`."""

    REQUIRED_KEYS: ClassVar[frozenset[str]] = frozenset(
        {"atom_id", "kind", "claim", "verdict", "reject_reason", "support"}
    )
    OPTIONAL_KEYS: ClassVar[frozenset[str]] = frozenset(
        {
            "kinds",
            "topics",
            "moves",
            "epoch_first",
            "epoch_last",
            "support_n",
            "salience",
            "tier",
            "sens",
            "register",
            "cheer",
            "replies_to",
        }
    )
    ALLOWED_KEYS: ClassVar[frozenset[str]] = REQUIRED_KEYS | OPTIONAL_KEYS

    atom_id: str
    kind: str
    claim: str
    verdict: str
    reject_reason: str | None
    support: tuple[int, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.atom_id, str) or not self.atom_id.strip():
            raise SchemaValidationError("campo 'atom_id' deve ser string não vazia")
        if not isinstance(self.kind, str) or not self.kind.strip():
            raise SchemaValidationError("campo 'kind' deve ser string não vazia")
        if not isinstance(self.claim, str) or not self.claim.strip():
            raise SchemaValidationError("campo 'claim' deve ser string não vazia")
        if not isinstance(self.verdict, str) or self.verdict not in VALID_VERDICTS:
            raise SchemaValidationError("campo 'verdict' deve ser 'Allow' ou 'Reject'")
        if self.verdict == "Allow":
            if self.reject_reason is not None:
                raise SchemaValidationError(
                    "campo 'reject_reason' deve ser nulo quando verdict == 'Allow'"
                )
        else:
            if not isinstance(self.reject_reason, str) or not self.reject_reason.strip():
                raise SchemaValidationError(
                    "campo 'reject_reason' deve ser string não vazia quando verdict == 'Reject'"
                )
        if not isinstance(self.support, tuple) or len(self.support) == 0:
            raise SchemaValidationError("campo 'support' deve ser lista não vazia de inteiros >= 1")
        if any(not _is_strict_int(ln) or ln < 1 for ln in self.support):
            raise SchemaValidationError("todos os itens de 'support' devem ser inteiros >= 1")

    @classmethod
    def from_dict(cls, data: Any) -> AtomRecord:
        if not isinstance(data, Mapping):
            raise SchemaValidationError("registro atom deve ser objeto JSON")
        _reject_unknown_keys(data, cls.ALLOWED_KEYS, record_name="AtomRecord")
        atom_id = _require_non_empty_str(data, "atom_id")
        kind = _require_non_empty_str(data, "kind")
        claim = _require_non_empty_str(data, "claim")
        verdict = _require_non_empty_str(data, "verdict")
        if verdict not in VALID_VERDICTS:
            raise SchemaValidationError(f"verdict inválido: {verdict!r} (esperado Allow ou Reject)")
        if "reject_reason" not in data:
            raise SchemaValidationError("campo obrigatório ausente: reject_reason")
        reject_reason = data["reject_reason"]
        if "support" not in data or not isinstance(data["support"], list) or not data["support"]:
            raise SchemaValidationError("campo 'support' deve ser lista não vazia de inteiros >= 1")
        support_vals: list[int] = []
        for idx, ln in enumerate(data["support"]):
            if not _is_strict_int(ln) or ln < 1:
                raise SchemaValidationError(f"campo 'support[{idx}]' deve ser inteiro >= 1")
            support_vals.append(ln)
        if "salience" in data:
            sal = data["salience"]
            if isinstance(sal, bool) or not isinstance(sal, (int, float)):
                raise SchemaValidationError(f"campo 'salience' deve ser número finito: {sal!r}")
            if not math.isfinite(sal):
                raise SchemaValidationError(
                    f"campo 'salience' não finito (NaN/Inf) proibido sob F0.1: {sal!r}"
                )
        return cls(
            atom_id=atom_id,
            kind=kind,
            claim=claim,
            verdict=verdict,
            reject_reason=reject_reason,
            support=tuple(support_vals),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "atom_id": self.atom_id,
            "kind": self.kind,
            "claim": self.claim,
            "verdict": self.verdict,
            "reject_reason": self.reject_reason,
            "support": list(self.support),
        }


def hash_file_sha256(path: str, chunk_size: int = 1 << 16) -> str:
    """Calcula SHA-256 de um arquivo em streaming com memória O(1)."""
    if not os.path.isfile(path):
        raise SchemaValidationError(f"artefato ausente para cálculo de linhagem: {path}")
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def hash_artifacts(paths: Sequence[str]) -> str:
    """Calcula SHA-256 determinístico de um ou mais arquivos de entrada/saída."""
    if not paths:
        raise SchemaValidationError("lista de artefatos para hash de linhagem não pode ser vazia")
    if len(paths) == 1:
        return hash_file_sha256(paths[0])
    digest = hashlib.sha256()
    for path in sorted(paths):
        file_digest = hash_file_sha256(path)
        digest.update(f"{os.path.basename(path)}:{file_digest}\n".encode())
    return digest.hexdigest()


@dataclass(frozen=True)
class StageLineageEntry:
    """Entrada de linhagem criptográfica para um estágio do pipeline."""

    ALLOWED_KEYS: ClassVar[frozenset[str]] = frozenset(
        {
            "stage",
            "input_sha256",
            "output_sha256",
            "parent_stage_sha256",
            "row_count",
            "pii_redacted_count",
        }
    )

    stage: str
    input_sha256: str
    output_sha256: str
    parent_stage_sha256: str | None
    row_count: int
    pii_redacted_count: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.stage, str) or not self.stage.strip():
            raise SchemaValidationError("campo 'stage' deve ser string não vazia")
        _require_sha256(self.input_sha256, "input_sha256")
        _require_sha256(self.output_sha256, "output_sha256")
        if self.parent_stage_sha256 is not None:
            _require_sha256(self.parent_stage_sha256, "parent_stage_sha256")
        if not _is_strict_int(self.row_count) or self.row_count < 0:
            raise SchemaValidationError("campo 'row_count' deve ser inteiro >= 0")
        if not _is_strict_int(self.pii_redacted_count) or self.pii_redacted_count < 0:
            raise SchemaValidationError("campo 'pii_redacted_count' deve ser inteiro >= 0")

    @classmethod
    def from_dict(cls, data: Any) -> StageLineageEntry:
        if not isinstance(data, Mapping):
            raise SchemaValidationError("entrada de linhagem deve ser objeto JSON")
        _reject_unknown_keys(data, cls.ALLOWED_KEYS, record_name="StageLineageEntry")
        stage = _require_non_empty_str(data, "stage")
        input_sha256 = _require_sha256(data.get("input_sha256"), "input_sha256")
        output_sha256 = _require_sha256(data.get("output_sha256"), "output_sha256")
        if "parent_stage_sha256" not in data:
            raise SchemaValidationError("campo obrigatório ausente: parent_stage_sha256")
        parent = data["parent_stage_sha256"]
        if parent is not None:
            parent = _require_sha256(parent, "parent_stage_sha256")
        row_count = data.get("row_count")
        if not _is_strict_int(row_count) or row_count < 0:
            raise SchemaValidationError("campo 'row_count' deve ser inteiro >= 0")
        pii_redacted_count = data.get("pii_redacted_count")
        if not _is_strict_int(pii_redacted_count) or pii_redacted_count < 0:
            raise SchemaValidationError("campo 'pii_redacted_count' deve ser inteiro >= 0")
        return cls(
            stage=stage,
            input_sha256=input_sha256,
            output_sha256=output_sha256,
            parent_stage_sha256=parent,
            row_count=row_count,
            pii_redacted_count=pii_redacted_count,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "input_sha256": self.input_sha256,
            "output_sha256": self.output_sha256,
            "parent_stage_sha256": self.parent_stage_sha256,
            "row_count": self.row_count,
            "pii_redacted_count": self.pii_redacted_count,
        }


@dataclass(frozen=True)
class PipelineLineageManifest:
    """Manifesto completo de linhagem encadeada dos estágios do pipeline."""

    ALLOWED_KEYS: ClassVar[frozenset[str]] = frozenset({"schema_version", "stages"})

    stages: tuple[StageLineageEntry, ...]
    schema_version: str = LINEAGE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.schema_version, str) or not self.schema_version.strip():
            raise SchemaValidationError("campo 'schema_version' deve ser string não vazia")
        if not isinstance(self.stages, tuple) or len(self.stages) == 0:
            raise SchemaValidationError("manifesto de linhagem deve conter ao menos um estágio")
        self.verify_chain()

    def verify_chain(self) -> None:
        """Valida fail-closed o encadeamento `parent_stage_sha256` entre estágios."""
        expected_parent: str | None = None
        seen_stages: set[str] = set()
        for idx, entry in enumerate(self.stages):
            if entry.stage in seen_stages:
                raise SchemaValidationError(f"estágio duplicado no manifesto: {entry.stage}")
            seen_stages.add(entry.stage)
            if idx == 0 and entry.parent_stage_sha256 is not None:
                raise SchemaValidationError(
                    "primeiro estágio do manifesto deve ter parent_stage_sha256 nulo"
                )
            if idx > 0 and entry.parent_stage_sha256 != expected_parent:
                raise SchemaValidationError(
                    f"encadeamento quebrado no estágio '{entry.stage}': "
                    f"esperado {expected_parent}, obtido {entry.parent_stage_sha256}"
                )
            expected_parent = entry.output_sha256

    @classmethod
    def from_dict(cls, data: Any) -> PipelineLineageManifest:
        if not isinstance(data, Mapping):
            raise SchemaValidationError("manifesto de linhagem deve ser objeto JSON")
        _reject_unknown_keys(data, cls.ALLOWED_KEYS, record_name="PipelineLineageManifest")
        schema_version = _require_non_empty_str(data, "schema_version")
        raw_stages = data.get("stages")
        if not isinstance(raw_stages, list) or not raw_stages:
            raise SchemaValidationError("campo 'stages' deve ser lista não vazia")
        entries = tuple(StageLineageEntry.from_dict(item) for item in raw_stages)
        return cls(stages=entries, schema_version=schema_version)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "stages": [entry.to_dict() for entry in self.stages],
        }

    def to_canonical_json(self) -> str:
        """Serializa o manifesto em JSON canônico `UTF-8 -> NFC -> JCS` (RFC 8785)."""
        return canonical_jcs_bytes(self.to_dict()).decode("utf-8")

    def manifest_sha256(self) -> str:
        """Calcula o digest SHA-256 determinístico sobre `UTF-8 -> NFC -> JCS`."""
        return hashlib.sha256(canonical_jcs_bytes(self.to_dict())).hexdigest()
