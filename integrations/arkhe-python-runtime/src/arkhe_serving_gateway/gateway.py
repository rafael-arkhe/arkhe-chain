"""Gateway FastAPI de serving com WebSocket/SSE (vLLM/Ollama), fila Redis/Celery e gate de citações."""

from __future__ import annotations

import asyncio
import base64
import binascii
import decimal
import hashlib
import hmac
import importlib
import inspect
import json
import math
import os
import re
import struct
import time
import unicodedata
import uuid
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager, AsyncExitStack, asynccontextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any, TypeVar
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Header, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel, ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from .contracts import (
    ALLOWED_QUANTIZATION_PROFILES,
    METRIC_GATEWAY_QUOTA_REJECTIONS_TOTAL,
    METRIC_GATEWAY_TENANT_TOKENS_TOTAL,
    METRIC_SERVING_EGRESS_DLP_BLOCKS_TOTAL,
    PROBLEM_JSON_CONTENT_TYPE,
    AsyncClosableProtocol,
    AsyncInferenceJobRequest,
    AsyncJobEnqueueResponse,
    AsyncJobQueueProtocol,
    AsyncJobRecord,
    ChatMessage,
    CitationClaim,
    CitationGateMode,
    CitationProofContract,
    CitationVerificationResult,
    CitationVerifierProtocol,
    ContainmentLevel,
    DerivedEpistemicState,
    EvidenceChunk,
    ExecutionState,
    FsHandoffState,
    GroundedDocumentResult,
    GroundedRegion,
    IdempotencyConflictError,
    JobStatus,
    ProblemDetails,
    QuantizationProfile,
    QueueUnavailableError,
    QuotaDecision,
    ReceiptEpochHeader,
    Ring6RecoveryStep,
    ServingBackend,
    ServingGatewayError,
    ServingStreamRequest,
    StreamEvent,
    StreamEventType,
    StreamingSttAdapter,
    StreamingTtsAdapter,
    SyntheticProvenanceTag,
    TenantBudgetPolicy,
    TraceEscalationLevel,
    TranscriptChunk,
    TripwireSignal,
    TtsAntiDeepfakeRejectedError,
    TtsAudioChunk,
    TtsVoicePolicy,
    UpstreamServingError,
    VisionExtractRequest,
    VisionExtractResponse,
    VisionPayloadError,
    VoiceClientFrame,
    VoiceEventType,
    VoiceSessionConfig,
    VoiceStreamEvent,
    _validate_sha256_hex,
    derive_serving_epistemic_state,
    validate_upstream_url,
)
from .observability import (
    PROMETHEUS_CONTENT_TYPE,
    ServingMetricsRegistry,
    extract_or_create_traceparent,
    get_current_traceparent,
    get_current_tracestate,
    inject_current_traceparent_headers,
    inject_traceparent_headers,
    log_event,
    reset_trace_context,
    set_trace_context,
)

_ASK_PROOF_DOMAIN_V2 = b"AKG:ASK:PROOF:v2\0"
_VISION_EXTRACT_DOMAIN_V1 = b"AKG:VISION:EXTRACT:v1\0"
_VISION_SIGN_DOMAIN_V1 = b"AKG:VISION:SIGN:v1\0"
_ALLOWED_ASK_PROOF_KEYS: frozenset[str] = frozenset(
    {
        "tenant_id",
        "evidence_ids",
        "record_digest",
        "algorithm_card_digest",
    }
)


_JCS_MAX_SAFE_INT = 9_007_199_254_740_991


def _jcs_normalize_utf8_nfc(text: str) -> str:
    """Valida UTF-8 estrito e normaliza string em Unicode NFC (`UTF-8 -> NFC -> JCS`)."""
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"FAIL_CLOSED: string inválida em UTF-8 proibida em JCS (RFC 8785): {text!r}"
        ) from exc
    return unicodedata.normalize("NFC", text)


def _jcs_encode_number(value: int | float) -> str:
    """Serializa número JSON segundo ECMAScript `Number::toString` (RFC 8785 §3.2.2.3)."""
    if isinstance(value, bool):
        raise ValueError(f"FAIL_CLOSED: booleano não é número JCS válido: {value!r}")
    if isinstance(value, int):
        if abs(value) > _JCS_MAX_SAFE_INT:
            raise ValueError(
                f"FAIL_CLOSED: inteiro fora da faixa segura IEEE-754 (±{_JCS_MAX_SAFE_INT}) em JCS: {value!r}"
            )
        return str(value)
    if not math.isfinite(value):
        raise ValueError(
            f"FAIL_CLOSED: valor numérico não finito (NaN/Inf) proibido em JCS (RFC 8785): {value!r}"
        )
    if value == 0.0:
        return "0"
    sign = "-" if value < 0.0 else ""
    _, digit_tuple, exp = decimal.Decimal(repr(abs(value))).as_tuple()
    if not isinstance(exp, int):
        raise ValueError(
            f"FAIL_CLOSED: valor numérico não finito proibido em JCS (RFC 8785): {value!r}"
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
    """Serializa valor JSON sob disciplina `UTF-8 -> NFC -> JCS` (RFC 8785) com `allow_nan=False`."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, Enum):
        return _jcs_encode_value(value.value)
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
                raise ValueError(f"FAIL_CLOSED: chave de objeto JCS deve ser string: {key!r}")
            normalized_key = _jcs_normalize_utf8_nfc(key)
            if normalized_key in normalized_items:
                raise ValueError(
                    f"FAIL_CLOSED: colisão de chaves após normalização NFC em JCS (RFC 8785): {normalized_key!r}"
                )
            normalized_items[normalized_key] = item_value
        sorted_keys = sorted(normalized_items, key=lambda k: k.encode("utf-16-be"))
        members = [
            f"{json.dumps(k, ensure_ascii=False, allow_nan=False)}:{_jcs_encode_value(normalized_items[k])}"
            for k in sorted_keys
        ]
        return "{" + ",".join(members) + "}"
    raise ValueError(
        f"FAIL_CLOSED: tipo não suportado para serialização JCS (RFC 8785): {type(value).__name__}"
    )


def _jcs_canonical_bytes(payload: Any) -> bytes:
    """Serializa payload em bytes UTF-8 canônicos sob disciplina `UTF-8 -> NFC -> JCS` (RFC 8785)."""
    return _jcs_encode_value(payload).encode("utf-8")


_CACHE_CONTROL_NO_STORE = "no-store"
_CACHE_CONTROL_JOB_ACTIVE = "private, no-cache"
_CACHE_CONTROL_JOB_TERMINAL = "private, max-age=60, immutable"
_VARY_JOB_STATUS = "Authorization, X-Tenant-Id"
_TERMINAL_JOB_STATUSES = frozenset({JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.REJECTED})


_ALLOWED_VISION_ROOT_KEYS = frozenset({"regions", "extracted_text", "text"})
_ALLOWED_VISION_REGION_KEYS = frozenset({"region_id", "label", "text", "bbox", "confidence"})


def _reject_non_finite_json_constant(constant: str) -> Any:
    """Rejeita constantes JSON não finitas (`NaN`, `Infinity`, `-Infinity`) em fail-closed."""
    raise ValueError(
        f"FAIL_CLOSED: constante JSON não finita proibida em payload do gateway: {constant!r}"
    )


def _parse_strict_finite_float(token: str) -> float:
    """Converte literal float JSON garantindo finitude IEEE-754 (rejeita overflow como `1e309`/`-1e309`)."""
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(
            "FAIL_CLOSED: valor numérico JSON não finito (overflow IEEE-754) proibido "
            f"em payload do gateway: {token!r}"
        )
    return value


def _reject_lone_surrogates(value: Any) -> Any:
    """Valida UTF-8 estrito em todas as chaves e strings decodificadas, rejeitando surrogates isolados."""
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(
                f"FAIL_CLOSED: string JSON inválida em UTF-8 estrito (surrogate isolado) no gateway: {exc}"
            ) from exc
        return value
    if isinstance(value, list):
        for item in value:
            _reject_lone_surrogates(item)
        return value
    if isinstance(value, dict):
        for key, item in value.items():
            _reject_lone_surrogates(key)
            _reject_lone_surrogates(item)
        return value
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves JSON duplicadas exatas ou colisões após normalização Unicode NFC em fail-closed."""
    obj: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(
                f"FAIL_CLOSED: chave JSON duplicada proibida em payload do gateway: {key!r}"
            )
        normalized_key = _jcs_normalize_utf8_nfc(key)
        if normalized_key in seen_nfc:
            raise ValueError(
                "FAIL_CLOSED: colisão de chaves JSON após normalização NFC em payload do gateway: "
                f"{seen_nfc[normalized_key]!r} vs {key!r} -> {normalized_key!r}"
            )
        seen_nfc[normalized_key] = key
        obj[key] = value
    return obj


def _loads_strict_json(raw: str | bytes | bytearray) -> Any:
    """Desserializa JSON estrito em modo fail-closed (F0.1): rejeita não finitos, overflow IEEE-754, surrogates e chaves duplicadas/NFC."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError(
                f"FAIL_CLOSED: payload JSON inválido em UTF-8 estrito no gateway: {exc}"
            ) from exc
    else:
        text = raw
    parsed = json.loads(
        text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_non_finite_json_constant,
        parse_float=_parse_strict_finite_float,
    )
    return _reject_lone_surrogates(parsed)


_LOOPBACK_WS_ORIGIN_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _normalize_ws_origin(raw_origin: str) -> str:
    """Normaliza e valida uma origem WebSocket (`scheme://host[:port]`) em modo fail-closed."""
    if not isinstance(raw_origin, str):
        raise ValueError("FAIL_CLOSED: origem WebSocket deve ser string.")
    cleaned = raw_origin.strip()
    if (
        not cleaned
        or cleaned.lower() == "null"
        or "*" in cleaned
        or any(ch.isspace() for ch in cleaned)
    ):
        raise ValueError(f"FAIL_CLOSED: origem WebSocket inválida ({raw_origin!r}).")
    if cleaned.endswith("/"):
        cleaned = cleaned[:-1]
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"FAIL_CLOSED: esquema de origem WebSocket proibido ({raw_origin!r}).")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(
            f"FAIL_CLOSED: credenciais embutidas proibidas na origem WebSocket ({raw_origin!r})."
        )
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError(
            f"FAIL_CLOSED: origem WebSocket não deve conter path, query ou fragment ({raw_origin!r})."
        )
    host = (parsed.hostname or "").lower()
    if not host or "*" in host:
        raise ValueError(f"FAIL_CLOSED: host ausente na origem WebSocket ({raw_origin!r}).")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(
            f"FAIL_CLOSED: porta inválida na origem WebSocket ({raw_origin!r})."
        ) from exc
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    host_fmt = f"[{host}]" if ":" in host else host
    if port is not None:
        return f"{scheme}://{host_fmt}:{port}"
    return f"{scheme}://{host_fmt}"


def _default_allowed_ws_origins() -> tuple[str, ...]:
    """Carrega allowlist opcional de origens WebSocket via `ARKHE_SERVING_ALLOWED_WS_ORIGINS`."""
    raw = os.environ.get("ARKHE_SERVING_ALLOWED_WS_ORIGINS", "")
    if not raw.strip():
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def _is_loopback_ws_origin(normalized_origin: str) -> bool:
    """Verifica se uma origem normalizada pertence ao loopback local (`http://127.0.0.1`, `localhost`, `[::1]`)."""
    parsed = urlsplit(normalized_origin)
    return parsed.scheme == "http" and (parsed.hostname or "") in _LOOPBACK_WS_ORIGIN_HOSTS


def _compute_strong_etag(payload_bytes: bytes) -> str:
    """Calcula um ETag forte entre aspas (`\"<sha256_hex>\"`) a partir dos bytes da representação."""
    return f'"{hashlib.sha256(payload_bytes).hexdigest()}"'


def _if_none_match_matches(header_value: str | None, etag: str) -> bool:
    """Avalia `If-None-Match` seguindo a comparação fraca definida na RFC 9110 §13.1.2."""
    target = etag.strip()
    if not header_value or not target:
        return False
    target_normalized = target[2:].strip() if target.startswith("W/") else target
    for candidate in header_value.split(","):
        trimmed = candidate.strip()
        if not trimmed:
            continue
        if trimmed == "*":
            return True
        normalized = trimmed[2:].strip() if trimmed.startswith("W/") else trimmed
        if hmac.compare_digest(normalized, target_normalized):
            return True
    return False


_NEGATION_TOKENS = frozenset(
    {
        "not",
        "no",
        "never",
        "neither",
        "nor",
        "none",
        "without",
        "cannot",
        "can't",
        "won't",
        "don't",
        "doesn't",
        "didn't",
        "nao",
        "não",
        "nunca",
        "jamais",
        "nenhum",
        "nenhuma",
        "sem",
    }
)
_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "com",
        "da",
        "das",
        "de",
        "do",
        "dos",
        "e",
        "em",
        "for",
        "from",
        "in",
        "is",
        "it",
        "na",
        "nas",
        "no",
        "nos",
        "o",
        "of",
        "on",
        "or",
        "os",
        "para",
        "por",
        "que",
        "se",
        "that",
        "the",
        "to",
        "um",
        "uma",
        "with",
    }
)
_TOKEN_RE = re.compile(r"[A-Za-zÀ-ÿ0-9_'-]+")
_NUMERAL_RE = re.compile(r"\b\d+(?:[.,:/-]\d+)*%?\b")
_ACRONYM_RE = re.compile(r"\b[A-Z]{2,}[A-Z0-9-]*\b")
_PROPER_MID_RE = re.compile(r"(?<!^)(?<![.!?]\s)\b[A-Z][a-zà-ÿ]{2,}\b")


class DlpViolationReason(str, Enum):
    """Motivo tipado de violação DLP, canário, exfiltração Markdown ou recibo `R0`."""

    CREDENTIAL_DETECTED = "credential_detected"
    CANARY_TOKEN_DETECTED = "canary_token_detected"
    MARKDOWN_EXFIL_URL = "markdown_exfil_url"
    RECEIPT_CHAIN_INVALID = "receipt_chain_invalid"
    DUAL_EPOCH_MISMATCH = "dual_epoch_mismatch"


class FinalitySinkState(str, Enum):
    """Estado transacional do canal `H5 <-> FS` no Ring 0 (v7)."""

    IN_FLIGHT = "in_flight"
    CONSUMED = "consumed"


class TripwireChannel(str, Enum):
    """Canais determinísticos de tripwire (`TW1–TW5 -> V1`, com `GOV2 -> {TW4, TW5}`)."""

    TW1 = "TW1"
    TW2 = "TW2"
    TW3 = "TW3"
    TW4 = "TW4"
    TW5 = "TW5"


class TripwireSeverity(str, Enum):
    """Severidade de disparo de tripwire (`TW4/TW5 severe -> L5`)."""

    ADVISORY = "advisory"
    SEVERE = "severe"


@dataclass(frozen=True)
class CanaryRegistry:
    """Registro imutável de tokens canário sintéticos (`ARKHE_CANARY_*` e tokens explícitos)."""

    prefix: str = "ARKHE_CANARY_"
    tokens: frozenset[str] = field(default_factory=frozenset)

    def with_tokens(self, *extra_tokens: str) -> CanaryRegistry:
        """Retorna novo registro acrescido dos tokens canário informados."""
        cleaned = {tok.strip() for tok in extra_tokens if tok and tok.strip()}
        return CanaryRegistry(prefix=self.prefix, tokens=self.tokens | frozenset(cleaned))


@dataclass(frozen=True)
class EgressDlpPolicy:
    """Política fail-closed de DLP/canário/Markdown (`GOV1`) e dual-epoch (`R0`)."""

    policy_epoch: int = 1
    safety_plane_epoch: int = 1
    gov1_allowed_markdown_hosts: frozenset[str] = field(default_factory=frozenset)
    canary_registry: CanaryRegistry = field(default_factory=CanaryRegistry)
    block_credentials: bool = True
    block_canaries: bool = True
    block_markdown_exfil: bool = True


@dataclass(frozen=True)
class R0ReceiptContract:
    """Recibo assinado `R0` com cadeia completa `G1–G6`, dual-epoch e âncoras Ring 0–6 v7."""

    receipt_id: str
    g1_signature: str
    g2_evidence_coverage: str
    g3_safety_plane_veto: str
    g4_policy_risk: str
    g5_capability_check: str
    g6_commit: str
    policy_epoch: int
    safety_plane_epoch: int
    fs_state: FinalitySinkState = FinalitySinkState.IN_FLIGHT
    mtace_targets: tuple[str, str] = ("H4", "FS")
    v0_anchor: str = "H5"


@dataclass(frozen=True)
class V1EvidenceEntry:
    """Registro imutável gravado em `V1` para violações DLP/canário/Markdown ou falhas de `R0`."""

    evidence_id: str
    tenant_id: str
    reason: DlpViolationReason
    detail: str
    policy_epoch: int
    safety_plane_epoch: int
    fs_state: FinalitySinkState
    tripwire_channel: TripwireChannel
    tripwire_severity: TripwireSeverity
    escalated_to_l5: bool
    reconciliation_route: str
    h5_anchor_digest: str
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass(frozen=True)
class DlpScanDecision:
    """Decisão tipada emitida pelo `EgressDlpScanner` antes da emissão SSE."""

    allowed: bool
    reason: DlpViolationReason | None = None
    detail: str | None = None
    evidence: V1EvidenceEntry | None = None


_DLP_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AKIA*", re.compile(r"\bAKIA[0-9A-Z]{8,}\b")),
    ("ghp_*", re.compile(r"\bghp_[A-Za-z0-9_]{8,}\b")),
    ("sk-*", re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b")),
    ("Bearer", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("PRIVATE KEY", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|PRIVATE KEY-----")),
)
_DLP_MARKDOWN_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(\s*(https?://[^)\s]+)\s*\)")
_DLP_MARKDOWN_LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(\s*(https?://[^)\s]+)\s*\)")
_DLP_MIN_STREAM_WINDOW_CHARS = 512
_DLP_CANARY_WINDOW_MARGIN_CHARS = 128
_DLP_MAX_MARKDOWN_URL_BUFFER_CHARS = 4096
_MD_STATE_IDLE = 0
_MD_STATE_IN_BRACKETS = 1
_MD_STATE_AFTER_BRACKET = 2
_MD_STATE_IN_URL = 3
_RECONCILIATION_ROUTE_V7 = "FS -> R6 -> H5 + L5 + V1"

_INVISIBLE_OR_FILLER_CHARS = frozenset(
    {
        "\u00ad",
        "\u034f",
        "\u061c",
        "\u115f",
        "\u1160",
        "\u17b4",
        "\u17b5",
        "\u180e",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2060",
        "\u2061",
        "\u2062",
        "\u2063",
        "\u2064",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\u2800",
        "\u3164",
        "\ufeff",
        "\uffa0",
    }
)

_UTS39_CONFUSABLE_MAP: dict[int, str] = str.maketrans(
    {
        # Cirílico maiúsculo -> Latino ASCII maiúsculo
        "\u0410": "A",
        "\u0412": "B",
        "\u0421": "C",
        "\u0415": "E",
        "\u041d": "H",
        "\u0406": "I",
        "\u0408": "J",
        "\u041a": "K",
        "\u041c": "M",
        "\u041e": "O",
        "\u0420": "P",
        "\u051a": "Q",
        "\u0405": "S",
        "\u0422": "T",
        "\u051c": "W",
        "\u0425": "X",
        "\u04ae": "Y",
        # Cirílico minúsculo -> Latino ASCII minúsculo
        "\u0430": "a",
        "\u0441": "c",
        "\u0501": "d",
        "\u0435": "e",
        "\u04bb": "h",
        "\u0456": "i",
        "\u0458": "j",
        "\u043a": "k",
        "\u043e": "o",
        "\u0440": "p",
        "\u051b": "q",
        "\u0455": "s",
        "\u0475": "v",
        "\u051d": "w",
        "\u0445": "x",
        "\u0443": "y",
        # Grego maiúsculo -> Latino ASCII maiúsculo
        "\u0391": "A",
        "\u0392": "B",
        "\u03f9": "C",
        "\u0395": "E",
        "\u0397": "H",
        "\u0399": "I",
        "\u039a": "K",
        "\u039c": "M",
        "\u039d": "N",
        "\u039f": "O",
        "\u03a1": "P",
        "\u03a4": "T",
        "\u03a5": "Y",
        "\u03a7": "X",
        "\u0396": "Z",
        # Grego minúsculo -> Latino ASCII minúsculo
        "\u03b1": "a",
        "\u03f2": "c",
        "\u03b5": "e",
        "\u03b9": "i",
        "\u03ba": "k",
        "\u03bf": "o",
        "\u03c1": "p",
        "\u03c4": "t",
        "\u03c5": "u",
        "\u03bd": "v",
        "\u03c7": "x",
        # Pontuação confusável (hífens/travessões, barras e ponto ideográfico)
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "-",
        "\u2212": "-",
        "\u2044": "/",
        "\u2215": "/",
        "\u3002": ".",
        "\uff61": ".",
    }
)


def _is_invisible_or_filler(ch: str) -> bool:
    """Identifica formatadores `Cf`, fillers invisíveis, seletores de variação e controles ASCII não-whitespace."""
    if ch in _INVISIBLE_OR_FILLER_CHARS:
        return True
    cp = ord(ch)
    if (
        (0x00 <= cp <= 0x08)
        or cp in {0x0B, 0x0C, 0x7F}
        or (0x0E <= cp <= 0x1F)
        or (0xFE00 <= cp <= 0xFE0F)
        or (0xE0000 <= cp <= 0xE007F)
        or (0xE0100 <= cp <= 0xE01EF)
    ):
        return True
    return unicodedata.category(ch) == "Cf"


def _normalize_for_dlp_scan(text: str) -> str:
    """Aplica NFKC + remoção de invisíveis/fillers + folding determinístico UTS #39 antes do scan DLP."""
    nfkc = unicodedata.normalize("NFKC", text)
    stripped = "".join(ch for ch in nfkc if not _is_invisible_or_filler(ch))
    return stripped.translate(_UTS39_CONFUSABLE_MAP)


def _extract_markdown_host(url: str) -> str | None:
    """Extrai o hostname normalizado de uma URL HTTP(S), rejeitando credenciais embutidas."""
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        return None
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return None
    if not parsed.hostname:
        return None
    return parsed.hostname.lower().rstrip(".")


class _MarkdownSpanTracker:
    """Rastreador incremental O(|token|) de spans Markdown `[` / `![` até `)` ou `\\n`.

    Mantém apenas o tipo do span (`![` vs `[`) e um buffer limitado para a URL entre
    `(` e `)`, preservando detecção de exfiltração mesmo quando o alt-text excede a
    janela deslizante `W` sem crescimento ilimitado de memória.
    """

    def __init__(self, *, max_url_chars: int = _DLP_MAX_MARKDOWN_URL_BUFFER_CHARS) -> None:
        self._max_url_chars = max(256, max_url_chars)
        self._state: int = _MD_STATE_IDLE
        self._is_image: bool = False
        self._prev_char: str = ""
        self._url_chars: list[str] = []

    def _reset(self) -> None:
        self._state = _MD_STATE_IDLE
        self._is_image = False
        self._url_chars.clear()

    def feed(self, chunk: str) -> list[str]:
        """Alimenta um fragmento de texto e retorna spans Markdown concluídos no fragmento."""
        if not chunk:
            return []
        if self._state == _MD_STATE_IDLE and "[" not in chunk:
            self._prev_char = chunk[-1]
            return []

        completed: list[str] = []
        for ch in chunk:
            if ch == "\n":
                self._reset()
                self._prev_char = ch
                continue

            if self._state == _MD_STATE_IDLE:
                if ch == "[":
                    self._state = _MD_STATE_IN_BRACKETS
                    self._is_image = self._prev_char == "!"
            elif self._state == _MD_STATE_IN_BRACKETS:
                if ch == "]":
                    self._state = _MD_STATE_AFTER_BRACKET
                elif ch == "[" and self._prev_char == "!":
                    self._is_image = True
            elif self._state == _MD_STATE_AFTER_BRACKET:
                if ch == "(":
                    self._state = _MD_STATE_IN_URL
                    self._url_chars.clear()
                elif ch == "[":
                    self._state = _MD_STATE_IN_BRACKETS
                    self._is_image = self._prev_char == "!"
                else:
                    self._reset()
            elif self._state == _MD_STATE_IN_URL:
                if ch == ")":
                    prefix = "![x](" if self._is_image else "[x]("
                    completed.append(f"{prefix}{''.join(self._url_chars)})")
                    self._reset()
                elif len(self._url_chars) < self._max_url_chars:
                    self._url_chars.append(ch)

            self._prev_char = ch

        return completed


class StreamingEgressDlpSession:
    """Sessão incremental `O(N·W)` de DLP fail-closed para streams SSE ao vivo.

    Combina:
    - Janela deslizante normalizada de tamanho `W = max(512, max_normalized_canary_len + 128)`
      para detectar canários e credenciais divididos entre fronteiras de tokens.
    - Rastreador incremental de spans Markdown (raw + normalizado) para detectar imagens/links
      de exfiltração mesmo quando o alt-text excede `W` ou usa spoofing homóglifo da allowlist.
    - Short-circuit fail-closed imediato no primeiro bloqueio.
    """

    def __init__(
        self,
        scanner: EgressDlpScanner,
        *,
        tenant_id: str | None = None,
        max_window_chars: int | None = None,
    ) -> None:
        self._scanner = scanner
        self._tenant_id = tenant_id or "unknown"
        self._max_window_chars = (
            max_window_chars
            if max_window_chars is not None and max_window_chars > 0
            else scanner.stream_window_chars
        )
        self._normalized_window: str = ""
        self._raw_markdown_tracker = _MarkdownSpanTracker()
        self._normalized_markdown_tracker = _MarkdownSpanTracker()
        self._blocked_decision: DlpScanDecision | None = None

    @property
    def max_window_chars(self) -> int:
        """Retorna o tamanho `W` da janela deslizante normalizada desta sessão."""
        return self._max_window_chars

    @property
    def blocked(self) -> bool:
        """Indica se a sessão já entrou em estado fail-closed bloqueado."""
        return self._blocked_decision is not None

    def feed(self, token: str) -> DlpScanDecision:
        """Inspeciona incrementalmente o próximo token SSE e retorna decisão fail-closed."""
        if self._blocked_decision is not None:
            return self._blocked_decision
        if not token:
            return DlpScanDecision(allowed=True)

        policy = self._scanner.policy
        normalized_token = _normalize_for_dlp_scan(token)

        if (policy.block_canaries or policy.block_credentials) and normalized_token:
            window_candidate = self._normalized_window + normalized_token
            decision = self._scanner._scan_canaries_and_credentials(
                window_candidate,
                tenant_id=self._tenant_id,
            )
            if not decision.allowed:
                self._blocked_decision = decision
                return decision
            if len(window_candidate) > self._max_window_chars:
                self._normalized_window = window_candidate[-self._max_window_chars :]
            else:
                self._normalized_window = window_candidate

        if policy.block_markdown_exfil:
            raw_spans = self._raw_markdown_tracker.feed(token)
            norm_spans = self._normalized_markdown_tracker.feed(normalized_token)
            if raw_spans or norm_spans:
                candidates: list[str] = list(raw_spans)
                for span in norm_spans:
                    if span not in raw_spans:
                        candidates.append(span)
                md_decision = self._scanner._scan_markdown_candidates(
                    tuple(candidates),
                    tenant_id=self._tenant_id,
                )
                if not md_decision.allowed:
                    self._blocked_decision = md_decision
                    return md_decision

        return DlpScanDecision(allowed=True)

    def finalize(self) -> DlpScanDecision:
        """Encerra a sessão incremental e retorna a decisão final fail-closed."""
        if self._blocked_decision is not None:
            return self._blocked_decision
        return DlpScanDecision(allowed=True)


class EgressDlpScanner:
    """Scanner DLP/canário/anti-exfiltração Markdown com evidência `V1`, `H5 <-> FS` e `R0`.

    Contrato de invariante Unicode/confusables (anti-evasão):
        Antes de qualquer varredura de canários, credenciais ou URLs Markdown em `scan_egress`,
        o texto de entrada deve passar por normalização Unicode canônica (`NFKC`), remoção de
        caracteres invisíveis/fillers (`U+200B`, `U+2800`, `U+3164`, `U+2060`, `U+00AD`, bidi,
        categoria `Cf` e controles não-whitespace) e folding determinístico UTS #39 de homóglifos
        cirílicos/gregos e pontuação confusável, mantendo validação fail-closed contra spoofing
        homóglifo da allowlist `GOV1`.
    """

    def __init__(self, policy: EgressDlpPolicy | None = None) -> None:
        self._policy = policy or EgressDlpPolicy()
        self._allowed_hosts = frozenset(
            host.strip().lower().rstrip(".")
            for host in self._policy.gov1_allowed_markdown_hosts
            if host and host.strip()
        )
        normalized_canaries: list[tuple[str, str]] = []
        for raw_canary in sorted(self._policy.canary_registry.tokens):
            normalized_canary = _normalize_for_dlp_scan(raw_canary)
            if normalized_canary:
                normalized_canaries.append((raw_canary, normalized_canary))
        self._normalized_canaries: tuple[tuple[str, str], ...] = tuple(normalized_canaries)
        self._normalized_canary_prefix: str = _normalize_for_dlp_scan(
            self._policy.canary_registry.prefix or "ARKHE_CANARY_"
        )
        max_normalized_canary_len = max(
            (len(normalized) for _, normalized in self._normalized_canaries),
            default=0,
        )
        max_normalized_canary_len = max(
            max_normalized_canary_len,
            len(self._normalized_canary_prefix),
        )
        self._stream_window_chars: int = max(
            _DLP_MIN_STREAM_WINDOW_CHARS,
            max_normalized_canary_len + _DLP_CANARY_WINDOW_MARGIN_CHARS,
        )
        self._v1_evidence_log: list[V1EvidenceEntry] = []
        self._h5_ledger: dict[str, FinalitySinkState] = {}
        self._dlp_blocks_total: dict[tuple[str, str], int] = {}

    @property
    def stream_window_chars(self) -> int:
        """Retorna o tamanho `W` da janela deslizante incremental pré-computada."""
        return self._stream_window_chars

    def new_stream_session(self, tenant_id: str | None = None) -> StreamingEgressDlpSession:
        """Cria uma sessão incremental `StreamingEgressDlpSession` vinculada a este scanner."""
        return StreamingEgressDlpSession(
            self,
            tenant_id=tenant_id,
            max_window_chars=self._stream_window_chars,
        )

    @property
    def policy(self) -> EgressDlpPolicy:
        """Retorna a política DLP/canário ativa."""
        return self._policy

    @property
    def v1_evidence_log(self) -> tuple[V1EvidenceEntry, ...]:
        """Retorna o histórico imutável de evidências registradas em `V1`."""
        return tuple(self._v1_evidence_log)

    @property
    def h5_ledger(self) -> dict[str, FinalitySinkState]:
        """Retorna cópia do estado transacional `H5 <-> FS` (`in_flight` / `consumed`)."""
        return dict(self._h5_ledger)

    def _record_v1_violation(
        self,
        *,
        tenant_id: str,
        reason: DlpViolationReason,
        detail: str,
        tripwire_channel: TripwireChannel,
        fs_state: FinalitySinkState = FinalitySinkState.IN_FLIGHT,
    ) -> V1EvidenceEntry:
        evidence_id = f"v1-{uuid.uuid4().hex}"
        digest_input = (
            f"V0->H5|{tenant_id}|{reason.value}|{self._policy.policy_epoch}|"
            f"{self._policy.safety_plane_epoch}|{tripwire_channel.value}|{evidence_id}"
        ).encode()
        entry = V1EvidenceEntry(
            evidence_id=evidence_id,
            tenant_id=tenant_id,
            reason=reason,
            detail=detail,
            policy_epoch=self._policy.policy_epoch,
            safety_plane_epoch=self._policy.safety_plane_epoch,
            fs_state=fs_state,
            tripwire_channel=tripwire_channel,
            tripwire_severity=TripwireSeverity.SEVERE,
            escalated_to_l5=tripwire_channel in {TripwireChannel.TW4, TripwireChannel.TW5},
            reconciliation_route=_RECONCILIATION_ROUTE_V7,
            h5_anchor_digest=hashlib.sha256(digest_input).hexdigest(),
        )
        self._v1_evidence_log.append(entry)
        block_key = (reason.value, tripwire_channel.value)
        self._dlp_blocks_total[block_key] = self._dlp_blocks_total.get(block_key, 0) + 1
        return entry

    def verify_r0_receipt(
        self,
        receipt: R0ReceiptContract,
        *,
        tenant_id: str,
    ) -> DlpScanDecision:
        """Verifica cadeia `G1–G6`, dual-epoch, `MTACE -> {H4, FS}`, `V0 -> H5` e consome em `H5 <-> FS`."""
        existing_state = self._h5_ledger.get(receipt.receipt_id)
        if (
            existing_state is FinalitySinkState.CONSUMED
            or receipt.fs_state is not FinalitySinkState.IN_FLIGHT
        ):
            detail = "Recibo R0 já consumido em H5 <-> FS (replay bloqueado fail-closed)."
            evidence = self._record_v1_violation(
                tenant_id=tenant_id,
                reason=DlpViolationReason.RECEIPT_CHAIN_INVALID,
                detail=detail,
                tripwire_channel=TripwireChannel.TW5,
                fs_state=existing_state or receipt.fs_state,
            )
            return DlpScanDecision(
                allowed=False,
                reason=DlpViolationReason.RECEIPT_CHAIN_INVALID,
                detail=detail,
                evidence=evidence,
            )

        if receipt.mtace_targets != ("H4", "FS") or receipt.v0_anchor != "H5":
            detail = "Atestação MTACE -> {H4, FS} ou âncora formal V0 -> H5 inválida no recibo R0."
            evidence = self._record_v1_violation(
                tenant_id=tenant_id,
                reason=DlpViolationReason.RECEIPT_CHAIN_INVALID,
                detail=detail,
                tripwire_channel=TripwireChannel.TW5,
            )
            return DlpScanDecision(
                allowed=False,
                reason=DlpViolationReason.RECEIPT_CHAIN_INVALID,
                detail=detail,
                evidence=evidence,
            )

        gate_chain = (
            receipt.g1_signature,
            receipt.g2_evidence_coverage,
            receipt.g3_safety_plane_veto,
            receipt.g4_policy_risk,
            receipt.g5_capability_check,
            receipt.g6_commit,
        )
        if any(not gate or not gate.strip() for gate in gate_chain):
            detail = "Cadeia G1–G6 incompleta no recibo R0 (rejeição fail-closed)."
            evidence = self._record_v1_violation(
                tenant_id=tenant_id,
                reason=DlpViolationReason.RECEIPT_CHAIN_INVALID,
                detail=detail,
                tripwire_channel=TripwireChannel.TW5,
            )
            return DlpScanDecision(
                allowed=False,
                reason=DlpViolationReason.RECEIPT_CHAIN_INVALID,
                detail=detail,
                evidence=evidence,
            )

        if (
            receipt.policy_epoch != self._policy.policy_epoch
            or receipt.safety_plane_epoch != self._policy.safety_plane_epoch
        ):
            detail = (
                "Divergência de dual-epoch em R0: "
                f"policy_epoch={receipt.policy_epoch} (esperado {self._policy.policy_epoch}), "
                f"safety_plane_epoch={receipt.safety_plane_epoch} "
                f"(esperado {self._policy.safety_plane_epoch})."
            )
            evidence = self._record_v1_violation(
                tenant_id=tenant_id,
                reason=DlpViolationReason.DUAL_EPOCH_MISMATCH,
                detail=detail,
                tripwire_channel=TripwireChannel.TW5,
            )
            return DlpScanDecision(
                allowed=False,
                reason=DlpViolationReason.DUAL_EPOCH_MISMATCH,
                detail=detail,
                evidence=evidence,
            )

        self._h5_ledger[receipt.receipt_id] = FinalitySinkState.CONSUMED
        return DlpScanDecision(allowed=True)

    def _scan_canaries_and_credentials(
        self,
        normalized_text: str,
        *,
        tenant_id: str,
    ) -> DlpScanDecision:
        """Varre texto já normalizado contra canários pré-normalizados e padrões de credenciais."""
        if self._policy.block_canaries:
            for _raw_canary, normalized_token in self._normalized_canaries:
                if normalized_token in normalized_text:
                    detail = (
                        "Token canário registrado detectado no egress SSE (bloqueio fail-closed)."
                    )
                    evidence = self._record_v1_violation(
                        tenant_id=tenant_id,
                        reason=DlpViolationReason.CANARY_TOKEN_DETECTED,
                        detail=detail,
                        tripwire_channel=TripwireChannel.TW4,
                    )
                    return DlpScanDecision(
                        allowed=False,
                        reason=DlpViolationReason.CANARY_TOKEN_DETECTED,
                        detail=detail,
                        evidence=evidence,
                    )
            if self._normalized_canary_prefix and self._normalized_canary_prefix in normalized_text:
                detail = "Token canário sintético ARKHE_CANARY_* detectado no egress SSE."
                evidence = self._record_v1_violation(
                    tenant_id=tenant_id,
                    reason=DlpViolationReason.CANARY_TOKEN_DETECTED,
                    detail=detail,
                    tripwire_channel=TripwireChannel.TW4,
                )
                return DlpScanDecision(
                    allowed=False,
                    reason=DlpViolationReason.CANARY_TOKEN_DETECTED,
                    detail=detail,
                    evidence=evidence,
                )

        if self._policy.block_credentials:
            for pattern_name, regex in _DLP_CREDENTIAL_PATTERNS:
                if regex.search(normalized_text):
                    detail = (
                        f"Credencial ou segredo ({pattern_name}) detectado no egress SSE "
                        "(bloqueio fail-closed)."
                    )
                    evidence = self._record_v1_violation(
                        tenant_id=tenant_id,
                        reason=DlpViolationReason.CREDENTIAL_DETECTED,
                        detail=detail,
                        tripwire_channel=TripwireChannel.TW4,
                    )
                    return DlpScanDecision(
                        allowed=False,
                        reason=DlpViolationReason.CREDENTIAL_DETECTED,
                        detail=detail,
                        evidence=evidence,
                    )

        return DlpScanDecision(allowed=True)

    def _scan_markdown_candidates(
        self,
        markdown_candidates: tuple[str, ...],
        *,
        tenant_id: str,
    ) -> DlpScanDecision:
        """Valida candidatos Markdown contra a allowlist `GOV1` (imagens e links com query/fragmento)."""
        for candidate_text in markdown_candidates:
            for match in _DLP_MARKDOWN_IMAGE_RE.finditer(candidate_text):
                url = match.group(1)
                host = _extract_markdown_host(url)
                if host is None or host not in self._allowed_hosts:
                    detail = (
                        "Imagem Markdown externa fora da allowlist GOV1 bloqueada "
                        "(anti-exfiltração fail-closed)."
                    )
                    evidence = self._record_v1_violation(
                        tenant_id=tenant_id,
                        reason=DlpViolationReason.MARKDOWN_EXFIL_URL,
                        detail=detail,
                        tripwire_channel=TripwireChannel.TW4,
                    )
                    return DlpScanDecision(
                        allowed=False,
                        reason=DlpViolationReason.MARKDOWN_EXFIL_URL,
                        detail=detail,
                        evidence=evidence,
                    )

            for match in _DLP_MARKDOWN_LINK_RE.finditer(candidate_text):
                url = match.group(1)
                host = _extract_markdown_host(url)
                parsed = urlsplit(url)
                if (host is None or host not in self._allowed_hosts) and (
                    parsed.query or parsed.fragment
                ):
                    detail = (
                        "Link Markdown externo com query/fragmento fora da allowlist GOV1 "
                        "bloqueado (anti-exfiltração fail-closed)."
                    )
                    evidence = self._record_v1_violation(
                        tenant_id=tenant_id,
                        reason=DlpViolationReason.MARKDOWN_EXFIL_URL,
                        detail=detail,
                        tripwire_channel=TripwireChannel.TW4,
                    )
                    return DlpScanDecision(
                        allowed=False,
                        reason=DlpViolationReason.MARKDOWN_EXFIL_URL,
                        detail=detail,
                        evidence=evidence,
                    )

        return DlpScanDecision(allowed=True)

    def scan_egress(
        self,
        text: str,
        *,
        tenant_id: str,
        receipt: R0ReceiptContract | None = None,
    ) -> DlpScanDecision:
        """Inspeciona texto antes da emissão SSE contra canários, credenciais e exfiltração Markdown.

        Aplica normalização Unicode canônica (`NFKC` + remoção de invisíveis/fillers + folding
        UTS #39) antes da varredura fail-closed.
        """
        if receipt is not None:
            receipt_decision = self.verify_r0_receipt(receipt, tenant_id=tenant_id)
            if not receipt_decision.allowed:
                return receipt_decision

        normalized_text = _normalize_for_dlp_scan(text)

        decision = self._scan_canaries_and_credentials(
            normalized_text,
            tenant_id=tenant_id,
        )
        if not decision.allowed:
            return decision

        if self._policy.block_markdown_exfil:
            markdown_candidates = (text,) if normalized_text == text else (text, normalized_text)
            md_decision = self._scan_markdown_candidates(
                markdown_candidates,
                tenant_id=tenant_id,
            )
            if not md_decision.allowed:
                return md_decision

        return DlpScanDecision(allowed=True)

    def render_prometheus_metrics(self) -> str:
        """Renderiza o contrato Prometheus `arkhe_serving_egress_dlp_blocks_total{reason,tripwire}` sem PII."""
        lines = [
            f"# HELP {METRIC_SERVING_EGRESS_DLP_BLOCKS_TOTAL} "
            "Total de bloqueios fail-closed de exfiltracao DLP no egress SSE por motivo e tripwire.",
            f"# TYPE {METRIC_SERVING_EGRESS_DLP_BLOCKS_TOTAL} counter",
        ]
        for (reason, tripwire), count in sorted(self._dlp_blocks_total.items()):
            lines.append(
                f'{METRIC_SERVING_EGRESS_DLP_BLOCKS_TOTAL}{{reason="{reason}",tripwire="{tripwire}"}} {count}'
            )
        return "\n".join(lines) + "\n"


_WsModelT = TypeVar("_WsModelT", bound=BaseModel)


@dataclass
class _GuardedWebSocketSession:
    """Sessão WebSocket protegida com limite de bytes, JSON estrito (F0.1) e schema fechado."""

    websocket: WebSocket
    route: str
    max_message_bytes: int
    metrics: ServingMetricsRegistry
    send_error: Callable[[str, str, int], Awaitable[None]]

    async def receive_model(
        self,
        model_cls: type[_WsModelT],
        *,
        invalid_error_code: str,
        invalid_detail: str,
    ) -> _WsModelT | None:
        """Lê um frame WS respeitando teto de bytes (1009), JSON estrito (1003) e Pydantic `extra="forbid"`."""
        message = await self.websocket.receive()
        if message.get("type") == "websocket.disconnect":
            raise WebSocketDisconnect(code=int(message.get("code", 1000)))

        text_payload = message.get("text")
        bytes_payload = message.get("bytes")
        if text_payload is not None:
            raw_bytes = text_payload.encode("utf-8")
        elif bytes_payload is not None:
            raw_bytes = bytes(bytes_payload)
        else:
            self.metrics.inc_ws_rejection(route=self.route, reason="schema_invalid")
            log_event(
                "ws_frame_rejected",
                level="WARNING",
                route=self.route,
                reason="schema_invalid",
                error_code=invalid_error_code,
            )
            await self.send_error(invalid_error_code, invalid_detail, 422)
            await self.websocket.close(code=1003, reason="Frame WebSocket inválido")
            return None

        if len(raw_bytes) > self.max_message_bytes:
            self.metrics.inc_ws_rejection(route=self.route, reason="frame_too_large")
            log_event(
                "ws_frame_too_large",
                level="WARNING",
                route=self.route,
                frame_bytes=len(raw_bytes),
                max_ws_message_bytes=self.max_message_bytes,
            )
            await self.send_error(
                "ws_frame_too_large",
                (
                    f"Frame WebSocket ({len(raw_bytes)} bytes) excede "
                    f"max_ws_message_bytes ({self.max_message_bytes})."
                ),
                413,
            )
            await self.websocket.close(code=1009, reason="Frame excede o limite configurado")
            return None

        try:
            _loads_strict_json(raw_bytes)
        except (ValueError, json.JSONDecodeError) as exc:
            err_msg = str(exc)
            if "chave JSON duplicada" in err_msg or "colisão de chaves JSON" in err_msg:
                reason = "duplicate_key"
                error_code = "duplicate_json_key"
                detail = "Payload JSON com chave duplicada rejeitado em modo fail-closed."
            else:
                reason = "schema_invalid"
                error_code = invalid_error_code
                detail = invalid_detail
            self.metrics.inc_ws_rejection(route=self.route, reason=reason)
            log_event(
                "ws_frame_rejected",
                level="WARNING",
                route=self.route,
                reason=reason,
                error_code=error_code,
            )
            await self.send_error(error_code, detail, 422)
            await self.websocket.close(code=1003, reason="Payload JSON inválido")
            return None

        try:
            return model_cls.model_validate_json(raw_bytes)
        except ValidationError:
            self.metrics.inc_ws_rejection(route=self.route, reason="schema_invalid")
            log_event(
                "ws_frame_rejected",
                level="WARNING",
                route=self.route,
                reason="schema_invalid",
                error_code=invalid_error_code,
            )
            await self.send_error(invalid_error_code, invalid_detail, 422)
            await self.websocket.close(code=1003)
            return None


@dataclass(frozen=True)
class GatewayConfig:
    """Configuração explícita do gateway de serving FastAPI."""

    vllm_base_url: str = "http://127.0.0.1:8000"
    ollama_base_url: str = "http://127.0.0.1:11434"
    arkhe_ask_url: str = "http://127.0.0.1:8080"
    citation_gate_mode: CitationGateMode = CitationGateMode.ARKHE_ASK
    default_timeout_seconds: float = 30.0
    api_bearer_token: str | None = None
    allow_insecure_unauthenticated: bool = False
    max_stream_bytes: int = 1_048_576
    rate_limit_requests: int = 60
    rate_limit_window_seconds: float = 60.0
    policy_epoch: int = 1
    safety_plane_epoch: int = 1
    tenant_token_budget_per_window: int = 64_000
    max_concurrent_streams_per_tenant: int = 4
    max_async_jobs_per_tenant: int = 8
    v0_formal_anchor_verified: bool = True
    redis_url: str | None = None
    celery_task_name: str = "arkhe_serving_gateway.run_inference_job"
    default_quantization: QuantizationProfile | None = None
    default_max_context_tokens: int = 4096
    max_vision_payload_bytes: int = 4 * 1024 * 1024
    max_vision_width: int = 4096
    max_vision_height: int = 4096
    max_vision_pixels: int = 16_777_216
    vision_signing_key: bytes | None = None
    max_barge_in_cancel_ms: float = 150.0
    max_audio_frame_bytes: int = 65_536
    whisper_base_url: str | None = None
    piper_base_url: str | None = None
    egress_dlp_policy: EgressDlpPolicy = field(default_factory=EgressDlpPolicy)
    tts_voice_policy: TtsVoicePolicy = field(default_factory=TtsVoicePolicy)
    algorithm_card_digest: str | None = None
    upstream_max_connections: int = 100
    upstream_max_keepalive_connections: int = 20
    upstream_keepalive_expiry_seconds: float = 30.0
    allow_private_upstreams: bool = False
    allowed_ws_origins: tuple[str, ...] = field(default_factory=_default_allowed_ws_origins)
    max_ws_message_bytes: int = 262_144

    def __post_init__(self) -> None:
        validate_upstream_url(
            self.vllm_base_url,
            field_name="vllm_base_url",
            allow_private=self.allow_private_upstreams,
        )
        validate_upstream_url(
            self.ollama_base_url,
            field_name="ollama_base_url",
            allow_private=self.allow_private_upstreams,
        )
        validate_upstream_url(
            self.arkhe_ask_url,
            field_name="arkhe_ask_url",
            allow_private=self.allow_private_upstreams,
        )
        if self.algorithm_card_digest is not None:
            normalized_card = _validate_sha256_hex(
                self.algorithm_card_digest, "algorithm_card_digest"
            )
            object.__setattr__(self, "algorithm_card_digest", normalized_card)
        if self.whisper_base_url is not None:
            validate_upstream_url(
                self.whisper_base_url,
                field_name="whisper_base_url",
                allow_private=self.allow_private_upstreams,
            )
        if self.piper_base_url is not None:
            validate_upstream_url(
                self.piper_base_url,
                field_name="piper_base_url",
                allow_private=self.allow_private_upstreams,
            )
        if self.max_stream_bytes < 1:
            raise ValueError("FAIL_CLOSED: max_stream_bytes deve ser >= 1.")
        if self.max_ws_message_bytes < 1:
            raise ValueError("FAIL_CLOSED: max_ws_message_bytes deve ser >= 1.")
        if isinstance(self.allowed_ws_origins, str):
            raise ValueError(
                "FAIL_CLOSED: allowed_ws_origins deve ser uma tupla de origens, não string única."
            )
        normalized_ws_origins = tuple(
            _normalize_ws_origin(origin) for origin in self.allowed_ws_origins
        )
        object.__setattr__(self, "allowed_ws_origins", normalized_ws_origins)
        if self.policy_epoch < 1 or self.safety_plane_epoch < 1:
            raise ValueError("FAIL_CLOSED: policy_epoch e safety_plane_epoch devem ser >= 1.")
        if self.tenant_token_budget_per_window < 1:
            raise ValueError("FAIL_CLOSED: tenant_token_budget_per_window deve ser >= 1.")
        if self.max_concurrent_streams_per_tenant < 1:
            raise ValueError("FAIL_CLOSED: max_concurrent_streams_per_tenant deve ser >= 1.")
        if self.max_async_jobs_per_tenant < 1:
            raise ValueError("FAIL_CLOSED: max_async_jobs_per_tenant deve ser >= 1.")
        if self.default_max_context_tokens < 128 or self.default_max_context_tokens > 1_048_576:
            raise ValueError(
                "FAIL_CLOSED: default_max_context_tokens deve estar entre 128 e 1048576."
            )
        if self.default_quantization is not None:
            if not isinstance(self.default_quantization, str):
                raise ValueError(
                    "FAIL_CLOSED: default_quantization deve ser string da allowlist fechada."
                )
            normalized_quant = self.default_quantization.strip().lower()
            if normalized_quant not in ALLOWED_QUANTIZATION_PROFILES:
                raise ValueError(
                    f"FAIL_CLOSED: default_quantization inválido ({self.default_quantization!r})."
                )
            object.__setattr__(self, "default_quantization", normalized_quant)
        if self.upstream_max_connections < 1:
            raise ValueError("FAIL_CLOSED: upstream_max_connections deve ser >= 1.")
        if (
            self.upstream_max_keepalive_connections < 1
            or self.upstream_max_keepalive_connections > self.upstream_max_connections
        ):
            raise ValueError(
                "FAIL_CLOSED: upstream_max_keepalive_connections deve estar entre 1 e "
                "upstream_max_connections."
            )
        if (
            not math.isfinite(self.upstream_keepalive_expiry_seconds)
            or self.upstream_keepalive_expiry_seconds <= 0.0
        ):
            raise ValueError(
                "FAIL_CLOSED: upstream_keepalive_expiry_seconds deve ser finito e > 0."
            )
        if not self.allow_insecure_unauthenticated and not (
            self.api_bearer_token and self.api_bearer_token.strip()
        ):
            raise ValueError(
                "FAIL_CLOSED: api_bearer_token é obrigatório por padrão "
                "(defina allow_insecure_unauthenticated=True apenas em dev/test)."
            )

    def to_tenant_budget_policy(self) -> TenantBudgetPolicy:
        """Converte a configuração dual-epoch do gateway em política tipada GOV1."""
        return TenantBudgetPolicy(
            policy_epoch=self.policy_epoch,
            safety_plane_epoch=self.safety_plane_epoch,
            rate_limit_requests=self.rate_limit_requests,
            rate_limit_window_seconds=self.rate_limit_window_seconds,
            tenant_token_budget_per_window=self.tenant_token_budget_per_window,
            max_concurrent_streams_per_tenant=self.max_concurrent_streams_per_tenant,
            max_async_jobs_per_tenant=self.max_async_jobs_per_tenant,
            v0_formal_anchor_verified=self.v0_formal_anchor_verified,
        )

    def to_httpx_limits(self) -> httpx.Limits:
        """Retorna limites de pool HTTP (keep-alive e conexões simultâneas) para clientes upstream."""
        return httpx.Limits(
            max_connections=self.upstream_max_connections,
            max_keepalive_connections=self.upstream_max_keepalive_connections,
            keepalive_expiry=self.upstream_keepalive_expiry_seconds,
        )


def _default_httpx_limits() -> httpx.Limits:
    """Limites padrão de pool HTTP (keep-alive e conexões simultâneas) para clientes upstream."""
    return httpx.Limits(
        max_connections=100,
        max_keepalive_connections=20,
        keepalive_expiry=30.0,
    )


def _build_upstream_async_client(
    timeout: float,
    limits: httpx.Limits | None = None,
) -> httpx.AsyncClient:
    """Constrói `httpx.AsyncClient` fail-closed sem redirecionamentos nem proxy de ambiente."""
    return httpx.AsyncClient(
        timeout=timeout,
        limits=limits or _default_httpx_limits(),
        follow_redirects=False,
        trust_env=False,
    )


def _format_sse(event: StreamEvent) -> str:
    """Formata um evento tipado no protocolo Server-Sent Events (SSE)."""
    payload = event.model_dump_json(exclude_none=True)
    return f"event: {event.event.value}\ndata: {payload}\n\n"


def _compute_ask_proof_digest(
    tenant_id: str,
    evidence_ids: list[str],
    claims: list[CitationClaim],
    *,
    require_native: bool = False,
) -> str:
    """Calcula o digest `AKG:ASK:PROOF:v2\\0` via `arkhe-native` (BLAKE3 separado por domínio)."""
    buf = bytearray()

    def _push_bytes(raw: bytes) -> None:
        buf.extend(len(raw).to_bytes(8, "big"))
        buf.extend(raw)

    _push_bytes(tenant_id.encode("utf-8"))
    for eid in evidence_ids:
        _push_bytes(eid.encode("utf-8"))
    for claim in claims:
        _push_bytes(claim.text.encode("utf-8"))
        _push_bytes(claim.evidence_id.encode("utf-8"))

    try:
        arkhe_native = importlib.import_module("arkhe_native")
        domain_blake3_hex = arkhe_native.domain_blake3_hex
    except (ImportError, AttributeError) as exc:
        if require_native:
            raise UpstreamServingError(
                "arkhe_native_unavailable",
                "Extensão nativa `arkhe-native` indisponível para calcular digest BLAKE3.",
            ) from exc
        digest = hashlib.blake2b(_ASK_PROOF_DOMAIN_V2 + bytes(buf), digest_size=32).hexdigest()
        return digest

    return str(domain_blake3_hex(_ASK_PROOF_DOMAIN_V2, bytes(buf)))


def _parse_png_dimensions(raw: bytes) -> tuple[int, int]:
    if len(raw) < 24 or raw[:8] != b"\x89PNG\r\n\x1a\n" or raw[12:16] != b"IHDR":
        raise VisionPayloadError(
            "invalid_image_header",
            "Cabeçalho PNG inválido ou corrompido para o MIME declarado image/png.",
            http_status=422,
        )
    width, height = struct.unpack(">II", raw[16:24])
    return int(width), int(height)


def _parse_jpeg_dimensions(raw: bytes) -> tuple[int, int]:
    if len(raw) < 4 or raw[:2] != b"\xff\xd8":
        raise VisionPayloadError(
            "invalid_image_header",
            "Cabeçalho JPEG inválido ou corrompido para o MIME declarado image/jpeg.",
            http_status=422,
        )
    sof_markers = {
        0xC0,
        0xC1,
        0xC2,
        0xC3,
        0xC5,
        0xC6,
        0xC7,
        0xC9,
        0xCA,
        0xCB,
        0xCD,
        0xCE,
        0xCF,
    }
    offset = 2
    size = len(raw)
    while offset < size:
        if raw[offset] != 0xFF:
            break
        while offset < size and raw[offset] == 0xFF:
            offset += 1
        if offset >= size:
            break
        marker = raw[offset]
        offset += 1
        if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
            continue
        if offset + 2 > size:
            break
        seg_len = struct.unpack(">H", raw[offset : offset + 2])[0]
        if seg_len < 2 or offset + seg_len > size:
            break
        if marker in sof_markers:
            if offset + 7 > size:
                break
            height, width = struct.unpack(">HH", raw[offset + 3 : offset + 7])
            return int(width), int(height)
        offset += seg_len
    raise VisionPayloadError(
        "invalid_image_header",
        "Marcador SOF de resolução ausente ou inválido na imagem JPEG.",
        http_status=422,
    )


def _parse_webp_dimensions(raw: bytes) -> tuple[int, int]:
    if len(raw) < 30 or raw[:4] != b"RIFF" or raw[8:12] != b"WEBP":
        raise VisionPayloadError(
            "invalid_image_header",
            "Cabeçalho WebP inválido ou corrompido para o MIME declarado image/webp.",
            http_status=422,
        )
    chunk_tag = raw[12:16]
    if chunk_tag == b"VP8X":
        width = 1 + int.from_bytes(raw[24:27], "little")
        height = 1 + int.from_bytes(raw[27:30], "little")
        return width, height
    if chunk_tag == b"VP8L" and len(raw) >= 25 and raw[20] == 0x2F:
        bits = int.from_bytes(raw[21:25], "little")
        width = (bits & 0x3FFF) + 1
        height = ((bits >> 14) & 0x3FFF) + 1
        return width, height
    if chunk_tag == b"VP8 " and len(raw) >= 30 and raw[23:26] == b"\x9d\x01\x2a":
        width = struct.unpack("<H", raw[26:28])[0] & 0x3FFF
        height = struct.unpack("<H", raw[28:30])[0] & 0x3FFF
        return int(width), int(height)
    raise VisionPayloadError(
        "invalid_image_header",
        "Chunk de resolução WebP não suportado ou corrompido.",
        http_status=422,
    )


def _decode_and_validate_vision_payload(
    payload: VisionExtractRequest,
    config: GatewayConfig,
) -> tuple[bytes, str, int, int, str]:
    """Decodifica Base64 e valida bytes, cabeçalho MIME, resolução e SHA-256 em modo fail-closed."""
    cleaned_b64 = "".join(payload.image_base64.split())
    if not cleaned_b64:
        raise VisionPayloadError(
            "empty_image_payload",
            "Payload Base64 da imagem não pode ser vazio.",
            http_status=422,
        )

    max_b64_chars = ((config.max_vision_payload_bytes + 2) // 3) * 4
    if len(cleaned_b64) > max_b64_chars:
        raise VisionPayloadError(
            "payload_too_large",
            (
                f"Payload de imagem excede o limite máximo permitido de "
                f"{config.max_vision_payload_bytes} bytes."
            ),
            http_status=413,
        )

    try:
        raw = base64.b64decode(cleaned_b64, validate=True)
    except (ValueError, TypeError) as exc:
        raise VisionPayloadError(
            "invalid_base64",
            f"Payload de imagem Base64 inválido: {exc}",
            http_status=422,
        ) from exc

    if not raw:
        raise VisionPayloadError(
            "empty_image_payload",
            "Imagem decodificada não pode ter 0 bytes.",
            http_status=422,
        )
    if len(raw) > config.max_vision_payload_bytes:
        raise VisionPayloadError(
            "payload_too_large",
            (
                f"Imagem decodificada ({len(raw)} bytes) excede o limite de "
                f"{config.max_vision_payload_bytes} bytes."
            ),
            http_status=413,
        )

    if payload.mime_type == "image/png":
        width, height = _parse_png_dimensions(raw)
    elif payload.mime_type == "image/jpeg":
        width, height = _parse_jpeg_dimensions(raw)
    elif payload.mime_type == "image/webp":
        width, height = _parse_webp_dimensions(raw)
    else:
        raise VisionPayloadError(
            "unsupported_mime_type",
            f"Tipo MIME não suportado: {payload.mime_type!r}.",
            http_status=422,
        )

    if width <= 0 or height <= 0:
        raise VisionPayloadError(
            "invalid_resolution",
            f"Resolução inválida detectada no cabeçalho da imagem: {width}x{height}.",
            http_status=422,
        )
    if (
        width > config.max_vision_width
        or height > config.max_vision_height
        or (width * height) > config.max_vision_pixels
    ):
        raise VisionPayloadError(
            "resolution_exceeded",
            (
                f"Resolução {width}x{height} excede o limite permitido "
                f"({config.max_vision_width}x{config.max_vision_height}, "
                f"máx {config.max_vision_pixels} pixels)."
            ),
            http_status=422,
        )

    image_sha256 = hashlib.sha256(raw).hexdigest()
    if payload.expected_image_sha256 is not None and not hmac.compare_digest(
        image_sha256, payload.expected_image_sha256
    ):
        raise VisionPayloadError(
            "image_sha256_mismatch",
            "Digest SHA-256 calculado dos bytes da imagem diverge de expected_image_sha256.",
            http_status=422,
        )

    return raw, cleaned_b64, width, height, image_sha256


def _seal_vision_result(
    *,
    tenant_id: str,
    model: str,
    backend: ServingBackend,
    mime_type: str,
    image_sha256: str,
    width: int,
    height: int,
    extracted_text: str,
    regions: list[GroundedRegion],
    signing_key: bytes | None,
) -> tuple[str, str, str]:
    """Calcula `record_digest` e assinatura criptográfica vinculados ao `image_sha256`."""
    buf = bytearray()

    def _push(raw_bytes: bytes) -> None:
        buf.extend(len(raw_bytes).to_bytes(8, "big"))
        buf.extend(raw_bytes)

    _push(tenant_id.encode("utf-8"))
    _push(model.encode("utf-8"))
    _push(backend.value.encode("utf-8"))
    _push(mime_type.encode("utf-8"))
    _push(image_sha256.encode("ascii"))
    _push(f"{width}x{height}".encode("ascii"))
    _push(extracted_text.encode("utf-8"))
    for region in regions:
        _push(region.region_id.encode("utf-8"))
        _push(region.label.encode("utf-8"))
        _push(region.text.encode("utf-8"))
        _push(
            f"{region.bbox[0]:.6f},{region.bbox[1]:.6f},{region.bbox[2]:.6f},{region.bbox[3]:.6f}".encode(
                "ascii"
            )
        )
        _push(f"{region.confidence:.6f}".encode("ascii"))
        _push(region.image_sha256.encode("ascii"))

    try:
        arkhe_native = importlib.import_module("arkhe_native")
        record_digest = str(arkhe_native.domain_blake3_hex(_VISION_EXTRACT_DOMAIN_V1, bytes(buf)))
    except (ImportError, AttributeError):
        record_digest = hashlib.blake2b(
            _VISION_EXTRACT_DOMAIN_V1 + bytes(buf), digest_size=32
        ).hexdigest()

    if signing_key:
        sig_input = (
            _VISION_SIGN_DOMAIN_V1 + image_sha256.encode("ascii") + record_digest.encode("ascii")
        )
        signature = hmac.new(signing_key, sig_input, hashlib.sha256).hexdigest()
        return record_digest, signature, "hmac-sha256"
    return record_digest, record_digest, "blake3-domain-v1"


class ArkheAskCitationVerifier:
    """Verificador de citações fail-closed que delega ao serviço HTTP `arkhe-ask`."""

    def __init__(
        self,
        base_url: str,
        *,
        client: httpx.AsyncClient | None = None,
        client_provider: Callable[[], httpx.AsyncClient | None] | None = None,
        timeout_seconds: float = 10.0,
        algorithm_card_digest: str | None = None,
        limits: httpx.Limits | None = None,
        allow_private_upstreams: bool = False,
    ) -> None:
        self._base_url = validate_upstream_url(
            base_url,
            field_name="arkhe_ask_url",
            allow_private=allow_private_upstreams,
        )
        self._client = client
        self._owns_client = client is None
        self._client_provider = client_provider
        self._timeout_seconds = timeout_seconds
        self._limits = limits or _default_httpx_limits()
        self._algorithm_card_digest = (
            _validate_sha256_hex(algorithm_card_digest, "algorithm_card_digest")
            if algorithm_card_digest is not None
            else None
        )

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is not None:
            return self._client
        if self._client_provider is not None:
            shared = self._client_provider()
            if shared is not None and not shared.is_closed:
                return shared
        self._client = _build_upstream_async_client(
            timeout=self._timeout_seconds,
            limits=self._limits,
        )
        return self._client

    async def aclose(self) -> None:
        """Fecha o `httpx.AsyncClient` criado lazily por esta instância."""
        if self._owns_client and self._client is not None:
            client = self._client
            self._client = None
            await client.aclose()

    async def __aenter__(self) -> ArkheAskCitationVerifier:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: Any,
    ) -> None:
        await self.aclose()

    async def verify(
        self,
        *,
        tenant_id: str,
        query: str,
        answer: str,
        evidence: list[EvidenceChunk],
        claims: list[CitationClaim],
    ) -> CitationVerificationResult:
        url = f"{self._base_url}/v1/ask"
        payload: dict[str, Any] = {
            "query": query,
            "answer": answer,
            "evidence": [chunk.model_dump(exclude_none=True) for chunk in evidence],
            "claims": [claim.model_dump() for claim in claims],
        }
        headers = inject_current_traceparent_headers({"X-Tenant-Id": tenant_id})

        client = self._get_client()
        try:
            response = await client.post(
                url,
                json=payload,
                headers=headers,
                timeout=self._timeout_seconds,
            )
        except (httpx.HTTPError, TimeoutError) as exc:
            raise UpstreamServingError(
                "arkhe_ask_unavailable",
                "Falha ao consultar o gate de citações arkhe-ask.",
            ) from exc

        if response.status_code == 200:
            try:
                body = response.json(parse_constant=_reject_non_finite_json_constant)
                proof_raw = body["citation_proof"]
                if not isinstance(proof_raw, dict):
                    raise TypeError("citation_proof deve ser objeto JSON.")
            except (ValueError, KeyError, TypeError) as exc:
                raise UpstreamServingError(
                    "invalid_verifier_response",
                    "Resposta malformada do gate arkhe-ask.",
                ) from exc

            if "derived_epistemic_state" in proof_raw or "epistemic_state" in proof_raw:
                raise UpstreamServingError(
                    "self_declared_epistemic_state",
                    "Rótulo epistêmico auto-declarado pelo gate arkhe-ask rejeitado em modo fail-closed.",
                )

            if not (set(proof_raw.keys()) <= _ALLOWED_ASK_PROOF_KEYS):
                unknown_keys = sorted(
                    str(k) for k in set(proof_raw.keys()) - _ALLOWED_ASK_PROOF_KEYS
                )
                raise UpstreamServingError(
                    "unknown_citation_proof_fields",
                    "FAIL_CLOSED: chaves desconhecidas em citation_proof do gate arkhe-ask: "
                    f"{', '.join(unknown_keys)}.",
                )

            try:
                raw_card_digest = proof_raw.get("algorithm_card_digest")
                upstream_card_digest = (
                    _validate_sha256_hex(str(raw_card_digest), "algorithm_card_digest")
                    if raw_card_digest is not None
                    else None
                )
                if (
                    self._algorithm_card_digest is not None
                    and upstream_card_digest is not None
                    and upstream_card_digest != self._algorithm_card_digest
                ):
                    raise UpstreamServingError(
                        "algorithm_card_digest_mismatch",
                        "Digest de AlgorithmCard retornado por arkhe-ask diverge do artefato configurado.",
                    )
                resolved_card_digest = upstream_card_digest or self._algorithm_card_digest
                evidence_ids = [str(eid) for eid in proof_raw.get("evidence_ids", [])]
                record_digest = str(proof_raw["record_digest"])
                derived_state = derive_serving_epistemic_state(
                    verified=True,
                    record_digest=record_digest,
                    evidence_ids=evidence_ids,
                    algorithm_card_digest=resolved_card_digest,
                )
                proof = CitationProofContract(
                    tenant_id=str(proof_raw["tenant_id"]),
                    evidence_ids=evidence_ids,
                    record_digest=record_digest,
                    verifier_backend=CitationGateMode.ARKHE_ASK,
                    algorithm_card_digest=resolved_card_digest,
                    derived_epistemic_state=derived_state,
                )
            except UpstreamServingError:
                raise
            except (ValueError, KeyError, TypeError, ValidationError) as exc:
                raise UpstreamServingError(
                    "invalid_verifier_response",
                    "Resposta malformada do gate arkhe-ask.",
                ) from exc
            return CitationVerificationResult(
                verified=True,
                citation_proof=proof,
                http_status=200,
            )

        if response.status_code == 422:
            try:
                body = response.json(parse_constant=_reject_non_finite_json_constant)
            except ValueError:
                body = {}
            error_code = str(body.get("error", "unsupported_claim"))
            detail = str(
                body.get("detail")
                or body.get("entity")
                or body.get("claim")
                or "Afirmação recusada pelo gate de citações arkhe-ask."
            )
            return CitationVerificationResult(
                verified=False,
                error_code=error_code,
                detail=detail,
                http_status=422,
            )

        raise UpstreamServingError(
            "arkhe_ask_unavailable",
            f"Gate arkhe-ask retornou status inesperado HTTP {response.status_code}.",
        )


class ArkheNativeCitationVerifier:
    """Verificador local fail-closed alinhado a `arkhe-rag`/`arkhe-ask` com digest `arkhe-native`."""

    def __init__(
        self,
        *,
        min_overlap: float = 0.2,
        require_native: bool = False,
        algorithm_card_digest: str | None = None,
    ) -> None:
        self._min_overlap = min_overlap
        self._require_native = require_native
        self._algorithm_card_digest = (
            _validate_sha256_hex(algorithm_card_digest, "algorithm_card_digest")
            if algorithm_card_digest is not None
            else None
        )

    @staticmethod
    def _extract_entities(text: str) -> list[str]:
        entities: list[str] = []
        for pattern in (_NUMERAL_RE, _ACRONYM_RE, _PROPER_MID_RE):
            for match in pattern.findall(text):
                if match not in entities:
                    entities.append(match)
        return entities

    @staticmethod
    def _keywords(text: str) -> set[str]:
        return {
            token.lower()
            for token in _TOKEN_RE.findall(text)
            if token.lower() not in _STOPWORDS and len(token) > 1
        }

    @staticmethod
    def _has_negation(text: str) -> bool:
        tokens = {token.lower() for token in _TOKEN_RE.findall(text)}
        return bool(tokens & _NEGATION_TOKENS)

    async def verify(
        self,
        *,
        tenant_id: str,
        query: str,
        answer: str,
        evidence: list[EvidenceChunk],
        claims: list[CitationClaim],
    ) -> CitationVerificationResult:
        del query  # Mantido na assinatura do protocolo para paridade com arkhe-ask.
        if not answer.strip():
            return CitationVerificationResult(
                verified=False,
                error_code="empty_answer",
                detail="Resposta vazia recusada pelo gate de citações fail-closed.",
                http_status=422,
            )
        if not evidence:
            return CitationVerificationResult(
                verified=False,
                error_code="no_evidence",
                detail="Nenhuma evidência fornecida para validar as citações.",
                http_status=422,
            )

        evidence_map: dict[str, EvidenceChunk] = {}
        for chunk in evidence:
            if chunk.tenant_id is not None and chunk.tenant_id != tenant_id:
                return CitationVerificationResult(
                    verified=False,
                    error_code="tenant_scope_mismatch",
                    detail=f"Evidência {chunk.id!r} pertence a outro tenant.",
                    http_status=422,
                )
            evidence_map[chunk.id] = chunk

        effective_claims = claims or [
            CitationClaim(text=answer.strip(), evidence_id=evidence[0].id)
        ]
        evidence_ids: list[str] = []

        for claim in effective_claims:
            evidence_chunk = evidence_map.get(claim.evidence_id)
            if evidence_chunk is None:
                return CitationVerificationResult(
                    verified=False,
                    error_code="unknown_evidence",
                    detail=f"Evidência citada não encontrada: {claim.evidence_id!r}.",
                    http_status=422,
                )
            if evidence_chunk.id not in evidence_ids:
                evidence_ids.append(evidence_chunk.id)

            for entity in self._extract_entities(claim.text):
                if entity not in evidence_chunk.text:
                    return CitationVerificationResult(
                        verified=False,
                        error_code="unsupported_claim",
                        detail=f"Entidade {entity!r} ausente na evidência {evidence_chunk.id!r}.",
                        http_status=422,
                    )

            if self._has_negation(claim.text) != self._has_negation(evidence_chunk.text):
                return CitationVerificationResult(
                    verified=False,
                    error_code="semantic_contradiction",
                    detail=(
                        f"Inversão de polaridade de negação em relação à evidência "
                        f"{evidence_chunk.id!r}."
                    ),
                    http_status=422,
                )

            claim_kw = self._keywords(claim.text)
            chunk_kw = self._keywords(evidence_chunk.text)
            if claim_kw:
                overlap = len(claim_kw & chunk_kw) / len(claim_kw)
                if overlap < self._min_overlap:
                    return CitationVerificationResult(
                        verified=False,
                        error_code="insufficient_support",
                        detail=(
                            f"Sobreposição lexical insuficiente ({overlap:.2f} < {self._min_overlap:.2f}) "
                            f"para a evidência {evidence_chunk.id!r}."
                        ),
                        http_status=422,
                    )

        record_digest = _compute_ask_proof_digest(
            tenant_id,
            evidence_ids,
            effective_claims,
            require_native=self._require_native,
        )
        derived_state = derive_serving_epistemic_state(
            verified=True,
            record_digest=record_digest,
            evidence_ids=evidence_ids,
            algorithm_card_digest=self._algorithm_card_digest,
        )
        return CitationVerificationResult(
            verified=True,
            citation_proof=CitationProofContract(
                tenant_id=tenant_id,
                evidence_ids=evidence_ids,
                record_digest=record_digest,
                verifier_backend=CitationGateMode.ARKHE_NATIVE,
                algorithm_card_digest=self._algorithm_card_digest,
                derived_epistemic_state=derived_state,
            ),
            http_status=200,
        )


class UpstreamInferenceProxy:
    """Proxy assíncrono de streaming para vLLM (SSE OpenAI) e Ollama (NDJSON)."""

    def __init__(
        self,
        *,
        vllm_base_url: str,
        ollama_base_url: str,
        client: httpx.AsyncClient | None = None,
        client_provider: Callable[[], httpx.AsyncClient | None] | None = None,
        timeout_seconds: float = 30.0,
        limits: httpx.Limits | None = None,
        allow_private_upstreams: bool = False,
    ) -> None:
        self._vllm_base_url = validate_upstream_url(
            vllm_base_url,
            field_name="vllm_base_url",
            allow_private=allow_private_upstreams,
        )
        self._ollama_base_url = validate_upstream_url(
            ollama_base_url,
            field_name="ollama_base_url",
            allow_private=allow_private_upstreams,
        )
        self._client = client
        self._owns_client = client is None
        self._client_provider = client_provider
        self._timeout_seconds = timeout_seconds
        self._limits = limits or _default_httpx_limits()

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is not None:
            return self._client
        if self._client_provider is not None:
            shared = self._client_provider()
            if shared is not None and not shared.is_closed:
                return shared
        self._client = _build_upstream_async_client(
            timeout=self._timeout_seconds,
            limits=self._limits,
        )
        return self._client

    async def aclose(self) -> None:
        """Fecha o `httpx.AsyncClient` criado lazily por esta instância."""
        if self._owns_client and self._client is not None:
            client = self._client
            self._client = None
            await client.aclose()

    async def __aenter__(self) -> UpstreamInferenceProxy:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: Any,
    ) -> None:
        await self.aclose()

    @asynccontextmanager
    async def open_token_stream(
        self,
        request: ServingStreamRequest,
    ) -> AsyncIterator[AsyncIterator[str]]:
        """Abre a conexão upstream antes do streaming para falhar com HTTP 503 imediatamente."""
        client = self._get_client()
        stack = AsyncExitStack()
        try:
            if request.backend is ServingBackend.VLLM:
                url = f"{self._vllm_base_url}/v1/chat/completions"
                payload: dict[str, Any] = {
                    "model": request.model,
                    "messages": request.effective_messages(),
                    "stream": True,
                    "max_tokens": request.max_tokens,
                    "temperature": request.temperature,
                }
            else:
                url = f"{self._ollama_base_url}/api/chat"
                payload = {
                    "model": request.model,
                    "messages": request.effective_messages(),
                    "stream": True,
                    "options": {
                        "num_predict": request.max_tokens,
                        "num_ctx": request.max_context_tokens,
                        "temperature": request.temperature,
                    },
                }

            upstream_headers = inject_current_traceparent_headers({})
            try:
                response = await stack.enter_async_context(
                    client.stream(
                        "POST",
                        url,
                        json=payload,
                        headers=upstream_headers or None,
                        timeout=request.timeout_seconds,
                    )
                )
            except (httpx.HTTPError, TimeoutError) as exc:
                raise UpstreamServingError(
                    f"{request.backend.value}_unavailable",
                    f"Runtime {request.backend.value} indisponível.",
                ) from exc

            if response.status_code != 200:
                await response.aread()
                raise UpstreamServingError(
                    f"{request.backend.value}_upstream_error",
                    f"Runtime {request.backend.value} retornou HTTP {response.status_code}.",
                )

            if request.backend is ServingBackend.VLLM:
                iterator = self._iter_vllm_tokens(response)
            else:
                iterator = self._iter_ollama_tokens(response)

            yield iterator
        finally:
            await stack.aclose()

    @staticmethod
    async def _iter_vllm_tokens(response: httpx.Response) -> AsyncIterator[str]:
        async for raw_line in response.aiter_lines():
            line = raw_line.strip()
            if not line or line.startswith(":"):
                continue
            if not line.startswith("data:"):
                continue
            data_str = line[len("data:") :].strip()
            if data_str == "[DONE]":
                break
            try:
                chunk = _loads_strict_json(data_str)
            except ValueError as exc:
                raise UpstreamServingError(
                    "vllm_malformed_chunk",
                    "Chunk SSE malformado recebido do vLLM.",
                ) from exc
            if not isinstance(chunk, dict):
                raise UpstreamServingError(
                    "vllm_malformed_chunk",
                    "Chunk SSE malformado recebido do vLLM.",
                )
            choices = chunk.get("choices") or []
            if not choices:
                continue
            first = choices[0]
            delta = first.get("delta") or {}
            text = delta.get("content")
            if text is None:
                text = first.get("text")
            if isinstance(text, str) and text:
                yield text

    @staticmethod
    async def _iter_ollama_tokens(response: httpx.Response) -> AsyncIterator[str]:
        async for raw_line in response.aiter_lines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                chunk = _loads_strict_json(line)
            except ValueError as exc:
                raise UpstreamServingError(
                    "ollama_malformed_chunk",
                    "Chunk NDJSON malformado recebido do Ollama.",
                ) from exc
            if not isinstance(chunk, dict):
                raise UpstreamServingError(
                    "ollama_malformed_chunk",
                    "Chunk NDJSON malformado recebido do Ollama.",
                )
            message = chunk.get("message") or {}
            text = message.get("content")
            if text is None:
                text = chunk.get("response")
            if isinstance(text, str) and text:
                yield text
            if chunk.get("done") is True:
                break

    async def extract_vision(
        self,
        request: VisionExtractRequest,
        *,
        image_base64: str,
        image_sha256: str,
    ) -> tuple[str, list[GroundedRegion]]:
        """Invoca backend VLM/OCR (vLLM ou Ollama vision) e ancora regiões ao `image_sha256`."""
        client = self._get_client()
        if request.backend is ServingBackend.VLLM:
            url = f"{self._vllm_base_url}/v1/chat/completions"
            payload: dict[str, Any] = {
                "model": request.model,
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": request.prompt},
                            {
                                "type": "image_url",
                                "image_url": {
                                    "url": f"data:{request.mime_type};base64,{image_base64}"
                                },
                            },
                        ],
                    }
                ],
                "stream": False,
                "max_tokens": request.max_tokens,
                "temperature": request.temperature,
            }
        else:
            url = f"{self._ollama_base_url}/api/chat"
            payload = {
                "model": request.model,
                "messages": [
                    {
                        "role": "user",
                        "content": request.prompt,
                        "images": [image_base64],
                    }
                ],
                "stream": False,
                "options": {
                    "num_predict": request.max_tokens,
                    "temperature": request.temperature,
                },
            }

        upstream_headers = inject_current_traceparent_headers({})
        try:
            response = await client.post(
                url,
                json=payload,
                headers=upstream_headers or None,
                timeout=request.timeout_seconds,
            )
        except (httpx.HTTPError, TimeoutError) as exc:
            raise UpstreamServingError(
                f"{request.backend.value}_vision_unavailable",
                f"Runtime VLM/OCR {request.backend.value} indisponível: {exc}",
            ) from exc

        if response.status_code != 200:
            raise UpstreamServingError(
                f"{request.backend.value}_vision_upstream_error",
                f"Runtime VLM/OCR {request.backend.value} retornou HTTP {response.status_code}.",
            )

        try:
            body = response.json(parse_constant=_reject_non_finite_json_constant)
        except ValueError as exc:
            raise UpstreamServingError(
                f"{request.backend.value}_vision_malformed_response",
                f"Resposta JSON malformada do backend VLM/OCR: {exc}",
            ) from exc

        content = self._extract_vision_message_content(request.backend, body)
        return self._parse_grounded_regions(content, image_sha256=image_sha256)

    @staticmethod
    def _extract_vision_message_content(backend: ServingBackend, body: Any) -> str:
        if not isinstance(body, dict):
            raise UpstreamServingError(
                f"{backend.value}_vision_malformed_response",
                "Payload de resposta do backend VLM/OCR não é um objeto JSON.",
            )
        if backend is ServingBackend.VLLM:
            choices = body.get("choices") or []
            if not choices or not isinstance(choices[0], dict):
                raise UpstreamServingError(
                    "vllm_vision_empty_response",
                    "Backend vLLM vision retornou lista 'choices' vazia.",
                )
            message = choices[0].get("message") or {}
            content = message.get("content") if isinstance(message, dict) else None
            if content is None:
                content = choices[0].get("text")
        else:
            message = body.get("message") or {}
            content = message.get("content") if isinstance(message, dict) else None
            if content is None:
                content = body.get("response")

        if not isinstance(content, str) or not content.strip():
            raise UpstreamServingError(
                f"{backend.value}_vision_empty_response",
                f"Backend VLM/OCR {backend.value} retornou conteúdo textual vazio.",
            )
        return content.strip()

    @staticmethod
    def _parse_grounded_regions(
        content: str,
        *,
        image_sha256: str,
    ) -> tuple[str, list[GroundedRegion]]:
        cleaned = content.strip()
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            if len(lines) >= 3 and lines[-1].strip() == "```":
                cleaned = "\n".join(lines[1:-1]).strip()

        if cleaned.startswith("{"):
            try:
                parsed = _loads_strict_json(cleaned)
            except ValueError as exc:
                raise UpstreamServingError(
                    "vision_malformed_response",
                    f"FAIL_CLOSED: resposta JSON malformada ou com constante não finita recebida do VLM/OCR: {exc}",
                ) from exc
            if not isinstance(parsed, dict):
                raise UpstreamServingError(
                    "vision_malformed_response",
                    "FAIL_CLOSED: payload de regiões do VLM/OCR não é um objeto JSON.",
                )
            unexpected_root_keys = sorted(set(parsed.keys()) - _ALLOWED_VISION_ROOT_KEYS)
            if unexpected_root_keys:
                raise UpstreamServingError(
                    "vision_malformed_response",
                    "FAIL_CLOSED: resposta JSON do VLM/OCR contém chaves não permitidas na raiz: "
                    f"{', '.join(unexpected_root_keys)}.",
                )
            raw_regions = parsed.get("regions")
            if not isinstance(raw_regions, list) or not raw_regions:
                raise UpstreamServingError(
                    "vision_ungrounded_response",
                    "Backend VLM/OCR retornou 'regions' ausente ou vazio; resposta sem ancoragem recusada.",
                )
            regions: list[GroundedRegion] = []
            for idx, item in enumerate(raw_regions):
                if not isinstance(item, dict):
                    raise UpstreamServingError(
                        "vision_malformed_region",
                        f"Região #{idx} retornada pelo VLM/OCR não é um objeto válido.",
                    )
                unexpected_region_keys = sorted(set(item.keys()) - _ALLOWED_VISION_REGION_KEYS)
                if unexpected_region_keys:
                    raise UpstreamServingError(
                        "vision_malformed_response",
                        f"FAIL_CLOSED: região #{idx} retornada pelo VLM/OCR contém chaves não permitidas: "
                        f"{', '.join(unexpected_region_keys)}.",
                    )
                raw_bbox = item.get("bbox")
                if not isinstance(raw_bbox, (list, tuple)) or len(raw_bbox) != 4:
                    raise UpstreamServingError(
                        "vision_malformed_region",
                        f"Região #{idx} sem bbox de 4 coordenadas normalizadas.",
                    )
                try:
                    bbox_tuple = (
                        float(raw_bbox[0]),
                        float(raw_bbox[1]),
                        float(raw_bbox[2]),
                        float(raw_bbox[3]),
                    )
                    confidence = float(item.get("confidence", 1.0))
                except (TypeError, ValueError) as exc:
                    raise UpstreamServingError(
                        "vision_malformed_region",
                        f"Região #{idx} inválida retornada pelo VLM/OCR: {exc}",
                    ) from exc
                if not all(math.isfinite(coord) for coord in bbox_tuple) or not math.isfinite(
                    confidence
                ):
                    raise UpstreamServingError(
                        "vision_malformed_response",
                        f"Região #{idx} retornada pelo VLM/OCR contém valor não finito em bbox/confidence.",
                    )
                try:
                    region = GroundedRegion(
                        region_id=str(item.get("region_id") or f"region-{idx}"),
                        label=str(item.get("label") or "text"),
                        text=str(item.get("text") or "").strip(),
                        bbox=bbox_tuple,
                        confidence=confidence,
                        image_sha256=image_sha256,
                    )
                except (TypeError, ValueError, ValidationError) as exc:
                    raise UpstreamServingError(
                        "vision_malformed_region",
                        f"Região #{idx} inválida retornada pelo VLM/OCR: {exc}",
                    ) from exc
                regions.append(region)

            extracted_text = str(parsed.get("extracted_text") or parsed.get("text") or "").strip()
            if not extracted_text:
                extracted_text = "\n".join(r.text for r in regions)
            return extracted_text, regions

        fallback_region = GroundedRegion(
            region_id="region-0",
            label="document",
            text=cleaned,
            bbox=(0.0, 0.0, 1.0, 1.0),
            confidence=1.0,
            image_sha256=image_sha256,
        )
        return cleaned, [fallback_region]


def _compute_job_payload_sha256(job_request: AsyncInferenceJobRequest) -> str:
    """Calcula SHA-256 canônico determinístico (`UTF-8 -> NFC -> JCS`) do payload do job."""
    canonical_payload = job_request.model_dump(mode="python", exclude={"idempotency_key"})
    encoded = _jcs_canonical_bytes(canonical_payload)
    return hashlib.sha256(encoded).hexdigest()


class InMemoryJobQueue:
    """Fila assíncrona determinística em memória para desenvolvimento local e testes."""

    def __init__(self) -> None:
        self._records: dict[str, AsyncJobRecord] = {}
        self._idempotency: dict[tuple[str, str], tuple[str, str]] = {}

    async def enqueue(self, job_request: AsyncInferenceJobRequest) -> AsyncJobRecord:
        raw_key = (job_request.idempotency_key or "").strip()
        tenant_id = job_request.request.tenant_id
        payload_sha256 = _compute_job_payload_sha256(job_request)
        if raw_key:
            idem_scope = (tenant_id, raw_key)
            existing = self._idempotency.get(idem_scope)
            if existing is not None:
                existing_id, existing_sha256 = existing
                if not hmac.compare_digest(existing_sha256, payload_sha256):
                    raise IdempotencyConflictError()
                if existing_id in self._records:
                    return self._records[existing_id]

        job_id = f"job-{uuid.uuid4().hex[:16]}"
        record = AsyncJobRecord(
            job_id=job_id,
            queue_name=job_request.queue_name,
            status=JobStatus.QUEUED,
            backend=job_request.request.backend,
            model=job_request.request.model,
            tenant_id=tenant_id,
        )
        self._records[job_id] = record
        if raw_key:
            self._idempotency[(tenant_id, raw_key)] = (job_id, payload_sha256)
        return record

    async def get(self, job_id: str) -> AsyncJobRecord | None:
        return self._records.get(job_id)

    async def update(self, record: AsyncJobRecord) -> None:
        updated = record.model_copy(update={"updated_at": datetime.now(UTC)})
        self._records[record.job_id] = updated

    async def ping(self) -> dict[str, Any]:
        return {"backend": "memory", "ready": True, "queued_jobs": len(self._records)}


class RedisJobQueue:
    """Fila assíncrona apoiada em Redis com despacho opcional para workers Celery."""

    def __init__(
        self,
        redis_url: str,
        *,
        key_prefix: str = "arkhe:serving:job:",
        ttl_seconds: int = 3600,
        celery_task_name: str = "arkhe_serving_gateway.run_inference_job",
        redis_client: Any = None,
        celery_dispatcher: Callable[..., Any] | None = None,
    ) -> None:
        self._redis_url = redis_url
        self._key_prefix = key_prefix
        self._ttl_seconds = ttl_seconds
        self._celery_task_name = celery_task_name
        self._redis_client = redis_client
        self._celery_dispatcher = celery_dispatcher

    def _get_redis(self) -> Any:
        if self._redis_client is not None:
            return self._redis_client
        try:
            redis_asyncio = importlib.import_module("redis.asyncio")
        except ImportError as exc:
            raise QueueUnavailableError(
                "redis_client_missing",
                "Pacote opcional `redis` não está instalado para usar RedisJobQueue.",
            ) from exc
        self._redis_client = redis_asyncio.from_url(self._redis_url, decode_responses=True)
        return self._redis_client

    @staticmethod
    def _serialize_redis_record(record: AsyncJobRecord) -> str:
        payload = record.model_dump(mode="json")
        traceparent = get_current_traceparent()
        if traceparent is not None:
            payload["traceparent"] = traceparent
            tracestate = get_current_tracestate()
            if tracestate is not None:
                payload["tracestate"] = tracestate
        return json.dumps(payload, ensure_ascii=False, allow_nan=False)

    async def enqueue(self, job_request: AsyncInferenceJobRequest) -> AsyncJobRecord:
        client = self._get_redis()
        raw_key = (job_request.idempotency_key or "").strip()
        tenant_id = job_request.request.tenant_id
        payload_sha256 = _compute_job_payload_sha256(job_request)
        job_id = f"job-{uuid.uuid4().hex[:16]}"
        celery_task_id: str | None = None
        traceparent = get_current_traceparent()
        tracestate = get_current_tracestate()
        idem_redis_key = f"{self._key_prefix}idem:{tenant_id}:{raw_key}" if raw_key else None
        idem_acquired = False

        record = AsyncJobRecord(
            job_id=job_id,
            queue_name=job_request.queue_name,
            status=JobStatus.QUEUED,
            backend=job_request.request.backend,
            model=job_request.request.model,
            tenant_id=tenant_id,
        )
        queue_envelope: dict[str, Any] = {"job_id": job_id}
        if traceparent is not None:
            queue_envelope["traceparent"] = traceparent
            if tracestate is not None:
                queue_envelope["tracestate"] = tracestate
        try:
            if idem_redis_key is not None:
                idem_entry = json.dumps(
                    {
                        "tenant_id": tenant_id,
                        "idempotency_key": raw_key,
                        "job_id": job_id,
                        "payload_sha256": payload_sha256,
                    },
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                acquired = await client.set(
                    idem_redis_key,
                    idem_entry,
                    nx=True,
                    ex=self._ttl_seconds,
                )
                if not acquired:
                    existing_raw = await client.get(idem_redis_key)
                    if not existing_raw:
                        raise QueueUnavailableError(
                            "redis_idempotency_race",
                            "Falha transitória ao resolver chave de idempotência no Redis.",
                        )
                    existing_meta = _loads_strict_json(existing_raw)
                    if not isinstance(existing_meta, dict):
                        raise QueueUnavailableError(
                            "redis_idempotency_corrupted",
                            "Registro de idempotência corrompido no Redis.",
                        )
                    existing_tenant = existing_meta.get("tenant_id")
                    existing_sha256 = str(existing_meta.get("payload_sha256", ""))
                    existing_job_id = str(existing_meta.get("job_id", ""))
                    if (
                        existing_tenant is not None and existing_tenant != tenant_id
                    ) or not hmac.compare_digest(existing_sha256, payload_sha256):
                        raise IdempotencyConflictError()
                    existing_record = await self.get(existing_job_id)
                    if existing_record is not None:
                        return existing_record
                    return record.model_copy(update={"job_id": existing_job_id})
                idem_acquired = True

            await client.set(
                f"{self._key_prefix}{job_id}",
                self._serialize_redis_record(record),
                ex=self._ttl_seconds,
            )

            await client.rpush(
                job_request.queue_name,
                json.dumps(queue_envelope, ensure_ascii=False, allow_nan=False),
            )
            if self._celery_dispatcher is not None:
                celery_kwargs: dict[str, Any] = {
                    "job_id": job_id,
                    "payload": job_request.request.model_dump(mode="json"),
                }
                celery_headers: dict[str, str] = {}
                if traceparent is not None:
                    celery_kwargs["traceparent"] = traceparent
                    inject_traceparent_headers(celery_headers, traceparent, tracestate)
                    if tracestate is not None:
                        celery_kwargs["tracestate"] = tracestate
                task_result = self._celery_dispatcher(
                    self._celery_task_name,
                    kwargs=celery_kwargs,
                    headers=celery_headers,
                    queue=job_request.queue_name,
                    priority=job_request.priority,
                )
                celery_task_id = str(getattr(task_result, "id", task_result))
                record = record.model_copy(update={"celery_task_id": celery_task_id})
                await client.set(
                    f"{self._key_prefix}{job_id}",
                    self._serialize_redis_record(record),
                    ex=self._ttl_seconds,
                )
        except (IdempotencyConflictError, QueueUnavailableError):
            raise
        except Exception as exc:
            if idem_acquired and idem_redis_key is not None and hasattr(client, "delete"):
                with suppress(Exception):
                    await client.delete(idem_redis_key)
            raise QueueUnavailableError(
                "redis_enqueue_failed",
                "Falha ao enfileirar job no Redis/Celery.",
            ) from exc
        return record

    async def get(self, job_id: str) -> AsyncJobRecord | None:
        client = self._get_redis()
        try:
            raw = await client.get(f"{self._key_prefix}{job_id}")
        except Exception as exc:
            raise QueueUnavailableError(
                "redis_read_failed",
                "Falha ao consultar job no Redis.",
            ) from exc
        if raw is None:
            return None
        parsed = _loads_strict_json(raw)
        if isinstance(parsed, dict):
            parsed.pop("traceparent", None)
            parsed.pop("tracestate", None)
            return AsyncJobRecord.model_validate_json(json.dumps(parsed, allow_nan=False))
        return AsyncJobRecord.model_validate_json(raw)

    async def update(self, record: AsyncJobRecord) -> None:
        client = self._get_redis()
        updated = record.model_copy(update={"updated_at": datetime.now(UTC)})
        try:
            await client.set(
                f"{self._key_prefix}{record.job_id}",
                self._serialize_redis_record(updated),
                ex=self._ttl_seconds,
            )
        except Exception as exc:
            raise QueueUnavailableError(
                "redis_write_failed",
                "Falha ao atualizar job no Redis.",
            ) from exc

    async def ping(self) -> dict[str, Any]:
        client = self._get_redis()
        try:
            pong = await client.ping()
        except Exception as exc:
            raise QueueUnavailableError(
                "redis_ping_failed",
                "Broker Redis indisponível.",
            ) from exc
        return {"backend": "redis", "ready": bool(pong)}

    async def aclose(self) -> None:
        """Fecha ordenadamente o cliente Redis interno quando inicializado."""
        client = self._redis_client
        if client is None:
            return
        self._redis_client = None
        aclose_fn = getattr(client, "aclose", None)
        if callable(aclose_fn):
            result = aclose_fn()
            if inspect.isawaitable(result):
                await result
            return
        close_fn = getattr(client, "close", None)
        if callable(close_fn):
            result = close_fn()
            if inspect.isawaitable(result):
                await result

    async def __aenter__(self) -> RedisJobQueue:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: Any,
    ) -> None:
        await self.aclose()


class WhisperStreamingSttAdapter:
    """Adaptador STT em streaming compatível com servidor Whisper HTTP local (fail-closed 503)."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        client: httpx.AsyncClient | None = None,
        client_provider: Callable[[], httpx.AsyncClient | None] | None = None,
        timeout_seconds: float = 15.0,
        transcribe_fn: Callable[[bytes, str, str, int], str] | None = None,
        limits: httpx.Limits | None = None,
        allow_private_upstreams: bool = False,
    ) -> None:
        self._base_url = (
            validate_upstream_url(
                base_url,
                field_name="whisper_base_url",
                allow_private=allow_private_upstreams,
            )
            if base_url
            else None
        )
        self._client = client
        self._owns_client = client is None
        self._client_provider = client_provider
        self._timeout_seconds = timeout_seconds
        self._transcribe_fn = transcribe_fn
        self._limits = limits or _default_httpx_limits()

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is not None:
            return self._client
        if self._client_provider is not None:
            shared = self._client_provider()
            if shared is not None and not shared.is_closed:
                return shared
        self._client = _build_upstream_async_client(
            timeout=self._timeout_seconds,
            limits=self._limits,
        )
        return self._client

    async def aclose(self) -> None:
        """Fecha o `httpx.AsyncClient` criado lazily por esta instância."""
        if self._owns_client and self._client is not None:
            client = self._client
            self._client = None
            await client.aclose()

    async def __aenter__(self) -> WhisperStreamingSttAdapter:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: Any,
    ) -> None:
        await self.aclose()

    async def stream_transcribe(
        self,
        audio_chunks: AsyncIterator[bytes],
        *,
        mime_type: str,
        language: str,
        sample_rate_hz: int,
    ) -> AsyncIterator[TranscriptChunk]:
        if self._transcribe_fn is None and not self._base_url:
            raise UpstreamServingError(
                "stt_unavailable",
                "Adaptador STT Whisper não configurado ou indisponível.",
            )

        emitted_any = False
        client = (
            self._get_client()
            if (self._transcribe_fn is None and self._base_url is not None)
            else None
        )
        async for raw_chunk in audio_chunks:
            if not raw_chunk:
                continue
            if self._transcribe_fn is not None:
                text = self._transcribe_fn(raw_chunk, mime_type, language, sample_rate_hz)
            else:
                assert client is not None and self._base_url is not None
                try:
                    resp = await client.post(
                        f"{self._base_url}/v1/audio/transcriptions",
                        content=raw_chunk,
                        headers=inject_current_traceparent_headers(
                            {
                                "Content-Type": mime_type,
                                "X-Arkhe-Language": language,
                                "X-Arkhe-Sample-Rate": str(sample_rate_hz),
                            }
                        ),
                        timeout=self._timeout_seconds,
                    )
                except (httpx.HTTPError, TimeoutError) as exc:
                    raise UpstreamServingError(
                        "stt_unavailable",
                        "Serviço STT Whisper indisponível.",
                    ) from exc
                if resp.status_code != 200:
                    raise UpstreamServingError(
                        "stt_upstream_error",
                        f"Serviço STT Whisper retornou HTTP {resp.status_code}.",
                    )
                try:
                    body = resp.json(parse_constant=_reject_non_finite_json_constant)
                    text = str(body.get("text", ""))
                except ValueError as exc:
                    raise UpstreamServingError(
                        "stt_malformed_response",
                        "Resposta malformada do serviço STT Whisper.",
                    ) from exc
            if text:
                emitted_any = True
                yield TranscriptChunk(text=text, is_final=False)
        if emitted_any:
            yield TranscriptChunk(text="", is_final=True)


class TtsAntiDeepfakeGate:
    """Gate Ring 2 (G0-G6, R0) + Ring 0 (FS em H4, H5 <-> FS) anti-deepfake e proveniência C4/C2PA."""

    _GATE_ORDER: tuple[str, ...] = ("G1", "G2", "G3", "G4", "G5", "G6")

    def __init__(self, policy: TtsVoicePolicy | None = None) -> None:
        self._policy = policy or TtsVoicePolicy()
        self._h5_fs_states: dict[str, ExecutionState] = {}
        self._v1_audit_log: list[dict[str, Any]] = []
        self._containment_level: ContainmentLevel = ContainmentLevel.L0

    @property
    def policy(self) -> TtsVoicePolicy:
        """Retorna a política GOV1 -> G3 ativa."""
        return self._policy

    @property
    def containment_level(self) -> ContainmentLevel:
        """Retorna o nível atual de contenção (L0/L1/L2/L4/L5)."""
        return self._containment_level

    @property
    def v1_audit_log(self) -> list[dict[str, Any]]:
        """Retorna cópia dos registros de auditoria V1 (TW1-TW5, vetos G3 e commits FS)."""
        return list(self._v1_audit_log)

    @property
    def h5_fs_states(self) -> dict[str, ExecutionState]:
        """Retorna cópia da tabela H5 <-> FS (in-flight/consumed/aborted)."""
        return dict(self._h5_fs_states)

    @staticmethod
    def _candidate_digest(
        *,
        voice: str,
        language: str,
        consent_scope: str,
        tenant_id: str,
        turn_id: str,
    ) -> str:
        payload = _jcs_canonical_bytes(
            {
                "stage": "G0",
                "voice": voice.strip(),
                "language": language.strip(),
                "consent_scope": consent_scope.strip(),
                "tenant_id": tenant_id.strip(),
                "turn_id": turn_id.strip(),
            }
        )
        return hashlib.sha256(b"ARKHE:TTS:G0:CANDIDATE:v7\0" + payload).hexdigest()

    def _compute_gate_chain(
        self,
        *,
        receipt_id: str,
        candidate_digest: str,
        policy: TtsVoicePolicy,
    ) -> tuple[dict[str, str], str, str]:
        base_context = (
            f"{receipt_id}|{candidate_digest}|pe={policy.policy_epoch}|"
            f"spe={policy.safety_plane_epoch}|v0={policy.v0_formal_anchor_digest}|"
            f"mtace={policy.mtace_attestation_id}|gov2={policy.gov2_mandate_digest}"
        )
        chain: dict[str, str] = {}
        prev_sig = "0" * 64
        for gate_id in self._GATE_ORDER:
            # G3 SafetyPlane assina com chave independente do restante da cadeia G1-G6.
            key = (
                policy.g3_signing_key.encode("utf-8")
                if gate_id == "G3"
                else policy.gate_signing_key.encode("utf-8")
            )
            msg = f"ARKHE:RING2:{gate_id}:v7|{base_context}|prev={prev_sig}".encode()
            sig = hmac.new(key, msg, hashlib.sha256).hexdigest()
            chain[gate_id] = sig
            prev_sig = sig

        g3_independent_sig = chain["G3"]
        receipt_digest = hashlib.sha256(
            f"ARKHE:R0:DIGEST:v7|{base_context}|g6={chain['G6']}|g3={g3_independent_sig}".encode()
        ).hexdigest()
        return chain, g3_independent_sig, receipt_digest

    def _record_v1(self, event: str, **fields: Any) -> None:
        self._v1_audit_log.append(
            {
                "event": event,
                "timestamp": datetime.now(UTC).isoformat(),
                "policy_epoch": self._policy.policy_epoch,
                "safety_plane_epoch": self._policy.safety_plane_epoch,
                "containment_level": self._containment_level.value,
                "tripwire_audit_targets": ("TW1", "TW2", "TW3", "TW4", "TW5"),
                **fields,
            }
        )

    def evaluate_candidate_act(
        self,
        *,
        voice: str,
        language: str,
        consent_scope: str | None,
        tenant_id: str,
        turn_id: str,
        requested_policy_epoch: int | None = None,
        requested_safety_plane_epoch: int | None = None,
    ) -> ReceiptEpochHeader:
        """Trata síntese TTS como G0 Candidate Act (Non-Effective), aplicando GOV1 + G3 e emitindo R0."""
        policy = self._policy

        if (
            requested_policy_epoch is not None and requested_policy_epoch != policy.policy_epoch
        ) or (
            requested_safety_plane_epoch is not None
            and requested_safety_plane_epoch != policy.safety_plane_epoch
        ):
            self._containment_level = ContainmentLevel.L4
            self._record_v1(
                "tts_dual_epoch_mismatch",
                voice=voice,
                tenant_id=tenant_id,
                turn_id=turn_id,
                requested_policy_epoch=requested_policy_epoch,
                requested_safety_plane_epoch=requested_safety_plane_epoch,
                recovery_route="L4 -> RING 6 (R1-R7)",
            )
            raise TtsAntiDeepfakeRejectedError(
                "tts_epoch_mismatch",
                "FAIL_CLOSED: divergência dual-epoch (policy_epoch/safety_plane_epoch) na síntese TTS.",
                containment_level=ContainmentLevel.L4,
            )

        if not policy.is_voice_allowed(voice):
            self._containment_level = ContainmentLevel.L5
            self._record_v1(
                "g3_safety_plane_veto",
                reason="tts_voice_not_allowed",
                voice=voice,
                consent_scope=consent_scope,
                tenant_id=tenant_id,
                turn_id=turn_id,
                gov2_tripwires=("TW4", "TW5"),
                severe_escalation="TW4/TW5 severe -> L5",
                recovery_route="L4 -> RING 6 (R1-R7)",
            )
            raise TtsAntiDeepfakeRejectedError(
                "tts_voice_not_allowed",
                f"FAIL_CLOSED: voz TTS '{voice}' rejeitada por GOV1 (fora de allowed_tts_voices).",
                containment_level=ContainmentLevel.L5,
            )

        if not policy.is_consent_scope_allowed(consent_scope):
            self._containment_level = ContainmentLevel.L5
            self._record_v1(
                "g3_safety_plane_veto",
                reason="tts_consent_scope_vetoed",
                voice=voice,
                consent_scope=consent_scope,
                tenant_id=tenant_id,
                turn_id=turn_id,
                gov2_tripwires=("TW4", "TW5"),
                severe_escalation="TW4/TW5 severe -> L5",
                recovery_route="L4 -> RING 6 (R1-R7)",
            )
            raise TtsAntiDeepfakeRejectedError(
                "tts_consent_scope_vetoed",
                "FAIL_CLOSED: consent_scope ausente ou vetado pelo G3 SafetyPlane.",
                containment_level=ContainmentLevel.L5,
            )

        assert consent_scope is not None
        receipt_id = f"r0-tts-{uuid.uuid4().hex[:16]}"
        cand_digest = self._candidate_digest(
            voice=voice,
            language=language,
            consent_scope=consent_scope,
            tenant_id=tenant_id,
            turn_id=turn_id,
        )
        gate_sigs, g3_sig, receipt_digest = self._compute_gate_chain(
            receipt_id=receipt_id,
            candidate_digest=cand_digest,
            policy=policy,
        )
        self._h5_fs_states[receipt_id] = ExecutionState.IN_FLIGHT
        header = ReceiptEpochHeader(
            receipt_id=receipt_id,
            policy_epoch=policy.policy_epoch,
            safety_plane_epoch=policy.safety_plane_epoch,
            gate_signatures=gate_sigs,
            g3_independent_signature=g3_sig,
            h5_fs_state=ExecutionState.IN_FLIGHT,
            h4_dual_tee_attestation=policy.mtace_attestation_id,
            v0_formal_anchor_digest=policy.v0_formal_anchor_digest,
            containment_level=self._containment_level,
            receipt_digest=receipt_digest,
        )
        self._record_v1(
            "r0_issued_in_flight",
            receipt_id=receipt_id,
            voice=voice,
            consent_scope=consent_scope,
            tenant_id=tenant_id,
            turn_id=turn_id,
            h5_fs_state=ExecutionState.IN_FLIGHT.value,
            receipt_digest=receipt_digest,
        )
        return header

    def verify_and_consume_fs(
        self,
        receipt_header: ReceiptEpochHeader,
        *,
        voice: str,
        language: str,
        consent_scope: str,
        tenant_id: str,
        turn_id: str,
    ) -> ReceiptEpochHeader:
        """Verifica R0 no FS em dual-TEE H4 (dual-epoch + G1-G6 + G3 independente) e consome in-flight -> consumed."""
        policy = self._policy
        current_state = self._h5_fs_states.get(receipt_header.receipt_id)
        if current_state is not ExecutionState.IN_FLIGHT:
            self._containment_level = ContainmentLevel.L5
            self._record_v1(
                "fs_replay_or_unknown_receipt",
                receipt_id=receipt_header.receipt_id,
                observed_state=current_state.value if current_state else "unknown",
                recovery_route="L4 -> RING 6 (R1-R7)",
            )
            raise TtsAntiDeepfakeRejectedError(
                "tts_receipt_replay_or_unknown",
                "FAIL_CLOSED: recibo R0 não está em estado H5 <-> FS 'in-flight' (replay ou desconhecido).",
                containment_level=ContainmentLevel.L5,
            )

        if (
            receipt_header.policy_epoch != policy.policy_epoch
            or receipt_header.safety_plane_epoch != policy.safety_plane_epoch
            or not hmac.compare_digest(
                receipt_header.v0_formal_anchor_digest, policy.v0_formal_anchor_digest
            )
            or not hmac.compare_digest(
                receipt_header.h4_dual_tee_attestation, policy.mtace_attestation_id
            )
        ):
            self.abort_in_flight(receipt_header.receipt_id, reason="fs_epoch_or_anchor_mismatch")
            raise TtsAntiDeepfakeRejectedError(
                "tts_epoch_mismatch",
                "FAIL_CLOSED: FS em H4 rejeitou R0 por divergência de dual-epoch ou âncora V0/MTACE.",
                containment_level=ContainmentLevel.L4,
            )

        cand_digest = self._candidate_digest(
            voice=voice,
            language=language,
            consent_scope=consent_scope,
            tenant_id=tenant_id,
            turn_id=turn_id,
        )
        expected_sigs, expected_g3, expected_digest = self._compute_gate_chain(
            receipt_id=receipt_header.receipt_id,
            candidate_digest=cand_digest,
            policy=policy,
        )
        sigs_valid = (
            all(
                hmac.compare_digest(receipt_header.gate_signatures[g], expected_sigs[g])
                for g in self._GATE_ORDER
            )
            and hmac.compare_digest(receipt_header.g3_independent_signature, expected_g3)
            and hmac.compare_digest(receipt_header.receipt_digest, expected_digest)
        )
        if not sigs_valid:
            self.abort_in_flight(
                receipt_header.receipt_id, reason="fs_signature_verification_failed"
            )
            raise TtsAntiDeepfakeRejectedError(
                "tts_receipt_signature_invalid",
                "FAIL_CLOSED: verificação de cadeia G1-G6 / assinatura independente G3 falhou no FS.",
                containment_level=ContainmentLevel.L5,
            )

        self._h5_fs_states[receipt_header.receipt_id] = ExecutionState.CONSUMED
        consumed = receipt_header.model_copy(
            update={
                "h5_fs_state": ExecutionState.CONSUMED,
                "containment_level": self._containment_level,
            }
        )
        self._record_v1(
            "fs_r6_commit_h5_l5_v1",
            receipt_id=consumed.receipt_id,
            h5_fs_state=ExecutionState.CONSUMED.value,
            fs_commit_targets=consumed.fs_commit_targets,
            receipt_digest=consumed.receipt_digest,
            tenant_id=tenant_id,
            turn_id=turn_id,
        )
        return consumed

    def abort_in_flight(self, receipt_id: str, *, reason: str) -> None:
        """Aborta recibo in-flight seguindo caminho canônico único L4 -> RING 6 (R1-R7)."""
        if self._h5_fs_states.get(receipt_id) is ExecutionState.IN_FLIGHT:
            self._h5_fs_states[receipt_id] = ExecutionState.ABORTED
        self._containment_level = ContainmentLevel.L4
        self._record_v1(
            "l4_ring6_recovery_abort",
            receipt_id=receipt_id,
            reason=reason,
            h5_fs_state=ExecutionState.ABORTED.value,
            recovery_route="L4 -> RING 6 (R1-R7)",
        )

    @staticmethod
    def tag_synthetic_audio(
        *,
        audio_bytes: bytes,
        voice: str,
        consent_scope: str,
        receipt_header: ReceiptEpochHeader,
    ) -> SyntheticProvenanceTag:
        """Anexa marcador de proveniência sintética C4/C2PA determinístico ao áudio TTS."""
        audio_sha256 = hashlib.sha256(audio_bytes).hexdigest()
        manifest_payload = _jcs_canonical_bytes(
            {
                "ring_stage": "C4",
                "standard": "C2PA-v2.1",
                "digital_source_type": (
                    "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"
                ),
                "voice_id": voice.strip(),
                "consent_scope": consent_scope.strip(),
                "audio_sha256": audio_sha256,
                "receipt_id": receipt_header.receipt_id,
                "receipt_digest": receipt_header.receipt_digest,
                "policy_epoch": receipt_header.policy_epoch,
                "safety_plane_epoch": receipt_header.safety_plane_epoch,
            }
        )
        c2pa_manifest_digest = hashlib.sha256(
            b"ARKHE:C4:C2PA:TTS:v7\0" + manifest_payload
        ).hexdigest()
        return SyntheticProvenanceTag(
            voice_id=voice.strip(),
            consent_scope=consent_scope.strip(),
            audio_sha256=audio_sha256,
            c2pa_manifest_digest=c2pa_manifest_digest,
            receipt_id=receipt_header.receipt_id,
        )

    def promote_policy(self, new_policy: TtsVoicePolicy, *, v0_anchor_verified: bool) -> None:
        """Promove política GOV4 condicionada à ancoragem formal V0 -> H5 e avanço monotônico de época."""
        if not v0_anchor_verified:
            self._record_v1(
                "gov4_policy_promotion_rejected",
                reason="v0_formal_anchor_unverified",
                recovery_route="L4 -> RING 6 (R1-R7)",
            )
            raise TtsAntiDeepfakeRejectedError(
                "v0_anchor_unverified",
                "FAIL_CLOSED: promoção de política GOV4 exige ancoragem formal V0 -> H5 verificada.",
                containment_level=ContainmentLevel.L4,
            )
        if (
            new_policy.policy_epoch <= self._policy.policy_epoch
            or new_policy.safety_plane_epoch < self._policy.safety_plane_epoch
        ):
            self._record_v1(
                "gov4_policy_promotion_rejected",
                reason="non_monotonic_epoch",
                attempted_policy_epoch=new_policy.policy_epoch,
                attempted_safety_plane_epoch=new_policy.safety_plane_epoch,
                recovery_route="L4 -> RING 6 (R1-R7)",
            )
            raise TtsAntiDeepfakeRejectedError(
                "tts_epoch_rollback_rejected",
                "FAIL_CLOSED: promoção GOV4 rejeitada por epoch não monotônico.",
                containment_level=ContainmentLevel.L4,
            )
        self._policy = new_policy
        self._record_v1(
            "gov4_policy_promoted",
            v0_formal_anchor_digest=new_policy.v0_formal_anchor_digest,
            allowed_tts_voices=new_policy.allowed_tts_voices,
        )

    def downgrade_containment(self, *, clean_verification: bool) -> ContainmentLevel:
        """Executa downgrade determinístico escalonado L2 -> L1 -> L0 após verificação limpa."""
        if not clean_verification:
            self._record_v1("containment_downgrade_blocked", reason="verification_not_clean")
            raise TtsAntiDeepfakeRejectedError(
                "containment_downgrade_blocked",
                "FAIL_CLOSED: downgrade de contenção exige verificação limpa.",
                containment_level=self._containment_level,
            )
        transitions = {
            ContainmentLevel.L5: ContainmentLevel.L2,
            ContainmentLevel.L4: ContainmentLevel.L2,
            ContainmentLevel.L2: ContainmentLevel.L1,
            ContainmentLevel.L1: ContainmentLevel.L0,
            ContainmentLevel.L0: ContainmentLevel.L0,
        }
        previous = self._containment_level
        self._containment_level = transitions[previous]
        self._record_v1(
            "containment_downgraded",
            previous_level=previous.value,
            new_level=self._containment_level.value,
            downgrade_path=("L2", "L1", "L0"),
        )
        return self._containment_level


class PiperStreamingTtsAdapter:
    """Adaptador TTS chunked compatível com Piper HTTP local, gate anti-deepfake GOV1/G3 e proveniência C4/C2PA."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        client: httpx.AsyncClient | None = None,
        client_provider: Callable[[], httpx.AsyncClient | None] | None = None,
        timeout_seconds: float = 15.0,
        mime_type: str = "audio/pcm;rate=16000",
        synthesize_fn: Callable[[str, str, str], bytes] | None = None,
        voice_policy: TtsVoicePolicy | None = None,
        tts_gate: TtsAntiDeepfakeGate | None = None,
        limits: httpx.Limits | None = None,
        allow_private_upstreams: bool = False,
    ) -> None:
        self._base_url = (
            validate_upstream_url(
                base_url,
                field_name="piper_base_url",
                allow_private=allow_private_upstreams,
            )
            if base_url
            else None
        )
        self._client = client
        self._owns_client = client is None
        self._client_provider = client_provider
        self._timeout_seconds = timeout_seconds
        self._mime_type = mime_type
        self._synthesize_fn = synthesize_fn
        self._tts_gate = tts_gate or TtsAntiDeepfakeGate(voice_policy)
        self._limits = limits or _default_httpx_limits()

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is not None:
            return self._client
        if self._client_provider is not None:
            shared = self._client_provider()
            if shared is not None and not shared.is_closed:
                return shared
        self._client = _build_upstream_async_client(
            timeout=self._timeout_seconds,
            limits=self._limits,
        )
        return self._client

    async def aclose(self) -> None:
        """Fecha o `httpx.AsyncClient` criado lazily por esta instância."""
        if self._owns_client and self._client is not None:
            client = self._client
            self._client = None
            await client.aclose()

    async def __aenter__(self) -> PiperStreamingTtsAdapter:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: Any,
    ) -> None:
        await self.aclose()

    async def stream_synthesize(
        self,
        text_deltas: AsyncIterator[str],
        *,
        voice: str,
        language: str,
        consent_scope: str = "tts.synthetic.approved_voice",
        tenant_id: str = "default",
        turn_id: str = "tts-direct",
    ) -> AsyncIterator[TtsAudioChunk]:
        # Toda síntese TTS é tratada como G0 Candidate Act (Non-Effective) com veto fail-closed GOV1 + G3.
        in_flight_receipt = self._tts_gate.evaluate_candidate_act(
            voice=voice,
            language=language,
            consent_scope=consent_scope,
            tenant_id=tenant_id,
            turn_id=turn_id,
        )

        if self._synthesize_fn is None and not self._base_url:
            self._tts_gate.abort_in_flight(in_flight_receipt.receipt_id, reason="tts_unavailable")
            raise UpstreamServingError(
                "tts_unavailable",
                "Adaptador TTS Piper não configurado ou indisponível.",
            )

        consumed_receipt = self._tts_gate.verify_and_consume_fs(
            in_flight_receipt,
            voice=voice,
            language=language,
            consent_scope=consent_scope,
            tenant_id=tenant_id,
            turn_id=turn_id,
        )

        chunk_index = 0
        client = (
            self._get_client()
            if (self._synthesize_fn is None and self._base_url is not None)
            else None
        )
        async for delta in text_deltas:
            if not delta or not delta.strip():
                continue
            if self._synthesize_fn is not None:
                audio_bytes = self._synthesize_fn(delta, voice, language)
            else:
                assert client is not None and self._base_url is not None
                try:
                    resp = await client.post(
                        f"{self._base_url}/v1/audio/speech",
                        json={
                            "input": delta,
                            "voice": voice,
                            "language": language,
                            "response_format": "pcm",
                        },
                        headers=inject_current_traceparent_headers({}) or None,
                        timeout=self._timeout_seconds,
                    )
                except (httpx.HTTPError, TimeoutError) as exc:
                    raise UpstreamServingError(
                        "tts_unavailable",
                        "Serviço TTS Piper indisponível.",
                    ) from exc
                if resp.status_code != 200:
                    raise UpstreamServingError(
                        "tts_upstream_error",
                        f"Serviço TTS Piper retornou HTTP {resp.status_code}.",
                    )
                audio_bytes = resp.content
            if audio_bytes:
                provenance_tag = self._tts_gate.tag_synthetic_audio(
                    audio_bytes=audio_bytes,
                    voice=voice,
                    consent_scope=consent_scope,
                    receipt_header=consumed_receipt,
                )
                yield TtsAudioChunk(
                    audio_bytes=audio_bytes,
                    mime_type=self._mime_type,
                    chunk_index=chunk_index,
                    is_final=False,
                    synthetic_provenance=provenance_tag,
                    receipt_header=consumed_receipt,
                )
                chunk_index += 1


@dataclass
class _ActiveVoiceTurn:
    """Estado isolado de um turno de voz para cancelamento determinístico por barge-in."""

    turn_id: str
    mime_type: str
    audio_queue: asyncio.Queue[bytes | None] = field(default_factory=asyncio.Queue)
    llm_to_tts_queue: asyncio.Queue[str | None] = field(default_factory=asyncio.Queue)
    audio_hasher: Any = field(default_factory=hashlib.sha256)
    total_audio_bytes: int = 0
    cancelled: bool = False
    synthesis_active: bool = False
    dropped_chunks: int = 0
    stt_task: asyncio.Task[list[str]] | None = None
    llm_task: asyncio.Task[list[str]] | None = None
    tts_task: asyncio.Task[None] | None = None
    turn_task: asyncio.Task[None] | None = None


@dataclass
class _InFlightReservation:
    """Reserva ativa `H5 <-> FS` (`in-flight`) de tokens e slot de concorrência por tenant."""

    reservation_id: str
    tenant_id: str
    kind: str  # "stream" | "job"
    prompt_tokens: int
    reserved_output_tokens: int
    reserved_total: int
    created_at: float
    h5_fs_state: FsHandoffState = FsHandoffState.IN_FLIGHT


@dataclass
class _TenantQuotaState:
    """Estado de orçamento, concorrência e escalonamento Ring 3/6 isolado por tenant."""

    request_hits: deque[float] = field(default_factory=deque)
    token_ledger: deque[tuple[float, int]] = field(default_factory=deque)
    in_flight_tokens: int = 0
    active_streams: int = 0
    active_jobs: int = 0
    trace_level: TraceEscalationLevel = TraceEscalationLevel.L0
    consecutive_rejections: int = 0
    interrupted_jobs: int = 0
    v1_audit_events: list[dict[str, Any]] = field(default_factory=list)


class _TenantQuotaGuard:
    """Guarda de cotas por tenant (requisições, tokens e concorrência) ancorado em Ring 0–6 v7."""

    def __init__(self, policy: TenantBudgetPolicy) -> None:
        self._policy = policy
        self._tenants: dict[str, _TenantQuotaState] = {}
        self._reservations: dict[str, _InFlightReservation] = {}
        self._tenant_tokens_total: dict[str, int] = {}
        self._quota_rejections_total: dict[tuple[str, str, str], int] = {}

    @property
    def policy(self) -> TenantBudgetPolicy:
        return self._policy

    @staticmethod
    def estimate_tokens(text: str) -> int:
        """Estimativa determinística de tokens para contabilidade fail-closed."""
        cleaned = text.strip()
        if not cleaned:
            return 0
        return max(1, (len(cleaned) + 3) // 4)

    def _state(self, tenant_id: str) -> _TenantQuotaState:
        return self._tenants.setdefault(tenant_id, _TenantQuotaState())

    def _prune(self, state: _TenantQuotaState, now: float) -> int:
        cutoff = now - self._policy.rate_limit_window_seconds
        while state.request_hits and state.request_hits[0] <= cutoff:
            state.request_hits.popleft()
        while state.token_ledger and state.token_ledger[0][0] <= cutoff:
            state.token_ledger.popleft()
        return sum(tokens for _, tokens in state.token_ledger)

    def _record_v1_audit(
        self,
        state: _TenantQuotaState,
        tenant_id: str,
        *,
        event: str,
        trace_level: TraceEscalationLevel,
        tripwires: list[TripwireSignal],
        ring6_path: list[Ring6RecoveryStep],
    ) -> None:
        state.v1_audit_events.append(
            {
                "event": event,
                "tenant_id": tenant_id,
                "trace_level": trace_level.value,
                "tripwires": [tw.value for tw in tripwires],
                "ring6_path": [step.value for step in ring6_path],
                "policy_epoch": self._policy.policy_epoch,
                "safety_plane_epoch": self._policy.safety_plane_epoch,
                "mtace_targets": ("H4", "FS"),
                "v0_anchor_verified": self._policy.v0_formal_anchor_verified,
            }
        )

    def _record_rejection(
        self,
        tenant_id: str,
        reason: str,
        trace_level: TraceEscalationLevel,
    ) -> None:
        key = (tenant_id, reason, trace_level.value)
        self._quota_rejections_total[key] = self._quota_rejections_total.get(key, 0) + 1

    def check_request_rate(
        self,
        tenant_id: str,
        *,
        now: float | None = None,
    ) -> QuotaDecision:
        """Valida apenas a taxa de requisições na janela (usado em consultas de status)."""
        ts = time.monotonic() if now is None else now
        state = self._state(tenant_id)
        used = self._prune(state, ts)
        prev_level = state.trace_level
        if len(state.request_hits) >= self._policy.rate_limit_requests:
            state.consecutive_rejections += 1
            state.trace_level = TraceEscalationLevel.L2
            self._record_rejection(tenant_id, "rate_limit_exceeded", state.trace_level)
            tripwires = [TripwireSignal.TW5]
            self._record_v1_audit(
                state,
                tenant_id,
                event="GOV2->TW5->V1",
                trace_level=state.trace_level,
                tripwires=tripwires,
                ring6_path=[],
            )
            return QuotaDecision(
                allowed=False,
                tenant_id=tenant_id,
                trace_level=state.trace_level,
                previous_trace_level=prev_level,
                policy_epoch=self._policy.policy_epoch,
                safety_plane_epoch=self._policy.safety_plane_epoch,
                effective_max_tokens=self._policy.l2_max_tokens_cap,
                used_tokens=used,
                budget_tokens=self._policy.tenant_token_budget_per_window,
                budget_utilization_ratio=round(
                    used / self._policy.tenant_token_budget_per_window, 4
                ),
                tripwires=tripwires,
                audit_v1_recorded=True,
                h5_fs_state=FsHandoffState.IDLE,
                v0_anchor_verified=self._policy.v0_formal_anchor_verified,
                gov4_promotion_allowed=self._policy.gov4_promotion_allowed(),
                http_status=429,
                error_code="rate_limit_exceeded",
                detail="Limite de taxa excedido para o tenant atual.",
            )
        state.request_hits.append(ts)
        return QuotaDecision(
            allowed=True,
            tenant_id=tenant_id,
            trace_level=state.trace_level,
            previous_trace_level=prev_level,
            policy_epoch=self._policy.policy_epoch,
            safety_plane_epoch=self._policy.safety_plane_epoch,
            effective_max_tokens=self._policy.l2_max_tokens_cap,
            used_tokens=used,
            budget_tokens=self._policy.tenant_token_budget_per_window,
            budget_utilization_ratio=round(used / self._policy.tenant_token_budget_per_window, 4),
            h5_fs_state=FsHandoffState.IDLE,
            v0_anchor_verified=self._policy.v0_formal_anchor_verified,
            gov4_promotion_allowed=self._policy.gov4_promotion_allowed(),
            http_status=200,
        )

    def _reserve(
        self,
        *,
        tenant_id: str,
        kind: str,
        prompt_text: str,
        requested_max_tokens: int,
        now: float | None = None,
    ) -> tuple[QuotaDecision, str | None]:
        ts = time.monotonic() if now is None else now
        state = self._state(tenant_id)
        used_tokens = self._prune(state, ts)
        prev_level = state.trace_level
        budget = self._policy.tenant_token_budget_per_window
        prompt_tokens = self.estimate_tokens(prompt_text)

        # Se tenant está em L2, aplica corte explícito de max_tokens até reconciliação.
        effective_max_tokens = (
            min(requested_max_tokens, self._policy.l2_max_tokens_cap)
            if state.trace_level is TraceEscalationLevel.L2
            else requested_max_tokens
        )

        # Se já está em L5, bloqueio fail-closed permanece até validação explícita.
        if state.trace_level is TraceEscalationLevel.L5:
            self._record_rejection(tenant_id, "l5_containment_active", TraceEscalationLevel.L5)
            tripwires = [TripwireSignal.TW4, TripwireSignal.TW5]
            ring6_path: list[Ring6RecoveryStep] = [Ring6RecoveryStep.R6]
            self._record_v1_audit(
                state,
                tenant_id,
                event="FS->R6->H5+L5+V1",
                trace_level=TraceEscalationLevel.L5,
                tripwires=tripwires,
                ring6_path=ring6_path,
            )
            return (
                QuotaDecision(
                    allowed=False,
                    tenant_id=tenant_id,
                    trace_level=TraceEscalationLevel.L5,
                    previous_trace_level=prev_level,
                    policy_epoch=self._policy.policy_epoch,
                    safety_plane_epoch=self._policy.safety_plane_epoch,
                    effective_max_tokens=self._policy.l2_max_tokens_cap,
                    used_tokens=used_tokens + state.in_flight_tokens,
                    budget_tokens=budget,
                    budget_utilization_ratio=round(
                        (used_tokens + state.in_flight_tokens) / budget, 4
                    ),
                    tripwires=tripwires,
                    audit_v1_recorded=True,
                    h5_fs_state=FsHandoffState.IDLE,
                    v0_anchor_verified=self._policy.v0_formal_anchor_verified,
                    gov4_promotion_allowed=self._policy.gov4_promotion_allowed(),
                    ring6_path=ring6_path,
                    r9_policy_valid=False,
                    http_status=429,
                    error_code="tenant_l5_quarantine",
                    detail="Tenant em contenção L5 (FS -> R6 -> H5 + L5 + V1).",
                ),
                None,
            )

        rejection_reason: str | None = None
        rejection_detail: str | None = None
        if len(state.request_hits) >= self._policy.rate_limit_requests:
            rejection_reason = "rate_limit_exceeded"
            rejection_detail = "Limite de taxa de requisições excedido para o tenant."
        elif (
            kind == "stream"
            and state.active_streams >= self._policy.max_concurrent_streams_per_tenant
        ):
            rejection_reason = "tenant_concurrency_limit_exceeded"
            rejection_detail = (
                f"Limite de streams concorrentes ({self._policy.max_concurrent_streams_per_tenant}) "
                "excedido para o tenant."
            )
        elif kind == "job" and state.active_jobs >= self._policy.max_async_jobs_per_tenant:
            rejection_reason = "tenant_async_job_limit_exceeded"
            rejection_detail = (
                f"Limite de jobs assíncronos concorrentes ({self._policy.max_async_jobs_per_tenant}) "
                "excedido para o tenant."
            )
        elif used_tokens + state.in_flight_tokens + prompt_tokens + effective_max_tokens > budget:
            rejection_reason = "tenant_token_budget_exceeded"
            rejection_detail = (
                f"Orçamento de tokens da janela ({budget}) excedido para o tenant "
                f"(usado={used_tokens}, in_flight={state.in_flight_tokens}, "
                f"solicitado={prompt_tokens + effective_max_tokens})."
            )

        if rejection_reason is not None:
            state.consecutive_rejections += 1
            cut_max_tokens = min(requested_max_tokens, self._policy.l2_max_tokens_cap)
            tripwires = [TripwireSignal.TW5]
            ring6_path = []
            r8_fresh: bool | None = None
            r9_valid: bool | None = None

            if state.consecutive_rejections >= self._policy.persistent_abuse_threshold:
                # Caminho canônico único L4 -> RING 6 (R1–R9), sem L4.5 paralelo.
                state.trace_level = TraceEscalationLevel.L4
                tripwires = [TripwireSignal.TW1_ARI, TripwireSignal.TW5]
                r8_fresh = True
                r9_valid = self._policy.gov4_promotion_allowed()
                if not r9_valid:
                    state.trace_level = TraceEscalationLevel.L5
                    tripwires = [TripwireSignal.TW4, TripwireSignal.TW5]
                    ring6_path = [
                        Ring6RecoveryStep.R1,
                        Ring6RecoveryStep.R2,
                        Ring6RecoveryStep.R8,
                        Ring6RecoveryStep.R9,
                        Ring6RecoveryStep.R6,
                    ]
                else:
                    ring6_path = [
                        Ring6RecoveryStep.R1,
                        Ring6RecoveryStep.R2,
                        Ring6RecoveryStep.R8,
                        Ring6RecoveryStep.R9,
                        Ring6RecoveryStep.R5,
                        Ring6RecoveryStep.R3,
                        Ring6RecoveryStep.R4,
                    ]
            else:
                state.trace_level = TraceEscalationLevel.L2

            self._record_rejection(tenant_id, rejection_reason, state.trace_level)
            self._record_v1_audit(
                state,
                tenant_id,
                event=(
                    "FS->R6->H5+L5+V1"
                    if state.trace_level is TraceEscalationLevel.L5
                    else "L4->RING6->V1"
                    if state.trace_level is TraceEscalationLevel.L4
                    else "GOV2->TW5->V1"
                ),
                trace_level=state.trace_level,
                tripwires=tripwires,
                ring6_path=ring6_path,
            )
            return (
                QuotaDecision(
                    allowed=False,
                    tenant_id=tenant_id,
                    trace_level=state.trace_level,
                    previous_trace_level=prev_level,
                    policy_epoch=self._policy.policy_epoch,
                    safety_plane_epoch=self._policy.safety_plane_epoch,
                    effective_max_tokens=cut_max_tokens,
                    reserved_tokens=0,
                    used_tokens=used_tokens + state.in_flight_tokens,
                    budget_tokens=budget,
                    budget_utilization_ratio=round(
                        (used_tokens + state.in_flight_tokens) / budget, 4
                    ),
                    tripwires=tripwires,
                    audit_v1_recorded=True,
                    h5_fs_state=FsHandoffState.IDLE,
                    v0_anchor_verified=self._policy.v0_formal_anchor_verified,
                    gov4_promotion_allowed=self._policy.gov4_promotion_allowed(),
                    ring6_path=ring6_path,
                    r8_context_fresh=r8_fresh,
                    r9_policy_valid=r9_valid,
                    http_status=429,
                    error_code=rejection_reason,
                    detail=rejection_detail,
                ),
                None,
            )

        # Admissão: reserva prompt + max_tokens em estado H5 <-> FS `in-flight`.
        reserved_total = prompt_tokens + effective_max_tokens
        state.request_hits.append(ts)
        state.in_flight_tokens += reserved_total
        state.consecutive_rejections = 0
        if kind == "stream":
            state.active_streams += 1
        else:
            state.active_jobs += 1

        reservation_id = f"res-{uuid.uuid4().hex[:16]}"
        self._reservations[reservation_id] = _InFlightReservation(
            reservation_id=reservation_id,
            tenant_id=tenant_id,
            kind=kind,
            prompt_tokens=prompt_tokens,
            reserved_output_tokens=effective_max_tokens,
            reserved_total=reserved_total,
            created_at=ts,
            h5_fs_state=FsHandoffState.IN_FLIGHT,
        )

        projected_used = used_tokens + state.in_flight_tokens
        ratio = projected_used / budget
        downgrade_transition: str | None = None
        tripwires = []
        audit_recorded = False

        if ratio > self._policy.warning_threshold_ratio:
            state.trace_level = TraceEscalationLevel.L1
            tripwires = [TripwireSignal.TW1_ARI]
            audit_recorded = True
            self._record_v1_audit(
                state,
                tenant_id,
                event="L1_ENHANCED_MONITORING",
                trace_level=state.trace_level,
                tripwires=tripwires,
                ring6_path=[],
            )
        elif prev_level is TraceEscalationLevel.L2:
            state.trace_level = TraceEscalationLevel.L1
            downgrade_transition = "L2->L1"
        elif prev_level is TraceEscalationLevel.L1:
            state.trace_level = TraceEscalationLevel.L0
            downgrade_transition = "L1->L0"
        elif prev_level is TraceEscalationLevel.L0:
            state.trace_level = TraceEscalationLevel.L0

        return (
            QuotaDecision(
                allowed=True,
                tenant_id=tenant_id,
                trace_level=state.trace_level,
                previous_trace_level=prev_level,
                downgrade_transition=downgrade_transition,
                policy_epoch=self._policy.policy_epoch,
                safety_plane_epoch=self._policy.safety_plane_epoch,
                effective_max_tokens=effective_max_tokens,
                reserved_tokens=reserved_total,
                used_tokens=projected_used,
                budget_tokens=budget,
                budget_utilization_ratio=round(ratio, 4),
                tripwires=tripwires,
                audit_v1_recorded=audit_recorded,
                h5_fs_state=FsHandoffState.IN_FLIGHT,
                v0_anchor_verified=self._policy.v0_formal_anchor_verified,
                gov4_promotion_allowed=self._policy.gov4_promotion_allowed(),
                http_status=200,
            ),
            reservation_id,
        )

    def reserve_stream(
        self,
        tenant_id: str,
        prompt_text: str,
        requested_max_tokens: int,
        *,
        now: float | None = None,
    ) -> tuple[QuotaDecision, str | None]:
        return self._reserve(
            tenant_id=tenant_id,
            kind="stream",
            prompt_text=prompt_text,
            requested_max_tokens=requested_max_tokens,
            now=now,
        )

    def reserve_job(
        self,
        tenant_id: str,
        prompt_text: str,
        requested_max_tokens: int,
        *,
        now: float | None = None,
    ) -> tuple[QuotaDecision, str | None]:
        return self._reserve(
            tenant_id=tenant_id,
            kind="job",
            prompt_text=prompt_text,
            requested_max_tokens=requested_max_tokens,
            now=now,
        )

    def settle(
        self,
        reservation_id: str | None,
        actual_output_text: str = "",
        *,
        interrupted: bool = False,
        refund_all: bool = False,
        context_fresh: bool = True,
        policy_valid: bool = True,
        now: float | None = None,
    ) -> QuotaDecision | None:
        """Ajuste pós-stream/job: transita `H5 <-> FS` de `in-flight` para `consumed` e libera semáforo."""
        if reservation_id is None:
            return None
        reservation = self._reservations.pop(reservation_id, None)
        if reservation is None:
            return None

        ts = time.monotonic() if now is None else now
        state = self._state(reservation.tenant_id)
        prev_level = state.trace_level

        if reservation.kind == "stream":
            state.active_streams = max(0, state.active_streams - 1)
        else:
            state.active_jobs = max(0, state.active_jobs - 1)
        state.in_flight_tokens = max(0, state.in_flight_tokens - reservation.reserved_total)

        actual_tokens = (
            0
            if refund_all
            else reservation.prompt_tokens + self.estimate_tokens(actual_output_text)
        )
        if actual_tokens > 0:
            state.token_ledger.append((ts, actual_tokens))
            self._tenant_tokens_total[reservation.tenant_id] = (
                self._tenant_tokens_total.get(reservation.tenant_id, 0) + actual_tokens
            )

        reservation.h5_fs_state = FsHandoffState.CONSUMED
        used_tokens = self._prune(state, ts)
        budget = self._policy.tenant_token_budget_per_window

        if interrupted:
            state.interrupted_jobs += 1
            return self.evaluate_ring6_recovery(
                reservation.tenant_id,
                context_fresh=context_fresh,
                policy_valid=policy_valid,
                now=ts,
            )

        ratio = (used_tokens + state.in_flight_tokens) / budget
        if ratio > self._policy.warning_threshold_ratio and state.trace_level in {
            TraceEscalationLevel.L0,
            TraceEscalationLevel.L1,
        }:
            state.trace_level = TraceEscalationLevel.L1

        return QuotaDecision(
            allowed=True,
            tenant_id=reservation.tenant_id,
            trace_level=state.trace_level,
            previous_trace_level=prev_level,
            policy_epoch=self._policy.policy_epoch,
            safety_plane_epoch=self._policy.safety_plane_epoch,
            effective_max_tokens=reservation.reserved_output_tokens,
            reserved_tokens=0,
            used_tokens=used_tokens + state.in_flight_tokens,
            budget_tokens=budget,
            budget_utilization_ratio=round(ratio, 4),
            h5_fs_state=FsHandoffState.CONSUMED,
            v0_anchor_verified=self._policy.v0_formal_anchor_verified,
            gov4_promotion_allowed=self._policy.gov4_promotion_allowed(),
            http_status=200,
        )

    def evaluate_ring6_recovery(
        self,
        tenant_id: str,
        *,
        context_fresh: bool = True,
        policy_valid: bool = True,
        severe_tripwire: TripwireSignal | None = None,
        now: float | None = None,
    ) -> QuotaDecision:
        """Executa caminho canônico único `L4 -> RING 6 (R1–R9)` com `R8`/`R9` e simetria `TW4/TW5 severe -> L5`."""
        ts = time.monotonic() if now is None else now
        state = self._state(tenant_id)
        used_tokens = self._prune(state, ts)
        prev_level = state.trace_level
        budget = self._policy.tenant_token_budget_per_window

        if severe_tripwire in {TripwireSignal.TW4, TripwireSignal.TW5} or not policy_valid:
            state.trace_level = TraceEscalationLevel.L5
            tripwires = (
                [severe_tripwire]
                if severe_tripwire is not None
                else [TripwireSignal.TW4, TripwireSignal.TW5]
            )
            ring6_path = [
                Ring6RecoveryStep.R1,
                Ring6RecoveryStep.R2,
                Ring6RecoveryStep.R8,
                Ring6RecoveryStep.R9,
                Ring6RecoveryStep.R6,
            ]
            self._record_v1_audit(
                state,
                tenant_id,
                event="FS->R6->H5+L5+V1",
                trace_level=state.trace_level,
                tripwires=tripwires,
                ring6_path=ring6_path,
            )
            return QuotaDecision(
                allowed=False,
                tenant_id=tenant_id,
                trace_level=state.trace_level,
                previous_trace_level=prev_level,
                policy_epoch=self._policy.policy_epoch,
                safety_plane_epoch=self._policy.safety_plane_epoch,
                effective_max_tokens=self._policy.l2_max_tokens_cap,
                used_tokens=used_tokens + state.in_flight_tokens,
                budget_tokens=budget,
                budget_utilization_ratio=round((used_tokens + state.in_flight_tokens) / budget, 4),
                tripwires=tripwires,
                audit_v1_recorded=True,
                h5_fs_state=FsHandoffState.CONSUMED,
                v0_anchor_verified=self._policy.v0_formal_anchor_verified,
                gov4_promotion_allowed=self._policy.gov4_promotion_allowed(),
                ring6_path=ring6_path,
                r8_context_fresh=context_fresh,
                r9_policy_valid=policy_valid,
                http_status=429,
                error_code="ring6_l5_escalation",
                detail="Escalonamento fail-closed para L5 via R9/TW4/TW5 (FS -> R6 -> H5 + L5 + V1).",
            )

        state.trace_level = TraceEscalationLevel.L4
        tripwires = [TripwireSignal.TW2_PRDS, TripwireSignal.TW3_TMD, TripwireSignal.TW5]
        if not context_fresh:
            # R8 stale -> R5 -> R3/R4 -> G0
            ring6_path = [
                Ring6RecoveryStep.R1,
                Ring6RecoveryStep.R2,
                Ring6RecoveryStep.R8,
                Ring6RecoveryStep.R5,
                Ring6RecoveryStep.R9,
                Ring6RecoveryStep.R3,
                Ring6RecoveryStep.R4,
            ]
        else:
            # R8 fresh -> R3, R9 valid -> R3, R4 via canal separado GOV2
            ring6_path = [
                Ring6RecoveryStep.R1,
                Ring6RecoveryStep.R2,
                Ring6RecoveryStep.R8,
                Ring6RecoveryStep.R9,
                Ring6RecoveryStep.R3,
                Ring6RecoveryStep.R4,
            ]
        self._record_v1_audit(
            state,
            tenant_id,
            event="L4->RING6(R1-R9)->V1",
            trace_level=state.trace_level,
            tripwires=tripwires,
            ring6_path=ring6_path,
        )
        return QuotaDecision(
            allowed=False,
            tenant_id=tenant_id,
            trace_level=state.trace_level,
            previous_trace_level=prev_level,
            policy_epoch=self._policy.policy_epoch,
            safety_plane_epoch=self._policy.safety_plane_epoch,
            effective_max_tokens=self._policy.l2_max_tokens_cap,
            used_tokens=used_tokens + state.in_flight_tokens,
            budget_tokens=budget,
            budget_utilization_ratio=round((used_tokens + state.in_flight_tokens) / budget, 4),
            tripwires=tripwires,
            audit_v1_recorded=True,
            h5_fs_state=FsHandoffState.CONSUMED,
            v0_anchor_verified=self._policy.v0_formal_anchor_verified,
            gov4_promotion_allowed=self._policy.gov4_promotion_allowed(),
            ring6_path=ring6_path,
            r8_context_fresh=context_fresh,
            r9_policy_valid=policy_valid,
            http_status=429,
            error_code="ring6_recovery_required",
            detail="Job interrompido/abuso persistente encaminhado para caminho canônico L4 -> RING 6 (R1–R9).",
        )

    def reconcile_clean_window(
        self,
        tenant_id: str,
        *,
        now: float | None = None,
    ) -> QuotaDecision:
        """Aplica reconciliação explícita e downgrade progressivo `L2 -> L1 -> L0` (ou `V1 -> R7 -> R1 + V1` de L4)."""
        ts = time.monotonic() if now is None else now
        state = self._state(tenant_id)
        used_tokens = self._prune(state, ts)
        prev_level = state.trace_level
        budget = self._policy.tenant_token_budget_per_window
        ratio = (used_tokens + state.in_flight_tokens) / budget
        downgrade_transition: str | None = None
        ring6_path: list[Ring6RecoveryStep] = []

        if (
            ratio <= self._policy.warning_threshold_ratio
            and state.active_streams == 0
            and state.active_jobs == 0
        ):
            if prev_level is TraceEscalationLevel.L4:
                state.trace_level = TraceEscalationLevel.L2
                downgrade_transition = "L4->L2"
                ring6_path = [Ring6RecoveryStep.R7, Ring6RecoveryStep.R1]
                self._record_v1_audit(
                    state,
                    tenant_id,
                    event="V1->R7->R1+V1",
                    trace_level=state.trace_level,
                    tripwires=[],
                    ring6_path=ring6_path,
                )
            elif prev_level is TraceEscalationLevel.L2:
                state.trace_level = TraceEscalationLevel.L1
                downgrade_transition = "L2->L1"
            elif prev_level is TraceEscalationLevel.L1:
                state.trace_level = TraceEscalationLevel.L0
                downgrade_transition = "L1->L0"
            state.consecutive_rejections = 0

        return QuotaDecision(
            allowed=state.trace_level is not TraceEscalationLevel.L5,
            tenant_id=tenant_id,
            trace_level=state.trace_level,
            previous_trace_level=prev_level,
            downgrade_transition=downgrade_transition,
            policy_epoch=self._policy.policy_epoch,
            safety_plane_epoch=self._policy.safety_plane_epoch,
            effective_max_tokens=self._policy.l2_max_tokens_cap,
            used_tokens=used_tokens + state.in_flight_tokens,
            budget_tokens=budget,
            budget_utilization_ratio=round(ratio, 4),
            audit_v1_recorded=bool(ring6_path),
            h5_fs_state=FsHandoffState.CONSUMED,
            v0_anchor_verified=self._policy.v0_formal_anchor_verified,
            gov4_promotion_allowed=self._policy.gov4_promotion_allowed(),
            ring6_path=ring6_path,
            http_status=200 if state.trace_level is not TraceEscalationLevel.L5 else 429,
        )

    def tenant_state_snapshot(self, tenant_id: str) -> dict[str, Any]:
        """Retorna snapshot determinístico do estado do tenant para auditoria e testes."""
        state = self._state(tenant_id)
        used = self._prune(state, time.monotonic())
        return {
            "tenant_id": tenant_id,
            "trace_level": state.trace_level.value,
            "used_tokens": used,
            "in_flight_tokens": state.in_flight_tokens,
            "active_streams": state.active_streams,
            "active_jobs": state.active_jobs,
            "consecutive_rejections": state.consecutive_rejections,
            "interrupted_jobs": state.interrupted_jobs,
            "v1_audit_count": len(state.v1_audit_events),
        }

    def render_prometheus_metrics(self) -> str:
        """Renderiza contadores Prometheus SOC do gateway."""
        lines = [
            f"# HELP {METRIC_GATEWAY_TENANT_TOKENS_TOTAL} Total de tokens consumidos por tenant no gateway.",
            f"# TYPE {METRIC_GATEWAY_TENANT_TOKENS_TOTAL} counter",
        ]
        for tenant_id, total in sorted(self._tenant_tokens_total.items()):
            safe_tenant = tenant_id.replace('"', '\\"')
            lines.append(
                f'{METRIC_GATEWAY_TENANT_TOKENS_TOTAL}{{tenant_id="{safe_tenant}"}} {total}'
            )
        lines.extend(
            [
                f"# HELP {METRIC_GATEWAY_QUOTA_REJECTIONS_TOTAL} Total de rejeicoes de cota/concorrencia por tenant.",
                f"# TYPE {METRIC_GATEWAY_QUOTA_REJECTIONS_TOTAL} counter",
            ]
        )
        for (tenant_id, reason, trace_level), count in sorted(self._quota_rejections_total.items()):
            safe_tenant = tenant_id.replace('"', '\\"')
            lines.append(
                f'{METRIC_GATEWAY_QUOTA_REJECTIONS_TOTAL}{{tenant_id="{safe_tenant}",reason="{reason}",trace_level="{trace_level}"}} {count}'
            )
        return "\n".join(lines) + "\n"


class _ObservabilityMiddleware:
    """Middleware ASGI puro para propagação W3C Trace Context, logs JSON e métricas Prometheus."""

    def __init__(self, app: Any, *, metrics: ServingMetricsRegistry) -> None:
        self._app = app
        self._metrics = metrics

    @staticmethod
    def _decode_scope_headers(scope: dict[str, Any]) -> dict[str, str]:
        decoded: dict[str, str] = {}
        for raw_key, raw_value in scope.get("headers", []):
            key = raw_key.decode("latin-1").lower()
            if key not in decoded:
                decoded[key] = raw_value.decode("latin-1")
        return decoded

    @staticmethod
    def _resolve_route_label(scope: dict[str, Any]) -> str:
        route_obj = scope.get("route")
        route_path = getattr(route_obj, "path", None)
        if isinstance(route_path, str) and route_path:
            return route_path
        return str(scope.get("path", "/"))

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Any],
        send: Callable[[dict[str, Any]], Any],
    ) -> None:
        scope_type = scope.get("type")
        if scope_type not in {"http", "websocket"}:
            await self._app(scope, receive, send)
            return

        headers_map = self._decode_scope_headers(scope)
        traceparent, tracestate = extract_or_create_traceparent(headers_map)
        tokens = set_trace_context(traceparent, tracestate)
        started = time.perf_counter()

        if scope_type == "websocket":
            try:
                log_event("websocket_connected", route=str(scope.get("path", "/")))
                await self._app(scope, receive, send)
            finally:
                duration_ms = round((time.perf_counter() - started) * 1000.0, 3)
                log_event(
                    "websocket_closed",
                    route=self._resolve_route_label(scope),
                    duration_ms=duration_ms,
                )
                reset_trace_context(tokens)
            return

        status_code = 500

        async def _wrapped_send(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status", 200))
                raw_headers = list(message.get("headers", []))
                filtered = [
                    (k, v)
                    for k, v in raw_headers
                    if k.lower() not in {b"traceparent", b"tracestate"}
                ]
                filtered.append((b"traceparent", traceparent.encode("ascii")))
                if tracestate:
                    filtered.append((b"tracestate", tracestate.encode("latin-1")))
                message = {**message, "headers": filtered}
            await send(message)

        try:
            await self._app(scope, receive, _wrapped_send)
        finally:
            duration_seconds = time.perf_counter() - started
            method = str(scope.get("method", "GET")).upper()
            route = self._resolve_route_label(scope)
            self._metrics.observe_request(
                method=method,
                route=route,
                status_code=status_code,
                duration_seconds=duration_seconds,
            )
            log_event(
                "http_request",
                method=method,
                route=route,
                status_code=status_code,
                duration_ms=round(duration_seconds * 1000.0, 3),
            )
            reset_trace_context(tokens)


def create_serving_gateway_app(
    config: GatewayConfig | None = None,
    *,
    upstream_client: httpx.AsyncClient | None = None,
    verifier: CitationVerifierProtocol | None = None,
    job_queue: AsyncJobQueueProtocol | None = None,
    stt_adapter: StreamingSttAdapter | None = None,
    tts_adapter: StreamingTtsAdapter | None = None,
    metrics_registry: ServingMetricsRegistry | None = None,
    dlp_scanner: EgressDlpScanner | None = None,
    run_background_worker: bool = True,
) -> FastAPI:
    """Cria a aplicação FastAPI do gateway de serving com SSE, WebSocket e fila assíncrona."""
    cfg = config or GatewayConfig()
    upstream_limits = cfg.to_httpx_limits()
    shared_client_ref: list[httpx.AsyncClient | None] = [upstream_client]

    def _get_shared_upstream_client() -> httpx.AsyncClient | None:
        return shared_client_ref[0]

    proxy = UpstreamInferenceProxy(
        vllm_base_url=cfg.vllm_base_url,
        ollama_base_url=cfg.ollama_base_url,
        client=upstream_client,
        client_provider=_get_shared_upstream_client,
        timeout_seconds=cfg.default_timeout_seconds,
        limits=upstream_limits,
        allow_private_upstreams=cfg.allow_private_upstreams,
    )
    if verifier is not None:
        active_verifier: CitationVerifierProtocol = verifier
    elif cfg.citation_gate_mode is CitationGateMode.ARKHE_NATIVE:
        active_verifier = ArkheNativeCitationVerifier(
            algorithm_card_digest=cfg.algorithm_card_digest,
        )
    else:
        active_verifier = ArkheAskCitationVerifier(
            cfg.arkhe_ask_url,
            client=upstream_client,
            client_provider=_get_shared_upstream_client,
            timeout_seconds=cfg.default_timeout_seconds,
            algorithm_card_digest=cfg.algorithm_card_digest,
            limits=upstream_limits,
            allow_private_upstreams=cfg.allow_private_upstreams,
        )

    def _derive_verified_proof(
        verification: CitationVerificationResult,
    ) -> tuple[CitationProofContract, str | None, DerivedEpistemicState]:
        assert verification.citation_proof is not None
        proof = verification.citation_proof
        resolved_card_digest = proof.algorithm_card_digest or cfg.algorithm_card_digest
        derived_state = derive_serving_epistemic_state(
            verified=verification.verified,
            record_digest=proof.record_digest,
            evidence_ids=proof.evidence_ids,
            algorithm_card_digest=resolved_card_digest,
        )
        normalized_proof = proof.model_copy(
            update={
                "algorithm_card_digest": resolved_card_digest,
                "derived_epistemic_state": derived_state,
            }
        )
        return normalized_proof, resolved_card_digest, derived_state

    if job_queue is not None:
        active_queue: AsyncJobQueueProtocol = job_queue
    elif cfg.redis_url:
        active_queue = RedisJobQueue(
            cfg.redis_url,
            celery_task_name=cfg.celery_task_name,
        )
    else:
        active_queue = InMemoryJobQueue()

    active_stt: StreamingSttAdapter = (
        stt_adapter
        if stt_adapter is not None
        else WhisperStreamingSttAdapter(
            base_url=cfg.whisper_base_url,
            client=upstream_client,
            client_provider=_get_shared_upstream_client,
            timeout_seconds=cfg.default_timeout_seconds,
            limits=upstream_limits,
            allow_private_upstreams=cfg.allow_private_upstreams,
        )
    )
    tts_gate = TtsAntiDeepfakeGate(cfg.tts_voice_policy)
    active_tts: StreamingTtsAdapter = (
        tts_adapter
        if tts_adapter is not None
        else PiperStreamingTtsAdapter(
            base_url=cfg.piper_base_url,
            client=upstream_client,
            client_provider=_get_shared_upstream_client,
            timeout_seconds=cfg.default_timeout_seconds,
            tts_gate=tts_gate,
            limits=upstream_limits,
            allow_private_upstreams=cfg.allow_private_upstreams,
        )
    )

    active_dlp_scanner = dlp_scanner or EgressDlpScanner(cfg.egress_dlp_policy)
    quota_guard = _TenantQuotaGuard(cfg.to_tenant_budget_policy())
    metrics = metrics_registry if metrics_registry is not None else ServingMetricsRegistry()
    background_tasks: set[asyncio.Task[Any]] = set()
    started_job_ids: set[str] = set()

    @asynccontextmanager
    async def _lifespan(fastapi_app: FastAPI) -> AsyncIterator[None]:
        owns_http_client = upstream_client is None
        if upstream_client is None:
            active_http_client = _build_upstream_async_client(
                timeout=cfg.default_timeout_seconds,
                limits=upstream_limits,
            )
        else:
            active_http_client = upstream_client
        shared_client_ref[0] = active_http_client
        fastapi_app.state.shared_upstream_client = active_http_client

        async def _close_shared_http_client() -> None:
            if owns_http_client and active_http_client is not None:
                with suppress(Exception):
                    await active_http_client.aclose()
                shared_client_ref[0] = None

        async with AsyncExitStack() as stack:
            stack.push_async_callback(_close_shared_http_client)
            for resource in (proxy, active_verifier, active_queue, active_stt, active_tts):
                if isinstance(resource, AbstractAsyncContextManager):
                    await stack.enter_async_context(resource)
                elif isinstance(resource, AsyncClosableProtocol):
                    stack.push_async_callback(resource.aclose)
            try:
                yield
            finally:
                pending_tasks = list(background_tasks)
                for task in pending_tasks:
                    if not task.done():
                        task.cancel()
                if pending_tasks:
                    await asyncio.gather(*pending_tasks, return_exceptions=True)
                background_tasks.clear()
                started_job_ids.clear()

    app = FastAPI(
        title="Arkhe FastAPI Serving Gateway",
        version="0.1.0",
        description=(
            "Gateway FastAPI de inferência em streaming (SSE/WebSocket) para vLLM/Ollama "
            "com fila assíncrona Redis/Celery e gate de citações fail-closed."
        ),
        lifespan=_lifespan,
    )
    app.state.metrics_registry = metrics
    app.state.dlp_scanner = active_dlp_scanner
    app.state.quota_guard = quota_guard
    app.state.tts_gate = tts_gate
    app.state.shared_upstream_client = upstream_client
    app.state.upstream_proxy = proxy
    app.state.citation_verifier = active_verifier
    app.state.job_queue = active_queue
    app.state.stt_adapter = active_stt
    app.state.tts_adapter = active_tts
    app.state.background_tasks = background_tasks
    app.state.started_job_ids = started_job_ids
    app.add_middleware(_ObservabilityMiddleware, metrics=metrics)

    _http_status_error_codes: dict[int, str] = {
        400: "bad_request",
        401: "unauthorized",
        403: "forbidden",
        404: "not_found",
        405: "method_not_allowed",
        409: "conflict",
        413: "payload_too_large",
        422: "validation_error",
        429: "rate_limit_exceeded",
        500: "internal_error",
        503: "service_unavailable",
    }

    def _problem_response(
        *,
        status_code: int,
        error_code: str,
        detail: str,
        instance: str | None = None,
        headers: dict[str, str] | None = None,
        fail_closed: bool = True,
        **extensions: Any,
    ) -> JSONResponse:
        problem = ProblemDetails.from_error(
            status=status_code,
            code=error_code,
            detail=detail,
            instance=instance,
            fail_closed=fail_closed,
            **extensions,
        )
        return JSONResponse(
            status_code=status_code,
            content=problem.model_dump(mode="json", exclude_none=True),
            media_type=PROBLEM_JSON_CONTENT_TYPE,
            headers=headers,
        )

    def _problem_openapi_response(description: str) -> dict[str, Any]:
        return {
            "description": description,
            "content": {
                PROBLEM_JSON_CONTENT_TYPE: {
                    "schema": {"$ref": "#/components/schemas/ProblemDetails"}
                }
            },
        }

    @app.exception_handler(ServingGatewayError)
    async def _handle_serving_gateway_error(
        request: Request, exc: ServingGatewayError
    ) -> JSONResponse:
        return _problem_response(
            status_code=exc.http_status,
            error_code=exc.error_code,
            detail=exc.detail,
            instance=request.url.path,
        )

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = _http_status_error_codes.get(exc.status_code, f"http_{exc.status_code}")
        detail = exc.detail if isinstance(exc.detail, str) and exc.detail.strip() else code
        return _problem_response(
            status_code=exc.status_code,
            error_code=code,
            detail=detail,
            instance=request.url.path,
            headers=dict(exc.headers) if exc.headers else None,
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        del exc
        return _problem_response(
            status_code=422,
            error_code="validation_error",
            detail="Payload da requisição inválido.",
            instance=request.url.path,
        )

    def _custom_openapi() -> dict[str, Any]:
        if app.openapi_schema is not None:
            return app.openapi_schema
        schema = get_openapi(
            title=app.title,
            version=app.version,
            description=app.description,
            routes=app.routes,
        )
        components = schema.setdefault("components", {})
        schemas = components.setdefault("schemas", {})
        schemas["ProblemDetails"] = ProblemDetails.model_json_schema(
            ref_template="#/components/schemas/{model}"
        )
        schemas.pop("HTTPValidationError", None)
        schemas.pop("ValidationError", None)
        for path_item in schema.get("paths", {}).values():
            if not isinstance(path_item, dict):
                continue
            for operation in path_item.values():
                if not isinstance(operation, dict):
                    continue
                responses = operation.get("responses")
                if not isinstance(responses, dict):
                    continue
                for code, resp in list(responses.items()):
                    if isinstance(code, str) and code.isdigit() and int(code) >= 400:
                        desc = resp.get("description", "Erro") if isinstance(resp, dict) else "Erro"
                        responses[code] = _problem_openapi_response(desc)
        app.openapi_schema = schema
        return app.openapi_schema

    app.openapi = _custom_openapi  # type: ignore[method-assign]

    def _enforce_auth(authorization: str | None) -> None:
        token = (cfg.api_bearer_token or "").strip()
        if not token:
            if cfg.allow_insecure_unauthenticated:
                return
            raise ServingGatewayError(
                error_code="auth_not_configured",
                detail="Gateway sem credencial de autenticação configurada (fail-closed).",
                http_status=503,
            )
        expected = f"Bearer {token}"
        if not authorization or not hmac.compare_digest(authorization, expected):
            raise ServingGatewayError(
                error_code="unauthorized",
                detail="Token de autorização ausente ou inválido.",
                http_status=401,
            )

    def _quota_rejection_response(
        decision: QuotaDecision, *, instance: str | None = None
    ) -> JSONResponse:
        return _problem_response(
            status_code=decision.http_status,
            error_code=decision.error_code or "quota_exceeded",
            detail=decision.detail or "Cota de tenant excedida.",
            instance=instance,
            headers={
                "X-Arkhe-Trace-Level": decision.trace_level.value,
                "X-Arkhe-Effective-Max-Tokens": str(decision.effective_max_tokens),
                "X-Arkhe-Policy-Epoch": str(decision.policy_epoch),
                "X-Arkhe-Safety-Plane-Epoch": str(decision.safety_plane_epoch),
            },
            trace_level=decision.trace_level.value,
            effective_max_tokens=decision.effective_max_tokens,
            policy_epoch=decision.policy_epoch,
            safety_plane_epoch=decision.safety_plane_epoch,
            tripwires=[tw.value for tw in decision.tripwires],
            ring6_path=[step.value for step in decision.ring6_path],
        )

    allowed_ws_origins = frozenset(cfg.allowed_ws_origins)

    async def _guard_websocket_session(
        websocket: WebSocket,
        *,
        route: str,
        send_error: Callable[[str, str, int], Awaitable[None]],
    ) -> _GuardedWebSocketSession | None:
        raw_origin = websocket.headers.get("origin")
        origin_allowed = True
        if allowed_ws_origins:
            if raw_origin is None:
                origin_allowed = False
            else:
                try:
                    origin_allowed = _normalize_ws_origin(raw_origin) in allowed_ws_origins
                except ValueError:
                    origin_allowed = False
        elif raw_origin is not None:
            try:
                origin_allowed = _is_loopback_ws_origin(_normalize_ws_origin(raw_origin))
            except ValueError:
                origin_allowed = False

        if not origin_allowed:
            metrics.inc_ws_rejection(route=route, reason="origin_denied")
            log_event(
                "ws_origin_denied",
                level="WARNING",
                route=route,
                origin=raw_origin,
            )
            await websocket.close(code=1008, reason="Origin não autorizado")
            return None
        token = (cfg.api_bearer_token or "").strip()
        if not token:
            if not cfg.allow_insecure_unauthenticated:
                await websocket.close(code=1008, reason="Não autorizado")
                return None
        else:
            auth_header = websocket.headers.get("authorization")
            expected = f"Bearer {token}"
            if not auth_header or not hmac.compare_digest(auth_header, expected):
                await websocket.close(code=1008, reason="Não autorizado")
                return None

        await websocket.accept()
        return _GuardedWebSocketSession(
            websocket=websocket,
            route=route,
            max_message_bytes=cfg.max_ws_message_bytes,
            metrics=metrics,
            send_error=send_error,
        )

    async def _run_job_worker(
        job_id: str,
        req: ServingStreamRequest,
        reservation_id: str | None = None,
    ) -> None:
        answer = ""
        interrupted = False
        refund_all = False
        record: AsyncJobRecord | None = None
        try:
            record = await active_queue.get(job_id)
            if record is None:
                refund_all = True
                return
            await active_queue.update(record.model_copy(update={"status": JobStatus.RUNNING}))
            tokens: list[str] = []
            collected_bytes = 0
            async with proxy.open_token_stream(req) as stream:
                async for token in stream:
                    token_bytes = len(token.encode("utf-8"))
                    if collected_bytes + token_bytes > cfg.max_stream_bytes:
                        raise ServingGatewayError(
                            error_code="stream_size_limit_exceeded",
                            detail="Volume acumulado do stream excede o limite configurado.",
                            http_status=413,
                        )
                    collected_bytes += token_bytes
                    tokens.append(token)
            answer = "".join(tokens)
            result = await active_verifier.verify(
                tenant_id=req.tenant_id,
                query=req.effective_query(),
                answer=answer,
                evidence=req.evidence,
                claims=req.claims,
            )
            if result.verified and result.citation_proof is not None:
                await active_queue.update(
                    record.model_copy(
                        update={
                            "status": JobStatus.COMPLETED,
                            "answer": answer,
                            "citation_proof": result.citation_proof,
                        }
                    )
                )
            else:
                await active_queue.update(
                    record.model_copy(
                        update={
                            "status": JobStatus.REJECTED,
                            "error_code": result.error_code or "unsupported_claim",
                            "detail": result.detail or "Recusado pelo gate de citações.",
                        }
                    )
                )
        except asyncio.CancelledError:
            interrupted = True
            raise
        except Exception as exc:
            interrupted = True
            if record is not None:
                error_detail = (
                    exc.detail
                    if isinstance(exc, ServingGatewayError)
                    else "Erro interno ao processar o job assíncrono."
                )
                await active_queue.update(
                    record.model_copy(
                        update={
                            "status": JobStatus.FAILED,
                            "error_code": getattr(exc, "error_code", "worker_error"),
                            "detail": error_detail,
                        }
                    )
                )
        finally:
            started_job_ids.discard(job_id)
            if refund_all:
                quota_guard.settle(reservation_id, refund_all=True)
            else:
                quota_guard.settle(reservation_id, answer, interrupted=interrupted)

    @app.get(
        "/metrics",
        response_class=PlainTextResponse,
        responses={
            200: {
                "headers": {
                    "Cache-Control": {
                        "description": "Diretiva de cache HTTP para métricas operacionais sem armazenamento intermediário",
                        "schema": {"type": "string", "const": _CACHE_CONTROL_NO_STORE},
                    }
                }
            }
        },
    )
    async def prometheus_metrics() -> PlainTextResponse:
        parts = [
            part.rstrip("\n")
            for part in (
                metrics.render_prometheus(),
                quota_guard.render_prometheus_metrics(),
                active_dlp_scanner.render_prometheus_metrics(),
            )
            if part.strip()
        ]
        content = "\n".join(parts) + "\n" if parts else ""
        return PlainTextResponse(
            content=content,
            media_type=PROMETHEUS_CONTENT_TYPE,
            headers={"Cache-Control": _CACHE_CONTROL_NO_STORE},
        )

    @app.get(
        "/healthz",
        responses={
            200: {
                "headers": {
                    "Cache-Control": {
                        "description": "Diretiva de cache HTTP para diagnóstico de saúde sem armazenamento intermediário",
                        "schema": {"type": "string", "const": _CACHE_CONTROL_NO_STORE},
                    }
                }
            },
            503: _problem_openapi_response("Dependência ou fila indisponível"),
        },
    )
    async def healthz() -> JSONResponse:
        try:
            queue_status = await active_queue.ping()
        except QueueUnavailableError as exc:
            return _problem_response(
                status_code=503,
                error_code=exc.error_code,
                detail=exc.detail,
                instance="/healthz",
                health_status="degraded",
                headers={"Cache-Control": _CACHE_CONTROL_NO_STORE},
            )
        return JSONResponse(
            status_code=200,
            content={
                "status": "ok",
                "citation_gate_mode": cfg.citation_gate_mode.value,
                "default_quantization": cfg.default_quantization,
                "default_max_context_tokens": cfg.default_max_context_tokens,
                "queue": queue_status,
            },
            headers={"Cache-Control": _CACHE_CONTROL_NO_STORE},
        )

    def _validate_inference_budget(
        payload: ServingStreamRequest,
        *,
        route: str,
    ) -> tuple[int, tuple[str, str] | None]:
        """Aplica validação fail-closed Stage 3 de quantização e orçamento de contexto/KV cache."""
        effective_max_context_tokens = min(
            payload.max_context_tokens, cfg.default_max_context_tokens
        )
        if (
            cfg.default_quantization is not None
            and payload.quantization is not None
            and payload.quantization != cfg.default_quantization
        ):
            return (
                effective_max_context_tokens,
                (
                    "quantization_mismatch",
                    f"Perfil de quantização '{payload.quantization}' diverge do perfil fixado "
                    f"no gateway ('{cfg.default_quantization}').",
                ),
            )

        if (
            "max_context_tokens" in payload.model_fields_set
            and payload.max_context_tokens > cfg.default_max_context_tokens
        ):
            metrics.inc_context_limit_rejection(route=route, reason="max_context_ceiling_exceeded")
            return (
                effective_max_context_tokens,
                (
                    "context_window_exceeded",
                    f"max_context_tokens ({payload.max_context_tokens}) excede o teto "
                    f"configurado no gateway ({cfg.default_max_context_tokens}).",
                ),
            )

        estimated_input_tokens = quota_guard.estimate_tokens(payload.effective_prompt_text())
        if (
            payload.max_tokens >= effective_max_context_tokens
            or estimated_input_tokens + payload.max_tokens > effective_max_context_tokens
        ):
            metrics.inc_context_limit_rejection(route=route, reason="kv_context_budget_exceeded")
            return (
                effective_max_context_tokens,
                (
                    "context_window_exceeded",
                    f"Orçamento da janela de contexto/KV excedido "
                    f"(entrada_estimada={estimated_input_tokens}, max_tokens={payload.max_tokens}, "
                    f"limite={effective_max_context_tokens}).",
                ),
            )

        return effective_max_context_tokens, None

    @app.post(
        "/v1/serving/stream",
        responses={
            401: _problem_openapi_response("Não autorizado"),
            403: _problem_openapi_response("Bloqueado por DLP/egress"),
            413: _problem_openapi_response("Limite de tamanho do stream excedido"),
            422: _problem_openapi_response("Payload inválido ou citação recusada"),
            429: _problem_openapi_response("Limite de taxa ou cota excedido"),
            503: _problem_openapi_response("Serviço upstream ou autenticação indisponível"),
        },
    )
    async def stream_sse(
        payload: ServingStreamRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> Any:
        _enforce_auth(authorization)
        effective_max_ctx, budget_error = _validate_inference_budget(
            payload, route="/v1/serving/stream"
        )
        if budget_error is not None:
            err_code, err_detail = budget_error
            return _problem_response(
                status_code=422,
                error_code=err_code,
                detail=err_detail,
                instance=request.url.path,
            )
        decision, reservation_id = quota_guard.reserve_stream(
            payload.tenant_id,
            payload.effective_prompt_text(),
            payload.max_tokens,
        )
        if not decision.allowed:
            return _quota_rejection_response(decision, instance=request.url.path)
        payload_updates: dict[str, Any] = {}
        if decision.effective_max_tokens < payload.max_tokens:
            payload_updates["max_tokens"] = decision.effective_max_tokens
        if effective_max_ctx < payload.max_context_tokens:
            payload_updates["max_context_tokens"] = effective_max_ctx
        effective_payload = (
            payload.model_copy(update=payload_updates) if payload_updates else payload
        )
        request_started = time.perf_counter()

        if effective_payload.buffer_until_verified:
            answer = ""
            refund_all = False
            first_token_at: float | None = None
            last_token_at: float | None = None
            try:
                tokens: list[str] = []
                collected_bytes = 0
                async with proxy.open_token_stream(effective_payload) as upstream_tokens:
                    async for token in upstream_tokens:
                        now = time.perf_counter()
                        if first_token_at is None:
                            first_token_at = now
                        last_token_at = now
                        token_bytes = len(token.encode("utf-8"))
                        if collected_bytes + token_bytes > cfg.max_stream_bytes:
                            return _problem_response(
                                status_code=413,
                                error_code="stream_size_limit_exceeded",
                                detail="Volume acumulado do stream excede o limite configurado.",
                                instance=request.url.path,
                            )
                        collected_bytes += token_bytes
                        tokens.append(token)
                answer = "".join(tokens)
                verification = await active_verifier.verify(
                    tenant_id=effective_payload.tenant_id,
                    query=effective_payload.effective_query(),
                    answer=answer,
                    evidence=effective_payload.evidence,
                    claims=effective_payload.claims,
                )
            except UpstreamServingError as exc:
                refund_all = True
                metrics.inc_upstream_error(
                    backend=payload.backend.value,
                    error_code=exc.error_code,
                )
                log_event(
                    "upstream_error",
                    level="ERROR",
                    route="/v1/serving/stream",
                    backend=payload.backend.value,
                    error_code=exc.error_code,
                    status_code=exc.http_status,
                )
                return _problem_response(
                    status_code=exc.http_status,
                    error_code=exc.error_code,
                    detail=exc.detail,
                    instance=request.url.path,
                )
            finally:
                quota_guard.settle(reservation_id, answer, refund_all=refund_all)

            if not verification.verified or verification.citation_proof is None:
                return _problem_response(
                    status_code=422,
                    error_code=verification.error_code or "unsupported_claim",
                    detail=verification.detail or "Recusado pelo gate de citações.",
                    instance=request.url.path,
                )

            dlp_decision = active_dlp_scanner.scan_egress(
                answer,
                tenant_id=payload.tenant_id,
            )
            if not dlp_decision.allowed:
                return _problem_response(
                    status_code=403,
                    error_code="dlp_egress_blocked",
                    detail=dlp_decision.detail or "Bloqueado pelo scanner DLP/canário/Markdown.",
                    instance=request.url.path,
                    reason=(
                        dlp_decision.reason.value
                        if dlp_decision.reason is not None
                        else "dlp_egress_blocked"
                    ),
                    v1_evidence_id=(
                        dlp_decision.evidence.evidence_id
                        if dlp_decision.evidence is not None
                        else None
                    ),
                    escalated_to_l5=(
                        dlp_decision.evidence.escalated_to_l5
                        if dlp_decision.evidence is not None
                        else True
                    ),
                )

            verified_ttft_seconds = max(0.0, time.perf_counter() - request_started)
            verified_ttft_ms = round(verified_ttft_seconds * 1000.0, 3)
            verified_tpot_ms: float | None = None
            if first_token_at is not None and last_token_at is not None and tokens:
                avg_tpot_seconds = (
                    max(0.0, (last_token_at - first_token_at) / (len(tokens) - 1))
                    if len(tokens) > 1
                    else 0.0
                )
                verified_tpot_ms = round(avg_tpot_seconds * 1000.0, 3)
                metrics.observe_ttft(
                    backend=effective_payload.backend.value,
                    route="/v1/serving/stream",
                    ttft_seconds=verified_ttft_seconds,
                )
                metrics.observe_tpot(
                    backend=effective_payload.backend.value,
                    route="/v1/serving/stream",
                    tpot_seconds=avg_tpot_seconds,
                )

            async def _buffered_sse() -> AsyncIterator[str]:
                seq = 0
                for tok in tokens:
                    yield _format_sse(
                        StreamEvent(
                            event=StreamEventType.TOKEN,
                            sequence=seq,
                            delta=tok,
                            ttft_ms=verified_ttft_ms if seq == 0 else None,
                            tpot_ms=verified_tpot_ms if seq > 0 else None,
                        )
                    )
                    seq += 1
                verified_proof, verified_card_digest, derived_state = _derive_verified_proof(
                    verification
                )
                yield _format_sse(
                    StreamEvent(
                        event=StreamEventType.CITATION_VERIFIED,
                        sequence=seq,
                        answer=answer,
                        citation_proof=verified_proof,
                        algorithm_card_digest=verified_card_digest,
                        derived_epistemic_state=derived_state,
                        http_status=200,
                    )
                )
                seq += 1
                yield _format_sse(
                    StreamEvent(
                        event=StreamEventType.DONE,
                        sequence=seq,
                        answer=answer,
                        citation_proof=verified_proof,
                        algorithm_card_digest=verified_card_digest,
                        derived_epistemic_state=derived_state,
                        http_status=200,
                        ttft_ms=verified_ttft_ms,
                        tpot_ms=verified_tpot_ms,
                    )
                )

            return StreamingResponse(
                _buffered_sse(),
                media_type="text/event-stream",
                headers={
                    "X-Arkhe-Stream-Mode": "verified-only",
                    "X-Arkhe-Trace-Level": decision.trace_level.value,
                },
            )

        # Modo SSE em tempo real: abre o upstream antes de enviar HTTP 200 para retornar 503 limpo.
        stack = AsyncExitStack()
        try:
            upstream_tokens = await stack.enter_async_context(
                proxy.open_token_stream(effective_payload)
            )
        except UpstreamServingError as exc:
            await stack.aclose()
            quota_guard.settle(reservation_id, refund_all=True)
            metrics.inc_upstream_error(
                backend=payload.backend.value,
                error_code=exc.error_code,
            )
            log_event(
                "upstream_error",
                level="ERROR",
                route="/v1/serving/stream",
                backend=payload.backend.value,
                error_code=exc.error_code,
                status_code=exc.http_status,
            )
            return _problem_response(
                status_code=exc.http_status,
                error_code=exc.error_code,
                detail=exc.detail,
                instance=request.url.path,
            )

        async def _live_sse() -> AsyncIterator[str]:
            seq = 0
            collected: list[str] = []
            collected_bytes = 0
            first_token_at: float | None = None
            last_token_at: float | None = None
            first_token_ttft_ms: float | None = None
            interrupted = False
            dlp_session = active_dlp_scanner.new_stream_session(tenant_id=payload.tenant_id)
            try:
                async for token in upstream_tokens:
                    if await request.is_disconnected():
                        interrupted = True
                        return
                    token_bytes = len(token.encode("utf-8"))
                    if collected_bytes + token_bytes > cfg.max_stream_bytes:
                        yield _format_sse(
                            StreamEvent(
                                event=StreamEventType.ERROR,
                                sequence=seq,
                                error_code="stream_size_limit_exceeded",
                                detail="Volume acumulado do stream excede o limite configurado.",
                                http_status=413,
                                fail_closed=True,
                            )
                        )
                        return
                    collected_bytes += token_bytes
                    dlp_decision = dlp_session.feed(token)
                    if not dlp_decision.allowed:
                        yield _format_sse(
                            StreamEvent(
                                event=StreamEventType.ERROR,
                                sequence=seq,
                                error_code="dlp_egress_blocked",
                                detail=dlp_decision.detail
                                or "Bloqueado pelo scanner DLP/canário/Markdown.",
                                http_status=403,
                                fail_closed=True,
                            )
                        )
                        return
                    collected.append(token)
                    now = time.perf_counter()
                    if first_token_at is None:
                        first_token_at = now
                        ttft_seconds = max(0.0, now - request_started)
                        first_token_ttft_ms = round(ttft_seconds * 1000.0, 3)
                        metrics.observe_ttft(
                            backend=effective_payload.backend.value,
                            route="/v1/serving/stream",
                            ttft_seconds=ttft_seconds,
                        )
                        token_ttft: float | None = first_token_ttft_ms
                        token_tpot: float | None = None
                    else:
                        token_ttft = None
                        token_tpot = round(max(0.0, now - (last_token_at or now)) * 1000.0, 3)
                    last_token_at = now
                    yield _format_sse(
                        StreamEvent(
                            event=StreamEventType.TOKEN,
                            sequence=seq,
                            delta=token,
                            ttft_ms=token_ttft,
                            tpot_ms=token_tpot,
                        )
                    )
                    seq += 1

                if await request.is_disconnected():
                    interrupted = True
                    return

                avg_tpot_ms: float | None = None
                if first_token_at is not None and last_token_at is not None and collected:
                    avg_tpot_seconds = (
                        max(0.0, (last_token_at - first_token_at) / (len(collected) - 1))
                        if len(collected) > 1
                        else 0.0
                    )
                    avg_tpot_ms = round(avg_tpot_seconds * 1000.0, 3)
                    metrics.observe_tpot(
                        backend=effective_payload.backend.value,
                        route="/v1/serving/stream",
                        tpot_seconds=avg_tpot_seconds,
                    )

                answer = "".join(collected)
                final_dlp_decision = dlp_session.finalize()
                if not final_dlp_decision.allowed:
                    yield _format_sse(
                        StreamEvent(
                            event=StreamEventType.ERROR,
                            sequence=seq,
                            error_code="dlp_egress_blocked",
                            detail=final_dlp_decision.detail
                            or "Bloqueado pelo scanner DLP/canário/Markdown.",
                            http_status=403,
                            fail_closed=True,
                        )
                    )
                    return
                verification = await active_verifier.verify(
                    tenant_id=effective_payload.tenant_id,
                    query=effective_payload.effective_query(),
                    answer=answer,
                    evidence=effective_payload.evidence,
                    claims=effective_payload.claims,
                )
                if verification.verified and verification.citation_proof is not None:
                    verified_proof, verified_card_digest, derived_state = _derive_verified_proof(
                        verification
                    )
                    yield _format_sse(
                        StreamEvent(
                            event=StreamEventType.CITATION_VERIFIED,
                            sequence=seq,
                            answer=answer,
                            citation_proof=verified_proof,
                            algorithm_card_digest=verified_card_digest,
                            derived_epistemic_state=derived_state,
                            http_status=200,
                        )
                    )
                    seq += 1
                    yield _format_sse(
                        StreamEvent(
                            event=StreamEventType.DONE,
                            sequence=seq,
                            answer=answer,
                            citation_proof=verified_proof,
                            algorithm_card_digest=verified_card_digest,
                            derived_epistemic_state=derived_state,
                            http_status=200,
                            ttft_ms=first_token_ttft_ms,
                            tpot_ms=avg_tpot_ms,
                        )
                    )
                else:
                    yield _format_sse(
                        StreamEvent(
                            event=StreamEventType.CITATION_REJECTED,
                            sequence=seq,
                            error_code=verification.error_code or "unsupported_claim",
                            detail=verification.detail or "Recusado pelo gate de citações.",
                            http_status=422,
                            fail_closed=True,
                        )
                    )
            except UpstreamServingError as exc:
                metrics.inc_upstream_error(
                    backend=payload.backend.value,
                    error_code=exc.error_code,
                )
                log_event(
                    "upstream_error",
                    level="ERROR",
                    route="/v1/serving/stream",
                    backend=payload.backend.value,
                    error_code=exc.error_code,
                    status_code=exc.http_status,
                )
                yield _format_sse(
                    StreamEvent(
                        event=StreamEventType.ERROR,
                        sequence=seq,
                        error_code=exc.error_code,
                        detail=exc.detail,
                        http_status=exc.http_status,
                        fail_closed=True,
                    )
                )
            except asyncio.CancelledError:
                interrupted = True
                raise
            finally:
                await stack.aclose()
                quota_guard.settle(reservation_id, "".join(collected), interrupted=interrupted)

        return StreamingResponse(
            _live_sse(),
            media_type="text/event-stream",
            headers={
                "X-Arkhe-Stream-Mode": "low-ttft-live",
                "X-Arkhe-Trace-Level": decision.trace_level.value,
            },
        )

    @app.websocket("/v1/serving/ws")
    async def stream_websocket(websocket: WebSocket) -> None:
        seq = 0

        async def _send_ws_error(error_code: str, detail: str, http_status: int) -> None:
            err_event = StreamEvent(
                event=StreamEventType.ERROR,
                sequence=seq,
                error_code=error_code,
                detail=detail,
                http_status=http_status,
                fail_closed=True,
            )
            await websocket.send_json(err_event.model_dump(mode="json", exclude_none=True))

        ws_session = await _guard_websocket_session(
            websocket,
            route="/v1/serving/ws",
            send_error=_send_ws_error,
        )
        if ws_session is None:
            return

        try:
            payload = await ws_session.receive_model(
                ServingStreamRequest,
                invalid_error_code="invalid_request",
                invalid_detail="Payload de requisição inválido.",
            )
            if payload is None:
                return

            effective_max_ctx, budget_error = _validate_inference_budget(
                payload, route="/v1/serving/ws"
            )
            if budget_error is not None:
                err_code, err_detail = budget_error
                err_event = StreamEvent(
                    event=StreamEventType.ERROR,
                    sequence=seq,
                    error_code=err_code,
                    detail=err_detail,
                    http_status=422,
                    fail_closed=True,
                )
                await websocket.send_json(err_event.model_dump(mode="json", exclude_none=True))
                await websocket.close(code=1008)
                return

            decision, reservation_id = quota_guard.reserve_stream(
                payload.tenant_id,
                payload.effective_prompt_text(),
                payload.max_tokens,
            )
            if not decision.allowed:
                err_event = StreamEvent(
                    event=StreamEventType.ERROR,
                    sequence=seq,
                    error_code=decision.error_code or "quota_exceeded",
                    detail=decision.detail or "Cota de tenant excedida.",
                    http_status=429,
                    fail_closed=True,
                )
                await websocket.send_json(err_event.model_dump(mode="json", exclude_none=True))
                await websocket.close(code=1008)
                return

            ws_updates: dict[str, Any] = {}
            if decision.effective_max_tokens < payload.max_tokens:
                ws_updates["max_tokens"] = decision.effective_max_tokens
            if effective_max_ctx < payload.max_context_tokens:
                ws_updates["max_context_tokens"] = effective_max_ctx
            effective_payload = payload.model_copy(update=ws_updates) if ws_updates else payload
            collected: list[str] = []
            collected_bytes = 0
            ws_interrupted = False
            ws_started = time.perf_counter()
            ws_first_token_at: float | None = None
            ws_last_token_at: float | None = None
            ws_first_ttft_ms: float | None = None
            try:
                async with proxy.open_token_stream(effective_payload) as upstream_tokens:
                    async for token in upstream_tokens:
                        token_bytes = len(token.encode("utf-8"))
                        if collected_bytes + token_bytes > cfg.max_stream_bytes:
                            err_event = StreamEvent(
                                event=StreamEventType.ERROR,
                                sequence=seq,
                                error_code="stream_size_limit_exceeded",
                                detail="Volume acumulado do stream excede o limite configurado.",
                                http_status=413,
                                fail_closed=True,
                            )
                            await websocket.send_json(
                                err_event.model_dump(mode="json", exclude_none=True)
                            )
                            await websocket.close(code=1009)
                            return
                        collected_bytes += token_bytes
                        collected.append(token)
                        now = time.perf_counter()
                        if ws_first_token_at is None:
                            ws_first_token_at = now
                            ws_ttft_seconds = max(0.0, now - ws_started)
                            ws_first_ttft_ms = round(ws_ttft_seconds * 1000.0, 3)
                            metrics.observe_ttft(
                                backend=effective_payload.backend.value,
                                route="/v1/serving/ws",
                                ttft_seconds=ws_ttft_seconds,
                            )
                            ws_token_ttft: float | None = ws_first_ttft_ms
                            ws_token_tpot: float | None = None
                        else:
                            ws_token_ttft = None
                            ws_token_tpot = round(
                                max(0.0, now - (ws_last_token_at or now)) * 1000.0, 3
                            )
                        ws_last_token_at = now
                        token_event = StreamEvent(
                            event=StreamEventType.TOKEN,
                            sequence=seq,
                            delta=token,
                            ttft_ms=ws_token_ttft,
                            tpot_ms=ws_token_tpot,
                        )
                        await websocket.send_json(
                            token_event.model_dump(mode="json", exclude_none=True)
                        )
                        seq += 1

                ws_avg_tpot_ms: float | None = None
                if ws_first_token_at is not None and ws_last_token_at is not None and collected:
                    ws_avg_tpot_seconds = (
                        max(0.0, (ws_last_token_at - ws_first_token_at) / (len(collected) - 1))
                        if len(collected) > 1
                        else 0.0
                    )
                    ws_avg_tpot_ms = round(ws_avg_tpot_seconds * 1000.0, 3)
                    metrics.observe_tpot(
                        backend=effective_payload.backend.value,
                        route="/v1/serving/ws",
                        tpot_seconds=ws_avg_tpot_seconds,
                    )

                answer = "".join(collected)
                verification = await active_verifier.verify(
                    tenant_id=effective_payload.tenant_id,
                    query=effective_payload.effective_query(),
                    answer=answer,
                    evidence=effective_payload.evidence,
                    claims=effective_payload.claims,
                )
                if verification.verified and verification.citation_proof is not None:
                    verified_proof, verified_card_digest, derived_state = _derive_verified_proof(
                        verification
                    )
                    verified_event = StreamEvent(
                        event=StreamEventType.CITATION_VERIFIED,
                        sequence=seq,
                        answer=answer,
                        citation_proof=verified_proof,
                        algorithm_card_digest=verified_card_digest,
                        derived_epistemic_state=derived_state,
                        http_status=200,
                    )
                    await websocket.send_json(
                        verified_event.model_dump(mode="json", exclude_none=True)
                    )
                    seq += 1
                    done_event = StreamEvent(
                        event=StreamEventType.DONE,
                        sequence=seq,
                        answer=answer,
                        citation_proof=verified_proof,
                        algorithm_card_digest=verified_card_digest,
                        derived_epistemic_state=derived_state,
                        http_status=200,
                        ttft_ms=ws_first_ttft_ms,
                        tpot_ms=ws_avg_tpot_ms,
                    )
                    await websocket.send_json(done_event.model_dump(mode="json", exclude_none=True))
                else:
                    rejected_event = StreamEvent(
                        event=StreamEventType.CITATION_REJECTED,
                        sequence=seq,
                        error_code=verification.error_code or "unsupported_claim",
                        detail=verification.detail or "Recusado pelo gate de citações.",
                        http_status=422,
                        fail_closed=True,
                    )
                    await websocket.send_json(
                        rejected_event.model_dump(mode="json", exclude_none=True)
                    )
                await websocket.close(code=1000)
            except WebSocketDisconnect:
                ws_interrupted = True
                return
            finally:
                quota_guard.settle(reservation_id, "".join(collected), interrupted=ws_interrupted)
        except WebSocketDisconnect:
            return
        except UpstreamServingError as exc:
            metrics.inc_upstream_error(
                backend="websocket",
                error_code=exc.error_code,
            )
            log_event(
                "upstream_error",
                level="ERROR",
                route="/v1/serving/ws",
                error_code=exc.error_code,
                status_code=exc.http_status,
            )
            err_event = StreamEvent(
                event=StreamEventType.ERROR,
                sequence=seq,
                error_code=exc.error_code,
                detail=exc.detail,
                http_status=exc.http_status,
                fail_closed=True,
            )
            await websocket.send_json(err_event.model_dump(mode="json", exclude_none=True))
            await websocket.close(code=1011)

    @app.websocket("/v1/serving/voice/ws")
    async def stream_voice_websocket(websocket: WebSocket) -> None:
        """Pipeline bidirecional STT -> LLM -> TTS com cancelamento determinístico por barge-in."""
        send_lock = asyncio.Lock()
        seq = 0
        fatal_error = asyncio.Event()
        active_turn: _ActiveVoiceTurn | None = None

        async def _send_voice_event(
            event: VoiceStreamEvent,
            *,
            turn: _ActiveVoiceTurn | None,
        ) -> bool:
            nonlocal seq
            async with send_lock:
                if turn is not None and turn.cancelled:
                    turn.dropped_chunks += 1
                    return False
                stamped = event.model_copy(update={"sequence": seq})
                seq += 1
                await websocket.send_json(stamped.model_dump(mode="json", exclude_none=True))
                return True

        async def _send_voice_guard_error(error_code: str, detail: str, http_status: int) -> None:
            await _send_voice_event(
                VoiceStreamEvent(
                    event=VoiceEventType.ERROR,
                    sequence=0,
                    error_code=error_code,
                    detail=detail,
                    http_status=http_status,
                    fail_closed=True,
                ),
                turn=None,
            )

        ws_session = await _guard_websocket_session(
            websocket,
            route="/v1/serving/voice/ws",
            send_error=_send_voice_guard_error,
        )
        if ws_session is None:
            return

        async def _cancel_active_turn(
            turn: _ActiveVoiceTurn,
            *,
            reason: str,
            emit_event: bool = True,
        ) -> None:
            cancel_started = time.perf_counter()
            async with send_lock:
                turn.cancelled = True

            for pending_queue in (turn.audio_queue, turn.llm_to_tts_queue):
                while True:
                    try:
                        item = pending_queue.get_nowait()
                    except asyncio.QueueEmpty:
                        break
                    if item is not None:
                        turn.dropped_chunks += 1

            tasks_to_cancel = [
                task
                for task in (turn.llm_task, turn.tts_task, turn.stt_task, turn.turn_task)
                if task is not None and not task.done()
            ]
            for task in tasks_to_cancel:
                task.cancel()
            if tasks_to_cancel:
                await asyncio.gather(*tasks_to_cancel, return_exceptions=True)

            if emit_event:
                cancel_latency_ms = round((time.perf_counter() - cancel_started) * 1000.0, 3)
                audio_sha256 = turn.audio_hasher.hexdigest() if turn.total_audio_bytes > 0 else None
                await _send_voice_event(
                    VoiceStreamEvent(
                        event=VoiceEventType.TURN_INTERRUPTED,
                        sequence=0,
                        turn_id=turn.turn_id,
                        cancel_latency_ms=cancel_latency_ms,
                        dropped_chunks=turn.dropped_chunks,
                        audio_sha256=audio_sha256,
                        mime_type=turn.mime_type,
                        reason=reason,
                    ),
                    turn=None,
                )

        try:
            session = await ws_session.receive_model(
                VoiceSessionConfig,
                invalid_error_code="invalid_voice_session",
                invalid_detail="Configuração de sessão de voz inválida.",
            )
            if session is None:
                return

            voice_reservation_id: str | None = None
            voice_decision, voice_reservation_id = quota_guard.reserve_stream(
                session.tenant_id,
                session.system_prompt or "voice",
                session.max_tokens,
            )
            if not voice_decision.allowed:
                await _send_voice_event(
                    VoiceStreamEvent(
                        event=VoiceEventType.ERROR,
                        sequence=0,
                        error_code=voice_decision.error_code or "quota_exceeded",
                        detail=voice_decision.detail or "Cota de tenant excedida.",
                        http_status=429,
                        fail_closed=True,
                    ),
                    turn=None,
                )
                await websocket.close(code=1008)
                return

            # Gate anti-deepfake fail-closed na abertura da sessão (GOV1 allowlist + G3 consent_scope).
            try:
                session_preflight = tts_gate.evaluate_candidate_act(
                    voice=session.voice,
                    language=session.language,
                    consent_scope=session.consent_scope,
                    tenant_id=session.tenant_id,
                    turn_id="session-handshake",
                )
                tts_gate.verify_and_consume_fs(
                    session_preflight,
                    voice=session.voice,
                    language=session.language,
                    consent_scope=session.consent_scope,
                    tenant_id=session.tenant_id,
                    turn_id="session-handshake",
                )
            except TtsAntiDeepfakeRejectedError as exc:
                await _send_voice_event(
                    VoiceStreamEvent(
                        event=VoiceEventType.ERROR,
                        sequence=0,
                        error_code=exc.error_code,
                        detail=exc.detail,
                        http_status=exc.http_status,
                        containment_level=exc.containment_level,
                        fail_closed=True,
                    ),
                    turn=None,
                )
                await websocket.close(code=1008)
                return

            max_frame_bytes = min(
                session.latency_budget.max_audio_frame_bytes,
                cfg.max_audio_frame_bytes,
            )
            max_turn_bytes = session.latency_budget.max_turn_audio_bytes

            async def _iter_audio_queue(turn: _ActiveVoiceTurn) -> AsyncIterator[bytes]:
                while True:
                    chunk = await turn.audio_queue.get()
                    if chunk is None:
                        break
                    yield chunk

            async def _iter_text_queue(turn: _ActiveVoiceTurn) -> AsyncIterator[str]:
                while True:
                    delta = await turn.llm_to_tts_queue.get()
                    if delta is None:
                        break
                    yield delta

            async def _run_turn(turn: _ActiveVoiceTurn) -> None:
                async def _run_stt() -> list[str]:
                    parts: list[str] = []
                    async for stt_chunk in active_stt.stream_transcribe(
                        _iter_audio_queue(turn),
                        mime_type=turn.mime_type,
                        language=session.language,
                        sample_rate_hz=session.sample_rate_hz,
                    ):
                        if turn.cancelled:
                            turn.dropped_chunks += 1
                            break
                        if stt_chunk.text:
                            parts.append(stt_chunk.text)
                        sent = await _send_voice_event(
                            VoiceStreamEvent(
                                event=VoiceEventType.TRANSCRIPT_DELTA,
                                sequence=0,
                                turn_id=turn.turn_id,
                                delta=stt_chunk.text,
                                is_final=stt_chunk.is_final,
                            ),
                            turn=turn,
                        )
                        if not sent:
                            break
                    return parts

                async def _run_llm(transcript_text: str) -> list[str]:
                    messages: list[ChatMessage] = []
                    if session.system_prompt and session.system_prompt.strip():
                        messages.append(
                            ChatMessage(role="system", content=session.system_prompt.strip())
                        )
                    messages.append(ChatMessage(role="user", content=transcript_text))
                    llm_request = ServingStreamRequest(
                        tenant_id=session.tenant_id,
                        model=session.model,
                        backend=session.backend,
                        messages=messages,
                        max_tokens=session.max_tokens,
                        temperature=session.temperature,
                        timeout_seconds=session.timeout_seconds,
                    )
                    answer_parts: list[str] = []
                    try:
                        async with proxy.open_token_stream(llm_request) as upstream_tokens:
                            async for token in upstream_tokens:
                                if turn.cancelled:
                                    turn.dropped_chunks += 1
                                    break
                                answer_parts.append(token)
                                sent = await _send_voice_event(
                                    VoiceStreamEvent(
                                        event=VoiceEventType.LLM_DELTA,
                                        sequence=0,
                                        turn_id=turn.turn_id,
                                        delta=token,
                                    ),
                                    turn=turn,
                                )
                                if not sent:
                                    break
                                await turn.llm_to_tts_queue.put(token)
                    finally:
                        if not turn.cancelled:
                            await turn.llm_to_tts_queue.put(None)
                    return answer_parts

                turn_receipt_header: ReceiptEpochHeader | None = None
                turn_tts_audio = bytearray()

                async def _run_tts() -> None:
                    nonlocal turn_receipt_header
                    if isinstance(active_tts, PiperStreamingTtsAdapter):
                        tts_stream = active_tts.stream_synthesize(
                            _iter_text_queue(turn),
                            voice=session.voice,
                            language=session.language,
                            consent_scope=session.consent_scope,
                            tenant_id=session.tenant_id,
                            turn_id=turn.turn_id,
                        )
                        consumed_receipt: ReceiptEpochHeader | None = None
                    else:
                        in_flight = tts_gate.evaluate_candidate_act(
                            voice=session.voice,
                            language=session.language,
                            consent_scope=session.consent_scope,
                            tenant_id=session.tenant_id,
                            turn_id=turn.turn_id,
                        )
                        consumed_receipt = tts_gate.verify_and_consume_fs(
                            in_flight,
                            voice=session.voice,
                            language=session.language,
                            consent_scope=session.consent_scope,
                            tenant_id=session.tenant_id,
                            turn_id=turn.turn_id,
                        )
                        turn_receipt_header = consumed_receipt
                        tts_stream = active_tts.stream_synthesize(
                            _iter_text_queue(turn),
                            voice=session.voice,
                            language=session.language,
                        )

                    async for tts_chunk in tts_stream:
                        if turn.cancelled:
                            turn.dropped_chunks += 1
                            break
                        effective_receipt = tts_chunk.receipt_header or consumed_receipt
                        if effective_receipt is not None:
                            turn_receipt_header = effective_receipt
                        effective_provenance = tts_chunk.synthetic_provenance
                        if effective_provenance is None and effective_receipt is not None:
                            effective_provenance = tts_gate.tag_synthetic_audio(
                                audio_bytes=tts_chunk.audio_bytes,
                                voice=session.voice,
                                consent_scope=session.consent_scope,
                                receipt_header=effective_receipt,
                            )
                        turn_tts_audio.extend(tts_chunk.audio_bytes)
                        encoded = base64.b64encode(tts_chunk.audio_bytes).decode("ascii")
                        sent = await _send_voice_event(
                            VoiceStreamEvent(
                                event=VoiceEventType.TTS_AUDIO_CHUNK,
                                sequence=0,
                                turn_id=turn.turn_id,
                                audio_b64=encoded,
                                mime_type=tts_chunk.mime_type,
                                chunk_index=tts_chunk.chunk_index,
                                is_final=tts_chunk.is_final,
                                synthetic_provenance=effective_provenance,
                                receipt_header=effective_receipt,
                            ),
                            turn=turn,
                        )
                        if not sent:
                            break

                try:
                    turn.stt_task = asyncio.create_task(_run_stt())
                    transcript_parts = await turn.stt_task
                    if turn.cancelled:
                        return

                    final_transcript = "".join(transcript_parts).strip()
                    audio_sha256 = (
                        turn.audio_hasher.hexdigest() if turn.total_audio_bytes > 0 else None
                    )
                    if not final_transcript:
                        await _send_voice_event(
                            VoiceStreamEvent(
                                event=VoiceEventType.TURN_COMPLETED,
                                sequence=0,
                                turn_id=turn.turn_id,
                                transcript="",
                                answer="",
                                audio_sha256=audio_sha256,
                                mime_type=turn.mime_type,
                            ),
                            turn=turn,
                        )
                        return

                    turn.synthesis_active = True
                    turn.llm_task = asyncio.create_task(_run_llm(final_transcript))
                    turn.tts_task = asyncio.create_task(_run_tts())
                    done_tasks, pending_tasks = await asyncio.wait(
                        {turn.llm_task, turn.tts_task},
                        return_when=asyncio.FIRST_EXCEPTION,
                    )
                    first_error: BaseException | None = None
                    for finished in done_tasks:
                        if not finished.cancelled():
                            exc = finished.exception()
                            if exc is not None:
                                first_error = exc
                                break

                    if first_error is not None:
                        for pending_task in pending_tasks:
                            pending_task.cancel()
                        if pending_tasks:
                            await asyncio.gather(*pending_tasks, return_exceptions=True)
                        raise first_error

                    if pending_tasks:
                        await asyncio.gather(*pending_tasks)

                    if turn.cancelled:
                        return

                    answer_parts = turn.llm_task.result() if not turn.llm_task.cancelled() else []
                    turn_provenance = (
                        tts_gate.tag_synthetic_audio(
                            audio_bytes=bytes(turn_tts_audio),
                            voice=session.voice,
                            consent_scope=session.consent_scope,
                            receipt_header=turn_receipt_header,
                        )
                        if turn_receipt_header is not None and turn_tts_audio
                        else None
                    )
                    await _send_voice_event(
                        VoiceStreamEvent(
                            event=VoiceEventType.TURN_COMPLETED,
                            sequence=0,
                            turn_id=turn.turn_id,
                            transcript=final_transcript,
                            answer="".join(answer_parts),
                            audio_sha256=audio_sha256,
                            mime_type=turn.mime_type,
                            synthetic_provenance=turn_provenance,
                            receipt_header=turn_receipt_header,
                        ),
                        turn=turn,
                    )
                except asyncio.CancelledError:
                    for sub in (turn.llm_task, turn.tts_task, turn.stt_task):
                        if sub is not None and not sub.done():
                            sub.cancel()
                    raise
                except TtsAntiDeepfakeRejectedError as exc:
                    if not turn.cancelled:
                        await _send_voice_event(
                            VoiceStreamEvent(
                                event=VoiceEventType.ERROR,
                                sequence=0,
                                turn_id=turn.turn_id,
                                error_code=exc.error_code,
                                detail=exc.detail,
                                http_status=exc.http_status,
                                containment_level=exc.containment_level,
                                fail_closed=True,
                            ),
                            turn=None,
                        )
                        fatal_error.set()
                except UpstreamServingError as exc:
                    if not turn.cancelled:
                        await _send_voice_event(
                            VoiceStreamEvent(
                                event=VoiceEventType.ERROR,
                                sequence=0,
                                turn_id=turn.turn_id,
                                error_code=exc.error_code,
                                detail=exc.detail,
                                http_status=exc.http_status,
                                fail_closed=True,
                            ),
                            turn=None,
                        )
                        fatal_error.set()

            def _start_turn(turn_id: str | None, mime_type: str | None) -> _ActiveVoiceTurn:
                effective_turn_id = turn_id or f"turn-{uuid.uuid4().hex[:12]}"
                effective_mime = mime_type or session.mime_type
                turn = _ActiveVoiceTurn(turn_id=effective_turn_id, mime_type=effective_mime)
                turn.turn_task = asyncio.create_task(_run_turn(turn))
                return turn

            while True:
                receive_task = asyncio.create_task(
                    ws_session.receive_model(
                        VoiceClientFrame,
                        invalid_error_code="invalid_voice_frame",
                        invalid_detail="Frame de voz inválido.",
                    )
                )
                fatal_task = asyncio.create_task(fatal_error.wait())
                done_wait, pending_wait = await asyncio.wait(
                    {receive_task, fatal_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for p_task in pending_wait:
                    p_task.cancel()
                    with suppress(asyncio.CancelledError):
                        await p_task

                if fatal_task in done_wait and fatal_error.is_set():
                    await websocket.close(code=1011)
                    return

                frame = receive_task.result()
                if frame is None:
                    return

                if frame.event is VoiceEventType.BARGE_IN:
                    if (
                        active_turn is not None
                        and active_turn.turn_task is not None
                        and not active_turn.turn_task.done()
                    ):
                        await _cancel_active_turn(
                            active_turn,
                            reason=frame.reason or "client_barge_in",
                            emit_event=True,
                        )
                        active_turn = None
                    else:
                        await _send_voice_event(
                            VoiceStreamEvent(
                                event=VoiceEventType.TURN_INTERRUPTED,
                                sequence=0,
                                turn_id=frame.turn_id or "none",
                                cancel_latency_ms=0.0,
                                dropped_chunks=0,
                                reason=frame.reason or "no_active_turn",
                            ),
                            turn=None,
                        )
                    continue

                # Frame audio_chunk: se VAD detectar fala durante síntese ativa, executa barge-in.
                if (
                    frame.vad_speech
                    and active_turn is not None
                    and active_turn.synthesis_active
                    and active_turn.turn_task is not None
                    and not active_turn.turn_task.done()
                ):
                    await _cancel_active_turn(
                        active_turn,
                        reason=frame.reason or "vad_barge_in",
                        emit_event=True,
                    )
                    active_turn = None

                if (
                    active_turn is None
                    or active_turn.turn_task is None
                    or active_turn.turn_task.done()
                ):
                    active_turn = _start_turn(frame.turn_id, frame.mime_type)

                if frame.audio_b64 is not None:
                    try:
                        raw_audio = base64.b64decode(frame.audio_b64, validate=True)
                    except (binascii.Error, ValueError):
                        await _send_voice_event(
                            VoiceStreamEvent(
                                event=VoiceEventType.ERROR,
                                sequence=0,
                                turn_id=active_turn.turn_id,
                                error_code="invalid_audio_frame",
                                detail="Payload base64 de áudio inválido.",
                                http_status=422,
                                fail_closed=True,
                            ),
                            turn=None,
                        )
                        await websocket.close(code=1003)
                        return

                    if len(raw_audio) > max_frame_bytes:
                        await _send_voice_event(
                            VoiceStreamEvent(
                                event=VoiceEventType.ERROR,
                                sequence=0,
                                turn_id=active_turn.turn_id,
                                error_code="audio_frame_too_large",
                                detail=(
                                    f"Frame de áudio ({len(raw_audio)} bytes) excede "
                                    f"max_audio_frame_bytes ({max_frame_bytes})."
                                ),
                                http_status=413,
                                fail_closed=True,
                            ),
                            turn=None,
                        )
                        await websocket.close(code=1009)
                        return

                    if active_turn.total_audio_bytes + len(raw_audio) > max_turn_bytes:
                        await _send_voice_event(
                            VoiceStreamEvent(
                                event=VoiceEventType.ERROR,
                                sequence=0,
                                turn_id=active_turn.turn_id,
                                error_code="turn_audio_limit_exceeded",
                                detail="Volume total de áudio do turno excede o limite configurado.",
                                http_status=413,
                                fail_closed=True,
                            ),
                            turn=None,
                        )
                        await websocket.close(code=1009)
                        return

                    active_turn.audio_hasher.update(raw_audio)
                    active_turn.total_audio_bytes += len(raw_audio)
                    await active_turn.audio_queue.put(raw_audio)

                if frame.end_of_turn:
                    await active_turn.audio_queue.put(None)
        except WebSocketDisconnect:
            return
        finally:
            if (
                active_turn is not None
                and active_turn.turn_task is not None
                and not active_turn.turn_task.done()
            ):
                await _cancel_active_turn(
                    active_turn,
                    reason="disconnect",
                    emit_event=False,
                )
            quota_guard.settle(locals().get("voice_reservation_id"))

    @app.post(
        "/v1/serving/jobs",
        status_code=202,
        response_model=AsyncJobEnqueueResponse,
        responses={
            401: _problem_openapi_response("Não autorizado"),
            409: _problem_openapi_response("Conflito de idempotência com payload divergente"),
            422: _problem_openapi_response("Payload inválido"),
            429: _problem_openapi_response("Limite de taxa ou cota excedido"),
            503: _problem_openapi_response("Fila ou autenticação indisponível"),
        },
    )
    async def enqueue_job(
        job_request: AsyncInferenceJobRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key", max_length=128),
    ) -> Any:
        _enforce_auth(authorization)
        header_key = (idempotency_key or "").strip() or None
        body_key = (job_request.idempotency_key or "").strip() or None
        if header_key is not None and body_key is not None and header_key != body_key:
            raise IdempotencyConflictError(
                detail="Cabeçalho Idempotency-Key diverge de idempotency_key no corpo da requisição."
            )
        resolved_key = header_key or body_key

        effective_max_ctx, budget_error = _validate_inference_budget(
            job_request.request, route="/v1/serving/jobs"
        )
        if budget_error is not None:
            err_code, err_detail = budget_error
            return _problem_response(
                status_code=422,
                error_code=err_code,
                detail=err_detail,
                instance=request.url.path,
            )

        decision, reservation_id = quota_guard.reserve_job(
            job_request.request.tenant_id,
            job_request.request.effective_prompt_text(),
            job_request.request.max_tokens,
        )
        if not decision.allowed:
            return _quota_rejection_response(decision, instance=request.url.path)

        job_updates: dict[str, Any] = {}
        if decision.effective_max_tokens < job_request.request.max_tokens:
            job_updates["max_tokens"] = decision.effective_max_tokens
        if effective_max_ctx < job_request.request.max_context_tokens:
            job_updates["max_context_tokens"] = effective_max_ctx
        effective_req = (
            job_request.request.model_copy(update=job_updates)
            if job_updates
            else job_request.request
        )
        effective_job_request = job_request.model_copy(
            update={"request": effective_req, "idempotency_key": resolved_key}
        )

        try:
            record = await active_queue.enqueue(effective_job_request)
        except IdempotencyConflictError:
            quota_guard.settle(reservation_id, refund_all=True)
            raise
        except QueueUnavailableError as exc:
            quota_guard.settle(reservation_id, refund_all=True)
            metrics.inc_upstream_error(backend="redis", error_code=exc.error_code)
            log_event(
                "queue_error",
                level="ERROR",
                route="/v1/serving/jobs",
                error_code=exc.error_code,
                status_code=exc.http_status,
            )
            return _problem_response(
                status_code=exc.http_status,
                error_code=exc.error_code,
                detail=exc.detail,
                instance=request.url.path,
            )

        metrics.inc_queue_enqueued(
            queue_name=record.queue_name,
            backend=record.backend.value,
        )
        log_event(
            "job_enqueued",
            route="/v1/serving/jobs",
            status_code=202,
            job_id=record.job_id,
            queue_name=record.queue_name,
            backend=record.backend.value,
        )

        if run_background_worker and isinstance(active_queue, InMemoryJobQueue):
            if record.status is not JobStatus.QUEUED or record.job_id in started_job_ids:
                quota_guard.settle(reservation_id, refund_all=True)
            else:
                started_job_ids.add(record.job_id)
                task = asyncio.create_task(
                    _run_job_worker(record.job_id, effective_req, reservation_id)
                )
                background_tasks.add(task)
                task.add_done_callback(background_tasks.discard)

        return AsyncJobEnqueueResponse(
            job_id=record.job_id,
            queue_name=record.queue_name,
            status=record.status,
            celery_task_id=record.celery_task_id,
        )

    _job_cache_openapi_headers: dict[str, Any] = {
        "Cache-Control": {
            "description": "Política de cache HTTP (`private, no-cache` enquanto ativo; `private, max-age=60, immutable` em estado terminal)",
            "schema": {"type": "string"},
        },
        "ETag": {
            "description": "ETag forte entre aspas baseado no SHA-256 da serialização canônica do AsyncJobRecord",
            "schema": {"type": "string"},
        },
        "Vary": {
            "description": "Cabeçalhos de autenticação e isolamento de tenant que variam a representação (`Authorization, X-Tenant-Id`)",
            "schema": {"type": "string", "const": _VARY_JOB_STATUS},
        },
    }

    @app.get(
        "/v1/serving/jobs/{job_id}",
        response_model=AsyncJobRecord,
        responses={
            200: {"headers": _job_cache_openapi_headers},
            304: {
                "description": "Not Modified",
                "headers": _job_cache_openapi_headers,
            },
            401: _problem_openapi_response("Não autorizado"),
            403: _problem_openapi_response("Cabeçalho X-Tenant-Id obrigatório ausente"),
            404: _problem_openapi_response("Job não encontrado"),
            422: _problem_openapi_response("Parâmetros inválidos"),
            429: _problem_openapi_response("Limite de taxa excedido"),
            503: _problem_openapi_response("Fila ou autenticação indisponível"),
        },
    )
    async def get_job_status(
        job_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
        x_tenant_id: str | None = Header(default=None, alias="X-Tenant-Id"),
        if_none_match: str | None = Header(default=None, alias="If-None-Match"),
    ) -> Any:
        _enforce_auth(authorization)
        tenant_id = (x_tenant_id or "").strip()
        if not tenant_id:
            raise ServingGatewayError(
                error_code="missing_tenant_id",
                detail="Cabeçalho X-Tenant-Id obrigatório para consultar o job.",
                http_status=403,
            )
        rate_decision = quota_guard.check_request_rate(tenant_id)
        if not rate_decision.allowed:
            return _quota_rejection_response(rate_decision, instance=request.url.path)
        try:
            record = await active_queue.get(job_id)
        except QueueUnavailableError as exc:
            metrics.inc_upstream_error(backend="redis", error_code=exc.error_code)
            log_event(
                "queue_error",
                level="ERROR",
                route="/v1/serving/jobs/{job_id}",
                job_id=job_id,
                error_code=exc.error_code,
                status_code=exc.http_status,
            )
            return _problem_response(
                status_code=exc.http_status,
                error_code=exc.error_code,
                detail=exc.detail,
                instance=request.url.path,
            )
        if record is None or not hmac.compare_digest(record.tenant_id, tenant_id):
            raise ServingGatewayError(
                error_code="job_not_found",
                detail="Job não encontrado.",
                http_status=404,
            )
        payload_bytes = _jcs_canonical_bytes(record.model_dump(mode="json"))
        etag = _compute_strong_etag(payload_bytes)
        cache_control = (
            _CACHE_CONTROL_JOB_TERMINAL
            if record.status in _TERMINAL_JOB_STATUSES
            else _CACHE_CONTROL_JOB_ACTIVE
        )
        cache_headers = {
            "ETag": etag,
            "Cache-Control": cache_control,
            "Vary": _VARY_JOB_STATUS,
        }
        raw_if_none_match_values = request.headers.getlist("if-none-match")
        effective_if_none_match = (
            ", ".join(raw_if_none_match_values) if raw_if_none_match_values else if_none_match
        )
        if _if_none_match_matches(effective_if_none_match, etag):
            return Response(status_code=304, headers=cache_headers)
        return JSONResponse(
            status_code=200,
            content=_loads_strict_json(payload_bytes),
            headers=cache_headers,
        )

    @app.post(
        "/v1/serving/vision/extract",
        response_model=VisionExtractResponse,
        responses={
            401: _problem_openapi_response("Não autorizado"),
            413: _problem_openapi_response("Payload de imagem excede limite"),
            422: _problem_openapi_response("Payload visual inválido"),
            429: _problem_openapi_response("Limite de taxa excedido"),
            503: _problem_openapi_response("Backend visual ou autenticação indisponível"),
        },
    )
    async def extract_vision_document(
        payload: VisionExtractRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> Any:
        _enforce_auth(authorization)
        rate_decision = quota_guard.check_request_rate(payload.tenant_id)
        if not rate_decision.allowed:
            return _quota_rejection_response(rate_decision, instance=request.url.path)
        started = time.perf_counter()

        try:
            raw_bytes, cleaned_b64, width, height, image_sha256 = (
                _decode_and_validate_vision_payload(payload, cfg)
            )
        except VisionPayloadError as exc:
            return _problem_response(
                status_code=exc.http_status,
                error_code=exc.error_code,
                detail=exc.detail,
                instance=request.url.path,
            )

        try:
            extracted_text, regions = await proxy.extract_vision(
                payload,
                image_base64=cleaned_b64,
                image_sha256=image_sha256,
            )
        except UpstreamServingError as exc:
            metrics.inc_upstream_error(
                backend=payload.backend.value,
                error_code=exc.error_code,
            )
            log_event(
                "upstream_error",
                level="ERROR",
                route="/v1/serving/vision/extract",
                backend=payload.backend.value,
                error_code=exc.error_code,
                status_code=exc.http_status,
            )
            return _problem_response(
                status_code=exc.http_status,
                error_code=exc.error_code,
                detail=exc.detail,
                instance=request.url.path,
            )

        record_digest, signature, signature_alg = _seal_vision_result(
            tenant_id=payload.tenant_id,
            model=payload.model,
            backend=payload.backend,
            mime_type=payload.mime_type,
            image_sha256=image_sha256,
            width=width,
            height=height,
            extracted_text=extracted_text,
            regions=regions,
            signing_key=cfg.vision_signing_key,
        )
        document_result = GroundedDocumentResult(
            tenant_id=payload.tenant_id,
            model=payload.model,
            backend=payload.backend,
            mime_type=payload.mime_type,
            image_sha256=image_sha256,
            width=width,
            height=height,
            payload_bytes=len(raw_bytes),
            extracted_text=extracted_text,
            regions=regions,
            record_digest=record_digest,
            signature=signature,
            signature_alg=signature_alg,
        )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        return VisionExtractResponse(
            result=document_result,
            fail_closed=True,
            latency_ms=latency_ms,
        )

    return app
