"""Contrato fechado e verificador autônomo de reprodução externa (O-05).

Módulo standalone desenhado para fechar a lacuna ``O-05`` da Checklist AGI Verificável
(48 itens): permite que um terceiro independente reproduza e valide artefatos
publicados usando apenas o bundle JSON publicado, a chave pública do produtor e
(opcionalmente) o diretório de artefatos, **sem importar código de modelo ou runtime**
(como ``arkhe_runtime``, ``cognition``, ``torch``, ``jax`` ou pacotes internos).

Invariantes normativos (*fail-closed*):
- Esquema fechado (``additionalProperties: false``) em todos os objetos do bundle e do
  relatório;
- Desserialização JSON estrita (rejeita ``NaN``, ``Infinity``, ``-Infinity``, chaves
  duplicadas, colisões NFC e UTF-8 inválido);
- Canonicalização determinística RFC 8785 (JCS) + SHA-256 sobre o payload;
- Autenticidade criptográfica Ed25519 com separação de domínio explícita;
- Separação estrita produtor/verificador ``V-02`` (``verifier_id != producer_id``);
- Reprodução determinística de checksums de artefatos e digests de veredictos;
- Zero nós ``assert`` em código de produção (ativo integralmente sob ``python3 -O``).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import math
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

    _CRYPTO_AVAILABLE = True
except (
    ImportError
):  # pragma: no cover - fallback fail-closed quando cryptography não está instalado
    InvalidSignature = Exception  # type: ignore[assignment,misc]
    serialization = None  # type: ignore[assignment]
    Ed25519PrivateKey = None  # type: ignore[assignment,misc]
    Ed25519PublicKey = None  # type: ignore[assignment,misc]
    _CRYPTO_AVAILABLE = False

O05_BUNDLE_SCHEMA_VERSION = "usf.o05-external-reproduction-bundle.v1"
O05_REPORT_SCHEMA_VERSION = "usf.o05-external-reproduction-report.v1"
O05_SIGNATURE_ALGORITHM_ED25519 = "Ed25519"
O05_SIGNATURE_DOMAIN_SEP = b"ARKHE-O05-EXTERNAL-REPRODUCTION-V1\x00"

JSON_SAFE_INT_MAX = (1 << 53) - 1

if __package__:
    from .contracts import is_strict_lower_hex, is_strict_sha256_digest
else:  # pragma: no cover - execução standalone isolada sem importar usf_mvp em sys.modules
    _HEX_LOWER_CHARS = frozenset("0123456789abcdef")

    def is_strict_lower_hex(value: Any, *, length: int | None = None) -> bool:
        if not isinstance(value, str) or not value:
            return False
        if length is not None and len(value) != length:
            return False
        return all(ch in _HEX_LOWER_CHARS for ch in value)

    def is_strict_sha256_digest(value: Any, *, reject_uniform: bool = True) -> bool:
        if not isinstance(value, str) or not value.startswith("sha256:"):
            return False
        hex_part = value[7:]
        if not is_strict_lower_hex(hex_part, length=64):
            return False
        return not (reject_uniform and len(set(hex_part)) == 1)


FORBIDDEN_RUNTIME_MODULE_PREFIXES: tuple[str, ...] = (
    "arkhe_runtime",
    "cognition",
    "arkhe_native",
    "arkhe_attestation",
    "arkhe_validators",
    "torch",
    "jax",
)

ALLOWED_BUNDLE_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "payload",
        "payload_jcs_digest",
        "signature_algorithm",
        "signature_b64",
        "producer_public_key_id",
    }
)

ALLOWED_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "bundle_id",
        "producer_id",
        "created_at_utc",
        "artifacts",
        "verdicts",
    }
)

ALLOWED_ARTIFACT_KEYS: frozenset[str] = frozenset(
    {
        "artifact_id",
        "relative_path",
        "sha256",
        "size_bytes",
    }
)

ALLOWED_VERDICT_KEYS: frozenset[str] = frozenset(
    {
        "claim_id",
        "outcome",
        "artifact_ids",
        "verdict_jcs_digest",
    }
)

ALLOWED_REPORT_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "status",
        "failure_code",
        "reason",
        "bundle_id",
        "producer_id",
        "verifier_id",
        "payload_jcs_digest",
        "verified_artifacts_count",
        "verified_verdicts_count",
        "disk_artifacts_checked",
        "reproduced_verdicts",
        "report_jcs_digest",
    }
)


class VerificationStatus(str, Enum):
    """Status normativo do relatório de reprodução independente externa (O-05)."""

    VERIFIED = "VERIFIED"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"


class VerdictOutcome(str, Enum):
    """Resultado determinístico fechado de um veredicto publicado no bundle."""

    PASS = "PASS"
    FAIL = "FAIL"
    HOLD = "HOLD"


class O05FailureCode(str, Enum):
    """Códigos determinísticos de falha fechada do verificador O-05."""

    STRICT_JSON_ERROR = "O05_STRICT_JSON_ERROR"
    CLOSED_SCHEMA_VIOLATION = "O05_CLOSED_SCHEMA_VIOLATION"
    NON_FINITE_NUMBER = "O05_NON_FINITE_NUMBER"
    V02_SEPARATION_VIOLATION = "O05_V02_SEPARATION_VIOLATION"
    PUBLIC_KEY_INVALID = "O05_PUBLIC_KEY_INVALID"
    SIGNATURE_INVALID = "O05_SIGNATURE_INVALID"
    PAYLOAD_DIGEST_MISMATCH = "O05_PAYLOAD_DIGEST_MISMATCH"
    ARTIFACT_INTEGRITY_FAILURE = "O05_ARTIFACT_INTEGRITY_FAILURE"
    ARTIFACT_PATH_UNSAFE = "O05_ARTIFACT_PATH_UNSAFE"
    VERDICT_REPRODUCTION_MISMATCH = "O05_VERDICT_REPRODUCTION_MISMATCH"
    CRYPTO_BACKEND_UNAVAILABLE = "O05_CRYPTO_BACKEND_UNAVAILABLE"
    INPUT_IO_ERROR = "O05_INPUT_IO_ERROR"


class ExternalReproductionError(Exception):
    """Erro estruturado *fail-closed* emitido pelo verificador O-05."""

    def __init__(
        self,
        failure_code: O05FailureCode,
        message: str,
        *,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.failure_code = failure_code
        self.message = message
        self.details: dict[str, Any] = dict(details) if details is not None else {}


@dataclass(frozen=True)
class PublishedArtifactRecord:
    """Registro fechado e imutável de um artefato publicado no bundle O-05."""

    artifact_id: str
    relative_path: str
    sha256: str
    size_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "relative_path": self.relative_path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class DeterministicVerdictRecord:
    """Registro fechado e imutável de um veredicto determinístico reproduzível."""

    claim_id: str
    outcome: VerdictOutcome
    artifact_ids: tuple[str, ...]
    verdict_jcs_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "outcome": self.outcome.value,
            "artifact_ids": list(self.artifact_ids),
            "verdict_jcs_digest": self.verdict_jcs_digest,
        }


@dataclass(frozen=True)
class ReproductionPayload:
    """Payload canônico assinado pelo produtor no bundle de reprodução O-05."""

    bundle_id: str
    producer_id: str
    created_at_utc: str
    artifacts: tuple[PublishedArtifactRecord, ...]
    verdicts: tuple[DeterministicVerdictRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "producer_id": self.producer_id,
            "created_at_utc": self.created_at_utc,
            "artifacts": [artifact.to_dict() for artifact in self.artifacts],
            "verdicts": [verdict.to_dict() for verdict in self.verdicts],
        }


@dataclass(frozen=True)
class PublishedReproductionBundle:
    """Envelope fechado de artefatos publicados e assinatura Ed25519 (O-05)."""

    schema_version: str
    payload: ReproductionPayload
    payload_jcs_digest: str
    signature_algorithm: str
    signature_b64: str
    producer_public_key_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "payload": self.payload.to_dict(),
            "payload_jcs_digest": self.payload_jcs_digest,
            "signature_algorithm": self.signature_algorithm,
            "signature_b64": self.signature_b64,
            "producer_public_key_id": self.producer_public_key_id,
        }


@dataclass(frozen=True)
class ExternalReproductionReport:
    """Relatório fechado e imutável emitido pelo verificador independente O-05."""

    schema_version: str
    status: VerificationStatus
    failure_code: str | None
    reason: str
    bundle_id: str | None
    producer_id: str | None
    verifier_id: str
    payload_jcs_digest: str | None
    verified_artifacts_count: int
    verified_verdicts_count: int
    disk_artifacts_checked: bool
    reproduced_verdicts: tuple[dict[str, Any], ...]
    report_jcs_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "status": self.status.value,
            "failure_code": self.failure_code,
            "reason": self.reason,
            "bundle_id": self.bundle_id,
            "producer_id": self.producer_id,
            "verifier_id": self.verifier_id,
            "payload_jcs_digest": self.payload_jcs_digest,
            "verified_artifacts_count": self.verified_artifacts_count,
            "verified_verdicts_count": self.verified_verdicts_count,
            "disk_artifacts_checked": self.disk_artifacts_checked,
            "reproduced_verdicts": [dict(v) for v in self.reproduced_verdicts],
            "report_jcs_digest": self.report_jcs_digest,
        }

    def to_o05_reproduction_bundle_dict(self, independent_runs: int = 1) -> dict[str, Any]:
        """Serializa o relatório O-05 no formato fechado ``AuditProofBundleV1.o05_reproduction``."""
        if not _is_strict_int(independent_runs) or independent_runs < 0:
            raise ExternalReproductionError(
                O05FailureCode.CLOSED_SCHEMA_VIOLATION,
                "independent_runs deve ser inteiro >= 0.",
            )
        is_verified = (
            self.status == VerificationStatus.VERIFIED
            and independent_runs >= 1
            and self.payload_jcs_digest is not None
        )
        artifact_digest = (
            self.payload_jcs_digest
            if self.payload_jcs_digest is not None
            else self.report_jcs_digest
        )
        return {
            "independent_runs": independent_runs,
            "verified": is_verified,
            "artifact_digest": artifact_digest,
        }


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_strict_utf8_and_finiteness(value: Any, path: str = "$") -> None:
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ExternalReproductionError(
                O05FailureCode.STRICT_JSON_ERROR,
                f"String inválida em UTF-8 estrito em {path}.",
            ) from exc
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ExternalReproductionError(
                O05FailureCode.NON_FINITE_NUMBER,
                f"Número não finito ({value!r}) proibido em {path}.",
            )
    elif isinstance(value, list | tuple):
        for idx, item in enumerate(value):
            _validate_strict_utf8_and_finiteness(item, f"{path}[{idx}]")
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ExternalReproductionError(
                    O05FailureCode.STRICT_JSON_ERROR,
                    f"Chave de objeto deve ser string em {path}.",
                )
            _validate_strict_utf8_and_finiteness(key, f"{path}.<key>")
            _validate_strict_utf8_and_finiteness(item, f"{path}.{key}")


def strict_json_loads(raw: str) -> Any:
    """Desserializa JSON em modo estrito (sem NaN/Infinity, duplicatas ou UTF-8 inválido)."""
    if not isinstance(raw, str):
        raise ExternalReproductionError(
            O05FailureCode.STRICT_JSON_ERROR,
            f"Entrada JSON estrita deve ser str, obtido {type(raw).__name__}.",
        )
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ExternalReproductionError(
            O05FailureCode.STRICT_JSON_ERROR,
            "Entrada JSON inválida em UTF-8 estrito (surrogate proibido).",
        ) from exc

    def _reject_non_finite_constant(token: str) -> Any:
        raise ExternalReproductionError(
            O05FailureCode.NON_FINITE_NUMBER,
            f"Constante JSON não finita proibida: {token!r}.",
        )

    def _parse_strict_finite_float(token: str) -> float:
        val = float(token)
        if not math.isfinite(val):
            raise ExternalReproductionError(
                O05FailureCode.NON_FINITE_NUMBER,
                f"Literal numérico JSON não finito (overflow IEEE-754) proibido: {token!r}.",
            )
        return val

    def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        seen_raw_keys: set[str] = set()
        for key, value in pairs:
            normalized_key = unicodedata.normalize("NFC", key)
            if key in seen_raw_keys:
                raise ExternalReproductionError(
                    O05FailureCode.STRICT_JSON_ERROR,
                    f"Chave JSON duplicada proibida: {key!r}.",
                )
            if normalized_key in result:
                raise ExternalReproductionError(
                    O05FailureCode.STRICT_JSON_ERROR,
                    f"Colisão de chaves JSON após normalização NFC proibida: {normalized_key!r}.",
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
    except ExternalReproductionError:
        raise
    except json.JSONDecodeError as exc:
        raise ExternalReproductionError(
            O05FailureCode.STRICT_JSON_ERROR,
            f"JSON inválido rejeitado em modo fail-closed: {exc}",
        ) from exc

    _validate_strict_utf8_and_finiteness(parsed)
    return parsed


def _jcs_escape_string(text: str) -> str:
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ExternalReproductionError(
            O05FailureCode.STRICT_JSON_ERROR,
            "String inválida em UTF-8 estrito durante serialização JCS.",
        ) from exc

    out: list[str] = ['"']
    for ch in text:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_code_units(text: str) -> tuple[int, ...]:
    raw = text.encode("utf-16-be")
    return tuple((raw[i] << 8) | raw[i + 1] for i in range(0, len(raw), 2))


def _render_jcs_node(obj: Any, path: str = "$") -> str:
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if _is_strict_int(obj):
        if not (-JSON_SAFE_INT_MAX <= obj <= JSON_SAFE_INT_MAX):
            raise ExternalReproductionError(
                O05FailureCode.NON_FINITE_NUMBER,
                f"Inteiro {obj} fora do intervalo seguro IEEE-754 ±(2^53 - 1) em {path}.",
            )
        return str(obj)
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ExternalReproductionError(
                O05FailureCode.NON_FINITE_NUMBER,
                f"Float não finito ({obj!r}) proibido na serialização JCS em {path}.",
            )
        if obj == 0.0:
            return "0"
        if obj.is_integer() and -JSON_SAFE_INT_MAX <= obj <= JSON_SAFE_INT_MAX:
            return str(int(obj))
        return json.dumps(obj, allow_nan=False)
    if isinstance(obj, str):
        return _jcs_escape_string(obj)
    if isinstance(obj, list | tuple):
        inner = ",".join(_render_jcs_node(item, f"{path}[{i}]") for i, item in enumerate(obj))
        return f"[{inner}]"
    if isinstance(obj, Mapping):
        items: list[tuple[tuple[int, ...], str, Any]] = []
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ExternalReproductionError(
                    O05FailureCode.STRICT_JSON_ERROR,
                    f"Chave de objeto JCS deve ser string em {path}.",
                )
            items.append((_utf16_code_units(k), k, v))
        items.sort(key=lambda entry: entry[0])
        rendered = [
            f"{_jcs_escape_string(k)}:{_render_jcs_node(v, f'{path}.{k}')}" for _, k, v in items
        ]
        return "{" + ",".join(rendered) + "}"
    raise ExternalReproductionError(
        O05FailureCode.STRICT_JSON_ERROR,
        f"Tipo não suportado em RFC 8785 JCS ({type(obj).__name__}) em {path}.",
    )


def serialize_rfc8785_jcs(obj: Any) -> bytes:
    """Serializa uma estrutura JSON validada para bytes UTF-8 canônicos RFC 8785 (JCS)."""
    return _render_jcs_node(obj, "$").encode("utf-8")


def canonical_jcs_digest(obj: Any) -> str:
    """Calcula ``sha256:<hex>`` sobre a representação canônica RFC 8785 (JCS)."""
    return "sha256:" + hashlib.sha256(serialize_rfc8785_jcs(obj)).hexdigest()


def compute_verdict_digest(
    claim_id: str,
    outcome: VerdictOutcome | str,
    artifact_checksums: Mapping[str, str],
) -> str:
    """Calcula o digest determinístico JCS+SHA-256 de um veredicto a partir dos artefatos."""
    resolved_outcome = outcome.value if isinstance(outcome, VerdictOutcome) else str(outcome)
    if resolved_outcome not in {item.value for item in VerdictOutcome}:
        raise ExternalReproductionError(
            O05FailureCode.CLOSED_SCHEMA_VIOLATION,
            f"Outcome de veredicto inválido: {resolved_outcome!r}.",
        )
    if not isinstance(claim_id, str) or not claim_id.strip():
        raise ExternalReproductionError(
            O05FailureCode.CLOSED_SCHEMA_VIOLATION,
            "claim_id do veredicto deve ser string não vazia.",
        )
    canonical_input = {
        "claim_id": claim_id,
        "outcome": resolved_outcome,
        "artifact_checksums": {str(k): str(v) for k, v in sorted(artifact_checksums.items())},
    }
    return canonical_jcs_digest(canonical_input)


def _require_crypto_backend() -> None:
    if not _CRYPTO_AVAILABLE or Ed25519PublicKey is None or Ed25519PrivateKey is None:
        raise ExternalReproductionError(
            O05FailureCode.CRYPTO_BACKEND_UNAVAILABLE,
            "Primitiva criptográfica Ed25519 indisponível no ambiente (pacote 'cryptography' ausente).",
        )


def _load_ed25519_public_key(public_key: str | bytes) -> Any:
    _require_crypto_backend()
    if isinstance(public_key, bytes):
        raw_bytes = public_key.strip()
        if not raw_bytes:
            raise ExternalReproductionError(
                O05FailureCode.PUBLIC_KEY_INVALID,
                "Chave pública Ed25519 vazia.",
            )
        if b"-----BEGIN" in raw_bytes:
            try:
                loaded = serialization.load_pem_public_key(raw_bytes)
            except Exception as exc:
                raise ExternalReproductionError(
                    O05FailureCode.PUBLIC_KEY_INVALID,
                    f"Chave pública PEM inválida: {exc}",
                ) from exc
            if not isinstance(loaded, Ed25519PublicKey):
                raise ExternalReproductionError(
                    O05FailureCode.PUBLIC_KEY_INVALID,
                    "Chave pública PEM não é Ed25519.",
                )
            return loaded
        if len(public_key) == 32:
            try:
                return Ed25519PublicKey.from_public_bytes(public_key)
            except Exception as exc:
                raise ExternalReproductionError(
                    O05FailureCode.PUBLIC_KEY_INVALID,
                    f"Bytes de chave pública Ed25519 inválidos: {exc}",
                ) from exc
        try:
            public_key_text = raw_bytes.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ExternalReproductionError(
                O05FailureCode.PUBLIC_KEY_INVALID,
                "Chave pública em bytes deve ter exatamente 32 bytes ou ser PEM/hex/base64 ASCII.",
            ) from exc
    elif isinstance(public_key, str):
        public_key_text = public_key.strip()
    else:
        raise ExternalReproductionError(
            O05FailureCode.PUBLIC_KEY_INVALID,
            f"Tipo de chave pública não suportado: {type(public_key).__name__}.",
        )

    if not public_key_text:
        raise ExternalReproductionError(
            O05FailureCode.PUBLIC_KEY_INVALID,
            "Chave pública Ed25519 ausente ou vazia.",
        )

    if "-----BEGIN" in public_key_text:
        try:
            loaded = serialization.load_pem_public_key(public_key_text.encode("ascii"))
        except Exception as exc:
            raise ExternalReproductionError(
                O05FailureCode.PUBLIC_KEY_INVALID,
                f"Chave pública PEM inválida: {exc}",
            ) from exc
        if not isinstance(loaded, Ed25519PublicKey):
            raise ExternalReproductionError(
                O05FailureCode.PUBLIC_KEY_INVALID,
                "Chave pública PEM não é Ed25519.",
            )
        return loaded

    if re.fullmatch(r"[0-9a-fA-F]{64}", public_key_text):
        key_bytes = bytes.fromhex(public_key_text)
        try:
            return Ed25519PublicKey.from_public_bytes(key_bytes)
        except Exception as exc:
            raise ExternalReproductionError(
                O05FailureCode.PUBLIC_KEY_INVALID,
                f"Chave pública hex Ed25519 inválida: {exc}",
            ) from exc

    padded = public_key_text + "=" * (-len(public_key_text) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(padded.encode("ascii"))
        except (binascii.Error, ValueError, UnicodeEncodeError):
            continue
        if len(decoded) == 32:
            try:
                return Ed25519PublicKey.from_public_bytes(decoded)
            except Exception as exc:
                raise ExternalReproductionError(
                    O05FailureCode.PUBLIC_KEY_INVALID,
                    f"Chave pública base64 Ed25519 inválida: {exc}",
                ) from exc

    raise ExternalReproductionError(
        O05FailureCode.PUBLIC_KEY_INVALID,
        "Formato de chave pública Ed25519 inválido (esperado PEM, 64 hex ou base64 de 32 bytes).",
    )


def _check_closed_keys(
    obj: Mapping[str, Any],
    allowed: frozenset[str],
    context_label: str,
) -> None:
    keys = set(obj.keys())
    extra = sorted(keys - allowed)
    if extra:
        raise ExternalReproductionError(
            O05FailureCode.CLOSED_SCHEMA_VIOLATION,
            f"Violação de esquema fechado (additionalProperties: false) em {context_label}: "
            f"chaves extras proibidas {extra}.",
            details={"context": context_label, "extra_keys": extra},
        )
    missing = sorted(allowed - keys)
    if missing:
        raise ExternalReproductionError(
            O05FailureCode.CLOSED_SCHEMA_VIOLATION,
            f"Violação de esquema fechado em {context_label}: chaves obrigatórias ausentes {missing}.",
            details={"context": context_label, "missing_keys": missing},
        )


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ExternalReproductionError(
            O05FailureCode.CLOSED_SCHEMA_VIOLATION,
            f"Campo obrigatório '{field_name}' deve ser string não vazia.",
        )
    return value


def _validate_safe_relative_path(relative_path: str) -> Path:
    if (
        not isinstance(relative_path, str)
        or not relative_path.strip()
        or "\x00" in relative_path
        or "\\" in relative_path
        or ":" in relative_path
        or relative_path.startswith("/")
    ):
        raise ExternalReproductionError(
            O05FailureCode.ARTIFACT_PATH_UNSAFE,
            f"Caminho relativo de artefato inseguro rejeitado: {relative_path!r}.",
        )
    rel = Path(relative_path)
    if rel.is_absolute() or not rel.parts:
        raise ExternalReproductionError(
            O05FailureCode.ARTIFACT_PATH_UNSAFE,
            f"Caminho absoluto ou vazio de artefato rejeitado: {relative_path!r}.",
        )
    for part in rel.parts:
        if part in ("", ".", ".."):
            raise ExternalReproductionError(
                O05FailureCode.ARTIFACT_PATH_UNSAFE,
                f"Segmento de path traversal proibido no artefato: {relative_path!r}.",
            )
    return rel


def build_signed_reproduction_bundle(
    *,
    bundle_id: str,
    producer_id: str,
    created_at_utc: str,
    artifacts: Sequence[PublishedArtifactRecord],
    verdicts: Sequence[tuple[str, VerdictOutcome | str, Sequence[str]]],
    private_key_bytes: bytes,
    producer_public_key_id: str,
) -> dict[str, Any]:
    """Constrói e assina (Ed25519) um bundle fechado O-05 pronto para publicação externa."""
    _require_crypto_backend()
    _require_non_empty_str(bundle_id, "bundle_id")
    _require_non_empty_str(producer_id, "producer_id")
    _require_non_empty_str(created_at_utc, "created_at_utc")
    _require_non_empty_str(producer_public_key_id, "producer_public_key_id")

    if not artifacts:
        raise ExternalReproductionError(
            O05FailureCode.CLOSED_SCHEMA_VIOLATION,
            "Bundle O-05 exige ao menos um artefato publicado.",
        )
    if not verdicts:
        raise ExternalReproductionError(
            O05FailureCode.CLOSED_SCHEMA_VIOLATION,
            "Bundle O-05 exige ao menos um veredicto determinístico.",
        )
    if not isinstance(private_key_bytes, bytes) or len(private_key_bytes) != 32:
        raise ExternalReproductionError(
            O05FailureCode.PUBLIC_KEY_INVALID,
            "private_key_bytes deve conter exatamente 32 bytes brutos Ed25519.",
        )

    artifacts_by_id: dict[str, PublishedArtifactRecord] = {}
    for artifact in artifacts:
        if artifact.artifact_id in artifacts_by_id:
            raise ExternalReproductionError(
                O05FailureCode.CLOSED_SCHEMA_VIOLATION,
                f"artifact_id duplicado no bundle: {artifact.artifact_id!r}.",
            )
        artifacts_by_id[artifact.artifact_id] = artifact

    verdict_records: list[DeterministicVerdictRecord] = []
    for claim_id, outcome_raw, artifact_ids in verdicts:
        outcome = (
            outcome_raw
            if isinstance(outcome_raw, VerdictOutcome)
            else VerdictOutcome(str(outcome_raw))
        )
        aid_tuple = tuple(str(aid) for aid in artifact_ids)
        if not aid_tuple:
            raise ExternalReproductionError(
                O05FailureCode.CLOSED_SCHEMA_VIOLATION,
                f"Veredicto {claim_id!r} deve referenciar ao menos um artifact_id.",
            )
        checksums: dict[str, str] = {}
        for aid in aid_tuple:
            if aid not in artifacts_by_id:
                raise ExternalReproductionError(
                    O05FailureCode.VERDICT_REPRODUCTION_MISMATCH,
                    f"Veredicto {claim_id!r} referencia artefato inexistente: {aid!r}.",
                )
            checksums[aid] = artifacts_by_id[aid].sha256
        verdict_digest = compute_verdict_digest(claim_id, outcome, checksums)
        verdict_records.append(
            DeterministicVerdictRecord(
                claim_id=claim_id,
                outcome=outcome,
                artifact_ids=aid_tuple,
                verdict_jcs_digest=verdict_digest,
            )
        )

    payload = ReproductionPayload(
        bundle_id=bundle_id,
        producer_id=producer_id,
        created_at_utc=created_at_utc,
        artifacts=tuple(artifacts),
        verdicts=tuple(verdict_records),
    )
    payload_dict = payload.to_dict()
    payload_jcs_bytes = serialize_rfc8785_jcs(payload_dict)
    payload_digest = "sha256:" + hashlib.sha256(payload_jcs_bytes).hexdigest()

    private_key = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    signature = private_key.sign(O05_SIGNATURE_DOMAIN_SEP + payload_jcs_bytes)
    signature_b64 = base64.b64encode(signature).decode("ascii")

    bundle = PublishedReproductionBundle(
        schema_version=O05_BUNDLE_SCHEMA_VERSION,
        payload=payload,
        payload_jcs_digest=payload_digest,
        signature_algorithm=O05_SIGNATURE_ALGORITHM_ED25519,
        signature_b64=signature_b64,
        producer_public_key_id=producer_public_key_id,
    )
    return bundle.to_dict()


def _build_report(
    *,
    status: VerificationStatus,
    failure_code: str | None,
    reason: str,
    bundle_id: str | None,
    producer_id: str | None,
    verifier_id: str,
    payload_jcs_digest: str | None,
    verified_artifacts_count: int,
    verified_verdicts_count: int,
    disk_artifacts_checked: bool,
    reproduced_verdicts: Sequence[dict[str, Any]],
) -> ExternalReproductionReport:
    verdicts_tuple = tuple(dict(item) for item in reproduced_verdicts)
    body = {
        "schema_version": O05_REPORT_SCHEMA_VERSION,
        "status": status.value,
        "failure_code": failure_code,
        "reason": reason,
        "bundle_id": bundle_id,
        "producer_id": producer_id,
        "verifier_id": verifier_id,
        "payload_jcs_digest": payload_jcs_digest,
        "verified_artifacts_count": verified_artifacts_count,
        "verified_verdicts_count": verified_verdicts_count,
        "disk_artifacts_checked": disk_artifacts_checked,
        "reproduced_verdicts": [dict(item) for item in verdicts_tuple],
    }
    report_digest = canonical_jcs_digest(body)
    return ExternalReproductionReport(
        schema_version=O05_REPORT_SCHEMA_VERSION,
        status=status,
        failure_code=failure_code,
        reason=reason,
        bundle_id=bundle_id,
        producer_id=producer_id,
        verifier_id=verifier_id,
        payload_jcs_digest=payload_jcs_digest,
        verified_artifacts_count=verified_artifacts_count,
        verified_verdicts_count=verified_verdicts_count,
        disk_artifacts_checked=disk_artifacts_checked,
        reproduced_verdicts=verdicts_tuple,
        report_jcs_digest=report_digest,
    )


def _parse_and_validate_bundle(
    raw_bundle: str | Mapping[str, Any],
) -> tuple[PublishedReproductionBundle, dict[str, Any]]:
    if isinstance(raw_bundle, str):
        parsed = strict_json_loads(raw_bundle)
    elif isinstance(raw_bundle, Mapping):
        _validate_strict_utf8_and_finiteness(raw_bundle, "$")
        parsed = dict(raw_bundle)
    else:
        raise ExternalReproductionError(
            O05FailureCode.STRICT_JSON_ERROR,
            f"Bundle O-05 deve ser str JSON ou Mapping, obtido {type(raw_bundle).__name__}.",
        )

    if not isinstance(parsed, Mapping):
        raise ExternalReproductionError(
            O05FailureCode.CLOSED_SCHEMA_VIOLATION,
            "Raiz do bundle O-05 deve ser um objeto JSON.",
        )

    _check_closed_keys(parsed, ALLOWED_BUNDLE_KEYS, "PublishedReproductionBundle")

    schema_version = _require_non_empty_str(parsed["schema_version"], "schema_version")
    if schema_version != O05_BUNDLE_SCHEMA_VERSION:
        raise ExternalReproductionError(
            O05FailureCode.CLOSED_SCHEMA_VIOLATION,
            f"schema_version inválido: {schema_version!r} (esperado {O05_BUNDLE_SCHEMA_VERSION!r}).",
        )

    signature_algorithm = _require_non_empty_str(
        parsed["signature_algorithm"], "signature_algorithm"
    )
    if signature_algorithm != O05_SIGNATURE_ALGORITHM_ED25519:
        raise ExternalReproductionError(
            O05FailureCode.SIGNATURE_INVALID,
            f"Algoritmo de assinatura não suportado: {signature_algorithm!r} (esperado Ed25519).",
        )

    payload_jcs_digest = _require_non_empty_str(parsed["payload_jcs_digest"], "payload_jcs_digest")
    if not is_strict_sha256_digest(payload_jcs_digest):
        raise ExternalReproductionError(
            O05FailureCode.PAYLOAD_DIGEST_MISMATCH,
            f"Formato inválido de payload_jcs_digest: {payload_jcs_digest!r}.",
        )

    signature_b64 = _require_non_empty_str(parsed["signature_b64"], "signature_b64")
    producer_public_key_id = _require_non_empty_str(
        parsed["producer_public_key_id"], "producer_public_key_id"
    )

    raw_payload = parsed["payload"]
    if not isinstance(raw_payload, Mapping):
        raise ExternalReproductionError(
            O05FailureCode.CLOSED_SCHEMA_VIOLATION,
            "Campo 'payload' do bundle O-05 deve ser um objeto JSON.",
        )
    _check_closed_keys(raw_payload, ALLOWED_PAYLOAD_KEYS, "ReproductionPayload")

    bundle_id = _require_non_empty_str(raw_payload["bundle_id"], "payload.bundle_id")
    producer_id = _require_non_empty_str(raw_payload["producer_id"], "payload.producer_id")
    created_at_utc = _require_non_empty_str(raw_payload["created_at_utc"], "payload.created_at_utc")

    raw_artifacts = raw_payload["artifacts"]
    if not isinstance(raw_artifacts, list) or not raw_artifacts:
        raise ExternalReproductionError(
            O05FailureCode.CLOSED_SCHEMA_VIOLATION,
            "Campo 'payload.artifacts' deve ser uma lista não vazia.",
        )

    parsed_artifacts: list[PublishedArtifactRecord] = []
    seen_artifact_ids: set[str] = set()
    for idx, raw_art in enumerate(raw_artifacts):
        if not isinstance(raw_art, Mapping):
            raise ExternalReproductionError(
                O05FailureCode.CLOSED_SCHEMA_VIOLATION,
                f"Artefato em payload.artifacts[{idx}] deve ser um objeto JSON.",
            )
        _check_closed_keys(raw_art, ALLOWED_ARTIFACT_KEYS, f"PublishedArtifactRecord[{idx}]")
        artifact_id = _require_non_empty_str(
            raw_art["artifact_id"], f"artifacts[{idx}].artifact_id"
        )
        if artifact_id in seen_artifact_ids:
            raise ExternalReproductionError(
                O05FailureCode.CLOSED_SCHEMA_VIOLATION,
                f"artifact_id duplicado no bundle: {artifact_id!r}.",
            )
        seen_artifact_ids.add(artifact_id)
        relative_path = _require_non_empty_str(
            raw_art["relative_path"], f"artifacts[{idx}].relative_path"
        )
        sha256_hex = _require_non_empty_str(raw_art["sha256"], f"artifacts[{idx}].sha256")
        if not is_strict_lower_hex(sha256_hex, length=64):
            raise ExternalReproductionError(
                O05FailureCode.ARTIFACT_INTEGRITY_FAILURE,
                f"SHA-256 inválido para artefato {artifact_id!r}: {sha256_hex!r}.",
            )
        size_bytes = raw_art["size_bytes"]
        if not _is_strict_int(size_bytes) or size_bytes < 0:
            raise ExternalReproductionError(
                O05FailureCode.CLOSED_SCHEMA_VIOLATION,
                f"size_bytes inválido para artefato {artifact_id!r}: esperado inteiro >= 0.",
            )
        parsed_artifacts.append(
            PublishedArtifactRecord(
                artifact_id=artifact_id,
                relative_path=relative_path,
                sha256=sha256_hex,
                size_bytes=size_bytes,
            )
        )

    raw_verdicts = raw_payload["verdicts"]
    if not isinstance(raw_verdicts, list) or not raw_verdicts:
        raise ExternalReproductionError(
            O05FailureCode.CLOSED_SCHEMA_VIOLATION,
            "Campo 'payload.verdicts' deve ser uma lista não vazia.",
        )

    parsed_verdicts: list[DeterministicVerdictRecord] = []
    seen_claim_ids: set[str] = set()
    for idx, raw_ver in enumerate(raw_verdicts):
        if not isinstance(raw_ver, Mapping):
            raise ExternalReproductionError(
                O05FailureCode.CLOSED_SCHEMA_VIOLATION,
                f"Veredicto em payload.verdicts[{idx}] deve ser um objeto JSON.",
            )
        _check_closed_keys(raw_ver, ALLOWED_VERDICT_KEYS, f"DeterministicVerdictRecord[{idx}]")
        claim_id = _require_non_empty_str(raw_ver["claim_id"], f"verdicts[{idx}].claim_id")
        if claim_id in seen_claim_ids:
            raise ExternalReproductionError(
                O05FailureCode.CLOSED_SCHEMA_VIOLATION,
                f"claim_id duplicado no bundle: {claim_id!r}.",
            )
        seen_claim_ids.add(claim_id)
        raw_outcome = _require_non_empty_str(raw_ver["outcome"], f"verdicts[{idx}].outcome")
        try:
            outcome = VerdictOutcome(raw_outcome)
        except ValueError as exc:
            raise ExternalReproductionError(
                O05FailureCode.CLOSED_SCHEMA_VIOLATION,
                f"outcome inválido no veredicto {claim_id!r}: {raw_outcome!r}.",
            ) from exc
        raw_aids = raw_ver["artifact_ids"]
        if not isinstance(raw_aids, list) or not raw_aids:
            raise ExternalReproductionError(
                O05FailureCode.CLOSED_SCHEMA_VIOLATION,
                f"artifact_ids do veredicto {claim_id!r} deve ser lista não vazia.",
            )
        aids: list[str] = []
        for aid_idx, aid in enumerate(raw_aids):
            aids.append(_require_non_empty_str(aid, f"verdicts[{idx}].artifact_ids[{aid_idx}]"))
        verdict_digest = _require_non_empty_str(
            raw_ver["verdict_jcs_digest"], f"verdicts[{idx}].verdict_jcs_digest"
        )
        if not is_strict_sha256_digest(verdict_digest):
            raise ExternalReproductionError(
                O05FailureCode.VERDICT_REPRODUCTION_MISMATCH,
                f"Formato inválido de verdict_jcs_digest no veredicto {claim_id!r}.",
            )
        parsed_verdicts.append(
            DeterministicVerdictRecord(
                claim_id=claim_id,
                outcome=outcome,
                artifact_ids=tuple(aids),
                verdict_jcs_digest=verdict_digest,
            )
        )

    payload_obj = ReproductionPayload(
        bundle_id=bundle_id,
        producer_id=producer_id,
        created_at_utc=created_at_utc,
        artifacts=tuple(parsed_artifacts),
        verdicts=tuple(parsed_verdicts),
    )
    bundle_obj = PublishedReproductionBundle(
        schema_version=schema_version,
        payload=payload_obj,
        payload_jcs_digest=payload_jcs_digest,
        signature_algorithm=signature_algorithm,
        signature_b64=signature_b64,
        producer_public_key_id=producer_public_key_id,
    )
    return bundle_obj, dict(raw_payload)


def _verify_disk_artifacts(
    artifacts: Sequence[PublishedArtifactRecord],
    artifacts_dir: Path,
) -> None:
    if not artifacts_dir.exists() or not artifacts_dir.is_dir():
        raise ExternalReproductionError(
            O05FailureCode.INPUT_IO_ERROR,
            f"Diretório de artefatos inexistente ou inválido: {artifacts_dir}.",
        )
    base_resolved = artifacts_dir.resolve()
    for artifact in artifacts:
        rel_path = _validate_safe_relative_path(artifact.relative_path)
        candidate = base_resolved / rel_path
        if candidate.is_symlink():
            raise ExternalReproductionError(
                O05FailureCode.ARTIFACT_PATH_UNSAFE,
                f"Symlink proibido no artefato {artifact.artifact_id!r}: {artifact.relative_path!r}.",
            )
        resolved = candidate.resolve()
        try:
            resolved.relative_to(base_resolved)
        except ValueError as exc:
            raise ExternalReproductionError(
                O05FailureCode.ARTIFACT_PATH_UNSAFE,
                f"Artefato {artifact.artifact_id!r} escapa do diretório base {base_resolved}.",
            ) from exc

        if not resolved.exists() or not resolved.is_file():
            raise ExternalReproductionError(
                O05FailureCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Arquivo de artefato ausente em disco: {artifact.relative_path!r}.",
            )

        hasher = hashlib.sha256()
        total_size = 0
        try:
            with resolved.open("rb") as handle:
                while True:
                    chunk = handle.read(65536)
                    if not chunk:
                        break
                    total_size += len(chunk)
                    hasher.update(chunk)
        except OSError as exc:
            raise ExternalReproductionError(
                O05FailureCode.INPUT_IO_ERROR,
                f"Erro de leitura no artefato {artifact.relative_path!r}: {exc}",
            ) from exc

        actual_sha256 = hasher.hexdigest()
        if total_size != artifact.size_bytes:
            raise ExternalReproductionError(
                O05FailureCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Tamanho divergente no artefato {artifact.artifact_id!r}: "
                f"esperado {artifact.size_bytes}, obtido {total_size}.",
            )
        if not hmac.compare_digest(actual_sha256, artifact.sha256):
            raise ExternalReproductionError(
                O05FailureCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Checksum SHA-256 divergente no artefato {artifact.artifact_id!r}: "
                f"esperado {artifact.sha256}, obtido {actual_sha256}.",
            )


def verify_reproduction_bundle(
    raw_bundle: str | Mapping[str, Any],
    *,
    public_key: str | bytes,
    verifier_id: str,
    artifacts_dir: Path | str | None = None,
    raise_on_failure: bool = False,
) -> ExternalReproductionReport:
    """Verifica um bundle publicado O-05 em modo estritamente *fail-closed*."""
    safe_verifier_id = verifier_id.strip() if isinstance(verifier_id, str) else ""
    bundle_id: str | None = None
    producer_id: str | None = None
    payload_digest_out: str | None = None

    try:
        if not isinstance(verifier_id, str) or not safe_verifier_id:
            raise ExternalReproductionError(
                O05FailureCode.V02_SEPARATION_VIOLATION,
                "Violação V-02: verifier_id obrigatório e não vazio.",
            )

        bundle, raw_payload_dict = _parse_and_validate_bundle(raw_bundle)
        bundle_id = bundle.payload.bundle_id
        producer_id = bundle.payload.producer_id

        # 1. Separação estrita produtor/verificador (V-02)
        if safe_verifier_id == producer_id.strip():
            raise ExternalReproductionError(
                O05FailureCode.V02_SEPARATION_VIOLATION,
                "Violação V-02: verifier_id não pode coincidir com producer_id "
                f"({safe_verifier_id!r}).",
            )

        # 2. Digest canônico RFC 8785 (JCS) + SHA-256 do payload
        payload_jcs_bytes = serialize_rfc8785_jcs(raw_payload_dict)
        recomputed_payload_digest = "sha256:" + hashlib.sha256(payload_jcs_bytes).hexdigest()
        payload_digest_out = recomputed_payload_digest
        if not hmac.compare_digest(recomputed_payload_digest, bundle.payload_jcs_digest):
            raise ExternalReproductionError(
                O05FailureCode.PAYLOAD_DIGEST_MISMATCH,
                "Digest RFC 8785 JCS do payload diverge do valor publicado no bundle.",
            )

        # 3. Verificação criptográfica Ed25519 com a chave pública fornecida
        ed25519_pubkey = _load_ed25519_public_key(public_key)
        try:
            sig_bytes = base64.b64decode(bundle.signature_b64.encode("ascii"), validate=True)
        except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
            raise ExternalReproductionError(
                O05FailureCode.SIGNATURE_INVALID,
                f"Assinatura base64 malformada: {exc}",
            ) from exc
        if len(sig_bytes) != 64:
            raise ExternalReproductionError(
                O05FailureCode.SIGNATURE_INVALID,
                f"Assinatura Ed25519 deve ter 64 bytes, obtido {len(sig_bytes)}.",
            )
        try:
            ed25519_pubkey.verify(sig_bytes, O05_SIGNATURE_DOMAIN_SEP + payload_jcs_bytes)
        except InvalidSignature as exc:
            raise ExternalReproductionError(
                O05FailureCode.SIGNATURE_INVALID,
                "Assinatura criptográfica Ed25519 inválida para a chave pública fornecida.",
            ) from exc

        # 4. Validação de caminhos de artefatos e reprodução opcional em disco
        for artifact in bundle.payload.artifacts:
            _validate_safe_relative_path(artifact.relative_path)

        disk_checked = False
        if artifacts_dir is not None:
            _verify_disk_artifacts(bundle.payload.artifacts, Path(artifacts_dir))
            disk_checked = True

        # 5. Reprodução determinística de todos os veredictos
        artifacts_by_id = {art.artifact_id: art for art in bundle.payload.artifacts}
        reproduced_verdicts: list[dict[str, Any]] = []
        for verdict in bundle.payload.verdicts:
            checksums: dict[str, str] = {}
            for aid in verdict.artifact_ids:
                if aid not in artifacts_by_id:
                    raise ExternalReproductionError(
                        O05FailureCode.VERDICT_REPRODUCTION_MISMATCH,
                        f"Veredicto {verdict.claim_id!r} referencia artefato inexistente: {aid!r}.",
                    )
                checksums[aid] = artifacts_by_id[aid].sha256
            recomputed_verdict_digest = compute_verdict_digest(
                verdict.claim_id,
                verdict.outcome,
                checksums,
            )
            if not hmac.compare_digest(recomputed_verdict_digest, verdict.verdict_jcs_digest):
                raise ExternalReproductionError(
                    O05FailureCode.VERDICT_REPRODUCTION_MISMATCH,
                    f"Digest reproduzido do veredicto {verdict.claim_id!r} diverge do publicado.",
                )
            reproduced_verdicts.append(
                {
                    "claim_id": verdict.claim_id,
                    "outcome": verdict.outcome.value,
                    "verdict_jcs_digest": recomputed_verdict_digest,
                }
            )

        return _build_report(
            status=VerificationStatus.VERIFIED,
            failure_code=None,
            reason="Reprodução independente externa O-05 verificada com sucesso.",
            bundle_id=bundle_id,
            producer_id=producer_id,
            verifier_id=safe_verifier_id,
            payload_jcs_digest=payload_digest_out,
            verified_artifacts_count=len(bundle.payload.artifacts),
            verified_verdicts_count=len(reproduced_verdicts),
            disk_artifacts_checked=disk_checked,
            reproduced_verdicts=reproduced_verdicts,
        )
    except ExternalReproductionError as exc:
        if raise_on_failure:
            raise
        return _build_report(
            status=VerificationStatus.VERIFICATION_FAILED,
            failure_code=exc.failure_code.value,
            reason=exc.message,
            bundle_id=bundle_id,
            producer_id=producer_id,
            verifier_id=safe_verifier_id,
            payload_jcs_digest=payload_digest_out,
            verified_artifacts_count=0,
            verified_verdicts_count=0,
            disk_artifacts_checked=False,
            reproduced_verdicts=(),
        )


def _resolve_public_key_input(public_key_path_or_value: Path | str) -> str:
    if isinstance(public_key_path_or_value, Path):
        try:
            return public_key_path_or_value.read_text(encoding="utf-8")
        except OSError as exc:
            raise ExternalReproductionError(
                O05FailureCode.INPUT_IO_ERROR,
                f"Falha ao ler arquivo de chave pública {public_key_path_or_value}: {exc}",
            ) from exc

    raw_text = str(public_key_path_or_value).strip()
    if not raw_text:
        raise ExternalReproductionError(
            O05FailureCode.PUBLIC_KEY_INVALID,
            "Chave pública ausente ou vazia.",
        )

    if "-----BEGIN" not in raw_text:
        candidate = Path(raw_text)
        try:
            if candidate.exists() and candidate.is_file():
                return candidate.read_text(encoding="utf-8")
        except OSError as exc:
            raise ExternalReproductionError(
                O05FailureCode.INPUT_IO_ERROR,
                f"Falha ao acessar chave pública em {candidate}: {exc}",
            ) from exc
    return raw_text


def verify_reproduction_bundle_file(
    bundle_path: Path | str,
    *,
    public_key_path_or_value: Path | str,
    verifier_id: str,
    artifacts_dir: Path | str | None = None,
) -> ExternalReproductionReport:
    """Carrega e verifica um arquivo de bundle O-05 e chave pública em modo *fail-closed*."""
    safe_verifier_id = verifier_id.strip() if isinstance(verifier_id, str) else ""
    try:
        raw_bundle = Path(bundle_path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return _build_report(
            status=VerificationStatus.VERIFICATION_FAILED,
            failure_code=O05FailureCode.INPUT_IO_ERROR.value,
            reason=f"Falha ao ler arquivo de bundle {bundle_path}: {exc}",
            bundle_id=None,
            producer_id=None,
            verifier_id=safe_verifier_id,
            payload_jcs_digest=None,
            verified_artifacts_count=0,
            verified_verdicts_count=0,
            disk_artifacts_checked=False,
            reproduced_verdicts=(),
        )

    try:
        resolved_key = _resolve_public_key_input(public_key_path_or_value)
    except ExternalReproductionError as exc:
        return _build_report(
            status=VerificationStatus.VERIFICATION_FAILED,
            failure_code=exc.failure_code.value,
            reason=exc.message,
            bundle_id=None,
            producer_id=None,
            verifier_id=safe_verifier_id,
            payload_jcs_digest=None,
            verified_artifacts_count=0,
            verified_verdicts_count=0,
            disk_artifacts_checked=False,
            reproduced_verdicts=(),
        )

    return verify_reproduction_bundle(
        raw_bundle,
        public_key=resolved_key,
        verifier_id=verifier_id,
        artifacts_dir=artifacts_dir,
        raise_on_failure=False,
    )


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="external_reproduction_o05",
        description=(
            "Verificador autônomo de reprodução externa O-05 (RFC 8785 JCS + Ed25519 + V-02) "
            "sem importação de código de modelo ou runtime."
        ),
    )
    parser.add_argument(
        "--bundle",
        required=True,
        help="Caminho para o arquivo JSON do bundle publicado O-05.",
    )
    parser.add_argument(
        "--public-key",
        required=True,
        help="Caminho de arquivo PEM/hex/base64 ou valor inline da chave pública Ed25519 do produtor.",
    )
    parser.add_argument(
        "--verifier-id",
        required=True,
        help="Identificador único do verificador externo (deve diferir de producer_id — V-02).",
    )
    parser.add_argument(
        "--artifacts-dir",
        default=None,
        help="Diretório opcional contendo os artefatos publicados para recálculo de SHA-256.",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Emite o relatório JSON em linha única compacta.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI standalone do verificador O-05."""
    parser = _build_cli_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    report = verify_reproduction_bundle_file(
        args.bundle,
        public_key_path_or_value=args.public_key,
        verifier_id=args.verifier_id,
        artifacts_dir=args.artifacts_dir,
    )
    indent = None if args.compact else 2
    print(json.dumps(report.to_dict(), ensure_ascii=False, indent=indent))
    return 0 if report.status == VerificationStatus.VERIFIED else 1


if __name__ == "__main__":
    raise SystemExit(main())
