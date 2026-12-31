"""Gate de autorização assinado apoiado por `arkhe-native` (Ed25519).

Substitui o antigo adaptador de subprocesso não assinado (`arkhe_verify/gate.py`) por
autorização determinística e assinada criptograficamente com verificação fail-closed.
"""

from __future__ import annotations

import hmac
import re
from collections.abc import Iterable, Mapping

try:
    from arkhe_native import (
        blake3_hex,
        canonical_json_bytes,
        derive_ed25519_public_key,
        generate_ed25519_keypair,
        sign_ed25519,
        verify_ed25519,
    )
except ImportError:
    blake3_hex = None  # type: ignore[assignment]
    canonical_json_bytes = None  # type: ignore[assignment]
    derive_ed25519_public_key = None  # type: ignore[assignment]
    generate_ed25519_keypair = None  # type: ignore[assignment]
    sign_ed25519 = None  # type: ignore[assignment]
    verify_ed25519 = None  # type: ignore[assignment]

DEFAULT_ALLOWED_INTENTS: frozenset[str] = frozenset({"Simulate", "Read", "Verify"})
MAX_AUTHORIZATION_REQUEST_BYTES = 65536
_OBSERVATIONAL_TELEMETRY_KINDS: frozenset[str] = frozenset(
    {
        "telemetry",
        "observational_telemetry",
        "observational",
        "metrics",
        "metric",
        "trace",
        "log",
        "logs",
        "self_report",
        "unattested_telemetry",
    }
)
_TELEMETRY_KIND_KEYS: tuple[str, ...] = (
    "evidence_kind",
    "record_kind",
    "payload_kind",
    "kind",
    "source",
    "attestation_kind",
    "proof_kind",
)


_HEX_RE = re.compile(r"[0-9a-fA-F]+")


def _decode_hex_bytes(raw: str) -> bytes | None:
    if len(raw) % 2 != 0 or _HEX_RE.fullmatch(raw) is None:
        return None
    return bytes.fromhex(raw)


def _require_native_gate() -> None:
    if (
        blake3_hex is None
        or canonical_json_bytes is None
        or derive_ed25519_public_key is None
        or generate_ed25519_keypair is None
        or sign_ed25519 is None
        or verify_ed25519 is None
    ):
        raise RuntimeError("kernel nativo arkhe_native indisponível")


class AuthorizationRejected(RuntimeError):
    """Levantado em modo fail-closed quando uma ação não é autorizada ou falha na assinatura."""


class SignedAttestationGate:
    """Gate local/embutido com assinatura Ed25519 verificável via `arkhe-native`."""

    def __init__(
        self,
        *,
        secret_key: bytes | None = None,
        allowed_intents: Iterable[str] = DEFAULT_ALLOWED_INTENTS,
    ) -> None:
        _require_native_gate()
        if secret_key is None:
            public_key, secret_key = generate_ed25519_keypair()
        else:
            public_key = derive_ed25519_public_key(secret_key)
        self._secret_key = bytes(secret_key)
        self.public_key = bytes(public_key)
        self.allowed_intents = frozenset(allowed_intents)

    def _canonical_payload(
        self, *, tool: str, intent_type: str, arguments_json: str, request_id: str
    ) -> bytes:
        _require_native_gate()
        return canonical_json_bytes(
            {
                "tool": tool,
                "intent_type": intent_type,
                "arguments_json": arguments_json,
                "request_id": request_id,
            }
        )

    async def authorize(
        self, *, tool: str, intent_type: str, arguments_json: str, request_id: str
    ) -> dict[str, str]:
        payload = self._canonical_payload(
            tool=tool,
            intent_type=intent_type,
            arguments_json=arguments_json,
            request_id=request_id,
        )
        if len(payload) > MAX_AUTHORIZATION_REQUEST_BYTES:
            raise AuthorizationRejected("authorization request too large")
        if intent_type not in self.allowed_intents:
            raise AuthorizationRejected(f"intent_type não autorizado: {intent_type!r}")

        _require_native_gate()
        operation_id = blake3_hex(payload)
        signature = sign_ed25519(self._secret_key, payload)
        authorization_ref = blake3_hex(signature + self.public_key)
        if not verify_ed25519(self.public_key, payload, signature, [self.public_key]):
            raise AuthorizationRejected("falha na verificação da assinatura Ed25519 do gate")
        return {
            "decision": "Allow",
            "operation_id": operation_id,
            "authorization_ref": authorization_ref,
            "signature_hex": signature.hex(),
            "public_key_hex": self.public_key.hex(),
        }

    def verify_receipt(
        self,
        *,
        tool: str,
        intent_type: str,
        arguments_json: str,
        request_id: str,
        receipt: dict[str, str],
    ) -> bool:
        """Verifica um recibo de autorização em modo estritamente *fail-closed*.

        Campos obrigatórios em ``receipt`` (todos do tipo ``str``):
        - ``decision``: deve ser exatamente ``"Allow"``;
        - ``operation_id``: digest BLAKE3 hexadecimal re-derivado do payload canônico
          (comparado em tempo constante);
        - ``authorization_ref``: digest BLAKE3 hexadecimal re-derivado de
          ``signature + public_key`` (comparado em tempo constante);
        - ``signature_hex``: assinatura Ed25519 em hexadecimal (não vazia e não nula);
        - ``public_key_hex``: chave pública Ed25519 em hexadecimal correspondente à
          chave confiável do gate.

        Também impõe a política de ``allowed_intents`` (com fallback seguro para
        ``DEFAULT_ALLOWED_INTENTS`` caso ``allowed_intents`` não esteja inicializado),
        rejeita telemetria observacional como prova e impõe
        ``len(payload) <= MAX_AUTHORIZATION_REQUEST_BYTES``.
        """
        if not isinstance(receipt, Mapping):
            return False
        if receipt.get("telemetry_only") is True or receipt.get("observational_only") is True:
            return False
        for key in _TELEMETRY_KIND_KEYS:
            raw_kind = receipt.get(key)
            if (
                isinstance(raw_kind, str)
                and raw_kind.strip().lower() in _OBSERVATIONAL_TELEMETRY_KINDS
            ):
                return False
        if receipt.get("decision") != "Allow":
            return False
        allowed_intents = getattr(self, "allowed_intents", DEFAULT_ALLOWED_INTENTS)
        if (
            not isinstance(intent_type, str)
            or isinstance(allowed_intents, (str, bytes))
            or not isinstance(allowed_intents, Iterable)
            or intent_type not in allowed_intents
        ):
            return False
        operation_id = receipt.get("operation_id")
        authorization_ref = receipt.get("authorization_ref")
        signature_hex = receipt.get("signature_hex")
        public_key_hex = receipt.get("public_key_hex")
        if (
            not isinstance(operation_id, str)
            or not isinstance(authorization_ref, str)
            or not isinstance(signature_hex, str)
            or not isinstance(public_key_hex, str)
        ):
            return False
        try:
            payload = self._canonical_payload(
                tool=tool,
                intent_type=intent_type,
                arguments_json=arguments_json,
                request_id=request_id,
            )
        except (TypeError, ValueError):
            return False
        if len(payload) > MAX_AUTHORIZATION_REQUEST_BYTES:
            return False
        sig = _decode_hex_bytes(signature_hex)
        pk = _decode_hex_bytes(public_key_hex)
        if sig is None or pk is None:
            return False
        if not sig or all(b == 0 for b in sig) or not pk or all(b == 0 for b in pk):
            return False
        _require_native_gate()
        expected_operation_id = blake3_hex(payload)
        if not hmac.compare_digest(
            operation_id.encode("utf-8"),
            expected_operation_id.encode("utf-8"),
        ):
            return False
        expected_authorization_ref = blake3_hex(sig + pk)
        if not hmac.compare_digest(
            authorization_ref.encode("utf-8"),
            expected_authorization_ref.encode("utf-8"),
        ):
            return False
        return verify_ed25519(pk, payload, sig, [self.public_key])
