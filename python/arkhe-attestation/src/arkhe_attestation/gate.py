"""Gate de autorização assinado apoiado por `arkhe-native` (Ed25519).

Substitui o antigo adaptador de subprocesso não assinado (`arkhe_verify/gate.py`) por
autorização determinística e assinada criptograficamente com verificação fail-closed.
"""

from __future__ import annotations

import json
from collections.abc import Iterable

try:
    from arkhe_native import (
        blake3_hex,
        derive_ed25519_public_key,
        generate_ed25519_keypair,
        sign_ed25519,
        verify_ed25519,
    )
except ImportError:
    blake3_hex = None  # type: ignore[assignment]
    derive_ed25519_public_key = None  # type: ignore[assignment]
    generate_ed25519_keypair = None  # type: ignore[assignment]
    sign_ed25519 = None  # type: ignore[assignment]
    verify_ed25519 = None  # type: ignore[assignment]

DEFAULT_ALLOWED_INTENTS: frozenset[str] = frozenset({"Simulate", "Read", "Verify"})
MAX_AUTHORIZATION_REQUEST_BYTES = 65536


def _require_native_gate() -> None:
    if (
        blake3_hex is None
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
        return json.dumps(
            {
                "tool": tool,
                "intent_type": intent_type,
                "arguments_json": arguments_json,
                "request_id": request_id,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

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
        if receipt.get("decision") != "Allow":
            return False
        payload = self._canonical_payload(
            tool=tool,
            intent_type=intent_type,
            arguments_json=arguments_json,
            request_id=request_id,
        )
        try:
            sig = bytes.fromhex(receipt["signature_hex"])
            pk = bytes.fromhex(receipt["public_key_hex"])
        except (KeyError, ValueError):
            return False
        _require_native_gate()
        return verify_ed25519(pk, payload, sig, [self.public_key])
