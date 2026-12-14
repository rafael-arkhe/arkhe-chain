"""Gate de autorização assinado via kernel PyO3 canônico `arkhe-attestation`.

Substitui o adaptador de subprocesso não assinado `LocalDevGate` por envelopes
`SignedAttestation` assinados em Ed25519 e verificados em modo fail-closed pelo
kernel Rust `arkhe-verify-core`.
"""

from __future__ import annotations

import json
from collections.abc import Iterable

from arkhe_attestation import (
    Attestation,
    SignedAttestation,
    blake3_hex,
    derive_ed25519_public_key,
    evaluate_signed,
    generate_ed25519_keypair,
)

DEFAULT_ALLOWED_INTENTS = frozenset({"Simulate", "Read", "Verify"})


class AuthorizationRejected(RuntimeError):
    pass


class SignedAttestationGate:
    """Gate de contenção fail-closed com atestação Ed25519 assinada via `arkhe-attestation`."""

    def __init__(
        self,
        *,
        secret_key: bytes | None = None,
        trusted_keys: Iterable[bytes] | None = None,
        allowed_intents: Iterable[str] = DEFAULT_ALLOWED_INTENTS,
        tree_commit: str = "0" * 64,
    ):
        if secret_key is None:
            public_key, secret_key = generate_ed25519_keypair()
        else:
            public_key = derive_ed25519_public_key(secret_key)
        self._secret_key = secret_key
        self.public_key = public_key
        self._trusted_keys = tuple(trusted_keys) if trusted_keys is not None else (public_key,)
        self._allowed_intents = frozenset(allowed_intents)
        self._tree_commit = tree_commit

    async def authorize(
        self, *, tool: str, intent_type: str, arguments_json: str, request_id: str
    ) -> dict:
        payload = json.dumps(
            {
                "tool": tool,
                "intent_type": intent_type,
                "arguments_json": arguments_json,
                "request_id": request_id,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        if len(payload) > 65536:
            raise AuthorizationRejected("authorization request too large")
        if intent_type not in self._allowed_intents:
            raise AuthorizationRejected(f"intent_type {intent_type!r} rejected by policy")

        artifact_hash = blake3_hex(payload)
        operation_id = blake3_hex(f"{request_id}:{tool}:{intent_type}".encode())
        base_attestation = Attestation(
            name=f"gate:{tool}:{intent_type}",
            item_count=1,
            falsifier_count=1,
            status="verified",
            artifact_hash=artifact_hash,
            tree_commit=self._tree_commit,
            counterexamples_executed=1,
        )
        attestation = Attestation(
            name=base_attestation.name,
            item_count=base_attestation.item_count,
            falsifier_count=base_attestation.falsifier_count,
            status=base_attestation.status,
            artifact_hash=base_attestation.artifact_hash,
            tree_commit=base_attestation.tree_commit,
            counterexamples_executed=base_attestation.counterexamples_executed,
            record_hash=base_attestation.compute_record_hash(),
        )
        signed = SignedAttestation.sign_ed25519(attestation, self._secret_key, self.public_key)
        decision = evaluate_signed(signed, trusted_keys=self._trusted_keys)
        if not decision.allowed:
            raise AuthorizationRejected(decision.reason or "signed attestation rejected")
        return {
            "decision": "Allow",
            "authorization_ref": signed.digest,
            "operation_id": operation_id,
            "attestation": signed.to_dict(),
        }
