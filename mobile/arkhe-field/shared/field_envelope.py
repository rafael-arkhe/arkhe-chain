"""Validador determinístico offline de envelopes de evidência de campo (`arkhe-field-envelope/v1`)."""

from __future__ import annotations

import hashlib
from typing import Any, Mapping

FIELD_ENVELOPE_SCHEMA = "arkhe-field-envelope/v1"


class FieldEnvelopeError(ValueError):
    """Violação fail-closed de envelope móvel de campo."""


def verify_field_envelope(envelope: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(envelope, Mapping):
        raise FieldEnvelopeError("envelope deve ser mapeamento JSON")
    if envelope.get("schema") != FIELD_ENVELOPE_SCHEMA:
        raise FieldEnvelopeError("schema de envelope móvel incompatível")
    device_id = envelope.get("device_id")
    if not isinstance(device_id, str) or not device_id.strip():
        raise FieldEnvelopeError("device_id ausente")
    mmr_root = envelope.get("local_mmr_root_hex")
    payload_hex = envelope.get("wer_cbor_hex")
    for label, val in (("local_mmr_root_hex", mmr_root), ("wer_cbor_hex", payload_hex)):
        if not isinstance(val, str) or len(val) < 2 or len(val) % 2 != 0:
            raise FieldEnvelopeError(f"{label} inválido")
        try:
            bytes.fromhex(val)
        except ValueError as exc:
            raise FieldEnvelopeError(f"{label} não hexadecimal") from exc
    if len(mmr_root) != 64:
        raise FieldEnvelopeError("local_mmr_root_hex deve ter 32 bytes (64 hex)")

    wer_sha256 = hashlib.sha256(bytes.fromhex(payload_hex)).hexdigest()
    return {
        "verified": True,
        "authority": False,
        "device_id": device_id.strip(),
        "local_mmr_root_hex": mmr_root.lower(),
        "wer_sha256": wer_sha256,
    }
