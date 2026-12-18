"""Cryptographic primitives and canonical serialization for AGI-N1."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

PROPOSAL_DOMAIN = b"AGI-N1:PROPOSAL:v1:"
SAFETY_DOMAIN = b"AGI-N1:SAFETY:v1:"
RECEIPT_DOMAIN = b"AGI-N1:RECEIPT:v1:"
AUDITOR_DOMAIN = b"AGI-N1:AUDITOR:v1:"
INFERENCE_PROOF_DOMAIN = b"AGI-N1:INFERENCE_PROOF:v1:"
TEE_BINDING_DOMAIN = b"AGI-N1:TEE_BINDING:v1:"
MANIFEST_DOMAIN = b"AGI-N1:MANIFEST:v1:"

SUPPORTED_SCHEMES = ("ED25519", "ECDSA_SECP256K1")


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize *obj* deterministically as UTF-8 canonical JSON (disallowing NaN/Inf)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase 64-character SHA-256 hex digest."""
    return hashlib.sha256(data).hexdigest()


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with explicit offset."""
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class KeyPair:
    """Asymmetric signing keypair supporting ED25519 and ECDSA_SECP256K1."""

    scheme: str
    _private_key: ed25519.Ed25519PrivateKey | ec.EllipticCurvePrivateKey
    public_key_hex: str


def generate_keypair(scheme: str = "ED25519") -> KeyPair:
    """Generate a fresh signing keypair for *scheme*."""
    if scheme == "ED25519":
        priv = ed25519.Ed25519PrivateKey.generate()
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return KeyPair(scheme=scheme, _private_key=priv, public_key_hex=pub_bytes.hex())
    if scheme == "ECDSA_SECP256K1":
        priv = ec.generate_private_key(ec.SECP256K1())
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
        return KeyPair(scheme=scheme, _private_key=priv, public_key_hex=pub_bytes.hex())
    raise ValueError(f"Unsupported signature scheme: {scheme}")


def sign_bytes(keypair: KeyPair, message: bytes) -> str:
    """Sign *message* with *keypair* and return hex-encoded signature bytes."""
    if keypair.scheme == "ED25519":
        assert isinstance(keypair._private_key, ed25519.Ed25519PrivateKey)
        return keypair._private_key.sign(message).hex()
    if keypair.scheme == "ECDSA_SECP256K1":
        assert isinstance(keypair._private_key, ec.EllipticCurvePrivateKey)
        return keypair._private_key.sign(message, ec.ECDSA(hashes.SHA256())).hex()
    raise ValueError(f"Unsupported signature scheme: {keypair.scheme}")


def verify_bytes(pubkey_hex: str, message: bytes, sig_hex: str, scheme: str) -> bool:
    """Verify *sig_hex* over *message* under *pubkey_hex* and *scheme*, fail-closed."""
    if not pubkey_hex or not sig_hex or scheme not in SUPPORTED_SCHEMES:
        return False
    try:
        pub_bytes = bytes.fromhex(pubkey_hex)
        sig_bytes = bytes.fromhex(sig_hex)
    except ValueError:
        return False

    try:
        if scheme == "ED25519":
            pub = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
            pub.verify(sig_bytes, message)
            return True
        if scheme == "ECDSA_SECP256K1":
            pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), pub_bytes)
            pub.verify(sig_bytes, message, ec.ECDSA(hashes.SHA256()))
            return True
    except (InvalidSignature, ValueError, TypeError):
        return False
    return False
