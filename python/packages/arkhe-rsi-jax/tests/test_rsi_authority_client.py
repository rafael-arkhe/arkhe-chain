"""Non-JAX unit tests for fail-closed trusted_pubkeys and Rust governance authority lease verification."""

from __future__ import annotations

import time

import blake3
import pytest
from arkhe_rsi_jax import rsi_evidence
from arkhe_rsi_jax.rsi_evidence import (
    GATE_LEASE_DOMAIN,
    SchemaValidationError,
    canonical_json_bytes,
    validate_evidence_bundle,
    verify_evidence_bundle_with_authority,
    verify_gate_decision_lease,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def _sign_lease(
    sk: Ed25519PrivateKey,
    *,
    checkpoint_digest: str = "a" * 64,
    allowed: bool = True,
    ttl_secs: int = 300,
) -> dict:
    now = int(time.time())
    expires_at = now + ttl_secs
    payload = {
        "action": "continue" if allowed else "rollback",
        "allowed": allowed,
        "checkpoint_digest": checkpoint_digest,
        "evidence_hash": "b" * 64,
        "expires_at": expires_at,
        "issued_at": now,
        "lease_id": "jax-lease-1",
        "ledger_entry_hash": "c" * 64,
        "runtime_id": "arkhe-rsi-jax",
    }
    digest = blake3.blake3(GATE_LEASE_DOMAIN + canonical_json_bytes(payload)).digest()
    return {
        "lease_id": payload["lease_id"],
        "runtime_id": payload["runtime_id"],
        "checkpoint_digest": checkpoint_digest,
        "evidence_hash": payload["evidence_hash"],
        "decision": {"allowed": allowed, "action": payload["action"], "reason": "ok"},
        "issued_at": now,
        "expires_at": expires_at,
        "ledger_entry_hash": payload["ledger_entry_hash"],
        "signature_hex": sk.sign(digest).hex(),
    }


def test_validate_evidence_bundle_rejects_missing_or_empty_trusted_pubkeys() -> None:
    dummy_bundle = {"schema_version": "arkhe.rsi.step_delta.v2", "steps": []}

    with pytest.raises(SchemaValidationError) as exc_none:
        validate_evidence_bundle(dummy_bundle, trusted_pubkeys=None)
    assert exc_none.value.reason == "missing_trusted_pubkeys"

    with pytest.raises(SchemaValidationError) as exc_empty:
        validate_evidence_bundle(dummy_bundle, trusted_pubkeys=[])
    assert "empty" in exc_empty.value.reason.lower()


def test_verify_gate_decision_lease_ed25519_verification() -> None:
    sk = Ed25519PrivateKey.generate()
    attacker_sk = Ed25519PrivateKey.generate()
    pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    valid_lease = _sign_lease(sk, checkpoint_digest="d" * 64)
    verified = verify_gate_decision_lease(valid_lease, pk_hex, expected_checkpoint_digest="d" * 64)
    assert verified["lease_id"] == "jax-lease-1"

    # Forged key fails closed
    forged_lease = _sign_lease(attacker_sk, checkpoint_digest="d" * 64)
    with pytest.raises(SchemaValidationError) as exc_forged:
        verify_gate_decision_lease(forged_lease, pk_hex, expected_checkpoint_digest="d" * 64)
    assert exc_forged.value.reason == "invalid_lease_signature"

    # Expired lease fails closed
    with pytest.raises(SchemaValidationError) as exc_exp:
        verify_gate_decision_lease(valid_lease, pk_hex, now_unix=valid_lease["expires_at"] + 1)
    assert exc_exp.value.reason == "lease_expired"

    # Denied lease fails closed
    denied_lease = _sign_lease(sk, checkpoint_digest="d" * 64, allowed=False)
    with pytest.raises(SchemaValidationError) as exc_denied:
        verify_gate_decision_lease(denied_lease, pk_hex, expected_checkpoint_digest="d" * 64)
    assert exc_denied.value.reason == "authority_denied"


def test_verify_gate_decision_lease_rejects_unknown_fields() -> None:
    import arkhe_ann_py

    sk = Ed25519PrivateKey.generate()
    pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    valid_lease = _sign_lease(sk, checkpoint_digest="d" * 64)

    extra_top = dict(valid_lease, unknown_lease_field="rogue")
    with pytest.raises(SchemaValidationError) as exc_top:
        verify_gate_decision_lease(extra_top, pk_hex, expected_checkpoint_digest="d" * 64)
    assert exc_top.value.reason == "invalid_lease"
    assert hasattr(arkhe_ann_py, "verify_gate_decision_lease")

    extra_decision = dict(valid_lease)
    extra_decision["decision"] = dict(valid_lease["decision"], placeholder=True)
    with pytest.raises(SchemaValidationError) as exc_dec:
        verify_gate_decision_lease(extra_decision, pk_hex, expected_checkpoint_digest="d" * 64)
    assert exc_dec.value.reason == "invalid_lease"


def test_verify_gate_decision_lease_python_fallback_rejects_unknown_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(rsi_evidence, "_arkhe_ann_py", None)

    sk = Ed25519PrivateKey.generate()
    pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    valid_lease = _sign_lease(sk, checkpoint_digest="d" * 64)

    verified = verify_gate_decision_lease(valid_lease, pk_hex, expected_checkpoint_digest="d" * 64)
    assert verified["lease_id"] == "jax-lease-1"

    extra_top = dict(valid_lease, unknown_lease_field="rogue")
    with pytest.raises(SchemaValidationError) as exc_top:
        verify_gate_decision_lease(extra_top, pk_hex, expected_checkpoint_digest="d" * 64)
    assert exc_top.value.reason == "invalid_lease"

    extra_decision = dict(valid_lease)
    extra_decision["decision"] = dict(valid_lease["decision"], placeholder=True)
    with pytest.raises(SchemaValidationError) as exc_dec:
        verify_gate_decision_lease(extra_decision, pk_hex, expected_checkpoint_digest="d" * 64)
    assert exc_dec.value.reason == "invalid_lease"


def test_verify_evidence_bundle_with_authority_fails_closed_when_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ARKHE_GOVERNANCE_SIDECAR_SOCKET", raising=False)
    monkeypatch.delenv("ARKHE_GOVERNANCE_SIDECAR_PUBKEY_HEX", raising=False)

    with pytest.raises(SchemaValidationError) as exc_unconf:
        verify_evidence_bundle_with_authority({"final_accumulator_hash": "a" * 64})
    assert exc_unconf.value.reason == "authority_unavailable"

    with pytest.raises(SchemaValidationError) as exc_missing:
        verify_evidence_bundle_with_authority(
            None,
            socket_path="/tmp/nonexistent-arkhe-sidecar.sock",
            pinned_sidecar_pubkey_hex="a" * 64,
        )
    assert exc_missing.value.reason == "missing_evidence_bundle"

    with pytest.raises(SchemaValidationError) as exc_conn:
        verify_evidence_bundle_with_authority(
            {"final_accumulator_hash": "a" * 64},
            socket_path="/tmp/nonexistent-arkhe-sidecar.sock",
            pinned_sidecar_pubkey_hex="a" * 64,
        )
    assert exc_conn.value.reason == "authority_unavailable"
