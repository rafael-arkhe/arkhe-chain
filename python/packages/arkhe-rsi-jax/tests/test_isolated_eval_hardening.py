"""Hardening tests for fail-closed trusted_pubkeys and ARKHE:EVAL:RECEIPT:v1 in rsi_evidence."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import rsi_evidence as re_mod


def _make_state(val: float, dim: int = 2) -> SimpleNamespace:
    return SimpleNamespace(
        B=np.full((dim, dim), val, dtype=np.float32),
        W1=np.full((dim, dim), val, dtype=np.float32),
        b1=np.full((dim,), val, dtype=np.float32),
        W2=np.full((dim, dim), val, dtype=np.float32),
        b2=np.full((dim,), val, dtype=np.float32),
        Lambda=np.full((dim,), val, dtype=np.float32),
    )


def _build_sample_bundle(privkey_hex: str) -> dict:
    init_state = _make_state(0.1)
    next_state = _make_state(0.2)
    hist = {
        "S": [0.5],
        "P": [0.8],
        "V": [0.7],
        "eff_rank": [1.5],
        "loss": [0.4],
        "loss_delta": [0.0],
        "grad_norm": [0.1],
        "states": [next_state],
    }
    nostr_seed = {
        "content": {
            "dim": 2,
            "effective_rank": 1.5,
            "mode": "stabilize",
            "purity": 0.8,
            "s_measure": 0.5,
            "timestamp": "2026-12-13T00:00:00Z",
            "version": "test-v1",
            "visibility": 0.7,
        },
        "created_at": 1_765_000_000,
        "kind": re_mod.NOSTR_KIND_RSI_EVIDENCE,
    }
    return re_mod.build_evidence_bundle(
        initial_state=init_state,
        hist=hist,
        script_version="test-v1",
        mode="stabilize",
        optimizer="adamw",
        dim=2,
        n_samples=128,
        seed=42,
        nostr_event=nostr_seed,
        nostr_private_key_hex=privkey_hex,
    )


def _sign_receipt(priv: Ed25519PrivateKey, overrides: dict | None = None) -> dict:
    pub_hex = priv.public_key().public_bytes_raw().hex()
    body = {
        "benchmark_suite_digest": "a" * 64,
        "budget_ratio_e6": 400_000,
        "checkpoint_digest": "b" * 64,
        "constraint_outcomes": {"constitutional_safety": "Passed"},
        "delta_norm_e6": 50_000,
        "evaluator_key_id": "eval-1",
        "evaluator_pubkey_hex": pub_hex,
        "forgetting_estimate_e6": 10_000,
        "issued_at": 1_765_000_000,
        "parent_digest": "0" * 64,
        "receipt_id": "rcpt-1",
        "schema_version": re_mod.EVAL_RECEIPT_SCHEMA_VERSION,
    }
    if overrides:
        body.update(overrides)
    canonical = re_mod.canonical_json_bytes(body)
    sig = priv.sign(re_mod.EVAL_RECEIPT_DOMAIN + canonical).hex()
    return {**body, "signature_hex": sig}


def test_validate_evidence_bundle_requires_pinned_trusted_pubkeys() -> None:
    privkey = re_mod.generate_nostr_private_key_hex()
    pubkey = re_mod.bip340_pubkey_from_seckey(privkey)
    bundle = _build_sample_bundle(privkey)

    # Missing trusted_pubkeys must fail closed
    with pytest.raises(re_mod.SchemaValidationError) as exc_info:
        re_mod.validate_evidence_bundle(bundle)
    assert exc_info.value.reason == "missing_trusted_pubkeys"

    # Empty trusted_pubkeys must fail closed
    with pytest.raises(re_mod.SchemaValidationError) as exc_info:
        re_mod.validate_evidence_bundle(bundle, trusted_pubkeys=[])
    assert exc_info.value.reason == "empty_trusted_pubkeys"

    # Untrusted pubkey must fail closed
    other_pub = re_mod.bip340_pubkey_from_seckey(re_mod.generate_nostr_private_key_hex())
    with pytest.raises(re_mod.SchemaValidationError) as exc_info:
        re_mod.validate_evidence_bundle(bundle, trusted_pubkeys=[other_pub])
    assert exc_info.value.reason == "untrusted_nostr_pubkey"

    # Revoked pubkey must fail closed even if listed in trusted_pubkeys
    with pytest.raises(re_mod.SchemaValidationError) as exc_info:
        re_mod.validate_evidence_bundle(
            bundle,
            trusted_pubkeys=[pubkey],
            revoked_pubkeys=[pubkey],
        )
    assert exc_info.value.reason == "revoked_nostr_pubkey"

    # Valid pinned pubkey succeeds
    final_hash = re_mod.validate_evidence_bundle(bundle, trusted_pubkeys=[pubkey])
    assert final_hash == bundle["final_accumulator_hash"]


def test_verify_evaluation_receipt_enforces_pinning_revocation_and_bindings() -> None:
    trusted_priv = Ed25519PrivateKey.generate()
    trusted_pub = trusted_priv.public_key().public_bytes_raw().hex()
    rogue_priv = Ed25519PrivateKey.generate()

    receipt = _sign_receipt(trusted_priv)
    receipt_hash = re_mod.verify_evaluation_receipt(
        receipt,
        trusted_evaluator_pubkeys=[trusted_pub],
        expected_checkpoint_digest="b" * 64,
        expected_suite_digest="a" * 64,
    )
    expected_canonical = re_mod.canonical_json_bytes(dict(receipt))
    assert receipt_hash == hashlib.sha256(expected_canonical).hexdigest()

    # Empty trusted keys fail closed
    with pytest.raises(re_mod.SchemaValidationError) as exc_info:
        re_mod.verify_evaluation_receipt(receipt, trusted_evaluator_pubkeys=[])
    assert exc_info.value.reason == "missing_trusted_evaluator_pubkeys"

    # Revoked evaluator key fails closed
    with pytest.raises(re_mod.SchemaValidationError) as exc_info:
        re_mod.verify_evaluation_receipt(
            receipt,
            trusted_evaluator_pubkeys=[trusted_pub],
            revoked_evaluator_pubkeys=[trusted_pub],
        )
    assert exc_info.value.reason == "revoked_evaluator_pubkey"

    # Forged / untrusted key fails closed
    rogue_receipt = _sign_receipt(rogue_priv)
    with pytest.raises(re_mod.SchemaValidationError) as exc_info:
        re_mod.verify_evaluation_receipt(
            rogue_receipt,
            trusted_evaluator_pubkeys=[trusted_pub],
        )
    assert exc_info.value.reason == "untrusted_evaluator_pubkey"

    # Tampered metric invalidates signature
    tampered = dict(receipt)
    tampered["forgetting_estimate_e6"] = 0
    with pytest.raises(re_mod.SchemaValidationError) as exc_info:
        re_mod.verify_evaluation_receipt(
            tampered,
            trusted_evaluator_pubkeys=[trusted_pub],
        )
    assert exc_info.value.reason == "invalid_eval_receipt_signature"

    # Checkpoint mismatch fails closed
    with pytest.raises(re_mod.SchemaValidationError) as exc_info:
        re_mod.verify_evaluation_receipt(
            receipt,
            trusted_evaluator_pubkeys=[trusted_pub],
            expected_checkpoint_digest="c" * 64,
        )
    assert exc_info.value.reason == "eval_receipt_checkpoint_mismatch"
