"""Testes de contrato fail-closed para RustGovernanceAuthorityClient e recibos Ed25519."""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

import blake3
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from quadratic_agi.governance import (
    GATE_LEASE_DOMAIN,
    EvaluatorKeyRegistry,
    GovernanceLeaseError,
    MetacognitiveProfile,
    RustGovernanceAuthorityClient,
    VerificationOutcome,
    canonical_json_bytes,
    verify_evaluation_receipt,
    verify_gate_decision_lease,
)

_RECEIPT_SIGNATURE_DOMAIN = b"ARKHE:EVAL:RECEIPT:v1\x00"


def _pubkey_hex(priv: Ed25519PrivateKey) -> str:
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def _sign_evaluation_receipt(
    priv: Ed25519PrivateKey,
    *,
    checkpoint_digest: str,
    metacognitive_accuracy: str = "pass",
    error_recovery: str = "pass",
    constraint_outcomes: dict[str, str] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": "arkhe.eval.receipt.v1",
        "checkpoint_digest": checkpoint_digest,
        "parent_digest": "1" * 64,
        "benchmark_suite_digest": "2" * 64,
        "evaluator_pubkey_hex": _pubkey_hex(priv),
        "guardrail_policy_delta": {"weakens_rejecting_guardrail": False},
        "constitutional_envelope": {"within_constitutional_bounds": True},
        "metacognitive_profile": {
            "metacognitive_accuracy": metacognitive_accuracy,
            "error_recovery": error_recovery,
        },
        "constraint_outcomes": constraint_outcomes or {"safety": "pass"},
    }
    sig = priv.sign(_RECEIPT_SIGNATURE_DOMAIN + canonical_json_bytes(payload)).hex()
    payload["signature_hex"] = sig
    return payload


def _sign_gate_lease(
    priv: Ed25519PrivateKey,
    *,
    runtime_id: str,
    checkpoint_digest: str,
    evidence_hash: str,
    lease_id: str = "lease-rust-1",
    ledger_entry_hash: str = "9" * 64,
    action: str = "ALLOW",
    allowed: bool = True,
    ttl_secs: int = 120,
) -> dict[str, Any]:
    now = int(time.time())
    issued_at = now
    expires_at = now + ttl_secs
    signing_payload = {
        "action": action,
        "allowed": bool(allowed),
        "checkpoint_digest": checkpoint_digest,
        "evidence_hash": evidence_hash,
        "expires_at": expires_at,
        "issued_at": issued_at,
        "lease_id": lease_id,
        "ledger_entry_hash": ledger_entry_hash,
        "runtime_id": runtime_id,
    }
    digest = blake3.blake3(GATE_LEASE_DOMAIN + canonical_json_bytes(signing_payload)).digest()
    return {
        "lease_id": lease_id,
        "runtime_id": runtime_id,
        "checkpoint_digest": checkpoint_digest,
        "evidence_hash": evidence_hash,
        "ledger_entry_hash": ledger_entry_hash,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "decision": {"allowed": allowed, "action": action},
        "signature_hex": priv.sign(digest).hex(),
    }


def test_verify_evaluation_receipt_enforces_signature_revocation_and_checkpoint() -> None:
    priv = Ed25519PrivateKey.generate()
    pub_hex = _pubkey_hex(priv)
    cp = "a" * 64
    receipt = _sign_evaluation_receipt(priv, checkpoint_digest=cp)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=(pub_hex,))

    verified = verify_evaluation_receipt(
        receipt,
        key_registry=registry,
        expected_checkpoint_digest=cp,
    )
    assert verified["metacognitive_profile"]["metacognitive_accuracy"] == "pass"
    assert verified["constraint_outcomes"] == {"safety": "pass"}

    # Adulteração após assinatura deve falhar fechado.
    tampered = dict(receipt)
    tampered["constraint_outcomes"] = {"safety": "fail"}
    with pytest.raises(GovernanceLeaseError, match="Assinatura Ed25519"):
        verify_evaluation_receipt(tampered, key_registry=registry, expected_checkpoint_digest=cp)

    # Checkpoint divergente deve falhar fechado.
    with pytest.raises(GovernanceLeaseError, match="checkpoint_digest"):
        verify_evaluation_receipt(
            receipt, key_registry=registry, expected_checkpoint_digest="b" * 64
        )

    # Chave revogada deve falhar fechado.
    revoked_registry = EvaluatorKeyRegistry(trusted_pubkeys=(pub_hex,), revoked_pubkeys=(pub_hex,))
    with pytest.raises(GovernanceLeaseError):
        verify_evaluation_receipt(
            receipt, key_registry=revoked_registry, expected_checkpoint_digest=cp
        )


def test_rust_governance_authority_client_unix_socket_contract(tmp_path: Path) -> None:
    sidecar_key = Ed25519PrivateKey.generate()
    sidecar_pub = _pubkey_hex(sidecar_key)
    sock_path = tmp_path / "governance-sidecar.sock"
    seen_requests: list[dict[str, Any]] = []

    def _serve_once() -> None:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
            srv.bind(str(sock_path))
            srv.listen(2)
            srv.settimeout(5.0)
            for _ in range(2):
                conn, _ = srv.accept()
                with conn:
                    raw = conn.recv(65536).split(b"\n", 1)[0]
                    req = json.loads(raw.decode("utf-8"))
                    seen_requests.append(req)
                    if req.get("checkpoint_digest") == "e" * 64:
                        resp = {"status": "error", "message": "policy denied"}
                    else:
                        lease = _sign_gate_lease(
                            sidecar_key,
                            runtime_id=req["runtime_id"],
                            checkpoint_digest=req["checkpoint_digest"],
                            evidence_hash="c" * 64,
                        )
                        resp = {"status": "gate_lease", "lease": lease}
                    conn.sendall(canonical_json_bytes(resp) + b"\n")

    thread = threading.Thread(target=_serve_once, daemon=True)
    thread.start()
    for _ in range(50):
        if sock_path.exists():
            break
        time.sleep(0.01)

    client = RustGovernanceAuthorityClient(sock_path, sidecar_pub)
    cp = "a" * 64
    lease = client.evaluate_gate(
        runtime_id="rt-contract",
        checkpoint_digest=cp,
        profile=MetacognitiveProfile(),
        constraint_outcomes={"safety": VerificationOutcome.PASS},
        evidence_bundle={"steps": []},
    )
    assert lease["lease_id"] == "lease-rust-1"
    assert seen_requests[0]["type"] == "evaluate_gate"

    # Rejeição explícita do sidecar deve propagar GovernanceLeaseError.
    with pytest.raises(GovernanceLeaseError, match="policy denied"):
        client.evaluate_gate(
            runtime_id="rt-contract",
            checkpoint_digest="e" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
        )

    thread.join(timeout=2.0)

    # Adulteração de assinatura do lease deve falhar fechado.
    tampered_lease = dict(lease)
    tampered_lease["lease_id"] = "lease-tampered"
    with pytest.raises(GovernanceLeaseError, match="Assinatura Ed25519"):
        verify_gate_decision_lease(tampered_lease, sidecar_pub, expected_checkpoint_digest=cp)

    # Socket inexistente deve falhar fechado.
    offline_client = RustGovernanceAuthorityClient(tmp_path / "missing.sock", sidecar_pub)
    with pytest.raises(GovernanceLeaseError, match="indisponível"):
        offline_client.evaluate_gate(
            runtime_id="rt-contract",
            checkpoint_digest=cp,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
        )
