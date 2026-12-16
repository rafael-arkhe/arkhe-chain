"""Testes de costura (seam) para CognitionBridgeClient.verify_and_gate com autoridade Rust."""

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
from quadratic_agi import governance as gov_mod
from quadratic_agi.governance import (
    GATE_LEASE_DOMAIN,
    CognitionBridgeClient,
    CognitionBridgeConfig,
    EvaluatorKeyRegistry,
    GovernanceLeaseError,
    MetacognitiveProfile,
    RustCheckpointCoordinatorClient,
    RustGovernanceAuthorityClient,
    VerificationOutcome,
    canonical_json_bytes,
)
from quadratic_agi.policy import VerificationPolicy

_RECEIPT_SIGNATURE_DOMAIN = b"ARKHE:EVAL:RECEIPT:v1\x00"


def _pubkey_hex(priv: Ed25519PrivateKey) -> str:
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def _sign_receipt(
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
        "constraint_outcomes": constraint_outcomes or {"signed_safety": "pass"},
    }
    payload["signature_hex"] = priv.sign(
        _RECEIPT_SIGNATURE_DOMAIN + canonical_json_bytes(payload)
    ).hex()
    return payload


def _sign_lease(
    priv: Ed25519PrivateKey,
    *,
    runtime_id: str,
    checkpoint_digest: str,
    evidence_hash: str,
) -> dict[str, Any]:
    now = int(time.time())
    signing_payload = {
        "action": "ALLOW",
        "allowed": True,
        "checkpoint_digest": checkpoint_digest,
        "evidence_hash": evidence_hash,
        "expires_at": now + 120,
        "issued_at": now,
        "lease_id": "lease-seam-1",
        "ledger_entry_hash": "7" * 64,
        "runtime_id": runtime_id,
    }
    digest = blake3.blake3(GATE_LEASE_DOMAIN + canonical_json_bytes(signing_payload)).digest()
    return {
        "lease_id": "lease-seam-1",
        "runtime_id": runtime_id,
        "checkpoint_digest": checkpoint_digest,
        "evidence_hash": evidence_hash,
        "ledger_entry_hash": "7" * 64,
        "issued_at": now,
        "expires_at": now + 120,
        "decision": {"allowed": True, "action": "ALLOW"},
        "signature_hex": priv.sign(digest).hex(),
    }


def _write_nominal_worker(base_dir: Path) -> str:
    pkg_dir = base_dir / "arkhe_runtime"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    payload = {
        "anchor": "NOMINAL",
        "action": "KEEP_STRATEGY",
        "saturation": 0.1,
        "goal": "verify:seam",
        "prediction_error": 0.05,
        "horizon": 4,
        "l4_gate": {"allowed": True},
    }
    body = "\n".join(
        [
            "import json, sys",
            "sys.stdin.read()",
            f"sys.stdout.write(json.dumps({payload!r}))",
        ]
    )
    (pkg_dir / "bridge_worker.py").write_text(body, encoding="utf-8")
    return str(base_dir)


def _make_coordinator() -> tuple[RustCheckpointCoordinatorClient, dict[str, Any]]:
    live_state: dict[str, Any] = {"committed": False}

    def restore_state(state: Any) -> None:
        live_state.clear()
        live_state.update(state)

    def capture_state() -> Any:
        return dict(live_state)

    coord = RustCheckpointCoordinatorClient(
        restore_hooks={"state": restore_state},
        capture_hooks={"state": capture_state},
    )
    coord.save_checkpoint("cp_seam", {"state": {"committed": False}})
    live_state["committed"] = True
    return coord, live_state


def _start_sidecar_server(
    sock_path: Path,
    sidecar_key: Ed25519PrivateKey,
    *,
    fail_with: str | None = None,
) -> tuple[list[dict[str, Any]], threading.Thread]:
    captured: list[dict[str, Any]] = []

    def _serve() -> None:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
            srv.bind(str(sock_path))
            srv.listen(1)
            srv.settimeout(5.0)
            conn, _ = srv.accept()
            with conn:
                raw = conn.recv(65536).split(b"\n", 1)[0]
                req = json.loads(raw.decode("utf-8"))
                captured.append(req)
                if fail_with is not None:
                    resp: dict[str, Any] = {"status": "error", "message": fail_with}
                else:
                    resp = {
                        "status": "gate_lease",
                        "lease": _sign_lease(
                            sidecar_key,
                            runtime_id=req["runtime_id"],
                            checkpoint_digest=req["checkpoint_digest"],
                            evidence_hash="e" * 64,
                        ),
                    }
                conn.sendall(canonical_json_bytes(resp) + b"\n")

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    for _ in range(50):
        if sock_path.exists():
            break
        time.sleep(0.01)
    return captured, t


def test_verify_and_gate_fails_closed_and_rolls_back_when_authority_client_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eval_key = Ed25519PrivateKey.generate()
    cp = "a" * 64
    receipt = _sign_receipt(eval_key, checkpoint_digest=cp)
    coord, live_state = _make_coordinator()

    monkeypatch.setattr(
        gov_mod,
        "verify_rsi_evidence",
        lambda bundle, **kwargs: {"accumulator_hash": "e" * 64, "winding_index": 1},
    )
    monkeypatch.setattr(gov_mod, "_verify_evidence_claim_bindings", lambda **kwargs: None)

    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="rt-seam",
            runtime_dir=_write_nominal_worker(tmp_path),
            trusted_evaluator_pubkeys=(_pubkey_hex(eval_key),),
        ),
        authority_client=None,
    )

    with pytest.raises(GovernanceLeaseError, match="Autoridade de governança Rust"):
        client.verify_and_gate(
            checkpoint_digest=cp,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"signed_safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": [{"id": 1}]},
            evaluation_receipt=receipt,
            rollback_coordinator=coord,
            checkpoint_id="cp_seam",
        )
    assert live_state == {"committed": False}


def test_verify_and_gate_forwards_only_signed_receipt_fields_and_rolls_back_on_authority_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eval_key = Ed25519PrivateKey.generate()
    sidecar_key = Ed25519PrivateKey.generate()
    cp = "b" * 64
    receipt = _sign_receipt(
        eval_key,
        checkpoint_digest=cp,
        metacognitive_accuracy="pass",
        error_recovery="pass",
        constraint_outcomes={"signed_only": "pass"},
    )
    registry = EvaluatorKeyRegistry(trusted_pubkeys=(_pubkey_hex(eval_key),))

    monkeypatch.setattr(
        gov_mod,
        "verify_rsi_evidence",
        lambda bundle, **kwargs: {"accumulator_hash": "e" * 64, "winding_index": 1},
    )
    monkeypatch.setattr(gov_mod, "_verify_evidence_claim_bindings", lambda **kwargs: None)

    # 1. Caminho nominal: chamador tenta injetar profile/constraints divergentes,
    #    mas somente os campos assinados do recibo são encaminhados ao sidecar Rust.
    sock_ok = tmp_path / "sidecar-ok.sock"
    captured, t_ok = _start_sidecar_server(sock_ok, sidecar_key)
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="rt-seam",
            runtime_dir=_write_nominal_worker(tmp_path),
            trusted_evaluator_pubkeys=(_pubkey_hex(eval_key),),
        ),
        authority_client=RustGovernanceAuthorityClient(sock_ok, _pubkey_hex(sidecar_key)),
    )

    res = client.verify_and_gate(
        checkpoint_digest=cp,
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.FAIL,
            error_recovery=VerificationOutcome.FAIL,
        ),
        constraint_outcomes={"untrusted_caller_field": VerificationOutcome.FAIL},
        evidence_bundle={"steps": [{"id": 1}]},
        evaluation_receipt=receipt,
        evaluator_key_registry=registry,
    )
    t_ok.join(timeout=2.0)
    assert res.allowed is True
    assert res.lease_id == "lease-seam-1"
    assert len(captured) == 1
    assert captured[0]["profile"] == {
        "metacognitive_accuracy": "pass",
        "error_recovery": "pass",
    }
    assert captured[0]["constraint_outcomes"] == {"signed_only": "pass"}

    # 2. Erro na autoridade Rust deve executar rollback de checkpoint via _fail.
    sock_err = tmp_path / "sidecar-err.sock"
    _, t_err = _start_sidecar_server(sock_err, sidecar_key, fail_with="sidecar rejected")
    coord, live_state = _make_coordinator()
    client_err = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="rt-seam",
            runtime_dir=str(tmp_path),
            trusted_evaluator_pubkeys=(_pubkey_hex(eval_key),),
        ),
        authority_client=RustGovernanceAuthorityClient(sock_err, _pubkey_hex(sidecar_key)),
    )
    with pytest.raises(GovernanceLeaseError, match="sidecar rejected"):
        client_err.verify_and_gate(
            checkpoint_digest=cp,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"signed_only": VerificationOutcome.PASS},
            evidence_bundle={"steps": [{"id": 1}]},
            evaluation_receipt=receipt,
            evaluator_key_registry=registry,
            rollback_coordinator=coord,
            checkpoint_id="cp_seam",
        )
    t_err.join(timeout=2.0)
    assert live_state == {"committed": False}

    # 3. Mesmo com require_evaluator_receipt=False na política, recibo ausente falha fechado e executa rollback.
    coord2, live_state2 = _make_coordinator()
    relaxed_policy = VerificationPolicy.permissive_dev(require_evaluator_receipt=False)
    client_relaxed = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="rt-seam",
            runtime_dir=str(tmp_path),
            policy=relaxed_policy,
            trusted_evaluator_pubkeys=(_pubkey_hex(eval_key),),
        ),
        authority_client=RustGovernanceAuthorityClient(sock_ok, _pubkey_hex(sidecar_key)),
    )
    with pytest.raises(GovernanceLeaseError, match="Recibo assinado"):
        client_relaxed.verify_and_gate(
            checkpoint_digest=cp,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"untrusted": VerificationOutcome.PASS},
            evidence_bundle={"steps": [{"id": 1}]},
            evaluation_receipt=None,
            rollback_coordinator=coord2,
            checkpoint_id="cp_seam",
        )
    assert live_state2 == {"committed": False}
