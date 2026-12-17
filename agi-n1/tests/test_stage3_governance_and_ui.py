"""Stage 3 tests: Auditor co-signature, persistent rate limit, ESCALATE guarantee, --log CLI verifier, and loopback HTTP UI/API."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import urllib.request
from pathlib import Path

import pytest

from agi_n1 import (
    ActionGate,
    ContextState,
    CopilotModel,
    GateStatus,
    MockBackend,
    MockSOPRetriever,
    ModelRegistry,
    Policy,
    ReceiptLog,
    SafetyPlane,
    create_http_server,
    generate_keypair,
    parse_loopback_address,
)
from verify_proposal_receipt import verify_proposal_receipt, verify_receipt_log_chain


def test_stage3_auditor_cosignature_and_log_cli_verification(tmp_path: Path):
    gate_kp = generate_keypair("ED25519")
    safety_kp = generate_keypair("ED25519")
    model_kp = generate_keypair("ED25519")
    auditor_kp = generate_keypair("ED25519")

    registry = ModelRegistry(admins={"alice", "bob"}, min_quorum=2)
    registry.register_model("n1-copilot", "3.0.0", model_kp.public_key_hex, "sha256:v3", registered_by="alice")
    registry.promote("n1-copilot", "3.0.0", approvers=["alice", "bob"])

    # Roundtrip ModelRegistry snapshot restore
    restored = ModelRegistry.from_snapshot(registry.export_snapshot())
    assert restored.resolve("n1-copilot", "prod").version == "3.0.0"

    policy = Policy(
        policy_id="n1-stage3",
        policy_version="2026.12",
        approved_sources={"sop-atendimento-atraso": ["2026.1"]},
        rate_limit_max=10,
        rate_limit_window_seconds=60,
    )
    log_path = tmp_path / "stage3_receipts.jsonl"
    gate = ActionGate(
        gate_keypair=gate_kp,
        model_registry=restored,
        safety_plane=SafetyPlane(safety_kp),
        policies={(policy.policy_id, policy.policy_version): policy},
        receipt_log=ReceiptLog(log_path),
        auditor_keypair=auditor_kp,
    )
    copilot = CopilotModel("n1-copilot", "3.0.0", model_kp)

    ctx = ContextState(intent="DELIVERY_DELAY", context_facts=MockBackend().get_order("ORD-301"))
    evidence = MockSOPRetriever().retrieve(ctx.intent)
    prop = copilot.propose(ctx, evidence, policy_id=policy.policy_id, policy_version=policy.policy_version)
    receipt = gate.evaluate(prop, ctx, evidence)
    assert receipt.auditor_signature is not None

    pubkeys = {
        "gate": gate.public_key_hex,
        "gate_scheme": gate.signature_scheme,
        "safety_plane": safety_kp.public_key_hex,
        "safety_scheme": safety_kp.scheme,
        "auditor": auditor_kp.public_key_hex,
        "auditor_scheme": auditor_kp.scheme,
    }
    vr = verify_proposal_receipt(receipt, pubkeys, restored.export_snapshot())
    assert vr.valid, vr.errors
    assert vr.checks["auditor_signature_valid"] is True

    # Tampered auditor signature fails verification
    bad_receipt = receipt.to_dict()
    bad_receipt["auditor_signature"] = "00" * 64
    assert not verify_proposal_receipt(bad_receipt, pubkeys, restored.export_snapshot()).valid

    # Append human decision & verify full log via standalone --log CLI
    gate.record_human_decision(receipt, "APPROVED", "agent-stage3", time_to_decide_ms=640)
    log_audit = verify_receipt_log_chain(log_path, pubkeys, restored.export_snapshot())
    assert log_audit["valid"] is True
    assert log_audit["receipts_checked"] == 1
    assert log_audit["human_decisions_checked"] == 1

    pubkeys_file = tmp_path / "pubkeys.json"
    registry_file = tmp_path / "registry.json"
    pubkeys_file.write_text(json.dumps(pubkeys), encoding="utf-8")
    registry_file.write_text(json.dumps(restored.export_snapshot()), encoding="utf-8")

    verifier_script = Path(__file__).resolve().parent.parent / "verify_proposal_receipt.py"
    cli = subprocess.run(
        [
            sys.executable,
            str(verifier_script),
            "--log",
            str(log_path),
            "--pubkeys",
            str(pubkeys_file),
            "--registry",
            str(registry_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli.returncode == 0, cli.stderr
    assert json.loads(cli.stdout)["valid"] is True


def test_stage3_escalate_never_blocked_by_rate_limit_and_persists_window(tmp_path: Path):
    now = [1000.0]
    rl_path = tmp_path / "rl.jsonl"
    sp_kp = generate_keypair("ED25519")
    sp1 = SafetyPlane(sp_kp, clock=lambda: now[0], rate_limit_path=rl_path)
    policy = Policy(
        policy_id="n1-rl",
        policy_version="2026.12",
        approved_sources={"sop-atendimento-atraso": ["2026.1"]},
        rate_limit_max=1,
        rate_limit_window_seconds=60,
    )
    model_kp = generate_keypair("ED25519")
    gate_kp = generate_keypair("ED25519")
    reg = ModelRegistry()
    reg.register_model("n1-copilot", "3.0.0", model_kp.public_key_hex, "sha256:v3")
    gate1 = ActionGate(gate_kp, reg, sp1, {(policy.policy_id, policy.policy_version): policy})
    copilot = CopilotModel("n1-copilot", "3.0.0", model_kp)
    ctx = ContextState(intent="DELIVERY_DELAY", context_facts=MockBackend().get_order("ORD-RL"))
    ev = MockSOPRetriever().retrieve(ctx.intent)

    # First REPLY consumes the 1/60s slot
    r1 = gate1.evaluate(copilot.propose(ctx, ev, policy_id=policy.policy_id, policy_version=policy.policy_version, action_type="REPLY"), ctx, ev)
    assert r1.action_gate_decision.status == GateStatus.APPROVED

    # Recreate SafetyPlane from persisted rl.jsonl -> rate limit STILL triggers for REPLY
    now[0] = 1005.0
    sp2 = SafetyPlane(sp_kp, clock=lambda: now[0], rate_limit_path=rl_path)
    gate2 = ActionGate(gate_kp, reg, sp2, {(policy.policy_id, policy.policy_version): policy})
    r2 = gate2.evaluate(copilot.propose(ctx, ev, policy_id=policy.policy_id, policy_version=policy.policy_version, action_type="REPLY"), ctx, ev)
    assert r2.action_gate_decision.status == GateStatus.REJECTED_SAFETY_VETO

    # ESCALATE is NEVER blocked by rate limit (Decreto 13.135/2026)
    r3 = gate2.evaluate(copilot.propose(ctx, ev, policy_id=policy.policy_id, policy_version=policy.policy_version, action_type="ESCALATE"), ctx, ev)
    assert r3.action_gate_decision.status == GateStatus.APPROVED


def test_stage3_loopback_http_console_and_api_end_to_end(tmp_path: Path):
    with pytest.raises(ValueError):
        parse_loopback_address("0.0.0.0:8792")

    server, state = create_http_server("127.0.0.1:0", state_dir=tmp_path / "srv_state")
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        with urllib.request.urlopen(f"{base}/") as resp:
            html = resp.read().decode("utf-8")
            assert resp.status == 200
            assert "Escalar para atendente humano" in html

        def _post(path: str, body: dict) -> dict:
            req = urllib.request.Request(
                f"{base}{path}",
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req) as resp:
                return json.loads(resp.read().decode("utf-8"))

        triage_out = _post(
            "/api/triage",
            {
                "conversation_id": "conv-http-1",
                "intent": "DELIVERY_DELAY",
                "customer_message": "Meu pedido atrasou 4 dias, quero reenvio",
                "order_id": "ORD-HTTP-1",
            },
        )
        assert triage_out["receipt"]["action_gate_decision"]["status"] == GateStatus.APPROVED
        assert triage_out["ui_presentation"]["mode"] == "PASSIVE_SUGGESTION"

        hd = _post(
            "/api/human-decision",
            {
                "receipt_hash": triage_out["receipt"]["receipt_hash"],
                "decision": "APPROVED",
                "operator_id": "operator-http-1",
                "time_to_decide_ms": 500,
            },
        )
        assert hd["receipt_hash"] == triage_out["receipt"]["receipt_hash"]

        verified = _post(
            "/api/verify",
            {
                "receipt": triage_out["receipt"],
                "human_decision": hd,
            },
        )
        assert verified["valid"] is True
        assert verified["checks"]["auditor_signature_valid"] is True

        with urllib.request.urlopen(f"{base}/api/history/conv-http-1") as resp:
            hist = json.loads(resp.read().decode("utf-8"))
            assert len(hist["turns"]) == 1

        with urllib.request.urlopen(f"{base}/api/health") as resp:
            health = json.loads(resp.read().decode("utf-8"))
            assert health["wormgraph_chain_valid"] is True
            assert health["turns_logged"] == 1
    finally:
        server.shutdown()
        server.server_close()
