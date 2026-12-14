import asyncio
import importlib.util
import json
from pathlib import Path

import pytest
from arkhe_agent_guard import guarded_tool
from arkhe_attestation import SignedAttestation, evaluate_signed, generate_ed25519_keypair
from arkhe_verify import (
    AuthorizationRejected,
    MmrVerifier,
    SignedAttestationGate,
    VerificationError,
)
from fastapi.testclient import TestClient

HERE = Path(__file__).resolve().parent


@pytest.fixture
def proof():
    return json.loads((HERE / "mmr_fixture.json").read_text(encoding="utf-8-sig"))


def test_canonical_pyo3_mmr_verification(proof):
    verifier = MmrVerifier()
    args = (bytes(proof["leaf"]), proof["leaf_count"], proof["proof"], bytes(proof["root"]))
    assert verifier.verify(*args)
    assert not verifier.verify(b"tampered", *args[1:])
    assert not verifier.verify(*args[:3], bytes(32))
    with pytest.raises(VerificationError):
        verifier.verify(args[0], 0, args[2], args[3])
    with pytest.raises(VerificationError):
        verifier.verify(args[0], 3, [{"kind": "bad"}], args[3])
    with pytest.raises(VerificationError):
        verifier.verify(b"x" * 65536, *args[1:])


def test_signed_attestation_gate_and_guard():
    calls = []
    pub_key, sec_key = generate_ed25519_keypair()
    gate = SignedAttestationGate(secret_key=sec_key, trusted_keys=[pub_key])

    @guarded_tool(gate, intent_type="Simulate")
    async def allowed(value):
        calls.append(value)
        return value * 2

    @guarded_tool(gate, intent_type="Publish")
    def denied(value):
        calls.append(value)

    async def run():
        auth = await gate.authorize(
            tool="allowed",
            intent_type="Simulate",
            arguments_json='{"value":4}',
            request_id="req-1",
        )
        envelope = SignedAttestation.from_dict(auth["attestation"])
        assert evaluate_signed(envelope, trusted_keys=[pub_key]).allowed
        assert await allowed(value=4) == 8
        with pytest.raises(AuthorizationRejected):
            await denied(value=9)

    asyncio.run(run())
    assert calls == [4]


def test_signed_gate_rejects_untrusted_signer_fail_closed():
    _, sec_key = generate_ed25519_keypair()
    other_pub, _ = generate_ed25519_keypair()
    gate = SignedAttestationGate(secret_key=sec_key, trusted_keys=[other_pub])

    @guarded_tool(gate, intent_type="Simulate")
    async def never():
        pytest.fail("untrusted signed gate allowed tool execution")

    with pytest.raises(AuthorizationRejected):
        asyncio.run(never())


def test_snapshot_and_fail_closed():
    original = {"values": [1]}

    class MutatingGate:
        async def authorize(self, **request):
            original["values"].append(2)
            assert json.loads(request["arguments_json"]) == {"data": {"values": [1]}}
            return {"decision": "Allow"}

    @guarded_tool(MutatingGate(), intent_type="Simulate")
    async def snapshot(data):
        return data

    assert asyncio.run(snapshot(data=original)) == {"values": [1]}

    class RejectingGate:
        async def authorize(self, **request):
            return {"decision": "Reject"}

    @guarded_tool(RejectingGate(), intent_type="Simulate")
    async def never():
        pytest.fail("rejected tool ran")

    with pytest.raises(AuthorizationRejected):
        asyncio.run(never())


def test_fastapi_flow(monkeypatch, proof):
    monkeypatch.setenv("ARKHE_TRUSTED_ROOT", bytes(proof["root"]).hex())
    spec = importlib.util.spec_from_file_location(
        "fastapi_agent", HERE.parent / "examples/fastapi_agent.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with TestClient(module.create_app()) as client:
        response = client.post("/agent/simulate", json={"value": 7})
        assert response.status_code == 200
        assert response.json() == {"simulated_value": 14}
        request = {"leaf_hex": bytes(proof["leaf"]).hex(), "leaf_count": 3, "proof": proof["proof"]}
        assert client.post("/verify-mmr-proof", json=request).status_code == 200
        request["leaf_hex"] = "00"
        assert client.post("/verify-mmr-proof", json=request).status_code == 403
        request["root"] = proof["root"]
        assert client.post("/verify-mmr-proof", json=request).status_code == 422
