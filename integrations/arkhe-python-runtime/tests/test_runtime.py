import asyncio
import json
from pathlib import Path

import pytest
from arkhe_agent_guard import guarded_tool
from arkhe_verify import (
    AuthorizationRejected,
    MmrVerifier,
    SignedAttestationGate,
    VerificationError,
)

HERE = Path(__file__).resolve().parent


@pytest.fixture
def proof():
    return json.loads((HERE / "mmr_fixture.json").read_text(encoding="utf-8-sig"))


def test_native_mmr_verification(proof):
    verifier = MmrVerifier()
    args = (bytes(proof["leaf"]), proof["proof"], bytes(proof["root"]))
    assert verifier.verify(*args)
    assert not verifier.verify(bytes(32), proof["proof"], bytes(proof["root"]))
    assert not verifier.verify(bytes(proof["leaf"]), proof["proof"], bytes(32))
    # Unversioned v1 ProofStep array must fail closed.
    with pytest.raises(VerificationError):
        verifier.verify(args[0], [{"kind": "node", "direction": "left", "hash": [0] * 32}], args[2])
    # Missing or non-AKG-MMR-v2 profile must fail closed.
    bad_profile = dict(proof["proof"], profile="arkhe-mmr@1")
    with pytest.raises(VerificationError):
        verifier.verify(args[0], bad_profile, args[2])
    bad_bounds = dict(proof["proof"], total_leaves=0)
    with pytest.raises(VerificationError):
        verifier.verify(args[0], bad_bounds, args[2])
    with pytest.raises(VerificationError):
        verifier.verify(b"x" * 65537, args[1], args[2])


def test_signed_gate_and_guard():
    calls = []
    gate = SignedAttestationGate()

    @guarded_tool(gate, intent_type="Simulate")
    async def allowed(value):
        calls.append(value)
        return value * 2

    @guarded_tool(gate, intent_type="Publish")
    def denied(value):
        calls.append(value)

    async def run():
        assert await allowed(value=4) == 8
        with pytest.raises(AuthorizationRejected):
            await denied(value=9)

    asyncio.run(run())
    assert calls == [4]


def test_signed_gate_receipt_verification():
    gate = SignedAttestationGate()

    async def run():
        receipt = await gate.authorize(
            tool="simulate",
            intent_type="Simulate",
            arguments_json='{"value":7}',
            request_id="req-1",
        )
        assert gate.verify_receipt(
            tool="simulate",
            intent_type="Simulate",
            arguments_json='{"value":7}',
            request_id="req-1",
            receipt=receipt,
        )
        assert not gate.verify_receipt(
            tool="simulate",
            intent_type="Simulate",
            arguments_json='{"value":8}',
            request_id="req-1",
            receipt=receipt,
        )

    asyncio.run(run())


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
