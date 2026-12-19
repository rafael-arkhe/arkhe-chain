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
    assert not verifier.verify(b"tampered", *args[1:])
    assert not verifier.verify(*args[:2], bytes(32))
    # Unversioned v1 list payload must be rejected fail-closed.
    with pytest.raises(VerificationError):
        verifier.verify(args[0], [{"kind": "node", "direction": "left", "hash": [0] * 32}], args[2])
    # Non-v2 profile must be rejected fail-closed.
    with pytest.raises(VerificationError):
        verifier.verify(args[0], {**args[1], "profile": "arkhe-mmr@1"}, args[2])
    # Missing profile must be rejected fail-closed.
    unversioned = dict(args[1])
    unversioned.pop("profile", None)
    with pytest.raises(VerificationError):
        verifier.verify(args[0], unversioned, args[2])
    with pytest.raises(VerificationError):
        verifier.verify(args[0], {**args[1], "total_leaves": 0}, args[2])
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


def test_arkhe_verify_tcb_isolation_ast_and_sys_modules(monkeypatch):
    import ast
    import sys
    from types import ModuleType

    from arkhe_verify import (
        ALLOWED_AGI_CORE_MODULES,
        ERR_TCB_ISOLATION_VIOLATION,
        FORBIDDEN_PRODUCER_MODULE_PREFIXES,
        assert_verifier_tcb_isolated,
    )

    verify_pkg = HERE.parent / "src" / "arkhe_verify"
    for py_file in sorted(verify_pkg.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        leaked = [
            mod
            for mod in sorted(imported)
            if any(
                mod == prefix or mod.startswith(f"{prefix}.")
                for prefix in FORBIDDEN_PRODUCER_MODULE_PREFIXES
            )
            or (
                (mod == "agi_core" or mod.startswith("agi_core."))
                and mod not in ALLOWED_AGI_CORE_MODULES
            )
            or mod == "arkhe_agent_guard"
            or mod.startswith("arkhe_agent_guard.")
        ]
        assert leaked == [], f"Forbidden producer imports in {py_file.name}: {leaked}"

    for forbidden_mod in ("arkhe_runtime", "arkhe", "agi_core.copilot", "agi_n1_copilot"):
        monkeypatch.setitem(sys.modules, forbidden_mod, ModuleType(forbidden_mod))
        with pytest.raises(AssertionError, match=ERR_TCB_ISOLATION_VIOLATION):
            assert_verifier_tcb_isolated()
        monkeypatch.delitem(sys.modules, forbidden_mod, raising=False)


def test_arkhe_verify_rejects_observational_telemetry_as_proof(proof):
    verifier = MmrVerifier()
    telemetry_proof = dict(proof["proof"])
    telemetry_proof["evidence_kind"] = "observational_telemetry"
    with pytest.raises(VerificationError, match="TELEMETRY_AS_PROOF_REJECTED"):
        verifier.verify(bytes(proof["leaf"]), telemetry_proof, bytes(proof["root"]))

    confirmado_proof = dict(proof["proof"])
    confirmado_proof["epistemic_label"] = "CONFIRMADO"
    with pytest.raises(VerificationError, match="TELEMETRY_AS_PROOF_REJECTED"):
        verifier.verify(bytes(proof["leaf"]), confirmado_proof, bytes(proof["root"]))

    gate = SignedAttestationGate()
    assert not gate.verify_receipt(
        tool="simulate",
        intent_type="Simulate",
        arguments_json='{"value":7}',
        request_id="req-telemetry",
        receipt={
            "decision": "Allow",
            "telemetry_only": True,
            "epistemic_label": "CONFIRMADO",
            "signature_hex": "00" * 64,
            "public_key_hex": gate.public_key.hex(),
        },
    )
