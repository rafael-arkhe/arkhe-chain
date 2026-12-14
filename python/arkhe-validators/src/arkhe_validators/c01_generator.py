import json

import blake3
import cbor2

DOMAIN_VERIFY = bytes.fromhex("414B473A5645524946593A763100")
DOMAIN_VERIFY_SIG = bytes.fromhex("414B473A5645524946592D5349473A763100")


def sort_set(items, key_func=lambda x: cbor2.dumps(x, canonical=True)):
    return sorted(items, key=key_func)


def build_vr():
    intent_digest = bytes([1] * 32)
    claim_refs = sort_set(["claim1"])

    verifier = {
        "principal": {"scheme": "did", "value": "did:example:alice"},
        "authority_domain": "example.com",
        "verifier_class": "independent",
        "key_ref": {"scheme": "key", "value": "key-123"},
    }

    verification_method = {
        "kind": "executable",
        "tool_identity": {"scheme": "tool", "value": "test-runner"},
        "tool_version": "1.0",
        "target_scope": {"kind": "component", "value": "auth"},
        "expected_result": {"kind": "bool", "value": True},
        "actual_result": {"kind": "bool", "value": True},
    }

    evidence_ref = {"evidence_class": "test_log", "content_digest": bytes([2] * 32)}
    evidence = sort_set(
        [evidence_ref], key_func=lambda e: e["content_digest"] + cbor2.dumps(e, canonical=True)
    )

    findings = []

    result = {
        "verdict": "PASS",
        # findings is absent since it's optional? Wait, the schema says:
        # findings: array finding  no  semantic_set
        # Required? Let's assume empty array is required.
        "findings": sort_set(findings),
    }

    evaluation_context = {
        "branch_ref": "main",
        "base_frontier_digest": bytes([3] * 32),
        "composed_intents": sort_set([], key_func=lambda d: d),
        "dependency_closure": sort_set([], key_func=lambda d: d),
        "property_refs": sort_set(
            [{"name": "auth_integrity", "version": 1}],
            key_func=lambda p: p["name"].encode("utf-8") + str(p["version"]).encode("utf-8"),
        ),
        "scopes": sort_set(
            [{"kind": "component", "value": "auth"}],
            key_func=lambda s: cbor2.dumps(s, canonical=True),
        ),
        "policy_version": {"policy_id": "akg-baseline-v1", "version": 1},
        "environment": {"environment_version": 1},
        "verifier_inputs_digest": bytes([4] * 32),
    }

    env_cbor = cbor2.dumps(evaluation_context["environment"], canonical=True)
    evaluation_context["environment"]["environment_digest"] = blake3.blake3(env_cbor).digest()

    policy_ref = {"policy_id": "akg-baseline-v1", "version": 1}

    vr_unsigned = {
        "record_version": 1,
        "intent_digest": intent_digest,
        "claim_refs": claim_refs,
        "verifier": verifier,
        "verification_method": verification_method,
        "evidence": evidence,
        "result": result,
        "evaluation_context": evaluation_context,
        "issued_at": 1700000000,
        "policy_ref": policy_ref,
    }

    return vr_unsigned


vr_unsigned = build_vr()
vr_cbor = cbor2.dumps(vr_unsigned, canonical=True)
vr_digest = blake3.blake3(DOMAIN_VERIFY + vr_cbor).digest()
msg_to_sign = DOMAIN_VERIFY_SIG + vr_digest

print("VR Unsigned JSON:")
print(json.dumps(vr_unsigned, indent=2, default=lambda x: x.hex() if isinstance(x, bytes) else x))
print("\nVR CBOR (hex):", vr_cbor.hex())
print("VR Digest (hex):", vr_digest.hex())
print("Message to Sign (hex):", msg_to_sign.hex())
