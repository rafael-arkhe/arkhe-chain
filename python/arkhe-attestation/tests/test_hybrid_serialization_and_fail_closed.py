from dataclasses import replace

import pytest
from arkhe_attestation import (
    BUNDLE_VERSION,
    Attestation,
    GateDecision,
    SignedAttestation,
    _native,
    build_wormgraph_node,
    canonical_agent_identity,
    compute_ovb_mmr_root,
    evaluate,
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
    sign_ovb_bundle,
    verify_ovb_bundle,
)
from arkhe_native import blake3_hex


def _sample_base_attestation() -> Attestation:
    base = Attestation(
        name="hybrid-verifier",
        item_count=3,
        falsifier_count=3,
        status="verified",
        artifact_hash="a" * 64,
        tree_commit="b" * 40,
        counterexamples_executed=8,
        counterexamples_survived=0,
        counterexamples_equivalent=0,
    )
    return replace(base, record_hash=base.compute_digest())


def test_native_exports_exact_13_functions():
    expected = {
        "encode_attestation_cbor",
        "decode_attestation_cbor",
        "attestation_digest",
        "attestation_signing_message",
        "generate_ed25519_keypair",
        "derive_ed25519_public_key",
        "sign_ed25519",
        "verify_ed25519",
        "generate_mldsa65_keypair",
        "sign_mldsa65",
        "verify_mldsa65",
        "canonicalize_rfc0002_object",
        "evaluate_rfc0002_conformance",
    }
    exported = {
        name
        for name in dir(_native)
        if not name.startswith("_") and callable(getattr(_native, name))
    }
    assert expected.issubset(exported)


def test_hybrid_cbor_roundtrip_and_digest_invariance():
    base = _sample_base_attestation()
    base_digest = base.compute_digest()

    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()

    hybrid = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)
    assert hybrid.compute_digest() == base_digest

    cbor = hybrid.to_canonical_cbor()
    decoded = Attestation.from_canonical_cbor(cbor)
    assert decoded == hybrid
    assert decoded.ed25519_public_key == ed_pk
    assert decoded.ed25519_signature == hybrid.ed25519_signature
    assert decoded.mldsa65_public_key == pq_pk
    assert decoded.mldsa65_signature == hybrid.mldsa65_signature
    assert decoded.compute_digest() == base_digest

    dec = evaluate(
        decoded,
        trusted_ed25519_keys=[ed_pk],
        trusted_mldsa65_keys=[pq_pk],
    )
    assert dec == GateDecision(allowed=True, reason="ok")


def test_hybrid_fields_serialized_in_attestation_and_signed_envelope_dicts():
    base = _sample_base_attestation()
    base_dict = base.to_dict()
    for field in (
        "ed25519_public_key",
        "ed25519_signature",
        "mldsa65_public_key",
        "mldsa65_signature",
    ):
        assert field not in base_dict

    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()
    hybrid = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)

    hybrid_dict = hybrid.to_dict()
    assert hybrid_dict["ed25519_public_key"] == ed_pk.hex()
    assert hybrid_dict["ed25519_signature"] == hybrid.ed25519_signature.hex()
    assert hybrid_dict["mldsa65_public_key"] == pq_pk.hex()
    assert hybrid_dict["mldsa65_signature"] == hybrid.mldsa65_signature.hex()

    envelope = SignedAttestation.sign_mldsa65(hybrid, pq_sk, pq_pk)
    env_dict = envelope.to_dict()
    att_dict = env_dict["attestation"]
    assert att_dict["ed25519_public_key"] == ed_pk.hex()
    assert att_dict["ed25519_signature"] == hybrid.ed25519_signature.hex()
    assert att_dict["mldsa65_public_key"] == pq_pk.hex()
    assert att_dict["mldsa65_signature"] == hybrid.mldsa65_signature.hex()

    roundtripped = SignedAttestation.from_dict(env_dict)
    assert roundtripped.attestation == hybrid
    assert roundtripped.digest == base.compute_digest()


@pytest.mark.parametrize(
    "bad_keys",
    [
        None,
        b"raw-bytes-instead-of-sequence",
        "not-a-sequence-of-bytes",
        [],
        [b""],
        ["not-bytes"],
        [123],
    ],
)
def test_evaluate_hybrid_rejects_malformed_trusted_keys_fail_closed(bad_keys):
    base = _sample_base_attestation()
    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()
    hybrid = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)

    dec_ed = evaluate(
        hybrid,
        trusted_ed25519_keys=bad_keys,  # type: ignore[arg-type]
        trusted_mldsa65_keys=[pq_pk],
    )
    assert dec_ed.allowed is False
    assert "Ed25519" in dec_ed.reason

    dec_pq = evaluate(
        hybrid,
        trusted_ed25519_keys=[ed_pk],
        trusted_mldsa65_keys=bad_keys,  # type: ignore[arg-type]
    )
    assert dec_pq.allowed is False
    assert "ML-DSA-65" in dec_pq.reason


def test_evaluate_hybrid_catches_verification_exceptions_fail_closed(monkeypatch):
    base = _sample_base_attestation()
    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()
    hybrid = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)

    def _boom(*_args, **_kwargs):
        raise RuntimeError("falha simulada no kernel")

    monkeypatch.setattr(Attestation, "verify_ed25519", _boom)
    dec = evaluate(
        hybrid,
        trusted_ed25519_keys=[ed_pk],
        trusted_mldsa65_keys=[pq_pk],
    )
    assert dec.allowed is False
    assert "falha simulada no kernel" in dec.reason


@pytest.mark.parametrize(
    ("location", "field_name"),
    [
        ("envelope", "public_key"),
        ("envelope", "signature"),
        ("attestation", "ed25519_public_key"),
        ("attestation", "ed25519_signature"),
        ("attestation", "mldsa65_public_key"),
        ("attestation", "mldsa65_signature"),
    ],
)
@pytest.mark.parametrize(
    "mutator",
    [
        pytest.param(lambda value: f" {value}", id="leading-space"),
        pytest.param(lambda value: f"{value} ", id="trailing-space"),
        pytest.param(lambda value: f"{value[:4]} {value[4:]}", id="internal-space"),
        pytest.param(lambda value: f"\t{value}", id="tab"),
        pytest.param(lambda value: f"{value}\n", id="newline"),
        pytest.param(lambda value: f"{value[:4]}\r{value[4:]}", id="carriage-return"),
        pytest.param(lambda value: f"0x{value}", id="0x-prefix"),
        pytest.param(lambda value: value[:-1], id="odd-length"),
        pytest.param(lambda value: value.upper(), id="uppercase"),
    ],
)
def test_signed_attestation_from_dict_rejects_non_strict_hex(location, field_name, mutator):
    base = _sample_base_attestation()
    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()
    hybrid = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)
    envelope = SignedAttestation.sign_mldsa65(hybrid, pq_sk, pq_pk)
    env_dict = envelope.to_dict()

    target = env_dict if location == "envelope" else env_dict["attestation"]
    original = target[field_name]
    mutated = mutator(original)
    if mutated == original:
        mutated = "AA" + original[2:]
    target[field_name] = mutated

    with pytest.raises(ValueError, match=field_name):
        SignedAttestation.from_dict(env_dict)


@pytest.mark.parametrize("field_name", ["public_key", "signature"])
@pytest.mark.parametrize(
    "mutator",
    [
        pytest.param(lambda value: f" {value}", id="leading-space"),
        pytest.param(lambda value: f"{value} ", id="trailing-space"),
        pytest.param(lambda value: f"{value[:4]}\t{value[4:]}", id="internal-tab"),
        pytest.param(lambda value: f"{value}\n", id="newline"),
        pytest.param(lambda value: f"{value[:4]}\r{value[4:]}", id="carriage-return"),
        pytest.param(lambda value: f"0x{value}", id="0x-prefix"),
        pytest.param(lambda value: value[:-1], id="odd-length"),
        pytest.param(lambda value: value.upper(), id="uppercase"),
    ],
)
def test_verify_ovb_bundle_rejects_non_strict_hex_signatures(field_name, mutator):
    ed_pk, ed_sk = generate_ed25519_keypair()
    content = "strict-hex-ovb"
    node = build_wormgraph_node(
        state_id=blake3_hex(content.encode("utf-8")),
        intent_id="intent-1",
        verdict="Allow",
        transition_id="t-1",
        reject_reason=None,
        parent_ids=[],
        timestamp=1,
        content=content,
    )
    nodes = [node]
    ovb = {
        "bundle_version": BUNDLE_VERSION,
        "agent_identity": canonical_agent_identity(nodes),
        "mmr_root": compute_ovb_mmr_root([node["node_id"]]),
        "trust_root_id": "rekor:prod:anchor-strict-hex",
        "wormgraph_nodes": nodes,
    }
    sig_entry = sign_ovb_bundle(ovb, algorithm="ed25519", secret_key=ed_sk, public_key=ed_pk)
    assert verify_ovb_bundle(
        {**ovb, "signatures": [sig_entry]},
        creator_key_id="creator",
        trusted_keys=[ed_pk],
    )["ok"]

    original = sig_entry[field_name]
    mutated = mutator(original)
    if mutated == original:
        mutated = "AA" + original[2:]
    bad_sig_entry = {**sig_entry, field_name: mutated}

    report = verify_ovb_bundle(
        {**ovb, "signatures": [bad_sig_entry]},
        creator_key_id="creator",
        trusted_keys=[ed_pk],
    )
    assert report["ok"] is False
    assert report["signature_ok"] is False
