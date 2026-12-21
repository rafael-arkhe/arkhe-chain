from dataclasses import replace

import pytest
from arkhe_attestation import (
    SIG_ALG_ED25519,
    SIG_ALG_MLDSA65,
    Attestation,
    SignedAttestation,
    _native,
    evaluate,
    evaluate_signed,
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
)


def _sample_attestation() -> Attestation:
    base = Attestation(
        name="governance-verifier",
        item_count=4,
        falsifier_count=4,
        status="verified",
        artifact_hash="a" * 64,
        tree_commit="b" * 40,
        counterexamples_executed=10,
        counterexamples_survived=0,
        counterexamples_equivalent=0,
    )
    return replace(base, record_hash=base.compute_digest())


def test_attestation_canonical_cbor_roundtrip_and_digest():
    att = _sample_attestation()
    assert att.compute_record_hash() == att.compute_digest()
    assert len(att.compute_digest()) == 64

    cbor = att.to_canonical_cbor()
    decoded = Attestation.from_canonical_cbor(cbor)
    assert decoded == att
    assert att.compute_digest() == decoded.compute_digest()


def test_attestation_cbor_roundtrip_with_signature_and_rejects_tampered_record_hash():
    att = _sample_attestation()
    pk, sk = generate_mldsa65_keypair()
    sig = att.sign_mldsa65(sk)
    signed = replace(
        att,
        signature_algorithm=SIG_ALG_MLDSA65,
        signer_public_key=pk,
        signature=sig,
    )
    cbor = signed.to_canonical_cbor()
    decoded = Attestation.from_canonical_cbor(cbor)
    assert decoded == signed
    assert evaluate(decoded, trusted_keys=[pk]).allowed is True

    # Tampering record_hash in canonical CBOR must fail decoding
    tampered = replace(signed, record_hash="0" * 64)
    tampered_cbor = tampered.to_canonical_cbor()
    with pytest.raises(ValueError, match="record_hash"):
        Attestation.from_canonical_cbor(tampered_cbor)

    # Tampering payload field while keeping old record_hash must fail decoding
    tampered_field = replace(signed, item_count=signed.item_count + 1)
    tampered_field_cbor = tampered_field.to_canonical_cbor()
    with pytest.raises(ValueError, match="record_hash"):
        Attestation.from_canonical_cbor(tampered_field_cbor)


def test_attestation_rejects_malformed_cbor():
    with pytest.raises(ValueError):
        Attestation.from_canonical_cbor(b"\xff\xfe\xfd")


def test_native_verify_requires_trusted_keys_argument():
    att = _sample_attestation()
    msg = att.signing_message()

    ed_pk, ed_sk = generate_ed25519_keypair()
    ed_sig = att.sign_ed25519(ed_sk)
    with pytest.raises(TypeError):
        _native.verify_ed25519(ed_pk, msg, ed_sig)
    with pytest.raises(TypeError):
        _native.verify_ed25519(ed_pk, msg, ed_sig, None)
    assert _native.verify_ed25519(ed_pk, msg, ed_sig, []) is False

    pq_pk, pq_sk = generate_mldsa65_keypair()
    pq_sig = att.sign_mldsa65(pq_sk)
    with pytest.raises(TypeError):
        _native.verify_mldsa65(pq_pk, msg, pq_sig)
    with pytest.raises(TypeError):
        _native.verify_mldsa65(pq_pk, msg, pq_sig, None)
    assert _native.verify_mldsa65(pq_pk, msg, pq_sig, []) is False


def test_attestation_ed25519_sign_verify_and_trust_root():
    att = _sample_attestation()
    pk, sk = generate_ed25519_keypair()
    other_pk, _ = generate_ed25519_keypair()

    sig = att.sign_ed25519(sk)
    assert len(pk) == 32
    assert len(sig) == 64
    assert att.verify_ed25519(pk, sig, trusted_keys=[pk]) is True

    signed = replace(
        att,
        signature_algorithm=SIG_ALG_ED25519,
        signer_public_key=pk,
        signature=sig,
    )
    assert evaluate(signed, trusted_keys=[pk]).allowed is True
    assert evaluate(signed, trusted_keys=[]).allowed is False
    assert evaluate(signed, trusted_keys=[other_pk]).allowed is False

    # Untrusted key rejected (fail-closed)
    assert att.verify_ed25519(pk, sig, trusted_keys=[]) is False
    assert att.verify_ed25519(pk, sig, trusted_keys=[other_pk]) is False

    # Direct _native call rejects omitted or None trusted_keys
    msg = att.signing_message()
    with pytest.raises(TypeError):
        _native.verify_ed25519(pk, msg, sig)
    with pytest.raises(TypeError):
        _native.verify_ed25519(pk, msg, sig, None)
    assert _native.verify_ed25519(pk, msg, sig, []) is False
    assert _native.verify_ed25519(pk, msg, sig, [other_pk]) is False
    assert _native.verify_ed25519(pk, msg, sig, [pk]) is True

    # Tampered signature rejected
    bad_sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
    assert att.verify_ed25519(pk, bad_sig, trusted_keys=[pk]) is False


def test_attestation_mldsa65_sign_verify_and_forgery_rejection():
    att = _sample_attestation()
    pk, sk = generate_mldsa65_keypair()
    other_pk, _ = generate_mldsa65_keypair()

    assert len(pk) == 1952
    sig = att.sign_mldsa65(sk)
    assert len(sig) == 3309

    signed = replace(
        att,
        signature_algorithm=SIG_ALG_MLDSA65,
        signer_public_key=pk,
        signature=sig,
    )
    assert att.verify_mldsa65(pk, sig, trusted_keys=[pk]) is True
    ed_pk, ed_sk = generate_ed25519_keypair()
    hybrid_att = att.sign_hybrid(ed_sk, ed_pk, sk, pk)
    assert (
        evaluate(
            hybrid_att,
            trusted_ed25519_keys=[ed_pk],
            trusted_mldsa65_keys=[pk],
        ).allowed
        is True
    )
    assert evaluate(att).allowed is False
    signed_att = att.with_mldsa65_signature(pk, sk)
    assert evaluate(signed_att, trusted_keys=[pk]).allowed is True
    assert evaluate(signed_att, trusted_keys=[other_pk]).allowed is False
    assert evaluate(signed, trusted_keys=[pk]).allowed is True
    assert evaluate(signed, trusted_keys=[]).allowed is False
    assert evaluate(signed, trusted_keys=[other_pk]).allowed is False

    envelope = SignedAttestation.sign_mldsa65(att, sk, pk)
    assert evaluate_signed(envelope, trusted_keys=[pk]).allowed is True

    # Untrusted key rejected
    assert att.verify_mldsa65(pk, sig, trusted_keys=[]) is False
    assert att.verify_mldsa65(pk, sig, trusted_keys=[other_pk]) is False
    assert evaluate_signed(envelope, trusted_keys=[other_pk]).allowed is False

    # Forged signature constructed from public key + digest rejected
    digest_bytes = bytes.fromhex(att.compute_digest())
    forged_sig = digest_bytes + pk + bytes(3309 - len(digest_bytes) - len(pk))
    assert len(forged_sig) == 3309
    assert att.verify_mldsa65(pk, forged_sig, trusted_keys=[pk]) is False
    forged_envelope = replace(envelope, signature=forged_sig)
    assert evaluate_signed(forged_envelope, trusted_keys=[pk]).allowed is False

    # Wrong signature length rejected
    assert att.verify_mldsa65(pk, sig[:-1], trusted_keys=[pk]) is False

    # Record hash divergence rejected
    divergent_att = replace(att, record_hash="0" * 64)
    divergent_env = SignedAttestation.sign_mldsa65(divergent_att, sk, pk)
    dec = evaluate_signed(divergent_env, trusted_keys=[pk])
    assert dec.allowed is False
    assert "record_hash" in dec.reason


def test_hybrid_cbor_and_dict_roundtrip_preserves_fields_and_digest():
    base = _sample_attestation()
    base_digest = base.compute_digest()
    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()

    hybrid = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)
    assert hybrid.record_hash == base_digest
    assert hybrid.compute_digest() == base_digest

    # Canonical CBOR roundtrip preserves all 4 hybrid fields and digest
    cbor = hybrid.to_canonical_cbor()
    decoded_cbor = Attestation.from_canonical_cbor(cbor)
    assert decoded_cbor == hybrid
    assert decoded_cbor.ed25519_public_key == ed_pk
    assert decoded_cbor.ed25519_signature == hybrid.ed25519_signature
    assert decoded_cbor.mldsa65_public_key == pq_pk
    assert decoded_cbor.mldsa65_signature == hybrid.mldsa65_signature
    assert decoded_cbor.record_hash == base_digest
    assert decoded_cbor.compute_digest() == base_digest
    assert (
        evaluate(
            decoded_cbor,
            trusted_ed25519_keys=[ed_pk],
            trusted_mldsa65_keys=[pq_pk],
        ).allowed
        is True
    )

    # Attestation.to_dict() preserves all 4 hybrid fields as hex
    att_dict = hybrid.to_dict()
    assert att_dict["ed25519_public_key"] == ed_pk.hex()
    assert att_dict["ed25519_signature"] == hybrid.ed25519_signature.hex()
    assert att_dict["mldsa65_public_key"] == pq_pk.hex()
    assert att_dict["mldsa65_signature"] == hybrid.mldsa65_signature.hex()
    assert att_dict["record_hash"] == base_digest

    # SignedAttestation.to_dict() / from_dict() roundtrip preserves hybrid fields
    envelope = SignedAttestation.sign_mldsa65(hybrid, pq_sk, pq_pk)
    env_dict = envelope.to_dict()
    assert env_dict["attestation"]["ed25519_public_key"] == ed_pk.hex()
    assert env_dict["attestation"]["ed25519_signature"] == hybrid.ed25519_signature.hex()
    assert env_dict["attestation"]["mldsa65_public_key"] == pq_pk.hex()
    assert env_dict["attestation"]["mldsa65_signature"] == hybrid.mldsa65_signature.hex()
    restored_env = SignedAttestation.from_dict(env_dict)
    assert restored_env == envelope
    assert restored_env.attestation.compute_digest() == base_digest
    assert evaluate_signed(restored_env, trusted_keys=[pq_pk]).allowed is True
    assert (
        evaluate(
            restored_env.attestation,
            trusted_ed25519_keys=[ed_pk],
            trusted_mldsa65_keys=[pq_pk],
        ).allowed
        is True
    )

    # Non-hybrid SignedAttestation remains backwards-compatible (omits hybrid keys)
    plain_env = SignedAttestation.sign_ed25519(base, ed_sk, ed_pk)
    plain_dict = plain_env.to_dict()
    for field_name in (
        "ed25519_public_key",
        "ed25519_signature",
        "mldsa65_public_key",
        "mldsa65_signature",
    ):
        assert field_name not in plain_dict["attestation"]
    assert SignedAttestation.from_dict(plain_dict) == plain_env


def test_lazy_native_fail_closed_when_arkhe_native_unavailable(monkeypatch):
    import arkhe_attestation
    from arkhe_attestation import bundle as bundle_mod
    from arkhe_attestation import contract as contract_mod
    from arkhe_attestation import gate as gate_mod

    monkeypatch.setattr(contract_mod, "_native", None)
    monkeypatch.setattr(bundle_mod, "blake3_hex", None)
    monkeypatch.setattr(bundle_mod, "MmrV2", None)
    monkeypatch.setattr(gate_mod, "generate_ed25519_keypair", None)

    with pytest.raises(RuntimeError, match="arkhe_native"):
        arkhe_attestation.generate_ed25519_keypair()

    with pytest.raises(RuntimeError, match="arkhe_native"):
        _ = arkhe_attestation._native

    with pytest.raises(RuntimeError, match="arkhe_native"):
        bundle_mod.compute_ovb_mmr_root(["leaf"])

    with pytest.raises(RuntimeError, match="arkhe_native"):
        gate_mod.SignedAttestationGate()


def test_verify_ovb_bundle_contract_and_signature_fail_closed(monkeypatch):
    import arkhe_native
    from arkhe_attestation import (
        BUNDLE_VERSION,
        build_wormgraph_node,
        canonical_agent_identity,
        compute_ovb_mmr_root,
        sign_ovb_bundle,
        verify_ovb_bundle,
    )
    from arkhe_attestation import bundle as bundle_mod

    n1 = build_wormgraph_node(
        state_id=arkhe_native.blake3_hex(b"atom-allow"),
        intent_id="intent-1",
        verdict="Allow",
        transition_id="t-1",
        reject_reason=None,
        parent_ids=[],
        timestamp=1,
        content="atom-allow",
    )
    n2 = build_wormgraph_node(
        state_id=arkhe_native.blake3_hex(b"atom-reject"),
        intent_id="intent-2",
        verdict="Reject",
        transition_id=None,
        reject_reason="policy",
        parent_ids=[n1["node_id"]],
        timestamp=2,
        content="atom-reject",
    )
    nodes = [n1, n2]
    agent_identity = canonical_agent_identity(nodes)
    mmr_root = compute_ovb_mmr_root([n1["node_id"], n2["node_id"]])
    trust_root_id = "rekor:dryrun:" + arkhe_native.blake3_hex(mmr_root.encode())

    ed_pk, ed_sk = generate_ed25519_keypair()
    other_ed_pk, _ = generate_ed25519_keypair()
    ed_sig = sign_ovb_bundle(
        agent_identity,
        mmr_root,
        trust_root_id,
        secret_key=ed_sk,
        public_key=ed_pk,
        scheme="ed25519",
    )
    base_ovb = {
        "bundle_version": BUNDLE_VERSION,
        "wormgraph_nodes": nodes,
        "agent_identity": agent_identity,
        "mmr_root": mmr_root,
        "trust_root_id": trust_root_id,
        "signatures": [ed_sig],
    }

    report = verify_ovb_bundle(base_ovb, creator_key_id="creator", trusted_keys=[ed_pk])
    assert report["ok"] is True
    assert report["errors"] == []
    assert report["nodes_verified"] == 2
    assert report["allows"] == 1
    assert report["rejects"] == 1
    assert report["identity_ok"] is True
    assert report["mmr_root_ok"] is True
    assert report["trust_root_derivation_ok"] is True
    assert report["trust_root_independent"] is True
    assert report["parent_chain_ok"] is True
    assert report["content_bound_to_chain"] is True
    assert report["node_ids_recomputed_ok"] is True
    assert report["signatures_ok"] is True
    assert report["checks"]["signatures_ok"] is True

    # ML-DSA-65 signature over canonical OVB domain also verifies
    pq_pk, pq_sk = generate_mldsa65_keypair()
    pq_sig = sign_ovb_bundle(
        agent_identity,
        mmr_root,
        trust_root_id,
        secret_key=pq_sk,
        public_key=pq_pk,
        scheme="ml-dsa-65",
    )
    pq_ovb = {**base_ovb, "signatures": [pq_sig]}
    pq_report = verify_ovb_bundle(pq_ovb, creator_key_id="creator", trusted_keys=[pq_pk])
    assert pq_report["ok"] is True
    assert pq_report["signatures_ok"] is True

    # Forged string signature rejected fail-closed
    forged_ovb = {**base_ovb, "signatures": ["forged"]}
    forged_report = verify_ovb_bundle(forged_ovb, creator_key_id="creator")
    assert forged_report["ok"] is False
    assert forged_report["signatures_ok"] is False
    assert forged_report["errors"]

    # Tampered Ed25519 signature bytes rejected fail-closed
    raw_sig = bytearray.fromhex(ed_sig["signature"])
    raw_sig[0] ^= 0xFF
    tampered_sig_ovb = {
        **base_ovb,
        "signatures": [{**ed_sig, "signature": raw_sig.hex()}],
    }
    tampered_sig_report = verify_ovb_bundle(tampered_sig_ovb, creator_key_id="creator")
    assert tampered_sig_report["ok"] is False
    assert tampered_sig_report["signatures_ok"] is False

    # Untrusted signer key rejected when trusted_keys is pinned
    untrusted_report = verify_ovb_bundle(
        base_ovb, creator_key_id="creator", trusted_keys=[other_ed_pk]
    )
    assert untrusted_report["ok"] is False
    assert untrusted_report["signatures_ok"] is False

    # Empty signatures rejected fail-closed
    empty_sig_report = verify_ovb_bundle({**base_ovb, "signatures": []}, creator_key_id="creator")
    assert empty_sig_report["ok"] is False
    assert empty_sig_report["signatures_ok"] is False

    # Linear concatenation mmr_root rejected even with a valid signature over the linear root
    linear_root = arkhe_native.blake3_hex("".join(nd["node_id"] for nd in nodes).encode())
    assert linear_root != mmr_root
    linear_trust = "rekor:dryrun:" + arkhe_native.blake3_hex(linear_root.encode())
    linear_sig = sign_ovb_bundle(
        agent_identity,
        linear_root,
        linear_trust,
        secret_key=ed_sk,
        public_key=ed_pk,
        scheme="ed25519",
    )
    linear_ovb = {
        **base_ovb,
        "mmr_root": linear_root,
        "trust_root_id": linear_trust,
        "signatures": [linear_sig],
    }
    linear_report = verify_ovb_bundle(linear_ovb, creator_key_id="creator", trusted_keys=[ed_pk])
    assert linear_report["ok"] is False
    assert linear_report["mmr_root_ok"] is False
    assert linear_report["signatures_ok"] is True

    # Fail-closed when arkhe_native signature verifier is unavailable
    monkeypatch.setattr(bundle_mod, "verify_ed25519", None)
    with pytest.raises(RuntimeError, match="arkhe_native"):
        verify_ovb_bundle(base_ovb, creator_key_id="creator")
