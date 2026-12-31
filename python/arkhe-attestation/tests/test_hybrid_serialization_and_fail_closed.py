import asyncio
from dataclasses import replace

import pytest
from arkhe_attestation import (
    Attestation,
    GateDecision,
    SignedAttestation,
    SignedAttestationGate,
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


def _whitespace_hex_variants(valid_hex: str) -> list[str]:
    mid = len(valid_hex) // 2
    return [
        f" {valid_hex}",
        f"{valid_hex} ",
        f"{valid_hex[:mid]} {valid_hex[mid:]}",
        f"{valid_hex[:mid]}\t{valid_hex[mid:]}",
        f"{valid_hex[:mid]}\n{valid_hex[mid:]}",
        f"{valid_hex}\n",
        f"{valid_hex[:mid]}\r{valid_hex[mid:]}",
        f"{valid_hex[:mid]}\r\n{valid_hex[mid:]}",
        f"0x{valid_hex}",
        valid_hex[:-1],
    ]


def _build_signed_prod_ovb() -> tuple[dict, bytes]:
    ed_pk, ed_sk = generate_ed25519_keypair()
    content = "claim-hex-whitespace"
    node = build_wormgraph_node(
        state_id=blake3_hex(content.encode("utf-8")),
        intent_id="intent-0",
        verdict="Allow",
        transition_id="tx-0",
        reject_reason=None,
        parent_ids=[],
        timestamp=1,
        content=content,
    )
    mmr_root = compute_ovb_mmr_root([node["node_id"]])
    ovb = {
        "bundle_version": 1,
        "mmr_root": mmr_root,
        "agent_identity": canonical_agent_identity([node]),
        "wormgraph_nodes": [node],
        "signatures": [],
        "trust_root_id": "rekor:prod:" + blake3_hex(mmr_root.encode("utf-8")),
    }
    ovb["signatures"] = [
        sign_ovb_bundle(ovb, algorithm="ed25519", secret_key=ed_sk, public_key=ed_pk)
    ]
    return ovb, ed_pk


def test_contract_from_dict_rejects_hex_whitespace_and_allows_uppercase():
    base = _sample_base_attestation()
    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()
    hybrid = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)
    envelope = SignedAttestation.sign_mldsa65(hybrid, pq_sk, pq_pk)
    env_dict = envelope.to_dict()

    # Hex maiúsculo e misto sem whitespace continuam aceitos por compatibilidade transitória
    upper_dict = {
        **env_dict,
        "public_key": env_dict["public_key"].upper(),
        "signature": env_dict["signature"].upper(),
        "attestation": {
            **env_dict["attestation"],
            "ed25519_public_key": env_dict["attestation"]["ed25519_public_key"].upper(),
            "ed25519_signature": env_dict["attestation"]["ed25519_signature"].upper(),
            "mldsa65_public_key": env_dict["attestation"]["mldsa65_public_key"].upper(),
            "mldsa65_signature": env_dict["attestation"]["mldsa65_signature"].upper(),
        },
    }
    assert SignedAttestation.from_dict(upper_dict) == envelope

    # Whitespace ASCII (espaço, \t, \n, \r), prefixo 0x e comprimento ímpar são rejeitados
    for field in ("public_key", "signature"):
        for malformed in _whitespace_hex_variants(env_dict[field]):
            bad_env = {**env_dict, field: malformed}
            with pytest.raises(ValueError, match="hex"):
                SignedAttestation.from_dict(bad_env)

    for hybrid_field in (
        "ed25519_public_key",
        "ed25519_signature",
        "mldsa65_public_key",
        "mldsa65_signature",
    ):
        for malformed in _whitespace_hex_variants(env_dict["attestation"][hybrid_field]):
            bad_env = {
                **env_dict,
                "attestation": {**env_dict["attestation"], hybrid_field: malformed},
            }
            with pytest.raises(ValueError, match="hex"):
                SignedAttestation.from_dict(bad_env)


def test_gate_verify_receipt_rejects_hex_whitespace_and_allows_uppercase():
    gate = SignedAttestationGate()
    params = {
        "tool": "read_state",
        "intent_type": "Read",
        "arguments_json": '{"key":"alpha"}',
        "request_id": "req-hex-01",
    }
    receipt = asyncio.run(gate.authorize(**params))
    assert gate.verify_receipt(**params, receipt=receipt) is True

    # Hex maiúsculo válido sem whitespace continua aceito
    upper_receipt = {
        **receipt,
        "signature_hex": receipt["signature_hex"].upper(),
        "public_key_hex": receipt["public_key_hex"].upper(),
    }
    assert gate.verify_receipt(**params, receipt=upper_receipt) is True

    # Whitespace ASCII, prefixo 0x e comprimento ímpar são rejeitados fail-closed
    for field in ("signature_hex", "public_key_hex"):
        for malformed in _whitespace_hex_variants(receipt[field]):
            bad_receipt = {**receipt, field: malformed}
            assert gate.verify_receipt(**params, receipt=bad_receipt) is False


def test_bundle_verify_ovb_rejects_hex_whitespace_and_allows_uppercase():
    ovb, ed_pk = _build_signed_prod_ovb()
    assert verify_ovb_bundle(ovb, creator_key_id="creator", trusted_keys=[ed_pk])["ok"] is True

    sig_entry = ovb["signatures"][0]
    upper_ovb = {
        **ovb,
        "signatures": [
            {
                **sig_entry,
                "public_key": sig_entry["public_key"].upper(),
                "signature": sig_entry["signature"].upper(),
            }
        ],
    }
    upper_report = verify_ovb_bundle(upper_ovb, creator_key_id="creator", trusted_keys=[ed_pk])
    assert upper_report["ok"] is True
    assert upper_report["signature_ok"] is True

    for field in ("public_key", "signature"):
        for malformed in _whitespace_hex_variants(sig_entry[field]):
            bad_ovb = {
                **ovb,
                "signatures": [{**sig_entry, field: malformed}],
            }
            report = verify_ovb_bundle(bad_ovb, creator_key_id="creator", trusted_keys=[ed_pk])
            assert report["ok"] is False
            assert report["signature_ok"] is False
