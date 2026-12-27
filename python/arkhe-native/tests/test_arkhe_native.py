"""Testes integrados da extensão nativa unificada `arkhe-native`, `arkhe-attestation`,
`arkhe-validators` e CLI `arkhe-vectors`."""

from __future__ import annotations

import asyncio
import importlib.util
import json

import arkhe_native
from arkhe_attestation import (
    Attestation,
    SignedAttestationGate,
    build_wormgraph_node,
    canonical_agent_identity,
    compute_ovb_mmr_root,
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
    sign_ovb_bundle,
    verify_ovb_bundle,
)
from arkhe_attestation.solidity import keccak256
from arkhe_native.vectors_cli import main as vectors_main
from arkhe_validators import agi_validators


def test_arkhe_core_blake3_vectors():
    assert (
        arkhe_native.blake3_hex(b"")
        == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    )
    assert (
        arkhe_native.blake3_hex(b"abc")
        == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    )
    assert len(arkhe_native.blake3_bytes(b"arkhe")) == 32
    assert len(arkhe_native.domain_blake3_hex(b"AKG:TEST:v1\0", b"payload")) == 64
    assert arkhe_native.CONSTITUTIONAL_MANIFEST_VERSION
    assert len(arkhe_native.CONSTITUTIONAL_MANIFEST_SHA256) == 64


def test_mmr_v2_roundtrip_and_tamper_detection():
    mmr = arkhe_native.MmrV2()
    leaves = [f"leaf-{i}".encode() for i in range(6)]
    for leaf in leaves:
        mmr.append(leaf)
    assert mmr.leaf_count == 6
    root_hex = mmr.root_hex()
    proof = mmr.inclusion_proof(2)
    assert arkhe_native.verify_mmr_v2_inclusion(
        leaves[2],
        proof["leaf_index"],
        proof["total_leaves"],
        proof["hashes"],
        proof["directions"],
        root_hex,
        proof["profile"],
    )
    assert not arkhe_native.verify_mmr_v2_inclusion(
        b"tampered",
        proof["leaf_index"],
        proof["total_leaves"],
        proof["hashes"],
        proof["directions"],
        root_hex,
        proof["profile"],
    )


def test_vectors_cli_generates_deterministic_json(tmp_path):
    out = tmp_path / "vectors.json"
    assert vectors_main(["--profile", "v2", "--counts", "1,3,5", "--output", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["profile_id"] == arkhe_native.AKG_MMR_V2_PROFILE_ID
    assert [v["leaf_count"] for v in data["vectors"]] == [1, 3, 5]


def test_attestation_ed25519_and_mldsa65_and_solidity_layer():
    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()

    att = Attestation(
        name="unified-native-test",
        item_count=10,
        falsifier_count=2,
        status="PROVED",
        artifact_hash="a" * 64,
        tree_commit="b" * 64,
    )
    signed_ed = att.with_ed25519_signature(ed_sk, ed_pk)
    assert signed_ed.signer_public_key == ed_pk
    assert signed_ed.signature is not None
    assert signed_ed.verify_ed25519(signed_ed.signer_public_key, signed_ed.signature, [ed_pk])
    assert not signed_ed.verify_ed25519(
        signed_ed.signer_public_key, signed_ed.signature, [b"\x00" * 32]
    )

    signed_pq = att.with_mldsa65_signature(pq_pk, pq_sk)
    assert signed_pq.signer_public_key == pq_pk
    assert signed_pq.signature is not None
    assert signed_pq.verify_mldsa65(signed_pq.signer_public_key, signed_pq.signature, [pq_pk])

    # Optional Solidity ABI adapter
    assert len(keccak256(b"")) == 32

    # Signed gate
    gate = SignedAttestationGate(secret_key=ed_sk)
    receipt = asyncio.run(
        gate.authorize(
            tool="verify",
            intent_type="Verify",
            arguments_json="{}",
            request_id="req-native-1",
        )
    )
    assert gate.verify_receipt(
        tool="verify",
        intent_type="Verify",
        arguments_json="{}",
        request_id="req-native-1",
        receipt=receipt,
    )

    # Shared OVB bundle helper
    content = "atom-1"
    node = build_wormgraph_node(
        state_id=arkhe_native.blake3_hex(content.encode()),
        intent_id="intent-1",
        verdict="Allow",
        transition_id="t-1",
        reject_reason=None,
        parent_ids=[],
        timestamp=1,
        content=content,
    )
    mmr_root = compute_ovb_mmr_root([node["node_id"]])
    agent_identity = canonical_agent_identity([node])
    trust_root_id = "rekor:dryrun:" + arkhe_native.blake3_hex(mmr_root.encode())
    ovb = {
        "bundle_version": 1,
        "wormgraph_nodes": [node],
        "agent_identity": agent_identity,
        "mmr_root": mmr_root,
        "trust_root_id": trust_root_id,
        "signatures": ["sig-1"],
    }
    assert verify_ovb_bundle(ovb, creator_key_id="creator")["ok"] is False
    assert (
        verify_ovb_bundle(ovb, creator_key_id="creator", allow_unsigned_dryrun=True)["ok"] is True
    )
    signed_ovb = dict(ovb)
    signed_ovb["trust_root_id"] = "rekor:prod:" + arkhe_native.blake3_hex(mmr_root.encode())
    signed_ovb["signatures"] = [
        sign_ovb_bundle(signed_ovb, algorithm="ed25519", secret_key=ed_sk, public_key=ed_pk)
    ]
    report = verify_ovb_bundle(signed_ovb, creator_key_id="creator", trusted_keys=[ed_pk])
    assert report["ok"] is True
    assert report["signature_ok"] is True
    assert report["mmr_root_ok"] is True


def test_metacognition_gate_mg1_to_mg7():
    import numpy as np

    w0 = [1.0, 0.0, 0.0]
    w1 = [1.5, 0.0, 0.0]
    h0 = arkhe_native.compute_weights_hash(w0)
    gate = arkhe_native.MetacognitiveGate(
        max_delta_norm=2.0,
        max_budget_ratio=0.8,
        max_forgetting_tolerance=0.15,
        initial_weights=w0,
    )
    assert gate.active_model_hash == h0

    # Fail-closed without phi_c
    missing_phi = gate.evaluate_proposal(
        proposal_id="prop-missing-phi",
        delta_norm=0.5,
        budget_ratio=0.2,
        forgetting_estimate=0.05,
        weights_before=w0,
        weights_after=w1,
        model_hash_before=h0,
        target_scope="lifelong_projector.encoder",
        verified_forgetting_estimate=0.05,
    )
    assert missing_phi.approved is False
    assert missing_phi.status == "REJECTED_PHI_C_INCONCLUSIVE"

    # Fail-closed without verified_forgetting_estimate
    unverified = gate.evaluate_proposal(
        proposal_id="prop-unverified",
        delta_norm=0.5,
        budget_ratio=0.2,
        forgetting_estimate=0.05,
        weights_before=w0,
        weights_after=w1,
        model_hash_before=h0,
        target_scope="lifelong_projector.encoder",
        phi_c=0.75,
        declared_effect="run_tests",
    )
    assert unverified.approved is False
    assert unverified.status == "REJECTED_UNVERIFIED_FORGETTING"

    # Approved with verified_forgetting_estimate, valid phi_c and Layer 0 effect
    decision = gate.evaluate_proposal(
        proposal_id="prop-1",
        delta_norm=0.5,
        budget_ratio=0.2,
        forgetting_estimate=0.05,
        weights_before=w0,
        weights_after=w1,
        model_hash_before=h0,
        target_scope="lifelong_projector.encoder",
        verified_forgetting_estimate=0.05,
        phi_c=0.75,
        declared_effect="run_tests",
    )
    assert decision.approved is True
    assert len(decision.proof_hash) == 64

    # Tensor shape is preserved in compute_weights_hash
    flat = np.array([1.0, 2.0, 3.0, 4.0], dtype=float)
    mat = flat.reshape((2, 2))
    assert arkhe_native.compute_weights_hash(flat) != arkhe_native.compute_weights_hash(mat)

    # Zero-delta replay blocked even with a fresh proposal_id
    h1 = gate.active_model_hash
    z1 = gate.evaluate_proposal(
        proposal_id="prop-zero-1",
        delta_norm=0.0,
        budget_ratio=0.1,
        forgetting_estimate=0.01,
        weights_before=w1,
        weights_after=w1,
        model_hash_before=h1,
        target_scope="lifelong_projector.encoder",
        verified_forgetting_estimate=0.01,
        phi_c=0.75,
        declared_effect="run_tests",
    )
    assert z1.approved is True
    z2 = gate.evaluate_proposal(
        proposal_id="prop-zero-2",
        delta_norm=0.0,
        budget_ratio=0.1,
        forgetting_estimate=0.01,
        weights_before=w1,
        weights_after=w1,
        model_hash_before=h1,
        target_scope="lifelong_projector.encoder",
        verified_forgetting_estimate=0.01,
        phi_c=0.75,
        declared_effect="run_tests",
    )
    assert z2.approved is False
    assert z2.status == "REJECTED_APPROVAL_REPLAY"


def test_arkhe_validators_importable_without_sys_path_hacks():
    assert hasattr(agi_validators, "__name__")


def test_arkhe_validators_omits_duplicate_melodic_pipeline():
    assert importlib.util.find_spec("arkhe_validators.arkhe_melodic_pipeline") is None
