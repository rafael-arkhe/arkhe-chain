"""Testes integrados da extensão nativa unificada `arkhe-native`, `arkhe-attestation`,
`arkhe-validators` e CLI `arkhe-vectors`."""

from __future__ import annotations

import asyncio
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


def test_mmr_v1_roundtrip_and_tamper_detection():
    leaves = [i.to_bytes(32, "big") for i in range(1, 8)]
    root, steps = arkhe_native.mmr_v1_build_root_and_proof(leaves, 3)
    assert arkhe_native.mmr_size(7) == 11
    assert arkhe_native.mmr_v1_verify_proof(leaves[3], 7, steps, root)
    assert arkhe_native.mmr_v1_verify_proof_at(leaves[3], 7, 3, steps, root)
    assert not arkhe_native.mmr_v1_verify_proof(b"tampered", 7, steps, root)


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
    assert vectors_main(["--profile", "all", "--counts", "1,3,5", "--output", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["v1"]["profile_id"] == arkhe_native.MMR_V1_PROFILE_ID
    assert data["v2"]["profile_id"] == arkhe_native.AKG_MMR_V2_PROFILE_ID
    assert [v["leaf_count"] for v in data["v1"]["vectors"]] == [1, 3, 5]
    assert [v["leaf_count"] for v in data["v2"]["vectors"]] == [1, 3, 5]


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
    ovb = {
        "bundle_version": 1,
        "wormgraph_nodes": [node],
        "agent_identity": canonical_agent_identity([node]),
        "mmr_root": mmr_root,
        "trust_root_id": "rekor:dryrun:" + arkhe_native.blake3_hex(mmr_root.encode()),
        "signatures": [receipt["signature_hex"]],
    }
    assert verify_ovb_bundle(ovb, creator_key_id="creator")["ok"] is True


def test_metacognition_gate_mg1_to_mg7():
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
    decision = gate.evaluate_proposal(
        proposal_id="prop-1",
        delta_norm=0.5,
        budget_ratio=0.2,
        forgetting_estimate=0.05,
        weights_before=w0,
        weights_after=w1,
        model_hash_before=h0,
        target_scope="lifelong_projector.encoder",
    )
    assert decision.approved is True
    assert len(decision.proof_hash) == 64

    # Preservação de formato (2, 2) vs (4,) no hash canônico de pesos.
    h_flat = arkhe_native.compute_weights_hash(([4], [1.0, 2.0, 3.0, 4.0]))
    h_mat = arkhe_native.compute_weights_hash(([2, 2], [1.0, 2.0, 3.0, 4.0]))
    assert h_flat != h_mat

    # Rejeição de replay em transição de delta zero (h1 -> h1).
    h1 = decision.model_hash_after
    d_zero_1 = gate.evaluate_proposal(
        proposal_id="prop-zero-1",
        delta_norm=0.0,
        budget_ratio=0.1,
        forgetting_estimate=0.01,
        weights_before=w1,
        weights_after=w1,
        model_hash_before=h1,
        target_scope="lifelong_projector.encoder",
    )
    assert d_zero_1.approved is True
    d_zero_2 = gate.evaluate_proposal(
        proposal_id="prop-zero-2",
        delta_norm=0.0,
        budget_ratio=0.1,
        forgetting_estimate=0.01,
        weights_before=w1,
        weights_after=w1,
        model_hash_before=h1,
        target_scope="lifelong_projector.encoder",
    )
    assert d_zero_2.approved is False
    assert d_zero_2.status == "REJECTED_APPROVAL_REPLAY"

    # Rejeição por budget_ratio recomputado mesmo com budget_ratio declarado baixo.
    tight_gate = arkhe_native.MetacognitiveGate(
        max_delta_norm=5.0,
        max_budget_ratio=0.4,
        max_forgetting_tolerance=0.15,
        max_cumulative_delta_norm=2.0,
        initial_weights=[0.0, 0.0, 0.0],
    )
    d_budget = tight_gate.evaluate_proposal(
        proposal_id="prop-recomp-budget",
        delta_norm=1.0,
        budget_ratio=0.05,
        forgetting_estimate=0.01,
        weights_before=[0.0, 0.0, 0.0],
        weights_after=[1.0, 0.0, 0.0],
        model_hash_before=tight_gate.active_model_hash,
        target_scope="lifelong_projector.encoder",
    )
    assert d_budget.approved is False
    assert d_budget.status == "REJECTED_BUDGET_EXHAUSTED"


def test_arkhe_validators_importable_without_sys_path_hacks():
    assert hasattr(agi_validators, "__name__")
