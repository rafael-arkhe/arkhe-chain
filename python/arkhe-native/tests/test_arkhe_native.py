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
    )
    assert unverified.approved is False
    assert unverified.status == "REJECTED_UNVERIFIED_FORGETTING"

    # Approved with verified_forgetting_estimate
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
    )
    assert z2.approved is False
    assert z2.status == "REJECTED_APPROVAL_REPLAY"


def test_arkhe_validators_importable_without_sys_path_hacks():
    assert hasattr(agi_validators, "__name__")


def test_arkhe_validators_omits_duplicate_melodic_pipeline():
    assert importlib.util.find_spec("arkhe_validators.arkhe_melodic_pipeline") is None


def test_safety_lease_golden_vectors_v2_and_v1_rejection():
    import pytest

    vectors = json.loads(arkhe_native.GOLDEN_VECTORS_V2_JSON)
    assert vectors["schema_version"] == arkhe_native.SAFETY_EPOCH_LEASE_VERSION
    assert vectors["domain"] == "ARKHE:SAFETY:EPOCH_LEASE:v2\\0"
    assert arkhe_native.SAFETY_EPOCH_LEASE_DOMAIN == b"ARKHE:SAFETY:EPOCH_LEASE:v2\x00"
    assert arkhe_native.EVM_HEARTBEAT_PROOF_DOMAIN == b"ARKHE:SAFETY:EVM_HEARTBEAT_PROOF:v1\x00"

    verifier = arkhe_native.SafetyLeaseVerifier.with_single_key(
        vectors["signer_key_id"],
        vectors["signer_verifying_key_hex"],
    )

    nominal = vectors["nominal_none"]
    lease = nominal["lease"]
    assert (
        arkhe_native.derive_evm_proof_hash(
            lease["juno_block_height"],
            lease["juno_block_time_secs"],
            lease["juno_block_hash"],
        )
        == lease["evm_proof_hash"]
    )
    canonical_bytes = arkhe_native.encode_canonical_signing_bytes_v2(
        lease["version"],
        lease["epoch_id"],
        lease["juno_block_height"],
        lease["juno_block_time_secs"],
        lease["juno_block_hash"],
        lease["evm_proof_hash"],
        lease["global_estop"],
        lease["safety_veto_active"],
        lease["local_estop_revoked"],
        lease.get("revocation_reason"),
        lease["issued_at_unix_secs"],
        lease["ttl_secs"],
        lease["max_clock_skew_secs"],
        lease["threshold"],
    )
    assert canonical_bytes.hex() == nominal["canonical_signing_bytes_hex"]

    # Lease nominal v2 deve ser verificado com sucesso
    verified = verifier.verify_lease_at(json.dumps(lease), nominal["now_unix_secs"])
    assert verified["epoch_id"] == lease["epoch_id"]
    assert verified["version"] == arkhe_native.SAFETY_EPOCH_LEASE_VERSION

    # Lease revogado deve ser rejeitado fail-closed
    revoked = vectors["revoked_some"]
    with pytest.raises(arkhe_native.SafetyLeaseError, match="local_hardware_estop"):
        verifier.verify_lease_at(json.dumps(revoked["lease"]), revoked["now_unix_secs"])

    # Remover o campo `revocation_reason` / `local_estop_revoked` sem re-assinar invalida a assinatura Ed25519
    stripped = dict(revoked["lease"])
    stripped["local_estop_revoked"] = False
    stripped["revocation_reason"] = None
    with pytest.raises(arkhe_native.SafetyLeaseError):
        verifier.verify_lease_at(json.dumps(stripped), revoked["now_unix_secs"])

    # Lease v1 legado deve ser rejeitado por UnsupportedVersion
    legacy_v1 = vectors["legacy_v1"]
    with pytest.raises(arkhe_native.SafetyLeaseError, match="unsupported"):
        verifier.verify_lease_at(json.dumps(legacy_v1["lease"]), legacy_v1["now_unix_secs"])


def _build_signed_lease_v2(
    sk_hex: str,
    key_id: str,
    epoch_id: int,
    now_unix_secs: int,
    ttl_secs: int = 120,
) -> str:
    evm_proof = arkhe_native.derive_evm_proof_hash(12_345, now_unix_secs, "blockhash_v2")
    unsigned_lease = {
        "version": arkhe_native.SAFETY_EPOCH_LEASE_VERSION,
        "epoch_id": epoch_id,
        "juno_block_height": 12_345,
        "juno_block_time_secs": now_unix_secs,
        "juno_block_hash": "blockhash_v2",
        "evm_proof_hash": evm_proof,
        "global_estop": False,
        "safety_veto_active": False,
        "local_estop_revoked": False,
        "revocation_reason": None,
        "issued_at_unix_secs": now_unix_secs,
        "ttl_secs": ttl_secs,
        "max_clock_skew_secs": arkhe_native.DEFAULT_MAX_CLOCK_SKEW_SECS,
        "threshold": 1,
        "signatures": [],
    }
    return arkhe_native.sign_safety_lease_v2(json.dumps(unsigned_lease), key_id, sk_hex)


def test_shared_memory_lease_bus_invalidation_blocks_immediately(tmp_path):
    import time

    import pytest

    pk_bytes, sk_bytes = generate_ed25519_keypair()
    bus_path = tmp_path / "safety_lease_bus.json"
    bus = arkhe_native.SharedMemoryLeaseBus(str(bus_path))

    now = int(time.time())
    lease_json = _build_signed_lease_v2(sk_bytes.hex(), "guardian-test-k1", 7, now)
    bus.write_lease_json(lease_json)

    verifier = arkhe_native.SafetyLeaseVerifier.with_single_key(
        "guardian-test-k1",
        pk_bytes.hex(),
        bus_path=str(bus_path),
    )
    verified = verifier.verify_from_bus()
    assert verified["epoch_id"] == 7

    # Invalidação local (ex.: E-stop de hardware) bloqueia imediatamente
    bus.invalidate_local("local_hardware_estop")
    with pytest.raises(arkhe_native.SafetyLeaseError, match="local_hardware_estop"):
        verifier.verify_from_bus()


def test_authority_token_and_ditl_approval_binding_and_anti_replay():
    import pytest

    pk_bytes, sk_bytes = generate_ed25519_keypair()
    verifier = arkhe_native.SafetyLeaseVerifier.with_single_key(
        "guardian-l8-k1",
        pk_bytes.hex(),
    )
    now = 1_750_000_200

    sig_hex = arkhe_native.sign_authority_token(
        "tok-l8-1",
        "did:arkhe:agent:alpha",
        "actuate:runtime",
        9,
        now,
        120,
        2,
        sk_bytes.hex(),
    )
    verifier.verify_authority_token(
        "tok-l8-1",
        "did:arkhe:agent:alpha",
        "actuate:runtime",
        9,
        now,
        120,
        2,
        "guardian-l8-k1",
        sig_hex,
        "actuate:runtime",
        now,
    )

    # Escopo curinga `*` é sempre rejeitado tanto na assinatura quanto na verificação
    with pytest.raises(arkhe_native.SafetyLeaseError, match="curinga|wildcard"):
        arkhe_native.sign_authority_token(
            "tok-wild",
            "did:arkhe:agent:alpha",
            "*",
            9,
            now,
            120,
            2,
            sk_bytes.hex(),
        )
    with pytest.raises(arkhe_native.SafetyLeaseError, match="curinga|wildcard"):
        verifier.verify_authority_token(
            "tok-wild",
            "did:arkhe:agent:alpha",
            "*",
            9,
            now,
            120,
            2,
            "guardian-l8-k1",
            sig_hex,
            "actuate:runtime",
            now,
        )

    # DITL envelope assinado vinculado a (token_id, operation_id, epoch_id)
    envelope = arkhe_native.sign_ditl_approval(
        "prov-tok-1",
        "op-step-42",
        9,
        "guardian-l8-k1",
        sk_bytes.hex(),
        now,
        60,
    )
    # Binding incorreto de operation_id falha fechado
    with pytest.raises(arkhe_native.SafetyLeaseError, match="operation_id"):
        verifier.verify_ditl_approval(envelope, "prov-tok-1", "op-other", 9, now)

    # Binding correto passa uma única vez e retorna digest BLAKE3 (64 hex)
    ditl_digest = verifier.verify_ditl_approval(envelope, "prov-tok-1", "op-step-42", 9, now)
    assert len(ditl_digest) == 64

    # Replay do mesmo envelope falha fechado
    with pytest.raises(arkhe_native.SafetyLeaseError, match="replay"):
        verifier.verify_ditl_approval(envelope, "prov-tok-1", "op-step-42", 9, now)
