"""Tests for LifelongProjector EWC/replay fixed-point ABI encoding and Ed25519 submission."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import numpy as np
import pytest
from arkhe_runtime.lifelong import (
    EVALUATE_AND_REGISTER_SIGNATURE,
    FIXED_POINT_SCALE,
    LifelongProjector,
    MetacognitiveGateSubmissionAdapter,
    _keccak256,
    _keccak256_pure,
    quantize_fixed_point,
)
from arkhe_runtime.stylus_gate import compute_weights_hash_fp, pack_i64_be

REPO_ROOT = Path(__file__).resolve().parents[3]
METACOGNITIVE_GATE_ABI_PATH = REPO_ROOT / "contracts" / "agievm" / "abi" / "MetacognitiveGate.json"
EXPECTED_EVALUATE_AND_REGISTER_SELECTOR = bytes.fromhex("79d454c4")

RFC8032_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
RFC8032_PUBKEY = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
GATE_ADDRESS = "0x5FC8d32690cc91D4c39d9d3abcBD16989F875707"
MODEL_V1_ADDRESS = "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9"
MODEL_V2_ADDRESS = "0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9"


def test_pure_keccak_matches_backend_and_eth_vectors():
    assert _keccak256_pure(b"") == bytes.fromhex(
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert _keccak256_pure(b"ARKHE_METACOGNITIVE_GATE_V1") == _keccak256(
        b"ARKHE_METACOGNITIVE_GATE_V1"
    )


def test_quantize_fixed_point_validation():
    assert quantize_fixed_point(0.0) == 0
    assert quantize_fixed_point(5.0) == 5 * FIXED_POINT_SCALE
    assert quantize_fixed_point(0.15) == 150_000
    with pytest.raises(ValueError):
        quantize_fixed_point(-0.01)
    with pytest.raises(ValueError):
        quantize_fixed_point(float("nan"))
    with pytest.raises(ValueError):
        quantize_fixed_point(float("inf"))


def test_lifelong_projector_ewc_replay_deterministic_signed_submission():
    calls: list[tuple[str, bytes]] = []

    def mock_transport(target: str, calldata: bytes) -> dict[str, str]:
        calls.append((target, calldata))
        return {"status": "0x1", "target": target}

    adapter = MetacognitiveGateSubmissionAdapter(
        gate_address=GATE_ADDRESS,
        chain_id=421614,
        ed25519_private_key=RFC8032_SEED,
        transport=mock_transport,
    )
    assert adapter.pubkey == RFC8032_PUBKEY

    projector_a = LifelongProjector(
        seed=42, ewc_lambda=12.0, enforce_gate=False, onchain_adapter=adapter
    )
    projector_b = LifelongProjector(
        seed=42, ewc_lambda=12.0, enforce_gate=False, onchain_adapter=adapter
    )

    samples = [
        np.array([0.2, 0.4, 0.6, 0.8]),
        np.array([0.3, 0.5, 0.7, 0.1]),
        np.array([0.9, 0.2, 0.4, 0.5]),
    ]
    res_a = None
    res_b = None
    for idx, sample in enumerate(samples):
        model_addr = MODEL_V1_ADDRESS if idx < 2 else MODEL_V2_ADDRESS
        res_a = projector_a.propose_apply_and_submit(
            sample,
            f"lifelong-step-{idx}",
            new_model_id=f"chatevm-stage2-v{idx + 1}",
            new_model_address=model_addr,
            reward=0.5,
        )
        res_b = projector_b.propose_apply_and_submit(
            sample,
            f"lifelong-step-{idx}",
            new_model_id=f"chatevm-stage2-v{idx + 1}",
            new_model_address=model_addr,
            reward=0.5,
        )
        assert res_a["applied"] is True
        assert res_a["onchain"] is not None
        assert res_b["onchain"] is not None
        # Deterministic fixed-point payloads, digests, signatures, and ABI calldata
        assert res_a["onchain"]["digest_hex"] == res_b["onchain"]["digest_hex"]
        assert res_a["onchain"]["signature_hex"] == res_b["onchain"]["signature_hex"]
        assert res_a["onchain"]["calldata_hex"] == res_b["onchain"]["calldata_hex"]

        submission = res_a["onchain"]["submission"]
        assert MetacognitiveGateSubmissionAdapter.verify_submission_signature(submission) is True
        assert submission.calldata[:4] == EXPECTED_EVALUATE_AND_REGISTER_SELECTOR
        assert len(submission.proposal.weights_before_packed) > 0
        assert len(submission.proposal.weights_before_packed) % 8 == 0
        assert len(submission.proposal.weights_after_packed) == len(
            submission.proposal.weights_before_packed
        )
        assert len(submission.signature) == 64
        assert len(submission.pubkey) == 32
        assert submission.proposal.ewc_lambda == 12.0
        assert submission.proposal.replay_count == idx + 1

    assert len(calls) == 6
    assert calls[0][0] == GATE_ADDRESS
    assert res_a is not None
    # Verify EWC consolidation after replay steps keeps submissions deterministic
    assert projector_a.consolidate() is True
    assert projector_b.consolidate() is True
    post_a = projector_a.propose_apply_and_submit(
        np.array([0.4, 0.6, 0.2, 0.3]),
        "lifelong-post-ewc",
        new_model_id="chatevm-stage2-v4",
        new_model_address=MODEL_V2_ADDRESS,
        reward=0.7,
    )
    post_b = projector_b.propose_apply_and_submit(
        np.array([0.4, 0.6, 0.2, 0.3]),
        "lifelong-post-ewc",
        new_model_id="chatevm-stage2-v4",
        new_model_address=MODEL_V2_ADDRESS,
        reward=0.7,
    )
    assert post_a["onchain"]["calldata_hex"] == post_b["onchain"]["calldata_hex"]


def _canonical_abi_type(param: dict) -> str:
    ptype = param["type"]
    if ptype.startswith("tuple"):
        suffix = ptype[len("tuple") :]
        inner = ",".join(_canonical_abi_type(c) for c in param["components"])
        return f"({inner}){suffix}"
    return ptype


def test_abi_encoding_matches_foundry_cast_and_eth_abi():
    """Verifica paridade byte-a-byte da ABI (12 campos, 0x79d454c4) contra MetacognitiveGate.json, eth_abi e Foundry cast."""
    from eth_abi import encode as eth_abi_encode

    # Deriva assinatura e seletor diretamente do artefato exportado MetacognitiveGate.json
    abi_artifact = json.loads(METACOGNITIVE_GATE_ABI_PATH.read_text(encoding="utf-8"))
    abi_entries = abi_artifact["abi"] if isinstance(abi_artifact, dict) else abi_artifact
    eval_entry = next(
        item
        for item in abi_entries
        if item.get("type") == "function" and item.get("name") == "evaluateAndRegister"
    )
    proposal_components = eval_entry["inputs"][0]["components"]
    component_names = [c["name"] for c in proposal_components]
    assert len(proposal_components) == 12
    assert "weightsBeforePacked" in component_names
    assert "weightsAfterPacked" in component_names

    abi_signature = (
        f"evaluateAndRegister({','.join(_canonical_abi_type(inp) for inp in eval_entry['inputs'])})"
    )
    assert abi_signature == EVALUATE_AND_REGISTER_SIGNATURE
    expected_selector = _keccak256(abi_signature.encode("utf-8"))[:4]
    assert expected_selector == EXPECTED_EVALUATE_AND_REGISTER_SELECTOR

    adapter = MetacognitiveGateSubmissionAdapter(
        gate_address=GATE_ADDRESS,
        chain_id=421614,
        ed25519_private_key=RFC8032_SEED,
        transport=lambda _t, _c: None,
    )
    weights_before_q = [0, 0]
    weights_after_q = [3_000_000, 4_000_000]
    weights_before_packed = pack_i64_be(weights_before_q)
    weights_after_packed = pack_i64_be(weights_after_q)
    hash_before = compute_weights_hash_fp(weights_before_q)
    hash_after = compute_weights_hash_fp(weights_after_q)

    proposal = adapter.build_proposal(
        proposal_id="prop-abi-parity-1",
        new_model_id="chatevm-stage2-v1",
        new_model_address=MODEL_V1_ADDRESS,
        model_hash_before=hash_before,
        model_hash_after=hash_after,
        delta_norm=5.0,
        budget_ratio=0.5,
        forgetting_estimate=0.04,
        target_scope="lifelong_projector.encoder",
        weights_before_packed=weights_before_packed,
        weights_after_packed=weights_after_packed,
    )
    # Garante que weights_before_packed e weights_after_packed entram no digest canônico (palavras 14 e 15)
    proposal_without_weights = adapter.build_proposal(
        proposal_id="prop-abi-parity-1",
        new_model_id="chatevm-stage2-v1",
        new_model_address=MODEL_V1_ADDRESS,
        model_hash_before=hash_before,
        model_hash_after=hash_after,
        delta_norm=5.0,
        budget_ratio=0.5,
        forgetting_estimate=0.04,
        target_scope="lifelong_projector.encoder",
    )
    assert proposal.compute_digest(421614, GATE_ADDRESS) != proposal_without_weights.compute_digest(
        421614, GATE_ADDRESS
    )

    submission = adapter.sign_proposal(proposal)
    assert submission.calldata[:4] == EXPECTED_EVALUATE_AND_REGISTER_SELECTOR

    # Cross-check against eth_abi
    expected_args = eth_abi_encode(
        [
            "(bytes32,bytes32,address,bytes32,bytes32,uint256,uint256,uint256,uint256,string,bytes,bytes)",
            "bytes",
            "bytes",
        ],
        [
            (
                proposal.proposal_id,
                proposal.new_model_id,
                proposal.new_model_address,
                proposal.model_hash_before,
                proposal.model_hash_after,
                proposal.delta_norm,
                proposal.recomputed_delta_norm,
                proposal.budget_ratio,
                proposal.forgetting_estimate,
                proposal.target_scope,
                proposal.weights_before_packed,
                proposal.weights_after_packed,
            ),
            submission.signature,
            submission.pubkey,
        ],
    )
    assert submission.calldata == expected_selector + expected_args

    # Cross-check against Foundry `cast` if installed in PATH or ~/.local/bin
    cast_bin = shutil.which("cast") or os.path.expanduser("~/.local/bin/cast")
    if os.path.isfile(cast_bin):
        tuple_arg = (
            f"(0x{proposal.proposal_id.hex()},"
            f"0x{proposal.new_model_id.hex()},"
            f"{proposal.new_model_address},"
            f"0x{proposal.model_hash_before.hex()},"
            f"0x{proposal.model_hash_after.hex()},"
            f"{proposal.delta_norm},"
            f"{proposal.recomputed_delta_norm},"
            f"{proposal.budget_ratio},"
            f"{proposal.forgetting_estimate},"
            f'"{proposal.target_scope}",'
            f"0x{proposal.weights_before_packed.hex()},"
            f"0x{proposal.weights_after_packed.hex()})"
        )
        out = subprocess.check_output(
            [
                cast_bin,
                "calldata",
                EVALUATE_AND_REGISTER_SIGNATURE,
                tuple_arg,
                "0x" + submission.signature.hex(),
                "0x" + submission.pubkey.hex(),
            ],
            text=True,
        ).strip()
        assert out.lower() == ("0x" + submission.calldata.hex()).lower()


def test_lifelong_projector_rejects_conflicting_onchain_and_attestation_adapters():
    """Garante falha imediata (ValueError) quando onchain_adapter e attestation_client são ambos informados."""
    adapter = MetacognitiveGateSubmissionAdapter(
        gate_address=GATE_ADDRESS,
        chain_id=421614,
        ed25519_private_key=RFC8032_SEED,
        transport=lambda _t, _c: None,
    )
    with pytest.raises(ValueError, match="onchain_adapter"):
        LifelongProjector(
            seed=42,
            enforce_gate=False,
            onchain_adapter=adapter,
            attestation_client=object(),
        )
