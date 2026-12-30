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
    EVALUATE_AND_REGISTER_SELECTOR,
    EVALUATE_AND_REGISTER_SIGNATURE,
    FIXED_POINT_SCALE,
    LifelongProjector,
    MetacognitiveGateSubmissionAdapter,
    _keccak256,
    _keccak256_pure,
    _normalize_address,
    compute_evm_weights_keccak256,
    pack_evm_weights_i64_be,
    quantize_fixed_point,
    recompute_evm_l2_delta_fp,
)

METACOGNITIVE_GATE_ABI_PATH = (
    Path(__file__).resolve().parents[3] / "contracts" / "agievm" / "abi" / "MetacognitiveGate.json"
)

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
        assert submission.calldata[:4] == EVALUATE_AND_REGISTER_SELECTOR
        assert submission.calldata[:4] == bytes.fromhex("79d454c4")
        assert len(submission.proposal.weights_before_packed) > 0
        assert len(submission.proposal.weights_before_packed) % 8 == 0
        assert len(submission.proposal.weights_before_packed) == len(
            submission.proposal.weights_after_packed
        )
        assert submission.proposal.model_hash_before == _keccak256(
            submission.proposal.weights_before_packed
        )
        assert submission.proposal.model_hash_after == _keccak256(
            submission.proposal.weights_after_packed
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
    param_type = param["type"]
    if param_type.startswith("tuple"):
        suffix = param_type[len("tuple") :]
        inner = ",".join(_canonical_abi_type(comp) for comp in param["components"])
        return f"({inner}){suffix}"
    return param_type


def test_abi_encoding_matches_foundry_cast_and_eth_abi():
    """Verify byte-for-byte 12-field ABI & 15-word digest parity against MetacognitiveGate.json, eth_abi, and cast."""
    from eth_abi import encode as eth_abi_encode

    abi_doc = json.loads(METACOGNITIVE_GATE_ABI_PATH.read_text(encoding="utf-8"))
    eval_fn = next(
        item
        for item in abi_doc["abi"]
        if item.get("type") == "function" and item.get("name") == "evaluateAndRegister"
    )
    abi_signature = (
        f"{eval_fn['name']}({','.join(_canonical_abi_type(inp) for inp in eval_fn['inputs'])})"
    )
    assert abi_signature == EVALUATE_AND_REGISTER_SIGNATURE
    proposal_components = eval_fn["inputs"][0]["components"]
    component_names = [c["name"] for c in proposal_components]
    assert len(proposal_components) == 12
    assert "weightsBeforePacked" in component_names
    assert "weightsAfterPacked" in component_names
    expected_selector = _keccak256(abi_signature.encode("utf-8"))[:4]
    assert expected_selector == bytes.fromhex("79d454c4")

    weights_before_packed = pack_evm_weights_i64_be([0.0, 0.0])
    weights_after_packed = pack_evm_weights_i64_be([3.0, 4.0])
    assert recompute_evm_l2_delta_fp(weights_before_packed, weights_after_packed) == 5_000_000
    hash_before = compute_evm_weights_keccak256(weights_before_packed)
    hash_after = compute_evm_weights_keccak256(weights_after_packed)

    adapter = MetacognitiveGateSubmissionAdapter(
        gate_address=GATE_ADDRESS,
        chain_id=421614,
        ed25519_private_key=RFC8032_SEED,
        transport=lambda _t, _c: None,
    )

    proposal = adapter.build_proposal(
        proposal_id="prop-abi-parity-1",
        new_model_id="chatevm-stage2-v1",
        new_model_address=MODEL_V1_ADDRESS,
        model_hash_before=hash_before,
        model_hash_after=hash_after,
        delta_norm=5.0,
        budget_ratio=0.35,
        forgetting_estimate=0.04,
        target_scope="lifelong_projector.encoder",
        weights_before_packed=weights_before_packed,
        weights_after_packed=weights_after_packed,
    )
    proposal_without_weights = adapter.build_proposal(
        proposal_id="prop-abi-parity-1",
        new_model_id="chatevm-stage2-v1",
        new_model_address=MODEL_V1_ADDRESS,
        model_hash_before=hash_before,
        model_hash_after=hash_after,
        delta_norm=5.0,
        budget_ratio=0.35,
        forgetting_estimate=0.04,
        target_scope="lifelong_projector.encoder",
    )
    assert proposal.compute_digest(421614, GATE_ADDRESS) != proposal_without_weights.compute_digest(
        421614, GATE_ADDRESS
    )

    submission = adapter.sign_proposal(proposal)
    assert submission.calldata[:4] == expected_selector

    # Cross-check 15-word computeProposalDigest against eth_abi
    expected_digest = _keccak256(
        eth_abi_encode(
            [
                "bytes32",
                "uint256",
                "address",
                "bytes32",
                "bytes32",
                "address",
                "bytes32",
                "bytes32",
                "uint256",
                "uint256",
                "uint256",
                "uint256",
                "bytes32",
                "bytes32",
                "bytes32",
            ],
            [
                _keccak256(b"ARKHE_METACOGNITIVE_GATE_V1"),
                421614,
                GATE_ADDRESS,
                proposal.proposal_id,
                proposal.new_model_id,
                proposal.new_model_address,
                proposal.model_hash_before,
                proposal.model_hash_after,
                proposal.delta_norm,
                proposal.recomputed_delta_norm,
                proposal.budget_ratio,
                proposal.forgetting_estimate,
                _keccak256(proposal.target_scope.encode("utf-8")),
                _keccak256(proposal.weights_before_packed),
                _keccak256(proposal.weights_after_packed),
            ],
        )
    )
    assert submission.digest == expected_digest

    # Cross-check calldata against eth_abi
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
                abi_signature,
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


def test_normalize_address_rejects_whitespace_and_non_strict_hex():
    """Garante que `_normalize_address` rejeita whitespace interno/externo e hex não-estrito."""
    assert len(_normalize_address(GATE_ADDRESS)) == 20
    assert len(_normalize_address(GATE_ADDRESS.lower())) == 20
    assert len(_normalize_address("0X" + GATE_ADDRESS[2:])) == 20
    assert len(_normalize_address(GATE_ADDRESS[2:])) == 20

    malformed_addresses = [
        "0x" + "ab" * 19 + "  ",
        "0x" + "  " + "ab" * 19,
        "0x" + "ab" * 10 + " " + "cd" * 9 + "e",
        "0x" + "ab" * 10 + "\t" + "cd" * 9 + "e",
        "0x" + "ab" * 10 + "\n" + "cd" * 9 + "e",
        " " + GATE_ADDRESS,
        GATE_ADDRESS + " ",
        "0x" + "zz" * 20,
        "0x1234",
        "",
        None,
        12345,
    ]
    for bad_addr in malformed_addresses:
        with pytest.raises(ValueError):
            _normalize_address(bad_addr)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        MetacognitiveGateSubmissionAdapter(
            gate_address="0x" + "ab" * 19 + "  ",
            chain_id=421614,
            ed25519_private_key=RFC8032_SEED,
            transport=lambda _t, _c: None,
        )


def test_lifelong_projector_rejects_non_finite_and_bool_hyperparameters():
    """Garante que `LifelongProjector.__init__` rejeita hiperparâmetros não-finitos, bool e inválidos."""
    bad_float_scalars = (float("nan"), float("inf"), float("-inf"), True, False)

    for param in ("lr", "ewc_lambda", "reward_weight", "next_weight"):
        for bad in bad_float_scalars:
            with pytest.raises(ValueError):
                LifelongProjector(enforce_gate=False, **{param: bad})

    for bad_lr in (0.0, -0.01):
        with pytest.raises(ValueError):
            LifelongProjector(enforce_gate=False, lr=bad_lr)

    for param in ("ewc_lambda", "reward_weight", "next_weight"):
        with pytest.raises(ValueError):
            LifelongProjector(enforce_gate=False, **{param: -1.0})

    for param in ("state_dim", "hidden_dim", "replay_capacity"):
        for bad_int in (0, -1, True, False, 2.5):
            with pytest.raises(ValueError):
                LifelongProjector(enforce_gate=False, **{param: bad_int})

    for bad_seed in (True, False, 1.5):
        with pytest.raises(ValueError):
            LifelongProjector(enforce_gate=False, seed=bad_seed)

    for bad_phi in bad_float_scalars:
        with pytest.raises(ValueError):
            LifelongProjector(enforce_gate=False, phi_c=bad_phi)


def test_submission_adapter_invoke_enforces_allow_nan_false(monkeypatch):
    """Garante que `MetacognitiveGateSubmissionAdapter.invoke` serializa JSON-RPC com `allow_nan=False`."""
    import arkhe_runtime.lifelong as lifelong_mod

    observed_allow_nan: list[bool | None] = []
    real_dumps = lifelong_mod.json.dumps

    def spy_dumps(obj, *args, **kwargs):
        observed_allow_nan.append(kwargs.get("allow_nan"))
        return real_dumps(obj, *args, **kwargs)

    monkeypatch.setattr(lifelong_mod.json, "dumps", spy_dumps)
    monkeypatch.setattr(
        lifelong_mod,
        "fetch_bounded_json",
        lambda _req, timeout_secs=15.0: {"jsonrpc": "2.0", "id": 1, "result": "0x1"},
    )

    adapter = MetacognitiveGateSubmissionAdapter(
        gate_address=GATE_ADDRESS,
        chain_id=421614,
        ed25519_private_key=RFC8032_SEED,
        rpc_url="http://127.0.0.1:8545",
    )
    proposal = adapter.build_proposal(
        proposal_id="prop-allow-nan-1",
        new_model_id="model-v1",
        new_model_address=MODEL_V1_ADDRESS,
        model_hash_before=b"\x11" * 32,
        model_hash_after=b"\x22" * 32,
        delta_norm=0.1,
        budget_ratio=0.1,
        forgetting_estimate=0.01,
    )
    submission = adapter.sign_proposal(proposal)
    res = adapter.invoke(submission)
    assert res["result"] == "0x1"
    assert observed_allow_nan == [False]


def test_normalize_address_and_signer_pubkey_reject_whitespace_via_strict_hex():
    """Garante rejeição fail-closed de whitespace em endereços EVM e pubkey_hex do signer."""
    with pytest.raises(ValueError):
        _normalize_address("0x" + "ab" * 19 + "  ")
    with pytest.raises(ValueError):
        _normalize_address("0x" + "ab" * 10 + "  " + "cd" * 9)

    class _WhitespacePubkeySigner:
        def __init__(self, pubkey_hex: str) -> None:
            self.pubkey_hex = pubkey_hex

        def sign_proposal_digest(
            self, digest: bytes, *, proposal_payload: dict
        ) -> tuple[bytes, bytes]:
            raise AssertionError("não deve assinar quando pubkey_hex é inválido")

    for bad_pubkey in (
        "ab" * 15 + "  " + "cd" * 16,
        "0x" + "ab" * 15 + "  " + "cd" * 16,
        " " + "ab" * 32,
        "ab" * 32 + " ",
    ):
        with pytest.raises(ValueError):
            MetacognitiveGateSubmissionAdapter(
                gate_address=GATE_ADDRESS,
                chain_id=421614,
                signer=_WhitespacePubkeySigner(bad_pubkey),
                transport=lambda _t, _c: None,
            )


def test_lifelong_projector_init_rejects_invalid_hyperparameters_and_dimensions():
    """Garante validação fail-closed de dimensões e hiperparâmetros em LifelongProjector.__init__."""
    for int_field in ("state_dim", "hidden_dim", "replay_capacity"):
        for bad_int in (0, -1, True, False):
            with pytest.raises(ValueError):
                LifelongProjector(enforce_gate=False, **{int_field: bad_int})

    for bad_lr in (0.0, -0.01, float("nan"), float("inf"), float("-inf"), True, False):
        with pytest.raises(ValueError):
            LifelongProjector(enforce_gate=False, lr=bad_lr)

    for weight_field in ("ewc_lambda", "reward_weight", "next_weight"):
        for bad_float in (-0.1, float("nan"), float("inf"), float("-inf"), True, False):
            with pytest.raises(ValueError):
                LifelongProjector(enforce_gate=False, **{weight_field: bad_float})


def test_metacognitive_gate_submission_adapter_invoke_enforces_allow_nan_false(monkeypatch):
    """Garante que MetacognitiveGateSubmissionAdapter.invoke() falha fechado com allow_nan=False."""
    import arkhe_runtime.lifelong as lifelong_mod

    adapter = MetacognitiveGateSubmissionAdapter(
        gate_address=GATE_ADDRESS,
        chain_id=421614,
        ed25519_private_key=RFC8032_SEED,
        rpc_url="http://127.0.0.1:8545",
    )
    proposal = adapter.build_proposal(
        proposal_id="prop-allow-nan",
        new_model_id="chatevm-stage2-v1",
        new_model_address=MODEL_V1_ADDRESS,
        model_hash_before=b"\x11" * 32,
        model_hash_after=b"\x22" * 32,
        delta_norm=0.1,
        budget_ratio=0.1,
        forgetting_estimate=0.01,
    )
    submission = adapter.sign_proposal(proposal)

    called = False

    def _forbid_fetch(*_args, **_kwargs):
        nonlocal called
        called = True
        return {"jsonrpc": "2.0", "id": 1, "result": "0x"}

    monkeypatch.setattr(lifelong_mod, "fetch_bounded_json", _forbid_fetch)
    monkeypatch.setattr(adapter, "gate_address", float("nan"))

    with pytest.raises(ValueError):
        adapter.invoke(submission)
    assert called is False
