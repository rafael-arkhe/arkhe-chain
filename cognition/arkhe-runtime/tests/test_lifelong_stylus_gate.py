"""Testes de integração do `LifelongProjector` com a ABI unificada do contrato Stylus."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

import numpy as np
from arkhe_runtime import stylus_gate as stylus_gate_module
from arkhe_runtime.lifelong import LifelongProjector, _keccak256
from arkhe_runtime.stylus_gate import (
    DEFAULT_STYLUS_POLICY_FP,
    VERIFY_SELECTOR,
    VERIFY_TRANSITION_INVARIANTS_SELECTOR,
    VERIFY_TRANSITION_INVARIANTS_SIGNATURE,
    StylusGateClient,
    StylusSubmissionResult,
    StylusTransitionPayload,
    pack_i64_be,
    recompute_l2_delta_fp,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode

REPO_ROOT = Path(__file__).resolve().parents[3]
STYLUS_CRATE_DIR = REPO_ROOT / "contracts" / "agievm" / "stylus-metacognitive-gate"
ISTYLUS_SOL_PATH = REPO_ROOT / "contracts" / "agievm" / "src" / "IStylusMetacognitiveGate.sol"
LEGACY_SUBMIT_TRANSITION_SELECTOR = bytes.fromhex("bbf75c1b")


def _derive_verify_transition_invariants_selector_from_interface() -> bytes:
    """Extrai a assinatura de `verifyTransitionInvariants` diretamente de `IStylusMetacognitiveGate.sol`."""
    sol_text = ISTYLUS_SOL_PATH.read_text(encoding="utf-8")
    match = re.search(
        r"function\s+verifyTransitionInvariants\s*\(([^)]*)\)",
        sol_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    assert match is not None, (
        "Assinatura verifyTransitionInvariants ausente em IStylusMetacognitiveGate.sol"
    )
    param_types: list[str] = []
    for raw_param in match.group(1).split(","):
        cleaned = " ".join(raw_param.strip().split())
        if not cleaned:
            continue
        param_types.append(cleaned.split()[0])
    canonical_sig = f"verifyTransitionInvariants({','.join(param_types)})"
    return _keccak256(canonical_sig.encode("utf-8"))[:4]


def test_lifelong_projector_submits_signed_ewc_and_replay_transitions_to_stylus_abi():
    expected_selector = _derive_verify_transition_invariants_selector_from_interface()
    assert expected_selector == bytes.fromhex("246506f5")
    assert expected_selector == VERIFY_TRANSITION_INVARIANTS_SELECTOR
    assert expected_selector != LEGACY_SUBMIT_TRANSITION_SELECTOR
    # Garante que seletores stateful removidos não reaparecem em stylus_gate.py.
    for removed_symbol in (
        "SUBMIT_TRANSITION_SELECTOR",
        "INITIALIZE_SELECTOR",
        "GET_STATE_SELECTOR",
        "GET_LEDGER_ENTRY_SELECTOR",
        "encode_submit_transition_calldata",
    ):
        assert not hasattr(stylus_gate_module, removed_symbol)
    assert VERIFY_SELECTOR == bytes.fromhex("c5f81822")

    signing_key = Ed25519PrivateKey.from_private_bytes(bytes([0x42] * 32))
    captured: list[tuple[str, bytes, StylusTransitionPayload]] = []

    def mock_transport(
        contract_addr: str, calldata: bytes, payload: StylusTransitionPayload
    ) -> StylusSubmissionResult:
        captured.append((contract_addr, calldata, payload))
        assert calldata[:4] == expected_selector
        assert calldata[:4] == VERIFY_TRANSITION_INVARIANTS_SELECTOR
        assert calldata[:4] != LEGACY_SUBMIT_TRANSITION_SELECTOR
        # Decodifica o calldata contra a assinatura ABI canônica de verifyTransitionInvariants
        (
            ids_and_pred,
            target_addr,
            target_scope,
            metrics_fp,
            policy_fp,
            current_cum_fp,
            wb_packed,
            wa_packed,
            signer_pk,
            sig,
        ) = abi_decode(
            [
                "bytes32[3]",
                "address",
                "bytes",
                "uint64[4]",
                "uint64[5]",
                "uint64",
                "bytes",
                "bytes",
                "bytes32",
                "bytes",
            ],
            calldata[4:],
        )
        assert ids_and_pred == (
            payload.proposal_id,
            payload.model_id_after,
            payload.model_hash_before,
        )
        assert target_addr.lower() == "0x" + payload.target_model_address.hex()
        assert target_scope == payload.target_scope.encode("utf-8")
        assert metrics_fp == (
            payload.declared_delta_norm_fp,
            payload.budget_ratio_fp,
            payload.forgetting_estimate_fp,
            payload.nonce,
        )
        assert policy_fp == DEFAULT_STYLUS_POLICY_FP
        assert current_cum_fp == 0
        assert len(wb_packed) == len(payload.weights_before) * 8
        assert len(wa_packed) == len(payload.weights_after) * 8
        assert signer_pk == payload.signer_pubkey
        assert sig == payload.signature
        # Verifica paridade de L2 em ponto fixo
        recomputed = recompute_l2_delta_fp(payload.weights_before, payload.weights_after)
        assert recomputed == payload.declared_delta_norm_fp
        return StylusSubmissionResult(
            approved=True,
            status_code=0,
            status="AUTHORIZED_FOR_INTEGRATION",
            recomputed_delta_norm_fp=recomputed,
            model_hash_after_hex=payload.model_hash_after.hex(),
            proof_hash_hex=payload.signing_digest.hex(),
            calldata_hex="0x" + calldata.hex(),
            tx_hash="0x" + "ab" * 32,
        )

    client = StylusGateClient(
        contract_address="0x1111111111111111111111111111111111111111",
        transport=mock_transport,
    )
    projector = LifelongProjector(
        lr=0.05,
        ewc_lambda=10.0,
        replay_capacity=16,
        stylus_client=client,
        stylus_signing_key=signing_key,
        target_model_address="0x2222222222222222222222222222222222222222",
        seed=7,
    )

    samples = [
        np.array([0.2, 0.4, 0.1, 0.3]),
        np.array([0.3, 0.5, 0.2, 0.4]),
        np.array([0.4, 0.3, 0.5, 0.2]),
        np.array([0.5, 0.6, 0.3, 0.1]),
    ]

    for idx, sample in enumerate(samples):
        res = projector.propose_and_apply(
            sample,
            proposal_id=f"ewc-step-{idx}",
            reward=float(sample[0]),
            model_id_after=f"model-v{idx + 1}",
        )
        assert res["applied"] is True
        assert res["status"] == "AUTHORIZED_FOR_INTEGRATION"
        assert res["stylus_status_code"] == 0
        assert res["stylus_calldata"].startswith("0x" + expected_selector.hex())
        assert not res["stylus_calldata"].startswith("0x" + LEGACY_SUBMIT_TRANSITION_SELECTOR.hex())
        assert res["stylus_tx_hash"] == "0x" + "ab" * 32

    assert len(captured) == len(samples)
    # Consolidação EWC após passos aprovados
    assert projector.consolidate() is True
    assert len(projector.replay) == len(samples)

    # Passo adicional sob restrição EWC após consolidação
    post_res = projector.propose_and_apply(
        np.array([0.6, 0.2, 0.4, 0.5]),
        proposal_id="ewc-post-consolidate",
        reward=0.6,
        model_id_after="model-v5",
    )
    assert post_res["applied"] is True
    assert projector.last_stylus_payload is not None

    # Validação cruzada byte-a-byte contra Foundry `cast` (se instalado).
    cast_bin = shutil.which("cast") or os.path.expanduser("~/.local/bin/cast")
    if os.path.isfile(cast_bin):
        last_payload = projector.last_stylus_payload
        encoded_calldata = last_payload.encode_calldata()
        ids_arg = (
            f"[0x{last_payload.proposal_id.hex()},"
            f"0x{last_payload.model_id_after.hex()},"
            f"0x{last_payload.model_hash_before.hex()}]"
        )
        metrics_arg = (
            f"[{last_payload.declared_delta_norm_fp},"
            f"{last_payload.budget_ratio_fp},"
            f"{last_payload.forgetting_estimate_fp},"
            f"{last_payload.nonce}]"
        )
        policy_arg = "[" + ",".join(str(v) for v in DEFAULT_STYLUS_POLICY_FP) + "]"
        out = subprocess.check_output(
            [
                cast_bin,
                "calldata",
                VERIFY_TRANSITION_INVARIANTS_SIGNATURE,
                ids_arg,
                "0x" + last_payload.target_model_address.hex(),
                "0x" + last_payload.target_scope.encode("utf-8").hex(),
                metrics_arg,
                policy_arg,
                "0",
                "0x" + pack_i64_be(last_payload.weights_before).hex(),
                "0x" + pack_i64_be(last_payload.weights_after).hex(),
                "0x" + last_payload.signer_pubkey.hex(),
                "0x" + last_payload.signature.hex(),
            ],
            text=True,
        ).strip()
        assert out.lower() == ("0x" + encoded_calldata.hex()).lower()

    # Validação cruzada real contra o motor de ponto fixo Rust do crate Stylus
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tmp:
        tmp.write(projector.last_stylus_payload.to_rust_test_json())
        tmp_path = tmp.name

    try:
        env = dict(os.environ)
        env["ARKHE_STYLUS_PROPOSAL_JSON"] = tmp_path
        proc = subprocess.run(
            [
                "cargo",
                "test",
                "validates_external_python_or_jax_proposal_json_if_provided",
                "--",
                "--nocapture",
            ],
            cwd=STYLUS_CRATE_DIR,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, (
            f"Validação Rust falhou:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    finally:
        Path(tmp_path).unlink(missing_ok=True)


def test_lifelong_projector_rejects_and_halves_lr_when_stylus_gate_rejects():
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes([0x99] * 32))

    def reject_transport(
        _addr: str, calldata: bytes, payload: StylusTransitionPayload
    ) -> StylusSubmissionResult:
        return StylusSubmissionResult(
            approved=False,
            status_code=8,
            status="REJECTED_DELTA_NORM_VIOLATION",
            recomputed_delta_norm_fp=payload.declared_delta_norm_fp,
            model_hash_after_hex=payload.model_hash_before.hex(),
            proof_hash_hex="00" * 32,
            calldata_hex="0x" + calldata.hex(),
        )

    client = StylusGateClient(
        contract_address="0x1111111111111111111111111111111111111111",
        transport=reject_transport,
    )
    projector = LifelongProjector(
        lr=0.08,
        stylus_client=client,
        stylus_signing_key=signing_key,
        seed=11,
    )
    w1_before = projector.W1.copy()

    res = projector.propose_and_apply(
        np.array([0.5, 0.5, 0.5, 0.5]), proposal_id="reject-step", reward=1.0
    )
    assert res["applied"] is False
    assert res["status"] == "REJECTED_DELTA_NORM_VIOLATION"
    assert res["stylus_status_code"] == 8
    assert np.array_equal(projector.W1, w1_before)
    assert projector.lr == 0.04


def test_stylus_gate_client_eth_call_decodes_verify_transition_invariants_return():
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes([0x55] * 32))
    expected_hash_after = bytes([0xAA] * 32)
    expected_proof_hash = bytes([0xBB] * 32)
    encoded_return = abi_encode(
        ["bool", "uint8", "uint64", "bytes32", "bytes32"],
        [True, 0, 1_234_567, expected_hash_after, expected_proof_hash],
    )
    seen_requests: list[dict] = []

    class _FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self) -> bytes:
            return json.dumps(
                {"jsonrpc": "2.0", "id": 1, "result": "0x" + encoded_return.hex()}
            ).encode("utf-8")

    def _fake_urlopen(req, timeout=10.0):
        seen_requests.append(json.loads(req.data.decode("utf-8")))
        return _FakeResp()

    client = StylusGateClient(
        contract_address="0x1111111111111111111111111111111111111111",
        rpc_url="http://127.0.0.1:8547",
        policy_fp=(5_000_000, 800_000, 150_000, 10_000_000, 1),
    )
    projector = LifelongProjector(
        lr=0.05,
        stylus_client=client,
        stylus_signing_key=signing_key,
        seed=19,
    )
    with patch("arkhe_runtime.stylus_gate.urllib_request.urlopen", side_effect=_fake_urlopen):
        res = projector.propose_and_apply(
            np.array([0.2, 0.3, 0.4, 0.5]), proposal_id="eth-call-step", reward=0.5
        )

    assert res["applied"] is True
    assert res["status"] == "AUTHORIZED_FOR_INTEGRATION"
    assert res["stylus_status_code"] == 0
    assert len(seen_requests) == 1
    assert seen_requests[0]["method"] == "eth_call"
    call_data_hex = seen_requests[0]["params"][0]["data"]
    assert call_data_hex.startswith("0x" + VERIFY_TRANSITION_INVARIANTS_SELECTOR.hex())
    assert not call_data_hex.startswith("0x" + LEGACY_SUBMIT_TRANSITION_SELECTOR.hex())
