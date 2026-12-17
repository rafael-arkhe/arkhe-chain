"""Testes de integração do `LifelongProjector` com a ABI unificada do contrato Stylus."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pytest
from arkhe_runtime import stylus_gate as stylus_gate_module
from arkhe_runtime.gate import GateProfile
from arkhe_runtime.lifelong import LifelongProjector, _keccak256
from arkhe_runtime.stylus_gate import (
    DEFAULT_STYLUS_POLICY_FP,
    VERIFY_SELECTOR,
    VERIFY_TRANSITION_INVARIANTS_SELECTOR,
    VERIFY_TRANSITION_INVARIANTS_SIGNATURE,
    StylusGateClient,
    StylusResponseIntegrityError,
    StylusSubmissionResult,
    StylusTransitionPayload,
    decode_verify_transition_invariants_return,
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
        gate_profile=GateProfile.LOCAL_LAB,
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
        gate_profile=GateProfile.LOCAL_LAB,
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
    seen_requests: list[dict] = []

    client = StylusGateClient(
        contract_address="0x1111111111111111111111111111111111111111",
        rpc_url="http://127.0.0.1:8547",
        policy_fp=(5_000_000, 800_000, 150_000, 10_000_000, 1),
    )
    projector = LifelongProjector(
        lr=0.05,
        gate_profile=GateProfile.LOCAL_LAB,
        stylus_client=client,
        stylus_signing_key=signing_key,
        seed=19,
    )

    class _FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self) -> bytes:
            payload = projector.last_stylus_payload
            assert payload is not None
            encoded_return = abi_encode(
                ["bool", "uint8", "uint64", "bytes32", "bytes32"],
                [
                    True,
                    0,
                    payload.declared_delta_norm_fp,
                    payload.model_hash_after,
                    payload.signing_digest,
                ],
            )
            return json.dumps(
                {"jsonrpc": "2.0", "id": 1, "result": "0x" + encoded_return.hex()}
            ).encode("utf-8")

    def _fake_urlopen(req, timeout=10.0):
        seen_requests.append(json.loads(req.data.decode("utf-8")))
        return _FakeResp()

    with patch("arkhe_runtime.stylus_gate.urllib_request.urlopen", side_effect=_fake_urlopen):
        res = projector.propose_and_apply(
            np.array([0.2, 0.3, 0.4, 0.5]), proposal_id="eth-call-step", reward=0.5
        )

    assert res["applied"] is True
    assert res["status"] == "AUTHORIZED_FOR_INTEGRATION"
    assert res["stylus_status_code"] == 0
    assert projector.last_stylus_payload is not None
    assert res["model_hash_after"] == projector.last_stylus_payload.model_hash_after.hex()
    assert res["proof_hash"] == projector.last_stylus_payload.signing_digest.hex()
    assert len(seen_requests) == 1
    assert seen_requests[0]["method"] == "eth_call"
    call_data_hex = seen_requests[0]["params"][0]["data"]
    assert call_data_hex.startswith("0x" + VERIFY_TRANSITION_INVARIANTS_SELECTOR.hex())
    assert not call_data_hex.startswith("0x" + LEGACY_SUBMIT_TRANSITION_SELECTOR.hex())


@contextmanager
def _local_jsonrpc_server(result_provider):
    """Sobe um servidor HTTP JSON-RPC local efêmero para testar `StylusGateClient` via `eth_call`."""

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            encoded_bytes = result_provider(body)
            response = json.dumps(
                {"jsonrpc": "2.0", "id": body.get("id", 1), "result": "0x" + encoded_bytes.hex()}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, format, *args):  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_lifelong_projector_blocks_weight_mutation_on_contradictory_stylus_rpc_response():
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes([0x61] * 32))
    projector_ref: list[LifelongProjector] = []

    def _contradictory_rpc(_body: dict) -> bytes:
        payload = projector_ref[0].last_stylus_payload
        assert payload is not None
        return abi_encode(
            ["bool", "uint8", "uint64", "bytes32", "bytes32"],
            [
                True,
                1,  # REJECTED_INVALID_SIGNATURE contradizendo approved=True
                payload.declared_delta_norm_fp,
                payload.model_hash_after,
                payload.signing_digest,
            ],
        )

    with _local_jsonrpc_server(_contradictory_rpc) as rpc_url:
        client = StylusGateClient(
            contract_address="0x1111111111111111111111111111111111111111",
            rpc_url=rpc_url,
            policy_fp=DEFAULT_STYLUS_POLICY_FP,
        )
        projector = LifelongProjector(
            lr=0.08,
            gate_profile=GateProfile.LOCAL_LAB,
            stylus_client=client,
            stylus_signing_key=signing_key,
            seed=23,
        )
        projector_ref.append(projector)
        before = {name: getattr(projector, name).copy() for name in ("W1", "b1", "W2", "b2")}

        res = projector.propose_and_apply(
            np.array([0.3, 0.4, 0.2, 0.5]),
            proposal_id="contradictory-rpc-step",
            reward=0.4,
        )

    assert res["applied"] is False
    assert res["status"] == "REJECTED_UNVERIFIED_STYLUS_RESPONSE"
    assert projector.last_status == "REJECTED_UNVERIFIED_STYLUS_RESPONSE"
    assert projector.lr == 0.04
    for name, expected in before.items():
        assert np.array_equal(getattr(projector, name), expected)


def test_lifelong_projector_blocks_weight_mutation_on_forged_stylus_digests():
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes([0x62] * 32))
    cases = [
        ("forged-model-hash-after", bytes([0xAA] * 32), None),
        ("forged-signing-digest", None, bytes([0xBB] * 32)),
    ]

    for proposal_id, forged_hash_after, forged_digest in cases:
        projector_ref: list[LifelongProjector] = []

        def _forged_rpc(
            _body: dict,
            _ref: list[LifelongProjector] = projector_ref,
            _hash_after: bytes | None = forged_hash_after,
            _digest: bytes | None = forged_digest,
        ) -> bytes:
            payload = _ref[0].last_stylus_payload
            assert payload is not None
            return abi_encode(
                ["bool", "uint8", "uint64", "bytes32", "bytes32"],
                [
                    True,
                    0,
                    payload.declared_delta_norm_fp,
                    _hash_after if _hash_after is not None else payload.model_hash_after,
                    _digest if _digest is not None else payload.signing_digest,
                ],
            )

        with _local_jsonrpc_server(_forged_rpc) as rpc_url:
            client = StylusGateClient(
                contract_address="0x1111111111111111111111111111111111111111",
                rpc_url=rpc_url,
                policy_fp=DEFAULT_STYLUS_POLICY_FP,
            )
            projector = LifelongProjector(
                lr=0.08,
                gate_profile=GateProfile.LOCAL_LAB,
                stylus_client=client,
                stylus_signing_key=signing_key,
                seed=29,
            )
            projector_ref.append(projector)
            before = {name: getattr(projector, name).copy() for name in ("W1", "b1", "W2", "b2")}

            res = projector.propose_and_apply(
                np.array([0.4, 0.2, 0.5, 0.1]),
                proposal_id=proposal_id,
                reward=0.6,
            )

        assert res["applied"] is False
        assert res["status"] == "REJECTED_UNVERIFIED_STYLUS_RESPONSE"
        assert projector.last_status == "REJECTED_UNVERIFIED_STYLUS_RESPONSE"
        assert projector.lr == 0.04
        for name, expected in before.items():
            assert np.array_equal(getattr(projector, name), expected)


def test_lifelong_projector_enforces_local_gate_alongside_stylus_client():
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes([0x63] * 32))

    def _valid_stylus_transport(
        _addr: str, calldata: bytes, payload: StylusTransitionPayload
    ) -> StylusSubmissionResult:
        return StylusSubmissionResult(
            approved=True,
            status_code=0,
            status="AUTHORIZED_FOR_INTEGRATION",
            recomputed_delta_norm_fp=payload.declared_delta_norm_fp,
            model_hash_after_hex=payload.model_hash_after.hex(),
            proof_hash_hex=payload.signing_digest.hex(),
            calldata_hex="0x" + calldata.hex(),
        )

    client = StylusGateClient(
        contract_address="0x1111111111111111111111111111111111111111",
        transport=_valid_stylus_transport,
    )
    # Perfil PRODUCTION sem authority_client força o MetacognitiveGate local a rejeitar em modo fail-closed.
    projector = LifelongProjector(
        lr=0.08,
        enforce_gate=True,
        gate_profile=GateProfile.PRODUCTION,
        stylus_client=client,
        stylus_signing_key=signing_key,
        seed=31,
    )
    before = {name: getattr(projector, name).copy() for name in ("W1", "b1", "W2", "b2")}

    res = projector.propose_and_apply(
        np.array([0.2, 0.5, 0.3, 0.4]),
        proposal_id="dual-gate-local-reject",
        reward=0.5,
    )

    assert res["applied"] is False
    assert res["status"] != "AUTHORIZED_FOR_INTEGRATION"
    assert projector.lr == 0.04
    for name, expected in before.items():
        assert np.array_equal(getattr(projector, name), expected)


def test_decode_verify_transition_invariants_rejects_malformed_abi():
    valid = abi_encode(
        ["bool", "uint8", "uint64", "bytes32", "bytes32"],
        [True, 0, 123_456, bytes([0x11] * 32), bytes([0x22] * 32)],
    )
    assert len(valid) == 160

    # Comprimento truncado ou com bytes excedentes (trailing bytes)
    for bad_len in (b"", valid[:159], valid + b"\x00", valid + b"\x00" * 32):
        with pytest.raises(StylusResponseIntegrityError):
            decode_verify_transition_invariants_return(bad_len)

    # bool não canônico (> 1)
    non_canonical_bool = (2).to_bytes(32, "big") + valid[32:]
    with pytest.raises(StylusResponseIntegrityError):
        decode_verify_transition_invariants_return(non_canonical_bool)

    # uint8 fora da faixa (> 255)
    bad_uint8 = valid[:32] + (256).to_bytes(32, "big") + valid[64:]
    with pytest.raises(StylusResponseIntegrityError):
        decode_verify_transition_invariants_return(bad_uint8)

    # uint64 fora da faixa (>= 2**64)
    bad_uint64 = valid[:64] + (1 << 64).to_bytes(32, "big") + valid[96:]
    with pytest.raises(StylusResponseIntegrityError):
        decode_verify_transition_invariants_return(bad_uint64)
