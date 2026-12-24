"""Testes unitários de `ActionGateClient` e `EvmActionGateAdapter` para metadados HTN (Stage 3)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from arkhe_runtime.action_gate_client import (
    _COMPUTE_REQUEST_V2_MESSAGE_HASH_SELECTOR,
    _EXECUTE_REQUEST_V2_SELECTOR,
    REASON_APPROVED_HEX,
    SCHEME_ECDSA_SECP256K1_HEX,
    ActionGateClient,
    EvmActionGateAdapter,
    LocalActionGateSimulator,
    encode_compute_request_v2_message_hash_calldata,
    encode_execute_request_v2_calldata,
)
from arkhe_runtime.episodic_memory import (
    RECEIPT_ANCHORED_TOPIC0,
    ZERO_BYTES32_HEX,
    keccak256_hex,
)


def _encode_gate_result_hex(
    *,
    approved: bool,
    reason_code: str,
    receipt_hash: str,
    chat_seed: str,
    reply_hash: str,
    reply: bytes,
) -> str:
    pad_len = (32 - (len(reply) % 32)) % 32
    reply_tail = len(reply).to_bytes(32, "big") + reply + (b"\x00" * pad_len)
    tuple_body = (
        (1 if approved else 0).to_bytes(32, "big")
        + bytes.fromhex(reason_code[2:])
        + bytes.fromhex(receipt_hash[2:])
        + bytes.fromhex(chat_seed[2:])
        + bytes.fromhex(reply_hash[2:])
        + (192).to_bytes(32, "big")
        + reply_tail
    )
    return "0x" + ((32).to_bytes(32, "big") + tuple_body).hex()


def test_execute_action_preserves_causal_parent_metadata() -> None:
    """Garante preservação de `causal_parents`, `step_index`, `plan_id`, `parent_receipt_hash` e `action_scope`."""
    sim = LocalActionGateSimulator()
    scope_hex = keccak256_hex(b"scope:htn-recovery-v1")
    plan_id_hex = keccak256_hex(b"plan:htn-recovery-001")
    client = ActionGateClient(
        model_id=sim.model_id,
        executor=sim.execute,
        action_scope=scope_hex,
    )
    adapter = EvmActionGateAdapter(client)

    step0 = adapter.execute_action(
        goal="stabilize_cluster",
        anchor_state="state:degraded",
        action="inspect_nodes",
        telemetry={"cpu_usage": 0.91, "network_latency": 45.0},
        step_index=0,
        causal_parents=(),
        plan_id=plan_id_hex,
    )
    assert step0.approved is True
    assert step0.receipt_hash is not None
    assert step0.metadata["plan_id"] == plan_id_hex
    assert step0.metadata["step_index"] == 0
    assert step0.metadata["parent_receipt_hash"] == ZERO_BYTES32_HEX
    assert step0.metadata["action_scope"] == scope_hex
    assert step0.metadata["causal_parents"] == []

    step1 = adapter.execute_action(
        goal="stabilize_cluster",
        anchor_state="state:recovering",
        action="drain_hot_shard",
        telemetry={"cpu_usage": 0.72, "network_latency": 28.0},
        step_index=1,
        causal_parents=(step0.receipt_hash,),
        plan_id=plan_id_hex,
    )
    assert step1.approved is True
    assert step1.receipt_hash is not None
    assert step1.metadata["plan_id"] == plan_id_hex
    assert step1.metadata["step_index"] == 1
    assert step1.metadata["parent_receipt_hash"] == step0.receipt_hash
    assert step1.metadata["action_scope"] == scope_hex
    assert step1.metadata["causal_parents"] == [step0.receipt_hash]

    step2 = adapter.execute_action(
        goal="stabilize_cluster",
        anchor_state="state:healthy",
        action="verify_quorum",
        telemetry={"cpu_usage": 0.35, "network_latency": 12.0},
        step_index=2,
        causal_parents=(step0.receipt_hash, step1.receipt_hash),
        plan_id=plan_id_hex,
    )
    assert step2.approved is True
    assert step2.metadata["plan_id"] == plan_id_hex
    assert step2.metadata["step_index"] == 2
    assert step2.metadata["parent_receipt_hash"] == step1.receipt_hash
    assert step2.metadata["causal_parents"] == [step0.receipt_hash, step1.receipt_hash]
    assert adapter.history[-1].causal_parents == (step0.receipt_hash, step1.receipt_hash)


def test_encode_execute_request_v2_calldata_encodes_htn_metadata_and_action_scope() -> None:
    """Valida seletores e offsets ABI de `actionScope`, `planId`, `stepIndex` e `parentReceiptHash`."""
    repo_root = Path(__file__).resolve().parents[3]
    abi_path = repo_root / "contracts" / "agievm" / "abi" / "ActionGate.json"
    if abi_path.is_file():
        abi = json.loads(abi_path.read_text(encoding="utf-8"))["abi"]
        fn_names = {entry.get("name") for entry in abi if entry.get("type") == "function"}
        assert "computeRequestV2MessageHash" in fn_names
        assert "executeRequestV2" in fn_names

    proposal_hash = keccak256_hex(b"proposal-htn-v2")
    model_id = keccak256_hex(b"chatevm-mock-v0")
    action_scope = keccak256_hex(b"scope:stage3-v2")
    plan_id = keccak256_hex(b"plan:stage3-v2")
    parent_receipt_hash = keccak256_hex(b"parent-receipt-0")

    msg_cd = encode_compute_request_v2_message_hash_calldata(
        proposal_hash=proposal_hash,
        model_id=model_id,
        nonce=7,
        prompt=b"passo-htn-1",
        action_scope=action_scope,
        plan_id=plan_id,
        step_index=3,
        parent_receipt_hash=parent_receipt_hash,
    )
    raw_msg = bytes.fromhex(msg_cd[2:])
    assert raw_msg[:4] == _COMPUTE_REQUEST_V2_MESSAGE_HASH_SELECTOR
    assert (len(raw_msg) - 4) % 32 == 0

    exec_cd = encode_execute_request_v2_calldata(
        proposal_hash=proposal_hash,
        model_id=model_id,
        nonce=7,
        prompt=b"passo-htn-1",
        signature=b"\x11" * 65,
        pubkey=b"\x22" * 20,
        signature_scheme=SCHEME_ECDSA_SECP256K1_HEX,
        action_scope=action_scope,
        plan_id=plan_id,
        step_index=3,
        parent_receipt_hash=parent_receipt_hash,
    )
    raw_exec = bytes.fromhex(exec_cd[2:])
    assert raw_exec[:4] == _EXECUTE_REQUEST_V2_SELECTOR
    assert (len(raw_exec) - 4) % 32 == 0

    # Palavra 0 externa é o offset da tupla dinâmica (0x20); campos 18..23 são actionScope..preregManifestDigest.
    body = raw_exec[4:]
    assert int.from_bytes(body[0:32], "big") == 32
    tuple_base = body[32:]
    assert "0x" + tuple_base[18 * 32 : 19 * 32].hex() == action_scope
    assert "0x" + tuple_base[19 * 32 : 20 * 32].hex() == plan_id
    assert int.from_bytes(tuple_base[20 * 32 : 21 * 32], "big") == 3
    assert "0x" + tuple_base[21 * 32 : 22 * 32].hex() == parent_receipt_hash
    assert int.from_bytes(tuple_base[22 * 32 : 23 * 32], "big") == 0
    assert "0x" + tuple_base[23 * 32 : 24 * 32].hex() == "0x" + ("00" * 32)


def test_rpc_execute_action_uses_execute_request_v2_with_htn_metadata(monkeypatch: Any) -> None:
    """Verifica que o caminho JSON-RPC invoca `computeRequestV2MessageHash` e `executeRequestV2`."""
    calls: list[tuple[str, list[Any]]] = []
    digest_hex = keccak256_hex(b"digest-v2-rpc")
    receipt_hash = keccak256_hex(b"receipt-v2-rpc")
    chat_seed = keccak256_hex(b"seed-v2-rpc")
    reply = b"resposta-v2"
    reply_hash = keccak256_hex(reply)
    mmr_root = keccak256_hex(b"mmr-root-v2")
    tx_hash = keccak256_hex(b"tx-v2-rpc")
    gate_addr = "0x000000000000000000000000000000000000beef"
    anchor_addr = "0x000000000000000000000000000000000000a11c"
    model_id = keccak256_hex(b"chatevm-mock-v0")
    parent_receipt_hash = keccak256_hex(b"parent-receipt-rpc")
    plan_id = keccak256_hex(b"plan-rpc-001")
    action_scope = keccak256_hex(b"scope-rpc-001")

    def fake_json_rpc(
        rpc_url: str,
        method: str,
        params: list[Any],
        timeout_secs: float = 10.0,
    ) -> Any:
        del rpc_url, timeout_secs
        calls.append((method, params))
        if method == "eth_call":
            data = bytes.fromhex(params[0]["data"][2:])
            if data[:4] == _COMPUTE_REQUEST_V2_MESSAGE_HASH_SELECTOR:
                return digest_hex
            if data[:4] == _EXECUTE_REQUEST_V2_SELECTOR:
                return _encode_gate_result_hex(
                    approved=True,
                    reason_code=REASON_APPROVED_HEX,
                    receipt_hash=receipt_hash,
                    chat_seed=chat_seed,
                    reply_hash=reply_hash,
                    reply=reply,
                )
        if method == "eth_sendTransaction":
            return tx_hash
        if method == "eth_getTransactionReceipt":
            log_data = (
                bytes.fromhex(chat_seed[2:]) + (1).to_bytes(32, "big") + bytes.fromhex(mmr_root[2:])
            )
            return {
                "status": "0x1",
                "transactionHash": tx_hash,
                "to": gate_addr,
                "logs": [
                    {
                        "address": anchor_addr,
                        "transactionHash": tx_hash,
                        "topics": [
                            RECEIPT_ANCHORED_TOPIC0,
                            receipt_hash,
                            ZERO_BYTES32_HEX,
                            model_id,
                        ],
                        "data": "0x" + log_data.hex(),
                    }
                ],
            }
        raise AssertionError(f"Chamada JSON-RPC inesperada: {method}")

    monkeypatch.setattr("arkhe_runtime.action_gate_client._json_rpc", fake_json_rpc)

    client = ActionGateClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=gate_addr,
        anchor_address=anchor_addr,
        model_id=model_id,
        private_key="0x" + (0xA11CE).to_bytes(32, "big").hex(),
        action_scope=action_scope,
    )
    receipt = client.execute_action(
        action="verify_state",
        goal="goal-rpc",
        anchor="anchor-rpc",
        telemetry={"cpu_usage": 0.2, "network_latency": 5.0},
        step_index=4,
        causal_parents=(parent_receipt_hash,),
        plan_id=plan_id,
    )

    assert receipt.approved is True
    assert receipt.receipt_hash == receipt_hash
    assert receipt.plan_id == plan_id
    assert receipt.step_index == 4
    assert receipt.parent_receipt_hash == parent_receipt_hash
    assert receipt.action_scope == action_scope
    assert receipt.causal_parents == (parent_receipt_hash,)

    send_call = [params[0]["data"] for method, params in calls if method == "eth_sendTransaction"]
    assert len(send_call) == 1
    sent_raw = bytes.fromhex(send_call[0][2:])
    assert sent_raw[:4] == _EXECUTE_REQUEST_V2_SELECTOR
    tuple_base = sent_raw[4 + 32 :]
    assert "0x" + tuple_base[18 * 32 : 19 * 32].hex() == action_scope
    assert "0x" + tuple_base[19 * 32 : 20 * 32].hex() == plan_id
    assert int.from_bytes(tuple_base[20 * 32 : 21 * 32], "big") == 4
    assert "0x" + tuple_base[21 * 32 : 22 * 32].hex() == parent_receipt_hash
    assert int.from_bytes(tuple_base[22 * 32 : 23 * 32], "big") == 0


def test_encode_execute_action_with_bitllm_receipt_calldata_matches_g4_abi() -> None:
    """Valida seletor e alinhamento ABI de `ActionGate.executeActionWithBitLlmReceipt` (G4)."""
    from arkhe_runtime.action_gate_client import (
        _EXECUTE_ACTION_WITH_BITLLM_RECEIPT_SELECTOR,
        encode_execute_action_with_bitllm_receipt_calldata,
    )
    from arkhe_runtime.inference_envelope import (
        BitLlmInferenceReceiptPayload,
        compute_accounted_tokens,
        compute_sha256_hex,
    )

    proposal_hash = keccak256_hex(b"proposal-bitllm-g4")
    model_id = keccak256_hex(b"bitllm-model-v1")
    weights = compute_sha256_hex(b"weights-v1")
    response = b"bitllm-ok"
    receipt = BitLlmInferenceReceiptPayload(
        weights=weights,
        response_bytes=response,
        response_sha256=compute_sha256_hex(response),
        prompt_tokens=80,
        completion_tokens=20,
        accounted_tokens=compute_accounted_tokens(80, 20),
        client_signer="0x" + ("11" * 20),
        server_signer="0x" + ("22" * 20),
        client_sig=b"\x33" * 65,
        server_sig=b"\x44" * 65,
    )

    calldata = encode_execute_action_with_bitllm_receipt_calldata(
        proposal_hash=proposal_hash,
        model_id=model_id,
        nonce=1,
        prompt=b"prompt-g4",
        signature=b"\x55" * 65,
        pubkey=b"\x66" * 20,
        bitllm_receipt=receipt,
    )
    raw = bytes.fromhex(calldata[2:])
    assert raw[:4] == _EXECUTE_ACTION_WITH_BITLLM_RECEIPT_SELECTOR
    assert (len(raw) - 4) % 32 == 0
    body = raw[4:]
    assert "0x" + body[0:32].hex() == proposal_hash
    assert "0x" + body[32:64].hex() == model_id
    assert int.from_bytes(body[64:96], "big") == 1
    assert "0x" + body[6 * 32 : 7 * 32].hex() == SCHEME_ECDSA_SECP256K1_HEX


def test_json_rpc_and_wormgraph_client_reject_unsafe_egress_redirects_and_oversized_body() -> None:
    """Regressão fail-closed: bloqueia file://, IMDS, 302 e corpo > 2 MiB em `_json_rpc` e `WormGraphClient`."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    import pytest
    from arkhe_runtime.action_gate_client import _json_rpc
    from arkhe_runtime.http_egress import DEFAULT_MAX_RESPONSE_BYTES, HttpEgressError
    from arkhe_runtime.wormgraph_client import HttpWormGraphClient

    # 1. URLs inválidas/SSRF rejeitadas antes de abrir conexão.
    unsafe_urls = (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://example.com/rpc",
        "https://user:secret@example.com/rpc",
    )
    for bad_url in unsafe_urls:
        with pytest.raises(HttpEgressError, match="FAIL_CLOSED"):
            _json_rpc(bad_url, "eth_blockNumber", [])

        wg = HttpWormGraphClient(base_url=bad_url, timeout_secs=2.0)
        assert wg.query_anchored_receipts(goal="g1") == []
        assert wg.last_error is not None and "FAIL_CLOSED" in wg.last_error

    # 2. Servidor local simulando HTTP 302 e corpo > 2 MiB.
    redirect_hits: list[str] = []

    class _EgressHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header(
                    "Location",
                    f"http://127.0.0.1:{self.server.server_port}/should-not-follow",  # type: ignore[attr-defined]
                )
                self.end_headers()
                return
            if self.path == "/should-not-follow":
                redirect_hits.append("POST")
                body = b'{"jsonrpc":"2.0","id":1,"result":"0x1"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/oversized":
                oversized = (
                    b'{"jsonrpc":"2.0","id":1,"result":"'
                    + (b"a" * (DEFAULT_MAX_RESPONSE_BYTES + 64))
                    + b'"}'
                )
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(oversized)))
                self.end_headers()
                self.wfile.write(oversized)
                return
            self.send_response(404)
            self.end_headers()

        def do_GET(self) -> None:
            if self.path.startswith("/redirect/"):
                self.send_response(302)
                self.send_header(
                    "Location",
                    f"http://127.0.0.1:{self.server.server_port}/should-not-follow",  # type: ignore[attr-defined]
                )
                self.end_headers()
                return
            if self.path == "/should-not-follow":
                redirect_hits.append("GET")
                body = b'{"receipts":[]}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/oversized/"):
                oversized = b'{"receipts":"' + (b"b" * (DEFAULT_MAX_RESPONSE_BYTES + 64)) + b'"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(oversized)))
                self.end_headers()
                self.wfile.write(oversized)
                return
            self.send_response(404)
            self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), _EgressHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{port}"

        with pytest.raises(HttpEgressError, match="302"):
            _json_rpc(f"{base_url}/redirect", "eth_blockNumber", [])
        with pytest.raises(HttpEgressError, match="FAIL_CLOSED"):
            _json_rpc(f"{base_url}/oversized", "eth_blockNumber", [])

        wg_redirect = HttpWormGraphClient(base_url=f"{base_url}/redirect", timeout_secs=2.0)
        assert wg_redirect.query_anchored_receipts(goal="g1") == []
        assert wg_redirect.last_error is not None and "302" in wg_redirect.last_error

        wg_oversized = HttpWormGraphClient(base_url=f"{base_url}/oversized", timeout_secs=2.0)
        assert wg_oversized.query_human_decisions() == []
        assert wg_oversized.last_error is not None and "FAIL_CLOSED" in wg_oversized.last_error

        assert redirect_hits == []
    finally:
        server.shutdown()


def test_infrastructural_action_rejects_unattested_local_quote() -> None:
    """AgencyThreshold fail-closed: ações executáveis (`TOOL_CALL`) rejeitam `UNATTESTED_LOCAL`."""
    from arkhe_runtime.action_gate_client import (
        ACTION_TYPE_CHAT,
        ACTION_TYPE_TOOL_CALL,
        CAP_PROOF_ENVELOPE,
        CAP_SKILL_PIN,
        REASON_AGENCY_THRESHOLD_DENIED,
        REASON_APPROVED_HEX,
        TERMINAL_STATE_G_FAIL,
        BitLlmGatewayAdapter,
        InMemoryModelWeightsRegistry,
        validate_inference_envelope,
    )
    from arkhe_runtime.inference_envelope import (
        UNATTESTED_LOCAL_HARDWARE_QUOTE,
        BitLlmInferenceOutput,
        compute_sha256_hex,
    )

    class _StubBitLlmBackend:
        def __init__(self, *, weights_sha256: str, workload_id: str, hardware_quote: str) -> None:
            self._weights_sha256 = weights_sha256
            self._workload_id = workload_id
            self._hardware_quote = hardware_quote

        def infer(
            self,
            *,
            prompt: bytes,
            model_id: str,
            seed: str,
            quantization_profile: str,
            timeout_secs: float,
        ) -> BitLlmInferenceOutput:
            del model_id, seed, timeout_secs
            return BitLlmInferenceOutput(
                response_bytes=b"bitllm-reply:" + prompt[:16],
                prompt_tokens=32,
                completion_tokens=16,
                weights_sha256=self._weights_sha256,
                quantization_profile=quantization_profile,
                workload_id=self._workload_id,
                hardware_quote=self._hardware_quote,
            )

    model_id = keccak256_hex(b"open-weight-bitllm-agency-v1")
    weights_sha256 = compute_sha256_hex(b"open-weight-bitllm-agency-weights-v1")
    seed = keccak256_hex(b"agency-threshold-seed-001")
    client_pk = "0x" + ("11" * 32)
    server_pk = "0x" + ("22" * 32)
    registry = InMemoryModelWeightsRegistry({model_id: weights_sha256})

    unattested_backend = _StubBitLlmBackend(
        weights_sha256=weights_sha256,
        workload_id="workload:open-weight-local-001",
        hardware_quote=UNATTESTED_LOCAL_HARDWARE_QUOTE,
    )
    unattested_gateway = BitLlmGatewayAdapter(
        backend=unattested_backend,
        client_private_key=client_pk,
        server_private_key=server_pk,
        default_quantization_profile="bitnet-b1.58-ternary",
    )

    proposal_hash = keccak256_hex(b"proposal-agency-threshold-001")
    prompt = b"execute infrastructural tool call"
    unattested_env = unattested_gateway.infer_and_sign(
        proposal_hash=proposal_hash,
        model_id=model_id,
        prompt=prompt,
        seed=seed,
    )
    assert unattested_env.hardware_quote == UNATTESTED_LOCAL_HARDWARE_QUOTE

    # 1. validate_inference_envelope rejeita UNATTESTED_LOCAL em TOOL_CALL mesmo com require_tee_attestation=False.
    val_tool = validate_inference_envelope(
        unattested_env,
        model_registry=registry,
        expected_proposal_hash=proposal_hash,
        expected_model_id=model_id,
        require_tee_attestation=False,
        action_type=ACTION_TYPE_TOOL_CALL,
    )
    assert val_tool.valid is False
    assert val_tool.reason_code == REASON_AGENCY_THRESHOLD_DENIED

    # 2. ActionGateClient.execute_action_with_bitllm rejeita TOOL_CALL sem atestação TEE e não avança nonce.
    sim = LocalActionGateSimulator(
        model_id=model_id,
        model_registry=registry,
        require_tee_attestation=False,
    )
    executor_calls: list[str] = []

    def _tracking_exec(prop_hash: str, action: str, nonce: int, raw_prompt: bytes, env: Any) -> Any:
        executor_calls.append(action)
        return sim.execute_with_bitllm_receipt(
            prop_hash,
            action,
            nonce,
            raw_prompt,
            env,
            action_type=ACTION_TYPE_TOOL_CALL,
        )

    client = ActionGateClient(
        model_id=model_id,
        bitllm_gateway=unattested_gateway,
        model_registry=registry,
        require_tee_attestation=False,
        bitllm_executor=_tracking_exec,
    )
    rejected_tool = client.execute_action_with_bitllm(
        action="deploy_cluster_patch",
        goal="patch_cluster",
        anchor="state:ready",
        telemetry={"cpu_usage": 0.1},
        step_index=0,
        seed=seed,
        proposal_hash=proposal_hash,
        precomputed_envelope=unattested_env,
        action_type=ACTION_TYPE_TOOL_CALL,
    )
    assert rejected_tool.approved is False
    assert rejected_tool.reason_code == REASON_AGENCY_THRESHOLD_DENIED
    assert rejected_tool.terminal_state == TERMINAL_STATE_G_FAIL
    assert executor_calls == []
    assert sim.last_nonce == 0
    assert sim.logs == []

    # 3. LocalActionGateSimulator.execute_with_bitllm_receipt também rejeita TOOL_CALL com UNATTESTED_LOCAL.
    sim_rejected = sim.execute_with_bitllm_receipt(
        proposal_hash,
        "deploy_cluster_patch",
        1,
        prompt,
        unattested_env,
        action_type=ACTION_TYPE_TOOL_CALL,
    )
    assert sim_rejected.approved is False
    assert sim_rejected.reason_code == REASON_AGENCY_THRESHOLD_DENIED
    assert sim_rejected.terminal_state == TERMINAL_STATE_G_FAIL
    assert sim.last_nonce == 0
    assert sim.logs == []

    # 4. ActionGateClient.execute_action rejeita TOOL_CALL em modelo open-weight sem CAP_PROOF_ENVELOPE/CAP_DUAL_FACTOR_BN254_TEE.
    v2_calls: list[str] = []

    def _tracking_v2_exec(prop_hash: str, action: str, nonce: int, raw_prompt: bytes) -> Any:
        v2_calls.append(action)
        return sim.execute(prop_hash, action, nonce, raw_prompt)

    v2_client = ActionGateClient(
        model_id=model_id,
        model_registry=registry,
        executor=_tracking_v2_exec,
    )
    v2_rejected = v2_client.execute_action(
        action="deploy_cluster_patch",
        goal="patch_cluster",
        anchor="state:ready",
        telemetry={"cpu_usage": 0.1},
        step_index=0,
        action_type=ACTION_TYPE_TOOL_CALL,
        capability_flags=CAP_SKILL_PIN,
    )
    assert v2_rejected.approved is False
    assert v2_rejected.reason_code == REASON_AGENCY_THRESHOLD_DENIED
    assert v2_rejected.terminal_state == TERMINAL_STATE_G_FAIL
    assert v2_calls == []

    v2_approved = v2_client.execute_action(
        action="deploy_cluster_patch",
        goal="patch_cluster",
        anchor="state:ready",
        telemetry={"cpu_usage": 0.1},
        step_index=0,
        action_type=ACTION_TYPE_TOOL_CALL,
        capability_flags=CAP_SKILL_PIN | CAP_PROOF_ENVELOPE,
    )
    assert v2_approved.approved is True
    assert v2_approved.reason_code == REASON_APPROVED_HEX
    assert len(v2_calls) == 1

    # 5. Controles positivos: CHAT (advisory) aceita UNATTESTED_LOCAL; TOOL_CALL com cotação TEE válida é aprovado.
    advisory_val = validate_inference_envelope(
        unattested_env,
        model_registry=registry,
        expected_proposal_hash=proposal_hash,
        expected_model_id=model_id,
        require_tee_attestation=False,
        action_type=ACTION_TYPE_CHAT,
    )
    assert advisory_val.valid is True
    assert advisory_val.reason_code == REASON_APPROVED_HEX

    tee_backend = _StubBitLlmBackend(
        weights_sha256=weights_sha256,
        workload_id="workload:open-weight-sgx-001",
        hardware_quote="SGX:dcap-v4-quote-0123456789abcdef",
    )
    tee_gateway = BitLlmGatewayAdapter(
        backend=tee_backend,
        client_private_key=client_pk,
        server_private_key=server_pk,
        default_quantization_profile="bitnet-b1.58-ternary",
    )
    tee_client = ActionGateClient(
        model_id=model_id,
        bitllm_gateway=tee_gateway,
        model_registry=registry,
        require_tee_attestation=False,
        bitllm_executor=_tracking_exec,
    )
    approved_tool = tee_client.execute_action_with_bitllm(
        action="deploy_cluster_patch",
        goal="patch_cluster",
        anchor="state:ready",
        telemetry={"cpu_usage": 0.1},
        step_index=1,
        seed=seed,
        action_type=ACTION_TYPE_TOOL_CALL,
    )
    assert approved_tool.approved is True
    assert approved_tool.reason_code == REASON_APPROVED_HEX
    assert len(executor_calls) == 1
    assert sim.last_nonce == 1
