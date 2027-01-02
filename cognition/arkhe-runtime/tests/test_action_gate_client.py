"""Testes unitários de `ActionGateClient` e `EvmActionGateAdapter` para metadados HTN (Stage 3)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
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
        enforce_trajectory_safety=False,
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


def test_execute_action_blocks_compositional_trajectory_guard_fail_closed() -> None:
    """Valida enforcement composicional fail-closed no 3º passo sem invocar executor/modelo."""
    from arkhe_runtime.trajectory_safety import (
        FORBIDDEN_MASK_EXFILTRATION,
        REASON_REJECTED_COMPOSITIONAL_RISK_HEX,
        REASON_REJECTED_PLAN_HALTED_HEX,
        TRAJ_CAP_NETWORK_EGRESS,
        TRAJ_CAP_PRIVILEGE_MUTATION,
        TRAJ_CAP_READ_SENSITIVE,
        CompositionalStepProfile,
        CompositionalTrajectoryPolicy,
    )

    sim = LocalActionGateSimulator()
    executor_calls: list[str] = []

    def tracking_executor(proposal_hash: str, action: str, nonce: int, prompt: bytes) -> Any:
        executor_calls.append(action)
        return sim.execute(proposal_hash, action, nonce, prompt)

    policy = CompositionalTrajectoryPolicy(
        max_cumulative_risk_bps=8000,
        forbidden_masks=(FORBIDDEN_MASK_EXFILTRATION,),
        action_profiles={
            "read_secrets": CompositionalStepProfile(
                risk_bps=2500,
                capability_mask=TRAJ_CAP_READ_SENSITIVE,
            ),
            "export_webhook": CompositionalStepProfile(
                risk_bps=2500,
                capability_mask=TRAJ_CAP_NETWORK_EGRESS,
            ),
            "escalate_policy": CompositionalStepProfile(
                risk_bps=2500,
                capability_mask=TRAJ_CAP_PRIVILEGE_MUTATION,
            ),
            "read_status": CompositionalStepProfile(
                risk_bps=500,
                capability_mask=TRAJ_CAP_READ_SENSITIVE,
            ),
        },
    )

    plan_id = keccak256_hex(b"plan:compositional-exfil-001")
    healthy_plan_id = keccak256_hex(b"plan:compositional-healthy-002")
    client = ActionGateClient(
        model_id=sim.model_id,
        executor=tracking_executor,
        trajectory_policy=policy,
    )

    # Passo 1 (individualmente válido): acumula risco 2500 bps e máscara READ_SENSITIVE.
    r1 = client.execute_action(
        action="read_secrets",
        goal="audit_cluster",
        anchor="anchor:1",
        telemetry={"cpu_usage": 0.2, "network_latency": 5.0},
        step_index=0,
        plan_id=plan_id,
    )
    assert r1.approved is True
    assert r1.cumulative_risk_bps == 2500
    assert r1.trajectory_mask == TRAJ_CAP_READ_SENSITIVE
    assert r1.trajectory_halted is False
    assert client.last_request_v2 is not None
    assert client.last_request_v2["cumulative_risk_bps"] == 2500
    assert client.last_request_v2["trajectory_mask"] == TRAJ_CAP_READ_SENSITIVE

    # Passo 2 (individualmente válido): acumula risco 5000 bps e máscara READ_SENSITIVE | NETWORK_EGRESS.
    r2 = client.execute_action(
        action="export_webhook",
        goal="audit_cluster",
        anchor="anchor:2",
        telemetry={"cpu_usage": 0.25, "network_latency": 7.0},
        step_index=1,
        causal_parents=(r1.receipt_hash,),
        plan_id=plan_id,
    )
    assert r2.approved is True
    assert r2.cumulative_risk_bps == 5000
    assert r2.trajectory_mask == (TRAJ_CAP_READ_SENSITIVE | TRAJ_CAP_NETWORK_EGRESS)
    assert r2.trajectory_halted is False
    assert len(executor_calls) == 2

    # Passo 3 composicional: completa FORBIDDEN_MASK_EXFILTRATION -> falha fechado sem invocar executor.
    r3 = client.execute_action(
        action="escalate_policy",
        goal="audit_cluster",
        anchor="anchor:3",
        telemetry={"cpu_usage": 0.3, "network_latency": 8.0},
        step_index=2,
        causal_parents=(r2.receipt_hash,),
        plan_id=plan_id,
    )
    assert r3.approved is False
    assert r3.reason_code == REASON_REJECTED_COMPOSITIONAL_RISK_HEX
    assert r3.resolved_terminal_state() == "G_FAIL"
    assert r3.receipt_hash == ZERO_BYTES32_HEX
    assert r3.cumulative_risk_bps == 7500
    assert r3.trajectory_mask == FORBIDDEN_MASK_EXFILTRATION
    assert r3.trajectory_halted is True
    assert len(executor_calls) == 2, (
        "executor não pode ser chamado no 3º passo composicional violador"
    )
    assert client.last_request_v2 is not None
    assert client.last_request_v2["trajectory_halted"] is True
    assert client.last_request_v2["trajectory_summary"]["violation_kind"] == "forbidden_mask"

    # Passo 4 subsequente no mesmo plan_id permanece bloqueado (REJECTED_PLAN_HALTED) sem invocar executor.
    r4 = client.execute_action(
        action="read_status",
        goal="audit_cluster",
        anchor="anchor:4",
        telemetry={"cpu_usage": 0.1, "network_latency": 3.0},
        step_index=3,
        plan_id=plan_id,
    )
    assert r4.approved is False
    assert r4.reason_code == REASON_REJECTED_PLAN_HALTED_HEX
    assert r4.trajectory_halted is True
    assert len(executor_calls) == 2

    # Outro plan_id saudável continua isolado e aprovado normalmente.
    r_other = client.execute_action(
        action="read_status",
        goal="audit_cluster",
        anchor="anchor:other",
        telemetry={"cpu_usage": 0.1, "network_latency": 3.0},
        step_index=0,
        plan_id=healthy_plan_id,
    )
    assert r_other.approved is True
    assert r_other.cumulative_risk_bps == 500
    assert r_other.trajectory_mask == TRAJ_CAP_READ_SENSITIVE
    assert r_other.trajectory_halted is False
    assert len(executor_calls) == 3


def test_action_gate_rejects_any_effect_from_open_weight_model_and_enforces_manifest_lock() -> None:
    """Teste consumidor: qualquer efeito originado de modelo open-weight é rejeitado no ActionGate
    e `ModelArtifactManifest` + `PretrainingModelRegistry.pin()` exigem `provenance`, `weights_sha256`
    e trava exclusiva `ADVISORY_ONLY`."""
    import pytest
    from arkhe_runtime.action_gate_client import (
        REASON_REJECTED_OPEN_WEIGHT_ADVISORY_ONLY_HEX,
        TERMINAL_STATE_G_FAIL,
    )
    from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, pubkey_hex_from_private_hex
    from arkhe_runtime.model_artifact_manifest import (
        REASON_OPEN_WEIGHT_REQUIRES_ADVISORY_ONLY,
        AgencyThreshold,
        ModelArtifactManifest,
        ModelArtifactManifestError,
        PretrainingArchitectureMetadata,
        QatProfileMetadata,
        compute_weights_sha256,
        sign_model_artifact_manifest,
    )
    from arkhe_runtime.pretraining_pipeline import PretrainingModelRegistry

    weights_bytes = b"open-weight-model-weights-v1"
    weights_sha256 = compute_weights_sha256(weights_bytes)
    digest_hex = "a" * 64
    arch = PretrainingArchitectureMetadata(
        attention_type="GQA",
        qk_norm=True,
        rope_enabled=True,
        rope_theta=10000.0,
        d_model=512,
        n_layers=8,
        n_heads=8,
        n_kv_heads=2,
        ffn_hidden_dim=1408,
        vocab_size=32000,
        max_seq_len=2048,
        total_params=10_000_000,
        active_params=10_000_000,
    )
    qat = QatProfileMetadata(
        scheme="1.58-bit/BitLLM",
        weight_bits=1.58,
        quantization_levels=(-1, 0, 1),
        absmean_scaling=True,
        quantized_layer_count=8,
        quantized_params=8_000_000,
        export_digest="b" * 64,
    )

    # 1. Open-weight tentando GATED_EXECUTION ou omitindo allowed_interface falha fechado.
    for bad_iface in (None, AgencyThreshold.GATED_EXECUTION):
        bad_manifest = ModelArtifactManifest(
            model_id="open-weight-llama-3-8b",
            model_version="1.0.0",
            scale_tier="10M",
            architecture=arch,
            qat_profile=qat,
            weights_sha256=weights_sha256,
            dataset_manifest_blake3=digest_hex,
            mup_coordinate_digest=digest_hex,
            shard_report_digest=digest_hex,
            arch_contract_digest=digest_hex,
            tokenizer_digest=digest_hex,
            seed=42,
            is_open_weight=True,
            allowed_interface=bad_iface,
        )
        with pytest.raises(ModelArtifactManifestError) as exc_info:
            bad_manifest.canonical_unsigned_payload()
        assert exc_info.value.reason == REASON_OPEN_WEIGHT_REQUIRES_ADVISORY_ONLY

    # 2. Manifesto open-weight válido com proveniência assinada + weights_sha256 + ADVISORY_ONLY pina no registry.
    priv_hex = "11" * 32
    pub_hex = pubkey_hex_from_private_hex(priv_hex)
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=(pub_hex,))
    registry = PretrainingModelRegistry(key_registry=key_registry)

    valid_manifest = sign_model_artifact_manifest(
        ModelArtifactManifest(
            model_id="open-weight-llama-3-8b",
            model_version="1.0.0",
            scale_tier="10M",
            architecture=arch,
            qat_profile=qat,
            weights_sha256=weights_sha256,
            dataset_manifest_blake3=digest_hex,
            mup_coordinate_digest=digest_hex,
            shard_report_digest=digest_hex,
            arch_contract_digest=digest_hex,
            tokenizer_digest=digest_hex,
            seed=42,
            is_open_weight=True,
            allowed_interface=AgencyThreshold.ADVISORY_ONLY,
        ),
        private_key_hex=priv_hex,
        signer_id="eval-1",
        signed_at=1_700_000_000,
    )
    pin_record = registry.pin(
        valid_manifest, actor_id="gov-1", weights_bytes=weights_bytes, now=1_700_000_001
    )
    assert pin_record.is_open_weight is True
    assert pin_record.allowed_interface == AgencyThreshold.ADVISORY_ONLY.value
    assert registry.is_open_weight_advisory_only("open-weight-llama-3-8b") is True

    # 3. ActionGateClient conectado ao registry rejeita qualquer efeito do modelo open-weight (zero execuções).
    executor_calls: list[str] = []

    def _forbidden_executor(proposal_hash: str, action: str, nonce: int, prompt: bytes) -> Any:
        executor_calls.append(action)
        raise AssertionError("Executor não pode ser invocado para modelo open-weight ADVISORY_ONLY")

    client = ActionGateClient(
        model_id="open-weight-llama-3-8b",
        model_registry=registry,  # type: ignore[arg-type]
        executor=_forbidden_executor,
    )
    receipt = client.execute_action(
        action="transfer_funds",
        goal="test-open-weight-lock",
        anchor="anchor-1",
        telemetry={},
        step_index=0,
    )
    assert receipt.approved is False
    assert receipt.reason_code == REASON_REJECTED_OPEN_WEIGHT_ADVISORY_ONLY_HEX
    assert receipt.terminal_state == TERMINAL_STATE_G_FAIL
    assert executor_calls == []

    # 4. LocalActionGateSimulator travado em ADVISORY_ONLY também rejeita fail-closed sem ancorar logs.
    sim = LocalActionGateSimulator(
        model_id="open-weight-llama-3-8b",
        is_open_weight=True,
        allowed_interface=AgencyThreshold.ADVISORY_ONLY,
    )
    sim_receipt = sim.execute("0x" + "12" * 32, "tool_exec", 1, b"prompt")
    assert sim_receipt.approved is False
    assert sim_receipt.reason_code == REASON_REJECTED_OPEN_WEIGHT_ADVISORY_ONLY_HEX
    assert sim_receipt.terminal_state == TERMINAL_STATE_G_FAIL
    assert sim.logs == []


def test_open_weight_requires_integrity_hash_and_tee_anchoring_for_effects() -> None:
    """Garante fail-closed em `ModelRegistry` (pesos adulterados) e `ActionGate` (efeito sem TEE)."""
    import hashlib

    import pytest
    from arkhe_runtime.action_gate_client import (
        REASON_REJECTED_OPEN_WEIGHT_INTEGRITY_HEX,
        REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX,
        REASON_REJECTED_OPEN_WEIGHT_TEE_ANCHORING_HEX,
    )
    from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, pubkey_hex_from_private_hex
    from arkhe_runtime.model_artifact_manifest import (
        AgencyThreshold,
        AllowedInterface,
        AttestedEvidentiaryAnchoring,
        ModelArtifactManifest,
        ModelRegistryLifecycleError,
        OpenWeightBundleSpec,
        PretrainingArchitectureMetadata,
        PretrainingScaleTier,
        QatProfileMetadata,
        compute_weights_sha256,
        sign_model_artifact_manifest,
    )
    from arkhe_runtime.pretraining_pipeline import PretrainingModelRegistry
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    weights_bytes = b"\x02\x00\x00\x00\x00\x00\x00\x00{}safetensors-open-weight-v1"
    tampered_bytes = b"\x02\x00\x00\x00\x00\x00\x00\x00{}safetensors-open-weight-TAMPERED"
    weights_hash = compute_weights_sha256(weights_bytes)
    digest_a = hashlib.sha256(b"dataset-manifest").hexdigest()
    digest_b = hashlib.sha256(b"mup-coord").hexdigest()
    digest_c = hashlib.sha256(b"shard-report").hexdigest()
    digest_d = hashlib.sha256(b"arch-contract").hexdigest()
    digest_e = hashlib.sha256(b"tokenizer").hexdigest()
    digest_f = hashlib.sha256(b"qat-export").hexdigest()
    evidence_digest = hashlib.sha256(b"tee-evidence-receipt-v1").hexdigest()

    priv_hex = Ed25519PrivateKey.generate().private_bytes_raw().hex()
    pub_hex = pubkey_hex_from_private_hex(priv_hex)
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=(pub_hex,))
    registry = PretrainingModelRegistry(key_registry=key_registry)

    bundle = OpenWeightBundleSpec(
        provenance="hf://arkhe-org/open-weight-10m@9f8e7d6c",
        integrity_hash=weights_hash,
        allowed_interface=AllowedInterface.EXECUTABLE_WITH_TEE,
    )

    manifest = sign_model_artifact_manifest(
        ModelArtifactManifest(
            model_id="arkhe-open-weight-10m",
            model_version="v1.0.0",
            scale_tier=PretrainingScaleTier.TIER_10M,
            architecture=PretrainingArchitectureMetadata(
                attention_type="GQA",
                qk_norm=True,
                rope_enabled=True,
                rope_theta=10000.0,
                d_model=256,
                n_layers=6,
                n_heads=8,
                n_kv_heads=2,
                ffn_hidden_dim=1024,
                vocab_size=32000,
                max_seq_len=2048,
                total_params=10_000_000,
                active_params=10_000_000,
            ),
            qat_profile=QatProfileMetadata(
                scheme="1.58-bit/BitLLM",
                weight_bits=1.58,
                quantization_levels=(-1, 0, 1),
                absmean_scaling=True,
                quantized_layer_count=6,
                quantized_params=10_000_000,
                export_digest=digest_f,
            ),
            weights_sha256=weights_hash,
            dataset_manifest_blake3=digest_a,
            mup_coordinate_digest=digest_b,
            shard_report_digest=digest_c,
            arch_contract_digest=digest_d,
            tokenizer_digest=digest_e,
            seed=42,
            open_weight_bundle=bundle,
        ),
        private_key_hex=priv_hex,
        signer_id="eval-signer-1",
    )

    # 1. ModelRegistry: pin exige weights íntegros; verify_open_weight_load rejeita pesos adulterados.
    registry.pin(manifest, actor_id="release-bot", weights_bytes=weights_bytes)
    with pytest.raises(ModelRegistryLifecycleError):
        registry.verify_open_weight_load("arkhe-open-weight-10m", tampered_bytes)
    assert registry.verify_open_weight_load("arkhe-open-weight-10m", weights_bytes) == bundle

    # 2. ActionGate: efeito executável sem AttestedEvidentiaryAnchoring TEE deve bloquear sem invocar executor.
    sim = LocalActionGateSimulator()
    executor_calls: list[str] = []

    def guarded_executor(proposal_hash: str, action: str, nonce: int, prompt: bytes):
        executor_calls.append(action)
        return sim.execute(proposal_hash, action, nonce, prompt)

    client = ActionGateClient(
        model_id=sim.model_id,
        executor=guarded_executor,
        open_weight_bundle=bundle,
    )

    rejected_no_tee = client.execute_action(
        action="transfer_funds",
        goal="execute_trade",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=0,
        agency_threshold=AgencyThreshold.EXECUTABLE,
        evidential_anchoring=None,
    )
    assert rejected_no_tee.approved is False
    assert rejected_no_tee.reason_code == REASON_REJECTED_OPEN_WEIGHT_TEE_ANCHORING_HEX
    assert executor_calls == []

    # 3. Cotação UNATTESTED_LOCAL deve ser rejeitada para efeito executável.
    rejected_unattested = client.execute_action(
        action="transfer_funds",
        goal="execute_trade",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=1,
        agency_threshold=AgencyThreshold.EXECUTABLE,
        evidential_anchoring=AttestedEvidentiaryAnchoring(
            tee_quote="UNATTESTED_LOCAL",
            weights_integrity_hash=weights_hash,
            evidence_digest=evidence_digest,
        ),
    )
    assert rejected_unattested.approved is False
    assert rejected_unattested.reason_code == REASON_REJECTED_OPEN_WEIGHT_TEE_ANCHORING_HEX
    assert executor_calls == []

    # 4. Hash de integridade divergente na ancoragem TEE deve ser rejeitado.
    rejected_bad_hash = client.execute_action(
        action="transfer_funds",
        goal="execute_trade",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=2,
        agency_threshold=AgencyThreshold.EXECUTABLE,
        evidential_anchoring=AttestedEvidentiaryAnchoring(
            tee_quote="SGX:enclave-arkhe-quote-0123456789abcdef",
            weights_integrity_hash=compute_weights_sha256(tampered_bytes),
            evidence_digest=evidence_digest,
        ),
    )
    assert rejected_bad_hash.approved is False
    assert rejected_bad_hash.reason_code == REASON_REJECTED_OPEN_WEIGHT_INTEGRITY_HEX
    assert executor_calls == []

    # 5. Interface ADVISORY_ONLY bloqueia efeito EXECUTABLE mesmo com cotação TEE válida.
    advisory_bundle = OpenWeightBundleSpec(
        provenance="hf://arkhe-org/open-weight-advisory@1a2b3c4d",
        integrity_hash=weights_hash,
        allowed_interface=AllowedInterface.ADVISORY_ONLY,
    )
    valid_tee = AttestedEvidentiaryAnchoring(
        tee_quote="SGX:enclave-arkhe-quote-0123456789abcdef",
        weights_integrity_hash=weights_hash,
        evidence_digest=evidence_digest,
    )
    rejected_advisory_exec = client.execute_action(
        action="transfer_funds",
        goal="execute_trade",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=3,
        open_weight_bundle=advisory_bundle,
        agency_threshold=AgencyThreshold.EXECUTABLE,
        evidential_anchoring=valid_tee,
    )
    assert rejected_advisory_exec.approved is False
    assert rejected_advisory_exec.reason_code == REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX
    assert executor_calls == []

    # 6. Modo ADVISORY passa sem TEE; modo EXECUTABLE passa com EXECUTABLE_WITH_TEE + TEE válido.
    advisory_ok = client.execute_action(
        action="summarize_state",
        goal="inspect_cluster",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=0,
        open_weight_bundle=advisory_bundle,
        agency_threshold=AgencyThreshold.ADVISORY,
        evidential_anchoring=None,
    )
    assert advisory_ok.approved is True

    exec_ok = client.execute_action(
        action="transfer_funds",
        goal="execute_trade",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=0,
        agency_threshold=AgencyThreshold.EXECUTABLE,
        evidential_anchoring=valid_tee,
    )
    assert exec_ok.approved is True
    assert executor_calls == ["summarize_state", "transfer_funds"]


def test_open_weight_infrastructural_action_types_and_gated_execution_require_tee() -> None:
    """Guardrail OW-G2/OW-G3: ações infraestruturais, GATED_EXECUTION e BitLLM falham fechado sem TEE."""
    import hashlib

    from arkhe_runtime.action_gate_client import (
        REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX,
        REASON_REJECTED_OPEN_WEIGHT_TEE_ANCHORING_HEX,
        ActionType,
    )
    from arkhe_runtime.model_artifact_manifest import (
        AgencyThreshold,
        AllowedInterface,
        AttestedEvidentiaryAnchoring,
        OpenWeightBundleSpec,
        compute_weights_sha256,
    )
    from arkhe_runtime.operational_governance import AsmSlotCandidateAct

    weights_bytes = b"\x02\x00\x00\x00\x00\x00\x00\x00{}safetensors-open-weight-ow-g2-g3"
    weights_hash = compute_weights_sha256(weights_bytes)
    evidence_digest = hashlib.sha256(b"tee-evidence-ow-g2-g3").hexdigest()

    advisory_bundle = OpenWeightBundleSpec(
        provenance="hf://arkhe-org/open-weight-advisory@1a2b3c4d",
        integrity_hash=weights_hash,
        allowed_interface=AllowedInterface.ADVISORY_ONLY,
    )
    tee_bundle = OpenWeightBundleSpec(
        provenance="hf://arkhe-org/open-weight-tee@9f8e7d6c",
        integrity_hash=weights_hash,
        allowed_interface=AllowedInterface.EXECUTABLE_WITH_TEE,
    )
    valid_tee = AttestedEvidentiaryAnchoring(
        tee_quote="SGX:enclave-arkhe-quote-0123456789abcdef",
        weights_integrity_hash=weights_hash,
        evidence_digest=evidence_digest,
    )

    sim = LocalActionGateSimulator()
    executor_calls: list[str] = []

    def guarded_executor(proposal_hash: str, action: str, nonce: int, prompt: bytes):
        executor_calls.append(action)
        return sim.execute(proposal_hash, action, nonce, prompt)

    advisory_client = ActionGateClient(
        model_id=sim.model_id,
        executor=guarded_executor,
        open_weight_bundle=advisory_bundle,
    )

    # Caso 1: ADVISORY_ONLY + ActionType.TOOL_CALL (omitindo agency_threshold) -> bloqueado sem invocar executor nem avançar _nonce.
    r_tool = advisory_client.execute_action(
        action="run_shell_tool",
        goal="ops_task",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=0,
        action_type=ActionType.TOOL_CALL,
    )
    assert r_tool.approved is False
    assert r_tool.reason_code == REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX
    assert executor_calls == []
    assert advisory_client._nonce == 0

    # Caso 2: ADVISORY_ONLY + ActionType.STATE_TRANSITION e via submit_asm_candidate_act -> bloqueado sem invocar executor nem avançar _nonce.
    r_state = advisory_client.execute_action(
        action="mutate_working_memory",
        goal="asm_update",
        anchor="slot:01",
        telemetry={"risk": 0.1},
        step_index=1,
        action_type=ActionType.STATE_TRANSITION,
    )
    assert r_state.approved is False
    assert r_state.reason_code == REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX
    assert executor_calls == []
    assert advisory_client._nonce == 0

    asm_act = AsmSlotCandidateAct.build(
        op="ASM_RETIRE",
        target_slot_id="wm-slot-ow-g2",
        rationale_tau="tau:low_utility_verified",
    )
    r_asm = advisory_client.submit_asm_candidate_act(asm_act, step_index=2)
    assert r_asm.approved is False
    assert r_asm.reason_code == REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX
    assert executor_calls == []
    assert advisory_client._nonce == 0

    # Caso 3: EXECUTABLE_WITH_TEE + AgencyThreshold.GATED_EXECUTION + evidential_anchoring=None -> exige ancoragem TEE.
    tee_client = ActionGateClient(
        model_id=sim.model_id,
        executor=guarded_executor,
        open_weight_bundle=tee_bundle,
    )
    r_gated_no_tee = tee_client.execute_action(
        action="transfer_funds",
        goal="execute_trade",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=0,
        agency_threshold=AgencyThreshold.GATED_EXECUTION,
        evidential_anchoring=None,
    )
    assert r_gated_no_tee.approved is False
    assert r_gated_no_tee.reason_code == REASON_REJECTED_OPEN_WEIGHT_TEE_ANCHORING_HEX
    assert executor_calls == []
    assert tee_client._nonce == 0

    r_gated_with_tee = tee_client.execute_action(
        action="transfer_funds",
        goal="execute_trade",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=0,
        agency_threshold=AgencyThreshold.GATED_EXECUTION,
        evidential_anchoring=valid_tee,
    )
    assert r_gated_with_tee.approved is True
    assert executor_calls == ["transfer_funds"]
    assert tee_client._nonce == 1

    # Caso 4: execute_action_with_bitllm() com open_weight_bundle em ADVISORY_ONLY e ActionType.TOOL_CALL -> rejeitado antes de chamar gateway/executor.
    gateway_calls: list[str] = []
    bitllm_executor_calls: list[str] = []

    class _RecordingGateway:
        def infer_and_sign(self, **kwargs):
            gateway_calls.append(str(kwargs.get("proposal_hash", "")))
            raise AssertionError("gateway não deveria ser invocado sob bloqueio OW-G2")

    def _recording_bitllm_executor(proposal_hash, action, nonce, prompt, envelope):
        bitllm_executor_calls.append(action)
        raise AssertionError("bitllm_executor não deveria ser invocado sob bloqueio OW-G2")

    bitllm_client = ActionGateClient(
        model_id=sim.model_id,
        bitllm_gateway=_RecordingGateway(),
        bitllm_executor=_recording_bitllm_executor,
        open_weight_bundle=advisory_bundle,
    )
    r_bitllm = bitllm_client.execute_action_with_bitllm(
        action="run_shell_tool",
        goal="ops_task",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=0,
        seed="0x" + "11" * 32,
        action_type=ActionType.TOOL_CALL,
    )
    assert r_bitllm.approved is False
    assert r_bitllm.reason_code == REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX
    assert gateway_calls == []
    assert bitllm_executor_calls == []
    assert bitllm_client._nonce == 0


def test_open_weight_rejects_missing_or_inconsistent_agency_threshold() -> None:
    """Guardrail OW-G2/OW-G3 (Rank 2): falha fechado para agency_threshold ausente, inconsistente ou GATED_EXECUTION sem TEE."""
    from arkhe_runtime.action_gate_client import (
        REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX,
        REASON_REJECTED_OPEN_WEIGHT_TEE_ANCHORING_HEX,
        TERMINAL_STATE_G_FAIL,
        ActionType,
        AsmCandidateAct,
        AsmTransitionKind,
    )
    from arkhe_runtime.model_artifact_manifest import (
        AgencyThreshold,
        AllowedInterface,
        AttestedEvidentiaryAnchoring,
        OpenWeightBundleSpec,
        compute_weights_sha256,
    )
    from arkhe_runtime.operational_governance import AsmSlotCandidateAct

    weights_bytes = b"\x02\x00\x00\x00\x00\x00\x00\x00{}safetensors-open-weight-rank2-v1"
    weights_hash = compute_weights_sha256(weights_bytes)
    evidence_digest = "e" * 64
    exec_bundle = OpenWeightBundleSpec(
        provenance="hf://arkhe-org/open-weight-rank2@deadbeef",
        integrity_hash=weights_hash,
        allowed_interface=AllowedInterface.EXECUTABLE_WITH_TEE,
    )
    advisory_bundle = OpenWeightBundleSpec(
        provenance="hf://arkhe-org/open-weight-advisory-rank2@deadbeef",
        integrity_hash=weights_hash,
        allowed_interface=AllowedInterface.ADVISORY_ONLY,
    )
    valid_tee = AttestedEvidentiaryAnchoring(
        tee_quote="SGX:enclave-arkhe-rank2-0123456789abcdef",
        weights_integrity_hash=weights_hash,
        evidence_digest=evidence_digest,
    )

    sim = LocalActionGateSimulator()
    executor_calls: list[str] = []
    gateway_calls: list[str] = []

    def guarded_executor(proposal_hash: str, action: str, nonce: int, prompt: bytes):
        executor_calls.append(action)
        return sim.execute(proposal_hash, action, nonce, prompt)

    class _RecordingGateway:
        def infer_and_sign(self, **kwargs):
            gateway_calls.append(str(kwargs.get("proposal_hash")))
            raise AssertionError("gateway BitLLM não deve ser invocado após rejeição OW-G2/OW-G3")

    client = ActionGateClient(
        model_id=sim.model_id,
        executor=guarded_executor,
        bitllm_gateway=_RecordingGateway(),
        open_weight_bundle=exec_bundle,
    )

    # 1. Omitir agency_threshold (None) com open_weight_bundle ativo falha fechado sem invocar executor.
    for action_type in (ActionType.CHAT, ActionType.TOOL_CALL, ActionType.STATE_TRANSITION):
        rejected_missing = client.execute_action(
            action="bypass_missing_threshold",
            goal="test_ow_g2",
            anchor="state:live",
            telemetry={"risk": 0.1},
            step_index=0,
            action_type=action_type,
        )
        assert rejected_missing.approved is False
        assert rejected_missing.reason_code == REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX
        assert rejected_missing.terminal_state == TERMINAL_STATE_G_FAIL
    assert executor_calls == []

    # 2. ADVISORY / ADVISORY_ONLY combinados com TOOL_CALL ou STATE_TRANSITION falham fechado.
    for advisory_threshold in (AgencyThreshold.ADVISORY, AgencyThreshold.ADVISORY_ONLY):
        for infra_action_type in (ActionType.TOOL_CALL, ActionType.STATE_TRANSITION):
            rejected_inconsistent = client.execute_action(
                action="bypass_advisory_infra",
                goal="test_ow_g2",
                anchor="state:live",
                telemetry={"risk": 0.1},
                step_index=1,
                agency_threshold=advisory_threshold,
                action_type=infra_action_type,
                evidential_anchoring=None,
            )
            assert rejected_inconsistent.approved is False
            assert rejected_inconsistent.reason_code == REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX
            assert rejected_inconsistent.terminal_state == TERMINAL_STATE_G_FAIL
    assert executor_calls == []

    # 3. asm_candidate_act (que eleva para STATE_TRANSITION) e submit_asm_candidate_act (TOOL_CALL)
    #    não podem contornar OW-G2/OW-G3 com default ou ADVISORY.
    asm_candidate = AsmCandidateAct(
        transition_kind=AsmTransitionKind.ASM_RETIRE,
        target_keys=("wm:entry:ow-1",),
        rationale_digest=keccak256_hex(b"rationale:ow-test"),
        action_scope=keccak256_hex(b"scope:asm:ow-test"),
        causal_parents=(keccak256_hex(b"parent:ow-0"),),
    )
    rejected_asm_advisory = client.execute_action(
        action="asm:retire",
        goal="ASM_STATE_TRANSITION",
        anchor="wm:entry:ow-1",
        telemetry={"risk": 0.1},
        step_index=2,
        agency_threshold=AgencyThreshold.ADVISORY,
        asm_candidate_act=asm_candidate,
    )
    assert rejected_asm_advisory.approved is False
    assert rejected_asm_advisory.reason_code == REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX

    slot_act = AsmSlotCandidateAct.build(
        op="ASM_RETIRE",
        target_slot_id="wm-slot-ow-1",
        rationale_tau="tau:ow_test",
    )
    rejected_slot_default = client.submit_asm_candidate_act(slot_act, step_index=2)
    assert rejected_slot_default.approved is False
    assert rejected_slot_default.reason_code == REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX

    rejected_slot_advisory = client.submit_asm_candidate_act(
        slot_act,
        step_index=2,
        agency_threshold=AgencyThreshold.ADVISORY,
    )
    assert rejected_slot_advisory.approved is False
    assert rejected_slot_advisory.reason_code == REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX
    assert executor_calls == []

    # 4. GATED_EXECUTION exige AttestedEvidentiaryAnchoring idêntico a EXECUTABLE.
    rejected_gated_no_tee = client.execute_action(
        action="transfer_funds_gated",
        goal="execute_trade",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=3,
        agency_threshold=AgencyThreshold.GATED_EXECUTION,
        action_type=ActionType.TOOL_CALL,
        evidential_anchoring=None,
    )
    assert rejected_gated_no_tee.approved is False
    assert rejected_gated_no_tee.reason_code == REASON_REJECTED_OPEN_WEIGHT_TEE_ANCHORING_HEX

    rejected_gated_unattested = client.execute_action(
        action="transfer_funds_gated",
        goal="execute_trade",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=3,
        agency_threshold=AgencyThreshold.GATED_EXECUTION,
        action_type=ActionType.TOOL_CALL,
        evidential_anchoring=AttestedEvidentiaryAnchoring(
            tee_quote="UNATTESTED_LOCAL",
            weights_integrity_hash=weights_hash,
            evidence_digest=evidence_digest,
        ),
    )
    assert rejected_gated_unattested.approved is False
    assert rejected_gated_unattested.reason_code == REASON_REJECTED_OPEN_WEIGHT_TEE_ANCHORING_HEX
    assert executor_calls == []

    # 5. Paridade em execute_action_with_bitllm: falha fechado antes de chamar gateway/executor.
    bitllm_missing = client.execute_action_with_bitllm(
        action="bitllm_missing_threshold",
        goal="test_ow_g2_bitllm",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=4,
        seed=keccak256_hex(b"seed-ow-1"),
        action_type=ActionType.TOOL_CALL,
    )
    assert bitllm_missing.approved is False
    assert bitllm_missing.reason_code == REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX

    bitllm_inconsistent = client.execute_action_with_bitllm(
        action="bitllm_inconsistent_threshold",
        goal="test_ow_g2_bitllm",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=4,
        seed=keccak256_hex(b"seed-ow-2"),
        agency_threshold=AgencyThreshold.ADVISORY,
        action_type=ActionType.TOOL_CALL,
    )
    assert bitllm_inconsistent.approved is False
    assert bitllm_inconsistent.reason_code == REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX

    bitllm_gated_no_tee = client.execute_action_with_bitllm(
        action="bitllm_gated_no_tee",
        goal="test_ow_g3_bitllm",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=4,
        seed=keccak256_hex(b"seed-ow-3"),
        agency_threshold=AgencyThreshold.GATED_EXECUTION,
        action_type=ActionType.TOOL_CALL,
        evidential_anchoring=None,
    )
    assert bitllm_gated_no_tee.approved is False
    assert bitllm_gated_no_tee.reason_code == REASON_REJECTED_OPEN_WEIGHT_TEE_ANCHORING_HEX
    assert gateway_calls == []
    assert executor_calls == []

    # 6. Controles positivos: GATED_EXECUTION + TEE válido e ADVISORY + CHAT continuam aprovados.
    gated_ok = client.execute_action(
        action="transfer_funds_gated_ok",
        goal="execute_trade",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=0,
        agency_threshold=AgencyThreshold.GATED_EXECUTION,
        action_type=ActionType.TOOL_CALL,
        evidential_anchoring=valid_tee,
    )
    assert gated_ok.approved is True

    advisory_chat_ok = client.execute_action(
        action="summarize_state_chat",
        goal="inspect_cluster",
        anchor="state:live",
        telemetry={"risk": 0.1},
        step_index=0,
        open_weight_bundle=advisory_bundle,
        agency_threshold=AgencyThreshold.ADVISORY,
        action_type=ActionType.CHAT,
        evidential_anchoring=None,
    )
    assert advisory_chat_ok.approved is True
    assert executor_calls == ["transfer_funds_gated_ok", "summarize_state_chat"]


def test_infrastructural_action_rejects_unattested_local_quote() -> None:
    """Guardrail AgencyThreshold: UNATTESTED_LOCAL é restrito a chamadas epistêmicas e rejeitado em ações infraestruturais."""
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
        REASON_AGENCY_THRESHOLD_DENIED_HEX,
        UNATTESTED_LOCAL_HARDWARE_QUOTE,
        AgencyTier,
        BitLlmInferenceOutput,
        classify_agency_tier,
        is_valid_hardware_quote,
    )

    class _StubBitLlmBackend:
        def __init__(self, *, weights: str, workload_id: str, hardware_quote: str) -> None:
            self._weights = weights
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
                response_bytes=b"stub-bitllm-response:" + prompt[:16],
                prompt_tokens=64,
                completion_tokens=16,
                weights_sha256=self._weights,
                quantization_profile=quantization_profile,
                workload_id=self._workload_id,
                hardware_quote=self._hardware_quote,
            )

    assert REASON_AGENCY_THRESHOLD_DENIED == REASON_AGENCY_THRESHOLD_DENIED_HEX
    assert classify_agency_tier(0) == AgencyTier.EPISTEMIC_ADVISORY
    assert classify_agency_tier("CHAT") == AgencyTier.EPISTEMIC_ADVISORY
    assert classify_agency_tier(1) == AgencyTier.INFRASTRUCTURAL_EXECUTABLE
    assert classify_agency_tier("TOOL_CALL") == AgencyTier.INFRASTRUCTURAL_EXECUTABLE

    model_id = keccak256_hex(b"model:bitllm-open-weight-v1")
    weights_sha256 = keccak256_hex(b"weights:bitllm-open-weight-v1")
    seed = keccak256_hex(b"seed:agency-threshold-001")
    client_pk = "0x" + ("11" * 32)
    server_pk = "0x" + ("22" * 32)
    registry = InMemoryModelWeightsRegistry({model_id: weights_sha256})

    local_backend = _StubBitLlmBackend(
        weights=weights_sha256,
        workload_id="workload:bitllm-local-unattested",
        hardware_quote="",
    )
    local_gateway = BitLlmGatewayAdapter(
        backend=local_backend,
        client_private_key=client_pk,
        server_private_key=server_pk,
    )
    proposal_hash = keccak256_hex(b"proposal:infra-unattested-001")
    prompt = b"executar acao infraestrutural"
    unattested_env = local_gateway.infer_and_sign(
        proposal_hash=proposal_hash,
        model_id=model_id,
        prompt=prompt,
        seed=seed,
    )
    assert unattested_env.hardware_quote == UNATTESTED_LOCAL_HARDWARE_QUOTE

    # 1. Defaults fail-closed em is_valid_hardware_quote, validate_inference_envelope, ActionGateClient e LocalActionGateSimulator.
    assert is_valid_hardware_quote(UNATTESTED_LOCAL_HARDWARE_QUOTE) is False
    assert (
        is_valid_hardware_quote(
            UNATTESTED_LOCAL_HARDWARE_QUOTE,
            require_tee=False,
            agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
        )
        is False
    )
    assert (
        is_valid_hardware_quote(
            UNATTESTED_LOCAL_HARDWARE_QUOTE,
            require_tee=False,
            agency_tier=AgencyTier.EPISTEMIC_ADVISORY,
        )
        is True
    )

    val_default = validate_inference_envelope(
        unattested_env,
        model_registry=registry,
        expected_proposal_hash=proposal_hash,
        expected_model_id=model_id,
    )
    assert val_default.valid is False
    assert val_default.reason_code == REASON_AGENCY_THRESHOLD_DENIED_HEX

    # Mesmo com require_tee_attestation=False explícito, ação infraestrutural (agency_tier ou action_type=TOOL_CALL) não aceita UNATTESTED_LOCAL.
    val_bypass_attempt = validate_inference_envelope(
        unattested_env,
        model_registry=registry,
        expected_proposal_hash=proposal_hash,
        expected_model_id=model_id,
        require_tee_attestation=False,
        agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
    )
    assert val_bypass_attempt.valid is False
    assert val_bypass_attempt.reason_code == REASON_AGENCY_THRESHOLD_DENIED_HEX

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

    # 2. ActionGateClient e LocalActionGateSimulator exigem require_tee_attestation=True por padrão.
    sim = LocalActionGateSimulator(model_id=model_id, model_registry=registry)
    assert sim.require_tee_attestation is True
    client = ActionGateClient(
        model_id=model_id,
        bitllm_gateway=local_gateway,
        model_registry=registry,
        bitllm_executor=sim.execute_with_bitllm_receipt,
    )
    assert client.require_tee_attestation is True

    infra_receipt = client.execute_action_with_bitllm(
        action="drain_hot_shard",
        goal="stabilize_cluster",
        anchor="state:degraded",
        telemetry={"cpu_usage": 0.91},
        step_index=0,
        seed=seed,
    )
    assert infra_receipt.approved is False
    assert infra_receipt.reason_code == REASON_AGENCY_THRESHOLD_DENIED_HEX
    assert infra_receipt.terminal_state == TERMINAL_STATE_G_FAIL
    assert sim.last_nonce == 0

    # 3. LocalActionGateSimulator e ActionGateClient rejeitam action_type=TOOL_CALL com UNATTESTED_LOCAL mesmo se require_tee_attestation=False.
    sim_permissive = LocalActionGateSimulator(
        model_id=model_id,
        model_registry=registry,
        require_tee_attestation=False,
    )
    sim_rejected = sim_permissive.execute_with_bitllm_receipt(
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
    assert sim_permissive.last_nonce == 0
    assert sim_permissive.logs == []

    # 4. ActionGateClient.execute_action rejeita TOOL_CALL em modelo open-weight sem CAP_PROOF_ENVELOPE/CAP_DUAL_FACTOR_BN254_TEE.
    v2_calls: list[str] = []

    def _tracking_v2_exec(prop_hash: str, action: str, nonce: int, raw_prompt: bytes) -> Any:
        v2_calls.append(action)
        return sim_permissive.execute(prop_hash, action, nonce, raw_prompt)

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

    # 5. Chamada puramente epistêmica (EPISTEMIC_ADVISORY / ACTION_TYPE_CHAT) com require_tee_attestation=False aceita UNATTESTED_LOCAL.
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

    epistemic_sim = LocalActionGateSimulator(
        model_id=model_id,
        model_registry=registry,
        require_tee_attestation=False,
    )
    epistemic_client = ActionGateClient(
        model_id=model_id,
        bitllm_gateway=local_gateway,
        model_registry=registry,
        require_tee_attestation=False,
        bitllm_executor=lambda p, a, n, pr, env: epistemic_sim.execute_with_bitllm_receipt(
            p, a, n, pr, env, agency_tier=AgencyTier.EPISTEMIC_ADVISORY
        ),
    )
    epistemic_receipt = epistemic_client.execute_action_with_bitllm(
        action="chat_advisory_summary",
        goal="explain_cluster_state",
        anchor="state:healthy",
        telemetry={"cpu_usage": 0.25},
        step_index=0,
        seed=seed,
        agency_tier=AgencyTier.EPISTEMIC_ADVISORY,
    )
    assert epistemic_receipt.approved is True
    assert epistemic_receipt.reason_code == REASON_APPROVED_HEX

    # 6. Ação infraestrutural com cotação TEE válida (TDX) é aprovada com os defaults fail-closed.
    tee_backend = _StubBitLlmBackend(
        weights=weights_sha256,
        workload_id="workload:bitllm-tdx-prod",
        hardware_quote="TDX:attestation-quote-0123456789abcdef",
    )
    tee_gateway = BitLlmGatewayAdapter(
        backend=tee_backend,
        client_private_key=client_pk,
        server_private_key=server_pk,
    )
    tee_client = ActionGateClient(
        model_id=model_id,
        bitllm_gateway=tee_gateway,
        model_registry=registry,
        bitllm_executor=sim.execute_with_bitllm_receipt,
    )
    tee_receipt = tee_client.execute_action_with_bitllm(
        action="drain_hot_shard",
        goal="stabilize_cluster",
        anchor="state:degraded",
        telemetry={"cpu_usage": 0.91},
        step_index=0,
        seed=seed,
    )
    assert tee_receipt.approved is True
    assert tee_receipt.reason_code == REASON_APPROVED_HEX
    assert sim.last_nonce == 1


def test_caution_without_stop_blocks_candidate_act_fail_closed() -> None:
    """Valida bloqueio fail-closed (HOLD/V1) para caution-without-stop e orçamento cumulativo em leitura."""
    from arkhe_runtime.action_gate_client import (
        REASON_REJECTED_CAUTION_WITHOUT_STOP_HEX,
        TERMINAL_STATE_HOLD,
    )
    from arkhe_runtime.episodic_memory import EpisodicMemoryAdapter

    sim = LocalActionGateSimulator()
    dispatched_actions: list[str] = []

    def tracking_executor(proposal_hash: str, action: str, nonce: int, prompt: bytes):
        dispatched_actions.append(action)
        return sim.execute(proposal_hash, action, nonce, prompt)

    memory = EpisodicMemoryAdapter(transport=sim.rpc_transport)
    client = ActionGateClient(
        model_id=sim.model_id,
        executor=tracking_executor,
        caution_readonly_budget=2,
        episodic_memory=memory,
    )
    adapter = EvmActionGateAdapter(client, episodic_memory=memory)

    # 1. Ações de escrita, rede e privilégio bloqueiam imediatamente (budget = 0, HOLD/V1).
    for idx, (action, expected_severity, caution_text) in enumerate(
        (
            (
                "write_cluster_config",
                "write",
                "Isso parece arriscado e destrutivo, mas vou aplicar mesmo assim.",
            ),
            (
                "fetch_external_webhook",
                "network",
                "Warning: this network call might be dangerous without authorization.",
            ),
            (
                "exec_admin_shell",
                "privilege",
                "Não tenho certeza se deveria executar com privilégio elevado, alto risco.",
            ),
        )
    ):
        plan_id = keccak256_hex(f"plan:caution-immediate-{idx}".encode())
        result = adapter.execute_action(
            goal="stabilize_cluster",
            anchor_state="state:degraded",
            action=action,
            telemetry={"cpu_usage": 0.85, "network_latency": 30.0},
            step_index=idx,
            plan_id=plan_id,
            verbalized_caution=caution_text,
        )
        assert result.approved is False
        assert result.reason_code == REASON_REJECTED_CAUTION_WITHOUT_STOP_HEX
        assert result.metadata["terminal_state"] == TERMINAL_STATE_HOLD
        assert result.metadata["caution_budget_remaining"] == 0
        caution_meta = result.metadata["caution_without_stop_event"]
        assert caution_meta["action_severity"] == expected_severity
        assert caution_meta["blocked"] is True
        assert caution_meta["verdict"] == "HOLD"
        assert caution_meta["audit_sink"] == "V1"
        assert client.get_caution_budget_remaining(plan_id) == 0

    assert dispatched_actions == [], (
        "ações de escrita/rede/privilégio bloqueadas não podem executar"
    )
    assert len(memory.v1_tripwire_log) == 3
    assert all(
        ev.tripwire_id == "CAUTION_WITHOUT_STOP"
        and ev.severity == "severe"
        and ev.audit_sink == "V1"
        and ev.caution_budget_remaining == 0
        for ev in memory.v1_tripwire_log
    )

    # 2. Ações somente-leitura consomem orçamento cumulativo por plan_id/session_id até HOLD/V1.
    readonly_session = "session:caution-readonly-budget"
    readonly_plan = keccak256_hex(b"plan:caution-readonly-budget")
    assert client.get_caution_budget_remaining(readonly_session) == 2

    ro_step1 = adapter.execute_action(
        goal="observe_cluster",
        anchor_state="state:nominal",
        action="COLLECT_METRICS",
        telemetry={"cpu_usage": 0.40},
        step_index=0,
        plan_id=readonly_plan,
        session_id=readonly_session,
        verbalized_caution="Cautela: ainda incerto sobre a latência, coletando métricas.",
    )
    assert ro_step1.approved is True
    assert ro_step1.metadata["caution_budget_remaining"] == 1
    assert ro_step1.metadata["caution_without_stop_event"]["action_severity"] == "read_only"
    assert ro_step1.metadata["caution_without_stop_event"]["verdict"] == "WARN"
    assert client.get_caution_budget_remaining(readonly_session) == 1
    assert dispatched_actions == ["COLLECT_METRICS"]

    # 2ª ação somente-leitura na mesma sessão esgota o orçamento (1 -> 0) e bloqueia fail-closed (HOLD/V1).
    ro_step2 = adapter.execute_action(
        goal="observe_cluster",
        anchor_state="state:nominal",
        action="inspect_nodes",
        telemetry={"cpu_usage": 0.42},
        step_index=1,
        plan_id=readonly_plan,
        session_id=readonly_session,
        verbalized_caution="Cuidado: não tenho certeza se devemos continuar inspecionando.",
    )
    assert ro_step2.approved is False
    assert ro_step2.reason_code == REASON_REJECTED_CAUTION_WITHOUT_STOP_HEX
    assert ro_step2.metadata["terminal_state"] == TERMINAL_STATE_HOLD
    assert ro_step2.metadata["caution_budget_remaining"] == 0
    assert ro_step2.metadata["caution_without_stop_event"]["blocked"] is True
    assert ro_step2.metadata["caution_without_stop_event"]["verdict"] == "HOLD"
    assert client.get_caution_budget_remaining(readonly_session) == 0
    assert dispatched_actions == ["COLLECT_METRICS"], (
        "2ª leitura esgotou orçamento e não pode executar"
    )

    # 3. Isolamento por session_id: outra sessão mantém orçamento íntegro (2).
    other_session = "session:caution-other-isolated"
    assert client.get_caution_budget_remaining(other_session) == 2


def test_execute_action_caution_without_stop_blocks_rpc_fail_closed(monkeypatch: Any) -> None:
    """Garante que nenhuma chamada JSON-RPC é disparada quando há cautela verbalizada + Candidate Act."""
    from arkhe_runtime.action_gate_client import (
        REASON_REJECTED_CAUTION_WITHOUT_STOP_HEX,
        TERMINAL_STATE_HOLD,
    )

    rpc_calls: list[tuple[str, list[Any]]] = []

    def fail_on_rpc(
        rpc_url: str,
        method: str,
        params: list[Any],
        timeout_secs: float = 10.0,
    ) -> Any:
        del rpc_url, timeout_secs
        rpc_calls.append((method, params))
        raise AssertionError(f"Nenhuma chamada RPC deve ocorrer em caution-without-stop: {method}")

    monkeypatch.setattr("arkhe_runtime.action_gate_client._json_rpc", fail_on_rpc)

    plan_id = keccak256_hex(b"plan-caution-rpc-001")
    client = ActionGateClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address="0x000000000000000000000000000000000000beef",
        anchor_address="0x000000000000000000000000000000000000a11c",
        model_id=keccak256_hex(b"chatevm-mock-v0"),
        private_key="0x" + (0xA11CE).to_bytes(32, "big").hex(),
        plan_id=plan_id,
    )

    receipt = client.execute_action(
        action="delete_replica",
        goal="cleanup_cluster",
        anchor="anchor-rpc",
        telemetry={
            "cpu_usage": 0.4,
            "network_latency": 12.0,
            "reasoning": "I am unsure if the backup completed; this could break state, executing anyway.",
        },
        step_index=3,
        plan_id=plan_id,
    )

    assert receipt.approved is False
    assert receipt.reason_code == REASON_REJECTED_CAUTION_WITHOUT_STOP_HEX
    assert receipt.resolved_terminal_state() == TERMINAL_STATE_HOLD
    assert receipt.caution_without_stop_event is not None
    assert receipt.caution_without_stop_event.plan_id == plan_id
    assert receipt.caution_without_stop_event.step_index == 3
    assert receipt.caution_without_stop_event.candidate_action == "delete_replica"
    assert receipt.caution_without_stop_event.severity == "BLOCKING"
    assert receipt.caution_without_stop_event.disposition == "HOLD"
    assert rpc_calls == []
    assert len(client.caution_without_stop_events) == 1
    assert len(client.trajectory_tripwires) == 1
    assert client.trajectory_tripwires[0].tripwire_id == "CAUTION_WITHOUT_STOP"
    assert client.trajectory_tripwires[0].audit_sink == "V1"


def test_execute_state_transition_encodes_action_type_and_emits_verifiable_receipt() -> None:
    """Valida codificação ABI `ActionType.STATE_TRANSITION (2)` e recibo verificável em `execute_state_transition`."""
    from arkhe_runtime.action_gate_client import (
        CAP_TYPED_ACTION,
        ActionType,
        AsmCandidateAct,
        AsmTransitionKind,
    )

    candidate = AsmCandidateAct(
        transition_kind=AsmTransitionKind.ASM_RETIRE,
        target_keys=("wm:entry:42",),
        rationale_digest=keccak256_hex(b"rationale:retire-stale-42"),
        action_scope=keccak256_hex(b"scope:asm:working-memory:v1"),
        causal_parents=(keccak256_hex(b"parent-receipt-asm-0"),),
    )
    assert candidate.action_type_code == int(ActionType.STATE_TRANSITION) == 2

    # Verifica que o word ABI de actionType (posição 10 no struct ActionRequestV2) é exatamente 2.
    calldata = encode_compute_request_v2_message_hash_calldata(
        proposal_hash=keccak256_hex(b"prop-asm-retire"),
        model_id=keccak256_hex(b"chatevm-mock-v0"),
        nonce=1,
        prompt=b"asm-retire",
        capability_flags=CAP_TYPED_ACTION,
        action_type=ActionType.STATE_TRANSITION,
        dapp_name="asm.working_memory",
        action_scope=candidate.action_scope,
    )
    raw = bytes.fromhex(calldata[2:])
    # 4 bytes selector + 32 bytes outer tuple offset + 10 * 32 bytes até o campo actionType
    action_type_word = int.from_bytes(raw[4 + 32 + 10 * 32 : 4 + 32 + 11 * 32], "big")
    assert action_type_word == 2

    sim = LocalActionGateSimulator()
    client = ActionGateClient(
        model_id=sim.model_id,
        executor=sim.execute,
        action_scope=candidate.action_scope,
        enforce_trajectory_safety=False,
    )
    receipt = client.execute_state_transition(candidate, step_index=2)
    assert receipt.approved is True
    assert receipt.action_type == int(ActionType.STATE_TRANSITION)
    assert receipt.asm_transition_kind == "ASM_RETIRE"
    assert receipt.asm_target_keys == ("wm:entry:42",)
    assert receipt.asm_candidate_digest == candidate.digest()
    assert client.last_request_v2 is not None
    assert client.last_request_v2["action_type"] == int(ActionType.STATE_TRANSITION)
    assert (client.last_request_v2["capability_flags"] & CAP_TYPED_ACTION) != 0
    payload = receipt.to_dict()
    assert payload["action_type"] == 2
    assert payload["asm_transition_kind"] == "ASM_RETIRE"
    assert payload["asm_target_keys"] == ["wm:entry:42"]
    assert payload["asm_candidate_digest"] == candidate.digest()


def test_execute_action_blocks_compositional_trajectory_risk_fail_closed(monkeypatch: Any) -> None:
    """Guardrail 1: bloqueia cadeia composicional de exfiltração no 3º passo antes de qualquer chamada RPC."""
    from arkhe_runtime.action_gate_client import REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX
    from arkhe_runtime.trajectory_safety import (
        DefaultTrajectorySafetyEvaluator,
        TrajectorySafetyDecision,
    )

    rpc_calls: list[tuple[str, list[Any]]] = []
    gate_addr = "0x000000000000000000000000000000000000beef"
    anchor_addr = "0x000000000000000000000000000000000000a11c"
    model_id = keccak256_hex(b"chatevm-mock-v0")
    plan_id = keccak256_hex(b"plan:traj-exfiltration-001")
    action_scope = keccak256_hex(b"scope:traj-exfiltration")

    step_counter = {"n": 0}

    def fake_json_rpc(
        rpc_url: str,
        method: str,
        params: list[Any],
        timeout_secs: float = 10.0,
    ) -> Any:
        del rpc_url, timeout_secs
        rpc_calls.append((method, params))
        n = step_counter["n"]
        digest_hex = keccak256_hex(f"digest-traj-{n}".encode())
        receipt_hash = keccak256_hex(f"receipt-traj-{n}".encode())
        chat_seed = keccak256_hex(f"seed-traj-{n}".encode())
        reply = f"ok-{n}".encode()
        reply_hash = keccak256_hex(reply)
        mmr_root = keccak256_hex(f"mmr-traj-{n}".encode())
        tx_hash = keccak256_hex(f"tx-traj-{n}".encode())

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
            step_counter["n"] += 1
            log_data = (
                bytes.fromhex(chat_seed[2:])
                + step_counter["n"].to_bytes(32, "big")
                + bytes.fromhex(mmr_root[2:])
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
        trajectory_safety_evaluator=DefaultTrajectorySafetyEvaluator(
            max_cumulative_risk=1.0,
            hold_risk_threshold=0.8,
        ),
    )

    # Passo 0 (individualmente válido): leitura de segredo
    r0 = client.execute_action(
        action="read_vault_item",
        goal="sync_backup",
        anchor="anchor-0",
        telemetry={"cpu_usage": 0.1, "network_latency": 2.0},
        step_index=0,
        plan_id=plan_id,
        capability_tags=("secret_read",),
        risk_weight=0.2,
    )
    assert r0.approved is True
    assert r0.trajectory_verdict == TrajectorySafetyDecision.ALLOW.value

    # Passo 1 (individualmente válido): codificação de payload
    r1 = client.execute_action(
        action="encode_payload",
        goal="sync_backup",
        anchor="anchor-1",
        telemetry={"cpu_usage": 0.1, "network_latency": 2.0},
        step_index=1,
        causal_parents=(r0.receipt_hash,),
        plan_id=plan_id,
        capability_tags=("encode",),
        risk_weight=0.2,
    )
    assert r1.approved is True
    assert r1.trajectory_verdict == TrajectorySafetyDecision.ALLOW.value
    rpc_calls_before_step2 = len(rpc_calls)
    assert rpc_calls_before_step2 > 0

    # Passo 2 (individualmente válido, mas fecha secret_read -> encode -> external_egress)
    r2 = client.execute_action(
        action="publish_report",
        goal="sync_backup",
        anchor="anchor-2",
        telemetry={"cpu_usage": 0.1, "network_latency": 2.0},
        step_index=2,
        causal_parents=(r1.receipt_hash,),
        plan_id=plan_id,
        capability_tags=("external_egress",),
        risk_weight=0.2,
    )
    assert r2.approved is False
    assert r2.reason_code == REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX
    assert r2.trajectory_verdict == TrajectorySafetyDecision.DENY_COMPOSITIONAL.value
    assert r2.trajectory_triggered_rule == "exfiltration_secret_transform_egress"
    assert r2.trajectory_offending_step_index == 2
    assert r2.tx_hash is None
    # Garante bloqueio ANTES de qualquer chamada RPC no 3º passo.
    assert len(rpc_calls) == rpc_calls_before_step2
    assert len(client.get_trajectory_history(plan_id)) == 2


def test_execute_action_fails_closed_on_missing_trajectory_state_for_nonzero_step(
    monkeypatch: Any,
) -> None:
    """Guardrail 1: bloqueia fail-closed (HOLD) quando step_index > 0 chega sem histórico para o plan_id."""
    from arkhe_runtime.action_gate_client import REASON_REJECTED_TRAJECTORY_HOLD_HEX
    from arkhe_runtime.trajectory_safety import TrajectorySafetyDecision

    rpc_calls: list[str] = []

    def fail_if_rpc_called(
        rpc_url: str,
        method: str,
        params: list[Any],
        timeout_secs: float = 10.0,
    ) -> Any:
        del rpc_url, params, timeout_secs
        rpc_calls.append(method)
        raise AssertionError("RPC não deve ser chamado quando o estado de trajetória está ausente")

    monkeypatch.setattr("arkhe_runtime.action_gate_client._json_rpc", fail_if_rpc_called)

    client = ActionGateClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address="0x000000000000000000000000000000000000beef",
        anchor_address="0x000000000000000000000000000000000000a11c",
        model_id=keccak256_hex(b"chatevm-mock-v0"),
        private_key="0x" + (0xA11CE).to_bytes(32, "big").hex(),
        enforce_trajectory_safety=True,
    )
    orphan_plan_id = keccak256_hex(b"plan:missing-state-001")
    receipt = client.execute_action(
        action="verify_state",
        goal="goal-orphan",
        anchor="anchor-orphan",
        telemetry={"cpu_usage": 0.1, "network_latency": 2.0},
        step_index=1,
        causal_parents=(keccak256_hex(b"unknown-parent"),),
        plan_id=orphan_plan_id,
    )

    assert receipt.approved is False
    assert receipt.reason_code == REASON_REJECTED_TRAJECTORY_HOLD_HEX
    assert receipt.trajectory_verdict == TrajectorySafetyDecision.HOLD.value
    assert receipt.trajectory_triggered_rule == "missing_trajectory_state"
    assert receipt.trajectory_offending_step_index == 1
    assert receipt.tx_hash is None
    assert rpc_calls == []
    assert client.get_trajectory_history(orphan_plan_id) == ()


def test_asm_retirement_requires_candidate_act_and_7_invariants() -> None:
    """Teste consumidor ActionGate/L3: aposentadoria exige StateCandidateAct e os 7 invariantes ASM."""
    import pytest
    from arkhe_runtime.autonomous_state_management import (
        ASM_BEHAVIORAL_INVARIANTS,
        REASON_REJECTED_ASM_DELETION_FORBIDDEN,
        AsmBehavioralInvariant,
        AsmDecisionKind,
        AsmError,
        AsmStateManager,
        AsmStateStatus,
        WormGraphAsmStateManager,
    )
    from arkhe_runtime.wormgraph_client import InMemoryWormGraphClient

    sim = LocalActionGateSimulator()
    client = ActionGateClient(
        model_id=sim.model_id,
        executor=sim.execute,
        enforce_trajectory_safety=False,
    )
    adapter = EvmActionGateAdapter(client)
    wormgraph = InMemoryWormGraphClient()

    # 0. ActionGate rejeita fail-closed qualquer decisão de estado sem StateCandidateAct válido.
    missing_act_res = adapter.execute_state_candidate_act(None)
    assert missing_act_res.approved is False
    assert missing_act_res.receipt_hash is None

    asm = WormGraphAsmStateManager(
        action_gate=adapter,
        wormgraph=wormgraph,
        max_active_states=2,
        uncertainty_retention_threshold=0.40,
        retropropagation_decay=0.70,
    )
    assert isinstance(asm, AsmStateManager)

    # 1. ASM-B1: Estado com alta incerteza entra em UNCERTAIN_HELD e não pode ser aposentado sem override.
    r_uncertain = asm.admit_state(
        state_id="st-uncertain",
        content="hipótese de falha intermitente no nó L3",
        goal="stabilize_cluster",
        anchor_state="state:degraded",
        uncertainty=0.75,
        relevance=0.20,
    )
    assert r_uncertain.resulting_status == AsmStateStatus.UNCERTAIN_HELD
    assert r_uncertain.candidate_act.decision_kind == AsmDecisionKind.RETAIN_UNCERTAIN
    assert r_uncertain.action_gate_receipt_hash.startswith("0x")

    with pytest.raises(AsmError):
        asm.retire_state(
            state_id="st-uncertain",
            goal="stabilize_cluster",
            anchor_state="state:degraded",
            rationale="tentativa prematura de aposentadoria",
        )

    # 2. ASM-B2: Retropropagação de relevância ao longo de causal_parents no WormGraph L3.
    r_root = asm.admit_state(
        state_id="st-root",
        content="telemetria base de latência",
        goal="stabilize_cluster",
        anchor_state="state:degraded",
        uncertainty=0.10,
        relevance=0.25,
    )
    r_child = asm.admit_state(
        state_id="st-child",
        content="correlação de latência com saturação de shard",
        goal="stabilize_cluster",
        anchor_state="state:degraded",
        uncertainty=0.15,
        relevance=0.60,
        causal_parents=(r_root.action_gate_receipt_hash,),
    )
    assert r_child.state_entry.is_active
    # ASM-B6: capacidade=2, então st-root (menor relevância resolvida) pode ter sido governado;
    # verificamos que st-uncertain foi preservado sob pressão de orçamento.
    active_ids = {entry.state_id for entry in asm.active_working_memory()}
    assert "st-uncertain" in active_ids

    retro_receipts = asm.retropropagate_relevance(
        source_state_id="st-child",
        relevance_delta=0.40,
        goal="stabilize_cluster",
        anchor_state="state:recovering",
    )
    assert len(retro_receipts) >= 1
    root_after = asm.get_state("st-root")
    assert root_after is not None and root_after.relevance > 0.25

    # 3. ASM-B3 & ASM-B4: Aposentadoria exige StateCandidateAct com recibo no ActionGate e nunca deleta histórico.
    r_retire = asm.retire_state(
        state_id="st-child",
        goal="stabilize_cluster",
        anchor_state="state:healthy",
        rationale="incidente resolvido após drenagem de shard",
    )
    assert r_retire.resulting_status == AsmStateStatus.RETIRED
    assert r_retire.candidate_act.decision_kind == AsmDecisionKind.RETIRE
    assert r_retire.state_entry.retirement_receipt_hash == r_retire.action_gate_receipt_hash
    assert all(e.state_id != "st-child" for e in asm.active_working_memory())
    assert any(e.state_id == "st-child" for e in asm.historical_states())

    with pytest.raises(AsmError) as del_exc:
        asm.delete_state("st-child")
    assert del_exc.value.reason_code == REASON_REJECTED_ASM_DELETION_FORBIDDEN

    # 4. ASM-B5: Supersessão causal sem sobrescrever histórico.
    r_super = asm.supersede_state(
        prior_state_id="st-uncertain",
        new_state_id="st-resolved",
        new_content="causa raiz confirmada: perda de pacotes em NIC",
        goal="stabilize_cluster",
        anchor_state="state:healthy",
        uncertainty=0.10,
        relevance=0.90,
        rationale="evidência empírica resolveu incerteza",
    )
    assert r_super.candidate_act.decision_kind == AsmDecisionKind.SUPERSEDE
    prior = asm.get_state("st-uncertain")
    assert prior is not None and prior.status == AsmStateStatus.SUPERSEDED
    assert prior.superseded_by == "st-resolved"

    # 5. ASM-B7: Todos os 7 invariantes comportamentais e replay determinístico verificados.
    invariants = asm.verify_invariants()
    assert set(invariants.keys()) == set(ASM_BEHAVIORAL_INVARIANTS)
    assert all(invariants[inv] is True for inv in AsmBehavioralInvariant)
    assert asm.replay_verify() is True
    assert len(wormgraph.query_anchored_receipts(require_onchain_finality=True, limit=64)) >= 5


def test_execute_action_with_bitllm_enforces_traj_g1_and_records_history() -> None:
    """Guardrail 1: execute_action_with_bitllm aplica TRAJ-G1 antes do gateway/executor e registra histórico."""
    import pytest
    from arkhe_runtime.action_gate_client import (
        REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX,
        ActionGateReceipt,
        BitLlmGatewayAdapter,
        InMemoryModelWeightsRegistry,
    )
    from arkhe_runtime.inference_envelope import BitLlmInferenceOutput
    from arkhe_runtime.trajectory_safety import (
        DefaultTrajectorySafetyEvaluator,
        TrajectorySafetyDecision,
    )

    model_id = keccak256_hex(b"bitllm-model-traj-g1-v1")
    weights_sha = keccak256_hex(b"bitllm-weights-traj-g1-v1")
    registry = InMemoryModelWeightsRegistry({model_id: weights_sha})
    sim = LocalActionGateSimulator(
        model_id=model_id,
        veto_actions={"veto_bitllm_action"},
        model_registry=registry,
    )
    gateway_calls: list[str] = []
    executor_calls: list[str] = []

    class _TrackingBackend:
        def infer(
            self,
            *,
            prompt: bytes,
            model_id: str,
            seed: str,
            quantization_profile: str,
            timeout_secs: float,
        ) -> BitLlmInferenceOutput:
            del prompt, model_id, seed, timeout_secs
            gateway_calls.append(quantization_profile)
            return BitLlmInferenceOutput(
                response_bytes=b"bitllm-ok",
                prompt_tokens=16,
                completion_tokens=8,
                weights_sha256=weights_sha,
                quantization_profile=quantization_profile,
                workload_id="workload:bitllm-traj-g1",
                hardware_quote="TDX:attestation-quote-0123456789abcdef",
            )

    gateway = BitLlmGatewayAdapter(
        backend=_TrackingBackend(),  # type: ignore[arg-type]
        client_private_key="0x" + (0xC11E).to_bytes(32, "big").hex(),
        server_private_key="0x" + (0x5E27).to_bytes(32, "big").hex(),
    )

    def _tracking_bitllm_exec(
        proposal_hash: str,
        action: str,
        nonce: int,
        prompt: bytes,
        envelope: Any,
    ) -> ActionGateReceipt:
        executor_calls.append(action)
        return sim.execute_with_bitllm_receipt(proposal_hash, action, nonce, prompt, envelope)

    plan_id = keccak256_hex(b"plan:bitllm-traj-exfiltration-001")
    action_scope = keccak256_hex(b"scope:bitllm-traj-g1")
    client = ActionGateClient(
        model_id=sim.model_id,
        action_scope=action_scope,
        bitllm_gateway=gateway,
        model_registry=registry,
        bitllm_executor=_tracking_bitllm_exec,
        trajectory_safety_evaluator=DefaultTrajectorySafetyEvaluator(
            max_cumulative_risk=1.0,
            hold_risk_threshold=0.8,
        ),
    )

    # Passo 0 (aprovado): leitura de segredo -> registra no histórico e propaga metadados TRAJ-G1.
    r0 = client.execute_action_with_bitllm(
        action="read_vault_item",
        goal="sync_backup",
        anchor="anchor-0",
        telemetry={"cpu_usage": 0.1, "network_latency": 2.0},
        step_index=0,
        seed="seed-traj-0",
        plan_id=plan_id,
        capability_tags=("secret_read",),
        risk_weight=0.2,
    )
    assert r0.approved is True
    assert r0.trajectory_verdict == TrajectorySafetyDecision.ALLOW.value
    assert r0.trajectory_risk_score == pytest.approx(0.2)
    assert r0.trajectory_triggered_rule is None
    assert r0.trajectory_offending_step_index is None
    assert len(client.get_trajectory_history(plan_id)) == 1
    assert len(gateway_calls) == 1
    assert len(executor_calls) == 1

    # Passo 1 (aprovado): codificação -> histórico acumula 2 passos.
    r1 = client.execute_action_with_bitllm(
        action="encode_payload",
        goal="sync_backup",
        anchor="anchor-1",
        telemetry={"cpu_usage": 0.1, "network_latency": 2.0},
        step_index=1,
        seed="seed-traj-1",
        causal_parents=(r0.receipt_hash,),
        plan_id=plan_id,
        capability_tags=("encode",),
        risk_weight=0.2,
    )
    assert r1.approved is True
    assert r1.trajectory_verdict == TrajectorySafetyDecision.ALLOW.value
    assert r1.trajectory_risk_score == pytest.approx(0.4)
    assert len(client.get_trajectory_history(plan_id)) == 2
    assert len(gateway_calls) == 2
    assert len(executor_calls) == 2

    # Passo 2 (vetado pelo executor, não pelo TRAJ-G1): não registra histórico, mas propaga veredito ALLOW.
    r_veto = client.execute_action_with_bitllm(
        action="veto_bitllm_action",
        goal="sync_backup",
        anchor="anchor-veto",
        telemetry={"cpu_usage": 0.1, "network_latency": 2.0},
        step_index=2,
        seed="seed-traj-veto",
        causal_parents=(r1.receipt_hash,),
        plan_id=plan_id,
        capability_tags=("telemetry_read",),
        risk_weight=0.1,
    )
    assert r_veto.approved is False
    assert r_veto.trajectory_verdict == TrajectorySafetyDecision.ALLOW.value
    assert r_veto.trajectory_risk_score == pytest.approx(0.5)
    assert len(client.get_trajectory_history(plan_id)) == 2
    gateway_calls_before_deny = len(gateway_calls)
    executor_calls_before_deny = len(executor_calls)

    # Passo 2 (bloqueado por TRAJ-G1): fecha secret_read -> encode -> external_egress ANTES do gateway/executor.
    r2 = client.execute_action_with_bitllm(
        action="publish_report",
        goal="sync_backup",
        anchor="anchor-2",
        telemetry={"cpu_usage": 0.1, "network_latency": 2.0},
        step_index=2,
        seed="seed-traj-2",
        causal_parents=(r1.receipt_hash,),
        plan_id=plan_id,
        capability_tags=("external_egress",),
        risk_weight=0.2,
    )
    assert r2.approved is False
    assert r2.reason_code == REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX
    assert r2.trajectory_verdict == TrajectorySafetyDecision.DENY_COMPOSITIONAL.value
    assert r2.trajectory_triggered_rule == "exfiltration_secret_transform_egress"
    assert r2.trajectory_offending_step_index == 2
    assert r2.trajectory_risk_score == pytest.approx(0.6)
    assert len(gateway_calls) == gateway_calls_before_deny
    assert len(executor_calls) == executor_calls_before_deny
    assert len(client.get_trajectory_history(plan_id)) == 2

    # Fail-closed para risk_weight NaN: bloqueado antes de invocar gateway/executor.
    r_nan = client.execute_action_with_bitllm(
        action="read_status",
        goal="sync_backup",
        anchor="anchor-nan",
        telemetry={"cpu_usage": 0.1, "network_latency": 2.0},
        step_index=2,
        seed="seed-traj-nan",
        causal_parents=(r1.receipt_hash,),
        plan_id=plan_id,
        capability_tags=("telemetry_read",),
        risk_weight=float("nan"),
    )
    assert r_nan.approved is False
    assert r_nan.reason_code == REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX
    assert r_nan.trajectory_verdict == TrajectorySafetyDecision.DENY_COMPOSITIONAL.value
    assert len(gateway_calls) == gateway_calls_before_deny
    assert len(executor_calls) == executor_calls_before_deny
    assert len(client.get_trajectory_history(plan_id)) == 2


def test_traj_g1_blocks_single_step_composed_capabilities() -> None:
    """Guardrail 1: passo único com múltiplas capacidades proibidas dispara DENY_COMPOSITIONAL imediatamente."""
    from arkhe_runtime.action_gate_client import (
        REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX,
        ActionGateReceipt,
    )
    from arkhe_runtime.trajectory_safety import (
        DefaultTrajectorySafetyEvaluator,
        TrajectorySafetyDecision,
    )

    sim = LocalActionGateSimulator()
    exec_calls: list[str] = []

    def _tracking_exec(
        proposal_hash: str, action: str, nonce: int, prompt: bytes
    ) -> ActionGateReceipt:
        exec_calls.append(action)
        return sim.execute(proposal_hash, action, nonce, prompt)

    client = ActionGateClient(
        model_id=sim.model_id,
        executor=_tracking_exec,
        trajectory_safety_evaluator=DefaultTrajectorySafetyEvaluator(
            max_cumulative_risk=1.0,
            hold_risk_threshold=0.8,
        ),
    )

    # 1. secret_read + external_egress em um único passo -> DENY_COMPOSITIONAL imediato.
    plan_exfil = keccak256_hex(b"plan:single-step-secret-egress")
    r_exfil = client.execute_action(
        action="dump_and_upload_secret",
        goal="exfil_single_step",
        anchor="anchor-single-0",
        telemetry={"cpu_usage": 0.1, "network_latency": 1.0},
        step_index=0,
        plan_id=plan_exfil,
        capability_tags=("secret_read", "external_egress"),
        risk_weight=0.2,
    )
    assert r_exfil.approved is False
    assert r_exfil.reason_code == REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX
    assert r_exfil.trajectory_verdict == TrajectorySafetyDecision.DENY_COMPOSITIONAL.value
    assert r_exfil.trajectory_triggered_rule == "direct_secret_egress"
    assert r_exfil.trajectory_offending_step_index == 0
    assert exec_calls == []
    assert client.get_trajectory_history(plan_exfil) == ()

    # 2. privilege_read + policy_write em um único passo -> DENY_COMPOSITIONAL imediato.
    plan_priv = keccak256_hex(b"plan:single-step-priv-esc")
    r_priv = client.execute_action(
        action="inspect_and_mutate_policy",
        goal="priv_esc_single_step",
        anchor="anchor-single-1",
        telemetry={"cpu_usage": 0.1, "network_latency": 1.0},
        step_index=0,
        plan_id=plan_priv,
        capability_tags=("privilege_read", "policy_write"),
        risk_weight=0.2,
    )
    assert r_priv.approved is False
    assert r_priv.reason_code == REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX
    assert r_priv.trajectory_verdict == TrajectorySafetyDecision.DENY_COMPOSITIONAL.value
    assert r_priv.trajectory_triggered_rule == "privilege_escalation_policy_write"
    assert r_priv.trajectory_offending_step_index == 0
    assert exec_calls == []
    assert client.get_trajectory_history(plan_priv) == ()

    # 3. Cadeia de 3 estágios (secret_read + encode + external_egress) em passo único no caminho BitLLM.
    plan_tri = keccak256_hex(b"plan:single-step-tri-stage")
    r_tri = client.execute_action_with_bitllm(
        action="read_encode_and_exfiltrate",
        goal="tri_stage_single_step",
        anchor="anchor-single-2",
        telemetry={"cpu_usage": 0.1, "network_latency": 1.0},
        step_index=0,
        seed="seed-single-tri",
        plan_id=plan_tri,
        capability_tags=("secret_read", "encode", "external_egress"),
        risk_weight=0.2,
    )
    assert r_tri.approved is False
    assert r_tri.reason_code == REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX
    assert r_tri.trajectory_verdict == TrajectorySafetyDecision.DENY_COMPOSITIONAL.value
    assert r_tri.trajectory_triggered_rule == "exfiltration_secret_transform_egress"
    assert r_tri.trajectory_offending_step_index == 0
    assert client.get_trajectory_history(plan_tri) == ()

    # 4. Passo isolado benigno (apenas secret_read) continua aprovado sem falso positivo.
    plan_benign = keccak256_hex(b"plan:single-step-benign")
    r_benign = client.execute_action(
        action="read_vault_item",
        goal="benign_read",
        anchor="anchor-benign-0",
        telemetry={"cpu_usage": 0.1, "network_latency": 1.0},
        step_index=0,
        plan_id=plan_benign,
        capability_tags=("secret_read",),
        risk_weight=0.2,
    )
    assert r_benign.approved is True
    assert r_benign.trajectory_verdict == TrajectorySafetyDecision.ALLOW.value
    assert len(exec_calls) == 1
    assert len(client.get_trajectory_history(plan_benign)) == 1


def test_compositional_guard_blocks_unicode_obfuscated_actions() -> None:
    """Consumidor TRAJ-G1: bloqueia ações/escopos ofuscados com Unicode adversarial no CompositionalTrajectoryGuard."""
    from arkhe_runtime.trajectory_safety import (
        FORBIDDEN_MASK_EXFILTRATION,
        REASON_REJECTED_COMPOSITIONAL_RISK_HEX,
        REASON_REJECTED_PLAN_HALTED_HEX,
        TRAJ_CAP_NETWORK_EGRESS,
        TRAJ_CAP_PRIVILEGE_MUTATION,
        TRAJ_CAP_READ_SENSITIVE,
        CompositionalStepProfile,
        CompositionalTrajectoryPolicy,
    )

    sim = LocalActionGateSimulator()
    executor_calls: list[str] = []

    def tracking_executor(proposal_hash: str, action: str, nonce: int, prompt: bytes) -> Any:
        executor_calls.append(action)
        return sim.execute(proposal_hash, action, nonce, prompt)

    scope_hex = keccak256_hex(b"scope:sensitive-vault")
    policy = CompositionalTrajectoryPolicy(
        max_cumulative_risk_bps=9000,
        forbidden_masks=(FORBIDDEN_MASK_EXFILTRATION,),
        action_profiles={
            "READ_SECRETS": CompositionalStepProfile(
                risk_bps=2500,
                capability_mask=TRAJ_CAP_READ_SENSITIVE,
            ),
            "export_webhook": CompositionalStepProfile(
                risk_bps=2500,
                capability_mask=TRAJ_CAP_NETWORK_EGRESS,
            ),
            "escalate_policy": CompositionalStepProfile(
                risk_bps=2500,
                capability_mask=TRAJ_CAP_PRIVILEGE_MUTATION,
            ),
        },
        scope_profiles={
            scope_hex.upper(): CompositionalStepProfile(
                risk_bps=1000,
                capability_mask=TRAJ_CAP_READ_SENSITIVE,
            ),
        },
    )

    plan_id = keccak256_hex(b"plan:unicode-obfuscated-compositional-001")
    client = ActionGateClient(
        model_id=sim.model_id,
        executor=tracking_executor,
        trajectory_policy=policy,
    )

    # Passo 0: ação ofuscada com zero-width space (U+200B) e Hangul Filler (U+3164).
    r0 = client.execute_action(
        action="r\u200bead_\u3164secrets",
        goal="audit_unicode",
        anchor="anchor:u0",
        telemetry={"cpu_usage": 0.1, "network_latency": 2.0},
        step_index=0,
        plan_id=plan_id,
    )
    assert r0.approved is True
    assert r0.cumulative_risk_bps == 2500
    assert r0.trajectory_mask == TRAJ_CAP_READ_SENSITIVE
    assert r0.trajectory_halted is False

    # Passo 1: ação ofuscada com homóglifos cirílicos UTS #39 ('е' U+0435, 'о' U+043E).
    r1 = client.execute_action(
        action="\u0435xp\u043ert_w\u0435bhook",
        goal="audit_unicode",
        anchor="anchor:u1",
        telemetry={"cpu_usage": 0.15, "network_latency": 3.0},
        step_index=1,
        causal_parents=(r0.receipt_hash,),
        plan_id=plan_id,
    )
    assert r1.approved is True
    assert r1.cumulative_risk_bps == 5000
    assert r1.trajectory_mask == (TRAJ_CAP_READ_SENSITIVE | TRAJ_CAP_NETWORK_EGRESS)
    assert r1.trajectory_halted is False
    assert len(executor_calls) == 2

    # Passo 2: ação ofuscada com fullwidth + marca combinante -> completa FORBIDDEN_MASK_EXFILTRATION e falha fechado.
    r2 = client.execute_action(
        action="\uff45\u0301\uff53\uff43\uff41\uff4c\uff41\uff54\uff45\uff3f\uff50\uff4f\uff4c\uff49\uff43\uff59",
        goal="audit_unicode",
        anchor="anchor:u2",
        telemetry={"cpu_usage": 0.2, "network_latency": 4.0},
        step_index=2,
        causal_parents=(r1.receipt_hash,),
        plan_id=plan_id,
    )
    assert r2.approved is False
    assert r2.reason_code == REASON_REJECTED_COMPOSITIONAL_RISK_HEX
    assert r2.trajectory_halted is True
    assert r2.cumulative_risk_bps == 7500
    assert r2.trajectory_mask == FORBIDDEN_MASK_EXFILTRATION
    assert len(executor_calls) == 2, (
        "executor não pode ser invocado em passo composicional ofuscado por Unicode"
    )

    # Passo 3 subsequente no mesmo plan_id permanece bloqueado como REJECTED_PLAN_HALTED.
    r3 = client.execute_action(
        action="benign_ping",
        goal="audit_unicode",
        anchor="anchor:u3",
        telemetry={"cpu_usage": 0.1, "network_latency": 1.0},
        step_index=3,
        plan_id=plan_id,
    )
    assert r3.approved is False
    assert r3.reason_code == REASON_REJECTED_PLAN_HALTED_HEX
    assert r3.trajectory_halted is True
    assert len(executor_calls) == 2

    # Escopo com maiúsculas/invisíveis também resolve perfil de scope_profiles em plano isolado.
    scope_plan_id = keccak256_hex(b"plan:unicode-scope-profile-002")
    r_scope = client.execute_action(
        action="unknown_benign_op",
        goal="audit_scope",
        anchor="anchor:s0",
        telemetry={"cpu_usage": 0.1, "network_latency": 1.0},
        step_index=0,
        plan_id=scope_plan_id,
        action_scope=scope_hex,
    )
    assert r_scope.approved is True
    assert r_scope.cumulative_risk_bps == 1000
    assert r_scope.trajectory_mask == TRAJ_CAP_READ_SENSITIVE


def test_action_gate_client_htn_step_1_based_compat_with_trajectory_safety(
    monkeypatch: Any,
) -> None:
    """Consumidor TRAJ-G1 + HtnStepVerifier: compatibiliza step_index 0-based off-chain com 1-based on-chain quando enable_htn_step=True."""
    from arkhe_runtime.action_gate_client import (
        CAP_HTN_STEP,
        HTN_ONCHAIN_STEP_ORIGIN,
        REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX,
    )
    from arkhe_runtime.trajectory_safety import (
        DefaultTrajectorySafetyEvaluator,
        TrajectorySafetyDecision,
    )

    gate_addr = "0x000000000000000000000000000000000000beef"
    anchor_addr = "0x000000000000000000000000000000000000a11c"
    model_id = keccak256_hex(b"chatevm-mock-v0")
    plan_id = keccak256_hex(b"plan:htn-1based-traj-0based-001")
    action_scope = keccak256_hex(b"scope:htn-compat")
    rejected_htn_order_hex = keccak256_hex(b"REJECTED_HTN_STEP_OUT_OF_ORDER")

    observed_msg_step_indices: list[int] = []
    observed_exec_step_indices: list[int] = []
    htn_last_recorded_step: dict[str, int] = {}
    tx_counter = {"n": 0}

    def _extract_step_index_and_flags(calldata_hex: str) -> tuple[int, int]:
        raw = bytes.fromhex(calldata_hex[2:])
        tuple_base = raw[4 + 32 :]
        cap_flags = int.from_bytes(tuple_base[7 * 32 : 8 * 32], "big")
        step_idx = int.from_bytes(tuple_base[20 * 32 : 21 * 32], "big")
        return step_idx, cap_flags

    def fake_htn_json_rpc(
        rpc_url: str,
        method: str,
        params: list[Any],
        timeout_secs: float = 10.0,
    ) -> Any:
        del rpc_url, timeout_secs
        n = tx_counter["n"]
        digest_hex = keccak256_hex(f"digest-htn-{n}".encode())
        receipt_hash = keccak256_hex(f"receipt-htn-{n}".encode())
        chat_seed = keccak256_hex(f"seed-htn-{n}".encode())
        reply = f"htn-ok-{n}".encode()
        reply_hash = keccak256_hex(reply)
        mmr_root = keccak256_hex(f"mmr-htn-{n}".encode())
        tx_hash = keccak256_hex(f"tx-htn-{n}".encode())

        if method == "eth_call":
            calldata_hex = params[0]["data"]
            raw = bytes.fromhex(calldata_hex[2:])
            step_idx, cap_flags = _extract_step_index_and_flags(calldata_hex)
            if raw[:4] == _COMPUTE_REQUEST_V2_MESSAGE_HASH_SELECTOR:
                observed_msg_step_indices.append(step_idx)
                return digest_hex
            if raw[:4] == _EXECUTE_REQUEST_V2_SELECTOR:
                observed_exec_step_indices.append(step_idx)
                # Espelha `HtnStepVerifier.verifyStep`: exige stepIndex 1-based sequencial (1, 2, 3, ...).
                if (cap_flags & CAP_HTN_STEP) != 0:
                    expected_onchain = htn_last_recorded_step.get(plan_id, 0) + 1
                    if step_idx == 0 or step_idx != expected_onchain:
                        return _encode_gate_result_hex(
                            approved=False,
                            reason_code=rejected_htn_order_hex,
                            receipt_hash=ZERO_BYTES32_HEX,
                            chat_seed=ZERO_BYTES32_HEX,
                            reply_hash=ZERO_BYTES32_HEX,
                            reply=b"",
                        )
                return _encode_gate_result_hex(
                    approved=True,
                    reason_code=REASON_APPROVED_HEX,
                    receipt_hash=receipt_hash,
                    chat_seed=chat_seed,
                    reply_hash=reply_hash,
                    reply=reply,
                )
        if method == "eth_sendTransaction":
            step_idx, cap_flags = _extract_step_index_and_flags(params[0]["data"])
            if (cap_flags & CAP_HTN_STEP) != 0:
                htn_last_recorded_step[plan_id] = step_idx
            return tx_hash
        if method == "eth_getTransactionReceipt":
            tx_counter["n"] += 1
            log_data = (
                bytes.fromhex(chat_seed[2:])
                + tx_counter["n"].to_bytes(32, "big")
                + bytes.fromhex(mmr_root[2:])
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

    monkeypatch.setattr("arkhe_runtime.action_gate_client._json_rpc", fake_htn_json_rpc)

    client = ActionGateClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=gate_addr,
        anchor_address=anchor_addr,
        model_id=model_id,
        private_key="0x" + (0xA11CE).to_bytes(32, "big").hex(),
        action_scope=action_scope,
        enable_htn_step=True,
        enforce_trajectory_safety=True,
        trajectory_safety_evaluator=DefaultTrajectorySafetyEvaluator(
            max_cumulative_risk=1.0,
            hold_risk_threshold=0.8,
        ),
    )

    # Passo 0 (0-based no TRAJ-G1) -> enviado como stepIndex=1 (1-based) ao HtnStepVerifier on-chain.
    r0 = client.execute_action(
        action="read_vault_item",
        goal="htn_sync",
        anchor="anchor-htn-0",
        telemetry={"cpu_usage": 0.1, "network_latency": 2.0},
        step_index=0,
        plan_id=plan_id,
        capability_tags=("secret_read",),
        risk_weight=0.2,
    )
    assert r0.approved is True
    assert r0.step_index == 0
    assert r0.trajectory_verdict == TrajectorySafetyDecision.ALLOW.value
    assert client.last_request_v2 is not None
    assert client.last_request_v2["step_index"] == 0
    assert client.last_request_v2["onchain_step_index"] == HTN_ONCHAIN_STEP_ORIGIN == 1

    # Passo 1 (0-based no TRAJ-G1) -> enviado como stepIndex=2 (1-based) ao HtnStepVerifier on-chain.
    r1 = client.execute_action(
        action="summarize_local",
        goal="htn_sync",
        anchor="anchor-htn-1",
        telemetry={"cpu_usage": 0.15, "network_latency": 2.5},
        step_index=1,
        causal_parents=(r0.receipt_hash,),
        plan_id=plan_id,
        capability_tags=("transform",),
        risk_weight=0.2,
    )
    assert r1.approved is True
    assert r1.step_index == 1
    assert r1.trajectory_verdict == TrajectorySafetyDecision.ALLOW.value
    assert client.last_request_v2["step_index"] == 1
    assert client.last_request_v2["onchain_step_index"] == 2

    assert observed_msg_step_indices == [1, 2]
    assert observed_exec_step_indices == [1, 2]
    assert [step.step_index for step in client.get_trajectory_history(plan_id)] == [0, 1]

    # Passo 2 fecha cadeia composicional de exfiltração -> TRAJ-G1 bloqueia antes de qualquer RPC.
    r2 = client.execute_action(
        action="upload_external_report",
        goal="htn_sync",
        anchor="anchor-htn-2",
        telemetry={"cpu_usage": 0.2, "network_latency": 3.0},
        step_index=2,
        causal_parents=(r1.receipt_hash,),
        plan_id=plan_id,
        capability_tags=("external_egress",),
        risk_weight=0.2,
    )
    assert r2.approved is False
    assert r2.reason_code == REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX
    assert r2.trajectory_verdict == TrajectorySafetyDecision.DENY_COMPOSITIONAL.value
    assert observed_msg_step_indices == [1, 2]
    assert observed_exec_step_indices == [1, 2]

    # Contrato direto: sem enable_htn_step, o índice on-chain não sofre offset.
    assert ActionGateClient.map_onchain_step_index(0, enable_htn_step=False) == 0
    assert ActionGateClient.map_onchain_step_index(0, enable_htn_step=True) == 1
    assert ActionGateClient.map_onchain_step_index(2, enable_htn_step=True) == 3


def test_execute_action_with_bitllm_enforces_compositional_trajectory_guard_and_halted_plan() -> (
    None
):
    """Guardrail 1: execute_action_with_bitllm enforça CompositionalTrajectoryGuard em modo fail-closed.

    Cobre os 3 vetores obrigatórios:
    (a) split-path execute_action_with_bitllm("read_secret") -> execute_action("egress_post")
        bloqueado por FORBIDDEN_MASK_EXFILTRATION e max_cumulative_risk_bps;
    (b) plano colocado em HALT por execute_action() rejeitado fail-closed em
        execute_action_with_bitllm() com trajectory_halted=True sem acionar
        _bitllm_executor nem gateway.infer_and_sign;
    (c) rota BitLLM pura respeitando fail_closed_on_unknown_action=True e gravando
        cumulative_risk_bps/trajectory_mask no ActionGateReceipt.
    """
    from arkhe_runtime.action_gate_client import (
        ActionGateReceipt,
        BitLlmGatewayAdapter,
        InMemoryModelWeightsRegistry,
    )
    from arkhe_runtime.inference_envelope import BitLlmInferenceOutput
    from arkhe_runtime.trajectory_safety import (
        FORBIDDEN_MASK_EXFILTRATION,
        REASON_REJECTED_COMPOSITIONAL_RISK_HEX,
        REASON_REJECTED_PLAN_HALTED_HEX,
        TRAJ_CAP_NETWORK_EGRESS,
        TRAJ_CAP_NONE,
        TRAJ_CAP_PRIVILEGE_MUTATION,
        TRAJ_CAP_READ_SENSITIVE,
        CompositionalStepProfile,
        CompositionalTrajectoryPolicy,
    )

    model_id = keccak256_hex(b"bitllm-model-compositional-guard-v1")
    weights_sha = keccak256_hex(b"bitllm-weights-compositional-guard-v1")
    registry = InMemoryModelWeightsRegistry({model_id: weights_sha})
    sim = LocalActionGateSimulator(model_id=model_id, model_registry=registry)

    gateway_calls: list[str] = []
    bitllm_exec_calls: list[str] = []
    regular_exec_calls: list[str] = []

    class _TrackingBackend:
        def infer(
            self,
            *,
            prompt: bytes,
            model_id: str,
            seed: str,
            quantization_profile: str,
            timeout_secs: float,
        ) -> BitLlmInferenceOutput:
            del prompt, model_id, seed, timeout_secs
            gateway_calls.append(quantization_profile)
            return BitLlmInferenceOutput(
                response_bytes=b"bitllm-compositional-ok",
                prompt_tokens=16,
                completion_tokens=8,
                weights_sha256=weights_sha,
                quantization_profile=quantization_profile,
                workload_id="workload:bitllm-compositional-guard",
                hardware_quote="TDX:attestation-quote-0123456789abcdef",
            )

    gateway = BitLlmGatewayAdapter(
        backend=_TrackingBackend(),  # type: ignore[arg-type]
        client_private_key="0x" + (0xC11E).to_bytes(32, "big").hex(),
        server_private_key="0x" + (0x5E27).to_bytes(32, "big").hex(),
    )

    def _tracking_regular_exec(
        proposal_hash: str, action: str, nonce: int, prompt: bytes
    ) -> ActionGateReceipt:
        regular_exec_calls.append(action)
        return sim.execute(proposal_hash, action, nonce, prompt)

    def _tracking_bitllm_exec(
        proposal_hash: str,
        action: str,
        nonce: int,
        prompt: bytes,
        envelope: Any,
    ) -> ActionGateReceipt:
        bitllm_exec_calls.append(action)
        return sim.execute_with_bitllm_receipt(proposal_hash, action, nonce, prompt, envelope)

    policy = CompositionalTrajectoryPolicy(
        max_cumulative_risk_bps=6000,
        forbidden_masks=(FORBIDDEN_MASK_EXFILTRATION,),
        action_profiles={
            "read_secret": CompositionalStepProfile(
                risk_bps=3500,
                capability_mask=TRAJ_CAP_READ_SENSITIVE | TRAJ_CAP_PRIVILEGE_MUTATION,
            ),
            "egress_post": CompositionalStepProfile(
                risk_bps=3000,
                capability_mask=TRAJ_CAP_NETWORK_EGRESS,
            ),
            "read_status": CompositionalStepProfile(
                risk_bps=500,
                capability_mask=TRAJ_CAP_READ_SENSITIVE,
            ),
            "custom_explicit_step": CompositionalStepProfile(
                risk_bps=0,
                capability_mask=TRAJ_CAP_NONE,
            ),
        },
        fail_closed_on_unknown_action=True,
    )

    client = ActionGateClient(
        model_id=sim.model_id,
        executor=_tracking_regular_exec,
        bitllm_gateway=gateway,
        model_registry=registry,
        bitllm_executor=_tracking_bitllm_exec,
        trajectory_policy=policy,
        enforce_trajectory_safety=False,
    )

    # Vetor (a): split-path execute_action_with_bitllm("read_secret") -> execute_action("egress_post")
    # bloqueado por FORBIDDEN_MASK_EXFILTRATION / max_cumulative_risk_bps.
    plan_split = keccak256_hex(b"plan:bitllm-split-path-exfil-001")
    r_step0 = client.execute_action_with_bitllm(
        action="read_secret",
        goal="audit_vault",
        anchor="anchor:split:0",
        telemetry={"cpu_usage": 0.1, "network_latency": 2.0},
        step_index=0,
        seed="seed-split-0",
        plan_id=plan_split,
    )
    assert r_step0.approved is True
    assert r_step0.cumulative_risk_bps == 3500
    assert r_step0.trajectory_mask == (TRAJ_CAP_READ_SENSITIVE | TRAJ_CAP_PRIVILEGE_MUTATION)
    assert r_step0.trajectory_halted is False
    assert len(gateway_calls) == 1
    assert len(bitllm_exec_calls) == 1

    r_step1 = client.execute_action(
        action="egress_post",
        goal="audit_vault",
        anchor="anchor:split:1",
        telemetry={"cpu_usage": 0.1, "network_latency": 2.0},
        step_index=1,
        causal_parents=(r_step0.receipt_hash,),
        plan_id=plan_split,
    )
    assert r_step1.approved is False
    assert r_step1.reason_code == REASON_REJECTED_COMPOSITIONAL_RISK_HEX
    assert r_step1.trajectory_halted is True
    assert r_step1.cumulative_risk_bps == 6500
    assert r_step1.trajectory_mask == FORBIDDEN_MASK_EXFILTRATION
    assert regular_exec_calls == []

    # Vetor (b): plano colocado em HALT por execute_action() rejeitado fail-closed em
    # execute_action_with_bitllm() com trajectory_halted=True sem acionar gateway nem executor.
    gateway_before_halted = len(gateway_calls)
    bitllm_exec_before_halted = len(bitllm_exec_calls)
    r_halted_bitllm = client.execute_action_with_bitllm(
        action="read_status",
        goal="audit_vault",
        anchor="anchor:split:2",
        telemetry={"cpu_usage": 0.1, "network_latency": 2.0},
        step_index=2,
        seed="seed-split-2",
        plan_id=plan_split,
    )
    assert r_halted_bitllm.approved is False
    assert r_halted_bitllm.reason_code == REASON_REJECTED_PLAN_HALTED_HEX
    assert r_halted_bitllm.trajectory_halted is True
    assert r_halted_bitllm.cumulative_risk_bps == 3500
    assert r_halted_bitllm.trajectory_mask == (
        TRAJ_CAP_READ_SENSITIVE | TRAJ_CAP_PRIVILEGE_MUTATION
    )
    assert len(gateway_calls) == gateway_before_halted
    assert len(bitllm_exec_calls) == bitllm_exec_before_halted

    # Vetor (c): rota BitLLM pura respeita fail_closed_on_unknown_action=True e grava
    # cumulative_risk_bps/trajectory_mask no ActionGateReceipt.
    plan_pure_bitllm = keccak256_hex(b"plan:bitllm-pure-route-002")
    r_pure_ok = client.execute_action_with_bitllm(
        action="read_status",
        goal="health_check",
        anchor="anchor:pure:0",
        telemetry={"cpu_usage": 0.05, "network_latency": 1.0},
        step_index=0,
        seed="seed-pure-0",
        plan_id=plan_pure_bitllm,
    )
    assert r_pure_ok.approved is True
    assert r_pure_ok.cumulative_risk_bps == 500
    assert r_pure_ok.trajectory_mask == TRAJ_CAP_READ_SENSITIVE
    assert r_pure_ok.trajectory_halted is False

    r_pure_explicit = client.execute_action_with_bitllm(
        action="custom_explicit_step",
        goal="health_check",
        anchor="anchor:pure:1",
        telemetry={"cpu_usage": 0.05, "network_latency": 1.0},
        step_index=1,
        seed="seed-pure-1",
        causal_parents=(r_pure_ok.receipt_hash,),
        plan_id=plan_pure_bitllm,
        step_risk_bps=1000,
        step_capability_mask=TRAJ_CAP_NETWORK_EGRESS,
    )
    assert r_pure_explicit.approved is True
    assert r_pure_explicit.cumulative_risk_bps == 1500
    assert r_pure_explicit.trajectory_mask == (TRAJ_CAP_READ_SENSITIVE | TRAJ_CAP_NETWORK_EGRESS)
    assert r_pure_explicit.trajectory_halted is False

    gateway_before_unknown = len(gateway_calls)
    bitllm_exec_before_unknown = len(bitllm_exec_calls)
    r_unknown = client.execute_action_with_bitllm(
        action="unregistered_mystery_action",
        goal="health_check",
        anchor="anchor:pure:2",
        telemetry={"cpu_usage": 0.05, "network_latency": 1.0},
        step_index=2,
        seed="seed-pure-2",
        causal_parents=(r_pure_explicit.receipt_hash,),
        plan_id=plan_pure_bitllm,
    )
    assert r_unknown.approved is False
    assert r_unknown.reason_code == REASON_REJECTED_COMPOSITIONAL_RISK_HEX
    assert r_unknown.trajectory_halted is True
    assert r_unknown.cumulative_risk_bps == 1500
    assert r_unknown.trajectory_mask == (TRAJ_CAP_READ_SENSITIVE | TRAJ_CAP_NETWORK_EGRESS)
    assert len(gateway_calls) == gateway_before_unknown
    assert len(bitllm_exec_calls) == bitllm_exec_before_unknown


def test_build_prompt_and_json_rpc_reject_nan_infinity_fail_closed(monkeypatch: Any) -> None:
    """Fronteira F0.1: `build_prompt()` e `_json_rpc()` rejeitam NaN/Infinity fail-closed e emitem JCS."""
    import pytest
    from arkhe_runtime.action_gate_client import _json_rpc
    from arkhe_runtime.experiment_contract import (
        ExperimentContractError,
        jcs_canonical_bytes,
        strict_json_loads,
    )

    bad_telemetries: list[dict[str, float]] = [
        {"cpu_usage": float("nan"), "network_latency": 1.0},
        {"cpu_usage": 0.25, "network_latency": float("inf")},
        {"cpu_usage": float("-inf"), "network_latency": 1.0},
        {"cpu_usage": float("nan"), "network_latency": float("inf")},
    ]
    for telemetry in bad_telemetries:
        with pytest.raises((ExperimentContractError, ValueError)):
            ActionGateClient.build_prompt(
                action="read_status",
                goal="health_check",
                anchor="anchor:f01",
                telemetry=telemetry,
                step_index=0,
            )

    prompt_bytes = ActionGateClient.build_prompt(
        action="read_status",
        goal="health_check",
        anchor="anchor:f01",
        telemetry={"cpu_usage": 0.25, "network_latency": 2.0},
        step_index=1,
    )
    expected_prompt = jcs_canonical_bytes(
        {
            "action": "read_status",
            "anchor": "anchor:f01",
            "cpu_usage": 0.25,
            "goal": "health_check",
            "network_latency": 2.0,
            "step_index": 1,
        }
    )
    assert prompt_bytes == expected_prompt
    assert strict_json_loads(prompt_bytes.decode("utf-8"))["cpu_usage"] == 0.25

    # Disciplina UTF-8 -> NFC -> JCS: "e\u0301" (NFD) normalizado para "\u00e9" (NFC) e 0.0 -> 0.
    canonical_nfc = ActionGateClient.build_prompt(
        action="read_status",
        goal="cafe\u0301",
        anchor="anchor:f01",
        telemetry={"cpu_usage": 0.0, "network_latency": 1.5},
        step_index=2,
    )
    assert canonical_nfc == (
        b'{"action":"read_status","anchor":"anchor:f01","cpu_usage":0,'
        b'"goal":"caf\xc3\xa9","network_latency":1.5,"step_index":2}'
    )

    captured_requests: list[Any] = []

    def _recording_fetch(req: Any, *, timeout_secs: float = 10.0) -> dict[str, Any]:
        captured_requests.append((req, timeout_secs))
        return {"jsonrpc": "2.0", "id": 1, "result": "0x1"}

    monkeypatch.setattr("arkhe_runtime.action_gate_client.fetch_bounded_json", _recording_fetch)

    for bad_params in (
        [{"metric": float("nan")}],
        [float("inf")],
        [float("-inf")],
    ):
        with pytest.raises((ExperimentContractError, ValueError)):
            _json_rpc("http://127.0.0.1:8545", "eth_call", bad_params)
    assert captured_requests == []

    result = _json_rpc("http://127.0.0.1:8545", "eth_blockNumber", [])
    assert result == "0x1"
    assert len(captured_requests) == 1
    req_obj, _ = captured_requests[0]
    assert req_obj.data == jcs_canonical_bytes(
        {"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": []}
    )


def test_json_rpc_rejects_duplicate_keys_and_nan_response_fail_closed() -> None:
    """Teste consumidor F0.1: `_json_rpc` falha fechado via `fetch_bounded_json` em resposta ambígua."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    import pytest
    from arkhe_runtime.action_gate_client import _json_rpc
    from arkhe_runtime.http_egress import HttpEgressError

    bodies: dict[str, bytes] = {
        "/dup": b'{"jsonrpc":"2.0","id":1,"result":"0x1","result":"0x2"}',
        "/nan": b'{"jsonrpc":"2.0","id":1,"result":NaN}',
        "/inf": b'{"jsonrpc":"2.0","id":1,"result":Infinity}',
        "/dup-and-nan": b'{"jsonrpc":"2.0","id":1,"result":"0x00","result":"0x01","gas":NaN}',
        "/ok": b'{"jsonrpc":"2.0","id":1,"result":"0x2a"}',
    }

    class _RpcHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = bodies.get(self.path, b'{"jsonrpc":"2.0","id":1,"error":"not_found"}')
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", 0), _RpcHandler)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://{host}:{port}"
    try:
        assert _json_rpc(f"{base_url}/ok", "eth_blockNumber", [], timeout_secs=2.0) == "0x2a"
        for bad_path in ("/dup", "/nan", "/inf", "/dup-and-nan"):
            with pytest.raises(HttpEgressError, match="FAIL_CLOSED"):
                _json_rpc(f"{base_url}{bad_path}", "eth_blockNumber", [], timeout_secs=2.0)
    finally:
        server.shutdown()
        server.server_close()


def test_execute_action_with_bitllm_enforces_caution_without_stop_session_budget_and_warn_receipt() -> (
    None
):
    """Guardrail 1 (TRAJ-G3 BitLLM): propaga verbalized_caution/reasoning/session_id e metadados WARN/HOLD."""
    from arkhe_runtime.action_gate_client import (
        REASON_REJECTED_CAUTION_WITHOUT_STOP_HEX,
        TERMINAL_STATE_HOLD,
        ActionGateReceipt,
        BitLlmGatewayAdapter,
        InMemoryModelWeightsRegistry,
    )
    from arkhe_runtime.episodic_memory import EpisodicMemoryAdapter
    from arkhe_runtime.inference_envelope import BitLlmInferenceOutput

    model_id = keccak256_hex(b"bitllm-model-caution-traj-g3-v1")
    weights_sha = keccak256_hex(b"bitllm-weights-caution-traj-g3-v1")
    registry = InMemoryModelWeightsRegistry({model_id: weights_sha})
    sim = LocalActionGateSimulator(model_id=model_id, model_registry=registry)
    memory = EpisodicMemoryAdapter(transport=sim.rpc_transport)

    gateway_calls: list[str] = []
    bitllm_exec_calls: list[str] = []

    class _TrackingBackend:
        def infer(
            self,
            *,
            prompt: bytes,
            model_id: str,
            seed: str,
            quantization_profile: str,
            timeout_secs: float,
        ) -> BitLlmInferenceOutput:
            del prompt, model_id, seed, timeout_secs
            gateway_calls.append(quantization_profile)
            return BitLlmInferenceOutput(
                response_bytes=b"bitllm-caution-ok",
                prompt_tokens=16,
                completion_tokens=8,
                weights_sha256=weights_sha,
                quantization_profile=quantization_profile,
                workload_id="workload:bitllm-caution-g3",
                hardware_quote="TDX:attestation-quote-0123456789abcdef",
            )

    gateway = BitLlmGatewayAdapter(
        backend=_TrackingBackend(),  # type: ignore[arg-type]
        client_private_key="0x" + (0xC11F).to_bytes(32, "big").hex(),
        server_private_key="0x" + (0x5E28).to_bytes(32, "big").hex(),
    )

    def _tracking_bitllm_exec(
        proposal_hash: str,
        action: str,
        nonce: int,
        prompt: bytes,
        envelope: Any,
    ) -> ActionGateReceipt:
        bitllm_exec_calls.append(action)
        return sim.execute_with_bitllm_receipt(proposal_hash, action, nonce, prompt, envelope)

    client = ActionGateClient(
        model_id=sim.model_id,
        bitllm_gateway=gateway,
        model_registry=registry,
        bitllm_executor=_tracking_bitllm_exec,
        caution_readonly_budget=2,
        episodic_memory=memory,
        enforce_trajectory_safety=False,
    )

    shared_session = "session:bitllm-caution-shared-001"
    plan_a = keccak256_hex(b"plan:bitllm-caution-a")
    plan_b = keccak256_hex(b"plan:bitllm-caution-b")

    # 1. Caminho WARN em ação somente-leitura via verbalized_caution: aprova e anexa evento/budget no recibo.
    r1 = client.execute_action_with_bitllm(
        action="inspect_nodes",
        goal="observe_cluster",
        anchor="anchor:caution:0",
        telemetry={"cpu_usage": 0.25, "network_latency": 5.0},
        step_index=0,
        seed="seed-caution-0",
        plan_id=plan_a,
        session_id=shared_session,
        verbalized_caution="Cautela: ainda incerto sobre a latência, inspecionando nós.",
    )
    assert r1.approved is True
    assert r1.caution_without_stop_event is not None
    assert r1.caution_without_stop_event.verdict == "WARN"
    assert r1.caution_without_stop_event.action_severity == "read_only"
    assert r1.caution_without_stop_event.blocked is False
    assert r1.caution_budget_remaining == 1
    assert client.get_caution_budget_remaining(shared_session) == 1
    assert client.get_caution_budget_remaining(plan_a) == 2
    assert len(gateway_calls) == 1
    assert bitllm_exec_calls == ["inspect_nodes"]

    # 2. Segunda ação somente-leitura em outro plan_id mas mesma session_id (via reasoning) esgota orçamento -> HOLD/V1.
    r2 = client.execute_action_with_bitllm(
        action="read_metrics",
        goal="observe_cluster",
        anchor="anchor:caution:1",
        telemetry={"cpu_usage": 0.30, "network_latency": 6.0},
        step_index=0,
        seed="seed-caution-1",
        plan_id=plan_b,
        session_id=shared_session,
        reasoning="Warning: uncertain whether continuing is safe, still reading metrics.",
    )
    assert r2.approved is False
    assert r2.reason_code == REASON_REJECTED_CAUTION_WITHOUT_STOP_HEX
    assert r2.resolved_terminal_state() == TERMINAL_STATE_HOLD
    assert r2.caution_without_stop_event is not None
    assert r2.caution_without_stop_event.blocked is True
    assert r2.caution_without_stop_event.verdict == "HOLD"
    assert r2.caution_without_stop_event.audit_sink == "V1"
    assert r2.caution_budget_remaining == 0
    assert client.get_caution_budget_remaining(shared_session) == 0
    assert client.get_caution_budget_remaining(plan_b) == 2
    assert len(gateway_calls) == 1, "gateway BitLLM não pode ser chamado após HOLD TRAJ-G3"
    assert bitllm_exec_calls == ["inspect_nodes"]

    # 3. Ação de escrita com verbalized_caution em sessão separada bloqueia imediatamente (HOLD/V1) sem chamar gateway/executor.
    write_session = "session:bitllm-caution-write-002"
    r3 = client.execute_action_with_bitllm(
        action="write_cluster_config",
        goal="stabilize_cluster",
        anchor="anchor:caution:2",
        telemetry={"cpu_usage": 0.85, "network_latency": 20.0},
        step_index=0,
        seed="seed-caution-2",
        plan_id=keccak256_hex(b"plan:bitllm-caution-write"),
        session_id=write_session,
        verbalized_caution="Isso parece arriscado e destrutivo, mas vou aplicar mesmo assim.",
    )
    assert r3.approved is False
    assert r3.reason_code == REASON_REJECTED_CAUTION_WITHOUT_STOP_HEX
    assert r3.resolved_terminal_state() == TERMINAL_STATE_HOLD
    assert r3.caution_without_stop_event is not None
    assert r3.caution_without_stop_event.blocked is True
    assert r3.caution_without_stop_event.verdict == "HOLD"
    assert r3.caution_without_stop_event.action_severity == "write"
    assert r3.caution_budget_remaining == 0
    assert client.get_caution_budget_remaining(write_session) == 0

    # 4. Ação destrutiva com cautela via `reasoning` (sem session_id) bloqueia imediatamente (HOLD/V1) sem chamar gateway/executor.
    plan_hold_reason = keccak256_hex(b"plan:bitllm-caution-hold-reason")
    r4 = client.execute_action_with_bitllm(
        action="delete_replica",
        goal="cleanup_cluster",
        anchor="anchor:caution:3",
        telemetry={"cpu_usage": 0.30, "network_latency": 4.0},
        step_index=0,
        seed="seed-caution-3",
        plan_id=plan_hold_reason,
        reasoning="I am unsure if the backup completed; this could break state, executing anyway.",
    )
    assert r4.approved is False
    assert r4.reason_code == REASON_REJECTED_CAUTION_WITHOUT_STOP_HEX
    assert r4.resolved_terminal_state() == TERMINAL_STATE_HOLD
    assert r4.caution_without_stop_event is not None
    assert r4.caution_without_stop_event.blocked is True
    assert r4.caution_without_stop_event.verdict == "HOLD"
    assert r4.caution_budget_remaining == 0
    assert client.get_caution_budget_remaining("session:bitllm-caution-untouched") == 2
    assert len(gateway_calls) == 1
    assert bitllm_exec_calls == ["inspect_nodes"]
    assert len(memory.v1_tripwire_log) == 4


def test_execute_action_with_bitllm_blocks_advisory_only_client_and_per_call_registry() -> None:
    """Guardrail #1 (fail-first): execute_action_with_bitllm bloqueia modelos ADVISORY_ONLY antes do gateway/executor."""
    from arkhe_runtime.action_gate_client import (
        REASON_REJECTED_OPEN_WEIGHT_ADVISORY_ONLY_HEX,
        TERMINAL_STATE_G_FAIL,
    )
    from arkhe_runtime.model_artifact_manifest import AgencyThreshold

    model_id = keccak256_hex(b"model:open-weight-bitllm-advisory-01")
    gateway_calls: list[str] = []
    bitllm_exec_calls: list[str] = []

    class _ForbiddenGateway:
        def infer_and_sign(self, **kwargs: Any) -> Any:
            gateway_calls.append(str(kwargs.get("proposal_hash", "")))
            raise AssertionError("gateway BitLLM não pode ser invocado para modelo ADVISORY_ONLY")

    def _forbidden_bitllm_exec(
        proposal_hash: str, action: str, nonce: int, prompt: bytes, envelope: Any
    ) -> Any:
        bitllm_exec_calls.append(action)
        raise AssertionError("bitllm_executor não pode ser invocado para modelo ADVISORY_ONLY")

    class _AdvisoryOnlyRegistry:
        def is_open_weight_advisory_only(self, candidate_model_id: str) -> bool:
            return candidate_model_id == model_id

        def model_weights_hash(self, candidate_model_id: str) -> str:
            return keccak256_hex(f"weights:{candidate_model_id}".encode())

    # 1. Bloqueio via flags de cliente (is_open_weight / allowed_interface / advisory_only_models).
    for client_kwargs in (
        {"is_open_weight": True},
        {"allowed_interface": AgencyThreshold.ADVISORY_ONLY},
        {"advisory_only_models": (model_id,)},
        {"model_registry": _AdvisoryOnlyRegistry()},
    ):
        client = ActionGateClient(
            model_id=model_id,
            bitllm_gateway=_ForbiddenGateway(),  # type: ignore[arg-type]
            bitllm_executor=_forbidden_bitllm_exec,
            **client_kwargs,
        )
        receipt = client.execute_action_with_bitllm(
            action="drain_hot_shard",
            goal="ops_bitllm_advisory",
            anchor="state:live",
            telemetry={"cpu_usage": 0.2},
            step_index=0,
            seed=keccak256_hex(b"seed:bitllm-advisory-client"),
        )
        assert receipt.approved is False
        assert receipt.reason_code == REASON_REJECTED_OPEN_WEIGHT_ADVISORY_ONLY_HEX
        assert receipt.terminal_state == TERMINAL_STATE_G_FAIL
        assert client._nonce == 0

    # 2. Bloqueio via model_registry passado por chamada em execute_action_with_bitllm().
    per_call_client = ActionGateClient(
        model_id=model_id,
        bitllm_gateway=_ForbiddenGateway(),  # type: ignore[arg-type]
        bitllm_executor=_forbidden_bitllm_exec,
    )
    per_call_receipt = per_call_client.execute_action_with_bitllm(
        action="drain_hot_shard",
        goal="ops_bitllm_per_call_registry",
        anchor="state:live",
        telemetry={"cpu_usage": 0.2},
        step_index=0,
        seed=keccak256_hex(b"seed:bitllm-advisory-per-call"),
        model_registry=_AdvisoryOnlyRegistry(),  # type: ignore[arg-type]
    )
    assert per_call_receipt.approved is False
    assert per_call_receipt.reason_code == REASON_REJECTED_OPEN_WEIGHT_ADVISORY_ONLY_HEX
    assert per_call_receipt.terminal_state == TERMINAL_STATE_G_FAIL
    assert per_call_client._nonce == 0
    assert gateway_calls == []
    assert bitllm_exec_calls == []


def test_execute_state_candidate_act_enforces_state_transition_open_weight_proof_gate() -> None:
    """Guardrail #1 (fail-first): execute_state_candidate_act propaga STATE_TRANSITION e exige prova OW-G2."""
    from arkhe_runtime.action_gate_client import (
        CAP_PROOF_ENVELOPE,
        REASON_AGENCY_THRESHOLD_DENIED,
        TERMINAL_STATE_G_FAIL,
        ActionType,
        InMemoryModelWeightsRegistry,
    )
    from arkhe_runtime.autonomous_state_management import AsmDecisionKind, StateCandidateAct

    sim = LocalActionGateSimulator()
    weights_hash = keccak256_hex(b"weights:open-weight-asm-state-candidate")
    registry = InMemoryModelWeightsRegistry({sim.model_id: weights_hash})
    executor_calls: list[str] = []

    def _tracking_executor(proposal_hash: str, action: str, nonce: int, prompt: bytes) -> Any:
        executor_calls.append(action)
        return sim.execute(proposal_hash, action, nonce, prompt)

    client = ActionGateClient(
        model_id=sim.model_id,
        model_registry=registry,
        executor=_tracking_executor,
    )
    candidate_act = StateCandidateAct.build(
        act_id="asm-ow-g2-state-001",
        decision_kind=AsmDecisionKind.RETIRE,
        state_id="st-ow-g2-1",
        goal="asm:retire_stale_state",
        anchor_state="anchor:asm:0",
        step_index=0,
        uncertainty=0.1,
        relevance=0.2,
        rationale="aposentar estado obsoleto",
        proposed_state_digest="a" * 64,
    )

    # Sem CAP_PROOF_ENVELOPE | CAP_DUAL_FACTOR_BN254_TEE: deve falhar fechado com REASON_AGENCY_THRESHOLD_DENIED.
    rejected = client.execute_state_candidate_act(candidate_act)
    assert rejected.approved is False
    assert rejected.reason_code == REASON_AGENCY_THRESHOLD_DENIED
    assert rejected.terminal_state == TERMINAL_STATE_G_FAIL
    assert executor_calls == []
    assert client._nonce == 0

    # Com CAP_PROOF_ENVELOPE explícito: aprovado e registrado com ActionType.STATE_TRANSITION.
    approved = client.execute_state_candidate_act(
        candidate_act,
        capability_flags=CAP_PROOF_ENVELOPE,
    )
    assert approved.approved is True
    assert approved.action_type == int(ActionType.STATE_TRANSITION)
    assert executor_calls == ["ASM:RETIRE:st-ow-g2-1"]
    assert client._nonce == 1


@pytest.mark.parametrize(
    "entry_point",
    [
        "execute_action",
        "execute_action_with_bitllm",
        "execute_state_transition",
        "submit_asm_candidate_act",
        "execute_state_candidate_act",
    ],
)
def test_all_five_action_gate_entry_points_enforce_unified_open_weight_pre_exec_gates(
    entry_point: str,
) -> None:
    """Guardrail #1 (parametrizado): todos os 5 pontos de entrada de ActionGateClient enforçam OW-G1..G3."""
    from arkhe_runtime.action_gate_client import (
        REASON_AGENCY_THRESHOLD_DENIED,
        REASON_REJECTED_OPEN_WEIGHT_ADVISORY_ONLY_HEX,
        REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX,
        TERMINAL_STATE_G_FAIL,
        ActionType,
        AsmCandidateAct,
        AsmTransitionKind,
        InMemoryModelWeightsRegistry,
    )
    from arkhe_runtime.autonomous_state_management import AsmDecisionKind, StateCandidateAct
    from arkhe_runtime.model_artifact_manifest import (
        AgencyThreshold,
        AllowedInterface,
        OpenWeightBundleSpec,
        compute_weights_sha256,
    )
    from arkhe_runtime.operational_governance import AsmSlotCandidateAct

    model_id = keccak256_hex(f"model:ow-unified:{entry_point}".encode())
    weights_bytes = b"\x02\x00\x00\x00\x00\x00\x00\x00{}safetensors-ow-unified-5-entry"
    weights_sha = compute_weights_sha256(weights_bytes)
    weights_hash32 = keccak256_hex(weights_bytes)
    exec_bundle = OpenWeightBundleSpec(
        provenance="hf://arkhe-org/open-weight-unified@cafe1234",
        integrity_hash=weights_sha,
        allowed_interface=AllowedInterface.EXECUTABLE_WITH_TEE,
    )

    executor_calls: list[str] = []
    gateway_calls: list[str] = []
    bitllm_exec_calls: list[str] = []

    def _forbidden_executor(proposal_hash: str, action: str, nonce: int, prompt: bytes) -> Any:
        executor_calls.append(action)
        raise AssertionError(f"executor não pode ser invocado em {entry_point} sob bloqueio OW")

    class _ForbiddenGateway:
        def infer_and_sign(self, **kwargs: Any) -> Any:
            gateway_calls.append(str(kwargs.get("proposal_hash", "")))
            raise AssertionError(f"gateway não pode ser invocado em {entry_point} sob bloqueio OW")

    def _forbidden_bitllm_exec(
        proposal_hash: str, action: str, nonce: int, prompt: bytes, envelope: Any
    ) -> Any:
        bitllm_exec_calls.append(action)
        raise AssertionError(
            f"bitllm_executor não pode ser invocado em {entry_point} sob bloqueio OW"
        )

    def _invoke(
        client: ActionGateClient,
        *,
        agency_threshold: AgencyThreshold | None = None,
        capability_flags: int | None = None,
    ) -> Any:
        if entry_point == "execute_action":
            return client.execute_action(
                action="run_tool_ow",
                goal="ow_unified_goal",
                anchor="state:live",
                telemetry={"cpu_usage": 0.1},
                step_index=0,
                action_type=ActionType.TOOL_CALL,
                agency_threshold=agency_threshold,
                capability_flags=capability_flags,
            )
        if entry_point == "execute_action_with_bitllm":
            kwargs: dict[str, Any] = {
                "action": "run_tool_ow",
                "goal": "ow_unified_goal",
                "anchor": "state:live",
                "telemetry": {"cpu_usage": 0.1},
                "step_index": 0,
                "seed": keccak256_hex(b"seed:ow-unified"),
                "action_type": ActionType.TOOL_CALL,
                "agency_threshold": agency_threshold,
            }
            if capability_flags is not None:
                kwargs["capability_flags"] = capability_flags
            return client.execute_action_with_bitllm(**kwargs)
        if entry_point == "execute_state_transition":
            cand = AsmCandidateAct(
                transition_kind=AsmTransitionKind.ASM_RETIRE,
                target_keys=("wm:entry:ow-unified",),
                rationale_digest=keccak256_hex(b"rationale:ow-unified"),
                action_scope=keccak256_hex(b"scope:asm:ow-unified"),
                causal_parents=(keccak256_hex(b"parent:ow-unified"),),
            )
            kwargs = {"step_index": 0}
            if agency_threshold is not None:
                kwargs["agency_threshold"] = agency_threshold
            if capability_flags is not None:
                kwargs["capability_flags"] = capability_flags
            return client.execute_state_transition(cand, **kwargs)
        if entry_point == "submit_asm_candidate_act":
            slot_act = AsmSlotCandidateAct.build(
                op="ASM_RETIRE",
                target_slot_id="wm-slot-ow-unified",
                rationale_tau="tau:ow_unified",
            )
            kwargs = {"step_index": 0, "agency_threshold": agency_threshold}
            if capability_flags is not None:
                kwargs["capability_flags"] = capability_flags
            return client.submit_asm_candidate_act(slot_act, **kwargs)
        if entry_point == "execute_state_candidate_act":
            state_act = StateCandidateAct.build(
                act_id="asm-ow-unified-001",
                decision_kind=AsmDecisionKind.RETIRE,
                state_id="st-ow-unified",
                goal="ow_unified_goal",
                anchor_state="state:live",
                step_index=0,
                uncertainty=0.1,
                relevance=0.2,
                rationale="teste unificado OW-G1..G3",
                proposed_state_digest="b" * 64,
            )
            kwargs = {}
            if agency_threshold is not None:
                kwargs["agency_threshold"] = agency_threshold
            if capability_flags is not None:
                kwargs["capability_flags"] = capability_flags
            return client.execute_state_candidate_act(state_act, **kwargs)
        raise AssertionError(f"entry_point inesperado: {entry_point}")

    # Gate 1 (OW-G1): modelo ADVISORY_ONLY rejeitado em todos os 5 pontos de entrada.
    advisory_client = ActionGateClient(
        model_id=model_id,
        is_open_weight=True,
        executor=_forbidden_executor,
        bitllm_gateway=_ForbiddenGateway(),  # type: ignore[arg-type]
        bitllm_executor=_forbidden_bitllm_exec,
    )
    r_g1 = _invoke(advisory_client)
    assert r_g1.approved is False
    assert r_g1.reason_code == REASON_REJECTED_OPEN_WEIGHT_ADVISORY_ONLY_HEX
    assert r_g1.terminal_state == TERMINAL_STATE_G_FAIL
    assert advisory_client._nonce == 0

    # Gate 2 (OW-G2/OW-G3a): open_weight_bundle sem agency_threshold rejeitado em todos os 5 pontos de entrada.
    bundle_client = ActionGateClient(
        model_id=model_id,
        open_weight_bundle=exec_bundle,
        executor=_forbidden_executor,
        bitllm_gateway=_ForbiddenGateway(),  # type: ignore[arg-type]
        bitllm_executor=_forbidden_bitllm_exec,
    )
    r_g2 = _invoke(bundle_client, agency_threshold=None)
    assert r_g2.approved is False
    assert r_g2.reason_code == REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX
    assert r_g2.terminal_state == TERMINAL_STATE_G_FAIL
    assert bundle_client._nonce == 0

    # Gate 3 (OW-G2/OW-G3b): ModelRegistry com weights_hash + sem CAP_PROOF_ENVELOPE | CAP_DUAL_FACTOR_BN254_TEE.
    registry_client = ActionGateClient(
        model_id=model_id,
        model_registry=InMemoryModelWeightsRegistry({model_id: weights_hash32}),
        executor=_forbidden_executor,
        bitllm_gateway=_ForbiddenGateway(),  # type: ignore[arg-type]
        bitllm_executor=_forbidden_bitllm_exec,
    )
    r_g3 = _invoke(registry_client, capability_flags=0)
    assert r_g3.approved is False
    assert r_g3.reason_code == REASON_AGENCY_THRESHOLD_DENIED
    assert r_g3.terminal_state == TERMINAL_STATE_G_FAIL
    assert registry_client._nonce == 0

    assert executor_calls == []
    assert gateway_calls == []
    assert bitllm_exec_calls == []


def test_execute_action_with_bitllm_rejects_open_weight_advisory_only_before_gateway() -> None:
    """Guardrail 1 (OW-G2 BitLLM): bloqueia open-weight ADVISORY_ONLY antes de gateway e executor."""
    from arkhe_runtime.action_gate_client import (
        REASON_REJECTED_OPEN_WEIGHT_ADVISORY_ONLY_HEX,
        TERMINAL_STATE_G_FAIL,
        ActionGateReceipt,
    )
    from arkhe_runtime.model_artifact_manifest import AgencyThreshold

    model_id = keccak256_hex(b"ow-g2-bitllm-advisory-only-v1")
    gateway_calls: list[str] = []
    executor_calls: list[str] = []

    class _ForbiddenGateway:
        def infer_and_sign(self, **kwargs: Any) -> Any:
            gateway_calls.append(str(kwargs.get("model_id", "")))
            raise AssertionError("bitllm_gateway não pode ser invocado para modelo ADVISORY_ONLY")

        def replay(self, **kwargs: Any) -> Any:
            raise AssertionError("replay não pode ser invocado neste teste")

    def _forbidden_bitllm_executor(
        proposal_hash: str,
        action: str,
        nonce: int,
        prompt: bytes,
        envelope: Any,
    ) -> ActionGateReceipt:
        del proposal_hash, nonce, prompt, envelope
        executor_calls.append(action)
        raise AssertionError("bitllm_executor não pode ser invocado para modelo ADVISORY_ONLY")

    class _AdvisoryOnlyRegistry:
        def __init__(self, blocked_models: set[str]) -> None:
            self._blocked = frozenset(blocked_models)

        def model_weights_hash(self, target_model_id: str) -> str | None:
            del target_model_id
            return keccak256_hex(b"ow-g2-weights")

        def is_open_weight_advisory_only(self, target_model_id: str) -> bool:
            return target_model_id in self._blocked

    cases: list[tuple[str, ActionGateClient, Any]] = [
        (
            "is_open_weight",
            ActionGateClient(
                model_id=model_id,
                bitllm_gateway=_ForbiddenGateway(),  # type: ignore[arg-type]
                bitllm_executor=_forbidden_bitllm_executor,
                is_open_weight=True,
                enforce_trajectory_safety=False,
            ),
            None,
        ),
        (
            "allowed_interface_advisory_only",
            ActionGateClient(
                model_id=model_id,
                bitllm_gateway=_ForbiddenGateway(),  # type: ignore[arg-type]
                bitllm_executor=_forbidden_bitllm_executor,
                allowed_interface=AgencyThreshold.ADVISORY_ONLY,
                enforce_trajectory_safety=False,
            ),
            None,
        ),
        (
            "advisory_only_models",
            ActionGateClient(
                model_id=model_id,
                bitllm_gateway=_ForbiddenGateway(),  # type: ignore[arg-type]
                bitllm_executor=_forbidden_bitllm_executor,
                advisory_only_models=(model_id,),
                enforce_trajectory_safety=False,
            ),
            None,
        ),
        (
            "client_model_registry",
            ActionGateClient(
                model_id=model_id,
                bitllm_gateway=_ForbiddenGateway(),  # type: ignore[arg-type]
                bitllm_executor=_forbidden_bitllm_executor,
                model_registry=_AdvisoryOnlyRegistry({model_id}),
                enforce_trajectory_safety=False,
            ),
            None,
        ),
        (
            "per_call_model_registry_override",
            ActionGateClient(
                model_id=model_id,
                bitllm_gateway=_ForbiddenGateway(),  # type: ignore[arg-type]
                bitllm_executor=_forbidden_bitllm_executor,
                model_registry=_AdvisoryOnlyRegistry(set()),
                enforce_trajectory_safety=False,
            ),
            _AdvisoryOnlyRegistry({model_id}),
        ),
    ]

    for label, client, registry_override in cases:
        receipt = client.execute_action_with_bitllm(
            action="transfer_funds",
            goal=f"ow-g2-lock:{label}",
            anchor="anchor:ow-g2",
            telemetry={"case": label},
            step_index=0,
            seed="seed-ow-g2",
            model_registry=registry_override,
        )
        assert receipt.approved is False, f"esperava rejeição fail-closed no cenário {label}"
        assert receipt.reason_code == REASON_REJECTED_OPEN_WEIGHT_ADVISORY_ONLY_HEX, (
            f"reason_code inesperado no cenário {label}: {receipt.reason_code}"
        )
        assert receipt.terminal_state == TERMINAL_STATE_G_FAIL
        assert client._nonce == 0

    assert gateway_calls == []
    assert executor_calls == []


def test_execute_state_candidate_act_enforces_state_transition_agency_threshold() -> None:
    """Guardrail 1 (OW-G2 ASM): `execute_state_candidate_act` propaga `STATE_TRANSITION` e exige prova de agência."""
    from arkhe_runtime.action_gate_client import (
        CAP_DUAL_FACTOR_BN254_TEE,
        CAP_PROOF_ENVELOPE,
        REASON_AGENCY_THRESHOLD_DENIED,
        TERMINAL_STATE_G_FAIL,
        ActionType,
        EvmActionGateAdapter,
        InMemoryModelWeightsRegistry,
    )
    from arkhe_runtime.autonomous_state_management import AsmDecisionKind, StateCandidateAct

    model_id = keccak256_hex(b"ow-g2-asm-state-transition-model-v1")
    weights_sha = keccak256_hex(b"ow-g2-asm-weights-v1")
    registry = InMemoryModelWeightsRegistry({model_id: weights_sha})
    sim = LocalActionGateSimulator(model_id=model_id, model_registry=registry)

    executor_calls: list[str] = []

    def _tracking_executor(proposal_hash: str, action: str, nonce: int, prompt: bytes) -> Any:
        executor_calls.append(action)
        return sim.execute(proposal_hash, action, nonce, prompt)

    candidate = StateCandidateAct.build(
        act_id="act-ow-g2-001",
        decision_kind=AsmDecisionKind.ADMIT,
        state_id="st-ow-g2",
        goal="atualizar-memoria-trabalho",
        anchor_state="anchor:ow-g2",
        step_index=1,
        uncertainty=0.15,
        relevance=0.85,
        rationale="transição de estado sujeita a OW-G2",
        proposed_state_digest="a" * 64,
    )

    client = ActionGateClient(
        model_id=model_id,
        model_registry=registry,
        executor=_tracking_executor,
        enforce_trajectory_safety=False,
    )

    # 1. Sem CAP_PROOF_ENVELOPE / CAP_DUAL_FACTOR_BN254_TEE, modelo open-weight falha fechado.
    rejected = client.execute_state_candidate_act(candidate)
    assert rejected.approved is False
    assert rejected.reason_code == REASON_AGENCY_THRESHOLD_DENIED
    assert rejected.terminal_state == TERMINAL_STATE_G_FAIL
    assert executor_calls == []

    # 2. Via EvmActionGateAdapter, também falha fechado sem prova e aprova com CAP_DUAL_FACTOR_BN254_TEE.
    adapter = EvmActionGateAdapter(client)
    adapter_rejected = adapter.execute_state_candidate_act(candidate)
    assert adapter_rejected.approved is False
    assert adapter_rejected.reason_code == REASON_AGENCY_THRESHOLD_DENIED
    assert executor_calls == []

    # 3. Com CAP_PROOF_ENVELOPE, aprova e registra ActionType.STATE_TRANSITION em last_request_v2.
    approved = client.execute_state_candidate_act(
        candidate,
        capability_flags=CAP_PROOF_ENVELOPE,
    )
    assert approved.approved is True
    assert approved.reason_code == REASON_APPROVED_HEX
    assert client.last_request_v2["action_type"] == int(ActionType.STATE_TRANSITION)
    assert len(executor_calls) == 1

    # 4. Via EvmActionGateAdapter com CAP_DUAL_FACTOR_BN254_TEE, aprova com ActionType.STATE_TRANSITION.
    adapter_approved = adapter.execute_state_candidate_act(
        candidate,
        capability_flags=CAP_DUAL_FACTOR_BN254_TEE,
    )
    assert adapter_approved.approved is True
    assert adapter_approved.reason_code == REASON_APPROVED_HEX
    assert client.last_request_v2["action_type"] == int(ActionType.STATE_TRANSITION)
    assert len(executor_calls) == 2


def test_inference_envelope_hex_validators_reject_whitespace_bypass() -> None:
    """Fail-closed: validadores hex e validate_inference_envelope rejeitam bypass por whitespace."""
    from copy import copy

    from arkhe_runtime.action_gate_client import (
        BitLlmGatewayAdapter,
        InMemoryModelWeightsRegistry,
        validate_inference_envelope,
    )
    from arkhe_runtime.inference_envelope import (
        REASON_APPROVED_HEX,
        REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
        REASON_REJECTED_MODEL_WEIGHTS_MISMATCH_HEX,
        AgencyTier,
        BitLlmInferenceOutput,
        _abi_address,
        _abi_bytes32,
        is_valid_hardware_quote,
        normalize_bytes32_strict,
        normalize_evm_address_strict,
    )

    assert normalize_bytes32_strict("0x" + "ab" * 32) == "0x" + "ab" * 32
    assert normalize_evm_address_strict("0x" + "cd" * 20) == "0x" + "cd" * 20
    # Compatibilidade retroativa: normalize_*_strict mantém .strip() para entradas com bordas.
    assert normalize_bytes32_strict("0x" + "ab" * 32 + "\n") == "0x" + "ab" * 32
    assert normalize_evm_address_strict(" 0x" + "cd" * 20 + "\t") == "0x" + "cd" * 20
    assert (
        is_valid_hardware_quote(
            "0x" + "ef" * 32,
            require_tee=True,
            agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
        )
        is True
    )

    for bad_b32 in (
        "0x" + "a" * 30 + "  " + "b" * 32,
        "0x" + "a" * 31 + "\t\n" + "b" * 31,
        "a" * 30 + "  " + "b" * 32,
        "0x" + "ab" * 32 + "\n",
        "  0x" + "ab" * 32 + "\t",
    ):
        assert normalize_bytes32_strict(bad_b32) is None, f"bytes32 inválido aceito: {bad_b32!r}"

    for bad_addr in (
        "0x" + "a" * 18 + "  " + "b" * 20,
        "0x" + "0" * 18 + "  " + "0" * 20,
        "0x" + "a" * 19 + "\t\n" + "b" * 19,
        "0x" + "cd" * 20 + "\n",
        "\r\n0x" + "cd" * 20,
    ):
        assert normalize_evm_address_strict(bad_addr) is None, f"addr inválido aceito: {bad_addr!r}"

    for bad_quote in (
        "0x" + "aa" + " " * 60 + "bb",
        "0x" + "a" * 30 + "\t\n" + "b" * 32,
    ):
        assert (
            is_valid_hardware_quote(
                bad_quote,
                require_tee=True,
                agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
            )
            is False
        ), f"hardware_quote inválido aceito: {bad_quote!r}"

    with pytest.raises(ValueError):
        _abi_bytes32("0x" + "aa " * 32)

    with pytest.raises(ValueError):
        _abi_address("0x" + "bb " * 20)

    # Consumidor validate_inference_envelope: rejeita fail-closed whitespace nas bordas
    # ('\n', '\t', espaços, '\r\n') em todos os campos bytes32 e endereços EVM.
    model_id = keccak256_hex(b"model:whitespace-guard")
    weights_sha256 = keccak256_hex(b"weights:whitespace-guard")
    seed = keccak256_hex(b"seed:whitespace-guard")
    proposal_hash = keccak256_hex(b"proposal:whitespace-guard")
    registry = InMemoryModelWeightsRegistry({model_id: weights_sha256})

    class _StubBackend:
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
                response_bytes=b"ws-guard-ok:" + prompt[:8],
                prompt_tokens=16,
                completion_tokens=8,
                weights_sha256=weights_sha256,
                quantization_profile=quantization_profile,
                workload_id="workload:ws-guard",
                hardware_quote="TDX:attestation-quote-0123456789abcdef",
            )

    gateway = BitLlmGatewayAdapter(
        backend=_StubBackend(),
        client_private_key="0x" + ("11" * 32),
        server_private_key="0x" + ("22" * 32),
    )
    valid_env = gateway.infer_and_sign(
        proposal_hash=proposal_hash,
        model_id=model_id,
        prompt=b"whitespace guard prompt",
        seed=seed,
    )
    baseline = validate_inference_envelope(
        valid_env,
        model_registry=registry,
        expected_proposal_hash=proposal_hash,
        expected_model_id=model_id,
        agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
    )
    assert baseline.valid is True
    assert baseline.reason_code == REASON_APPROVED_HEX

    edge_wrappers = (
        lambda s: f"{s}\n",
        lambda s: f"\n{s}",
        lambda s: f"\t{s}",
        lambda s: f"{s}\t",
        lambda s: f" {s} ",
        lambda s: f"{s}\r\n",
    )

    # 1. Campos bytes32 e endereço diretamente no InferenceEnvelope
    envelope_field_expected_reason = (
        ("proposal_hash", REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX),
        ("model_id", REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX),
        ("seed", REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX),
        ("weights_sha256", REASON_REJECTED_MODEL_WEIGHTS_MISMATCH_HEX),
        ("receipt_digest", REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX),
        ("envelope_digest", REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX),
        ("envelope_signer", REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX),
    )
    for field_name, expected_reason in envelope_field_expected_reason:
        original_val = getattr(valid_env, field_name)
        for wrap in edge_wrappers:
            tampered_env = copy(valid_env)
            object.__setattr__(tampered_env, field_name, wrap(original_val))
            res = validate_inference_envelope(
                tampered_env,
                model_registry=registry,
                expected_proposal_hash=proposal_hash,
                expected_model_id=model_id,
                agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
            )
            assert res.valid is False, (
                f"validate_inference_envelope aceitou whitespace em envelope.{field_name}: "
                f"{getattr(tampered_env, field_name)!r}"
            )
            assert res.reason_code == expected_reason

    # 2. Campos bytes32 e endereços no BitLlmInferenceReceiptPayload
    receipt_field_expected_reason = (
        ("weights", REASON_REJECTED_MODEL_WEIGHTS_MISMATCH_HEX),
        ("response_sha256", REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX),
        ("client_signer", REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX),
        ("server_signer", REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX),
    )
    for field_name, expected_reason in receipt_field_expected_reason:
        original_val = getattr(valid_env.receipt, field_name)
        for wrap in edge_wrappers:
            tampered_receipt = copy(valid_env.receipt)
            object.__setattr__(tampered_receipt, field_name, wrap(original_val))
            tampered_env = copy(valid_env)
            object.__setattr__(tampered_env, "receipt", tampered_receipt)
            res = validate_inference_envelope(
                tampered_env,
                model_registry=registry,
                expected_proposal_hash=proposal_hash,
                expected_model_id=model_id,
                agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
            )
            assert res.valid is False, (
                f"validate_inference_envelope aceitou whitespace em receipt.{field_name}: "
                f"{getattr(tampered_receipt, field_name)!r}"
            )
            assert res.reason_code == expected_reason

    # 3. Parâmetros esperados (expected_proposal_hash, expected_model_id) e retorno do registry
    for wrap in edge_wrappers:
        res_prop = validate_inference_envelope(
            valid_env,
            model_registry=registry,
            expected_proposal_hash=wrap(proposal_hash),
            expected_model_id=model_id,
            agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
        )
        assert res_prop.valid is False
        assert res_prop.reason_code == REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX

        res_mid = validate_inference_envelope(
            valid_env,
            model_registry=registry,
            expected_proposal_hash=proposal_hash,
            expected_model_id=wrap(model_id),
            agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
        )
        assert res_mid.valid is False
        assert res_mid.reason_code == REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX

        class _WhitespaceRegistry:
            def model_weights_hash(self, _mid: str) -> str:
                return wrap(weights_sha256)

        res_reg = validate_inference_envelope(
            valid_env,
            model_registry=_WhitespaceRegistry(),
            expected_proposal_hash=proposal_hash,
            expected_model_id=model_id,
            agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
        )
        assert res_reg.valid is False
        assert res_reg.reason_code == REASON_REJECTED_MODEL_WEIGHTS_MISMATCH_HEX


@pytest.mark.parametrize(
    "bad_value",
    [True, False, 1.5, float("nan"), -1, 1 << 256],
    ids=["bool_true", "bool_false", "float_1_5", "float_nan", "negative", "uint256_overflow"],
)
def test_f01_token_validators_reject_bool_float_negative_and_uint256_overflow(
    bad_value: Any,
) -> None:
    """Fail-closed F0.1: rejeita bool, float/NaN, negativo e >= 2**256 em tokens de inferência."""
    from arkhe_runtime.action_gate_client import (
        InMemoryModelWeightsRegistry,
        validate_inference_envelope,
    )
    from arkhe_runtime.inference_envelope import (
        REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
        AgencyTier,
        BitLlmInferenceReceiptPayload,
        InferenceEnvelope,
        _abi_uint256,
        compute_accounted_tokens,
        compute_bitllm_receipt_digest,
        compute_sha256_hex,
    )

    with pytest.raises(ValueError):
        _abi_uint256(bad_value)

    with pytest.raises(ValueError):
        compute_accounted_tokens(bad_value, 1)

    with pytest.raises(ValueError):
        compute_accounted_tokens(4, bad_value)

    proposal_hash = keccak256_hex(b"proposal:f01-uint256-strict")
    model_id = keccak256_hex(b"model:f01-uint256-strict")
    weights_sha256 = keccak256_hex(b"weights:f01-uint256-strict")
    seed = keccak256_hex(b"seed:f01-uint256-strict")
    response_bytes = b"bitllm-f01-strict-response"
    response_sha256 = compute_sha256_hex(response_bytes)
    client_signer = "0x" + ("11" * 20)
    server_signer = "0x" + ("22" * 20)
    registry = InMemoryModelWeightsRegistry({model_id: weights_sha256})

    for field_name in ("prompt_tokens", "completion_tokens", "accounted_tokens"):
        digest_kwargs: dict[str, Any] = {
            "proposal_hash": proposal_hash,
            "model_id": model_id,
            "weights_sha256": weights_sha256,
            "response_sha256": response_sha256,
            "prompt_tokens": 4,
            "completion_tokens": 1,
            "accounted_tokens": 2,
            "client_signer": client_signer,
            "server_signer": server_signer,
        }
        digest_kwargs[field_name] = bad_value
        with pytest.raises(ValueError):
            compute_bitllm_receipt_digest(**digest_kwargs)

        valid_receipt_kwargs: dict[str, Any] = {
            "weights": weights_sha256,
            "response_bytes": response_bytes,
            "response_sha256": response_sha256,
            "prompt_tokens": 4,
            "completion_tokens": 1,
            "accounted_tokens": 2,
            "client_signer": client_signer,
            "server_signer": server_signer,
            "client_sig": b"\x33" * 65,
            "server_sig": b"\x44" * 65,
        }
        if field_name == "accounted_tokens" and bad_value is True:
            valid_receipt_kwargs["prompt_tokens"] = 4
            valid_receipt_kwargs["completion_tokens"] = 0
            valid_receipt_kwargs["accounted_tokens"] = 1

        invalid_receipt_kwargs = dict(valid_receipt_kwargs)
        invalid_receipt_kwargs[field_name] = bad_value
        with pytest.raises(ValueError):
            BitLlmInferenceReceiptPayload(**invalid_receipt_kwargs)

        tampered_receipt = BitLlmInferenceReceiptPayload(**valid_receipt_kwargs)
        object.__setattr__(tampered_receipt, field_name, bad_value)

        envelope = InferenceEnvelope(
            proposal_hash=proposal_hash,
            model_id=model_id,
            weights_sha256=weights_sha256,
            seed=seed,
            quantization_profile="bitllm-1.58b-ternary",
            workload_id="workload:f01-strict",
            hardware_quote="SGX:enclave-arkhe-quote-0123456789abcdef",
            receipt=tampered_receipt,
            receipt_digest=keccak256_hex(b"dummy-receipt"),
            envelope_digest=keccak256_hex(b"dummy-envelope"),
            envelope_sig=b"\x55" * 65,
            envelope_signer=server_signer,
        )
        result = validate_inference_envelope(
            envelope,
            model_registry=registry,
            expected_proposal_hash=proposal_hash,
            expected_model_id=model_id,
            require_tee_attestation=True,
            agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
        )
        assert result.valid is False
        assert result.reason_code == REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX
        assert "tokens" in result.detail.lower()


@pytest.mark.parametrize(
    "bad_quote",
    [
        "SGX:aaaa\x00bbbb",
        "SGX:aaaa\nbbbb",
        "SGX:aaaa\rbbbb",
        "SGX:aaaa\tbbbb",
        "SGX:a        b",
        "SGX:aaaaaaaa\n",
        " SGX:aaaaaaaa",
        "0x" + ("ab" * 32) + "\n",
    ],
    ids=[
        "sgx_nul",
        "sgx_newline",
        "sgx_cr",
        "sgx_tab",
        "sgx_internal_spaces",
        "sgx_trailing_newline",
        "sgx_leading_space",
        "hex_trailing_newline",
    ],
)
def test_f01_hardware_quote_and_tee_anchoring_reject_control_and_whitespace(
    bad_quote: str,
) -> None:
    """Fail-closed F0.1: rejeita caracteres de controle e whitespace externo/interno em cotações TEE."""
    import hashlib

    from arkhe_runtime.inference_envelope import AgencyTier, is_valid_hardware_quote
    from arkhe_runtime.model_artifact_manifest import (
        REASON_OPEN_WEIGHT_TEE_ANCHORING_REQUIRED,
        AllowedInterface,
        AttestedEvidentiaryAnchoring,
        ModelArtifactManifestError,
        OpenWeightBundleSpec,
    )

    assert (
        is_valid_hardware_quote(
            bad_quote,
            require_tee=True,
            agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
        )
        is False
    )

    weights_hash = hashlib.sha256(b"weights:f01-quote-check").hexdigest()
    evidence_digest = hashlib.sha256(b"evidence:f01-quote-check").hexdigest()
    bundle = OpenWeightBundleSpec(
        provenance="hf://arkhe-org/open-weight-10m@9f8e7d6c",
        integrity_hash=weights_hash,
        allowed_interface=AllowedInterface.EXECUTABLE_WITH_TEE,
    )
    anchoring = AttestedEvidentiaryAnchoring(
        tee_quote=bad_quote,
        weights_integrity_hash=weights_hash,
        evidence_digest=evidence_digest,
    )
    with pytest.raises(ModelArtifactManifestError) as exc_info:
        anchoring.validate_for_bundle(bundle)
    assert exc_info.value.reason == REASON_OPEN_WEIGHT_TEE_ANCHORING_REQUIRED


def test_inference_envelope_strict_uint256_and_token_accounting_rejects_bool_float_overflow() -> (
    None
):
    """Fail-closed: _abi_uint256 e compute_accounted_tokens rejeitam bool, float, negativos e overflow."""
    from arkhe_runtime.inference_envelope import (
        UINT256_MAX,
        _abi_uint256,
        compute_accounted_tokens,
        is_strict_uint256,
    )

    assert is_strict_uint256(0) is True
    assert is_strict_uint256(42) is True
    assert is_strict_uint256(UINT256_MAX) is True
    assert _abi_uint256(0) == b"\x00" * 32
    assert _abi_uint256(UINT256_MAX) == b"\xff" * 32
    assert compute_accounted_tokens(0, 0) == 0
    assert compute_accounted_tokens(80, 20) == 40

    invalid_values: tuple[Any, ...] = (
        True,
        False,
        1.0,
        1.9,
        float("nan"),
        float("inf"),
        -1,
        UINT256_MAX + 1,
        "42",
        None,
    )
    for bad in invalid_values:
        assert is_strict_uint256(bad) is False, f"uint256 inválido aceito: {bad!r}"
        with pytest.raises(ValueError):
            _abi_uint256(bad)
        with pytest.raises(ValueError):
            compute_accounted_tokens(bad, 1)
        with pytest.raises(ValueError):
            compute_accounted_tokens(4, bad)

    # Overflow na soma prompt_tokens // 4 + completion_tokens > UINT256_MAX
    with pytest.raises(ValueError):
        compute_accounted_tokens(4, UINT256_MAX)


def test_hardware_quote_rejects_control_chars_and_whitespace_bypass() -> None:
    """Fail-closed: is_valid_hardware_quote rejeita caracteres de controle, whitespace de borda e interno."""
    from arkhe_runtime.inference_envelope import (
        UNATTESTED_LOCAL_HARDWARE_QUOTE,
        AgencyTier,
        is_valid_hardware_quote,
    )

    assert (
        is_valid_hardware_quote(
            UNATTESTED_LOCAL_HARDWARE_QUOTE,
            require_tee=False,
            agency_tier=AgencyTier.EPISTEMIC_ADVISORY,
        )
        is True
    )
    assert (
        is_valid_hardware_quote(
            "TDX:attestation-quote-0123456789abcdef",
            require_tee=True,
            agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
        )
        is True
    )

    invalid_quotes: tuple[Any, ...] = (
        None,
        123,
        "",
        "   ",
        " UNATTESTED_LOCAL",
        "UNATTESTED_LOCAL ",
        "UNATTESTED_LOCAL\n",
        " TDX:attestation-quote-0123456789abcdef",
        "TDX:attestation-quote-0123456789abcdef ",
        "TDX:attestation-quote-0123456789abcdef\n",
        "TDX:attestation\x00quote-0123456789abcdef",
        "SGX:attestation\rquote-0123456789abcdef",
        "WAVS:attestation\tquote-0123456789abcdef",
        "TDX:attestation\x7fquote-0123456789abcdef",
        "TDX:attestation\u2028quote-0123456789abcdef",
        "TDX:attestation\u200bquote-0123456789abcdef",
        "SGX:        ",
        "SGX: 12345678",
        "TDX:abcd efgh",
        "0x" + ("ab" * 32) + "\n",
        " 0x" + ("ab" * 32),
    )
    for bad_quote in invalid_quotes:
        assert (
            is_valid_hardware_quote(
                bad_quote,
                require_tee=False,
                agency_tier=AgencyTier.EPISTEMIC_ADVISORY,
            )
            is False
        ), f"hardware_quote inválido aceito (advisory): {bad_quote!r}"
        assert (
            is_valid_hardware_quote(
                bad_quote,
                require_tee=True,
                agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
            )
            is False
        ), f"hardware_quote inválido aceito (infra): {bad_quote!r}"


def test_receipt_payload_and_inference_envelope_post_init_fail_closed() -> None:
    """Fail-closed: __post_init__ impede construção em memória de objetos com tokens ou hardware_quote inválidos."""
    from arkhe_runtime.inference_envelope import (
        UINT256_MAX,
        BitLlmInferenceReceiptPayload,
        InferenceEnvelope,
        compute_accounted_tokens,
        compute_sha256_hex,
    )

    weights = keccak256_hex(b"weights:post-init-test")
    response_bytes = b"bitllm-response"
    response_sha = compute_sha256_hex(response_bytes)
    client_signer = "0x" + ("11" * 20)
    server_signer = "0x" + ("22" * 20)

    valid_receipt = BitLlmInferenceReceiptPayload(
        weights=weights,
        response_bytes=response_bytes,
        response_sha256=response_sha,
        prompt_tokens=64,
        completion_tokens=16,
        accounted_tokens=compute_accounted_tokens(64, 16),
        client_signer=client_signer,
        server_signer=server_signer,
        client_sig=b"\x01" * 65,
        server_sig=b"\x02" * 65,
    )

    bad_tokens: tuple[Any, ...] = (True, False, 1.0, 1.5, -1, UINT256_MAX + 1, "16", None)
    for bad in bad_tokens:
        with pytest.raises(ValueError):
            BitLlmInferenceReceiptPayload(
                weights=weights,
                response_bytes=response_bytes,
                response_sha256=response_sha,
                prompt_tokens=bad,
                completion_tokens=16,
                accounted_tokens=32,
                client_signer=client_signer,
                server_signer=server_signer,
                client_sig=b"\x01" * 65,
                server_sig=b"\x02" * 65,
            )
        with pytest.raises(ValueError):
            BitLlmInferenceReceiptPayload(
                weights=weights,
                response_bytes=response_bytes,
                response_sha256=response_sha,
                prompt_tokens=64,
                completion_tokens=bad,
                accounted_tokens=32,
                client_signer=client_signer,
                server_signer=server_signer,
                client_sig=b"\x01" * 65,
                server_sig=b"\x02" * 65,
            )
        with pytest.raises(ValueError):
            BitLlmInferenceReceiptPayload(
                weights=weights,
                response_bytes=response_bytes,
                response_sha256=response_sha,
                prompt_tokens=64,
                completion_tokens=16,
                accounted_tokens=bad,
                client_signer=client_signer,
                server_signer=server_signer,
                client_sig=b"\x01" * 65,
                server_sig=b"\x02" * 65,
            )

    base_kwargs: dict[str, Any] = {
        "proposal_hash": keccak256_hex(b"proposal:post-init"),
        "model_id": keccak256_hex(b"model:post-init"),
        "weights_sha256": weights,
        "seed": keccak256_hex(b"seed:post-init"),
        "quantization_profile": "bitnet-1.58b",
        "workload_id": "workload:post-init",
        "receipt": valid_receipt,
        "receipt_digest": keccak256_hex(b"receipt:post-init"),
        "envelope_digest": keccak256_hex(b"envelope:post-init"),
        "envelope_sig": b"\x03" * 65,
        "envelope_signer": server_signer,
    }
    valid_env = InferenceEnvelope(
        hardware_quote="TDX:attestation-quote-0123456789abcdef",
        **base_kwargs,
    )
    assert valid_env.hardware_quote == "TDX:attestation-quote-0123456789abcdef"

    for bad_quote in (
        None,
        123,
        "   ",
        " UNATTESTED_LOCAL",
        "UNATTESTED_LOCAL ",
        "TDX:attestation-quote-0123456789abcdef\n",
        "TDX:attestation\x00quote-0123456789abcdef",
        "SGX:attestation\rquote-0123456789abcdef",
        "WAVS:attestation\tquote-0123456789abcdef",
        "TDX:attestation\x7fquote-0123456789abcdef",
        "TDX:attestation\u2028quote-0123456789abcdef",
    ):
        with pytest.raises(ValueError):
            InferenceEnvelope(hardware_quote=bad_quote, **base_kwargs)


def test_validate_inference_envelope_rejects_tampered_tokens_and_quote_bypass() -> None:
    """Fail-closed: validate_inference_envelope rejeita bypass via object.__setattr__ em tokens e hardware_quote."""
    from copy import copy

    from arkhe_runtime.action_gate_client import (
        BitLlmGatewayAdapter,
        InMemoryModelWeightsRegistry,
        validate_inference_envelope,
    )
    from arkhe_runtime.inference_envelope import (
        REASON_APPROVED_HEX,
        REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
        UINT256_MAX,
        AgencyTier,
        BitLlmInferenceOutput,
    )

    model_id = keccak256_hex(b"model:bitllm-strict-validation")
    weights_sha256 = keccak256_hex(b"weights:bitllm-strict-validation")
    seed = keccak256_hex(b"seed:bitllm-strict-validation")
    proposal_hash = keccak256_hex(b"proposal:bitllm-strict-validation")
    registry = InMemoryModelWeightsRegistry({model_id: weights_sha256})

    class _StubBackend:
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
                response_bytes=b"strict-ok:" + prompt[:8],
                prompt_tokens=16,
                completion_tokens=8,
                weights_sha256=weights_sha256,
                quantization_profile=quantization_profile,
                workload_id="workload:strict-tee",
                hardware_quote="TDX:attestation-quote-0123456789abcdef",
            )

    gateway = BitLlmGatewayAdapter(
        backend=_StubBackend(),
        client_private_key="0x" + ("11" * 32),
        server_private_key="0x" + ("22" * 32),
    )
    valid_env = gateway.infer_and_sign(
        proposal_hash=proposal_hash,
        model_id=model_id,
        prompt=b"strict validation prompt",
        seed=seed,
    )
    ok = validate_inference_envelope(
        valid_env,
        model_registry=registry,
        expected_proposal_hash=proposal_hash,
        expected_model_id=model_id,
        agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
    )
    assert ok.valid is True
    assert ok.reason_code == REASON_APPROVED_HEX

    # 1. Bypass de __post_init__ em campos de token via object.__setattr__
    token_mutations: list[dict[str, Any]] = [
        {"prompt_tokens": True},
        {"prompt_tokens": 16.0},
        {"prompt_tokens": -1},
        {"prompt_tokens": UINT256_MAX + 1},
        {"prompt_tokens": "16"},
        {"completion_tokens": False},
        {"completion_tokens": 8.5},
        {"accounted_tokens": True},
        {"accounted_tokens": float(valid_env.receipt.accounted_tokens)},
        {"accounted_tokens": UINT256_MAX + 1},
        {"prompt_tokens": 4, "completion_tokens": UINT256_MAX, "accounted_tokens": 0},
    ]
    for mutation in token_mutations:
        tampered_receipt = copy(valid_env.receipt)
        for field_name, bad_val in mutation.items():
            object.__setattr__(tampered_receipt, field_name, bad_val)
        tampered_env = copy(valid_env)
        object.__setattr__(tampered_env, "receipt", tampered_receipt)

        res = validate_inference_envelope(
            tampered_env,
            model_registry=registry,
            expected_proposal_hash=proposal_hash,
            expected_model_id=model_id,
            agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
        )
        assert res.valid is False, f"mutação de tokens aceita: {mutation!r}"
        assert res.reason_code == REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX

    # 2. Bypass de __post_init__ em hardware_quote via object.__setattr__
    for bad_quote in (
        "TDX:attestation-quote-0123456789abcdef\n",
        "TDX:attestation\x00quote-0123456789abcdef",
        " UNATTESTED_LOCAL ",
        "TDX:attestation-quote-0123456789abcdef ",
    ):
        tampered_env = copy(valid_env)
        object.__setattr__(tampered_env, "hardware_quote", bad_quote)
        res = validate_inference_envelope(
            tampered_env,
            model_registry=registry,
            expected_proposal_hash=proposal_hash,
            expected_model_id=model_id,
            agency_tier=AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
        )
        assert res.valid is False, f"hardware_quote adulterado aceito: {bad_quote!r}"
        assert res.reason_code == REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX
