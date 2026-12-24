"""Teste E2E da Frente 1 da Onda 3: BitLLM Gateway -> `InferenceEnvelope` assinado -> `ActionGate` G4 + replay determinístico.

Valida em modo estritamente fail-closed (`INV-ARKHE-09`):
1. Fluxo completo BitLLM -> `InferenceEnvelope` assinado (`model_id`, `weights_sha256`, `seed`,
   `quantization_profile`, `workload_id`, `hardware_quote="UNATTESTED_LOCAL"` ou quote TEE) ->
   `ActionGate` G4 (`executeActionWithBitLlmReceipt` / `IBitLlmReceiptValidator`) + ancoragem
   no `WormGraphReceiptAnchor` + replay determinístico;
2. Rejeição fail-closed por `weights_sha256` divergente, ausente ou modelo não registrado
   (`REJECTED_MODEL_WEIGHTS_MISMATCH`), sem fallback silencioso;
3. Rejeição fail-closed por assinatura/envelope inválido, `high-s`, `v` inválido, `hardware_quote`
   inválido (`REJECTED_INVALID_INFERENCE_RECEIPT`) ou timeout / `ModelRegistry` indisponível
   (`REJECTED_INDETERMINATE`).
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNTIME_ROOT = REPO_ROOT / "cognition" / "arkhe-runtime"
if str(RUNTIME_ROOT) not in sys.path:
    sys.path.insert(0, str(RUNTIME_ROOT))

from arkhe_runtime.action_gate_client import (  # noqa: E402
    _COMPUTE_MESSAGE_HASH_SELECTOR,
    _EXECUTE_ACTION_WITH_BITLLM_RECEIPT_SELECTOR,
    REASON_APPROVED_HEX,
    TERMINAL_STATE_E_EXEC,
    TERMINAL_STATE_G_FAIL,
    ActionGateClient,
    BitLlmGatewayAdapter,
    InMemoryModelWeightsRegistry,
    LocalActionGateSimulator,
    encode_execute_action_with_bitllm_receipt_calldata,
)
from arkhe_runtime.episodic_memory import (  # noqa: E402
    RECEIPT_ANCHORED_TOPIC0,
    ZERO_BYTES32_HEX,
    EpisodicMemoryAdapter,
    keccak256_hex,
)
from arkhe_runtime.inference_envelope import (  # noqa: E402
    REASON_REJECTED_INDETERMINATE_HEX,
    REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
    REASON_REJECTED_MODEL_WEIGHTS_MISMATCH_HEX,
    SECP256K1_N,
    UNATTESTED_LOCAL_HARDWARE_QUOTE,
    AgencyTier,
    BitLlmInferenceOutput,
    compute_accounted_tokens,
    compute_sha256_hex,
)

CLIENT_PK = "0x" + (0xC11E17).to_bytes(32, "big").hex()
SERVER_PK = "0x" + (0x5E20E2).to_bytes(32, "big").hex()
ACTION_SIGNER_PK = "0x" + (0xA11CE).to_bytes(32, "big").hex()

MODEL_ID_BITLLM = keccak256_hex(b"arkhe-bitllm-1.58b-v1")
CANONICAL_WEIGHTS_SHA256 = compute_sha256_hex(b"bitllm-1.58b-canonical-weights-v1")
FORGED_WEIGHTS_SHA256 = compute_sha256_hex(b"bitllm-1.58b-forged-weights-v1")
DETERMINISTIC_SEED = keccak256_hex(b"seed:wave3-frente1-deterministic")


class DeterministicBitLlmBackend:
    """Backend BitLLM determinístico para validação ponta a ponta de G4 e replay."""

    def __init__(
        self,
        *,
        weights_sha256: str = CANONICAL_WEIGHTS_SHA256,
        workload_id: str = "workload:bitllm-g4-local-v1",
        hardware_quote: str = "TDX:attestation-quote-0123456789abcdef",
        prompt_tokens: int = 80,
        completion_tokens: int = 25,
        sleep_secs: float = 0.0,
        raise_timeout: bool = False,
        drift_on_call: int | None = None,
    ) -> None:
        self.weights_sha256 = weights_sha256
        self.workload_id = workload_id
        self.hardware_quote = hardware_quote
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens
        self.sleep_secs = sleep_secs
        self.raise_timeout = raise_timeout
        self.drift_on_call = drift_on_call
        self.calls: int = 0

    def infer(
        self,
        *,
        prompt: bytes,
        model_id: str,
        seed: str,
        quantization_profile: str,
        timeout_secs: float,
    ) -> BitLlmInferenceOutput:
        del timeout_secs
        self.calls += 1
        if self.raise_timeout:
            raise TimeoutError("backend BitLLM atingiu timeout de inferência")
        if self.sleep_secs > 0.0:
            time.sleep(self.sleep_secs)

        digest = hashlib.sha256(
            b"|".join(
                [
                    model_id.encode("ascii"),
                    seed.encode("ascii"),
                    quantization_profile.encode("utf-8"),
                    prompt,
                ]
            )
        ).hexdigest()
        suffix = f":drift-{self.calls}" if self.drift_on_call == self.calls else ""
        response_bytes = f"bitllm-response:{quantization_profile}:{digest[:32]}{suffix}".encode()
        return BitLlmInferenceOutput(
            response_bytes=response_bytes,
            prompt_tokens=self.prompt_tokens,
            completion_tokens=self.completion_tokens,
            weights_sha256=self.weights_sha256,
            quantization_profile=quantization_profile,
            workload_id=self.workload_id,
            hardware_quote=self.hardware_quote,
        )


class FailingModelRegistry:
    """Simula indisponibilidade do `ModelRegistry` on-chain para testar `REJECTED_INDETERMINATE`."""

    def model_weights_hash(self, model_id: str) -> str | None:
        del model_id
        raise ConnectionError("ModelRegistry RPC indisponível")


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


def test_bitllm_g4_full_flow_signed_envelope_and_deterministic_replay() -> None:
    """Valida fluxo completo BitLLM -> InferenceEnvelope assinado -> ActionGate G4 + replay determinístico."""
    registry = InMemoryModelWeightsRegistry({MODEL_ID_BITLLM: CANONICAL_WEIGHTS_SHA256})
    backend = DeterministicBitLlmBackend(
        weights_sha256=CANONICAL_WEIGHTS_SHA256,
        workload_id="workload:bitllm-local-g4-001",
        hardware_quote="",  # Ausência de TEE deve emitir explicitamente UNATTESTED_LOCAL.
    )
    gateway = BitLlmGatewayAdapter(
        backend=backend,
        client_private_key=CLIENT_PK,
        server_private_key=SERVER_PK,
        default_quantization_profile="bitnet-b1.58-ternary",
    )
    sim = LocalActionGateSimulator(
        model_id=MODEL_ID_BITLLM,
        model_registry=registry,
        require_tee_attestation=False,
    )
    client = ActionGateClient(
        model_id=MODEL_ID_BITLLM,
        bitllm_gateway=gateway,
        model_registry=registry,
        require_tee_attestation=False,
        bitllm_executor=lambda p, a, n, pr, env: sim.execute_with_bitllm_receipt(
            p, a, n, pr, env, agency_tier=AgencyTier.EPISTEMIC_ADVISORY
        ),
    )

    receipt = client.execute_action_with_bitllm(
        action="verify_quorum",
        goal="stabilize_cluster",
        anchor="state:healthy",
        telemetry={"cpu_usage": 0.31, "network_latency": 11.5},
        step_index=0,
        seed=DETERMINISTIC_SEED,
        agency_tier=AgencyTier.EPISTEMIC_ADVISORY,
    )

    assert receipt.approved is True
    assert receipt.reason_code == REASON_APPROVED_HEX
    assert receipt.terminal_state == TERMINAL_STATE_E_EXEC
    assert receipt.sequence == 1
    assert receipt.mmr_root != ZERO_BYTES32_HEX
    assert sim.last_nonce == 1
    assert len(sim.logs) == 1

    env = receipt.inference_envelope
    assert env is not None
    assert env.model_id == MODEL_ID_BITLLM
    assert env.weights_sha256 == CANONICAL_WEIGHTS_SHA256
    assert env.seed == DETERMINISTIC_SEED
    assert env.quantization_profile == "bitnet-b1.58-ternary"
    assert env.workload_id == "workload:bitllm-local-g4-001"
    assert env.hardware_quote == UNATTESTED_LOCAL_HARDWARE_QUOTE
    assert env.is_unattested_local is True
    assert env.receipt.accounted_tokens == compute_accounted_tokens(80, 25)
    assert env.receipt.response_sha256 == compute_sha256_hex(receipt.reply)
    assert receipt.reply_hash == env.receipt.response_sha256
    assert receipt.chat_seed == env.receipt_digest

    # Verificação de ancoragem no WormGraphReceiptAnchor via EpisodicMemoryAdapter.
    memory = EpisodicMemoryAdapter(
        transport=sim.rpc_transport,
        anchor_address="0x000000000000000000000000000000000000a11c",
    )
    anchored = memory.fetch_receipts()
    assert len(anchored) == 1
    assert anchored[0].receipt_hash == receipt.receipt_hash
    assert anchored[0].chat_seed == env.receipt_digest
    assert anchored[0].mmr_root == receipt.mmr_root

    # Replay determinístico: mesma entrada + seed deve reproduzir digests idênticos.
    replay_ok, replayed_env, replay_reason = client.replay_bitllm_receipt(
        receipt,
        agency_tier=AgencyTier.EPISTEMIC_ADVISORY,
    )
    assert replay_ok is True
    assert replay_reason == REASON_APPROVED_HEX
    assert replayed_env is not None
    assert replayed_env.receipt.response_bytes == receipt.reply
    assert replayed_env.receipt.response_sha256 == receipt.reply_hash
    assert replayed_env.receipt_digest == receipt.chat_seed
    assert replayed_env.envelope_digest == env.envelope_digest


def test_bitllm_g4_rpc_path_encodes_execute_action_with_bitllm_receipt_and_matches_abi(
    monkeypatch: Any,
) -> None:
    """Valida paridade ABI com `ActionGate.json` e o caminho JSON-RPC com cotação TEE."""
    abi_path = REPO_ROOT / "contracts" / "agievm" / "abi" / "ActionGate.json"
    abi = json.loads(abi_path.read_text(encoding="utf-8"))["abi"]
    fn_entry = next(
        entry
        for entry in abi
        if entry.get("type") == "function" and entry.get("name") == "executeActionWithBitLlmReceipt"
    )
    assert len(fn_entry["inputs"]) == 9
    assert fn_entry["inputs"][7]["name"] == "policyEpoch"
    assert fn_entry["inputs"][8]["name"] == "bitLlmReceipt"
    assert len(fn_entry["inputs"][8]["components"]) == 10

    registry = InMemoryModelWeightsRegistry({MODEL_ID_BITLLM: CANONICAL_WEIGHTS_SHA256})
    tee_quote = "TDX:attestation-quote-0123456789abcdef"
    backend = DeterministicBitLlmBackend(
        weights_sha256=CANONICAL_WEIGHTS_SHA256,
        workload_id="workload:bitllm-tdx-prod-v1",
        hardware_quote=tee_quote,
    )
    gateway = BitLlmGatewayAdapter(
        backend=backend,
        client_private_key=CLIENT_PK,
        server_private_key=SERVER_PK,
    )

    gate_addr = "0x000000000000000000000000000000000000beef"
    anchor_addr = "0x000000000000000000000000000000000000a11c"
    digest_hex = keccak256_hex(b"digest-bitllm-rpc")
    receipt_hash = keccak256_hex(b"receipt-bitllm-rpc")
    mmr_root = keccak256_hex(b"mmr-bitllm-rpc")
    tx_hash = keccak256_hex(b"tx-bitllm-rpc")

    calls: list[tuple[str, list[Any]]] = []
    captured_envelope_ref: dict[str, Any] = {}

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
            if data[:4] == _COMPUTE_MESSAGE_HASH_SELECTOR:
                return digest_hex
            if data[:4] == _EXECUTE_ACTION_WITH_BITLLM_RECEIPT_SELECTOR:
                env = captured_envelope_ref["env"]
                return _encode_gate_result_hex(
                    approved=True,
                    reason_code=REASON_APPROVED_HEX,
                    receipt_hash=receipt_hash,
                    chat_seed=env.receipt_digest,
                    reply_hash=env.receipt.response_sha256,
                    reply=env.receipt.response_bytes,
                )
        if method == "eth_sendTransaction":
            return tx_hash
        if method == "eth_getTransactionReceipt":
            env = captured_envelope_ref["env"]
            log_data = (
                bytes.fromhex(env.receipt_digest[2:])
                + (1).to_bytes(32, "big")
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
                            MODEL_ID_BITLLM,
                        ],
                        "data": "0x" + log_data.hex(),
                    }
                ],
            }
        raise AssertionError(f"Chamada JSON-RPC inesperada: {method}")

    monkeypatch.setattr("arkhe_runtime.action_gate_client._json_rpc", fake_json_rpc)

    proposal_hash = keccak256_hex(b"proposal:bitllm-rpc-tdx-1")
    prompt = ActionGateClient.build_prompt(
        action="attest_step",
        goal="goal-tdx",
        anchor="anchor-tdx",
        telemetry={"cpu_usage": 0.12, "network_latency": 3.0},
        step_index=0,
    )
    pre_env = gateway.infer_and_sign(
        proposal_hash=proposal_hash,
        model_id=MODEL_ID_BITLLM,
        prompt=prompt,
        seed=DETERMINISTIC_SEED,
    )
    captured_envelope_ref["env"] = pre_env

    client = ActionGateClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=gate_addr,
        anchor_address=anchor_addr,
        model_id=MODEL_ID_BITLLM,
        private_key=ACTION_SIGNER_PK,
        bitllm_gateway=gateway,
        model_registry=registry,
        require_tee_attestation=True,
    )

    receipt = client.execute_action_with_bitllm(
        action="attest_step",
        goal="goal-tdx",
        anchor="anchor-tdx",
        telemetry={"cpu_usage": 0.12, "network_latency": 3.0},
        step_index=0,
        seed=DETERMINISTIC_SEED,
        proposal_hash=proposal_hash,
        precomputed_envelope=pre_env,
    )

    assert receipt.approved is True
    assert receipt.receipt_hash == receipt_hash
    assert receipt.inference_envelope is not None
    assert receipt.inference_envelope.hardware_quote == tee_quote
    assert receipt.inference_envelope.is_unattested_local is False

    send_calls = [params[0]["data"] for method, params in calls if method == "eth_sendTransaction"]
    assert len(send_calls) == 1
    sent_raw = bytes.fromhex(send_calls[0][2:])
    assert sent_raw[:4] == _EXECUTE_ACTION_WITH_BITLLM_RECEIPT_SELECTOR
    assert (len(sent_raw) - 4) % 32 == 0

    replay_ok, replayed_env, replay_reason = client.replay_bitllm_receipt(receipt)
    assert replay_ok is True
    assert replay_reason == REASON_APPROVED_HEX
    assert replayed_env is not None
    assert replayed_env.envelope_digest == pre_env.envelope_digest


def test_bitllm_g4_rejects_weights_sha256_mismatch_and_unregistered_model_fail_closed() -> None:
    """Enforça INV-ARKHE-09: weights_sha256 divergente/ausente ou modelo não registrado rejeitam fail-closed."""
    registry = InMemoryModelWeightsRegistry({MODEL_ID_BITLLM: CANONICAL_WEIGHTS_SHA256})
    sim = LocalActionGateSimulator(model_id=MODEL_ID_BITLLM, model_registry=registry)

    # A. weights_sha256 divergente do ModelRegistry -> REJECTED_MODEL_WEIGHTS_MISMATCH
    forged_gateway = BitLlmGatewayAdapter(
        backend=DeterministicBitLlmBackend(weights_sha256=FORGED_WEIGHTS_SHA256),
        client_private_key=CLIENT_PK,
        server_private_key=SERVER_PK,
    )
    client = ActionGateClient(
        model_id=MODEL_ID_BITLLM,
        bitllm_gateway=forged_gateway,
        model_registry=registry,
        bitllm_executor=sim.execute_with_bitllm_receipt,
    )
    res_mismatch = client.execute_action_with_bitllm(
        action="verify_quorum",
        goal="stabilize_cluster",
        anchor="state:degraded",
        telemetry={"cpu_usage": 0.5, "network_latency": 20.0},
        step_index=0,
        seed=DETERMINISTIC_SEED,
    )
    assert res_mismatch.approved is False
    assert res_mismatch.reason_code == REASON_REJECTED_MODEL_WEIGHTS_MISMATCH_HEX
    assert res_mismatch.terminal_state == TERMINAL_STATE_G_FAIL
    assert sim.last_nonce == 0
    assert len(sim.logs) == 0

    # B. weights_sha256 ausente/zerado -> REJECTED_MODEL_WEIGHTS_MISMATCH
    missing_weights_gateway = BitLlmGatewayAdapter(
        backend=DeterministicBitLlmBackend(weights_sha256=""),
        client_private_key=CLIENT_PK,
        server_private_key=SERVER_PK,
    )
    res_missing = client.execute_action_with_bitllm(
        action="verify_quorum",
        goal="stabilize_cluster",
        anchor="state:degraded",
        telemetry={"cpu_usage": 0.5, "network_latency": 20.0},
        step_index=0,
        seed=DETERMINISTIC_SEED,
        gateway=missing_weights_gateway,
    )
    assert res_missing.approved is False
    assert res_missing.reason_code == REASON_REJECTED_MODEL_WEIGHTS_MISMATCH_HEX
    assert sim.last_nonce == 0
    assert len(sim.logs) == 0

    # C. Modelo não registrado no ModelRegistry -> REJECTED_MODEL_WEIGHTS_MISMATCH (nunca fallback silencioso)
    unregistered_model = keccak256_hex(b"unregistered-shadow-model-v0")
    unreg_sim = LocalActionGateSimulator(model_id=unregistered_model, model_registry=registry)
    unreg_client = ActionGateClient(
        model_id=unregistered_model,
        bitllm_gateway=BitLlmGatewayAdapter(
            backend=DeterministicBitLlmBackend(weights_sha256=CANONICAL_WEIGHTS_SHA256),
            client_private_key=CLIENT_PK,
            server_private_key=SERVER_PK,
        ),
        model_registry=registry,
        bitllm_executor=unreg_sim.execute_with_bitllm_receipt,
    )
    res_unreg = unreg_client.execute_action_with_bitllm(
        action="verify_quorum",
        goal="stabilize_cluster",
        anchor="state:degraded",
        telemetry={"cpu_usage": 0.5, "network_latency": 20.0},
        step_index=0,
        seed=DETERMINISTIC_SEED,
    )
    assert res_unreg.approved is False
    assert res_unreg.reason_code == REASON_REJECTED_MODEL_WEIGHTS_MISMATCH_HEX
    assert unreg_sim.last_nonce == 0
    assert len(unreg_sim.logs) == 0

    # D. model_id omitido no ActionGateClient -> nunca cair no mock `chatevm-mock-v0`
    implicit_client = ActionGateClient(
        bitllm_gateway=forged_gateway,
        model_registry=registry,
        bitllm_executor=sim.execute_with_bitllm_receipt,
    )
    res_implicit = implicit_client.execute_action_with_bitllm(
        action="verify_quorum",
        goal="stabilize_cluster",
        anchor="state:degraded",
        telemetry={"cpu_usage": 0.5, "network_latency": 20.0},
        step_index=0,
        seed=DETERMINISTIC_SEED,
    )
    assert res_implicit.approved is False
    assert res_implicit.reason_code == REASON_REJECTED_MODEL_WEIGHTS_MISMATCH_HEX


def test_bitllm_g4_rejects_invalid_signature_high_s_and_tampered_envelope_fail_closed() -> None:
    """Enforça INV-ARKHE-09: assinatura inválida, high-s, quote inválido ou recibo adulterado -> REJECTED_INVALID_INFERENCE_RECEIPT."""
    registry = InMemoryModelWeightsRegistry({MODEL_ID_BITLLM: CANONICAL_WEIGHTS_SHA256})
    gateway = BitLlmGatewayAdapter(
        backend=DeterministicBitLlmBackend(weights_sha256=CANONICAL_WEIGHTS_SHA256),
        client_private_key=CLIENT_PK,
        server_private_key=SERVER_PK,
    )
    sim = LocalActionGateSimulator(model_id=MODEL_ID_BITLLM, model_registry=registry)
    client = ActionGateClient(
        model_id=MODEL_ID_BITLLM,
        bitllm_gateway=gateway,
        model_registry=registry,
        bitllm_executor=sim.execute_with_bitllm_receipt,
    )

    proposal_hash = keccak256_hex(b"proposal:tamper-suite")
    prompt = ActionGateClient.build_prompt(
        action="verify_quorum",
        goal="stabilize_cluster",
        anchor="state:healthy",
        telemetry={"cpu_usage": 0.2, "network_latency": 8.0},
        step_index=0,
    )
    valid_env = gateway.infer_and_sign(
        proposal_hash=proposal_hash,
        model_id=MODEL_ID_BITLLM,
        prompt=prompt,
        seed=DETERMINISTIC_SEED,
    )

    # 1. Assinatura `server_sig` corrompida
    bad_sig = bytearray(valid_env.receipt.server_sig)
    bad_sig[0] ^= 0xFF
    env_bad_sig = replace(valid_env, receipt=replace(valid_env.receipt, server_sig=bytes(bad_sig)))

    # 2. Assinatura ECDSA `high-s` (maleabilidade EIP-2)
    r_bytes = valid_env.receipt.client_sig[0:32]
    s_int = int.from_bytes(valid_env.receipt.client_sig[32:64], "big")
    high_s = (SECP256K1_N - s_int).to_bytes(32, "big")
    flipped_v = bytes([28 if valid_env.receipt.client_sig[64] == 27 else 27])
    env_high_s = replace(
        valid_env, receipt=replace(valid_env.receipt, client_sig=r_bytes + high_s + flipped_v)
    )

    # 3. `response_bytes` adulterado após assinatura
    env_bad_response = replace(
        valid_env,
        receipt=replace(valid_env.receipt, response_bytes=b"resposta-adulterada-sem-assinatura"),
    )

    # 4. Contabilização de tokens inconsistente
    env_bad_tokens = replace(valid_env, receipt=replace(valid_env.receipt, accounted_tokens=999999))

    # 5. `hardware_quote` ausente/vazio
    env_empty_quote = replace(valid_env, hardware_quote="")

    # 6. `client_signer == server_signer`
    env_same_signer = replace(
        valid_env,
        receipt=replace(valid_env.receipt, client_signer=valid_env.receipt.server_signer),
    )

    for tampered_env in (
        env_bad_sig,
        env_high_s,
        env_bad_response,
        env_bad_tokens,
        env_empty_quote,
        env_same_signer,
    ):
        res = client.execute_action_with_bitllm(
            action="verify_quorum",
            goal="stabilize_cluster",
            anchor="state:healthy",
            telemetry={"cpu_usage": 0.2, "network_latency": 8.0},
            step_index=0,
            seed=DETERMINISTIC_SEED,
            proposal_hash=proposal_hash,
            precomputed_envelope=tampered_env,
        )
        assert res.approved is False
        assert res.reason_code == REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX
        assert res.terminal_state == TERMINAL_STATE_G_FAIL
        assert sim.last_nonce == 0
        assert len(sim.logs) == 0

    # 7. Política exige TEE, mas envelope declara `UNATTESTED_LOCAL` -> rejeição fail-closed
    tee_client = ActionGateClient(
        model_id=MODEL_ID_BITLLM,
        bitllm_gateway=gateway,
        model_registry=registry,
        require_tee_attestation=True,
        bitllm_executor=sim.execute_with_bitllm_receipt,
    )
    res_unattested = tee_client.execute_action_with_bitllm(
        action="verify_quorum",
        goal="stabilize_cluster",
        anchor="state:healthy",
        telemetry={"cpu_usage": 0.2, "network_latency": 8.0},
        step_index=0,
        seed=DETERMINISTIC_SEED,
        proposal_hash=proposal_hash,
        precomputed_envelope=replace(valid_env, hardware_quote=UNATTESTED_LOCAL_HARDWARE_QUOTE),
        agency_tier=AgencyTier.EPISTEMIC_ADVISORY,
    )
    assert res_unattested.approved is False
    assert res_unattested.reason_code == REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX
    assert sim.last_nonce == 0


def test_bitllm_g4_rejects_inference_timeout_and_unavailable_registry_as_indeterminate() -> None:
    """Enforça INV-ARKHE-09: timeout de inferência ou ModelRegistry indisponível -> REJECTED_INDETERMINATE."""
    registry = InMemoryModelWeightsRegistry({MODEL_ID_BITLLM: CANONICAL_WEIGHTS_SHA256})
    sim = LocalActionGateSimulator(model_id=MODEL_ID_BITLLM, model_registry=registry)

    # A. Backend dispara TimeoutError explícito -> REJECTED_INDETERMINATE
    timeout_gateway = BitLlmGatewayAdapter(
        backend=DeterministicBitLlmBackend(raise_timeout=True),
        client_private_key=CLIENT_PK,
        server_private_key=SERVER_PK,
    )
    client_timeout = ActionGateClient(
        model_id=MODEL_ID_BITLLM,
        bitllm_gateway=timeout_gateway,
        model_registry=registry,
        bitllm_executor=sim.execute_with_bitllm_receipt,
    )
    res_timeout = client_timeout.execute_action_with_bitllm(
        action="verify_quorum",
        goal="stabilize_cluster",
        anchor="state:healthy",
        telemetry={"cpu_usage": 0.2, "network_latency": 8.0},
        step_index=0,
        seed=DETERMINISTIC_SEED,
        inference_timeout_secs=0.5,
    )
    assert res_timeout.approved is False
    assert res_timeout.reason_code == REASON_REJECTED_INDETERMINATE_HEX
    assert res_timeout.terminal_state == TERMINAL_STATE_G_FAIL
    assert sim.last_nonce == 0
    assert len(sim.logs) == 0

    # B. Backend excede orçamento de tempo (`sleep_secs > inference_timeout_secs`) -> REJECTED_INDETERMINATE
    slow_gateway = BitLlmGatewayAdapter(
        backend=DeterministicBitLlmBackend(sleep_secs=0.05),
        client_private_key=CLIENT_PK,
        server_private_key=SERVER_PK,
    )
    res_slow = client_timeout.execute_action_with_bitllm(
        action="verify_quorum",
        goal="stabilize_cluster",
        anchor="state:healthy",
        telemetry={"cpu_usage": 0.2, "network_latency": 8.0},
        step_index=0,
        seed=DETERMINISTIC_SEED,
        gateway=slow_gateway,
        inference_timeout_secs=0.01,
    )
    assert res_slow.approved is False
    assert res_slow.reason_code == REASON_REJECTED_INDETERMINATE_HEX
    assert sim.last_nonce == 0
    assert len(sim.logs) == 0

    # C. ModelRegistry indisponível -> REJECTED_INDETERMINATE
    ok_gateway = BitLlmGatewayAdapter(
        backend=DeterministicBitLlmBackend(weights_sha256=CANONICAL_WEIGHTS_SHA256),
        client_private_key=CLIENT_PK,
        server_private_key=SERVER_PK,
    )
    res_registry_down = client_timeout.execute_action_with_bitllm(
        action="verify_quorum",
        goal="stabilize_cluster",
        anchor="state:healthy",
        telemetry={"cpu_usage": 0.2, "network_latency": 8.0},
        step_index=0,
        seed=DETERMINISTIC_SEED,
        gateway=ok_gateway,
        model_registry=FailingModelRegistry(),
    )
    assert res_registry_down.approved is False
    assert res_registry_down.reason_code == REASON_REJECTED_INDETERMINATE_HEX
    assert sim.last_nonce == 0
    assert len(sim.logs) == 0

    # D. Replay com deriva não determinística deve falhar fechado
    drifting_gateway = BitLlmGatewayAdapter(
        backend=DeterministicBitLlmBackend(
            weights_sha256=CANONICAL_WEIGHTS_SHA256, drift_on_call=2
        ),
        client_private_key=CLIENT_PK,
        server_private_key=SERVER_PK,
    )
    client_drift = ActionGateClient(
        model_id=MODEL_ID_BITLLM,
        bitllm_gateway=drifting_gateway,
        model_registry=registry,
        bitllm_executor=sim.execute_with_bitllm_receipt,
    )
    approved_receipt = client_drift.execute_action_with_bitllm(
        action="verify_quorum",
        goal="stabilize_cluster",
        anchor="state:healthy",
        telemetry={"cpu_usage": 0.2, "network_latency": 8.0},
        step_index=0,
        seed=DETERMINISTIC_SEED,
    )
    assert approved_receipt.approved is True
    replay_ok, _, replay_reason = client_drift.replay_bitllm_receipt(approved_receipt)
    assert replay_ok is False
    assert replay_reason == REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX

    # Sanidade da codificação calldata para o recibo aprovado
    assert approved_receipt.inference_envelope is not None
    calldata = encode_execute_action_with_bitllm_receipt_calldata(
        proposal_hash=approved_receipt.proposal_hash,
        model_id=approved_receipt.model_id,
        nonce=approved_receipt.nonce,
        prompt=approved_receipt.prompt,
        signature=b"\x11" * 65,
        pubkey=b"\x22" * 20,
        bitllm_receipt=approved_receipt.inference_envelope.receipt,
    )
    raw = bytes.fromhex(calldata[2:])
    assert raw[:4] == _EXECUTE_ACTION_WITH_BITLLM_RECEIPT_SELECTOR
    assert (len(raw) - 4) % 32 == 0
