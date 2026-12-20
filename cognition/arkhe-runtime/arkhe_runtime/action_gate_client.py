"""Cliente fino do seam `ActionGate` (AGIEVM Stages 1 e 3).

Conecta a ação primitiva selecionada pelo planejador HTN ao contrato `ActionGate.sol`
via `executeRequestV2` (JSON-RPC/Anvil ou executor determinístico local), preservando
`actionScope`, `planId`, `stepIndex` e `parentReceiptHash` (derivado de `causal_parents`),
e retornando um `ActionGateReceipt` com `chat_seed`, `model_id`, `receipt_hash`,
`parent_hash`, `sequence` e `mmr_root` prontos para verificação externa via `replay()`.
"""

from __future__ import annotations

import json
import time
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from arkhe_runtime.episodic_memory import (
    RECEIPT_ANCHORED_TOPIC0,
    ZERO_BYTES32_HEX,
    EpisodicMemoryAdapter,
    compute_mmr_root,
    decode_receipt_anchored_log,
    keccak256,
    keccak256_hex,
)
from arkhe_runtime.wormgraph_client import ActionGateExecutionResult

SCHEME_ECDSA_SECP256K1_HEX = keccak256_hex(b"ECDSA_SECP256K1")
REASON_APPROVED_HEX = keccak256_hex(b"APPROVED")
DEFAULT_ACTION_SCOPE_HEX = keccak256_hex(b"scope:agievm:local-default")
CAP_HTN_STEP = 1 << 4
REASON_G_FAIL_HEX = keccak256_hex(b"G_FAIL")
REASON_REJECTED_SEAM_S7_MISSING_HEX = keccak256_hex(b"REJECTED_SEAM_S7_MISSING")
REASON_REJECTED_SEAM_S7_FAILED_HEX = keccak256_hex(b"REJECTED_SEAM_S7_FAILED")
REASON_RECEIPT_UNMINED_HEX = keccak256_hex(b"RECEIPT_UNMINED")
REASON_TX_REVERTED_HEX = keccak256_hex(b"TX_REVERTED")
REASON_ANCHOR_LOG_MISSING_HEX = keccak256_hex(b"ANCHOR_LOG_MISSING")
REASON_RECEIPT_BINDING_MISMATCH_HEX = keccak256_hex(b"RECEIPT_BINDING_MISMATCH")
REASON_ANCHOR_ADDRESS_UNBOUND_HEX = keccak256_hex(b"ANCHOR_ADDRESS_UNBOUND")

TERMINAL_STATE_E_EXEC = "E_EXEC"
TERMINAL_STATE_G_FAIL = "G_FAIL"

_ACTION_REQUEST_V2_TYPE = (
    "(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32,uint256,bytes32,bytes32,uint8,"
    "string,bytes32,bytes32,bytes,bytes32[],bytes,"
    "(uint256[2],uint256[2][2],uint256[2],uint256[2],bytes32,bytes),"
    "bytes32,bytes32,uint256,bytes32)"
)
_EXECUTE_REQUEST_V2_SELECTOR = keccak256(
    f"executeRequestV2({_ACTION_REQUEST_V2_TYPE})".encode("ascii")
)[:4]
_COMPUTE_REQUEST_V2_MESSAGE_HASH_SELECTOR = keccak256(
    f"computeRequestV2MessageHash({_ACTION_REQUEST_V2_TYPE})".encode("ascii")
)[:4]
_EXECUTE_ACTION_SELECTOR = keccak256(
    b"executeAction(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32)"
)[:4]
_COMPUTE_MESSAGE_HASH_SELECTOR = keccak256(b"computeMessageHash(bytes32,bytes32,uint256,bytes)")[:4]
_RECEIPT_ANCHOR_SELECTOR = keccak256(b"receiptAnchor()")[:4]
_ZERO_ADDRESS_HEX = "0x" + ("00" * 20)


def _normalize_hex(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = value.strip().lower()
    if not cleaned:
        return ""
    return cleaned if cleaned.startswith("0x") else "0x" + cleaned


def _normalize_nonzero_address(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 40:
        return None
    try:
        bytes.fromhex(cleaned)
    except ValueError:
        return None
    addr = "0x" + cleaned
    return None if addr == _ZERO_ADDRESS_HEX else addr


def _decode_abi_address(raw_hex: Any) -> str | None:
    if not isinstance(raw_hex, str):
        return None
    cleaned = raw_hex.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64:
        return None
    try:
        bytes.fromhex(cleaned)
    except ValueError:
        return None
    if cleaned[:24] != "0" * 24:
        return None
    return _normalize_nonzero_address("0x" + cleaned[24:])


@dataclass(frozen=True)
class ActionGateReceipt:
    """Recibo de execução retornado pelo seam `ActionGate`."""

    approved: bool
    reason_code: str
    receipt_hash: str
    parent_hash: str
    model_id: str
    chat_seed: str
    reply_hash: str
    reply: bytes
    sequence: int
    mmr_root: str
    proposal_hash: str
    nonce: int
    prompt: bytes
    action: str
    tx_hash: str | None = None
    action_scope: str = ZERO_BYTES32_HEX
    plan_id: str = ZERO_BYTES32_HEX
    step_index: int = 0
    parent_receipt_hash: str = ZERO_BYTES32_HEX
    causal_parents: tuple[str, ...] = ()
    seam_s7_approved: bool = False
    seam_s7_digest: str = ZERO_BYTES32_HEX
    terminal_state: str = ""

    def resolved_terminal_state(self) -> str:
        if self.terminal_state:
            return self.terminal_state
        if self.approved and self.seam_s7_approved:
            return TERMINAL_STATE_E_EXEC
        return TERMINAL_STATE_G_FAIL

    def to_dict(self) -> dict[str, Any]:
        return {
            "approved": self.approved,
            "reason_code": self.reason_code,
            "terminal_state": self.resolved_terminal_state(),
            "seam_s7_approved": bool(self.seam_s7_approved),
            "seam_s7_digest": self.seam_s7_digest,
            "receipt_hash": self.receipt_hash,
            "parent_hash": self.parent_hash,
            "model_id": self.model_id,
            "chat_seed": self.chat_seed,
            "reply_hash": self.reply_hash,
            "reply_hex": "0x" + self.reply.hex(),
            "sequence": self.sequence,
            "mmr_root": self.mmr_root,
            "proposal_hash": self.proposal_hash,
            "nonce": self.nonce,
            "prompt_hex": "0x" + self.prompt.hex(),
            "action": self.action,
            "tx_hash": self.tx_hash,
            "action_scope": self.action_scope,
            "plan_id": self.plan_id,
            "step_index": self.step_index,
            "parent_receipt_hash": self.parent_receipt_hash,
            "causal_parents": list(self.causal_parents),
        }


def build_g_fail_payload(
    cause_code: str,
    *,
    reason: str = "",
    s3_approved: bool = False,
    seam_s7_approved: bool = False,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Contrato canônico de resposta fail-closed para curto-circuito `G_FAIL`."""
    meta = dict(metadata) if metadata is not None else {}
    meta.update(
        {
            "terminal_state": TERMINAL_STATE_G_FAIL,
            "cause_code": cause_code,
            "s3_approved": bool(s3_approved),
            "seam_s7_approved": bool(seam_s7_approved),
        }
    )
    if reason:
        meta["reason"] = reason
    return {
        "approved": False,
        "terminal_state": TERMINAL_STATE_G_FAIL,
        "reason_code": REASON_G_FAIL_HEX,
        "cause_code": cause_code,
        "s3_approved": bool(s3_approved),
        "seam_s7_approved": bool(seam_s7_approved),
        "receipt_hash": None,
        "chat_seed": None,
        "reply_hash": None,
        "reply": "",
        "metadata": meta,
    }


def _pad32_bytes(data: bytes) -> bytes:
    rem = len(data) % 32
    if rem == 0:
        return data
    return data + (b"\x00" * (32 - rem))


def _encode_uint256(value: int) -> bytes:
    return int(value).to_bytes(32, "big")


def _encode_bytes32(hex_value: str) -> bytes:
    cleaned = hex_value[2:] if hex_value.startswith("0x") else hex_value
    raw = bytes.fromhex(cleaned)
    if len(raw) != 32:
        raise ValueError(f"bytes32 inválido: esperado 32 bytes, obtido {len(raw)}")
    return raw


def _normalize_bytes32_hex(value: str | None) -> str:
    """Normaliza uma string para `bytes32` hexadecimal (`0x` + 64 hex chars).

    Strings hexadecimais de 32 bytes são preservadas em minúsculas; identificadores
    textuais arbitrários são derivados deterministicamente via Keccak-256.
    """
    if value is None or value == "":
        return ZERO_BYTES32_HEX
    cleaned = value[2:] if value.startswith(("0x", "0X")) else value
    if len(cleaned) == 64:
        try:
            bytes.fromhex(cleaned)
            return "0x" + cleaned.lower()
        except ValueError:
            pass
    return keccak256_hex(value.encode("utf-8"))


def _encode_dynamic_bytes(data: bytes) -> bytes:
    return _encode_uint256(len(data)) + _pad32_bytes(data)


def _normalize_bytes32_or_hash(value: str | None) -> str:
    """Normaliza uma string hex de 32 bytes ou gera seu keccak256 canônico."""
    if not value:
        return ZERO_BYTES32_HEX
    cleaned = value.strip()
    raw_hex = cleaned[2:] if cleaned.startswith(("0x", "0X")) else cleaned
    if len(raw_hex) == 64:
        try:
            bytes.fromhex(raw_hex)
            return "0x" + raw_hex.lower()
        except ValueError:
            pass
    return keccak256_hex(cleaned.encode("utf-8"))


def _resolve_parent_receipt_hash(
    parent_receipt_hash: str | None,
    causal_parents: tuple[str, ...] | list[str] = (),
) -> str:
    if parent_receipt_hash:
        return _normalize_bytes32_or_hash(parent_receipt_hash)
    for parent in reversed(tuple(causal_parents)):
        if parent and str(parent).strip():
            return _normalize_bytes32_or_hash(str(parent))
    return ZERO_BYTES32_HEX


def _encode_empty_dual_factor_proof() -> bytes:
    # DualFactorProof: uint256[2] a, uint256[2][2] b, uint256[2] c, uint256[2] publicInputs, bytes32 workloadId, bytes teeAttestation
    # Cabeçalho de 12 palavras (384 bytes): 11 palavras zeradas + offset 384 + bytes vazios (32 bytes).
    return (b"\x00" * (32 * 11)) + _encode_uint256(32 * 12) + _encode_dynamic_bytes(b"")


def _encode_action_request_v2_struct(
    *,
    proposal_hash: str,
    model_id: str,
    nonce: int,
    prompt: bytes,
    signature: bytes = b"",
    pubkey: bytes = b"",
    signature_scheme: str = SCHEME_ECDSA_SECP256K1_HEX,
    capability_flags: int = 0,
    skill_id: str = ZERO_BYTES32_HEX,
    skill_hash: str = ZERO_BYTES32_HEX,
    action_type: int = 0,
    dapp_name: str = "",
    proof_scheme_id: str = ZERO_BYTES32_HEX,
    workload_id: str = ZERO_BYTES32_HEX,
    proof_envelope: bytes = b"",
    proof_public_inputs: tuple[str, ...] = (),
    tee_attestation: bytes = b"",
    action_scope: str = ZERO_BYTES32_HEX,
    plan_id: str = ZERO_BYTES32_HEX,
    step_index: int = 0,
    parent_receipt_hash: str = ZERO_BYTES32_HEX,
) -> bytes:
    """Codifica o argumento único `ActionRequestV2` (tupla dinâmica de 22 campos)."""
    prompt_enc = _encode_dynamic_bytes(prompt)
    sig_enc = _encode_dynamic_bytes(signature)
    pubkey_enc = _encode_dynamic_bytes(pubkey)
    dapp_enc = _encode_dynamic_bytes(dapp_name.encode("utf-8"))
    proof_env_enc = _encode_dynamic_bytes(proof_envelope)
    proof_inputs_enc = _encode_uint256(len(proof_public_inputs)) + b"".join(
        _encode_bytes32(item) for item in proof_public_inputs
    )
    tee_enc = _encode_dynamic_bytes(tee_attestation)
    dual_factor_enc = _encode_empty_dual_factor_proof()

    head_size = 32 * 22
    prompt_offset = head_size
    sig_offset = prompt_offset + len(prompt_enc)
    pubkey_offset = sig_offset + len(sig_enc)
    dapp_offset = pubkey_offset + len(pubkey_enc)
    proof_env_offset = dapp_offset + len(dapp_enc)
    proof_inputs_offset = proof_env_offset + len(proof_env_enc)
    tee_offset = proof_inputs_offset + len(proof_inputs_enc)
    dual_factor_offset = tee_offset + len(tee_enc)

    head = (
        _encode_bytes32(proposal_hash)
        + _encode_bytes32(model_id)
        + _encode_uint256(nonce)
        + _encode_uint256(prompt_offset)
        + _encode_uint256(sig_offset)
        + _encode_uint256(pubkey_offset)
        + _encode_bytes32(signature_scheme)
        + _encode_uint256(capability_flags)
        + _encode_bytes32(skill_id)
        + _encode_bytes32(skill_hash)
        + _encode_uint256(action_type)
        + _encode_uint256(dapp_offset)
        + _encode_bytes32(proof_scheme_id)
        + _encode_bytes32(workload_id)
        + _encode_uint256(proof_env_offset)
        + _encode_uint256(proof_inputs_offset)
        + _encode_uint256(tee_offset)
        + _encode_uint256(dual_factor_offset)
        + _encode_bytes32(action_scope)
        + _encode_bytes32(plan_id)
        + _encode_uint256(step_index)
        + _encode_bytes32(parent_receipt_hash)
    )
    tail = (
        prompt_enc
        + sig_enc
        + pubkey_enc
        + dapp_enc
        + proof_env_enc
        + proof_inputs_enc
        + tee_enc
        + dual_factor_enc
    )
    return _encode_uint256(32) + head + tail


def encode_compute_request_v2_message_hash_calldata(
    *,
    proposal_hash: str,
    model_id: str,
    nonce: int,
    prompt: bytes,
    pubkey: bytes = b"",
    signature_scheme: str = SCHEME_ECDSA_SECP256K1_HEX,
    capability_flags: int = 0,
    action_scope: str = ZERO_BYTES32_HEX,
    plan_id: str = ZERO_BYTES32_HEX,
    step_index: int = 0,
    parent_receipt_hash: str = ZERO_BYTES32_HEX,
) -> str:
    """Codifica calldata para `ActionGate.computeRequestV2MessageHash(ActionRequestV2)`."""
    encoded = _encode_action_request_v2_struct(
        proposal_hash=proposal_hash,
        model_id=model_id,
        nonce=nonce,
        prompt=prompt,
        signature=b"",
        pubkey=pubkey,
        signature_scheme=signature_scheme,
        capability_flags=capability_flags,
        action_scope=action_scope,
        plan_id=plan_id,
        step_index=step_index,
        parent_receipt_hash=parent_receipt_hash,
    )
    return "0x" + (_COMPUTE_REQUEST_V2_MESSAGE_HASH_SELECTOR + encoded).hex()


def encode_execute_request_v2_calldata(
    *,
    proposal_hash: str,
    model_id: str,
    nonce: int,
    prompt: bytes,
    signature: bytes,
    pubkey: bytes,
    signature_scheme: str = SCHEME_ECDSA_SECP256K1_HEX,
    capability_flags: int = 0,
    action_scope: str = ZERO_BYTES32_HEX,
    plan_id: str = ZERO_BYTES32_HEX,
    step_index: int = 0,
    parent_receipt_hash: str = ZERO_BYTES32_HEX,
) -> str:
    """Codifica calldata para `ActionGate.executeRequestV2(ActionRequestV2)`."""
    encoded = _encode_action_request_v2_struct(
        proposal_hash=proposal_hash,
        model_id=model_id,
        nonce=nonce,
        prompt=prompt,
        signature=signature,
        pubkey=pubkey,
        signature_scheme=signature_scheme,
        capability_flags=capability_flags,
        action_scope=action_scope,
        plan_id=plan_id,
        step_index=step_index,
        parent_receipt_hash=parent_receipt_hash,
    )
    return "0x" + (_EXECUTE_REQUEST_V2_SELECTOR + encoded).hex()


def encode_compute_message_hash_calldata(
    proposal_hash: str,
    model_id: str,
    nonce: int,
    prompt: bytes,
) -> str:
    head = (
        _encode_bytes32(proposal_hash)
        + _encode_bytes32(model_id)
        + _encode_uint256(nonce)
        + _encode_uint256(32 * 4)
    )
    tail = _encode_dynamic_bytes(prompt)
    return "0x" + (_COMPUTE_MESSAGE_HASH_SELECTOR + head + tail).hex()


def encode_execute_action_calldata(
    proposal_hash: str,
    model_id: str,
    nonce: int,
    prompt: bytes,
    signature: bytes,
    pubkey: bytes,
    signature_scheme: str = SCHEME_ECDSA_SECP256K1_HEX,
) -> str:
    prompt_enc = _encode_dynamic_bytes(prompt)
    sig_enc = _encode_dynamic_bytes(signature)
    pubkey_enc = _encode_dynamic_bytes(pubkey)

    head_size = 32 * 7
    prompt_offset = head_size
    sig_offset = prompt_offset + len(prompt_enc)
    pubkey_offset = sig_offset + len(sig_enc)

    head = (
        _encode_bytes32(proposal_hash)
        + _encode_bytes32(model_id)
        + _encode_uint256(nonce)
        + _encode_uint256(prompt_offset)
        + _encode_uint256(sig_offset)
        + _encode_uint256(pubkey_offset)
        + _encode_bytes32(signature_scheme)
    )
    return "0x" + (_EXECUTE_ACTION_SELECTOR + head + prompt_enc + sig_enc + pubkey_enc).hex()


def _json_rpc(rpc_url: str, method: str, params: list[Any], timeout_secs: float = 10.0) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        separators=(",", ":"),
    ).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    if "error" in body and body["error"] is not None:
        raise RuntimeError(f"erro JSON-RPC em {method}: {body['error']}")
    return body.get("result")


def _sign_digest_secp256k1(private_key_hex: str, digest_hex: str) -> tuple[bytes, bytes]:
    """Assina um digest de 32 bytes em secp256k1 (low-s) e retorna `(signature_65b, signer_address_20b)`."""
    from eth_account import Account  # type: ignore[import-not-found]
    from eth_keys import keys  # type: ignore[import-not-found]

    pk_clean = private_key_hex[2:] if private_key_hex.startswith("0x") else private_key_hex
    pk_bytes = bytes.fromhex(pk_clean)
    digest_bytes = _encode_bytes32(digest_hex)

    priv_key = keys.PrivateKey(pk_bytes)
    sig = priv_key.sign_msg_hash(digest_bytes)
    # Normaliza para low-s exigido por OpenZeppelin ECDSA.tryRecover.
    secp256k1_n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    secp256k1_half_n = secp256k1_n >> 1
    r = sig.r
    s = sig.s
    v = sig.v + 27 if sig.v in (0, 1) else sig.v
    if s > secp256k1_half_n:
        s = secp256k1_n - s
        v = 28 if v == 27 else 27

    sig_bytes = r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])
    signer_addr = Account.from_key(pk_bytes).address
    pubkey_bytes = bytes.fromhex(signer_addr[2:])
    return sig_bytes, pubkey_bytes


class ActionGateClient:
    """Seam de envio de ações primitivas aprovadas pelo HTN ao contrato `ActionGate.sol` via `executeRequestV2`."""

    def __init__(
        self,
        *,
        rpc_url: str | None = None,
        gate_address: str | None = None,
        anchor_address: str | None = None,
        model_id: str | None = None,
        private_key: str | None = None,
        sender_address: str | None = None,
        action_scope: str | None = None,
        plan_id: str | None = None,
        default_plan_id: str | None = None,
        enable_htn_step: bool = False,
        executor: Callable[[str, str, int, bytes], ActionGateReceipt] | None = None,
        starting_nonce: int = 0,
        timeout_secs: float = 10.0,
        receipt_poll_attempts: int = 5,
        receipt_poll_interval_secs: float = 0.2,
    ) -> None:
        self.rpc_url = rpc_url
        self.gate_address = gate_address
        self.anchor_address = anchor_address.lower() if anchor_address else None
        self.model_id = model_id or keccak256_hex(b"chatevm-mock-v0")
        self.private_key = private_key
        self.sender_address = sender_address
        self.action_scope = (
            _normalize_bytes32_or_hash(action_scope) if action_scope else DEFAULT_ACTION_SCOPE_HEX
        )
        effective_plan = plan_id or default_plan_id
        self.plan_id = _normalize_bytes32_or_hash(effective_plan) if effective_plan else None
        self.default_plan_id = self.plan_id
        self.enable_htn_step = bool(enable_htn_step)
        self._executor = executor
        self._nonce = int(starting_nonce)
        self.timeout_secs = float(timeout_secs)
        self.last_request_v2: dict[str, Any] | None = None
        self.receipt_poll_attempts = max(1, int(receipt_poll_attempts))
        self.receipt_poll_interval_secs = max(0.0, float(receipt_poll_interval_secs))

    def _resolve_anchor_address(self) -> str | None:
        """Resolve e valida em modo fail-closed o endereço `receiptAnchor()` do `ActionGate`."""
        if self.anchor_address is not None:
            return _normalize_nonzero_address(self.anchor_address)
        if not self.rpc_url or not self.gate_address:
            return None
        try:
            raw_anchor = _json_rpc(
                self.rpc_url,
                "eth_call",
                [
                    {"to": self.gate_address, "data": "0x" + _RECEIPT_ANCHOR_SELECTOR.hex()},
                    "latest",
                ],
                timeout_secs=self.timeout_secs,
            )
        except Exception:
            return None
        resolved = _decode_abi_address(raw_anchor)
        if resolved is None:
            return None
        self.anchor_address = resolved
        return resolved

    def _verify_mined_receipt(
        self,
        tx_hash: str,
        expected_receipt_hash: str,
        expected_model_id: str,
        expected_chat_seed: str,
    ) -> tuple[bool, str, str, str, str, str, int, str]:
        """Consulta e valida o recibo minerado e o evento `ReceiptAnchored` em modo fail-closed.

        Retorna `(verified, reason_code, receipt_hash, parent_hash, model_id, chat_seed, sequence, mmr_root)`.
        """
        resolved_anchor = self._resolve_anchor_address()
        if resolved_anchor is None:
            return (
                False,
                REASON_ANCHOR_ADDRESS_UNBOUND_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                0,
                ZERO_BYTES32_HEX,
            )

        tx_receipt: Any = None
        for attempt in range(self.receipt_poll_attempts):
            tx_receipt = _json_rpc(
                self.rpc_url,  # type: ignore[arg-type]
                "eth_getTransactionReceipt",
                [tx_hash],
                timeout_secs=self.timeout_secs,
            )
            if isinstance(tx_receipt, dict):
                break
            if attempt + 1 < self.receipt_poll_attempts and self.receipt_poll_interval_secs > 0.0:
                time.sleep(self.receipt_poll_interval_secs)

        if not isinstance(tx_receipt, dict):
            return (
                False,
                REASON_RECEIPT_UNMINED_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                0,
                ZERO_BYTES32_HEX,
            )

        if str(tx_receipt.get("status", "")).lower() != "0x1":
            return (
                False,
                REASON_TX_REVERTED_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                0,
                ZERO_BYTES32_HEX,
            )

        expected_tx_hash = _normalize_hex(tx_hash)
        expected_gate = _normalize_nonzero_address(self.gate_address)
        expected_rh = _normalize_hex(expected_receipt_hash)
        expected_mid = _normalize_hex(expected_model_id)
        expected_seed = _normalize_hex(expected_chat_seed)

        receipt_tx_hash = _normalize_hex(tx_receipt.get("transactionHash"))
        receipt_to = _normalize_nonzero_address(tx_receipt.get("to"))
        if (
            not expected_tx_hash
            or expected_gate is None
            or receipt_tx_hash != expected_tx_hash
            or receipt_to != expected_gate
            or expected_rh in ("", ZERO_BYTES32_HEX)
            or expected_mid in ("", ZERO_BYTES32_HEX)
            or expected_seed in ("", ZERO_BYTES32_HEX)
        ):
            return (
                False,
                REASON_RECEIPT_BINDING_MISMATCH_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                0,
                ZERO_BYTES32_HEX,
            )

        saw_binding_mismatch = False
        for log in tx_receipt.get("logs") or []:
            if not isinstance(log, dict):
                continue
            topics = log.get("topics") or []
            if not topics or str(topics[0]).lower() != RECEIPT_ANCHORED_TOPIC0:
                continue
            if _normalize_nonzero_address(log.get("address")) != resolved_anchor:
                saw_binding_mismatch = True
                continue
            if (
                log.get("transactionHash") is not None
                and _normalize_hex(log.get("transactionHash")) != expected_tx_hash
            ):
                saw_binding_mismatch = True
                continue
            try:
                anchored = decode_receipt_anchored_log(log)
            except Exception:
                saw_binding_mismatch = True
                continue
            if (
                anchored.receipt_hash != expected_rh
                or anchored.model_id != expected_mid
                or anchored.chat_seed != expected_seed
            ):
                saw_binding_mismatch = True
                continue
            if (
                anchored.sequence > 0
                and anchored.mmr_root != ZERO_BYTES32_HEX
                and anchored.receipt_hash != ZERO_BYTES32_HEX
            ):
                return (
                    True,
                    REASON_APPROVED_HEX,
                    anchored.receipt_hash,
                    anchored.parent_hash,
                    anchored.model_id,
                    anchored.chat_seed,
                    anchored.sequence,
                    anchored.mmr_root,
                )
            saw_binding_mismatch = True

        return (
            False,
            REASON_RECEIPT_BINDING_MISMATCH_HEX
            if saw_binding_mismatch
            else REASON_ANCHOR_LOG_MISSING_HEX,
            ZERO_BYTES32_HEX,
            ZERO_BYTES32_HEX,
            ZERO_BYTES32_HEX,
            ZERO_BYTES32_HEX,
            0,
            ZERO_BYTES32_HEX,
        )

    @staticmethod
    def build_prompt(
        *,
        action: str,
        goal: str,
        anchor: str,
        telemetry: Mapping[str, Any],
        step_index: int,
    ) -> bytes:
        payload = {
            "action": action,
            "anchor": anchor,
            "cpu_usage": float(telemetry.get("cpu_usage", 0.0)),
            "goal": goal,
            "network_latency": float(telemetry.get("network_latency", 0.0)),
            "step_index": int(step_index),
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def execute_action(
        self,
        *,
        action: str,
        goal: str,
        anchor: str,
        telemetry: Mapping[str, Any],
        step_index: int,
        causal_parents: tuple[str, ...] = (),
        action_scope: str | None = None,
        plan_id: str | None = None,
        parent_receipt_hash: str | None = None,
        enable_htn_step: bool | None = None,
    ) -> ActionGateReceipt:
        """Executa a ação primitiva selecionada via `ActionGate.executeRequestV2` e retorna o recibo ancorado."""
        self._nonce += 1
        nonce = self._nonce
        resolved_step_index = int(step_index)
        resolved_parents = tuple(str(parent) for parent in causal_parents)
        resolved_scope = (
            _normalize_bytes32_or_hash(action_scope) if action_scope else self.action_scope
        )
        resolved_plan_id = (
            _normalize_bytes32_or_hash(plan_id)
            if plan_id
            else (self.plan_id or keccak256_hex(f"{goal}:{anchor}".encode()))
        )
        resolved_parent_receipt = _resolve_parent_receipt_hash(
            parent_receipt_hash, resolved_parents
        )
        use_htn_cap = self.enable_htn_step if enable_htn_step is None else bool(enable_htn_step)
        capability_flags = CAP_HTN_STEP if use_htn_cap else 0

        prompt = self.build_prompt(
            action=action,
            goal=goal,
            anchor=anchor,
            telemetry=telemetry,
            step_index=resolved_step_index,
        )
        proposal_hash = keccak256_hex(
            f"{goal}:{anchor}:{action}:{resolved_step_index}:{nonce}".encode()
        )

        self.last_request_v2 = {
            "proposal_hash": proposal_hash,
            "model_id": self.model_id,
            "nonce": nonce,
            "capability_flags": capability_flags,
            "action_scope": resolved_scope,
            "plan_id": resolved_plan_id,
            "step_index": resolved_step_index,
            "parent_receipt_hash": resolved_parent_receipt,
            "causal_parents": resolved_parents,
        }

        if self._executor is not None:
            receipt = self._executor(proposal_hash, action, nonce, prompt)
            return replace(
                receipt,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
            )

        if not self.rpc_url or not self.gate_address or not self.private_key:
            raise RuntimeError(
                "ActionGateClient requer rpc_url, gate_address e private_key (ou executor customizado)"
            )

        if self._resolve_anchor_address() is None:
            return ActionGateReceipt(
                approved=False,
                reason_code=REASON_ANCHOR_ADDRESS_UNBOUND_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=ZERO_BYTES32_HEX,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=None,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
            )

        msg_hash_calldata = encode_compute_request_v2_message_hash_calldata(
            proposal_hash=proposal_hash,
            model_id=self.model_id,
            nonce=nonce,
            prompt=prompt,
            signature_scheme=SCHEME_ECDSA_SECP256K1_HEX,
            capability_flags=capability_flags,
            action_scope=resolved_scope,
            plan_id=resolved_plan_id,
            step_index=resolved_step_index,
            parent_receipt_hash=resolved_parent_receipt,
        )
        digest_hex = _json_rpc(
            self.rpc_url,
            "eth_call",
            [{"to": self.gate_address, "data": msg_hash_calldata}, "latest"],
            timeout_secs=self.timeout_secs,
        )
        signature, pubkey = _sign_digest_secp256k1(self.private_key, digest_hex)

        tx_calldata = encode_execute_request_v2_calldata(
            proposal_hash=proposal_hash,
            model_id=self.model_id,
            nonce=nonce,
            prompt=prompt,
            signature=signature,
            pubkey=pubkey,
            signature_scheme=SCHEME_ECDSA_SECP256K1_HEX,
            capability_flags=capability_flags,
            action_scope=resolved_scope,
            plan_id=resolved_plan_id,
            step_index=resolved_step_index,
            parent_receipt_hash=resolved_parent_receipt,
        )
        from_addr = self.sender_address or ("0x" + pubkey.hex())

        # Executa eth_call primeiro para extrair GateResult (approved, reasonCode, replyHash, reply).
        call_result_hex = _json_rpc(
            self.rpc_url,
            "eth_call",
            [{"from": from_addr, "to": self.gate_address, "data": tx_calldata}, "latest"],
            timeout_secs=self.timeout_secs,
        )
        approved, reason_code, receipt_hash, chat_seed, reply_hash, reply = _decode_gate_result(
            call_result_hex
        )

        # Falha fechada: pré-voo rejeitado não transmite eth_sendTransaction.
        if not approved:
            return ActionGateReceipt(
                approved=False,
                reason_code=reason_code,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=None,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
            )

        tx_hash = _json_rpc(
            self.rpc_url,
            "eth_sendTransaction",
            [{"from": from_addr, "to": self.gate_address, "data": tx_calldata, "gas": "0x2dc6c0"}],
            timeout_secs=self.timeout_secs,
        )
        tx_hash_str = str(tx_hash) if tx_hash else None
        if not tx_hash_str:
            return ActionGateReceipt(
                approved=False,
                reason_code=REASON_RECEIPT_UNMINED_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=None,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
            )

        (
            verified,
            verify_reason,
            anchored_receipt_hash,
            parent_hash,
            anchored_model_id,
            anchored_chat_seed,
            sequence,
            mmr_root,
        ) = self._verify_mined_receipt(
            tx_hash_str,
            expected_receipt_hash=receipt_hash,
            expected_model_id=self.model_id,
            expected_chat_seed=chat_seed,
        )

        if not verified:
            return ActionGateReceipt(
                approved=False,
                reason_code=verify_reason,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=ZERO_BYTES32_HEX,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=tx_hash_str,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
            )

        return ActionGateReceipt(
            approved=True,
            reason_code=reason_code,
            receipt_hash=anchored_receipt_hash,
            parent_hash=parent_hash,
            model_id=anchored_model_id,
            chat_seed=anchored_chat_seed,
            reply_hash=reply_hash,
            reply=reply,
            sequence=sequence,
            mmr_root=mmr_root,
            proposal_hash=proposal_hash,
            nonce=nonce,
            prompt=prompt,
            action=action,
            tx_hash=tx_hash_str,
            action_scope=resolved_scope,
            plan_id=resolved_plan_id,
            step_index=resolved_step_index,
            parent_receipt_hash=resolved_parent_receipt,
            causal_parents=resolved_parents,
            seam_s7_approved=True,
            seam_s7_digest=keccak256_hex(
                b"SEAM_S7:"
                + _encode_bytes32(anchored_receipt_hash)
                + _encode_bytes32(self.model_id)
            ),
            terminal_state=TERMINAL_STATE_E_EXEC,
        )


def _decode_gate_result(raw_hex: str) -> tuple[bool, str, str, str, str, bytes]:
    data = bytes.fromhex(raw_hex[2:] if raw_hex.startswith("0x") else raw_hex)
    if len(data) < 32 * 7:
        raise RuntimeError(
            f"retorno ABI inválido de ActionGate.executeRequestV2 ({len(data)} bytes)"
        )
    # GateResult é uma tupla dinâmica: word 0 é o offset da struct (0x20).
    struct_offset = int.from_bytes(data[0:32], "big")
    base = data[struct_offset:]
    approved = int.from_bytes(base[0:32], "big") != 0
    reason_code = "0x" + base[32:64].hex()
    receipt_hash = "0x" + base[64:96].hex()
    chat_seed = "0x" + base[96:128].hex()
    reply_hash = "0x" + base[128:160].hex()
    reply_offset = int.from_bytes(base[160:192], "big")
    reply_len = int.from_bytes(base[reply_offset : reply_offset + 32], "big")
    reply = base[reply_offset + 32 : reply_offset + 32 + reply_len]
    return approved, reason_code, receipt_hash, chat_seed, reply_hash, reply


class LocalActionGateSimulator:
    """Simulador determinístico em memória de `ActionGate` + `WormGraphReceiptAnchor` para testes unitários."""

    def __init__(
        self,
        *,
        model_id: str | None = None,
        reply: bytes = b"local-agievm-reply",
        seed_salt: bytes = b"local-agievm-salt",
        veto_actions: set[str] | None = None,
        seam_s7_enabled: bool = True,
    ) -> None:
        self.model_id = model_id or keccak256_hex(b"chatevm-mock-v0")
        self.reply = reply
        self.seed_salt = seed_salt
        self.veto_actions = set(veto_actions or set())
        self.seam_s7_enabled = bool(seam_s7_enabled)
        self.logs: list[dict[str, Any]] = []
        self._leaves: list[str] = []
        self._latest_receipt_hash = ZERO_BYTES32_HEX

    def execute(
        self, proposal_hash: str, action: str, nonce: int, prompt: bytes
    ) -> ActionGateReceipt:
        if action in self.veto_actions:
            return ActionGateReceipt(
                approved=False,
                reason_code=keccak256_hex(b"REJECTED_SAFETY_PLANE"),
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                seam_s7_approved=False,
                seam_s7_digest=ZERO_BYTES32_HEX,
                terminal_state=TERMINAL_STATE_G_FAIL,
            )

        if not getattr(self, "seam_s7_enabled", True):
            return ActionGateReceipt(
                approved=False,
                reason_code=REASON_REJECTED_SEAM_S7_FAILED_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                seam_s7_approved=False,
                seam_s7_digest=ZERO_BYTES32_HEX,
                terminal_state=TERMINAL_STATE_G_FAIL,
            )

        chat_seed = keccak256_hex(self.seed_salt + prompt)
        reply_hash = keccak256_hex(self.reply)
        seam_s7_digest = keccak256_hex(
            b"SEAM_S7:" + _encode_bytes32(proposal_hash) + _encode_bytes32(self.model_id)
        )
        receipt_hash = keccak256_hex(
            _encode_bytes32(proposal_hash)
            + _encode_bytes32(self.model_id)
            + _encode_uint256(nonce)
            + _encode_bytes32(chat_seed)
            + _encode_bytes32(reply_hash)
        )
        parent_hash = self._latest_receipt_hash
        self._leaves.append(receipt_hash)
        sequence = len(self._leaves)
        mmr_root = compute_mmr_root(self._leaves)
        self._latest_receipt_hash = receipt_hash

        data_bytes = (
            _encode_bytes32(chat_seed) + _encode_uint256(sequence) + _encode_bytes32(mmr_root)
        )
        tx_hash = keccak256_hex(f"tx:{sequence}:{receipt_hash}".encode())
        self.logs.append(
            {
                "address": "0x000000000000000000000000000000000000a11c",
                "blockNumber": hex(sequence),
                "transactionHash": tx_hash,
                "topics": [
                    RECEIPT_ANCHORED_TOPIC0,
                    receipt_hash,
                    parent_hash,
                    self.model_id,
                ],
                "data": "0x" + data_bytes.hex(),
            }
        )

        return ActionGateReceipt(
            approved=True,
            reason_code=REASON_APPROVED_HEX,
            receipt_hash=receipt_hash,
            parent_hash=parent_hash,
            model_id=self.model_id,
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            reply=self.reply,
            sequence=sequence,
            mmr_root=mmr_root,
            proposal_hash=proposal_hash,
            nonce=nonce,
            prompt=prompt,
            action=action,
            tx_hash=tx_hash,
            seam_s7_approved=True,
            seam_s7_digest=seam_s7_digest,
            terminal_state=TERMINAL_STATE_E_EXEC,
        )

    def rpc_transport(self, method: str, params: list[Any]) -> Any:
        if method == "eth_getLogs":
            return list(self.logs)
        raise RuntimeError(f"método não suportado pelo simulador local: {method}")


class EvmActionGateAdapter:
    """Adaptador de compatibilidade que expõe o `ActionGateClient` EVM no contrato `wormgraph_client.ActionGateClient`."""

    def __init__(
        self,
        client: ActionGateClient,
        *,
        episodic_memory: EpisodicMemoryAdapter | None = None,
    ) -> None:
        self.client = client
        self.episodic_memory = episodic_memory
        self.history: list[ActionGateReceipt] = []

    def execute_action(
        self,
        *,
        goal: str,
        anchor_state: str,
        action: str,
        telemetry: dict[str, Any],
        step_index: int,
        causal_parents: tuple[str, ...] = (),
        action_scope: str | None = None,
        plan_id: str | None = None,
        parent_receipt_hash: str | None = None,
    ) -> ActionGateExecutionResult:
        receipt = self.client.execute_action(
            action=action,
            goal=goal,
            anchor=anchor_state,
            telemetry=telemetry,
            step_index=step_index,
            causal_parents=causal_parents,
            action_scope=action_scope,
            plan_id=plan_id,
            parent_receipt_hash=parent_receipt_hash,
        )
        self.history.append(receipt)
        if receipt.approved and self.episodic_memory is not None:
            self.episodic_memory.record_local_metadata(
                receipt.receipt_hash,
                action=action,
                goal=goal,
                anchor_state=anchor_state,
                outcome="APPROVED",
            )
        return ActionGateExecutionResult(
            approved=bool(receipt.approved),
            reason_code=receipt.reason_code,
            receipt_hash=receipt.receipt_hash if receipt.approved else None,
            chat_seed=receipt.chat_seed if receipt.approved else None,
            reply_hash=receipt.reply_hash if receipt.approved else None,
            reply=("0x" + receipt.reply.hex()) if receipt.approved else "",
            metadata=receipt.to_dict(),
        )
