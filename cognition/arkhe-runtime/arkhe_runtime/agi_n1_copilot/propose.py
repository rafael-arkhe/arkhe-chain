"""Cliente do copiloto AGI-N1 para submissão de propostas ao `AgiN1ActionGate` em Anvil.

Reutiliza a camada JSON-RPC e assinatura secp256k1 de `arkhe_runtime.action_gate_client`,
consome o ABI gerado por Foundry (`contracts/agi-n1/abi/ActionGate.json`) e garante que
propostas rejeitadas sejam descartadas antes de alcançar `HumanDecision`.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from arkhe_runtime.action_gate_client import (
    SCHEME_ECDSA_SECP256K1_HEX,
    _encode_bytes32,
    _encode_dynamic_bytes,
    _encode_uint256,
    _json_rpc,
    _sign_digest_secp256k1,
)
from arkhe_runtime.agi_n1_copilot.schemas import (
    GateDecisionRecord,
    HumanDecision,
    N1Proposal,
    SafetyDecisionRecord,
    SealedReceiptRecord,
    assert_no_cleartext_pii,
    normalize_address_hex,
    normalize_bytes32_hex,
)
from arkhe_runtime.episodic_memory import ZERO_BYTES32_HEX, keccak256, keccak256_hex

COMPUTE_SIGNING_DIGEST_SIGNATURE = "computeSigningDigest(bytes32,bytes)"
EVALUATE_SIGNATURE = (
    "evaluate("
    "(string,string,bytes32,bytes,bytes32,bool,uint16,bytes32[],uint16,bool,bytes32,bytes,bytes32),"
    "bytes)"
)
RECEIPT_SEALED_EVENT_SIGNATURE = (
    "ReceiptSealed("
    "bytes32,bytes32,bytes32,string,string,bytes32,string,uint16,uint16,"
    "(bool,bytes32,bytes32,bytes,address))"
)

_COMPUTE_SIGNING_DIGEST_SELECTOR = keccak256(COMPUTE_SIGNING_DIGEST_SIGNATURE.encode("utf-8"))[:4]
_EVALUATE_SELECTOR = keccak256(EVALUATE_SIGNATURE.encode("utf-8"))[:4]
RECEIPT_SEALED_TOPIC0 = keccak256_hex(RECEIPT_SEALED_EVENT_SIGNATURE.encode("utf-8"))


def _encode_bool(value: bool) -> bytes:
    return _encode_uint256(1 if value else 0)


def _encode_address(address_hex: str) -> bytes:
    clean = normalize_address_hex(address_hex, field_name="address")[2:]
    return (b"\x00" * 12) + bytes.fromhex(clean)


def _encode_string(value: str) -> bytes:
    return _encode_dynamic_bytes(value.encode("utf-8"))


def _encode_bytes32_array(values: tuple[str, ...] | list[str]) -> bytes:
    body = b"".join(_encode_bytes32(item) for item in values)
    return _encode_uint256(len(values)) + body


def _decode_dynamic_bytes(buf: bytes, offset: int) -> bytes:
    length = int.from_bytes(buf[offset : offset + 32], "big")
    start = offset + 32
    return buf[start : start + length]


def _decode_string(buf: bytes, offset: int) -> str:
    return _decode_dynamic_bytes(buf, offset).decode("utf-8")


def _decode_address(word: bytes) -> str:
    return "0x" + word[12:32].hex()


def _decode_safety_decision(buf: bytes, offset: int) -> SafetyDecisionRecord:
    sd = buf[offset:]
    approved = int.from_bytes(sd[0:32], "big") != 0
    reason_code = "0x" + sd[32:64].hex()
    veto_hash = "0x" + sd[64:96].hex()
    sig_offset = int.from_bytes(sd[96:128], "big")
    safety_signer = _decode_address(sd[128:160])
    sig_bytes = _decode_dynamic_bytes(sd, sig_offset)
    return SafetyDecisionRecord(
        approved=approved,
        reason_code=reason_code,
        veto_hash=veto_hash,
        signature_hex="0x" + sig_bytes.hex(),
        safety_signer=safety_signer,
    )


def encode_safety_decision(sd: SafetyDecisionRecord) -> bytes:
    """Codifica `SafetyDecision` no formato ABI Solidity."""
    sig_bytes = bytes.fromhex(sd.signature_hex[2:])
    head = (
        _encode_bool(sd.approved)
        + _encode_bytes32(sd.reason_code)
        + _encode_bytes32(sd.veto_hash)
        + _encode_uint256(32 * 5)
        + _encode_address(sd.safety_signer)
    )
    return head + _encode_dynamic_bytes(sig_bytes)


def encode_proposal_tuple(proposal: N1Proposal) -> bytes:
    """Codifica a struct dinâmica `Proposal` no formato ABI Solidity."""
    enc_model_name = _encode_string(proposal.model_name)
    enc_model_version = _encode_string(proposal.model_version)
    enc_payload = _encode_dynamic_bytes(proposal.payload)
    enc_evidence_refs = _encode_bytes32_array(proposal.evidence_refs)
    enc_pubkey = _encode_dynamic_bytes(proposal.pubkey)

    head_size = 32 * 13
    off_model_name = head_size
    off_model_version = off_model_name + len(enc_model_name)
    off_payload = off_model_version + len(enc_model_version)
    off_evidence_refs = off_payload + len(enc_payload)
    off_pubkey = off_evidence_refs + len(enc_evidence_refs)

    head = (
        _encode_uint256(off_model_name)
        + _encode_uint256(off_model_version)
        + _encode_bytes32(proposal.context_hash)
        + _encode_uint256(off_payload)
        + _encode_bytes32(proposal.action_type)
        + _encode_bool(proposal.is_write_action)
        + _encode_uint256(proposal.risk_score)
        + _encode_uint256(off_evidence_refs)
        + _encode_uint256(proposal.evidence_coverage)
        + _encode_bool(proposal.pii_exposed)
        + _encode_bytes32(proposal.consent_scope)
        + _encode_uint256(off_pubkey)
        + _encode_bytes32(proposal.signature_scheme)
    )
    return head + enc_model_name + enc_model_version + enc_payload + enc_evidence_refs + enc_pubkey


def decode_proposal_tuple(buf: bytes) -> N1Proposal:
    """Decodifica a struct dinâmica `Proposal` a partir de bytes ABI Solidity."""
    off_model_name = int.from_bytes(buf[0:32], "big")
    off_model_version = int.from_bytes(buf[32:64], "big")
    context_hash = "0x" + buf[64:96].hex()
    off_payload = int.from_bytes(buf[96:128], "big")
    action_type = "0x" + buf[128:160].hex()
    is_write_action = int.from_bytes(buf[160:192], "big") != 0
    risk_score = int.from_bytes(buf[192:224], "big")
    off_evidence_refs = int.from_bytes(buf[224:256], "big")
    evidence_coverage = int.from_bytes(buf[256:288], "big")
    pii_exposed = int.from_bytes(buf[288:320], "big") != 0
    consent_scope = "0x" + buf[320:352].hex()
    off_pubkey = int.from_bytes(buf[352:384], "big")
    signature_scheme = "0x" + buf[384:416].hex()

    model_name = _decode_string(buf, off_model_name)
    model_version = _decode_string(buf, off_model_version)
    payload = _decode_dynamic_bytes(buf, off_payload)
    ev_len = int.from_bytes(buf[off_evidence_refs : off_evidence_refs + 32], "big")
    ev_start = off_evidence_refs + 32
    evidence_refs = tuple(
        "0x" + buf[ev_start + i * 32 : ev_start + (i + 1) * 32].hex() for i in range(ev_len)
    )
    pubkey = _decode_dynamic_bytes(buf, off_pubkey)

    return N1Proposal(
        model_name=model_name,
        model_version=model_version,
        context_hash=context_hash,
        payload=payload,
        action_type=action_type,
        is_write_action=is_write_action,
        risk_score=risk_score,
        evidence_refs=evidence_refs,
        evidence_coverage=evidence_coverage,
        pii_exposed=pii_exposed,
        consent_scope=consent_scope,
        pubkey=pubkey,
        signature_scheme=signature_scheme,
    )


def encode_compute_signing_digest_calldata(context_hash: str, payload: bytes) -> str:
    """Codifica calldata para `AgiN1GateFacade.computeSigningDigest(bytes32,bytes)`."""
    head = _encode_bytes32(context_hash) + _encode_uint256(64)
    tail = _encode_dynamic_bytes(payload)
    return "0x" + (_COMPUTE_SIGNING_DIGEST_SELECTOR + head + tail).hex()


def encode_evaluate_calldata(proposal: N1Proposal, signature: bytes) -> str:
    """Codifica calldata para `AgiN1GateFacade.evaluate(Proposal,bytes)`."""
    prop_enc = encode_proposal_tuple(proposal)
    sig_enc = _encode_dynamic_bytes(signature)
    head = _encode_uint256(64) + _encode_uint256(64 + len(prop_enc))
    return "0x" + (_EVALUATE_SELECTOR + head + prop_enc + sig_enc).hex()


def encode_gate_decision(decision: GateDecisionRecord) -> bytes:
    """Codifica `GateDecision` no formato ABI Solidity (retorno de `evaluate`)."""
    rec = decision.receipt
    enc_model_name = _encode_string(rec.model_name)
    enc_model_version = _encode_string(rec.model_version)
    enc_policy_version = _encode_string(rec.policy_version)
    enc_safety = encode_safety_decision(rec.safety_plane_decision)

    rec_head_size = 32 * 10
    off_model_name = rec_head_size
    off_model_version = off_model_name + len(enc_model_name)
    off_policy_version = off_model_version + len(enc_model_version)
    off_safety = off_policy_version + len(enc_policy_version)

    rec_head = (
        _encode_uint256(off_model_name)
        + _encode_uint256(off_model_version)
        + _encode_bytes32(rec.policy_id)
        + _encode_uint256(off_policy_version)
        + _encode_bytes32(rec.context_hash)
        + _encode_uint256(rec.evidence_coverage)
        + _encode_uint256(rec.risk_score)
        + _encode_uint256(off_safety)
        + _encode_bytes32(rec.decision_code)
        + _encode_bytes32(rec.receipt_hash)
    )
    rec_enc = rec_head + enc_model_name + enc_model_version + enc_policy_version + enc_safety

    gd_head = (
        _encode_bool(decision.approved)
        + _encode_bytes32(decision.reason_code)
        + _encode_uint256(32 * 3)
    )
    return _encode_uint256(32) + gd_head + rec_enc


def decode_gate_decision(
    raw_hex: str,
    *,
    chain_id: int | None = None,
    gate_address: str | None = None,
    tx_hash: str | None = None,
    block_number: int | None = None,
) -> GateDecisionRecord:
    """Decodifica o retorno ABI de `AgiN1GateFacade.evaluate`."""
    data = bytes.fromhex(raw_hex[2:] if raw_hex.startswith("0x") else raw_hex)
    if len(data) < 32 * 4:
        raise RuntimeError(f"retorno ABI inválido de AgiN1GateFacade.evaluate ({len(data)} bytes)")

    outer_offset = int.from_bytes(data[0:32], "big")
    base = data[outer_offset:]
    approved = int.from_bytes(base[0:32], "big") != 0
    reason_code = "0x" + base[32:64].hex()
    receipt_offset = int.from_bytes(base[64:96], "big")

    rec = base[receipt_offset:]
    off_model_name = int.from_bytes(rec[0:32], "big")
    off_model_version = int.from_bytes(rec[32:64], "big")
    policy_id = "0x" + rec[64:96].hex()
    off_policy_version = int.from_bytes(rec[96:128], "big")
    context_hash = "0x" + rec[128:160].hex()
    evidence_coverage = int.from_bytes(rec[160:192], "big")
    risk_score = int.from_bytes(rec[192:224], "big")
    off_safety = int.from_bytes(rec[224:256], "big")
    decision_code = "0x" + rec[256:288].hex()
    receipt_hash = "0x" + rec[288:320].hex()

    receipt = SealedReceiptRecord(
        model_name=_decode_string(rec, off_model_name),
        model_version=_decode_string(rec, off_model_version),
        policy_id=policy_id,
        policy_version=_decode_string(rec, off_policy_version),
        context_hash=context_hash,
        evidence_coverage=evidence_coverage,
        risk_score=risk_score,
        safety_plane_decision=_decode_safety_decision(rec, off_safety),
        decision_code=decision_code,
        receipt_hash=receipt_hash,
        chain_id=chain_id,
        gate_address=gate_address,
        tx_hash=tx_hash,
        block_number=block_number,
    )
    return GateDecisionRecord(approved=approved, reason_code=reason_code, receipt=receipt)


def encode_receipt_sealed_log_data(receipt: SealedReceiptRecord) -> str:
    """Codifica o campo `data` do evento `ReceiptSealed` no formato ABI Solidity."""
    enc_model_name = _encode_string(receipt.model_name)
    enc_model_version = _encode_string(receipt.model_version)
    enc_policy_version = _encode_string(receipt.policy_version)
    enc_safety = encode_safety_decision(receipt.safety_plane_decision)

    head_size = 32 * 7
    off_model_name = head_size
    off_model_version = off_model_name + len(enc_model_name)
    off_policy_version = off_model_version + len(enc_model_version)
    off_safety = off_policy_version + len(enc_policy_version)

    head = (
        _encode_uint256(off_model_name)
        + _encode_uint256(off_model_version)
        + _encode_bytes32(receipt.policy_id)
        + _encode_uint256(off_policy_version)
        + _encode_uint256(receipt.evidence_coverage)
        + _encode_uint256(receipt.risk_score)
        + _encode_uint256(off_safety)
    )
    return (
        "0x" + (head + enc_model_name + enc_model_version + enc_policy_version + enc_safety).hex()
    )


def decode_receipt_sealed_log(
    log: Mapping[str, Any], *, chain_id: int | None = None
) -> SealedReceiptRecord:
    """Decodifica um log JSON-RPC `ReceiptSealed` para `SealedReceiptRecord`."""
    topics = log.get("topics") or []
    if len(topics) != 4:
        raise ValueError(f"evento ReceiptSealed requer 4 topics, obtido {len(topics)}")
    topic0 = normalize_bytes32_hex(str(topics[0]), field_name="topic0")
    if topic0 != RECEIPT_SEALED_TOPIC0:
        raise ValueError(f"topic0 inesperado para ReceiptSealed: {topic0}")

    receipt_hash = normalize_bytes32_hex(str(topics[1]), field_name="receiptHash")
    context_hash = normalize_bytes32_hex(str(topics[2]), field_name="contextHash")
    decision_code = normalize_bytes32_hex(str(topics[3]), field_name="decisionCode")

    data_hex = str(log.get("data", ""))
    data = bytes.fromhex(data_hex[2:] if data_hex.startswith("0x") else data_hex)
    off_model_name = int.from_bytes(data[0:32], "big")
    off_model_version = int.from_bytes(data[32:64], "big")
    policy_id = "0x" + data[64:96].hex()
    off_policy_version = int.from_bytes(data[96:128], "big")
    evidence_coverage = int.from_bytes(data[128:160], "big")
    risk_score = int.from_bytes(data[160:192], "big")
    off_safety = int.from_bytes(data[192:224], "big")

    block_raw = log.get("blockNumber")
    block_number = (
        int(block_raw, 16)
        if isinstance(block_raw, str) and block_raw.startswith("0x")
        else (int(block_raw) if block_raw is not None else None)
    )
    gate_addr = str(log["address"]) if log.get("address") else None
    tx_hash = str(log["transactionHash"]) if log.get("transactionHash") else None

    return SealedReceiptRecord(
        model_name=_decode_string(data, off_model_name),
        model_version=_decode_string(data, off_model_version),
        policy_id=policy_id,
        policy_version=_decode_string(data, off_policy_version),
        context_hash=context_hash,
        evidence_coverage=evidence_coverage,
        risk_score=risk_score,
        safety_plane_decision=_decode_safety_decision(data, off_safety),
        decision_code=decision_code,
        receipt_hash=receipt_hash,
        chain_id=chain_id,
        gate_address=gate_addr,
        tx_hash=tx_hash,
        block_number=block_number,
    )


def compute_signing_digest_local(
    *,
    chain_id: int,
    gate_address: str,
    policy_id: str,
    context_hash: str,
    payload: bytes,
) -> str:
    """Recomputa localmente `AgiN1ActionGate.computeSigningDigest`."""
    encoded = (
        _encode_uint256(chain_id)
        + _encode_address(gate_address)
        + _encode_bytes32(policy_id)
        + _encode_bytes32(context_hash)
        + keccak256(payload)
    )
    return keccak256_hex(encoded)


def compute_receipt_hash_local(
    *,
    chain_id: int,
    gate_address: str,
    model_name: str,
    model_version: str,
    policy_id: str,
    policy_version: str,
    context_hash: str,
    evidence_coverage: int,
    risk_score: int,
    safety_approved: bool,
    safety_reason_code: str,
    safety_veto_hash: str,
    decision_code: str,
) -> str:
    """Recomputa localmente o `receiptHash` idêntico a `AgiN1ActionGate._finalize`."""
    enc_model_name = _encode_string(model_name)
    enc_model_version = _encode_string(model_version)
    enc_policy_version = _encode_string(policy_version)

    head_size = 32 * 13
    off_model_name = head_size
    off_model_version = off_model_name + len(enc_model_name)
    off_policy_version = off_model_version + len(enc_model_version)

    head = (
        _encode_uint256(chain_id)
        + _encode_address(gate_address)
        + _encode_uint256(off_model_name)
        + _encode_uint256(off_model_version)
        + _encode_bytes32(policy_id)
        + _encode_uint256(off_policy_version)
        + _encode_bytes32(context_hash)
        + _encode_uint256(evidence_coverage)
        + _encode_uint256(risk_score)
        + _encode_bool(safety_approved)
        + _encode_bytes32(safety_reason_code)
        + _encode_bytes32(safety_veto_hash)
        + _encode_bytes32(decision_code)
    )
    return keccak256_hex(head + enc_model_name + enc_model_version + enc_policy_version)


def _default_abi_candidates() -> tuple[Path, ...]:
    here = Path(__file__).resolve()
    candidates = [here.parent / "abi" / "ActionGate.json"]
    # Em checkout do monorepo arkhe-chain, prioriza contracts/agi-n1/abi/ActionGate.json.
    if len(here.parents) >= 5:
        facade_abi = here.parents[4] / "contracts" / "agievm" / "abi" / "AgiN1GateFacade.json"
        repo_abi = here.parents[4] / "contracts" / "agi-n1" / "abi" / "ActionGate.json"
        candidates.insert(0, repo_abi)
        candidates.insert(0, facade_abi)
    return tuple(candidates)


def load_action_gate_abi(abi_path: str | Path | None = None) -> dict[str, Any]:
    """Carrega e valida o ABI JSON gerado por Foundry para `AgiN1GateFacade`."""
    if abi_path is not None:
        path = Path(abi_path)
        if not path.is_file():
            raise FileNotFoundError(f"ABI ActionGate não encontrado em {path}")
        payload = json.loads(path.read_text(encoding="utf-8"))
    else:
        payload = None
        for candidate in _default_abi_candidates():
            if candidate.is_file():
                payload = json.loads(candidate.read_text(encoding="utf-8"))
                break
        if payload is None:
            raise FileNotFoundError(
                "ABI ActionGate.json não encontrado em contracts/agi-n1/abi nem no pacote"
            )

    abi = payload.get("abi")
    if not isinstance(abi, list):
        raise ValueError("ABI JSON inválido: campo 'abi' ausente ou malformado")

    names = {entry.get("name") for entry in abi if isinstance(entry, dict)}
    required = {"computeSigningDigest", "evaluate", "ReceiptSealed"}
    missing = required - names
    if missing:
        raise ValueError(f"ABI ActionGate incompleto: entradas ausentes {sorted(missing)}")
    return payload


@dataclass(frozen=True)
class ProposalSubmissionResult:
    """Resultado completo de submissão de proposta ao `AgiN1ActionGate`."""

    proposal: N1Proposal
    gate_decision: GateDecisionRecord
    signing_digest: str
    signature_hex: str
    latency_ms: float

    @property
    def approved(self) -> bool:
        return self.gate_decision.approved

    @property
    def receipt(self) -> SealedReceiptRecord:
        return self.gate_decision.receipt


class AgiN1CopilotClient:
    """Cliente do copiloto AGI-N1 para envio de propostas ao `AgiN1ActionGate` em Anvil."""

    def __init__(
        self,
        *,
        rpc_url: str,
        gate_address: str,
        private_key: str,
        sender_address: str | None = None,
        abi_path: str | Path | None = None,
        rpc_transport: Callable[[str, list[Any]], Any] | None = None,
        signer: Callable[[str, str], tuple[bytes, bytes]] | None = None,
        timeout_secs: float = 10.0,
    ) -> None:
        self.rpc_url = rpc_url
        self.gate_address = normalize_address_hex(gate_address, field_name="gate_address")
        self.private_key = private_key
        self.sender_address = (
            normalize_address_hex(sender_address, field_name="sender_address")
            if sender_address
            else None
        )
        self.abi_payload = load_action_gate_abi(abi_path)
        self._rpc_transport = rpc_transport
        self._signer = signer or _sign_digest_secp256k1
        self.timeout_secs = float(timeout_secs)
        self._cached_chain_id: int | None = None

    def _rpc(self, method: str, params: list[Any]) -> Any:
        if self._rpc_transport is not None:
            return self._rpc_transport(method, params)
        return _json_rpc(self.rpc_url, method, params, timeout_secs=self.timeout_secs)

    def chain_id(self) -> int:
        if self._cached_chain_id is None:
            raw = self._rpc("eth_chainId", [])
            self._cached_chain_id = int(raw, 16) if isinstance(raw, str) else int(raw)
        return self._cached_chain_id

    def submit_proposal(
        self,
        proposal: N1Proposal,
        *,
        signature_override: bytes | None = None,
    ) -> ProposalSubmissionResult:
        """Assina e submete `proposal` ao `AgiN1ActionGate.evaluate`, retornando o recibo selado."""
        assert_no_cleartext_pii(proposal.payload, context="submit_proposal.payload")
        started = time.perf_counter()

        chain_id = self.chain_id()
        digest_calldata = encode_compute_signing_digest_calldata(
            proposal.context_hash, proposal.payload
        )
        digest_hex = normalize_bytes32_hex(
            str(
                self._rpc(
                    "eth_call", [{"to": self.gate_address, "data": digest_calldata}, "latest"]
                )
            ),
            field_name="signing_digest",
        )

        sig_bytes, pubkey_bytes = self._signer(self.private_key, digest_hex)
        effective_signature = (
            bytes(signature_override) if signature_override is not None else sig_bytes
        )
        effective_pubkey = proposal.pubkey if proposal.pubkey else pubkey_bytes
        effective_proposal = (
            proposal
            if proposal.pubkey == effective_pubkey
            else N1Proposal(
                model_name=proposal.model_name,
                model_version=proposal.model_version,
                context_hash=proposal.context_hash,
                payload=proposal.payload,
                action_type=proposal.action_type,
                is_write_action=proposal.is_write_action,
                risk_score=proposal.risk_score,
                evidence_refs=proposal.evidence_refs,
                evidence_coverage=proposal.evidence_coverage,
                pii_exposed=proposal.pii_exposed,
                consent_scope=proposal.consent_scope,
                pubkey=effective_pubkey,
                signature_scheme=proposal.signature_scheme or SCHEME_ECDSA_SECP256K1_HEX,
            )
        )

        calldata = encode_evaluate_calldata(effective_proposal, effective_signature)
        from_addr = self.sender_address or ("0x" + pubkey_bytes.hex())

        # Executa eth_call primeiro para extrair GateDecision completo.
        call_result_hex = str(
            self._rpc(
                "eth_call",
                [{"from": from_addr, "to": self.gate_address, "data": calldata}, "latest"],
            )
        )
        tx_hash = str(
            self._rpc(
                "eth_sendTransaction",
                [{"from": from_addr, "to": self.gate_address, "data": calldata, "gas": "0x2dc6c0"}],
            )
        )
        tx_receipt = self._rpc("eth_getTransactionReceipt", [tx_hash]) or {}

        block_raw = tx_receipt.get("blockNumber")
        block_number = (
            int(block_raw, 16)
            if isinstance(block_raw, str) and block_raw.startswith("0x")
            else (int(block_raw) if block_raw is not None else None)
        )

        gate_decision = decode_gate_decision(
            call_result_hex,
            chain_id=chain_id,
            gate_address=self.gate_address,
            tx_hash=tx_hash,
            block_number=block_number,
        )

        # Confirma consistência com o evento ReceiptSealed emitido na transação.
        for log in tx_receipt.get("logs", []):
            topics = log.get("topics") or []
            if not topics or str(topics[0]).lower() != RECEIPT_SEALED_TOPIC0:
                continue
            if str(log.get("address", "")).lower() != self.gate_address:
                continue
            sealed_from_log = decode_receipt_sealed_log(log, chain_id=chain_id)
            if sealed_from_log.receipt_hash != gate_decision.receipt.receipt_hash:
                raise RuntimeError(
                    "divergência entre GateDecision (eth_call) e evento ReceiptSealed on-chain"
                )
            gate_decision = GateDecisionRecord(
                approved=gate_decision.approved,
                reason_code=gate_decision.reason_code,
                receipt=SealedReceiptRecord(
                    model_name=sealed_from_log.model_name,
                    model_version=sealed_from_log.model_version,
                    policy_id=sealed_from_log.policy_id,
                    policy_version=sealed_from_log.policy_version,
                    context_hash=sealed_from_log.context_hash,
                    evidence_coverage=sealed_from_log.evidence_coverage,
                    risk_score=sealed_from_log.risk_score,
                    safety_plane_decision=sealed_from_log.safety_plane_decision,
                    decision_code=sealed_from_log.decision_code,
                    receipt_hash=sealed_from_log.receipt_hash,
                    chain_id=chain_id,
                    gate_address=self.gate_address,
                    tx_hash=tx_hash,
                    block_number=block_number,
                ),
            )
            break

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return ProposalSubmissionResult(
            proposal=effective_proposal,
            gate_decision=gate_decision,
            signing_digest=digest_hex,
            signature_hex="0x" + effective_signature.hex(),
            latency_ms=elapsed_ms,
        )

    def propose_and_route(
        self,
        proposal: N1Proposal,
        *,
        human_decision_handler: Callable[[GateDecisionRecord], HumanDecision],
        signature_override: bytes | None = None,
    ) -> tuple[ProposalSubmissionResult, HumanDecision | None]:
        """Submete a proposta ao `ActionGate` e só encaminha a `HumanDecision` se aprovada.

        Propostas rejeitadas são descartadas imediatamente antes de `HumanDecision`.
        """
        result = self.submit_proposal(proposal, signature_override=signature_override)
        if not result.approved:
            return result, None
        decision = human_decision_handler(result.gate_decision)
        return result, decision

    @staticmethod
    def write_receipt_json(result: ProposalSubmissionResult, output_path: str | Path) -> Path:
        """Grava o recibo selado em JSON conforme a LGPD / Decreto 13.135/2026."""
        target = Path(output_path)
        payload = result.receipt.to_dict()
        rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        assert_no_cleartext_pii(rendered, context="write_receipt_json")
        target.write_text(rendered, encoding="utf-8")
        return target


__all__ = [
    "AgiN1CopilotClient",
    "COMPUTE_SIGNING_DIGEST_SIGNATURE",
    "EVALUATE_SIGNATURE",
    "ProposalSubmissionResult",
    "RECEIPT_SEALED_EVENT_SIGNATURE",
    "RECEIPT_SEALED_TOPIC0",
    "ZERO_BYTES32_HEX",
    "compute_receipt_hash_local",
    "compute_signing_digest_local",
    "decode_gate_decision",
    "decode_proposal_tuple",
    "decode_receipt_sealed_log",
    "encode_compute_signing_digest_calldata",
    "encode_evaluate_calldata",
    "encode_gate_decision",
    "encode_proposal_tuple",
    "encode_receipt_sealed_log_data",
    "encode_safety_decision",
    "load_action_gate_abi",
]
