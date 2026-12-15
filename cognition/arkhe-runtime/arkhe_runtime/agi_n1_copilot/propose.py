"""Cliente do copiloto AGI-N1 para submissão de propostas ao `AgiN1GateFacade` em Anvil.

Reutiliza a camada JSON-RPC e assinatura secp256k1 de `arkhe_runtime.action_gate_client`,
consome o ABI gerado por Foundry (`contracts/agi-n1/abi/AgiN1GateFacade.json`) e garante que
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
    ComplianceContextRecord,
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

PROPOSAL_TUPLE_TYPE = (
    "(bytes32,bytes32,string,string,bytes32,bytes,bytes32,uint16,bool,bytes32[],uint16,bytes,bytes32,uint256)"
)
COMPUTE_SIGNING_DIGEST_SIGNATURE = f"computeSigningDigest({PROPOSAL_TUPLE_TYPE})"
EVALUATE_PROPOSAL_SIGNATURE = f"evaluateProposal({PROPOSAL_TUPLE_TYPE},bytes)"
EVALUATE_WITH_COMPLIANCE_SIGNATURE = (
    f"evaluateProposalWithCompliance({PROPOSAL_TUPLE_TYPE},"
    "(bytes32,bytes32,bytes32,bool,bool,bool,bool),"
    "bytes)"
)
RECEIPT_SEALED_EVENT_SIGNATURE = (
    "AgiN1ReceiptSealed("
    "bytes32,bytes32,bytes32,bytes32,string,string,bytes32,string,uint16,uint16,"
    "bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)"
)

EVALUATE_SIGNATURE = EVALUATE_PROPOSAL_SIGNATURE

_COMPUTE_SIGNING_DIGEST_SELECTOR = keccak256(COMPUTE_SIGNING_DIGEST_SIGNATURE.encode("utf-8"))[:4]
_EVALUATE_SELECTOR = keccak256(EVALUATE_PROPOSAL_SIGNATURE.encode("utf-8"))[:4]
_EVALUATE_WITH_COMPLIANCE_SELECTOR = keccak256(
    EVALUATE_WITH_COMPLIANCE_SIGNATURE.encode("utf-8")
)[:4]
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


def encode_proposal_tuple(proposal: N1Proposal) -> bytes:
    """Codifica a struct dinâmica `AgiN1GateFacade.Proposal` no formato ABI Solidity."""
    enc_model_name = _encode_string(proposal.model_name)
    enc_model_version = _encode_string(proposal.model_version)
    enc_payload = _encode_dynamic_bytes(proposal.payload)
    enc_evidence_refs = _encode_bytes32_array(proposal.evidence_refs)
    enc_pubkey = _encode_dynamic_bytes(proposal.pubkey)

    head_size = 32 * 14
    off_model_name = head_size
    off_model_version = off_model_name + len(enc_model_name)
    off_payload = off_model_version + len(enc_model_version)
    off_evidence_refs = off_payload + len(enc_payload)
    off_pubkey = off_evidence_refs + len(enc_evidence_refs)

    head = (
        _encode_bytes32(proposal.proposal_hash or ZERO_BYTES32_HEX)
        + _encode_bytes32(proposal.model_id or ZERO_BYTES32_HEX)
        + _encode_uint256(off_model_name)
        + _encode_uint256(off_model_version)
        + _encode_bytes32(proposal.context_hash)
        + _encode_uint256(off_payload)
        + _encode_bytes32(proposal.action_type)
        + _encode_uint256(proposal.risk_score)
        + _encode_bool(proposal.is_write_action)
        + _encode_uint256(off_evidence_refs)
        + _encode_uint256(proposal.evidence_coverage)
        + _encode_uint256(off_pubkey)
        + _encode_bytes32(proposal.signature_scheme)
        + _encode_uint256(proposal.nonce)
    )
    return head + enc_model_name + enc_model_version + enc_payload + enc_evidence_refs + enc_pubkey


def encode_compliance_tuple(compliance: ComplianceContextRecord) -> bytes:
    """Codifica a struct estática `AgiN1GateFacade.ComplianceContext` (7 slots de 32 bytes)."""
    return (
        _encode_bytes32(compliance.consent_scope)
        + _encode_bytes32(compliance.pii_commitment)
        + _encode_bytes32(compliance.regulatory_trail_hash)
        + _encode_bool(compliance.pii_exposed)
        + _encode_bool(compliance.pii_sanitized)
        + _encode_bool(compliance.decree_13135_human_oversight)
        + _encode_bool(compliance.lgpd_anonymization_opinion)
    )


def decode_proposal_tuple(buf: bytes) -> N1Proposal:
    """Decodifica a struct dinâmica `AgiN1GateFacade.Proposal` a partir de bytes ABI Solidity."""
    proposal_hash = "0x" + buf[0:32].hex()
    model_id = "0x" + buf[32:64].hex()
    off_model_name = int.from_bytes(buf[64:96], "big")
    off_model_version = int.from_bytes(buf[96:128], "big")
    context_hash = "0x" + buf[128:160].hex()
    off_payload = int.from_bytes(buf[160:192], "big")
    action_type = "0x" + buf[192:224].hex()
    risk_score = int.from_bytes(buf[224:256], "big")
    is_write_action = int.from_bytes(buf[256:288], "big") != 0
    off_evidence_refs = int.from_bytes(buf[288:320], "big")
    evidence_coverage = int.from_bytes(buf[320:352], "big")
    off_pubkey = int.from_bytes(buf[352:384], "big")
    signature_scheme = "0x" + buf[384:416].hex()
    nonce = int.from_bytes(buf[416:448], "big")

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
        proposal_hash=proposal_hash,
        model_id=model_id,
        model_name=model_name,
        model_version=model_version,
        context_hash=context_hash,
        payload=payload,
        action_type=action_type,
        is_write_action=is_write_action,
        risk_score=risk_score,
        evidence_refs=evidence_refs,
        evidence_coverage=evidence_coverage,
        pii_exposed=False,
        consent_scope=ZERO_BYTES32_HEX,
        pubkey=pubkey,
        signature_scheme=signature_scheme,
        nonce=nonce,
    )


def decode_compliance_tuple(buf: bytes) -> ComplianceContextRecord:
    """Decodifica a struct estática `AgiN1GateFacade.ComplianceContext` (224 bytes)."""
    return ComplianceContextRecord(
        consent_scope="0x" + buf[0:32].hex(),
        pii_commitment="0x" + buf[32:64].hex(),
        regulatory_trail_hash="0x" + buf[64:96].hex(),
        pii_exposed=int.from_bytes(buf[96:128], "big") != 0,
        pii_sanitized=int.from_bytes(buf[128:160], "big") != 0,
        decree_13135_human_oversight=int.from_bytes(buf[160:192], "big") != 0,
        lgpd_anonymization_opinion=int.from_bytes(buf[192:224], "big") != 0,
    )


def encode_compute_signing_digest_calldata(proposal: N1Proposal) -> str:
    """Codifica calldata para `AgiN1GateFacade.computeSigningDigest(Proposal)`."""
    prop_enc = encode_proposal_tuple(proposal)
    return "0x" + (_COMPUTE_SIGNING_DIGEST_SELECTOR + _encode_uint256(32) + prop_enc).hex()


def encode_evaluate_calldata(proposal: N1Proposal, signature: bytes) -> str:
    """Codifica calldata para `AgiN1GateFacade.evaluateProposal(Proposal,bytes)`."""
    prop_enc = encode_proposal_tuple(proposal)
    sig_enc = _encode_dynamic_bytes(signature)
    head = _encode_uint256(64) + _encode_uint256(64 + len(prop_enc))
    return "0x" + (_EVALUATE_SELECTOR + head + prop_enc + sig_enc).hex()


def encode_evaluate_with_compliance_calldata(
    proposal: N1Proposal, compliance: ComplianceContextRecord, signature: bytes
) -> str:
    """Codifica calldata para `AgiN1GateFacade.evaluateProposalWithCompliance(Proposal,ComplianceContext,bytes)`."""
    prop_enc = encode_proposal_tuple(proposal)
    comp_enc = encode_compliance_tuple(compliance)
    sig_enc = _encode_dynamic_bytes(signature)
    # Argumento 0: offset de Proposal (dinâmico)
    # Argumentos 1..7: ComplianceContext inline (estático, 7 * 32 = 224 bytes)
    # Argumento 8: offset de signature (dinâmico)
    head_size = 32 + len(comp_enc) + 32  # 288 bytes
    head = (
        _encode_uint256(head_size)
        + comp_enc
        + _encode_uint256(head_size + len(prop_enc))
    )
    return "0x" + (_EVALUATE_WITH_COMPLIANCE_SELECTOR + head + prop_enc + sig_enc).hex()


def encode_gate_decision(decision: GateDecisionRecord) -> bytes:
    """Codifica `AgiN1GateFacade.FacadeDecision` no formato ABI Solidity."""
    rec = decision.receipt
    enc_model_name = _encode_string(rec.model_name)
    enc_model_version = _encode_string(rec.model_version)
    enc_policy_version = _encode_string(rec.policy_version)

    rec_head_size = 32 * 18
    off_model_name = rec_head_size
    off_model_version = off_model_name + len(enc_model_name)
    off_policy_version = off_model_version + len(enc_model_version)

    rec_head = (
        _encode_bytes32(rec.proposal_hash)
        + _encode_bytes32(rec.model_id)
        + _encode_uint256(off_model_name)
        + _encode_uint256(off_model_version)
        + _encode_bytes32(rec.policy_id)
        + _encode_uint256(off_policy_version)
        + _encode_bytes32(rec.context_hash)
        + _encode_uint256(rec.evidence_coverage)
        + _encode_uint256(rec.risk_score)
        + _encode_bool(rec.safety_plane_decision.approved)
        + _encode_bytes32(rec.safety_plane_decision.reason_code)
        + _encode_bytes32(rec.safety_plane_decision.veto_hash)
        + _encode_bytes32(rec.decision_code)
        + _encode_bytes32(rec.receipt_hash)
        + _encode_bytes32(rec.consent_scope)
        + _encode_bytes32(rec.pii_commitment)
        + _encode_bytes32(rec.regulatory_trail_hash)
        + _encode_bytes32(rec.pinned_model_id)
    )
    rec_enc = rec_head + enc_model_name + enc_model_version + enc_policy_version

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
    """Decodifica o retorno ABI de `AgiN1GateFacade.evaluateProposal` / `evaluateProposalWithCompliance`."""
    data = bytes.fromhex(raw_hex[2:] if raw_hex.startswith("0x") else raw_hex)
    if len(data) < 32 * 4:
        raise RuntimeError(
            f"retorno ABI inválido de AgiN1GateFacade.evaluateProposal ({len(data)} bytes)"
        )

    outer_offset = int.from_bytes(data[0:32], "big")
    base = data[outer_offset:]
    approved = int.from_bytes(base[0:32], "big") != 0
    reason_code = "0x" + base[32:64].hex()
    receipt_offset = int.from_bytes(base[64:96], "big")

    rec = base[receipt_offset:]
    proposal_hash = "0x" + rec[0:32].hex()
    model_id = "0x" + rec[32:64].hex()
    off_model_name = int.from_bytes(rec[64:96], "big")
    off_model_version = int.from_bytes(rec[96:128], "big")
    policy_id = "0x" + rec[128:160].hex()
    off_policy_version = int.from_bytes(rec[160:192], "big")
    context_hash = "0x" + rec[192:224].hex()
    evidence_coverage = int.from_bytes(rec[224:256], "big")
    risk_score = int.from_bytes(rec[256:288], "big")
    safety_approved = int.from_bytes(rec[288:320], "big") != 0
    safety_reason_code = "0x" + rec[320:352].hex()
    safety_veto_hash = "0x" + rec[352:384].hex()
    decision_code = "0x" + rec[384:416].hex()
    receipt_hash = "0x" + rec[416:448].hex()
    consent_scope = "0x" + rec[448:480].hex()
    pii_commitment = "0x" + rec[480:512].hex()
    regulatory_trail_hash = "0x" + rec[512:544].hex()
    pinned_model_id = "0x" + rec[544:576].hex()

    receipt = SealedReceiptRecord(
        proposal_hash=proposal_hash,
        model_id=model_id,
        model_name=_decode_string(rec, off_model_name),
        model_version=_decode_string(rec, off_model_version),
        policy_id=policy_id,
        policy_version=_decode_string(rec, off_policy_version),
        context_hash=context_hash,
        evidence_coverage=evidence_coverage,
        risk_score=risk_score,
        safety_plane_decision=SafetyDecisionRecord(
            approved=safety_approved,
            reason_code=safety_reason_code,
            veto_hash=safety_veto_hash,
        ),
        decision_code=decision_code,
        receipt_hash=receipt_hash,
        consent_scope=consent_scope,
        pii_commitment=pii_commitment,
        regulatory_trail_hash=regulatory_trail_hash,
        pinned_model_id=pinned_model_id,
        chain_id=chain_id,
        gate_address=gate_address,
        tx_hash=tx_hash,
        block_number=block_number,
    )
    return GateDecisionRecord(approved=approved, reason_code=reason_code, receipt=receipt)


def encode_receipt_sealed_log_data(receipt: SealedReceiptRecord) -> str:
    """Codifica o campo `data` do evento `AgiN1ReceiptSealed` no formato ABI Solidity."""
    enc_model_name = _encode_string(receipt.model_name)
    enc_model_version = _encode_string(receipt.model_version)
    enc_policy_version = _encode_string(receipt.policy_version)

    head_size = 32 * 13
    off_model_name = head_size
    off_model_version = off_model_name + len(enc_model_name)
    off_policy_version = off_model_version + len(enc_model_version)

    head = (
        _encode_bytes32(receipt.model_id)
        + _encode_uint256(off_model_name)
        + _encode_uint256(off_model_version)
        + _encode_bytes32(receipt.policy_id)
        + _encode_uint256(off_policy_version)
        + _encode_uint256(receipt.evidence_coverage)
        + _encode_uint256(receipt.risk_score)
        + _encode_bytes32(receipt.safety_plane_decision.reason_code)
        + _encode_bytes32(receipt.safety_plane_decision.veto_hash)
        + _encode_bytes32(receipt.consent_scope)
        + _encode_bytes32(receipt.pii_commitment)
        + _encode_bytes32(receipt.regulatory_trail_hash)
        + _encode_bytes32(receipt.pinned_model_id)
    )
    return "0x" + (head + enc_model_name + enc_model_version + enc_policy_version).hex()


def decode_receipt_sealed_log(
    log: Mapping[str, Any], *, chain_id: int | None = None
) -> SealedReceiptRecord:
    """Decodifica um log JSON-RPC `AgiN1ReceiptSealed` para `SealedReceiptRecord`."""
    topics = log.get("topics") or []
    if len(topics) != 4:
        raise ValueError(f"evento AgiN1ReceiptSealed requer 4 topics, obtido {len(topics)}")
    topic0 = normalize_bytes32_hex(str(topics[0]), field_name="topic0")
    if topic0 != RECEIPT_SEALED_TOPIC0:
        raise ValueError(f"topic0 inesperado para AgiN1ReceiptSealed: {topic0}")

    receipt_hash = normalize_bytes32_hex(str(topics[1]), field_name="receiptHash")
    proposal_hash = normalize_bytes32_hex(str(topics[2]), field_name="proposalHash")
    decision_code = normalize_bytes32_hex(str(topics[3]), field_name="decisionCode")

    data_hex = str(log.get("data", ""))
    data = bytes.fromhex(data_hex[2:] if data_hex.startswith("0x") else data_hex)
    model_id = "0x" + data[0:32].hex()
    off_model_name = int.from_bytes(data[32:64], "big")
    off_model_version = int.from_bytes(data[64:96], "big")
    policy_id = "0x" + data[96:128].hex()
    off_policy_version = int.from_bytes(data[128:160], "big")
    evidence_coverage = int.from_bytes(data[160:192], "big")
    risk_score = int.from_bytes(data[192:224], "big")
    safety_reason_code = "0x" + data[224:256].hex()
    safety_veto_hash = "0x" + data[256:288].hex()
    consent_scope = "0x" + data[288:320].hex()
    pii_commitment = "0x" + data[320:352].hex()
    regulatory_trail_hash = "0x" + data[352:384].hex()
    pinned_model_id = "0x" + data[384:416].hex()

    block_raw = log.get("blockNumber")
    block_number = (
        int(block_raw, 16)
        if isinstance(block_raw, str) and block_raw.startswith("0x")
        else (int(block_raw) if block_raw is not None else None)
    )
    gate_addr = str(log["address"]) if log.get("address") else None
    tx_hash = str(log["transactionHash"]) if log.get("transactionHash") else None

    safety_approved = safety_reason_code == keccak256_hex(b"APPROVED")

    return SealedReceiptRecord(
        proposal_hash=proposal_hash,
        model_id=model_id,
        model_name=_decode_string(data, off_model_name),
        model_version=_decode_string(data, off_model_version),
        policy_id=policy_id,
        policy_version=_decode_string(data, off_policy_version),
        context_hash=ZERO_BYTES32_HEX,
        evidence_coverage=evidence_coverage,
        risk_score=risk_score,
        safety_plane_decision=SafetyDecisionRecord(
            approved=safety_approved,
            reason_code=safety_reason_code,
            veto_hash=safety_veto_hash,
        ),
        decision_code=decision_code,
        receipt_hash=receipt_hash,
        consent_scope=consent_scope,
        pii_commitment=pii_commitment,
        regulatory_trail_hash=regulatory_trail_hash,
        pinned_model_id=pinned_model_id,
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
    proposal: N1Proposal,
) -> str:
    """Recomputa localmente `AgiN1GateFacade.computeSigningDigest(Proposal)`."""
    packed_evidence_refs = b"".join(_encode_bytes32(ref) for ref in proposal.evidence_refs)
    encoded = (
        _encode_uint256(chain_id)
        + _encode_address(gate_address)
        + _encode_bytes32(policy_id)
        + _encode_bytes32(proposal.proposal_hash or ZERO_BYTES32_HEX)
        + _encode_bytes32(proposal.model_id or ZERO_BYTES32_HEX)
        + keccak256(proposal.model_name.encode("utf-8"))
        + keccak256(proposal.model_version.encode("utf-8"))
        + _encode_bytes32(proposal.context_hash)
        + keccak256(proposal.payload)
        + _encode_bytes32(proposal.action_type)
        + _encode_uint256(proposal.risk_score)
        + _encode_bool(proposal.is_write_action)
        + keccak256(packed_evidence_refs)
        + _encode_uint256(proposal.evidence_coverage)
        + keccak256(proposal.pubkey)
        + _encode_bytes32(proposal.signature_scheme)
        + _encode_uint256(proposal.nonce)
    )
    return keccak256_hex(encoded)


def compute_receipt_hash_local(
    *,
    chain_id: int,
    gate_address: str,
    proposal_hash: str,
    model_id: str,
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
    consent_scope: str = ZERO_BYTES32_HEX,
    pii_commitment: str = ZERO_BYTES32_HEX,
    regulatory_trail_hash: str = ZERO_BYTES32_HEX,
    pinned_model_id: str = ZERO_BYTES32_HEX,
) -> str:
    """Recomputa localmente o `receiptHash` idêntico a `AgiN1GateFacade._finalize`."""
    enc_model_name = _encode_string(model_name)
    enc_model_version = _encode_string(model_version)
    enc_policy_version = _encode_string(policy_version)

    head_size = 32 * 19
    off_model_name = head_size
    off_model_version = off_model_name + len(enc_model_name)
    off_policy_version = off_model_version + len(enc_model_version)

    head = (
        _encode_uint256(chain_id)
        + _encode_address(gate_address)
        + _encode_bytes32(proposal_hash)
        + _encode_bytes32(model_id)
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
        + _encode_bytes32(consent_scope)
        + _encode_bytes32(pii_commitment)
        + _encode_bytes32(regulatory_trail_hash)
        + _encode_bytes32(pinned_model_id)
    )
    return keccak256_hex(head + enc_model_name + enc_model_version + enc_policy_version)


def _default_abi_candidates() -> tuple[Path, ...]:
    here = Path(__file__).resolve()
    candidates = [here.parent / "abi" / "AgiN1GateFacade.json"]
    if len(here.parents) >= 5:
        repo_abi = here.parents[4] / "contracts" / "agi-n1" / "abi" / "AgiN1GateFacade.json"
        candidates.insert(0, repo_abi)
    return tuple(candidates)


def load_action_gate_abi(abi_path: str | Path | None = None) -> dict[str, Any]:
    """Carrega e valida o ABI JSON gerado por Foundry para `AgiN1GateFacade`."""
    if abi_path is not None:
        path = Path(abi_path)
        if not path.is_file():
            raise FileNotFoundError(f"ABI AgiN1GateFacade não encontrado em {path}")
        payload = json.loads(path.read_text(encoding="utf-8"))
    else:
        payload = None
        for candidate in _default_abi_candidates():
            if candidate.is_file():
                payload = json.loads(candidate.read_text(encoding="utf-8"))
                break
        if payload is None:
            raise FileNotFoundError(
                "ABI AgiN1GateFacade.json não encontrado em contracts/agi-n1/abi nem no pacote"
            )

    abi = payload.get("abi")
    if not isinstance(abi, list):
        raise ValueError("ABI JSON inválido: campo 'abi' ausente ou malformado")

    names = {entry.get("name") for entry in abi if isinstance(entry, dict)}
    required = {
        "computeSigningDigest",
        "evaluateProposal",
        "evaluateProposalWithCompliance",
        "AgiN1ReceiptSealed",
    }
    missing = required - names
    if missing:
        raise ValueError(f"ABI AgiN1GateFacade incompleto: entradas ausentes {sorted(missing)}")
    return payload


@dataclass(frozen=True)
class ProposalSubmissionResult:
    """Resultado completo de submissão de proposta ao `AgiN1GateFacade`."""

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
    """Cliente do copiloto AGI-N1 para envio de propostas ao `AgiN1GateFacade` em Anvil."""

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
        compliance: ComplianceContextRecord | None = None,
        signature_override: bytes | None = None,
    ) -> ProposalSubmissionResult:
        """Assina e submete `proposal` ao `AgiN1GateFacade`, retornando o recibo selado."""
        assert_no_cleartext_pii(proposal.payload, context="submit_proposal.payload")
        started = time.perf_counter()

        chain_id = self.chain_id()
        if proposal.pubkey:
            effective_proposal = proposal
        else:
            _, derived_pubkey = self._signer(self.private_key, ZERO_BYTES32_HEX)
            effective_proposal = N1Proposal(
                proposal_hash=proposal.proposal_hash,
                model_id=proposal.model_id,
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
                pubkey=derived_pubkey,
                signature_scheme=proposal.signature_scheme or SCHEME_ECDSA_SECP256K1_HEX,
                nonce=proposal.nonce,
            )

        digest_calldata = encode_compute_signing_digest_calldata(effective_proposal)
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

        if compliance is not None:
            calldata = encode_evaluate_with_compliance_calldata(
                effective_proposal, compliance, effective_signature
            )
        else:
            calldata = encode_evaluate_calldata(effective_proposal, effective_signature)

        from_addr = self.sender_address or ("0x" + pubkey_bytes.hex())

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

        # Confirma consistência com o evento AgiN1ReceiptSealed emitido na transação.
        for log in tx_receipt.get("logs", []):
            topics = log.get("topics") or []
            if not topics or str(topics[0]).lower() != RECEIPT_SEALED_TOPIC0:
                continue
            if str(log.get("address", "")).lower() != self.gate_address:
                continue
            sealed_from_log = decode_receipt_sealed_log(log, chain_id=chain_id)
            if sealed_from_log.receipt_hash != gate_decision.receipt.receipt_hash:
                raise RuntimeError(
                    "divergência entre FacadeDecision (eth_call) e evento AgiN1ReceiptSealed on-chain"
                )
            gate_decision = GateDecisionRecord(
                approved=gate_decision.approved,
                reason_code=gate_decision.reason_code,
                receipt=SealedReceiptRecord(
                    proposal_hash=sealed_from_log.proposal_hash,
                    model_id=sealed_from_log.model_id,
                    model_name=sealed_from_log.model_name,
                    model_version=sealed_from_log.model_version,
                    policy_id=sealed_from_log.policy_id,
                    policy_version=sealed_from_log.policy_version,
                    context_hash=gate_decision.receipt.context_hash,
                    evidence_coverage=sealed_from_log.evidence_coverage,
                    risk_score=sealed_from_log.risk_score,
                    safety_plane_decision=gate_decision.receipt.safety_plane_decision,
                    decision_code=sealed_from_log.decision_code,
                    receipt_hash=sealed_from_log.receipt_hash,
                    consent_scope=sealed_from_log.consent_scope,
                    pii_commitment=sealed_from_log.pii_commitment,
                    regulatory_trail_hash=sealed_from_log.regulatory_trail_hash,
                    pinned_model_id=sealed_from_log.pinned_model_id,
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
        compliance: ComplianceContextRecord | None = None,
        signature_override: bytes | None = None,
    ) -> tuple[ProposalSubmissionResult, HumanDecision | None]:
        """Submete a proposta ao `AgiN1GateFacade` e só encaminha a `HumanDecision` se aprovada."""
        result = self.submit_proposal(
            proposal, compliance=compliance, signature_override=signature_override
        )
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
    "EVALUATE_PROPOSAL_SIGNATURE",
    "EVALUATE_SIGNATURE",
    "EVALUATE_WITH_COMPLIANCE_SIGNATURE",
    "ProposalSubmissionResult",
    "RECEIPT_SEALED_EVENT_SIGNATURE",
    "RECEIPT_SEALED_TOPIC0",
    "ZERO_BYTES32_HEX",
    "compute_receipt_hash_local",
    "compute_signing_digest_local",
    "decode_compliance_tuple",
    "decode_gate_decision",
    "decode_proposal_tuple",
    "decode_receipt_sealed_log",
    "encode_compliance_tuple",
    "encode_compute_signing_digest_calldata",
    "encode_evaluate_calldata",
    "encode_evaluate_with_compliance_calldata",
    "encode_gate_decision",
    "encode_proposal_tuple",
    "encode_receipt_sealed_log_data",
    "load_action_gate_abi",
]
