"""Esquemas de domínio do copiloto AGI-N1 (Estágio 0) e salvaguardas LGPD / Decreto 13.135/2026.

Define as estruturas `N1Proposal`, `SafetyDecisionRecord`, `SealedReceiptRecord`,
`GateDecisionRecord` e `HumanDecision`, espelhando `contracts/agi-n1/AgiN1Types.sol`
sem acoplar o planejador HTN em `action_gate_client.py`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

from arkhe_runtime.action_gate_client import SCHEME_ECDSA_SECP256K1_HEX
from arkhe_runtime.episodic_memory import ZERO_BYTES32_HEX, keccak256_hex

MAX_BPS = 10_000

REASON_APPROVED = keccak256_hex(b"APPROVED")
REASON_REJECTED_INVALID_SIGNATURE = keccak256_hex(b"REJECTED_INVALID_SIGNATURE")
REASON_REJECTED_SAFETY_VETO = keccak256_hex(b"REJECTED_SAFETY_VETO")
REASON_REJECTED_POLICY_VIOLATION = keccak256_hex(b"REJECTED_POLICY_VIOLATION")
REASON_REJECTED_INSUFFICIENT_EVIDENCE = keccak256_hex(b"REJECTED_INSUFFICIENT_EVIDENCE")
REASON_REJECTED_INDETERMINATE = keccak256_hex(b"REJECTED_INDETERMINATE")

AGI_N1_REASON_CODES: dict[str, str] = {
    REASON_APPROVED: "APPROVED",
    REASON_REJECTED_INVALID_SIGNATURE: "REJECTED_INVALID_SIGNATURE",
    REASON_REJECTED_SAFETY_VETO: "REJECTED_SAFETY_VETO",
    REASON_REJECTED_POLICY_VIOLATION: "REJECTED_POLICY_VIOLATION",
    REASON_REJECTED_INSUFFICIENT_EVIDENCE: "REJECTED_INSUFFICIENT_EVIDENCE",
    REASON_REJECTED_INDETERMINATE: "REJECTED_INDETERMINATE",
}

MUTABLE_MODEL_ALIASES: frozenset[str] = frozenset(
    {
        "",
        "latest",
        "current",
        "stable",
        "prod",
        "production",
        "default",
        "canary",
        "staging",
        "head",
        "main",
    }
)

# Padrões de detecção de dados pessoais em texto claro (LGPD / Decreto 13.135/2026).
_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cpf_formatado", re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")),
    ("cpf_rotulado", re.compile(r"(?i)\bcpf\s*[:=#]?\s*\d{11}\b")),
    ("cnpj_formatado", re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("telefone_br", re.compile(r"(?:\+55\s*)?\(\d{2}\)\s*9?\d{4}-\d{4}\b")),
)


class PiiExposureError(ValueError):
    """Erro disparado quando um payload ou recibo contém dados pessoais em texto claro."""


class ProposalRejectedError(RuntimeError):
    """Erro disparado ao tentar encaminhar proposta rejeitada para `HumanDecision`."""


def normalize_bytes32_hex(value: str, *, field_name: str = "bytes32") -> str:
    """Normaliza uma string hexadecimal de 32 bytes para o formato `0x...` em minúsculas."""
    cleaned = value.lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64:
        raise ValueError(
            f"{field_name} inválido: esperados 64 caracteres hex, obtido {len(cleaned)}"
        )
    bytes.fromhex(cleaned)
    return "0x" + cleaned


def normalize_address_hex(value: str, *, field_name: str = "address") -> str:
    """Normaliza um endereço EVM de 20 bytes para o formato `0x...` em minúsculas."""
    cleaned = value.lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 40:
        raise ValueError(
            f"{field_name} inválido: esperados 40 caracteres hex, obtido {len(cleaned)}"
        )
    bytes.fromhex(cleaned)
    return "0x" + cleaned


def contains_cleartext_pii(data: bytes | str) -> str | None:
    """Retorna o nome do padrão PII detectado em texto claro ou `None` se estiver conforme."""
    text = (
        data.decode("utf-8", errors="ignore") if isinstance(data, (bytes, bytearray)) else str(data)
    )
    for label, pattern in _PII_PATTERNS:
        if pattern.search(text):
            return label
    return None


def assert_no_cleartext_pii(data: bytes | str, *, context: str = "payload") -> None:
    """Garante conformidade com a LGPD e o Decreto 13.135/2026 bloqueando PII em texto claro."""
    detected = contains_cleartext_pii(data)
    if detected is not None:
        raise PiiExposureError(
            f"violação LGPD / Decreto 13.135/2026 em {context}: "
            f"dado pessoal em texto claro detectado ({detected})"
        )


def pseudonymize_identifier(raw_identifier: str, *, salt: str = "arkhe-lgpd-v1") -> str:
    """Pseudonimiza um identificador pessoal/operacional com Keccak-256 antes do registro."""
    if not raw_identifier:
        raise ValueError("identificador para pseudonimização não pode ser vazio")
    return keccak256_hex(f"{salt}:{raw_identifier}".encode())


@dataclass(frozen=True)
class AttendanceContext:
    """Contexto pseudonimizado de atendimento N1 conforme a LGPD e o Decreto 13.135/2026."""

    ticket_id_hash: str
    channel: str
    intent_category: str
    evidence_ids: tuple[str, ...]
    pii_exposed: bool = False
    consent_scope: str = ZERO_BYTES32_HEX

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "ticket_id_hash",
            normalize_bytes32_hex(self.ticket_id_hash, field_name="ticket_id_hash"),
        )
        object.__setattr__(
            self,
            "consent_scope",
            normalize_bytes32_hex(self.consent_scope, field_name="consent_scope"),
        )
        assert_no_cleartext_pii(self.channel, context="AttendanceContext.channel")
        assert_no_cleartext_pii(self.intent_category, context="AttendanceContext.intent_category")
        for ev in self.evidence_ids:
            assert_no_cleartext_pii(ev, context="AttendanceContext.evidence_ids")

    def compute_context_hash(self) -> str:
        canonical = json.dumps(
            {
                "channel": self.channel,
                "consent_scope": self.consent_scope,
                "evidence_ids": list(self.evidence_ids),
                "intent_category": self.intent_category,
                "pii_exposed": self.pii_exposed,
                "ticket_id_hash": self.ticket_id_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return keccak256_hex(canonical)


@dataclass(frozen=True)
class N1Proposal:
    """Proposta AGI-N1 espelhando fielmente a struct `Proposal` em `AgiN1Types.sol`."""

    model_name: str
    model_version: str
    context_hash: str
    payload: bytes
    action_type: str
    is_write_action: bool
    risk_score: int
    evidence_refs: tuple[str, ...]
    evidence_coverage: int
    pii_exposed: bool
    consent_scope: str
    pubkey: bytes
    signature_scheme: str = SCHEME_ECDSA_SECP256K1_HEX

    def __post_init__(self) -> None:
        if not self.model_name:
            raise ValueError("model_name não pode ser vazio")
        if not (0 <= int(self.risk_score) <= MAX_BPS):
            raise ValueError(f"risk_score fora da faixa 0..{MAX_BPS}: {self.risk_score}")
        if not (0 <= int(self.evidence_coverage) <= MAX_BPS):
            raise ValueError(
                f"evidence_coverage fora da faixa 0..{MAX_BPS}: {self.evidence_coverage}"
            )
        object.__setattr__(
            self,
            "context_hash",
            normalize_bytes32_hex(self.context_hash, field_name="context_hash"),
        )
        object.__setattr__(
            self, "action_type", normalize_bytes32_hex(self.action_type, field_name="action_type")
        )
        object.__setattr__(
            self,
            "evidence_refs",
            tuple(
                normalize_bytes32_hex(ref, field_name="evidence_refs[]")
                for ref in self.evidence_refs
            ),
        )
        object.__setattr__(
            self,
            "consent_scope",
            normalize_bytes32_hex(self.consent_scope, field_name="consent_scope"),
        )
        object.__setattr__(
            self,
            "signature_scheme",
            normalize_bytes32_hex(self.signature_scheme, field_name="signature_scheme"),
        )
        if not isinstance(self.payload, (bytes, bytearray)):
            raise TypeError("payload deve ser bytes")
        object.__setattr__(self, "payload", bytes(self.payload))
        if not isinstance(self.pubkey, (bytes, bytearray)):
            raise TypeError("pubkey deve ser bytes")
        object.__setattr__(self, "pubkey", bytes(self.pubkey))
        assert_no_cleartext_pii(self.payload, context="N1Proposal.payload")

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_name": self.model_name,
            "model_version": self.model_version,
            "context_hash": self.context_hash,
            "payload_hex": "0x" + self.payload.hex(),
            "action_type": self.action_type,
            "is_write_action": self.is_write_action,
            "risk_score": self.risk_score,
            "evidence_refs": list(self.evidence_refs),
            "evidence_coverage": self.evidence_coverage,
            "pii_exposed": self.pii_exposed,
            "consent_scope": self.consent_scope,
            "pubkey_hex": "0x" + self.pubkey.hex(),
            "signature_scheme": self.signature_scheme,
        }


@dataclass(frozen=True)
class SafetyDecisionRecord:
    """Decisão do `AgiN1SafetyPlane` (portão G2)."""

    approved: bool
    reason_code: str
    veto_hash: str
    signature_hex: str
    safety_signer: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "reason_code", normalize_bytes32_hex(self.reason_code, field_name="reason_code")
        )
        object.__setattr__(
            self, "veto_hash", normalize_bytes32_hex(self.veto_hash, field_name="veto_hash")
        )
        object.__setattr__(
            self,
            "safety_signer",
            normalize_address_hex(self.safety_signer, field_name="safety_signer"),
        )
        sig = self.signature_hex.lower()
        if not sig.startswith("0x"):
            sig = "0x" + sig
        bytes.fromhex(sig[2:])
        object.__setattr__(self, "signature_hex", sig)

    def to_dict(self) -> dict[str, Any]:
        return {
            "approved": self.approved,
            "reason_code": self.reason_code,
            "reason_label": AGI_N1_REASON_CODES.get(self.reason_code, "UNKNOWN"),
            "veto_hash": self.veto_hash,
            "signature_hex": self.signature_hex,
            "safety_signer": self.safety_signer,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SafetyDecisionRecord:
        return cls(
            approved=bool(data["approved"]),
            reason_code=str(data["reason_code"]),
            veto_hash=str(data["veto_hash"]),
            signature_hex=str(data.get("signature_hex", "0x")),
            safety_signer=str(data["safety_signer"]),
        )


@dataclass(frozen=True)
class SealedReceiptRecord:
    """Recibo selado emitido pelo `AgiN1ActionGate` (espelho de `SealedReceipt`)."""

    model_name: str
    model_version: str
    policy_id: str
    policy_version: str
    context_hash: str
    evidence_coverage: int
    risk_score: int
    safety_plane_decision: SafetyDecisionRecord
    decision_code: str
    receipt_hash: str
    chain_id: int | None = None
    gate_address: str | None = None
    tx_hash: str | None = None
    block_number: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "policy_id", normalize_bytes32_hex(self.policy_id, field_name="policy_id")
        )
        object.__setattr__(
            self,
            "context_hash",
            normalize_bytes32_hex(self.context_hash, field_name="context_hash"),
        )
        object.__setattr__(
            self,
            "decision_code",
            normalize_bytes32_hex(self.decision_code, field_name="decision_code"),
        )
        object.__setattr__(
            self,
            "receipt_hash",
            normalize_bytes32_hex(self.receipt_hash, field_name="receipt_hash"),
        )
        if self.gate_address is not None:
            object.__setattr__(
                self,
                "gate_address",
                normalize_address_hex(self.gate_address, field_name="gate_address"),
            )
        if self.tx_hash is not None:
            object.__setattr__(
                self, "tx_hash", normalize_bytes32_hex(self.tx_hash, field_name="tx_hash")
            )

    @property
    def decision_label(self) -> str:
        return AGI_N1_REASON_CODES.get(self.decision_code, "UNKNOWN")

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": "agi-n1-receipt-v1",
            "model_name": self.model_name,
            "model_version": self.model_version,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "context_hash": self.context_hash,
            "evidence_coverage": int(self.evidence_coverage),
            "risk_score": int(self.risk_score),
            "safety_plane_decision": self.safety_plane_decision.to_dict(),
            "decision_code": self.decision_code,
            "decision_label": self.decision_label,
            "receipt_hash": self.receipt_hash,
            "chain_id": self.chain_id,
            "gate_address": self.gate_address,
            "tx_hash": self.tx_hash,
            "block_number": self.block_number,
        }
        assert_no_cleartext_pii(
            json.dumps(payload, sort_keys=True, separators=(",", ":")),
            context="SealedReceiptRecord",
        )
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SealedReceiptRecord:
        return cls(
            model_name=str(data["model_name"]),
            model_version=str(data["model_version"]),
            policy_id=str(data["policy_id"]),
            policy_version=str(data["policy_version"]),
            context_hash=str(data["context_hash"]),
            evidence_coverage=int(data["evidence_coverage"]),
            risk_score=int(data["risk_score"]),
            safety_plane_decision=SafetyDecisionRecord.from_dict(data["safety_plane_decision"]),
            decision_code=str(data["decision_code"]),
            receipt_hash=str(data["receipt_hash"]),
            chain_id=None if data.get("chain_id") is None else int(data["chain_id"]),
            gate_address=None if data.get("gate_address") is None else str(data["gate_address"]),
            tx_hash=None if data.get("tx_hash") is None else str(data["tx_hash"]),
            block_number=None if data.get("block_number") is None else int(data["block_number"]),
        )


@dataclass(frozen=True)
class GateDecisionRecord:
    """Retorno estruturado da avaliação do `AgiN1ActionGate`."""

    approved: bool
    reason_code: str
    receipt: SealedReceiptRecord

    @property
    def reason_label(self) -> str:
        return AGI_N1_REASON_CODES.get(self.reason_code, "UNKNOWN")

    def to_dict(self) -> dict[str, Any]:
        return {
            "approved": self.approved,
            "reason_code": self.reason_code,
            "reason_label": self.reason_label,
            "receipt": self.receipt.to_dict(),
        }


@dataclass(frozen=True)
class HumanDecision:
    """Decisão humana do atendente N1 — só pode ser instanciada após aprovação do `ActionGate`."""

    decision: Literal["ACCEPT", "EDIT", "REJECT"]
    attendant_id_hash: str
    receipt_hash: str
    notes_hash: str = ZERO_BYTES32_HEX
    timestamp_utc: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    )

    def __post_init__(self) -> None:
        if self.decision not in ("ACCEPT", "EDIT", "REJECT"):
            raise ValueError(f"decisão humana inválida: {self.decision!r}")
        object.__setattr__(
            self,
            "attendant_id_hash",
            normalize_bytes32_hex(self.attendant_id_hash, field_name="attendant_id_hash"),
        )
        object.__setattr__(
            self,
            "receipt_hash",
            normalize_bytes32_hex(self.receipt_hash, field_name="receipt_hash"),
        )
        object.__setattr__(
            self,
            "notes_hash",
            normalize_bytes32_hex(self.notes_hash, field_name="notes_hash"),
        )

    @classmethod
    def from_gate_decision(
        cls,
        gate_decision: GateDecisionRecord,
        *,
        decision: Literal["ACCEPT", "EDIT", "REJECT"],
        attendant_id: str,
        notes: str = "",
    ) -> HumanDecision:
        """Constrói `HumanDecision` apenas se `gate_decision.approved` for verdadeiro."""
        if not gate_decision.approved:
            raise ProposalRejectedError(
                f"proposta rejeitada pelo ActionGate ({gate_decision.reason_label}) "
                "não pode alcançar HumanDecision"
            )
        attendant_hash = pseudonymize_identifier(attendant_id, salt="arkhe-attendant-lgpd-v1")
        notes_hash = ZERO_BYTES32_HEX if not notes else keccak256_hex(notes.encode("utf-8"))
        return cls(
            decision=decision,
            attendant_id_hash=attendant_hash,
            receipt_hash=gate_decision.receipt.receipt_hash,
            notes_hash=notes_hash,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "attendant_id_hash": self.attendant_id_hash,
            "receipt_hash": self.receipt_hash,
            "notes_hash": self.notes_hash,
            "timestamp_utc": self.timestamp_utc,
        }


def compute_evidence_refs(evidence_ids: Sequence[str]) -> tuple[str, ...]:
    """Converte identificadores de evidência em hashes `bytes32` determinísticos."""
    refs: list[str] = []
    for item in evidence_ids:
        assert_no_cleartext_pii(item, context="evidence_id")
        refs.append(keccak256_hex(item.encode("utf-8")))
    return tuple(refs)
