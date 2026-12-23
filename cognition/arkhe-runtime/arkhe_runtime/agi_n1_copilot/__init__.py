"""Shim fino de compatibilidade temporária para `agi_core.copilot` (`rafael-arkhe/quadratic-agi`).

Este subpacote está DEPRECIADO e congelado sob `[deprecated_duplicates.agi-n1-copilot]` em
`architecture-registry.toml` (remoção prevista em `0.3.0-wave2`).

Não adicione lógica de domínio, codificação ABI, transporte JSON-RPC ou cópias de
`ActionGate.json` neste subpacote. Migre os imports para `agi_core.copilot`.
"""

from __future__ import annotations

import warnings
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEPRECATION_TARGET_VERSION = "0.3.0-wave2"
DEPRECATION_MESSAGE = (
    "arkhe_runtime.agi_n1_copilot está depreciado e será removido em "
    f"{DEPRECATION_TARGET_VERSION}; migre para `agi_core.copilot` "
    "(ActionGateCopilotClient, N1Proposal, OnChainReceipt, ProposalOutcome, SafetyDecision)."
)

warnings.warn(DEPRECATION_MESSAGE, DeprecationWarning, stacklevel=2)

try:
    from agi_core.copilot.propose import ActionGateCopilotClient, load_action_gate_abi
    from agi_core.copilot.schemas import (
        FORBIDDEN_MODEL_ALIASES as MUTABLE_MODEL_ALIASES,
    )
    from agi_core.copilot.schemas import (
        REASON_APPROVED,
        REASON_CODE_LABELS,
        REASON_REJECTED_INDETERMINATE,
        REASON_REJECTED_INSUFFICIENT_EVIDENCE,
        REASON_REJECTED_INVALID_SIGNATURE,
        REASON_REJECTED_POLICY_VIOLATION,
        REASON_REJECTED_SAFETY_VETO,
        REASON_SAFETY_VETO,
        ZERO_ADDRESS,
        ZERO_BYTES32,
        HumanDecision,
        N1Proposal,
        OnChainReceipt,
        ProposalOutcome,
        SafetyDecision,
        decode_reason_label,
    )
    from agi_core.copilot.schemas import (
        contains_plaintext_pii as contains_cleartext_pii,
    )
except ImportError as exc:  # pragma: no cover - exercitado quando agi-core não está instalado
    raise ImportError(
        "arkhe_runtime.agi_n1_copilot requer o pacote canônico `agi-core==0.2.0` de "
        "`rafael-arkhe/quadratic-agi`, instalado exclusivamente via "
        "`cognition/arkhe-runtime/requirements-agi-n1.lock` com "
        "`--require-hashes --no-index --find-links <wheelhouse>` "
        "(além do extra `arkhe-runtime[agi-n1]` para `eth-account`)."
    ) from exc

AGI_N1_REASON_CODES: dict[str, str] = dict(REASON_CODE_LABELS)


class ProposalRejectedError(RuntimeError):
    """Erro disparado ao tentar encaminhar proposta rejeitada para `HumanDecision`."""


@dataclass(frozen=True)
class SafetyDecisionRecord:
    """Adaptador legado da decisão `SafetyDecision` de `agi_core.copilot.schemas`."""

    approved: bool
    reason_code: str
    veto_hash: str
    signature_hex: str
    safety_signer: str

    @classmethod
    def from_canonical(cls, decision: SafetyDecision) -> SafetyDecisionRecord:
        return cls(
            approved=decision.approved,
            reason_code=decision.reason_code,
            veto_hash=decision.veto_hash,
            signature_hex=decision.signature,
            safety_signer=decision.safety_signer,
        )

    def to_canonical(self) -> SafetyDecision:
        return SafetyDecision(
            approved=self.approved,
            reason_code=self.reason_code,
            veto_hash=self.veto_hash,
            signature=self.signature_hex,
            safety_signer=self.safety_signer,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "approved": self.approved,
            "reason_code": self.reason_code,
            "reason_label": decode_reason_label(self.reason_code),
            "veto_hash": self.veto_hash,
            "signature_hex": self.signature_hex,
            "safety_signer": self.safety_signer,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SafetyDecisionRecord:
        canonical = SafetyDecision.from_dict(
            {
                "approved": data["approved"],
                "reason_code": data["reason_code"],
                "veto_hash": data["veto_hash"],
                "signature": data.get("signature_hex", data.get("signature", "0x")),
                "safety_signer": data["safety_signer"],
            }
        )
        return cls.from_canonical(canonical)


@dataclass(frozen=True)
class SealedReceiptRecord:
    """Adaptador legado de `OnChainReceipt` de `agi_core.copilot.schemas`."""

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

    @property
    def decision_label(self) -> str:
        return decode_reason_label(self.decision_code)

    @classmethod
    def from_on_chain_receipt(cls, receipt: OnChainReceipt) -> SealedReceiptRecord:
        return cls(
            model_name=receipt.model_name,
            model_version=receipt.model_version,
            policy_id=receipt.policy_id,
            policy_version=receipt.policy_version,
            context_hash=receipt.context_hash,
            evidence_coverage=receipt.evidence_coverage,
            risk_score=receipt.risk_score,
            safety_plane_decision=SafetyDecisionRecord.from_canonical(
                receipt.safety_plane_decision
            ),
            decision_code=receipt.decision_code,
            receipt_hash=receipt.receipt_hash,
            chain_id=receipt.chain_id,
            gate_address=receipt.gate_address,
            tx_hash=receipt.tx_hash,
            block_number=receipt.block_number,
        )

    def to_on_chain_receipt(
        self,
        *,
        proposal_id: str,
        action_type: str,
        signing_digest: str = ZERO_BYTES32,
        signature: str = "0x",
        log_index: int = 0,
    ) -> OnChainReceipt:
        return OnChainReceipt(
            approved=(
                self.decision_code == REASON_APPROVED and self.safety_plane_decision.approved
            ),
            decision_code=self.decision_code,
            decision_label=self.decision_label,
            receipt_hash=self.receipt_hash,
            model_name=self.model_name,
            model_version=self.model_version,
            policy_id=self.policy_id,
            policy_version=self.policy_version,
            context_hash=self.context_hash,
            evidence_coverage=self.evidence_coverage,
            risk_score=self.risk_score,
            safety_plane_decision=self.safety_plane_decision.to_canonical(),
            chain_id=0 if self.chain_id is None else self.chain_id,
            gate_address=ZERO_ADDRESS if self.gate_address is None else self.gate_address,
            tx_hash=ZERO_BYTES32 if self.tx_hash is None else self.tx_hash,
            block_number=0 if self.block_number is None else self.block_number,
            log_index=log_index,
            proposal_id=proposal_id,
            action_type=action_type,
            signing_digest=signing_digest,
            signature=signature,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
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


@dataclass(frozen=True)
class GateDecisionRecord:
    """Adaptador legado de `OnChainReceipt` / `ProposalOutcome` de `agi_core.copilot.schemas`."""

    approved: bool
    reason_code: str
    receipt: SealedReceiptRecord

    @property
    def reason_label(self) -> str:
        return decode_reason_label(self.reason_code)

    @classmethod
    def from_on_chain_receipt(cls, receipt: OnChainReceipt) -> GateDecisionRecord:
        return cls(
            approved=receipt.approved,
            reason_code=receipt.decision_code,
            receipt=SealedReceiptRecord.from_on_chain_receipt(receipt),
        )

    @classmethod
    def from_proposal_outcome(cls, outcome: ProposalOutcome) -> GateDecisionRecord:
        return cls.from_on_chain_receipt(outcome.receipt)

    def to_dict(self) -> dict[str, Any]:
        return {
            "approved": self.approved,
            "reason_code": self.reason_code,
            "reason_label": self.reason_label,
            "receipt": self.receipt.to_dict(),
        }


@dataclass(frozen=True)
class ProposalSubmissionResult:
    """Adaptador legado de `ProposalOutcome` de `agi_core.copilot.schemas`."""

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

    @classmethod
    def from_proposal_outcome(cls, outcome: ProposalOutcome) -> ProposalSubmissionResult:
        return cls(
            proposal=outcome.proposal,
            gate_decision=GateDecisionRecord.from_proposal_outcome(outcome),
            signing_digest=outcome.receipt.signing_digest,
            signature_hex=outcome.receipt.signature,
            latency_ms=outcome.latency_ms,
        )

    def to_proposal_outcome(
        self,
        *,
        forwarded_to_attendant: bool = False,
        human_decision: HumanDecision | None = None,
        log_index: int = 0,
    ) -> ProposalOutcome:
        return ProposalOutcome(
            proposal=self.proposal,
            receipt=self.receipt.to_on_chain_receipt(
                proposal_id=self.proposal.proposal_id,
                action_type=self.proposal.action_type,
                signing_digest=self.signing_digest,
                signature=self.signature_hex,
                log_index=log_index,
            ),
            forwarded_to_attendant=forwarded_to_attendant,
            human_decision=human_decision,
            latency_ms=self.latency_ms,
        )


class AgiN1CopilotClient:
    """Shim depreciado que delega toda execução ao `ActionGateCopilotClient` de `agi-core`."""

    def __init__(
        self,
        *,
        rpc_url: str,
        gate_address: str,
        private_key: str,
        sender_address: str | None = None,
        abi_path: str | Path | None = None,
        timeout_secs: float = 10.0,
        _delegate: ActionGateCopilotClient | None = None,
    ) -> None:
        warnings.warn(DEPRECATION_MESSAGE, DeprecationWarning, stacklevel=2)
        self._client = (
            _delegate
            if _delegate is not None
            else ActionGateCopilotClient(
                rpc_url=rpc_url,
                gate_address=gate_address,
                private_key=private_key,
                abi_path=abi_path,
                sender_address=sender_address,
                timeout_secs=timeout_secs,
            )
        )

    @property
    def canonical_client(self) -> ActionGateCopilotClient:
        return self._client

    def submit_proposal(
        self,
        proposal: N1Proposal,
        *,
        signature_override: bytes | None = None,
    ) -> ProposalSubmissionResult:
        """Delega submissão ao `ActionGateCopilotClient` e traduz `ProposalOutcome`."""
        outcome = self._client.propose_and_deliver(
            proposal,
            attendant_callback=None,
            override_signature=signature_override,
        )
        return ProposalSubmissionResult.from_proposal_outcome(outcome)

    def propose_and_route(
        self,
        proposal: N1Proposal,
        *,
        human_decision_handler: Callable[[GateDecisionRecord], HumanDecision] | None = None,
        signature_override: bytes | None = None,
    ) -> tuple[ProposalSubmissionResult, HumanDecision | None]:
        """Delega roteamento fail-closed ao `ActionGateCopilotClient.propose_and_deliver`."""

        def _attendant_adapter(
            _prop: N1Proposal,
            receipt: OnChainReceipt,
        ) -> HumanDecision:
            assert human_decision_handler is not None
            return human_decision_handler(GateDecisionRecord.from_on_chain_receipt(receipt))

        outcome = self._client.propose_and_deliver(
            proposal,
            attendant_callback=_attendant_adapter if human_decision_handler is not None else None,
            override_signature=signature_override,
        )
        return ProposalSubmissionResult.from_proposal_outcome(outcome), outcome.human_decision


__all__ = [
    "AGI_N1_REASON_CODES",
    "ActionGateCopilotClient",
    "AgiN1CopilotClient",
    "DEPRECATION_MESSAGE",
    "DEPRECATION_TARGET_VERSION",
    "GateDecisionRecord",
    "HumanDecision",
    "MUTABLE_MODEL_ALIASES",
    "N1Proposal",
    "OnChainReceipt",
    "ProposalOutcome",
    "ProposalRejectedError",
    "ProposalSubmissionResult",
    "REASON_APPROVED",
    "REASON_REJECTED_INDETERMINATE",
    "REASON_REJECTED_INSUFFICIENT_EVIDENCE",
    "REASON_REJECTED_INVALID_SIGNATURE",
    "REASON_REJECTED_POLICY_VIOLATION",
    "REASON_REJECTED_SAFETY_VETO",
    "REASON_SAFETY_VETO",
    "SafetyDecision",
    "SafetyDecisionRecord",
    "SealedReceiptRecord",
    "contains_cleartext_pii",
    "load_action_gate_abi",
]
