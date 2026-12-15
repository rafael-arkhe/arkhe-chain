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
except ImportError as exc:  # pragma: no cover - exercitado quando extra agi-n1 não está instalado
    raise ImportError(
        "arkhe_runtime.agi_n1_copilot requer o pacote canônico `agi-core` "
        "(instale `arkhe-runtime[agi-n1]` ou `agi-core` de rafael-arkhe/quadratic-agi)."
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
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")

    def to_canonical(self) -> SafetyDecision:
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SafetyDecisionRecord:
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")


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
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")

    def to_on_chain_receipt(
        self,
        *,
        proposal_id: str,
        action_type: str,
        signing_digest: str = ZERO_BYTES32,
        signature: str = "0x",
        log_index: int = 0,
    ) -> OnChainReceipt:
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")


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
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")

    @classmethod
    def from_proposal_outcome(cls, outcome: ProposalOutcome) -> GateDecisionRecord:
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")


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
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")

    def to_proposal_outcome(
        self,
        *,
        forwarded_to_attendant: bool = False,
        human_decision: HumanDecision | None = None,
        log_index: int = 0,
    ) -> ProposalOutcome:
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")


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
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")

    @property
    def canonical_client(self) -> ActionGateCopilotClient:
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")

    def submit_proposal(
        self,
        proposal: N1Proposal,
        *,
        signature_override: bytes | None = None,
    ) -> ProposalSubmissionResult:
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")

    def propose_and_route(
        self,
        proposal: N1Proposal,
        *,
        human_decision_handler: Callable[[GateDecisionRecord], HumanDecision] | None = None,
        signature_override: bytes | None = None,
    ) -> tuple[ProposalSubmissionResult, HumanDecision | None]:
        raise NotImplementedError("Implementado no Commit 3 (shim delegador)")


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
