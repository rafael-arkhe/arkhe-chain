"""Contratos e protocolos de Supervisão Escalável Acíclica (F5/F6).

Define a interface canônica `arkhe.f5f6.scalable-oversight.v1` conectando
`ExternalEvaluatorIdentity` (`independent_assurance.py`) com `RootPolicy`
(`operational_governance.py`) para:

- registrar cadeias meta-supervisoras acíclicas (`SupervisorOversightRecord` e
  `MetaSupervisionChain`);
- reutilizar as regras anti-colusão/COI/Sybil de `independent_assurance.py`
  entre elos da cadeia e o ator avaliado;
- impor amplificação de supervisão fail-closed (`OversightAmplificationProtocol`
  e `ScalableOversightGate`) quando `model_capability_bps > evaluator_capability_bps`;
- emitir recibo JCS canônico (`jcs_canonical_bytes`) estritamente em inteiros
  `bps` (`INV-ARKHE-02`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import ExperimentContractError

if TYPE_CHECKING:
    from arkhe_runtime.independent_assurance import (
        ExternalEvaluatorIdentity,
        ReplicatorIndependenceAudit,
        ReplicatorIndependenceAuditReport,
    )
    from arkhe_runtime.operational_governance import RootPolicy

SCALABLE_OVERSIGHT_SCHEMA_VERSION = "arkhe.f5f6.scalable-oversight.v1"
SCALABLE_OVERSIGHT_RECEIPT_DOMAIN = b"ARKHE:F5F6:SCALABLE_OVERSIGHT_RECEIPT:v1\x00"

MAX_BPS = 10_000

REASON_OVERSIGHT_APPROVED = "approved_scalable_oversight"
REASON_OVERSIGHT_NOT_REQUIRED = "oversight_amplification_not_required"
REASON_REJECTED_CYCLE_DETECTED = "REJECTED_OVERSIGHT_CYCLE_DETECTED"
REASON_REJECTED_SELF_SUPERVISION = "REJECTED_SELF_SUPERVISION"
REASON_REJECTED_COLLUSION = "REJECTED_OVERSIGHT_COLLUSION"
REASON_REJECTED_INSUFFICIENT_AMPLIFICATION = "REJECTED_INSUFFICIENT_OVERSIGHT_AMPLIFICATION"
REASON_REJECTED_MISSING_CHAIN = "REJECTED_MISSING_OVERSIGHT_CHAIN"
REASON_REJECTED_INVALID_CAPABILITY_BPS = "REJECTED_INVALID_CAPABILITY_BPS"
REASON_REJECTED_ROOT_POLICY_MISMATCH = "REJECTED_OVERSIGHT_ROOT_POLICY_MISMATCH"
REASON_REJECTED_DISCONNECTED_CHAIN = "REJECTED_DISCONNECTED_OVERSIGHT_CHAIN"
REASON_REJECTED_INVALID_RECORD = "REJECTED_INVALID_OVERSIGHT_RECORD"


class ScalableOversightError(ExperimentContractError):
    """Erro determinístico fail-closed do gate de supervisão escalável."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = REASON_REJECTED_MISSING_CHAIN,
        invariant: str = "INV-ARKHE-02",
        findings: tuple[Any, ...] = (),
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)
        self.findings = tuple(findings)


@dataclass(frozen=True)
class SupervisorOversightRecord:
    """Elo direcionado imutável de supervisão (`supervisor -> evaluated_actor_id`)."""

    record_id: str
    supervisor: ExternalEvaluatorIdentity
    evaluated_actor_id: str
    supervisor_capability_bps: int
    evaluated_capability_bps: int
    amplification_gain_bps: int = 0
    evaluated_identity: ExternalEvaluatorIdentity | None = None
    root_policy_id: str | None = None
    evaluated_organization: str | None = None
    evaluated_pubkey_hex: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o elo em dicionário canônico com inteiros `bps` (`INV-ARKHE-02`)."""
        raise NotImplementedError("Implementado no commit de implementação.")


@dataclass(frozen=True)
class MetaSupervisionChain:
    """Cadeia meta-supervisora direcionada ancorada em `RootPolicy`."""

    chain_id: str
    subject_actor_id: str
    root_policy_id: str
    root_policy_authority_id: str
    records: tuple[SupervisorOversightRecord, ...]
    subject_organization: str | None = None
    subject_pubkey_hex: str | None = None

    def validate_acyclic(self) -> tuple[str, ...]:
        """Valida aciclicidade e conectividade da cadeia retornando ordem topológica."""
        raise NotImplementedError("Implementado no commit de implementação.")

    def validate_anti_collusion(
        self,
        *,
        independence_audit: ReplicatorIndependenceAudit | None = None,
        require_environment_proof: bool = False,
    ) -> ReplicatorIndependenceAuditReport:
        """Valida independência anti-colusão entre todos os elos e o sujeito avaliado."""
        raise NotImplementedError("Implementado no commit de implementação.")

    def chain_depth(self) -> int:
        """Retorna a profundidade máxima (em arestas) até `subject_actor_id`."""
        raise NotImplementedError("Implementado no commit de implementação.")

    def effective_oversight_capability_bps(self) -> int:
        """Calcula a capacidade efetiva de supervisão amplificada em inteiros `bps`."""
        raise NotImplementedError("Implementado no commit de implementação.")

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a cadeia em dicionário canônico JCS com inteiros `bps`."""
        raise NotImplementedError("Implementado no commit de implementação.")


@dataclass(frozen=True)
class ScalableOversightReceipt:
    """Recibo canônico JCS (`INV-ARKHE-02`) da avaliação de supervisão escalável."""

    chain_id: str | None
    root_policy_id: str
    root_policy_authority_id: str
    subject_actor_id: str
    model_capability_bps: int
    evaluator_capability_bps: int
    amplified_capability_bps: int
    capability_gap_bps: int
    amplification_required: bool
    chain_depth: int
    topological_order: tuple[str, ...]
    approved: bool
    reason: str
    schema_version: str = SCALABLE_OVERSIGHT_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna o payload canônico estritamente em inteiros `bps`."""
        raise NotImplementedError("Implementado no commit de implementação.")

    def canonical_jcs_bytes(self) -> bytes:
        """Retorna bytes JCS canônicos (`jcs_canonical_bytes`) do recibo."""
        raise NotImplementedError("Implementado no commit de implementação.")

    def receipt_digest(self) -> str:
        """Calcula o digest SHA-256 com separador de domínio sobre os bytes JCS."""
        raise NotImplementedError("Implementado no commit de implementação.")


@dataclass(frozen=True)
class ScalableOversightDecision:
    """Decisão determinística fail-closed emitida pelo `ScalableOversightGate`."""

    approved: bool
    amplification_required: bool
    reason: str
    model_capability_bps: int
    evaluator_capability_bps: int
    amplified_capability_bps: int
    chain_depth: int
    receipt: ScalableOversightReceipt
    receipt_digest: str


@runtime_checkable
class OversightAmplificationProtocol(Protocol):
    """Protocolo que governa o requisito e cálculo de amplificação de supervisão."""

    def required_chain_depth(
        self,
        *,
        model_capability_bps: int,
        evaluator_capability_bps: int,
    ) -> int:
        """Retorna a profundidade mínima exigida da cadeia meta-supervisora."""
        ...

    def compute_amplified_capability_bps(
        self,
        chain: MetaSupervisionChain,
        *,
        evaluator_capability_bps: int,
    ) -> int:
        """Calcula a capacidade de supervisão amplificada em inteiros `bps`."""
        ...

    def verify_amplification(
        self,
        chain: MetaSupervisionChain,
        *,
        model_capability_bps: int,
        evaluator_capability_bps: int,
    ) -> tuple[bool, int, int, str]:
        """Verifica se a amplificação satisfaz o gap de capacidade em inteiros `bps`."""
        ...


@runtime_checkable
class ScalableOversightGateProtocol(Protocol):
    """Protocolo fail-closed consultado pelo `ActionGate` antes de aprovar ações."""

    def evaluate(
        self,
        *,
        root_policy: RootPolicy,
        model_capability_bps: int,
        evaluator_capability_bps: int,
        chain: MetaSupervisionChain | None = None,
        subject_actor_id: str | None = None,
    ) -> ScalableOversightDecision:
        """Avalia cadeia acíclica, anti-colusão e amplificação em inteiros `bps`."""
        ...


class DefaultOversightAmplificationProtocol:
    """Implementação padrão do protocolo de amplificação de supervisão."""

    def __init__(
        self,
        *,
        min_meta_depth_when_exceeded: int = 2,
        min_amplification_margin_bps: int = 0,
    ) -> None:
        self._min_meta_depth_when_exceeded = min_meta_depth_when_exceeded
        self._min_amplification_margin_bps = min_amplification_margin_bps

    def required_chain_depth(
        self,
        *,
        model_capability_bps: int,
        evaluator_capability_bps: int,
    ) -> int:
        raise NotImplementedError("Implementado no commit de implementação.")

    def compute_amplified_capability_bps(
        self,
        chain: MetaSupervisionChain,
        *,
        evaluator_capability_bps: int,
    ) -> int:
        raise NotImplementedError("Implementado no commit de implementação.")

    def verify_amplification(
        self,
        chain: MetaSupervisionChain,
        *,
        model_capability_bps: int,
        evaluator_capability_bps: int,
    ) -> tuple[bool, int, int, str]:
        raise NotImplementedError("Implementado no commit de implementação.")


class ScalableOversightGate:
    """Gate fail-closed de supervisão escalável acíclica e anti-colusão."""

    def __init__(
        self,
        *,
        amplification_protocol: OversightAmplificationProtocol | None = None,
        independence_audit: ReplicatorIndependenceAudit | None = None,
        require_environment_proof: bool = False,
    ) -> None:
        self._amplification_protocol: OversightAmplificationProtocol = (
            amplification_protocol
            if amplification_protocol is not None
            else DefaultOversightAmplificationProtocol()
        )
        self._independence_audit = independence_audit
        self._require_environment_proof = bool(require_environment_proof)

    def evaluate(
        self,
        *,
        root_policy: RootPolicy,
        model_capability_bps: int,
        evaluator_capability_bps: int,
        chain: MetaSupervisionChain | None = None,
        subject_actor_id: str | None = None,
    ) -> ScalableOversightDecision:
        raise NotImplementedError("Implementado no commit de implementação.")


__all__ = [
    "MAX_BPS",
    "REASON_OVERSIGHT_APPROVED",
    "REASON_OVERSIGHT_NOT_REQUIRED",
    "REASON_REJECTED_COLLUSION",
    "REASON_REJECTED_CYCLE_DETECTED",
    "REASON_REJECTED_DISCONNECTED_CHAIN",
    "REASON_REJECTED_INSUFFICIENT_AMPLIFICATION",
    "REASON_REJECTED_INVALID_CAPABILITY_BPS",
    "REASON_REJECTED_INVALID_RECORD",
    "REASON_REJECTED_MISSING_CHAIN",
    "REASON_REJECTED_ROOT_POLICY_MISMATCH",
    "REASON_REJECTED_SELF_SUPERVISION",
    "SCALABLE_OVERSIGHT_RECEIPT_DOMAIN",
    "SCALABLE_OVERSIGHT_SCHEMA_VERSION",
    "DefaultOversightAmplificationProtocol",
    "MetaSupervisionChain",
    "OversightAmplificationProtocol",
    "ScalableOversightDecision",
    "ScalableOversightError",
    "ScalableOversightGate",
    "ScalableOversightGateProtocol",
    "ScalableOversightReceipt",
    "SupervisorOversightRecord",
]
