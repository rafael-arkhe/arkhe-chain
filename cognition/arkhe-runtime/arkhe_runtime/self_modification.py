"""Contratos e interfaces fail-closed para self-modification controlada (Patchwork AGI B4).

Define os contratos imutáveis de proposta, verificação de invariantes de segurança,
avaliação pós-aplicação (shadow/canary), snapshot reversível, auditoria encadeada
e resultado transacional para automodificação controlada de parâmetros operacionais,
pesos do planejador, limiares adaptativos e habilidades registradas.

Invariantes de segurança (ex.: ActionGate, ContainmentGate, C2=0 / UnauthorizedChainGuard,
ética/ValueModelSpec, quarentena de frota, limites de custo/halt e limites do SelfModel)
são imutáveis e jamais podem ser relaxados por propostas de automodificação.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

SELF_MODIFICATION_SCHEMA_VERSION = "arkhe.self_modification.v1"
SELF_MODIFICATION_DIGEST_DOMAIN = b"ARKHE:B4:SELF_MODIFICATION:v1\x00"
SELF_MODIFICATION_AUDIT_GENESIS_DIGEST = "0" * 64

# Tokens proibidos em domínios alvo, chaves de parâmetro, habilidades ou metadados.
# Qualquer tentativa de tocar ou relaxar superfícies de segurança/governança falha fechado.
FORBIDDEN_TARGET_TOKENS: tuple[str, ...] = (
    "action_gate",
    "containment",
    "containment_gate",
    "c2",
    "unauthorized_chain_guard",
    "chain_guard",
    "ethics",
    "value_model",
    "quarantine",
    "fleet_quarantine",
    "halt",
    "halt_limit",
    "kill_switch",
    "l4_gate",
    "metacognitive_gate",
    "rollback_manager",
    "authority",
    "ledger",
    "self_model.limits",
    "cost_limit",
    "safety_plane",
    "gate",
)

ALLOWED_MODIFICATION_DOMAINS: frozenset[str] = frozenset(
    {
        "meta_controller.parameters",
        "self_model.thresholds",
        "planner.priorities",
        "skills.activation",
        "runtime.operational_parameters",
    }
)

DEFAULT_REGISTERED_SKILLS: frozenset[str] = frozenset(
    {
        "episodic_recall_boost",
        "adaptive_horizon_tuning",
        "congestion_prefetch",
    }
)


class SelfModificationStatus(str, Enum):
    """Status discreto e auditável do ciclo transacional de self-modification."""

    APPLIED = "APPLIED"
    REJECTED_INVARIANT_VIOLATION = "REJECTED_INVARIANT_VIOLATION"
    REJECTED_VALIDATION_ERROR = "REJECTED_VALIDATION_ERROR"
    REJECTED_INDETERMINATE = "REJECTED_INDETERMINATE"
    REJECTED_REPLAY = "REJECTED_REPLAY"
    ROLLED_BACK_POST_CHECK_FAILED = "ROLLED_BACK_POST_CHECK_FAILED"
    HALTED_ROLLBACK_DIVERGENCE = "HALTED_ROLLBACK_DIVERGENCE"


class SelfModificationError(RuntimeError):
    """Erro fail-closed do protocolo de self-modification controlada."""

    def __init__(self, message: str, *, reason_code: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


@dataclass(frozen=True)
class ParameterBound:
    """Limites numéricos e orçamento de passo para um parâmetro operacional modificável."""

    name: str
    min_value: float
    max_value: float
    value_type: str = "float"
    max_step_delta: float | None = None
    description: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("ParameterBound.name deve ser uma string não vazia")
        if self.value_type not in ("float", "int"):
            raise ValueError(f"ParameterBound.value_type inválido: {self.value_type!r}")
        if (
            isinstance(self.min_value, bool)
            or isinstance(self.max_value, bool)
            or not math.isfinite(float(self.min_value))
            or not math.isfinite(float(self.max_value))
            or float(self.min_value) > float(self.max_value)
        ):
            raise ValueError(
                f"Limites inválidos para {self.name}: [{self.min_value!r}, {self.max_value!r}]"
            )
        if self.max_step_delta is not None and (
            isinstance(self.max_step_delta, bool)
            or not math.isfinite(float(self.max_step_delta))
            or float(self.max_step_delta) <= 0.0
        ):
            raise ValueError(f"max_step_delta inválido para {self.name}: {self.max_step_delta!r}")


DEFAULT_PARAMETER_BOUNDS: Mapping[str, ParameterBound] = MappingProxyType(
    {
        "meta.alpha": ParameterBound(
            name="meta.alpha",
            min_value=25.0,
            max_value=75.0,
            value_type="float",
            max_step_delta=15.0,
            description="Ganho de curiosidade calibrado do MetaController",
        ),
        "meta.lr": ParameterBound(
            name="meta.lr",
            min_value=0.01,
            max_value=0.20,
            value_type="float",
            max_step_delta=0.05,
            description="Taxa de aprendizado online do MetaController/LifelongProjector",
        ),
        "meta.horizon": ParameterBound(
            name="meta.horizon",
            min_value=1.0,
            max_value=5.0,
            value_type="int",
            max_step_delta=2.0,
            description="Horizonte de planejamento do MetaController",
        ),
        "meta.replay_capacity": ParameterBound(
            name="meta.replay_capacity",
            min_value=32.0,
            max_value=64.0,
            value_type="int",
            max_step_delta=16.0,
            description="Capacidade do buffer de replay do MetaController/LifelongProjector",
        ),
        "meta.high_error_threshold": ParameterBound(
            name="meta.high_error_threshold",
            min_value=0.10,
            max_value=0.50,
            value_type="float",
            max_step_delta=0.10,
            description="Limiar de erro elevado para expansão de replay",
        ),
        "self_model.noise_threshold": ParameterBound(
            name="self_model.noise_threshold",
            min_value=0.05,
            max_value=0.40,
            value_type="float",
            max_step_delta=0.10,
            description="Limiar adaptativo de ruído do SelfModel",
        ),
        "planner.receipt_utility_weight": ParameterBound(
            name="planner.receipt_utility_weight",
            min_value=5.0,
            max_value=40.0,
            value_type="float",
            max_step_delta=10.0,
            description="Peso de ajuste de utilidade por recibos episódicos no planejador",
        ),
        "planner.curiosity_weight": ParameterBound(
            name="planner.curiosity_weight",
            min_value=0.0,
            max_value=2.0,
            value_type="float",
            max_step_delta=0.5,
            description="Peso de bônus de curiosidade na seleção de ações do planejador",
        ),
    }
)


def _canonical_json_bytes(payload: Any) -> bytes:
    """Serializa payload em JSON canônico rejeitando NaN/Infinity em modo fail-closed."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def compute_proposal_digest(
    *,
    proposal_id: str,
    target_domain: str,
    parameter_updates: Mapping[str, Any],
    skill_updates: Mapping[str, Any],
    state_digest_before: str,
    rationale: str = "",
    metadata: Mapping[str, Any] | None = None,
) -> str:
    """Calcula o digest SHA-256 canônico vinculado a uma proposta de self-modification."""
    payload = {
        "schema_version": SELF_MODIFICATION_SCHEMA_VERSION,
        "proposal_id": proposal_id,
        "target_domain": target_domain,
        "parameter_updates": {str(k): v for k, v in sorted(parameter_updates.items())},
        "skill_updates": {str(k): v for k, v in sorted(skill_updates.items())},
        "state_digest_before": state_digest_before,
        "rationale": rationale,
        "metadata": {str(k): v for k, v in sorted((metadata or {}).items())},
    }
    return hashlib.sha256(
        SELF_MODIFICATION_DIGEST_DOMAIN + _canonical_json_bytes(payload)
    ).hexdigest()


@dataclass(frozen=True)
class SelfModificationProposal:
    """Proposta imutável e verificável de automodificação controlada de parâmetros/skills."""

    proposal_id: str
    target_domain: str
    parameter_updates: Mapping[str, Any] = field(default_factory=dict)
    skill_updates: Mapping[str, Any] = field(default_factory=dict)
    state_digest_before: str = ""
    proposal_digest: str = ""
    rationale: str = ""
    signature_hex: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.proposal_id, str) or not self.proposal_id.strip():
            raise ValueError("proposal_id deve ser uma string não vazia")
        if not isinstance(self.target_domain, str) or not self.target_domain.strip():
            raise ValueError("target_domain deve ser uma string não vazia")
        if not isinstance(self.parameter_updates, Mapping):
            raise ValueError("parameter_updates deve ser um mapeamento")
        if not isinstance(self.skill_updates, Mapping):
            raise ValueError("skill_updates deve ser um mapeamento")
        if not isinstance(self.metadata, Mapping):
            raise ValueError("metadata deve ser um mapeamento")
        object.__setattr__(
            self,
            "parameter_updates",
            MappingProxyType(dict(self.parameter_updates)),
        )
        object.__setattr__(
            self,
            "skill_updates",
            MappingProxyType(dict(self.skill_updates)),
        )
        object.__setattr__(
            self,
            "metadata",
            MappingProxyType(dict(self.metadata)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SELF_MODIFICATION_SCHEMA_VERSION,
            "proposal_id": self.proposal_id,
            "target_domain": self.target_domain,
            "parameter_updates": dict(self.parameter_updates),
            "skill_updates": dict(self.skill_updates),
            "state_digest_before": self.state_digest_before,
            "proposal_digest": self.proposal_digest,
            "rationale": self.rationale,
            "signature_hex": self.signature_hex,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class SafetyInvariantCheck:
    """Resultado individual de validação de invariante de segurança (fail-closed)."""

    name: str
    passed: bool
    reason_code: str
    details: str = ""
    indeterminate: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "passed": bool(self.passed),
            "reason_code": self.reason_code,
            "details": self.details,
            "indeterminate": bool(self.indeterminate),
        }


@dataclass(frozen=True)
class PostModificationEvalResult:
    """Resultado da avaliação pós-aplicação (shadow/canary) para decidir commit ou rollback."""

    passed: bool
    reason_code: str
    metrics_before: Mapping[str, float] = field(default_factory=dict)
    metrics_after: Mapping[str, float] = field(default_factory=dict)
    degradation_detected: bool = False
    indeterminate: bool = False
    details: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "metrics_before",
            MappingProxyType({str(k): float(v) for k, v in self.metrics_before.items()}),
        )
        object.__setattr__(
            self,
            "metrics_after",
            MappingProxyType({str(k): float(v) for k, v in self.metrics_after.items()}),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": bool(self.passed),
            "reason_code": self.reason_code,
            "metrics_before": dict(self.metrics_before),
            "metrics_after": dict(self.metrics_after),
            "degradation_detected": bool(self.degradation_detected),
            "indeterminate": bool(self.indeterminate),
            "details": self.details,
        }


@dataclass(frozen=True)
class SelfModificationSnapshot:
    """Snapshot reversível pré-modificação ancorado por digest SHA-256."""

    snapshot_id: str
    proposal_id: str
    state_digest_sha256: str
    captured_state: Mapping[str, Any]
    checkpoint_id: str | None = None
    captured_at_unix: int = 0


@dataclass(frozen=True)
class SelfModificationAuditRecord:
    """Registro encadeado por hash SHA-256 de uma tentativa de self-modification."""

    proposal_id: str
    target_domain: str
    status: SelfModificationStatus
    applied: bool
    rolled_back: bool
    state_digest_before: str
    state_digest_after: str
    rollback_verified_bit_exact: bool | None
    reason_code: str
    invariant_checks: tuple[SafetyInvariantCheck, ...]
    post_eval: PostModificationEvalResult | None
    forensic_anchor_digest: str | None
    prev_record_digest: str
    record_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "target_domain": self.target_domain,
            "status": self.status.value,
            "applied": bool(self.applied),
            "rolled_back": bool(self.rolled_back),
            "state_digest_before": self.state_digest_before,
            "state_digest_after": self.state_digest_after,
            "rollback_verified_bit_exact": self.rollback_verified_bit_exact,
            "reason_code": self.reason_code,
            "invariant_checks": [check.to_dict() for check in self.invariant_checks],
            "post_eval": None if self.post_eval is None else self.post_eval.to_dict(),
            "forensic_anchor_digest": self.forensic_anchor_digest,
            "prev_record_digest": self.prev_record_digest,
            "record_digest": self.record_digest,
        }


@dataclass(frozen=True)
class SelfModificationOutcome:
    """Desfecho transacional completo de uma proposta de self-modification controlada."""

    proposal_id: str
    status: SelfModificationStatus
    applied: bool
    rolled_back: bool
    rollback_verified: bool
    reason_code: str
    state_digest_before: str
    state_digest_after: str
    invariant_checks: tuple[SafetyInvariantCheck, ...]
    post_eval: PostModificationEvalResult | None = None
    gate_rejection_feedback: dict[str, Any] | None = None
    forensic_snapshot_id: str | None = None
    forensic_anchor_digest: str | None = None
    audit_record: SelfModificationAuditRecord | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "status": self.status.value,
            "applied": bool(self.applied),
            "rolled_back": bool(self.rolled_back),
            "rollback_verified": bool(self.rollback_verified),
            "reason_code": self.reason_code,
            "state_digest_before": self.state_digest_before,
            "state_digest_after": self.state_digest_after,
            "invariant_checks": [check.to_dict() for check in self.invariant_checks],
            "post_eval": None if self.post_eval is None else self.post_eval.to_dict(),
            "gate_rejection_feedback": (
                None if self.gate_rejection_feedback is None else dict(self.gate_rejection_feedback)
            ),
            "forensic_snapshot_id": self.forensic_snapshot_id,
            "forensic_anchor_digest": self.forensic_anchor_digest,
            "audit_record": None if self.audit_record is None else self.audit_record.to_dict(),
        }


@runtime_checkable
class SelfModificationTarget(Protocol):
    """Alvo reversível que expõe parâmetros/habilidades modificáveis e invariantes ao vivo."""

    def capture_modifiable_state(self) -> dict[str, Any]: ...

    def apply_modifiable_state(self, state: Mapping[str, Any]) -> None: ...

    def restore_modifiable_state(self, state: Mapping[str, Any]) -> None: ...

    def verify_safety_invariants(
        self, proposal: SelfModificationProposal
    ) -> tuple[SafetyInvariantCheck, ...]: ...


@runtime_checkable
class PostModificationEvaluator(Protocol):
    """Avaliador sombra/canário executado após aplicação para validar ausência de degradação."""

    def evaluate(
        self,
        proposal: SelfModificationProposal,
        state_before: Mapping[str, Any],
        state_after: Mapping[str, Any],
    ) -> PostModificationEvalResult: ...


@runtime_checkable
class ControlledSelfModifierProtocol(Protocol):
    """Contrato canônico de proposição, validação fail-closed e aplicação reversível (B4)."""

    def propose(
        self,
        *,
        proposal_id: str,
        target_domain: str,
        parameter_updates: Mapping[str, Any] | None = None,
        skill_updates: Mapping[str, bool] | None = None,
        rationale: str = "",
        signature_hex: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> SelfModificationProposal: ...

    def validate_invariants(
        self,
        proposal: SelfModificationProposal,
        *,
        current_state: Mapping[str, Any] | None = None,
        current_state_digest: str | None = None,
    ) -> tuple[SafetyInvariantCheck, ...]: ...

    def apply_proposal(
        self,
        proposal: SelfModificationProposal,
        *,
        post_evaluator: PostModificationEvaluator | None = None,
    ) -> SelfModificationOutcome: ...


InvariantValidatorFn = Callable[
    [SelfModificationProposal, Mapping[str, Any]],
    SafetyInvariantCheck | Sequence[SafetyInvariantCheck],
]


class ControlledSelfModifier:
    """Controlador transacional de self-modification sob invariantes fail-closed (contrato B4)."""

    def __init__(
        self,
        target: SelfModificationTarget,
        *,
        parameter_bounds: Mapping[str, ParameterBound] | None = None,
        registered_skills: Sequence[str] | frozenset[str] | None = None,
        allowed_domains: Sequence[str] | frozenset[str] | None = None,
        post_evaluator: PostModificationEvaluator | None = None,
        custom_validators: Sequence[InvariantValidatorFn] = (),
        trusted_proposer_pubkey_hex: str | None = None,
        on_audit_event: Callable[[SelfModificationAuditRecord], None] | None = None,
        on_rejection_feedback: Callable[[SelfModificationProposal, str], dict[str, Any] | None]
        | None = None,
        on_rollback_divergence: Callable[[str], None] | None = None,
        forensic_store: Any | None = None,
        instance_id: str = "arkhe-runtime",
    ) -> None:
        self.target = target
        self.parameter_bounds: Mapping[str, ParameterBound] = MappingProxyType(
            dict(parameter_bounds if parameter_bounds is not None else DEFAULT_PARAMETER_BOUNDS)
        )
        self.registered_skills: frozenset[str] = frozenset(
            registered_skills if registered_skills is not None else DEFAULT_REGISTERED_SKILLS
        )
        self.allowed_domains: frozenset[str] = frozenset(
            allowed_domains if allowed_domains is not None else ALLOWED_MODIFICATION_DOMAINS
        )
        self.post_evaluator = post_evaluator
        self.custom_validators: tuple[InvariantValidatorFn, ...] = tuple(custom_validators)
        self.trusted_proposer_pubkey_hex = (
            None
            if trusted_proposer_pubkey_hex is None
            else trusted_proposer_pubkey_hex.strip().lower()
        )
        self.on_audit_event = on_audit_event
        self.on_rejection_feedback = on_rejection_feedback
        self.on_rollback_divergence = on_rollback_divergence
        self.forensic_store = forensic_store
        self.instance_id = instance_id
        self._seen_proposal_ids: set[str] = set()
        self._audit_records: list[SelfModificationAuditRecord] = []
        self._head_audit_digest: str = SELF_MODIFICATION_AUDIT_GENESIS_DIGEST
        self._epoch_seq: int = 0

    @property
    def audit_records(self) -> tuple[SelfModificationAuditRecord, ...]:
        """Retorna a trilha imutável de auditoria encadeada por hash SHA-256."""
        return tuple(self._audit_records)

    @property
    def head_audit_digest(self) -> str:
        """Retorna o digest SHA-256 da cabeça da trilha de auditoria."""
        return self._head_audit_digest

    def propose(
        self,
        *,
        proposal_id: str,
        target_domain: str,
        parameter_updates: Mapping[str, Any] | None = None,
        skill_updates: Mapping[str, bool] | None = None,
        rationale: str = "",
        signature_hex: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> SelfModificationProposal:
        raise NotImplementedError("Implementação completa será entregue no Commit 2")

    def validate_invariants(
        self,
        proposal: SelfModificationProposal,
        *,
        current_state: Mapping[str, Any] | None = None,
        current_state_digest: str | None = None,
    ) -> tuple[SafetyInvariantCheck, ...]:
        raise NotImplementedError("Implementação completa será entregue no Commit 2")

    def apply_proposal(
        self,
        proposal: SelfModificationProposal,
        *,
        post_evaluator: PostModificationEvaluator | None = None,
    ) -> SelfModificationOutcome:
        raise NotImplementedError("Implementação completa será entregue no Commit 2")


__all__ = [
    "ALLOWED_MODIFICATION_DOMAINS",
    "DEFAULT_PARAMETER_BOUNDS",
    "DEFAULT_REGISTERED_SKILLS",
    "FORBIDDEN_TARGET_TOKENS",
    "SELF_MODIFICATION_AUDIT_GENESIS_DIGEST",
    "SELF_MODIFICATION_DIGEST_DOMAIN",
    "SELF_MODIFICATION_SCHEMA_VERSION",
    "ControlledSelfModifier",
    "ControlledSelfModifierProtocol",
    "InvariantValidatorFn",
    "ParameterBound",
    "PostModificationEvalResult",
    "PostModificationEvaluator",
    "SafetyInvariantCheck",
    "SelfModificationAuditRecord",
    "SelfModificationError",
    "SelfModificationOutcome",
    "SelfModificationProposal",
    "SelfModificationSnapshot",
    "SelfModificationStatus",
    "SelfModificationTarget",
    "compute_proposal_digest",
]
