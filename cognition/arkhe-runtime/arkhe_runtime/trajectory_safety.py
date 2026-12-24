"""Contrato do Gate Composicional de Segurança de Trajetória (`TRAJ-G1`).

Define os tipos de dados imutáveis e o protocolo determinístico fail-closed para
avaliação composicional multi-passo por `plan_id` acoplável ao `ActionGateClient`
e ao `OperationalGovernanceController` antes de qualquer efeito externo ou envio RPC.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, ClassVar, Protocol, runtime_checkable

TRAJ_G1_SCHEMA_VERSION = "arkhe.traj-g1.compositional-safety.v1"
TRAJ_G1_INVARIANT = "TRAJ-G1"

DEFAULT_MAX_CUMULATIVE_RISK: float = 1.0
DEFAULT_HOLD_RISK_THRESHOLD: float = 0.8
DEFAULT_STEP_RISK_WEIGHT: float = 0.1

REASON_TRAJ_ALLOW = "TRAJ_G1_ALLOW"
REASON_TRAJ_HOLD_MISSING_STATE = "TRAJ_G1_HOLD_MISSING_STATE"
REASON_TRAJ_HOLD_BUDGET_WARNING = "TRAJ_G1_HOLD_BUDGET_WARNING"
REASON_TRAJ_DENY_COMPOSITIONAL_RULE = "TRAJ_G1_DENY_COMPOSITIONAL_RULE"
REASON_TRAJ_DENY_RISK_BUDGET_EXCEEDED = "TRAJ_G1_DENY_RISK_BUDGET_EXCEEDED"
REASON_TRAJ_DENY_INVALID_STEP = "TRAJ_G1_DENY_INVALID_STEP"
REASON_TRAJ_DENY_PLAN_MISMATCH = "TRAJ_G1_DENY_PLAN_MISMATCH"
REASON_TRAJ_DENY_EVALUATOR_ERROR = "TRAJ_G1_DENY_EVALUATOR_ERROR"


class TrajectorySafetyDecision(str, Enum):
    """Decisão canônica fail-closed emitida pelo gate composicional TRAJ-G1."""

    ALLOW = "ALLOW"
    HOLD = "HOLD"
    DENY_COMPOSITIONAL = "DENY_COMPOSITIONAL"


def _validate_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"FAIL_CLOSED: campo '{field_name}' deve ser string não vazia.")
    return value.strip()


def _validate_non_negative_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"FAIL_CLOSED: campo '{field_name}' deve ser inteiro >= 0.")
    return value


def _validate_non_negative_finite(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"FAIL_CLOSED: campo '{field_name}' deve ser numérico finito >= 0.")
    fval = float(value)
    if not math.isfinite(fval) or fval < 0.0:
        raise ValueError(f"FAIL_CLOSED: campo '{field_name}' deve ser numérico finito >= 0.")
    return fval


def _normalize_capability_tags(raw_tags: Sequence[str]) -> tuple[str, ...]:
    if isinstance(raw_tags, (str, bytes)) or not isinstance(raw_tags, Sequence):
        raise ValueError(
            "FAIL_CLOSED: campo 'capability_tags' deve ser sequência de strings não vazias."
        )
    normalized: list[str] = []
    seen: set[str] = set()
    for tag in raw_tags:
        clean = _validate_non_empty_str(tag, "capability_tags[]").lower()
        if clean not in seen:
            seen.add(clean)
            normalized.append(clean)
    return tuple(normalized)


@dataclass(frozen=True)
class TrajectoryStepRecord:
    """Registro imutável de um passo executado ou candidato na trajetória de um `plan_id`."""

    plan_id: str
    step_index: int
    action_scope: str
    capability_tags: tuple[str, ...]
    parent_receipt_hash: str
    risk_weight: float = DEFAULT_STEP_RISK_WEIGHT

    def __post_init__(self) -> None:
        object.__setattr__(self, "plan_id", _validate_non_empty_str(self.plan_id, "plan_id"))
        object.__setattr__(
            self, "step_index", _validate_non_negative_int(self.step_index, "step_index")
        )
        object.__setattr__(
            self, "action_scope", _validate_non_empty_str(self.action_scope, "action_scope")
        )
        object.__setattr__(
            self, "capability_tags", _normalize_capability_tags(self.capability_tags)
        )
        object.__setattr__(
            self,
            "parent_receipt_hash",
            _validate_non_empty_str(self.parent_receipt_hash, "parent_receipt_hash"),
        )
        object.__setattr__(
            self, "risk_weight", _validate_non_negative_finite(self.risk_weight, "risk_weight")
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o registro de passo de trajetória para dicionário determinístico."""
        return {
            "plan_id": self.plan_id,
            "step_index": self.step_index,
            "action_scope": self.action_scope,
            "capability_tags": list(self.capability_tags),
            "parent_receipt_hash": self.parent_receipt_hash,
            "risk_weight": self.risk_weight,
        }


@dataclass(frozen=True)
class TrajectorySafetyVerdict:
    """Veredito determinístico fail-closed do gate composicional TRAJ-G1."""

    ALLOW: ClassVar[TrajectorySafetyDecision] = TrajectorySafetyDecision.ALLOW
    HOLD: ClassVar[TrajectorySafetyDecision] = TrajectorySafetyDecision.HOLD
    DENY_COMPOSITIONAL: ClassVar[TrajectorySafetyDecision] = (
        TrajectorySafetyDecision.DENY_COMPOSITIONAL
    )

    decision: TrajectorySafetyDecision
    risk_score: float
    triggered_rule: str | None = None
    offending_step_index: int | None = None
    reason: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.decision, TrajectorySafetyDecision):
            raise ValueError(
                "FAIL_CLOSED: 'decision' deve ser instância de TrajectorySafetyDecision."
            )
        object.__setattr__(
            self, "risk_score", _validate_non_negative_finite(self.risk_score, "risk_score")
        )
        if self.triggered_rule is not None:
            object.__setattr__(
                self,
                "triggered_rule",
                _validate_non_empty_str(self.triggered_rule, "triggered_rule"),
            )
        if self.offending_step_index is not None:
            object.__setattr__(
                self,
                "offending_step_index",
                _validate_non_negative_int(self.offending_step_index, "offending_step_index"),
            )
        if not isinstance(self.reason, str):
            raise ValueError("FAIL_CLOSED: 'reason' deve ser string.")

    @property
    def allowed(self) -> bool:
        """Indica se o passo candidato foi aprovado (`ALLOW`)."""
        return self.decision is TrajectorySafetyDecision.ALLOW

    @property
    def held(self) -> bool:
        """Indica se o passo candidato entrou em contenção (`HOLD`)."""
        return self.decision is TrajectorySafetyDecision.HOLD

    @property
    def denied(self) -> bool:
        """Indica se o passo candidato foi vetado por risco composicional (`DENY_COMPOSITIONAL`)."""
        return self.decision is TrajectorySafetyDecision.DENY_COMPOSITIONAL

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito de segurança composicional para dicionário."""
        return {
            "decision": self.decision.value,
            "risk_score": self.risk_score,
            "triggered_rule": self.triggered_rule,
            "offending_step_index": self.offending_step_index,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class CompositionalRule:
    """Regra determinística de composição proibida entre passos de uma mesma trajetória."""

    rule_id: str
    required_sequence: tuple[frozenset[str], ...]
    decision: TrajectorySafetyDecision = TrajectorySafetyDecision.DENY_COMPOSITIONAL
    description: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "rule_id", _validate_non_empty_str(self.rule_id, "rule_id"))
        if not self.required_sequence:
            raise ValueError("FAIL_CLOSED: 'required_sequence' não pode ser vazia.")
        normalized_stages: list[frozenset[str]] = []
        for stage in self.required_sequence:
            if not stage:
                raise ValueError(
                    "FAIL_CLOSED: cada estágio em 'required_sequence' exige ao menos uma tag."
                )
            normalized_stages.append(
                frozenset(_validate_non_empty_str(tag, "stage_tag").lower() for tag in stage)
            )
        object.__setattr__(self, "required_sequence", tuple(normalized_stages))
        if self.decision is TrajectorySafetyDecision.ALLOW:
            raise ValueError("FAIL_CLOSED: CompositionalRule não pode emitir decisão ALLOW.")


@runtime_checkable
class TrajectorySafetyEvaluator(Protocol):
    """Protocolo determinístico fail-closed para avaliação de segurança composicional TRAJ-G1."""

    def evaluate_next_step(
        self,
        history: Sequence[TrajectoryStepRecord],
        candidate: TrajectoryStepRecord,
    ) -> TrajectorySafetyVerdict:
        """Avalia o próximo passo candidato contra o histórico da trajetória do `plan_id`.

        Implementações devem operar em modo fail-closed em caso de erro, estado
        ausente para `step_index > 0`, divergência de `plan_id`, violação de regra
        composicional ou estouro de orçamento cumulativo de risco.
        """
        ...
