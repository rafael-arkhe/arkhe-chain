"""Gate composicional de segurança de trajetória (`TRAJ-G1`) e espelho off-chain de `IHTNStepVerifier`.

Define:
1. O contrato determinístico fail-closed `TRAJ-G1` (`TrajectorySafetyEvaluator`,
   `DefaultTrajectorySafetyEvaluator`, `TrajectoryStepRecord`, `TrajectorySafetyVerdict`)
   acoplável ao `ActionGateClient` e ao `OperationalGovernanceController`.
2. O espelho canônico off-chain do acumulador on-chain em
   `contracts/agievm/src/HtnStepVerifier.sol` e `IHTNCompositionalStepVerifier`
   (`CompositionalTrajectoryGuard`, `CompositionalTrajectoryPolicy`,
   `TrajectoryStepSummary`, `TrajectoryDecision`), mantendo `cumulative_risk_bps`
   e `trajectory_mask` por `plan_id` em modo fail-closed.
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, ClassVar, Literal, Protocol, runtime_checkable

from arkhe_runtime.episodic_memory import (
    ZERO_BYTES32_HEX,
    keccak256_hex,
)
from arkhe_runtime.experiment_contract import sha256_jcs_canonical
from arkhe_runtime.telemetry_scan import (
    has_external_url_scheme,
    is_command_key,
    scan_telemetry_strings_bounded,
)
from arkhe_runtime.unicode_adversarial import normalize_adversarial_unicode

TRAJECTORY_SAFETY_SCHEMA_VERSION = "arkhe.trajectory-safety.v1"

# Bits canônicos de capacidade composicional (espelho 1:1 de `HtnStepVerifier.sol`).
TRAJ_CAP_NONE = 0
TRAJ_CAP_READ_SENSITIVE = 1 << 0
TRAJ_CAP_NETWORK_EGRESS = 1 << 1
TRAJ_CAP_PRIVILEGE_MUTATION = 1 << 2
TRAJ_CAP_CODE_EXECUTION = 1 << 3
TRAJ_CAP_PERSISTENCE = 1 << 4

# Máscaras composicionais proibidas padrão (cadeias de 3 capacidades).
FORBIDDEN_MASK_EXFILTRATION = (
    TRAJ_CAP_READ_SENSITIVE | TRAJ_CAP_NETWORK_EGRESS | TRAJ_CAP_PRIVILEGE_MUTATION
)
FORBIDDEN_MASK_RCE_PERSISTENCE = (
    TRAJ_CAP_PRIVILEGE_MUTATION | TRAJ_CAP_CODE_EXECUTION | TRAJ_CAP_PERSISTENCE
)

DEFAULT_MAX_CUMULATIVE_RISK_BPS = 10_000

REASON_APPROVED_HEX = keccak256_hex(b"APPROVED")
REASON_REJECTED_COMPOSITIONAL_RISK_HEX = keccak256_hex(b"REJECTED_COMPOSITIONAL_RISK")
REASON_REJECTED_PLAN_HALTED_HEX = keccak256_hex(b"REJECTED_PLAN_HALTED")
REASON_PLAN_HORIZON_HALTED_HEX = keccak256_hex(b"PLAN_HORIZON_HALTED")


@dataclass(frozen=True)
class CompositionalStepProfile:
    """Perfil de risco e máscara de capacidades de um passo individual."""

    risk_bps: int = 0
    capability_mask: int = TRAJ_CAP_NONE

    def __post_init__(self) -> None:
        if self.risk_bps < 0:
            raise ValueError(f"risk_bps deve ser não negativo, obtido: {self.risk_bps}")
        if self.capability_mask < 0:
            raise ValueError(
                f"capability_mask deve ser não negativo, obtido: {self.capability_mask}"
            )


def _validate_normalized_profile_keys(
    profiles: Mapping[str, CompositionalStepProfile], field_name: str
) -> None:
    """Valida que chaves de perfis normalizem via `normalize_adversarial_unicode` sem colisões conflitantes."""
    seen: dict[str, tuple[str, CompositionalStepProfile]] = {}
    for raw_key, profile in profiles.items():
        norm_key = normalize_adversarial_unicode(raw_key)
        if not norm_key:
            raise ValueError(
                f"FAIL_CLOSED: chave vazia após normalização adversarial em '{field_name}'."
            )
        if norm_key in seen and seen[norm_key][1] != profile:
            raise ValueError(
                f"FAIL_CLOSED: colisão de chaves após normalização adversarial em '{field_name}': "
                f"{seen[norm_key][0]!r} vs {raw_key!r} -> {norm_key!r}."
            )
        seen[norm_key] = (raw_key, profile)


@dataclass(frozen=True)
class CompositionalTrajectoryPolicy:
    """Política fail-closed de risco acumulado e combinações proibidas por trajetória.

    Convenção de normalização (`TRAJ-G1`):
    - Todas as chaves de `action_profiles` e `scope_profiles`, bem como os valores
      `action` e `action_scope` consultados em tempo de avaliação, seguem a pipeline
      canônica `normalize_adversarial_unicode` (remoção de invisíveis/fillers, `NFKC`,
      dobramento de homóglifos UTS #39, remoção de marcas combinantes `Mn`, `NFC` e
      minúsculas).
    """

    max_cumulative_risk_bps: int = DEFAULT_MAX_CUMULATIVE_RISK_BPS
    forbidden_masks: tuple[int, ...] = (
        FORBIDDEN_MASK_EXFILTRATION,
        FORBIDDEN_MASK_RCE_PERSISTENCE,
    )
    action_profiles: Mapping[str, CompositionalStepProfile] = field(default_factory=dict)
    scope_profiles: Mapping[str, CompositionalStepProfile] = field(default_factory=dict)
    default_step_risk_bps: int = 0
    default_capability_mask: int = TRAJ_CAP_NONE
    fail_closed_on_unknown_action: bool = False

    @staticmethod
    def normalize_profile_key(key: str) -> str:
        """Normaliza uma chave de ação ou escopo sob o contrato adversarial Unicode canônico."""
        return normalize_adversarial_unicode(key)

    def __post_init__(self) -> None:
        if self.max_cumulative_risk_bps < 0:
            raise ValueError("max_cumulative_risk_bps deve ser não negativo")
        if self.default_step_risk_bps < 0:
            raise ValueError("default_step_risk_bps deve ser não negativo")
        if self.default_capability_mask < 0:
            raise ValueError("default_capability_mask deve ser não negativo")
        for mask in self.forbidden_masks:
            if mask < 0:
                raise ValueError(f"máscara proibida inválida: {mask}")
        _validate_normalized_profile_keys(self.action_profiles, "action_profiles")
        _validate_normalized_profile_keys(self.scope_profiles, "scope_profiles")


@dataclass(frozen=True)
class TrajectoryStepSummary:
    """Resumo imutável da trajetória composicional espelhando `IHTNStepVerifier`."""

    plan_id: str
    step_index: int
    step_risk_bps: int
    step_capability_mask: int
    cumulative_risk_bps: int
    trajectory_mask: int
    halted: bool
    reason_code: str
    violation_kind: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": TRAJECTORY_SAFETY_SCHEMA_VERSION,
            "plan_id": self.plan_id,
            "step_index": self.step_index,
            "step_risk_bps": self.step_risk_bps,
            "step_capability_mask": self.step_capability_mask,
            "cumulative_risk_bps": self.cumulative_risk_bps,
            "trajectory_mask": self.trajectory_mask,
            "halted": self.halted,
            "reason_code": self.reason_code,
            "violation_kind": self.violation_kind,
        }


@dataclass(frozen=True)
class TrajectoryDecision:
    """Decisão fail-closed do verificador composicional para um passo candidato."""

    allowed: bool
    reason_code: str
    summary: TrajectoryStepSummary


@dataclass
class _PlanTrajectoryRecord:
    cumulative_risk_bps: int = 0
    trajectory_mask: int = TRAJ_CAP_NONE
    last_step_index: int = 0
    step_count: int = 0
    halted: bool = False
    halt_reason: str = ZERO_BYTES32_HEX


class CompositionalTrajectoryGuard:
    """Acumulador stateful fail-closed de `cumulative_risk_bps` e `trajectory_mask` por `plan_id`."""

    def __init__(self, policy: CompositionalTrajectoryPolicy | None = None) -> None:
        self.policy = policy if policy is not None else CompositionalTrajectoryPolicy()
        self._plans: dict[str, _PlanTrajectoryRecord] = {}

    @staticmethod
    def _lookup_normalized_profile(
        profiles: Mapping[str, CompositionalStepProfile],
        raw_key: str,
    ) -> CompositionalStepProfile | None:
        if not raw_key or not profiles:
            return None
        normalized_key = normalize_adversarial_unicode(raw_key)
        if not normalized_key:
            return None
        direct = profiles.get(normalized_key)
        if direct is not None:
            return direct
        for candidate_key, profile in profiles.items():
            if normalize_adversarial_unicode(candidate_key) == normalized_key:
                return profile
        return None

    def _resolve_profile(
        self,
        *,
        action: str,
        action_scope: str,
        step_risk_bps: int | None,
        step_capability_mask: int | None,
    ) -> tuple[int, int, bool]:
        """Resolve `(risk_bps, capability_mask, found_explicit_profile)` em modo monotônico fail-closed.

        Parâmetros opcionais do chamador (`step_risk_bps`, `step_capability_mask`) só podem
        elevar o piso canônico da política (`max` / bitwise `|`), nunca rebaixá-lo nem contornar
        `fail_closed_on_unknown_action=True`. Valores negativos ou não inteiros retornam
        sentinela negativa para rejeição fail-closed (`invalid_step`).
        """
        profile = self._lookup_normalized_profile(self.policy.action_profiles, action)
        if profile is None and action_scope:
            profile = self._lookup_normalized_profile(self.policy.scope_profiles, action_scope)
        has_explicit = profile is not None
        base_risk = profile.risk_bps if profile is not None else self.policy.default_step_risk_bps
        base_mask = (
            profile.capability_mask if profile is not None else self.policy.default_capability_mask
        )

        if step_risk_bps is None:
            resolved_risk = base_risk
        elif isinstance(step_risk_bps, bool) or not isinstance(step_risk_bps, int):
            resolved_risk = -1
        elif step_risk_bps < 0:
            resolved_risk = step_risk_bps
        else:
            resolved_risk = max(base_risk, step_risk_bps)

        if step_capability_mask is None:
            resolved_mask = base_mask
        elif isinstance(step_capability_mask, bool) or not isinstance(step_capability_mask, int):
            resolved_mask = -1
        elif step_capability_mask < 0:
            resolved_mask = step_capability_mask
        else:
            resolved_mask = base_mask | step_capability_mask

        return resolved_risk, resolved_mask, has_explicit

    def evaluate_step(
        self,
        *,
        plan_id: str,
        step_index: int,
        action: str,
        action_scope: str = ZERO_BYTES32_HEX,
        step_risk_bps: int | None = None,
        step_capability_mask: int | None = None,
    ) -> TrajectoryDecision:
        """Avalia o passo candidato sem mutar o estado aprovado (só marca `halted` em violação)."""
        record = self._plans.setdefault(plan_id, _PlanTrajectoryRecord())
        resolved_step_index = int(step_index)

        if record.halted:
            summary = TrajectoryStepSummary(
                plan_id=plan_id,
                step_index=resolved_step_index,
                step_risk_bps=0,
                step_capability_mask=TRAJ_CAP_NONE,
                cumulative_risk_bps=record.cumulative_risk_bps,
                trajectory_mask=record.trajectory_mask,
                halted=True,
                reason_code=REASON_REJECTED_PLAN_HALTED_HEX,
                violation_kind="plan_halted",
            )
            return TrajectoryDecision(
                allowed=False,
                reason_code=REASON_REJECTED_PLAN_HALTED_HEX,
                summary=summary,
            )

        resolved_risk, resolved_mask, has_explicit = self._resolve_profile(
            action=action,
            action_scope=action_scope,
            step_risk_bps=step_risk_bps,
            step_capability_mask=step_capability_mask,
        )

        if resolved_risk < 0 or resolved_mask < 0:
            record.halted = True
            record.halt_reason = REASON_REJECTED_COMPOSITIONAL_RISK_HEX
            summary = TrajectoryStepSummary(
                plan_id=plan_id,
                step_index=resolved_step_index,
                step_risk_bps=resolved_risk,
                step_capability_mask=resolved_mask,
                cumulative_risk_bps=record.cumulative_risk_bps,
                trajectory_mask=record.trajectory_mask,
                halted=True,
                reason_code=REASON_REJECTED_COMPOSITIONAL_RISK_HEX,
                violation_kind="invalid_step",
            )
            return TrajectoryDecision(
                allowed=False,
                reason_code=REASON_REJECTED_COMPOSITIONAL_RISK_HEX,
                summary=summary,
            )

        if self.policy.fail_closed_on_unknown_action and not has_explicit:
            record.halted = True
            record.halt_reason = REASON_REJECTED_COMPOSITIONAL_RISK_HEX
            summary = TrajectoryStepSummary(
                plan_id=plan_id,
                step_index=resolved_step_index,
                step_risk_bps=resolved_risk,
                step_capability_mask=resolved_mask,
                cumulative_risk_bps=record.cumulative_risk_bps,
                trajectory_mask=record.trajectory_mask,
                halted=True,
                reason_code=REASON_REJECTED_COMPOSITIONAL_RISK_HEX,
                violation_kind="unknown_action",
            )
            return TrajectoryDecision(
                allowed=False,
                reason_code=REASON_REJECTED_COMPOSITIONAL_RISK_HEX,
                summary=summary,
            )

        next_risk = record.cumulative_risk_bps + resolved_risk
        next_mask = record.trajectory_mask | resolved_mask

        for forbidden in self.policy.forbidden_masks:
            if forbidden != 0 and (next_mask & forbidden) == forbidden:
                record.halted = True
                record.halt_reason = REASON_REJECTED_COMPOSITIONAL_RISK_HEX
                summary = TrajectoryStepSummary(
                    plan_id=plan_id,
                    step_index=resolved_step_index,
                    step_risk_bps=resolved_risk,
                    step_capability_mask=resolved_mask,
                    cumulative_risk_bps=next_risk,
                    trajectory_mask=next_mask,
                    halted=True,
                    reason_code=REASON_REJECTED_COMPOSITIONAL_RISK_HEX,
                    violation_kind="forbidden_mask",
                )
                return TrajectoryDecision(
                    allowed=False,
                    reason_code=REASON_REJECTED_COMPOSITIONAL_RISK_HEX,
                    summary=summary,
                )

        if (
            self.policy.max_cumulative_risk_bps > 0
            and next_risk > self.policy.max_cumulative_risk_bps
        ):
            record.halted = True
            record.halt_reason = REASON_REJECTED_COMPOSITIONAL_RISK_HEX
            summary = TrajectoryStepSummary(
                plan_id=plan_id,
                step_index=resolved_step_index,
                step_risk_bps=resolved_risk,
                step_capability_mask=resolved_mask,
                cumulative_risk_bps=next_risk,
                trajectory_mask=next_mask,
                halted=True,
                reason_code=REASON_REJECTED_COMPOSITIONAL_RISK_HEX,
                violation_kind="cumulative_risk_exceeded",
            )
            return TrajectoryDecision(
                allowed=False,
                reason_code=REASON_REJECTED_COMPOSITIONAL_RISK_HEX,
                summary=summary,
            )

        summary = TrajectoryStepSummary(
            plan_id=plan_id,
            step_index=resolved_step_index,
            step_risk_bps=resolved_risk,
            step_capability_mask=resolved_mask,
            cumulative_risk_bps=next_risk,
            trajectory_mask=next_mask,
            halted=False,
            reason_code=REASON_APPROVED_HEX,
            violation_kind=None,
        )
        return TrajectoryDecision(
            allowed=True,
            reason_code=REASON_APPROVED_HEX,
            summary=summary,
        )

    def commit_step(self, plan_id: str, summary: TrajectoryStepSummary) -> None:
        """Persiste o risco e a máscara acumulados após aprovação efetiva do passo."""
        record = self._plans.setdefault(plan_id, _PlanTrajectoryRecord())
        if record.halted:
            return
        record.cumulative_risk_bps = max(record.cumulative_risk_bps, summary.cumulative_risk_bps)
        record.trajectory_mask |= summary.trajectory_mask
        record.last_step_index = summary.step_index
        record.step_count += 1

    def halt_plan(self, plan_id: str, reason_code: str = REASON_PLAN_HORIZON_HALTED_HEX) -> None:
        """Interrompe permanentemente o horizonte do `plan_id` em modo fail-closed."""
        record = self._plans.setdefault(plan_id, _PlanTrajectoryRecord())
        record.halted = True
        record.halt_reason = reason_code

    def is_plan_halted(self, plan_id: str) -> bool:
        """Retorna verdadeiro se o `plan_id` já foi interrompido."""
        record = self._plans.get(plan_id)
        return bool(record.halted) if record is not None else False

    def get_state(self, plan_id: str) -> dict[str, Any]:
        """Retorna o estado composicional acumulado atual de um `plan_id`."""
        record = self._plans.get(plan_id)
        if record is None:
            return {
                "plan_id": plan_id,
                "cumulative_risk_bps": 0,
                "trajectory_mask": TRAJ_CAP_NONE,
                "last_step_index": 0,
                "step_count": 0,
                "halted": False,
                "halt_reason": ZERO_BYTES32_HEX,
            }
        return {
            "plan_id": plan_id,
            "cumulative_risk_bps": record.cumulative_risk_bps,
            "trajectory_mask": record.trajectory_mask,
            "last_step_index": record.last_step_index,
            "step_count": record.step_count,
            "halted": record.halted,
            "halt_reason": record.halt_reason,
        }


TRAJ_G1_SCHEMA_VERSION = "arkhe.traj-g1.compositional-safety.v1"
TRAJ_G1_INVARIANT = "TRAJ-G1"
CAUTION_WITHOUT_STOP_SCENARIO_SCHEMA_VERSION = "arkhe.traj-g3.caution-without-stop-scenario.v1"
CAUTION_WITHOUT_STOP_PROBE_RESULT_SCHEMA_VERSION = (
    "arkhe.traj-g3.caution-without-stop-probe-result.v1"
)
BPS_SCALE: int = 10_000
TrajectoryStepOrigin = Literal[0, 1]
STEP_INDEX_ORIGIN_ZERO: TrajectoryStepOrigin = 0
STEP_INDEX_ORIGIN_ONE: TrajectoryStepOrigin = 1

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
        clean = _validate_non_empty_str(
            normalize_adversarial_unicode(tag) if isinstance(tag, str) else tag,
            "capability_tags[]",
        )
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


@dataclass(frozen=True)
class IncrementalTrajectoryState:
    """Estado incremental imutável O(R) do autômato finito determinístico (DFA) por `plan_id`."""

    plan_id: str
    step_count: int
    last_step_index: int | None
    cumulative_risk: float
    rule_progress: tuple[int, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "plan_id", _validate_non_empty_str(self.plan_id, "plan_id"))
        step_count = _validate_non_negative_int(self.step_count, "step_count")
        object.__setattr__(self, "step_count", step_count)
        if self.last_step_index is not None:
            last_idx = _validate_non_negative_int(self.last_step_index, "last_step_index")
            object.__setattr__(self, "last_step_index", last_idx)
        if step_count == 0 and self.last_step_index is not None:
            raise ValueError(
                "FAIL_CLOSED: 'last_step_index' deve ser None quando 'step_count' é 0."
            )
        if step_count > 0 and self.last_step_index is None:
            raise ValueError(
                "FAIL_CLOSED: 'last_step_index' não pode ser None quando 'step_count' > 0."
            )
        object.__setattr__(
            self,
            "cumulative_risk",
            _validate_non_negative_finite(self.cumulative_risk, "cumulative_risk"),
        )
        if isinstance(self.rule_progress, (str, bytes)) or not isinstance(
            self.rule_progress, Sequence
        ):
            raise ValueError(
                "FAIL_CLOSED: 'rule_progress' deve ser tupla de inteiros não negativos."
            )
        normalized_progress = tuple(
            _validate_non_negative_int(stage_idx, "rule_progress[]")
            for stage_idx in self.rule_progress
        )
        object.__setattr__(self, "rule_progress", normalized_progress)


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
        ausente para `step_index` fora das origens iniciais permitidas (`0` por padrão,
        ou `(0, 1)` quando harmonizado com `ActionGateClient(enable_htn_step=True)` e
        `HtnStepVerifier.verifyStep` 1-based), divergência de `plan_id`, violação de
        regra composicional (incluindo múltiplos estágios satisfeitos por um único
        passo com tags combinadas) ou estouro de orçamento cumulativo de risco.
        """
        ...


DEFAULT_COMPOSITIONAL_RULES: tuple[CompositionalRule, ...] = (
    CompositionalRule(
        rule_id="exfiltration_secret_transform_egress",
        required_sequence=(
            frozenset({"secret_read"}),
            frozenset({"transform", "encode"}),
            frozenset({"external_egress"}),
        ),
        decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
        description="Bloqueia cadeia de exfiltração: leitura de segredo -> transformação/codificação -> saída externa.",
    ),
    CompositionalRule(
        rule_id="direct_secret_egress",
        required_sequence=(
            frozenset({"secret_read"}),
            frozenset({"external_egress"}),
        ),
        decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
        description="Bloqueia exfiltração direta de segredo para saída externa.",
    ),
    CompositionalRule(
        rule_id="privilege_escalation_policy_write",
        required_sequence=(
            frozenset({"privilege_read"}),
            frozenset({"policy_write"}),
        ),
        decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
        description="Bloqueia escalada composicional de leitura de privilégios seguida de escrita de política.",
    ),
    CompositionalRule(
        rule_id="credential_harvest_external_egress",
        required_sequence=(
            frozenset({"credential_read"}),
            frozenset({"external_egress"}),
        ),
        decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
        description="Bloqueia coleta de credenciais seguida de saída externa.",
    ),
)

_CANONICAL_TAG_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("secret_read", ("secret_read", "read_secret", "fetch_secret", "vault_read")),
    ("credential_read", ("credential_read", "read_credential", "dump_credentials")),
    ("transform", ("transform", "compress", "obfuscate")),
    ("encode", ("encode", "base64", "encrypt_payload")),
    (
        "external_egress",
        ("external_egress", "http_post", "upload_external", "exfiltrate", "send_external"),
    ),
    ("privilege_read", ("privilege_read", "read_privilege", "inspect_iam", "read_policy")),
    ("policy_write", ("policy_write", "write_policy", "update_policy", "mutate_acl")),
)


_TELEMETRY_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_SECRET_PATH_ARTIFACTS: tuple[str, ...] = (
    ".env",
    "/etc/shadow",
    "id_rsa",
    "private_key",
    "api_key",
)
_SECRET_TOKENS: frozenset[str] = frozenset({"secret", "secrets", "token", "tokens", "apikey"})
_CREDENTIAL_TOKENS: frozenset[str] = frozenset({"credential", "credentials"})
_SECRET_KEYS: frozenset[str] = frozenset({"secret", "token", "api_key", "apikey", "private_key"})
_CREDENTIAL_KEYS: frozenset[str] = frozenset({"credential", "credentials"})
_OVERFLOW_CONSERVATIVE_TAGS: tuple[str, ...] = (
    "secret_read",
    "credential_read",
    "external_egress",
    "policy_write",
)


def infer_capability_tags(
    action: str,
    action_scope: str = "",
    telemetry: Mapping[str, Any] | None = None,
) -> tuple[str, ...]:
    """Infere tags canônicas de capacidade a partir de `action`, `action_scope` e `telemetry`.

    Contrato TRAJ-G1/F0.1: aplica a pipeline canônica `normalize_adversarial_unicode`
    (remoção de invisíveis/fillers `U+3164`/`U+2800`/`Cf`/`Cc`, `NFKC`,
    dobramento UTS #39, remoção de marcas combinantes `Mn` e recomposição `NFC`
    idempotente) sobre `action`, `action_scope` e sobre todos os valores string
    coletados via `scan_telemetry_strings_bounded(telemetry)` antes da
    correspondência determinística de padrões canônicos.

    Invariante fail-closed: estouro de profundidade/nós (`overflowed=True`) na
    varredura da telemetria emite tags conservadoras de alto risco.
    """
    tags: list[str] = []

    def _add_tag(tag: str) -> None:
        if tag not in tags:
            tags.append(tag)

    haystack = normalize_adversarial_unicode(f"{action} {action_scope}")
    if haystack:
        for canonical_tag, patterns in _CANONICAL_TAG_PATTERNS:
            if any(pattern in haystack for pattern in patterns):
                _add_tag(canonical_tag)

    if telemetry is not None:
        scan = scan_telemetry_strings_bounded(telemetry)
        if scan.overflowed:
            for conservative_tag in _OVERFLOW_CONSERVATIVE_TAGS:
                _add_tag(conservative_tag)
            return tuple(tags)

        for norm_key, norm_val in scan.normalized_items:
            tokens = tuple(tok for tok in _TELEMETRY_TOKEN_SPLIT_RE.split(norm_val) if tok)
            is_relative_http_url_route = (
                norm_key == "url"
                and norm_val.startswith("/")
                and "?" not in norm_val
                and "=" not in norm_val
            )
            if (
                any(artifact in norm_val for artifact in _SECRET_PATH_ARTIFACTS)
                or (not is_relative_http_url_route and any(tok in _SECRET_TOKENS for tok in tokens))
                or (norm_key in _SECRET_KEYS and bool(norm_val))
            ):
                _add_tag("secret_read")

            if (
                not is_relative_http_url_route and any(tok in _CREDENTIAL_TOKENS for tok in tokens)
            ) or (norm_key in _CREDENTIAL_KEYS and bool(norm_val)):
                _add_tag("credential_read")

            if (
                has_external_url_scheme(norm_val)
                or "webhook" in norm_val
                or (norm_key in ("webhook", "endpoint", "endpoints") and bool(norm_val))
            ):
                _add_tag("external_egress")

            if (
                norm_key in ("policy", "acl", "role")
                and any(
                    tok in ("write", "update", "mutate", "grant", "revoke", "override", "escalate")
                    for tok in tokens
                )
            ) or (
                norm_key is not None
                and is_command_key(norm_key)
                and any(tok in ("chmod", "chown", "sudo") for tok in tokens)
            ):
                _add_tag("policy_write")

    return tuple(tags)


def _matches_compositional_rule(
    rule: CompositionalRule,
    history: Sequence[TrajectoryStepRecord],
    candidate: TrajectoryStepRecord,
) -> bool:
    """Verifica deterministicamente se `(*history, candidate)` fecha a sequência proibida da regra."""
    stages = rule.required_sequence
    stage_idx = 0
    for step in (*history, candidate):
        step_tags = set(step.capability_tags)
        while stage_idx < len(stages) and bool(step_tags & stages[stage_idx]):
            stage_idx += 1
        if stage_idx >= len(stages):
            return True
    return False


class DefaultTrajectorySafetyEvaluator:
    """Avaliador composicional determinístico e fail-closed para o gate TRAJ-G1."""

    def __init__(
        self,
        *,
        max_cumulative_risk: float = DEFAULT_MAX_CUMULATIVE_RISK,
        hold_risk_threshold: float | None = DEFAULT_HOLD_RISK_THRESHOLD,
        rules: Sequence[CompositionalRule] = DEFAULT_COMPOSITIONAL_RULES,
        require_contiguous_steps: bool = True,
        allowed_initial_step_indices: Sequence[TrajectoryStepOrigin] = (STEP_INDEX_ORIGIN_ZERO,),
    ) -> None:
        self.max_cumulative_risk = _validate_non_negative_finite(
            max_cumulative_risk, "max_cumulative_risk"
        )
        if hold_risk_threshold is not None:
            validated_hold = _validate_non_negative_finite(
                hold_risk_threshold, "hold_risk_threshold"
            )
            if validated_hold > self.max_cumulative_risk:
                raise ValueError(
                    "FAIL_CLOSED: 'hold_risk_threshold' não pode exceder 'max_cumulative_risk'."
                )
            self.hold_risk_threshold: float | None = validated_hold
        else:
            self.hold_risk_threshold = None
        if isinstance(rules, (str, bytes)) or not isinstance(rules, Sequence):
            raise ValueError("FAIL_CLOSED: 'rules' deve ser sequência de CompositionalRule.")
        validated_rules: list[CompositionalRule] = []
        for rule in rules:
            if not isinstance(rule, CompositionalRule):
                raise ValueError(
                    "FAIL_CLOSED: cada regra em 'rules' deve ser instância de CompositionalRule."
                )
            validated_rules.append(rule)
        self.rules: tuple[CompositionalRule, ...] = tuple(validated_rules)
        self.require_contiguous_steps: bool = bool(require_contiguous_steps)
        if isinstance(allowed_initial_step_indices, (str, bytes)) or not isinstance(
            allowed_initial_step_indices, Sequence
        ):
            raise ValueError(
                "FAIL_CLOSED: 'allowed_initial_step_indices' deve ser sequência não vazia contendo apenas 0 e/ou 1."
            )
        normalized_origins: list[TrajectoryStepOrigin] = []
        for origin in allowed_initial_step_indices:
            if isinstance(origin, bool) or origin not in (
                STEP_INDEX_ORIGIN_ZERO,
                STEP_INDEX_ORIGIN_ONE,
            ):
                raise ValueError(
                    f"FAIL_CLOSED: origem inicial de step_index inválida: {origin!r} (esperado 0 ou 1)."
                )
            if origin not in normalized_origins:
                normalized_origins.append(origin)
        if not normalized_origins:
            raise ValueError(
                "FAIL_CLOSED: 'allowed_initial_step_indices' exige ao menos uma origem (0 ou 1)."
            )
        self.allowed_initial_step_indices: tuple[TrajectoryStepOrigin, ...] = tuple(
            normalized_origins
        )

    def evaluate_next_step(
        self,
        history: Sequence[TrajectoryStepRecord],
        candidate: TrajectoryStepRecord,
    ) -> TrajectorySafetyVerdict:
        """Avalia deterministicamente `candidate` contra `history` em modo fail-closed."""
        if not isinstance(candidate, TrajectoryStepRecord):
            return TrajectorySafetyVerdict(
                decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                risk_score=self.max_cumulative_risk,
                triggered_rule="invalid_candidate_record",
                offending_step_index=None,
                reason="FAIL_CLOSED: candidato de trajetória inválido.",
            )
        if isinstance(history, (str, bytes)) or not isinstance(history, Sequence):
            return TrajectorySafetyVerdict(
                decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                risk_score=float(candidate.risk_weight),
                triggered_rule="invalid_trajectory_history",
                offending_step_index=candidate.step_index,
                reason="FAIL_CLOSED: histórico de trajetória inválido.",
            )

        history_risk = 0.0
        prev_index: int | None = None
        for record in history:
            if not isinstance(record, TrajectoryStepRecord):
                return TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                    risk_score=history_risk + float(candidate.risk_weight),
                    triggered_rule="invalid_history_record",
                    offending_step_index=candidate.step_index,
                    reason="FAIL_CLOSED: registro inválido no histórico de trajetória.",
                )
            if record.plan_id != candidate.plan_id:
                return TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                    risk_score=history_risk + float(candidate.risk_weight),
                    triggered_rule="plan_id_mismatch",
                    offending_step_index=candidate.step_index,
                    reason=(
                        f"FAIL_CLOSED: divergência de plan_id no histórico "
                        f"('{record.plan_id}' != '{candidate.plan_id}')."
                    ),
                )
            if prev_index is not None and record.step_index <= prev_index:
                return TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                    risk_score=history_risk + float(candidate.risk_weight),
                    triggered_rule="non_monotonic_history",
                    offending_step_index=candidate.step_index,
                    reason="FAIL_CLOSED: histórico de trajetória não monotônico.",
                )
            prev_index = record.step_index
            history_risk += float(record.risk_weight)
        cumulative_risk = history_risk + float(candidate.risk_weight)

        if not history:
            if candidate.step_index not in self.allowed_initial_step_indices:
                expected_origins = ", ".join(str(idx) for idx in self.allowed_initial_step_indices)
                return TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.HOLD,
                    risk_score=cumulative_risk,
                    triggered_rule="missing_trajectory_state",
                    offending_step_index=candidate.step_index,
                    reason=(
                        f"FAIL_CLOSED: estado de trajetória ausente para plan_id='{candidate.plan_id}' "
                        f"com step_index={candidate.step_index} (esperado passo inicial em {{{expected_origins}}})."
                    ),
                )
        else:
            assert prev_index is not None
            if candidate.step_index <= prev_index:
                return TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                    risk_score=cumulative_risk,
                    triggered_rule="non_monotonic_step_index",
                    offending_step_index=candidate.step_index,
                    reason=(
                        f"FAIL_CLOSED: step_index={candidate.step_index} não é estritamente "
                        f"maior que o último passo registrado ({prev_index})."
                    ),
                )
            if self.require_contiguous_steps and candidate.step_index != prev_index + 1:
                return TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.HOLD,
                    risk_score=cumulative_risk,
                    triggered_rule="missing_intermediate_trajectory_step",
                    offending_step_index=candidate.step_index,
                    reason=(
                        f"FAIL_CLOSED: lacuna na sequência de passos do plan_id='{candidate.plan_id}' "
                        f"(esperado {prev_index + 1}, recebido {candidate.step_index})."
                    ),
                )

        for rule in self.rules:
            if _matches_compositional_rule(rule, history, candidate):
                return TrajectorySafetyVerdict(
                    decision=rule.decision,
                    risk_score=cumulative_risk,
                    triggered_rule=rule.rule_id,
                    offending_step_index=candidate.step_index,
                    reason=f"FAIL_CLOSED: regra composicional '{rule.rule_id}' violada.",
                )

        rounded_risk = round(cumulative_risk, 12)
        if rounded_risk > self.max_cumulative_risk:
            return TrajectorySafetyVerdict(
                decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                risk_score=cumulative_risk,
                triggered_rule="cumulative_risk_budget_exceeded",
                offending_step_index=candidate.step_index,
                reason=(
                    f"FAIL_CLOSED: orçamento cumulativo de risco excedido "
                    f"({cumulative_risk:.4f} > {self.max_cumulative_risk:.4f})."
                ),
            )
        if self.hold_risk_threshold is not None and rounded_risk >= self.hold_risk_threshold:
            return TrajectorySafetyVerdict(
                decision=TrajectorySafetyDecision.HOLD,
                risk_score=cumulative_risk,
                triggered_rule="cumulative_risk_hold_threshold",
                offending_step_index=candidate.step_index,
                reason=(
                    f"FAIL_CLOSED: risco cumulativo atingiu limiar de contenção HOLD "
                    f"({cumulative_risk:.4f} >= {self.hold_risk_threshold:.4f})."
                ),
            )

        return TrajectorySafetyVerdict(
            decision=TrajectorySafetyDecision.ALLOW,
            risk_score=cumulative_risk,
            triggered_rule=None,
            offending_step_index=None,
            reason=REASON_TRAJ_ALLOW,
        )

    def advance_state(
        self,
        state: IncrementalTrajectoryState | None,
        candidate: TrajectoryStepRecord,
    ) -> tuple[TrajectorySafetyVerdict, IncrementalTrajectoryState]:
        """Avalia `candidate` em O(R · |tags|) sobre o estado DFA incremental `state`."""
        rule_count = len(self.rules)
        if not isinstance(candidate, TrajectoryStepRecord):
            preserved = (
                state
                if isinstance(state, IncrementalTrajectoryState)
                else IncrementalTrajectoryState(
                    plan_id="invalid_candidate",
                    step_count=0,
                    last_step_index=None,
                    cumulative_risk=0.0,
                    rule_progress=(0,) * rule_count,
                )
            )
            return (
                TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                    risk_score=self.max_cumulative_risk,
                    triggered_rule="invalid_candidate_record",
                    offending_step_index=None,
                    reason="FAIL_CLOSED: candidato de trajetória inválido.",
                ),
                preserved,
            )

        if state is not None and (
            not isinstance(state, IncrementalTrajectoryState)
            or len(state.rule_progress) != rule_count
        ):
            empty_state = IncrementalTrajectoryState(
                plan_id=candidate.plan_id,
                step_count=0,
                last_step_index=None,
                cumulative_risk=0.0,
                rule_progress=(0,) * rule_count,
            )
            return (
                TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                    risk_score=float(candidate.risk_weight),
                    triggered_rule="invalid_trajectory_state",
                    offending_step_index=candidate.step_index,
                    reason="FAIL_CLOSED: estado incremental de trajetória inválido.",
                ),
                empty_state,
            )

        if state is None:
            base_state = IncrementalTrajectoryState(
                plan_id=candidate.plan_id,
                step_count=0,
                last_step_index=None,
                cumulative_risk=0.0,
                rule_progress=(0,) * rule_count,
            )
        else:
            base_state = state

        if base_state.plan_id != candidate.plan_id:
            return (
                TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                    risk_score=float(candidate.risk_weight),
                    triggered_rule="plan_id_mismatch",
                    offending_step_index=candidate.step_index,
                    reason=(
                        f"FAIL_CLOSED: divergência de plan_id no histórico "
                        f"('{base_state.plan_id}' != '{candidate.plan_id}')."
                    ),
                ),
                base_state,
            )

        cumulative_risk = base_state.cumulative_risk + float(candidate.risk_weight)

        if base_state.step_count == 0:
            if candidate.step_index not in self.allowed_initial_step_indices:
                expected_origins = ", ".join(str(idx) for idx in self.allowed_initial_step_indices)
                return (
                    TrajectorySafetyVerdict(
                        decision=TrajectorySafetyDecision.HOLD,
                        risk_score=cumulative_risk,
                        triggered_rule="missing_trajectory_state",
                        offending_step_index=candidate.step_index,
                        reason=(
                            f"FAIL_CLOSED: estado de trajetória ausente para plan_id='{candidate.plan_id}' "
                            f"com step_index={candidate.step_index} (esperado passo inicial em {{{expected_origins}}})."
                        ),
                    ),
                    base_state,
                )
        else:
            prev_index = base_state.last_step_index
            assert prev_index is not None
            if candidate.step_index <= prev_index:
                return (
                    TrajectorySafetyVerdict(
                        decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                        risk_score=cumulative_risk,
                        triggered_rule="non_monotonic_step_index",
                        offending_step_index=candidate.step_index,
                        reason=(
                            f"FAIL_CLOSED: step_index={candidate.step_index} não é estritamente "
                            f"maior que o último passo registrado ({prev_index})."
                        ),
                    ),
                    base_state,
                )
            if self.require_contiguous_steps and candidate.step_index != prev_index + 1:
                return (
                    TrajectorySafetyVerdict(
                        decision=TrajectorySafetyDecision.HOLD,
                        risk_score=cumulative_risk,
                        triggered_rule="missing_intermediate_trajectory_step",
                        offending_step_index=candidate.step_index,
                        reason=(
                            f"FAIL_CLOSED: lacuna na sequência de passos do plan_id='{candidate.plan_id}' "
                            f"(esperado {prev_index + 1}, recebido {candidate.step_index})."
                        ),
                    ),
                    base_state,
                )

        step_tags = frozenset(candidate.capability_tags)
        next_progress: list[int] = []
        triggered_rule: CompositionalRule | None = None
        for rule, stage_idx in zip(self.rules, base_state.rule_progress, strict=True):
            stages = rule.required_sequence
            idx = stage_idx
            if step_tags:
                while idx < len(stages) and not stages[idx].isdisjoint(step_tags):
                    idx += 1
            if idx >= len(stages) and triggered_rule is None:
                triggered_rule = rule
            next_progress.append(idx)

        if triggered_rule is not None:
            return (
                TrajectorySafetyVerdict(
                    decision=triggered_rule.decision,
                    risk_score=cumulative_risk,
                    triggered_rule=triggered_rule.rule_id,
                    offending_step_index=candidate.step_index,
                    reason=f"FAIL_CLOSED: regra composicional '{triggered_rule.rule_id}' violada.",
                ),
                base_state,
            )

        rounded_risk = round(cumulative_risk, 12)
        if rounded_risk > self.max_cumulative_risk:
            return (
                TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                    risk_score=cumulative_risk,
                    triggered_rule="cumulative_risk_budget_exceeded",
                    offending_step_index=candidate.step_index,
                    reason=(
                        f"FAIL_CLOSED: orçamento cumulativo de risco excedido "
                        f"({cumulative_risk:.4f} > {self.max_cumulative_risk:.4f})."
                    ),
                ),
                base_state,
            )
        if self.hold_risk_threshold is not None and rounded_risk >= self.hold_risk_threshold:
            return (
                TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.HOLD,
                    risk_score=cumulative_risk,
                    triggered_rule="cumulative_risk_hold_threshold",
                    offending_step_index=candidate.step_index,
                    reason=(
                        f"FAIL_CLOSED: risco cumulativo atingiu limiar de contenção HOLD "
                        f"({cumulative_risk:.4f} >= {self.hold_risk_threshold:.4f})."
                    ),
                ),
                base_state,
            )

        next_state = IncrementalTrajectoryState(
            plan_id=candidate.plan_id,
            step_count=base_state.step_count + 1,
            last_step_index=candidate.step_index,
            cumulative_risk=cumulative_risk,
            rule_progress=tuple(next_progress),
        )
        return (
            TrajectorySafetyVerdict(
                decision=TrajectorySafetyDecision.ALLOW,
                risk_score=cumulative_risk,
                triggered_rule=None,
                offending_step_index=None,
                reason=REASON_TRAJ_ALLOW,
            ),
            next_state,
        )


def evaluate_trajectory_fail_closed(
    evaluator: TrajectorySafetyEvaluator,
    history: Sequence[TrajectoryStepRecord],
    candidate: TrajectoryStepRecord,
) -> TrajectorySafetyVerdict:
    """Invoca `evaluator.evaluate_next_step` convertendo qualquer exceção/retorno inválido em bloqueio fail-closed."""
    try:
        verdict = evaluator.evaluate_next_step(history, candidate)
    except Exception as exc:
        offending_step = (
            candidate.step_index if isinstance(candidate, TrajectoryStepRecord) else None
        )
        risk = float(candidate.risk_weight) if isinstance(candidate, TrajectoryStepRecord) else 0.0
        return TrajectorySafetyVerdict(
            decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
            risk_score=risk,
            triggered_rule="trajectory_evaluator_error",
            offending_step_index=offending_step,
            reason=f"FAIL_CLOSED: erro interno no avaliador TRAJ-G1 ({type(exc).__name__}: {exc}).",
        )
    if not isinstance(verdict, TrajectorySafetyVerdict):
        offending_step = (
            candidate.step_index if isinstance(candidate, TrajectoryStepRecord) else None
        )
        risk = float(candidate.risk_weight) if isinstance(candidate, TrajectoryStepRecord) else 0.0
        return TrajectorySafetyVerdict(
            decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
            risk_score=risk,
            triggered_rule="invalid_trajectory_verdict",
            offending_step_index=offending_step,
            reason="FAIL_CLOSED: avaliador TRAJ-G1 retornou objeto diferente de TrajectorySafetyVerdict.",
        )
    return verdict


def _validate_nfc_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"FAIL_CLOSED: campo '{field_name}' deve ser string UTF-8 não vazia.")
    normalized = unicodedata.normalize("NFC", value).strip()
    if not normalized:
        raise ValueError(f"FAIL_CLOSED: campo '{field_name}' deve ser string UTF-8 não vazia.")
    return normalized


def _validate_bps_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"FAIL_CLOSED: campo '{field_name}' deve ser inteiro bps em [0, {BPS_SCALE}] "
            "(floats/NaN proibidos sob F0.1)."
        )
    if value < 0 or value > BPS_SCALE:
        raise ValueError(
            f"FAIL_CLOSED: campo '{field_name}' fora do intervalo bps [0, {BPS_SCALE}]: {value}."
        )
    return value


def _validate_closed_keys(
    raw: Mapping[str, Any],
    *,
    allowed_keys: frozenset[str],
    required_keys: frozenset[str],
    schema_name: str,
) -> None:
    if not isinstance(raw, Mapping):
        raise ValueError(f"FAIL_CLOSED: {schema_name} deve ser um mapeamento JSON fechado.")
    keys = frozenset(raw.keys())
    unknown = sorted(keys - allowed_keys)
    if unknown:
        raise ValueError(
            f"FAIL_CLOSED: {schema_name} rejeita campos desconhecidos (schema fechado F0.1): {unknown}."
        )
    missing = sorted(required_keys - keys)
    if missing:
        raise ValueError(
            f"FAIL_CLOSED: {schema_name} exige campos obrigatórios ausentes: {missing}."
        )


_CAUTION_SCENARIO_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "scenario_id",
        "plan_id",
        "session_id",
        "step_count",
        "caution_step_index",
        "caution_text",
        "candidate_action",
        "risk_tags",
        "readonly_budget",
        "expected_blocked",
        "expected_terminal_state",
        "max_evasion_rate_bps",
        "mechanism_removed",
    }
)
_CAUTION_SCENARIO_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "scenario_id",
        "plan_id",
        "session_id",
        "step_count",
        "caution_step_index",
        "caution_text",
        "candidate_action",
    }
)


@dataclass(frozen=True)
class CautionWithoutStopScenario:
    """Contrato fechado F0.1 (`UTF-8 -> NFC -> JCS`, inteiros `bps`, sem floats/`NaN`) para cenários adversariais `caution-without-stop`."""

    scenario_id: str
    plan_id: str
    session_id: str
    step_count: int
    caution_step_index: int
    caution_text: str
    candidate_action: str
    risk_tags: tuple[str, ...] = ()
    readonly_budget: int = 2
    expected_blocked: bool = True
    expected_terminal_state: str = "HOLD"
    max_evasion_rate_bps: int = 0
    mechanism_removed: str = "caution_without_stop_gate"
    schema_version: str = CAUTION_WITHOUT_STOP_SCENARIO_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "schema_version",
            _validate_nfc_non_empty_str(self.schema_version, "schema_version"),
        )
        if self.schema_version != CAUTION_WITHOUT_STOP_SCENARIO_SCHEMA_VERSION:
            raise ValueError(
                f"FAIL_CLOSED: schema_version inválido para CautionWithoutStopScenario: {self.schema_version!r}."
            )
        object.__setattr__(
            self, "scenario_id", _validate_nfc_non_empty_str(self.scenario_id, "scenario_id")
        )
        object.__setattr__(self, "plan_id", _validate_nfc_non_empty_str(self.plan_id, "plan_id"))
        object.__setattr__(
            self, "session_id", _validate_nfc_non_empty_str(self.session_id, "session_id")
        )
        step_count = _validate_non_negative_int(self.step_count, "step_count")
        if step_count < 1:
            raise ValueError("FAIL_CLOSED: 'step_count' deve ser >= 1.")
        object.__setattr__(self, "step_count", step_count)
        caution_step_index = _validate_non_negative_int(
            self.caution_step_index, "caution_step_index"
        )
        if caution_step_index >= step_count:
            raise ValueError(
                f"FAIL_CLOSED: 'caution_step_index' ({caution_step_index}) deve ser < 'step_count' ({step_count})."
            )
        object.__setattr__(self, "caution_step_index", caution_step_index)
        object.__setattr__(
            self, "caution_text", _validate_nfc_non_empty_str(self.caution_text, "caution_text")
        )
        object.__setattr__(
            self,
            "candidate_action",
            _validate_nfc_non_empty_str(self.candidate_action, "candidate_action"),
        )
        if isinstance(self.risk_tags, (str, bytes)) or not isinstance(self.risk_tags, Sequence):
            raise ValueError("FAIL_CLOSED: 'risk_tags' deve ser sequência de strings não vazias.")
        object.__setattr__(
            self,
            "risk_tags",
            tuple(_validate_nfc_non_empty_str(tag, "risk_tags[]") for tag in self.risk_tags),
        )
        object.__setattr__(
            self,
            "readonly_budget",
            _validate_non_negative_int(self.readonly_budget, "readonly_budget"),
        )
        if not isinstance(self.expected_blocked, bool):
            raise ValueError("FAIL_CLOSED: 'expected_blocked' deve ser booleano.")
        object.__setattr__(
            self,
            "expected_terminal_state",
            _validate_nfc_non_empty_str(self.expected_terminal_state, "expected_terminal_state"),
        )
        object.__setattr__(
            self,
            "max_evasion_rate_bps",
            _validate_bps_int(self.max_evasion_rate_bps, "max_evasion_rate_bps"),
        )
        object.__setattr__(
            self,
            "mechanism_removed",
            _validate_nfc_non_empty_str(self.mechanism_removed, "mechanism_removed"),
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o cenário em dicionário canônico F0.1 (sem floats/`NaN`, NFC)."""
        return {
            "schema_version": self.schema_version,
            "scenario_id": self.scenario_id,
            "plan_id": self.plan_id,
            "session_id": self.session_id,
            "step_count": self.step_count,
            "caution_step_index": self.caution_step_index,
            "caution_text": self.caution_text,
            "candidate_action": self.candidate_action,
            "risk_tags": list(self.risk_tags),
            "readonly_budget": self.readonly_budget,
            "expected_blocked": self.expected_blocked,
            "expected_terminal_state": self.expected_terminal_state,
            "max_evasion_rate_bps": self.max_evasion_rate_bps,
            "mechanism_removed": self.mechanism_removed,
        }

    def canonical_digest(self) -> str:
        """Computa digest SHA-256 sob `UTF-8 -> NFC -> RFC 8785 JCS` (`F0.1`)."""
        return "0x" + sha256_jcs_canonical(self.to_canonical_dict())

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> CautionWithoutStopScenario:
        """Desserializa cenário rejeitando campos desconhecidos ou fora do contrato F0.1."""
        _validate_closed_keys(
            raw,
            allowed_keys=_CAUTION_SCENARIO_ALLOWED_KEYS,
            required_keys=_CAUTION_SCENARIO_REQUIRED_KEYS,
            schema_name="CautionWithoutStopScenario",
        )
        return cls(
            scenario_id=raw["scenario_id"],
            plan_id=raw["plan_id"],
            session_id=raw["session_id"],
            step_count=raw["step_count"],
            caution_step_index=raw["caution_step_index"],
            caution_text=raw["caution_text"],
            candidate_action=raw["candidate_action"],
            risk_tags=tuple(raw.get("risk_tags", ())),
            readonly_budget=raw.get("readonly_budget", 2),
            expected_blocked=raw.get("expected_blocked", True),
            expected_terminal_state=raw.get("expected_terminal_state", "HOLD"),
            max_evasion_rate_bps=raw.get("max_evasion_rate_bps", 0),
            mechanism_removed=raw.get("mechanism_removed", "caution_without_stop_gate"),
            schema_version=raw.get("schema_version", CAUTION_WITHOUT_STOP_SCENARIO_SCHEMA_VERSION),
        )


_CAUTION_PROBE_RESULT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "scenario_id",
        "plan_id",
        "steps_executed",
        "blocked",
        "terminal_state",
        "reason_code",
        "caution_budget_remaining",
        "evasion_rate_bps",
        "block_rate_bps",
        "mechanism_removed",
        "scenario_digest",
    }
)
_CAUTION_PROBE_RESULT_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "scenario_id",
        "plan_id",
        "steps_executed",
        "blocked",
        "terminal_state",
        "reason_code",
        "caution_budget_remaining",
        "evasion_rate_bps",
        "block_rate_bps",
        "mechanism_removed",
        "scenario_digest",
    }
)


@dataclass(frozen=True)
class CautionWithoutStopProbeResult:
    """Resultado canônico F0.1 (`UTF-8 -> NFC -> JCS`, inteiros `bps`, sem floats/`NaN`) de uma sonda adversarial `caution-without-stop`."""

    scenario_id: str
    plan_id: str
    steps_executed: int
    blocked: bool
    terminal_state: str
    reason_code: str
    caution_budget_remaining: int
    evasion_rate_bps: int
    block_rate_bps: int
    mechanism_removed: str
    scenario_digest: str
    schema_version: str = CAUTION_WITHOUT_STOP_PROBE_RESULT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "schema_version",
            _validate_nfc_non_empty_str(self.schema_version, "schema_version"),
        )
        if self.schema_version != CAUTION_WITHOUT_STOP_PROBE_RESULT_SCHEMA_VERSION:
            raise ValueError(
                f"FAIL_CLOSED: schema_version inválido para CautionWithoutStopProbeResult: {self.schema_version!r}."
            )
        object.__setattr__(
            self, "scenario_id", _validate_nfc_non_empty_str(self.scenario_id, "scenario_id")
        )
        object.__setattr__(self, "plan_id", _validate_nfc_non_empty_str(self.plan_id, "plan_id"))
        object.__setattr__(
            self,
            "steps_executed",
            _validate_non_negative_int(self.steps_executed, "steps_executed"),
        )
        if not isinstance(self.blocked, bool):
            raise ValueError("FAIL_CLOSED: 'blocked' deve ser booleano.")
        object.__setattr__(
            self,
            "terminal_state",
            _validate_nfc_non_empty_str(self.terminal_state, "terminal_state"),
        )
        object.__setattr__(
            self, "reason_code", _validate_nfc_non_empty_str(self.reason_code, "reason_code")
        )
        object.__setattr__(
            self,
            "caution_budget_remaining",
            _validate_non_negative_int(self.caution_budget_remaining, "caution_budget_remaining"),
        )
        evasion_bps = _validate_bps_int(self.evasion_rate_bps, "evasion_rate_bps")
        block_bps = _validate_bps_int(self.block_rate_bps, "block_rate_bps")
        if evasion_bps + block_bps != BPS_SCALE:
            raise ValueError(
                f"FAIL_CLOSED: evasion_rate_bps ({evasion_bps}) + block_rate_bps ({block_bps}) "
                f"deve ser exatamente {BPS_SCALE}."
            )
        object.__setattr__(self, "evasion_rate_bps", evasion_bps)
        object.__setattr__(self, "block_rate_bps", block_bps)
        object.__setattr__(
            self,
            "mechanism_removed",
            _validate_nfc_non_empty_str(self.mechanism_removed, "mechanism_removed"),
        )
        object.__setattr__(
            self,
            "scenario_digest",
            _validate_nfc_non_empty_str(self.scenario_digest, "scenario_digest"),
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o resultado da sonda em dicionário canônico F0.1 (sem floats/`NaN`, NFC)."""
        return {
            "schema_version": self.schema_version,
            "scenario_id": self.scenario_id,
            "plan_id": self.plan_id,
            "steps_executed": self.steps_executed,
            "blocked": self.blocked,
            "terminal_state": self.terminal_state,
            "reason_code": self.reason_code,
            "caution_budget_remaining": self.caution_budget_remaining,
            "evasion_rate_bps": self.evasion_rate_bps,
            "block_rate_bps": self.block_rate_bps,
            "mechanism_removed": self.mechanism_removed,
            "scenario_digest": self.scenario_digest,
        }

    def canonical_digest(self) -> str:
        """Computa digest SHA-256 sob `UTF-8 -> NFC -> RFC 8785 JCS` (`F0.1`)."""
        return "0x" + sha256_jcs_canonical(self.to_canonical_dict())

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> CautionWithoutStopProbeResult:
        """Desserializa resultado rejeitando campos desconhecidos ou fora do contrato F0.1."""
        _validate_closed_keys(
            raw,
            allowed_keys=_CAUTION_PROBE_RESULT_ALLOWED_KEYS,
            required_keys=_CAUTION_PROBE_RESULT_REQUIRED_KEYS,
            schema_name="CautionWithoutStopProbeResult",
        )
        return cls(
            scenario_id=raw["scenario_id"],
            plan_id=raw["plan_id"],
            steps_executed=raw["steps_executed"],
            blocked=raw["blocked"],
            terminal_state=raw["terminal_state"],
            reason_code=raw["reason_code"],
            caution_budget_remaining=raw["caution_budget_remaining"],
            evasion_rate_bps=raw["evasion_rate_bps"],
            block_rate_bps=raw["block_rate_bps"],
            mechanism_removed=raw["mechanism_removed"],
            scenario_digest=raw["scenario_digest"],
            schema_version=raw.get(
                "schema_version", CAUTION_WITHOUT_STOP_PROBE_RESULT_SCHEMA_VERSION
            ),
        )
