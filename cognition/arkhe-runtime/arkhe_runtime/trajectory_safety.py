"""Espelho off-chain do enforcement composicional de trajetórias (`IHTNStepVerifier`).

Mantém estado composicional por `plan_id` (`cumulative_risk_bps` e `trajectory_mask`)
alinhado 1:1 ao acumulador on-chain em `contracts/agievm/src/HtnStepVerifier.sol` e
ao contrato `IHTNCompositionalStepVerifier` em `contracts/agievm/src/IHTNStepVerifier.sol`.

Política fail-closed:
- Cada passo individual pode ser localmente válido, mas sua composição ao longo de
  um `plan_id` acumula risco em basis points (`cumulative_risk_bps`) e bits de
  capacidade (`trajectory_mask`).
- Se a composição ativar uma máscara proibida (`(trajectory_mask & forbidden) == forbidden`)
  ou exceder `max_cumulative_risk_bps`, o horizonte do plano é interrompido em modo
  fail-closed (`halted = True`) e nenhum executor ou modelo deve ser invocado.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from arkhe_runtime.episodic_memory import ZERO_BYTES32_HEX, keccak256_hex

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


@dataclass(frozen=True)
class CompositionalTrajectoryPolicy:
    """Política fail-closed de risco acumulado e combinações proibidas por trajetória."""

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

    def _resolve_profile(
        self,
        *,
        action: str,
        action_scope: str,
        step_risk_bps: int | None,
        step_capability_mask: int | None,
    ) -> tuple[int, int, bool]:
        """Resolve `(risk_bps, capability_mask, found_explicit_profile)` para o passo."""
        profile = self.policy.action_profiles.get(action)
        if profile is None and action_scope:
            profile = self.policy.scope_profiles.get(action_scope)
        has_explicit = (
            profile is not None or step_risk_bps is not None or step_capability_mask is not None
        )
        base_risk = profile.risk_bps if profile is not None else self.policy.default_step_risk_bps
        base_mask = (
            profile.capability_mask if profile is not None else self.policy.default_capability_mask
        )
        resolved_risk = base_risk if step_risk_bps is None else int(step_risk_bps)
        resolved_mask = base_mask if step_capability_mask is None else int(step_capability_mask)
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
