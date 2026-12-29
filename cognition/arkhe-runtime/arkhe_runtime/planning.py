"""Planejamento de utilidade esperada com pré-condições de ações primitivas e ajuste por recibos.

Utility is not authority. The hierarchical planner and the ethics module
consume these numbers and may refuse the argmax.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import numpy as np

LEGAL_ACTIONS = {
    "NOMINAL_ACTIVE": (
        "OPTIMIZE_CONGESTION",
        "MAINTAIN_STEADY_STATE",
        "COLLECT_METRICS",
    ),
    "NOMINAL_IDLE": (
        "OPTIMIZE_CONGESTION",
        "MAINTAIN_STEADY_STATE",
        "COLLECT_METRICS",
    ),
    "CRITICAL_STRESS": (
        "TRIGGER_AGRESSIVE_PURGE",
        "SCALE_UP_RESOURCES",
        "SHED_LIGHT_LOAD",
    ),
}


@dataclass(frozen=True)
class PrimitiveActionSpec:
    """Especificação de ação primitiva com pré-condição explícita e peso de memória episódica."""

    name: str
    anchors: tuple[str, ...]
    utility_by_anchor: Mapping[str, tuple[float, float]]
    precondition: Callable[[Mapping[str, Any]], bool]
    receipt_utility_weight: float = 15.0

    def utility_matrix_for(self, anchor: str) -> tuple[float, float]:
        if anchor in self.utility_by_anchor:
            return self.utility_by_anchor[anchor]
        return next(iter(self.utility_by_anchor.values()))


def _always_allowed_for_anchor(
    allowed_anchors: tuple[str, ...],
) -> Callable[[Mapping[str, Any]], bool]:
    def _check(ctx: Mapping[str, Any]) -> bool:
        return ctx.get("anchor") in allowed_anchors

    return _check


def _require_finite_float(value: object, field_name: str) -> float:
    if isinstance(value, (bool, np.bool_)):
        raise ValueError(f"{field_name} must be a finite number, not bool")
    if not isinstance(value, (int, float, np.number)):
        raise ValueError(f"{field_name} must be a finite number, got {type(value).__name__}")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"{field_name} must be finite")
    return fval


def _is_finite_number(value: object) -> bool:
    if isinstance(value, (bool, np.bool_)):
        return False
    if not isinstance(value, (int, float, np.number)):
        return False
    return math.isfinite(float(value))


def _require_finite_vector(vector: object, field_name: str) -> np.ndarray:
    if not isinstance(vector, np.ndarray):
        obj = np.asarray(vector, dtype=object)
        if any(isinstance(x, (bool, np.bool_)) for x in obj.flat):
            raise ValueError(f"{field_name} must contain finite numbers, not bool")
    raw = np.asarray(vector)
    if raw.dtype == np.bool_:
        raise ValueError(f"{field_name} must contain finite numbers, not bool")
    arr = np.asarray(raw, dtype=float)
    if arr.size == 0 or not np.all(np.isfinite(arr)):
        raise ValueError(f"{field_name} must be non-empty and contain only finite values")
    return arr


def _critical_purge_precondition(ctx: Mapping[str, Any]) -> bool:
    if ctx.get("anchor") != "CRITICAL_STRESS":
        return False
    telemetry = ctx.get("telemetry")
    if isinstance(telemetry, Mapping):
        raw_cpu = telemetry.get("cpu_usage", 100.0)
        raw_latency = telemetry.get("network_latency", 500.0)
        if not _is_finite_number(raw_cpu) or not _is_finite_number(raw_latency):
            return False
        cpu = float(raw_cpu)
        latency = float(raw_latency)
        if cpu < 85.0 and latency < 300.0:
            return False
    return True


def _optimize_congestion_precondition(ctx: Mapping[str, Any]) -> bool:
    if ctx.get("anchor") not in ("NOMINAL_ACTIVE", "NOMINAL_IDLE"):
        return False
    telemetry = ctx.get("telemetry")
    if isinstance(telemetry, Mapping):
        raw_cpu = telemetry.get("cpu_usage", 0.0)
        raw_latency = telemetry.get("network_latency", 0.0)
        if not _is_finite_number(raw_cpu) or not _is_finite_number(raw_latency):
            return False
        if float(raw_cpu) >= 95.0:
            return False
    return True


DEFAULT_PRIMITIVE_ACTIONS: tuple[PrimitiveActionSpec, ...] = (
    PrimitiveActionSpec(
        name="OPTIMIZE_CONGESTION",
        anchors=("NOMINAL_ACTIVE", "NOMINAL_IDLE"),
        utility_by_anchor={
            "NOMINAL_ACTIVE": (80.0, 20.0),
            "NOMINAL_IDLE": (40.0, 30.0),
        },
        precondition=_optimize_congestion_precondition,
        receipt_utility_weight=18.0,
    ),
    PrimitiveActionSpec(
        name="MAINTAIN_STEADY_STATE",
        anchors=("NOMINAL_ACTIVE", "NOMINAL_IDLE"),
        utility_by_anchor={
            "NOMINAL_ACTIVE": (-10.0, 100.0),
            "NOMINAL_IDLE": (0.0, 90.0),
        },
        precondition=_always_allowed_for_anchor(("NOMINAL_ACTIVE", "NOMINAL_IDLE")),
        receipt_utility_weight=15.0,
    ),
    PrimitiveActionSpec(
        name="COLLECT_METRICS",
        anchors=("NOMINAL_ACTIVE", "NOMINAL_IDLE"),
        utility_by_anchor={
            "NOMINAL_ACTIVE": (5.0, 50.0),
            "NOMINAL_IDLE": (10.0, 55.0),
        },
        precondition=_always_allowed_for_anchor(("NOMINAL_ACTIVE", "NOMINAL_IDLE")),
        receipt_utility_weight=20.0,
    ),
    PrimitiveActionSpec(
        name="TRIGGER_AGRESSIVE_PURGE",
        anchors=("CRITICAL_STRESS",),
        utility_by_anchor={"CRITICAL_STRESS": (120.0, -50.0)},
        precondition=_critical_purge_precondition,
        receipt_utility_weight=12.0,
    ),
    PrimitiveActionSpec(
        name="SCALE_UP_RESOURCES",
        anchors=("CRITICAL_STRESS",),
        utility_by_anchor={"CRITICAL_STRESS": (90.0, -10.0)},
        precondition=_always_allowed_for_anchor(("CRITICAL_STRESS",)),
        receipt_utility_weight=18.0,
    ),
    PrimitiveActionSpec(
        name="SHED_LIGHT_LOAD",
        anchors=("CRITICAL_STRESS",),
        utility_by_anchor={"CRITICAL_STRESS": (60.0, 20.0)},
        precondition=_always_allowed_for_anchor(("CRITICAL_STRESS",)),
        receipt_utility_weight=18.0,
    ),
)

_DEFAULT_POOL = {
    anchor: [
        {
            "name": spec.name,
            "utility_matrix": list(spec.utility_matrix_for(anchor)),
        }
        for spec in DEFAULT_PRIMITIVE_ACTIONS
        if anchor in spec.anchors
    ]
    for anchor in ("NOMINAL_ACTIVE", "NOMINAL_IDLE", "CRITICAL_STRESS")
}


_ACTION_STRESS_DECAY = {
    "TRIGGER_AGRESSIVE_PURGE": 0.65,
    "SCALE_UP_RESOURCES": 0.78,
    "SHED_LIGHT_LOAD": 0.82,
    "OPTIMIZE_CONGESTION": 0.88,
    "MAINTAIN_STEADY_STATE": 0.96,
    "COLLECT_METRICS": 0.98,
}


def compute_receipt_utility_adjustment(
    action_name: str,
    recalled_receipts: Sequence[Any] | None,
    *,
    weight: float = 15.0,
) -> float:
    """Calcula ajuste de utilidade baseado nos desfechos de recibos `ReceiptAnchored` recordados."""
    weight_val = _require_finite_float(weight, "weight")
    if not recalled_receipts:
        return 0.0

    matching = []
    for item in recalled_receipts:
        item_action = (
            item.get("action") if isinstance(item, Mapping) else getattr(item, "action", None)
        )
        if item_action == action_name:
            matching.append(item)

    if not matching:
        return 0.0

    adjustment = 0.0
    rewards: list[float] = []
    for item in matching:
        raw_outcome = (
            item.get("outcome") if isinstance(item, Mapping) else getattr(item, "outcome", None)
        )
        outcome = str("APPROVED" if raw_outcome is None else raw_outcome).upper()
        reward = item.get("reward") if isinstance(item, Mapping) else getattr(item, "reward", None)
        validated_reward = _require_finite_float(reward, "reward") if reward is not None else None
        if outcome == "REJECTED_BY_ACTION_GATE":
            adjustment -= weight_val * 3.0
        elif outcome.startswith("REJECTED") or outcome in ("VETO", "VETOED", "FAILED"):
            adjustment -= weight_val * 1.5
        elif outcome in ("APPROVED", "SUCCESS"):
            if validated_reward is not None:
                rewards.append(validated_reward)

    if rewards:
        avg_reward = sum(rewards) / len(rewards)
        adjustment += float(np.clip(avg_reward, -1.0, 1.0)) * weight_val

    # Aplica pequena penalidade de repetição imediata para ações exploratórias recém-ancoradas.
    last_item = recalled_receipts[-1]
    last_action = (
        last_item.get("action")
        if isinstance(last_item, Mapping)
        else getattr(last_item, "action", None)
    )
    if last_action == action_name and action_name == "COLLECT_METRICS":
        adjustment -= weight_val * 0.75

    if not math.isfinite(adjustment):
        raise ValueError("receipt utility adjustment must be finite")
    return float(adjustment)


class PlanningCore:
    def __init__(
        self,
        actions_pool: dict | None = None,
        discount: float = 0.85,
        primitive_actions: Sequence[PrimitiveActionSpec] | None = None,
    ):
        self.primitive_actions: tuple[PrimitiveActionSpec, ...] = (
            tuple(primitive_actions) if primitive_actions is not None else DEFAULT_PRIMITIVE_ACTIONS
        )
        self._spec_by_name = {spec.name: spec for spec in self.primitive_actions}
        self.actions_pool = actions_pool or _DEFAULT_POOL
        self.discount = _require_finite_float(discount, "discount")

    @staticmethod
    def _one_step_utility(action: dict, p_stress: float) -> float:
        p_stress_val = _require_finite_float(p_stress, "p_stress")
        u_stress = _require_finite_float(action["utility_matrix"][0], "utility_matrix[0]")
        u_normal = _require_finite_float(action["utility_matrix"][1], "utility_matrix[1]")
        p_normal = 1.0 - p_stress_val
        utility = float(p_stress_val * u_stress + p_normal * u_normal)
        if not math.isfinite(utility):
            raise ValueError("one-step utility must be finite")
        return utility

    def _rollout_utility(
        self,
        action: dict,
        available: list[dict],
        latent: np.ndarray,
        horizon: int,
        discount: float,
        transition_model=None,
        action_embeddings: dict | None = None,
    ) -> tuple[float, float, list[float]]:
        latent_arr = _require_finite_vector(latent, "latent_state_vector")
        discount_val = _require_finite_float(discount, "discount")
        p_stress_0 = float(np.clip(np.mean(np.abs(latent_arr)), 0.0, 1.0))
        immediate = self._one_step_utility(action, p_stress_0)
        total = immediate
        rollout_utilities = [float(immediate)]
        cur_latent = latent_arr
        cur_action_name = action["name"]

        for depth in range(1, horizon):
            embed = action_embeddings.get(cur_action_name) if action_embeddings else None
            if transition_model is not None:
                cur_latent = _require_finite_vector(
                    transition_model.predict(cur_latent, action_embedding=embed),
                    "rollout_latent",
                )
            else:
                u0 = _require_finite_float(action["utility_matrix"][0], "utility_matrix[0]")
                stress_bias = float(np.tanh(u0 / 120.0))
                scale = float(np.clip(0.95 - 0.10 * stress_bias, 0.5, 1.1))
                cur_latent = np.clip(cur_latent * scale, -1.0, 1.0)
            p_stress = float(np.clip(np.mean(np.abs(cur_latent)), 0.0, 1.0))
            best_next = max(
                available,
                key=lambda cand: self._one_step_utility(cand, p_stress),
            )
            step_utility = self._one_step_utility(best_next, p_stress)
            rollout_utilities.append(float(step_utility))
            total += (discount_val**depth) * step_utility
            if not math.isfinite(total):
                raise ValueError("rollout expected utility must be finite")
            cur_action_name = best_next["name"]

        return float(total), float(immediate), rollout_utilities

    def generate_plans(
        self,
        cognitive_anchor: str,
        latent_state_vector,
        *,
        horizon: int = 1,
        discount: float | None = None,
        transition_model=None,
        action_embeddings: dict | None = None,
        telemetry: Mapping[str, Any] | None = None,
        recalled_receipts: Sequence[Any] | None = None,
    ) -> dict:
        latent = _require_finite_vector(latent_state_vector, "latent_state_vector")
        latent_intensity = float(np.clip(np.mean(np.abs(latent)), 0.0, 1.0))
        effective_horizon = max(1, int(horizon))
        effective_discount = (
            self.discount if discount is None else _require_finite_float(discount, "discount")
        )

        recalled_tuple = tuple(recalled_receipts or ())
        for item in recalled_tuple:
            reward = (
                item.get("reward") if isinstance(item, Mapping) else getattr(item, "reward", None)
            )
            if reward is not None:
                _require_finite_float(reward, "reward")

        context: dict[str, Any] = {
            "anchor": cognitive_anchor,
            "telemetry": telemetry,
            "recalled_receipts": recalled_tuple,
        }

        raw_available = self.actions_pool.get(
            cognitive_anchor,
            [{"name": "DEFAULT_MONITORING", "utility_matrix": [10.0, 10.0]}],
        )

        available: list[dict] = []
        skipped_actions: list[str] = []
        for action in raw_available:
            spec = self._spec_by_name.get(action["name"])
            if spec is not None and not spec.precondition(context):
                skipped_actions.append(action["name"])
                continue
            available.append(action)

        if not available and raw_available:
            # Fallback seguro para evitar pool vazio quando telemetria extrema bloqueia pré-condições.
            available = list(raw_available)

        recalled_tuple = context["recalled_receipts"]
        plans = []
        for action in available:
            spec = self._spec_by_name.get(action["name"])
            weight = spec.receipt_utility_weight if spec is not None else 15.0
            receipt_adj = compute_receipt_utility_adjustment(
                action["name"], recalled_tuple, weight=weight
            )
            expected, immediate, rollout_utilities = self._rollout_utility(
                action,
                available,
                latent,
                horizon=effective_horizon,
                discount=effective_discount,
                transition_model=transition_model,
                action_embeddings=action_embeddings,
            )
            expected_utility = float(expected + receipt_adj)
            immediate_utility = float(immediate + receipt_adj)
            if not (math.isfinite(expected_utility) and math.isfinite(immediate_utility)):
                raise ValueError("plan utilities must be finite")
            plans.append(
                {
                    "action": action["name"],
                    "expected_utility": expected_utility,
                    "immediate_utility": immediate_utility,
                    "receipt_adjustment": float(receipt_adj),
                    "precondition_met": True,
                    "probability_stress": latent_intensity,
                    "rollout_horizon": effective_horizon,
                    "rollout_utilities": rollout_utilities,
                }
            )
        plans.sort(key=lambda item: item["expected_utility"], reverse=True)
        best = plans[0] if plans else None
        return {
            "anchor_state": cognitive_anchor,
            "latent_intensity": latent_intensity,
            "horizon": effective_horizon,
            "all_evaluated_plans": plans,
            "skipped_actions": skipped_actions,
            "selected_action": best["action"] if best else None,
            "max_expected_utility": best["expected_utility"] if best else 0.0,
        }
