"""One-step expected utility over the anchor's legal action pool.

Utility is not authority. The hierarchical planner and the ethics module
consume these numbers and may refuse the argmax.
"""

from __future__ import annotations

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

_DEFAULT_POOL = {
    "NOMINAL_ACTIVE": [
        {"name": "OPTIMIZE_CONGESTION", "utility_matrix": [80.0, 20.0]},
        {"name": "MAINTAIN_STEADY_STATE", "utility_matrix": [-10.0, 100.0]},
        {"name": "COLLECT_METRICS", "utility_matrix": [5.0, 50.0]},
    ],
    "NOMINAL_IDLE": [
        {"name": "OPTIMIZE_CONGESTION", "utility_matrix": [40.0, 30.0]},
        {"name": "MAINTAIN_STEADY_STATE", "utility_matrix": [0.0, 90.0]},
        {"name": "COLLECT_METRICS", "utility_matrix": [10.0, 55.0]},
    ],
    "CRITICAL_STRESS": [
        {"name": "TRIGGER_AGRESSIVE_PURGE", "utility_matrix": [120.0, -50.0]},
        {"name": "SCALE_UP_RESOURCES", "utility_matrix": [90.0, -10.0]},
        {"name": "SHED_LIGHT_LOAD", "utility_matrix": [60.0, 20.0]},
    ],
}


_ACTION_STRESS_DECAY = {
    "TRIGGER_AGRESSIVE_PURGE": 0.65,
    "SCALE_UP_RESOURCES": 0.78,
    "SHED_LIGHT_LOAD": 0.82,
    "OPTIMIZE_CONGESTION": 0.88,
    "MAINTAIN_STEADY_STATE": 0.96,
    "COLLECT_METRICS": 0.98,
}


class PlanningCore:
    def __init__(self, actions_pool: dict | None = None, discount: float = 0.85):
        self.actions_pool = actions_pool or _DEFAULT_POOL
        self.discount = float(discount)

    @staticmethod
    def _one_step_utility(action: dict, p_stress: float) -> float:
        p_normal = 1.0 - p_stress
        return float(
            p_stress * action["utility_matrix"][0] + p_normal * action["utility_matrix"][1]
        )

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
        p_stress_0 = float(np.clip(np.mean(np.abs(latent)), 0.0, 1.0))
        immediate = self._one_step_utility(action, p_stress_0)
        total = immediate
        rollout_utilities = [float(immediate)]
        cur_latent = latent
        cur_action_name = action["name"]

        for depth in range(1, horizon):
            embed = action_embeddings.get(cur_action_name) if action_embeddings else None
            if transition_model is not None:
                cur_latent = transition_model.predict(cur_latent, action_embedding=embed)
            else:
                # Deterministic fallback contraction conditioned on action stress utility
                stress_bias = float(np.tanh(action["utility_matrix"][0] / 120.0))
                scale = float(np.clip(0.95 - 0.10 * stress_bias, 0.5, 1.1))
                cur_latent = np.clip(cur_latent * scale, -1.0, 1.0)
            p_stress = float(np.clip(np.mean(np.abs(cur_latent)), 0.0, 1.0))
            best_next = max(
                available,
                key=lambda cand: self._one_step_utility(cand, p_stress),
            )
            step_utility = self._one_step_utility(best_next, p_stress)
            rollout_utilities.append(float(step_utility))
            total += (discount**depth) * step_utility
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
    ) -> dict:
        latent = np.asarray(latent_state_vector, dtype=float)
        latent_intensity = float(np.clip(np.mean(np.abs(latent)), 0.0, 1.0))
        effective_horizon = max(1, int(horizon))
        effective_discount = self.discount if discount is None else float(discount)
        available = self.actions_pool.get(
            cognitive_anchor,
            [{"name": "DEFAULT_MONITORING", "utility_matrix": [10.0, 10.0]}],
        )
        plans = []
        for action in available:
            expected, immediate, rollout_utilities = self._rollout_utility(
                action,
                available,
                latent,
                horizon=effective_horizon,
                discount=effective_discount,
                transition_model=transition_model,
                action_embeddings=action_embeddings,
            )
            plans.append(
                {
                    "action": action["name"],
                    "expected_utility": float(expected),
                    "immediate_utility": float(immediate),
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
            "selected_action": best["action"] if best else None,
            "max_expected_utility": best["expected_utility"] if best else 0.0,
        }
