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
    def __init__(self, actions_pool: dict | None = None):
        self.actions_pool = actions_pool or _DEFAULT_POOL

    def generate_plans(
        self,
        cognitive_anchor: str,
        latent_state_vector,
        *,
        horizon: int = 1,
        discount: float = 0.85,
        transition_model=None,
        action_embeddings: dict | None = None,
    ) -> dict:
        steps = max(1, int(horizon))
        gamma = float(np.clip(discount, 0.0, 1.0))
        latent = np.asarray(latent_state_vector, dtype=float)
        latent_intensity = float(np.clip(np.mean(np.abs(latent)), 0.0, 1.0))
        available = self.actions_pool.get(
            cognitive_anchor,
            [{"name": "DEFAULT_MONITORING", "utility_matrix": [10.0, 10.0]}],
        )
        plans = []
        for action in available:
            action_name = action["name"]
            cur_latent = latent.copy()
            cur_intensity = latent_intensity
            total_expected = 0.0
            rollout_utilities: list[float] = []
            decay = _ACTION_STRESS_DECAY.get(action_name, 0.95)
            embed = action_embeddings.get(action_name) if action_embeddings else None
            for step_idx in range(steps):
                p_stress = float(np.clip(cur_intensity, 0.0, 1.0))
                p_normal = 1.0 - p_stress
                step_util = p_stress * action["utility_matrix"][0] + p_normal * action["utility_matrix"][1]
                discounted = (gamma ** step_idx) * step_util
                total_expected += discounted
                rollout_utilities.append(float(step_util))
                if step_idx + 1 < steps:
                    if transition_model is not None:
                        cur_latent = transition_model.predict(cur_latent, action_embed=embed)
                        cur_intensity = float(np.clip(np.mean(np.abs(cur_latent)), 0.0, 1.0))
                    else:
                        cur_intensity = float(np.clip(cur_intensity * decay, 0.0, 1.0))
            plans.append(
                {
                    "action": action_name,
                    "expected_utility": float(total_expected),
                    "probability_stress": latent_intensity,
                    "rollout_steps": steps,
                    "rollout_utilities": rollout_utilities,
                }
            )
        plans.sort(key=lambda item: item["expected_utility"], reverse=True)
        best = plans[0] if plans else None
        return {
            "anchor_state": cognitive_anchor,
            "latent_intensity": latent_intensity,
            "horizon": steps,
            "discount": gamma,
            "all_evaluated_plans": plans,
            "selected_action": best["action"] if best else None,
            "max_expected_utility": best["expected_utility"] if best else 0.0,
        }
