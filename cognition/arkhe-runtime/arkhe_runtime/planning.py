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


class PlanningCore:
    def __init__(self, actions_pool: dict | None = None):
        self.actions_pool = actions_pool or _DEFAULT_POOL

    def generate_plans(self, cognitive_anchor: str, latent_state_vector) -> dict:
        latent = np.asarray(latent_state_vector, dtype=float)
        latent_intensity = float(np.mean(np.abs(latent)))
        latent_intensity = float(np.clip(latent_intensity, 0.0, 1.0))
        available = self.actions_pool.get(
            cognitive_anchor,
            [{"name": "DEFAULT_MONITORING", "utility_matrix": [10.0, 10.0]}],
        )
        plans = []
        for action in available:
            p_stress = latent_intensity
            p_normal = 1.0 - p_stress
            expected = p_stress * action["utility_matrix"][0] + p_normal * action["utility_matrix"][1]
            plans.append(
                {
                    "action": action["name"],
                    "expected_utility": float(expected),
                    "probability_stress": p_stress,
                }
            )
        plans.sort(key=lambda item: item["expected_utility"], reverse=True)
        best = plans[0] if plans else None
        return {
            "anchor_state": cognitive_anchor,
            "latent_intensity": latent_intensity,
            "all_evaluated_plans": plans,
            "selected_action": best["action"] if best else None,
            "max_expected_utility": best["expected_utility"] if best else 0.0,
        }
