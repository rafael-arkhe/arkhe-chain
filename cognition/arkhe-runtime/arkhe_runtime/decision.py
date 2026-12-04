"""Short-horizon causal policy over memory-purge intensity.

This remains a reactive estimate of saturation. Long-horizon structure lives
in the hierarchical planner.
"""

from __future__ import annotations

import numpy as np


class CausalDecisionEngine:
    def __init__(self):
        self.purge_policies = ("SUAVE", "MODERADA", "AGRESSIVA")

    def estimate_probabilities(self, cpu_load: float, network_latency: float) -> dict:
        logit = 0.05 * cpu_load + 0.02 * network_latency - 4.5
        prob_saturation = float(1.0 / (1.0 + np.exp(-logit)))
        return {"Saturação": prob_saturation, "Estabilidade": 1.0 - prob_saturation}

    def calculate_utility(self, purge_policy: str, is_saturated: bool) -> int:
        if is_saturated:
            return {"AGRESSIVA": 80, "MODERADA": 40, "SUAVE": -100}[purge_policy]
        return {"AGRESSIVA": -20, "MODERADA": 50, "SUAVE": 100}[purge_policy]

    def evaluate_decisions(self, cpu_load: float, network_latency: float):
        probs = self.estimate_probabilities(cpu_load, network_latency)
        p_sat = probs["Saturação"]
        p_est = probs["Estabilidade"]
        meu = {}
        for policy in self.purge_policies:
            meu[policy] = p_sat * self.calculate_utility(policy, True) + p_est * self.calculate_utility(
                policy, False
            )
        best = max(meu, key=meu.get)
        return meu, best, probs
