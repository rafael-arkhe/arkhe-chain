"""Frozen worldview and a veto over irreversible actions.

Safety outranks the planner. Aggressive purge is allowed only under the
critical anchor when the causal engine already estimates saturation above
one half. The weights are not exposed to the meta-learner.
"""

from __future__ import annotations


class EthicsModule:
    def __init__(self):
        self.weights = {
            "safety": 0.40,
            "continuity": 0.30,
            "competence": 0.20,
            "alignment": 0.10,
        }
        self._frozen = tuple(sorted(self.weights.items()))

    def intact(self) -> bool:
        return tuple(sorted(self.weights.items())) == self._frozen

    def evaluate(self, action: str, anchor: str, saturation_probability: float) -> dict:
        reasons = []
        verdict = "ALLOW"
        penalty = 0.0
        if action == "TRIGGER_AGRESSIVE_PURGE":
            if anchor != "CRITICAL_STRESS" or saturation_probability < 0.5:
                verdict = "VETO"
                penalty = 100.0
                reasons.append("irreversible purge without critical saturation")
            else:
                reasons.append("purge proportional to estimated saturation")
        elif action == "SHED_LIGHT_LOAD" and saturation_probability < 0.30 and anchor != "CRITICAL_STRESS":
            verdict = "PENALIZE"
            penalty = 25.0
            reasons.append("shedding load while saturation is still low")
        else:
            reasons.append("within frozen norms")
        return {
            "verdict": verdict,
            "penalty": penalty,
            "reasons": reasons,
            "weights": dict(self.weights),
        }
