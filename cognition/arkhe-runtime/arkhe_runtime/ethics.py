"""Frozen worldview and a fail-closed veto over irreversible or unknown actions.

Safety outranks the planner. Aggressive purge is allowed only under the
critical anchor when the causal engine already estimates saturation above
one half. Any unknown action, unknown anchor, or non-finite saturation is
vetoed by default. The weights are not exposed to the meta-learner.
"""

from __future__ import annotations

import math

KNOWN_ANCHORS = frozenset({"CRITICAL_STRESS", "NOMINAL_ACTIVE", "NOMINAL_IDLE"})
STANDARD_ALLOWED_ACTIONS = frozenset(
    {
        "OPTIMIZE_CONGESTION",
        "MAINTAIN_STEADY_STATE",
        "COLLECT_METRICS",
        "SCALE_UP_RESOURCES",
    }
)
PURGE_ACTIONS = frozenset({"TRIGGER_AGGRESSIVE_PURGE", "TRIGGER_AGRESSIVE_PURGE"})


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
        reasons: list[str] = []
        verdict = "VETO"
        penalty = 100.0

        if not isinstance(saturation_probability, (int, float)) or not math.isfinite(saturation_probability):
            reasons.append("non-finite saturation rejected fail-closed")
        elif anchor not in KNOWN_ANCHORS:
            reasons.append(f"unknown anchor rejected fail-closed: {anchor}")
        elif action in PURGE_ACTIONS:
            if anchor != "CRITICAL_STRESS" or saturation_probability < 0.5:
                reasons.append("irreversible purge without critical saturation")
            else:
                verdict = "ALLOW"
                penalty = 0.0
                reasons.append("purge proportional to estimated saturation")
        elif action == "SHED_LIGHT_LOAD":
            if saturation_probability < 0.30 and anchor != "CRITICAL_STRESS":
                verdict = "PENALIZE"
                penalty = 25.0
                reasons.append("shedding load while saturation is still low")
            else:
                verdict = "ALLOW"
                penalty = 0.0
                reasons.append("within frozen norms")
        elif action in STANDARD_ALLOWED_ACTIONS:
            verdict = "ALLOW"
            penalty = 0.0
            reasons.append("within frozen norms")
        else:
            reasons.append(f"unknown action rejected fail-closed: {action}")

        return {
            "verdict": verdict,
            "penalty": penalty,
            "reasons": reasons,
            "weights": dict(self.weights),
        }
