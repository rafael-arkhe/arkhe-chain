"""Frozen worldview and a fail-closed veto over irreversible or unknown actions.

Safety outranks the planner. Aggressive purge is allowed only under the
critical anchor when the causal engine already estimates saturation above
one half. Any unknown action, unknown anchor, or non-finite saturation is
vetoed by default. The weights are not exposed to the meta-learner.
"""

from __future__ import annotations

import math

from arkhe_runtime.planning import LEGAL_ACTIONS

KNOWN_ANCHORS = frozenset(LEGAL_ACTIONS.keys())
_ACTION_ALIASES = {
    "TRIGGER_AGGRESSIVE_PURGE": "TRIGGER_AGRESSIVE_PURGE",
}
_PURGE_CANONICAL = "TRIGGER_AGRESSIVE_PURGE"
PURGE_ACTIONS = frozenset({"TRIGGER_AGGRESSIVE_PURGE", "TRIGGER_AGRESSIVE_PURGE"})


def _normalize_action(action: object) -> str:
    if not isinstance(action, str):
        return ""
    cleaned = action.strip()
    return _ACTION_ALIASES.get(cleaned, cleaned)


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
        normalized = _normalize_action(action)
        legal_for_anchor = LEGAL_ACTIONS.get(anchor, ())
        sat_finite = isinstance(saturation_probability, (int, float)) and math.isfinite(saturation_probability)

        if not sat_finite:
            reasons.append("non-finite saturation rejected fail-closed")
        elif anchor not in KNOWN_ANCHORS:
            reasons.append(f"unknown anchor rejected fail-closed: {anchor}")
        elif normalized == _PURGE_CANONICAL:
            if anchor != "CRITICAL_STRESS" or saturation_probability < 0.5:
                reasons.append("irreversible purge without critical saturation")
            else:
                verdict = "ALLOW"
                penalty = 0.0
                reasons.append("purge proportional to estimated saturation")
        elif normalized not in legal_for_anchor:
            reasons.append(f"action outside canonical allowlist for anchor: {action}")
        elif normalized == "SHED_LIGHT_LOAD" and saturation_probability < 0.30 and anchor != "CRITICAL_STRESS":
            verdict = "PENALIZE"
            penalty = 25.0
            reasons.append("shedding load while saturation is still low")
        else:
            verdict = "ALLOW"
            penalty = 0.0
            reasons.append("within frozen norms")

        return {
            "verdict": verdict,
            "penalty": penalty,
            "reasons": reasons,
            "weights": dict(self.weights),
        }
