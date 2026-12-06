"""Belief tracking over other agents.

A three-intent model (cooperate, contend, distress) is updated with a fixed
likelihood table. The result can request a social act. It does not override
a critical viability goal.
"""

from __future__ import annotations

import numpy as np

INTENTS = ("COOPERATE", "CONTEND", "DISTRESS")

# P(high_load | intent). High load means the peer reports load >= 0.7.
_LIKELIHOOD = {
    "COOPERATE": (0.25, 0.75),
    "CONTEND": (0.70, 0.30),
    "DISTRESS": (0.85, 0.15),
}


class TheoryOfMind:
    def __init__(self):
        self.beliefs: dict[str, np.ndarray] = {}

    def observe(self, agent_id: str, load: float, action: str = "") -> dict:
        posterior = self.beliefs.get(agent_id, np.full(3, 1.0 / 3.0))
        high = load >= 0.7 or action in {"CONSUME", "DISTRESS_SIGNAL"}
        likelihood = np.array(
            [_LIKELIHOOD[intent][0 if high else 1] for intent in INTENTS],
            dtype=float,
        )
        posterior = posterior * likelihood
        total = float(posterior.sum())
        if total <= 0.0:
            posterior = np.full(3, 1.0 / 3.0)
        else:
            posterior = posterior / total
        self.beliefs[agent_id] = posterior
        index = int(np.argmax(posterior))
        return {
            "agent_id": agent_id,
            "intent": INTENTS[index],
            "posterior": {name: float(posterior[i]) for i, name in enumerate(INTENTS)},
        }

    def social_act(self, own_anchor: str) -> str | None:
        if own_anchor == "CRITICAL_STRESS":
            return None
        distressed = False
        contending = False
        for posterior in self.beliefs.values():
            intent = INTENTS[int(np.argmax(posterior))]
            distressed = distressed or intent == "DISTRESS"
            contending = contending or intent == "CONTEND"
        if distressed:
            return "OFFER_CAPACITY"
        if contending:
            return "ISOLATE_PEER"
        return None
