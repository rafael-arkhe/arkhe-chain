"""Valence and arousal.

Valence is a bounded scalar in [-1, 1], not a feeling. It reweights attention
toward cpu and latency when arousal is high, and it scales how much prediction
error is allowed to pull the planner.
"""

from __future__ import annotations

import numpy as np


class AffectiveController:
    def __init__(self):
        self.valence = 0.0
        self.arousal = 0.0
        self.curiosity = 0.0

    def update(
        self,
        anchor: str,
        prediction_error: float,
        ethics_penalty: float,
        goal_progress: float,
    ) -> dict:
        stress = {"CRITICAL_STRESS": 1.0, "NOMINAL_ACTIVE": 0.15, "NOMINAL_IDLE": 0.0}.get(
            anchor, 0.3
        )
        raw = (0.6 * goal_progress) - (0.8 * stress) - ethics_penalty
        raw += 0.15 * (0.25 - prediction_error)
        self.valence = float(np.clip(0.75 * self.valence + 0.25 * np.tanh(raw), -1.0, 1.0))
        self.arousal = float(
            np.clip(0.6 * self.arousal + 0.4 * (0.7 * stress + 0.3 * prediction_error), 0.0, 1.0)
        )
        self.curiosity = float(np.clip(prediction_error, 0.0, 1.0))
        if self.arousal > 0.45:
            attention = np.array([0.4, 0.4, 0.1, 0.1])
        else:
            attention = np.array([0.25, 0.25, 0.25, 0.25])
        return {
            "valence": self.valence,
            "arousal": self.arousal,
            "curiosity": self.curiosity,
            "attention": attention.tolist(),
        }
