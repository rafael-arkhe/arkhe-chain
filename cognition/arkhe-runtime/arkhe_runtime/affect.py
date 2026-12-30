"""Valence and arousal.

Valence is a bounded scalar in [-1, 1], not a feeling. It reweights attention
toward cpu and latency when arousal is high, and it scales how much prediction
error is allowed to pull the planner.
"""

from __future__ import annotations

import math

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
        for field_name, raw_val in (
            ("prediction_error", prediction_error),
            ("ethics_penalty", ethics_penalty),
            ("goal_progress", goal_progress),
        ):
            if (
                isinstance(raw_val, (bool, np.bool_))
                or not isinstance(raw_val, (int, float, np.number))
                or not math.isfinite(float(raw_val))
            ):
                raise ValueError(f"{field_name} deve ser um número finito (não booleano)")
        pred_err = float(prediction_error)
        penalty = float(ethics_penalty)
        progress = float(goal_progress)
        stress = {"CRITICAL_STRESS": 1.0, "NOMINAL_ACTIVE": 0.15, "NOMINAL_IDLE": 0.0}.get(
            anchor, 0.3
        )
        raw = (0.6 * progress) - (0.8 * stress) - penalty
        raw += 0.15 * (0.25 - pred_err)
        self.valence = float(np.clip(0.75 * self.valence + 0.25 * np.tanh(raw), -1.0, 1.0))
        self.arousal = float(
            np.clip(0.6 * self.arousal + 0.4 * (0.7 * stress + 0.3 * pred_err), 0.0, 1.0)
        )
        self.curiosity = float(np.clip(pred_err, 0.0, 1.0))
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
