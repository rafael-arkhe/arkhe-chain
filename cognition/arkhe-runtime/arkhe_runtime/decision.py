"""Short-horizon causal policy over memory-purge intensity.

This remains a reactive estimate of saturation. Long-horizon structure lives
in the hierarchical planner.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Mapping

import numpy as np


@dataclass(frozen=True)
class SaturationCalibration:
    """Configurable logistic saturation model and utility table."""

    cpu_weight: float = 0.05
    latency_weight: float = 0.02
    bias: float = -4.5
    temperature: float = 1.0
    utility_saturated: Mapping[str, float] = field(
        default_factory=lambda: {"AGRESSIVA": 80.0, "MODERADA": 40.0, "SUAVE": -100.0}
    )
    utility_stable: Mapping[str, float] = field(
        default_factory=lambda: {"AGRESSIVA": -20.0, "MODERADA": 50.0, "SUAVE": 100.0}
    )

    def __post_init__(self) -> None:
        if self.temperature <= 0.0 or not np.isfinite(self.temperature):
            raise ValueError("temperature must be finite and strictly positive")
        for name in ("cpu_weight", "latency_weight", "bias"):
            if not np.isfinite(getattr(self, name)):
                raise ValueError(f"{name} must be finite")


class CausalDecisionEngine:
    def __init__(self, calibration: SaturationCalibration | None = None):
        self.calibration = calibration or SaturationCalibration()
        self.purge_policies = tuple(self.calibration.utility_saturated.keys())

    def estimate_probabilities(self, cpu_load: float, network_latency: float) -> dict:
        cal = self.calibration
        logit = (
            cal.cpu_weight * float(cpu_load)
            + cal.latency_weight * float(network_latency)
            + cal.bias
        ) / cal.temperature
        clipped = float(np.clip(logit, -60.0, 60.0))
        prob_saturation = float(1.0 / (1.0 + np.exp(-clipped)))
        return {"Saturação": prob_saturation, "Estabilidade": 1.0 - prob_saturation}

    def calculate_utility(self, purge_policy: str, is_saturated: bool) -> float:
        table = self.calibration.utility_saturated if is_saturated else self.calibration.utility_stable
        return float(table[purge_policy])

    def calibrate(
        self,
        samples: Iterable[tuple[float, float, float]],
        *,
        lr: float = 0.05,
        epochs: int = 300,
        l2: float = 1e-4,
    ) -> SaturationCalibration:
        """Fit logistic saturation parameters from (cpu_load, network_latency, label) samples."""
        rows = list(samples)
        if not rows:
            raise ValueError("calibration requires at least one observation")
        features = np.array([[float(c) / 100.0, float(lat) / 500.0] for c, lat, _ in rows], dtype=float)
        labels = np.array([float(np.clip(y, 0.0, 1.0)) for _, _, y in rows], dtype=float)
        w = np.array(
            [self.calibration.cpu_weight * 100.0, self.calibration.latency_weight * 500.0],
            dtype=float,
        )
        b = float(self.calibration.bias)
        n = float(len(rows))
        for _ in range(max(1, int(epochs))):
            logits = np.clip(features @ w + b, -60.0, 60.0)
            preds = 1.0 / (1.0 + np.exp(-logits))
            diff = preds - labels
            grad_w = (features.T @ diff) / n + l2 * w
            grad_b = float(np.mean(diff))
            w -= lr * grad_w
            b -= lr * grad_b
        self.calibration = SaturationCalibration(
            cpu_weight=float(w[0] / 100.0),
            latency_weight=float(w[1] / 500.0),
            bias=float(b),
            temperature=self.calibration.temperature,
            utility_saturated=dict(self.calibration.utility_saturated),
            utility_stable=dict(self.calibration.utility_stable),
        )
        return self.calibration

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
