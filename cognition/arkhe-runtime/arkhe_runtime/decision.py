"""Short-horizon causal policy over memory-purge intensity.

This remains a reactive estimate of saturation. Long-horizon structure lives
in the hierarchical planner.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

DEFAULT_SATURATION_WEIGHTS: dict[str, float] = {
    "cpu_weight": 0.05,
    "latency_weight": 0.02,
    "bias": -4.5,
}

DEFAULT_UTILITY_TABLE: dict[str, dict[str, float]] = {
    "saturated": {"AGRESSIVA": 80.0, "MODERADA": 40.0, "SUAVE": -100.0},
    "stable": {"AGRESSIVA": -20.0, "MODERADA": 50.0, "SUAVE": 100.0},
}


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
    def __init__(
        self,
        config: Mapping[str, Any] | None = None,
        *,
        config_path: str | Path | None = None,
    ):
        self.purge_policies = ("SUAVE", "MODERADA", "AGRESSIVA")
        resolved = self._load_config(config=config, config_path=config_path)
        self.cpu_weight = float(
            resolved.get("cpu_weight", DEFAULT_SATURATION_WEIGHTS["cpu_weight"])
        )
        self.latency_weight = float(
            resolved.get("latency_weight", DEFAULT_SATURATION_WEIGHTS["latency_weight"])
        )
        self.bias = float(resolved.get("bias", DEFAULT_SATURATION_WEIGHTS["bias"]))

        raw_utilities = resolved.get("utilities", {})
        self.utility_table = {
            "saturated": {
                k: float(raw_utilities.get("saturated", {}).get(k, v))
                for k, v in DEFAULT_UTILITY_TABLE["saturated"].items()
            },
            "stable": {
                k: float(raw_utilities.get("stable", {}).get(k, v))
                for k, v in DEFAULT_UTILITY_TABLE["stable"].items()
            },
        }

    @classmethod
    def from_config(cls, path: str | Path) -> CausalDecisionEngine:
        return cls(config_path=path)

    @staticmethod
    def _load_config(
        *,
        config: Mapping[str, Any] | None,
        config_path: str | Path | None,
    ) -> dict[str, Any]:
        merged: dict[str, Any] = {}
        env_path = os.environ.get("ARKHE_SATURATION_CONFIG")
        effective_path = config_path if config_path is not None else env_path
        if effective_path:
            raw = json.loads(Path(effective_path).read_text(encoding="utf-8"))
            if isinstance(raw, Mapping):
                merged.update(raw)
        if config is not None:
            merged.update(dict(config))
        return merged

    @property
    def weights(self) -> dict[str, float]:
        return {
            "cpu_weight": self.cpu_weight,
            "latency_weight": self.latency_weight,
            "bias": self.bias,
        }

    def calibrate(
        self,
        samples: Sequence[Mapping[str, Any]],
        *,
        lr: float = 0.05,
        epochs: int = 300,
    ) -> dict[str, float]:
        """Calibrate logistic saturation weights from labeled telemetry samples.

        Each sample provides `cpu_usage`, `network_latency`, and `saturated` (bool/0/1).
        """
        if not samples:
            raise ValueError("calibration requires at least one telemetry sample")
        cpu = np.array([float(item["cpu_usage"]) for item in samples], dtype=float)
        latency = np.array([float(item["network_latency"]) for item in samples], dtype=float)
        targets = np.array([1.0 if item["saturated"] else 0.0 for item in samples], dtype=float)

        # Normalize features during gradient descent for numerical stability.
        cpu_scaled = cpu / 100.0
        latency_scaled = latency / 500.0
        w_cpu = self.cpu_weight * 100.0
        w_lat = self.latency_weight * 500.0
        b = self.bias

        n = float(len(samples))
        for _ in range(max(1, int(epochs))):
            logits = np.clip(w_cpu * cpu_scaled + w_lat * latency_scaled + b, -40.0, 40.0)
            preds = 1.0 / (1.0 + np.exp(-logits))
            diff = preds - targets
            w_cpu -= lr * float(np.dot(diff, cpu_scaled) / n)
            w_lat -= lr * float(np.dot(diff, latency_scaled) / n)
            b -= lr * float(np.sum(diff) / n)

        self.cpu_weight = float(w_cpu / 100.0)
        self.latency_weight = float(w_lat / 500.0)
        self.bias = float(b)
        return self.weights

    def estimate_probabilities(self, cpu_load: float, network_latency: float) -> dict:
        logit = float(
            np.clip(
                self.cpu_weight * float(cpu_load)
                + self.latency_weight * float(network_latency)
                + self.bias,
                -40.0,
                40.0,
            )
        )
        prob_saturation = float(1.0 / (1.0 + np.exp(-logit)))
        return {"Saturação": prob_saturation, "Estabilidade": 1.0 - prob_saturation}

    def calculate_utility(self, purge_policy: str, is_saturated: bool) -> float:
        bucket = "saturated" if is_saturated else "stable"
        return self.utility_table[bucket][purge_policy]

    def evaluate_decisions(self, cpu_load: float, network_latency: float):
        probs = self.estimate_probabilities(cpu_load, network_latency)
        p_sat = probs["Saturação"]
        p_est = probs["Estabilidade"]
        meu = {}
        for policy in self.purge_policies:
            meu[policy] = p_sat * self.calculate_utility(
                policy, True
            ) + p_est * self.calculate_utility(policy, False)
        best = max(meu, key=meu.get)
        return meu, best, probs
