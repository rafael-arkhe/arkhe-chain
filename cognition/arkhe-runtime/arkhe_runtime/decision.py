"""Short-horizon causal policy over memory-purge intensity.

This remains a reactive estimate of saturation. Long-horizon structure lives
in the hierarchical planner.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from arkhe_runtime.experiment_contract import strict_json_loads

DEFAULT_SATURATION_WEIGHTS: dict[str, float] = {
    "cpu_weight": 0.05,
    "latency_weight": 0.02,
    "bias": -4.5,
}

DEFAULT_UTILITY_TABLE: dict[str, dict[str, float]] = {
    "saturated": {"AGRESSIVA": 80.0, "MODERADA": 40.0, "SUAVE": -100.0},
    "stable": {"AGRESSIVA": -20.0, "MODERADA": 50.0, "SUAVE": 100.0},
}

ALLOWED_SATURATION_CONFIG_KEYS: frozenset[str] = frozenset(
    {"cpu_weight", "latency_weight", "bias", "temperature", "utilities"}
)
ALLOWED_UTILITY_BUCKETS: frozenset[str] = frozenset({"saturated", "stable"})
ALLOWED_PURGE_POLICIES: frozenset[str] = frozenset({"SUAVE", "MODERADA", "AGRESSIVA"})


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
        calibration: SaturationCalibration | None = None,
    ):
        self.purge_policies = ("SUAVE", "MODERADA", "AGRESSIVA")
        base = calibration if calibration is not None else SaturationCalibration()
        resolved = self._load_config(config=config, config_path=config_path)
        self.cpu_weight = float(resolved.get("cpu_weight", base.cpu_weight))
        self.latency_weight = float(resolved.get("latency_weight", base.latency_weight))
        self.bias = float(resolved.get("bias", base.bias))
        self.temperature = float(resolved.get("temperature", base.temperature))
        if self.temperature <= 0.0 or not np.isfinite(self.temperature):
            raise ValueError("temperature must be finite and strictly positive")
        for name in ("cpu_weight", "latency_weight", "bias"):
            if not np.isfinite(getattr(self, name)):
                raise ValueError(f"{name} must be finite")

        raw_utilities = resolved.get("utilities", {})
        self.utility_table = {
            "saturated": {
                k: float(raw_utilities.get("saturated", {}).get(k, v))
                for k, v in base.utility_saturated.items()
            },
            "stable": {
                k: float(raw_utilities.get("stable", {}).get(k, v))
                for k, v in base.utility_stable.items()
            },
        }

    @classmethod
    def from_config(cls, path: str | Path) -> CausalDecisionEngine:
        return cls(config_path=path)

    @staticmethod
    def _validate_config_mapping(raw: Mapping[str, Any]) -> dict[str, Any]:
        unknown_keys = sorted(set(raw.keys()) - ALLOWED_SATURATION_CONFIG_KEYS)
        if unknown_keys:
            raise ValueError(
                f"chaves desconhecidas na configuração de saturação (F0.1): {unknown_keys}"
            )
        validated: dict[str, Any] = {}
        for scalar_key in ("cpu_weight", "latency_weight", "bias", "temperature"):
            if scalar_key in raw:
                val = raw[scalar_key]
                if isinstance(val, bool) or not isinstance(val, (int, float)):
                    raise ValueError(
                        f"campo '{scalar_key}' deve ser numérico finito, obtido {type(val).__name__}"
                    )
                fval = float(val)
                if not np.isfinite(fval):
                    raise ValueError(f"{scalar_key} must be finite")
                validated[scalar_key] = fval
        if "utilities" in raw:
            raw_utilities = raw["utilities"]
            if not isinstance(raw_utilities, Mapping):
                raise ValueError("campo 'utilities' deve ser um objeto JSON")
            unknown_buckets = sorted(set(raw_utilities.keys()) - ALLOWED_UTILITY_BUCKETS)
            if unknown_buckets:
                raise ValueError(
                    f"subchaves desconhecidas em 'utilities' (F0.1): {unknown_buckets}"
                )
            validated_utilities: dict[str, dict[str, float]] = {}
            for bucket, entries in raw_utilities.items():
                if not isinstance(entries, Mapping):
                    raise ValueError(f"bucket 'utilities.{bucket}' deve ser um objeto JSON")
                unknown_policies = sorted(set(entries.keys()) - ALLOWED_PURGE_POLICIES)
                if unknown_policies:
                    raise ValueError(
                        f"políticas desconhecidas em 'utilities.{bucket}' (F0.1): {unknown_policies}"
                    )
                validated_bucket: dict[str, float] = {}
                for policy, util_val in entries.items():
                    if isinstance(util_val, bool) or not isinstance(util_val, (int, float)):
                        raise ValueError(
                            f"utilidade 'utilities.{bucket}.{policy}' deve ser numérica finita"
                        )
                    futil = float(util_val)
                    if not np.isfinite(futil):
                        raise ValueError(
                            f"utilidade 'utilities.{bucket}.{policy}' deve ser finita"
                        )
                    validated_bucket[policy] = futil
                validated_utilities[bucket] = validated_bucket
            validated["utilities"] = validated_utilities
        return validated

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
            raw = strict_json_loads(Path(effective_path).read_text(encoding="utf-8"))
            if not isinstance(raw, Mapping):
                raise ValueError("configuração de saturação deve ser um objeto JSON (F0.1)")
            merged.update(CausalDecisionEngine._validate_config_mapping(raw))
        if config is not None:
            merged.update(CausalDecisionEngine._validate_config_mapping(config))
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
        samples: Sequence[Mapping[str, Any] | tuple[float, float, float | bool | int]],
        *,
        lr: float = 0.05,
        epochs: int = 300,
    ) -> dict[str, float]:
        """Calibrate logistic saturation weights from labeled telemetry samples.

        Each sample may be a mapping providing `cpu_usage`, `network_latency`,
        and `saturated` (bool/0/1), or a 3-tuple `(cpu_usage, network_latency, label)`.
        """
        rows = list(samples)
        if not rows:
            raise ValueError("calibration requires at least one telemetry sample")
        cpus: list[float] = []
        latencies: list[float] = []
        target_vals: list[float] = []
        for item in rows:
            if isinstance(item, Mapping):
                cpus.append(float(item["cpu_usage"]))
                latencies.append(float(item["network_latency"]))
                raw_label = item["saturated"]
                if isinstance(raw_label, bool):
                    target_vals.append(1.0 if raw_label else 0.0)
                else:
                    target_vals.append(float(np.clip(float(raw_label), 0.0, 1.0)))
            elif isinstance(item, (tuple, list)) and len(item) == 3:
                c, lat, label = item
                cpus.append(float(c))
                latencies.append(float(lat))
                if isinstance(label, bool):
                    target_vals.append(1.0 if label else 0.0)
                else:
                    target_vals.append(float(np.clip(float(label), 0.0, 1.0)))
            else:
                raise ValueError(
                    "each calibration sample must be a mapping or a 3-tuple (cpu, latency, label)"
                )

        cpu = np.array(cpus, dtype=float)
        latency = np.array(latencies, dtype=float)
        targets = np.array(target_vals, dtype=float)

        # Normalize features during gradient descent for numerical stability.
        cpu_scaled = cpu / 100.0
        latency_scaled = latency / 500.0
        w_cpu = self.cpu_weight * 100.0
        w_lat = self.latency_weight * 500.0
        b = self.bias

        n = float(len(rows))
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
        if self.temperature <= 0.0 or not np.isfinite(self.temperature):
            raise ValueError("temperature must be finite and strictly positive")
        raw_logit = (
            self.cpu_weight * float(cpu_load)
            + self.latency_weight * float(network_latency)
            + self.bias
        ) / self.temperature
        logit = float(np.clip(raw_logit, -40.0, 40.0))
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
