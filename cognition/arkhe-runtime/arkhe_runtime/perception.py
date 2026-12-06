"""Telemetry grounding.

The qualitative anchor is a threshold on the raw signals. It does not depend
on the latent. The fixed linear map in PerceptionCore is the legacy substrate;
the cycle encodes the four channels with a two-dimensional LifelongProjector.
Those weights move by gradient from the cycle reward and the next state.
"""

from __future__ import annotations

import numpy as np

ANCHORS = ("CRITICAL_STRESS", "NOMINAL_IDLE", "NOMINAL_ACTIVE")


def raw_vector(raw_telemetry: dict) -> np.ndarray:
    cpu = float(raw_telemetry.get("cpu_usage", 0.0)) / 100.0
    latency = float(raw_telemetry.get("network_latency", 0.0)) / 500.0
    connections = float(raw_telemetry.get("active_connections", 0.0)) / 1000.0
    memory = float(raw_telemetry.get("memory_usage", 0.0)) / 100.0
    return np.array([cpu, latency, connections, memory], dtype=float)


def cognitive_anchor(raw_telemetry: dict) -> str:
    cpu = float(raw_telemetry.get("cpu_usage", 0.0)) / 100.0
    latency = float(raw_telemetry.get("network_latency", 0.0)) / 500.0
    if cpu > 0.85 or latency > 0.8:
        return "CRITICAL_STRESS"
    if cpu < 0.15 and latency < 0.1:
        return "NOMINAL_IDLE"
    return "NOMINAL_ACTIVE"


def l2_normalize(vector: np.ndarray) -> np.ndarray:
    norm = float(np.linalg.norm(vector))
    if norm > 0.0:
        return vector / norm
    return vector


class PerceptionCore:
    """Fixed-seed projection used as the initialization of the lifelong encoder."""

    def __init__(self, state_dim: int = 4):
        self.state_dim = state_dim
        self.projection_matrix = np.random.RandomState(42).uniform(
            -0.5, 0.5, (4, state_dim)
        )

    def process_telemetry(self, raw_telemetry: dict) -> dict:
        latent = l2_normalize(raw_vector(raw_telemetry) @ self.projection_matrix)
        return {
            "raw_metrics": {
                "cpu_usage": raw_telemetry.get("cpu_usage", 0.0),
                "network_latency": raw_telemetry.get("network_latency", 0.0),
                "active_connections": raw_telemetry.get("active_connections", 0.0),
                "memory_usage": raw_telemetry.get("memory_usage", 0.0),
            },
            "latent_state_vector": latent,
            "cognitive_anchor": cognitive_anchor(raw_telemetry),
        }
