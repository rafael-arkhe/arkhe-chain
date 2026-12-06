"""Simulated body and optional extra sensory channels.

Actions change the next telemetry inside physical clamps. Extra modalities
(vision, audio, touch) contribute a scalar energy. They are not decoded as
objects; they only ground novelty in the sensorimotor loop.
"""

from __future__ import annotations

import numpy as np


def sensory_energy(modalities: dict | None) -> float:
    if not modalities:
        return 0.0
    pieces = []
    for value in modalities.values():
        array = np.asarray(value, dtype=float).ravel()
        if array.size:
            pieces.append(float(np.mean(np.abs(array))))
    if not pieces:
        return 0.0
    return float(np.mean(pieces))


class SimulatedBody:
    def apply(self, telemetry: dict, action: str) -> dict:
        cpu = float(telemetry.get("cpu_usage", 0.0))
        latency = float(telemetry.get("network_latency", 0.0))
        connections = float(telemetry.get("active_connections", 0.0))
        memory = float(telemetry.get("memory_usage", 0.0))
        if action == "TRIGGER_AGRESSIVE_PURGE":
            memory *= 0.55
            cpu *= 0.90
        elif action == "SCALE_UP_RESOURCES":
            cpu *= 0.65
            latency *= 0.75
        elif action == "SHED_LIGHT_LOAD":
            connections *= 0.50
            latency *= 0.70
            cpu *= 0.80
        elif action == "OPTIMIZE_CONGESTION":
            latency *= 0.85
            connections *= 0.90
        next_state = {
            "cpu_usage": float(np.clip(cpu, 0.0, 100.0)),
            "network_latency": float(np.clip(latency, 0.0, 500.0)),
            "active_connections": float(np.clip(connections, 0.0, 1000.0)),
            "memory_usage": float(np.clip(memory, 0.0, 100.0)),
        }
        return next_state
