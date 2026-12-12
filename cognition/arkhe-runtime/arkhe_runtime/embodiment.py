"""Corpo simulado, mapa estruturado de obstáculos e canais sensoriais auxiliares.

Ações alteram a próxima telemetria dentro de limites físicos. Quando o barramento
lock-free do `arkhe-perception` publica um snapshot estruturado de obstáculos
(estéreo + YOLOv8), `decode_obstacle_map` preserva distâncias, azimutes e
confianças em vez de reduzir tudo a um escalar simples.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import numpy as np


@dataclass(frozen=True)
class ObstacleSummary:
    class_id: int
    confidence: float
    distance_m: float
    bearing_rad: float
    width_m: float = 0.0
    height_m: float = 0.0


@dataclass(frozen=True)
class ObstacleMapSnapshot:
    obstacles: tuple[ObstacleSummary, ...]
    nearest_distance_m: float
    vision_stale: bool = False
    captured_at_ns: int = 0


def decode_obstacle_map(modalities: dict | None) -> ObstacleMapSnapshot | None:
    """Decodifica um mapa de obstáculos estruturado publicado pelo tier de visão."""
    if not modalities:
        return None
    raw_map = modalities.get("obstacle_map") or modalities.get("vision_snapshot")
    if not isinstance(raw_map, dict):
        return None
    raw_obstacles = raw_map.get("obstacles") or ()
    count = int(raw_map.get("obstacle_count", len(raw_obstacles)))
    parsed: list[ObstacleSummary] = []
    nearest = float("inf")
    for item in list(raw_obstacles)[:count]:
        if not isinstance(item, dict):
            continue
        dist = float(item.get("distance_m", float("inf")))
        if math.isfinite(dist) and dist < nearest:
            nearest = dist
        parsed.append(
            ObstacleSummary(
                class_id=int(item.get("class_id", 0)),
                confidence=float(item.get("confidence", 0.0)),
                distance_m=dist,
                bearing_rad=float(item.get("bearing_rad", 0.0)),
                width_m=float(item.get("width_m", 0.0)),
                height_m=float(item.get("height_m", 0.0)),
            )
        )
    return ObstacleMapSnapshot(
        obstacles=tuple(parsed),
        nearest_distance_m=nearest,
        vision_stale=bool(raw_map.get("vision_stale", False)),
        captured_at_ns=int(raw_map.get("captured_at_ns", 0)),
    )


def sensory_energy(modalities: dict | None) -> float:
    if not modalities:
        return 0.0
    obstacle_map = decode_obstacle_map(modalities)
    pieces = []
    if obstacle_map is not None and not obstacle_map.vision_stale and obstacle_map.obstacles:
        # Saliência ponderada por proximidade e confiança dos obstáculos estruturados.
        proximity = [
            obs.confidence / max(obs.distance_m, 0.25)
            for obs in obstacle_map.obstacles
            if math.isfinite(obs.distance_m)
        ]
        if proximity:
            pieces.append(float(np.mean(proximity)))
    for key, value in modalities.items():
        if key in ("obstacle_map", "vision_snapshot"):
            continue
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
