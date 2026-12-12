"""Adaptador Python para consumo não bloqueante de snapshots fundidos do `arkhe-perception`."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any


@dataclass(frozen=True)
class ObstacleDetection:
    class_id: int
    confidence: float
    distance_m: float
    bearing_rad: float
    width_m: float
    height_m: float


@dataclass(frozen=True)
class FusedPerceptionSnapshot:
    sequence: int
    imu_timestamp_ns: int
    capture_to_timestamp_ns: int
    roll_rad: float
    pitch_rad: float
    yaw_rad: float
    vision_stale: bool
    skew_rejected: bool
    nearest_obstacle_distance_m: float
    obstacles: tuple[ObstacleDetection, ...] = field(default_factory=tuple)

    @classmethod
    def from_bridge_json(cls, raw_json: str | bytes) -> "FusedPerceptionSnapshot":
        payload: dict[str, Any] = json.loads(raw_json)
        prop = payload["proprioceptive"]
        vision = payload.get("vision") or {}
        raw_obstacles = vision.get("obstacles", [])[: int(vision.get("obstacle_count", 0))]
        obstacles = tuple(
            ObstacleDetection(
                class_id=int(item["class_id"]),
                confidence=float(item["confidence"]),
                distance_m=float(item["distance_m"]),
                bearing_rad=float(item["bearing_rad"]),
                width_m=float(item["width_m"]),
                height_m=float(item["height_m"]),
            )
            for item in raw_obstacles
        )
        nearest = prop.get("nearest_obstacle_distance_m")
        nearest_f = float("inf") if nearest is None else float(nearest)
        return cls(
            sequence=int(prop["sequence"]),
            imu_timestamp_ns=int(prop["imu_timestamp_ns"]),
            capture_to_timestamp_ns=int(prop["capture_to_timestamp_ns"]),
            roll_rad=float(prop["roll_rad"]),
            pitch_rad=float(prop["pitch_rad"]),
            yaw_rad=float(prop["yaw_rad"]),
            vision_stale=bool(payload.get("vision_stale", False)),
            skew_rejected=bool(payload.get("skew_rejected", False)),
            nearest_obstacle_distance_m=nearest_f,
            obstacles=obstacles,
        )
