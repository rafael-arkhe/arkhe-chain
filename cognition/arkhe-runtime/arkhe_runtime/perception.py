"""Telemetry grounding.

The qualitative anchor is a threshold on the raw signals. It does not depend
on the latent. The fixed linear map in PerceptionCore is the legacy substrate;
the cycle encodes the four channels with a two-dimensional LifelongProjector.
Those weights move by gradient from the cycle reward and the next state.
"""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

from arkhe_runtime.experiment_contract import DEFAULT_HUMANOID_ENVELOPE_PREREG

try:
    import numpy as np
except ImportError:  # pragma: no cover - stdlib fallback for lightweight CI runners
    np = None  # type: ignore[assignment]

ANCHORS = ("CRITICAL_STRESS", "NOMINAL_IDLE", "NOMINAL_ACTIVE")
CONTROL_LOOP_BUDGET_US = DEFAULT_HUMANOID_ENVELOPE_PREREG.control_loop_max_us
MAX_IMU_ACCEL_MPS2 = 200.0
MAX_DELIVERED_FRAMES = 1024


@dataclass(frozen=True)
class ProprioceptiveSample:
    """Single 1 kHz IMU + joint encoder measurement with monotonic timestamp."""

    capture_timestamp_ns: int
    imu_accel_mps2: float
    encoder_position_rad: float
    encoder_velocity_radps: float


@dataclass(frozen=True)
class VisionHint:
    """Asynchronous vision output decoupled from the 1 kHz control loop."""

    capture_timestamp_ns: int
    obstacle_distance_m: float
    confidence: float
    camera_online: bool = True


@dataclass(frozen=True)
class McuProprioceptiveFrame:
    """Proprioceptive EKF state delivered continuously to the central MCU."""

    cycle_index: int
    capture_timestamp_ns: int
    estimated_position_rad: float
    estimated_velocity_radps: float
    covariance: float
    cycle_latency_us: float
    vision_online: bool
    latest_vision_hint: VisionHint | None


class ProprioceptiveEkfLoop:
    """1 kHz proprioceptive EKF isolated from the vision tier (PC-3, PC-6)."""

    def __init__(
        self,
        dt_s: float = 0.001,
        process_noise: float = 1e-4,
        measurement_noise: float = 5e-4,
    ):
        self.dt_s = float(dt_s)
        self.process_noise = float(process_noise)
        self.measurement_noise = float(measurement_noise)
        self.position_rad = 0.0
        self.velocity_radps = 0.0
        self.covariance = 1e-2
        self.cycle_index = 0

    def step(
        self,
        sample: ProprioceptiveSample,
        vision_hint: VisionHint | None = None,
        vision_online: bool = False,
    ) -> McuProprioceptiveFrame:
        start_ns = time.perf_counter_ns()
        # Guarda fail-closed contra NaN/±∞ ou aceleração fora de faixa física antes da predição (PC-4).
        if (
            math.isfinite(sample.imu_accel_mps2)
            and abs(sample.imu_accel_mps2) <= MAX_IMU_ACCEL_MPS2
        ):
            # Predict step using validated IMU acceleration
            pred_pos = (
                self.position_rad
                + self.velocity_radps * self.dt_s
                + 0.5 * sample.imu_accel_mps2 * (self.dt_s**2)
            )
            pred_vel = self.velocity_radps + sample.imu_accel_mps2 * self.dt_s
            pred_cov = self.covariance + self.process_noise

            # Update step using encoder measurement (finite guard)
            if math.isfinite(sample.encoder_position_rad) and math.isfinite(
                sample.encoder_velocity_radps
            ):
                gain = pred_cov / (pred_cov + self.measurement_noise)
                next_pos = pred_pos + gain * (sample.encoder_position_rad - pred_pos)
                next_vel = pred_vel + gain * (sample.encoder_velocity_radps - pred_vel)
                next_cov = (1.0 - gain) * pred_cov
            else:
                next_pos = pred_pos
                next_vel = pred_vel
                next_cov = pred_cov

            if math.isfinite(next_pos) and math.isfinite(next_vel) and math.isfinite(next_cov):
                self.position_rad = next_pos
                self.velocity_radps = next_vel
                self.covariance = next_cov

        self.cycle_index += 1
        elapsed_us = (time.perf_counter_ns() - start_ns) / 1000.0
        return McuProprioceptiveFrame(
            cycle_index=self.cycle_index,
            capture_timestamp_ns=sample.capture_timestamp_ns,
            estimated_position_rad=self.position_rad,
            estimated_velocity_radps=self.velocity_radps,
            covariance=self.covariance,
            cycle_latency_us=elapsed_us,
            vision_online=vision_online,
            latest_vision_hint=vision_hint if vision_online else None,
        )


class AsyncVisionTier:
    """Asynchronous vision tier (14-35 ms) that never blocks the 1 kHz EKF loop."""

    def __init__(self) -> None:
        self._snapshot: tuple[bool, VisionHint | None] = (False, None)
        self._worker: threading.Thread | None = None

    def publish_hint(self, hint: VisionHint) -> None:
        self._snapshot = (bool(hint.camera_online), hint)

    def mark_offline(self) -> None:
        self._snapshot = (False, None)

    def start_async_capture(self, provider: Callable[[], VisionHint | None]) -> threading.Thread:
        """Run a potentially slow or failing camera provider on a background thread."""

        def _runner() -> None:
            try:
                hint = provider()
                if hint is None or not hint.camera_online:
                    self.mark_offline()
                else:
                    self.publish_hint(hint)
            except Exception:
                self.mark_offline()

        thread = threading.Thread(target=_runner, daemon=True)
        self._worker = thread
        thread.start()
        return thread

    def snapshot_nonblocking(self) -> tuple[bool, VisionHint | None]:
        """Leitura atômica lock-free de tupla imutável para não bloquear o loop EKF de 1 kHz."""
        return self._snapshot


class DecoupledPerceptionPipeline:
    """Combines 1 kHz proprioceptive EKF with an isolated async vision tier (PC-3, PC-6)."""

    def __init__(
        self,
        ekf: ProprioceptiveEkfLoop | None = None,
        vision: AsyncVisionTier | None = None,
    ) -> None:
        self.ekf = ekf or ProprioceptiveEkfLoop()
        self.vision = vision or AsyncVisionTier()
        self.delivered_frames: deque[McuProprioceptiveFrame] = deque(maxlen=MAX_DELIVERED_FRAMES)

    def tick_mcu(self, sample: ProprioceptiveSample) -> McuProprioceptiveFrame:
        online, hint = self.vision.snapshot_nonblocking()
        frame = self.ekf.step(sample, vision_hint=hint, vision_online=online)
        self.delivered_frames.append(frame)
        return frame


def _require_finite_float(value: object, field_name: str) -> float:
    if isinstance(value, bool) or (np is not None and isinstance(value, np.bool_)):
        raise ValueError(f"{field_name} must be a finite number, not bool")
    if not isinstance(value, (int, float)) and not (
        np is not None and isinstance(value, np.number)
    ):
        raise ValueError(f"{field_name} must be a finite number, got {type(value).__name__}")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"{field_name} must be finite")
    return fval


def raw_vector(raw_telemetry: dict) -> np.ndarray:
    cpu = _require_finite_float(raw_telemetry.get("cpu_usage", 0.0), "cpu_usage") / 100.0
    latency = (
        _require_finite_float(raw_telemetry.get("network_latency", 0.0), "network_latency") / 500.0
    )
    connections = (
        _require_finite_float(raw_telemetry.get("active_connections", 0.0), "active_connections")
        / 1000.0
    )
    memory = _require_finite_float(raw_telemetry.get("memory_usage", 0.0), "memory_usage") / 100.0
    return np.array([cpu, latency, connections, memory], dtype=float)


def cognitive_anchor(raw_telemetry: dict) -> str:
    cpu = _require_finite_float(raw_telemetry.get("cpu_usage", 0.0), "cpu_usage") / 100.0
    latency = (
        _require_finite_float(raw_telemetry.get("network_latency", 0.0), "network_latency") / 500.0
    )
    if cpu > 0.85 or latency > 0.8:
        return "CRITICAL_STRESS"
    if cpu < 0.15 and latency < 0.1:
        return "NOMINAL_IDLE"
    return "NOMINAL_ACTIVE"


def l2_normalize(vector: np.ndarray) -> np.ndarray:
    if not isinstance(vector, np.ndarray):
        obj = np.asarray(vector, dtype=object)
        if any(isinstance(x, (bool, np.bool_)) for x in obj.flat):
            raise ValueError("vector must contain finite numbers, not bool")
    raw = np.asarray(vector)
    if raw.dtype == np.bool_:
        raise ValueError("vector must contain finite numbers, not bool")
    arr = np.asarray(raw, dtype=float)
    if not np.all(np.isfinite(arr)):
        raise ValueError("vector must contain only finite values")
    norm = float(np.linalg.norm(arr))
    if not math.isfinite(norm):
        raise ValueError("vector norm must be finite")
    if norm > 0.0:
        return arr / norm
    return arr


class PerceptionCore:
    """Fixed-seed projection used as the initialization of the lifelong encoder."""

    def __init__(self, state_dim: int = 4):
        self.state_dim = state_dim
        self.projection_matrix = np.random.RandomState(42).uniform(-0.5, 0.5, (4, state_dim))

    def process_telemetry(self, raw_telemetry: dict) -> dict:
        capture_timestamp_ns = int(raw_telemetry.get("capture_timestamp_ns", time.monotonic_ns()))
        latent = l2_normalize(raw_vector(raw_telemetry) @ self.projection_matrix)
        return {
            "capture_timestamp_ns": capture_timestamp_ns,
            "raw_metrics": {
                "cpu_usage": raw_telemetry.get("cpu_usage", 0.0),
                "network_latency": raw_telemetry.get("network_latency", 0.0),
                "active_connections": raw_telemetry.get("active_connections", 0.0),
                "memory_usage": raw_telemetry.get("memory_usage", 0.0),
            },
            "latent_state_vector": latent,
            "cognitive_anchor": cognitive_anchor(raw_telemetry),
        }

    def process_fused_snapshot(self, snapshot: dict) -> dict:
        """Consome um snapshot fundido imutável publicado pelo núcleo Rust `arkhe-perception`."""
        prop = snapshot.get("proprioceptive", {})
        vision = snapshot.get("vision") or {}
        obstacles = list(vision.get("obstacles", []))[: int(vision.get("obstacle_count", 0))]
        return {
            "imu_timestamp_ns": int(prop.get("imu_timestamp_ns", 0)),
            "capture_to_timestamp_ns": int(prop.get("capture_to_timestamp_ns", 0)),
            "vision_stale": bool(snapshot.get("vision_stale", True)),
            "skew_rejected": bool(snapshot.get("skew_rejected", False)),
            "obstacle_count": len(obstacles),
            "nearest_obstacle_distance_m": prop.get("nearest_obstacle_distance_m"),
            "obstacles": obstacles,
        }
