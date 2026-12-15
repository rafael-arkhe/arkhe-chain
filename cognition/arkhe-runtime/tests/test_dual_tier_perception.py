"""Testes da integração de snapshots fundidos e mapa estruturado de obstáculos no runtime Python."""

from __future__ import annotations

import unittest

from arkhe_runtime.embodiment import decode_obstacle_map, sensory_energy
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.perception import PerceptionCore

NOMINAL = {
    "cpu_usage": 35.0,
    "network_latency": 25.0,
    "active_connections": 150,
    "memory_usage": 45.0,
}


class DualTierPerceptionRuntimeTests(unittest.TestCase):
    def test_perception_core_attaches_monotonic_capture_timestamp(self):
        core = PerceptionCore()
        first = core.process_telemetry(NOMINAL)
        second = core.process_telemetry(NOMINAL)
        self.assertIn("capture_timestamp_ns", first)
        self.assertGreater(first["capture_timestamp_ns"], 0)
        self.assertGreaterEqual(second["capture_timestamp_ns"], first["capture_timestamp_ns"])

    def test_structured_obstacle_map_replaces_scalar_only_reduction(self):
        snapshot = {
            "proprioceptive": {
                "sequence": 42,
                "imu_timestamp_ns": 100_000_000,
                "capture_to_timestamp_ns": 1_200,
                "nearest_obstacle_distance_m": 1.2,
            },
            "vision": {
                "captured_at_ns": 99_500_000,
                "obstacle_count": 2,
                "obstacles": [
                    {
                        "class_id": 2,
                        "confidence": 0.92,
                        "distance_m": 1.2,
                        "bearing_rad": -0.15,
                        "width_m": 0.4,
                        "height_m": 0.9,
                    },
                    {
                        "class_id": 1,
                        "confidence": 0.80,
                        "distance_m": 3.5,
                        "bearing_rad": 0.25,
                        "width_m": 0.6,
                        "height_m": 1.7,
                    },
                ],
            },
            "vision_stale": False,
            "skew_rejected": False,
        }
        decoded = decode_obstacle_map({"vision_snapshot": snapshot["vision"]})
        self.assertIsNotNone(decoded)
        assert decoded is not None
        self.assertEqual(len(decoded.obstacles), 2)
        self.assertAlmostEqual(decoded.nearest_distance_m, 1.2, places=5)
        self.assertGreater(sensory_energy({"vision_snapshot": snapshot["vision"]}), 0.0)

        cycle = AgenticCognitiveCycle()
        report = cycle.step(NOMINAL, perception_snapshot=snapshot)
        self.assertEqual(report["obstacle_count"], 2)
        self.assertGreater(report["sensory_energy"], 0.0)

    def test_stale_vision_snapshot_does_not_inject_spurious_obstacle_energy(self):
        stale_vision = {
            "captured_at_ns": 10_000_000,
            "vision_stale": True,
            "obstacle_count": 1,
            "obstacles": [
                {"class_id": 2, "confidence": 0.95, "distance_m": 0.5, "bearing_rad": 0.0}
            ],
        }
        self.assertEqual(sensory_energy({"vision_snapshot": stale_vision}), 0.0)

    def test_ekf_rejects_non_finite_imu_accel_and_preserves_state(self):
        import math

        from arkhe_runtime.perception import ProprioceptiveEkfLoop, ProprioceptiveSample

        ekf = ProprioceptiveEkfLoop()
        nominal = ekf.step(
            ProprioceptiveSample(
                capture_timestamp_ns=1_000_000,
                imu_accel_mps2=0.5,
                encoder_position_rad=0.1,
                encoder_velocity_radps=0.0,
            )
        )
        self.assertTrue(math.isfinite(nominal.estimated_position_rad))

        for bad_accel in (float("nan"), float("inf"), float("-inf"), 500.0):
            ekf_bad = ProprioceptiveEkfLoop()
            ekf_zero = ProprioceptiveEkfLoop()
            frame_bad = ekf_bad.step(
                ProprioceptiveSample(
                    capture_timestamp_ns=2_000_000,
                    imu_accel_mps2=bad_accel,
                    encoder_position_rad=0.1,
                    encoder_velocity_radps=0.0,
                )
            )
            frame_zero = ekf_zero.step(
                ProprioceptiveSample(
                    capture_timestamp_ns=2_000_000,
                    imu_accel_mps2=0.0,
                    encoder_position_rad=0.1,
                    encoder_velocity_radps=0.0,
                )
            )
            self.assertEqual(frame_bad.estimated_position_rad, frame_zero.estimated_position_rad)
            self.assertEqual(frame_bad.estimated_velocity_radps, frame_zero.estimated_velocity_radps)
            self.assertTrue(math.isfinite(frame_bad.estimated_position_rad))
            self.assertTrue(math.isfinite(frame_bad.estimated_velocity_radps))
            self.assertTrue(math.isfinite(frame_bad.covariance))

    def test_delivered_frames_is_bounded_deque_and_vision_tier_is_lock_free(self):
        from collections import deque

        from arkhe_runtime.perception import (
            MAX_DELIVERED_FRAMES,
            AsyncVisionTier,
            DecoupledPerceptionPipeline,
            ProprioceptiveSample,
            VisionHint,
        )

        vision = AsyncVisionTier()
        self.assertFalse(hasattr(vision, "_lock"))
        hint = VisionHint(
            capture_timestamp_ns=10_000_000,
            obstacle_distance_m=1.8,
            confidence=0.92,
            camera_online=True,
        )
        vision.publish_hint(hint)
        online, snap = vision.snapshot_nonblocking()
        self.assertTrue(online)
        self.assertEqual(snap, hint)

        pipeline = DecoupledPerceptionPipeline(vision=vision)
        self.assertIsInstance(pipeline.delivered_frames, deque)
        self.assertEqual(pipeline.delivered_frames.maxlen, MAX_DELIVERED_FRAMES)
        for i in range(MAX_DELIVERED_FRAMES + 200):
            pipeline.tick_mcu(
                ProprioceptiveSample(
                    capture_timestamp_ns=(i + 1) * 1_000_000,
                    imu_accel_mps2=0.0,
                    encoder_position_rad=0.0,
                    encoder_velocity_radps=0.0,
                )
            )
        self.assertEqual(len(pipeline.delivered_frames), MAX_DELIVERED_FRAMES)


if __name__ == "__main__":
    unittest.main()
