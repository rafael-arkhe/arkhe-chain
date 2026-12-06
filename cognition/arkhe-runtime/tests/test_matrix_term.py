"""The matrix-term flag removes the classic utility and nothing else."""

from __future__ import annotations

import unittest

import numpy as np

from arkhe_runtime.hierarchy import HierarchicalPlanner


class MatrixTermTests(unittest.TestCase):
    def test_zeroing_subtracts_the_utility_from_each_scored_action(self):
        planner = HierarchicalPlanner()
        telemetry = {
            "cpu_usage": 95.0,
            "network_latency": 100.0,
            "active_connections": 10.0,
            "memory_usage": 20.0,
        }
        latent = np.array([1.0, 0.0])
        full = planner.plan("VIABILITY", "CRITICAL_STRESS", telemetry, latent, {}, 0.0)
        zeroed = planner.plan(
            "VIABILITY",
            "CRITICAL_STRESS",
            telemetry,
            latent,
            {},
            0.0,
            zero_matrix_term=True,
        )
        for left, right in zip(full["subgoals"][0]["candidates"], zeroed["subgoals"][0]["candidates"]):
            self.assertEqual(left["action"], right["action"])
            if left["value"] <= -1e5:
                self.assertEqual(right["value"], left["value"])
            else:
                self.assertAlmostEqual(left["value"] - right["value"], full["classic_utility"][left["action"]])


if __name__ == "__main__":
    unittest.main()
