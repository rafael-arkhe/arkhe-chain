"""Connections channel against the action, with the baseline state held fixed."""

from __future__ import annotations

import unittest

from arkhe_runtime.coupling import measure_connection_actions
from arkhe_runtime.orchestrator import AgenticCognitiveCycle


class ConnectionCouplingTests(unittest.TestCase):
    def test_decide_matches_the_action_step_commits(self):
        cycle = AgenticCognitiveCycle()
        telemetry = {
            "cpu_usage": 35.0,
            "network_latency": 25.0,
            "active_connections": 150.0,
            "memory_usage": 45.0,
        }
        for _ in range(6):
            preview = cycle.decide(telemetry, mutate=False)
            report = cycle.step(telemetry)
            self.assertEqual(preview["action"], report["plan"]["selected_action"])
            telemetry = report["predicted_next_telemetry"]

    def test_connections_move_the_critical_action_and_not_saturation(self):
        result = measure_connection_actions()
        self.assertEqual(result["scored_steps"], 312)
        self.assertEqual(result["saturation_mismatches"], 0)
        self.assertEqual(result["removal_flips"], 46)
        self.assertEqual(result["oracle_flips"], 51)
        self.assertEqual(result["by_anchor"]["NOMINAL_ACTIVE"]["removal"], 0)
        self.assertEqual(result["by_anchor"]["NOMINAL_ACTIVE"]["oracle"], 1)
        self.assertEqual(result["by_anchor"]["CRITICAL_STRESS"]["removal"], 31)
        self.assertEqual(result["by_anchor"]["CRITICAL_STRESS"]["removal_intensity"], 29)
        self.assertEqual(result["critical_rank_flips"], 31)
        self.assertEqual(result["critical_veto_flips"], 0)
        self.assertEqual(
            result["critical_removal_pairs"],
            {
                "SCALE_UP_RESOURCES->TRIGGER_AGRESSIVE_PURGE": 11,
                "SHED_LIGHT_LOAD->SCALE_UP_RESOURCES": 1,
                "SHED_LIGHT_LOAD->TRIGGER_AGRESSIVE_PURGE": 6,
                "TRIGGER_AGRESSIVE_PURGE->SCALE_UP_RESOURCES": 10,
                "TRIGGER_AGRESSIVE_PURGE->SHED_LIGHT_LOAD": 3,
            },
        )
        self.assertEqual(result["late_steps"], 180)
        self.assertEqual(result["late_removal_flips"], 24)
        self.assertAlmostEqual(result["readout_r2"], 0.2424253579770772, places=6)
        self.assertLess(
            abs(result["mean_abs_intensity_oracle"] - result["mean_abs_intensity_removal"]),
            0.01,
        )


if __name__ == "__main__":
    unittest.main()
