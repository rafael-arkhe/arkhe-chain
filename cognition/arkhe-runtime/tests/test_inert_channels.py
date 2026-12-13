"""Connections and memory do not enter saturation or the relief reward.

The action can still depend on those channels through the latent.
This test only checks the oracle path used by route B.
"""

from __future__ import annotations

import unittest

from arkhe_runtime.decision import CausalDecisionEngine
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.ethics import EthicsModule
from arkhe_runtime.planning import LEGAL_ACTIONS


class InertChannelTests(unittest.TestCase):
    def test_saturation_and_relief_ignore_connections_and_memory(self):
        causal = CausalDecisionEngine()
        body = SimulatedBody()
        ethics = EthicsModule()
        cpu = 90.0
        latency = 120.0
        reference = None
        for connections in (0.0, 10.0, 1000.0):
            for memory in (0.0, 40.0, 100.0):
                telemetry = {
                    "cpu_usage": cpu,
                    "network_latency": latency,
                    "active_connections": connections,
                    "memory_usage": memory,
                }
                saturation = causal.estimate_probabilities(cpu, latency)["Saturação"]
                relief = {}
                for action in LEGAL_ACTIONS["CRITICAL_STRESS"]:
                    if ethics.evaluate(action, "CRITICAL_STRESS", saturation)["verdict"] == "VETO":
                        continue
                    nxt = body.apply(telemetry, action)
                    nxt_sat = causal.estimate_probabilities(
                        nxt["cpu_usage"], nxt["network_latency"]
                    )["Saturação"]
                    relief[action] = saturation - nxt_sat
                if reference is None:
                    reference = (saturation, relief)
                else:
                    self.assertEqual(reference[0], saturation)
                    self.assertEqual(reference[1], relief)


if __name__ == "__main__":
    unittest.main()
