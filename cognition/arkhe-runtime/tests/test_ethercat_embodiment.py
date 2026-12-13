"""Testes de integração da incorporação EtherCAT de 33 DOF (18 superiores + 15 inferiores)
no runtime cognitivo (`embodiment.py` e `orchestrator.py`).
"""

from __future__ import annotations

import inspect
import unittest

from unittest import mock

from arkhe_runtime import embodiment, orchestrator
from arkhe_runtime.embodiment import (
    DOF_COUNT,
    LOWER_DOF_COUNT,
    UPPER_DOF_COUNT,
    EtherCatHumanoidBody,
)
from arkhe_runtime.orchestrator import AgenticCognitiveCycle

NOMINAL = {
    "cpu_usage": 35.0,
    "network_latency": 25.0,
    "active_connections": 150,
    "memory_usage": 45.0,
}


class EtherCatEmbodimentTests(unittest.TestCase):
    def test_orchestrator_defaults_to_ethercat_33dof_body(self):
        cycle = AgenticCognitiveCycle()
        self.assertIsInstance(cycle.body, EtherCatHumanoidBody)
        report = cycle.step(NOMINAL)
        snap = report["embodiment_33dof"]
        self.assertIsNotNone(snap)
        self.assertEqual(snap["upper_dof_count"], UPPER_DOF_COUNT)
        self.assertEqual(snap["lower_dof_count"], LOWER_DOF_COUNT)
        self.assertEqual(len(snap["joints"]), DOF_COUNT)
        self.assertEqual(snap["transport_mode"], "simulation")
        self.assertFalse(snap["energized"])
        self.assertFalse(snap["barrier_permitted"])
        self.assertEqual(snap["ring"]["reconciled_wkc"], 99)

    def test_python_runtime_does_not_access_raw_network_sockets(self):
        emb_src = inspect.getsource(embodiment)
        orch_src = inspect.getsource(orchestrator)
        for forbidden in ("import socket", "AF_PACKET", "SOCK_RAW"):
            self.assertNotIn(forbidden, emb_src)
            self.assertNotIn(forbidden, orch_src)

    def test_missing_bridge_library_fails_closed_unless_fallback_opted_in(self):
        with mock.patch.object(embodiment, "_discover_bridge_library", return_value=None):
            with self.assertRaises(RuntimeError):
                EtherCatHumanoidBody()

            fallback_body = EtherCatHumanoidBody(allow_python_fallback=True)
            self.assertEqual(fallback_body.backend, "in-memory-fallback")
            snap = fallback_body.apply(NOMINAL, "MAINTAIN_STEADY_STATE")["ethercat_33dof"]
            self.assertEqual(snap["transport_mode"], "simulation")
            self.assertFalse(snap["energized"])
            self.assertFalse(snap["barrier_permitted"])

    def test_single_cable_break_and_barrier_preemption_via_bridge(self):
        body = EtherCatHumanoidBody(transport="simulation")
        # Verifica se a biblioteca nativa Rust compilada foi carregada
        self.assertEqual(body.backend, "rust-ethercat-bridge")

        initial = body.apply(NOMINAL, "MAINTAIN_STEADY_STATE")["ethercat_33dof"]
        self.assertEqual(initial["transport_mode"], "simulation")
        self.assertFalse(initial["energized"])
        self.assertFalse(initial["barrier_permitted"])

        body.inject_cable_break(18)
        degraded = body.apply(NOMINAL, "SCALE_UP_RESOURCES")["ethercat_33dof"]
        self.assertEqual(degraded["ring"]["reconciled_wkc"], 99)
        self.assertTrue(degraded["ring"]["bidirectional_active"])
        self.assertEqual(len(degraded["joints"]), 33)

        body.repair_cable(18)
        recovered = body.apply(NOMINAL, "MAINTAIN_STEADY_STATE")["ethercat_33dof"]
        self.assertEqual(recovered["ring"]["health"], "Healthy")
        self.assertFalse(recovered["ring"]["bidirectional_active"])

        preempt = body.trigger_barrier_preemption()
        self.assertEqual(preempt["status"], "PreemptedUncertain")
        self.assertTrue(preempt["requires_reconciliation"])
        self.assertTrue(preempt["all_drives_safe"])
        body.close()


if __name__ == "__main__":
    unittest.main()
