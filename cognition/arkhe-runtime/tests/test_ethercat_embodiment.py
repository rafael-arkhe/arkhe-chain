"""Testes de integração da incorporação EtherCAT de 33 DOF (18 superiores + 15 inferiores)
no runtime cognitivo (`embodiment.py` e `orchestrator.py`).
"""

from __future__ import annotations

import inspect
import os
import unittest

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
        self.assertTrue(snap["energized"])
        self.assertTrue(snap["barrier_permitted"])
        self.assertEqual(snap["ring"]["reconciled_wkc"], 99)

    def test_python_runtime_does_not_access_raw_network_sockets(self):
        emb_src = inspect.getsource(embodiment)
        orch_src = inspect.getsource(orchestrator)
        for forbidden in ("import socket", "AF_PACKET", "SOCK_RAW"):
            self.assertNotIn(forbidden, emb_src)
            self.assertNotIn(forbidden, orch_src)

    def test_single_cable_break_and_barrier_preemption_via_bridge(self):
        body = EtherCatHumanoidBody()
        self.assertIn(body.backend, ("rust-ethercat-bridge", "in-memory-fallback"))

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

    def test_native_rust_ethercat_bridge_backend_when_available(self):
        require_native = os.environ.get("ARKHE_REQUIRE_NATIVE_BRIDGE") == "1"
        bridge_lib = embodiment._discover_bridge_library()
        if bridge_lib is None and not require_native:
            self.skipTest(
                "Biblioteca nativa libarkhe_python_bridge não compilada em target/; "
                "defina ARKHE_REQUIRE_NATIVE_BRIDGE=1 para exigir falha fechada."
            )
        self.assertIsNotNone(
            bridge_lib,
            "ARKHE_REQUIRE_NATIVE_BRIDGE=1 exige libarkhe_python_bridge compilada",
        )
        body = EtherCatHumanoidBody()
        self.assertEqual(body.backend, "rust-ethercat-bridge")


if __name__ == "__main__":
    unittest.main()
