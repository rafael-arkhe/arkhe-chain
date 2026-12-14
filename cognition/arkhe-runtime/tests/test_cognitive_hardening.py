"""Unit tests for hardened Python cognitive runtime modules.

Covers:
- Action-conditioned latent transition learning and prediction (transition.py)
- Multi-step discounted rollouts responding to horizon changes (planning.py, hierarchy.py)
- Bounded proportional MetaController under MetacognitiveGate approval (metalearning.py)
- Configurable and calibratable saturation weights (decision.py)
- Read-only /v1/advisory HTTP endpoint (broker_service.py)
"""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import numpy as np
from arkhe_runtime.broker_service import bind_service
from arkhe_runtime.decision import CausalDecisionEngine
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.ethics import EthicsModule
from arkhe_runtime.hierarchy import HierarchicalPlanner
from arkhe_runtime.local_testing_authority import (
    LocalAuthorityAdapter,
    LocalReceiptIssuer,
)
from arkhe_runtime.metalearning import MetaController
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.planning import PlanningCore
from arkhe_runtime.transition import DisagreementCuriosity, LatentTransitionModel

NOMINAL = {
    "cpu_usage": 35.0,
    "network_latency": 25.0,
    "active_connections": 150.0,
    "memory_usage": 45.0,
}
CRITICAL = {
    "cpu_usage": 94.0,
    "network_latency": 420.0,
    "active_connections": 880.0,
    "memory_usage": 86.0,
}


class CognitiveHardeningTests(unittest.TestCase):
    def test_transition_model_learns_action_conditioned_predictions(self):
        model = LatentTransitionModel(dim=2, seed=100, lr=0.25)
        prior = np.array([1.0, 0.0], dtype=float)
        embed_a = np.array([0.8, 0.1], dtype=float)
        embed_b = np.array([-0.8, 0.1], dtype=float)
        target_a = np.array([0.0, 1.0], dtype=float)
        target_b = np.array([0.0, -1.0], dtype=float)

        for _ in range(25):
            model.learn(prior, target_a, action_embedding=embed_a)
            model.learn(prior, target_b, action_embedding=embed_b)

        pred_a = model.predict(prior, action_embedding=embed_a)
        pred_b = model.predict(prior, action_embedding=embed_b)
        self.assertGreater(float(np.linalg.norm(pred_a - pred_b)), 0.5)
        self.assertGreater(float(np.dot(pred_a, target_a)), 0.8)
        self.assertGreater(float(np.dot(pred_b, target_b)), 0.8)

    def test_disagreement_curiosity_learns_per_action_dynamics(self):
        curiosity = DisagreementCuriosity(dim=2)
        prior = np.array([0.6, 0.8], dtype=float)
        target_scale = np.array([0.0, 1.0], dtype=float)
        target_shed = np.array([1.0, 0.0], dtype=float)

        for _ in range(20):
            curiosity.learn(prior, target_scale, action="SCALE_UP_RESOURCES")
            curiosity.learn(prior, target_shed, action="SHED_LIGHT_LOAD")

        err_scale = curiosity.disagreement(prior, target_scale, action="SCALE_UP_RESOURCES")
        err_shed = curiosity.disagreement(prior, target_shed, action="SHED_LIGHT_LOAD")
        cross_err = curiosity.disagreement(prior, target_scale, action="SHED_LIGHT_LOAD")
        self.assertLess(err_scale, cross_err)
        self.assertLess(err_shed, cross_err)

    def test_planning_and_hierarchy_respond_to_horizon_changes(self):
        latent = np.array([0.7, 0.7], dtype=float)
        core = PlanningCore()
        plan_h1 = core.generate_plans("CRITICAL_STRESS", latent, horizon=1)
        plan_h3 = core.generate_plans("CRITICAL_STRESS", latent, horizon=3)
        self.assertEqual(plan_h1["horizon"], 1)
        self.assertEqual(plan_h3["horizon"], 3)
        self.assertNotAlmostEqual(
            plan_h1["max_expected_utility"],
            plan_h3["max_expected_utility"],
            places=3,
        )

        planner = HierarchicalPlanner()
        bonuses = {
            "SCALE_UP_RESOURCES": 0.05,
            "SHED_LIGHT_LOAD": 0.04,
            "TRIGGER_AGRESSIVE_PURGE": 0.03,
        }
        hier_h1 = planner.plan(
            "VIABILITY", "CRITICAL_STRESS", CRITICAL, latent, bonuses, alpha=40.0, horizon=1
        )
        hier_h4 = planner.plan(
            "VIABILITY", "CRITICAL_STRESS", CRITICAL, latent, bonuses, alpha=40.0, horizon=4
        )
        self.assertEqual(hier_h1["horizon"], 1)
        self.assertEqual(hier_h4["horizon"], 4)
        self.assertEqual(hier_h1["subgoals"][0]["candidates"][0]["rollout_depth"], 1)
        self.assertEqual(hier_h4["subgoals"][0]["candidates"][0]["rollout_depth"], 4)
        self.assertNotAlmostEqual(hier_h1["selected_value"], hier_h4["selected_value"], places=3)

    def test_meta_controller_adjusts_alpha_lr_and_horizon_smoothly_under_gate(self):
        meta = MetaController(
            authority_client=LocalAuthorityAdapter(),
            receipt_issuer=LocalReceiptIssuer(),
        )
        ethics = EthicsModule()
        initial_alpha = meta.alpha
        initial_lr = meta.lr
        initial_horizon = meta.horizon

        # High regret, low prediction error -> horizon grows, alpha decreases, lr dampens.
        for _ in range(5):
            out = meta.reflect(prediction_error=0.02, action_regret=22.0)
            self.assertGreaterEqual(out["alpha"], MetaController.ALPHA_BOUNDS[0])
            self.assertLessEqual(out["alpha"], MetaController.ALPHA_BOUNDS[1])
            self.assertGreaterEqual(out["lr"], MetaController.LR_BOUNDS[0])
            self.assertLessEqual(out["lr"], MetaController.LR_BOUNDS[1])
            self.assertGreaterEqual(out["horizon"], MetaController.HORIZON_BOUNDS[0])
            self.assertLessEqual(out["horizon"], MetaController.HORIZON_BOUNDS[1])
            if out["parameter_update"]["proposed"]:
                self.assertTrue(out["parameter_update"]["applied"])
                self.assertEqual(out["parameter_update"]["status"], "AUTHORIZED_FOR_INTEGRATION")

        self.assertLess(meta.alpha, initial_alpha)
        self.assertLess(meta.lr, initial_lr)
        self.assertGreater(meta.horizon, initial_horizon)

        # High prediction error, low regret -> alpha and lr rise, horizon contracts.
        peak_horizon = meta.horizon
        low_alpha = meta.alpha
        for _ in range(6):
            out = meta.reflect(prediction_error=0.40, action_regret=0.5)
            self.assertGreaterEqual(out["alpha"], MetaController.ALPHA_BOUNDS[0])
            self.assertLessEqual(out["alpha"], MetaController.ALPHA_BOUNDS[1])
        self.assertGreater(meta.alpha, low_alpha)
        self.assertLess(meta.horizon, peak_horizon)
        self.assertTrue(ethics.intact())

    def test_causal_decision_engine_loads_config_and_calibrates(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "saturation.json"
            cfg_path.write_text(
                json.dumps({"cpu_weight": 0.12, "latency_weight": 0.04, "bias": -6.0}),
                encoding="utf-8",
            )
            configured = CausalDecisionEngine.from_config(cfg_path)
            self.assertAlmostEqual(configured.cpu_weight, 0.12, places=6)
            self.assertAlmostEqual(configured.latency_weight, 0.04, places=6)
            self.assertAlmostEqual(configured.bias, -6.0, places=6)

        engine = CausalDecisionEngine(
            config={"cpu_weight": 0.0, "latency_weight": 0.0, "bias": 0.0}
        )
        samples = [
            {"cpu_usage": 15.0, "network_latency": 20.0, "saturated": False},
            {"cpu_usage": 25.0, "network_latency": 30.0, "saturated": False},
            {"cpu_usage": 35.0, "network_latency": 40.0, "saturated": False},
            {"cpu_usage": 85.0, "network_latency": 350.0, "saturated": True},
            {"cpu_usage": 92.0, "network_latency": 420.0, "saturated": True},
            {"cpu_usage": 98.0, "network_latency": 480.0, "saturated": True},
        ]
        engine.calibrate(samples, lr=0.4, epochs=400)
        low_prob = engine.estimate_probabilities(20.0, 25.0)["Saturação"]
        high_prob = engine.estimate_probabilities(95.0, 450.0)["Saturação"]
        self.assertLess(low_prob, 0.2)
        self.assertGreater(high_prob, 0.8)

    def test_advisory_endpoint_accepts_live_telemetry_and_is_read_only(self):
        cycle = AgenticCognitiveCycle(body=SimulatedBody())
        before_w1 = cycle.projector.W1.copy()
        service = bind_service(0, cycle=cycle)
        thread = threading.Thread(target=service.serve_forever, daemon=True)
        thread.start()
        try:
            query = urllib.parse.urlencode(CRITICAL)
            url = f"http://127.0.0.1:{service.port}/v1/advisory?{query}"
            with urllib.request.urlopen(url, timeout=2) as response:
                payload = json.load(response)
            self.assertEqual(payload["schema_version"], "v1")
            self.assertEqual(payload["mode"], "read-only")
            self.assertEqual(payload["anchor"], "CRITICAL_STRESS")
            self.assertIn(
                payload["action"],
                {"SCALE_UP_RESOURCES", "SHED_LIGHT_LOAD", "TRIGGER_AGRESSIVE_PURGE"},
            )
            self.assertEqual(payload["horizon"], cycle.meta.horizon)
            self.assertGreaterEqual(len(payload["ranked_actions"]), 1)
            self.assertNotEqual(payload["ethics"]["verdict"], "VETO")
            self.assertTrue(np.array_equal(before_w1, cycle.projector.W1))

            bad_url = f"http://127.0.0.1:{service.port}/v1/advisory?cpu_usage=not-a-number"
            with self.assertRaises(urllib.error.HTTPError) as raised:
                urllib.request.urlopen(bad_url, timeout=2)
            self.assertEqual(raised.exception.code, 400)
            raised.exception.close()
        finally:
            service.shutdown()
            thread.join(timeout=2)
            service.server_close()


if __name__ == "__main__":
    unittest.main()
