"""Unit tests for action-conditioned transitions, multi-step horizon planning,
bounded continuous meta-control, and configurable saturation calibration.
"""

from __future__ import annotations

import unittest

import numpy as np
from arkhe_runtime.decision import CausalDecisionEngine, SaturationCalibration
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.hierarchy import HierarchicalPlanner
from arkhe_runtime.local_testing_authority import (
    LocalAuthorityAdapter,
    LocalReceiptIssuer,
)
from arkhe_runtime.metalearning import MetaController
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.planning import PlanningCore
from arkhe_runtime.transition import DisagreementCuriosity, LatentTransitionModel


class CognitiveUpgradesTests(unittest.TestCase):
    def test_action_conditioned_transition_learning_distinguishes_actions(self):
        model = LatentTransitionModel(dim=2, seed=42, lr=0.25)
        state = np.array([1.0, 0.0], dtype=float)
        embed_a = np.array([0.8, 0.2], dtype=float)
        embed_b = np.array([-0.8, 0.2], dtype=float)
        target_a = np.array([0.0, 1.0], dtype=float)
        target_b = np.array([0.0, -1.0], dtype=float)

        b_before = model.B.copy()
        for _ in range(40):
            model.learn(state, target_a, action_embed=embed_a)
            model.learn(state, target_b, action_embed=embed_b)

        self.assertFalse(np.allclose(b_before, model.B))
        pred_a = model.predict(state, action_embed=embed_a)
        pred_b = model.predict(state, action_embed=embed_b)
        self.assertGreater(float(np.dot(pred_a, target_a)), 0.7)
        self.assertGreater(float(np.dot(pred_b, target_b)), 0.7)

    def test_disagreement_curiosity_learns_with_action_conditioning(self):
        curiosity = DisagreementCuriosity(dim=2)
        prev = np.array([0.6, 0.8], dtype=float)
        actual_opt = np.array([0.8, 0.6], dtype=float)
        actual_shed = np.array([-0.6, 0.8], dtype=float)

        err_before = curiosity.disagreement(prev, actual_opt, action="OPTIMIZE_CONGESTION")
        for _ in range(25):
            curiosity.learn(prev, actual_opt, action="OPTIMIZE_CONGESTION")
            curiosity.learn(prev, actual_shed, action="SHED_LIGHT_LOAD")
        err_after = curiosity.disagreement(prev, actual_opt, action="OPTIMIZE_CONGESTION")
        self.assertLess(err_after, err_before)
        # Unvisited action retains higher fast/slow disagreement than trained action.
        self.assertGreater(
            curiosity.bonus(prev, "SCALE_UP_RESOURCES"),
            curiosity.bonus(prev, "OPTIMIZE_CONGESTION"),
        )

    def test_multistep_planning_and_hierarchy_use_horizon(self):
        planner = PlanningCore()
        latent = np.array([0.7, 0.7], dtype=float)
        plan_h1 = planner.generate_plans("CRITICAL_STRESS", latent, horizon=1)
        plan_h4 = planner.generate_plans("CRITICAL_STRESS", latent, horizon=4)
        self.assertEqual(plan_h1["horizon"], 1)
        self.assertEqual(plan_h4["horizon"], 4)
        self.assertEqual(len(plan_h4["all_evaluated_plans"][0]["rollout_utilities"]), 4)
        self.assertGreater(plan_h4["max_expected_utility"], plan_h1["max_expected_utility"])

        hierarchy = HierarchicalPlanner()
        telemetry = {
            "cpu_usage": 94.0,
            "network_latency": 420.0,
            "active_connections": 900.0,
            "memory_usage": 85.0,
        }
        res_h1 = hierarchy.plan(
            goal="VIABILITY",
            anchor="CRITICAL_STRESS",
            telemetry=telemetry,
            latent=latent,
            curiosity_bonus={},
            alpha=40.0,
            horizon=1,
        )
        res_h3 = hierarchy.plan(
            goal="VIABILITY",
            anchor="CRITICAL_STRESS",
            telemetry=telemetry,
            latent=latent,
            curiosity_bonus={},
            alpha=40.0,
            horizon=3,
        )
        self.assertEqual(res_h1["horizon"], 1)
        self.assertEqual(res_h3["horizon"], 3)
        chosen_h3 = res_h3["subgoals"][0]["chosen"]
        self.assertIsNotNone(chosen_h3)
        self.assertEqual(len(chosen_h3["rollout_trajectory"]), 3)

        cycle = AgenticCognitiveCycle(body=SimulatedBody())
        cycle.meta.horizon = 4
        decision = cycle.decide(telemetry, mutate=False)
        self.assertEqual(decision["plan"]["horizon"], 4)

    def test_continuous_gated_meta_controller_adapts_alpha_lr_and_horizon(self):
        ctrl = MetaController(
            authority_client=LocalAuthorityAdapter(),
            receipt_issuer=LocalReceiptIssuer(),
        )
        initial_alpha = ctrl.alpha
        initial_lr = ctrl.lr
        initial_horizon = ctrl.horizon

        # Moderate surprise with zero regret smoothly increases alpha and lr
        out_surprise = ctrl.reflect(prediction_error=0.12, action_regret=0.0)
        self.assertGreater(out_surprise["alpha"], initial_alpha)
        self.assertGreater(out_surprise["lr"], initial_lr)
        self.assertGreaterEqual(out_surprise["horizon"], MetaController.HORIZON_MIN)
        self.assertLessEqual(out_surprise["horizon"], MetaController.HORIZON_MAX)
        self.assertGreater(out_surprise["error_gate"], 0.0)
        self.assertEqual(out_surprise["regret_gate"], 0.0)

        # High regret pulls alpha and lr down smoothly and expands horizon inside [1, 5]
        alpha_before_regret = ctrl.alpha
        lr_before_regret = ctrl.lr
        for _ in range(10):
            out_regret = ctrl.reflect(prediction_error=0.01, action_regret=25.0)
            self.assertGreaterEqual(out_regret["alpha"], MetaController.ALPHA_MIN)
            self.assertLessEqual(out_regret["alpha"], MetaController.ALPHA_MAX)
            self.assertGreaterEqual(out_regret["lr"], MetaController.LR_MIN)
            self.assertLessEqual(out_regret["lr"], MetaController.LR_MAX)
            self.assertGreaterEqual(out_regret["horizon"], MetaController.HORIZON_MIN)
            self.assertLessEqual(out_regret["horizon"], MetaController.HORIZON_MAX)
            self.assertGreater(out_regret["regret_gate"], 0.0)
        self.assertLess(ctrl.alpha, alpha_before_regret)
        self.assertLess(ctrl.lr, lr_before_regret)
        self.assertGreater(ctrl.horizon, initial_horizon)
        self.assertGreaterEqual(ctrl.horizon, 4)

        # High transition error raises alpha and lr while contracting horizon inside [1, 5]
        peak_horizon = ctrl.horizon
        alpha_before_error = ctrl.alpha
        lr_before_error = ctrl.lr
        for _ in range(10):
            out_high = ctrl.reflect(prediction_error=0.5, action_regret=0.0)
            self.assertGreaterEqual(out_high["alpha"], MetaController.ALPHA_MIN)
            self.assertLessEqual(out_high["alpha"], MetaController.ALPHA_MAX)
            self.assertGreaterEqual(out_high["lr"], MetaController.LR_MIN)
            self.assertLessEqual(out_high["lr"], MetaController.LR_MAX)
            self.assertGreaterEqual(out_high["horizon"], MetaController.HORIZON_MIN)
            self.assertLessEqual(out_high["horizon"], MetaController.HORIZON_MAX)
        self.assertGreater(ctrl.alpha, alpha_before_error)
        self.assertGreater(ctrl.lr, lr_before_error)
        self.assertLess(ctrl.horizon, peak_horizon)
        self.assertEqual(ctrl.horizon, MetaController.HORIZON_MIN)

        # Negative finite inputs clamp error_gate and regret_gate to 0.0
        out_neg = ctrl.reflect(prediction_error=-0.5, action_regret=-0.5)
        self.assertEqual(out_neg["error_gate"], 0.0)
        self.assertEqual(out_neg["regret_gate"], 0.0)

        # Non-finite inputs fail closed with ValueError
        for bad_val in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                ctrl.reflect(prediction_error=bad_val, action_regret=bad_val)

    def test_configurable_and_calibrated_saturation_decision_engine(self):
        custom = SaturationCalibration(
            cpu_weight=0.08,
            latency_weight=0.01,
            bias=-6.0,
            temperature=1.2,
        )
        engine = CausalDecisionEngine(calibration=custom)
        probs = engine.estimate_probabilities(cpu_load=90.0, network_latency=200.0)
        self.assertGreater(probs["Saturação"], 0.9)

        # Calibrate on observations where saturation occurs even at moderate CPU/latency
        samples = [
            (20.0, 20.0, 0.0),
            (30.0, 30.0, 0.0),
            (40.0, 40.0, 0.0),
            (60.0, 120.0, 1.0),
            (70.0, 150.0, 1.0),
            (85.0, 250.0, 1.0),
        ]
        cal_engine = CausalDecisionEngine()
        before_mid = cal_engine.estimate_probabilities(65.0, 130.0)["Saturação"]
        cal_engine.calibrate(samples, lr=0.5, epochs=400)
        after_mid = cal_engine.estimate_probabilities(65.0, 130.0)["Saturação"]
        after_low = cal_engine.estimate_probabilities(25.0, 25.0)["Saturação"]
        self.assertNotAlmostEqual(before_mid, after_mid, places=3)
        self.assertGreater(after_mid, 0.65)
        self.assertLess(after_low, 0.35)

    def test_edge_case_validation_for_transition_and_decision(self):
        model = LatentTransitionModel(dim=2, seed=42, lr=0.25)
        state = np.array([1.0, 0.0], dtype=float)
        embed = np.array([0.5, 0.5], dtype=float)
        with self.assertRaises(ValueError):
            model.predict_raw(state, action_embedding=embed, action_embed=embed)
        with self.assertRaises(ValueError):
            model.predict(state, action_embedding=embed, action_embed=embed)
        with self.assertRaises(ValueError):
            model.learn(state, state, action_embedding=embed, action_embed=embed)

        for bad_temp in (0.0, -1.0, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                CausalDecisionEngine(config={"temperature": bad_temp})


if __name__ == "__main__":
    unittest.main()
