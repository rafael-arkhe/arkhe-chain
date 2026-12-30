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
import math
import struct
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import numpy as np
from arkhe_runtime.broker_service import bind_service
from arkhe_runtime.decision import (
    ALLOWED_SATURATION_CONFIG_KEYS,
    CausalDecisionEngine,
)
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.ethics import EthicsModule
from arkhe_runtime.hierarchy import HierarchicalPlanner
from arkhe_runtime.local_testing_authority import (
    LocalAuthorityAdapter,
    LocalReceiptIssuer,
)
from arkhe_runtime.metalearning import GateRejectionFeedback, MetaController
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.perception import (
    PerceptionCore,
    cognitive_anchor,
    l2_normalize,
    raw_vector,
)
from arkhe_runtime.planning import (
    PlanningCore,
    _critical_purge_precondition,
    _optimize_congestion_precondition,
    compute_receipt_utility_adjustment,
)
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

    def test_causal_decision_engine_from_config_rejects_f01_violations_and_unknown_keys(self):
        self.assertEqual(
            ALLOWED_SATURATION_CONFIG_KEYS,
            frozenset({"cpu_weight", "latency_weight", "bias", "temperature", "utilities"}),
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)

            # 1. Chave duplicada (`cpu_weight`) deve falhar fechado sob F0.1.
            dup_path = base / "duplicate_key.json"
            dup_path.write_text('{"cpu_weight": 0.05, "cpu_weight": 0.99}', encoding="utf-8")
            with self.assertRaises(ValueError):
                CausalDecisionEngine.from_config(dup_path)

            # 2. Chave desconhecida na raiz deve falhar fechado pela allowlist fechada.
            unknown_root = base / "unknown_root.json"
            unknown_root.write_text(
                '{"cpu_weight": 0.05, "unexpected_key": 123}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                CausalDecisionEngine.from_config(unknown_root)

            # 3. Subchave desconhecida em `utilities` deve falhar fechado.
            unknown_utility_bucket = base / "unknown_utility_bucket.json"
            unknown_utility_bucket.write_text(
                '{"utilities": {"saturated": {"AGRESSIVA": 90.0}, "rogue_bucket": {"SUAVE": 1.0}}}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                CausalDecisionEngine.from_config(unknown_utility_bucket)

            # 4. Política desconhecida dentro de `utilities.saturated` deve falhar fechado.
            unknown_policy = base / "unknown_policy.json"
            unknown_policy.write_text(
                '{"utilities": {"saturated": {"ROGUE_POLICY": 999.0}}}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                CausalDecisionEngine.from_config(unknown_policy)

            # 5. Constante não finita `NaN` deve falhar fechado no parser estrito F0.1.
            nan_path = base / "nan_value.json"
            nan_path.write_text(
                '{"cpu_weight": 0.05, "utilities": {"saturated": {"AGRESSIVA": NaN}}}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                CausalDecisionEngine.from_config(nan_path)

            # 6. Raiz JSON que não é objeto deve falhar fechado.
            non_object = base / "non_object.json"
            non_object.write_text("[1, 2, 3]", encoding="utf-8")
            with self.assertRaises(ValueError):
                CausalDecisionEngine.from_config(non_object)

            # 7. Configuração válida com todas as chaves permitidas deve carregar normalmente.
            valid_path = base / "valid.json"
            valid_path.write_text(
                json.dumps(
                    {
                        "cpu_weight": 0.08,
                        "latency_weight": 0.03,
                        "bias": -5.0,
                        "temperature": 1.5,
                        "utilities": {
                            "saturated": {"AGRESSIVA": 95.0},
                            "stable": {"SUAVE": 110.0},
                        },
                    }
                ),
                encoding="utf-8",
            )
            valid_engine = CausalDecisionEngine.from_config(valid_path)
            self.assertAlmostEqual(valid_engine.cpu_weight, 0.08, places=6)
            self.assertAlmostEqual(valid_engine.utility_table["saturated"]["AGRESSIVA"], 95.0)
            self.assertAlmostEqual(valid_engine.utility_table["stable"]["SUAVE"], 110.0)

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

    def test_perception_rejects_non_finite_and_bool_telemetry_and_vectors_fail_closed(self):
        core = PerceptionCore()
        bad_scalars = (float("nan"), float("inf"), float("-inf"), True, False)
        telemetry_fields = (
            "cpu_usage",
            "network_latency",
            "active_connections",
            "memory_usage",
        )

        for field in telemetry_fields:
            for bad in bad_scalars:
                payload = dict(NOMINAL)
                payload[field] = bad
                with self.subTest(fn="raw_vector", field=field, bad=bad):
                    with self.assertRaises(ValueError):
                        raw_vector(payload)
                with self.subTest(fn="process_telemetry", field=field, bad=bad):
                    with self.assertRaises(ValueError):
                        core.process_telemetry(payload)

        for field in ("cpu_usage", "network_latency"):
            for bad in bad_scalars:
                payload = dict(NOMINAL)
                payload[field] = bad
                with self.subTest(fn="cognitive_anchor", field=field, bad=bad):
                    with self.assertRaises(ValueError):
                        cognitive_anchor(payload)

        bad_vectors = (
            np.array([float("nan"), 1.0, 0.0, 0.0], dtype=float),
            np.array([float("inf"), 1.0, 0.0, 0.0], dtype=float),
            np.array([float("-inf"), 1.0, 0.0, 0.0], dtype=float),
            np.array([True, False, True, False], dtype=bool),
            [True, 0.5, 0.5, 0.5],
        )
        for vec in bad_vectors:
            with self.subTest(fn="l2_normalize", vec=vec):
                with self.assertRaises(ValueError):
                    l2_normalize(vec)

    def test_decision_engine_rejects_non_finite_and_bool_and_preserves_weights_atomically(self):
        engine = CausalDecisionEngine()
        bad_scalars = (float("nan"), float("inf"), float("-inf"), True, False)

        for bad in bad_scalars:
            with self.subTest(fn="estimate_probabilities_cpu", bad=bad):
                with self.assertRaises(ValueError):
                    engine.estimate_probabilities(bad, 20.0)
            with self.subTest(fn="estimate_probabilities_latency", bad=bad):
                with self.assertRaises(ValueError):
                    engine.estimate_probabilities(50.0, bad)
            with self.subTest(fn="evaluate_decisions_cpu", bad=bad):
                with self.assertRaises(ValueError):
                    engine.evaluate_decisions(bad, 20.0)
            with self.subTest(fn="evaluate_decisions_latency", bad=bad):
                with self.assertRaises(ValueError):
                    engine.evaluate_decisions(50.0, bad)

        def _weight_bits(eng: CausalDecisionEngine) -> tuple[bytes, bytes, bytes]:
            return (
                struct.pack("!d", eng.cpu_weight),
                struct.pack("!d", eng.latency_weight),
                struct.pack("!d", eng.bias),
            )

        before_bits = _weight_bits(engine)
        valid_samples = [(20.0, 25.0, False), (90.0, 400.0, True)]

        for bad_lr in (0.0, -0.1, float("nan"), float("inf"), float("-inf"), True, False):
            with self.subTest(fn="calibrate_bad_lr", bad_lr=bad_lr):
                with self.assertRaises(ValueError):
                    engine.calibrate(valid_samples, lr=bad_lr, epochs=5)
                self.assertEqual(_weight_bits(engine), before_bits)

        bad_sample_batches = [
            [(float("nan"), 10.0, True), (50.0, 20.0, False)],
            [(50.0, float("inf"), True), (20.0, 10.0, False)],
            [(50.0, float("-inf"), False), (20.0, 10.0, False)],
            [(True, 10.0, True), (50.0, 20.0, False)],
            [(50.0, False, True), (50.0, 20.0, False)],
            [(50.0, 20.0, float("nan")), (20.0, 10.0, False)],
            [(50.0, 20.0, float("inf")), (20.0, 10.0, False)],
            [{"cpu_usage": float("nan"), "network_latency": 10.0, "saturated": True}],
            [{"cpu_usage": 50.0, "network_latency": True, "saturated": False}],
            [{"cpu_usage": 50.0, "network_latency": 20.0, "saturated": float("nan")}],
        ]
        for batch in bad_sample_batches:
            with self.subTest(fn="calibrate_bad_samples", batch=batch):
                with self.assertRaises(ValueError):
                    engine.calibrate(batch, lr=0.05, epochs=5)
                self.assertEqual(_weight_bits(engine), before_bits)

        # Overflow during gradient update must also roll back atomically.
        with self.subTest(fn="calibrate_overflow_rollback"):
            with self.assertRaises(ValueError):
                engine.calibrate([(1e308, 1e308, False)], lr=1e10, epochs=2)
            self.assertEqual(_weight_bits(engine), before_bits)

    def test_planning_preconditions_and_utilities_fail_closed_under_non_finite_inputs(self):
        bad_scalars = (float("nan"), float("inf"), float("-inf"), True, False)

        for bad in bad_scalars:
            with self.subTest(fn="_critical_purge_precondition_cpu", bad=bad):
                self.assertFalse(
                    _critical_purge_precondition(
                        {
                            "anchor": "CRITICAL_STRESS",
                            "telemetry": {"cpu_usage": bad, "network_latency": 10.0},
                        }
                    )
                )
            with self.subTest(fn="_critical_purge_precondition_latency", bad=bad):
                self.assertFalse(
                    _critical_purge_precondition(
                        {
                            "anchor": "CRITICAL_STRESS",
                            "telemetry": {"cpu_usage": 95.0, "network_latency": bad},
                        }
                    )
                )
            with self.subTest(fn="_optimize_congestion_precondition_cpu", bad=bad):
                self.assertFalse(
                    _optimize_congestion_precondition(
                        {
                            "anchor": "NOMINAL_ACTIVE",
                            "telemetry": {"cpu_usage": bad, "network_latency": 10.0},
                        }
                    )
                )
            with self.subTest(fn="_optimize_congestion_precondition_latency", bad=bad):
                self.assertFalse(
                    _optimize_congestion_precondition(
                        {
                            "anchor": "NOMINAL_ACTIVE",
                            "telemetry": {"cpu_usage": 30.0, "network_latency": bad},
                        }
                    )
                )

        for bad in bad_scalars:
            receipts = [{"action": "SCALE_UP_RESOURCES", "outcome": "APPROVED", "reward": bad}]
            with self.subTest(fn="compute_receipt_utility_adjustment_reward", bad=bad):
                with self.assertRaises(ValueError):
                    compute_receipt_utility_adjustment("SCALE_UP_RESOURCES", receipts)
            with self.subTest(fn="compute_receipt_utility_adjustment_weight", bad=bad):
                with self.assertRaises(ValueError):
                    compute_receipt_utility_adjustment(
                        "SCALE_UP_RESOURCES",
                        [{"action": "SCALE_UP_RESOURCES", "outcome": "APPROVED", "reward": 0.5}],
                        weight=bad,
                    )

        core = PlanningCore()
        for bad_latent in (
            np.array([float("nan"), 0.5], dtype=float),
            np.array([float("inf"), 0.5], dtype=float),
            np.array([float("-inf"), 0.5], dtype=float),
            np.array([True, False], dtype=bool),
            [True, 0.5],
        ):
            with self.subTest(fn="generate_plans_bad_latent", bad_latent=bad_latent):
                with self.assertRaises(ValueError):
                    core.generate_plans("CRITICAL_STRESS", bad_latent, horizon=2)

        for bad_discount in bad_scalars:
            with self.subTest(fn="generate_plans_bad_discount", bad_discount=bad_discount):
                with self.assertRaises(ValueError):
                    core.generate_plans(
                        "CRITICAL_STRESS",
                        np.array([0.7, 0.7], dtype=float),
                        horizon=2,
                        discount=bad_discount,
                    )

        class _NanTransitionModel:
            def predict(self, latent, action_embedding=None):
                return np.array([float("nan"), float("nan")], dtype=float)

        with self.subTest(fn="generate_plans_nan_rollout_transition"):
            with self.assertRaises(ValueError):
                core.generate_plans(
                    "CRITICAL_STRESS",
                    np.array([0.7, 0.7], dtype=float),
                    horizon=2,
                    transition_model=_NanTransitionModel(),
                )

        nan_pool = {
            "CRITICAL_STRESS": [
                {"name": "TRIGGER_AGRESSIVE_PURGE", "utility_matrix": [float("nan"), -50.0]},
                {"name": "SCALE_UP_RESOURCES", "utility_matrix": [90.0, -10.0]},
            ]
        }
        with self.subTest(fn="generate_plans_nan_utility_matrix"):
            with self.assertRaises(ValueError):
                PlanningCore(actions_pool=nan_pool).generate_plans(
                    "CRITICAL_STRESS", np.array([0.7, 0.7], dtype=float), horizon=1
                )

    def test_ethics_vetoes_out_of_range_and_non_finite_saturation_probabilities(self):
        ethics = EthicsModule()
        out_of_range = (-1.0, -0.001, 1.001, 2.0)

        for p_sat in out_of_range:
            with self.subTest(fn="evaluate_purge_out_of_range", p_sat=p_sat):
                res = ethics.evaluate("TRIGGER_AGRESSIVE_PURGE", "CRITICAL_STRESS", p_sat)
                self.assertEqual(res["verdict"], "VETO")
                self.assertIn("saturation probability out of [0, 1] range", res["reasons"])
                self.assertTrue(math.isfinite(res["value_score"]))

            with self.subTest(fn="evaluate_nominal_out_of_range", p_sat=p_sat):
                res = ethics.evaluate("MAINTAIN_STEADY_STATE", "NOMINAL_ACTIVE", p_sat)
                self.assertEqual(res["verdict"], "VETO")
                self.assertIn("saturation probability out of [0, 1] range", res["reasons"])

            with self.subTest(fn="evaluate_action_chain_out_of_range", p_sat=p_sat):
                chain_res = ethics.evaluate_action_chain(
                    ["MAINTAIN_STEADY_STATE", "COLLECT_METRICS"],
                    "NOMINAL_ACTIVE",
                    p_sat,
                )
                self.assertEqual(chain_res["verdict"], "VETO")
                self.assertIn("saturation probability out of [0, 1] range", chain_res["reasons"])

        for bad_sat in (float("nan"), float("inf"), float("-inf"), True, False):
            with self.subTest(fn="evaluate_non_finite", bad_sat=bad_sat):
                res = ethics.evaluate("MAINTAIN_STEADY_STATE", "NOMINAL_ACTIVE", bad_sat)
                self.assertEqual(res["verdict"], "VETO")
                self.assertIn("non-finite saturation probability", res["reasons"])

            with self.subTest(fn="evaluate_action_chain_non_finite", bad_sat=bad_sat):
                chain_res = ethics.evaluate_action_chain(
                    ["MAINTAIN_STEADY_STATE"], "NOMINAL_ACTIVE", bad_sat
                )
                self.assertEqual(chain_res["verdict"], "VETO")
                self.assertIn("non-finite saturation probability", chain_res["reasons"])

    def test_hierarchical_planner_rejects_non_finite_and_bool_scalars_fail_closed(self):
        planner = HierarchicalPlanner()
        latent = np.array([0.7, 0.7], dtype=float)
        valid_bonuses = {
            "SCALE_UP_RESOURCES": 0.05,
            "SHED_LIGHT_LOAD": 0.04,
            "TRIGGER_AGRESSIVE_PURGE": 0.03,
        }
        bad_scalars = (float("nan"), float("inf"), float("-inf"), True, False)

        for bad in bad_scalars:
            with self.subTest(param="alpha", bad=bad):
                with self.assertRaises(ValueError):
                    planner.plan(
                        "VIABILITY",
                        "CRITICAL_STRESS",
                        CRITICAL,
                        latent,
                        valid_bonuses,
                        alpha=bad,
                        horizon=2,
                    )

            with self.subTest(param="discount", bad=bad):
                with self.assertRaises(ValueError):
                    planner.plan(
                        "VIABILITY",
                        "CRITICAL_STRESS",
                        CRITICAL,
                        latent,
                        valid_bonuses,
                        alpha=1.0,
                        horizon=2,
                        discount=bad,
                    )

            with self.subTest(param="curiosity_bonus", bad=bad):
                with self.assertRaises(ValueError):
                    planner.plan(
                        "VIABILITY",
                        "CRITICAL_STRESS",
                        CRITICAL,
                        latent,
                        {"SHED_LIGHT_LOAD": bad},
                        alpha=1.0,
                        horizon=1,
                    )

            with self.subTest(param="social_action_bias", bad=bad):
                with self.assertRaises(ValueError):
                    planner.plan(
                        "VIABILITY",
                        "CRITICAL_STRESS",
                        CRITICAL,
                        latent,
                        valid_bonuses,
                        alpha=1.0,
                        horizon=1,
                        social_context={"action_bias": {"SHED_LIGHT_LOAD": bad}},
                    )

            with self.subTest(param="action_penalties", bad=bad):
                with self.assertRaises(ValueError):
                    planner.plan(
                        "VIABILITY",
                        "CRITICAL_STRESS",
                        CRITICAL,
                        latent,
                        valid_bonuses,
                        alpha=1.0,
                        horizon=1,
                        action_penalties={"SHED_LIGHT_LOAD": bad},
                    )

            with self.subTest(fn="_summarize_recalled", bad=bad):
                with self.assertRaises(ValueError):
                    planner._summarize_recalled(
                        [{"action": "SHED_LIGHT_LOAD", "outcome": "APPROVED", "reward": bad}]
                    )

            with self.subTest(fn="_rollout_continuation_saturation", bad=bad):
                with self.assertRaises(ValueError):
                    planner._rollout_continuation(CRITICAL, bad, horizon=2, discount=0.85)

            with self.subTest(fn="_rollout_continuation_discount", bad=bad):
                with self.assertRaises(ValueError):
                    planner._rollout_continuation(CRITICAL, 0.8, horizon=2, discount=bad)

    def test_meta_controller_rejects_non_finite_and_bool_inputs_fail_closed(self):
        bad_scalars = (float("nan"), float("inf"), float("-inf"), True, False)

        for param in (
            "kp_alpha_error",
            "kp_alpha_regret",
            "kp_lr_error",
            "kp_lr_regret",
            "kp_horizon_regret",
            "kp_horizon_error",
            "high_error_threshold",
        ):
            for bad in bad_scalars:
                with self.subTest(fn="MetaController.__init__", param=param, bad=bad):
                    with self.assertRaises(ValueError):
                        MetaController(**{param: bad})

        meta = MetaController(
            authority_client=LocalAuthorityAdapter(),
            receipt_issuer=LocalReceiptIssuer(),
        )
        initial_state = (
            meta.alpha,
            meta.lr,
            meta.horizon,
            meta.replay_capacity,
            meta._high_error_streak,
        )

        for bad in bad_scalars:
            with self.subTest(fn="reflect_prediction_error", bad=bad):
                with self.assertRaises(ValueError):
                    meta.reflect(prediction_error=bad, action_regret=1.0)
                self.assertEqual(
                    (
                        meta.alpha,
                        meta.lr,
                        meta.horizon,
                        meta.replay_capacity,
                        meta._high_error_streak,
                    ),
                    initial_state,
                )

            with self.subTest(fn="reflect_action_regret", bad=bad):
                with self.assertRaises(ValueError):
                    meta.reflect(prediction_error=0.05, action_regret=bad)
                self.assertEqual(
                    (
                        meta.alpha,
                        meta.lr,
                        meta.horizon,
                        meta.replay_capacity,
                        meta._high_error_streak,
                    ),
                    initial_state,
                )

        for field_name in ("penalty_delta", "prediction_error", "regret"):
            for trigger_reflect in (False, True):
                for bad in bad_scalars:
                    kwargs = {
                        "action": "SCALE_UP_RESOURCES",
                        "goal": "VIABILITY",
                        "anchor": "CRITICAL_STRESS",
                        "reason_code": "SAFETY_VETO",
                        "step_index": 1,
                        "prediction_error": 0.1,
                        "regret": 2.0,
                        "penalty_delta": 1.0,
                    }
                    kwargs[field_name] = bad
                    feedback = GateRejectionFeedback(**kwargs)
                    with self.subTest(
                        fn="record_gate_rejection",
                        field=field_name,
                        trigger_reflect=trigger_reflect,
                        bad=bad,
                    ):
                        with self.assertRaises(ValueError):
                            meta.record_gate_rejection(feedback, trigger_reflect=trigger_reflect)
                        self.assertEqual(meta.gate_rejection_penalties, {})
                        self.assertEqual(meta.gate_rejection_history, ())
                        self.assertEqual(
                            (
                                meta.alpha,
                                meta.lr,
                                meta.horizon,
                                meta.replay_capacity,
                                meta._high_error_streak,
                            ),
                            initial_state,
                        )

    def test_meta_controller_fail_closed_on_invalid_scalars(self):
        bad_scalars = (float("nan"), float("inf"), float("-inf"), True, False)
        init_params = (
            "kp_alpha_error",
            "kp_alpha_regret",
            "kp_lr_error",
            "kp_lr_regret",
            "kp_horizon_regret",
            "kp_horizon_error",
            "high_error_threshold",
        )
        for param in init_params:
            for bad in bad_scalars:
                with self.subTest(target="init", param=param, bad=bad):
                    with self.assertRaises(ValueError):
                        MetaController(
                            authority_client=LocalAuthorityAdapter(),
                            receipt_issuer=LocalReceiptIssuer(),
                            **{param: bad},
                        )

        meta = MetaController(
            authority_client=LocalAuthorityAdapter(),
            receipt_issuer=LocalReceiptIssuer(),
        )
        for bad in bad_scalars:
            for field_name in ("penalty_delta", "prediction_error", "regret"):
                for trigger_reflect in (True, False):
                    penalties_before = meta.gate_rejection_penalties
                    history_before = meta.gate_rejection_history
                    kwargs = {
                        "action": "SCALE_UP_RESOURCES",
                        "goal": "VIABILITY",
                        "anchor": "CRITICAL_STRESS",
                        "reason_code": "SAFETY_VETO",
                        "step_index": 1,
                        "prediction_error": 0.1,
                        "regret": 1.0,
                        "penalty_delta": 1.0,
                    }
                    kwargs[field_name] = bad
                    with self.subTest(
                        target="record_gate_rejection",
                        field=field_name,
                        bad=bad,
                        trigger_reflect=trigger_reflect,
                    ):
                        with self.assertRaises(ValueError):
                            meta.record_gate_rejection(
                                GateRejectionFeedback(**kwargs),
                                trigger_reflect=trigger_reflect,
                            )
                        self.assertEqual(meta.gate_rejection_penalties, penalties_before)
                        self.assertEqual(meta.gate_rejection_history, history_before)

        for trigger_reflect in (True, False):
            penalties_before = meta.gate_rejection_penalties
            history_before = meta.gate_rejection_history
            with self.subTest(
                target="record_gate_rejection_negative_penalty", trigger_reflect=trigger_reflect
            ):
                with self.assertRaises(ValueError):
                    meta.record_gate_rejection(
                        GateRejectionFeedback(
                            action="SCALE_UP_RESOURCES",
                            goal="VIABILITY",
                            anchor="CRITICAL_STRESS",
                            reason_code="SAFETY_VETO",
                            step_index=2,
                            prediction_error=0.1,
                            regret=1.0,
                            penalty_delta=-0.5,
                        ),
                        trigger_reflect=trigger_reflect,
                    )
                self.assertEqual(meta.gate_rejection_penalties, penalties_before)
                self.assertEqual(meta.gate_rejection_history, history_before)

        for bad in bad_scalars:
            state_before = (
                meta.alpha,
                meta.lr,
                meta.horizon,
                meta._horizon_score,
                meta._high_error_streak,
            )
            with self.subTest(target="reflect_prediction_error", bad=bad):
                with self.assertRaises(ValueError):
                    meta.reflect(prediction_error=bad, action_regret=1.0)
                self.assertEqual(
                    (
                        meta.alpha,
                        meta.lr,
                        meta.horizon,
                        meta._horizon_score,
                        meta._high_error_streak,
                    ),
                    state_before,
                )
            with self.subTest(target="reflect_action_regret", bad=bad):
                with self.assertRaises(ValueError):
                    meta.reflect(prediction_error=0.1, action_regret=bad)
                self.assertEqual(
                    (
                        meta.alpha,
                        meta.lr,
                        meta.horizon,
                        meta._horizon_score,
                        meta._high_error_streak,
                    ),
                    state_before,
                )

    def test_affective_controller_rejects_non_finite_and_bool_preserving_state(self):
        from arkhe_runtime.affect import AffectiveController

        controller = AffectiveController()
        controller.update("NOMINAL_ACTIVE", 0.25, 0.1, 0.5)

        def _state_bits(ctrl: AffectiveController) -> tuple[bytes, bytes, bytes]:
            return (
                struct.pack("!d", ctrl.valence),
                struct.pack("!d", ctrl.arousal),
                struct.pack("!d", ctrl.curiosity),
            )

        before = _state_bits(controller)
        bad_scalars = (float("nan"), float("inf"), float("-inf"), True, False)

        for bad in bad_scalars:
            with self.subTest(param="prediction_error", bad=bad):
                with self.assertRaises(ValueError):
                    controller.update("NOMINAL_ACTIVE", bad, 0.1, 0.5)
                self.assertEqual(_state_bits(controller), before)

            with self.subTest(param="ethics_penalty", bad=bad):
                with self.assertRaises(ValueError):
                    controller.update("NOMINAL_ACTIVE", 0.25, bad, 0.5)
                self.assertEqual(_state_bits(controller), before)

            with self.subTest(param="goal_progress", bad=bad):
                with self.assertRaises(ValueError):
                    controller.update("NOMINAL_ACTIVE", 0.25, 0.1, bad)
                self.assertEqual(_state_bits(controller), before)

    def test_transition_model_and_curiosity_reject_invalid_lr_and_non_finite_vectors_atomically(
        self,
    ):
        for bad_lr in (0.0, -0.1, float("nan"), float("inf"), float("-inf"), True, False):
            with self.subTest(fn="LatentTransitionModel.__init__", bad_lr=bad_lr):
                with self.assertRaises(ValueError):
                    LatentTransitionModel(dim=2, seed=100, lr=bad_lr)

        model = LatentTransitionModel(dim=2, seed=100, lr=0.15)
        valid_vec = np.array([0.6, 0.8], dtype=float)
        valid_embed = np.array([0.2, -0.3], dtype=float)
        bad_vectors = (
            np.array([float("nan"), 0.5], dtype=float),
            np.array([float("inf"), 0.5], dtype=float),
            np.array([float("-inf"), 0.5], dtype=float),
            np.array([True, False], dtype=bool),
            [True, 0.5],
        )

        t_before = model.T.copy()
        b_before = model.B.copy()

        for bad_vec in bad_vectors:
            with self.subTest(fn="predict_raw_latent", bad_vec=bad_vec):
                with self.assertRaises(ValueError):
                    model.predict_raw(bad_vec, action_embedding=valid_embed)
            with self.subTest(fn="predict_raw_embed", bad_vec=bad_vec):
                with self.assertRaises(ValueError):
                    model.predict_raw(valid_vec, action_embedding=bad_vec)
            with self.subTest(fn="predict_latent", bad_vec=bad_vec):
                with self.assertRaises(ValueError):
                    model.predict(bad_vec, action_embedding=valid_embed)
            with self.subTest(fn="predict_embed", bad_vec=bad_vec):
                with self.assertRaises(ValueError):
                    model.predict(valid_vec, action_embedding=bad_vec)
            with self.subTest(fn="learn_previous", bad_vec=bad_vec):
                with self.assertRaises(ValueError):
                    model.learn(bad_vec, valid_vec, action_embedding=valid_embed)
                self.assertTrue(np.array_equal(model.T, t_before))
                self.assertTrue(np.array_equal(model.B, b_before))
            with self.subTest(fn="learn_actual", bad_vec=bad_vec):
                with self.assertRaises(ValueError):
                    model.learn(valid_vec, bad_vec, action_embedding=valid_embed)
                self.assertTrue(np.array_equal(model.T, t_before))
                self.assertTrue(np.array_equal(model.B, b_before))
            with self.subTest(fn="learn_embed", bad_vec=bad_vec):
                with self.assertRaises(ValueError):
                    model.learn(valid_vec, valid_vec, action_embedding=bad_vec)
                self.assertTrue(np.array_equal(model.T, t_before))
                self.assertTrue(np.array_equal(model.B, b_before))

        curiosity = DisagreementCuriosity(dim=2)
        fast_t_before = curiosity.fast.T.copy()
        fast_b_before = curiosity.fast.B.copy()
        slow_t_before = curiosity.slow.T.copy()
        slow_b_before = curiosity.slow.B.copy()

        for bad_vec in bad_vectors:
            with self.subTest(fn="disagreement_previous", bad_vec=bad_vec):
                with self.assertRaises(ValueError):
                    curiosity.disagreement(bad_vec, valid_vec, action="SCALE_UP_RESOURCES")
            with self.subTest(fn="disagreement_actual", bad_vec=bad_vec):
                with self.assertRaises(ValueError):
                    curiosity.disagreement(valid_vec, bad_vec, action="SCALE_UP_RESOURCES")
            with self.subTest(fn="bonus_known_action", bad_vec=bad_vec):
                with self.assertRaises(ValueError):
                    curiosity.bonus(bad_vec, action="SCALE_UP_RESOURCES")
            with self.subTest(fn="bonus_unknown_action", bad_vec=bad_vec):
                with self.assertRaises(ValueError):
                    curiosity.bonus(bad_vec, action="UNKNOWN_ACTION")
            with self.subTest(fn="curiosity_learn_previous", bad_vec=bad_vec):
                with self.assertRaises(ValueError):
                    curiosity.learn(bad_vec, valid_vec, action="SCALE_UP_RESOURCES")
                self.assertTrue(np.array_equal(curiosity.fast.T, fast_t_before))
                self.assertTrue(np.array_equal(curiosity.fast.B, fast_b_before))
                self.assertTrue(np.array_equal(curiosity.slow.T, slow_t_before))
                self.assertTrue(np.array_equal(curiosity.slow.B, slow_b_before))
            with self.subTest(fn="curiosity_learn_actual", bad_vec=bad_vec):
                with self.assertRaises(ValueError):
                    curiosity.learn(valid_vec, bad_vec, action="SCALE_UP_RESOURCES")
                self.assertTrue(np.array_equal(curiosity.fast.T, fast_t_before))
                self.assertTrue(np.array_equal(curiosity.fast.B, fast_b_before))
                self.assertTrue(np.array_equal(curiosity.slow.T, slow_t_before))
                self.assertTrue(np.array_equal(curiosity.slow.B, slow_b_before))

    def test_transition_model_rejects_non_finite_and_bool_atomically(self):
        model = LatentTransitionModel(dim=2, seed=100, lr=0.25)
        valid_prev = np.array([0.6, 0.8], dtype=float)
        valid_actual = np.array([0.0, 1.0], dtype=float)
        valid_embed = np.array([0.5, -0.5], dtype=float)

        t_before = model.T.copy()
        b_before = model.B.copy()

        bad_vectors: list[object] = [
            np.array([float("nan"), 0.5], dtype=float),
            np.array([float("inf"), 0.5], dtype=float),
            np.array([float("-inf"), 0.5], dtype=float),
            np.array([True, False], dtype=bool),
            [True, 0.5],
        ]

        for bad in bad_vectors:
            with self.subTest(op="predict_raw_latent", bad=bad):
                with self.assertRaises(ValueError):
                    model.predict_raw(bad, action_embedding=valid_embed)  # type: ignore[arg-type]

            with self.subTest(op="predict_latent", bad=bad):
                with self.assertRaises(ValueError):
                    model.predict(bad, action_embedding=valid_embed)  # type: ignore[arg-type]

            with self.subTest(op="predict_raw_embed", bad=bad):
                with self.assertRaises(ValueError):
                    model.predict_raw(valid_prev, action_embedding=bad)  # type: ignore[arg-type]

            with self.subTest(op="predict_embed", bad=bad):
                with self.assertRaises(ValueError):
                    model.predict(valid_prev, action_embedding=bad)  # type: ignore[arg-type]

            with self.subTest(op="learn_previous", bad=bad):
                with self.assertRaises(ValueError):
                    model.learn(bad, valid_actual, action_embedding=valid_embed)  # type: ignore[arg-type]
                self.assertTrue(np.array_equal(model.T, t_before))
                self.assertTrue(np.array_equal(model.B, b_before))

            with self.subTest(op="learn_actual", bad=bad):
                with self.assertRaises(ValueError):
                    model.learn(valid_prev, bad, action_embedding=valid_embed)  # type: ignore[arg-type]
                self.assertTrue(np.array_equal(model.T, t_before))
                self.assertTrue(np.array_equal(model.B, b_before))

            with self.subTest(op="learn_embed", bad=bad):
                with self.assertRaises(ValueError):
                    model.learn(valid_prev, valid_actual, action_embedding=bad)  # type: ignore[arg-type]
                self.assertTrue(np.array_equal(model.T, t_before))
                self.assertTrue(np.array_equal(model.B, b_before))

        # Atomicidade sob overflow em B após T calculável: nem T nem B podem ser parcialmente mutados.
        overflow_model = LatentTransitionModel(dim=2, seed=100, lr=10.0)
        overflow_model.B = np.zeros((2, 2), dtype=float)
        overflow_t_before = overflow_model.T.copy()
        overflow_b_before = overflow_model.B.copy()
        huge_embed = np.array([1e308, 1e308], dtype=float)
        with self.assertRaises(ValueError):
            overflow_model.learn(valid_prev, valid_actual, action_embedding=huge_embed)
        self.assertTrue(np.array_equal(overflow_model.T, overflow_t_before))
        self.assertTrue(np.array_equal(overflow_model.B, overflow_b_before))

        # DisagreementCuriosity também não pode corromper cabeças fast/slow sob NaN/±Inf/bool.
        curiosity = DisagreementCuriosity(dim=2)
        fast_t = curiosity.fast.T.copy()
        fast_b = curiosity.fast.B.copy()
        slow_t = curiosity.slow.T.copy()
        slow_b = curiosity.slow.B.copy()
        for bad in bad_vectors:
            with self.subTest(op="curiosity_learn_actual", bad=bad):
                with self.assertRaises(ValueError):
                    curiosity.learn(valid_prev, bad, action="SCALE_UP_RESOURCES")  # type: ignore[arg-type]
                self.assertTrue(np.array_equal(curiosity.fast.T, fast_t))
                self.assertTrue(np.array_equal(curiosity.fast.B, fast_b))
                self.assertTrue(np.array_equal(curiosity.slow.T, slow_t))
                self.assertTrue(np.array_equal(curiosity.slow.B, slow_b))


if __name__ == "__main__":
    unittest.main()
