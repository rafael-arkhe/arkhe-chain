"""Wiring of the connections invariance term. Not a mechanism result."""

from __future__ import annotations

import unittest

import numpy as np

from arkhe_runtime.lifelong import LifelongProjector


def _penalty(model: LifelongProjector, raw: np.ndarray, counterfactual: np.ndarray) -> float:
    gap = model.project(raw) - model.project(counterfactual)
    return float(gap @ gap)


class InvarianceTermTests(unittest.TestCase):
    def test_zero_penalty_draws_nothing_and_leaves_a_zero_gradient(self):
        model = LifelongProjector(ewc_lambda=0.0, enforce_gate=False, seed=7, lambda_inv=0.0)
        raw = np.array([0.4, 0.2, 0.8, 0.1])
        grads = model._invariance_grads(raw)
        for name in ("W1", "b1", "W2", "b2"):
            self.assertEqual(float(np.sum(np.abs(grads[name]))), 0.0)
        model.lambda_inv = 1.0
        drawn = model._resample_connections(raw)
        fresh = LifelongProjector(ewc_lambda=0.0, enforce_gate=False, seed=7, lambda_inv=1.0)
        self.assertEqual(float(drawn[2]), float(fresh._resample_connections(raw)[2]))

    def test_counterfactual_resamples_only_connections(self):
        model = LifelongProjector(ewc_lambda=0.0, enforce_gate=False, seed=7, lambda_inv=1.0)
        raw = np.array([0.4, 0.2, -1.0, 0.6])
        first = model._resample_connections(raw)
        second = model._resample_connections(raw)
        self.assertEqual(float(first[0]), 0.4)
        self.assertEqual(float(first[1]), 0.2)
        self.assertEqual(float(first[3]), 0.6)
        self.assertGreaterEqual(float(first[2]), 0.0)
        self.assertLess(float(first[2]), 1.0)
        self.assertNotEqual(float(first[2]), float(second[2]))

    def test_gradient_matches_a_central_difference(self):
        model = LifelongProjector(ewc_lambda=0.0, enforce_gate=False, seed=7, lambda_inv=1.0)
        raw = np.array([0.4, 0.2, 0.8, 0.1])
        counterfactual = raw.copy()
        counterfactual[2] = 0.37
        analytic = model._invariance_grads(raw, counterfactual)
        epsilon = 1e-6
        for name, index in (("W1", (1, 3)), ("b1", (2,)), ("W2", (4, 1)), ("b2", (0,))):
            weight = getattr(model, name)
            weight[index] += epsilon
            plus = _penalty(model, raw, counterfactual)
            weight[index] -= 2.0 * epsilon
            minus = _penalty(model, raw, counterfactual)
            weight[index] += epsilon
            numerical = (plus - minus) / (2.0 * epsilon)
            self.assertAlmostEqual(float(analytic[name][index]), numerical, places=5)

    def test_a_positive_penalty_moves_the_encoder_step(self):
        raw = np.array([0.9, 0.7, 0.55, 0.2])
        baseline = LifelongProjector(ewc_lambda=0.0, enforce_gate=False, seed=7, lambda_inv=0.0)
        candidate = LifelongProjector(ewc_lambda=0.0, enforce_gate=False, seed=7, lambda_inv=1.0)
        baseline.propose_and_apply(raw, "base", reward=0.0, next_raw=raw, update_encoder=True)
        candidate.propose_and_apply(raw, "candidate", reward=0.0, next_raw=raw, update_encoder=True)
        self.assertGreater(float(np.sum((baseline.W1 - candidate.W1) ** 2)), 0.0)


if __name__ == "__main__":
    unittest.main()
