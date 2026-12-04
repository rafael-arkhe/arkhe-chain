"""Synthetic fixtures for the permutation protocol.

Three cases: a valid assignment, no possible assignment, and a search
that stops because the attempt budget is spent. Failures must repeat
when the same seed is used.
"""

from __future__ import annotations

import unittest

import numpy as np

from arkhe_runtime.permutation_protocol import assign_donors


def _again(values, seed, max_attempts):
    first = assign_donors(values, np.random.RandomState(seed), max_attempts)
    second = assign_donors(values, np.random.RandomState(seed), max_attempts)
    return first, second


class PermutationFixtureTests(unittest.TestCase):
    def test_valid_assignment_is_a_derangement_and_repeats(self):
        values = [0.1, 0.2, 0.3, 0.4]
        first, second = _again(values, seed=7, max_attempts=20)
        self.assertEqual(first["status"], "ok")
        self.assertEqual(first, second)
        perm = first["perm"]
        self.assertEqual(sorted(perm), list(range(len(values))))
        self.assertTrue(all(perm[index] != index for index in range(len(values))))
        self.assertTrue(all(values[perm[index]] != values[index] for index in range(len(values))))

    def test_identical_values_have_no_valid_assignment(self):
        first, second = _again([5.0, 5.0, 5.0, 5.0], seed=3, max_attempts=20)
        self.assertEqual(first["status"], "infeasible")
        self.assertEqual(first["reason"], "no_valid_assignment")
        self.assertEqual(first["attempts"], 0)
        self.assertIsNone(first["perm"])
        self.assertEqual(first, second)

    def test_zero_attempt_budget_is_exhausted_and_repeats(self):
        values = [0.1, 0.2, 0.3, 0.4]
        first, second = _again(values, seed=11, max_attempts=0)
        self.assertEqual(first["status"], "exhausted")
        self.assertEqual(first["reason"], "attempt_limit")
        self.assertEqual(first["attempts"], 0)
        self.assertIsNone(first["perm"])
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
