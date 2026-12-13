"""Derangements for the invariance evaluation.

This module does not touch the baseline harness in coupling.py.
A draw is valid only when it is a bijection, has no fixed index, and
the donor value differs from the receiver value.
"""

from __future__ import annotations

from collections.abc import Sequence

import numpy as np


def _propose_derangement(
    rng: np.random.RandomState, size: int, inner: int = 64
) -> np.ndarray | None:
    if size < 2:
        return None
    for _ in range(inner):
        perm = rng.permutation(size)
        if all(int(perm[index]) != index for index in range(size)):
            return perm
    return None


def _values_differ(values: Sequence[float], perm: np.ndarray) -> bool:
    return all(values[int(perm[index])] != values[index] for index in range(len(values)))


def assign_donors(
    values: Sequence[float],
    rng: np.random.RandomState,
    max_attempts: int,
) -> dict:
    """Search for a value-changing derangement.

    Status is one of ``ok``, ``infeasible`` or ``exhausted``.
    Identical values are infeasible before any attempt is spent.
    ``max_attempts`` of zero exhausts immediately when an assignment could exist.
    """
    material = [float(value) for value in values]
    size = len(material)
    if size < 2 or len(set(material)) < 2:
        return {
            "status": "infeasible",
            "reason": "no_valid_assignment",
            "attempts": 0,
            "perm": None,
        }
    for attempt in range(1, max_attempts + 1):
        perm = _propose_derangement(rng, size)
        if perm is None:
            continue
        if _values_differ(material, perm):
            return {
                "status": "ok",
                "reason": "assigned",
                "attempts": attempt,
                "perm": [int(index) for index in perm],
            }
    return {
        "status": "exhausted",
        "reason": "attempt_limit",
        "attempts": max_attempts,
        "perm": None,
    }
