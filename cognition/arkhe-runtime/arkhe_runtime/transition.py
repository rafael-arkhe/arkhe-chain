"""Learnable latent transition and action-conditioned disagreement.

The scalar curiosity of the previous orchestrator was added to every action,
so it could not change the argmax. Disagreement is computed per action from
two transition models before the action is taken.
"""

from __future__ import annotations

import numpy as np

from arkhe_runtime.perception import l2_normalize

MOTOR_ACTIONS = (
    "OPTIMIZE_CONGESTION",
    "MAINTAIN_STEADY_STATE",
    "COLLECT_METRICS",
    "TRIGGER_AGRESSIVE_PURGE",
    "SCALE_UP_RESOURCES",
    "SHED_LIGHT_LOAD",
)


class LatentTransitionModel:
    def __init__(self, dim: int = 4, seed: int = 100, lr: float = 0.15):
        self.dim = dim
        self.lr = lr
        self.T = np.random.RandomState(seed).uniform(-0.1, 0.1, (dim, dim))

    def predict_raw(self, latent: np.ndarray) -> np.ndarray:
        return np.asarray(latent, dtype=float) @ self.T

    def predict(self, latent: np.ndarray) -> np.ndarray:
        return l2_normalize(self.predict_raw(latent))

    def learn(self, previous: np.ndarray, actual: np.ndarray) -> float:
        previous = np.asarray(previous, dtype=float)
        actual = np.asarray(actual, dtype=float)
        predicted = self.predict(previous)
        error = actual - predicted
        mse = float(np.mean(error ** 2))
        self.T += self.lr * np.outer(previous, error)
        return mse


class DisagreementCuriosity:
    """Two transition heads plus an action embedding. Bonus is their MSE."""

    def __init__(self, dim: int = 2):
        self.fast = LatentTransitionModel(dim=dim, seed=100, lr=0.20)
        self.slow = LatentTransitionModel(dim=dim, seed=101, lr=0.05)
        generator = np.random.RandomState(7)
        self.embeddings = {
            action: generator.normal(0.0, 0.35, size=dim) for action in MOTOR_ACTIONS
        }

    def disagreement(self, previous: np.ndarray, actual: np.ndarray) -> float:
        """Prediction error of the fast head, without updating either head."""
        predicted = self.fast.predict(np.asarray(previous, dtype=float))
        error = np.asarray(actual, dtype=float) - predicted
        return float(np.mean(error ** 2))

    def bonus(self, latent: np.ndarray, action: str) -> float:
        embed = self.embeddings.get(action)
        if embed is None:
            return 0.0
        conditioned = np.asarray(latent, dtype=float) + embed
        first = self.fast.predict(conditioned)
        second = self.slow.predict(conditioned)
        return float(np.mean((first - second) ** 2))

    def learn(self, previous: np.ndarray, actual: np.ndarray) -> float:
        fast_mse = self.fast.learn(previous, actual)
        self.slow.learn(previous, actual)
        return fast_mse
