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
        rng = np.random.RandomState(seed)
        self.T = rng.uniform(-0.1, 0.1, (dim, dim))
        self.B = rng.uniform(-0.1, 0.1, (dim, dim))

    @staticmethod
    def _resolve_action_embedding(
        action_embedding: np.ndarray | None,
        action_embed: np.ndarray | None,
    ) -> np.ndarray | None:
        if action_embedding is not None and action_embed is not None:
            raise ValueError("Specify either action_embedding or action_embed, not both")
        return action_embedding if action_embedding is not None else action_embed

    def predict_raw(
        self,
        latent: np.ndarray,
        action_embedding: np.ndarray | None = None,
        *,
        action_embed: np.ndarray | None = None,
    ) -> np.ndarray:
        resolved = self._resolve_action_embedding(action_embedding, action_embed)
        raw = np.asarray(latent, dtype=float) @ self.T
        if resolved is not None:
            raw = raw + np.asarray(resolved, dtype=float) @ self.B
        return raw

    def predict(
        self,
        latent: np.ndarray,
        action_embedding: np.ndarray | None = None,
        *,
        action_embed: np.ndarray | None = None,
    ) -> np.ndarray:
        resolved = self._resolve_action_embedding(action_embedding, action_embed)
        return l2_normalize(self.predict_raw(latent, action_embedding=resolved))

    def learn(
        self,
        previous: np.ndarray,
        actual: np.ndarray,
        action_embedding: np.ndarray | None = None,
        *,
        action_embed: np.ndarray | None = None,
    ) -> float:
        resolved = self._resolve_action_embedding(action_embedding, action_embed)
        previous = np.asarray(previous, dtype=float)
        actual = np.asarray(actual, dtype=float)
        predicted = self.predict(previous, action_embedding=resolved)
        error = actual - predicted
        mse = float(np.mean(error ** 2))
        self.T += self.lr * np.outer(previous, error)
        if resolved is not None:
            embed = np.asarray(resolved, dtype=float)
            self.B += self.lr * np.outer(embed, error)
        return mse


class DisagreementCuriosity:
    """Two action-conditioned transition heads plus action embeddings. Bonus is their MSE."""

    def __init__(self, dim: int = 2):
        self.fast = LatentTransitionModel(dim=dim, seed=100, lr=0.20)
        self.slow = LatentTransitionModel(dim=dim, seed=101, lr=0.05)
        generator = np.random.RandomState(7)
        self.embeddings = {
            action: generator.normal(0.0, 0.35, size=dim) for action in MOTOR_ACTIONS
        }

    def action_embedding(self, action: str | None) -> np.ndarray | None:
        if action is None:
            return None
        return self.embeddings.get(action)

    def disagreement(
        self,
        previous: np.ndarray,
        actual: np.ndarray,
        action: str | None = None,
    ) -> float:
        """Prediction error of the fast head, without updating either head."""
        embed = self.action_embedding(action)
        predicted = self.fast.predict(
            np.asarray(previous, dtype=float),
            action_embedding=embed,
        )
        error = np.asarray(actual, dtype=float) - predicted
        return float(np.mean(error ** 2))

    def bonus(self, latent: np.ndarray, action: str) -> float:
        embed = self.embeddings.get(action)
        if embed is None:
            return 0.0
        first = self.fast.predict(latent, action_embedding=embed)
        second = self.slow.predict(latent, action_embedding=embed)
        return float(np.mean((first - second) ** 2))

    def learn(
        self,
        previous: np.ndarray,
        actual: np.ndarray,
        action: str | None = None,
    ) -> float:
        embed = self.action_embedding(action)
        fast_mse = self.fast.learn(previous, actual, action_embedding=embed)
        self.slow.learn(previous, actual, action_embedding=embed)
        return fast_mse
