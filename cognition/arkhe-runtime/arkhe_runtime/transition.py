"""Learnable latent transition and action-conditioned disagreement.

The scalar curiosity of the previous orchestrator was added to every action,
so it could not change the argmax. Disagreement is computed per action from
two transition models before the action is taken.
"""

from __future__ import annotations

import math
from typing import Any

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


def _require_finite_vector(vector: Any, name: str) -> np.ndarray:
    if not isinstance(vector, np.ndarray):
        obj = np.asarray(vector, dtype=object)
        if any(isinstance(x, (bool, np.bool_)) for x in obj.flat):
            raise ValueError(f"{name} deve conter números finitos, não booleanos")
    raw = np.asarray(vector)
    if raw.dtype == np.bool_:
        raise ValueError(f"{name} deve conter números finitos, não booleanos")
    arr = np.asarray(raw, dtype=float)
    if not np.all(np.isfinite(arr)):
        raise ValueError(f"{name} deve conter apenas valores finitos")
    return arr


class LatentTransitionModel:
    def __init__(self, dim: int = 4, seed: int = 100, lr: float = 0.15):
        if isinstance(dim, (bool, np.bool_)) or not isinstance(dim, int) or dim <= 0:
            raise ValueError(f"dim deve ser um inteiro positivo (não booleano), obtido {dim!r}")
        if (
            isinstance(lr, (bool, np.bool_))
            or not isinstance(lr, (int, float, np.number))
            or not math.isfinite(float(lr))
            or float(lr) <= 0.0
        ):
            raise ValueError("lr deve ser um número finito > 0 (não booleano)")
        self.dim = dim
        self.lr = float(lr)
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
        latent_arr = _require_finite_vector(latent, "latent")
        embed_arr = (
            _require_finite_vector(resolved, "action_embedding") if resolved is not None else None
        )
        with np.errstate(over="ignore", invalid="ignore"):
            raw = latent_arr @ self.T
            if embed_arr is not None:
                raw = raw + embed_arr @ self.B
        if not np.all(np.isfinite(raw)):
            raise ValueError("predição latente produziu valores não finitos")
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
        previous_arr = _require_finite_vector(previous, "previous")
        actual_arr = _require_finite_vector(actual, "actual")
        embed_arr = (
            _require_finite_vector(resolved, "action_embedding") if resolved is not None else None
        )
        predicted = self.predict(previous_arr, action_embedding=embed_arr)
        error = actual_arr - predicted
        if not np.all(np.isfinite(error)):
            raise ValueError("erro de predição latente produziu valores não finitos")
        with np.errstate(over="ignore", invalid="ignore"):
            mse = float(np.mean(error**2))
            next_t = self.T + self.lr * np.outer(previous_arr, error)
            next_b = (
                self.B + self.lr * np.outer(embed_arr, error) if embed_arr is not None else None
            )
        if not math.isfinite(mse):
            raise ValueError("mse não finito durante atualização de transição")
        if not np.all(np.isfinite(next_t)):
            raise ValueError("atualização de T produziu valores não finitos")
        if next_b is not None and not np.all(np.isfinite(next_b)):
            raise ValueError("atualização de B produziu valores não finitos")
        self.T = next_t
        if next_b is not None:
            self.B = next_b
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
        previous_arr = _require_finite_vector(previous, "previous")
        actual_arr = _require_finite_vector(actual, "actual")
        embed = self.action_embedding(action)
        predicted = self.fast.predict(
            previous_arr,
            action_embedding=embed,
        )
        error = actual_arr - predicted
        with np.errstate(over="ignore", invalid="ignore"):
            mse = float(np.mean(error**2))
        if not math.isfinite(mse):
            raise ValueError("mse não finito durante cálculo de discordância")
        return mse

    def bonus(self, latent: np.ndarray, action: str) -> float:
        latent_arr = _require_finite_vector(latent, "latent")
        embed = self.embeddings.get(action)
        if embed is None:
            return 0.0
        first = self.fast.predict(latent_arr, action_embedding=embed)
        second = self.slow.predict(latent_arr, action_embedding=embed)
        return float(np.mean((first - second) ** 2))

    def learn(
        self,
        previous: np.ndarray,
        actual: np.ndarray,
        action: str | None = None,
    ) -> float:
        previous_arr = _require_finite_vector(previous, "previous")
        actual_arr = _require_finite_vector(actual, "actual")
        embed = self.action_embedding(action)
        fast_mse = self.fast.learn(previous_arr, actual_arr, action_embedding=embed)
        self.slow.learn(previous_arr, actual_arr, action_embedding=embed)
        return fast_mse
