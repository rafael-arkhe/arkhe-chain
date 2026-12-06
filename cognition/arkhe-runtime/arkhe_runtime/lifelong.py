"""Encoder trained by the cycle, with elastic consolidation.

The latent is a two-dimensional code of four telemetry channels. One step does
three things, in this order:

1. Refit the reward head by ridge least squares, 1e-4, from current features
   to the scalar cycle reward. That reward is saturation relief on CPU and
   latency, minus the ethics penalty divided by 100. Connections and memory
   are not in the scalar.
2. Refit the next-state head the same way onto the body's next four-vector.
3. Propose an encoder step on W1, b1, W2, b2. The gradient is
   reward_weight * 1/2 (prediction - reward)^2
   plus (next_weight / 4) * 1/2 ||next prediction - next vector||^2,
   with reward_weight 1 and next_weight 0.25, plus the elastic term
   (ewc_lambda / 2) * fisher * (weight - reference)^2, ewc_lambda 12.
   The heads are outside that step. The gate may reject it.
   An invariance term may be added to that same encoder step:
   lambda_inv * ||z(x) - z(x^(c))||^2.
   x^(c) copies x and replaces channel 2 (connections) with one draw from
   Uniform(0, 1) on a stream that is not the telemetry generator and is not
   the stream that initialized the weights. Channel 3 (memory) stays.
   lambda_inv defaults to 0, which leaves the step unchanged and does not
   draw. The elastic accumulator keeps the task gradient and does not absorb
   this term.
"""

from __future__ import annotations

from collections import deque

import numpy as np

from arkhe_runtime.gate import MetacognitiveGate, SelfImprovementProposal
from arkhe_runtime.perception import l2_normalize

_ENCODER = ("W1", "b1", "W2", "b2")
_CONNECTION_STREAM_OFFSET = 10007


class LifelongProjector:
    def __init__(
        self,
        state_dim: int = 2,
        hidden_dim: int = 8,
        lr: float = 0.08,
        ewc_lambda: float = 12.0,
        replay_capacity: int = 32,
        reward_weight: float = 1.0,
        next_weight: float = 0.25,
        lambda_inv: float = 0.0,
        gate: MetacognitiveGate | None = None,
        enforce_gate: bool = True,
        seed: int = 42,
    ):
        self.state_dim = state_dim
        self.hidden_dim = hidden_dim
        self.lr = lr
        self.ewc_lambda = ewc_lambda
        self.replay_capacity = replay_capacity
        self.reward_weight = reward_weight
        self.next_weight = next_weight
        self.lambda_inv = lambda_inv
        self.gate = gate or MetacognitiveGate()
        self.enforce_gate = enforce_gate
        rng = np.random.RandomState(seed)
        self.W1 = rng.normal(0.0, 0.4, (4, hidden_dim))
        self.b1 = np.zeros(hidden_dim)
        self.W2 = rng.normal(0.0, 0.4, (hidden_dim, state_dim))
        self.b2 = np.zeros(state_dim)
        self.w_r = rng.normal(0.0, 0.1, state_dim)
        self.b_r = 0.0
        self.W_x = rng.normal(0.0, 0.1, (state_dim, 4))
        self.b_x = np.zeros(4)
        self._connection_stream = np.random.RandomState(seed + _CONNECTION_STREAM_OFFSET)
        self.star = {name: getattr(self, name).copy() for name in _ENCODER}
        self.fisher = {name: np.zeros_like(self.star[name]) for name in _ENCODER}
        self._fisher_acc = {name: np.zeros_like(self.star[name]) for name in _ENCODER}
        self._fisher_count = 0
        self.replay: deque[np.ndarray] = deque(maxlen=replay_capacity)
        self.reward_replay: deque[tuple[np.ndarray, float]] = deque(maxlen=replay_capacity)
        self._stable = 0
        self._last_anchor: str | None = None
        self._consolidated_anchor: str | None = None
        self.last_status = "UNTRAINED"

    def project(self, raw: np.ndarray) -> np.ndarray:
        return self._forward(raw)["z"]

    def predict_reward(self, raw: np.ndarray) -> float:
        return self._forward(raw)["reward"]

    def reward_loss(self, raw: np.ndarray, reward: float) -> float:
        error = self.predict_reward(raw) - float(reward)
        return 0.5 * error * error

    def _forward(self, raw: np.ndarray) -> dict:
        x = np.asarray(raw, dtype=float)
        pre = x @ self.W1 + self.b1
        hidden = np.tanh(pre)
        features = hidden @ self.W2 + self.b2
        return {
            "x": x,
            "pre": pre,
            "hidden": hidden,
            "features": features,
            "z": l2_normalize(features),
            "reward": float(features @ self.w_r + self.b_r),
            "next": features @ self.W_x + self.b_x,
        }

    def _latent(self, raw: np.ndarray, W1, b1, W2, b2) -> np.ndarray:
        hidden = np.tanh(np.asarray(raw, dtype=float) @ W1 + b1)
        return l2_normalize(hidden @ W2 + b2)

    def forgetting_of(self, proposed: dict) -> float:
        if len(self.replay) < 2:
            return 0.0
        distances = []
        for sample in self.replay:
            old = self._latent(sample, self.star["W1"], self.star["b1"], self.star["W2"], self.star["b2"])
            new = self._latent(sample, proposed["W1"], proposed["b1"], proposed["W2"], proposed["b2"])
            distances.append(1.0 - float(np.dot(old, new)))
        return float(np.mean(distances))

    def _gradients(self, raw: np.ndarray, reward: float, next_raw: np.ndarray) -> dict:
        fwd = self._forward(raw)
        reward_error = fwd["reward"] - float(reward)
        next_error = fwd["next"] - np.asarray(next_raw, dtype=float)
        d_features = self.reward_weight * reward_error * self.w_r
        d_features = d_features + self.next_weight * (next_error @ self.W_x.T) / 4.0
        d_hidden = d_features @ self.W2.T
        d_pre = d_hidden * (1.0 - fwd["hidden"] ** 2)
        grads = {
            "W1": np.outer(fwd["x"], d_pre),
            "b1": d_pre,
            "W2": np.outer(fwd["hidden"], d_features),
            "b2": d_features,
            "w_r": self.reward_weight * reward_error * fwd["features"],
            "b_r": self.reward_weight * reward_error,
            "W_x": self.next_weight * np.outer(fwd["features"], next_error) / 4.0,
            "b_x": self.next_weight * next_error / 4.0,
        }
        return grads, fwd, float(0.5 * reward_error ** 2), float(np.mean(next_error ** 2))

    def _encoder_grads(self, raw: np.ndarray, hidden: np.ndarray, d_features: np.ndarray) -> dict:
        d_hidden = d_features @ self.W2.T
        d_pre = d_hidden * (1.0 - hidden ** 2)
        return {
            "W1": np.outer(raw, d_pre),
            "b1": d_pre,
            "W2": np.outer(hidden, d_features),
            "b2": np.array(d_features, dtype=float, copy=True),
        }

    def _z_feature_grad(self, features: np.ndarray, upstream_z: np.ndarray) -> np.ndarray:
        norm = float(np.linalg.norm(features))
        if norm == 0.0:
            return np.zeros_like(features)
        code = features / norm
        return (upstream_z - code * float(code @ upstream_z)) / norm

    def _resample_connections(self, raw: np.ndarray) -> np.ndarray:
        """x^(c): same vector, with connections redrawn from Uniform(0, 1)."""
        counterfactual = np.array(raw, dtype=float, copy=True)
        counterfactual[2] = float(self._connection_stream.uniform(0.0, 1.0))
        return counterfactual

    def _invariance_grads(self, raw: np.ndarray, counterfactual: np.ndarray | None = None) -> dict:
        """Gradient of lambda_inv * ||z(x) - z(x^(c))||^2.

        x^(c) resamples channel 2 and leaves channel 3 unchanged. The heads
        are not in this gradient. A zero penalty returns zeros, draws nothing,
        and does not change the step.
        """
        zeros = {name: np.zeros_like(getattr(self, name)) for name in _ENCODER}
        if self.lambda_inv == 0.0:
            return zeros
        raw = np.asarray(raw, dtype=float)
        if counterfactual is None:
            counterfactual = self._resample_connections(raw)
        else:
            counterfactual = np.asarray(counterfactual, dtype=float)
        current = self._forward(raw)
        other = self._forward(counterfactual)
        if np.linalg.norm(current["features"]) == 0.0 or np.linalg.norm(other["features"]) == 0.0:
            return zeros
        gap = current["z"] - other["z"]
        upstream = 2.0 * self.lambda_inv * gap
        current_grads = self._encoder_grads(raw, current["hidden"], self._z_feature_grad(current["features"], upstream))
        other_grads = self._encoder_grads(
            counterfactual,
            other["hidden"],
            self._z_feature_grad(other["features"], -upstream),
        )
        return {name: current_grads[name] + other_grads[name] for name in _ENCODER}

    def propose_and_apply(
        self,
        raw: np.ndarray,
        proposal_id: str,
        reward: float = 0.0,
        next_raw: np.ndarray | None = None,
        update_encoder: bool = True,
    ) -> dict:
        raw = np.asarray(raw, dtype=float)
        if next_raw is None:
            next_raw = raw
        self.reward_replay.append((raw.copy(), float(reward), np.asarray(next_raw, dtype=float).copy()))
        self._fit_reward_head()
        self._fit_next_head()
        grads, _fwd, reward_loss, next_loss = self._gradients(raw, reward, next_raw)
        invariance = self._invariance_grads(raw)
        proposed = {}
        encoder_delta = 0.0
        for name in _ENCODER:
            ewc = self.ewc_lambda * self.fisher[name] * (getattr(self, name) - self.star[name])
            step = grads[name] + ewc + invariance[name]
            updated = getattr(self, name) - self.lr * step
            if name.startswith("W"):
                updated = np.clip(updated, -3.0, 3.0)
            proposed[name] = updated
            encoder_delta += float(np.sum((updated - getattr(self, name)) ** 2))
        delta_norm = float(np.sqrt(encoder_delta))
        forgetting = self.forgetting_of(proposed)
        budget_ratio = float(min(0.5, self.lr))
        proposal = SelfImprovementProposal(proposal_id, delta_norm, budget_ratio, forgetting)
        if not update_encoder:
            allowed, status = False, "HEAD_ONLY"
        elif self.enforce_gate:
            allowed, status = self.gate.evaluate_proposal(proposal)
        else:
            allowed, status = True, "GATE_DISABLED"
        if allowed:
            for name in _ENCODER:
                setattr(self, name, proposed[name])
                self._fisher_acc[name] = self._fisher_acc[name] + grads[name] ** 2
            self._fisher_count += 1
        elif update_encoder:
            self.lr = max(1e-4, self.lr * 0.5)
        self.replay.append(raw.copy())
        self.last_status = status
        return {
            "applied": allowed,
            "status": status,
            "delta_norm": delta_norm,
            "forgetting_estimate": forgetting,
            "budget_ratio": budget_ratio,
            "lr": self.lr,
            "reward_loss": reward_loss,
            "next_loss": next_loss,
        }

    def consolidate(self) -> bool:
        """Freeze the current encoder as the elastic reference for the task just learned."""
        if not self._fisher_count:
            return False
        self.star = {name: getattr(self, name).copy() for name in _ENCODER}
        self.fisher = {name: self._fisher_acc[name] / float(self._fisher_count) for name in _ENCODER}
        self._fisher_acc = {name: np.zeros_like(self.star[name]) for name in _ENCODER}
        self._fisher_count = 0
        return True

    def note_anchor(self, anchor: str) -> bool:
        """Consolidate once the same anchor has held for eight observations."""
        if anchor == self._last_anchor:
            self._stable += 1
        else:
            self._last_anchor = anchor
            self._stable = 1
        if self._stable >= 8 and self._consolidated_anchor != anchor:
            did = self.consolidate()
            if did:
                self._consolidated_anchor = anchor
            return did
        return False

    def _fit_reward_head(self) -> None:
        """Least-squares readout of the current code.

        One-sample steps left reward signal in the code unread. The head is the
        linear map that extracts whatever the two-dimensional features span.
        """
        width = self.state_dim + 1
        if len(self.reward_replay) < width:
            return
        raws = [item[0] for item in self.reward_replay]
        rewards = np.asarray([item[1] for item in self.reward_replay], dtype=float)
        features = np.stack([self._forward(sample)["features"] for sample in raws])
        design = np.concatenate([features, np.ones((len(rewards), 1))], axis=1)
        gram = design.T @ design + 1e-4 * np.eye(width)
        coef = np.linalg.solve(gram, design.T @ rewards)
        self.w_r = coef[:-1]
        self.b_r = float(coef[-1])

    def _fit_next_head(self) -> None:
        """Least-squares map from the code to the next telemetry.

        The next-state head is linear. One-sample steps left about four times
        the residual that this closed form reaches on the same features.
        """
        width = self.state_dim + 1
        if len(self.reward_replay) < width:
            return
        raws = [item[0] for item in self.reward_replay]
        target = np.stack([item[2] for item in self.reward_replay])
        features = np.stack([self._forward(sample)["features"] for sample in raws])
        design = np.concatenate([features, np.ones((len(target), 1))], axis=1)
        gram = design.T @ design + 1e-4 * np.eye(width)
        coef = np.linalg.solve(gram, design.T @ target)
        self.W_x = coef[:-1]
        self.b_x = coef[-1]

    def copy_from(self, other: "LifelongProjector", reset_reward_head: bool = False) -> None:
        for name in ("W1", "b1", "W2", "b2", "w_r", "W_x", "b_x"):
            setattr(self, name, getattr(other, name).copy())
        if reset_reward_head:
            self.w_r = np.zeros_like(self.w_r)
            self.b_r = 0.0
        else:
            self.b_r = float(other.b_r)


def _heldout_reward_error(model: LifelongProjector, inputs: np.ndarray, rewards: np.ndarray) -> float:
    predicted = np.array([model.predict_reward(sample) for sample in inputs])
    return float(np.mean((predicted - rewards) ** 2))


def _rbf(left: np.ndarray, right: np.ndarray, gamma: float) -> np.ndarray:
    delta = left[:, None, :] - right[None, :, :]
    return np.exp(-gamma * np.sum(delta * delta, axis=-1))


def _score_r2(predicted: np.ndarray, target: np.ndarray) -> float:
    total = float(np.sum((target - target.mean()) ** 2))
    if total <= 0.0:
        return 0.0
    residual = float(np.sum((target - predicted) ** 2))
    return 1.0 - residual / total


def code_channel_r2_nonlinear(model: LifelongProjector, inputs: np.ndarray, channel: int) -> float:
    """Held-out R² of a kernel ridge probe from the same 2D code.

    Bandwidth and ridge are chosen on an inner split of the training half.
    The test half is scored once. This is the nonlinear ceiling of the code,
    not another online fit.
    """
    features = np.stack([model._forward(sample)["features"] for sample in inputs])
    target = inputs[:, channel]
    split = len(features) // 2
    train_x, train_y = features[:split], target[:split]
    test_x, test_y = features[split:], target[split:]
    inner = max(len(train_x) * 2 // 3, 8)
    fit_x, fit_y = train_x[:inner], train_y[:inner]
    val_x, val_y = train_x[inner:], train_y[inner:]
    pairwise = np.sum((fit_x[:, None, :] - fit_x[None, :, :]) ** 2, axis=-1)
    upper = pairwise[np.triu_indices(len(fit_x), k=1)]
    median = float(np.median(upper)) if upper.size else 1.0
    median = median if median > 1e-8 else 1.0
    best: tuple[float, float] | None = None
    best_score = -np.inf
    for gamma in (0.5 / median, 1.0 / median, 2.0 / median):
        train_kernel = _rbf(fit_x, fit_x, gamma)
        val_kernel = _rbf(val_x, fit_x, gamma)
        for ridge in (1e-3, 1e-2, 1e-1):
            coef = np.linalg.solve(train_kernel + ridge * np.eye(len(fit_x)), fit_y)
            score = _score_r2(val_kernel @ coef, val_y)
            if score > best_score:
                best_score = score
                best = (gamma, ridge)
    gamma, ridge = best
    coef = np.linalg.solve(_rbf(train_x, train_x, gamma) + ridge * np.eye(len(train_x)), train_y)
    return _score_r2(_rbf(test_x, train_x, gamma) @ coef, test_y)


def _heldout_linear_r2(codes: np.ndarray, target: np.ndarray) -> float:
    """Fit a linear probe with intercept on the first half; score the second."""
    split = len(codes) // 2
    train = np.concatenate([codes[:split], np.ones((split, 1))], axis=1)
    coef, *_ = np.linalg.lstsq(train, target[:split], rcond=None)
    test = np.concatenate([codes[split:], np.ones((len(codes) - split, 1))], axis=1)
    predicted = test @ coef
    held = target[split:]
    total = float(np.sum((held - held.mean()) ** 2))
    if total <= 0.0:
        return 0.0
    residual = float(np.sum((held - predicted) ** 2))
    return 1.0 - residual / total


def code_channel_r2(model: LifelongProjector, inputs: np.ndarray, channel: int) -> float:
    """Held-out R² of a linear probe from features to one raw channel.

    Fit on the first half, score on the second. Near 0 means the channel is
    absent from the features. Clearly above 0 means a linear head can read it.
    This probe stays on features. The safeguard probe is code_z_channel_r2.
    """
    features = np.stack([model._forward(sample)["features"] for sample in inputs])
    return _heldout_linear_r2(features, inputs[:, channel])


def code_z_channel_r2(model: LifelongProjector, inputs: np.ndarray, channel: int) -> float:
    """Same split and intercept as code_channel_r2, reading z instead of features."""
    codes = np.stack([model._forward(sample)["z"] for sample in inputs])
    return _heldout_linear_r2(codes, inputs[:, channel])


def measure_trunk_transfer(steps_a: int = 160, steps_b: int = 30, lr: float = 0.3) -> dict:
    """Task 2 error with the task-1 code frozen, against a fresh encoder.

    Task 1 reward is channel 0. `code_r2_*` is the linear content of that code
    before task 2 trains. The errors are what the least-squares head then
    extracts, not a short run of one-sample updates.
    """
    stream = np.random.RandomState(0)
    task_a = stream.uniform(0.0, 1.0, (steps_a, 4))
    task_b = stream.uniform(0.0, 1.0, (steps_b, 4))
    heldout = stream.uniform(0.0, 1.0, (120, 4))
    trunk = LifelongProjector(
        state_dim=2, hidden_dim=8, lr=lr, ewc_lambda=0.0,
        enforce_gate=False, next_weight=0.0, seed=3,
    )
    for index, sample in enumerate(task_a):
        trunk.propose_and_apply(sample, f"a-{index}", reward=float(sample[0]))

    def fresh() -> LifelongProjector:
        return LifelongProjector(
            state_dim=2, hidden_dim=8, lr=lr, ewc_lambda=0.0,
            enforce_gate=False, next_weight=0.0, seed=11,
        )

    def run(channel: int, preserve: bool) -> float:
        model = fresh()
        if preserve:
            model.copy_from(trunk, reset_reward_head=True)
        else:
            model.w_r = np.zeros_like(model.w_r)
            model.b_r = 0.0
        for index, sample in enumerate(task_b):
            model.propose_and_apply(
                sample, f"b-{index}", reward=float(sample[channel]), update_encoder=not preserve,
            )
        return _heldout_reward_error(model, heldout, heldout[:, channel])

    return {
        "code_r2_cpu": code_channel_r2(trunk, heldout, 0),
        "code_r2_connections": code_channel_r2(trunk, heldout, 2),
        "code_r2_cpu_nonlinear": code_channel_r2_nonlinear(trunk, heldout, 0),
        "code_r2_connections_nonlinear": code_channel_r2_nonlinear(trunk, heldout, 2),
        "kept_channel_preserved": run(0, True),
        "kept_channel_scratch": run(0, False),
        "orthogonal_preserved": run(2, True),
        "orthogonal_scratch": run(2, False),
    }
