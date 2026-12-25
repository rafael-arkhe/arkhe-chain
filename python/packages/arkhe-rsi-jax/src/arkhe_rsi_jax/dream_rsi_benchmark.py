"""Deterministic CPU Dream-RSI consolidation & meta-learning benchmark coupled to ``arkhe-chain``.

Evaluates genuine multi-task retention and forward transfer rather than synthetic
entropy loops or isolated scalar regression:
1. Consumes a scenario byte payload via ``arkhe_chain_bridge.world_model_simulate``
   (matching ``arkhe-chain/cognition/arkhe-world-model/src/lib.rs``) and derives
   deterministic JAX PRNGKeys from the resulting ``scenario_digest`` and ``forecast_digest``.
2. Trains a baseline interference-coupled neural model on Task A (prior skill).
3. Measures catastrophic forgetting under naive sequential adaptation on Task B.
4. Runs Dream-RSI consolidation (episodic replay of Task A + anchor-regularized
   interference meta-update while adapting to Task B) and evaluates both:
   - **Retention** on Task A vs naive sequential adaptation.
   - **Forward transfer** on a held-out meta-task Task C.
5. Emits canonical BLAKE3 digests (``baseline_ref``, ``candidate_ref``, ``evaluation_ref``,
   ``rollback_ref``) and builds an ``arkhe-learning`` ``Proposal`` / ``WorkerExecutionRecord``
   that preserves containment review and shadow-run policies.

Never publishes Nostr events to external relays.
"""

from __future__ import annotations

import argparse
import json
import math
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

os.environ.setdefault("JAX_PLATFORMS", "cpu")

import blake3
import jax
import jax.numpy as jnp
import numpy as np
from jax import jit, random, value_and_grad

from arkhe_rsi_jax import agi_params, arkhe_chain_bridge, rsi_evidence, rsi_numeric_guards

BENCHMARK_SCHEMA_VERSION = "arkhe.dream_rsi.benchmark.v1"
DEFAULT_SCENARIO_TEXT = "arkhe:dream-rsi:world-model:consolidation:v1:seed=42"
DEFAULT_CLIP_NORM = 5.0
DEFAULT_WEIGHT_DECAY = 1e-2
DEFAULT_MAX_WEIGHT_NORM = agi_params.MAX_WEIGHT_NORM
DEFAULT_MAX_SPECTRAL_NORM = 2.5


def _seed_u32_from_digest(digest_hex: str, offset: int = 0) -> int:
    raw = bytes.fromhex(digest_hex)
    slice_bytes = raw[offset : offset + 4]
    return int.from_bytes(slice_bytes, byteorder="big", signed=False)


def _hash_params(params: Mapping[str, jnp.ndarray]) -> str:
    """Compute deterministic BLAKE3 digest over canonical little-endian float32 parameters."""
    hasher = blake3.blake3()
    for name in sorted(params.keys()):
        arr = np.ascontiguousarray(np.asarray(params[name], dtype=np.float32), dtype="<f4")
        if not np.all(np.isfinite(arr)):
            raise ValueError(f"Non-finite parameter tensor in {name}")
        hasher.update(name.encode("ascii"))
        hasher.update(b":")
        hasher.update(arr.tobytes())
    return hasher.hexdigest()


def _init_model(key: jax.Array, in_dim: int, hidden_dim: int) -> dict[str, jnp.ndarray]:
    k1, k2, k3, k4 = random.split(key, 4)
    s_in = 1.0 / jnp.sqrt(float(in_dim))
    s_h = 1.0 / jnp.sqrt(float(hidden_dim))
    return {
        "W1": random.normal(k1, (in_dim, hidden_dim), dtype=jnp.float32) * s_in,
        "b1": jnp.zeros((hidden_dim,), dtype=jnp.float32),
        "B": random.normal(k2, (hidden_dim, hidden_dim), dtype=jnp.float32) * s_h * 0.5,
        "W2": random.normal(k3, (hidden_dim, hidden_dim), dtype=jnp.float32) * s_h,
        "b2": jnp.zeros((hidden_dim,), dtype=jnp.float32),
        "W_out": random.normal(k4, (hidden_dim,), dtype=jnp.float32) * s_h,
        "b_out": jnp.zeros((), dtype=jnp.float32),
    }


def _forward(params: Mapping[str, jnp.ndarray], x: jnp.ndarray) -> jnp.ndarray:
    """Interference-coupled two-layer residual MLP."""
    h1 = jnp.tanh(x @ params["W1"] + params["b1"])
    coupled = jnp.tanh((h1 @ params["B"]) * h1)
    h2 = jnp.tanh((h1 + coupled) @ params["W2"] + params["b2"])
    return h2 @ params["W_out"] + params["b_out"]


def _generate_task_datasets(
    scenario_digest: str,
    forecast_digest: str,
    *,
    in_dim: int = 8,
    n_train: int = 192,
    n_eval: int = 96,
) -> dict[str, tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray, jnp.ndarray]]:
    """Generate deterministic multi-task datasets seeded from world-model digests.

    - Task A: nonlinear target combining shared basis ``u_shared`` and Task-A projection ``v_a``.
    - Task B: shifted target sharing ``u_shared`` with a distinct Task-B projection ``v_b``.
    - Task C (held-out transfer): interpolates Task A and Task B over ``u_shared`` so a
      consolidated representation that retains A while adapting to B transfers positively.
    """
    k_root = random.PRNGKey(_seed_u32_from_digest(scenario_digest, 0))
    k_f = random.PRNGKey(_seed_u32_from_digest(forecast_digest, 4))
    k_u, k_a, k_b = random.split(k_root, 3)
    k_xa, k_xb, k_xc = random.split(k_f, 3)

    u_shared = random.normal(k_u, (in_dim,), dtype=jnp.float32) / jnp.sqrt(float(in_dim))
    v_a = random.normal(k_a, (in_dim,), dtype=jnp.float32) / jnp.sqrt(float(in_dim))
    v_b = random.normal(k_b, (in_dim,), dtype=jnp.float32) / jnp.sqrt(float(in_dim))

    def _target(x: jnp.ndarray, w_lin: jnp.ndarray) -> jnp.ndarray:
        z_shared = x @ u_shared
        z_lin = x @ w_lin
        return jnp.tanh(1.1 * z_shared) + 0.85 * z_lin

    def _split(key: jax.Array, w_lin: jnp.ndarray):
        k_tr, k_ev = random.split(key)
        x_tr = random.normal(k_tr, (n_train, in_dim), dtype=jnp.float32)
        y_tr = _target(x_tr, w_lin)
        x_ev = random.normal(k_ev, (n_eval, in_dim), dtype=jnp.float32)
        y_ev = _target(x_ev, w_lin)
        return x_tr, y_tr, x_ev, y_ev

    return {
        "task_a": _split(k_xa, v_a),
        "task_b": _split(k_xb, v_b),
        "task_c": _split(k_xc, 0.5 * (v_a + v_b)),
    }


def _mse(params: Mapping[str, jnp.ndarray], x: jnp.ndarray, y: jnp.ndarray) -> jnp.ndarray:
    pred = _forward(params, x)
    return jnp.mean((pred - y) ** 2)


def _compute_weight_norm(params: Mapping[str, jnp.ndarray]) -> float:
    sq_sum = sum(float(jnp.sum(v * v)) for v in params.values())
    if not math.isfinite(sq_sum):
        raise ValueError("Non-finite weight norm encountered")
    return math.sqrt(sq_sum)


def _train_single_task(
    params: dict[str, jnp.ndarray],
    x: jnp.ndarray,
    y: jnp.ndarray,
    *,
    steps: int,
    lr: float,
    stage: str = "single_task",
    guard_config: rsi_numeric_guards.NumericGuardConfig | None = None,
) -> dict[str, jnp.ndarray]:
    loss_and_grad = jit(value_and_grad(_mse))
    cfg = guard_config or rsi_numeric_guards.NumericGuardConfig()
    cur = dict(params)
    opt_state = rsi_numeric_guards.adamw_init(cur)
    for step_idx in range(1, steps + 1):
        loss_val, grads = loss_and_grad(cur, x, y)
        cur, opt_state, _ = rsi_numeric_guards.guarded_adamw_step(
            cur,
            loss_val,
            grads,
            opt_state,
            lr,
            step=step_idx,
            stage=stage,
            config=cfg,
        )
    return cur


def _train_dream_consolidation(
    baseline_params: dict[str, jnp.ndarray],
    x_a: jnp.ndarray,
    y_a: jnp.ndarray,
    x_b: jnp.ndarray,
    y_b: jnp.ndarray,
    *,
    steps: int,
    lr: float,
    replay_weight: float = 1.0,
    anchor_weight: float = 0.01,
    guard_config: rsi_numeric_guards.NumericGuardConfig | None = None,
) -> dict[str, jnp.ndarray]:
    """Dream-RSI consolidation: wake Task-B adaptation + episodic Task-A replay + anchor regularization."""

    def _dream_loss(p: Mapping[str, jnp.ndarray]) -> jnp.ndarray:
        loss_b = _mse(p, x_b, y_b)
        loss_replay_a = _mse(p, x_a, y_a)
        anchor_pen = sum(
            jnp.mean((p[k] - baseline_params[k]) ** 2) for k in baseline_params
        ) / float(len(baseline_params))
        return 0.5 * (loss_b + replay_weight * loss_replay_a) + anchor_weight * anchor_pen

    loss_and_grad = jit(value_and_grad(_dream_loss))
    cfg = guard_config or rsi_numeric_guards.NumericGuardConfig()
    cur = dict(baseline_params)
    opt_state = rsi_numeric_guards.adamw_init(cur)
    for step_idx in range(1, steps + 1):
        loss_val, grads = loss_and_grad(cur)
        cur, opt_state, _ = rsi_numeric_guards.guarded_adamw_step(
            cur,
            loss_val,
            grads,
            opt_state,
            lr,
            step=step_idx,
            stage="dream_consolidation",
            config=cfg,
        )
    return cur


def run_dream_rsi_benchmark(
    *,
    scenario: bytes = DEFAULT_SCENARIO_TEXT.encode("utf-8"),
    steps: int = 60,
    lr: float = 0.015,
    in_dim: int = 8,
    hidden_dim: int = 24,
) -> dict[str, Any]:
    """Execute the deterministic CPU Dream-RSI consolidation & transfer benchmark."""
    if steps < 10:
        raise ValueError(f"steps must be >= 10, got {steps}")
    if not math.isfinite(lr) or lr <= 0.0:
        raise ValueError(f"lr must be finite and positive, got {lr!r}")

    forecast, world_record = arkhe_chain_bridge.world_model_simulate(scenario)
    datasets = _generate_task_datasets(
        forecast.scenario_digest,
        forecast.forecast_digest,
        in_dim=in_dim,
    )
    xa_tr, ya_tr, xa_ev, ya_ev = datasets["task_a"]
    xb_tr, yb_tr, xb_ev, yb_ev = datasets["task_b"]
    _, _, xc_ev, yc_ev = datasets["task_c"]

    init_key = random.PRNGKey(_seed_u32_from_digest(forecast.scenario_digest, 8))
    init_params = _init_model(init_key, in_dim, hidden_dim)
    init_task_a_mse = float(_mse(init_params, xa_ev, ya_ev))
    if not math.isfinite(init_task_a_mse):
        raise ValueError(f"Non-finite initial Task A MSE: {init_task_a_mse!r}")
    guard_cfg = rsi_numeric_guards.NumericGuardConfig()

    # 1. Baseline training on Task A
    baseline_params = _train_single_task(
        init_params,
        xa_tr,
        ya_tr,
        steps=steps,
        lr=lr,
        stage="baseline",
        guard_config=guard_cfg,
    )
    baseline_weight_norm = _compute_weight_norm(baseline_params)
    if baseline_weight_norm > DEFAULT_MAX_WEIGHT_NORM + 1e-4:
        raise ValueError(
            f"Baseline weight_norm exceeded ceiling ({DEFAULT_MAX_WEIGHT_NORM}): {baseline_weight_norm}"
        )
    baseline_ref = _hash_params(baseline_params)
    rollback_ref = baseline_ref

    baseline_metrics = {
        "task_a_mse": float(_mse(baseline_params, xa_ev, ya_ev)),
        "task_b_mse": float(_mse(baseline_params, xb_ev, yb_ev)),
        "task_c_mse": float(_mse(baseline_params, xc_ev, yc_ev)),
    }
    if not all(math.isfinite(v) for v in baseline_metrics.values()):
        raise ValueError(f"Non-finite baseline metrics: {baseline_metrics!r}")

    # 2. Naive sequential adaptation on Task B (forgetting baseline)
    naive_params = _train_single_task(
        baseline_params,
        xb_tr,
        yb_tr,
        steps=steps,
        lr=lr,
        stage="naive_adapt",
        guard_config=guard_cfg,
    )
    naive_metrics = {
        "task_a_mse": float(_mse(naive_params, xa_ev, ya_ev)),
        "task_b_mse": float(_mse(naive_params, xb_ev, yb_ev)),
        "task_c_mse": float(_mse(naive_params, xc_ev, yc_ev)),
    }
    if not all(math.isfinite(v) for v in naive_metrics.values()):
        raise ValueError(f"Non-finite naive metrics: {naive_metrics!r}")

    # 3. Dream-RSI consolidation + meta-transfer
    consolidated_params = _train_dream_consolidation(
        baseline_params,
        xa_tr,
        ya_tr,
        xb_tr,
        yb_tr,
        steps=steps,
        lr=lr,
        guard_config=guard_cfg,
    )
    consolidated_weight_norm = _compute_weight_norm(consolidated_params)
    if consolidated_weight_norm > DEFAULT_MAX_WEIGHT_NORM + 1e-4:
        raise ValueError(
            f"Consolidated weight_norm exceeded ceiling ({DEFAULT_MAX_WEIGHT_NORM}): "
            f"{consolidated_weight_norm}"
        )
    candidate_ref = _hash_params(consolidated_params)
    consolidated_metrics = {
        "task_a_mse": float(_mse(consolidated_params, xa_ev, ya_ev)),
        "task_b_mse": float(_mse(consolidated_params, xb_ev, yb_ev)),
        "task_c_mse": float(_mse(consolidated_params, xc_ev, yc_ev)),
    }
    if not all(math.isfinite(v) for v in consolidated_metrics.values()):
        raise ValueError(f"Non-finite consolidated metrics: {consolidated_metrics!r}")

    retention_gain = naive_metrics["task_a_mse"] - consolidated_metrics["task_a_mse"]
    transfer_gain = baseline_metrics["task_c_mse"] - consolidated_metrics["task_c_mse"]

    # Fail-closed convergence gate: block LearningProposal / WorkerExecutionRecord on divergence
    if baseline_metrics["task_a_mse"] >= init_task_a_mse:
        raise ValueError(
            "Convergence failure: baseline Task A MSE did not improve over untrained init "
            f"({baseline_metrics['task_a_mse']:.6f} >= {init_task_a_mse:.6f}); "
            "blocking LearningProposal emission"
        )
    if consolidated_metrics["task_b_mse"] >= baseline_metrics["task_b_mse"]:
        raise ValueError(
            "Convergence failure: consolidated Task B MSE did not improve over baseline "
            f"({consolidated_metrics['task_b_mse']:.6f} >= {baseline_metrics['task_b_mse']:.6f}); "
            "blocking LearningProposal emission"
        )
    if retention_gain <= 0.0:
        raise ValueError(
            "Convergence failure: Dream consolidation failed to retain Task A over naive adaptation "
            f"(retention_gain={retention_gain:.6f}); blocking LearningProposal emission"
        )

    evaluation_summary = {
        "baseline": baseline_metrics,
        "consolidated": consolidated_metrics,
        "hidden_dim": int(hidden_dim),
        "in_dim": int(in_dim),
        "lr": float(lr),
        "naive": naive_metrics,
        "retention_gain": float(retention_gain),
        "scenario_digest": forecast.scenario_digest,
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "steps": int(steps),
        "transfer_gain": float(transfer_gain),
    }
    evaluation_ref = rsi_evidence.blake3_hex(rsi_evidence.canonical_json_bytes(evaluation_summary))

    proposal = arkhe_chain_bridge.LearningProposal(
        baseline_ref=baseline_ref,
        candidate_ref=candidate_ref,
        evaluation_ref=evaluation_ref,
        rollback_ref=rollback_ref,
    )
    learning_record = arkhe_chain_bridge.learning_propose(proposal)
    bridge_payload = arkhe_chain_bridge.build_bridge_payload(
        scenario=scenario,
        forecast=forecast,
        proposal=proposal,
        learning_record=learning_record,
    )

    return {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "world_model_forecast": {
            "scenario_digest": forecast.scenario_digest,
            "forecast_digest": forecast.forecast_digest,
            "uncertainty_bps": forecast.uncertainty_bps,
        },
        "world_model_record": world_record,
        "evaluation": evaluation_summary,
        "proposal": proposal.to_dict(),
        "learning_record": learning_record,
        "chain_bridge_payload": bridge_payload,
    }


def _cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run deterministic Dream-RSI consolidation/transfer benchmark and arkhe-chain bridge"
    )
    parser.add_argument(
        "--scenario",
        default=DEFAULT_SCENARIO_TEXT,
        help="Scenario string fed into arkhe-world-model simulation",
    )
    parser.add_argument("--steps", type=int, default=60, help="Optimization steps per stage")
    parser.add_argument("--lr", type=float, default=0.015, help="Adam learning rate")
    parser.add_argument(
        "--output",
        default=None,
        help="Optional path to write full benchmark + chain bridge JSON artifact",
    )
    parser.add_argument(
        "--verify-chain-dir",
        default=None,
        help="Optional path to arkhe-chain checkout to run Rust verify_rsi_bridge verification",
    )
    args = parser.parse_args(argv)

    result = run_dream_rsi_benchmark(
        scenario=args.scenario.encode("utf-8"),
        steps=args.steps,
        lr=args.lr,
    )
    ev = result["evaluation"]
    print(
        f"Dream-RSI benchmark complete: "
        f"retention_gain={ev['retention_gain']:+.4f}, "
        f"transfer_gain={ev['transfer_gain']:+.4f}, "
        f"proposal_id={result['learning_record']['execution_id']}"
    )

    if args.verify_chain_dir:
        verified = arkhe_chain_bridge.verify_bridge_with_arkhe_chain_rust(
            result["chain_bridge_payload"],
            args.verify_chain_dir,
        )
        result["rust_chain_verification"] = verified
        print(
            f"arkhe-chain Rust verification OK: "
            f"world={verified['world_model_record']['execution_id']}, "
            f"learning={verified['learning_record']['execution_id']}"
        )

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        print(f"Artifact written to {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
