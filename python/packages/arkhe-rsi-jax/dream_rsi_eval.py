"""Suite de avaliação Dream-RSI e meta-aprendizagem com handoff para ``arkhe-chain``.

Vai além dos laços sintéticos gaussianos de ``arkhe_rsi_v3_3.py`` e das tarefas
escalares de ``interference_transformer.py`` ao avaliar um modelo de membrana de
interferência em tarefas vetoriais multitarefa com mudança de distribuição:

1. **Baseline (``T_base``)**: treino inicial em múltiplas tarefas vetoriais com
   interações bilineares/não lineares e captura do checkpoint de rollback.
2. **Adaptação meta-aprendida (``T_shift``)**: adaptação rápida a tarefas sob
   mudança de distribuição (feature shift + rotação de interação), medindo ganho
   de adaptação e esquecimento em ``T_base``.
3. **Consolidação Dream-RSI (replay + âncora de rollback)**: consolidação por
   replay episódico intercalado (``T_base`` + ``T_shift``) com regularização
   elástica em direção ao checkpoint de rollback, recuperando retenção em
   ``T_base`` enquanto preserva adaptação em ``T_shift`` e generalização em
   ``T_heldout``.

Emite:
- Bundle canônico assinado ``arkhe.rsi.step_delta.v2`` (NIP-01/BIP-340 local;
  nunca publica em relays externos).
- Registro ``WorkerExecutionRecord`` compatível com
  ``arkhe-chain/schemas/worker-execution-record.schema.json`` e
  ``arkhe-chain/cognition/arkhe-learning/src/lib.rs``.
"""

from __future__ import annotations

import argparse
import datetime
import json
import math
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import agi_params  # noqa: E402
import arkhe_chain_handoff  # noqa: E402
import jax  # noqa: E402
import jax.numpy as jnp  # noqa: E402
import numpy as np  # noqa: E402
import rsi_evidence  # noqa: E402
import rsi_numeric_guards  # noqa: E402
from jax import jit, random, value_and_grad, vmap  # noqa: E402

SCRIPT_VERSION = "Dream-RSI-v1.0"
DEFAULT_DIM = 16
DEFAULT_OUT_DIM = 4
DEFAULT_SEED = 42
DEFAULT_BASE_STEPS = 40
DEFAULT_ADAPT_STEPS = 25
DEFAULT_DREAM_STEPS = 12
DEFAULT_BATCH_SIZE = 64
DEFAULT_LR = 0.03
DEFAULT_DREAM_LR = 0.015
DEFAULT_ANCHOR_WEIGHT = 0.05
DEFAULT_REPLAY_WEIGHT = 0.60
DEFAULT_N_SAMPLES = 8
DEFAULT_PERT = 0.5
DEFAULT_CLIP_NORM = 5.0
DEFAULT_WEIGHT_DECAY = 1e-2
DEFAULT_MAX_WEIGHT_NORM = agi_params.MAX_WEIGHT_NORM
DEFAULT_MAX_SPECTRAL_NORM = 2.5


@dataclass(frozen=True)
class DreamRSIState:
    """Estado de parâmetros compatível com o contrato ``rsi_evidence``."""

    B: jnp.ndarray
    W1: jnp.ndarray
    b1: jnp.ndarray
    W2: jnp.ndarray
    b2: jnp.ndarray
    Lambda: jnp.ndarray
    W_out: jnp.ndarray
    b_out: jnp.ndarray
    I: jnp.ndarray  # noqa: E741
    J: jnp.ndarray
    dim: int

    def as_checkpoint_dict(self) -> dict[str, np.ndarray]:
        return {
            "B": np.asarray(self.B, dtype=np.float32),
            "W1": np.asarray(self.W1, dtype=np.float32),
            "b1": np.asarray(self.b1, dtype=np.float32),
            "W2": np.asarray(self.W2, dtype=np.float32),
            "b2": np.asarray(self.b2, dtype=np.float32),
            "Lambda": np.asarray(self.Lambda, dtype=np.float32),
            "W_out": np.asarray(self.W_out, dtype=np.float32),
            "b_out": np.asarray(self.b_out, dtype=np.float32),
        }


def init_dream_state(
    key: jax.Array, dim: int = DEFAULT_DIM, out_dim: int = DEFAULT_OUT_DIM
) -> DreamRSIState:
    """Inicializa parâmetros da membrana de interferência e cabeça vetorial."""
    ks = random.split(key, 9)
    scale = 1.0 / jnp.sqrt(float(dim))
    return DreamRSIState(
        B=random.normal(ks[0], (dim, dim), dtype=jnp.float32) * (0.4 * scale),
        W1=random.normal(ks[1], (dim, dim), dtype=jnp.float32) * (0.5 * scale),
        b1=jnp.zeros((dim,), dtype=jnp.float32),
        W2=random.normal(ks[2], (dim, dim), dtype=jnp.float32) * (0.5 * scale),
        b2=jnp.zeros((dim,), dtype=jnp.float32),
        Lambda=random.normal(ks[3], (dim,), dtype=jnp.float32) * 0.2,
        W_out=random.normal(ks[4], (out_dim, dim), dtype=jnp.float32) * scale,
        b_out=jnp.zeros((out_dim,), dtype=jnp.float32),
        I=random.normal(ks[5], (dim,), dtype=jnp.float32) * 0.5,
        J=random.normal(ks[6], (dim,), dtype=jnp.float32) * 0.5,
        dim=int(dim),
    )


def _r_operator(
    x: jnp.ndarray, W1: jnp.ndarray, b1: jnp.ndarray, W2: jnp.ndarray, b2: jnp.ndarray
) -> jnp.ndarray:
    return jnp.tanh(W2 @ jnp.tanh(W1 @ x + b1) + b2)


def _membrane(
    x: jnp.ndarray,
    ctx: jnp.ndarray,
    B: jnp.ndarray,
    W1: jnp.ndarray,
    b1: jnp.ndarray,
    W2: jnp.ndarray,
    b2: jnp.ndarray,
) -> jnp.ndarray:
    bx = B @ x
    bc = B @ ctx
    return (
        _r_operator(bx + bc, W1, b1, W2, b2)
        - _r_operator(bx, W1, b1, W2, b2)
        - _r_operator(bc, W1, b1, W2, b2)
    )


def _forward_single(
    params: tuple[jnp.ndarray, ...],
    x: jnp.ndarray,
    ctx: jnp.ndarray,
) -> jnp.ndarray:
    B, W1, b1, W2, b2, Lambda, W_out, b_out = params
    eff_ctx = ctx + 0.1 * Lambda
    m_vec = _membrane(x, eff_ctx, B, W1, b1, W2, b2)
    feat = m_vec + 0.5 * jnp.tanh(B @ x)
    return W_out @ feat + b_out


def _predict_batch(
    params: tuple[jnp.ndarray, ...],
    xs: jnp.ndarray,
    ctxs: jnp.ndarray,
) -> jnp.ndarray:
    return vmap(lambda x, c: _forward_single(params, x, c))(xs, ctxs)


def _mse_loss(
    params: tuple[jnp.ndarray, ...],
    xs: jnp.ndarray,
    ctxs: jnp.ndarray,
    ys: jnp.ndarray,
) -> jnp.ndarray:
    preds = _predict_batch(params, xs, ctxs)
    return jnp.mean((preds - ys) ** 2)


def _sample_task_operators(
    key: jax.Array,
    *,
    dim: int,
    out_dim: int,
) -> tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray]:
    """Amostra operadores compartilhados (linear + interação bilinear) da família de tarefas."""
    k_w, k_u, k_v = random.split(key, 3)
    inv_sqrt = 1.0 / jnp.sqrt(float(dim))
    w_lin = random.normal(k_w, (out_dim, dim), dtype=jnp.float32) * inv_sqrt
    u_int = random.normal(k_u, (out_dim, dim), dtype=jnp.float32) * inv_sqrt
    v_int = random.normal(k_v, (out_dim, dim), dtype=jnp.float32) * inv_sqrt
    return w_lin, u_int, v_int


def _make_task_split(
    key: jax.Array,
    operators: tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray],
    *,
    n_examples: int,
    dim: int,
    shift_angle: float,
    context_bias: float,
) -> tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray]:
    """Gera split multitarefa vetorial com interações não lineares e shift controlado."""
    k_x, k_c = random.split(key, 2)
    w_lin, u_int, v_int = operators
    xs = random.normal(k_x, (n_examples, dim), dtype=jnp.float32) * 0.8
    ctxs = random.normal(k_c, (n_examples, dim), dtype=jnp.float32) * 0.6 + context_bias

    cos_a = jnp.cos(shift_angle)
    sin_a = jnp.sin(shift_angle)
    # Mistura linear + interação de segunda ordem dependente do contexto
    x_rot = cos_a * xs + sin_a * jnp.roll(xs, shift=1, axis=-1)
    lin_term = x_rot @ w_lin.T
    inter_term = jnp.tanh(x_rot @ u_int.T) * jnp.tanh(ctxs @ v_int.T)
    ys = 0.65 * lin_term + 0.85 * inter_term
    return xs, ctxs, ys


def _build_benchmarks(
    key: jax.Array,
    *,
    dim: int,
    out_dim: int,
    n_train: int,
    n_eval: int,
) -> dict[str, tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray]]:
    """Constrói famílias T_base, T_shift e T_heldout com operadores compartilhados."""
    k_ops, k_base_tr, k_base_ev, k_shift_tr, k_shift_ev, k_held = random.split(key, 6)
    operators = _sample_task_operators(k_ops, dim=dim, out_dim=out_dim)
    return {
        "base_train": _make_task_split(
            k_base_tr, operators, n_examples=n_train, dim=dim, shift_angle=0.0, context_bias=0.0
        ),
        "base_eval": _make_task_split(
            k_base_ev, operators, n_examples=n_eval, dim=dim, shift_angle=0.0, context_bias=0.0
        ),
        "shift_train": _make_task_split(
            k_shift_tr, operators, n_examples=n_train, dim=dim, shift_angle=1.15, context_bias=0.45
        ),
        "shift_eval": _make_task_split(
            k_shift_ev, operators, n_examples=n_eval, dim=dim, shift_angle=1.15, context_bias=0.45
        ),
        "heldout_eval": _make_task_split(
            k_held, operators, n_examples=n_eval, dim=dim, shift_angle=0.55, context_bias=0.22
        ),
    }


def _pack_params(state: DreamRSIState) -> tuple[jnp.ndarray, ...]:
    return (state.B, state.W1, state.b1, state.W2, state.b2, state.Lambda, state.W_out, state.b_out)


def _unpack_params(params: tuple[jnp.ndarray, ...], template: DreamRSIState) -> DreamRSIState:
    B, W1, b1, W2, b2, Lambda, W_out, b_out = params
    return DreamRSIState(
        B=B,
        W1=W1,
        b1=b1,
        W2=W2,
        b2=b2,
        Lambda=Lambda,
        W_out=W_out,
        b_out=b_out,
        I=template.I,
        J=template.J,
        dim=template.dim,
    )


def _state_diagnostics(
    state: DreamRSIState,
    key: jax.Array,
    n_samples: int = DEFAULT_N_SAMPLES,
    pert: float = DEFAULT_PERT,
) -> tuple[float, float, float, float]:
    """Calcula métricas físicas da membrana (S, P, V, eff_rank) para telemetria RSI."""
    keys = random.split(key, n_samples)

    def _sample_m(k: jax.Array) -> jnp.ndarray:
        k1, k2 = random.split(k)
        i_vec = state.Lambda + random.normal(k1, state.Lambda.shape) * pert
        j_vec = state.Lambda + random.normal(k2, state.Lambda.shape) * pert
        m_vec = _membrane(i_vec, j_vec, state.B, state.W1, state.b1, state.W2, state.b2)
        return m_vec / jnp.sqrt(jnp.dot(m_vec, m_vec) + 1e-10)

    u_mat = vmap(_sample_m)(keys)
    rho = u_mat.T @ u_mat
    rho = (rho + rho.T) * 0.5
    rho = rho / (jnp.trace(rho) + 1e-10)

    ev = jnp.linalg.eigvalsh(rho)
    mask = ev > 1e-12
    ev_safe = jnp.where(mask, ev, 1.0)
    entropy = float(-jnp.sum(jnp.where(mask, ev_safe * jnp.log(ev_safe), 0.0)))
    purity = float(jnp.clip(jnp.trace(rho @ rho), 1e-6, 1.0))
    eff_rank = float(1.0 / (purity + 1e-10))

    m_ref = _membrane(state.I, state.J, state.B, state.W1, state.b1, state.W2, state.b2)
    m2 = m_ref**2
    hi, lo = jnp.max(m2), jnp.min(m2)
    vis = float(jnp.clip((hi - lo) / (hi + lo + 1e-10), 0.0, 1.0))
    return max(entropy, 0.0), purity, vis, eff_rank


def _adam_init(
    params: tuple[jnp.ndarray, ...],
) -> rsi_numeric_guards.AdamWState:
    return rsi_numeric_guards.adamw_init(params)


def _all_finite(tensors: tuple[jnp.ndarray, ...]) -> bool:
    return all(bool(jnp.all(jnp.isfinite(x))) for x in tensors)


def _assert_finite_step(
    stage: str,
    step: int,
    loss_val: jnp.ndarray,
    grads: tuple[jnp.ndarray, ...],
) -> None:
    if not bool(jnp.isfinite(loss_val)):
        raise ValueError(f"Perda não finita em {stage} no passo {step}: {loss_val!r}")
    if not _all_finite(grads):
        raise ValueError(f"Gradientes não finitos em {stage} no passo {step}.")


def _assert_finite_params(stage: str, step: int, params: tuple[jnp.ndarray, ...]) -> None:
    if not _all_finite(params):
        raise ValueError(f"Parâmetros não finitos em {stage} no passo {step}.")


def _adam_step(
    params: tuple[jnp.ndarray, ...],
    grads: tuple[jnp.ndarray, ...],
    opt_state: rsi_numeric_guards.AdamWState,
    lr: float,
    *,
    loss: Any = 0.0,
    step: int | None = None,
    stage: str | None = None,
    config: rsi_numeric_guards.NumericGuardConfig | None = None,
) -> tuple[tuple[jnp.ndarray, ...], rsi_numeric_guards.AdamWState, float]:
    return rsi_numeric_guards.guarded_adamw_step(
        params,
        loss,
        grads,
        opt_state,
        lr,
        step=step,
        stage=stage,
        config=config,
    )


def _validate_aux_rand(aux_rand: bytes | None) -> bytes | None:
    if aux_rand is None:
        return None
    if not isinstance(aux_rand, (bytes, bytearray)) or len(aux_rand) != 32:
        raise rsi_evidence.SchemaValidationError(
            f"aux_rand deve conter exatamente 32 bytes, recebido: {type(aux_rand).__name__}"
        )
    return bytes(aux_rand)


@jit
def _grad_mse(
    params: tuple[jnp.ndarray, ...],
    xs: jnp.ndarray,
    ctxs: jnp.ndarray,
    ys: jnp.ndarray,
) -> tuple[jnp.ndarray, tuple[jnp.ndarray, ...]]:
    return value_and_grad(_mse_loss)(params, xs, ctxs, ys)


@jit
def _grad_consolidation(
    params: tuple[jnp.ndarray, ...],
    anchor_params: tuple[jnp.ndarray, ...],
    base_xs: jnp.ndarray,
    base_ctxs: jnp.ndarray,
    base_ys: jnp.ndarray,
    shift_xs: jnp.ndarray,
    shift_ctxs: jnp.ndarray,
    shift_ys: jnp.ndarray,
    replay_weight: float,
    anchor_weight: float,
) -> tuple[jnp.ndarray, tuple[jnp.ndarray, ...]]:
    def _obj(p: tuple[jnp.ndarray, ...]) -> jnp.ndarray:
        loss_base = _mse_loss(p, base_xs, base_ctxs, base_ys)
        loss_shift = _mse_loss(p, shift_xs, shift_ctxs, shift_ys)
        anchor_pen = sum(jnp.mean((a - b) ** 2) for a, b in zip(p, anchor_params))
        return (
            replay_weight * loss_base
            + (1.0 - replay_weight) * loss_shift
            + anchor_weight * anchor_pen
        )

    return value_and_grad(_obj)(params)


def _evaluate_stage(
    params: tuple[jnp.ndarray, ...],
    benchmarks: dict[str, tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray]],
) -> dict[str, float]:
    return {
        "base_loss": float(_mse_loss(params, *benchmarks["base_eval"])),
        "shift_loss": float(_mse_loss(params, *benchmarks["shift_eval"])),
        "heldout_loss": float(_mse_loss(params, *benchmarks["heldout_eval"])),
    }


def _prepare_dream_nostr_event(
    state: DreamRSIState,
    key: jax.Array,
    *,
    mode: str,
    private_key_hex: str,
    created_at: int | None = None,
    n_samples: int = DEFAULT_N_SAMPLES,
    aux_rand: bytes | None = None,
) -> dict[str, Any]:
    s_val, p_val, v_val, er_val = _state_diagnostics(state, key, n_samples=n_samples)
    ts_unix = (
        int(datetime.datetime.now(datetime.UTC).timestamp())
        if created_at is None
        else int(created_at)
    )
    ts_iso = (
        datetime.datetime.fromtimestamp(ts_unix, tz=datetime.UTC).isoformat().replace("+00:00", "Z")
    )
    header_digest = rsi_evidence.ZERO_DIGEST_HEX
    state_digest = rsi_evidence.compute_nostr_state_digest(
        bundle_header_digest=header_digest,
        dim=int(state.dim),
        effective_rank=er_val,
        lambda_ratio=None,
        mode=mode,
        purity=p_val,
        s_measure=s_val,
        timestamp=ts_iso,
        version=SCRIPT_VERSION,
        visibility=v_val,
    )
    content = {
        "bundle_header_digest": header_digest,
        "s_measure": s_val,
        "purity": p_val,
        "effective_rank": er_val,
        "visibility": v_val,
        "timestamp": ts_iso,
        "version": SCRIPT_VERSION,
        "dim": int(state.dim),
        "mode": mode,
        "schema_version": rsi_evidence.SCHEMA_VERSION,
        "state_digest": state_digest,
    }
    tags = [
        ["d", f"arkhe-rsi:{SCRIPT_VERSION}:{mode}"],
        ["schema", rsi_evidence.SCHEMA_VERSION],
    ]
    resolved_aux = _validate_aux_rand(aux_rand)
    return rsi_evidence.sign_nostr_event(
        content,
        private_key_hex,
        created_at=ts_unix,
        kind=rsi_evidence.NOSTR_KIND_RSI_EVIDENCE,
        tags=tags,
        aux_rand=resolved_aux,
    )


def run_dream_rsi_evaluation(
    *,
    seed: int = DEFAULT_SEED,
    dim: int = DEFAULT_DIM,
    out_dim: int = DEFAULT_OUT_DIM,
    base_steps: int = DEFAULT_BASE_STEPS,
    adapt_steps: int = DEFAULT_ADAPT_STEPS,
    dream_steps: int = DEFAULT_DREAM_STEPS,
    batch_size: int = DEFAULT_BATCH_SIZE,
    lr: float = DEFAULT_LR,
    dream_lr: float = DEFAULT_DREAM_LR,
    replay_weight: float = DEFAULT_REPLAY_WEIGHT,
    anchor_weight: float = DEFAULT_ANCHOR_WEIGHT,
    n_samples: int = DEFAULT_N_SAMPLES,
    nostr_private_key_hex: str | None = None,
    created_at: int | None = None,
    aux_rand: bytes | None = None,
) -> dict[str, Any]:
    """Executa avaliação determinística Dream-RSI + meta-aprendizagem e monta handoff."""
    if not math.isfinite(lr) or lr <= 0.0:
        raise ValueError(f"lr deve ser finito e positivo, recebido: {lr!r}")
    if not math.isfinite(dream_lr) or dream_lr <= 0.0:
        raise ValueError(f"dream_lr deve ser finito e positivo, recebido: {dream_lr!r}")

    explicit_aux_rand = _validate_aux_rand(aux_rand)
    guard_cfg = rsi_numeric_guards.NumericGuardConfig()

    root_key = random.PRNGKey(int(seed))
    k_init, k_data, k_diag, k_nostr = random.split(root_key, 4)

    init_state = init_dream_state(k_init, dim=dim, out_dim=out_dim)
    benchmarks = _build_benchmarks(
        k_data,
        dim=dim,
        out_dim=out_dim,
        n_train=max(batch_size * 2, 128),
        n_eval=max(batch_size * 2, 128),
    )

    # 1. Baseline em T_base
    params = _pack_params(init_state)
    opt_st = rsi_numeric_guards.adamw_init(params)
    for step in range(1, base_steps + 1):
        loss_val, grads = _grad_mse(params, *benchmarks["base_train"])
        params, opt_st, _ = rsi_numeric_guards.guarded_adamw_step(
            params,
            loss_val,
            grads,
            opt_st,
            lr,
            step=step,
            stage="baseline",
            config=guard_cfg,
        )

    baseline_state = _unpack_params(params, init_state)
    baseline_params = params
    baseline_metrics = _evaluate_stage(baseline_params, benchmarks)
    rsi_numeric_guards.assert_finite_metrics(baseline_metrics, stage="baseline")

    # 2. Adaptação meta-aprendida em T_shift
    adapted_params = baseline_params
    opt_ad = rsi_numeric_guards.adamw_init(adapted_params)
    for step in range(1, adapt_steps + 1):
        loss_val, grads = _grad_mse(adapted_params, *benchmarks["shift_train"])
        adapted_params, opt_ad, _ = rsi_numeric_guards.guarded_adamw_step(
            adapted_params,
            loss_val,
            grads,
            opt_ad,
            lr,
            step=step,
            stage="adapt",
            config=guard_cfg,
        )

    adapted_state = _unpack_params(adapted_params, init_state)
    adapted_raw = _evaluate_stage(adapted_params, benchmarks)
    rsi_numeric_guards.assert_finite_metrics(adapted_raw, stage="adapt")
    adapted_metrics = {
        **adapted_raw,
        "adaptation_gain": baseline_metrics["shift_loss"] - adapted_raw["shift_loss"],
        "forgetting_delta": adapted_raw["base_loss"] - baseline_metrics["base_loss"],
    }
    rsi_numeric_guards.assert_finite_metrics(adapted_metrics, stage="adapt")

    # 3. Consolidação Dream-RSI (replay episódico + âncora de rollback)
    dream_params = adapted_params
    opt_dr = rsi_numeric_guards.adamw_init(dream_params)
    hist: dict[str, list[Any]] = {
        "S": [],
        "P": [],
        "V": [],
        "eff_rank": [],
        "loss": [],
        "loss_delta": [],
        "grad_norm": [],
        "weight_norm": [],
        "states": [],
    }
    prev_loss: float | None = None
    diag_key = k_diag

    for step in range(1, dream_steps + 1):
        loss_val, grads = _grad_consolidation(
            dream_params,
            baseline_params,
            *benchmarks["base_train"],
            *benchmarks["shift_train"],
            replay_weight,
            anchor_weight,
        )
        dream_params, opt_dr, gnorm = rsi_numeric_guards.guarded_adamw_step(
            dream_params,
            loss_val,
            grads,
            opt_dr,
            dream_lr,
            step=step,
            stage="dream_consolidation",
            config=guard_cfg,
        )
        step_state = _unpack_params(dream_params, init_state)

        diag_key, step_diag_key = random.split(diag_key)
        s_val, p_val, v_val, er_val = _state_diagnostics(
            step_state, step_diag_key, n_samples=n_samples
        )
        loss_float = float(loss_val)
        loss_delta = 0.0 if prev_loss is None else loss_float - prev_loss
        prev_loss = loss_float
        w_norm = rsi_evidence.compute_weight_norm(step_state)
        if not all(
            math.isfinite(val)
            for val in (s_val, p_val, v_val, er_val, loss_float, loss_delta, gnorm, w_norm)
        ):
            raise ValueError(f"Métricas não finitas em dream_consolidation no passo {step}.")

        hist["S"].append(s_val)
        hist["P"].append(p_val)
        hist["V"].append(v_val)
        hist["eff_rank"].append(er_val)
        hist["loss"].append(loss_float)
        hist["loss_delta"].append(loss_delta)
        hist["grad_norm"].append(gnorm)
        hist["weight_norm"].append(w_norm)
        hist["states"].append(step_state)

    consolidated_state = hist["states"][-1]
    consolidated_raw = _evaluate_stage(dream_params, benchmarks)
    consolidated_metrics = {
        **consolidated_raw,
        "retention_recovery": adapted_raw["base_loss"] - consolidated_raw["base_loss"],
        "retention_ratio": baseline_metrics["base_loss"]
        / max(consolidated_raw["base_loss"], 1e-12),
        "heldout_gain": baseline_metrics["heldout_loss"] - consolidated_raw["heldout_loss"],
    }
    rsi_numeric_guards.assert_finite_metrics(consolidated_metrics, stage="consolidated")

    # 4. Evidência canônica assinada arkhe.rsi.step_delta.v2 (somente assinatura local)
    baseline_ref = arkhe_chain_handoff.compute_checkpoint_digest(
        baseline_state.as_checkpoint_dict()
    )
    candidate_ref = arkhe_chain_handoff.compute_checkpoint_digest(
        consolidated_state.as_checkpoint_dict()
    )
    rollback_ref = arkhe_chain_handoff.compute_rollback_checkpoint_digest(
        baseline_state.as_checkpoint_dict()
    )

    fixed_privkey = nostr_private_key_hex or os.environ.get("ARKHE_NOSTR_PRIVKEY_HEX")
    privkey = fixed_privkey or rsi_evidence.generate_nostr_private_key_hex()
    prepare_aux_rand: bytes | None = explicit_aux_rand
    bundle_aux_rand: bytes | None = explicit_aux_rand

    nostr_ev = _prepare_dream_nostr_event(
        consolidated_state,
        k_nostr,
        mode="dream_rsi",
        private_key_hex=privkey,
        created_at=created_at,
        n_samples=n_samples,
        aux_rand=prepare_aux_rand,
    )
    alignment_metrics, coupled_trajectory = rsi_evidence.derive_alignment_and_coupled_trajectory(
        hist, mode="dream_rsi"
    )
    extensions = rsi_evidence.build_extensions_attachment(
        alignment_metrics=alignment_metrics,
        coupled_trajectory=coupled_trajectory,
    )
    ext_digest = rsi_evidence.compute_extensions_digest(extensions)
    evidence_bundle = rsi_evidence.build_evidence_bundle(
        initial_state=adapted_state,
        hist=hist,
        script_version=SCRIPT_VERSION,
        mode="dream_rsi",
        optimizer="adam",
        dim=int(dim),
        n_samples=int(n_samples),
        seed=int(seed),
        nostr_event=nostr_ev,
        nostr_private_key_hex=privkey,
        created_at=created_at,
        aux_rand=bundle_aux_rand,
        extensions_digest=ext_digest,
    )

    # 5. Handoff WorkerExecutionRecord para arkhe-chain
    baseline_ref = arkhe_chain_handoff.compute_checkpoint_digest(
        baseline_state.as_checkpoint_dict()
    )
    candidate_ref = arkhe_chain_handoff.compute_checkpoint_digest(
        consolidated_state.as_checkpoint_dict()
    )
    evaluation_ref = arkhe_chain_handoff.compute_evidence_bundle_digest(
        evidence_bundle,
        trusted_pubkeys={evidence_bundle["nostr_event"]["pubkey"]},
    )
    worker_record = arkhe_chain_handoff.build_worker_execution_record(
        baseline_ref=baseline_ref,
        candidate_ref=candidate_ref,
        evaluation_ref=evaluation_ref,
        rollback_ref=rollback_ref,
    )

    report = {
        "script_version": SCRIPT_VERSION,
        "seed": int(seed),
        "dim": int(dim),
        "out_dim": int(out_dim),
        "base_steps": int(base_steps),
        "adapt_steps": int(adapt_steps),
        "dream_steps": int(dream_steps),
        "metrics": {
            "baseline": baseline_metrics,
            "adapted": adapted_metrics,
            "consolidated": consolidated_metrics,
        },
        "handoff_refs": {
            "baseline_ref": baseline_ref,
            "candidate_ref": candidate_ref,
            "evaluation_ref": evaluation_ref,
            "rollback_ref": rollback_ref,
        },
        "worker_execution_id": worker_record["execution_id"],
    }

    return {
        "report": report,
        "evidence_bundle": evidence_bundle,
        "extensions": extensions,
        "worker_record": worker_record,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Benchmark Dream-RSI + meta-aprendizagem com evidência v2 e handoff arkhe-chain"
    )
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--dim", type=int, default=DEFAULT_DIM)
    parser.add_argument("--out-dim", type=int, default=DEFAULT_OUT_DIM)
    parser.add_argument("--base-steps", type=int, default=DEFAULT_BASE_STEPS)
    parser.add_argument("--adapt-steps", type=int, default=DEFAULT_ADAPT_STEPS)
    parser.add_argument("--dream-steps", type=int, default=DEFAULT_DREAM_STEPS)
    parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE)
    parser.add_argument("--lr", type=float, default=DEFAULT_LR)
    parser.add_argument("--dream-lr", type=float, default=DEFAULT_DREAM_LR)
    parser.add_argument("--replay-weight", type=float, default=DEFAULT_REPLAY_WEIGHT)
    parser.add_argument("--anchor-weight", type=float, default=DEFAULT_ANCHOR_WEIGHT)
    parser.add_argument("--ensemble", type=int, default=DEFAULT_N_SAMPLES)
    parser.add_argument(
        "--nostr-privkey",
        default=None,
        help="Chave privada Nostr BIP-340 em hexadecimal (64 caracteres) para assinatura local.",
    )
    parser.add_argument(
        "--created-at",
        type=int,
        default=None,
        help="Timestamp Unix (UTC) opcional para reprodução determinística do evento Nostr.",
    )
    parser.add_argument(
        "--evidence-out",
        default=None,
        help="Caminho para gravar o bundle assinado arkhe.rsi.step_delta.v2 (JSON).",
    )
    parser.add_argument(
        "--extensions-out",
        default=None,
        help="Caminho opcional para gravar o anexo canônico rsi_extensions.v1 (JSON).",
    )
    parser.add_argument(
        "--handoff-out",
        default=None,
        help="Caminho para gravar o WorkerExecutionRecord compatível com arkhe-chain (JSON).",
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="Caminho opcional para gravar o relatório de métricas Dream-RSI (JSON).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    result = run_dream_rsi_evaluation(
        seed=args.seed,
        dim=args.dim,
        out_dim=args.out_dim,
        base_steps=args.base_steps,
        adapt_steps=args.adapt_steps,
        dream_steps=args.dream_steps,
        batch_size=args.batch_size,
        lr=args.lr,
        dream_lr=args.dream_lr,
        replay_weight=args.replay_weight,
        anchor_weight=args.anchor_weight,
        n_samples=args.ensemble,
        nostr_private_key_hex=args.nostr_privkey,
        created_at=args.created_at,
    )

    m = result["report"]["metrics"]
    print("=" * 70)
    print(f"{SCRIPT_VERSION} — seed={args.seed} dim={args.dim} out_dim={args.out_dim}")
    print("=" * 70)
    print(
        f"Baseline     | base={m['baseline']['base_loss']:.4f} "
        f"shift={m['baseline']['shift_loss']:.4f} "
        f"heldout={m['baseline']['heldout_loss']:.4f}"
    )
    print(
        f"Adapted      | base={m['adapted']['base_loss']:.4f} "
        f"shift={m['adapted']['shift_loss']:.4f} "
        f"heldout={m['adapted']['heldout_loss']:.4f} "
        f"(adapt_gain={m['adapted']['adaptation_gain']:+.4f})"
    )
    print(
        f"Consolidated | base={m['consolidated']['base_loss']:.4f} "
        f"shift={m['consolidated']['shift_loss']:.4f} "
        f"heldout={m['consolidated']['heldout_loss']:.4f} "
        f"(retention_recovery={m['consolidated']['retention_recovery']:+.4f})"
    )
    print(f"Handoff ID   | {result['worker_record']['execution_id']}")

    if args.evidence_out:
        ev_path = rsi_evidence.write_evidence_bundle(args.evidence_out, result["evidence_bundle"])
        ext_out_path = args.extensions_out or rsi_evidence.default_extensions_path(
            args.evidence_out
        )
        written_ext = rsi_evidence.write_extensions_attachment(ext_out_path, result["extensions"])
        print(f"Evidência v2 salva em {ev_path}")
        print(f"Anexo rsi_extensions.v1 salvo em {written_ext}")
    if args.handoff_out:
        ho_path = arkhe_chain_handoff.write_worker_execution_record(
            args.handoff_out, result["worker_record"]
        )
        print(f"WorkerExecutionRecord salvo em {ho_path}")
    if args.report_out:
        rp_path = Path(args.report_out)
        rp_path.parent.mkdir(parents=True, exist_ok=True)
        rp_path.write_text(
            json.dumps(result["report"], indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"Relatório Dream-RSI salvo em {rp_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
