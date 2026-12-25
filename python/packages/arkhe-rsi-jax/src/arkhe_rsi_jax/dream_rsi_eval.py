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
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypedDict

import jax
import jax.numpy as jnp
import numpy as np
from jax import jit, random, value_and_grad, vmap

from arkhe_rsi_jax import (
    agi_params,
    arkhe_chain_handoff,
    rsi_core,
    rsi_evidence,
    rsi_numeric_guards,
)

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
DEFAULT_MAX_ECE_REGRESSION_BPS = rsi_evidence.DEFAULT_MAX_ECE_REGRESSION_BPS
DEFAULT_MAX_ECE_BPS = 10_000
DEFAULT_NOMINAL_COVERAGE_BPS = rsi_evidence.DEFAULT_NOMINAL_COVERAGE_BPS
DEFAULT_MAX_COVERAGE_EROSION_BPS = rsi_evidence.DEFAULT_MAX_COVERAGE_EROSION_BPS
DEFAULT_MIN_CONFORMAL_CALIBRATION_SIZE = rsi_evidence.DEFAULT_MIN_CONFORMAL_CALIBRATION_SIZE
DEFAULT_CONFORMAL_MAX_WEIGHT_RATIO = 10.0
DEFAULT_ACAL_PROVENANCE = "in_memory_simulation"
DEFAULT_ACAL_TAU_STATUS = "DERIVADO"
DREAM_RSI_ACAL_METRICS_KEY = "acal_calibration"
DREAM_RSI_ACAL_IPC_KEY = "acal_ipc_calibration"


class DreamRSIEvaluationResult(TypedDict):
    """Contrato unificado de retorno de ``run_dream_rsi_evaluation``.

    - ``acal_calibration`` carrega ``AcalCalibrationMetrics`` (mesmo esquema de
      ``report["acal_calibration"]`` e ``extensions["acal_calibration"]``).
    - ``acal_ipc_calibration`` carrega o bloco assinado ``acal-ipc/v2`` (mesmo
      esquema de ``extensions["acal_ipc_calibration"]``, cujo
      ``calibration_report`` é exposto em ``report["acal_ipc_calibration"]``).
    """

    aborted: bool
    abort_reason: str | None
    acal_gate: dict[str, Any]
    report: dict[str, Any]
    evidence_bundle: dict[str, Any]
    extensions: dict[str, Any]
    worker_record: dict[str, Any] | None
    acal_calibration: dict[str, Any]
    acal_ipc_calibration: dict[str, Any] | None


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


def _lesion_membrane_params(params: tuple[jnp.ndarray, ...]) -> tuple[jnp.ndarray, ...]:
    """Aplica lesão controlada na membrana de interferência (zera W2, b2 e Lambda)."""
    B, W1, b1, W2, b2, Lambda, W_out, b_out = params
    return (
        B,
        W1,
        b1,
        jnp.zeros_like(W2),
        jnp.zeros_like(b2),
        jnp.zeros_like(Lambda),
        W_out,
        b_out,
    )


def _compute_calibration_error_threshold(
    baseline_params: tuple[jnp.ndarray, ...],
    benchmarks: dict[str, tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray]],
) -> float:
    """Calcula limiar determinístico de erro (mediana no split ``base_eval``)."""
    base_ev_xs, base_ev_ctxs, base_ev_ys = benchmarks["base_eval"]
    base_ev_preds = np.asarray(
        _predict_batch(baseline_params, base_ev_xs, base_ev_ctxs), dtype=np.float64
    )
    base_ev_err = np.mean((base_ev_preds - np.asarray(base_ev_ys, dtype=np.float64)) ** 2, axis=-1)
    return max(float(np.median(base_ev_err)), 1e-6)


def _compute_ablation_delta_e6(
    params: tuple[jnp.ndarray, ...],
    benchmarks: dict[str, tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray]],
) -> int:
    """Calcula delta de ablação pareada (``lesioned_mse - full_mse``) em ponto fixo e6."""
    xs, ctxs, ys = benchmarks["heldout_eval"]
    preds_np = np.asarray(_predict_batch(params, xs, ctxs), dtype=np.float64)
    lesioned_np = np.asarray(
        _predict_batch(_lesion_membrane_params(params), xs, ctxs), dtype=np.float64
    )
    ys_np = np.asarray(ys, dtype=np.float64)
    full_mse = float(np.mean((preds_np - ys_np) ** 2))
    lesioned_mse = float(np.mean((lesioned_np - ys_np) ** 2))
    return rsi_evidence.scale_metric(lesioned_mse - full_mse)


def _build_stage_probe_acal_ipc(
    *,
    stage_losses: Mapping[str, float],
    provenance: str = DEFAULT_ACAL_PROVENANCE,
    tau_status: str = DEFAULT_ACAL_TAU_STATUS,
) -> dict[str, Any]:
    """Constrói envelope mínimo ``acal-ipc/v2`` para medição determinística por etapa."""
    heldout_loss = float(stage_losses.get("heldout_loss", 0.0))
    return _build_dream_acal_telemetry_ipc(
        step_index=1,
        consolidated_metrics={"retention_recovery": 0.0, "heldout_loss": heldout_loss},
        baseline_metrics={"heldout_loss": heldout_loss},
        hist={"V": [], "P": []},
        ece_bps=None,
        provenance=provenance,
        tau_status=tau_status,
    )


def _evaluate_acal_calibration(
    params: tuple[jnp.ndarray, ...],
    benchmarks: dict[str, tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray]],
    *,
    train_split: tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray],
    error_threshold: float,
    cohort_label: str,
    stage_losses: Mapping[str, float],
    seed_count: int = 1,
    provenance: str = DEFAULT_ACAL_PROVENANCE,
    tau_status: str = DEFAULT_ACAL_TAU_STATUS,
    nominal_coverage_bps: int = DEFAULT_NOMINAL_COVERAGE_BPS,
    max_coverage_erosion_bps: int = DEFAULT_MAX_COVERAGE_EROSION_BPS,
) -> tuple[rsi_evidence.AcalCalibrationMetrics, list[tuple[int, bool]]]:
    """Deriva ECE (bps), Brier (ppm), cobertura conformal sob shift e delta de ablação pareada."""
    cal_preds = _stage_calibration_predictions(
        params,
        train_split,
        benchmarks["heldout_eval"],
        error_threshold=error_threshold,
    )
    probe_ipc = _build_stage_probe_acal_ipc(
        stage_losses=stage_losses,
        provenance=provenance,
        tau_status=tau_status,
    )
    cal_report = rsi_evidence.verify_acal_rsi_calibration(
        probe_ipc,
        cal_preds,
        cohort_label=cohort_label,
        minimum_samples=min(16, len(cal_preds)),
    )
    ablation_delta_e6 = _compute_ablation_delta_e6(params, benchmarks)
    conformal_shift = _stage_conformal_shift_metrics(
        params,
        benchmarks,
        nominal_coverage_bps=nominal_coverage_bps,
        max_coverage_erosion_bps=max_coverage_erosion_bps,
    )
    metrics = rsi_evidence.AcalCalibrationMetrics(
        ece_bps=int(cal_report["ece_bps"]),
        brier_ppm=int(cal_report["brier_ppm"]),
        ablation_delta_e6=ablation_delta_e6,
        seed_count=int(seed_count),
        provenance=provenance,
        tau_status=tau_status,
        conformal_shift=conformal_shift,
    )
    metrics.validate()
    return metrics, cal_preds


def _resolve_stage_calibration(
    stage_name: str,
    params: tuple[jnp.ndarray, ...],
    benchmarks: dict[str, tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray]],
    stage_losses: Mapping[str, float],
    *,
    train_split: tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray],
    error_threshold: float,
    cohort_label: str,
    calibration_evaluator: (
        Callable[
            [
                str,
                tuple[jnp.ndarray, ...],
                dict[str, tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray]],
                Mapping[str, float],
            ],
            rsi_evidence.AcalCalibrationMetrics | Mapping[str, Any],
        ]
        | None
    ) = None,
    seed_count: int = 1,
    provenance: str = DEFAULT_ACAL_PROVENANCE,
    tau_status: str = DEFAULT_ACAL_TAU_STATUS,
    nominal_coverage_bps: int = DEFAULT_NOMINAL_COVERAGE_BPS,
    max_coverage_erosion_bps: int = DEFAULT_MAX_COVERAGE_EROSION_BPS,
) -> tuple[rsi_evidence.AcalCalibrationMetrics, list[tuple[int, bool]] | None]:
    if calibration_evaluator is not None:
        raw = calibration_evaluator(stage_name, params, benchmarks, stage_losses)
        return rsi_evidence.AcalCalibrationMetrics.coerce(raw), None
    return _evaluate_acal_calibration(
        params,
        benchmarks,
        train_split=train_split,
        error_threshold=error_threshold,
        cohort_label=cohort_label,
        stage_losses=stage_losses,
        seed_count=seed_count,
        provenance=provenance,
        tau_status=tau_status,
        nominal_coverage_bps=nominal_coverage_bps,
        max_coverage_erosion_bps=max_coverage_erosion_bps,
    )


def _evaluate_stage(
    params: tuple[jnp.ndarray, ...],
    benchmarks: dict[str, tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray]],
    *,
    stage_name: str = "stage",
    train_split: tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray],
    error_threshold: float,
    cohort_label: str,
    calibration_evaluator: (
        Callable[
            [
                str,
                tuple[jnp.ndarray, ...],
                dict[str, tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray]],
                Mapping[str, float],
            ],
            rsi_evidence.AcalCalibrationMetrics | Mapping[str, Any],
        ]
        | None
    ) = None,
    seed_count: int = 1,
    provenance: str = DEFAULT_ACAL_PROVENANCE,
    tau_status: str = DEFAULT_ACAL_TAU_STATUS,
    nominal_coverage_bps: int = DEFAULT_NOMINAL_COVERAGE_BPS,
    max_coverage_erosion_bps: int = DEFAULT_MAX_COVERAGE_EROSION_BPS,
) -> tuple[
    dict[str, float | int], rsi_evidence.AcalCalibrationMetrics, list[tuple[int, bool]] | None
]:
    losses: dict[str, float] = {
        "base_loss": float(_mse_loss(params, *benchmarks["base_eval"])),
        "shift_loss": float(_mse_loss(params, *benchmarks["shift_eval"])),
        "heldout_loss": float(_mse_loss(params, *benchmarks["heldout_eval"])),
    }
    cal, cal_preds = _resolve_stage_calibration(
        stage_name,
        params,
        benchmarks,
        losses,
        train_split=train_split,
        error_threshold=error_threshold,
        cohort_label=cohort_label,
        calibration_evaluator=calibration_evaluator,
        seed_count=seed_count,
        provenance=provenance,
        tau_status=tau_status,
        nominal_coverage_bps=nominal_coverage_bps,
        max_coverage_erosion_bps=max_coverage_erosion_bps,
    )
    metrics: dict[str, float | int] = {
        **losses,
        "ece_bps": cal.ece_bps,
        "brier_ppm": cal.brier_ppm,
        "ablation_delta_e6": cal.ablation_delta_e6,
    }
    if cal.conformal_shift is not None:
        metrics["empirical_coverage_bps"] = cal.conformal_shift.empirical_coverage_bps
        metrics["shift_coverage_bps"] = cal.conformal_shift.shift_coverage_bps
    return metrics, cal, cal_preds


def _sample_perturbation_uncertainty(
    params: tuple[jnp.ndarray, ...],
    xs: jnp.ndarray,
    ctxs: jnp.ndarray,
    *,
    eps_scale: float = 0.08,
) -> tuple[np.ndarray, np.ndarray]:
    """Calcula predições centrais e incerteza epistêmica por perturbação determinística de contexto.

    Usa exclusivamente as entradas ``(xs, ctxs)`` sem consultar alvos ``ys``.
    """
    base_preds = _predict_batch(params, xs, ctxs)
    dim = int(ctxs.shape[-1])
    idx = jnp.arange(dim, dtype=jnp.float32)
    pert_vectors = (
        jnp.sin(idx + 0.5) * eps_scale,
        jnp.cos(idx + 0.5) * eps_scale,
        jnp.sin(2.0 * idx + 1.0) * eps_scale,
        jnp.cos(2.0 * idx + 1.0) * eps_scale,
    )
    perturbed = jnp.stack(
        [_predict_batch(params, xs, ctxs + pv[None, :]) for pv in pert_vectors],
        axis=0,
    )
    variance = jnp.mean(jnp.var(perturbed, axis=0), axis=-1)
    return np.asarray(base_preds, dtype=np.float64), np.asarray(variance, dtype=np.float64)


def _fit_calibration_scale(
    variances: np.ndarray,
    observed: np.ndarray,
) -> float:
    """Ajusta escala escalar de calibração (temperature scaling) no split de treino."""
    med_var = float(np.median(variances))
    base_scale = max(med_var, 1e-6)
    best_scale = base_scale
    best_brier = float("inf")
    obs_f = observed.astype(np.float64)
    for mult in (0.125, 0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 16.0):
        scale = base_scale * mult
        probs = np.clip(np.exp(-variances / scale), 0.05, 0.95)
        brier = float(np.mean((probs - obs_f) ** 2))
        if brier < best_brier:
            best_brier = brier
            best_scale = scale
    return best_scale


def _stage_calibration_predictions(
    params: tuple[jnp.ndarray, ...],
    train_split: tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray],
    eval_split: tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray],
    *,
    error_threshold: float,
) -> list[tuple[int, bool]]:
    """Deriva pares binários ``(predicted_bps, observed)`` calibrados em ponto fixo."""
    tr_xs, tr_ctxs, tr_ys = train_split
    tr_preds, tr_vars = _sample_perturbation_uncertainty(params, tr_xs, tr_ctxs)
    tr_err = np.mean((tr_preds - np.asarray(tr_ys, dtype=np.float64)) ** 2, axis=-1)
    tr_obs = tr_err <= error_threshold
    scale = _fit_calibration_scale(tr_vars, tr_obs)

    ev_xs, ev_ctxs, ev_ys = eval_split
    ev_preds, ev_vars = _sample_perturbation_uncertainty(params, ev_xs, ev_ctxs)
    ev_err = np.mean((ev_preds - np.asarray(ev_ys, dtype=np.float64)) ** 2, axis=-1)
    ev_obs = ev_err <= error_threshold
    ev_probs = np.clip(np.exp(-ev_vars / scale), 0.05, 0.95)

    return [
        (int(round(float(prob) * 10_000.0)), bool(obs))
        for prob, obs in zip(ev_probs, ev_obs, strict=True)
    ]


def _compute_conformal_nonconformity_scores(
    params: tuple[jnp.ndarray, ...],
    split: tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray],
    *,
    scale_floor: float = 1e-3,
) -> np.ndarray:
    """Calcula escores determinísticos de não-conformidade normalizados por incerteza epistêmica."""
    xs, ctxs, ys = split
    preds, variances = _sample_perturbation_uncertainty(params, xs, ctxs)
    err = np.mean((preds - np.asarray(ys, dtype=np.float64)) ** 2, axis=-1)
    return np.sqrt(np.maximum(err, 0.0)) / (np.sqrt(np.maximum(variances, 0.0)) + scale_floor)


def _compute_shift_likelihood_weights(
    cal_ctxs: jnp.ndarray,
    eval_ctxs: jnp.ndarray,
    *,
    max_weight_ratio: float = DEFAULT_CONFORMAL_MAX_WEIGHT_RATIO,
) -> tuple[np.ndarray, np.ndarray]:
    """Estima pesos positivos finitos de razão de verossimilhança para conformal ponderado (Tibshirani et al.)."""
    cal_np = np.asarray(cal_ctxs, dtype=np.float64)
    ev_np = np.asarray(eval_ctxs, dtype=np.float64)
    cal_mean = np.mean(cal_np, axis=0)
    ev_mean = np.mean(ev_np, axis=0)
    cal_var = np.maximum(np.var(cal_np, axis=0), 1e-4)
    ev_var = np.maximum(np.var(ev_np, axis=0), 1e-4)

    def _diag_gaussian_log_ratio(points: np.ndarray) -> np.ndarray:
        log_p_ev = -0.5 * np.sum(
            ((points - ev_mean) ** 2) / ev_var + np.log(ev_var),
            axis=-1,
        )
        log_p_cal = -0.5 * np.sum(
            ((points - cal_mean) ** 2) / cal_var + np.log(cal_var),
            axis=-1,
        )
        return log_p_ev - log_p_cal

    raw_cal = _diag_gaussian_log_ratio(cal_np)
    raw_ev = _diag_gaussian_log_ratio(ev_np)
    center = float(np.median(np.concatenate([raw_cal, raw_ev])))
    half_bound = 0.5 * math.log(max(float(max_weight_ratio), 1.0))
    cal_w = np.exp(np.clip(raw_cal - center, -half_bound, half_bound))
    ev_w = np.exp(np.clip(raw_ev - center, -half_bound, half_bound))
    return cal_w, ev_w


def _weighted_conformal_coverage_bps(
    cal_scores: np.ndarray,
    cal_weights: np.ndarray,
    eval_scores: np.ndarray,
    eval_weights: np.ndarray,
    *,
    nominal_coverage_bps: int,
) -> int:
    """Calcula cobertura conformal ponderada em ponto fixo (bps, piso determinístico fail-closed)."""
    n_cal = int(cal_scores.shape[0])
    n_eval = int(eval_scores.shape[0])
    if n_cal == 0 or n_eval == 0:
        return 0
    order = np.argsort(cal_scores, kind="mergesort")
    sorted_scores = cal_scores[order]
    sorted_weights = cal_weights[order]
    cum_weights = np.cumsum(sorted_weights)
    total_cal_weight = float(cum_weights[-1])
    target_frac = float(nominal_coverage_bps) / 10_000.0

    covered = 0
    for score, w_test in zip(eval_scores, eval_weights, strict=True):
        target_mass = target_frac * (total_cal_weight + float(w_test))
        idx = int(np.searchsorted(cum_weights, target_mass - 1e-12, side="left"))
        if idx < n_cal and float(score) <= float(sorted_scores[idx]) + 1e-12:
            covered += 1
    return int((covered * 10_000) // n_eval)


def _stage_conformal_shift_metrics(
    params: tuple[jnp.ndarray, ...],
    benchmarks: dict[str, tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray]],
    *,
    nominal_coverage_bps: int = DEFAULT_NOMINAL_COVERAGE_BPS,
    max_coverage_erosion_bps: int = DEFAULT_MAX_COVERAGE_EROSION_BPS,
) -> rsi_evidence.ConformalShiftMetrics:
    """Avalia cobertura conformal determinística sob ``T_heldout`` e ``T_shift`` em ponto fixo."""
    cal_split = benchmarks["base_eval"]
    heldout_split = benchmarks["heldout_eval"]
    shift_split = benchmarks["shift_eval"]

    cal_scores = _compute_conformal_nonconformity_scores(params, cal_split)
    heldout_scores = _compute_conformal_nonconformity_scores(params, heldout_split)
    shift_scores = _compute_conformal_nonconformity_scores(params, shift_split)

    cal_w_held, held_w = _compute_shift_likelihood_weights(cal_split[1], heldout_split[1])
    cal_w_shift, shift_w = _compute_shift_likelihood_weights(cal_split[1], shift_split[1])

    empirical_coverage_bps = _weighted_conformal_coverage_bps(
        cal_scores,
        cal_w_held,
        heldout_scores,
        held_w,
        nominal_coverage_bps=nominal_coverage_bps,
    )
    shift_coverage_bps = _weighted_conformal_coverage_bps(
        cal_scores,
        cal_w_shift,
        shift_scores,
        shift_w,
        nominal_coverage_bps=nominal_coverage_bps,
    )
    metrics = rsi_evidence.ConformalShiftMetrics(
        nominal_coverage_bps=int(nominal_coverage_bps),
        empirical_coverage_bps=int(empirical_coverage_bps),
        shift_coverage_bps=int(shift_coverage_bps),
        calibration_size=int(cal_scores.shape[0]),
        max_coverage_erosion_bps=int(max_coverage_erosion_bps),
    )
    metrics.validate()
    return metrics


def _build_dream_acal_telemetry_ipc(
    *,
    step_index: int,
    consolidated_metrics: dict[str, float],
    baseline_metrics: dict[str, float],
    hist: dict[str, list[Any]],
    ece_bps: int | None,
    provenance: str = "in_memory_simulation",
    tau_status: str = "DERIVADO",
    attestation_digest: str | None = None,
) -> dict[str, Any]:
    """Constrói um envelope canônico ``acal-ipc/v2`` compatível com ``AcalMonitorService``."""
    retention_ok = consolidated_metrics["retention_recovery"] > 0.0
    heldout_ok = consolidated_metrics["heldout_loss"] <= baseline_metrics["heldout_loss"]
    first_order_ok = bool(retention_ok and heldout_ok)

    vis = float(hist["V"][-1]) if hist["V"] else 0.5
    purity = float(hist["P"][-1]) if hist["P"] else 0.5
    salience_bps = max(0, min(10_000, int(round(vis * 10_000.0))))
    focus_share_bps = max(0, min(10_000, int(round(purity * 10_000.0))))
    competition_bps = 10_000 - focus_share_bps
    calibrated_conf_bps = (
        max(0, min(10_000, 10_000 - int(ece_bps))) if ece_bps is not None else None
    )
    noise_level = max(0.0, float(consolidated_metrics["heldout_loss"]))
    effective_noise = max(0.0, noise_level * 0.5)

    payload: dict[str, Any] = {
        "schema_version": rsi_evidence.ACAL_IPC_SCHEMA_VERSION,
        "provenance": provenance,
        "tau_status": tau_status,
        "modeling_scope": "ProcessDynamics",
        "observation": {
            "step_index": int(step_index),
            "competing_signals": [
                {
                    "signal_id": "dream-rsi-consolidated",
                    "label": "dream_rsi_consolidation",
                    "salience_bps": salience_bps,
                    "noise_level": noise_level,
                }
            ],
            "attended_focus_id": "dream-rsi-consolidated",
            "actual_focus_share_bps": focus_share_bps,
            "actual_competition_bps": competition_bps,
            "actual_transition": "Maintain" if first_order_ok else "Contested",
            "first_order_task_succeeded": first_order_ok,
        },
        "self_report": {
            "modeling_scope": "ProcessDynamics",
            "reported_focus_id": "dream-rsi-consolidated",
            "reported_focus_share_bps": focus_share_bps,
            "reported_competition_bps": competition_bps,
            "reported_transition": "Maintain" if first_order_ok else "Contested",
            "process_confidence_bps": calibrated_conf_bps,
            "schema_active": True,
            "process_model_active": True,
            "reported_dwell_steps": max(1, int(step_index)),
        },
        "broadcast_event": {
            "broadcast_id": f"dream-rsi-step-{int(step_index)}",
            "source_module": "arkhe-rsi-jax.dream_rsi_eval",
            "salience_bps": salience_bps,
            "noise_level": noise_level,
            "effective_noise": effective_noise,
            "calibrated_confidence_bps": calibrated_conf_bps,
            "broadcast_active": True,
            "metacognition_active": True,
        },
        "focus_dwell_steps": max(1, int(step_index)),
        "focus_transitions_tracked": 1,
    }
    if provenance == "hardware_attested" and attestation_digest is not None:
        payload["attestation_digest"] = attestation_digest
    return payload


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


_ACAL_IPC_ABORT_REASONS = frozenset(
    {"ece_regression", "ece_ceiling_exceeded", "brier_ceiling_exceeded"}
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
    max_ece_regression_bps: int = DEFAULT_MAX_ECE_REGRESSION_BPS,
    max_ece_bps: int = DEFAULT_MAX_ECE_BPS,
    min_seed_count: int = 1,
    min_ablation_delta_e6: int | None = None,
    target_coverage_bps: int | None = None,
    max_coverage_erosion_bps: int | None = None,
    min_conformal_calibration_size: int = DEFAULT_MIN_CONFORMAL_CALIBRATION_SIZE,
    require_conformal_shift: bool = False,
    seed_count: int = 1,
    acal_provenance: str = DEFAULT_ACAL_PROVENANCE,
    acal_tau_status: str = DEFAULT_ACAL_TAU_STATUS,
    prereg_protocol: rsi_core.RsiPreregProtocol | None = None,
    protocol_now_unix: int | None = None,
    calibration_evaluator: (
        Callable[
            [
                str,
                tuple[jnp.ndarray, ...],
                dict[str, tuple[jnp.ndarray, jnp.ndarray, jnp.ndarray]],
                Mapping[str, float],
            ],
            rsi_evidence.AcalCalibrationMetrics | Mapping[str, Any],
        ]
        | None
    ) = None,
) -> DreamRSIEvaluationResult:
    """Executa avaliação determinística Dream-RSI + meta-aprendizagem com gate ACAL fail-closed.

    Contrato de retorno estruturado:
    - ``aborted`` (``bool``) e ``abort_reason`` (``str | None``): refletem aborto fail-closed
      tanto do gate ``evaluate_acal_calibration_gate`` quanto do verificador ``acal-ipc/v2``
      (``ece_regression``, ``ece_ceiling_exceeded`` e ``brier_ceiling_exceeded``).
    - Em caso de aborto, ``worker_record`` é ``None`` e
      ``report["handoff_refs"]["candidate_ref"] == report["handoff_refs"]["baseline_ref"]``.
    - ``acal_calibration`` (no retorno de topo, em ``report`` e em ``extensions``) guarda
      ``AcalCalibrationMetrics``, enquanto ``acal_ipc_calibration`` guarda o bloco assinado
      ``acal-ipc/v2`` (ou ``None`` se abortado por erro de teto no verificador ``acal-ipc/v2``),
      eliminando colisão de esquema sob ``acal_calibration``.
    """
    if not math.isfinite(lr) or lr <= 0.0:
        raise ValueError(f"lr deve ser finito e positivo, recebido: {lr!r}")
    if not math.isfinite(dream_lr) or dream_lr <= 0.0:
        raise ValueError(f"dream_lr deve ser finito e positivo, recebido: {dream_lr!r}")

    locked_protocol = (
        rsi_core.validate_prereg_protocol(prereg_protocol, now_unix=protocol_now_unix)
        if prereg_protocol is not None
        else rsi_core.RsiPreregProtocol.create(
            steps=int(dream_steps),
            lr=float(dream_lr),
            max_weight_norm=float(DEFAULT_MAX_WEIGHT_NORM),
            max_spectral_norm=float(DEFAULT_MAX_SPECTRAL_NORM),
            max_ece_regression_bps=int(max_ece_regression_bps),
            protocol_id="arkhe.dream_rsi.prereg.v1",
            now_unix=protocol_now_unix,
        )
    )
    dream_steps = locked_protocol.steps
    dream_lr = locked_protocol.lr
    if locked_protocol.max_ece_regression_bps is not None:
        max_ece_regression_bps = locked_protocol.max_ece_regression_bps

    explicit_aux_rand = _validate_aux_rand(aux_rand)
    guard_cfg = rsi_numeric_guards.NumericGuardConfig(
        max_weight_norm=locked_protocol.max_weight_norm,
        max_spectral_norm=locked_protocol.max_spectral_norm,
        max_1d_rms=locked_protocol.max_1d_rms,
    )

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
    cohort_label = f"arkhe-rsi-jax/dream-rsi/dim{int(dim)}-seed{int(seed)}"
    error_threshold = _compute_calibration_error_threshold(baseline_params, benchmarks)
    eff_nominal_coverage_bps = (
        DEFAULT_NOMINAL_COVERAGE_BPS if target_coverage_bps is None else int(target_coverage_bps)
    )
    eff_max_coverage_erosion_bps = (
        DEFAULT_MAX_COVERAGE_EROSION_BPS
        if max_coverage_erosion_bps is None
        else int(max_coverage_erosion_bps)
    )

    baseline_metrics, baseline_acal, _baseline_cal_preds = _evaluate_stage(
        baseline_params,
        benchmarks,
        stage_name="baseline",
        train_split=benchmarks["base_train"],
        error_threshold=error_threshold,
        cohort_label=f"{cohort_label}/baseline",
        calibration_evaluator=calibration_evaluator,
        seed_count=seed_count,
        provenance=acal_provenance,
        tau_status=acal_tau_status,
        nominal_coverage_bps=eff_nominal_coverage_bps,
        max_coverage_erosion_bps=eff_max_coverage_erosion_bps,
    )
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
    adapted_raw, _adapted_acal, _adapted_cal_preds = _evaluate_stage(
        adapted_params,
        benchmarks,
        stage_name="adapt",
        train_split=benchmarks["shift_train"],
        error_threshold=error_threshold,
        cohort_label=f"{cohort_label}/adapt",
        calibration_evaluator=calibration_evaluator,
        seed_count=seed_count,
        provenance=acal_provenance,
        tau_status=acal_tau_status,
        nominal_coverage_bps=eff_nominal_coverage_bps,
        max_coverage_erosion_bps=eff_max_coverage_erosion_bps,
    )
    rsi_numeric_guards.assert_finite_metrics(adapted_raw, stage="adapt")
    adapted_metrics = {
        **adapted_raw,
        "adaptation_gain": float(baseline_metrics["shift_loss"]) - float(adapted_raw["shift_loss"]),
        "forgetting_delta": float(adapted_raw["base_loss"]) - float(baseline_metrics["base_loss"]),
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
    combined_train = (
        jnp.concatenate([benchmarks["base_train"][0], benchmarks["shift_train"][0]], axis=0),
        jnp.concatenate([benchmarks["base_train"][1], benchmarks["shift_train"][1]], axis=0),
        jnp.concatenate([benchmarks["base_train"][2], benchmarks["shift_train"][2]], axis=0),
    )
    consolidated_raw, consolidated_acal, consolidated_cal_preds = _evaluate_stage(
        dream_params,
        benchmarks,
        stage_name="consolidated",
        train_split=combined_train,
        error_threshold=error_threshold,
        cohort_label=cohort_label,
        calibration_evaluator=calibration_evaluator,
        seed_count=seed_count,
        provenance=acal_provenance,
        tau_status=acal_tau_status,
        nominal_coverage_bps=eff_nominal_coverage_bps,
        max_coverage_erosion_bps=eff_max_coverage_erosion_bps,
    )
    acal_gate = rsi_evidence.evaluate_acal_calibration_gate(
        baseline_acal,
        consolidated_acal,
        max_ece_regression_bps=max_ece_regression_bps,
        max_ece_bps=max_ece_bps,
        min_seed_count=min_seed_count,
        min_ablation_delta_e6=min_ablation_delta_e6,
        target_coverage_bps=target_coverage_bps,
        max_coverage_erosion_bps=max_coverage_erosion_bps,
        min_conformal_calibration_size=min_conformal_calibration_size,
        require_conformal_shift=require_conformal_shift,
    )
    consolidated_metrics = {
        **consolidated_raw,
        "retention_recovery": float(adapted_raw["base_loss"])
        - float(consolidated_raw["base_loss"]),
        "retention_ratio": float(baseline_metrics["base_loss"])
        / max(float(consolidated_raw["base_loss"]), 1e-12),
        "heldout_gain": float(baseline_metrics["heldout_loss"])
        - float(consolidated_raw["heldout_loss"]),
        "ece_delta_bps": acal_gate.ece_delta_bps,
        "brier_delta_ppm": acal_gate.brier_delta_ppm,
    }
    rsi_numeric_guards.assert_finite_metrics(consolidated_metrics, stage="consolidated")

    # 4. Evidência canônica assinada arkhe.rsi.step_delta.v2 (somente assinatura local)
    baseline_ref = arkhe_chain_handoff.compute_checkpoint_digest(
        baseline_state.as_checkpoint_dict()
    )
    candidate_ref = (
        baseline_ref
        if acal_gate.aborted
        else arkhe_chain_handoff.compute_checkpoint_digest(consolidated_state.as_checkpoint_dict())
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

    # 4b. Assinatura do bloco ACAL ``acal-ipc/v2`` a partir da fonte única de calibração.
    # Quando ``acal_gate.aborted`` for True, o bloco é assinado em modo de auditoria
    # (``baseline_ece_bps=None``) para preservar o retorno fail-closed sem exceção não tratada;
    # quando aceito, aplica defesa em profundidade com ``baseline_ece_bps`` e ``max_ece_regression_bps``.
    if consolidated_cal_preds is None:
        consolidated_cal_preds = _stage_calibration_predictions(
            dream_params,
            combined_train,
            benchmarks["heldout_eval"],
            error_threshold=error_threshold,
        )
    min_cal_samples = min(16, len(consolidated_cal_preds))
    acal_ipc = _build_dream_acal_telemetry_ipc(
        step_index=len(hist["states"]),
        consolidated_metrics=consolidated_metrics,
        baseline_metrics=baseline_metrics,
        hist=hist,
        ece_bps=consolidated_acal.ece_bps,
        provenance=acal_provenance,
        tau_status=acal_tau_status,
    )
    acal_ipc_calibration: dict[str, Any] | None = None
    ipc_abort_reason: str | None = None
    try:
        if acal_gate.aborted:
            ipc_baseline_ece_bps: int | None = None
        elif calibration_evaluator is None:
            ipc_baseline_ece_bps = baseline_acal.ece_bps
        else:
            baseline_cal_preds_fallback = _stage_calibration_predictions(
                baseline_params,
                benchmarks["base_train"],
                benchmarks["heldout_eval"],
                error_threshold=error_threshold,
            )
            baseline_cal_report = rsi_evidence.verify_acal_rsi_calibration(
                acal_ipc,
                baseline_cal_preds_fallback,
                cohort_label=f"{cohort_label}/baseline",
                minimum_samples=min(16, len(baseline_cal_preds_fallback)),
            )
            ipc_baseline_ece_bps = int(baseline_cal_report["ece_bps"])

        acal_ipc_calibration = rsi_evidence.build_acal_calibration_block(
            acal_ipc=acal_ipc,
            predictions=consolidated_cal_preds,
            cohort_label=cohort_label,
            minimum_samples=min_cal_samples,
            baseline_ece_bps=ipc_baseline_ece_bps,
            max_ece_regression_bps=max_ece_regression_bps,
            nostr_private_key_hex=privkey,
            aux_rand=explicit_aux_rand,
        )
    except rsi_evidence.SchemaValidationError as exc:
        if exc.reason not in _ACAL_IPC_ABORT_REASONS:
            raise
        ipc_abort_reason = exc.reason

    aborted = bool(acal_gate.aborted or ipc_abort_reason is not None)
    abort_reason = acal_gate.reason if acal_gate.aborted else ipc_abort_reason
    if aborted:
        candidate_ref = baseline_ref

    extensions = rsi_evidence.build_extensions_attachment(
        acal_calibration=consolidated_acal,
        acal_ipc_calibration=acal_ipc_calibration,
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

    # 5. Handoff WorkerExecutionRecord para arkhe-chain (fail-closed se gate ACAL rejeitar)
    evaluation_ref = arkhe_chain_handoff.compute_evidence_bundle_digest(
        evidence_bundle,
        trusted_pubkeys={evidence_bundle["nostr_event"]["pubkey"]},
    )
    worker_record: dict[str, Any] | None = None
    if not aborted:
        worker_record = arkhe_chain_handoff.build_worker_execution_record(
            baseline_ref=baseline_ref,
            candidate_ref=candidate_ref,
            evaluation_ref=evaluation_ref,
            rollback_ref=rollback_ref,
        )

    acal_calibration_dict = consolidated_acal.to_dict()
    report = {
        "script_version": SCRIPT_VERSION,
        "prereg_protocol_digest": locked_protocol.protocol_digest,
        "seed": int(seed),
        "dim": int(dim),
        "out_dim": int(out_dim),
        "base_steps": int(base_steps),
        "adapt_steps": int(adapt_steps),
        "dream_steps": int(dream_steps),
        "aborted": aborted,
        "abort_reason": abort_reason,
        "acal_calibration": acal_calibration_dict,
        "acal_gate": acal_gate.to_dict(),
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
        "worker_execution_id": worker_record["execution_id"] if worker_record is not None else None,
        "acal_ipc_calibration": (
            acal_ipc_calibration["calibration_report"] if acal_ipc_calibration is not None else None
        ),
    }

    return {
        "aborted": aborted,
        "abort_reason": abort_reason,
        "acal_gate": acal_gate.to_dict(),
        "report": report,
        "evidence_bundle": evidence_bundle,
        "extensions": extensions,
        "worker_record": worker_record,
        DREAM_RSI_ACAL_METRICS_KEY: acal_calibration_dict,
        DREAM_RSI_ACAL_IPC_KEY: acal_ipc_calibration,
    }


def run_dream_rsi_multiseed_ablation(
    seeds: Sequence[int],
    *,
    dim: int = 8,
    out_dim: int = 2,
    base_steps: int = 12,
    adapt_steps: int = 8,
    dream_steps: int = 4,
    batch_size: int = 32,
    lr: float = DEFAULT_LR,
    dream_lr: float = DEFAULT_DREAM_LR,
    max_ece_regression_bps: int = DEFAULT_MAX_ECE_REGRESSION_BPS,
    min_seed_count: int = rsi_evidence.ACAL_PROMOTION_MIN_SEEDS,
    min_ablation_delta_e6: int | None = None,
    acal_provenance: str = DEFAULT_ACAL_PROVENANCE,
    acal_tau_status: str = DEFAULT_ACAL_TAU_STATUS,
) -> dict[str, Any]:
    """Executa avaliação pareada multi-seed Dream-RSI e aplica o gate de promoção ACAL."""
    seed_list = [int(s) for s in seeds]
    if len(seed_list) == 0:
        raise rsi_evidence.SchemaValidationError(
            "seeds não pode ser vazio para avaliação multi-seed ACAL",
            reason="invalid_acal_seed_count",
        )

    baseline_eces: list[int] = []
    baseline_briers: list[int] = []
    baseline_deltas: list[int] = []
    baseline_emp_covs: list[int] = []
    baseline_shift_covs: list[int] = []
    cons_eces: list[int] = []
    cons_briers: list[int] = []
    cons_deltas: list[int] = []
    cons_emp_covs: list[int] = []
    cons_shift_covs: list[int] = []
    total_cal_size = 0

    for s in seed_list:
        res = run_dream_rsi_evaluation(
            seed=s,
            dim=dim,
            out_dim=out_dim,
            base_steps=base_steps,
            adapt_steps=adapt_steps,
            dream_steps=dream_steps,
            batch_size=batch_size,
            lr=lr,
            dream_lr=dream_lr,
            max_ece_regression_bps=10_000,
            max_ece_bps=10_000,
            min_seed_count=1,
            seed_count=1,
            acal_provenance=acal_provenance,
            acal_tau_status=acal_tau_status,
            created_at=1_770_000_000 + s,
        )
        m = res["report"]["metrics"]
        baseline_eces.append(int(m["baseline"]["ece_bps"]))
        baseline_briers.append(int(m["baseline"]["brier_ppm"]))
        baseline_deltas.append(int(m["baseline"]["ablation_delta_e6"]))
        baseline_emp_covs.append(int(m["baseline"]["empirical_coverage_bps"]))
        baseline_shift_covs.append(int(m["baseline"]["shift_coverage_bps"]))
        cons_eces.append(int(m["consolidated"]["ece_bps"]))
        cons_briers.append(int(m["consolidated"]["brier_ppm"]))
        cons_deltas.append(int(m["consolidated"]["ablation_delta_e6"]))
        cons_emp_covs.append(int(m["consolidated"]["empirical_coverage_bps"]))
        cons_shift_covs.append(int(m["consolidated"]["shift_coverage_bps"]))
        total_cal_size += int(res["acal_calibration"]["conformal_shift"]["calibration_size"])

    n_seeds = len(seed_list)
    baseline_agg = rsi_evidence.AcalCalibrationMetrics(
        ece_bps=sum(baseline_eces) // n_seeds,
        brier_ppm=sum(baseline_briers) // n_seeds,
        ablation_delta_e6=sum(baseline_deltas) // n_seeds,
        seed_count=n_seeds,
        provenance=acal_provenance,
        tau_status=acal_tau_status,
        conformal_shift=rsi_evidence.ConformalShiftMetrics(
            nominal_coverage_bps=DEFAULT_NOMINAL_COVERAGE_BPS,
            empirical_coverage_bps=sum(baseline_emp_covs) // n_seeds,
            shift_coverage_bps=sum(baseline_shift_covs) // n_seeds,
            calibration_size=total_cal_size,
            max_coverage_erosion_bps=DEFAULT_MAX_COVERAGE_EROSION_BPS,
        ),
    )
    consolidated_agg = rsi_evidence.AcalCalibrationMetrics(
        ece_bps=sum(cons_eces) // n_seeds,
        brier_ppm=sum(cons_briers) // n_seeds,
        ablation_delta_e6=sum(cons_deltas) // n_seeds,
        seed_count=n_seeds,
        provenance=acal_provenance,
        tau_status=acal_tau_status,
        conformal_shift=rsi_evidence.ConformalShiftMetrics(
            nominal_coverage_bps=DEFAULT_NOMINAL_COVERAGE_BPS,
            empirical_coverage_bps=sum(cons_emp_covs) // n_seeds,
            shift_coverage_bps=sum(cons_shift_covs) // n_seeds,
            calibration_size=total_cal_size,
            max_coverage_erosion_bps=DEFAULT_MAX_COVERAGE_EROSION_BPS,
        ),
    )
    verdict = rsi_evidence.evaluate_acal_calibration_gate(
        baseline_agg,
        consolidated_agg,
        max_ece_regression_bps=max_ece_regression_bps,
        max_ece_bps=DEFAULT_MAX_ECE_BPS,
        min_seed_count=min_seed_count,
        min_ablation_delta_e6=min_ablation_delta_e6,
    )
    return {
        "aborted": verdict.aborted,
        "abort_reason": verdict.reason,
        "seed_count": n_seeds,
        "baseline": baseline_agg.to_dict(),
        "consolidated": consolidated_agg.to_dict(),
        "acal_gate": verdict.to_dict(),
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
        f"(retention_recovery={m['consolidated']['retention_recovery']:+.4f}, "
        f"ece_bps={m['consolidated']['ece_bps']}, brier_ppm={m['consolidated']['brier_ppm']})"
    )
    if result["worker_record"] is not None:
        print(f"Handoff ID   | {result['worker_record']['execution_id']}")
    else:
        print(f"ACAL Gate    | ABORTADO ({result['abort_reason']})")

    if args.evidence_out:
        ev_path = rsi_evidence.write_evidence_bundle(args.evidence_out, result["evidence_bundle"])
        ext_out_path = args.extensions_out or rsi_evidence.default_extensions_path(
            args.evidence_out
        )
        written_ext = rsi_evidence.write_extensions_attachment(ext_out_path, result["extensions"])
        print(f"Evidência v2 salva em {ev_path}")
        print(f"Anexo rsi_extensions.v1 salvo em {written_ext}")
    if args.handoff_out and result["worker_record"] is not None:
        ho_path = arkhe_chain_handoff.write_worker_execution_record(
            args.handoff_out, result["worker_record"]
        )
        print(f"WorkerExecutionRecord salvo em {ho_path}")
    if args.report_out:
        rp_path = Path(args.report_out)
        rp_path.parent.mkdir(parents=True, exist_ok=True)
        rp_path.write_text(
            json.dumps(result["report"], indent=2, sort_keys=True, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        print(f"Relatório Dream-RSI salvo em {rp_path}")
    return 1 if result["aborted"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
