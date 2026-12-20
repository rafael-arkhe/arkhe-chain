"""Núcleo compartilhado ARKHE-RSI em JAX (estado, operadores, métricas, otimizadores e evidência).

Centraliza definições comuns usadas por ``arkhe_rsi_v3_1.py`` e
``arkhe_rsi_v3_3.py`` para evitar duplicação mantendo intactas a CLI,
reexportações de módulo e trajetórias numéricas de ambos os scripts.
"""

import datetime
import hashlib
import hmac
import json
import math
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, NamedTuple

import blake3
import jax
import jax.numpy as jnp
import numpy as np
from jax import jit, random, value_and_grad, vmap

from arkhe_rsi_jax import agi_params, rsi_evidence, rsi_provenance

# ==============================================================================
# CONFIGURAÇÃO COMPARTILHADA
# ==============================================================================
DEFAULT_DIM = 127
DEFAULT_ENSEMBLE_N = 64
DEFAULT_SEED = 42
DEFAULT_PERT = 0.5
DEFAULT_LR = 0.02
DEFAULT_STEPS = 80
DEFAULT_MODE = "sharp"
DEFAULT_OPTIMIZER = "adam"
DEFAULT_OUTPUT_DIR = "."
DEFAULT_CLIP_NORM = 10.0
DEFAULT_WEIGHT_DECAY = 1e-2
DEFAULT_MAX_WEIGHT_NORM = 25.0
DEFAULT_MAX_SPECTRAL_NORM = 2.5
DEFAULT_MAX_1D_RMS = 1.0
DEFAULT_WARMUP_STEPS = 5
DEFAULT_MAX_BACKTRACK_STEPS = 10
HIGH_DIM_SHARP_WARMUP_THRESHOLD = 64
HIGH_DIM_SHARP_MIN_WARMUP_STEPS = 10
STEP_BOUND_MARGIN = 1e-4
DEFAULT_EIG_JITTER = 0.0
DEFAULT_OOD_PERT_SCALE = 1.5
OOD_EVAL_KEY_SALT = 0x4F4F4401
FIXED_ENSEMBLE_KEY = random.PRNGKey(2024)  # chave fixa p/ compatibilidade de testes


# ==============================================================================
# ESTADO RSI (pytree registrado uma única vez)
# ==============================================================================


class RSIState:
    __slots__ = ("B", "W1", "b1", "W2", "b2", "Lambda", "I", "J", "dim")

    def __init__(self, dim, key=None):
        if key is None:
            key = random.PRNGKey(DEFAULT_SEED)
        k_B, k_W1, k_W2, k_L, k_I, k_J = random.split(key, 6)
        self.B = random.normal(k_B, (dim, dim)) * 0.05
        self.W1 = random.normal(k_W1, (dim, dim)) * 0.1
        self.b1 = jnp.zeros(dim)
        self.W2 = random.normal(k_W2, (dim, dim)) * 0.1
        self.b2 = jnp.zeros(dim)
        self.Lambda = random.normal(k_L, (dim,)) * 0.1
        # Chaves independentes -> I != J
        self.I = self.Lambda + random.normal(k_I, (dim,)) * DEFAULT_PERT
        self.J = self.Lambda + random.normal(k_J, (dim,)) * DEFAULT_PERT
        self.dim = dim

    def tree_flatten(self):
        children = (
            self.B,
            self.W1,
            self.b1,
            self.W2,
            self.b2,
            self.Lambda,
            self.I,
            self.J,
        )
        return children, {"dim": self.dim}

    @classmethod
    def tree_unflatten(cls, aux, children):
        obj = cls.__new__(cls)
        (
            obj.B,
            obj.W1,
            obj.b1,
            obj.W2,
            obj.b2,
            obj.Lambda,
            obj.I,
            obj.J,
        ) = children
        obj.dim = aux["dim"]
        return obj

    def replace(self, **kw):
        obj = RSIState.__new__(RSIState)
        for field in ("B", "W1", "b1", "W2", "b2", "Lambda", "I", "J", "dim"):
            setattr(obj, field, kw.get(field, getattr(self, field)))
        return obj


jax.tree_util.register_pytree_node(
    RSIState,
    lambda s: s.tree_flatten(),
    RSIState.tree_unflatten,
)


# ==============================================================================
# OPERADORES / ENSEMBLE / MATRIZ DE DENSIDADE
# ==============================================================================


def R_operator(x, W1, b1, W2, b2):
    h = jnp.tanh(W1 @ x + b1)
    return jnp.tanh(W2 @ h + b2)


def membrane(I, J, B, W1, b1, W2, b2):  # noqa: E741
    BI, BJ = B @ I, B @ J
    return (
        R_operator(BI + BJ, W1, b1, W2, b2)
        - R_operator(BI, W1, b1, W2, b2)
        - R_operator(BJ, W1, b1, W2, b2)
    )


def sample_pair(Lambda, key, pert=DEFAULT_PERT):
    k1, k2 = random.split(key)
    I = Lambda + random.normal(k1, Lambda.shape) * pert  # noqa: E741
    J = Lambda + random.normal(k2, Lambda.shape) * pert
    return I, J


def _normalized_membrane(Lambda, B, W1, b1, W2, b2, key, pert):
    I, J = sample_pair(Lambda, key, pert)  # noqa: E741
    M = membrane(I, J, B, W1, b1, W2, b2)
    return M / jnp.sqrt(jnp.dot(M, M) + 1e-10)


def _normalized_membrane_batch(
    Lambda,
    B,
    W1,
    b1,
    W2,
    b2,
    key,
    n_samples=DEFAULT_ENSEMBLE_N,
    pert=DEFAULT_PERT,
):
    """Constrói matriz U de forma (N, d) com linhas M_k / sqrt(||M_k||^2 + 1e-10)."""
    keys = random.split(key, n_samples)
    return vmap(lambda k: _normalized_membrane(Lambda, B, W1, b1, W2, b2, k, pert))(keys)


@partial(jit, static_argnames=("n_samples", "pert"))
def density_matrix(
    Lambda,
    B,
    W1,
    b1,
    W2,
    b2,
    key,
    n_samples=DEFAULT_ENSEMBLE_N,
    pert=DEFAULT_PERT,
):
    U = _normalized_membrane_batch(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
    rho = U.T @ U
    rho = (rho + rho.T) / 2
    return rho / (jnp.trace(rho) + 1e-10)


@partial(jit, static_argnames=("n_samples", "pert"))
def gram_matrix(
    Lambda,
    B,
    W1,
    b1,
    W2,
    b2,
    key,
    n_samples=DEFAULT_ENSEMBLE_N,
    pert=DEFAULT_PERT,
):
    """Matriz de Gram dual G = (U @ U.T) / (Tr(U @ U.T) + 1e-10) de forma (N, N)."""
    U = _normalized_membrane_batch(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
    G = U @ U.T
    G = (G + G.T) / 2
    return G / (jnp.trace(G) + 1e-10)


# ==============================================================================
# MÉTRICAS
# ==============================================================================


def von_neumann_entropy(rho, eig_jitter=0.0):
    """S(rho) = -Tr(rho log rho) usando padrão double-where do JAX.

    eig_jitter>0 (depreciado, default=0.0): mantido por compatibilidade.
    """
    if eig_jitter > 0.0:
        d = rho.shape[0]
        rho = (1.0 - eig_jitter) * rho + eig_jitter * jnp.eye(d) / d
    ev = jnp.linalg.eigvalsh(rho)
    mask = ev > 1e-12
    ev_safe = jnp.where(mask, ev, 1.0)
    return -jnp.sum(jnp.where(mask, ev_safe * jnp.log(ev_safe), 0.0))


def entropy_from_ensemble(
    Lambda,
    B,
    W1,
    b1,
    W2,
    b2,
    key,
    n_samples=DEFAULT_ENSEMBLE_N,
    pert=DEFAULT_PERT,
    eig_jitter=DEFAULT_EIG_JITTER,
):
    """Calcula S(rho) via matriz de Gram dual (N x N) quando N < dim."""
    dim = Lambda.shape[0]
    if n_samples < dim:
        G = gram_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
        return von_neumann_entropy(G, eig_jitter)
    rho = density_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
    return von_neumann_entropy(rho, eig_jitter)


def purity(rho):
    return jnp.trace(rho @ rho)


def fidelity(I, J):  # noqa: E741
    return jnp.abs(jnp.dot(I, J)) ** 2 / (jnp.dot(I, I) * jnp.dot(J, J) + 1e-10)


def visibility(M):
    M2 = M**2
    hi, lo = jnp.max(M2), jnp.min(M2)
    return (hi - lo) / (hi + lo + 1e-10)


def eigenvalue_ratio(rho):
    ev = jnp.sort(jnp.linalg.eigvalsh(rho))[::-1]
    return ev[0] / (ev[1] + 1e-10)


def effective_rank(rho):
    """Rank de participação 1/Tr(rho^2) = 1/P (robusto, sem threshold)."""
    return 1.0 / (purity(rho) + 1e-10)


# ==============================================================================
# OTIMIZADORES E GUARDAS (NamedTuple => pytree válido e jit-compatível)
# ==============================================================================


class AdamState(NamedTuple):
    m: Any
    v: Any
    t: Any


class SgdState(NamedTuple):
    v: Any  # velocidade (momentum)


def adam_init(params):
    return AdamState(
        m=jax.tree_util.tree_map(jnp.zeros_like, params),
        v=jax.tree_util.tree_map(jnp.zeros_like, params),
        t=jnp.asarray(0, dtype=jnp.int32),
    )


def sgd_init(params):
    return SgdState(v=jax.tree_util.tree_map(jnp.zeros_like, params))


def _cap_param_norm(p, max_weight_norm, max_spectral_norm, max_1d_rms):
    """Aplica tetos de norma espectral/Frobenius em matrizes (>=2D) e RMS em vetores 1D."""
    if p.ndim >= 2:
        if max_spectral_norm is not None and max_spectral_norm > 0.0:
            sigma = jnp.linalg.svd(p, compute_uv=False)[0]
            scale = jnp.where(
                jnp.isfinite(sigma),
                jnp.minimum(1.0, max_spectral_norm / (sigma + 1e-10)),
                jnp.nan,
            )
            p = p * scale
        if max_weight_norm is not None and max_weight_norm > 0.0:
            norm = jnp.linalg.norm(p)
            scale = jnp.where(
                jnp.isfinite(norm),
                jnp.minimum(1.0, max_weight_norm / (norm + 1e-10)),
                jnp.nan,
            )
            p = p * scale
        return p
    if p.ndim == 1 and max_1d_rms is not None and max_1d_rms > 0.0:
        rms = jnp.sqrt(jnp.mean(p * p))
        scale = jnp.where(
            jnp.isfinite(rms),
            jnp.minimum(1.0, max_1d_rms / (rms + 1e-10)),
            jnp.nan,
        )
        return p * scale
    return p


@partial(
    jit,
    static_argnames=(
        "beta1",
        "beta2",
        "eps",
        "max_weight_norm",
        "max_spectral_norm",
        "max_1d_rms",
    ),
)
def adam_update(
    params,
    grads,
    st,
    lr,
    beta1=0.9,
    beta2=0.999,
    eps=1e-8,
    weight_decay=DEFAULT_WEIGHT_DECAY,
    max_weight_norm=DEFAULT_MAX_WEIGHT_NORM,
    max_spectral_norm=DEFAULT_MAX_SPECTRAL_NORM,
    max_1d_rms=DEFAULT_MAX_1D_RMS,
):
    """AdamW com weight decay desacoplado e tetos de norma espectral, Frobenius e RMS 1D."""
    t = st.t + 1
    new_m = jax.tree_util.tree_map(lambda m, g: beta1 * m + (1 - beta1) * g, st.m, grads)
    new_v = jax.tree_util.tree_map(lambda v, g: beta2 * v + (1 - beta2) * g * g, st.v, grads)
    bc1 = 1 - beta1**t
    bc2 = 1 - beta2**t

    def _step_param(p, m, v):
        decay = lr * weight_decay * p
        p_new = p - decay - lr * (m / bc1) / (jnp.sqrt(v / bc2) + eps)
        return _cap_param_norm(p_new, max_weight_norm, max_spectral_norm, max_1d_rms)

    new_params = jax.tree_util.tree_map(_step_param, params, new_m, new_v)
    return new_params, AdamState(m=new_m, v=new_v, t=t)


@partial(jit, static_argnames=("mu", "max_weight_norm", "max_spectral_norm", "max_1d_rms"))
def sgd_update(
    params,
    grads,
    st,
    lr,
    mu=0.9,
    weight_decay=DEFAULT_WEIGHT_DECAY,
    max_weight_norm=DEFAULT_MAX_WEIGHT_NORM,
    max_spectral_norm=DEFAULT_MAX_SPECTRAL_NORM,
    max_1d_rms=DEFAULT_MAX_1D_RMS,
):
    """SGD com momentum, decay L2 e tetos de norma espectral, Frobenius e RMS 1D."""
    eff_grads = jax.tree_util.tree_map(lambda p, g: g + weight_decay * p, params, grads)
    new_v = jax.tree_util.tree_map(lambda v, g: mu * v - lr * g, st.v, eff_grads)
    new_params = jax.tree_util.tree_map(
        lambda p, v: _cap_param_norm(p + v, max_weight_norm, max_spectral_norm, max_1d_rms),
        params,
        new_v,
    )
    return new_params, SgdState(v=new_v)


def _all_finite(pytree):
    """Retorna True se todos os elementos de todas as folhas forem finitos."""
    return all(bool(jnp.all(jnp.isfinite(x))) for x in jax.tree_util.tree_leaves(pytree))


def _global_norm(grads):
    leaves = jax.tree_util.tree_leaves(grads)
    return jnp.sqrt(sum(jnp.sum(g * g) for g in leaves))


def _clip(grads, clip_norm):
    gnorm = _global_norm(grads)
    coeff = jnp.minimum(1.0, clip_norm / (gnorm + 1e-10))
    return jax.tree_util.tree_map(lambda g: g * coeff, grads), gnorm


def _scheduled_step_lr(lr, step, warmup_steps, mode, dim):
    """Cronograma de learning rate com warmup gradual para sharp em alta dimensão."""
    if warmup_steps <= 0:
        return lr
    eff_warmup = warmup_steps
    if mode == "sharp" and dim >= HIGH_DIM_SHARP_WARMUP_THRESHOLD:
        eff_warmup = max(warmup_steps, HIGH_DIM_SHARP_MIN_WARMUP_STEPS)
    if step >= eff_warmup:
        return lr
    frac = (step + 1) / eff_warmup
    if mode == "sharp":
        return lr * (frac * frac)
    return lr * frac


def _eval_ensemble_entropy_and_purity(
    Lambda,
    B,
    W1,
    b1,
    W2,
    b2,
    key,
    n_samples=DEFAULT_ENSEMBLE_N,
    pert=DEFAULT_PERT,
    eig_jitter=DEFAULT_EIG_JITTER,
    density_matrix_fn=density_matrix,
):
    """Avalia S(rho) e P=Tr(rho^2) em uma única passagem (Gram dual quando N < dim)."""
    dim = Lambda.shape[0]
    if n_samples < dim:
        mat = gram_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
    else:
        mat = density_matrix_fn(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
    return von_neumann_entropy(mat, eig_jitter), purity(mat)


# ==============================================================================
# CONFIGURAÇÕES OPCIONAIS DE EWC E EXPERIENCE REPLAY (APRENDIZADO CONTÍNUO)
# ==============================================================================


@dataclass(frozen=True)
class EWCConfig:
    """Configuração opcional de Elastic Weight Consolidation (EWC) para `run_training_loop`."""

    enabled: bool = False
    ewc_lambda: float = 10.0
    fisher_ema_decay: float = 0.9
    anchor_params: tuple | None = None
    fisher_diag: tuple | None = None


@dataclass(frozen=True)
class ReplayBufferConfig:
    """Configuração opcional de buffer de experience replay para `run_training_loop`."""

    enabled: bool = False
    capacity: int = 32
    batch_size: int = 4
    replay_weight: float = 0.25


def compute_diagonal_fisher(
    params,
    keys,
    *,
    loss_fn,
    loss_extra_args=(),
    value_and_grad_fn=value_and_grad,
    n_samples=DEFAULT_ENSEMBLE_N,
    pert=DEFAULT_PERT,
):
    """Estima a diagonal empírica de Fisher (média dos gradientes ao quadrado) sobre `keys`."""
    if not keys:
        return tuple(jnp.zeros_like(p) for p in params)
    acc = tuple(jnp.zeros_like(p) for p in params)
    for k in keys:
        _loss, grads = value_and_grad_fn(loss_fn)(params, k, n_samples, pert, *loss_extra_args)
        acc = tuple(a + g * g for a, g in zip(acc, grads))
    denom = float(len(keys))
    return tuple(a / denom for a in acc)


def _ewc_quadratic_penalty(params, anchor_params, fisher_diag, ewc_lambda: float):
    total = jnp.array(0.0)
    for p, p_star, f in zip(params, anchor_params, fisher_diag):
        diff = p - p_star
        total = total + jnp.sum(f * diff * diff)
    return 0.5 * float(ewc_lambda) * total


# ==============================================================================
# PORTÃO FAIL-CLOSED DE EFICIÊNCIA AMOSTRAL OOD
# ==============================================================================


@dataclass(frozen=True)
class OodGateVerdict:
    """Veredito estruturado e fail-closed do ``OodSampleEfficiencyGate`` para um passo RSI."""

    accepted: bool
    reason: str
    purity_ok: bool
    in_dist_loss_ok: bool
    ood_ok: bool
    budget_ok: bool
    in_dist_loss: float
    in_dist_delta: float
    ood_loss: float
    ood_delta: float
    samples_used: int
    sample_budget: int
    efficiency_gain: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": bool(self.accepted),
            "reason": str(self.reason),
            "purity_ok": bool(self.purity_ok),
            "in_dist_loss_ok": bool(self.in_dist_loss_ok),
            "ood_ok": bool(self.ood_ok),
            "budget_ok": bool(self.budget_ok),
            "in_dist_loss": float(self.in_dist_loss),
            "in_dist_delta": float(self.in_dist_delta),
            "ood_loss": float(self.ood_loss),
            "ood_delta": float(self.ood_delta),
            "samples_used": int(self.samples_used),
            "sample_budget": int(self.sample_budget),
            "efficiency_gain": float(self.efficiency_gain),
        }


def _parse_positive_int(value: Any) -> int | None:
    """Converte inteiros estritos positivos rejeitando booleanos e floats."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, np.integer)):
        parsed = int(value)
        return parsed if parsed > 0 else None
    return None


def _coerce_ood_eval_result(result: Any) -> tuple[float, Any]:
    """Normaliza retorno ``(ood_loss, samples_used)`` ou dicionário de um avaliador OOD."""
    if isinstance(result, dict):
        if "ood_loss" not in result or "samples_used" not in result:
            raise ValueError("Avaliador OOD deve retornar chaves 'ood_loss' e 'samples_used'")
        return float(result["ood_loss"]), result["samples_used"]
    if isinstance(result, (tuple, list)) and len(result) == 2:
        return float(result[0]), result[1]
    raise TypeError(
        "Avaliador OOD deve retornar tupla (ood_loss, samples_used) ou dict equivalente"
    )


@dataclass(frozen=True)
class OodSampleEfficiencyGate:
    """Portão fail-closed de eficiência amostral OOD para aceitação de passos RSI.

    Substitui a aprovação exclusivamente in-distribution exigindo simultaneamente:
    1. Conformidade determinística com o orçamento fixo de amostras OOD
       (``1 <= samples_used <= sample_budget``);
    2. Finitude numérica de todas as métricas e limiares configurados;
    3. Estabilidade de pureza (``|P - prev_P| <= max_purity_delta``) e da perda
       in-distribution (``in_dist_loss - prev_in_dist_loss <= max_loss_delta``);
    4. Preservação ou ganho OOD dentro da tolerância
       (``ood_loss - prev_ood_loss <= max_ood_regression``) e piso opcional de
       eficiência amostral ``min_efficiency_gain``.
    """

    sample_budget: int = DEFAULT_ENSEMBLE_N
    max_purity_delta: float = agi_params.PERTURBATION_TOLERANCE - STEP_BOUND_MARGIN
    max_loss_delta: float = agi_params.MAX_STEP_DELTA - STEP_BOUND_MARGIN
    max_ood_regression: float = agi_params.MAX_STEP_DELTA - STEP_BOUND_MARGIN
    min_efficiency_gain: float | None = None
    ood_pert_scale: float = DEFAULT_OOD_PERT_SCALE

    def evaluate(
        self,
        *,
        purity_val: float,
        prev_purity: float | None,
        in_dist_loss: float,
        prev_in_dist_loss: float | None,
        ood_loss: float,
        prev_ood_loss: float | None,
        samples_used: int,
    ) -> OodGateVerdict:
        budget = _parse_positive_int(self.sample_budget)
        used = _parse_positive_int(samples_used)

        p_val = float(purity_val)
        id_loss = float(in_dist_loss)
        o_loss = float(ood_loss)
        raw_budget = 0 if budget is None else budget
        raw_used = 0 if used is None else used

        if budget is None or used is None:
            return OodGateVerdict(
                accepted=False,
                reason="invalid_sample_budget",
                purity_ok=False,
                in_dist_loss_ok=False,
                ood_ok=False,
                budget_ok=False,
                in_dist_loss=id_loss,
                in_dist_delta=0.0,
                ood_loss=o_loss,
                ood_delta=0.0,
                samples_used=raw_used,
                sample_budget=raw_budget,
                efficiency_gain=0.0,
            )

        if used > budget:
            return OodGateVerdict(
                accepted=False,
                reason="ood_sample_budget_exceeded",
                purity_ok=False,
                in_dist_loss_ok=False,
                ood_ok=False,
                budget_ok=False,
                in_dist_loss=id_loss,
                in_dist_delta=0.0,
                ood_loss=o_loss,
                ood_delta=0.0,
                samples_used=used,
                sample_budget=budget,
                efficiency_gain=0.0,
            )

        thresholds = (
            float(self.max_purity_delta),
            float(self.max_loss_delta),
            float(self.max_ood_regression),
        )
        thresholds_valid = all(math.isfinite(t) and t >= 0.0 for t in thresholds)
        min_gain_valid = self.min_efficiency_gain is None or math.isfinite(
            float(self.min_efficiency_gain)
        )
        metrics_to_check = [p_val, id_loss, o_loss]
        if prev_purity is not None:
            metrics_to_check.append(float(prev_purity))
        if prev_in_dist_loss is not None:
            metrics_to_check.append(float(prev_in_dist_loss))
        if prev_ood_loss is not None:
            metrics_to_check.append(float(prev_ood_loss))

        if not (
            thresholds_valid and min_gain_valid and all(math.isfinite(m) for m in metrics_to_check)
        ):
            return OodGateVerdict(
                accepted=False,
                reason="non_finite_metrics",
                purity_ok=False,
                in_dist_loss_ok=False,
                ood_ok=False,
                budget_ok=True,
                in_dist_loss=id_loss,
                in_dist_delta=0.0,
                ood_loss=o_loss,
                ood_delta=0.0,
                samples_used=used,
                sample_budget=budget,
                efficiency_gain=0.0,
            )

        if prev_purity is None or prev_in_dist_loss is None or prev_ood_loss is None:
            return OodGateVerdict(
                accepted=True,
                reason="accepted_baseline",
                purity_ok=True,
                in_dist_loss_ok=True,
                ood_ok=True,
                budget_ok=True,
                in_dist_loss=id_loss,
                in_dist_delta=0.0,
                ood_loss=o_loss,
                ood_delta=0.0,
                samples_used=used,
                sample_budget=budget,
                efficiency_gain=0.0,
            )

        in_dist_delta = id_loss - float(prev_in_dist_loss)
        ood_delta = o_loss - float(prev_ood_loss)
        efficiency_gain = -ood_delta / float(used)

        purity_ok = abs(p_val - float(prev_purity)) <= float(self.max_purity_delta)
        in_dist_loss_ok = in_dist_delta <= float(self.max_loss_delta)
        ood_regression_ok = ood_delta <= float(self.max_ood_regression)
        eff_gain_ok = (
            True
            if self.min_efficiency_gain is None
            else efficiency_gain >= float(self.min_efficiency_gain)
        )
        ood_ok = bool(ood_regression_ok and eff_gain_ok)
        accepted = bool(purity_ok and in_dist_loss_ok and ood_ok)

        if accepted:
            reason = "accepted"
        elif not ood_ok:
            reason = "ood_sample_efficiency_regression"
        elif not purity_ok:
            reason = "purity_perturbation_exceeded"
        else:
            reason = "in_dist_loss_regression"

        return OodGateVerdict(
            accepted=accepted,
            reason=reason,
            purity_ok=purity_ok,
            in_dist_loss_ok=in_dist_loss_ok,
            ood_ok=ood_ok,
            budget_ok=True,
            in_dist_loss=id_loss,
            in_dist_delta=in_dist_delta,
            ood_loss=o_loss,
            ood_delta=ood_delta,
            samples_used=used,
            sample_budget=budget,
            efficiency_gain=efficiency_gain,
        )


# ==============================================================================
# CONTRATO PRÉ-REGISTRADO IMUTÁVEL E FAIL-CLOSED (RsiPreregProtocol)
# ==============================================================================

PREREG_PROTOCOL_SCHEMA_VERSION = "arkhe.rsi.prereg_protocol.v1"
PREREG_PROTOCOL_DOMAIN = b"ARKHE:RSI:PREREG_PROTOCOL:v1\x00"
ALLOWED_PREREG_DIGEST_ALGORITHMS: tuple[str, ...] = ("sha256", "blake3")
DEFAULT_REFUTATION_RULES: tuple[str, ...] = (
    "non_finite_metric",
    "ece_regression_exceeded",
    "entropy_out_of_band",
    "weight_norm_exceeded",
    "loss_delta_exceeded",
)
KNOWN_REFUTATION_RULES: frozenset[str] = frozenset(
    DEFAULT_REFUTATION_RULES + ("backtrack_exhausted",)
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class RsiPreregProtocolError(ValueError):
    """Erro fail-closed para contrato RsiPreregProtocol ausente, expirado, inválido ou adulterado."""

    def __init__(self, message: str, *, reason: str = "prereg_protocol_invalid") -> None:
        super().__init__(message)
        self.reason = reason


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_real(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _canonical_prereg_bytes(payload: dict[str, Any]) -> bytes:
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return PREREG_PROTOCOL_DOMAIN + encoded


@dataclass(frozen=True)
class RsiPreregProtocol:
    """Contrato imutável pré-registrado de banda de convergência e critérios de refutação RSI.

    Todo treinamento em ``run_training_loop`` exige uma instância congelada com
    ``protocol_digest`` verificado (SHA-256 ou BLAKE3) antes do passo 0.
    """

    steps: int = DEFAULT_STEPS
    lr: float = DEFAULT_LR
    max_weight_norm: float = DEFAULT_MAX_WEIGHT_NORM
    max_spectral_norm: float = DEFAULT_MAX_SPECTRAL_NORM
    max_1d_rms: float = DEFAULT_MAX_1D_RMS
    max_loss_delta: float = agi_params.MAX_STEP_DELTA - STEP_BOUND_MARGIN
    max_purity_delta: float = agi_params.PERTURBATION_TOLERANCE - STEP_BOUND_MARGIN
    min_entropy: float = 0.0
    max_entropy: float | None = None
    max_ece_regression_bps: int | None = None
    refutation_rules: tuple[str, ...] = DEFAULT_REFUTATION_RULES
    expires_at: int | None = None
    protocol_id: str = PREREG_PROTOCOL_SCHEMA_VERSION
    digest_algorithm: str = "sha256"
    protocol_digest: str = ""

    def canonical_payload(self) -> dict[str, Any]:
        """Retorna a representação canônica determinística usada no cálculo do digest."""
        return {
            "digest_algorithm": self.digest_algorithm,
            "expires_at": self.expires_at,
            "lr": float(self.lr),
            "max_1d_rms": float(self.max_1d_rms),
            "max_ece_regression_bps": (
                None if self.max_ece_regression_bps is None else int(self.max_ece_regression_bps)
            ),
            "max_entropy": None if self.max_entropy is None else float(self.max_entropy),
            "max_loss_delta": float(self.max_loss_delta),
            "max_purity_delta": float(self.max_purity_delta),
            "max_spectral_norm": float(self.max_spectral_norm),
            "max_weight_norm": float(self.max_weight_norm),
            "min_entropy": float(self.min_entropy),
            "protocol_id": self.protocol_id,
            "refutation_rules": list(self.refutation_rules),
            "steps": int(self.steps),
        }

    def compute_digest(self) -> str:
        """Calcula o digest criptográfico (SHA-256 ou BLAKE3) do protocolo canônico."""
        if self.digest_algorithm not in ALLOWED_PREREG_DIGEST_ALGORITHMS:
            raise RsiPreregProtocolError(
                f"Algoritmo de digest não suportado: {self.digest_algorithm!r}",
                reason="prereg_protocol_unsupported_digest_algorithm",
            )
        raw = _canonical_prereg_bytes(self.canonical_payload())
        if self.digest_algorithm == "blake3":
            return blake3.blake3(raw).hexdigest()
        return hashlib.sha256(raw).hexdigest()

    def _validate_fields(self, *, now_unix: int | None = None) -> None:
        """Valida tipos, finitude, banda de convergência, regras e expiração (fail-closed)."""
        if not isinstance(self.protocol_id, str) or not self.protocol_id.strip():
            raise RsiPreregProtocolError(
                "protocol_id deve ser uma string não vazia",
                reason="prereg_protocol_invalid_id",
            )
        if not _is_strict_int(self.steps) or self.steps <= 0:
            raise RsiPreregProtocolError(
                f"steps deve ser inteiro positivo, recebido: {self.steps!r}",
                reason="prereg_protocol_invalid_steps",
            )
        for field_name in (
            "lr",
            "max_weight_norm",
            "max_spectral_norm",
            "max_1d_rms",
            "max_loss_delta",
            "max_purity_delta",
        ):
            val = getattr(self, field_name)
            if not _is_finite_real(val) or float(val) <= 0.0:
                raise RsiPreregProtocolError(
                    f"{field_name} deve ser número finito positivo, recebido: {val!r}",
                    reason=f"prereg_protocol_invalid_{field_name}",
                )
        if not _is_finite_real(self.min_entropy) or float(self.min_entropy) < 0.0:
            raise RsiPreregProtocolError(
                f"min_entropy deve ser número finito >= 0, recebido: {self.min_entropy!r}",
                reason="prereg_protocol_invalid_min_entropy",
            )
        if self.max_entropy is not None:
            if not _is_finite_real(self.max_entropy) or float(self.max_entropy) <= float(
                self.min_entropy
            ):
                raise RsiPreregProtocolError(
                    f"max_entropy deve ser finito e > min_entropy, recebido: {self.max_entropy!r}",
                    reason="prereg_protocol_invalid_max_entropy",
                )
        if self.max_ece_regression_bps is not None:
            if not _is_strict_int(self.max_ece_regression_bps) or self.max_ece_regression_bps < 0:
                raise RsiPreregProtocolError(
                    "max_ece_regression_bps deve ser inteiro >= 0 ou None, "
                    f"recebido: {self.max_ece_regression_bps!r}",
                    reason="prereg_protocol_invalid_max_ece_regression_bps",
                )
        if (
            not isinstance(self.refutation_rules, tuple)
            or len(self.refutation_rules) == 0
            or any(
                not isinstance(rule, str) or rule not in KNOWN_REFUTATION_RULES
                for rule in self.refutation_rules
            )
        ):
            raise RsiPreregProtocolError(
                f"refutation_rules inválido ou vazio: {self.refutation_rules!r}",
                reason="prereg_protocol_invalid_refutation_rules",
            )
        if self.expires_at is not None:
            if not _is_strict_int(self.expires_at):
                raise RsiPreregProtocolError(
                    f"expires_at deve ser timestamp Unix inteiro ou None, recebido: {self.expires_at!r}",
                    reason="prereg_protocol_invalid_expires_at",
                )
            current_ts = (
                int(datetime.datetime.now(datetime.UTC).timestamp())
                if now_unix is None
                else int(now_unix)
            )
            if current_ts > self.expires_at:
                raise RsiPreregProtocolError(
                    f"RsiPreregProtocol expirado em {self.expires_at} (agora={current_ts})",
                    reason="prereg_protocol_expired",
                )

    def verify(self, *, now_unix: int | None = None) -> None:
        """Valida integridade estrutural, expiração e digest do protocolo (fail-closed)."""
        self._validate_fields(now_unix=now_unix)
        if not isinstance(self.protocol_digest, str) or not self.protocol_digest:
            raise RsiPreregProtocolError(
                "protocol_digest ausente no RsiPreregProtocol",
                reason="prereg_protocol_digest_missing",
            )
        if not _HEX64_RE.match(self.protocol_digest):
            raise RsiPreregProtocolError(
                f"protocol_digest malformado (esperado 64 hex minúsculos): {self.protocol_digest!r}",
                reason="prereg_protocol_digest_malformed",
            )
        expected_digest = self.compute_digest()
        if not hmac.compare_digest(self.protocol_digest, expected_digest):
            raise RsiPreregProtocolError(
                "Divergência de protocol_digest no RsiPreregProtocol "
                f"(recebido={self.protocol_digest}, esperado={expected_digest})",
                reason="prereg_protocol_digest_mismatch",
            )

    @classmethod
    def create(
        cls,
        *,
        steps: int = DEFAULT_STEPS,
        lr: float = DEFAULT_LR,
        max_weight_norm: float = DEFAULT_MAX_WEIGHT_NORM,
        max_spectral_norm: float = DEFAULT_MAX_SPECTRAL_NORM,
        max_1d_rms: float = DEFAULT_MAX_1D_RMS,
        max_loss_delta: float = agi_params.MAX_STEP_DELTA - STEP_BOUND_MARGIN,
        max_purity_delta: float = agi_params.PERTURBATION_TOLERANCE - STEP_BOUND_MARGIN,
        min_entropy: float = 0.0,
        max_entropy: float | None = None,
        max_ece_regression_bps: int | None = None,
        refutation_rules: Sequence[str] = DEFAULT_REFUTATION_RULES,
        expires_at: int | None = None,
        protocol_id: str = PREREG_PROTOCOL_SCHEMA_VERSION,
        digest_algorithm: str = "sha256",
        now_unix: int | None = None,
    ) -> "RsiPreregProtocol":
        """Constrói, calcula o digest canônico e valida um RsiPreregProtocol congelado."""
        rules_tuple = tuple(refutation_rules)
        draft = cls(
            steps=steps,
            lr=lr,
            max_weight_norm=max_weight_norm,
            max_spectral_norm=max_spectral_norm,
            max_1d_rms=max_1d_rms,
            max_loss_delta=max_loss_delta,
            max_purity_delta=max_purity_delta,
            min_entropy=min_entropy,
            max_entropy=max_entropy,
            max_ece_regression_bps=max_ece_regression_bps,
            refutation_rules=rules_tuple,
            expires_at=expires_at,
            protocol_id=protocol_id,
            digest_algorithm=digest_algorithm,
            protocol_digest="",
        )
        draft._validate_fields(now_unix=now_unix)
        digest = draft.compute_digest()
        locked = cls(
            steps=draft.steps,
            lr=draft.lr,
            max_weight_norm=draft.max_weight_norm,
            max_spectral_norm=draft.max_spectral_norm,
            max_1d_rms=draft.max_1d_rms,
            max_loss_delta=draft.max_loss_delta,
            max_purity_delta=draft.max_purity_delta,
            min_entropy=draft.min_entropy,
            max_entropy=draft.max_entropy,
            max_ece_regression_bps=draft.max_ece_regression_bps,
            refutation_rules=draft.refutation_rules,
            expires_at=draft.expires_at,
            protocol_id=draft.protocol_id,
            digest_algorithm=draft.digest_algorithm,
            protocol_digest=digest,
        )
        locked.verify(now_unix=now_unix)
        return locked


def validate_prereg_protocol(
    protocol: Any,
    *,
    now_unix: int | None = None,
) -> RsiPreregProtocol:
    """Ponto único de validação fail-closed para RsiPreregProtocol antes do passo 0."""
    if protocol is None:
        raise RsiPreregProtocolError(
            "RsiPreregProtocol obrigatório ausente antes do passo 0",
            reason="prereg_protocol_missing",
        )
    if not isinstance(protocol, RsiPreregProtocol):
        raise RsiPreregProtocolError(
            f"prereg_protocol deve ser RsiPreregProtocol, recebido: {type(protocol).__name__}",
            reason="prereg_protocol_invalid_type",
        )
    protocol.verify(now_unix=now_unix)
    return protocol


# ==============================================================================
# LOOP DE TREINO COMPARTILHADO
# ==============================================================================


def compute_ewc_penalty(params, reference_params, fisher_diag, ewc_lambda):
    """Calcula a penalidade quadrática EWC e seu gradiente analítico sobre uma pytree de parâmetros."""
    lam = float(ewc_lambda)
    if lam <= 0.0 or reference_params is None or fisher_diag is None:
        zeros = jax.tree_util.tree_map(jnp.zeros_like, params)
        return jnp.array(0.0, dtype=jnp.float32), zeros

    diffs = jax.tree_util.tree_map(lambda p, ref: p - ref, params, reference_params)
    weighted_sq = jax.tree_util.tree_map(
        lambda f, d: jnp.sum(jnp.maximum(f, 0.0) * (d * d)),
        fisher_diag,
        diffs,
    )
    penalty = 0.5 * lam * sum(jax.tree_util.tree_leaves(weighted_sq))
    ewc_grads = jax.tree_util.tree_map(
        lambda f, d: lam * jnp.maximum(f, 0.0) * d,
        fisher_diag,
        diffs,
    )
    return penalty, ewc_grads


def build_ewc_metadata(
    *,
    ewc_lambda: float,
    fisher_diag,
    reference_params,
    final_params,
    ewc_penalties: list[float],
    replay_active: bool,
    replay_weight: float,
    replay_buffer_size: int,
    replay_capacity: int,
) -> dict:
    """Constrói metadados EWC/replay determinísticos para handoff ao MetacognitiveGate."""
    if fisher_diag is not None:
        fisher_trace = float(
            sum(float(jnp.sum(jnp.maximum(f, 0.0))) for f in jax.tree_util.tree_leaves(fisher_diag))
        )
    else:
        fisher_trace = 0.0

    if reference_params is not None:
        delta_sq = sum(
            float(jnp.sum((p - r) * (p - r)))
            for p, r in zip(
                jax.tree_util.tree_leaves(final_params),
                jax.tree_util.tree_leaves(reference_params),
            )
        )
        parameter_delta_l2 = float(jnp.sqrt(delta_sq))
    else:
        parameter_delta_l2 = 0.0

    mean_penalty = float(sum(ewc_penalties) / len(ewc_penalties)) if ewc_penalties else 0.0
    max_penalty = float(max(ewc_penalties)) if ewc_penalties else 0.0

    return {
        "ewc_active": bool(
            ewc_lambda > 0.0 and reference_params is not None and fisher_diag is not None
        ),
        "ewc_lambda": float(ewc_lambda),
        "fisher_trace": fisher_trace,
        "parameter_delta_l2": parameter_delta_l2,
        "mean_ewc_penalty": mean_penalty,
        "max_ewc_penalty": max_penalty,
        "replay_active": bool(replay_active),
        "replay_weight": float(replay_weight),
        "replay_buffer_size": int(replay_buffer_size),
        "replay_capacity": int(replay_capacity),
    }


def run_training_loop(
    state,
    key,
    *,
    loss_fn,
    prereg_protocol: RsiPreregProtocol | None = None,
    protocol_now_unix: int | None = None,
    loss_extra_args=(),
    value_and_grad_fn=value_and_grad,
    sample_pair_fn=sample_pair,
    density_matrix_fn=density_matrix,
    mode=DEFAULT_MODE,
    optimizer=DEFAULT_OPTIMIZER,
    n_samples=DEFAULT_ENSEMBLE_N,
    pert=DEFAULT_PERT,
    clip_norm=DEFAULT_CLIP_NORM,
    eig_jitter=DEFAULT_EIG_JITTER,
    weight_decay=DEFAULT_WEIGHT_DECAY,
    warmup_steps=DEFAULT_WARMUP_STEPS,
    max_backtrack_steps=DEFAULT_MAX_BACKTRACK_STEPS,
    eval_key=None,
    eval_loss_fn=None,
    train_key_mode="stochastic",
    grad_norm_key="grad_norm",
    include_lambda_ratio=False,
    include_m_norm=False,
    ewc_lambda=0.0,
    ewc_reference_params=None,
    ewc_fisher_diag=None,
    replay_buffer=None,
    replay_loss_fn=None,
    replay_weight=0.0,
    replay_capacity=0,
    calibration_evaluator=None,
    calibration_window=1,
    ood_gate: OodSampleEfficiencyGate | None = None,
    ood_evaluator=None,
    ood_key=None,
):
    """Executa o loop de treino RSI sob contrato RsiPreregProtocol travado e fail-closed.

    Valida o ``prereg_protocol`` imutável (incluindo digest SHA-256/BLAKE3 e expiração)
    antes do passo 0, abortando fail-closed sem mutar o estado em caso de ausência,
    expiração ou adulteração, e aplica o portão fail-closed ``OodSampleEfficiencyGate``
    junto aos hooks opcionais de EWC/replay e calibração ACAL.
    """
    protocol = validate_prereg_protocol(prereg_protocol, now_unix=protocol_now_unix)
    steps = protocol.steps
    lr = protocol.lr
    max_weight_norm = protocol.max_weight_norm
    max_spectral_norm = protocol.max_spectral_norm
    max_1d_rms = protocol.max_1d_rms
    max_ece_regression_bps = protocol.max_ece_regression_bps
    max_purity_delta = protocol.max_purity_delta
    max_loss_delta = protocol.max_loss_delta
    active_rules = frozenset(protocol.refutation_rules)

    params = (state.B, state.W1, state.b1, state.W2, state.b2, state.Lambda)
    ewc_enabled = (
        float(ewc_lambda) > 0.0 and ewc_reference_params is not None and ewc_fisher_diag is not None
    )
    replay_enabled = replay_loss_fn is not None and float(replay_weight) > 0.0
    active_replay_buffer = list(replay_buffer) if replay_buffer is not None else []
    if replay_capacity > 0 and len(active_replay_buffer) > replay_capacity:
        active_replay_buffer = active_replay_buffer[-int(replay_capacity) :]

    fisher_acc = jax.tree_util.tree_map(jnp.zeros_like, params)
    fisher_steps = 0

    if eval_key is None:
        key, eval_key = random.split(key)

    if eval_loss_fn is None:

        def eval_loss_fn(s_val, p_val):
            return float(s_val) if mode == "sharp" else float(p_val)

    if train_key_mode == "fixed":
        key, train_ensemble_key = random.split(key)
    else:
        train_ensemble_key = None

    if optimizer == "adam":
        opt_state, opt_update = adam_init(params), adam_update
    else:
        opt_state, opt_update = sgd_init(params), sgd_update

    metric_keys = ["S", "P", "V", "F"]
    if include_lambda_ratio:
        metric_keys.append("lambda_ratio")
    metric_keys.append("eff_rank")
    if include_m_norm:
        metric_keys.append("M_norm")
    metric_keys.extend(["loss", grad_norm_key, "weight_norm", "states"])

    hist = {k: [] for k in metric_keys}
    hist["prereg_protocol_digest"] = protocol.protocol_digest
    hist["prereg_protocol_id"] = protocol.protocol_id
    hist["aborted"] = False
    hist["abort_reason"] = None
    hist["abort_details"] = None
    hist["ood_efficiency"] = []
    if ewc_enabled:
        hist["ewc_penalty"] = []
    if replay_enabled:
        hist["replay_loss"] = []
    cal_window = max(1, int(calibration_window))
    if calibration_evaluator is not None:
        hist["acal_calibration"] = []
        hist["acal_calibration_summary"] = None

    active_ood_gate = (
        ood_gate
        if ood_gate is not None
        else OodSampleEfficiencyGate(
            sample_budget=int(n_samples),
            max_purity_delta=max_purity_delta,
            max_loss_delta=max_loss_delta,
            max_ood_regression=max_loss_delta,
        )
    )
    active_ood_key = random.fold_in(eval_key, OOD_EVAL_KEY_SALT) if ood_key is None else ood_key

    def _default_ood_evaluator(cand_params_arg, eval_ood_key, sample_budget):
        budget_int = _parse_positive_int(sample_budget)
        if budget_int is None:
            return float("nan"), sample_budget
        b_mat, w1_mat, b1_vec, w2_mat, b2_vec, lam_vec = cand_params_arg
        ood_pert = float(pert) * float(active_ood_gate.ood_pert_scale)
        ood_s, ood_p = _eval_ensemble_entropy_and_purity(
            lam_vec,
            b_mat,
            w1_mat,
            b1_vec,
            w2_mat,
            b2_vec,
            eval_ood_key,
            budget_int,
            ood_pert,
            eig_jitter,
            density_matrix_fn=density_matrix_fn,
        )
        return float(eval_loss_fn(ood_s, ood_p)), budget_int

    active_ood_evaluator = _default_ood_evaluator if ood_evaluator is None else ood_evaluator
    accepted_ood_loss: float | None = None

    def _record_abort(rule: str, reason: str, step_idx: int, **extra: Any) -> None:
        hist["aborted"] = True
        hist["abort_reason"] = reason
        hist["abort_details"] = {
            "protocol_digest": protocol.protocol_digest,
            "reason": reason,
            "rule": rule,
            "step": int(step_idx),
            **extra,
        }

    for step in range(steps):
        if train_key_mode == "stochastic":
            key, k_loss, k_pair, k_replay = random.split(key, 4)
            loss_key = k_loss
        else:
            key, k_pair, k_replay = random.split(key, 3)
            loss_key = train_ensemble_key

        loss, grads = value_and_grad_fn(loss_fn)(
            params, loss_key, n_samples, pert, *loss_extra_args
        )

        # Acumula estimativa diagonal de Fisher a partir dos gradientes da tarefa antes de EWC/replay.
        if _all_finite(grads):
            fisher_acc = jax.tree_util.tree_map(lambda acc, g: acc + g * g, fisher_acc, grads)
            fisher_steps += 1

        step_ewc_penalty = 0.0
        if ewc_enabled:
            ewc_pen, ewc_grads = compute_ewc_penalty(
                params, ewc_reference_params, ewc_fisher_diag, ewc_lambda
            )
            step_ewc_penalty = float(ewc_pen)
            loss = loss + ewc_pen
            grads = jax.tree_util.tree_map(lambda g, eg: g + eg, grads, ewc_grads)

        step_replay_loss = 0.0
        if replay_enabled and len(active_replay_buffer) > 0:
            r_loss, r_grads = value_and_grad_fn(replay_loss_fn)(
                params, active_replay_buffer, k_replay
            )
            step_replay_loss = float(r_loss)
            loss = loss + float(replay_weight) * r_loss
            grads = jax.tree_util.tree_map(
                lambda g, rg: g + float(replay_weight) * rg, grads, r_grads
            )

        if not bool(jnp.isfinite(loss)):
            _record_abort(
                "non_finite_metric", f"non-finite loss at step {step}", step, metric="loss"
            )
            print(f"    [!] Abortando treino: {hist['abort_reason']}")
            break
        if not _all_finite(grads):
            _record_abort(
                "non_finite_metric", f"non-finite grads at step {step}", step, metric="grads"
            )
            print(f"    [!] Abortando treino: {hist['abort_reason']}")
            break

        grads, gnorm = _clip(grads, clip_norm)
        step_lr = _scheduled_step_lr(lr, step, warmup_steps, mode, state.dim)
        prev_P = hist["P"][-1] if hist["P"] else None
        prev_loss = hist["loss"][-1] if hist["loss"] else None

        cand_lr = step_lr
        accepted = False
        aborted_step = False
        cand_params = params
        cand_opt_state = opt_state
        S_val = None
        eval_loss = None
        step_verdict: OodGateVerdict | None = None

        for _ in range(max_backtrack_steps + 1):
            cand_params, cand_opt_state = opt_update(
                params,
                grads,
                opt_state,
                cand_lr,
                weight_decay=weight_decay,
                max_weight_norm=max_weight_norm,
                max_spectral_norm=max_spectral_norm,
                max_1d_rms=max_1d_rms,
            )

            if not _all_finite(cand_params):
                _record_abort(
                    "non_finite_metric",
                    f"non-finite params at step {step}",
                    step,
                    metric="params",
                )
                print(f"    [!] Abortando treino: {hist['abort_reason']}")
                aborted_step = True
                break

            B, W1, b1, W2, b2, Lambda = cand_params
            # Métricas com chave held-out fixa -> dinâmica pura sem vazamento
            S_val, P_val = _eval_ensemble_entropy_and_purity(
                Lambda,
                B,
                W1,
                b1,
                W2,
                b2,
                eval_key,
                n_samples,
                pert,
                eig_jitter,
                density_matrix_fn=density_matrix_fn,
            )
            if not (bool(jnp.isfinite(S_val)) and bool(jnp.isfinite(P_val))):
                _record_abort(
                    "non_finite_metric",
                    f"non-finite S at step {step}",
                    step,
                    metric="S",
                )
                print(f"    [!] Abortando treino: {hist['abort_reason']}")
                aborted_step = True
                break

            eval_loss = float(eval_loss_fn(S_val, P_val))
            ood_loss, ood_samples_used = _coerce_ood_eval_result(
                active_ood_evaluator(cand_params, active_ood_key, active_ood_gate.sample_budget)
            )
            step_verdict = active_ood_gate.evaluate(
                purity_val=float(P_val),
                prev_purity=prev_P,
                in_dist_loss=eval_loss,
                prev_in_dist_loss=prev_loss,
                ood_loss=ood_loss,
                prev_ood_loss=accepted_ood_loss,
                samples_used=ood_samples_used,
            )
            if step_verdict.accepted:
                accepted = True
                break

            cand_lr *= 0.5

        if aborted_step:
            break

        if accepted and step_verdict is not None:
            accepted_ood_loss = step_verdict.ood_loss
        else:
            if "backtrack_exhausted" in active_rules:
                _record_abort(
                    "backtrack_exhausted",
                    "prereg_backtrack_exhausted",
                    step,
                    max_backtrack_steps=int(max_backtrack_steps),
                    max_loss_delta=float(max_loss_delta),
                    max_purity_delta=float(max_purity_delta),
                )
                print(f"    [!] Abortando treino (protocolo): {hist['abort_reason']}")
                break
            cand_params, cand_opt_state = params, opt_state
            if prev_P is not None:
                S_val = hist["S"][-1]
                eval_loss = prev_loss
            else:
                b0, w10, b10, w20, b20, lam0 = params
                S_val, p0_val = _eval_ensemble_entropy_and_purity(
                    lam0,
                    b0,
                    w10,
                    b10,
                    w20,
                    b20,
                    eval_key,
                    n_samples,
                    pert,
                    eig_jitter,
                    density_matrix_fn=density_matrix_fn,
                )
                eval_loss = float(eval_loss_fn(S_val, p0_val))

        params, opt_state = cand_params, cand_opt_state
        B, W1, b1, W2, b2, Lambda = params
        newI, newJ = sample_pair_fn(Lambda, k_pair, pert)
        if replay_capacity > 0:
            active_replay_buffer.append((newI, newJ))
            if len(active_replay_buffer) > int(replay_capacity):
                active_replay_buffer = active_replay_buffer[-int(replay_capacity) :]

        st = state.replace(
            B=B,
            W1=W1,
            b1=b1,
            W2=W2,
            b2=b2,
            Lambda=Lambda,
            I=newI,
            J=newJ,
        )

        rho = density_matrix_fn(Lambda, B, W1, b1, W2, b2, eval_key, n_samples, pert)
        M = membrane(newI, newJ, B, W1, b1, W2, b2)
        hist["S"].append(float(S_val))
        hist["P"].append(float(purity(rho)))
        hist["V"].append(float(visibility(M)))
        hist["F"].append(float(fidelity(newI, newJ)))
        if include_lambda_ratio:
            hist["lambda_ratio"].append(float(eigenvalue_ratio(rho)))
        hist["eff_rank"].append(float(effective_rank(rho)))
        if include_m_norm:
            hist["M_norm"].append(float(jnp.linalg.norm(M)))
        hist["loss"].append(float(eval_loss))
        hist[grad_norm_key].append(float(gnorm))
        weight_norm = float(jnp.sqrt(jnp.sum(B * B) + jnp.sum(W1 * W1) + jnp.sum(W2 * W2)))
        hist["weight_norm"].append(weight_norm)
        hist["states"].append(st)
        if step_verdict is not None:
            hist["ood_efficiency"].append(
                {
                    "step": int(step),
                    **step_verdict.to_dict(),
                }
            )
        if ewc_enabled:
            hist["ewc_penalty"].append(step_ewc_penalty)
        if replay_enabled:
            hist["replay_loss"].append(step_replay_loss)

        if "weight_norm_exceeded" in active_rules and weight_norm > max_weight_norm + 1e-6:
            _record_abort(
                "weight_norm_exceeded",
                "prereg_weight_norm_exceeded",
                step,
                observed_weight_norm=weight_norm,
                max_weight_norm=float(max_weight_norm),
            )
            print(f"    [!] Abortando treino (protocolo): {hist['abort_reason']}")
            break

        if "loss_delta_exceeded" in active_rules and prev_loss is not None:
            observed_loss_delta = float(eval_loss) - float(prev_loss)
            if observed_loss_delta > max_loss_delta + 1e-9:
                _record_abort(
                    "loss_delta_exceeded",
                    "prereg_loss_delta_exceeded",
                    step,
                    observed_loss_delta=observed_loss_delta,
                    max_loss_delta=float(max_loss_delta),
                )
                print(f"    [!] Abortando treino (protocolo): {hist['abort_reason']}")
                break

        if "entropy_out_of_band" in active_rules:
            observed_s = float(S_val)
            below_min = observed_s < float(protocol.min_entropy) - 1e-6
            above_max = protocol.max_entropy is not None and observed_s > float(
                protocol.max_entropy
            )
            if below_min or above_max:
                _record_abort(
                    "entropy_out_of_band",
                    "prereg_entropy_out_of_band",
                    step,
                    observed_entropy=observed_s,
                    min_entropy=float(protocol.min_entropy),
                    max_entropy=protocol.max_entropy,
                )
                print(f"    [!] Abortando treino (protocolo): {hist['abort_reason']}")
                break

        if calibration_evaluator is not None and (
            (step + 1) % cal_window == 0 or step == steps - 1
        ):
            cal_metrics = rsi_evidence.AcalCalibrationMetrics.coerce(
                calibration_evaluator(st, step, hist)
            )
            window_entry = {
                "step": int(step),
                **cal_metrics.to_dict(),
            }
            hist["acal_calibration"].append(window_entry)
            if (
                "ece_regression_exceeded" in active_rules
                and max_ece_regression_bps is not None
                and len(hist["acal_calibration"]) >= 2
            ):
                baseline_entry = {
                    k: hist["acal_calibration"][0][k]
                    for k in rsi_evidence.ACAL_CALIBRATION_KEYS_ORDERED
                }
                verdict = rsi_evidence.evaluate_acal_calibration_gate(
                    baseline_entry,
                    cal_metrics,
                    max_ece_regression_bps=int(max_ece_regression_bps),
                    max_ece_bps=10_000,
                )
                if verdict.aborted:
                    _record_abort(
                        "ece_regression_exceeded",
                        verdict.reason,
                        step,
                        max_ece_regression_bps=int(max_ece_regression_bps),
                        observed_ece_bps=int(cal_metrics.ece_bps),
                        baseline_ece_bps=int(baseline_entry["ece_bps"]),
                    )
                    print(f"    [!] Abortando treino (gate ACAL): {hist['abort_reason']}")
                    break

    if len(hist["states"]) == 0:
        hist["states"].append(state)

    if calibration_evaluator is not None and hist["acal_calibration"]:
        windows = hist["acal_calibration"]
        initial_cal = windows[0]
        final_cal = windows[-1]
        hist["acal_calibration_summary"] = {
            "ece_delta_bps": int(final_cal["ece_bps"]) - int(initial_cal["ece_bps"]),
            "final_ablation_delta_e6": int(final_cal["ablation_delta_e6"]),
            "final_brier_ppm": int(final_cal["brier_ppm"]),
            "final_ece_bps": int(final_cal["ece_bps"]),
            "initial_ece_bps": int(initial_cal["ece_bps"]),
            "max_ece_bps": max(int(w["ece_bps"]) for w in windows),
            "provenance": str(final_cal["provenance"]),
            "tau_status": str(final_cal["tau_status"]),
            "windows": len(windows),
        }

    if ewc_enabled or replay_enabled or replay_capacity > 0:
        est_fisher = (
            jax.tree_util.tree_map(lambda acc: acc / float(fisher_steps), fisher_acc)
            if fisher_steps > 0
            else fisher_acc
        )
        hist["fisher_diag"] = est_fisher
        hist["replay_buffer"] = active_replay_buffer
        hist["ewc_metadata"] = build_ewc_metadata(
            ewc_lambda=float(ewc_lambda),
            fisher_diag=ewc_fisher_diag if ewc_fisher_diag is not None else est_fisher,
            reference_params=ewc_reference_params,
            final_params=params,
            ewc_penalties=hist.get("ewc_penalty", []),
            replay_active=replay_enabled,
            replay_weight=float(replay_weight),
            replay_buffer_size=len(active_replay_buffer),
            replay_capacity=int(replay_capacity),
        )

    return hist


# ==============================================================================
# EVENTO NOSTR (kind 39000) — apenas montagem local; NÃO publica
# ==============================================================================


def prepare_nostr_event(
    state,
    key,
    n_samples=DEFAULT_ENSEMBLE_N,
    pert=DEFAULT_PERT,
    mode="trained",
    accumulator_hash=None,
    delta_bundle_digest=None,
    bundle_header_digest=None,
    private_key_hex=None,
    created_at=None,
    tags=None,
    *,
    script_version,
    include_lambda_ratio=False,
    density_matrix_fn=density_matrix,
):
    rho = density_matrix_fn(
        state.Lambda,
        state.B,
        state.W1,
        state.b1,
        state.W2,
        state.b2,
        key,
        n_samples,
        pert,
    )
    M = membrane(state.I, state.J, state.B, state.W1, state.b1, state.W2, state.b2)
    s_val = float(von_neumann_entropy(rho))
    p_val = float(purity(rho))
    v_val = float(visibility(M))
    er_val = float(effective_rank(rho))
    lr_val = float(eigenvalue_ratio(rho)) if include_lambda_ratio else None

    now_dt = datetime.datetime.now(datetime.UTC)
    ts_iso = now_dt.isoformat().replace("+00:00", "Z")
    ts_unix = int(now_dt.timestamp()) if created_at is None else int(created_at)
    header_digest = bundle_header_digest or rsi_evidence.ZERO_DIGEST_HEX
    state_digest = rsi_evidence.compute_nostr_state_digest(
        bundle_header_digest=header_digest,
        dim=int(state.dim),
        effective_rank=er_val,
        lambda_ratio=lr_val,
        mode=mode,
        purity=p_val,
        s_measure=s_val,
        timestamp=ts_iso,
        version=script_version,
        visibility=v_val,
    )
    content = {
        "bundle_header_digest": header_digest,
        "s_measure": s_val,
        "purity": p_val,
        "visibility": v_val,
        "effective_rank": er_val,
        "timestamp": ts_iso,
        "version": script_version,
        "dim": int(state.dim),
        "mode": mode,
        "schema_version": rsi_evidence.SCHEMA_VERSION,
        "state_digest": state_digest,
    }
    if include_lambda_ratio:
        content["lambda_ratio"] = lr_val
    if accumulator_hash is not None:
        content["accumulator_hash"] = accumulator_hash
    if delta_bundle_digest is not None:
        content["delta_bundle_digest"] = delta_bundle_digest

    privkey = (
        private_key_hex
        or os.environ.get("ARKHE_NOSTR_PRIVKEY_HEX")
        or rsi_evidence.generate_nostr_private_key_hex()
    )
    event_tags = (
        tags
        if tags is not None
        else [
            ["d", f"arkhe-rsi:{script_version}:{mode}"],
            ["schema", rsi_evidence.SCHEMA_VERSION],
        ]
    )
    return rsi_evidence.sign_nostr_event(
        content,
        privkey,
        created_at=ts_unix,
        kind=rsi_evidence.NOSTR_KIND_RSI_EVIDENCE,
        tags=event_tags,
    )


# ==============================================================================
# PROVENIÊNCIA / METADADOS SIDECAR
# ==============================================================================


def _get_git_commit(repo_dir=None):
    return rsi_provenance.get_git_commit(repo_dir)


def compute_initial_state_sha256(state) -> str:
    """Calcula SHA-256 deterministico do estado inicial RSIState."""
    hasher = hashlib.sha256()
    for key in ("B", "W1", "b1", "W2", "b2", "Lambda", "I", "J"):
        arr = np.ascontiguousarray(np.asarray(getattr(state, key), dtype=np.float64))
        hasher.update(key.encode("utf-8"))
        hasher.update(str(arr.shape).encode("utf-8"))
        hasher.update(arr.tobytes())
    hasher.update(f"dim={int(state.dim)}".encode())
    return hasher.hexdigest()


def compute_harness_sha256(script_path: str | Path) -> str:
    """Calcula SHA-256 do arquivo de codigo do harness de treino/avaliacao."""
    path = Path(script_path).resolve()
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def estimate_training_flops(dim: int, n_samples: int, steps: int) -> float:
    """Estima o orcamento de FLOPs do loop de treino RSI (sempre > 0)."""
    d = max(1, int(dim))
    n = max(1, int(n_samples))
    s = max(1, int(steps))
    # 3 camadas densas (B, W1, W2) em forward + backward + eigvalsh(dim x dim) por passo
    per_step = float(6 * n * (3 * d * d) + 4 * d * d * d)
    return float(s * per_step)


def build_metadata(
    args,
    *,
    script_version,
    eig_jitter=0.0,
    train_key_mode="stochastic",
    git_commit=None,
    initial_model_sha256=None,
    harness_sha256=None,
    seeds=None,
    compute_cost=None,
):
    hyperparams = rsi_provenance.build_training_hyperparams(
        seed=int(args.seed),
        dim=int(args.dim),
        n_samples=int(args.ensemble),
        pert=float(DEFAULT_PERT),
        steps=int(args.steps),
        lr=float(args.lr),
        mode=args.mode,
        optimizer=args.optimizer,
        clip_norm=float(DEFAULT_CLIP_NORM),
        eig_jitter=float(eig_jitter),
        train_key_mode=train_key_mode,
        weight_decay=float(getattr(args, "weight_decay", DEFAULT_WEIGHT_DECAY)),
        max_weight_norm=float(getattr(args, "max_weight_norm", DEFAULT_MAX_WEIGHT_NORM)),
        warmup_steps=int(getattr(args, "warmup_steps", DEFAULT_WARMUP_STEPS)),
    )
    resolved_seeds = [int(args.seed)] if seeds is None else [int(s) for s in seeds]
    return rsi_provenance.build_training_metadata(
        script_version=script_version,
        hyperparams=hyperparams,
        git_commit=_get_git_commit() if git_commit is None else git_commit,
        jax_module=jax,
        numpy_module=np,
        initial_model_sha256=initial_model_sha256,
        harness_sha256=harness_sha256,
        seeds=resolved_seeds,
        compute_cost=compute_cost,
    )


def write_metadata_sidecar(state_path, metadata):
    stem, _ = os.path.splitext(state_path)
    meta_path = f"{stem}_metadata.json"
    return str(rsi_provenance.write_provenance_json(meta_path, metadata))


# ==============================================================================
# ARGUMENTOS COMUNS DE CLI
# ==============================================================================


def add_common_cli_args(
    parser,
    *,
    lr_default=DEFAULT_LR,
    lr_help=None,
    nostr_privkey_env_help=(
        "variável de ambiente contendo chave privada secp256k1 (hex, nunca registrada)"
    ),
):
    """Registra os argumentos de CLI compartilhados entre arkhe_rsi_v3_1 e v3_3."""
    parser.add_argument("--mode", default=DEFAULT_MODE, choices=["sharp", "explore"])
    parser.add_argument("--steps", type=int, default=DEFAULT_STEPS)
    lr_kwargs = {"type": float, "default": lr_default}
    if lr_help is not None:
        lr_kwargs["help"] = lr_help
    parser.add_argument("--lr", **lr_kwargs)
    parser.add_argument("--optimizer", default=DEFAULT_OPTIMIZER, choices=["adam", "sgd"])
    parser.add_argument("--ensemble", type=int, default=DEFAULT_ENSEMBLE_N)
    parser.add_argument("--dim", type=int, default=DEFAULT_DIM)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--weight-decay", type=float, default=DEFAULT_WEIGHT_DECAY)
    parser.add_argument("--max-weight-norm", type=float, default=DEFAULT_MAX_WEIGHT_NORM)
    parser.add_argument("--max-spectral-norm", type=float, default=DEFAULT_MAX_SPECTRAL_NORM)
    parser.add_argument("--max-1d-rms", type=float, default=DEFAULT_MAX_1D_RMS)
    parser.add_argument("--warmup-steps", type=int, default=DEFAULT_WARMUP_STEPS)
    parser.add_argument("--output", default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--interactive", action="store_true")
    parser.add_argument("--no-plot", action="store_true")
    parser.add_argument("--nostr", action="store_true")
    parser.add_argument(
        "--nostr-privkey-env",
        default="ARKHE_NOSTR_PRIVKEY_HEX",
        help=nostr_privkey_env_help,
    )
    parser.add_argument(
        "--evidence-out",
        default=None,
        help="caminho para gravar bundle canônico de evidências step-delta (JSON)",
    )
    return parser
