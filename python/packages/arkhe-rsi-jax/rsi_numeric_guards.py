"""Módulo compartilhado de guardas numéricos e otimizador AdamW para pipelines Dream-RSI.

Unifica em um único ponto reutilizável os mecanismos de estabilidade numérica
seguindo ``arkhe_rsi_v3_3.py`` e os limites canônicos de ``agi_params.py``:

- Otimizador AdamW com weight decay desacoplado sobre qualquer pytree JAX
  (tuplas ou dicionários de tensores).
- Gradient clipping global por norma L2.
- Tetos de norma por tensor: norma espectral em matrizes (>=2D), norma de
  Frobenius em matrizes (>=2D), RMS em vetores 1D e magnitude em escalares 0D.
- Teto combinado de norma de Frobenius sobre todas as matrizes >=2D limitado a
  ``agi_params.MAX_WEIGHT_NORM`` (``25.0``), garantindo invariância independente
  da dimensão do modelo.
- Verificação fail-closed de finitude por passo sobre ``loss``, gradientes,
  norma do gradiente, taxa de aprendizado e parâmetros candidatos, abortando
  explicitamente com ``NumericGuardError`` antes de qualquer emissão de artefatos.
"""

from __future__ import annotations

import math
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from functools import partial
from typing import Any, NamedTuple

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import agi_params  # noqa: E402
import jax  # noqa: E402
import jax.numpy as jnp  # noqa: E402
from jax import jit  # noqa: E402

DEFAULT_CLIP_NORM: float = 5.0
DEFAULT_WEIGHT_DECAY: float = 1e-2
DEFAULT_MAX_WEIGHT_NORM: float = float(agi_params.MAX_WEIGHT_NORM)
DEFAULT_MAX_SPECTRAL_NORM: float = 2.5
DEFAULT_MAX_1D_RMS: float = 1.0
DEFAULT_BETA1: float = 0.9
DEFAULT_BETA2: float = 0.999
DEFAULT_EPS: float = 1e-8
_NORM_TOLERANCE: float = 1e-4


class NumericGuardError(ValueError):
    """Erro explícito disparado em modo fail-closed diante de violação numérica."""

    def __init__(
        self,
        reason: str,
        *,
        stage: str | None = None,
        step: int | None = None,
    ) -> None:
        self.reason = str(reason)
        self.stage = stage
        self.step = step
        prefix_parts: list[str] = []
        if stage:
            prefix_parts.append(f"stage={stage}")
        if step is not None:
            prefix_parts.append(f"step={step}")
        prefix = f"[{', '.join(prefix_parts)}] " if prefix_parts else ""
        super().__init__(f"Numeric guard abort: {prefix}{self.reason}")


class AdamWState(NamedTuple):
    """Estado de momentos e contador de passos do otimizador AdamW."""

    m: Any
    v: Any
    t: Any


@dataclass(frozen=True)
class NumericGuardConfig:
    """Configuração imutável dos guardas numéricos aplicados a cada passo."""

    clip_norm: float = DEFAULT_CLIP_NORM
    weight_decay: float = DEFAULT_WEIGHT_DECAY
    max_weight_norm: float | None = DEFAULT_MAX_WEIGHT_NORM
    max_spectral_norm: float | None = DEFAULT_MAX_SPECTRAL_NORM
    max_1d_rms: float | None = DEFAULT_MAX_1D_RMS
    beta1: float = DEFAULT_BETA1
    beta2: float = DEFAULT_BETA2
    eps: float = DEFAULT_EPS


def is_finite_scalar(value: Any) -> bool:
    """Retorna True se ``value`` puder ser convertido em float finito."""
    try:
        return math.isfinite(float(value))
    except (TypeError, ValueError, OverflowError):
        return False


def all_finite(pytree: Any) -> bool:
    """Retorna True se todos os elementos de todas as folhas do pytree forem finitos."""
    leaves = jax.tree_util.tree_leaves(pytree)
    return all(bool(jnp.all(jnp.isfinite(x))) for x in leaves)


def global_norm(pytree: Any) -> jnp.ndarray:
    """Calcula norma L2 global sobre todas as folhas de um pytree JAX."""
    leaves = jax.tree_util.tree_leaves(pytree)
    if not leaves:
        return jnp.asarray(0.0, dtype=jnp.float32)
    sq_sum = sum(jnp.sum(x * x) for x in leaves)
    return jnp.sqrt(sq_sum)


def combined_2d_frobenius_norm(pytree: Any) -> float:
    """Calcula a norma de Frobenius combinada sobre todas as matrizes (>=2D) do pytree."""
    sq_sum = 0.0
    for leaf in jax.tree_util.tree_leaves(pytree):
        arr = jnp.asarray(leaf)
        if arr.ndim >= 2:
            if not bool(jnp.all(jnp.isfinite(arr))):
                return float("nan")
            sq_sum += float(jnp.sum(arr.astype(jnp.float32) ** 2))
    return math.sqrt(sq_sum)


def clip_grads(
    grads: Any,
    clip_norm: float = DEFAULT_CLIP_NORM,
) -> tuple[Any, jnp.ndarray]:
    """Aplica gradient clipping global e retorna ``(grads_clipped, gnorm_original)``."""
    gnorm = global_norm(grads)
    if clip_norm is None or clip_norm <= 0.0:
        return grads, gnorm
    coeff = jnp.where(
        jnp.isfinite(gnorm),
        jnp.minimum(1.0, clip_norm / (gnorm + 1e-10)),
        jnp.nan,
    )
    clipped = jax.tree_util.tree_map(lambda g: g * coeff, grads)
    return clipped, gnorm


def cap_param_norm(
    p: jnp.ndarray,
    max_weight_norm: float | None = DEFAULT_MAX_WEIGHT_NORM,
    max_spectral_norm: float | None = DEFAULT_MAX_SPECTRAL_NORM,
    max_1d_rms: float | None = DEFAULT_MAX_1D_RMS,
) -> jnp.ndarray:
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
    if p.ndim == 0 and max_1d_rms is not None and max_1d_rms > 0.0:
        mag = jnp.abs(p)
        scale = jnp.where(
            jnp.isfinite(mag),
            jnp.minimum(1.0, max_1d_rms / (mag + 1e-10)),
            jnp.nan,
        )
        return p * scale
    return p


def cap_pytree_norms(
    params: Any,
    max_weight_norm: float | None = DEFAULT_MAX_WEIGHT_NORM,
    max_spectral_norm: float | None = DEFAULT_MAX_SPECTRAL_NORM,
    max_1d_rms: float | None = DEFAULT_MAX_1D_RMS,
) -> Any:
    """Aplica tetos por tensor e teto combinado de Frobenius nas matrizes (>=2D)."""
    capped = jax.tree_util.tree_map(
        lambda p: cap_param_norm(p, max_weight_norm, max_spectral_norm, max_1d_rms),
        params,
    )
    if max_weight_norm is not None and max_weight_norm > 0.0:
        leaves = jax.tree_util.tree_leaves(capped)
        mat_leaves = [x for x in leaves if x.ndim >= 2]
        if mat_leaves:
            total_norm = jnp.sqrt(sum(jnp.sum(x * x) for x in mat_leaves))
            global_scale = jnp.where(
                jnp.isfinite(total_norm),
                jnp.minimum(1.0, max_weight_norm / (total_norm + 1e-10)),
                jnp.nan,
            )
            capped = jax.tree_util.tree_map(
                lambda p: p * global_scale if p.ndim >= 2 else p,
                capped,
            )
    return capped


def adamw_init(params: Any) -> AdamWState:
    """Inicializa momentos zerados e contador ``t=0`` para qualquer pytree JAX."""
    zeros_m = jax.tree_util.tree_map(jnp.zeros_like, params)
    zeros_v = jax.tree_util.tree_map(jnp.zeros_like, params)
    return AdamWState(m=zeros_m, v=zeros_v, t=jnp.asarray(0, dtype=jnp.int32))


@partial(
    jit,
    static_argnames=("beta1", "beta2", "eps", "max_weight_norm", "max_spectral_norm", "max_1d_rms"),
)
def adamw_update(
    params: Any,
    grads: Any,
    state: AdamWState,
    lr: float,
    beta1: float = DEFAULT_BETA1,
    beta2: float = DEFAULT_BETA2,
    eps: float = DEFAULT_EPS,
    weight_decay: float = DEFAULT_WEIGHT_DECAY,
    max_weight_norm: float | None = DEFAULT_MAX_WEIGHT_NORM,
    max_spectral_norm: float | None = DEFAULT_MAX_SPECTRAL_NORM,
    max_1d_rms: float | None = DEFAULT_MAX_1D_RMS,
) -> tuple[Any, AdamWState]:
    """Passo AdamW JIT-compilado com weight decay desacoplado e tetos de norma."""
    t = state.t + 1
    m = jax.tree_util.tree_map(lambda mk, g: beta1 * mk + (1.0 - beta1) * g, state.m, grads)
    v = jax.tree_util.tree_map(lambda vk, g: beta2 * vk + (1.0 - beta2) * (g * g), state.v, grads)
    bc1 = 1.0 - beta1**t
    bc2 = 1.0 - beta2**t

    def _step_param(p: jnp.ndarray, mk: jnp.ndarray, vk: jnp.ndarray) -> jnp.ndarray:
        decay = lr * weight_decay * p
        return p - decay - lr * (mk / bc1) / (jnp.sqrt(vk / bc2) + eps)

    raw_new = jax.tree_util.tree_map(_step_param, params, m, v)
    capped_new = cap_pytree_norms(
        raw_new,
        max_weight_norm=max_weight_norm,
        max_spectral_norm=max_spectral_norm,
        max_1d_rms=max_1d_rms,
    )
    return capped_new, AdamWState(m=m, v=v, t=t)


def guarded_adamw_step(
    params: Any,
    loss: Any,
    grads: Any,
    state: AdamWState,
    lr: float,
    *,
    step: int | None = None,
    stage: str | None = None,
    config: NumericGuardConfig | None = None,
) -> tuple[Any, AdamWState, float]:
    """Executa um passo AdamW protegido com verificação fail-closed de finitude e norma."""
    cfg = config or NumericGuardConfig()

    if not is_finite_scalar(lr) or float(lr) <= 0.0:
        raise NumericGuardError(f"invalid learning rate lr={lr!r}", stage=stage, step=step)
    if not is_finite_scalar(loss):
        raise NumericGuardError(f"Non-finite loss ({loss!r})", stage=stage, step=step)
    if not all_finite(grads):
        raise NumericGuardError("Non-finite gradients detected", stage=stage, step=step)

    clipped_grads, gnorm = clip_grads(grads, clip_norm=cfg.clip_norm)
    gnorm_float = float(gnorm)
    if not is_finite_scalar(gnorm_float):
        raise NumericGuardError(f"Non-finite grad_norm ({gnorm_float!r})", stage=stage, step=step)

    cand_params, cand_state = adamw_update(
        params,
        clipped_grads,
        state,
        float(lr),
        beta1=cfg.beta1,
        beta2=cfg.beta2,
        eps=cfg.eps,
        weight_decay=cfg.weight_decay,
        max_weight_norm=cfg.max_weight_norm,
        max_spectral_norm=cfg.max_spectral_norm,
        max_1d_rms=cfg.max_1d_rms,
    )

    if not all_finite(cand_params):
        raise NumericGuardError(
            "Non-finite candidate parameters after update", stage=stage, step=step
        )

    if cfg.max_weight_norm is not None and cfg.max_weight_norm > 0.0:
        wnorm = combined_2d_frobenius_norm(cand_params)
        if not is_finite_scalar(wnorm) or wnorm > cfg.max_weight_norm + _NORM_TOLERANCE:
            raise NumericGuardError(
                f"combined 2D weight_norm={wnorm!r} exceeded ceiling {cfg.max_weight_norm}",
                stage=stage,
                step=step,
            )

    return cand_params, cand_state, gnorm_float


def assert_finite_metrics(
    metrics: Mapping[str, Any],
    *,
    stage: str | None = None,
    step: int | None = None,
) -> None:
    """Valida recursivamente que todas as métricas numéricas em ``metrics`` são finitas."""
    for key, val in metrics.items():
        if isinstance(val, Mapping):
            nested_stage = f"{stage}.{key}" if stage else str(key)
            assert_finite_metrics(val, stage=nested_stage, step=step)
        elif isinstance(val, (int, float)) and not isinstance(val, bool):
            if not math.isfinite(float(val)):
                raise NumericGuardError(
                    f"Non-finite metric {key!r}={val!r}",
                    stage=stage,
                    step=step,
                )
