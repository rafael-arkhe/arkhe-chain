"""Harness determinístico de coordinate-check μP + WSD + Muon/AdamW em NumPy puro.

Executa mini-proxies de atenção GQA + QK-Norm em larguras crescentes (`d=64 -> 128 -> 256`),
aplica partição estritamente disjunta Muon (matrizes 2D ocultas via Newton-Schulz) /
AdamW (embeddings, `lm_head` e normas 1D), schedule WSD e acumuladores FP32 com `z-loss`,
emitindo um `MuPCoordinateCheckSpec` assinado por digest com `optimal_lr_drift` medido
empiricamente.

Sem acoplamento a PyTorch/JAX e sem importar ou duplicar acumuladores de `arkhe-rsi-jax`.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from arkhe_runtime.pretraining_arch_contract import (
    ALLOWED_PARAMETERIZATION_MODES,
    MUP_COORDINATE_CHECK_MAX_ACT_NORM_RATIO,
    MUP_COORDINATE_CHECK_MAX_DRIFT,
    REQUIRED_LR_SCHEDULE,
    REQUIRED_MASTER_ACCUMULATOR_DTYPE,
    CoordinateCheckEvidence,
    MuPCoordinateCheckSpec,
    PretrainingArchContractError,
)

DEFAULT_WIDTHS: tuple[int, ...] = (64, 128, 256)
DEFAULT_LR_GRID: tuple[float, ...] = (
    0.005,
    0.01,
    0.02,
    0.04,
    0.08,
    0.16,
)
DEFAULT_HEAD_DIM = 16
DEFAULT_VOCAB_SIZE = 24
DEFAULT_SEQ_LEN = 6
DEFAULT_BATCH_SIZE = 8
DEFAULT_WARMUP_STEPS = 2
DEFAULT_STABLE_STEPS = 4
DEFAULT_DECAY_STEPS = 2
DEFAULT_Z_LOSS_COEFF = 1e-4
DEFAULT_SEED = 20260419

MUON_PROXY_PARAM_GROUPS: tuple[str, ...] = ("hidden_2d_attn_proj", "hidden_2d_mlp_weights")
ADAMW_PROXY_PARAM_GROUPS: tuple[str, ...] = ("token_embeddings", "lm_head", "rmsnorm_1d")

_MUON_PARAM_NAMES: frozenset[str] = frozenset({"w_q", "w_k", "w_v", "w_o", "w_1", "w_2"})
_ADAMW_PARAM_NAMES: frozenset[str] = frozenset(
    {"embed", "lm_head", "attn_norm_w", "ffn_norm_w", "final_norm_w", "q_norm_w", "k_norm_w"}
)
_ALL_PARAM_NAMES: frozenset[str] = _MUON_PARAM_NAMES | _ADAMW_PARAM_NAMES


@dataclass(frozen=True)
class TrialMeasurement:
    """Resultado determinístico de um ensaio `(width, lr)` no proxy GQA + QK-Norm."""

    width: int
    lr: float
    final_loss: float
    activation_rms: float


def wsd_lr_multiplier(
    step: int,
    *,
    warmup_steps: int,
    stable_steps: int,
    decay_steps: int,
    min_lr_ratio: float = 0.1,
) -> float:
    """Calcula o multiplicador de taxa de aprendizado do schedule WSD (Warmup-Stable-Decay)."""
    if warmup_steps <= 0 or stable_steps <= 0 or decay_steps <= 0:
        raise PretrainingArchContractError(
            "Schedule WSD exige warmup_steps, stable_steps e decay_steps estritamente positivos.",
            reason="invalid_wsd_schedule_steps",
        )
    if step < warmup_steps:
        return float(step + 1) / float(warmup_steps)
    if step < warmup_steps + stable_steps:
        return 1.0
    decay_step = min(step - warmup_steps - stable_steps + 1, decay_steps)
    frac = float(decay_step) / float(decay_steps)
    return float(1.0 - (1.0 - min_lr_ratio) * frac)


def newton_schulz_orthogonalize(
    grad: np.ndarray, *, steps: int = 3, eps: float = 1e-7
) -> np.ndarray:
    """Ortogonalização quíntica de Newton-Schulz em FP32 para o otimizador Muon em matrizes 2D."""
    if grad.ndim != 2:
        raise PretrainingArchContractError(
            f"Muon exige matrizes 2D ocultas; recebido tensor {grad.ndim}D.",
            reason="muon_non_2d_tensor",
        )
    x = np.asarray(grad, dtype=np.float32)
    transposed = False
    if x.shape[0] > x.shape[1]:
        x = x.T
        transposed = True
    norm = float(np.linalg.norm(x))
    if not math.isfinite(norm) or norm < eps:
        out = np.zeros_like(x, dtype=np.float32)
        return out.T if transposed else out
    x = x / np.float32(norm + eps)
    a = np.float32(3.4445)
    b = np.float32(-4.7750)
    c = np.float32(2.0315)
    for _ in range(steps):
        gram = x @ x.T
        poly = b * gram + c * (gram @ gram)
        x = a * x + poly @ x
    return x.T if transposed else x


def _rmsnorm_forward(
    x: np.ndarray, weight: np.ndarray, eps: float = 1e-6
) -> tuple[np.ndarray, np.ndarray]:
    x32 = x.astype(np.float32, copy=False)
    inv_rms = (np.mean(x32 * x32, axis=-1, keepdims=True) + np.float32(eps)) ** np.float32(-0.5)
    out = (x32 * inv_rms) * weight.astype(np.float32, copy=False)
    return out.astype(np.float32, copy=False), inv_rms.astype(np.float32, copy=False)


def _rmsnorm_backward(
    dout: np.ndarray,
    x: np.ndarray,
    weight: np.ndarray,
    inv_rms: np.ndarray,
) -> tuple[np.ndarray, np.ndarray]:
    x_norm = x * inv_rms
    reduce_axes = tuple(range(x.ndim - 1))
    dweight = np.sum(dout * x_norm, axis=reduce_axes, dtype=np.float32)
    dx_norm = dout * weight
    mean_dot = np.mean(dx_norm * x_norm, axis=-1, keepdims=True, dtype=np.float32)
    dx = inv_rms * (dx_norm - x_norm * mean_dot)
    return dx.astype(np.float32, copy=False), dweight.astype(np.float32, copy=False)


def _silu_forward(x: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    sig = np.float32(1.0) / (np.float32(1.0) + np.exp(-np.clip(x, -20.0, 20.0, dtype=np.float32)))
    return (x * sig).astype(np.float32, copy=False), sig.astype(np.float32, copy=False)


def _silu_backward(dout: np.ndarray, x: np.ndarray, sig: np.ndarray) -> np.ndarray:
    grad = sig * (np.float32(1.0) + x * (np.float32(1.0) - sig))
    return (dout * grad).astype(np.float32, copy=False)


def _make_synthetic_batch(
    *,
    vocab_size: int,
    batch_size: int,
    seq_len: int,
    seed: int,
) -> tuple[np.ndarray, np.ndarray]:
    """Gera lote determinístico de tokens com estrutura de transição consistente entre larguras."""
    rng = np.random.default_rng(seed)
    # Matriz de transição estruturada (bigramas + deslocamento posicional) para gradiente informativo.
    tokens = np.empty((batch_size, seq_len + 1), dtype=np.int64)
    tokens[:, 0] = rng.integers(0, vocab_size, size=batch_size)
    for t in range(seq_len):
        prev = tokens[:, t]
        noise = rng.integers(0, 3, size=batch_size)
        tokens[:, t + 1] = (prev * 3 + t + 1 + noise) % vocab_size
    return tokens[:, :-1], tokens[:, 1:]


def _init_proxy_params(
    *,
    width: int,
    base_width: int,
    head_dim: int,
    vocab_size: int,
    parameterization: str,
    seed: int,
) -> dict[str, np.ndarray]:
    """Inicializa parâmetros FP32 do mini-proxy GQA + QK-Norm em μP ou SP."""
    if width % head_dim != 0:
        raise PretrainingArchContractError(
            f"width ({width}) deve ser divisível por head_dim ({head_dim}).",
            reason="invalid_proxy_width_head_dim",
        )
    n_q = width // head_dim
    n_kv = max(1, n_q // 2)
    kv_dim = n_kv * head_dim
    ffn_dim = width
    rng = np.random.default_rng(seed + width * 97)

    sigma_emb = 0.25
    embed = rng.normal(0.0, sigma_emb, size=(vocab_size, width)).astype(np.float32)

    if parameterization == "mup":
        # μP: escala fan-in 1/sqrt(fan_in) nas matrizes 2D ocultas e leitura zero-init em lm_head.
        w_q = rng.normal(0.0, 1.0 / math.sqrt(width), size=(width, width)).astype(np.float32)
        w_k = rng.normal(0.0, 1.0 / math.sqrt(width), size=(width, kv_dim)).astype(np.float32)
        w_v = rng.normal(0.0, 1.0 / math.sqrt(width), size=(width, kv_dim)).astype(np.float32)
        w_o = rng.normal(0.0, 0.5 / math.sqrt(width), size=(width, width)).astype(np.float32)
        w_1 = rng.normal(0.0, 1.0 / math.sqrt(width), size=(width, ffn_dim)).astype(np.float32)
        w_2 = rng.normal(0.0, 0.5 / math.sqrt(ffn_dim), size=(ffn_dim, width)).astype(np.float32)
        lm_head = np.zeros((width, vocab_size), dtype=np.float32)
    else:
        # SP (Standard Parameterization): init padrão sem reescalonamento μP em lm_head/ocultas.
        w_q = rng.normal(0.0, 1.0 / math.sqrt(width), size=(width, width)).astype(np.float32)
        w_k = rng.normal(0.0, 1.0 / math.sqrt(width), size=(width, kv_dim)).astype(np.float32)
        w_v = rng.normal(0.0, 1.0 / math.sqrt(width), size=(width, kv_dim)).astype(np.float32)
        w_o = rng.normal(0.0, 0.5 / math.sqrt(width), size=(width, width)).astype(np.float32)
        w_1 = rng.normal(0.0, 1.0 / math.sqrt(width), size=(width, ffn_dim)).astype(np.float32)
        w_2 = rng.normal(0.0, 0.5 / math.sqrt(ffn_dim), size=(ffn_dim, width)).astype(np.float32)
        lm_head = rng.normal(0.0, 0.25 / math.sqrt(base_width), size=(width, vocab_size)).astype(
            np.float32
        )

    params: dict[str, np.ndarray] = {
        "embed": embed,
        "w_q": w_q,
        "w_k": w_k,
        "w_v": w_v,
        "w_o": w_o,
        "w_1": w_1,
        "w_2": w_2,
        "lm_head": lm_head,
        "attn_norm_w": np.ones(width, dtype=np.float32),
        "ffn_norm_w": np.ones(width, dtype=np.float32),
        "final_norm_w": np.ones(width, dtype=np.float32),
        "q_norm_w": np.ones(head_dim, dtype=np.float32),
        "k_norm_w": np.ones(head_dim, dtype=np.float32),
    }
    assert set(params.keys()) == _ALL_PARAM_NAMES
    assert _MUON_PARAM_NAMES.isdisjoint(_ADAMW_PARAM_NAMES)
    return params


def _forward_and_backward(
    params: dict[str, np.ndarray],
    x_tokens: np.ndarray,
    y_tokens: np.ndarray,
    *,
    head_dim: int,
    z_loss_coeff: float,
    parameterization: str,
) -> tuple[float, float, dict[str, np.ndarray]]:
    """Forward e backward analíticos em FP32 para 1 bloco GQA + QK-Norm + MLP + z-loss."""
    batch_size, seq_len = x_tokens.shape
    width = params["w_q"].shape[0]
    n_q = width // head_dim
    n_kv = max(1, n_q // 2)
    group_size = n_q // n_kv

    # 1. Embeddings
    h0 = params["embed"][x_tokens]  # (B, T, D)

    # 2. Pre-RMSNorm + GQA + QK-Norm
    h_attn_in, attn_inv_rms = _rmsnorm_forward(h0, params["attn_norm_w"])
    q_proj = (h_attn_in @ params["w_q"]).reshape(batch_size, seq_len, n_q, head_dim)
    k_proj = (h_attn_in @ params["w_k"]).reshape(batch_size, seq_len, n_kv, head_dim)
    v_proj = (h_attn_in @ params["w_v"]).reshape(batch_size, seq_len, n_kv, head_dim)

    q_norm, q_inv_rms = _rmsnorm_forward(q_proj, params["q_norm_w"])
    k_norm, k_inv_rms = _rmsnorm_forward(k_proj, params["k_norm_w"])

    # Repete cabeças KV para GQA: (B, n_q, T, head_dim)
    q_h = np.transpose(q_norm, (0, 2, 1, 3))
    k_rep = np.repeat(k_norm, group_size, axis=2)
    v_rep = np.repeat(v_proj, group_size, axis=2)
    k_h = np.transpose(k_rep, (0, 2, 1, 3))
    v_h = np.transpose(v_rep, (0, 2, 1, 3))

    attn_scale = np.float32(
        1.0 / float(head_dim) if parameterization == "mup" else 1.0 / math.sqrt(head_dim)
    )
    scores = np.matmul(q_h, np.swapaxes(k_h, -1, -2)) * attn_scale
    causal_mask = np.triu(np.ones((seq_len, seq_len), dtype=bool), k=1)
    scores = np.where(causal_mask[None, None, :, :], np.float32(-1e9), scores)
    scores_max = np.max(scores, axis=-1, keepdims=True)
    exp_scores = np.exp(scores - scores_max, dtype=np.float32)
    probs = exp_scores / np.sum(exp_scores, axis=-1, keepdims=True, dtype=np.float32)

    ctx_h = np.matmul(probs, v_h)  # (B, n_q, T, head_dim)
    ctx = np.transpose(ctx_h, (0, 2, 1, 3)).reshape(batch_size, seq_len, width)
    attn_out = ctx @ params["w_o"]
    h1 = h0 + attn_out

    # 3. Pre-RMSNorm + MLP (SiLU)
    h_ffn_in, ffn_inv_rms = _rmsnorm_forward(h1, params["ffn_norm_w"])
    ffn_pre = h_ffn_in @ params["w_1"]
    ffn_act, ffn_sig = _silu_forward(ffn_pre)
    ffn_out = ffn_act @ params["w_2"]
    h2 = h1 + ffn_out

    # RMS das ativações ocultas para o coordinate check
    activation_rms = float(np.sqrt(np.mean(h2 * h2, dtype=np.float32)))

    # 4. Final RMSNorm + lm_head + CE + z-loss em FP32
    h_final, final_inv_rms = _rmsnorm_forward(h2, params["final_norm_w"])
    logits = h_final @ params["lm_head"]  # (B, T, V)

    logits_max = np.max(logits, axis=-1, keepdims=True)
    shifted = logits - logits_max
    exp_logits = np.exp(shifted, dtype=np.float32)
    sum_exp = np.sum(exp_logits, axis=-1, keepdims=True, dtype=np.float32)
    lse = logits_max[..., 0] + np.log(sum_exp[..., 0], dtype=np.float32)
    softmax_probs = exp_logits / sum_exp

    b_idx = np.arange(batch_size)[:, None]
    t_idx = np.arange(seq_len)[None, :]
    target_logits = logits[b_idx, t_idx, y_tokens]
    ce_loss = float(np.mean(lse - target_logits, dtype=np.float32))
    z_loss = float(z_loss_coeff * np.mean(lse * lse, dtype=np.float32))
    total_loss = ce_loss + z_loss

    # Backward analítico em FP32
    inv_bt = np.float32(1.0 / float(batch_size * seq_len))
    dlogits = softmax_probs.copy()
    dlogits[b_idx, t_idx, y_tokens] -= np.float32(1.0)
    dlogits *= inv_bt
    # Gradiente do z-loss: d/dz (lambda * mean(lse^2)) = 2 * lambda / (BT) * lse * softmax(z)
    dlogits += (np.float32(2.0 * z_loss_coeff) * inv_bt) * lse[..., None] * softmax_probs

    flat_h_final = h_final.reshape(-1, width)
    flat_dlogits = dlogits.reshape(-1, logits.shape[-1])
    grads: dict[str, np.ndarray] = {}
    grads["lm_head"] = (flat_h_final.T @ flat_dlogits).astype(np.float32, copy=False)
    dh_final = (flat_dlogits @ params["lm_head"].T).reshape(batch_size, seq_len, width)

    dh2, grads["final_norm_w"] = _rmsnorm_backward(
        dh_final, h2, params["final_norm_w"], final_inv_rms
    )

    # Backward MLP
    flat_ffn_act = ffn_act.reshape(-1, ffn_act.shape[-1])
    flat_dh2 = dh2.reshape(-1, width)
    grads["w_2"] = (flat_ffn_act.T @ flat_dh2).astype(np.float32, copy=False)
    dffn_act = (flat_dh2 @ params["w_2"].T).reshape(ffn_act.shape)
    dffn_pre = _silu_backward(dffn_act, ffn_pre, ffn_sig)

    flat_h_ffn_in = h_ffn_in.reshape(-1, width)
    flat_dffn_pre = dffn_pre.reshape(-1, dffn_pre.shape[-1])
    grads["w_1"] = (flat_h_ffn_in.T @ flat_dffn_pre).astype(np.float32, copy=False)
    dh_ffn_in = (flat_dffn_pre @ params["w_1"].T).reshape(batch_size, seq_len, width)

    dh1_from_ffn, grads["ffn_norm_w"] = _rmsnorm_backward(
        dh_ffn_in, h1, params["ffn_norm_w"], ffn_inv_rms
    )
    dh1 = dh2 + dh1_from_ffn

    # Backward GQA + QK-Norm
    flat_ctx = ctx.reshape(-1, width)
    flat_dh1 = dh1.reshape(-1, width)
    grads["w_o"] = (flat_ctx.T @ flat_dh1).astype(np.float32, copy=False)
    dctx = (flat_dh1 @ params["w_o"].T).reshape(batch_size, seq_len, n_q, head_dim)
    dctx_h = np.transpose(dctx, (0, 2, 1, 3))

    dprobs = np.matmul(dctx_h, np.swapaxes(v_h, -1, -2))
    dv_h = np.matmul(np.swapaxes(probs, -1, -2), dctx_h)

    dot_dp = np.sum(dprobs * probs, axis=-1, keepdims=True, dtype=np.float32)
    dscores = probs * (dprobs - dot_dp) * attn_scale
    dq_h = np.matmul(dscores, k_h)
    dk_h = np.matmul(np.swapaxes(dscores, -1, -2), q_h)

    dq_norm = np.transpose(dq_h, (0, 2, 1, 3))
    # Soma gradientes dos grupos GQA de volta para n_kv cabeças
    dk_rep = np.transpose(dk_h, (0, 2, 1, 3)).reshape(
        batch_size, seq_len, n_kv, group_size, head_dim
    )
    dk_norm = np.sum(dk_rep, axis=3, dtype=np.float32)
    dv_rep = np.transpose(dv_h, (0, 2, 1, 3)).reshape(
        batch_size, seq_len, n_kv, group_size, head_dim
    )
    dv_proj = np.sum(dv_rep, axis=3, dtype=np.float32)

    dq_proj, grads["q_norm_w"] = _rmsnorm_backward(dq_norm, q_proj, params["q_norm_w"], q_inv_rms)
    dk_proj, grads["k_norm_w"] = _rmsnorm_backward(dk_norm, k_proj, params["k_norm_w"], k_inv_rms)

    flat_h_attn_in = h_attn_in.reshape(-1, width)
    flat_dq = dq_proj.reshape(-1, width)
    flat_dk = dk_proj.reshape(-1, n_kv * head_dim)
    flat_dv = dv_proj.reshape(-1, n_kv * head_dim)

    grads["w_q"] = (flat_h_attn_in.T @ flat_dq).astype(np.float32, copy=False)
    grads["w_k"] = (flat_h_attn_in.T @ flat_dk).astype(np.float32, copy=False)
    grads["w_v"] = (flat_h_attn_in.T @ flat_dv).astype(np.float32, copy=False)

    dh_attn_in = (
        flat_dq @ params["w_q"].T + flat_dk @ params["w_k"].T + flat_dv @ params["w_v"].T
    ).reshape(batch_size, seq_len, width)

    dh0_from_attn, grads["attn_norm_w"] = _rmsnorm_backward(
        dh_attn_in, h0, params["attn_norm_w"], attn_inv_rms
    )
    dh0 = dh1 + dh0_from_attn

    d_embed = np.zeros_like(params["embed"], dtype=np.float32)
    np.add.at(d_embed, x_tokens, dh0)
    grads["embed"] = d_embed

    return total_loss, activation_rms, grads


def _run_single_trial(
    *,
    width: int,
    base_width: int,
    base_lr: float,
    parameterization: str,
    x_tokens: np.ndarray,
    y_tokens: np.ndarray,
    head_dim: int,
    vocab_size: int,
    warmup_steps: int,
    stable_steps: int,
    decay_steps: int,
    z_loss_coeff: float,
    seed: int,
) -> TrialMeasurement:
    """Executa um treino curto determinístico com Muon (2D) + AdamW (embed/lm_head/1D) + WSD."""
    params = _init_proxy_params(
        width=width,
        base_width=base_width,
        head_dim=head_dim,
        vocab_size=vocab_size,
        parameterization=parameterization,
        seed=seed,
    )
    width_mult = float(width) / float(base_width)

    # Estados dos otimizadores em acumuladores FP32
    muon_buf: dict[str, np.ndarray] = {
        name: np.zeros_like(params[name], dtype=np.float32) for name in _MUON_PARAM_NAMES
    }
    adam_m: dict[str, np.ndarray] = {
        name: np.zeros_like(params[name], dtype=np.float32) for name in _ADAMW_PARAM_NAMES
    }
    adam_v: dict[str, np.ndarray] = {
        name: np.zeros_like(params[name], dtype=np.float32) for name in _ADAMW_PARAM_NAMES
    }

    total_steps = warmup_steps + stable_steps + decay_steps
    muon_beta = np.float32(0.9)
    adam_beta1 = np.float32(0.9)
    adam_beta2 = np.float32(0.99)
    adam_eps = np.float32(1e-8)
    weight_decay = np.float32(1e-2)

    last_act_rms = float("inf")

    for step in range(total_steps):
        loss, act_rms, grads = _forward_and_backward(
            params,
            x_tokens,
            y_tokens,
            head_dim=head_dim,
            z_loss_coeff=z_loss_coeff,
            parameterization=parameterization,
        )
        if not math.isfinite(loss) or not math.isfinite(act_rms):
            return TrialMeasurement(
                width=width,
                lr=base_lr,
                final_loss=float("inf"),
                activation_rms=float("inf"),
            )
        last_act_rms = act_rms

        lr_mult = wsd_lr_multiplier(
            step,
            warmup_steps=warmup_steps,
            stable_steps=stable_steps,
            decay_steps=decay_steps,
        )
        step_lr = base_lr * lr_mult

        # 1. Atualização Muon (matrizes 2D ocultas via Newton-Schulz)
        for name in _MUON_PARAM_NAMES:
            g = grads[name]
            buf = muon_buf[name]
            buf = muon_beta * buf + g
            muon_buf[name] = buf
            nesterov = g + muon_beta * buf
            ortho = newton_schulz_orthogonalize(nesterov, steps=3)
            fan_in, fan_out = params[name].shape
            if parameterization == "mup":
                # Escala espectral μP para Muon: a ortogonalização normaliza cada entrada como
                # O(1/width), e sqrt(fan_out/fan_in) preserva atualização de ativações O(1).
                muon_lr = step_lr * math.sqrt(float(fan_out) / float(fan_in))
                effective_lr = np.float32(muon_lr / math.sqrt(float(base_width)))
            else:
                # SP: taxa de aprendizado sem compensação de largura (escala cresce com width_mult).
                effective_lr = np.float32(step_lr * (width_mult / math.sqrt(float(base_width))))
            params[name] = (
                params[name] * (np.float32(1.0) - effective_lr * weight_decay)
                - effective_lr * ortho
            ).astype(np.float32, copy=False)

        # 2. Atualização AdamW (embeddings, lm_head e normas 1D)
        t = step + 1
        bc1 = np.float32(1.0 - float(adam_beta1) ** t)
        bc2 = np.float32(1.0 - float(adam_beta2) ** t)
        for name in _ADAMW_PARAM_NAMES:
            g = grads[name]
            m = adam_beta1 * adam_m[name] + (np.float32(1.0) - adam_beta1) * g
            v = adam_beta2 * adam_v[name] + (np.float32(1.0) - adam_beta2) * (g * g)
            adam_m[name] = m
            adam_v[name] = v
            m_hat = m / bc1
            v_hat = v / bc2
            update = m_hat / (np.sqrt(v_hat) + adam_eps)

            if name == "lm_head":
                if parameterization == "mup":
                    # μP: escala 1/fan_in no readout lm_head (base_width / width).
                    param_lr = step_lr * (float(base_width) / float(width))
                else:
                    # SP: sem escala 1/fan_in -> logits crescem com a largura e LR ótimo deriva.
                    param_lr = step_lr
            else:
                param_lr = step_lr

            lr32 = np.float32(param_lr)
            wd_factor = np.float32(0.0) if "norm" in name else weight_decay
            params[name] = (
                params[name] * (np.float32(1.0) - lr32 * wd_factor) - lr32 * update
            ).astype(np.float32, copy=False)

    # Avalia perda final após o último passo para medir o estado otimizado
    final_loss, final_act_rms, _ = _forward_and_backward(
        params,
        x_tokens,
        y_tokens,
        head_dim=head_dim,
        z_loss_coeff=z_loss_coeff,
        parameterization=parameterization,
    )
    if not math.isfinite(final_loss) or not math.isfinite(final_act_rms):
        final_loss = float("inf")
        final_act_rms = last_act_rms if math.isfinite(last_act_rms) else float("inf")
    return TrialMeasurement(
        width=width,
        lr=base_lr,
        final_loss=final_loss,
        activation_rms=final_act_rms,
    )


def run_mup_coordinate_check(
    *,
    widths: tuple[int, ...] = DEFAULT_WIDTHS,
    lr_grid: tuple[float, ...] = DEFAULT_LR_GRID,
    parameterization: str = "mup",
    transfer_ladder_scales_m: tuple[int, ...] = (50, 200, 500),
    max_optimal_lr_drift: float = MUP_COORDINATE_CHECK_MAX_DRIFT,
    hyperparams_exported: bool = False,
    head_dim: int = DEFAULT_HEAD_DIM,
    vocab_size: int = DEFAULT_VOCAB_SIZE,
    seq_len: int = DEFAULT_SEQ_LEN,
    batch_size: int = DEFAULT_BATCH_SIZE,
    warmup_steps: int = DEFAULT_WARMUP_STEPS,
    stable_steps: int = DEFAULT_STABLE_STEPS,
    decay_steps: int = DEFAULT_DECAY_STEPS,
    z_loss_coeff: float = DEFAULT_Z_LOSS_COEFF,
    seed: int = DEFAULT_SEED,
) -> MuPCoordinateCheckSpec:
    """Executa o sweep determinístico de coordinate-check μP/SP e retorna `MuPCoordinateCheckSpec` assinado."""
    param_mode = parameterization.strip().lower()
    if param_mode not in ALLOWED_PARAMETERIZATION_MODES:
        raise PretrainingArchContractError(
            f"parameterization deve estar em {sorted(ALLOWED_PARAMETERIZATION_MODES)}; "
            f"recebido {parameterization!r}.",
            reason="invalid_parameterization_mode",
        )
    if len(widths) < 3 or any(b <= a for a, b in zip(widths, widths[1:])):
        raise PretrainingArchContractError(
            "run_mup_coordinate_check exige ao menos 3 larguras estritamente crescentes.",
            reason="invalid_coordinate_check_widths",
        )
    if len(lr_grid) < 3 or any(b <= a for a, b in zip(lr_grid, lr_grid[1:])):
        raise PretrainingArchContractError(
            "run_mup_coordinate_check exige lr_grid com ao menos 3 pontos estritamente crescentes.",
            reason="invalid_coordinate_check_lr_grid",
        )

    x_tokens, y_tokens = _make_synthetic_batch(
        vocab_size=vocab_size,
        batch_size=batch_size,
        seq_len=seq_len,
        seed=seed,
    )
    base_width = widths[0]
    optimal_lrs: list[tuple[int, float]] = []
    act_norms: list[tuple[int, float]] = []

    for width in widths:
        best_trial: TrialMeasurement | None = None
        for lr in lr_grid:
            trial = _run_single_trial(
                width=width,
                base_width=base_width,
                base_lr=float(lr),
                parameterization=param_mode,
                x_tokens=x_tokens,
                y_tokens=y_tokens,
                head_dim=head_dim,
                vocab_size=vocab_size,
                warmup_steps=warmup_steps,
                stable_steps=stable_steps,
                decay_steps=decay_steps,
                z_loss_coeff=z_loss_coeff,
                seed=seed,
            )
            if best_trial is None or trial.final_loss < best_trial.final_loss:
                best_trial = trial
        assert best_trial is not None
        if not math.isfinite(best_trial.final_loss) or not math.isfinite(best_trial.activation_rms):
            raise PretrainingArchContractError(
                f"Coordinate check divergiu para todas as LRs na largura {width}.",
                reason="coordinate_check_diverged",
            )
        optimal_lrs.append((width, best_trial.lr))
        act_norms.append((width, best_trial.activation_rms))

    lr_values = [lr for _, lr in optimal_lrs]
    base_opt_lr = lr_values[0]
    optimal_lr_drift = (max(lr_values) - min(lr_values)) / base_opt_lr

    norm_values = [rms for _, rms in act_norms]
    max_act_norm_ratio = max(norm_values) / min(norm_values)

    passed = bool(
        optimal_lr_drift <= MUP_COORDINATE_CHECK_MAX_DRIFT
        and max_act_norm_ratio <= MUP_COORDINATE_CHECK_MAX_ACT_NORM_RATIO
    )

    evidence = CoordinateCheckEvidence(
        parameterization=param_mode,
        widths=tuple(widths),
        lr_grid=tuple(float(lr) for lr in lr_grid),
        optimal_lrs_by_width=tuple(optimal_lrs),
        act_norm_rms_by_width=tuple(act_norms),
        optimal_lr_drift=optimal_lr_drift,
        max_act_norm_ratio=max_act_norm_ratio,
        coordinate_check_passed=passed,
        seed=seed,
        steps_per_trial=warmup_steps + stable_steps + decay_steps,
        z_loss_coeff=z_loss_coeff,
        muon_param_groups=MUON_PROXY_PARAM_GROUPS,
        adamw_param_groups=ADAMW_PROXY_PARAM_GROUPS,
        lr_schedule=REQUIRED_LR_SCHEDULE,
        master_accumulator_dtype=REQUIRED_MASTER_ACCUMULATOR_DTYPE,
    )
    return MuPCoordinateCheckSpec.from_measured_evidence(
        evidence,
        transfer_ladder_scales_m=transfer_ladder_scales_m,
        max_optimal_lr_drift=max_optimal_lr_drift,
        hyperparams_exported=hyperparams_exported,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI fail-closed para verificação de drift μP no CI."""
    parser = argparse.ArgumentParser(
        description=(
            "Executa coordinate check determinístico μP + WSD + Muon/AdamW em CPU "
            "e verifica μP LR Transfer Drift (meta <= 5%)."
        )
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help="Semente determinística do lote sintético e inicialização μP.",
    )
    parser.add_argument(
        "--parameterization",
        type=str,
        default="mup",
        choices=sorted(ALLOWED_PARAMETERIZATION_MODES),
        help="Modo de parametrização avaliado ('mup' ou 'sp').",
    )
    parser.add_argument(
        "--max-lr-drift-pct",
        type=float,
        default=MUP_COORDINATE_CHECK_MAX_DRIFT * 100.0,
        help="Limiar máximo aceitável de optimal_lr_drift em porcentagem (padrão: 5.0).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=True,
        help="Emite resultado estruturado em JSON na saída padrão (ativo por padrão).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho opcional para gravar o relatório JSON em disco.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not math.isfinite(args.max_lr_drift_pct) or args.max_lr_drift_pct < 0.0:
        payload: dict[str, Any] = {
            "passed": False,
            "reason": "invalid_max_lr_drift_pct",
            "max_optimal_lr_drift_pct": args.max_lr_drift_pct,
            "counts_as_evidence": False,
            "global_agi_validated": False,
        }
        rendered = json.dumps(payload, indent=2, sort_keys=True)
        print(rendered)
        return 1

    max_drift_ratio = args.max_lr_drift_pct / 100.0
    spec = run_mup_coordinate_check(
        parameterization=args.parameterization,
        max_optimal_lr_drift=max_drift_ratio,
        hyperparams_exported=True,
        seed=args.seed,
    )
    optimal_lr_drift_pct = round(spec.optimal_lr_drift * 100.0, 6)
    passed = bool(
        spec.coordinate_check_passed
        and math.isfinite(spec.optimal_lr_drift)
        and (spec.optimal_lr_drift * 100.0) <= args.max_lr_drift_pct
    )
    result_payload: dict[str, Any] = {
        "passed": passed,
        "parameterization": args.parameterization,
        "optimal_lr_drift": round(spec.optimal_lr_drift, 6),
        "optimal_lr_drift_pct": optimal_lr_drift_pct,
        "max_optimal_lr_drift": round(max_drift_ratio, 6),
        "max_optimal_lr_drift_pct": round(args.max_lr_drift_pct, 6),
        "coordinate_check_passed": spec.coordinate_check_passed,
        "evidence_digest": spec.evidence_digest,
        "transfer_ladder_widths": list(spec.transfer_ladder_widths),
        "transfer_ladder_scales_m": list(spec.transfer_ladder_scales_m),
        "counts_as_evidence": False,
        "global_agi_validated": False,
    }
    rendered = json.dumps(result_payload, indent=2, sort_keys=True)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if passed else 1


__all__ = [
    "ADAMW_PROXY_PARAM_GROUPS",
    "DEFAULT_BATCH_SIZE",
    "DEFAULT_DECAY_STEPS",
    "DEFAULT_HEAD_DIM",
    "DEFAULT_LR_GRID",
    "DEFAULT_SEED",
    "DEFAULT_SEQ_LEN",
    "DEFAULT_STABLE_STEPS",
    "DEFAULT_VOCAB_SIZE",
    "DEFAULT_WARMUP_STEPS",
    "DEFAULT_WIDTHS",
    "DEFAULT_Z_LOSS_COEFF",
    "MUON_PROXY_PARAM_GROUPS",
    "TrialMeasurement",
    "main",
    "newton_schulz_orthogonalize",
    "run_mup_coordinate_check",
    "wsd_lr_multiplier",
]


if __name__ == "__main__":
    sys.exit(main())
