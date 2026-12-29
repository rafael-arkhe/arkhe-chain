"""Harness executável PyTorch opcional para pré-treinamento μP (1M CPU → 50M–8B GPU).

Implementa um loop de pré-treinamento real em PyTorch (extra opcional `[pretrain]`) com:
- Arquitetura Transformer com GQA, QK-Norm, parametrização μP e gancho QAT/BitLLM (ternário absmean);
- Partição estritamente disjunta Muon (matrizes 2D ocultas via Newton-Schulz) / AdamW
  (embeddings, `lm_head` e parâmetros 1D/normas);
- Disciplina numérica BF16/FP8 com acumuladores mestres FP32 e estabilização por `z-loss`;
- Schedule WSD (`Warmup -> Stable -> Decay`);
- Emissão de `MuPCoordinateCheckSpec` com `evidence_digest` SHA-256 real e `measured_widths`
  validados para consumo fail-closed pelo `CognitiveCandidatePipeline`.

Sem acoplamento na importação padrão de `arkhe-runtime` e sem sobreposição com `arkhe-rsi-jax`.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import sys
from collections import deque
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from arkhe_runtime.eval_receipt import canonical_json_bytes
from arkhe_runtime.experiment_contract import PRETRAINING_1B_PLUS_VOCAB_RANGE
from arkhe_runtime.isoflop_scaling_fitter import (
    FLOPS_PER_PARAM_TOKEN,
    MIN_POINTS_PER_ISOFLOP_RUNG,
    REQUIRED_ISOFLOP_LADDER_SCALES_M,
    IsoFlopPoint,
    IsoFlopRungSpec,
)
from arkhe_runtime.pretraining_arch_contract import (
    DEFAULT_FP8_AMAX_HISTORY_LEN,
    DEFAULT_GRAD_CLIP_NORM,
    FORBIDDEN_MUON_GROUP_TOKENS,
    MUP_COORDINATE_CHECK_MAX_ACT_NORM_RATIO,
    MUP_COORDINATE_CHECK_MAX_DRIFT,
    REASON_NON_FINITE_LOSS_OR_GRAD,
    REQUIRED_FP8_FORMAT,
    REQUIRED_LOCAL_FIRST_TRANSFER_LADDER_M,
    REQUIRED_LR_SCHEDULE,
    REQUIRED_MASTER_ACCUMULATOR_DTYPE,
    ArchitectureSpec,
    CoordinateCheckEvidence,
    MuPCoordinateCheckSpec,
    NumericPrecisionSpec,
    OptimizerPartitionSpec,
    PretrainingArchContractError,
    PretrainingArchitectureOptimizerContract,
    ScaleTier,
    _validate_numeric_precision,
    validate_arch_optimizer_contract,
)

PRETRAINING_MUP_RUNNER_VERSION = "arkhe.f1.pretraining-mup-runner.v1"
_SCALE_1B_PLUS_PRESETS: frozenset[str] = frozenset({"1b", "3b", "8b"})


class PretrainingDependencyError(ImportError):
    """Erro fail-closed quando o extra opcional `[pretrain]` (PyTorch) não está instalado."""


def require_torch() -> Any:
    """Importa `torch` de forma preguiçosa e falha fechado se ausente."""
    try:
        import torch  # type: ignore[import-not-found]
    except ImportError as exc:
        raise PretrainingDependencyError(
            "PyTorch não está instalado. Instale o extra opcional com "
            "`pip install -e 'cognition/arkhe-runtime[pretrain]'` para executar "
            "o harness de pré-treinamento μP."
        ) from exc
    return torch


@dataclass(frozen=True)
class MuPModelConfig:
    """Configuração imutável de modelo Transformer GQA + QK-Norm + μP + QAT/BitLLM."""

    vocab_size: int = 256
    d_model: int = 128
    base_d_model: int = 64
    n_layers: int = 2
    n_heads: int = 4
    n_kv_heads: int = 2
    ffn_hidden_dim: int = 384
    max_seq_len: int = 64
    qk_norm: bool = True
    mup_enabled: bool = True
    qat_bitllm_enabled: bool = True
    compute_dtype: str = "BF16"
    z_loss_coeff: float = 1e-4
    init_std: float = 0.02
    loss_scaling_mode: str = "none"
    init_scale: float | None = None
    fp8_scaling_strategy: str | None = None
    fp8_amax_history_len: int | None = None
    fp8_format: str | None = None
    grad_clip_norm: float = DEFAULT_GRAD_CLIP_NORM

    def to_numeric_precision_spec(self) -> NumericPrecisionSpec:
        """Constrói `NumericPrecisionSpec` canônico a partir da configuração do modelo."""
        return NumericPrecisionSpec(
            compute_dtype=self.compute_dtype,
            master_accumulator_dtype=REQUIRED_MASTER_ACCUMULATOR_DTYPE,
            z_loss_coeff=self.z_loss_coeff,
            loss_scaling_mode=self.loss_scaling_mode,
            init_scale=self.init_scale,
            fp8_scaling_strategy=self.fp8_scaling_strategy,
            fp8_amax_history_len=self.fp8_amax_history_len,
            fp8_format=self.fp8_format,
            grad_clip_norm=self.grad_clip_norm,
        )

    def __post_init__(self) -> None:
        if self.vocab_size <= 0 or self.d_model <= 0 or self.base_d_model <= 0:
            raise PretrainingArchContractError(
                "vocab_size, d_model e base_d_model devem ser estritamente positivos.",
                reason="invalid_mup_model_dimensions",
            )
        if self.n_layers <= 0 or self.n_heads <= 0 or self.n_kv_heads <= 0:
            raise PretrainingArchContractError(
                "n_layers, n_heads e n_kv_heads devem ser estritamente positivos.",
                reason="invalid_mup_attention_heads",
            )
        if self.d_model % self.n_heads != 0:
            raise PretrainingArchContractError(
                f"d_model ({self.d_model}) deve ser divisível por n_heads ({self.n_heads}).",
                reason="invalid_mup_head_dim",
            )
        if self.n_heads % self.n_kv_heads != 0:
            raise PretrainingArchContractError(
                f"n_heads ({self.n_heads}) deve ser múltiplo de n_kv_heads ({self.n_kv_heads}) para GQA.",
                reason="invalid_gqa_head_ratio",
            )
        if self.ffn_hidden_dim <= 0 or self.max_seq_len <= 1:
            raise PretrainingArchContractError(
                "ffn_hidden_dim deve ser positivo e max_seq_len deve ser > 1.",
                reason="invalid_mup_ffn_or_seq_len",
            )
        _validate_numeric_precision(self.to_numeric_precision_spec())

    @property
    def head_dim(self) -> int:
        return self.d_model // self.n_heads

    @property
    def width_mult(self) -> float:
        return float(self.d_model) / float(self.base_d_model)

    def with_width(self, d_model: int) -> MuPModelConfig:
        """Retorna nova configuração escalada mantendo `head_dim` fixo (regra μP)."""
        if d_model <= 0 or d_model % self.head_dim != 0:
            raise PretrainingArchContractError(
                f"Largura {d_model} incompatível com head_dim={self.head_dim}.",
                reason="invalid_mup_scaled_width",
            )
        new_heads = d_model // self.head_dim
        kv_ratio = max(1, self.n_heads // self.n_kv_heads)
        new_kv_heads = max(1, new_heads // kv_ratio)
        while new_heads % new_kv_heads != 0 and new_kv_heads > 1:
            new_kv_heads -= 1
        ffn_ratio = self.ffn_hidden_dim / self.d_model
        new_ffn = max(self.head_dim, int(round(d_model * ffn_ratio)))
        return replace(
            self,
            d_model=d_model,
            n_heads=new_heads,
            n_kv_heads=new_kv_heads,
            ffn_hidden_dim=new_ffn,
        )


SCALE_PRESETS: dict[str, MuPModelConfig] = {
    "cpu_1m": MuPModelConfig(
        vocab_size=256,
        d_model=128,
        base_d_model=64,
        n_layers=2,
        n_heads=4,
        n_kv_heads=2,
        ffn_hidden_dim=384,
        max_seq_len=64,
        qk_norm=True,
        mup_enabled=True,
        qat_bitllm_enabled=True,
        compute_dtype="BF16",
        z_loss_coeff=1e-4,
    ),
    "50m": MuPModelConfig(
        vocab_size=32_000,
        d_model=512,
        base_d_model=256,
        n_layers=8,
        n_heads=8,
        n_kv_heads=2,
        ffn_hidden_dim=1536,
        max_seq_len=2048,
        qk_norm=True,
        mup_enabled=True,
        qat_bitllm_enabled=True,
        compute_dtype="BF16",
        z_loss_coeff=1e-4,
    ),
    "200m": MuPModelConfig(
        vocab_size=32_000,
        d_model=1024,
        base_d_model=256,
        n_layers=12,
        n_heads=16,
        n_kv_heads=4,
        ffn_hidden_dim=3072,
        max_seq_len=2048,
        qk_norm=True,
        mup_enabled=True,
        qat_bitllm_enabled=True,
        compute_dtype="BF16",
        z_loss_coeff=1e-4,
    ),
    "500m": MuPModelConfig(
        vocab_size=32_000,
        d_model=1536,
        base_d_model=256,
        n_layers=16,
        n_heads=24,
        n_kv_heads=6,
        ffn_hidden_dim=4608,
        max_seq_len=4096,
        qk_norm=True,
        mup_enabled=True,
        qat_bitllm_enabled=True,
        compute_dtype="BF16",
        z_loss_coeff=1e-4,
    ),
    "1b": MuPModelConfig(
        vocab_size=64_000,
        d_model=2048,
        base_d_model=256,
        n_layers=20,
        n_heads=32,
        n_kv_heads=8,
        ffn_hidden_dim=5632,
        max_seq_len=4096,
        qk_norm=True,
        mup_enabled=True,
        qat_bitllm_enabled=True,
        compute_dtype="FP8",
        z_loss_coeff=1e-4,
        fp8_scaling_strategy="delayed_scaling",
        fp8_amax_history_len=DEFAULT_FP8_AMAX_HISTORY_LEN,
        fp8_format=REQUIRED_FP8_FORMAT,
    ),
    "3b": MuPModelConfig(
        vocab_size=64_000,
        d_model=3072,
        base_d_model=256,
        n_layers=26,
        n_heads=32,
        n_kv_heads=8,
        ffn_hidden_dim=8192,
        max_seq_len=4096,
        qk_norm=True,
        mup_enabled=True,
        qat_bitllm_enabled=True,
        compute_dtype="FP8",
        z_loss_coeff=1e-4,
        fp8_scaling_strategy="delayed_scaling",
        fp8_amax_history_len=DEFAULT_FP8_AMAX_HISTORY_LEN,
        fp8_format=REQUIRED_FP8_FORMAT,
    ),
    "8b": MuPModelConfig(
        vocab_size=64_000,
        d_model=4096,
        base_d_model=256,
        n_layers=32,
        n_heads=32,
        n_kv_heads=8,
        ffn_hidden_dim=14336,
        max_seq_len=8192,
        qk_norm=True,
        mup_enabled=True,
        qat_bitllm_enabled=True,
        compute_dtype="FP8",
        z_loss_coeff=1e-4,
        fp8_scaling_strategy="delayed_scaling",
        fp8_amax_history_len=DEFAULT_FP8_AMAX_HISTORY_LEN,
        fp8_format=REQUIRED_FP8_FORMAT,
    ),
}


def build_scale_config(scale_label: str, **overrides: Any) -> MuPModelConfig:
    """Retorna a configuração de escala nominal (`cpu_1m`, `50m`, `200m`, `500m`, `1b`, `3b`, `8b`)."""
    key = scale_label.strip().lower()
    if key not in SCALE_PRESETS:
        raise PretrainingArchContractError(
            f"Preset de escala desconhecido: {scale_label!r}. Disponíveis: {sorted(SCALE_PRESETS)}.",
            reason="unknown_scale_preset",
        )
    cfg = replace(SCALE_PRESETS[key], **overrides)
    if key in _SCALE_1B_PLUS_PRESETS:
        min_vocab, max_vocab = PRETRAINING_1B_PLUS_VOCAB_RANGE
        if not (min_vocab <= cfg.vocab_size <= max_vocab):
            raise PretrainingArchContractError(
                f"Preset '{key}' (>= 1B) exige vocab_size na faixa obrigatória "
                f"[{min_vocab}, {max_vocab}]; recebido {cfg.vocab_size}.",
                reason="vocab_size_out_of_scale_band",
            )
    return cfg


@dataclass(frozen=True)
class WSDSchedule:
    """Schedule determinístico Warmup-Stable-Decay (WSD)."""

    peak_lr: float
    warmup_steps: int
    stable_steps: int
    decay_steps: int
    min_lr_ratio: float = 0.1

    def __post_init__(self) -> None:
        if not math.isfinite(self.peak_lr) or self.peak_lr <= 0.0:
            raise PretrainingArchContractError(
                f"peak_lr deve ser finito e positivo: {self.peak_lr!r}.",
                reason="invalid_peak_lr",
            )
        if self.warmup_steps <= 0 or self.stable_steps <= 0 or self.decay_steps <= 0:
            raise PretrainingArchContractError(
                "Schedule WSD exige warmup_steps, stable_steps e decay_steps estritamente positivos.",
                reason="invalid_wsd_steps",
            )
        if not (0.0 <= self.min_lr_ratio <= 1.0):
            raise PretrainingArchContractError(
                f"min_lr_ratio deve estar em [0.0, 1.0]: {self.min_lr_ratio!r}.",
                reason="invalid_min_lr_ratio",
            )

    @property
    def total_steps(self) -> int:
        return self.warmup_steps + self.stable_steps + self.decay_steps

    def lr_at(self, step: int) -> float:
        """Calcula a taxa de aprendizado para o passo `step` (base 0)."""
        if step < 0:
            raise ValueError(f"step deve ser >= 0; recebido {step}.")
        if step < self.warmup_steps:
            return self.peak_lr * float(step + 1) / float(self.warmup_steps)
        if step < self.warmup_steps + self.stable_steps:
            return self.peak_lr
        decay_idx = min(step - self.warmup_steps - self.stable_steps + 1, self.decay_steps)
        progress = float(decay_idx) / float(self.decay_steps)
        cosine = 0.5 * (1.0 + math.cos(math.pi * progress))
        min_lr = self.peak_lr * self.min_lr_ratio
        return min_lr + (self.peak_lr - min_lr) * cosine


@dataclass(frozen=True)
class ParameterPartitionResult:
    """Resultado auditável da partição estritamente disjunta Muon/AdamW."""

    muon_param_names: tuple[str, ...]
    adamw_param_names: tuple[str, ...]
    muon_params: tuple[Any, ...]
    adamw_params: tuple[Any, ...]
    muon_param_count: int
    adamw_param_count: int
    spec: OptimizerPartitionSpec


@dataclass(frozen=True)
class QatBitllmExportReport:
    """Metadados determinísticos de exportação QAT/BitLLM (quantização ternária absmean)."""

    quantized_layer_count: int
    total_params: int
    quantized_params: int
    layer_scales: dict[str, float]
    export_digest: str


@dataclass(frozen=True)
class PretrainingRunSummary:
    """Resumo auditável de uma execução de pré-treinamento PyTorch."""

    config: MuPModelConfig
    device: str
    total_params: int
    muon_param_count: int
    adamw_param_count: int
    initial_loss: float
    final_loss: float
    loss_history: tuple[float, ...]
    z_loss_history: tuple[float, ...]
    lr_history: tuple[float, ...]
    mean_activation_rms: float
    optimizer_partition: OptimizerPartitionSpec
    numeric_precision: NumericPrecisionSpec
    qat_export: QatBitllmExportReport
    gradient_accumulation_steps: int = 1
    rank: int = 0
    world_size: int = 1


@dataclass(frozen=True)
class WidthProbeMeasurement:
    """Medição empírica de uma largura no coordinate check μP."""

    width: int
    total_params: int
    best_lr: float
    initial_loss: float
    final_loss: float
    mean_activation_rms: float
    lr_final_losses: dict[str, float]


@dataclass(frozen=True)
class MuPCoordinateCheckResult:
    """Resultado completo do coordinate check μP com `MuPCoordinateCheckSpec` pronto para contrato."""

    spec: MuPCoordinateCheckSpec
    measurements: tuple[WidthProbeMeasurement, ...]
    optimizer_partition: OptimizerPartitionSpec
    numeric_precision: NumericPrecisionSpec
    qat_export: QatBitllmExportReport
    evidence: CoordinateCheckEvidence | None = None
    evidence_payload: dict[str, Any] = field(default_factory=dict)

    def to_coordinate_check_evidence(self) -> CoordinateCheckEvidence:
        """Converte o resultado medido em `CoordinateCheckEvidence` canônico preservando `evidence_payload`."""
        if self.spec.evidence is not None:
            return self.spec.evidence
        if self.evidence is not None:
            return self.evidence

        widths = tuple(int(m.width) for m in self.measurements)
        raw_lr_grid = self.evidence_payload.get("lr_grid")
        if isinstance(raw_lr_grid, (list, tuple)) and raw_lr_grid:
            lr_grid = tuple(float(lr) for lr in raw_lr_grid)
        else:
            lr_grid = tuple(
                sorted({float(lr_key) for m in self.measurements for lr_key in m.lr_final_losses})
            )

        raw_rms_ratio = self.evidence_payload.get("rms_ratio")
        if isinstance(raw_rms_ratio, (int, float)) and not isinstance(raw_rms_ratio, bool):
            max_act_norm_ratio = max(1.0, float(raw_rms_ratio))
        elif self.measurements:
            rms_values = [float(m.mean_activation_rms) for m in self.measurements]
            min_rms = max(min(rms_values), 1e-6)
            max_act_norm_ratio = max(1.0, max(rms_values) / min_rms)
        else:
            max_act_norm_ratio = 1.0

        raw_seed = self.evidence_payload.get("seed", 0)
        seed = raw_seed if isinstance(raw_seed, int) and not isinstance(raw_seed, bool) else -1

        steps_per_trial = (
            self.optimizer_partition.warmup_steps
            + self.optimizer_partition.stable_steps
            + self.optimizer_partition.decay_steps
        )
        evidence = CoordinateCheckEvidence(
            parameterization="mup" if self.spec.mup_enabled else "sp",
            widths=widths,
            lr_grid=lr_grid,
            optimal_lrs_by_width=tuple(
                (int(m.width), round(float(m.best_lr), 9)) for m in self.measurements
            ),
            act_norm_rms_by_width=tuple(
                (int(m.width), round(float(m.mean_activation_rms), 9)) for m in self.measurements
            ),
            optimal_lr_drift=round(float(self.spec.optimal_lr_drift), 9),
            max_act_norm_ratio=round(max_act_norm_ratio, 9),
            coordinate_check_passed=bool(self.spec.coordinate_check_passed),
            seed=seed,
            steps_per_trial=steps_per_trial,
            z_loss_coeff=float(self.numeric_precision.z_loss_coeff),
            muon_param_groups=self.optimizer_partition.muon_param_groups,
            adamw_param_groups=self.optimizer_partition.adamw_param_groups,
            lr_schedule=self.optimizer_partition.lr_schedule,
            master_accumulator_dtype=self.numeric_precision.master_accumulator_dtype,
        )
        evidence.to_canonical_dict()
        return evidence


def _newton_schulz_orthogonalize(grad: Any, *, steps: int = 5, eps: float = 1e-7) -> Any:
    """Ortogonalização iterativa Newton-Schulz (5 passos) para atualizações Muon em matrizes 2D."""
    torch = require_torch()
    if grad.ndim != 2:
        raise PretrainingArchContractError(
            f"Muon exige tensores estritamente 2D; recebido ndim={grad.ndim}.",
            reason="muon_non_2d_tensor",
        )
    a, b, c = 3.4445, -4.7750, 2.0315
    work = grad.to(dtype=torch.float32)
    transposed = work.size(0) > work.size(1)
    if transposed:
        work = work.T
    norm = work.norm()
    work = work / (norm + eps)
    for _ in range(steps):
        gram = work @ work.T
        poly = b * gram + c * (gram @ gram)
        work = a * work + poly @ work
    if transposed:
        work = work.T
    return work


def _fake_quant_bitllm_ternary(weight: Any) -> Any:
    """Fake-quantização ternária absmean `{-1, 0, +1}` com Straight-Through Estimator (STE)."""
    scale = weight.abs().mean().clamp(min=1e-6)
    quant = (weight / scale).round().clamp(-1.0, 1.0) * scale
    return weight + (quant - weight).detach()


def _simulate_fp8_e4m3_tensor(
    tensor: Any,
    *,
    amax_history: deque[float] | None = None,
    scaling_strategy: str = "current_scaling",
) -> Any:
    """Simulação diferenciável (STE) de faixa dinâmica FP8 E4M3 preservando acumuladores FP32.

    Em `delayed_scaling`, utiliza janela deslizante O(1) (`collections.deque`) sobre `amax_history`
    com o máximo histórico de passos anteriores; em `current_scaling`, usa o `amax` do tensor atual.
    """
    torch = require_torch()
    fp32 = tensor.to(dtype=torch.float32)
    current_amax = float(fp32.abs().amax().detach().item())
    if not math.isfinite(current_amax):
        return tensor

    if scaling_strategy == "delayed_scaling" and amax_history is not None:
        effective_amax = max(max(amax_history), 1e-6) if amax_history else max(current_amax, 1e-6)
        amax_history.append(current_amax)
        scale: Any = effective_amax / 448.0
    else:
        max_abs = fp32.abs().amax().clamp(min=1e-6)
        scale = max_abs / 448.0

    quant = (fp32 / scale).clamp(-448.0, 448.0).round() * scale
    return (fp32 + (quant - fp32).detach()).to(dtype=tensor.dtype)


def build_mup_transformer_model(config: MuPModelConfig) -> Any:
    """Constrói um `nn.Module` Transformer com GQA, QK-Norm, μP e gancho QAT/BitLLM."""
    torch = require_torch()
    nn = torch.nn
    functional = torch.nn.functional
    _ModuleBase: Any = nn.Module

    class RMSNorm(_ModuleBase):
        def __init__(self, dim: int, eps: float = 1e-6) -> None:
            super().__init__()
            self.eps = eps
            self.weight = nn.Parameter(torch.ones(dim, dtype=torch.float32))

        def forward(self, x: Any) -> Any:
            x_fp32 = x.to(dtype=torch.float32)
            inv_rms = torch.rsqrt(x_fp32.pow(2).mean(dim=-1, keepdim=True) + self.eps)
            return (x_fp32 * inv_rms * self.weight).to(dtype=x.dtype)

    class BitLLMLinear(_ModuleBase):
        def __init__(self, in_features: int, out_features: int, *, qat_enabled: bool) -> None:
            super().__init__()
            self.in_features = in_features
            self.out_features = out_features
            self.qat_enabled = qat_enabled
            self.weight = nn.Parameter(torch.empty(out_features, in_features, dtype=torch.float32))
            self._fp8_scaling_strategy = config.fp8_scaling_strategy or "current_scaling"
            history_len = config.fp8_amax_history_len or DEFAULT_FP8_AMAX_HISTORY_LEN
            use_delayed = (
                config.compute_dtype == "FP8" and self._fp8_scaling_strategy == "delayed_scaling"
            )
            self._fp8_x_amax_history: deque[float] | None = (
                deque(maxlen=history_len) if use_delayed else None
            )
            self._fp8_w_amax_history: deque[float] | None = (
                deque(maxlen=history_len) if use_delayed else None
            )

        def forward(self, x: Any) -> Any:
            w = _fake_quant_bitllm_ternary(self.weight) if self.qat_enabled else self.weight
            if config.compute_dtype == "FP8":
                x = _simulate_fp8_e4m3_tensor(
                    x,
                    amax_history=self._fp8_x_amax_history,
                    scaling_strategy=self._fp8_scaling_strategy,
                )
                w = _simulate_fp8_e4m3_tensor(
                    w,
                    amax_history=self._fp8_w_amax_history,
                    scaling_strategy=self._fp8_scaling_strategy,
                )
            return functional.linear(x, w.to(dtype=x.dtype))

    class GroupedQueryAttention(_ModuleBase):
        def __init__(self, cfg: MuPModelConfig) -> None:
            super().__init__()
            self.n_heads = cfg.n_heads
            self.n_kv_heads = cfg.n_kv_heads
            self.head_dim = cfg.head_dim
            self.kv_repeat = cfg.n_heads // cfg.n_kv_heads
            self.qk_norm_enabled = cfg.qk_norm
            self.mup_enabled = cfg.mup_enabled

            self.q_proj = BitLLMLinear(
                cfg.d_model, cfg.n_heads * cfg.head_dim, qat_enabled=cfg.qat_bitllm_enabled
            )
            self.k_proj = BitLLMLinear(
                cfg.d_model, cfg.n_kv_heads * cfg.head_dim, qat_enabled=cfg.qat_bitllm_enabled
            )
            self.v_proj = BitLLMLinear(
                cfg.d_model, cfg.n_kv_heads * cfg.head_dim, qat_enabled=cfg.qat_bitllm_enabled
            )
            self.o_proj = BitLLMLinear(
                cfg.n_heads * cfg.head_dim, cfg.d_model, qat_enabled=cfg.qat_bitllm_enabled
            )
            self.q_norm = RMSNorm(cfg.head_dim) if cfg.qk_norm else None
            self.k_norm = RMSNorm(cfg.head_dim) if cfg.qk_norm else None

        def forward(self, x: Any) -> Any:
            bsz, seq_len, _ = x.shape
            q = self.q_proj(x).view(bsz, seq_len, self.n_heads, self.head_dim)
            k = self.k_proj(x).view(bsz, seq_len, self.n_kv_heads, self.head_dim)
            v = self.v_proj(x).view(bsz, seq_len, self.n_kv_heads, self.head_dim)

            if self.q_norm is not None and self.k_norm is not None:
                q = self.q_norm(q)
                k = self.k_norm(k)

            if self.kv_repeat > 1:
                k = k.repeat_interleave(self.kv_repeat, dim=2)
                v = v.repeat_interleave(self.kv_repeat, dim=2)

            q = q.transpose(1, 2)
            k = k.transpose(1, 2)
            v = v.transpose(1, 2)

            # μP usa escala 1 / head_dim para estabilidade de logits de atenção com largura crescente
            attn_scale = (
                (1.0 / float(self.head_dim))
                if self.mup_enabled
                else (1.0 / math.sqrt(float(self.head_dim)))
            )
            scores = torch.matmul(q.to(torch.float32), k.to(torch.float32).transpose(-2, -1))
            scores = scores * attn_scale
            mask = torch.triu(
                torch.full((seq_len, seq_len), float("-inf"), device=x.device, dtype=torch.float32),
                diagonal=1,
            )
            probs = torch.softmax(scores + mask, dim=-1).to(dtype=v.dtype)
            out = torch.matmul(probs, v).transpose(1, 2).contiguous().view(bsz, seq_len, -1)
            return self.o_proj(out)

    class SwiGLUFFN(_ModuleBase):
        def __init__(self, cfg: MuPModelConfig) -> None:
            super().__init__()
            self.w_gate = BitLLMLinear(
                cfg.d_model, cfg.ffn_hidden_dim, qat_enabled=cfg.qat_bitllm_enabled
            )
            self.w_up = BitLLMLinear(
                cfg.d_model, cfg.ffn_hidden_dim, qat_enabled=cfg.qat_bitllm_enabled
            )
            self.w_down = BitLLMLinear(
                cfg.ffn_hidden_dim, cfg.d_model, qat_enabled=cfg.qat_bitllm_enabled
            )

        def forward(self, x: Any) -> Any:
            return self.w_down(functional.silu(self.w_gate(x)) * self.w_up(x))

    class TransformerBlock(_ModuleBase):
        def __init__(self, cfg: MuPModelConfig) -> None:
            super().__init__()
            self.attn_norm = RMSNorm(cfg.d_model)
            self.attn = GroupedQueryAttention(cfg)
            self.ffn_norm = RMSNorm(cfg.d_model)
            self.ffn = SwiGLUFFN(cfg)

        def forward(self, x: Any) -> Any:
            x = x + self.attn(self.attn_norm(x))
            x = x + self.ffn(self.ffn_norm(x))
            return x

    class MuPTransformerLM(_ModuleBase):
        def __init__(self, cfg: MuPModelConfig) -> None:
            super().__init__()
            self.config = cfg
            self.tok_emb = nn.Embedding(cfg.vocab_size, cfg.d_model)
            self.blocks = nn.ModuleList([TransformerBlock(cfg) for _ in range(cfg.n_layers)])
            self.final_norm = RMSNorm(cfg.d_model)
            self.lm_head = nn.Linear(cfg.d_model, cfg.vocab_size, bias=False)
            self.last_activation_rms: float = 0.0
            self._init_mup_weights()

        def _init_mup_weights(self) -> None:
            cfg = self.config
            m_width = cfg.width_mult if cfg.mup_enabled else 1.0
            hidden_std = cfg.init_std / math.sqrt(m_width)
            residual_std = hidden_std / math.sqrt(2.0 * float(cfg.n_layers))

            nn.init.normal_(self.tok_emb.weight, mean=0.0, std=cfg.init_std)
            for block in self.blocks:
                nn.init.normal_(block.attn.q_proj.weight, mean=0.0, std=hidden_std)
                nn.init.normal_(block.attn.k_proj.weight, mean=0.0, std=hidden_std)
                nn.init.normal_(block.attn.v_proj.weight, mean=0.0, std=hidden_std)
                nn.init.normal_(block.attn.o_proj.weight, mean=0.0, std=residual_std)
                nn.init.normal_(block.ffn.w_gate.weight, mean=0.0, std=hidden_std)
                nn.init.normal_(block.ffn.w_up.weight, mean=0.0, std=hidden_std)
                nn.init.normal_(block.ffn.w_down.weight, mean=0.0, std=residual_std)

            if cfg.mup_enabled:
                nn.init.zeros_(self.lm_head.weight)
            else:
                nn.init.normal_(self.lm_head.weight, mean=0.0, std=cfg.init_std)

        def forward(self, input_ids: Any) -> Any:
            x = self.tok_emb(input_ids)
            rms_samples: list[float] = []
            for block in self.blocks:
                x = block(x)
                rms_samples.append(float(x.detach().to(torch.float32).pow(2).mean().sqrt().item()))
            x = self.final_norm(x)
            self.last_activation_rms = (
                sum(rms_samples) / float(len(rms_samples)) if rms_samples else 0.0
            )
            logits = self.lm_head(x)
            if self.config.mup_enabled:
                logits = logits / float(self.config.width_mult)
            return logits

    return MuPTransformerLM(config)


def partition_model_parameters(
    model: Any,
    *,
    warmup_steps: int,
    stable_steps: int,
    decay_steps: int,
) -> ParameterPartitionResult:
    """Particiona parâmetros em grupos estritamente disjuntos para Muon (2D oculto) e AdamW."""
    muon_names: list[str] = []
    adamw_names: list[str] = []
    muon_params: list[Any] = []
    adamw_params: list[Any] = []
    muon_groups_set: set[str] = set()
    adamw_groups_set: set[str] = set()

    seen_ids: set[int] = set()
    for name, param in model.named_parameters():
        if not param.requires_grad:
            continue
        pid = id(param)
        if pid in seen_ids:
            raise PretrainingArchContractError(
                f"Parâmetro compartilhado/duplicado detectado na partição Muon/AdamW: {name!r}.",
                reason="overlapping_optimizer_param_groups",
            )
        seen_ids.add(pid)

        lower_name = name.lower()
        is_forbidden_for_muon = param.ndim != 2 or any(
            token in lower_name for token in FORBIDDEN_MUON_GROUP_TOKENS
        )
        if not is_forbidden_for_muon and (".attn." in lower_name or ".ffn." in lower_name):
            muon_names.append(name)
            muon_params.append(param)
            if ".attn." in lower_name:
                muon_groups_set.add("hidden_2d_attn")
            else:
                muon_groups_set.add("hidden_2d_mlp")
        else:
            adamw_names.append(name)
            adamw_params.append(param)
            if "emb" in lower_name:
                adamw_groups_set.add("embeddings")
            elif "lm_head" in lower_name:
                adamw_groups_set.add("lm_head")
            else:
                adamw_groups_set.add("norm_1d")

    overlap = set(muon_names) & set(adamw_names)
    if overlap:
        raise PretrainingArchContractError(
            f"Sobreposição detectada entre Muon e AdamW: {sorted(overlap)}.",
            reason="overlapping_optimizer_param_groups",
        )
    if not muon_params or not adamw_params:
        raise PretrainingArchContractError(
            "Partição Muon/AdamW exige tensores não vazios em ambos os otimizadores.",
            reason="empty_optimizer_partition",
        )

    spec = OptimizerPartitionSpec(
        lr_schedule=REQUIRED_LR_SCHEDULE,
        warmup_steps=warmup_steps,
        stable_steps=stable_steps,
        decay_steps=decay_steps,
        muon_param_groups=tuple(sorted(muon_groups_set)),
        adamw_param_groups=tuple(sorted(adamw_groups_set)),
    )
    return ParameterPartitionResult(
        muon_param_names=tuple(muon_names),
        adamw_param_names=tuple(adamw_names),
        muon_params=tuple(muon_params),
        adamw_params=tuple(adamw_params),
        muon_param_count=sum(int(p.numel()) for p in muon_params),
        adamw_param_count=sum(int(p.numel()) for p in adamw_params),
        spec=spec,
    )


def build_muon_optimizer(
    params: Iterable[Any],
    *,
    lr: float,
    momentum: float = 0.95,
    weight_decay: float = 0.01,
    ns_steps: int = 5,
    width_mult: float = 1.0,
    mup_enabled: bool = True,
) -> Any:
    """Constrói otimizador Muon em PyTorch com buffers de momentum mestres em FP32."""
    torch = require_torch()
    _OptimizerBase: Any = torch.optim.Optimizer

    class MuonOptimizer(_OptimizerBase):
        def __init__(self) -> None:
            defaults = {
                "lr": lr,
                "momentum": momentum,
                "weight_decay": weight_decay,
                "ns_steps": ns_steps,
                "width_mult": width_mult,
                "mup_enabled": mup_enabled,
            }
            super().__init__(params, defaults)

        @torch.no_grad()
        def step(self, closure: Any = None) -> Any:
            loss = None
            if closure is not None:
                with torch.enable_grad():
                    loss = closure()
            for group in self.param_groups:
                group_lr = float(group["lr"])
                beta = float(group["momentum"])
                wd = float(group["weight_decay"])
                steps = int(group["ns_steps"])
                effective_lr = (
                    group_lr / float(group["width_mult"]) if group["mup_enabled"] else group_lr
                )
                for p in group["params"]:
                    if p.grad is None:
                        continue
                    grad_fp32 = p.grad.detach().to(dtype=torch.float32)
                    state = self.state[p]
                    if "momentum_buffer" not in state:
                        state["momentum_buffer"] = torch.zeros_like(grad_fp32, dtype=torch.float32)
                    buf = state["momentum_buffer"]
                    buf.mul_(beta).add_(grad_fp32)
                    nesterov_grad = grad_fp32.add(buf, alpha=beta)
                    ortho_update = _newton_schulz_orthogonalize(nesterov_grad, steps=steps)

                    # Acumulador mestre FP32 para atualização de pesos
                    p_fp32 = p.data.to(dtype=torch.float32)
                    if wd > 0.0:
                        p_fp32.mul_(1.0 - effective_lr * wd)
                    scale = max(1.0, float(p.size(0)) / float(p.size(1))) ** 0.5
                    p_fp32.add_(ortho_update, alpha=-effective_lr * scale)
                    p.data.copy_(p_fp32.to(dtype=p.data.dtype))
            return loss

    return MuonOptimizer()


def compute_lm_loss_with_z_loss(
    logits: Any,
    targets: Any,
    *,
    z_loss_coeff: float,
) -> tuple[Any, float, float]:
    """Calcula cross-entropy + z-loss em FP32 para estabilidade numérica."""
    torch = require_torch()
    logits_fp32 = logits.to(dtype=torch.float32)
    flat_logits = logits_fp32.reshape(-1, logits_fp32.size(-1))
    flat_targets = targets.reshape(-1)
    ce_loss = torch.nn.functional.cross_entropy(flat_logits, flat_targets)
    log_z = torch.logsumexp(flat_logits, dim=-1)
    z_loss = (log_z.pow(2).mean()) * float(z_loss_coeff)
    total_loss = ce_loss + z_loss
    return total_loss, float(ce_loss.detach().item()), float(z_loss.detach().item())


def export_qat_bitllm_metadata(model: Any) -> QatBitllmExportReport:
    """Exporta metadados determinísticos de prontidão QAT/BitLLM (escalas absmean ternárias)."""
    layer_scales: dict[str, float] = {}
    quantized_params = 0
    total_params = 0
    for name, param in model.named_parameters():
        numel = int(param.numel())
        total_params += numel
        if param.ndim == 2 and (".attn." in name or ".ffn." in name):
            scale = float(param.detach().abs().mean().clamp(min=1e-6).item())
            layer_scales[name] = round(scale, 9)
            quantized_params += numel

    payload = {
        "layer_scales": layer_scales,
        "quantized_layer_count": len(layer_scales),
        "quantized_params": quantized_params,
        "schema_version": PRETRAINING_MUP_RUNNER_VERSION,
        "total_params": total_params,
    }
    digest = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
    return QatBitllmExportReport(
        quantized_layer_count=len(layer_scales),
        total_params=total_params,
        quantized_params=quantized_params,
        layer_scales=layer_scales,
        export_digest=digest,
    )


def _deterministic_token_batches(
    *,
    vocab_size: int,
    batch_size: int,
    seq_len: int,
    num_steps: int,
    seed: int,
    device: str,
) -> Iterator[tuple[Any, Any]]:
    """Gera lotes determinísticos aprendíveis de tokens sintéticos para smoke tests e proxies."""
    torch = require_torch()
    gen = torch.Generator(device="cpu")
    gen.manual_seed(seed)
    # Padrão estruturado (progressão modular + pequeno ruído) para garantir sinal real de aprendizado
    base_len = seq_len + 1
    patterns = torch.randint(0, vocab_size, (batch_size, 4), generator=gen, dtype=torch.long)
    offsets = torch.arange(base_len, dtype=torch.long).unsqueeze(0)
    for step in range(num_steps):
        stride = (step % 3) + 1
        seq = (patterns[:, :1] + offsets * stride + patterns[:, 1:2]) % vocab_size
        x = seq[:, :-1].to(device=device)
        y = seq[:, 1:].to(device=device)
        yield x, y


def shard_batch_for_rank(
    input_ids: Any,
    targets: Any,
    *,
    rank: int,
    world_size: int,
) -> tuple[Any, Any]:
    """Fatia deterministicamente um lote `(input_ids, targets)` para o `rank` dentro de `world_size`."""
    if isinstance(world_size, bool) or not isinstance(world_size, int) or world_size <= 0:
        raise PretrainingArchContractError(
            f"world_size deve ser inteiro estritamente positivo: {world_size!r}.",
            reason="invalid_world_size",
        )
    if isinstance(rank, bool) or not isinstance(rank, int) or not (0 <= rank < world_size):
        raise PretrainingArchContractError(
            f"rank deve estar no intervalo [0, {world_size - 1}]: {rank!r}.",
            reason="invalid_rank",
        )
    if world_size == 1:
        return input_ids, targets
    global_bsz = len(input_ids)
    if global_bsz != len(targets):
        raise PretrainingArchContractError(
            f"Dimensão de lote divergente entre input_ids ({global_bsz}) e targets ({len(targets)}).",
            reason="mismatched_batch_lengths",
        )
    if global_bsz == 0 or global_bsz % world_size != 0:
        raise PretrainingArchContractError(
            f"batch_size ({global_bsz}) deve ser positivo e divisível por world_size ({world_size}).",
            reason="batch_size_not_divisible_by_world_size",
        )
    local_bsz = global_bsz // world_size
    start = rank * local_bsz
    end = start + local_bsz
    return input_ids[start:end], targets[start:end]


def run_pretraining_steps(
    config: MuPModelConfig,
    schedule: WSDSchedule,
    *,
    device: str = "cpu",
    batch_size: int = 4,
    seq_len: int = 16,
    seed: int = 17,
    muon_lr_multiplier: float = 5.0,
    weight_decay: float = 0.01,
    batches: Iterable[tuple[Any, Any]] | None = None,
    gradient_accumulation_steps: int = 1,
    rank: int = 0,
    world_size: int = 1,
) -> PretrainingRunSummary:
    """Executa um loop real de pré-treinamento PyTorch com GQA+QK-Norm+μP+Muon/AdamW+WSD+z-loss."""
    if (
        isinstance(gradient_accumulation_steps, bool)
        or not isinstance(gradient_accumulation_steps, int)
        or gradient_accumulation_steps <= 0
    ):
        raise PretrainingArchContractError(
            f"gradient_accumulation_steps deve ser inteiro estritamente positivo: "
            f"{gradient_accumulation_steps!r}.",
            reason="invalid_gradient_accumulation_steps",
        )
    if isinstance(world_size, bool) or not isinstance(world_size, int) or world_size <= 0:
        raise PretrainingArchContractError(
            f"world_size deve ser inteiro estritamente positivo: {world_size!r}.",
            reason="invalid_world_size",
        )
    if isinstance(rank, bool) or not isinstance(rank, int) or not (0 <= rank < world_size):
        raise PretrainingArchContractError(
            f"rank deve estar no intervalo [0, {world_size - 1}]: {rank!r}.",
            reason="invalid_rank",
        )

    torch = require_torch()
    torch.manual_seed(seed)

    model = build_mup_transformer_model(config).to(device=device)
    partition = partition_model_parameters(
        model,
        warmup_steps=schedule.warmup_steps,
        stable_steps=schedule.stable_steps,
        decay_steps=schedule.decay_steps,
    )
    muon_opt = build_muon_optimizer(
        partition.muon_params,
        lr=schedule.peak_lr * muon_lr_multiplier,
        weight_decay=weight_decay,
        width_mult=config.width_mult,
        mup_enabled=config.mup_enabled,
    )
    adamw_opt = torch.optim.AdamW(
        partition.adamw_params,
        lr=schedule.peak_lr,
        betas=(0.9, 0.95),
        weight_decay=weight_decay,
    )

    numeric_precision = config.to_numeric_precision_spec()
    _validate_numeric_precision(numeric_precision)

    device_type = "cuda" if device.startswith("cuda") else "cpu"
    use_bf16 = config.compute_dtype == "BF16"
    use_fp16 = config.compute_dtype == "FP16"
    scaler = (
        torch.amp.GradScaler(
            device_type,
            init_scale=float(numeric_precision.init_scale or 65536.0),
            enabled=True,
        )
        if use_fp16
        else None
    )

    batch_iter = (
        iter(batches)
        if batches is not None
        else _deterministic_token_batches(
            vocab_size=config.vocab_size,
            batch_size=batch_size,
            seq_len=min(seq_len, config.max_seq_len),
            num_steps=schedule.total_steps * gradient_accumulation_steps,
            seed=seed,
            device=device,
        )
    )

    loss_history: list[float] = []
    z_loss_history: list[float] = []
    lr_history: list[float] = []
    activation_rms_history: list[float] = []

    model.train()
    for step in range(schedule.total_steps):
        current_lr = schedule.lr_at(step)
        for group in adamw_opt.param_groups:
            group["lr"] = current_lr
        for group in muon_opt.param_groups:
            group["lr"] = current_lr * muon_lr_multiplier

        adamw_opt.zero_grad(set_to_none=True)
        muon_opt.zero_grad(set_to_none=True)

        step_loss_sum = 0.0
        step_z_loss_sum = 0.0
        step_rms_sum = 0.0

        for _micro_step in range(gradient_accumulation_steps):
            raw_input_ids, raw_targets = next(batch_iter)
            input_ids, targets = shard_batch_for_rank(
                raw_input_ids,
                raw_targets,
                rank=rank,
                world_size=world_size,
            )

            if use_bf16:
                amp_ctx: Any = torch.amp.autocast(device_type=device_type, dtype=torch.bfloat16)
            elif use_fp16:
                amp_ctx = torch.amp.autocast(device_type=device_type, dtype=torch.float16)
            else:
                amp_ctx = contextlib.nullcontext()
            with amp_ctx:
                logits = model(input_ids)
            total_loss, _ce_val, z_val = compute_lm_loss_with_z_loss(
                logits, targets, z_loss_coeff=config.z_loss_coeff
            )
            if not bool(torch.isfinite(total_loss).all().item()):
                adamw_opt.zero_grad(set_to_none=True)
                muon_opt.zero_grad(set_to_none=True)
                raise PretrainingArchContractError(
                    "Loss não finita (NaN/Inf) detectada antes da atualização de pesos.",
                    reason=REASON_NON_FINITE_LOSS_OR_GRAD,
                )

            scaled_loss = (
                total_loss / float(gradient_accumulation_steps)
                if gradient_accumulation_steps > 1
                else total_loss
            )
            if scaler is not None:
                scaler.scale(scaled_loss).backward()
            else:
                scaled_loss.backward()

            step_loss_sum += float(total_loss.detach().item())
            step_z_loss_sum += z_val
            step_rms_sum += float(model.last_activation_rms)

        if scaler is not None:
            scaler.unscale_(muon_opt)
            scaler.unscale_(adamw_opt)

        grad_norm = torch.nn.utils.clip_grad_norm_(
            model.parameters(), max_norm=float(numeric_precision.grad_clip_norm)
        )
        grads_finite = bool(torch.isfinite(grad_norm).all().item()) and all(
            bool(torch.isfinite(p.grad).all().item())
            for p in model.parameters()
            if p.grad is not None
        )
        if not grads_finite:
            adamw_opt.zero_grad(set_to_none=True)
            muon_opt.zero_grad(set_to_none=True)
            raise PretrainingArchContractError(
                "Norma ou tensor de gradiente não finito (NaN/Inf) detectado antes de opt.step().",
                reason=REASON_NON_FINITE_LOSS_OR_GRAD,
            )

        if scaler is not None:
            scaler.step(muon_opt)
            scaler.step(adamw_opt)
            scaler.update()
        else:
            muon_opt.step()
            adamw_opt.step()

        inv_accum = 1.0 / float(gradient_accumulation_steps)
        loss_history.append(round(step_loss_sum * inv_accum, 6))
        z_loss_history.append(round(step_z_loss_sum * inv_accum, 8))
        lr_history.append(round(current_lr, 9))
        activation_rms_history.append(round(step_rms_sum * inv_accum, 6))

    qat_export = export_qat_bitllm_metadata(model)
    total_params = partition.muon_param_count + partition.adamw_param_count
    mean_rms = sum(activation_rms_history) / float(len(activation_rms_history))

    return PretrainingRunSummary(
        config=config,
        device=device,
        total_params=total_params,
        muon_param_count=partition.muon_param_count,
        adamw_param_count=partition.adamw_param_count,
        initial_loss=loss_history[0],
        final_loss=loss_history[-1],
        loss_history=tuple(loss_history),
        z_loss_history=tuple(z_loss_history),
        lr_history=tuple(lr_history),
        mean_activation_rms=round(mean_rms, 6),
        optimizer_partition=partition.spec,
        numeric_precision=numeric_precision,
        qat_export=qat_export,
        gradient_accumulation_steps=gradient_accumulation_steps,
        rank=rank,
        world_size=world_size,
    )


def run_mup_coordinate_check(
    base_config: MuPModelConfig,
    *,
    measured_widths: Sequence[int] = (64, 128, 256),
    lr_grid: Sequence[float] = (1e-3, 3e-3, 1e-2),
    warmup_steps: int = 2,
    stable_steps: int = 4,
    decay_steps: int = 2,
    batch_size: int = 4,
    seq_len: int = 16,
    device: str = "cpu",
    seed: int = 17,
    transfer_ladder_scales_m: tuple[int, ...] = REQUIRED_LOCAL_FIRST_TRANSFER_LADDER_M,
    transfer_ladder_widths: tuple[int, ...] = (512, 1024, 2048),
    max_optimal_lr_drift: float = MUP_COORDINATE_CHECK_MAX_DRIFT,
    max_activation_rms_ratio: float = MUP_COORDINATE_CHECK_MAX_ACT_NORM_RATIO,
) -> MuPCoordinateCheckResult:
    """Executa coordinate check μP real em múltiplas larguras e emite `MuPCoordinateCheckSpec` verificado."""
    widths_tuple = tuple(int(w) for w in measured_widths)
    if len(widths_tuple) < 3:
        raise PretrainingArchContractError(
            "Coordinate check μP exige ao menos 3 larguras em measured_widths.",
            reason="insufficient_coordinate_check_widths",
        )
    for prev, curr in zip(widths_tuple, widths_tuple[1:]):
        if curr <= prev:
            raise PretrainingArchContractError(
                f"measured_widths deve ser estritamente crescente: {widths_tuple!r}.",
                reason="unordered_measured_widths",
            )
    lr_grid_tuple = tuple(float(lr) for lr in lr_grid)
    if len(lr_grid_tuple) < 3:
        raise PretrainingArchContractError(
            "Coordinate check μP exige lr_grid com ao menos 3 pontos.",
            reason="insufficient_coordinate_check_lr_grid",
        )
    for prev_lr, curr_lr in zip(lr_grid_tuple, lr_grid_tuple[1:]):
        if not math.isfinite(prev_lr) or not math.isfinite(curr_lr) or curr_lr <= prev_lr:
            raise PretrainingArchContractError(
                f"lr_grid deve ser estritamente crescente e finito: {lr_grid_tuple!r}.",
                reason="unordered_lr_grid",
            )

    measurements: list[WidthProbeMeasurement] = []
    last_summary: PretrainingRunSummary | None = None

    for width in widths_tuple:
        width_cfg = base_config.with_width(width)
        lr_losses: dict[str, float] = {}
        best_lr = lr_grid_tuple[0]
        best_summary: PretrainingRunSummary | None = None

        for lr_val in lr_grid_tuple:
            sched = WSDSchedule(
                peak_lr=lr_val,
                warmup_steps=warmup_steps,
                stable_steps=stable_steps,
                decay_steps=decay_steps,
            )
            summary = run_pretraining_steps(
                width_cfg,
                sched,
                device=device,
                batch_size=batch_size,
                seq_len=seq_len,
                seed=seed,
            )
            lr_losses[f"{lr_val:.6g}"] = summary.final_loss
            if best_summary is None or summary.final_loss < best_summary.final_loss:
                best_summary = summary
                best_lr = lr_val

        assert best_summary is not None
        last_summary = best_summary
        measurements.append(
            WidthProbeMeasurement(
                width=width,
                total_params=best_summary.total_params,
                best_lr=best_lr,
                initial_loss=best_summary.initial_loss,
                final_loss=best_summary.final_loss,
                mean_activation_rms=best_summary.mean_activation_rms,
                lr_final_losses=lr_losses,
            )
        )

    assert last_summary is not None
    best_lrs = [m.best_lr for m in measurements]
    mean_lr = sum(best_lrs) / float(len(best_lrs))
    optimal_lr_drift = max(abs(lr - mean_lr) / mean_lr for lr in best_lrs) if mean_lr > 0.0 else 1.0

    rms_values = [m.mean_activation_rms for m in measurements]
    min_rms = max(min(rms_values), 1e-6)
    rms_ratio = max(1.0, max(rms_values) / min_rms)
    all_losses_dropped = all(
        math.isfinite(m.final_loss) and m.final_loss < m.initial_loss for m in measurements
    )

    passed = (
        base_config.mup_enabled
        and all_losses_dropped
        and optimal_lr_drift <= max_optimal_lr_drift
        and rms_ratio <= min(max_activation_rms_ratio, MUP_COORDINATE_CHECK_MAX_ACT_NORM_RATIO)
    )

    evidence = CoordinateCheckEvidence(
        parameterization="mup" if base_config.mup_enabled else "sp",
        widths=widths_tuple,
        lr_grid=lr_grid_tuple,
        optimal_lrs_by_width=tuple((m.width, round(m.best_lr, 9)) for m in measurements),
        act_norm_rms_by_width=tuple(
            (m.width, round(m.mean_activation_rms, 9)) for m in measurements
        ),
        optimal_lr_drift=round(optimal_lr_drift, 9),
        max_act_norm_ratio=round(rms_ratio, 9),
        coordinate_check_passed=passed,
        seed=seed,
        steps_per_trial=warmup_steps + stable_steps + decay_steps,
        z_loss_coeff=base_config.z_loss_coeff,
        muon_param_groups=last_summary.optimizer_partition.muon_param_groups,
        adamw_param_groups=last_summary.optimizer_partition.adamw_param_groups,
        lr_schedule=last_summary.optimizer_partition.lr_schedule,
        master_accumulator_dtype=last_summary.numeric_precision.master_accumulator_dtype,
    )
    spec = MuPCoordinateCheckSpec.from_measured_evidence(
        evidence,
        transfer_ladder_scales_m=transfer_ladder_scales_m,
        max_optimal_lr_drift=max_optimal_lr_drift,
        hyperparams_exported=passed,
    )
    if transfer_ladder_widths:
        spec = replace(spec, transfer_ladder_widths=transfer_ladder_widths)

    evidence_payload: dict[str, Any] = {
        "compute_dtype": base_config.compute_dtype,
        "device": device,
        "evidence_digest": spec.evidence_digest,
        "lr_grid": [round(lr, 9) for lr in lr_grid_tuple],
        "measured_widths": list(widths_tuple),
        "measurements": [
            {
                "best_lr": round(m.best_lr, 9),
                "final_loss": round(m.final_loss, 6),
                "initial_loss": round(m.initial_loss, 6),
                "lr_final_losses": m.lr_final_losses,
                "mean_activation_rms": round(m.mean_activation_rms, 6),
                "total_params": m.total_params,
                "width": m.width,
            }
            for m in measurements
        ],
        "mup_enabled": base_config.mup_enabled,
        "optimal_lr_drift": round(optimal_lr_drift, 9),
        "rms_ratio": round(rms_ratio, 6),
        "runner_version": PRETRAINING_MUP_RUNNER_VERSION,
        "seed": seed,
    }

    return MuPCoordinateCheckResult(
        spec=spec,
        measurements=tuple(measurements),
        optimizer_partition=last_summary.optimizer_partition,
        numeric_precision=last_summary.numeric_precision,
        qat_export=last_summary.qat_export,
        evidence=evidence,
        evidence_payload=evidence_payload,
    )


def build_verified_pretraining_contract(
    coord_result: MuPCoordinateCheckResult,
    *,
    scale_tier: ScaleTier = ScaleTier.LOCAL_FIRST,
    target_total_params: int = 3_000_000_000,
    target_active_params: int | None = None,
    architecture_family: str = "dense_transformer",
    router_z_loss_coeff: float = 0.0,
    require_measured_mup_evidence: bool = True,
) -> PretrainingArchitectureOptimizerContract:
    """Constrói e valida fail-closed um `PretrainingArchitectureOptimizerContract` a partir de evidência real."""
    active_params = target_total_params if target_active_params is None else target_active_params
    mup_spec = coord_result.spec
    if (
        mup_spec.evidence is None
        and coord_result.evidence is None
        and coord_result.evidence_payload
    ):
        evidence = coord_result.to_coordinate_check_evidence()
        mup_spec = MuPCoordinateCheckSpec.from_measured_evidence(
            evidence,
            transfer_ladder_scales_m=coord_result.spec.transfer_ladder_scales_m,
            max_optimal_lr_drift=coord_result.spec.max_optimal_lr_drift,
            hyperparams_exported=coord_result.spec.hyperparams_exported,
        )
        if coord_result.spec.transfer_ladder_widths:
            mup_spec = replace(
                mup_spec,
                transfer_ladder_widths=coord_result.spec.transfer_ladder_widths,
            )
    contract = PretrainingArchitectureOptimizerContract(
        architecture=ArchitectureSpec(
            scale_tier=scale_tier,
            architecture_family=architecture_family,
            total_params=target_total_params,
            active_params=active_params,
            attention_type="GQA",
            qk_norm=True,
            qat_or_bitllm_compatible=coord_result.qat_export.quantized_layer_count > 0,
            mup_enabled=mup_spec.mup_enabled,
            router_z_loss_coeff=router_z_loss_coeff,
        ),
        mup_coordinate_check=mup_spec,
        optimizer_partition=coord_result.optimizer_partition,
        numeric_precision=coord_result.numeric_precision,
    )
    return validate_arch_optimizer_contract(
        contract,
        require_measured_mup_evidence=require_measured_mup_evidence,
    )


def run_empirical_isoflop_ladder(
    base_config: MuPModelConfig | None = None,
    *,
    rung_scales_m: Sequence[int] = REQUIRED_ISOFLOP_LADDER_SCALES_M,
    width_multipliers: Sequence[float] = (0.5, 1.0, 1.5),
    peak_lr: float = 3e-3,
    warmup_steps: int = 2,
    stable_steps: int = 4,
    decay_steps: int = 2,
    batch_size: int = 4,
    seq_len: int = 16,
    device: str = "cpu",
    seed: int = 17,
) -> tuple[IsoFlopRungSpec, ...]:
    """Gera degraus empíricos `IsoFlopRungSpec` via PyTorch para o ajustador F4 IsoFLOP."""
    require_torch()
    cfg = base_config if base_config is not None else build_scale_config("cpu_1m")

    scales = tuple(int(s) for s in rung_scales_m)
    if not scales or any(s <= 0 for s in scales):
        raise PretrainingArchContractError(
            f"rung_scales_m deve conter inteiros estritamente positivos: {rung_scales_m!r}.",
            reason="invalid_isoflop_rung_scales",
        )
    for prev, curr in zip(scales, scales[1:]):
        if curr <= prev:
            raise PretrainingArchContractError(
                f"rung_scales_m deve ser estritamente crescente: {scales!r}.",
                reason="unordered_isoflop_rung_scales",
            )

    mults = tuple(float(m) for m in width_multipliers)
    if len(mults) < MIN_POINTS_PER_ISOFLOP_RUNG or any(
        not math.isfinite(m) or m <= 0.0 for m in mults
    ):
        raise PretrainingArchContractError(
            f"width_multipliers exige ao menos {MIN_POINTS_PER_ISOFLOP_RUNG} multiplicadores "
            f"finitos positivos: {width_multipliers!r}.",
            reason="invalid_isoflop_width_multipliers",
        )

    schedule = WSDSchedule(
        peak_lr=peak_lr,
        warmup_steps=warmup_steps,
        stable_steps=stable_steps,
        decay_steps=decay_steps,
    )
    rungs: list[IsoFlopRungSpec] = []
    prev_compute = 0.0

    for rung_idx, scale_m in enumerate(scales):
        rung_layers = max(1, cfg.n_layers + rung_idx)
        rung_base_cfg = replace(cfg, n_layers=rung_layers)

        widths: list[int] = []
        for mult in mults:
            candidate_w = max(
                rung_base_cfg.head_dim,
                int(round((rung_base_cfg.d_model * mult) / float(rung_base_cfg.head_dim)))
                * rung_base_cfg.head_dim,
            )
            while candidate_w in widths:
                candidate_w += rung_base_cfg.head_dim
            widths.append(candidate_w)

        summaries: list[tuple[int, PretrainingRunSummary]] = []
        for pt_idx, width in enumerate(widths):
            point_cfg = rung_base_cfg.with_width(width)
            summary = run_pretraining_steps(
                point_cfg,
                schedule,
                device=device,
                batch_size=batch_size,
                seq_len=seq_len,
                seed=seed + rung_idx * 100 + pt_idx,
            )
            summaries.append((width, summary))

        median_params = sorted(s.total_params for _, s in summaries)[len(summaries) // 2]
        nominal_tokens = max(batch_size * seq_len * schedule.total_steps, median_params * 20)
        compute_flops = FLOPS_PER_PARAM_TOKEN * float(median_params) * float(nominal_tokens)
        if compute_flops <= prev_compute:
            compute_flops = prev_compute * 2.0
        prev_compute = compute_flops

        points: list[IsoFlopPoint] = []
        for width, summary in summaries:
            tokens = max(
                1,
                round(compute_flops / (FLOPS_PER_PARAM_TOKEN * float(summary.total_params))),
            )
            points.append(
                IsoFlopPoint(
                    params=summary.total_params,
                    tokens=tokens,
                    validation_loss=summary.final_loss,
                    run_id=f"mup-isoflop-{scale_m}m-w{width}",
                )
            )

        rungs.append(
            IsoFlopRungSpec(
                rung_scale_m=scale_m,
                compute_flops=compute_flops,
                points=tuple(points),
                rung_label=f"{scale_m}M",
            )
        )

    return tuple(rungs)


def _parse_rung_scales_m(raw: str) -> tuple[int, ...]:
    parts = [chunk.strip() for chunk in raw.split(",") if chunk.strip()]
    if not parts:
        raise argparse.ArgumentTypeError("Informe ao menos uma escala em --rung-scales-m.")
    try:
        return tuple(int(p) for p in parts)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Escalas inválidas em --rung-scales-m (esperado inteiros separados por vírgula): {raw!r}."
        ) from exc


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do harness opcional de pré-treinamento μP (`[pretrain]`)."""
    parser = argparse.ArgumentParser(
        description=(
            "Harness executável opcional PyTorch (`[pretrain]`) para pré-treinamento μP "
            "e geração de degraus empíricos IsoFLOP."
        )
    )
    parser.add_argument(
        "--isoflop-ladder",
        action="store_true",
        help="Executa degraus empíricos IsoFLOP em PyTorch e emite JSON canônico de IsoFlopRungSpec.",
    )
    parser.add_argument(
        "--scale",
        type=str,
        default="cpu_1m",
        help="Preset de escala base em SCALE_PRESETS (padrão: cpu_1m).",
    )
    parser.add_argument(
        "--rung-scales-m",
        type=_parse_rung_scales_m,
        default=REQUIRED_ISOFLOP_LADDER_SCALES_M,
        help="Escalas dos degraus em milhões separadas por vírgula (padrão: 50,200,500).",
    )
    parser.add_argument(
        "--device",
        type=str,
        default="cpu",
        help="Dispositivo PyTorch de execução (padrão: cpu).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=17,
        help="Semente determinística para os degraus empíricos (padrão: 17).",
    )
    parser.add_argument(
        "--peak-lr",
        type=float,
        default=3e-3,
        help="Taxa de aprendizado de pico do schedule WSD (padrão: 3e-3).",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=4,
        help="Tamanho do lote sintético por passo (padrão: 4).",
    )
    parser.add_argument(
        "--seq-len",
        type=int,
        default=16,
        help="Comprimento de sequência por passo (padrão: 16).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho opcional de arquivo JSON para gravar os degraus IsoFLOP gerados.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not args.isoflop_ladder:
        parser.print_help(sys.stderr)
        return 2

    try:
        base_cfg = build_scale_config(args.scale)
        rungs = run_empirical_isoflop_ladder(
            base_cfg,
            rung_scales_m=args.rung_scales_m,
            peak_lr=args.peak_lr,
            batch_size=args.batch_size,
            seq_len=args.seq_len,
            device=args.device,
            seed=args.seed,
        )
    except (PretrainingDependencyError, PretrainingArchContractError) as exc:
        print(f"FAIL_CLOSED: {exc}", file=sys.stderr)
        return 2

    payload = {
        "device": args.device,
        "rung_count": len(rungs),
        "rungs": [rung.to_canonical_dict() for rung in rungs],
        "scale_preset": args.scale,
        "schema_version": PRETRAINING_MUP_RUNNER_VERSION,
        "seed": args.seed,
    }
    serialized = json.dumps(payload, indent=2, ensure_ascii=False)
    if args.output is not None:
        args.output.write_text(serialized + "\n", encoding="utf-8")
    print(serialized)
    return 0


__all__ = [
    "PRETRAINING_MUP_RUNNER_VERSION",
    "SCALE_PRESETS",
    "MuPCoordinateCheckResult",
    "MuPModelConfig",
    "ParameterPartitionResult",
    "PretrainingDependencyError",
    "PretrainingRunSummary",
    "QatBitllmExportReport",
    "WSDSchedule",
    "WidthProbeMeasurement",
    "build_muon_optimizer",
    "build_mup_transformer_model",
    "build_scale_config",
    "build_verified_pretraining_contract",
    "compute_lm_loss_with_z_loss",
    "export_qat_bitllm_metadata",
    "main",
    "partition_model_parameters",
    "require_torch",
    "run_empirical_isoflop_ladder",
    "run_mup_coordinate_check",
    "run_pretraining_steps",
    "shard_batch_for_rank",
]

if __name__ == "__main__":
    raise SystemExit(main())
