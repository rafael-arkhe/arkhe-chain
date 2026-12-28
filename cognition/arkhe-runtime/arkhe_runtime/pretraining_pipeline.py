"""Pipeline reproduzível de pré-treino `10M → 1B` integrado ao `ModelRegistry` (`INV-ARKHE-09`).

Consolida a Frente 2 da Onda 3 em NumPy puro + `cryptography` (sem dependência obrigatória de
PyTorch no caminho padrão):
- Arquitetura Transformer com GQA, QK-Norm, RoPE e parametrização μP;
- Quantização QAT 1.58-bit / BitLLM (ternária absmean `{-1, 0, +1}` com STE) nas matrizes 2D ocultas;
- Validação obrigatória via `pretraining_arch_contract.py` (`PretrainingArchitectureOptimizerContract`)
  e coordinate check μP via `mup_coordinate_check.py` (`run_mup_coordinate_check`);
- Serialização determinística dos pesos (`weights_sha256`) e emissão de `ModelArtifactManifest`
  assinado em Ed25519;
- Adaptador `PretrainingModelRegistry` conectando `pin` → `PretrainingPromotionGate` → `promote` →
  `resolve` em modo estritamente fail-closed (`INV-ARKHE-09`).
"""

from __future__ import annotations

import hmac
import math
import struct
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

import numpy as np

from arkhe_runtime.aaca_algorithm_card import (
    AdmissionGateId,
    AlgorithmCardError,
    AlgorithmCardV1,
    AlgorithmFamily,
    EpistemicState,
    validate_algorithm_card,
)
from arkhe_runtime.aaca_gates import (
    REASON_REJECTED_UNLABELED_CLAIM,
    AacaEpistemicState,
    AacaGateError,
    AacaGateId,
    GateEvidenceBundle,
    derive_epistemic_state,
)
from arkhe_runtime.arch_expressivity_bench import (
    ArchExpressivityBenchError,
    NegativeBoundaryBenchmarkReport,
    PermutationCompositionReport,
    verify_single_arch_g2_bundle_contract,
)
from arkhe_runtime.arch_expressivity_contract import (
    ARCH_G1_INVARIANT,
    ArchExpressivityContractError,
    validate_arch_expressivity_declaration,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    ClaimRegistry,
    ExperimentContractError,
    ExperimentManifest,
    FineTuningAdapterArtifact,
    FineTuningDatasetManifestF1,
    GeneralizationGateError,
    GeneralizationGateReport,
    sha256_jcs_canonical,
    validate_gpai_training_data_provenance,
)
from arkhe_runtime.finetuning_pipeline import (
    DEFAULT_MIN_OOD_F6_SCORE,
    FineTuningPipelineError,
    verify_finetuning_promotion_bundle,
    verify_finetuning_promotion_bundle_signature,
)
from arkhe_runtime.independent_assurance import (
    ALLOWED_NEURAL_PROMOTION_ALGORITHM_IDS,
    ALLOWED_PROMOTION_DERIVED_EPISTEMIC_STATES,
    REASON_ALGORITHM_CARD_DIGEST_MISMATCH,
    REASON_GENERALIZATION_GATE_REJECTED,
    REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH,
    REASON_INVALID_NEURAL_ALGORITHM_ID,
    REASON_MISSING_ALGORITHM_CARD_V1,
    REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION,
    REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION,
    REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION,
    REASON_TRAINING_DATA_PROVENANCE_DIGEST_MISMATCH,
    REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE,
    REASON_VERSIONED_DATA_CARD_DIGEST_MISMATCH,
    FineTuningPromotionBundle,
    PretrainingPromotionBundle,
    PretrainingPromotionError,
    PretrainingPromotionGate,
)
from arkhe_runtime.model_artifact_manifest import (
    MODEL_ARTIFACT_INVARIANT,
    REASON_OPEN_WEIGHT_REQUIRES_ADVISORY_ONLY,
    REQUIRED_ATTENTION_TYPE,
    REQUIRED_QAT_TERNARY_LEVELS,
    AgencyThreshold,
    AibomDocument,
    ExpressivityClass,
    ModelArtifactManifest,
    ModelArtifactManifestError,
    ModelPinRecord,
    ModelPromotionRecord,
    ModelRegistryLifecycleError,
    NegativeBenchmarkReport,
    PermutationCompositionGateResult,
    PretrainingArchitectureMetadata,
    PretrainingScaleTier,
    QatProfileMetadata,
    ResolvedModelArtifact,
    compute_weights_sha256,
    evaluate_permutation_composition_gate,
    is_mutable_model_alias,
    sign_model_artifact_manifest,
    verify_model_artifact_manifest,
)
from arkhe_runtime.model_foundry_assurance import (
    DEFAULT_MIN_EVALUATION_SEEDS,
    DEFAULT_VECTOR_V_TOLERANCES,
    REASON_MISSING_MODEL_PASSPORT,
    ModelPassport,
    ModelPassportValidationError,
    PassportKind,
    VectorV,
    VectorVEvaluationInput,
    VectorVTolerances,
    evaluate_vector_v,
    validate_model_passport,
    verify_passport_against_manifest,
)
from arkhe_runtime.model_foundry_growth import (
    GrowthCertificate,
    GrowthCertificateValidationError,
    TransformationContract,
    TransformationContractValidationError,
    validate_growth_certificate,
    validate_transformation_contract,
    verify_growth_artifacts_against_passport_and_manifest,
)
from arkhe_runtime.mup_coordinate_check import (
    ADAMW_PROXY_PARAM_GROUPS,
    DEFAULT_SEED,
    MUON_PROXY_PARAM_GROUPS,
    newton_schulz_orthogonalize,
    run_mup_coordinate_check,
    wsd_lr_multiplier,
)
from arkhe_runtime.pretraining_arch_contract import (
    REASON_ARCH_G1_DIGEST_MISMATCH,
    REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE,
    REASON_ARCH_G1_OUT_OF_CLASS_REJECTED,
    REQUIRED_LOCAL_FIRST_TRANSFER_LADDER_M,
    REQUIRED_LR_SCHEDULE,
    REQUIRED_MASTER_ACCUMULATOR_DTYPE,
    ArchitectureSpec,
    MuPCoordinateCheckSpec,
    NumericPrecisionSpec,
    OptimizerPartitionSpec,
    PretrainingArchContractError,
    PretrainingArchitectureOptimizerContract,
    ScaleTier,
    validate_arch_optimizer_contract,
    validate_expressivity_class_arch_g1,
)

PRETRAINING_PIPELINE_VERSION = "arkhe.w3.pretraining-10m-1b-pipeline.v1"
DEFAULT_ROPE_THETA = 10_000.0
QAT_SCHEME_LABEL = "1.58-bit/BitLLM"
QAT_WEIGHT_BITS = 1.58
REASON_SHARD_REPORT_DIGEST_MANIFEST_MISMATCH = "shard_report_digest_manifest_mismatch"
REASON_MUP_EVIDENCE_DIGEST_MANIFEST_MISMATCH = "mup_evidence_digest_manifest_mismatch"
REASON_TOKENIZER_DIGEST_MANIFEST_MISMATCH = "tokenizer_digest_manifest_mismatch"
REASON_TOKENIZER_DIGEST_BUNDLE_MISMATCH = "tokenizer_digest_bundle_mismatch"
REASON_BASE_MODEL_DIGEST_MISMATCH = "base_model_digest_mismatch"
REASON_F1_DATASET_DIGEST_MISMATCH = "f1_dataset_digest_mismatch"
REASON_ADAPTER_WEIGHTS_SHA256_MISMATCH = "adapter_weights_sha256_mismatch"
REASON_FINETUNING_EVAL_CONTAMINATION_DETECTED = "finetuning_eval_contamination_detected"
REASON_AIBOM_BYPASS_FORBIDDEN = "aibom_bypass_forbidden"

_MUON_WEIGHT_NAMES: frozenset[str] = frozenset({"w_q", "w_k", "w_v", "w_o", "w_1", "w_2"})
_ADAMW_WEIGHT_NAMES: frozenset[str] = frozenset(
    {"embed", "lm_head", "attn_norm_w", "ffn_norm_w", "final_norm_w", "q_norm_w", "k_norm_w"}
)


def _normalize_digest_hex(value: Any) -> str | None:
    """Normaliza digest SHA-256 (regra F0.1): 64 hex ASCII minúsculos não-nulos, sem whitespace interno."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64 or cleaned == "0" * 64:
        return None
    if not all(ch in "0123456789abcdef" for ch in cleaned):
        return None
    return cleaned


@dataclass(frozen=True)
class ScaleTierBlueprint:
    """Especificação canônica de um degrau da escada reproduzível `10M → 100M → 1B`."""

    scale_tier: PretrainingScaleTier
    contract_scale_tier: ScaleTier
    target_total_params: int
    d_model: int
    n_layers: int
    n_heads: int
    n_kv_heads: int
    ffn_hidden_dim: int
    vocab_size: int
    max_seq_len: int
    compute_dtype: str
    proxy_width: int
    proxy_n_heads: int
    proxy_n_kv_heads: int
    proxy_head_dim: int
    rope_theta: float = DEFAULT_ROPE_THETA


SCALE_TIER_BLUEPRINTS: dict[str, ScaleTierBlueprint] = {
    PretrainingScaleTier.TIER_10M.value: ScaleTierBlueprint(
        scale_tier=PretrainingScaleTier.TIER_10M,
        contract_scale_tier=ScaleTier.DEBUG_MUP,
        target_total_params=10_000_000,
        d_model=256,
        n_layers=6,
        n_heads=8,
        n_kv_heads=2,
        ffn_hidden_dim=768,
        vocab_size=32_000,
        max_seq_len=1024,
        compute_dtype="BF16",
        proxy_width=64,
        proxy_n_heads=4,
        proxy_n_kv_heads=2,
        proxy_head_dim=16,
    ),
    PretrainingScaleTier.TIER_100M.value: ScaleTierBlueprint(
        scale_tier=PretrainingScaleTier.TIER_100M,
        contract_scale_tier=ScaleTier.DEBUG_MUP,
        target_total_params=100_000_000,
        d_model=768,
        n_layers=12,
        n_heads=12,
        n_kv_heads=4,
        ffn_hidden_dim=2048,
        vocab_size=32_000,
        max_seq_len=2048,
        compute_dtype="BF16",
        proxy_width=96,
        proxy_n_heads=6,
        proxy_n_kv_heads=2,
        proxy_head_dim=16,
    ),
    PretrainingScaleTier.TIER_1B.value: ScaleTierBlueprint(
        scale_tier=PretrainingScaleTier.TIER_1B,
        contract_scale_tier=ScaleTier.LOCAL_FIRST,
        target_total_params=1_000_000_000,
        d_model=2048,
        n_layers=20,
        n_heads=32,
        n_kv_heads=8,
        ffn_hidden_dim=5632,
        vocab_size=64_000,
        max_seq_len=4096,
        compute_dtype="FP8",
        proxy_width=128,
        proxy_n_heads=8,
        proxy_n_kv_heads=2,
        proxy_head_dim=16,
    ),
}

CANONICAL_SCALE_LADDER: tuple[str, ...] = (
    PretrainingScaleTier.TIER_10M.value,
    PretrainingScaleTier.TIER_100M.value,
    PretrainingScaleTier.TIER_1B.value,
)


@dataclass(frozen=True)
class PretrainingStageArtifact:
    """Artefato completo e auditável produzido por um estágio do pipeline `10M → 1B`."""

    scale_tier: str
    manifest: ModelArtifactManifest
    arch_contract: PretrainingArchitectureOptimizerContract
    mup_spec: MuPCoordinateCheckSpec
    weights_bytes: bytes
    weights_sha256: str
    initial_loss: float
    final_loss: float
    loss_history: tuple[float, ...]
    qat_layer_scales: Mapping[str, float]


@dataclass(frozen=True)
class PretrainingLadderResult:
    """Resultado completo da execução reproduzível da escada `10M → 100M → 1B`."""

    stages: tuple[PretrainingStageArtifact, ...]
    mup_spec: MuPCoordinateCheckSpec
    seed: int
    pipeline_version: str = PRETRAINING_PIPELINE_VERSION

    def stage_by_tier(self, scale_tier: str) -> PretrainingStageArtifact:
        """Retorna o artefato do degrau especificado (`10M`, `100M` ou `1B`)."""
        key = scale_tier.strip()
        for stage in self.stages:
            if stage.scale_tier == key:
                return stage
        raise KeyError(f"Degrau de escala não encontrado no resultado da escada: {scale_tier!r}.")

    @property
    def target_1b_artifact(self) -> PretrainingStageArtifact:
        """Retorna o artefato final promovível da faixa `1B`."""
        return self.stage_by_tier(PretrainingScaleTier.TIER_1B.value)


def _fake_quant_ternary_absmean(weight: np.ndarray) -> tuple[np.ndarray, float]:
    """Quantização QAT 1.58-bit / BitLLM ternária absmean `{-1, 0, +1}` com escala FP32."""
    w32 = np.asarray(weight, dtype=np.float32)
    scale = float(max(float(np.mean(np.abs(w32))), 1e-6))
    quant_int = np.clip(np.round(w32 / np.float32(scale)), -1.0, 1.0)
    quant_w = (quant_int * np.float32(scale)).astype(np.float32, copy=False)
    return quant_w, scale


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


def _rope_cos_sin(seq_len: int, head_dim: int, theta: float) -> tuple[np.ndarray, np.ndarray]:
    """Calcula tabelas determinísticas `cos/sin` de RoPE para `(seq_len, head_dim // 2)`."""
    half = head_dim // 2
    freqs = 1.0 / (theta ** (np.arange(0, half, dtype=np.float32) * 2.0 / float(head_dim)))
    positions = np.arange(seq_len, dtype=np.float32)
    angles = np.outer(positions, freqs)
    return np.cos(angles).astype(np.float32), np.sin(angles).astype(np.float32)


def _apply_rope(
    x: np.ndarray,
    cos: np.ndarray,
    sin: np.ndarray,
    *,
    inverse: bool = False,
) -> np.ndarray:
    """Aplica RoPE (ou rotação inversa no backward) sobre tensor `(B, H, T, D)`."""
    x_even = x[..., 0::2]
    x_odd = x[..., 1::2]
    c = cos[None, None, :, :]
    s = -sin[None, None, :, :] if inverse else sin[None, None, :, :]
    out = np.empty_like(x, dtype=np.float32)
    out[..., 0::2] = x_even * c - x_odd * s
    out[..., 1::2] = x_even * s + x_odd * c
    return out


def _silu_forward(x: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    sig = np.float32(1.0) / (np.float32(1.0) + np.exp(-np.clip(x, -20.0, 20.0, dtype=np.float32)))
    return (x * sig).astype(np.float32, copy=False), sig.astype(np.float32, copy=False)


def _silu_backward(dout: np.ndarray, x: np.ndarray, sig: np.ndarray) -> np.ndarray:
    grad = sig * (np.float32(1.0) + x * (np.float32(1.0) - sig))
    return (dout * grad).astype(np.float32, copy=False)


def _make_deterministic_tokens(
    *,
    vocab_size: int,
    batch_size: int,
    seq_len: int,
    seed: int,
) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    tokens = np.empty((batch_size, seq_len + 1), dtype=np.int64)
    tokens[:, 0] = rng.integers(0, vocab_size, size=batch_size)
    for t in range(seq_len):
        prev = tokens[:, t]
        noise = rng.integers(0, 3, size=batch_size)
        tokens[:, t + 1] = (prev * 3 + t + 1 + noise) % vocab_size
    return tokens[:, :-1], tokens[:, 1:]


def _init_stage_weights(
    blueprint: ScaleTierBlueprint,
    *,
    vocab_size: int,
    seed: int,
) -> dict[str, np.ndarray]:
    width = blueprint.proxy_width
    kv_dim = blueprint.proxy_n_kv_heads * blueprint.proxy_head_dim
    ffn_dim = width
    rng = np.random.default_rng(seed + width * 131 + blueprint.n_layers * 17)

    return {
        "embed": rng.normal(0.0, 0.25, size=(vocab_size, width)).astype(np.float32),
        "w_q": rng.normal(0.0, 1.0 / math.sqrt(width), size=(width, width)).astype(np.float32),
        "w_k": rng.normal(0.0, 1.0 / math.sqrt(width), size=(width, kv_dim)).astype(np.float32),
        "w_v": rng.normal(0.0, 1.0 / math.sqrt(width), size=(width, kv_dim)).astype(np.float32),
        "w_o": rng.normal(0.0, 0.5 / math.sqrt(width), size=(width, width)).astype(np.float32),
        "w_1": rng.normal(0.0, 1.0 / math.sqrt(width), size=(width, ffn_dim)).astype(np.float32),
        "w_2": rng.normal(0.0, 0.5 / math.sqrt(ffn_dim), size=(ffn_dim, width)).astype(np.float32),
        # μP: leitura zero-init em lm_head
        "lm_head": np.zeros((width, vocab_size), dtype=np.float32),
        "attn_norm_w": np.ones(width, dtype=np.float32),
        "ffn_norm_w": np.ones(width, dtype=np.float32),
        "final_norm_w": np.ones(width, dtype=np.float32),
        "q_norm_w": np.ones(blueprint.proxy_head_dim, dtype=np.float32),
        "k_norm_w": np.ones(blueprint.proxy_head_dim, dtype=np.float32),
    }


def _stage_forward_backward_qat(
    params: dict[str, np.ndarray],
    x_tokens: np.ndarray,
    y_tokens: np.ndarray,
    *,
    blueprint: ScaleTierBlueprint,
    z_loss_coeff: float,
) -> tuple[float, dict[str, np.ndarray]]:
    """Forward e backward determinísticos FP32 com GQA + QK-Norm + RoPE + QAT 1.58-bit (STE)."""
    batch_size, seq_len = x_tokens.shape
    width = blueprint.proxy_width
    n_q = blueprint.proxy_n_heads
    n_kv = blueprint.proxy_n_kv_heads
    head_dim = blueprint.proxy_head_dim
    group_size = n_q // n_kv

    # QAT 1.58-bit / BitLLM (STE): pesos quantizados ternários no forward, gradiente passa para FP32
    w_q_q, _ = _fake_quant_ternary_absmean(params["w_q"])
    w_k_q, _ = _fake_quant_ternary_absmean(params["w_k"])
    w_v_q, _ = _fake_quant_ternary_absmean(params["w_v"])
    w_o_q, _ = _fake_quant_ternary_absmean(params["w_o"])
    w_1_q, _ = _fake_quant_ternary_absmean(params["w_1"])
    w_2_q, _ = _fake_quant_ternary_absmean(params["w_2"])

    x0 = params["embed"][x_tokens]
    x_attn_in, inv_rms_attn = _rmsnorm_forward(x0, params["attn_norm_w"])

    q_lin = x_attn_in @ w_q_q
    k_lin = x_attn_in @ w_k_q
    v_lin = x_attn_in @ w_v_q

    q_heads = q_lin.reshape(batch_size, seq_len, n_q, head_dim).transpose(0, 2, 1, 3)
    k_heads = k_lin.reshape(batch_size, seq_len, n_kv, head_dim).transpose(0, 2, 1, 3)
    v_heads = v_lin.reshape(batch_size, seq_len, n_kv, head_dim).transpose(0, 2, 1, 3)

    # QK-Norm
    q_normed, inv_rms_q = _rmsnorm_forward(q_heads, params["q_norm_w"])
    k_normed, inv_rms_k = _rmsnorm_forward(k_heads, params["k_norm_w"])

    # RoPE
    cos, sin = _rope_cos_sin(seq_len, head_dim, blueprint.rope_theta)
    q_rot = _apply_rope(q_normed, cos, sin, inverse=False)
    k_rot = _apply_rope(k_normed, cos, sin, inverse=False)

    # GQA repeat
    k_rep = np.repeat(k_rot, group_size, axis=1)
    v_rep = np.repeat(v_heads, group_size, axis=1)

    # Atenção causal com escala μP (1 / head_dim)
    attn_scale = np.float32(1.0 / float(head_dim))
    scores = np.matmul(q_rot, k_rep.transpose(0, 1, 3, 2)) * attn_scale
    causal_mask = np.triu(np.ones((seq_len, seq_len), dtype=bool), k=1)
    scores_masked = np.where(causal_mask[None, None, :, :], np.float32(-1e9), scores)
    scores_shift = scores_masked - np.max(scores_masked, axis=-1, keepdims=True)
    exp_s = np.exp(scores_shift, dtype=np.float32)
    probs = exp_s / np.sum(exp_s, axis=-1, keepdims=True, dtype=np.float32)

    attn_ctx = np.matmul(probs, v_rep)
    attn_flat = attn_ctx.transpose(0, 2, 1, 3).reshape(batch_size, seq_len, width)
    attn_out = attn_flat @ w_o_q
    x1 = x0 + attn_out

    # FFN SwiGLU-style (SiLU + QAT)
    x_ffn_in, inv_rms_ffn = _rmsnorm_forward(x1, params["ffn_norm_w"])
    h_pre = x_ffn_in @ w_1_q
    h_act, sig_h = _silu_forward(h_pre)
    ffn_out = h_act @ w_2_q
    x2 = x1 + ffn_out

    x_final, inv_rms_final = _rmsnorm_forward(x2, params["final_norm_w"])
    logits = x_final @ params["lm_head"]

    # Cross-entropy + z-loss em FP32
    max_l = np.max(logits, axis=-1, keepdims=True)
    shifted = logits - max_l
    exp_l = np.exp(shifted, dtype=np.float32)
    sum_exp = np.sum(exp_l, axis=-1, keepdims=True, dtype=np.float32)
    log_z = (max_l + np.log(sum_exp)).squeeze(-1)
    softmax_p = exp_l / sum_exp

    n_tokens = float(batch_size * seq_len)
    b_idx = np.arange(batch_size)[:, None]
    t_idx = np.arange(seq_len)[None, :]
    target_logits = logits[b_idx, t_idx, y_tokens]
    ce_loss = float(np.mean(log_z - target_logits, dtype=np.float64))
    z_loss = float(z_loss_coeff * np.mean(log_z * log_z, dtype=np.float64))
    total_loss = ce_loss + z_loss

    # Backward analítico
    dlogits = softmax_p.copy()
    dlogits[b_idx, t_idx, y_tokens] -= np.float32(1.0)
    dlogits = (
        dlogits + np.float32(2.0 * z_loss_coeff) * log_z[..., None] * softmax_p
    ) / np.float32(n_tokens)

    grads: dict[str, np.ndarray] = {}
    x_final_2d = x_final.reshape(-1, width)
    dlogits_2d = dlogits.reshape(-1, logits.shape[-1])
    grads["lm_head"] = (x_final_2d.T @ dlogits_2d).astype(np.float32)
    dx_final = dlogits @ params["lm_head"].T
    dx2, grads["final_norm_w"] = _rmsnorm_backward(
        dx_final, x2, params["final_norm_w"], inv_rms_final
    )

    dffn_out = dx2
    grads["w_2"] = (h_act.reshape(-1, h_act.shape[-1]).T @ dffn_out.reshape(-1, width)).astype(
        np.float32
    )
    dh_act = dffn_out @ w_2_q.T
    dh_pre = _silu_backward(dh_act, h_pre, sig_h)
    grads["w_1"] = (x_ffn_in.reshape(-1, width).T @ dh_pre.reshape(-1, dh_pre.shape[-1])).astype(
        np.float32
    )
    dx_ffn_in = dh_pre @ w_1_q.T
    dx1_from_ffn, grads["ffn_norm_w"] = _rmsnorm_backward(
        dx_ffn_in, x1, params["ffn_norm_w"], inv_rms_ffn
    )
    dx1 = dx2 + dx1_from_ffn

    dattn_out = dx1
    grads["w_o"] = (attn_flat.reshape(-1, width).T @ dattn_out.reshape(-1, width)).astype(
        np.float32
    )
    dattn_flat = dattn_out @ w_o_q.T
    dattn_ctx = dattn_flat.reshape(batch_size, seq_len, n_q, head_dim).transpose(0, 2, 1, 3)

    dprobs = np.matmul(dattn_ctx, v_rep.transpose(0, 1, 3, 2))
    dv_rep = np.matmul(probs.transpose(0, 1, 3, 2), dattn_ctx)

    dot = np.sum(dprobs * probs, axis=-1, keepdims=True, dtype=np.float32)
    dscores = probs * (dprobs - dot)
    dscores = np.where(causal_mask[None, None, :, :], np.float32(0.0), dscores)
    dscores_scaled = dscores * attn_scale

    dq_rot = np.matmul(dscores_scaled, k_rep)
    dk_rep = np.matmul(dscores_scaled.transpose(0, 1, 3, 2), q_rot)

    # Redução GQA
    dk_rot = dk_rep.reshape(batch_size, n_kv, group_size, seq_len, head_dim).sum(axis=2)
    dv_heads = dv_rep.reshape(batch_size, n_kv, group_size, seq_len, head_dim).sum(axis=2)

    # Backward RoPE (rotação inversa)
    dq_normed = _apply_rope(dq_rot, cos, sin, inverse=True)
    dk_normed = _apply_rope(dk_rot, cos, sin, inverse=True)

    # Backward QK-Norm
    dq_heads, grads["q_norm_w"] = _rmsnorm_backward(
        dq_normed, q_heads, params["q_norm_w"], inv_rms_q
    )
    dk_heads, grads["k_norm_w"] = _rmsnorm_backward(
        dk_normed, k_heads, params["k_norm_w"], inv_rms_k
    )

    dq_lin = dq_heads.transpose(0, 2, 1, 3).reshape(batch_size, seq_len, width)
    dk_lin = dk_heads.transpose(0, 2, 1, 3).reshape(batch_size, seq_len, n_kv * head_dim)
    dv_lin = dv_heads.transpose(0, 2, 1, 3).reshape(batch_size, seq_len, n_kv * head_dim)

    x_attn_2d = x_attn_in.reshape(-1, width)
    grads["w_q"] = (x_attn_2d.T @ dq_lin.reshape(-1, width)).astype(np.float32)
    grads["w_k"] = (x_attn_2d.T @ dk_lin.reshape(-1, n_kv * head_dim)).astype(np.float32)
    grads["w_v"] = (x_attn_2d.T @ dv_lin.reshape(-1, n_kv * head_dim)).astype(np.float32)

    dx_attn_in = dq_lin @ w_q_q.T + dk_lin @ w_k_q.T + dv_lin @ w_v_q.T
    dx0_from_attn, grads["attn_norm_w"] = _rmsnorm_backward(
        dx_attn_in, x0, params["attn_norm_w"], inv_rms_attn
    )
    dx0 = dx1 + dx0_from_attn

    d_embed = np.zeros_like(params["embed"], dtype=np.float32)
    np.add.at(d_embed, x_tokens, dx0)
    grads["embed"] = d_embed

    return total_loss, grads


def serialize_weights_deterministic(params: Mapping[str, np.ndarray]) -> bytes:
    """Serializa tensores de pesos em formato binário canônico little-endian determinístico.

    Normaliza `-0.0` para `+0.0` em IEEE-754 float32 antes da serialização (evitando
    divergência espúria de `weights_sha256` entre CPUs/arquiteturas) e falha fechado
    diante de qualquer valor `NaN` ou `±Inf`.
    """
    chunks: list[bytes] = [b"ARKHE_WEIGHTS_V1"]
    for name in sorted(params.keys()):
        arr = np.ascontiguousarray(params[name], dtype="<f4")
        if not np.all(np.isfinite(arr)):
            raise ModelArtifactManifestError(
                f"Tensor de pesos '{name}' contém valores não finitos (NaN/Inf); "
                "serialização bloqueada em modo fail-closed.",
                reason="numeric_non_finite_value",
            )
        arr = np.where(arr == np.float32(0.0), np.float32(0.0), arr).astype("<f4", copy=False)
        name_bytes = name.encode("utf-8")
        chunks.append(struct.pack("<I", len(name_bytes)))
        chunks.append(name_bytes)
        chunks.append(struct.pack("<I", arr.ndim))
        for dim in arr.shape:
            chunks.append(struct.pack("<Q", int(dim)))
        raw = arr.tobytes(order="C")
        chunks.append(struct.pack("<Q", len(raw)))
        chunks.append(raw)
    return b"".join(chunks)


def _export_qat_profile(
    params: Mapping[str, np.ndarray],
    *,
    scale_tier: str,
) -> tuple[QatProfileMetadata, dict[str, float]]:
    layer_scales: dict[str, float] = {}
    quantized_params = 0
    for name in sorted(_MUON_WEIGHT_NAMES):
        weight = params[name]
        _, scale = _fake_quant_ternary_absmean(weight)
        layer_scales[name] = round(scale, 9)
        quantized_params += int(weight.size)

    export_payload = {
        "absmean_scaling": True,
        "layer_scales": layer_scales,
        "pipeline_version": PRETRAINING_PIPELINE_VERSION,
        "quantization_levels": list(REQUIRED_QAT_TERNARY_LEVELS),
        "quantized_layer_count": len(layer_scales),
        "quantized_params": quantized_params,
        "scale_tier": scale_tier,
        "scheme": QAT_SCHEME_LABEL,
        "weight_bits": QAT_WEIGHT_BITS,
    }
    export_digest = sha256_jcs_canonical(export_payload)
    profile = QatProfileMetadata(
        scheme=QAT_SCHEME_LABEL,
        weight_bits=QAT_WEIGHT_BITS,
        quantization_levels=REQUIRED_QAT_TERNARY_LEVELS,
        absmean_scaling=True,
        quantized_layer_count=len(layer_scales),
        quantized_params=quantized_params,
        export_digest=export_digest,
    )
    return profile, layer_scales


def run_pretraining_tier(
    scale_tier: str | PretrainingScaleTier,
    *,
    model_id: str,
    model_version: str,
    dataset_manifest_blake3: str,
    shard_report_digest: str,
    tokenizer_digest: str,
    signing_private_key_hex: str,
    signer_id: str,
    mup_spec: MuPCoordinateCheckSpec | None = None,
    seed: int = DEFAULT_SEED,
    base_lr: float = 0.02,
    warmup_steps: int = 2,
    stable_steps: int = 4,
    decay_steps: int = 2,
    z_loss_coeff: float = 1e-4,
    expressivity_class: ExpressivityClass | str | None = ExpressivityClass.TC0,
    uses_external_tools: bool = False,
    uses_external_memory: bool = False,
    signed_at: int | None = None,
) -> PretrainingStageArtifact:
    """Executa um degrau reproduzível (`10M`, `100M` ou `1B`) e gera `ModelArtifactManifest` assinado."""
    tier_key = (
        scale_tier.value
        if isinstance(scale_tier, PretrainingScaleTier)
        else str(scale_tier).strip()
    )
    if tier_key not in SCALE_TIER_BLUEPRINTS:
        raise ModelArtifactManifestError(
            f"scale_tier desconhecido: {scale_tier!r}. Suportados: {list(CANONICAL_SCALE_LADDER)}.",
            reason="invalid_scale_tier",
        )
    blueprint = SCALE_TIER_BLUEPRINTS[tier_key]

    # Reutiliza o harness determinístico de coordinate check μP (`mup_coordinate_check.py`)
    resolved_mup = (
        mup_spec
        if mup_spec is not None
        else run_mup_coordinate_check(
            parameterization="mup",
            transfer_ladder_scales_m=REQUIRED_LOCAL_FIRST_TRANSFER_LADDER_M,
            hyperparams_exported=True,
            seed=seed,
        )
    )
    if resolved_mup.evidence_digest is None:
        raise ModelArtifactManifestError(
            "Coordinate check μP deve produzir evidence_digest SHA-256 verificado.",
            reason="missing_mup_coordinate_digest",
        )

    # Valida contrato arquitetural e de otimização (`pretraining_arch_contract.py`)
    arch_contract = validate_arch_optimizer_contract(
        PretrainingArchitectureOptimizerContract(
            architecture=ArchitectureSpec(
                scale_tier=blueprint.contract_scale_tier,
                architecture_family="dense_transformer",
                total_params=blueprint.target_total_params,
                active_params=blueprint.target_total_params,
                attention_type=REQUIRED_ATTENTION_TYPE,
                qk_norm=True,
                qat_or_bitllm_compatible=True,
                mup_enabled=True,
                router_z_loss_coeff=0.0,
                expressivity_class=expressivity_class,
                uses_external_tools=uses_external_tools,
                uses_external_memory=uses_external_memory,
            ),
            mup_coordinate_check=resolved_mup,
            optimizer_partition=OptimizerPartitionSpec(
                lr_schedule=REQUIRED_LR_SCHEDULE,
                warmup_steps=warmup_steps,
                stable_steps=stable_steps,
                decay_steps=decay_steps,
                muon_param_groups=MUON_PROXY_PARAM_GROUPS,
                adamw_param_groups=ADAMW_PROXY_PARAM_GROUPS,
            ),
            numeric_precision=NumericPrecisionSpec(
                compute_dtype=blueprint.compute_dtype,
                master_accumulator_dtype=REQUIRED_MASTER_ACCUMULATOR_DTYPE,
                z_loss_coeff=z_loss_coeff,
                fp8_scaling_strategy=(
                    "delayed_scaling" if blueprint.compute_dtype == "FP8" else None
                ),
                fp8_amax_history_len=16 if blueprint.compute_dtype == "FP8" else None,
                fp8_format="E4M3_FWD_E5M2_BWD" if blueprint.compute_dtype == "FP8" else None,
            ),
        ),
        require_measured_mup_evidence=True,
    )

    # Loop determinístico de pré-treino (GQA + QK-Norm + RoPE + QAT 1.58-bit + Muon/AdamW + WSD)
    proxy_vocab = 24
    x_tokens, y_tokens = _make_deterministic_tokens(
        vocab_size=proxy_vocab,
        batch_size=8,
        seq_len=6,
        seed=seed,
    )
    params = _init_stage_weights(blueprint, vocab_size=proxy_vocab, seed=seed)
    muon_buf = {name: np.zeros_like(params[name], dtype=np.float32) for name in _MUON_WEIGHT_NAMES}
    adam_m = {name: np.zeros_like(params[name], dtype=np.float32) for name in _ADAMW_WEIGHT_NAMES}
    adam_v = {name: np.zeros_like(params[name], dtype=np.float32) for name in _ADAMW_WEIGHT_NAMES}

    total_steps = warmup_steps + stable_steps + decay_steps
    base_width = SCALE_TIER_BLUEPRINTS[PretrainingScaleTier.TIER_10M.value].proxy_width
    width = blueprint.proxy_width
    muon_beta = np.float32(0.9)
    adam_beta1 = np.float32(0.9)
    adam_beta2 = np.float32(0.95)
    adam_eps = np.float32(1e-8)
    weight_decay = np.float32(1e-2)

    loss_history: list[float] = []
    for step in range(total_steps):
        loss_val, grads = _stage_forward_backward_qat(
            params,
            x_tokens,
            y_tokens,
            blueprint=blueprint,
            z_loss_coeff=z_loss_coeff,
        )
        if not math.isfinite(loss_val):
            raise ModelArtifactManifestError(
                f"Divergência numérica detectada no passo {step} da faixa {tier_key}.",
                reason="pretraining_numerical_divergence",
            )
        loss_history.append(round(loss_val, 8))

        mult = wsd_lr_multiplier(
            step,
            warmup_steps=warmup_steps,
            stable_steps=stable_steps,
            decay_steps=decay_steps,
        )
        step_lr = base_lr * mult

        # Muon em matrizes 2D ocultas com Newton-Schulz e escala μP
        for name in sorted(_MUON_WEIGHT_NAMES):
            g = grads[name]
            buf = muon_buf[name]
            buf = muon_beta * buf + g
            muon_buf[name] = buf
            ortho = newton_schulz_orthogonalize(g + muon_beta * buf, steps=3)
            fan_in, fan_out = params[name].shape
            eff_lr = np.float32(step_lr * math.sqrt(float(fan_out) / float(fan_in)))
            params[name] = (
                params[name] * (np.float32(1.0) - eff_lr * weight_decay) - eff_lr * ortho
            ).astype(np.float32, copy=False)

        # AdamW em embeddings, lm_head e normas 1D
        t = step + 1
        bc1 = np.float32(1.0 - float(adam_beta1) ** t)
        bc2 = np.float32(1.0 - float(adam_beta2) ** t)
        for name in sorted(_ADAMW_WEIGHT_NAMES):
            g = grads[name]
            m = adam_beta1 * adam_m[name] + (np.float32(1.0) - adam_beta1) * g
            v = adam_beta2 * adam_v[name] + (np.float32(1.0) - adam_beta2) * (g * g)
            adam_m[name] = m
            adam_v[name] = v
            update = (m / bc1) / (np.sqrt(v / bc2) + adam_eps)
            param_lr = (
                step_lr * (float(base_width) / float(width)) if name == "lm_head" else step_lr
            )
            lr32 = np.float32(param_lr)
            wd_factor = np.float32(0.0) if "norm" in name else weight_decay
            params[name] = (
                params[name] * (np.float32(1.0) - lr32 * wd_factor) - lr32 * update
            ).astype(np.float32, copy=False)

    final_loss, _ = _stage_forward_backward_qat(
        params,
        x_tokens,
        y_tokens,
        blueprint=blueprint,
        z_loss_coeff=z_loss_coeff,
    )
    loss_history.append(round(final_loss, 8))

    weights_bytes = serialize_weights_deterministic(params)
    weights_sha256 = compute_weights_sha256(weights_bytes)
    qat_profile, qat_scales = _export_qat_profile(params, scale_tier=tier_key)

    arch_meta = PretrainingArchitectureMetadata(
        attention_type=REQUIRED_ATTENTION_TYPE,
        qk_norm=True,
        rope_enabled=True,
        rope_theta=blueprint.rope_theta,
        d_model=blueprint.d_model,
        n_layers=blueprint.n_layers,
        n_heads=blueprint.n_heads,
        n_kv_heads=blueprint.n_kv_heads,
        ffn_hidden_dim=blueprint.ffn_hidden_dim,
        vocab_size=blueprint.vocab_size,
        max_seq_len=blueprint.max_seq_len,
        total_params=blueprint.target_total_params,
        active_params=blueprint.target_total_params,
        mup_enabled=True,
        expressivity_class=arch_contract.architecture.expressivity_class,
        uses_external_tools=uses_external_tools,
        uses_external_memory=uses_external_memory,
    )

    unsigned_manifest = ModelArtifactManifest(
        model_id=model_id,
        model_version=model_version,
        scale_tier=tier_key,
        architecture=arch_meta,
        qat_profile=qat_profile,
        weights_sha256=weights_sha256,
        dataset_manifest_blake3=dataset_manifest_blake3,
        mup_coordinate_digest=resolved_mup.evidence_digest,
        shard_report_digest=shard_report_digest,
        arch_contract_digest=arch_contract.contract_digest(),
        tokenizer_digest=tokenizer_digest,
        seed=seed,
        expressivity_class=arch_contract.architecture.expressivity_class,
    )
    signed_manifest = sign_model_artifact_manifest(
        unsigned_manifest,
        private_key_hex=signing_private_key_hex,
        signer_id=signer_id,
        signed_at=signed_at,
    )

    return PretrainingStageArtifact(
        scale_tier=tier_key,
        manifest=signed_manifest,
        arch_contract=arch_contract,
        mup_spec=resolved_mup,
        weights_bytes=weights_bytes,
        weights_sha256=weights_sha256,
        initial_loss=loss_history[0],
        final_loss=loss_history[-1],
        loss_history=tuple(loss_history),
        qat_layer_scales=qat_scales,
    )


def run_pretraining_ladder_10m_to_1b(
    *,
    model_id_prefix: str,
    model_version: str,
    dataset_manifest_blake3: str,
    shard_report_digest: str,
    tokenizer_digest: str,
    signing_private_key_hex: str,
    signer_id: str,
    seed: int = DEFAULT_SEED,
    scale_tiers: Sequence[str] = CANONICAL_SCALE_LADDER,
    expressivity_class: ExpressivityClass | str | None = ExpressivityClass.TC0,
    signed_at: int | None = None,
) -> PretrainingLadderResult:
    """Executa a escada reproduzível completa `10M → 100M → 1B` com `ModelArtifactManifest` assinado."""
    tiers = tuple(str(t).strip() for t in scale_tiers)
    if tiers != CANONICAL_SCALE_LADDER:
        raise ModelArtifactManifestError(
            f"Escada de pré-treino deve seguir a progressão canônica {CANONICAL_SCALE_LADDER}; "
            f"recebido {tiers!r}.",
            reason="invalid_pretraining_scale_ladder",
        )
    if not isinstance(model_id_prefix, str) or not model_id_prefix.strip():
        raise ModelArtifactManifestError(
            "model_id_prefix deve ser string não vazia.",
            reason="invalid_model_id_prefix",
        )
    clean_prefix = model_id_prefix.strip()

    shared_mup_spec = run_mup_coordinate_check(
        parameterization="mup",
        transfer_ladder_scales_m=REQUIRED_LOCAL_FIRST_TRANSFER_LADDER_M,
        hyperparams_exported=True,
        seed=seed,
    )

    stages: list[PretrainingStageArtifact] = []
    for tier in tiers:
        tier_slug = tier.lower()
        stage = run_pretraining_tier(
            tier,
            model_id=f"{clean_prefix}-{tier_slug}",
            model_version=f"{model_version}-{tier_slug}",
            dataset_manifest_blake3=dataset_manifest_blake3,
            shard_report_digest=shard_report_digest,
            tokenizer_digest=tokenizer_digest,
            signing_private_key_hex=signing_private_key_hex,
            signer_id=signer_id,
            mup_spec=shared_mup_spec,
            seed=seed,
            expressivity_class=expressivity_class,
            signed_at=signed_at,
        )
        stages.append(stage)

    return PretrainingLadderResult(
        stages=tuple(stages),
        mup_spec=shared_mup_spec,
        seed=seed,
    )


class PretrainingModelRegistry:
    """Implementação fail-closed (`INV-ARKHE-09`) do ciclo `pin / promote / resolve` do `ModelRegistry`.

    Garantias invariantes:
    - `pin` exige `ModelArtifactManifest` assinado por chave confiável no `EvaluatorKeyRegistry`
      e verificação íntegra de `weights_sha256` (append-only por `model_id`).
    - `promote` falha fechado sem `pin` prévio, sem assinatura válida/não revogada, com
      `weights_sha256` adulterado, quando `promotion_bundle.shard_report_digest` divergir de
      `pinned_manifest.shard_report_digest` (`shard_report_digest_manifest_mismatch`), quando
      `promotion_bundle.mup_evidence_digest` divergir de `pinned_manifest.mup_coordinate_digest`
      (`mup_evidence_digest_manifest_mismatch`), quando `pinned_manifest.tokenizer_digest` divergir
      de `f1_manifest.pretraining_data_contract.tokenizer.frozen_sha256`
      (`tokenizer_digest_manifest_mismatch`) ou quando o `PretrainingPromotionGate` rejeitar
      o bundle.
    - `resolve` rejeita aliases mutáveis (`latest`, `main`, etc.) e retorna exclusivamente um
      modelo pinado, promovido e com assinatura + `weights_sha256` verificados.
    """

    def __init__(
        self,
        *,
        key_registry: EvaluatorKeyRegistry,
        promotion_gate: PretrainingPromotionGate | None = None,
        require_weights_bytes_on_pin: bool = True,
        require_model_passport: bool = False,
    ) -> None:
        if not isinstance(key_registry, EvaluatorKeyRegistry):
            raise ModelRegistryLifecycleError(
                "PretrainingModelRegistry exige EvaluatorKeyRegistry válido.",
                reason="invalid_key_registry",
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        self._key_registry = key_registry
        self._promotion_gate = (
            promotion_gate
            if promotion_gate is not None
            else PretrainingPromotionGate(min_external_replications=1)
        )
        self._require_weights_bytes_on_pin = bool(require_weights_bytes_on_pin)
        self._require_model_passport = bool(require_model_passport)
        self._manifests: dict[str, ModelArtifactManifest] = {}
        self._pins: dict[str, ModelPinRecord] = {}
        self._weights: dict[str, bytes] = {}
        self._open_weight_bundles: dict[str, Any] = {}
        self._passports: dict[str, ModelPassport] = {}
        self._growth_certificates: dict[str, GrowthCertificate] = {}
        self._transformation_contracts: dict[str, TransformationContract] = {}
        self._promotions: dict[str, ModelPromotionRecord] = {}
        self._negative_benchmark_reports: dict[str, NegativeBenchmarkReport] = {}
        self._active_model_id: str | None = None
        self._adapter_artifacts: dict[str, FineTuningAdapterArtifact] = {}
        self._adapter_weights: dict[str, bytes] = {}
        self._adapter_promotions: dict[str, FineTunedAdapterPromotionRecord] = {}

    @property
    def active_model_id(self) -> str | None:
        """Retorna o `model_id` atualmente promovido (ou `None` se nenhum modelo foi promovido)."""
        return self._active_model_id

    def get_model_passport(self, model_id: str) -> ModelPassport | None:
        """Retorna o `ModelPassport` verificado e associado a `model_id`, se existir."""
        if not isinstance(model_id, str) or not model_id.strip():
            return None
        return self._passports.get(model_id.strip())

    def get_growth_certificate(self, model_id: str) -> GrowthCertificate | None:
        """Retorna o `GrowthCertificate` verificado e associado a `model_id`, se existir."""
        if not isinstance(model_id, str) or not model_id.strip():
            return None
        return self._growth_certificates.get(model_id.strip())

    def get_transformation_contract(self, model_id: str) -> TransformationContract | None:
        """Retorna o `TransformationContract` verificado e associado a `model_id`, se existir."""
        if not isinstance(model_id, str) or not model_id.strip():
            return None
        return self._transformation_contracts.get(model_id.strip())

    def get_negative_benchmark_report(self, model_id: str) -> NegativeBenchmarkReport | None:
        """Retorna o `NegativeBenchmarkReport` persistido para `model_id` após promoção L2."""
        if not isinstance(model_id, str) or not model_id.strip():
            return None
        return self._negative_benchmark_reports.get(model_id.strip())

    def _validate_expressivity_and_negative_benchmark(
        self,
        *,
        manifest: ModelArtifactManifest,
        negative_benchmark_report: NegativeBenchmarkReport | None,
    ) -> PermutationCompositionGateResult:
        """Valida incondicionalmente ARCH-G1 (`expressivity_class`) e ARCH-G2 (composição de permutação + benchmark negativo)."""
        try:
            gate_result = evaluate_permutation_composition_gate(
                manifest.expressivity_class,
                negative_benchmark_report,
            )
        except ModelArtifactManifestError as exc:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: promoção L2 bloqueada na auditoria de expressividade (ARCH-G1..G2) — {exc}",
                reason=exc.reason,
                invariant=MODEL_ARTIFACT_INVARIANT,
            ) from exc

        if not gate_result.allowed_for_promotion:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: promoção L2 bloqueada pelo gate de composição de permutação "
                f"({gate_result.classification.value}): classe {gate_result.expressivity_class.value} "
                f"não sustenta reivindicação de composição de permutação sem estado explícito "
                f"(reason={gate_result.reason}).",
                reason=gate_result.reason,
                reasons=(gate_result.reason, gate_result.classification.value),
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        return gate_result

    def pin(
        self,
        manifest: ModelArtifactManifest,
        *,
        actor_id: str,
        weights_bytes: bytes | None = None,
        model_passport: ModelPassport | Mapping[str, Any] | None = None,
        now: int | None = None,
    ) -> ModelPinRecord:
        """Fixa em modo fail-closed um `ModelArtifactManifest` assinado no registro."""
        if not isinstance(actor_id, str) or not actor_id.strip():
            raise ModelRegistryLifecycleError(
                "actor_id obrigatório para pinagem no ModelRegistry.",
                reason="invalid_actor_id",
            )
        if not isinstance(manifest, ModelArtifactManifest):
            raise ModelRegistryLifecycleError(
                "pin exige instância válida de ModelArtifactManifest.",
                reason="invalid_model_artifact_manifest",
            )
        if (
            self._require_weights_bytes_on_pin or manifest.open_weight_bundle is not None
        ) and weights_bytes is None:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: pin exige weights_bytes para verificação criptográfica de weights_sha256.",
                reason="missing_weights_bytes",
            )

        try:
            manifest_digest = verify_model_artifact_manifest(
                manifest,
                key_registry=self._key_registry,
                weights_bytes=weights_bytes,
                require_signature=True,
            )
            if manifest.open_weight_bundle is not None:
                manifest.open_weight_bundle.verify_weights_bytes(weights_bytes or b"")
            pinned_expressivity = validate_expressivity_class_arch_g1(
                expressivity_class=manifest.architecture.expressivity_class,
                architecture_family=manifest.architecture.architecture_family,
                uses_external_tools=manifest.architecture.uses_external_tools,
                uses_external_memory=manifest.architecture.uses_external_memory,
                uses_explicit_state_scratchpad=manifest.architecture.uses_explicit_state_scratchpad,
                external_capabilities=manifest.architecture.external_capabilities,
            )
            manifest.architecture.arch_g1_digest()
        except (ModelArtifactManifestError, PretrainingArchContractError) as exc:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: pin bloqueado — {exc}",
                reason=exc.reason,
            ) from exc

        if pinned_expressivity is ExpressivityClass.OUT_OF_CLASS:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: pin bloqueado em modo fail-closed (ARCH-G1) — "
                "modelo classificado como OUT_OF_CLASS não pode ser pinado para promoção.",
                reason=REASON_ARCH_G1_OUT_OF_CLASS_REJECTED,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )

        clean_model_id = manifest.model_id.strip()
        if clean_model_id in self._pins:
            raise ModelRegistryLifecycleError(
                f"Modelo '{clean_model_id}' já está pinado no ModelRegistry (append-only).",
                reason="model_already_pinned",
            )

        resolved_iface = (
            manifest.allowed_interface.value
            if isinstance(manifest.allowed_interface, AgencyThreshold)
            else (
                manifest.allowed_interface.strip().upper()
                if isinstance(manifest.allowed_interface, str)
                else (
                    AgencyThreshold.ADVISORY_ONLY.value
                    if manifest.is_open_weight
                    else AgencyThreshold.GATED_EXECUTION.value
                )
            )
        )
        if manifest.is_open_weight:
            if manifest.provenance is None:
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09: modelo open-weight exige bloco de provenance assinado.",
                    reason="missing_provenance",
                )
            if resolved_iface != AgencyThreshold.ADVISORY_ONLY.value:
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09: modelos open-weight são travados exclusivamente em ADVISORY_ONLY.",
                    reason=REASON_OPEN_WEIGHT_REQUIRES_ADVISORY_ONLY,
                )

        validated_passport: ModelPassport | None = None
        if model_passport is not None:
            try:
                validated_passport = validate_model_passport(model_passport)
                verify_passport_against_manifest(validated_passport, manifest)
            except ModelPassportValidationError as exc:
                raise ModelRegistryLifecycleError(
                    f"INV-ARKHE-09 (P8): pin bloqueado na validação do ModelPassport — {exc}",
                    reason=exc.reason,
                    reasons=exc.reasons,
                    invariant=exc.invariant,
                ) from exc

        effective_now = int(time.time()) if now is None else int(now)
        pin_record = ModelPinRecord(
            model_id=clean_model_id,
            model_version=manifest.model_version.strip(),
            scale_tier=str(manifest.scale_tier).strip(),
            weights_sha256=manifest.weights_sha256.strip().lower(),
            manifest_digest=manifest_digest,
            pinned_at=effective_now,
            pinned_by=actor_id.strip(),
            is_open_weight=bool(manifest.is_open_weight),
            allowed_interface=resolved_iface,
        )
        self._manifests[clean_model_id] = manifest
        self._pins[clean_model_id] = pin_record
        if weights_bytes is not None:
            self._weights[clean_model_id] = bytes(weights_bytes)
        if manifest.open_weight_bundle is not None:
            self._open_weight_bundles[clean_model_id] = manifest.open_weight_bundle
        if validated_passport is not None:
            self._passports[clean_model_id] = validated_passport
        return pin_record

    def is_open_weight_advisory_only(self, model_id: str) -> bool:
        """Retorna True se o modelo pinado for open-weight ou travado em `ADVISORY_ONLY`."""
        pin_record = self._pins.get(model_id.strip())
        if pin_record is None:
            return False
        return bool(
            pin_record.is_open_weight
            or pin_record.allowed_interface == AgencyThreshold.ADVISORY_ONLY.value
        )

    def get_open_weight_bundle(self, model_id: str) -> Any | None:
        """Retorna o `OpenWeightBundleSpec` pinado para `model_id`, se existir."""
        return self._open_weight_bundles.get(str(model_id).strip())

    def verify_open_weight_load(self, model_id: str, weights_bytes: bytes) -> Any:
        """Verifica em modo fail-closed os bytes dos pesos antes do carregamento open-weight."""
        clean_model_id = str(model_id).strip()
        bundle = self._open_weight_bundles.get(clean_model_id)
        if bundle is None:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: modelo '{clean_model_id}' não possui OpenWeightBundleSpec pinado.",
                reason="invalid_open_weight_bundle",
            )
        try:
            bundle.verify_weights_bytes(weights_bytes)
        except ModelArtifactManifestError as exc:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: carregamento open-weight bloqueado — {exc}",
                reason=exc.reason,
            ) from exc
        return bundle

    def _validate_aaca_promotion_prerequisites(
        self,
        *,
        algorithm_card: AlgorithmCardV1 | None,
        gate_evidence_bundle: GateEvidenceBundle | None,
        bundle_algorithm_card_digest: str | None,
        bundle_algorithm_id: str | None,
        bundle_derived_epistemic_state: str | None,
        bundle_epistemic_derivation_digest: str | None,
        now: int,
    ) -> tuple[str, str, str, str]:
        """Valida incondicionalmente `AlgorithmCardV1` (A19–A22 / F6 / A-G8) e `derive_epistemic_state()` (Seam S4)."""
        if algorithm_card is None or not isinstance(algorithm_card, AlgorithmCardV1):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: promoção exige AlgorithmCardV1 válido (A19–A22, família F6, gate A-G8).",
                reason=REASON_MISSING_ALGORITHM_CARD_V1,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )

        raw_algo_id = (
            algorithm_card.algorithm_id.strip().upper()
            if isinstance(algorithm_card.algorithm_id, str)
            else ""
        )
        if raw_algo_id not in ALLOWED_NEURAL_PROMOTION_ALGORITHM_IDS:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: algorithm_id '{raw_algo_id}' inválido para promoção neural "
                f"(permitido exclusivamente {sorted(ALLOWED_NEURAL_PROMOTION_ALGORITHM_IDS)}).",
                reason=REASON_INVALID_NEURAL_ALGORITHM_ID,
                invariant="AACA-I1",
            )

        try:
            validate_algorithm_card(
                algorithm_card,
                expected_family=AlgorithmFamily.F6,
                expected_gate=AdmissionGateId.A_G8,
            )
            card_epistemic = algorithm_card.derived_epistemic_state()
            verified_card_digest = algorithm_card.canonical_digest()
        except AlgorithmCardError as exc:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: AlgorithmCardV1 rejeitado em modo fail-closed — {exc}",
                reason=exc.reason,
                invariant=exc.invariant or "AACA-I9",
            ) from exc

        if card_epistemic is EpistemicState.UNVERIFIED:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: AlgorithmCardV1 em estado epistêmico UNVERIFIED; "
                "promoção exige artefatos verificados.",
                reason=REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE,
                invariant="AACA-I9",
            )

        norm_bundle_card_digest = _normalize_digest_hex(bundle_algorithm_card_digest)
        if norm_bundle_card_digest is None:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: promotion_bundle omite algorithm_card_digest SHA-256 canônico.",
                reason=REASON_MISSING_ALGORITHM_CARD_V1,
                invariant="AACA-I1",
            )
        if not hmac.compare_digest(norm_bundle_card_digest, verified_card_digest):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: algorithm_card_digest do bundle diverge do AlgorithmCardV1 verificado.",
                reason=REASON_ALGORITHM_CARD_DIGEST_MISMATCH,
                invariant="AACA-I1",
            )

        clean_bundle_algo = (
            bundle_algorithm_id.strip().upper() if isinstance(bundle_algorithm_id, str) else ""
        )
        if clean_bundle_algo != raw_algo_id:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: algorithm_id do bundle ({clean_bundle_algo!r}) diverge do "
                f"AlgorithmCardV1 ({raw_algo_id!r}).",
                reason=REASON_INVALID_NEURAL_ALGORITHM_ID,
                invariant="AACA-I1",
            )

        if gate_evidence_bundle is None or not isinstance(gate_evidence_bundle, GateEvidenceBundle):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: promoção exige GateEvidenceBundle para derivar epistemic_state "
                "via derive_epistemic_state() (Seam S4 / AACA-I9).",
                reason=REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE,
                invariant="AACA-I9",
            )

        if gate_evidence_bundle.algorithm_id.strip().upper() != raw_algo_id:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: algorithm_id de GateEvidenceBundle diverge do AlgorithmCardV1.",
                reason=REASON_INVALID_NEURAL_ALGORITHM_ID,
                invariant="AACA-I9",
            )

        try:
            derivation = derive_epistemic_state(
                gate_evidence_bundle,
                key_registry=self._key_registry,
                now=now,
                required_gates=(AacaGateId.A_G8,),
            )
        except AacaGateError as exc:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: falha na derivação de epistemic_state (Seam S4) — {exc}",
                reason=REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE,
                reasons=(REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE, exc.reason),
                invariant="AACA-I9",
            ) from exc

        derived_state_value = derivation.epistemic_state.value
        if (
            derivation.ignored_self_declared_state is not None
            or REASON_REJECTED_UNLABELED_CLAIM in derivation.reasons
            or derivation.transitively_invalidated
            or derivation.epistemic_state is AacaEpistemicState.HYPOTHESIS
            or derived_state_value not in ALLOWED_PROMOTION_DERIVED_EPISTEMIC_STATES
        ):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: epistemic_state não verificado, HYPOTHESIS ou auto-declarado em "
                f"payload bruto (derivado={derived_state_value}, "
                f"auto_declarado={derivation.ignored_self_declared_state!r}).",
                reason=REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE,
                reasons=(
                    REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE,
                    *derivation.reasons,
                ),
                invariant="AACA-I9",
            )

        clean_bundle_state = (
            bundle_derived_epistemic_state.strip().upper()
            if isinstance(bundle_derived_epistemic_state, str)
            else ""
        )
        norm_bundle_deriv_digest = _normalize_digest_hex(bundle_epistemic_derivation_digest)
        if (
            clean_bundle_state != derived_state_value
            or norm_bundle_deriv_digest is None
            or not hmac.compare_digest(norm_bundle_deriv_digest, derivation.derivation_digest)
        ):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: derived_epistemic_state ou epistemic_derivation_digest do bundle "
                "diverge da derivação verificada via derive_epistemic_state() (Seam S4).",
                reason=REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE,
                invariant="AACA-I9",
            )

        return (
            verified_card_digest,
            raw_algo_id,
            derived_state_value,
            derivation.derivation_digest,
        )

    def _validate_generalization_gates_for_promotion(
        self,
        *,
        promotion_bundle: PretrainingPromotionBundle | FineTuningPromotionBundle,
        f1_manifest: ExperimentManifest | FineTuningDatasetManifestF1 | None,
        generalization_gate_report: GeneralizationGateReport | None,
        f2_verdict: Any | None,
        claim_registry: ClaimRegistry | None,
    ) -> tuple[str, GeneralizationGateReport | None]:
        """Valida em modo fail-closed GEN-G1..G3 (GeneralizationHypothesis, grokking e ClaimRegistry OOD)."""
        expected_hyp_digest: str | None = None
        if f1_manifest is not None:
            if not isinstance(f1_manifest, (ExperimentManifest, FineTuningDatasetManifestF1)):
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09: f1_manifest deve ser instância válida de ExperimentManifest "
                    "ou FineTuningDatasetManifestF1.",
                    reason="invalid_f1_manifest",
                    invariant=MODEL_ARTIFACT_INVARIANT,
                )
            if f1_manifest.generalization_hypothesis is None:
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09 (GEN-G1): promote exige GeneralizationHypothesis pré-registrada "
                    "no manifesto F1.",
                    reason=REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION,
                    invariant=MODEL_ARTIFACT_INVARIANT,
                )
            try:
                f1_manifest.generalization_hypothesis.validate()
                expected_hyp_digest = f1_manifest.generalization_hypothesis.canonical_digest()
            except (GeneralizationGateError, ExperimentContractError) as exc:
                raise ModelRegistryLifecycleError(
                    f"INV-ARKHE-09 (GEN-G1): GeneralizationHypothesis inválida — {exc}",
                    reason=exc.reason or REASON_GENERALIZATION_GATE_REJECTED,
                    invariant=MODEL_ARTIFACT_INVARIANT,
                ) from exc

        bundle_hyp_digest = _normalize_digest_hex(promotion_bundle.generalization_hypothesis_digest)
        if bundle_hyp_digest is None:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09 (GEN-G1): PretrainingPromotionBundle exige "
                "generalization_hypothesis_digest SHA-256 não-nulo.",
                reason=REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        if expected_hyp_digest is not None and not hmac.compare_digest(
            bundle_hyp_digest, expected_hyp_digest
        ):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09 (GEN-G1): generalization_hypothesis_digest do bundle diverge do "
                "digest canônico de f1_manifest.generalization_hypothesis.",
                reason=REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )

        verdict_report = getattr(f2_verdict, "generalization_gate_report", None)
        if (
            generalization_gate_report is not None
            and verdict_report is not None
            and generalization_gate_report != verdict_report
        ):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09 (GEN-G1..G3): GeneralizationGateReport conflitante entre argumento "
                "direto e f2_verdict.",
                reason=REASON_GENERALIZATION_GATE_REJECTED,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        effective_report = (
            generalization_gate_report if generalization_gate_report is not None else verdict_report
        )

        if effective_report is not None:
            if not isinstance(effective_report, GeneralizationGateReport):
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09 (GEN-G1..G3): generalization_gate_report deve ser instância "
                    "válida de GeneralizationGateReport.",
                    reason=REASON_GENERALIZATION_GATE_REJECTED,
                    invariant=MODEL_ARTIFACT_INVARIANT,
                )
            if (
                not effective_report.gen_g1_hypothesis_preregistered
                or effective_report.hypothesis_digest is None
            ):
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09 (GEN-G1): GeneralizationGateReport indica ausência de hipótese "
                    "pré-registrada.",
                    reason=REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION,
                    reasons=tuple(
                        dict.fromkeys(
                            (
                                REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION,
                                *effective_report.reasons,
                            )
                        )
                    ),
                    invariant=MODEL_ARTIFACT_INVARIANT,
                )
            report_hyp_digest = _normalize_digest_hex(effective_report.hypothesis_digest)
            if report_hyp_digest is None:
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09 (GEN-G1): hypothesis_digest inválido no GeneralizationGateReport.",
                    reason=REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION,
                    invariant=MODEL_ARTIFACT_INVARIANT,
                )
            if not hmac.compare_digest(report_hyp_digest, bundle_hyp_digest) or (
                expected_hyp_digest is not None
                and not hmac.compare_digest(report_hyp_digest, expected_hyp_digest)
            ):
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09 (GEN-G1): hypothesis_digest do GeneralizationGateReport diverge "
                    "da hipótese vinculada à promoção.",
                    reason=REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH,
                    invariant=MODEL_ARTIFACT_INVARIANT,
                )
            if (
                not effective_report.promotion_allowed
                or not effective_report.gen_g2_grokking_verified
                or not effective_report.gen_g3_ood_evidence_compliant
            ):
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09 (GEN-G1..G3): GeneralizationGateReport reprovou a promoção: "
                    + ", ".join(effective_report.reasons or ("generalization_gate_failed",)),
                    reason=REASON_GENERALIZATION_GATE_REJECTED,
                    reasons=tuple(
                        dict.fromkeys(
                            (REASON_GENERALIZATION_GATE_REJECTED, *effective_report.reasons)
                        )
                    ),
                    invariant=MODEL_ARTIFACT_INVARIANT,
                )

        if promotion_bundle.generalization_gate_passed is not True:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09 (GEN-G1..G3): PretrainingPromotionBundle exige "
                "generalization_gate_passed=True.",
                reason=REASON_GENERALIZATION_GATE_REJECTED,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )

        if claim_registry is not None:
            if not isinstance(claim_registry, ClaimRegistry):
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09 (GEN-G3): claim_registry deve ser instância válida de ClaimRegistry.",
                    reason=REASON_GENERALIZATION_GATE_REJECTED,
                    invariant=MODEL_ARTIFACT_INVARIANT,
                )
            manifest_experiment_id = (
                f1_manifest.experiment_id
                if isinstance(f1_manifest, ExperimentManifest)
                else (
                    f1_manifest.dataset_id
                    if isinstance(f1_manifest, FineTuningDatasetManifestF1)
                    else None
                )
            )
            has_ood_failure = (
                claim_registry.has_ood_failure_evidence(
                    manifest_experiment_id,
                    hypothesis_digest=bundle_hyp_digest,
                )
                if manifest_experiment_id is not None
                else any(
                    item.hypothesis_digest.strip().lower() == bundle_hyp_digest
                    for item in claim_registry.all_items()
                )
            )
            if has_ood_failure:
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09 (GEN-G3): ClaimRegistry contém OodFailureEvidenceItem ativo "
                    "para a hipótese/experimento; promoção bloqueada fail-closed.",
                    reason=REASON_GENERALIZATION_GATE_REJECTED,
                    reasons=(REASON_GENERALIZATION_GATE_REJECTED, "ood_failure_blocks_promotion"),
                    invariant=MODEL_ARTIFACT_INVARIANT,
                )

        return bundle_hyp_digest, effective_report

    def _validate_gpai_data_provenance_for_promotion(
        self,
        *,
        promotion_bundle: PretrainingPromotionBundle | FineTuningPromotionBundle,
        f1_manifest: ExperimentManifest | FineTuningDatasetManifestF1 | None,
    ) -> tuple[str, str]:
        """Valida incondicionalmente em modo fail-closed DATA-G1..G3 (`TrainingDataProvenanceRecord` e `VersionedDataCard`).

        Exige `training_data_provenance_digest` e `versioned_data_card_digest` SHA-256
        não-nulos tanto para `PretrainingPromotionBundle` quanto para
        `FineTuningPromotionBundle`, independentemente da presença de `f1_manifest`.
        """
        expected_prov_digest: str | None = None
        expected_card_digest: str | None = None
        if f1_manifest is not None:
            if not isinstance(f1_manifest, (ExperimentManifest, FineTuningDatasetManifestF1)):
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09 (DATA-G1..G3): f1_manifest deve ser instância válida de "
                    "ExperimentManifest ou FineTuningDatasetManifestF1.",
                    reason="invalid_f1_manifest",
                    invariant=MODEL_ARTIFACT_INVARIANT,
                )
            if isinstance(f1_manifest, ExperimentManifest):
                effective_provenance = (
                    f1_manifest.training_data_provenance
                    if f1_manifest.training_data_provenance
                    else (
                        f1_manifest.pretraining_data_contract.training_data_provenance
                        if f1_manifest.pretraining_data_contract is not None
                        else ()
                    )
                )
                effective_data_card = (
                    f1_manifest.versioned_data_card
                    if f1_manifest.versioned_data_card is not None
                    else (
                        f1_manifest.pretraining_data_contract.data_card
                        if f1_manifest.pretraining_data_contract is not None
                        else None
                    )
                )
            else:
                effective_provenance = f1_manifest.training_data_provenance
                effective_data_card = f1_manifest.versioned_data_card
            try:
                gpai_summary = validate_gpai_training_data_provenance(
                    effective_provenance,
                    effective_data_card,
                )
            except ExperimentContractError as exc:
                mapped_reason = exc.reason or REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION
                if exc.reason == "missing_training_data_provenance":
                    mapped_reason = REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION
                elif exc.reason == "missing_versioned_data_card":
                    mapped_reason = REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION
                reasons = tuple(
                    dict.fromkeys((mapped_reason, exc.reason) if exc.reason else (mapped_reason,))
                )
                raise ModelRegistryLifecycleError(
                    f"INV-ARKHE-09 (DATA-G1..G3): proveniência GPAI / VersionedDataCard inválida — {exc}",
                    reason=mapped_reason,
                    reasons=reasons,
                    invariant=MODEL_ARTIFACT_INVARIANT,
                ) from exc
            expected_prov_digest = _normalize_digest_hex(
                gpai_summary["training_data_provenance_digest"]
            )
            expected_card_digest = _normalize_digest_hex(gpai_summary["data_card_digest"])

        bundle_prov_digest = _normalize_digest_hex(promotion_bundle.training_data_provenance_digest)
        bundle_card_digest = _normalize_digest_hex(promotion_bundle.versioned_data_card_digest)

        if bundle_prov_digest is None:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09 (DATA-G1/G2): bundle de promoção exige "
                "training_data_provenance_digest SHA-256 não-nulo.",
                reason=REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        if expected_prov_digest is not None and not hmac.compare_digest(
            bundle_prov_digest, expected_prov_digest
        ):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09 (DATA-G1/G2): training_data_provenance_digest do bundle diverge do "
                "digest canônico de f1_manifest.training_data_provenance.",
                reason=REASON_TRAINING_DATA_PROVENANCE_DIGEST_MISMATCH,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )

        if bundle_card_digest is None:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09 (DATA-G3): bundle de promoção exige "
                "versioned_data_card_digest SHA-256 não-nulo.",
                reason=REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        if expected_card_digest is not None and not hmac.compare_digest(
            bundle_card_digest, expected_card_digest
        ):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09 (DATA-G3): versioned_data_card_digest do bundle diverge do "
                "digest canônico de f1_manifest.versioned_data_card.",
                reason=REASON_VERSIONED_DATA_CARD_DIGEST_MISMATCH,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )

        return bundle_prov_digest, bundle_card_digest

    def promote(
        self,
        model_id: str,
        *,
        promotion_bundle: PretrainingPromotionBundle | FineTuningPromotionBundle,
        actor_id: str,
        weights_bytes: bytes | None = None,
        expected_manifest: ModelArtifactManifest | None = None,
        f1_manifest: ExperimentManifest | None = None,
        aibom_document: AibomDocument | None = None,
        algorithm_card: AlgorithmCardV1 | None = None,
        gate_evidence_bundle: GateEvidenceBundle | None = None,
        permutation_composition_report: PermutationCompositionReport | None = None,
        negative_boundary_report: NegativeBoundaryBenchmarkReport | None = None,
        negative_benchmark_report: NegativeBenchmarkReport | None = None,
        generalization_gate_report: GeneralizationGateReport | None = None,
        claim_registry: ClaimRegistry | None = None,
        expected_dvc_manifest_sha256: str | None = None,
        min_ood_f6_score: float = DEFAULT_MIN_OOD_F6_SCORE,
        model_passport: ModelPassport | Mapping[str, Any] | None = None,
        baseline_vector_v: VectorV | None = None,
        vector_v_evaluator_id: str | None = None,
        vector_v_executor_id: str | None = None,
        vector_v_seeds_evaluated: int | None = None,
        vector_v_min_required_seeds: int = DEFAULT_MIN_EVALUATION_SEEDS,
        vector_v_completed_subsuites: Sequence[str] = (),
        vector_v_required_subsuites: Sequence[str] = (),
        vector_v_tolerances: VectorVTolerances = DEFAULT_VECTOR_V_TOLERANCES,
        vector_v_evaluation: VectorVEvaluationInput | None = None,
        growth_certificate: GrowthCertificate | Mapping[str, Any] | None = None,
        transformation_contract: TransformationContract | Mapping[str, Any] | None = None,
        gate_kwargs: Mapping[str, Any] | None = None,
        now: int | None = None,
    ) -> ModelPromotionRecord:
        """Promove modelo pinado exclusivamente após verificação de assinatura, hash, digests F1/μP e `PretrainingPromotionGate`.

        Antes de acionar o `PretrainingPromotionGate`, valida em tempo constante (`hmac.compare_digest`)
        o cruzamento dos digests do `PretrainingPromotionBundle` e do `f1_manifest` contra o
        `ModelArtifactManifest` pinado, rejeitando divergências com `ModelRegistryLifecycleError`
        (`INV-ARKHE-09`) e os reason codes canônicos `shard_report_digest_manifest_mismatch`,
        `mup_evidence_digest_manifest_mismatch` e `tokenizer_digest_manifest_mismatch`.
        """
        if not isinstance(actor_id, str) or not actor_id.strip():
            raise ModelRegistryLifecycleError(
                "actor_id obrigatório para promoção no ModelRegistry.",
                reason="invalid_actor_id",
            )
        if is_mutable_model_alias(model_id):
            raise ModelRegistryLifecycleError(
                f"Alias mutável proibido em promote: {model_id!r}.",
                reason="mutable_alias_forbidden",
            )
        clean_model_id = model_id.strip()
        if clean_model_id not in self._pins:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: modelo '{clean_model_id}' não está pinado; promote bloqueado.",
                reason="model_not_pinned",
            )

        pinned_manifest = self._manifests[clean_model_id]
        pin_record = self._pins[clean_model_id]

        if expected_manifest is not None:
            if not isinstance(expected_manifest, ModelArtifactManifest):
                raise ModelRegistryLifecycleError(
                    "expected_manifest deve ser instância válida de ModelArtifactManifest.",
                    reason="invalid_expected_manifest",
                )
            try:
                expected_digest = expected_manifest.compute_manifest_digest()
            except ModelArtifactManifestError as exc:
                raise ModelRegistryLifecycleError(
                    f"INV-ARKHE-09: expected_manifest inválido — {exc}",
                    reason=exc.reason,
                ) from exc
            if (
                expected_digest != pin_record.manifest_digest
                or expected_manifest.weights_sha256.strip().lower() != pin_record.weights_sha256
            ):
                raise ModelRegistryLifecycleError(
                    "expected_manifest diverge do manifesto pinado no ModelRegistry.",
                    reason="pinned_manifest_mismatch",
                )

        # Revalida assinatura contra o registro vivo (detecta revogação pós-pin) e integridade de pesos
        effective_weights = (
            weights_bytes if weights_bytes is not None else self._weights.get(clean_model_id)
        )
        if self._require_weights_bytes_on_pin and effective_weights is None:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: promote exige bytes de pesos íntegros para validar weights_sha256.",
                reason="missing_weights_bytes",
            )
        try:
            verify_model_artifact_manifest(
                pinned_manifest,
                key_registry=self._key_registry,
                expected_weights_sha256=pin_record.weights_sha256,
                weights_bytes=effective_weights,
                require_signature=True,
            )
        except ModelArtifactManifestError as exc:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: promote bloqueado na verificação do manifesto/pesos — {exc}",
                reason=exc.reason,
            ) from exc

        effective_promotion_bundle: PretrainingPromotionBundle
        if isinstance(promotion_bundle, FineTuningPromotionBundle):
            try:
                verify_finetuning_promotion_bundle(
                    promotion_bundle,
                    key_registry=self._key_registry,
                    expected_weights_sha256=pin_record.weights_sha256,
                    expected_f1_dataset_blake3=pinned_manifest.dataset_manifest_blake3,
                    expected_dvc_manifest_sha256=expected_dvc_manifest_sha256,
                    expected_tokenizer_digest=pinned_manifest.tokenizer_digest,
                    min_ood_f6_score=min_ood_f6_score,
                    require_signature=True,
                )
                effective_promotion_bundle = promotion_bundle.to_pretraining_promotion_bundle(
                    shard_report_digest=pinned_manifest.shard_report_digest,
                    mup_evidence_digest=pinned_manifest.mup_coordinate_digest,
                    expressivity_class=(
                        promotion_bundle.expressivity_class
                        if promotion_bundle.expressivity_class is not None
                        else pinned_manifest.architecture.expressivity_class
                    ),
                    architecture_family=pinned_manifest.architecture.architecture_family,
                    uses_external_tools=pinned_manifest.architecture.uses_external_tools,
                    uses_external_memory=pinned_manifest.architecture.uses_external_memory,
                    uses_explicit_state_scratchpad=(
                        pinned_manifest.architecture.uses_explicit_state_scratchpad
                    ),
                    external_capabilities=pinned_manifest.architecture.external_capabilities,
                    arch_g1_digest=pinned_manifest.architecture.arch_g1_digest(),
                    generalization_hypothesis_digest=promotion_bundle.generalization_hypothesis_digest,
                    generalization_gate_passed=promotion_bundle.generalization_gate_passed,
                )
            except FineTuningPipelineError as exc:
                raise ModelRegistryLifecycleError(
                    f"INV-ARKHE-09: promote de fine-tuning bloqueado — {exc}",
                    reason=exc.reason,
                    reasons=exc.reasons,
                    invariant=MODEL_ARTIFACT_INVARIANT,
                ) from exc
        elif isinstance(promotion_bundle, PretrainingPromotionBundle):
            effective_promotion_bundle = promotion_bundle
        else:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: promote exige PretrainingPromotionBundle ou FineTuningPromotionBundle válido.",
                reason="missing_promotion_bundle",
            )

        try:
            verify_single_arch_g2_bundle_contract(effective_promotion_bundle)
        except ArchExpressivityBenchError as exc:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09 (ARCH-G2): contrato ARCH-G2 inválido ou duplicado no bundle — {exc}",
                reason=exc.reason,
                invariant=MODEL_ARTIFACT_INVARIANT,
            ) from exc

        extra_kwargs = dict(gate_kwargs) if gate_kwargs is not None else {}
        extra_kwargs.pop("expected_weights_sha256", None)
        extra_kwargs.pop("now", None)
        gate_f1_manifest = extra_kwargs.pop("f1_manifest", None)
        if (
            f1_manifest is not None
            and gate_f1_manifest is not None
            and f1_manifest != gate_f1_manifest
        ):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: f1_manifest conflitante entre argumento direto e gate_kwargs.",
                reason="conflicting_f1_manifest_arguments",
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        effective_f1_manifest = f1_manifest if f1_manifest is not None else gate_f1_manifest
        if effective_f1_manifest is not None:
            extra_kwargs["f1_manifest"] = effective_f1_manifest

        gate_perm_report = extra_kwargs.pop("permutation_composition_report", None)
        if (
            permutation_composition_report is not None
            and gate_perm_report is not None
            and permutation_composition_report != gate_perm_report
        ):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: permutation_composition_report conflitante entre argumento direto e gate_kwargs.",
                reason="conflicting_permutation_composition_report_arguments",
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        effective_perm_report = (
            permutation_composition_report
            if permutation_composition_report is not None
            else gate_perm_report
        )

        gate_neg_report = extra_kwargs.pop("negative_boundary_report", None)
        if (
            negative_boundary_report is not None
            and gate_neg_report is not None
            and negative_boundary_report != gate_neg_report
        ):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: negative_boundary_report conflitante entre argumento direto e gate_kwargs.",
                reason="conflicting_negative_boundary_report_arguments",
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        effective_neg_report = (
            negative_boundary_report if negative_boundary_report is not None else gate_neg_report
        )

        gate_gen_report = extra_kwargs.pop("generalization_gate_report", None)
        if (
            generalization_gate_report is not None
            and gate_gen_report is not None
            and generalization_gate_report != gate_gen_report
        ):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09 (GEN-G1..G3): generalization_gate_report conflitante entre "
                "argumento direto e gate_kwargs.",
                reason=REASON_GENERALIZATION_GATE_REJECTED,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        effective_arg_gen_report = (
            generalization_gate_report
            if generalization_gate_report is not None
            else gate_gen_report
        )

        pinned_shard_digest = _normalize_digest_hex(pinned_manifest.shard_report_digest)
        pinned_mup_digest = _normalize_digest_hex(pinned_manifest.mup_coordinate_digest)
        pinned_tokenizer_digest = _normalize_digest_hex(pinned_manifest.tokenizer_digest)
        digest_mismatch_reasons: list[str] = []

        if effective_promotion_bundle.shard_report_digest is not None:
            bundle_shard_digest = _normalize_digest_hex(
                effective_promotion_bundle.shard_report_digest
            )
            if (
                pinned_shard_digest is None
                or bundle_shard_digest is None
                or not hmac.compare_digest(bundle_shard_digest, pinned_shard_digest)
            ):
                digest_mismatch_reasons.append(REASON_SHARD_REPORT_DIGEST_MANIFEST_MISMATCH)

        if effective_promotion_bundle.mup_evidence_digest is not None:
            bundle_mup_digest = _normalize_digest_hex(
                effective_promotion_bundle.mup_evidence_digest
            )
            if (
                pinned_mup_digest is None
                or bundle_mup_digest is None
                or not hmac.compare_digest(bundle_mup_digest, pinned_mup_digest)
            ):
                digest_mismatch_reasons.append(REASON_MUP_EVIDENCE_DIGEST_MANIFEST_MISMATCH)

        bundle_tokenizer_digest = _normalize_digest_hex(effective_promotion_bundle.tokenizer_digest)
        if (
            pinned_tokenizer_digest is None
            or bundle_tokenizer_digest is None
            or not hmac.compare_digest(bundle_tokenizer_digest, pinned_tokenizer_digest)
        ):
            digest_mismatch_reasons.append(REASON_TOKENIZER_DIGEST_BUNDLE_MISMATCH)

        if (
            effective_f1_manifest is not None
            and isinstance(effective_f1_manifest, ExperimentManifest)
            and effective_f1_manifest.pretraining_data_contract is not None
        ):
            f1_tokenizer_digest = _normalize_digest_hex(
                getattr(
                    getattr(effective_f1_manifest.pretraining_data_contract, "tokenizer", None),
                    "frozen_sha256",
                    None,
                )
            )
            if (
                pinned_tokenizer_digest is None
                or f1_tokenizer_digest is None
                or not hmac.compare_digest(f1_tokenizer_digest, pinned_tokenizer_digest)
            ):
                if REASON_TOKENIZER_DIGEST_MANIFEST_MISMATCH not in digest_mismatch_reasons:
                    digest_mismatch_reasons.append(REASON_TOKENIZER_DIGEST_MANIFEST_MISMATCH)

        if digest_mismatch_reasons:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: digests de shards/μP/tokenizer do bundle ou manifesto F1 divergem "
                f"do ModelArtifactManifest pinado: {', '.join(digest_mismatch_reasons)}.",
                reason=digest_mismatch_reasons[0],
                reasons=tuple(digest_mismatch_reasons),
                invariant=MODEL_ARTIFACT_INVARIANT,
            )

        # Portão A1/GOV3/GOV4 (Ring 0–6 v7): exige AIBOM válido, revisão imutável 40-hex,
        # dual-epoch (policy_epoch + safety_plane_epoch) e verificação offline H5 -> V2.
        if aibom_document is None:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: promote exige AibomDocument (A1/GOV3) verificado offline em H5 -> V2.",
                reason="missing_aibom_document",
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        if not isinstance(aibom_document, AibomDocument):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: aibom_document deve ser instância válida de AibomDocument.",
                reason="invalid_aibom_document",
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        try:
            verified_aibom_digest = aibom_document.verify_offline(
                expected_model_id=clean_model_id,
                expected_weights_sha256=pin_record.weights_sha256,
                require_consumed_fs_state=True,
            )
        except ModelArtifactManifestError as exc:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: promote bloqueado na validação offline do AIBOM (H5 -> V2) — {exc}",
                reason=exc.reason,
                invariant=MODEL_ARTIFACT_INVARIANT,
            ) from exc

        effective_now = int(time.time()) if now is None else int(now)

        (
            verified_card_digest,
            verified_algorithm_id,
            verified_epistemic_state,
            verified_derivation_digest,
        ) = self._validate_aaca_promotion_prerequisites(
            algorithm_card=algorithm_card,
            gate_evidence_bundle=gate_evidence_bundle,
            bundle_algorithm_card_digest=effective_promotion_bundle.algorithm_card_digest,
            bundle_algorithm_id=effective_promotion_bundle.algorithm_id,
            bundle_derived_epistemic_state=effective_promotion_bundle.derived_epistemic_state,
            bundle_epistemic_derivation_digest=(
                effective_promotion_bundle.epistemic_derivation_digest
            ),
            now=effective_now,
        )

        # Portão ARCH-G1: exige classe de expressividade explícita e bloqueia híbridos disfarçados.
        try:
            validate_arch_expressivity_declaration(
                pinned_manifest.architecture.expressivity_declaration()
            )
        except ArchExpressivityContractError as exc:
            raise ModelRegistryLifecycleError(
                f"ARCH-G1: promote bloqueado na validação de expressividade do manifesto pinado — {exc}",
                reason=exc.reason,
                invariant=ARCH_G1_INVARIANT,
            ) from exc

        expressivity_gate = self._validate_expressivity_and_negative_benchmark(
            manifest=pinned_manifest,
            negative_benchmark_report=negative_benchmark_report,
        )
        verified_expressivity_class = expressivity_gate.expressivity_class

        # Validação fail-closed ARCH-G1: expressivity_class tipada, regra anti-disfarce e digest
        try:
            pinned_expressivity = validate_expressivity_class_arch_g1(
                expressivity_class=pinned_manifest.architecture.expressivity_class,
                architecture_family=pinned_manifest.architecture.architecture_family,
                uses_external_tools=pinned_manifest.architecture.uses_external_tools,
                uses_external_memory=pinned_manifest.architecture.uses_external_memory,
                uses_explicit_state_scratchpad=(
                    pinned_manifest.architecture.uses_explicit_state_scratchpad
                ),
                external_capabilities=pinned_manifest.architecture.external_capabilities,
            )
            pinned_arch_g1_digest = pinned_manifest.architecture.arch_g1_digest()
        except (ModelArtifactManifestError, PretrainingArchContractError) as exc:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: promote bloqueado na validação ARCH-G1 do manifesto pinado — {exc}",
                reason=exc.reason,
                invariant=MODEL_ARTIFACT_INVARIANT,
            ) from exc
        if pinned_expressivity is ExpressivityClass.OUT_OF_CLASS:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: promote bloqueado (ARCH-G1) — manifesto pinado em estado OUT_OF_CLASS.",
                reason=REASON_ARCH_G1_OUT_OF_CLASS_REJECTED,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        if expressivity_gate.expressivity_class is not pinned_expressivity:
            mismatch_reason = (
                REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE
                if (
                    expressivity_gate.expressivity_class is ExpressivityClass.HYBRID_EXPLICIT_STATE
                    or pinned_expressivity is ExpressivityClass.HYBRID_EXPLICIT_STATE
                )
                else REASON_ARCH_G1_DIGEST_MISMATCH
            )
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: promote bloqueado (ARCH-G1) — expressivity_class de topo do "
                f"ModelArtifactManifest ({expressivity_gate.expressivity_class.value!r}) diverge "
                f"de architecture.expressivity_class ({pinned_expressivity.value!r}).",
                reason=mismatch_reason,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )

        if isinstance(promotion_bundle, FineTuningPromotionBundle):
            neg_bench_digest = expressivity_gate.negative_benchmark_report.compute_report_digest()
            effective_promotion_bundle = replace(
                effective_promotion_bundle,
                expressivity_class=expressivity_gate.expressivity_class.value,
                permutation_composition_status=(
                    effective_promotion_bundle.permutation_composition_status
                    if effective_promotion_bundle.permutation_composition_status is not None
                    else (
                        effective_perm_report.declared_status
                        if effective_perm_report is not None
                        else None
                    )
                ),
                permutation_composition_digest=(
                    effective_promotion_bundle.permutation_composition_digest
                    if effective_promotion_bundle.permutation_composition_digest is not None
                    else (
                        effective_perm_report.report_digest
                        if effective_perm_report is not None
                        else None
                    )
                ),
                negative_boundary_digest=(
                    effective_neg_report.report_digest
                    if effective_neg_report is not None
                    else neg_bench_digest
                ),
            )

        if effective_promotion_bundle.architecture_family is None:
            effective_promotion_bundle = replace(
                effective_promotion_bundle,
                architecture_family=pinned_manifest.architecture.architecture_family,
            )

        try:
            bundle_expressivity = validate_expressivity_class_arch_g1(
                expressivity_class=effective_promotion_bundle.expressivity_class,
                architecture_family=effective_promotion_bundle.architecture_family,
                uses_external_tools=effective_promotion_bundle.uses_external_tools,
                uses_external_memory=effective_promotion_bundle.uses_external_memory,
                uses_explicit_state_scratchpad=(
                    effective_promotion_bundle.uses_explicit_state_scratchpad
                ),
                external_capabilities=effective_promotion_bundle.external_capabilities,
            )
        except PretrainingArchContractError as exc:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: promote bloqueado (ARCH-G1) — {exc}",
                reason=exc.reason,
                invariant=MODEL_ARTIFACT_INVARIANT,
            ) from exc
        if bundle_expressivity is ExpressivityClass.OUT_OF_CLASS:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: promote bloqueado (ARCH-G1) — bundle em estado OUT_OF_CLASS.",
                reason=REASON_ARCH_G1_OUT_OF_CLASS_REJECTED,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        if (
            pinned_expressivity is ExpressivityClass.HYBRID_EXPLICIT_STATE
            and bundle_expressivity is not ExpressivityClass.HYBRID_EXPLICIT_STATE
        ):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: promote bloqueado (ARCH-G1) — modelo híbrido pinado não pode ser "
                f"promovido como classe pura ({bundle_expressivity.value!r}).",
                reason=REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        if effective_promotion_bundle.arch_g1_digest is not None:
            norm_bundle_arch_g1 = _normalize_digest_hex(effective_promotion_bundle.arch_g1_digest)
            if norm_bundle_arch_g1 is None or not hmac.compare_digest(
                norm_bundle_arch_g1, pinned_arch_g1_digest
            ):
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09: promote bloqueado (ARCH-G1) — arch_g1_digest do bundle "
                    "diverge do ModelArtifactManifest pinado.",
                    reason=REASON_ARCH_G1_DIGEST_MISMATCH,
                    invariant=MODEL_ARTIFACT_INVARIANT,
                )

        verified_gen_hyp_digest, effective_gen_report = (
            self._validate_generalization_gates_for_promotion(
                promotion_bundle=effective_promotion_bundle,
                f1_manifest=effective_f1_manifest,
                generalization_gate_report=effective_arg_gen_report,
                f2_verdict=extra_kwargs.get("f2_verdict"),
                claim_registry=claim_registry,
            )
        )

        verified_prov_digest, verified_card_digest_data = (
            self._validate_gpai_data_provenance_for_promotion(
                promotion_bundle=effective_promotion_bundle,
                f1_manifest=effective_f1_manifest,
            )
        )

        for reserved_aaca in (
            "expected_algorithm_card_digest",
            "expected_algorithm_id",
            "expected_derived_epistemic_state",
            "expected_epistemic_derivation_digest",
            "expected_expressivity_class",
            "expected_arch_g1_digest",
            "expected_generalization_hypothesis_digest",
            "expected_training_data_provenance_digest",
            "expected_versioned_data_card_digest",
            "model_passport",
            "vector_v_evaluation",
            "growth_certificate",
            "transformation_contract",
        ):
            extra_kwargs.pop(reserved_aaca, None)

        effective_passport_input = (
            model_passport if model_passport is not None else self._passports.get(clean_model_id)
        )
        if self._require_model_passport and effective_passport_input is None:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09 (P8): promote exige Seed Model Passport verificado.",
                reason=REASON_MISSING_MODEL_PASSPORT,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )

        validated_passport: ModelPassport | None = None
        verified_passport_digest: str | None = None
        if effective_passport_input is not None:
            try:
                validated_passport = validate_model_passport(effective_passport_input)
                passport_check = verify_passport_against_manifest(
                    validated_passport, pinned_manifest
                )
                verified_passport_digest = passport_check.passport_digest
            except ModelPassportValidationError as exc:
                raise ModelRegistryLifecycleError(
                    f"INV-ARKHE-09 (P8): promote bloqueado na validação do ModelPassport — {exc}",
                    reason=exc.reason,
                    reasons=exc.reasons,
                    invariant=exc.invariant,
                ) from exc

        effective_vector_v_eval: VectorVEvaluationInput | None = vector_v_evaluation
        if effective_vector_v_eval is None and (
            validated_passport is not None and baseline_vector_v is not None
        ):
            effective_vector_v_eval = VectorVEvaluationInput(
                candidate=validated_passport.evaluation.vector_v,
                baseline=baseline_vector_v,
                executor_id=vector_v_executor_id or actor_id.strip(),
                evaluator_id=vector_v_evaluator_id or "",
                generalization_gate_passed=validated_passport.training.generalization_gate_passed,
                eval_contamination_rate_pct=validated_passport.training.eval_contamination_rate_pct,
                seeds_evaluated=(
                    vector_v_seeds_evaluated
                    if vector_v_seeds_evaluated is not None
                    else DEFAULT_MIN_EVALUATION_SEEDS
                ),
                min_required_seeds=vector_v_min_required_seeds,
                completed_subsuites=tuple(vector_v_completed_subsuites),
                required_subsuites=tuple(vector_v_required_subsuites),
                tolerances=vector_v_tolerances,
            )

        verified_vector_v_digest: str | None = None
        if effective_vector_v_eval is not None:
            verified_vector_v_digest = evaluate_vector_v(effective_vector_v_eval).evaluation_digest

        is_evolved_passport = False
        if validated_passport is not None:
            p_kind = (
                validated_passport.passport_kind.value
                if isinstance(validated_passport.passport_kind, PassportKind)
                else str(validated_passport.passport_kind).strip().upper()
            )
            is_evolved_passport = p_kind == PassportKind.EVOLVED.value

        validated_growth_cert: GrowthCertificate | None = None
        validated_transformation_contract: TransformationContract | None = None
        verified_growth_cert_digest: str | None = None
        verified_transformation_contract_digest: str | None = None

        if (
            is_evolved_passport
            or growth_certificate is not None
            or transformation_contract is not None
        ):
            growth_check = verify_growth_artifacts_against_passport_and_manifest(
                growth_certificate=growth_certificate,
                transformation_contract=transformation_contract,
                model_passport=validated_passport,
                manifest=pinned_manifest,
                expected_weights_sha256=pin_record.weights_sha256,
            )
            if not growth_check.verified:
                all_reasons = growth_check.blocking_reasons + growth_check.inconclusive_reasons
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09 (Foundry Fase 2): promote bloqueado na verificação de "
                    f"GrowthCertificate/TransformationContract (razões={list(all_reasons)}).",
                    reason=all_reasons[0] if all_reasons else "invalid_growth_certificate",
                    reasons=all_reasons,
                    invariant=MODEL_ARTIFACT_INVARIANT,
                )
            try:
                assert growth_certificate is not None
                assert transformation_contract is not None
                validated_growth_cert = validate_growth_certificate(growth_certificate)
                validated_transformation_contract = validate_transformation_contract(
                    transformation_contract
                )
            except (
                GrowthCertificateValidationError,
                TransformationContractValidationError,
            ) as exc:
                raise ModelRegistryLifecycleError(
                    f"INV-ARKHE-09 (Foundry Fase 2): promote bloqueado — {exc}",
                    reason=exc.reason,
                    reasons=exc.reasons,
                    invariant=exc.invariant,
                ) from exc
            verified_growth_cert_digest = growth_check.growth_certificate_digest
            verified_transformation_contract_digest = growth_check.transformation_contract_digest

        try:
            decision = self._promotion_gate.assert_eligible(
                effective_promotion_bundle,
                expected_weights_sha256=pin_record.weights_sha256,
                expected_algorithm_card_digest=verified_card_digest,
                expected_algorithm_id=verified_algorithm_id,
                expected_derived_epistemic_state=verified_epistemic_state,
                expected_epistemic_derivation_digest=verified_derivation_digest,
                expected_expressivity_class=verified_expressivity_class,
                expected_arch_g1_digest=pinned_arch_g1_digest,
                permutation_composition_report=effective_perm_report,
                negative_boundary_report=effective_neg_report,
                expected_generalization_hypothesis_digest=verified_gen_hyp_digest,
                generalization_gate_report=effective_gen_report,
                expected_training_data_provenance_digest=verified_prov_digest,
                expected_versioned_data_card_digest=verified_card_digest_data,
                model_passport=validated_passport,
                vector_v_evaluation=effective_vector_v_eval,
                growth_certificate=validated_growth_cert,
                transformation_contract=validated_transformation_contract,
                now=effective_now,
                **extra_kwargs,
            )
        except PretrainingPromotionError as exc:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: promote bloqueado pelo PretrainingPromotionGate — {exc}",
                reason=exc.reason,
                reasons=exc.reasons,
            ) from exc

        promotion_record = ModelPromotionRecord(
            model_id=clean_model_id,
            model_version=pin_record.model_version,
            scale_tier=pin_record.scale_tier,
            weights_sha256=pin_record.weights_sha256,
            manifest_digest=pin_record.manifest_digest,
            promotion_decision_digest=decision.decision_digest,
            promoted_at=effective_now,
            promoted_by=actor_id.strip(),
            global_agi_validated=False,
            aibom_digest=verified_aibom_digest,
            algorithm_card_digest=verified_card_digest,
            derived_epistemic_state=verified_epistemic_state,
            expressivity_class=expressivity_gate.expressivity_class.value,
            permutation_composition_classification=expressivity_gate.classification.value,
            negative_benchmark_digest=expressivity_gate.negative_benchmark_report.report_digest,
            generalization_hypothesis_digest=verified_gen_hyp_digest,
            generalization_gate_passed=True,
            training_data_provenance_digest=verified_prov_digest,
            versioned_data_card_digest=verified_card_digest_data,
            passport_digest=verified_passport_digest,
            vector_v_evaluation_digest=verified_vector_v_digest,
            growth_certificate_digest=verified_growth_cert_digest,
            transformation_contract_digest=verified_transformation_contract_digest,
        )
        if validated_passport is not None:
            self._passports[clean_model_id] = validated_passport
        if validated_growth_cert is not None:
            self._growth_certificates[clean_model_id] = validated_growth_cert
        if validated_transformation_contract is not None:
            self._transformation_contracts[clean_model_id] = validated_transformation_contract
        self._promotions[clean_model_id] = promotion_record
        self._negative_benchmark_reports[clean_model_id] = (
            expressivity_gate.negative_benchmark_report
        )
        self._active_model_id = clean_model_id
        return promotion_record

    def resolve(
        self,
        model_id: str | None = None,
        *,
        expected_weights_sha256: str | None = None,
        weights_bytes: bytes | None = None,
    ) -> ResolvedModelArtifact:
        """Resolve exclusivamente modelo pinado E promovido com assinatura e `weights_sha256` íntegros."""
        if model_id is None:
            if self._active_model_id is None:
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09: nenhum modelo promovido disponível no ModelRegistry.",
                    reason="no_promoted_model",
                )
            clean_model_id = self._active_model_id
        else:
            if is_mutable_model_alias(model_id):
                raise ModelRegistryLifecycleError(
                    f"Alias mutável proibido em resolve: {model_id!r}.",
                    reason="mutable_alias_forbidden",
                )
            clean_model_id = model_id.strip()

        if clean_model_id not in self._pins:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: modelo '{clean_model_id}' não está pinado no ModelRegistry.",
                reason="model_not_pinned",
            )
        if clean_model_id not in self._promotions:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: modelo '{clean_model_id}' está pinado mas não foi promovido.",
                reason="model_not_promoted",
            )

        manifest = self._manifests[clean_model_id]
        pin_record = self._pins[clean_model_id]
        promotion_record = self._promotions[clean_model_id]

        stored_weights = self._weights.get(clean_model_id)
        try:
            manifest_digest = verify_model_artifact_manifest(
                manifest,
                key_registry=self._key_registry,
                expected_weights_sha256=expected_weights_sha256 or pin_record.weights_sha256,
                weights_bytes=stored_weights,
                require_signature=True,
            )
            if weights_bytes is not None:
                verify_model_artifact_manifest(
                    manifest,
                    key_registry=self._key_registry,
                    expected_weights_sha256=pin_record.weights_sha256,
                    weights_bytes=weights_bytes,
                    require_signature=False,
                )
        except ModelArtifactManifestError as exc:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: resolve bloqueado na verificação de integridade — {exc}",
                reason=exc.reason,
            ) from exc

        if (
            manifest_digest != pin_record.manifest_digest
            or manifest_digest != promotion_record.manifest_digest
            or pin_record.weights_sha256 != promotion_record.weights_sha256
        ):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: divergência de digest entre pin e promoção no ModelRegistry.",
                reason="registry_state_integrity_mismatch",
            )

        return ResolvedModelArtifact(
            manifest=manifest,
            pin_record=pin_record,
            promotion_record=promotion_record,
            weights_sha256=pin_record.weights_sha256,
            manifest_digest=manifest_digest,
            verified=True,
            negative_benchmark_report=self._negative_benchmark_reports.get(clean_model_id),
        )

    def promote_finetuned_adapter(
        self,
        base_model_id: str,
        *,
        adapter_artifact: FineTuningAdapterArtifact,
        f1_finetune_dataset_manifest: FineTuningDatasetManifestF1,
        promotion_bundle: FineTuningPromotionBundle,
        actor_id: str,
        adapter_bytes: bytes | None = None,
        aibom_document: AibomDocument | None = None,
        algorithm_card: AlgorithmCardV1 | None = None,
        gate_evidence_bundle: GateEvidenceBundle | None = None,
        generalization_gate_report: GeneralizationGateReport | None = None,
        claim_registry: ClaimRegistry | None = None,
        gate_kwargs: Mapping[str, Any] | None = None,
        now: int | None = None,
    ) -> FineTunedAdapterPromotionRecord:
        """Promove adaptador SFT/QLoRA/DPO fail-closed vinculado a um modelo base pinado.

        Contrato (`INV-ARKHE-09`, `A1/GOV3/GOV4`): não existe parâmetro de bypass
        `require_aibom` e a validação offline de `AibomDocument` (`H5 -> V2`) é incondicional.
        """
        if not isinstance(actor_id, str) or not actor_id.strip():
            raise ModelRegistryLifecycleError(
                "actor_id obrigatório para promoção de adaptador no ModelRegistry.",
                reason="invalid_actor_id",
            )
        if is_mutable_model_alias(base_model_id):
            raise ModelRegistryLifecycleError(
                f"Alias mutável proibido em promote_finetuned_adapter: {base_model_id!r}.",
                reason="mutable_alias_forbidden",
            )
        clean_base_id = base_model_id.strip()
        if clean_base_id not in self._pins:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: modelo base '{clean_base_id}' não está pinado; promoção de adaptador bloqueada.",
                reason="model_not_pinned",
            )

        pinned_manifest = self._manifests[clean_base_id]
        pin_record = self._pins[clean_base_id]
        try:
            verify_model_artifact_manifest(
                pinned_manifest,
                key_registry=self._key_registry,
                expected_weights_sha256=pin_record.weights_sha256,
                weights_bytes=self._weights.get(clean_base_id),
                require_signature=True,
            )
        except ModelArtifactManifestError as exc:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: modelo base pinado falhou na revalidação de assinatura/pesos — {exc}",
                reason=exc.reason,
            ) from exc

        if not isinstance(adapter_artifact, FineTuningAdapterArtifact):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: adapter_artifact deve ser instância válida de FineTuningAdapterArtifact.",
                reason="invalid_finetuning_adapter_artifact",
            )
        try:
            adapter_artifact.to_canonical_dict()
        except ExperimentContractError as exc:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: adapter_artifact inválido — {exc}",
                reason=exc.reason,
            ) from exc

        if is_mutable_model_alias(adapter_artifact.adapter_id):
            raise ModelRegistryLifecycleError(
                f"Alias mutável proibido para adapter_id: {adapter_artifact.adapter_id!r}.",
                reason="mutable_alias_forbidden",
            )

        if not isinstance(f1_finetune_dataset_manifest, FineTuningDatasetManifestF1):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: f1_finetune_dataset_manifest obrigatório para promoção de adaptador.",
                reason="invalid_f1_finetune_dataset_manifest",
            )
        try:
            f1_dataset_digest = f1_finetune_dataset_manifest.canonical_digest()
        except ExperimentContractError as exc:
            mapped_reason = exc.reason
            if exc.reason == "missing_training_data_provenance":
                mapped_reason = REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION
            elif exc.reason == "missing_versioned_data_card":
                mapped_reason = REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION
            reasons = tuple(
                dict.fromkeys((mapped_reason, exc.reason) if exc.reason else (mapped_reason,))
            )
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: f1_finetune_dataset_manifest rejeitado — {exc}",
                reason=mapped_reason,
                reasons=reasons,
                invariant=MODEL_ARTIFACT_INVARIANT,
            ) from exc

        if not isinstance(promotion_bundle, FineTuningPromotionBundle):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: promote_finetuned_adapter exige FineTuningPromotionBundle válido.",
                reason="missing_promotion_bundle",
            )

        if self._require_weights_bytes_on_pin and adapter_bytes is None:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: promote_finetuned_adapter exige adapter_bytes para validar adapter_sha256.",
                reason="missing_adapter_bytes",
            )
        if adapter_bytes is not None:
            try:
                actual_adapter_sha = compute_weights_sha256(adapter_bytes)
            except ModelArtifactManifestError as exc:
                raise ModelRegistryLifecycleError(
                    f"INV-ARKHE-09: adapter_bytes inválidos — {exc}",
                    reason=exc.reason,
                ) from exc
            if not hmac.compare_digest(
                actual_adapter_sha, adapter_artifact.adapter_sha256.strip().lower()
            ):
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09: SHA-256 de adapter_bytes diverge de adapter_artifact.adapter_sha256.",
                    reason=REASON_ADAPTER_WEIGHTS_SHA256_MISMATCH,
                )

        # Cruzamento fail-closed em tempo constante contra o pin base e manifesto F1
        pinned_base_digest = _normalize_digest_hex(pin_record.weights_sha256)
        pinned_tokenizer_digest = _normalize_digest_hex(pinned_manifest.tokenizer_digest)
        art_base_digest = _normalize_digest_hex(adapter_artifact.base_model_digest)
        bundle_base_digest = _normalize_digest_hex(promotion_bundle.base_model_digest)
        art_tok_digest = _normalize_digest_hex(adapter_artifact.tokenizer_digest)
        f1_tok_digest = _normalize_digest_hex(f1_finetune_dataset_manifest.tokenizer_digest)
        bundle_tok_digest = _normalize_digest_hex(promotion_bundle.tokenizer_digest)
        art_f1_digest = _normalize_digest_hex(adapter_artifact.f1_dataset_digest)
        bundle_f1_digest = _normalize_digest_hex(promotion_bundle.f1_dataset_digest)
        art_adapter_sha = _normalize_digest_hex(adapter_artifact.adapter_sha256)
        bundle_adapter_sha = _normalize_digest_hex(promotion_bundle.adapter_sha256)

        mismatch_reasons: list[str] = []
        if (
            pinned_base_digest is None
            or art_base_digest is None
            or bundle_base_digest is None
            or not hmac.compare_digest(art_base_digest, pinned_base_digest)
            or not hmac.compare_digest(bundle_base_digest, pinned_base_digest)
        ):
            mismatch_reasons.append(REASON_BASE_MODEL_DIGEST_MISMATCH)

        if (
            pinned_tokenizer_digest is None
            or art_tok_digest is None
            or f1_tok_digest is None
            or bundle_tok_digest is None
            or not hmac.compare_digest(art_tok_digest, pinned_tokenizer_digest)
            or not hmac.compare_digest(f1_tok_digest, pinned_tokenizer_digest)
            or not hmac.compare_digest(bundle_tok_digest, pinned_tokenizer_digest)
        ):
            mismatch_reasons.append(REASON_TOKENIZER_DIGEST_MANIFEST_MISMATCH)

        if (
            art_f1_digest is None
            or bundle_f1_digest is None
            or not hmac.compare_digest(art_f1_digest, f1_dataset_digest)
            or not hmac.compare_digest(bundle_f1_digest, f1_dataset_digest)
        ):
            mismatch_reasons.append(REASON_F1_DATASET_DIGEST_MISMATCH)

        if (
            art_adapter_sha is None
            or bundle_adapter_sha is None
            or not hmac.compare_digest(bundle_adapter_sha, art_adapter_sha)
        ):
            mismatch_reasons.append(REASON_ADAPTER_WEIGHTS_SHA256_MISMATCH)

        if mismatch_reasons:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: divergência de digests de fine-tuning contra o pin base/F1: "
                f"{', '.join(mismatch_reasons)}.",
                reason=mismatch_reasons[0],
                reasons=tuple(mismatch_reasons),
                invariant=MODEL_ARTIFACT_INVARIANT,
            )

        # Portão A1/GOV3/GOV4 (Ring 0–6 v7): exige AIBOM válido e verificação offline H5 -> V2 (sem bypass).
        if aibom_document is None:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: promote_finetuned_adapter exige AibomDocument (A1/GOV3) "
                "verificado offline em H5 -> V2.",
                reason="aibom_document_required",
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        if not isinstance(aibom_document, AibomDocument):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: aibom_document deve ser instância válida de AibomDocument.",
                reason="invalid_aibom_document",
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        try:
            verified_aibom_digest = aibom_document.verify_offline(
                expected_model_id=adapter_artifact.adapter_id.strip(),
                expected_weights_sha256=adapter_artifact.adapter_sha256,
                require_consumed_fs_state=True,
            )
        except ModelArtifactManifestError as exc:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: promote_finetuned_adapter bloqueado na validação offline "
                f"do AIBOM (H5 -> V2) — {exc}",
                reason=exc.reason,
                invariant=MODEL_ARTIFACT_INVARIANT,
            ) from exc

        # Portão Ed25519 (INV-ARKHE-09): exige assinatura criptográfica válida e confiável no bundle.
        try:
            verify_finetuning_promotion_bundle_signature(
                promotion_bundle,
                key_registry=self._key_registry,
            )
        except FineTuningPipelineError as exc:
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09: promote_finetuned_adapter bloqueado na verificação de "
                f"assinatura Ed25519 do bundle — {exc}",
                reason=exc.reason,
                reasons=exc.reasons,
                invariant=MODEL_ARTIFACT_INVARIANT,
            ) from exc

        effective_now = int(time.time()) if now is None else int(now)

        (
            verified_card_digest,
            verified_algorithm_id,
            verified_epistemic_state,
            verified_derivation_digest,
        ) = self._validate_aaca_promotion_prerequisites(
            algorithm_card=algorithm_card,
            gate_evidence_bundle=gate_evidence_bundle,
            bundle_algorithm_card_digest=promotion_bundle.algorithm_card_digest,
            bundle_algorithm_id=promotion_bundle.algorithm_id,
            bundle_derived_epistemic_state=promotion_bundle.derived_epistemic_state,
            bundle_epistemic_derivation_digest=promotion_bundle.epistemic_derivation_digest,
            now=effective_now,
        )

        extra_kwargs = dict(gate_kwargs) if gate_kwargs is not None else {}

        gate_gen_report = extra_kwargs.pop("generalization_gate_report", None)
        if (
            generalization_gate_report is not None
            and gate_gen_report is not None
            and generalization_gate_report != gate_gen_report
        ):
            raise ModelRegistryLifecycleError(
                "INV-ARKHE-09 (GEN-G1..G3): generalization_gate_report conflitante entre "
                "argumento direto e gate_kwargs.",
                reason=REASON_GENERALIZATION_GATE_REJECTED,
                invariant=MODEL_ARTIFACT_INVARIANT,
            )
        effective_arg_gen_report = (
            generalization_gate_report
            if generalization_gate_report is not None
            else gate_gen_report
        )

        verified_gen_hyp_digest, effective_gen_report = (
            self._validate_generalization_gates_for_promotion(
                promotion_bundle=promotion_bundle,
                f1_manifest=f1_finetune_dataset_manifest,
                generalization_gate_report=effective_arg_gen_report,
                f2_verdict=extra_kwargs.get("f2_verdict"),
                claim_registry=claim_registry,
            )
        )

        verified_prov_digest, verified_card_digest_data = (
            self._validate_gpai_data_provenance_for_promotion(
                promotion_bundle=promotion_bundle,
                f1_manifest=f1_finetune_dataset_manifest,
            )
        )

        for reserved in (
            "expected_base_model_digest",
            "expected_tokenizer_digest",
            "expected_adapter_sha256",
            "f1_finetune_dataset_manifest",
            "adapter_artifact",
            "expected_algorithm_card_digest",
            "expected_algorithm_id",
            "expected_derived_epistemic_state",
            "expected_epistemic_derivation_digest",
            "expected_generalization_hypothesis_digest",
            "generalization_gate_report",
            "expected_training_data_provenance_digest",
            "expected_versioned_data_card_digest",
            "now",
        ):
            extra_kwargs.pop(reserved, None)

        try:
            decision = self._promotion_gate.assert_finetuning_eligible(
                promotion_bundle,
                expected_base_model_digest=pin_record.weights_sha256,
                expected_tokenizer_digest=pinned_manifest.tokenizer_digest,
                expected_adapter_sha256=adapter_artifact.adapter_sha256,
                f1_finetune_dataset_manifest=f1_finetune_dataset_manifest,
                adapter_artifact=adapter_artifact,
                expected_algorithm_card_digest=verified_card_digest,
                expected_algorithm_id=verified_algorithm_id,
                expected_derived_epistemic_state=verified_epistemic_state,
                expected_epistemic_derivation_digest=verified_derivation_digest,
                expected_generalization_hypothesis_digest=verified_gen_hyp_digest,
                generalization_gate_report=effective_gen_report,
                expected_training_data_provenance_digest=verified_prov_digest,
                expected_versioned_data_card_digest=verified_card_digest_data,
                now=effective_now,
                **extra_kwargs,
            )
        except PretrainingPromotionError as exc:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: promoção de adaptador bloqueada pelo PretrainingPromotionGate — {exc}",
                reason=exc.reason,
                reasons=exc.reasons,
            ) from exc

        clean_adapter_id = adapter_artifact.adapter_id.strip()
        record = FineTunedAdapterPromotionRecord(
            adapter_id=clean_adapter_id,
            method=adapter_artifact.method.value,
            base_model_id=clean_base_id,
            base_model_digest=pin_record.weights_sha256,
            tokenizer_digest=pinned_manifest.tokenizer_digest.strip().lower(),
            f1_dataset_digest=f1_dataset_digest,
            adapter_sha256=adapter_artifact.adapter_sha256.strip().lower(),
            promotion_decision_digest=decision.decision_digest,
            promoted_at=effective_now,
            promoted_by=actor_id.strip(),
            global_agi_validated=False,
            aibom_digest=verified_aibom_digest,
            algorithm_card_digest=verified_card_digest,
            derived_epistemic_state=verified_epistemic_state,
            generalization_hypothesis_digest=verified_gen_hyp_digest,
            generalization_gate_passed=True,
            training_data_provenance_digest=verified_prov_digest,
            versioned_data_card_digest=verified_card_digest_data,
        )
        self._adapter_artifacts[clean_adapter_id] = adapter_artifact
        if adapter_bytes is not None:
            self._adapter_weights[clean_adapter_id] = bytes(adapter_bytes)
        self._adapter_promotions[clean_adapter_id] = record
        return record

    def resolve_finetuned_adapter(
        self,
        adapter_id: str,
        *,
        expected_adapter_sha256: str | None = None,
        adapter_bytes: bytes | None = None,
    ) -> FineTunedAdapterPromotionRecord:
        """Resolve exclusivamente adaptador fine-tuned promovido com integridade SHA-256 verificada."""
        if is_mutable_model_alias(adapter_id):
            raise ModelRegistryLifecycleError(
                f"Alias mutável proibido em resolve_finetuned_adapter: {adapter_id!r}.",
                reason="mutable_alias_forbidden",
            )
        clean_id = adapter_id.strip()
        if clean_id not in self._adapter_promotions:
            raise ModelRegistryLifecycleError(
                f"INV-ARKHE-09: adaptador '{clean_id}' não promovido no ModelRegistry.",
                reason="adapter_not_promoted",
            )
        record = self._adapter_promotions[clean_id]
        if expected_adapter_sha256 is not None:
            norm_exp = _normalize_digest_hex(expected_adapter_sha256)
            if norm_exp is None or not hmac.compare_digest(norm_exp, record.adapter_sha256):
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09: expected_adapter_sha256 diverge do adaptador promovido.",
                    reason=REASON_ADAPTER_WEIGHTS_SHA256_MISMATCH,
                )
        effective_bytes = (
            adapter_bytes if adapter_bytes is not None else self._adapter_weights.get(clean_id)
        )
        if effective_bytes is not None:
            actual_sha = compute_weights_sha256(effective_bytes)
            if not hmac.compare_digest(actual_sha, record.adapter_sha256):
                raise ModelRegistryLifecycleError(
                    "INV-ARKHE-09: integridade dos bytes do adaptador adulterada.",
                    reason=REASON_ADAPTER_WEIGHTS_SHA256_MISMATCH,
                )
        return record


@dataclass(frozen=True)
class FineTunedAdapterPromotionRecord:
    """Registro auditável e fail-closed de promoção de adaptador SFT/QLoRA/DPO no `ModelRegistry`."""

    adapter_id: str
    method: str
    base_model_id: str
    base_model_digest: str
    tokenizer_digest: str
    f1_dataset_digest: str
    adapter_sha256: str
    promotion_decision_digest: str
    promoted_at: int
    promoted_by: str
    global_agi_validated: bool = False
    aibom_digest: str | None = None
    algorithm_card_digest: str | None = None
    derived_epistemic_state: str | None = None
    generalization_hypothesis_digest: str | None = None
    generalization_gate_passed: bool = False
    training_data_provenance_digest: str | None = None
    versioned_data_card_digest: str | None = None


__all__ = [
    "CANONICAL_SCALE_LADDER",
    "DEFAULT_ROPE_THETA",
    "PRETRAINING_PIPELINE_VERSION",
    "QAT_SCHEME_LABEL",
    "QAT_WEIGHT_BITS",
    "REASON_ADAPTER_WEIGHTS_SHA256_MISMATCH",
    "REASON_AIBOM_BYPASS_FORBIDDEN",
    "REASON_BASE_MODEL_DIGEST_MISMATCH",
    "REASON_F1_DATASET_DIGEST_MISMATCH",
    "REASON_FINETUNING_EVAL_CONTAMINATION_DETECTED",
    "REASON_MUP_EVIDENCE_DIGEST_MANIFEST_MISMATCH",
    "REASON_SHARD_REPORT_DIGEST_MANIFEST_MISMATCH",
    "REASON_TOKENIZER_DIGEST_BUNDLE_MISMATCH",
    "REASON_TOKENIZER_DIGEST_MANIFEST_MISMATCH",
    "SCALE_TIER_BLUEPRINTS",
    "FineTunedAdapterPromotionRecord",
    "PretrainingLadderResult",
    "PretrainingModelRegistry",
    "PretrainingStageArtifact",
    "ScaleTierBlueprint",
    "run_pretraining_ladder_10m_to_1b",
    "run_pretraining_tier",
    "serialize_weights_deterministic",
]
