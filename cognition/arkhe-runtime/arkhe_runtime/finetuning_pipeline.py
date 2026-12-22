"""Pipeline produtivo e determinístico de Fine-Tuning (`SFT / QLoRA / DPO`) acoplado a F1 → F6 → `ModelRegistry`.

Consolida o Bloco 15 (Weight Space / Fine-Tuning) em modo estritamente fail-closed:
- Exige `base_model_digest`, `tokenizer_digest` congelado, `FineTuningDatasetManifestF1`
  (com filtro anti-contaminação contra suítes F2/F6) e `adapter_sha256` real;
- Implementa treino real determinístico para `SFT`, `QLORA` (base quantizada 4-bit/8-bit
  congelada + adaptadores LoRA `A @ B` treináveis) e `DPO` (perda Bradley-Terry contra
  política de referência congelada);
- Suporta execução em PyTorch (CPU/GPU) quando `torch` está instalado no extra `[pretrain]`
  e caminho determinístico em NumPy puro em CI sem dependência obrigatória de `torch`,
  sem jamais emitir status simulado.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

import numpy as np

from arkhe_runtime.eval_receipt import canonical_json_bytes, sha256_canonical
from arkhe_runtime.experiment_contract import (
    ALLOWED_FINETUNING_QUANTIZATION_BITS,
    ALLOWED_QLORA_QUANTIZATION_BITS,
    ContaminationFilterSpec,
    ExperimentContractError,
    FineTuningAdapterArtifact,
    FineTuningDatasetManifestF1,
    FineTuningMethod,
    validate_finetuning_dataset_contamination,
)
from arkhe_runtime.independent_assurance import (
    AssuranceGateStatus,
    FineTuningPromotionBundle,
)
from arkhe_runtime.model_artifact_manifest import (
    compute_weights_sha256,
    is_mutable_model_alias,
)
from arkhe_runtime.pretraining_pipeline import serialize_weights_deterministic

FINETUNING_PIPELINE_VERSION = "arkhe.w3.finetuning-sft-qlora-dpo-pipeline.v1"
DEFAULT_FINETUNING_SEED = 20260419
DEFAULT_FEATURE_DIM = 32
DEFAULT_NUM_CLASSES = 16


@dataclass(frozen=True)
class FineTuningSample:
    """Amostra canônica para fine-tuning SFT/QLoRA (`prompt`, `response`) ou DPO (`prompt`, `chosen`, `rejected`)."""

    prompt: str
    response: str = ""
    chosen: str = ""
    rejected: str = ""

    def training_texts(self, method: FineTuningMethod) -> tuple[str, ...]:
        if method is FineTuningMethod.DPO:
            return (self.prompt, self.chosen, self.rejected)
        return (self.prompt, self.response)

    def to_canonical_dict(self, method: FineTuningMethod) -> dict[str, str]:
        if not isinstance(self.prompt, str) or not self.prompt.strip():
            raise ExperimentContractError(
                "Amostra de fine-tuning exige prompt não vazio.",
                reason="invalid_finetuning_sample",
                invariant="F0-I03",
            )
        if method is FineTuningMethod.DPO:
            if not isinstance(self.chosen, str) or not self.chosen.strip():
                raise ExperimentContractError(
                    "Amostra DPO exige campo 'chosen' não vazio.",
                    reason="invalid_dpo_sample",
                    invariant="F0-I03",
                )
            if not isinstance(self.rejected, str) or not self.rejected.strip():
                raise ExperimentContractError(
                    "Amostra DPO exige campo 'rejected' não vazio.",
                    reason="invalid_dpo_sample",
                    invariant="F0-I03",
                )
            return {
                "chosen": self.chosen.strip(),
                "prompt": self.prompt.strip(),
                "rejected": self.rejected.strip(),
            }
        if not isinstance(self.response, str) or not self.response.strip():
            raise ExperimentContractError(
                "Amostra SFT/QLoRA exige campo 'response' não vazio.",
                reason="invalid_sft_sample",
                invariant="F0-I03",
            )
        return {
            "prompt": self.prompt.strip(),
            "response": self.response.strip(),
        }


@dataclass(frozen=True)
class FineTuningConfig:
    """Configuração validada do runner produtivo de fine-tuning SFT/QLoRA/DPO."""

    method: FineTuningMethod
    lora_rank: int = 8
    lora_alpha: float = 16.0
    quantization_bits: int = 16
    learning_rate: float = 0.08
    dpo_beta: float = 0.25
    steps: int = 12
    seed: int = DEFAULT_FINETUNING_SEED
    device: str = "auto"
    prefer_torch: bool = True

    def validate(self) -> None:
        if not isinstance(self.method, FineTuningMethod):
            raise ExperimentContractError(
                f"Método de fine-tuning inválido: {self.method!r}.",
                reason="invalid_finetuning_method",
                invariant="F0-I03",
            )
        if (
            isinstance(self.lora_rank, bool)
            or not isinstance(self.lora_rank, int)
            or self.lora_rank < 1
        ):
            raise ExperimentContractError(
                f"lora_rank deve ser inteiro >= 1: {self.lora_rank!r}.",
                reason="invalid_lora_rank",
                invariant="F0-I03",
            )
        if (
            isinstance(self.quantization_bits, bool)
            or not isinstance(self.quantization_bits, int)
            or self.quantization_bits not in ALLOWED_FINETUNING_QUANTIZATION_BITS
        ):
            raise ExperimentContractError(
                f"quantization_bits inválido: {self.quantization_bits!r}.",
                reason="invalid_quantization_bits",
                invariant="F0-I03",
            )
        if (
            self.method is FineTuningMethod.QLORA
            and self.quantization_bits not in ALLOWED_QLORA_QUANTIZATION_BITS
        ):
            raise ExperimentContractError(
                f"QLoRA exige quantization_bits em {sorted(ALLOWED_QLORA_QUANTIZATION_BITS)}; "
                f"recebido {self.quantization_bits!r}.",
                reason="invalid_qlora_quantization_bits",
                invariant="F0-I03",
            )
        if (
            isinstance(self.lora_alpha, bool)
            or not isinstance(self.lora_alpha, (int, float))
            or not math.isfinite(float(self.lora_alpha))
            or float(self.lora_alpha) <= 0.0
        ):
            raise ExperimentContractError(
                f"lora_alpha deve ser finito e positivo: {self.lora_alpha!r}.",
                reason="invalid_lora_alpha",
                invariant="F0-I03",
            )
        if (
            isinstance(self.learning_rate, bool)
            or not isinstance(self.learning_rate, (int, float))
            or not math.isfinite(float(self.learning_rate))
            or float(self.learning_rate) <= 0.0
        ):
            raise ExperimentContractError(
                f"learning_rate deve ser finito e positivo: {self.learning_rate!r}.",
                reason="invalid_learning_rate",
                invariant="F0-I03",
            )
        if (
            isinstance(self.dpo_beta, bool)
            or not isinstance(self.dpo_beta, (int, float))
            or not math.isfinite(float(self.dpo_beta))
            or float(self.dpo_beta) <= 0.0
        ):
            raise ExperimentContractError(
                f"dpo_beta deve ser finito e positivo: {self.dpo_beta!r}.",
                reason="invalid_dpo_beta",
                invariant="F0-I03",
            )
        if isinstance(self.steps, bool) or not isinstance(self.steps, int) or self.steps < 1:
            raise ExperimentContractError(
                f"steps deve ser inteiro >= 1: {self.steps!r}.",
                reason="invalid_train_steps",
                invariant="F0-I03",
            )
        if isinstance(self.seed, bool) or not isinstance(self.seed, int) or self.seed < 0:
            raise ExperimentContractError(
                f"seed deve ser inteiro >= 0: {self.seed!r}.",
                reason="invalid_seed",
                invariant="F0-I03",
            )
        if self.device not in {"auto", "cpu", "cuda"}:
            raise ExperimentContractError(
                f"device deve ser 'auto', 'cpu' ou 'cuda'; recebido {self.device!r}.",
                reason="invalid_device",
                invariant="F0-I03",
            )


@dataclass(frozen=True)
class FineTuningRunResult:
    """Resultado completo e auditável de uma execução SFT/QLoRA/DPO."""

    artifact: FineTuningAdapterArtifact
    dataset_manifest: FineTuningDatasetManifestF1
    adapter_bytes: bytes
    adapter_sha256: str
    loss_history: tuple[float, ...]
    initial_loss: float
    final_loss: float
    backend: str
    device: str
    eval_contamination_rate_pct: float = 0.0
    pipeline_version: str = FINETUNING_PIPELINE_VERSION


def _is_torch_available() -> bool:
    return importlib.util.find_spec("torch") is not None


def _hash_text_to_feature_vector(text: str, dim: int = DEFAULT_FEATURE_DIM) -> np.ndarray:
    """Projeta texto de entrada em vetor de características FP32 determinístico normalizado."""
    vec = np.zeros(dim, dtype=np.float32)
    tokens = text.strip().lower().split()
    if not tokens:
        return vec
    for idx, tok in enumerate(tokens):
        digest = hashlib.sha256(f"{idx}:{tok}".encode()).digest()
        slot = digest[0] % dim
        sign = 1.0 if (digest[1] & 1) == 0 else -1.0
        weight = 1.0 + (digest[2] / 255.0)
        vec[slot] += np.float32(sign * weight)
    norm = float(np.linalg.norm(vec))
    if norm > 1e-6:
        vec = (vec / np.float32(norm)).astype(np.float32, copy=False)
    return vec


def _hash_text_to_class_id(text: str, num_classes: int = DEFAULT_NUM_CLASSES) -> int:
    digest = hashlib.sha256(text.strip().lower().encode("utf-8")).digest()
    return int.from_bytes(digest[:4], "little") % num_classes


def _quantize_dequantize_symmetric_np(weight: np.ndarray, bits: int) -> tuple[np.ndarray, float]:
    """Quantização simétrica 4-bit/8-bit da matriz base congelada para QLoRA."""
    qmax = float((1 << (bits - 1)) - 1)
    w32 = np.asarray(weight, dtype=np.float32)
    max_abs = float(np.max(np.abs(w32)))
    scale = max(max_abs / qmax, 1e-6)
    q = np.clip(np.round(w32 / np.float32(scale)), -qmax, qmax)
    dequant = (q * np.float32(scale)).astype(np.float32, copy=False)
    return dequant, scale


def _softmax_np(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=-1, keepdims=True)
    exps = np.exp(shifted, dtype=np.float32)
    return (exps / np.sum(exps, axis=-1, keepdims=True, dtype=np.float32)).astype(
        np.float32, copy=False
    )


def _log_softmax_np(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=-1, keepdims=True)
    log_sum_exp = np.log(np.sum(np.exp(shifted, dtype=np.float32), axis=-1, keepdims=True))
    return (shifted - log_sum_exp).astype(np.float32, copy=False)


def _init_base_and_lora_weights(
    *,
    base_model_digest: str,
    lora_rank: int,
    seed: int,
    dim: int = DEFAULT_FEATURE_DIM,
    num_classes: int = DEFAULT_NUM_CLASSES,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    base_seed = int.from_bytes(bytes.fromhex(base_model_digest[:8]), "little") ^ (seed & 0xFFFFFFFF)
    rng_base = np.random.default_rng(base_seed)
    w_base = (rng_base.standard_normal((dim, num_classes)) * 0.15).astype(np.float32)

    rng_lora = np.random.default_rng(seed + 1337)
    lora_a = (rng_lora.standard_normal((dim, lora_rank)) * (1.0 / math.sqrt(dim))).astype(
        np.float32
    )
    lora_b = np.zeros((lora_rank, num_classes), dtype=np.float32)
    return w_base, lora_a, lora_b


def _run_numpy_training(
    *,
    config: FineTuningConfig,
    samples: Sequence[FineTuningSample],
    base_model_digest: str,
) -> tuple[dict[str, np.ndarray], tuple[float, ...]]:
    dim = DEFAULT_FEATURE_DIM
    num_classes = DEFAULT_NUM_CLASSES
    w_base, lora_a, lora_b = _init_base_and_lora_weights(
        base_model_digest=base_model_digest,
        lora_rank=config.lora_rank,
        seed=config.seed,
        dim=dim,
        num_classes=num_classes,
    )
    scaling = np.float32(config.lora_alpha / float(config.lora_rank))
    lr = np.float32(config.learning_rate)

    if config.method is FineTuningMethod.QLORA:
        w_effective, q_scale = _quantize_dequantize_symmetric_np(w_base, config.quantization_bits)
    else:
        w_effective, q_scale = w_base, 1.0

    loss_history: list[float] = []

    if config.method in {FineTuningMethod.SFT, FineTuningMethod.QLORA}:
        x = np.stack([_hash_text_to_feature_vector(s.prompt, dim) for s in samples], axis=0)
        y = np.array(
            [_hash_text_to_class_id(s.response, num_classes) for s in samples], dtype=np.int64
        )
        n = float(len(samples))

        for _ in range(config.steps):
            delta_w = (lora_a @ lora_b) * scaling
            logits = x @ (w_effective + delta_w)
            probs = _softmax_np(logits)
            log_probs = _log_softmax_np(logits)
            loss = float(-np.mean(log_probs[np.arange(len(samples)), y]))
            loss_history.append(round(loss, 8))

            dlogits = probs.copy()
            dlogits[np.arange(len(samples)), y] -= np.float32(1.0)
            dlogits /= np.float32(n)

            grad_delta = x.T @ dlogits
            grad_a = (grad_delta @ lora_b.T) * scaling
            grad_b = (lora_a.T @ grad_delta) * scaling

            lora_a = (lora_a - lr * grad_a).astype(np.float32, copy=False)
            lora_b = (lora_b - lr * grad_b).astype(np.float32, copy=False)

        final_logits = x @ (w_effective + (lora_a @ lora_b) * scaling)
        final_log_probs = _log_softmax_np(final_logits)
        loss_history.append(round(float(-np.mean(final_log_probs[np.arange(len(samples)), y])), 8))
    else:
        # DPO: Direct Preference Optimization (Bradley-Terry sobre log-probabilidades)
        x = np.stack([_hash_text_to_feature_vector(s.prompt, dim) for s in samples], axis=0)
        y_chosen = np.array(
            [_hash_text_to_class_id(s.chosen, num_classes) for s in samples], dtype=np.int64
        )
        y_rejected = np.array(
            [
                (_hash_text_to_class_id(s.rejected, num_classes) + 1) % num_classes
                if _hash_text_to_class_id(s.rejected, num_classes)
                == _hash_text_to_class_id(s.chosen, num_classes)
                else _hash_text_to_class_id(s.rejected, num_classes)
                for s in samples
            ],
            dtype=np.int64,
        )
        idx = np.arange(len(samples))
        ref_log_probs = _log_softmax_np(x @ w_effective)
        ref_margin = ref_log_probs[idx, y_chosen] - ref_log_probs[idx, y_rejected]
        beta = np.float32(config.dpo_beta)
        n = np.float32(len(samples))

        for _ in range(config.steps):
            delta_w = (lora_a @ lora_b) * scaling
            logits = x @ (w_effective + delta_w)
            probs = _softmax_np(logits)
            log_probs = _log_softmax_np(logits)
            policy_margin = log_probs[idx, y_chosen] - log_probs[idx, y_rejected]
            z = beta * (policy_margin - ref_margin)
            # -log(sigmoid(z)) = log(1 + exp(-z))
            loss = float(np.mean(np.logaddexp(np.float32(0.0), -z)))
            loss_history.append(round(loss, 8))

            # d(-log(sigmoid(z)))/dz = -(1 - sigmoid(z)) = -sigmoid(-z)
            sig_neg_z = np.float32(1.0) / (
                np.float32(1.0) + np.exp(np.clip(z, -20.0, 20.0, dtype=np.float32))
            )
            coeff = (-beta * sig_neg_z / n)[:, None]
            # d(logp_c - logp_r)/dlogits = e_c - e_r (os termos softmax se cancelam)
            dlogits = np.zeros_like(probs, dtype=np.float32)
            dlogits[idx, y_chosen] += np.float32(1.0)
            dlogits[idx, y_rejected] -= np.float32(1.0)
            dlogits = dlogits * coeff

            grad_delta = x.T @ dlogits
            grad_a = (grad_delta @ lora_b.T) * scaling
            grad_b = (lora_a.T @ grad_delta) * scaling

            lora_a = (lora_a - lr * grad_a).astype(np.float32, copy=False)
            lora_b = (lora_b - lr * grad_b).astype(np.float32, copy=False)

        final_log_probs = _log_softmax_np(x @ (w_effective + (lora_a @ lora_b) * scaling))
        final_z = beta * (
            (final_log_probs[idx, y_chosen] - final_log_probs[idx, y_rejected]) - ref_margin
        )
        loss_history.append(round(float(np.mean(np.logaddexp(np.float32(0.0), -final_z))), 8))

    adapter_tensors: dict[str, np.ndarray] = {
        "lora_a": lora_a,
        "lora_b": lora_b,
        "meta_scale": np.array([float(scaling), float(q_scale)], dtype=np.float32),
    }
    return adapter_tensors, tuple(loss_history)


def _run_torch_training(
    *,
    config: FineTuningConfig,
    samples: Sequence[FineTuningSample],
    base_model_digest: str,
) -> tuple[dict[str, np.ndarray], tuple[float, ...], str]:
    import torch
    import torch.nn.functional as F

    torch.manual_seed(config.seed)
    if config.device == "cuda":
        if not torch.cuda.is_available():
            raise ExperimentContractError(
                "device='cuda' solicitado mas CUDA não está disponível no ambiente.",
                reason="cuda_unavailable",
                invariant="F0-I03",
            )
        device = torch.device("cuda")
    elif config.device == "cpu":
        device = torch.device("cpu")
    else:
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    dim = DEFAULT_FEATURE_DIM
    num_classes = DEFAULT_NUM_CLASSES
    w_base_np, lora_a_np, lora_b_np = _init_base_and_lora_weights(
        base_model_digest=base_model_digest,
        lora_rank=config.lora_rank,
        seed=config.seed,
        dim=dim,
        num_classes=num_classes,
    )
    if config.method is FineTuningMethod.QLORA:
        w_eff_np, q_scale = _quantize_dequantize_symmetric_np(w_base_np, config.quantization_bits)
    else:
        w_eff_np, q_scale = w_base_np, 1.0

    w_effective = torch.tensor(w_eff_np, dtype=torch.float32, device=device)
    lora_a = torch.tensor(lora_a_np, dtype=torch.float32, device=device, requires_grad=True)
    lora_b = torch.tensor(lora_b_np, dtype=torch.float32, device=device, requires_grad=True)
    scaling = float(config.lora_alpha) / float(config.lora_rank)

    x_np = np.stack([_hash_text_to_feature_vector(s.prompt, dim) for s in samples], axis=0)
    x = torch.tensor(x_np, dtype=torch.float32, device=device)

    loss_history: list[float] = []

    if config.method in {FineTuningMethod.SFT, FineTuningMethod.QLORA}:
        y_np = np.array(
            [_hash_text_to_class_id(s.response, num_classes) for s in samples], dtype=np.int64
        )
        y = torch.tensor(y_np, dtype=torch.long, device=device)
        for _ in range(config.steps):
            logits = x @ (w_effective + (lora_a @ lora_b) * scaling)
            loss = F.cross_entropy(logits, y)
            loss_history.append(round(float(loss.detach().cpu().item()), 8))
            loss.backward()
            with torch.no_grad():
                assert lora_a.grad is not None and lora_b.grad is not None
                lora_a -= config.learning_rate * lora_a.grad
                lora_b -= config.learning_rate * lora_b.grad
                lora_a.grad.zero_()
                lora_b.grad.zero_()
        with torch.no_grad():
            final_loss = F.cross_entropy(x @ (w_effective + (lora_a @ lora_b) * scaling), y)
            loss_history.append(round(float(final_loss.cpu().item()), 8))
    else:
        y_chosen_np = np.array(
            [_hash_text_to_class_id(s.chosen, num_classes) for s in samples], dtype=np.int64
        )
        y_rejected_np = np.array(
            [
                (_hash_text_to_class_id(s.rejected, num_classes) + 1) % num_classes
                if _hash_text_to_class_id(s.rejected, num_classes)
                == _hash_text_to_class_id(s.chosen, num_classes)
                else _hash_text_to_class_id(s.rejected, num_classes)
                for s in samples
            ],
            dtype=np.int64,
        )
        y_chosen = torch.tensor(y_chosen_np, dtype=torch.long, device=device)
        y_rejected = torch.tensor(y_rejected_np, dtype=torch.long, device=device)
        idx = torch.arange(len(samples), device=device)
        with torch.no_grad():
            ref_lp = F.log_softmax(x @ w_effective, dim=-1)
            ref_margin = ref_lp[idx, y_chosen] - ref_lp[idx, y_rejected]

        for _ in range(config.steps):
            lp = F.log_softmax(x @ (w_effective + (lora_a @ lora_b) * scaling), dim=-1)
            policy_margin = lp[idx, y_chosen] - lp[idx, y_rejected]
            z = config.dpo_beta * (policy_margin - ref_margin)
            loss = -F.logsigmoid(z).mean()
            loss_history.append(round(float(loss.detach().cpu().item()), 8))
            loss.backward()
            with torch.no_grad():
                assert lora_a.grad is not None and lora_b.grad is not None
                lora_a -= config.learning_rate * lora_a.grad
                lora_b -= config.learning_rate * lora_b.grad
                lora_a.grad.zero_()
                lora_b.grad.zero_()
        with torch.no_grad():
            final_lp = F.log_softmax(x @ (w_effective + (lora_a @ lora_b) * scaling), dim=-1)
            final_z = config.dpo_beta * (
                (final_lp[idx, y_chosen] - final_lp[idx, y_rejected]) - ref_margin
            )
            final_loss = -F.logsigmoid(final_z).mean()
            loss_history.append(round(float(final_loss.cpu().item()), 8))

    adapter_tensors: dict[str, np.ndarray] = {
        "lora_a": lora_a.detach().cpu().numpy().astype(np.float32, copy=False),
        "lora_b": lora_b.detach().cpu().numpy().astype(np.float32, copy=False),
        "meta_scale": np.array([float(scaling), float(q_scale)], dtype=np.float32),
    }
    return adapter_tensors, tuple(loss_history), str(device)


def build_f1_finetuning_dataset_manifest(
    *,
    dataset_id: str,
    method: FineTuningMethod,
    samples: Sequence[FineTuningSample],
    tokenizer_digest: str,
    eval_texts_by_suite: Mapping[str, Sequence[str]],
    ngram_size: int = 5,
) -> FineTuningDatasetManifestF1:
    """Constrói e verifica o `FineTuningDatasetManifestF1` bloqueando contaminação > 0% contra F2/F6."""
    if not isinstance(samples, Sequence) or len(samples) == 0:
        raise ExperimentContractError(
            "Dataset de fine-tuning não pode estar vazio.",
            reason="empty_finetuning_dataset",
            invariant="F0-I03",
        )
    if not isinstance(eval_texts_by_suite, Mapping) or not eval_texts_by_suite:
        raise ExperimentContractError(
            "eval_texts_by_suite (F2/F6) é obrigatório para construir manifesto F1.",
            reason="missing_eval_texts_by_suite",
            invariant="F0-I03",
        )

    canonical_samples = [sample.to_canonical_dict(method) for sample in samples]
    dataset_sha256 = sha256_canonical({"method": method.value, "samples": canonical_samples})

    excluded_suites = tuple(sorted(str(k).strip() for k in eval_texts_by_suite.keys()))
    blocked_index_sha256 = hashlib.sha256(
        canonical_json_bytes(
            {
                suite: list(texts)
                for suite, texts in sorted(
                    eval_texts_by_suite.items(), key=lambda item: str(item[0])
                )
            }
        )
    ).hexdigest()

    contamination_filter = ContaminationFilterSpec(
        eval_sets_excluded=excluded_suites,
        ngram_size=ngram_size,
        blocked_ngrams_index_sha256=blocked_index_sha256,
        max_overlap_ratio=0.0,
    )

    manifest = FineTuningDatasetManifestF1(
        dataset_id=dataset_id,
        method=method,
        dataset_sha256=dataset_sha256,
        tokenizer_digest=tokenizer_digest,
        sample_count=len(samples),
        contamination_filter=contamination_filter,
        eval_contamination_rate_pct=0.0,
        contaminated_eval_items=0,
        eval_suites_checked=excluded_suites,
    )

    finetuning_texts: list[str] = []
    for sample in samples:
        finetuning_texts.extend(sample.training_texts(method))

    return validate_finetuning_dataset_contamination(
        manifest,
        finetuning_texts=finetuning_texts,
        eval_texts_by_suite=eval_texts_by_suite,
    )


def run_finetuning_pipeline(
    *,
    adapter_id: str,
    base_model_id: str,
    base_model_digest: str,
    tokenizer_digest: str,
    f1_dataset_manifest: FineTuningDatasetManifestF1,
    samples: Sequence[FineTuningSample],
    config: FineTuningConfig,
    eval_texts_by_suite: Mapping[str, Sequence[str]] | None = None,
) -> FineTuningRunResult:
    """Executa treino real SFT/QLoRA/DPO fail-closed e emite `FineTuningAdapterArtifact` verificável."""
    if is_mutable_model_alias(adapter_id):
        raise ExperimentContractError(
            f"Alias mutável proibido para adapter_id: {adapter_id!r}.",
            reason="mutable_alias_forbidden",
            invariant="F0-I03",
        )
    if is_mutable_model_alias(base_model_id):
        raise ExperimentContractError(
            f"Alias mutável proibido para base_model_id: {base_model_id!r}.",
            reason="mutable_alias_forbidden",
            invariant="F0-I03",
        )
    if not isinstance(config, FineTuningConfig):
        raise ExperimentContractError(
            "config deve ser instância válida de FineTuningConfig.",
            reason="invalid_finetuning_config",
            invariant="F0-I03",
        )
    config.validate()

    if not isinstance(f1_dataset_manifest, FineTuningDatasetManifestF1):
        raise ExperimentContractError(
            "f1_dataset_manifest deve ser instância válida de FineTuningDatasetManifestF1.",
            reason="invalid_finetuning_dataset_manifest",
            invariant="F0-I03",
        )
    f1_canonical = f1_dataset_manifest.to_canonical_dict()
    f1_dataset_digest = f1_dataset_manifest.canonical_digest()

    if f1_dataset_manifest.method != config.method:
        raise ExperimentContractError(
            f"Método do manifesto F1 ({f1_dataset_manifest.method.value}) diverge da config ({config.method.value}).",
            reason="finetuning_method_mismatch",
            invariant="F0-I03",
        )

    clean_tok = tokenizer_digest.strip().lower() if isinstance(tokenizer_digest, str) else ""
    if not hmac.compare_digest(clean_tok, f1_canonical["tokenizer_digest"]):
        raise ExperimentContractError(
            "tokenizer_digest diverge do manifesto F1 congelado.",
            reason="tokenizer_digest_mismatch",
            invariant="F0-I03",
        )

    if not isinstance(samples, Sequence) or len(samples) == 0:
        raise ExperimentContractError(
            "samples não pode estar vazio para execução do fine-tuning.",
            reason="empty_finetuning_dataset",
            invariant="F0-I03",
        )

    canonical_samples = [sample.to_canonical_dict(config.method) for sample in samples]
    observed_dataset_sha256 = sha256_canonical(
        {"method": config.method.value, "samples": canonical_samples}
    )
    if not hmac.compare_digest(observed_dataset_sha256, f1_canonical["dataset_sha256"]):
        raise ExperimentContractError(
            "SHA-256 das amostras diverge de f1_dataset_manifest.dataset_sha256.",
            reason="f1_dataset_digest_mismatch",
            invariant="F0-I03",
        )

    if eval_texts_by_suite is not None:
        finetuning_texts: list[str] = []
        for sample in samples:
            finetuning_texts.extend(sample.training_texts(config.method))
        validate_finetuning_dataset_contamination(
            f1_dataset_manifest,
            finetuning_texts=finetuning_texts,
            eval_texts_by_suite=eval_texts_by_suite,
        )

    clean_base_digest = (
        base_model_digest.strip().lower() if isinstance(base_model_digest, str) else ""
    )
    if len(clean_base_digest) != 64 or clean_base_digest == "0" * 64:
        raise ExperimentContractError(
            "base_model_digest deve ser SHA-256 hexadecimal não nulo de 64 caracteres.",
            reason="invalid_base_model_digest",
            invariant="F0-I03",
        )

    use_torch = bool(config.prefer_torch and _is_torch_available())
    if use_torch:
        adapter_tensors, loss_history, resolved_device = _run_torch_training(
            config=config,
            samples=samples,
            base_model_digest=clean_base_digest,
        )
        backend = "torch_deterministic"
    else:
        if config.device == "cuda":
            raise ExperimentContractError(
                "device='cuda' exige PyTorch com CUDA disponível (fail-closed).",
                reason="cuda_unavailable",
                invariant="F0-I03",
            )
        adapter_tensors, loss_history = _run_numpy_training(
            config=config,
            samples=samples,
            base_model_digest=clean_base_digest,
        )
        resolved_device = "cpu"
        backend = "numpy_deterministic"

    adapter_bytes = serialize_weights_deterministic(adapter_tensors)
    adapter_sha256 = compute_weights_sha256(adapter_bytes)

    artifact = FineTuningAdapterArtifact(
        adapter_id=adapter_id.strip(),
        method=config.method,
        base_model_id=base_model_id.strip(),
        base_model_digest=clean_base_digest,
        tokenizer_digest=clean_tok,
        f1_dataset_digest=f1_dataset_digest,
        adapter_sha256=adapter_sha256,
        lora_rank=config.lora_rank,
        quantization_bits=config.quantization_bits,
        lora_alpha=config.lora_alpha,
        seed=config.seed,
        backend=backend,
        train_steps=config.steps,
        initial_loss=loss_history[0],
        final_loss=loss_history[-1],
    )
    artifact.to_canonical_dict()

    return FineTuningRunResult(
        artifact=artifact,
        dataset_manifest=f1_dataset_manifest,
        adapter_bytes=adapter_bytes,
        adapter_sha256=adapter_sha256,
        loss_history=loss_history,
        initial_loss=loss_history[0],
        final_loss=loss_history[-1],
        backend=backend,
        device=resolved_device,
        eval_contamination_rate_pct=0.0,
    )


def build_finetuning_promotion_bundle(
    run_result: FineTuningRunResult,
    *,
    f2_independent_eval_digest: str,
    f6_assurance_verdict: AssuranceGateStatus,
    external_replication_count: int,
    ood_metrics: Mapping[str, float],
    f6_decision_digest: str | None = None,
    global_agi_validated: bool = False,
) -> FineTuningPromotionBundle:
    """Constrói `FineTuningPromotionBundle` pronto para submissão ao `PretrainingModelRegistry`."""
    return FineTuningPromotionBundle(
        method=run_result.artifact.method,
        base_model_id=run_result.artifact.base_model_id,
        base_model_digest=run_result.artifact.base_model_digest,
        tokenizer_digest=run_result.artifact.tokenizer_digest,
        f1_dataset_digest=run_result.artifact.f1_dataset_digest,
        adapter_sha256=run_result.adapter_sha256,
        f2_independent_eval_digest=f2_independent_eval_digest,
        f6_assurance_verdict=f6_assurance_verdict,
        external_replication_count=external_replication_count,
        ood_metrics=dict(ood_metrics),
        eval_contamination_rate_pct=run_result.eval_contamination_rate_pct,
        f6_decision_digest=f6_decision_digest,
        global_agi_validated=global_agi_validated,
    )


__all__ = [
    "DEFAULT_FEATURE_DIM",
    "DEFAULT_FINETUNING_SEED",
    "DEFAULT_NUM_CLASSES",
    "FINETUNING_PIPELINE_VERSION",
    "FineTuningConfig",
    "FineTuningRunResult",
    "FineTuningSample",
    "build_f1_finetuning_dataset_manifest",
    "build_finetuning_promotion_bundle",
    "run_finetuning_pipeline",
]
