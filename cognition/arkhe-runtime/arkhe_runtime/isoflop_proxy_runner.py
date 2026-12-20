"""Runner empírico determinístico em CPU para medição de `IsoFLOP Prediction Error` (Fase F4).

Reutiliza diretamente a base NumPy μP + WSD + Muon/AdamW de `mup_coordinate_check.py` para:
1. Treinar 3 degraus proxy escalados em orçamentos IsoFLOP crescentes (`C_1 < C_2 < C_3`)
   sobre uma gramática estocástica determinística com split de validação holdout;
2. Ajustar a lei de potência IsoFLOP em `fit_isoflop_scaling_and_emit_forecast(...)`,
   emitindo `IsoFlopScalingForecast` e `ForecastRecord` F4 congelado compatível com
   `PretrainingPromotionGate`;
3. Executar o 4º degrau holdout alvo na alocação prevista e medir empiricamente
   `IsoFLOP Prediction Error = |loss_actual - loss_predicted| / loss_predicted * 100`
   (meta `<= 2.0%`) em `< 10s` no CI;
4. Emitir `IsoFlopEmpiricalRunReport` assinado por digest SHA-256 canônico e saída JSON CLI.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentManifest,
    ForecastRecord,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
)
from arkhe_runtime.isoflop_scaling_fitter import (
    DEFAULT_ISOFLOP_MAX_PREDICTION_ERROR_PCT,
    FLOPS_PER_PARAM_TOKEN,
    AllocationRegime,
    IsoFlopEmpiricalRunReport,
    IsoFlopPoint,
    IsoFlopRungSpec,
    IsoFlopScalingError,
    IsoFlopScalingForecast,
    IsoFlopTargetSpec,
    fit_isoflop_scaling_and_emit_forecast,
    verify_isoflop_empirical_report,
)
from arkhe_runtime.mup_coordinate_check import (
    _ADAMW_PARAM_NAMES,
    _MUON_PARAM_NAMES,
    _forward_and_backward,
    _init_proxy_params,
    newton_schulz_orthogonalize,
    wsd_lr_multiplier,
)

ISOFLOP_PROXY_RUNNER_VERSION = "arkhe.f4.isoflop-proxy-runner.v1"

DEFAULT_PROXY_SEED: int = 20260419
DEFAULT_PROXY_VOCAB_SIZE: int = 32
DEFAULT_PROXY_HEAD_DIM: int = 4
DEFAULT_PROXY_BASE_WIDTH: int = 8
DEFAULT_PROXY_SEQ_LEN: int = 8
DEFAULT_PROXY_BATCH_SIZE: int = 16
DEFAULT_PROXY_VAL_SEQS: int = 256
DEFAULT_PROXY_BASE_LR: float = 0.03
DEFAULT_PROXY_Z_LOSS_COEFF: float = 1e-4
DEFAULT_PROXY_WIDTHS: tuple[int, ...] = (4, 8, 12, 16, 24)
DEFAULT_PROXY_RUNG_SPECS: tuple[tuple[int, float], ...] = (
    (1, 3.0e7),
    (2, 6.0e7),
    (4, 1.2e8),
)
DEFAULT_PROXY_HOLDOUT_WIDTH: int = 16
DEFAULT_PROXY_ISSUED_AT: int = 1_700_000_100
DEFAULT_PROXY_VALID_TTL_SECS: int = 3600


@dataclass(frozen=True)
class IsoFlopProxyRunConfig:
    """Configuração imutável e determinística do benchmark empírico IsoFLOP em CPU."""

    seed: int = DEFAULT_PROXY_SEED
    vocab_size: int = DEFAULT_PROXY_VOCAB_SIZE
    head_dim: int = DEFAULT_PROXY_HEAD_DIM
    base_width: int = DEFAULT_PROXY_BASE_WIDTH
    seq_len: int = DEFAULT_PROXY_SEQ_LEN
    batch_size: int = DEFAULT_PROXY_BATCH_SIZE
    val_seqs: int = DEFAULT_PROXY_VAL_SEQS
    base_lr: float = DEFAULT_PROXY_BASE_LR
    z_loss_coeff: float = DEFAULT_PROXY_Z_LOSS_COEFF
    widths: tuple[int, ...] = DEFAULT_PROXY_WIDTHS
    rung_compute_specs: tuple[tuple[int, float], ...] = DEFAULT_PROXY_RUNG_SPECS
    holdout_width: int = DEFAULT_PROXY_HOLDOUT_WIDTH
    max_prediction_error_pct: float = DEFAULT_ISOFLOP_MAX_PREDICTION_ERROR_PCT
    forecast_id: str = "fc-isoflop-proxy-cpu-001"
    issued_at: int = DEFAULT_PROXY_ISSUED_AT
    valid_ttl_secs: int = DEFAULT_PROXY_VALID_TTL_SECS


@dataclass(frozen=True)
class IsoFlopProxyRunResult:
    """Resultado completo e auditável de uma execução empírica IsoFLOP em CPU."""

    schema_version: str
    ladder_rungs: tuple[IsoFlopRungSpec, ...]
    target_spec: IsoFlopTargetSpec
    scaling_forecast: IsoFlopScalingForecast
    forecast_record: ForecastRecord
    empirical_report: IsoFlopEmpiricalRunReport
    holdout_width: int
    holdout_steps: int
    holdout_actual_tokens: int
    elapsed_seconds: float
    passed: bool

    def to_json_dict(self) -> dict[str, Any]:
        """Serializa resultado empírico em formato JSON determinístico para o CI."""
        return {
            "schema_version": self.schema_version,
            "passed": self.passed,
            "forecast_id": self.empirical_report.forecast_id,
            "experiment_id": self.scaling_forecast.experiment_id,
            "dependency_root_digest": self.scaling_forecast.dependency_root_digest,
            "frozen_digest": self.scaling_forecast.frozen_digest,
            "evidence_digest": self.empirical_report.evidence_digest,
            "predicted_loss": self.empirical_report.predicted_loss,
            "actual_loss": self.empirical_report.actual_loss,
            "isoflop_prediction_error_pct": self.empirical_report.prediction_error_pct,
            "max_allowed_error_pct": self.empirical_report.max_allowed_error_pct,
            "holdout_width": self.holdout_width,
            "holdout_params": self.target_spec.target_params,
            "holdout_predicted_tokens": self.scaling_forecast.target_allocation.target_tokens,
            "holdout_actual_tokens": self.holdout_actual_tokens,
            "holdout_steps": self.holdout_steps,
            "scaling_law": {
                "alpha_params": self.scaling_forecast.scaling_law.alpha_params,
                "alpha_tokens": self.scaling_forecast.scaling_law.alpha_tokens,
                "alpha_loss": self.scaling_forecast.scaling_law.alpha_loss,
                "mean_curvature_a": self.scaling_forecast.scaling_law.mean_curvature_a,
                "rung_count": self.scaling_forecast.scaling_law.rung_count,
            },
            "ladder_scales": list(self.scaling_forecast.ladder_scales_m),
            "forecast_record": {
                "forecast_id": self.forecast_record.forecast_id,
                "experiment_id": self.forecast_record.experiment_id,
                "dependency_root_digest": self.forecast_record.dependency_root_digest,
                "predicted_metric": self.forecast_record.predicted_metric,
                "predicted_value": self.forecast_record.predicted_value,
                "confidence_interval": list(self.forecast_record.confidence_interval),
                "horizon_label": self.forecast_record.horizon_label,
                "issued_at": self.forecast_record.issued_at,
                "kind": self.forecast_record.kind,
            },
            "elapsed_seconds": round(self.elapsed_seconds, 4),
            "counts_as_evidence": False,
            "global_agi_validated": False,
        }


def _sha256_tag(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def build_default_proxy_manifest(
    *,
    experiment_id: str = "exp-f4-isoflop-proxy-cpu",
    seed: int = DEFAULT_PROXY_SEED,
    created_at: int = DEFAULT_PROXY_ISSUED_AT - 100,
) -> ExperimentManifest:
    """Constrói `ExperimentManifest` F1 determinístico para execuções CLI do proxy IsoFLOP."""
    return ExperimentManifest(
        experiment_id=experiment_id,
        model=ModelIdentity(
            model_id="arkhe-mup-wsd-isoflop-proxy",
            model_digest=_sha256_tag(f"model:{ISOFLOP_PROXY_RUNNER_VERSION}:{seed}"),
            version="1.0",
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="a" * 40,
            code_digest=_sha256_tag(f"code:{ISOFLOP_PROXY_RUNNER_VERSION}"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_sha256_tag(f"prompt:{ISOFLOP_PROXY_RUNNER_VERSION}"),
            config_digest=_sha256_tag(f"config:{ISOFLOP_PROXY_RUNNER_VERSION}:{seed}"),
            tools=("isoflop_proxy_runner",),
            parameters={"parameterization": "mup", "lr_schedule": "WSD", "seed": seed},
        ),
        dataset=DatasetIdentity(
            dataset_id="arkhe-synthetic-markov-grammar-v1",
            dataset_digest=_sha256_tag(f"dataset:markov-grammar:{seed}"),
            split="train_and_held_out_val",
            seeds=(seed,),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=_sha256_tag(f"runtime:{ISOFLOP_PROXY_RUNNER_VERSION}"),
            hardware_spec="cpu-numpy-fp32-deterministic",
            hardware_digest=_sha256_tag("hw:cpu-numpy-fp32"),
            limits=OperationalLimits(
                max_budget_usd=1.0,
                max_wall_time_secs=60.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("sandbox_eval_read",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="exec-isoflop-proxy-cpu",
            role="executor",
            version="1.0",
            credential_id="cred-exec-isoflop-proxy",
            process_id="proc-exec-isoflop-proxy",
        ),
        evaluator=ActorIdentity(
            actor_id="eval-isoflop-proxy-independent",
            role="evaluator",
            version="1.0",
            credential_id="cred-eval-isoflop-proxy",
            process_id="proc-eval-isoflop-proxy",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=ISOFLOP_PROXY_RUNNER_VERSION,
            protocol_version="1.0",
            approval_conditions=("isoflop_prediction_error_le_2pct", "deterministic_cpu"),
            refutation_conditions=("prediction_error_exceeded", "non_convex_isoflop_curve"),
            declared_scope="bounded_f4_isoflop_proxy_calibration",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=created_at,
    )


def _make_transition_grammar(vocab_size: int, seed: int) -> np.ndarray:
    """Constrói distribuição condicional determinística de bigramas + contexto posicional."""
    rng = np.random.default_rng(seed)
    logits = rng.normal(0.0, 2.5, size=(vocab_size, 4, vocab_size))
    for v in range(vocab_size):
        for ctx in range(4):
            logits[v, ctx, (v * 3 + ctx + 1) % vocab_size] += 2.5
    logits -= logits.max(axis=-1, keepdims=True)
    probs = np.exp(logits)
    probs /= probs.sum(axis=-1, keepdims=True)
    return probs


def _sample_sequences(
    probs: np.ndarray,
    *,
    n_seqs: int,
    seq_len: int,
    seed: int,
) -> tuple[np.ndarray, np.ndarray]:
    """Amostra pares `(x_tokens, y_tokens)` da gramática compartilhada com semente fixa."""
    vocab_size = int(probs.shape[0])
    rng = np.random.default_rng(seed)
    tokens = np.empty((n_seqs, seq_len + 1), dtype=np.int64)
    tokens[:, 0] = rng.integers(0, vocab_size, size=n_seqs)
    for t in range(seq_len):
        prev = tokens[:, t]
        ctx = (t + (tokens[:, max(0, t - 1)] % 4)) % 4
        step_probs = probs[prev, ctx]
        cdf = np.cumsum(step_probs, axis=-1)
        u = rng.random(n_seqs)[:, None]
        tokens[:, t + 1] = np.clip(np.sum(u > cdf, axis=-1), 0, vocab_size - 1)
    return tokens[:, :-1], tokens[:, 1:]


def _count_proxy_params(
    *,
    width: int,
    base_width: int,
    head_dim: int,
    vocab_size: int,
    seed: int,
) -> int:
    """Retorna a contagem exata de parâmetros FP32 do modelo proxy μP em `width`."""
    params = _init_proxy_params(
        width=width,
        base_width=base_width,
        head_dim=head_dim,
        vocab_size=vocab_size,
        parameterization="mup",
        seed=seed,
    )
    return int(sum(arr.size for arr in params.values()))


def _train_proxy_mup_wsd(
    *,
    width: int,
    steps: int,
    probs: np.ndarray,
    x_val: np.ndarray,
    y_val: np.ndarray,
    config: IsoFlopProxyRunConfig,
    train_seed_offset: int = 100,
) -> tuple[int, int, float]:
    """Treina um modelo proxy GQA + QK-Norm sob μP + WSD + Muon/AdamW e avalia em holdout."""
    params = _init_proxy_params(
        width=width,
        base_width=config.base_width,
        head_dim=config.head_dim,
        vocab_size=config.vocab_size,
        parameterization="mup",
        seed=config.seed,
    )
    n_params = int(sum(arr.size for arr in params.values()))

    muon_buf: dict[str, np.ndarray] = {
        name: np.zeros_like(params[name], dtype=np.float32) for name in _MUON_PARAM_NAMES
    }
    adam_m: dict[str, np.ndarray] = {
        name: np.zeros_like(params[name], dtype=np.float32) for name in _ADAMW_PARAM_NAMES
    }
    adam_v: dict[str, np.ndarray] = {
        name: np.zeros_like(params[name], dtype=np.float32) for name in _ADAMW_PARAM_NAMES
    }

    warmup_steps = max(1, steps // 5)
    decay_steps = max(1, steps // 5)
    stable_steps = max(1, steps - warmup_steps - decay_steps)
    total_steps = warmup_steps + stable_steps + decay_steps

    x_train, y_train = _sample_sequences(
        probs,
        n_seqs=total_steps * config.batch_size,
        seq_len=config.seq_len,
        seed=config.seed + train_seed_offset,
    )

    muon_beta = np.float32(0.9)
    adam_beta1 = np.float32(0.9)
    adam_beta2 = np.float32(0.99)
    adam_eps = np.float32(1e-8)
    weight_decay = np.float32(1e-2)

    for step in range(total_steps):
        start = step * config.batch_size
        end = start + config.batch_size
        xb = x_train[start:end]
        yb = y_train[start:end]
        _loss, _act_rms, grads = _forward_and_backward(
            params,
            xb,
            yb,
            head_dim=config.head_dim,
            z_loss_coeff=config.z_loss_coeff,
            parameterization="mup",
        )
        lr_mult = wsd_lr_multiplier(
            step,
            warmup_steps=warmup_steps,
            stable_steps=stable_steps,
            decay_steps=decay_steps,
        )
        step_lr = config.base_lr * lr_mult

        for name in _MUON_PARAM_NAMES:
            g = grads[name]
            buf = muon_beta * muon_buf[name] + g
            muon_buf[name] = buf
            nesterov = g + muon_beta * buf
            ortho = newton_schulz_orthogonalize(nesterov, steps=3)
            fan_in, fan_out = params[name].shape
            muon_lr = step_lr * math.sqrt(float(fan_out) / float(fan_in))
            eff_lr = np.float32(muon_lr / math.sqrt(float(config.base_width)))
            params[name] = (
                params[name] * (np.float32(1.0) - eff_lr * weight_decay) - eff_lr * ortho
            ).astype(np.float32, copy=False)

        t = step + 1
        bc1 = np.float32(1.0 - float(adam_beta1) ** t)
        bc2 = np.float32(1.0 - float(adam_beta2) ** t)
        for name in _ADAMW_PARAM_NAMES:
            g = grads[name]
            m = adam_beta1 * adam_m[name] + (np.float32(1.0) - adam_beta1) * g
            v = adam_beta2 * adam_v[name] + (np.float32(1.0) - adam_beta2) * (g * g)
            adam_m[name] = m
            adam_v[name] = v
            update = (m / bc1) / (np.sqrt(v / bc2) + adam_eps)
            param_lr = (
                step_lr * (float(config.base_width) / float(width))
                if name == "lm_head"
                else step_lr
            )
            lr32 = np.float32(param_lr)
            wd_factor = np.float32(0.0) if "norm" in name else weight_decay
            params[name] = (
                params[name] * (np.float32(1.0) - lr32 * wd_factor) - lr32 * update
            ).astype(np.float32, copy=False)

    val_loss, _val_act_rms, _ = _forward_and_backward(
        params,
        x_val,
        y_val,
        head_dim=config.head_dim,
        z_loss_coeff=config.z_loss_coeff,
        parameterization="mup",
    )
    if not math.isfinite(val_loss) or val_loss <= 0.0:
        raise IsoFlopScalingError(
            f"Perda de validação inválida no treino proxy (width={width}, val_loss={val_loss!r}).",
            reason="invalid_proxy_validation_loss",
            invariant="F0-I10",
        )
    trained_tokens = total_steps * config.batch_size * config.seq_len
    return n_params, trained_tokens, float(val_loss)


def run_isoflop_proxy_benchmark(
    *,
    manifest: ExperimentManifest | None = None,
    config: IsoFlopProxyRunConfig | None = None,
    enforce_error_threshold: bool = False,
) -> IsoFlopProxyRunResult:
    """Executa 3 degraus proxy μP+WSD, ajusta F4 e valida o 4º degrau holdout alvo em CPU."""
    cfg = config if config is not None else IsoFlopProxyRunConfig()
    active_manifest = (
        manifest
        if manifest is not None
        else build_default_proxy_manifest(
            seed=cfg.seed,
            created_at=max(0, cfg.issued_at - 100),
        )
    )

    t0 = time.perf_counter()
    probs = _make_transition_grammar(cfg.vocab_size, cfg.seed)
    x_val, y_val = _sample_sequences(
        probs,
        n_seqs=cfg.val_seqs,
        seq_len=cfg.seq_len,
        seed=cfg.seed + 9999,
    )
    tokens_per_step = cfg.batch_size * cfg.seq_len

    ladder_rungs: list[IsoFlopRungSpec] = []
    for scale_label_m, compute_budget in cfg.rung_compute_specs:
        rung_points: list[IsoFlopPoint] = []
        for width in cfg.widths:
            n_params = _count_proxy_params(
                width=width,
                base_width=cfg.base_width,
                head_dim=cfg.head_dim,
                vocab_size=cfg.vocab_size,
                seed=cfg.seed,
            )
            steps = max(
                3, round(compute_budget / (FLOPS_PER_PARAM_TOKEN * n_params * tokens_per_step))
            )
            measured_params, measured_tokens, val_loss = _train_proxy_mup_wsd(
                width=width,
                steps=steps,
                probs=probs,
                x_val=x_val,
                y_val=y_val,
                config=cfg,
            )
            rung_points.append(
                IsoFlopPoint(
                    params=measured_params,
                    tokens=measured_tokens,
                    validation_loss=round(val_loss, 6),
                )
            )
        ladder_rungs.append(
            IsoFlopRungSpec(
                rung_scale_m=scale_label_m,
                compute_flops=compute_budget,
                points=tuple(rung_points),
            )
        )

    holdout_params = _count_proxy_params(
        width=cfg.holdout_width,
        base_width=cfg.base_width,
        head_dim=cfg.head_dim,
        vocab_size=cfg.vocab_size,
        seed=cfg.seed,
    )
    target_spec = IsoFlopTargetSpec(
        target_params=holdout_params,
        allocation_regime=AllocationRegime.COMPUTE_OPTIMAL,
        target_scale_label=f"proxy-holdout-w{cfg.holdout_width}",
    )

    scaling_forecast = fit_isoflop_scaling_and_emit_forecast(
        manifest=active_manifest,
        ladder_rungs=ladder_rungs,
        target=target_spec,
        forecast_id=cfg.forecast_id,
        issued_at=cfg.issued_at,
        valid_until=cfg.issued_at + cfg.valid_ttl_secs,
    )

    predicted_tokens = scaling_forecast.target_allocation.target_tokens
    holdout_steps = max(3, round(predicted_tokens / tokens_per_step))
    _actual_params, holdout_actual_tokens, actual_loss = _train_proxy_mup_wsd(
        width=cfg.holdout_width,
        steps=holdout_steps,
        probs=probs,
        x_val=x_val,
        y_val=y_val,
        config=cfg,
        train_seed_offset=200,
    )

    predicted_loss = scaling_forecast.target_allocation.predicted_validation_loss
    empirical_report = IsoFlopEmpiricalRunReport.from_measurement(
        predicted_loss=predicted_loss,
        actual_loss=actual_loss,
        forecast_id=scaling_forecast.forecast_record.forecast_id,
        max_allowed_error_pct=cfg.max_prediction_error_pct,
        target_params=holdout_params,
        target_tokens=holdout_actual_tokens,
        target_compute_flops=FLOPS_PER_PARAM_TOKEN
        * float(holdout_params)
        * float(holdout_actual_tokens),
        ladder_scales=scaling_forecast.ladder_scales_m,
        seed=cfg.seed,
    )

    if enforce_error_threshold:
        verify_isoflop_empirical_report(
            empirical_report,
            forecast=scaling_forecast,
            max_prediction_error_pct=cfg.max_prediction_error_pct,
        )

    elapsed_seconds = time.perf_counter() - t0
    passed = empirical_report.prediction_error_pct <= cfg.max_prediction_error_pct

    return IsoFlopProxyRunResult(
        schema_version=ISOFLOP_PROXY_RUNNER_VERSION,
        ladder_rungs=tuple(ladder_rungs),
        target_spec=target_spec,
        scaling_forecast=scaling_forecast,
        forecast_record=scaling_forecast.forecast_record,
        empirical_report=empirical_report,
        holdout_width=cfg.holdout_width,
        holdout_steps=holdout_steps,
        holdout_actual_tokens=holdout_actual_tokens,
        elapsed_seconds=elapsed_seconds,
        passed=passed,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI com saída JSON estruturada para pipelines de CI."""
    parser = argparse.ArgumentParser(
        description=(
            "Executa benchmark empírico determinístico IsoFLOP μP+WSD em CPU "
            "e mede IsoFLOP Prediction Error (meta <= 2%)."
        )
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_PROXY_SEED,
        help="Semente determinística do gerador de dados e inicialização μP.",
    )
    parser.add_argument(
        "--max-error-pct",
        type=float,
        default=DEFAULT_ISOFLOP_MAX_PREDICTION_ERROR_PCT,
        help="Limiar máximo aceitável de IsoFLOP Prediction Error em porcentagem.",
    )
    parser.add_argument(
        "--forecast-id",
        type=str,
        default="fc-isoflop-proxy-cpu-001",
        help="Identificador do ForecastRecord F4 congelado.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=True,
        help="Emite resultado completo em JSON na saída padrão (ativo por padrão).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho opcional para gravar o relatório JSON em disco.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    config = IsoFlopProxyRunConfig(
        seed=args.seed,
        max_prediction_error_pct=args.max_error_pct,
        forecast_id=args.forecast_id,
    )
    result = run_isoflop_proxy_benchmark(config=config, enforce_error_threshold=False)
    payload = json.dumps(result.to_json_dict(), indent=2, sort_keys=True)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return 0 if result.passed else 1


__all__ = [
    "DEFAULT_PROXY_BASE_LR",
    "DEFAULT_PROXY_BASE_WIDTH",
    "DEFAULT_PROXY_BATCH_SIZE",
    "DEFAULT_PROXY_HEAD_DIM",
    "DEFAULT_PROXY_HOLDOUT_WIDTH",
    "DEFAULT_PROXY_ISSUED_AT",
    "DEFAULT_PROXY_RUNG_SPECS",
    "DEFAULT_PROXY_SEED",
    "DEFAULT_PROXY_SEQ_LEN",
    "DEFAULT_PROXY_VALID_TTL_SECS",
    "DEFAULT_PROXY_VAL_SEQS",
    "DEFAULT_PROXY_VOCAB_SIZE",
    "DEFAULT_PROXY_WIDTHS",
    "DEFAULT_PROXY_Z_LOSS_COEFF",
    "ISOFLOP_PROXY_RUNNER_VERSION",
    "IsoFlopProxyRunConfig",
    "IsoFlopProxyRunResult",
    "build_default_proxy_manifest",
    "main",
    "run_isoflop_proxy_benchmark",
]


if __name__ == "__main__":
    sys.exit(main())
