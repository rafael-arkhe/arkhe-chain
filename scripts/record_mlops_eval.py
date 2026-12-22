#!/usr/bin/env python3
"""Wrapper CLI de ingestão MLOps pós-avaliação (`scripts/record_mlops_eval.py`).

Consome o `EvaluationReceipt` JSON produzido pelo `arkhe_runtime.eval_runner`,
registra a execução via `MlflowOrLocalTracker` e aplica o portão fail-closed
`evaluate_drift_envelope` sobre o `DriftEnvelope` configurado (`INV-ARKHE-MLOPS-01`).

Códigos de saída canônicos:
- `0` (`EXIT_OK`): recibo ingerido e veredito `DriftVerdictStatus.PASS`.
- `2` (`EXIT_DRIFT_REJECTED`): recibo ingerido e rejeitado fail-closed por `DriftEnvelope`.
- `1` (`EXIT_CONTRACT_ERROR`): erro de entrada, JSON inválido, adulteração ou violação de contrato.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
ARKHE_RUNTIME_DIR = REPO_ROOT / "cognition" / "arkhe-runtime"
if str(ARKHE_RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(ARKHE_RUNTIME_DIR))

from arkhe_runtime.eval_receipt import (  # noqa: E402
    METRIC_SCALE_E6,
    EvaluationReceipt,
    EvaluationReceiptError,
    EvaluatorKeyRegistry,
    canonical_json_bytes,
    verify_evaluation_receipt,
)
from arkhe_runtime.mlops_tracking import (  # noqa: E402
    DRIFT_ENVELOPE_SCHEMA_VERSION,
    DriftCheckVerdict,
    DriftEnvelope,
    EvalRunRecord,
    MlflowOrLocalTracker,
    MlopsConfigError,
    MlopsTrackingError,
    compute_dvc_manifest_sha256,
    evaluate_drift_envelope,
)

CLI_CONTRACT_VERSION = "arkhe.mlops.record-eval-cli.v1"
DEFAULT_EXPERIMENT_NAME = "arkhe-post-eval"
DEFAULT_MODEL_ID = "arkhe-runtime-checkpoint"
DEFAULT_DVC_CONFIG_PATH = REPO_ROOT / ".dvc" / "config"

EXIT_OK = 0
EXIT_CONTRACT_ERROR = 1
EXIT_DRIFT_REJECTED = 2

_ALLOWED_ENVELOPE_FIELDS: frozenset[str] = frozenset(
    {
        "max_latency_p99_ms",
        "max_latency_regression_pct",
        "max_embedding_drift_psi",
        "max_refusal_rate_delta",
        "min_rag_faithfulness",
        "max_cost_per_request_usd",
        "baseline_latency_p99_ms",
        "baseline_refusal_rate",
        "schema_version",
    }
)


def build_parser() -> argparse.ArgumentParser:
    """Constrói o parser CLI canônico (`--receipt`, `--envelope`, `--ledger`)."""
    parser = argparse.ArgumentParser(
        prog="record_mlops_eval.py",
        description=(
            "Ingere um EvaluationReceipt JSON produzido pelo eval_runner no "
            "MlflowOrLocalTracker e aplica o portão fail-closed de DriftEnvelope."
        ),
    )
    parser.add_argument(
        "--receipt",
        required=True,
        type=Path,
        help="Caminho do JSON de EvaluationReceipt (bruto ou wrapper do eval_runner).",
    )
    parser.add_argument(
        "--envelope",
        required=True,
        type=Path,
        help="Caminho do JSON de configuração do DriftEnvelope.",
    )
    parser.add_argument(
        "--ledger",
        required=True,
        type=Path,
        help="Caminho do ledger local JSONL (ou diretório) usado pelo MlflowOrLocalTracker.",
    )
    parser.add_argument(
        "--experiment-name",
        default=DEFAULT_EXPERIMENT_NAME,
        help=f"Nome do experimento MLOps (padrão: {DEFAULT_EXPERIMENT_NAME}).",
    )
    parser.add_argument(
        "--model-id",
        default=None,
        help="Identificador imutável do modelo avaliado.",
    )
    parser.add_argument(
        "--model-version",
        default=None,
        help="Versão imutável do modelo (aliases mutáveis como latest/prod são proibidos).",
    )
    parser.add_argument(
        "--commit-sha",
        default=None,
        help="Commit SHA (40 ou 64 hex) associado à execução de avaliação.",
    )
    parser.add_argument(
        "--dvc-config",
        type=Path,
        default=None,
        help="Caminho opcional de `.dvc/config` para vincular `dvc_manifest_sha256`.",
    )
    parser.add_argument(
        "--metrics-json",
        type=Path,
        default=None,
        help="Arquivo JSON opcional com métricas de serving/drift (ex.: latency_p99_ms, embedding_drift_psi).",
    )
    parser.add_argument(
        "--metric",
        action="append",
        default=[],
        metavar="CHAVE=VALOR",
        help="Sobrescrita/adição numérica de métrica no formato CHAVE=VALOR (repetível).",
    )
    parser.add_argument(
        "--trusted-pubkey",
        action="append",
        default=[],
        metavar="HEX64",
        help="Chave pública Ed25519 (64 hex) confiável para verificação criptográfica do recibo.",
    )
    parser.add_argument(
        "--verdict-out",
        type=Path,
        default=None,
        help="Caminho opcional de saída para persistir o DriftCheckVerdict canônico em JSON.",
    )
    parser.add_argument(
        "--tracking-uri",
        default=None,
        help="URI opcional do servidor MLflow (sobrepõe MLFLOW_TRACKING_URI).",
    )
    parser.add_argument(
        "--require-mlflow",
        action="store_true",
        help="Exige MLflow configurado e disponível em modo fail-closed.",
    )
    return parser


def _read_json_object(path: Path, *, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise MlopsTrackingError(
            f"Arquivo de {label} não encontrado: {path}",
            reason=f"missing_{label}_file",
        )
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MlopsTrackingError(
            f"Falha ao ler JSON de {label} em '{path}': {exc}",
            reason=f"invalid_{label}_json",
        ) from exc
    if not isinstance(parsed, dict):
        raise MlopsTrackingError(
            f"Arquivo de {label} em '{path}' deve conter um objeto JSON.",
            reason=f"invalid_{label}_json",
        )
    return parsed


def _parse_numeric_metrics(raw: Mapping[str, Any], *, source_label: str) -> dict[str, float]:
    metrics: dict[str, float] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not key.strip():
            raise MlopsTrackingError(
                f"Chave de métrica inválida em {source_label}: {key!r}.",
                reason="invalid_metric_key",
            )
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise MlopsTrackingError(
                f"Métrica '{key}' em {source_label} deve ser numérica; recebido {value!r}.",
                reason=f"invalid_metric_{key.strip()}",
            )
        fval = float(value)
        if not math.isfinite(fval):
            raise MlopsTrackingError(
                f"Métrica '{key}' em {source_label} deve ser finita; recebido {value!r}.",
                reason=f"non_finite_metric_{key.strip()}",
            )
        metrics[key.strip()] = fval
    return metrics


def _parse_metric_overrides(overrides: Sequence[str]) -> dict[str, float]:
    parsed: dict[str, float] = {}
    for item in overrides:
        if "=" not in item:
            raise MlopsTrackingError(
                f"Argumento --metric inválido (esperado CHAVE=VALOR): {item!r}.",
                reason="invalid_metric_override",
            )
        raw_key, raw_val = item.split("=", 1)
        key = raw_key.strip()
        if not key:
            raise MlopsTrackingError(
                f"Chave vazia em --metric: {item!r}.",
                reason="invalid_metric_override",
            )
        try:
            fval = float(raw_val.strip())
        except ValueError as exc:
            raise MlopsTrackingError(
                f"Valor numérico inválido em --metric '{key}': {raw_val!r}.",
                reason="invalid_metric_override",
            ) from exc
        if not math.isfinite(fval):
            raise MlopsTrackingError(
                f"Valor não finito em --metric '{key}': {raw_val!r}.",
                reason="non_finite_metric_override",
            )
        parsed[key] = fval
    return parsed


def _resolve_commit_sha(
    explicit_commit_sha: str | None,
    wrapper_metadata: Mapping[str, Any],
) -> str:
    candidates = [
        explicit_commit_sha,
        wrapper_metadata.get("commit_sha")
        if isinstance(wrapper_metadata.get("commit_sha"), str)
        else None,
        os.environ.get("GITHUB_SHA"),
        os.environ.get("ARKHE_GIT_COMMIT"),
    ]
    for candidate in candidates:
        if candidate and candidate.strip():
            return candidate.strip()

    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass

    raise MlopsTrackingError(
        "commit_sha não informado (--commit-sha, wrapper JSON, GITHUB_SHA ou git HEAD).",
        reason="missing_commit_sha",
    )


def _load_receipt_payload(
    receipt_path: Path,
    *,
    trusted_pubkeys: Sequence[str] = (),
) -> tuple[EvaluationReceipt, dict[str, Any]]:
    raw = _read_json_object(receipt_path, label="receipt")

    if "receipt" in raw:
        inner = raw["receipt"]
        if not isinstance(inner, Mapping):
            raise MlopsTrackingError(
                "Campo 'receipt' no wrapper JSON deve ser um objeto EvaluationReceipt.",
                reason="invalid_receipt_wrapper",
            )
        receipt = EvaluationReceipt.from_mapping(inner)
        expected_hash = raw.get("receipt_hash")
        if expected_hash is not None:
            if not isinstance(expected_hash, str) or expected_hash.strip().lower() != (
                receipt.receipt_hash()
            ):
                raise MlopsTrackingError(
                    "Adulteração detectada: receipt_hash do wrapper diverge do recibo assinado.",
                    reason="receipt_hash_mismatch",
                )
        wrapper_meta = {k: v for k, v in raw.items() if k != "receipt"}
    else:
        receipt = EvaluationReceipt.from_mapping(raw)
        wrapper_meta = {}

    if trusted_pubkeys:
        registry = EvaluatorKeyRegistry(trusted_pubkeys=trusted_pubkeys)
        verify_evaluation_receipt(receipt, key_registry=registry)

    return receipt, wrapper_meta


def load_drift_envelope(envelope_path: Path) -> DriftEnvelope:
    """Carrega e valida um `DriftEnvelope` JSON em modo fail-closed."""
    raw = _read_json_object(envelope_path, label="envelope")
    unknown_keys = sorted(set(raw.keys()) - _ALLOWED_ENVELOPE_FIELDS)
    if unknown_keys:
        raise MlopsTrackingError(
            f"Campos desconhecidos em DriftEnvelope: {', '.join(unknown_keys)}.",
            reason="unknown_envelope_fields",
        )
    kwargs = dict(raw)
    kwargs.setdefault("schema_version", DRIFT_ENVELOPE_SCHEMA_VERSION)
    envelope = DriftEnvelope(**kwargs)
    envelope.to_canonical_dict()
    return envelope


def build_eval_run_record_from_receipt(
    receipt: EvaluationReceipt,
    *,
    commit_sha: str,
    experiment_name: str = DEFAULT_EXPERIMENT_NAME,
    model_id: str = DEFAULT_MODEL_ID,
    model_version: str | None = None,
    extra_metrics: Mapping[str, float] | None = None,
    dvc_config_path: Path | None = None,
) -> EvalRunRecord:
    """Converte `EvaluationReceipt` verificado em `EvalRunRecord` canônico."""
    if not isinstance(receipt, EvaluationReceipt):
        raise MlopsTrackingError(
            "receipt deve ser uma instância válida de EvaluationReceipt.",
            reason="invalid_evaluation_receipt",
        )

    resolved_version = (
        model_version.strip()
        if isinstance(model_version, str) and model_version.strip()
        else f"ckpt-{receipt.checkpoint_digest[:12]}"
    )

    metrics: dict[str, float] = {
        "delta_norm": receipt.delta_norm,
        "budget_ratio": receipt.budget_ratio,
        "forgetting_estimate": receipt.forgetting_estimate,
        "loss_before": receipt.step_metrics.loss_before_e6 / METRIC_SCALE_E6,
        "loss_after": receipt.step_metrics.loss_after_e6 / METRIC_SCALE_E6,
        "loss_delta": receipt.step_metrics.loss_delta_e6 / METRIC_SCALE_E6,
        "entropy": receipt.step_metrics.entropy_e6 / METRIC_SCALE_E6,
        "weight_norm": receipt.step_metrics.weight_norm_e6 / METRIC_SCALE_E6,
        "observed_weight_delta_bps": float(
            receipt.constitutional_envelope.observed_weight_delta_bps
        ),
    }
    if extra_metrics:
        metrics.update(_parse_numeric_metrics(extra_metrics, source_label="extra_metrics"))

    params: dict[str, str | int | float | bool] = {
        "evaluator_key_id": receipt.evaluator_key_id,
        "max_weight_delta_bps": receipt.constitutional_envelope.max_weight_delta_bps,
        "within_constitutional_bounds": receipt.constitutional_envelope.within_constitutional_bounds,
        "weakens_rejecting_guardrail": receipt.guardrail_policy_delta.weakens_rejecting_guardrail,
        "metacognitive_accuracy": str(receipt.metacognitive_profile["metacognitive_accuracy"]),
        "error_recovery": str(receipt.metacognitive_profile["error_recovery"]),
    }

    receipt_hash = receipt.receipt_hash()
    artifact_digests: dict[str, str] = {
        "evaluation_receipt_sha256": receipt_hash,
        "parent_checkpoint_sha256": receipt.parent_digest,
    }
    tags: dict[str, str] = {
        "arkhe.cli_contract": CLI_CONTRACT_VERSION,
        "arkhe.evaluator_key_id": receipt.evaluator_key_id,
        "arkhe.receipt_schema_version": receipt.schema_version,
    }

    effective_dvc_config = (
        dvc_config_path
        if dvc_config_path is not None
        else (DEFAULT_DVC_CONFIG_PATH if DEFAULT_DVC_CONFIG_PATH.is_file() else None)
    )
    if effective_dvc_config is not None:
        dvc_manifest_sha256 = compute_dvc_manifest_sha256(
            effective_dvc_config,
            tracked_artifacts={"evaluation_receipt": receipt_hash},
        )
        artifact_digests["dvc_manifest_sha256"] = dvc_manifest_sha256
        tags["arkhe.dvc_manifest_sha256"] = dvc_manifest_sha256

    record = EvalRunRecord(
        run_id=receipt.receipt_id,
        experiment_name=experiment_name,
        commit_sha=commit_sha,
        model_id=model_id,
        model_version=resolved_version,
        dataset_manifest_blake3=receipt.benchmark_suite_digest,
        weights_sha256=receipt.checkpoint_digest,
        params=params,
        metrics=metrics,
        recorded_at=receipt.issued_at,
        artifact_digests=artifact_digests,
        tags=tags,
    )
    record.to_canonical_dict()
    return record


def ingest_eval_receipt(
    *,
    receipt_path: Path,
    envelope_path: Path,
    ledger_path: Path,
    experiment_name: str = DEFAULT_EXPERIMENT_NAME,
    model_id: str | None = None,
    model_version: str | None = None,
    commit_sha: str | None = None,
    dvc_config_path: Path | None = None,
    metrics_json_path: Path | None = None,
    metric_overrides: Sequence[str] = (),
    trusted_pubkeys: Sequence[str] = (),
    verdict_out_path: Path | None = None,
    tracking_uri: str | None = None,
    require_mlflow: bool = False,
    checked_at: int | None = None,
) -> tuple[str, DriftCheckVerdict]:
    """Executa ingestão pós-eval no `MlflowOrLocalTracker` e avaliação via `evaluate_drift_envelope`."""
    receipt, wrapper_meta = _load_receipt_payload(
        receipt_path,
        trusted_pubkeys=trusted_pubkeys,
    )
    envelope = load_drift_envelope(envelope_path)

    extra_metrics: dict[str, float] = {}
    if "metrics" in wrapper_meta:
        raw_wrapper_metrics = wrapper_meta["metrics"]
        if not isinstance(raw_wrapper_metrics, Mapping):
            raise MlopsTrackingError(
                "Campo 'metrics' no wrapper JSON deve ser um objeto de métricas numéricas.",
                reason="invalid_wrapper_metrics",
            )
        extra_metrics.update(
            _parse_numeric_metrics(raw_wrapper_metrics, source_label="receipt.metrics")
        )
    if metrics_json_path is not None:
        raw_file_metrics = _read_json_object(metrics_json_path, label="metrics")
        extra_metrics.update(
            _parse_numeric_metrics(raw_file_metrics, source_label=str(metrics_json_path))
        )
    if metric_overrides:
        extra_metrics.update(_parse_metric_overrides(metric_overrides))

    resolved_commit_sha = _resolve_commit_sha(commit_sha, wrapper_meta)
    resolved_model_id = (
        model_id
        or (wrapper_meta.get("model_id") if isinstance(wrapper_meta.get("model_id"), str) else None)
        or DEFAULT_MODEL_ID
    )
    resolved_model_version = model_version or (
        wrapper_meta.get("model_version")
        if isinstance(wrapper_meta.get("model_version"), str)
        else None
    )

    record = build_eval_run_record_from_receipt(
        receipt,
        commit_sha=resolved_commit_sha,
        experiment_name=experiment_name,
        model_id=resolved_model_id,
        model_version=resolved_model_version,
        extra_metrics=extra_metrics,
        dvc_config_path=dvc_config_path,
    )

    tracker = MlflowOrLocalTracker(
        ledger_path,
        tracking_uri=tracking_uri,
        require_mlflow=require_mlflow,
    )
    record_digest = tracker.log_run(record)

    effective_checked_at = int(time.time()) if checked_at is None else int(checked_at)
    direct_verdict = evaluate_drift_envelope(
        record,
        envelope,
        checked_at=effective_checked_at,
    )
    persisted_verdict = tracker.evaluate_drift(
        record,
        envelope,
        checked_at=effective_checked_at,
    )
    if persisted_verdict.compute_verdict_digest() != direct_verdict.compute_verdict_digest():
        raise MlopsTrackingError(
            "Divergência fail-closed entre evaluate_drift_envelope e MlflowOrLocalTracker.evaluate_drift.",
            reason="verdict_parity_mismatch",
        )

    if verdict_out_path is not None:
        verdict_out_path.parent.mkdir(parents=True, exist_ok=True)
        verdict_payload = persisted_verdict.to_canonical_dict()
        verdict_out_path.write_text(
            canonical_json_bytes(verdict_payload).decode("utf-8") + "\n",
            encoding="utf-8",
        )

    return record_digest, persisted_verdict


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do wrapper `record_mlops_eval.py`."""
    args = build_parser().parse_args(argv)
    try:
        record_digest, verdict = ingest_eval_receipt(
            receipt_path=args.receipt,
            envelope_path=args.envelope,
            ledger_path=args.ledger,
            experiment_name=args.experiment_name,
            model_id=args.model_id,
            model_version=args.model_version,
            commit_sha=args.commit_sha,
            dvc_config_path=args.dvc_config,
            metrics_json_path=args.metrics_json,
            metric_overrides=args.metric,
            trusted_pubkeys=args.trusted_pubkey,
            verdict_out_path=args.verdict_out,
            tracking_uri=args.tracking_uri,
            require_mlflow=args.require_mlflow,
        )
    except (EvaluationReceiptError, MlopsConfigError, MlopsTrackingError) as exc:
        sys.stderr.write(f"FAIL_CLOSED: {exc}\n")
        return EXIT_CONTRACT_ERROR

    summary = {
        "cli_contract": CLI_CONTRACT_VERSION,
        "ledger_path": str(args.ledger),
        "record_digest": record_digest,
        "verdict": verdict.to_canonical_dict(),
        "verdict_digest": verdict.compute_verdict_digest(),
    }
    sys.stdout.write(canonical_json_bytes(summary).decode("utf-8") + "\n")
    sys.stdout.flush()
    return EXIT_OK if verdict.passed else EXIT_DRIFT_REJECTED


if __name__ == "__main__":
    raise SystemExit(main())
