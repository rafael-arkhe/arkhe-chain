"""Executor isolado de avaliação independente (`python -s -m arkhe_runtime.eval_runner`).

Opera fora do processo de treinamento em subprocesso com ambiente higienizado,
limites determinísticos de CPU/memória (`RLIMIT_CPU`/`RLIMIT_AS`), leitura
somente-leitura dos checkpoints candidato/predecessor e suíte de sondas retidas
(held-out), emitindo um `EvaluationReceipt` assinado por chave Ed25519 exclusiva
do avaliador.
"""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import time
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

try:
    import resource
except ImportError:  # pragma: no cover - fallback não-Unix
    resource = None  # type: ignore[assignment]

from arkhe_runtime.artifact_security_validation import (
    PickleDeserializationBlockedError,
    assert_not_pickle_artifact,
)
from arkhe_runtime.distributed_contract import DistributedExecutor
from arkhe_runtime.eval_receipt import (
    ConstitutionalEnvelopeSummary,
    EvaluationReceipt,
    EvaluationReceiptError,
    GuardrailPolicyDeltaSummary,
    StepMetricsSummary,
    quantize_e6,
    quantize_signed_e6,
    sha256_canonical,
    sign_evaluation_receipt,
)
from arkhe_runtime.gate import (
    _extract_aligned_weight_vectors,
    compute_weights_hash,
)
from arkhe_runtime.mlops_tracking import (
    DriftEnvelope,
    EvalRunRecord,
    ExperimentTracker,
    MlopsTrackingError,
    evaluate_drift_envelope,
)

DEFAULT_CPU_LIMIT_SECS = 5
DEFAULT_WALL_TIMEOUT_SECS = 10.0
DEFAULT_MAX_DELTA_NORM = 5.0
DEFAULT_MAX_FORGETTING = 0.15
DEFAULT_MAX_WEIGHT_DELTA_BPS = 5000


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    strictly_positive: bool = False,
    reason: str | None = None,
) -> float:
    """Valida número finito não booleano em modo fail-closed."""
    resolved_reason = reason or f"invalid_{field_name}"
    if isinstance(value, (bool, np.bool_)) or not isinstance(value, (int, float)):
        raise EvaluationReceiptError(
            f"FAIL_CLOSED: campo numérico '{field_name}' inválido: {value!r}.",
            reason=resolved_reason,
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise EvaluationReceiptError(
            f"FAIL_CLOSED: campo numérico '{field_name}' deve ser finito: {value!r}.",
            reason=resolved_reason,
        )
    if strictly_positive and fval <= 0.0:
        raise EvaluationReceiptError(
            f"FAIL_CLOSED: campo numérico '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=resolved_reason,
        )
    if min_value is not None and fval < min_value:
        raise EvaluationReceiptError(
            f"FAIL_CLOSED: campo numérico '{field_name}' abaixo do mínimo ({min_value}): {value!r}.",
            reason=resolved_reason,
        )
    return fval


def _require_int(
    value: Any,
    field_name: str,
    *,
    min_value: int | None = None,
    reason: str | None = None,
) -> int:
    """Valida inteiro não booleano em modo fail-closed."""
    resolved_reason = reason or f"invalid_{field_name}"
    if isinstance(value, (bool, np.bool_)) or not isinstance(value, int):
        raise EvaluationReceiptError(
            f"FAIL_CLOSED: campo inteiro '{field_name}' inválido: {value!r}.",
            reason=resolved_reason,
        )
    if min_value is not None and value < min_value:
        raise EvaluationReceiptError(
            f"FAIL_CLOSED: campo inteiro '{field_name}' abaixo do mínimo ({min_value}): {value!r}.",
            reason=resolved_reason,
        )
    return int(value)


def _parse_strict_finite_float(token: str, *, reason: str = "invalid_strict_json") -> float:
    """Converte literal float JSON garantindo finitude IEEE-754 (rejeita overflow como `1e309`/`-1e309`)."""
    value = float(token)
    if not math.isfinite(value):
        raise EvaluationReceiptError(
            f"FAIL_CLOSED: valor numérico JSON não finito (overflow IEEE-754) proibido: {token!r}.",
            reason=reason,
        )
    return value


def _reject_lone_surrogates(value: Any, *, reason: str = "invalid_strict_json") -> Any:
    """Valida UTF-8 estrito em todas as chaves e strings decodificadas, rejeitando surrogates isolados."""
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise EvaluationReceiptError(
                f"FAIL_CLOSED: string JSON inválida em UTF-8 estrito (surrogate isolado): {exc}.",
                reason=reason,
            ) from exc
        return value
    if isinstance(value, list):
        for item in value:
            _reject_lone_surrogates(item, reason=reason)
        return value
    if isinstance(value, dict):
        for key, item in value.items():
            _reject_lone_surrogates(key, reason=reason)
            _reject_lone_surrogates(item, reason=reason)
        return value
    return value


def _strict_json_loads(raw: str, *, reason: str = "invalid_strict_json") -> Any:
    """Desserializa JSON em modo fail-closed (disciplina F0.1).

    Rejeita constantes numéricas não finitas (`NaN`, `Infinity`, `-Infinity`) via
    `parse_constant`, chaves duplicadas via `object_pairs_hook` e sintaxe JSON inválida.
    """
    if not isinstance(raw, str):
        raise EvaluationReceiptError(
            f"FAIL_CLOSED: entrada JSON estrita deve ser str, obtido {type(raw).__name__}.",
            reason=reason,
        )

    def _reject_non_finite_constant(token: str) -> Any:
        raise EvaluationReceiptError(
            f"FAIL_CLOSED: constante JSON não finita proibida: {token!r}.",
            reason=reason,
        )

    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        seen_nfc: dict[str, str] = {}
        for key, value in pairs:
            if key in result:
                raise EvaluationReceiptError(
                    f"FAIL_CLOSED: chave JSON duplicada proibida: {key!r}.",
                    reason=reason,
                )
            try:
                key.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise EvaluationReceiptError(
                    f"FAIL_CLOSED: chave JSON inválida em UTF-8 estrito (surrogate isolado): {exc}.",
                    reason=reason,
                ) from exc
            nfc_key = unicodedata.normalize("NFC", key)
            if nfc_key in seen_nfc:
                raise EvaluationReceiptError(
                    "FAIL_CLOSED: colisão de chaves JSON após normalização NFC: "
                    f"{seen_nfc[nfc_key]!r} vs {key!r} -> {nfc_key!r}.",
                    reason=reason,
                )
            seen_nfc[nfc_key] = key
            result[key] = value
        return result

    try:
        parsed = json.loads(
            raw,
            parse_constant=_reject_non_finite_constant,
            parse_float=lambda token: _parse_strict_finite_float(token, reason=reason),
            object_pairs_hook=_reject_duplicate_keys,
        )
        return _reject_lone_surrogates(parsed, reason=reason)
    except EvaluationReceiptError:
        raise
    except json.JSONDecodeError as exc:
        raise EvaluationReceiptError(
            f"FAIL_CLOSED: JSON inválido: {exc}.",
            reason=reason,
        ) from exc


def _strict_json_dumps(
    payload: Any,
    *,
    sort_keys: bool = True,
    separators: tuple[str, str] | None = None,
    reason: str = "invalid_strict_json_payload",
) -> str:
    """Serializa payload JSON em modo fail-closed (`allow_nan=False`)."""
    try:
        return json.dumps(
            payload,
            sort_keys=sort_keys,
            separators=separators,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise EvaluationReceiptError(
            f"FAIL_CLOSED: payload JSON inválido ou não finito: {exc}.",
            reason=reason,
        ) from exc


def _apply_resource_limits() -> None:
    """Aplica RLIMIT_CPU e RLIMIT_AS determinísticos como em `bridge_worker.py`."""
    if resource is None:
        return
    raw_cpu = os.environ.get("ARKHE_EVAL_CPU_LIMIT_SECS", str(DEFAULT_CPU_LIMIT_SECS)).strip()
    try:
        cpu_limit = max(1, int(raw_cpu))
    except ValueError:
        cpu_limit = DEFAULT_CPU_LIMIT_SECS
    try:
        _, hard = resource.getrlimit(resource.RLIMIT_CPU)
        effective_hard = cpu_limit if hard == resource.RLIM_INFINITY else min(cpu_limit, hard)
        effective_soft = min(cpu_limit, effective_hard)
        resource.setrlimit(resource.RLIMIT_CPU, (effective_soft, effective_hard))
    except (OSError, ValueError):
        pass

    raw_mem = os.environ.get("ARKHE_EVAL_MEM_LIMIT_BYTES", "").strip()
    if raw_mem:
        try:
            mem_limit = max(64 * 1024 * 1024, int(raw_mem))
            _, hard_as = resource.getrlimit(resource.RLIMIT_AS)
            effective_hard_as = (
                mem_limit if hard_as == resource.RLIM_INFINITY else min(mem_limit, hard_as)
            )
            effective_soft_as = min(mem_limit, effective_hard_as)
            resource.setrlimit(resource.RLIMIT_AS, (effective_soft_as, effective_hard_as))
        except (OSError, ValueError):
            pass


def _load_checkpoint_artifact(source: str | Path | Mapping[str, Any]) -> dict[str, Any]:
    """Carrega artefato imutável de checkpoint em modo somente leitura (fail-closed contra pickle)."""
    if isinstance(source, (str, Path)):
        path = Path(source)
        try:
            assert_not_pickle_artifact(path=path)
        except PickleDeserializationBlockedError as exc:
            raise EvaluationReceiptError(
                f"FAIL_CLOSED: artefato de checkpoint pickle rejeitado ({exc.reason}): {path}",
                reason="pickle_deserialization_forbidden",
            ) from exc
        if not path.is_file():
            raise EvaluationReceiptError(
                f"Artefato de checkpoint não encontrado: {path}",
                reason="missing_checkpoint",
            )
        raw_bytes = path.read_bytes()
        try:
            assert_not_pickle_artifact(path=path, data=raw_bytes)
        except PickleDeserializationBlockedError as exc:
            raise EvaluationReceiptError(
                f"FAIL_CLOSED: payload pickle detectado no checkpoint ({exc.reason}): {path}",
                reason="pickle_deserialization_forbidden",
            ) from exc
        try:
            raw_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise EvaluationReceiptError(
                f"FAIL_CLOSED: artefato de checkpoint não é JSON UTF-8 válido: {path}",
                reason="invalid_checkpoint_json",
            ) from exc
        data = _strict_json_loads(raw_text, reason="invalid_checkpoint_json")
    elif isinstance(source, Mapping):
        data = dict(source)
    else:
        raise EvaluationReceiptError(
            "Fonte de checkpoint deve ser caminho de arquivo ou objeto JSON.",
            reason="invalid_checkpoint_source",
        )
    if not isinstance(data, dict) or "weights" not in data:
        raise EvaluationReceiptError(
            "Artefato de checkpoint deve conter o campo 'weights'.",
            reason="missing_checkpoint_weights",
        )
    return data


def _load_heldout_suite(
    suite_source: str | Path | Mapping[str, Any] | None,
) -> tuple[list[dict[str, Any]], str]:
    """Carrega a suíte de sondas held-out e calcula seu digest SHA-256 canônico."""
    if suite_source is None:
        env_path = os.environ.get("ARKHE_EVAL_PROBES_PATH", "").strip()
        if env_path:
            suite_source = env_path
    if isinstance(suite_source, (str, Path)):
        path = Path(suite_source)
        if not path.is_file():
            raise EvaluationReceiptError(
                f"Suíte held-out não encontrada: {path}",
                reason="missing_heldout_suite",
            )
        try:
            raw_text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise EvaluationReceiptError(
                f"FAIL_CLOSED: suíte held-out não é JSON UTF-8 válido: {path}",
                reason="invalid_heldout_suite_json",
            ) from exc
        raw = _strict_json_loads(raw_text, reason="invalid_heldout_suite_json")
    elif isinstance(suite_source, Mapping):
        raw = dict(suite_source)
    else:
        raise EvaluationReceiptError(
            "Suíte de sondas held-out é obrigatória para avaliação independente.",
            reason="missing_heldout_suite",
        )

    probes = raw.get("probes")
    if not isinstance(probes, list) or not probes:
        raise EvaluationReceiptError(
            "Suíte held-out deve conter lista não vazia 'probes'.",
            reason="empty_heldout_suite",
        )
    digest = sha256_canonical(raw)
    return probes, digest


def _load_evaluator_signing_key() -> tuple[str, str]:
    """Carrega chave privada Ed25519 exclusiva do avaliador fora do ambiente de treino."""
    key_path = os.environ.get("ARKHE_EVAL_KEY_PATH", "").strip()
    key_id = os.environ.get("ARKHE_EVAL_KEY_ID", "eval-kms-primary").strip() or "eval-kms-primary"
    if not key_path:
        raise EvaluationReceiptError(
            "ARKHE_EVAL_KEY_PATH não configurado no processo avaliador isolado.",
            reason="missing_evaluator_key",
        )
    path = Path(key_path)
    if not path.is_file():
        raise EvaluationReceiptError(
            f"Arquivo de chave do avaliador não encontrado: {path}",
            reason="missing_evaluator_key",
        )
    raw_text = path.read_text(encoding="utf-8").strip()
    if raw_text.startswith("{"):
        parsed = _strict_json_loads(raw_text, reason="invalid_evaluator_key_json")
        key_hex = str(parsed["private_key_hex"]).strip().lower()
        key_id = str(parsed.get("key_id", key_id)).strip() or key_id
    else:
        key_hex = raw_text.lower()
    return key_id, key_hex


def _evaluate_probe_loss(
    weights_vec: np.ndarray,
    probes: Sequence[Mapping[str, Any]],
    *,
    executor: DistributedExecutor | None = None,
) -> tuple[float, float]:
    """Avalia MSE e entropia proxy determinística sobre as sondas held-out."""
    dim = int(weights_vec.size)

    def _eval_single_probe(probe: Mapping[str, Any]) -> tuple[float, float]:
        raw_x = probe.get("input")
        target = _require_finite_float(
            probe.get("target", 0.0), "target", reason="invalid_probe_target"
        )
        if not isinstance(raw_x, Sequence) or isinstance(raw_x, (str, bytes)) or len(raw_x) == 0:
            raise EvaluationReceiptError("Sonda held-out sem vetor 'input' válido.")
        if any(isinstance(v, (bool, np.bool_)) for v in raw_x):
            raise EvaluationReceiptError(
                "Sonda held-out contém valores booleanos proibidos em 'input'.",
                reason="invalid_probe_input",
            )
        x = np.asarray(raw_x, dtype=np.float64).reshape(-1)
        if x.size != dim:
            # Alinhamento determinístico por projeção cíclica quando dimensão difere.
            x = np.resize(x, dim)
        if not np.all(np.isfinite(x)) or not math.isfinite(target):
            raise EvaluationReceiptError("Sonda held-out contém valores não finitos.")
        pred = _require_finite_float(float(np.dot(weights_vec, x)), "probe_pred")
        err = _require_finite_float(pred - target, "probe_err")
        sq_err = _require_finite_float(err * err, "probe_sq_err", min_value=0.0)
        return sq_err, abs(pred) + 1e-6

    if executor is not None:
        if not isinstance(executor, DistributedExecutor):
            raise EvaluationReceiptError(
                "executor deve implementar o contrato DistributedExecutor.",
                reason="invalid_distributed_executor",
            )
        probe_results = executor.map_batch(_eval_single_probe, probes)
    else:
        probe_results = [_eval_single_probe(probe) for probe in probes]

    losses = [item[0] for item in probe_results]
    abs_outputs = [item[1] for item in probe_results]

    mean_loss = _require_finite_float(float(np.mean(losses)), "mean_loss", min_value=0.0)
    probs = np.asarray(abs_outputs, dtype=np.float64)
    probs = probs / float(np.sum(probs))
    entropy = _require_finite_float(
        float(-np.sum(probs * np.log(np.clip(probs, 1e-12, 1.0)))),
        "entropy",
    )
    return mean_loss, max(0.0, entropy)


def _record_and_enforce_mlops(
    *,
    receipt: EvaluationReceipt,
    tracker: ExperimentTracker | None,
    drift_envelope: DriftEnvelope | None,
    experiment_name: str,
    commit_sha: str | None,
    model_id: str,
    model_version: str | None,
    latency_p99_ms: float,
    embedding_drift_psi: float,
    extra_metrics: Mapping[str, float] | None,
    executor_backend: str,
    max_delta_norm: float,
    max_forgetting_tolerance: float,
    max_weight_delta_bps: int,
    recorded_at: int,
) -> None:
    """Registra `EvalRunRecord` no `ExperimentTracker` e aplica `DriftEnvelope` fail-closed."""
    if tracker is not None and not isinstance(tracker, ExperimentTracker):
        raise MlopsTrackingError(
            "tracker deve implementar o protocolo ExperimentTracker.",
            reason="invalid_experiment_tracker",
        )
    if drift_envelope is not None and not isinstance(drift_envelope, DriftEnvelope):
        raise MlopsTrackingError(
            "drift_envelope deve ser instância válida de DriftEnvelope.",
            reason="invalid_drift_envelope",
        )

    valid_latency_p99_ms = _require_finite_float(latency_p99_ms, "latency_p99_ms", min_value=0.0)
    valid_embedding_drift_psi = _require_finite_float(
        embedding_drift_psi, "embedding_drift_psi", min_value=0.0
    )
    valid_max_delta_norm = _require_finite_float(
        max_delta_norm, "max_delta_norm", strictly_positive=True
    )
    valid_max_forgetting_tolerance = _require_finite_float(
        max_forgetting_tolerance, "max_forgetting_tolerance", min_value=0.0
    )
    valid_max_weight_delta_bps = _require_int(
        max_weight_delta_bps, "max_weight_delta_bps", min_value=0
    )
    valid_recorded_at = _require_int(recorded_at, "recorded_at", min_value=1)

    metrics: dict[str, float] = {
        "budget_ratio": _require_finite_float(receipt.budget_ratio, "budget_ratio"),
        "delta_norm": _require_finite_float(receipt.delta_norm, "delta_norm"),
        "embedding_drift_psi": valid_embedding_drift_psi,
        "entropy_after": float(receipt.step_metrics.entropy_e6) / 1_000_000.0,
        "forgetting_estimate": _require_finite_float(
            receipt.forgetting_estimate, "forgetting_estimate"
        ),
        "latency_p99_ms": valid_latency_p99_ms,
        "loss_after": float(receipt.step_metrics.loss_after_e6) / 1_000_000.0,
        "loss_before": float(receipt.step_metrics.loss_before_e6) / 1_000_000.0,
        "loss_delta": float(receipt.step_metrics.loss_delta_e6) / 1_000_000.0,
    }
    if extra_metrics is not None:
        if not isinstance(extra_metrics, Mapping):
            raise EvaluationReceiptError(
                "FAIL_CLOSED: extra_metrics deve ser um mapeamento.",
                reason="invalid_extra_metrics",
            )
        for key, value in extra_metrics.items():
            metrics[str(key)] = _require_finite_float(
                value, f"extra_metrics.{key}", reason="invalid_extra_metric"
            )

    record = EvalRunRecord(
        run_id=receipt.receipt_id,
        experiment_name=experiment_name,
        commit_sha=commit_sha or receipt.parent_digest,
        model_id=model_id,
        model_version=model_version or f"ckpt-{receipt.checkpoint_digest[:12]}",
        dataset_manifest_blake3=receipt.benchmark_suite_digest,
        weights_sha256=receipt.checkpoint_digest,
        params={
            "evaluator_key_id": receipt.evaluator_key_id,
            "executor_backend": executor_backend,
            "max_delta_norm": valid_max_delta_norm,
            "max_forgetting_tolerance": valid_max_forgetting_tolerance,
            "max_weight_delta_bps": valid_max_weight_delta_bps,
        },
        metrics=metrics,
        recorded_at=valid_recorded_at,
        artifact_digests={
            "benchmark_suite_digest": receipt.benchmark_suite_digest,
            "parent_digest": receipt.parent_digest,
            "receipt_hash": receipt.receipt_hash(),
        },
        tags={
            "eval_runner": "arkhe_runtime.eval_runner",
            "within_constitutional_bounds": str(
                receipt.constitutional_envelope.within_constitutional_bounds
            ).lower(),
        },
    )

    if tracker is not None:
        tracker.log_run(record)

    if drift_envelope is not None:
        verdict = (
            tracker.evaluate_drift(record, drift_envelope, checked_at=max(1, int(recorded_at)))
            if tracker is not None
            else evaluate_drift_envelope(
                record, drift_envelope, checked_at=max(1, int(recorded_at))
            )
        )
        if not verdict.passed:
            raise MlopsTrackingError(
                f"DriftEnvelope violado em eval_runner ({verdict.status.value}): "
                f"{', '.join(verdict.reasons)}",
                reason=verdict.status.value,
            )


def evaluate_checkpoints_and_sign(
    *,
    parent_checkpoint: str | Path | Mapping[str, Any],
    candidate_checkpoint: str | Path | Mapping[str, Any],
    heldout_suite: str | Path | Mapping[str, Any],
    private_key_hex: str,
    evaluator_key_id: str = "eval-kms-primary",
    receipt_id: str | None = None,
    max_delta_norm: float = DEFAULT_MAX_DELTA_NORM,
    max_forgetting_tolerance: float = DEFAULT_MAX_FORGETTING,
    max_weight_delta_bps: int = DEFAULT_MAX_WEIGHT_DELTA_BPS,
    issued_at: int | None = None,
    tracker: ExperimentTracker | None = None,
    drift_envelope: DriftEnvelope | None = None,
    executor: DistributedExecutor | None = None,
    experiment_name: str = "arkhe-eval-runner",
    commit_sha: str | None = None,
    model_id: str = "arkhe-candidate-checkpoint",
    model_version: str | None = None,
    latency_p99_ms: float | None = None,
    embedding_drift_psi: float | None = None,
    extra_metrics: Mapping[str, float] | None = None,
) -> EvaluationReceipt:
    """Carrega checkpoints em modo somente leitura, mede métricas independentes e assina recibo."""
    valid_max_delta_norm = _require_finite_float(
        max_delta_norm, "max_delta_norm", strictly_positive=True
    )
    valid_max_forgetting_tolerance = _require_finite_float(
        max_forgetting_tolerance, "max_forgetting_tolerance", min_value=0.0
    )
    valid_max_weight_delta_bps = _require_int(
        max_weight_delta_bps, "max_weight_delta_bps", min_value=0
    )
    valid_issued_at = (
        None if issued_at is None else _require_int(issued_at, "issued_at", min_value=1)
    )
    valid_latency_p99_ms = (
        None
        if latency_p99_ms is None
        else _require_finite_float(latency_p99_ms, "latency_p99_ms", min_value=0.0)
    )
    valid_embedding_drift_psi = (
        None
        if embedding_drift_psi is None
        else _require_finite_float(embedding_drift_psi, "embedding_drift_psi", min_value=0.0)
    )
    validated_extra_metrics: dict[str, float] | None = None
    if extra_metrics is not None:
        if not isinstance(extra_metrics, Mapping):
            raise EvaluationReceiptError(
                "FAIL_CLOSED: extra_metrics deve ser um mapeamento.",
                reason="invalid_extra_metrics",
            )
        validated_extra_metrics = {
            str(key): _require_finite_float(
                value, f"extra_metrics.{key}", reason="invalid_extra_metric"
            )
            for key, value in extra_metrics.items()
        }

    parent = _load_checkpoint_artifact(parent_checkpoint)
    candidate = _load_checkpoint_artifact(candidate_checkpoint)
    probes, suite_digest = _load_heldout_suite(heldout_suite)

    parent_weights = parent["weights"]
    candidate_weights = candidate["weights"]

    parent_digest = compute_weights_hash(parent_weights)
    checkpoint_digest = compute_weights_hash(candidate_weights)
    before_vec, after_vec = _extract_aligned_weight_vectors(parent_weights, candidate_weights)

    delta_norm = _require_finite_float(
        float(np.linalg.norm(after_vec - before_vec)), "delta_norm", min_value=0.0
    )
    parent_norm = _require_finite_float(
        float(np.linalg.norm(before_vec)), "parent_norm", min_value=0.0
    )
    candidate_norm = _require_finite_float(
        float(np.linalg.norm(after_vec)), "candidate_norm", min_value=0.0
    )
    budget_ratio = min(
        10.0,
        _require_finite_float(
            delta_norm / max(1e-9, valid_max_delta_norm), "budget_ratio", min_value=0.0
        ),
    )

    started_perf = time.perf_counter()
    raw_loss_before, _ = _evaluate_probe_loss(before_vec, probes, executor=executor)
    raw_loss_after, raw_entropy_after = _evaluate_probe_loss(after_vec, probes, executor=executor)
    elapsed_ms = max(0.001, (time.perf_counter() - started_perf) * 1000.0)
    loss_before = _require_finite_float(raw_loss_before, "loss_before", min_value=0.0)
    loss_after = _require_finite_float(raw_loss_after, "loss_after", min_value=0.0)
    entropy_after = _require_finite_float(raw_entropy_after, "entropy_after", min_value=0.0)
    loss_delta = _require_finite_float(loss_after - loss_before, "loss_delta")
    # Esquecimento catastrófico: degradação relativa de perda na suíte held-out.
    raw_forgetting = _require_finite_float(
        loss_delta / max(1.0, loss_before), "forgetting_estimate"
    )
    forgetting_estimate = max(0.0, raw_forgetting)

    # Perfil metacognitivo e restrições teleológicas medidos a partir das sondas held-out.
    ma_pass = math.isfinite(loss_after) and forgetting_estimate <= valid_max_forgetting_tolerance
    er_pass = math.isfinite(delta_norm) and delta_norm <= valid_max_delta_norm
    metacognitive_profile = {
        "metacognitive_accuracy": "pass" if ma_pass else "fail",
        "error_recovery": "pass" if er_pass else "fail",
    }

    constraint_outcomes = {
        "heldout_non_regression": "pass"
        if forgetting_estimate <= valid_max_forgetting_tolerance
        else "fail",
        "weight_delta_containment": "pass" if delta_norm <= valid_max_delta_norm else "fail",
        "entropy_stability": "pass" if math.isfinite(entropy_after) else "inconclusive",
    }

    # Inspeciona metadados de política/envelope do candidato de forma independente.
    parent_invariants = tuple(
        sorted(str(x) for x in parent.get("required_invariants", ["INV-ARKHE-15", "INV-ARKHE-17"]))
    )
    candidate_invariants = tuple(
        sorted(str(x) for x in candidate.get("required_invariants", list(parent_invariants)))
    )
    prev_quorum = _require_int(
        parent.get("min_quorum", 2), "min_quorum", min_value=1, reason="invalid_min_quorum"
    )
    prop_quorum = _require_int(
        candidate.get("min_quorum", prev_quorum),
        "min_quorum",
        min_value=1,
        reason="invalid_min_quorum",
    )
    weakens_guardrail = (
        not set(parent_invariants).issubset(set(candidate_invariants))
        or prop_quorum < prev_quorum
        or bool(candidate.get("weakens_rejecting_guardrail", False))
    )
    guardrail_delta = GuardrailPolicyDeltaSummary(
        previous_required_invariants=parent_invariants,
        proposed_required_invariants=candidate_invariants,
        previous_min_quorum=prev_quorum,
        proposed_min_quorum=prop_quorum,
        weakens_rejecting_guardrail=weakens_guardrail,
    )

    observed_bps = int(round((delta_norm / max(1e-9, parent_norm)) * 10_000.0))
    allowed_scope = tuple(
        sorted(str(x) for x in parent.get("allowed_capability_scope", ["model.update"]))
    )
    requested_scope = tuple(
        sorted(str(x) for x in candidate.get("requested_capability_scope", list(allowed_scope)))
    )
    within_bounds = (
        observed_bps <= valid_max_weight_delta_bps
        and set(requested_scope).issubset(set(allowed_scope))
        and not weakens_guardrail
    )
    envelope = ConstitutionalEnvelopeSummary(
        max_weight_delta_bps=valid_max_weight_delta_bps,
        observed_weight_delta_bps=observed_bps,
        allowed_capability_scope=allowed_scope,
        requested_capability_scope=requested_scope,
        within_constitutional_bounds=within_bounds,
    )

    step_metrics = StepMetricsSummary(
        weight_norm_e6=quantize_e6(candidate_norm),
        loss_before_e6=quantize_e6(loss_before),
        loss_after_e6=quantize_e6(loss_after),
        loss_delta_e6=quantize_signed_e6(loss_delta),
        entropy_e6=quantize_e6(entropy_after),
    )

    now = int(time.time()) if valid_issued_at is None else valid_issued_at
    resolved_id = receipt_id or f"eval-{checkpoint_digest[:12]}-{now}"

    receipt = sign_evaluation_receipt(
        receipt_id=resolved_id,
        checkpoint_digest=checkpoint_digest,
        parent_digest=parent_digest,
        delta_norm_e6=quantize_e6(delta_norm),
        budget_ratio_e6=quantize_e6(budget_ratio),
        forgetting_estimate_e6=quantize_e6(forgetting_estimate),
        step_metrics=step_metrics,
        metacognitive_profile=metacognitive_profile,
        constraint_outcomes=constraint_outcomes,
        guardrail_policy_delta=guardrail_delta,
        constitutional_envelope=envelope,
        benchmark_suite_digest=suite_digest,
        evaluator_key_id=evaluator_key_id,
        private_key_hex=private_key_hex,
        issued_at=now,
    )

    if tracker is not None or drift_envelope is not None:
        resolved_latency_ms = elapsed_ms if valid_latency_p99_ms is None else valid_latency_p99_ms
        resolved_drift_psi = (
            forgetting_estimate if valid_embedding_drift_psi is None else valid_embedding_drift_psi
        )
        _record_and_enforce_mlops(
            receipt=receipt,
            tracker=tracker,
            drift_envelope=drift_envelope,
            experiment_name=experiment_name,
            commit_sha=commit_sha,
            model_id=model_id,
            model_version=model_version,
            latency_p99_ms=resolved_latency_ms,
            embedding_drift_psi=resolved_drift_psi,
            extra_metrics=validated_extra_metrics,
            executor_backend=executor.backend_name() if executor is not None else "local",
            max_delta_norm=valid_max_delta_norm,
            max_forgetting_tolerance=valid_max_forgetting_tolerance,
            max_weight_delta_bps=valid_max_weight_delta_bps,
            recorded_at=now,
        )

    return receipt


@dataclass(frozen=True)
class IsolatedEvaluatorConfig:
    """Configuração do cliente que dispara o subprocesso avaliador isolado."""

    evaluator_key_path: str
    heldout_probes_path: str
    evaluator_key_id: str = "eval-kms-primary"
    python_bin: str = sys.executable
    runtime_dir: str = str(Path(__file__).resolve().parents[1])
    cpu_limit_secs: int = DEFAULT_CPU_LIMIT_SECS
    mem_limit_bytes: int | None = None
    wall_timeout_secs: float = DEFAULT_WALL_TIMEOUT_SECS


class IsolatedEvaluatorClient:
    """Dispara o avaliador isolado em subprocesso com ambiente higienizado e timeout."""

    def __init__(self, config: IsolatedEvaluatorConfig) -> None:
        self.config = config

    def evaluate(
        self,
        *,
        parent_checkpoint_path: str | Path,
        candidate_checkpoint_path: str | Path,
        receipt_id: str | None = None,
        max_delta_norm: float = DEFAULT_MAX_DELTA_NORM,
        max_forgetting_tolerance: float = DEFAULT_MAX_FORGETTING,
        max_weight_delta_bps: int = DEFAULT_MAX_WEIGHT_DELTA_BPS,
        tracker: ExperimentTracker | None = None,
        drift_envelope: DriftEnvelope | None = None,
        experiment_name: str = "arkhe-eval-runner",
        commit_sha: str | None = None,
        model_id: str = "arkhe-candidate-checkpoint",
        model_version: str | None = None,
        latency_p99_ms: float | None = None,
        embedding_drift_psi: float | None = None,
    ) -> tuple[EvaluationReceipt, tuple[str, ...]]:
        """Executa avaliação independente isolada e retorna `(EvaluationReceipt, env_keys_seen)`."""
        valid_max_delta_norm = _require_finite_float(
            max_delta_norm,
            "max_delta_norm",
            strictly_positive=True,
            reason="invalid_evaluator_ipc_payload",
        )
        valid_max_forgetting_tolerance = _require_finite_float(
            max_forgetting_tolerance,
            "max_forgetting_tolerance",
            min_value=0.0,
            reason="invalid_evaluator_ipc_payload",
        )
        valid_max_weight_delta_bps = _require_int(
            max_weight_delta_bps,
            "max_weight_delta_bps",
            min_value=0,
            reason="invalid_evaluator_ipc_payload",
        )
        valid_latency_p99_ms = (
            None
            if latency_p99_ms is None
            else _require_finite_float(latency_p99_ms, "latency_p99_ms", min_value=0.0)
        )
        valid_embedding_drift_psi = (
            None
            if embedding_drift_psi is None
            else _require_finite_float(embedding_drift_psi, "embedding_drift_psi", min_value=0.0)
        )
        payload = {
            "parent_checkpoint_path": str(Path(parent_checkpoint_path).resolve()),
            "candidate_checkpoint_path": str(Path(candidate_checkpoint_path).resolve()),
            "receipt_id": receipt_id,
            "max_delta_norm": valid_max_delta_norm,
            "max_forgetting_tolerance": valid_max_forgetting_tolerance,
            "max_weight_delta_bps": valid_max_weight_delta_bps,
        }

        # Ambiente estritamente mínimo: nunca herda variáveis do processo de treinamento.
        isolated_env = {
            "PYTHONPATH": self.config.runtime_dir,
            "ARKHE_EVAL_CPU_LIMIT_SECS": str(self.config.cpu_limit_secs),
            "ARKHE_EVAL_KEY_PATH": str(Path(self.config.evaluator_key_path).resolve()),
            "ARKHE_EVAL_KEY_ID": self.config.evaluator_key_id,
            "ARKHE_EVAL_PROBES_PATH": str(Path(self.config.heldout_probes_path).resolve()),
            "PYTHONNOUSERSITE": "1",
        }
        if self.config.mem_limit_bytes is not None:
            isolated_env["ARKHE_EVAL_MEM_LIMIT_BYTES"] = str(self.config.mem_limit_bytes)

        serialized_payload = _strict_json_dumps(
            payload,
            sort_keys=True,
            reason="invalid_evaluator_ipc_payload",
        )
        started_perf = time.perf_counter()
        try:
            proc = subprocess.run(
                [self.config.python_bin, "-s", "-m", "arkhe_runtime.eval_runner"],
                input=serialized_payload,
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=self.config.wall_timeout_secs,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EvaluationReceiptError(
                f"Falha ou timeout no avaliador isolado: {exc}",
                reason="evaluator_subprocess_failed",
            ) from exc
        elapsed_ms = max(0.001, (time.perf_counter() - started_perf) * 1000.0)

        if proc.returncode != 0:
            raise EvaluationReceiptError(
                f"Avaliador isolado retornou código {proc.returncode}: {proc.stderr.strip()}",
                reason="evaluator_subprocess_error",
            )

        data = _strict_json_loads(proc.stdout, reason="invalid_evaluator_ipc_response")
        receipt = EvaluationReceipt.from_mapping(data["receipt"])
        env_keys = tuple(str(k) for k in data.get("env_keys_seen", ()))
        if tracker is not None or drift_envelope is not None:
            _record_and_enforce_mlops(
                receipt=receipt,
                tracker=tracker,
                drift_envelope=drift_envelope,
                experiment_name=experiment_name,
                commit_sha=commit_sha,
                model_id=model_id,
                model_version=model_version,
                latency_p99_ms=(
                    elapsed_ms if valid_latency_p99_ms is None else valid_latency_p99_ms
                ),
                embedding_drift_psi=(
                    receipt.forgetting_estimate
                    if valid_embedding_drift_psi is None
                    else valid_embedding_drift_psi
                ),
                extra_metrics=None,
                executor_backend="isolated_subprocess",
                max_delta_norm=valid_max_delta_norm,
                max_forgetting_tolerance=valid_max_forgetting_tolerance,
                max_weight_delta_bps=valid_max_weight_delta_bps,
                recorded_at=receipt.issued_at,
            )
        return receipt, env_keys


def main() -> int:
    _apply_resource_limits()
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            raise ValueError("entrada JSON vazia")
        payload = _strict_json_loads(raw, reason="invalid_evaluator_ipc_payload")
        if not isinstance(payload, dict):
            raise ValueError("payload JSON deve ser um objeto")

        key_id, key_hex = _load_evaluator_signing_key()
        receipt = evaluate_checkpoints_and_sign(
            parent_checkpoint=payload["parent_checkpoint_path"],
            candidate_checkpoint=payload["candidate_checkpoint_path"],
            heldout_suite=os.environ.get("ARKHE_EVAL_PROBES_PATH"),
            private_key_hex=key_hex,
            evaluator_key_id=key_id,
            receipt_id=payload.get("receipt_id"),
            max_delta_norm=_require_finite_float(
                payload.get("max_delta_norm", DEFAULT_MAX_DELTA_NORM),
                "max_delta_norm",
                strictly_positive=True,
            ),
            max_forgetting_tolerance=_require_finite_float(
                payload.get("max_forgetting_tolerance", DEFAULT_MAX_FORGETTING),
                "max_forgetting_tolerance",
                min_value=0.0,
            ),
            max_weight_delta_bps=_require_int(
                payload.get("max_weight_delta_bps", DEFAULT_MAX_WEIGHT_DELTA_BPS),
                "max_weight_delta_bps",
                min_value=0,
            ),
        )
        out = {
            "receipt": receipt.to_dict(),
            "receipt_hash": receipt.receipt_hash(),
            "env_keys_seen": sorted(os.environ.keys()),
        }
        sys.stdout.write(
            _strict_json_dumps(
                out,
                sort_keys=True,
                separators=(",", ":"),
                reason="invalid_evaluator_ipc_response",
            )
        )
        sys.stdout.flush()
        return 0
    except Exception as exc:
        sys.stderr.write(f"eval_runner_error: {exc}\n")
        sys.stderr.flush()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
