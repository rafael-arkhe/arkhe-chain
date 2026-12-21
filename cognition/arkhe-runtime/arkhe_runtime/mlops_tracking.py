"""Interface canônica `ExperimentTracker`, `EvalRunRecord` e `DriftCheckVerdict` (MLOps/LLMOps).

Define o contrato fail-closed para rastreamento reproduzível de experimentos e avaliação contínua
(RAG, serving e drift) no `arkhe-runtime`, consumindo diretamente os digests verificados do
`ModelArtifactManifest` (`dataset_manifest_blake3`, `weights_sha256` e `manifest_digest`) sem
duplicar o `PretrainingPromotionGate`.

Regras invariantes (`INV-ARKHE-MLOPS-01`):
- Todo registro de execução (`EvalRunRecord`) vincula `commit_sha`, `model_id`, `model_version`,
  `dataset_manifest_blake3`, `weights_sha256`, parâmetros, métricas finitas e digests de artefatos.
- Aliases mutáveis (`latest`, `stable`, `prod`, etc.) são rejeitados via `is_mutable_model_alias`.
- Vereditos de drift/latência (`DriftCheckVerdict`) são fail-closed: métricas ausentes, não finitas
  ou acima do envelope configurado bloqueiam aprovação (`passed=False`).
"""

from __future__ import annotations

import importlib
import json
import math
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.eval_receipt import canonical_json_bytes, sha256_canonical
from arkhe_runtime.model_artifact_manifest import (
    ModelArtifactManifest,
    is_mutable_model_alias,
)

MLOPS_TRACKING_SCHEMA_VERSION = "arkhe.mlops.eval-run-record.v1"
DRIFT_VERDICT_SCHEMA_VERSION = "arkhe.mlops.drift-check-verdict.v1"
DRIFT_ENVELOPE_SCHEMA_VERSION = "arkhe.mlops.drift-envelope.v1"
MLOPS_LEDGER_FILENAME = "experiment_ledger.jsonl"
MLOPS_TRACKING_INVARIANT = "INV-ARKHE-MLOPS-01"

DEFAULT_MAX_LATENCY_P99_MS: float = 100.0
DEFAULT_MAX_LATENCY_REGRESSION_PCT: float = 15.0
DEFAULT_MAX_EMBEDDING_DRIFT_PSI: float = 0.20
DEFAULT_MAX_REFUSAL_RATE_DELTA: float = 0.05
DEFAULT_MIN_RAG_FAITHFULNESS: float = 0.80

ALLOWED_COMMIT_SHA_LENGTHS: frozenset[int] = frozenset({40, 64})


class MlopsTrackingError(ValueError):
    """Erro fail-closed na validação, persistência ou verificação de rastreamento MLOps."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_mlops_tracking_record",
        invariant: str = MLOPS_TRACKING_INVARIANT,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


class DriftVerdictStatus(str, Enum):
    """Status canônico fail-closed do veredito de avaliação de drift e latência."""

    PASS = "PASS"
    REJECTED_DRIFT_REGRESSION = "REJECTED_DRIFT_REGRESSION"
    REJECTED_LATENCY_REGRESSION = "REJECTED_LATENCY_REGRESSION"
    REJECTED_QUALITY_REGRESSION = "REJECTED_QUALITY_REGRESSION"
    REJECTED_INVALID_RECORD = "REJECTED_INVALID_RECORD"


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise MlopsTrackingError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
        )
    return value.strip()


def _require_immutable_model_identifier(value: Any, field_name: str) -> str:
    cleaned = _require_non_empty_str(value, field_name)
    if is_mutable_model_alias(cleaned):
        raise MlopsTrackingError(
            f"Alias mutável proibido em '{field_name}': {cleaned!r}.",
            reason=f"mutable_alias_forbidden_{field_name}",
        )
    return cleaned


def _require_non_zero_hex(
    value: Any,
    field_name: str,
    *,
    allowed_lengths: frozenset[int] = frozenset({64}),
) -> str:
    if not isinstance(value, str):
        raise MlopsTrackingError(
            f"Campo '{field_name}' deve ser string hexadecimal.",
            reason=f"invalid_{field_name}",
        )
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) not in allowed_lengths:
        expected = "/".join(str(n) for n in sorted(allowed_lengths))
        raise MlopsTrackingError(
            f"Campo '{field_name}' deve ter {expected} dígitos hexadecimais; "
            f"recebido {len(cleaned)}.",
            reason=f"invalid_{field_name}",
        )
    try:
        bytes.fromhex(cleaned)
    except ValueError as exc:
        raise MlopsTrackingError(
            f"Campo '{field_name}' contém caracteres hexadecimais inválidos.",
            reason=f"invalid_{field_name}",
        ) from exc
    if cleaned == "0" * len(cleaned):
        raise MlopsTrackingError(
            f"Campo '{field_name}' não pode ser o digest nulo (all-zeros).",
            reason=f"zero_{field_name}",
        )
    return cleaned


def _require_strict_pos_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise MlopsTrackingError(
            f"Campo inteiro '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return int(value)


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise MlopsTrackingError(
            f"Campo numérico '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise MlopsTrackingError(
            f"Campo numérico '{field_name}' deve ser finito: {value!r}.",
            reason=f"non_finite_{field_name}",
        )
    if strictly_positive and fval <= 0.0:
        raise MlopsTrackingError(
            f"Campo numérico '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=f"non_positive_{field_name}",
        )
    if min_value is not None and fval < min_value:
        raise MlopsTrackingError(
            f"Campo numérico '{field_name}' ({fval}) abaixo do mínimo permitido ({min_value}).",
            reason=f"out_of_range_{field_name}",
        )
    if max_value is not None and fval > max_value:
        raise MlopsTrackingError(
            f"Campo numérico '{field_name}' ({fval}) acima do máximo permitido ({max_value}).",
            reason=f"out_of_range_{field_name}",
        )
    return fval


def _normalize_params(params: Mapping[str, Any]) -> dict[str, str | int | float | bool]:
    if not isinstance(params, Mapping):
        raise MlopsTrackingError(
            "params deve ser um mapeamento válido.",
            reason="invalid_params",
        )
    normalized: dict[str, str | int | float | bool] = {}
    for key in sorted(params.keys()):
        clean_key = _require_non_empty_str(key, "param_key")
        val = params[key]
        if isinstance(val, bool):
            normalized[clean_key] = val
        elif isinstance(val, int):
            normalized[clean_key] = int(val)
        elif isinstance(val, float):
            normalized[clean_key] = round(_require_finite_float(val, f"params.{clean_key}"), 6)
        elif isinstance(val, str):
            normalized[clean_key] = val
        else:
            raise MlopsTrackingError(
                f"Parâmetro '{clean_key}' possui tipo não suportado: {type(val).__name__}.",
                reason="invalid_param_value",
            )
    return normalized


def _normalize_metrics(metrics: Mapping[str, Any]) -> dict[str, float]:
    if not isinstance(metrics, Mapping) or len(metrics) == 0:
        raise MlopsTrackingError(
            "metrics deve ser um mapeamento não vazio de métricas numéricas finitas.",
            reason="empty_or_invalid_metrics",
        )
    normalized: dict[str, float] = {}
    for key in sorted(metrics.keys()):
        clean_key = _require_non_empty_str(key, "metric_key")
        fval = _require_finite_float(metrics[key], f"metrics.{clean_key}")
        normalized[clean_key] = round(fval, 6)
    return normalized


def _normalize_artifact_digests(digests: Mapping[str, Any]) -> dict[str, str]:
    if not isinstance(digests, Mapping):
        raise MlopsTrackingError(
            "artifact_digests deve ser um mapeamento válido.",
            reason="invalid_artifact_digests",
        )
    normalized: dict[str, str] = {}
    for key in sorted(digests.keys()):
        clean_key = _require_non_empty_str(key, "artifact_digest_key")
        normalized[clean_key] = _require_non_zero_hex(
            digests[key], f"artifact_digests.{clean_key}", allowed_lengths=frozenset({64})
        )
    return normalized


def _normalize_tags(tags: Mapping[str, Any]) -> dict[str, str]:
    if not isinstance(tags, Mapping):
        raise MlopsTrackingError(
            "tags deve ser um mapeamento válido.",
            reason="invalid_tags",
        )
    normalized: dict[str, str] = {}
    for key in sorted(tags.keys()):
        clean_key = _require_non_empty_str(key, "tag_key")
        val = tags[key]
        if not isinstance(val, str):
            raise MlopsTrackingError(
                f"Tag '{clean_key}' deve ser string; recebido {type(val).__name__}.",
                reason="invalid_tag_value",
            )
        normalized[clean_key] = val
    return normalized


@dataclass(frozen=True)
class DriftEnvelope:
    """Envelope operacional fail-closed para detecção de regressão de latência, drift e RAG."""

    max_latency_p99_ms: float = DEFAULT_MAX_LATENCY_P99_MS
    max_latency_regression_pct: float = DEFAULT_MAX_LATENCY_REGRESSION_PCT
    max_embedding_drift_psi: float = DEFAULT_MAX_EMBEDDING_DRIFT_PSI
    max_refusal_rate_delta: float = DEFAULT_MAX_REFUSAL_RATE_DELTA
    min_rag_faithfulness: float = DEFAULT_MIN_RAG_FAITHFULNESS
    max_cost_per_request_usd: float | None = None
    baseline_latency_p99_ms: float | None = None
    baseline_refusal_rate: float | None = None
    schema_version: str = DRIFT_ENVELOPE_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida em modo fail-closed e serializa o envelope de drift/latência."""
        if self.schema_version != DRIFT_ENVELOPE_SCHEMA_VERSION:
            raise MlopsTrackingError(
                f"schema_version incompatível em DriftEnvelope: {self.schema_version!r}.",
                reason="invalid_envelope_schema_version",
            )
        max_latency_p99_ms = _require_finite_float(
            self.max_latency_p99_ms, "max_latency_p99_ms", strictly_positive=True
        )
        max_latency_regression_pct = _require_finite_float(
            self.max_latency_regression_pct, "max_latency_regression_pct", min_value=0.0
        )
        max_embedding_drift_psi = _require_finite_float(
            self.max_embedding_drift_psi, "max_embedding_drift_psi", min_value=0.0
        )
        max_refusal_rate_delta = _require_finite_float(
            self.max_refusal_rate_delta,
            "max_refusal_rate_delta",
            min_value=0.0,
            max_value=1.0,
        )
        min_rag_faithfulness = _require_finite_float(
            self.min_rag_faithfulness,
            "min_rag_faithfulness",
            min_value=0.0,
            max_value=1.0,
        )
        max_cost = (
            None
            if self.max_cost_per_request_usd is None
            else round(
                _require_finite_float(
                    self.max_cost_per_request_usd,
                    "max_cost_per_request_usd",
                    strictly_positive=True,
                ),
                6,
            )
        )
        baseline_latency = (
            None
            if self.baseline_latency_p99_ms is None
            else round(
                _require_finite_float(
                    self.baseline_latency_p99_ms,
                    "baseline_latency_p99_ms",
                    strictly_positive=True,
                ),
                6,
            )
        )
        baseline_refusal = (
            None
            if self.baseline_refusal_rate is None
            else round(
                _require_finite_float(
                    self.baseline_refusal_rate,
                    "baseline_refusal_rate",
                    min_value=0.0,
                    max_value=1.0,
                ),
                6,
            )
        )
        return {
            "baseline_latency_p99_ms": baseline_latency,
            "baseline_refusal_rate": baseline_refusal,
            "max_cost_per_request_usd": max_cost,
            "max_embedding_drift_psi": round(max_embedding_drift_psi, 6),
            "max_latency_p99_ms": round(max_latency_p99_ms, 6),
            "max_latency_regression_pct": round(max_latency_regression_pct, 6),
            "max_refusal_rate_delta": round(max_refusal_rate_delta, 6),
            "min_rag_faithfulness": round(min_rag_faithfulness, 6),
            "schema_version": self.schema_version,
        }

    def compute_envelope_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do envelope configurado."""
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class EvalRunRecord:
    """Registro imutável e determinístico de uma execução de avaliação (RAG, serving e drift)."""

    run_id: str
    experiment_name: str
    commit_sha: str
    model_id: str
    model_version: str
    dataset_manifest_blake3: str
    weights_sha256: str
    params: Mapping[str, str | int | float | bool]
    metrics: Mapping[str, float]
    recorded_at: int
    manifest_digest: str | None = None
    artifact_digests: Mapping[str, str] = field(default_factory=dict)
    tags: Mapping[str, str] = field(default_factory=dict)
    schema_version: str = MLOPS_TRACKING_SCHEMA_VERSION

    @classmethod
    def from_model_manifest(
        cls,
        *,
        run_id: str,
        experiment_name: str,
        commit_sha: str,
        manifest: ModelArtifactManifest,
        params: Mapping[str, str | int | float | bool],
        metrics: Mapping[str, float],
        recorded_at: int,
        artifact_digests: Mapping[str, str] | None = None,
        tags: Mapping[str, str] | None = None,
    ) -> EvalRunRecord:
        """Constrói `EvalRunRecord` consumindo digests de um `ModelArtifactManifest` existente."""
        if not isinstance(manifest, ModelArtifactManifest):
            raise MlopsTrackingError(
                "manifest deve ser instância válida de ModelArtifactManifest.",
                reason="invalid_model_artifact_manifest",
            )
        manifest_digest = manifest.compute_manifest_digest()
        merged_digests = dict(artifact_digests or {})
        merged_digests.setdefault("model_artifact_manifest_sha256", manifest_digest)
        merged_tags = dict(tags or {})
        merged_tags.setdefault("scale_tier", str(manifest.scale_tier))
        return cls(
            run_id=run_id,
            experiment_name=experiment_name,
            commit_sha=commit_sha,
            model_id=manifest.model_id,
            model_version=manifest.model_version,
            dataset_manifest_blake3=manifest.dataset_manifest_blake3,
            weights_sha256=manifest.weights_sha256,
            manifest_digest=manifest_digest,
            params=dict(params),
            metrics=dict(metrics),
            recorded_at=recorded_at,
            artifact_digests=merged_digests,
            tags=merged_tags,
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida em modo fail-closed e serializa o registro em dicionário canônico."""
        if self.schema_version != MLOPS_TRACKING_SCHEMA_VERSION:
            raise MlopsTrackingError(
                f"schema_version incompatível em EvalRunRecord: {self.schema_version!r}.",
                reason="invalid_schema_version",
            )
        run_id = _require_non_empty_str(self.run_id, "run_id")
        experiment_name = _require_non_empty_str(self.experiment_name, "experiment_name")
        commit_sha = _require_non_zero_hex(
            self.commit_sha, "commit_sha", allowed_lengths=ALLOWED_COMMIT_SHA_LENGTHS
        )
        model_id = _require_immutable_model_identifier(self.model_id, "model_id")
        model_version = _require_immutable_model_identifier(self.model_version, "model_version")
        dataset_manifest_blake3 = _require_non_zero_hex(
            self.dataset_manifest_blake3, "dataset_manifest_blake3"
        )
        weights_sha256 = _require_non_zero_hex(self.weights_sha256, "weights_sha256")
        manifest_digest = (
            None
            if self.manifest_digest is None
            else _require_non_zero_hex(self.manifest_digest, "manifest_digest")
        )
        recorded_at = _require_strict_pos_int(self.recorded_at, "recorded_at")
        return {
            "artifact_digests": _normalize_artifact_digests(self.artifact_digests),
            "commit_sha": commit_sha,
            "dataset_manifest_blake3": dataset_manifest_blake3,
            "experiment_name": experiment_name,
            "manifest_digest": manifest_digest,
            "metrics": _normalize_metrics(self.metrics),
            "model_id": model_id,
            "model_version": model_version,
            "params": _normalize_params(self.params),
            "recorded_at": recorded_at,
            "run_id": run_id,
            "schema_version": self.schema_version,
            "tags": _normalize_tags(self.tags),
            "weights_sha256": weights_sha256,
        }

    def compute_record_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do `EvalRunRecord`."""
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class DriftCheckVerdict:
    """Veredito fail-closed de verificação de regressão de drift, latência e qualidade RAG."""

    run_id: str
    record_digest: str
    passed: bool
    status: DriftVerdictStatus
    reasons: tuple[str, ...]
    observed_metrics: Mapping[str, float]
    envelope_digest: str
    checked_at: int
    schema_version: str = DRIFT_VERDICT_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida consistência fail-closed do veredito e serializa em formato canônico."""
        if self.schema_version != DRIFT_VERDICT_SCHEMA_VERSION:
            raise MlopsTrackingError(
                f"schema_version incompatível em DriftCheckVerdict: {self.schema_version!r}.",
                reason="invalid_verdict_schema_version",
            )
        run_id = _require_non_empty_str(self.run_id, "run_id")
        record_digest = _require_non_zero_hex(self.record_digest, "record_digest")
        envelope_digest = _require_non_zero_hex(self.envelope_digest, "envelope_digest")
        checked_at = _require_strict_pos_int(self.checked_at, "checked_at")
        if not isinstance(self.passed, bool):
            raise MlopsTrackingError(
                f"Campo 'passed' deve ser booleano; recebido {self.passed!r}.",
                reason="invalid_passed",
            )
        if not isinstance(self.status, DriftVerdictStatus):
            raise MlopsTrackingError(
                f"Campo 'status' deve ser DriftVerdictStatus; recebido {self.status!r}.",
                reason="invalid_status",
            )
        clean_reasons = tuple(_require_non_empty_str(item, "reason") for item in self.reasons)
        if self.passed:
            if self.status is not DriftVerdictStatus.PASS or len(clean_reasons) > 0:
                raise MlopsTrackingError(
                    "Inconsistência fail-closed: veredito aprovado exige status=PASS e reasons vazio.",
                    reason="inconsistent_passing_verdict",
                )
        else:
            if self.status is DriftVerdictStatus.PASS or len(clean_reasons) == 0:
                raise MlopsTrackingError(
                    "Inconsistência fail-closed: veredito reprovado exige status de rejeição e reasons não vazio.",
                    reason="inconsistent_failing_verdict",
                )
        normalized_metrics = _normalize_metrics(self.observed_metrics)
        return {
            "checked_at": checked_at,
            "envelope_digest": envelope_digest,
            "observed_metrics": normalized_metrics,
            "passed": self.passed,
            "reasons": list(clean_reasons),
            "record_digest": record_digest,
            "run_id": run_id,
            "schema_version": self.schema_version,
            "status": self.status.value,
        }

    def compute_verdict_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do veredito de drift."""
        return sha256_canonical(self.to_canonical_dict())

    def verify_fail_closed(self) -> DriftCheckVerdict:
        """Valida estruturalmente o veredito em modo fail-closed e retorna a própria instância."""
        self.to_canonical_dict()
        return self


@runtime_checkable
class ExperimentTracker(Protocol):
    """Protocolo fino de rastreamento de experimentos (MLflow opt-in + ledger local determinístico)."""

    @property
    def backend_name(self) -> str:
        """Identificador do backend ativo (`mlflow+local` ou `local_ledger`)."""
        ...

    def log_run(self, record: EvalRunRecord) -> str:
        """Registra parâmetros, métricas e digests do `EvalRunRecord` e retorna `record_digest`."""
        ...

    def evaluate_drift(
        self,
        record: EvalRunRecord,
        envelope: DriftEnvelope,
        *,
        checked_at: int | None = None,
    ) -> DriftCheckVerdict:
        """Avalia regressão de drift/latência contra `DriftEnvelope` em modo fail-closed."""
        ...

    def read_records(self) -> tuple[EvalRunRecord, ...]:
        """Lê e verifica a integridade dos registros persistidos no ledger local."""
        ...


def evaluate_drift_envelope(
    record: EvalRunRecord,
    envelope: DriftEnvelope,
    *,
    checked_at: int | None = None,
) -> DriftCheckVerdict:
    """Avalia um `EvalRunRecord` contra `DriftEnvelope` em modo estritamente fail-closed."""
    if not isinstance(record, EvalRunRecord):
        raise MlopsTrackingError(
            "record deve ser instância válida de EvalRunRecord.",
            reason="invalid_eval_run_record",
        )
    if not isinstance(envelope, DriftEnvelope):
        raise MlopsTrackingError(
            "envelope deve ser instância válida de DriftEnvelope.",
            reason="invalid_drift_envelope",
        )

    canonical_record = record.to_canonical_dict()
    record_digest = sha256_canonical(canonical_record)
    canonical_envelope = envelope.to_canonical_dict()
    envelope_digest = sha256_canonical(canonical_envelope)
    effective_checked_at = int(time.time()) if checked_at is None else checked_at
    _require_strict_pos_int(effective_checked_at, "checked_at")

    metrics: dict[str, float] = canonical_record["metrics"]
    reasons: list[str] = []
    has_missing = False
    has_drift_violation = False
    has_latency_violation = False

    latency_p99_ms = metrics.get("latency_p99_ms")
    if latency_p99_ms is None:
        reasons.append("missing_latency_p99_ms")
        has_missing = True
    else:
        if latency_p99_ms > canonical_envelope["max_latency_p99_ms"]:
            reasons.append("latency_p99_exceeds_envelope")
            has_latency_violation = True
        baseline_latency = canonical_envelope["baseline_latency_p99_ms"]
        if baseline_latency is not None:
            regression_pct = ((latency_p99_ms - baseline_latency) / baseline_latency) * 100.0
            if regression_pct > canonical_envelope["max_latency_regression_pct"]:
                reasons.append("latency_regression_exceeds_envelope")
                has_latency_violation = True

    embedding_drift_psi = metrics.get("embedding_drift_psi")
    if embedding_drift_psi is None:
        reasons.append("missing_embedding_drift_psi")
        has_missing = True
    elif embedding_drift_psi > canonical_envelope["max_embedding_drift_psi"]:
        reasons.append("embedding_drift_psi_exceeds_envelope")
        has_drift_violation = True

    rag_faithfulness = metrics.get("rag_faithfulness")
    if (
        rag_faithfulness is not None
        and rag_faithfulness < canonical_envelope["min_rag_faithfulness"]
    ):
        reasons.append("rag_faithfulness_below_envelope")

    baseline_refusal = canonical_envelope["baseline_refusal_rate"]
    refusal_rate = metrics.get("fail_closed_refusal_rate")
    if baseline_refusal is not None:
        if refusal_rate is None:
            reasons.append("missing_fail_closed_refusal_rate")
            has_missing = True
        elif abs(refusal_rate - baseline_refusal) > canonical_envelope["max_refusal_rate_delta"]:
            reasons.append("refusal_rate_delta_exceeds_envelope")
            has_drift_violation = True

    max_cost = canonical_envelope["max_cost_per_request_usd"]
    if max_cost is not None:
        cost_usd = metrics.get("cost_per_request_usd")
        if cost_usd is None:
            reasons.append("missing_cost_per_request_usd")
            has_missing = True
        elif cost_usd > max_cost:
            reasons.append("cost_per_request_exceeds_envelope")

    if not reasons:
        status = DriftVerdictStatus.PASS
        passed = True
    elif has_missing:
        status = DriftVerdictStatus.REJECTED_INVALID_RECORD
        passed = False
    elif has_drift_violation:
        status = DriftVerdictStatus.REJECTED_DRIFT_REGRESSION
        passed = False
    elif has_latency_violation:
        status = DriftVerdictStatus.REJECTED_LATENCY_REGRESSION
        passed = False
    else:
        status = DriftVerdictStatus.REJECTED_QUALITY_REGRESSION
        passed = False

    return DriftCheckVerdict(
        run_id=canonical_record["run_id"],
        record_digest=record_digest,
        passed=passed,
        status=status,
        reasons=tuple(reasons),
        observed_metrics=dict(metrics),
        envelope_digest=envelope_digest,
        checked_at=effective_checked_at,
    ).verify_fail_closed()


class MlflowOrLocalTracker:
    """Implementação de `ExperimentTracker` com MLflow opt-in e ledger local determinístico.

    Quando `MLFLOW_TRACKING_URI` (ou `tracking_uri`) e o pacote `mlflow` (ou `mlflow_module`)
    estão presentes, registra parâmetros, métricas e tags no MLflow além de persistir o evento
    no ledger local JSONL. Em CI offline (sem MLflow configurado), opera de forma determinística
    usando apenas o ledger local.
    """

    def __init__(
        self,
        ledger_path: str | Path,
        *,
        tracking_uri: str | None = None,
        mlflow_module: Any | None = None,
        require_mlflow: bool = False,
    ) -> None:
        path = Path(ledger_path)
        if path.is_dir():
            path = path / MLOPS_LEDGER_FILENAME
        self._ledger_path = path

        env_uri = os.environ.get("MLFLOW_TRACKING_URI", "").strip()
        resolved_uri = (tracking_uri.strip() if tracking_uri is not None else env_uri) or None
        self._tracking_uri = resolved_uri
        self._mlflow: Any | None = None

        if resolved_uri is not None:
            if mlflow_module is not None:
                self._mlflow = mlflow_module
            else:
                try:
                    self._mlflow = importlib.import_module("mlflow")
                except ImportError as exc:
                    if require_mlflow:
                        raise MlopsTrackingError(
                            "Pacote 'mlflow' ausente com require_mlflow=True.",
                            reason="mlflow_unavailable",
                        ) from exc
                    self._mlflow = None
        elif require_mlflow:
            raise MlopsTrackingError(
                "MLFLOW_TRACKING_URI não definido com require_mlflow=True.",
                reason="mlflow_tracking_uri_missing",
            )

    @property
    def ledger_path(self) -> Path:
        """Caminho do arquivo JSONL determinístico do ledger local."""
        return self._ledger_path

    @property
    def backend_name(self) -> str:
        """Retorna `mlflow+local` quando MLflow está ativo ou `local_ledger` em CI offline."""
        return "mlflow+local" if self._mlflow is not None else "local_ledger"

    def _append_ledger_entry(self, entry: Mapping[str, Any]) -> None:
        self._ledger_path.parent.mkdir(parents=True, exist_ok=True)
        line = canonical_json_bytes(entry).decode("utf-8") + "\n"
        with self._ledger_path.open("a", encoding="utf-8") as handle:
            handle.write(line)

    def _log_to_mlflow(self, canonical_record: Mapping[str, Any], record_digest: str) -> None:
        assert self._mlflow is not None
        assert self._tracking_uri is not None
        self._mlflow.set_tracking_uri(self._tracking_uri)
        self._mlflow.set_experiment(canonical_record["experiment_name"])

        mlflow_params: dict[str, Any] = {
            "commit_sha": canonical_record["commit_sha"],
            "dataset_manifest_blake3": canonical_record["dataset_manifest_blake3"],
            "model_id": canonical_record["model_id"],
            "model_version": canonical_record["model_version"],
            "record_digest": record_digest,
            "weights_sha256": canonical_record["weights_sha256"],
        }
        for key, value in canonical_record["params"].items():
            mlflow_params[f"param.{key}"] = value
        for key, digest in canonical_record["artifact_digests"].items():
            mlflow_params[f"artifact_digest.{key}"] = digest

        mlflow_tags: dict[str, str] = {
            "arkhe.schema_version": canonical_record["schema_version"],
            "arkhe.invariant": MLOPS_TRACKING_INVARIANT,
        }
        if canonical_record["manifest_digest"] is not None:
            mlflow_tags["arkhe.manifest_digest"] = canonical_record["manifest_digest"]
        for key, value in canonical_record["tags"].items():
            mlflow_tags[key] = value

        with self._mlflow.start_run(run_name=canonical_record["run_id"]):
            self._mlflow.log_params(mlflow_params)
            self._mlflow.log_metrics(dict(canonical_record["metrics"]))
            self._mlflow.set_tags(mlflow_tags)

    def log_run(self, record: EvalRunRecord) -> str:
        """Valida e registra `EvalRunRecord` em MLflow (se ativo) e no ledger local JSONL."""
        if not isinstance(record, EvalRunRecord):
            raise MlopsTrackingError(
                "log_run exige instância válida de EvalRunRecord.",
                reason="invalid_eval_run_record",
            )
        canonical_record = record.to_canonical_dict()
        record_digest = sha256_canonical(canonical_record)

        if self._mlflow is not None:
            self._log_to_mlflow(canonical_record, record_digest)

        self._append_ledger_entry(
            {
                "backend": self.backend_name,
                "entry_kind": "eval_run",
                "record": canonical_record,
                "record_digest": record_digest,
            }
        )
        return record_digest

    def evaluate_drift(
        self,
        record: EvalRunRecord,
        envelope: DriftEnvelope,
        *,
        checked_at: int | None = None,
    ) -> DriftCheckVerdict:
        """Avalia regressão de drift/latência fail-closed e persiste o veredito no ledger local."""
        verdict = evaluate_drift_envelope(record, envelope, checked_at=checked_at)
        canonical_verdict = verdict.to_canonical_dict()
        verdict_digest = sha256_canonical(canonical_verdict)
        self._append_ledger_entry(
            {
                "backend": self.backend_name,
                "entry_kind": "drift_verdict",
                "verdict": canonical_verdict,
                "verdict_digest": verdict_digest,
            }
        )
        return verdict

    def read_records(self) -> tuple[EvalRunRecord, ...]:
        """Lê registros `eval_run` do ledger local e verifica `record_digest` em modo fail-closed."""
        if not self._ledger_path.exists():
            return ()

        records: list[EvalRunRecord] = []
        raw_lines = self._ledger_path.read_text(encoding="utf-8").splitlines()
        for line_number, raw_line in enumerate(raw_lines, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                entry = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise MlopsTrackingError(
                    f"Linha {line_number} do ledger local contém JSON inválido: {exc}",
                    reason="invalid_ledger_entry",
                ) from exc
            if not isinstance(entry, Mapping):
                raise MlopsTrackingError(
                    f"Linha {line_number} do ledger local deve ser um objeto JSON.",
                    reason="invalid_ledger_entry",
                )
            if entry.get("entry_kind") != "eval_run":
                continue

            payload = entry.get("record")
            expected_digest = entry.get("record_digest")
            if not isinstance(payload, Mapping) or not isinstance(expected_digest, str):
                raise MlopsTrackingError(
                    f"Linha {line_number} do ledger local não contém record/record_digest válidos.",
                    reason="invalid_ledger_entry",
                )
            computed_digest = sha256_canonical(payload)
            if computed_digest != expected_digest:
                raise MlopsTrackingError(
                    f"Adulteração detectada na linha {line_number} do ledger local: "
                    f"record_digest esperado {expected_digest}, calculado {computed_digest}.",
                    reason="ledger_integrity_mismatch",
                )

            record = EvalRunRecord(
                run_id=payload["run_id"],
                experiment_name=payload["experiment_name"],
                commit_sha=payload["commit_sha"],
                model_id=payload["model_id"],
                model_version=payload["model_version"],
                dataset_manifest_blake3=payload["dataset_manifest_blake3"],
                weights_sha256=payload["weights_sha256"],
                manifest_digest=payload.get("manifest_digest"),
                params=dict(payload["params"]),
                metrics=dict(payload["metrics"]),
                recorded_at=payload["recorded_at"],
                artifact_digests=dict(payload.get("artifact_digests", {})),
                tags=dict(payload.get("tags", {})),
                schema_version=payload.get("schema_version", MLOPS_TRACKING_SCHEMA_VERSION),
            )
            record.to_canonical_dict()
            records.append(record)
        return tuple(records)


__all__ = [
    "ALLOWED_COMMIT_SHA_LENGTHS",
    "DEFAULT_MAX_EMBEDDING_DRIFT_PSI",
    "DEFAULT_MAX_LATENCY_P99_MS",
    "DEFAULT_MAX_LATENCY_REGRESSION_PCT",
    "DEFAULT_MAX_REFUSAL_RATE_DELTA",
    "DEFAULT_MIN_RAG_FAITHFULNESS",
    "DRIFT_ENVELOPE_SCHEMA_VERSION",
    "DRIFT_VERDICT_SCHEMA_VERSION",
    "MLOPS_LEDGER_FILENAME",
    "MLOPS_TRACKING_INVARIANT",
    "MLOPS_TRACKING_SCHEMA_VERSION",
    "DriftCheckVerdict",
    "DriftEnvelope",
    "DriftVerdictStatus",
    "EvalRunRecord",
    "ExperimentTracker",
    "MlflowOrLocalTracker",
    "MlopsTrackingError",
    "evaluate_drift_envelope",
]
