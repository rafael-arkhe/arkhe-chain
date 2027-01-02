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

import configparser
import hashlib
import importlib
import json
import math
import os
import re
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.aaca_algorithm_card import EpistemicState
from arkhe_runtime.experiment_contract import jcs_canonical_bytes, sha256_jcs_canonical
from arkhe_runtime.f01_jcs_core import is_strict_hex
from arkhe_runtime.http_egress import (
    HttpEgressError,
    fetch_bounded_bytes,
    read_bounded_bytes,
    validate_http_url_syntax,
)
from arkhe_runtime.model_artifact_manifest import (
    HarnessArtifactBlock,
    ModelArtifactManifest,
    ModelArtifactManifestError,
    is_mutable_model_alias,
)
from arkhe_runtime.presto_leakage_gate import (
    PrestoLeakageGateError,
    PrestoLeakageVerdict,
    normalize_feature_name,
)


def _unwrap_enum_value(value: Any) -> Any:
    return value.value if isinstance(value, Enum) else value


MLOPS_TRACKING_SCHEMA_VERSION = "arkhe.mlops.eval-run-record.v1"
DRIFT_VERDICT_SCHEMA_VERSION = "arkhe.mlops.drift-check-verdict.v1"
DRIFT_ENVELOPE_SCHEMA_VERSION = "arkhe.mlops.drift-envelope.v1"
PRESTO_CLAIM_STAT_VERDICT_SCHEMA_VERSION = "arkhe.mlops.presto-claim-stat-verdict.v1"
MLOPS_LEDGER_FILENAME = "experiment_ledger.jsonl"
MLOPS_TRACKING_INVARIANT = "INV-ARKHE-MLOPS-01"
PRESTO_EPISTEMIC_OVERCLAIM_REASON = "presto_epistemic_overclaim"

PRESTO_PRODUCTION_UPTIME_CAUSAL_SCOPE = "PRODUCTION_UPTIME_CAUSAL"
PRESTO_REASON_EPISTEMIC_OVERCLAIM = "presto_epistemic_overclaim"
PRESTO_REASON_MISSING_STAT_RECEIPT = "missing_presto_stat_validation_receipt_digest"
PRESTO_REASON_STAT_RECEIPT_MISMATCH = "presto_stat_validation_receipt_digest_mismatch"
PRESTO_REASON_STAT_VALIDATION_FAILED = "presto_stat_validation_failed"

PRESTO_NON_PRODUCTION_CAUSAL_DATASETS: frozenset[str] = frozenset(
    {
        "travis_torrent",
        "perfherder",
        "ghalogs",
        "squad",
        "synthetic_gaussian_copula",
    }
)
PRESTO_REAL_PROXY_DATASETS: frozenset[str] = frozenset(
    {
        "travis_torrent",
        "perfherder",
        "ghalogs",
        "squad",
    }
)
PRESTO_ALLOWED_DATASET_KINDS: frozenset[str] = PRESTO_NON_PRODUCTION_CAUSAL_DATASETS
PRESTO_ALLOWED_CLAIM_SCOPES: frozenset[str] = frozenset(
    {
        "DESCRIPTIVE_PROXY_CORRELATION",
        "BENCHMARK_DIAGNOSTIC",
        "SYNTHETIC_STRESS_TEST",
        "CI_OBSERVATIONAL_TELEMETRY",
        "PRODUCTION_UPTIME_CAUSAL",
    }
)
PRESTO_ALLOWED_DATA_ORIGINS: frozenset[str] = frozenset(
    {
        "SYNTHETIC",
        "SIMULATION",
        "DERIVED",
        "SENSOR",
        "EXPERIMENT",
    }
)
PRESTO_DATASET_DEFAULT_ORIGINS: Mapping[str, str] = {
    "travis_torrent": "DERIVED",
    "perfherder": "DERIVED",
    "ghalogs": "DERIVED",
    "squad": "DERIVED",
    "synthetic_gaussian_copula": "SYNTHETIC",
}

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
    REJECTED_PRESTO_LEAKAGE = "REJECTED_PRESTO_LEAKAGE"
    REJECTED_PRESTO_CLAIM_BOUNDARY = "REJECTED_PRESTO_CLAIM_BOUNDARY"
    REJECTED_COMPARABILITY_VIOLATION = "REJECTED_COMPARABILITY_VIOLATION"
    REJECTED_INVALID_RECORD = "REJECTED_INVALID_RECORD"


def _reject_non_finite_json_constant(token: str) -> Any:
    raise ValueError(f"Constante JSON não finita proibida: {token!r}.")


def _parse_strict_finite_float(token: str) -> float:
    """Converte literal float JSON garantindo finitude IEEE-754 (rejeita overflow como `1e309`/`-1e309`)."""
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(
            f"FAIL_CLOSED: valor numérico JSON não finito (overflow IEEE-754) proibido: {token!r}."
        )
    return value


def _reject_lone_surrogates(value: Any) -> Any:
    """Valida UTF-8 estrito em todas as chaves e strings decodificadas, rejeitando surrogates isolados."""
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(
                f"FAIL_CLOSED: string JSON inválida em UTF-8 estrito (surrogate isolado): {exc}"
            ) from exc
        return value
    if isinstance(value, list):
        for item in value:
            _reject_lone_surrogates(item)
        return value
    if isinstance(value, dict):
        for key, item in value.items():
            _reject_lone_surrogates(key)
            _reject_lone_surrogates(item)
        return value
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves JSON duplicadas exatas ou colisões após normalização Unicode NFC em fail-closed."""
    obj: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada proibida: {key!r}.")
        try:
            key.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(
                f"FAIL_CLOSED: chave JSON inválida em UTF-8 estrito: {key!r}."
            ) from exc
        normalized_key = unicodedata.normalize("NFC", key)
        if normalized_key in seen_nfc:
            raise ValueError(
                "FAIL_CLOSED: colisão de chaves JSON após normalização NFC: "
                f"{seen_nfc[normalized_key]!r} vs {key!r} -> {normalized_key!r}."
            )
        seen_nfc[normalized_key] = key
        obj[key] = value
    return obj


def _loads_strict_json(raw: str | bytes | bytearray) -> Any:
    """Desserializa JSON estrito em modo fail-closed (F0.1): rejeita não finitos, overflow IEEE-754, surrogates e chaves duplicadas/NFC."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError(f"FAIL_CLOSED: payload JSON inválido em UTF-8 estrito: {exc}") from exc
    else:
        text = raw
    parsed = json.loads(
        text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_non_finite_json_constant,
        parse_float=_parse_strict_finite_float,
    )
    return _reject_lone_surrogates(parsed)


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
    cleaned = value.lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) not in allowed_lengths:
        expected = "/".join(str(n) for n in sorted(allowed_lengths))
        raise MlopsTrackingError(
            f"Campo '{field_name}' deve ter {expected} dígitos hexadecimais; "
            f"recebido {len(cleaned)}.",
            reason=f"invalid_{field_name}",
        )
    if not is_strict_hex(cleaned, allowed_lengths=allowed_lengths, lowercase_only=True):
        raise MlopsTrackingError(
            f"Campo '{field_name}' contém caracteres hexadecimais inválidos.",
            reason=f"invalid_{field_name}",
        )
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


def _normalize_presto_dataset_kind(value: Any, field_name: str = "presto_dataset_kind") -> str:
    cleaned = _require_non_empty_str(_unwrap_enum_value(value), field_name).lower()
    if cleaned not in PRESTO_ALLOWED_DATASET_KINDS:
        raise MlopsTrackingError(
            f"Campo '{field_name}' inválido: {value!r}. "
            f"Permitidos: {sorted(PRESTO_ALLOWED_DATASET_KINDS)}.",
            reason=f"invalid_{field_name}",
        )
    return cleaned


def _normalize_presto_claimed_scope(value: Any, field_name: str = "presto_claimed_scope") -> str:
    cleaned = _require_non_empty_str(_unwrap_enum_value(value), field_name).upper()
    if cleaned not in PRESTO_ALLOWED_CLAIM_SCOPES:
        raise MlopsTrackingError(
            f"Campo '{field_name}' inválido: {value!r}. "
            f"Permitidos: {sorted(PRESTO_ALLOWED_CLAIM_SCOPES)}.",
            reason=f"invalid_{field_name}",
        )
    return cleaned


def _normalize_presto_data_origin(value: Any, field_name: str = "data_origin") -> str:
    cleaned = _require_non_empty_str(_unwrap_enum_value(value), field_name).upper()
    if cleaned not in PRESTO_ALLOWED_DATA_ORIGINS:
        raise MlopsTrackingError(
            f"Campo '{field_name}' inválido: {value!r}. "
            f"Permitidos: {sorted(PRESTO_ALLOWED_DATA_ORIGINS)}.",
            reason=f"invalid_{field_name}",
        )
    return cleaned


def _try_import_presto_telemetry_contract() -> Any | None:
    """Importa `reality_compiler.presto_telemetry_contract` (stdlib-only) quando disponível."""
    try:
        return importlib.import_module("reality_compiler.presto_telemetry_contract")
    except ModuleNotFoundError:
        python_root = Path(__file__).resolve().parents[3] / "python"
        if (python_root / "reality_compiler" / "presto_telemetry_contract.py").is_file():
            root_str = str(python_root)
            if root_str not in sys.path:
                sys.path.insert(0, root_str)
            try:
                return importlib.import_module("reality_compiler.presto_telemetry_contract")
            except ModuleNotFoundError:
                return None
        return None


PDM_REASON_EPISTEMIC_OVERCLAIM = "pdm_epistemic_overclaim"
PDM_REASON_CONTRACT_UNAVAILABLE = "pdm_epistemic_contract_unavailable"


def _try_import_pdm_epistemic_contract() -> Any | None:
    """Importa o SSOT único `reality_compiler.pdm_epistemic_contract` (stdlib-only) quando disponível."""
    try:
        return importlib.import_module("reality_compiler.pdm_epistemic_contract")
    except ModuleNotFoundError:
        python_root = Path(__file__).resolve().parents[3] / "python"
        if (python_root / "reality_compiler" / "pdm_epistemic_contract.py").is_file():
            root_str = str(python_root)
            if root_str not in sys.path:
                sys.path.insert(0, root_str)
            try:
                return importlib.import_module("reality_compiler.pdm_epistemic_contract")
            except ModuleNotFoundError:
                return None
        return None


@runtime_checkable
class PdmEpistemicBoundaryVerdict(Protocol):
    """Protocolo stdlib-only de veredito da fronteira epistêmica PdM Indústria 4.0 (Arez 2026)."""

    @property
    def passed(self) -> bool: ...

    @property
    def model_or_report_id(self) -> str: ...

    @property
    def contract_version(self) -> str | None: ...

    @property
    def reasons(self) -> tuple[str, ...]: ...


@dataclass(frozen=True)
class PdmEpistemicBoundaryReceipt:
    """Recibo auditável stdlib-only retornado pelo consumidor PdM em `mlops_tracking`."""

    passed: bool
    model_or_report_id: str
    dataset_context: str
    task_output: str
    claimed_scope: str
    data_origin: str | None
    longitudinal_field_days: int
    observed_failure_cycles: int
    asset_cohort_size: int
    contract_version: str | None
    reasons: tuple[str, ...]
    boundary_note: str


def evaluate_pdm_epistemic_boundary(
    *,
    model_or_report_id: str,
    dataset_context: str,
    task_output: str,
    claimed_scope: str,
    metrics: Mapping[str, float | None],
    data_origin: str | None = None,
    longitudinal_field_days: int = 0,
    observed_failure_cycles: int = 0,
    asset_cohort_size: int = 1,
    xai_disclosure: Mapping[str, Any] | None = None,
) -> PdmEpistemicBoundaryReceipt:
    """Consumidor real stdlib-only que delega exclusivamente ao SSOT `reality_compiler.pdm_epistemic_contract`.

    Falha fechado (`passed=False`) quando o contrato SSOT não está disponível ou quando
    há overclaim epistêmico; rejeita com `MlopsTrackingError` em violações de schema.
    """
    report_id = _require_non_empty_str(model_or_report_id, "model_or_report_id")
    norm_dataset = _require_non_empty_str(dataset_context, "dataset_context")
    norm_task = _require_non_empty_str(task_output, "task_output")
    norm_scope = _require_non_empty_str(claimed_scope, "claimed_scope")
    if not isinstance(metrics, Mapping):
        raise MlopsTrackingError(
            f"Campo 'metrics' deve ser Mapping; recebido {type(metrics).__name__}.",
            reason="invalid_pdm_metrics",
        )

    contract_mod = _try_import_pdm_epistemic_contract()
    if contract_mod is None:
        return PdmEpistemicBoundaryReceipt(
            passed=False,
            model_or_report_id=report_id,
            dataset_context=norm_dataset,
            task_output=norm_task,
            claimed_scope=norm_scope,
            data_origin=data_origin,
            longitudinal_field_days=longitudinal_field_days,
            observed_failure_cycles=observed_failure_cycles,
            asset_cohort_size=asset_cohort_size,
            contract_version=None,
            reasons=(PDM_REASON_CONTRACT_UNAVAILABLE,),
            boundary_note=(
                "FAIL_CLOSED: contrato SSOT reality_compiler.pdm_epistemic_contract indisponível."
            ),
        )

    try:
        enum_context = contract_mod.PdmDatasetContext(norm_dataset)
        enum_task = contract_mod.PdmTaskOutput(norm_task)
        enum_scope = contract_mod.PdmClaimScope(norm_scope)
        enum_origin = None
        if data_origin is not None:
            ir_mod = importlib.import_module("reality_compiler.ir_contracts")
            enum_origin = ir_mod.DataOrigin(data_origin)
        metric_report = contract_mod.PdmMetricReport(
            accuracy=metrics.get("accuracy"),
            recall=metrics.get("recall"),
            precision=metrics.get("precision"),
            f1=metrics.get("f1"),
            rmse=metrics.get("rmse"),
            mttr_hours=metrics.get("mttr_hours"),
            mtbf=metrics.get("mtbf"),
            oee=metrics.get("oee"),
            operational_efficiency_delta=metrics.get("operational_efficiency_delta"),
            false_alarm_rate=metrics.get("false_alarm_rate"),
        )
        xai_obj = None
        if xai_disclosure is not None:
            if not isinstance(xai_disclosure, Mapping):
                raise MlopsTrackingError(
                    "Campo 'xai_disclosure' deve ser Mapping ou None.",
                    reason="invalid_pdm_xai_disclosure",
                )
            raw_attrs = xai_disclosure.get("feature_attribution_summary", ())
            attrs = tuple(raw_attrs) if isinstance(raw_attrs, (list, tuple)) else raw_attrs
            xai_obj = contract_mod.PdmXaiDisclosure(
                method=xai_disclosure.get("method", ""),
                auditable_artifact_uri=xai_disclosure.get("auditable_artifact_uri", ""),
                human_operator_reviewed=xai_disclosure.get("human_operator_reviewed", False),
                feature_attribution_summary=attrs,
                causal_field_verified=xai_disclosure.get("causal_field_verified", False),
            )
    except (ValueError, TypeError, contract_mod.PdmSchemaValidationError) as exc:
        raise MlopsTrackingError(
            f"Schema inválido para avaliação PdM {report_id!r}: {exc}",
            reason="invalid_pdm_schema",
        ) from exc

    try:
        assessment = contract_mod.enforce_pdm_epistemic_boundary(
            model_or_report_id=report_id,
            dataset_context=enum_context,
            task_output=enum_task,
            claimed_scope=enum_scope,
            metrics=metric_report,
            data_origin=enum_origin,
            longitudinal_field_days=longitudinal_field_days,
            observed_failure_cycles=observed_failure_cycles,
            asset_cohort_size=asset_cohort_size,
            xai_disclosure=xai_obj,
        )
    except contract_mod.PdmEpistemicOverclaimError as exc:
        return PdmEpistemicBoundaryReceipt(
            passed=False,
            model_or_report_id=report_id,
            dataset_context=enum_context.value,
            task_output=enum_task.value,
            claimed_scope=enum_scope.value,
            data_origin=None if enum_origin is None else enum_origin.value,
            longitudinal_field_days=longitudinal_field_days,
            observed_failure_cycles=observed_failure_cycles,
            asset_cohort_size=asset_cohort_size,
            contract_version=contract_mod.PDM_CONTRACT_VERSION,
            reasons=(PDM_REASON_EPISTEMIC_OVERCLAIM,),
            boundary_note=str(exc),
        )
    except contract_mod.PdmSchemaValidationError as exc:
        raise MlopsTrackingError(
            f"Violação de schema PdM em {report_id!r}: {exc}",
            reason="invalid_pdm_schema",
        ) from exc

    return PdmEpistemicBoundaryReceipt(
        passed=assessment.allowed,
        model_or_report_id=assessment.model_or_report_id,
        dataset_context=assessment.dataset_context.value,
        task_output=assessment.task_output.value,
        claimed_scope=assessment.claimed_scope.value,
        data_origin=assessment.data_origin.value,
        longitudinal_field_days=assessment.longitudinal_field_days,
        observed_failure_cycles=assessment.observed_failure_cycles,
        asset_cohort_size=assessment.asset_cohort_size,
        contract_version=assessment.contract_version,
        reasons=(),
        boundary_note=assessment.boundary_note,
    )


@runtime_checkable
class PrestoClaimAndStatVerdict(Protocol):
    """Protocolo stdlib-only de veredito da fronteira epistêmica (`ClaimScope`) e recibo estatístico PRESTO."""

    @property
    def passed(self) -> bool:
        """Indica se tanto a fronteira epistêmica quanto a validação estatística foram aprovadas."""
        ...

    @property
    def dataset_kind(self) -> str | None:
        """Dataset proxy ou sintético declarado (`travis_torrent`, `perfherder`, `ghalogs`, `squad`, `synthetic_gaussian_copula`)."""
        ...

    @property
    def claimed_scope(self) -> str | None:
        """Escopo epistêmico declarado (`ClaimScope`)."""
        ...

    @property
    def data_origin(self) -> str | None:
        """Origem epistêmica resolvida (`DataOrigin`)."""
        ...

    @property
    def stat_validation_passed(self) -> bool:
        """Indica aprovação no recibo estatístico PRESTO (`nested-CV` + bootstrap)."""
        ...

    @property
    def stat_receipt_digest(self) -> str | None:
        """Digest SHA-256 canônico JCS do recibo estatístico PRESTO."""
        ...

    @property
    def reasons(self) -> tuple[str, ...]:
        """Códigos de rejeição fail-closed (vazio quando `passed=True`)."""
        ...

    def compute_verdict_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) deste veredito."""
        ...

    def verify_fail_closed(self) -> PrestoClaimAndStatVerdict:
        """Valida consistência estrutural fail-closed e retorna a própria instância."""
        ...


@runtime_checkable
class MetricComparabilityVerdict(Protocol):
    """Protocolo fino stdlib-only de veredito da auditoria unificada de comparabilidade (Eixo 4).

    Consome o ``MetricComparabilityReceipt`` emitido pelo contrato SSOT
    ``reality_compiler.metric_comparability_contract`` cobrindo os 6 controles da literatura
    (``7718``, ``7733/7734``, ``7729``, ``7444``, ``app16042024``, ``s25123762``).
    """

    @property
    def passed(self) -> bool:
        """Indica aprovação simultânea dos 6 controles do Eixo 4."""
        ...

    @property
    def reasons(self) -> tuple[str, ...]:
        """Códigos de rejeição fail-closed (vazio quando `passed=True`)."""
        ...

    @property
    def receipt_digest(self) -> str:
        """Digest SHA-256 canônico JCS (RFC 8785) do recibo de comparabilidade."""
        ...

    def compute_receipt_digest(self) -> str:
        """Recalcula o digest SHA-256 canônico JCS do recibo de comparabilidade."""
        ...

    def verify_fail_closed(self) -> MetricComparabilityVerdict:
        """Valida integridade estrutural e criptográfica em modo fail-closed."""
        ...


@dataclass(frozen=True)
class PrestoClaimAndStatReceipt:
    """Implementação canônica stdlib-only de `PrestoClaimAndStatVerdict`."""

    passed: bool
    dataset_kind: str | None = None
    claimed_scope: str | None = None
    data_origin: str | None = None
    stat_validation_passed: bool = True
    stat_receipt_digest: str | None = None
    reasons: tuple[str, ...] = ()
    schema_version: str = PRESTO_CLAIM_STAT_VERDICT_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida consistência fail-closed e serializa o veredito em formato canônico."""
        if self.schema_version != PRESTO_CLAIM_STAT_VERDICT_SCHEMA_VERSION:
            raise MlopsTrackingError(
                "schema_version incompatível em PrestoClaimAndStatReceipt: "
                f"{self.schema_version!r}.",
                reason="invalid_presto_claim_verdict_schema_version",
            )
        if not isinstance(self.passed, bool):
            raise MlopsTrackingError(
                f"Campo 'passed' deve ser booleano; recebido {self.passed!r}.",
                reason="invalid_presto_claim_passed",
            )
        if not isinstance(self.stat_validation_passed, bool):
            raise MlopsTrackingError(
                "Campo 'stat_validation_passed' deve ser booleano; "
                f"recebido {self.stat_validation_passed!r}.",
                reason="invalid_stat_validation_passed",
            )
        norm_dataset = (
            None
            if self.dataset_kind is None
            else _normalize_presto_dataset_kind(self.dataset_kind, "dataset_kind")
        )
        norm_scope = (
            None
            if self.claimed_scope is None
            else _normalize_presto_claimed_scope(self.claimed_scope, "claimed_scope")
        )
        norm_origin = (
            None
            if self.data_origin is None
            else _normalize_presto_data_origin(self.data_origin, "data_origin")
        )
        norm_digest = (
            None
            if self.stat_receipt_digest is None
            else _require_non_zero_hex(self.stat_receipt_digest, "stat_receipt_digest")
        )
        clean_reasons = tuple(_require_non_empty_str(item, "reason") for item in self.reasons)
        if self.passed:
            if not self.stat_validation_passed or len(clean_reasons) > 0:
                raise MlopsTrackingError(
                    "Inconsistência fail-closed: PrestoClaimAndStatReceipt aprovado exige "
                    "stat_validation_passed=True e reasons vazio.",
                    reason="inconsistent_passing_presto_claim_verdict",
                )
        elif len(clean_reasons) == 0:
            raise MlopsTrackingError(
                "Inconsistência fail-closed: PrestoClaimAndStatReceipt reprovado exige reasons não vazio.",
                reason="inconsistent_failing_presto_claim_verdict",
            )
        return {
            "claimed_scope": norm_scope,
            "data_origin": norm_origin,
            "dataset_kind": norm_dataset,
            "passed": self.passed,
            "reasons": list(clean_reasons),
            "schema_version": self.schema_version,
            "stat_receipt_digest": norm_digest,
            "stat_validation_passed": self.stat_validation_passed,
        }

    def compute_verdict_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) do veredito."""
        return sha256_jcs_canonical(self.to_canonical_dict())

    def verify_fail_closed(self) -> PrestoClaimAndStatReceipt:
        """Valida estruturalmente o veredito em modo fail-closed e retorna a própria instância."""
        self.to_canonical_dict()
        return self


def evaluate_presto_claim_boundary(
    *,
    model_or_report_id: str,
    dataset_kind: str | None,
    claimed_scope: str | None,
    data_origin: str | None = None,
    stat_validation_passed: bool = True,
    stat_receipt_digest: str | None = None,
    stat_failure_reasons: tuple[str, ...] = (),
) -> PrestoClaimAndStatReceipt:
    """Avalia a trava epistêmica anti-overclaim PRESTO (100% stdlib-only, fail-closed).

    Reutiliza `reality_compiler.presto_telemetry_contract.enforce_presto_claim_boundary`
    quando disponível; caso contrário aplica o contrato fail-closed equivalente em stdlib pura.
    """
    report_id = _require_non_empty_str(model_or_report_id, "model_or_report_id")
    norm_dataset = (
        None
        if dataset_kind is None
        else _normalize_presto_dataset_kind(dataset_kind, "presto_dataset_kind")
    )
    norm_scope = (
        None
        if claimed_scope is None
        else _normalize_presto_claimed_scope(claimed_scope, "presto_claimed_scope")
    )
    norm_origin = (
        None if data_origin is None else _normalize_presto_data_origin(data_origin, "data_origin")
    )
    norm_digest = (
        None
        if stat_receipt_digest is None
        else _require_non_zero_hex(stat_receipt_digest, "presto_stat_validation_receipt_digest")
    )

    reasons: list[str] = []
    resolved_origin = norm_origin
    if resolved_origin is None and norm_dataset is not None:
        resolved_origin = PRESTO_DATASET_DEFAULT_ORIGINS[norm_dataset]

    if norm_scope is not None:
        if norm_dataset is None:
            if norm_scope == PRESTO_PRODUCTION_UPTIME_CAUSAL_SCOPE:
                reasons.append(PRESTO_REASON_EPISTEMIC_OVERCLAIM)
        else:
            contract_mod = _try_import_presto_telemetry_contract()
            if contract_mod is not None:
                try:
                    enum_dataset = contract_mod.ProxyDatasetKind(norm_dataset)
                    enum_scope = contract_mod.ClaimScope(norm_scope)
                    enum_origin = None
                    if norm_origin is not None:
                        ir_mod = importlib.import_module("reality_compiler.ir_contracts")
                        enum_origin = ir_mod.DataOrigin(norm_origin)
                    assessment = contract_mod.enforce_presto_claim_boundary(
                        model_or_report_id=report_id,
                        dataset_kind=enum_dataset,
                        claimed_scope=enum_scope,
                        data_origin=enum_origin,
                    )
                    resolved_origin = assessment.data_origin.value
                except contract_mod.PrestoClaimBoundaryError:
                    reasons.append(PRESTO_REASON_EPISTEMIC_OVERCLAIM)
            else:
                if norm_dataset == "synthetic_gaussian_copula" and resolved_origin not in {
                    "SYNTHETIC",
                    "SIMULATION",
                }:
                    reasons.append(PRESTO_REASON_EPISTEMIC_OVERCLAIM)
                elif norm_dataset in PRESTO_REAL_PROXY_DATASETS and resolved_origin in {
                    "SENSOR",
                    "EXPERIMENT",
                }:
                    reasons.append(PRESTO_REASON_EPISTEMIC_OVERCLAIM)
                elif (
                    norm_dataset == "synthetic_gaussian_copula"
                    and norm_scope == "CI_OBSERVATIONAL_TELEMETRY"
                ):
                    reasons.append(PRESTO_REASON_EPISTEMIC_OVERCLAIM)
                elif norm_scope == PRESTO_PRODUCTION_UPTIME_CAUSAL_SCOPE and (
                    norm_dataset in PRESTO_NON_PRODUCTION_CAUSAL_DATASETS
                    or resolved_origin not in {"SENSOR", "EXPERIMENT"}
                ):
                    reasons.append(PRESTO_REASON_EPISTEMIC_OVERCLAIM)

    if not stat_validation_passed:
        if stat_failure_reasons:
            for item in stat_failure_reasons:
                clean_item = _require_non_empty_str(item, "stat_failure_reason")
                if clean_item not in reasons:
                    reasons.append(clean_item)
        if PRESTO_REASON_STAT_VALIDATION_FAILED not in reasons:
            reasons.append(PRESTO_REASON_STAT_VALIDATION_FAILED)

    passed = len(reasons) == 0 and stat_validation_passed
    return PrestoClaimAndStatReceipt(
        passed=passed,
        dataset_kind=norm_dataset,
        claimed_scope=norm_scope,
        data_origin=resolved_origin,
        stat_validation_passed=stat_validation_passed,
        stat_receipt_digest=norm_digest,
        reasons=tuple(reasons),
    ).verify_fail_closed()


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
    max_ece: float | None = None
    min_conformal_coverage_under_shift: float | None = None
    require_algorithm_card_digest: bool = False
    require_presto_leakage_audit: bool = False
    require_presto_claim_boundary: bool = False
    sdlc_predictive_model: bool = False
    max_presto_recoverable_r2: float | None = None
    required_circular_ablation_features: tuple[str, ...] = ()
    presto_dataset_kind: str | None = None
    presto_claimed_scope: str | None = None
    comparability_audit_receipt_digest: str | None = None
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
        max_ece = (
            None
            if self.max_ece is None
            else round(
                _require_finite_float(
                    self.max_ece,
                    "max_ece",
                    min_value=0.0,
                    max_value=1.0,
                ),
                6,
            )
        )
        min_conformal_coverage = (
            None
            if self.min_conformal_coverage_under_shift is None
            else round(
                _require_finite_float(
                    self.min_conformal_coverage_under_shift,
                    "min_conformal_coverage_under_shift",
                    min_value=0.0,
                    max_value=1.0,
                ),
                6,
            )
        )
        if not isinstance(self.require_algorithm_card_digest, bool):
            raise MlopsTrackingError(
                "Campo 'require_algorithm_card_digest' deve ser booleano; "
                f"recebido {self.require_algorithm_card_digest!r}.",
                reason="invalid_require_algorithm_card_digest",
            )
        if not isinstance(self.require_presto_leakage_audit, bool):
            raise MlopsTrackingError(
                "Campo 'require_presto_leakage_audit' deve ser booleano; "
                f"recebido {self.require_presto_leakage_audit!r}.",
                reason="invalid_require_presto_leakage_audit",
            )
        if not isinstance(self.require_presto_claim_boundary, bool):
            raise MlopsTrackingError(
                "Campo 'require_presto_claim_boundary' deve ser booleano; "
                f"recebido {self.require_presto_claim_boundary!r}.",
                reason="invalid_require_presto_claim_boundary",
            )
        if not isinstance(self.sdlc_predictive_model, bool):
            raise MlopsTrackingError(
                "Campo 'sdlc_predictive_model' deve ser booleano; "
                f"recebido {self.sdlc_predictive_model!r}.",
                reason="invalid_sdlc_predictive_model",
            )
        max_presto_r2 = (
            None
            if self.max_presto_recoverable_r2 is None
            else round(
                _require_finite_float(
                    self.max_presto_recoverable_r2,
                    "max_presto_recoverable_r2",
                    min_value=0.0,
                    max_value=1.0,
                ),
                6,
            )
        )
        if isinstance(self.required_circular_ablation_features, (str, bytes)) or not isinstance(
            self.required_circular_ablation_features, (tuple, list)
        ):
            raise MlopsTrackingError(
                "Campo 'required_circular_ablation_features' deve ser tupla/lista de strings.",
                reason="invalid_required_circular_ablation_features",
            )
        normalized_circular_features = sorted(
            {
                normalize_feature_name(feat, field_name="required_circular_ablation_features")
                for feat in self.required_circular_ablation_features
            }
        )
        presto_dataset_kind = (
            None
            if self.presto_dataset_kind is None
            else _normalize_presto_dataset_kind(self.presto_dataset_kind, "presto_dataset_kind")
        )
        presto_claimed_scope = (
            None
            if self.presto_claimed_scope is None
            else _normalize_presto_claimed_scope(self.presto_claimed_scope, "presto_claimed_scope")
        )
        comparability_audit_receipt_digest = (
            None
            if self.comparability_audit_receipt_digest is None
            else _require_non_zero_hex(
                self.comparability_audit_receipt_digest,
                "comparability_audit_receipt_digest",
            )
        )
        canonical: dict[str, Any] = {
            "baseline_latency_p99_ms": baseline_latency,
            "baseline_refusal_rate": baseline_refusal,
            "max_cost_per_request_usd": max_cost,
            "max_ece": max_ece,
            "max_embedding_drift_psi": round(max_embedding_drift_psi, 6),
            "max_latency_p99_ms": round(max_latency_p99_ms, 6),
            "max_latency_regression_pct": round(max_latency_regression_pct, 6),
            "max_refusal_rate_delta": round(max_refusal_rate_delta, 6),
            "min_conformal_coverage_under_shift": min_conformal_coverage,
            "min_rag_faithfulness": round(min_rag_faithfulness, 6),
            "require_algorithm_card_digest": self.require_algorithm_card_digest,
            "schema_version": self.schema_version,
        }
        effective_require_claim_boundary = (
            self.require_presto_claim_boundary or self.sdlc_predictive_model
        )
        if (
            self.require_presto_leakage_audit
            or self.require_presto_claim_boundary
            or self.sdlc_predictive_model
            or max_presto_r2 is not None
            or normalized_circular_features
        ):
            canonical["max_presto_recoverable_r2"] = max_presto_r2
            canonical["require_presto_claim_boundary"] = effective_require_claim_boundary
            canonical["require_presto_leakage_audit"] = self.require_presto_leakage_audit
            canonical["required_circular_ablation_features"] = normalized_circular_features
            canonical["sdlc_predictive_model"] = self.sdlc_predictive_model
        if presto_dataset_kind is not None:
            canonical["presto_dataset_kind"] = presto_dataset_kind
        if presto_claimed_scope is not None:
            canonical["presto_claimed_scope"] = presto_claimed_scope
        if comparability_audit_receipt_digest is not None:
            canonical["comparability_audit_receipt_digest"] = comparability_audit_receipt_digest
        return canonical

    def compute_envelope_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) do envelope configurado."""
        return sha256_jcs_canonical(self.to_canonical_dict())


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
    harness_digest_sha256: str | None = None
    algorithm_card_digest: str | None = None
    calibration_shift_evidence_digest: str | None = None
    presto_audit_receipt_digest: str | None = None
    presto_dataset_kind: str | None = None
    presto_claimed_scope: str | None = None
    presto_stat_validation_receipt_digest: str | None = None
    comparability_audit_receipt_digest: str | None = None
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
        require_harness: bool = False,
        expected_harness_digest: str | None = None,
        algorithm_card_digest: str | None = None,
        calibration_shift_evidence_digest: str | None = None,
        presto_audit_receipt_digest: str | None = None,
        presto_dataset_kind: str | None = None,
        presto_claimed_scope: str | None = None,
        presto_stat_validation_receipt_digest: str | None = None,
        comparability_audit_receipt_digest: str | None = None,
    ) -> EvalRunRecord:
        """Constrói `EvalRunRecord` consumindo digests de um `ModelArtifactManifest` existente."""
        if not isinstance(manifest, ModelArtifactManifest):
            raise MlopsTrackingError(
                "manifest deve ser instância válida de ModelArtifactManifest.",
                reason="invalid_model_artifact_manifest",
            )
        try:
            manifest_digest = manifest.compute_manifest_digest()
        except ModelArtifactManifestError as exc:
            raise MlopsTrackingError(str(exc), reason=exc.reason) from exc

        if (
            manifest.provenance is not None
            and manifest.provenance.manifest_digest != manifest_digest
        ):
            raise MlopsTrackingError(
                "Adulteração detectada: manifest_digest assinado diverge do conteúdo atual do "
                "ModelArtifactManifest (incluindo HarnessArtifactBlock).",
                reason="tampered_manifest_harness_digest",
            )

        merged_digests = dict(artifact_digests or {})
        merged_digests.setdefault("model_artifact_manifest_sha256", manifest_digest)
        merged_tags = dict(tags or {})
        merged_tags.setdefault("scale_tier", str(manifest.scale_tier))

        harness_digest_sha256: str | None = None
        if manifest.harness is None:
            if require_harness or expected_harness_digest is not None:
                raise MlopsTrackingError(
                    "ModelArtifactManifest sem HarnessArtifactBlock pinado (prompts/skills/tool_policy).",
                    reason="unpinned_harness_artifact",
                )
        else:
            if not isinstance(manifest.harness, HarnessArtifactBlock):
                raise MlopsTrackingError(
                    "manifest.harness deve ser instância válida de HarnessArtifactBlock.",
                    reason="invalid_harness_artifact_block",
                )
            try:
                canonical_harness = manifest.harness.to_canonical_dict()
                harness_digest_sha256 = manifest.harness.compute_harness_digest()
            except ModelArtifactManifestError as exc:
                raise MlopsTrackingError(str(exc), reason=exc.reason) from exc

            if expected_harness_digest is not None:
                normalized_expected = _require_non_zero_hex(
                    expected_harness_digest, "expected_harness_digest"
                )
                if harness_digest_sha256 != normalized_expected:
                    raise MlopsTrackingError(
                        f"harness_digest_sha256 do manifesto ({harness_digest_sha256}) diverge "
                        f"do esperado ({normalized_expected}).",
                        reason="tampered_harness_digest",
                    )

            expected_harness_fields = {
                "harness_digest_sha256": harness_digest_sha256,
                "prompt_bundle_sha256": canonical_harness["prompt_bundle_sha256"],
                "skills_digest_sha256": canonical_harness["skills_digest_sha256"],
                "tool_policy_sha256": canonical_harness["tool_policy_sha256"],
            }
            for field_name, expected_value in expected_harness_fields.items():
                if field_name in merged_digests:
                    provided = _require_non_zero_hex(
                        merged_digests[field_name], f"artifact_digests.{field_name}"
                    )
                    if provided != expected_value:
                        raise MlopsTrackingError(
                            f"Adulteração detectada em artifact_digests[{field_name!r}]: "
                            f"recebido {provided}, esperado {expected_value}.",
                            reason="tampered_harness_digest",
                        )
                merged_digests[field_name] = expected_value
                merged_tags[f"arkhe.{field_name}"] = expected_value

        return cls(
            run_id=run_id,
            experiment_name=experiment_name,
            commit_sha=commit_sha,
            model_id=manifest.model_id,
            model_version=manifest.model_version,
            dataset_manifest_blake3=manifest.dataset_manifest_blake3,
            weights_sha256=manifest.weights_sha256,
            manifest_digest=manifest_digest,
            harness_digest_sha256=harness_digest_sha256,
            algorithm_card_digest=algorithm_card_digest,
            calibration_shift_evidence_digest=calibration_shift_evidence_digest,
            presto_audit_receipt_digest=presto_audit_receipt_digest,
            presto_dataset_kind=presto_dataset_kind,
            presto_claimed_scope=presto_claimed_scope,
            presto_stat_validation_receipt_digest=presto_stat_validation_receipt_digest,
            comparability_audit_receipt_digest=comparability_audit_receipt_digest,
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
        harness_digest_sha256 = (
            None
            if self.harness_digest_sha256 is None
            else _require_non_zero_hex(self.harness_digest_sha256, "harness_digest_sha256")
        )
        algorithm_card_digest = (
            None
            if self.algorithm_card_digest is None
            else _require_non_zero_hex(self.algorithm_card_digest, "algorithm_card_digest")
        )
        calibration_shift_evidence_digest = (
            None
            if self.calibration_shift_evidence_digest is None
            else _require_non_zero_hex(
                self.calibration_shift_evidence_digest,
                "calibration_shift_evidence_digest",
            )
        )
        presto_audit_receipt_digest = (
            None
            if self.presto_audit_receipt_digest is None
            else _require_non_zero_hex(
                self.presto_audit_receipt_digest,
                "presto_audit_receipt_digest",
            )
        )
        presto_dataset_kind = (
            None
            if self.presto_dataset_kind is None
            else _normalize_presto_dataset_kind(
                self.presto_dataset_kind,
                "presto_dataset_kind",
            )
        )
        presto_claimed_scope = (
            None
            if self.presto_claimed_scope is None
            else _normalize_presto_claimed_scope(
                self.presto_claimed_scope,
                "presto_claimed_scope",
            )
        )
        presto_stat_validation_receipt_digest = (
            None
            if self.presto_stat_validation_receipt_digest is None
            else _require_non_zero_hex(
                self.presto_stat_validation_receipt_digest,
                "presto_stat_validation_receipt_digest",
            )
        )
        comparability_audit_receipt_digest = (
            None
            if self.comparability_audit_receipt_digest is None
            else _require_non_zero_hex(
                self.comparability_audit_receipt_digest,
                "comparability_audit_receipt_digest",
            )
        )
        recorded_at = _require_strict_pos_int(self.recorded_at, "recorded_at")
        canonical: dict[str, Any] = {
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
        if harness_digest_sha256 is not None:
            canonical["harness_digest_sha256"] = harness_digest_sha256
        if algorithm_card_digest is not None:
            canonical["algorithm_card_digest"] = algorithm_card_digest
        if calibration_shift_evidence_digest is not None:
            canonical["calibration_shift_evidence_digest"] = calibration_shift_evidence_digest
        if presto_audit_receipt_digest is not None:
            canonical["presto_audit_receipt_digest"] = presto_audit_receipt_digest
        if presto_dataset_kind is not None:
            canonical["presto_dataset_kind"] = presto_dataset_kind
        if presto_claimed_scope is not None:
            canonical["presto_claimed_scope"] = presto_claimed_scope
        if presto_stat_validation_receipt_digest is not None:
            canonical["presto_stat_validation_receipt_digest"] = (
                presto_stat_validation_receipt_digest
            )
        if comparability_audit_receipt_digest is not None:
            canonical["comparability_audit_receipt_digest"] = comparability_audit_receipt_digest
        return canonical

    def compute_record_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) do `EvalRunRecord`."""
        return sha256_jcs_canonical(self.to_canonical_dict())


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
    derived_epistemic_state: str = EpistemicState.UNVERIFIED.value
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
        if not isinstance(self.derived_epistemic_state, str):
            raise MlopsTrackingError(
                "Campo 'derived_epistemic_state' deve ser string de EpistemicState; "
                f"recebido {self.derived_epistemic_state!r}.",
                reason="invalid_derived_epistemic_state",
            )
        try:
            validated_epistemic_state = EpistemicState(self.derived_epistemic_state).value
        except ValueError as exc:
            raise MlopsTrackingError(
                f"Campo 'derived_epistemic_state' inválido: {self.derived_epistemic_state!r}.",
                reason="invalid_derived_epistemic_state",
            ) from exc
        return {
            "checked_at": checked_at,
            "derived_epistemic_state": validated_epistemic_state,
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
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) do veredito de drift."""
        return sha256_jcs_canonical(self.to_canonical_dict())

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
        presto_verdict: PrestoLeakageVerdict | None = None,
        presto_claim_verdict: PrestoClaimAndStatVerdict | None = None,
        comparability_verdict: MetricComparabilityVerdict | None = None,
    ) -> DriftCheckVerdict:
        """Avalia regressão de drift/latência contra `DriftEnvelope` em modo fail-closed."""
        ...

    def read_records(self) -> tuple[EvalRunRecord, ...]:
        """Lê e verifica a integridade dos registros persistidos no ledger local."""
        ...


_EPISTEMIC_STATE_RANK: Mapping[EpistemicState, int] = {
    EpistemicState.UNVERIFIED: 0,
    EpistemicState.EMPIRICALLY_VALIDATED: 1,
    EpistemicState.FORMALLY_VERIFIED: 2,
}

_SELF_DECLARED_EPISTEMIC_TAG_KEYS: tuple[str, ...] = (
    "epistemic_state",
    "arkhe.epistemic_state",
)


def _derive_epistemic_state(
    canonical_record: Mapping[str, Any],
    *,
    passed_artifact_checks: bool,
) -> EpistemicState:
    """Deriva `EpistemicState` exclusivamente dos artefatos verificados no registro (AACA-I9)."""
    if not passed_artifact_checks:
        return EpistemicState.UNVERIFIED

    artifact_digests = canonical_record.get("artifact_digests", {})
    has_card = canonical_record.get("algorithm_card_digest") is not None
    has_formal_proof = (
        isinstance(artifact_digests, Mapping) and "formal_proof_digest" in artifact_digests
    )
    if has_card and has_formal_proof:
        return EpistemicState.FORMALLY_VERIFIED

    if canonical_record.get("calibration_shift_evidence_digest") is not None:
        return EpistemicState.EMPIRICALLY_VALIDATED

    return EpistemicState.UNVERIFIED


def evaluate_drift_envelope(
    record: EvalRunRecord,
    envelope: DriftEnvelope,
    *,
    checked_at: int | None = None,
    presto_verdict: PrestoLeakageVerdict | None = None,
    presto_claim_verdict: PrestoClaimAndStatVerdict | None = None,
    comparability_verdict: MetricComparabilityVerdict | None = None,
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
    record_digest = sha256_jcs_canonical(canonical_record)
    canonical_envelope = envelope.to_canonical_dict()
    envelope_digest = sha256_jcs_canonical(canonical_envelope)
    effective_checked_at = int(time.time()) if checked_at is None else checked_at
    _require_strict_pos_int(effective_checked_at, "checked_at")

    metrics: dict[str, float] = canonical_record["metrics"]
    reasons: list[str] = []
    has_missing = False
    has_presto_violation = False
    has_presto_claim_violation = False
    has_comparability_violation = False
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

    if canonical_envelope["require_algorithm_card_digest"]:
        if canonical_record.get("algorithm_card_digest") is None:
            reasons.append("missing_algorithm_card_digest")
            has_missing = True

    max_ece = canonical_envelope["max_ece"]
    if max_ece is not None:
        ece = metrics.get("ece")
        if ece is None:
            reasons.append("missing_ece")
            has_missing = True
        elif ece < 0.0 or ece > 1.0:
            reasons.append("invalid_ece_range")
            has_missing = True
        elif ece > max_ece + 1e-12:
            reasons.append("ece_exceeds_envelope")

    min_conformal_coverage = canonical_envelope["min_conformal_coverage_under_shift"]
    if min_conformal_coverage is not None:
        conformal_coverage = metrics.get("conformal_coverage_under_shift")
        if conformal_coverage is None:
            reasons.append("missing_conformal_coverage_under_shift")
            has_missing = True
        elif conformal_coverage < 0.0 or conformal_coverage > 1.0:
            reasons.append("invalid_conformal_coverage_under_shift_range")
            has_missing = True
        elif conformal_coverage + 1e-12 < min_conformal_coverage:
            reasons.append("conformal_coverage_under_shift_below_envelope")

    presto_required = bool(
        canonical_envelope.get("require_presto_leakage_audit")
        or canonical_envelope.get("sdlc_predictive_model")
    )
    max_presto_r2 = canonical_envelope.get("max_presto_recoverable_r2")
    record_presto_digest = canonical_record.get("presto_audit_receipt_digest")

    if presto_verdict is not None:
        if not isinstance(presto_verdict, PrestoLeakageVerdict):
            raise MlopsTrackingError(
                "presto_verdict deve implementar o protocolo PrestoLeakageVerdict.",
                reason="invalid_presto_verdict",
            )
        try:
            presto_verdict.verify_fail_closed()
            computed_presto_digest = presto_verdict.compute_receipt_digest()
        except PrestoLeakageGateError as exc:
            raise MlopsTrackingError(str(exc), reason=exc.reason) from exc
        if record_presto_digest is not None and record_presto_digest != computed_presto_digest:
            reasons.append("presto_audit_receipt_digest_mismatch")
            has_presto_violation = True
        if not presto_verdict.passed:
            has_presto_violation = True
            for presto_reason in presto_verdict.reasons:
                if presto_reason not in reasons:
                    reasons.append(presto_reason)
        if max_presto_r2 is not None and presto_verdict.max_recoverable_r2 > max_presto_r2 + 1e-12:
            has_presto_violation = True
            if "presto_recoverable_r2_exceeds_envelope" not in reasons:
                reasons.append("presto_recoverable_r2_exceeds_envelope")

    if presto_required:
        if record_presto_digest is None:
            reasons.append("missing_presto_audit_receipt_digest")
            has_missing = True
        else:
            artifact_presto_digest = canonical_record["artifact_digests"].get(
                "presto_audit_receipt_sha256"
            )
            if (
                artifact_presto_digest is not None
                and artifact_presto_digest != record_presto_digest
            ):
                if "presto_audit_receipt_digest_mismatch" not in reasons:
                    reasons.append("presto_audit_receipt_digest_mismatch")
                has_presto_violation = True

        leakage_count = metrics.get("presto_same_row_leakage_count")
        if leakage_count is None:
            if presto_verdict is None:
                reasons.append("missing_presto_same_row_leakage_count")
                has_missing = True
        elif leakage_count < 0.0:
            reasons.append("invalid_presto_same_row_leakage_count")
            has_missing = True
        elif leakage_count > 0.0:
            if "presto_same_row_leakage_detected" not in reasons:
                reasons.append("presto_same_row_leakage_detected")
            has_presto_violation = True

        ablation_verified = metrics.get("presto_circular_ablation_verified")
        if ablation_verified is None:
            if presto_verdict is None:
                reasons.append("missing_presto_circular_ablation_verified")
                has_missing = True
        elif ablation_verified not in (0.0, 1.0):
            reasons.append("invalid_presto_circular_ablation_verified")
            has_missing = True
        elif ablation_verified != 1.0:
            if (
                "presto_missing_circular_ablation" not in reasons
                and "presto_circular_feature_retained_in_candidate" not in reasons
            ):
                reasons.append("presto_missing_circular_ablation")
            has_presto_violation = True

        if max_presto_r2 is not None:
            obs_r2 = metrics.get("presto_max_recoverable_r2")
            if obs_r2 is None:
                if presto_verdict is None:
                    reasons.append("missing_presto_max_recoverable_r2")
                    has_missing = True
            elif obs_r2 < 0.0 or obs_r2 > 1.0:
                reasons.append("invalid_presto_max_recoverable_r2")
                has_missing = True
            elif obs_r2 > max_presto_r2 + 1e-12:
                if "presto_recoverable_r2_exceeds_envelope" not in reasons:
                    reasons.append("presto_recoverable_r2_exceeds_envelope")
                has_presto_violation = True

    claim_boundary_required = bool(
        canonical_envelope.get("require_presto_claim_boundary")
        or canonical_envelope.get("sdlc_predictive_model")
    )
    record_dataset_kind = canonical_record.get("presto_dataset_kind")
    record_claimed_scope = canonical_record.get("presto_claimed_scope")
    envelope_dataset_kind = canonical_envelope.get("presto_dataset_kind")
    envelope_claimed_scope = canonical_envelope.get("presto_claimed_scope")
    record_stat_digest = canonical_record.get("presto_stat_validation_receipt_digest")

    if (
        record_dataset_kind is not None
        and envelope_dataset_kind is not None
        and record_dataset_kind != envelope_dataset_kind
    ):
        if "presto_dataset_kind_mismatch" not in reasons:
            reasons.append("presto_dataset_kind_mismatch")
        has_missing = True

    if (
        record_claimed_scope is not None
        and envelope_claimed_scope is not None
        and record_claimed_scope != envelope_claimed_scope
    ):
        if "presto_claimed_scope_mismatch" not in reasons:
            reasons.append("presto_claimed_scope_mismatch")
        has_missing = True

    if presto_claim_verdict is not None:
        if not isinstance(presto_claim_verdict, PrestoClaimAndStatVerdict):
            raise MlopsTrackingError(
                "presto_claim_verdict deve implementar o protocolo PrestoClaimAndStatVerdict.",
                reason="invalid_presto_claim_verdict",
            )
        presto_claim_verdict.verify_fail_closed()
        if (
            record_stat_digest is not None
            and presto_claim_verdict.stat_receipt_digest is not None
            and record_stat_digest != presto_claim_verdict.stat_receipt_digest
        ):
            if PRESTO_REASON_STAT_RECEIPT_MISMATCH not in reasons:
                reasons.append(PRESTO_REASON_STAT_RECEIPT_MISMATCH)
            has_presto_claim_violation = True
        if (
            record_dataset_kind is not None
            and presto_claim_verdict.dataset_kind is not None
            and record_dataset_kind != presto_claim_verdict.dataset_kind
        ):
            if "presto_dataset_kind_mismatch" not in reasons:
                reasons.append("presto_dataset_kind_mismatch")
            has_presto_claim_violation = True
        if (
            record_claimed_scope is not None
            and presto_claim_verdict.claimed_scope is not None
            and record_claimed_scope != presto_claim_verdict.claimed_scope
        ):
            if "presto_claimed_scope_mismatch" not in reasons:
                reasons.append("presto_claimed_scope_mismatch")
            has_presto_claim_violation = True
        if not presto_claim_verdict.passed:
            has_presto_claim_violation = True
            for claim_reason in presto_claim_verdict.reasons:
                if claim_reason not in reasons:
                    reasons.append(claim_reason)
        if not presto_claim_verdict.stat_validation_passed:
            has_presto_claim_violation = True
            if PRESTO_REASON_STAT_VALIDATION_FAILED not in reasons:
                reasons.append(PRESTO_REASON_STAT_VALIDATION_FAILED)

    effective_dataset_kinds = tuple(
        dict.fromkeys(
            kind for kind in (record_dataset_kind, envelope_dataset_kind) if kind is not None
        )
    )
    effective_claimed_scopes = tuple(
        dict.fromkeys(
            scope for scope in (record_claimed_scope, envelope_claimed_scope) if scope is not None
        )
    )

    if effective_dataset_kinds and not effective_claimed_scopes:
        if "missing_presto_claimed_scope" not in reasons:
            reasons.append("missing_presto_claimed_scope")
        has_missing = True
    elif effective_claimed_scopes and not effective_dataset_kinds:
        if "missing_presto_dataset_kind" not in reasons:
            reasons.append("missing_presto_dataset_kind")
        has_missing = True
        for scope_val in effective_claimed_scopes:
            claim_assessment = evaluate_presto_claim_boundary(
                model_or_report_id=canonical_record["run_id"],
                dataset_kind=None,
                claimed_scope=scope_val,
            )
            if not claim_assessment.passed:
                has_presto_claim_violation = True
                for claim_reason in claim_assessment.reasons:
                    if claim_reason not in reasons:
                        reasons.append(claim_reason)
    elif effective_dataset_kinds and effective_claimed_scopes:
        for ds_kind_val in effective_dataset_kinds:
            for scope_val in effective_claimed_scopes:
                claim_assessment = evaluate_presto_claim_boundary(
                    model_or_report_id=canonical_record["run_id"],
                    dataset_kind=ds_kind_val,
                    claimed_scope=scope_val,
                )
                if not claim_assessment.passed:
                    has_presto_claim_violation = True
                    for claim_reason in claim_assessment.reasons:
                        if claim_reason not in reasons:
                            reasons.append(claim_reason)

    if claim_boundary_required:
        if record_stat_digest is None:
            if PRESTO_REASON_MISSING_STAT_RECEIPT not in reasons:
                reasons.append(PRESTO_REASON_MISSING_STAT_RECEIPT)
            has_missing = True
        else:
            artifact_stat_digest = canonical_record["artifact_digests"].get(
                "presto_stat_validation_receipt_sha256"
            )
            if artifact_stat_digest is not None and artifact_stat_digest != record_stat_digest:
                if PRESTO_REASON_STAT_RECEIPT_MISMATCH not in reasons:
                    reasons.append(PRESTO_REASON_STAT_RECEIPT_MISMATCH)
                has_presto_claim_violation = True

    envelope_comparability_digest = canonical_envelope.get("comparability_audit_receipt_digest")
    record_comparability_digest = canonical_record.get("comparability_audit_receipt_digest")
    artifact_comparability_digest = canonical_record["artifact_digests"].get(
        "comparability_audit_receipt_sha256"
    )

    if (
        record_comparability_digest is not None
        and artifact_comparability_digest is not None
        and record_comparability_digest != artifact_comparability_digest
    ):
        if "comparability_audit_receipt_digest_mismatch" not in reasons:
            reasons.append("comparability_audit_receipt_digest_mismatch")
        has_comparability_violation = True

    if comparability_verdict is not None:
        if not isinstance(comparability_verdict, MetricComparabilityVerdict):
            raise MlopsTrackingError(
                "comparability_verdict deve implementar o protocolo MetricComparabilityVerdict.",
                reason="invalid_comparability_verdict",
            )
        try:
            comparability_verdict.verify_fail_closed()
            computed_comp_digest = comparability_verdict.compute_receipt_digest()
        except Exception as exc:
            raise MlopsTrackingError(
                f"FAIL_CLOSED: recibo de comparabilidade inválido: {exc}",
                reason="invalid_comparability_verdict",
            ) from exc
        if comparability_verdict.receipt_digest != computed_comp_digest:
            if "comparability_audit_receipt_digest_mismatch" not in reasons:
                reasons.append("comparability_audit_receipt_digest_mismatch")
            has_comparability_violation = True
        if (
            envelope_comparability_digest is not None
            and computed_comp_digest != envelope_comparability_digest
        ):
            if "comparability_audit_receipt_digest_mismatch" not in reasons:
                reasons.append("comparability_audit_receipt_digest_mismatch")
            has_comparability_violation = True
        if (
            record_comparability_digest is not None
            and computed_comp_digest != record_comparability_digest
        ):
            if "comparability_audit_receipt_digest_mismatch" not in reasons:
                reasons.append("comparability_audit_receipt_digest_mismatch")
            has_comparability_violation = True
        if not comparability_verdict.passed:
            has_comparability_violation = True
            for comp_reason in comparability_verdict.reasons:
                if comp_reason not in reasons:
                    reasons.append(comp_reason)

    if envelope_comparability_digest is not None:
        effective_record_comp_digest = record_comparability_digest or artifact_comparability_digest
        if effective_record_comp_digest is None:
            if "missing_comparability_audit_receipt_digest" not in reasons:
                reasons.append("missing_comparability_audit_receipt_digest")
            has_missing = True
        elif effective_record_comp_digest != envelope_comparability_digest:
            if "comparability_audit_receipt_digest_mismatch" not in reasons:
                reasons.append("comparability_audit_receipt_digest_mismatch")
            has_comparability_violation = True

        comp_passed_metric = metrics.get("comparability_audit_passed")
        if comp_passed_metric is not None:
            if comp_passed_metric not in (0.0, 1.0):
                if "invalid_comparability_audit_passed" not in reasons:
                    reasons.append("invalid_comparability_audit_passed")
                has_missing = True
            elif comp_passed_metric != 1.0:
                if "comparability_audit_failed" not in reasons:
                    reasons.append("comparability_audit_failed")
                has_comparability_violation = True

    derived_state = _derive_epistemic_state(
        canonical_record,
        passed_artifact_checks=not reasons,
    )

    tags: dict[str, str] = canonical_record["tags"]
    for tag_key in _SELF_DECLARED_EPISTEMIC_TAG_KEYS:
        if tag_key in tags:
            raw_claimed = tags[tag_key].strip()
            try:
                claimed_state = EpistemicState(raw_claimed)
            except ValueError:
                reasons.append("self_declared_epistemic_state_invalid")
                has_missing = True
                continue
            if _EPISTEMIC_STATE_RANK[claimed_state] > _EPISTEMIC_STATE_RANK[derived_state]:
                reasons.append("self_declared_epistemic_state_exceeds_derived")
                has_missing = True

    if not reasons:
        status = DriftVerdictStatus.PASS
        passed = True
    elif has_presto_violation:
        status = DriftVerdictStatus.REJECTED_PRESTO_LEAKAGE
        passed = False
    elif has_presto_claim_violation:
        status = DriftVerdictStatus.REJECTED_PRESTO_CLAIM_BOUNDARY
        passed = False
    elif has_comparability_violation:
        status = DriftVerdictStatus.REJECTED_COMPARABILITY_VIOLATION
        passed = False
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
        derived_epistemic_state=derived_state.value,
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
        line = jcs_canonical_bytes(entry).decode("utf-8") + "\n"
        with self._ledger_path.open("a", encoding="utf-8") as handle:
            handle.write(line)

    def _log_to_mlflow(self, canonical_record: Mapping[str, Any], record_digest: str) -> None:
        if self._mlflow is None:
            raise MlopsTrackingError(
                "FAIL_CLOSED: cliente MLflow não inicializado para _log_to_mlflow.",
                reason="mlflow_unavailable",
            )
        if self._tracking_uri is None:
            raise MlopsTrackingError(
                "FAIL_CLOSED: MLFLOW_TRACKING_URI não definido para _log_to_mlflow.",
                reason="mlflow_tracking_uri_missing",
            )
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
        if canonical_record.get("harness_digest_sha256") is not None:
            mlflow_params["harness_digest_sha256"] = canonical_record["harness_digest_sha256"]
            mlflow_tags["arkhe.harness_digest_sha256"] = canonical_record["harness_digest_sha256"]
        if canonical_record.get("algorithm_card_digest") is not None:
            mlflow_params["algorithm_card_digest"] = canonical_record["algorithm_card_digest"]
            mlflow_tags["arkhe.algorithm_card_digest"] = canonical_record["algorithm_card_digest"]
        if canonical_record.get("calibration_shift_evidence_digest") is not None:
            mlflow_params["calibration_shift_evidence_digest"] = canonical_record[
                "calibration_shift_evidence_digest"
            ]
            mlflow_tags["arkhe.calibration_shift_evidence_digest"] = canonical_record[
                "calibration_shift_evidence_digest"
            ]
        if canonical_record.get("presto_audit_receipt_digest") is not None:
            mlflow_params["presto_audit_receipt_digest"] = canonical_record[
                "presto_audit_receipt_digest"
            ]
            mlflow_tags["arkhe.presto_audit_receipt_digest"] = canonical_record[
                "presto_audit_receipt_digest"
            ]
        if canonical_record.get("presto_dataset_kind") is not None:
            mlflow_params["presto_dataset_kind"] = canonical_record["presto_dataset_kind"]
            mlflow_tags["arkhe.presto_dataset_kind"] = canonical_record["presto_dataset_kind"]
        if canonical_record.get("presto_claimed_scope") is not None:
            mlflow_params["presto_claimed_scope"] = canonical_record["presto_claimed_scope"]
            mlflow_tags["arkhe.presto_claimed_scope"] = canonical_record["presto_claimed_scope"]
        if canonical_record.get("presto_stat_validation_receipt_digest") is not None:
            mlflow_params["presto_stat_validation_receipt_digest"] = canonical_record[
                "presto_stat_validation_receipt_digest"
            ]
            mlflow_tags["arkhe.presto_stat_validation_receipt_digest"] = canonical_record[
                "presto_stat_validation_receipt_digest"
            ]
        if canonical_record.get("comparability_audit_receipt_digest") is not None:
            mlflow_params["comparability_audit_receipt_digest"] = canonical_record[
                "comparability_audit_receipt_digest"
            ]
            mlflow_tags["arkhe.comparability_audit_receipt_digest"] = canonical_record[
                "comparability_audit_receipt_digest"
            ]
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
        record_digest = sha256_jcs_canonical(canonical_record)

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
        presto_verdict: PrestoLeakageVerdict | None = None,
        presto_claim_verdict: PrestoClaimAndStatVerdict | None = None,
        comparability_verdict: MetricComparabilityVerdict | None = None,
    ) -> DriftCheckVerdict:
        """Avalia regressão de drift/latência fail-closed e persiste o veredito no ledger local."""
        verdict = evaluate_drift_envelope(
            record,
            envelope,
            checked_at=checked_at,
            presto_verdict=presto_verdict,
            presto_claim_verdict=presto_claim_verdict,
            comparability_verdict=comparability_verdict,
        )
        canonical_verdict = verdict.to_canonical_dict()
        verdict_digest = sha256_jcs_canonical(canonical_verdict)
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
                entry = _loads_strict_json(stripped)
            except (json.JSONDecodeError, ValueError) as exc:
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
            computed_digest = sha256_jcs_canonical(payload)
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
                harness_digest_sha256=payload.get("harness_digest_sha256"),
                algorithm_card_digest=payload.get("algorithm_card_digest"),
                calibration_shift_evidence_digest=payload.get("calibration_shift_evidence_digest"),
                presto_audit_receipt_digest=payload.get("presto_audit_receipt_digest"),
                presto_dataset_kind=payload.get("presto_dataset_kind"),
                presto_claimed_scope=payload.get("presto_claimed_scope"),
                presto_stat_validation_receipt_digest=payload.get(
                    "presto_stat_validation_receipt_digest"
                ),
                comparability_audit_receipt_digest=payload.get(
                    "comparability_audit_receipt_digest"
                ),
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


# ---------------------------------------------------------------------------
# Stack MLOps HTTP (MLflow Server REST 2.0 + MinIO + DVC S3 remote)
# ---------------------------------------------------------------------------

MLFLOW_TAG_SCHEMA_VERSION = "arkhe.mlops.tags.v1"
DEFAULT_MLFLOW_TRACKING_URI = "http://127.0.0.1:5000"
DEFAULT_MLFLOW_TIMEOUT_SECONDS = 10.0

ALLOWED_EVAL_GATE_STATUSES: frozenset[str] = frozenset(
    {
        "pending",
        "independent_pass",
        "independent_fail",
    }
)

FORBIDDEN_DVC_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "access_key_id",
        "secret_access_key",
        "session_token",
        "password",
    }
)

REQUIRED_MLFLOW_TAG_KEYS: tuple[str, ...] = (
    "arkhe.schema_version",
    "arkhe.repo",
    "arkhe.git_commit",
    "arkhe.dvc_manifest_sha256",
    "arkhe.dvc_remote",
    "arkhe.dvc_bucket_url",
    "arkhe.eval_gate_status",
)

_HEX_40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_HEX_64_RE = re.compile(r"\A[0-9a-f]{64}\Z")


class MlopsConfigError(ValueError):
    """Erro fail-closed de configuração DVC ou schema de tags MLflow."""


class MlflowTrackingError(RuntimeError):
    """Erro fail-closed de comunicação com o servidor MLflow HTTP."""


def _validate_hex_digest(value: str, *, length: int, field_name: str) -> str:
    if not isinstance(value, str):
        raise MlopsConfigError(f"Campo '{field_name}' deve ser string hexadecimal.")
    cleaned = value.lower()
    pattern = _HEX_64_RE if length == 64 else _HEX_40_RE
    if not pattern.fullmatch(cleaned):
        raise MlopsConfigError(
            f"Campo '{field_name}' deve ter exatamente {length} dígitos hexadecimais minúsculos."
        )
    if cleaned == "0" * length:
        raise MlopsConfigError(f"Campo '{field_name}' não pode ser o digest nulo (all-zeros).")
    return cleaned


@dataclass(frozen=True)
class DvcRemoteConfig:
    """Configuração validada de remote S3/MinIO lida de `.dvc/config`."""

    remote_name: str
    url: str
    endpoint_url: str
    region: str
    config_sha256: str


def _find_dvc_remote_section(parser: configparser.ConfigParser, remote_name: str) -> str | None:
    candidates = (
        f"'remote \"{remote_name}\"'",
        f'remote "{remote_name}"',
        f"remote '{remote_name}'",
    )
    for section in candidates:
        if parser.has_section(section):
            return section
    return None


def load_dvc_remote_config(dvc_config_path: str | Path) -> DvcRemoteConfig:
    """Carrega e valida `.dvc/config` em modo fail-closed, rejeitando segredos em texto claro."""
    path = Path(dvc_config_path)
    if not path.is_file():
        raise MlopsConfigError(f"Arquivo de configuração DVC ausente: {path}")

    raw_bytes = path.read_bytes()
    if not raw_bytes.strip():
        raise MlopsConfigError(f"Arquivo de configuração DVC vazio: {path}")

    parser = configparser.ConfigParser()
    try:
        parser.read_string(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, configparser.Error) as exc:
        raise MlopsConfigError(f"Falha ao interpretar '{path}': {exc}") from exc

    for section_name in parser.sections():
        for key in parser[section_name]:
            if key.strip().lower() in FORBIDDEN_DVC_SECRET_KEYS:
                raise MlopsConfigError(
                    f"Credencial proibida '{key}' encontrada em texto claro na seção "
                    f"[{section_name}] de '{path}'. Use variáveis de ambiente ou .dvc/config.local."
                )

    if not parser.has_section("core") or not parser["core"].get("remote", "").strip():
        raise MlopsConfigError(f"Seção [core] sem chave 'remote' configurada em '{path}'.")

    remote_name = parser["core"]["remote"].strip()
    remote_section = _find_dvc_remote_section(parser, remote_name)
    if remote_section is None:
        raise MlopsConfigError(
            f"Remote DVC '{remote_name}' declarado em [core] não possui seção correspondente em '{path}'."
        )

    section = parser[remote_section]
    url = section.get("url", "").strip()
    raw_endpoint_url = section.get("endpointurl", "")
    region = section.get("region", "us-east-1").strip() or "us-east-1"

    if not url or any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or ch.isspace() for ch in url):
        raise MlopsConfigError(
            f"Remote DVC '{remote_name}' deve apontar para uma URL S3 válida (s3://...); recebido {url!r}."
        )
    try:
        parsed_url = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise MlopsConfigError(
            f"Remote DVC '{remote_name}' possui URL S3 malformada {url!r}: {exc}"
        ) from exc
    if (
        parsed_url.scheme != "s3"
        or not parsed_url.netloc
        or not parsed_url.hostname
        or parsed_url.netloc in {".", ".."}
        or parsed_url.username is not None
        or parsed_url.password is not None
        or "@" in parsed_url.netloc
        or ":" in parsed_url.netloc
        or parsed_url.query
        or parsed_url.fragment
        or "?" in url
        or "#" in url
    ):
        raise MlopsConfigError(
            f"Remote DVC '{remote_name}' deve apontar para uma URL S3 válida (s3://...); recebido {url!r}."
        )
    try:
        endpoint_url = validate_http_url_syntax(raw_endpoint_url)
    except HttpEgressError as exc:
        raise MlopsConfigError(
            f"Remote DVC '{remote_name}' deve definir 'endpointurl' HTTP(S) válido; "
            f"recebido {raw_endpoint_url!r}: {exc}"
        ) from exc

    return DvcRemoteConfig(
        remote_name=remote_name,
        url=url,
        endpoint_url=endpoint_url,
        region=region,
        config_sha256=hashlib.sha256(raw_bytes).hexdigest(),
    )


def compute_dvc_manifest_sha256(
    dvc_config_path: str | Path,
    tracked_artifacts: Mapping[str, str] | None = None,
) -> str:
    """Calcula o digest SHA-256 canônico do manifesto DVC (remote + artefatos rastreados)."""
    remote_cfg = load_dvc_remote_config(dvc_config_path)
    normalized_artifacts: dict[str, str] = {}
    if tracked_artifacts:
        for rel_path, digest in sorted(tracked_artifacts.items()):
            if not isinstance(rel_path, str) or not rel_path.strip():
                raise MlopsConfigError("Caminho de artefato DVC deve ser string não vazia.")
            normalized_artifacts[rel_path.strip()] = _validate_hex_digest(
                digest,
                length=64,
                field_name=f"tracked_artifacts[{rel_path!r}]",
            )

    manifest_payload = {
        "schema_version": MLFLOW_TAG_SCHEMA_VERSION,
        "remote_name": remote_cfg.remote_name,
        "url": remote_cfg.url,
        "endpoint_url": remote_cfg.endpoint_url,
        "region": remote_cfg.region,
        "config_sha256": remote_cfg.config_sha256,
        "tracked_artifacts": normalized_artifacts,
    }
    return sha256_jcs_canonical(manifest_payload)


@dataclass(frozen=True)
class MlflowTagSchema:
    """Schema canônico de tags MLflow para rastreabilidade e reprodutibilidade no Arkhe."""

    repo: str
    git_commit: str
    dvc_manifest_sha256: str
    dvc_remote: str
    dvc_bucket_url: str
    eval_gate_status: str = "pending"
    model_id: str | None = None
    model_version: str | None = None
    run_profile: str = "mlops"
    tau_label: str | None = None
    harness_digest_sha256: str | None = None
    prompt_bundle_sha256: str | None = None
    skills_digest_sha256: str | None = None
    tool_policy_sha256: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.repo, str) or not self.repo.strip():
            raise MlopsConfigError("Campo 'repo' é obrigatório no schema de tags MLflow.")
        _validate_hex_digest(self.git_commit, length=40, field_name="git_commit")
        _validate_hex_digest(
            self.dvc_manifest_sha256,
            length=64,
            field_name="dvc_manifest_sha256",
        )
        if not isinstance(self.dvc_remote, str) or not self.dvc_remote.strip():
            raise MlopsConfigError("Campo 'dvc_remote' é obrigatório no schema de tags MLflow.")
        if (
            not isinstance(self.dvc_bucket_url, str)
            or not self.dvc_bucket_url
            or any(
                ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or ch.isspace()
                for ch in self.dvc_bucket_url
            )
        ):
            raise MlopsConfigError(
                "Campo 'dvc_bucket_url' deve ser uma URL S3 válida (s3://...) no schema de tags MLflow."
            )
        try:
            parsed_bucket_url = urllib.parse.urlsplit(self.dvc_bucket_url)
        except ValueError as exc:
            raise MlopsConfigError(
                f"Campo 'dvc_bucket_url' possui URL S3 malformada {self.dvc_bucket_url!r}: {exc}"
            ) from exc
        if (
            parsed_bucket_url.scheme != "s3"
            or not parsed_bucket_url.netloc
            or not parsed_bucket_url.hostname
            or parsed_bucket_url.netloc in {".", ".."}
            or parsed_bucket_url.username is not None
            or parsed_bucket_url.password is not None
            or "@" in parsed_bucket_url.netloc
            or ":" in parsed_bucket_url.netloc
            or parsed_bucket_url.query
            or parsed_bucket_url.fragment
            or "?" in self.dvc_bucket_url
            or "#" in self.dvc_bucket_url
        ):
            raise MlopsConfigError(
                "Campo 'dvc_bucket_url' deve ser uma URL S3 válida (s3://...) no schema de tags MLflow."
            )
        if self.eval_gate_status not in ALLOWED_EVAL_GATE_STATUSES:
            raise MlopsConfigError(
                f"Status de portão de avaliação inválido: {self.eval_gate_status!r}. "
                f"Permitidos: {sorted(ALLOWED_EVAL_GATE_STATUSES)}."
            )
        normalized_harness_digest = (
            None
            if self.harness_digest_sha256 is None
            else _validate_hex_digest(
                self.harness_digest_sha256, length=64, field_name="harness_digest_sha256"
            )
        )
        normalized_prompt = (
            None
            if self.prompt_bundle_sha256 is None
            else _validate_hex_digest(
                self.prompt_bundle_sha256, length=64, field_name="prompt_bundle_sha256"
            )
        )
        normalized_skills = (
            None
            if self.skills_digest_sha256 is None
            else _validate_hex_digest(
                self.skills_digest_sha256, length=64, field_name="skills_digest_sha256"
            )
        )
        normalized_tool_policy = (
            None
            if self.tool_policy_sha256 is None
            else _validate_hex_digest(
                self.tool_policy_sha256, length=64, field_name="tool_policy_sha256"
            )
        )
        if (
            normalized_harness_digest is not None
            and normalized_prompt is not None
            and normalized_skills is not None
            and normalized_tool_policy is not None
        ):
            expected_harness_digest = HarnessArtifactBlock(
                prompt_bundle_sha256=normalized_prompt,
                skills_digest_sha256=normalized_skills,
                tool_policy_sha256=normalized_tool_policy,
            ).compute_harness_digest()
            if normalized_harness_digest != expected_harness_digest:
                raise MlopsConfigError(
                    "harness_digest_sha256 diverge do digest canônico de "
                    "prompt_bundle_sha256/skills_digest_sha256/tool_policy_sha256."
                )

    def can_promote_to_registry(self) -> bool:
        """Retorna True somente após aprovação em avaliação independente (`independent_pass`)."""
        return self.eval_gate_status == "independent_pass"

    def to_mlflow_tags(self) -> dict[str, str]:
        """Serializa o schema para o mapa de tags esperado pela API REST do MLflow."""
        tags: dict[str, str] = {
            "arkhe.schema_version": MLFLOW_TAG_SCHEMA_VERSION,
            "arkhe.repo": self.repo.strip(),
            "arkhe.git_commit": self.git_commit.strip().lower(),
            "arkhe.dvc_manifest_sha256": self.dvc_manifest_sha256.strip().lower(),
            "arkhe.dvc_remote": self.dvc_remote.strip(),
            "arkhe.dvc_bucket_url": self.dvc_bucket_url.strip(),
            "arkhe.eval_gate_status": self.eval_gate_status,
            "arkhe.run_profile": self.run_profile.strip() or "mlops",
        }
        if self.model_id:
            tags["arkhe.model_id"] = self.model_id.strip()
        if self.model_version:
            tags["arkhe.model_version"] = self.model_version.strip()
        if self.tau_label:
            tags["arkhe.tau_label"] = self.tau_label.strip()
        if self.harness_digest_sha256:
            tags["arkhe.harness_digest_sha256"] = self.harness_digest_sha256.strip().lower()
        if self.prompt_bundle_sha256:
            tags["arkhe.prompt_bundle_sha256"] = self.prompt_bundle_sha256.strip().lower()
        if self.skills_digest_sha256:
            tags["arkhe.skills_digest_sha256"] = self.skills_digest_sha256.strip().lower()
        if self.tool_policy_sha256:
            tags["arkhe.tool_policy_sha256"] = self.tool_policy_sha256.strip().lower()
        return tags


@runtime_checkable
class MlflowRestTracker(Protocol):
    """Interface estável de rastreamento de experimentos (contrato Rank 1 / Rank 2)."""

    def check_health(self) -> bool: ...

    def ensure_experiment(self, name: str) -> str: ...

    def start_run(
        self,
        experiment_id: str,
        *,
        run_name: str,
        tags: MlflowTagSchema,
    ) -> str: ...

    def log_batch(
        self,
        run_id: str,
        *,
        params: Mapping[str, Any] | None = None,
        metrics: Mapping[str, float] | None = None,
        tags: Mapping[str, str] | None = None,
        step: int = 0,
    ) -> None: ...

    def end_run(self, run_id: str, *, status: str = "FINISHED") -> None: ...

    def get_run(self, run_id: str) -> dict[str, Any]: ...


class MlflowHttpTracker:
    """Cliente HTTP direto para o MLflow Tracking Server (API REST 2.0)."""

    def __init__(
        self,
        tracking_uri: str | None = None,
        *,
        timeout_seconds: float = DEFAULT_MLFLOW_TIMEOUT_SECONDS,
    ) -> None:
        raw_uri = (
            tracking_uri
            if tracking_uri is not None
            else os.environ.get("MLFLOW_TRACKING_URI", DEFAULT_MLFLOW_TRACKING_URI)
        )
        try:
            validated_uri = validate_http_url_syntax(raw_uri)
        except HttpEgressError as exc:
            raise MlopsConfigError(
                f"MLFLOW_TRACKING_URI deve ser uma URL HTTP(S) válida; recebido {raw_uri!r}: {exc}"
            ) from exc
        self.tracking_uri = validated_uri.rstrip("/")
        self.timeout_seconds = float(timeout_seconds)

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: Mapping[str, Any] | None = None,
        query: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        url = f"{self.tracking_uri}{path}"
        if query:
            url = f"{url}?{urllib.parse.urlencode(query)}"

        try:
            body = (
                json.dumps(payload, allow_nan=False).encode("utf-8")
                if payload is not None
                else None
            )
        except ValueError as exc:
            raise MlflowTrackingError(
                f"Payload JSON inválido para MLflow em {method} {path}: {exc}"
            ) from exc
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            status, raw_bytes = fetch_bounded_bytes(req, timeout_secs=self.timeout_seconds)
            raw = raw_bytes.decode("utf-8")
            data = _loads_strict_json(raw) if raw.strip() else {}
            return status, data
        except urllib.error.HTTPError as exc:
            try:
                err_body = read_bounded_bytes(exc).decode("utf-8", errors="replace")
            except HttpEgressError as egress_exc:
                raise MlflowTrackingError(
                    f"Resposta de erro HTTP {exc.code} do MLflow excedeu limite de leitura em {method} {path}: {egress_exc}"
                ) from egress_exc
            if exc.code == 404:
                try:
                    return 404, _loads_strict_json(err_body)
                except json.JSONDecodeError:
                    return 404, {"error_code": "RESOURCE_DOES_NOT_EXIST", "message": err_body}
                except ValueError as val_exc:
                    raise MlflowTrackingError(
                        f"Resposta HTTP 404 do MLflow contém JSON não estrito em {method} {path}: {val_exc}"
                    ) from val_exc
            raise MlflowTrackingError(
                f"Servidor MLflow retornou HTTP {exc.code} em {method} {path}: {err_body}"
            ) from exc
        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            json.JSONDecodeError,
            ValueError,
            HttpEgressError,
        ) as exc:
            raise MlflowTrackingError(
                f"Falha de comunicação HTTP com MLflow em {method} {url}: {exc}"
            ) from exc

    def check_health(self) -> bool:
        """Verifica o endpoint `/health` do MLflow Server."""
        url = f"{self.tracking_uri}/health"
        req = urllib.request.Request(url, method="GET")
        try:
            status, _ = fetch_bounded_bytes(req, timeout_secs=self.timeout_seconds)
            return status == 200
        except (urllib.error.URLError, TimeoutError, OSError, HttpEgressError) as exc:
            raise MlflowTrackingError(f"Healthcheck do MLflow falhou em {url}: {exc}") from exc

    def ensure_experiment(self, name: str) -> str:
        """Obtém ou cria o experimento por nome na API MLflow 2.0."""
        cleaned_name = name.strip()
        if not cleaned_name:
            raise MlopsConfigError("Nome do experimento MLflow não pode ser vazio.")

        status, body = self._request_json(
            "GET",
            "/api/2.0/mlflow/experiments/get-by-name",
            query={"experiment_name": cleaned_name},
        )
        if status == 200 and isinstance(body.get("experiment"), dict):
            experiment_id = str(body["experiment"]["experiment_id"])
            if experiment_id:
                return experiment_id

        _, created = self._request_json(
            "POST",
            "/api/2.0/mlflow/experiments/create",
            payload={"name": cleaned_name},
        )
        experiment_id = str(created.get("experiment_id", "")).strip()
        if not experiment_id:
            raise MlflowTrackingError(
                f"Resposta MLflow sem 'experiment_id' ao criar experimento '{cleaned_name}'."
            )
        return experiment_id

    def start_run(
        self,
        experiment_id: str,
        *,
        run_name: str,
        tags: MlflowTagSchema,
    ) -> str:
        """Cria um novo run no MLflow com todas as tags obrigatórias do schema Arkhe."""
        tag_items = [{"key": k, "value": v} for k, v in tags.to_mlflow_tags().items()]
        tag_items.append({"key": "mlflow.runName", "value": run_name.strip() or "arkhe-run"})
        _, body = self._request_json(
            "POST",
            "/api/2.0/mlflow/runs/create",
            payload={
                "experiment_id": str(experiment_id),
                "run_name": run_name.strip() or "arkhe-run",
                "start_time": int(time.time() * 1000),
                "tags": tag_items,
            },
        )
        run_info = body.get("run", {}).get("info", {})
        run_id = str(run_info.get("run_id", "")).strip()
        if not run_id:
            raise MlflowTrackingError("Resposta MLflow sem 'run.info.run_id' ao iniciar run.")
        return run_id

    def log_batch(
        self,
        run_id: str,
        *,
        params: Mapping[str, Any] | None = None,
        metrics: Mapping[str, float] | None = None,
        tags: Mapping[str, str] | None = None,
        step: int = 0,
    ) -> None:
        """Envia hiperparâmetros, métricas e tags em lote via `/runs/log-batch`."""
        now_ms = int(time.time() * 1000)
        payload: dict[str, Any] = {"run_id": str(run_id)}

        if params:
            payload["params"] = [{"key": str(k), "value": str(v)} for k, v in params.items()]
        if metrics:
            metric_items: list[dict[str, Any]] = []
            for key, value in metrics.items():
                fval = float(value)
                if not math.isfinite(fval):
                    raise MlopsConfigError(
                        f"Métrica '{key}' contém valor não finito ({value!r}); envio rejeitado."
                    )
                metric_items.append(
                    {"key": str(key), "value": fval, "timestamp": now_ms, "step": int(step)}
                )
            payload["metrics"] = metric_items
        if tags:
            payload["tags"] = [{"key": str(k), "value": str(v)} for k, v in tags.items()]

        self._request_json("POST", "/api/2.0/mlflow/runs/log-batch", payload=payload)

    def end_run(self, run_id: str, *, status: str = "FINISHED") -> None:
        """Finaliza o run no MLflow com status explícito (`FINISHED`, `FAILED`, `KILLED`)."""
        allowed_statuses = {"FINISHED", "FAILED", "KILLED"}
        if status not in allowed_statuses:
            raise MlopsConfigError(
                f"Status de encerramento inválido: {status!r}. Permitidos: {sorted(allowed_statuses)}."
            )
        self._request_json(
            "POST",
            "/api/2.0/mlflow/runs/update",
            payload={
                "run_id": str(run_id),
                "status": status,
                "end_time": int(time.time() * 1000),
            },
        )

    def get_run(self, run_id: str) -> dict[str, Any]:
        """Consulta um run registrado no MLflow via `/runs/get`."""
        status, body = self._request_json(
            "GET",
            "/api/2.0/mlflow/runs/get",
            query={"run_id": str(run_id)},
        )
        if status != 200 or not isinstance(body.get("run"), dict):
            raise MlflowTrackingError(f"Run '{run_id}' não encontrado no servidor MLflow.")
        return body["run"]


def build_tracking_client_for_repo(
    repo_name: str,
    *,
    tracking_uri: str | None = None,
    timeout_seconds: float = DEFAULT_MLFLOW_TIMEOUT_SECONDS,
) -> MlflowHttpTracker:
    """Constrói cliente MLflow HTTP validando o identificador do repositório acoplado."""
    if not isinstance(repo_name, str) or not repo_name.strip():
        raise MlopsConfigError("Identificador do repositório não pode ser vazio.")
    return MlflowHttpTracker(tracking_uri=tracking_uri, timeout_seconds=timeout_seconds)


__all__ = [
    "ALLOWED_COMMIT_SHA_LENGTHS",
    "ALLOWED_EVAL_GATE_STATUSES",
    "DEFAULT_MAX_EMBEDDING_DRIFT_PSI",
    "DEFAULT_MAX_LATENCY_P99_MS",
    "DEFAULT_MAX_LATENCY_REGRESSION_PCT",
    "DEFAULT_MAX_REFUSAL_RATE_DELTA",
    "DEFAULT_MIN_RAG_FAITHFULNESS",
    "DEFAULT_MLFLOW_TIMEOUT_SECONDS",
    "DEFAULT_MLFLOW_TRACKING_URI",
    "DRIFT_ENVELOPE_SCHEMA_VERSION",
    "DRIFT_VERDICT_SCHEMA_VERSION",
    "FORBIDDEN_DVC_SECRET_KEYS",
    "MLFLOW_TAG_SCHEMA_VERSION",
    "MLOPS_LEDGER_FILENAME",
    "MLOPS_TRACKING_INVARIANT",
    "MLOPS_TRACKING_SCHEMA_VERSION",
    "PDM_REASON_CONTRACT_UNAVAILABLE",
    "PDM_REASON_EPISTEMIC_OVERCLAIM",
    "PRESTO_ALLOWED_CLAIM_SCOPES",
    "PRESTO_ALLOWED_DATA_ORIGINS",
    "PRESTO_ALLOWED_DATASET_KINDS",
    "PRESTO_CLAIM_STAT_VERDICT_SCHEMA_VERSION",
    "PRESTO_DATASET_DEFAULT_ORIGINS",
    "PRESTO_EPISTEMIC_OVERCLAIM_REASON",
    "PRESTO_NON_PRODUCTION_CAUSAL_DATASETS",
    "PRESTO_PRODUCTION_UPTIME_CAUSAL_SCOPE",
    "PRESTO_REAL_PROXY_DATASETS",
    "PRESTO_REASON_EPISTEMIC_OVERCLAIM",
    "PRESTO_REASON_MISSING_STAT_RECEIPT",
    "PRESTO_REASON_STAT_RECEIPT_MISMATCH",
    "PRESTO_REASON_STAT_VALIDATION_FAILED",
    "REQUIRED_MLFLOW_TAG_KEYS",
    "DriftCheckVerdict",
    "DriftEnvelope",
    "DriftVerdictStatus",
    "DvcRemoteConfig",
    "EvalRunRecord",
    "ExperimentTracker",
    "MlflowHttpTracker",
    "MlflowOrLocalTracker",
    "MlflowRestTracker",
    "MlflowTagSchema",
    "MlflowTrackingError",
    "MlopsConfigError",
    "MlopsTrackingError",
    "PdmEpistemicBoundaryReceipt",
    "PdmEpistemicBoundaryVerdict",
    "PrestoClaimAndStatReceipt",
    "PrestoClaimAndStatVerdict",
    "build_tracking_client_for_repo",
    "compute_dvc_manifest_sha256",
    "evaluate_drift_envelope",
    "evaluate_pdm_epistemic_boundary",
    "evaluate_presto_claim_boundary",
    "load_dvc_remote_config",
]
