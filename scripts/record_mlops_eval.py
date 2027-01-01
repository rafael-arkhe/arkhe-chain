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
PYTHON_MONOREPO_DIR = REPO_ROOT / "python"
if str(ARKHE_RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(ARKHE_RUNTIME_DIR))
if str(PYTHON_MONOREPO_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_MONOREPO_DIR))

from arkhe_runtime.aaca_algorithm_card import (  # noqa: E402
    ALGORITHM_CARD_SCHEMA_VERSION,
    AdmissionGateId,
    AdversarialMechanismTest,
    AlgorithmCardError,
    AlgorithmCardV1,
    AlgorithmFamily,
    EpistemicState,
    ImpossibilityBound,
    ImpossibilityBoundKind,
    validate_algorithm_card,
    verify_claimed_epistemic_state,
)
from arkhe_runtime.aaca_calibration_conformal import (  # noqa: E402
    BinningStrategy,
    CalibrationConformalError,
    CalibrationShiftEvidence,
    ConformalMethod,
    ConformalShiftSpec,
    DeterministicCalibrationShiftEvaluator,
    EceBinningSpec,
    ShiftKind,
)
from arkhe_runtime.eval_receipt import (  # noqa: E402
    METRIC_SCALE_E6,
    EvaluationReceipt,
    EvaluationReceiptError,
    EvaluatorKeyRegistry,
    verify_evaluation_receipt,
)
from arkhe_runtime.experiment_contract import (  # noqa: E402
    ExperimentContractError,
    jcs_canonical_bytes,
    sha256_jcs_canonical,
)
from arkhe_runtime.f01_jcs_core import strict_json_loads  # noqa: E402
from arkhe_runtime.mlops_tracking import (  # noqa: E402
    DRIFT_ENVELOPE_SCHEMA_VERSION,
    DriftCheckVerdict,
    DriftEnvelope,
    EvalRunRecord,
    MlflowOrLocalTracker,
    MlopsConfigError,
    MlopsTrackingError,
    PrestoClaimAndStatReceipt,
    compute_dvc_manifest_sha256,
    evaluate_drift_envelope,
    evaluate_presto_claim_boundary,
)
from arkhe_runtime.presto_leakage_gate import (  # noqa: E402
    PrestoAuditReceipt,
    PrestoLeakageGateError,
    audit_presto_sdlc_payload,
)
from reality_compiler.metric_comparability_contract import (  # noqa: E402
    MetricComparabilityError,
    MetricComparabilityReceipt,
    audit_metric_comparability_payload,
)
from reality_compiler.presto_stat_validation import (  # noqa: E402
    PrestoValidationError,
    compare_nested_cv_vs_fixed,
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
        "max_ece",
        "min_conformal_coverage_under_shift",
        "require_algorithm_card_digest",
        "require_presto_leakage_audit",
        "require_presto_claim_boundary",
        "sdlc_predictive_model",
        "max_presto_recoverable_r2",
        "required_circular_ablation_features",
        "presto_dataset_kind",
        "presto_claimed_scope",
        "comparability_audit_receipt_digest",
        "schema_version",
    }
)

_ALLOWED_PRESTO_STAT_INPUT_FIELDS: frozenset[str] = frozenset(
    {
        "dataset_name",
        "features",
        "target",
        "fixed_param",
        "candidate_params",
        "outer_folds",
        "inner_folds",
        "seed",
        "bootstrap_resamples",
        "bootstrap_block_size",
        "confidence_level",
        "benchmark_name",
    }
)

_ALLOWED_PRESTO_STAT_RECEIPT_FIELDS: frozenset[str] = frozenset(
    {
        "schema_version",
        "dataset_name",
        "seed",
        "outer_folds",
        "inner_folds",
        "fixed_mean_r2",
        "nested_mean_r2",
        "reversal_detected",
        "paired_bootstrap_ci",
        "moving_block_bootstrap_ci",
        "passed",
        "reason_codes",
        "receipt_digest",
    }
)

_ALLOWED_BOOTSTRAP_CI_FIELDS: frozenset[str] = frozenset(
    {
        "method",
        "seed",
        "n_samples",
        "n_resamples",
        "block_size",
        "confidence_level",
        "point_estimate",
        "ci_lower",
        "ci_upper",
        "standard_error",
        "statistically_significant",
    }
)

_ALLOWED_ALGORITHM_CARD_FIELDS: frozenset[str] = frozenset(
    {
        "algorithm_id",
        "family",
        "problem_class",
        "inductive_bias",
        "invariant_derivation",
        "failure_modes",
        "adversarial_test",
        "impossibility_bound",
        "admission_gate",
        "name",
        "evidence_digests",
        "formal_proof_digest",
        "schema_version",
        "epistemic_state",
    }
)

_ALLOWED_ADVERSARIAL_TEST_FIELDS: frozenset[str] = frozenset(
    {
        "test_name",
        "mechanism_removed",
        "expected_failure",
    }
)

_ALLOWED_IMPOSSIBILITY_BOUND_FIELDS: frozenset[str] = frozenset(
    {
        "kind",
        "statement",
        "sample_complexity_condition",
        "min_samples_n",
    }
)

_ALLOWED_CALIBRATION_EVIDENCE_FIELDS: frozenset[str] = frozenset(
    {
        "confidences",
        "outcomes",
        "abstained",
        "ece_spec",
        "calibration_nonconformity_scores",
        "eval_nonconformity_scores",
        "calibration_likelihood_weights",
        "eval_likelihood_weights",
        "baseline_nonconformity_scores",
        "conformal_spec",
        "observed_drift_psi",
        "reported_ece",
    }
)

_ALLOWED_ECE_SPEC_FIELDS: frozenset[str] = frozenset(
    {
        "num_bins",
        "strategy",
        "max_ece",
        "self_report_tolerance",
        "min_samples",
    }
)

_ALLOWED_CONFORMAL_SPEC_FIELDS: frozenset[str] = frozenset(
    {
        "alpha",
        "coverage_margin",
        "method",
        "shift_kind",
        "split_name",
        "min_calibration_samples",
        "min_eval_samples",
        "max_weight_ratio",
        "require_comparable_baseline",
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
        "--algorithm-card-json",
        type=Path,
        default=None,
        help="Caminho opcional de JSON de AlgorithmCardV1 validado via validate_algorithm_card.",
    )
    parser.add_argument(
        "--calibration-evidence-json",
        type=Path,
        default=None,
        help=(
            "Caminho opcional de JSON de CalibrationShiftEvidence auditado "
            "para ECE e cobertura conformal sob shift."
        ),
    )
    parser.add_argument(
        "--presto-audit-json",
        type=Path,
        default=None,
        help=(
            "Caminho opcional de JSON de auditoria PRESTO (same-row diff_k/pct_change_k "
            "e ablação obrigatória de features circulares SDLC)."
        ),
    )
    parser.add_argument(
        "--presto-claim-scope",
        "--presto-claimed-scope",
        dest="presto_claim_scope",
        default=None,
        help=(
            "Escopo epistêmico PRESTO declarado (ex.: DESCRIPTIVE_PROXY_CORRELATION, "
            "BENCHMARK_DIAGNOSTIC, SYNTHETIC_STRESS_TEST, CI_OBSERVATIONAL_TELEMETRY, "
            "PRODUCTION_UPTIME_CAUSAL)."
        ),
    )
    parser.add_argument(
        "--presto-dataset-kind",
        default=None,
        help=(
            "Tipo de dataset proxy/sintético PRESTO (travis_torrent, perfherder, "
            "ghalogs, squad ou synthetic_gaussian_copula)."
        ),
    )
    parser.add_argument(
        "--presto-stat-receipt-json",
        type=Path,
        default=None,
        help=(
            "Caminho opcional de JSON de recibo/entrada estatística PRESTO "
            "(nested-CV + moving-block/paired-difference bootstrap)."
        ),
    )
    parser.add_argument(
        "--comparability-audit-json",
        type=Path,
        default=None,
        help=(
            "Caminho opcional de JSON de auditoria de comparabilidade de métricas "
            "(contrato SSOT unificado do Eixo 4: 7718 granularidade/holdout, 7733/7734 domínio "
            "composto/splits purgados, 7729 confiabilidade de alarme, 7444 sync-drop/verdade "
            "terrestre, app16042024 wall-clock vs FLOPs/hardware e s25123762 estratificação)."
        ),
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
        parsed = strict_json_loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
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


def _load_algorithm_card(card_path: Path) -> AlgorithmCardV1:
    """Carrega e valida um `AlgorithmCardV1` JSON via `validate_algorithm_card`."""
    raw = _read_json_object(card_path, label="algorithm_card")
    unknown_card_keys = sorted(set(raw.keys()) - _ALLOWED_ALGORITHM_CARD_FIELDS)
    if unknown_card_keys:
        raise AlgorithmCardError(
            f"Campos desconhecidos em AlgorithmCardV1: {', '.join(unknown_card_keys)}.",
            reason="unknown_algorithm_card_fields",
            invariant="AACA-I1",
        )
    raw_adv = raw.get("adversarial_test")
    if not isinstance(raw_adv, Mapping):
        raise AlgorithmCardError(
            "Campo 'adversarial_test' deve ser um objeto JSON válido em AlgorithmCardV1.",
            reason="invalid_adversarial_test",
            invariant="AACA-I2",
        )
    unknown_adv_keys = sorted(set(raw_adv.keys()) - _ALLOWED_ADVERSARIAL_TEST_FIELDS)
    if unknown_adv_keys:
        raise AlgorithmCardError(
            f"Campos desconhecidos em AlgorithmCardV1.adversarial_test: "
            f"{', '.join(unknown_adv_keys)}.",
            reason="unknown_adversarial_test_fields",
            invariant="AACA-I2",
        )
    raw_bound = raw.get("impossibility_bound")
    if not isinstance(raw_bound, Mapping):
        raise AlgorithmCardError(
            "Campo 'impossibility_bound' deve ser um objeto JSON válido em AlgorithmCardV1.",
            reason="invalid_impossibility_bound",
            invariant="AACA-I3",
        )
    unknown_bound_keys = sorted(set(raw_bound.keys()) - _ALLOWED_IMPOSSIBILITY_BOUND_FIELDS)
    if unknown_bound_keys:
        raise AlgorithmCardError(
            f"Campos desconhecidos em AlgorithmCardV1.impossibility_bound: "
            f"{', '.join(unknown_bound_keys)}.",
            reason="unknown_impossibility_bound_fields",
            invariant="AACA-I3",
        )
    raw_failure_modes = raw.get("failure_modes")
    if not isinstance(raw_failure_modes, list):
        raise AlgorithmCardError(
            "Campo 'failure_modes' deve ser lista de strings em AlgorithmCardV1.",
            reason="missing_failure_modes",
            invariant="AACA-I1",
        )
    raw_evidence = raw.get("evidence_digests", [])
    if not isinstance(raw_evidence, list):
        raise AlgorithmCardError(
            "Campo 'evidence_digests' deve ser lista de digests SHA-256 em AlgorithmCardV1.",
            reason="invalid_evidence_digests",
            invariant="AACA-I9",
        )

    try:
        family = AlgorithmFamily(raw.get("family"))
    except ValueError as exc:
        raise AlgorithmCardError(
            f"family inválida em AlgorithmCardV1: {raw.get('family')!r}.",
            reason="invalid_algorithm_family",
            invariant="AACA-I1",
        ) from exc

    try:
        admission_gate = AdmissionGateId(raw.get("admission_gate", AdmissionGateId.A_G0.value))
    except ValueError as exc:
        raise AlgorithmCardError(
            f"admission_gate inválido em AlgorithmCardV1: {raw.get('admission_gate')!r}.",
            reason="invalid_admission_gate",
            invariant="AACA-I12",
        ) from exc

    try:
        bound_kind = ImpossibilityBoundKind(raw_bound.get("kind"))
    except ValueError as exc:
        raise AlgorithmCardError(
            f"impossibility_bound.kind inválido: {raw_bound.get('kind')!r}.",
            reason="invalid_impossibility_bound_kind",
            invariant="AACA-I3",
        ) from exc

    card = AlgorithmCardV1(
        algorithm_id=raw.get("algorithm_id", ""),
        family=family,
        problem_class=raw.get("problem_class", ""),
        inductive_bias=raw.get("inductive_bias", ""),
        invariant_derivation=raw.get("invariant_derivation", ""),
        failure_modes=tuple(raw_failure_modes),
        adversarial_test=AdversarialMechanismTest(
            test_name=raw_adv.get("test_name", ""),
            mechanism_removed=raw_adv.get("mechanism_removed", ""),
            expected_failure=raw_adv.get("expected_failure", ""),
        ),
        impossibility_bound=ImpossibilityBound(
            kind=bound_kind,
            statement=raw_bound.get("statement", ""),
            sample_complexity_condition=raw_bound.get("sample_complexity_condition", ""),
            min_samples_n=raw_bound.get("min_samples_n"),
        ),
        admission_gate=admission_gate,
        name=raw.get("name", ""),
        evidence_digests=tuple(raw_evidence),
        formal_proof_digest=raw.get("formal_proof_digest"),
        schema_version=raw.get("schema_version", ALGORITHM_CARD_SCHEMA_VERSION),
    )
    validate_algorithm_card(card)

    if "epistemic_state" in raw and raw["epistemic_state"] is not None:
        try:
            claimed = EpistemicState(raw["epistemic_state"])
        except ValueError as exc:
            raise AlgorithmCardError(
                f"epistemic_state inválido em AlgorithmCardV1: {raw['epistemic_state']!r}.",
                reason="REJECTED_UNLABELED_CLAIM",
                invariant="AACA-I9",
            ) from exc
        verify_claimed_epistemic_state(card, claimed)

    return card


def _parse_optional_float_tuple(value: Any, *, field_name: str) -> tuple[float, ...] | None:
    if value is None:
        return None
    if isinstance(value, (str, bytes)) or not isinstance(value, list):
        raise CalibrationConformalError(
            f"Campo '{field_name}' deve ser lista numérica em CalibrationShiftEvidence.",
            reason=f"invalid_{field_name}",
            invariant="AACA-I11",
        )
    return tuple(value)


def _load_and_audit_calibration_evidence(
    evidence_path: Path,
    *,
    envelope: DriftEnvelope,
) -> tuple[str, float, float]:
    """Carrega `CalibrationShiftEvidence`, audita ECE e conformal sob shift e retorna digest + métricas."""
    raw = _read_json_object(evidence_path, label="calibration_evidence")
    unknown_cal_keys = sorted(set(raw.keys()) - _ALLOWED_CALIBRATION_EVIDENCE_FIELDS)
    if unknown_cal_keys:
        raise CalibrationConformalError(
            f"Campos desconhecidos em CalibrationShiftEvidence: {', '.join(unknown_cal_keys)}.",
            reason="unknown_calibration_evidence_fields",
            invariant="AACA-I4",
        )

    raw_confidences = raw.get("confidences")
    raw_outcomes = raw.get("outcomes")
    if not isinstance(raw_confidences, list) or not isinstance(raw_outcomes, list):
        raise CalibrationConformalError(
            "CalibrationShiftEvidence exige listas 'confidences' e 'outcomes'.",
            reason="invalid_ece_inputs",
            invariant="AACA-I4",
        )

    raw_abstained = raw.get("abstained")
    if raw_abstained is not None and not isinstance(raw_abstained, list):
        raise CalibrationConformalError(
            "Campo 'abstained' deve ser lista de booleanos em CalibrationShiftEvidence.",
            reason="invalid_abstained",
            invariant="AACA-I4",
        )

    raw_ece_spec = raw.get("ece_spec")
    if raw_ece_spec is None:
        raw_ece_spec = {}
    if not isinstance(raw_ece_spec, Mapping):
        raise CalibrationConformalError(
            "Campo 'ece_spec' deve ser objeto JSON em CalibrationShiftEvidence.",
            reason="invalid_ece_spec",
            invariant="AACA-I4",
        )
    unknown_ece_keys = sorted(set(raw_ece_spec.keys()) - _ALLOWED_ECE_SPEC_FIELDS)
    if unknown_ece_keys:
        raise CalibrationConformalError(
            f"Campos desconhecidos em CalibrationShiftEvidence.ece_spec: "
            f"{', '.join(unknown_ece_keys)}.",
            reason="unknown_ece_spec_fields",
            invariant="AACA-I4",
        )
    try:
        strategy = BinningStrategy(raw_ece_spec.get("strategy", BinningStrategy.UNIFORM.value))
    except ValueError as exc:
        raise CalibrationConformalError(
            f"Estratégia de binning inválida: {raw_ece_spec.get('strategy')!r}.",
            reason="invalid_binning_strategy",
            invariant="AACA-I4",
        ) from exc

    ece_spec = EceBinningSpec(
        num_bins=raw_ece_spec.get("num_bins", 10),
        strategy=strategy,
        max_ece=raw_ece_spec.get(
            "max_ece",
            envelope.max_ece if envelope.max_ece is not None else 0.10,
        ),
        self_report_tolerance=raw_ece_spec.get("self_report_tolerance", 0.01),
        min_samples=raw_ece_spec.get("min_samples", 5),
    )

    raw_conformal_spec = raw.get("conformal_spec")
    if raw_conformal_spec is None:
        raw_conformal_spec = {}
    if not isinstance(raw_conformal_spec, Mapping):
        raise CalibrationConformalError(
            "Campo 'conformal_spec' deve ser objeto JSON em CalibrationShiftEvidence.",
            reason="invalid_conformal_spec",
            invariant="AACA-I11",
        )
    unknown_conformal_keys = sorted(set(raw_conformal_spec.keys()) - _ALLOWED_CONFORMAL_SPEC_FIELDS)
    if unknown_conformal_keys:
        raise CalibrationConformalError(
            f"Campos desconhecidos em CalibrationShiftEvidence.conformal_spec: "
            f"{', '.join(unknown_conformal_keys)}.",
            reason="unknown_conformal_spec_fields",
            invariant="AACA-I11",
        )
    try:
        conformal_method = ConformalMethod(
            raw_conformal_spec.get("method", ConformalMethod.WEIGHTED.value)
        )
    except ValueError as exc:
        raise CalibrationConformalError(
            f"Método conformal inválido: {raw_conformal_spec.get('method')!r}.",
            reason="invalid_conformal_method",
            invariant="AACA-I11",
        ) from exc
    try:
        shift_kind = ShiftKind(
            raw_conformal_spec.get("shift_kind", ShiftKind.COVARIATE_SHIFT.value)
        )
    except ValueError as exc:
        raise CalibrationConformalError(
            f"Tipo de shift inválido: {raw_conformal_spec.get('shift_kind')!r}.",
            reason="invalid_shift_kind",
            invariant="AACA-I11",
        ) from exc

    conformal_spec = ConformalShiftSpec(
        alpha=raw_conformal_spec.get("alpha", 0.10),
        coverage_margin=raw_conformal_spec.get("coverage_margin", 0.02),
        method=conformal_method,
        shift_kind=shift_kind,
        split_name=raw_conformal_spec.get("split_name", "held_out"),
        min_calibration_samples=raw_conformal_spec.get("min_calibration_samples", 5),
        min_eval_samples=raw_conformal_spec.get("min_eval_samples", 5),
        max_weight_ratio=raw_conformal_spec.get("max_weight_ratio", 100.0),
        require_comparable_baseline=raw_conformal_spec.get("require_comparable_baseline", True),
        drift_envelope=envelope,
    )

    cal_scores = _parse_optional_float_tuple(
        raw.get("calibration_nonconformity_scores", []),
        field_name="calibration_nonconformity_scores",
    )
    eval_scores = _parse_optional_float_tuple(
        raw.get("eval_nonconformity_scores", []),
        field_name="eval_nonconformity_scores",
    )
    if cal_scores is None or eval_scores is None:
        raise MlopsTrackingError(
            "CalibrationShiftEvidence exige listas não nulas em "
            "'calibration_nonconformity_scores' e 'eval_nonconformity_scores'.",
            reason="missing_conformal_scores",
        )

    evidence = CalibrationShiftEvidence(
        confidences=tuple(raw_confidences),
        outcomes=tuple(raw_outcomes),
        abstained=tuple(raw_abstained) if raw_abstained is not None else None,
        ece_spec=ece_spec,
        calibration_nonconformity_scores=cal_scores,
        eval_nonconformity_scores=eval_scores,
        calibration_likelihood_weights=_parse_optional_float_tuple(
            raw.get("calibration_likelihood_weights"),
            field_name="calibration_likelihood_weights",
        ),
        eval_likelihood_weights=_parse_optional_float_tuple(
            raw.get("eval_likelihood_weights"),
            field_name="eval_likelihood_weights",
        ),
        baseline_nonconformity_scores=_parse_optional_float_tuple(
            raw.get("baseline_nonconformity_scores"),
            field_name="baseline_nonconformity_scores",
        ),
        conformal_spec=conformal_spec,
        observed_drift_psi=raw.get("observed_drift_psi"),
    )

    evaluator = DeterministicCalibrationShiftEvaluator()
    ece_result = evaluator.audit_ece(
        evidence.confidences,
        evidence.outcomes,
        abstained=evidence.abstained,
        reported_ece=raw.get("reported_ece"),
        spec=evidence.ece_spec,
    )
    if ece_result.self_report_rejected:
        raise CalibrationConformalError(
            "Divergência detectada entre ECE auto-relatado e ECE recalculado.",
            reason="calibration_ece_self_report_divergence",
            invariant="AACA-I4",
        )

    conformal_report = evaluator.evaluate_conformal_shift(
        evidence.calibration_nonconformity_scores,
        evidence.eval_nonconformity_scores,
        spec=evidence.conformal_spec,
        calibration_weights=evidence.calibration_likelihood_weights,
        eval_weights=evidence.eval_likelihood_weights,
        baseline_scores=evidence.baseline_nonconformity_scores,
        observed_drift_psi=evidence.observed_drift_psi,
    )

    evidence_digest = sha256_jcs_canonical(
        {
            "ece_audit_digest": ece_result.audit_digest,
            "conformal_report_digest": conformal_report.report_digest,
        }
    )
    return evidence_digest, ece_result.computed_ece, conformal_report.empirical_coverage


def _load_and_audit_presto_payload(
    presto_audit_path: Path,
    *,
    envelope: DriftEnvelope,
) -> tuple[str, PrestoAuditReceipt]:
    """Carrega e audita payload PRESTO SDLC (same-row + ablação circular) em modo fail-closed."""
    raw = _read_json_object(presto_audit_path, label="presto_audit")
    verdict = audit_presto_sdlc_payload(
        raw,
        required_circular_features=envelope.required_circular_ablation_features,
        max_recoverable_r2=envelope.max_presto_recoverable_r2,
    )
    return verdict.compute_receipt_digest(), verdict


def _validate_bootstrap_ci_block(
    raw_ci: Any,
    *,
    expected_method: str,
    field_name: str,
) -> dict[str, Any]:
    if not isinstance(raw_ci, Mapping):
        raise MlopsTrackingError(
            f"Campo '{field_name}' deve ser objeto JSON de intervalo bootstrap PRESTO.",
            reason=f"invalid_{field_name}",
        )
    unknown_keys = sorted(set(raw_ci.keys()) - _ALLOWED_BOOTSTRAP_CI_FIELDS)
    if unknown_keys:
        raise MlopsTrackingError(
            f"Campos desconhecidos em {field_name}: {', '.join(unknown_keys)}.",
            reason=f"unknown_{field_name}_fields",
        )
    method = raw_ci.get("method")
    if method != expected_method:
        raise MlopsTrackingError(
            f"Campo '{field_name}.method' deve ser {expected_method!r}; recebido {method!r}.",
            reason=f"invalid_{field_name}_method",
        )
    for num_key in ("point_estimate", "ci_lower", "ci_upper", "confidence_level"):
        val = raw_ci.get(num_key)
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
            raise MlopsTrackingError(
                f"Campo '{field_name}.{num_key}' deve ser número finito; recebido {val!r}.",
                reason=f"invalid_{field_name}_{num_key}",
            )
    ci_lower = float(raw_ci["ci_lower"])
    ci_upper = float(raw_ci["ci_upper"])
    if ci_lower > ci_upper + 1e-12:
        raise MlopsTrackingError(
            f"Intervalo bootstrap inválido em '{field_name}': ci_lower ({ci_lower}) > ci_upper ({ci_upper}).",
            reason=f"invalid_{field_name}_bounds",
        )
    n_resamples = raw_ci.get("n_resamples")
    if isinstance(n_resamples, bool) or not isinstance(n_resamples, int) or n_resamples < 10:
        raise MlopsTrackingError(
            f"Campo '{field_name}.n_resamples' deve ser inteiro >= 10; recebido {n_resamples!r}.",
            reason=f"invalid_{field_name}_n_resamples",
        )
    sig = raw_ci.get("statistically_significant")
    if not isinstance(sig, bool):
        raise MlopsTrackingError(
            f"Campo '{field_name}.statistically_significant' deve ser booleano.",
            reason=f"invalid_{field_name}_statistically_significant",
        )
    if expected_method == "moving_block":
        block_size = raw_ci.get("block_size")
        if isinstance(block_size, bool) or not isinstance(block_size, int) or block_size < 1:
            raise MlopsTrackingError(
                f"Campo '{field_name}.block_size' deve ser inteiro >= 1; recebido {block_size!r}.",
                reason=f"invalid_{field_name}_block_size",
            )
    canonical_ci: dict[str, Any] = {
        "ci_lower": round(ci_lower, 6),
        "ci_upper": round(ci_upper, 6),
        "confidence_level": round(float(raw_ci["confidence_level"]), 6),
        "method": expected_method,
        "n_resamples": int(n_resamples),
        "point_estimate": round(float(raw_ci["point_estimate"]), 6),
        "statistically_significant": sig,
    }
    if "block_size" in raw_ci:
        canonical_ci["block_size"] = raw_ci["block_size"]
    if "n_samples" in raw_ci:
        canonical_ci["n_samples"] = raw_ci["n_samples"]
    if "seed" in raw_ci:
        canonical_ci["seed"] = raw_ci["seed"]
    if "standard_error" in raw_ci:
        se = raw_ci["standard_error"]
        if isinstance(se, bool) or not isinstance(se, (int, float)) or not math.isfinite(se):
            raise MlopsTrackingError(
                f"Campo '{field_name}.standard_error' deve ser finito.",
                reason=f"invalid_{field_name}_standard_error",
            )
        canonical_ci["standard_error"] = round(float(se), 6)
    return canonical_ci


def _load_and_audit_presto_stat_receipt(
    stat_receipt_path: Path,
) -> tuple[str, bool, tuple[str, ...]]:
    """Carrega e audita recibo estatístico PRESTO (nested-CV + bootstrap) em modo fail-closed.

    Aceita tanto entrada bruta (`features` + `target`, recomputando via
    `reality_compiler.presto_stat_validation.compare_nested_cv_vs_fixed`) quanto
    recibo estruturado fechado contendo resultados de nested-CV e intervalos bootstrap.
    """
    raw = _read_json_object(stat_receipt_path, label="presto_stat_receipt")

    if "features" in raw or "target" in raw:
        unknown_keys = sorted(set(raw.keys()) - _ALLOWED_PRESTO_STAT_INPUT_FIELDS)
        if unknown_keys:
            raise MlopsTrackingError(
                f"Campos desconhecidos na entrada estatística PRESTO: {', '.join(unknown_keys)}.",
                reason="unknown_presto_stat_input_fields",
            )
        features = raw.get("features")
        target = raw.get("target")
        candidate_params = raw.get("candidate_params")
        dataset_name = raw.get("dataset_name")
        if (
            not isinstance(features, Mapping)
            or not isinstance(target, list)
            or not isinstance(candidate_params, list)
            or not isinstance(dataset_name, str)
            or not dataset_name.strip()
        ):
            raise MlopsTrackingError(
                "Entrada estatística PRESTO exige 'dataset_name', 'features', 'target' e 'candidate_params'.",
                reason="invalid_presto_stat_input",
            )
        report = compare_nested_cv_vs_fixed(
            features=features,
            target=target,
            dataset_name=dataset_name.strip(),
            fixed_param=raw.get("fixed_param", 0.1),
            candidate_params=candidate_params,
            outer_folds=raw.get("outer_folds", 5),
            inner_folds=raw.get("inner_folds", 3),
            seed=raw.get("seed", 42),
            bootstrap_resamples=raw.get("bootstrap_resamples", 500),
            bootstrap_block_size=raw.get("bootstrap_block_size", 2),
            confidence_level=raw.get("confidence_level", 0.95),
            benchmark_name=raw.get("benchmark_name"),
        )
        canonical_body: dict[str, Any] = {
            "dataset_name": report.dataset_name,
            "fixed_mean_r2": round(report.fixed_mean_r2, 6),
            "inner_folds": report.inner_folds,
            "moving_block_bootstrap_ci": {
                "block_size": report.moving_block_bootstrap_ci.block_size,
                "ci_lower": round(report.moving_block_bootstrap_ci.ci_lower, 6),
                "ci_upper": round(report.moving_block_bootstrap_ci.ci_upper, 6),
                "confidence_level": round(report.moving_block_bootstrap_ci.confidence_level, 6),
                "method": report.moving_block_bootstrap_ci.method,
                "n_resamples": report.moving_block_bootstrap_ci.n_resamples,
                "n_samples": report.moving_block_bootstrap_ci.n_samples,
                "point_estimate": round(report.moving_block_bootstrap_ci.point_estimate, 6),
                "seed": report.moving_block_bootstrap_ci.seed,
                "standard_error": round(report.moving_block_bootstrap_ci.standard_error, 6),
                "statistically_significant": report.moving_block_bootstrap_ci.statistically_significant,
            },
            "nested_mean_r2": round(report.nested_mean_r2, 6),
            "outer_folds": report.outer_folds,
            "paired_bootstrap_ci": {
                "block_size": report.paired_bootstrap_ci.block_size,
                "ci_lower": round(report.paired_bootstrap_ci.ci_lower, 6),
                "ci_upper": round(report.paired_bootstrap_ci.ci_upper, 6),
                "confidence_level": round(report.paired_bootstrap_ci.confidence_level, 6),
                "method": report.paired_bootstrap_ci.method,
                "n_resamples": report.paired_bootstrap_ci.n_resamples,
                "n_samples": report.paired_bootstrap_ci.n_samples,
                "point_estimate": round(report.paired_bootstrap_ci.point_estimate, 6),
                "seed": report.paired_bootstrap_ci.seed,
                "standard_error": round(report.paired_bootstrap_ci.standard_error, 6),
                "statistically_significant": report.paired_bootstrap_ci.statistically_significant,
            },
            "reason_codes": [code.value for code in report.reason_codes],
            "reversal_detected": report.reversal_detected,
            "seed": report.seed,
        }
        digest = sha256_jcs_canonical(canonical_body)
        failure_reasons: list[str] = []
        if report.inner_cv_multicollinearity_failures:
            failure_reasons.append("presto_inner_cv_multicollinearity_failure")
        if report.within_benchmark_bounds is False:
            failure_reasons.append("presto_out_of_benchmark_r2_bounds")
        return digest, len(failure_reasons) == 0, tuple(failure_reasons)

    unknown_keys = sorted(set(raw.keys()) - _ALLOWED_PRESTO_STAT_RECEIPT_FIELDS)
    if unknown_keys:
        raise MlopsTrackingError(
            f"Campos desconhecidos em recibo estatístico PRESTO: {', '.join(unknown_keys)}.",
            reason="unknown_presto_stat_receipt_fields",
        )
    dataset_name = raw.get("dataset_name")
    if not isinstance(dataset_name, str) or not dataset_name.strip():
        raise MlopsTrackingError(
            "Recibo estatístico PRESTO exige 'dataset_name' não vazio.",
            reason="invalid_presto_stat_receipt_dataset_name",
        )
    outer_folds = raw.get("outer_folds")
    inner_folds = raw.get("inner_folds")
    if (
        isinstance(outer_folds, bool)
        or not isinstance(outer_folds, int)
        or outer_folds < 2
        or isinstance(inner_folds, bool)
        or not isinstance(inner_folds, int)
        or inner_folds < 2
    ):
        raise MlopsTrackingError(
            "Recibo estatístico PRESTO exige 'outer_folds' e 'inner_folds' inteiros >= 2.",
            reason="invalid_presto_stat_receipt_folds",
        )
    for num_key in ("fixed_mean_r2", "nested_mean_r2"):
        val = raw.get(num_key)
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
            raise MlopsTrackingError(
                f"Recibo estatístico PRESTO exige '{num_key}' finito; recebido {val!r}.",
                reason=f"invalid_presto_stat_receipt_{num_key}",
            )
    reversal_detected = raw.get("reversal_detected")
    if not isinstance(reversal_detected, bool):
        raise MlopsTrackingError(
            "Recibo estatístico PRESTO exige 'reversal_detected' booleano.",
            reason="invalid_presto_stat_receipt_reversal",
        )
    paired_ci = _validate_bootstrap_ci_block(
        raw.get("paired_bootstrap_ci"),
        expected_method="paired_difference",
        field_name="paired_bootstrap_ci",
    )
    moving_block_ci = _validate_bootstrap_ci_block(
        raw.get("moving_block_bootstrap_ci"),
        expected_method="moving_block",
        field_name="moving_block_bootstrap_ci",
    )
    raw_passed = raw.get("passed", True)
    if not isinstance(raw_passed, bool):
        raise MlopsTrackingError(
            "Campo 'passed' do recibo estatístico PRESTO deve ser booleano.",
            reason="invalid_presto_stat_receipt_passed",
        )
    raw_reason_codes = raw.get("reason_codes", [])
    if not isinstance(raw_reason_codes, list) or not all(
        isinstance(item, str) and item.strip() for item in raw_reason_codes
    ):
        raise MlopsTrackingError(
            "Campo 'reason_codes' do recibo estatístico PRESTO deve ser lista de strings.",
            reason="invalid_presto_stat_receipt_reason_codes",
        )
    body_for_digest: dict[str, Any] = {
        "dataset_name": dataset_name.strip(),
        "fixed_mean_r2": round(float(raw["fixed_mean_r2"]), 6),
        "inner_folds": int(inner_folds),
        "moving_block_bootstrap_ci": moving_block_ci,
        "nested_mean_r2": round(float(raw["nested_mean_r2"]), 6),
        "outer_folds": int(outer_folds),
        "paired_bootstrap_ci": paired_ci,
        "passed": raw_passed,
        "reason_codes": [item.strip() for item in raw_reason_codes],
        "reversal_detected": reversal_detected,
    }
    if "seed" in raw:
        seed_val = raw["seed"]
        if isinstance(seed_val, bool) or not isinstance(seed_val, int):
            raise MlopsTrackingError(
                "Campo 'seed' do recibo estatístico PRESTO deve ser inteiro.",
                reason="invalid_presto_stat_receipt_seed",
            )
        body_for_digest["seed"] = int(seed_val)
    if "schema_version" in raw:
        schema_val = raw["schema_version"]
        if not isinstance(schema_val, str) or not schema_val.strip():
            raise MlopsTrackingError(
                "Campo 'schema_version' do recibo estatístico PRESTO deve ser string não vazia.",
                reason="invalid_presto_stat_receipt_schema_version",
            )
        body_for_digest["schema_version"] = schema_val.strip()

    computed_digest = sha256_jcs_canonical(body_for_digest)
    declared_digest = raw.get("receipt_digest")
    if declared_digest is not None:
        if (
            not isinstance(declared_digest, str)
            or declared_digest.strip().lower() != computed_digest
        ):
            raise MlopsTrackingError(
                "Adulteração detectada: receipt_digest do recibo estatístico PRESTO diverge "
                "do digest canônico JCS calculado.",
                reason="presto_stat_validation_receipt_digest_mismatch",
            )
    failure_reasons_tuple = (
        ()
        if raw_passed
        else tuple(
            item.strip().lower() for item in raw_reason_codes if item.strip().upper() != "OK"
        )
    )
    return computed_digest, raw_passed, failure_reasons_tuple


def _load_and_audit_comparability_payload(
    comparability_audit_path: Path,
) -> tuple[str, MetricComparabilityReceipt]:
    """Carrega e audita payload unificado de comparabilidade de métricas (Eixo 4: 7718/7733/7734/7729/7444/app16042024/s25123762)."""
    raw = _read_json_object(comparability_audit_path, label="comparability_audit")
    receipt = audit_metric_comparability_payload(raw)
    return receipt.receipt_digest, receipt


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
    if isinstance(kwargs.get("required_circular_ablation_features"), list):
        kwargs["required_circular_ablation_features"] = tuple(
            kwargs["required_circular_ablation_features"]
        )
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
    algorithm_card_digest: str | None = None,
    calibration_shift_evidence_digest: str | None = None,
    presto_audit_receipt_digest: str | None = None,
    presto_dataset_kind: str | None = None,
    presto_claimed_scope: str | None = None,
    presto_stat_validation_receipt_digest: str | None = None,
    comparability_audit_receipt_digest: str | None = None,
    extra_artifact_digests: Mapping[str, str] | None = None,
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
    if extra_artifact_digests:
        artifact_digests.update(extra_artifact_digests)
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
        algorithm_card_digest=algorithm_card_digest,
        calibration_shift_evidence_digest=calibration_shift_evidence_digest,
        presto_audit_receipt_digest=presto_audit_receipt_digest,
        presto_dataset_kind=presto_dataset_kind,
        presto_claimed_scope=presto_claimed_scope,
        presto_stat_validation_receipt_digest=presto_stat_validation_receipt_digest,
        comparability_audit_receipt_digest=comparability_audit_receipt_digest,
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
    algorithm_card_json_path: Path | None = None,
    calibration_evidence_json_path: Path | None = None,
    presto_audit_json_path: Path | None = None,
    presto_claim_scope: str | None = None,
    presto_dataset_kind: str | None = None,
    presto_claimed_scope: str | None = None,
    presto_stat_receipt_json_path: Path | None = None,
    comparability_audit_json_path: Path | None = None,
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

    algorithm_card_digest: str | None = None
    extra_artifact_digests: dict[str, str] = {}
    if algorithm_card_json_path is not None:
        card = _load_algorithm_card(algorithm_card_json_path)
        algorithm_card_digest = card.canonical_digest()
        if card.formal_proof_digest is not None:
            extra_artifact_digests["formal_proof_digest"] = card.formal_proof_digest

    calibration_shift_evidence_digest: str | None = None
    if calibration_evidence_json_path is not None:
        (
            calibration_shift_evidence_digest,
            audited_ece,
            audited_conformal_coverage,
        ) = _load_and_audit_calibration_evidence(
            calibration_evidence_json_path,
            envelope=envelope,
        )
        # Métricas auditadas sobrescrevem qualquer auto-relato fornecido via CLI/wrapper.
        extra_metrics["ece"] = audited_ece
        extra_metrics["conformal_coverage_under_shift"] = audited_conformal_coverage

    presto_audit_receipt_digest: str | None = None
    presto_verdict: PrestoAuditReceipt | None = None
    if presto_audit_json_path is not None:
        presto_audit_receipt_digest, presto_verdict = _load_and_audit_presto_payload(
            presto_audit_json_path,
            envelope=envelope,
        )
        # Métricas auditadas sobrescrevem qualquer auto-relato fornecido via CLI/wrapper.
        extra_metrics["presto_same_row_leakage_count"] = float(
            len(presto_verdict.same_row_findings)
        )
        extra_metrics["presto_circular_ablation_verified"] = (
            1.0 if presto_verdict.circular_ablation_verified else 0.0
        )
        extra_metrics["presto_max_recoverable_r2"] = float(presto_verdict.max_recoverable_r2)
        extra_artifact_digests["presto_audit_receipt_sha256"] = presto_audit_receipt_digest

    presto_stat_validation_receipt_digest: str | None = None
    presto_stat_passed = True
    presto_stat_failure_reasons: tuple[str, ...] = ()
    if presto_stat_receipt_json_path is not None:
        (
            presto_stat_validation_receipt_digest,
            presto_stat_passed,
            presto_stat_failure_reasons,
        ) = _load_and_audit_presto_stat_receipt(presto_stat_receipt_json_path)
        extra_artifact_digests["presto_stat_validation_receipt_sha256"] = (
            presto_stat_validation_receipt_digest
        )

    comparability_audit_receipt_digest: str | None = None
    comparability_verdict: MetricComparabilityReceipt | None = None
    if comparability_audit_json_path is not None:
        (
            comparability_audit_receipt_digest,
            comparability_verdict,
        ) = _load_and_audit_comparability_payload(comparability_audit_json_path)
        extra_metrics["comparability_audit_passed"] = 1.0 if comparability_verdict.passed else 0.0
        extra_artifact_digests["comparability_audit_receipt_sha256"] = (
            comparability_audit_receipt_digest
        )
    elif isinstance(wrapper_meta.get("comparability_audit_receipt_digest"), str):
        comparability_audit_receipt_digest = wrapper_meta["comparability_audit_receipt_digest"]

    resolved_presto_dataset_kind = (
        presto_dataset_kind
        if presto_dataset_kind is not None
        else wrapper_meta.get("presto_dataset_kind")
    )
    resolved_presto_claimed_scope = (
        presto_claim_scope
        if presto_claim_scope is not None
        else (
            presto_claimed_scope
            if presto_claimed_scope is not None
            else wrapper_meta.get("presto_claimed_scope")
        )
    )

    presto_claim_verdict: PrestoClaimAndStatReceipt | None = None
    if (
        resolved_presto_claimed_scope is not None
        or resolved_presto_dataset_kind is not None
        or presto_stat_validation_receipt_digest is not None
        or envelope.require_presto_claim_boundary
        or envelope.sdlc_predictive_model
    ):
        presto_claim_verdict = evaluate_presto_claim_boundary(
            model_or_report_id=receipt.receipt_id,
            dataset_kind=resolved_presto_dataset_kind,
            claimed_scope=resolved_presto_claimed_scope,
            stat_validation_passed=presto_stat_passed,
            stat_receipt_digest=presto_stat_validation_receipt_digest,
            stat_failure_reasons=presto_stat_failure_reasons,
        )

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
        algorithm_card_digest=algorithm_card_digest,
        calibration_shift_evidence_digest=calibration_shift_evidence_digest,
        presto_audit_receipt_digest=presto_audit_receipt_digest,
        presto_dataset_kind=resolved_presto_dataset_kind,
        presto_claimed_scope=resolved_presto_claimed_scope,
        presto_stat_validation_receipt_digest=presto_stat_validation_receipt_digest,
        comparability_audit_receipt_digest=comparability_audit_receipt_digest,
        extra_artifact_digests=extra_artifact_digests,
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
        presto_verdict=presto_verdict,
        presto_claim_verdict=presto_claim_verdict,
        comparability_verdict=comparability_verdict,
    )
    persisted_verdict = tracker.evaluate_drift(
        record,
        envelope,
        checked_at=effective_checked_at,
        presto_verdict=presto_verdict,
        presto_claim_verdict=presto_claim_verdict,
        comparability_verdict=comparability_verdict,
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
            jcs_canonical_bytes(verdict_payload).decode("utf-8") + "\n",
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
            algorithm_card_json_path=args.algorithm_card_json,
            calibration_evidence_json_path=args.calibration_evidence_json,
            presto_audit_json_path=args.presto_audit_json,
            presto_claim_scope=args.presto_claim_scope,
            presto_dataset_kind=args.presto_dataset_kind,
            presto_stat_receipt_json_path=args.presto_stat_receipt_json,
            comparability_audit_json_path=args.comparability_audit_json,
            tracking_uri=args.tracking_uri,
            require_mlflow=args.require_mlflow,
        )
    except (
        AlgorithmCardError,
        CalibrationConformalError,
        EvaluationReceiptError,
        ExperimentContractError,
        MetricComparabilityError,
        MlopsConfigError,
        MlopsTrackingError,
        PrestoLeakageGateError,
        PrestoValidationError,
    ) as exc:
        sys.stderr.write(f"FAIL_CLOSED: {exc}\n")
        return EXIT_CONTRACT_ERROR

    summary = {
        "cli_contract": CLI_CONTRACT_VERSION,
        "ledger_path": str(args.ledger),
        "record_digest": record_digest,
        "verdict": verdict.to_canonical_dict(),
        "verdict_digest": verdict.compute_verdict_digest(),
    }
    sys.stdout.write(jcs_canonical_bytes(summary).decode("utf-8") + "\n")
    sys.stdout.flush()
    return EXIT_OK if verdict.passed else EXIT_DRIFT_REJECTED


if __name__ == "__main__":
    raise SystemExit(main())
