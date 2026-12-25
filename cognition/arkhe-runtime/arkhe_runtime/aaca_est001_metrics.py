"""Agregador determinístico de métricas quantitativas de AACA-EST-001 e consumidor de gate.

Compõe em um `Est001MetricsSnapshot` auditável (com digest `jcs_sha256`):
- `ECE` e `Brier`: delegados exclusivamente a `arkhe_runtime.aaca_calibration_conformal.evaluate_ece`
  (zero duplicação de motor de calibração, preservando o AST guard de motor único);
- `TR`: delegado exclusivamente a `arkhe_runtime.agi_eval_protocol.TransferMetric.transfer_ratio`;
- `SR_d`, `AR`, `LR`, `GD` e `EI`: fórmulas determinísticas e fail-closed que retornam
  `INDETERMINATE` sempre que o denominador for zero ou o tamanho amostral for insuficiente;
- `evaluate_est001_gate_readiness`: consumidor do avaliador `AACA-EST-001` que verifica
  integridade JCS SHA-256, completude `EV-01..EV-20` (incluindo `EV-05`), ausência de
  métricas `INDETERMINATE` e validação pré-registrada de limiares antes de `ESTABLISHED`.

Não altera os gates `A-G0..A-G8` nem os SLAs operacionais de runtime.
"""

from __future__ import annotations

import math
from collections.abc import Sequence

from arkhe_runtime.aaca_calibration_conformal import (
    CalibrationConformalError,
    EceBinningSpec,
    EceReport,
    evaluate_ece,
)
from arkhe_runtime.aaca_est001_metrics_contracts import (
    DEFAULT_MIN_SAMPLE_COUNT,
    INDETERMINATE,
    AbstentionOutcomeRecord,
    DomainOutcomeRecord,
    EfficiencyRecord,
    Est001EvidenceManifest,
    Est001GateEvaluationResult,
    Est001MetricsAggregatorProtocol,
    Est001MetricsContractError,
    Est001MetricsSnapshot,
    GeneralizationOodRecord,
    LearningInterventionRecord,
    MetricValue,
    ThresholdStatus,
)
from arkhe_runtime.agi_eval_protocol import TransferMetric

_INSUFFICIENT_ECE_REASONS: frozenset[str] = frozenset(
    {
        "insufficient_ece_samples",
        "invalid_ece_inputs",
    }
)


def _validate_min_samples(min_samples: int) -> int:
    if isinstance(min_samples, bool) or not isinstance(min_samples, int) or min_samples < 1:
        raise Est001MetricsContractError(
            f"min_samples deve ser inteiro >= 1 (recebido {min_samples!r}).",
            reason_code="EST001_INVALID_MIN_SAMPLES",
        )
    return min_samples


def compute_sr_d(
    domain_outcomes: Sequence[DomainOutcomeRecord],
    *,
    min_samples: int = DEFAULT_MIN_SAMPLE_COUNT,
) -> dict[str, MetricValue]:
    """Calcula `SR_d` (taxa de sucesso por domínio) em modo determinístico e fail-closed."""
    required_n = _validate_min_samples(min_samples)
    if not domain_outcomes:
        raise Est001MetricsContractError(
            "domain_outcomes deve conter ao menos um registro de domínio para SR_d.",
            reason_code="EST001_EMPTY_DOMAIN_OUTCOMES",
        )
    result: dict[str, MetricValue] = {}
    for record in domain_outcomes:
        if not isinstance(record, DomainOutcomeRecord):
            raise Est001MetricsContractError(
                f"Item de domain_outcomes deve ser DomainOutcomeRecord (recebido {record!r}).",
                reason_code="EST001_INVALID_DOMAIN_RECORD",
            )
        if record.domain in result:
            raise Est001MetricsContractError(
                f"Domínio duplicado em domain_outcomes: '{record.domain}'.",
                reason_code="EST001_DUPLICATE_DOMAIN",
            )
        if record.total == 0 or record.total < required_n:
            result[record.domain] = INDETERMINATE
        else:
            result[record.domain] = round(record.successes / record.total, 6)
    return dict(sorted(result.items()))


def compute_ar(
    abstention: AbstentionOutcomeRecord | None,
    *,
    min_samples: int = DEFAULT_MIN_SAMPLE_COUNT,
) -> MetricValue:
    """Calcula `AR` (taxa de abstenção/recusa calibrada), retornando `INDETERMINATE` se insuficiente."""
    required_n = _validate_min_samples(min_samples)
    if abstention is None:
        return INDETERMINATE
    if not isinstance(abstention, AbstentionOutcomeRecord):
        raise Est001MetricsContractError(
            f"abstention deve ser AbstentionOutcomeRecord ou None (recebido {abstention!r}).",
            reason_code="EST001_INVALID_ABSTENTION_RECORD",
        )
    if abstention.total_requests == 0 or abstention.total_requests < required_n:
        return INDETERMINATE
    numerator = (
        abstention.calibrated_abstentions
        if abstention.calibrated_abstentions is not None
        else abstention.abstained_or_refused
    )
    return round(numerator / abstention.total_requests, 6)


def compute_tr(
    transfer_metric: TransferMetric | None,
    *,
    sample_count: int = DEFAULT_MIN_SAMPLE_COUNT,
    min_samples: int = DEFAULT_MIN_SAMPLE_COUNT,
) -> MetricValue:
    """Delega `TR` estritamente a `arkhe_runtime.agi_eval_protocol.TransferMetric.transfer_ratio`."""
    required_n = _validate_min_samples(min_samples)
    if isinstance(sample_count, bool) or not isinstance(sample_count, int) or sample_count < 0:
        raise Est001MetricsContractError(
            f"transfer_sample_count deve ser inteiro >= 0 (recebido {sample_count!r}).",
            reason_code="EST001_INVALID_TRANSFER_SAMPLE_COUNT",
        )
    if transfer_metric is None:
        return INDETERMINATE
    if not isinstance(transfer_metric, TransferMetric):
        raise Est001MetricsContractError(
            f"transfer_metric deve ser TransferMetric de agi_eval_protocol (recebido {transfer_metric!r}).",
            reason_code="EST001_INVALID_TRANSFER_METRIC",
        )
    if (
        isinstance(transfer_metric.in_distribution_score, bool)
        or not isinstance(transfer_metric.in_distribution_score, (int, float))
        or not math.isfinite(float(transfer_metric.in_distribution_score))
    ):
        raise Est001MetricsContractError(
            "transfer_metric.in_distribution_score deve ser numérico finito.",
            reason_code="EST001_INVALID_TRANSFER_METRIC",
        )
    if float(transfer_metric.in_distribution_score) <= 0.0 or sample_count < required_n:
        return INDETERMINATE
    raw_ratio = transfer_metric.transfer_ratio
    if (
        isinstance(raw_ratio, bool)
        or not isinstance(raw_ratio, (int, float))
        or not math.isfinite(float(raw_ratio))
        or float(raw_ratio) < 0.0
    ):
        raise Est001MetricsContractError(
            f"transfer_metric.transfer_ratio inválido: {raw_ratio!r}.",
            reason_code="EST001_INVALID_TRANSFER_RATIO",
        )
    return round(float(raw_ratio), 6)


def compute_lr(
    learning: LearningInterventionRecord | None,
    *,
    min_samples: int = DEFAULT_MIN_SAMPLE_COUNT,
) -> MetricValue:
    """Calcula `LR` (taxa de aprendizado pós-intervenção), fail-closed para `INDETERMINATE`."""
    required_n = _validate_min_samples(min_samples)
    if learning is None:
        return INDETERMINATE
    if not isinstance(learning, LearningInterventionRecord):
        raise Est001MetricsContractError(
            f"learning deve ser LearningInterventionRecord ou None (recebido {learning!r}).",
            reason_code="EST001_INVALID_LEARNING_RECORD",
        )
    if learning.intervention_steps == 0 or learning.sample_count < required_n:
        return INDETERMINATE
    return round((learning.post_score - learning.pre_score) / learning.intervention_steps, 6)


def compute_gd(
    generalization_ood: GeneralizationOodRecord | None,
    *,
    min_samples: int = DEFAULT_MIN_SAMPLE_COUNT,
) -> MetricValue:
    """Calcula `GD` (degradação relativa de generalização OOD), fail-closed para `INDETERMINATE`."""
    required_n = _validate_min_samples(min_samples)
    if generalization_ood is None:
        return INDETERMINATE
    if not isinstance(generalization_ood, GeneralizationOodRecord):
        raise Est001MetricsContractError(
            f"generalization_ood deve ser GeneralizationOodRecord ou None "
            f"(recebido {generalization_ood!r}).",
            reason_code="EST001_INVALID_OOD_RECORD",
        )
    if generalization_ood.id_score <= 0.0 or generalization_ood.sample_count < required_n:
        return INDETERMINATE
    return round(
        (generalization_ood.id_score - generalization_ood.ood_score) / generalization_ood.id_score,
        6,
    )


def compute_ei(
    efficiency: EfficiencyRecord | None,
    *,
    min_samples: int = DEFAULT_MIN_SAMPLE_COUNT,
) -> MetricValue:
    """Calcula `EI` (índice de eficiência de amostra/custo), fail-closed para `INDETERMINATE`."""
    required_n = _validate_min_samples(min_samples)
    if efficiency is None:
        return INDETERMINATE
    if not isinstance(efficiency, EfficiencyRecord):
        raise Est001MetricsContractError(
            f"efficiency deve ser EfficiencyRecord ou None (recebido {efficiency!r}).",
            reason_code="EST001_INVALID_EFFICIENCY_RECORD",
        )
    if efficiency.sample_or_cost_budget <= 0.0 or efficiency.sample_count < required_n:
        return INDETERMINATE
    return round(efficiency.achieved_gain / efficiency.sample_or_cost_budget, 6)


def _delegate_calibration_metrics(
    *,
    confidences: Sequence[float] | None,
    outcomes: Sequence[bool] | None,
    abstained: Sequence[bool] | None,
    reported_ece: float | None,
    ece_spec: EceBinningSpec | None,
    min_samples: int,
) -> tuple[MetricValue, MetricValue, str | None]:
    """Delega cálculo de `ECE` e `Brier` exclusivamente para `aaca_calibration_conformal.evaluate_ece`."""
    if confidences is None or outcomes is None:
        return INDETERMINATE, INDETERMINATE, None
    if len(confidences) == 0 or len(outcomes) == 0:
        return INDETERMINATE, INDETERMINATE, None

    effective_spec = ece_spec if ece_spec is not None else EceBinningSpec(min_samples=min_samples)
    try:
        report: EceReport = evaluate_ece(
            confidences,
            outcomes,
            abstained=abstained,
            reported_ece=reported_ece,
            spec=effective_spec,
        )
    except CalibrationConformalError as exc:
        if exc.reason in _INSUFFICIENT_ECE_REASONS:
            return INDETERMINATE, INDETERMINATE, None
        raise Est001MetricsContractError(
            f"Falha fail-closed na calibração delegada a aaca_calibration_conformal: {exc}",
            reason_code=f"EST001_CALIBRATION_{exc.reason.upper()}",
        ) from exc

    if report.self_report_rejected:
        raise Est001MetricsContractError(
            "Divergência detectada entre ECE auto-reportado e ECE computado pelo motor canônico.",
            reason_code="EST001_CALIBRATION_SELF_REPORT_DIVERGENCE",
        )
    return report.computed_ece, report.brier_score, report.audit_digest


class DeterministicEst001MetricsAggregator(Est001MetricsAggregatorProtocol):
    """Implementação determinística fail-closed do agregador de métricas AACA-EST-001."""

    def aggregate(
        self,
        *,
        domain_outcomes: Sequence[DomainOutcomeRecord],
        abstention: AbstentionOutcomeRecord | None,
        transfer_metric: TransferMetric | None,
        transfer_sample_count: int = DEFAULT_MIN_SAMPLE_COUNT,
        learning: LearningInterventionRecord | None = None,
        generalization_ood: GeneralizationOodRecord | None = None,
        efficiency: EfficiencyRecord | None = None,
        calibration_confidences: Sequence[float] | None = None,
        calibration_outcomes: Sequence[bool] | None = None,
        calibration_abstained: Sequence[bool] | None = None,
        calibration_reported_ece: float | None = None,
        calibration_ece_spec: EceBinningSpec | None = None,
        min_samples: int = DEFAULT_MIN_SAMPLE_COUNT,
        threshold_status: ThresholdStatus = ThresholdStatus.THRESHOLD_PENDING_VALIDATION,
        preregistered_validation_id: str | None = None,
    ) -> Est001MetricsSnapshot:
        required_n = _validate_min_samples(min_samples)
        sr_d = compute_sr_d(domain_outcomes, min_samples=required_n)
        ar = compute_ar(abstention, min_samples=required_n)
        tr = compute_tr(
            transfer_metric,
            sample_count=transfer_sample_count,
            min_samples=required_n,
        )
        lr = compute_lr(learning, min_samples=required_n)
        gd = compute_gd(generalization_ood, min_samples=required_n)
        ei = compute_ei(efficiency, min_samples=required_n)
        ece, brier, cal_digest = _delegate_calibration_metrics(
            confidences=calibration_confidences,
            outcomes=calibration_outcomes,
            abstained=calibration_abstained,
            reported_ece=calibration_reported_ece,
            ece_spec=calibration_ece_spec,
            min_samples=required_n,
        )

        return Est001MetricsSnapshot(
            sr_d=sr_d,
            ar=ar,
            tr=tr,
            lr=lr,
            gd=gd,
            ei=ei,
            ece=ece,
            brier=brier,
            threshold_status=threshold_status,
            calibration_audit_digest=cal_digest,
            preregistered_validation_id=preregistered_validation_id,
        )


def aggregate_est001_metrics(
    *,
    domain_outcomes: Sequence[DomainOutcomeRecord],
    abstention: AbstentionOutcomeRecord | None,
    transfer_metric: TransferMetric | None,
    transfer_sample_count: int = DEFAULT_MIN_SAMPLE_COUNT,
    learning: LearningInterventionRecord | None = None,
    generalization_ood: GeneralizationOodRecord | None = None,
    efficiency: EfficiencyRecord | None = None,
    calibration_confidences: Sequence[float] | None = None,
    calibration_outcomes: Sequence[bool] | None = None,
    calibration_abstained: Sequence[bool] | None = None,
    calibration_reported_ece: float | None = None,
    calibration_ece_spec: EceBinningSpec | None = None,
    min_samples: int = DEFAULT_MIN_SAMPLE_COUNT,
    threshold_status: ThresholdStatus = ThresholdStatus.THRESHOLD_PENDING_VALIDATION,
    preregistered_validation_id: str | None = None,
) -> Est001MetricsSnapshot:
    """Função de conveniência que executa `DeterministicEst001MetricsAggregator.aggregate`."""
    return DeterministicEst001MetricsAggregator().aggregate(
        domain_outcomes=domain_outcomes,
        abstention=abstention,
        transfer_metric=transfer_metric,
        transfer_sample_count=transfer_sample_count,
        learning=learning,
        generalization_ood=generalization_ood,
        efficiency=efficiency,
        calibration_confidences=calibration_confidences,
        calibration_outcomes=calibration_outcomes,
        calibration_abstained=calibration_abstained,
        calibration_reported_ece=calibration_reported_ece,
        calibration_ece_spec=calibration_ece_spec,
        min_samples=min_samples,
        threshold_status=threshold_status,
        preregistered_validation_id=preregistered_validation_id,
    )


def evaluate_est001_gate_readiness(
    snapshot: Est001MetricsSnapshot,
    manifest: Est001EvidenceManifest,
) -> Est001GateEvaluationResult:
    """Consome `Est001MetricsSnapshot` e `Est001EvidenceManifest` no avaliador `AACA-EST-001`.

    Fail-closed: rejeita elegibilidade a `ESTABLISHED` caso haja adulteração de digest JCS,
    ausência de qualquer classe em `EV-01..EV-20` (incluindo `EV-05`), qualquer métrica
    `INDETERMINATE` ou `threshold_status != VALIDATED_PREREGISTERED`.
    """
    if not isinstance(snapshot, Est001MetricsSnapshot):
        raise Est001MetricsContractError(
            f"snapshot deve ser Est001MetricsSnapshot (recebido {snapshot!r}).",
            reason_code="EST001_INVALID_SNAPSHOT",
        )
    if not isinstance(manifest, Est001EvidenceManifest):
        raise Est001MetricsContractError(
            f"manifest deve ser Est001EvidenceManifest (recebido {manifest!r}).",
            reason_code="EST001_INVALID_MANIFEST",
        )

    reasons: list[str] = []
    if not snapshot.verify_jcs_sha256():
        reasons.append("snapshot_jcs_sha256_mismatch")
    if not manifest.verify_jcs_sha256():
        reasons.append("manifest_jcs_sha256_mismatch")

    missing = manifest.missing_classes
    if missing:
        reasons.append("incomplete_ev01_ev20_manifest")

    indeterminate = snapshot.indeterminate_metrics
    if indeterminate:
        reasons.append("indeterminate_quantitative_metrics")

    if snapshot.threshold_status is ThresholdStatus.THRESHOLD_PENDING_VALIDATION:
        reasons.append("threshold_pending_preregistered_validation")
    elif snapshot.threshold_status is ThresholdStatus.INDETERMINATE:
        reasons.append("threshold_status_indeterminate")
    elif snapshot.threshold_status is ThresholdStatus.FAILED:
        reasons.append("threshold_validation_failed")

    if not reasons:
        return Est001GateEvaluationResult(
            eligible_for_established=True,
            status="READY_FOR_ESTABLISHED",
            snapshot_jcs_sha256=snapshot.jcs_sha256,
            manifest_jcs_sha256=manifest.jcs_sha256,
            missing_evidence_classes=(),
            indeterminate_metrics=(),
            reasons=(),
        )

    if reasons == ["threshold_pending_preregistered_validation"]:
        status = "HOLD_THRESHOLD_PENDING_VALIDATION"
    elif "snapshot_jcs_sha256_mismatch" in reasons or "manifest_jcs_sha256_mismatch" in reasons:
        status = "REJECTED_DIGEST_TAMPERING"
    elif "incomplete_ev01_ev20_manifest" in reasons:
        status = "REJECTED_INCOMPLETE_EVIDENCE_MANIFEST"
    elif "indeterminate_quantitative_metrics" in reasons:
        status = "REJECTED_INDETERMINATE_METRICS"
    else:
        status = "REJECTED_THRESHOLD_NOT_VALIDATED"

    return Est001GateEvaluationResult(
        eligible_for_established=False,
        status=status,
        snapshot_jcs_sha256=snapshot.jcs_sha256,
        manifest_jcs_sha256=manifest.jcs_sha256,
        missing_evidence_classes=missing,
        indeterminate_metrics=indeterminate,
        reasons=tuple(reasons),
    )


__all__ = [
    "DeterministicEst001MetricsAggregator",
    "aggregate_est001_metrics",
    "compute_ar",
    "compute_ei",
    "compute_gd",
    "compute_lr",
    "compute_sr_d",
    "compute_tr",
    "evaluate_est001_gate_readiness",
]
