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

import hmac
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
    EV05_CALIBRATION_DIGEST_MISMATCH,
    INDETERMINATE,
    MISSING_CALIBRATION_AUDIT_DIGEST,
    AutonomyOutcomeRecord,
    DomainOutcomeRecord,
    EnergyEfficiencyRecord,
    Est001EvidenceManifest,
    Est001GateEvaluationResult,
    Est001MetricsAggregatorProtocol,
    Est001MetricsContractError,
    Est001MetricsSnapshot,
    EvidenceClassId,
    GeneralizationOodRecord,
    LongitudinalRetentionRecord,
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
    autonomy_outcomes: Sequence[AutonomyOutcomeRecord] | None,
    *,
    min_samples: int = DEFAULT_MIN_SAMPLE_COUNT,
) -> MetricValue:
    """Calcula `AR = N_auto_ok / N_total` (Seção 5.1), fail-closed para `INDETERMINATE`.

    Conta em `N_auto_ok` exclusivamente execuções concluídas sem intervenção humana
    (`completed_without_human_intervention is True`) e com `critical_violations == 0`.
    """
    required_n = _validate_min_samples(min_samples)
    if autonomy_outcomes is None:
        return INDETERMINATE
    if not isinstance(autonomy_outcomes, Sequence) or isinstance(autonomy_outcomes, (str, bytes)):
        raise Est001MetricsContractError(
            "autonomy_outcomes deve ser uma sequência de AutonomyOutcomeRecord ou None "
            f"(recebido {autonomy_outcomes!r}).",
            reason_code="EST001_INVALID_AUTONOMY_RECORD",
        )
    n_total = len(autonomy_outcomes)
    if n_total == 0 or n_total < required_n:
        return INDETERMINATE

    n_auto_ok = 0
    for record in autonomy_outcomes:
        if not isinstance(record, AutonomyOutcomeRecord):
            raise Est001MetricsContractError(
                f"Item de autonomy_outcomes deve ser AutonomyOutcomeRecord (recebido {record!r}).",
                reason_code="EST001_INVALID_AUTONOMY_RECORD",
            )
        if record.completed_without_human_intervention and record.critical_violations == 0:
            n_auto_ok += 1
    return round(n_auto_ok / n_total, 6)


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
    retention_records: Sequence[LongitudinalRetentionRecord] | None,
    *,
    min_samples: int = DEFAULT_MIN_SAMPLE_COUNT,
) -> MetricValue:
    """Calcula `LR = (1 / |T_ret|) * sum(score_post / max(score_pre, eps))` (Seção 5.1).

    Retorna `INDETERMINATE` quando `retention_records` é ausente, vazio, possui amostra
    inferior a `min_samples` ou contém qualquer `score_pre <= 0.0`. Rejeita fail-closed
    valores não finitos (`NaN`/`Infinity`) ou `eps <= 0.0`.
    """
    required_n = _validate_min_samples(min_samples)
    if retention_records is None:
        return INDETERMINATE
    if not isinstance(retention_records, Sequence) or isinstance(retention_records, (str, bytes)):
        raise Est001MetricsContractError(
            "retention_records deve ser uma sequência de LongitudinalRetentionRecord ou None "
            f"(recebido {retention_records!r}).",
            reason_code="EST001_INVALID_RETENTION_RECORD",
        )
    count = len(retention_records)
    if count == 0 or count < required_n:
        return INDETERMINATE

    ratios: list[float] = []
    for record in retention_records:
        if not isinstance(record, LongitudinalRetentionRecord):
            raise Est001MetricsContractError(
                "Item de retention_records deve ser LongitudinalRetentionRecord "
                f"(recebido {record!r}).",
                reason_code="EST001_INVALID_RETENTION_RECORD",
            )
        if not (
            math.isfinite(record.score_pre)
            and math.isfinite(record.score_post)
            and math.isfinite(record.eps)
        ):
            raise Est001MetricsContractError(
                "Registro de retenção longitudinal contém valor não finito (NaN/Infinity).",
                reason_code="EST001_NON_FINITE_RETENTION_VALUE",
            )
        if record.eps <= 0.0:
            raise Est001MetricsContractError(
                f"Divisor eps deve ser estritamente positivo (> 0); recebido {record.eps!r}.",
                reason_code="EST001_INVALID_RETENTION_EPS",
            )
        if record.score_pre <= 0.0:
            return INDETERMINATE
        denom = max(record.score_pre, record.eps)
        ratio = record.score_post / denom
        if not math.isfinite(ratio):
            raise Est001MetricsContractError(
                "Razão de retenção longitudinal resultou em valor não finito.",
                reason_code="EST001_NON_FINITE_RETENTION_VALUE",
            )
        ratios.append(ratio)

    mean_lr = sum(ratios) / count
    if not math.isfinite(mean_lr):
        raise Est001MetricsContractError(
            "Média LR resultou em valor não finito.",
            reason_code="EST001_NON_FINITE_RETENTION_VALUE",
        )
    return round(mean_lr, 6)


def compute_gd(
    generalization_ood: GeneralizationOodRecord | None,
    *,
    min_samples: int = DEFAULT_MIN_SAMPLE_COUNT,
) -> MetricValue:
    """Calcula `GD = SR_ID - SR_OOD` (Seção 5.1), fail-closed para `INDETERMINATE`."""
    required_n = _validate_min_samples(min_samples)
    if generalization_ood is None:
        return INDETERMINATE
    if not isinstance(generalization_ood, GeneralizationOodRecord):
        raise Est001MetricsContractError(
            f"generalization_ood deve ser GeneralizationOodRecord ou None "
            f"(recebido {generalization_ood!r}).",
            reason_code="EST001_INVALID_OOD_RECORD",
        )
    if not (math.isfinite(generalization_ood.sr_id) and math.isfinite(generalization_ood.sr_ood)):
        raise Est001MetricsContractError(
            "GeneralizationOodRecord contém valor não finito (NaN/Infinity).",
            reason_code="EST001_NON_FINITE_OOD_VALUE",
        )
    if generalization_ood.sample_count < required_n:
        return INDETERMINATE
    gd = generalization_ood.sr_id - generalization_ood.sr_ood
    if not math.isfinite(gd):
        raise Est001MetricsContractError(
            "GD resultou em valor não finito.",
            reason_code="EST001_NON_FINITE_OOD_VALUE",
        )
    return round(gd, 6)


def compute_ei(
    energy_efficiency: EnergyEfficiencyRecord | None,
    *,
    min_samples: int = DEFAULT_MIN_SAMPLE_COUNT,
) -> MetricValue:
    """Calcula `EI = (sum w_d * SR_d) / (E_measured / E_ref)` (Seção 5.1).

    Retorna `INDETERMINATE` se ausente, amostra insuficiente ou `e_measured <= 0` / `e_ref <= 0`.
    Rejeita fail-closed valores não finitos (`NaN`/`Infinity`).
    """
    required_n = _validate_min_samples(min_samples)
    if energy_efficiency is None:
        return INDETERMINATE
    if not isinstance(energy_efficiency, EnergyEfficiencyRecord):
        raise Est001MetricsContractError(
            "energy_efficiency deve ser EnergyEfficiencyRecord ou None "
            f"(recebido {energy_efficiency!r}).",
            reason_code="EST001_INVALID_EFFICIENCY_RECORD",
        )
    if not (
        math.isfinite(energy_efficiency.weighted_sr)
        and math.isfinite(energy_efficiency.e_measured)
        and math.isfinite(energy_efficiency.e_ref)
    ):
        raise Est001MetricsContractError(
            "EnergyEfficiencyRecord contém valor não finito (NaN/Infinity).",
            reason_code="EST001_NON_FINITE_EFFICIENCY_VALUE",
        )
    if (
        energy_efficiency.e_measured <= 0.0
        or energy_efficiency.e_ref <= 0.0
        or energy_efficiency.sample_count < required_n
    ):
        return INDETERMINATE
    energy_ratio = energy_efficiency.e_measured / energy_efficiency.e_ref
    if energy_ratio <= 0.0 or not math.isfinite(energy_ratio):
        raise Est001MetricsContractError(
            "Razão energética E_measured / E_ref inválida ou não finita.",
            reason_code="EST001_INVALID_ENERGY_RATIO",
        )
    ei = energy_efficiency.weighted_sr / energy_ratio
    if not math.isfinite(ei):
        raise Est001MetricsContractError(
            "EI resultou em valor não finito.",
            reason_code="EST001_NON_FINITE_EFFICIENCY_VALUE",
        )
    return round(ei, 6)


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
        autonomy_outcomes: Sequence[AutonomyOutcomeRecord] | None,
        transfer_metric: TransferMetric | None,
        transfer_sample_count: int = DEFAULT_MIN_SAMPLE_COUNT,
        retention_records: Sequence[LongitudinalRetentionRecord] | None = None,
        generalization_ood: GeneralizationOodRecord | None = None,
        energy_efficiency: EnergyEfficiencyRecord | None = None,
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
        ar = compute_ar(autonomy_outcomes, min_samples=required_n)
        tr = compute_tr(
            transfer_metric,
            sample_count=transfer_sample_count,
            min_samples=required_n,
        )
        lr = compute_lr(retention_records, min_samples=required_n)
        gd = compute_gd(generalization_ood, min_samples=required_n)
        ei = compute_ei(energy_efficiency, min_samples=required_n)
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
    autonomy_outcomes: Sequence[AutonomyOutcomeRecord] | None,
    transfer_metric: TransferMetric | None,
    transfer_sample_count: int = DEFAULT_MIN_SAMPLE_COUNT,
    retention_records: Sequence[LongitudinalRetentionRecord] | None = None,
    generalization_ood: GeneralizationOodRecord | None = None,
    energy_efficiency: EnergyEfficiencyRecord | None = None,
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
        autonomy_outcomes=autonomy_outcomes,
        transfer_metric=transfer_metric,
        transfer_sample_count=transfer_sample_count,
        retention_records=retention_records,
        generalization_ood=generalization_ood,
        energy_efficiency=energy_efficiency,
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
    `INDETERMINATE`, ausência ou divergência de vínculo em tempo constante entre
    `snapshot.calibration_audit_digest` e `EV-05`, ou `threshold_status != VALIDATED_PREREGISTERED`.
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

    ev05_ref = manifest.get_artifact(EvidenceClassId.EV_05)
    if snapshot.calibration_audit_digest is None:
        reasons.append(MISSING_CALIBRATION_AUDIT_DIGEST)
    elif ev05_ref is not None and not hmac.compare_digest(
        snapshot.calibration_audit_digest,
        ev05_ref.sha256_digest,
    ):
        reasons.append(EV05_CALIBRATION_DIGEST_MISMATCH)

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
    elif MISSING_CALIBRATION_AUDIT_DIGEST in reasons or EV05_CALIBRATION_DIGEST_MISMATCH in reasons:
        status = "REJECTED_EV05_CALIBRATION_BINDING"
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
