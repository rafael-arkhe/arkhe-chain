"""Testes consumidores e unitários do agregador AACA-EST-001 e manifesto EV-01..EV-20.

Valida:
- Agregação determinística de `SR_d`, `AR`, `TR`, `LR`, `GD`, `EI`, `ECE` e `Brier`
  com digest canônico `jcs_sha256`;
- Delegação estrita de `ECE`/`Brier` para `aaca_calibration_conformal.evaluate_ece` e
  de `TR` para `agi_eval_protocol.TransferMetric.transfer_ratio` sem duplicação de motor;
- Retorno fail-closed `INDETERMINATE` para denominador zero ou amostra insuficiente;
- Validação estrita do manifesto `EV-01..EV-20` (incluindo `EV-05`, rejeição de classes
  fora do catálogo, duplicadas ou sem `sha256_digest` válido);
- Consumo ponta a ponta pelo avaliador `AACA-EST-001` (`evaluate_est001_gate_readiness`).
"""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from unittest.mock import patch

import pytest
from arkhe_runtime.aaca_calibration_conformal import EceBinningSpec, evaluate_ece
from arkhe_runtime.aaca_est001_metrics import (
    DeterministicEst001MetricsAggregator,
    aggregate_est001_metrics,
    compute_ar,
    compute_ei,
    compute_gd,
    compute_lr,
    evaluate_est001_gate_readiness,
)
from arkhe_runtime.aaca_est001_metrics_contracts import (
    ALL_EVIDENCE_CLASS_IDS,
    EST001_MISSING_CALIBRATION_AUDIT_DIGEST,
    EST001_SR_D_DOMAIN_COLLISION,
    INDETERMINATE,
    AutonomyOutcomeRecord,
    DomainOutcomeRecord,
    EnergyEfficiencyRecord,
    Est001EvidenceManifest,
    Est001MetricsAggregatorProtocol,
    Est001MetricsContractError,
    Est001MetricsSnapshot,
    EvidenceArtifactRef,
    EvidenceClassId,
    GeneralizationOodRecord,
    LongitudinalRetentionRecord,
    ThresholdStatus,
)
from arkhe_runtime.agi_eval_protocol import TransferMetric


def _sha256(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _make_full_ev01_ev20_manifest(
    *,
    manifest_id: str = "est001-manifest-v1",
    ev05_sha256_digest: str | None = None,
) -> Est001EvidenceManifest:
    artifacts = tuple(
        EvidenceArtifactRef(
            evidence_class=ev_cls,
            uri=f"s3://arkhe-aaca-est001/evidence/{ev_cls.value.lower()}.json",
            sha256_digest=(
                ev05_sha256_digest
                if ev_cls is EvidenceClassId.EV_05 and ev05_sha256_digest is not None
                else _sha256(f"artifact-{ev_cls.value}")
            ),
            independent_verifier_id=f"verifier-{ev_cls.value.lower()}",
        )
        for ev_cls in ALL_EVIDENCE_CLASS_IDS
    )
    return Est001EvidenceManifest(manifest_id=manifest_id, artifacts=artifacts)


def _make_valid_inputs() -> dict[str, object]:
    return {
        "domain_outcomes": (
            DomainOutcomeRecord(domain="reasoning", successes=18, total=20),
            DomainOutcomeRecord(domain="planning", successes=15, total=20),
            DomainOutcomeRecord(domain="coding", successes=17, total=20),
        ),
        "autonomy_outcomes": (
            *(
                AutonomyOutcomeRecord(
                    completed_without_human_intervention=True,
                    critical_violations=0,
                )
                for _ in range(16)
            ),
            AutonomyOutcomeRecord(
                completed_without_human_intervention=True,
                critical_violations=1,
            ),
            *(
                AutonomyOutcomeRecord(
                    completed_without_human_intervention=False,
                    critical_violations=0,
                )
                for _ in range(3)
            ),
        ),
        "transfer_metric": TransferMetric(
            in_distribution_score=0.88,
            ood_score=0.77,
            transfer_gap=0.11,
            transfer_ratio=0.875,
        ),
        "transfer_sample_count": 20,
        "retention_records": (
            LongitudinalRetentionRecord(score_pre=0.80, score_post=0.80),
            LongitudinalRetentionRecord(score_pre=0.50, score_post=0.45),
            LongitudinalRetentionRecord(score_pre=1.00, score_post=0.90),
            LongitudinalRetentionRecord(score_pre=0.80, score_post=0.76),
            LongitudinalRetentionRecord(score_pre=0.50, score_post=0.50),
        ),
        "generalization_ood": GeneralizationOodRecord(
            sr_id=0.88,
            sr_ood=0.77,
            sample_count=20,
        ),
        "energy_efficiency": EnergyEfficiencyRecord(
            weighted_sr=0.70,
            e_measured=2.0,
            e_ref=1.0,
            sample_count=20,
        ),
        "calibration_confidences": (0.80,) * 10,
        "calibration_outcomes": (True,) * 8 + (False,) * 2,
        "calibration_ece_spec": EceBinningSpec(num_bins=10, max_ece=0.10, min_samples=5),
    }


def test_metrics_snapshot_and_ev01_ev20_manifest_consumed_by_gate() -> None:
    """Teste consumidor obrigatório: snapshot + manifesto EV-01..EV-20 consumidos pelo avaliador AACA-EST-001."""
    from arkhe_runtime import aaca_est001_contracts, aaca_est001_metrics_contracts

    assert aaca_est001_contracts.EvidenceClassId is aaca_est001_metrics_contracts.EvidenceClassId
    ev14_ref = EvidenceArtifactRef(
        evidence_class=aaca_est001_contracts.EvidenceClassId.EV_14,
        uri="s3://arkhe-aaca-est001/evidence/ev-14.json",
        sha256_digest=_sha256("canonical-ev-14-ref"),
        independent_verifier_id="verifier-ev-14",
    )
    assert ev14_ref.evidence_class is EvidenceClassId.EV_14

    aggregator = DeterministicEst001MetricsAggregator()
    assert isinstance(aggregator, Est001MetricsAggregatorProtocol)

    inputs = _make_valid_inputs()

    # 1. Por padrão, threshold_status é THRESHOLD_PENDING_VALIDATION -> bloqueia ESTABLISHED (fail-closed)
    pending_snapshot = aggregator.aggregate(**inputs)  # type: ignore[arg-type]
    assert pending_snapshot.calibration_audit_digest is not None
    manifest = _make_full_ev01_ev20_manifest(
        ev05_sha256_digest=pending_snapshot.calibration_audit_digest
    )
    assert len(ALL_EVIDENCE_CLASS_IDS) == 20
    assert EvidenceClassId.EV_05 in manifest.present_classes
    assert manifest.get_artifact(aaca_est001_contracts.EvidenceClassId.EV_14) is not None
    assert manifest.is_complete_ev01_ev20 is True
    assert manifest.verify_jcs_sha256() is True
    assert pending_snapshot.threshold_status is ThresholdStatus.THRESHOLD_PENDING_VALIDATION
    assert pending_snapshot.verify_jcs_sha256() is True
    assert pending_snapshot.has_indeterminate is False
    assert dict(pending_snapshot.sr_d) == {
        "coding": 0.85,
        "planning": 0.75,
        "reasoning": 0.9,
    }
    assert pending_snapshot.ar == 0.8
    assert pending_snapshot.tr == 0.875
    assert pending_snapshot.lr == 0.95
    assert pending_snapshot.gd == 0.11
    assert pending_snapshot.ei == 0.35

    # Conferência exata contra o motor canônico aaca_calibration_conformal
    expected_ece = evaluate_ece(
        inputs["calibration_confidences"],  # type: ignore[arg-type]
        inputs["calibration_outcomes"],  # type: ignore[arg-type]
        spec=inputs["calibration_ece_spec"],  # type: ignore[arg-type]
    )
    assert pending_snapshot.ece == expected_ece.computed_ece
    assert pending_snapshot.brier == expected_ece.brier_score
    assert pending_snapshot.calibration_audit_digest == expected_ece.audit_digest

    pending_eval = evaluate_est001_gate_readiness(pending_snapshot, manifest)
    assert pending_eval.eligible_for_established is False
    assert pending_eval.status == "HOLD_THRESHOLD_PENDING_VALIDATION"
    assert pending_eval.reasons == ("threshold_pending_preregistered_validation",)

    # 2. Com validação empírica pré-registrada e manifesto completo EV-01..EV-20 -> pronto para ESTABLISHED
    validated_snapshot = aggregator.aggregate(
        **inputs,  # type: ignore[arg-type]
        threshold_status=ThresholdStatus.VALIDATED_PREREGISTERED,
        preregistered_validation_id="prereg-aaca-est001-pilot-001",
    )
    ready_eval = evaluate_est001_gate_readiness(validated_snapshot, manifest)
    assert ready_eval.eligible_for_established is True
    assert ready_eval.status == "READY_FOR_ESTABLISHED"
    assert ready_eval.missing_evidence_classes == ()
    assert ready_eval.indeterminate_metrics == ()
    assert ready_eval.snapshot_jcs_sha256 == validated_snapshot.jcs_sha256
    assert ready_eval.manifest_jcs_sha256 == manifest.jcs_sha256

    # 3. Remover EV-05 do manifesto bloqueia elegibilidade em modo fail-closed
    artifacts_without_ev05 = tuple(
        item for item in manifest.artifacts if item.evidence_class is not EvidenceClassId.EV_05
    )
    incomplete_manifest = Est001EvidenceManifest(
        manifest_id="est001-manifest-missing-ev05",
        artifacts=artifacts_without_ev05,
    )
    assert incomplete_manifest.missing_classes == (EvidenceClassId.EV_05,)
    rejected_eval = evaluate_est001_gate_readiness(validated_snapshot, incomplete_manifest)
    assert rejected_eval.eligible_for_established is False
    assert rejected_eval.status == "REJECTED_INCOMPLETE_EVIDENCE_MANIFEST"
    assert rejected_eval.missing_evidence_classes == (EvidenceClassId.EV_05,)


def test_aggregator_delegates_ece_and_brier_exclusively_to_canonical_engine() -> None:
    """Garante chamada real a `aaca_calibration_conformal.evaluate_ece` sem reimplementação local."""
    inputs = _make_valid_inputs()
    with patch(
        "arkhe_runtime.aaca_est001_metrics.evaluate_ece",
        wraps=evaluate_ece,
    ) as spy_evaluate_ece:
        snapshot = aggregate_est001_metrics(**inputs)  # type: ignore[arg-type]

    assert spy_evaluate_ece.call_count == 1
    assert snapshot.ece == 0.0
    assert snapshot.brier == 0.16


def test_fail_closed_indeterminate_on_zero_denominator_or_insufficient_samples() -> None:
    """Retorna INDETERMINATE sempre que denominador == 0 ou tamanho amostral < min_samples."""
    snapshot = aggregate_est001_metrics(
        domain_outcomes=(
            DomainOutcomeRecord(domain="zero_denom", successes=0, total=0),
            DomainOutcomeRecord(domain="too_small", successes=3, total=4),
            DomainOutcomeRecord(domain="ok_domain", successes=4, total=5),
        ),
        autonomy_outcomes=(),
        transfer_metric=TransferMetric(
            in_distribution_score=0.0,
            ood_score=0.0,
            transfer_gap=0.0,
            transfer_ratio=0.0,
        ),
        transfer_sample_count=10,
        retention_records=tuple(
            LongitudinalRetentionRecord(score_pre=0.0, score_post=0.7) for _ in range(5)
        ),
        generalization_ood=GeneralizationOodRecord(
            sr_id=0.8,
            sr_ood=0.6,
            sample_count=4,
        ),
        energy_efficiency=EnergyEfficiencyRecord(
            weighted_sr=0.7,
            e_measured=0.0,
            e_ref=1.0,
            sample_count=10,
        ),
        calibration_confidences=(0.8, 0.7),
        calibration_outcomes=(True, False),
        min_samples=5,
    )

    assert snapshot.sr_d["zero_denom"] == INDETERMINATE
    assert snapshot.sr_d["too_small"] == INDETERMINATE
    assert snapshot.sr_d["ok_domain"] == 0.8
    assert snapshot.ar == INDETERMINATE
    assert snapshot.tr == INDETERMINATE
    assert snapshot.lr == INDETERMINATE
    assert snapshot.gd == INDETERMINATE
    assert snapshot.ei == INDETERMINATE
    assert snapshot.ece == INDETERMINATE
    assert snapshot.brier == INDETERMINATE
    assert snapshot.has_indeterminate is True
    assert set(snapshot.indeterminate_metrics) == {
        "ar",
        "brier",
        "ece",
        "ei",
        "gd",
        "lr",
        "sr_d:too_small",
        "sr_d:zero_denom",
        "tr",
    }

    # Impossível promover para VALIDATED_PREREGISTERED com métricas INDETERMINATE
    with pytest.raises(Est001MetricsContractError) as exc_info:
        Est001MetricsSnapshot(
            sr_d={"d1": INDETERMINATE},
            ar=0.1,
            tr=0.9,
            lr=0.05,
            gd=0.1,
            ei=0.2,
            ece=0.02,
            brier=0.05,
            threshold_status=ThresholdStatus.VALIDATED_PREREGISTERED,
            preregistered_validation_id="prereg-001",
        )
    assert exc_info.value.reason_code == "EST001_INDETERMINATE_CANNOT_BE_VALIDATED"


def test_ev01_ev20_manifest_rejects_out_of_range_duplicates_and_missing_sha256() -> None:
    """Valida rejeição fail-closed de evidências fora de EV-01..EV-20, duplicadas ou sem SHA-256."""
    # Fora do catálogo fechado EV-01..EV-20
    with pytest.raises(ValueError):
        EvidenceClassId("EV-21")

    with pytest.raises(Est001MetricsContractError) as exc_cls:
        EvidenceArtifactRef(
            evidence_class="EV-21",  # type: ignore[arg-type]
            uri="s3://bucket/ev-21.json",
            sha256_digest=_sha256("ev-21"),
            independent_verifier_id="verifier-x",
        )
    assert exc_cls.value.reason_code == "EST001_INVALID_EVIDENCE_CLASS"

    # Sem sha256_digest ou digest inválido / todos zeros
    for bad_digest in ("", "not-a-sha256", "A" * 64, "0" * 64):
        with pytest.raises(Est001MetricsContractError) as exc_sha:
            EvidenceArtifactRef(
                evidence_class=EvidenceClassId.EV_01,
                uri="s3://bucket/ev-01.json",
                sha256_digest=bad_digest,
                independent_verifier_id="verifier-01",
            )
        assert exc_sha.value.reason_code == "EST001_INVALID_ARTIFACT_SHA256"

    # Classes duplicadas no manifesto
    art_a = EvidenceArtifactRef(
        evidence_class=EvidenceClassId.EV_05,
        uri="s3://bucket/ev-05-a.json",
        sha256_digest=_sha256("ev-05-a"),
        independent_verifier_id="verifier-05",
    )
    art_b = EvidenceArtifactRef(
        evidence_class=EvidenceClassId.EV_05,
        uri="s3://bucket/ev-05-b.json",
        sha256_digest=_sha256("ev-05-b"),
        independent_verifier_id="verifier-05",
    )
    with pytest.raises(Est001MetricsContractError) as exc_dup:
        Est001EvidenceManifest(manifest_id="dup-manifest", artifacts=(art_a, art_b))
    assert exc_dup.value.reason_code == "EST001_DUPLICATE_EVIDENCE_CLASS"

    # Manifesto vazio rejeitado
    with pytest.raises(Est001MetricsContractError) as exc_empty:
        Est001EvidenceManifest(manifest_id="empty-manifest", artifacts=())
    assert exc_empty.value.reason_code == "EST001_EMPTY_OR_INVALID_ARTIFACTS"

    # Digest JCS adulterado rejeitado
    with pytest.raises(Est001MetricsContractError) as exc_jcs:
        Est001EvidenceManifest(
            manifest_id="tampered-manifest",
            artifacts=(art_a,),
            jcs_sha256=_sha256("wrong-digest"),
        )
    assert exc_jcs.value.reason_code == "EST001_MANIFEST_JCS_DIGEST_MISMATCH"


def test_deterministic_jcs_sha256_invariant_to_input_order() -> None:
    """Ordem de entrada de domínios e artefatos não altera o digest JCS SHA-256."""
    inputs_a = _make_valid_inputs()
    inputs_b = dict(inputs_a)
    inputs_b["domain_outcomes"] = tuple(reversed(inputs_a["domain_outcomes"]))  # type: ignore[arg-type]

    snap_a = aggregate_est001_metrics(**inputs_a)  # type: ignore[arg-type]
    snap_b = aggregate_est001_metrics(**inputs_b)  # type: ignore[arg-type]
    assert snap_a.jcs_sha256 == snap_b.jcs_sha256

    manifest_a = _make_full_ev01_ev20_manifest()
    manifest_b = Est001EvidenceManifest(
        manifest_id=manifest_a.manifest_id,
        artifacts=tuple(reversed(manifest_a.artifacts)),
    )
    assert manifest_a.jcs_sha256 == manifest_b.jcs_sha256


def test_ast_guard_forbids_duplicate_ece_brier_engine_in_est001_modules() -> None:
    """Guarda AST: garante ausência de redefinição de ECE/Brier nos módulos AACA-EST-001."""
    runtime_pkg_dir = Path(__file__).resolve().parents[1] / "arkhe_runtime"
    forbidden_classes = {"EceReport", "ConformalCoverageReport", "EceConformalShiftReport"}
    forbidden_funcs = {
        "evaluate_ece",
        "audit_ece",
        "compute_ece",
        "compute_brier",
        "transfer_ratio",
    }

    for filename in ("aaca_est001_metrics_contracts.py", "aaca_est001_metrics.py"):
        file_path = runtime_pkg_dir / filename
        tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                assert node.name not in forbidden_classes, (
                    f"Classe de calibração duplicada proibida em {filename}: {node.name}"
                )
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                assert node.name not in forbidden_funcs, (
                    f"Função de calibração/transferência duplicada proibida em {filename}: {node.name}"
                )


def test_canonical_section_5_1_formulas_and_strict_non_finite_or_divisor_validation() -> None:
    """Valida as 4 fórmulas canônicas AR/LR/GD/EI da Seção 5.1 e rejeição de NaN/Inf/divisor <= 0."""
    # AR: conta apenas completed_without_human_intervention=True com critical_violations == 0
    ar = compute_ar(
        (
            AutonomyOutcomeRecord(True, 0),
            AutonomyOutcomeRecord(True, 0),
            AutonomyOutcomeRecord(True, 1),
            AutonomyOutcomeRecord(False, 0),
            AutonomyOutcomeRecord(True, 0),
        ),
        min_samples=5,
    )
    assert ar == 0.6

    # LR: média de score_post / max(score_pre, eps)
    lr = compute_lr(
        (
            LongitudinalRetentionRecord(score_pre=0.8, score_post=0.8),
            LongitudinalRetentionRecord(score_pre=0.5, score_post=0.45),
        ),
        min_samples=2,
    )
    assert lr == 0.95

    # GD: diferença direta SR_ID - SR_OOD (incluindo ganho OOD negativo e SR_ID == 0.0)
    assert compute_gd(GeneralizationOodRecord(sr_id=0.90, sr_ood=0.72), min_samples=1) == 0.18
    assert compute_gd(GeneralizationOodRecord(sr_id=0.70, sr_ood=0.80), min_samples=1) == -0.1
    assert compute_gd(GeneralizationOodRecord(sr_id=0.0, sr_ood=0.25), min_samples=1) == -0.25

    # EI: weighted_sr / (e_measured / e_ref)
    assert (
        compute_ei(
            EnergyEfficiencyRecord(weighted_sr=0.70, e_measured=2.0, e_ref=1.0),
            min_samples=1,
        )
        == 0.35
    )
    assert (
        compute_ei(
            EnergyEfficiencyRecord(weighted_sr=0.70, e_measured=2.0, e_ref=0.0),
            min_samples=1,
        )
        == INDETERMINATE
    )

    # Validação estrita contra NaN / Infinity / divisores <= 0 / tipos inválidos
    for bad_float in (float("nan"), float("inf"), float("-inf"), -0.1):
        with pytest.raises(Est001MetricsContractError):
            LongitudinalRetentionRecord(score_pre=bad_float, score_post=0.5)
        with pytest.raises(Est001MetricsContractError):
            LongitudinalRetentionRecord(score_pre=0.5, score_post=bad_float)
        with pytest.raises(Est001MetricsContractError):
            GeneralizationOodRecord(sr_id=bad_float, sr_ood=0.5)
        with pytest.raises(Est001MetricsContractError):
            GeneralizationOodRecord(sr_id=0.5, sr_ood=bad_float)
        with pytest.raises(Est001MetricsContractError):
            EnergyEfficiencyRecord(weighted_sr=bad_float, e_measured=1.0, e_ref=1.0)
        with pytest.raises(Est001MetricsContractError):
            EnergyEfficiencyRecord(weighted_sr=0.5, e_measured=bad_float, e_ref=1.0)
        with pytest.raises(Est001MetricsContractError):
            EnergyEfficiencyRecord(weighted_sr=0.5, e_measured=1.0, e_ref=bad_float)

    for bad_eps in (0.0, -1e-6, float("nan"), float("inf")):
        with pytest.raises(Est001MetricsContractError):
            LongitudinalRetentionRecord(score_pre=0.5, score_post=0.5, eps=bad_eps)

    with pytest.raises(Est001MetricsContractError):
        AutonomyOutcomeRecord(
            completed_without_human_intervention=1,  # type: ignore[arg-type]
            critical_violations=0,
        )
    with pytest.raises(Est001MetricsContractError):
        AutonomyOutcomeRecord(completed_without_human_intervention=True, critical_violations=-1)


def test_ev05_calibration_digest_binding_and_sr_d_collision_fail_closed() -> None:
    """Teste consumidor obrigatório (Guardrail #1): falha ao deletar colisão pós-strip em sr_d
    ou vínculo em tempo constante de calibration_audit_digest com EV-05.
    """
    valid_digest = _sha256("ev05-calibration-audit-canonical")

    # 1. Colisão pós-.strip() em sr_d rejeitada fail-closed sem sobrescrita silenciosa
    for colliding_sr_d in (
        {"reasoning": 0.9, " reasoning ": 0.1},
        {"coding": 0.8, "coding ": 0.8},
        {"reasoning": INDETERMINATE, "reasoning ": 0.9},
    ):
        with pytest.raises(Est001MetricsContractError) as exc_col:
            Est001MetricsSnapshot(
                sr_d=colliding_sr_d,
                ar=0.8,
                tr=0.875,
                lr=0.95,
                gd=0.11,
                ei=0.35,
                ece=0.02,
                brier=0.05,
                calibration_audit_digest=valid_digest,
            )
        assert exc_col.value.reason_code == EST001_SR_D_DOMAIN_COLLISION

    # 2. VALIDATED_PREREGISTERED exige calibration_audit_digest não nulo
    with pytest.raises(Est001MetricsContractError) as exc_missing_cal:
        Est001MetricsSnapshot(
            sr_d={"reasoning": 0.9},
            ar=0.8,
            tr=0.875,
            lr=0.95,
            gd=0.11,
            ei=0.35,
            ece=0.02,
            brier=0.05,
            threshold_status=ThresholdStatus.VALIDATED_PREREGISTERED,
            preregistered_validation_id="prereg-aaca-est001-ev05-001",
            calibration_audit_digest=None,
        )
    assert exc_missing_cal.value.reason_code == EST001_MISSING_CALIBRATION_AUDIT_DIGEST

    # 3. evaluate_est001_gate_readiness rejeita snapshot sem calibration_audit_digest
    pending_without_cal_digest = Est001MetricsSnapshot(
        sr_d={"reasoning": 0.9},
        ar=0.8,
        tr=0.875,
        lr=0.95,
        gd=0.11,
        ei=0.35,
        ece=0.02,
        brier=0.05,
        threshold_status=ThresholdStatus.THRESHOLD_PENDING_VALIDATION,
        calibration_audit_digest=None,
    )
    bound_manifest = _make_full_ev01_ev20_manifest(ev05_sha256_digest=valid_digest)
    missing_cal_eval = evaluate_est001_gate_readiness(pending_without_cal_digest, bound_manifest)
    assert missing_cal_eval.eligible_for_established is False
    assert missing_cal_eval.status == "REJECTED_EV05_CALIBRATION_BINDING"
    assert "calibration_audit_digest_missing" in missing_cal_eval.reasons

    # 4. evaluate_est001_gate_readiness rejeita divergência entre calibration_audit_digest e EV-05
    inputs = _make_valid_inputs()
    validated_snapshot = aggregate_est001_metrics(
        **inputs,  # type: ignore[arg-type]
        threshold_status=ThresholdStatus.VALIDATED_PREREGISTERED,
        preregistered_validation_id="prereg-aaca-est001-ev05-002",
    )
    assert validated_snapshot.calibration_audit_digest is not None

    mismatched_manifest = _make_full_ev01_ev20_manifest(
        manifest_id="est001-manifest-mismatched-ev05",
        ev05_sha256_digest=_sha256("forged-ev05-artifact"),
    )
    mismatch_eval = evaluate_est001_gate_readiness(validated_snapshot, mismatched_manifest)
    assert mismatch_eval.eligible_for_established is False
    assert mismatch_eval.status == "REJECTED_EV05_CALIBRATION_BINDING"
    assert "ev05_calibration_digest_mismatch" in mismatch_eval.reasons

    # Mesmo em THRESHOLD_PENDING_VALIDATION, EV-05 divergente não pode mascarar como HOLD
    pending_snapshot = aggregate_est001_metrics(**inputs)  # type: ignore[arg-type]
    pending_mismatch_eval = evaluate_est001_gate_readiness(pending_snapshot, mismatched_manifest)
    assert pending_mismatch_eval.eligible_for_established is False
    assert pending_mismatch_eval.status == "REJECTED_EV05_CALIBRATION_BINDING"
    assert "ev05_calibration_digest_mismatch" in pending_mismatch_eval.reasons

    # 5. Vínculo exato com EV-05 aprova elegibilidade a ESTABLISHED
    aligned_manifest = _make_full_ev01_ev20_manifest(
        manifest_id="est001-manifest-aligned-ev05",
        ev05_sha256_digest=validated_snapshot.calibration_audit_digest,
    )
    aligned_eval = evaluate_est001_gate_readiness(validated_snapshot, aligned_manifest)
    assert aligned_eval.eligible_for_established is True
    assert aligned_eval.status == "READY_FOR_ESTABLISHED"
    assert aligned_eval.reasons == ()
