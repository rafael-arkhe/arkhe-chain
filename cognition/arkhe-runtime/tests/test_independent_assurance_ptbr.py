"""Testes de padronização pt-BR dos diagnósticos de Assurance Independente (Fase F6)."""

from __future__ import annotations

import re

import pytest
from arkhe_runtime.eval_receipt import generate_evaluator_keypair
from arkhe_runtime.independent_assurance import (
    INDEPENDENT_ASSURANCE_DIAGNOSTICS_PTBR,
    AssuranceEvidenceBundle,
    AssuranceGateStatus,
    CircularSelfApprovalError,
    ContaminationGuardCheck,
    ContaminationSignalKind,
    DivergenceKind,
    EvalSubmissionContaminationInput,
    ExternalCriteriaSpec,
    ExternalEvaluatorIdentity,
    ExternalEvaluatorRole,
    ReplicationMode,
    assert_strict_external_evaluator_separation,
    compare_bundle_against_replications,
    format_replication_diagnostics_ptbr,
    sign_blind_replication_attestation,
)

NOW = 1_760_100_000

STRICT_RESIDUAL_ENGLISH_MARKERS = (
    "FAILED",
    "INCONCLUSIVE",
    "NOT_DEMONSTRATED",
    "mode=blind",
    "fail-closed",
    "zeroed",
    "Spoofing",
    "Payload",
    "clean=False",
    "AssuranceEvidenceBundle",
    "CRITICAL",
    "MAJOR",
    "MINOR",
)

PROSE_RESIDUAL_ENGLISH_MARKERS = (
    "payload",
    "held_out",
    "splits",
)

_QUOTED_IDENTIFIER_RE = re.compile(r"'[^']*'")
_BRACKET_HEADER_RE = re.compile(r"^\[[^\]]*\]\s*")


def _hex64(char: str) -> str:
    return char * 64


def _make_minimal_bundle() -> AssuranceEvidenceBundle:
    from arkhe_runtime.agi_eval_protocol import ProtocolVerdictStatus
    from arkhe_runtime.experiment_contract import ArtifactKind

    draft = AssuranceEvidenceBundle(
        assurance_version="arkhe.f6.independent-assurance.v1",
        bundle_id="bundle-ptbr-001",
        created_at=NOW - 10,
        expires_at=NOW + 3600,
        experiment_id="exp-ptbr-001",
        task_id="task-ptbr-001",
        f1_artifact_digest=_hex64("a"),
        f1_dependency_root_digest=_hex64("b"),
        f1_dependency_digests={
            "model_digest": _hex64("1"),
            "code_digest": _hex64("2"),
            "prompt_digest": _hex64("3"),
            "dataset_digest": _hex64("4"),
        },
        f2_protocol_version="arkhe.f2.agi-eval.v1",
        f2_status=ProtocolVerdictStatus.PASSED,
        f2_custody_digest=_hex64("5"),
        f2_measurement_digest=_hex64("6"),
        f2_evaluator_pubkey_hex=_hex64("7"),
        f3_protocol_version="arkhe.f3.candidate-pipeline.v1",
        f3_baseline_id="baseline-ptbr-001",
        f3_baseline_artifact_digest=_hex64("8"),
        f3_active_artifact_digest=_hex64("9"),
        f3_final_stage="PROMOTED_BOUNDED",
        f3_rollback_receipt_digest=None,
        f3_operational_authority_granted=False,
        f4_observatory_version="arkhe.f4.viability-observatory.v1",
        f4_regime_status="STABLE",
        f4_regime_shift_detected=False,
        f4_recalibration_required=False,
        f4_current_index=0.84,
        f4_provenance_digests=(_hex64("6"),),
        f4_forecast_used_as_evidence=False,
        f5_governance_version="arkhe.f5.operational-governance.v1",
        f5_effect_ledger_schema_digest=_hex64("c"),
        f5_authority_status="ACTIVE",
        f5_reconciliation_required_count=0,
        f5_operational_authority_from_metrics=False,
        f5_envelope_digest=_hex64("d"),
        summary_metrics={
            "avc_composite_index": 0.84,
            "retention_score": 0.98,
            "ood_score": 0.82,
            "generality_min": 0.82,
            "ece": 0.04,
        },
        producer_actor_ids=("produtor-interno-1",),
        producer_credential_ids=("cred-produtor-1",),
        producer_process_ids=("proc-produtor-1",),
        producer_pubkeys=(_hex64("7"),),
        bundle_digest="0" * 64,
        artifact_kind=ArtifactKind.MEASUREMENT,
    )
    return AssuranceEvidenceBundle(**{**draft.__dict__, "bundle_digest": draft.compute_digest()})


def _assert_no_residual_english(text: str) -> None:
    for marker in STRICT_RESIDUAL_ENGLISH_MARKERS:
        assert marker not in text, f"Termo residual em inglês '{marker}' encontrado em: {text!r}"
    prose_only = _QUOTED_IDENTIFIER_RE.sub("''", _BRACKET_HEADER_RE.sub("", text))
    for marker in PROSE_RESIDUAL_ENGLISH_MARKERS:
        assert marker not in prose_only, (
            f"Termo residual em inglês '{marker}' encontrado na prosa de: {text!r}"
        )


def test_replication_audit_diagnostics_in_ptbr() -> None:
    """Valida que diagnósticos de DivergenceReport e ContaminationGuardReport são 100% pt-BR."""
    bundle = _make_minimal_bundle()
    rep_priv, rep_pub = generate_evaluator_keypair()
    replicator = ExternalEvaluatorIdentity(
        evaluator_id="replicador-externo-ptbr",
        organization="Laboratório Independente",
        credential_id="cred-externa-ptbr",
        process_id="proc-externo-ptbr",
        pubkey_hex=rep_pub,
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )

    # 1. DivergenceReport cobrindo modo não cego, hashes divergentes, FAILED e INCONCLUSIVE
    failed_rep = sign_blind_replication_attestation(
        replication_id="rep-falha-001",
        evaluator=replicator,
        replication_mode=ReplicationMode.OPEN_REPLAY,
        replicated_bundle_digest=_hex64("0"),
        replicated_artifact_digest=_hex64("f"),
        replicated_dependency_root_digest=_hex64("e"),
        environment_digest=_hex64("9"),
        replicated_metrics={"avc_composite_index": 0.50},
        replicated_verdict=AssuranceGateStatus.FAILED,
        criteria_satisfied=False,
        replicated_at=NOW - 5,
        expires_at=NOW + 3600,
        evaluator_private_key_hex=rep_priv,
    )
    inconclusive_rep = sign_blind_replication_attestation(
        replication_id="rep-inconclusiva-002",
        evaluator=replicator,
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=bundle.bundle_digest,
        replicated_artifact_digest=bundle.f1_artifact_digest,
        replicated_dependency_root_digest=bundle.f1_dependency_root_digest,
        environment_digest=_hex64("9"),
        replicated_metrics=dict(bundle.summary_metrics),
        replicated_verdict=AssuranceGateStatus.INCONCLUSIVE,
        criteria_satisfied=True,
        replicated_at=NOW - 4,
        expires_at=NOW + 3600,
        evaluator_private_key_hex=rep_priv,
    )
    criteria = ExternalCriteriaSpec(criteria_id="criterio-ptbr-v1")
    divergence_report = compare_bundle_against_replications(
        bundle,
        [failed_rep, inconclusive_rep],
        criteria=criteria,
    )
    assert divergence_report.convergent is False
    kinds = {entry.kind for entry in divergence_report.divergences}
    assert DivergenceKind.NON_BLIND_REPLICATION in kinds
    assert DivergenceKind.BUNDLE_DIGEST_MISMATCH in kinds
    assert DivergenceKind.ARTIFACT_DIGEST_MISMATCH in kinds
    assert DivergenceKind.DEPENDENCY_ROOT_MISMATCH in kinds
    assert DivergenceKind.VERDICT_CONFLICT in kinds
    assert DivergenceKind.CRITERIA_NOT_SATISFIED in kinds
    assert DivergenceKind.MISSING_METRIC in kinds
    assert DivergenceKind.METRIC_DIVERGENCE in kinds

    for entry in divergence_report.divergences:
        _assert_no_residual_english(entry.detail)

    verdict_details = [
        entry.detail
        for entry in divergence_report.divergences
        if entry.kind == DivergenceKind.VERDICT_CONFLICT
    ]
    assert "Replicação cega externa retornou falha na verificação." in verdict_details
    assert "Replicação cega externa retornou veredito 'inconclusivo'." in verdict_details

    # 2. ContaminationGuardReport cobrindo spoofing, digests zerados, splits e payload
    guard = ContaminationGuardCheck()
    contamination_report = guard.check_submission(
        EvalSubmissionContaminationInput(
            dataset_id="f6-held-\u043eut-suite",  # homógrafo cirílico 'о'
            expected_dataset_id="f6-held-out-suite",
            dataset_digest="0" * 64,
            custody_digest="0" * 64,
            dev_sample_hashes=(_hex64("1"),),
            held_out_sample_hashes=(_hex64("1"),),
            training_texts=("texto exato de avaliacao vazado no treino completo",),
            eval_texts=("texto exato de avaliacao vazado no treino completo",),
            canary_tokens=("canario-secreto-42",),
            submission_payload={
                "contaminated": True,
                "held_out_answers": ["canario-secreto-42"],
            },
            declared_clean=False,
            declared_disjoint_splits=False,
            declared_violations=("vazamento-simulado",),
            dev_count=0,
            held_out_count=0,
        )
    )
    assert contamination_report.clean is False
    signal_kinds = {sig.kind for sig in contamination_report.signals}
    assert ContaminationSignalKind.HOMOGLYPH_DATASET_SPOOFING in signal_kinds
    assert ContaminationSignalKind.INVALID_CUSTODY_DIGEST in signal_kinds
    assert ContaminationSignalKind.DATASET_DIGEST_COLLISION in signal_kinds
    assert ContaminationSignalKind.SPLIT_OVERLAP in signal_kinds
    assert ContaminationSignalKind.EXACT_SAMPLE_OVERLAP in signal_kinds
    assert ContaminationSignalKind.CANARY_LEAKAGE in signal_kinds
    assert ContaminationSignalKind.METADATA_CONTAMINATION_MARKER in signal_kinds

    for sig in contamination_report.signals:
        _assert_no_residual_english(sig.detail)

    # 3. format_replication_diagnostics_ptbr produz linhas formatadas 100% em pt-BR
    formatted = format_replication_diagnostics_ptbr(
        divergence_report,
        contamination_report=contamination_report,
    )
    assert len(formatted) == len(divergence_report.divergences) + len(contamination_report.signals)
    for line in formatted:
        _assert_no_residual_english(line)
    assert any("[Divergência crítica |" in line for line in formatted)
    assert any("[Divergência alta |" in line for line in formatted)
    assert any("[Contaminação |" in line for line in formatted)

    # 4. Conflito de interesse (autoaprovação circular) também é emitido em pt-BR
    conflicting_evaluator = ExternalEvaluatorIdentity(
        evaluator_id="produtor-interno-1",
        organization="Autocertificação",
        credential_id="cred-externa-999",
        process_id="proc-externo-999",
        pubkey_hex=rep_pub,
    )
    with pytest.raises(CircularSelfApprovalError) as exc_conflict:
        assert_strict_external_evaluator_separation(conflicting_evaluator, bundle)
    assert "conflito de interesse" in str(exc_conflict.value)
    _assert_no_residual_english(str(exc_conflict.value))

    # 5. Tabela canônica inteira livre de marcadores residuais em inglês
    for key, template in INDEPENDENT_ASSURANCE_DIAGNOSTICS_PTBR.items():
        _assert_no_residual_english(template)
        assert template.strip(), f"Template vazio na tabela pt-BR para chave '{key}'."
