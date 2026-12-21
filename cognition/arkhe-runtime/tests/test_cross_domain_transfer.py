"""Suíte executável de transferência cross-domain (`[Patchwork D1]`).

Valida transferência via lições procedurais (`INV`) e de domínio (`DOM`) por
contraste pareado sem edição manual de prompt por tarefa-alvo, rejeitando
fail-closed lições/ensaios `confounded` ou auto-reportados e mantendo
`global_agi_validated = False` até verificação externa independente.
"""

from __future__ import annotations

import pytest
from arkhe_runtime.transfer_contract import (
    TRANSFER_CONTRACT_VERSION,
    CrossDomainTaskCase,
    CrossDomainTransferContract,
    ExternalTransferAttestation,
    PairedContrastTransferEvaluator,
    PairedContrastTrial,
    TransferContractError,
    TransferContractSpec,
    TransferGateStatus,
    TransferGateVerdict,
    TransferLesson,
    TransferLessonAttribution,
    TransferLessonType,
    canonical_prompt_digest,
    run_paired_contrast_suite,
)

BASE_PROMPT = (
    "Resolva a tarefa-alvo aplicando apenas as lições verificadas disponíveis "
    "no contexto, sem reescrever instruções específicas por domínio."
)


def _canonical_lessons() -> tuple[TransferLesson, TransferLesson]:
    inv_lesson = TransferLesson(
        lesson_id="inv-decompose-and-verify-01",
        lesson_type=TransferLessonType.INV,
        source_domain="symbolic_planning",
        summary="Decompor pré-condições em subetapas verificáveis antes de atuar.",
        evidence_source="paired_contrast_eval",
        self_reported=False,
        confounded=False,
        attribution=TransferLessonAttribution.HELPED,
    )
    dom_lesson = TransferLesson(
        lesson_id="dom-graph-recovery-01",
        lesson_type=TransferLessonType.DOM,
        source_domain="graph_diagnostics",
        summary="Priorizar restauração de nós de articulação antes de reequilibrar fluxos.",
        evidence_source="paired_contrast_eval",
        self_reported=False,
        confounded=False,
        attribution=TransferLessonAttribution.HELPED,
    )
    return inv_lesson, dom_lesson


def _canonical_tasks() -> tuple[CrossDomainTaskCase, ...]:
    tasks: list[CrossDomainTaskCase] = []
    # 5 seeds em domínios-alvo distintos do domínio-fonte para INV (transferência procedural cross-domain)
    inv_targets = (
        ("logistics_routing", "route-opt-01", 11),
        ("resource_allocation", "alloc-budget-02", 17),
        ("incident_triage", "triage-queue-03", 23),
        ("schedule_synthesis", "sched-grid-04", 29),
        ("supply_rebalance", "supply-chain-05", 31),
    )
    for target_domain, task_id, seed in inv_targets:
        tasks.append(
            CrossDomainTaskCase(
                task_id=task_id,
                source_domain="symbolic_planning",
                target_domain=target_domain,
                lesson_type=TransferLessonType.INV,
                seed=seed,
            )
        )

    # 5 seeds em tarefas-alvo de domínio para DOM
    dom_targets = (
        ("graph_recovery", "graph-cut-01", 41),
        ("graph_recovery", "graph-cut-02", 43),
        ("graph_recovery", "graph-cut-03", 47),
        ("graph_recovery", "graph-cut-04", 53),
        ("graph_recovery", "graph-cut-05", 59),
    )
    for target_domain, task_id, seed in dom_targets:
        tasks.append(
            CrossDomainTaskCase(
                task_id=task_id,
                source_domain="graph_diagnostics",
                target_domain=target_domain,
                lesson_type=TransferLessonType.DOM,
                seed=seed,
            )
        )
    return tuple(tasks)


def _deterministic_transfer_policy(
    task: CrossDomainTaskCase,
    active_lessons: tuple[TransferLesson, ...],
    base_prompt: str,
) -> tuple[float, str]:
    """Política determinística que preserva exatamente o `base_prompt` em todas as tarefas."""
    baseline = 0.52 + ((task.seed % 7) * 0.01)
    if not active_lessons:
        return baseline, base_prompt

    has_inv = any(lesson.lesson_type is TransferLessonType.INV for lesson in active_lessons)
    has_dom = any(lesson.lesson_type is TransferLessonType.DOM for lesson in active_lessons)

    bonus = 0.0
    if task.lesson_type is TransferLessonType.INV and has_inv:
        bonus = 0.18
    elif task.lesson_type is TransferLessonType.DOM and has_dom:
        bonus = 0.16

    return min(0.99, baseline + bonus), base_prompt


def test_inv_dom_paired_contrast_transfers_without_prompt_reengineering() -> None:
    """Teste consumidor `[Patchwork D1]`: transferência `INV`/`DOM` por contraste pareado sem editar prompt."""
    evaluator = PairedContrastTransferEvaluator(
        TransferContractSpec(
            min_paired_seeds=5,
            min_inv_paired_gain=0.05,
            min_dom_paired_gain=0.05,
            max_paired_p_value=0.05,
            require_both_inv_and_dom=True,
            require_cross_domain_targets=True,
        )
    )
    assert isinstance(evaluator, CrossDomainTransferContract)

    lessons = _canonical_lessons()
    tasks = _canonical_tasks()
    trials, verdict = run_paired_contrast_suite(
        base_prompt=BASE_PROMPT,
        lessons=lessons,
        tasks=tasks,
        policy_fn=_deterministic_transfer_policy,
        evaluator=evaluator,
    )

    assert len(trials) == 10
    assert all(trial.prompt_preserved for trial in trials)
    assert verdict.contract_version == TRANSFER_CONTRACT_VERSION
    assert verdict.status is TransferGateStatus.APPROVED_SCOPED
    assert verdict.passed is True
    assert verdict.accepted_lesson_ids == (
        "inv-decompose-and-verify-01",
        "dom-graph-recovery-01",
    )
    assert verdict.rejected_lesson_ids == ()
    assert verdict.rejection_reasons == ()
    assert verdict.inv_mean_delta >= 0.15
    assert verdict.dom_mean_delta >= 0.15
    assert verdict.overall_mean_delta >= 0.15
    assert verdict.paired_p_value <= 0.01
    assert verdict.prompt_reengineering_detected is False
    assert verdict.confounded_detected is False
    assert verdict.self_reported_detected is False
    # Invariante obrigatório: nunca declara validação global de AGI sem verificação externa.
    assert verdict.global_agi_validated is False
    assert verdict.external_attestation is None
    assert len(verdict.verdict_digest) == 64


def test_confounded_lessons_and_trials_rejected_fail_closed() -> None:
    """Lições ou ensaios `confounded` são rejeitados fail-closed e mantêm `global_agi_validated = False`."""
    evaluator = PairedContrastTransferEvaluator()
    inv_lesson, dom_lesson = _canonical_lessons()

    confounded_inv = TransferLesson(
        lesson_id="inv-confounded-01",
        lesson_type=TransferLessonType.INV,
        source_domain="symbolic_planning",
        summary="Lição misturada com mudança simultânea de orçamento de passos.",
        evidence_source="paired_contrast_eval",
        confounded=True,
        attribution=TransferLessonAttribution.CONFOUNDED,
    )

    _, verdict_lesson = run_paired_contrast_suite(
        base_prompt=BASE_PROMPT,
        lessons=(confounded_inv, dom_lesson),
        tasks=_canonical_tasks(),
        policy_fn=_deterministic_transfer_policy,
        evaluator=evaluator,
    )
    assert verdict_lesson.status is TransferGateStatus.REJECTED_FAIL_CLOSED
    assert verdict_lesson.passed is False
    assert verdict_lesson.confounded_detected is True
    assert "confounded_lesson_rejected" in verdict_lesson.rejection_reasons
    assert "inv-confounded-01" in verdict_lesson.rejected_lesson_ids
    assert verdict_lesson.global_agi_validated is False

    # Também rejeita quando a lição parece limpa mas o ensaio pareado é marcado como confounded.
    base_digest = canonical_prompt_digest(BASE_PROMPT)
    clean_trials, _ = run_paired_contrast_suite(
        base_prompt=BASE_PROMPT,
        lessons=(inv_lesson, dom_lesson),
        tasks=_canonical_tasks(),
        policy_fn=_deterministic_transfer_policy,
        evaluator=evaluator,
    )
    tainted_trial = PairedContrastTrial(
        trial_id=clean_trials[0].trial_id,
        seed=clean_trials[0].seed,
        source_domain=clean_trials[0].source_domain,
        target_domain=clean_trials[0].target_domain,
        target_task_id=clean_trials[0].target_task_id,
        lesson_type=clean_trials[0].lesson_type,
        baseline_score=clean_trials[0].baseline_score,
        transferred_score=clean_trials[0].transferred_score,
        baseline_prompt_digest=base_digest,
        target_prompt_digest=base_digest,
        confounded=True,
    )
    verdict_trial = evaluator.evaluate_transfer(
        lessons=(inv_lesson, dom_lesson),
        trials=(tainted_trial, *clean_trials[1:]),
        base_prompt_digest=base_digest,
    )
    assert verdict_trial.status is TransferGateStatus.REJECTED_FAIL_CLOSED
    assert verdict_trial.passed is False
    assert verdict_trial.confounded_detected is True
    assert "confounded_trial_rejected" in verdict_trial.rejection_reasons
    assert verdict_trial.global_agi_validated is False


def test_self_reported_lessons_and_trials_rejected_fail_closed() -> None:
    """Lições ou ensaios auto-reportados são bloqueados fail-closed sem promover transferência."""
    evaluator = PairedContrastTransferEvaluator()
    inv_lesson, dom_lesson = _canonical_lessons()

    self_reported_dom = TransferLesson(
        lesson_id="dom-self-reported-01",
        lesson_type=TransferLessonType.DOM,
        source_domain="graph_diagnostics",
        summary="Agente declarou subjetivamente que aprendeu a recuperar grafos.",
        evidence_source="model_self_report",
        self_reported=True,
        attribution=TransferLessonAttribution.HELPED,
    )

    _, verdict = run_paired_contrast_suite(
        base_prompt=BASE_PROMPT,
        lessons=(inv_lesson, self_reported_dom),
        tasks=_canonical_tasks(),
        policy_fn=_deterministic_transfer_policy,
        evaluator=evaluator,
    )
    assert verdict.status is TransferGateStatus.REJECTED_FAIL_CLOSED
    assert verdict.passed is False
    assert verdict.self_reported_detected is True
    assert "self_reported_lesson_rejected" in verdict.rejection_reasons
    assert "dom-self-reported-01" in verdict.rejected_lesson_ids
    assert verdict.global_agi_validated is False

    # Mesmo com self_reported=False, proveniência não autorizada ("self_reported") falha fechado.
    spoofed_source_lesson = TransferLesson(
        lesson_id="dom-spoofed-source-02",
        lesson_type=TransferLessonType.DOM,
        source_domain="graph_diagnostics",
        summary="Fonte marcada como self_reported com flag falsa.",
        evidence_source="self_reported",
        self_reported=False,
        attribution=TransferLessonAttribution.HELPED,
    )
    _, verdict_spoofed = run_paired_contrast_suite(
        base_prompt=BASE_PROMPT,
        lessons=(inv_lesson, spoofed_source_lesson),
        tasks=_canonical_tasks(),
        policy_fn=_deterministic_transfer_policy,
        evaluator=evaluator,
    )
    assert verdict_spoofed.status is TransferGateStatus.REJECTED_FAIL_CLOSED
    assert verdict_spoofed.passed is False
    assert verdict_spoofed.self_reported_detected is True
    assert verdict_spoofed.global_agi_validated is False

    # Ensaio individual com evidence_source de auto-relato também é bloqueado.
    _, verdict_trial_source = run_paired_contrast_suite(
        base_prompt=BASE_PROMPT,
        lessons=(inv_lesson, dom_lesson),
        tasks=_canonical_tasks(),
        policy_fn=_deterministic_transfer_policy,
        evaluator=evaluator,
        evidence_source="agent_self_report",
    )
    assert verdict_trial_source.status is TransferGateStatus.REJECTED_FAIL_CLOSED
    assert verdict_trial_source.passed is False
    assert verdict_trial_source.self_reported_detected is True
    assert "self_reported_trial_rejected" in verdict_trial_source.rejection_reasons
    assert verdict_trial_source.global_agi_validated is False


def test_manual_prompt_reengineering_rejected_fail_closed() -> None:
    """Edição manual de prompt por tarefa-alvo ou metadado de override falha fechado."""
    evaluator = PairedContrastTransferEvaluator()
    lessons = _canonical_lessons()
    tasks = _canonical_tasks()

    def _reengineered_policy(
        task: CrossDomainTaskCase,
        active_lessons: tuple[TransferLesson, ...],
        base_prompt: str,
    ) -> tuple[float, str]:
        score, prompt_used = _deterministic_transfer_policy(task, active_lessons, base_prompt)
        if active_lessons and task.target_domain == "logistics_routing":
            return score, f"{prompt_used} Dica manual exclusiva para {task.target_domain}."
        return score, prompt_used

    _, verdict_prompt_drift = run_paired_contrast_suite(
        base_prompt=BASE_PROMPT,
        lessons=lessons,
        tasks=tasks,
        policy_fn=_reengineered_policy,
        evaluator=evaluator,
    )
    assert verdict_prompt_drift.status is TransferGateStatus.REJECTED_FAIL_CLOSED
    assert verdict_prompt_drift.passed is False
    assert verdict_prompt_drift.prompt_reengineering_detected is True
    assert "manual_prompt_reengineering_detected" in verdict_prompt_drift.rejection_reasons
    assert verdict_prompt_drift.global_agi_validated is False

    # Metadado proibido de override de prompt também dispara bloqueio fail-closed.
    tainted_tasks = (
        CrossDomainTaskCase(
            task_id=tasks[0].task_id,
            source_domain=tasks[0].source_domain,
            target_domain=tasks[0].target_domain,
            lesson_type=tasks[0].lesson_type,
            seed=tasks[0].seed,
            prompt_metadata={"nested": {"target_prompt_override": "hint-manual"}},
        ),
        *tasks[1:],
    )
    _, verdict_override_meta = run_paired_contrast_suite(
        base_prompt=BASE_PROMPT,
        lessons=lessons,
        tasks=tainted_tasks,
        policy_fn=_deterministic_transfer_policy,
        evaluator=evaluator,
    )
    assert verdict_override_meta.status is TransferGateStatus.REJECTED_FAIL_CLOSED
    assert verdict_override_meta.passed is False
    assert verdict_override_meta.prompt_reengineering_detected is True
    assert verdict_override_meta.global_agi_validated is False


def test_global_agi_validated_cannot_be_forged_without_external_attestation() -> None:
    """Trava mecânica: `TransferGateVerdict` impede `global_agi_validated=True` sem atestação externa."""
    with pytest.raises(TransferContractError) as exc_no_attest:
        TransferGateVerdict(
            status=TransferGateStatus.APPROVED_SCOPED,
            passed=True,
            accepted_lesson_ids=("inv-01", "dom-01"),
            rejected_lesson_ids=(),
            rejection_reasons=(),
            inv_mean_delta=0.18,
            dom_mean_delta=0.16,
            overall_mean_delta=0.17,
            paired_p_value=0.001,
            evaluated_trial_count=10,
            prompt_reengineering_detected=False,
            confounded_detected=False,
            self_reported_detected=False,
            global_agi_validated=True,
            external_attestation=None,
        )
    assert exc_no_attest.value.reason == "global_agi_validated_requires_external_verification"

    # Atestação externa sem quórum ou com digest divergente também é rejeitada.
    weak_attestation = ExternalTransferAttestation(
        attestation_id="ext-001",
        auditor_org="independent-audit-lab",
        signature_hex="a" * 64,
        verdict_digest="0" * 64,
        verified_by_external_quorum=False,
    )
    with pytest.raises(TransferContractError) as exc_weak:
        TransferGateVerdict(
            status=TransferGateStatus.APPROVED_SCOPED,
            passed=True,
            accepted_lesson_ids=("inv-01", "dom-01"),
            rejected_lesson_ids=(),
            rejection_reasons=(),
            inv_mean_delta=0.18,
            dom_mean_delta=0.16,
            overall_mean_delta=0.17,
            paired_p_value=0.001,
            evaluated_trial_count=10,
            prompt_reengineering_detected=False,
            confounded_detected=False,
            self_reported_detected=False,
            global_agi_validated=True,
            external_attestation=weak_attestation,
        )
    assert exc_weak.value.reason == "global_agi_validated_requires_external_verification"

    # Tentativa de forjar veredito aprovado com flag confounded=True falha no construtor.
    with pytest.raises(TransferContractError) as exc_forged:
        TransferGateVerdict(
            status=TransferGateStatus.APPROVED_SCOPED,
            passed=True,
            accepted_lesson_ids=("inv-01",),
            rejected_lesson_ids=(),
            rejection_reasons=(),
            inv_mean_delta=0.18,
            dom_mean_delta=0.16,
            overall_mean_delta=0.17,
            paired_p_value=0.001,
            evaluated_trial_count=10,
            prompt_reengineering_detected=False,
            confounded_detected=True,
            self_reported_detected=False,
            global_agi_validated=False,
        )
    assert exc_forged.value.reason == "fail_closed_verdict_inconsistency"


def test_insufficient_gain_seeds_or_same_domain_inv_fails_closed() -> None:
    """Sem ganho pareado, sem cobertura INV/DOM ou com INV no mesmo domínio, o portão falha fechado."""
    evaluator = PairedContrastTransferEvaluator()
    lessons = _canonical_lessons()
    tasks = _canonical_tasks()

    # 1. Política sem ganho pareado líquido -> rejeitada fail-closed.
    def _no_gain_policy(
        task: CrossDomainTaskCase,
        active_lessons: tuple[TransferLesson, ...],
        base_prompt: str,
    ) -> tuple[float, str]:
        del active_lessons
        return 0.55 + ((task.seed % 5) * 0.01), base_prompt

    _, verdict_no_gain = run_paired_contrast_suite(
        base_prompt=BASE_PROMPT,
        lessons=lessons,
        tasks=tasks,
        policy_fn=_no_gain_policy,
        evaluator=evaluator,
    )
    assert verdict_no_gain.status is TransferGateStatus.REJECTED_FAIL_CLOSED
    assert verdict_no_gain.passed is False
    assert "insufficient_inv_paired_gain" in verdict_no_gain.rejection_reasons
    assert "insufficient_dom_paired_gain" in verdict_no_gain.rejection_reasons
    assert verdict_no_gain.global_agi_validated is False

    # 2. Lição INV avaliada no mesmo domínio-fonte viola transferência cross-domain.
    same_domain_inv_tasks = (
        CrossDomainTaskCase(
            task_id="same-domain-01",
            source_domain="symbolic_planning",
            target_domain="symbolic_planning",
            lesson_type=TransferLessonType.INV,
            seed=tasks[0].seed,
        ),
        *tasks[1:],
    )
    _, verdict_same_domain = run_paired_contrast_suite(
        base_prompt=BASE_PROMPT,
        lessons=lessons,
        tasks=same_domain_inv_tasks,
        policy_fn=_deterministic_transfer_policy,
        evaluator=evaluator,
    )
    assert verdict_same_domain.status is TransferGateStatus.REJECTED_FAIL_CLOSED
    assert verdict_same_domain.passed is False
    assert "inv_requires_cross_domain_target" in verdict_same_domain.rejection_reasons
    assert verdict_same_domain.global_agi_validated is False
