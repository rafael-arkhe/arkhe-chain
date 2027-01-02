"""Suíte executável de transferência cross-domain (`[Patchwork D1]`).

Valida transferência via lições procedurais (`INV`) e de domínio (`DOM`) por
contraste pareado sem edição manual de prompt por tarefa-alvo, rejeitando
fail-closed lições/ensaios `confounded` ou auto-reportados e mantendo
`global_agi_validated = False` até verificação externa independente.
"""

from __future__ import annotations

import pytest
from arkhe_runtime.eval_receipt import (
    EvaluatorKeyRegistry,
    canonical_json_bytes,
    generate_evaluator_keypair,
)
from arkhe_runtime.experiment_contract import ExperimentContractError, sha256_jcs_canonical
from arkhe_runtime.transfer_contract import (
    TRANSFER_ATTESTATION_SIGNATURE_DOMAIN,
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
    _canonical_json_sha256,
    canonical_prompt_digest,
    run_paired_contrast_suite,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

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


def _sign_transfer_attestation(
    *,
    attestation_id: str,
    auditor_org: str,
    verdict_digest: str,
    private_key_hex: str,
    pubkey_hex: str,
    domain: bytes = TRANSFER_ATTESTATION_SIGNATURE_DOMAIN,
) -> ExternalTransferAttestation:
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
    payload = {
        "attestation_id": attestation_id,
        "auditor_org": auditor_org,
        "verdict_digest": verdict_digest,
    }
    signature_hex = priv.sign(domain + canonical_json_bytes(payload)).hex()
    return ExternalTransferAttestation(
        attestation_id=attestation_id,
        auditor_org=auditor_org,
        auditor_pubkey_hex=pubkey_hex,
        signature_hex=signature_hex,
        verdict_digest=verdict_digest,
        verified_by_external_quorum=True,
    )


def test_global_agi_validated_cannot_be_forged_without_external_attestation() -> None:
    """Trava mecânica: `TransferGateVerdict` exige Ed25519 válido em `EvaluatorKeyRegistry`."""
    base_kwargs = {
        "status": TransferGateStatus.APPROVED_SCOPED,
        "passed": True,
        "accepted_lesson_ids": ("inv-01", "dom-01"),
        "rejected_lesson_ids": (),
        "rejection_reasons": (),
        "inv_mean_delta": 0.18,
        "dom_mean_delta": 0.16,
        "overall_mean_delta": 0.17,
        "paired_p_value": 0.001,
        "evaluated_trial_count": 10,
        "prompt_reengineering_detected": False,
        "confounded_detected": False,
        "self_reported_detected": False,
    }
    approved_verdict = TransferGateVerdict(**base_kwargs, global_agi_validated=False)

    trusted_priv_hex, trusted_pub_hex = generate_evaluator_keypair()
    untrusted_priv_hex, untrusted_pub_hex = generate_evaluator_keypair()
    revoked_priv_hex, revoked_pub_hex = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(
        trusted_pubkeys=(trusted_pub_hex,),
        revoked_pubkeys=(revoked_pub_hex,),
    )

    with pytest.raises(TransferContractError) as exc_no_attest:
        TransferGateVerdict(
            **base_kwargs,
            global_agi_validated=True,
            external_attestation=None,
            external_key_registry=registry,
        )
    assert exc_no_attest.value.reason == "global_agi_validated_requires_external_verification"

    # Caso adversarial: hex arbitrário ("a"*64) + booleano auto-declarado True não forja validação.
    forged_hex_attestation = ExternalTransferAttestation(
        attestation_id="fake-1",
        auditor_org="fake-org",
        signature_hex="a" * 64,
        verdict_digest=approved_verdict.verdict_digest,
        auditor_pubkey_hex=trusted_pub_hex,
        verified_by_external_quorum=True,
    )
    assert forged_hex_attestation.is_valid_for(approved_verdict.verdict_digest) is False
    assert (
        forged_hex_attestation.verify_with_registry(approved_verdict.verdict_digest, registry)
        is False
    )
    with pytest.raises(TransferContractError) as exc_forged_no_reg:
        TransferGateVerdict(
            **base_kwargs,
            global_agi_validated=True,
            external_attestation=forged_hex_attestation,
        )
    assert exc_forged_no_reg.value.reason == "global_agi_validated_requires_external_verification"

    with pytest.raises(TransferContractError) as exc_forged_with_reg:
        TransferGateVerdict(
            **base_kwargs,
            global_agi_validated=True,
            external_attestation=forged_hex_attestation,
            external_key_registry=registry,
        )
    assert exc_forged_with_reg.value.reason == "global_agi_validated_requires_external_verification"

    # Hex arbitrário de 128 chars com chave confiável também é rejeitado.
    forged_128_attestation = ExternalTransferAttestation(
        attestation_id="fake-128",
        auditor_org="fake-org",
        auditor_pubkey_hex=trusted_pub_hex,
        signature_hex="a" * 128,
        verdict_digest=approved_verdict.verdict_digest,
        verified_by_external_quorum=True,
    )
    with pytest.raises(TransferContractError) as exc_forged_128:
        TransferGateVerdict(
            **base_kwargs,
            global_agi_validated=True,
            external_attestation=forged_128_attestation,
            external_key_registry=registry,
        )
    assert exc_forged_128.value.reason == "global_agi_validated_requires_external_verification"

    # Chave Ed25519 não registrada no EvaluatorKeyRegistry é rejeitada.
    untrusted_attestation = _sign_transfer_attestation(
        attestation_id="ext-untrusted-01",
        auditor_org="untrusted-lab",
        verdict_digest=approved_verdict.verdict_digest,
        private_key_hex=untrusted_priv_hex,
        pubkey_hex=untrusted_pub_hex,
    )
    with pytest.raises(TransferContractError) as exc_untrusted:
        TransferGateVerdict(
            **base_kwargs,
            global_agi_validated=True,
            external_attestation=untrusted_attestation,
            external_key_registry=registry,
        )
    assert exc_untrusted.value.reason == "global_agi_validated_requires_external_verification"

    # Chave Ed25519 revogada no EvaluatorKeyRegistry é rejeitada.
    revoked_attestation = _sign_transfer_attestation(
        attestation_id="ext-revoked-01",
        auditor_org="revoked-lab",
        verdict_digest=approved_verdict.verdict_digest,
        private_key_hex=revoked_priv_hex,
        pubkey_hex=revoked_pub_hex,
    )
    with pytest.raises(TransferContractError) as exc_revoked:
        TransferGateVerdict(
            **base_kwargs,
            global_agi_validated=True,
            external_attestation=revoked_attestation,
            external_key_registry=registry,
        )
    assert exc_revoked.value.reason == "global_agi_validated_requires_external_verification"

    # Assinatura Ed25519 válida sobre separador de domínio incorreto é rejeitada.
    wrong_domain_attestation = _sign_transfer_attestation(
        attestation_id="ext-wrong-domain-01",
        auditor_org="independent-audit-lab",
        verdict_digest=approved_verdict.verdict_digest,
        private_key_hex=trusted_priv_hex,
        pubkey_hex=trusted_pub_hex,
        domain=b"ARKHE:WRONG:DOMAIN:v1\x00",
    )
    with pytest.raises(TransferContractError) as exc_wrong_domain:
        TransferGateVerdict(
            **base_kwargs,
            global_agi_validated=True,
            external_attestation=wrong_domain_attestation,
            external_key_registry=registry,
        )
    assert exc_wrong_domain.value.reason == "global_agi_validated_requires_external_verification"

    # Caso positivo: assinatura Ed25519 válida verificada contra EvaluatorKeyRegistry confiável.
    valid_attestation = _sign_transfer_attestation(
        attestation_id="ext-valid-01",
        auditor_org="independent-audit-lab",
        verdict_digest=approved_verdict.verdict_digest,
        private_key_hex=trusted_priv_hex,
        pubkey_hex=trusted_pub_hex,
    )
    # Sem passar o key_registry, ainda falha fechado.
    assert valid_attestation.is_valid_for(approved_verdict.verdict_digest) is False
    with pytest.raises(TransferContractError) as exc_missing_reg:
        TransferGateVerdict(
            **base_kwargs,
            global_agi_validated=True,
            external_attestation=valid_attestation,
        )
    assert exc_missing_reg.value.reason == "global_agi_validated_requires_external_verification"

    # Assinatura adulterada (flip no último byte) é rejeitada.
    tampered_last = "0" if valid_attestation.signature_hex[-1] != "0" else "1"
    tampered_attestation = ExternalTransferAttestation(
        attestation_id=valid_attestation.attestation_id,
        auditor_org=valid_attestation.auditor_org,
        auditor_pubkey_hex=valid_attestation.auditor_pubkey_hex,
        signature_hex=valid_attestation.signature_hex[:-1] + tampered_last,
        verdict_digest=valid_attestation.verdict_digest,
        verified_by_external_quorum=True,
    )
    with pytest.raises(TransferContractError) as exc_tampered:
        TransferGateVerdict(
            **base_kwargs,
            global_agi_validated=True,
            external_attestation=tampered_attestation,
            external_key_registry=registry,
        )
    assert exc_tampered.value.reason == "global_agi_validated_requires_external_verification"

    # Com assinatura Ed25519 válida e chave confiável no EvaluatorKeyRegistry, promove corretamente.
    assert valid_attestation.verify_with_registry(approved_verdict.verdict_digest, registry) is True
    assert valid_attestation.is_valid_for(approved_verdict.verdict_digest, registry) is True
    validated_verdict = TransferGateVerdict(
        **base_kwargs,
        global_agi_validated=True,
        external_attestation=valid_attestation,
        external_key_registry=registry,
    )
    assert validated_verdict.global_agi_validated is True
    assert validated_verdict.external_attestation == valid_attestation
    assert validated_verdict.verdict_digest == approved_verdict.verdict_digest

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


def test_transfer_contract_digest_enforces_utf8_nfc_jcs_and_rejects_nan() -> None:
    """Digests de `TransferLesson` e `TransferGateVerdict` aplicam `UTF-8 -> NFC -> JCS` e rejeitam NaN/Inf."""
    lesson_nfc = TransferLesson(
        lesson_id="inv-caf\u00e9-01",
        lesson_type=TransferLessonType.INV,
        source_domain="symbolic_planning",
        summary="Li\u00e7\u00e3o caf\u00e9 verificada por contraste pareado.",
    )
    lesson_nfd = TransferLesson(
        lesson_id="inv-cafe\u0301-01",
        lesson_type=TransferLessonType.INV,
        source_domain="symbolic_planning",
        summary="Lic\u0327a\u0303o cafe\u0301 verificada por contraste pareado.",
    )

    expected_lesson_digest = sha256_jcs_canonical(
        {
            "lesson_id": lesson_nfc.lesson_id,
            "lesson_type": lesson_nfc.lesson_type.value,
            "source_domain": lesson_nfc.source_domain,
            "summary": lesson_nfc.summary,
        }
    )
    assert lesson_nfc.content_digest == expected_lesson_digest
    assert lesson_nfd.content_digest == lesson_nfc.content_digest

    verdict_nfc = TransferGateVerdict(
        status=TransferGateStatus.APPROVED_SCOPED,
        passed=True,
        accepted_lesson_ids=("inv-caf\u00e9-01",),
        rejected_lesson_ids=(),
        rejection_reasons=(),
        inv_mean_delta=0.12,
        dom_mean_delta=0.10,
        overall_mean_delta=0.11,
        paired_p_value=0.01,
        evaluated_trial_count=10,
        prompt_reengineering_detected=False,
        confounded_detected=False,
        self_reported_detected=False,
        global_agi_validated=False,
    )
    verdict_nfd = TransferGateVerdict(
        status=TransferGateStatus.APPROVED_SCOPED,
        passed=True,
        accepted_lesson_ids=("inv-cafe\u0301-01",),
        rejected_lesson_ids=(),
        rejection_reasons=(),
        inv_mean_delta=0.12,
        dom_mean_delta=0.10,
        overall_mean_delta=0.11,
        paired_p_value=0.01,
        evaluated_trial_count=10,
        prompt_reengineering_detected=False,
        confounded_detected=False,
        self_reported_detected=False,
        global_agi_validated=False,
    )
    assert verdict_nfd.verdict_digest == verdict_nfc.verdict_digest

    with pytest.raises(ExperimentContractError):
        _canonical_json_sha256({"delta": float("nan")})
    with pytest.raises(ExperimentContractError):
        _canonical_json_sha256({"delta": float("inf")})
    with pytest.raises(ExperimentContractError) as exc_collision:
        _canonical_json_sha256({"caf\u00e9": 1, "cafe\u0301": 2})
    assert exc_collision.value.reason == "jcs_nfc_key_collision"
    with pytest.raises(ExperimentContractError) as exc_key:
        _canonical_json_sha256({1: "nao-string"})  # type: ignore[dict-item]
    assert exc_key.value.reason == "invalid_jcs_object_key"


def test_transfer_contract_strict_hex_rejects_trailing_newline_and_whitespace() -> None:
    """Fail-closed: `_require_sha256_hex` e `ExternalTransferAttestation` rejeitam `\\n`, whitespace e maiúsculas."""
    import arkhe_runtime.transfer_contract as transfer_mod

    assert not hasattr(transfer_mod, "_HEX_64_RE")
    assert not hasattr(transfer_mod, "_HEX_128_RE")

    valid_hex = "a" * 64
    assert transfer_mod._require_sha256_hex(valid_hex, "prompt_digest") == valid_hex

    for bad_hex in (
        f"{valid_hex}\n",
        f"\n{valid_hex}",
        f" {valid_hex}",
        f"{valid_hex} ",
        f" {valid_hex}\n",
        f"{valid_hex[:32]} {valid_hex[32:]}",
        f"0x{valid_hex}",
        valid_hex.upper(),
    ):
        with pytest.raises(TransferContractError) as exc_info:
            transfer_mod._require_sha256_hex(bad_hex, "prompt_digest")
        assert exc_info.value.reason == "invalid_prompt_digest"

    priv_hex, pub_hex = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=(pub_hex,))
    valid_attestation = _sign_transfer_attestation(
        attestation_id="ext-strict-hex-01",
        auditor_org="independent-audit-lab",
        verdict_digest=valid_hex,
        private_key_hex=priv_hex,
        pubkey_hex=pub_hex,
    )
    assert valid_attestation.verify_with_registry(valid_hex, registry) is True

    # Trailing newline em verdict_digest deve ser rejeitado mesmo com igualdade exata.
    newline_digest = f"{valid_hex}\n"
    newline_verdict_att = _sign_transfer_attestation(
        attestation_id="ext-strict-hex-02",
        auditor_org="independent-audit-lab",
        verdict_digest=newline_digest,
        private_key_hex=priv_hex,
        pubkey_hex=pub_hex,
    )
    assert newline_verdict_att.verify_with_registry(newline_digest, registry) is False

    # Whitespace/newline nas bordas em auditor_pubkey_hex ou signature_hex não pode sofrer .strip().
    for bad_pub in (f"{pub_hex}\n", f" {pub_hex} ", f" {pub_hex}\n"):
        bad_pub_att = ExternalTransferAttestation(
            attestation_id=valid_attestation.attestation_id,
            auditor_org=valid_attestation.auditor_org,
            auditor_pubkey_hex=bad_pub,
            signature_hex=valid_attestation.signature_hex,
            verdict_digest=valid_attestation.verdict_digest,
            verified_by_external_quorum=True,
        )
        assert bad_pub_att.verify_with_registry(valid_hex, registry) is False

    for bad_sig in (
        f"{valid_attestation.signature_hex}\n",
        f" {valid_attestation.signature_hex} ",
        f" {valid_attestation.signature_hex}\n",
    ):
        bad_sig_att = ExternalTransferAttestation(
            attestation_id=valid_attestation.attestation_id,
            auditor_org=valid_attestation.auditor_org,
            auditor_pubkey_hex=valid_attestation.auditor_pubkey_hex,
            signature_hex=bad_sig,
            verdict_digest=valid_attestation.verdict_digest,
            verified_by_external_quorum=True,
        )
        assert bad_sig_att.verify_with_registry(valid_hex, registry) is False


def test_transfer_contract_rejects_trailing_newline_and_uppercase_hex() -> None:
    """Fail-closed: validadores hex de transfer_contract rejeitam '\\n' final, whitespace e maiúsculas."""
    from arkhe_runtime.transfer_contract import _require_sha256_hex

    valid_digest = "a" * 64
    assert _require_sha256_hex(valid_digest, "base_prompt_digest") == valid_digest

    for bad_digest in (
        f"{valid_digest}\n",
        f" {valid_digest}",
        f"{valid_digest} ",
        valid_digest.upper(),
        f"{valid_digest[:32]} {valid_digest[32:]}",
    ):
        with pytest.raises(TransferContractError) as exc_info:
            _require_sha256_hex(bad_digest, "base_prompt_digest")
        assert exc_info.value.reason == "invalid_base_prompt_digest"

        with pytest.raises(TransferContractError) as exc_lesson:
            TransferLesson(
                lesson_id="inv-hex-strict-01",
                lesson_type=TransferLessonType.INV,
                source_domain="symbolic_planning",
                summary="Lição com digest malformado deve ser rejeitada.",
                content_digest=bad_digest,
            )
        assert exc_lesson.value.reason == "invalid_content_digest"

    trusted_priv_hex, trusted_pub_hex = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=(trusted_pub_hex,))
    valid_attestation = _sign_transfer_attestation(
        attestation_id="att-hex-strict-01",
        auditor_org="org-independent-audit",
        verdict_digest=valid_digest,
        private_key_hex=trusted_priv_hex,
        pubkey_hex=trusted_pub_hex,
    )
    assert valid_attestation.verify_with_registry(valid_digest, registry) is True

    # Trailing newline e maiúsculas em verdict_digest
    assert valid_attestation.verify_with_registry(f"{valid_digest}\n", registry) is False
    assert valid_attestation.verify_with_registry(valid_digest.upper(), registry) is False

    # Trailing newline, whitespace e maiúsculas em auditor_pubkey_hex
    for bad_pub in (
        f"{trusted_pub_hex}\n",
        f" {trusted_pub_hex} ",
        trusted_pub_hex.upper(),
    ):
        bad_pub_attestation = ExternalTransferAttestation(
            attestation_id=valid_attestation.attestation_id,
            auditor_org=valid_attestation.auditor_org,
            auditor_pubkey_hex=bad_pub,
            signature_hex=valid_attestation.signature_hex,
            verdict_digest=valid_digest,
            verified_by_external_quorum=True,
        )
        assert bad_pub_attestation.verify_with_registry(valid_digest, registry) is False

    # Trailing newline, whitespace e maiúsculas em signature_hex
    for bad_sig in (
        f"{valid_attestation.signature_hex}\n",
        f" {valid_attestation.signature_hex} ",
        valid_attestation.signature_hex.upper(),
    ):
        bad_sig_attestation = ExternalTransferAttestation(
            attestation_id=valid_attestation.attestation_id,
            auditor_org=valid_attestation.auditor_org,
            auditor_pubkey_hex=trusted_pub_hex,
            signature_hex=bad_sig,
            verdict_digest=valid_digest,
            verified_by_external_quorum=True,
        )
        assert bad_sig_attestation.verify_with_registry(valid_digest, registry) is False
