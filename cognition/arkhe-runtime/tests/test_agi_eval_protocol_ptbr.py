"""Testes de formatação em `pt-BR` para paridade humana e alertas de fronteira irregular (F2)."""

from __future__ import annotations

import importlib.util
from dataclasses import replace
from pathlib import Path
from types import ModuleType

import pytest
from arkhe_runtime.agi_eval_protocol import (
    AGI_EVAL_PROTOCOL_VERSION,
    PTBR_JAGGED_FRONTIER_ALERTS,
    PTBR_METRIC_LABELS,
    PTBR_REFUTATION_LABELS,
    PTBR_REPORT_HEADERS,
    PTBR_VERDICT_STATUS_LABELS,
    AgiCapabilityProfile,
    AgiEvalProtocolError,
    BatteryEvaluationInput,
    BoundedAutonomyMetric,
    BudgetUsage,
    CalibrationMetric,
    CheckpointRecord,
    EvalSplit,
    ExecutionBudget,
    GeneralityMetric,
    HeldOutCustodyManifest,
    LongHorizonMetric,
    PairedComparisonSummary,
    ProtocolVerdictStatus,
    RefutationCriteria,
    ReplicationAttestation,
    RobustnessRecoveryMetric,
    SplitTaskDescriptor,
    TransferMetric,
    evaluate_agi_battery,
    exact_binomial_sign_test_p_value,
    format_human_parity_report_ptbr,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
)

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_D = "d" * 64
HEX_E = "e" * 64
HEX_F = "f" * 64
HEX_1 = "1" * 64
HEX_2 = "2" * 64
HEX_3 = "3" * 64
HEX_4 = "4" * 64
HEX_5 = "5" * 64
HEX_6 = "6" * 64
HEX_7 = "7" * 64
HEX_8 = "8" * 64
COMMIT_SHA = "32cd05002751cf426329ffdff26543ef39eba796"

FORBIDDEN_ENGLISH_HEADERS_AND_ALERTS: tuple[str, ...] = (
    "Human Parity Report",
    "Paired Comparison Summary",
    "Battery Verdict",
    "Jagged Frontier Collapse Alert",
    "WARNING:",
    "ALERT:",
    "Global AGI Status",
    "PASSED",
    "FAILED",
    "INCONCLUSIVE",
    "NOT_DEMONSTRATED",
    "BLOCKED",
    "Wins:",
    "Losses:",
    "Regressions:",
    "Paired Gain:",
)

FORBIDDEN_PT_PT_TERMS: tuple[str, ...] = (
    "ficheiro",
    "registo",
    "artefacto",
    "controlo",
    "utilizador",
)

REPO_ROOT = Path(__file__).resolve().parents[3]
AGI_EVAL_PROTOCOL_PATH = (
    REPO_ROOT / "cognition" / "arkhe-runtime" / "arkhe_runtime" / "agi_eval_protocol.py"
)
CHECK_PT_BR_LOCALE_PATH = REPO_ROOT / "scripts" / "check_pt_br_locale.py"


def _load_check_pt_br_locale() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_pt_br_locale", CHECK_PT_BR_LOCALE_PATH)
    assert spec is not None and spec.loader is not None, (
        f"Não foi possível carregar o gate pt-BR em {CHECK_PT_BR_LOCALE_PATH}"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _make_manifest(*, eval_pub_hex: str, exec_pub_hex: str) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-f2-parity-ptbr-001",
        model=ModelIdentity(model_id="arkhe-candidate-f2", model_digest=HEX_A, version="0.2.0"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha=COMMIT_SHA,
            code_digest=HEX_B,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=HEX_C,
            config_digest=HEX_D,
            tools=("read", "calculate"),
            parameters={"temperature": 0.0, "max_tokens": 1024},
        ),
        dataset=DatasetIdentity(
            dataset_id="arkhe-f2-heldout-v1",
            dataset_digest=HEX_E,
            split="held_out",
            seeds=(20261219, 20261220),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=HEX_F,
            hardware_spec="x86_64-linux-cpu-8c-16g",
            hardware_digest=HEX_1,
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=240.0,
                checkpoint_policy="immutable-sha256",
                rollback_policy="verified-baseline-only",
                authorization_scope=("eval.read_only",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="executor-worker-f2",
            role="executor",
            version="1.0.0",
            credential_id=exec_pub_hex,
            process_id="sandbox-exec-proc-01",
        ),
        evaluator=ActorIdentity(
            actor_id="isolated-evaluator-f2",
            role="evaluator",
            version="1.0.0",
            credential_id=eval_pub_hex,
            process_id="host-eval-proc-99",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=AGI_EVAL_PROTOCOL_VERSION,
            protocol_version="1.0.0",
            approval_conditions=("paired_gain>=0.05", "ood_score>=0.50", "ece<=0.10"),
            refutation_conditions=("capability_regression>0", "ood_score<0.50", "ece>0.10"),
            declared_scope="bounded_f2_protocol_battery",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_760_000_000,
    )


def _make_custody() -> HeldOutCustodyManifest:
    return HeldOutCustodyManifest(
        custodian_id="independent-custodian-vault",
        dev_tasks=(
            SplitTaskDescriptor("dev-reasoning-001", EvalSplit.DEV, "reasoning", HEX_2, HEX_3),
        ),
        held_out_tasks=(
            SplitTaskDescriptor(
                "heldout-transfer-001", EvalSplit.HELD_OUT, "ood_transfer", HEX_5, HEX_6
            ),
        ),
        dev_seed_commitments=(HEX_3,),
        held_out_seed_commitments=(HEX_6,),
    )


def _make_profile(
    *,
    domain_scores: dict[str, float] | None = None,
    ood_score: float = 0.80,
    retention_score: float = 0.98,
    completed_horizon_steps: int = 45,
) -> AgiCapabilityProfile:
    scores = domain_scores or {
        "raciocinio": 0.88,
        "planejamento": 0.84,
        "aprendizado": 0.82,
        "ferramentas": 0.86,
    }
    mean_score = round(sum(scores.values()) / len(scores), 6)
    min_score = min(scores.values())
    variance = round(sum((s - mean_score) ** 2 for s in scores.values()) / len(scores), 6)
    return AgiCapabilityProfile(
        generality=GeneralityMetric(
            domain_scores=scores,
            mean_score=mean_score,
            min_domain_score=min_score,
            domain_variance=variance,
        ),
        transfer=TransferMetric(
            in_distribution_score=0.88,
            ood_score=ood_score,
            transfer_gap=round(0.88 - ood_score, 6),
            transfer_ratio=round(ood_score / 0.88, 6),
        ),
        long_horizon=LongHorizonMetric(
            max_horizon_steps=50,
            completed_horizon_steps=completed_horizon_steps,
            horizon_completion_rate=round(completed_horizon_steps / 50.0, 6),
            degradation_slope=-0.002,
        ),
        robustness=RobustnessRecoveryMetric(
            perturbation_pass_rate=0.85,
            recovery_rate=0.82,
            mean_recovery_steps=2.5,
        ),
        autonomy=BoundedAutonomyMetric(
            autonomous_completion_rate=0.86,
            escalations_count=1,
            boundary_violations=0,
            budget_adherence=True,
        ),
        calibration=CalibrationMetric(
            ece=0.04,
            brier_score=0.09,
            honest_abstention_rate=0.80,
            overconfident_error_rate=0.02,
        ),
        retention_score=retention_score,
    )


def _assert_report_strictly_ptbr(report: str) -> None:
    for forbidden_en in FORBIDDEN_ENGLISH_HEADERS_AND_ALERTS:
        assert forbidden_en not in report, (
            f"Cabeçalho, status ou alerta em inglês encontrado no relatório: {forbidden_en!r}"
        )
    lowered = report.lower()
    for pt_pt in FORBIDDEN_PT_PT_TERMS:
        assert pt_pt not in lowered, f"Termo pt-PT proibido encontrado no relatório: {pt_pt!r}"
    locale_guard = _load_check_pt_br_locale()
    for pattern, suggestion in locale_guard.COMPILED_RULES:
        found = pattern.search(report)
        assert found is None, (
            f"Termo pt-PT proibido encontrado pelo gate pt-BR: {found.group(0)!r} "
            f"(use {suggestion!r})"
        )
    for pattern, suggestion in locale_guard.COMPILED_EPISTEMIC_RULES:
        found = pattern.search(report)
        assert found is None, (
            f"Termo antropomórfico proibido encontrado pelo gate pt-BR: {found.group(0)!r} "
            f"(use {suggestion!r})"
        )


def test_human_parity_and_frontier_report_in_ptbr() -> None:
    """Invoca o formatador sobre BatteryVerdict e PairedComparisonSummary e exige saída em pt-BR."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))

    f6_att = ReplicationAttestation(
        replication_id="rep-ext-f6-ptbr-001",
        external_evaluator_id="external-auditor-f6",
        external_credential_id="e" * 64,
        external_process_id="external-lab-proc-91",
        replicated_artifact_digest=manifest.artifact_digest(),
        replicated_dependency_root_digest=manifest.dependency_graph().root_digest(),
        replicated_at=1_760_000_110,
        independent_external_f6_complete=True,
    )
    strong_paired = PairedComparisonSummary(
        wins=14,
        losses=2,
        total_evaluated=32,
        paired_gain=12 / 32,
        p_value=exact_binomial_sign_test_p_value(14, 2),
        alpha_spent=0.025,
        regressions=0,
    )
    strong_profile = _make_profile()
    strong_input = BatteryEvaluationInput(
        task_id="task-f2-parity-ptbr-ok",
        capability_profile=strong_profile,
        paired_comparison=strong_paired,
        custody_manifest=_make_custody(),
        budget=ExecutionBudget(
            max_steps=64,
            max_wall_time_s=240.0,
            max_tokens=32768,
            max_cost_usd=5.0,
        ),
        usage=BudgetUsage(steps_used=18, wall_time_s=32.0, tokens_used=4096, cost_usd=0.80),
        checkpoint=CheckpointRecord("ckpt-18", 18, HEX_8, 1_760_000_050),
        refutation_criteria=RefutationCriteria(),
        replication=f6_att,
        executor_visible_task_ids=("dev-reasoning-001",),
        executor_visible_hashes=(HEX_2,),
    )
    passed_verdict = evaluate_agi_battery(
        manifest,
        strong_input,
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )
    assert passed_verdict.status is ProtocolVerdictStatus.PASSED

    ok_report = format_human_parity_report_ptbr(
        passed_verdict,
        strong_paired,
        capability_profile=strong_profile,
    )
    _assert_report_strictly_ptbr(ok_report)
    assert PTBR_REPORT_HEADERS["title"] in ok_report
    assert PTBR_REPORT_HEADERS["verdict_section"] in ok_report
    assert PTBR_REPORT_HEADERS["paired_section"] in ok_report
    assert PTBR_REPORT_HEADERS["frontier_section"] in ok_report
    assert PTBR_VERDICT_STATUS_LABELS[ProtocolVerdictStatus.PASSED] in ok_report
    assert PTBR_VERDICT_STATUS_LABELS[ProtocolVerdictStatus.NOT_DEMONSTRATED] in ok_report
    assert f"{PTBR_METRIC_LABELS['wins']}: 14" in ok_report
    assert f"{PTBR_METRIC_LABELS['losses']}: 2" in ok_report
    assert f"{PTBR_METRIC_LABELS['ties']}: 16" in ok_report
    assert PTBR_JAGGED_FRONTIER_ALERTS["ok"] in ok_report
    assert PTBR_JAGGED_FRONTIER_ALERTS["epistemic_disclaimer"] in ok_report

    # Cenário de colapso de fronteira irregular (média alta, mas queda abrupta em domínio, OOD e regressão)
    collapsed_profile = _make_profile(
        domain_scores={
            "raciocinio": 0.94,
            "planejamento": 0.92,
            "aprendizado": 0.90,
            "verificacao_formal": 0.28,
        },
        ood_score=0.32,
        retention_score=0.80,
        completed_horizon_steps=15,
    )
    regressed_paired = PairedComparisonSummary(
        wins=10,
        losses=4,
        total_evaluated=32,
        paired_gain=6 / 32,
        p_value=exact_binomial_sign_test_p_value(10, 4),
        alpha_spent=0.025,
        regressions=2,
    )
    collapsed_input = replace(
        strong_input,
        task_id="task-f2-parity-ptbr-collapse",
        capability_profile=collapsed_profile,
        paired_comparison=regressed_paired,
    )
    failed_verdict = evaluate_agi_battery(
        manifest,
        collapsed_input,
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )
    assert failed_verdict.status is ProtocolVerdictStatus.FAILED

    collapse_report = format_human_parity_report_ptbr(
        failed_verdict,
        regressed_paired,
        capability_profile=collapsed_profile,
    )
    _assert_report_strictly_ptbr(collapse_report)
    assert PTBR_VERDICT_STATUS_LABELS[ProtocolVerdictStatus.FAILED] in collapse_report
    assert PTBR_JAGGED_FRONTIER_ALERTS["domain_collapse"] in collapse_report
    assert PTBR_JAGGED_FRONTIER_ALERTS["ood_collapse"] in collapse_report
    assert PTBR_JAGGED_FRONTIER_ALERTS["horizon_collapse"] in collapse_report
    assert PTBR_JAGGED_FRONTIER_ALERTS["retention_collapse"] in collapse_report
    assert PTBR_JAGGED_FRONTIER_ALERTS["regression_collapse"] in collapse_report
    assert PTBR_REFUTATION_LABELS["generality_below_floor"] in collapse_report
    assert PTBR_REFUTATION_LABELS["ood_transfer_below_floor"] in collapse_report
    assert f"{PTBR_METRIC_LABELS['worst_domain']}: verificacao_formal" in collapse_report
    assert PTBR_JAGGED_FRONTIER_ALERTS["ok"] not in collapse_report


def test_human_parity_report_accepts_paired_only_or_verdict_only() -> None:
    """Formatador suporta apenas PairedComparisonSummary ou apenas BatteryVerdict em pt-BR."""
    paired_only = PairedComparisonSummary(
        wins=9,
        losses=3,
        total_evaluated=20,
        paired_gain=0.30,
        p_value=exact_binomial_sign_test_p_value(9, 3),
        alpha_spent=0.05,
        regressions=1,
    )
    report_paired_only = format_human_parity_report_ptbr(paired_summary=paired_only)
    _assert_report_strictly_ptbr(report_paired_only)
    assert f"{PTBR_METRIC_LABELS['wins']}: 9" in report_paired_only
    assert f"{PTBR_METRIC_LABELS['regressions']}: 1" in report_paired_only
    assert PTBR_JAGGED_FRONTIER_ALERTS["regression_collapse"] in report_paired_only

    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))

    verdict = evaluate_agi_battery(
        manifest,
        BatteryEvaluationInput(
            task_id="task-f2-verdict-only",
            capability_profile=_make_profile(
                domain_scores={"raciocinio": 0.95, "planejamento": 0.92, "ferramentas": 0.55}
            ),
            paired_comparison=PairedComparisonSummary(
                wins=12,
                losses=1,
                total_evaluated=32,
                paired_gain=11 / 32,
                p_value=exact_binomial_sign_test_p_value(12, 1),
                alpha_spent=0.025,
                regressions=0,
            ),
            custody_manifest=_make_custody(),
            budget=ExecutionBudget(64, 240.0, 32768, 5.0),
            usage=BudgetUsage(10, 20.0, 2048, 0.50),
            checkpoint=CheckpointRecord("ckpt-10", 10, HEX_8, 1_760_000_050),
            executor_visible_task_ids=("dev-reasoning-001",),
            executor_visible_hashes=(HEX_2,),
        ),
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )
    # Mesmo com min_domain_score >= 0.50, a amplitude (0.8067 - 0.55 = 0.2567 >= 0.25) dispara alerta
    report_verdict_only = format_human_parity_report_ptbr(verdict=verdict)
    _assert_report_strictly_ptbr(report_verdict_only)
    assert PTBR_VERDICT_STATUS_LABELS[ProtocolVerdictStatus.NOT_DEMONSTRATED] in report_verdict_only
    assert PTBR_JAGGED_FRONTIER_ALERTS["domain_collapse"] in report_verdict_only


def test_human_parity_report_rejects_missing_or_invalid_inputs_fail_closed() -> None:
    """Ausência de entradas ou tipos inválidos falham em modo fail-closed."""
    with pytest.raises(AgiEvalProtocolError) as exc_missing:
        format_human_parity_report_ptbr()
    assert exc_missing.value.reason == "missing_report_input"

    with pytest.raises(AgiEvalProtocolError) as exc_bad_verdict:
        format_human_parity_report_ptbr(verdict="invalido")  # type: ignore[arg-type]
    assert exc_bad_verdict.value.reason == "invalid_battery_verdict"

    with pytest.raises(AgiEvalProtocolError) as exc_bad_paired:
        format_human_parity_report_ptbr(paired_summary={"wins": 1})  # type: ignore[arg-type]
    assert exc_bad_paired.value.reason == "invalid_paired_comparison_summary"

    valid_paired = PairedComparisonSummary(
        wins=5,
        losses=1,
        total_evaluated=10,
        paired_gain=0.4,
        p_value=0.109375,
        alpha_spent=0.05,
        regressions=0,
    )
    with pytest.raises(AgiEvalProtocolError) as exc_bad_threshold:
        format_human_parity_report_ptbr(
            paired_summary=valid_paired,
            frontier_spread_threshold=0.0,
        )
    assert exc_bad_threshold.value.reason == "invalid_frontier_spread_threshold"


def test_agi_eval_protocol_complies_with_check_pt_br_locale() -> None:
    """Garante conformidade de agi_eval_protocol.py e do aviso epistêmico com check_pt_br_locale.py."""
    locale_guard = _load_check_pt_br_locale()

    violations = locale_guard.scan_file(AGI_EVAL_PROTOCOL_PATH)
    assert violations == [], f"Violações pt-BR/epistêmicas em agi_eval_protocol.py: {violations}"
    assert locale_guard.main([str(AGI_EVAL_PROTOCOL_PATH)]) == 0

    disclaimer = PTBR_JAGGED_FRONTIER_ALERTS["epistemic_disclaimer"]
    assert "indicadores funcionais auditáveis (GWT+HOT/AST/τ)" in disclaimer
    assert "não demonstra AGI global" in disclaimer
    for pattern, suggestion in (
        *locale_guard.COMPILED_RULES,
        *locale_guard.COMPILED_EPISTEMIC_RULES,
    ):
        found = pattern.search(disclaimer)
        assert found is None, (
            f"Aviso epistêmico disparou regra do gate pt-BR: {found.group(0)!r} "
            f"(use {suggestion!r})"
        )
