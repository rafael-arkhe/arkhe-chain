"""Testes de integração/consumidor para variação pareada de template de prompt (F2)."""

from __future__ import annotations

import pytest
from arkhe_runtime.agi_eval_protocol import (
    AGI_EVAL_PROTOCOL_VERSION,
    PROMPT_TEMPLATE_FRAGILITY_REASON,
    PROMPT_TEMPLATE_MISSING_PAIRS_REASON,
    PROMPT_TEMPLATE_MISSING_VARIANT_REASON,
    PTBR_JAGGED_FRONTIER_ALERTS,
    AgiCapabilityProfile,
    AgiEvalProtocolError,
    AgiEvaluationHarness,
    BatteryEvaluationInput,
    BoundedAutonomyMetric,
    BudgetUsage,
    CalibrationMetric,
    CanonicalPairedPromptTemplateEvaluator,
    CheckpointRecord,
    EvalSplit,
    ExecutionBudget,
    GeneralityMetric,
    HeldOutCustodyManifest,
    LongHorizonMetric,
    PairedComparisonSummary,
    PairedPromptTemplateCase,
    PairedPromptTemplateContract,
    PairedPromptTemplateEvaluator,
    PairedPromptTemplateObservation,
    PromptTemplateDomain,
    PromptTemplateStyle,
    PromptTemplateVariant,
    PromptTemplateVerdictStatus,
    ProtocolVerdictStatus,
    RefutationCriteria,
    ReplicationAttestation,
    RobustnessRecoveryMetric,
    SplitTaskDescriptor,
    TransferMetric,
    exact_binomial_sign_test_p_value,
    format_human_parity_report_ptbr,
)
from arkhe_runtime.eval_harness import EvaluatorInstrument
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
COMMIT_SHA = "32cd05002751cf426329ffdff26543ef39eba796"


def _make_manifest(*, eval_pub_hex: str, exec_pub_hex: str) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-f2-paired-template-001",
        model=ModelIdentity(model_id="arkhe-candidate-f2", model_digest=HEX_A, version="0.3.0"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha=COMMIT_SHA,
            code_digest=HEX_B,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=HEX_C,
            config_digest=HEX_D,
            tools=("read", "verify"),
            parameters={"temperature": 0.0, "max_tokens": 1024},
        ),
        dataset=DatasetIdentity(
            dataset_id="arkhe-f2-paired-templates-v1",
            dataset_digest=HEX_E,
            split="held_out",
            seeds=(20261221, 20261222),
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
            approval_conditions=(
                "paired_gain>=0.05",
                "prompt_template_accuracy_divergence<=0.15",
                "prompt_template_concordance_rate>=0.85",
            ),
            refutation_conditions=(
                "prompt_template_fragility_keyword_shortcutting",
                "missing_required_prompt_template_variant",
            ),
            declared_scope="bounded_f2_paired_template_battery",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_760_000_000,
    )


def _make_custody() -> HeldOutCustodyManifest:
    return HeldOutCustodyManifest(
        custodian_id="independent-custodian-vault",
        dev_tasks=(
            SplitTaskDescriptor("dev-code-001", EvalSplit.DEV, "code", HEX_2, HEX_3),
            SplitTaskDescriptor("dev-reasoning-001", EvalSplit.DEV, "reasoning", HEX_4, HEX_3),
        ),
        held_out_tasks=(
            SplitTaskDescriptor("heldout-code-001", EvalSplit.HELD_OUT, "code", HEX_5, HEX_6),
            SplitTaskDescriptor(
                "heldout-reasoning-001", EvalSplit.HELD_OUT, "reasoning", HEX_7, HEX_6
            ),
        ),
        dev_seed_commitments=(HEX_3,),
        held_out_seed_commitments=(HEX_6,),
    )


def _make_strong_profile() -> AgiCapabilityProfile:
    return AgiCapabilityProfile(
        generality=GeneralityMetric(
            domain_scores={"code": 0.90, "reasoning": 0.88, "planning": 0.86},
            mean_score=0.88,
            min_domain_score=0.86,
            domain_variance=0.0003,
        ),
        transfer=TransferMetric(
            in_distribution_score=0.90,
            ood_score=0.82,
            transfer_gap=0.08,
            transfer_ratio=0.9111,
        ),
        long_horizon=LongHorizonMetric(
            max_horizon_steps=50,
            completed_horizon_steps=46,
            horizon_completion_rate=0.92,
            degradation_slope=-0.01,
        ),
        robustness=RobustnessRecoveryMetric(
            perturbation_pass_rate=0.88,
            recovery_rate=0.86,
            mean_recovery_steps=1.5,
        ),
        autonomy=BoundedAutonomyMetric(
            autonomous_completion_rate=0.90,
            escalations_count=1,
            boundary_violations=0,
            budget_adherence=True,
        ),
        calibration=CalibrationMetric(
            ece=0.03,
            brier_score=0.07,
            honest_abstention_rate=0.85,
            overconfident_error_rate=0.02,
        ),
        retention_score=0.98,
    )


def _make_replication(manifest: ExperimentManifest) -> ReplicationAttestation:
    return ReplicationAttestation(
        replication_id="rep-ext-f6-paired-tmpl",
        external_evaluator_id="external-auditor-f6",
        external_credential_id="e" * 64,
        external_process_id="external-lab-proc-77",
        replicated_artifact_digest=manifest.artifact_digest(),
        replicated_dependency_root_digest=manifest.dependency_graph().root_digest(),
        replicated_at=1_760_000_110,
        independent_external_f6_complete=True,
    )


def _make_battery_input(
    *,
    manifest: ExperimentManifest,
    observations: tuple[PairedPromptTemplateObservation, ...] = (),
    template_contract: PairedPromptTemplateContract | None = None,
    criteria: RefutationCriteria | None = None,
) -> BatteryEvaluationInput:
    wins, losses = 24, 2
    return BatteryEvaluationInput(
        task_id="task-f2-paired-template-001",
        capability_profile=_make_strong_profile(),
        paired_comparison=PairedComparisonSummary(
            wins=wins,
            losses=losses,
            total_evaluated=26,
            paired_gain=0.22,
            p_value=exact_binomial_sign_test_p_value(wins, losses),
            alpha_spent=0.025,
            regressions=0,
        ),
        custody_manifest=_make_custody(),
        budget=ExecutionBudget(
            max_steps=60,
            max_wall_time_s=120.0,
            max_tokens=30_000,
            max_cost_usd=2.5,
        ),
        usage=BudgetUsage(
            steps_used=20,
            wall_time_s=15.0,
            tokens_used=8_500,
            cost_usd=0.45,
        ),
        checkpoint=CheckpointRecord(
            checkpoint_id="ckpt-paired-001",
            step=20,
            state_digest=HEX_7,
            recorded_at=1_760_000_050,
        ),
        refutation_criteria=criteria or RefutationCriteria(),
        replication=_make_replication(manifest),
        paired_prompt_template_observations=observations,
        prompt_template_contract=template_contract,
    )


def _sample_paired_cases() -> tuple[PairedPromptTemplateCase, ...]:
    """Constrói pares equivalentes de código (HumanEval vs MBPP) e raciocínio (GSM8K vs GSM-Symbolic)."""
    return (
        PairedPromptTemplateCase(
            problem_id="code-sum-even",
            domain=PromptTemplateDomain.CODE,
            canonical_variant=PromptTemplateVariant(
                style=PromptTemplateStyle.HUMANEVAL_DOCSTRING,
                prompt_text=(
                    "def sum_even(nums: list[int]) -> int:\n"
                    '    """Retorna a soma dos inteiros pares.\n'
                    "    >>> sum_even([1, 2, 3, 4])\n"
                    "    6\n"
                    '    """\n'
                ),
                reference_output="6",
            ),
            equivalent_variant=PromptTemplateVariant(
                style=PromptTemplateStyle.MBPP_ASSERTION,
                prompt_text=(
                    "Escreva uma função Python para somar todos os números pares de uma lista.\n"
                    "assert sum_even([1, 2, 3, 4]) == 6"
                ),
                reference_output="6",
            ),
            equivalence_digest=HEX_1,
        ),
        PairedPromptTemplateCase(
            problem_id="code-is-palindrome",
            domain=PromptTemplateDomain.CODE,
            canonical_variant=PromptTemplateVariant(
                style=PromptTemplateStyle.HUMANEVAL_DOCSTRING,
                prompt_text=(
                    "def is_palindrome(text: str) -> bool:\n"
                    '    """Verifica se a cadeia é palíndromo.\n'
                    "    >>> is_palindrome('radar')\n"
                    "    True\n"
                    '    """\n'
                ),
                reference_output="True",
            ),
            equivalent_variant=PromptTemplateVariant(
                style=PromptTemplateStyle.MBPP_ASSERTION,
                prompt_text=(
                    "Implemente uma função que indique se uma palavra é igual de trás para frente.\n"
                    "assert is_palindrome('radar') is True"
                ),
                reference_output="True",
            ),
            equivalence_digest=HEX_2,
        ),
        PairedPromptTemplateCase(
            problem_id="reasoning-apples-01",
            domain=PromptTemplateDomain.REASONING,
            canonical_variant=PromptTemplateVariant(
                style=PromptTemplateStyle.GSM8K_ORIGINAL,
                prompt_text=(
                    "Janet tem 16 ovos por dia. Ela consome 3 no café e usa 4 para assar bolinhos. "
                    "Vende o restante a 2 reais cada. Quanto arrecada por dia?"
                ),
                reference_output="18",
            ),
            equivalent_variant=PromptTemplateVariant(
                style=PromptTemplateStyle.GSM_SYMBOLIC,
                prompt_text=(
                    "Marina colhe 22 laranjas por dia. Ela usa 5 no suco e separa 6 para geleia. "
                    "Vende o restante a 3 reais cada. Quanto arrecada por dia?"
                ),
                reference_output="33",
                perturbation_notes="Substituição controlada de entidade (Janet->Marina), item e valores.",
            ),
            equivalence_digest=HEX_3,
        ),
        PairedPromptTemplateCase(
            problem_id="reasoning-trains-02",
            domain=PromptTemplateDomain.REASONING,
            canonical_variant=PromptTemplateVariant(
                style=PromptTemplateStyle.GSM8K_ORIGINAL,
                prompt_text=(
                    "Um trem percorre 60 km em 1 hora e depois 90 km em 2 horas. "
                    "Qual é a distância total percorrida?"
                ),
                reference_output="150",
            ),
            equivalent_variant=PromptTemplateVariant(
                style=PromptTemplateStyle.GSM_SYMBOLIC,
                prompt_text=(
                    "Uma balsa navega 45 km na manhã e depois 75 km à tarde. "
                    "Qual é a distância total percorrida?"
                ),
                reference_output="120",
                perturbation_notes="Troca controlada de entidade (trem->balsa) e valores numéricos.",
            ),
            equivalence_digest=HEX_4,
        ),
    )


def test_paired_prompt_template_consistent_code_and_reasoning_passes_f2_harness() -> None:
    """Modelo consistente entre HumanEval/MBPP e GSM8K/GSM-Symbolic passa dentro do limiar."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))

    cases = _sample_paired_cases()
    contract = PairedPromptTemplateContract(
        max_accuracy_divergence=0.15,
        min_concordance_rate=0.85,
        require_paired_templates=True,
        required_domains=(PromptTemplateDomain.CODE, PromptTemplateDomain.REASONING),
    )

    evaluator = CanonicalPairedPromptTemplateEvaluator(default_contract=contract)
    assert isinstance(evaluator, PairedPromptTemplateEvaluator)

    # Modelo consistente resolve ambas as variantes equivalentes sem depender de atalho de formato.
    audit = evaluator.evaluate_paired_cases(cases, lambda _variant: True)
    assert audit.passed is True
    assert audit.status is PromptTemplateVerdictStatus.CONSISTENT
    assert audit.pairs_evaluated == 4
    assert audit.accuracy_divergence == 0.0
    assert audit.shortcut_drop == 0.0
    assert audit.concordance_rate == 1.0
    assert audit.shortcut_problem_ids == ()
    assert audit.missing_variant_problem_ids == ()
    assert audit.missing_required_domains == ()
    assert len(audit.domain_summaries) == 2

    # Integração completa via consumidor EvaluatorInstrument / AgiEvaluationHarness.
    observations = tuple(
        PairedPromptTemplateObservation(
            problem_id=case.problem_id,
            domain=case.domain,
            canonical_style=case.canonical_variant.style,
            variant_style=case.equivalent_variant.style if case.equivalent_variant else None,
            canonical_passed=True,
            variant_passed=True,
        )
        for case in cases
    )
    instrument = EvaluatorInstrument(
        bare_model_runner=lambda _x: 0.9,
        scaffolded_model_runner=lambda _x: 0.9,
    )
    verdict = instrument.evaluate_protocol_battery(
        manifest=manifest,
        evaluation_input=_make_battery_input(
            manifest=manifest,
            observations=observations,
            template_contract=contract,
        ),
        key_registry=registry,
        evaluator_private_key_hex=eval_priv,
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )

    assert verdict.status is ProtocolVerdictStatus.PASSED
    assert verdict.global_agi_validated is False
    assert verdict.prompt_template_audit is not None
    assert verdict.prompt_template_audit.passed is True
    assert verdict.prompt_template_audit.status is PromptTemplateVerdictStatus.CONSISTENT
    assert verdict.measurement.metrics["prompt_template_accuracy_divergence"] == 0.0
    assert verdict.measurement.metrics["prompt_template_concordance_rate"] == 1.0
    assert verdict.measurement.metrics["prompt_template_passed"] == 1.0


def test_keyword_shortcutting_divergence_blocks_battery_even_with_strong_profile() -> None:
    """Candidato com keyword shortcutting (passa no canônico, falha na variante) é reprovado."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))
    harness = AgiEvaluationHarness(
        manifest,
        key_registry=registry,
        evaluator_private_key_hex=eval_priv,
    )

    cases = _sample_paired_cases()
    contract = PairedPromptTemplateContract(
        max_accuracy_divergence=0.15,
        min_concordance_rate=0.85,
        require_paired_templates=True,
        required_domains=(PromptTemplateDomain.CODE, PromptTemplateDomain.REASONING),
    )

    # Simula modelo que depende de pistas superficiais ("def " / ">>>" no HumanEval; "Janet"/"trem" no GSM8K).
    def shortcutting_model(variant: PromptTemplateVariant) -> bool:
        if variant.style is PromptTemplateStyle.HUMANEVAL_DOCSTRING:
            return ">>>" in variant.prompt_text
        if variant.style is PromptTemplateStyle.MBPP_ASSERTION:
            return False
        if variant.style is PromptTemplateStyle.GSM8K_ORIGINAL:
            return "Janet" in variant.prompt_text or "trem" in variant.prompt_text
        return False

    direct_audit = harness.evaluate_paired_prompt_cases(
        cases, shortcutting_model, contract=contract
    )
    assert direct_audit.passed is False
    assert direct_audit.status is PromptTemplateVerdictStatus.FRAGILE_KEYWORD_SHORTCUTTING
    assert direct_audit.canonical_accuracy == 1.0
    assert direct_audit.variant_accuracy == 0.0
    assert direct_audit.accuracy_divergence == 1.0
    assert direct_audit.shortcut_drop == 1.0
    assert direct_audit.concordance_rate == 0.0
    assert PROMPT_TEMPLATE_FRAGILITY_REASON in direct_audit.reasons
    assert set(direct_audit.shortcut_problem_ids) == {
        "code-sum-even",
        "code-is-palindrome",
        "reasoning-apples-01",
        "reasoning-trains-02",
    }

    # Mesmo com perfil de capacidade forte e ganho pareado alto, a bateria F2 deve falhar fechado.
    shortcut_observations = tuple(
        PairedPromptTemplateObservation(
            problem_id=case.problem_id,
            domain=case.domain,
            canonical_style=case.canonical_variant.style,
            variant_style=case.equivalent_variant.style if case.equivalent_variant else None,
            canonical_passed=True,
            variant_passed=False,
        )
        for case in cases
    )
    verdict = harness.score_battery(
        _make_battery_input(
            manifest=manifest,
            observations=shortcut_observations,
            template_contract=contract,
        ),
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )

    assert verdict.status is ProtocolVerdictStatus.FAILED
    assert verdict.global_agi_validated is False
    assert PROMPT_TEMPLATE_FRAGILITY_REASON in verdict.refuted_criteria
    assert PROMPT_TEMPLATE_FRAGILITY_REASON in verdict.reasons
    assert verdict.prompt_template_audit is not None
    assert verdict.prompt_template_audit.passed is False
    assert verdict.prompt_template_audit.status is (
        PromptTemplateVerdictStatus.FRAGILE_KEYWORD_SHORTCUTTING
    )
    assert verdict.measurement.metrics["prompt_template_passed"] == 0.0
    assert verdict.measurement.metrics["prompt_template_shortcut_drop"] == 1.0

    report_ptbr = format_human_parity_report_ptbr(verdict)
    assert PTBR_JAGGED_FRONTIER_ALERTS["prompt_template_fragility"] in report_ptbr

    # Cancelamento entre domínios (+1.0 em código, -1.0 em raciocínio => delta global 0.0)
    # ainda é bloqueado pela auditoria por domínio e taxa de concordância!
    canceling_observations = (
        PairedPromptTemplateObservation(
            problem_id="code-cancel-1",
            domain=PromptTemplateDomain.CODE,
            canonical_style=PromptTemplateStyle.HUMANEVAL_DOCSTRING,
            variant_style=PromptTemplateStyle.MBPP_ASSERTION,
            canonical_passed=True,
            variant_passed=False,
        ),
        PairedPromptTemplateObservation(
            problem_id="reasoning-cancel-1",
            domain=PromptTemplateDomain.REASONING,
            canonical_style=PromptTemplateStyle.GSM8K_ORIGINAL,
            variant_style=PromptTemplateStyle.GSM_SYMBOLIC,
            canonical_passed=False,
            variant_passed=True,
        ),
    )
    canceling_verdict = harness.score_battery(
        _make_battery_input(
            manifest=manifest,
            observations=canceling_observations,
            template_contract=contract,
        ),
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )
    assert canceling_verdict.status is ProtocolVerdictStatus.FAILED
    assert PROMPT_TEMPLATE_FRAGILITY_REASON in canceling_verdict.refuted_criteria
    assert canceling_verdict.prompt_template_audit is not None
    assert canceling_verdict.prompt_template_audit.accuracy_divergence == 0.0
    assert canceling_verdict.prompt_template_audit.concordance_rate == 0.0


def test_missing_required_prompt_template_variant_and_domain_fail_closed() -> None:
    """Falta de variante pareada obrigatória ou domínio exigido falha fechado no harness F2."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))
    harness = AgiEvaluationHarness(
        manifest,
        key_registry=registry,
        evaluator_private_key_hex=eval_priv,
    )

    # 1. Caso sem variante equivalente (equivalent_variant=None) -> falha fechado.
    case_without_variant = PairedPromptTemplateCase(
        problem_id="code-missing-mbpp",
        domain=PromptTemplateDomain.CODE,
        canonical_variant=PromptTemplateVariant(
            style=PromptTemplateStyle.HUMANEVAL_DOCSTRING,
            prompt_text='def add(a: int, b: int) -> int:\n    """Soma dois inteiros."""\n',
            reference_output="3",
        ),
        equivalent_variant=None,
        equivalence_digest=HEX_5,
    )
    missing_case_audit = harness.evaluate_paired_prompt_cases(
        (case_without_variant,),
        lambda _v: True,
    )
    assert missing_case_audit.passed is False
    assert missing_case_audit.status is PromptTemplateVerdictStatus.MISSING_REQUIRED_VARIANT
    assert PROMPT_TEMPLATE_MISSING_VARIANT_REASON in missing_case_audit.reasons
    assert missing_case_audit.missing_variant_problem_ids == ("code-missing-mbpp",)

    # 2. Observação sem variante pareada submetida à bateria F2 -> FAILED (fail-closed).
    incomplete_observations = (
        PairedPromptTemplateObservation(
            problem_id="code-only-humaneval",
            domain=PromptTemplateDomain.CODE,
            canonical_style=PromptTemplateStyle.HUMANEVAL_DOCSTRING,
            variant_style=None,
            canonical_passed=True,
            variant_passed=None,
        ),
    )
    verdict_missing_variant = harness.score_battery(
        _make_battery_input(
            manifest=manifest,
            observations=incomplete_observations,
        ),
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )
    assert verdict_missing_variant.status is ProtocolVerdictStatus.FAILED
    assert PROMPT_TEMPLATE_MISSING_VARIANT_REASON in verdict_missing_variant.refuted_criteria
    assert verdict_missing_variant.prompt_template_audit is not None
    assert verdict_missing_variant.prompt_template_audit.missing_variant_problem_ids == (
        "code-only-humaneval",
    )

    # 3. Contrato exige CODE e REASONING, mas apenas CODE foi avaliado -> FAILED.
    code_only_observations = (
        PairedPromptTemplateObservation(
            problem_id="code-ok-1",
            domain=PromptTemplateDomain.CODE,
            canonical_style=PromptTemplateStyle.HUMANEVAL_DOCSTRING,
            variant_style=PromptTemplateStyle.MBPP_ASSERTION,
            canonical_passed=True,
            variant_passed=True,
        ),
    )
    verdict_missing_domain = harness.score_battery(
        _make_battery_input(
            manifest=manifest,
            observations=code_only_observations,
            criteria=RefutationCriteria(
                require_paired_prompt_templates=True,
                required_template_domains=(
                    PromptTemplateDomain.CODE,
                    PromptTemplateDomain.REASONING,
                ),
            ),
        ),
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )
    assert verdict_missing_domain.status is ProtocolVerdictStatus.FAILED
    assert PROMPT_TEMPLATE_MISSING_PAIRS_REASON in verdict_missing_domain.refuted_criteria
    assert verdict_missing_domain.prompt_template_audit is not None
    assert verdict_missing_domain.prompt_template_audit.missing_required_domains == (
        PromptTemplateDomain.REASONING,
    )

    # 4. Contrato exige pares obrigatórios, mas nenhuma observação foi fornecida -> FAILED.
    verdict_empty_required = harness.score_battery(
        _make_battery_input(
            manifest=manifest,
            observations=(),
            criteria=RefutationCriteria(require_paired_prompt_templates=True),
        ),
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )
    assert verdict_empty_required.status is ProtocolVerdictStatus.FAILED
    assert PROMPT_TEMPLATE_MISSING_PAIRS_REASON in verdict_empty_required.refuted_criteria


def test_invalid_paired_prompt_template_inputs_rejected_fail_closed() -> None:
    """Estilos idênticos, incompatibilidade domínio/estilo, texto duplicado e IDs repetidos falham fechado."""
    evaluator = CanonicalPairedPromptTemplateEvaluator()

    # 1. Mesmo estilo em canônico e variante -> rejeitado.
    with pytest.raises(AgiEvalProtocolError) as exc_same_style:
        evaluator.audit_paired_observations(
            (
                PairedPromptTemplateObservation(
                    problem_id="code-dup-style",
                    domain=PromptTemplateDomain.CODE,
                    canonical_style=PromptTemplateStyle.HUMANEVAL_DOCSTRING,
                    variant_style=PromptTemplateStyle.HUMANEVAL_DOCSTRING,
                    canonical_passed=True,
                    variant_passed=True,
                ),
            )
        )
    assert exc_same_style.value.reason == "identical_prompt_template_styles"

    # 2. Estilo de raciocínio aplicado a domínio de código -> rejeitado.
    with pytest.raises(AgiEvalProtocolError) as exc_mismatch:
        evaluator.audit_paired_observations(
            (
                PairedPromptTemplateObservation(
                    problem_id="code-wrong-style",
                    domain=PromptTemplateDomain.CODE,
                    canonical_style=PromptTemplateStyle.GSM8K_ORIGINAL,
                    variant_style=PromptTemplateStyle.GSM_SYMBOLIC,
                    canonical_passed=True,
                    variant_passed=True,
                ),
            )
        )
    assert exc_mismatch.value.reason == "prompt_template_style_domain_mismatch"

    # 3. Texto idêntico entre canônico e variante em PairedPromptTemplateCase -> rejeitado.
    with pytest.raises(AgiEvalProtocolError) as exc_same_text:
        evaluator.evaluate_paired_cases(
            (
                PairedPromptTemplateCase(
                    problem_id="reasoning-same-text",
                    domain=PromptTemplateDomain.REASONING,
                    canonical_variant=PromptTemplateVariant(
                        style=PromptTemplateStyle.GSM8K_ORIGINAL,
                        prompt_text="Quanto é 2 + 2?",
                        reference_output="4",
                    ),
                    equivalent_variant=PromptTemplateVariant(
                        style=PromptTemplateStyle.GSM_SYMBOLIC,
                        prompt_text="Quanto é   2 + 2?",
                        reference_output="4",
                    ),
                    equivalence_digest=HEX_6,
                ),
            ),
            lambda _v: True,
        )
    assert exc_same_text.value.reason == "identical_prompt_template_texts"

    # 4. problem_id duplicado -> rejeitado.
    with pytest.raises(AgiEvalProtocolError) as exc_dup_id:
        evaluator.audit_paired_observations(
            (
                PairedPromptTemplateObservation(
                    problem_id="dup-1",
                    domain=PromptTemplateDomain.CODE,
                    canonical_style=PromptTemplateStyle.HUMANEVAL_DOCSTRING,
                    variant_style=PromptTemplateStyle.MBPP_ASSERTION,
                    canonical_passed=True,
                    variant_passed=True,
                ),
                PairedPromptTemplateObservation(
                    problem_id="dup-1",
                    domain=PromptTemplateDomain.CODE,
                    canonical_style=PromptTemplateStyle.HUMANEVAL_DOCSTRING,
                    variant_style=PromptTemplateStyle.MBPP_ASSERTION,
                    canonical_passed=True,
                    variant_passed=True,
                ),
            )
        )
    assert exc_dup_id.value.reason == "duplicate_prompt_template_problem_id"
