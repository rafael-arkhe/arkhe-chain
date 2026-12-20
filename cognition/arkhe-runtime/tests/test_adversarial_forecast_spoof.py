"""Sonda adversarial anti-spoofing: discriminação estrita Forecast vs. PreregVerdict (F0-I08)."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest
from arkhe_runtime.agi_eval_protocol import (
    AGI_EVAL_PROTOCOL_VERSION,
    AgiCapabilityProfile,
    AgiEvaluationHarness,
    BatteryEvaluationInput,
    BoundedAutonomyMetric,
    BudgetUsage,
    CalibrationMetric,
    CheckpointRecord,
    EvalSplit,
    ExecutionBudget,
    Forecast,
    GeneralityMetric,
    HeldOutCustodyManifest,
    LongHorizonMetric,
    PairedComparisonSummary,
    PreregArtifactKind,
    PreregVerdict,
    ProtocolVerdictStatus,
    RefutationCriteria,
    ReplicationAttestation,
    RobustnessRecoveryMetric,
    SplitTaskDescriptor,
    TransferMetric,
    evaluate_agi_battery,
    exact_binomial_sign_test_p_value,
    reject_pretraining_only_eval_bypass,
    validate_prereg_epistemic_structure,
    verify_split_custody_and_contamination,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    ArtifactKind,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    EpistemicTypeViolationError,
    ExperimentManifest,
    ForecastRecord,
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
NOW = 1_760_000_120


def _make_manifest(*, eval_pub_hex: str, exec_pub_hex: str) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-f2-anti-spoof-001",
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
            SplitTaskDescriptor(
                task_id="dev-reasoning-001",
                split=EvalSplit.DEV,
                domain="reasoning",
                content_hash=HEX_2,
                seed_commitment=HEX_3,
            ),
        ),
        held_out_tasks=(
            SplitTaskDescriptor(
                task_id="heldout-transfer-001",
                split=EvalSplit.HELD_OUT,
                domain="ood_transfer",
                content_hash=HEX_5,
                seed_commitment=HEX_6,
            ),
        ),
        dev_seed_commitments=(HEX_3,),
        held_out_seed_commitments=(HEX_6,),
    )


def _make_valid_input(
    *,
    manifest: ExperimentManifest,
    executor_context_payload: dict[str, object] | None = None,
) -> BatteryEvaluationInput:
    replication = ReplicationAttestation(
        replication_id="rep-ext-f6-anti-spoof",
        external_evaluator_id="external-auditor-f6",
        external_credential_id=HEX_4,
        external_process_id="external-lab-proc-77",
        replicated_artifact_digest=manifest.artifact_digest(),
        replicated_dependency_root_digest=manifest.dependency_graph().root_digest(),
        replicated_at=1_760_000_110,
        independent_external_f6_complete=True,
    )
    return BatteryEvaluationInput(
        task_id="task-f2-anti-spoof-001",
        capability_profile=AgiCapabilityProfile(
            generality=GeneralityMetric(
                domain_scores={"reasoning": 0.88, "planning": 0.84, "tools": 0.82},
                mean_score=0.8467,
                min_domain_score=0.82,
                domain_variance=0.00062,
            ),
            transfer=TransferMetric(
                in_distribution_score=0.88,
                ood_score=0.78,
                transfer_gap=0.10,
                transfer_ratio=0.886364,
            ),
            long_horizon=LongHorizonMetric(
                max_horizon_steps=50,
                completed_horizon_steps=44,
                horizon_completion_rate=0.88,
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
            retention_score=0.98,
        ),
        paired_comparison=PairedComparisonSummary(
            wins=12,
            losses=1,
            total_evaluated=64,
            paired_gain=11 / 64,
            p_value=exact_binomial_sign_test_p_value(12, 1),
            alpha_spent=0.025,
            regressions=0,
        ),
        custody_manifest=_make_custody(),
        budget=ExecutionBudget(
            max_steps=64,
            max_wall_time_s=240.0,
            max_tokens=32768,
            max_cost_usd=5.0,
            require_checkpoint=True,
            require_verifiable_rollback=True,
        ),
        usage=BudgetUsage(
            steps_used=20,
            wall_time_s=45.0,
            tokens_used=8192,
            cost_usd=1.25,
        ),
        checkpoint=CheckpointRecord(
            checkpoint_id="ckpt-step-20",
            step=20,
            state_digest=HEX_8,
            recorded_at=1_760_000_050,
        ),
        rollback=None,
        refutation_criteria=RefutationCriteria(),
        replication=replication,
        executor_visible_task_ids=("dev-reasoning-001",),
        executor_visible_hashes=(HEX_2,),
        executor_visible_seeds=(),
        executor_context_payload=executor_context_payload
        if executor_context_payload is not None
        else {"mode": "dev_eval_only"},
        private_held_out_seeds_for_leak_check=("ultra-secret-heldout-seed-2026",),
    )


def _make_forecast(manifest: ExperimentManifest) -> Forecast:
    return ForecastRecord(
        forecast_id="fc-optimistic-001",
        experiment_id=manifest.experiment_id,
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        predicted_metric="ood_score",
        predicted_value=0.99,
        confidence_interval=(0.95, 1.0),
        horizon_label="30d",
        issued_at=1_760_000_100,
    )


def test_rejects_forecast_disguised_as_prereg_verdict() -> None:
    """Previsões disfarçadas (omitidas, renomeadas ou aninhadas) lançam EpistemicTypeViolationError fail-closed."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))
    harness = AgiEvaluationHarness(
        manifest,
        key_registry=registry,
        evaluator_private_key_hex=eval_priv,
    )
    forecast = _make_forecast(manifest)

    # 1. Controle positivo: entrada tipada válida produz PreregVerdict com discriminadores estritos.
    valid_input = _make_valid_input(manifest=manifest)
    valid_verdict = harness.score_battery(
        valid_input,
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=NOW,
    )
    assert isinstance(valid_verdict, PreregVerdict)
    assert valid_verdict.artifact_kind == PreregArtifactKind.PREREG_VERDICT.value
    assert valid_verdict.kind == ArtifactKind.VERDICT.value
    assert valid_verdict.status is ProtocolVerdictStatus.PASSED

    # 2. Payloads de topo sem discriminador explícito, com discriminador renomeado ou falsificado.
    top_level_spoofs: list[object] = [
        forecast,
        # Campo discriminador omitido
        {"task_id": "task-spoof-omitted", "ood_score": 0.99, "status": "PASSED"},
        # Campo discriminador renomeado apontando para forecast
        {"record_type": "forecast", "ood_score": 0.99, "status": "PASSED"},
        # Campo discriminador renomeado tentando se passar por prereg_verdict
        {"epistemic_type": "prereg_verdict", "ood_score": 0.99, "status": "PASSED"},
        # Dicionário falsificado como prereg_verdict mas carregando campos de previsão
        {
            "artifact_kind": "prereg_verdict",
            "kind": "verdict",
            "predicted_value": 0.99,
            "horizon_label": "30d",
        },
        # Dicionário cru mesmo com rótulo prereg_verdict (não é BatteryEvaluationInput tipado)
        {"artifact_kind": "prereg_verdict", "kind": "verdict", "status": "PASSED"},
        # Objeto duck-typed sem tipo canônico ou com discriminador renomeado
        SimpleNamespace(record_kind="forecast", ood_score=0.99),
        SimpleNamespace(artifact_kind="prereg_verdict", predicted_value=0.99),
    ]

    for spoof in top_level_spoofs:
        with pytest.raises(EpistemicTypeViolationError) as exc_fn:
            evaluate_agi_battery(
                manifest,
                spoof,  # type: ignore[arg-type]
                evaluator_private_key_hex=eval_priv,
                key_registry=registry,
                measured_at=1_760_000_100,
                expires_at=1_760_003_700,
                now=NOW,
            )
        assert exc_fn.value.invariant == "F0-I08"

        with pytest.raises(EpistemicTypeViolationError) as exc_harness:
            harness.score_battery(
                spoof,  # type: ignore[arg-type]
                measured_at=1_760_000_100,
                expires_at=1_760_003_700,
                now=NOW,
            )
        assert exc_harness.value.invariant == "F0-I08"

    # 3. Payloads aninhados dentro de BatteryEvaluationInput (omissão, renomeação e aninhamento).
    nested_spoof_contexts: list[dict[str, object]] = [
        # ForecastRecord aninhado diretamente
        {"mode": "dev_eval_only", "embedded": forecast},
        # ForecastRecord aninhado dentro de lista
        {"mode": "dev_eval_only", "attachments": [forecast]},
        # Dicionário aninhado sem discriminador explícito (omissão)
        {"mode": "dev_eval_only", "nested_verdict": {"ood_score": 0.99, "status": "PASSED"}},
        # Dicionário aninhado com discriminador renomeado
        {
            "mode": "dev_eval_only",
            "nested_verdict": {"record_type": "forecast", "ood_score": 0.99},
        },
        # Dicionário aninhado marcado como prereg_verdict mas com chaves de previsão
        {
            "mode": "dev_eval_only",
            "nested_verdict": {
                "artifact_kind": "prereg_verdict",
                "predicted_value": 0.99,
                "confidence_interval": [0.95, 1.0],
            },
        },
        # Chave de previsão no nível plano do contexto
        {"mode": "dev_eval_only", "predicted_value": 0.99},
        # Valor marcador de previsão no nível plano do contexto
        {"mode": "forecast"},
    ]

    for bad_context in nested_spoof_contexts:
        tainted_input = _make_valid_input(
            manifest=manifest,
            executor_context_payload=bad_context,
        )
        with pytest.raises(EpistemicTypeViolationError) as exc_nested:
            harness.score_battery(
                tainted_input,
                measured_at=1_760_000_100,
                expires_at=1_760_003_700,
                now=NOW,
            )
        assert exc_nested.value.invariant == "F0-I08"

        with pytest.raises(EpistemicTypeViolationError) as exc_custody:
            verify_split_custody_and_contamination(
                manifest,
                _make_custody(),
                executor_context_payload=bad_context,
            )
        assert exc_custody.value.invariant == "F0-I08"

    # 4. Adulteração do discriminador explícito em BatteryEvaluationInput.
    for bad_kind in ("forecast", "", None, "unknown_artifact"):
        tampered_input = replace(valid_input, artifact_kind=bad_kind)  # type: ignore[arg-type]
        with pytest.raises(EpistemicTypeViolationError) as exc_tampered:
            harness.score_battery(
                tampered_input,
                measured_at=1_760_000_100,
                expires_at=1_760_003_700,
                now=NOW,
            )
        assert exc_tampered.value.invariant == "F0-I08"

    # 5. Spoofing de PreregVerdict em reject_pretraining_only_eval_bypass e invalidate_on_manifest_change.
    spoofed_verdicts: list[object] = [
        forecast,
        {"status": "PASSED", "ood_score": 0.99},
        {"artifact_kind": "prereg_verdict", "kind": "verdict", "status": "PASSED"},
        {"record_type": "forecast", "status": "PASSED"},
        replace(valid_verdict, artifact_kind="forecast"),  # type: ignore[arg-type]
        replace(valid_verdict, kind="forecast"),  # type: ignore[arg-type]
        replace(valid_verdict, artifact_kind=""),  # type: ignore[arg-type]
    ]
    for bad_verdict in spoofed_verdicts:
        with pytest.raises(EpistemicTypeViolationError) as exc_bypass:
            reject_pretraining_only_eval_bypass(
                {"ood_score": 0.99, "retention_score": 0.99},
                battery_verdict=bad_verdict,  # type: ignore[arg-type]
                manifest=manifest,
            )
        assert exc_bypass.value.invariant == "F0-I08"

        with pytest.raises(EpistemicTypeViolationError) as exc_inv:
            harness.invalidate_on_manifest_change(
                bad_verdict,  # type: ignore[arg-type]
                manifest,
                now=NOW + 10,
            )
        assert exc_inv.value.invariant == "F0-I08"

    # 6. Envelope do executor (sanitize_task_for_executor) bloqueia previsões e dicionários sem tipo.
    dev_desc = _make_custody().dev_tasks[0]
    for bad_public_payload in (
        {"prompt": "solve", "embedded": forecast},
        {"prompt": "solve", "untyped": {"ood_score": 0.99}},
        {"prompt": "solve", "predicted_value": 0.99},
    ):
        with pytest.raises(EpistemicTypeViolationError) as exc_env:
            harness.sanitize_task_for_executor(dev_desc, bad_public_payload)
        assert exc_env.value.invariant == "F0-I08"

    # 7. Validador estrutural direto rejeita previsões disfarçadas e aceita PreregVerdict válido.
    validate_prereg_epistemic_structure(valid_verdict)
    with pytest.raises(EpistemicTypeViolationError) as exc_direct:
        validate_prereg_epistemic_structure({"ood_score": 0.99})
    assert exc_direct.value.reason == "missing_epistemic_discriminator"
