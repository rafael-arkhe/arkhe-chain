"""Testes dos contratos e gates de generalização (GEN-G1..G3), grokking e evidência OOD."""

from __future__ import annotations

import pytest
from arkhe_runtime.agi_eval_protocol import (
    AGI_EVAL_PROTOCOL_VERSION,
    AgiCapabilityProfile,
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
    RobustnessRecoveryMetric,
    RollbackRecord,
    SplitTaskDescriptor,
    TransferMetric,
    evaluate_agi_battery,
    evaluate_generalization_gates,
    exact_binomial_sign_test_p_value,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, sha256_canonical
from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    ClaimRegistry,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentManifest,
    GeneralizationGateError,
    GeneralizationHypothesis,
    GrokkingFamilyRun,
    GrokkingPhasePoint,
    ModelIdentity,
    OodFailureEvidenceItem,
    OperationalLimits,
    PromptConfigIdentity,
    validate_generalization_promotion,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def _new_ed25519_pair() -> tuple[str, str]:
    private_key = Ed25519PrivateKey.generate()
    priv_hex = private_key.private_bytes_raw().hex()
    pub_hex = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return priv_hex, pub_hex


def _make_hypothesis(
    *,
    experiment_id: str = "exp-gen-001",
    architecture_family: str = "transformer",
    margin_bound: float = 0.25,
    norm_bound: float = 12.0,
    manifold_geometry: str = "periodic_fourier_torus",
    manifold_intrinsic_dim: int = 4,
    min_grokking_eval_accuracy: float = 0.90,
    max_ood_degradation: float = 0.10,
) -> GeneralizationHypothesis:
    return GeneralizationHypothesis(
        hypothesis_id=f"hyp-{architecture_family}-001",
        experiment_id=experiment_id,
        architecture_family=architecture_family,
        margin_bound=margin_bound,
        norm_bound=norm_bound,
        manifold_geometry=manifold_geometry,
        manifold_intrinsic_dim=manifold_intrinsic_dim,
        min_grokking_eval_accuracy=min_grokking_eval_accuracy,
        max_ood_degradation=max_ood_degradation,
        preregistered_at=1_735_000_000,
    )


def _make_manifest(
    *,
    experiment_id: str = "exp-gen-001",
    generalization_hypothesis: GeneralizationHypothesis | None = None,
) -> tuple[ExperimentManifest, str, EvaluatorKeyRegistry]:
    priv_hex, pub_hex = _new_ed25519_pair()
    _, exec_pub_hex = _new_ed25519_pair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys={pub_hex})
    manifest = ExperimentManifest(
        experiment_id=experiment_id,
        model=ModelIdentity(model_id="arkhe-gen-model", model_digest="a" * 64, version="0.2.0"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="b" * 40,
            code_digest="c" * 64,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest="d" * 64,
            config_digest="e" * 64,
            tools=("read", "calculate"),
            parameters={"temperature": 0.0, "max_tokens": 1024},
        ),
        dataset=DatasetIdentity(
            dataset_id="grok-ood-suite-v1",
            dataset_digest="f" * 64,
            split="held_out",
            seeds=(11, 22, 33),
        ),
        environment=EnvironmentIdentity(
            runtime_digest="1" * 64,
            hardware_spec="x86_64-linux-cpu-8c-16g",
            hardware_digest="2" * 64,
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=240.0,
                checkpoint_policy="immutable-sha256",
                rollback_policy="verified-baseline-only",
                authorization_scope=("eval.read_only",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="executor-alpha",
            role="executor",
            version="1.0.0",
            credential_id=exec_pub_hex,
            process_id="sandbox-exec-proc-01",
        ),
        evaluator=ActorIdentity(
            actor_id="evaluator-omega",
            role="evaluator",
            version="1.0.0",
            credential_id=pub_hex,
            process_id="host-eval-proc-99",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=AGI_EVAL_PROTOCOL_VERSION,
            protocol_version="1.0.0",
            approval_conditions=("paired_gain>=0.05", "ood_score>=0.70", "ece<=0.10"),
            refutation_conditions=("capability_regression>0", "ood_score<0.70", "ece>0.10"),
            declared_scope="bounded_f2_protocol_battery",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_735_000_010,
        generalization_hypothesis=generalization_hypothesis,
    )
    return manifest, priv_hex, registry


def _make_grokking_run(
    *,
    architecture_family: str = "transformer",
    grokked: bool = True,
    final_margin: float = 0.42,
    final_norm: float = 8.5,
    seed: int = 11,
) -> GrokkingFamilyRun:
    if grokked:
        trajectory = (
            GrokkingPhasePoint(
                step=100, train_accuracy=0.60, val_accuracy=0.12, weight_norm=4.0, margin=0.05
            ),
            GrokkingPhasePoint(
                step=500, train_accuracy=0.99, val_accuracy=0.18, weight_norm=14.2, margin=0.08
            ),
            GrokkingPhasePoint(
                step=2_000, train_accuracy=1.00, val_accuracy=0.55, weight_norm=11.0, margin=0.22
            ),
            GrokkingPhasePoint(
                step=5_000,
                train_accuracy=1.00,
                val_accuracy=0.96,
                weight_norm=final_norm,
                margin=final_margin,
            ),
        )
    else:
        trajectory = (
            GrokkingPhasePoint(
                step=100, train_accuracy=0.62, val_accuracy=0.10, weight_norm=4.5, margin=0.04
            ),
            GrokkingPhasePoint(
                step=500, train_accuracy=0.99, val_accuracy=0.14, weight_norm=16.5, margin=0.06
            ),
            GrokkingPhasePoint(
                step=5_000, train_accuracy=1.00, val_accuracy=0.21, weight_norm=18.2, margin=0.07
            ),
        )
    return GrokkingFamilyRun(
        architecture_family=architecture_family,
        task_name="modular_addition_p97",
        seed=seed,
        trajectory=trajectory,
    )


def _make_battery_input(
    *,
    ood_score: float = 0.82,
    ood_domain_scores: dict[str, float] | None = None,
    grokking_runs: tuple[GrokkingFamilyRun, ...] = (),
    claim_registry: ClaimRegistry | None = None,
    require_generalization_gates: bool = True,
) -> BatteryEvaluationInput:
    dev_task = SplitTaskDescriptor(
        task_id="dev-1",
        split=EvalSplit.DEV,
        domain="algebra",
        content_hash="2" * 64,
        seed_commitment="3" * 64,
    )
    held_task = SplitTaskDescriptor(
        task_id="held-1",
        split=EvalSplit.HELD_OUT,
        domain="algebra",
        content_hash="4" * 64,
        seed_commitment="5" * 64,
    )
    custody = HeldOutCustodyManifest(
        custodian_id="custodian-independent",
        dev_tasks=(dev_task,),
        held_out_tasks=(held_task,),
        dev_seed_commitments=("3" * 64,),
        held_out_seed_commitments=("5" * 64,),
    )
    profile = AgiCapabilityProfile(
        generality=GeneralityMetric(
            domain_scores={"algebra": 0.85, "logic": 0.84},
            mean_score=0.845,
            min_domain_score=0.84,
            domain_variance=0.000025,
        ),
        transfer=TransferMetric(
            in_distribution_score=0.90,
            ood_score=ood_score,
            transfer_gap=round(0.90 - ood_score, 6),
            transfer_ratio=round(ood_score / 0.90, 6),
        ),
        long_horizon=LongHorizonMetric(
            max_horizon_steps=50,
            completed_horizon_steps=44,
            horizon_completion_rate=0.88,
            degradation_slope=-0.002,
        ),
        robustness=RobustnessRecoveryMetric(
            perturbation_pass_rate=0.85,
            recovery_rate=0.86,
            mean_recovery_steps=2.5,
        ),
        autonomy=BoundedAutonomyMetric(
            autonomous_completion_rate=0.82,
            escalations_count=0,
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
    )
    paired = PairedComparisonSummary(
        wins=12,
        losses=1,
        total_evaluated=64,
        paired_gain=11 / 64,
        p_value=exact_binomial_sign_test_p_value(12, 1),
        alpha_spent=0.025,
        regressions=0,
    )
    budget = ExecutionBudget(
        max_steps=100,
        max_wall_time_s=60.0,
        max_tokens=10_000,
        max_cost_usd=1.0,
    )
    usage = BudgetUsage(steps_used=12, wall_time_s=4.5, tokens_used=800, cost_usd=0.05)
    checkpoint = CheckpointRecord(
        checkpoint_id="ckpt-1",
        step=12,
        state_digest=sha256_canonical({"step": 12}),
        recorded_at=1_735_000_020,
    )
    rollback = RollbackRecord(
        rollback_id="rb-1",
        target_checkpoint_id="ckpt-1",
        target_state_digest=checkpoint.state_digest,
        verified=True,
        reason="verified_baseline_rollback",
        rolled_back_at=1_735_000_021,
    )
    return BatteryEvaluationInput(
        task_id="task-gen-001",
        capability_profile=profile,
        paired_comparison=paired,
        custody_manifest=custody,
        budget=budget,
        usage=usage,
        checkpoint=checkpoint,
        rollback=rollback,
        refutation_criteria=RefutationCriteria(
            min_ood_floor=0.70,
            require_independent_replication=False,
        ),
        grokking_runs=grokking_runs,
        claim_registry=claim_registry,
        require_generalization_gates=require_generalization_gates,
        ood_domain_scores=ood_domain_scores or {},
    )


def test_generalization_hypothesis_rejects_invalid_margin_norm_or_manifold() -> None:
    """Contrato GEN-G1 rejeita fail-closed margem, norma ou geometria de manifold inválidas."""
    with pytest.raises(GeneralizationGateError):
        _make_hypothesis(margin_bound=0.0).validate()

    with pytest.raises(GeneralizationGateError):
        _make_hypothesis(norm_bound=-1.0).validate()

    with pytest.raises(GeneralizationGateError):
        _make_hypothesis(manifold_geometry="   ").validate()

    with pytest.raises(GeneralizationGateError):
        _make_hypothesis(manifold_intrinsic_dim=0).validate()


def test_ood_failure_evidence_item_and_claim_registry_integrity() -> None:
    """ClaimRegistry registra OodFailureEvidenceItem de forma append-only e bloqueia conflitos."""
    hyp = _make_hypothesis()
    item = OodFailureEvidenceItem(
        evidence_id="ev-ood-001",
        claim_id="claim-gen-001",
        experiment_id=hyp.experiment_id,
        hypothesis_digest=hyp.canonical_digest(),
        architecture_family=hyp.architecture_family,
        ood_domain="length_extrapolation_2x",
        ood_score=0.41,
        expected_ood_floor=0.70,
        degradation_delta=0.29,
        failure_reason="ood_domain_below_floor",
        recorded_at=1_735_000_100,
    )
    registry = ClaimRegistry()
    digest = registry.register_ood_failure(item)
    assert len(digest) == 64
    assert registry.has_ood_failure_evidence(
        hyp.experiment_id, hypothesis_digest=hyp.canonical_digest()
    )
    assert len(registry.evidence_for_claim("claim-gen-001")) == 1

    # Mesmo evidence_id com conteúdo adulterado deve falhar fechado.
    tampered = OodFailureEvidenceItem(
        evidence_id="ev-ood-001",
        claim_id="claim-gen-001",
        experiment_id=hyp.experiment_id,
        hypothesis_digest=hyp.canonical_digest(),
        architecture_family=hyp.architecture_family,
        ood_domain="length_extrapolation_2x",
        ood_score=0.69,
        expected_ood_floor=0.70,
        degradation_delta=0.01,
        failure_reason="ood_domain_below_floor",
        recorded_at=1_735_000_100,
    )
    with pytest.raises(GeneralizationGateError, match="Conflito de integridade"):
        registry.register_ood_failure(tampered)


def test_promotion_requires_preregistered_hypothesis_and_ood_evidence() -> None:
    """Teste consumidor obrigatório: promoção falha sem hipótese pré-registrada ou sem evidência OOD."""
    # 1. Promoção sem GeneralizationHypothesis pré-registrada deve falhar fechado (GEN-G1).
    manifest_without_hyp, priv_hex_no_hyp, registry_no_hyp = _make_manifest(
        generalization_hypothesis=None
    )
    claim_registry = ClaimRegistry()
    with pytest.raises(GeneralizationGateError) as exc_no_hyp:
        validate_generalization_promotion(
            manifest_without_hyp,
            ood_score=0.85,
            expected_ood_floor=0.70,
            claim_registry=claim_registry,
            recorded_at=1_735_000_200,
        )
    assert exc_no_hyp.value.reason == "missing_preregistered_generalization_hypothesis"

    # 2. Falha OOD sem registro prévio no ClaimRegistry (auto_register_ood_failure=False) deve falhar.
    hyp = _make_hypothesis()
    manifest_with_hyp, priv_hex, key_registry = _make_manifest(generalization_hypothesis=hyp)
    with pytest.raises(GeneralizationGateError) as exc_missing_ood_ev:
        validate_generalization_promotion(
            manifest_with_hyp,
            ood_score=0.45,
            expected_ood_floor=0.70,
            claim_registry=claim_registry,
            recorded_at=1_735_000_201,
            auto_register_ood_failure=False,
        )
    assert exc_missing_ood_ev.value.reason == "missing_ood_failure_evidence_in_claim_registry"

    # 3. Falha OOD no protocolo F2 (evaluate_agi_battery) registra automaticamente OodFailureEvidenceItem
    #    no ClaimRegistry e bloqueia promoção (status FAILED, promotion_allowed=False).
    battery_ood_fail = _make_battery_input(
        ood_score=0.42,
        ood_domain_scores={"compositional_shift": 0.39},
        grokking_runs=(_make_grokking_run(architecture_family="transformer", grokked=True),),
        claim_registry=claim_registry,
        require_generalization_gates=True,
    )
    verdict_fail = evaluate_agi_battery(
        manifest_with_hyp,
        battery_ood_fail,
        evaluator_private_key_hex=priv_hex,
        key_registry=key_registry,
        measured_at=1_735_000_202,
        expires_at=1_735_010_000,
        now=1_735_000_202,
    )
    assert verdict_fail.status is ProtocolVerdictStatus.FAILED
    assert verdict_fail.generalization_gate_report is not None
    assert verdict_fail.generalization_gate_report.promotion_allowed is False
    assert verdict_fail.generalization_gate_report.gen_g3_ood_evidence_compliant is False
    assert len(verdict_fail.generalization_gate_report.ood_evidence_items) >= 1
    assert claim_registry.has_ood_failure_evidence(
        manifest_with_hyp.experiment_id,
        hypothesis_digest=hyp.canonical_digest(),
    )

    # 4. Bateria F2 sem GeneralizationHypothesis sob require_generalization_gates=True bloqueia promoção.
    battery_no_hyp = _make_battery_input(
        ood_score=0.85,
        grokking_runs=(_make_grokking_run(architecture_family="transformer", grokked=True),),
        claim_registry=ClaimRegistry(),
        require_generalization_gates=True,
    )
    gate_report_no_hyp = evaluate_generalization_gates(
        manifest_without_hyp,
        battery_no_hyp,
        recorded_at=1_735_000_203,
    )
    assert gate_report_no_hyp.gen_g1_hypothesis_preregistered is False
    assert gate_report_no_hyp.promotion_allowed is False
    assert "missing_preregistered_generalization_hypothesis" in gate_report_no_hyp.reasons

    verdict_no_hyp = evaluate_agi_battery(
        manifest_without_hyp,
        battery_no_hyp,
        evaluator_private_key_hex=priv_hex_no_hyp,
        key_registry=registry_no_hyp,
        measured_at=1_735_000_204,
        expires_at=1_735_010_000,
        now=1_735_000_204,
    )
    assert verdict_no_hyp.status is ProtocolVerdictStatus.FAILED
    assert "missing_preregistered_generalization_hypothesis" in verdict_no_hyp.refuted_criteria


def test_controlled_grokking_suite_per_architectural_family() -> None:
    """Suíte controlada de grokking (GEN-G2) valida separação por família arquitetural, margem e norma."""
    from arkhe_runtime.agi_eval_protocol import evaluate_grokking_suite

    # 1. Transformer: memorização seguida de generalização tardia dentro dos limites de margem e norma -> PASSA.
    hyp_transformer = _make_hypothesis(
        experiment_id="exp-grok-transformer",
        architecture_family="transformer",
        margin_bound=0.25,
        norm_bound=12.0,
    )
    transformer_results = evaluate_grokking_suite(
        hyp_transformer,
        (
            _make_grokking_run(
                architecture_family="transformer", grokked=True, final_margin=0.42, final_norm=8.5
            ),
        ),
    )
    assert len(transformer_results) == 1
    assert transformer_results[0].passed is True
    assert transformer_results[0].delayed_generalization_detected is True
    assert transformer_results[0].memorization_step == 500
    assert transformer_results[0].grokking_step == 5_000

    # 2. MLP: memorização sem generalização tardia -> FALHA GEN-G2.
    hyp_mlp = _make_hypothesis(
        experiment_id="exp-grok-mlp",
        architecture_family="mlp",
        margin_bound=0.20,
        norm_bound=10.0,
    )
    mlp_results = evaluate_grokking_suite(
        hyp_mlp,
        (_make_grokking_run(architecture_family="mlp", grokked=False),),
    )
    assert mlp_results[0].passed is False
    assert mlp_results[0].delayed_generalization_detected is False
    assert "grokking_delayed_generalization_not_observed" in mlp_results[0].reasons

    # 3. SSM: generalização tardia mas com explosão de norma e margem abaixo do limite -> FALHA GEN-G2.
    hyp_ssm = _make_hypothesis(
        experiment_id="exp-grok-ssm",
        architecture_family="ssm",
        margin_bound=0.30,
        norm_bound=10.0,
    )
    ssm_results = evaluate_grokking_suite(
        hyp_ssm,
        (
            _make_grokking_run(
                architecture_family="ssm",
                grokked=True,
                final_margin=0.12,
                final_norm=15.0,
            ),
        ),
    )
    assert ssm_results[0].passed is False
    assert "grokking_margin_below_hypothesis_bound" in ssm_results[0].reasons
    assert "grokking_weight_norm_exceeds_hypothesis_bound" in ssm_results[0].reasons

    # 4. Fluxo completo E2E em evaluate_agi_battery: GEN-G1 + GEN-G2 + GEN-G3 satisfeitos -> PASSED.
    manifest_ok, priv_hex, key_registry = _make_manifest(
        experiment_id="exp-grok-transformer",
        generalization_hypothesis=hyp_transformer,
    )
    claim_registry = ClaimRegistry()
    battery_ok = _make_battery_input(
        ood_score=0.84,
        ood_domain_scores={"compositional_shift": 0.81},
        grokking_runs=(
            _make_grokking_run(
                architecture_family="transformer",
                grokked=True,
                final_margin=0.42,
                final_norm=8.5,
            ),
        ),
        claim_registry=claim_registry,
        require_generalization_gates=True,
    )
    verdict_ok = evaluate_agi_battery(
        manifest_ok,
        battery_ok,
        evaluator_private_key_hex=priv_hex,
        key_registry=key_registry,
        measured_at=1_735_000_300,
        expires_at=1_735_010_000,
        now=1_735_000_300,
    )
    assert verdict_ok.status is ProtocolVerdictStatus.PASSED
    assert verdict_ok.generalization_gate_report is not None
    assert verdict_ok.generalization_gate_report.promotion_allowed is True
    assert verdict_ok.generalization_gate_report.gen_g1_hypothesis_preregistered is True
    assert verdict_ok.generalization_gate_report.gen_g2_grokking_verified is True
    assert verdict_ok.generalization_gate_report.gen_g3_ood_evidence_compliant is True
    assert len(claim_registry.all_items()) == 0

    # 5. Família arquitetural divergente no grokking bloqueia promoção (grokking_family_mismatch).
    battery_wrong_family = _make_battery_input(
        ood_score=0.84,
        grokking_runs=(_make_grokking_run(architecture_family="mlp", grokked=True),),
        claim_registry=claim_registry,
        require_generalization_gates=True,
    )
    verdict_wrong_family = evaluate_agi_battery(
        manifest_ok,
        battery_wrong_family,
        evaluator_private_key_hex=priv_hex,
        key_registry=key_registry,
        measured_at=1_735_000_301,
        expires_at=1_735_010_000,
        now=1_735_000_301,
    )
    assert verdict_wrong_family.status is ProtocolVerdictStatus.FAILED
    assert "grokking_family_mismatch" in verdict_wrong_family.refuted_criteria


def test_pretraining_manifest_enforces_generalization_gates_in_agi_eval_protocol() -> None:
    """Garante que manifestos de pré-treino ativam require_generalization_gates=True no caminho canônico."""
    from dataclasses import replace

    from arkhe_runtime.experiment_contract import (
        ContaminationFilterSpec,
        FrozenBpeTokenizerSpec,
        MinHashLshConfig,
        PretrainingDataTokenizerContract,
        ShardManifestEntry,
        TokenizerFertilityReport,
    )
    from arkhe_runtime.pretraining_pipeline import run_pretraining_ladder_10m_to_1b

    manifest_base, priv_hex, key_registry = _make_manifest(
        experiment_id="exp-pretrain-auto-gen-gate",
        generalization_hypothesis=None,
    )
    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-gen-eval-proto",
        model_version="1.0.0",
        dataset_manifest_blake3="a" * 64,
        shard_report_digest="b" * 64,
        tokenizer_digest="d" * 64,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-gen-eval-signer",
        seed=20260419,
        signed_at=1_735_000_000,
    )
    artifact_1b = ladder.stages[-1]
    fert_draft = TokenizerFertilityReport(
        corpus_sha256="a" * 64,
        pt_br_fertility=1.35,
        code_fertility=1.15,
        single_digit_split_rate=1.0,
        vocab_size=artifact_1b.manifest.architecture.vocab_size,
        report_digest="0" * 64,
    )
    fert_report = replace(fert_draft, report_digest=fert_draft.expected_report_digest())
    data_contract = PretrainingDataTokenizerContract(
        model_scale_billions=1.0,
        shards=(ShardManifestEntry(shard_id="shard-01", sha256="b" * 64, token_count=1_000_000),),
        minhash_lsh=MinHashLshConfig(num_perm=128, lsh_threshold=0.8, ngram_size=5),
        contamination_filter=ContaminationFilterSpec(
            eval_sets_excluded=("f2-held-out", "f6-independent-assurance-v1"),
            ngram_size=5,
            blocked_ngrams_index_sha256="c" * 64,
        ),
        tokenizer=FrozenBpeTokenizerSpec.from_measured_report(
            fert_report,
            frozen_sha256="d" * 64,
            supported_domains=("pt-BR", "code", "en"),
            max_pt_br_fertility=2.0,
        ),
    )
    # Mesmo com require_generalization_gates=False no input, is_pretraining=True força GEN-G1..G3.
    pretrain_manifest_no_hyp = replace(
        manifest_base,
        is_pretraining=True,
        pretraining_data_contract=data_contract,
        pretraining_arch_contract=artifact_1b.arch_contract,
    )
    battery_input_default_false = _make_battery_input(
        ood_score=0.84,
        grokking_runs=(),
        claim_registry=ClaimRegistry(),
        require_generalization_gates=False,
    )

    verdict_no_hyp = evaluate_agi_battery(
        pretrain_manifest_no_hyp,
        battery_input_default_false,
        evaluator_private_key_hex=priv_hex,
        key_registry=key_registry,
        measured_at=1_735_000_400,
        expires_at=1_735_010_000,
        now=1_735_000_400,
    )
    assert verdict_no_hyp.status is ProtocolVerdictStatus.FAILED
    assert verdict_no_hyp.generalization_gate_report is not None
    assert verdict_no_hyp.generalization_gate_report.promotion_allowed is False
    assert "missing_preregistered_generalization_hypothesis" in verdict_no_hyp.refuted_criteria

    # Com hipótese presente mas sem grokking_runs, is_pretraining=True também exige grokking (GEN-G2).
    hyp = _make_hypothesis(experiment_id=pretrain_manifest_no_hyp.experiment_id)
    pretrain_manifest_with_hyp = replace(pretrain_manifest_no_hyp, generalization_hypothesis=hyp)
    verdict_no_grok = evaluate_agi_battery(
        pretrain_manifest_with_hyp,
        battery_input_default_false,
        evaluator_private_key_hex=priv_hex,
        key_registry=key_registry,
        measured_at=1_735_000_401,
        expires_at=1_735_010_000,
        now=1_735_000_401,
    )
    assert verdict_no_grok.status is ProtocolVerdictStatus.FAILED
    assert verdict_no_grok.generalization_gate_report is not None
    assert verdict_no_grok.generalization_gate_report.promotion_allowed is False
    assert "grokking_runs_missing" in verdict_no_grok.refuted_criteria
