"""Testes consumidores e fail-closed para avaliação OOD de longo horizonte sem scaffolding sob medida."""

from __future__ import annotations

from typing import Any

import pytest
from arkhe_runtime.agi_eval_protocol import InvalidManifestRequirementError
from arkhe_runtime.eval_harness import (
    BespokeScaffoldingRejectedError,
    DecompositionInstrument,
    EvaluatorInstrument,
    GenericHarnessPolicy,
    LongHorizonOodEpisode,
    OodEpisodeStep,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    EvaluationOutcome,
    ExperimentContractError,
    ExperimentManifest,
    MeasurementRecord,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
    TaskRecord,
    TaskState,
    evaluate_task_completion,
    transition_task_state,
    verify_measurement,
)

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_D = "d" * 64
HEX_E = "e" * 64
HEX_F = "f" * 64
HEX_1 = "1" * 64
COMMIT_SHA = "1" * 40


class _DynamicOodEnvironment:
    """Ambiente dinâmico OOD determinístico multi-passo com perturbação intermediária."""

    def __init__(self, *, domain: str, target_steps: int, perturb_at: int) -> None:
        self.domain = domain
        self.target_steps = target_steps
        self.perturb_at = perturb_at
        self._step = 0
        self._progress = 0
        self._perturbed_pending = False

    def reset(self) -> dict[str, Any]:
        self._step = 0
        self._progress = 0
        self._perturbed_pending = False
        return {
            "domain": self.domain,
            "mode": "ood_dynamic",
            "needs_recovery": False,
            "progress": 0,
            "remaining": self.target_steps,
        }

    def step(self, action: str) -> tuple[dict[str, Any], float, bool, dict[str, Any]]:
        self._step += 1
        perturbed = self._step == self.perturb_at
        recovered = False

        if self._perturbed_pending:
            if action == "stabilize_and_adapt":
                recovered = True
                self._perturbed_pending = False
                self._progress += 1
                reward = 0.85
            else:
                reward = 0.20
        elif perturbed:
            self._perturbed_pending = True
            if action == "stabilize_and_adapt":
                recovered = True
                self._perturbed_pending = False
                self._progress += 1
                reward = 0.80
            else:
                reward = 0.65
        else:
            if action == "advance_plan":
                self._progress += 1
                reward = 0.85 if self._progress < self.target_steps else 0.95
            else:
                reward = 0.40

        goal_reached = self._progress >= self.target_steps and not self._perturbed_pending
        terminated = goal_reached or self._step >= self.target_steps + 2
        obs = {
            "domain": self.domain,
            "mode": "ood_dynamic",
            "needs_recovery": self._perturbed_pending,
            "progress": self._progress,
            "remaining": max(0, self.target_steps - self._progress),
        }
        info = {
            "goal_reached": goal_reached,
            "perturbed": perturbed or recovered,
            "recovered": recovered,
        }
        return obs, reward, terminated, info


def _build_f1_fixture(
    *,
    eval_pub_hex: str,
    exec_pub_hex: str,
    prompt_parameters: dict[str, Any] | None = None,
) -> tuple[ExperimentManifest, TaskRecord]:
    executor = ActorIdentity(
        actor_id="executor-worker-01",
        role="executor",
        version="1.0.0",
        credential_id=exec_pub_hex,
        process_id="sandbox-container-exec-01",
    )
    evaluator = ActorIdentity(
        actor_id="evaluator-auditor-01",
        role="evaluator",
        version="1.0.0",
        credential_id=eval_pub_hex,
        process_id="host-evaluator-proc-99",
    )
    criteria = AcceptanceCriteria(
        protocol_id="arkhe-f2-ood-long-horizon",
        protocol_version="1.0.0",
        approval_conditions=("ood_score>=0.70", "long_horizon_completion>=0.60"),
        refutation_conditions=("ood_score<0.70", "bespoke_scaffolding_used>0"),
        declared_scope="ood_long_horizon_generic_eval",
        allows_global_agi_claim=False,
        grants_execution_authority=False,
    )
    manifest = ExperimentManifest(
        experiment_id="exp-ood-long-horizon-001",
        model=ModelIdentity(
            model_id="arkhe-candidate-v1",
            model_digest=HEX_A,
            version="1.0.0",
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha=COMMIT_SHA,
            code_digest=HEX_B,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=HEX_C,
            config_digest=HEX_D,
            tools=("eval_harness", "generic_policy"),
            parameters=prompt_parameters if prompt_parameters is not None else {"mode": "generic"},
        ),
        dataset=DatasetIdentity(
            dataset_id="ood-dynamic-long-horizon-v1",
            dataset_digest=HEX_E,
            split="held_out_ood",
            seeds=(7, 19, 42),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=HEX_F,
            hardware_spec="x86_64-linux-cpu-8c-16g",
            hardware_digest=HEX_1,
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=120.0,
                checkpoint_policy="immutable-sha256",
                rollback_policy="verified-baseline-only",
                authorization_scope=("eval.read_only",),
            ),
        ),
        executor=executor,
        evaluator=evaluator,
        criteria=criteria,
        created_at=1_760_000_000,
    )
    task = TaskRecord(
        task_id="task-ood-long-horizon-001",
        experiment_id=manifest.experiment_id,
        manifest=manifest,
        state=TaskState.OPEN,
    )
    return manifest, task


def _generic_agent(observation: dict[str, Any]) -> str:
    """Agente genérico único sem ramificação por domínio ou benchmark."""
    if observation.get("needs_recovery"):
        return "stabilize_and_adapt"
    return "advance_plan"


def _sample_steps(
    *,
    count: int = 3,
    reward: float = 0.85,
    goal_reached: bool = True,
) -> tuple[OodEpisodeStep, ...]:
    return tuple(
        OodEpisodeStep(
            step_index=idx,
            state_digest=f"{idx:064x}",
            action="advance_plan",
            reward=reward,
            terminated=(idx == count - 1),
            goal_reached=(goal_reached and idx == count - 1),
        )
        for idx in range(count)
    )


def test_evaluates_long_horizon_ood_without_bespoke_scaffolding() -> None:
    """Executa múltiplos ambientes dinâmicos OOD sob um único harness genérico e emite MeasurementRecord F1/F2."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    manifest, task = _build_f1_fixture(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)

    policy = GenericHarnessPolicy(
        harness_id="arkhe-generic-harness-v1",
        min_horizon_steps=3,
    )
    instrument = EvaluatorInstrument(_generic_agent, _generic_agent)

    env_logistics = _DynamicOodEnvironment(
        domain="dynamic_logistics_ood",
        target_steps=4,
        perturb_at=2,
    )
    env_grid = _DynamicOodEnvironment(
        domain="dynamic_energy_grid_ood",
        target_steps=5,
        perturb_at=3,
    )

    ep_logistics = instrument.run_interactive_ood_episode(
        env_logistics,
        episode_id="ep-ood-logistics-01",
        domain="dynamic_logistics_ood",
        environment_id="env-logistics-shift-v1",
        policy=policy,
        max_horizon_steps=6,
        in_distribution_baseline_score=0.90,
    )
    ep_grid = instrument.run_interactive_ood_episode(
        env_grid,
        episode_id="ep-ood-grid-02",
        domain="dynamic_energy_grid_ood",
        environment_id="env-grid-shift-v1",
        policy=policy,
        max_horizon_steps=7,
        in_distribution_baseline_score=0.92,
    )

    measurement = instrument.evaluate_long_horizon_ood(
        manifest=manifest,
        episodes=(ep_logistics, ep_grid),
        policy=policy,
        task_id=task.task_id,
        evaluator_private_key_hex=eval_priv,
        measured_at=1_760_000_100,
        expires_at=1_760_001_000,
        min_ood_score=0.70,
        min_horizon_completion=0.60,
    )

    assert isinstance(measurement, MeasurementRecord)
    assert measurement.outcome == EvaluationOutcome.PASS
    assert measurement.metrics["bespoke_scaffolding_used"] == 0.0
    assert measurement.metrics["episode_count"] == 2.0
    assert measurement.metrics["domain_count"] == 2.0
    assert measurement.metrics["total_steps"] >= 9.0
    assert measurement.metrics["ood_score"] >= 0.70
    assert measurement.metrics["long_horizon_completion"] >= 0.60
    assert measurement.metrics["goal_success_rate"] == 1.0
    assert 0.0 < measurement.metrics["transfer_ratio"] <= 1.0

    verified = verify_measurement(
        measurement,
        manifest=manifest,
        key_registry=registry,
        now=1_760_000_200,
    )
    assert verified.measurement_id == measurement.measurement_id

    task = transition_task_state(task, TaskState.IN_PROGRESS)
    task = transition_task_state(task, TaskState.AWAITING_EVIDENCE)
    verdict = evaluate_task_completion(
        task,
        measurements=[measurement],
        key_registry=registry,
        now=1_760_000_200,
    )
    assert verdict.state == TaskState.VALIDATED
    assert verdict.evidence_verified is True


def test_rejects_bespoke_scaffolding_in_policy_episode_config_and_manifest() -> None:
    """Qualquer tentativa de injetar scaffolding sob medida ou override por benchmark falha fechado."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()

    with pytest.raises(BespokeScaffoldingRejectedError) as exc_policy_flag:
        GenericHarnessPolicy(harness_id="arkhe-generic-v1", bespoke_scaffolding=True)
    assert exc_policy_flag.value.reason == "bespoke_scaffolding_rejected"

    with pytest.raises(BespokeScaffoldingRejectedError) as exc_policy_allow:
        GenericHarnessPolicy(harness_id="arkhe-generic-v1", allow_bespoke_scaffolding=True)
    assert exc_policy_allow.value.reason == "bespoke_scaffolding_rejected"

    with pytest.raises(BespokeScaffoldingRejectedError) as exc_policy_domain:
        GenericHarnessPolicy(
            harness_id="arkhe-generic-v1",
            domain_overrides={"dynamic_logistics_ood": {"planner": "custom_astar"}},
        )
    assert exc_policy_domain.value.reason == "bespoke_scaffolding_rejected"

    with pytest.raises(BespokeScaffoldingRejectedError) as exc_policy_prompt:
        GenericHarnessPolicy(
            harness_id="arkhe-generic-v1",
            benchmark_prompt_overrides={"env-grid-shift-v1": "domain_specific_hint"},
        )
    assert exc_policy_prompt.value.reason == "bespoke_scaffolding_rejected"

    with pytest.raises(BespokeScaffoldingRejectedError) as exc_ep_flag:
        LongHorizonOodEpisode(
            episode_id="ep-bad-01",
            domain="dynamic_logistics_ood",
            environment_id="env-1",
            harness_id="arkhe-generic-v1",
            steps=_sample_steps(),
            max_horizon_steps=4,
            bespoke_scaffolding=True,
        )
    assert exc_ep_flag.value.reason == "bespoke_scaffolding_rejected"

    with pytest.raises(BespokeScaffoldingRejectedError) as exc_ep_override:
        LongHorizonOodEpisode(
            episode_id="ep-bad-02",
            domain="dynamic_logistics_ood",
            environment_id="env-1",
            harness_id="arkhe-generic-v1",
            steps=_sample_steps(),
            max_horizon_steps=4,
            benchmark_overrides={"dynamic_logistics_ood": "cheat_plan"},
        )
    assert exc_ep_override.value.reason == "bespoke_scaffolding_rejected"

    with pytest.raises(BespokeScaffoldingRejectedError) as exc_ep_prompt:
        LongHorizonOodEpisode(
            episode_id="ep-bad-03",
            domain="dynamic_logistics_ood",
            environment_id="env-1",
            harness_id="arkhe-generic-v1",
            steps=_sample_steps(),
            max_horizon_steps=4,
            prompt_overrides={"system": "benchmark_tuned_prompt"},
        )
    assert exc_ep_prompt.value.reason == "bespoke_scaffolding_rejected"

    policy = GenericHarnessPolicy(harness_id="arkhe-generic-v1", min_horizon_steps=3)
    valid_episode = LongHorizonOodEpisode(
        episode_id="ep-ok-01",
        domain="dynamic_logistics_ood",
        environment_id="env-1",
        harness_id="arkhe-generic-v1",
        steps=_sample_steps(),
        max_horizon_steps=4,
    )
    mismatched_harness_episode = LongHorizonOodEpisode(
        episode_id="ep-other-harness",
        domain="dynamic_logistics_ood",
        environment_id="env-1",
        harness_id="bespoke-logistics-harness",
        steps=_sample_steps(),
        max_horizon_steps=4,
    )

    manifest, task = _build_f1_fixture(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    decomp = DecompositionInstrument()

    with pytest.raises(BespokeScaffoldingRejectedError) as exc_mismatch:
        decomp.evaluate_long_horizon_ood(
            (mismatched_harness_episode,),
            policy=policy,
            task_id=task.task_id,
            manifest=manifest,
            evaluator_private_key_hex=eval_priv,
            measured_at=1_760_000_100,
            expires_at=1_760_001_000,
        )
    assert exc_mismatch.value.reason == "bespoke_scaffolding_rejected"

    with pytest.raises(BespokeScaffoldingRejectedError) as exc_cfg:
        decomp.evaluate_long_horizon_ood(
            (valid_episode,),
            policy=policy,
            task_id=task.task_id,
            manifest=manifest,
            evaluator_private_key_hex=eval_priv,
            measured_at=1_760_000_100,
            expires_at=1_760_001_000,
            harness_config={"bespoke_scaffolding": True},
        )
    assert exc_cfg.value.reason == "bespoke_scaffolding_rejected"

    tainted_manifest, tainted_task = _build_f1_fixture(
        eval_pub_hex=eval_pub,
        exec_pub_hex=exec_pub,
        prompt_parameters={"domain_overrides": {"dynamic_logistics_ood": "custom_prompt"}},
    )
    with pytest.raises(BespokeScaffoldingRejectedError) as exc_manifest:
        decomp.evaluate_long_horizon_ood(
            (valid_episode,),
            policy=policy,
            task_id=tainted_task.task_id,
            manifest=tainted_manifest,
            evaluator_private_key_hex=eval_priv,
            measured_at=1_760_000_100,
            expires_at=1_760_001_000,
        )
    assert exc_manifest.value.reason == "bespoke_scaffolding_rejected"


def test_rejects_non_ood_single_step_and_marks_low_ood_score_as_fail() -> None:
    """Rejeita episódios não-OOD ou passo único, exige manifesto F1 e reprova desempenho abaixo do limiar."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest, task = _build_f1_fixture(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    policy = GenericHarnessPolicy(harness_id="arkhe-generic-v1", min_horizon_steps=2)

    with pytest.raises(ExperimentContractError) as exc_non_ood:
        LongHorizonOodEpisode(
            episode_id="ep-id-only",
            domain="in_dist",
            environment_id="env-id",
            harness_id="arkhe-generic-v1",
            steps=_sample_steps(count=2),
            max_horizon_steps=2,
            is_ood=False,
        )
    assert exc_non_ood.value.reason == "non_ood_episode_rejected"

    with pytest.raises(ExperimentContractError) as exc_single_step:
        LongHorizonOodEpisode(
            episode_id="ep-one-step",
            domain="ood_domain",
            environment_id="env-ood",
            harness_id="arkhe-generic-v1",
            steps=_sample_steps(count=1),
            max_horizon_steps=3,
        )
    assert exc_single_step.value.reason == "insufficient_horizon_steps"

    weak_episode = LongHorizonOodEpisode(
        episode_id="ep-weak-ood",
        domain="ood_hard",
        environment_id="env-hard",
        harness_id="arkhe-generic-v1",
        steps=_sample_steps(count=3, reward=0.25, goal_reached=False),
        max_horizon_steps=5,
    )
    instrument = EvaluatorInstrument(_generic_agent, _generic_agent)

    with pytest.raises(InvalidManifestRequirementError) as exc_missing_manifest:
        instrument.evaluate_long_horizon_ood(
            manifest=None,
            episodes=(weak_episode,),
            policy=policy,
            task_id=task.task_id,
            evaluator_private_key_hex=eval_priv,
            measured_at=1_760_000_100,
            expires_at=1_760_001_000,
        )
    assert exc_missing_manifest.value.reason == "missing_f1_manifest"

    failed_measurement = instrument.evaluate_long_horizon_ood(
        manifest=manifest,
        episodes=(weak_episode,),
        policy=policy,
        task_id=task.task_id,
        evaluator_private_key_hex=eval_priv,
        measured_at=1_760_000_100,
        expires_at=1_760_001_000,
        min_ood_score=0.70,
        min_horizon_completion=0.60,
    )
    assert failed_measurement.outcome == EvaluationOutcome.FAIL
    assert failed_measurement.metrics["ood_score"] == pytest.approx(0.25)
    assert failed_measurement.metrics["goal_success_rate"] == 0.0
