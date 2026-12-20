"""Instrumento de avaliação conectado aos Contratos Canônicos F1, F2, F3, F4, F5 e F6."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from arkhe_runtime.agi_eval_protocol import (
    AgiEvaluationHarness,
    BatteryEvaluationInput,
    BatteryVerdict,
    InvalidManifestRequirementError,
)
from arkhe_runtime.cognitive_candidate_pipeline import (
    CandidateCycleBudget,
    CandidateCycleResult,
    CandidateProposal,
    CognitiveCandidatePipeline,
    FrozenBaseline,
    RoleSeparationRoster,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, sha256_canonical
from arkhe_runtime.experiment_contract import (
    CognitivePreregContract,
    ExperimentManifest,
    MeasurementRecord,
)
from arkhe_runtime.independent_assurance import (
    AGIValidationGate,
    AssuranceEvidenceBundle,
    AssuranceOutcomeClass,
    AssuranceOutcomeObservation,
    BlindReplicationAttestation,
    ExternalCriteriaSpec,
    ExternalEvaluatorAttestation,
    ValidationGateDecision,
)
from arkhe_runtime.operational_governance import (
    ActionGateDecision,
    EffectLedgerTransitionRecord,
    ExternalEffectReceipt,
    OperationalActionRequest,
    OperationalGovernanceController,
    OperationalGovernanceSummary,
)
from arkhe_runtime.viability_observatory import (
    AvcConditionalForecast,
    AvcObservationInput,
    AvcTrendEstimate,
    AvcViabilityObservatory,
    RegimeShiftReport,
)

from .decomposition import (
    DecompositionInstrument,
    GenericHarnessPolicy,
    LongHorizonOodEpisode,
    OodEpisodeStep,
    TaskResult,
)

__all__ = ["EvaluatorInstrument", "sha256_canonical"]


class EvaluatorInstrument:
    """Instrumento de avaliação para decomposição e execução sob os protocolos F2, F3, F4 e F5."""

    def __init__(self, bare_model_runner: Callable, scaffolded_model_runner: Callable):
        self.bare_model_runner = bare_model_runner
        self.scaffolded_model_runner = scaffolded_model_runner

    def evaluate_task(self, task_name: str, task_input: Any) -> TaskResult:
        """Executa a tarefa nos dois runners e retorna o `TaskResult` agregado."""
        bare_score = self.bare_model_runner(task_input)
        scaffolded_score = self.scaffolded_model_runner(task_input)

        return TaskResult(
            task_name=task_name,
            bare_model_score=bare_score,
            scaffolded_model_score=scaffolded_score,
        )

    def run_interactive_ood_episode(
        self,
        env: Any,
        *,
        episode_id: str,
        domain: str,
        environment_id: str,
        policy: GenericHarnessPolicy,
        max_horizon_steps: int,
        agent_fn: Callable[[Any], str] | None = None,
        harness_config: Mapping[str, Any] | None = None,
        in_distribution_baseline_score: float | None = None,
    ) -> LongHorizonOodEpisode:
        """Executa episódio interativo multi-passo em ambiente dinâmico OOD sob harness genérico único."""
        policy.validate_harness_config(harness_config)
        runner = self.bare_model_runner if agent_fn is None else agent_fn

        observation = env.reset()
        steps: list[OodEpisodeStep] = []
        for step_index in range(max_horizon_steps):
            state_digest = sha256_canonical({"observation": observation, "step_index": step_index})
            action = str(runner(observation))
            next_observation, reward, terminated, info = env.step(action)
            step_info = info if isinstance(info, Mapping) else {}
            steps.append(
                OodEpisodeStep(
                    step_index=step_index,
                    state_digest=state_digest,
                    action=action,
                    reward=float(reward),
                    perturbed=bool(step_info.get("perturbed", False)),
                    recovered=bool(step_info.get("recovered", False)),
                    terminated=bool(terminated),
                    goal_reached=bool(step_info.get("goal_reached", False)),
                )
            )
            observation = next_observation
            if terminated:
                break

        episode = LongHorizonOodEpisode(
            episode_id=episode_id,
            domain=domain,
            environment_id=environment_id,
            harness_id=policy.harness_id,
            steps=tuple(steps),
            max_horizon_steps=max_horizon_steps,
            is_ood=True,
            bespoke_scaffolding=False,
            in_distribution_baseline_score=in_distribution_baseline_score,
        )
        policy.validate_episode(episode)
        return episode

    def evaluate_long_horizon_ood(
        self,
        *,
        manifest: ExperimentManifest | None,
        episodes: Sequence[LongHorizonOodEpisode],
        policy: GenericHarnessPolicy,
        task_id: str,
        evaluator_private_key_hex: str,
        measured_at: int,
        expires_at: int,
        min_ood_score: float = 0.5,
        min_horizon_completion: float = 0.5,
        harness_config: Mapping[str, Any] | None = None,
        measurement_id: str | None = None,
    ) -> MeasurementRecord:
        """Avalia episódios OOD multi-passo sob harness genérico único e emite MeasurementRecord F1/F2."""
        if manifest is None or not isinstance(manifest, ExperimentManifest):
            raise InvalidManifestRequirementError(
                "EvaluatorInstrument.evaluate_long_horizon_ood exige ExperimentManifest F1 válido.",
                reason="missing_f1_manifest",
            )
        return DecompositionInstrument().evaluate_long_horizon_ood(
            episodes,
            policy=policy,
            task_id=task_id,
            manifest=manifest,
            evaluator_private_key_hex=evaluator_private_key_hex,
            measured_at=measured_at,
            expires_at=expires_at,
            min_ood_score=min_ood_score,
            min_horizon_completion=min_horizon_completion,
            harness_config=harness_config,
            measurement_id=measurement_id,
        )

    def evaluate_protocol_battery(
        self,
        *,
        manifest: ExperimentManifest | None,
        evaluation_input: BatteryEvaluationInput,
        key_registry: EvaluatorKeyRegistry,
        evaluator_private_key_hex: str,
        measured_at: int,
        expires_at: int,
        now: int | None = None,
    ) -> BatteryVerdict:
        """Executa e pontua uma bateria F2 exigindo manifesto F1 válido (fail-closed)."""
        if manifest is None or not isinstance(manifest, ExperimentManifest):
            raise InvalidManifestRequirementError(
                "EvaluatorInstrument.evaluate_protocol_battery exige ExperimentManifest F1 válido.",
                reason="missing_f1_manifest",
            )
        harness = AgiEvaluationHarness(
            manifest,
            key_registry=key_registry,
            evaluator_private_key_hex=evaluator_private_key_hex,
        )
        return harness.score_battery(
            evaluation_input,
            measured_at=measured_at,
            expires_at=expires_at,
            now=now,
        )

    def run_cognitive_candidate_cycle(
        self,
        *,
        manifest: ExperimentManifest | None,
        roster: RoleSeparationRoster,
        baseline: FrozenBaseline,
        budget: CandidateCycleBudget,
        candidate_provider: Callable[[int], tuple[CandidateProposal, BatteryEvaluationInput]],
        key_registry: EvaluatorKeyRegistry,
        evaluator_private_key_hex: str,
        measured_at: int,
        expires_at: int,
        now_fn: Callable[[], int],
        max_attempts: int | None = None,
        prereg_contract: CognitivePreregContract | None = None,
    ) -> CandidateCycleResult:
        """Executa o ciclo F3 de candidatos cognitivos sobre F1/F2 em modo fail-closed."""
        if manifest is None or not isinstance(manifest, ExperimentManifest):
            raise InvalidManifestRequirementError(
                "EvaluatorInstrument.run_cognitive_candidate_cycle exige ExperimentManifest F1 válido.",
                reason="missing_f1_manifest",
            )
        pipeline = CognitiveCandidatePipeline(
            manifest=manifest,
            roster=roster,
            baseline=baseline,
            budget=budget,
            key_registry=key_registry,
            evaluator_private_key_hex=evaluator_private_key_hex,
            prereg_contract=prereg_contract,
        )
        return pipeline.run_bounded_cycle(
            candidate_provider=candidate_provider,
            measured_at=measured_at,
            expires_at=expires_at,
            now_fn=now_fn,
            max_attempts=max_attempts,
        )

    def evaluate_viability_observatory(
        self,
        *,
        observations: Sequence[AvcObservationInput],
        key_registry: EvaluatorKeyRegistry,
        forecast_id: str,
        horizon_steps: int,
        horizon_label: str,
        declared_scope: str,
        assumptions: Sequence[str],
        issued_at: int,
        valid_until: int,
        now: int | None = None,
        active_manifests: Mapping[str, ExperimentManifest] | None = None,
        allow_degraded_on_regime_shift: bool = True,
    ) -> tuple[AvcTrendEstimate, AvcConditionalForecast]:
        """Executa o Observatório AVC F4 sobre medições F1/F2/F3 elegíveis em modo fail-closed."""
        observatory = AvcViabilityObservatory(key_registry=key_registry)
        for item in observations:
            observatory.ingest_observation(
                item,
                now=now,
                active_manifests=active_manifests,
            )
        trend = observatory.estimate_trend()
        forecast = observatory.issue_conditional_forecast(
            forecast_id=forecast_id,
            horizon_steps=horizon_steps,
            horizon_label=horizon_label,
            declared_scope=declared_scope,
            assumptions=assumptions,
            issued_at=issued_at,
            valid_until=valid_until,
            allow_degraded_on_regime_shift=allow_degraded_on_regime_shift,
        )
        return trend, forecast

    def execute_governed_operation(
        self,
        *,
        controller: OperationalGovernanceController,
        request: OperationalActionRequest,
        receipt_provider: Callable[[ActionGateDecision], ExternalEffectReceipt | None],
        now: int,
        expected_result_digest: str | None = None,
        regime_report: RegimeShiftReport | None = None,
        compensate_on_failure: bool = False,
    ) -> tuple[ActionGateDecision, EffectLedgerTransitionRecord, OperationalGovernanceSummary]:
        """Executa ação governada F5 (`Prepare -> Execute -> Commit/Compensate/RECONCILIATION_REQUIRED`)."""
        if not isinstance(request.manifest, ExperimentManifest):
            raise InvalidManifestRequirementError(
                "EvaluatorInstrument.execute_governed_operation exige ExperimentManifest F1 válido.",
                reason="missing_f1_manifest",
            )
        if regime_report is not None:
            controller.evaluate_regime_shift(
                regime_report,
                observed_at=now,
                active_token_id=request.capability_token.token_id,
            )
        decision = controller.prepare_action(request, now=now)
        controller.begin_execute(decision.operation_id, now=now)
        receipt = receipt_provider(decision)
        transition = controller.confirm_external_effect(
            decision.operation_id,
            receipt,
            expected_result_digest=expected_result_digest,
            compensate_on_failure=compensate_on_failure,
            now=now,
        )
        return decision, transition, controller.summary()

    def evaluate_independent_assurance(
        self,
        *,
        gate_id: str,
        bundle: AssuranceEvidenceBundle | None,
        external_key_registry: EvaluatorKeyRegistry,
        internal_key_registry: EvaluatorKeyRegistry | None = None,
        criteria: ExternalCriteriaSpec | None = None,
        external_attestations: Sequence[ExternalEvaluatorAttestation] = (),
        blind_replications: Sequence[BlindReplicationAttestation] = (),
        current_manifest: ExperimentManifest | None = None,
        expected_dependency_root_digest: str | None = None,
        expected_artifact_digest: str | None = None,
        extra_evidence: Sequence[Any] = (),
        requested_global_agi_claim: bool = False,
        now: int | None = None,
        outcome_observations: Sequence[AssuranceOutcomeObservation | AssuranceOutcomeClass] = (),
    ) -> ValidationGateDecision:
        """Executa o portão F6 (`AGIValidationGate`) em modo fail-closed sobre F1–F5."""
        if current_manifest is not None and not isinstance(current_manifest, ExperimentManifest):
            raise InvalidManifestRequirementError(
                "EvaluatorInstrument.evaluate_independent_assurance exige ExperimentManifest F1 válido.",
                reason="invalid_f1_manifest",
            )
        gate = AGIValidationGate(
            gate_id=gate_id,
            external_key_registry=external_key_registry,
            internal_key_registry=internal_key_registry,
            criteria=criteria,
        )
        return gate.evaluate(
            bundle=bundle,
            external_attestations=external_attestations,
            blind_replications=blind_replications,
            current_manifest=current_manifest,
            expected_dependency_root_digest=expected_dependency_root_digest,
            expected_artifact_digest=expected_artifact_digest,
            extra_evidence=extra_evidence,
            requested_global_agi_claim=requested_global_agi_claim,
            now=now,
            outcome_observations=outcome_observations,
        )
