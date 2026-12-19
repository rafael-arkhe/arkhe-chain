"""Instrumento de avaliação conectado aos Contratos Canônicos F1, F2, F3, F4, F5 e F6."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from arkhe_runtime.agi_eval_protocol import (
    AgiEvalProtocolError,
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
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import ExperimentManifest
from arkhe_runtime.independent_assurance import (
    AGIValidationGate,
    AssuranceEvidenceBundle,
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

from .decomposition import TaskResult

EPISTEMIC_LABEL_DERIVED: str = "DERIVADO"
EPISTEMIC_LABEL_CONFIRMED: str = "CONFIRMADO"
EPISTEMIC_LABEL_HYPOTHESIS: str = "HIPÓTESE"
COMPUTE_GATE_READY: str = "READY"
COMPUTE_GATE_HOLD: str = "HOLD"

ComputeTelemetrySource = (
    "EpisodeComputeLedger | Mapping[str, Any] | "
    "Callable[[int], EpisodeComputeLedger | Mapping[str, Any] | None]"
)


class ComputeLedgerAuditError(AgiEvalProtocolError):
    """Falha fail-closed quando seed ou custo computacional é omitido ou inválido.

    Sob disciplina epistêmica τ, episódios rejeitados permanecem rotulados como
    `HIPÓTESE`/`HOLD` e não podem ser promovidos.
    """

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_compute_ledger",
        epistemic_label: str = EPISTEMIC_LABEL_HYPOTHESIS,
        gate_status: str = COMPUTE_GATE_HOLD,
    ) -> None:
        self.epistemic_label = epistemic_label
        self.gate_status = gate_status
        super().__init__(message, reason=reason, invariant="F0-I03")


@dataclass(frozen=True)
class EpisodeComputeLedger:
    """Contrato auditável de seeds determinísticas e custo computacional por episódio cognitivo."""

    episode_id: str
    seed: int
    prompt_tokens: int
    completion_tokens: int
    inference_ms: float
    estimated_flops: float
    manifest_digest: str
    epistemic_label: str = EPISTEMIC_LABEL_DERIVED
    gate_status: str = COMPUTE_GATE_READY
    promotable: bool = True

    @property
    def total_tokens(self) -> int:
        """Retorna a soma total de tokens de entrada e geração do episódio."""
        raise NotImplementedError("Implementação pendente no commit de implementação.")

    def validate(self, manifest: ExperimentManifest | None = None) -> None:
        """Valida de forma fail-closed todos os campos auditáveis de custo e seed."""
        raise NotImplementedError("Implementação pendente no commit de implementação.")

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o ledger em dicionário canônico para replicação independente por terceiros."""
        raise NotImplementedError("Implementação pendente no commit de implementação.")

    def ledger_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do ledger do episódio."""
        raise NotImplementedError("Implementação pendente no commit de implementação.")


class EvaluatorInstrument:
    """Instrumento de avaliação para decomposição e execução sob os protocolos F2, F3, F4 e F5."""

    def __init__(
        self,
        bare_model_runner: Callable,
        scaffolded_model_runner: Callable,
        *,
        compute_ledgers: Sequence[EpisodeComputeLedger] = (),
    ):
        self.bare_model_runner = bare_model_runner
        self.scaffolded_model_runner = scaffolded_model_runner
        self._compute_ledgers: list[EpisodeComputeLedger] = list(compute_ledgers)

    @property
    def compute_ledgers(self) -> tuple[EpisodeComputeLedger, ...]:
        """Retorna a sequência imutável de ledgers de custo computacional registrados."""
        return tuple(self._compute_ledgers)

    @property
    def last_compute_ledger(self) -> EpisodeComputeLedger | None:
        """Retorna o último `EpisodeComputeLedger` registrado ou `None`."""
        return self._compute_ledgers[-1] if self._compute_ledgers else None

    def record_episode_compute(
        self,
        *,
        manifest: ExperimentManifest | None,
        episode_id: str | None = None,
        seed: int | None = None,
        compute_telemetry: EpisodeComputeLedger
        | Mapping[str, Any]
        | Callable[[int], EpisodeComputeLedger | Mapping[str, Any] | None]
        | None = None,
    ) -> EpisodeComputeLedger:
        """Coleta, valida em modo fail-closed e registra o `EpisodeComputeLedger` do episódio."""
        raise NotImplementedError("Implementação pendente no commit de implementação.")

    def assess_episode_promotion(
        self,
        ledger: EpisodeComputeLedger | None,
        *,
        manifest: ExperimentManifest | None = None,
    ) -> tuple[bool, str, str]:
        """Avalia elegibilidade de promoção sob disciplina τ (`(promotable, epistemic_label, gate_status)`)."""
        raise NotImplementedError("Implementação pendente no commit de implementação.")

    def evaluate_task(
        self,
        task_name: str,
        task_input: Any,
        *,
        manifest: ExperimentManifest | None = None,
        episode_id: str | None = None,
        seed: int | None = None,
        compute_telemetry: EpisodeComputeLedger
        | Mapping[str, Any]
        | Callable[[int], EpisodeComputeLedger | Mapping[str, Any] | None]
        | None = None,
        require_compute_ledger: bool = False,
    ) -> TaskResult:
        """Executa a tarefa nos dois runners e retorna o `TaskResult` agregado."""
        if (
            require_compute_ledger
            or compute_telemetry is not None
            or seed is not None
            or episode_id is not None
        ):
            self.record_episode_compute(
                manifest=manifest,
                episode_id=episode_id,
                seed=seed,
                compute_telemetry=compute_telemetry,
            )
        bare_score = self.bare_model_runner(task_input)
        scaffolded_score = self.scaffolded_model_runner(task_input)

        return TaskResult(
            task_name=task_name,
            bare_model_score=bare_score,
            scaffolded_model_score=scaffolded_score,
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
        episode_id: str | None = None,
        seed: int | None = None,
        compute_telemetry: EpisodeComputeLedger
        | Mapping[str, Any]
        | Callable[[int], EpisodeComputeLedger | Mapping[str, Any] | None]
        | None = None,
        require_compute_ledger: bool = False,
    ) -> BatteryVerdict:
        """Executa e pontua uma bateria F2 exigindo manifesto F1 válido (fail-closed)."""
        if manifest is None or not isinstance(manifest, ExperimentManifest):
            raise InvalidManifestRequirementError(
                "EvaluatorInstrument.evaluate_protocol_battery exige ExperimentManifest F1 válido.",
                reason="missing_f1_manifest",
            )
        if (
            require_compute_ledger
            or compute_telemetry is not None
            or seed is not None
            or episode_id is not None
        ):
            self.record_episode_compute(
                manifest=manifest,
                episode_id=episode_id,
                seed=seed,
                compute_telemetry=compute_telemetry,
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
        )
