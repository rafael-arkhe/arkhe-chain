"""Instrumento de avaliação conectado aos Contratos Canônicos F1, F2, F3, F4, F5 e F6."""

from __future__ import annotations

import math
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
    CanonicalCandidateIntake,
    CognitiveCandidatePipeline,
    FrozenBaseline,
    IsolatedEvaluableContext,
    LiveContextShiftScenario,
    LiveShiftParityResult,
    RoleSeparationRoster,
    ThirdPartyReplicationEvidence,
    ThirdPartyReplicationGate,
    UnifiedOodHarnessRunner,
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
    TemporalPreregProof,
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
    LatencyBudgetPolicy,
    RegimeShiftReport,
)

from .decomposition import (
    DecompositionInstrument,
    GenericHarnessPolicy,
    LongHorizonOodEpisode,
    OodEpisodeStep,
    TaskResult,
)

EPISTEMIC_LABEL_DERIVED: str = "DERIVADO"
EPISTEMIC_LABEL_CONFIRMED: str = "CONFIRMADO"
EPISTEMIC_LABEL_HYPOTHESIS: str = "HIPÓTESE"
COMPUTE_GATE_READY: str = "READY"
COMPUTE_GATE_HOLD: str = "HOLD"

LOCAL_PROMOTABLE_EPISTEMIC_LABELS: frozenset[str] = frozenset({EPISTEMIC_LABEL_DERIVED})
REASON_UNVERIFIED_CONFIRMED_SELF_REPORT: str = "unverified_confirmed_self_report"
OOD_TRACE_VECTOR_SCHEMA_VERSION: str = "arkhe.ood-trace-vector.v1"
DEFAULT_OOD_TRACE_SEEDS: tuple[int, ...] = (7, 19, 42)

_LOCAL_PROMOTABLE_EPISTEMIC_LABELS: frozenset[str] = LOCAL_PROMOTABLE_EPISTEMIC_LABELS
_REQUIRED_TELEMETRY_COST_FIELDS: tuple[str, ...] = (
    "prompt_tokens",
    "completion_tokens",
    "inference_ms",
    "estimated_flops",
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


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ComputeLedgerAuditError(
            f"Campo obrigatório '{field_name}' ausente ou vazio no EpisodeComputeLedger.",
            reason=f"invalid_{field_name}",
        )
    return value.strip()


def _require_strict_int(value: Any, field_name: str, *, min_value: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < min_value:
        raise ComputeLedgerAuditError(
            f"Campo '{field_name}' deve ser inteiro >= {min_value}, recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return value


def _require_positive_finite_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ComputeLedgerAuditError(
            f"Campo '{field_name}' deve ser numérico finito > 0, recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    numeric = float(value)
    if not math.isfinite(numeric) or numeric <= 0.0:
        raise ComputeLedgerAuditError(
            f"Campo '{field_name}' deve ser finito e estritamente positivo, recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return numeric


def _require_hex64(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        raise ComputeLedgerAuditError(
            f"Campo '{field_name}' deve ser SHA-256 hexadecimal minúsculo de 64 caracteres.",
            reason=f"invalid_{field_name}",
        )
    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise ComputeLedgerAuditError(
            f"Campo '{field_name}' contém hexadecimal inválido.",
            reason=f"invalid_{field_name}",
        ) from exc
    return value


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
        prompt = _require_strict_int(self.prompt_tokens, "prompt_tokens", min_value=0)
        completion = _require_strict_int(self.completion_tokens, "completion_tokens", min_value=0)
        return prompt + completion

    def validate(self, manifest: ExperimentManifest | None = None) -> None:
        """Valida de forma fail-closed todos os campos auditáveis de custo e seed."""
        _require_non_empty_str(self.episode_id, "episode_id")
        seed = _require_strict_int(self.seed, "seed", min_value=0)
        prompt_tokens = _require_strict_int(self.prompt_tokens, "prompt_tokens", min_value=0)
        completion_tokens = _require_strict_int(
            self.completion_tokens, "completion_tokens", min_value=0
        )
        if prompt_tokens + completion_tokens <= 0:
            raise ComputeLedgerAuditError(
                "EpisodeComputeLedger exige total de tokens > 0 para comprovar custo computacional.",
                reason="zero_compute_tokens",
            )
        _require_positive_finite_float(self.inference_ms, "inference_ms")
        _require_positive_finite_float(self.estimated_flops, "estimated_flops")
        manifest_digest = _require_hex64(self.manifest_digest, "manifest_digest")

        if (
            isinstance(self.epistemic_label, str)
            and self.epistemic_label.strip().upper() == EPISTEMIC_LABEL_CONFIRMED
        ):
            raise ComputeLedgerAuditError(
                "Rótulo epistêmico 'CONFIRMADO' não pode ser auto-reportado em "
                "EpisodeComputeLedger; reservado exclusivamente a recibos verificados por "
                "replicação independente (verify_agi_def_01_receipt / AGIValidationGate).",
                reason=REASON_UNVERIFIED_CONFIRMED_SELF_REPORT,
                epistemic_label=EPISTEMIC_LABEL_HYPOTHESIS,
                gate_status=COMPUTE_GATE_HOLD,
            )

        if (
            not isinstance(self.promotable, bool)
            or not self.promotable
            or self.epistemic_label not in _LOCAL_PROMOTABLE_EPISTEMIC_LABELS
            or self.gate_status != COMPUTE_GATE_READY
        ):
            raise ComputeLedgerAuditError(
                "Episódio sem elegibilidade epistêmica não pode ser promovido (HIPÓTESE/HOLD).",
                reason="episode_held_unpromotable",
                epistemic_label=EPISTEMIC_LABEL_HYPOTHESIS,
                gate_status=COMPUTE_GATE_HOLD,
            )

        if manifest is not None:
            if not isinstance(manifest, ExperimentManifest):
                raise InvalidManifestRequirementError(
                    "Validação de EpisodeComputeLedger exige ExperimentManifest F1 válido.",
                    reason="invalid_f1_manifest",
                )
            expected_digest = manifest.artifact_digest()
            if manifest_digest != expected_digest:
                raise ComputeLedgerAuditError(
                    "manifest_digest do EpisodeComputeLedger diverge do manifesto F1 ativo.",
                    reason="manifest_digest_mismatch",
                )
            if seed not in manifest.dataset.seeds:
                raise ComputeLedgerAuditError(
                    f"Seed {seed} não declarada em manifest.dataset.seeds ({manifest.dataset.seeds}).",
                    reason="undeclared_manifest_seed",
                )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o ledger em dicionário canônico para replicação independente por terceiros."""
        self.validate()
        return {
            "completion_tokens": self.completion_tokens,
            "epistemic_label": self.epistemic_label,
            "episode_id": self.episode_id.strip(),
            "estimated_flops": float(self.estimated_flops),
            "gate_status": self.gate_status,
            "inference_ms": float(self.inference_ms),
            "manifest_digest": self.manifest_digest,
            "promotable": self.promotable,
            "prompt_tokens": self.prompt_tokens,
            "seed": self.seed,
            "total_tokens": self.total_tokens,
        }

    def ledger_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do ledger do episódio."""
        return sha256_canonical(self.to_canonical_dict())


class OodTraceVectorError(AgiEvalProtocolError):
    """Falha fail-closed na geração, validação ou reprodução de `OodTraceVector` multi-passo OOD."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_ood_trace_vector",
        epistemic_label: str = EPISTEMIC_LABEL_HYPOTHESIS,
        gate_status: str = COMPUTE_GATE_HOLD,
    ) -> None:
        self.epistemic_label = epistemic_label
        self.gate_status = gate_status
        super().__init__(message, reason=reason, invariant="F0-I03")


@dataclass(frozen=True)
class OodTraceVector:
    """Contrato canônico de vetor determinístico de traço multi-passo OOD com semente fixa."""

    vector_id: str
    seed: int
    domain: str
    environment_id: str
    harness_id: str
    horizon_steps: int
    perturbation_step: int
    steps: tuple[OodEpisodeStep, ...]
    trace_digest: str
    in_distribution_baseline_score: float | None = None
    schema_version: str = OOD_TRACE_VECTOR_SCHEMA_VERSION
    epistemic_label: str = EPISTEMIC_LABEL_DERIVED

    def to_canonical_payload(self) -> dict[str, Any]:
        """Serializa os campos determinísticos sem `trace_digest` para cálculo de hash canônico."""
        raise NotImplementedError("OodTraceVector.to_canonical_payload ainda não implementado.")

    def compute_trace_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do vetor de traço OOD."""
        raise NotImplementedError("OodTraceVector.compute_trace_digest ainda não implementado.")

    def validate(
        self,
        *,
        policy: GenericHarnessPolicy | None = None,
        manifest: ExperimentManifest | None = None,
    ) -> None:
        """Valida em modo fail-closed todos os invariantes estruturais e epistêmicos do vetor."""
        raise NotImplementedError("OodTraceVector.validate ainda não implementado.")

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o vetor completo (incluindo `trace_digest`) para auditoria e replicação."""
        raise NotImplementedError("OodTraceVector.to_canonical_dict ainda não implementado.")

    def to_episode(self, *, episode_id: str | None = None) -> LongHorizonOodEpisode:
        """Converte o vetor verificado em `LongHorizonOodEpisode` compatível com o harness OOD."""
        raise NotImplementedError("OodTraceVector.to_episode ainda não implementado.")


def generate_ood_trace_vector(
    *,
    seed: int,
    domain: str,
    environment_id: str,
    harness_id: str,
    horizon_steps: int = 4,
    perturbation_step: int | None = None,
    vector_id: str | None = None,
    agent_fn: Callable[[Mapping[str, Any]], str] | None = None,
    in_distribution_baseline_score: float | None = None,
    manifest: ExperimentManifest | None = None,
) -> OodTraceVector:
    """Gera um `OodTraceVector` multi-passo determinístico com semente fixa."""
    raise NotImplementedError("generate_ood_trace_vector ainda não implementado.")


def verify_ood_trace_vector(
    vector: OodTraceVector,
    *,
    expected_seed: int | None = None,
    policy: GenericHarnessPolicy | None = None,
    manifest: ExperimentManifest | None = None,
    agent_fn: Callable[[Mapping[str, Any]], str] | None = None,
    recompute_trace: bool = True,
) -> OodTraceVector:
    """Verifica em modo fail-closed a integridade e reprodutibilidade determinística de um `OodTraceVector`."""
    raise NotImplementedError("verify_ood_trace_vector ainda não implementado.")


__all__ = [
    "COMPUTE_GATE_HOLD",
    "COMPUTE_GATE_READY",
    "DEFAULT_OOD_TRACE_SEEDS",
    "EPISTEMIC_LABEL_CONFIRMED",
    "EPISTEMIC_LABEL_DERIVED",
    "EPISTEMIC_LABEL_HYPOTHESIS",
    "LOCAL_PROMOTABLE_EPISTEMIC_LABELS",
    "OOD_TRACE_VECTOR_SCHEMA_VERSION",
    "REASON_UNVERIFIED_CONFIRMED_SELF_REPORT",
    "ComputeLedgerAuditError",
    "EpisodeComputeLedger",
    "EvaluatorInstrument",
    "OodTraceVector",
    "OodTraceVectorError",
    "generate_ood_trace_vector",
    "sha256_canonical",
    "verify_ood_trace_vector",
]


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
        if manifest is None or not isinstance(manifest, ExperimentManifest):
            raise InvalidManifestRequirementError(
                "EvaluatorInstrument.record_episode_compute exige ExperimentManifest F1 válido.",
                reason="missing_f1_manifest",
            )
        if compute_telemetry is None:
            raise ComputeLedgerAuditError(
                "Telemetria de custo computacional ausente; episódio retido em HIPÓTESE/HOLD.",
                reason="missing_compute_telemetry",
            )

        if callable(compute_telemetry):
            if seed is None:
                raise ComputeLedgerAuditError(
                    "Seed determinística obrigatória ausente antes da invocação do runner.",
                    reason="missing_seed",
                )
            validated_seed = _require_strict_int(seed, "seed", min_value=0)
            if validated_seed not in manifest.dataset.seeds:
                raise ComputeLedgerAuditError(
                    f"Seed {validated_seed} não declarada no manifesto F1 ({manifest.dataset.seeds}).",
                    reason="undeclared_manifest_seed",
                )
            raw_telemetry = compute_telemetry(validated_seed)
            if raw_telemetry is None:
                raise ComputeLedgerAuditError(
                    "Runner omitiu registro de custo computacional; episódio retido em HIPÓTESE/HOLD.",
                    reason="runner_omitted_compute_telemetry",
                )
        else:
            raw_telemetry = compute_telemetry

        ledger = self._coerce_compute_ledger(
            raw_telemetry,
            manifest=manifest,
            episode_id=episode_id,
            seed=seed,
        )
        ledger.validate(manifest=manifest)
        self._compute_ledgers.append(ledger)
        return ledger

    def _coerce_compute_ledger(
        self,
        raw_telemetry: EpisodeComputeLedger | Mapping[str, Any],
        *,
        manifest: ExperimentManifest,
        episode_id: str | None,
        seed: int | None,
    ) -> EpisodeComputeLedger:
        if isinstance(raw_telemetry, EpisodeComputeLedger):
            if episode_id is not None and raw_telemetry.episode_id != episode_id:
                raise ComputeLedgerAuditError(
                    "episode_id informado diverge do EpisodeComputeLedger retornado pelo runner.",
                    reason="episode_id_mismatch",
                )
            if seed is not None and (isinstance(seed, bool) or raw_telemetry.seed != seed):
                raise ComputeLedgerAuditError(
                    "seed informada diverge do EpisodeComputeLedger retornado pelo runner.",
                    reason="seed_mismatch",
                )
            if (
                isinstance(raw_telemetry.epistemic_label, str)
                and raw_telemetry.epistemic_label.strip().upper() == EPISTEMIC_LABEL_CONFIRMED
            ):
                raise ComputeLedgerAuditError(
                    "Runner não pode auto-declarar rótulo epistêmico 'CONFIRMADO' sem "
                    "verificação por replicação independente.",
                    reason=REASON_UNVERIFIED_CONFIRMED_SELF_REPORT,
                    epistemic_label=EPISTEMIC_LABEL_HYPOTHESIS,
                    gate_status=COMPUTE_GATE_HOLD,
                )
            return raw_telemetry

        if not isinstance(raw_telemetry, Mapping):
            raise ComputeLedgerAuditError(
                f"Telemetria de custo computacional inválida: esperado EpisodeComputeLedger ou Mapping, recebido {type(raw_telemetry).__name__}.",
                reason="invalid_compute_telemetry_type",
            )

        raw_epistemic_label = raw_telemetry.get("epistemic_label")
        if (
            isinstance(raw_epistemic_label, str)
            and raw_epistemic_label.strip().upper() == EPISTEMIC_LABEL_CONFIRMED
        ):
            raise ComputeLedgerAuditError(
                "Runner não pode auto-declarar rótulo epistêmico 'CONFIRMADO' em raw_telemetry; "
                "o rótulo máximo local é 'DERIVADO'.",
                reason=REASON_UNVERIFIED_CONFIRMED_SELF_REPORT,
                epistemic_label=EPISTEMIC_LABEL_HYPOTHESIS,
                gate_status=COMPUTE_GATE_HOLD,
            )
        if "gate_status" in raw_telemetry or "promotable" in raw_telemetry:
            raise ComputeLedgerAuditError(
                "Runner não pode sobrescrever diretamente 'gate_status' ou 'promotable' em "
                "raw_telemetry.",
                reason=REASON_UNVERIFIED_CONFIRMED_SELF_REPORT,
                epistemic_label=EPISTEMIC_LABEL_HYPOTHESIS,
                gate_status=COMPUTE_GATE_HOLD,
            )

        raw_episode_id = raw_telemetry.get("episode_id") if "episode_id" in raw_telemetry else None
        if episode_id is not None and raw_episode_id is not None and raw_episode_id != episode_id:
            raise ComputeLedgerAuditError(
                "episode_id informado diverge do valor emitido pelo runner.",
                reason="episode_id_mismatch",
            )
        resolved_episode_id = raw_episode_id if raw_episode_id is not None else episode_id
        if resolved_episode_id is None:
            raise ComputeLedgerAuditError(
                "episode_id obrigatório ausente no registro de custo computacional.",
                reason="missing_episode_id",
            )

        raw_seed = raw_telemetry.get("seed") if "seed" in raw_telemetry else None
        if seed is not None and raw_seed is not None:
            if isinstance(seed, bool) or isinstance(raw_seed, bool) or raw_seed != seed:
                raise ComputeLedgerAuditError(
                    "seed informada diverge da seed emitida pelo runner.",
                    reason="seed_mismatch",
                )
        resolved_seed = raw_seed if raw_seed is not None else seed
        if resolved_seed is None:
            raise ComputeLedgerAuditError(
                "seed determinística obrigatória ausente no registro de custo computacional.",
                reason="missing_seed",
            )

        for field_name in _REQUIRED_TELEMETRY_COST_FIELDS:
            if field_name not in raw_telemetry or raw_telemetry[field_name] is None:
                raise ComputeLedgerAuditError(
                    f"Campo obrigatório de custo '{field_name}' omitido pelo runner.",
                    reason=f"missing_{field_name}",
                )

        if "manifest_digest" in raw_telemetry:
            resolved_manifest_digest = raw_telemetry["manifest_digest"]
        else:
            resolved_manifest_digest = manifest.artifact_digest()

        resolved_epistemic_label = (
            raw_telemetry["epistemic_label"]
            if "epistemic_label" in raw_telemetry
            else EPISTEMIC_LABEL_DERIVED
        )

        return EpisodeComputeLedger(
            episode_id=resolved_episode_id,
            seed=resolved_seed,
            prompt_tokens=raw_telemetry["prompt_tokens"],
            completion_tokens=raw_telemetry["completion_tokens"],
            inference_ms=raw_telemetry["inference_ms"],
            estimated_flops=raw_telemetry["estimated_flops"],
            manifest_digest=resolved_manifest_digest,
            epistemic_label=resolved_epistemic_label,
            gate_status=COMPUTE_GATE_READY,
            promotable=True,
        )

    def assess_episode_promotion(
        self,
        ledger: EpisodeComputeLedger | None,
        *,
        manifest: ExperimentManifest | None = None,
    ) -> tuple[bool, str, str]:
        """Avalia elegibilidade de promoção sob disciplina τ (`(promotable, epistemic_label, gate_status)`)."""
        if ledger is None or not isinstance(ledger, EpisodeComputeLedger):
            return (False, EPISTEMIC_LABEL_HYPOTHESIS, COMPUTE_GATE_HOLD)
        try:
            ledger.validate(manifest=manifest)
        except (ComputeLedgerAuditError, InvalidManifestRequirementError):
            return (False, EPISTEMIC_LABEL_HYPOTHESIS, COMPUTE_GATE_HOLD)
        return (True, ledger.epistemic_label, ledger.gate_status)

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

    def generate_ood_trace_vector(
        self,
        *,
        seed: int,
        domain: str,
        environment_id: str,
        policy: GenericHarnessPolicy,
        horizon_steps: int = 4,
        perturbation_step: int | None = None,
        vector_id: str | None = None,
        agent_fn: Callable[[Mapping[str, Any]], str] | None = None,
        harness_config: Mapping[str, Any] | None = None,
        in_distribution_baseline_score: float | None = None,
        manifest: ExperimentManifest | None = None,
    ) -> OodTraceVector:
        """Gera um `OodTraceVector` determinístico validado contra `GenericHarnessPolicy`."""
        raise NotImplementedError(
            "EvaluatorInstrument.generate_ood_trace_vector ainda não implementado."
        )

    def verify_ood_trace_vector(
        self,
        vector: OodTraceVector,
        *,
        expected_seed: int | None = None,
        policy: GenericHarnessPolicy | None = None,
        manifest: ExperimentManifest | None = None,
        agent_fn: Callable[[Mapping[str, Any]], str] | None = None,
        recompute_trace: bool = True,
    ) -> OodTraceVector:
        """Verifica em modo fail-closed um `OodTraceVector` sob o instrumento de avaliação."""
        raise NotImplementedError(
            "EvaluatorInstrument.verify_ood_trace_vector ainda não implementado."
        )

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
        replication_gate: ThirdPartyReplicationGate | None = None,
        replication_evidence: ThirdPartyReplicationEvidence | None = None,
        replication_provider: Callable[
            [int, CanonicalCandidateIntake, BatteryVerdict], ThirdPartyReplicationEvidence | None
        ]
        | None = None,
        ood_harness_runner: UnifiedOodHarnessRunner | None = None,
        live_shift_scenarios: Sequence[LiveContextShiftScenario] = (),
        require_live_context_shift: bool = False,
        live_shift_evaluator: (
            Callable[[IsolatedEvaluableContext, LiveContextShiftScenario], LiveShiftParityResult]
            | None
        ) = None,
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
            replication_gate=replication_gate,
            ood_harness_runner=ood_harness_runner,
            live_shift_scenarios=live_shift_scenarios,
            require_live_context_shift=require_live_context_shift,
            prereg_contract=prereg_contract,
        )
        return pipeline.run_bounded_cycle(
            candidate_provider=candidate_provider,
            measured_at=measured_at,
            expires_at=expires_at,
            now_fn=now_fn,
            max_attempts=max_attempts,
            replication_evidence=replication_evidence,
            replication_provider=replication_provider,
            live_shift_evaluator=live_shift_evaluator,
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
        latency_budget_policy: LatencyBudgetPolicy | None = None,
    ) -> tuple[AvcTrendEstimate, AvcConditionalForecast]:
        """Executa o Observatório AVC F4 sobre medições F1/F2/F3 elegíveis em modo fail-closed."""
        observatory = AvcViabilityObservatory(
            key_registry=key_registry,
            latency_budget_policy=latency_budget_policy,
        )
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
        temporal_prereg_proof: TemporalPreregProof | None = None,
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
            temporal_prereg_proof=temporal_prereg_proof,
        )
