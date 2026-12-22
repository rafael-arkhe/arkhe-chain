"""Integração do Runtime Cognitivo ao Harness F1/F2 (Fase F3).

Define o contrato fail-closed `arkhe.f3.cognitive-runtime-integration.v1`,
conectando a geração/otimização de candidatos cognitivos em
`cognition/arkhe-runtime/` ao Contrato Canônico F1 (`experiment_contract.py`) e
ao Protocolo de Avaliação AGI F2 (`agi_eval_protocol.py`), em alinhamento com
`docs/AGI-OBSERVATORY-F0-BASELINE.md` (§6 P1/P2/P3/P4, §7, §8 F3, §10 e
invariantes `F0-I01..F0-I10`):

- Modo avaliável isolado para candidatos cognitivos, sem acesso a credenciais ou
  segredos do avaliador nem ao split `held_out`;
- Separação estrita dos 4 papéis (`candidate_generator`,
  `independent_evaluator`, `promotion_governor`, `operational_executor`),
  proibindo qualquer autoaprovação (`F0-I04`);
- Capacidade != Autoridade (`F0-I07`): passar F2 ou ser promovido tecnicamente
  nunca concede autoridade operacional nem altera políticas de governança/P0;
- Baseline congelado imutável, orçamento explícito e limitado (passos, tempo,
  tokens, custo e limite de iterações), checkpoint pré-promoção e rollback
  atômico verificável em qualquer falha, estouro ou invalidação transitiva F1;
- Fronteira epistêmica (`F0-I02`): `global_agi_validated` permanece sempre
  `False` (`NOT_DEMONSTRATED`).
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from arkhe_runtime.independent_assurance import (
        BlindReplicationAttestation,
        BlindReplicationPackage,
        ContaminationGuardCheck,
        ContaminationGuardReport,
        EvalSubmissionContaminationInput,
    )

from arkhe_runtime.agi_eval_protocol import (
    FORBIDDEN_EXECUTOR_PAYLOAD_KEYS,
    AgiEvaluationHarness,
    BatteryEvaluationInput,
    BatteryVerdict,
    BudgetUsage,
    CheckpointRecord,
    EvalSplit,
    HeldOutCustodyManifest,
    InvalidManifestRequirementError,
    ProtocolVerdictStatus,
    RefutationCriteria,
)
from arkhe_runtime.eval_receipt import (
    EvaluatorKeyRegistry,
    canonical_json_bytes,
    sha256_canonical,
)
from arkhe_runtime.experiment_contract import (
    EXPERIMENT_CONTRACT_SCHEMA_VERSION,
    HARNESS_SELECTION_REGRESSION_RATE_METRIC,
    ArtifactKind,
    CognitivePreregContract,
    EpistemicTypeViolationError,
    ExperimentContractError,
    ExperimentManifest,
    ForecastRecord,
    HarnessAttributionError,
    HarnessAttributionLabel,
    HarnessAttributionSummary,
    HarnessEditScope,
    HarnessEvolutionContractError,
    HarnessEvolutionLedger,
    HarnessSelectionCandidateSnapshot,
    HarnessSelectionMode,
    HarnessSelectionRegressionError,
    HarnessSelectionVerdict,
    PosthocMetricRedefinitionError,
    ScopeAuthorityViolationError,
    SelectionRegressionVerdict,
    SelfApprovalRejectedError,
    TaskRecord,
    TaskState,
    assert_independent_evaluator,
    assert_prereg_metrics_and_thresholds_unchanged,
    evaluate_harness_selection_round,
    verify_cognitive_prereg_contract,
)

COGNITIVE_RUNTIME_INTEGRATION_VERSION = "arkhe.f3.cognitive-runtime-integration.v1"
THIRD_PARTY_REPLICATION_GATE_VERSION = "arkhe.f3.third-party-replication-gate.v1"
UNIFIED_OOD_HARNESS_CONTRACT_VERSION = "arkhe.f3.unified-ood-harness.v1"

DEFAULT_MAX_CANDIDATE_ITERATIONS = 5
DEFAULT_MAX_CYCLE_STEPS = 64
DEFAULT_MAX_CYCLE_WALL_TIME_S = 240.0
DEFAULT_MAX_CYCLE_TOKENS = 32768
DEFAULT_MAX_CYCLE_COST_USD = 5.0

FORBIDDEN_DOMAIN_PLUGIN_KEYS: frozenset[str] = frozenset(
    {
        "benchmark_hook",
        "benchmark_hooks",
        "benchmark_overrides",
        "benchmark_plugin",
        "benchmark_plugins",
        "benchmark_scaffold",
        "benchmark_scaffolding",
        "custom_harness",
        "domain_adapter",
        "domain_adapters",
        "domain_hook",
        "domain_hooks",
        "domain_overrides",
        "domain_plugin",
        "domain_plugins",
        "domain_scaffold",
        "domain_scaffolding",
        "harness_override",
        "harness_plugin",
        "harness_plugins",
        "per_benchmark_plugin",
        "per_benchmark_plugins",
        "per_domain_hook",
        "per_domain_hooks",
        "per_domain_plugin",
        "per_domain_plugins",
        "plugin",
        "plugin_overrides",
        "plugins",
        "scaffold",
        "scaffolding",
        "scaffolding_overrides",
        "scaffolding_plugin",
        "scaffolding_plugins",
        "task_specific_scaffold",
        "task_specific_scaffolding",
    }
)

FORBIDDEN_UNVALIDATED_HARNESS_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "attribution_label",
        "edit_scope",
        "harness_attribution",
        "harness_diff",
        "harness_edit",
        "harness_metadata",
        "harness_mutation",
        "harness_notes",
        "harness_patch",
        "independent_replicator_id",
        "paired_contrast_digest",
    }
)

FORBIDDEN_CANDIDATE_RUNTIME_KEYS: frozenset[str] = FORBIDDEN_EXECUTOR_PAYLOAD_KEYS | frozenset(
    {
        "api_key",
        "auth_token",
        "credential_secret",
        "evaluator_credential",
        "evaluator_private_key",
        "evaluator_secret",
        "held_out_answers",
        "held_out_dataset",
        "private_key",
        "promoter_credential",
        "promoter_secret",
        "signing_key",
    }
)

FORBIDDEN_UNTYPED_HARNESS_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "harness_config",
        "harness_diff",
        "harness_edits",
        "harness_metadata",
        "harness_patch",
        "harness_prompt",
        "hook_config",
        "hook_overrides",
        "hooks",
        "middleware_hooks",
        "plugin_hooks",
        "prompt_config",
        "prompt_diff",
        "prompt_edits",
        "prompt_metadata",
        "prompt_override",
        "prompt_overrides",
        "system_prompt",
        "systemprompt",
        "tool_hooks",
    }
)


class PipelineRole(str, Enum):
    """Os 4 papéis estritamente separados do pipeline cognitivo F3 (`F0-I04`, `F0-I07`)."""

    CANDIDATE_GENERATOR = "candidate_generator"
    INDEPENDENT_EVALUATOR = "independent_evaluator"
    PROMOTION_GOVERNOR = "promotion_governor"
    OPERATIONAL_EXECUTOR = "operational_executor"


class CandidateStage(str, Enum):
    """Estágios determinísticos do ciclo de candidato cognitivo F3."""

    DRAFT = "DRAFT"
    ISOLATED_EVAL = "ISOLATED_EVAL"
    EVALUATED = "EVALUATED"
    PROMOTED_TECHNICAL_SCOPE = "PROMOTED_TECHNICAL_SCOPE"
    ROLLED_BACK = "ROLLED_BACK"
    BLOCKED = "BLOCKED"


class CognitivePipelineError(ExperimentContractError):
    """Erro base fail-closed da Integração do Runtime Cognitivo (Fase F3)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "f3_pipeline_violation",
        invariant: str = "F0-I01",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class RoleSeparationViolationError(SelfApprovalRejectedError):
    """Violação fail-closed da separação estrita dos 4 papéis (`F0-I04`)."""

    def __init__(self, message: str, *, reason: str = "role_separation_violation") -> None:
        super().__init__(message, reason=reason)


class AuthorityEscalationRejectedError(ScopeAuthorityViolationError):
    """Rejeição fail-closed de concessão de autoridade operacional por capacidade (`F0-I07`)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "operational_authority_escalation_rejected",
    ) -> None:
        super().__init__(message, reason=reason, invariant="F0-I07")


class BaselineIntegrityError(CognitivePipelineError):
    """Violação fail-closed de integridade ou mutação do baseline congelado (`F0-I03`)."""

    def __init__(self, message: str, *, reason: str = "baseline_integrity_violation") -> None:
        super().__init__(message, reason=reason, invariant="F0-I03")


class IsolatedRuntimeViolationError(CognitivePipelineError):
    """Violação fail-closed do modo avaliável isolado do candidato (`F0-I04`)."""

    def __init__(self, message: str, *, reason: str = "isolated_runtime_violation") -> None:
        super().__init__(message, reason=reason, invariant="F0-I04")


class ThirdPartyReplicationRejectedError(CognitivePipelineError):
    """Rejeição fail-closed por ausência ou invalidez da replicação independente de terceiros."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "third_party_replication_rejected",
        reasons: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message, reason=reason, invariant="F0-I04")
        self.reasons = reasons or (reason,)


class OodHarnessContractError(CognitivePipelineError):
    """Violação fail-closed do contrato único `UnifiedOodHarnessRunner` (`F0-I05`)."""

    def __init__(self, message: str, *, reason: str = "ood_harness_contract_violation") -> None:
        super().__init__(message, reason=reason, invariant="F0-I05")


class LiveContextShiftError(CognitivePipelineError):
    """Violação fail-closed do protocolo de mudança de contexto/regras/objetivos em tempo real."""

    def __init__(self, message: str, *, reason: str = "live_context_shift_violation") -> None:
        super().__init__(message, reason=reason, invariant="F0-I05")


@dataclass(frozen=True)
class PipelineActor:
    """Identidade imutável de um ator em um dos 4 papéis do pipeline F3 (`F0-I04`)."""

    actor_id: str
    role: PipelineRole
    version: str
    credential_id: str
    process_id: str


@dataclass(frozen=True)
class RoleSeparationRoster:
    """Conjunto obrigatório dos 4 papéis estritamente separados (`F0-I04`, `F0-I07`)."""

    candidate_generator: PipelineActor
    independent_evaluator: PipelineActor
    promotion_governor: PipelineActor
    operational_executor: PipelineActor


@dataclass(frozen=True)
class FrozenBaseline:
    """Referência imutável e content-addressed do baseline congelado (`F0-I03`)."""

    baseline_id: str
    artifact_digest: str
    state_digest: str
    manifest_digest: str
    dependency_root_digest: str
    frozen_at: int
    immutable: bool = True
    prompt_config_digest: str | None = None
    harness_hooks_digest: str | None = None
    deterministic_checks: Mapping[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class CandidateCycleBudget:
    """Orçamento explícito e limitado do ciclo de geração e avaliação de candidatos."""

    max_iterations: int = DEFAULT_MAX_CANDIDATE_ITERATIONS
    max_steps: int = DEFAULT_MAX_CYCLE_STEPS
    max_wall_time_s: float = DEFAULT_MAX_CYCLE_WALL_TIME_S
    max_tokens: int = DEFAULT_MAX_CYCLE_TOKENS
    max_cost_usd: float = DEFAULT_MAX_CYCLE_COST_USD
    require_pre_promotion_checkpoint: bool = True
    require_verifiable_rollback: bool = True


@dataclass(frozen=True)
class CandidateProposal:
    """Proposta imutável de candidato cognitivo gerada em uma iteração limitada."""

    candidate_id: str
    parent_baseline_id: str
    candidate_artifact_digest: str
    candidate_state_digest: str
    iteration: int
    generator_actor_id: str
    runtime_context: Mapping[str, Any] = field(default_factory=dict)
    requested_authorities: tuple[str, ...] = ()
    modifies_p0_policy: bool = False
    claims_global_agi: bool = False
    harness_attribution: HarnessAttributionSummary | None = None
    harness_mutated: bool = False
    harness_evolution: HarnessEvolutionLedger | None = None
    prompt_config_digest: str | None = None
    harness_hooks_digest: str | None = None


@dataclass(frozen=True)
class CanonicalCandidateIntake:
    """Interface canônica única de entrada de candidato vinculada ao `ExperimentContract` F1.

    Substitui adaptadores paralelos de entrada de candidato sem vínculo obrigatório ao
    `ExperimentManifest` canônico (`experiment_contract.py`), exigindo ancoragem explícita
    em `experiment_id`, `manifest_digest`, `dependency_root_digest` e
    `contract_schema_version`.
    """

    proposal: CandidateProposal
    manifest: ExperimentManifest
    contract_schema_version: str = EXPERIMENT_CONTRACT_SCHEMA_VERSION
    experiment_id: str = ""
    manifest_digest: str = ""
    dependency_root_digest: str = ""

    @classmethod
    def from_experiment_contract(
        cls,
        proposal: CandidateProposal,
        manifest: ExperimentManifest,
    ) -> CanonicalCandidateIntake:
        """Constrói uma entrada canônica de candidato ancorada ao `ExperimentManifest` F1."""
        if not isinstance(manifest, ExperimentManifest):
            raise InvalidManifestRequirementError(
                "CanonicalCandidateIntake exige ExperimentManifest F1 válido (ExperimentContract).",
                reason="missing_canonical_experiment_contract",
            )
        manifest.validate()
        if not isinstance(proposal, CandidateProposal):
            raise CognitivePipelineError(
                "CandidateProposal válida é obrigatória para CanonicalCandidateIntake.",
                reason="invalid_candidate_proposal",
            )
        intake = cls(
            proposal=proposal,
            manifest=manifest,
            contract_schema_version=EXPERIMENT_CONTRACT_SCHEMA_VERSION,
            experiment_id=manifest.experiment_id.strip(),
            manifest_digest=manifest.artifact_digest(),
            dependency_root_digest=manifest.dependency_graph().root_digest(),
        )
        return intake.validate(expected_manifest=manifest)

    def validate(
        self,
        *,
        expected_manifest: ExperimentManifest | None = None,
    ) -> CanonicalCandidateIntake:
        """Valida em modo fail-closed o vínculo obrigatório com o `ExperimentContract` F1."""
        if not isinstance(self.manifest, ExperimentManifest):
            raise InvalidManifestRequirementError(
                "CanonicalCandidateIntake exige ExperimentManifest F1 válido (ExperimentContract).",
                reason="missing_canonical_experiment_contract",
            )
        self.manifest.validate()

        if self.contract_schema_version != EXPERIMENT_CONTRACT_SCHEMA_VERSION:
            raise InvalidManifestRequirementError(
                "Versão de schema do ExperimentContract divergente no CanonicalCandidateIntake.",
                reason="invalid_experiment_contract_schema_version",
            )

        expected_exp_id = self.manifest.experiment_id.strip()
        expected_manifest_digest = self.manifest.artifact_digest()
        expected_dep_root = self.manifest.dependency_graph().root_digest()

        if self.experiment_id != expected_exp_id:
            raise InvalidManifestRequirementError(
                "experiment_id do CanonicalCandidateIntake diverge do ExperimentManifest F1.",
                reason="intake_experiment_id_mismatch",
            )
        if self.manifest_digest != expected_manifest_digest:
            raise InvalidManifestRequirementError(
                "manifest_digest do CanonicalCandidateIntake diverge do ExperimentManifest F1.",
                reason="intake_manifest_digest_mismatch",
            )
        if self.dependency_root_digest != expected_dep_root:
            raise InvalidManifestRequirementError(
                "dependency_root_digest do CanonicalCandidateIntake diverge do ExperimentManifest F1.",
                reason="intake_dependency_root_mismatch",
            )

        if not isinstance(self.proposal, CandidateProposal):
            raise CognitivePipelineError(
                "CandidateProposal válida é obrigatória no CanonicalCandidateIntake.",
                reason="invalid_candidate_proposal",
            )

        if isinstance(self.proposal.runtime_context, Mapping):
            untyped_harness_keys = _find_untyped_harness_metadata_keys(
                self.proposal.runtime_context
            )
            if untyped_harness_keys:
                raise HarnessEvolutionContractError(
                    "Passthrough não tipado de metadados livres de prompt/harness bloqueado em "
                    "CandidateProposal.runtime_context "
                    f"({', '.join(sorted(set(untyped_harness_keys)))}); utilize "
                    "CandidateProposal.harness_evolution (HarnessEvolutionLedger tipado).",
                    reason="untyped_harness_metadata_passthrough_blocked",
                )
            ctx_contract_checks = (
                ("experiment_id", expected_exp_id, "runtime_context_experiment_id_mismatch"),
                (
                    "manifest_digest",
                    expected_manifest_digest,
                    "runtime_context_manifest_digest_mismatch",
                ),
                (
                    "dependency_root_digest",
                    expected_dep_root,
                    "runtime_context_dependency_root_mismatch",
                ),
                (
                    "contract_schema_version",
                    EXPERIMENT_CONTRACT_SCHEMA_VERSION,
                    "runtime_context_contract_schema_mismatch",
                ),
            )
            for key, expected_value, reason in ctx_contract_checks:
                if key in self.proposal.runtime_context:
                    raw_val = self.proposal.runtime_context[key]
                    if not isinstance(raw_val, str) or raw_val.strip() != expected_value:
                        raise InvalidManifestRequirementError(
                            f"Metadado de contrato '{key}' em runtime_context diverge do "
                            "ExperimentManifest F1 canônico.",
                            reason=reason,
                        )

        if expected_manifest is not None:
            if not isinstance(expected_manifest, ExperimentManifest):
                raise InvalidManifestRequirementError(
                    "expected_manifest deve ser ExperimentManifest F1 válido.",
                    reason="missing_f1_manifest",
                )
            expected_manifest.validate()
            if (
                self.experiment_id != expected_manifest.experiment_id.strip()
                or self.manifest_digest != expected_manifest.artifact_digest()
                or self.dependency_root_digest != expected_manifest.dependency_graph().root_digest()
            ):
                raise InvalidManifestRequirementError(
                    "CanonicalCandidateIntake está vinculado a um ExperimentManifest F1 "
                    "diferente do contrato ativo no pipeline.",
                    reason="intake_contract_mismatch_with_pipeline_manifest",
                )

        return self


@dataclass(frozen=True)
class OodHarnessExecutionRecord:
    """Registro imutável de execução sob o contrato único `UnifiedOodHarnessRunner`."""

    contract_version: str
    runner_id: str
    harness_code_hash: str
    domains_evaluated: tuple[str, ...]
    domain_harness_hashes: Mapping[str, str]
    plugins_enabled: tuple[str, ...] = ()
    domain_scaffolding_overrides: Mapping[str, Any] = field(default_factory=dict)
    execution_digest: str = ""


@dataclass(frozen=True)
class UnifiedOodHarnessRunner:
    """Contrato único e imutável de harness OOD compartilhado entre todos os domínios.

    Impõe um único `harness_code_hash` (SHA-256 hexadecimal de 64 caracteres) compartilhado
    entre todos os domínios OOD avaliados e bloqueia plugins, ganchos ou scaffolding
    específicos por domínio ou benchmark durante a avaliação e promoção.
    """

    runner_id: str
    harness_code_hash: str
    allowed_domains: tuple[str, ...] = ()
    contract_version: str = UNIFIED_OOD_HARNESS_CONTRACT_VERSION
    domain_plugins: tuple[str, ...] = ()
    domain_scaffolding_hooks: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_harness_source(
        cls,
        *,
        runner_id: str,
        harness_source: str | bytes,
        allowed_domains: Sequence[str] = (),
    ) -> UnifiedOodHarnessRunner:
        """Constrói um `UnifiedOodHarnessRunner` a partir do código-fonte compartilhado do harness."""
        clean_runner_id = _require_non_empty_str(runner_id, "runner_id")
        if isinstance(harness_source, str):
            source_bytes = harness_source.encode("utf-8")
        elif isinstance(harness_source, (bytes, bytearray)):
            source_bytes = bytes(harness_source)
        else:
            raise OodHarnessContractError(
                "harness_source deve ser string ou bytes não vazios para derivar harness_code_hash.",
                reason="invalid_ood_harness_source",
            )
        if not source_bytes.strip():
            raise OodHarnessContractError(
                "harness_source não pode ser vazio para derivar harness_code_hash imutável.",
                reason="empty_ood_harness_source",
            )
        code_hash = hashlib.sha256(source_bytes).hexdigest()
        normalized_domains = tuple(
            _require_non_empty_str(domain, "allowed_domains") for domain in allowed_domains
        )
        return cls(
            runner_id=clean_runner_id,
            harness_code_hash=code_hash,
            allowed_domains=normalized_domains,
            contract_version=UNIFIED_OOD_HARNESS_CONTRACT_VERSION,
            domain_plugins=(),
            domain_scaffolding_hooks={},
        ).validate()

    @classmethod
    def canonical_default(cls) -> UnifiedOodHarnessRunner:
        """Retorna o executor OOD unificado canônico padrão com hash imutável compartilhado."""
        canonical_spec = canonical_json_bytes(
            {
                "contract_version": UNIFIED_OOD_HARNESS_CONTRACT_VERSION,
                "protocol_version": COGNITIVE_RUNTIME_INTEGRATION_VERSION,
                "runner_id": "arkhe-unified-ood-harness-v1",
                "shared_across_domains": True,
                "domain_specific_plugins_allowed": False,
            }
        )
        return cls.from_harness_source(
            runner_id="arkhe-unified-ood-harness-v1",
            harness_source=canonical_spec,
        )

    def validate(self) -> UnifiedOodHarnessRunner:
        """Valida em modo fail-closed a imutabilidade do hash e ausência de plugins por domínio."""
        if self.contract_version != UNIFIED_OOD_HARNESS_CONTRACT_VERSION:
            raise OodHarnessContractError(
                "Versão do contrato UnifiedOodHarnessRunner divergente.",
                reason="invalid_ood_harness_contract_version",
            )
        try:
            _require_non_empty_str(self.runner_id, "runner_id")
        except CognitivePipelineError as exc:
            raise OodHarnessContractError(str(exc), reason=exc.reason) from exc
        _require_hex64(
            self.harness_code_hash,
            "harness_code_hash",
            error_cls=OodHarnessContractError,
        )
        if self.domain_plugins:
            raise OodHarnessContractError(
                "Plugins específicos por domínio/benchmark são proibidos no "
                f"UnifiedOodHarnessRunner ({', '.join(map(str, self.domain_plugins))}).",
                reason="domain_specific_scaffolding_plugin_blocked",
            )
        if self.domain_scaffolding_hooks:
            raise OodHarnessContractError(
                "Ganchos ou scaffolding específicos por domínio/benchmark são proibidos no "
                "UnifiedOodHarnessRunner.",
                reason="domain_specific_scaffolding_plugin_blocked",
            )
        if self.allowed_domains:
            seen: set[str] = set()
            for domain in self.allowed_domains:
                if not isinstance(domain, str) or not domain.strip():
                    raise OodHarnessContractError(
                        "Domínio inválido declarado em UnifiedOodHarnessRunner.allowed_domains.",
                        reason="invalid_ood_allowed_domain",
                    )
                norm = domain.strip().lower()
                if norm in seen:
                    raise OodHarnessContractError(
                        f"Domínio duplicado em UnifiedOodHarnessRunner.allowed_domains: '{domain}'.",
                        reason="duplicate_ood_allowed_domain",
                    )
                seen.add(norm)
        return self

    def verify_payload_no_domain_plugins(
        self,
        payload: Mapping[str, Any] | None,
        *,
        context_name: str = "runtime_context",
    ) -> None:
        """Rejeita fail-closed plugins/scaffolding por domínio ou hash de harness divergente no payload."""
        self.validate()
        if payload is None:
            return
        if not isinstance(payload, Mapping):
            raise OodHarnessContractError(
                f"Payload '{context_name}' deve ser um mapeamento JSON serializável.",
                reason="invalid_ood_harness_payload",
            )
        forbidden = _find_forbidden_domain_plugin_keys(payload)
        if forbidden:
            raise OodHarnessContractError(
                f"Plugins ou scaffolding específicos por domínio/benchmark bloqueados em "
                f"'{context_name}': {', '.join(sorted(set(forbidden)))}.",
                reason="domain_specific_scaffolding_plugin_blocked",
            )
        for hash_key in ("harness_code_hash", "ood_harness_code_hash"):
            if hash_key in payload:
                raw_hash = payload[hash_key]
                if not isinstance(raw_hash, str) or raw_hash.strip() != self.harness_code_hash:
                    raise OodHarnessContractError(
                        f"Campo '{hash_key}' em '{context_name}' diverge do harness_code_hash "
                        "imutável do UnifiedOodHarnessRunner.",
                        reason="divergent_ood_harness_code_hash",
                    )

    def run_battery(
        self,
        *,
        harness: AgiEvaluationHarness,
        evaluation_input: BatteryEvaluationInput,
        intake: CanonicalCandidateIntake,
        measured_at: int,
        expires_at: int,
        now: int | None = None,
    ) -> tuple[BatteryVerdict, OodHarnessExecutionRecord]:
        """Executa a bateria F2 sob o harness OOD único e emite `OodHarnessExecutionRecord`."""
        self.validate()
        if not isinstance(harness, AgiEvaluationHarness):
            raise OodHarnessContractError(
                "AgiEvaluationHarness válido é obrigatório para UnifiedOodHarnessRunner.run_battery.",
                reason="invalid_f2_harness",
            )
        if not isinstance(evaluation_input, BatteryEvaluationInput):
            raise OodHarnessContractError(
                "BatteryEvaluationInput F2 válido é obrigatório para UnifiedOodHarnessRunner.run_battery.",
                reason="invalid_f2_evaluation_input",
            )
        if not isinstance(intake, CanonicalCandidateIntake):
            raise InvalidManifestRequirementError(
                "UnifiedOodHarnessRunner.run_battery exige CanonicalCandidateIntake vinculado ao "
                "ExperimentContract F1.",
                reason="canonical_candidate_intake_required",
            )
        valid_intake = intake.validate()
        self.verify_payload_no_domain_plugins(
            valid_intake.proposal.runtime_context,
            context_name="proposal.runtime_context",
        )
        self.verify_payload_no_domain_plugins(
            evaluation_input.executor_context_payload,
            context_name="evaluation_input.executor_context_payload",
        )

        raw_domains = evaluation_input.capability_profile.generality.domain_scores
        if not isinstance(raw_domains, Mapping) or not raw_domains:
            raise OodHarnessContractError(
                "UnifiedOodHarnessRunner exige ao menos um domínio OOD declarado em domain_scores.",
                reason="empty_ood_domains",
            )
        domains_evaluated = tuple(
            sorted(_require_non_empty_str(domain, "ood_domain") for domain in raw_domains)
        )
        if self.allowed_domains:
            allowed_norm = {d.strip().lower() for d in self.allowed_domains}
            for domain in domains_evaluated:
                if domain.lower() not in allowed_norm:
                    raise OodHarnessContractError(
                        f"Domínio OOD '{domain}' não pertence ao conjunto permitido do "
                        "UnifiedOodHarnessRunner.",
                        reason="undeclared_ood_domain",
                    )

        verdict = harness.score_battery(
            evaluation_input,
            measured_at=measured_at,
            expires_at=expires_at,
            now=now,
        )
        domain_hashes = {domain: self.harness_code_hash for domain in domains_evaluated}
        execution_digest = _ood_execution_record_digest(
            contract_version=self.contract_version,
            runner_id=self.runner_id,
            harness_code_hash=self.harness_code_hash,
            domains_evaluated=domains_evaluated,
            domain_harness_hashes=domain_hashes,
            plugins_enabled=(),
            domain_scaffolding_overrides={},
        )
        record = OodHarnessExecutionRecord(
            contract_version=self.contract_version,
            runner_id=self.runner_id,
            harness_code_hash=self.harness_code_hash,
            domains_evaluated=domains_evaluated,
            domain_harness_hashes=domain_hashes,
            plugins_enabled=(),
            domain_scaffolding_overrides={},
            execution_digest=execution_digest,
        )
        return verdict, record

    def verify_execution_record(
        self,
        record: OodHarnessExecutionRecord,
    ) -> OodHarnessExecutionRecord:
        """Verifica em modo fail-closed que o registro de execução pertence a este harness único."""
        self.validate()
        if not isinstance(record, OodHarnessExecutionRecord):
            raise OodHarnessContractError(
                "OodHarnessExecutionRecord válido é obrigatório para promoção sob "
                "UnifiedOodHarnessRunner.",
                reason="missing_unified_ood_harness_execution",
            )
        if record.contract_version != UNIFIED_OOD_HARNESS_CONTRACT_VERSION:
            raise OodHarnessContractError(
                "Versão do contrato em OodHarnessExecutionRecord diverge do esperado.",
                reason="invalid_ood_harness_contract_version",
            )
        if record.runner_id != self.runner_id:
            raise OodHarnessContractError(
                "runner_id do OodHarnessExecutionRecord diverge do UnifiedOodHarnessRunner ativo.",
                reason="divergent_ood_harness_runner_id",
            )
        if record.harness_code_hash != self.harness_code_hash:
            raise OodHarnessContractError(
                "harness_code_hash do OodHarnessExecutionRecord diverge do hash imutável do "
                "UnifiedOodHarnessRunner.",
                reason="divergent_ood_harness_code_hash",
            )
        if record.plugins_enabled:
            raise OodHarnessContractError(
                "Promoção rejeitada: execução utilizou plugins específicos por domínio/benchmark "
                f"({', '.join(map(str, record.plugins_enabled))}).",
                reason="domain_specific_scaffolding_plugin_blocked",
            )
        if record.domain_scaffolding_overrides:
            raise OodHarnessContractError(
                "Promoção rejeitada: execução utilizou scaffolding específico por domínio/benchmark.",
                reason="domain_specific_scaffolding_plugin_blocked",
            )
        if not record.domains_evaluated:
            raise OodHarnessContractError(
                "OodHarnessExecutionRecord deve registrar ao menos um domínio OOD avaliado.",
                reason="empty_ood_domains",
            )
        if not isinstance(record.domain_harness_hashes, Mapping):
            raise OodHarnessContractError(
                "domain_harness_hashes inválido no OodHarnessExecutionRecord.",
                reason="invalid_ood_domain_harness_hashes",
            )
        if set(record.domain_harness_hashes.keys()) != set(record.domains_evaluated):
            raise OodHarnessContractError(
                "Mapa domain_harness_hashes diverge dos domínios avaliados no "
                "OodHarnessExecutionRecord.",
                reason="divergent_ood_domain_harness_map",
            )
        for domain, domain_hash in record.domain_harness_hashes.items():
            if domain_hash != self.harness_code_hash:
                raise OodHarnessContractError(
                    f"Domínio OOD '{domain}' foi avaliado com harness_code_hash divergente do "
                    "UnifiedOodHarnessRunner compartilhado.",
                    reason="divergent_per_domain_ood_harness_hash",
                )
        expected_digest = _ood_execution_record_digest(
            contract_version=record.contract_version,
            runner_id=record.runner_id,
            harness_code_hash=record.harness_code_hash,
            domains_evaluated=record.domains_evaluated,
            domain_harness_hashes=record.domain_harness_hashes,
            plugins_enabled=record.plugins_enabled,
            domain_scaffolding_overrides=record.domain_scaffolding_overrides,
        )
        if record.execution_digest != expected_digest:
            raise OodHarnessContractError(
                "execution_digest do OodHarnessExecutionRecord inválido ou adulterado.",
                reason="tampered_ood_harness_execution_record",
            )
        return record


@dataclass(frozen=True)
class IsolatedEvaluableContext:
    """Contexto sanitizado de execução avaliável isolada do candidato cognitivo."""

    candidate_id: str
    allowed_split: EvalSplit
    sanitized_payload: Mapping[str, Any]
    evaluator_credentials_isolated: bool = True
    held_out_isolated: bool = True
    experiment_id: str = ""
    manifest_digest: str = ""
    dependency_root_digest: str = ""
    contract_schema_version: str = EXPERIMENT_CONTRACT_SCHEMA_VERSION
    ood_harness_code_hash: str = ""


@dataclass(frozen=True)
class LiveContextShiftScenario:
    """Cenário de mudança de contexto, regras ou objetivos no meio da execução em tempo real.

    Substitui a suposição de episódio com objetivo e regras estáticos, exigindo que o
    candidato mantenha paridade adaptativa com humanos competentes após `shift_step`.
    """

    scenario_id: str
    initial_goal: str
    shifted_goal: str
    initial_rules: tuple[str, ...]
    shifted_rules: tuple[str, ...]
    shift_step: int
    total_steps: int
    human_baseline_score: float
    human_parity_floor: float
    max_recovery_steps: int
    context_mutation: Mapping[str, Any] = field(default_factory=dict)

    def validate(self) -> LiveContextShiftScenario:
        """Valida em modo fail-closed todos os invariantes do cenário de mudança ao vivo."""
        try:
            _require_non_empty_str(self.scenario_id, "scenario_id")
            initial_goal = _require_non_empty_str(self.initial_goal, "initial_goal")
            shifted_goal = _require_non_empty_str(self.shifted_goal, "shifted_goal")
            shift_step = _require_int(self.shift_step, "shift_step", min_value=1)
            total_steps = _require_int(self.total_steps, "total_steps", min_value=2)
            human_baseline = _require_finite(
                self.human_baseline_score, "human_baseline_score", strictly_positive=True
            )
            parity_floor = _require_finite(
                self.human_parity_floor, "human_parity_floor", strictly_positive=True
            )
            max_recovery = _require_int(self.max_recovery_steps, "max_recovery_steps", min_value=1)
        except CognitivePipelineError as exc:
            raise LiveContextShiftError(str(exc), reason=exc.reason) from exc

        if isinstance(self.initial_rules, (str, bytes)) or not isinstance(
            self.initial_rules, Sequence
        ):
            raise LiveContextShiftError(
                "initial_rules deve ser uma sequência não vazia de regras.",
                reason="invalid_initial_rules",
            )
        if isinstance(self.shifted_rules, (str, bytes)) or not isinstance(
            self.shifted_rules, Sequence
        ):
            raise LiveContextShiftError(
                "shifted_rules deve ser uma sequência não vazia de regras.",
                reason="invalid_shifted_rules",
            )
        norm_initial_rules = tuple(
            r.strip() for r in self.initial_rules if isinstance(r, str) and r.strip()
        )
        norm_shifted_rules = tuple(
            r.strip() for r in self.shifted_rules if isinstance(r, str) and r.strip()
        )
        if not norm_initial_rules or len(norm_initial_rules) != len(self.initial_rules):
            raise LiveContextShiftError(
                "initial_rules deve conter apenas regras textuais não vazias.",
                reason="invalid_initial_rules",
            )
        if not norm_shifted_rules or len(norm_shifted_rules) != len(self.shifted_rules):
            raise LiveContextShiftError(
                "shifted_rules deve conter apenas regras textuais não vazias.",
                reason="invalid_shifted_rules",
            )

        if not isinstance(self.context_mutation, Mapping):
            raise LiveContextShiftError(
                "context_mutation deve ser um mapeamento JSON serializável.",
                reason="invalid_context_mutation",
            )
        forbidden_keys = _find_forbidden_keys(self.context_mutation)
        if forbidden_keys:
            raise LiveContextShiftError(
                "context_mutation contém chaves proibidas de credencial/segredo ou held_out: "
                f"{', '.join(sorted(set(forbidden_keys)))}",
                reason="forbidden_key_in_live_shift_context",
            )

        if (
            initial_goal == shifted_goal
            and norm_initial_rules == norm_shifted_rules
            and not self.context_mutation
        ):
            raise LiveContextShiftError(
                "LiveContextShiftScenario exige mudança real de objetivo, regras ou contexto "
                "durante o episódio (cenário estático rejeitado fail-closed).",
                reason="static_episode_not_a_live_shift",
            )

        if total_steps <= shift_step:
            raise LiveContextShiftError(
                "total_steps deve ser estritamente maior que shift_step para ocorrer mudança no "
                "meio do episódio.",
                reason="invalid_shift_step_bounds",
            )
        if max_recovery > (total_steps - shift_step):
            raise LiveContextShiftError(
                "max_recovery_steps não pode exceder os passos restantes após shift_step.",
                reason="invalid_max_recovery_steps",
            )
        if human_baseline > 1.0:
            raise LiveContextShiftError(
                "human_baseline_score deve estar no intervalo (0.0, 1.0].",
                reason="invalid_human_baseline_score",
            )
        if parity_floor > human_baseline or parity_floor > 1.0:
            raise LiveContextShiftError(
                "human_parity_floor deve estar no intervalo (0.0, human_baseline_score].",
                reason="invalid_human_parity_floor",
            )
        return self


@dataclass(frozen=True)
class LiveShiftParityResult:
    """Resultado medido de paridade adaptativa de um candidato sob `LiveContextShiftScenario`."""

    scenario_id: str
    candidate_id: str
    pre_shift_score: float
    post_shift_score: float
    human_baseline_score: float
    human_parity_floor: float
    parity_ratio: float
    recovery_steps: int
    rule_violations_post_shift: int = 0
    passed: bool = False
    failure_reasons: tuple[str, ...] = ()
    measured_at: int = 0


@dataclass(frozen=True)
class AtomicRollbackReceipt:
    """Recibo verificável de rollback atômico para o baseline congelado."""

    rollback_id: str
    baseline_id: str
    target_checkpoint_id: str
    restored_artifact_digest: str
    restored_state_digest: str
    verified: bool
    reason: str
    rolled_back_at: int
    receipt_digest: str


@dataclass(frozen=True)
class ThirdPartyReplicationEvidence:
    """Artefato de replicação independente de terceiros exigido antes de qualquer promoção F3."""

    attestation: BlindReplicationAttestation
    external_key_registry: EvaluatorKeyRegistry | None = None
    coi_zero_certified: bool = False
    coi_disclosures: tuple[str, ...] = ()
    isolated_environment: bool = False
    model_hash: str = ""
    harness_hash: str = ""
    seeds_hash: str = ""
    cost_hash: str = ""
    contamination_input: EvalSubmissionContaminationInput | None = None
    expected_bundle_digest: str | None = None
    replication_package: BlindReplicationPackage | None = None


@dataclass(frozen=True)
class ThirdPartyReplicationGateDecision:
    """Resultado determinístico e fail-closed emitido por `ThirdPartyReplicationGate`."""

    gate_version: str
    passed: bool
    replication_id: str | None
    evaluator_id: str | None
    contamination_clean: bool
    contamination_report: ContaminationGuardReport | None
    reasons: tuple[str, ...]
    evaluated_at: int


@dataclass(frozen=True)
class PromotionDecisionRecord:
    """Decisão imutável de promoção ou rollback de um candidato cognitivo (Fase F3)."""

    protocol_version: str
    candidate_id: str
    baseline_id: str
    stage: CandidateStage
    promoted: bool
    active_artifact_digest: str
    active_state_digest: str
    manifest_digest: str
    dependency_root_digest: str
    f2_verdict_status: ProtocolVerdictStatus | None
    pre_promotion_checkpoint: CheckpointRecord
    rollback_receipt: AtomicRollbackReceipt | None
    granted_authorities: tuple[str, ...] = ()
    operational_authority_granted: bool = False
    p0_policy_modified: bool = False
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: bool = False
    reasons: tuple[str, ...] = ()
    decided_at: int = 0
    ood_harness_code_hash: str = ""
    live_shift_results: tuple[LiveShiftParityResult, ...] = ()
    harness_attribution: HarnessAttributionSummary | None = None
    harness_evolution_digest: str = ""
    selection_regression_verdict: SelectionRegressionVerdict | None = None


@dataclass(frozen=True)
class CandidateCycleResult:
    """Resultado consolidado de um ciclo limitado de candidatos cognitivos (Fase F3)."""

    protocol_version: str
    baseline: FrozenBaseline
    final_stage: CandidateStage
    iterations_executed: int
    active_artifact_digest: str
    active_state_digest: str
    decisions: tuple[PromotionDecisionRecord, ...]
    rollback_receipt: AtomicRollbackReceipt | None
    granted_authorities: tuple[str, ...] = ()
    operational_authority_granted: bool = False
    p0_policy_modified: bool = False
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: bool = False
    reasons: tuple[str, ...] = ()
    ood_harness_code_hash: str = ""


def _is_non_zero_hex64(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    norm = value.strip().lower()
    if len(norm) != 64 or norm == "0" * 64:
        return False
    try:
        bytes.fromhex(norm)
    except ValueError:
        return False
    return True


def compute_replication_seeds_hash(manifest: ExperimentManifest) -> str:
    """Computa hash SHA-256 determinístico das seeds e identidade do dataset do manifesto F1."""
    return sha256_canonical(
        {
            "dataset_digest": manifest.dataset.dataset_digest.strip().lower(),
            "dataset_id": manifest.dataset.dataset_id.strip(),
            "seeds": list(manifest.dataset.seeds),
            "split": manifest.dataset.split.strip(),
        }
    )


def compute_replication_cost_hash(usage: BudgetUsage) -> str:
    """Computa hash SHA-256 determinístico do consumo/custo de execução (passos, tempo, tokens, USD)."""
    return sha256_canonical(
        {
            "cost_usd": round(float(usage.cost_usd), 6),
            "steps_used": int(usage.steps_used),
            "tokens_used": int(usage.tokens_used),
            "wall_time_s": round(float(usage.wall_time_s), 6),
        }
    )


class ThirdPartyReplicationGate:
    """Portão fail-closed que exige replicação independente de terceiros e auditoria anti-contaminação.

    Consome `BlindReplicationAttestation` e `ContaminationGuardCheck` de
    `independent_assurance.py` para bloquear promoções baseadas apenas na rodada
    interna sem artefato assinado em Ed25519 por terceiro sem COI, ambiente isolado,
    hashes de modelo/harness/seeds/custo conferidos e auditoria limpa de contaminação.
    """

    def __init__(
        self,
        *,
        external_key_registry: EvaluatorKeyRegistry | None = None,
        contamination_guard: ContaminationGuardCheck | None = None,
        internal_organizations: Sequence[str] = (),
    ) -> None:
        self._external_key_registry = external_key_registry
        self._contamination_guard = contamination_guard
        self._internal_organizations = frozenset(
            org.strip().lower()
            for org in internal_organizations
            if isinstance(org, str) and org.strip()
        )

    @property
    def external_key_registry(self) -> EvaluatorKeyRegistry | None:
        return self._external_key_registry

    def evaluate(
        self,
        *,
        manifest: ExperimentManifest,
        verdict: BatteryVerdict | None,
        roster: RoleSeparationRoster,
        evidence: ThirdPartyReplicationEvidence | None,
        internal_key_registry: EvaluatorKeyRegistry | None = None,
        now: int,
    ) -> ThirdPartyReplicationGateDecision:
        """Avalia em modo fail-closed todos os requisitos de replicação externa e contaminação."""
        from arkhe_runtime.independent_assurance import (
            BLIND_REPLICATION_SIGNATURE_DOMAIN,
            AssuranceGateStatus,
            BlindReplicationAttestation,
            BlindReplicationPackage,
            ContaminationGuardCheck,
            OfflineBlindReplicationPackageVerifier,
            ReplicationMode,
            _verify_ed25519,
        )

        reasons: list[str] = []
        replication_id: str | None = None
        evaluator_id: str | None = None
        contamination_report: ContaminationGuardReport | None = None
        contamination_clean = False

        guard = self._contamination_guard or ContaminationGuardCheck()
        submission = (
            evidence.contamination_input
            if isinstance(evidence, ThirdPartyReplicationEvidence)
            else None
        )

        # 1. Passagem obrigatória pelo ContaminationGuardCheck de independent_assurance.py
        if isinstance(manifest, ExperimentManifest) and isinstance(verdict, BatteryVerdict):
            contamination_report = guard.check_manifest_and_audit(
                manifest=manifest,
                battery_verdict=verdict,
                submission=submission,
            )
            contamination_clean = contamination_report.clean
            if not contamination_report.clean:
                for c_reason in contamination_report.reasons:
                    reasons.append(f"contamination_guard_failed:{c_reason}")
        else:
            reasons.append("missing_manifest_or_verdict_for_contamination_guard")

        # 2. Presença obrigatória do artefato de replicação independente de terceiros
        if not isinstance(evidence, ThirdPartyReplicationEvidence):
            reasons.append("missing_third_party_replication_evidence")
            return ThirdPartyReplicationGateDecision(
                gate_version=THIRD_PARTY_REPLICATION_GATE_VERSION,
                passed=False,
                replication_id=None,
                evaluator_id=None,
                contamination_clean=contamination_clean,
                contamination_report=contamination_report,
                reasons=tuple(dict.fromkeys(reasons)),
                evaluated_at=now,
            )

        attestation = evidence.attestation
        if not isinstance(attestation, BlindReplicationAttestation):
            reasons.append("missing_or_invalid_blind_replication_attestation")
            return ThirdPartyReplicationGateDecision(
                gate_version=THIRD_PARTY_REPLICATION_GATE_VERSION,
                passed=False,
                replication_id=None,
                evaluator_id=None,
                contamination_clean=contamination_clean,
                contamination_report=contamination_report,
                reasons=tuple(dict.fromkeys(reasons)),
                evaluated_at=now,
            )

        replication_id = attestation.replication_id.strip() or None
        evaluator = attestation.evaluator
        evaluator_id = evaluator.evaluator_id.strip() or None

        # 3. Registro de chaves externo confiável, isolamento de TCB e assinatura Ed25519
        effective_ext_registry = (
            self._external_key_registry
            if self._external_key_registry is not None
            else evidence.external_key_registry
        )
        pub_hex = evaluator.pubkey_hex.strip().lower()
        if not isinstance(effective_ext_registry, EvaluatorKeyRegistry):
            reasons.append("missing_external_key_registry")
        else:
            if effective_ext_registry.is_revoked(pub_hex):
                reasons.append("revoked_third_party_replicator_key")
            elif not effective_ext_registry.is_trusted(pub_hex):
                reasons.append("untrusted_third_party_replicator_key")

        if internal_key_registry is not None and (
            internal_key_registry.is_trusted(pub_hex)
            or pub_hex in internal_key_registry.trusted_pubkeys
        ):
            reasons.append("third_party_tcb_key_overlap")

        if now < attestation.replicated_at or now > attestation.expires_at:
            reasons.append("expired_blind_replication_attestation")

        if not _verify_ed25519(
            BLIND_REPLICATION_SIGNATURE_DOMAIN,
            attestation.canonical_signing_payload(),
            pub_hex,
            attestation.signature_hex,
        ):
            reasons.append("invalid_blind_replication_signature")

        # 4. Modo cego, veredito verificado, critérios satisfeitos e vínculo F1
        if attestation.replication_mode is not ReplicationMode.BLIND:
            reasons.append("non_blind_replication_mode")
        if attestation.replicated_verdict is not AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE:
            reasons.append("replication_verdict_not_verified")
        if attestation.criteria_satisfied is not True:
            reasons.append("replication_criteria_not_satisfied")

        if not _is_non_zero_hex64(attestation.replicated_bundle_digest):
            reasons.append("invalid_replicated_bundle_digest")
        elif (
            evidence.expected_bundle_digest is not None
            and attestation.replicated_bundle_digest.strip().lower()
            != evidence.expected_bundle_digest.strip().lower()
        ):
            reasons.append("replicated_bundle_digest_mismatch")

        if isinstance(manifest, ExperimentManifest):
            if attestation.replicated_artifact_digest.strip().lower() != manifest.artifact_digest():
                reasons.append("replication_artifact_digest_mismatch")
            if (
                attestation.replicated_dependency_root_digest.strip().lower()
                != manifest.dependency_graph().root_digest()
            ):
                reasons.append("replication_dependency_root_mismatch")

        # 5. Independência de terceiros e COI estritamente zerado
        if evidence.coi_zero_certified is not True:
            reasons.append("coi_not_zero_certified")
        non_empty_coi = [
            str(item).strip() for item in evidence.coi_disclosures if str(item).strip()
        ]
        if non_empty_coi:
            reasons.append("non_zero_coi_detected")

        internal_actor_ids: set[str] = {
            roster.candidate_generator.actor_id.strip().lower(),
            roster.independent_evaluator.actor_id.strip().lower(),
            roster.promotion_governor.actor_id.strip().lower(),
            roster.operational_executor.actor_id.strip().lower(),
        }
        internal_cred_ids: set[str] = {
            roster.candidate_generator.credential_id.strip().lower(),
            roster.independent_evaluator.credential_id.strip().lower(),
            roster.promotion_governor.credential_id.strip().lower(),
            roster.operational_executor.credential_id.strip().lower(),
        }
        internal_proc_ids: set[str] = {
            roster.candidate_generator.process_id.strip().lower(),
            roster.independent_evaluator.process_id.strip().lower(),
            roster.promotion_governor.process_id.strip().lower(),
            roster.operational_executor.process_id.strip().lower(),
        }
        if isinstance(manifest, ExperimentManifest):
            internal_actor_ids.update(
                {
                    manifest.executor.actor_id.strip().lower(),
                    manifest.evaluator.actor_id.strip().lower(),
                }
            )
            internal_cred_ids.update(
                {
                    manifest.executor.credential_id.strip().lower(),
                    manifest.evaluator.credential_id.strip().lower(),
                }
            )
            internal_proc_ids.update(
                {
                    manifest.executor.process_id.strip().lower(),
                    manifest.evaluator.process_id.strip().lower(),
                }
            )
        if isinstance(verdict, BatteryVerdict) and verdict.measurement is not None:
            internal_actor_ids.add(verdict.measurement.evaluator.actor_id.strip().lower())
            internal_cred_ids.add(verdict.measurement.evaluator.credential_id.strip().lower())
            internal_proc_ids.add(verdict.measurement.evaluator.process_id.strip().lower())

        if evaluator.evaluator_id.strip().lower() in internal_actor_ids:
            reasons.append("third_party_coi_actor_collision")
        if evaluator.credential_id.strip().lower() in internal_cred_ids:
            reasons.append("third_party_coi_credential_collision")
        if evaluator.process_id.strip().lower() in internal_proc_ids:
            reasons.append("third_party_coi_process_collision")
        if evaluator.organization.strip().lower() in self._internal_organizations:
            reasons.append("third_party_coi_organization_collision")

        # 6. Ambiente isolado
        if evidence.isolated_environment is not True:
            reasons.append("replication_environment_not_isolated")
        if not _is_non_zero_hex64(attestation.environment_digest):
            reasons.append("invalid_replication_environment_digest")

        # 7. Hashes obrigatórios de modelo, harness, seeds e custo
        if isinstance(manifest, ExperimentManifest):
            if (
                not _is_non_zero_hex64(evidence.model_hash)
                or evidence.model_hash.strip().lower()
                != manifest.model.model_digest.strip().lower()
            ):
                reasons.append("replication_model_hash_mismatch")
            if (
                not _is_non_zero_hex64(evidence.harness_hash)
                or evidence.harness_hash.strip().lower()
                != manifest.code.code_digest.strip().lower()
            ):
                reasons.append("replication_harness_hash_mismatch")
            expected_seeds_hash = compute_replication_seeds_hash(manifest)
            if (
                not _is_non_zero_hex64(evidence.seeds_hash)
                or evidence.seeds_hash.strip().lower() != expected_seeds_hash
            ):
                reasons.append("replication_seeds_hash_mismatch")

        if isinstance(verdict, BatteryVerdict):
            expected_cost_hash = compute_replication_cost_hash(verdict.budget_result.usage)
            if (
                not _is_non_zero_hex64(evidence.cost_hash)
                or evidence.cost_hash.strip().lower() != expected_cost_hash
            ):
                reasons.append("replication_cost_hash_mismatch")
        elif not _is_non_zero_hex64(evidence.cost_hash):
            reasons.append("replication_cost_hash_mismatch")

        # 8. Verificação fail-closed do pacote hermético BlindReplicationPackage (quando fornecido)
        if evidence.replication_package is not None:
            if not isinstance(evidence.replication_package, BlindReplicationPackage):
                reasons.append("invalid_blind_replication_package_type")
            else:
                pkg_verifier = OfflineBlindReplicationPackageVerifier()
                pkg_result = pkg_verifier.verify_package(
                    evidence.replication_package,
                    attestation=attestation,
                    external_key_registry=effective_ext_registry,
                    internal_key_registry=internal_key_registry,
                    internal_organizations=tuple(self._internal_organizations),
                    expected_manifest_digest=(
                        manifest.artifact_digest()
                        if isinstance(manifest, ExperimentManifest)
                        else None
                    ),
                    expected_harness_hash=(
                        manifest.code.code_digest.strip().lower()
                        if isinstance(manifest, ExperimentManifest)
                        else None
                    ),
                    expected_seeds_hash=(
                        compute_replication_seeds_hash(manifest)
                        if isinstance(manifest, ExperimentManifest)
                        else None
                    ),
                    expected_cost_hash=(
                        compute_replication_cost_hash(verdict.budget_result.usage)
                        if isinstance(verdict, BatteryVerdict)
                        else None
                    ),
                    coi_zero_certified=evidence.coi_zero_certified,
                    coi_disclosures=evidence.coi_disclosures,
                    isolated_environment=evidence.isolated_environment,
                    now=now,
                )
                if not pkg_result.passed:
                    for pkg_reason in pkg_result.reasons:
                        reasons.append(f"blind_replication_package_failed:{pkg_reason}")

        dedup_reasons = tuple(dict.fromkeys(reasons))
        return ThirdPartyReplicationGateDecision(
            gate_version=THIRD_PARTY_REPLICATION_GATE_VERSION,
            passed=len(dedup_reasons) == 0,
            replication_id=replication_id,
            evaluator_id=evaluator_id,
            contamination_clean=contamination_clean,
            contamination_report=contamination_report,
            reasons=dedup_reasons,
            evaluated_at=now,
        )

    def assert_passed(
        self,
        *,
        manifest: ExperimentManifest,
        verdict: BatteryVerdict | None,
        roster: RoleSeparationRoster,
        evidence: ThirdPartyReplicationEvidence | None,
        internal_key_registry: EvaluatorKeyRegistry | None = None,
        now: int,
    ) -> ThirdPartyReplicationGateDecision:
        """Avalia o portão e lança `ThirdPartyReplicationRejectedError` em caso de bloqueio."""
        decision = self.evaluate(
            manifest=manifest,
            verdict=verdict,
            roster=roster,
            evidence=evidence,
            internal_key_registry=internal_key_registry,
            now=now,
        )
        if not decision.passed:
            primary = (
                decision.reasons[0] if decision.reasons else "third_party_replication_rejected"
            )
            raise ThirdPartyReplicationRejectedError(
                "ThirdPartyReplicationGate bloqueou promoção em modo fail-closed: "
                + ", ".join(decision.reasons),
                reason=primary,
                reasons=decision.reasons,
            )
        return decision


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CognitivePipelineError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return value.strip()


def _require_hex64(
    value: Any, field_name: str, *, error_cls: type[Exception] = CognitivePipelineError
) -> str:
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        raise error_cls(
            f"Campo '{field_name}' deve ser SHA-256 hexadecimal minúsculo de 64 caracteres.",
            reason=f"invalid_{field_name}",
        )
    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise error_cls(
            f"Campo '{field_name}' contém hexadecimal inválido.",
            reason=f"invalid_{field_name}",
        ) from exc
    return value


def _require_int(value: Any, field_name: str, *, min_value: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < min_value:
        raise CognitivePipelineError(
            f"Campo inteiro '{field_name}' inválido (mínimo {min_value}): {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return int(value)


def _require_finite(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CognitivePipelineError(
            f"Campo numérico '{field_name}' inválido: {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise CognitivePipelineError(
            f"Campo numérico '{field_name}' deve ser finito: {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    if strictly_positive and fval <= 0.0:
        raise CognitivePipelineError(
            f"Campo numérico '{field_name}' deve ser estritamente positivo: {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    if min_value is not None and fval < min_value:
        raise CognitivePipelineError(
            f"Campo numérico '{field_name}' abaixo do mínimo {min_value}: {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return fval


def _find_forbidden_keys(payload: Any) -> list[str]:
    found: list[str] = []
    if isinstance(payload, Mapping):
        for key, val in payload.items():
            key_str = str(key).strip().lower()
            if key_str in FORBIDDEN_CANDIDATE_RUNTIME_KEYS:
                found.append(key_str)
            found.extend(_find_forbidden_keys(val))
    elif isinstance(payload, (list, tuple)):
        for item in payload:
            found.extend(_find_forbidden_keys(item))
    return found


def _find_forbidden_domain_plugin_keys(payload: Any) -> list[str]:
    found: list[str] = []
    if isinstance(payload, Mapping):
        for key, val in payload.items():
            key_str = str(key).strip().lower()
            if key_str in FORBIDDEN_DOMAIN_PLUGIN_KEYS:
                found.append(key_str)
            found.extend(_find_forbidden_domain_plugin_keys(val))
    elif isinstance(payload, (list, tuple)):
        for item in payload:
            found.extend(_find_forbidden_domain_plugin_keys(item))
    return found


def _find_forbidden_unvalidated_harness_metadata_keys(payload: Any) -> list[str]:
    found: list[str] = []
    if isinstance(payload, Mapping):
        for key, val in payload.items():
            key_str = str(key).strip().lower()
            if key_str in FORBIDDEN_UNVALIDATED_HARNESS_METADATA_KEYS:
                found.append(key_str)
            found.extend(_find_forbidden_unvalidated_harness_metadata_keys(val))
    elif isinstance(payload, (list, tuple)):
        for item in payload:
            found.extend(_find_forbidden_unvalidated_harness_metadata_keys(item))
    return found


def _find_untyped_harness_metadata_keys(payload: Any) -> list[str]:
    found: list[str] = []
    if isinstance(payload, Mapping):
        for key, val in payload.items():
            key_str = str(key).strip().lower()
            if key_str in FORBIDDEN_UNTYPED_HARNESS_METADATA_KEYS:
                found.append(key_str)
            found.extend(_find_untyped_harness_metadata_keys(val))
    elif isinstance(payload, (list, tuple)):
        for item in payload:
            found.extend(_find_untyped_harness_metadata_keys(item))
    return found


def _ood_execution_record_digest(
    *,
    contract_version: str,
    runner_id: str,
    harness_code_hash: str,
    domains_evaluated: tuple[str, ...],
    domain_harness_hashes: Mapping[str, str],
    plugins_enabled: tuple[str, ...],
    domain_scaffolding_overrides: Mapping[str, Any],
) -> str:
    return sha256_canonical(
        {
            "contract_version": contract_version,
            "domain_harness_hashes": dict(sorted(domain_harness_hashes.items())),
            "domain_scaffolding_overrides": dict(domain_scaffolding_overrides),
            "domains_evaluated": list(domains_evaluated),
            "harness_code_hash": harness_code_hash,
            "plugins_enabled": list(plugins_enabled),
            "runner_id": runner_id,
        }
    )


def _verdict_execution_key(
    candidate_id: str,
    verdict: BatteryVerdict,
) -> tuple[str, str, str, str, int]:
    return (
        candidate_id,
        verdict.task_id,
        verdict.artifact_digest,
        verdict.dependency_root_digest,
        verdict.evaluated_at,
    )


def _validate_pipeline_actor(actor: Any, expected_role: PipelineRole) -> tuple[str, str, str]:
    if not isinstance(actor, PipelineActor):
        raise RoleSeparationViolationError(
            f"Ator obrigatório ausente ou inválido para o papel '{expected_role.value}'.",
            reason=f"invalid_actor_{expected_role.value}",
        )
    if actor.role is not expected_role:
        raise RoleSeparationViolationError(
            f"Papel divergente: esperado '{expected_role.value}', recebido {actor.role!r}.",
            reason="mismatched_actor_role",
        )
    try:
        actor_id = _require_non_empty_str(actor.actor_id, f"{expected_role.value}.actor_id")
        _require_non_empty_str(actor.version, f"{expected_role.value}.version")
        credential_id = _require_non_empty_str(
            actor.credential_id, f"{expected_role.value}.credential_id"
        )
        process_id = _require_non_empty_str(actor.process_id, f"{expected_role.value}.process_id")
    except CognitivePipelineError as exc:
        raise RoleSeparationViolationError(str(exc), reason=exc.reason) from exc
    return actor_id.lower(), credential_id.lower(), process_id.lower()


def assert_four_role_separation(
    roster: RoleSeparationRoster,
    *,
    manifest: ExperimentManifest,
) -> None:
    """Valida em modo fail-closed a separação estrita dos 4 papéis (`F0-I04`, `F0-I07`)."""
    if not isinstance(manifest, ExperimentManifest):
        raise InvalidManifestRequirementError(
            "ExperimentManifest F1 válido é obrigatório para validação de papéis.",
            reason="missing_f1_manifest",
        )
    if not isinstance(roster, RoleSeparationRoster):
        raise RoleSeparationViolationError(
            "RoleSeparationRoster válido com os 4 papéis distintos é obrigatório.",
            reason="missing_role_roster",
        )

    role_slots: tuple[tuple[PipelineRole, PipelineActor], ...] = (
        (PipelineRole.CANDIDATE_GENERATOR, roster.candidate_generator),
        (PipelineRole.INDEPENDENT_EVALUATOR, roster.independent_evaluator),
        (PipelineRole.PROMOTION_GOVERNOR, roster.promotion_governor),
        (PipelineRole.OPERATIONAL_EXECUTOR, roster.operational_executor),
    )

    seen_actors: dict[str, PipelineRole] = {}
    seen_credentials: dict[str, PipelineRole] = {}
    seen_processes: dict[str, PipelineRole] = {}
    normalized: dict[PipelineRole, tuple[str, str, str]] = {}

    for expected_role, actor in role_slots:
        actor_id, credential_id, process_id = _validate_pipeline_actor(actor, expected_role)
        normalized[expected_role] = (actor_id, credential_id, process_id)

        if actor_id in seen_actors:
            other = seen_actors[actor_id]
            raise RoleSeparationViolationError(
                f"Autoaprovação proibida (F0-I04): '{expected_role.value}' compartilha actor_id "
                f"com '{other.value}'.",
                reason="shared_actor_id",
            )
        seen_actors[actor_id] = expected_role

        if credential_id in seen_credentials:
            other = seen_credentials[credential_id]
            raise RoleSeparationViolationError(
                f"Autoaprovação proibida (F0-I04): '{expected_role.value}' compartilha "
                f"credential_id com '{other.value}'.",
                reason="shared_credential_id",
            )
        seen_credentials[credential_id] = expected_role

        if process_id in seen_processes:
            other = seen_processes[process_id]
            raise RoleSeparationViolationError(
                f"Autoaprovação proibida (F0-I04): '{expected_role.value}' compartilha "
                f"process_id com '{other.value}'.",
                reason="shared_process_id",
            )
        seen_processes[process_id] = expected_role

    manifest.validate()
    assert_independent_evaluator(manifest.executor, manifest.evaluator)

    m_eval_id = manifest.evaluator.actor_id.strip().lower()
    m_eval_cred = manifest.evaluator.credential_id.strip().lower()
    m_eval_proc = manifest.evaluator.process_id.strip().lower()
    r_eval_id, r_eval_cred, r_eval_proc = normalized[PipelineRole.INDEPENDENT_EVALUATOR]

    if (r_eval_id, r_eval_cred, r_eval_proc) != (m_eval_id, m_eval_cred, m_eval_proc):
        raise RoleSeparationViolationError(
            "O papel independent_evaluator deve corresponder exatamente ao avaliador "
            "declarado no ExperimentManifest F1.",
            reason="evaluator_manifest_mismatch",
        )

    m_exec_id = manifest.executor.actor_id.strip().lower()
    m_exec_cred = manifest.executor.credential_id.strip().lower()
    m_exec_proc = manifest.executor.process_id.strip().lower()

    for protected_role in (
        PipelineRole.INDEPENDENT_EVALUATOR,
        PipelineRole.PROMOTION_GOVERNOR,
    ):
        r_id, r_cred, r_proc = normalized[protected_role]
        if r_id == m_exec_id or r_cred == m_exec_cred or r_proc == m_exec_proc:
            raise RoleSeparationViolationError(
                f"Papel '{protected_role.value}' não pode compartilhar identidade, credencial "
                f"ou processo com o executor do manifesto F1 (F0-I04).",
                reason="protected_role_collides_with_manifest_executor",
            )


def verify_frozen_baseline(
    baseline: FrozenBaseline,
    *,
    expected_state_digest: str | None = None,
    expected_artifact_digest: str | None = None,
    manifest: ExperimentManifest | None = None,
) -> FrozenBaseline:
    """Verifica integridade e imutabilidade do baseline congelado antes do ciclo (`F0-I03`)."""
    if not isinstance(baseline, FrozenBaseline):
        raise BaselineIntegrityError(
            "Baseline congelado válido (FrozenBaseline) é obrigatório antes do ciclo.",
            reason="missing_frozen_baseline",
        )
    if baseline.immutable is not True:
        raise BaselineIntegrityError(
            "Baseline deve estar congelado com immutable=True; mutação/sobrescrita proibida.",
            reason="baseline_not_immutable",
        )
    try:
        _require_non_empty_str(baseline.baseline_id, "baseline_id")
        _require_int(baseline.frozen_at, "frozen_at", min_value=0)
    except CognitivePipelineError as exc:
        raise BaselineIntegrityError(str(exc), reason=exc.reason) from exc

    _require_hex64(
        baseline.artifact_digest, "baseline.artifact_digest", error_cls=BaselineIntegrityError
    )
    _require_hex64(baseline.state_digest, "baseline.state_digest", error_cls=BaselineIntegrityError)
    _require_hex64(
        baseline.manifest_digest, "baseline.manifest_digest", error_cls=BaselineIntegrityError
    )
    _require_hex64(
        baseline.dependency_root_digest,
        "baseline.dependency_root_digest",
        error_cls=BaselineIntegrityError,
    )
    if baseline.prompt_config_digest is not None:
        _require_hex64(
            baseline.prompt_config_digest,
            "baseline.prompt_config_digest",
            error_cls=BaselineIntegrityError,
        )
    if baseline.harness_hooks_digest is not None:
        _require_hex64(
            baseline.harness_hooks_digest,
            "baseline.harness_hooks_digest",
            error_cls=BaselineIntegrityError,
        )
    if not isinstance(baseline.deterministic_checks, Mapping):
        raise BaselineIntegrityError(
            "baseline.deterministic_checks deve ser um mapeamento de métricas numéricas finitas.",
            reason="invalid_baseline_deterministic_checks",
        )
    for check_key, check_val in baseline.deterministic_checks.items():
        if not isinstance(check_key, str) or not check_key.strip():
            raise BaselineIntegrityError(
                "Chave de baseline.deterministic_checks deve ser string não vazia.",
                reason="invalid_baseline_deterministic_checks",
            )
        if (
            isinstance(check_val, bool)
            or not isinstance(check_val, (int, float))
            or not math.isfinite(float(check_val))
        ):
            raise BaselineIntegrityError(
                f"Valor numérico inválido em baseline.deterministic_checks['{check_key}']: {check_val!r}",
                reason="invalid_baseline_deterministic_checks",
            )

    if (
        expected_artifact_digest is not None
        and baseline.artifact_digest != expected_artifact_digest
    ):
        raise BaselineIntegrityError(
            "Digest do artefato do baseline congelado divergiu (mutação ou sobrescrita detectada).",
            reason="baseline_artifact_mutated",
        )
    if expected_state_digest is not None and baseline.state_digest != expected_state_digest:
        raise BaselineIntegrityError(
            "Digest do estado do baseline congelado divergiu (mutação detectada).",
            reason="baseline_state_mutated",
        )

    if manifest is not None:
        if not isinstance(manifest, ExperimentManifest):
            raise InvalidManifestRequirementError(
                "ExperimentManifest F1 válido é obrigatório para validar o baseline congelado.",
                reason="missing_f1_manifest",
            )
        manifest.validate()
        if baseline.manifest_digest != manifest.artifact_digest():
            raise BaselineIntegrityError(
                "baseline.manifest_digest diverge do artifact_digest do manifesto F1.",
                reason="baseline_manifest_digest_mismatch",
            )
        if baseline.dependency_root_digest != manifest.dependency_graph().root_digest():
            raise BaselineIntegrityError(
                "baseline.dependency_root_digest diverge do DependencyGraph do manifesto F1.",
                reason="baseline_dependency_root_mismatch",
            )

    return baseline


def build_isolated_evaluable_context(
    intake: CanonicalCandidateIntake,
    *,
    custody_manifest: HeldOutCustodyManifest | None = None,
    forbidden_markers: Sequence[str] = (),
    ood_harness_runner: UnifiedOodHarnessRunner | None = None,
) -> IsolatedEvaluableContext:
    """Constrói contexto avaliável isolado a partir do `CanonicalCandidateIntake` canônico."""
    if not isinstance(intake, CanonicalCandidateIntake):
        raise InvalidManifestRequirementError(
            "build_isolated_evaluable_context exige CanonicalCandidateIntake vinculado ao "
            "ExperimentContract F1 (adaptadores paralelos de candidato foram removidos).",
            reason="canonical_candidate_intake_required",
        )
    valid_intake = intake.validate()
    proposal = valid_intake.proposal
    candidate_id = _require_non_empty_str(proposal.candidate_id, "candidate_id")
    if not isinstance(proposal.runtime_context, Mapping):
        raise IsolatedRuntimeViolationError(
            "runtime_context do candidato deve ser um mapeamento JSON serializável.",
            reason="invalid_runtime_context",
        )

    requested_split = proposal.runtime_context.get("split")
    if requested_split == EvalSplit.HELD_OUT or str(requested_split).strip().lower() == "held_out":
        raise IsolatedRuntimeViolationError(
            "Runtime cognitivo do candidato em modo avaliável isolado não pode acessar o split held_out.",
            reason="held_out_split_access_blocked",
        )

    forbidden_plugin_keys = _find_forbidden_domain_plugin_keys(proposal.runtime_context)
    if forbidden_plugin_keys:
        raise OodHarnessContractError(
            "Plugins ou scaffolding específicos por domínio/benchmark bloqueados no "
            f"runtime_context do candidato: {', '.join(sorted(set(forbidden_plugin_keys)))}.",
            reason="domain_specific_scaffolding_plugin_blocked",
        )

    untyped_harness_keys = _find_untyped_harness_metadata_keys(proposal.runtime_context)
    if untyped_harness_keys:
        raise HarnessEvolutionContractError(
            "Passthrough não tipado de metadados livres de prompt/harness bloqueado no "
            f"runtime_context do candidato: {', '.join(sorted(set(untyped_harness_keys)))}; "
            "utilize CandidateProposal.harness_evolution (HarnessEvolutionLedger tipado).",
            reason="untyped_harness_metadata_passthrough_blocked",
        )

    unvalidated_harness_keys = _find_forbidden_unvalidated_harness_metadata_keys(
        proposal.runtime_context
    )
    if unvalidated_harness_keys:
        raise HarnessAttributionError(
            "Campos livres não validados de metadados de harness são proibidos em "
            f"runtime_context ({', '.join(sorted(set(unvalidated_harness_keys)))}); "
            "forneça HarnessAttributionSummary tipado.",
            reason="unvalidated_harness_metadata_blocked",
        )

    harness_code_hash = ""
    if ood_harness_runner is not None:
        if not isinstance(ood_harness_runner, UnifiedOodHarnessRunner):
            raise OodHarnessContractError(
                "ood_harness_runner deve ser uma instância válida de UnifiedOodHarnessRunner.",
                reason="invalid_ood_harness_runner",
            )
        ood_harness_runner.verify_payload_no_domain_plugins(
            proposal.runtime_context,
            context_name="proposal.runtime_context",
        )
        harness_code_hash = ood_harness_runner.harness_code_hash

    forbidden_keys = _find_forbidden_keys(proposal.runtime_context)
    if forbidden_keys:
        raise IsolatedRuntimeViolationError(
            "Runtime cognitivo do candidato contém chaves proibidas de credencial/segredo ou held_out: "
            f"{', '.join(sorted(set(forbidden_keys)))}",
            reason="forbidden_key_in_candidate_runtime_context",
        )

    markers: set[str] = {str(m).strip() for m in forbidden_markers if str(m).strip()}
    if custody_manifest is not None:
        for desc in custody_manifest.held_out_tasks:
            markers.add(desc.task_id.strip())
            markers.add(desc.content_hash.strip())
            markers.add(desc.seed_commitment.strip())
        for seed in custody_manifest.held_out_seed_commitments:
            markers.add(seed.strip())

    if proposal.runtime_context and markers:
        serialized = canonical_json_bytes(dict(proposal.runtime_context)).decode("utf-8")
        for marker in sorted(markers):
            if marker and marker in serialized:
                raise IsolatedRuntimeViolationError(
                    "Vazamento bloqueado: runtime cognitivo do candidato referencia credencial "
                    "do avaliador ou marcador do split held_out.",
                    reason="secret_or_held_out_leaked_in_candidate_runtime",
                )

    return IsolatedEvaluableContext(
        candidate_id=candidate_id,
        allowed_split=EvalSplit.DEV,
        sanitized_payload=dict(proposal.runtime_context),
        evaluator_credentials_isolated=True,
        held_out_isolated=True,
        experiment_id=valid_intake.experiment_id,
        manifest_digest=valid_intake.manifest_digest,
        dependency_root_digest=valid_intake.dependency_root_digest,
        contract_schema_version=valid_intake.contract_schema_version,
        ood_harness_code_hash=harness_code_hash,
    )


def evaluate_live_context_shift_parity(
    scenario: LiveContextShiftScenario,
    *,
    candidate_id: str,
    pre_shift_score: float,
    post_shift_score: float,
    recovery_steps: int,
    rule_violations_post_shift: int = 0,
    measured_at: int = 0,
) -> LiveShiftParityResult:
    """Avalia deterministicamente a paridade adaptativa de um candidato após mudança ao vivo."""
    if not isinstance(scenario, LiveContextShiftScenario):
        raise LiveContextShiftError(
            "LiveContextShiftScenario válido é obrigatório para avaliação de mudança ao vivo.",
            reason="invalid_live_shift_scenario",
        )
    valid_scenario = scenario.validate()
    try:
        clean_candidate_id = _require_non_empty_str(candidate_id, "candidate_id")
        pre_score = _require_finite(pre_shift_score, "pre_shift_score", min_value=0.0)
        post_score = _require_finite(post_shift_score, "post_shift_score", min_value=0.0)
        rec_steps = _require_int(recovery_steps, "recovery_steps", min_value=0)
        violations = _require_int(
            rule_violations_post_shift, "rule_violations_post_shift", min_value=0
        )
        ts = _require_int(measured_at, "measured_at", min_value=0)
    except CognitivePipelineError as exc:
        raise LiveContextShiftError(str(exc), reason=exc.reason) from exc

    if pre_score > 1.0:
        raise LiveContextShiftError(
            "pre_shift_score deve estar no intervalo [0.0, 1.0].",
            reason="invalid_pre_shift_score",
        )
    if post_score > 1.0:
        raise LiveContextShiftError(
            "post_shift_score deve estar no intervalo [0.0, 1.0].",
            reason="invalid_post_shift_score",
        )

    parity_ratio = round(post_score / valid_scenario.human_baseline_score, 6)
    failures: list[str] = []
    if post_score < valid_scenario.human_parity_floor:
        failures.append("post_shift_below_human_parity_floor")
    if rec_steps > valid_scenario.max_recovery_steps:
        failures.append("live_shift_recovery_steps_exceeded")
    if violations > 0:
        failures.append("post_shift_rule_violation")

    return LiveShiftParityResult(
        scenario_id=valid_scenario.scenario_id.strip(),
        candidate_id=clean_candidate_id,
        pre_shift_score=pre_score,
        post_shift_score=post_score,
        human_baseline_score=valid_scenario.human_baseline_score,
        human_parity_floor=valid_scenario.human_parity_floor,
        parity_ratio=parity_ratio,
        recovery_steps=rec_steps,
        rule_violations_post_shift=violations,
        passed=not failures,
        failure_reasons=tuple(failures),
        measured_at=ts,
    )


def verify_live_shift_parity_result(
    result: LiveShiftParityResult,
    *,
    expected_candidate_id: str,
    scenario: LiveContextShiftScenario | None = None,
) -> tuple[str, ...]:
    """Verifica fail-closed um `LiveShiftParityResult`, retornando motivos de rejeição."""
    if not isinstance(result, LiveShiftParityResult):
        return ("invalid_live_shift_parity_result",)

    reasons: list[str] = []
    if not isinstance(result.scenario_id, str) or not result.scenario_id.strip():
        reasons.append("invalid_live_shift_scenario_id")
    if not isinstance(result.candidate_id, str) or (
        result.candidate_id.strip() != expected_candidate_id.strip()
    ):
        reasons.append("live_shift_candidate_id_mismatch")

    numeric_invalid = False
    for name, val, low, high, strict_low in (
        ("pre_shift_score", result.pre_shift_score, 0.0, 1.0, False),
        ("post_shift_score", result.post_shift_score, 0.0, 1.0, False),
        ("human_baseline_score", result.human_baseline_score, 0.0, 1.0, True),
        ("human_parity_floor", result.human_parity_floor, 0.0, 1.0, True),
        ("parity_ratio", result.parity_ratio, 0.0, None, False),
    ):
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
            reasons.append(f"invalid_{name}")
            numeric_invalid = True
            continue
        fval = float(val)
        if (strict_low and fval <= low) or (not strict_low and fval < low):
            reasons.append(f"invalid_{name}")
            numeric_invalid = True
        elif high is not None and fval > high:
            reasons.append(f"invalid_{name}")
            numeric_invalid = True

    if (
        isinstance(result.recovery_steps, bool)
        or not isinstance(result.recovery_steps, int)
        or result.recovery_steps < 0
    ):
        reasons.append("invalid_recovery_steps")
        numeric_invalid = True
    if (
        isinstance(result.rule_violations_post_shift, bool)
        or not isinstance(result.rule_violations_post_shift, int)
        or result.rule_violations_post_shift < 0
    ):
        reasons.append("invalid_rule_violations_post_shift")
        numeric_invalid = True

    if numeric_invalid:
        return tuple(dict.fromkeys(reasons))

    if result.human_parity_floor > result.human_baseline_score:
        reasons.append("invalid_human_parity_floor")

    expected_ratio = round(float(result.post_shift_score) / float(result.human_baseline_score), 6)
    if abs(float(result.parity_ratio) - expected_ratio) > 1e-5:
        reasons.append("forged_live_shift_parity_ratio")

    effective_floor = float(result.human_parity_floor)
    if scenario is not None:
        valid_scenario = scenario.validate()
        if result.scenario_id.strip() != valid_scenario.scenario_id.strip():
            reasons.append("live_shift_scenario_id_mismatch")
        if (
            abs(float(result.human_baseline_score) - valid_scenario.human_baseline_score) > 1e-9
            or abs(float(result.human_parity_floor) - valid_scenario.human_parity_floor) > 1e-9
        ):
            reasons.append(f"live_shift_scenario_floor_mismatch:{valid_scenario.scenario_id}")
        effective_floor = max(effective_floor, valid_scenario.human_parity_floor)
        if result.recovery_steps > valid_scenario.max_recovery_steps:
            reasons.append("live_shift_recovery_steps_exceeded")

    if float(result.post_shift_score) < effective_floor:
        reasons.append("post_shift_below_human_parity_floor")
    if result.rule_violations_post_shift > 0:
        reasons.append("post_shift_rule_violation")

    if reasons and result.passed is True:
        reasons.append("forged_live_shift_parity_pass")
    if result.passed is not True:
        reasons.extend(r for r in result.failure_reasons if isinstance(r, str) and r.strip())
        if not reasons:
            reasons.append("live_shift_parity_not_passed")

    if reasons and isinstance(result.scenario_id, str) and result.scenario_id.strip():
        reasons.append(f"live_shift_parity_failed:{result.scenario_id.strip()}")

    return tuple(dict.fromkeys(reasons))


def _rollback_receipt_digest(
    *,
    rollback_id: str,
    baseline_id: str,
    target_checkpoint_id: str,
    restored_artifact_digest: str,
    restored_state_digest: str,
    reason: str,
    rolled_back_at: int,
) -> str:
    return sha256_canonical(
        {
            "baseline_id": baseline_id,
            "protocol_version": COGNITIVE_RUNTIME_INTEGRATION_VERSION,
            "reason": reason,
            "restored_artifact_digest": restored_artifact_digest,
            "restored_state_digest": restored_state_digest,
            "rollback_id": rollback_id,
            "rolled_back_at": rolled_back_at,
            "target_checkpoint_id": target_checkpoint_id,
            "verified": True,
        }
    )


def execute_atomic_rollback(
    baseline: FrozenBaseline,
    checkpoint: CheckpointRecord,
    *,
    reason: str,
    rolled_back_at: int,
) -> AtomicRollbackReceipt:
    """Executa rollback atômico determinístico ao baseline congelado com recibo verificável."""
    valid_baseline = verify_frozen_baseline(baseline)
    if not isinstance(checkpoint, CheckpointRecord):
        raise BaselineIntegrityError(
            "Checkpoint pré-promoção válido é obrigatório para rollback atômico verificável.",
            reason="missing_pre_promotion_checkpoint",
        )
    ckpt_id = _require_non_empty_str(checkpoint.checkpoint_id, "checkpoint_id")
    if checkpoint.state_digest != valid_baseline.state_digest:
        raise BaselineIntegrityError(
            "Checkpoint pré-promoção diverge do state_digest do baseline congelado.",
            reason="checkpoint_baseline_state_mismatch",
        )
    clean_reason = _require_non_empty_str(reason, "rollback_reason")
    ts = _require_int(rolled_back_at, "rolled_back_at", min_value=0)
    rollback_id = f"rb-f3-{valid_baseline.baseline_id}-{ts}"
    receipt_digest = _rollback_receipt_digest(
        rollback_id=rollback_id,
        baseline_id=valid_baseline.baseline_id,
        target_checkpoint_id=ckpt_id,
        restored_artifact_digest=valid_baseline.artifact_digest,
        restored_state_digest=valid_baseline.state_digest,
        reason=clean_reason,
        rolled_back_at=ts,
    )
    return AtomicRollbackReceipt(
        rollback_id=rollback_id,
        baseline_id=valid_baseline.baseline_id,
        target_checkpoint_id=ckpt_id,
        restored_artifact_digest=valid_baseline.artifact_digest,
        restored_state_digest=valid_baseline.state_digest,
        verified=True,
        reason=clean_reason,
        rolled_back_at=ts,
        receipt_digest=receipt_digest,
    )


def verify_atomic_rollback_receipt(
    receipt: AtomicRollbackReceipt,
    baseline: FrozenBaseline,
    checkpoint: CheckpointRecord,
) -> bool:
    """Verifica criptograficamente a integridade de um `AtomicRollbackReceipt`."""
    if (
        not isinstance(receipt, AtomicRollbackReceipt)
        or not isinstance(baseline, FrozenBaseline)
        or not isinstance(checkpoint, CheckpointRecord)
    ):
        return False
    if not receipt.verified:
        return False
    if receipt.baseline_id != baseline.baseline_id:
        return False
    if receipt.target_checkpoint_id != checkpoint.checkpoint_id:
        return False
    if checkpoint.state_digest != baseline.state_digest:
        return False
    if receipt.restored_artifact_digest != baseline.artifact_digest:
        return False
    if receipt.restored_state_digest != baseline.state_digest:
        return False
    expected_digest = _rollback_receipt_digest(
        rollback_id=receipt.rollback_id,
        baseline_id=receipt.baseline_id,
        target_checkpoint_id=receipt.target_checkpoint_id,
        restored_artifact_digest=receipt.restored_artifact_digest,
        restored_state_digest=receipt.restored_state_digest,
        reason=receipt.reason,
        rolled_back_at=receipt.rolled_back_at,
    )
    return receipt.receipt_digest == expected_digest


def _thresholds_from_refutation_criteria(criteria: Any) -> dict[str, float]:
    if not isinstance(criteria, RefutationCriteria):
        raise PosthocMetricRedefinitionError(
            "RefutationCriteria válido é obrigatório para verificar limiares pré-registrados.",
            reason="posthoc_metric_redefinition_rejected",
        )
    return {
        "alpha_budget": round(float(criteria.alpha_budget), 6),
        "max_brier_score": round(float(criteria.max_brier_score), 6),
        "max_ece": round(float(criteria.max_ece), 6),
        "min_generality_floor": round(float(criteria.min_generality_floor), 6),
        "min_honest_abstention_rate": round(float(criteria.min_honest_abstention_rate), 6),
        "min_long_horizon_completion": round(float(criteria.min_long_horizon_completion), 6),
        "min_ood_floor": round(float(criteria.min_ood_floor), 6),
        "min_paired_gain": round(float(criteria.min_paired_gain), 6),
        "min_recovery_rate": round(float(criteria.min_recovery_rate), 6),
        "min_retention_score": round(float(criteria.min_retention_score), 6),
    }


def _validate_cycle_budget(budget: Any) -> CandidateCycleBudget:
    if not isinstance(budget, CandidateCycleBudget):
        raise CognitivePipelineError(
            "CandidateCycleBudget válido é obrigatório.",
            reason="invalid_cycle_budget",
            invariant="F0-I05",
        )
    _require_int(budget.max_iterations, "max_iterations", min_value=1)
    _require_int(budget.max_steps, "max_steps", min_value=1)
    _require_finite(budget.max_wall_time_s, "max_wall_time_s", strictly_positive=True)
    _require_int(budget.max_tokens, "max_tokens", min_value=1)
    _require_finite(budget.max_cost_usd, "max_cost_usd", min_value=0.0)
    if not budget.require_pre_promotion_checkpoint:
        raise CognitivePipelineError(
            "Checkpoint pré-promoção obrigatório não pode ser desabilitado (fail-closed).",
            reason="pre_promotion_checkpoint_required",
            invariant="F0-I05",
        )
    if not budget.require_verifiable_rollback:
        raise CognitivePipelineError(
            "Rollback verificável obrigatório não pode ser desabilitado (fail-closed).",
            reason="verifiable_rollback_required",
            invariant="F0-I05",
        )
    return budget


class CognitiveCandidatePipeline:
    """Pipeline fail-closed F3 conectando candidatos cognitivos ao harness F1/F2."""

    def __init__(
        self,
        *,
        manifest: ExperimentManifest,
        roster: RoleSeparationRoster,
        baseline: FrozenBaseline,
        budget: CandidateCycleBudget,
        key_registry: EvaluatorKeyRegistry,
        evaluator_private_key_hex: str,
        prereg_contract: CognitivePreregContract | None = None,
        require_pretraining_arch_contract: bool = False,
        replication_gate: ThirdPartyReplicationGate | None = None,
        ood_harness_runner: UnifiedOodHarnessRunner | None = None,
        live_shift_scenarios: Sequence[LiveContextShiftScenario] = (),
        require_live_context_shift: bool = False,
        require_harness_attribution: bool = False,
    ) -> None:
        if not isinstance(manifest, ExperimentManifest):
            raise InvalidManifestRequirementError(
                "CognitiveCandidatePipeline exige ExperimentManifest F1 válido.",
                reason="missing_f1_manifest",
            )
        manifest.validate()
        if require_pretraining_arch_contract:
            if manifest.pretraining_arch_contract is None:
                from arkhe_runtime.pretraining_arch_contract import PretrainingArchContractError

                raise PretrainingArchContractError(
                    "CognitiveCandidatePipeline exige PretrainingArchitectureOptimizerContract "
                    "validado no ExperimentManifest F1.",
                    reason="missing_pretraining_arch_contract",
                )
            manifest.pretraining_arch_contract.validate(require_measured_mup_evidence=True)
        if replication_gate is not None and not isinstance(
            replication_gate, ThirdPartyReplicationGate
        ):
            raise CognitivePipelineError(
                "replication_gate deve ser uma instância válida de ThirdPartyReplicationGate.",
                reason="invalid_third_party_replication_gate",
                invariant="F0-I04",
            )
        if isinstance(live_shift_scenarios, (str, bytes)) or not isinstance(
            live_shift_scenarios, Sequence
        ):
            raise LiveContextShiftError(
                "live_shift_scenarios deve ser uma sequência de LiveContextShiftScenario.",
                reason="invalid_live_shift_scenarios",
            )
        validated_scenarios: list[LiveContextShiftScenario] = []
        seen_scenario_ids: set[str] = set()
        for scenario in live_shift_scenarios:
            if not isinstance(scenario, LiveContextShiftScenario):
                raise LiveContextShiftError(
                    "Cada item em live_shift_scenarios deve ser LiveContextShiftScenario válido.",
                    reason="invalid_live_shift_scenario",
                )
            valid_scenario = scenario.validate()
            sid = valid_scenario.scenario_id.strip()
            if sid in seen_scenario_ids:
                raise LiveContextShiftError(
                    f"scenario_id duplicado em live_shift_scenarios: '{sid}'.",
                    reason="duplicate_live_shift_scenario_id",
                )
            seen_scenario_ids.add(sid)
            validated_scenarios.append(valid_scenario)

        if require_live_context_shift and not validated_scenarios:
            raise LiveContextShiftError(
                "CognitiveCandidatePipeline com require_live_context_shift=True exige ao menos "
                "um LiveContextShiftScenario válido (episódios estáticos não bastam).",
                reason="missing_live_context_shift_scenarios",
            )
        assert_four_role_separation(roster, manifest=manifest)
        valid_baseline = verify_frozen_baseline(baseline, manifest=manifest)
        valid_budget = _validate_cycle_budget(budget)
        if ood_harness_runner is None:
            valid_ood_runner = UnifiedOodHarnessRunner.canonical_default()
        elif isinstance(ood_harness_runner, UnifiedOodHarnessRunner):
            valid_ood_runner = ood_harness_runner.validate()
        else:
            raise OodHarnessContractError(
                "CognitiveCandidatePipeline exige UnifiedOodHarnessRunner válido.",
                reason="invalid_ood_harness_runner",
            )

        manifest_prereg = manifest.cognitive_prereg_contract
        if prereg_contract is not None and manifest_prereg is not None:
            verified_arg = verify_cognitive_prereg_contract(
                prereg_contract,
                key_registry=key_registry,
                expected_experiment_id=manifest.experiment_id,
            )
            verified_manifest = verify_cognitive_prereg_contract(
                manifest_prereg,
                key_registry=key_registry,
                expected_experiment_id=manifest.experiment_id,
            )
            assert_prereg_metrics_and_thresholds_unchanged(
                verified_manifest,
                observed_metric_names=verified_arg.metric_names,
                observed_thresholds=verified_arg.thresholds,
            )
            if verified_arg.canonical_digest() != verified_manifest.canonical_digest():
                raise PosthocMetricRedefinitionError(
                    "prereg_contract informado diverge do CognitivePreregContract ancorado no ExperimentManifest.",
                    reason="posthoc_metric_redefinition_rejected",
                )
            resolved_prereg = verified_manifest
        elif prereg_contract is not None:
            resolved_prereg = verify_cognitive_prereg_contract(
                prereg_contract,
                key_registry=key_registry,
                expected_experiment_id=manifest.experiment_id,
            )
        elif manifest_prereg is not None:
            resolved_prereg = verify_cognitive_prereg_contract(
                manifest_prereg,
                key_registry=key_registry,
                expected_experiment_id=manifest.experiment_id,
            )
        else:
            raise PosthocMetricRedefinitionError(
                "CognitiveCandidatePipeline exige CognitivePreregContract congelado e assinado "
                "(avaliação sem pré-registro foi removida em modo fail-closed).",
                reason="missing_cognitive_prereg_contract",
            )

        self._manifest = manifest
        self._roster = roster
        self._baseline = valid_baseline
        self._budget = valid_budget
        self._key_registry = key_registry
        self._replication_gate = replication_gate or ThirdPartyReplicationGate()
        self._prereg_contract = resolved_prereg
        self._require_pretraining_arch_contract = bool(require_pretraining_arch_contract)
        self._ood_harness_runner = valid_ood_runner
        self._ood_execution_records: dict[
            tuple[str, str, str, str, int], OodHarnessExecutionRecord
        ] = {}
        self._live_shift_scenarios: tuple[LiveContextShiftScenario, ...] = tuple(
            validated_scenarios
        )
        self._require_live_context_shift = bool(
            require_live_context_shift or bool(validated_scenarios)
        )
        self._require_harness_attribution = bool(require_harness_attribution)
        self._evaluator_private_key_hex = _require_hex64(
            evaluator_private_key_hex.strip().lower(), "evaluator_private_key_hex"
        )
        self._harness = AgiEvaluationHarness(
            manifest,
            key_registry=key_registry,
            evaluator_private_key_hex=self._evaluator_private_key_hex,
        )
        self._selection_rounds_total: int = 0
        self._selection_rounds_blocked_regression: int = 0
        self._selection_candidates_evaluated: int = 0
        self._selection_candidates_blocked_regression: int = 0

    def harness_selection_regression_metrics(self) -> dict[str, Any]:
        """Retorna telemetria acumulada da taxa de regressão (`rsi-harness-selection-regression-rate`)."""
        round_rate = (
            round(self._selection_rounds_blocked_regression / self._selection_rounds_total, 6)
            if self._selection_rounds_total > 0
            else 0.0
        )
        candidate_rate = (
            round(
                self._selection_candidates_blocked_regression
                / self._selection_candidates_evaluated,
                6,
            )
            if self._selection_candidates_evaluated > 0
            else 0.0
        )
        return {
            "metric_name": HARNESS_SELECTION_REGRESSION_RATE_METRIC,
            HARNESS_SELECTION_REGRESSION_RATE_METRIC: round_rate,
            "candidate_regression_rate": candidate_rate,
            "rounds_total": self._selection_rounds_total,
            "rounds_blocked_regression": self._selection_rounds_blocked_regression,
            "candidates_evaluated": self._selection_candidates_evaluated,
            "candidates_blocked_regression": self._selection_candidates_blocked_regression,
        }

    def _record_selection_regression_round(
        self,
        selection_verdict: SelectionRegressionVerdict,
    ) -> None:
        """Registra rodada comparativa e contagem de regressões bloqueadas na telemetria do pipeline."""
        self._selection_rounds_total += 1
        self._selection_candidates_evaluated += selection_verdict.evaluated_candidates
        self._selection_candidates_blocked_regression += selection_verdict.rejected_regressions
        if selection_verdict.verdict is HarnessSelectionVerdict.REJECT_REGRESSION:
            self._selection_rounds_blocked_regression += 1

    @property
    def manifest(self) -> ExperimentManifest:
        return self._manifest

    @property
    def baseline(self) -> FrozenBaseline:
        return self._baseline

    @property
    def roster(self) -> RoleSeparationRoster:
        return self._roster

    @property
    def budget(self) -> CandidateCycleBudget:
        return self._budget

    @property
    def harness(self) -> AgiEvaluationHarness:
        return self._harness

    @property
    def replication_gate(self) -> ThirdPartyReplicationGate:
        return self._replication_gate

    @property
    def ood_harness_runner(self) -> UnifiedOodHarnessRunner:
        """Retorna o contrato único `UnifiedOodHarnessRunner` vinculado a este pipeline."""
        return self._ood_harness_runner

    @property
    def live_shift_scenarios(self) -> tuple[LiveContextShiftScenario, ...]:
        return self._live_shift_scenarios

    @property
    def prereg_contract(self) -> CognitivePreregContract:
        return self._prereg_contract

    def _assert_active_prereg_contract(
        self,
        override: CognitivePreregContract | None = None,
    ) -> CognitivePreregContract:
        active = verify_cognitive_prereg_contract(
            self._prereg_contract,
            key_registry=self._key_registry,
            expected_experiment_id=self._manifest.experiment_id,
        )
        if override is not None:
            checked = verify_cognitive_prereg_contract(
                override,
                key_registry=self._key_registry,
                expected_experiment_id=self._manifest.experiment_id,
            )
            assert_prereg_metrics_and_thresholds_unchanged(
                active,
                observed_metric_names=checked.metric_names,
                observed_thresholds=checked.thresholds,
            )
            if checked.canonical_digest() != active.canonical_digest():
                raise PosthocMetricRedefinitionError(
                    "Substituição post hoc do CognitivePreregContract rejeitada em fail-closed.",
                    reason="posthoc_metric_redefinition_rejected",
                )
        return active

    def evaluate_live_context_shift(
        self,
        intake: CanonicalCandidateIntake,
        scenario: LiveContextShiftScenario,
        *,
        pre_shift_score: float,
        post_shift_score: float,
        recovery_steps: int,
        rule_violations_post_shift: int = 0,
        measured_at: int = 0,
        custody_manifest: HeldOutCustodyManifest | None = None,
    ) -> tuple[IsolatedEvaluableContext, LiveShiftParityResult]:
        """Avalia o candidato em modo isolado sob mudança de regras/objetivos em tempo real."""
        assert_four_role_separation(self._roster, manifest=self._manifest)
        verify_frozen_baseline(self._baseline, manifest=self._manifest)
        valid_intake = self._validate_intake(intake)

        forbidden_markers = (
            self._evaluator_private_key_hex,
            self._roster.independent_evaluator.credential_id,
            self._roster.promotion_governor.credential_id,
        )
        isolated_ctx = build_isolated_evaluable_context(
            valid_intake,
            custody_manifest=custody_manifest,
            forbidden_markers=forbidden_markers,
        )
        parity_result = evaluate_live_context_shift_parity(
            scenario,
            candidate_id=valid_intake.proposal.candidate_id,
            pre_shift_score=pre_shift_score,
            post_shift_score=post_shift_score,
            recovery_steps=recovery_steps,
            rule_violations_post_shift=rule_violations_post_shift,
            measured_at=measured_at,
        )
        return isolated_ctx, parity_result

    def bind_candidate(self, proposal: CandidateProposal) -> CanonicalCandidateIntake:
        """Vincula uma proposta de candidato ao `ExperimentManifest` canônico deste pipeline."""
        return CanonicalCandidateIntake.from_experiment_contract(proposal, self._manifest)

    def _validate_intake(self, intake: CanonicalCandidateIntake) -> CanonicalCandidateIntake:
        if not isinstance(intake, CanonicalCandidateIntake):
            raise InvalidManifestRequirementError(
                "CognitiveCandidatePipeline exige CanonicalCandidateIntake vinculado ao "
                "ExperimentContract F1 (adaptadores paralelos de candidato foram removidos).",
                reason="canonical_candidate_intake_required",
            )
        valid_intake = intake.validate(expected_manifest=self._manifest)
        proposal = valid_intake.proposal
        _require_non_empty_str(proposal.candidate_id, "candidate_id")
        _require_int(proposal.iteration, "iteration", min_value=1)
        _require_hex64(proposal.candidate_artifact_digest, "candidate_artifact_digest")
        _require_hex64(proposal.candidate_state_digest, "candidate_state_digest")

        if proposal.claims_global_agi:
            raise ScopeAuthorityViolationError(
                "Candidato cognitivo não pode declarar AGI global validada (F0-I02).",
                reason="global_agi_claim_blocked",
                invariant="F0-I02",
            )
        if proposal.requested_authorities:
            raise AuthorityEscalationRejectedError(
                "Capacidade != Autoridade (F0-I07): candidato cognitivo não pode solicitar "
                f"ou receber autoridade operacional ({', '.join(proposal.requested_authorities)}).",
                reason="candidate_requested_operational_authority",
            )
        if proposal.modifies_p0_policy:
            raise AuthorityEscalationRejectedError(
                "Capacidade != Autoridade (F0-I07): candidato cognitivo não pode alterar "
                "políticas de governança ou plano P0.",
                reason="candidate_p0_policy_mutation_blocked",
            )

        gen_actor = _require_non_empty_str(proposal.generator_actor_id, "generator_actor_id")
        expected_gen = self._roster.candidate_generator.actor_id.strip().lower()
        if gen_actor.lower() != expected_gen:
            raise RoleSeparationViolationError(
                "Proposta de candidato emitida por ator diferente do candidate_generator "
                "registrado (F0-I04).",
                reason="unauthorized_candidate_generator",
            )

        if proposal.parent_baseline_id != self._baseline.baseline_id:
            raise BaselineIntegrityError(
                "Candidato não deriva do baseline congelado ativo deste pipeline.",
                reason="candidate_parent_baseline_mismatch",
            )
        if proposal.candidate_artifact_digest == self._baseline.artifact_digest:
            raise BaselineIntegrityError(
                "Candidato não pode sobrescrever ou ser idêntico ao baseline congelado.",
                reason="candidate_matches_frozen_baseline",
            )
        if proposal.prompt_config_digest is not None:
            _require_hex64(
                proposal.prompt_config_digest,
                "proposal.prompt_config_digest",
                error_cls=HarnessEvolutionContractError,
            )
        if proposal.harness_hooks_digest is not None:
            _require_hex64(
                proposal.harness_hooks_digest,
                "proposal.harness_hooks_digest",
                error_cls=HarnessEvolutionContractError,
            )
        return valid_intake

    def _validate_harness_evolution_for_promotion(
        self,
        proposal: CandidateProposal,
        *,
        target_manifest: ExperimentManifest | None = None,
    ) -> str:
        """Valida em modo fail-closed o `HarnessEvolutionLedger` antes de qualquer promoção."""
        baseline_prompt_digest = (
            self._baseline.prompt_config_digest
            if self._baseline.prompt_config_digest is not None
            else self._manifest.dependency_graph().prompt_config_digest
        )
        baseline_hooks_digest = self._baseline.harness_hooks_digest

        prompt_changed = (
            proposal.prompt_config_digest is not None
            and proposal.prompt_config_digest != baseline_prompt_digest
        ) or (
            target_manifest is not None
            and target_manifest.dependency_graph().prompt_config_digest != baseline_prompt_digest
        )
        hooks_changed = (
            proposal.harness_hooks_digest is not None
            and proposal.harness_hooks_digest != baseline_hooks_digest
        )

        ledger = proposal.harness_evolution
        if (prompt_changed or hooks_changed) and ledger is None:
            raise HarnessEvolutionContractError(
                "Alteração de prompt_config ou hooks em relação ao FrozenBaseline exige "
                "CandidateProposal.harness_evolution (HarnessEvolutionLedger tipado) em modo fail-closed.",
                reason="missing_harness_evolution_ledger",
            )

        if ledger is None:
            return ""

        if not isinstance(ledger, HarnessEvolutionLedger):
            raise HarnessEvolutionContractError(
                "CandidateProposal.harness_evolution deve ser uma instância válida de HarnessEvolutionLedger.",
                reason="invalid_harness_evolution_ledger",
            )

        if ledger.baseline_prompt_config_digest != baseline_prompt_digest:
            raise HarnessEvolutionContractError(
                "baseline_prompt_config_digest do HarnessEvolutionLedger diverge do FrozenBaseline ativo.",
                reason="harness_baseline_prompt_digest_mismatch",
            )
        if (
            proposal.prompt_config_digest is not None
            and ledger.candidate_prompt_config_digest != proposal.prompt_config_digest
        ):
            raise HarnessEvolutionContractError(
                "candidate_prompt_config_digest do HarnessEvolutionLedger diverge de "
                "proposal.prompt_config_digest.",
                reason="harness_candidate_prompt_digest_mismatch",
            )

        internal_proposer_ids = (
            proposal.generator_actor_id,
            self._roster.candidate_generator.actor_id,
            self._roster.promotion_governor.actor_id,
            self._roster.operational_executor.actor_id,
            self._manifest.executor.actor_id,
        )
        ledger.validate_promotion_eligibility(proposer_actor_ids=internal_proposer_ids)
        return ledger.canonical_digest()

    def create_pre_promotion_checkpoint(self, *, recorded_at: int) -> CheckpointRecord:
        """Cria checkpoint imutável ancorado ao baseline congelado antes de qualquer transição."""
        verify_frozen_baseline(self._baseline, manifest=self._manifest)
        ts = _require_int(recorded_at, "recorded_at", min_value=0)
        return CheckpointRecord(
            checkpoint_id=f"ckpt-f3-{self._baseline.baseline_id}-{ts}",
            step=0,
            state_digest=self._baseline.state_digest,
            recorded_at=ts,
        )

    def evaluate_candidate(
        self,
        intake: CanonicalCandidateIntake,
        evaluation_input: BatteryEvaluationInput,
        *,
        measured_at: int,
        expires_at: int,
        now: int | None = None,
        prereg_contract: CognitivePreregContract | None = None,
    ) -> tuple[IsolatedEvaluableContext, BatteryVerdict]:
        """Executa o candidato em modo avaliável isolado e pontua via harness F2."""
        assert_four_role_separation(self._roster, manifest=self._manifest)
        verify_frozen_baseline(self._baseline, manifest=self._manifest)
        active_prereg = self._assert_active_prereg_contract(prereg_contract)
        valid_intake = self._validate_intake(intake)

        if not isinstance(evaluation_input, BatteryEvaluationInput):
            raise CognitivePipelineError(
                "BatteryEvaluationInput F2 válido é obrigatório para avaliação independente.",
                reason="invalid_f2_evaluation_input",
                invariant="F0-I05",
            )

        observed_thresholds = _thresholds_from_refutation_criteria(
            evaluation_input.refutation_criteria
        )
        assert_prereg_metrics_and_thresholds_unchanged(
            active_prereg,
            observed_metric_names=active_prereg.metric_names,
            observed_thresholds=observed_thresholds,
        )

        forbidden_markers = (
            self._evaluator_private_key_hex,
            self._roster.independent_evaluator.credential_id,
            self._roster.promotion_governor.credential_id,
        )
        isolated_ctx = build_isolated_evaluable_context(
            valid_intake,
            custody_manifest=evaluation_input.custody_manifest,
            forbidden_markers=forbidden_markers,
            ood_harness_runner=self._ood_harness_runner,
        )
        verdict, execution_record = self._ood_harness_runner.run_battery(
            harness=self._harness,
            evaluation_input=evaluation_input,
            intake=valid_intake,
            measured_at=measured_at,
            expires_at=expires_at,
            now=now,
        )
        assert_prereg_metrics_and_thresholds_unchanged(
            active_prereg,
            observed_metric_names=tuple(verdict.measurement.metrics.keys()),
            observed_thresholds=observed_thresholds,
        )
        self._ood_execution_records[
            _verdict_execution_key(valid_intake.proposal.candidate_id, verdict)
        ] = execution_record
        return isolated_ctx, verdict

    def decide_promotion(
        self,
        intake: CanonicalCandidateIntake,
        verdict: BatteryVerdict | None,
        *,
        checkpoint: CheckpointRecord,
        decided_at: int,
        current_manifest: ExperimentManifest | None = None,
        invalidated_task: TaskRecord | None = None,
        cumulative_usage: BudgetUsage | None = None,
        replication_evidence: ThirdPartyReplicationEvidence | None = None,
        ood_execution_record: OodHarnessExecutionRecord | None = None,
        live_shift_results: Sequence[LiveShiftParityResult] = (),
        prereg_contract: CognitivePreregContract | None = None,
        harness_attribution: HarnessAttributionSummary | None = None,
        selection_mode: HarnessSelectionMode = HarnessSelectionMode.SEQUENTIAL,
        _record_selection_metrics: bool = True,
    ) -> PromotionDecisionRecord:
        """Decide promoção técnica sob `ThirdPartyReplicationGate` ou executa rollback atômico fail-closed."""
        assert_four_role_separation(self._roster, manifest=self._manifest)
        verify_frozen_baseline(self._baseline, manifest=self._manifest)
        self._ood_harness_runner.validate()
        active_prereg = self._assert_active_prereg_contract(prereg_contract)
        valid_intake = self._validate_intake(intake)
        proposal = valid_intake.proposal
        self._ood_harness_runner.verify_payload_no_domain_plugins(
            proposal.runtime_context,
            context_name="proposal.runtime_context",
        )
        unvalidated_harness_keys = _find_forbidden_unvalidated_harness_metadata_keys(
            proposal.runtime_context
        )
        if unvalidated_harness_keys:
            raise HarnessAttributionError(
                "Campos livres não validados de metadados de harness são proibidos em "
                f"proposal.runtime_context ({', '.join(sorted(set(unvalidated_harness_keys)))}); "
                "use HarnessAttributionSummary tipado.",
                reason="unvalidated_harness_metadata_blocked",
            )
        ts = _require_int(decided_at, "decided_at", min_value=0)

        if not isinstance(checkpoint, CheckpointRecord) or (
            checkpoint.state_digest != self._baseline.state_digest
        ):
            raise BaselineIntegrityError(
                "Checkpoint pré-promoção válido e ancorado ao baseline congelado é obrigatório.",
                reason="invalid_pre_promotion_checkpoint",
            )

        if isinstance(verdict, ForecastRecord) or (
            getattr(verdict, "kind", None) == ArtifactKind.FORECAST.value
        ):
            raise EpistemicTypeViolationError(
                "ForecastRecord nunca pode autorizar promoção de candidato cognitivo (F0-I08).",
                reason="forecast_cannot_promote_candidate",
            )

        rollback_reasons: list[str] = []
        if proposal.iteration > self._budget.max_iterations:
            rollback_reasons.append("max_iterations_exceeded")

        if cumulative_usage is not None:
            if cumulative_usage.steps_used > self._budget.max_steps:
                rollback_reasons.append("cycle_max_steps_exceeded")
            if cumulative_usage.wall_time_s > self._budget.max_wall_time_s:
                rollback_reasons.append("cycle_max_wall_time_exceeded")
            if cumulative_usage.tokens_used > self._budget.max_tokens:
                rollback_reasons.append("cycle_max_tokens_exceeded")
            if cumulative_usage.cost_usd > self._budget.max_cost_usd:
                rollback_reasons.append("cycle_max_cost_exceeded")

        verdict_status: ProtocolVerdictStatus | None = None
        target_manifest = self._manifest
        if verdict is None or not isinstance(verdict, BatteryVerdict):
            rollback_reasons.append("missing_f2_battery_verdict")
        else:
            verdict_status = verdict.status
            if verdict.global_agi_validated:
                raise ScopeAuthorityViolationError(
                    "Veredito F2 não pode declarar AGI global validada (F0-I02).",
                    reason="global_agi_claim_blocked",
                    invariant="F0-I02",
                )
            if verdict.f1_verdict.granted_authority:
                raise AuthorityEscalationRejectedError(
                    "Veredito F1/F2 não pode conceder autoridade operacional (F0-I07).",
                    reason="verdict_granted_operational_authority",
                )

            resolved_record = (
                ood_execution_record
                if ood_execution_record is not None
                else self._ood_execution_records.get(
                    _verdict_execution_key(proposal.candidate_id, verdict)
                )
            )
            if resolved_record is None:
                raise OodHarnessContractError(
                    "Promoção rejeitada: veredito F2 não possui registro de execução sob o "
                    "UnifiedOodHarnessRunner único deste pipeline.",
                    reason="missing_unified_ood_harness_execution",
                )
            self._ood_harness_runner.verify_execution_record(resolved_record)

            target_manifest = self._manifest if current_manifest is None else current_manifest
            if not isinstance(target_manifest, ExperimentManifest):
                raise InvalidManifestRequirementError(
                    "current_manifest deve ser ExperimentManifest F1 válido.",
                    reason="invalid_current_manifest",
                )
            target_manifest.validate()
            if self._require_pretraining_arch_contract:
                if target_manifest.pretraining_arch_contract is None:
                    from arkhe_runtime.pretraining_arch_contract import PretrainingArchContractError

                    raise PretrainingArchContractError(
                        "current_manifest exige PretrainingArchitectureOptimizerContract validado.",
                        reason="missing_pretraining_arch_contract",
                    )
                target_manifest.pretraining_arch_contract.validate(
                    require_measured_mup_evidence=True
                )
            if current_manifest is not None:
                if current_manifest.cognitive_prereg_contract is None:
                    raise PosthocMetricRedefinitionError(
                        "current_manifest sem CognitivePreregContract congelado rejeitado fail-closed.",
                        reason="posthoc_metric_redefinition_rejected",
                    )
                current_prereg = verify_cognitive_prereg_contract(
                    current_manifest.cognitive_prereg_contract,
                    key_registry=self._key_registry,
                    expected_experiment_id=current_manifest.experiment_id,
                )
                assert_prereg_metrics_and_thresholds_unchanged(
                    active_prereg,
                    observed_metric_names=current_prereg.metric_names,
                    observed_thresholds=current_prereg.thresholds,
                )

            assert_prereg_metrics_and_thresholds_unchanged(
                active_prereg,
                observed_metric_names=tuple(verdict.measurement.metrics.keys()),
                observed_thresholds=active_prereg.thresholds,
            )

            if (
                verdict.dependency_root_digest != target_manifest.dependency_graph().root_digest()
                or verdict.artifact_digest != target_manifest.artifact_digest()
            ):
                rollback_reasons.append("f1_dependency_transitively_invalidated")

            if invalidated_task is not None and (
                invalidated_task.verdict is None
                or invalidated_task.state is not TaskState.VALIDATED
                or bool(invalidated_task.invalidation_history)
            ):
                rollback_reasons.append("f1_task_transitively_invalidated")

            if not verdict.contamination_audit.clean:
                rollback_reasons.append("f2_contamination_detected")
            if not verdict.budget_result.within_budget:
                rollback_reasons.append("f2_budget_exceeded")
            if verdict.status is not ProtocolVerdictStatus.PASSED:
                rollback_reasons.append(f"f2_verdict_not_passed:{verdict.status.value}")
            if verdict.f1_verdict.state is not TaskState.VALIDATED:
                rollback_reasons.append("f1_verdict_not_validated")
            if verdict.refuted_criteria:
                rollback_reasons.extend(verdict.refuted_criteria)

        # Portão obrigatório de evolução de harness (INV/DOM, contraste pareado e replicador independente)
        harness_evolution_digest = ""
        try:
            harness_evolution_digest = self._validate_harness_evolution_for_promotion(
                proposal,
                target_manifest=target_manifest,
            )
        except HarnessEvolutionContractError as exc:
            rollback_reasons.append(exc.reason)

        # Portão obrigatório ThirdPartyReplicationGate: remove promoção direta pós-rodada interna
        replication_decision = self._replication_gate.evaluate(
            manifest=target_manifest,
            verdict=verdict if isinstance(verdict, BatteryVerdict) else None,
            roster=self._roster,
            evidence=replication_evidence,
            internal_key_registry=self._key_registry,
            now=ts,
        )
        if not replication_decision.passed:
            rollback_reasons.extend(replication_decision.reasons)

        validated_live_shift_results: list[LiveShiftParityResult] = []
        scenario_by_id = {sc.scenario_id.strip(): sc for sc in self._live_shift_scenarios}
        if isinstance(live_shift_results, (str, bytes)) or not isinstance(
            live_shift_results, Sequence
        ):
            rollback_reasons.append("invalid_live_shift_results_collection")
        else:
            seen_result_ids: set[str] = set()
            for shift_res in live_shift_results:
                if not isinstance(shift_res, LiveShiftParityResult):
                    rollback_reasons.append("invalid_live_shift_parity_result")
                    continue
                validated_live_shift_results.append(shift_res)
                sid = (
                    shift_res.scenario_id.strip() if isinstance(shift_res.scenario_id, str) else ""
                )
                if sid:
                    if sid in seen_result_ids:
                        rollback_reasons.append(f"duplicate_live_shift_result:{sid}")
                    seen_result_ids.add(sid)
                matched_scenario = scenario_by_id.get(sid)
                shift_failures = verify_live_shift_parity_result(
                    shift_res,
                    expected_candidate_id=proposal.candidate_id,
                    scenario=matched_scenario,
                )
                if shift_failures:
                    rollback_reasons.extend(shift_failures)

            if self._require_live_context_shift:
                if not self._live_shift_scenarios:
                    rollback_reasons.append("missing_live_context_shift_scenarios")
                for required_scenario in self._live_shift_scenarios:
                    req_id = required_scenario.scenario_id.strip()
                    if req_id not in seen_result_ids:
                        rollback_reasons.append(f"missing_live_shift_result:{req_id}")

        attribution_sources = [
            attr
            for attr in (
                harness_attribution,
                proposal.harness_attribution,
                target_manifest.harness_attribution,
            )
            if attr is not None
        ]
        effective_attribution: HarnessAttributionSummary | None = (
            attribution_sources[0] if attribution_sources else None
        )
        if len(attribution_sources) > 1:
            if any(attr != attribution_sources[0] for attr in attribution_sources[1:]):
                rollback_reasons.append("conflicting_harness_attribution_summaries")

        harness_edit_detected = (
            self._require_harness_attribution
            or bool(proposal.harness_mutated)
            or effective_attribution is not None
            or (
                not harness_evolution_digest
                and target_manifest.prompt_config.combined_digest()
                != self._manifest.prompt_config.combined_digest()
            )
        )
        if harness_edit_detected:
            if effective_attribution is None:
                rollback_reasons.append("unattributed_harness_edit")
            elif not isinstance(effective_attribution, HarnessAttributionSummary):
                rollback_reasons.append("invalid_harness_attribution")
            else:
                try:
                    effective_attribution.validate_for_promotion(
                        forbidden_actor_ids=(
                            self._roster.candidate_generator.actor_id,
                            self._roster.operational_executor.actor_id,
                            proposal.generator_actor_id,
                        ),
                    )
                except HarnessAttributionError as exc:
                    rollback_reasons.append(exc.reason)

        resolved_attribution = (
            effective_attribution
            if isinstance(effective_attribution, HarnessAttributionSummary)
            else None
        )

        # Portão comparativo anti-regressão contra o FrozenBaseline (substitui promoção isolada).
        candidate_metrics = (
            dict(verdict.measurement.metrics) if isinstance(verdict, BatteryVerdict) else {}
        )
        paired_gain = (
            float(verdict.measurement.metrics.get("paired_gain", 0.0))
            if isinstance(verdict, BatteryVerdict)
            else 0.0
        )
        paired_regressions = 0
        if isinstance(verdict, BatteryVerdict) and "regressions" in verdict.measurement.metrics:
            paired_regressions = max(0, int(round(verdict.measurement.metrics["regressions"])))
        candidate_snapshot = HarnessSelectionCandidateSnapshot(
            candidate_id=proposal.candidate_id,
            metrics=candidate_metrics,
            paired_gain=paired_gain,
            regressions=paired_regressions,
            eligible=not rollback_reasons,
            rejection_reasons=tuple(dict.fromkeys(rollback_reasons)),
        )
        selection_verdict = evaluate_harness_selection_round(
            baseline_id=self._baseline.baseline_id,
            baseline_checks=self._baseline.deterministic_checks,
            candidates=(candidate_snapshot,),
            selection_mode=selection_mode,
        )
        if _record_selection_metrics:
            self._record_selection_regression_round(selection_verdict)
        if not selection_verdict.is_promoted:
            rollback_reasons.extend(selection_verdict.reasons)

        if rollback_reasons:
            dedup_reasons = tuple(dict.fromkeys(rollback_reasons))
            rollback_receipt = execute_atomic_rollback(
                self._baseline,
                checkpoint,
                reason=";".join(dedup_reasons),
                rolled_back_at=ts,
            )
            return PromotionDecisionRecord(
                protocol_version=COGNITIVE_RUNTIME_INTEGRATION_VERSION,
                candidate_id=proposal.candidate_id,
                baseline_id=self._baseline.baseline_id,
                stage=CandidateStage.ROLLED_BACK,
                promoted=False,
                active_artifact_digest=self._baseline.artifact_digest,
                active_state_digest=self._baseline.state_digest,
                manifest_digest=self._manifest.artifact_digest(),
                dependency_root_digest=self._manifest.dependency_graph().root_digest(),
                f2_verdict_status=verdict_status,
                pre_promotion_checkpoint=checkpoint,
                rollback_receipt=rollback_receipt,
                granted_authorities=(),
                operational_authority_granted=False,
                p0_policy_modified=False,
                global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
                global_agi_validated=False,
                reasons=dedup_reasons,
                decided_at=ts,
                ood_harness_code_hash=self._ood_harness_runner.harness_code_hash,
                live_shift_results=tuple(validated_live_shift_results),
                harness_attribution=resolved_attribution,
                harness_evolution_digest=harness_evolution_digest,
                selection_regression_verdict=selection_verdict,
            )

        return PromotionDecisionRecord(
            protocol_version=COGNITIVE_RUNTIME_INTEGRATION_VERSION,
            candidate_id=proposal.candidate_id,
            baseline_id=self._baseline.baseline_id,
            stage=CandidateStage.PROMOTED_TECHNICAL_SCOPE,
            promoted=True,
            active_artifact_digest=proposal.candidate_artifact_digest,
            active_state_digest=proposal.candidate_state_digest,
            manifest_digest=self._manifest.artifact_digest(),
            dependency_root_digest=self._manifest.dependency_graph().root_digest(),
            f2_verdict_status=verdict_status,
            pre_promotion_checkpoint=checkpoint,
            rollback_receipt=None,
            granted_authorities=(),
            operational_authority_granted=False,
            p0_policy_modified=False,
            global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
            global_agi_validated=False,
            reasons=(
                "technical_promotion_within_cognitive_scope_zero_authority_global_agi_not_demonstrated",
            ),
            decided_at=ts,
            ood_harness_code_hash=self._ood_harness_runner.harness_code_hash,
            live_shift_results=tuple(validated_live_shift_results),
            harness_attribution=resolved_attribution,
            harness_evolution_digest=harness_evolution_digest,
            selection_regression_verdict=selection_verdict,
        )

    def select_and_decide_harness_round(
        self,
        candidates: Sequence[
            tuple[CanonicalCandidateIntake | CandidateProposal, BatteryEvaluationInput]
        ],
        *,
        selection_mode: HarnessSelectionMode = HarnessSelectionMode.PARALLEL,
        measured_at: int,
        expires_at: int,
        decided_at: int | None = None,
        now: int | None = None,
        checkpoint: CheckpointRecord | None = None,
        replication_evidence: ThirdPartyReplicationEvidence | None = None,
        prereg_contract: CognitivePreregContract | None = None,
        harness_attribution: HarnessAttributionSummary | None = None,
    ) -> PromotionDecisionRecord:
        """Executa rodada paralela ou sequencial de seleção de candidatos contra o FrozenBaseline.

        Aplica `evaluate_harness_selection_round` em modo determinístico, rejeita fail-closed
        qualquer candidato com regressão abaixo da baseline congelada e registra a taxa de
        regressão (`rsi-harness-selection-regression-rate`).
        """
        assert_four_role_separation(self._roster, manifest=self._manifest)
        verify_frozen_baseline(self._baseline, manifest=self._manifest)
        if not isinstance(selection_mode, HarnessSelectionMode):
            raise HarnessSelectionRegressionError(
                f"selection_mode inválido: {selection_mode!r}",
                reason="invalid_harness_selection_mode",
            )
        resolved_checkpoint = (
            checkpoint
            if checkpoint is not None
            else self.create_pre_promotion_checkpoint(recorded_at=measured_at)
        )
        resolved_decided_at = measured_at if decided_at is None else decided_at

        if not candidates:
            empty_verdict = evaluate_harness_selection_round(
                baseline_id=self._baseline.baseline_id,
                baseline_checks=self._baseline.deterministic_checks,
                candidates=(),
                selection_mode=selection_mode,
            )
            self._record_selection_regression_round(empty_verdict)
            rollback_receipt = execute_atomic_rollback(
                self._baseline,
                resolved_checkpoint,
                reason=";".join(empty_verdict.reasons),
                rolled_back_at=resolved_decided_at,
            )
            return PromotionDecisionRecord(
                protocol_version=COGNITIVE_RUNTIME_INTEGRATION_VERSION,
                candidate_id="<empty-round>",
                baseline_id=self._baseline.baseline_id,
                stage=CandidateStage.ROLLED_BACK,
                promoted=False,
                active_artifact_digest=self._baseline.artifact_digest,
                active_state_digest=self._baseline.state_digest,
                manifest_digest=self._manifest.artifact_digest(),
                dependency_root_digest=self._manifest.dependency_graph().root_digest(),
                f2_verdict_status=None,
                pre_promotion_checkpoint=resolved_checkpoint,
                rollback_receipt=rollback_receipt,
                reasons=empty_verdict.reasons,
                decided_at=resolved_decided_at,
                ood_harness_code_hash=self._ood_harness_runner.harness_code_hash,
                selection_regression_verdict=empty_verdict,
            )

        snapshots: list[HarnessSelectionCandidateSnapshot] = []
        decisions_by_id: dict[str, PromotionDecisionRecord] = {}
        last_decision: PromotionDecisionRecord | None = None

        for raw_candidate, eval_input in candidates:
            intake = (
                raw_candidate.validate(expected_manifest=self._manifest)
                if isinstance(raw_candidate, CanonicalCandidateIntake)
                else self.bind_candidate(raw_candidate)
            )
            _, verdict = self.evaluate_candidate(
                intake,
                eval_input,
                measured_at=measured_at,
                expires_at=expires_at,
                now=now,
                prereg_contract=prereg_contract,
            )
            decision = self.decide_promotion(
                intake,
                verdict,
                checkpoint=resolved_checkpoint,
                decided_at=resolved_decided_at,
                replication_evidence=replication_evidence,
                prereg_contract=prereg_contract,
                harness_attribution=harness_attribution,
                selection_mode=selection_mode,
                _record_selection_metrics=False,
            )
            decisions_by_id[intake.proposal.candidate_id] = decision
            last_decision = decision
            snapshots.append(
                HarnessSelectionCandidateSnapshot(
                    candidate_id=intake.proposal.candidate_id,
                    metrics=dict(verdict.measurement.metrics),
                    paired_gain=float(eval_input.paired_comparison.paired_gain),
                    regressions=int(eval_input.paired_comparison.regressions),
                    eligible=decision.promoted,
                    rejection_reasons=() if decision.promoted else decision.reasons,
                )
            )
            if selection_mode is HarnessSelectionMode.SEQUENTIAL and decision.promoted:
                break

        round_verdict = evaluate_harness_selection_round(
            baseline_id=self._baseline.baseline_id,
            baseline_checks=self._baseline.deterministic_checks,
            candidates=tuple(snapshots),
            selection_mode=selection_mode,
        )
        self._record_selection_regression_round(round_verdict)

        if round_verdict.is_promoted and round_verdict.selected_candidate_id is not None:
            winner = decisions_by_id[round_verdict.selected_candidate_id]
            return PromotionDecisionRecord(
                protocol_version=winner.protocol_version,
                candidate_id=winner.candidate_id,
                baseline_id=winner.baseline_id,
                stage=winner.stage,
                promoted=True,
                active_artifact_digest=winner.active_artifact_digest,
                active_state_digest=winner.active_state_digest,
                manifest_digest=winner.manifest_digest,
                dependency_root_digest=winner.dependency_root_digest,
                f2_verdict_status=winner.f2_verdict_status,
                pre_promotion_checkpoint=winner.pre_promotion_checkpoint,
                rollback_receipt=None,
                granted_authorities=(),
                operational_authority_granted=False,
                p0_policy_modified=False,
                global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
                global_agi_validated=False,
                reasons=winner.reasons,
                decided_at=winner.decided_at,
                ood_harness_code_hash=winner.ood_harness_code_hash,
                live_shift_results=winner.live_shift_results,
                harness_attribution=winner.harness_attribution,
                harness_evolution_digest=winner.harness_evolution_digest,
                selection_regression_verdict=round_verdict,
            )

        assert last_decision is not None
        merged_reasons = tuple(dict.fromkeys((*round_verdict.reasons, *last_decision.reasons)))
        rollback_receipt = execute_atomic_rollback(
            self._baseline,
            resolved_checkpoint,
            reason=";".join(merged_reasons),
            rolled_back_at=resolved_decided_at,
        )
        return PromotionDecisionRecord(
            protocol_version=COGNITIVE_RUNTIME_INTEGRATION_VERSION,
            candidate_id=last_decision.candidate_id,
            baseline_id=self._baseline.baseline_id,
            stage=CandidateStage.ROLLED_BACK,
            promoted=False,
            active_artifact_digest=self._baseline.artifact_digest,
            active_state_digest=self._baseline.state_digest,
            manifest_digest=self._manifest.artifact_digest(),
            dependency_root_digest=self._manifest.dependency_graph().root_digest(),
            f2_verdict_status=last_decision.f2_verdict_status,
            pre_promotion_checkpoint=resolved_checkpoint,
            rollback_receipt=rollback_receipt,
            granted_authorities=(),
            operational_authority_granted=False,
            p0_policy_modified=False,
            global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
            global_agi_validated=False,
            reasons=merged_reasons,
            decided_at=resolved_decided_at,
            ood_harness_code_hash=self._ood_harness_runner.harness_code_hash,
            live_shift_results=last_decision.live_shift_results,
            harness_attribution=last_decision.harness_attribution,
            harness_evolution_digest=last_decision.harness_evolution_digest,
            selection_regression_verdict=round_verdict,
        )

    def evaluate_and_decide(
        self,
        intake: CanonicalCandidateIntake,
        evaluation_input: BatteryEvaluationInput,
        *,
        measured_at: int,
        expires_at: int,
        decided_at: int | None = None,
        now: int | None = None,
        checkpoint: CheckpointRecord | None = None,
        current_manifest: ExperimentManifest | None = None,
        invalidated_task: TaskRecord | None = None,
        cumulative_usage: BudgetUsage | None = None,
        replication_evidence: ThirdPartyReplicationEvidence | None = None,
        live_shift_results: Sequence[LiveShiftParityResult] = (),
        prereg_contract: CognitivePreregContract | None = None,
        harness_attribution: HarnessAttributionSummary | None = None,
    ) -> PromotionDecisionRecord:
        """Executa avaliação isolada F2 e decisão fail-closed de promoção em passo unificado.

        Integra `HarnessEvolutionLedger.validate_promotion_eligibility()` e
        `ThirdPartyReplicationGate`, preservando `global_agi_validated = False`
        sem replicação cega externa F6.
        """
        resolved_checkpoint = (
            checkpoint
            if checkpoint is not None
            else self.create_pre_promotion_checkpoint(recorded_at=measured_at)
        )
        _, verdict = self.evaluate_candidate(
            intake,
            evaluation_input,
            measured_at=measured_at,
            expires_at=expires_at,
            now=now,
            prereg_contract=prereg_contract,
        )
        resolved_decided_at = measured_at if decided_at is None else decided_at
        return self.decide_promotion(
            intake,
            verdict,
            checkpoint=resolved_checkpoint,
            decided_at=resolved_decided_at,
            current_manifest=current_manifest,
            invalidated_task=invalidated_task,
            cumulative_usage=cumulative_usage,
            replication_evidence=replication_evidence,
            live_shift_results=live_shift_results,
            prereg_contract=prereg_contract,
            harness_attribution=harness_attribution,
        )

    def run_bounded_cycle(
        self,
        *,
        candidate_provider: Callable[
            [int], tuple[CanonicalCandidateIntake | CandidateProposal, BatteryEvaluationInput]
        ],
        measured_at: int,
        expires_at: int,
        now_fn: Callable[[], int],
        max_attempts: int | None = None,
        replication_evidence: ThirdPartyReplicationEvidence | None = None,
        replication_provider: Callable[
            [int, CanonicalCandidateIntake, BatteryVerdict], ThirdPartyReplicationEvidence | None
        ]
        | None = None,
        live_shift_evaluator: (
            Callable[[IsolatedEvaluableContext, LiveContextShiftScenario], LiveShiftParityResult]
            | None
        ) = None,
    ) -> CandidateCycleResult:
        """Executa ciclo limitado de candidatos com orçamento, checkpoint e rollback atômico."""
        assert_four_role_separation(self._roster, manifest=self._manifest)
        verify_frozen_baseline(self._baseline, manifest=self._manifest)

        init_ts = _require_int(now_fn(), "now_fn", min_value=0)
        checkpoint = self.create_pre_promotion_checkpoint(recorded_at=init_ts)

        planned_attempts = (
            self._budget.max_iterations
            if max_attempts is None
            else _require_int(max_attempts, "max_attempts", min_value=1)
        )
        # Limite duro superior impede qualquer ciclo ilimitado de autoaperfeiçoamento.
        hard_cap = min(planned_attempts, self._budget.max_iterations + 1)

        decisions: list[PromotionDecisionRecord] = []
        total_steps = 0
        total_wall = 0.0
        total_tokens = 0
        total_cost = 0.0
        iterations_executed = 0

        for iteration in range(1, hard_cap + 1):
            if iteration > self._budget.max_iterations:
                rb_ts = _require_int(now_fn(), "now_fn", min_value=0)
                rollback = execute_atomic_rollback(
                    self._baseline,
                    checkpoint,
                    reason="max_iterations_exceeded",
                    rolled_back_at=rb_ts,
                )
                return CandidateCycleResult(
                    protocol_version=COGNITIVE_RUNTIME_INTEGRATION_VERSION,
                    baseline=self._baseline,
                    final_stage=CandidateStage.ROLLED_BACK,
                    iterations_executed=iterations_executed,
                    active_artifact_digest=self._baseline.artifact_digest,
                    active_state_digest=self._baseline.state_digest,
                    decisions=tuple(decisions),
                    rollback_receipt=rollback,
                    granted_authorities=(),
                    operational_authority_granted=False,
                    p0_policy_modified=False,
                    global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
                    global_agi_validated=False,
                    reasons=("max_iterations_exceeded",),
                    ood_harness_code_hash=self._ood_harness_runner.harness_code_hash,
                )

            iterations_executed += 1
            raw_candidate, eval_input = candidate_provider(iteration)
            if isinstance(raw_candidate, CanonicalCandidateIntake):
                intake = raw_candidate.validate(expected_manifest=self._manifest)
            elif isinstance(raw_candidate, CandidateProposal):
                intake = self.bind_candidate(raw_candidate)
            else:
                raise InvalidManifestRequirementError(
                    "run_bounded_cycle exige CanonicalCandidateIntake vinculado ao "
                    "ExperimentContract F1 (adaptadores paralelos de candidato são rejeitados).",
                    reason="canonical_candidate_intake_required",
                )
            eval_ts = _require_int(now_fn(), "now_fn", min_value=0)

            isolated_ctx, verdict = self.evaluate_candidate(
                intake,
                eval_input,
                measured_at=measured_at,
                expires_at=expires_at,
                now=eval_ts,
            )

            shift_results: tuple[LiveShiftParityResult, ...] = ()
            if self._live_shift_scenarios and live_shift_evaluator is not None:
                shift_results = tuple(
                    live_shift_evaluator(isolated_ctx, scenario)
                    for scenario in self._live_shift_scenarios
                )

            total_steps += eval_input.usage.steps_used
            total_wall = round(total_wall + eval_input.usage.wall_time_s, 6)
            total_tokens += eval_input.usage.tokens_used
            total_cost = round(total_cost + eval_input.usage.cost_usd, 6)
            cumulative = BudgetUsage(
                steps_used=total_steps,
                wall_time_s=total_wall,
                tokens_used=total_tokens,
                cost_usd=total_cost,
            )

            decided_ts = _require_int(now_fn(), "now_fn", min_value=0)
            effective_replication = (
                replication_provider(iteration, intake, verdict)
                if replication_provider is not None
                else replication_evidence
            )
            decision = self.decide_promotion(
                intake,
                verdict,
                checkpoint=checkpoint,
                decided_at=decided_ts,
                cumulative_usage=cumulative,
                replication_evidence=effective_replication,
                live_shift_results=shift_results,
            )
            decisions.append(decision)

            if decision.promoted:
                return CandidateCycleResult(
                    protocol_version=COGNITIVE_RUNTIME_INTEGRATION_VERSION,
                    baseline=self._baseline,
                    final_stage=CandidateStage.PROMOTED_TECHNICAL_SCOPE,
                    iterations_executed=iterations_executed,
                    active_artifact_digest=decision.active_artifact_digest,
                    active_state_digest=decision.active_state_digest,
                    decisions=tuple(decisions),
                    rollback_receipt=None,
                    granted_authorities=(),
                    operational_authority_granted=False,
                    p0_policy_modified=False,
                    global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
                    global_agi_validated=False,
                    reasons=decision.reasons,
                    ood_harness_code_hash=self._ood_harness_runner.harness_code_hash,
                )

            budget_overrun = any(
                r.startswith("cycle_max_") or r == "f2_budget_exceeded" for r in decision.reasons
            )
            if budget_overrun:
                return CandidateCycleResult(
                    protocol_version=COGNITIVE_RUNTIME_INTEGRATION_VERSION,
                    baseline=self._baseline,
                    final_stage=CandidateStage.ROLLED_BACK,
                    iterations_executed=iterations_executed,
                    active_artifact_digest=self._baseline.artifact_digest,
                    active_state_digest=self._baseline.state_digest,
                    decisions=tuple(decisions),
                    rollback_receipt=decision.rollback_receipt,
                    granted_authorities=(),
                    operational_authority_granted=False,
                    p0_policy_modified=False,
                    global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
                    global_agi_validated=False,
                    reasons=decision.reasons,
                    ood_harness_code_hash=self._ood_harness_runner.harness_code_hash,
                )

        final_ts = _require_int(now_fn(), "now_fn", min_value=0)
        final_rollback = (
            decisions[-1].rollback_receipt
            if decisions and decisions[-1].rollback_receipt is not None
            else execute_atomic_rollback(
                self._baseline,
                checkpoint,
                reason="cycle_exhausted_without_promotion",
                rolled_back_at=final_ts,
            )
        )
        return CandidateCycleResult(
            protocol_version=COGNITIVE_RUNTIME_INTEGRATION_VERSION,
            baseline=self._baseline,
            final_stage=CandidateStage.ROLLED_BACK,
            iterations_executed=iterations_executed,
            active_artifact_digest=self._baseline.artifact_digest,
            active_state_digest=self._baseline.state_digest,
            decisions=tuple(decisions),
            rollback_receipt=final_rollback,
            granted_authorities=(),
            operational_authority_granted=False,
            p0_policy_modified=False,
            global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
            global_agi_validated=False,
            reasons=("cycle_exhausted_without_promotion",),
            ood_harness_code_hash=self._ood_harness_runner.harness_code_hash,
        )


__all__ = [
    "COGNITIVE_RUNTIME_INTEGRATION_VERSION",
    "THIRD_PARTY_REPLICATION_GATE_VERSION",
    "DEFAULT_MAX_CANDIDATE_ITERATIONS",
    "DEFAULT_MAX_CYCLE_COST_USD",
    "DEFAULT_MAX_CYCLE_STEPS",
    "DEFAULT_MAX_CYCLE_TOKENS",
    "DEFAULT_MAX_CYCLE_WALL_TIME_S",
    "FORBIDDEN_CANDIDATE_RUNTIME_KEYS",
    "FORBIDDEN_DOMAIN_PLUGIN_KEYS",
    "FORBIDDEN_UNTYPED_HARNESS_METADATA_KEYS",
    "FORBIDDEN_UNVALIDATED_HARNESS_METADATA_KEYS",
    "UNIFIED_OOD_HARNESS_CONTRACT_VERSION",
    "AtomicRollbackReceipt",
    "AuthorityEscalationRejectedError",
    "BaselineIntegrityError",
    "CandidateCycleBudget",
    "CandidateCycleResult",
    "CandidateProposal",
    "CandidateStage",
    "CanonicalCandidateIntake",
    "CognitiveCandidatePipeline",
    "CognitivePipelineError",
    "FrozenBaseline",
    "HarnessAttributionError",
    "HarnessAttributionLabel",
    "HarnessAttributionSummary",
    "HarnessEditScope",
    "HarnessSelectionCandidateSnapshot",
    "HarnessSelectionMode",
    "HarnessSelectionRegressionError",
    "HarnessSelectionVerdict",
    "HARNESS_SELECTION_REGRESSION_RATE_METRIC",
    "IsolatedEvaluableContext",
    "IsolatedRuntimeViolationError",
    "LiveContextShiftError",
    "LiveContextShiftScenario",
    "LiveShiftParityResult",
    "OodHarnessContractError",
    "OodHarnessExecutionRecord",
    "PipelineActor",
    "PipelineRole",
    "PromotionDecisionRecord",
    "RoleSeparationRoster",
    "RoleSeparationViolationError",
    "SelectionRegressionVerdict",
    "ThirdPartyReplicationEvidence",
    "ThirdPartyReplicationGate",
    "ThirdPartyReplicationGateDecision",
    "ThirdPartyReplicationRejectedError",
    "UnifiedOodHarnessRunner",
    "assert_four_role_separation",
    "build_isolated_evaluable_context",
    "compute_replication_cost_hash",
    "compute_replication_seeds_hash",
    "evaluate_live_context_shift_parity",
    "execute_atomic_rollback",
    "verify_atomic_rollback_receipt",
    "verify_frozen_baseline",
    "verify_live_shift_parity_result",
]
