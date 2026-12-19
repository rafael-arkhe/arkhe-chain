"""Assurance Independente Fail-Closed — `AGIValidationGate` & Replicação Externa (Fase F6).

Define o contrato canônico `arkhe.f6.independent-assurance.v1`, acoplado
diretamente aos contratos F1 (`experiment_contract.py`), F2
(`agi_eval_protocol.py`), F3 (`cognitive_candidate_pipeline.py`), F4
(`viability_observatory.py`) e F5 (`operational_governance.py`), em
alinhamento com `docs/AGI-OBSERVATORY-F0-BASELINE.md` (§6–§10, `F0-I01..F0-I10`):

- Constrói e verifica `AssuranceEvidenceBundle` reproduzível por terceiros com
  digest SHA-256 determinístico (separador de domínio) encadeando toda a trilha
  F1–F5;
- Aplica invalidação transitiva (`F0-I06`): qualquer mudança de hash em modelo,
  código, prompt, dataset, ambiente ou dependência invalida o pacote e bloqueia
  o gate imediatamente;
- Exige atestações assinadas em Ed25519 por avaliadores externos/terceiros com
  TCB isolado e separação estrita do autor, gerador, candidato, executor e
  avaliador interno (zero autoaprovação circular `F0-I04`);
- Suporta replicação cega independente (`BlindReplicationAttestation`) e gera
  relatório explícito de divergências (`DivergenceReport`);
- Aplica regra epistêmica estrita (`F0-I02`, `F0-I08`, `F0-I09`, `F0-I10`):
  proíbe `forecast` como evidência, bloqueia `regime shift` não recalibrado ou
  pendências `RECONCILIATION_REQUIRED` no `Effect Ledger`, e retorna fail-closed
  `NOT_DEMONSTRATED`, `INCONCLUSIVE` ou `FAILED` na ausência de demonstração
  empírica externa completa (`global_agi_validated = False`).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from arkhe_runtime.agi_eval_protocol import BatteryVerdict, ProtocolVerdictStatus
from arkhe_runtime.cognitive_candidate_pipeline import (
    AtomicRollbackReceipt,
    CandidateCycleResult,
    FrozenBaseline,
    RoleSeparationRoster,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    ArtifactKind,
    ExperimentContractError,
    ExperimentManifest,
    MeasurementRecord,
)
from arkhe_runtime.operational_governance import (
    OperationalEnvelope,
    OperationalGovernanceSummary,
)
from arkhe_runtime.viability_observatory import AvcTrendEstimate

INDEPENDENT_ASSURANCE_VERSION = "arkhe.f6.independent-assurance.v1"

ASSURANCE_BUNDLE_HASH_DOMAIN = b"ARKHE:F6:ASSURANCE_BUNDLE:v1\x00"
EXTERNAL_ATTESTATION_SIGNATURE_DOMAIN = b"ARKHE:F6:EXTERNAL_ATTESTATION:v1\x00"
BLIND_REPLICATION_SIGNATURE_DOMAIN = b"ARKHE:F6:BLIND_REPLICATION:v1\x00"
DIVERGENCE_REPORT_HASH_DOMAIN = b"ARKHE:F6:DIVERGENCE_REPORT:v1\x00"
VALIDATION_GATE_DECISION_DOMAIN = b"ARKHE:F6:VALIDATION_GATE_DECISION:v1\x00"

DEFAULT_MIN_INDEPENDENT_EVALUATORS = 2
DEFAULT_MIN_BLIND_REPLICATIONS = 1
DEFAULT_MAX_METRIC_DIVERGENCE = 0.02
DEFAULT_PROTOCOL_ASSURANCE_SCOPE = "bounded_protocol_assurance_not_global_agi"


class AssuranceGateStatus(str, Enum):
    """Estados canônicos de saída do `AGIValidationGate` (fail-closed)."""

    VERIFIED_IN_PROTOCOL_SCOPE = "VERIFIED_IN_PROTOCOL_SCOPE"
    NOT_DEMONSTRATED = "NOT_DEMONSTRATED"
    INCONCLUSIVE = "INCONCLUSIVE"
    FAILED = "FAILED"


class DivergenceSeverity(str, Enum):
    """Severidade de divergências detectadas em replicação cega externa."""

    MINOR = "MINOR"
    MAJOR = "MAJOR"
    CRITICAL = "CRITICAL"


class DivergenceKind(str, Enum):
    """Categorias canônicas de divergência entre pacote reproduzível e replicação."""

    BUNDLE_DIGEST_MISMATCH = "bundle_digest_mismatch"
    ARTIFACT_DIGEST_MISMATCH = "artifact_digest_mismatch"
    DEPENDENCY_ROOT_MISMATCH = "dependency_root_mismatch"
    METRIC_DIVERGENCE = "metric_divergence"
    MISSING_METRIC = "missing_metric"
    VERDICT_CONFLICT = "verdict_conflict"
    CRITERIA_NOT_SATISFIED = "criteria_not_satisfied"
    NON_BLIND_REPLICATION = "non_blind_replication"
    SIGNATURE_INVALID = "signature_invalid"
    EXPIRED_ATTESTATION = "expired_attestation"


class ReplicationMode(str, Enum):
    """Modo de replicação conduzido pelo avaliador externo."""

    BLIND = "blind"
    OPEN_REPLAY = "open_replay"


class ExternalEvaluatorRole(str, Enum):
    """Papel institucional do avaliador externo/terceiro em TCB isolado."""

    INDEPENDENT_AUDITOR = "independent_auditor"
    BLIND_REPLICATOR = "blind_replicator"
    ADVERSARIAL_VERIFIER = "adversarial_verifier"


class IndependentAssuranceError(ExperimentContractError):
    """Erro base fail-closed para violações do contrato F6 de assurance independente."""

    def __init__(self, message: str, *, reason: str = "independent_assurance_error") -> None:
        super().__init__(message, reason=reason)


class CircularSelfApprovalError(IndependentAssuranceError):
    """Rejeição fail-closed de autoaprovação circular entre produtor e avaliador externo."""

    def __init__(self, message: str, *, reason: str = "circular_self_approval_rejected") -> None:
        super().__init__(message, reason=reason)


class TransitiveInvalidationError(IndependentAssuranceError):
    """Rejeição fail-closed quando qualquer hash F1–F5 diverge ou muda (`F0-I06`)."""

    def __init__(self, message: str, *, reason: str = "transitive_invalidation") -> None:
        super().__init__(message, reason=reason)


class ForecastEvidenceForbiddenError(IndependentAssuranceError):
    """Rejeição fail-closed quando um `forecast` é submetido como evidência empírica (`F0-I08`)."""

    def __init__(self, message: str, *, reason: str = "forecast_used_as_evidence") -> None:
        super().__init__(message, reason=reason)


class UnreconciledEffectLedgerError(IndependentAssuranceError):
    """Rejeição fail-closed quando há pendências `RECONCILIATION_REQUIRED` no Effect Ledger F5."""

    def __init__(
        self, message: str, *, reason: str = "effect_ledger_reconciliation_required"
    ) -> None:
        super().__init__(message, reason=reason)


class ExternalSignatureVerificationError(IndependentAssuranceError):
    """Rejeição fail-closed por assinatura Ed25519 inválida, não confiável ou expirada."""

    def __init__(self, message: str, *, reason: str = "external_signature_invalid") -> None:
        super().__init__(message, reason=reason)


class BlindReplicationDivergenceError(IndependentAssuranceError):
    """Rejeição fail-closed quando replicações cegas divergem do pacote reproduzível."""

    def __init__(self, message: str, *, reason: str = "blind_replication_divergence") -> None:
        super().__init__(message, reason=reason)


class AssurancePreconditionError(IndependentAssuranceError):
    """Rejeição fail-closed quando falta pré-condição obrigatória F1–F5 ou F6."""

    def __init__(self, message: str, *, reason: str = "assurance_precondition_failed") -> None:
        super().__init__(message, reason=reason)


@dataclass(frozen=True)
class ExternalEvaluatorIdentity:
    """Identidade imutável de um avaliador externo/terceiro com TCB isolado."""

    evaluator_id: str
    organization: str
    credential_id: str
    process_id: str
    pubkey_hex: str
    role: ExternalEvaluatorRole = ExternalEvaluatorRole.INDEPENDENT_AUDITOR

    def to_canonical_dict(self) -> dict[str, str]:
        raise NotImplementedError("Definido no Commit 2 (implementação F6).")


@dataclass(frozen=True)
class ExternalCriteriaSpec:
    """Critérios externos pré-registrados exigidos pelo `AGIValidationGate`."""

    criteria_id: str
    declared_scope: str = DEFAULT_PROTOCOL_ASSURANCE_SCOPE
    min_independent_evaluators: int = DEFAULT_MIN_INDEPENDENT_EVALUATORS
    min_blind_replications: int = DEFAULT_MIN_BLIND_REPLICATIONS
    require_blind_mode: bool = True
    max_metric_divergence: float = DEFAULT_MAX_METRIC_DIVERGENCE
    required_metrics: tuple[str, ...] = (
        "avc_composite_index",
        "retention_score",
        "ood_score",
        "generality_min",
        "ece",
    )
    require_real_external_agi_demonstration: bool = True
    allow_global_agi_declaration: bool = False

    def to_canonical_dict(self) -> dict[str, Any]:
        raise NotImplementedError("Definido no Commit 2 (implementação F6).")


@dataclass(frozen=True)
class AssuranceEvidenceBundle:
    """Pacote imutável e reproduzível por terceiros encadeando toda a trilha F1–F5."""

    assurance_version: str
    bundle_id: str
    created_at: int
    expires_at: int
    experiment_id: str
    task_id: str
    f1_artifact_digest: str
    f1_dependency_root_digest: str
    f1_dependency_digests: Mapping[str, str]
    f2_protocol_version: str
    f2_status: ProtocolVerdictStatus
    f2_custody_digest: str
    f2_measurement_digest: str
    f2_evaluator_pubkey_hex: str
    f3_protocol_version: str
    f3_baseline_id: str
    f3_baseline_artifact_digest: str
    f3_active_artifact_digest: str
    f3_final_stage: str
    f3_rollback_receipt_digest: str | None
    f3_operational_authority_granted: bool
    f4_observatory_version: str
    f4_regime_status: str
    f4_regime_shift_detected: bool
    f4_recalibration_required: bool
    f4_current_index: float
    f4_provenance_digests: tuple[str, ...]
    f4_forecast_used_as_evidence: bool
    f5_governance_version: str
    f5_effect_ledger_schema_digest: str
    f5_authority_status: str
    f5_reconciliation_required_count: int
    f5_operational_authority_from_metrics: bool
    f5_envelope_digest: str | None
    summary_metrics: Mapping[str, float]
    producer_actor_ids: tuple[str, ...]
    producer_credential_ids: tuple[str, ...]
    producer_process_ids: tuple[str, ...]
    producer_pubkeys: tuple[str, ...]
    bundle_digest: str
    artifact_kind: ArtifactKind = ArtifactKind.MEASUREMENT

    def canonical_payload(self) -> dict[str, Any]:
        raise NotImplementedError("Definido no Commit 2 (implementação F6).")

    def compute_digest(self) -> str:
        raise NotImplementedError("Definido no Commit 2 (implementação F6).")


@dataclass(frozen=True)
class ExternalEvaluatorAttestation:
    """Atestação assinada em Ed25519 por avaliador externo/terceiro sobre o pacote F6."""

    attestation_id: str
    evaluator: ExternalEvaluatorIdentity
    bundle_digest: str
    f1_artifact_digest: str
    f1_dependency_root_digest: str
    verdict: AssuranceGateStatus
    criteria_satisfied: bool
    issued_at: int
    expires_at: int
    notes: str
    signature_hex: str
    assurance_version: str = INDEPENDENT_ASSURANCE_VERSION

    def canonical_signing_payload(self) -> dict[str, Any]:
        raise NotImplementedError("Definido no Commit 2 (implementação F6).")


@dataclass(frozen=True)
class BlindReplicationAttestation:
    """Atestação assinada em Ed25519 de replicação cega independente por terceiros."""

    replication_id: str
    evaluator: ExternalEvaluatorIdentity
    replication_mode: ReplicationMode
    replicated_bundle_digest: str
    replicated_artifact_digest: str
    replicated_dependency_root_digest: str
    environment_digest: str
    replicated_metrics: Mapping[str, float]
    replicated_verdict: AssuranceGateStatus
    criteria_satisfied: bool
    replicated_at: int
    expires_at: int
    signature_hex: str
    assurance_version: str = INDEPENDENT_ASSURANCE_VERSION

    def canonical_signing_payload(self) -> dict[str, Any]:
        raise NotImplementedError("Definido no Commit 2 (implementação F6).")


@dataclass(frozen=True)
class DivergenceEntry:
    """Divergência específica detectada entre o pacote reproduzível e uma replicação externa."""

    replication_id: str
    evaluator_id: str
    kind: DivergenceKind
    severity: DivergenceSeverity
    field_name: str
    expected_value: str
    observed_value: str
    detail: str


@dataclass(frozen=True)
class DivergenceReport:
    """Relatório explícito de divergências comparando o pacote F6 contra replicações externas."""

    bundle_digest: str
    replications_evaluated: int
    convergent_replications: int
    divergences: tuple[DivergenceEntry, ...]
    critical_count: int
    major_count: int
    minor_count: int
    convergent: bool
    report_digest: str


@dataclass(frozen=True)
class ValidationGateDecision:
    """Decisão imutável e fail-closed emitida pelo `AGIValidationGate`."""

    assurance_version: str
    gate_id: str
    bundle_digest: str
    status: AssuranceGateStatus
    protocol_assurance_passed: bool
    global_agi_status: ProtocolVerdictStatus
    global_agi_validated: bool
    verified_external_evaluators: tuple[str, ...]
    verified_blind_replications: tuple[str, ...]
    divergence_report: DivergenceReport | None
    reasons: tuple[str, ...]
    evaluated_at: int
    decision_digest: str
    metadata: Mapping[str, Any] = field(default_factory=dict)


def build_assurance_evidence_bundle(
    *,
    bundle_id: str,
    manifest: ExperimentManifest,
    battery_verdict: BatteryVerdict,
    f2_measurement: MeasurementRecord,
    internal_key_registry: EvaluatorKeyRegistry,
    candidate_cycle: CandidateCycleResult,
    roster: RoleSeparationRoster,
    frozen_baseline: FrozenBaseline,
    trend_estimate: AvcTrendEstimate,
    governance_summary: OperationalGovernanceSummary,
    created_at: int,
    expires_at: int,
    now: int | None = None,
    rollback_receipt: AtomicRollbackReceipt | None = None,
    operational_envelope: OperationalEnvelope | None = None,
    extra_producer_actor_ids: Sequence[str] = (),
    extra_producer_credential_ids: Sequence[str] = (),
    extra_producer_process_ids: Sequence[str] = (),
    extra_producer_pubkeys: Sequence[str] = (),
) -> AssuranceEvidenceBundle:
    """Constrói um `AssuranceEvidenceBundle` determinístico encadeando F1–F5."""
    raise NotImplementedError("Definido no Commit 2 (implementação F6).")


def verify_assurance_evidence_bundle(
    bundle: AssuranceEvidenceBundle,
    *,
    current_manifest: ExperimentManifest | None = None,
    expected_dependency_root_digest: str | None = None,
    expected_artifact_digest: str | None = None,
    now: int | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Verifica integridade determinística e invalidação transitiva (`F0-I06`) do pacote."""
    raise NotImplementedError("Definido no Commit 2 (implementação F6).")


def assert_strict_external_evaluator_separation(
    external_evaluator: ExternalEvaluatorIdentity,
    bundle: AssuranceEvidenceBundle,
    *,
    internal_key_registry: EvaluatorKeyRegistry | None = None,
) -> None:
    """Garante separação estrita entre avaliador externo e toda cadeia produtora (`F0-I04`)."""
    raise NotImplementedError("Definido no Commit 2 (implementação F6).")


def sign_external_evaluator_attestation(
    *,
    attestation_id: str,
    evaluator: ExternalEvaluatorIdentity,
    bundle: AssuranceEvidenceBundle,
    verdict: AssuranceGateStatus,
    criteria_satisfied: bool,
    issued_at: int,
    expires_at: int,
    notes: str,
    evaluator_private_key_hex: str,
) -> ExternalEvaluatorAttestation:
    """Assina em Ed25519 uma atestação independente de avaliador externo."""
    raise NotImplementedError("Definido no Commit 2 (implementação F6).")


def verify_external_evaluator_attestation(
    attestation: ExternalEvaluatorAttestation,
    *,
    bundle: AssuranceEvidenceBundle,
    external_key_registry: EvaluatorKeyRegistry,
    internal_key_registry: EvaluatorKeyRegistry | None = None,
    now: int | None = None,
) -> None:
    """Verifica assinatura Ed25519, TCB isolado, validade temporal e separação de papéis."""
    raise NotImplementedError("Definido no Commit 2 (implementação F6).")


def sign_blind_replication_attestation(
    *,
    replication_id: str,
    evaluator: ExternalEvaluatorIdentity,
    replication_mode: ReplicationMode,
    replicated_bundle_digest: str,
    replicated_artifact_digest: str,
    replicated_dependency_root_digest: str,
    environment_digest: str,
    replicated_metrics: Mapping[str, float],
    replicated_verdict: AssuranceGateStatus,
    criteria_satisfied: bool,
    replicated_at: int,
    expires_at: int,
    evaluator_private_key_hex: str,
) -> BlindReplicationAttestation:
    """Assina em Ed25519 uma replicação cega independente de terceiros."""
    raise NotImplementedError("Definido no Commit 2 (implementação F6).")


def verify_blind_replication_attestation(
    replication: BlindReplicationAttestation,
    *,
    bundle: AssuranceEvidenceBundle,
    external_key_registry: EvaluatorKeyRegistry,
    internal_key_registry: EvaluatorKeyRegistry | None = None,
    now: int | None = None,
) -> None:
    """Verifica assinatura Ed25519, TCB isolado, validade temporal e separação da replicação."""
    raise NotImplementedError("Definido no Commit 2 (implementação F6).")


def compare_bundle_against_replications(
    bundle: AssuranceEvidenceBundle,
    replications: Sequence[BlindReplicationAttestation],
    *,
    criteria: ExternalCriteriaSpec,
) -> DivergenceReport:
    """Compara digests, métricas e vereditos do pacote F6 contra replicações cegas externas."""
    raise NotImplementedError("Definido no Commit 2 (implementação F6).")


class AGIValidationGate:
    """Portão fail-closed de Assurance Independente (Fase F6).

    Nunca fabrica validação de AGI; qualquer ausência de pré-condição F1–F5,
    uso de `forecast` como evidência, mudança de hash (invalidação transitiva),
    tentativa de autoaprovação circular, divergência de replicação cega ou falta
    de demonstração empírica externa real retorna fail-closed
    `NOT_DEMONSTRATED`, `INCONCLUSIVE` ou `FAILED` com `global_agi_validated = False`.
    """

    def __init__(
        self,
        *,
        gate_id: str,
        external_key_registry: EvaluatorKeyRegistry,
        internal_key_registry: EvaluatorKeyRegistry | None = None,
        criteria: ExternalCriteriaSpec | None = None,
    ) -> None:
        self._gate_id = gate_id
        self._external_key_registry = external_key_registry
        self._internal_key_registry = internal_key_registry
        self._criteria = criteria or ExternalCriteriaSpec(
            criteria_id="arkhe-f6-default-protocol-criteria"
        )

    @property
    def gate_id(self) -> str:
        return self._gate_id

    @property
    def criteria(self) -> ExternalCriteriaSpec:
        return self._criteria

    def evaluate(
        self,
        *,
        bundle: AssuranceEvidenceBundle | None,
        external_attestations: Sequence[ExternalEvaluatorAttestation] = (),
        blind_replications: Sequence[BlindReplicationAttestation] = (),
        current_manifest: ExperimentManifest | None = None,
        expected_dependency_root_digest: str | None = None,
        expected_artifact_digest: str | None = None,
        extra_evidence: Sequence[Any] = (),
        requested_global_agi_claim: bool = False,
        now: int | None = None,
    ) -> ValidationGateDecision:
        """Executa a avaliação fail-closed F6 sobre o pacote F1–F5 e atestações externas."""
        raise NotImplementedError("Definido no Commit 2 (implementação F6).")
