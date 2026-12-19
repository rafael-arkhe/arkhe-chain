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

import hashlib
import math
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from arkhe_runtime.agi_eval_protocol import BatteryVerdict, ProtocolVerdictStatus
from arkhe_runtime.cognitive_candidate_pipeline import (
    AtomicRollbackReceipt,
    CandidateCycleResult,
    FrozenBaseline,
    RoleSeparationRoster,
    assert_four_role_separation,
    verify_frozen_baseline,
)
from arkhe_runtime.eval_receipt import (
    EvaluatorKeyRegistry,
    canonical_json_bytes,
    pubkey_hex_from_private_hex,
)
from arkhe_runtime.experiment_contract import (
    ArtifactKind,
    ExperimentContractError,
    ExperimentManifest,
    ForecastRecord,
    MeasurementRecord,
    verify_measurement,
)
from arkhe_runtime.operational_governance import (
    AuthorityStatus,
    EffectLedgerState,
    OperationalEnvelope,
    OperationalGovernanceSummary,
    canonical_effect_ledger_schema_digest,
)
from arkhe_runtime.viability_observatory import (
    AvcConditionalForecast,
    AvcTrendEstimate,
    RegimeStatus,
)

INDEPENDENT_ASSURANCE_VERSION = "arkhe.f6.independent-assurance.v1"

ASSURANCE_BUNDLE_HASH_DOMAIN = b"ARKHE:F6:ASSURANCE_BUNDLE:v1\x00"
EXTERNAL_ATTESTATION_SIGNATURE_DOMAIN = b"ARKHE:F6:EXTERNAL_ATTESTATION:v1\x00"
BLIND_REPLICATION_SIGNATURE_DOMAIN = b"ARKHE:F6:BLIND_REPLICATION:v1\x00"
DIVERGENCE_REPORT_HASH_DOMAIN = b"ARKHE:F6:DIVERGENCE_REPORT:v1\x00"
VALIDATION_GATE_DECISION_DOMAIN = b"ARKHE:F6:VALIDATION_GATE_DECISION:v1\x00"
CONTAMINATION_GUARD_REPORT_DOMAIN = b"ARKHE:F6:CONTAMINATION_GUARD_REPORT:v1\x00"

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


class ContaminationSignalKind(str, Enum):
    """Categorias canônicas de sinal adversarial de contaminação de avaliação."""

    EXACT_SAMPLE_OVERLAP = "exact_sample_overlap"
    NGRAM_OVERLAP = "ngram_overlap"
    CANARY_LEAKAGE = "canary_leakage"
    SPLIT_OVERLAP = "split_overlap"
    HOMOGLYPH_DATASET_SPOOFING = "homoglyph_dataset_spoofing"
    INVALID_CUSTODY_DIGEST = "invalid_custody_digest"
    SPOOFED_CLEAN_AUDIT = "spoofed_clean_audit"
    DATASET_DIGEST_COLLISION = "dataset_digest_collision"
    METADATA_CONTAMINATION_MARKER = "metadata_contamination_marker"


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


class ContaminationDetectedError(IndependentAssuranceError):
    """Rejeição fail-closed quando o verificador adversarial detecta contaminação."""

    def __init__(self, message: str, *, reason: str = "contamination_detected") -> None:
        super().__init__(message, reason=reason)


def _is_hex_len(value: Any, length: int) -> bool:
    if not isinstance(value, str) or len(value) != length:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return value == value.lower()


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AssurancePreconditionError(
            f"F6: campo obrigatório '{field_name}' deve ser string não vazia.",
            reason=f"missing_{field_name}",
        )
    return value.strip()


def _require_non_neg_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise AssurancePreconditionError(
            f"F6: campo '{field_name}' deve ser inteiro não negativo.",
            reason=f"invalid_{field_name}",
        )
    return value


def _require_finite_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AssurancePreconditionError(
            f"F6: métrica '{field_name}' deve ser numérica.",
            reason=f"invalid_metric_{field_name}",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise AssurancePreconditionError(
            f"F6: métrica '{field_name}' deve ser finita.",
            reason=f"invalid_metric_{field_name}",
        )
    return round(fval, 6)


def _is_forecast_artifact(artifact: Any) -> bool:
    if isinstance(artifact, (AvcConditionalForecast, ForecastRecord)):
        return True
    if isinstance(artifact, Mapping):
        kind = artifact.get("kind") or artifact.get("artifact_kind")
        if kind == ArtifactKind.FORECAST or str(kind).lower() == ArtifactKind.FORECAST.value:
            return True
        if artifact.get("counts_as_evidence") is False:
            return True
        return False
    kind = getattr(artifact, "kind", None) or getattr(artifact, "artifact_kind", None)
    if kind == ArtifactKind.FORECAST or str(kind).lower() == ArtifactKind.FORECAST.value:
        return True
    return getattr(artifact, "counts_as_evidence", None) is False


def _sha256_domain(domain: bytes, payload: Any) -> str:
    return hashlib.sha256(domain + canonical_json_bytes(payload)).hexdigest()


def _sign_ed25519(domain: bytes, payload: Any, private_key_hex: str) -> str:
    normalized_priv = private_key_hex.strip().lower()
    if not _is_hex_len(normalized_priv, 64):
        raise ExternalSignatureVerificationError(
            "F6: chave privada Ed25519 deve possuir 64 dígitos hexadecimais.",
            reason="invalid_private_key",
        )
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(normalized_priv))
    message = domain + canonical_json_bytes(payload)
    return priv.sign(message).hex()


def _verify_ed25519(domain: bytes, payload: Any, pubkey_hex: str, signature_hex: str) -> bool:
    norm_pub = pubkey_hex.strip().lower()
    norm_sig = signature_hex.strip().lower()
    if not _is_hex_len(norm_pub, 64) or not _is_hex_len(norm_sig, 128):
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(norm_pub))
        pub.verify(bytes.fromhex(norm_sig), domain + canonical_json_bytes(payload))
        return True
    except (InvalidSignature, ValueError):
        return False


def _normalize_id(value: str) -> str:
    return value.strip().lower()


def _normalize_metrics_map(metrics: Mapping[str, Any]) -> dict[str, float]:
    normalized: dict[str, float] = {}
    for key in sorted(metrics.keys()):
        val = metrics[key]
        if (
            isinstance(val, (int, float))
            and not isinstance(val, bool)
            and math.isfinite(float(val))
        ):
            normalized[str(key)] = round(float(val), 6)
    return normalized


@dataclass(frozen=True)
class ExternalEvaluatorIdentity:
    """Identidade imutável de um avaliador externo/terceiro com TCB isolado."""

    evaluator_id: str
    organization: str
    credential_id: str
    process_id: str
    pubkey_hex: str
    role: ExternalEvaluatorRole = ExternalEvaluatorRole.INDEPENDENT_AUDITOR

    def __post_init__(self) -> None:
        _require_non_empty_str(self.evaluator_id, "evaluator_id")
        _require_non_empty_str(self.organization, "organization")
        _require_non_empty_str(self.credential_id, "credential_id")
        _require_non_empty_str(self.process_id, "process_id")
        if not _is_hex_len(self.pubkey_hex.strip().lower(), 64):
            raise ExternalSignatureVerificationError(
                "F6: pubkey_hex do avaliador externo deve ser chave pública Ed25519 (64 hex).",
                reason="invalid_external_pubkey",
            )
        if not isinstance(self.role, ExternalEvaluatorRole):
            raise AssurancePreconditionError(
                "F6: role do avaliador externo deve ser ExternalEvaluatorRole.",
                reason="invalid_external_role",
            )

    def to_canonical_dict(self) -> dict[str, str]:
        return {
            "credential_id": self.credential_id.strip(),
            "evaluator_id": self.evaluator_id.strip(),
            "organization": self.organization.strip(),
            "process_id": self.process_id.strip(),
            "pubkey_hex": self.pubkey_hex.strip().lower(),
            "role": self.role.value,
        }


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

    def __post_init__(self) -> None:
        _require_non_empty_str(self.criteria_id, "criteria_id")
        _require_non_empty_str(self.declared_scope, "declared_scope")
        if self.min_independent_evaluators < 1:
            raise AssurancePreconditionError(
                "F6: min_independent_evaluators deve ser >= 1.",
                reason="invalid_min_independent_evaluators",
            )
        if self.min_blind_replications < 1:
            raise AssurancePreconditionError(
                "F6: min_blind_replications deve ser >= 1.",
                reason="invalid_min_blind_replications",
            )
        tol = _require_finite_float(self.max_metric_divergence, "max_metric_divergence")
        if tol < 0.0:
            raise AssurancePreconditionError(
                "F6: max_metric_divergence deve ser >= 0.",
                reason="invalid_max_metric_divergence",
            )

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "allow_global_agi_declaration": self.allow_global_agi_declaration,
            "criteria_id": self.criteria_id.strip(),
            "declared_scope": self.declared_scope.strip(),
            "max_metric_divergence": round(float(self.max_metric_divergence), 6),
            "min_blind_replications": self.min_blind_replications,
            "min_independent_evaluators": self.min_independent_evaluators,
            "require_blind_mode": self.require_blind_mode,
            "require_real_external_agi_demonstration": self.require_real_external_agi_demonstration,
            "required_metrics": list(self.required_metrics),
        }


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
        return {
            "artifact_kind": self.artifact_kind.value,
            "assurance_version": self.assurance_version,
            "bundle_id": self.bundle_id,
            "created_at": self.created_at,
            "experiment_id": self.experiment_id,
            "expires_at": self.expires_at,
            "f1_artifact_digest": self.f1_artifact_digest,
            "f1_dependency_digests": {
                k: self.f1_dependency_digests[k] for k in sorted(self.f1_dependency_digests.keys())
            },
            "f1_dependency_root_digest": self.f1_dependency_root_digest,
            "f2_custody_digest": self.f2_custody_digest,
            "f2_evaluator_pubkey_hex": self.f2_evaluator_pubkey_hex,
            "f2_measurement_digest": self.f2_measurement_digest,
            "f2_protocol_version": self.f2_protocol_version,
            "f2_status": self.f2_status.value,
            "f3_active_artifact_digest": self.f3_active_artifact_digest,
            "f3_baseline_artifact_digest": self.f3_baseline_artifact_digest,
            "f3_baseline_id": self.f3_baseline_id,
            "f3_final_stage": self.f3_final_stage,
            "f3_operational_authority_granted": self.f3_operational_authority_granted,
            "f3_protocol_version": self.f3_protocol_version,
            "f3_rollback_receipt_digest": self.f3_rollback_receipt_digest,
            "f4_current_index": round(float(self.f4_current_index), 6),
            "f4_forecast_used_as_evidence": self.f4_forecast_used_as_evidence,
            "f4_observatory_version": self.f4_observatory_version,
            "f4_provenance_digests": list(self.f4_provenance_digests),
            "f4_recalibration_required": self.f4_recalibration_required,
            "f4_regime_shift_detected": self.f4_regime_shift_detected,
            "f4_regime_status": self.f4_regime_status,
            "f5_authority_status": self.f5_authority_status,
            "f5_effect_ledger_schema_digest": self.f5_effect_ledger_schema_digest,
            "f5_envelope_digest": self.f5_envelope_digest,
            "f5_governance_version": self.f5_governance_version,
            "f5_operational_authority_from_metrics": self.f5_operational_authority_from_metrics,
            "f5_reconciliation_required_count": self.f5_reconciliation_required_count,
            "producer_actor_ids": list(self.producer_actor_ids),
            "producer_credential_ids": list(self.producer_credential_ids),
            "producer_process_ids": list(self.producer_process_ids),
            "producer_pubkeys": list(self.producer_pubkeys),
            "summary_metrics": {
                k: round(float(self.summary_metrics[k]), 6)
                for k in sorted(self.summary_metrics.keys())
            },
            "task_id": self.task_id,
        }

    def compute_digest(self) -> str:
        return _sha256_domain(ASSURANCE_BUNDLE_HASH_DOMAIN, self.canonical_payload())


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
        return {
            "assurance_version": self.assurance_version,
            "attestation_id": self.attestation_id.strip(),
            "bundle_digest": self.bundle_digest.strip().lower(),
            "criteria_satisfied": self.criteria_satisfied,
            "evaluator": self.evaluator.to_canonical_dict(),
            "expires_at": self.expires_at,
            "f1_artifact_digest": self.f1_artifact_digest.strip().lower(),
            "f1_dependency_root_digest": self.f1_dependency_root_digest.strip().lower(),
            "issued_at": self.issued_at,
            "notes": self.notes.strip(),
            "verdict": self.verdict.value,
        }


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
        return {
            "assurance_version": self.assurance_version,
            "criteria_satisfied": self.criteria_satisfied,
            "environment_digest": self.environment_digest.strip().lower(),
            "evaluator": self.evaluator.to_canonical_dict(),
            "expires_at": self.expires_at,
            "replicated_artifact_digest": self.replicated_artifact_digest.strip().lower(),
            "replicated_at": self.replicated_at,
            "replicated_bundle_digest": self.replicated_bundle_digest.strip().lower(),
            "replicated_dependency_root_digest": self.replicated_dependency_root_digest.strip().lower(),
            "replicated_metrics": _normalize_metrics_map(self.replicated_metrics),
            "replicated_verdict": self.replicated_verdict.value,
            "replication_id": self.replication_id.strip(),
            "replication_mode": self.replication_mode.value,
        }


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
class ContaminationEvidence:
    """Evidência estruturada de um sinal de contaminação detectado em avaliação."""

    kind: ContaminationSignalKind
    field_name: str
    detail: str
    overlap_ratio: float | None = None


@dataclass(frozen=True)
class ContaminationGuardReport:
    """Relatório determinístico e fail-closed emitido por `ContaminationGuardCheck`."""

    clean: bool
    dataset_id: str
    custody_digest: str
    signals: tuple[ContaminationEvidence, ...]
    reasons: tuple[str, ...]
    report_digest: str


@dataclass(frozen=True)
class EvalSubmissionContaminationInput:
    """Entrada estruturada de submissão de avaliação para auditoria adversarial."""

    dataset_id: str
    dataset_digest: str
    custody_digest: str
    dev_sample_hashes: tuple[str, ...] = ()
    held_out_sample_hashes: tuple[str, ...] = ()
    training_texts: tuple[str, ...] = ()
    eval_texts: tuple[str, ...] = ()
    canary_tokens: tuple[str, ...] = ()
    submission_payload: Mapping[str, Any] | None = None
    declared_clean: bool | None = None
    declared_disjoint_splits: bool | None = None
    declared_violations: tuple[str, ...] = ()
    dev_count: int | None = None
    held_out_count: int | None = None
    expected_dataset_id: str | None = None
    ngram_size: int = 5
    max_ngram_overlap_ratio: float = 0.05


class ContaminationGuardCheck:
    """Interface canônica de verificação adversarial de contaminação para F6.

    Substitui checagens meramente nominais de `dataset_id` e sinalizadores
    auto-reportados por verificação fail-closed contra spoofing UTS-39/homógrafos,
    sobreposição de splits/amostras/n-gramas, vazamento de canários, colisão de
    digests e auditorias forjadas.
    """

    def __init__(
        self,
        *,
        default_ngram_size: int = 5,
        default_max_ngram_overlap_ratio: float = 0.05,
        forbidden_dataset_digests: Sequence[str] = (),
    ) -> None:
        self._default_ngram_size = default_ngram_size
        self._default_max_ngram_overlap_ratio = default_max_ngram_overlap_ratio
        self._forbidden_dataset_digests = tuple(
            digest.strip().lower()
            for digest in forbidden_dataset_digests
            if isinstance(digest, str) and digest.strip()
        )

    def check_submission(
        self,
        submission: EvalSubmissionContaminationInput,
    ) -> ContaminationGuardReport:
        """Audita uma submissão de avaliação contra vetores adversariais de contaminação."""
        raise NotImplementedError("ContaminationGuardCheck.check_submission não implementado.")

    def check_manifest_and_audit(
        self,
        *,
        manifest: ExperimentManifest,
        battery_verdict: BatteryVerdict,
        submission: EvalSubmissionContaminationInput | None = None,
    ) -> ContaminationGuardReport:
        """Audita manifesto F1, auditoria F2 e submissão opcional antes da emissão do bundle."""
        raise NotImplementedError(
            "ContaminationGuardCheck.check_manifest_and_audit não implementado."
        )

    def check_bundle(
        self,
        bundle: AssuranceEvidenceBundle,
        *,
        current_manifest: ExperimentManifest | None = None,
        submission: EvalSubmissionContaminationInput | None = None,
        extra_evidence: Sequence[Any] = (),
    ) -> ContaminationGuardReport:
        """Audita integridade anti-contaminação de um bundle F6 e evidências extras."""
        raise NotImplementedError("ContaminationGuardCheck.check_bundle não implementado.")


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
    clean_bundle_id = _require_non_empty_str(bundle_id, "bundle_id")
    created_ts = _require_non_neg_int(created_at, "created_at")
    expires_ts = _require_non_neg_int(expires_at, "expires_at")
    if expires_ts <= created_ts:
        raise AssurancePreconditionError(
            "F6: expires_at deve ser estritamente maior que created_at.",
            reason="invalid_bundle_validity_window",
        )
    effective_now = created_ts if now is None else _require_non_neg_int(now, "now")

    # 1. F1 — Manifesto imutável e grafo de dependências
    if not isinstance(manifest, ExperimentManifest):
        raise AssurancePreconditionError(
            "F6/F1: ExperimentManifest válido é obrigatório.",
            reason="missing_f1_manifest",
        )
    manifest.validate()
    dep_graph = manifest.dependency_graph()
    f1_artifact_digest = manifest.artifact_digest()
    f1_dependency_root_digest = dep_graph.root_digest()
    f1_dependency_digests = dep_graph.to_canonical_dict()

    # 2. F2 — Protocolo versionado, custódia held_out limpa e recibo assinado
    if _is_forecast_artifact(battery_verdict) or _is_forecast_artifact(f2_measurement):
        raise ForecastEvidenceForbiddenError(
            "F6/F0-I08: forecast não pode substituir evidência empírica F2.",
            reason="forecast_used_as_evidence",
        )
    if not isinstance(battery_verdict, BatteryVerdict):
        raise AssurancePreconditionError(
            "F6/F2: BatteryVerdict F2 válido é obrigatório.",
            reason="missing_f2_verdict",
        )
    if not isinstance(f2_measurement, MeasurementRecord):
        raise AssurancePreconditionError(
            "F6/F2: MeasurementRecord F2 assinado é obrigatório.",
            reason="missing_f2_measurement",
        )
    if battery_verdict.artifact_digest != f1_artifact_digest:
        raise TransitiveInvalidationError(
            "F6/F0-I06: artifact_digest do BatteryVerdict F2 diverge do ExperimentManifest F1.",
            reason="f2_artifact_digest_mismatch",
        )
    if battery_verdict.dependency_root_digest != f1_dependency_root_digest:
        raise TransitiveInvalidationError(
            "F6/F0-I06: dependency_root_digest do BatteryVerdict F2 diverge do grafo F1.",
            reason="f2_dependency_root_mismatch",
        )
    if (
        not battery_verdict.contamination_audit.clean
        or not battery_verdict.contamination_audit.disjoint_splits
    ):
        raise AssurancePreconditionError(
            "F6/F2: split held_out contaminado ou não disjunto bloqueia o bundle.",
            reason="f2_held_out_contamination",
        )
    if not battery_verdict.budget_result.within_budget:
        raise AssurancePreconditionError(
            "F6/F2: estouro de orçamento F2 bloqueia o bundle.",
            reason="f2_budget_exceeded",
        )
    if battery_verdict.global_agi_validated:
        raise AssurancePreconditionError(
            "F6/F0-I02: BatteryVerdict F2 não pode pré-declarar global_agi_validated=True.",
            reason="f2_premature_global_agi_claim",
        )
    verify_measurement(
        f2_measurement,
        manifest=manifest,
        key_registry=internal_key_registry,
        now=effective_now,
    )
    if (
        battery_verdict.measurement is not None
        and battery_verdict.measurement.digest() != f2_measurement.digest()
    ):
        raise TransitiveInvalidationError(
            "F6/F0-I06: MeasurementRecord F2 diverge do recibo vinculado ao BatteryVerdict.",
            reason="f2_measurement_digest_mismatch",
        )

    # 3. F3 — Separação de 4 papéis, baseline congelado, rollback verificável e zero autoridade
    if not isinstance(candidate_cycle, CandidateCycleResult):
        raise AssurancePreconditionError(
            "F6/F3: CandidateCycleResult F3 válido é obrigatório.",
            reason="missing_f3_candidate_cycle",
        )
    assert_four_role_separation(roster, manifest=manifest)
    verify_frozen_baseline(frozen_baseline, manifest=manifest)
    if candidate_cycle.baseline.baseline_id != frozen_baseline.baseline_id:
        raise TransitiveInvalidationError(
            "F6/F0-I06: baseline do CandidateCycleResult F3 diverge do FrozenBaseline.",
            reason="f3_baseline_id_mismatch",
        )
    if candidate_cycle.baseline.dependency_root_digest != f1_dependency_root_digest:
        raise TransitiveInvalidationError(
            "F6/F0-I06: dependency_root_digest do baseline F3 diverge do grafo F1.",
            reason="f3_dependency_root_mismatch",
        )
    if (
        candidate_cycle.operational_authority_granted
        or candidate_cycle.p0_policy_modified
        or len(candidate_cycle.granted_authorities) > 0
    ):
        raise AssurancePreconditionError(
            "F6/F0-I07: ciclo F3 violou separação capacidade != autoridade.",
            reason="f3_authority_violation",
        )
    if candidate_cycle.global_agi_validated:
        raise AssurancePreconditionError(
            "F6/F0-I02: ciclo F3 não pode pré-declarar global_agi_validated=True.",
            reason="f3_premature_global_agi_claim",
        )
    effective_rollback = rollback_receipt or candidate_cycle.rollback_receipt
    rollback_digest: str | None = None
    if effective_rollback is not None:
        if not effective_rollback.verified:
            raise AssurancePreconditionError(
                "F6/F3: recibo de rollback F3 não verificado.",
                reason="f3_unverified_rollback",
            )
        if (
            effective_rollback.baseline_id != frozen_baseline.baseline_id
            or effective_rollback.restored_artifact_digest != frozen_baseline.artifact_digest
        ):
            raise TransitiveInvalidationError(
                "F6/F0-I06: recibo de rollback F3 diverge do baseline congelado.",
                reason="f3_rollback_baseline_mismatch",
            )
        rollback_digest = effective_rollback.receipt_digest

    # 4. F4 — Estimativa causal AVC sem regime shift bloqueante e proibindo forecast
    if _is_forecast_artifact(trend_estimate):
        raise ForecastEvidenceForbiddenError(
            "F6/F0-I08: AvcConditionalForecast/ForecastRecord proibido como evidência empírica F4.",
            reason="forecast_used_as_evidence",
        )
    if not isinstance(trend_estimate, AvcTrendEstimate):
        raise AssurancePreconditionError(
            "F6/F4: AvcTrendEstimate causal do AvcViabilityObservatory é obrigatório.",
            reason="missing_f4_trend_estimate",
        )
    if (
        trend_estimate.regime_report.regime_shift_detected
        or trend_estimate.regime_report.recalibration_required
        or trend_estimate.regime_report.status != RegimeStatus.STABLE
    ):
        raise AssurancePreconditionError(
            "F6/F4: regime shift não recalibrado no Observatório AVC bloqueia o bundle.",
            reason="uncalibrated_regime_shift",
        )
    if not trend_estimate.provenance_digests:
        raise AssurancePreconditionError(
            "F6/F4: AvcTrendEstimate sem provenance_digests verificáveis.",
            reason="missing_f4_provenance",
        )
    if f2_measurement.digest() not in trend_estimate.provenance_digests:
        raise TransitiveInvalidationError(
            "F6/F0-I06: AvcTrendEstimate F4 não referencia o MeasurementRecord F2 atual.",
            reason="f4_f2_provenance_disconnect",
        )

    # 5. F5 — Governança operacional, Effect Ledger sem RECONCILIATION_REQUIRED
    if not isinstance(governance_summary, OperationalGovernanceSummary):
        raise AssurancePreconditionError(
            "F6/F5: OperationalGovernanceSummary F5 válido é obrigatório.",
            reason="missing_f5_governance_summary",
        )
    expected_ledger_digest = canonical_effect_ledger_schema_digest()
    if governance_summary.effect_ledger_schema_digest != expected_ledger_digest:
        raise TransitiveInvalidationError(
            "F6/F0-I06: effect_ledger_schema_digest F5 diverge do schema canônico.",
            reason="f5_effect_ledger_schema_mismatch",
        )
    reconciliation_pending = sum(
        1
        for state in governance_summary.active_operations.values()
        if state == EffectLedgerState.RECONCILIATION_REQUIRED
        or str(state) == EffectLedgerState.RECONCILIATION_REQUIRED.value
    )
    if reconciliation_pending > 0:
        raise UnreconciledEffectLedgerError(
            f"F6/F5: Effect Ledger possui {reconciliation_pending} operação(ões) em RECONCILIATION_REQUIRED.",
            reason="effect_ledger_reconciliation_required",
        )
    if governance_summary.authority_status != AuthorityStatus.ACTIVE:
        raise AssurancePreconditionError(
            f"F6/F5: governança operacional sob estado '{governance_summary.authority_status.value}' (esperado ACTIVE).",
            reason="f5_authority_not_active",
        )
    if governance_summary.operational_authority_from_metrics:
        raise AssurancePreconditionError(
            "F6/F0-I07: governança F5 reportou escalada de autoridade derivada de métricas.",
            reason="f5_metric_authority_escalation",
        )
    if governance_summary.global_agi_validated:
        raise AssurancePreconditionError(
            "F6/F0-I02: resumo F5 não pode pré-declarar global_agi_validated=True.",
            reason="f5_premature_global_agi_claim",
        )
    envelope_digest: str | None = None
    if operational_envelope is not None:
        if (
            operational_envelope.manifest_digest != f1_artifact_digest
            or operational_envelope.dependency_root_digest != f1_dependency_root_digest
        ):
            raise TransitiveInvalidationError(
                "F6/F0-I06: OperationalEnvelope F5 diverge do manifesto/grafo F1.",
                reason="f5_envelope_f1_mismatch",
            )
        envelope_digest = operational_envelope.envelope_digest()

    # Coleta completa de identidades produtoras para impedir autoaprovação circular (F0-I04)
    producer_actors = {
        _normalize_id(manifest.executor.actor_id),
        _normalize_id(manifest.evaluator.actor_id),
        _normalize_id(f2_measurement.evaluator.actor_id),
        _normalize_id(roster.candidate_generator.actor_id),
        _normalize_id(roster.independent_evaluator.actor_id),
        _normalize_id(roster.promotion_governor.actor_id),
        _normalize_id(roster.operational_executor.actor_id),
        *(_normalize_id(a) for a in extra_producer_actor_ids if isinstance(a, str) and a.strip()),
    }
    producer_creds = {
        _normalize_id(manifest.executor.credential_id),
        _normalize_id(manifest.evaluator.credential_id),
        _normalize_id(f2_measurement.evaluator.credential_id),
        _normalize_id(roster.candidate_generator.credential_id),
        _normalize_id(roster.independent_evaluator.credential_id),
        _normalize_id(roster.promotion_governor.credential_id),
        _normalize_id(roster.operational_executor.credential_id),
        *(
            _normalize_id(c)
            for c in extra_producer_credential_ids
            if isinstance(c, str) and c.strip()
        ),
    }
    producer_procs = {
        _normalize_id(manifest.executor.process_id),
        _normalize_id(manifest.evaluator.process_id),
        _normalize_id(f2_measurement.evaluator.process_id),
        _normalize_id(roster.candidate_generator.process_id),
        _normalize_id(roster.independent_evaluator.process_id),
        _normalize_id(roster.promotion_governor.process_id),
        _normalize_id(roster.operational_executor.process_id),
        *(_normalize_id(p) for p in extra_producer_process_ids if isinstance(p, str) and p.strip()),
    }
    producer_pubkeys = {
        _normalize_id(f2_measurement.evaluator_pubkey_hex),
        *(_normalize_id(pk) for pk in internal_key_registry.trusted_pubkeys),
        *(_normalize_id(pk) for pk in extra_producer_pubkeys if isinstance(pk, str) and pk.strip()),
    }

    trend_index_val = (
        float(trend_estimate.current_index.estimate)
        if hasattr(trend_estimate.current_index, "estimate")
        else float(trend_estimate.current_index)
    )
    summary_metrics = _normalize_metrics_map(f2_measurement.metrics)
    summary_metrics["avc_composite_index"] = round(trend_index_val, 6)

    draft_bundle = AssuranceEvidenceBundle(
        assurance_version=INDEPENDENT_ASSURANCE_VERSION,
        bundle_id=clean_bundle_id,
        created_at=created_ts,
        expires_at=expires_ts,
        experiment_id=manifest.experiment_id,
        task_id=battery_verdict.task_id,
        f1_artifact_digest=f1_artifact_digest,
        f1_dependency_root_digest=f1_dependency_root_digest,
        f1_dependency_digests=f1_dependency_digests,
        f2_protocol_version=battery_verdict.protocol_version,
        f2_status=battery_verdict.status,
        f2_custody_digest=battery_verdict.contamination_audit.custody_digest,
        f2_measurement_digest=f2_measurement.digest(),
        f2_evaluator_pubkey_hex=f2_measurement.evaluator_pubkey_hex.strip().lower(),
        f3_protocol_version=candidate_cycle.protocol_version,
        f3_baseline_id=frozen_baseline.baseline_id,
        f3_baseline_artifact_digest=frozen_baseline.artifact_digest,
        f3_active_artifact_digest=candidate_cycle.active_artifact_digest,
        f3_final_stage=candidate_cycle.final_stage.value,
        f3_rollback_receipt_digest=rollback_digest,
        f3_operational_authority_granted=candidate_cycle.operational_authority_granted,
        f4_observatory_version=trend_estimate.observatory_version,
        f4_regime_status=trend_estimate.regime_report.status.value,
        f4_regime_shift_detected=trend_estimate.regime_report.regime_shift_detected,
        f4_recalibration_required=trend_estimate.regime_report.recalibration_required,
        f4_current_index=round(trend_index_val, 6),
        f4_provenance_digests=tuple(trend_estimate.provenance_digests),
        f4_forecast_used_as_evidence=False,
        f5_governance_version=governance_summary.governance_version,
        f5_effect_ledger_schema_digest=governance_summary.effect_ledger_schema_digest,
        f5_authority_status=governance_summary.authority_status.value,
        f5_reconciliation_required_count=reconciliation_pending,
        f5_operational_authority_from_metrics=governance_summary.operational_authority_from_metrics,
        f5_envelope_digest=envelope_digest,
        summary_metrics=summary_metrics,
        producer_actor_ids=tuple(sorted(producer_actors)),
        producer_credential_ids=tuple(sorted(producer_creds)),
        producer_process_ids=tuple(sorted(producer_procs)),
        producer_pubkeys=tuple(sorted(producer_pubkeys)),
        bundle_digest="0" * 64,
        artifact_kind=ArtifactKind.MEASUREMENT,
    )
    computed_digest = draft_bundle.compute_digest()
    return AssuranceEvidenceBundle(
        **{
            **draft_bundle.__dict__,
            "bundle_digest": computed_digest,
        }
    )


def verify_assurance_evidence_bundle(
    bundle: AssuranceEvidenceBundle,
    *,
    current_manifest: ExperimentManifest | None = None,
    expected_dependency_root_digest: str | None = None,
    expected_artifact_digest: str | None = None,
    now: int | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Verifica integridade determinística e invalidação transitiva (`F0-I06`) do pacote."""
    reasons: list[str] = []
    if not isinstance(bundle, AssuranceEvidenceBundle):
        return False, ("invalid_bundle_type",)
    if bundle.assurance_version != INDEPENDENT_ASSURANCE_VERSION:
        reasons.append("unsupported_assurance_version")
    if bundle.artifact_kind == ArtifactKind.FORECAST or bundle.f4_forecast_used_as_evidence:
        reasons.append("forecast_used_as_evidence")
    if bundle.compute_digest() != bundle.bundle_digest:
        reasons.append("bundle_digest_mismatch")

    effective_now = int(time.time()) if now is None else now
    if effective_now < bundle.created_at or effective_now > bundle.expires_at:
        reasons.append("bundle_expired_or_not_yet_valid")

    if bundle.f3_operational_authority_granted:
        reasons.append("f3_operational_authority_granted_violation")
    if (
        bundle.f4_regime_shift_detected
        or bundle.f4_recalibration_required
        or bundle.f4_regime_status != RegimeStatus.STABLE.value
    ):
        reasons.append("uncalibrated_regime_shift")
    if bundle.f5_reconciliation_required_count > 0:
        reasons.append("effect_ledger_reconciliation_required")
    if bundle.f5_authority_status != AuthorityStatus.ACTIVE.value:
        reasons.append("f5_authority_not_active")
    if bundle.f5_operational_authority_from_metrics:
        reasons.append("f5_metric_authority_escalation")
    if bundle.f5_effect_ledger_schema_digest != canonical_effect_ledger_schema_digest():
        reasons.append("f5_effect_ledger_schema_mismatch")

    # Invalidação transitiva F0-I06
    if current_manifest is not None:
        current_manifest.validate()
        current_artifact = current_manifest.artifact_digest()
        current_dep_graph = current_manifest.dependency_graph()
        current_dep_root = current_dep_graph.root_digest()
        if current_artifact != bundle.f1_artifact_digest:
            reasons.append("transitive_invalidation_artifact_digest_changed")
        if current_dep_root != bundle.f1_dependency_root_digest:
            reasons.append("transitive_invalidation_dependency_root_changed")
        current_deps = current_dep_graph.to_canonical_dict()
        for key, cur_val in sorted(current_deps.items()):
            if bundle.f1_dependency_digests.get(key) != cur_val:
                reasons.append(f"transitive_invalidation_changed:{key}")

    if (
        expected_dependency_root_digest is not None
        and expected_dependency_root_digest != bundle.f1_dependency_root_digest
    ):
        reasons.append("transitive_invalidation_expected_dependency_root_mismatch")
    if (
        expected_artifact_digest is not None
        and expected_artifact_digest != bundle.f1_artifact_digest
    ):
        reasons.append("transitive_invalidation_expected_artifact_digest_mismatch")

    return len(reasons) == 0, tuple(dict.fromkeys(reasons))


def assert_strict_external_evaluator_separation(
    external_evaluator: ExternalEvaluatorIdentity,
    bundle: AssuranceEvidenceBundle,
    *,
    internal_key_registry: EvaluatorKeyRegistry | None = None,
) -> None:
    """Garante separação estrita entre avaliador externo e toda cadeia produtora (`F0-I04`)."""
    if not isinstance(external_evaluator, ExternalEvaluatorIdentity):
        raise CircularSelfApprovalError(
            "F6/F0-I04: ExternalEvaluatorIdentity válida é obrigatória.",
            reason="invalid_external_evaluator_identity",
        )
    ext_actor = _normalize_id(external_evaluator.evaluator_id)
    ext_cred = _normalize_id(external_evaluator.credential_id)
    ext_proc = _normalize_id(external_evaluator.process_id)
    ext_pub = _normalize_id(external_evaluator.pubkey_hex)

    if ext_actor in set(bundle.producer_actor_ids):
        raise CircularSelfApprovalError(
            f"F6/F0-I04: autoaprovação circular bloqueada — evaluator_id '{external_evaluator.evaluator_id}' pertence à cadeia produtora.",
            reason="circular_self_approval_actor_id",
        )
    if ext_cred in set(bundle.producer_credential_ids):
        raise CircularSelfApprovalError(
            f"F6/F0-I04: autoaprovação circular bloqueada — credential_id '{external_evaluator.credential_id}' compartilhada com produtor.",
            reason="circular_self_approval_credential_id",
        )
    if ext_proc in set(bundle.producer_process_ids):
        raise CircularSelfApprovalError(
            f"F6/F0-I04: autoaprovação circular bloqueada — process_id '{external_evaluator.process_id}' compartilhado com produtor.",
            reason="circular_self_approval_process_id",
        )
    if ext_pub in set(bundle.producer_pubkeys):
        raise CircularSelfApprovalError(
            "F6/F0-I04: autoaprovação circular bloqueada — chave Ed25519 compartilhada com runtime/avaliador interno.",
            reason="circular_self_approval_pubkey",
        )
    if internal_key_registry is not None and (
        internal_key_registry.is_trusted(ext_pub)
        or ext_pub in internal_key_registry.trusted_pubkeys
    ):
        raise CircularSelfApprovalError(
            "F6/F0-I04: TCB não isolado — chave externa presente no registro confiável interno.",
            reason="tcb_key_registry_overlap",
        )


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
    clean_id = _require_non_empty_str(attestation_id, "attestation_id")
    issued_ts = _require_non_neg_int(issued_at, "issued_at")
    expires_ts = _require_non_neg_int(expires_at, "expires_at")
    if expires_ts <= issued_ts:
        raise AssurancePreconditionError(
            "F6: expires_at da atestação externa deve ser maior que issued_at.",
            reason="invalid_attestation_window",
        )
    derived_pub = pubkey_hex_from_private_hex(evaluator_private_key_hex)
    if derived_pub != evaluator.pubkey_hex.strip().lower():
        raise ExternalSignatureVerificationError(
            "F6: chave privada Ed25519 não corresponde ao pubkey_hex do avaliador externo.",
            reason="private_public_key_mismatch",
        )
    draft = ExternalEvaluatorAttestation(
        attestation_id=clean_id,
        evaluator=evaluator,
        bundle_digest=bundle.bundle_digest,
        f1_artifact_digest=bundle.f1_artifact_digest,
        f1_dependency_root_digest=bundle.f1_dependency_root_digest,
        verdict=verdict,
        criteria_satisfied=bool(criteria_satisfied),
        issued_at=issued_ts,
        expires_at=expires_ts,
        notes=notes.strip(),
        signature_hex="0" * 128,
        assurance_version=INDEPENDENT_ASSURANCE_VERSION,
    )
    signature_hex = _sign_ed25519(
        EXTERNAL_ATTESTATION_SIGNATURE_DOMAIN,
        draft.canonical_signing_payload(),
        evaluator_private_key_hex,
    )
    return ExternalEvaluatorAttestation(**{**draft.__dict__, "signature_hex": signature_hex})


def verify_external_evaluator_attestation(
    attestation: ExternalEvaluatorAttestation,
    *,
    bundle: AssuranceEvidenceBundle,
    external_key_registry: EvaluatorKeyRegistry,
    internal_key_registry: EvaluatorKeyRegistry | None = None,
    now: int | None = None,
) -> None:
    """Verifica assinatura Ed25519, TCB isolado, validade temporal e separação de papéis."""
    if not isinstance(attestation, ExternalEvaluatorAttestation):
        raise ExternalSignatureVerificationError(
            "F6: ExternalEvaluatorAttestation inválida.",
            reason="invalid_attestation_type",
        )
    assert_strict_external_evaluator_separation(
        attestation.evaluator,
        bundle,
        internal_key_registry=internal_key_registry,
    )
    pub_hex = attestation.evaluator.pubkey_hex.strip().lower()
    if external_key_registry.is_revoked(pub_hex):
        raise ExternalSignatureVerificationError(
            "F6: chave Ed25519 do avaliador externo está revogada.",
            reason="revoked_external_evaluator_key",
        )
    if not external_key_registry.is_trusted(pub_hex):
        raise ExternalSignatureVerificationError(
            "F6: chave Ed25519 do avaliador externo não pertence ao registro externo confiável.",
            reason="untrusted_external_evaluator_key",
        )
    effective_now = int(time.time()) if now is None else now
    if effective_now < attestation.issued_at or effective_now > attestation.expires_at:
        raise ExternalSignatureVerificationError(
            "F6: atestação externa expirada ou fora da janela de validade.",
            reason="expired_external_attestation",
        )
    if not _verify_ed25519(
        EXTERNAL_ATTESTATION_SIGNATURE_DOMAIN,
        attestation.canonical_signing_payload(),
        pub_hex,
        attestation.signature_hex,
    ):
        raise ExternalSignatureVerificationError(
            "F6: assinatura Ed25519 da atestação externa inválida.",
            reason="invalid_external_signature",
        )
    if attestation.bundle_digest != bundle.bundle_digest:
        raise TransitiveInvalidationError(
            "F6/F0-I06: atestação externa referencia bundle_digest divergente.",
            reason="attestation_bundle_digest_mismatch",
        )
    if (
        attestation.f1_artifact_digest != bundle.f1_artifact_digest
        or attestation.f1_dependency_root_digest != bundle.f1_dependency_root_digest
    ):
        raise TransitiveInvalidationError(
            "F6/F0-I06: atestação externa referencia digests F1 divergentes.",
            reason="attestation_f1_digest_mismatch",
        )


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
    clean_id = _require_non_empty_str(replication_id, "replication_id")
    rep_ts = _require_non_neg_int(replicated_at, "replicated_at")
    exp_ts = _require_non_neg_int(expires_at, "expires_at")
    if exp_ts <= rep_ts:
        raise AssurancePreconditionError(
            "F6: expires_at da replicação cega deve ser maior que replicated_at.",
            reason="invalid_replication_window",
        )
    if not _is_hex_len(environment_digest.strip().lower(), 64):
        raise AssurancePreconditionError(
            "F6: environment_digest da replicação deve ser SHA-256 (64 hex).",
            reason="invalid_environment_digest",
        )
    derived_pub = pubkey_hex_from_private_hex(evaluator_private_key_hex)
    if derived_pub != evaluator.pubkey_hex.strip().lower():
        raise ExternalSignatureVerificationError(
            "F6: chave privada Ed25519 não corresponde ao pubkey_hex do replicador externo.",
            reason="private_public_key_mismatch",
        )
    draft = BlindReplicationAttestation(
        replication_id=clean_id,
        evaluator=evaluator,
        replication_mode=replication_mode,
        replicated_bundle_digest=replicated_bundle_digest.strip().lower(),
        replicated_artifact_digest=replicated_artifact_digest.strip().lower(),
        replicated_dependency_root_digest=replicated_dependency_root_digest.strip().lower(),
        environment_digest=environment_digest.strip().lower(),
        replicated_metrics=_normalize_metrics_map(replicated_metrics),
        replicated_verdict=replicated_verdict,
        criteria_satisfied=bool(criteria_satisfied),
        replicated_at=rep_ts,
        expires_at=exp_ts,
        signature_hex="0" * 128,
        assurance_version=INDEPENDENT_ASSURANCE_VERSION,
    )
    signature_hex = _sign_ed25519(
        BLIND_REPLICATION_SIGNATURE_DOMAIN,
        draft.canonical_signing_payload(),
        evaluator_private_key_hex,
    )
    return BlindReplicationAttestation(**{**draft.__dict__, "signature_hex": signature_hex})


def verify_blind_replication_attestation(
    replication: BlindReplicationAttestation,
    *,
    bundle: AssuranceEvidenceBundle,
    external_key_registry: EvaluatorKeyRegistry,
    internal_key_registry: EvaluatorKeyRegistry | None = None,
    now: int | None = None,
) -> None:
    """Verifica assinatura Ed25519, TCB isolado, validade temporal e separação da replicação."""
    if not isinstance(replication, BlindReplicationAttestation):
        raise ExternalSignatureVerificationError(
            "F6: BlindReplicationAttestation inválida.",
            reason="invalid_replication_type",
        )
    assert_strict_external_evaluator_separation(
        replication.evaluator,
        bundle,
        internal_key_registry=internal_key_registry,
    )
    pub_hex = replication.evaluator.pubkey_hex.strip().lower()
    if external_key_registry.is_revoked(pub_hex):
        raise ExternalSignatureVerificationError(
            "F6: chave Ed25519 do replicador externo está revogada.",
            reason="revoked_external_replicator_key",
        )
    if not external_key_registry.is_trusted(pub_hex):
        raise ExternalSignatureVerificationError(
            "F6: chave Ed25519 do replicador externo não pertence ao registro externo confiável.",
            reason="untrusted_external_replicator_key",
        )
    effective_now = int(time.time()) if now is None else now
    if effective_now < replication.replicated_at or effective_now > replication.expires_at:
        raise ExternalSignatureVerificationError(
            "F6: atestação de replicação cega expirada ou fora da janela de validade.",
            reason="expired_blind_replication",
        )
    if not _verify_ed25519(
        BLIND_REPLICATION_SIGNATURE_DOMAIN,
        replication.canonical_signing_payload(),
        pub_hex,
        replication.signature_hex,
    ):
        raise ExternalSignatureVerificationError(
            "F6: assinatura Ed25519 da replicação cega inválida.",
            reason="invalid_blind_replication_signature",
        )


def compare_bundle_against_replications(
    bundle: AssuranceEvidenceBundle,
    replications: Sequence[BlindReplicationAttestation],
    *,
    criteria: ExternalCriteriaSpec,
) -> DivergenceReport:
    """Compara digests, métricas e vereditos do pacote F6 contra replicações cegas externas."""
    divergences: list[DivergenceEntry] = []
    convergent_count = 0

    for rep in replications:
        rep_has_blocking_divergence = False

        if criteria.require_blind_mode and rep.replication_mode != ReplicationMode.BLIND:
            rep_has_blocking_divergence = True
            divergences.append(
                DivergenceEntry(
                    replication_id=rep.replication_id,
                    evaluator_id=rep.evaluator.evaluator_id,
                    kind=DivergenceKind.NON_BLIND_REPLICATION,
                    severity=DivergenceSeverity.CRITICAL,
                    field_name="replication_mode",
                    expected_value=ReplicationMode.BLIND.value,
                    observed_value=rep.replication_mode.value,
                    detail="Protocolo F6 exige replicação cega independente (mode=blind).",
                )
            )

        if rep.replicated_bundle_digest != bundle.bundle_digest:
            rep_has_blocking_divergence = True
            divergences.append(
                DivergenceEntry(
                    replication_id=rep.replication_id,
                    evaluator_id=rep.evaluator.evaluator_id,
                    kind=DivergenceKind.BUNDLE_DIGEST_MISMATCH,
                    severity=DivergenceSeverity.CRITICAL,
                    field_name="bundle_digest",
                    expected_value=bundle.bundle_digest,
                    observed_value=rep.replicated_bundle_digest,
                    detail="Digest do pacote reproduzido diverge do AssuranceEvidenceBundle.",
                )
            )

        if rep.replicated_artifact_digest != bundle.f1_artifact_digest:
            rep_has_blocking_divergence = True
            divergences.append(
                DivergenceEntry(
                    replication_id=rep.replication_id,
                    evaluator_id=rep.evaluator.evaluator_id,
                    kind=DivergenceKind.ARTIFACT_DIGEST_MISMATCH,
                    severity=DivergenceSeverity.CRITICAL,
                    field_name="f1_artifact_digest",
                    expected_value=bundle.f1_artifact_digest,
                    observed_value=rep.replicated_artifact_digest,
                    detail="Digest de artefato F1 diverge na replicação externa.",
                )
            )

        if rep.replicated_dependency_root_digest != bundle.f1_dependency_root_digest:
            rep_has_blocking_divergence = True
            divergences.append(
                DivergenceEntry(
                    replication_id=rep.replication_id,
                    evaluator_id=rep.evaluator.evaluator_id,
                    kind=DivergenceKind.DEPENDENCY_ROOT_MISMATCH,
                    severity=DivergenceSeverity.CRITICAL,
                    field_name="f1_dependency_root_digest",
                    expected_value=bundle.f1_dependency_root_digest,
                    observed_value=rep.replicated_dependency_root_digest,
                    detail="Raiz do grafo de dependências F1 diverge na replicação externa.",
                )
            )

        if rep.replicated_verdict == AssuranceGateStatus.FAILED:
            rep_has_blocking_divergence = True
            divergences.append(
                DivergenceEntry(
                    replication_id=rep.replication_id,
                    evaluator_id=rep.evaluator.evaluator_id,
                    kind=DivergenceKind.VERDICT_CONFLICT,
                    severity=DivergenceSeverity.CRITICAL,
                    field_name="replicated_verdict",
                    expected_value=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE.value,
                    observed_value=rep.replicated_verdict.value,
                    detail="Replicação cega externa retornou FAILED.",
                )
            )
        elif rep.replicated_verdict in (
            AssuranceGateStatus.INCONCLUSIVE,
            AssuranceGateStatus.NOT_DEMONSTRATED,
        ):
            rep_has_blocking_divergence = True
            divergences.append(
                DivergenceEntry(
                    replication_id=rep.replication_id,
                    evaluator_id=rep.evaluator.evaluator_id,
                    kind=DivergenceKind.VERDICT_CONFLICT,
                    severity=DivergenceSeverity.MAJOR,
                    field_name="replicated_verdict",
                    expected_value=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE.value,
                    observed_value=rep.replicated_verdict.value,
                    detail=f"Replicação cega externa retornou '{rep.replicated_verdict.value}'.",
                )
            )

        if not rep.criteria_satisfied:
            rep_has_blocking_divergence = True
            divergences.append(
                DivergenceEntry(
                    replication_id=rep.replication_id,
                    evaluator_id=rep.evaluator.evaluator_id,
                    kind=DivergenceKind.CRITERIA_NOT_SATISFIED,
                    severity=DivergenceSeverity.CRITICAL,
                    field_name="criteria_satisfied",
                    expected_value="true",
                    observed_value="false",
                    detail="Replicador externo declarou critérios pré-registrados não satisfeitos.",
                )
            )

        for metric_name in criteria.required_metrics:
            if metric_name not in bundle.summary_metrics:
                continue
            expected_val = float(bundle.summary_metrics[metric_name])
            if metric_name not in rep.replicated_metrics:
                rep_has_blocking_divergence = True
                divergences.append(
                    DivergenceEntry(
                        replication_id=rep.replication_id,
                        evaluator_id=rep.evaluator.evaluator_id,
                        kind=DivergenceKind.MISSING_METRIC,
                        severity=DivergenceSeverity.MAJOR,
                        field_name=metric_name,
                        expected_value=f"{expected_val:.6f}",
                        observed_value="<ausente>",
                        detail=f"Métrica obrigatória '{metric_name}' ausente na replicação cega.",
                    )
                )
                continue
            observed_val = float(rep.replicated_metrics[metric_name])
            delta = abs(observed_val - expected_val)
            if delta > criteria.max_metric_divergence:
                rep_has_blocking_divergence = True
                severity = (
                    DivergenceSeverity.CRITICAL
                    if delta > max(criteria.max_metric_divergence * 3.0, 0.1)
                    else DivergenceSeverity.MAJOR
                )
                divergences.append(
                    DivergenceEntry(
                        replication_id=rep.replication_id,
                        evaluator_id=rep.evaluator.evaluator_id,
                        kind=DivergenceKind.METRIC_DIVERGENCE,
                        severity=severity,
                        field_name=metric_name,
                        expected_value=f"{expected_val:.6f}",
                        observed_value=f"{observed_val:.6f}",
                        detail=(
                            f"Divergência em '{metric_name}': |{observed_val:.6f} - {expected_val:.6f}| "
                            f"= {delta:.6f} > tolerância {criteria.max_metric_divergence:.6f}."
                        ),
                    )
                )

        if not rep_has_blocking_divergence:
            convergent_count += 1

    critical_count = sum(1 for d in divergences if d.severity == DivergenceSeverity.CRITICAL)
    major_count = sum(1 for d in divergences if d.severity == DivergenceSeverity.MAJOR)
    minor_count = sum(1 for d in divergences if d.severity == DivergenceSeverity.MINOR)
    convergent = (
        len(replications) >= criteria.min_blind_replications
        and critical_count == 0
        and major_count == 0
    )

    report_payload = {
        "bundle_digest": bundle.bundle_digest,
        "convergent": convergent,
        "convergent_replications": convergent_count,
        "critical_count": critical_count,
        "divergences": [
            {
                "detail": d.detail,
                "evaluator_id": d.evaluator_id,
                "expected_value": d.expected_value,
                "field_name": d.field_name,
                "kind": d.kind.value,
                "observed_value": d.observed_value,
                "replication_id": d.replication_id,
                "severity": d.severity.value,
            }
            for d in divergences
        ],
        "major_count": major_count,
        "minor_count": minor_count,
        "replications_evaluated": len(replications),
    }
    return DivergenceReport(
        bundle_digest=bundle.bundle_digest,
        replications_evaluated=len(replications),
        convergent_replications=convergent_count,
        divergences=tuple(divergences),
        critical_count=critical_count,
        major_count=major_count,
        minor_count=minor_count,
        convergent=convergent,
        report_digest=_sha256_domain(DIVERGENCE_REPORT_HASH_DOMAIN, report_payload),
    )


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
        self._gate_id = _require_non_empty_str(gate_id, "gate_id")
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

    def _build_decision(
        self,
        *,
        bundle_digest: str,
        status: AssuranceGateStatus,
        protocol_assurance_passed: bool,
        verified_external_evaluators: Sequence[str],
        verified_blind_replications: Sequence[str],
        divergence_report: DivergenceReport | None,
        reasons: Sequence[str],
        evaluated_at: int,
        metadata: Mapping[str, Any] | None = None,
    ) -> ValidationGateDecision:
        dedup_reasons = tuple(dict.fromkeys(reasons))
        eval_tuple = tuple(verified_external_evaluators)
        rep_tuple = tuple(verified_blind_replications)
        meta_dict = dict(metadata or {})
        payload = {
            "assurance_version": INDEPENDENT_ASSURANCE_VERSION,
            "bundle_digest": bundle_digest,
            "divergence_report_digest": (
                divergence_report.report_digest if divergence_report is not None else None
            ),
            "evaluated_at": evaluated_at,
            "gate_id": self._gate_id,
            "global_agi_status": ProtocolVerdictStatus.NOT_DEMONSTRATED.value,
            "global_agi_validated": False,
            "protocol_assurance_passed": protocol_assurance_passed,
            "reasons": list(dedup_reasons),
            "status": status.value,
            "verified_blind_replications": list(rep_tuple),
            "verified_external_evaluators": list(eval_tuple),
        }
        return ValidationGateDecision(
            assurance_version=INDEPENDENT_ASSURANCE_VERSION,
            gate_id=self._gate_id,
            bundle_digest=bundle_digest,
            status=status,
            protocol_assurance_passed=protocol_assurance_passed,
            global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
            global_agi_validated=False,
            verified_external_evaluators=eval_tuple,
            verified_blind_replications=rep_tuple,
            divergence_report=divergence_report,
            reasons=dedup_reasons,
            evaluated_at=evaluated_at,
            decision_digest=_sha256_domain(VALIDATION_GATE_DECISION_DOMAIN, payload),
            metadata=meta_dict,
        )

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
        effective_now = int(time.time()) if now is None else now

        # 1. Ausência do bundle ou submissão de forecast como evidência
        if bundle is None:
            return self._build_decision(
                bundle_digest="0" * 64,
                status=AssuranceGateStatus.NOT_DEMONSTRATED,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=("missing_assurance_evidence_bundle",),
                evaluated_at=effective_now,
            )

        if _is_forecast_artifact(bundle) or any(
            _is_forecast_artifact(item) for item in extra_evidence
        ):
            digest = getattr(bundle, "bundle_digest", "0" * 64)
            return self._build_decision(
                bundle_digest=digest if isinstance(digest, str) else "0" * 64,
                status=AssuranceGateStatus.FAILED,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=("forecast_used_as_evidence",),
                evaluated_at=effective_now,
            )

        # 2. Verificação de integridade e invalidação transitiva (F0-I06)
        bundle_ok, bundle_reasons = verify_assurance_evidence_bundle(
            bundle,
            current_manifest=current_manifest,
            expected_dependency_root_digest=expected_dependency_root_digest,
            expected_artifact_digest=expected_artifact_digest,
            now=effective_now,
        )
        if not bundle_ok:
            return self._build_decision(
                bundle_digest=bundle.bundle_digest,
                status=AssuranceGateStatus.FAILED,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=bundle_reasons,
                evaluated_at=effective_now,
            )

        # 3. Verificação das atestações de avaliadores externos (Ed25519 + separação TCB)
        failure_reasons: list[str] = []
        inconclusive_reasons: list[str] = []
        not_demonstrated_reasons: list[str] = []

        verified_evaluators: list[str] = []
        seen_eval_actors: set[str] = set()
        seen_eval_creds: set[str] = set()
        seen_eval_procs: set[str] = set()
        seen_eval_keys: set[str] = set()

        for att in external_attestations:
            try:
                verify_external_evaluator_attestation(
                    att,
                    bundle=bundle,
                    external_key_registry=self._external_key_registry,
                    internal_key_registry=self._internal_key_registry,
                    now=effective_now,
                )
            except IndependentAssuranceError as exc:
                failure_reasons.append(f"external_attestation_rejected:{exc.reason}")
                continue

            actor_key = _normalize_id(att.evaluator.evaluator_id)
            cred_key = _normalize_id(att.evaluator.credential_id)
            proc_key = _normalize_id(att.evaluator.process_id)
            pub_key = _normalize_id(att.evaluator.pubkey_hex)
            if (
                actor_key in seen_eval_actors
                or cred_key in seen_eval_creds
                or proc_key in seen_eval_procs
                or pub_key in seen_eval_keys
            ):
                failure_reasons.append("duplicate_external_evaluator_identity")
                continue

            seen_eval_actors.add(actor_key)
            seen_eval_creds.add(cred_key)
            seen_eval_procs.add(proc_key)
            seen_eval_keys.add(pub_key)
            verified_evaluators.append(att.evaluator.evaluator_id)

            if att.verdict == AssuranceGateStatus.FAILED or not att.criteria_satisfied:
                failure_reasons.append(f"external_evaluator_failed:{att.evaluator.evaluator_id}")
            elif att.verdict == AssuranceGateStatus.INCONCLUSIVE:
                inconclusive_reasons.append(
                    f"external_evaluator_inconclusive:{att.evaluator.evaluator_id}"
                )
            elif att.verdict == AssuranceGateStatus.NOT_DEMONSTRATED:
                not_demonstrated_reasons.append(
                    f"external_evaluator_not_demonstrated:{att.evaluator.evaluator_id}"
                )

        # 4. Verificação das replicações cegas externas e relatório de divergências
        valid_replications: list[BlindReplicationAttestation] = []
        seen_rep_actors: set[str] = set()
        for rep in blind_replications:
            try:
                verify_blind_replication_attestation(
                    rep,
                    bundle=bundle,
                    external_key_registry=self._external_key_registry,
                    internal_key_registry=self._internal_key_registry,
                    now=effective_now,
                )
            except IndependentAssuranceError as exc:
                failure_reasons.append(f"blind_replication_rejected:{exc.reason}")
                continue

            rep_actor_key = _normalize_id(rep.evaluator.evaluator_id)
            if rep_actor_key in seen_rep_actors:
                failure_reasons.append("duplicate_blind_replicator_identity")
                continue
            seen_rep_actors.add(rep_actor_key)
            valid_replications.append(rep)

        divergence_report = (
            compare_bundle_against_replications(
                bundle,
                valid_replications,
                criteria=self._criteria,
            )
            if valid_replications
            else None
        )
        verified_rep_ids = tuple(rep.replication_id for rep in valid_replications)

        if divergence_report is not None:
            if divergence_report.critical_count > 0:
                failure_reasons.append("blind_replication_critical_divergence")
            elif divergence_report.major_count > 0:
                inconclusive_reasons.append("blind_replication_major_divergence")

        # 5. Decisão fail-closed por prioridade (FAILED -> INCONCLUSIVE -> NOT_DEMONSTRATED -> VERIFIED)
        if failure_reasons:
            return self._build_decision(
                bundle_digest=bundle.bundle_digest,
                status=AssuranceGateStatus.FAILED,
                protocol_assurance_passed=False,
                verified_external_evaluators=verified_evaluators,
                verified_blind_replications=verified_rep_ids,
                divergence_report=divergence_report,
                reasons=failure_reasons,
                evaluated_at=effective_now,
            )

        if inconclusive_reasons:
            return self._build_decision(
                bundle_digest=bundle.bundle_digest,
                status=AssuranceGateStatus.INCONCLUSIVE,
                protocol_assurance_passed=False,
                verified_external_evaluators=verified_evaluators,
                verified_blind_replications=verified_rep_ids,
                divergence_report=divergence_report,
                reasons=inconclusive_reasons,
                evaluated_at=effective_now,
            )

        if len(verified_evaluators) < self._criteria.min_independent_evaluators:
            not_demonstrated_reasons.append("insufficient_independent_external_evaluators")
        if len(valid_replications) < self._criteria.min_blind_replications:
            not_demonstrated_reasons.append("insufficient_blind_replications")
        if divergence_report is None or not divergence_report.convergent:
            not_demonstrated_reasons.append("missing_convergent_blind_replication")

        if not_demonstrated_reasons:
            return self._build_decision(
                bundle_digest=bundle.bundle_digest,
                status=AssuranceGateStatus.NOT_DEMONSTRATED,
                protocol_assurance_passed=False,
                verified_external_evaluators=verified_evaluators,
                verified_blind_replications=verified_rep_ids,
                divergence_report=divergence_report,
                reasons=not_demonstrated_reasons,
                evaluated_at=effective_now,
            )

        if requested_global_agi_claim and (
            not self._criteria.allow_global_agi_declaration
            or self._criteria.require_real_external_agi_demonstration
        ):
            return self._build_decision(
                bundle_digest=bundle.bundle_digest,
                status=AssuranceGateStatus.NOT_DEMONSTRATED,
                protocol_assurance_passed=False,
                verified_external_evaluators=verified_evaluators,
                verified_blind_replications=verified_rep_ids,
                divergence_report=divergence_report,
                reasons=("external_real_agi_demonstration_not_satisfied",),
                evaluated_at=effective_now,
                metadata={"requested_global_agi_claim": True},
            )

        return self._build_decision(
            bundle_digest=bundle.bundle_digest,
            status=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            protocol_assurance_passed=True,
            verified_external_evaluators=verified_evaluators,
            verified_blind_replications=verified_rep_ids,
            divergence_report=divergence_report,
            reasons=(
                "independent_assurance_verified_in_protocol_scope_global_agi_not_demonstrated",
            ),
            evaluated_at=effective_now,
            metadata={"declared_scope": self._criteria.declared_scope},
        )
