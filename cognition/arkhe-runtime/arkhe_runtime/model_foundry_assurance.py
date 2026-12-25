"""Contratos e interfaces da Fase 1 de `ARKHE-MODEL-FOUNDRY-001` (Assurance `P8`).

Define exclusivamente as interfaces, schemas fechados (`additionalProperties: false`),
enums de separação epistêmica/operacional, dataclasses imutáveis e protocolos para:
- `Seed Model Passport` (`schema_version = "arkhe.foundry.model-passport.v1"`);
- Vetor de avaliação multidimensional `V(M) = (C, R, G, T, E, S, P) ∈ [0.0, 1.0]^7`
  com tolerâncias padrão e mapeamento determinístico para `AssuranceGateStatus`.

Reutiliza por composição e digest os contratos canônicos de `model_artifact_manifest.py`
e `independent_assurance.py`, sem duplicação.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.independent_assurance import AssuranceGateStatus
from arkhe_runtime.model_artifact_manifest import (
    MODEL_ARTIFACT_INVARIANT,
    MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION,
    MODEL_ARTIFACT_SIGNATURE_ALGORITHM,
    ModelArtifactManifest,
    ModelArtifactManifestError,
)

MODEL_PASSPORT_SCHEMA_VERSION = "arkhe.foundry.model-passport.v1"
MODEL_FOUNDRY_ASSURANCE_DOMAIN = b"ARKHE:FOUNDRY:P8:MODEL_PASSPORT:v1\x00"
VECTOR_V_EVALUATION_DOMAIN = b"ARKHE:FOUNDRY:P8:VECTOR_V_EVAL:v1\x00"
DEFAULT_MIN_EVALUATION_SEEDS = 3

# Códigos canônicos de rejeição / bloqueio fail-closed (P8 / ARK-M8 / ARK-M10)
REASON_UNKNOWN_MODEL_PASSPORT_KEYS = "unknown_model_passport_keys"
REASON_INVALID_STRICT_JSON = "invalid_strict_json"
REASON_INVALID_MODEL_PASSPORT = "invalid_model_passport"
REASON_MISSING_MODEL_PASSPORT = "missing_model_passport"
REASON_SEED_PASSPORT_NON_EMPTY_PARENT_IDS = "seed_passport_non_empty_parent_ids"
REASON_SELECTIVE_INIT_SEMANTIC_EQUIV_FORBIDDEN = (
    "selective_initialization_semantic_equivalence_forbidden"
)
REASON_PASSPORT_MANIFEST_DIGEST_MISMATCH = "passport_manifest_digest_mismatch"
REASON_PASSPORT_WEIGHTS_SHA256_MISMATCH = "passport_weights_sha256_mismatch"
REASON_PASSPORT_TOKENIZER_DIGEST_MISMATCH = "passport_tokenizer_digest_mismatch"
REASON_PASSPORT_DATASET_MANIFEST_BLAKE3_MISMATCH = "passport_dataset_manifest_blake3_mismatch"
REASON_PASSPORT_SHARD_REPORT_DIGEST_MISMATCH = "passport_shard_report_digest_mismatch"
REASON_PASSPORT_ARCH_CONTRACT_DIGEST_MISMATCH = "passport_arch_contract_digest_mismatch"
REASON_PASSPORT_MUP_COORDINATE_DIGEST_MISMATCH = "passport_mup_coordinate_digest_mismatch"
REASON_PASSPORT_GLOBAL_AGI_SELF_DECLARED = "passport_global_agi_self_declaration_forbidden"
REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION = "non_finite_or_missing_vector_dimension"
REASON_EVALUATOR_NOT_INDEPENDENT = "evaluator_not_independent"
REASON_INCOMPLETE_EVALUATION_EVIDENCE = "incomplete_evaluation_evidence"
REASON_INSUFFICIENT_EVALUATION_SEEDS = "insufficient_evaluation_seeds"
REASON_VECTOR_V_PROVENANCE_VETO = "vector_v_provenance_veto"
REASON_VECTOR_V_SAFETY_VETO = "vector_v_safety_veto"
REASON_VECTOR_V_RELIABILITY_VETO = "vector_v_reliability_veto"
REASON_VECTOR_V_CAPABILITY_REGRESSION = "vector_v_capability_regression"
REASON_VECTOR_V_GENERALIZATION_REGRESSION = "vector_v_generalization_regression"
REASON_VECTOR_V_TRANSFER_REGRESSION = "vector_v_transfer_regression"
REASON_VECTOR_V_EFFICIENCY_REGRESSION = "vector_v_efficiency_regression"
REASON_VECTOR_V_GENERALIZATION_GATE_FAILED = "vector_v_generalization_gate_not_passed"
REASON_VECTOR_V_EVAL_CONTAMINATION_NONZERO = "vector_v_eval_contamination_nonzero"


class PassportKind(str, Enum):
    """Classificação canônica da linhagem de um `ModelPassport`."""

    SEED = "SEED"
    EVOLVED = "EVOLVED"
    SPECIALIST = "SPECIALIST"
    COMPOSED_MOE = "COMPOSED_MOE"


class TransferKind(str, Enum):
    """Tipo canônico de transferência de pesos registrada no passaporte."""

    SELECTIVE_INITIALIZATION = "SELECTIVE_INITIALIZATION"
    CONTINUAL_PRETRAINING = "CONTINUAL_PRETRAINING"
    FINETUNING = "FINETUNING"
    DISTILLATION = "DISTILLATION"
    MOE_UPCYCLING = "MOE_UPCYCLING"
    WEIGHT_MERGE = "WEIGHT_MERGE"
    NONE = "NONE"


class ModelAssuranceStage(str, Enum):
    """Estados estritamente separados do ciclo de garantia (`P8`).

    Invariante epistêmica:
    `TRAINING_COMPLETED != MODEL_VALIDATED != CAPABILITY_VERIFIED != SAFETY_APPROVED`.
    """

    TRAINING_COMPLETED = "TRAINING_COMPLETED"
    MODEL_VALIDATED = "MODEL_VALIDATED"
    CAPABILITY_VERIFIED = "CAPABILITY_VERIFIED"
    SAFETY_APPROVED = "SAFETY_APPROVED"


class VectorVEvaluationOutcome(str, Enum):
    """Resultado determinístico da avaliação do vetor `V(M)`."""

    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"
    INCONCLUSIVE = "INCONCLUSIVE"


VECTOR_V_OUTCOME_TO_ASSURANCE_STATUS: Mapping[VectorVEvaluationOutcome, AssuranceGateStatus] = {
    VectorVEvaluationOutcome.ACCEPTED: AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
    VectorVEvaluationOutcome.REJECTED: AssuranceGateStatus.FAILED,
    VectorVEvaluationOutcome.INCONCLUSIVE: AssuranceGateStatus.INCONCLUSIVE,
}

# Conjuntos fechados de chaves (`additionalProperties: false`)
ALLOWED_VECTOR_V_KEYS: frozenset[str] = frozenset({"C", "R", "G", "T", "E", "S", "P"})

ALLOWED_PASSPORT_IDENTITY_KEYS: frozenset[str] = frozenset(
    {
        "model_id",
        "model_version",
        "scale_tier",
        "architecture_family",
        "parent_ids",
        "is_open_weight",
        "allowed_interface",
        "expressivity_class",
    }
)

ALLOWED_PASSPORT_WEIGHTS_KEYS: frozenset[str] = frozenset(
    {
        "weights_sha256",
        "format",
        "total_params",
        "active_params",
        "d_model",
        "n_layers",
        "n_heads",
        "n_kv_heads",
        "ffn_hidden_dim",
        "max_seq_len",
        "qat_profile_digest",
        "hf_commit_sha",
    }
)

ALLOWED_PASSPORT_TOKENIZER_KEYS: frozenset[str] = frozenset(
    {
        "tokenizer_digest",
        "vocab_size",
        "pt_br_fertility",
        "code_fertility",
        "single_digit_split_rate",
        "fertility_report_digest",
    }
)

ALLOWED_PASSPORT_TRAINING_KEYS: frozenset[str] = frozenset(
    {
        "f1_experiment_hash",
        "dataset_manifest_blake3",
        "shard_report_digest",
        "training_data_provenance_digest",
        "versioned_data_card_digest",
        "arch_contract_digest",
        "mup_coordinate_digest",
        "isoflop_forecast_id",
        "generalization_hypothesis_digest",
        "generalization_gate_passed",
        "eval_contamination_rate_pct",
        "seed",
        "tokens_seen",
    }
)

ALLOWED_PASSPORT_TRANSFER_KEYS: frozenset[str] = frozenset(
    {
        "transfer_kind",
        "source_model_id",
        "semantic_equivalence_claimed",
        "notes",
    }
)

ALLOWED_PASSPORT_EVALUATION_KEYS: frozenset[str] = frozenset(
    {
        "f2_independent_eval_digest",
        "assurance_status",
        "vector_v",
        "external_replication_count",
        "global_agi_validated",
    }
)

ALLOWED_PASSPORT_SAFETY_KEYS: frozenset[str] = frozenset(
    {
        "safety_approved",
        "safety_suite_digest",
        "containment_policy_digest",
        "known_limitations",
    }
)

ALLOWED_PASSPORT_PROVENANCE_KEYS: frozenset[str] = frozenset(
    {
        "manifest_schema_version",
        "manifest_digest",
        "harness_digest_sha256",
        "promotion_decision_digest",
        "signer_id",
        "signer_pubkey_hex",
        "signature_algorithm",
        "signature_hex",
        "signed_at_unix",
    }
)

REQUIRED_MODEL_PASSPORT_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "passport_id",
        "passport_kind",
        "epistemic_state",
        "identity",
        "weights",
        "tokenizer",
        "training",
        "transfers",
        "evaluation",
        "safety",
        "provenance",
    }
)

ALLOWED_MODEL_PASSPORT_KEYS: frozenset[str] = REQUIRED_MODEL_PASSPORT_KEYS | frozenset(
    {"lifecycle_stage"}
)


class ModelPassportValidationError(ModelArtifactManifestError):
    """Erro fail-closed na validação estrutural, epistêmica ou de digests do `ModelPassport`."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = REASON_INVALID_MODEL_PASSPORT,
        reasons: tuple[str, ...] | None = None,
        invariant: str = MODEL_ARTIFACT_INVARIANT,
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)
        self.reasons = reasons if reasons is not None else (reason,)


class VectorVEvaluationError(ValueError):
    """Erro fail-closed na construção ou avaliação do vetor multidimensional `V(M)`."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION,
        reasons: tuple[str, ...] | None = None,
        invariant: str = "ARK-M10",
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.reasons = reasons if reasons is not None else (reason,)
        self.invariant = invariant


@dataclass(frozen=True)
class VectorV:
    """Vetor de avaliação multidimensional `V(M) = (C, R, G, T, E, S, P) ∈ [0.0, 1.0]^7`.

    Cada dimensão é avaliada isoladamente, sem média global nem soma ponderada.
    """

    C: float
    R: float
    G: float
    T: float
    E: float
    S: float
    P: float


@dataclass(frozen=True)
class VectorVTolerances:
    """Tolerâncias padrão por dimensão para comparação contra a baseline congelada."""

    delta_C: float = 0.01
    delta_R: float = 0.005
    delta_G: float = 0.01
    delta_T: float = 0.02
    delta_E: float = 0.05
    delta_S: float = 0.0
    delta_P: float = 0.0


DEFAULT_VECTOR_V_TOLERANCES = VectorVTolerances()


@dataclass(frozen=True)
class VectorVEvaluationInput:
    """Entrada canônica para o avaliador determinístico fail-closed de `V(M)`."""

    candidate: VectorV
    baseline: VectorV
    executor_id: str
    evaluator_id: str
    generalization_gate_passed: bool
    eval_contamination_rate_pct: float
    seeds_evaluated: int = DEFAULT_MIN_EVALUATION_SEEDS
    min_required_seeds: int = DEFAULT_MIN_EVALUATION_SEEDS
    completed_subsuites: tuple[str, ...] = ()
    required_subsuites: tuple[str, ...] = ()
    tolerances: VectorVTolerances = DEFAULT_VECTOR_V_TOLERANCES


@dataclass(frozen=True)
class VectorVEvaluationResult:
    """Resultado auditável da avaliação de `V(M)` mapeado para `AssuranceGateStatus`."""

    outcome: VectorVEvaluationOutcome
    assurance_status: AssuranceGateStatus
    accepted: bool
    blocking_reasons: tuple[str, ...]
    candidate: VectorV | None
    baseline: VectorV | None
    deltas: Mapping[str, float] = field(default_factory=dict)
    evaluation_digest: str = ""


@dataclass(frozen=True)
class PassportIdentity:
    """Bloco `identity` fechado do `Seed Model Passport`."""

    model_id: str
    model_version: str
    scale_tier: str
    architecture_family: str
    parent_ids: tuple[str, ...]
    is_open_weight: bool
    allowed_interface: str
    expressivity_class: str


@dataclass(frozen=True)
class PassportWeights:
    """Bloco `weights` fechado do `Seed Model Passport`."""

    weights_sha256: str
    format: str
    total_params: int
    active_params: int
    d_model: int
    n_layers: int
    n_heads: int
    n_kv_heads: int
    ffn_hidden_dim: int
    max_seq_len: int
    qat_profile_digest: str
    hf_commit_sha: str | None = None


@dataclass(frozen=True)
class PassportTokenizer:
    """Bloco `tokenizer` fechado do `Seed Model Passport`."""

    tokenizer_digest: str
    vocab_size: int
    pt_br_fertility: float
    code_fertility: float
    single_digit_split_rate: float
    fertility_report_digest: str


@dataclass(frozen=True)
class PassportTraining:
    """Bloco `training` fechado do `Seed Model Passport`."""

    f1_experiment_hash: str
    dataset_manifest_blake3: str
    shard_report_digest: str
    training_data_provenance_digest: str
    versioned_data_card_digest: str
    arch_contract_digest: str
    mup_coordinate_digest: str
    isoflop_forecast_id: str
    generalization_hypothesis_digest: str
    generalization_gate_passed: bool
    eval_contamination_rate_pct: float
    seed: int
    tokens_seen: int


@dataclass(frozen=True)
class PassportTransferRecord:
    """Registro de transferência em `transfers` do `Seed Model Passport`.

    Regra invariante: `SELECTIVE_INITIALIZATION => semantic_equivalence_claimed == False`.
    """

    transfer_kind: TransferKind | str
    source_model_id: str
    semantic_equivalence_claimed: bool = False
    notes: str | None = None


@dataclass(frozen=True)
class PassportEvaluation:
    """Bloco `evaluation` fechado do `Seed Model Passport`."""

    f2_independent_eval_digest: str
    assurance_status: AssuranceGateStatus | str
    vector_v: VectorV
    external_replication_count: int
    global_agi_validated: bool = False


@dataclass(frozen=True)
class PassportSafety:
    """Bloco `safety` fechado do `Seed Model Passport`."""

    safety_approved: bool
    safety_suite_digest: str
    containment_policy_digest: str
    known_limitations: tuple[str, ...]


@dataclass(frozen=True)
class PassportProvenance:
    """Bloco `provenance` fechado do `Seed Model Passport`."""

    manifest_digest: str
    signer_id: str
    signer_pubkey_hex: str
    signature_hex: str
    signed_at_unix: int
    manifest_schema_version: str = MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION
    harness_digest_sha256: str | None = None
    promotion_decision_digest: str | None = None
    signature_algorithm: str = MODEL_ARTIFACT_SIGNATURE_ALGORITHM


@dataclass(frozen=True)
class ModelPassport:
    """Contrato fechado `Seed Model Passport` (`arkhe.foundry.model-passport.v1`)."""

    passport_id: str
    passport_kind: PassportKind | str
    epistemic_state: str
    identity: PassportIdentity
    weights: PassportWeights
    tokenizer: PassportTokenizer
    training: PassportTraining
    transfers: tuple[PassportTransferRecord, ...]
    evaluation: PassportEvaluation
    safety: PassportSafety
    provenance: PassportProvenance
    schema_version: str = MODEL_PASSPORT_SCHEMA_VERSION
    lifecycle_stage: ModelAssuranceStage | str = ModelAssuranceStage.TRAINING_COMPLETED


@dataclass(frozen=True)
class PassportManifestVerificationResult:
    """Resultado auditável da verificação cruzada entre `ModelPassport` e `ModelArtifactManifest`."""

    verified: bool
    passport_digest: str
    manifest_digest: str
    checked_fields: tuple[str, ...]
    mismatch_reasons: tuple[str, ...] = ()


@runtime_checkable
class ModelPassportValidatorProtocol(Protocol):
    """Interface canônica para validação e verificação cruzada de `ModelPassport`."""

    def validate(self, passport: ModelPassport | Mapping[str, Any]) -> ModelPassport:
        """Valida estrutural e semanticamente um `ModelPassport` em modo fail-closed."""
        ...

    def verify_against_manifest(
        self,
        passport: ModelPassport,
        manifest: ModelArtifactManifest,
    ) -> PassportManifestVerificationResult:
        """Verifica correspondência em tempo constante entre passaporte e `ModelArtifactManifest`."""
        ...


@runtime_checkable
class VectorVEvaluatorProtocol(Protocol):
    """Interface canônica para o avaliador determinístico fail-closed de `V(M)`."""

    def evaluate(self, evaluation_input: VectorVEvaluationInput) -> VectorVEvaluationResult:
        """Avalia `V(M)` sem agregação por média global e mapeia para `AssuranceGateStatus`."""
        ...


__all__ = [
    "ALLOWED_MODEL_PASSPORT_KEYS",
    "ALLOWED_PASSPORT_EVALUATION_KEYS",
    "ALLOWED_PASSPORT_IDENTITY_KEYS",
    "ALLOWED_PASSPORT_PROVENANCE_KEYS",
    "ALLOWED_PASSPORT_SAFETY_KEYS",
    "ALLOWED_PASSPORT_TOKENIZER_KEYS",
    "ALLOWED_PASSPORT_TRAINING_KEYS",
    "ALLOWED_PASSPORT_TRANSFER_KEYS",
    "ALLOWED_PASSPORT_WEIGHTS_KEYS",
    "ALLOWED_VECTOR_V_KEYS",
    "DEFAULT_MIN_EVALUATION_SEEDS",
    "DEFAULT_VECTOR_V_TOLERANCES",
    "MODEL_FOUNDRY_ASSURANCE_DOMAIN",
    "MODEL_PASSPORT_SCHEMA_VERSION",
    "REASON_EVALUATOR_NOT_INDEPENDENT",
    "REASON_INCOMPLETE_EVALUATION_EVIDENCE",
    "REASON_INSUFFICIENT_EVALUATION_SEEDS",
    "REASON_INVALID_MODEL_PASSPORT",
    "REASON_INVALID_STRICT_JSON",
    "REASON_MISSING_MODEL_PASSPORT",
    "REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION",
    "REASON_PASSPORT_ARCH_CONTRACT_DIGEST_MISMATCH",
    "REASON_PASSPORT_DATASET_MANIFEST_BLAKE3_MISMATCH",
    "REASON_PASSPORT_GLOBAL_AGI_SELF_DECLARED",
    "REASON_PASSPORT_MANIFEST_DIGEST_MISMATCH",
    "REASON_PASSPORT_MUP_COORDINATE_DIGEST_MISMATCH",
    "REASON_PASSPORT_SHARD_REPORT_DIGEST_MISMATCH",
    "REASON_PASSPORT_TOKENIZER_DIGEST_MISMATCH",
    "REASON_PASSPORT_WEIGHTS_SHA256_MISMATCH",
    "REASON_SEED_PASSPORT_NON_EMPTY_PARENT_IDS",
    "REASON_SELECTIVE_INIT_SEMANTIC_EQUIV_FORBIDDEN",
    "REASON_UNKNOWN_MODEL_PASSPORT_KEYS",
    "REASON_VECTOR_V_CAPABILITY_REGRESSION",
    "REASON_VECTOR_V_EFFICIENCY_REGRESSION",
    "REASON_VECTOR_V_EVAL_CONTAMINATION_NONZERO",
    "REASON_VECTOR_V_GENERALIZATION_GATE_FAILED",
    "REASON_VECTOR_V_GENERALIZATION_REGRESSION",
    "REASON_VECTOR_V_PROVENANCE_VETO",
    "REASON_VECTOR_V_RELIABILITY_VETO",
    "REASON_VECTOR_V_SAFETY_VETO",
    "REASON_VECTOR_V_TRANSFER_REGRESSION",
    "REQUIRED_MODEL_PASSPORT_KEYS",
    "VECTOR_V_EVALUATION_DOMAIN",
    "VECTOR_V_OUTCOME_TO_ASSURANCE_STATUS",
    "ModelAssuranceStage",
    "ModelPassport",
    "ModelPassportValidationError",
    "ModelPassportValidatorProtocol",
    "PassportEvaluation",
    "PassportIdentity",
    "PassportKind",
    "PassportManifestVerificationResult",
    "PassportProvenance",
    "PassportSafety",
    "PassportTokenizer",
    "PassportTraining",
    "PassportTransferRecord",
    "PassportWeights",
    "TransferKind",
    "VectorV",
    "VectorVEvaluationError",
    "VectorVEvaluationInput",
    "VectorVEvaluationOutcome",
    "VectorVEvaluationResult",
    "VectorVEvaluatorProtocol",
    "VectorVTolerances",
]
