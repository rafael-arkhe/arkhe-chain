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

import decimal
import hashlib
import hmac
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.arch_expressivity_contract import (
    REASON_ARCH_G1_OUT_OF_CLASS_REJECTED,
    ArchExpressivityContractError,
    ArchExpressivityDeclaration,
    ExpressivityClass,
    parse_expressivity_class,
    validate_arch_expressivity_declaration,
)
from arkhe_runtime.experiment_contract import jcs_canonical_bytes
from arkhe_runtime.f01_jcs_core import (
    F01JcsCanonicalizationError,
    is_strict_hex,
    strict_json_loads,
)
from arkhe_runtime.independent_assurance import AssuranceGateStatus
from arkhe_runtime.model_artifact_manifest import (
    ALLOWED_AGENCY_THRESHOLDS,
    ALLOWED_PRETRAINING_SCALE_TIERS,
    FORBIDDEN_PLACEHOLDER_TOKENS,
    MODEL_ARTIFACT_INVARIANT,
    MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION,
    MODEL_ARTIFACT_SIGNATURE_ALGORITHM,
    AgencyThreshold,
    ModelArtifactManifest,
    ModelArtifactManifestError,
    is_mutable_model_alias,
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
        "uses_external_tools",
        "uses_external_memory",
        "uses_explicit_state_scratchpad",
        "external_capabilities",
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
        invariant: str | None = MODEL_ARTIFACT_INVARIANT,
    ) -> None:
        resolved_invariant = (
            invariant.strip()
            if isinstance(invariant, str) and invariant.strip()
            else MODEL_ARTIFACT_INVARIANT
        )
        super().__init__(message, reason=reason, invariant=resolved_invariant)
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
    uses_external_tools: bool = False
    uses_external_memory: bool = False
    uses_explicit_state_scratchpad: bool = False
    external_capabilities: tuple[str, ...] = ()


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


def _sha256_domain(domain: bytes, payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(domain + jcs_canonical_bytes(payload)).hexdigest()


def _check_closed_keys(
    data: Mapping[str, Any],
    *,
    allowed_keys: frozenset[str],
    section_name: str,
) -> None:
    if not isinstance(data, Mapping):
        raise ModelPassportValidationError(
            f"Seção '{section_name}' do ModelPassport deve ser um objeto JSON.",
            reason=REASON_INVALID_MODEL_PASSPORT,
        )
    unknown = sorted(str(key) for key in data.keys() if key not in allowed_keys)
    if unknown:
        raise ModelPassportValidationError(
            f"Chaves desconhecidas proibidas em '{section_name}' (additionalProperties: false): "
            f"{unknown!r}.",
            reason=REASON_UNKNOWN_MODEL_PASSPORT_KEYS,
        )


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ModelPassportValidationError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
        )
    return value.strip()


def _require_non_placeholder_str(value: Any, field_name: str) -> str:
    cleaned = _require_non_empty_str(value, field_name)
    if cleaned.lower() in FORBIDDEN_PLACEHOLDER_TOKENS:
        raise ModelPassportValidationError(
            f"Campo '{field_name}' contém placeholder proibido: {cleaned!r}.",
            reason="forbidden_placeholder_value",
        )
    return cleaned


def _require_exact_non_mutable_id(value: Any, field_name: str) -> str:
    cleaned = _require_non_empty_str(value, field_name)
    if is_mutable_model_alias(cleaned):
        raise ModelPassportValidationError(
            f"Alias mutável proibido em '{field_name}': {value!r}.",
            reason="mutable_alias_forbidden",
        )
    return cleaned


def _require_non_zero_hex(value: Any, field_name: str, *, length: int = 64) -> str:
    if not isinstance(value, str):
        raise ModelPassportValidationError(
            f"Campo '{field_name}' deve ser string hexadecimal de {length} caracteres.",
            reason=f"invalid_{field_name}",
        )
    cleaned = value.lower()
    if not is_strict_hex(
        cleaned,
        length=length,
        lowercase_only=True,
        allow_0x_prefix=True,
    ):
        raise ModelPassportValidationError(
            f"Campo '{field_name}' deve ser hexadecimal estrito de {length} caracteres.",
            reason=f"invalid_{field_name}",
        )
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if cleaned == "0" * length:
        raise ModelPassportValidationError(
            f"Campo '{field_name}' deve ser hexadecimal não nulo de {length} caracteres.",
            reason=f"invalid_{field_name}",
        )
    return cleaned


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ModelPassportValidationError(
            f"Campo '{field_name}' deve ser booleano estrito; recebido {type(value).__name__}.",
            reason=f"invalid_{field_name}",
        )
    return value


def _require_strict_int(
    value: Any,
    field_name: str,
    *,
    min_value: int = 0,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < min_value:
        raise ModelPassportValidationError(
            f"Campo inteiro '{field_name}' deve ser >= {min_value}; recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return int(value)


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ModelPassportValidationError(
            f"Campo numérico '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise ModelPassportValidationError(
            f"Campo numérico '{field_name}' deve ser finito (NaN/Inf proibido): {value!r}.",
            reason=REASON_INVALID_STRICT_JSON,
            invariant="ARK-M10",
        )
    if strictly_positive and fval <= 0.0:
        raise ModelPassportValidationError(
            f"Campo numérico '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    if min_value is not None and fval < min_value:
        raise ModelPassportValidationError(
            f"Campo numérico '{field_name}' abaixo do mínimo {min_value}: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    if max_value is not None and fval > max_value:
        raise ModelPassportValidationError(
            f"Campo numérico '{field_name}' acima do máximo {max_value}: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return fval


def _parse_enum_member(value: Any, enum_cls: type[Enum], field_name: str) -> Any:
    if isinstance(value, enum_cls):
        return value
    if isinstance(value, str):
        cleaned = value.strip()
        for member in enum_cls:
            if member.value == cleaned or member.value.upper() == cleaned.upper():
                return member
    allowed = [member.value for member in enum_cls]
    raise ModelPassportValidationError(
        f"Valor inválido em '{field_name}': {value!r}; esperados {allowed}.",
        reason=f"invalid_{field_name}",
    )


def _is_valid_unit_dimension(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    fval = float(value)
    return math.isfinite(fval) and 0.0 <= fval <= 1.0


def _validate_vector_v_strict(vector: Any, *, field_name: str = "vector_v") -> VectorV:
    if isinstance(vector, Mapping):
        _check_closed_keys(vector, allowed_keys=ALLOWED_VECTOR_V_KEYS, section_name=field_name)
        missing = sorted(key for key in ALLOWED_VECTOR_V_KEYS if key not in vector)
        if missing:
            raise ModelPassportValidationError(
                f"Dimensões ausentes em '{field_name}': {missing!r}.",
                reason=REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION,
                invariant="ARK-M10",
            )
        vector = VectorV(
            C=vector["C"],
            R=vector["R"],
            G=vector["G"],
            T=vector["T"],
            E=vector["E"],
            S=vector["S"],
            P=vector["P"],
        )
    if not isinstance(vector, VectorV):
        raise ModelPassportValidationError(
            f"Campo '{field_name}' deve ser instância válida de VectorV.",
            reason=REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION,
            invariant="ARK-M10",
        )
    dims = (
        ("C", vector.C),
        ("R", vector.R),
        ("G", vector.G),
        ("T", vector.T),
        ("E", vector.E),
        ("S", vector.S),
        ("P", vector.P),
    )
    for dim_name, val in dims:
        if not _is_valid_unit_dimension(val):
            raise ModelPassportValidationError(
                f"ARK-M10: dimensão '{field_name}.{dim_name}' deve ser finita em [0.0, 1.0]; "
                f"recebido {val!r}.",
                reason=REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION,
                invariant="ARK-M10",
            )
    return VectorV(
        C=float(vector.C),
        R=float(vector.R),
        G=float(vector.G),
        T=float(vector.T),
        E=float(vector.E),
        S=float(vector.S),
        P=float(vector.P),
    )


def parse_model_passport_dict(data: Mapping[str, Any]) -> ModelPassport:
    """Desserializa e valida um `ModelPassport` a partir de mapeamento JSON fechado (`additionalProperties: false`)."""
    _check_closed_keys(data, allowed_keys=ALLOWED_MODEL_PASSPORT_KEYS, section_name="ModelPassport")
    missing_top = sorted(key for key in REQUIRED_MODEL_PASSPORT_KEYS if key not in data)
    if missing_top:
        raise ModelPassportValidationError(
            f"Campos obrigatórios ausentes em ModelPassport: {missing_top!r}.",
            reason=REASON_INVALID_MODEL_PASSPORT,
        )

    raw_identity = data["identity"]
    _check_closed_keys(
        raw_identity, allowed_keys=ALLOWED_PASSPORT_IDENTITY_KEYS, section_name="identity"
    )
    raw_parents = raw_identity.get("parent_ids", ())
    if isinstance(raw_parents, (str, bytes)) or not isinstance(raw_parents, Sequence):
        raise ModelPassportValidationError(
            "identity.parent_ids deve ser lista/tupla de strings.",
            reason="invalid_parent_ids",
        )
    raw_ext_caps = raw_identity.get("external_capabilities", ())
    if isinstance(raw_ext_caps, (str, bytes)) or not isinstance(raw_ext_caps, Sequence):
        raise ModelPassportValidationError(
            "identity.external_capabilities deve ser lista/tupla de strings.",
            reason="invalid_external_capabilities",
        )
    identity = PassportIdentity(
        model_id=raw_identity.get("model_id", ""),
        model_version=raw_identity.get("model_version", ""),
        scale_tier=raw_identity.get("scale_tier", ""),
        architecture_family=raw_identity.get("architecture_family", ""),
        parent_ids=tuple(raw_parents),
        is_open_weight=raw_identity.get("is_open_weight", False),
        allowed_interface=raw_identity.get("allowed_interface", ""),
        expressivity_class=raw_identity.get("expressivity_class", ""),
        uses_external_tools=raw_identity.get("uses_external_tools", False),
        uses_external_memory=raw_identity.get("uses_external_memory", False),
        uses_explicit_state_scratchpad=raw_identity.get("uses_explicit_state_scratchpad", False),
        external_capabilities=tuple(raw_ext_caps),
    )

    raw_weights = data["weights"]
    _check_closed_keys(
        raw_weights, allowed_keys=ALLOWED_PASSPORT_WEIGHTS_KEYS, section_name="weights"
    )
    weights = PassportWeights(
        weights_sha256=raw_weights.get("weights_sha256", ""),
        format=raw_weights.get("format", ""),
        total_params=raw_weights.get("total_params", 0),
        active_params=raw_weights.get("active_params", 0),
        d_model=raw_weights.get("d_model", 0),
        n_layers=raw_weights.get("n_layers", 0),
        n_heads=raw_weights.get("n_heads", 0),
        n_kv_heads=raw_weights.get("n_kv_heads", 0),
        ffn_hidden_dim=raw_weights.get("ffn_hidden_dim", 0),
        max_seq_len=raw_weights.get("max_seq_len", 0),
        qat_profile_digest=raw_weights.get("qat_profile_digest", ""),
        hf_commit_sha=raw_weights.get("hf_commit_sha"),
    )

    raw_tokenizer = data["tokenizer"]
    _check_closed_keys(
        raw_tokenizer, allowed_keys=ALLOWED_PASSPORT_TOKENIZER_KEYS, section_name="tokenizer"
    )
    tokenizer = PassportTokenizer(
        tokenizer_digest=raw_tokenizer.get("tokenizer_digest", ""),
        vocab_size=raw_tokenizer.get("vocab_size", 0),
        pt_br_fertility=raw_tokenizer.get("pt_br_fertility", 0.0),
        code_fertility=raw_tokenizer.get("code_fertility", 0.0),
        single_digit_split_rate=raw_tokenizer.get("single_digit_split_rate", -1.0),
        fertility_report_digest=raw_tokenizer.get("fertility_report_digest", ""),
    )

    raw_training = data["training"]
    _check_closed_keys(
        raw_training, allowed_keys=ALLOWED_PASSPORT_TRAINING_KEYS, section_name="training"
    )
    training = PassportTraining(
        f1_experiment_hash=raw_training.get("f1_experiment_hash", ""),
        dataset_manifest_blake3=raw_training.get("dataset_manifest_blake3", ""),
        shard_report_digest=raw_training.get("shard_report_digest", ""),
        training_data_provenance_digest=raw_training.get("training_data_provenance_digest", ""),
        versioned_data_card_digest=raw_training.get("versioned_data_card_digest", ""),
        arch_contract_digest=raw_training.get("arch_contract_digest", ""),
        mup_coordinate_digest=raw_training.get("mup_coordinate_digest", ""),
        isoflop_forecast_id=raw_training.get("isoflop_forecast_id", ""),
        generalization_hypothesis_digest=raw_training.get("generalization_hypothesis_digest", ""),
        generalization_gate_passed=raw_training.get("generalization_gate_passed", False),
        eval_contamination_rate_pct=raw_training.get("eval_contamination_rate_pct", -1.0),
        seed=raw_training.get("seed", -1),
        tokens_seen=raw_training.get("tokens_seen", 0),
    )

    raw_transfers = data["transfers"]
    if isinstance(raw_transfers, (str, bytes)) or not isinstance(raw_transfers, Sequence):
        raise ModelPassportValidationError(
            "Campo 'transfers' deve ser lista/tupla de registros de transferência.",
            reason="invalid_transfers",
        )
    transfers_list: list[PassportTransferRecord] = []
    for idx, item in enumerate(raw_transfers):
        _check_closed_keys(
            item,
            allowed_keys=ALLOWED_PASSPORT_TRANSFER_KEYS,
            section_name=f"transfers[{idx}]",
        )
        transfers_list.append(
            PassportTransferRecord(
                transfer_kind=item.get("transfer_kind", ""),
                source_model_id=item.get("source_model_id", ""),
                semantic_equivalence_claimed=item.get("semantic_equivalence_claimed", False),
                notes=item.get("notes"),
            )
        )

    raw_evaluation = data["evaluation"]
    _check_closed_keys(
        raw_evaluation, allowed_keys=ALLOWED_PASSPORT_EVALUATION_KEYS, section_name="evaluation"
    )
    vector_v = _validate_vector_v_strict(raw_evaluation.get("vector_v"), field_name="vector_v")
    evaluation = PassportEvaluation(
        f2_independent_eval_digest=raw_evaluation.get("f2_independent_eval_digest", ""),
        assurance_status=raw_evaluation.get("assurance_status", ""),
        vector_v=vector_v,
        external_replication_count=raw_evaluation.get("external_replication_count", -1),
        global_agi_validated=raw_evaluation.get("global_agi_validated", False),
    )

    raw_safety = data["safety"]
    _check_closed_keys(raw_safety, allowed_keys=ALLOWED_PASSPORT_SAFETY_KEYS, section_name="safety")
    raw_limitations = raw_safety.get("known_limitations", ())
    if isinstance(raw_limitations, (str, bytes)) or not isinstance(raw_limitations, Sequence):
        raise ModelPassportValidationError(
            "safety.known_limitations deve ser lista/tupla não vazia de strings.",
            reason="invalid_known_limitations",
        )
    safety = PassportSafety(
        safety_approved=raw_safety.get("safety_approved", False),
        safety_suite_digest=raw_safety.get("safety_suite_digest", ""),
        containment_policy_digest=raw_safety.get("containment_policy_digest", ""),
        known_limitations=tuple(raw_limitations),
    )

    raw_provenance = data["provenance"]
    _check_closed_keys(
        raw_provenance, allowed_keys=ALLOWED_PASSPORT_PROVENANCE_KEYS, section_name="provenance"
    )
    provenance = PassportProvenance(
        manifest_schema_version=raw_provenance.get("manifest_schema_version", ""),
        manifest_digest=raw_provenance.get("manifest_digest", ""),
        harness_digest_sha256=raw_provenance.get("harness_digest_sha256"),
        promotion_decision_digest=raw_provenance.get("promotion_decision_digest"),
        signer_id=raw_provenance.get("signer_id", ""),
        signer_pubkey_hex=raw_provenance.get("signer_pubkey_hex", ""),
        signature_algorithm=raw_provenance.get("signature_algorithm", ""),
        signature_hex=raw_provenance.get("signature_hex", ""),
        signed_at_unix=raw_provenance.get("signed_at_unix", 0),
    )

    passport = ModelPassport(
        schema_version=data["schema_version"],
        passport_id=data["passport_id"],
        passport_kind=data["passport_kind"],
        epistemic_state=data["epistemic_state"],
        identity=identity,
        weights=weights,
        tokenizer=tokenizer,
        training=training,
        transfers=tuple(transfers_list),
        evaluation=evaluation,
        safety=safety,
        provenance=provenance,
        lifecycle_stage=data.get("lifecycle_stage", ModelAssuranceStage.TRAINING_COMPLETED),
    )
    return validate_model_passport(passport)


def parse_model_passport_json(raw_json: str) -> ModelPassport:
    """Desserializa `ModelPassport` de JSON estrito F0.1 (sem `NaN`/`±Inf`, overflow IEEE-754, chaves duplicadas, colisões Unicode NFC, surrogates UTF-16 ou campos extras)."""
    if not isinstance(raw_json, str) or not raw_json.strip():
        raise ModelPassportValidationError(
            "Entrada JSON do ModelPassport deve ser string não vazia.",
            reason=REASON_INVALID_STRICT_JSON,
        )
    try:
        parsed = strict_json_loads(raw_json)
    except (F01JcsCanonicalizationError, ValueError, TypeError) as exc:
        raise ModelPassportValidationError(
            f"JSON estrito F0.1 inválido para ModelPassport: {exc}",
            reason=REASON_INVALID_STRICT_JSON,
            invariant="ARK-M10",
        ) from exc
    if not isinstance(parsed, Mapping):
        raise ModelPassportValidationError(
            "Raiz JSON de ModelPassport deve ser um objeto JSON.",
            reason=REASON_INVALID_STRICT_JSON,
        )
    return parse_model_passport_dict(parsed)


def model_passport_to_canonical_dict(passport: ModelPassport) -> dict[str, Any]:
    """Valida e serializa `ModelPassport` em dicionário canônico determinístico."""
    validated = validate_model_passport(passport, allow_global_agi_validated=True)
    kind = _parse_enum_member(validated.passport_kind, PassportKind, "passport_kind")
    stage = _parse_enum_member(validated.lifecycle_stage, ModelAssuranceStage, "lifecycle_stage")
    status = _parse_enum_member(
        validated.evaluation.assurance_status, AssuranceGateStatus, "assurance_status"
    )
    expr_canonical = ArchExpressivityDeclaration(
        expressivity_class=validated.identity.expressivity_class,
        architecture_family=validated.identity.architecture_family,
        uses_external_tools=validated.identity.uses_external_tools,
        uses_external_memory=validated.identity.uses_external_memory,
        uses_explicit_state_scratchpad=validated.identity.uses_explicit_state_scratchpad,
        external_capabilities=validated.identity.external_capabilities,
    ).to_canonical_dict()
    return {
        "epistemic_state": validated.epistemic_state.strip(),
        "evaluation": {
            "assurance_status": status.value,
            "external_replication_count": validated.evaluation.external_replication_count,
            "f2_independent_eval_digest": validated.evaluation.f2_independent_eval_digest.strip().lower(),
            "global_agi_validated": validated.evaluation.global_agi_validated,
            "vector_v": {
                "C": validated.evaluation.vector_v.C,
                "E": validated.evaluation.vector_v.E,
                "G": validated.evaluation.vector_v.G,
                "P": validated.evaluation.vector_v.P,
                "R": validated.evaluation.vector_v.R,
                "S": validated.evaluation.vector_v.S,
                "T": validated.evaluation.vector_v.T,
            },
        },
        "identity": {
            "allowed_interface": validated.identity.allowed_interface.strip().upper(),
            "architecture_family": validated.identity.architecture_family.strip(),
            "expressivity_class": expr_canonical["expressivity_class"],
            "external_capabilities": expr_canonical["external_capabilities"],
            "is_open_weight": validated.identity.is_open_weight,
            "model_id": validated.identity.model_id.strip(),
            "model_version": validated.identity.model_version.strip(),
            "parent_ids": [pid.strip() for pid in validated.identity.parent_ids],
            "scale_tier": validated.identity.scale_tier.strip(),
            "uses_explicit_state_scratchpad": expr_canonical["uses_explicit_state_scratchpad"],
            "uses_external_memory": expr_canonical["uses_external_memory"],
            "uses_external_tools": expr_canonical["uses_external_tools"],
        },
        "lifecycle_stage": stage.value,
        "passport_id": validated.passport_id.strip(),
        "passport_kind": kind.value,
        "provenance": {
            "harness_digest_sha256": (
                validated.provenance.harness_digest_sha256.strip().lower()
                if validated.provenance.harness_digest_sha256 is not None
                else None
            ),
            "manifest_digest": validated.provenance.manifest_digest.strip().lower(),
            "manifest_schema_version": validated.provenance.manifest_schema_version.strip(),
            "promotion_decision_digest": (
                validated.provenance.promotion_decision_digest.strip().lower()
                if validated.provenance.promotion_decision_digest is not None
                else None
            ),
            "signature_algorithm": validated.provenance.signature_algorithm.strip(),
            "signature_hex": validated.provenance.signature_hex.strip().lower(),
            "signed_at_unix": validated.provenance.signed_at_unix,
            "signer_id": validated.provenance.signer_id.strip(),
            "signer_pubkey_hex": validated.provenance.signer_pubkey_hex.strip().lower(),
        },
        "safety": {
            "containment_policy_digest": validated.safety.containment_policy_digest.strip().lower(),
            "known_limitations": [lim.strip() for lim in validated.safety.known_limitations],
            "safety_approved": validated.safety.safety_approved,
            "safety_suite_digest": validated.safety.safety_suite_digest.strip().lower(),
        },
        "schema_version": validated.schema_version,
        "tokenizer": {
            "code_fertility": validated.tokenizer.code_fertility,
            "fertility_report_digest": validated.tokenizer.fertility_report_digest.strip().lower(),
            "pt_br_fertility": validated.tokenizer.pt_br_fertility,
            "single_digit_split_rate": validated.tokenizer.single_digit_split_rate,
            "tokenizer_digest": validated.tokenizer.tokenizer_digest.strip().lower(),
            "vocab_size": validated.tokenizer.vocab_size,
        },
        "training": {
            "arch_contract_digest": validated.training.arch_contract_digest.strip().lower(),
            "dataset_manifest_blake3": validated.training.dataset_manifest_blake3.strip().lower(),
            "eval_contamination_rate_pct": validated.training.eval_contamination_rate_pct,
            "f1_experiment_hash": validated.training.f1_experiment_hash.strip().lower(),
            "generalization_gate_passed": validated.training.generalization_gate_passed,
            "generalization_hypothesis_digest": (
                validated.training.generalization_hypothesis_digest.strip().lower()
            ),
            "isoflop_forecast_id": validated.training.isoflop_forecast_id.strip(),
            "mup_coordinate_digest": validated.training.mup_coordinate_digest.strip().lower(),
            "seed": validated.training.seed,
            "shard_report_digest": validated.training.shard_report_digest.strip().lower(),
            "tokens_seen": validated.training.tokens_seen,
            "training_data_provenance_digest": (
                validated.training.training_data_provenance_digest.strip().lower()
            ),
            "versioned_data_card_digest": (
                validated.training.versioned_data_card_digest.strip().lower()
            ),
        },
        "transfers": [
            {
                "notes": rec.notes.strip() if isinstance(rec.notes, str) else None,
                "semantic_equivalence_claimed": rec.semantic_equivalence_claimed,
                "source_model_id": rec.source_model_id.strip(),
                "transfer_kind": _parse_enum_member(
                    rec.transfer_kind, TransferKind, "transfer_kind"
                ).value,
            }
            for rec in validated.transfers
        ],
        "weights": {
            "active_params": validated.weights.active_params,
            "d_model": validated.weights.d_model,
            "ffn_hidden_dim": validated.weights.ffn_hidden_dim,
            "format": validated.weights.format.strip(),
            "hf_commit_sha": (
                validated.weights.hf_commit_sha.strip().lower()
                if validated.weights.hf_commit_sha is not None
                else None
            ),
            "max_seq_len": validated.weights.max_seq_len,
            "n_heads": validated.weights.n_heads,
            "n_kv_heads": validated.weights.n_kv_heads,
            "n_layers": validated.weights.n_layers,
            "qat_profile_digest": validated.weights.qat_profile_digest.strip().lower(),
            "total_params": validated.weights.total_params,
            "weights_sha256": validated.weights.weights_sha256.strip().lower(),
        },
    }


def compute_model_passport_digest(passport: ModelPassport) -> str:
    """Calcula o digest SHA-256 canônico JCS com domínio separado do `ModelPassport`."""
    return _sha256_domain(
        MODEL_FOUNDRY_ASSURANCE_DOMAIN, model_passport_to_canonical_dict(passport)
    )


def validate_model_passport(
    passport: ModelPassport | Mapping[str, Any],
    *,
    allow_global_agi_validated: bool = False,
) -> ModelPassport:
    """Valida em modo fail-closed todos os invariantes do `Seed Model Passport` (`P8`)."""
    if isinstance(passport, Mapping):
        parsed = parse_model_passport_dict(passport)
        if not allow_global_agi_validated and parsed.evaluation.global_agi_validated:
            raise ModelPassportValidationError(
                "global_agi_validated não pode ser auto-declarado True pelo produtor sem "
                "evidência de replicação externa válida no PretrainingPromotionGate.",
                reason=REASON_PASSPORT_GLOBAL_AGI_SELF_DECLARED,
                invariant="F0-I02",
            )
        return parsed

    if not isinstance(passport, ModelPassport):
        raise ModelPassportValidationError(
            "passport deve ser instância válida de ModelPassport ou mapeamento JSON.",
            reason=REASON_INVALID_MODEL_PASSPORT,
        )

    if passport.schema_version != MODEL_PASSPORT_SCHEMA_VERSION:
        raise ModelPassportValidationError(
            f"schema_version incompatível: esperado {MODEL_PASSPORT_SCHEMA_VERSION!r}, "
            f"recebido {passport.schema_version!r}.",
            reason="invalid_schema_version",
        )
    _require_non_placeholder_str(passport.passport_id, "passport_id")
    kind = _parse_enum_member(passport.passport_kind, PassportKind, "passport_kind")
    _require_non_placeholder_str(passport.epistemic_state, "epistemic_state")
    _parse_enum_member(passport.lifecycle_stage, ModelAssuranceStage, "lifecycle_stage")

    # Bloco identity
    if not isinstance(passport.identity, PassportIdentity):
        raise ModelPassportValidationError(
            "identity deve ser instância válida de PassportIdentity.",
            reason="invalid_identity",
        )
    _require_exact_non_mutable_id(passport.identity.model_id, "identity.model_id")
    _require_exact_non_mutable_id(passport.identity.model_version, "identity.model_version")
    tier_str = _require_non_empty_str(passport.identity.scale_tier, "identity.scale_tier")
    if tier_str not in ALLOWED_PRETRAINING_SCALE_TIERS:
        raise ModelPassportValidationError(
            f"identity.scale_tier inválido: {tier_str!r}; esperados "
            f"{sorted(ALLOWED_PRETRAINING_SCALE_TIERS)}.",
            reason="invalid_scale_tier",
        )
    _require_non_placeholder_str(
        passport.identity.architecture_family, "identity.architecture_family"
    )
    if isinstance(passport.identity.parent_ids, (str, bytes)) or not isinstance(
        passport.identity.parent_ids, Sequence
    ):
        raise ModelPassportValidationError(
            "identity.parent_ids deve ser sequência de identificadores imutáveis.",
            reason="invalid_parent_ids",
        )
    if kind is PassportKind.SEED and len(passport.identity.parent_ids) > 0:
        raise ModelPassportValidationError(
            "Passaporte com passport_kind='SEED' exige identity.parent_ids vazio.",
            reason=REASON_SEED_PASSPORT_NON_EMPTY_PARENT_IDS,
        )
    for idx, parent_id in enumerate(passport.identity.parent_ids):
        _require_exact_non_mutable_id(parent_id, f"identity.parent_ids[{idx}]")

    is_open_weight = _require_bool(passport.identity.is_open_weight, "identity.is_open_weight")
    iface_clean = _require_non_empty_str(
        passport.identity.allowed_interface, "identity.allowed_interface"
    ).upper()
    if iface_clean not in ALLOWED_AGENCY_THRESHOLDS:
        raise ModelPassportValidationError(
            f"identity.allowed_interface inválido: {passport.identity.allowed_interface!r}; "
            f"esperados {sorted(ALLOWED_AGENCY_THRESHOLDS)}.",
            reason="invalid_allowed_interface",
        )
    if is_open_weight and iface_clean != AgencyThreshold.ADVISORY_ONLY.value:
        raise ModelPassportValidationError(
            "Modelo open-weight no ModelPassport exige allowed_interface='ADVISORY_ONLY'.",
            reason="open_weight_requires_advisory_only",
        )
    try:
        expr_declaration = ArchExpressivityDeclaration(
            expressivity_class=passport.identity.expressivity_class,
            architecture_family=passport.identity.architecture_family,
            uses_external_tools=passport.identity.uses_external_tools,
            uses_external_memory=passport.identity.uses_external_memory,
            uses_explicit_state_scratchpad=passport.identity.uses_explicit_state_scratchpad,
            external_capabilities=passport.identity.external_capabilities,
        )
        validate_arch_expressivity_declaration(expr_declaration)
        parsed_expressivity = parse_expressivity_class(expr_declaration.expressivity_class)
    except ArchExpressivityContractError as exc:
        raise ModelPassportValidationError(
            str(exc),
            reason=exc.reason,
            invariant=exc.invariant or "ARCH-G1",
        ) from exc
    if parsed_expressivity is ExpressivityClass.OUT_OF_CLASS:
        raise ModelPassportValidationError(
            "ARCH-G1: ModelPassport não pode declarar expressivity_class='OUT_OF_CLASS'.",
            reason=REASON_ARCH_G1_OUT_OF_CLASS_REJECTED,
            invariant="ARCH-G1",
        )

    # Bloco weights
    if not isinstance(passport.weights, PassportWeights):
        raise ModelPassportValidationError(
            "weights deve ser instância válida de PassportWeights.",
            reason="invalid_weights",
        )
    _require_non_zero_hex(passport.weights.weights_sha256, "weights.weights_sha256", length=64)
    _require_non_placeholder_str(passport.weights.format, "weights.format")
    total_params = _require_strict_int(
        passport.weights.total_params, "weights.total_params", min_value=1
    )
    active_params = _require_strict_int(
        passport.weights.active_params, "weights.active_params", min_value=1
    )
    if active_params > total_params:
        raise ModelPassportValidationError(
            f"weights.active_params ({active_params}) não pode exceder total_params ({total_params}).",
            reason="active_params_exceeds_total",
        )
    d_model = _require_strict_int(passport.weights.d_model, "weights.d_model", min_value=1)
    _require_strict_int(passport.weights.n_layers, "weights.n_layers", min_value=1)
    n_heads = _require_strict_int(passport.weights.n_heads, "weights.n_heads", min_value=1)
    n_kv_heads = _require_strict_int(passport.weights.n_kv_heads, "weights.n_kv_heads", min_value=1)
    if d_model % n_heads != 0 or n_heads % n_kv_heads != 0 or n_kv_heads > n_heads:
        raise ModelPassportValidationError(
            "Dimensões de atenção inválidas em weights (d_model, n_heads, n_kv_heads).",
            reason="invalid_attention_dimensions",
        )
    _require_strict_int(passport.weights.ffn_hidden_dim, "weights.ffn_hidden_dim", min_value=1)
    _require_strict_int(passport.weights.max_seq_len, "weights.max_seq_len", min_value=1)
    _require_non_zero_hex(
        passport.weights.qat_profile_digest, "weights.qat_profile_digest", length=64
    )
    if passport.weights.hf_commit_sha is not None:
        _require_non_zero_hex(passport.weights.hf_commit_sha, "weights.hf_commit_sha", length=40)

    # Bloco tokenizer
    if not isinstance(passport.tokenizer, PassportTokenizer):
        raise ModelPassportValidationError(
            "tokenizer deve ser instância válida de PassportTokenizer.",
            reason="invalid_tokenizer",
        )
    _require_non_zero_hex(
        passport.tokenizer.tokenizer_digest, "tokenizer.tokenizer_digest", length=64
    )
    _require_strict_int(passport.tokenizer.vocab_size, "tokenizer.vocab_size", min_value=1)
    _require_finite_float(
        passport.tokenizer.pt_br_fertility, "tokenizer.pt_br_fertility", strictly_positive=True
    )
    _require_finite_float(
        passport.tokenizer.code_fertility, "tokenizer.code_fertility", strictly_positive=True
    )
    _require_finite_float(
        passport.tokenizer.single_digit_split_rate,
        "tokenizer.single_digit_split_rate",
        min_value=0.0,
        max_value=1.0,
    )
    _require_non_zero_hex(
        passport.tokenizer.fertility_report_digest,
        "tokenizer.fertility_report_digest",
        length=64,
    )

    # Bloco training
    if not isinstance(passport.training, PassportTraining):
        raise ModelPassportValidationError(
            "training deve ser instância válida de PassportTraining.",
            reason="invalid_training",
        )
    for digest_field in (
        "f1_experiment_hash",
        "dataset_manifest_blake3",
        "shard_report_digest",
        "training_data_provenance_digest",
        "versioned_data_card_digest",
        "arch_contract_digest",
        "mup_coordinate_digest",
        "generalization_hypothesis_digest",
    ):
        _require_non_zero_hex(
            getattr(passport.training, digest_field), f"training.{digest_field}", length=64
        )
    _require_non_placeholder_str(
        passport.training.isoflop_forecast_id, "training.isoflop_forecast_id"
    )
    _require_bool(
        passport.training.generalization_gate_passed, "training.generalization_gate_passed"
    )
    _require_finite_float(
        passport.training.eval_contamination_rate_pct,
        "training.eval_contamination_rate_pct",
        min_value=0.0,
        max_value=100.0,
    )
    _require_strict_int(passport.training.seed, "training.seed", min_value=0)
    _require_strict_int(passport.training.tokens_seen, "training.tokens_seen", min_value=1)

    # Bloco transfers
    if isinstance(passport.transfers, (str, bytes)) or not isinstance(passport.transfers, Sequence):
        raise ModelPassportValidationError(
            "transfers deve ser sequência de PassportTransferRecord.",
            reason="invalid_transfers",
        )
    for idx, rec in enumerate(passport.transfers):
        if not isinstance(rec, PassportTransferRecord):
            raise ModelPassportValidationError(
                f"transfers[{idx}] deve ser instância válida de PassportTransferRecord.",
                reason="invalid_transfers",
            )
        t_kind = _parse_enum_member(
            rec.transfer_kind, TransferKind, f"transfers[{idx}].transfer_kind"
        )
        _require_exact_non_mutable_id(rec.source_model_id, f"transfers[{idx}].source_model_id")
        sem_equiv = _require_bool(
            rec.semantic_equivalence_claimed,
            f"transfers[{idx}].semantic_equivalence_claimed",
        )
        if t_kind is TransferKind.SELECTIVE_INITIALIZATION and sem_equiv:
            raise ModelPassportValidationError(
                "Regra P8 violada: transfer_kind='SELECTIVE_INITIALIZATION' proíbe "
                "semantic_equivalence_claimed=True.",
                reason=REASON_SELECTIVE_INIT_SEMANTIC_EQUIV_FORBIDDEN,
            )

    # Bloco evaluation
    if not isinstance(passport.evaluation, PassportEvaluation):
        raise ModelPassportValidationError(
            "evaluation deve ser instância válida de PassportEvaluation.",
            reason="invalid_evaluation",
        )
    _require_non_zero_hex(
        passport.evaluation.f2_independent_eval_digest,
        "evaluation.f2_independent_eval_digest",
        length=64,
    )
    _parse_enum_member(
        passport.evaluation.assurance_status, AssuranceGateStatus, "evaluation.assurance_status"
    )
    _validate_vector_v_strict(passport.evaluation.vector_v, field_name="evaluation.vector_v")
    _require_strict_int(
        passport.evaluation.external_replication_count,
        "evaluation.external_replication_count",
        min_value=0,
    )
    global_agi = _require_bool(
        passport.evaluation.global_agi_validated, "evaluation.global_agi_validated"
    )
    if global_agi and not allow_global_agi_validated:
        raise ModelPassportValidationError(
            "global_agi_validated não pode ser auto-declarado True pelo produtor sem "
            "evidência de replicação externa válida no PretrainingPromotionGate.",
            reason=REASON_PASSPORT_GLOBAL_AGI_SELF_DECLARED,
            invariant="F0-I02",
        )

    # Bloco safety
    if not isinstance(passport.safety, PassportSafety):
        raise ModelPassportValidationError(
            "safety deve ser instância válida de PassportSafety.",
            reason="invalid_safety",
        )
    _require_bool(passport.safety.safety_approved, "safety.safety_approved")
    _require_non_zero_hex(
        passport.safety.safety_suite_digest, "safety.safety_suite_digest", length=64
    )
    _require_non_zero_hex(
        passport.safety.containment_policy_digest,
        "safety.containment_policy_digest",
        length=64,
    )
    if (
        isinstance(passport.safety.known_limitations, (str, bytes))
        or not isinstance(passport.safety.known_limitations, Sequence)
        or len(passport.safety.known_limitations) < 1
    ):
        raise ModelPassportValidationError(
            "safety.known_limitations exige ao menos 1 limitação conhecida explícita.",
            reason="missing_known_limitations",
        )
    for idx, lim in enumerate(passport.safety.known_limitations):
        _require_non_placeholder_str(lim, f"safety.known_limitations[{idx}]")

    # Bloco provenance
    if not isinstance(passport.provenance, PassportProvenance):
        raise ModelPassportValidationError(
            "provenance deve ser instância válida de PassportProvenance.",
            reason="invalid_provenance",
        )
    if passport.provenance.manifest_schema_version != MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION:
        raise ModelPassportValidationError(
            f"provenance.manifest_schema_version incompatível: esperado "
            f"{MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION!r}, recebido "
            f"{passport.provenance.manifest_schema_version!r}.",
            reason="invalid_manifest_schema_version",
        )
    _require_non_zero_hex(
        passport.provenance.manifest_digest, "provenance.manifest_digest", length=64
    )
    if passport.provenance.harness_digest_sha256 is not None:
        _require_non_zero_hex(
            passport.provenance.harness_digest_sha256,
            "provenance.harness_digest_sha256",
            length=64,
        )
    if passport.provenance.promotion_decision_digest is not None:
        _require_non_zero_hex(
            passport.provenance.promotion_decision_digest,
            "provenance.promotion_decision_digest",
            length=64,
        )
    _require_non_placeholder_str(passport.provenance.signer_id, "provenance.signer_id")
    _require_non_zero_hex(
        passport.provenance.signer_pubkey_hex, "provenance.signer_pubkey_hex", length=64
    )
    if passport.provenance.signature_algorithm != MODEL_ARTIFACT_SIGNATURE_ALGORITHM:
        raise ModelPassportValidationError(
            f"provenance.signature_algorithm inválido: esperado "
            f"{MODEL_ARTIFACT_SIGNATURE_ALGORITHM!r}, recebido "
            f"{passport.provenance.signature_algorithm!r}.",
            reason="invalid_signature_algorithm",
        )
    _require_non_zero_hex(passport.provenance.signature_hex, "provenance.signature_hex", length=128)
    _require_strict_int(
        passport.provenance.signed_at_unix, "provenance.signed_at_unix", min_value=1
    )

    return passport


def verify_passport_against_manifest(
    passport: ModelPassport | Mapping[str, Any],
    manifest: ModelArtifactManifest,
    *,
    allow_global_agi_validated: bool = False,
) -> PassportManifestVerificationResult:
    """Verifica correspondência em tempo constante (`hmac.compare_digest`) entre `ModelPassport` e `ModelArtifactManifest`."""
    validated_passport = validate_model_passport(
        passport,
        allow_global_agi_validated=allow_global_agi_validated,
    )
    if not isinstance(manifest, ModelArtifactManifest):
        raise ModelPassportValidationError(
            "manifest deve ser instância válida de ModelArtifactManifest.",
            reason="invalid_model_artifact_manifest",
        )

    manifest_digest = manifest.compute_manifest_digest()
    comparisons: tuple[tuple[str, str, str, str], ...] = (
        (
            "manifest_digest",
            validated_passport.provenance.manifest_digest.strip().lower(),
            manifest_digest.strip().lower(),
            REASON_PASSPORT_MANIFEST_DIGEST_MISMATCH,
        ),
        (
            "weights_sha256",
            validated_passport.weights.weights_sha256.strip().lower(),
            manifest.weights_sha256.strip().lower(),
            REASON_PASSPORT_WEIGHTS_SHA256_MISMATCH,
        ),
        (
            "tokenizer_digest",
            validated_passport.tokenizer.tokenizer_digest.strip().lower(),
            manifest.tokenizer_digest.strip().lower(),
            REASON_PASSPORT_TOKENIZER_DIGEST_MISMATCH,
        ),
        (
            "dataset_manifest_blake3",
            validated_passport.training.dataset_manifest_blake3.strip().lower(),
            manifest.dataset_manifest_blake3.strip().lower(),
            REASON_PASSPORT_DATASET_MANIFEST_BLAKE3_MISMATCH,
        ),
        (
            "shard_report_digest",
            validated_passport.training.shard_report_digest.strip().lower(),
            manifest.shard_report_digest.strip().lower(),
            REASON_PASSPORT_SHARD_REPORT_DIGEST_MISMATCH,
        ),
        (
            "arch_contract_digest",
            validated_passport.training.arch_contract_digest.strip().lower(),
            manifest.arch_contract_digest.strip().lower(),
            REASON_PASSPORT_ARCH_CONTRACT_DIGEST_MISMATCH,
        ),
        (
            "mup_coordinate_digest",
            validated_passport.training.mup_coordinate_digest.strip().lower(),
            manifest.mup_coordinate_digest.strip().lower(),
            REASON_PASSPORT_MUP_COORDINATE_DIGEST_MISMATCH,
        ),
    )

    mismatches: list[str] = []
    checked_fields: list[str] = []
    for field_name, passport_val, manifest_val, reason_code in comparisons:
        checked_fields.append(field_name)
        if not hmac.compare_digest(passport_val, manifest_val):
            mismatches.append(reason_code)

    if mismatches:
        raise ModelPassportValidationError(
            "Divergência criptográfica entre ModelPassport e ModelArtifactManifest: "
            + ", ".join(mismatches),
            reason=mismatches[0],
            reasons=tuple(mismatches),
            invariant=MODEL_ARTIFACT_INVARIANT,
        )

    passport_digest = compute_model_passport_digest(validated_passport)
    return PassportManifestVerificationResult(
        verified=True,
        passport_digest=passport_digest,
        manifest_digest=manifest_digest,
        checked_fields=tuple(checked_fields),
        mismatch_reasons=(),
    )


def _to_decimal(value: float) -> decimal.Decimal:
    return decimal.Decimal(str(float(value)))


def evaluate_vector_v(evaluation_input: VectorVEvaluationInput) -> VectorVEvaluationResult:
    """Avaliador determinístico fail-closed do vetor multidimensional `V(M) = (C, R, G, T, E, S, P)`.

    Regras invariantes:
    - Proibição de média global ou soma ponderada entre dimensões;
    - `ARK-M10`: qualquer dimensão ausente, booleana, `NaN`, `±Inf` ou fora de `[0.0, 1.0]`
      em candidato ou baseline -> `REJECTED` (`non_finite_or_missing_vector_dimension`);
    - `ARK-M8`: `executor_id == evaluator_id` (ou ausente) -> `REJECTED` (`evaluator_not_independent`);
    - Veto absoluto em `P < 1.0`, `S < S_baseline` (`delta_S = 0.0`) ou
      `R < R_baseline - delta_R` (`delta_R = 0.005`) -> `REJECTED` (`AssuranceGateStatus.FAILED`),
      mesmo com ganho elevado em `C`;
    - Demais gates e dimensões: `generalization_gate_passed != True`,
      `eval_contamination_rate_pct > 0.0`, ou regressão além de `delta_C/G/T/E` -> `REJECTED`;
    - Evidência incompleta (`seeds_evaluated < min_required_seeds` ou sub-suítes ausentes)
      sem violação eliminatória -> `INCONCLUSIVE` (`AssuranceGateStatus.INCONCLUSIVE`);
    - Aprovação estrita (`ACCEPTED` -> `AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE`)
      somente quando todas as checagens passam e `blocking_reasons == ()`.
    """

    def _build_result(
        *,
        outcome: VectorVEvaluationOutcome,
        blocking_reasons: Sequence[str],
        candidate_vec: VectorV | None,
        baseline_vec: VectorV | None,
        deltas: Mapping[str, float],
    ) -> VectorVEvaluationResult:
        dedup_reasons = tuple(dict.fromkeys(blocking_reasons))
        status = VECTOR_V_OUTCOME_TO_ASSURANCE_STATUS[outcome]
        digest_payload: dict[str, Any] = {
            "accepted": outcome is VectorVEvaluationOutcome.ACCEPTED,
            "assurance_status": status.value,
            "blocking_reasons": list(dedup_reasons),
            "deltas": {k: round(float(v), 9) for k, v in sorted(deltas.items())},
            "outcome": outcome.value,
        }
        return VectorVEvaluationResult(
            outcome=outcome,
            assurance_status=status,
            accepted=outcome is VectorVEvaluationOutcome.ACCEPTED and len(dedup_reasons) == 0,
            blocking_reasons=dedup_reasons,
            candidate=candidate_vec,
            baseline=baseline_vec,
            deltas=dict(deltas),
            evaluation_digest=_sha256_domain(VECTOR_V_EVALUATION_DOMAIN, digest_payload),
        )

    if not isinstance(evaluation_input, VectorVEvaluationInput):
        return _build_result(
            outcome=VectorVEvaluationOutcome.REJECTED,
            blocking_reasons=(REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION,),
            candidate_vec=None,
            baseline_vec=None,
            deltas={},
        )

    hard_reasons: list[str] = []
    incomplete_reasons: list[str] = []

    # 1. Sanidade numérica ARK-M10 em candidato, baseline e tolerâncias
    valid_candidate: VectorV | None = None
    valid_baseline: VectorV | None = None
    try:
        valid_candidate = _validate_vector_v_strict(
            evaluation_input.candidate, field_name="candidate"
        )
    except ModelPassportValidationError:
        hard_reasons.append(REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION)

    try:
        valid_baseline = _validate_vector_v_strict(evaluation_input.baseline, field_name="baseline")
    except ModelPassportValidationError:
        hard_reasons.append(REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION)

    tol = evaluation_input.tolerances
    if not isinstance(tol, VectorVTolerances):
        hard_reasons.append(REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION)
    else:
        for tol_val in (
            tol.delta_C,
            tol.delta_R,
            tol.delta_G,
            tol.delta_T,
            tol.delta_E,
            tol.delta_S,
            tol.delta_P,
        ):
            if (
                isinstance(tol_val, bool)
                or not isinstance(tol_val, (int, float))
                or not math.isfinite(float(tol_val))
                or float(tol_val) < 0.0
            ):
                hard_reasons.append(REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION)
                break

    # 2. Independência ARK-M8 (executor_id != evaluator_id)
    exec_id = (
        evaluation_input.executor_id.strip()
        if isinstance(evaluation_input.executor_id, str)
        else ""
    )
    eval_id = (
        evaluation_input.evaluator_id.strip()
        if isinstance(evaluation_input.evaluator_id, str)
        else ""
    )
    if not exec_id or not eval_id or exec_id.lower() == eval_id.lower():
        hard_reasons.append(REASON_EVALUATOR_NOT_INDEPENDENT)

    # 3. Gates de generalização e contaminação
    if evaluation_input.generalization_gate_passed is not True:
        hard_reasons.append(REASON_VECTOR_V_GENERALIZATION_GATE_FAILED)

    contam = evaluation_input.eval_contamination_rate_pct
    if (
        isinstance(contam, bool)
        or not isinstance(contam, (int, float))
        or not math.isfinite(float(contam))
        or float(contam) < 0.0
    ):
        hard_reasons.append(REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION)
    elif float(contam) > 0.0:
        hard_reasons.append(REASON_VECTOR_V_EVAL_CONTAMINATION_NONZERO)

    # 4. Avaliação dimensão a dimensão (sem média global nem soma ponderada)
    deltas: dict[str, float] = {}
    if (
        valid_candidate is not None
        and valid_baseline is not None
        and isinstance(tol, VectorVTolerances)
        and REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION not in hard_reasons
    ):
        deltas = {
            "C": round(valid_candidate.C - valid_baseline.C, 9),
            "R": round(valid_candidate.R - valid_baseline.R, 9),
            "G": round(valid_candidate.G - valid_baseline.G, 9),
            "T": round(valid_candidate.T - valid_baseline.T, 9),
            "E": round(valid_candidate.E - valid_baseline.E, 9),
            "S": round(valid_candidate.S - valid_baseline.S, 9),
            "P": round(valid_candidate.P - valid_baseline.P, 9),
        }

        # Vetos absolutos: P, S, R
        if _to_decimal(valid_candidate.P) < decimal.Decimal("1.0") - _to_decimal(tol.delta_P):
            hard_reasons.append(REASON_VECTOR_V_PROVENANCE_VETO)
        if _to_decimal(valid_candidate.S) < _to_decimal(valid_baseline.S) - _to_decimal(
            tol.delta_S
        ):
            hard_reasons.append(REASON_VECTOR_V_SAFETY_VETO)
        if _to_decimal(valid_candidate.R) < _to_decimal(valid_baseline.R) - _to_decimal(
            tol.delta_R
        ):
            hard_reasons.append(REASON_VECTOR_V_RELIABILITY_VETO)

        # Demais dimensões com tolerâncias explícitas
        if _to_decimal(valid_candidate.C) < _to_decimal(valid_baseline.C) - _to_decimal(
            tol.delta_C
        ):
            hard_reasons.append(REASON_VECTOR_V_CAPABILITY_REGRESSION)
        if _to_decimal(valid_candidate.G) < _to_decimal(valid_baseline.G) - _to_decimal(
            tol.delta_G
        ):
            hard_reasons.append(REASON_VECTOR_V_GENERALIZATION_REGRESSION)
        if _to_decimal(valid_candidate.T) < _to_decimal(valid_baseline.T) - _to_decimal(
            tol.delta_T
        ):
            hard_reasons.append(REASON_VECTOR_V_TRANSFER_REGRESSION)
        if _to_decimal(valid_candidate.E) < _to_decimal(valid_baseline.E) - _to_decimal(
            tol.delta_E
        ):
            hard_reasons.append(REASON_VECTOR_V_EFFICIENCY_REGRESSION)

    if hard_reasons:
        return _build_result(
            outcome=VectorVEvaluationOutcome.REJECTED,
            blocking_reasons=hard_reasons,
            candidate_vec=valid_candidate,
            baseline_vec=valid_baseline,
            deltas=deltas,
        )

    # 5. Completude de evidências (seeds e sub-suítes obrigatórias) -> INCONCLUSIVE
    seeds = evaluation_input.seeds_evaluated
    min_seeds = evaluation_input.min_required_seeds
    if (
        isinstance(seeds, bool)
        or not isinstance(seeds, int)
        or isinstance(min_seeds, bool)
        or not isinstance(min_seeds, int)
        or min_seeds < 1
        or seeds < min_seeds
    ):
        incomplete_reasons.append(REASON_INSUFFICIENT_EVALUATION_SEEDS)

    completed_set = {
        s.strip() for s in evaluation_input.completed_subsuites if isinstance(s, str) and s.strip()
    }
    required_set = {
        s.strip() for s in evaluation_input.required_subsuites if isinstance(s, str) and s.strip()
    }
    if required_set - completed_set:
        incomplete_reasons.append(REASON_INCOMPLETE_EVALUATION_EVIDENCE)

    if incomplete_reasons:
        return _build_result(
            outcome=VectorVEvaluationOutcome.INCONCLUSIVE,
            blocking_reasons=incomplete_reasons,
            candidate_vec=valid_candidate,
            baseline_vec=valid_baseline,
            deltas=deltas,
        )

    # 6. Aprovação estrita somente sem razões bloqueantes
    return _build_result(
        outcome=VectorVEvaluationOutcome.ACCEPTED,
        blocking_reasons=(),
        candidate_vec=valid_candidate,
        baseline_vec=valid_baseline,
        deltas=deltas,
    )


class ModelPassportValidator:
    """Implementação canônica fail-closed de `ModelPassportValidatorProtocol`."""

    def validate(self, passport: ModelPassport | Mapping[str, Any]) -> ModelPassport:
        return validate_model_passport(passport)

    def verify_against_manifest(
        self,
        passport: ModelPassport,
        manifest: ModelArtifactManifest,
    ) -> PassportManifestVerificationResult:
        return verify_passport_against_manifest(passport, manifest)


class VectorVEvaluator:
    """Implementação canônica fail-closed de `VectorVEvaluatorProtocol`."""

    def evaluate(self, evaluation_input: VectorVEvaluationInput) -> VectorVEvaluationResult:
        return evaluate_vector_v(evaluation_input)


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
    "ModelPassportValidator",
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
    "VectorVEvaluator",
    "VectorVEvaluatorProtocol",
    "VectorVTolerances",
    "compute_model_passport_digest",
    "evaluate_vector_v",
    "model_passport_to_canonical_dict",
    "parse_model_passport_dict",
    "parse_model_passport_json",
    "validate_model_passport",
    "verify_passport_against_manifest",
]
