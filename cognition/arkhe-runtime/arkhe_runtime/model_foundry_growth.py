"""Contratos e interfaces da Fase 2 de `ARKHE-MODEL-FOUNDRY-001` (Crescimento Progressivo).

Define as interfaces, schemas JSON fechados (`draft-2020-12`, `additionalProperties: false`
na raiz e em todos os objetos aninhados), enums, dataclasses imutáveis, protocolos e
assinaturas para:
- `GrowthCertificate` (`schema_version = "arkhe.foundry.growth-certificate.v1"`);
- `TransformationContract` (`schema_version = "arkhe.foundry.transformation-contract.v1"`);
- Operador determinístico de crescimento progressivo (`WIDTH`, `DEPTH`, `HYBRID`) com
  verificação pré-treino de preservação funcional e retenção de competência pós-treino
  reutilizando o avaliador `V(M)` da Fase 1 (`model_foundry_assurance.py`).

Reutiliza por composição e digest os contratos canônicos de `model_foundry_assurance.py`,
`model_artifact_manifest.py` e `independent_assurance.py`, sem duplicação.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

import numpy as np

from arkhe_runtime.independent_assurance import AssuranceGateStatus
from arkhe_runtime.model_artifact_manifest import (
    MODEL_ARTIFACT_INVARIANT,
    ModelArtifactManifest,
    ModelArtifactManifestError,
)
from arkhe_runtime.model_foundry_assurance import (
    ALLOWED_VECTOR_V_KEYS,
    DEFAULT_VECTOR_V_TOLERANCES,
    REASON_EVALUATOR_NOT_INDEPENDENT,
    REASON_INVALID_STRICT_JSON,
    ModelPassport,
    VectorVEvaluationInput,
    VectorVTolerances,
)

GROWTH_CERTIFICATE_SCHEMA_VERSION = "arkhe.foundry.growth-certificate.v1"
TRANSFORMATION_CONTRACT_SCHEMA_VERSION = "arkhe.foundry.transformation-contract.v1"

GROWTH_CERTIFICATE_DOMAIN = b"ARKHE:FOUNDRY:P2:GROWTH_CERTIFICATE:v1\x00"
TRANSFORMATION_CONTRACT_DOMAIN = b"ARKHE:FOUNDRY:P2:TRANSFORMATION_CONTRACT:v1\x00"
GROWTH_OPERATION_PARAMS_DOMAIN = b"ARKHE:FOUNDRY:P2:GROWTH_OP_PARAMS:v1\x00"
GROWTH_PROBE_DATASET_DOMAIN = b"ARKHE:FOUNDRY:P2:GROWTH_PROBE_DATASET:v1\x00"

MIN_UNIX_TIMESTAMP_FOUNDRY_P2 = 1_700_000_000
MIN_PROBE_SAMPLE_COUNT = 64
DEFAULT_PILOT_PROBE_SAMPLE_COUNT = 256
DEFAULT_EPSILON_LOGIT_THRESHOLD = 1e-4
DEFAULT_EPSILON_KL_THRESHOLD = 1e-5
SHA256_HEX_PATTERN = "^[0-9a-f]{64}$"

# Códigos canônicos de rejeição / bloqueio fail-closed (ARK-M2, ARK-M3, ARK-M8, ARK-M10)
REASON_INVALID_GROWTH_CERTIFICATE = "invalid_growth_certificate"
REASON_UNKNOWN_GROWTH_CERTIFICATE_KEYS = "unknown_growth_certificate_keys"
REASON_MISSING_GROWTH_CERTIFICATE = "missing_growth_certificate"
REASON_INVALID_TRANSFORMATION_CONTRACT = "invalid_transformation_contract"
REASON_UNKNOWN_TRANSFORMATION_CONTRACT_KEYS = "unknown_transformation_contract_keys"
REASON_MISSING_TRANSFORMATION_CONTRACT = "missing_transformation_contract"
REASON_SILENT_IDENTITY_MUTATION = "silent_identity_mutation"
REASON_SILENT_WEIGHTS_MUTATION = "silent_weights_mutation"
REASON_NON_FINITE_GROWTH_VALUE = "non_finite_growth_value"
REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED = "pre_train_functional_preservation_failed"
REASON_PRE_TRAIN_LOGIT_DIFF_EXCEEDED = "pre_train_logit_diff_exceeded"
REASON_PRE_TRAIN_KL_DIVERGENCE_EXCEEDED = "pre_train_kl_divergence_exceeded"
REASON_PRE_TRAIN_NAN_OR_INF_DETECTED = "pre_train_nan_or_inf_detected"
REASON_POST_TRAIN_EVALUATION_NOT_EXECUTED = "post_train_evaluation_not_executed"
REASON_POST_TRAIN_CRITICAL_REGRESSION = "post_train_critical_regression"
REASON_POST_TRAIN_COMPETENCE_RETENTION_FAILED = "post_train_competence_retention_failed"
REASON_GROWTH_CERTIFICATE_NOT_ACCEPTED = "growth_certificate_not_accepted"
REASON_GROWTH_CERTIFICATE_INCONCLUSIVE = "growth_certificate_inconclusive"
REASON_TRANSFORMATION_CONTRACT_NOT_ACCEPTED = "transformation_contract_not_accepted"
REASON_TRANSFORMATION_CONTRACT_INCONCLUSIVE = "transformation_contract_inconclusive"
REASON_GROWTH_CERTIFICATE_DIGEST_MISMATCH = "growth_certificate_digest_mismatch"
REASON_TRANSFORMATION_CONTRACT_ID_MISMATCH = "transformation_contract_id_mismatch"
REASON_GROWTH_PASSPORT_DIGEST_MISMATCH = "growth_passport_digest_mismatch"
REASON_GROWTH_WEIGHTS_SHA256_MISMATCH = "growth_weights_sha256_mismatch"
REASON_GROWTH_MODEL_ID_MISMATCH = "growth_model_id_mismatch"
REASON_GROWTH_PARENT_LINEAGE_MISMATCH = "growth_parent_lineage_mismatch"
REASON_GROWTH_EVALUATOR_MISMATCH = "growth_evaluator_mismatch"
REASON_GROWTH_EVAL_DIGEST_MISMATCH = "growth_eval_digest_mismatch"
REASON_EVOLVED_PASSPORT_REQUIRED = "evolved_passport_required"
REASON_TRANSFORMATION_PROMOTION_INCONSISTENT = "transformation_promotion_inconsistent"
REASON_PRECONDITION_COMPATIBILITY_NOT_VERIFIED = "precondition_compatibility_not_verified"
REASON_POSTCONDITION_INTEGRITY_FAILED = "postcondition_integrity_failed"
REASON_POSTCONDITION_NAN_OR_INF_DETECTED = "postcondition_nan_or_inf_detected"
REASON_POSTCONDITION_REGRESSION_CHECK_FAILED = "postcondition_regression_check_failed"


class GrowthAxis(str, Enum):
    """Eixo estrutural de crescimento progressivo (`ARKHE-MODEL-FOUNDRY-001`)."""

    WIDTH = "WIDTH"
    DEPTH = "DEPTH"
    CAPACITY_MOE = "CAPACITY_MOE"
    HYBRID = "HYBRID"


class GrowthVerdict(str, Enum):
    """Veredito fail-closed do `GrowthCertificate`."""

    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"
    INCONCLUSIVE = "INCONCLUSIVE"


class TransformationType(str, Enum):
    """Tipo canônico de transformação registrada em `TransformationContract`."""

    PROGRESSIVE_GROWTH = "PROGRESSIVE_GROWTH"
    TENSOR_TRANSPLANT = "TENSOR_TRANSPLANT"
    MULTI_TEACHER_DISTILLATION = "MULTI_TEACHER_DISTILLATION"
    TOKENIZER_MIGRATION = "TOKENIZER_MIGRATION"
    DOMAIN_SPECIALIZATION = "DOMAIN_SPECIALIZATION"
    MOE_COMPOSITION_BTX = "MOE_COMPOSITION_BTX"


class TransformationDecision(str, Enum):
    """Decisão de promoção fail-closed do `TransformationContract`."""

    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"
    INCONCLUSIVE = "INCONCLUSIVE"


GROWTH_VERDICT_TO_ASSURANCE_STATUS: Mapping[GrowthVerdict, AssuranceGateStatus] = {
    GrowthVerdict.ACCEPTED: AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
    GrowthVerdict.REJECTED: AssuranceGateStatus.FAILED,
    GrowthVerdict.INCONCLUSIVE: AssuranceGateStatus.INCONCLUSIVE,
}

TRANSFORMATION_DECISION_TO_ASSURANCE_STATUS: Mapping[
    TransformationDecision, AssuranceGateStatus
] = {
    TransformationDecision.ACCEPTED: AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
    TransformationDecision.REJECTED: AssuranceGateStatus.FAILED,
    TransformationDecision.INCONCLUSIVE: AssuranceGateStatus.INCONCLUSIVE,
}

# Conjuntos fechados de chaves (`additionalProperties: false`) — GrowthCertificate
ALLOWED_PARAMETER_DELTA_KEYS: frozenset[str] = frozenset(
    {
        "parent_total_params",
        "child_total_params",
        "growth_ratio",
    }
)

ALLOWED_PRE_TRAIN_PRESERVATION_KEYS: frozenset[str] = frozenset(
    {
        "probe_dataset_sha256",
        "probe_sample_count",
        "max_abs_logit_diff",
        "mean_kl_divergence",
        "epsilon_logit_threshold",
        "epsilon_kl_threshold",
        "nan_or_inf_detected",
        "passed",
    }
)

ALLOWED_POST_TRAIN_RETENTION_KEYS: frozenset[str] = frozenset(
    {
        "evaluation_executed",
        "baseline_eval_digest",
        "child_eval_digest",
        "delta_vector_v",
        "critical_regression_detected",
        "passed",
    }
)

REQUIRED_GROWTH_CERTIFICATE_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "certificate_id",
        "transformation_contract_id",
        "parent_model_id",
        "parent_weights_sha256",
        "child_model_id",
        "child_weights_sha256",
        "growth_axis",
        "operator_name",
        "parameter_delta",
        "pre_train_functional_preservation",
        "post_train_competence_retention",
        "verdict",
        "evaluator_id",
        "evaluated_at_unix",
    }
)

ALLOWED_GROWTH_CERTIFICATE_KEYS: frozenset[str] = REQUIRED_GROWTH_CERTIFICATE_KEYS

# Conjuntos fechados de chaves (`additionalProperties: false`) — TransformationContract
ALLOWED_TRANSFORMATION_PRECONDITIONS_KEYS: frozenset[str] = frozenset(
    {
        "source_model_ids",
        "source_weights_sha256",
        "target_model_id",
        "structural_compatibility_verified",
        "compatibility_report_digest",
        "policy_approval_digest",
        "executor_id",
        "evaluator_id",
    }
)

ALLOWED_TRANSFORMATION_OPERATION_KEYS: frozenset[str] = frozenset(
    {
        "operator_name",
        "parameters_digest",
        "input_artifact_digests",
        "output_weights_sha256",
        "output_passport_digest",
        "seed",
        "executed_at_unix",
    }
)

ALLOWED_TRANSFORMATION_POSTCONDITIONS_KEYS: frozenset[str] = frozenset(
    {
        "structural_integrity_passed",
        "nan_or_inf_detected",
        "regression_check_passed",
        "teacher_disagreement_preserved",
        "moe_audit_passed",
    }
)

ALLOWED_TRANSFORMATION_EVIDENCE_KEYS: frozenset[str] = frozenset(
    {
        "baseline_eval_digest",
        "candidate_eval_digest",
        "growth_certificate_digest",
        "moe_audit_report_digest",
        "logs_sha256",
    }
)

ALLOWED_TRANSFORMATION_PROMOTION_KEYS: frozenset[str] = frozenset(
    {
        "decision",
        "assurance_status",
        "blocking_reasons",
        "decided_at_unix",
    }
)

REQUIRED_TRANSFORMATION_CONTRACT_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "contract_id",
        "transformation_type",
        "preconditions",
        "operation",
        "postconditions",
        "evidence",
        "promotion",
    }
)

ALLOWED_TRANSFORMATION_CONTRACT_KEYS: frozenset[str] = REQUIRED_TRANSFORMATION_CONTRACT_KEYS

# Schemas JSON congelados (JSON Schema Draft 2020-12, additionalProperties: false)
GROWTH_CERTIFICATE_JSON_SCHEMA: Mapping[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://arkhe.computer/schemas/foundry/growth-certificate.v1.schema.json",
    "title": "Arkhe Foundry GrowthCertificate v1",
    "type": "object",
    "additionalProperties": False,
    "required": sorted(REQUIRED_GROWTH_CERTIFICATE_KEYS),
    "properties": {
        "schema_version": {"const": GROWTH_CERTIFICATE_SCHEMA_VERSION},
        "certificate_id": {"type": "string", "minLength": 8, "maxLength": 128},
        "transformation_contract_id": {"type": "string", "minLength": 8, "maxLength": 128},
        "parent_model_id": {"type": "string", "minLength": 3, "maxLength": 128},
        "parent_weights_sha256": {"type": "string", "pattern": SHA256_HEX_PATTERN},
        "child_model_id": {"type": "string", "minLength": 3, "maxLength": 128},
        "child_weights_sha256": {"type": "string", "pattern": SHA256_HEX_PATTERN},
        "growth_axis": {"type": "string", "enum": [axis.value for axis in GrowthAxis]},
        "operator_name": {"type": "string", "minLength": 3, "maxLength": 128},
        "parameter_delta": {
            "type": "object",
            "additionalProperties": False,
            "required": sorted(ALLOWED_PARAMETER_DELTA_KEYS),
            "properties": {
                "parent_total_params": {"type": "integer", "minimum": 1},
                "child_total_params": {"type": "integer", "minimum": 1},
                "growth_ratio": {"type": "number", "exclusiveMinimum": 1.0},
            },
        },
        "pre_train_functional_preservation": {
            "type": "object",
            "additionalProperties": False,
            "required": sorted(ALLOWED_PRE_TRAIN_PRESERVATION_KEYS),
            "properties": {
                "probe_dataset_sha256": {"type": "string", "pattern": SHA256_HEX_PATTERN},
                "probe_sample_count": {"type": "integer", "minimum": MIN_PROBE_SAMPLE_COUNT},
                "max_abs_logit_diff": {"type": "number", "minimum": 0.0},
                "mean_kl_divergence": {"type": "number", "minimum": 0.0},
                "epsilon_logit_threshold": {"type": "number", "exclusiveMinimum": 0.0},
                "epsilon_kl_threshold": {"type": "number", "exclusiveMinimum": 0.0},
                "nan_or_inf_detected": {"type": "boolean"},
                "passed": {"type": "boolean"},
            },
        },
        "post_train_competence_retention": {
            "type": "object",
            "additionalProperties": False,
            "required": sorted(ALLOWED_POST_TRAIN_RETENTION_KEYS),
            "properties": {
                "evaluation_executed": {"type": "boolean"},
                "baseline_eval_digest": {"type": "string", "pattern": SHA256_HEX_PATTERN},
                "child_eval_digest": {"type": "string", "pattern": SHA256_HEX_PATTERN},
                "delta_vector_v": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": sorted(ALLOWED_VECTOR_V_KEYS),
                    "properties": {
                        dim: {"type": "number", "minimum": -1.0, "maximum": 1.0}
                        for dim in sorted(ALLOWED_VECTOR_V_KEYS)
                    },
                },
                "critical_regression_detected": {"type": "boolean"},
                "passed": {"type": "boolean"},
            },
        },
        "verdict": {"type": "string", "enum": [v.value for v in GrowthVerdict]},
        "evaluator_id": {"type": "string", "minLength": 3, "maxLength": 128},
        "evaluated_at_unix": {"type": "integer", "minimum": MIN_UNIX_TIMESTAMP_FOUNDRY_P2},
    },
}

TRANSFORMATION_CONTRACT_JSON_SCHEMA: Mapping[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://arkhe.computer/schemas/foundry/transformation-contract.v1.schema.json",
    "title": "Arkhe Foundry TransformationContract v1",
    "type": "object",
    "additionalProperties": False,
    "required": sorted(REQUIRED_TRANSFORMATION_CONTRACT_KEYS),
    "properties": {
        "schema_version": {"const": TRANSFORMATION_CONTRACT_SCHEMA_VERSION},
        "contract_id": {"type": "string", "minLength": 8, "maxLength": 128},
        "transformation_type": {
            "type": "string",
            "enum": [t.value for t in TransformationType],
        },
        "preconditions": {
            "type": "object",
            "additionalProperties": False,
            "required": sorted(ALLOWED_TRANSFORMATION_PRECONDITIONS_KEYS),
            "properties": {
                "source_model_ids": {
                    "type": "array",
                    "minItems": 1,
                    "uniqueItems": True,
                    "items": {"type": "string", "minLength": 3, "maxLength": 128},
                },
                "source_weights_sha256": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "pattern": SHA256_HEX_PATTERN},
                },
                "target_model_id": {"type": "string", "minLength": 3, "maxLength": 128},
                "structural_compatibility_verified": {"type": "boolean"},
                "compatibility_report_digest": {"type": "string", "pattern": SHA256_HEX_PATTERN},
                "policy_approval_digest": {"type": "string", "pattern": SHA256_HEX_PATTERN},
                "executor_id": {"type": "string", "minLength": 3, "maxLength": 128},
                "evaluator_id": {"type": "string", "minLength": 3, "maxLength": 128},
            },
        },
        "operation": {
            "type": "object",
            "additionalProperties": False,
            "required": sorted(ALLOWED_TRANSFORMATION_OPERATION_KEYS),
            "properties": {
                "operator_name": {"type": "string", "minLength": 3, "maxLength": 128},
                "parameters_digest": {"type": "string", "pattern": SHA256_HEX_PATTERN},
                "input_artifact_digests": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "pattern": SHA256_HEX_PATTERN},
                },
                "output_weights_sha256": {"type": "string", "pattern": SHA256_HEX_PATTERN},
                "output_passport_digest": {"type": "string", "pattern": SHA256_HEX_PATTERN},
                "seed": {"type": "integer", "minimum": 0},
                "executed_at_unix": {"type": "integer", "minimum": MIN_UNIX_TIMESTAMP_FOUNDRY_P2},
            },
        },
        "postconditions": {
            "type": "object",
            "additionalProperties": False,
            "required": sorted(ALLOWED_TRANSFORMATION_POSTCONDITIONS_KEYS),
            "properties": {
                "structural_integrity_passed": {"type": "boolean"},
                "nan_or_inf_detected": {"type": "boolean"},
                "regression_check_passed": {"type": "boolean"},
                "teacher_disagreement_preserved": {"type": ["boolean", "null"]},
                "moe_audit_passed": {"type": ["boolean", "null"]},
            },
        },
        "evidence": {
            "type": "object",
            "additionalProperties": False,
            "required": sorted(ALLOWED_TRANSFORMATION_EVIDENCE_KEYS),
            "properties": {
                "baseline_eval_digest": {"type": "string", "pattern": SHA256_HEX_PATTERN},
                "candidate_eval_digest": {"type": "string", "pattern": SHA256_HEX_PATTERN},
                "growth_certificate_digest": {
                    "oneOf": [
                        {"type": "string", "pattern": SHA256_HEX_PATTERN},
                        {"type": "null"},
                    ]
                },
                "moe_audit_report_digest": {
                    "oneOf": [
                        {"type": "string", "pattern": SHA256_HEX_PATTERN},
                        {"type": "null"},
                    ]
                },
                "logs_sha256": {"type": "string", "pattern": SHA256_HEX_PATTERN},
            },
        },
        "promotion": {
            "type": "object",
            "additionalProperties": False,
            "required": sorted(ALLOWED_TRANSFORMATION_PROMOTION_KEYS),
            "properties": {
                "decision": {
                    "type": "string",
                    "enum": [d.value for d in TransformationDecision],
                },
                "assurance_status": {
                    "type": "string",
                    "enum": [s.value for s in AssuranceGateStatus],
                },
                "blocking_reasons": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                },
                "decided_at_unix": {"type": "integer", "minimum": MIN_UNIX_TIMESTAMP_FOUNDRY_P2},
            },
            "if": {
                "properties": {"decision": {"const": TransformationDecision.ACCEPTED.value}},
                "required": ["decision"],
            },
            "then": {
                "properties": {
                    "assurance_status": {
                        "const": AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE.value
                    },
                    "blocking_reasons": {"maxItems": 0},
                }
            },
        },
    },
}


class GrowthCertificateValidationError(ModelArtifactManifestError):
    """Erro fail-closed na validação de `GrowthCertificate` (`ARK-M2`, `ARK-M3`, `ARK-M10`)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = REASON_INVALID_GROWTH_CERTIFICATE,
        reasons: tuple[str, ...] | None = None,
        invariant: str = MODEL_ARTIFACT_INVARIANT,
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)
        self.reasons = reasons if reasons is not None else (reason,)


class TransformationContractValidationError(ModelArtifactManifestError):
    """Erro fail-closed na validação de `TransformationContract` (`ARK-M2`, `ARK-M8`, `ARK-M10`)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = REASON_INVALID_TRANSFORMATION_CONTRACT,
        reasons: tuple[str, ...] | None = None,
        invariant: str = MODEL_ARTIFACT_INVARIANT,
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)
        self.reasons = reasons if reasons is not None else (reason,)


class ProgressiveGrowthError(ModelArtifactManifestError):
    """Erro fail-closed na execução do operador de crescimento progressivo."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
        reasons: tuple[str, ...] | None = None,
        invariant: str = "ARK-M3",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)
        self.reasons = reasons if reasons is not None else (reason,)


@dataclass(frozen=True)
class ParameterDelta:
    """Bloco fechado `parameter_delta` de `GrowthCertificate`."""

    parent_total_params: int
    child_total_params: int
    growth_ratio: float


@dataclass(frozen=True)
class PreTrainFunctionalPreservation:
    """Bloco fechado `pre_train_functional_preservation` de `GrowthCertificate`."""

    probe_dataset_sha256: str
    probe_sample_count: int
    max_abs_logit_diff: float
    mean_kl_divergence: float
    epsilon_logit_threshold: float = DEFAULT_EPSILON_LOGIT_THRESHOLD
    epsilon_kl_threshold: float = DEFAULT_EPSILON_KL_THRESHOLD
    nan_or_inf_detected: bool = False
    passed: bool = False


@dataclass(frozen=True)
class PostTrainCompetenceRetention:
    """Bloco fechado `post_train_competence_retention` de `GrowthCertificate`."""

    evaluation_executed: bool
    baseline_eval_digest: str
    child_eval_digest: str
    delta_vector_v: Mapping[str, float]
    critical_regression_detected: bool
    passed: bool


@dataclass(frozen=True)
class GrowthCertificate:
    """Contrato fechado `GrowthCertificate` (`arkhe.foundry.growth-certificate.v1`)."""

    certificate_id: str
    transformation_contract_id: str
    parent_model_id: str
    parent_weights_sha256: str
    child_model_id: str
    child_weights_sha256: str
    growth_axis: GrowthAxis | str
    operator_name: str
    parameter_delta: ParameterDelta
    pre_train_functional_preservation: PreTrainFunctionalPreservation
    post_train_competence_retention: PostTrainCompetenceRetention
    verdict: GrowthVerdict | str
    evaluator_id: str
    evaluated_at_unix: int
    schema_version: str = GROWTH_CERTIFICATE_SCHEMA_VERSION


@dataclass(frozen=True)
class TransformationPreconditions:
    """Bloco fechado `preconditions` de `TransformationContract`."""

    source_model_ids: tuple[str, ...]
    source_weights_sha256: tuple[str, ...]
    target_model_id: str
    structural_compatibility_verified: bool
    compatibility_report_digest: str
    policy_approval_digest: str
    executor_id: str
    evaluator_id: str


@dataclass(frozen=True)
class TransformationOperation:
    """Bloco fechado `operation` de `TransformationContract`."""

    operator_name: str
    parameters_digest: str
    input_artifact_digests: tuple[str, ...]
    output_weights_sha256: str
    output_passport_digest: str
    seed: int
    executed_at_unix: int


@dataclass(frozen=True)
class TransformationPostconditions:
    """Bloco fechado `postconditions` de `TransformationContract`."""

    structural_integrity_passed: bool
    nan_or_inf_detected: bool
    regression_check_passed: bool
    teacher_disagreement_preserved: bool | None = None
    moe_audit_passed: bool | None = None


@dataclass(frozen=True)
class TransformationEvidence:
    """Bloco fechado `evidence` de `TransformationContract`."""

    baseline_eval_digest: str
    candidate_eval_digest: str
    logs_sha256: str
    growth_certificate_digest: str | None = None
    moe_audit_report_digest: str | None = None


@dataclass(frozen=True)
class TransformationPromotion:
    """Bloco fechado `promotion` de `TransformationContract`."""

    decision: TransformationDecision | str
    assurance_status: AssuranceGateStatus | str
    blocking_reasons: tuple[str, ...]
    decided_at_unix: int


@dataclass(frozen=True)
class TransformationContract:
    """Contrato fechado `TransformationContract` (`arkhe.foundry.transformation-contract.v1`)."""

    contract_id: str
    transformation_type: TransformationType | str
    preconditions: TransformationPreconditions
    operation: TransformationOperation
    postconditions: TransformationPostconditions
    evidence: TransformationEvidence
    promotion: TransformationPromotion
    schema_version: str = TRANSFORMATION_CONTRACT_SCHEMA_VERSION


@dataclass(frozen=True)
class ResidualBlockWeights:
    """Pesos de um bloco residual determinístico `x + silu(x @ w_in) @ w_out`."""

    w_in: np.ndarray
    w_out: np.ndarray


@dataclass(frozen=True)
class ProgressiveGrowthModelWeights:
    """Representação determinística de pesos para crescimento progressivo (`WIDTH`/`DEPTH`)."""

    embed: np.ndarray
    blocks: tuple[ResidualBlockWeights, ...]
    lm_head: np.ndarray


@dataclass(frozen=True)
class ProgressiveGrowthExecutionResult:
    """Resultado auditável da execução do operador de crescimento progressivo."""

    parent_weights: ProgressiveGrowthModelWeights
    child_weights: ProgressiveGrowthModelWeights
    parent_weights_bytes: bytes
    child_weights_bytes: bytes
    parent_weights_sha256: str
    child_weights_sha256: str
    growth_axis: GrowthAxis
    operator_name: str
    parameters_digest: str
    parameter_delta: ParameterDelta
    pre_train_functional_preservation: PreTrainFunctionalPreservation
    seed: int


@dataclass(frozen=True)
class GrowthCrossVerificationResult:
    """Resultado da verificação cruzada em tempo constante entre artefatos da Fase 2 e Fase 1."""

    verified: bool
    growth_certificate_digest: str
    transformation_contract_digest: str
    checked_fields: tuple[str, ...]
    blocking_reasons: tuple[str, ...] = ()
    inconclusive_reasons: tuple[str, ...] = field(default_factory=tuple)


@runtime_checkable
class ProgressiveGrowthOperatorProtocol(Protocol):
    """Interface canônica para operadores determinísticos de crescimento progressivo."""

    def grow(
        self,
        parent: ProgressiveGrowthModelWeights,
        *,
        growth_axis: GrowthAxis,
        extra_d_model: int = 0,
        extra_ffn_dim: int = 0,
        extra_layers: int = 0,
        seed: int = 0,
        probe_sample_count: int = DEFAULT_PILOT_PROBE_SAMPLE_COUNT,
        epsilon_logit_threshold: float = DEFAULT_EPSILON_LOGIT_THRESHOLD,
        epsilon_kl_threshold: float = DEFAULT_EPSILON_KL_THRESHOLD,
    ) -> ProgressiveGrowthExecutionResult:
        """Aplica expansão estrutural preservadora de função e executa probe pré-treino."""
        ...


@runtime_checkable
class GrowthCertificateValidatorProtocol(Protocol):
    """Interface canônica para validação fail-closed de `GrowthCertificate`."""

    def validate(self, certificate: GrowthCertificate | Mapping[str, Any]) -> GrowthCertificate:
        """Valida estrutural e semanticamente um `GrowthCertificate` em modo fail-closed."""
        ...


@runtime_checkable
class TransformationContractValidatorProtocol(Protocol):
    """Interface canônica para validação fail-closed de `TransformationContract`."""

    def validate(
        self, contract: TransformationContract | Mapping[str, Any]
    ) -> TransformationContract:
        """Valida estrutural e semanticamente um `TransformationContract` em modo fail-closed."""
        ...


# Assinaturas públicas (implementação no Commit 2)
def init_progressive_growth_model(
    *,
    vocab_size: int = 32,
    d_model: int = 16,
    ffn_dim: int = 32,
    n_layers: int = 2,
    seed: int = 42,
) -> ProgressiveGrowthModelWeights:
    """Inicializa modelo residual determinístico para crescimento progressivo."""
    raise NotImplementedError


def count_model_parameters(model: ProgressiveGrowthModelWeights) -> int:
    """Retorna a contagem exata de parâmetros do modelo residual."""
    raise NotImplementedError


def serialize_growth_model_weights(model: ProgressiveGrowthModelWeights) -> bytes:
    """Serializa pesos de forma determinística (`ARKHE_WEIGHTS_V1`) falhando em `NaN`/`Inf`."""
    raise NotImplementedError


def compute_growth_model_weights_sha256(model: ProgressiveGrowthModelWeights) -> str:
    """Calcula `weights_sha256` determinístico dos pesos serializados."""
    raise NotImplementedError


def forward_growth_model_logits(
    model: ProgressiveGrowthModelWeights,
    token_ids: np.ndarray,
) -> np.ndarray:
    """Executa forward determinístico e retorna logits `(N, vocab_size)` em float64."""
    raise NotImplementedError


def generate_deterministic_probe_tokens(
    *,
    vocab_size: int,
    sample_count: int = DEFAULT_PILOT_PROBE_SAMPLE_COUNT,
    seed: int = 0,
) -> tuple[np.ndarray, str]:
    """Gera probe determinístico de tokens e seu digest `probe_dataset_sha256`."""
    raise NotImplementedError


def evaluate_pre_train_functional_preservation(
    parent: ProgressiveGrowthModelWeights,
    child: ProgressiveGrowthModelWeights,
    *,
    probe_tokens: np.ndarray | None = None,
    probe_dataset_sha256: str | None = None,
    probe_sample_count: int = DEFAULT_PILOT_PROBE_SAMPLE_COUNT,
    seed: int = 0,
    epsilon_logit_threshold: float = DEFAULT_EPSILON_LOGIT_THRESHOLD,
    epsilon_kl_threshold: float = DEFAULT_EPSILON_KL_THRESHOLD,
) -> PreTrainFunctionalPreservation:
    """Avalia preservação funcional pré-treino (`max_abs_logit_diff`, `mean_kl_divergence`, `NaN`/`Inf`)."""
    raise NotImplementedError


def execute_progressive_growth(
    parent: ProgressiveGrowthModelWeights,
    *,
    growth_axis: GrowthAxis | str,
    extra_d_model: int = 0,
    extra_ffn_dim: int = 0,
    extra_layers: int = 0,
    seed: int = 42,
    probe_sample_count: int = DEFAULT_PILOT_PROBE_SAMPLE_COUNT,
    epsilon_logit_threshold: float = DEFAULT_EPSILON_LOGIT_THRESHOLD,
    epsilon_kl_threshold: float = DEFAULT_EPSILON_KL_THRESHOLD,
) -> ProgressiveGrowthExecutionResult:
    """Executa operador determinístico de crescimento progressivo (`WIDTH`, `DEPTH`, `HYBRID`)."""
    raise NotImplementedError


def evaluate_post_train_competence_retention(
    *,
    evaluation_executed: bool,
    baseline_eval_digest: str,
    child_eval_digest: str,
    vector_v_input: VectorVEvaluationInput | None = None,
    tolerances: VectorVTolerances = DEFAULT_VECTOR_V_TOLERANCES,
) -> tuple[PostTrainCompetenceRetention, GrowthVerdict, tuple[str, ...]]:
    """Avalia retenção de competência pós-treino reutilizando `evaluate_vector_v` (Fase 1)."""
    raise NotImplementedError


def build_growth_certificate(
    *,
    certificate_id: str,
    transformation_contract_id: str,
    parent_model_id: str,
    child_model_id: str,
    growth_result: ProgressiveGrowthExecutionResult,
    post_train_retention: PostTrainCompetenceRetention,
    evaluator_id: str,
    evaluated_at_unix: int,
    post_train_verdict: GrowthVerdict | None = None,
) -> GrowthCertificate:
    """Constrói e valida `GrowthCertificate` fail-closed cumprindo `ARK-M2`, `ARK-M3` e `ARK-M10`."""
    raise NotImplementedError


def build_transformation_contract(
    *,
    contract_id: str,
    transformation_type: TransformationType | str,
    preconditions: TransformationPreconditions,
    operation: TransformationOperation,
    postconditions: TransformationPostconditions,
    evidence: TransformationEvidence,
    decided_at_unix: int,
    growth_certificate: GrowthCertificate | None = None,
    additional_blocking_reasons: Sequence[str] = (),
    inconclusive_reasons: Sequence[str] = (),
) -> TransformationContract:
    """Constrói e valida `TransformationContract` fail-closed com condicional de promoção."""
    raise NotImplementedError


def parse_growth_certificate_dict(data: Mapping[str, Any]) -> GrowthCertificate:
    """Desserializa e valida `GrowthCertificate` a partir de mapeamento JSON fechado."""
    raise NotImplementedError


def parse_growth_certificate_json(raw_json: str) -> GrowthCertificate:
    """Desserializa `GrowthCertificate` de JSON estrito (sem `NaN`/`±Inf` e sem campos extras)."""
    raise NotImplementedError


def growth_certificate_to_canonical_dict(certificate: GrowthCertificate) -> dict[str, Any]:
    """Serializa `GrowthCertificate` em dicionário canônico determinístico."""
    raise NotImplementedError


def compute_growth_certificate_digest(certificate: GrowthCertificate) -> str:
    """Calcula digest SHA-256 canônico JCS com domínio separado do `GrowthCertificate`."""
    raise NotImplementedError


def validate_growth_certificate(
    certificate: GrowthCertificate | Mapping[str, Any],
) -> GrowthCertificate:
    """Valida em modo fail-closed todos os invariantes de `GrowthCertificate`."""
    raise NotImplementedError


def parse_transformation_contract_dict(data: Mapping[str, Any]) -> TransformationContract:
    """Desserializa e valida `TransformationContract` a partir de mapeamento JSON fechado."""
    raise NotImplementedError


def parse_transformation_contract_json(raw_json: str) -> TransformationContract:
    """Desserializa `TransformationContract` de JSON estrito (sem `NaN`/`±Inf` e sem campos extras)."""
    raise NotImplementedError


def transformation_contract_to_canonical_dict(contract: TransformationContract) -> dict[str, Any]:
    """Serializa `TransformationContract` em dicionário canônico determinístico."""
    raise NotImplementedError


def compute_transformation_contract_digest(contract: TransformationContract) -> str:
    """Calcula digest SHA-256 canônico JCS com domínio separado do `TransformationContract`."""
    raise NotImplementedError


def validate_transformation_contract(
    contract: TransformationContract | Mapping[str, Any],
) -> TransformationContract:
    """Valida em modo fail-closed todos os invariantes de `TransformationContract`."""
    raise NotImplementedError


def verify_growth_artifacts_against_passport_and_manifest(
    *,
    growth_certificate: GrowthCertificate | Mapping[str, Any] | None,
    transformation_contract: TransformationContract | Mapping[str, Any] | None,
    model_passport: ModelPassport | None = None,
    manifest: ModelArtifactManifest | None = None,
    expected_weights_sha256: str | None = None,
) -> GrowthCrossVerificationResult:
    """Verifica em tempo constante (`hmac.compare_digest`) `GrowthCertificate`, `TransformationContract`, `ModelPassport` e `ModelArtifactManifest`."""
    raise NotImplementedError


__all__ = [
    "ALLOWED_GROWTH_CERTIFICATE_KEYS",
    "ALLOWED_PARAMETER_DELTA_KEYS",
    "ALLOWED_POST_TRAIN_RETENTION_KEYS",
    "ALLOWED_PRE_TRAIN_PRESERVATION_KEYS",
    "ALLOWED_TRANSFORMATION_CONTRACT_KEYS",
    "ALLOWED_TRANSFORMATION_EVIDENCE_KEYS",
    "ALLOWED_TRANSFORMATION_OPERATION_KEYS",
    "ALLOWED_TRANSFORMATION_POSTCONDITIONS_KEYS",
    "ALLOWED_TRANSFORMATION_PRECONDITIONS_KEYS",
    "ALLOWED_TRANSFORMATION_PROMOTION_KEYS",
    "DEFAULT_EPSILON_KL_THRESHOLD",
    "DEFAULT_EPSILON_LOGIT_THRESHOLD",
    "DEFAULT_PILOT_PROBE_SAMPLE_COUNT",
    "GROWTH_CERTIFICATE_DOMAIN",
    "GROWTH_CERTIFICATE_JSON_SCHEMA",
    "GROWTH_CERTIFICATE_SCHEMA_VERSION",
    "GROWTH_OPERATION_PARAMS_DOMAIN",
    "GROWTH_PROBE_DATASET_DOMAIN",
    "GROWTH_VERDICT_TO_ASSURANCE_STATUS",
    "MIN_PROBE_SAMPLE_COUNT",
    "MIN_UNIX_TIMESTAMP_FOUNDRY_P2",
    "REASON_EVALUATOR_NOT_INDEPENDENT",
    "REASON_EVOLVED_PASSPORT_REQUIRED",
    "REASON_GROWTH_CERTIFICATE_DIGEST_MISMATCH",
    "REASON_GROWTH_CERTIFICATE_INCONCLUSIVE",
    "REASON_GROWTH_CERTIFICATE_NOT_ACCEPTED",
    "REASON_GROWTH_EVALUATOR_MISMATCH",
    "REASON_GROWTH_EVAL_DIGEST_MISMATCH",
    "REASON_GROWTH_MODEL_ID_MISMATCH",
    "REASON_GROWTH_PARENT_LINEAGE_MISMATCH",
    "REASON_GROWTH_PASSPORT_DIGEST_MISMATCH",
    "REASON_GROWTH_WEIGHTS_SHA256_MISMATCH",
    "REASON_INVALID_GROWTH_CERTIFICATE",
    "REASON_INVALID_STRICT_JSON",
    "REASON_INVALID_TRANSFORMATION_CONTRACT",
    "REASON_MISSING_GROWTH_CERTIFICATE",
    "REASON_MISSING_TRANSFORMATION_CONTRACT",
    "REASON_NON_FINITE_GROWTH_VALUE",
    "REASON_POSTCONDITION_INTEGRITY_FAILED",
    "REASON_POSTCONDITION_NAN_OR_INF_DETECTED",
    "REASON_POSTCONDITION_REGRESSION_CHECK_FAILED",
    "REASON_POST_TRAIN_COMPETENCE_RETENTION_FAILED",
    "REASON_POST_TRAIN_CRITICAL_REGRESSION",
    "REASON_POST_TRAIN_EVALUATION_NOT_EXECUTED",
    "REASON_PRECONDITION_COMPATIBILITY_NOT_VERIFIED",
    "REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED",
    "REASON_PRE_TRAIN_KL_DIVERGENCE_EXCEEDED",
    "REASON_PRE_TRAIN_LOGIT_DIFF_EXCEEDED",
    "REASON_PRE_TRAIN_NAN_OR_INF_DETECTED",
    "REASON_SILENT_IDENTITY_MUTATION",
    "REASON_SILENT_WEIGHTS_MUTATION",
    "REASON_TRANSFORMATION_CONTRACT_ID_MISMATCH",
    "REASON_TRANSFORMATION_CONTRACT_INCONCLUSIVE",
    "REASON_TRANSFORMATION_CONTRACT_NOT_ACCEPTED",
    "REASON_TRANSFORMATION_PROMOTION_INCONSISTENT",
    "REASON_UNKNOWN_GROWTH_CERTIFICATE_KEYS",
    "REASON_UNKNOWN_TRANSFORMATION_CONTRACT_KEYS",
    "REQUIRED_GROWTH_CERTIFICATE_KEYS",
    "REQUIRED_TRANSFORMATION_CONTRACT_KEYS",
    "SHA256_HEX_PATTERN",
    "TRANSFORMATION_CONTRACT_DOMAIN",
    "TRANSFORMATION_CONTRACT_JSON_SCHEMA",
    "TRANSFORMATION_CONTRACT_SCHEMA_VERSION",
    "TRANSFORMATION_DECISION_TO_ASSURANCE_STATUS",
    "GrowthAxis",
    "GrowthCertificate",
    "GrowthCertificateValidationError",
    "GrowthCertificateValidatorProtocol",
    "GrowthCrossVerificationResult",
    "GrowthVerdict",
    "ParameterDelta",
    "PostTrainCompetenceRetention",
    "PreTrainFunctionalPreservation",
    "ProgressiveGrowthError",
    "ProgressiveGrowthExecutionResult",
    "ProgressiveGrowthModelWeights",
    "ProgressiveGrowthOperatorProtocol",
    "ResidualBlockWeights",
    "TransformationContract",
    "TransformationContractValidationError",
    "TransformationContractValidatorProtocol",
    "TransformationDecision",
    "TransformationEvidence",
    "TransformationOperation",
    "TransformationPostconditions",
    "TransformationPreconditions",
    "TransformationPromotion",
    "TransformationType",
    "build_growth_certificate",
    "build_transformation_contract",
    "compute_growth_certificate_digest",
    "compute_growth_model_weights_sha256",
    "compute_transformation_contract_digest",
    "count_model_parameters",
    "evaluate_post_train_competence_retention",
    "evaluate_pre_train_functional_preservation",
    "execute_progressive_growth",
    "forward_growth_model_logits",
    "generate_deterministic_probe_tokens",
    "growth_certificate_to_canonical_dict",
    "init_progressive_growth_model",
    "parse_growth_certificate_dict",
    "parse_growth_certificate_json",
    "parse_transformation_contract_dict",
    "parse_transformation_contract_json",
    "serialize_growth_model_weights",
    "transformation_contract_to_canonical_dict",
    "validate_growth_certificate",
    "validate_transformation_contract",
    "verify_growth_artifacts_against_passport_and_manifest",
]
