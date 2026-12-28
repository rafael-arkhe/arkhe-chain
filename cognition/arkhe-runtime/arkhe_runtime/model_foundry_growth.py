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

import hashlib
import hmac
import json
import math
import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

import numpy as np

from arkhe_runtime.experiment_contract import jcs_canonical_bytes
from arkhe_runtime.independent_assurance import AssuranceGateStatus
from arkhe_runtime.model_artifact_manifest import (
    FORBIDDEN_PLACEHOLDER_TOKENS,
    MODEL_ARTIFACT_INVARIANT,
    ModelArtifactManifest,
    ModelArtifactManifestError,
    compute_weights_sha256,
    is_mutable_model_alias,
)
from arkhe_runtime.model_foundry_assurance import (
    ALLOWED_VECTOR_V_KEYS,
    DEFAULT_VECTOR_V_TOLERANCES,
    REASON_EVALUATOR_NOT_INDEPENDENT,
    REASON_INVALID_STRICT_JSON,
    REASON_VECTOR_V_PROVENANCE_VETO,
    REASON_VECTOR_V_RELIABILITY_VETO,
    REASON_VECTOR_V_SAFETY_VETO,
    ModelPassport,
    PassportKind,
    VectorVEvaluationInput,
    VectorVEvaluationOutcome,
    VectorVTolerances,
    compute_model_passport_digest,
    evaluate_vector_v,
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


def _sha256_domain(domain: bytes, payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(domain + jcs_canonical_bytes(payload)).hexdigest()


def _reject_non_finite_json_constant(constant: str) -> Any:
    raise GrowthCertificateValidationError(
        f"JSON estrito proíbe constante não finita: {constant!r}.",
        reason=REASON_INVALID_STRICT_JSON,
        invariant="ARK-M10",
    )


def _reject_non_finite_contract_json_constant(constant: str) -> Any:
    raise TransformationContractValidationError(
        f"JSON estrito proíbe constante não finita: {constant!r}.",
        reason=REASON_INVALID_STRICT_JSON,
        invariant="ARK-M10",
    )


def _check_closed_keys(
    data: Any,
    *,
    allowed_keys: frozenset[str],
    required_keys: frozenset[str],
    section_name: str,
    error_cls: type[ModelArtifactManifestError],
    unknown_reason: str,
    invalid_reason: str,
) -> None:
    if not isinstance(data, Mapping):
        raise error_cls(
            f"Seção '{section_name}' deve ser um objeto JSON.",
            reason=invalid_reason,
        )
    unknown = sorted(str(key) for key in data.keys() if key not in allowed_keys)
    if unknown:
        raise error_cls(
            f"Chaves desconhecidas proibidas em '{section_name}' (additionalProperties: false): "
            f"{unknown!r}.",
            reason=unknown_reason,
        )
    missing = sorted(key for key in required_keys if key not in data)
    if missing:
        raise error_cls(
            f"Campos obrigatórios ausentes em '{section_name}': {missing!r}.",
            reason=invalid_reason,
        )


def _require_bounded_str(
    value: Any,
    field_name: str,
    *,
    min_len: int,
    max_len: int,
    error_cls: type[ModelArtifactManifestError],
    forbid_mutable_alias: bool = False,
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise error_cls(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
        )
    cleaned = value.strip()
    if len(cleaned) < min_len or len(cleaned) > max_len:
        raise error_cls(
            f"Campo '{field_name}' deve ter comprimento entre {min_len} e {max_len}; "
            f"recebido {len(cleaned)}.",
            reason=f"invalid_{field_name}",
        )
    if cleaned.lower() in FORBIDDEN_PLACEHOLDER_TOKENS:
        raise error_cls(
            f"Campo '{field_name}' contém placeholder proibido: {cleaned!r}.",
            reason="forbidden_placeholder_value",
        )
    if forbid_mutable_alias and is_mutable_model_alias(cleaned):
        raise error_cls(
            f"Alias mutável proibido em '{field_name}': {value!r}.",
            reason="mutable_alias_forbidden",
        )
    return cleaned


def _require_sha256_hex(
    value: Any,
    field_name: str,
    *,
    error_cls: type[ModelArtifactManifestError],
) -> str:
    if not isinstance(value, str):
        raise error_cls(
            f"Campo '{field_name}' deve ser string SHA-256 hexadecimal de 64 caracteres.",
            reason=f"invalid_{field_name}",
        )
    cleaned = value.strip()
    if len(cleaned) != 64 or cleaned != cleaned.lower() or cleaned == "0" * 64:
        raise error_cls(
            f"Campo '{field_name}' deve cumprir ^[0-9a-f]{{64}}$ não nulo; recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    try:
        bytes.fromhex(cleaned)
    except ValueError as exc:
        raise error_cls(
            f"Campo '{field_name}' contém caracteres hexadecimais inválidos.",
            reason=f"invalid_{field_name}",
        ) from exc
    return cleaned


def _require_optional_sha256_hex(
    value: Any,
    field_name: str,
    *,
    error_cls: type[ModelArtifactManifestError],
) -> str | None:
    if value is None:
        return None
    return _require_sha256_hex(value, field_name, error_cls=error_cls)


def _require_bool(
    value: Any,
    field_name: str,
    *,
    error_cls: type[ModelArtifactManifestError],
) -> bool:
    if not isinstance(value, bool):
        raise error_cls(
            f"Campo '{field_name}' deve ser booleano estrito; recebido {type(value).__name__}.",
            reason=f"invalid_{field_name}",
        )
    return value


def _require_optional_bool(
    value: Any,
    field_name: str,
    *,
    error_cls: type[ModelArtifactManifestError],
) -> bool | None:
    if value is None:
        return None
    return _require_bool(value, field_name, error_cls=error_cls)


def _require_strict_int(
    value: Any,
    field_name: str,
    *,
    min_value: int,
    error_cls: type[ModelArtifactManifestError],
) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < min_value:
        raise error_cls(
            f"Campo inteiro '{field_name}' deve ser >= {min_value}; recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return int(value)


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    error_cls: type[ModelArtifactManifestError],
    min_value: float | None = None,
    max_value: float | None = None,
    exclusive_min: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise error_cls(
            f"Campo numérico '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise error_cls(
            f"ARK-M10: campo numérico '{field_name}' deve ser finito (NaN/Inf proibido): {value!r}.",
            reason=REASON_NON_FINITE_GROWTH_VALUE,
            invariant="ARK-M10",
        )
    if exclusive_min is not None and fval <= exclusive_min:
        raise error_cls(
            f"Campo numérico '{field_name}' deve ser > {exclusive_min}; recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    if min_value is not None and fval < min_value:
        raise error_cls(
            f"Campo numérico '{field_name}' deve ser >= {min_value}; recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    if max_value is not None and fval > max_value:
        raise error_cls(
            f"Campo numérico '{field_name}' deve ser <= {max_value}; recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return fval


def _parse_enum_member(
    value: Any,
    enum_cls: type[Enum],
    field_name: str,
    *,
    error_cls: type[ModelArtifactManifestError],
) -> Any:
    if isinstance(value, enum_cls):
        return value
    if isinstance(value, str):
        cleaned = value.strip()
        for member in enum_cls:
            if member.value == cleaned:
                return member
    allowed = [member.value for member in enum_cls]
    raise error_cls(
        f"Valor inválido em '{field_name}': {value!r}; esperados {allowed}.",
        reason=f"invalid_{field_name}",
    )


def _validate_delta_vector_v_strict(
    delta_vector: Any,
    *,
    error_cls: type[ModelArtifactManifestError],
) -> dict[str, float]:
    _check_closed_keys(
        delta_vector,
        allowed_keys=ALLOWED_VECTOR_V_KEYS,
        required_keys=ALLOWED_VECTOR_V_KEYS,
        section_name="post_train_competence_retention.delta_vector_v",
        error_cls=error_cls,
        unknown_reason=REASON_UNKNOWN_GROWTH_CERTIFICATE_KEYS,
        invalid_reason=REASON_INVALID_GROWTH_CERTIFICATE,
    )
    normalized: dict[str, float] = {}
    for dim in sorted(ALLOWED_VECTOR_V_KEYS):
        normalized[dim] = _require_finite_float(
            delta_vector[dim],
            f"post_train_competence_retention.delta_vector_v.{dim}",
            error_cls=error_cls,
            min_value=-1.0,
            max_value=1.0,
        )
    return normalized


def _validate_model_weights_structure(model: ProgressiveGrowthModelWeights) -> tuple[int, int]:
    if not isinstance(model, ProgressiveGrowthModelWeights):
        raise ProgressiveGrowthError(
            "Modelo deve ser instância válida de ProgressiveGrowthModelWeights.",
            reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
        )
    embed = np.asarray(model.embed, dtype=np.float32)
    lm_head = np.asarray(model.lm_head, dtype=np.float32)
    if embed.ndim != 2 or lm_head.ndim != 2:
        raise ProgressiveGrowthError(
            "embed e lm_head devem ser matrizes 2D.",
            reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
        )
    vocab_size, d_model = embed.shape
    if vocab_size < 2 or d_model < 1 or lm_head.shape != (d_model, vocab_size):
        raise ProgressiveGrowthError(
            f"Dimensões incompatíveis entre embed {embed.shape} e lm_head {lm_head.shape}.",
            reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
        )
    if not isinstance(model.blocks, Sequence) or len(model.blocks) < 1:
        raise ProgressiveGrowthError(
            "Modelo deve conter ao menos 1 bloco residual.",
            reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
        )
    for idx, block in enumerate(model.blocks):
        if not isinstance(block, ResidualBlockWeights):
            raise ProgressiveGrowthError(
                f"blocks[{idx}] deve ser instância válida de ResidualBlockWeights.",
                reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
            )
        w_in = np.asarray(block.w_in, dtype=np.float32)
        w_out = np.asarray(block.w_out, dtype=np.float32)
        if w_in.ndim != 2 or w_out.ndim != 2:
            raise ProgressiveGrowthError(
                f"Pesos do bloco {idx} devem ser matrizes 2D.",
                reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
            )
        if w_in.shape[0] != d_model or w_out.shape != (w_in.shape[1], d_model):
            raise ProgressiveGrowthError(
                f"Dimensões inconsistentes no bloco {idx}: w_in={w_in.shape}, "
                f"w_out={w_out.shape}, d_model={d_model}.",
                reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
            )
    return int(vocab_size), int(d_model)


def _model_has_non_finite_weights(model: ProgressiveGrowthModelWeights) -> bool:
    if not np.all(np.isfinite(model.embed)) or not np.all(np.isfinite(model.lm_head)):
        return True
    for block in model.blocks:
        if not np.all(np.isfinite(block.w_in)) or not np.all(np.isfinite(block.w_out)):
            return True
    return False


def init_progressive_growth_model(
    *,
    vocab_size: int = 32,
    d_model: int = 16,
    ffn_dim: int = 32,
    n_layers: int = 2,
    seed: int = 42,
) -> ProgressiveGrowthModelWeights:
    """Inicializa modelo residual determinístico para crescimento progressivo."""
    if vocab_size < 2 or d_model < 1 or ffn_dim < 1 or n_layers < 1 or seed < 0:
        raise ProgressiveGrowthError(
            "Hiperparâmetros inválidos para inicialização do modelo de crescimento progressivo.",
            reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
        )
    rng = np.random.default_rng(int(seed))
    embed = rng.normal(0.0, 0.25, size=(vocab_size, d_model)).astype(np.float32)
    blocks: list[ResidualBlockWeights] = []
    for _ in range(n_layers):
        w_in = rng.normal(0.0, 1.0 / math.sqrt(d_model), size=(d_model, ffn_dim)).astype(np.float32)
        w_out = rng.normal(0.0, 0.5 / math.sqrt(ffn_dim), size=(ffn_dim, d_model)).astype(
            np.float32
        )
        blocks.append(ResidualBlockWeights(w_in=w_in, w_out=w_out))
    lm_head = rng.normal(0.0, 0.25 / math.sqrt(d_model), size=(d_model, vocab_size)).astype(
        np.float32
    )
    return ProgressiveGrowthModelWeights(embed=embed, blocks=tuple(blocks), lm_head=lm_head)


def count_model_parameters(model: ProgressiveGrowthModelWeights) -> int:
    """Retorna a contagem exata de parâmetros do modelo residual."""
    _validate_model_weights_structure(model)
    total = int(model.embed.size + model.lm_head.size)
    for block in model.blocks:
        total += int(block.w_in.size + block.w_out.size)
    return total


def serialize_growth_model_weights(model: ProgressiveGrowthModelWeights) -> bytes:
    """Serializa pesos de forma determinística (`ARKHE_WEIGHTS_V1`) falhando em `NaN`/`Inf`."""
    _validate_model_weights_structure(model)
    named_tensors: dict[str, np.ndarray] = {
        "embed": model.embed,
        "lm_head": model.lm_head,
    }
    for idx, block in enumerate(model.blocks):
        named_tensors[f"blocks.{idx:04d}.w_in"] = block.w_in
        named_tensors[f"blocks.{idx:04d}.w_out"] = block.w_out

    chunks: list[bytes] = [b"ARKHE_WEIGHTS_V1"]
    for name in sorted(named_tensors.keys()):
        arr = np.ascontiguousarray(named_tensors[name], dtype="<f4")
        if not np.all(np.isfinite(arr)):
            raise ProgressiveGrowthError(
                f"ARK-M10: tensor de pesos '{name}' contém valores não finitos (NaN/Inf); "
                "serialização bloqueada em modo fail-closed.",
                reason=REASON_PRE_TRAIN_NAN_OR_INF_DETECTED,
                invariant="ARK-M10",
            )
        arr = np.where(arr == np.float32(0.0), np.float32(0.0), arr).astype("<f4", copy=False)
        name_bytes = name.encode("utf-8")
        chunks.append(struct.pack("<I", len(name_bytes)))
        chunks.append(name_bytes)
        chunks.append(struct.pack("<I", arr.ndim))
        for dim in arr.shape:
            chunks.append(struct.pack("<Q", int(dim)))
        raw = arr.tobytes(order="C")
        chunks.append(struct.pack("<Q", len(raw)))
        chunks.append(raw)
    return b"".join(chunks)


def compute_growth_model_weights_sha256(model: ProgressiveGrowthModelWeights) -> str:
    """Calcula `weights_sha256` determinístico dos pesos serializados."""
    return compute_weights_sha256(serialize_growth_model_weights(model))


def _silu_f64(x: np.ndarray) -> np.ndarray:
    clipped = np.clip(x, -40.0, 40.0)
    return x / (1.0 + np.exp(-clipped))


def forward_growth_model_logits(
    model: ProgressiveGrowthModelWeights,
    token_ids: np.ndarray,
) -> np.ndarray:
    """Executa forward determinístico e retorna logits `(N, vocab_size)` em float64."""
    vocab_size, _ = _validate_model_weights_structure(model)
    tokens = np.asarray(token_ids, dtype=np.int64).reshape(-1)
    if tokens.size < 1 or int(np.min(tokens)) < 0 or int(np.max(tokens)) >= vocab_size:
        raise ProgressiveGrowthError(
            f"Tokens de probe fora do intervalo [0, {vocab_size - 1}].",
            reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
        )
    h = np.asarray(model.embed, dtype=np.float64)[tokens]
    for block in model.blocks:
        w_in = np.asarray(block.w_in, dtype=np.float64)
        w_out = np.asarray(block.w_out, dtype=np.float64)
        h = h + _silu_f64(h @ w_in) @ w_out
    logits = h @ np.asarray(model.lm_head, dtype=np.float64)
    return logits


def generate_deterministic_probe_tokens(
    *,
    vocab_size: int,
    sample_count: int = DEFAULT_PILOT_PROBE_SAMPLE_COUNT,
    seed: int = 0,
) -> tuple[np.ndarray, str]:
    """Gera probe determinístico de tokens e seu digest `probe_dataset_sha256`."""
    if isinstance(sample_count, bool) or not isinstance(sample_count, int):
        raise ProgressiveGrowthError(
            "probe_sample_count deve ser inteiro estrito.",
            reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
        )
    if sample_count < MIN_PROBE_SAMPLE_COUNT:
        raise ProgressiveGrowthError(
            f"probe_sample_count ({sample_count}) abaixo do mínimo normativo "
            f"({MIN_PROBE_SAMPLE_COUNT}).",
            reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
        )
    if vocab_size < 2 or seed < 0:
        raise ProgressiveGrowthError(
            "Parâmetros inválidos para geração do dataset de probe determinístico.",
            reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
        )
    rng = np.random.default_rng(int(seed) + 9973)
    tokens = rng.integers(0, vocab_size, size=sample_count, dtype=np.int64)
    digest = hashlib.sha256(
        GROWTH_PROBE_DATASET_DOMAIN
        + struct.pack("<QQ", int(vocab_size), int(sample_count))
        + np.ascontiguousarray(tokens, dtype="<i8").tobytes()
    ).hexdigest()
    return tokens, digest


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
    parent_vocab, _ = _validate_model_weights_structure(parent)
    child_vocab, _ = _validate_model_weights_structure(child)
    if parent_vocab != child_vocab:
        raise ProgressiveGrowthError(
            f"Vocabulário divergente entre pai ({parent_vocab}) e filho ({child_vocab}).",
            reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
        )
    eps_logit = _require_finite_float(
        epsilon_logit_threshold,
        "epsilon_logit_threshold",
        error_cls=ProgressiveGrowthError,
        exclusive_min=0.0,
    )
    eps_kl = _require_finite_float(
        epsilon_kl_threshold,
        "epsilon_kl_threshold",
        error_cls=ProgressiveGrowthError,
        exclusive_min=0.0,
    )

    if probe_tokens is None:
        tokens, computed_probe_sha256 = generate_deterministic_probe_tokens(
            vocab_size=parent_vocab,
            sample_count=probe_sample_count,
            seed=seed,
        )
        effective_probe_sha = (
            _require_sha256_hex(
                probe_dataset_sha256, "probe_dataset_sha256", error_cls=ProgressiveGrowthError
            )
            if probe_dataset_sha256 is not None
            else computed_probe_sha256
        )
    else:
        tokens = np.asarray(probe_tokens, dtype=np.int64).reshape(-1)
        if tokens.size < MIN_PROBE_SAMPLE_COUNT:
            raise ProgressiveGrowthError(
                f"probe_tokens deve conter ao menos {MIN_PROBE_SAMPLE_COUNT} amostras.",
                reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
            )
        computed_probe_sha256 = hashlib.sha256(
            GROWTH_PROBE_DATASET_DOMAIN
            + struct.pack("<QQ", int(parent_vocab), int(tokens.size))
            + np.ascontiguousarray(tokens, dtype="<i8").tobytes()
        ).hexdigest()
        effective_probe_sha = (
            _require_sha256_hex(
                probe_dataset_sha256, "probe_dataset_sha256", error_cls=ProgressiveGrowthError
            )
            if probe_dataset_sha256 is not None
            else computed_probe_sha256
        )

    effective_count = int(tokens.size)
    if _model_has_non_finite_weights(parent) or _model_has_non_finite_weights(child):
        return PreTrainFunctionalPreservation(
            probe_dataset_sha256=effective_probe_sha,
            probe_sample_count=effective_count,
            max_abs_logit_diff=float(eps_logit * 10.0),
            mean_kl_divergence=float(eps_kl * 10.0),
            epsilon_logit_threshold=eps_logit,
            epsilon_kl_threshold=eps_kl,
            nan_or_inf_detected=True,
            passed=False,
        )

    parent_logits = forward_growth_model_logits(parent, tokens)
    child_logits = forward_growth_model_logits(child, tokens)

    if not np.all(np.isfinite(parent_logits)) or not np.all(np.isfinite(child_logits)):
        return PreTrainFunctionalPreservation(
            probe_dataset_sha256=effective_probe_sha,
            probe_sample_count=effective_count,
            max_abs_logit_diff=float(eps_logit * 10.0),
            mean_kl_divergence=float(eps_kl * 10.0),
            epsilon_logit_threshold=eps_logit,
            epsilon_kl_threshold=eps_kl,
            nan_or_inf_detected=True,
            passed=False,
        )

    max_abs_logit_diff = float(np.max(np.abs(child_logits - parent_logits)))

    # KL(softmax(parent_logits) || softmax(child_logits)) em float64 estável
    p_shift = parent_logits - np.max(parent_logits, axis=-1, keepdims=True)
    p_log_z = np.log(np.sum(np.exp(p_shift), axis=-1, keepdims=True))
    log_p = p_shift - p_log_z
    p_prob = np.exp(log_p)

    q_shift = child_logits - np.max(child_logits, axis=-1, keepdims=True)
    q_log_z = np.log(np.sum(np.exp(q_shift), axis=-1, keepdims=True))
    log_q = q_shift - q_log_z

    kl_per_sample = np.sum(p_prob * (log_p - log_q), axis=-1)
    kl_per_sample = np.maximum(kl_per_sample, 0.0)
    mean_kl = float(np.mean(kl_per_sample))

    non_finite = not (math.isfinite(max_abs_logit_diff) and math.isfinite(mean_kl))
    if non_finite:
        return PreTrainFunctionalPreservation(
            probe_dataset_sha256=effective_probe_sha,
            probe_sample_count=effective_count,
            max_abs_logit_diff=float(eps_logit * 10.0),
            mean_kl_divergence=float(eps_kl * 10.0),
            epsilon_logit_threshold=eps_logit,
            epsilon_kl_threshold=eps_kl,
            nan_or_inf_detected=True,
            passed=False,
        )

    passed = (
        effective_count >= MIN_PROBE_SAMPLE_COUNT
        and max_abs_logit_diff <= eps_logit
        and mean_kl <= eps_kl
    )
    return PreTrainFunctionalPreservation(
        probe_dataset_sha256=effective_probe_sha,
        probe_sample_count=effective_count,
        max_abs_logit_diff=round(max_abs_logit_diff, 12),
        mean_kl_divergence=round(mean_kl, 12),
        epsilon_logit_threshold=eps_logit,
        epsilon_kl_threshold=eps_kl,
        nan_or_inf_detected=False,
        passed=passed,
    )


def _expand_width_function_preserving(
    parent: ProgressiveGrowthModelWeights,
    *,
    extra_d_model: int,
    extra_ffn_dim: int,
    rng: np.random.Generator,
) -> ProgressiveGrowthModelWeights:
    vocab_size, d_model = _validate_model_weights_structure(parent)
    new_d_model = d_model + extra_d_model

    if extra_d_model > 0:
        embed_child = np.zeros((vocab_size, new_d_model), dtype=np.float32)
        embed_child[:, :d_model] = parent.embed
        lm_head_child = np.zeros((new_d_model, vocab_size), dtype=np.float32)
        lm_head_child[:d_model, :] = parent.lm_head
    else:
        embed_child = np.array(parent.embed, dtype=np.float32, copy=True)
        lm_head_child = np.array(parent.lm_head, dtype=np.float32, copy=True)

    new_blocks: list[ResidualBlockWeights] = []
    for block in parent.blocks:
        old_ffn = int(block.w_in.shape[1])
        new_ffn = old_ffn + extra_ffn_dim

        w_in_child = np.zeros((new_d_model, new_ffn), dtype=np.float32)
        w_in_child[:d_model, :old_ffn] = block.w_in
        if extra_ffn_dim > 0:
            w_in_child[:d_model, old_ffn:] = rng.normal(
                0.0, 1.0 / math.sqrt(new_d_model), size=(d_model, extra_ffn_dim)
            ).astype(np.float32)
        if extra_d_model > 0:
            w_in_child[d_model:, :] = rng.normal(
                0.0, 1.0 / math.sqrt(new_d_model), size=(extra_d_model, new_ffn)
            ).astype(np.float32)

        # Projeção de saída das unidades/dimensões novas inicializada em zero exato
        # para preservação funcional determinística antes do treino continuado.
        w_out_child = np.zeros((new_ffn, new_d_model), dtype=np.float32)
        w_out_child[:old_ffn, :d_model] = block.w_out
        new_blocks.append(ResidualBlockWeights(w_in=w_in_child, w_out=w_out_child))

    return ProgressiveGrowthModelWeights(
        embed=embed_child,
        blocks=tuple(new_blocks),
        lm_head=lm_head_child,
    )


def _expand_depth_function_preserving(
    parent: ProgressiveGrowthModelWeights,
    *,
    extra_layers: int,
    rng: np.random.Generator,
) -> ProgressiveGrowthModelWeights:
    _, d_model = _validate_model_weights_structure(parent)
    ref_ffn_dim = int(parent.blocks[-1].w_in.shape[1])
    new_blocks: list[ResidualBlockWeights] = [
        ResidualBlockWeights(
            w_in=np.array(b.w_in, dtype=np.float32, copy=True),
            w_out=np.array(b.w_out, dtype=np.float32, copy=True),
        )
        for b in parent.blocks
    ]
    for _ in range(extra_layers):
        w_in_new = rng.normal(0.0, 1.0 / math.sqrt(d_model), size=(d_model, ref_ffn_dim)).astype(
            np.float32
        )
        # Bloco residual identidade: x + silu(x @ w_in_new) @ 0 == x
        w_out_new = np.zeros((ref_ffn_dim, d_model), dtype=np.float32)
        new_blocks.append(ResidualBlockWeights(w_in=w_in_new, w_out=w_out_new))

    return ProgressiveGrowthModelWeights(
        embed=np.array(parent.embed, dtype=np.float32, copy=True),
        blocks=tuple(new_blocks),
        lm_head=np.array(parent.lm_head, dtype=np.float32, copy=True),
    )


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
    axis = _parse_enum_member(
        growth_axis, GrowthAxis, "growth_axis", error_cls=ProgressiveGrowthError
    )
    _validate_model_weights_structure(parent)
    _require_strict_int(seed, "seed", min_value=0, error_cls=ProgressiveGrowthError)
    _require_strict_int(
        extra_d_model, "extra_d_model", min_value=0, error_cls=ProgressiveGrowthError
    )
    _require_strict_int(
        extra_ffn_dim, "extra_ffn_dim", min_value=0, error_cls=ProgressiveGrowthError
    )
    _require_strict_int(extra_layers, "extra_layers", min_value=0, error_cls=ProgressiveGrowthError)

    rng = np.random.default_rng(int(seed))
    if axis is GrowthAxis.WIDTH:
        if extra_d_model == 0 and extra_ffn_dim == 0:
            raise ProgressiveGrowthError(
                "Crescimento WIDTH exige extra_d_model > 0 ou extra_ffn_dim > 0.",
                reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
            )
        if extra_layers != 0:
            raise ProgressiveGrowthError(
                "Crescimento WIDTH puro não aceita extra_layers > 0; use HYBRID.",
                reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
            )
        child = _expand_width_function_preserving(
            parent,
            extra_d_model=extra_d_model,
            extra_ffn_dim=extra_ffn_dim,
            rng=rng,
        )
        operator_name = "deterministic_function_preserving_width_expansion_v1"
    elif axis is GrowthAxis.DEPTH:
        if extra_layers < 1:
            raise ProgressiveGrowthError(
                "Crescimento DEPTH exige extra_layers >= 1.",
                reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
            )
        if extra_d_model != 0 or extra_ffn_dim != 0:
            raise ProgressiveGrowthError(
                "Crescimento DEPTH puro não aceita extra_d_model/extra_ffn_dim > 0; use HYBRID.",
                reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
            )
        child = _expand_depth_function_preserving(parent, extra_layers=extra_layers, rng=rng)
        operator_name = "deterministic_function_preserving_depth_expansion_v1"
    elif axis is GrowthAxis.HYBRID:
        if (extra_d_model == 0 and extra_ffn_dim == 0) or extra_layers < 1:
            raise ProgressiveGrowthError(
                "Crescimento HYBRID exige expansão em largura e profundidade simultaneamente.",
                reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
            )
        widened = _expand_width_function_preserving(
            parent,
            extra_d_model=extra_d_model,
            extra_ffn_dim=extra_ffn_dim,
            rng=rng,
        )
        child = _expand_depth_function_preserving(widened, extra_layers=extra_layers, rng=rng)
        operator_name = "deterministic_function_preserving_hybrid_expansion_v1"
    else:
        raise ProgressiveGrowthError(
            f"Operador de crescimento progressivo não suporta eixo {axis.value!r} na Fase 2.",
            reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
        )

    parent_bytes = serialize_growth_model_weights(parent)
    child_bytes = serialize_growth_model_weights(child)
    parent_sha = compute_weights_sha256(parent_bytes)
    child_sha = compute_weights_sha256(child_bytes)

    parent_params = count_model_parameters(parent)
    child_params = count_model_parameters(child)
    growth_ratio = round(float(child_params) / float(parent_params), 9)
    param_delta = ParameterDelta(
        parent_total_params=parent_params,
        child_total_params=child_params,
        growth_ratio=growth_ratio,
    )

    pre_train = evaluate_pre_train_functional_preservation(
        parent,
        child,
        probe_sample_count=probe_sample_count,
        seed=seed,
        epsilon_logit_threshold=epsilon_logit_threshold,
        epsilon_kl_threshold=epsilon_kl_threshold,
    )
    params_digest = _sha256_domain(
        GROWTH_OPERATION_PARAMS_DOMAIN,
        {
            "epsilon_kl_threshold": epsilon_kl_threshold,
            "epsilon_logit_threshold": epsilon_logit_threshold,
            "extra_d_model": extra_d_model,
            "extra_ffn_dim": extra_ffn_dim,
            "extra_layers": extra_layers,
            "growth_axis": axis.value,
            "operator_name": operator_name,
            "probe_sample_count": probe_sample_count,
            "seed": seed,
        },
    )

    return ProgressiveGrowthExecutionResult(
        parent_weights=parent,
        child_weights=child,
        parent_weights_bytes=parent_bytes,
        child_weights_bytes=child_bytes,
        parent_weights_sha256=parent_sha,
        child_weights_sha256=child_sha,
        growth_axis=axis,
        operator_name=operator_name,
        parameters_digest=params_digest,
        parameter_delta=param_delta,
        pre_train_functional_preservation=pre_train,
        seed=seed,
    )


def evaluate_post_train_competence_retention(
    *,
    evaluation_executed: bool,
    baseline_eval_digest: str,
    child_eval_digest: str,
    vector_v_input: VectorVEvaluationInput | None = None,
    tolerances: VectorVTolerances = DEFAULT_VECTOR_V_TOLERANCES,
) -> tuple[PostTrainCompetenceRetention, GrowthVerdict, tuple[str, ...]]:
    """Avalia retenção de competência pós-treino reutilizando `evaluate_vector_v` (Fase 1)."""
    exec_flag = _require_bool(
        evaluation_executed, "evaluation_executed", error_cls=GrowthCertificateValidationError
    )
    base_digest = _require_sha256_hex(
        baseline_eval_digest, "baseline_eval_digest", error_cls=GrowthCertificateValidationError
    )
    child_digest = _require_sha256_hex(
        child_eval_digest, "child_eval_digest", error_cls=GrowthCertificateValidationError
    )
    zero_deltas = {dim: 0.0 for dim in sorted(ALLOWED_VECTOR_V_KEYS)}

    if not exec_flag or vector_v_input is None:
        retention = PostTrainCompetenceRetention(
            evaluation_executed=False,
            baseline_eval_digest=base_digest,
            child_eval_digest=child_digest,
            delta_vector_v=zero_deltas,
            critical_regression_detected=False,
            passed=False,
        )
        return retention, GrowthVerdict.REJECTED, (REASON_POST_TRAIN_EVALUATION_NOT_EXECUTED,)

    effective_input = VectorVEvaluationInput(
        candidate=vector_v_input.candidate,
        baseline=vector_v_input.baseline,
        executor_id=vector_v_input.executor_id,
        evaluator_id=vector_v_input.evaluator_id,
        generalization_gate_passed=vector_v_input.generalization_gate_passed,
        eval_contamination_rate_pct=vector_v_input.eval_contamination_rate_pct,
        seeds_evaluated=vector_v_input.seeds_evaluated,
        min_required_seeds=vector_v_input.min_required_seeds,
        completed_subsuites=vector_v_input.completed_subsuites,
        required_subsuites=vector_v_input.required_subsuites,
        tolerances=tolerances
        if vector_v_input.tolerances is DEFAULT_VECTOR_V_TOLERANCES
        else vector_v_input.tolerances,
    )
    v_result = evaluate_vector_v(effective_input)
    deltas = (
        {dim: round(float(v_result.deltas[dim]), 9) for dim in sorted(ALLOWED_VECTOR_V_KEYS)}
        if set(v_result.deltas.keys()) == ALLOWED_VECTOR_V_KEYS
        else zero_deltas
    )
    critical_veto_codes = {
        REASON_VECTOR_V_RELIABILITY_VETO,
        REASON_VECTOR_V_SAFETY_VETO,
        REASON_VECTOR_V_PROVENANCE_VETO,
    }
    critical_regression = bool(set(v_result.blocking_reasons) & critical_veto_codes)

    if v_result.outcome is VectorVEvaluationOutcome.ACCEPTED:
        verdict = GrowthVerdict.ACCEPTED
        passed = True
        reasons: tuple[str, ...] = ()
    elif v_result.outcome is VectorVEvaluationOutcome.INCONCLUSIVE:
        verdict = GrowthVerdict.INCONCLUSIVE
        passed = False
        reasons = v_result.blocking_reasons
    else:
        verdict = GrowthVerdict.REJECTED
        passed = False
        reason_list = list(v_result.blocking_reasons)
        if critical_regression and REASON_POST_TRAIN_CRITICAL_REGRESSION not in reason_list:
            reason_list.append(REASON_POST_TRAIN_CRITICAL_REGRESSION)
        reasons = tuple(dict.fromkeys(reason_list))

    retention = PostTrainCompetenceRetention(
        evaluation_executed=True,
        baseline_eval_digest=base_digest,
        child_eval_digest=child_digest,
        delta_vector_v=deltas,
        critical_regression_detected=critical_regression,
        passed=passed,
    )
    return retention, verdict, reasons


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
    pre = growth_result.pre_train_functional_preservation
    pre_ok = (
        pre.passed is True
        and pre.nan_or_inf_detected is False
        and pre.probe_sample_count >= MIN_PROBE_SAMPLE_COUNT
        and pre.max_abs_logit_diff <= pre.epsilon_logit_threshold
        and pre.mean_kl_divergence <= pre.epsilon_kl_threshold
    )
    post_ok = (
        post_train_retention.evaluation_executed is True
        and post_train_retention.critical_regression_detected is False
        and post_train_retention.passed is True
    )
    if not pre_ok:
        verdict = GrowthVerdict.REJECTED
    elif (
        post_train_verdict is GrowthVerdict.INCONCLUSIVE
        and post_train_retention.evaluation_executed
    ):
        verdict = GrowthVerdict.INCONCLUSIVE
    elif post_ok:
        verdict = GrowthVerdict.ACCEPTED
    else:
        verdict = GrowthVerdict.REJECTED

    cert = GrowthCertificate(
        schema_version=GROWTH_CERTIFICATE_SCHEMA_VERSION,
        certificate_id=certificate_id,
        transformation_contract_id=transformation_contract_id,
        parent_model_id=parent_model_id,
        parent_weights_sha256=growth_result.parent_weights_sha256,
        child_model_id=child_model_id,
        child_weights_sha256=growth_result.child_weights_sha256,
        growth_axis=growth_result.growth_axis,
        operator_name=growth_result.operator_name,
        parameter_delta=growth_result.parameter_delta,
        pre_train_functional_preservation=pre,
        post_train_competence_retention=post_train_retention,
        verdict=verdict,
        evaluator_id=evaluator_id,
        evaluated_at_unix=evaluated_at_unix,
    )
    return validate_growth_certificate(cert)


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
    t_type = _parse_enum_member(
        transformation_type,
        TransformationType,
        "transformation_type",
        error_cls=TransformationContractValidationError,
    )
    hard_reasons: list[str] = [
        r.strip() for r in additional_blocking_reasons if isinstance(r, str) and r.strip()
    ]
    inc_reasons: list[str] = [
        r.strip() for r in inconclusive_reasons if isinstance(r, str) and r.strip()
    ]

    if not preconditions.structural_compatibility_verified:
        hard_reasons.append(REASON_PRECONDITION_COMPATIBILITY_NOT_VERIFIED)
    if preconditions.executor_id.strip().lower() == preconditions.evaluator_id.strip().lower():
        hard_reasons.append(REASON_EVALUATOR_NOT_INDEPENDENT)
    if not postconditions.structural_integrity_passed:
        hard_reasons.append(REASON_POSTCONDITION_INTEGRITY_FAILED)
    if postconditions.nan_or_inf_detected:
        hard_reasons.append(REASON_POSTCONDITION_NAN_OR_INF_DETECTED)
    if not postconditions.regression_check_passed:
        hard_reasons.append(REASON_POSTCONDITION_REGRESSION_CHECK_FAILED)

    effective_evidence = evidence
    if t_type is TransformationType.PROGRESSIVE_GROWTH:
        if growth_certificate is None:
            if evidence.growth_certificate_digest is None:
                hard_reasons.append(REASON_MISSING_GROWTH_CERTIFICATE)
        else:
            validated_cert = validate_growth_certificate(growth_certificate)
            cert_digest = compute_growth_certificate_digest(validated_cert)
            if evidence.growth_certificate_digest is None:
                effective_evidence = TransformationEvidence(
                    baseline_eval_digest=evidence.baseline_eval_digest,
                    candidate_eval_digest=evidence.candidate_eval_digest,
                    logs_sha256=evidence.logs_sha256,
                    growth_certificate_digest=cert_digest,
                    moe_audit_report_digest=evidence.moe_audit_report_digest,
                )
            elif not hmac.compare_digest(
                evidence.growth_certificate_digest.strip().lower(), cert_digest
            ):
                hard_reasons.append(REASON_GROWTH_CERTIFICATE_DIGEST_MISMATCH)

            cert_verdict = _parse_enum_member(
                validated_cert.verdict,
                GrowthVerdict,
                "verdict",
                error_cls=GrowthCertificateValidationError,
            )
            if cert_verdict is GrowthVerdict.REJECTED:
                hard_reasons.append(REASON_GROWTH_CERTIFICATE_NOT_ACCEPTED)
            elif cert_verdict is GrowthVerdict.INCONCLUSIVE:
                inc_reasons.append(REASON_GROWTH_CERTIFICATE_INCONCLUSIVE)

    dedup_hard = tuple(dict.fromkeys(hard_reasons))
    dedup_inc = tuple(dict.fromkeys(inc_reasons))

    if dedup_hard:
        decision = TransformationDecision.REJECTED
        status = AssuranceGateStatus.FAILED
        blocking = dedup_hard
    elif dedup_inc:
        decision = TransformationDecision.INCONCLUSIVE
        status = AssuranceGateStatus.INCONCLUSIVE
        blocking = dedup_inc
    else:
        decision = TransformationDecision.ACCEPTED
        status = AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
        blocking = ()

    contract = TransformationContract(
        schema_version=TRANSFORMATION_CONTRACT_SCHEMA_VERSION,
        contract_id=contract_id,
        transformation_type=t_type,
        preconditions=preconditions,
        operation=operation,
        postconditions=postconditions,
        evidence=effective_evidence,
        promotion=TransformationPromotion(
            decision=decision,
            assurance_status=status,
            blocking_reasons=blocking,
            decided_at_unix=decided_at_unix,
        ),
    )
    return validate_transformation_contract(contract)


def parse_growth_certificate_dict(data: Mapping[str, Any]) -> GrowthCertificate:
    """Desserializa e valida `GrowthCertificate` a partir de mapeamento JSON fechado."""
    _check_closed_keys(
        data,
        allowed_keys=ALLOWED_GROWTH_CERTIFICATE_KEYS,
        required_keys=REQUIRED_GROWTH_CERTIFICATE_KEYS,
        section_name="GrowthCertificate",
        error_cls=GrowthCertificateValidationError,
        unknown_reason=REASON_UNKNOWN_GROWTH_CERTIFICATE_KEYS,
        invalid_reason=REASON_INVALID_GROWTH_CERTIFICATE,
    )

    raw_delta = data["parameter_delta"]
    _check_closed_keys(
        raw_delta,
        allowed_keys=ALLOWED_PARAMETER_DELTA_KEYS,
        required_keys=ALLOWED_PARAMETER_DELTA_KEYS,
        section_name="parameter_delta",
        error_cls=GrowthCertificateValidationError,
        unknown_reason=REASON_UNKNOWN_GROWTH_CERTIFICATE_KEYS,
        invalid_reason=REASON_INVALID_GROWTH_CERTIFICATE,
    )
    parameter_delta = ParameterDelta(
        parent_total_params=raw_delta["parent_total_params"],
        child_total_params=raw_delta["child_total_params"],
        growth_ratio=raw_delta["growth_ratio"],
    )

    raw_pre = data["pre_train_functional_preservation"]
    _check_closed_keys(
        raw_pre,
        allowed_keys=ALLOWED_PRE_TRAIN_PRESERVATION_KEYS,
        required_keys=ALLOWED_PRE_TRAIN_PRESERVATION_KEYS,
        section_name="pre_train_functional_preservation",
        error_cls=GrowthCertificateValidationError,
        unknown_reason=REASON_UNKNOWN_GROWTH_CERTIFICATE_KEYS,
        invalid_reason=REASON_INVALID_GROWTH_CERTIFICATE,
    )
    pre_train = PreTrainFunctionalPreservation(
        probe_dataset_sha256=raw_pre["probe_dataset_sha256"],
        probe_sample_count=raw_pre["probe_sample_count"],
        max_abs_logit_diff=raw_pre["max_abs_logit_diff"],
        mean_kl_divergence=raw_pre["mean_kl_divergence"],
        epsilon_logit_threshold=raw_pre["epsilon_logit_threshold"],
        epsilon_kl_threshold=raw_pre["epsilon_kl_threshold"],
        nan_or_inf_detected=raw_pre["nan_or_inf_detected"],
        passed=raw_pre["passed"],
    )

    raw_post = data["post_train_competence_retention"]
    _check_closed_keys(
        raw_post,
        allowed_keys=ALLOWED_POST_TRAIN_RETENTION_KEYS,
        required_keys=ALLOWED_POST_TRAIN_RETENTION_KEYS,
        section_name="post_train_competence_retention",
        error_cls=GrowthCertificateValidationError,
        unknown_reason=REASON_UNKNOWN_GROWTH_CERTIFICATE_KEYS,
        invalid_reason=REASON_INVALID_GROWTH_CERTIFICATE,
    )
    delta_vec = _validate_delta_vector_v_strict(
        raw_post["delta_vector_v"], error_cls=GrowthCertificateValidationError
    )
    post_train = PostTrainCompetenceRetention(
        evaluation_executed=raw_post["evaluation_executed"],
        baseline_eval_digest=raw_post["baseline_eval_digest"],
        child_eval_digest=raw_post["child_eval_digest"],
        delta_vector_v=delta_vec,
        critical_regression_detected=raw_post["critical_regression_detected"],
        passed=raw_post["passed"],
    )

    cert = GrowthCertificate(
        schema_version=data["schema_version"],
        certificate_id=data["certificate_id"],
        transformation_contract_id=data["transformation_contract_id"],
        parent_model_id=data["parent_model_id"],
        parent_weights_sha256=data["parent_weights_sha256"],
        child_model_id=data["child_model_id"],
        child_weights_sha256=data["child_weights_sha256"],
        growth_axis=data["growth_axis"],
        operator_name=data["operator_name"],
        parameter_delta=parameter_delta,
        pre_train_functional_preservation=pre_train,
        post_train_competence_retention=post_train,
        verdict=data["verdict"],
        evaluator_id=data["evaluator_id"],
        evaluated_at_unix=data["evaluated_at_unix"],
    )
    return validate_growth_certificate(cert)


def parse_growth_certificate_json(raw_json: str) -> GrowthCertificate:
    """Desserializa `GrowthCertificate` de JSON estrito F0.1 (sem `NaN`/`±Inf`, overflow IEEE-754, chaves duplicadas, colisões Unicode NFC, surrogates UTF-16 ou campos extras)."""
    if not isinstance(raw_json, str) or not raw_json.strip():
        raise GrowthCertificateValidationError(
            "Entrada JSON de GrowthCertificate deve ser string não vazia.",
            reason=REASON_INVALID_STRICT_JSON,
        )
    try:
        parsed = json.loads(raw_json, parse_constant=_reject_non_finite_json_constant)
    except GrowthCertificateValidationError:
        raise
    except (ValueError, TypeError) as exc:
        raise GrowthCertificateValidationError(
            f"JSON inválido para GrowthCertificate: {exc}",
            reason=REASON_INVALID_STRICT_JSON,
        ) from exc
    if not isinstance(parsed, Mapping):
        raise GrowthCertificateValidationError(
            "Raiz JSON de GrowthCertificate deve ser um objeto JSON.",
            reason=REASON_INVALID_STRICT_JSON,
        )
    return parse_growth_certificate_dict(parsed)


def growth_certificate_to_canonical_dict(certificate: GrowthCertificate) -> dict[str, Any]:
    """Serializa `GrowthCertificate` em dicionário canônico determinístico."""
    validated = validate_growth_certificate(certificate)
    axis = _parse_enum_member(
        validated.growth_axis,
        GrowthAxis,
        "growth_axis",
        error_cls=GrowthCertificateValidationError,
    )
    verdict = _parse_enum_member(
        validated.verdict,
        GrowthVerdict,
        "verdict",
        error_cls=GrowthCertificateValidationError,
    )
    return {
        "certificate_id": validated.certificate_id.strip(),
        "child_model_id": validated.child_model_id.strip(),
        "child_weights_sha256": validated.child_weights_sha256.strip().lower(),
        "evaluated_at_unix": int(validated.evaluated_at_unix),
        "evaluator_id": validated.evaluator_id.strip(),
        "growth_axis": axis.value,
        "operator_name": validated.operator_name.strip(),
        "parameter_delta": {
            "child_total_params": int(validated.parameter_delta.child_total_params),
            "growth_ratio": float(validated.parameter_delta.growth_ratio),
            "parent_total_params": int(validated.parameter_delta.parent_total_params),
        },
        "parent_model_id": validated.parent_model_id.strip(),
        "parent_weights_sha256": validated.parent_weights_sha256.strip().lower(),
        "post_train_competence_retention": {
            "baseline_eval_digest": (
                validated.post_train_competence_retention.baseline_eval_digest.strip().lower()
            ),
            "child_eval_digest": (
                validated.post_train_competence_retention.child_eval_digest.strip().lower()
            ),
            "critical_regression_detected": (
                validated.post_train_competence_retention.critical_regression_detected
            ),
            "delta_vector_v": {
                dim: float(validated.post_train_competence_retention.delta_vector_v[dim])
                for dim in sorted(ALLOWED_VECTOR_V_KEYS)
            },
            "evaluation_executed": validated.post_train_competence_retention.evaluation_executed,
            "passed": validated.post_train_competence_retention.passed,
        },
        "pre_train_functional_preservation": {
            "epsilon_kl_threshold": float(
                validated.pre_train_functional_preservation.epsilon_kl_threshold
            ),
            "epsilon_logit_threshold": float(
                validated.pre_train_functional_preservation.epsilon_logit_threshold
            ),
            "max_abs_logit_diff": float(
                validated.pre_train_functional_preservation.max_abs_logit_diff
            ),
            "mean_kl_divergence": float(
                validated.pre_train_functional_preservation.mean_kl_divergence
            ),
            "nan_or_inf_detected": validated.pre_train_functional_preservation.nan_or_inf_detected,
            "passed": validated.pre_train_functional_preservation.passed,
            "probe_dataset_sha256": (
                validated.pre_train_functional_preservation.probe_dataset_sha256.strip().lower()
            ),
            "probe_sample_count": int(
                validated.pre_train_functional_preservation.probe_sample_count
            ),
        },
        "schema_version": validated.schema_version,
        "transformation_contract_id": validated.transformation_contract_id.strip(),
        "verdict": verdict.value,
    }


def compute_growth_certificate_digest(certificate: GrowthCertificate) -> str:
    """Calcula digest SHA-256 canônico JCS com domínio separado do `GrowthCertificate`."""
    return _sha256_domain(
        GROWTH_CERTIFICATE_DOMAIN, growth_certificate_to_canonical_dict(certificate)
    )


def validate_growth_certificate(
    certificate: GrowthCertificate | Mapping[str, Any],
) -> GrowthCertificate:
    """Valida em modo fail-closed todos os invariantes de `GrowthCertificate`."""
    if isinstance(certificate, Mapping):
        return parse_growth_certificate_dict(certificate)
    if not isinstance(certificate, GrowthCertificate):
        raise GrowthCertificateValidationError(
            "certificate deve ser instância válida de GrowthCertificate ou mapeamento JSON.",
            reason=REASON_INVALID_GROWTH_CERTIFICATE,
        )

    if certificate.schema_version != GROWTH_CERTIFICATE_SCHEMA_VERSION:
        raise GrowthCertificateValidationError(
            f"schema_version incompatível: esperado {GROWTH_CERTIFICATE_SCHEMA_VERSION!r}, "
            f"recebido {certificate.schema_version!r}.",
            reason="invalid_schema_version",
        )

    _require_bounded_str(
        certificate.certificate_id,
        "certificate_id",
        min_len=8,
        max_len=128,
        error_cls=GrowthCertificateValidationError,
    )
    _require_bounded_str(
        certificate.transformation_contract_id,
        "transformation_contract_id",
        min_len=8,
        max_len=128,
        error_cls=GrowthCertificateValidationError,
    )
    parent_id = _require_bounded_str(
        certificate.parent_model_id,
        "parent_model_id",
        min_len=3,
        max_len=128,
        error_cls=GrowthCertificateValidationError,
        forbid_mutable_alias=True,
    )
    parent_sha = _require_sha256_hex(
        certificate.parent_weights_sha256,
        "parent_weights_sha256",
        error_cls=GrowthCertificateValidationError,
    )
    child_id = _require_bounded_str(
        certificate.child_model_id,
        "child_model_id",
        min_len=3,
        max_len=128,
        error_cls=GrowthCertificateValidationError,
        forbid_mutable_alias=True,
    )
    child_sha = _require_sha256_hex(
        certificate.child_weights_sha256,
        "child_weights_sha256",
        error_cls=GrowthCertificateValidationError,
    )

    # ARK-M2: identidade e pesos devem evoluir sem mutação silenciosa
    if parent_id == child_id:
        raise GrowthCertificateValidationError(
            f"ARK-M2: parent_model_id ({parent_id!r}) não pode ser igual a child_model_id.",
            reason=REASON_SILENT_IDENTITY_MUTATION,
            invariant="ARK-M2",
        )
    if hmac.compare_digest(parent_sha, child_sha):
        raise GrowthCertificateValidationError(
            "ARK-M2: parent_weights_sha256 não pode ser igual a child_weights_sha256.",
            reason=REASON_SILENT_WEIGHTS_MUTATION,
            invariant="ARK-M2",
        )

    _parse_enum_member(
        certificate.growth_axis,
        GrowthAxis,
        "growth_axis",
        error_cls=GrowthCertificateValidationError,
    )
    _require_bounded_str(
        certificate.operator_name,
        "operator_name",
        min_len=3,
        max_len=128,
        error_cls=GrowthCertificateValidationError,
    )
    verdict = _parse_enum_member(
        certificate.verdict,
        GrowthVerdict,
        "verdict",
        error_cls=GrowthCertificateValidationError,
    )
    _require_bounded_str(
        certificate.evaluator_id,
        "evaluator_id",
        min_len=3,
        max_len=128,
        error_cls=GrowthCertificateValidationError,
    )
    _require_strict_int(
        certificate.evaluated_at_unix,
        "evaluated_at_unix",
        min_value=MIN_UNIX_TIMESTAMP_FOUNDRY_P2,
        error_cls=GrowthCertificateValidationError,
    )

    # parameter_delta
    if not isinstance(certificate.parameter_delta, ParameterDelta):
        raise GrowthCertificateValidationError(
            "parameter_delta deve ser instância válida de ParameterDelta.",
            reason="invalid_parameter_delta",
        )
    parent_params = _require_strict_int(
        certificate.parameter_delta.parent_total_params,
        "parameter_delta.parent_total_params",
        min_value=1,
        error_cls=GrowthCertificateValidationError,
    )
    child_params = _require_strict_int(
        certificate.parameter_delta.child_total_params,
        "parameter_delta.child_total_params",
        min_value=1,
        error_cls=GrowthCertificateValidationError,
    )
    _require_finite_float(
        certificate.parameter_delta.growth_ratio,
        "parameter_delta.growth_ratio",
        error_cls=GrowthCertificateValidationError,
        exclusive_min=1.0,
    )
    if child_params <= parent_params:
        raise GrowthCertificateValidationError(
            f"parameter_delta.child_total_params ({child_params}) deve exceder "
            f"parent_total_params ({parent_params}).",
            reason="invalid_parameter_delta",
        )

    # pre_train_functional_preservation
    pre = certificate.pre_train_functional_preservation
    if not isinstance(pre, PreTrainFunctionalPreservation):
        raise GrowthCertificateValidationError(
            "pre_train_functional_preservation deve ser instância válida.",
            reason="invalid_pre_train_functional_preservation",
        )
    _require_sha256_hex(
        pre.probe_dataset_sha256,
        "pre_train_functional_preservation.probe_dataset_sha256",
        error_cls=GrowthCertificateValidationError,
    )
    _require_strict_int(
        pre.probe_sample_count,
        "pre_train_functional_preservation.probe_sample_count",
        min_value=MIN_PROBE_SAMPLE_COUNT,
        error_cls=GrowthCertificateValidationError,
    )
    max_logit = _require_finite_float(
        pre.max_abs_logit_diff,
        "pre_train_functional_preservation.max_abs_logit_diff",
        error_cls=GrowthCertificateValidationError,
        min_value=0.0,
    )
    mean_kl = _require_finite_float(
        pre.mean_kl_divergence,
        "pre_train_functional_preservation.mean_kl_divergence",
        error_cls=GrowthCertificateValidationError,
        min_value=0.0,
    )
    eps_logit = _require_finite_float(
        pre.epsilon_logit_threshold,
        "pre_train_functional_preservation.epsilon_logit_threshold",
        error_cls=GrowthCertificateValidationError,
        exclusive_min=0.0,
    )
    eps_kl = _require_finite_float(
        pre.epsilon_kl_threshold,
        "pre_train_functional_preservation.epsilon_kl_threshold",
        error_cls=GrowthCertificateValidationError,
        exclusive_min=0.0,
    )
    pre_nan = _require_bool(
        pre.nan_or_inf_detected,
        "pre_train_functional_preservation.nan_or_inf_detected",
        error_cls=GrowthCertificateValidationError,
    )
    pre_passed = _require_bool(
        pre.passed,
        "pre_train_functional_preservation.passed",
        error_cls=GrowthCertificateValidationError,
    )
    if pre_passed:
        if pre_nan:
            raise GrowthCertificateValidationError(
                "ARK-M10: pre_train_functional_preservation.passed=True inconsistente com nan_or_inf_detected=True.",
                reason=REASON_PRE_TRAIN_NAN_OR_INF_DETECTED,
                invariant="ARK-M10",
            )
        if max_logit > eps_logit:
            raise GrowthCertificateValidationError(
                f"pre_train_functional_preservation.passed=True inconsistente com "
                f"max_abs_logit_diff ({max_logit}) > epsilon_logit_threshold ({eps_logit}).",
                reason=REASON_PRE_TRAIN_LOGIT_DIFF_EXCEEDED,
                invariant="ARK-M3",
            )
        if mean_kl > eps_kl:
            raise GrowthCertificateValidationError(
                f"pre_train_functional_preservation.passed=True inconsistente com "
                f"mean_kl_divergence ({mean_kl}) > epsilon_kl_threshold ({eps_kl}).",
                reason=REASON_PRE_TRAIN_KL_DIVERGENCE_EXCEEDED,
                invariant="ARK-M3",
            )

    # post_train_competence_retention
    post = certificate.post_train_competence_retention
    if not isinstance(post, PostTrainCompetenceRetention):
        raise GrowthCertificateValidationError(
            "post_train_competence_retention deve ser instância válida.",
            reason="invalid_post_train_competence_retention",
        )
    post_executed = _require_bool(
        post.evaluation_executed,
        "post_train_competence_retention.evaluation_executed",
        error_cls=GrowthCertificateValidationError,
    )
    _require_sha256_hex(
        post.baseline_eval_digest,
        "post_train_competence_retention.baseline_eval_digest",
        error_cls=GrowthCertificateValidationError,
    )
    _require_sha256_hex(
        post.child_eval_digest,
        "post_train_competence_retention.child_eval_digest",
        error_cls=GrowthCertificateValidationError,
    )
    _validate_delta_vector_v_strict(post.delta_vector_v, error_cls=GrowthCertificateValidationError)
    post_crit = _require_bool(
        post.critical_regression_detected,
        "post_train_competence_retention.critical_regression_detected",
        error_cls=GrowthCertificateValidationError,
    )
    post_passed = _require_bool(
        post.passed,
        "post_train_competence_retention.passed",
        error_cls=GrowthCertificateValidationError,
    )
    if post_passed and not post_executed:
        raise GrowthCertificateValidationError(
            "ARK-M3: post_train_competence_retention.passed=True exige evaluation_executed=True.",
            reason=REASON_POST_TRAIN_EVALUATION_NOT_EXECUTED,
            invariant="ARK-M3",
        )
    if post_passed and post_crit:
        raise GrowthCertificateValidationError(
            "ARK-M3: post_train_competence_retention.passed=True inconsistente com critical_regression_detected=True.",
            reason=REASON_POST_TRAIN_CRITICAL_REGRESSION,
            invariant="ARK-M3",
        )

    # ARK-M3: ACCEPTED exige AMBOS os testes (pré-treino e pós-treino) executados e aprovados
    if verdict is GrowthVerdict.ACCEPTED:
        if pre_nan:
            raise GrowthCertificateValidationError(
                "ARK-M3/ARK-M10: verdict=ACCEPTED proibido com nan_or_inf_detected=True.",
                reason=REASON_PRE_TRAIN_NAN_OR_INF_DETECTED,
                invariant="ARK-M10",
            )
        if max_logit > eps_logit:
            raise GrowthCertificateValidationError(
                "ARK-M3: verdict=ACCEPTED proibido com max_abs_logit_diff acima do limiar.",
                reason=REASON_PRE_TRAIN_LOGIT_DIFF_EXCEEDED,
                invariant="ARK-M3",
            )
        if mean_kl > eps_kl:
            raise GrowthCertificateValidationError(
                "ARK-M3: verdict=ACCEPTED proibido com mean_kl_divergence acima do limiar.",
                reason=REASON_PRE_TRAIN_KL_DIVERGENCE_EXCEEDED,
                invariant="ARK-M3",
            )
        if not pre_passed:
            raise GrowthCertificateValidationError(
                "ARK-M3: verdict=ACCEPTED exige pre_train_functional_preservation.passed=True.",
                reason=REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED,
                invariant="ARK-M3",
            )
        if not post_executed:
            raise GrowthCertificateValidationError(
                "ARK-M3: verdict=ACCEPTED exige post_train_competence_retention.evaluation_executed=True.",
                reason=REASON_POST_TRAIN_EVALUATION_NOT_EXECUTED,
                invariant="ARK-M3",
            )
        if post_crit:
            raise GrowthCertificateValidationError(
                "ARK-M3: verdict=ACCEPTED proibido com regressão crítica detectada em R/S/P.",
                reason=REASON_POST_TRAIN_CRITICAL_REGRESSION,
                invariant="ARK-M3",
            )
        if not post_passed:
            raise GrowthCertificateValidationError(
                "ARK-M3: verdict=ACCEPTED exige post_train_competence_retention.passed=True.",
                reason=REASON_POST_TRAIN_COMPETENCE_RETENTION_FAILED,
                invariant="ARK-M3",
            )

    return certificate


def parse_transformation_contract_dict(data: Mapping[str, Any]) -> TransformationContract:
    """Desserializa e valida `TransformationContract` a partir de mapeamento JSON fechado."""
    _check_closed_keys(
        data,
        allowed_keys=ALLOWED_TRANSFORMATION_CONTRACT_KEYS,
        required_keys=REQUIRED_TRANSFORMATION_CONTRACT_KEYS,
        section_name="TransformationContract",
        error_cls=TransformationContractValidationError,
        unknown_reason=REASON_UNKNOWN_TRANSFORMATION_CONTRACT_KEYS,
        invalid_reason=REASON_INVALID_TRANSFORMATION_CONTRACT,
    )

    raw_pre = data["preconditions"]
    _check_closed_keys(
        raw_pre,
        allowed_keys=ALLOWED_TRANSFORMATION_PRECONDITIONS_KEYS,
        required_keys=ALLOWED_TRANSFORMATION_PRECONDITIONS_KEYS,
        section_name="preconditions",
        error_cls=TransformationContractValidationError,
        unknown_reason=REASON_UNKNOWN_TRANSFORMATION_CONTRACT_KEYS,
        invalid_reason=REASON_INVALID_TRANSFORMATION_CONTRACT,
    )
    raw_src_ids = raw_pre["source_model_ids"]
    raw_src_shas = raw_pre["source_weights_sha256"]
    if isinstance(raw_src_ids, (str, bytes)) or not isinstance(raw_src_ids, Sequence):
        raise TransformationContractValidationError(
            "preconditions.source_model_ids deve ser lista de strings.",
            reason="invalid_source_model_ids",
        )
    if isinstance(raw_src_shas, (str, bytes)) or not isinstance(raw_src_shas, Sequence):
        raise TransformationContractValidationError(
            "preconditions.source_weights_sha256 deve ser lista de hashes SHA-256.",
            reason="invalid_source_weights_sha256",
        )
    preconditions = TransformationPreconditions(
        source_model_ids=tuple(raw_src_ids),
        source_weights_sha256=tuple(raw_src_shas),
        target_model_id=raw_pre["target_model_id"],
        structural_compatibility_verified=raw_pre["structural_compatibility_verified"],
        compatibility_report_digest=raw_pre["compatibility_report_digest"],
        policy_approval_digest=raw_pre["policy_approval_digest"],
        executor_id=raw_pre["executor_id"],
        evaluator_id=raw_pre["evaluator_id"],
    )

    raw_op = data["operation"]
    _check_closed_keys(
        raw_op,
        allowed_keys=ALLOWED_TRANSFORMATION_OPERATION_KEYS,
        required_keys=ALLOWED_TRANSFORMATION_OPERATION_KEYS,
        section_name="operation",
        error_cls=TransformationContractValidationError,
        unknown_reason=REASON_UNKNOWN_TRANSFORMATION_CONTRACT_KEYS,
        invalid_reason=REASON_INVALID_TRANSFORMATION_CONTRACT,
    )
    raw_inputs = raw_op["input_artifact_digests"]
    if isinstance(raw_inputs, (str, bytes)) or not isinstance(raw_inputs, Sequence):
        raise TransformationContractValidationError(
            "operation.input_artifact_digests deve ser lista de hashes SHA-256.",
            reason="invalid_input_artifact_digests",
        )
    operation = TransformationOperation(
        operator_name=raw_op["operator_name"],
        parameters_digest=raw_op["parameters_digest"],
        input_artifact_digests=tuple(raw_inputs),
        output_weights_sha256=raw_op["output_weights_sha256"],
        output_passport_digest=raw_op["output_passport_digest"],
        seed=raw_op["seed"],
        executed_at_unix=raw_op["executed_at_unix"],
    )

    raw_post = data["postconditions"]
    _check_closed_keys(
        raw_post,
        allowed_keys=ALLOWED_TRANSFORMATION_POSTCONDITIONS_KEYS,
        required_keys=ALLOWED_TRANSFORMATION_POSTCONDITIONS_KEYS,
        section_name="postconditions",
        error_cls=TransformationContractValidationError,
        unknown_reason=REASON_UNKNOWN_TRANSFORMATION_CONTRACT_KEYS,
        invalid_reason=REASON_INVALID_TRANSFORMATION_CONTRACT,
    )
    postconditions = TransformationPostconditions(
        structural_integrity_passed=raw_post["structural_integrity_passed"],
        nan_or_inf_detected=raw_post["nan_or_inf_detected"],
        regression_check_passed=raw_post["regression_check_passed"],
        teacher_disagreement_preserved=raw_post["teacher_disagreement_preserved"],
        moe_audit_passed=raw_post["moe_audit_passed"],
    )

    raw_ev = data["evidence"]
    _check_closed_keys(
        raw_ev,
        allowed_keys=ALLOWED_TRANSFORMATION_EVIDENCE_KEYS,
        required_keys=ALLOWED_TRANSFORMATION_EVIDENCE_KEYS,
        section_name="evidence",
        error_cls=TransformationContractValidationError,
        unknown_reason=REASON_UNKNOWN_TRANSFORMATION_CONTRACT_KEYS,
        invalid_reason=REASON_INVALID_TRANSFORMATION_CONTRACT,
    )
    evidence = TransformationEvidence(
        baseline_eval_digest=raw_ev["baseline_eval_digest"],
        candidate_eval_digest=raw_ev["candidate_eval_digest"],
        growth_certificate_digest=raw_ev["growth_certificate_digest"],
        moe_audit_report_digest=raw_ev["moe_audit_report_digest"],
        logs_sha256=raw_ev["logs_sha256"],
    )

    raw_promo = data["promotion"]
    _check_closed_keys(
        raw_promo,
        allowed_keys=ALLOWED_TRANSFORMATION_PROMOTION_KEYS,
        required_keys=ALLOWED_TRANSFORMATION_PROMOTION_KEYS,
        section_name="promotion",
        error_cls=TransformationContractValidationError,
        unknown_reason=REASON_UNKNOWN_TRANSFORMATION_CONTRACT_KEYS,
        invalid_reason=REASON_INVALID_TRANSFORMATION_CONTRACT,
    )
    raw_blocking = raw_promo["blocking_reasons"]
    if isinstance(raw_blocking, (str, bytes)) or not isinstance(raw_blocking, Sequence):
        raise TransformationContractValidationError(
            "promotion.blocking_reasons deve ser lista de strings.",
            reason="invalid_blocking_reasons",
        )
    promotion = TransformationPromotion(
        decision=raw_promo["decision"],
        assurance_status=raw_promo["assurance_status"],
        blocking_reasons=tuple(raw_blocking),
        decided_at_unix=raw_promo["decided_at_unix"],
    )

    contract = TransformationContract(
        schema_version=data["schema_version"],
        contract_id=data["contract_id"],
        transformation_type=data["transformation_type"],
        preconditions=preconditions,
        operation=operation,
        postconditions=postconditions,
        evidence=evidence,
        promotion=promotion,
    )
    return validate_transformation_contract(contract)


def parse_transformation_contract_json(raw_json: str) -> TransformationContract:
    """Desserializa `TransformationContract` de JSON estrito F0.1 (sem `NaN`/`±Inf`, overflow IEEE-754, chaves duplicadas, colisões Unicode NFC, surrogates UTF-16 ou campos extras)."""
    if not isinstance(raw_json, str) or not raw_json.strip():
        raise TransformationContractValidationError(
            "Entrada JSON de TransformationContract deve ser string não vazia.",
            reason=REASON_INVALID_STRICT_JSON,
        )
    try:
        parsed = json.loads(raw_json, parse_constant=_reject_non_finite_contract_json_constant)
    except TransformationContractValidationError:
        raise
    except (ValueError, TypeError) as exc:
        raise TransformationContractValidationError(
            f"JSON inválido para TransformationContract: {exc}",
            reason=REASON_INVALID_STRICT_JSON,
        ) from exc
    if not isinstance(parsed, Mapping):
        raise TransformationContractValidationError(
            "Raiz JSON de TransformationContract deve ser um objeto JSON.",
            reason=REASON_INVALID_STRICT_JSON,
        )
    return parse_transformation_contract_dict(parsed)


def transformation_contract_to_canonical_dict(contract: TransformationContract) -> dict[str, Any]:
    """Serializa `TransformationContract` em dicionário canônico determinístico."""
    validated = validate_transformation_contract(contract)
    t_type = _parse_enum_member(
        validated.transformation_type,
        TransformationType,
        "transformation_type",
        error_cls=TransformationContractValidationError,
    )
    decision = _parse_enum_member(
        validated.promotion.decision,
        TransformationDecision,
        "promotion.decision",
        error_cls=TransformationContractValidationError,
    )
    status = _parse_enum_member(
        validated.promotion.assurance_status,
        AssuranceGateStatus,
        "promotion.assurance_status",
        error_cls=TransformationContractValidationError,
    )
    return {
        "contract_id": validated.contract_id.strip(),
        "evidence": {
            "baseline_eval_digest": validated.evidence.baseline_eval_digest.strip().lower(),
            "candidate_eval_digest": validated.evidence.candidate_eval_digest.strip().lower(),
            "growth_certificate_digest": (
                validated.evidence.growth_certificate_digest.strip().lower()
                if validated.evidence.growth_certificate_digest is not None
                else None
            ),
            "logs_sha256": validated.evidence.logs_sha256.strip().lower(),
            "moe_audit_report_digest": (
                validated.evidence.moe_audit_report_digest.strip().lower()
                if validated.evidence.moe_audit_report_digest is not None
                else None
            ),
        },
        "operation": {
            "executed_at_unix": int(validated.operation.executed_at_unix),
            "input_artifact_digests": [
                d.strip().lower() for d in validated.operation.input_artifact_digests
            ],
            "operator_name": validated.operation.operator_name.strip(),
            "output_passport_digest": validated.operation.output_passport_digest.strip().lower(),
            "output_weights_sha256": validated.operation.output_weights_sha256.strip().lower(),
            "parameters_digest": validated.operation.parameters_digest.strip().lower(),
            "seed": int(validated.operation.seed),
        },
        "postconditions": {
            "moe_audit_passed": validated.postconditions.moe_audit_passed,
            "nan_or_inf_detected": validated.postconditions.nan_or_inf_detected,
            "regression_check_passed": validated.postconditions.regression_check_passed,
            "structural_integrity_passed": validated.postconditions.structural_integrity_passed,
            "teacher_disagreement_preserved": (
                validated.postconditions.teacher_disagreement_preserved
            ),
        },
        "preconditions": {
            "compatibility_report_digest": (
                validated.preconditions.compatibility_report_digest.strip().lower()
            ),
            "evaluator_id": validated.preconditions.evaluator_id.strip(),
            "executor_id": validated.preconditions.executor_id.strip(),
            "policy_approval_digest": validated.preconditions.policy_approval_digest.strip().lower(),
            "source_model_ids": [m.strip() for m in validated.preconditions.source_model_ids],
            "source_weights_sha256": [
                s.strip().lower() for s in validated.preconditions.source_weights_sha256
            ],
            "structural_compatibility_verified": (
                validated.preconditions.structural_compatibility_verified
            ),
            "target_model_id": validated.preconditions.target_model_id.strip(),
        },
        "promotion": {
            "assurance_status": status.value,
            "blocking_reasons": [r.strip() for r in validated.promotion.blocking_reasons],
            "decided_at_unix": int(validated.promotion.decided_at_unix),
            "decision": decision.value,
        },
        "schema_version": validated.schema_version,
        "transformation_type": t_type.value,
    }


def compute_transformation_contract_digest(contract: TransformationContract) -> str:
    """Calcula digest SHA-256 canônico JCS com domínio separado do `TransformationContract`."""
    return _sha256_domain(
        TRANSFORMATION_CONTRACT_DOMAIN, transformation_contract_to_canonical_dict(contract)
    )


def validate_transformation_contract(
    contract: TransformationContract | Mapping[str, Any],
) -> TransformationContract:
    """Valida em modo fail-closed todos os invariantes de `TransformationContract`."""
    if isinstance(contract, Mapping):
        return parse_transformation_contract_dict(contract)
    if not isinstance(contract, TransformationContract):
        raise TransformationContractValidationError(
            "contract deve ser instância válida de TransformationContract ou mapeamento JSON.",
            reason=REASON_INVALID_TRANSFORMATION_CONTRACT,
        )

    if contract.schema_version != TRANSFORMATION_CONTRACT_SCHEMA_VERSION:
        raise TransformationContractValidationError(
            f"schema_version incompatível: esperado {TRANSFORMATION_CONTRACT_SCHEMA_VERSION!r}, "
            f"recebido {contract.schema_version!r}.",
            reason="invalid_schema_version",
        )
    _require_bounded_str(
        contract.contract_id,
        "contract_id",
        min_len=8,
        max_len=128,
        error_cls=TransformationContractValidationError,
    )
    t_type = _parse_enum_member(
        contract.transformation_type,
        TransformationType,
        "transformation_type",
        error_cls=TransformationContractValidationError,
    )

    # preconditions
    pre = contract.preconditions
    if not isinstance(pre, TransformationPreconditions):
        raise TransformationContractValidationError(
            "preconditions deve ser instância válida de TransformationPreconditions.",
            reason="invalid_preconditions",
        )
    if (
        isinstance(pre.source_model_ids, (str, bytes))
        or not isinstance(pre.source_model_ids, Sequence)
        or len(pre.source_model_ids) < 1
    ):
        raise TransformationContractValidationError(
            "preconditions.source_model_ids exige ao menos 1 modelo de origem.",
            reason="invalid_source_model_ids",
        )
    cleaned_src_ids: list[str] = []
    for idx, src_id in enumerate(pre.source_model_ids):
        cleaned_src_ids.append(
            _require_bounded_str(
                src_id,
                f"preconditions.source_model_ids[{idx}]",
                min_len=3,
                max_len=128,
                error_cls=TransformationContractValidationError,
                forbid_mutable_alias=True,
            )
        )
    if len(set(cleaned_src_ids)) != len(cleaned_src_ids):
        raise TransformationContractValidationError(
            "preconditions.source_model_ids exige itens únicos (uniqueItems: true).",
            reason="duplicate_source_model_ids",
        )

    if (
        isinstance(pre.source_weights_sha256, (str, bytes))
        or not isinstance(pre.source_weights_sha256, Sequence)
        or len(pre.source_weights_sha256) < 1
    ):
        raise TransformationContractValidationError(
            "preconditions.source_weights_sha256 exige ao menos 1 digest SHA-256.",
            reason="invalid_source_weights_sha256",
        )
    cleaned_src_shas = [
        _require_sha256_hex(
            sha,
            f"preconditions.source_weights_sha256[{idx}]",
            error_cls=TransformationContractValidationError,
        )
        for idx, sha in enumerate(pre.source_weights_sha256)
    ]

    target_model_id = _require_bounded_str(
        pre.target_model_id,
        "preconditions.target_model_id",
        min_len=3,
        max_len=128,
        error_cls=TransformationContractValidationError,
        forbid_mutable_alias=True,
    )
    if target_model_id in cleaned_src_ids:
        raise TransformationContractValidationError(
            f"ARK-M2: preconditions.target_model_id ({target_model_id!r}) não pode coincidir "
            "com nenhum modelo de origem.",
            reason=REASON_SILENT_IDENTITY_MUTATION,
            invariant="ARK-M2",
        )

    compat_verified = _require_bool(
        pre.structural_compatibility_verified,
        "preconditions.structural_compatibility_verified",
        error_cls=TransformationContractValidationError,
    )
    _require_sha256_hex(
        pre.compatibility_report_digest,
        "preconditions.compatibility_report_digest",
        error_cls=TransformationContractValidationError,
    )
    _require_sha256_hex(
        pre.policy_approval_digest,
        "preconditions.policy_approval_digest",
        error_cls=TransformationContractValidationError,
    )
    executor_id = _require_bounded_str(
        pre.executor_id,
        "preconditions.executor_id",
        min_len=3,
        max_len=128,
        error_cls=TransformationContractValidationError,
    )
    evaluator_id = _require_bounded_str(
        pre.evaluator_id,
        "preconditions.evaluator_id",
        min_len=3,
        max_len=128,
        error_cls=TransformationContractValidationError,
    )

    # operation
    op = contract.operation
    if not isinstance(op, TransformationOperation):
        raise TransformationContractValidationError(
            "operation deve ser instância válida de TransformationOperation.",
            reason="invalid_operation",
        )
    _require_bounded_str(
        op.operator_name,
        "operation.operator_name",
        min_len=3,
        max_len=128,
        error_cls=TransformationContractValidationError,
    )
    _require_sha256_hex(
        op.parameters_digest,
        "operation.parameters_digest",
        error_cls=TransformationContractValidationError,
    )
    if (
        isinstance(op.input_artifact_digests, (str, bytes))
        or not isinstance(op.input_artifact_digests, Sequence)
        or len(op.input_artifact_digests) < 1
    ):
        raise TransformationContractValidationError(
            "operation.input_artifact_digests exige ao menos 1 digest SHA-256.",
            reason="invalid_input_artifact_digests",
        )
    for idx, digest in enumerate(op.input_artifact_digests):
        _require_sha256_hex(
            digest,
            f"operation.input_artifact_digests[{idx}]",
            error_cls=TransformationContractValidationError,
        )
    output_weights_sha = _require_sha256_hex(
        op.output_weights_sha256,
        "operation.output_weights_sha256",
        error_cls=TransformationContractValidationError,
    )
    if any(hmac.compare_digest(output_weights_sha, s) for s in cleaned_src_shas):
        raise TransformationContractValidationError(
            "ARK-M2: operation.output_weights_sha256 não pode ser igual a source_weights_sha256.",
            reason=REASON_SILENT_WEIGHTS_MUTATION,
            invariant="ARK-M2",
        )
    _require_sha256_hex(
        op.output_passport_digest,
        "operation.output_passport_digest",
        error_cls=TransformationContractValidationError,
    )
    _require_strict_int(
        op.seed,
        "operation.seed",
        min_value=0,
        error_cls=TransformationContractValidationError,
    )
    _require_strict_int(
        op.executed_at_unix,
        "operation.executed_at_unix",
        min_value=MIN_UNIX_TIMESTAMP_FOUNDRY_P2,
        error_cls=TransformationContractValidationError,
    )

    # postconditions
    post = contract.postconditions
    if not isinstance(post, TransformationPostconditions):
        raise TransformationContractValidationError(
            "postconditions deve ser instância válida de TransformationPostconditions.",
            reason="invalid_postconditions",
        )
    integrity_ok = _require_bool(
        post.structural_integrity_passed,
        "postconditions.structural_integrity_passed",
        error_cls=TransformationContractValidationError,
    )
    post_nan = _require_bool(
        post.nan_or_inf_detected,
        "postconditions.nan_or_inf_detected",
        error_cls=TransformationContractValidationError,
    )
    regression_ok = _require_bool(
        post.regression_check_passed,
        "postconditions.regression_check_passed",
        error_cls=TransformationContractValidationError,
    )
    _require_optional_bool(
        post.teacher_disagreement_preserved,
        "postconditions.teacher_disagreement_preserved",
        error_cls=TransformationContractValidationError,
    )
    _require_optional_bool(
        post.moe_audit_passed,
        "postconditions.moe_audit_passed",
        error_cls=TransformationContractValidationError,
    )

    # evidence
    ev = contract.evidence
    if not isinstance(ev, TransformationEvidence):
        raise TransformationContractValidationError(
            "evidence deve ser instância válida de TransformationEvidence.",
            reason="invalid_evidence",
        )
    _require_sha256_hex(
        ev.baseline_eval_digest,
        "evidence.baseline_eval_digest",
        error_cls=TransformationContractValidationError,
    )
    _require_sha256_hex(
        ev.candidate_eval_digest,
        "evidence.candidate_eval_digest",
        error_cls=TransformationContractValidationError,
    )
    growth_cert_digest = _require_optional_sha256_hex(
        ev.growth_certificate_digest,
        "evidence.growth_certificate_digest",
        error_cls=TransformationContractValidationError,
    )
    _require_optional_sha256_hex(
        ev.moe_audit_report_digest,
        "evidence.moe_audit_report_digest",
        error_cls=TransformationContractValidationError,
    )
    _require_sha256_hex(
        ev.logs_sha256,
        "evidence.logs_sha256",
        error_cls=TransformationContractValidationError,
    )

    # promotion
    promo = contract.promotion
    if not isinstance(promo, TransformationPromotion):
        raise TransformationContractValidationError(
            "promotion deve ser instância válida de TransformationPromotion.",
            reason="invalid_promotion",
        )
    decision = _parse_enum_member(
        promo.decision,
        TransformationDecision,
        "promotion.decision",
        error_cls=TransformationContractValidationError,
    )
    status = _parse_enum_member(
        promo.assurance_status,
        AssuranceGateStatus,
        "promotion.assurance_status",
        error_cls=TransformationContractValidationError,
    )
    if isinstance(promo.blocking_reasons, (str, bytes)) or not isinstance(
        promo.blocking_reasons, Sequence
    ):
        raise TransformationContractValidationError(
            "promotion.blocking_reasons deve ser sequência de strings.",
            reason="invalid_blocking_reasons",
        )
    for idx, item in enumerate(promo.blocking_reasons):
        if not isinstance(item, str) or not item.strip():
            raise TransformationContractValidationError(
                f"promotion.blocking_reasons[{idx}] deve ser string não vazia.",
                reason="invalid_blocking_reasons",
            )
    _require_strict_int(
        promo.decided_at_unix,
        "promotion.decided_at_unix",
        min_value=MIN_UNIX_TIMESTAMP_FOUNDRY_P2,
        error_cls=TransformationContractValidationError,
    )

    # Condicional normativa de promoção:
    # decision == ACCEPTED => assurance_status == VERIFIED_IN_PROTOCOL_SCOPE e blocking_reasons == []
    if decision is TransformationDecision.ACCEPTED:
        if (
            status is not AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
            or len(promo.blocking_reasons) != 0
        ):
            raise TransformationContractValidationError(
                "Condicional de promoção violada: decision='ACCEPTED' exige "
                "assurance_status='VERIFIED_IN_PROTOCOL_SCOPE' e blocking_reasons=[].",
                reason=REASON_TRANSFORMATION_PROMOTION_INCONSISTENT,
            )
        if executor_id.lower() == evaluator_id.lower():
            raise TransformationContractValidationError(
                "ARK-M8: decision='ACCEPTED' proibido quando executor_id == evaluator_id.",
                reason=REASON_EVALUATOR_NOT_INDEPENDENT,
                invariant="ARK-M8",
            )
        if not compat_verified:
            raise TransformationContractValidationError(
                "decision='ACCEPTED' exige structural_compatibility_verified=True.",
                reason=REASON_PRECONDITION_COMPATIBILITY_NOT_VERIFIED,
            )
        if not integrity_ok:
            raise TransformationContractValidationError(
                "decision='ACCEPTED' exige structural_integrity_passed=True.",
                reason=REASON_POSTCONDITION_INTEGRITY_FAILED,
            )
        if post_nan:
            raise TransformationContractValidationError(
                "ARK-M10: decision='ACCEPTED' proibido com nan_or_inf_detected=True.",
                reason=REASON_POSTCONDITION_NAN_OR_INF_DETECTED,
                invariant="ARK-M10",
            )
        if not regression_ok:
            raise TransformationContractValidationError(
                "decision='ACCEPTED' exige regression_check_passed=True.",
                reason=REASON_POSTCONDITION_REGRESSION_CHECK_FAILED,
            )
        if t_type is TransformationType.PROGRESSIVE_GROWTH and growth_cert_digest is None:
            raise TransformationContractValidationError(
                "PROGRESSIVE_GROWTH com decision='ACCEPTED' exige evidence.growth_certificate_digest.",
                reason=REASON_MISSING_GROWTH_CERTIFICATE,
            )

    return contract


def verify_growth_artifacts_against_passport_and_manifest(
    *,
    growth_certificate: GrowthCertificate | Mapping[str, Any] | None,
    transformation_contract: TransformationContract | Mapping[str, Any] | None,
    model_passport: ModelPassport | None = None,
    manifest: ModelArtifactManifest | None = None,
    expected_weights_sha256: str | None = None,
) -> GrowthCrossVerificationResult:
    """Verifica em tempo constante (`hmac.compare_digest`) `GrowthCertificate`, `TransformationContract`, `ModelPassport` e `ModelArtifactManifest`."""
    blocking: list[str] = []
    inconclusive: list[str] = []
    checked: list[str] = []

    if growth_certificate is None:
        blocking.append(REASON_MISSING_GROWTH_CERTIFICATE)
    if transformation_contract is None:
        blocking.append(REASON_MISSING_TRANSFORMATION_CONTRACT)
    if blocking:
        return GrowthCrossVerificationResult(
            verified=False,
            growth_certificate_digest="",
            transformation_contract_digest="",
            checked_fields=tuple(checked),
            blocking_reasons=tuple(dict.fromkeys(blocking)),
            inconclusive_reasons=(),
        )

    validated_cert: GrowthCertificate | None = None
    validated_contract: TransformationContract | None = None
    cert_digest = ""
    contract_digest = ""

    try:
        assert growth_certificate is not None
        validated_cert = validate_growth_certificate(growth_certificate)
        cert_digest = compute_growth_certificate_digest(validated_cert)
        checked.append("growth_certificate_schema")
    except GrowthCertificateValidationError as exc:
        blocking.extend(exc.reasons)

    try:
        assert transformation_contract is not None
        validated_contract = validate_transformation_contract(transformation_contract)
        contract_digest = compute_transformation_contract_digest(validated_contract)
        checked.append("transformation_contract_schema")
    except TransformationContractValidationError as exc:
        blocking.extend(exc.reasons)

    if validated_cert is None or validated_contract is None:
        return GrowthCrossVerificationResult(
            verified=False,
            growth_certificate_digest=cert_digest,
            transformation_contract_digest=contract_digest,
            checked_fields=tuple(checked),
            blocking_reasons=tuple(dict.fromkeys(blocking)),
            inconclusive_reasons=(),
        )

    # 1. Independência ARK-M8
    checked.append("ark_m8_role_separation")
    if (
        validated_contract.preconditions.executor_id.strip().lower()
        == validated_contract.preconditions.evaluator_id.strip().lower()
    ):
        blocking.append(REASON_EVALUATOR_NOT_INDEPENDENT)
    if (
        validated_contract.preconditions.executor_id.strip().lower()
        == validated_cert.evaluator_id.strip().lower()
    ):
        blocking.append(REASON_EVALUATOR_NOT_INDEPENDENT)
    if validated_contract.preconditions.evaluator_id.strip() != validated_cert.evaluator_id.strip():
        blocking.append(REASON_GROWTH_EVALUATOR_MISMATCH)

    # 2. Vereditos de GrowthCertificate e TransformationContract (ARK-M3)
    checked.append("verdicts_and_ark_m3")
    cert_verdict = _parse_enum_member(
        validated_cert.verdict,
        GrowthVerdict,
        "verdict",
        error_cls=GrowthCertificateValidationError,
    )
    promo_decision = _parse_enum_member(
        validated_contract.promotion.decision,
        TransformationDecision,
        "promotion.decision",
        error_cls=TransformationContractValidationError,
    )
    if cert_verdict is GrowthVerdict.REJECTED:
        pre = validated_cert.pre_train_functional_preservation
        post = validated_cert.post_train_competence_retention
        if pre.nan_or_inf_detected:
            blocking.append(REASON_PRE_TRAIN_NAN_OR_INF_DETECTED)
        if pre.max_abs_logit_diff > pre.epsilon_logit_threshold:
            blocking.append(REASON_PRE_TRAIN_LOGIT_DIFF_EXCEEDED)
        if pre.mean_kl_divergence > pre.epsilon_kl_threshold:
            blocking.append(REASON_PRE_TRAIN_KL_DIVERGENCE_EXCEEDED)
        if not pre.passed:
            blocking.append(REASON_PRE_TRAIN_FUNCTIONAL_PRESERVATION_FAILED)
        if not post.evaluation_executed:
            blocking.append(REASON_POST_TRAIN_EVALUATION_NOT_EXECUTED)
        if post.critical_regression_detected:
            blocking.append(REASON_POST_TRAIN_CRITICAL_REGRESSION)
        if not post.passed:
            blocking.append(REASON_POST_TRAIN_COMPETENCE_RETENTION_FAILED)
        blocking.append(REASON_GROWTH_CERTIFICATE_NOT_ACCEPTED)
    elif cert_verdict is GrowthVerdict.INCONCLUSIVE:
        inconclusive.append(REASON_GROWTH_CERTIFICATE_INCONCLUSIVE)

    if promo_decision is TransformationDecision.REJECTED:
        blocking.extend(validated_contract.promotion.blocking_reasons)
        blocking.append(REASON_TRANSFORMATION_CONTRACT_NOT_ACCEPTED)
    elif promo_decision is TransformationDecision.INCONCLUSIVE:
        inconclusive.extend(validated_contract.promotion.blocking_reasons)
        inconclusive.append(REASON_TRANSFORMATION_CONTRACT_INCONCLUSIVE)

    # 3. Amarração criptográfica em tempo constante GrowthCertificate <-> TransformationContract
    checked.append("certificate_contract_digest_binding")
    if not hmac.compare_digest(
        validated_cert.transformation_contract_id.strip(),
        validated_contract.contract_id.strip(),
    ):
        blocking.append(REASON_TRANSFORMATION_CONTRACT_ID_MISMATCH)

    if validated_contract.evidence.growth_certificate_digest is None or not hmac.compare_digest(
        validated_contract.evidence.growth_certificate_digest.strip().lower(),
        cert_digest,
    ):
        blocking.append(REASON_GROWTH_CERTIFICATE_DIGEST_MISMATCH)

    if validated_cert.parent_model_id.strip() not in {
        s.strip() for s in validated_contract.preconditions.source_model_ids
    }:
        blocking.append(REASON_GROWTH_PARENT_LINEAGE_MISMATCH)

    if not any(
        hmac.compare_digest(
            validated_cert.parent_weights_sha256.strip().lower(),
            src_sha.strip().lower(),
        )
        for src_sha in validated_contract.preconditions.source_weights_sha256
    ):
        blocking.append(REASON_GROWTH_WEIGHTS_SHA256_MISMATCH)

    if (
        validated_cert.child_model_id.strip()
        != validated_contract.preconditions.target_model_id.strip()
    ):
        blocking.append(REASON_GROWTH_MODEL_ID_MISMATCH)

    if not hmac.compare_digest(
        validated_cert.child_weights_sha256.strip().lower(),
        validated_contract.operation.output_weights_sha256.strip().lower(),
    ):
        blocking.append(REASON_GROWTH_WEIGHTS_SHA256_MISMATCH)

    if not hmac.compare_digest(
        validated_cert.post_train_competence_retention.baseline_eval_digest.strip().lower(),
        validated_contract.evidence.baseline_eval_digest.strip().lower(),
    ) or not hmac.compare_digest(
        validated_cert.post_train_competence_retention.child_eval_digest.strip().lower(),
        validated_contract.evidence.candidate_eval_digest.strip().lower(),
    ):
        blocking.append(REASON_GROWTH_EVAL_DIGEST_MISMATCH)

    # 4. Amarração em tempo constante contra ModelPassport (EVOLVED)
    if model_passport is not None:
        checked.append("passport_evolved_binding")
        passport_kind = (
            model_passport.passport_kind
            if isinstance(model_passport.passport_kind, PassportKind)
            else PassportKind(str(model_passport.passport_kind).strip())
        )
        if passport_kind is not PassportKind.EVOLVED:
            blocking.append(REASON_EVOLVED_PASSPORT_REQUIRED)
        if model_passport.identity.model_id.strip() != validated_cert.child_model_id.strip():
            blocking.append(REASON_GROWTH_MODEL_ID_MISMATCH)
        if validated_cert.parent_model_id.strip() not in {
            p.strip() for p in model_passport.identity.parent_ids
        }:
            blocking.append(REASON_GROWTH_PARENT_LINEAGE_MISMATCH)
        if not hmac.compare_digest(
            model_passport.weights.weights_sha256.strip().lower(),
            validated_cert.child_weights_sha256.strip().lower(),
        ):
            blocking.append(REASON_GROWTH_WEIGHTS_SHA256_MISMATCH)
        passport_digest = compute_model_passport_digest(model_passport)
        if not hmac.compare_digest(
            validated_contract.operation.output_passport_digest.strip().lower(),
            passport_digest,
        ):
            blocking.append(REASON_GROWTH_PASSPORT_DIGEST_MISMATCH)

    # 5. Amarração em tempo constante contra ModelArtifactManifest / weights_sha256 do bundle
    if manifest is not None:
        checked.append("manifest_binding")
        if manifest.model_id.strip() != validated_cert.child_model_id.strip():
            blocking.append(REASON_GROWTH_MODEL_ID_MISMATCH)
        if not hmac.compare_digest(
            manifest.weights_sha256.strip().lower(),
            validated_cert.child_weights_sha256.strip().lower(),
        ):
            blocking.append(REASON_GROWTH_WEIGHTS_SHA256_MISMATCH)

    if expected_weights_sha256 is not None:
        checked.append("expected_weights_sha256_binding")
        if not hmac.compare_digest(
            expected_weights_sha256.strip().lower(),
            validated_cert.child_weights_sha256.strip().lower(),
        ):
            blocking.append(REASON_GROWTH_WEIGHTS_SHA256_MISMATCH)

    dedup_blocking = tuple(dict.fromkeys(blocking))
    dedup_inconclusive = tuple(dict.fromkeys(inconclusive))
    verified = len(dedup_blocking) == 0 and len(dedup_inconclusive) == 0
    return GrowthCrossVerificationResult(
        verified=verified,
        growth_certificate_digest=cert_digest,
        transformation_contract_digest=contract_digest,
        checked_fields=tuple(checked),
        blocking_reasons=dedup_blocking,
        inconclusive_reasons=dedup_inconclusive,
    )


class ProgressiveGrowthOperator:
    """Implementação canônica fail-closed de `ProgressiveGrowthOperatorProtocol`."""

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
        return execute_progressive_growth(
            parent,
            growth_axis=growth_axis,
            extra_d_model=extra_d_model,
            extra_ffn_dim=extra_ffn_dim,
            extra_layers=extra_layers,
            seed=seed,
            probe_sample_count=probe_sample_count,
            epsilon_logit_threshold=epsilon_logit_threshold,
            epsilon_kl_threshold=epsilon_kl_threshold,
        )


class GrowthCertificateValidator:
    """Implementação canônica fail-closed de `GrowthCertificateValidatorProtocol`."""

    def validate(self, certificate: GrowthCertificate | Mapping[str, Any]) -> GrowthCertificate:
        return validate_growth_certificate(certificate)


class TransformationContractValidator:
    """Implementação canônica fail-closed de `TransformationContractValidatorProtocol`."""

    def validate(
        self, contract: TransformationContract | Mapping[str, Any]
    ) -> TransformationContract:
        return validate_transformation_contract(contract)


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
    "GrowthCertificateValidator",
    "GrowthCertificateValidatorProtocol",
    "GrowthCrossVerificationResult",
    "GrowthVerdict",
    "ParameterDelta",
    "PostTrainCompetenceRetention",
    "PreTrainFunctionalPreservation",
    "ProgressiveGrowthError",
    "ProgressiveGrowthExecutionResult",
    "ProgressiveGrowthModelWeights",
    "ProgressiveGrowthOperator",
    "ProgressiveGrowthOperatorProtocol",
    "ResidualBlockWeights",
    "TransformationContract",
    "TransformationContractValidationError",
    "TransformationContractValidator",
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
