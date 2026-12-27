"""Contratos, schemas fechados e interfaces canônicas da Universal Systems Foundry (USF) — Fase 1 (`F1`).

Este módulo define a superfície contratual normativa da Universal Systems Foundry (`v0.1`):
- 9 JSON Schemas Draft 2020-12 estritamente fechados (`additionalProperties: false`
  recursivo em todos os objetos), com resolução local via `referencing.Registry` offline;
- Enums fechados (`LifecycleState`, `EpistemicClaim`, `TrustZone`, `Plane`,
  `DependencyKind`, `Verdict`, `PortDirection`, `DeliverySemantics`, `PolicyOutcome`);
- 9 dataclasses imutáveis (`UCC`, `PC`, `EC`, `AC`, `EVC`, `PolicyDecision`,
  `LifecycleTransition`, `EventEnvelope`, `LabManifest`);
- Códigos de erro canônicos (`ERR_BUILD_GRAPH_CYCLE`, `ERR_IDEMPOTENCY_CONFLICT`,
  `ERR_OPEN_SCHEMA_FORBIDDEN`, `ERR_LEAST_PRIVILEGE_VIOLATION`, `ERR_PORT_INCOMPATIBLE`,
  `ERR_LIFECYCLE_REVOKED_TERMINAL`, entre outros) e exceção `UsfContractError`;
- Protocolos públicos para validação de schema, compatibilidade de portas (`USF-PC-COMPAT`)
  e máquina de estados de ciclo de vida (`LC`).
"""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

# =============================================================================
# Constantes Canônicas USF F1
# =============================================================================

USF_CONTRACTS_VERSION: str = "0.1.0"
USF_CANON_PROFILE: str = "USF-CANON-1"
JSON_SCHEMA_DRAFT_2020_12: str = "https://json-schema.org/draft/2020-12/schema"
USF_SCHEMA_BASE_URI: str = "https://arkhe.io/schemas/usf/v0.1"

USF_MAX_SAFE_INT: int = (2**53) - 1
USF_MIN_SAFE_INT: int = -USF_MAX_SAFE_INT

SHA256_HEX_PATTERN: str = r"^[a-f0-9]{64}$"
LAB_ID_PATTERN: str = r"^LAB-(0[1-9]|1[0-9]|2[0-5])$"
SEMVER_PATTERN: str = r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$"
RFC3339_UTC_PATTERN: str = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$"
IDENTIFIER_PATTERN: str = r"^[A-Za-z0-9._:/-]+$"

USF_DEFAULT_DIGEST_EXCLUDED_FIELDS: tuple[str, ...] = (
    "content_digest",
    "signature",
    "decision_digest",
)


# =============================================================================
# Códigos de Erro Canônicos e Exceção Fail-Closed
# =============================================================================


class UsfErrorCode(str, Enum):
    """Códigos de erro canônicos da Universal Systems Foundry (fail-closed)."""

    ERR_SCHEMA_VALIDATION = "ERR_SCHEMA_VALIDATION"
    ERR_OPEN_SCHEMA_FORBIDDEN = "ERR_OPEN_SCHEMA_FORBIDDEN"
    ERR_UNKNOWN_SCHEMA = "ERR_UNKNOWN_SCHEMA"
    ERR_OFFLINE_REF_BLOCKED = "ERR_OFFLINE_REF_BLOCKED"
    ERR_CANONICALIZATION_FAILED = "ERR_CANONICALIZATION_FAILED"
    ERR_NON_NFC_INPUT = "ERR_NON_NFC_INPUT"
    ERR_DUPLICATE_KEY = "ERR_DUPLICATE_KEY"
    ERR_UNSAFE_INTEGER = "ERR_UNSAFE_INTEGER"
    ERR_DIGEST_MISMATCH = "ERR_DIGEST_MISMATCH"
    ERR_LEAST_PRIVILEGE_VIOLATION = "ERR_LEAST_PRIVILEGE_VIOLATION"
    ERR_PORT_INCOMPATIBLE = "ERR_PORT_INCOMPATIBLE"
    ERR_PORT_DIRECTION_MISMATCH = "ERR_PORT_DIRECTION_MISMATCH"
    ERR_PORT_TYPE_MISMATCH = "ERR_PORT_TYPE_MISMATCH"
    ERR_PORT_SCHEMA_REF_MISMATCH = "ERR_PORT_SCHEMA_REF_MISMATCH"
    ERR_PORT_SEMVER_DISJOINT = "ERR_PORT_SEMVER_DISJOINT"
    ERR_PORT_POLICY_DENIED = "ERR_PORT_POLICY_DENIED"
    ERR_PORT_DELIVERY_SEMANTICS_MISMATCH = "ERR_PORT_DELIVERY_SEMANTICS_MISMATCH"
    ERR_PORT_PAYLOAD_LIMIT_EXCEEDED = "ERR_PORT_PAYLOAD_LIMIT_EXCEEDED"
    ERR_SEMVER_INVALID = "ERR_SEMVER_INVALID"
    ERR_LIFECYCLE_INVALID_TRANSITION = "ERR_LIFECYCLE_INVALID_TRANSITION"
    ERR_LIFECYCLE_REVOKED_TERMINAL = "ERR_LIFECYCLE_REVOKED_TERMINAL"
    ERR_LIFECYCLE_MISSING_EVIDENCE = "ERR_LIFECYCLE_MISSING_EVIDENCE"
    ERR_BUILD_GRAPH_CYCLE = "ERR_BUILD_GRAPH_CYCLE"
    ERR_IDEMPOTENCY_CONFLICT = "ERR_IDEMPOTENCY_CONFLICT"
    ERR_REPLAY_DETECTED = "ERR_REPLAY_DETECTED"
    ERR_POLICY_DENIED = "ERR_POLICY_DENIED"
    ERR_POLICY_EXPIRED = "ERR_POLICY_EXPIRED"
    ERR_POLICY_REVOKED = "ERR_POLICY_REVOKED"


ERR_SCHEMA_VALIDATION: str = UsfErrorCode.ERR_SCHEMA_VALIDATION.value
ERR_OPEN_SCHEMA_FORBIDDEN: str = UsfErrorCode.ERR_OPEN_SCHEMA_FORBIDDEN.value
ERR_UNKNOWN_SCHEMA: str = UsfErrorCode.ERR_UNKNOWN_SCHEMA.value
ERR_OFFLINE_REF_BLOCKED: str = UsfErrorCode.ERR_OFFLINE_REF_BLOCKED.value
ERR_CANONICALIZATION_FAILED: str = UsfErrorCode.ERR_CANONICALIZATION_FAILED.value
ERR_NON_NFC_INPUT: str = UsfErrorCode.ERR_NON_NFC_INPUT.value
ERR_DUPLICATE_KEY: str = UsfErrorCode.ERR_DUPLICATE_KEY.value
ERR_UNSAFE_INTEGER: str = UsfErrorCode.ERR_UNSAFE_INTEGER.value
ERR_DIGEST_MISMATCH: str = UsfErrorCode.ERR_DIGEST_MISMATCH.value
ERR_LEAST_PRIVILEGE_VIOLATION: str = UsfErrorCode.ERR_LEAST_PRIVILEGE_VIOLATION.value
ERR_PORT_INCOMPATIBLE: str = UsfErrorCode.ERR_PORT_INCOMPATIBLE.value
ERR_PORT_DIRECTION_MISMATCH: str = UsfErrorCode.ERR_PORT_DIRECTION_MISMATCH.value
ERR_PORT_TYPE_MISMATCH: str = UsfErrorCode.ERR_PORT_TYPE_MISMATCH.value
ERR_PORT_SCHEMA_REF_MISMATCH: str = UsfErrorCode.ERR_PORT_SCHEMA_REF_MISMATCH.value
ERR_PORT_SEMVER_DISJOINT: str = UsfErrorCode.ERR_PORT_SEMVER_DISJOINT.value
ERR_PORT_POLICY_DENIED: str = UsfErrorCode.ERR_PORT_POLICY_DENIED.value
ERR_PORT_DELIVERY_SEMANTICS_MISMATCH: str = UsfErrorCode.ERR_PORT_DELIVERY_SEMANTICS_MISMATCH.value
ERR_PORT_PAYLOAD_LIMIT_EXCEEDED: str = UsfErrorCode.ERR_PORT_PAYLOAD_LIMIT_EXCEEDED.value
ERR_SEMVER_INVALID: str = UsfErrorCode.ERR_SEMVER_INVALID.value
ERR_LIFECYCLE_INVALID_TRANSITION: str = UsfErrorCode.ERR_LIFECYCLE_INVALID_TRANSITION.value
ERR_LIFECYCLE_REVOKED_TERMINAL: str = UsfErrorCode.ERR_LIFECYCLE_REVOKED_TERMINAL.value
ERR_LIFECYCLE_MISSING_EVIDENCE: str = UsfErrorCode.ERR_LIFECYCLE_MISSING_EVIDENCE.value
ERR_BUILD_GRAPH_CYCLE: str = UsfErrorCode.ERR_BUILD_GRAPH_CYCLE.value
ERR_IDEMPOTENCY_CONFLICT: str = UsfErrorCode.ERR_IDEMPOTENCY_CONFLICT.value
ERR_REPLAY_DETECTED: str = UsfErrorCode.ERR_REPLAY_DETECTED.value
ERR_POLICY_DENIED: str = UsfErrorCode.ERR_POLICY_DENIED.value
ERR_POLICY_EXPIRED: str = UsfErrorCode.ERR_POLICY_EXPIRED.value
ERR_POLICY_REVOKED: str = UsfErrorCode.ERR_POLICY_REVOKED.value


class UsfContractError(ValueError):
    """Exceção determinística fail-closed para violações de contratos USF."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = ERR_SCHEMA_VALIDATION,
        invariant: str | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.invariant = invariant
        self.details: dict[str, Any] = dict(details) if details is not None else {}


# =============================================================================
# Enums Fechados USF F1
# =============================================================================


class LifecycleState(str, Enum):
    """Estados canônicos da máquina de estados de ciclo de vida (`LC`)."""

    DRAFT = "DRAFT"
    SPECIFIED = "SPECIFIED"
    IMPLEMENTED = "IMPLEMENTED"
    VERIFICATION_PENDING = "VERIFICATION_PENDING"
    VERIFIED = "VERIFIED"
    HOMOLOGATED = "HOMOLOGATED"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"
    QUARANTINED = "QUARANTINED"
    DEPRECATED = "DEPRECATED"
    REVOKED = "REVOKED"


class EpistemicClaim(str, Enum):
    """Nível epistêmico explícito de afirmações e capacidades (nunca intercambiáveis)."""

    DECLARED = "DECLARED"
    SPECIFIED = "SPECIFIED"
    IMPLEMENTED = "IMPLEMENTED"
    VERIFIED = "VERIFIED"
    HOMOLOGATED = "HOMOLOGATED"


class TrustZone(str, Enum):
    """Zonas de confiança canônicas da Universal Systems Foundry (`Z0..Z6`)."""

    Z0 = "Z0"  # Host físico e sistema operacional hospedeiro
    Z1 = "Z1"  # Platform Control Plane (identidade, política, catálogo, orquestração)
    Z2 = "Z2"  # Artifact Zone (armazenamento endereçado por conteúdo)
    Z3 = "Z3"  # Worker Zone (execução isolada)
    Z4 = "Z4"  # Project Zone (código-fonte e dados de projeto)
    Z5 = "Z5"  # External Zone (rede e serviços externos)
    Z6 = "Z6"  # Evidence Zone (evidências, proveniência e atestações)


class Plane(str, Enum):
    """Planos arquiteturais da Universal Systems Foundry (`P0..P7` + camada transversal `T`)."""

    P0 = "P0"  # Host & Physical Substrate
    P1 = "P1"  # Trust, Security & Evidence (nomenclatura alternativa de plano)
    P2 = "P2"  # Computational Substrate
    P3 = "P3"  # Language & Developer Toolchain
    P4 = "P4"  # Systems & Services
    P5 = "P5"  # Execution & Simulation
    P6 = "P6"  # Orchestration & Artifact Lifecycle
    P7 = "P7"  # Unified Workbench UI
    T = "T"  # Trust, Security & Evidence (camada transversal)


class DependencyKind(str, Enum):
    """Classificação normativa de dependências entre laboratórios/componentes."""

    HARD = "H"
    SOFT = "S"
    INTEROP = "I"
    BASELINE_HOST = "B"


class Verdict(str, Enum):
    """Veredito tipado de evidência e avaliação de conformidade."""

    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"
    NOT_RUN = "NOT_RUN"
    INVALIDATED = "INVALIDATED"
    REVOKED = "REVOKED"


class PortDirection(str, Enum):
    """Direção de uma porta tipada (`PC`)."""

    INPUT = "INPUT"
    OUTPUT = "OUTPUT"


class DeliverySemantics(str, Enum):
    """Semântica de entrega declarada por uma porta (`PC`)."""

    AT_MOST_ONCE = "AT_MOST_ONCE"
    AT_LEAST_ONCE = "AT_LEAST_ONCE"
    EXACTLY_ONCE = "EXACTLY_ONCE"


class PolicyOutcome(str, Enum):
    """Resultado explícito de uma decisão do Policy Engine."""

    ALLOW = "ALLOW"
    DENY = "DENY"


# =============================================================================
# Dataclasses Imutáveis (9 Contratos + Tipos de Suporte)
# =============================================================================


@dataclass(frozen=True)
class DependencySpec:
    """Referência tipada de dependência declarada por um componente."""

    component_id: str
    kind: DependencyKind
    version_range: str
    interface_ref: str


@dataclass(frozen=True)
class CapabilityClaim:
    """Capacidade declarada com fronteira epistêmica explícita (`DECLARED != VERIFIED`)."""

    name: str
    claim: EpistemicClaim


@dataclass(frozen=True)
class PC:
    """Port Contract (`PC`) — contrato tipado de porta de entrada ou saída."""

    port_id: str
    direction: PortDirection
    data_type: str
    schema_ref: str
    semver_range: str
    transport: str
    delivery_semantics: DeliverySemantics
    authentication_required: bool
    authorization_scope: str
    maximum_payload_bytes: int
    timeout_ms: int
    failure_semantics: str
    policy_tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class UCC:
    """Universal Component Contract (`UCC`) — declaração canônica de componente."""

    component_id: str
    component_type: str
    display_name: str
    version: str
    contract_version: str
    plane: Plane
    trust_zone: TrustZone
    implementation_ref: str
    source_digest: str
    build_profile: str
    inputs: tuple[PC, ...]
    outputs: tuple[PC, ...]
    dependencies: tuple[DependencySpec, ...]
    capabilities: tuple[CapabilityClaim, ...]
    requested_permissions: tuple[str, ...]
    execution_model: str
    resource_limits: Mapping[str, int]
    health_contract: str
    test_profile: str
    evidence_refs: tuple[str, ...]
    lifecycle_state: LifecycleState
    content_digest: str | None = None


@dataclass(frozen=True)
class EC:
    """Execution Contract (`EC`) — contrato obrigatório para execução via Execution Broker."""

    execution_id: str
    component_id: str
    artifact_digest: str
    runtime: str
    target_arch: str
    trust_zone: TrustZone
    inputs: tuple[str, ...]
    expected_outputs: tuple[str, ...]
    requested_permissions: tuple[str, ...]
    resource_limits: Mapping[str, int]
    timeout_ms: int
    termination_policy: str
    network_policy: str
    filesystem_policy: str
    persistence_policy: str
    observability_policy: str


@dataclass(frozen=True)
class AC:
    """Artifact Contract (`AC`) — unidade identificável e endereçada por conteúdo."""

    artifact_id: str
    component_id: str
    artifact_type: str
    version: str
    content_digest: str
    source_ref: str
    dependencies: tuple[str, ...]
    build_process_ref: str
    build_environment_digest: str
    test_refs: tuple[str, ...]
    verification_state: LifecycleState
    retention_policy: str
    signature: str | None = None


@dataclass(frozen=True)
class EVC:
    """Evidence Contract (`EVC`) — registro verificável vinculado a artefato e escopo."""

    evidence_id: str
    subject_ref: str
    subject_digest: str
    claim: EpistemicClaim
    method: str
    environment_digest: str
    executor_identity: str
    inputs_digest: str
    outputs_digest: str
    timestamp_utc: str
    verdict: Verdict
    limitations: tuple[str, ...]
    independent_verifier: str | None = None
    signature: str | None = None
    parent_evidence_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class PolicyDecision:
    """Decisão explícita e auditável do Policy Engine (`USF-I02` / `USF-I14`)."""

    decision_id: str
    policy_id: str
    principal_id: str
    action: str
    resource_ref: str
    outcome: PolicyOutcome
    approved_permissions: tuple[str, ...]
    denied_permissions: tuple[str, ...]
    issued_at_utc: str
    expires_at_utc: str
    revoked: bool
    reason_code: str
    decision_digest: str | None = None


@dataclass(frozen=True)
class LifecycleTransition:
    """Evento imutável de transição validada da máquina de estados `LC`."""

    transition_id: str
    subject_ref: str
    from_state: LifecycleState
    to_state: LifecycleState
    actor_id: str
    policy_decision_id: str
    content_digest: str
    timestamp_utc: str
    causal_seq: int
    reason_code: str
    previous_content_digest: str | None = None
    evidence_refs: tuple[str, ...] = ()
    automated_invalidation: bool = False


@dataclass(frozen=True)
class EventEnvelope:
    """Envelope canônico de eventos de auditoria e idempotência da USF."""

    event_id: str
    event_type: str
    event_schema_version: str
    actor_id: str
    subject_ref: str
    operation_id: str
    idempotency_key: str
    timestamp_utc: str
    correlation_id: str
    payload_digest: str
    causation_id: str | None = None
    previous_event_digest: str | None = None
    signature: str | None = None


@dataclass(frozen=True)
class LabManifest:
    """Manifesto canônico de laboratório (`LAB-01..LAB-25`) vinculando `UCC` e `EC`."""

    lab_id: str
    name: str
    family: str
    plane: Plane
    trust_zone: TrustZone
    component_contract: UCC
    execution_contract: EC
    dependencies: tuple[DependencySpec, ...]
    lifecycle_state: LifecycleState
    manifest_version: str


@dataclass(frozen=True)
class PortCompatibilityResult:
    """Resultado estruturado da verificação `USF-PC-COMPAT` entre duas portas."""

    compatible: bool
    error_codes: tuple[str, ...] = field(default_factory=tuple)
    reasons: tuple[str, ...] = field(default_factory=tuple)
    negotiated_semver_range: str | None = None


# =============================================================================
# Protocolos Públicos (Interfaces Formais)
# =============================================================================


@runtime_checkable
class UsfSchemaValidatorProtocol(Protocol):
    """Protocolo para validação offline de documentos contra os 9 schemas fechados USF."""

    def validate(self, schema_name: str, document: Mapping[str, Any]) -> None: ...


@runtime_checkable
class UsfPortCompatibilityProtocol(Protocol):
    """Protocolo para verificação `USF-PC-COMPAT` entre duas portas tipadas."""

    def check(
        self,
        a: PC,
        b: PC,
        *,
        policy_decision: PolicyDecision | None = None,
    ) -> PortCompatibilityResult: ...


@runtime_checkable
class UsfLifecycleStateMachineProtocol(Protocol):
    """Protocolo para avaliação fail-closed de transições do Lifecycle Contract (`LC`)."""

    def transition(
        self,
        *,
        transition_id: str,
        subject_ref: str,
        current_state: LifecycleState,
        target_state: LifecycleState,
        actor_id: str,
        policy_decision: PolicyDecision | None,
        recorded_content_digest: str,
        observed_content_digest: str,
        timestamp_utc: str,
        causal_seq: int,
        evidences: Sequence[EVC] = (),
    ) -> LifecycleTransition: ...


# =============================================================================
# 9 JSON Schemas Draft 2020-12 Fechados (`additionalProperties: false`)
# =============================================================================

_NON_EMPTY_STR: dict[str, Any] = {"type": "string", "minLength": 1}
_SHA256_STR: dict[str, Any] = {"type": "string", "pattern": SHA256_HEX_PATTERN}
_SEMVER_STR: dict[str, Any] = {"type": "string", "pattern": SEMVER_PATTERN}
_RFC3339_UTC_STR: dict[str, Any] = {"type": "string", "pattern": RFC3339_UTC_PATTERN}
_ID_STR: dict[str, Any] = {"type": "string", "minLength": 1, "pattern": IDENTIFIER_PATTERN}
_SAFE_NON_NEG_INT: dict[str, Any] = {
    "type": "integer",
    "minimum": 0,
    "maximum": USF_MAX_SAFE_INT,
}
_SAFE_POS_INT: dict[str, Any] = {
    "type": "integer",
    "minimum": 1,
    "maximum": USF_MAX_SAFE_INT,
}

_LIFECYCLE_STATE_ENUM: list[str] = [item.value for item in LifecycleState]
_EPISTEMIC_CLAIM_ENUM: list[str] = [item.value for item in EpistemicClaim]
_TRUST_ZONE_ENUM: list[str] = [item.value for item in TrustZone]
_PLANE_ENUM: list[str] = [item.value for item in Plane]
_DEPENDENCY_KIND_ENUM: list[str] = [item.value for item in DependencyKind]
_VERDICT_ENUM: list[str] = [item.value for item in Verdict]
_PORT_DIRECTION_ENUM: list[str] = [item.value for item in PortDirection]
_DELIVERY_SEMANTICS_ENUM: list[str] = [item.value for item in DeliverySemantics]
_POLICY_OUTCOME_ENUM: list[str] = [item.value for item in PolicyOutcome]

_RESOURCE_LIMITS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["cpu_ms", "memory_mb", "disk_mb"],
    "properties": {
        "cpu_ms": copy.deepcopy(_SAFE_POS_INT),
        "memory_mb": copy.deepcopy(_SAFE_POS_INT),
        "disk_mb": copy.deepcopy(_SAFE_NON_NEG_INT),
        "network_kbps": copy.deepcopy(_SAFE_NON_NEG_INT),
        "max_open_files": copy.deepcopy(_SAFE_POS_INT),
    },
}

_DEPENDENCY_SPEC_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["component_id", "kind", "version_range", "interface_ref"],
    "properties": {
        "component_id": copy.deepcopy(_ID_STR),
        "kind": {"type": "string", "enum": _DEPENDENCY_KIND_ENUM},
        "version_range": copy.deepcopy(_NON_EMPTY_STR),
        "interface_ref": copy.deepcopy(_ID_STR),
    },
}

_CAPABILITY_CLAIM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["name", "claim"],
    "properties": {
        "name": copy.deepcopy(_ID_STR),
        "claim": {"type": "string", "enum": _EPISTEMIC_CLAIM_ENUM},
    },
}

PC_SCHEMA_URI: str = f"{USF_SCHEMA_BASE_URI}/pc.schema.json"
UCC_SCHEMA_URI: str = f"{USF_SCHEMA_BASE_URI}/ucc.schema.json"
EC_SCHEMA_URI: str = f"{USF_SCHEMA_BASE_URI}/ec.schema.json"
AC_SCHEMA_URI: str = f"{USF_SCHEMA_BASE_URI}/ac.schema.json"
EVC_SCHEMA_URI: str = f"{USF_SCHEMA_BASE_URI}/evc.schema.json"
POLICY_DECISION_SCHEMA_URI: str = f"{USF_SCHEMA_BASE_URI}/policy-decision.schema.json"
LIFECYCLE_TRANSITION_SCHEMA_URI: str = f"{USF_SCHEMA_BASE_URI}/lifecycle-transition.schema.json"
EVENT_ENVELOPE_SCHEMA_URI: str = f"{USF_SCHEMA_BASE_URI}/event-envelope.schema.json"
LAB_MANIFEST_SCHEMA_URI: str = f"{USF_SCHEMA_BASE_URI}/lab-manifest.schema.json"

PC_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": PC_SCHEMA_URI,
    "title": "USF Port Contract (PC)",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "port_id",
        "direction",
        "data_type",
        "schema_ref",
        "semver_range",
        "transport",
        "delivery_semantics",
        "authentication_required",
        "authorization_scope",
        "maximum_payload_bytes",
        "timeout_ms",
        "failure_semantics",
    ],
    "properties": {
        "port_id": copy.deepcopy(_ID_STR),
        "direction": {"type": "string", "enum": _PORT_DIRECTION_ENUM},
        "data_type": copy.deepcopy(_ID_STR),
        "schema_ref": copy.deepcopy(_NON_EMPTY_STR),
        "semver_range": copy.deepcopy(_NON_EMPTY_STR),
        "transport": copy.deepcopy(_ID_STR),
        "delivery_semantics": {"type": "string", "enum": _DELIVERY_SEMANTICS_ENUM},
        "authentication_required": {"type": "boolean"},
        "authorization_scope": copy.deepcopy(_NON_EMPTY_STR),
        "maximum_payload_bytes": copy.deepcopy(_SAFE_POS_INT),
        "timeout_ms": copy.deepcopy(_SAFE_POS_INT),
        "failure_semantics": copy.deepcopy(_NON_EMPTY_STR),
        "policy_tags": {
            "type": "array",
            "items": copy.deepcopy(_ID_STR),
            "uniqueItems": True,
        },
    },
}

UCC_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": UCC_SCHEMA_URI,
    "title": "USF Universal Component Contract (UCC)",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "component_id",
        "component_type",
        "display_name",
        "version",
        "contract_version",
        "plane",
        "trust_zone",
        "implementation_ref",
        "source_digest",
        "build_profile",
        "inputs",
        "outputs",
        "dependencies",
        "capabilities",
        "requested_permissions",
        "execution_model",
        "resource_limits",
        "health_contract",
        "test_profile",
        "evidence_refs",
        "lifecycle_state",
    ],
    "properties": {
        "component_id": copy.deepcopy(_ID_STR),
        "component_type": copy.deepcopy(_ID_STR),
        "display_name": copy.deepcopy(_NON_EMPTY_STR),
        "version": copy.deepcopy(_SEMVER_STR),
        "contract_version": copy.deepcopy(_SEMVER_STR),
        "plane": {"type": "string", "enum": _PLANE_ENUM},
        "trust_zone": {"type": "string", "enum": _TRUST_ZONE_ENUM},
        "implementation_ref": copy.deepcopy(_NON_EMPTY_STR),
        "source_digest": copy.deepcopy(_SHA256_STR),
        "build_profile": copy.deepcopy(_ID_STR),
        "inputs": {"type": "array", "items": {"$ref": PC_SCHEMA_URI}},
        "outputs": {"type": "array", "items": {"$ref": PC_SCHEMA_URI}},
        "dependencies": {
            "type": "array",
            "items": copy.deepcopy(_DEPENDENCY_SPEC_SCHEMA),
        },
        "capabilities": {
            "type": "array",
            "items": copy.deepcopy(_CAPABILITY_CLAIM_SCHEMA),
        },
        "requested_permissions": {
            "type": "array",
            "items": copy.deepcopy(_NON_EMPTY_STR),
            "uniqueItems": True,
        },
        "execution_model": copy.deepcopy(_ID_STR),
        "resource_limits": copy.deepcopy(_RESOURCE_LIMITS_SCHEMA),
        "health_contract": copy.deepcopy(_NON_EMPTY_STR),
        "test_profile": copy.deepcopy(_ID_STR),
        "evidence_refs": {
            "type": "array",
            "items": copy.deepcopy(_ID_STR),
            "uniqueItems": True,
        },
        "lifecycle_state": {"type": "string", "enum": _LIFECYCLE_STATE_ENUM},
        "content_digest": copy.deepcopy(_SHA256_STR),
    },
}

EC_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": EC_SCHEMA_URI,
    "title": "USF Execution Contract (EC)",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "execution_id",
        "component_id",
        "artifact_digest",
        "runtime",
        "target_arch",
        "trust_zone",
        "inputs",
        "expected_outputs",
        "requested_permissions",
        "resource_limits",
        "timeout_ms",
        "termination_policy",
        "network_policy",
        "filesystem_policy",
        "persistence_policy",
        "observability_policy",
    ],
    "properties": {
        "execution_id": copy.deepcopy(_ID_STR),
        "component_id": copy.deepcopy(_ID_STR),
        "artifact_digest": copy.deepcopy(_SHA256_STR),
        "runtime": copy.deepcopy(_ID_STR),
        "target_arch": copy.deepcopy(_ID_STR),
        "trust_zone": {"type": "string", "enum": _TRUST_ZONE_ENUM},
        "inputs": {"type": "array", "items": copy.deepcopy(_NON_EMPTY_STR)},
        "expected_outputs": {"type": "array", "items": copy.deepcopy(_NON_EMPTY_STR)},
        "requested_permissions": {
            "type": "array",
            "items": copy.deepcopy(_NON_EMPTY_STR),
            "uniqueItems": True,
        },
        "resource_limits": copy.deepcopy(_RESOURCE_LIMITS_SCHEMA),
        "timeout_ms": copy.deepcopy(_SAFE_POS_INT),
        "termination_policy": copy.deepcopy(_NON_EMPTY_STR),
        "network_policy": copy.deepcopy(_NON_EMPTY_STR),
        "filesystem_policy": copy.deepcopy(_NON_EMPTY_STR),
        "persistence_policy": copy.deepcopy(_NON_EMPTY_STR),
        "observability_policy": copy.deepcopy(_NON_EMPTY_STR),
    },
}

AC_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": AC_SCHEMA_URI,
    "title": "USF Artifact Contract (AC)",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "artifact_id",
        "component_id",
        "artifact_type",
        "version",
        "content_digest",
        "source_ref",
        "dependencies",
        "build_process_ref",
        "build_environment_digest",
        "test_refs",
        "verification_state",
        "retention_policy",
    ],
    "properties": {
        "artifact_id": copy.deepcopy(_ID_STR),
        "component_id": copy.deepcopy(_ID_STR),
        "artifact_type": copy.deepcopy(_ID_STR),
        "version": copy.deepcopy(_SEMVER_STR),
        "content_digest": copy.deepcopy(_SHA256_STR),
        "source_ref": copy.deepcopy(_NON_EMPTY_STR),
        "dependencies": {
            "type": "array",
            "items": copy.deepcopy(_ID_STR),
            "uniqueItems": True,
        },
        "build_process_ref": copy.deepcopy(_NON_EMPTY_STR),
        "build_environment_digest": copy.deepcopy(_SHA256_STR),
        "test_refs": {
            "type": "array",
            "items": copy.deepcopy(_ID_STR),
            "uniqueItems": True,
        },
        "verification_state": {"type": "string", "enum": _LIFECYCLE_STATE_ENUM},
        "retention_policy": copy.deepcopy(_NON_EMPTY_STR),
        "signature": {"type": ["string", "null"], "minLength": 1},
    },
}

EVC_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": EVC_SCHEMA_URI,
    "title": "USF Evidence Contract (EVC)",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "evidence_id",
        "subject_ref",
        "subject_digest",
        "claim",
        "method",
        "environment_digest",
        "executor_identity",
        "inputs_digest",
        "outputs_digest",
        "timestamp_utc",
        "verdict",
        "limitations",
    ],
    "properties": {
        "evidence_id": copy.deepcopy(_ID_STR),
        "subject_ref": copy.deepcopy(_ID_STR),
        "subject_digest": copy.deepcopy(_SHA256_STR),
        "claim": {"type": "string", "enum": _EPISTEMIC_CLAIM_ENUM},
        "method": copy.deepcopy(_NON_EMPTY_STR),
        "environment_digest": copy.deepcopy(_SHA256_STR),
        "executor_identity": copy.deepcopy(_NON_EMPTY_STR),
        "independent_verifier": {"type": ["string", "null"], "minLength": 1},
        "inputs_digest": copy.deepcopy(_SHA256_STR),
        "outputs_digest": copy.deepcopy(_SHA256_STR),
        "timestamp_utc": copy.deepcopy(_RFC3339_UTC_STR),
        "verdict": {"type": "string", "enum": _VERDICT_ENUM},
        "limitations": {"type": "array", "items": copy.deepcopy(_NON_EMPTY_STR)},
        "signature": {"type": ["string", "null"], "minLength": 1},
        "parent_evidence_refs": {
            "type": "array",
            "items": copy.deepcopy(_ID_STR),
            "uniqueItems": True,
        },
    },
}

POLICY_DECISION_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": POLICY_DECISION_SCHEMA_URI,
    "title": "USF Policy Decision",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "decision_id",
        "policy_id",
        "principal_id",
        "action",
        "resource_ref",
        "outcome",
        "approved_permissions",
        "denied_permissions",
        "issued_at_utc",
        "expires_at_utc",
        "revoked",
        "reason_code",
    ],
    "properties": {
        "decision_id": copy.deepcopy(_ID_STR),
        "policy_id": copy.deepcopy(_ID_STR),
        "principal_id": copy.deepcopy(_NON_EMPTY_STR),
        "action": copy.deepcopy(_NON_EMPTY_STR),
        "resource_ref": copy.deepcopy(_NON_EMPTY_STR),
        "outcome": {"type": "string", "enum": _POLICY_OUTCOME_ENUM},
        "approved_permissions": {
            "type": "array",
            "items": copy.deepcopy(_NON_EMPTY_STR),
            "uniqueItems": True,
        },
        "denied_permissions": {
            "type": "array",
            "items": copy.deepcopy(_NON_EMPTY_STR),
            "uniqueItems": True,
        },
        "issued_at_utc": copy.deepcopy(_RFC3339_UTC_STR),
        "expires_at_utc": copy.deepcopy(_RFC3339_UTC_STR),
        "revoked": {"type": "boolean"},
        "reason_code": copy.deepcopy(_NON_EMPTY_STR),
        "decision_digest": copy.deepcopy(_SHA256_STR),
    },
}

LIFECYCLE_TRANSITION_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": LIFECYCLE_TRANSITION_SCHEMA_URI,
    "title": "USF Lifecycle Transition",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "transition_id",
        "subject_ref",
        "from_state",
        "to_state",
        "actor_id",
        "policy_decision_id",
        "content_digest",
        "timestamp_utc",
        "causal_seq",
        "reason_code",
        "automated_invalidation",
    ],
    "properties": {
        "transition_id": copy.deepcopy(_ID_STR),
        "subject_ref": copy.deepcopy(_ID_STR),
        "from_state": {"type": "string", "enum": _LIFECYCLE_STATE_ENUM},
        "to_state": {"type": "string", "enum": _LIFECYCLE_STATE_ENUM},
        "actor_id": copy.deepcopy(_NON_EMPTY_STR),
        "policy_decision_id": copy.deepcopy(_ID_STR),
        "content_digest": copy.deepcopy(_SHA256_STR),
        "previous_content_digest": {"type": ["string", "null"], "pattern": SHA256_HEX_PATTERN},
        "evidence_refs": {
            "type": "array",
            "items": copy.deepcopy(_ID_STR),
            "uniqueItems": True,
        },
        "timestamp_utc": copy.deepcopy(_RFC3339_UTC_STR),
        "causal_seq": copy.deepcopy(_SAFE_NON_NEG_INT),
        "reason_code": copy.deepcopy(_NON_EMPTY_STR),
        "automated_invalidation": {"type": "boolean"},
    },
}

EVENT_ENVELOPE_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": EVENT_ENVELOPE_SCHEMA_URI,
    "title": "USF Event Envelope",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "event_id",
        "event_type",
        "event_schema_version",
        "actor_id",
        "subject_ref",
        "operation_id",
        "idempotency_key",
        "timestamp_utc",
        "correlation_id",
        "payload_digest",
    ],
    "properties": {
        "event_id": copy.deepcopy(_ID_STR),
        "event_type": copy.deepcopy(_ID_STR),
        "event_schema_version": copy.deepcopy(_SEMVER_STR),
        "actor_id": copy.deepcopy(_NON_EMPTY_STR),
        "subject_ref": copy.deepcopy(_ID_STR),
        "operation_id": copy.deepcopy(_ID_STR),
        "idempotency_key": copy.deepcopy(_NON_EMPTY_STR),
        "timestamp_utc": copy.deepcopy(_RFC3339_UTC_STR),
        "correlation_id": copy.deepcopy(_ID_STR),
        "causation_id": {"type": ["string", "null"], "minLength": 1},
        "payload_digest": copy.deepcopy(_SHA256_STR),
        "previous_event_digest": {"type": ["string", "null"], "pattern": SHA256_HEX_PATTERN},
        "signature": {"type": ["string", "null"], "minLength": 1},
    },
}

LAB_MANIFEST_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": LAB_MANIFEST_SCHEMA_URI,
    "title": "USF Lab Manifest",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "lab_id",
        "name",
        "family",
        "plane",
        "trust_zone",
        "component_contract",
        "execution_contract",
        "dependencies",
        "lifecycle_state",
        "manifest_version",
    ],
    "properties": {
        "lab_id": {"type": "string", "pattern": LAB_ID_PATTERN},
        "name": copy.deepcopy(_NON_EMPTY_STR),
        "family": copy.deepcopy(_NON_EMPTY_STR),
        "plane": {"type": "string", "enum": _PLANE_ENUM},
        "trust_zone": {"type": "string", "enum": _TRUST_ZONE_ENUM},
        "component_contract": {"$ref": UCC_SCHEMA_URI},
        "execution_contract": {"$ref": EC_SCHEMA_URI},
        "dependencies": {
            "type": "array",
            "items": copy.deepcopy(_DEPENDENCY_SPEC_SCHEMA),
        },
        "lifecycle_state": {"type": "string", "enum": _LIFECYCLE_STATE_ENUM},
        "manifest_version": copy.deepcopy(_SEMVER_STR),
    },
}

USF_SCHEMAS: Mapping[str, Mapping[str, Any]] = {
    "UCC": UCC_SCHEMA,
    "PC": PC_SCHEMA,
    "EC": EC_SCHEMA,
    "AC": AC_SCHEMA,
    "EVC": EVC_SCHEMA,
    "PolicyDecision": POLICY_DECISION_SCHEMA,
    "LifecycleTransition": LIFECYCLE_TRANSITION_SCHEMA,
    "EventEnvelope": EVENT_ENVELOPE_SCHEMA,
    "LabManifest": LAB_MANIFEST_SCHEMA,
}

USF_SCHEMA_URIS: Mapping[str, str] = {
    name: str(schema["$id"]) for name, schema in USF_SCHEMAS.items()
}


# =============================================================================
# Acesso a Schemas e Registry Offline (`referencing.Registry`)
# =============================================================================


def list_usf_schema_names() -> tuple[str, ...]:
    """Retorna os 9 nomes canônicos dos JSON Schemas USF em ordem determinística."""
    return tuple(USF_SCHEMAS.keys())


def get_usf_schema(schema_name: str) -> dict[str, Any]:
    """Retorna cópia defensiva de um dos 9 JSON Schemas fechados da USF."""
    if schema_name not in USF_SCHEMAS:
        raise UsfContractError(
            f"Schema USF desconhecido: {schema_name!r}.",
            error_code=ERR_UNKNOWN_SCHEMA,
        )
    return copy.deepcopy(dict(USF_SCHEMAS[schema_name]))


def assert_schema_is_closed(schema: Mapping[str, Any], *, path: str = "$") -> None:
    """Verifica recursivamente que todo objeto em um JSON Schema declara `additionalProperties: false`."""
    schema_type = schema.get("type")
    is_object_schema = schema_type == "object" or (
        isinstance(schema_type, list) and "object" in schema_type
    )
    if is_object_schema or "properties" in schema:
        if schema.get("additionalProperties") is not False:
            raise UsfContractError(
                f"Schema aberto proibido em {path}: `additionalProperties` deve ser explicitamente False.",
                error_code=ERR_OPEN_SCHEMA_FORBIDDEN,
                invariant="USF-I06",
                details={"path": path},
            )

    properties = schema.get("properties")
    if isinstance(properties, Mapping):
        for prop_name, prop_schema in properties.items():
            if isinstance(prop_schema, Mapping):
                assert_schema_is_closed(prop_schema, path=f"{path}.properties.{prop_name}")

    items = schema.get("items")
    if isinstance(items, Mapping):
        assert_schema_is_closed(items, path=f"{path}.items")

    for keyword in ("$defs", "definitions"):
        defs = schema.get(keyword)
        if isinstance(defs, Mapping):
            for def_name, def_schema in defs.items():
                if isinstance(def_schema, Mapping):
                    assert_schema_is_closed(def_schema, path=f"{path}.{keyword}.{def_name}")

    for keyword in ("allOf", "anyOf", "oneOf"):
        branches = schema.get(keyword)
        if isinstance(branches, list):
            for idx, branch in enumerate(branches):
                if isinstance(branch, Mapping):
                    assert_schema_is_closed(branch, path=f"{path}.{keyword}[{idx}]")


def _offline_retrieve_blocker(uri: str) -> Any:
    """Bloqueia qualquer resolução remota de `$ref` no `referencing.Registry` offline."""
    raise UsfContractError(
        f"Resolução remota bloqueada no registry offline da USF para URI: {uri!r}.",
        error_code=ERR_OFFLINE_REF_BLOCKED,
        invariant="USF-I06",
        details={"uri": uri},
    )


def build_usf_schema_registry() -> Any:
    """Constrói `referencing.Registry` estritamente offline com os 9 JSON Schemas Draft 2020-12."""
    import referencing
    import referencing.jsonschema

    resources: list[tuple[str, Any]] = []
    for schema_name in list_usf_schema_names():
        doc = get_usf_schema(schema_name)
        assert_schema_is_closed(doc, path=f"${schema_name}")
        resources.append(
            (
                doc["$id"],
                referencing.Resource.from_contents(
                    doc,
                    default_specification=referencing.jsonschema.DRAFT202012,
                ),
            )
        )
    return referencing.Registry(retrieve=_offline_retrieve_blocker).with_resources(resources)


__all__ = [
    "AC",
    "AC_SCHEMA",
    "AC_SCHEMA_URI",
    "EC",
    "EC_SCHEMA",
    "EC_SCHEMA_URI",
    "ERR_BUILD_GRAPH_CYCLE",
    "ERR_CANONICALIZATION_FAILED",
    "ERR_DIGEST_MISMATCH",
    "ERR_DUPLICATE_KEY",
    "ERR_IDEMPOTENCY_CONFLICT",
    "ERR_LEAST_PRIVILEGE_VIOLATION",
    "ERR_LIFECYCLE_INVALID_TRANSITION",
    "ERR_LIFECYCLE_MISSING_EVIDENCE",
    "ERR_LIFECYCLE_REVOKED_TERMINAL",
    "ERR_NON_NFC_INPUT",
    "ERR_OFFLINE_REF_BLOCKED",
    "ERR_OPEN_SCHEMA_FORBIDDEN",
    "ERR_POLICY_DENIED",
    "ERR_POLICY_EXPIRED",
    "ERR_POLICY_REVOKED",
    "ERR_PORT_DELIVERY_SEMANTICS_MISMATCH",
    "ERR_PORT_DIRECTION_MISMATCH",
    "ERR_PORT_INCOMPATIBLE",
    "ERR_PORT_PAYLOAD_LIMIT_EXCEEDED",
    "ERR_PORT_POLICY_DENIED",
    "ERR_PORT_SCHEMA_REF_MISMATCH",
    "ERR_PORT_SEMVER_DISJOINT",
    "ERR_PORT_TYPE_MISMATCH",
    "ERR_REPLAY_DETECTED",
    "ERR_SCHEMA_VALIDATION",
    "ERR_SEMVER_INVALID",
    "ERR_UNKNOWN_SCHEMA",
    "ERR_UNSAFE_INTEGER",
    "EVC",
    "EVC_SCHEMA",
    "EVC_SCHEMA_URI",
    "EVENT_ENVELOPE_SCHEMA",
    "EVENT_ENVELOPE_SCHEMA_URI",
    "IDENTIFIER_PATTERN",
    "JSON_SCHEMA_DRAFT_2020_12",
    "LAB_ID_PATTERN",
    "LAB_MANIFEST_SCHEMA",
    "LAB_MANIFEST_SCHEMA_URI",
    "LIFECYCLE_TRANSITION_SCHEMA",
    "LIFECYCLE_TRANSITION_SCHEMA_URI",
    "PC",
    "PC_SCHEMA",
    "PC_SCHEMA_URI",
    "POLICY_DECISION_SCHEMA",
    "POLICY_DECISION_SCHEMA_URI",
    "RFC3339_UTC_PATTERN",
    "SEMVER_PATTERN",
    "SHA256_HEX_PATTERN",
    "UCC",
    "UCC_SCHEMA",
    "UCC_SCHEMA_URI",
    "USF_CANON_PROFILE",
    "USF_CONTRACTS_VERSION",
    "USF_DEFAULT_DIGEST_EXCLUDED_FIELDS",
    "USF_MAX_SAFE_INT",
    "USF_MIN_SAFE_INT",
    "USF_SCHEMAS",
    "USF_SCHEMA_BASE_URI",
    "USF_SCHEMA_URIS",
    "CapabilityClaim",
    "DeliverySemantics",
    "DependencyKind",
    "DependencySpec",
    "EpistemicClaim",
    "EventEnvelope",
    "LabManifest",
    "LifecycleState",
    "LifecycleTransition",
    "Plane",
    "PolicyDecision",
    "PolicyOutcome",
    "PortCompatibilityResult",
    "PortDirection",
    "TrustZone",
    "UsfContractError",
    "UsfErrorCode",
    "UsfLifecycleStateMachineProtocol",
    "UsfPortCompatibilityProtocol",
    "UsfSchemaValidatorProtocol",
    "Verdict",
    "assert_schema_is_closed",
    "build_usf_schema_registry",
    "get_usf_schema",
    "list_usf_schema_names",
]
