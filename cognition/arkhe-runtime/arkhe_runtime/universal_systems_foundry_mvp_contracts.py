"""Contratos canônicos, canonicalização USF-CANON-1 e JSON Schemas fechados da USF (MVP F5).

Este módulo define a camada normativa da Universal Systems Foundry (USF) no
`arkhe-runtime`:
- Catálogo canônico estável dos 25 laboratórios (`LAB-01..LAB-25`);
- Exceções tipadas fail-closed com `reason_code` determinístico;
- Enums fechados e dataclasses imutáveis para UCC-D (`usf.lab.manifest.v1`),
  PC (`usf.port.contract.v1`), EC (`usf.execution.contract.v1`),
  AC (`usf.artifact.contract.v1`), EVC (`usf.evidence.contract.v1`) e
  UCC-P (`usf.policy.decision.v1`);
- Canonicalização determinística `USF-CANON-1` (validação estrita Unicode NFC
  sem normalização silenciosa, rejeição de chaves duplicadas em JSON bruto,
  proibição de ponto flutuante em campos sensíveis, inteiros no intervalo
  seguro IEEE-754 `±(2^53 - 1)`, ordenação de chaves por unidades UTF-16BE
  conforme RFC 8785 JCS, UTF-8 sem BOM e SHA-256);
- Catálogo fechado de JSON Schemas Draft 2020-12 com `additionalProperties: false`
  validado de forma fail-closed via `jsonschema.Draft202012Validator`.
"""

from __future__ import annotations

import copy
import hashlib
import json
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from jsonschema import Draft202012Validator

from arkhe_runtime.f01_jcs_core import F01JcsCanonicalizationError, strict_json_loads

# =============================================================================
# Constantes Canônicas USF v0.1 / MVP F5
# =============================================================================

USF_SPEC_VERSION: str = "0.1.0"
USF_CANON_PROFILE: str = "USF-CANON-1"
JSON_SCHEMA_DRAFT_2020_12: str = "https://json-schema.org/draft/2020-12/schema"

USF_MANIFEST_SCHEMA_VERSION: str = "usf.lab.manifest.v1"
USF_PORT_SCHEMA_VERSION: str = "usf.port.contract.v1"
USF_EXECUTION_SCHEMA_VERSION: str = "usf.execution.contract.v1"
USF_ARTIFACT_SCHEMA_VERSION: str = "usf.artifact.contract.v1"
USF_EVIDENCE_SCHEMA_VERSION: str = "usf.evidence.contract.v1"
USF_POLICY_SCHEMA_VERSION: str = "usf.policy.decision.v1"

USF_BYTECODE_PORT_TYPE: str = "usf.bytecode.v1"
USF_VM_RESULT_PORT_TYPE: str = "usf.vm.result.v1"
USF_FS_COMMIT_PORT_TYPE: str = "usf.fs.commit.v1"
USF_SOURCE_CODE_PORT_TYPE: str = "usf.source.expr.v1"

SAFE_JSON_INT_MIN: int = -(2**53 - 1)
SAFE_JSON_INT_MAX: int = 2**53 - 1
SHA256_HEX_PATTERN: str = r"^[a-f0-9]{64}$"
SEMVER_PATTERN: str = r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$"
UTC_RFC3339_PATTERN: str = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$"


# =============================================================================
# Catálogo Canônico dos 25 Laboratórios (AC-01)
# =============================================================================


@dataclass(frozen=True)
class CanonicalLabEntry:
    """Entrada imutável do catálogo canônico dos 25 laboratórios da USF."""

    lab_id: str
    name: str
    category: str
    plane: str
    zone: str
    default_execution_profile: str


CANONICAL_LAB_CATALOG: dict[str, CanonicalLabEntry] = {
    "LAB-01": CanonicalLabEntry(
        "LAB-01", "Operating System", "Sistema", "P4", "Z4", "emulated-sandbox"
    ),
    "LAB-02": CanonicalLabEntry(
        "LAB-02", "Database", "Persistência", "P4", "Z4", "isolated-process"
    ),
    "LAB-03": CanonicalLabEntry(
        "LAB-03", "Virtual Machine", "Execução", "P5", "Z4", "deterministic-vm-sandbox"
    ),
    "LAB-04": CanonicalLabEntry("LAB-04", "Web Server", "Serviço", "P5", "Z4", "isolated-process"),
    "LAB-05": CanonicalLabEntry("LAB-05", "Game Engine", "Engine", "P5", "Z4", "isolated-process"),
    "LAB-06": CanonicalLabEntry(
        "LAB-06", "Compiler", "Toolchain", "P3", "Z4", "deterministic-build-sandbox"
    ),
    "LAB-07": CanonicalLabEntry(
        "LAB-07", "Programming Language", "Linguagem", "P3", "Z4", "deterministic-build-sandbox"
    ),
    "LAB-08": CanonicalLabEntry("LAB-08", "Browser", "Aplicação", "P7", "Z4", "isolated-process"),
    "LAB-09": CanonicalLabEntry(
        "LAB-09", "Blockchain", "Sistema distribuído", "P5", "Z4", "isolated-process"
    ),
    "LAB-10": CanonicalLabEntry(
        "LAB-10",
        "Encryption Algorithm",
        "Criptografia experimental",
        "P6",
        "Z4",
        "research-sandbox-only",
    ),
    "LAB-11": CanonicalLabEntry(
        "LAB-11", "CPU Emulator", "Simulação", "P5", "Z4", "deterministic-vm-sandbox"
    ),
    "LAB-12": CanonicalLabEntry(
        "LAB-12", "File System", "Persistência", "P4", "Z4", "confined-fs-sandbox"
    ),
    "LAB-13": CanonicalLabEntry(
        "LAB-13", "Container Runtime", "Execução", "P5", "Z3", "isolated-worker"
    ),
    "LAB-14": CanonicalLabEntry(
        "LAB-14", "Package Manager", "Toolchain", "P3", "Z4", "deterministic-build-sandbox"
    ),
    "LAB-15": CanonicalLabEntry(
        "LAB-15", "Shell", "Interface de comando", "P7", "Z4", "isolated-process"
    ),
    "LAB-16": CanonicalLabEntry(
        "LAB-16", "Window Manager", "Interface gráfica", "P7", "Z4", "isolated-process"
    ),
    "LAB-17": CanonicalLabEntry(
        "LAB-17", "GUI Toolkit", "Interface gráfica", "P7", "Z4", "isolated-process"
    ),
    "LAB-18": CanonicalLabEntry(
        "LAB-18", "Text Editor", "Aplicação", "P7", "Z4", "isolated-process"
    ),
    "LAB-19": CanonicalLabEntry(
        "LAB-19", "IDE", "Ferramenta integrada", "P7", "Z4", "isolated-process"
    ),
    "LAB-20": CanonicalLabEntry(
        "LAB-20", "Version Control System", "Gestão de fontes", "P3", "Z4", "isolated-process"
    ),
    "LAB-21": CanonicalLabEntry(
        "LAB-21", "Network Protocol", "Comunicação", "P5", "Z4", "isolated-process"
    ),
    "LAB-22": CanonicalLabEntry(
        "LAB-22", "OS Kernel in Assembly", "Sistema de baixo nível", "P4", "Z4", "emulated-sandbox"
    ),
    "LAB-23": CanonicalLabEntry(
        "LAB-23", "Scheduler", "Gestão de execução", "P5", "Z4", "deterministic-vm-sandbox"
    ),
    "LAB-24": CanonicalLabEntry(
        "LAB-24", "Memory Allocator", "Gestão de memória", "P4", "Z4", "deterministic-vm-sandbox"
    ),
    "LAB-25": CanonicalLabEntry(
        "LAB-25", "Hypervisor", "Virtualização", "P5", "Z3", "emulated-sandbox"
    ),
}


# =============================================================================
# Exceções Tipadas Fail-Closed
# =============================================================================


class UsfError(ValueError):
    """Erro determinístico fail-closed da Universal Systems Foundry."""

    def __init__(self, message: str, *, reason_code: str = "USF_CONTRACT_VIOLATION") -> None:
        super().__init__(message)
        self.reason_code = reason_code


class UsfCanonicalizationError(UsfError):
    """Violação do perfil de canonicalização USF-CANON-1."""

    def __init__(self, message: str, *, reason_code: str = "USF_CANON_VIOLATION") -> None:
        super().__init__(message, reason_code=reason_code)


class UsfSchemaValidationError(UsfError):
    """Violação de JSON Schema fechado (Draft 2020-12)."""

    def __init__(self, message: str, *, reason_code: str = "USF_SCHEMA_INVALID") -> None:
        super().__init__(message, reason_code=reason_code)


class UsfPolicyDeniedError(UsfError):
    """Operação negada pelo Policy Engine (fail-closed)."""

    def __init__(self, message: str, *, reason_code: str = "POLICY_DENIED") -> None:
        super().__init__(message, reason_code=reason_code)


class UsfBrokerBypassError(UsfError):
    """Tentativa de executar laboratório fora do Execution Broker (USF-I11)."""

    def __init__(self, message: str, *, reason_code: str = "EXECUTION_BROKER_BYPASS") -> None:
        super().__init__(message, reason_code=reason_code)


class UsfPortCompatibilityError(UsfError):
    """Violação de compatibilidade entre portas PC (`Compatible(A, B)`)."""

    def __init__(self, message: str, *, reason_code: str = "PORT_INCOMPATIBLE") -> None:
        super().__init__(message, reason_code=reason_code)


class UsfDependencyCycleError(UsfError):
    """Ciclo proibido em `G_build` ou ciclo não declarado em `G_runtime`."""

    def __init__(self, message: str, *, reason_code: str = "DEPENDENCY_CYCLE_REJECTED") -> None:
        super().__init__(message, reason_code=reason_code)


class UsfIdempotencyConflictError(UsfError):
    """Mesma chave de idempotência reutilizada com payload divergente."""

    def __init__(self, message: str, *, reason_code: str = "IDEMPOTENCY_CONFLICT") -> None:
        super().__init__(message, reason_code=reason_code)


class UsfIntegrityError(UsfError):
    """Falha de integridade por divergência de SHA-256 (mutação de artefato/evidência)."""

    def __init__(self, message: str, *, reason_code: str = "INTEGRITY_FAILURE") -> None:
        super().__init__(message, reason_code=reason_code)


class UsfRevocationError(UsfError):
    """Uso de credencial, política, artefato ou evidência revogada (USF-I18)."""

    def __init__(self, message: str, *, reason_code: str = "REVOKED_ENTITY") -> None:
        super().__init__(message, reason_code=reason_code)


class UsfLifecycleError(UsfError):
    """Transição de ciclo de vida inválida ou substituição incompatível (USF-I16)."""

    def __init__(self, message: str, *, reason_code: str = "LIFECYCLE_VIOLATION") -> None:
        super().__init__(message, reason_code=reason_code)


class UsfResourceBudgetError(UsfError):
    """Estouro de `timeout_ms` ou `resource_budget` (TH-08)."""

    def __init__(self, message: str, *, reason_code: str = "RESOURCE_LIMIT_EXCEEDED") -> None:
        super().__init__(message, reason_code=reason_code)


class UsfReplayError(UsfError):
    """Detecção de replay ou regressão de `sequence_no` (TH-13)."""

    def __init__(self, message: str, *, reason_code: str = "REPLAY_DETECTED") -> None:
        super().__init__(message, reason_code=reason_code)


class UsfFilesystemSecurityError(UsfError):
    """Violação de confinamento de sistema de arquivos (symlink ou path traversal)."""

    def __init__(self, message: str, *, reason_code: str = "FILESYSTEM_ESCAPE_DENIED") -> None:
        super().__init__(message, reason_code=reason_code)


# =============================================================================
# Enums Fechados
# =============================================================================


class PortDirection(str, Enum):
    INPUT = "INPUT"
    OUTPUT = "OUTPUT"


class DeliverySemantics(str, Enum):
    AT_MOST_ONCE = "AT_MOST_ONCE"
    AT_LEAST_ONCE = "AT_LEAST_ONCE"
    EXACTLY_ONCE = "EXACTLY_ONCE"


class LifecycleState(str, Enum):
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


class EvidenceVerdict(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"
    NOT_RUN = "NOT_RUN"
    BLOCKED = "BLOCKED"
    INVALID = "INVALID"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


class PolicyDecisionKind(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"


class DeploymentEnvironment(str, Enum):
    SANDBOX = "SANDBOX"
    STAGING = "STAGING"
    PRODUCTION = "PRODUCTION"


class DependencyKind(str, Enum):
    BUILD_HARD = "BUILD_HARD"
    BUILD_SOFT = "BUILD_SOFT"
    RUNTIME_DECLARED = "RUNTIME_DECLARED"
    RUNTIME_UNDECLARED = "RUNTIME_UNDECLARED"


class CompatibilityClass(str, Enum):
    COMPATIBLE = "COMPATIBLE"
    COMPATIBLE_WITH_CONDITIONS = "COMPATIBLE_WITH_CONDITIONS"
    INCOMPATIBLE = "INCOMPATIBLE"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class VmTrapCode(str, Enum):
    DIV_BY_ZERO = "DIV_BY_ZERO"
    STACK_UNDERFLOW = "STACK_UNDERFLOW"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    INVALID_OPCODE = "INVALID_OPCODE"
    INVALID_BYTECODE = "INVALID_BYTECODE"
    STACK_OVERFLOW = "STACK_OVERFLOW"


# =============================================================================
# Canonicalização Determinística USF-CANON-1 (NFC estrito + RFC 8785 JCS)
# =============================================================================


def parse_json_strict(raw_json: str | bytes) -> Any:
    """Faz parse de JSON bruto via núcleo F0.1 rejeitando chaves duplicadas, colisões NFC, não finitos e BOM UTF-8."""
    if isinstance(raw_json, bytes):
        if raw_json.startswith(b"\xef\xbb\xbf"):
            raise UsfCanonicalizationError(
                "BOM UTF-8 não é permitido em USF-CANON-1.",
                reason_code="UTF8_BOM_FORBIDDEN",
            )
        try:
            text = raw_json.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise UsfCanonicalizationError(
                f"UTF-8 inválido rejeitado por USF-CANON-1: {exc}",
                reason_code="INVALID_UTF8",
            ) from exc
    elif isinstance(raw_json, str):
        if raw_json.startswith("\ufeff"):
            raise UsfCanonicalizationError(
                "BOM UTF-8 não é permitido em USF-CANON-1.",
                reason_code="UTF8_BOM_FORBIDDEN",
            )
        text = raw_json
    else:
        raise UsfCanonicalizationError(
            f"Entrada JSON deve ser str ou bytes em USF-CANON-1, recebido {type(raw_json).__name__}.",
            reason_code="INVALID_JSON",
        )

    try:
        return strict_json_loads(text)
    except F01JcsCanonicalizationError as exc:
        if exc.reason in {"jcs_duplicate_key", "jcs_nfc_key_collision"}:
            reason_code = "DUPLICATE_JSON_KEY"
        elif exc.reason == "invalid_jcs_non_finite_number":
            reason_code = "NON_FINITE_NUMBER"
        elif exc.reason == "invalid_jcs_utf8_string":
            reason_code = "INVALID_UTF8"
        else:
            reason_code = "INVALID_JSON"
        raise UsfCanonicalizationError(
            f"JSON inválido rejeitado por USF-CANON-1: {exc}",
            reason_code=reason_code,
        ) from exc


def _validate_usf_canon_value(value: Any, *, path: str = "$") -> None:
    """Valida recursivamente regras de entrada USF-CANON-1 sem normalizar silenciosamente."""
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if value < SAFE_JSON_INT_MIN or value > SAFE_JSON_INT_MAX:
            raise UsfCanonicalizationError(
                f"Inteiro fora do intervalo seguro JSON em {path}: {value}",
                reason_code="INTEGER_OUT_OF_SAFE_RANGE",
            )
        return
    if isinstance(value, float):
        raise UsfCanonicalizationError(
            f"Ponto flutuante proibido em campo sensível USF-CANON-1 em {path}: {value!r}",
            reason_code="FLOAT_FORBIDDEN",
        )
    if isinstance(value, str):
        if not unicodedata.is_normalized("NFC", value):
            raise UsfCanonicalizationError(
                f"String fora de Unicode NFC rejeitada sem normalização silenciosa em {path}.",
                reason_code="NON_NFC_STRING",
            )
        return
    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _validate_usf_canon_value(item, path=f"{path}[{idx}]")
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise UsfCanonicalizationError(
                    f"Chave de objeto deve ser string em {path}: {key!r}",
                    reason_code="NON_STRING_KEY",
                )
            if not unicodedata.is_normalized("NFC", key):
                raise UsfCanonicalizationError(
                    f"Chave fora de Unicode NFC rejeitada em {path}.{key!r}.",
                    reason_code="NON_NFC_STRING",
                )
            _validate_usf_canon_value(item, path=f"{path}.{key}")
        return
    raise UsfCanonicalizationError(
        f"Tipo não suportado em USF-CANON-1 em {path}: {type(value).__name__}",
        reason_code="UNSUPPORTED_TYPE",
    )


def _serialize_jcs(value: Any) -> str:
    """Serializa valor já validado segundo RFC 8785 (JCS) com ordenação UTF-16BE."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_serialize_jcs(item) for item in value) + "]"
    if isinstance(value, Mapping):
        # RFC 8785 §3.2.3: ordenação por unidades de código UTF-16
        ordered_keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        parts = [
            f"{json.dumps(k, ensure_ascii=False, separators=(',', ':'))}:{_serialize_jcs(value[k])}"
            for k in ordered_keys
        ]
        return "{" + ",".join(parts) + "}"
    raise UsfCanonicalizationError(
        f"Tipo inesperado na serialização JCS: {type(value).__name__}",
        reason_code="UNSUPPORTED_TYPE",
    )


def canonicalize_usf_canon_1(obj: Any, *, exclude_fields: frozenset[str] = frozenset()) -> bytes:
    """Valida e serializa objeto segundo `USF-CANON-1` retornando bytes UTF-8 sem BOM."""
    if exclude_fields and isinstance(obj, Mapping):
        projected: Any = {k: v for k, v in obj.items() if k not in exclude_fields}
    else:
        projected = obj
    _validate_usf_canon_value(projected)
    serialized = _serialize_jcs(projected)
    return serialized.encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    """Retorna digest SHA-256 hexadecimal minúsculo sobre bytes brutos."""
    return hashlib.sha256(data).hexdigest()


def sha256_usf_canon_1(obj: Any, *, exclude_fields: frozenset[str] = frozenset()) -> str:
    """Retorna SHA-256 sobre bytes canônicos `USF-CANON-1`."""
    return sha256_bytes(canonicalize_usf_canon_1(obj, exclude_fields=exclude_fields))


def canonicalize_raw_json_usf_canon_1(raw_json: str | bytes) -> tuple[bytes, str]:
    """Executa pipeline completo: parse com detecção de duplicadas -> USF-CANON-1 -> SHA-256."""
    parsed = parse_json_strict(raw_json)
    canonical = canonicalize_usf_canon_1(parsed)
    return canonical, sha256_bytes(canonical)


# =============================================================================
# JSON Schemas Fechados Draft 2020-12 (`additionalProperties: false`)
# =============================================================================

PORT_CONTRACT_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "port_id",
        "direction",
        "data_type",
        "contract_version",
        "transport",
        "delivery_semantics",
        "authentication_required",
        "authorization_scope",
        "maximum_payload_bytes",
        "timeout_ms",
        "failure_semantics",
    ],
    "properties": {
        "schema_version": {"const": USF_PORT_SCHEMA_VERSION},
        "port_id": {"type": "string", "minLength": 1},
        "direction": {"enum": ["INPUT", "OUTPUT"]},
        "data_type": {"type": "string", "minLength": 1},
        "contract_version": {"type": "string", "pattern": SEMVER_PATTERN},
        "transport": {"enum": ["inproc-broker-channel", "ipc-pipe", "rpc-envelope"]},
        "delivery_semantics": {"enum": ["AT_MOST_ONCE", "AT_LEAST_ONCE", "EXACTLY_ONCE"]},
        "authentication_required": {"type": "boolean"},
        "authorization_scope": {"type": "string", "minLength": 1},
        "maximum_payload_bytes": {"type": "integer", "minimum": 1},
        "timeout_ms": {"type": "integer", "minimum": 1},
        "failure_semantics": {"enum": ["FAIL_CLOSED", "RETRY_IDEMPOTENT"]},
    },
}

LAB_MANIFEST_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "lab_id",
        "component_version",
        "plane",
        "zone",
        "execution_profile",
        "requested_permissions",
        "ports",
    ],
    "properties": {
        "schema_version": {"const": USF_MANIFEST_SCHEMA_VERSION},
        "lab_id": {"type": "string", "enum": sorted(CANONICAL_LAB_CATALOG.keys())},
        "component_version": {"type": "string", "pattern": SEMVER_PATTERN},
        "plane": {"type": "string", "pattern": r"^P[0-7]$"},
        "zone": {"type": "string", "pattern": r"^Z[0-6]$"},
        "execution_profile": {"type": "string", "minLength": 1},
        "requested_permissions": {
            "type": "array",
            "items": {"type": "string", "minLength": 1},
            "uniqueItems": True,
        },
        "ports": {
            "type": "array",
            "minItems": 1,
            "items": PORT_CONTRACT_SCHEMA,
        },
    },
}

EXECUTION_CONTRACT_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "lab_id",
        "runtime",
        "target_arch",
        "environment",
        "permissions",
        "max_instructions",
        "max_memory_bytes",
        "timeout_ms",
        "network_policy",
        "filesystem_policy",
    ],
    "properties": {
        "schema_version": {"const": USF_EXECUTION_SCHEMA_VERSION},
        "lab_id": {"type": "string", "enum": sorted(CANONICAL_LAB_CATALOG.keys())},
        "runtime": {"type": "string", "minLength": 1},
        "target_arch": {"type": "string", "minLength": 1},
        "environment": {"enum": ["SANDBOX", "STAGING", "PRODUCTION"]},
        "permissions": {
            "type": "array",
            "items": {"type": "string", "minLength": 1},
            "uniqueItems": True,
        },
        "max_instructions": {"type": "integer", "minimum": 1},
        "max_memory_bytes": {"type": "integer", "minimum": 1024},
        "timeout_ms": {"type": "integer", "minimum": 1},
        "network_policy": {"enum": ["DENY_ALL", "ALLOWLIST_ONLY"]},
        "filesystem_policy": {"enum": ["NONE", "CONFINED_ROOT_ONLY"]},
    },
}

ARTIFACT_CONTRACT_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "artifact_id",
        "artifact_type",
        "producer_lab_id",
        "sha256",
        "size_bytes",
        "source_digest",
        "dependencies",
        "build_environment",
    ],
    "properties": {
        "schema_version": {"const": USF_ARTIFACT_SCHEMA_VERSION},
        "artifact_id": {"type": "string", "minLength": 1},
        "artifact_type": {"type": "string", "minLength": 1},
        "producer_lab_id": {"type": "string", "enum": sorted(CANONICAL_LAB_CATALOG.keys())},
        "sha256": {"type": "string", "pattern": SHA256_HEX_PATTERN},
        "size_bytes": {"type": "integer", "minimum": 0},
        "source_digest": {"type": "string", "pattern": SHA256_HEX_PATTERN},
        "dependencies": {
            "type": "array",
            "items": {"type": "string", "pattern": SHA256_HEX_PATTERN},
        },
        "build_environment": {"type": "string", "minLength": 1},
    },
}

EVIDENCE_CONTRACT_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "evidence_id",
        "subject_ref",
        "artifact_digest",
        "claim",
        "method",
        "environment",
        "executor_identity",
        "independent_verifier",
        "inputs_digest",
        "outputs_digest",
        "timestamp_utc",
        "verdict",
        "limitations",
    ],
    "properties": {
        "schema_version": {"const": USF_EVIDENCE_SCHEMA_VERSION},
        "evidence_id": {"type": "string", "minLength": 1},
        "subject_ref": {"type": "string", "minLength": 1},
        "artifact_digest": {"type": "string", "pattern": SHA256_HEX_PATTERN},
        "claim": {"type": "string", "minLength": 1},
        "method": {"type": "string", "minLength": 1},
        "environment": {"type": "string", "minLength": 1},
        "executor_identity": {"type": "string", "minLength": 1},
        "independent_verifier": {"type": "string", "minLength": 1},
        "inputs_digest": {"type": "string", "pattern": SHA256_HEX_PATTERN},
        "outputs_digest": {"type": "string", "pattern": SHA256_HEX_PATTERN},
        "timestamp_utc": {"type": "string", "pattern": UTC_RFC3339_PATTERN},
        "verdict": {
            "enum": [
                "PASS",
                "FAIL",
                "INCONCLUSIVE",
                "NOT_RUN",
                "BLOCKED",
                "INVALID",
                "EXPIRED",
                "REVOKED",
            ]
        },
        "limitations": {
            "type": "array",
            "items": {"type": "string", "minLength": 1},
        },
    },
}

POLICY_DECISION_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "policy_id",
        "principal_id",
        "operation",
        "decision",
        "reason_code",
        "granted_permissions",
        "environment",
    ],
    "properties": {
        "schema_version": {"const": USF_POLICY_SCHEMA_VERSION},
        "policy_id": {"type": "string", "minLength": 1},
        "principal_id": {"type": "string", "minLength": 1},
        "operation": {"type": "string", "minLength": 1},
        "decision": {"enum": ["ALLOW", "DENY"]},
        "reason_code": {"type": "string", "minLength": 1},
        "granted_permissions": {
            "type": "array",
            "items": {"type": "string", "minLength": 1},
            "uniqueItems": True,
        },
        "environment": {"enum": ["SANDBOX", "STAGING", "PRODUCTION"]},
    },
}

USF_SCHEMAS: dict[str, dict[str, Any]] = {
    USF_PORT_SCHEMA_VERSION: PORT_CONTRACT_SCHEMA,
    USF_MANIFEST_SCHEMA_VERSION: LAB_MANIFEST_SCHEMA,
    USF_EXECUTION_SCHEMA_VERSION: EXECUTION_CONTRACT_SCHEMA,
    USF_ARTIFACT_SCHEMA_VERSION: ARTIFACT_CONTRACT_SCHEMA,
    USF_EVIDENCE_SCHEMA_VERSION: EVIDENCE_CONTRACT_SCHEMA,
    USF_POLICY_SCHEMA_VERSION: POLICY_DECISION_SCHEMA,
}


def get_usf_schema(schema_version: str) -> dict[str, Any]:
    """Retorna cópia imutável de um JSON Schema Draft 2020-12 fechado da USF."""
    if schema_version not in USF_SCHEMAS:
        raise UsfSchemaValidationError(
            f"Schema desconhecido: {schema_version!r}",
            reason_code="UNKNOWN_SCHEMA_VERSION",
        )
    return copy.deepcopy(USF_SCHEMAS[schema_version])


def validate_usf_schema(payload: Mapping[str, Any], schema_version: str) -> None:
    """Valida um dicionário contra o schema fechado Draft 2020-12 da USF (fail-closed)."""
    schema = get_usf_schema(schema_version)
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(dict(payload)), key=lambda err: list(err.absolute_path))
    if errors:
        first = errors[0]
        path = ".".join(str(p) for p in first.absolute_path) or "$"
        raise UsfSchemaValidationError(
            f"Falha na validação de schema {schema_version} em {path}: {first.message}",
            reason_code="USF_SCHEMA_INVALID",
        )


# =============================================================================
# Dataclasses Imutáveis dos Contratos USF
# =============================================================================


@dataclass(frozen=True)
class PortContract:
    """Port Contract (PC) tipado para comunicação exclusiva entre laboratórios."""

    port_id: str
    direction: PortDirection
    data_type: str
    contract_version: str
    transport: str = "inproc-broker-channel"
    delivery_semantics: DeliverySemantics = DeliverySemantics.EXACTLY_ONCE
    authentication_required: bool = True
    authorization_scope: str = "usf.port.transfer"
    maximum_payload_bytes: int = 65536
    timeout_ms: int = 5000
    failure_semantics: str = "FAIL_CLOSED"

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "schema_version": USF_PORT_SCHEMA_VERSION,
            "port_id": self.port_id,
            "direction": self.direction.value,
            "data_type": self.data_type,
            "contract_version": self.contract_version,
            "transport": self.transport,
            "delivery_semantics": self.delivery_semantics.value,
            "authentication_required": self.authentication_required,
            "authorization_scope": self.authorization_scope,
            "maximum_payload_bytes": self.maximum_payload_bytes,
            "timeout_ms": self.timeout_ms,
            "failure_semantics": self.failure_semantics,
        }
        validate_usf_schema(payload, USF_PORT_SCHEMA_VERSION)
        return payload


@dataclass(frozen=True)
class LabManifest:
    """Manifesto `usf.lab.manifest.v1` (UCC-D) de um laboratório da USF."""

    lab_id: str
    component_version: str
    plane: str
    zone: str
    execution_profile: str
    requested_permissions: tuple[str, ...]
    ports: tuple[PortContract, ...]

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "schema_version": USF_MANIFEST_SCHEMA_VERSION,
            "lab_id": self.lab_id,
            "component_version": self.component_version,
            "plane": self.plane,
            "zone": self.zone,
            "execution_profile": self.execution_profile,
            "requested_permissions": list(self.requested_permissions),
            "ports": [port.to_dict() for port in self.ports],
        }
        validate_usf_schema(payload, USF_MANIFEST_SCHEMA_VERSION)
        return payload

    def digest(self) -> str:
        return sha256_usf_canon_1(self.to_dict())

    def get_port(self, port_id: str) -> PortContract:
        for port in self.ports:
            if port.port_id == port_id:
                return port
        raise UsfPortCompatibilityError(
            f"Porta {port_id!r} não declarada no manifesto de {self.lab_id}.",
            reason_code="PORT_NOT_FOUND",
        )


@dataclass(frozen=True)
class ExecutionContract:
    """Execution Contract (EC) impondo limites de recursos e contenção."""

    lab_id: str
    runtime: str
    target_arch: str
    environment: DeploymentEnvironment
    permissions: tuple[str, ...]
    max_instructions: int
    max_memory_bytes: int
    timeout_ms: int
    network_policy: str = "DENY_ALL"
    filesystem_policy: str = "NONE"

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "schema_version": USF_EXECUTION_SCHEMA_VERSION,
            "lab_id": self.lab_id,
            "runtime": self.runtime,
            "target_arch": self.target_arch,
            "environment": self.environment.value,
            "permissions": list(self.permissions),
            "max_instructions": self.max_instructions,
            "max_memory_bytes": self.max_memory_bytes,
            "timeout_ms": self.timeout_ms,
            "network_policy": self.network_policy,
            "filesystem_policy": self.filesystem_policy,
        }
        validate_usf_schema(payload, USF_EXECUTION_SCHEMA_VERSION)
        return payload


@dataclass(frozen=True)
class ArtifactContract:
    """Artifact Contract (AC) endereçado por conteúdo via SHA-256."""

    artifact_id: str
    artifact_type: str
    producer_lab_id: str
    sha256: str
    size_bytes: int
    source_digest: str
    dependencies: tuple[str, ...] = ()
    build_environment: str = "usf-sandbox-deterministic-v1"

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "schema_version": USF_ARTIFACT_SCHEMA_VERSION,
            "artifact_id": self.artifact_id,
            "artifact_type": self.artifact_type,
            "producer_lab_id": self.producer_lab_id,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "source_digest": self.source_digest,
            "dependencies": list(self.dependencies),
            "build_environment": self.build_environment,
        }
        validate_usf_schema(payload, USF_ARTIFACT_SCHEMA_VERSION)
        return payload

    def canonical_digest(self) -> str:
        return sha256_usf_canon_1(self.to_dict())


@dataclass(frozen=True)
class EvidenceContract:
    """Evidence Contract (EVC) vinculando veredito aos digests observados."""

    evidence_id: str
    subject_ref: str
    artifact_digest: str
    claim: str
    method: str
    environment: str
    executor_identity: str
    independent_verifier: str
    inputs_digest: str
    outputs_digest: str
    timestamp_utc: str
    verdict: EvidenceVerdict
    limitations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "schema_version": USF_EVIDENCE_SCHEMA_VERSION,
            "evidence_id": self.evidence_id,
            "subject_ref": self.subject_ref,
            "artifact_digest": self.artifact_digest,
            "claim": self.claim,
            "method": self.method,
            "environment": self.environment,
            "executor_identity": self.executor_identity,
            "independent_verifier": self.independent_verifier,
            "inputs_digest": self.inputs_digest,
            "outputs_digest": self.outputs_digest,
            "timestamp_utc": self.timestamp_utc,
            "verdict": self.verdict.value,
            "limitations": list(self.limitations),
        }
        validate_usf_schema(payload, USF_EVIDENCE_SCHEMA_VERSION)
        return payload

    def canonical_digest(self) -> str:
        return sha256_usf_canon_1(self.to_dict())


@dataclass(frozen=True)
class PolicyDecision:
    """Decisão imutável emitida pelo Policy Engine (UCC-P)."""

    policy_id: str
    principal_id: str
    operation: str
    decision: PolicyDecisionKind
    reason_code: str
    granted_permissions: tuple[str, ...]
    environment: DeploymentEnvironment

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "schema_version": USF_POLICY_SCHEMA_VERSION,
            "policy_id": self.policy_id,
            "principal_id": self.principal_id,
            "operation": self.operation,
            "decision": self.decision.value,
            "reason_code": self.reason_code,
            "granted_permissions": list(self.granted_permissions),
            "environment": self.environment.value,
        }
        validate_usf_schema(payload, USF_POLICY_SCHEMA_VERSION)
        return payload


@dataclass(frozen=True)
class ExecutionCapabilityToken:
    """Token de execução emitido exclusivamente pelo Execution Broker (USF-I11)."""

    token_id: str
    broker_instance_id: str
    principal_id: str
    credential_id: str
    lab_id: str
    granted_permissions: frozenset[str]
    max_instructions: int
    max_memory_bytes: int
    timeout_ms: int
    hmac_tag: str


@dataclass(frozen=True)
class DependencyEdge:
    """Aresta dirigida no grafo de dependências `G_build` ou `G_runtime`."""

    source: str
    target: str
    kind: DependencyKind
    startup_protocol: str | None = None
    shutdown_protocol: str | None = None


@dataclass(frozen=True)
class AuditEvent:
    """Registro append-only de auditoria operacional (USF-I13)."""

    event_seq: int
    event_type: str
    principal_id: str
    lab_id: str
    outcome: str
    reason_code: str
    details: Mapping[str, Any] = field(default_factory=dict)
