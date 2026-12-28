"""Contratos normativos da Universal Systems Foundry (USF) v0.1 — MVP F5.

Implementa o axioma fundacional ``Declared != Authorized != Verified`` por meio
da separação estrita entre:
- UCC-D (ComponentDeclaration): o que o componente declara sobre si mesmo;
- UCC-P (ComponentPolicy / AuthorizationDecision): o que a Foundry autoriza;
- UCC-E (EvidenceContract): o que foi efetivamente demonstrado e verificado.

Também define o catálogo canônico dos 25 laboratórios (``LAB-01`` a ``LAB-25``),
os contratos de porta (PC), execução (EC) e artefato (AC), a canonicalização
determinística ``USF-CANON-1`` e os códigos de erro conceituais (§9.4).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol


class ErrorCode(str, Enum):
    """Categorias mínimas de erro conceitual da especificação USF (§9.4)."""

    INVALID_INPUT = "INVALID_INPUT"
    CONTRACT_MISMATCH = "CONTRACT_MISMATCH"
    DEPENDENCY_CONFLICT = "DEPENDENCY_CONFLICT"
    POLICY_DENIED = "POLICY_DENIED"
    RESOURCE_LIMIT = "RESOURCE_LIMIT"
    ARTIFACT_INTEGRITY_FAILURE = "ARTIFACT_INTEGRITY_FAILURE"
    EXECUTION_FAILURE = "EXECUTION_FAILURE"
    TIMEOUT = "TIMEOUT"
    EVIDENCE_INVALID = "EVIDENCE_INVALID"
    SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE"
    STATE_CONFLICT = "STATE_CONFLICT"
    REPLAY_DETECTED = "REPLAY_DETECTED"


class UsfError(Exception):
    """Exceção tipada da plataforma USF com código de erro normativo."""

    def __init__(self, code: ErrorCode, message: str, details: dict[str, Any] | None = None):
        super().__init__(f"[{code.value}] {message}")
        self.code = code
        self.message = message
        self.details = details or {}


class DependencyType(str, Enum):
    """Classificação normativa de dependências (§5.2 / USF-P0-02)."""

    HARD = "H"
    SOFT = "S"
    INTEROP = "I"
    BASELINE_HOST = "B"


class ComponentLifecycleState(str, Enum):
    """Estados explícitos do ciclo de vida de componentes (§7.5 / §10.4)."""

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


class ExecutionStatus(str, Enum):
    """Estados explícitos de execução (§7.5 / ADR-XCF-002)."""

    REQUESTED = "REQUESTED"
    AUTHORIZED = "AUTHORIZED"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    DENIED = "DENIED"
    TIMED_OUT = "TIMED_OUT"
    QUARANTINED = "QUARANTINED"
    UNKNOWN = "UNKNOWN"


class EvidenceStatus(str, Enum):
    """Estados de evidência (§7.5)."""

    NOT_RUN = "NOT_RUN"
    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"
    INVALIDATED = "INVALIDATED"
    REVOKED = "REVOKED"


@dataclass(frozen=True)
class LabCatalogEntry:
    """Entrada estável do catálogo canônico dos 25 laboratórios (§5.1)."""

    lab_id: str
    name: str
    lab_class: str


CANONICAL_LABS: dict[str, LabCatalogEntry] = {
    entry.lab_id: entry
    for entry in (
        LabCatalogEntry("LAB-01", "Operating System", "Sistema"),
        LabCatalogEntry("LAB-02", "Database", "Persistência"),
        LabCatalogEntry("LAB-03", "Virtual Machine", "Execução"),
        LabCatalogEntry("LAB-04", "Web Server", "Serviço"),
        LabCatalogEntry("LAB-05", "Game Engine", "Engine"),
        LabCatalogEntry("LAB-06", "Compiler", "Toolchain"),
        LabCatalogEntry("LAB-07", "Programming Language", "Linguagem"),
        LabCatalogEntry("LAB-08", "Browser", "Aplicação"),
        LabCatalogEntry("LAB-09", "Blockchain", "Sistema distribuído"),
        LabCatalogEntry("LAB-10", "Encryption Algorithm", "Criptografia experimental"),
        LabCatalogEntry("LAB-11", "CPU Emulator", "Simulação"),
        LabCatalogEntry("LAB-12", "File System", "Persistência"),
        LabCatalogEntry("LAB-13", "Container Runtime", "Execução"),
        LabCatalogEntry("LAB-14", "Package Manager", "Toolchain"),
        LabCatalogEntry("LAB-15", "Shell", "Interface de comando"),
        LabCatalogEntry("LAB-16", "Window Manager", "Interface gráfica"),
        LabCatalogEntry("LAB-17", "GUI Toolkit", "Interface gráfica"),
        LabCatalogEntry("LAB-18", "Text Editor", "Aplicação"),
        LabCatalogEntry("LAB-19", "IDE", "Ferramenta integrada"),
        LabCatalogEntry("LAB-20", "Version Control System", "Gestão de fontes"),
        LabCatalogEntry("LAB-21", "Network Protocol", "Comunicação"),
        LabCatalogEntry("LAB-22", "OS Kernel in Assembly", "Sistema de baixo nível"),
        LabCatalogEntry("LAB-23", "Scheduler", "Gestão de execução"),
        LabCatalogEntry("LAB-24", "Memory Allocator", "Gestão de memória"),
        LabCatalogEntry("LAB-25", "Hypervisor", "Virtualização"),
    )
}


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialização determinística ``USF-CANON-1`` (chaves ordenadas, UTF-8 compacto)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def canonical_digest(obj: Any) -> str:
    """Calcula digest ``sha256:<hex>`` sobre a forma canônica ``USF-CANON-1``."""
    if isinstance(obj, (bytes, bytearray)):
        raw = bytes(obj)
    else:
        raw = canonical_json_bytes(obj)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class PortContract:
    """Contrato de porta (PC) com versão e esquema explícitos."""

    port_name: str
    direction: str  # "input" | "output"
    schema_id: str
    schema_version: str
    content_type: str = "application/octet-stream"

    def to_dict(self) -> dict[str, Any]:
        return {
            "port_name": self.port_name,
            "direction": self.direction,
            "schema_id": self.schema_id,
            "schema_version": self.schema_version,
            "content_type": self.content_type,
        }


@dataclass(frozen=True)
class DependencySpec:
    """Especificação de dependência entre componentes."""

    target_component_id: str
    version_constraint: str
    dependency_type: DependencyType = DependencyType.HARD
    interface_contract: str = "v1"

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_component_id": self.target_component_id,
            "version_constraint": self.version_constraint,
            "dependency_type": self.dependency_type.value,
            "interface_contract": self.interface_contract,
        }


@dataclass(frozen=True)
class ResourceQuota:
    """Limites de recursos aplicados pelo Execution Broker (EC)."""

    max_cycles: int = 10_000
    max_memory_bytes: int = 65_536
    timeout_ms: int = 2_000
    allow_network: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_cycles": self.max_cycles,
            "max_memory_bytes": self.max_memory_bytes,
            "timeout_ms": self.timeout_ms,
            "allow_network": self.allow_network,
        }


@dataclass(frozen=True)
class ExecutionContract:
    """Contrato de execução (EC) separando Host e Target."""

    execution_mode: str  # "EMULATED_EXECUTION" | "ISOLATED_PROCESS"
    host_substrate: str
    target_substrate: str
    quota: ResourceQuota = field(default_factory=ResourceQuota)
    allowed_fs_scope: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "execution_mode": self.execution_mode,
            "host_substrate": self.host_substrate,
            "target_substrate": self.target_substrate,
            "quota": self.quota.to_dict(),
            "allowed_fs_scope": self.allowed_fs_scope,
        }


@dataclass(frozen=True)
class ComponentDeclaration:
    """UCC-D: declaração de componente (nunca concede autorização nem verificação)."""

    component_id: str
    lab_id: str
    version: str
    contract_version: str
    description: str
    ports: tuple[PortContract, ...] = ()
    dependencies: tuple[DependencySpec, ...] = ()
    declared_capabilities: tuple[str, ...] = ()
    requested_permissions: tuple[str, ...] = ()
    execution_contract: ExecutionContract | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "component_id": self.component_id,
            "lab_id": self.lab_id,
            "version": self.version,
            "contract_version": self.contract_version,
            "description": self.description,
            "ports": [p.to_dict() for p in self.ports],
            "dependencies": [d.to_dict() for d in self.dependencies],
            "declared_capabilities": list(self.declared_capabilities),
            "requested_permissions": list(self.requested_permissions),
            "execution_contract": (
                self.execution_contract.to_dict() if self.execution_contract else None
            ),
        }

    def digest(self) -> str:
        return canonical_digest(self.to_dict())


@dataclass(frozen=True)
class ComponentPolicy:
    """UCC-P: política autorizada pela autoridade de controle (Policy Engine)."""

    policy_id: str
    principal_id: str
    allowed_actions: frozenset[str]
    allowed_labs: frozenset[str]
    max_quota: ResourceQuota
    expires_at_epoch: int
    revoked: bool = False
    issuer: str = "usf://control-plane/POLICY_AUTHORITY/root"

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "principal_id": self.principal_id,
            "allowed_actions": sorted(self.allowed_actions),
            "allowed_labs": sorted(self.allowed_labs),
            "max_quota": self.max_quota.to_dict(),
            "expires_at_epoch": self.expires_at_epoch,
            "revoked": self.revoked,
            "issuer": self.issuer,
        }


@dataclass(frozen=True)
class AuthorizationDecision:
    """Decisão explícita emitida pelo Policy Engine."""

    decision_id: str
    allowed: bool
    policy_id: str | None
    principal_id: str
    action: str
    resource: str
    reason: str
    timestamp: str


@dataclass(frozen=True)
class ArtifactContract:
    """AC: metadados de artefato endereçado por conteúdo (CAS)."""

    artifact_id: str
    component_id: str
    component_version: str
    lab_id: str
    content_digest: str
    inputs_digest: str
    toolchain_id: str
    size_bytes: int
    created_at: str
    quarantined: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "component_id": self.component_id,
            "component_version": self.component_version,
            "lab_id": self.lab_id,
            "content_digest": self.content_digest,
            "inputs_digest": self.inputs_digest,
            "toolchain_id": self.toolchain_id,
            "size_bytes": self.size_bytes,
            "created_at": self.created_at,
            "quarantined": self.quarantined,
        }


@dataclass(frozen=True)
class BuildRecord:
    """Registro determinístico de compilação/build."""

    build_id: str
    component_id: str
    component_version: str
    artifact_id: str
    artifact_digest: str
    inputs_digest: str
    toolchain_id: str
    status: str
    created_at: str


@dataclass(frozen=True)
class ConnectionRecord:
    """Conexão validada entre uma porta de saída e uma porta de entrada."""

    connection_id: str
    source_component_id: str
    source_port: str
    target_component_id: str
    target_port: str
    schema_id: str
    schema_version: str
    authorized: bool


@dataclass(frozen=True)
class EvidenceContract:
    """EVC / UCC-E: evidência assinada vinculada a artefato, entradas e ambiente."""

    evidence_id: str
    evidence_schema_version: str
    component_id: str
    component_version: str
    artifact_digest: str
    inputs_digest: str
    environment_id: str
    execution_mode: str
    test_suite_id: str
    test_run_id: str
    status: EvidenceStatus
    verifier_id: str
    executor_id: str
    limitations: tuple[str, ...]
    created_at: str
    signature: str

    def payload_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "evidence_schema_version": self.evidence_schema_version,
            "component_id": self.component_id,
            "component_version": self.component_version,
            "artifact_digest": self.artifact_digest,
            "inputs_digest": self.inputs_digest,
            "environment_id": self.environment_id,
            "execution_mode": self.execution_mode,
            "test_suite_id": self.test_suite_id,
            "test_run_id": self.test_run_id,
            "status": self.status.value,
            "verifier_id": self.verifier_id,
            "executor_id": self.executor_id,
            "limitations": list(self.limitations),
            "created_at": self.created_at,
        }

    def digest(self) -> str:
        return canonical_digest(self.payload_dict())


# Transições permitidas na máquina de estados (§10.4)
ALLOWED_LIFECYCLE_TRANSITIONS: dict[ComponentLifecycleState, frozenset[ComponentLifecycleState]] = {
    ComponentLifecycleState.DRAFT: frozenset(
        {ComponentLifecycleState.SPECIFIED, ComponentLifecycleState.QUARANTINED}
    ),
    ComponentLifecycleState.SPECIFIED: frozenset(
        {ComponentLifecycleState.IMPLEMENTED, ComponentLifecycleState.QUARANTINED}
    ),
    ComponentLifecycleState.IMPLEMENTED: frozenset(
        {ComponentLifecycleState.VERIFICATION_PENDING, ComponentLifecycleState.QUARANTINED}
    ),
    ComponentLifecycleState.VERIFICATION_PENDING: frozenset(
        {
            ComponentLifecycleState.VERIFIED,
            ComponentLifecycleState.FAILED,
            ComponentLifecycleState.QUARANTINED,
        }
    ),
    ComponentLifecycleState.VERIFIED: frozenset(
        {
            ComponentLifecycleState.HOMOLOGATED,
            ComponentLifecycleState.REVOKED,
            ComponentLifecycleState.QUARANTINED,
            ComponentLifecycleState.DEPRECATED,
        }
    ),
    ComponentLifecycleState.HOMOLOGATED: frozenset(
        {
            ComponentLifecycleState.REVOKED,
            ComponentLifecycleState.QUARANTINED,
            ComponentLifecycleState.DEPRECATED,
        }
    ),
    ComponentLifecycleState.FAILED: frozenset(
        {ComponentLifecycleState.VERIFICATION_PENDING, ComponentLifecycleState.QUARANTINED}
    ),
    ComponentLifecycleState.BLOCKED: frozenset({ComponentLifecycleState.QUARANTINED}),
    ComponentLifecycleState.QUARANTINED: frozenset({ComponentLifecycleState.REVOKED}),
    ComponentLifecycleState.DEPRECATED: frozenset({ComponentLifecycleState.REVOKED}),
    ComponentLifecycleState.REVOKED: frozenset(),
}


class CompilerLabProtocol(Protocol):
    """Interface contratual do LAB-06 (Compiler)."""

    def compile_source(self, source: str) -> bytes: ...


class CpuEmulatorLabProtocol(Protocol):
    """Interface contratual do LAB-11 (CPU Emulator)."""

    def execute(
        self, program_bytes: bytes, max_cycles: int, memory_bytes: int
    ) -> dict[str, Any]: ...


class DatabaseLabProtocol(Protocol):
    """Interface contratual do LAB-02 (Database com WAL/crash recovery)."""

    def put_committed(self, key: str, value: bytes) -> int: ...

    def get(self, key: str) -> bytes | None: ...
