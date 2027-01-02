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
import math
import re
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

try:  # pragma: no cover - usado quando cognition/arkhe-runtime está no sys.path
    from arkhe_runtime.f01_jcs_core import strict_json_loads as _runtime_strict_json_loads
except ImportError:
    _runtime_strict_json_loads = None

USF_NO_SECURITY_AUTHORITY_LABEL = "Sem autoridade de segurança"
USF_POLICY_ENGINE_ID = "USF-FND-003"
USF_FREEZE_GATE_STATUS = "NOT_AUTHORIZED"
ORIGINAL_RC4_SOURCE_127ED848_STATUS = "NOT_RECOVERED"
USF_P7_BRIDGE_SCHEMA_VERSION = "usf.p7-repo-snapshot.v1"
USF_P7_CANONICAL_VIEWS: tuple[str, ...] = (
    "workspace",
    "dependency-graph",
    "execution-debugger",
    "policy-mount",
    "artifacts-worm",
    "conformance",
    "xcf-review",
    "trust-identity",
    "ipc-rpc",
)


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


def _validate_strict_utf8_recursive(value: Any) -> None:
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise UsfError(
                ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                f"String JSON inválida em UTF-8 estrito: {value!r}",
            ) from exc
    elif isinstance(value, list):
        for item in value:
            _validate_strict_utf8_recursive(item)
    elif isinstance(value, dict):
        for item in value.values():
            _validate_strict_utf8_recursive(item)


def strict_json_loads(raw: str) -> Any:
    """Desserializa JSON estritamente sob disciplina F0.1 (fail-closed).

    Reutiliza ``arkhe_runtime.f01_jcs_core.strict_json_loads`` quando disponível no
    ``sys.path`` e mantém implementação equivalente embutida para execução isolada
    com ``PYTHONPATH=python``.
    """
    if not isinstance(raw, str):
        raise UsfError(
            ErrorCode.INVALID_INPUT,
            f"Entrada JSON estrita deve ser str, obtido {type(raw).__name__}.",
        )
    if _runtime_strict_json_loads is not None:
        try:
            return _runtime_strict_json_loads(raw)
        except Exception as exc:
            raise UsfError(
                ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Falha na desserialização JSON estrita F0.1: {exc}",
            ) from exc

    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise UsfError(
            ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
            "Entrada JSON inválida em UTF-8 estrito (surrogate proibido).",
        ) from exc

    def _reject_non_finite_constant(token: str) -> Any:
        raise UsfError(
            ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
            f"Constante JSON não finita proibida sob disciplina F0.1: {token!r}",
        )

    def _parse_strict_finite_float(token: str) -> float:
        val = float(token)
        if not math.isfinite(val):
            raise UsfError(
                ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Literal numérico JSON não finito (overflow IEEE-754) proibido: {token!r}",
            )
        return val

    def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        seen_raw_keys: set[str] = set()
        for key, value in pairs:
            normalized_key = unicodedata.normalize("NFC", key)
            if key in seen_raw_keys:
                raise UsfError(
                    ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                    f"Chave JSON duplicada proibida sob disciplina F0.1: {key!r}",
                )
            if normalized_key in result:
                raise UsfError(
                    ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                    f"Colisão de chaves JSON após normalização NFC proibida: {normalized_key!r}",
                )
            seen_raw_keys.add(key)
            result[normalized_key] = value
        return result

    try:
        parsed = json.loads(
            raw,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_strict_finite_float,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except UsfError:
        raise
    except json.JSONDecodeError as exc:
        raise UsfError(
            ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
            f"JSON inválido rejeitado em modo fail-closed: {exc}",
        ) from exc

    _validate_strict_utf8_recursive(parsed)
    return parsed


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


_STRICT_SHA256_DIGEST_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z", re.ASCII)
_STRICT_UNIFORM_SHA256_DIGEST_RE = re.compile(r"\Asha256:([0-9a-f])\1{63}\Z", re.ASCII)
_STRICT_LOWER_HEX_RE = re.compile(r"\A[0-9a-f]+\Z", re.ASCII)


def is_strict_sha256_digest(value: Any, *, reject_uniform: bool = True) -> bool:
    """Valida estritamente ``sha256:<64-hex-minúsculo>`` sem newline final ou dígito não-ASCII."""
    if not isinstance(value, str):
        return False
    if _STRICT_SHA256_DIGEST_RE.fullmatch(value) is None:
        return False
    if reject_uniform and _STRICT_UNIFORM_SHA256_DIGEST_RE.fullmatch(value) is not None:
        return False
    return True


def is_strict_lower_hex(value: Any, *, length: int | None = None) -> bool:
    """Valida estritamente hexadecimal ASCII minúsculo não vazio (e tamanho exato opcional)."""
    if not isinstance(value, str):
        return False
    if length is not None and len(value) != length:
        return False
    return _STRICT_LOWER_HEX_RE.fullmatch(value) is not None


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


@dataclass(frozen=True)
class UsfSchemaRegistryEntry:
    """Entrada normativa registrada em `schemas/usf/registry.json`."""

    schema_id: str
    file: str
    title: str
    role: str
    expected_sha256: str
    actual_sha256: str
    verified: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.schema_id,
            "file": self.file,
            "title": self.title,
            "role": self.role,
            "expected_sha256": self.expected_sha256,
            "actual_sha256": self.actual_sha256,
            "verified": self.verified,
        }


@dataclass(frozen=True)
class UsfSchemaRegistrySnapshot:
    """Estado verificado do registro offline `schemas/usf/registry.json`."""

    registry_version: str
    draft: str
    offline_resolution_mode: str
    network_fetch_allowed: bool
    contract_schema_count: int
    all_digests_verified: bool
    entries: tuple[UsfSchemaRegistryEntry, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "registry_version": self.registry_version,
            "draft": self.draft,
            "offline_resolution_mode": self.offline_resolution_mode,
            "network_fetch_allowed": self.network_fetch_allowed,
            "contract_schema_count": self.contract_schema_count,
            "total_schemas": len(self.entries),
            "all_digests_verified": self.all_digests_verified,
            "entries": [entry.to_dict() for entry in self.entries],
        }


@dataclass(frozen=True)
class UsfRc4CanonStatus:
    """Estado normativo e de integridade de `schemas/usf/canon_v1_rc4/`."""

    profile_version: str
    message_count: int
    enum_count: int
    reconstructed_proto_sha256: str
    reconstructed_proto_matches_expected: bool
    original_rc4_source_127ed848: str = ORIGINAL_RC4_SOURCE_127ED848_STATUS
    freeze_gate: str = USF_FREEZE_GATE_STATUS

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_version": self.profile_version,
            "message_count": self.message_count,
            "enum_count": self.enum_count,
            "reconstructed_proto_sha256": self.reconstructed_proto_sha256,
            "reconstructed_proto_matches_expected": self.reconstructed_proto_matches_expected,
            "original_rc4_source_127ed848": self.original_rc4_source_127ed848,
            "freeze_gate": self.freeze_gate,
        }


@dataclass(frozen=True)
class UsfP7RepositorySnapshot:
    """Ponte JSON determinística entre `python/usf_mvp`, `schemas/usf` e `apps/arkhe-intra`."""

    schema_version: str
    ui_authority: str
    authority_engine: str
    freeze_gate: str
    original_rc4_source_127ed848: str
    canonical_labs_count: int
    canonical_labs: tuple[dict[str, str], ...]
    schema_registry: UsfSchemaRegistrySnapshot
    rc4_canon: UsfRc4CanonStatus
    architecture_registry_crates: tuple[dict[str, str], ...]
    snapshot_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "ui_authority": self.ui_authority,
            "authority_engine": self.authority_engine,
            "freeze_gate": self.freeze_gate,
            "original_rc4_source_127ed848": self.original_rc4_source_127ed848,
            "canonical_labs_count": self.canonical_labs_count,
            "canonical_labs": list(self.canonical_labs),
            "schema_registry": self.schema_registry.to_dict(),
            "rc4_canon": self.rc4_canon.to_dict(),
            "architecture_registry_crates": list(self.architecture_registry_crates),
            "snapshot_digest": self.snapshot_digest,
        }


def default_usf_schema_dir() -> Path:
    """Localiza o diretório canônico `schemas/usf` a partir da árvore do repositório."""
    return Path(__file__).resolve().parents[2] / "schemas" / "usf"


def load_usf_schema_registry(schema_dir: Path | None = None) -> dict[str, Any]:
    """Carrega `schemas/usf/registry.json` com validação estrutural fail-closed."""
    base = (schema_dir or default_usf_schema_dir()).resolve()
    registry_path = base / "registry.json"
    if not registry_path.is_file():
        raise UsfError(
            ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
            f"Registro de schemas USF ausente: {registry_path}",
        )
    try:
        raw = strict_json_loads(registry_path.read_text(encoding="utf-8"))
    except (OSError, UsfError) as exc:
        raise UsfError(
            ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
            f"Falha ao ler registro de schemas USF: {exc}",
        ) from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("schemas"), list):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "Estrutura inválida em schemas/usf/registry.json: lista 'schemas' obrigatória.",
        )
    if raw.get("network_fetch_allowed") is not False:
        raise UsfError(
            ErrorCode.POLICY_DENIED,
            "Registro USF deve impor network_fetch_allowed=false (resolução offline obrigatória).",
        )
    return raw


def verify_usf_schema_registry_digests(
    schema_dir: Path | None = None,
) -> UsfSchemaRegistrySnapshot:
    """Verifica todos os digests SHA-256 declarados em `schemas/usf/registry.json` (fail-closed)."""
    base = (schema_dir or default_usf_schema_dir()).resolve()
    raw = load_usf_schema_registry(base)
    entries: list[UsfSchemaRegistryEntry] = []
    for item in raw["schemas"]:
        if not isinstance(item, dict):
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                "Entrada inválida em schemas/usf/registry.json.",
            )
        rel_file = str(item.get("file", "")).strip()
        expected_sha = str(item.get("sha256", "")).strip()
        if not rel_file or not expected_sha.startswith("sha256:"):
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                f"Metadados obrigatórios ausentes na entrada de schema: {item!r}",
            )
        target = (base / rel_file).resolve()
        try:
            target.relative_to(base)
        except ValueError as exc:
            raise UsfError(
                ErrorCode.POLICY_DENIED,
                f"Caminho de schema fora de schemas/usf: {rel_file!r}",
            ) from exc
        if not target.is_file():
            raise UsfError(
                ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Arquivo de schema USF ausente em disco: {rel_file}",
            )
        actual_sha = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        verified = actual_sha == expected_sha
        if not verified:
            raise UsfError(
                ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Digest divergente para schema {rel_file}: esperado {expected_sha}, obtido {actual_sha}.",
            )
        entries.append(
            UsfSchemaRegistryEntry(
                schema_id=str(item.get("id", "")),
                file=rel_file,
                title=str(item.get("title", "")),
                role=str(item.get("role", "")),
                expected_sha256=expected_sha,
                actual_sha256=actual_sha,
                verified=True,
            )
        )

    contract_count = sum(1 for entry in entries if entry.role == "normative_contract")
    declared_count = int(raw.get("contract_schema_count", -1))
    if contract_count != declared_count:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"Contagem de schemas contratuais divergente: esperado {declared_count}, encontrado {contract_count}.",
        )

    return UsfSchemaRegistrySnapshot(
        registry_version=str(raw.get("registry_version", "")),
        draft=str(raw.get("draft", "")),
        offline_resolution_mode=str(raw.get("offline_resolution_mode", "")),
        network_fetch_allowed=False,
        contract_schema_count=contract_count,
        all_digests_verified=True,
        entries=tuple(entries),
    )
