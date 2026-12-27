"""Contratos e implementação do Build Orchestrator DAG da USF (`P6` / `USF-I07`, `USF-I08`, `USF-I13`).

Este módulo define:
- O schema fechado `usf.lab.manifest.v1` (JSON Schema Draft 2020-12);
- O algoritmo de Kahn `O(V + E)` determinístico sobre dependências `H`/`B`
  rejeitando ciclos com `ERR_BUILD_GRAPH_CYCLE`;
- Validação de ciclos `S` exigindo `cycle_policy == DECLARED_ORDERED` e
  `startup_order`/`shutdown_order` explícitos;
- Controle de idempotência (`idempotency_key` + `payload_digest` -> deduplicação
  ou `ERR_IDEMPOTENCY_CONFLICT`);
- Contenção de falhas entre ramos independentes (`USF-I08`) e trilha de
  auditoria encadeada por hash (`USF-I13`).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

# =============================================================================
# Constantes e Schema Fechado `usf.lab.manifest.v1`
# =============================================================================

USF_LAB_MANIFEST_SCHEMA_VERSION: str = "usf.lab.manifest.v1"

USF_LAB_MANIFEST_V1_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://arkhe.io/schemas/usf/usf.lab.manifest.v1.json",
    "title": "USF Lab Manifest v1",
    "type": "object",
    "additionalProperties": False,
    "required": ["schema_version", "lab_id", "version", "dependencies"],
    "properties": {
        "schema_version": {"const": USF_LAB_MANIFEST_SCHEMA_VERSION},
        "lab_id": {"type": "string", "minLength": 1, "pattern": r"^[A-Za-z0-9._:-]+$"},
        "version": {"type": "string", "minLength": 1, "pattern": r"^\d+\.\d+\.\d+$"},
        "build_profile": {"type": "string", "minLength": 1},
        "dependencies": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["target_id", "dependency_type"],
                "properties": {
                    "target_id": {
                        "type": "string",
                        "minLength": 1,
                        "pattern": r"^[A-Za-z0-9._:-]+$",
                    },
                    "dependency_type": {"type": "string", "enum": ["H", "B", "S", "I"]},
                    "version_constraint": {"type": "string", "minLength": 1},
                    "cycle_policy": {
                        "type": "string",
                        "enum": ["ACYCLIC", "DECLARED_ORDERED"],
                    },
                    "startup_order": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 1},
                    },
                    "shutdown_order": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 1},
                    },
                },
            },
        },
        "metadata": {"type": "object"},
    },
}


# =============================================================================
# Enums Fechados (`P6`)
# =============================================================================


class DependencyType(str, Enum):
    """Classificação canônica das dependências entre laboratórios USF."""

    H = "H"
    B = "B"
    S = "S"
    I = "I"


class CyclePolicy(str, Enum):
    """Política declarada de ciclo para dependências de integração (`S`)."""

    ACYCLIC = "ACYCLIC"
    DECLARED_ORDERED = "DECLARED_ORDERED"


class BuildNodeStatus(str, Enum):
    """Estados de execução por nó no plano DAG de build."""

    QUEUED = "QUEUED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"


# =============================================================================
# Exceções Tipadas Fail-Closed
# =============================================================================


class UsfOrchestratorError(ValueError):
    """Erro determinístico fail-closed do Build Orchestrator da USF."""

    def __init__(self, message: str, *, error_code: str = "ERR_USF_ORCHESTRATOR") -> None:
        super().__init__(message)
        self.error_code = error_code


class ManifestValidationError(UsfOrchestratorError):
    """Erro lançado quando um manifesto viola o schema `usf.lab.manifest.v1`."""

    def __init__(self, message: str, *, error_code: str = "ERR_INVALID_LAB_MANIFEST") -> None:
        super().__init__(message, error_code=error_code)


class BuildGraphCycleError(UsfOrchestratorError):
    """Erro lançado ao detectar ciclo `H`/`B` ou ciclo `S` sem `DECLARED_ORDERED` válido."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "ERR_BUILD_GRAPH_CYCLE",
        cycle_nodes: tuple[str, ...] = (),
        dependency_types: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message, error_code=error_code)
        self.cycle_nodes = cycle_nodes
        self.dependency_types = dependency_types


class DependencyCompatibilityError(UsfOrchestratorError):
    """Erro lançado quando uma dependência obrigatória está ausente ou incompatível (`USF-I07`)."""

    def __init__(self, message: str, *, error_code: str = "ERR_DEPENDENCY_CONFLICT") -> None:
        super().__init__(message, error_code=error_code)


class IdempotencyConflictError(UsfOrchestratorError):
    """Erro lançado quando a mesma `idempotency_key` é reusada com `payload_digest` divergente."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "ERR_IDEMPOTENCY_CONFLICT",
        idempotency_key: str = "",
        recorded_digest: str = "",
        received_digest: str = "",
    ) -> None:
        super().__init__(message, error_code=error_code)
        self.idempotency_key = idempotency_key
        self.recorded_digest = recorded_digest
        self.received_digest = received_digest


# =============================================================================
# Contratos Imutáveis do Orquestrador (`P6`)
# =============================================================================


@dataclass(frozen=True)
class LabDependency:
    """Aresta dirigida de dependência declarada em `usf.lab.manifest.v1`."""

    target_id: str
    dependency_type: DependencyType
    version_constraint: str = ">=0.0.0"
    cycle_policy: CyclePolicy = CyclePolicy.ACYCLIC
    startup_order: tuple[str, ...] = ()
    shutdown_order: tuple[str, ...] = ()


@dataclass(frozen=True)
class LabManifest:
    """Manifesto validado `usf.lab.manifest.v1` de um laboratório USF."""

    lab_id: str
    version: str
    dependencies: tuple[LabDependency, ...] = ()
    schema_version: str = USF_LAB_MANIFEST_SCHEMA_VERSION
    build_profile: str = "default"
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RuntimeCyclePlan:
    """Ciclo de integração `S` autorizado explicitamente sob `DECLARED_ORDERED`."""

    nodes: tuple[str, ...]
    startup_order: tuple[str, ...]
    shutdown_order: tuple[str, ...]


@dataclass(frozen=True)
class BuildPlan:
    """Plano topológico determinístico gerado pelo algoritmo de Kahn `O(V + E)`."""

    topological_order: tuple[str, ...]
    soft_cycles: tuple[RuntimeCyclePlan, ...]
    edge_count: int
    node_count: int
    manifest_digests: Mapping[str, str]


@dataclass(frozen=True)
class BuildRequest:
    """Solicitação idempotente de planejamento e execução de build."""

    idempotency_key: str
    manifests: tuple[LabManifest, ...]
    actor_id: str
    correlation_id: str
    payload_digest: str | None = None


@dataclass(frozen=True)
class BuildNodeResult:
    """Resultado isolado da execução de build de um laboratório específico."""

    lab_id: str
    status: BuildNodeStatus
    artifact_digest: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class OrchestratorAuditEvent:
    """Evento de auditoria encadeado por hash emitido pelo Build Orchestrator (`USF-I13`)."""

    event_id: str
    event_type: str
    actor_id: str
    subject_ref: str
    operation_id: str
    correlation_id: str
    payload_digest: str
    timestamp: str
    previous_event_digest: str | None = None


@dataclass(frozen=True)
class BuildExecutionResult:
    """Resultado consolidado e deduplicável de uma solicitação de build."""

    operation_id: str
    idempotency_key: str
    payload_digest: str
    plan: BuildPlan
    node_results: tuple[BuildNodeResult, ...]
    deduplicated: bool = False


# =============================================================================
# Protocolo Público do Build Orchestrator (`P6`)
# =============================================================================


@runtime_checkable
class BuildOrchestratorProtocol(Protocol):
    """Interface contratual do Build Orchestrator DAG da USF."""

    def resolve_build_plan(self, manifests: Sequence[LabManifest | Mapping[str, Any]]) -> BuildPlan: ...

    def submit_build(
        self,
        request: BuildRequest,
        *,
        node_builder: Callable[[LabManifest], str] | None = None,
    ) -> BuildExecutionResult: ...
