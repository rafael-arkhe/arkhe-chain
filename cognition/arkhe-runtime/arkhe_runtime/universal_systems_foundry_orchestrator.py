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

import heapq
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

from jsonschema import Draft202012Validator

from arkhe_runtime.universal_systems_foundry_store import (
    CanonicalizationMode,
    compute_content_digest,
)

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
    I = "I"  # noqa: E741 - código canônico USF §5.2 (Interoperability)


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

    def resolve_build_plan(
        self, manifests: Sequence[LabManifest | Mapping[str, Any]]
    ) -> BuildPlan: ...

    def submit_build(
        self,
        request: BuildRequest,
        *,
        node_builder: Callable[[LabManifest], str] | None = None,
    ) -> BuildExecutionResult: ...


# =============================================================================
# Validação de Manifesto `usf.lab.manifest.v1` e SemVer (`USF-I07`)
# =============================================================================

_MANIFEST_VALIDATOR = Draft202012Validator(USF_LAB_MANIFEST_V1_SCHEMA)
_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_CONSTRAINT_RE = re.compile(r"^(==|>=|<=|>|<|\^)?(\d+)\.(\d+)\.(\d+)$")


def _utc_now_rfc3339() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_semver(version: str) -> tuple[int, int, int]:
    match = _SEMVER_RE.match(version)
    if not match:
        raise ManifestValidationError(
            f"Versão SemVer inválida: {version!r}.",
            error_code="ERR_INVALID_LAB_MANIFEST",
        )
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def satisfies_version_constraint(version: str, constraint: str) -> bool:
    """Verifica compatibilidade SemVer (`==`, `>=`, `<=`, `>`, `<`, `^`) (`USF-I07`)."""
    ver = _parse_semver(version)
    match = _CONSTRAINT_RE.match(constraint.strip())
    if not match:
        raise DependencyCompatibilityError(
            f"Restrição de versão inválida: {constraint!r}.",
            error_code="ERR_DEPENDENCY_CONFLICT",
        )
    op = match.group(1) or "=="
    target = (int(match.group(2)), int(match.group(3)), int(match.group(4)))

    if op == "==":
        return ver == target
    if op == ">=":
        return ver >= target
    if op == "<=":
        return ver <= target
    if op == ">":
        return ver > target
    if op == "<":
        return ver < target
    if op == "^":
        if target[0] > 0:
            upper = (target[0] + 1, 0, 0)
        elif target[1] > 0:
            upper = (0, target[1] + 1, 0)
        else:
            upper = (0, 0, target[2] + 1)
        return target <= ver < upper
    return False


def manifest_to_dict(manifest: LabManifest) -> dict[str, Any]:
    """Serializa um `LabManifest` para o formato canônico `usf.lab.manifest.v1`."""
    deps: list[dict[str, Any]] = []
    for dep in manifest.dependencies:
        entry: dict[str, Any] = {
            "target_id": dep.target_id,
            "dependency_type": dep.dependency_type.value,
            "version_constraint": dep.version_constraint,
            "cycle_policy": dep.cycle_policy.value,
        }
        if dep.startup_order:
            entry["startup_order"] = list(dep.startup_order)
        if dep.shutdown_order:
            entry["shutdown_order"] = list(dep.shutdown_order)
        deps.append(entry)

    payload: dict[str, Any] = {
        "schema_version": manifest.schema_version,
        "lab_id": manifest.lab_id,
        "version": manifest.version,
        "build_profile": manifest.build_profile,
        "dependencies": deps,
    }
    if manifest.metadata:
        payload["metadata"] = dict(manifest.metadata)
    return payload


def manifest_from_dict(raw: Mapping[str, Any]) -> LabManifest:
    """Valida um dicionário contra `usf.lab.manifest.v1` e retorna `LabManifest` imutável."""
    raw_dict = dict(raw)
    errors = sorted(_MANIFEST_VALIDATOR.iter_errors(raw_dict), key=lambda e: list(e.path))
    if errors:
        first = errors[0]
        raise ManifestValidationError(
            f"Manifesto inválido contra {USF_LAB_MANIFEST_SCHEMA_VERSION}: {first.message}",
            error_code="ERR_INVALID_LAB_MANIFEST",
        )

    deps: list[LabDependency] = []
    for item in raw_dict["dependencies"]:
        deps.append(
            LabDependency(
                target_id=item["target_id"],
                dependency_type=DependencyType(item["dependency_type"]),
                version_constraint=item.get("version_constraint", ">=0.0.0"),
                cycle_policy=CyclePolicy(item.get("cycle_policy", CyclePolicy.ACYCLIC.value)),
                startup_order=tuple(item.get("startup_order", ())),
                shutdown_order=tuple(item.get("shutdown_order", ())),
            )
        )

    return LabManifest(
        lab_id=raw_dict["lab_id"],
        version=raw_dict["version"],
        dependencies=tuple(deps),
        schema_version=raw_dict["schema_version"],
        build_profile=raw_dict.get("build_profile", "default"),
        metadata=MappingProxyType(dict(raw_dict.get("metadata", {}))),
    )


def _normalize_manifests(
    manifests: Sequence[LabManifest | Mapping[str, Any]],
) -> tuple[LabManifest, ...]:
    if not manifests:
        raise ManifestValidationError(
            "Lista de manifestos não pode estar vazia.",
            error_code="ERR_INVALID_LAB_MANIFEST",
        )
    normalized: list[LabManifest] = []
    seen_ids: set[str] = set()
    for item in manifests:
        manifest = (
            manifest_from_dict(manifest_to_dict(item))
            if isinstance(item, LabManifest)
            else manifest_from_dict(item)
        )
        if manifest.lab_id in seen_ids:
            raise ManifestValidationError(
                f"lab_id duplicado no conjunto de manifestos: '{manifest.lab_id}'.",
                error_code="ERR_DUPLICATE_LAB_ID",
            )
        seen_ids.add(manifest.lab_id)
        normalized.append(manifest)
    return tuple(normalized)


# =============================================================================
# Algoritmo de Kahn O(V + E) e Validação de Ciclos `S` (`DECLARED_ORDERED`)
# =============================================================================


def _tarjan_sccs(nodes: Sequence[str], adjacency: Mapping[str, list[str]]) -> list[list[str]]:
    """Encontra componentes fortemente conexos em tempo O(V + E) (Tarjan iterativo/recursivo)."""
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    sccs: list[list[str]] = []

    def strongconnect(node: str) -> None:
        nonlocal index_counter
        indices[node] = index_counter
        lowlink[node] = index_counter
        index_counter += 1
        stack.append(node)
        on_stack.add(node)

        for neighbor in adjacency.get(node, ()):
            if neighbor not in indices:
                strongconnect(neighbor)
                lowlink[node] = min(lowlink[node], lowlink[neighbor])
            elif neighbor in on_stack:
                lowlink[node] = min(lowlink[node], indices[neighbor])

        if lowlink[node] == indices[node]:
            component: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                component.append(w)
                if w == node:
                    break
            sccs.append(component)

    for node in sorted(nodes):
        if node not in indices:
            strongconnect(node)
    return sccs


def _validate_soft_cycles(
    manifest_map: Mapping[str, LabManifest],
) -> tuple[RuntimeCyclePlan, ...]:
    """Valida ciclos envolvendo arestas `S`, exigindo `DECLARED_ORDERED` + ordens explícitas."""
    nodes = sorted(manifest_map.keys())
    combined_adj: dict[str, list[str]] = {n: [] for n in nodes}
    soft_edges: dict[tuple[str, str], LabDependency] = {}

    for lab_id, manifest in manifest_map.items():
        for dep in manifest.dependencies:
            if dep.target_id not in manifest_map:
                continue
            if dep.dependency_type in {DependencyType.H, DependencyType.B, DependencyType.S}:
                combined_adj[dep.target_id].append(lab_id)
            if dep.dependency_type is DependencyType.S:
                soft_edges[(lab_id, dep.target_id)] = dep

    sccs = _tarjan_sccs(nodes, combined_adj)
    plans: list[RuntimeCyclePlan] = []

    for scc in sccs:
        scc_set = set(scc)
        is_self_loop = len(scc) == 1 and scc[0] in combined_adj[scc[0]]
        if len(scc) <= 1 and not is_self_loop:
            continue

        participating_soft = [
            dep for (src, dst), dep in soft_edges.items() if src in scc_set and dst in scc_set
        ]
        if not participating_soft:
            raise BuildGraphCycleError(
                f"Ciclo não autorizado detectado em {sorted(scc)}.",
                error_code="ERR_BUILD_GRAPH_CYCLE",
                cycle_nodes=tuple(sorted(scc)),
                dependency_types=("H", "B"),
            )

        expected_startup: tuple[str, ...] | None = None
        expected_shutdown: tuple[str, ...] | None = None

        for dep in participating_soft:
            if dep.cycle_policy is not CyclePolicy.DECLARED_ORDERED:
                raise BuildGraphCycleError(
                    f"Ciclo S em {sorted(scc)} exige cycle_policy=DECLARED_ORDERED.",
                    error_code="ERR_BUILD_GRAPH_CYCLE",
                    cycle_nodes=tuple(sorted(scc)),
                    dependency_types=("S",),
                )
            if not dep.startup_order or not dep.shutdown_order:
                raise BuildGraphCycleError(
                    f"Ciclo S em {sorted(scc)} exige startup_order e shutdown_order explícitos.",
                    error_code="ERR_BUILD_GRAPH_CYCLE",
                    cycle_nodes=tuple(sorted(scc)),
                    dependency_types=("S",),
                )
            if (
                len(dep.startup_order) != len(scc_set)
                or set(dep.startup_order) != scc_set
                or len(dep.shutdown_order) != len(scc_set)
                or set(dep.shutdown_order) != scc_set
            ):
                raise BuildGraphCycleError(
                    f"startup_order/shutdown_order devem cobrir exatamente os nós do ciclo {sorted(scc)} sem duplicatas.",
                    error_code="ERR_BUILD_GRAPH_CYCLE",
                    cycle_nodes=tuple(sorted(scc)),
                    dependency_types=("S",),
                )
            if expected_startup is None:
                expected_startup = dep.startup_order
                expected_shutdown = dep.shutdown_order
            elif dep.startup_order != expected_startup or dep.shutdown_order != expected_shutdown:
                raise BuildGraphCycleError(
                    f"Declarações conflitantes de startup_order/shutdown_order no ciclo S {sorted(scc)}.",
                    error_code="ERR_BUILD_GRAPH_CYCLE",
                    cycle_nodes=tuple(sorted(scc)),
                    dependency_types=("S",),
                )

        assert expected_startup is not None and expected_shutdown is not None
        plans.append(
            RuntimeCyclePlan(
                nodes=tuple(sorted(scc)),
                startup_order=expected_startup,
                shutdown_order=expected_shutdown,
            )
        )

    plans.sort(key=lambda p: p.nodes)
    return tuple(plans)


# =============================================================================
# Implementação do Build Orchestrator DAG (`P6`)
# =============================================================================


class BuildOrchestrator:
    """Orquestrador de build DAG da USF com Kahn `O(V + E)`, idempotência e auditoria."""

    def __init__(self) -> None:
        self._idempotency_ledger: dict[str, tuple[str, BuildExecutionResult]] = {}
        self._audit_events: list[OrchestratorAuditEvent] = []
        self._event_seq: int = 0
        self._op_seq: int = 0

    @property
    def audit_events(self) -> tuple[OrchestratorAuditEvent, ...]:
        """Retorna cópia imutável da trilha de eventos de auditoria (`USF-I13`)."""
        return tuple(self._audit_events)

    def _emit_audit_event(
        self,
        *,
        event_type: str,
        actor_id: str,
        subject_ref: str,
        operation_id: str,
        correlation_id: str,
        detail: Mapping[str, Any],
    ) -> OrchestratorAuditEvent:
        self._event_seq += 1
        previous_digest = self._audit_events[-1].payload_digest if self._audit_events else None
        timestamp = _utc_now_rfc3339()
        envelope = {
            "seq": self._event_seq,
            "event_type": event_type,
            "actor_id": actor_id,
            "subject_ref": subject_ref,
            "operation_id": operation_id,
            "correlation_id": correlation_id,
            "detail": dict(detail),
            "timestamp": timestamp,
            "previous_event_digest": previous_digest,
        }
        payload_digest = compute_content_digest(envelope, CanonicalizationMode.UTF8_NFC_RFC8785_JCS)
        event = OrchestratorAuditEvent(
            event_id=f"usf-orch-evt-{self._event_seq:06d}",
            event_type=event_type,
            actor_id=actor_id,
            subject_ref=subject_ref,
            operation_id=operation_id,
            correlation_id=correlation_id,
            payload_digest=payload_digest,
            timestamp=timestamp,
            previous_event_digest=previous_digest,
        )
        self._audit_events.append(event)
        return event

    def resolve_build_plan(
        self,
        manifests: Sequence[LabManifest | Mapping[str, Any]],
    ) -> BuildPlan:
        """Resolve o grafo de dependências via Kahn `O(V + E)` e valida ciclos `H`/`B`/`S`."""
        normalized = _normalize_manifests(manifests)
        manifest_map: dict[str, LabManifest] = {m.lab_id: m for m in normalized}

        # Valida compatibilidade de dependências (`USF-I07`) e constrói G_build (H e B).
        adjacency: dict[str, list[str]] = {lab_id: [] for lab_id in manifest_map}
        in_degree: dict[str, int] = {lab_id: 0 for lab_id in manifest_map}
        build_edge_types: dict[tuple[str, str], DependencyType] = {}
        edge_count = 0

        for lab_id, manifest in manifest_map.items():
            for dep in manifest.dependencies:
                target_manifest = manifest_map.get(dep.target_id)
                if target_manifest is None:
                    if dep.dependency_type is DependencyType.B and dep.target_id == "P0":
                        continue
                    if dep.dependency_type in {DependencyType.H, DependencyType.B}:
                        raise DependencyCompatibilityError(
                            f"Dependência obrigatória '{dep.target_id}' ausente para '{lab_id}'.",
                            error_code="ERR_DEPENDENCY_CONFLICT",
                        )
                    continue

                if not satisfies_version_constraint(
                    target_manifest.version, dep.version_constraint
                ):
                    raise DependencyCompatibilityError(
                        f"Versão de '{dep.target_id}' ({target_manifest.version}) não satisfaz "
                        f"'{dep.version_constraint}' exigida por '{lab_id}'.",
                        error_code="ERR_DEPENDENCY_CONFLICT",
                    )

                if dep.dependency_type in {DependencyType.H, DependencyType.B}:
                    adjacency[dep.target_id].append(lab_id)
                    in_degree[lab_id] += 1
                    build_edge_types[(dep.target_id, lab_id)] = dep.dependency_type
                    edge_count += 1

        # Algoritmo de Kahn O(V + E) com heap mínimo para determinismo estrito.
        ready_heap: list[str] = [lab_id for lab_id, deg in in_degree.items() if deg == 0]
        heapq.heapify(ready_heap)
        topo_order: list[str] = []

        while ready_heap:
            current = heapq.heappop(ready_heap)
            topo_order.append(current)
            for dependent in adjacency[current]:
                in_degree[dependent] -= 1
                if in_degree[dependent] == 0:
                    heapq.heappush(ready_heap, dependent)

        if len(topo_order) < len(manifest_map):
            remaining = sorted(lab_id for lab_id, deg in in_degree.items() if deg > 0)
            cycle_dep_types = sorted(
                {
                    dep_type.value
                    for (src, dst), dep_type in build_edge_types.items()
                    if src in remaining and dst in remaining
                }
            )
            raise BuildGraphCycleError(
                f"Ciclo de build proibido em dependências {cycle_dep_types}: {remaining}.",
                error_code="ERR_BUILD_GRAPH_CYCLE",
                cycle_nodes=tuple(remaining),
                dependency_types=tuple(cycle_dep_types),
            )

        soft_cycles = _validate_soft_cycles(manifest_map)
        manifest_digests = MappingProxyType(
            {
                m.lab_id: compute_content_digest(
                    manifest_to_dict(m), CanonicalizationMode.UTF8_NFC_RFC8785_JCS
                )
                for m in normalized
            }
        )

        return BuildPlan(
            topological_order=tuple(topo_order),
            soft_cycles=soft_cycles,
            edge_count=edge_count,
            node_count=len(manifest_map),
            manifest_digests=manifest_digests,
        )

    def submit_build(
        self,
        request: BuildRequest,
        *,
        node_builder: Callable[[LabManifest], str] | None = None,
    ) -> BuildExecutionResult:
        """Executa build DAG com idempotência, contenção de falhas (`USF-I08`) e auditoria (`USF-I13`)."""
        if not request.idempotency_key or not request.idempotency_key.strip():
            raise UsfOrchestratorError(
                "idempotency_key é obrigatória para operações mutáveis de build.",
                error_code="INVALID_INPUT",
            )
        if not request.actor_id or not request.correlation_id:
            raise UsfOrchestratorError(
                "actor_id e correlation_id são obrigatórios.",
                error_code="INVALID_INPUT",
            )

        normalized = _normalize_manifests(request.manifests)
        canonical_request_payload = {
            "actor_id": request.actor_id,
            "manifests": [
                manifest_to_dict(m) for m in sorted(normalized, key=lambda item: item.lab_id)
            ],
        }
        computed_payload_digest = compute_content_digest(
            canonical_request_payload, CanonicalizationMode.UTF8_NFC_RFC8785_JCS
        )
        effective_digest = request.payload_digest or computed_payload_digest

        existing = self._idempotency_ledger.get(request.idempotency_key)
        if existing is not None:
            recorded_digest, recorded_result = existing
            if recorded_digest != effective_digest:
                self._emit_audit_event(
                    event_type="BUILD_IDEMPOTENCY_CONFLICT",
                    actor_id=request.actor_id,
                    subject_ref=request.idempotency_key,
                    operation_id=recorded_result.operation_id,
                    correlation_id=request.correlation_id,
                    detail={
                        "recorded_digest": recorded_digest,
                        "received_digest": effective_digest,
                    },
                )
                raise IdempotencyConflictError(
                    f"Conflito de idempotência para chave '{request.idempotency_key}': "
                    f"payload_digest divergente ({effective_digest} != {recorded_digest}).",
                    error_code="ERR_IDEMPOTENCY_CONFLICT",
                    idempotency_key=request.idempotency_key,
                    recorded_digest=recorded_digest,
                    received_digest=effective_digest,
                )
            self._emit_audit_event(
                event_type="BUILD_DEDUPLICATED",
                actor_id=request.actor_id,
                subject_ref=request.idempotency_key,
                operation_id=recorded_result.operation_id,
                correlation_id=request.correlation_id,
                detail={"payload_digest": recorded_digest},
            )
            return replace(recorded_result, deduplicated=True)

        self._op_seq += 1
        operation_id = f"usf-build-op-{self._op_seq:06d}"

        self._emit_audit_event(
            event_type="BUILD_REQUESTED",
            actor_id=request.actor_id,
            subject_ref=request.idempotency_key,
            operation_id=operation_id,
            correlation_id=request.correlation_id,
            detail={"payload_digest": effective_digest, "node_count": len(normalized)},
        )

        plan = self.resolve_build_plan(normalized)
        self._emit_audit_event(
            event_type="DEPENDENCY_RESOLVED",
            actor_id=request.actor_id,
            subject_ref=operation_id,
            operation_id=operation_id,
            correlation_id=request.correlation_id,
            detail={
                "topological_order": list(plan.topological_order),
                "soft_cycle_count": len(plan.soft_cycles),
            },
        )

        self._emit_audit_event(
            event_type="BUILD_STARTED",
            actor_id=request.actor_id,
            subject_ref=operation_id,
            operation_id=operation_id,
            correlation_id=request.correlation_id,
            detail={"node_count": plan.node_count},
        )

        manifest_map = {m.lab_id: m for m in normalized}
        status_by_lab: dict[str, BuildNodeStatus] = {}
        node_results: list[BuildNodeResult] = []

        for lab_id in plan.topological_order:
            manifest = manifest_map[lab_id]
            failed_deps = [
                dep.target_id
                for dep in manifest.dependencies
                if dep.dependency_type in {DependencyType.H, DependencyType.B}
                and dep.target_id in status_by_lab
                and status_by_lab[dep.target_id]
                in {BuildNodeStatus.FAILED, BuildNodeStatus.BLOCKED}
            ]
            if failed_deps:
                status_by_lab[lab_id] = BuildNodeStatus.BLOCKED
                node_results.append(
                    BuildNodeResult(
                        lab_id=lab_id,
                        status=BuildNodeStatus.BLOCKED,
                        error=f"Bloqueado por falha em dependências: {failed_deps}",
                    )
                )
                continue

            try:
                if node_builder is not None:
                    artifact_digest = node_builder(manifest)
                else:
                    artifact_digest = plan.manifest_digests[lab_id]
            except Exception as exc:  # noqa: BLE001 - contenção explícita de falha (`USF-I08`)
                status_by_lab[lab_id] = BuildNodeStatus.FAILED
                node_results.append(
                    BuildNodeResult(
                        lab_id=lab_id,
                        status=BuildNodeStatus.FAILED,
                        error=str(exc),
                    )
                )
                self._emit_audit_event(
                    event_type="BUILD_NODE_FAILED",
                    actor_id=request.actor_id,
                    subject_ref=lab_id,
                    operation_id=operation_id,
                    correlation_id=request.correlation_id,
                    detail={"error": str(exc)},
                )
                continue

            status_by_lab[lab_id] = BuildNodeStatus.SUCCEEDED
            node_results.append(
                BuildNodeResult(
                    lab_id=lab_id,
                    status=BuildNodeStatus.SUCCEEDED,
                    artifact_digest=artifact_digest,
                )
            )

        result = BuildExecutionResult(
            operation_id=operation_id,
            idempotency_key=request.idempotency_key,
            payload_digest=effective_digest,
            plan=plan,
            node_results=tuple(node_results),
            deduplicated=False,
        )
        self._idempotency_ledger[request.idempotency_key] = (effective_digest, result)

        self._emit_audit_event(
            event_type="BUILD_COMPLETED",
            actor_id=request.actor_id,
            subject_ref=operation_id,
            operation_id=operation_id,
            correlation_id=request.correlation_id,
            detail={
                "succeeded": sum(1 for r in node_results if r.status is BuildNodeStatus.SUCCEEDED),
                "failed": sum(1 for r in node_results if r.status is BuildNodeStatus.FAILED),
                "blocked": sum(1 for r in node_results if r.status is BuildNodeStatus.BLOCKED),
            },
        )
        return result
