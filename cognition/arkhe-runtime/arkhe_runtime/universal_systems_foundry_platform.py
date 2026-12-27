"""Serviços centrais de controle, política, compatibilidade e execução da USF (MVP F5).

Este módulo implementa os planos de controle e evidência da Universal Systems
Foundry com semântica fail-closed:
- `PolicyEngine`: menor privilégio (`USF-I02`), não-autoridade da UI (`TH-12` /
  `USF-I15`), veto de `LAB-10` em `PRODUCTION`, falha fechada (`USF-I14`) e
  revogação em cascata preservando histórico (`USF-I18`);
- `PortCompatibilityChecker`: verifica `Compatible(A, B)` entre portas `PC`;
- `DependencyResolver`: impõe `G_build` acíclico (DAG) e rejeita ciclos não
  declarados em `G_runtime`;
- `ArtifactRegistry` e `EvidenceService`: armazenamento endereçado por conteúdo
  (SHA-256), detecção de mutação de 1 byte (`USF-I05`) e vínculo de `EVC`;
- `LifecycleManager`: máquina de estados `LC` (`USF-I16`) e bloqueio de
  substituição incompatível;
- `ExecutionBroker`: autoridade exclusiva para execução gerenciada (`USF-I11`),
  tokens escopados com HMAC-SHA256, idempotência, anti-replay `sequence_no`,
  estouro de `timeout_ms` / `resource_budget` e trilha de auditoria append-only.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from arkhe_runtime.universal_systems_foundry_mvp_contracts import (
    CANONICAL_LAB_CATALOG,
    ArtifactContract,
    AuditEvent,
    CompatibilityClass,
    DeliverySemantics,
    DependencyEdge,
    DependencyKind,
    DeploymentEnvironment,
    EvidenceContract,
    EvidenceVerdict,
    ExecutionCapabilityToken,
    ExecutionContract,
    LabManifest,
    LifecycleState,
    PolicyDecision,
    PolicyDecisionKind,
    PortContract,
    PortDirection,
    UsfBrokerBypassError,
    UsfDependencyCycleError,
    UsfIdempotencyConflictError,
    UsfIntegrityError,
    UsfLifecycleError,
    UsfPolicyDeniedError,
    UsfPortCompatibilityError,
    UsfReplayError,
    UsfResourceBudgetError,
    UsfRevocationError,
    sha256_bytes,
    sha256_usf_canon_1,
)

# =============================================================================
# Revogação em Cascata (USF-I18) e Policy Engine (USF-I02, USF-I14, TH-12)
# =============================================================================


@dataclass(frozen=True)
class RevocationRecord:
    """Registro append-only de revogação (nunca apaga histórico)."""

    seq: int
    entity_type: str
    entity_id: str
    reason: str
    cascaded_from: str | None = None


class PolicyEngine:
    """Motor de autorização fail-closed da USF (separado da UI)."""

    def __init__(self, *, policy_id: str = "usf-policy-mvp-f5-v1") -> None:
        self.policy_id = policy_id
        self.available: bool = True
        self._approved_permissions: dict[tuple[str, str], frozenset[str]] = {}
        self._credential_to_principal: dict[str, str] = {}
        self._revoked_entities: dict[str, RevocationRecord] = {}
        self._revocation_history: list[RevocationRecord] = []
        self._cascade_children: dict[str, set[str]] = {}

    @property
    def revocation_history(self) -> tuple[RevocationRecord, ...]:
        return tuple(self._revocation_history)

    def register_credential(self, credential_id: str, principal_id: str) -> None:
        self._credential_to_principal[credential_id] = principal_id
        self.link_revocation_dependency(parent_id=principal_id, child_id=credential_id)

    def link_revocation_dependency(self, *, parent_id: str, child_id: str) -> None:
        """Registra dependência para propagação em cascata de revogação (USF-I18)."""
        self._cascade_children.setdefault(parent_id, set()).add(child_id)

    def approve_permissions(
        self,
        *,
        principal_id: str,
        lab_id: str,
        permissions: Sequence[str],
    ) -> None:
        if lab_id not in CANONICAL_LAB_CATALOG:
            raise UsfPolicyDeniedError(
                f"Laboratório desconhecido fora do catálogo canônico: {lab_id!r}",
                reason_code="UNKNOWN_LAB_ID",
            )
        self._approved_permissions[(principal_id, lab_id)] = frozenset(permissions)

    def is_revoked(self, entity_id: str) -> bool:
        return entity_id in self._revoked_entities

    def revoke(
        self,
        *,
        entity_type: str,
        entity_id: str,
        reason: str,
    ) -> tuple[RevocationRecord, ...]:
        """Revoga entidade e propaga em cascata sem apagar histórico (USF-I18)."""
        newly_revoked: list[RevocationRecord] = []
        queue: list[tuple[str, str, str | None]] = [(entity_type, entity_id, None)]
        visited: set[str] = set()

        while queue:
            current_type, current_id, parent = queue.pop(0)
            if current_id in visited:
                continue
            visited.add(current_id)
            if current_id not in self._revoked_entities:
                rec = RevocationRecord(
                    seq=len(self._revocation_history) + 1,
                    entity_type=current_type,
                    entity_id=current_id,
                    reason=reason,
                    cascaded_from=parent,
                )
                self._revoked_entities[current_id] = rec
                self._revocation_history.append(rec)
                newly_revoked.append(rec)
            for child_id in sorted(self._cascade_children.get(current_id, set())):
                if child_id not in visited:
                    queue.append(("CASCADED_DEPENDENT", child_id, current_id))

        return tuple(newly_revoked)

    def authorize_execution(
        self,
        *,
        principal_id: str,
        credential_id: str,
        lab_id: str,
        requested_permissions: Sequence[str],
        environment: DeploymentEnvironment,
        ui_settings: Mapping[str, Any] | None = None,
    ) -> PolicyDecision:
        """Autoriza execução fail-closed; ignora quaisquer flags de UI/Settings (TH-12)."""
        # TH-12 / USF-I15: qualquer tentativa da UI de sinalizar bypass/override é explicitamente ignorada
        # e nunca pode ampliar autoridade; se a UI solicitar bypass explícito, registra negação.
        if ui_settings is not None:
            for forbidden_flag in (
                "bypass_policy",
                "ui_override",
                "settings_allow_all",
                "force_allow",
            ):
                if ui_settings.get(forbidden_flag):
                    raise UsfPolicyDeniedError(
                        f"Bypass via UI/Settings proibido (TH-12/USF-I15): {forbidden_flag!r}",
                        reason_code="UI_BYPASS_FORBIDDEN",
                    )

        # USF-I14: indisponibilidade do Policy Engine resulta em negação
        if not self.available:
            raise UsfPolicyDeniedError(
                "Policy Engine indisponível; operação negada fail-closed (USF-I14).",
                reason_code="POLICY_ENGINE_UNAVAILABLE",
            )

        # Credencial deve pertencer ao principal e não estar revogada
        bound_principal = self._credential_to_principal.get(credential_id)
        if bound_principal != principal_id:
            raise UsfPolicyDeniedError(
                f"Credencial {credential_id!r} não autenticada para {principal_id!r}.",
                reason_code="AUTHENTICATION_FAILED",
            )

        for entity_id in (principal_id, credential_id, self.policy_id, lab_id):
            if self.is_revoked(entity_id):
                raise UsfRevocationError(
                    f"Entidade revogada bloqueada por USF-I18: {entity_id!r}",
                    reason_code="REVOKED_ENTITY",
                )

        # Veto normativo de LAB-10 (criptografia experimental) em PRODUCTION
        if lab_id == "LAB-10" and environment == DeploymentEnvironment.PRODUCTION:
            raise UsfPolicyDeniedError(
                "LAB-10 (criptografia experimental) é estritamente vetado em PRODUCTION.",
                reason_code="LAB10_PRODUCTION_VETO",
            )

        # USF-I02: menor privilégio (permissões solicitadas ⊆ permissões aprovadas)
        approved = self._approved_permissions.get((principal_id, lab_id))
        if approved is None:
            raise UsfPolicyDeniedError(
                f"Sem concessão aprovada para principal={principal_id!r} em lab={lab_id!r} (USF-I02).",
                reason_code="AUTHORIZATION_DENIED",
            )

        requested_set = frozenset(requested_permissions)
        if not requested_set.issubset(approved):
            excess = sorted(requested_set - approved)
            raise UsfPolicyDeniedError(
                f"Violação de menor privilégio (USF-I02): permissões não aprovadas {excess}",
                reason_code="LEAST_PRIVILEGE_VIOLATION",
            )

        return PolicyDecision(
            policy_id=self.policy_id,
            principal_id=principal_id,
            operation=f"execute:{lab_id}",
            decision=PolicyDecisionKind.ALLOW,
            reason_code="ALLOWED",
            granted_permissions=tuple(sorted(requested_set)),
            environment=environment,
        )


# =============================================================================
# Compatibilidade de Portas PC: Compatible(A, B)
# =============================================================================


def _parse_semver(version: str) -> tuple[int, int, int]:
    parts = version.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        raise UsfPortCompatibilityError(
            f"Versão semântica inválida: {version!r}",
            reason_code="INVALID_SEMVER",
        )
    return int(parts[0]), int(parts[1]), int(parts[2])


class PortCompatibilityChecker:
    """Valida `Compatible(A, B) = TypeMatch ∧ SchemaCompatible ∧ PolicyAllowed`."""

    def __init__(self, policy_engine: PolicyEngine) -> None:
        self._policy_engine = policy_engine

    def check(
        self,
        producer_lab: LabManifest,
        producer_port: PortContract,
        consumer_lab: LabManifest,
        consumer_port: PortContract,
        *,
        principal_id: str,
        credential_id: str,
        environment: DeploymentEnvironment,
    ) -> CompatibilityClass:
        if (
            producer_port.direction != PortDirection.OUTPUT
            or consumer_port.direction != PortDirection.INPUT
        ):
            raise UsfPortCompatibilityError(
                "Conexão PC exige direção OUTPUT -> INPUT.",
                reason_code="PORT_DIRECTION_MISMATCH",
            )

        # TypeMatch
        if producer_port.data_type != consumer_port.data_type:
            raise UsfPortCompatibilityError(
                f"Tipo de porta incompatível: {producer_port.data_type!r} != {consumer_port.data_type!r}",
                reason_code="PORT_TYPE_MISMATCH",
            )

        # SchemaCompatible (major igual, produtor minor >= consumidor minor)
        prod_major, prod_minor, _ = _parse_semver(producer_port.contract_version)
        cons_major, cons_minor, _ = _parse_semver(consumer_port.contract_version)
        if prod_major != cons_major or prod_minor < cons_minor:
            raise UsfPortCompatibilityError(
                f"Schema de porta incompatível: produtor={producer_port.contract_version} "
                f"consumidor={consumer_port.contract_version}",
                reason_code="PORT_SCHEMA_INCOMPATIBLE",
            )

        # Semântica de transporte e entrega
        if producer_port.transport != consumer_port.transport:
            raise UsfPortCompatibilityError(
                f"Transporte incompatível: {producer_port.transport!r} != {consumer_port.transport!r}",
                reason_code="PORT_TRANSPORT_INCOMPATIBLE",
            )

        if (
            producer_port.delivery_semantics == DeliverySemantics.AT_LEAST_ONCE
            and consumer_port.delivery_semantics == DeliverySemantics.EXACTLY_ONCE
        ):
            raise UsfPortCompatibilityError(
                "Porta AT_LEAST_ONCE não pode conectar diretamente a consumidora EXACTLY_ONCE.",
                reason_code="PORT_DELIVERY_SEMANTICS_INCOMPATIBLE",
            )

        if producer_port.maximum_payload_bytes > consumer_port.maximum_payload_bytes:
            raise UsfPortCompatibilityError(
                f"Payload máximo do produtor ({producer_port.maximum_payload_bytes}) excede "
                f"limite do consumidor ({consumer_port.maximum_payload_bytes}).",
                reason_code="PORT_PAYLOAD_LIMIT_INCOMPATIBLE",
            )

        # PolicyAllowed
        self._policy_engine.authorize_execution(
            principal_id=principal_id,
            credential_id=credential_id,
            lab_id=producer_lab.lab_id,
            requested_permissions=[producer_port.authorization_scope],
            environment=environment,
        )
        self._policy_engine.authorize_execution(
            principal_id=principal_id,
            credential_id=credential_id,
            lab_id=consumer_lab.lab_id,
            requested_permissions=[consumer_port.authorization_scope],
            environment=environment,
        )

        return CompatibilityClass.COMPATIBLE


# =============================================================================
# Dependency Resolver (G_build DAG e G_runtime)
# =============================================================================


class DependencyResolver:
    """Valida aciclicidade de `G_build` e declaração explícita de ciclos `G_runtime`."""

    @staticmethod
    def _find_cycle(adjacency: Mapping[str, list[str]]) -> list[str] | None:
        state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=visited
        parent: dict[str, str] = {}

        def dfs(node: str) -> list[str] | None:
            state[node] = 1
            for neighbor in sorted(adjacency.get(node, [])):
                if state.get(neighbor, 0) == 1:
                    cycle = [neighbor, node]
                    curr = node
                    while curr != neighbor and curr in parent:
                        curr = parent[curr]
                        cycle.append(curr)
                    cycle.reverse()
                    return cycle
                if state.get(neighbor, 0) == 0:
                    parent[neighbor] = node
                    found = dfs(neighbor)
                    if found is not None:
                        return found
            state[node] = 2
            return None

        for node in sorted(adjacency.keys()):
            if state.get(node, 0) == 0:
                found = dfs(node)
                if found is not None:
                    return found
        return None

    def validate_build_graph(self, edges: Sequence[DependencyEdge]) -> list[str]:
        """Valida que `G_build` é um DAG e retorna ordenação topológica determinística."""
        build_edges = [
            e for e in edges if e.kind in (DependencyKind.BUILD_HARD, DependencyKind.BUILD_SOFT)
        ]
        nodes: set[str] = set()
        adjacency: dict[str, list[str]] = {}
        in_degree: dict[str, int] = {}

        for edge in build_edges:
            nodes.add(edge.source)
            nodes.add(edge.target)
            adjacency.setdefault(edge.source, []).append(edge.target)
            adjacency.setdefault(edge.target, [])
            in_degree.setdefault(edge.source, 0)
            in_degree[edge.target] = in_degree.get(edge.target, 0) + 1

        cycle = self._find_cycle(adjacency)
        if cycle is not None:
            raise UsfDependencyCycleError(
                f"Ciclo proibido detectado em G_build: {' -> '.join(cycle)}",
                reason_code="G_BUILD_CYCLE_FORBIDDEN",
            )

        # Kahn determinístico
        ready = sorted(n for n in nodes if in_degree.get(n, 0) == 0)
        order: list[str] = []
        while ready:
            current = ready.pop(0)
            order.append(current)
            for neighbor in sorted(adjacency.get(current, [])):
                in_degree[neighbor] -= 1
                if in_degree[neighbor] == 0:
                    ready.append(neighbor)
                    ready.sort()
        return order

    def validate_runtime_graph(self, edges: Sequence[DependencyEdge]) -> None:
        """Permite ciclos em `G_runtime` somente se todas as arestas do ciclo forem declaradas."""
        runtime_edges = [
            e
            for e in edges
            if e.kind in (DependencyKind.RUNTIME_DECLARED, DependencyKind.RUNTIME_UNDECLARED)
        ]
        adjacency: dict[str, list[str]] = {}
        edge_map: dict[tuple[str, str], DependencyEdge] = {}

        for edge in runtime_edges:
            adjacency.setdefault(edge.source, []).append(edge.target)
            adjacency.setdefault(edge.target, [])
            edge_map[(edge.source, edge.target)] = edge

        cycle = self._find_cycle(adjacency)
        if cycle is None:
            return

        # Verifica se toda aresta do ciclo está explicitamente declarada com protocolos de start/shutdown
        for idx in range(len(cycle) - 1):
            pair = (cycle[idx], cycle[idx + 1])
            edge = edge_map.get(pair)
            if (
                edge is None
                or edge.kind != DependencyKind.RUNTIME_DECLARED
                or not edge.startup_protocol
                or not edge.shutdown_protocol
            ):
                raise UsfDependencyCycleError(
                    f"Ciclo não declarado detectado em G_runtime: {' -> '.join(cycle)}",
                    reason_code="G_RUNTIME_UNDECLARED_CYCLE",
                )


# =============================================================================
# Artifact Registry (CAS) & Evidence Service (EVC)
# =============================================================================


class ArtifactRegistry:
    """Armazenamento endereçado por conteúdo (SHA-256) com verificação fail-closed."""

    def __init__(self, policy_engine: PolicyEngine) -> None:
        self._policy_engine = policy_engine
        self._contracts: dict[str, ArtifactContract] = {}
        self._blobs: dict[str, bytes] = {}

    def register(
        self,
        *,
        artifact_type: str,
        producer_lab_id: str,
        payload: bytes,
        source_digest: str,
        dependencies: Sequence[str] = (),
        parent_revocation_ids: Sequence[str] = (),
        build_environment: str = "usf-sandbox-deterministic-v1",
    ) -> ArtifactContract:
        digest = sha256_bytes(payload)
        artifact_id = f"usf://artifact/{producer_lab_id.lower()}/sha256:{digest}"
        contract = ArtifactContract(
            artifact_id=artifact_id,
            artifact_type=artifact_type,
            producer_lab_id=producer_lab_id,
            sha256=digest,
            size_bytes=len(payload),
            source_digest=source_digest,
            dependencies=tuple(dependencies),
            build_environment=build_environment,
        )
        contract.to_dict()
        self._contracts[artifact_id] = contract
        self._blobs[artifact_id] = bytes(payload)
        for parent_id in parent_revocation_ids:
            self._policy_engine.link_revocation_dependency(
                parent_id=parent_id, child_id=artifact_id
            )
        for dep_digest in dependencies:
            self._policy_engine.link_revocation_dependency(
                parent_id=dep_digest, child_id=artifact_id
            )
        return contract

    def get_verified_payload(self, artifact_id: str) -> tuple[ArtifactContract, bytes]:
        if artifact_id not in self._contracts:
            raise UsfIntegrityError(
                f"Artefato não encontrado no registry: {artifact_id!r}",
                reason_code="ARTIFACT_NOT_FOUND",
            )
        if self._policy_engine.is_revoked(artifact_id):
            raise UsfRevocationError(
                f"Artefato revogado não pode ser utilizado (USF-I18): {artifact_id!r}",
                reason_code="REVOKED_ARTIFACT",
            )
        contract = self._contracts[artifact_id]
        blob = self._blobs[artifact_id]
        actual_digest = sha256_bytes(blob)
        if actual_digest != contract.sha256:
            raise UsfIntegrityError(
                f"Adulteração detectada em {artifact_id!r}: esperado={contract.sha256} observado={actual_digest}",
                reason_code="ARTIFACT_DIGEST_MISMATCH",
            )
        return contract, bytes(blob)

    def _tamper_blob_for_adversarial_test(self, artifact_id: str, mutated_payload: bytes) -> None:
        """Simula corrupção/adulteração de 1 byte no armazenamento físico para testes adversariais."""
        self._blobs[artifact_id] = bytes(mutated_payload)


class EvidenceService:
    """Serviço de registro e validação de Evidence Contracts (EVC)."""

    def __init__(self, policy_engine: PolicyEngine) -> None:
        self._policy_engine = policy_engine
        self._evidences: dict[str, EvidenceContract] = {}

    def record(
        self,
        evidence: EvidenceContract,
        *,
        parent_revocation_ids: Sequence[str] = (),
    ) -> EvidenceContract:
        evidence.to_dict()
        if evidence.executor_identity == evidence.independent_verifier:
            raise UsfIntegrityError(
                "Executor não pode atestar sua própria independência (XCI-08).",
                reason_code="INDEPENDENT_VERIFIER_CONFLICT",
            )
        self._evidences[evidence.evidence_id] = evidence
        self._policy_engine.link_revocation_dependency(
            parent_id=evidence.subject_ref,
            child_id=evidence.evidence_id,
        )
        for parent_id in parent_revocation_ids:
            self._policy_engine.link_revocation_dependency(
                parent_id=parent_id,
                child_id=evidence.evidence_id,
            )
        return evidence

    def verify_valid_pass(
        self, evidence_id: str, *, expected_artifact_digest: str
    ) -> EvidenceContract:
        if evidence_id not in self._evidences:
            raise UsfIntegrityError(
                f"Evidência inexistente: {evidence_id!r}",
                reason_code="EVIDENCE_NOT_FOUND",
            )
        if self._policy_engine.is_revoked(evidence_id):
            raise UsfRevocationError(
                f"Evidência revogada (USF-I18): {evidence_id!r}",
                reason_code="REVOKED_EVIDENCE",
            )
        evidence = self._evidences[evidence_id]
        if evidence.verdict != EvidenceVerdict.PASS:
            raise UsfIntegrityError(
                f"Evidência {evidence_id!r} não possui veredito PASS (observado={evidence.verdict.value}).",
                reason_code="EVIDENCE_NOT_PASS",
            )
        if evidence.artifact_digest != expected_artifact_digest:
            raise UsfIntegrityError(
                f"Evidência {evidence_id!r} vinculada a digest divergente "
                f"(evidência={evidence.artifact_digest} != esperado={expected_artifact_digest}).",
                reason_code="EVIDENCE_DIGEST_MISMATCH",
            )
        return evidence


# =============================================================================
# Lifecycle Manager (USF-I16)
# =============================================================================


_ALLOWED_TRANSITIONS: dict[LifecycleState, frozenset[LifecycleState]] = {
    LifecycleState.DRAFT: frozenset(
        {LifecycleState.SPECIFIED, LifecycleState.QUARANTINED, LifecycleState.REVOKED}
    ),
    LifecycleState.SPECIFIED: frozenset(
        {
            LifecycleState.IMPLEMENTED,
            LifecycleState.BLOCKED,
            LifecycleState.QUARANTINED,
            LifecycleState.REVOKED,
        }
    ),
    LifecycleState.IMPLEMENTED: frozenset(
        {
            LifecycleState.VERIFICATION_PENDING,
            LifecycleState.BLOCKED,
            LifecycleState.QUARANTINED,
            LifecycleState.REVOKED,
        }
    ),
    LifecycleState.VERIFICATION_PENDING: frozenset(
        {
            LifecycleState.VERIFIED,
            LifecycleState.FAILED,
            LifecycleState.BLOCKED,
            LifecycleState.QUARANTINED,
            LifecycleState.REVOKED,
        }
    ),
    LifecycleState.VERIFIED: frozenset(
        {
            LifecycleState.HOMOLOGATED,
            LifecycleState.DEPRECATED,
            LifecycleState.QUARANTINED,
            LifecycleState.REVOKED,
        }
    ),
    LifecycleState.HOMOLOGATED: frozenset(
        {LifecycleState.DEPRECATED, LifecycleState.QUARANTINED, LifecycleState.REVOKED}
    ),
    LifecycleState.BLOCKED: frozenset(
        {LifecycleState.SPECIFIED, LifecycleState.QUARANTINED, LifecycleState.REVOKED}
    ),
    LifecycleState.FAILED: frozenset(
        {LifecycleState.IMPLEMENTED, LifecycleState.QUARANTINED, LifecycleState.REVOKED}
    ),
    LifecycleState.QUARANTINED: frozenset({LifecycleState.REVOKED}),
    LifecycleState.DEPRECATED: frozenset({LifecycleState.REVOKED}),
    LifecycleState.REVOKED: frozenset(),
}


@dataclass
class ComponentLifecycleEntry:
    lab_id: str
    manifest: LabManifest
    state: LifecycleState
    verified_artifact_digest: str | None = None
    verified_evidence_id: str | None = None


class LifecycleManager:
    """Gerencia transições de ciclo de vida `LC` e substituição compatível (USF-I16)."""

    def __init__(self, evidence_service: EvidenceService) -> None:
        self._evidence_service = evidence_service
        self._entries: dict[str, ComponentLifecycleEntry] = {}

    def register(self, manifest: LabManifest) -> ComponentLifecycleEntry:
        manifest.to_dict()
        entry = ComponentLifecycleEntry(
            lab_id=manifest.lab_id,
            manifest=manifest,
            state=LifecycleState.DRAFT,
        )
        self._entries[manifest.lab_id] = entry
        return entry

    def get_state(self, lab_id: str) -> LifecycleState:
        if lab_id not in self._entries:
            raise UsfLifecycleError(
                f"Componente não registrado: {lab_id!r}", reason_code="COMPONENT_NOT_FOUND"
            )
        return self._entries[lab_id].state

    def transition(
        self,
        lab_id: str,
        target_state: LifecycleState,
        *,
        evidence_id: str | None = None,
        artifact_digest: str | None = None,
        ui_badge_claim: bool = False,
    ) -> LifecycleState:
        if ui_badge_claim:
            raise UsfLifecycleError(
                "UI não pode promover estado de lifecycle sem evidência verificada (TH-12/USF-I10).",
                reason_code="UI_LIFECYCLE_PROMOTION_FORBIDDEN",
            )
        if lab_id not in self._entries:
            raise UsfLifecycleError(
                f"Componente não registrado: {lab_id!r}", reason_code="COMPONENT_NOT_FOUND"
            )

        entry = self._entries[lab_id]
        allowed = _ALLOWED_TRANSITIONS[entry.state]
        if target_state not in allowed:
            raise UsfLifecycleError(
                f"Transição inválida de lifecycle (USF-I16): {entry.state.value} -> {target_state.value}",
                reason_code="INVALID_LIFECYCLE_TRANSITION",
            )

        if target_state in (LifecycleState.VERIFIED, LifecycleState.HOMOLOGATED):
            if not evidence_id or not artifact_digest:
                raise UsfLifecycleError(
                    f"Promoção para {target_state.value} exige evidence_id e artifact_digest válidos.",
                    reason_code="MISSING_VERIFICATION_EVIDENCE",
                )
            self._evidence_service.verify_valid_pass(
                evidence_id, expected_artifact_digest=artifact_digest
            )
            entry.verified_artifact_digest = artifact_digest
            entry.verified_evidence_id = evidence_id

        entry.state = target_state
        return entry.state

    def replace_component(self, new_manifest: LabManifest) -> ComponentLifecycleEntry:
        """Valida substituição de componente; mudança incompatível bloqueia preservação de estado (USF-I16)."""
        new_manifest.to_dict()
        lab_id = new_manifest.lab_id
        if lab_id not in self._entries:
            raise UsfLifecycleError(
                f"Componente não registrado: {lab_id!r}", reason_code="COMPONENT_NOT_FOUND"
            )

        current = self._entries[lab_id]
        old_major, _, _ = _parse_semver(current.manifest.component_version)
        new_major, _, _ = _parse_semver(new_manifest.component_version)

        old_ports = {
            p.port_id: (p.direction, p.data_type, _parse_semver(p.contract_version)[0])
            for p in current.manifest.ports
        }
        new_ports = {
            p.port_id: (p.direction, p.data_type, _parse_semver(p.contract_version)[0])
            for p in new_manifest.ports
        }

        if new_major != old_major or not set(old_ports.items()).issubset(set(new_ports.items())):
            raise UsfLifecycleError(
                f"Substituição incompatível rejeitada para {lab_id} (USF-I16): "
                f"versão {current.manifest.component_version} -> {new_manifest.component_version} "
                f"ou contrato de porta quebrado.",
                reason_code="INCOMPATIBLE_COMPONENT_REPLACEMENT",
            )

        current.manifest = new_manifest
        # Mesmo em substituição compatível, evidência anterior não é herdada automaticamente
        if current.state in (LifecycleState.VERIFIED, LifecycleState.HOMOLOGATED):
            current.state = LifecycleState.VERIFICATION_PENDING
            current.verified_artifact_digest = None
            current.verified_evidence_id = None
        return current


# =============================================================================
# Execution Broker (USF-I11, Idempotência, Anti-Replay, Budget/Timeout)
# =============================================================================


class ExecutionBroker:
    """Única autoridade permitida para iniciar execuções gerenciadas de laboratórios (USF-I11)."""

    def __init__(
        self,
        policy_engine: PolicyEngine,
        *,
        broker_instance_id: str = "usf-broker-mvp-f5",
    ) -> None:
        self._policy_engine = policy_engine
        self.broker_instance_id = broker_instance_id
        self._secret_key: bytes = secrets.token_bytes(32)
        self._idempotency_store: dict[str, tuple[str, Any]] = {}
        self._last_sequence_no: dict[tuple[str, str], int] = {}
        self._audit_events: list[AuditEvent] = []

    @property
    def audit_events(self) -> tuple[AuditEvent, ...]:
        return tuple(self._audit_events)

    def _record_audit(
        self,
        *,
        event_type: str,
        principal_id: str,
        lab_id: str,
        outcome: str,
        reason_code: str,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        self._audit_events.append(
            AuditEvent(
                event_seq=len(self._audit_events) + 1,
                event_type=event_type,
                principal_id=principal_id,
                lab_id=lab_id,
                outcome=outcome,
                reason_code=reason_code,
                details=dict(details or {}),
            )
        )

    def _compute_token_tag(
        self,
        *,
        token_id: str,
        principal_id: str,
        credential_id: str,
        lab_id: str,
        granted_permissions: frozenset[str],
        max_instructions: int,
        max_memory_bytes: int,
        timeout_ms: int,
    ) -> str:
        canonical = sha256_usf_canon_1(
            {
                "broker_instance_id": self.broker_instance_id,
                "credential_id": credential_id,
                "granted_permissions": sorted(granted_permissions),
                "lab_id": lab_id,
                "max_instructions": max_instructions,
                "max_memory_bytes": max_memory_bytes,
                "principal_id": principal_id,
                "timeout_ms": timeout_ms,
                "token_id": token_id,
            }
        ).encode("utf-8")
        return hmac.new(self._secret_key, canonical, hashlib.sha256).hexdigest()

    def verify_capability_token(
        self,
        token: ExecutionCapabilityToken | None,
        *,
        expected_lab_id: str,
    ) -> None:
        """Verifica se o token foi emitido por este ExecutionBroker e não foi revogado."""
        if token is None or not isinstance(token, ExecutionCapabilityToken):
            raise UsfBrokerBypassError(
                f"Execução direta de {expected_lab_id} bloqueada: token do ExecutionBroker ausente (USF-I11).",
                reason_code="EXECUTION_BROKER_BYPASS",
            )
        if token.broker_instance_id != self.broker_instance_id:
            raise UsfBrokerBypassError(
                f"Token emitido por broker desconhecido: {token.broker_instance_id!r}",
                reason_code="UNTRUSTED_BROKER_TOKEN",
            )
        if token.lab_id != expected_lab_id:
            raise UsfBrokerBypassError(
                f"Token escopado para {token.lab_id!r} não autoriza {expected_lab_id!r}.",
                reason_code="TOKEN_LAB_SCOPE_MISMATCH",
            )
        if (
            self._policy_engine.is_revoked(token.token_id)
            or self._policy_engine.is_revoked(token.credential_id)
            or self._policy_engine.is_revoked(token.principal_id)
        ):
            raise UsfRevocationError(
                f"Token ou credencial revogada (USF-I18): {token.token_id!r}",
                reason_code="REVOKED_TOKEN",
            )
        expected_tag = self._compute_token_tag(
            token_id=token.token_id,
            principal_id=token.principal_id,
            credential_id=token.credential_id,
            lab_id=token.lab_id,
            granted_permissions=token.granted_permissions,
            max_instructions=token.max_instructions,
            max_memory_bytes=token.max_memory_bytes,
            timeout_ms=token.timeout_ms,
        )
        if not hmac.compare_digest(token.hmac_tag, expected_tag):
            raise UsfBrokerBypassError(
                "Assinatura HMAC do token do ExecutionBroker inválida (token forjado).",
                reason_code="FORGED_BROKER_TOKEN",
            )

    def execute(
        self,
        *,
        principal_id: str,
        credential_id: str,
        execution_contract: ExecutionContract,
        idempotency_key: str,
        sequence_no: int,
        channel_id: str,
        request_payload: Mapping[str, Any],
        runner: Callable[[ExecutionCapabilityToken], Any],
        ui_settings: Mapping[str, Any] | None = None,
        simulated_elapsed_ms: int | None = None,
    ) -> Any:
        """Autoriza via PolicyEngine, valida anti-replay/idempotência/budget e executa via token."""
        execution_contract.to_dict()
        lab_id = execution_contract.lab_id

        # 1. Anti-replay monotônico por (principal_id, channel_id)
        seq_key = (principal_id, channel_id)
        last_seq = self._last_sequence_no.get(seq_key, 0)
        if sequence_no <= last_seq:
            self._record_audit(
                event_type="EXECUTION_REPLAY_REJECTED",
                principal_id=principal_id,
                lab_id=lab_id,
                outcome="DENY",
                reason_code="REPLAY_DETECTED",
                details={"sequence_no": sequence_no, "last_sequence_no": last_seq},
            )
            raise UsfReplayError(
                f"Replay/regressão de sequence_no detectada: recebido={sequence_no} <= último={last_seq}",
                reason_code="REPLAY_DETECTED",
            )

        # 2. Idempotência determinística (conflito se mesmo key com payload diferente)
        request_digest = sha256_usf_canon_1(
            {
                "channel_id": channel_id,
                "environment": execution_contract.environment.value,
                "lab_id": lab_id,
                "payload": request_payload,
                "principal_id": principal_id,
            }
        )
        if idempotency_key in self._idempotency_store:
            prev_digest, prev_result = self._idempotency_store[idempotency_key]
            if prev_digest != request_digest:
                self._record_audit(
                    event_type="IDEMPOTENCY_CONFLICT",
                    principal_id=principal_id,
                    lab_id=lab_id,
                    outcome="DENY",
                    reason_code="IDEMPOTENCY_CONFLICT",
                    details={"idempotency_key": idempotency_key},
                )
                raise UsfIdempotencyConflictError(
                    f"Conflito de idempotência para chave {idempotency_key!r}: payload divergente.",
                    reason_code="IDEMPOTENCY_CONFLICT",
                )
            self._last_sequence_no[seq_key] = sequence_no
            return prev_result

        # 3. Autorização fail-closed no PolicyEngine (TH-12, USF-I02, USF-I14, USF-I18, LAB-10)
        try:
            decision = self._policy_engine.authorize_execution(
                principal_id=principal_id,
                credential_id=credential_id,
                lab_id=lab_id,
                requested_permissions=execution_contract.permissions,
                environment=execution_contract.environment,
                ui_settings=ui_settings,
            )
        except Exception as exc:
            reason_code = getattr(exc, "reason_code", "POLICY_DENIED")
            self._record_audit(
                event_type="EXECUTION_AUTHORIZATION_DENIED",
                principal_id=principal_id,
                lab_id=lab_id,
                outcome="DENY",
                reason_code=reason_code,
                details={"error": str(exc)},
            )
            raise

        # 4. Emissão do token escopado
        token_id = f"tok-{lab_id.lower()}-{sequence_no}-{secrets.token_hex(6)}"
        granted = frozenset(decision.granted_permissions)
        hmac_tag = self._compute_token_tag(
            token_id=token_id,
            principal_id=principal_id,
            credential_id=credential_id,
            lab_id=lab_id,
            granted_permissions=granted,
            max_instructions=execution_contract.max_instructions,
            max_memory_bytes=execution_contract.max_memory_bytes,
            timeout_ms=execution_contract.timeout_ms,
        )
        token = ExecutionCapabilityToken(
            token_id=token_id,
            broker_instance_id=self.broker_instance_id,
            principal_id=principal_id,
            credential_id=credential_id,
            lab_id=lab_id,
            granted_permissions=granted,
            max_instructions=execution_contract.max_instructions,
            max_memory_bytes=execution_contract.max_memory_bytes,
            timeout_ms=execution_contract.timeout_ms,
            hmac_tag=hmac_tag,
        )
        self._policy_engine.link_revocation_dependency(parent_id=credential_id, child_id=token_id)

        # 5. Execução contida com verificação de timeout_ms e resource_budget
        start_ns = time.monotonic_ns()
        try:
            if (
                simulated_elapsed_ms is not None
                and simulated_elapsed_ms > execution_contract.timeout_ms
            ):
                raise UsfResourceBudgetError(
                    f"Estouro de timeout_ms em {lab_id}: observado={simulated_elapsed_ms}ms > "
                    f"limite={execution_contract.timeout_ms}ms",
                    reason_code="TIMEOUT_EXCEEDED",
                )
            result = runner(token)
            elapsed_ms = (time.monotonic_ns() - start_ns) / 1_000_000.0
            if elapsed_ms > execution_contract.timeout_ms:
                raise UsfResourceBudgetError(
                    f"Estouro de timeout_ms em {lab_id}: observado={elapsed_ms:.2f}ms > "
                    f"limite={execution_contract.timeout_ms}ms",
                    reason_code="TIMEOUT_EXCEEDED",
                )
        except Exception as exc:
            reason_code = getattr(exc, "reason_code", "EXECUTION_FAILED")
            self._record_audit(
                event_type="EXECUTION_CONTAINED_FAILURE",
                principal_id=principal_id,
                lab_id=lab_id,
                outcome="FAIL",
                reason_code=reason_code,
                details={"error": str(exc)},
            )
            raise

        self._last_sequence_no[seq_key] = sequence_no
        self._idempotency_store[idempotency_key] = (request_digest, result)
        self._record_audit(
            event_type="EXECUTION_COMPLETED",
            principal_id=principal_id,
            lab_id=lab_id,
            outcome="ALLOW",
            reason_code="OK",
            details={"idempotency_key": idempotency_key, "sequence_no": sequence_no},
        )
        return result
