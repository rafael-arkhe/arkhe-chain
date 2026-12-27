"""Contratos e implementação do Execution Broker + Policy Engine da USF (`T`).

Cobertura normativa (`USF-I03`, `USF-I04`, `USF-I10`, `USF-I15`, `USF-I18`, `TH-12`):
- Autoridade exclusiva de emissão e selagem (`HMAC-SHA256`) de Execution Contracts (`EC`);
- Avaliação fail-closed de `UCC.requested_permissions -> PolicyDecision`;
- Barreira obrigatória `UI Settings Intent -> PolicyEngine` (`TH-12`, `USF-I15`);
- Veto absoluto e não sobrescrevível de `LAB-10` em `PRODUCTION` (direto e transitivo);
- Bloqueio em cascata para dependências `QUARANTINED`/`REVOKED` (`USF-I18`) sem apagar histórico.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.universal_systems_foundry_store import (
    ArtifactIntegrityError,
    CanonicalizationMode,
    ImmutableArtifactStore,
    LifecycleState,
    UsfStoreError,
    compute_content_digest,
)

# =============================================================================
# Constantes Canônicas (`T` / `Execution Broker` / `Policy Engine`)
# =============================================================================

LAB_10_COMPONENT_ID: str = "LAB-10"
EC_SEAL_DOMAIN: str = "usf/execution-contract/v1"
BLOCKING_DEPENDENCY_STATES: frozenset[LifecycleState] = frozenset(
    {LifecycleState.QUARANTINED, LifecycleState.REVOKED}
)


# =============================================================================
# Enums Fechados (`T`)
# =============================================================================


class ExecutionEnvironment(str, Enum):
    """Ambiente alvo de execução para aplicação de políticas e vetos."""

    DEVELOPMENT = "DEVELOPMENT"
    EXPERIMENTAL = "EXPERIMENTAL"
    STAGING = "STAGING"
    PRODUCTION = "PRODUCTION"


class ExecutionMode(str, Enum):
    """Modo de execução Host-Target conforme especificação USF §3.11."""

    NATIVE = "NATIVE"
    CROSS_BUILD = "CROSS_BUILD"
    EMULATED = "EMULATED"
    VIRTUALIZED = "VIRTUALIZED"
    CONTAINERIZED = "CONTAINERIZED"
    PHYSICAL_TARGET = "PHYSICAL_TARGET"


class PolicyOutcome(str, Enum):
    """Veredito fechado emitido pelo Policy Engine."""

    ALLOW = "ALLOW"
    DENY = "DENY"


class ExecutionState(str, Enum):
    """Estados operacionais de uma execução gerenciada pelo Execution Broker."""

    CREATED = "CREATED"
    AUTHORIZED = "AUTHORIZED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    DENIED = "DENIED"
    TIMED_OUT = "TIMED_OUT"
    QUARANTINED = "QUARANTINED"


# =============================================================================
# Exceções Tipadas Fail-Closed
# =============================================================================


class UsfBrokerError(ValueError):
    """Erro determinístico fail-closed do Execution Broker / Policy Engine."""

    def __init__(self, message: str, *, error_code: str = "ERR_USF_BROKER") -> None:
        super().__init__(message)
        self.error_code = error_code


class BrokerAuthorityError(UsfBrokerError):
    """Erro lançado ao tentar executar ou validar um `EC` não emitido pelo Broker."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "ERR_UNTRUSTED_EXECUTION_CONTRACT",
    ) -> None:
        super().__init__(message, error_code=error_code)


class PolicyDeniedError(UsfBrokerError):
    """Erro lançado quando o Policy Engine nega a operação solicitada."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "POLICY_DENIED",
        decision: PolicyDecision | None = None,
    ) -> None:
        super().__init__(message, error_code=error_code)
        self.decision = decision


class IdentityCollisionError(UsfBrokerError):
    """Erro lançado ao tentar reutilizar `component_id` ou `execution_id` (`USF-I03`)."""

    def __init__(self, message: str, *, error_code: str = "ERR_IDENTITY_COLLISION") -> None:
        super().__init__(message, error_code=error_code)


class ProvenanceViolationError(UsfBrokerError):
    """Erro lançado quando o artefato carece de proveniência ou integridade válida (`USF-I04`)."""

    def __init__(self, message: str, *, error_code: str = "ERR_PROVENANCE_VIOLATION") -> None:
        super().__init__(message, error_code=error_code)


# =============================================================================
# Contratos Imutáveis (`EC`, `PolicyDecision`, `UiSettingsIntent`, Recibos)
# =============================================================================


@dataclass(frozen=True)
class ResourceLimits:
    """Limites obrigatórios de execução (`USF §3.3` e `§3.9`)."""

    cpu_ms: int
    memory_mb: int
    max_processes: int
    max_threads: int
    storage_mb: int
    timeout_ms: int
    io_mbps: int
    max_output_bytes: int
    network_policy: str
    filesystem_policy: str
    allowed_devices: tuple[str, ...]
    termination_policy: str
    persistence_policy: str
    observability_policy: str


@dataclass(frozen=True)
class UccExecutionRequest:
    """Solicitação baseada em UCC (`requested_permissions` nunca concede autorização)."""

    component_id: str
    artifact_id: str
    principal_id: str
    environment: ExecutionEnvironment
    execution_mode: ExecutionMode
    host_environment_id: str
    target_environment_id: str
    requested_runtime: str
    target_arch: str
    requested_permissions: tuple[str, ...]
    resource_limits: ResourceLimits
    inputs: tuple[str, ...] = ()
    expected_outputs: tuple[str, ...] = ()
    declared_lifecycle_state: LifecycleState = LifecycleState.IMPLEMENTED
    dependencies: tuple[str, ...] = ()


@dataclass(frozen=True)
class PolicyRule:
    """Regra de permissão aprovada por principal e ambiente no Policy Engine."""

    policy_id: str
    principal_id: str
    allowed_permissions: frozenset[str]
    allowed_environments: frozenset[ExecutionEnvironment]
    allowed_ui_actions: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class PolicyDecision:
    """Decisão auditável emitida pelo Policy Engine para uma solicitação."""

    decision_id: str
    policy_id: str | None
    principal_id: str
    action: str
    resource: str
    outcome: PolicyOutcome
    reason_code: str
    reason: str
    granted_permissions: tuple[str, ...] = ()
    blocked_dependencies: tuple[str, ...] = ()
    timestamp: str = ""


@dataclass(frozen=True)
class UiSettingsIntent:
    """Intenção originada na UI (`P7`) que deve obrigatoriamente atravessar o Policy Engine (`TH-12`)."""

    intent_id: str
    actor_id: str
    target_component_id: str
    action: str
    requested_changes: Mapping[str, Any] = field(default_factory=dict)
    ui_claimed_override: bool = False
    timestamp: str = ""


@dataclass(frozen=True)
class UiSettingsDecision:
    """Veredito do servidor sobre uma intenção de configuração vinda da UI (`USF-I15`)."""

    intent_id: str
    policy_decision: PolicyDecision
    applied: bool


@dataclass(frozen=True)
class ExecutionContract:
    """Execution Contract (`EC`) selado exclusivamente pelo Execution Broker."""

    execution_id: str
    component_id: str
    artifact_id: str
    artifact_digest: str
    origin_ref: str
    principal_id: str
    environment: ExecutionEnvironment
    execution_mode: ExecutionMode
    host_environment_id: str
    target_environment_id: str
    requested_runtime: str
    target_arch: str
    inputs: tuple[str, ...]
    expected_outputs: tuple[str, ...]
    granted_permissions: tuple[str, ...]
    resource_limits: ResourceLimits
    policy_decision_id: str
    issued_at: str
    expires_at: str
    broker_seal: str


@dataclass(frozen=True)
class ExecutionReceipt:
    """Recibo de execução gerenciada pelo Execution Broker."""

    execution_id: str
    component_id: str
    artifact_id: str
    artifact_digest: str
    state: ExecutionState
    output: Any = None
    error: str | None = None
    timestamp: str = ""


@dataclass(frozen=True)
class BrokerAuditEvent:
    """Evento de auditoria imutável emitido pelo Broker e Policy Engine (`USF-I13`)."""

    event_id: str
    event_type: str
    actor_id: str
    subject_ref: str
    detail: str
    timestamp: str
    payload_digest: str
    previous_event_digest: str | None = None


# =============================================================================
# Protocolos Públicos (`PolicyEngine` e `ExecutionBroker`)
# =============================================================================


@runtime_checkable
class PolicyEngineProtocol(Protocol):
    """Interface contratual do Policy Engine fail-closed da USF."""

    def evaluate_execution_request(
        self,
        request: UccExecutionRequest,
        *,
        dependency_graph: Mapping[str, tuple[str, ...]] | None = None,
    ) -> PolicyDecision: ...

    def evaluate_ui_settings_intent(self, intent: UiSettingsIntent) -> PolicyDecision: ...


@runtime_checkable
class ExecutionBrokerProtocol(Protocol):
    """Interface contratual do Execution Broker como autoridade exclusiva de `EC`."""

    def issue_execution_contract(
        self,
        request: UccExecutionRequest,
        *,
        dependency_graph: Mapping[str, tuple[str, ...]] | None = None,
    ) -> ExecutionContract: ...

    def verify_execution_contract(self, contract: ExecutionContract) -> bool: ...

    def execute_contract(
        self,
        contract: ExecutionContract,
        *,
        runner: Callable[[ExecutionContract], Any],
    ) -> ExecutionReceipt: ...

    def submit_ui_settings_intent(self, intent: UiSettingsIntent) -> UiSettingsDecision: ...


# =============================================================================
# Auxiliares Internos
# =============================================================================

_FORBIDDEN_UI_ACTIONS: frozenset[str] = frozenset(
    {
        "bypass_policy",
        "force_promote",
        "grant_lab10_production",
        "promote_lifecycle",
        "set_homologated",
        "set_verified",
    }
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _format_rfc3339(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_resource_limits(limits: ResourceLimits) -> None:
    numeric_checks = (
        ("cpu_ms", limits.cpu_ms),
        ("memory_mb", limits.memory_mb),
        ("max_processes", limits.max_processes),
        ("max_threads", limits.max_threads),
        ("storage_mb", limits.storage_mb),
        ("timeout_ms", limits.timeout_ms),
        ("io_mbps", limits.io_mbps),
        ("max_output_bytes", limits.max_output_bytes),
    )
    for field_name, value in numeric_checks:
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise UsfBrokerError(
                f"Limite obrigatório '{field_name}' inválido ({value!r}).",
                error_code="ERR_INVALID_RESOURCE_LIMITS",
            )
    string_checks = (
        ("network_policy", limits.network_policy),
        ("filesystem_policy", limits.filesystem_policy),
        ("termination_policy", limits.termination_policy),
        ("persistence_policy", limits.persistence_policy),
        ("observability_policy", limits.observability_policy),
    )
    for field_name, value in string_checks:
        if not isinstance(value, str) or not value.strip():
            raise UsfBrokerError(
                f"Política obrigatória '{field_name}' ausente em ResourceLimits.",
                error_code="ERR_INVALID_RESOURCE_LIMITS",
            )


def _collect_dependency_closure(
    root_component: str,
    direct_deps: tuple[str, ...],
    dependency_graph: Mapping[str, tuple[str, ...]] | None,
    registered_graph: Mapping[str, tuple[str, ...]],
) -> tuple[str, ...]:
    """Percorre dependências diretas e transitivas em BFS determinística."""
    visited: set[str] = set()
    ordered: list[str] = []
    queue: deque[str] = deque()

    def enqueue_neighbors(node: str) -> None:
        neighbors: set[str] = set()
        if node == root_component:
            neighbors.update(direct_deps)
        if dependency_graph and node in dependency_graph:
            neighbors.update(dependency_graph[node])
        if node in registered_graph:
            neighbors.update(registered_graph[node])
        for dep in sorted(neighbors):
            if dep not in visited:
                visited.add(dep)
                ordered.append(dep)
                queue.append(dep)

    enqueue_neighbors(root_component)
    while queue:
        current = queue.popleft()
        enqueue_neighbors(current)
    return tuple(ordered)


# =============================================================================
# Implementação do Policy Engine Fail-Closed (`T`)
# =============================================================================


class PolicyEngine:
    """Motor de políticas fail-closed da USF (`USF-I02`, `USF-I10`, `USF-I14`, `USF-I15`, `USF-I18`, `TH-12`)."""

    def __init__(self, *, store: ImmutableArtifactStore | None = None) -> None:
        self._store = store
        self._available: bool = True
        self._rules: dict[str, PolicyRule] = {}
        self._revoked_policies: set[str] = set()
        self._revoked_principals: set[str] = set()
        self._revoked_artifacts: set[str] = set()
        self._component_states: dict[str, LifecycleState] = {}
        self._component_dependencies: dict[str, tuple[str, ...]] = {}
        self._revocation_history: list[dict[str, str]] = []
        self._decision_seq: int = 0

    @property
    def revocation_history(self) -> tuple[Mapping[str, str], ...]:
        """Retorna histórico imutável de revogações e quarentenas (`USF-I18`)."""
        return tuple(dict(item) for item in self._revocation_history)

    def set_available(self, available: bool) -> None:
        """Controla disponibilidade do Policy Engine (fail-closed quando `False`)."""
        self._available = bool(available)

    def add_rule(self, rule: PolicyRule) -> None:
        """Registra uma regra de política por `policy_id`."""
        self._rules[rule.policy_id] = rule

    def register_component_dependencies(
        self, component_id: str, dependencies: tuple[str, ...]
    ) -> None:
        """Registra dependências de um componente para avaliação em cascata."""
        self._component_dependencies[component_id] = tuple(dependencies)

    def quarantine_component(self, component_id: str, *, reason: str) -> None:
        """Coloca componente em `QUARANTINED` preservando histórico (`USF-I18`)."""
        self._component_states[component_id] = LifecycleState.QUARANTINED
        self._revocation_history.append(
            {
                "kind": "COMPONENT_QUARANTINED",
                "subject": component_id,
                "reason": reason,
                "timestamp": _format_rfc3339(_utc_now()),
            }
        )

    def revoke_component(self, component_id: str, *, reason: str) -> None:
        """Revoga componente (`REVOKED`) preservando histórico (`USF-I18`)."""
        self._component_states[component_id] = LifecycleState.REVOKED
        self._revocation_history.append(
            {
                "kind": "COMPONENT_REVOKED",
                "subject": component_id,
                "reason": reason,
                "timestamp": _format_rfc3339(_utc_now()),
            }
        )

    def revoke_principal(self, principal_id: str, *, reason: str) -> None:
        """Revoga credencial de principal sem apagar histórico (`USF-I18`)."""
        self._revoked_principals.add(principal_id)
        self._revocation_history.append(
            {
                "kind": "CREDENTIAL_REVOKED",
                "subject": principal_id,
                "reason": reason,
                "timestamp": _format_rfc3339(_utc_now()),
            }
        )

    def revoke_artifact(self, artifact_id: str, *, reason: str) -> None:
        """Revoga artefato específico sem apagar histórico (`USF-I18`)."""
        self._revoked_artifacts.add(artifact_id)
        self._revocation_history.append(
            {
                "kind": "ARTIFACT_REVOKED",
                "subject": artifact_id,
                "reason": reason,
                "timestamp": _format_rfc3339(_utc_now()),
            }
        )

    def revoke_policy(self, policy_id: str, *, reason: str) -> None:
        """Revoga política específica sem apagar histórico (`USF-I18`)."""
        self._revoked_policies.add(policy_id)
        self._revocation_history.append(
            {
                "kind": "POLICY_REVOKED",
                "subject": policy_id,
                "reason": reason,
                "timestamp": _format_rfc3339(_utc_now()),
            }
        )

    def is_principal_revoked(self, principal_id: str) -> bool:
        return principal_id in self._revoked_principals

    def is_artifact_revoked(self, artifact_id: str) -> bool:
        return artifact_id in self._revoked_artifacts

    def _next_decision_id(self) -> str:
        self._decision_seq += 1
        return f"usf-pol-dec-{self._decision_seq:06d}"

    def _effective_component_state(self, component_id: str) -> LifecycleState | None:
        explicit = self._component_states.get(component_id)
        if explicit in BLOCKING_DEPENDENCY_STATES:
            return explicit
        if self._store is not None:
            lc = self._store.get_component_lifecycle(component_id)
            if lc is not None:
                return lc.state
        return explicit

    def _make_decision(
        self,
        *,
        policy_id: str | None,
        principal_id: str,
        action: str,
        resource: str,
        outcome: PolicyOutcome,
        reason_code: str,
        reason: str,
        granted_permissions: tuple[str, ...] = (),
        blocked_dependencies: tuple[str, ...] = (),
    ) -> PolicyDecision:
        return PolicyDecision(
            decision_id=self._next_decision_id(),
            policy_id=policy_id,
            principal_id=principal_id,
            action=action,
            resource=resource,
            outcome=outcome,
            reason_code=reason_code,
            reason=reason,
            granted_permissions=granted_permissions,
            blocked_dependencies=blocked_dependencies,
            timestamp=_format_rfc3339(_utc_now()),
        )

    def evaluate_execution_request(
        self,
        request: UccExecutionRequest,
        *,
        dependency_graph: Mapping[str, tuple[str, ...]] | None = None,
    ) -> PolicyDecision:
        """Avalia `UCC.requested_permissions -> PolicyDecision` em modo fail-closed."""
        action = f"execution.run:{request.environment.value}"
        resource = f"{request.component_id}/{request.artifact_id}"

        # 1. Fail-closed quando Policy Engine está indisponível (`USF-I14`).
        if not self._available:
            return self._make_decision(
                policy_id=None,
                principal_id=request.principal_id,
                action=action,
                resource=resource,
                outcome=PolicyOutcome.DENY,
                reason_code="SERVICE_UNAVAILABLE",
                reason="Policy Engine indisponível: execução negada em modo fail-closed.",
            )

        # 2. Veto absoluto e não sobrescrevível de `LAB-10` em `PRODUCTION` (direto e transitivo).
        dep_closure = _collect_dependency_closure(
            request.component_id,
            request.dependencies,
            dependency_graph,
            self._component_dependencies,
        )
        if request.environment is ExecutionEnvironment.PRODUCTION:
            if request.component_id == LAB_10_COMPONENT_ID or LAB_10_COMPONENT_ID in dep_closure:
                return self._make_decision(
                    policy_id=None,
                    principal_id=request.principal_id,
                    action=action,
                    resource=resource,
                    outcome=PolicyOutcome.DENY,
                    reason_code="ERR_LAB10_PRODUCTION_VETO",
                    reason=(
                        "Veto absoluto: LAB-10 (criptografia experimental) é estritamente "
                        "proibido em PRODUCTION (direta ou transitivamente)."
                    ),
                    blocked_dependencies=(LAB_10_COMPONENT_ID,),
                )

        # 3. Revogação de credencial ou artefato (`USF-I18`).
        if request.principal_id in self._revoked_principals:
            return self._make_decision(
                policy_id=None,
                principal_id=request.principal_id,
                action=action,
                resource=resource,
                outcome=PolicyOutcome.DENY,
                reason_code="ERR_CREDENTIAL_REVOKED",
                reason=f"Principal '{request.principal_id}' foi revogado.",
            )
        if request.artifact_id in self._revoked_artifacts or (
            self._store is not None and self._store.is_quarantined(request.artifact_id)
        ):
            return self._make_decision(
                policy_id=None,
                principal_id=request.principal_id,
                action=action,
                resource=resource,
                outcome=PolicyOutcome.DENY,
                reason_code="ERR_ARTIFACT_REVOKED",
                reason=f"Artefato '{request.artifact_id}' está revogado ou em quarentena.",
            )

        # 4. Bloqueio em cascata para componente ou dependências `QUARANTINED`/`REVOKED`.
        revoked_nodes: list[str] = []
        quarantined_nodes: list[str] = []
        for node_id in (request.component_id, *dep_closure):
            state = self._effective_component_state(node_id)
            if state is LifecycleState.REVOKED:
                revoked_nodes.append(node_id)
            elif state is LifecycleState.QUARANTINED:
                quarantined_nodes.append(node_id)

        if revoked_nodes:
            return self._make_decision(
                policy_id=None,
                principal_id=request.principal_id,
                action=action,
                resource=resource,
                outcome=PolicyOutcome.DENY,
                reason_code="ERR_DEPENDENCY_REVOKED",
                reason=f"Bloqueio em cascata: componente/dependência REVOKED: {revoked_nodes}.",
                blocked_dependencies=tuple(revoked_nodes),
            )
        if quarantined_nodes:
            return self._make_decision(
                policy_id=None,
                principal_id=request.principal_id,
                action=action,
                resource=resource,
                outcome=PolicyOutcome.DENY,
                reason_code="ERR_DEPENDENCY_QUARANTINED",
                reason=(
                    f"Bloqueio em cascata: componente/dependência QUARANTINED: {quarantined_nodes}."
                ),
                blocked_dependencies=tuple(quarantined_nodes),
            )

        # 5. Estado honesto (`USF-I10`): em PRODUCTION, estado real verificado no store é obrigatório.
        if request.environment is ExecutionEnvironment.PRODUCTION:
            actual_state = self._effective_component_state(request.component_id)
            if actual_state not in {LifecycleState.VERIFIED, LifecycleState.HOMOLOGATED}:
                return self._make_decision(
                    policy_id=None,
                    principal_id=request.principal_id,
                    action=action,
                    resource=resource,
                    outcome=PolicyOutcome.DENY,
                    reason_code="ERR_UNVERIFIED_STATE_CLAIM",
                    reason=(
                        f"Componente '{request.component_id}' não possui estado verificado "
                        f"para PRODUCTION (estado real={actual_state}, declarado={request.declared_lifecycle_state.value})."
                    ),
                )

        # 6. Avaliação de permissões solicitadas (`USF-I02`: menor privilégio).
        active_rules = [
            rule
            for rule_id, rule in self._rules.items()
            if rule_id not in self._revoked_policies
            and rule.principal_id == request.principal_id
            and request.environment in rule.allowed_environments
        ]
        if not active_rules:
            return self._make_decision(
                policy_id=None,
                principal_id=request.principal_id,
                action=action,
                resource=resource,
                outcome=PolicyOutcome.DENY,
                reason_code="POLICY_DENIED",
                reason=(
                    f"Nenhuma política ativa autoriza '{request.principal_id}' "
                    f"no ambiente {request.environment.value}."
                ),
            )

        approved_union: set[str] = set()
        for rule in active_rules:
            approved_union.update(rule.allowed_permissions)

        requested_set = set(request.requested_permissions)
        if "*" not in approved_union:
            unapproved = sorted(requested_set - approved_union)
            if unapproved:
                return self._make_decision(
                    policy_id=active_rules[0].policy_id,
                    principal_id=request.principal_id,
                    action=action,
                    resource=resource,
                    outcome=PolicyOutcome.DENY,
                    reason_code="PERMISSION_NOT_APPROVED",
                    reason=f"Permissões solicitadas não aprovadas pela política: {unapproved}.",
                )

        granted = tuple(sorted(requested_set))
        return self._make_decision(
            policy_id=active_rules[0].policy_id,
            principal_id=request.principal_id,
            action=action,
            resource=resource,
            outcome=PolicyOutcome.ALLOW,
            reason_code="POLICY_ALLOWED",
            reason="Solicitação autorizada conforme política ativa e menor privilégio.",
            granted_permissions=granted,
        )

    def evaluate_ui_settings_intent(self, intent: UiSettingsIntent) -> PolicyDecision:
        """Barreira obrigatória `UI Settings Intent -> PolicyEngine` (`TH-12` / `USF-I15`)."""
        action = f"ui.settings:{intent.action}"
        resource = intent.target_component_id

        if not self._available:
            return self._make_decision(
                policy_id=None,
                principal_id=intent.actor_id,
                action=action,
                resource=resource,
                outcome=PolicyOutcome.DENY,
                reason_code="SERVICE_UNAVAILABLE",
                reason="Policy Engine indisponível: intenção da UI negada fail-closed.",
            )

        if intent.ui_claimed_override or intent.action in _FORBIDDEN_UI_ACTIONS:
            return self._make_decision(
                policy_id=None,
                principal_id=intent.actor_id,
                action=action,
                resource=resource,
                outcome=PolicyOutcome.DENY,
                reason_code="ERR_UI_AUTHORITY_BYPASS",
                reason="UI não possui autoridade de segurança ou promoção de ciclo de vida (TH-12).",
            )

        requested_lc = intent.requested_changes.get("lifecycle_state")
        if isinstance(requested_lc, str) and requested_lc.upper() in {"VERIFIED", "HOMOLOGATED"}:
            return self._make_decision(
                policy_id=None,
                principal_id=intent.actor_id,
                action=action,
                resource=resource,
                outcome=PolicyOutcome.DENY,
                reason_code="ERR_UI_AUTHORITY_BYPASS",
                reason="Promoção direta de lifecycle pela UI é proibida (USF-I10 / USF-I15).",
            )

        if (
            intent.target_component_id == LAB_10_COMPONENT_ID
            and str(intent.requested_changes.get("environment", "")).upper() == "PRODUCTION"
        ):
            return self._make_decision(
                policy_id=None,
                principal_id=intent.actor_id,
                action=action,
                resource=resource,
                outcome=PolicyOutcome.DENY,
                reason_code="ERR_LAB10_PRODUCTION_VETO",
                reason="Veto absoluto: UI não pode habilitar LAB-10 em PRODUCTION.",
            )

        if intent.actor_id in self._revoked_principals:
            return self._make_decision(
                policy_id=None,
                principal_id=intent.actor_id,
                action=action,
                resource=resource,
                outcome=PolicyOutcome.DENY,
                reason_code="ERR_CREDENTIAL_REVOKED",
                reason=f"Ator '{intent.actor_id}' revogado.",
            )

        matching_rules = [
            rule
            for rule_id, rule in self._rules.items()
            if rule_id not in self._revoked_policies
            and rule.principal_id == intent.actor_id
            and (intent.action in rule.allowed_ui_actions or "*" in rule.allowed_ui_actions)
        ]
        if not matching_rules:
            return self._make_decision(
                policy_id=None,
                principal_id=intent.actor_id,
                action=action,
                resource=resource,
                outcome=PolicyOutcome.DENY,
                reason_code="POLICY_DENIED",
                reason=f"Ação de UI '{intent.action}' não autorizada para '{intent.actor_id}'.",
            )

        return self._make_decision(
            policy_id=matching_rules[0].policy_id,
            principal_id=intent.actor_id,
            action=action,
            resource=resource,
            outcome=PolicyOutcome.ALLOW,
            reason_code="UI_SETTINGS_ALLOWED",
            reason=f"Intenção de configuração '{intent.action}' autorizada pelo Policy Engine.",
        )


# =============================================================================
# Implementação do Execution Broker (`T` / Autoridade Exclusiva de `EC`)
# =============================================================================


class ExecutionBroker:
    """Autoridade exclusiva de emissão, selagem e execução de `ExecutionContract` (`EC`)."""

    def __init__(
        self,
        *,
        store: ImmutableArtifactStore,
        policy_engine: PolicyEngine,
        contract_ttl_seconds: int = 300,
    ) -> None:
        self._store = store
        self._policy_engine = policy_engine
        self._contract_ttl_seconds = contract_ttl_seconds
        self._seal_secret: bytes = secrets.token_bytes(32)
        self._component_identities: dict[str, str] = {}
        self._issued_contracts: dict[str, ExecutionContract] = {}
        self._consumed_execution_ids: set[str] = set()
        self._audit_events: list[BrokerAuditEvent] = []
        self._exec_seq: int = 0
        self._event_seq: int = 0

    @property
    def audit_events(self) -> tuple[BrokerAuditEvent, ...]:
        """Retorna trilha de auditoria imutável do Broker."""
        return tuple(self._audit_events)

    def _emit_audit(self, *, event_type: str, actor_id: str, subject_ref: str, detail: str) -> None:
        self._event_seq += 1
        previous_digest = self._audit_events[-1].payload_digest if self._audit_events else None
        timestamp = _format_rfc3339(_utc_now())
        payload = {
            "seq": self._event_seq,
            "event_type": event_type,
            "actor_id": actor_id,
            "subject_ref": subject_ref,
            "detail": detail,
            "timestamp": timestamp,
            "previous_event_digest": previous_digest,
        }
        payload_digest = compute_content_digest(payload, CanonicalizationMode.UTF8_NFC_RFC8785_JCS)
        self._audit_events.append(
            BrokerAuditEvent(
                event_id=f"usf-broker-evt-{self._event_seq:06d}",
                event_type=event_type,
                actor_id=actor_id,
                subject_ref=subject_ref,
                detail=detail,
                timestamp=timestamp,
                payload_digest=payload_digest,
                previous_event_digest=previous_digest,
            )
        )

    def register_component_identity(self, component_id: str, entity_ref: str) -> None:
        """Garante identidade estável e não reutilizável de `component_id` (`USF-I03`)."""
        existing = self._component_identities.get(component_id)
        if existing is not None and existing != entity_ref:
            raise IdentityCollisionError(
                f"component_id '{component_id}' já está vinculado a '{existing}' "
                f"e não pode ser reutilizado por '{entity_ref}'.",
                error_code="ERR_IDENTITY_COLLISION",
            )
        self._component_identities[component_id] = entity_ref

    def _compute_seal(self, contract: ExecutionContract) -> str:
        body = {
            "domain": EC_SEAL_DOMAIN,
            "execution_id": contract.execution_id,
            "component_id": contract.component_id,
            "artifact_id": contract.artifact_id,
            "artifact_digest": contract.artifact_digest,
            "origin_ref": contract.origin_ref,
            "principal_id": contract.principal_id,
            "environment": contract.environment.value,
            "execution_mode": contract.execution_mode.value,
            "host_environment_id": contract.host_environment_id,
            "target_environment_id": contract.target_environment_id,
            "requested_runtime": contract.requested_runtime,
            "target_arch": contract.target_arch,
            "inputs": list(contract.inputs),
            "expected_outputs": list(contract.expected_outputs),
            "granted_permissions": list(contract.granted_permissions),
            "policy_decision_id": contract.policy_decision_id,
            "issued_at": contract.issued_at,
            "expires_at": contract.expires_at,
            "resource_limits": {
                "cpu_ms": contract.resource_limits.cpu_ms,
                "memory_mb": contract.resource_limits.memory_mb,
                "max_processes": contract.resource_limits.max_processes,
                "max_threads": contract.resource_limits.max_threads,
                "storage_mb": contract.resource_limits.storage_mb,
                "timeout_ms": contract.resource_limits.timeout_ms,
                "io_mbps": contract.resource_limits.io_mbps,
                "max_output_bytes": contract.resource_limits.max_output_bytes,
                "network_policy": contract.resource_limits.network_policy,
                "filesystem_policy": contract.resource_limits.filesystem_policy,
                "allowed_devices": list(contract.resource_limits.allowed_devices),
                "termination_policy": contract.resource_limits.termination_policy,
                "persistence_policy": contract.resource_limits.persistence_policy,
                "observability_policy": contract.resource_limits.observability_policy,
            },
        }
        canonical_digest = compute_content_digest(body, CanonicalizationMode.UTF8_NFC_RFC8785_JCS)
        mac = hmac.new(
            self._seal_secret,
            canonical_digest.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return f"hmac-sha256:{mac}"

    def issue_execution_contract(
        self,
        request: UccExecutionRequest,
        *,
        dependency_graph: Mapping[str, tuple[str, ...]] | None = None,
    ) -> ExecutionContract:
        """Emite e sela um `ExecutionContract` (`EC`) após validar limites, proveniência e política."""
        _validate_resource_limits(request.resource_limits)

        # 1. Verifica integridade e proveniência no Artifact Store (`USF-I04`, `USF-I05`).
        try:
            artifact_contract, _ = self._store.get_artifact(request.artifact_id)
        except (ArtifactIntegrityError, UsfStoreError) as exc:
            self._emit_audit(
                event_type="EXECUTION_DENIED",
                actor_id=request.principal_id,
                subject_ref=request.artifact_id,
                detail=f"provenance_or_integrity_error={exc.error_code}",
            )
            raise ProvenanceViolationError(
                f"Artefato '{request.artifact_id}' falhou na verificação de integridade/proveniência: {exc}",
                error_code="ERR_PROVENANCE_VIOLATION",
            ) from exc

        if artifact_contract.component_id != request.component_id:
            raise ProvenanceViolationError(
                f"Artefato '{request.artifact_id}' pertence a '{artifact_contract.component_id}', "
                f"não a '{request.component_id}'.",
                error_code="ERR_PROVENANCE_VIOLATION",
            )
        if not artifact_contract.origin_ref or not artifact_contract.build_process:
            raise ProvenanceViolationError(
                f"Artefato '{request.artifact_id}' sem origem/processo de construção verificável.",
                error_code="ERR_PROVENANCE_VIOLATION",
            )

        # 2. Avalia política no Policy Engine fail-closed.
        decision = self._policy_engine.evaluate_execution_request(
            request, dependency_graph=dependency_graph
        )
        if decision.outcome is not PolicyOutcome.ALLOW:
            self._emit_audit(
                event_type="EXECUTION_DENIED",
                actor_id=request.principal_id,
                subject_ref=f"{request.component_id}/{request.artifact_id}",
                detail=f"decision={decision.decision_id} reason_code={decision.reason_code}",
            )
            raise PolicyDeniedError(
                f"Execução negada pelo Policy Engine ({decision.reason_code}): {decision.reason}",
                error_code=decision.reason_code,
                decision=decision,
            )

        # 3. Emite EC selado exclusivamente por este Execution Broker.
        self._exec_seq += 1
        execution_id = f"usf-exec-{self._exec_seq:06d}-{secrets.token_hex(6)}"
        now = _utc_now()
        expires = now + timedelta(seconds=self._contract_ttl_seconds)

        unsigned_contract = ExecutionContract(
            execution_id=execution_id,
            component_id=request.component_id,
            artifact_id=request.artifact_id,
            artifact_digest=artifact_contract.content_digest,
            origin_ref=artifact_contract.origin_ref,
            principal_id=request.principal_id,
            environment=request.environment,
            execution_mode=request.execution_mode,
            host_environment_id=request.host_environment_id,
            target_environment_id=request.target_environment_id,
            requested_runtime=request.requested_runtime,
            target_arch=request.target_arch,
            inputs=request.inputs,
            expected_outputs=request.expected_outputs,
            granted_permissions=decision.granted_permissions,
            resource_limits=request.resource_limits,
            policy_decision_id=decision.decision_id,
            issued_at=_format_rfc3339(now),
            expires_at=_format_rfc3339(expires),
            broker_seal="",
        )
        seal = self._compute_seal(unsigned_contract)
        sealed_contract = ExecutionContract(
            execution_id=unsigned_contract.execution_id,
            component_id=unsigned_contract.component_id,
            artifact_id=unsigned_contract.artifact_id,
            artifact_digest=unsigned_contract.artifact_digest,
            origin_ref=unsigned_contract.origin_ref,
            principal_id=unsigned_contract.principal_id,
            environment=unsigned_contract.environment,
            execution_mode=unsigned_contract.execution_mode,
            host_environment_id=unsigned_contract.host_environment_id,
            target_environment_id=unsigned_contract.target_environment_id,
            requested_runtime=unsigned_contract.requested_runtime,
            target_arch=unsigned_contract.target_arch,
            inputs=unsigned_contract.inputs,
            expected_outputs=unsigned_contract.expected_outputs,
            granted_permissions=unsigned_contract.granted_permissions,
            resource_limits=unsigned_contract.resource_limits,
            policy_decision_id=unsigned_contract.policy_decision_id,
            issued_at=unsigned_contract.issued_at,
            expires_at=unsigned_contract.expires_at,
            broker_seal=seal,
        )
        self._issued_contracts[execution_id] = sealed_contract
        self._emit_audit(
            event_type="EXECUTION_AUTHORIZED",
            actor_id=request.principal_id,
            subject_ref=execution_id,
            detail=f"component={request.component_id} artifact={request.artifact_id} policy={decision.decision_id}",
        )
        return sealed_contract

    def verify_execution_contract(self, contract: ExecutionContract) -> bool:
        """Verifica se o `EC` foi selado por este Broker, não expirou e não foi revogado."""
        if contract.execution_id not in self._issued_contracts:
            return False
        expected_seal = self._compute_seal(contract)
        if not hmac.compare_digest(contract.broker_seal, expected_seal):
            return False
        if self._policy_engine.is_principal_revoked(contract.principal_id):
            return False
        if self._policy_engine.is_artifact_revoked(contract.artifact_id):
            return False
        expires_dt = datetime.strptime(contract.expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=UTC
        )
        if _utc_now() > expires_dt:
            return False
        return True

    def execute_contract(
        self,
        contract: ExecutionContract,
        *,
        runner: Callable[[ExecutionContract], Any],
    ) -> ExecutionReceipt:
        """Executa exclusivamente um `EC` selado, válido e ainda não consumido."""
        if contract.execution_id in self._consumed_execution_ids:
            raise BrokerAuthorityError(
                f"ExecutionContract '{contract.execution_id}' já foi consumido (replay proibido).",
                error_code="ERR_EXECUTION_ID_CONSUMED",
            )
        if not self.verify_execution_contract(contract):
            raise BrokerAuthorityError(
                f"ExecutionContract '{contract.execution_id}' inválido, forjado, expirado ou revogado.",
                error_code="ERR_UNTRUSTED_EXECUTION_CONTRACT",
            )

        # Revalida integridade do artefato imediatamente antes da execução (`USF-I05`).
        self._store.verify_artifact(contract.artifact_id, expected_digest=contract.artifact_digest)

        self._consumed_execution_ids.add(contract.execution_id)
        self._emit_audit(
            event_type="EXECUTION_STARTED",
            actor_id=contract.principal_id,
            subject_ref=contract.execution_id,
            detail=f"component={contract.component_id} mode={contract.execution_mode.value}",
        )

        try:
            output = runner(contract)
        except Exception as exc:  # noqa: BLE001 - contenção explícita de falha de worker
            self._emit_audit(
                event_type="EXECUTION_TERMINATED",
                actor_id=contract.principal_id,
                subject_ref=contract.execution_id,
                detail=f"state=FAILED error={exc}",
            )
            return ExecutionReceipt(
                execution_id=contract.execution_id,
                component_id=contract.component_id,
                artifact_id=contract.artifact_id,
                artifact_digest=contract.artifact_digest,
                state=ExecutionState.FAILED,
                error=str(exc),
                timestamp=_format_rfc3339(_utc_now()),
            )

        self._emit_audit(
            event_type="EXECUTION_TERMINATED",
            actor_id=contract.principal_id,
            subject_ref=contract.execution_id,
            detail="state=COMPLETED",
        )
        return ExecutionReceipt(
            execution_id=contract.execution_id,
            component_id=contract.component_id,
            artifact_id=contract.artifact_id,
            artifact_digest=contract.artifact_digest,
            state=ExecutionState.COMPLETED,
            output=output,
            timestamp=_format_rfc3339(_utc_now()),
        )

    def submit_ui_settings_intent(self, intent: UiSettingsIntent) -> UiSettingsDecision:
        """Encaminha obrigatoriamente qualquer `UiSettingsIntent` ao `PolicyEngine` (`TH-12`)."""
        decision = self._policy_engine.evaluate_ui_settings_intent(intent)
        applied = decision.outcome is PolicyOutcome.ALLOW
        self._emit_audit(
            event_type="UI_SETTINGS_ALLOWED" if applied else "UI_SETTINGS_DENIED",
            actor_id=intent.actor_id,
            subject_ref=intent.target_component_id,
            detail=(
                f"intent={intent.intent_id} action={intent.action} "
                f"reason_code={decision.reason_code}"
            ),
        )
        return UiSettingsDecision(
            intent_id=intent.intent_id,
            policy_decision=decision,
            applied=applied,
        )
