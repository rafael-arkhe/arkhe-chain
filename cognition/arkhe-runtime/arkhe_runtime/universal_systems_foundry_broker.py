"""Contratos e implementação do Execution Broker + Policy Engine da USF (`T`).

Cobertura normativa (`USF-I03`, `USF-I04`, `USF-I10`, `USF-I15`, `USF-I18`, `TH-12`):
- Autoridade exclusiva de emissão e selagem (`HMAC-SHA256`) de Execution Contracts (`EC`);
- Avaliação fail-closed de `UCC.requested_permissions -> PolicyDecision`;
- Barreira obrigatória `UI Settings Intent -> PolicyEngine` (`TH-12`, `USF-I15`);
- Veto absoluto e não sobrescrevível de `LAB-10` em `PRODUCTION` (direto e transitivo);
- Bloqueio em cascata para dependências `QUARANTINED`/`REVOKED` (`USF-I18`) sem apagar histórico.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.universal_systems_foundry_store import LifecycleState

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
