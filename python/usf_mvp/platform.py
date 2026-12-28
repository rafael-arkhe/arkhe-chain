"""Núcleo da Plataforma Universal Systems Foundry (Fases F1–F5).

Serviços implementados com separação explícita de responsabilidades e falha fechada:
- F1 (Platform Skeleton): Workspace, Project, Component Registry, UI Gateway.
- F2 (Contract Engine): Contract Validator (UCC/PC/EC) e Dependency Resolver (DAG).
- F3 (Artifact & Build): Artifact Registry (CAS imutável) e Build Orchestrator.
- F4 (Execution Core): Policy Engine (fail-closed) e Execution Broker (quotas,
  isolamento de filesystem por laboratório, idempotência e contenção de falhas).
- F5 (Evidence & Audit): Evidence Service (assinado e vinculado ao digest/ambiente,
  com invalidação por obsolescência) e Event Ledger encadeado por hash.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from usf_mvp.contracts import (
    ALLOWED_LIFECYCLE_TRANSITIONS,
    CANONICAL_LABS,
    ORIGINAL_RC4_SOURCE_127ED848_STATUS,
    USF_FREEZE_GATE_STATUS,
    USF_NO_SECURITY_AUTHORITY_LABEL,
    USF_P7_BRIDGE_SCHEMA_VERSION,
    USF_POLICY_ENGINE_ID,
    ArtifactContract,
    AuthorizationDecision,
    ComponentDeclaration,
    ComponentLifecycleState,
    ComponentPolicy,
    ConnectionRecord,
    ErrorCode,
    EvidenceContract,
    EvidenceStatus,
    ExecutionStatus,
    ResourceQuota,
    UsfError,
    canonical_digest,
    canonical_json_bytes,
)
from usf_mvp.labs.lab11_cpu_emulator import CpuExecutionTrace, CpuTrap


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True)
class WorkspaceRecord:
    workspace_id: str
    name: str
    created_at: str


@dataclass(frozen=True)
class ProjectRecord:
    project_id: str
    workspace_id: str
    name: str
    created_at: str


@dataclass
class ComponentRecord:
    project_id: str
    declaration: ComponentDeclaration
    lifecycle_state: ComponentLifecycleState
    verified_capabilities: tuple[str, ...] = ()
    current_artifact_digest: str | None = None
    revocation_reason: str | None = None


@dataclass
class ExecutionRecord:
    execution_id: str
    operation_id: str
    project_id: str
    artifact_id: str
    component_id: str
    principal_id: str
    status: ExecutionStatus
    result_summary: dict[str, Any] = field(default_factory=dict)
    error_log: str = ""
    created_at: str = field(default_factory=_utc_now_iso)


class EventLedger:
    """Ledger de auditoria append-only encadeado por SHA-256."""

    GENESIS_DIGEST = "sha256:" + ("0" * 64)

    def __init__(self) -> None:
        self._events: list[dict[str, Any]] = []

    def append(
        self,
        event_type: str,
        actor_id: str,
        subject_ref: str,
        operation_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        prev_digest = self._events[-1]["event_digest"] if self._events else self.GENESIS_DIGEST
        body = {
            "event_id": f"evt-{uuid.uuid4().hex[:12]}",
            "event_type": event_type,
            "event_schema_version": "1.0",
            "actor_id": actor_id,
            "subject_ref": subject_ref,
            "operation_id": operation_id,
            "timestamp": _utc_now_iso(),
            "payload_digest": canonical_digest(payload),
            "previous_event_digest": prev_digest,
        }
        event = dict(body)
        event["event_digest"] = canonical_digest(body)
        self._events.append(event)
        return event

    def verify_chain(self) -> bool:
        expected_prev = self.GENESIS_DIGEST
        for event in self._events:
            if event.get("previous_event_digest") != expected_prev:
                return False
            body = {k: v for k, v in event.items() if k != "event_digest"}
            if canonical_digest(body) != event.get("event_digest"):
                return False
            expected_prev = event["event_digest"]
        return True

    def list_events(self) -> list[dict[str, Any]]:
        return [dict(e) for e in self._events]


class PolicyEngine:
    """Motor de políticas estritamente fail-closed (I12 / TH-07 / ADV-12)."""

    def __init__(self, ledger: EventLedger) -> None:
        self._ledger = ledger
        self._policies: dict[str, list[ComponentPolicy]] = {}
        self._revoked_principals: dict[str, str] = {}
        self._available = True

    def set_available(self, available: bool) -> None:
        self._available = available

    def grant_policy(self, policy: ComponentPolicy) -> None:
        self._policies.setdefault(policy.principal_id, []).append(policy)
        self._ledger.append(
            "POLICY_CHANGED",
            policy.issuer,
            policy.principal_id,
            f"grant-{policy.policy_id}",
            policy.to_dict(),
        )

    def revoke_credential(self, principal_id: str, reason: str) -> None:
        self._revoked_principals[principal_id] = reason
        self._ledger.append(
            "CREDENTIAL_REVOKED",
            "usf://control-plane/TRUST_AUTHORITY/root",
            principal_id,
            f"revoke-{uuid.uuid4().hex[:8]}",
            {"principal_id": principal_id, "reason": reason},
        )

    def evaluate(
        self,
        principal_id: str,
        action: str,
        resource: str,
        lab_id: str | None = None,
        requested_quota: ResourceQuota | None = None,
    ) -> AuthorizationDecision:
        if not self._available:
            raise UsfError(
                ErrorCode.SERVICE_UNAVAILABLE,
                "Policy Engine indisponível; operação negada por falha fechada.",
            )

        now = int(time.time())
        decision_id = f"dec-{uuid.uuid4().hex[:12]}"

        if principal_id in self._revoked_principals:
            reason = f"Credencial revogada: {self._revoked_principals[principal_id]}"
            return AuthorizationDecision(
                decision_id=decision_id,
                allowed=False,
                policy_id=None,
                principal_id=principal_id,
                action=action,
                resource=resource,
                reason=reason,
                timestamp=_utc_now_iso(),
            )

        policies = self._policies.get(principal_id, [])
        for pol in policies:
            if pol.revoked or pol.expires_at_epoch <= now:
                continue
            if action not in pol.allowed_actions:
                continue
            if lab_id is not None and lab_id not in pol.allowed_labs:
                continue
            if requested_quota is not None:
                if (
                    requested_quota.max_cycles > pol.max_quota.max_cycles
                    or requested_quota.max_memory_bytes > pol.max_quota.max_memory_bytes
                    or requested_quota.timeout_ms > pol.max_quota.timeout_ms
                ):
                    continue
            return AuthorizationDecision(
                decision_id=decision_id,
                allowed=True,
                policy_id=pol.policy_id,
                principal_id=principal_id,
                action=action,
                resource=resource,
                reason="Autorizado por política vigente.",
                timestamp=_utc_now_iso(),
            )

        return AuthorizationDecision(
            decision_id=decision_id,
            allowed=False,
            policy_id=None,
            principal_id=principal_id,
            action=action,
            resource=resource,
            reason="Nenhuma política vigente autoriza a ação solicitada.",
            timestamp=_utc_now_iso(),
        )


class ArtifactRegistry:
    """Armazenamento endereçado por conteúdo (CAS) com verificação de digest e quarentena."""

    def __init__(self, cas_dir: Path, ledger: EventLedger) -> None:
        self._cas_dir = cas_dir
        self._cas_dir.mkdir(parents=True, exist_ok=True)
        self._ledger = ledger
        self._artifacts: dict[str, ArtifactContract] = {}

    def blob_path(self, content_digest: str) -> Path:
        hex_digest = content_digest.removeprefix("sha256:")
        return self._cas_dir / hex_digest

    def register(
        self,
        component_id: str,
        component_version: str,
        lab_id: str,
        payload_bytes: bytes,
        inputs_digest: str,
        toolchain_id: str,
        actor_id: str,
        operation_id: str,
    ) -> ArtifactContract:
        digest = canonical_digest(payload_bytes)
        path = self.blob_path(digest)
        if not path.exists():
            path.write_bytes(payload_bytes)

        artifact = ArtifactContract(
            artifact_id=f"art-{uuid.uuid4().hex[:12]}",
            component_id=component_id,
            component_version=component_version,
            lab_id=lab_id,
            content_digest=digest,
            inputs_digest=inputs_digest,
            toolchain_id=toolchain_id,
            size_bytes=len(payload_bytes),
            created_at=_utc_now_iso(),
            quarantined=False,
        )
        self._artifacts[artifact.artifact_id] = artifact
        self._ledger.append(
            "ARTIFACT_REGISTERED",
            actor_id,
            artifact.artifact_id,
            operation_id,
            artifact.to_dict(),
        )
        return artifact

    def get_metadata(self, artifact_id: str) -> ArtifactContract:
        if artifact_id not in self._artifacts:
            raise UsfError(ErrorCode.INVALID_INPUT, f"Artefato inexistente: {artifact_id}")
        return self._artifacts[artifact_id]

    def verify_and_read(self, artifact_id: str, actor_id: str) -> bytes:
        meta = self.get_metadata(artifact_id)
        if meta.quarantined:
            raise UsfError(
                ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Artefato {artifact_id} está em quarentena.",
            )
        path = self.blob_path(meta.content_digest)
        if not path.exists():
            raise UsfError(
                ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Blob CAS ausente para artefato {artifact_id}.",
            )
        raw = path.read_bytes()
        actual_digest = canonical_digest(raw)
        if actual_digest != meta.content_digest:
            # Quarentena imediata ao detectar divergência de digest (ADV-03)
            self._artifacts[artifact_id] = ArtifactContract(
                artifact_id=meta.artifact_id,
                component_id=meta.component_id,
                component_version=meta.component_version,
                lab_id=meta.lab_id,
                content_digest=meta.content_digest,
                inputs_digest=meta.inputs_digest,
                toolchain_id=meta.toolchain_id,
                size_bytes=meta.size_bytes,
                created_at=meta.created_at,
                quarantined=True,
            )
            self._ledger.append(
                "ARTIFACT_QUARANTINED",
                actor_id,
                artifact_id,
                f"quarantine-{uuid.uuid4().hex[:8]}",
                {"expected": meta.content_digest, "actual": actual_digest},
            )
            raise UsfError(
                ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Digest divergente para {artifact_id}: esperado {meta.content_digest}, obtido {actual_digest}.",
            )
        return raw


class ExecutionBroker:
    """Broker de execução isolada com quotas, idempotência e confinamento de filesystem."""

    def __init__(
        self,
        labs_root: Path,
        policy_engine: PolicyEngine,
        artifact_registry: ArtifactRegistry,
        ledger: EventLedger,
    ) -> None:
        self._labs_root = labs_root
        self._labs_root.mkdir(parents=True, exist_ok=True)
        self._policy_engine = policy_engine
        self._artifact_registry = artifact_registry
        self._ledger = ledger
        self._seen_operations: set[str] = set()
        self._executions: dict[str, ExecutionRecord] = {}
        self._executions_by_op: dict[str, ExecutionRecord] = {}

    def lab_fs_root(self, lab_id: str) -> Path:
        if lab_id not in CANONICAL_LABS:
            raise UsfError(ErrorCode.INVALID_INPUT, f"Laboratório inválido: {lab_id}")
        root = (self._labs_root / lab_id).resolve()
        root.mkdir(parents=True, exist_ok=True)
        return root

    def _resolve_scoped_path(self, lab_id: str, relative_path: str, principal_id: str) -> Path:
        base = self.lab_fs_root(lab_id)
        candidate = (base / relative_path).resolve()
        try:
            candidate.relative_to(base)
        except ValueError as exc:
            self._ledger.append(
                "EXECUTION_DENIED",
                principal_id,
                f"{lab_id}:{relative_path}",
                f"fs-deny-{uuid.uuid4().hex[:8]}",
                {"reason": "cross_lab_filesystem_escape", "lab_id": lab_id},
            )
            raise UsfError(
                ErrorCode.POLICY_DENIED,
                f"Acesso negado fora do escopo do laboratório {lab_id}: {relative_path!r}",
            ) from exc
        return candidate

    def read_lab_file(self, lab_id: str, relative_path: str, principal_id: str) -> bytes:
        target = self._resolve_scoped_path(lab_id, relative_path, principal_id)
        if not target.is_file():
            raise UsfError(ErrorCode.INVALID_INPUT, f"Arquivo não encontrado: {relative_path}")
        return target.read_bytes()

    def write_lab_file(
        self, lab_id: str, relative_path: str, content: bytes, principal_id: str
    ) -> Path:
        target = self._resolve_scoped_path(lab_id, relative_path, principal_id)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        return target

    def get_execution_by_operation(self, operation_id: str) -> ExecutionRecord | None:
        return self._executions_by_op.get(operation_id)

    def execute(
        self,
        project_id: str,
        artifact_id: str,
        component: ComponentRecord,
        principal_id: str,
        operation_id: str,
        runner: Callable[[bytes, ResourceQuota], Any],
    ) -> ExecutionRecord:
        if operation_id in self._seen_operations:
            self._ledger.append(
                "EXECUTION_DENIED",
                principal_id,
                artifact_id,
                operation_id,
                {"reason": "replay_detected"},
            )
            raise UsfError(
                ErrorCode.REPLAY_DETECTED,
                f"Operação não idempotente repetida (replay): {operation_id}",
            )

        quota = (
            component.declaration.execution_contract.quota
            if component.declaration.execution_contract
            else ResourceQuota()
        )
        decision = self._policy_engine.evaluate(
            principal_id=principal_id,
            action="execution.run",
            resource=artifact_id,
            lab_id=component.declaration.lab_id,
            requested_quota=quota,
        )
        if not decision.allowed:
            self._ledger.append(
                "EXECUTION_DENIED",
                principal_id,
                artifact_id,
                operation_id,
                {"reason": decision.reason, "decision_id": decision.decision_id},
            )
            raise UsfError(ErrorCode.POLICY_DENIED, decision.reason)

        # Verifica digest no CAS antes de iniciar o worker (TH-04 / ADV-03)
        raw_bytes = self._artifact_registry.verify_and_read(artifact_id, actor_id=principal_id)

        self._seen_operations.add(operation_id)
        exec_id = f"exec-{uuid.uuid4().hex[:12]}"
        record = ExecutionRecord(
            execution_id=exec_id,
            operation_id=operation_id,
            project_id=project_id,
            artifact_id=artifact_id,
            component_id=component.declaration.component_id,
            principal_id=principal_id,
            status=ExecutionStatus.RUNNING,
        )
        self._executions[exec_id] = record
        self._executions_by_op[operation_id] = record
        self._ledger.append(
            "EXECUTION_STARTED",
            principal_id,
            exec_id,
            operation_id,
            {"artifact_id": artifact_id, "quota": quota.to_dict()},
        )

        try:
            output = runner(raw_bytes, quota)
        except Exception as exc:
            record.status = ExecutionStatus.FAILED
            record.error_log = f"{type(exc).__name__}: {exc}"
            self._ledger.append(
                "EXECUTION_TERMINATED",
                principal_id,
                exec_id,
                operation_id,
                {"status": record.status.value, "error": record.error_log},
            )
            raise UsfError(
                ErrorCode.EXECUTION_FAILURE,
                f"Falha contida no worker durante execução {exec_id}: {exc}",
            ) from exc

        if isinstance(output, CpuExecutionTrace):
            if output.trap in (CpuTrap.CYCLE_QUOTA_EXCEEDED, CpuTrap.MEM_OUT_OF_BOUNDS):
                record.status = ExecutionStatus.QUARANTINED
                record.error_log = f"Trap de quota: {output.trap.value}"
                record.result_summary = output.to_summary_dict()
                self._ledger.append(
                    "EXECUTION_TERMINATED",
                    principal_id,
                    exec_id,
                    operation_id,
                    {"status": record.status.value, "trap": output.trap.value},
                )
                raise UsfError(
                    ErrorCode.RESOURCE_LIMIT,
                    f"Execução {exec_id} excedeu limite de recursos: {output.trap.value}",
                )
            if output.trap is not None:
                record.status = ExecutionStatus.FAILED
                record.error_log = f"Trap de CPU: {output.trap.value}"
                record.result_summary = output.to_summary_dict()
                raise UsfError(
                    ErrorCode.EXECUTION_FAILURE,
                    f"Execução {exec_id} terminou com trap: {output.trap.value}",
                )
            record.result_summary = output.to_summary_dict()
        elif isinstance(output, dict):
            record.result_summary = dict(output)
        else:
            record.result_summary = {"output": repr(output)}

        record.status = ExecutionStatus.SUCCEEDED
        self._ledger.append(
            "EXECUTION_TERMINATED",
            principal_id,
            exec_id,
            operation_id,
            {"status": record.status.value},
        )
        return record


class EvidenceService:
    """Serviço de evidências assinadas, vinculadas a digest/ambiente e com obsolescência."""

    def __init__(self, evidence_dir: Path, ledger: EventLedger) -> None:
        self._dir = evidence_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        self._ledger = ledger
        self._signing_key = secrets.token_bytes(32)
        self._records: dict[str, EvidenceContract] = {}
        self._storage_available = True

    def set_storage_available(self, available: bool) -> None:
        self._storage_available = available

    def _sign(self, payload_dict: dict[str, Any]) -> str:
        mac = hmac.new(
            self._signing_key, canonical_json_bytes(payload_dict), hashlib.sha256
        ).hexdigest()
        return f"hmac-sha256:{mac}"

    def verify_signature(self, evidence: EvidenceContract) -> bool:
        expected = self._sign(evidence.payload_dict())
        return hmac.compare_digest(expected, evidence.signature)

    def publish(
        self,
        component: ComponentRecord,
        artifact: ArtifactContract,
        environment_id: str,
        execution_mode: str,
        test_suite_id: str,
        test_run_id: str,
        status: EvidenceStatus,
        executor_id: str,
        verifier_id: str,
        limitations: tuple[str, ...],
        actor_id: str,
    ) -> EvidenceContract:
        if not self._storage_available:
            raise UsfError(
                ErrorCode.SERVICE_UNAVAILABLE,
                "Evidence Store indisponível durante registro; operação falhou fechada.",
            )
        if not environment_id.strip():
            raise UsfError(ErrorCode.EVIDENCE_INVALID, "Ambiente da evidência é obrigatório.")
        if verifier_id == executor_id:
            raise UsfError(
                ErrorCode.EVIDENCE_INVALID,
                "Verificador não pode ser idêntico ao principal executor (XCI-08 / UCC-NEG-031).",
            )

        ev_id = f"ev-{uuid.uuid4().hex[:12]}"
        created_at = _utc_now_iso()
        draft = EvidenceContract(
            evidence_id=ev_id,
            evidence_schema_version="1.0",
            component_id=component.declaration.component_id,
            component_version=component.declaration.version,
            artifact_digest=artifact.content_digest,
            inputs_digest=artifact.inputs_digest,
            environment_id=environment_id,
            execution_mode=execution_mode,
            test_suite_id=test_suite_id,
            test_run_id=test_run_id,
            status=status,
            verifier_id=verifier_id,
            executor_id=executor_id,
            limitations=limitations,
            created_at=created_at,
            signature="",
        )
        sig = self._sign(draft.payload_dict())
        signed = EvidenceContract(**{**draft.__dict__, "signature": sig})

        # Persistência em disco na Evidence Zone
        ev_file = self._dir / f"{ev_id}.json"
        ev_file.write_bytes(canonical_json_bytes({**signed.payload_dict(), "signature": sig}))
        self._records[ev_id] = signed
        self._ledger.append(
            "EVIDENCE_CREATED",
            actor_id,
            ev_id,
            f"pub-{ev_id}",
            {"component_id": component.declaration.component_id, "digest": artifact.content_digest},
        )
        return signed

    def invalidate_for_component(self, component_id: str, new_digest: str, actor_id: str) -> None:
        for ev_id, rec in list(self._records.items()):
            if (
                rec.component_id == component_id
                and rec.status == EvidenceStatus.PASS
                and rec.artifact_digest != new_digest
            ):
                invalidated = EvidenceContract(
                    **{**rec.__dict__, "status": EvidenceStatus.INVALIDATED}
                )
                self._records[ev_id] = invalidated
                self._ledger.append(
                    "EVIDENCE_INVALIDATED",
                    actor_id,
                    ev_id,
                    f"inv-{uuid.uuid4().hex[:8]}",
                    {"reason": "artifact_digest_changed", "new_digest": new_digest},
                )

    def get(self, evidence_id: str) -> EvidenceContract | None:
        return self._records.get(evidence_id)

    def list_evidence(self, component_id: str) -> list[EvidenceContract]:
        return [r for r in self._records.values() if r.component_id == component_id]


class UiGateway:
    """Fronteira de apresentação (P7) sem autoridade direta de segurança ou escrita."""

    def __init__(self, platform: FoundryPlatform) -> None:
        self._platform = platform

    def list_laboratories(self) -> list[dict[str, str]]:
        return [
            {"lab_id": e.lab_id, "name": e.name, "class": e.lab_class}
            for e in CANONICAL_LABS.values()
        ]

    def export_p7_snapshot(self) -> dict[str, Any]:
        """Exporta snapshot determinístico somente-leitura para a superfície USF P7.

        Preserva estritamente `Sem autoridade de segurança`, `USF-FND-003`,
        `Freeze Gate: NOT_AUTHORIZED` e `ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED`.
        """
        components = [
            {
                "project_id": record.project_id,
                "component_id": record.declaration.component_id,
                "lab_id": record.declaration.lab_id,
                "version": record.declaration.version,
                "lifecycle_state": record.lifecycle_state.value,
                "declaration_digest": record.declaration.digest(),
                "current_artifact_digest": record.current_artifact_digest,
                "verified_capabilities": list(record.verified_capabilities),
            }
            for (_, _), record in sorted(self._platform._components.items())
        ]
        payload = {
            "schema_version": USF_P7_BRIDGE_SCHEMA_VERSION,
            "ui_authority": USF_NO_SECURITY_AUTHORITY_LABEL,
            "authority_engine": USF_POLICY_ENGINE_ID,
            "freeze_gate": USF_FREEZE_GATE_STATUS,
            "original_rc4_source_127ed848": ORIGINAL_RC4_SOURCE_127ED848_STATUS,
            "canonical_labs_count": len(CANONICAL_LABS),
            "canonical_labs": self.list_laboratories(),
            "workspaces_count": len(self._platform._workspaces),
            "projects_count": len(self._platform._projects),
            "components_count": len(components),
            "components": components,
            "connections_count": len(self._platform._connections),
            "event_ledger": {
                "total_events": len(self._platform.event_ledger.list_events()),
                "chain_valid": self._platform.event_ledger.verify_chain(),
            },
        }
        return {**payload, "snapshot_digest": canonical_digest(payload)}

    def request_promotion(
        self,
        project_id: str,
        component_id: str,
        target_state: ComponentLifecycleState,
        principal_id: str,
        evidence_id: str,
    ) -> ComponentRecord:
        # UI nunca altera estado diretamente; delega estritamente ao backend com política e evidência
        return self._platform.promote_component(
            project_id=project_id,
            component_id=component_id,
            target_state=target_state,
            evidence_id=evidence_id,
            principal_id=principal_id,
        )


class FoundryPlatform:
    """Fachada integradora da plataforma USF (F1–F5)."""

    def __init__(self, root_dir: Path | str) -> None:
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.event_ledger = EventLedger()
        self.policy_engine = PolicyEngine(self.event_ledger)
        self.artifact_registry = ArtifactRegistry(self.root_dir / "cas", self.event_ledger)
        self.execution_broker = ExecutionBroker(
            self.root_dir / "labs_fs",
            self.policy_engine,
            self.artifact_registry,
            self.event_ledger,
        )
        self.evidence_service = EvidenceService(self.root_dir / "evidence", self.event_ledger)
        self.ui_gateway = UiGateway(self)

        self._workspaces: dict[str, WorkspaceRecord] = {}
        self._projects: dict[str, ProjectRecord] = {}
        self._components: dict[tuple[str, str], ComponentRecord] = {}
        self._connections: list[ConnectionRecord] = []

    def lab_fs_root(self, lab_id: str) -> Path:
        return self.execution_broker.lab_fs_root(lab_id)

    def grant_policy(self, policy: ComponentPolicy) -> None:
        self.policy_engine.grant_policy(policy)

    def revoke_credential(self, principal_id: str, reason: str) -> None:
        self.policy_engine.revoke_credential(principal_id, reason)

    def create_workspace(self, name: str, actor_id: str) -> WorkspaceRecord:
        ws = WorkspaceRecord(
            workspace_id=f"ws-{uuid.uuid4().hex[:10]}",
            name=name,
            created_at=_utc_now_iso(),
        )
        self._workspaces[ws.workspace_id] = ws
        return ws

    def create_project(self, workspace_id: str, name: str, actor_id: str) -> ProjectRecord:
        if workspace_id not in self._workspaces:
            raise UsfError(ErrorCode.INVALID_INPUT, f"Workspace inexistente: {workspace_id}")
        proj = ProjectRecord(
            project_id=f"proj-{uuid.uuid4().hex[:10]}",
            workspace_id=workspace_id,
            name=name,
            created_at=_utc_now_iso(),
        )
        self._projects[proj.project_id] = proj
        self.event_ledger.append(
            "PROJECT_CREATED",
            actor_id,
            proj.project_id,
            f"proj-create-{proj.project_id}",
            {"name": name, "workspace_id": workspace_id},
        )
        return proj

    def register_component(
        self, project_id: str, declaration: ComponentDeclaration, actor_id: str
    ) -> ComponentRecord:
        if project_id not in self._projects:
            raise UsfError(ErrorCode.INVALID_INPUT, f"Projeto inexistente: {project_id}")
        if not declaration.component_id.strip():
            raise UsfError(ErrorCode.INVALID_INPUT, "component_id obrigatório (UCC-NEG-001).")
        if declaration.lab_id not in CANONICAL_LABS:
            raise UsfError(
                ErrorCode.INVALID_INPUT,
                f"lab_id {declaration.lab_id!r} não pertence ao catálogo canônico LAB-01..LAB-25.",
            )
        key = (project_id, declaration.component_id)
        if key in self._components:
            raise UsfError(
                ErrorCode.STATE_CONFLICT,
                f"Componente duplicado {declaration.component_id!r} (UCC-NEG-002).",
            )

        # Capacidades declaradas NUNCA são promovidas automaticamente a verificadas (UCC-NEG-004)
        record = ComponentRecord(
            project_id=project_id,
            declaration=declaration,
            lifecycle_state=ComponentLifecycleState.SPECIFIED,
            verified_capabilities=(),
        )
        self._components[key] = record
        self.event_ledger.append(
            "COMPONENT_REGISTERED",
            actor_id,
            declaration.component_id,
            f"reg-{uuid.uuid4().hex[:8]}",
            {"declaration_digest": declaration.digest(), "lab_id": declaration.lab_id},
        )
        return record

    def get_component(self, project_id: str, component_id: str) -> ComponentRecord:
        key = (project_id, component_id)
        if key not in self._components:
            raise UsfError(ErrorCode.INVALID_INPUT, f"Componente inexistente: {component_id}")
        return self._components[key]

    def revoke_component(
        self, project_id: str, component_id: str, reason: str, actor_id: str
    ) -> ComponentRecord:
        comp = self.get_component(project_id, component_id)
        comp.lifecycle_state = ComponentLifecycleState.REVOKED
        comp.revocation_reason = reason
        self.event_ledger.append(
            "COMPONENT_REVOKED",
            actor_id,
            component_id,
            f"rev-{uuid.uuid4().hex[:8]}",
            {"reason": reason},
        )
        return comp

    def resolve_dependencies(self, project_id: str, root_component_id: str) -> list[str]:
        """Resolve grafo de dependências como DAG, rejeitando ciclos e dependências revogadas."""
        visited: set[str] = set()
        visiting: set[str] = set()
        order: list[str] = []

        def _dfs(comp_id: str) -> None:
            if comp_id in visiting:
                raise UsfError(
                    ErrorCode.DEPENDENCY_CONFLICT,
                    f"Ciclo obrigatório de dependência detectado envolvendo {comp_id!r}.",
                )
            if comp_id in visited:
                return
            comp = self.get_component(project_id, comp_id)
            if comp.lifecycle_state == ComponentLifecycleState.REVOKED:
                raise UsfError(
                    ErrorCode.DEPENDENCY_CONFLICT,
                    f"Dependência revogada não pode ser utilizada: {comp_id!r}.",
                )
            visiting.add(comp_id)
            for dep in comp.declaration.dependencies:
                _dfs(dep.target_component_id)
            visiting.remove(comp_id)
            visited.add(comp_id)
            order.append(comp_id)

        _dfs(root_component_id)
        return order

    def connect_components(
        self,
        project_id: str,
        source_component_id: str,
        source_port: str,
        target_component_id: str,
        target_port: str,
        principal_id: str,
    ) -> ConnectionRecord:
        src_comp = self.get_component(project_id, source_component_id)
        dst_comp = self.get_component(project_id, target_component_id)

        src_pc = next(
            (
                p
                for p in src_comp.declaration.ports
                if p.port_name == source_port and p.direction == "output"
            ),
            None,
        )
        dst_pc = next(
            (
                p
                for p in dst_comp.declaration.ports
                if p.port_name == target_port and p.direction == "input"
            ),
            None,
        )
        if src_pc is None or dst_pc is None:
            raise UsfError(ErrorCode.CONTRACT_MISMATCH, "Porta de origem ou destino inexistente.")
        if src_pc.schema_id != dst_pc.schema_id or src_pc.schema_version != dst_pc.schema_version:
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                f"Schemas incompatíveis: {src_pc.schema_id}@{src_pc.schema_version} != "
                f"{dst_pc.schema_id}@{dst_pc.schema_version}",
            )

        decision = self.policy_engine.evaluate(
            principal_id=principal_id,
            action="connection.create",
            resource=f"{source_component_id}:{source_port}->{target_component_id}:{target_port}",
        )
        if not decision.allowed:
            raise UsfError(ErrorCode.POLICY_DENIED, decision.reason)

        conn = ConnectionRecord(
            connection_id=f"conn-{uuid.uuid4().hex[:10]}",
            source_component_id=source_component_id,
            source_port=source_port,
            target_component_id=target_component_id,
            target_port=target_port,
            schema_id=src_pc.schema_id,
            schema_version=src_pc.schema_version,
            authorized=True,
        )
        self._connections.append(conn)
        return conn

    def build_artifact(
        self,
        project_id: str,
        component_id: str,
        payload_bytes: bytes,
        inputs_meta: dict[str, Any],
        toolchain_id: str,
        principal_id: str,
        operation_id: str,
    ) -> ArtifactContract:
        comp = self.get_component(project_id, component_id)
        # Resolve dependências antes do build (bloqueia ciclos e revogadas)
        self.resolve_dependencies(project_id, component_id)

        decision = self.policy_engine.evaluate(
            principal_id=principal_id,
            action="build.execute",
            resource=component_id,
            lab_id=comp.declaration.lab_id,
        )
        if not decision.allowed:
            raise UsfError(ErrorCode.POLICY_DENIED, decision.reason)

        inputs_digest = canonical_digest(inputs_meta)
        artifact = self.artifact_registry.register(
            component_id=component_id,
            component_version=comp.declaration.version,
            lab_id=comp.declaration.lab_id,
            payload_bytes=payload_bytes,
            inputs_digest=inputs_digest,
            toolchain_id=toolchain_id,
            actor_id=principal_id,
            operation_id=operation_id,
        )
        comp.current_artifact_digest = artifact.content_digest
        # Invalida evidências antigas ao mudar artefato/digest (TH-18 / ADV-09)
        self.evidence_service.invalidate_for_component(
            component_id=component_id,
            new_digest=artifact.content_digest,
            actor_id=principal_id,
        )
        return artifact

    def execute_artifact(
        self,
        project_id: str,
        artifact_id: str,
        principal_id: str,
        operation_id: str,
        runner: Callable[[bytes, ResourceQuota], Any],
    ) -> ExecutionRecord:
        meta = self.artifact_registry.get_metadata(artifact_id)
        comp = self.get_component(project_id, meta.component_id)
        return self.execution_broker.execute(
            project_id=project_id,
            artifact_id=artifact_id,
            component=comp,
            principal_id=principal_id,
            operation_id=operation_id,
            runner=runner,
        )

    def publish_evidence(
        self,
        project_id: str,
        component_id: str,
        artifact_id: str,
        environment_id: str,
        execution_mode: str,
        test_suite_id: str,
        test_run_id: str,
        status: EvidenceStatus,
        executor_id: str,
        verifier_id: str,
        limitations: tuple[str, ...],
        principal_id: str,
    ) -> EvidenceContract:
        comp = self.get_component(project_id, component_id)
        artifact = self.artifact_registry.get_metadata(artifact_id)
        decision = self.policy_engine.evaluate(
            principal_id=principal_id,
            action="evidence.publish",
            resource=component_id,
            lab_id=comp.declaration.lab_id,
        )
        if not decision.allowed:
            raise UsfError(ErrorCode.POLICY_DENIED, decision.reason)

        return self.evidence_service.publish(
            component=comp,
            artifact=artifact,
            environment_id=environment_id,
            execution_mode=execution_mode,
            test_suite_id=test_suite_id,
            test_run_id=test_run_id,
            status=status,
            executor_id=executor_id,
            verifier_id=verifier_id,
            limitations=limitations,
            actor_id=principal_id,
        )

    def advance_lifecycle(
        self,
        project_id: str,
        component_id: str,
        target_state: ComponentLifecycleState,
        principal_id: str,
    ) -> ComponentRecord:
        if target_state in (ComponentLifecycleState.VERIFIED, ComponentLifecycleState.HOMOLOGATED):
            raise UsfError(
                ErrorCode.EVIDENCE_INVALID,
                "Promoção para VERIFIED/HOMOLOGATED exige promote_component() com evidência válida.",
            )
        comp = self.get_component(project_id, component_id)
        allowed = ALLOWED_LIFECYCLE_TRANSITIONS.get(comp.lifecycle_state, frozenset())
        if target_state not in allowed:
            raise UsfError(
                ErrorCode.STATE_CONFLICT,
                f"Transição inválida: {comp.lifecycle_state.value} -> {target_state.value}",
            )
        comp.lifecycle_state = target_state
        return comp

    def promote_component(
        self,
        project_id: str,
        component_id: str,
        target_state: ComponentLifecycleState,
        evidence_id: str,
        principal_id: str,
    ) -> ComponentRecord:
        comp = self.get_component(project_id, component_id)
        decision = self.policy_engine.evaluate(
            principal_id=principal_id,
            action="component.promote",
            resource=component_id,
            lab_id=comp.declaration.lab_id,
        )
        if not decision.allowed:
            raise UsfError(ErrorCode.POLICY_DENIED, decision.reason)

        ev = self.evidence_service.get(evidence_id)
        if ev is None:
            raise UsfError(
                ErrorCode.EVIDENCE_INVALID,
                f"Promoção bloqueada: evidência {evidence_id!r} não encontrada (ADV-08).",
            )
        if ev.status != EvidenceStatus.PASS:
            raise UsfError(
                ErrorCode.EVIDENCE_INVALID,
                f"Promoção bloqueada: evidência {evidence_id!r} está em estado {ev.status.value}.",
            )
        if not self.evidence_service.verify_signature(ev):
            raise UsfError(
                ErrorCode.EVIDENCE_INVALID,
                f"Promoção bloqueada: assinatura inválida na evidência {evidence_id!r}.",
            )
        if ev.component_id != component_id or ev.artifact_digest != comp.current_artifact_digest:
            raise UsfError(
                ErrorCode.EVIDENCE_INVALID,
                "Promoção bloqueada: evidência não corresponde ao digest atual do artefato (ADV-09).",
            )

        allowed = ALLOWED_LIFECYCLE_TRANSITIONS.get(comp.lifecycle_state, frozenset())
        if target_state not in allowed:
            raise UsfError(
                ErrorCode.STATE_CONFLICT,
                f"Transição inválida: {comp.lifecycle_state.value} -> {target_state.value}",
            )
        comp.lifecycle_state = target_state
        comp.verified_capabilities = comp.declaration.declared_capabilities
        self.event_ledger.append(
            "COMPONENT_PROMOTED",
            principal_id,
            component_id,
            f"promote-{uuid.uuid4().hex[:8]}",
            {"target_state": target_state.value, "evidence_id": evidence_id},
        )
        return comp
