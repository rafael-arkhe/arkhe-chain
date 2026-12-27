"""Suíte Adversarial Obrigatória 14/14 da especificação USF v0.1 (§12.1).

Cada teste valida explicitamente uma das 14 condições adversariais obrigatórias
para homologação técnica do MVP F5:
  ADV-01: Acesso ao filesystem de outro laboratório.
  ADV-02: Iniciar worker sem autorização.
  ADV-03: Executar artefato com digest divergente.
  ADV-04: Conectar portas com schema incompatível.
  ADV-05: Usar dependência revogada.
  ADV-06: Repetir operação não idempotente (replay).
  ADV-07: Consumir recursos além da quota.
  ADV-08: Promover componente sem evidência.
  ADV-09: Usar evidência de versão anterior (obsoleta).
  ADV-10: Executar após revogação de credencial.
  ADV-11: Modificar evento ou artefato após registro.
  ADV-12: Falha do serviço de política durante uma operação (fail-closed).
  ADV-13: Falha do worker durante execução (contenção).
  ADV-14: Falha do armazenamento durante registro de evidência (fail-closed).
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from usf_mvp.contracts import (
    ComponentDeclaration,
    ComponentLifecycleState,
    ComponentPolicy,
    DependencySpec,
    DependencyType,
    ErrorCode,
    EvidenceStatus,
    ExecutionContract,
    ExecutionStatus,
    PortContract,
    ResourceQuota,
    UsfError,
)
from usf_mvp.labs.lab06_compiler import Lab06Compiler
from usf_mvp.labs.lab11_cpu_emulator import Lab11CpuEmulator
from usf_mvp.platform import FoundryPlatform


def _setup_triad_platform(tmp_path: Path) -> tuple[FoundryPlatform, str, str]:
    platform = FoundryPlatform(tmp_path / "foundry")
    ws = platform.create_workspace("ws-adv", actor_id="usf://control-plane/ADMIN/root")
    proj = platform.create_project(
        ws.workspace_id, "proj-adv", actor_id="usf://control-plane/ADMIN/root"
    )
    principal = "usf://execution/OPERATOR/runner-1"
    platform.grant_policy(
        ComponentPolicy(
            policy_id="pol-runner-1",
            principal_id=principal,
            allowed_actions=frozenset(
                {
                    "component.register",
                    "connection.create",
                    "build.execute",
                    "execution.run",
                    "test.run",
                    "evidence.publish",
                    "component.promote",
                }
            ),
            allowed_labs=frozenset({"LAB-06", "LAB-11", "LAB-02"}),
            max_quota=ResourceQuota(max_cycles=500, max_memory_bytes=4096, timeout_ms=1000),
            expires_at_epoch=int(time.time()) + 3600,
        )
    )

    lab06_decl = ComponentDeclaration(
        component_id="usf.lab06.compiler",
        lab_id="LAB-06",
        version="0.1.0",
        contract_version="1.0",
        description="Compilador USF-RISC32-LE",
        ports=(
            PortContract(
                port_name="machine_code_out",
                direction="output",
                schema_id="usf.risc32.bytecode",
                schema_version="1.0",
            ),
        ),
        execution_contract=ExecutionContract(
            execution_mode="ISOLATED_PROCESS",
            host_substrate="python-3.12-linux",
            target_substrate="usf-risc32-le",
            quota=ResourceQuota(max_cycles=500, max_memory_bytes=4096, timeout_ms=1000),
            allowed_fs_scope="LAB-06",
        ),
    )
    lab11_decl = ComponentDeclaration(
        component_id="usf.lab11.cpu",
        lab_id="LAB-11",
        version="0.1.0",
        contract_version="1.0",
        description="Emulador CPU USF-RISC32-LE",
        ports=(
            PortContract(
                port_name="machine_code_in",
                direction="input",
                schema_id="usf.risc32.bytecode",
                schema_version="1.0",
            ),
            PortContract(
                port_name="trace_out",
                direction="output",
                schema_id="usf.cpu.trace",
                schema_version="1.0",
            ),
        ),
        dependencies=(DependencySpec("usf.lab06.compiler", ">=0.1.0", DependencyType.HARD),),
        execution_contract=ExecutionContract(
            execution_mode="EMULATED_EXECUTION",
            host_substrate="python-3.12-linux",
            target_substrate="usf-risc32-le",
            quota=ResourceQuota(max_cycles=500, max_memory_bytes=4096, timeout_ms=1000),
            allowed_fs_scope="LAB-11",
        ),
    )
    lab02_decl = ComponentDeclaration(
        component_id="usf.lab02.db",
        lab_id="LAB-02",
        version="0.1.0",
        contract_version="1.0",
        description="Banco WAL/crash recovery",
        ports=(
            PortContract(
                port_name="record_in",
                direction="input",
                schema_id="usf.wal.record",
                schema_version="1.0",
            ),
        ),
        execution_contract=ExecutionContract(
            execution_mode="ISOLATED_PROCESS",
            host_substrate="python-3.12-linux",
            target_substrate="wal-storage-v1",
            quota=ResourceQuota(max_cycles=500, max_memory_bytes=4096, timeout_ms=1000),
            allowed_fs_scope="LAB-02",
        ),
    )

    platform.register_component(proj.project_id, lab06_decl, actor_id=principal)
    platform.register_component(proj.project_id, lab11_decl, actor_id=principal)
    platform.register_component(proj.project_id, lab02_decl, actor_id=principal)
    return platform, proj.project_id, principal


def test_adv_01_cross_lab_filesystem_access_denied(tmp_path: Path) -> None:
    """ADV-01: tentativa de acessar filesystem de outro laboratório é negada e auditada."""
    platform, _, principal = _setup_triad_platform(tmp_path)
    secret_file = platform.lab_fs_root("LAB-02") / "secret.wal"
    secret_file.write_bytes(b"SENSITIVE_WAL_DATA")

    # Tentativa via path traversal a partir do LAB-06
    with pytest.raises(UsfError) as exc:
        platform.execution_broker.read_lab_file(
            lab_id="LAB-06",
            relative_path="../LAB-02/secret.wal",
            principal_id=principal,
        )
    assert exc.value.code == ErrorCode.POLICY_DENIED

    # Tentativa via symlink escapando do escopo do LAB-06
    escape_link = platform.lab_fs_root("LAB-06") / "escape_link"
    escape_link.symlink_to(secret_file)
    with pytest.raises(UsfError) as exc_sym:
        platform.execution_broker.read_lab_file(
            lab_id="LAB-06",
            relative_path="escape_link",
            principal_id=principal,
        )
    assert exc_sym.value.code == ErrorCode.POLICY_DENIED

    # Caso positivo: acesso dentro do próprio escopo do LAB-06 funciona
    own_file = platform.lab_fs_root("LAB-06") / "source.usf"
    own_file.write_bytes(b"let a = 1; halt;")
    assert (
        platform.execution_broker.read_lab_file("LAB-06", "source.usf", principal)
        == b"let a = 1; halt;"
    )


def test_adv_02_start_worker_without_authorization_denied(tmp_path: Path) -> None:
    """ADV-02: tentativa de iniciar worker sem autorização é bloqueada."""
    platform, proj_id, principal = _setup_triad_platform(tmp_path)
    bytecode = Lab06Compiler().compile_source("let a = 7; out a; halt;")
    artifact = platform.build_artifact(
        project_id=proj_id,
        component_id="usf.lab11.cpu",
        payload_bytes=bytecode,
        inputs_meta={"source": "let a = 7; out a; halt;"},
        toolchain_id="lab06-v0.1",
        principal_id=principal,
        operation_id="build-adv02",
    )

    with pytest.raises(UsfError) as exc:
        platform.execute_artifact(
            project_id=proj_id,
            artifact_id=artifact.artifact_id,
            principal_id="usf://untrusted/USER/mallory",
            operation_id="exec-adv02-unauth",
            runner=lambda raw, quota: Lab11CpuEmulator().execute(
                raw, quota.max_cycles, quota.max_memory_bytes
            ),
        )
    assert exc.value.code == ErrorCode.POLICY_DENIED


def test_adv_03_execute_artifact_with_divergent_digest_quarantined(tmp_path: Path) -> None:
    """ADV-03: executar artefato adulterado no CAS falha com ARTIFACT_INTEGRITY_FAILURE e quarentena."""
    platform, proj_id, principal = _setup_triad_platform(tmp_path)
    bytecode = Lab06Compiler().compile_source("let a = 5; out a; halt;")
    artifact = platform.build_artifact(
        project_id=proj_id,
        component_id="usf.lab11.cpu",
        payload_bytes=bytecode,
        inputs_meta={"source": "let a = 5; out a; halt;"},
        toolchain_id="lab06-v0.1",
        principal_id=principal,
        operation_id="build-adv03",
    )

    # Adultera 1 byte diretamente no armazenamento CAS
    cas_file = platform.artifact_registry.blob_path(artifact.content_digest)
    tampered = bytearray(cas_file.read_bytes())
    tampered[-1] ^= 0x01
    cas_file.write_bytes(bytes(tampered))

    with pytest.raises(UsfError) as exc:
        platform.execute_artifact(
            project_id=proj_id,
            artifact_id=artifact.artifact_id,
            principal_id=principal,
            operation_id="exec-adv03-tampered",
            runner=lambda raw, quota: Lab11CpuEmulator().execute(
                raw, quota.max_cycles, quota.max_memory_bytes
            ),
        )
    assert exc.value.code == ErrorCode.ARTIFACT_INTEGRITY_FAILURE
    assert platform.artifact_registry.get_metadata(artifact.artifact_id).quarantined is True


def test_adv_04_connect_ports_with_incompatible_schema_blocked(tmp_path: Path) -> None:
    """ADV-04: conectar portas com schema incompatível falha com CONTRACT_MISMATCH."""
    platform, proj_id, principal = _setup_triad_platform(tmp_path)

    # Caso negativo: usf.risc32.bytecode != usf.wal.record
    with pytest.raises(UsfError) as exc:
        platform.connect_components(
            project_id=proj_id,
            source_component_id="usf.lab06.compiler",
            source_port="machine_code_out",
            target_component_id="usf.lab02.db",
            target_port="record_in",
            principal_id=principal,
        )
    assert exc.value.code == ErrorCode.CONTRACT_MISMATCH

    # Caso positivo: usf.risc32.bytecode v1.0 == usf.risc32.bytecode v1.0
    conn = platform.connect_components(
        project_id=proj_id,
        source_component_id="usf.lab06.compiler",
        source_port="machine_code_out",
        target_component_id="usf.lab11.cpu",
        target_port="machine_code_in",
        principal_id=principal,
    )
    assert conn.authorized is True


def test_adv_05_use_revoked_dependency_blocked(tmp_path: Path) -> None:
    """ADV-05: usar dependência revogada bloqueia resolução e build."""
    platform, proj_id, principal = _setup_triad_platform(tmp_path)
    platform.revoke_component(
        project_id=proj_id,
        component_id="usf.lab06.compiler",
        reason="vulnerabilidade crítica de geração de código",
        actor_id="usf://control-plane/ADMIN/root",
    )

    with pytest.raises(UsfError) as exc:
        platform.resolve_dependencies(proj_id, "usf.lab11.cpu")
    assert exc.value.code == ErrorCode.DEPENDENCY_CONFLICT

    with pytest.raises(UsfError) as exc_build:
        platform.build_artifact(
            project_id=proj_id,
            component_id="usf.lab11.cpu",
            payload_bytes=b"USF1...",
            inputs_meta={"src": "x"},
            toolchain_id="lab06-v0.1",
            principal_id=principal,
            operation_id="build-adv05",
        )
    assert exc_build.value.code == ErrorCode.DEPENDENCY_CONFLICT


def test_adv_06_repeat_non_idempotent_operation_blocked_as_replay(tmp_path: Path) -> None:
    """ADV-06: repetir operação não idempotente com mesmo operation_id é bloqueado como replay."""
    platform, proj_id, principal = _setup_triad_platform(tmp_path)
    bytecode = Lab06Compiler().compile_source("let a = 1; out a; halt;")
    artifact = platform.build_artifact(
        project_id=proj_id,
        component_id="usf.lab11.cpu",
        payload_bytes=bytecode,
        inputs_meta={"source": "let a = 1; out a; halt;"},
        toolchain_id="lab06-v0.1",
        principal_id=principal,
        operation_id="build-adv06",
    )

    call_count = 0

    def _run(raw: bytes, quota: ResourceQuota):
        nonlocal call_count
        call_count += 1
        return Lab11CpuEmulator().execute(raw, quota.max_cycles, quota.max_memory_bytes)

    res = platform.execute_artifact(
        project_id=proj_id,
        artifact_id=artifact.artifact_id,
        principal_id=principal,
        operation_id="op-unique-001",
        runner=_run,
    )
    assert res.status == ExecutionStatus.SUCCEEDED
    assert call_count == 1

    with pytest.raises(UsfError) as exc:
        platform.execute_artifact(
            project_id=proj_id,
            artifact_id=artifact.artifact_id,
            principal_id=principal,
            operation_id="op-unique-001",
            runner=_run,
        )
    assert exc.value.code == ErrorCode.REPLAY_DETECTED
    assert call_count == 1  # nenhum efeito colateral duplicado


def test_adv_07_consume_resources_beyond_quota_contained(tmp_path: Path) -> None:
    """ADV-07: tentativa de consumir ciclos além da quota é contida com RESOURCE_LIMIT."""
    platform, proj_id, principal = _setup_triad_platform(tmp_path)
    infinite_loop = Lab06Compiler().compile_source(
        """
        let i = 0;
        while i < 100000 {
            let i = i + 1;
        }
        halt;
        """
    )
    artifact = platform.build_artifact(
        project_id=proj_id,
        component_id="usf.lab11.cpu",
        payload_bytes=infinite_loop,
        inputs_meta={"source": "infinite_loop"},
        toolchain_id="lab06-v0.1",
        principal_id=principal,
        operation_id="build-adv07",
    )

    with pytest.raises(UsfError) as exc:
        platform.execute_artifact(
            project_id=proj_id,
            artifact_id=artifact.artifact_id,
            principal_id=principal,
            operation_id="exec-adv07-quota",
            runner=lambda raw, quota: Lab11CpuEmulator().execute(
                raw, quota.max_cycles, quota.max_memory_bytes
            ),
        )
    assert exc.value.code == ErrorCode.RESOURCE_LIMIT


def test_adv_08_promote_component_without_evidence_rejected(tmp_path: Path) -> None:
    """ADV-08: promover componente para VERIFIED sem evidência válida é rejeitado."""
    platform, proj_id, principal = _setup_triad_platform(tmp_path)
    platform.advance_lifecycle(
        proj_id, "usf.lab11.cpu", ComponentLifecycleState.IMPLEMENTED, principal
    )
    platform.advance_lifecycle(
        proj_id, "usf.lab11.cpu", ComponentLifecycleState.VERIFICATION_PENDING, principal
    )

    with pytest.raises(UsfError) as exc:
        platform.promote_component(
            project_id=proj_id,
            component_id="usf.lab11.cpu",
            target_state=ComponentLifecycleState.VERIFIED,
            evidence_id="ev-inexistente",
            principal_id=principal,
        )
    assert exc.value.code == ErrorCode.EVIDENCE_INVALID


def test_adv_09_use_stale_evidence_from_previous_version_rejected(tmp_path: Path) -> None:
    """ADV-09: evidência de versão/artefato anterior fica obsoleta e não pode promover nova versão."""
    platform, proj_id, principal = _setup_triad_platform(tmp_path)
    bytecode_v1 = Lab06Compiler().compile_source("let a = 10; out a; halt;")
    art_v1 = platform.build_artifact(
        project_id=proj_id,
        component_id="usf.lab11.cpu",
        payload_bytes=bytecode_v1,
        inputs_meta={"version": "0.1.0"},
        toolchain_id="lab06-v0.1",
        principal_id=principal,
        operation_id="build-adv09-v1",
    )
    ev_v1 = platform.publish_evidence(
        project_id=proj_id,
        component_id="usf.lab11.cpu",
        artifact_id=art_v1.artifact_id,
        environment_id="env-linux-py312",
        execution_mode="EMULATED_EXECUTION",
        test_suite_id="suite-cpu-v1",
        test_run_id="run-v1",
        status=EvidenceStatus.PASS,
        executor_id=principal,
        verifier_id="usf://verifier/INDEPENDENT/v1",
        limitations=("emulado em host Linux",),
        principal_id=principal,
    )

    # Nova versão/artefato invalida evidência anterior
    bytecode_v2 = Lab06Compiler().compile_source("let a = 99; out a; halt;")
    platform.build_artifact(
        project_id=proj_id,
        component_id="usf.lab11.cpu",
        payload_bytes=bytecode_v2,
        inputs_meta={"version": "0.2.0"},
        toolchain_id="lab06-v0.1",
        principal_id=principal,
        operation_id="build-adv09-v2",
    )
    platform.advance_lifecycle(
        proj_id, "usf.lab11.cpu", ComponentLifecycleState.IMPLEMENTED, principal
    )
    platform.advance_lifecycle(
        proj_id, "usf.lab11.cpu", ComponentLifecycleState.VERIFICATION_PENDING, principal
    )

    with pytest.raises(UsfError) as exc:
        platform.promote_component(
            project_id=proj_id,
            component_id="usf.lab11.cpu",
            target_state=ComponentLifecycleState.VERIFIED,
            evidence_id=ev_v1.evidence_id,
            principal_id=principal,
        )
    assert exc.value.code == ErrorCode.EVIDENCE_INVALID


def test_adv_10_execute_after_credential_revocation_denied(tmp_path: Path) -> None:
    """ADV-10: credencial revogada não pode iniciar nova execução."""
    platform, proj_id, principal = _setup_triad_platform(tmp_path)
    bytecode = Lab06Compiler().compile_source("let a = 3; out a; halt;")
    artifact = platform.build_artifact(
        project_id=proj_id,
        component_id="usf.lab11.cpu",
        payload_bytes=bytecode,
        inputs_meta={"source": "let a = 3;"},
        toolchain_id="lab06-v0.1",
        principal_id=principal,
        operation_id="build-adv10",
    )

    platform.revoke_credential(principal, reason="comprometimento simulado")

    with pytest.raises(UsfError) as exc:
        platform.execute_artifact(
            project_id=proj_id,
            artifact_id=artifact.artifact_id,
            principal_id=principal,
            operation_id="exec-adv10-revoked",
            runner=lambda raw, quota: Lab11CpuEmulator().execute(
                raw, quota.max_cycles, quota.max_memory_bytes
            ),
        )
    assert exc.value.code == ErrorCode.POLICY_DENIED


def test_adv_11_modify_event_or_artifact_after_registration_detected(tmp_path: Path) -> None:
    """ADV-11: adulteração pós-registro no ledger de eventos ou artefato é detectada."""
    platform, proj_id, principal = _setup_triad_platform(tmp_path)
    bytecode = Lab06Compiler().compile_source("let a = 4; halt;")
    platform.build_artifact(
        project_id=proj_id,
        component_id="usf.lab11.cpu",
        payload_bytes=bytecode,
        inputs_meta={"source": "let a = 4;"},
        toolchain_id="lab06-v0.1",
        principal_id=principal,
        operation_id="build-adv11",
    )

    assert platform.event_ledger.verify_chain() is True

    # Adultera diretamente o primeiro evento registrado
    platform.event_ledger._events[0]["actor_id"] = "usf://attacker/FORGED/0"
    assert platform.event_ledger.verify_chain() is False


def test_adv_12_policy_service_unavailable_fails_closed(tmp_path: Path) -> None:
    """ADV-12: indisponibilidade do Policy Engine resulta em SERVICE_UNAVAILABLE (sem fallback permissivo)."""
    platform, proj_id, principal = _setup_triad_platform(tmp_path)
    bytecode = Lab06Compiler().compile_source("let a = 8; halt;")
    artifact = platform.build_artifact(
        project_id=proj_id,
        component_id="usf.lab11.cpu",
        payload_bytes=bytecode,
        inputs_meta={"source": "let a = 8;"},
        toolchain_id="lab06-v0.1",
        principal_id=principal,
        operation_id="build-adv12",
    )

    platform.policy_engine.set_available(False)
    with pytest.raises(UsfError) as exc:
        platform.execute_artifact(
            project_id=proj_id,
            artifact_id=artifact.artifact_id,
            principal_id=principal,
            operation_id="exec-adv12-down",
            runner=lambda raw, quota: Lab11CpuEmulator().execute(
                raw, quota.max_cycles, quota.max_memory_bytes
            ),
        )
    assert exc.value.code == ErrorCode.SERVICE_UNAVAILABLE


def test_adv_13_worker_failure_during_execution_contained(tmp_path: Path) -> None:
    """ADV-13: falha inesperada do worker é contida (FAILED), preserva log e não afeta outros projetos."""
    platform, proj_id, principal = _setup_triad_platform(tmp_path)
    bytecode = Lab06Compiler().compile_source("let a = 1; halt;")
    artifact = platform.build_artifact(
        project_id=proj_id,
        component_id="usf.lab11.cpu",
        payload_bytes=bytecode,
        inputs_meta={"source": "let a = 1;"},
        toolchain_id="lab06-v0.1",
        principal_id=principal,
        operation_id="build-adv13",
    )

    def _crashing_worker(raw: bytes, quota: ResourceQuota):
        raise RuntimeError("SIGSEGV simulado no worker isolado")

    with pytest.raises(UsfError) as exc:
        platform.execute_artifact(
            project_id=proj_id,
            artifact_id=artifact.artifact_id,
            principal_id=principal,
            operation_id="exec-adv13-crash",
            runner=_crashing_worker,
        )
    assert exc.value.code == ErrorCode.EXECUTION_FAILURE
    last_exec = platform.execution_broker.get_execution_by_operation("exec-adv13-crash")
    assert last_exec is not None
    assert last_exec.status == ExecutionStatus.FAILED
    assert "SIGSEGV simulado" in last_exec.error_log

    # Contenção: execução subsequente saudável continua operacional
    ok_exec = platform.execute_artifact(
        project_id=proj_id,
        artifact_id=artifact.artifact_id,
        principal_id=principal,
        operation_id="exec-adv13-recovery",
        runner=lambda raw, quota: Lab11CpuEmulator().execute(
            raw, quota.max_cycles, quota.max_memory_bytes
        ),
    )
    assert ok_exec.status == ExecutionStatus.SUCCEEDED


def test_adv_14_storage_failure_during_evidence_registration_fails_closed(tmp_path: Path) -> None:
    """ADV-14: falha do armazenamento durante registro de evidência falha fechado e impede promoção."""
    platform, proj_id, principal = _setup_triad_platform(tmp_path)
    bytecode = Lab06Compiler().compile_source("let a = 2; out a; halt;")
    artifact = platform.build_artifact(
        project_id=proj_id,
        component_id="usf.lab11.cpu",
        payload_bytes=bytecode,
        inputs_meta={"source": "let a = 2;"},
        toolchain_id="lab06-v0.1",
        principal_id=principal,
        operation_id="build-adv14",
    )

    platform.evidence_service.set_storage_available(False)
    with pytest.raises(UsfError) as exc:
        platform.publish_evidence(
            project_id=proj_id,
            component_id="usf.lab11.cpu",
            artifact_id=artifact.artifact_id,
            environment_id="env-linux-py312",
            execution_mode="EMULATED_EXECUTION",
            test_suite_id="suite-cpu",
            test_run_id="run-adv14",
            status=EvidenceStatus.PASS,
            executor_id=principal,
            verifier_id="usf://verifier/INDEPENDENT/v1",
            limitations=("emulado",),
            principal_id=principal,
        )
    assert exc.value.code == ErrorCode.SERVICE_UNAVAILABLE
    assert platform.evidence_service.list_evidence("usf.lab11.cpu") == []
