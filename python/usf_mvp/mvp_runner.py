"""Orquestrador ponta a ponta do marco USF MVP F5 (`LAB-06` + `LAB-11` + `LAB-02`).

Executa o fluxo completo especificado na seção §11.2 da arquitetura USF v0.1:
1. Cria workspace, projeto e registra os componentes da tríade (`LAB-06`, `LAB-11`, `LAB-02`);
2. Valida contratos UCC/PC/EC, conecta portas compatíveis e resolve dependências (DAG);
3. Compila programa real via `LAB-06` (Compiler) para bytecode `USF-RISC32-LE` e registra no CAS;
4. Executa o bytecode isoladamente via `ExecutionBroker` no `LAB-11` (CPU Emulator 32-bit LE);
5. Persiste artefato + snapshot de registradores/RAM no `LAB-02` (WAL Database), simula
   queda após transação não confirmada + *torn tail write* e verifica recuperação íntegra;
6. Publica evidência assinada por verificador independente vinculada ao digest do artefato
   e promove o componente para `VERIFIED`.
"""

from __future__ import annotations

import json
import struct
import tempfile
import time
from pathlib import Path
from typing import Any

from usf_mvp.contracts import (
    ComponentDeclaration,
    ComponentLifecycleState,
    ComponentPolicy,
    DependencySpec,
    DependencyType,
    EvidenceStatus,
    ExecutionContract,
    PortContract,
    ResourceQuota,
)
from usf_mvp.labs.lab02_database import WalDatabase
from usf_mvp.labs.lab06_compiler import Lab06Compiler
from usf_mvp.labs.lab11_cpu_emulator import Lab11CpuEmulator
from usf_mvp.platform import FoundryPlatform

DEFAULT_MVP_PROGRAM = """
// Programa de referência MVP F5: exercita 32-bit little-endian, RAM e registradores
let magic = 0x12345678;
let a = 19;
let b = 23;
let sum = a + b;
store [0] = magic;
store [4] = sum;
let loaded_magic = load [0];
let loaded_sum = load [4];
out loaded_magic;
out loaded_sum;
halt;
"""


def run_mvp_f5_triad(workdir: Path | str) -> dict[str, Any]:
    """Executa o pipeline completo F1–F5 integrando LAB-06 -> LAB-11 -> LAB-02."""
    root = Path(workdir)
    platform = FoundryPlatform(root / "foundry")

    admin = "usf://control-plane/ADMIN/root"
    operator = "usf://execution/OPERATOR/mvp-runner"
    verifier = "usf://verifier/INDEPENDENT/usf-auditor-v1"

    ws = platform.create_workspace("usf-mvp-workspace", actor_id=admin)
    proj = platform.create_project(ws.workspace_id, "usf-mvp-f5-triad", actor_id=admin)

    platform.grant_policy(
        ComponentPolicy(
            policy_id="pol-mvp-f5",
            principal_id=operator,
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
            max_quota=ResourceQuota(max_cycles=1000, max_memory_bytes=4096, timeout_ms=2000),
            expires_at_epoch=int(time.time()) + 3600,
        )
    )

    # Registro dos três laboratórios da tríade alternativa
    lab06_decl = ComponentDeclaration(
        component_id="usf.lab06.compiler",
        lab_id="LAB-06",
        version="0.1.0",
        contract_version="1.0",
        description="Compilador determinístico para ISA USF-RISC32-LE",
        ports=(PortContract("machine_code_out", "output", "usf.risc32.bytecode", "1.0"),),
        declared_capabilities=("deterministic_compilation",),
        execution_contract=ExecutionContract(
            execution_mode="ISOLATED_PROCESS",
            host_substrate="python-3.12-linux",
            target_substrate="usf-risc32-le",
            quota=ResourceQuota(max_cycles=1000, max_memory_bytes=4096, timeout_ms=2000),
            allowed_fs_scope="LAB-06",
        ),
    )
    lab11_decl = ComponentDeclaration(
        component_id="usf.lab11.cpu",
        lab_id="LAB-11",
        version="0.1.0",
        contract_version="1.0",
        description="Emulador CPU 32-bit little-endian com 8 registradores",
        ports=(
            PortContract("machine_code_in", "input", "usf.risc32.bytecode", "1.0"),
            PortContract("trace_out", "output", "usf.cpu.trace", "1.0"),
        ),
        dependencies=(DependencySpec("usf.lab06.compiler", ">=0.1.0", DependencyType.HARD),),
        declared_capabilities=("deterministic_execution", "little_endian_32bit"),
        execution_contract=ExecutionContract(
            execution_mode="EMULATED_EXECUTION",
            host_substrate="python-3.12-linux",
            target_substrate="usf-risc32-le",
            quota=ResourceQuota(max_cycles=1000, max_memory_bytes=4096, timeout_ms=2000),
            allowed_fs_scope="LAB-11",
        ),
    )
    lab02_decl = ComponentDeclaration(
        component_id="usf.lab02.db",
        lab_id="LAB-02",
        version="0.1.0",
        contract_version="1.0",
        description="Banco de dados transacional com WAL CRC32 e crash recovery",
        ports=(PortContract("trace_in", "input", "usf.cpu.trace", "1.0"),),
        dependencies=(DependencySpec("usf.lab11.cpu", ">=0.1.0", DependencyType.SOFT),),
        declared_capabilities=("wal_durability", "crash_recovery"),
        execution_contract=ExecutionContract(
            execution_mode="ISOLATED_PROCESS",
            host_substrate="python-3.12-linux",
            target_substrate="wal-storage-v1",
            quota=ResourceQuota(max_cycles=1000, max_memory_bytes=4096, timeout_ms=2000),
            allowed_fs_scope="LAB-02",
        ),
    )

    platform.register_component(proj.project_id, lab06_decl, actor_id=operator)
    platform.register_component(proj.project_id, lab11_decl, actor_id=operator)
    platform.register_component(proj.project_id, lab02_decl, actor_id=operator)

    # Conexões validadas por contrato de porta (PC)
    platform.connect_components(
        proj.project_id,
        "usf.lab06.compiler",
        "machine_code_out",
        "usf.lab11.cpu",
        "machine_code_in",
        principal_id=operator,
    )
    platform.connect_components(
        proj.project_id,
        "usf.lab11.cpu",
        "trace_out",
        "usf.lab02.db",
        "trace_in",
        principal_id=operator,
    )

    dep_order = platform.resolve_dependencies(proj.project_id, "usf.lab02.db")

    # Fase 3: Compilação real via LAB-06 e registro no CAS
    compiler = Lab06Compiler()
    bytecode = compiler.compile_source(DEFAULT_MVP_PROGRAM)
    artifact = platform.build_artifact(
        project_id=proj.project_id,
        component_id="usf.lab11.cpu",
        payload_bytes=bytecode,
        inputs_meta={"source": DEFAULT_MVP_PROGRAM, "compiler": "lab06-v0.1"},
        toolchain_id="lab06-compiler-v0.1",
        principal_id=operator,
        operation_id="build-mvp-f5-001",
    )

    # Fase 4: Execução isolada via ExecutionBroker usando LAB-11
    cpu = Lab11CpuEmulator()
    exec_rec = platform.execute_artifact(
        project_id=proj.project_id,
        artifact_id=artifact.artifact_id,
        principal_id=operator,
        operation_id="exec-mvp-f5-001",
        runner=lambda raw, quota: cpu.execute(raw, quota.max_cycles, quota.max_memory_bytes),
    )

    # Fase 4b: Persistência transacional no LAB-02 + simulação de crash + recuperação WAL
    db_dir = platform.lab_fs_root("LAB-02") / "wal_store"
    db = WalDatabase(db_dir)
    tx_commit = db.begin()
    db.put(tx_commit, "artifact_digest", artifact.content_digest.encode("utf-8"))
    db.put(tx_commit, "execution_id", exec_rec.execution_id.encode("utf-8"))
    db.put(tx_commit, "out0_le", struct.pack("<I", exec_rec.result_summary["outputs"][0]))
    db.put(tx_commit, "out1_le", struct.pack("<I", exec_rec.result_summary["outputs"][1]))
    commit_lsn = db.commit(tx_commit)

    # Transação não confirmada + simulador de queda para comprovar atomicidade WAL
    tx_uncommitted = db.begin()
    db.put(tx_uncommitted, "ghost_key", b"deve-ser-descartado")
    db.simulate_crash_close()

    recovered = WalDatabase(db_dir)
    persisted_digest = (recovered.get("artifact_digest") or b"").decode("utf-8")
    ghost_absent = recovered.get("ghost_key") is None
    recovery_ok = (
        persisted_digest == artifact.content_digest
        and ghost_absent
        and recovered.recovery_stats.replayed_commits == 1
        and recovered.recovery_stats.discarded_uncommitted == 1
    )
    recovered.close()

    # Fase 5: Evidência assinada por verificador independente e promoção de ciclo de vida
    platform.advance_lifecycle(
        proj.project_id, "usf.lab11.cpu", ComponentLifecycleState.IMPLEMENTED, operator
    )
    platform.advance_lifecycle(
        proj.project_id, "usf.lab11.cpu", ComponentLifecycleState.VERIFICATION_PENDING, operator
    )
    evidence = platform.publish_evidence(
        project_id=proj.project_id,
        component_id="usf.lab11.cpu",
        artifact_id=artifact.artifact_id,
        environment_id="env-linux-py312-local",
        execution_mode="EMULATED_EXECUTION",
        test_suite_id="usf-mvp-f5-triad-v1",
        test_run_id=exec_rec.execution_id,
        status=EvidenceStatus.PASS if recovery_ok else EvidenceStatus.FAIL,
        executor_id=operator,
        verifier_id=verifier,
        limitations=(
            "Execução emulada em host Linux (não constitui prova de hardware físico).",
            "Isolamento de processo/filesystem em escopo local do MVP.",
        ),
        principal_id=operator,
    )
    promoted = platform.promote_component(
        project_id=proj.project_id,
        component_id="usf.lab11.cpu",
        target_state=ComponentLifecycleState.VERIFIED,
        evidence_id=evidence.evidence_id,
        principal_id=operator,
    )

    return {
        "status": "PASS"
        if recovery_ok and promoted.lifecycle_state == ComponentLifecycleState.VERIFIED
        else "FAIL",
        "milestone": "USF-MVP-F5",
        "triad": ["LAB-06", "LAB-11", "LAB-02"],
        "dependency_order": dep_order,
        "compiler": {
            "artifact_id": artifact.artifact_id,
            "artifact_digest": artifact.content_digest,
            "bytecode_size_bytes": artifact.size_bytes,
        },
        "emulator": exec_rec.result_summary,
        "database": {
            "commit_lsn": commit_lsn,
            "recovered_after_crash": recovery_ok,
            "persisted_artifact_digest": persisted_digest,
            "discarded_uncommitted": 1,
        },
        "evidence": {
            "evidence_id": evidence.evidence_id,
            "status": evidence.status.value,
            "verified": platform.evidence_service.verify_signature(evidence),
            "verifier_id": evidence.verifier_id,
            "limitations": list(evidence.limitations),
        },
        "lifecycle": {
            "component_id": promoted.declaration.component_id,
            "final_state": promoted.lifecycle_state.value,
        },
        "event_ledger": {
            "total_events": len(platform.event_ledger.list_events()),
            "chain_valid": platform.event_ledger.verify_chain(),
        },
    }


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="usf_mvp_f5_") as tmp:
        report = run_mvp_f5_triad(Path(tmp))
        print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
