"""Testes ponta a ponta dos 3 laboratórios heterogêneos (LAB-06, LAB-03, LAB-12) e USF-CANON-1."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from arkhe_runtime.universal_systems_foundry_labs import (
    OP_ADD,
    OP_HALT,
    OP_PUSH_I64,
    CompilerLab,
    CompilerSyntaxError,
    IsolatedFileSystemLab,
    VirtualMachineLab,
    VmBudgetExceededError,
    VmTrapError,
    encode_usf_bytecode,
    run_mvp_f5_pipeline,
)
from arkhe_runtime.universal_systems_foundry_mvp_contracts import (
    CANONICAL_LAB_CATALOG,
    USF_BYTECODE_PORT_TYPE,
    USF_MANIFEST_SCHEMA_VERSION,
    DeploymentEnvironment,
    EvidenceVerdict,
    ExecutionContract,
    UsfFilesystemSecurityError,
    VmTrapCode,
    canonicalize_raw_json_usf_canon_1,
    sha256_bytes,
)
from arkhe_runtime.universal_systems_foundry_platform import (
    ArtifactRegistry,
    ExecutionBroker,
    PolicyEngine,
)


def _setup_sandbox_runtime() -> tuple[PolicyEngine, ExecutionBroker, ArtifactRegistry, str, str]:
    principal_id = "usf://execution/COMPONENT/test-runner"
    credential_id = "cred-test-001"
    policy = PolicyEngine()
    policy.register_credential(credential_id, principal_id)
    policy.approve_permissions(
        principal_id=principal_id,
        lab_id="LAB-06",
        permissions=("usf.compile.execute", "usf.port.bytecode.emit"),
    )
    policy.approve_permissions(
        principal_id=principal_id,
        lab_id="LAB-03",
        permissions=("usf.port.bytecode.consume", "usf.vm.execute", "usf.port.vm_result.emit"),
    )
    policy.approve_permissions(
        principal_id=principal_id,
        lab_id="LAB-12",
        permissions=(
            "usf.port.vm_result.consume",
            "usf.fs.write_confined",
            "usf.fs.recover",
            "usf.port.fs_commit.emit",
        ),
    )
    broker = ExecutionBroker(policy)
    registry = ArtifactRegistry(policy)
    return policy, broker, registry, principal_id, credential_id


def test_usf_canon_1_matches_normative_reference_fixtures() -> None:
    """Valida USF-CANON-1 contra as 4 fixtures oficiais FX-001..FX-004 da especificação."""
    fx_001 = json.dumps(
        {
            "trust_domain": "usf://execution",
            "component_version": "1.0.0",
            "schema_version": "1",
            "kind": "COMPONENT_DECLARATION",
            "component_id": "USF-CORE-001",
        }
    )
    canon_1, digest_1 = canonicalize_raw_json_usf_canon_1(fx_001)
    assert len(canon_1) == 144
    assert digest_1 == "940e9b265524bee68a38ca88616b16a47b300626ee45af776c903163ee2b14a7"

    fx_002 = (
        '{"size_bytes":4096,"schema_version":"1","media_type":"application/octet-stream",'
        '"digest_algorithm":"SHA-256","component_id":"USF-FND-001",'
        '"artifact_id":"usf://project/demo/artifact/sha256:'
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'
    )
    canon_2, digest_2 = canonicalize_raw_json_usf_canon_1(fx_002)
    assert len(canon_2) == 254
    assert digest_2 == "33535dcb488ef131d7fc6055f13081246c5ba10a551af046fa303b9f10502248"

    fx_003 = (
        '{"schema_version":"1","resource_scope":{"project_id":"demo","artifact_id":"artifact-demo-001"},'
        '"principal_id":"usf://execution/COMPONENT/USF-CORE-001","policy_id":"USF-POLICY-001",'
        '"decision":"ALLOW","capabilities":["artifact.read","artifact.verify"]}'
    )
    canon_3, digest_3 = canonicalize_raw_json_usf_canon_1(fx_003)
    assert len(canon_3) == 250
    assert digest_3 == "ef8cd56ccc798e03554a9fb49dab835976ae9420349195ae313abbeb53388677"

    fx_004 = (
        '{"verifier_principal_id":"usf://verification/VERIFIER/verifier-001",'
        '"subject":{"artifact_id":"artifact-demo-001",'
        '"artifact_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},'
        '"schema_version":"1","result":"PASS","execution_id":"USF-EXECUTION-001",'
        '"evidence_id":"USF-EVIDENCE-001"}'
    )
    canon_4, digest_4 = canonicalize_raw_json_usf_canon_1(fx_004)
    assert len(canon_4) == 304
    assert digest_4 == "7a101120cd0fb672bdc9254667116702bca6072c6873d07ee0c4ac2c4d5bd2ec"


def test_lab06_compiler_deterministic_bytecode_and_manifest() -> None:
    """LAB-06 gera bytecode canônico idêntico, manifesto `usf.lab.manifest.v1` e `AC` SHA-256."""
    _, broker, registry, principal_id, credential_id = _setup_sandbox_runtime()
    compiler = CompilerLab(broker, registry)

    manifest_dict = compiler.manifest.to_dict()
    assert manifest_dict["schema_version"] == USF_MANIFEST_SCHEMA_VERSION
    assert manifest_dict["lab_id"] == "LAB-06"
    assert manifest_dict["plane"] == "P3"
    assert manifest_dict["zone"] == "Z4"
    assert compiler.manifest.get_port("bytecode_out").data_type == USF_BYTECODE_PORT_TYPE

    ec = ExecutionContract(
        lab_id="LAB-06",
        runtime="python-deterministic-compiler-v1",
        target_arch="usf-stack-bytecode-v1",
        environment=DeploymentEnvironment.SANDBOX,
        permissions=("usf.compile.execute", "usf.port.bytecode.emit"),
        max_instructions=500,
        max_memory_bytes=2 * 1024 * 1024,
        timeout_ms=2000,
    )
    source = "let x = (10 + 5) * 3; let y = -4; return x + y;"

    bc_1, ac_1 = broker.execute(
        principal_id=principal_id,
        credential_id=credential_id,
        execution_contract=ec,
        idempotency_key="compile-1",
        sequence_no=1,
        channel_id="lab06-unit",
        request_payload={"run": 1, "source": source},
        runner=lambda tok: compiler.compile_source(source, capability_token=tok),
    )
    bc_2, ac_2 = broker.execute(
        principal_id=principal_id,
        credential_id=credential_id,
        execution_contract=ec,
        idempotency_key="compile-2",
        sequence_no=2,
        channel_id="lab06-unit",
        request_payload={"run": 2, "source": source},
        runner=lambda tok: compiler.compile_source(source, capability_token=tok),
    )

    assert bc_1 == bc_2
    assert ac_1.sha256 == ac_2.sha256 == sha256_bytes(bc_1)
    assert ac_1.artifact_type == USF_BYTECODE_PORT_TYPE

    with pytest.raises(CompilerSyntaxError):
        broker.execute(
            principal_id=principal_id,
            credential_id=credential_id,
            execution_contract=ec,
            idempotency_key="compile-bad-syntax",
            sequence_no=3,
            channel_id="lab06-unit",
            request_payload={"source": "let = 1;"},
            runner=lambda tok: compiler.compile_source("let = 1;", capability_token=tok),
        )


def test_lab03_vm_deterministic_traps() -> None:
    """LAB-03 impõe traps determinísticos: DIV_BY_ZERO, STACK_UNDERFLOW e BUDGET_EXCEEDED."""
    _, broker, registry, principal_id, credential_id = _setup_sandbox_runtime()
    compiler = CompilerLab(broker, registry)
    vm = VirtualMachineLab(broker, registry)

    compile_ec = ExecutionContract(
        lab_id="LAB-06",
        runtime="python-deterministic-compiler-v1",
        target_arch="usf-stack-bytecode-v1",
        environment=DeploymentEnvironment.SANDBOX,
        permissions=("usf.compile.execute", "usf.port.bytecode.emit"),
        max_instructions=500,
        max_memory_bytes=2 * 1024 * 1024,
        timeout_ms=2000,
    )
    vm_ec = ExecutionContract(
        lab_id="LAB-03",
        runtime="usf-stack-vm-v1",
        target_arch="usf-stack-bytecode-v1",
        environment=DeploymentEnvironment.SANDBOX,
        permissions=("usf.port.bytecode.consume", "usf.vm.execute", "usf.port.vm_result.emit"),
        max_instructions=500,
        max_memory_bytes=2 * 1024 * 1024,
        timeout_ms=2000,
    )

    # 1. DIV_BY_ZERO
    div_zero_bc, _ = broker.execute(
        principal_id=principal_id,
        credential_id=credential_id,
        execution_contract=compile_ec,
        idempotency_key="compile-div0",
        sequence_no=1,
        channel_id="lab03-traps",
        request_payload={"case": "div0"},
        runner=lambda tok: compiler.compile_source("return 42 / (5 - 5);", capability_token=tok),
    )
    with pytest.raises(VmTrapError) as exc_div0:
        broker.execute(
            principal_id=principal_id,
            credential_id=credential_id,
            execution_contract=vm_ec,
            idempotency_key="vm-div0",
            sequence_no=2,
            channel_id="lab03-traps",
            request_payload={"case": "div0"},
            runner=lambda tok: vm.execute_bytecode(div_zero_bc, capability_token=tok),
        )
    assert exc_div0.value.trap_code == VmTrapCode.DIV_BY_ZERO

    # 2. STACK_UNDERFLOW (ADD com apenas 1 elemento na pilha)
    underflow_bc = encode_usf_bytecode([(OP_PUSH_I64, 7), (OP_ADD, None), (OP_HALT, None)])
    with pytest.raises(VmTrapError) as exc_underflow:
        broker.execute(
            principal_id=principal_id,
            credential_id=credential_id,
            execution_contract=vm_ec,
            idempotency_key="vm-underflow",
            sequence_no=3,
            channel_id="lab03-traps",
            request_payload={"case": "underflow"},
            runner=lambda tok: vm.execute_bytecode(underflow_bc, capability_token=tok),
        )
    assert exc_underflow.value.trap_code == VmTrapCode.STACK_UNDERFLOW

    # 3. BUDGET_EXCEEDED (gas_limit = 2 para programa de 4 instruções)
    normal_bc, _ = broker.execute(
        principal_id=principal_id,
        credential_id=credential_id,
        execution_contract=compile_ec,
        idempotency_key="compile-budget",
        sequence_no=4,
        channel_id="lab03-traps",
        request_payload={"case": "budget"},
        runner=lambda tok: compiler.compile_source("return 1 + 2 + 3 + 4;", capability_token=tok),
    )
    tight_vm_ec = ExecutionContract(
        lab_id="LAB-03",
        runtime="usf-stack-vm-v1",
        target_arch="usf-stack-bytecode-v1",
        environment=DeploymentEnvironment.SANDBOX,
        permissions=("usf.port.bytecode.consume", "usf.vm.execute", "usf.port.vm_result.emit"),
        max_instructions=2,
        max_memory_bytes=2 * 1024 * 1024,
        timeout_ms=2000,
    )
    with pytest.raises(VmBudgetExceededError) as exc_budget:
        broker.execute(
            principal_id=principal_id,
            credential_id=credential_id,
            execution_contract=tight_vm_ec,
            idempotency_key="vm-budget",
            sequence_no=5,
            channel_id="lab03-traps",
            request_payload={"case": "budget"},
            runner=lambda tok: vm.execute_bytecode(normal_bc, capability_token=tok),
        )
    assert exc_budget.value.trap_code == VmTrapCode.BUDGET_EXCEEDED


def test_lab12_fs_confinement_symlinks_traversal_and_committed_recoverable(tmp_path: Path) -> None:
    """LAB-12 rejeita symlinks e path traversal (`..`) e garante `Committed => Recoverable`."""
    _, broker, registry, principal_id, credential_id = _setup_sandbox_runtime()
    fs_root = tmp_path / "lab12_root"
    outside_file = tmp_path / "outside_secret.txt"
    outside_file.write_text("SECRET", encoding="utf-8")

    fs_lab = IsolatedFileSystemLab(fs_root, broker, registry)
    fs_ec = ExecutionContract(
        lab_id="LAB-12",
        runtime="usf-confined-fs-v1",
        target_arch="posix-isolated-dir",
        environment=DeploymentEnvironment.SANDBOX,
        permissions=(
            "usf.port.vm_result.consume",
            "usf.fs.write_confined",
            "usf.fs.recover",
            "usf.port.fs_commit.emit",
        ),
        max_instructions=500,
        max_memory_bytes=2 * 1024 * 1024,
        timeout_ms=2000,
        filesystem_policy="CONFINED_ROOT_ONLY",
    )

    # 1. Rejeição estrita de path traversal (`..`) e caminho absoluto
    for bad_path in ("../escape.txt", "nested/../../escape.txt", "/etc/passwd", "a/./b.txt"):
        with pytest.raises(UsfFilesystemSecurityError) as exc_trav:
            broker.execute(
                principal_id=principal_id,
                credential_id=credential_id,
                execution_contract=fs_ec,
                idempotency_key=f"fs-bad-{bad_path}",
                sequence_no=len(broker.audit_events) + 10,
                channel_id="lab12-sec",
                request_payload={"path": bad_path},
                runner=lambda tok, p=bad_path: fs_lab.write_atomic(p, b"bad", capability_token=tok),
            )
        assert exc_trav.value.reason_code == "PATH_TRAVERSAL_DENIED"

    # 2. Rejeição estrita de symlink (folha e diretório intermediário)
    leaf_link = fs_root / "evil_link.txt"
    leaf_link.symlink_to(outside_file)
    with pytest.raises(UsfFilesystemSecurityError) as exc_sym:
        broker.execute(
            principal_id=principal_id,
            credential_id=credential_id,
            execution_contract=fs_ec,
            idempotency_key="fs-sym-leaf",
            sequence_no=len(broker.audit_events) + 20,
            channel_id="lab12-sec",
            request_payload={"path": "evil_link.txt"},
            runner=lambda tok: fs_lab.write_atomic(
                "evil_link.txt", b"overwrite", capability_token=tok
            ),
        )
    assert exc_sym.value.reason_code == "SYMLINK_FORBIDDEN"
    assert outside_file.read_text(encoding="utf-8") == "SECRET"

    # 3. Escrita atômica + crash simulado + recuperação `Committed => Recoverable`
    committed_payload = b'{"result":41,"status":"committed"}'
    commit_ac = broker.execute(
        principal_id=principal_id,
        credential_id=credential_id,
        execution_contract=fs_ec,
        idempotency_key="fs-commit-1",
        sequence_no=100,
        channel_id="lab12-sec",
        request_payload={"path": "results/run1.json"},
        runner=lambda tok: fs_lab.write_atomic(
            "results/run1.json", committed_payload, capability_token=tok
        ),
    )
    assert commit_ac.producer_lab_id == "LAB-12"

    # Simula crash: arquivo commitado perdido no disco + temp órfão + entrada PREPARE sem COMMIT
    target_file = fs_root / "results" / "run1.json"
    target_file.unlink()
    orphan_tmp = fs_root / "results" / ".run2.json.usf.tmp.99"
    orphan_tmp.write_bytes(b"partial-uncommitted")
    with (fs_root / IsolatedFileSystemLab.JOURNAL_FILENAME).open("a", encoding="utf-8") as fh:
        uncommitted = {
            "phase": "PREPARE",
            "payload_b64": base64.b64encode(b"uncommitted").decode("ascii"),
            "rel_path": "results/uncommitted.json",
            "seq": 999,
            "sha256": sha256_bytes(b"uncommitted"),
        }
        fh.write(json.dumps(uncommitted) + "\n")

    report = broker.execute(
        principal_id=principal_id,
        credential_id=credential_id,
        execution_contract=fs_ec,
        idempotency_key="fs-recover-1",
        sequence_no=101,
        channel_id="lab12-sec",
        request_payload={"op": "recover"},
        runner=lambda tok: fs_lab.recover(capability_token=tok),
    )
    assert report.committed_files == ("results/run1.json",)
    assert report.restored_files == ("results/run1.json",)
    assert "results/.run2.json.usf.tmp.99" in report.cleaned_temp_files
    assert report.uncommitted_ignored == 1
    assert not orphan_tmp.exists()
    assert not (fs_root / "results" / "uncommitted.json").exists()
    assert target_file.read_bytes() == committed_payload


def test_lab12_rejects_symlink_journal_and_non_canonical_json_entries(tmp_path: Path) -> None:
    """LAB-12 rejeita symlink no journal (`SYMLINK_FORBIDDEN`) e JSON não-canônico (`JOURNAL_CORRUPTED`)."""
    _, broker, registry, principal_id, credential_id = _setup_sandbox_runtime()
    fs_ec = ExecutionContract(
        lab_id="LAB-12",
        runtime="usf-confined-fs-v1",
        target_arch="posix-isolated-dir",
        environment=DeploymentEnvironment.SANDBOX,
        permissions=(
            "usf.port.vm_result.consume",
            "usf.fs.write_confined",
            "usf.fs.recover",
            "usf.port.fs_commit.emit",
        ),
        max_instructions=500,
        max_memory_bytes=2 * 1024 * 1024,
        timeout_ms=2000,
        filesystem_policy="CONFINED_ROOT_ONLY",
    )

    payload = b"injected-payload"
    payload_b64 = base64.b64encode(payload).decode("ascii")
    payload_sha = sha256_bytes(payload)

    # (a) Symlink em .usf_journal.jsonl -> SYMLINK_FORBIDDEN em recover() e na reabertura (_load_last_seq)
    outside_journal = tmp_path / "external_journal.jsonl"
    outside_journal.write_text(
        json.dumps(
            {
                "phase": "PREPARE",
                "payload_b64": payload_b64,
                "rel_path": "pwned.txt",
                "seq": 1,
                "sha256": payload_sha,
            }
        )
        + "\n"
        + json.dumps(
            {
                "phase": "COMMIT",
                "rel_path": "pwned.txt",
                "seq": 1,
                "sha256": payload_sha,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    symlink_root = tmp_path / "lab12_symlink_journal"
    fs_lab_sym = IsolatedFileSystemLab(symlink_root, broker, registry)
    journal_link = symlink_root / IsolatedFileSystemLab.JOURNAL_FILENAME
    journal_link.symlink_to(outside_journal)

    with pytest.raises(UsfFilesystemSecurityError) as exc_recover_sym:
        broker.execute(
            principal_id=principal_id,
            credential_id=credential_id,
            execution_contract=fs_ec,
            idempotency_key="fs-recover-symlink-journal",
            sequence_no=1,
            channel_id="lab12-journal-adv",
            request_payload={"case": "symlink_journal_recover"},
            runner=lambda tok: fs_lab_sym.recover(capability_token=tok),
        )
    assert exc_recover_sym.value.reason_code == "SYMLINK_FORBIDDEN"
    assert not (symlink_root / "pwned.txt").exists()

    with pytest.raises(UsfFilesystemSecurityError) as exc_init_sym:
        IsolatedFileSystemLab(symlink_root, broker, registry)
    assert exc_init_sym.value.reason_code == "SYMLINK_FORBIDDEN"

    # (b) Chave JSON duplicada em rel_path -> JOURNAL_CORRUPTED
    dup_key_line = (
        f'{{"phase":"PREPARE","payload_b64":"{payload_b64}",'
        f'"rel_path":"good.txt","rel_path":"evil.txt","seq":1,"sha256":"{payload_sha}"}}\n'
    )
    # (c) Literal NaN e Infinity -> JOURNAL_CORRUPTED
    nan_line = (
        f'{{"phase":"PREPARE","payload_b64":"{payload_b64}",'
        f'"rel_path":"evil.txt","seq":NaN,"sha256":"{payload_sha}"}}\n'
    )
    inf_line = (
        f'{{"phase":"PREPARE","payload_b64":"{payload_b64}",'
        f'"rel_path":"evil.txt","seq":Infinity,"sha256":"{payload_sha}"}}\n'
    )
    # (d) Fase desconhecida BOGUS_PHASE -> JOURNAL_CORRUPTED
    bogus_phase_line = (
        f'{{"phase":"BOGUS_PHASE","rel_path":"evil.txt","seq":1,"sha256":"{payload_sha}"}}\n'
    )
    # (e) Campo extra, seq <= 0 e bool disfarçado de int -> JOURNAL_CORRUPTED
    extra_field_line = (
        f'{{"phase":"COMMIT","rel_path":"evil.txt","seq":1,"sha256":"{payload_sha}","extra":1}}\n'
    )
    zero_seq_line = f'{{"phase":"COMMIT","rel_path":"evil.txt","seq":0,"sha256":"{payload_sha}"}}\n'
    bool_seq_line = (
        f'{{"phase":"COMMIT","rel_path":"evil.txt","seq":true,"sha256":"{payload_sha}"}}\n'
    )

    corrupt_cases = [
        ("duplicate_key", dup_key_line),
        ("nan_literal", nan_line),
        ("infinity_literal", inf_line),
        ("bogus_phase", bogus_phase_line),
        ("extra_field", extra_field_line),
        ("zero_seq", zero_seq_line),
        ("bool_seq", bool_seq_line),
    ]

    for idx, (case_name, raw_journal) in enumerate(corrupt_cases, start=10):
        case_root = tmp_path / f"lab12_corrupt_{case_name}"
        fs_lab_case = IsolatedFileSystemLab(case_root, broker, registry)
        (case_root / IsolatedFileSystemLab.JOURNAL_FILENAME).write_text(
            raw_journal, encoding="utf-8"
        )

        with pytest.raises(UsfFilesystemSecurityError) as exc_recover:
            broker.execute(
                principal_id=principal_id,
                credential_id=credential_id,
                execution_contract=fs_ec,
                idempotency_key=f"fs-recover-{case_name}",
                sequence_no=idx,
                channel_id="lab12-journal-adv",
                request_payload={"case": case_name},
                runner=lambda tok: fs_lab_case.recover(capability_token=tok),
            )
        assert exc_recover.value.reason_code == "JOURNAL_CORRUPTED"
        assert not (case_root / "evil.txt").exists()

        with pytest.raises(UsfFilesystemSecurityError) as exc_init:
            IsolatedFileSystemLab(case_root, broker, registry)
        assert exc_init.value.reason_code == "JOURNAL_CORRUPTED"


def test_mvp_f5_e2e_pipeline_lab06_to_lab03_to_lab12(tmp_path: Path) -> None:
    """Pipeline ponta a ponta LAB-06 -> LAB-03 -> LAB-12 gera AC e EVC (`verdict: PASS`) vinculados."""
    assert len(CANONICAL_LAB_CATALOG) == 25
    result = run_mvp_f5_pipeline(
        source_code="let a = 7 * 6; let b = (10 - 4) / 2; return a + b - 3;",
        output_rel_path="outputs/mvp_f5_result.json",
        fs_root_dir=tmp_path / "mvp_f5_fs",
    )

    assert result.vm_result.result_value == 42
    assert result.compile_artifact.producer_lab_id == "LAB-06"
    assert result.vm_artifact.producer_lab_id == "LAB-03"
    assert result.fs_commit_artifact.producer_lab_id == "LAB-12"
    assert result.vm_artifact.source_digest == result.compile_artifact.sha256
    assert result.fs_commit_artifact.source_digest == result.vm_artifact.sha256

    assert result.evidence.verdict == EvidenceVerdict.PASS
    assert result.evidence.artifact_digest == result.fs_commit_artifact.sha256
    assert result.evidence.outputs_digest == result.fs_commit_artifact.sha256
    assert result.evidence.executor_identity != result.evidence.independent_verifier
    assert len(result.audit_events) >= 4
