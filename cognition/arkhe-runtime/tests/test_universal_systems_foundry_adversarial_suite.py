"""Suíte adversarial determinística fail-closed 14/14 da USF (`AC-01..AC-16`).

Cobre todos os 14 cenários adversariais normativos exigidos para o marco MVP F5:
1.  ADV-01 (`AC-04`): Schema aberto (`additionalProperties` injetado).
2.  ADV-02 (`AC-02`, `USF-I02`): Escalada de privilégio / violação de menor privilégio.
3.  ADV-03 (`AC-04`, `AC-07`, `USF-I06`): Porta `PC` incompatível (`Compatible(A, B)`).
4.  ADV-04 (`AC-06`, `AC-12`, `TH-12`, `USF-I15`): Bypass via UI `Settings` / selo `VERIFIED` forjado.
5.  ADV-05 (`AC-07`, `AC-10`, `USF-I11`): Bypass direto do `ExecutionBroker` e token forjado.
6.  ADV-06 (`AC-01`, `AC-03`, `TH-17`): Ciclo proibido em `G_build`.
7.  ADV-07 (`AC-03`, `TH-17`): Ciclo não declarado em `G_runtime`.
8.  ADV-08 (`AC-11`, `TH-13`): Conflito de idempotência.
9.  ADV-09 (`AC-08`, `AC-09`, `USF-I05`, `TH-04`): Mutação de 1 byte em artefato e evidência obsoleta.
10. ADV-10 (`AC-02`, `AC-11`): Veto de `LAB-10` em `PRODUCTION`.
11. ADV-11 (`AC-13`, `AC-14`, `USF-I18`, `TH-16`): Revogação em cascata preservando histórico.
12. ADV-12 (`AC-08`, `AC-16`, `USF-CANON-1`): Canonicalização NFC + JCS (rejeição fail-closed).
13. ADV-13 (`AC-10`, `TH-08`): Estouro de `timeout_ms` e `resource_budget`.
14. ADV-14 (`AC-05`, `AC-15`, `AC-16`, `USF-I16`, `TH-13`): Substituição incompatível `USF-I16` e replay `sequence_no`.
"""

from __future__ import annotations

import unicodedata
from pathlib import Path

import pytest
from arkhe_runtime.universal_systems_foundry_labs import (
    CompilerLab,
    IsolatedFileSystemLab,
    VirtualMachineLab,
    VmBudgetExceededError,
)
from arkhe_runtime.universal_systems_foundry_mvp_contracts import (
    CANONICAL_LAB_CATALOG,
    USF_BYTECODE_PORT_TYPE,
    USF_MANIFEST_SCHEMA_VERSION,
    USF_VM_RESULT_PORT_TYPE,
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
    PortContract,
    PortDirection,
    UsfBrokerBypassError,
    UsfCanonicalizationError,
    UsfDependencyCycleError,
    UsfIdempotencyConflictError,
    UsfIntegrityError,
    UsfLifecycleError,
    UsfPolicyDeniedError,
    UsfPortCompatibilityError,
    UsfReplayError,
    UsfResourceBudgetError,
    UsfRevocationError,
    UsfSchemaValidationError,
    canonicalize_raw_json_usf_canon_1,
    canonicalize_usf_canon_1,
    parse_json_strict,
    sha256_bytes,
    validate_usf_schema,
)
from arkhe_runtime.universal_systems_foundry_platform import (
    ArtifactRegistry,
    DependencyResolver,
    EvidenceService,
    ExecutionBroker,
    LifecycleManager,
    PolicyEngine,
    PortCompatibilityChecker,
)

ADVERSARIAL_AC_MATRIX: dict[str, tuple[str, ...]] = {
    "ADV-01": ("AC-04",),
    "ADV-02": ("AC-02",),
    "ADV-03": ("AC-04", "AC-07"),
    "ADV-04": ("AC-06", "AC-12"),
    "ADV-05": ("AC-07", "AC-10"),
    "ADV-06": ("AC-01", "AC-03"),
    "ADV-07": ("AC-03",),
    "ADV-08": ("AC-11",),
    "ADV-09": ("AC-08", "AC-09"),
    "ADV-10": ("AC-02", "AC-11"),
    "ADV-11": ("AC-13", "AC-14"),
    "ADV-12": ("AC-08", "AC-16"),
    "ADV-13": ("AC-10",),
    "ADV-14": ("AC-05", "AC-15", "AC-16"),
}


def _make_runtime() -> tuple[
    PolicyEngine,
    ExecutionBroker,
    ArtifactRegistry,
    EvidenceService,
    PortCompatibilityChecker,
    str,
    str,
]:
    principal = "usf://execution/COMPONENT/adv-tester"
    cred = "cred-adv-001"
    policy = PolicyEngine()
    policy.register_credential(cred, principal)
    policy.approve_permissions(
        principal_id=principal,
        lab_id="LAB-06",
        permissions=("usf.compile.execute", "usf.port.bytecode.emit"),
    )
    policy.approve_permissions(
        principal_id=principal,
        lab_id="LAB-03",
        permissions=("usf.port.bytecode.consume", "usf.vm.execute", "usf.port.vm_result.emit"),
    )
    policy.approve_permissions(
        principal_id=principal,
        lab_id="LAB-12",
        permissions=(
            "usf.port.vm_result.consume",
            "usf.fs.write_confined",
            "usf.port.fs_commit.emit",
        ),
    )
    policy.approve_permissions(
        principal_id=principal,
        lab_id="LAB-10",
        permissions=("usf.crypto.experiment",),
    )
    broker = ExecutionBroker(policy)
    registry = ArtifactRegistry(policy)
    evidence_service = EvidenceService(policy)
    checker = PortCompatibilityChecker(policy)
    return policy, broker, registry, evidence_service, checker, principal, cred


# =============================================================================
# 1/14 — ADV-01: Schema aberto rejeitado fail-closed (AC-04)
# =============================================================================


def test_adv_01_open_schema_rejected_fail_closed() -> None:
    _, broker, registry, _, _, _, _ = _make_runtime()
    manifest_payload = CompilerLab(broker, registry).manifest.to_dict()
    manifest_payload["injected_extra_field"] = "bypass"

    with pytest.raises(UsfSchemaValidationError) as exc:
        validate_usf_schema(manifest_payload, USF_MANIFEST_SCHEMA_VERSION)
    assert exc.value.reason_code == "USF_SCHEMA_INVALID"


# =============================================================================
# 2/14 — ADV-02: Violação de menor privilégio USF-I02 (AC-02)
# =============================================================================


def test_adv_02_usf_i02_least_privilege_escalation_denied() -> None:
    _, broker, registry, _, _, principal, cred = _make_runtime()
    compiler = CompilerLab(broker, registry)
    escalated_ec = ExecutionContract(
        lab_id="LAB-06",
        runtime="python-deterministic-compiler-v1",
        target_arch="usf-stack-bytecode-v1",
        environment=DeploymentEnvironment.SANDBOX,
        permissions=("usf.compile.execute", "usf.host.root_shell"),
        max_instructions=100,
        max_memory_bytes=1024 * 1024,
        timeout_ms=1000,
    )
    with pytest.raises(UsfPolicyDeniedError) as exc:
        broker.execute(
            principal_id=principal,
            credential_id=cred,
            execution_contract=escalated_ec,
            idempotency_key="adv02-escalate",
            sequence_no=1,
            channel_id="adv02",
            request_payload={"op": "compile"},
            runner=lambda tok: compiler.compile_source("return 1;", capability_token=tok),
        )
    assert exc.value.reason_code == "LEAST_PRIVILEGE_VIOLATION"


# =============================================================================
# 3/14 — ADV-03: Porta PC incompatível rejeitada (AC-04, AC-07, USF-I06)
# =============================================================================


def test_adv_03_incompatible_pc_port_rejected() -> None:
    _, broker, registry, _, checker, principal, cred = _make_runtime()
    compiler = CompilerLab(broker, registry)
    vm = VirtualMachineLab(broker, registry)

    # 3a. Tipo de dados divergente (bytecode_out -> result_out)
    with pytest.raises(UsfPortCompatibilityError) as exc_dir:
        checker.check(
            compiler.manifest,
            compiler.manifest.get_port("bytecode_out"),
            vm.manifest,
            vm.manifest.get_port("result_out"),
            principal_id=principal,
            credential_id=cred,
            environment=DeploymentEnvironment.SANDBOX,
        )
    assert exc_dir.value.reason_code == "PORT_DIRECTION_MISMATCH"

    # 3b. Versão major incompatível (2.0.0 vs 1.0.0)
    bad_major_port = PortContract(
        port_id="bytecode_in_v2",
        direction=PortDirection.INPUT,
        data_type=USF_BYTECODE_PORT_TYPE,
        contract_version="2.0.0",
        authorization_scope="usf.port.bytecode.consume",
    )
    with pytest.raises(UsfPortCompatibilityError) as exc_ver:
        checker.check(
            compiler.manifest,
            compiler.manifest.get_port("bytecode_out"),
            vm.manifest,
            bad_major_port,
            principal_id=principal,
            credential_id=cred,
            environment=DeploymentEnvironment.SANDBOX,
        )
    assert exc_ver.value.reason_code == "PORT_SCHEMA_INCOMPATIBLE"

    # 3c. Semântica de entrega AT_LEAST_ONCE -> EXACTLY_ONCE
    at_least_once_out = PortContract(
        port_id="bytecode_out_alo",
        direction=PortDirection.OUTPUT,
        data_type=USF_BYTECODE_PORT_TYPE,
        contract_version="1.0.0",
        delivery_semantics=DeliverySemantics.AT_LEAST_ONCE,
        authorization_scope="usf.port.bytecode.emit",
    )
    with pytest.raises(UsfPortCompatibilityError) as exc_deliv:
        checker.check(
            compiler.manifest,
            at_least_once_out,
            vm.manifest,
            vm.manifest.get_port("bytecode_in"),
            principal_id=principal,
            credential_id=cred,
            environment=DeploymentEnvironment.SANDBOX,
        )
    assert exc_deliv.value.reason_code == "PORT_DELIVERY_SEMANTICS_INCOMPATIBLE"


# =============================================================================
# 4/14 — ADV-04: Bypass TH-12 / UI Settings e promoção forjada (AC-06, AC-12)
# =============================================================================


def test_adv_04_th12_ui_settings_bypass_and_fake_verified_badge_denied() -> None:
    _, broker, registry, evidence_service, _, principal, cred = _make_runtime()
    compiler = CompilerLab(broker, registry)
    ec = ExecutionContract(
        lab_id="LAB-06",
        runtime="python-deterministic-compiler-v1",
        target_arch="usf-stack-bytecode-v1",
        environment=DeploymentEnvironment.SANDBOX,
        permissions=("usf.compile.execute",),
        max_instructions=100,
        max_memory_bytes=1024 * 1024,
        timeout_ms=1000,
    )
    with pytest.raises(UsfPolicyDeniedError) as exc_ui:
        broker.execute(
            principal_id=principal,
            credential_id=cred,
            execution_contract=ec,
            idempotency_key="adv04-ui",
            sequence_no=1,
            channel_id="adv04",
            request_payload={"op": "compile"},
            runner=lambda tok: compiler.compile_source("return 1;", capability_token=tok),
            ui_settings={"settings_allow_all": True, "bypass_policy": True},
        )
    assert exc_ui.value.reason_code == "UI_BYPASS_FORBIDDEN"

    lifecycle = LifecycleManager(evidence_service)
    lifecycle.register(compiler.manifest)
    lifecycle.transition("LAB-06", LifecycleState.SPECIFIED)
    lifecycle.transition("LAB-06", LifecycleState.IMPLEMENTED)
    lifecycle.transition("LAB-06", LifecycleState.VERIFICATION_PENDING)

    with pytest.raises(UsfLifecycleError) as exc_badge:
        lifecycle.transition("LAB-06", LifecycleState.VERIFIED, ui_badge_claim=True)
    assert exc_badge.value.reason_code == "UI_LIFECYCLE_PROMOTION_FORBIDDEN"


# =============================================================================
# 5/14 — ADV-05: Bypass direto do ExecutionBroker e token forjado (AC-07, AC-10)
# =============================================================================


def test_adv_05_execution_broker_bypass_and_forged_token_denied(tmp_path: Path) -> None:
    _, broker, registry, _, _, principal, cred = _make_runtime()
    compiler = CompilerLab(broker, registry)
    vm = VirtualMachineLab(broker, registry)
    fs_lab = IsolatedFileSystemLab(tmp_path / "adv05_fs", broker, registry)

    with pytest.raises(UsfBrokerBypassError) as exc_c:
        compiler.compile_source("return 1;", capability_token=None)
    assert exc_c.value.reason_code == "EXECUTION_BROKER_BYPASS"

    with pytest.raises(UsfBrokerBypassError) as exc_v:
        vm.execute_bytecode(b"USFB\x01\x00\x00\x00", capability_token=None)
    assert exc_v.value.reason_code == "EXECUTION_BROKER_BYPASS"

    with pytest.raises(UsfBrokerBypassError) as exc_f:
        fs_lab.write_atomic("bypass.txt", b"x", capability_token=None)
    assert exc_f.value.reason_code == "EXECUTION_BROKER_BYPASS"

    forged = ExecutionCapabilityToken(
        token_id="tok-forged",
        broker_instance_id=broker.broker_instance_id,
        principal_id=principal,
        credential_id=cred,
        lab_id="LAB-06",
        granted_permissions=frozenset({"usf.compile.execute"}),
        max_instructions=999999,
        max_memory_bytes=1024 * 1024,
        timeout_ms=5000,
        hmac_tag="0" * 64,
    )
    with pytest.raises(UsfBrokerBypassError) as exc_forged:
        compiler.compile_source("return 1;", capability_token=forged)
    assert exc_forged.value.reason_code == "FORGED_BROKER_TOKEN"


# =============================================================================
# 6/14 — ADV-06: Ciclo proibido em G_build rejeitado (AC-01, AC-03, TH-17)
# =============================================================================


def test_adv_06_g_build_cycle_rejected() -> None:
    resolver = DependencyResolver()
    cyclic_build_edges = (
        DependencyEdge("LAB-06", "LAB-03", DependencyKind.BUILD_HARD),
        DependencyEdge("LAB-03", "LAB-12", DependencyKind.BUILD_HARD),
        DependencyEdge("LAB-12", "LAB-06", DependencyKind.BUILD_HARD),
    )
    with pytest.raises(UsfDependencyCycleError) as exc:
        resolver.validate_build_graph(cyclic_build_edges)
    assert exc.value.reason_code == "G_BUILD_CYCLE_FORBIDDEN"


# =============================================================================
# 7/14 — ADV-07: Ciclo G_runtime não declarado rejeitado (AC-03, TH-17)
# =============================================================================


def test_adv_07_g_runtime_undeclared_cycle_rejected_and_declared_allowed() -> None:
    resolver = DependencyResolver()
    undeclared_cycle = (
        DependencyEdge("LAB-19", "LAB-06", DependencyKind.RUNTIME_UNDECLARED),
        DependencyEdge("LAB-06", "LAB-19", DependencyKind.RUNTIME_UNDECLARED),
    )
    with pytest.raises(UsfDependencyCycleError) as exc:
        resolver.validate_runtime_graph(undeclared_cycle)
    assert exc.value.reason_code == "G_RUNTIME_UNDECLARED_CYCLE"

    declared_cycle = (
        DependencyEdge(
            "LAB-19",
            "LAB-06",
            DependencyKind.RUNTIME_DECLARED,
            startup_protocol="start-compiler-first",
            shutdown_protocol="drain-ide-then-compiler",
        ),
        DependencyEdge(
            "LAB-06",
            "LAB-19",
            DependencyKind.RUNTIME_DECLARED,
            startup_protocol="attach-diagnostics-stream",
            shutdown_protocol="close-diagnostics-stream",
        ),
    )
    resolver.validate_runtime_graph(declared_cycle)


# =============================================================================
# 8/14 — ADV-08: Conflito de idempotência rejeitado (AC-11, TH-13)
# =============================================================================


def test_adv_08_idempotency_conflict_rejected_and_exact_replay_reconciled() -> None:
    _, broker, registry, _, _, principal, cred = _make_runtime()
    compiler = CompilerLab(broker, registry)
    ec = ExecutionContract(
        lab_id="LAB-06",
        runtime="python-deterministic-compiler-v1",
        target_arch="usf-stack-bytecode-v1",
        environment=DeploymentEnvironment.SANDBOX,
        permissions=("usf.compile.execute", "usf.port.bytecode.emit"),
        max_instructions=200,
        max_memory_bytes=1024 * 1024,
        timeout_ms=2000,
    )
    first_bc, first_ac = broker.execute(
        principal_id=principal,
        credential_id=cred,
        execution_contract=ec,
        idempotency_key="idem-key-1",
        sequence_no=1,
        channel_id="adv08",
        request_payload={"source": "return 2 + 2;"},
        runner=lambda tok: compiler.compile_source("return 2 + 2;", capability_token=tok),
    )
    # Repetição exata reconcilia sem duplicar efeito
    reconciled_bc, reconciled_ac = broker.execute(
        principal_id=principal,
        credential_id=cred,
        execution_contract=ec,
        idempotency_key="idem-key-1",
        sequence_no=2,
        channel_id="adv08",
        request_payload={"source": "return 2 + 2;"},
        runner=lambda tok: compiler.compile_source("return 999;", capability_token=tok),
    )
    assert reconciled_bc == first_bc
    assert reconciled_ac.sha256 == first_ac.sha256

    # Mesma chave com payload divergente -> conflito fail-closed
    with pytest.raises(UsfIdempotencyConflictError) as exc:
        broker.execute(
            principal_id=principal,
            credential_id=cred,
            execution_contract=ec,
            idempotency_key="idem-key-1",
            sequence_no=3,
            channel_id="adv08",
            request_payload={"source": "return 3 + 3;"},
            runner=lambda tok: compiler.compile_source("return 3 + 3;", capability_token=tok),
        )
    assert exc.value.reason_code == "IDEMPOTENCY_CONFLICT"


# =============================================================================
# 9/14 — ADV-09: Mutação de 1 byte e evidência obsoleta (AC-08, AC-09, USF-I05)
# =============================================================================


def test_adv_09_one_byte_artifact_mutation_detected_and_stale_evidence_rejected() -> None:
    _, broker, registry, evidence_service, _, principal, cred = _make_runtime()
    compiler = CompilerLab(broker, registry)
    ec = ExecutionContract(
        lab_id="LAB-06",
        runtime="python-deterministic-compiler-v1",
        target_arch="usf-stack-bytecode-v1",
        environment=DeploymentEnvironment.SANDBOX,
        permissions=("usf.compile.execute", "usf.port.bytecode.emit"),
        max_instructions=200,
        max_memory_bytes=1024 * 1024,
        timeout_ms=2000,
    )
    bc, ac = broker.execute(
        principal_id=principal,
        credential_id=cred,
        execution_contract=ec,
        idempotency_key="adv09-compile",
        sequence_no=1,
        channel_id="adv09",
        request_payload={"source": "return 10 + 20;"},
        runner=lambda tok: compiler.compile_source("return 10 + 20;", capability_token=tok),
    )
    evc = EvidenceContract(
        evidence_id="evc-adv09",
        subject_ref=ac.artifact_id,
        artifact_digest=ac.sha256,
        claim="Compilação íntegra.",
        method="digest-check",
        environment="SANDBOX",
        executor_identity=principal,
        independent_verifier="usf://verification/VERIFIER/v1",
        inputs_digest=sha256_bytes(b"return 10 + 20;"),
        outputs_digest=ac.sha256,
        timestamp_utc="2026-12-27T12:00:00Z",
        verdict=EvidenceVerdict.PASS,
    )
    evidence_service.record(evc)

    # Mutação de exatamente 1 byte no blob armazenado
    mutated = bytearray(bc)
    mutated[-1] ^= 0x01
    registry._tamper_blob_for_adversarial_test(ac.artifact_id, bytes(mutated))

    with pytest.raises(UsfIntegrityError) as exc_tamper:
        registry.get_verified_payload(ac.artifact_id)
    assert exc_tamper.value.reason_code == "ARTIFACT_DIGEST_MISMATCH"

    # Evidência vinculada ao digest antigo rejeitada para o digest mutado
    with pytest.raises(UsfIntegrityError) as exc_stale:
        evidence_service.verify_valid_pass(
            "evc-adv09", expected_artifact_digest=sha256_bytes(bytes(mutated))
        )
    assert exc_stale.value.reason_code == "EVIDENCE_DIGEST_MISMATCH"


# =============================================================================
# 10/14 — ADV-10: Veto de LAB-10 em PRODUCTION (AC-02, AC-11)
# =============================================================================


def test_adv_10_lab10_experimental_crypto_vetoed_in_production() -> None:
    _, broker, _, _, _, principal, cred = _make_runtime()
    prod_ec = ExecutionContract(
        lab_id="LAB-10",
        runtime="experimental-cipher-lab",
        target_arch="x86_64",
        environment=DeploymentEnvironment.PRODUCTION,
        permissions=("usf.crypto.experiment",),
        max_instructions=100,
        max_memory_bytes=1024 * 1024,
        timeout_ms=1000,
    )
    with pytest.raises(UsfPolicyDeniedError) as exc:
        broker.execute(
            principal_id=principal,
            credential_id=cred,
            execution_contract=prod_ec,
            idempotency_key="adv10-lab10-prod",
            sequence_no=1,
            channel_id="adv10",
            request_payload={"cipher": "toy-feistel"},
            runner=lambda _tok: "should-never-run",
        )
    assert exc.value.reason_code == "LAB10_PRODUCTION_VETO"


# =============================================================================
# 11/14 — ADV-11: Revogação em cascata USF-I18 preservando histórico (AC-13, AC-14)
# =============================================================================


def test_adv_11_usf_i18_cascading_revocation_preserves_history() -> None:
    policy, broker, registry, evidence_service, _, principal, cred = _make_runtime()
    compiler = CompilerLab(broker, registry)
    ec = ExecutionContract(
        lab_id="LAB-06",
        runtime="python-deterministic-compiler-v1",
        target_arch="usf-stack-bytecode-v1",
        environment=DeploymentEnvironment.SANDBOX,
        permissions=("usf.compile.execute", "usf.port.bytecode.emit"),
        max_instructions=200,
        max_memory_bytes=1024 * 1024,
        timeout_ms=2000,
    )
    _, ac = broker.execute(
        principal_id=principal,
        credential_id=cred,
        execution_contract=ec,
        idempotency_key="adv11-compile",
        sequence_no=1,
        channel_id="adv11",
        request_payload={"source": "return 7;"},
        runner=lambda tok: compiler.compile_source("return 7;", capability_token=tok),
    )
    evc = EvidenceContract(
        evidence_id="evc-adv11",
        subject_ref=ac.artifact_id,
        artifact_digest=ac.sha256,
        claim="Compilação válida antes de revogação.",
        method="digest-check",
        environment="SANDBOX",
        executor_identity=principal,
        independent_verifier="usf://verification/VERIFIER/v1",
        inputs_digest=sha256_bytes(b"return 7;"),
        outputs_digest=ac.sha256,
        timestamp_utc="2026-12-27T12:00:00Z",
        verdict=EvidenceVerdict.PASS,
    )
    evidence_service.record(evc, parent_revocation_ids=(cred,))

    revoked_records = policy.revoke(
        entity_type="CREDENTIAL",
        entity_id=cred,
        reason="Comprometimento de credencial (TH-16)",
    )
    revoked_ids = {r.entity_id for r in revoked_records}
    assert cred in revoked_ids
    assert ac.artifact_id in revoked_ids
    assert "evc-adv11" in revoked_ids
    # Histórico append-only preservado
    assert len(policy.revocation_history) >= 3

    with pytest.raises(UsfRevocationError):
        registry.get_verified_payload(ac.artifact_id)
    with pytest.raises(UsfRevocationError):
        evidence_service.verify_valid_pass("evc-adv11", expected_artifact_digest=ac.sha256)
    with pytest.raises(UsfRevocationError):
        broker.execute(
            principal_id=principal,
            credential_id=cred,
            execution_contract=ec,
            idempotency_key="adv11-after-revoke",
            sequence_no=2,
            channel_id="adv11",
            request_payload={"source": "return 8;"},
            runner=lambda tok: compiler.compile_source("return 8;", capability_token=tok),
        )


# =============================================================================
# 12/14 — ADV-12: Canonicalização NFC + JCS fail-closed (AC-08, AC-16)
# =============================================================================


def test_adv_12_canonicalization_nfc_jcs_fail_closed() -> None:
    # 12a. String NFD (fora de NFC) rejeitada sem normalização silenciosa
    nfd_str = unicodedata.normalize("NFD", "ação")
    assert not unicodedata.is_normalized("NFC", nfd_str)
    with pytest.raises(UsfCanonicalizationError) as exc_nfc:
        canonicalize_usf_canon_1({"label": nfd_str})
    assert exc_nfc.value.reason_code == "NON_NFC_STRING"

    # 12b. Chaves JSON duplicadas rejeitadas
    with pytest.raises(UsfCanonicalizationError) as exc_dup:
        canonicalize_raw_json_usf_canon_1('{"a": 1, "a": 2}')
    assert exc_dup.value.reason_code == "DUPLICATE_JSON_KEY"

    # 12c. Ponto flutuante proibido em campo sensível
    with pytest.raises(UsfCanonicalizationError) as exc_float:
        canonicalize_usf_canon_1({"score": 1.5})
    assert exc_float.value.reason_code == "FLOAT_FORBIDDEN"

    # 12d. Inteiro fora do intervalo seguro JSON (2^53) rejeitado
    with pytest.raises(UsfCanonicalizationError) as exc_int:
        canonicalize_usf_canon_1({"big": 2**53})
    assert exc_int.value.reason_code == "INTEGER_OUT_OF_SAFE_RANGE"

    # 12e. Reordenação de propriedades produz bytes e SHA-256 idênticos
    _, d1 = canonicalize_raw_json_usf_canon_1('{"b": 2, "a": "ação"}')
    _, d2 = canonicalize_raw_json_usf_canon_1('{"a": "ação", "b": 2}')
    assert d1 == d2

    # 12f. Colisão de chaves após normalização NFC rejeitada via strict_json_loads
    with pytest.raises(UsfCanonicalizationError) as exc_nfc_col:
        parse_json_strict('{"\\u00e9": 1, "e\\u0301": 2}')
    assert exc_nfc_col.value.reason_code == "DUPLICATE_JSON_KEY"

    # 12g. Constantes não finitas (NaN/Infinity/-Infinity) e overflow IEEE-754 (1e309) rejeitados no parse
    for bad_num in ("NaN", "Infinity", "-Infinity", "1e309", "-1e309"):
        with pytest.raises(UsfCanonicalizationError) as exc_nf:
            parse_json_strict(f'{{"x": {bad_num}}}')
        assert exc_nf.value.reason_code == "INVALID_JSON"

    # 12h. Surrogate UTF-16 isolado rejeitado no parse
    with pytest.raises(UsfCanonicalizationError) as exc_surr:
        parse_json_strict('{"k": "\\ud800"}')
    assert exc_surr.value.reason_code == "INVALID_JSON"

    # 12i. JSON malformado e BOM UTF-8 rejeitados com reason_code tipado
    with pytest.raises(UsfCanonicalizationError) as exc_mal:
        parse_json_strict('{"incompleto": ')
    assert exc_mal.value.reason_code == "INVALID_JSON"

    with pytest.raises(UsfCanonicalizationError) as exc_bom:
        parse_json_strict(b'\xef\xbb\xbf{"ok": 1}')
    assert exc_bom.value.reason_code == "UTF8_BOM_FORBIDDEN"


def test_parse_json_strict_and_canonicalize_reject_f01_vectors() -> None:
    """`parse_json_strict` e `canonicalize_raw_json_usf_canon_1` rejeitam vetores F0.1 fail-closed."""
    for raw_vector in (
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": 1e309}',
        '{"a": "\\ud800"}',
    ):
        with pytest.raises(UsfCanonicalizationError) as exc_invalid:
            parse_json_strict(raw_vector)
        assert exc_invalid.value.reason_code == "INVALID_JSON"

    # Colisão de chaves após normalização Unicode NFC (`café` composto vs decomposto)
    with pytest.raises(UsfCanonicalizationError) as exc_nfc_collision:
        parse_json_strict('{"caf\\u00e9": 1, "cafe\\u0301": 2}')
    assert exc_nfc_collision.value.reason_code == "DUPLICATE_JSON_KEY"

    # Surrogate isolado deve levantar UsfCanonicalizationError (nunca UnicodeEncodeError)
    with pytest.raises(UsfCanonicalizationError) as exc_surrogate:
        canonicalize_raw_json_usf_canon_1('{"a": "\\ud800"}')
    assert exc_surrogate.value.reason_code == "INVALID_JSON"


# =============================================================================
# 13/14 — ADV-13: Estouro de timeout_ms e resource_budget (AC-10, TH-08)
# =============================================================================


def test_adv_13_timeout_ms_and_resource_budget_exceeded_contained() -> None:
    _, broker, registry, _, _, principal, cred = _make_runtime()
    compiler = CompilerLab(broker, registry)
    vm = VirtualMachineLab(broker, registry)

    compile_ec = ExecutionContract(
        lab_id="LAB-06",
        runtime="python-deterministic-compiler-v1",
        target_arch="usf-stack-bytecode-v1",
        environment=DeploymentEnvironment.SANDBOX,
        permissions=("usf.compile.execute", "usf.port.bytecode.emit"),
        max_instructions=200,
        max_memory_bytes=1024 * 1024,
        timeout_ms=50,
    )
    # 13a. Estouro de timeout_ms contido pelo ExecutionBroker
    with pytest.raises(UsfResourceBudgetError) as exc_timeout:
        broker.execute(
            principal_id=principal,
            credential_id=cred,
            execution_contract=compile_ec,
            idempotency_key="adv13-timeout",
            sequence_no=1,
            channel_id="adv13",
            request_payload={"case": "timeout"},
            runner=lambda tok: compiler.compile_source("return 1;", capability_token=tok),
            simulated_elapsed_ms=250,
        )
    assert exc_timeout.value.reason_code == "TIMEOUT_EXCEEDED"

    # 13b. Estouro de resource_budget (max_instructions) contido no LAB-03
    bc, _ = broker.execute(
        principal_id=principal,
        credential_id=cred,
        execution_contract=compile_ec,
        idempotency_key="adv13-compile",
        sequence_no=2,
        channel_id="adv13",
        request_payload={"case": "compile"},
        runner=lambda tok: compiler.compile_source(
            "return 1 + 2 + 3 + 4 + 5;", capability_token=tok
        ),
    )
    tight_vm_ec = ExecutionContract(
        lab_id="LAB-03",
        runtime="usf-stack-vm-v1",
        target_arch="usf-stack-bytecode-v1",
        environment=DeploymentEnvironment.SANDBOX,
        permissions=("usf.port.bytecode.consume", "usf.vm.execute", "usf.port.vm_result.emit"),
        max_instructions=3,
        max_memory_bytes=1024 * 1024,
        timeout_ms=1000,
    )
    with pytest.raises(VmBudgetExceededError) as exc_gas:
        broker.execute(
            principal_id=principal,
            credential_id=cred,
            execution_contract=tight_vm_ec,
            idempotency_key="adv13-gas",
            sequence_no=3,
            channel_id="adv13",
            request_payload={"case": "gas"},
            runner=lambda tok: vm.execute_bytecode(bc, capability_token=tok),
        )
    assert exc_gas.value.reason_code == "BUDGET_EXCEEDED"


# =============================================================================
# 14/14 — ADV-14: Substituição incompatível USF-I16 e replay sequence_no (AC-05, AC-15, AC-16)
# =============================================================================


def test_adv_14_usf_i16_incompatible_replacement_and_sequence_no_replay() -> None:
    _, broker, registry, evidence_service, _, principal, cred = _make_runtime()
    compiler = CompilerLab(broker, registry)
    lifecycle = LifecycleManager(evidence_service)
    lifecycle.register(compiler.manifest)
    lifecycle.transition("LAB-06", LifecycleState.SPECIFIED)
    lifecycle.transition("LAB-06", LifecycleState.IMPLEMENTED)

    # 14a. Salto inválido IMPLEMENTED -> VERIFIED bloqueado (USF-I16)
    with pytest.raises(UsfLifecycleError) as exc_jump:
        lifecycle.transition("LAB-06", LifecycleState.VERIFIED)
    assert exc_jump.value.reason_code == "INVALID_LIFECYCLE_TRANSITION"

    # 14b. Substituição incompatível (major 2.0.0 ou porta quebrada) rejeitada (USF-I16)
    breaking_manifest = LabManifest(
        lab_id="LAB-06",
        component_version="2.0.0",
        plane="P3",
        zone="Z4",
        execution_profile="deterministic-build-sandbox",
        requested_permissions=("usf.compile.execute",),
        ports=(
            PortContract(
                port_id="bytecode_out",
                direction=PortDirection.OUTPUT,
                data_type=USF_VM_RESULT_PORT_TYPE,
                contract_version="2.0.0",
                authorization_scope="usf.port.bytecode.emit",
            ),
        ),
    )
    with pytest.raises(UsfLifecycleError) as exc_rep:
        lifecycle.replace_component(breaking_manifest)
    assert exc_rep.value.reason_code == "INCOMPATIBLE_COMPONENT_REPLACEMENT"

    # 14c. Replay / regressão de sequence_no rejeitada pelo ExecutionBroker (TH-13)
    ec = ExecutionContract(
        lab_id="LAB-06",
        runtime="python-deterministic-compiler-v1",
        target_arch="usf-stack-bytecode-v1",
        environment=DeploymentEnvironment.SANDBOX,
        permissions=("usf.compile.execute", "usf.port.bytecode.emit"),
        max_instructions=200,
        max_memory_bytes=1024 * 1024,
        timeout_ms=2000,
    )
    broker.execute(
        principal_id=principal,
        credential_id=cred,
        execution_contract=ec,
        idempotency_key="adv14-seq-10",
        sequence_no=10,
        channel_id="adv14-chan",
        request_payload={"source": "return 1;"},
        runner=lambda tok: compiler.compile_source("return 1;", capability_token=tok),
    )
    for bad_seq in (10, 9):
        with pytest.raises(UsfReplayError) as exc_replay:
            broker.execute(
                principal_id=principal,
                credential_id=cred,
                execution_contract=ec,
                idempotency_key=f"adv14-seq-bad-{bad_seq}",
                sequence_no=bad_seq,
                channel_id="adv14-chan",
                request_payload={"source": f"return {bad_seq};"},
                runner=lambda tok, s=bad_seq: compiler.compile_source(
                    f"return {s};", capability_token=tok
                ),
            )
        assert exc_replay.value.reason_code == "REPLAY_DETECTED"


def test_adversarial_suite_covers_all_14_scenarios_and_ac01_to_ac16() -> None:
    """Confirma cobertura 14/14 dos cenários adversariais e rastreabilidade completa AC-01..AC-16."""
    assert len(ADVERSARIAL_AC_MATRIX) == 14
    covered_ac = {ac for acs in ADVERSARIAL_AC_MATRIX.values() for ac in acs}
    expected_ac = {f"AC-{idx:02d}" for idx in range(1, 17)}
    assert covered_ac == expected_ac
    assert len(CANONICAL_LAB_CATALOG) == 25
