"""Testes de contratos canônicos, catálogo de 25 laboratórios, DAG e ciclo de vida (F1–F2)."""

from __future__ import annotations

from pathlib import Path

import pytest

from usf_mvp.contracts import (
    CANONICAL_LABS,
    ComponentDeclaration,
    ComponentLifecycleState,
    DependencySpec,
    DependencyType,
    ErrorCode,
    ExecutionContract,
    PortContract,
    ResourceQuota,
    UsfError,
    canonical_digest,
    canonical_json_bytes,
)
from usf_mvp.platform import FoundryPlatform


def _make_decl(
    component_id: str,
    lab_id: str,
    version: str = "0.1.0",
    deps: tuple[DependencySpec, ...] = (),
    ports: tuple[PortContract, ...] = (),
) -> ComponentDeclaration:
    return ComponentDeclaration(
        component_id=component_id,
        lab_id=lab_id,
        version=version,
        contract_version="1.0",
        description=f"Componente {component_id}",
        ports=ports,
        dependencies=deps,
        declared_capabilities=("deterministic_execution",),
        requested_permissions=("filesystem:scoped",),
        execution_contract=ExecutionContract(
            execution_mode="EMULATED_EXECUTION",
            host_substrate="python-3.12-linux",
            target_substrate="usf-risc32-le",
            quota=ResourceQuota(max_cycles=1000, max_memory_bytes=4096, timeout_ms=500),
            allowed_fs_scope=lab_id,
        ),
    )


def test_canonical_25_lab_catalog_identities() -> None:
    """AC-01: exatamente 25 laboratórios canônicos LAB-01..LAB-25."""
    assert len(CANONICAL_LABS) == 25
    expected_ids = {f"LAB-{i:02d}" for i in range(1, 26)}
    assert set(CANONICAL_LABS.keys()) == expected_ids
    assert CANONICAL_LABS["LAB-06"].name == "Compiler"
    assert CANONICAL_LABS["LAB-11"].name == "CPU Emulator"
    assert CANONICAL_LABS["LAB-02"].name == "Database"


def test_usf_canon_1_deterministic_serialization() -> None:
    """ADR-XCF-010: canonicalização determinística em nível de bytes."""
    a = {"b": 2, "a": 1, "nested": {"z": True, "y": [3, 2, 1]}}
    b = {"nested": {"y": [3, 2, 1], "z": True}, "a": 1, "b": 2}
    assert canonical_json_bytes(a) == canonical_json_bytes(b)
    assert canonical_digest(a) == canonical_digest(b)
    assert canonical_digest(a).startswith("sha256:")


def test_reject_invalid_declaration_and_duplicate_component_id(tmp_path: Path) -> None:
    """UCC-NEG-001 e UCC-NEG-002: rejeita component_id vazio, lab desconhecido e duplicado."""
    platform = FoundryPlatform(tmp_path / "foundry")
    ws = platform.create_workspace("ws-usf", actor_id="admin")
    proj = platform.create_project(ws.workspace_id, "mvp-f5", actor_id="admin")

    bad_empty = _make_decl("", "LAB-06")
    with pytest.raises(UsfError) as exc_empty:
        platform.register_component(proj.project_id, bad_empty, actor_id="admin")
    assert exc_empty.value.code == ErrorCode.INVALID_INPUT

    bad_lab = _make_decl("usf.unknown", "LAB-99")
    with pytest.raises(UsfError) as exc_lab:
        platform.register_component(proj.project_id, bad_lab, actor_id="admin")
    assert exc_lab.value.code == ErrorCode.INVALID_INPUT

    good = _make_decl("usf.lab06.compiler", "LAB-06")
    platform.register_component(proj.project_id, good, actor_id="admin")
    with pytest.raises(UsfError) as exc_dup:
        platform.register_component(proj.project_id, good, actor_id="admin")
    assert exc_dup.value.code == ErrorCode.STATE_CONFLICT


def test_dependency_resolver_detects_build_cycles(tmp_path: Path) -> None:
    """AC-03 / TH-17: ciclos obrigatórios de dependência de build são bloqueados."""
    platform = FoundryPlatform(tmp_path / "foundry")
    ws = platform.create_workspace("ws-usf", actor_id="admin")
    proj = platform.create_project(ws.workspace_id, "mvp-cycle", actor_id="admin")

    comp_a = _make_decl(
        "usf.comp.a",
        "LAB-06",
        deps=(DependencySpec("usf.comp.b", ">=0.1.0", DependencyType.HARD),),
    )
    comp_b = _make_decl(
        "usf.comp.b",
        "LAB-11",
        deps=(DependencySpec("usf.comp.a", ">=0.1.0", DependencyType.HARD),),
    )
    platform.register_component(proj.project_id, comp_a, actor_id="admin")
    platform.register_component(proj.project_id, comp_b, actor_id="admin")

    with pytest.raises(UsfError) as exc:
        platform.resolve_dependencies(proj.project_id, "usf.comp.a")
    assert exc.value.code == ErrorCode.DEPENDENCY_CONFLICT


def test_declared_capability_is_not_verified_and_ui_cannot_bypass_policy(tmp_path: Path) -> None:
    """Axioma Declared != Authorized != Verified e AC-06 (UI sem autoridade)."""
    platform = FoundryPlatform(tmp_path / "foundry")
    ws = platform.create_workspace("ws-usf", actor_id="admin")
    proj = platform.create_project(ws.workspace_id, "mvp-ui", actor_id="admin")
    decl = _make_decl("usf.lab06.compiler", "LAB-06")
    record = platform.register_component(proj.project_id, decl, actor_id="admin")

    # Declarar capacidade nunca promove automaticamente para VERIFIED
    assert record.lifecycle_state == ComponentLifecycleState.SPECIFIED
    assert record.verified_capabilities == ()

    # UI Gateway não pode promover ou autorizar sem política/evidência
    with pytest.raises(UsfError) as exc:
        platform.ui_gateway.request_promotion(
            project_id=proj.project_id,
            component_id="usf.lab06.compiler",
            target_state=ComponentLifecycleState.VERIFIED,
            principal_id="usf://ui/USER/unprivileged",
            evidence_id="non-existent",
        )
    assert exc.value.code in {ErrorCode.POLICY_DENIED, ErrorCode.EVIDENCE_INVALID}

    # Snapshot P7 somente-leitura preserva portões normativos sem autoridade de segurança
    snapshot = platform.ui_gateway.export_p7_snapshot()
    assert snapshot["ui_authority"] == "Sem autoridade de segurança"
    assert snapshot["authority_engine"] == "USF-FND-003"
    assert snapshot["freeze_gate"] == "NOT_AUTHORIZED"
    assert snapshot["original_rc4_source_127ed848"] == "NOT_RECOVERED"
    assert snapshot["canonical_labs_count"] == 25
    assert snapshot["components_count"] == 1
    assert snapshot["event_ledger"]["chain_valid"] is True
    assert snapshot["snapshot_digest"].startswith("sha256:")


def test_usf_schema_registry_digests_verified_and_fail_closed_on_tamper(tmp_path: Path) -> None:
    """Conecta python/usf_mvp a schemas/usf/registry.json e falha fechado em adulteração."""
    from usf_mvp.contracts import (
        default_usf_schema_dir,
        verify_usf_schema_registry_digests,
    )

    real_snapshot = verify_usf_schema_registry_digests(default_usf_schema_dir())
    assert real_snapshot.network_fetch_allowed is False
    assert real_snapshot.all_digests_verified is True
    assert real_snapshot.contract_schema_count == 9
    assert len(real_snapshot.entries) == 10

    # Cópia isolada com 1 byte adulterado deve falhar com ARTIFACT_INTEGRITY_FAILURE
    src_dir = default_usf_schema_dir()
    tampered_dir = tmp_path / "schemas_usf"
    tampered_dir.mkdir(parents=True)
    for item in src_dir.iterdir():
        if item.is_file():
            (tampered_dir / item.name).write_bytes(item.read_bytes())
    target_schema = tampered_dir / "usf.common.v1.schema.json"
    target_schema.write_bytes(target_schema.read_bytes() + b"\n")

    with pytest.raises(UsfError) as exc:
        verify_usf_schema_registry_digests(tampered_dir)
    assert exc.value.code == ErrorCode.ARTIFACT_INTEGRITY_FAILURE
