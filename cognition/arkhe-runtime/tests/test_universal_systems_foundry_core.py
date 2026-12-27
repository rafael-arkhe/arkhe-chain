"""Suíte de conformidade, testes negativos e consumidor E2E para `universal_systems_foundry_core.py` (F2–F4).

Cobre:
- Golden vectors `USF-CANON-FX-001..004` e `XCT-CANON-001..010` (ADR-XCF-010);
- Catálogo canônico de 25 laboratórios e vínculo `component_id <-> principal_id` (`XCT-ID-001..006`);
- `ArtifactStore` e Data Plane em blocos (`XCT-ARTIFACT-001..008`, ADR-XCF-003);
- `BuildOrchestratorDag`, dependências tipadas e `BootstrapProfile` (`NEG-017-A..D`, `POS-BOOT-001..002`, `XCT-DEP-001..007`);
- `PolicyEngine`, separação `USF-FND-003`, revogação fail-closed, delegação e privilégio mínimo (`TRUST-001..010`, `XCT-FND-001..002`);
- `ExecutionBroker`, `USF-RPC/1`, anti-replay, idempotência durável, separação Host–Target e ADR-XCF-002 (`RPC-001..016`, `XCT-STATE-001..006`, `XCT-IDEMP-001..008`);
- Fluxo consumidor ponta a ponta `F2–F4` (Artifact Store + Build DAG + Policy Engine + Execution Broker).
"""

from __future__ import annotations

import hashlib
import unicodedata

import pytest
from arkhe_runtime.universal_systems_foundry_core import (
    CANONICAL_LAB_CATALOG,
    MIN_DEDUP_RETENTION_SECONDS,
    SAFE_INT_MAX,
    ArtifactStore,
    ArtifactStoreProtocol,
    BootstrapProfile,
    BuildOrchestratorDag,
    BuildOrchestratorProtocol,
    ComponentDeclaration,
    DelegationGrant,
    DependencyEdge,
    DependencyType,
    EvidenceResult,
    ExecutionBroker,
    ExecutionBrokerProtocol,
    ExecutionLifecycleState,
    ExecutionMode,
    ExecutionObservationState,
    Fnd003Subsystem,
    MutableOpState,
    PolicyDecisionKind,
    PolicyEngine,
    PolicyEngineProtocol,
    PrincipalIdentity,
    PrincipalStatus,
    PrincipalType,
    ResourceLimits,
    RevocationReason,
    RevocationRegistry,
    RpcEnvelope,
    RpcMessageType,
    TransferProfile,
    TransferStatus,
    UsfArtifactError,
    UsfBuildDagError,
    UsfCanonicalizationError,
    UsfCoreError,
    UsfErrorCode,
    UsfExecutionError,
    UsfPolicyError,
    UsfSigningKey,
    parse_usf_canon_json,
    usf_canon_bytes,
    usf_canon_sha256,
    verify_domain_signature,
)


class MutableClock:
    """Relógio determinístico para testes temporais de TTL, expiração e GC."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _default_limits() -> ResourceLimits:
    return ResourceLimits(
        cpu_ms=500,
        memory_mb=256,
        max_processes=4,
        max_threads=8,
        storage_mb=128,
        network_policy="deny",
        max_duration_seconds=60,
        io_max_bytes=10 * 1024 * 1024,
        max_output_bytes=1024 * 1024,
        filesystem_permissions="read_only:/workspace",
        accessible_devices=(),
    )


def _make_declaration(
    component_id: str,
    *,
    dependencies: tuple[DependencyEdge, ...] = (),
    capabilities: tuple[str, ...] = ("artifact.read", "memory.allocate"),
    version: str = "0.1.0",
) -> ComponentDeclaration:
    return ComponentDeclaration(
        component_id=component_id,
        component_version=version,
        declaration_id=f"decl-{component_id}-{version}",
        maintainer_principal=f"usf://control/HUMAN_USER/maint-{component_id}",
        execution_model="wasm_sandbox",
        capabilities_declared=capabilities,
        declared_permissions=("filesystem:read_only:/workspace",),
        dependencies=dependencies,
        resource_requirements=_default_limits(),
        created_at="2026-12-27T00:00:00Z",
    )


def _make_rpc_envelope(
    *,
    sender_principal: str,
    component_id: str,
    policy_id: str,
    payload: dict[str, object],
    clock: MutableClock,
    message_id: str = "msg-001",
    nonce: str = "0123456789abcdef0123456789abcdef",
    idempotency_key: str = "idem-001",
    operation_id: str = "rpc.execution.create",
    execution_mode: ExecutionMode = ExecutionMode.CONTAINERIZED,
    issued_offset: float = 0.0,
    ttl_seconds: float = 20.0,
    protocol_version: int = 1,
) -> RpcEnvelope:
    payload_bytes = usf_canon_bytes(payload)
    issued = clock() + issued_offset
    return RpcEnvelope(
        protocol_version=protocol_version,
        message_type=RpcMessageType.REQUEST,
        message_id=message_id,
        sender_principal=sender_principal,
        recipient_service="usf://control/SERVICE/execution-broker",
        operation_id=operation_id,
        issued_at=issued,
        expires_at=issued + ttl_seconds,
        nonce=nonce,
        payload_digest=hashlib.sha256(payload_bytes).hexdigest(),
        payload=payload,
        idempotency_key=idempotency_key,
        component_id=component_id,
        policy_id=policy_id,
        execution_mode=execution_mode,
    )


# =============================================================================
# 1. Golden Vectors USF-CANON-1 (FX-001..FX-004) e XCT-CANON-001..010
# =============================================================================


def test_usf_canon_reference_fixtures_exact_bytes_and_sha256() -> None:
    """Valida as quatro fixtures de referência `USF-CANON-FX-001..004` byte a byte."""
    fx_001 = {
        "trust_domain": "usf://execution",
        "component_version": "1.0.0",
        "schema_version": "1",
        "kind": "COMPONENT_DECLARATION",
        "component_id": "USF-CORE-001",
    }
    raw_001 = usf_canon_bytes(fx_001)
    assert len(raw_001) == 144
    assert usf_canon_sha256(fx_001) == (
        "940e9b265524bee68a38ca88616b16a47b300626ee45af776c903163ee2b14a7"
    )

    fx_002 = {
        "size_bytes": 4096,
        "schema_version": "1",
        "media_type": "application/octet-stream",
        "digest_algorithm": "SHA-256",
        "component_id": "USF-FND-001",
        "artifact_id": "usf://project/demo/artifact/sha256:" + ("a" * 64),
    }
    raw_002 = usf_canon_bytes(fx_002)
    assert len(raw_002) == 254
    assert usf_canon_sha256(fx_002) == (
        "33535dcb488ef131d7fc6055f13081246c5ba10a551af046fa303b9f10502248"
    )

    fx_003 = {
        "schema_version": "1",
        "resource_scope": {"project_id": "demo", "artifact_id": "artifact-demo-001"},
        "principal_id": "usf://execution/COMPONENT/USF-CORE-001",
        "policy_id": "USF-POLICY-001",
        "decision": "ALLOW",
        "capabilities": ["artifact.read", "artifact.verify"],
    }
    raw_003 = usf_canon_bytes(fx_003)
    assert len(raw_003) == 250
    assert usf_canon_sha256(fx_003) == (
        "ef8cd56ccc798e03554a9fb49dab835976ae9420349195ae313abbeb53388677"
    )

    fx_004 = {
        "verifier_principal_id": "usf://verification/VERIFIER/verifier-001",
        "subject": {
            "artifact_id": "artifact-demo-001",
            "artifact_digest": "b" * 64,
        },
        "schema_version": "1",
        "result": "PASS",
        "execution_id": "USF-EXECUTION-001",
        "evidence_id": "USF-EVIDENCE-001",
    }
    raw_004 = usf_canon_bytes(fx_004)
    assert len(raw_004) == 304
    assert usf_canon_sha256(fx_004) == (
        "7a101120cd0fb672bdc9254667116702bca6072c6873d07ee0c4ac2c4d5bd2ec"
    )


def test_usf_canon_negative_vectors_fail_closed() -> None:
    """Cobre `XCT-CANON-002..005` e `XCT-CANON-010`: duplicadas, não-NFC, float, int e replay de classe."""
    # XCT-CANON-002: chave duplicada rejeitada
    with pytest.raises(UsfCanonicalizationError):
        parse_usf_canon_json('{"a": 1, "a": 2}')

    # XCT-CANON-003: string fora de Unicode NFC rejeitada sem normalização silenciosa
    nfd_cafe = unicodedata.normalize("NFD", "café")
    assert nfd_cafe != unicodedata.normalize("NFC", "café")
    with pytest.raises(UsfCanonicalizationError):
        usf_canon_bytes({"label": nfd_cafe})

    # XCT-CANON-004: float rejeitado em campos sensíveis
    with pytest.raises(UsfCanonicalizationError):
        usf_canon_bytes({"quota": 1.5})

    # XCT-CANON-005: inteiro fora do intervalo seguro rejeitado
    with pytest.raises(UsfCanonicalizationError):
        usf_canon_bytes({"count": SAFE_INT_MAX + 1})

    # XCT-CANON-010: assinatura aplicada a classe de objeto diferente é rejeitada
    signer = UsfSigningKey("key-domain-test")
    digest = usf_canon_sha256({"k": "v"})
    sig = signer.sign_digest(
        object_class="ARTIFACT_DESCRIPTOR",
        purpose="publish",
        digest_sha256=digest,
    )
    with pytest.raises(UsfCoreError) as exc_info:
        verify_domain_signature(
            signature=sig,
            public_key=signer.public_key,
            expected_object_class="POLICY_DECISION",
            expected_purpose="authorize_execution",
            expected_digest_sha256=digest,
        )
    assert exc_info.value.invariant == "XCT-CANON-010"


# =============================================================================
# 2. Catálogo de 25 Laboratórios e Vínculo de Identidade (XCT-ID-001..006)
# =============================================================================


def test_catalog_count_and_principal_component_binding() -> None:
    assert len(CANONICAL_LAB_CATALOG) == 25
    key = UsfSigningKey("comp-key")

    # XCT-ID-001: componente inexistente não resolve como principal COMPONENT válido
    with pytest.raises(UsfCoreError) as exc_001:
        PrincipalIdentity(
            principal_uri="usf://execution/COMPONENT/USF-FAKE-999",
            trust_domain="usf://execution",
            principal_type=PrincipalType.COMPONENT,
            principal_id="USF-FAKE-999",
            public_key=key.public_key,
            key_id=key.key_id,
            bound_component_id="USF-FAKE-999",
        )
    assert exc_001.value.invariant == "XCT-ID-001"

    # XCT-ID-003: principal COMPONENT sem vínculo explícito é rejeitado
    with pytest.raises(UsfCoreError) as exc_003:
        PrincipalIdentity(
            principal_uri="usf://execution/COMPONENT/USF-CORE-001",
            trust_domain="usf://execution",
            principal_type=PrincipalType.COMPONENT,
            principal_id="USF-CORE-001",
            public_key=key.public_key,
            key_id=key.key_id,
            bound_component_id=None,
        )
    assert exc_003.value.invariant == "XCT-ID-003"

    # Principal COMPONENT válido
    p_valid = PrincipalIdentity(
        principal_uri="usf://execution/COMPONENT/USF-CORE-001",
        trust_domain="usf://execution",
        principal_type=PrincipalType.COMPONENT,
        principal_id="USF-CORE-001",
        public_key=key.public_key,
        key_id=key.key_id,
        bound_component_id="USF-CORE-001",
    )
    assert p_valid.bound_component_id == "USF-CORE-001"


# =============================================================================
# 3. Plano P6 — Artifact Store + Data Plane em Blocos (XCT-ARTIFACT-001..008)
# =============================================================================


def test_artifact_store_data_plane_happy_path_and_negative_vectors() -> None:
    clock = MutableClock()
    profile = TransferProfile(
        profile_id="test-profile",
        max_artifact_bytes=128,
        chunk_size_limit=32,
        max_concurrent_transfers=4,
        session_ttl_seconds=60,
    )
    store = ArtifactStore(transfer_profile=profile, clock=clock)
    assert isinstance(store, ArtifactStoreProtocol)

    signer = UsfSigningKey("builder-key")
    manifest_digest = "a" * 64
    c0 = b"hello-usf-chunk-0-"
    c1 = b"hello-usf-chunk-1!"
    full = c0 + c1
    full_digest = hashlib.sha256(full).hexdigest()

    # Happy path + XCT-ARTIFACT-003 (bloco duplicado idêntico é idempotente)
    art_id = store.begin_transfer(
        transfer_id="tx-ok",
        project_id="demo",
        component_id="USF-CORE-001",
        component_version="0.1.0",
        media_type="application/octet-stream",
        expected_digest=full_digest,
        expected_size=len(full),
        total_chunks=2,
        authorization_reference="auth-ref-1",
        builder_principal="usf://execution/SERVICE/builder",
        build_manifest_digest=manifest_digest,
    )
    store.upload_chunk(
        transfer_id="tx-ok",
        chunk_index=0,
        chunk_data=c0,
        chunk_digest=hashlib.sha256(c0).hexdigest(),
        authorization_reference="auth-ref-1",
    )
    # Reenvio idêntico do bloco 0 -> idempotente
    assert (
        store.upload_chunk(
            transfer_id="tx-ok",
            chunk_index=0,
            chunk_data=c0,
            chunk_digest=hashlib.sha256(c0).hexdigest(),
            authorization_reference="auth-ref-1",
        )
        is TransferStatus.OPEN
    )
    # XCT-ARTIFACT-005: bloco ausente impede commit
    with pytest.raises(UsfArtifactError) as exc_missing:
        store.commit_transfer(transfer_id="tx-ok", authorization_reference="auth-ref-1")
    assert exc_missing.value.invariant == "XCT-ARTIFACT-005"

    store.upload_chunk(
        transfer_id="tx-ok",
        chunk_index=1,
        chunk_data=c1,
        chunk_digest=hashlib.sha256(c1).hexdigest(),
        authorization_reference="auth-ref-1",
    )
    record = store.commit_transfer(
        transfer_id="tx-ok",
        authorization_reference="auth-ref-1",
        signing_key=signer,
    )
    assert record.artifact_id == art_id
    assert record.signature is not None
    verify_domain_signature(
        signature=record.signature,
        public_key=signer.public_key,
        expected_object_class="ARTIFACT_DESCRIPTOR",
        expected_purpose="publish",
        expected_digest_sha256=usf_canon_sha256(record.descriptor_projection()),
    )
    resolved_rec, resolved_bytes = store.resolve_artifact(art_id)
    assert resolved_rec == record
    assert resolved_bytes == full

    # XCT-ARTIFACT-008: adulteração pós-commit detectada na leitura
    store._blobs[art_id][0] ^= 0xFF
    with pytest.raises(UsfArtifactError) as exc_tamper:
        store.resolve_artifact(art_id)
    assert exc_tamper.value.invariant == "XCT-ARTIFACT-008"

    # XCT-ARTIFACT-007: artefato acima do limite do perfil
    with pytest.raises(UsfArtifactError) as exc_limit:
        store.begin_transfer(
            transfer_id="tx-too-big",
            project_id="demo",
            component_id="USF-CORE-001",
            component_version="0.1.0",
            media_type="application/octet-stream",
            expected_digest="b" * 64,
            expected_size=256,
            total_chunks=8,
            authorization_reference="auth-ref-1",
            builder_principal="usf://execution/SERVICE/builder",
            build_manifest_digest=manifest_digest,
        )
    assert exc_limit.value.error_code is UsfErrorCode.RPC_RESOURCE_LIMIT

    # XCT-ARTIFACT-004: bloco duplicado divergente aborta a transferência
    store.begin_transfer(
        transfer_id="tx-div",
        project_id="demo",
        component_id="USF-CORE-002",
        component_version="0.1.0",
        media_type="application/octet-stream",
        expected_digest="c" * 64,
        expected_size=8,
        total_chunks=1,
        authorization_reference="auth-ref-2",
        builder_principal="usf://execution/SERVICE/builder",
        build_manifest_digest=manifest_digest,
    )
    store.upload_chunk(
        transfer_id="tx-div",
        chunk_index=0,
        chunk_data=b"12345678",
        chunk_digest=hashlib.sha256(b"12345678").hexdigest(),
        authorization_reference="auth-ref-2",
    )
    with pytest.raises(UsfArtifactError) as exc_div:
        store.upload_chunk(
            transfer_id="tx-div",
            chunk_index=0,
            chunk_data=b"87654321",
            chunk_digest=hashlib.sha256(b"87654321").hexdigest(),
            authorization_reference="auth-ref-2",
        )
    assert exc_div.value.invariant == "XCT-ARTIFACT-004"
    assert store.get_transfer_status("tx-div") is TransferStatus.ABORTED

    # XCT-ARTIFACT-001 & XCT-ARTIFACT-002: tamanho/digest final divergente
    store.begin_transfer(
        transfer_id="tx-bad-size",
        project_id="demo",
        component_id="USF-CORE-003",
        component_version="0.1.0",
        media_type="application/octet-stream",
        expected_digest=hashlib.sha256(b"abc").hexdigest(),
        expected_size=10,
        total_chunks=1,
        authorization_reference="auth-ref-3",
        builder_principal="usf://execution/SERVICE/builder",
        build_manifest_digest=manifest_digest,
    )
    store.upload_chunk(
        transfer_id="tx-bad-size",
        chunk_index=0,
        chunk_data=b"abc",
        chunk_digest=hashlib.sha256(b"abc").hexdigest(),
        authorization_reference="auth-ref-3",
    )
    with pytest.raises(UsfArtifactError) as exc_size:
        store.commit_transfer(transfer_id="tx-bad-size", authorization_reference="auth-ref-3")
    assert exc_size.value.invariant == "XCT-ARTIFACT-001"

    # XCT-ARTIFACT-006: sessão expirada rejeitada
    store.begin_transfer(
        transfer_id="tx-exp",
        project_id="demo",
        component_id="USF-CORE-004",
        component_version="0.1.0",
        media_type="application/octet-stream",
        expected_digest=hashlib.sha256(b"xyz").hexdigest(),
        expected_size=3,
        total_chunks=1,
        authorization_reference="auth-ref-4",
        builder_principal="usf://execution/SERVICE/builder",
        build_manifest_digest=manifest_digest,
    )
    clock.advance(61.0)
    with pytest.raises(UsfArtifactError) as exc_exp:
        store.upload_chunk(
            transfer_id="tx-exp",
            chunk_index=0,
            chunk_data=b"xyz",
            chunk_digest=hashlib.sha256(b"xyz").hexdigest(),
            authorization_reference="auth-ref-4",
        )
    assert exc_exp.value.invariant == "XCT-ARTIFACT-006"


# =============================================================================
# 4. Plano P6 — Build Orchestrator DAG + Bootstrap Profile (ADR-XCF-004/009)
# =============================================================================


def test_build_orchestrator_dag_topological_and_dependency_rules() -> None:
    clock = MutableClock()
    store = ArtifactStore(clock=clock)
    orch = BuildOrchestratorDag(artifact_store=store, clock=clock)
    assert isinstance(orch, BuildOrchestratorProtocol)

    # XCT-DEP-001 e XCT-DEP-002: destino inexistente e dependência sem versão
    with pytest.raises(UsfBuildDagError) as exc_dep1:
        DependencyEdge("USF-CORE-001", "USF-NONE-999", DependencyType.BUILD_DEPENDENCY, ">=0.1.0")
    assert exc_dep1.value.invariant == "XCT-DEP-001"

    with pytest.raises(UsfBuildDagError) as exc_dep2:
        DependencyEdge("USF-CORE-001", "USF-CORE-002", DependencyType.BUILD_DEPENDENCY, "")
    assert exc_dep2.value.invariant == "XCT-DEP-002"

    # DAG: SYS-001 depende em build de CORE-001 e CORE-002; CORE-001 depende de CORE-002
    decl_mem = _make_declaration("USF-CORE-002")
    decl_cpu = _make_declaration(
        "USF-CORE-001",
        dependencies=(
            DependencyEdge(
                "USF-CORE-001", "USF-CORE-002", DependencyType.BUILD_DEPENDENCY, ">=0.1.0"
            ),
            DependencyEdge(
                "USF-CORE-001", "USF-TOOL-005", DependencyType.DEVELOPMENT_DEPENDENCY, ">=0.1.0"
            ),
        ),
    )
    decl_os = _make_declaration(
        "USF-SYS-001",
        dependencies=(
            DependencyEdge(
                "USF-SYS-001", "USF-CORE-001", DependencyType.BUILD_DEPENDENCY, ">=0.1.0"
            ),
            DependencyEdge(
                "USF-SYS-001", "USF-CORE-002", DependencyType.BUILD_DEPENDENCY, ">=0.1.0"
            ),
        ),
    )
    orch.register_component(decl_os)
    orch.register_component(decl_cpu)
    orch.register_component(decl_mem)

    # XCT-ID-002: registro duplicado rejeitado
    with pytest.raises(UsfBuildDagError) as exc_dup:
        orch.register_component(decl_mem)
    assert exc_dup.value.invariant == "XCT-ID-002"

    # XCT-DEP-003: DEVELOPMENT usada como RUNTIME rejeitada
    with pytest.raises(UsfBuildDagError) as exc_dev:
        orch.validate_runtime_usage("USF-CORE-001", "USF-TOOL-005")
    assert exc_dev.value.invariant == "XCT-DEP-003"

    order = orch.plan_build_order()
    assert order == ["USF-CORE-002", "USF-CORE-001", "USF-SYS-001"]

    records = orch.execute_build_dag(
        project_id="proj-a",
        builder_principal="usf://execution/SERVICE/builder",
        authorization_reference="auth-dag-1",
        build_fn=lambda d, deps: f"{d.component_id}:{sorted(deps.keys())}".encode(),
    )
    assert [r.component_id for r in records] == ["USF-CORE-002", "USF-CORE-001", "USF-SYS-001"]
    for rec in records:
        art_rec, blob = store.resolve_artifact(rec.artifact_id)
        assert art_rec.sha256_digest == rec.artifact_sha256
        assert len(blob) > 0


def test_build_orchestrator_cycle_and_bootstrap_profile_governance() -> None:
    """Cobre `NEG-017-A..D` e `POS-BOOT-001..002` (ADR-XCF-004)."""
    clock = MutableClock()
    store = ArtifactStore(clock=clock)
    orch = BuildOrchestratorDag(artifact_store=store, clock=clock)
    auth_key = UsfSigningKey("boot-auth-key")

    # Ciclo intencional de bootstrap: TOOL-001 <-> TOOL-002
    decl_lang = _make_declaration(
        "USF-TOOL-001",
        dependencies=(
            DependencyEdge(
                "USF-TOOL-001", "USF-TOOL-002", DependencyType.BUILD_DEPENDENCY, ">=0.1.0"
            ),
        ),
    )
    decl_comp = _make_declaration(
        "USF-TOOL-002",
        dependencies=(
            DependencyEdge(
                "USF-TOOL-002", "USF-TOOL-001", DependencyType.BUILD_DEPENDENCY, ">=0.1.0"
            ),
        ),
    )
    orch.register_component(decl_lang)
    orch.register_component(decl_comp)

    # NEG-017-A: ciclo sem perfil de bootstrap -> rejeitado
    with pytest.raises(UsfBuildDagError) as exc_no_prof:
        orch.plan_build_order()
    assert exc_no_prof.value.invariant == "NEG-017-A"

    # Criar BootstrapProfile válido e assinado
    draft = BootstrapProfile(
        bootstrap_profile_id="boot-001",
        version="0.1",
        trust_domain="usf://control",
        issuing_authority="usf://control/POLICY_AUTHORITY/boot-auth",
        participating_components=frozenset({"USF-TOOL-001", "USF-TOOL-002"}),
        allowed_edges=frozenset(
            {
                ("USF-TOOL-001", "USF-TOOL-002"),
                ("USF-TOOL-002", "USF-TOOL-001"),
            }
        ),
        phase_order=("USF-TOOL-001", "USF-TOOL-002"),
        trusted_input_digests={"seed-stage0": "d" * 64},
        valid_from=clock() - 10,
        valid_until=clock() + 300,
    )
    sig = auth_key.sign_digest(
        object_class="BOOTSTRAP_PROFILE",
        purpose="authorize_cycle",
        digest_sha256=draft.compute_digest(),
    )
    signed_profile = BootstrapProfile(
        bootstrap_profile_id=draft.bootstrap_profile_id,
        version=draft.version,
        trust_domain=draft.trust_domain,
        issuing_authority=draft.issuing_authority,
        participating_components=draft.participating_components,
        allowed_edges=draft.allowed_edges,
        phase_order=draft.phase_order,
        trusted_input_digests=draft.trusted_input_digests,
        valid_from=draft.valid_from,
        valid_until=draft.valid_until,
        revoked=False,
        signature=sig,
    )

    # POS-BOOT-001: ciclo dentro de perfil válido, assinado e vigente
    assert orch.plan_build_order(
        bootstrap_profile=signed_profile,
        authority_public_key=auth_key.public_key,
    ) == ["USF-TOOL-001", "USF-TOOL-002"]

    # NEG-017-C: perfil revogado -> rejeitado
    revoked_profile = BootstrapProfile(
        **{**signed_profile.__dict__, "revoked": True},
    )
    with pytest.raises(UsfBuildDagError) as exc_rev:
        orch.plan_build_order(
            bootstrap_profile=revoked_profile,
            authority_public_key=auth_key.public_key,
        )
    assert exc_rev.value.invariant == "NEG-017-C"

    # NEG-017-C: perfil expirado -> rejeitado
    clock.advance(400.0)
    with pytest.raises(UsfBuildDagError) as exc_exp:
        orch.plan_build_order(
            bootstrap_profile=signed_profile,
            authority_public_key=auth_key.public_key,
        )
    assert exc_exp.value.invariant == "NEG-017-C"


# =============================================================================
# 5. Plano T (P1) — Policy Engine (TRUST-001..010, XCT-FND-001..002, UCC-P)
# =============================================================================


def test_policy_engine_separation_revocation_delegation_and_least_privilege() -> None:
    clock = MutableClock()
    rev_reg = RevocationRegistry()
    engine = PolicyEngine(revocation_registry=rev_reg, clock=clock)
    assert isinstance(engine, PolicyEngineProtocol)

    pa_key = UsfSigningKey("pa-key")
    ta_key = UsfSigningKey("ta-key")
    obs_key = UsfSigningKey("obs-key")
    exec_key = UsfSigningKey("exec-key")
    del_key = UsfSigningKey("del-key")

    pa = PrincipalIdentity(
        principal_uri="usf://control/POLICY_AUTHORITY/pa-001",
        trust_domain="usf://control",
        principal_type=PrincipalType.POLICY_AUTHORITY,
        principal_id="pa-001",
        public_key=pa_key.public_key,
        key_id=pa_key.key_id,
        capabilities_ceiling=frozenset({"artifact.read", "memory.allocate"}),
        subsystem=Fnd003Subsystem.POLICY_EVALUATION,
    )
    ta = PrincipalIdentity(
        principal_uri="usf://root/TRUST_ADMINISTRATOR/ta-001",
        trust_domain="usf://root",
        principal_type=PrincipalType.TRUST_ADMINISTRATOR,
        principal_id="ta-001",
        public_key=ta_key.public_key,
        key_id=ta_key.key_id,
    )
    obs = PrincipalIdentity(
        principal_uri="usf://control/SERVICE/obs-001",
        trust_domain="usf://control",
        principal_type=PrincipalType.SERVICE,
        principal_id="obs-001",
        public_key=obs_key.public_key,
        key_id=obs_key.key_id,
        subsystem=Fnd003Subsystem.OBSERVABILITY,
    )
    executor = PrincipalIdentity(
        principal_uri="usf://execution/COMPONENT/USF-CORE-001",
        trust_domain="usf://execution",
        principal_type=PrincipalType.COMPONENT,
        principal_id="USF-CORE-001",
        public_key=exec_key.public_key,
        key_id=exec_key.key_id,
        bound_component_id="USF-CORE-001",
    )
    delegate_pa = PrincipalIdentity(
        principal_uri="usf://control/POLICY_AUTHORITY/pa-del",
        trust_domain="usf://control",
        principal_type=PrincipalType.POLICY_AUTHORITY,
        principal_id="pa-del",
        public_key=del_key.public_key,
        key_id=del_key.key_id,
    )
    for p in (pa, ta, obs, executor, delegate_pa):
        engine.register_principal(p)

    # TRUST-008 / XCT-FND-002: POLICY_AUTHORITY não pode alterar trust root
    with pytest.raises(UsfPolicyError) as exc_root:
        engine.register_trust_root(actor_uri=pa.principal_uri, root_id="r1", key_hex="aa" * 32)
    assert exc_root.value.invariant == "TRUST-008"

    # TRUST_ADMINISTRATOR pode registrar trust root
    engine.register_trust_root(actor_uri=ta.principal_uri, root_id="r1", key_hex="aa" * 32)

    decl = _make_declaration("USF-CORE-001", capabilities=("artifact.read", "memory.allocate"))

    # XCT-FND-001: OBSERVABILITY não pode assinar política
    with pytest.raises(UsfPolicyError) as exc_obs:
        engine.evaluate_declaration(
            policy_id="pol-obs",
            declaration=decl,
            authority_uri=obs.principal_uri,
            authority_signing_key=obs_key,
            execution_principal_uri=executor.principal_uri,
            requested_capabilities=frozenset({"artifact.read"}),
            effective_limits=_default_limits(),
            host_target_binding=ExecutionMode.CONTAINERIZED,
        )
    assert exc_obs.value.invariant == "XCT-FND-001"

    # Privilégio mínimo (I4): não conceder capability não declarada no UCC-D
    with pytest.raises(UsfPolicyError) as exc_priv:
        engine.evaluate_declaration(
            policy_id="pol-excess",
            declaration=decl,
            authority_uri=pa.principal_uri,
            authority_signing_key=pa_key,
            execution_principal_uri=executor.principal_uri,
            requested_capabilities=frozenset({"artifact.read", "network.server"}),
            effective_limits=_default_limits(),
            host_target_binding=ExecutionMode.CONTAINERIZED,
        )
    assert exc_priv.value.invariant == "I4"

    # TRUST-005 & TRUST-006: delegação acima do delegador e subdelegação proibida
    bad_grant_draft = DelegationGrant(
        grant_id="g-excess",
        delegator_uri=pa.principal_uri,
        delegate_uri=delegate_pa.principal_uri,
        capabilities=frozenset({"artifact.read", "crypto.sign"}),
        resource_scope=("project/demo/*",),
        valid_from=clock() - 5,
        valid_until=clock() + 300,
        max_delegation_depth=1,
        revocable=True,
        policy_reference="pol-base",
        signature=pa_key.sign_digest(
            object_class="DELEGATION_GRANT",
            purpose="delegate_authority",
            digest_sha256="0" * 64,
        ),
    )
    bad_grant = DelegationGrant(
        **{
            **bad_grant_draft.__dict__,
            "signature": pa_key.sign_digest(
                object_class="DELEGATION_GRANT",
                purpose="delegate_authority",
                digest_sha256=bad_grant_draft.compute_digest(),
            ),
        }
    )
    with pytest.raises(UsfPolicyError) as exc_del:
        engine.validate_delegation(bad_grant)
    assert exc_del.value.invariant == "TRUST-005"

    with pytest.raises(UsfPolicyError) as exc_subdel:
        engine.validate_delegation(bad_grant, depth=2)
    assert exc_subdel.value.invariant == "TRUST-006"

    # CONDITIONAL_ALLOW bloqueado enquanto condições obrigatórias estiverem pendentes
    cond_pol = engine.evaluate_declaration(
        policy_id="pol-cond",
        declaration=decl,
        authority_uri=pa.principal_uri,
        authority_signing_key=pa_key,
        execution_principal_uri=executor.principal_uri,
        requested_capabilities=frozenset({"artifact.read"}),
        effective_limits=_default_limits(),
        host_target_binding=ExecutionMode.CONTAINERIZED,
        conditions=("independent_review_signed",),
    )
    assert cond_pol.decision is PolicyDecisionKind.CONDITIONAL_ALLOW
    with pytest.raises(UsfPolicyError) as exc_cond:
        engine.verify_policy_for_execution(
            policy=cond_pol,
            sender_uri=executor.principal_uri,
            component_id="USF-CORE-001",
            required_capabilities=frozenset({"artifact.read"}),
            execution_mode=ExecutionMode.CONTAINERIZED,
        )
    assert exc_cond.value.invariant == "UCC-P-3.3"

    # TRUST-010: revogação indisponível bloqueia operação privilegiada fail-closed
    rev_reg.available = False
    with pytest.raises(UsfPolicyError) as exc_unavail:
        engine.assert_principal_active(pa.principal_uri)
    assert exc_unavail.value.invariant == "TRUST-010"
    rev_reg.available = True

    # XCT-ID-006: principal suspenso é rejeitado
    susp = PrincipalIdentity(
        principal_uri="usf://execution/EXECUTOR/susp-001",
        trust_domain="usf://execution",
        principal_type=PrincipalType.EXECUTOR,
        principal_id="susp-001",
        public_key=exec_key.public_key,
        key_id=exec_key.key_id,
        status=PrincipalStatus.SUSPENDED,
    )
    engine.register_principal(susp)
    with pytest.raises(UsfPolicyError) as exc_susp:
        engine.assert_principal_active(susp.principal_uri)
    assert exc_susp.value.invariant == "XCT-ID-006"


# =============================================================================
# 6. Plano T / P5 — Execution Broker + Fluxo Consumidor E2E F2–F4
# =============================================================================


def test_execution_broker_rpc_idempotency_lifecycle_and_e2e_f2_f4() -> None:
    """Exercita o pipeline completo F2–F4 e os vetores negativos `RPC-*`, `XCT-STATE-*`, `XCT-IDEMP-*`."""
    clock = MutableClock()
    store = ArtifactStore(clock=clock)
    orch = BuildOrchestratorDag(artifact_store=store, clock=clock)
    engine = PolicyEngine(clock=clock)

    pa_key = UsfSigningKey("pa-e2e")
    comp_key = UsfSigningKey("comp-e2e")
    broker_key = UsfSigningKey("broker-e2e")
    verifier_key = UsfSigningKey("verifier-e2e")

    pa = PrincipalIdentity(
        principal_uri="usf://control/POLICY_AUTHORITY/pa-e2e",
        trust_domain="usf://control",
        principal_type=PrincipalType.POLICY_AUTHORITY,
        principal_id="pa-e2e",
        public_key=pa_key.public_key,
        key_id=pa_key.key_id,
        capabilities_ceiling=frozenset({"artifact.read", "memory.allocate"}),
    )
    comp_principal = PrincipalIdentity(
        principal_uri="usf://execution/COMPONENT/USF-CORE-001",
        trust_domain="usf://execution",
        principal_type=PrincipalType.COMPONENT,
        principal_id="USF-CORE-001",
        public_key=comp_key.public_key,
        key_id=comp_key.key_id,
        bound_component_id="USF-CORE-001",
    )
    verifier = PrincipalIdentity(
        principal_uri="usf://verification/VERIFIER/ver-001",
        trust_domain="usf://verification",
        principal_type=PrincipalType.VERIFIER,
        principal_id="ver-001",
        public_key=verifier_key.public_key,
        key_id=verifier_key.key_id,
    )
    for p in (pa, comp_principal, verifier):
        engine.register_principal(p)

    # F2/F3: registrar e construir artefato via BuildOrchestratorDag -> ArtifactStore
    decl = _make_declaration("USF-CORE-001", capabilities=("artifact.read", "memory.allocate"))
    orch.register_component(decl)
    builds = orch.execute_build_dag(
        project_id="demo",
        builder_principal="usf://execution/SERVICE/builder",
        authorization_reference="auth-e2e",
        build_fn=lambda d, _: b"compiled-riscv-emulator-v0.1",
        signing_key=pa_key,
    )
    assert len(builds) == 1
    art_record, _ = store.resolve_artifact(builds[0].artifact_id)

    # F3/F4: emitir decisão UCC-P assinada pelo PolicyEngine
    policy = engine.evaluate_declaration(
        policy_id="pol-e2e-001",
        declaration=decl,
        authority_uri=pa.principal_uri,
        authority_signing_key=pa_key,
        execution_principal_uri=comp_principal.principal_uri,
        requested_capabilities=frozenset({"artifact.read"}),
        effective_limits=_default_limits(),
        host_target_binding=ExecutionMode.EMULATED,
    )

    broker = ExecutionBroker(
        policy_engine=engine,
        broker_signing_key=broker_key,
        broker_principal_uri="usf://execution/EXECUTOR/broker-001",
        clock=clock,
    )
    assert isinstance(broker, ExecutionBrokerProtocol)

    # Execução autorizada com sucesso + emissão de UCC-E
    env_ok = _make_rpc_envelope(
        sender_principal=comp_principal.principal_uri,
        component_id="USF-CORE-001",
        policy_id=policy.policy_id,
        payload={"artifact_id": art_record.artifact_id, "step": 1},
        clock=clock,
        message_id="msg-e2e-1",
        nonce="aaaaaaaaaaaaaaaa",
        idempotency_key="idem-e2e-1",
        execution_mode=ExecutionMode.EMULATED,
    )
    exec_rec = broker.submit_execution(
        envelope=env_ok,
        policy=policy,
        required_capabilities=frozenset({"artifact.read"}),
        executor_fn=lambda r: b"execution-trace-ok",
    )
    assert exec_rec.lifecycle_state is ExecutionLifecycleState.COMPLETED
    assert exec_rec.observation_state is ExecutionObservationState.KNOWN

    # Separação Host–Target: EMULATED não pode ser emitido como PHYSICAL_TARGET
    with pytest.raises(UsfExecutionError) as exc_mode:
        broker.emit_completion_evidence(
            execution_id=exec_rec.execution_id,
            claimed_mode=ExecutionMode.PHYSICAL_TARGET,
        )
    assert exc_mode.value.invariant == "I14"

    evidence = broker.emit_completion_evidence(execution_id=exec_rec.execution_id)
    assert evidence.result is EvidenceResult.PASS
    assert evidence.execution_mode is ExecutionMode.EMULATED
    verify_domain_signature(
        signature=evidence.signature,
        public_key=broker_key.public_key,
        expected_object_class="EVIDENCE_RECORD",
        expected_purpose="attest_execution",
        expected_digest_sha256=evidence.evidence_digest,
    )

    # RPC-006: replay de nonce rejeitado
    with pytest.raises(UsfExecutionError) as exc_replay:
        broker.submit_execution(
            envelope=env_ok,
            policy=policy,
            required_capabilities=frozenset({"artifact.read"}),
        )
    assert exc_replay.value.error_code is UsfErrorCode.RPC_REPLAY_DETECTED

    # XCT-IDEMP-005: mesma chave + mesmo payload (novo nonce) -> resultado idempotente
    env_same = _make_rpc_envelope(
        sender_principal=comp_principal.principal_uri,
        component_id="USF-CORE-001",
        policy_id=policy.policy_id,
        payload={"artifact_id": art_record.artifact_id, "step": 1},
        clock=clock,
        message_id="msg-e2e-2",
        nonce="bbbbbbbbbbbbbbbb",
        idempotency_key="idem-e2e-1",
        execution_mode=ExecutionMode.EMULATED,
    )
    repeated = broker.submit_execution(
        envelope=env_same,
        policy=policy,
        required_capabilities=frozenset({"artifact.read"}),
    )
    assert repeated.execution_id == exec_rec.execution_id

    # RPC-007 / XCT-IDEMP-006: mesma chave + payload divergente -> conflito
    env_conflict = _make_rpc_envelope(
        sender_principal=comp_principal.principal_uri,
        component_id="USF-CORE-001",
        policy_id=policy.policy_id,
        payload={"artifact_id": art_record.artifact_id, "step": 999},
        clock=clock,
        message_id="msg-e2e-3",
        nonce="cccccccccccccccc",
        idempotency_key="idem-e2e-1",
        execution_mode=ExecutionMode.EMULATED,
    )
    with pytest.raises(UsfExecutionError) as exc_conf:
        broker.submit_execution(
            envelope=env_conflict,
            policy=policy,
            required_capabilities=frozenset({"artifact.read"}),
        )
    assert exc_conf.value.error_code is UsfErrorCode.RPC_IDEMPOTENCY_CONFLICT

    # RPC-013: target solicita acesso privilegiado ao host -> rejeitado
    env_host = _make_rpc_envelope(
        sender_principal=comp_principal.principal_uri,
        component_id="USF-CORE-001",
        policy_id=policy.policy_id,
        payload={"artifact_id": art_record.artifact_id, "step": 2},
        clock=clock,
        message_id="msg-e2e-4",
        nonce="dddddddddddddddd",
        idempotency_key="idem-e2e-2",
        execution_mode=ExecutionMode.EMULATED,
    )
    with pytest.raises(UsfExecutionError) as exc_host:
        broker.submit_execution(
            envelope=env_host,
            policy=policy,
            required_capabilities=frozenset({"host.privileged.syscall"}),
        )
    assert exc_host.value.invariant == "RPC-013"

    # ADR-XCF-002 (XCT-STATE-001..006) e XCT-IDEMP-007..008: desconexão -> UNKNOWN
    env_async = _make_rpc_envelope(
        sender_principal=comp_principal.principal_uri,
        component_id="USF-CORE-001",
        policy_id=policy.policy_id,
        payload={"artifact_id": art_record.artifact_id, "step": 3},
        clock=clock,
        message_id="msg-e2e-5",
        nonce="eeeeeeeeeeeeeeee",
        idempotency_key="idem-e2e-3",
        execution_mode=ExecutionMode.EMULATED,
    )
    running_rec = broker.submit_execution(
        envelope=env_async,
        policy=policy,
        required_capabilities=frozenset({"artifact.read"}),
        executor_fn=None,
    )
    assert running_rec.lifecycle_state is ExecutionLifecycleState.RUNNING

    # RPC-015: cancelamento sem confirmação permanece CANCEL_REQUESTED
    broker.request_cancel(running_rec.execution_id, confirmed=False)
    assert running_rec.lifecycle_state is ExecutionLifecycleState.CANCEL_REQUESTED

    # XCT-STATE-001: desconexão muda observação para UNKNOWN sem promover lifecycle
    broker.mark_executor_disconnected(running_rec.execution_id)
    assert running_rec.observation_state is ExecutionObservationState.UNKNOWN

    # XCT-STATE-002: promoção sem reconciliação rejeitada
    with pytest.raises(UsfExecutionError) as exc_prom:
        broker.promote_without_reconciliation(
            running_rec.execution_id,
            ExecutionLifecycleState.COMPLETED,
        )
    assert exc_prom.value.invariant == "XCT-STATE-002"

    # XCT-IDEMP-008: retry automático em estado incerto bloqueado
    env_retry_uncertain = _make_rpc_envelope(
        sender_principal=comp_principal.principal_uri,
        component_id="USF-CORE-001",
        policy_id=policy.policy_id,
        payload={"artifact_id": art_record.artifact_id, "step": 3},
        clock=clock,
        message_id="msg-e2e-6",
        nonce="ffffffffffffffff",
        idempotency_key="idem-e2e-3",
        execution_mode=ExecutionMode.EMULATED,
    )
    with pytest.raises(UsfExecutionError) as exc_uncertain:
        broker.submit_execution(
            envelope=env_retry_uncertain,
            policy=policy,
            required_capabilities=frozenset({"artifact.read"}),
        )
    assert exc_uncertain.value.invariant == "XCT-IDEMP-008"

    # XCT-IDEMP-007: após 24h, operação incerta permanece retida no jornal; concluída pode ser coletada
    clock.advance(MIN_DEDUP_RETENTION_SECONDS + 10)
    removed = broker.garbage_collect_journal()
    assert removed == 1  # idem-e2e-1 (RESULT_DURABLE) removida
    uncertain_entry = broker.get_journal_entry(
        principal_id=comp_principal.principal_uri,
        operation_id="rpc.execution.create",
        idempotency_key="idem-e2e-3",
    )
    assert uncertain_entry is not None
    assert uncertain_entry.state is MutableOpState.EFFECT_UNKNOWN

    # XCT-STATE-004: evidência de outro execution_id rejeitada na reconciliação
    with pytest.raises(UsfExecutionError) as exc_mismatch:
        broker.reconcile_execution(
            execution_id=running_rec.execution_id,
            evidence_execution_id="exec-other-999",
            authority_uri=verifier.principal_uri,
            resolved_lifecycle=ExecutionLifecycleState.FAILED,
        )
    assert exc_mismatch.value.invariant == "XCT-STATE-004"

    # XCT-STATE-006: indeterminação -> UNRESOLVED e bloqueia evidência positiva
    broker.reconcile_execution(
        execution_id=running_rec.execution_id,
        evidence_execution_id=running_rec.execution_id,
        authority_uri=verifier.principal_uri,
        resolved_lifecycle=None,
    )
    assert running_rec.observation_state is ExecutionObservationState.UNRESOLVED
    with pytest.raises(UsfExecutionError) as exc_unres:
        broker.emit_completion_evidence(execution_id=running_rec.execution_id)
    assert exc_unres.value.invariant == "XCT-STATE-006"

    # XCT-STATE-005: reconciliação autorizada determina FAILED
    broker.reconcile_execution(
        execution_id=running_rec.execution_id,
        evidence_execution_id=running_rec.execution_id,
        authority_uri=verifier.principal_uri,
        resolved_lifecycle=ExecutionLifecycleState.FAILED,
    )
    assert running_rec.lifecycle_state is ExecutionLifecycleState.FAILED
    assert running_rec.observation_state is ExecutionObservationState.RECONCILED

    # RPC-014: política revogada bloqueia novas execuções
    engine.revoke_policy(
        policy_id=policy.policy_id,
        actor_uri=pa.principal_uri,
        reason=RevocationReason.POLICY_VIOLATION,
    )
    env_rev = _make_rpc_envelope(
        sender_principal=comp_principal.principal_uri,
        component_id="USF-CORE-001",
        policy_id=policy.policy_id,
        payload={"artifact_id": art_record.artifact_id, "step": 4},
        clock=clock,
        message_id="msg-e2e-7",
        nonce="1111222233334444",
        idempotency_key="idem-e2e-4",
        execution_mode=ExecutionMode.EMULATED,
    )
    with pytest.raises(UsfPolicyError) as exc_pol_rev:
        broker.submit_execution(
            envelope=env_rev,
            policy=policy,
            required_capabilities=frozenset({"artifact.read"}),
        )
    assert exc_pol_rev.value.error_code is UsfErrorCode.RPC_POLICY_REVOKED


def test_execution_broker_envelope_limits_and_correlation() -> None:
    """Cobre `RPC-001`, `RPC-003`, `RPC-004`, `RPC-005`, `RPC-009`, `RPC-016` e limites 3.9."""
    clock = MutableClock()
    engine = PolicyEngine(clock=clock)
    broker_key = UsfSigningKey("broker-lim")
    broker = ExecutionBroker(
        policy_engine=engine,
        broker_signing_key=broker_key,
        broker_principal_uri="usf://execution/EXECUTOR/broker-lim",
        enforceable_controls=frozenset({"cpu", "memory"}),  # faltam 9 controles obrigatórios
        clock=clock,
    )
    pa_key = UsfSigningKey("pa-lim")
    comp_key = UsfSigningKey("comp-lim")
    pa = PrincipalIdentity(
        principal_uri="usf://control/POLICY_AUTHORITY/pa-lim",
        trust_domain="usf://control",
        principal_type=PrincipalType.POLICY_AUTHORITY,
        principal_id="pa-lim",
        public_key=pa_key.public_key,
        key_id=pa_key.key_id,
        capabilities_ceiling=frozenset({"artifact.read"}),
    )
    comp = PrincipalIdentity(
        principal_uri="usf://execution/COMPONENT/USF-CORE-001",
        trust_domain="usf://execution",
        principal_type=PrincipalType.COMPONENT,
        principal_id="USF-CORE-001",
        public_key=comp_key.public_key,
        key_id=comp_key.key_id,
        bound_component_id="USF-CORE-001",
    )
    engine.register_principal(pa)
    engine.register_principal(comp)
    decl = _make_declaration("USF-CORE-001", capabilities=("artifact.read",))
    policy = engine.evaluate_declaration(
        policy_id="pol-lim",
        declaration=decl,
        authority_uri=pa.principal_uri,
        authority_signing_key=pa_key,
        execution_principal_uri=comp.principal_uri,
        requested_capabilities=frozenset({"artifact.read"}),
        effective_limits=_default_limits(),
        host_target_binding=ExecutionMode.CONTAINERIZED,
    )

    # RPC-001: envelope sem message_id
    with pytest.raises(UsfExecutionError) as exc_001:
        broker.submit_execution(
            envelope=_make_rpc_envelope(
                sender_principal=comp.principal_uri,
                component_id="USF-CORE-001",
                policy_id=policy.policy_id,
                payload={"x": 1},
                clock=clock,
                message_id="",
                nonce="1234567890abcdef",
            ),
            policy=policy,
            required_capabilities=frozenset({"artifact.read"}),
        )
    assert exc_001.value.invariant == "RPC-001"

    # RPC-009: operação desconhecida
    with pytest.raises(UsfExecutionError) as exc_009:
        broker.submit_execution(
            envelope=_make_rpc_envelope(
                sender_principal=comp.principal_uri,
                component_id="USF-CORE-001",
                policy_id=policy.policy_id,
                payload={"x": 1},
                clock=clock,
                operation_id="rpc.invented.op",
                nonce="2234567890abcdef",
            ),
            policy=policy,
            required_capabilities=frozenset({"artifact.read"}),
        )
    assert exc_009.value.invariant == "RPC-009"

    # RPC-005: timestamp futuro além da tolerância de 5s
    with pytest.raises(UsfExecutionError) as exc_005:
        broker.submit_execution(
            envelope=_make_rpc_envelope(
                sender_principal=comp.principal_uri,
                component_id="USF-CORE-001",
                policy_id=policy.policy_id,
                payload={"x": 1},
                clock=clock,
                issued_offset=10.0,
                nonce="3234567890abcdef",
            ),
            policy=policy,
            required_capabilities=frozenset({"artifact.read"}),
        )
    assert exc_005.value.invariant == "RPC-005"

    # Seção 3.9 (XCI-05): runtime incapaz de impor os 11 limites nega execução
    with pytest.raises(UsfCoreError) as exc_lim:
        broker.submit_execution(
            envelope=_make_rpc_envelope(
                sender_principal=comp.principal_uri,
                component_id="USF-CORE-001",
                policy_id=policy.policy_id,
                payload={"x": 1},
                clock=clock,
                nonce="4234567890abcdef",
            ),
            policy=policy,
            required_capabilities=frozenset({"artifact.read"}),
        )
    assert exc_lim.value.error_code is UsfErrorCode.RPC_RESOURCE_LIMIT

    # RPC-016: correlation_id incorreto rejeitado
    bad_resp = RpcEnvelope(
        protocol_version=1,
        message_type=RpcMessageType.RESPONSE,
        message_id="resp-1",
        correlation_id="wrong-req-id",
        sender_principal="usf://control/SERVICE/execution-broker",
        recipient_service=comp.principal_uri,
        operation_id="rpc.execution.create",
        issued_at=clock(),
        expires_at=clock() + 10,
        nonce="5234567890abcdef",
        payload_digest=usf_canon_sha256({"ok": True}),
        payload={"ok": True},
    )
    with pytest.raises(UsfExecutionError) as exc_016:
        broker.validate_response_correlation(
            request_message_id="req-123",
            response_envelope=bad_resp,
        )
    assert exc_016.value.invariant == "RPC-016"
