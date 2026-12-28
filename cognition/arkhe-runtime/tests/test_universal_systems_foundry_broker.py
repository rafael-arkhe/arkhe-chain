"""Testes unitários e negativos do Execution Broker + Policy Engine da USF (`F4` / `T`)."""

from __future__ import annotations

from dataclasses import replace

import pytest
from arkhe_runtime.universal_systems_foundry_broker import (
    LAB_10_COMPONENT_ID,
    BrokerAuthorityError,
    ExecutionBroker,
    ExecutionBrokerProtocol,
    ExecutionEnvironment,
    ExecutionMode,
    ExecutionState,
    IdentityCollisionError,
    PolicyDeniedError,
    PolicyEngine,
    PolicyEngineProtocol,
    PolicyOutcome,
    PolicyRule,
    ResourceLimits,
    UccExecutionRequest,
    UiSettingsIntent,
)
from arkhe_runtime.universal_systems_foundry_store import (
    CanonicalizationMode,
    EvidenceRecord,
    EvidenceStatus,
    ImmutableArtifactStore,
    LifecycleState,
)


def _limits() -> ResourceLimits:
    return ResourceLimits(
        cpu_ms=1000,
        memory_mb=256,
        max_processes=4,
        max_threads=8,
        storage_mb=128,
        timeout_ms=5000,
        io_mbps=50,
        max_output_bytes=65536,
        network_policy="deny_all",
        filesystem_policy="read_only:/workspace",
        allowed_devices=(),
        termination_policy="sigkill_on_timeout",
        persistence_policy="ephemeral",
        observability_policy="structured_audit_only",
    )


def _register_verified_artifact(
    store: ImmutableArtifactStore,
    *,
    artifact_id: str,
    component_id: str,
    payload: bytes = b"usf-artifact-bytes",
    lifecycle_state: LifecycleState = LifecycleState.VERIFIED,
) -> str:
    contract, _ = store.put_artifact(
        artifact_id=artifact_id,
        component_id=component_id,
        artifact_type="binary",
        content=payload,
        canonicalization_mode=CanonicalizationMode.RAW_BYTES,
        origin_ref=f"git://arkhe-chain/labs/{component_id.lower()}@v1",
        build_process="usf-build-v1",
        build_environment="linux-x86_64-hermetic",
    )
    if lifecycle_state in {LifecycleState.VERIFIED, LifecycleState.HOMOLOGATED}:
        evc = EvidenceRecord(
            evidence_id=f"evc-{artifact_id}",
            subject_ref=component_id,
            artifact_id=artifact_id,
            artifact_digest=contract.content_digest,
            claim="Verificado em suíte de conformidade.",
            method="conformance_harness_v1",
            environment="linux-x86_64",
            executor_identity="usf://execution/EXECUTOR/worker-01",
            inputs_digest="sha256:" + ("1" * 64),
            outputs_digest="sha256:" + ("2" * 64),
            timestamp="2026-12-27T12:00:00Z",
            result=EvidenceStatus.PASS,
            independent_verifier=(
                "usf://verification/VERIFIER/ind-01"
                if lifecycle_state is LifecycleState.HOMOLOGATED
                else None
            ),
        )
        store.register_evidence(evc)
        store.set_component_lifecycle(
            component_id=component_id,
            artifact_id=artifact_id,
            state=lifecycle_state,
            evidence_ids=(evc.evidence_id,),
        )
    else:
        store.set_component_lifecycle(
            component_id=component_id,
            artifact_id=artifact_id,
            state=lifecycle_state,
        )
    return contract.content_digest


def _request(
    *,
    component_id: str,
    artifact_id: str,
    principal_id: str = "usf://control/PRINCIPAL/operator-01",
    environment: ExecutionEnvironment = ExecutionEnvironment.STAGING,
    requested_permissions: tuple[str, ...] = ("filesystem:read_only:/workspace",),
    declared_lifecycle_state: LifecycleState = LifecycleState.VERIFIED,
    dependencies: tuple[str, ...] = (),
) -> UccExecutionRequest:
    return UccExecutionRequest(
        component_id=component_id,
        artifact_id=artifact_id,
        principal_id=principal_id,
        environment=environment,
        execution_mode=ExecutionMode.CONTAINERIZED,
        host_environment_id="host-linux-x86_64",
        target_environment_id="sandbox-01",
        requested_runtime="wasm_sandbox",
        target_arch="x86_64",
        requested_permissions=requested_permissions,
        resource_limits=_limits(),
        inputs=("in:bytecode",),
        expected_outputs=("out:trace",),
        declared_lifecycle_state=declared_lifecycle_state,
        dependencies=dependencies,
    )


class TestExecutionBrokerExclusiveAuthorityAndPolicy:
    def test_broker_is_exclusive_ec_authority_and_rejects_forged_or_tampered_ec(self) -> None:
        store = ImmutableArtifactStore()
        _register_verified_artifact(store, artifact_id="art-vm-01", component_id="LAB-03")
        policy = PolicyEngine(store=store)
        policy.add_rule(
            PolicyRule(
                policy_id="pol-op-01",
                principal_id="usf://control/PRINCIPAL/operator-01",
                allowed_permissions=frozenset({"filesystem:read_only:/workspace"}),
                allowed_environments=frozenset({ExecutionEnvironment.STAGING}),
            )
        )
        broker = ExecutionBroker(store=store, policy_engine=policy)
        assert isinstance(policy, PolicyEngineProtocol)
        assert isinstance(broker, ExecutionBrokerProtocol)

        ec = broker.issue_execution_contract(
            _request(component_id="LAB-03", artifact_id="art-vm-01")
        )
        assert broker.verify_execution_contract(ec) is True

        # Adulteração de permissões no EC selado falha fechado.
        forged_ec = replace(
            ec,
            granted_permissions=("filesystem:read_only:/workspace", "network:egress_all"),
        )
        assert broker.verify_execution_contract(forged_ec) is False
        with pytest.raises(BrokerAuthorityError) as exc_forged:
            broker.execute_contract(forged_ec, runner=lambda contract: "should-not-run")
        assert exc_forged.value.error_code == "ERR_UNTRUSTED_EXECUTION_CONTRACT"

        # Execução legítima produz recibo COMPLETED; replay do mesmo EC é bloqueado (`USF-I03`).
        receipt = broker.execute_contract(ec, runner=lambda contract: {"exit_code": 0})
        assert receipt.state is ExecutionState.COMPLETED
        assert receipt.output == {"exit_code": 0}

        with pytest.raises(BrokerAuthorityError) as exc_replay:
            broker.execute_contract(ec, runner=lambda contract: {"exit_code": 0})
        assert exc_replay.value.error_code == "ERR_EXECUTION_ID_CONSUMED"

    def test_ucc_requested_permissions_fail_closed_and_when_policy_engine_unavailable(
        self,
    ) -> None:
        store = ImmutableArtifactStore()
        _register_verified_artifact(store, artifact_id="art-db-01", component_id="LAB-02")
        policy = PolicyEngine(store=store)
        policy.add_rule(
            PolicyRule(
                policy_id="pol-limited",
                principal_id="usf://control/PRINCIPAL/operator-01",
                allowed_permissions=frozenset({"filesystem:read_only:/workspace"}),
                allowed_environments=frozenset({ExecutionEnvironment.STAGING}),
            )
        )
        broker = ExecutionBroker(store=store, policy_engine=policy)

        # Permissão não aprovada -> DENY (`USF-I02`).
        with pytest.raises(PolicyDeniedError) as exc_denied:
            broker.issue_execution_contract(
                _request(
                    component_id="LAB-02",
                    artifact_id="art-db-01",
                    requested_permissions=("filesystem:read_only:/workspace", "host:raw_socket"),
                )
            )
        assert exc_denied.value.decision is not None
        assert exc_denied.value.decision.outcome is PolicyOutcome.DENY
        assert exc_denied.value.decision.reason_code == "PERMISSION_NOT_APPROVED"

        # Indisponibilidade do Policy Engine -> fail-closed (`USF-I14`).
        policy.set_available(False)
        with pytest.raises(PolicyDeniedError) as exc_unavail:
            broker.issue_execution_contract(
                _request(component_id="LAB-02", artifact_id="art-db-01")
            )
        assert exc_unavail.value.decision is not None
        assert exc_unavail.value.decision.reason_code == "SERVICE_UNAVAILABLE"


class TestUiSettingsBarrierLab10VetoAndCascadingBlocks:
    def test_ui_settings_intent_must_pass_policy_engine_and_cannot_bypass_th12(self) -> None:
        store = ImmutableArtifactStore()
        policy = PolicyEngine(store=store)
        policy.add_rule(
            PolicyRule(
                policy_id="pol-ui-settings",
                principal_id="usf://control/PRINCIPAL/operator-01",
                allowed_permissions=frozenset({"filesystem:read_only:/workspace"}),
                allowed_environments=frozenset({ExecutionEnvironment.STAGING}),
                allowed_ui_actions=frozenset({"update_log_level"}),
            )
        )
        broker = ExecutionBroker(store=store, policy_engine=policy)

        # Ação autorizada pela política do servidor -> aplicada.
        allowed_intent = UiSettingsIntent(
            intent_id="ui-int-001",
            actor_id="usf://control/PRINCIPAL/operator-01",
            target_component_id="LAB-04",
            action="update_log_level",
            requested_changes={"log_level": "INFO"},
        )
        res_ok = broker.submit_ui_settings_intent(allowed_intent)
        assert res_ok.applied is True
        assert res_ok.policy_decision.outcome is PolicyOutcome.ALLOW

        # Tentativa de bypass via flag da UI -> rejeitada (`TH-12` / `USF-I15`).
        bypass_intent = UiSettingsIntent(
            intent_id="ui-int-002",
            actor_id="usf://control/PRINCIPAL/operator-01",
            target_component_id="LAB-04",
            action="update_log_level",
            requested_changes={"log_level": "DEBUG"},
            ui_claimed_override=True,
        )
        res_bypass = broker.submit_ui_settings_intent(bypass_intent)
        assert res_bypass.applied is False
        assert res_bypass.policy_decision.outcome is PolicyOutcome.DENY
        assert res_bypass.policy_decision.reason_code == "ERR_UI_AUTHORITY_BYPASS"

        # Tentativa da UI de promover componente para HOMOLOGATED diretamente (`USF-I10`/`TH-12`).
        promote_intent = UiSettingsIntent(
            intent_id="ui-int-003",
            actor_id="usf://control/PRINCIPAL/operator-01",
            target_component_id="LAB-04",
            action="set_homologated",
            requested_changes={"lifecycle_state": "HOMOLOGATED"},
        )
        res_promote = broker.submit_ui_settings_intent(promote_intent)
        assert res_promote.applied is False
        assert res_promote.policy_decision.outcome is PolicyOutcome.DENY
        assert res_promote.policy_decision.reason_code == "ERR_UI_AUTHORITY_BYPASS"

    def test_lab10_absolute_veto_in_production_direct_and_transitive_even_for_admin(self) -> None:
        store = ImmutableArtifactStore()
        _register_verified_artifact(
            store,
            artifact_id="art-lab10-01",
            component_id=LAB_10_COMPONENT_ID,
            lifecycle_state=LifecycleState.HOMOLOGATED,
        )
        _register_verified_artifact(
            store,
            artifact_id="art-lab09-01",
            component_id="LAB-09",
            lifecycle_state=LifecycleState.HOMOLOGATED,
        )

        policy = PolicyEngine(store=store)
        policy.add_rule(
            PolicyRule(
                policy_id="pol-superadmin",
                principal_id="usf://control/PRINCIPAL/admin-01",
                allowed_permissions=frozenset({"*", "filesystem:read_only:/workspace"}),
                allowed_environments=frozenset(ExecutionEnvironment),
            )
        )
        broker = ExecutionBroker(store=store, policy_engine=policy)

        # LAB-10 em EXPERIMENTAL -> permitido.
        ec_exp = broker.issue_execution_contract(
            _request(
                component_id=LAB_10_COMPONENT_ID,
                artifact_id="art-lab10-01",
                principal_id="usf://control/PRINCIPAL/admin-01",
                environment=ExecutionEnvironment.EXPERIMENTAL,
            )
        )
        assert ec_exp.component_id == LAB_10_COMPONENT_ID

        # LAB-10 direto em PRODUCTION -> VETO ABSOLUTO mesmo para admin.
        with pytest.raises(PolicyDeniedError) as exc_direct:
            broker.issue_execution_contract(
                _request(
                    component_id=LAB_10_COMPONENT_ID,
                    artifact_id="art-lab10-01",
                    principal_id="usf://control/PRINCIPAL/admin-01",
                    environment=ExecutionEnvironment.PRODUCTION,
                )
            )
        assert exc_direct.value.decision is not None
        assert exc_direct.value.decision.reason_code == "ERR_LAB10_PRODUCTION_VETO"

        # LAB-09 dependendo transitivamente de LAB-10 em PRODUCTION -> VETO ABSOLUTO.
        dep_graph = {"LAB-09": ("LAB-21",), "LAB-21": (LAB_10_COMPONENT_ID,)}
        with pytest.raises(PolicyDeniedError) as exc_transitive:
            broker.issue_execution_contract(
                _request(
                    component_id="LAB-09",
                    artifact_id="art-lab09-01",
                    principal_id="usf://control/PRINCIPAL/admin-01",
                    environment=ExecutionEnvironment.PRODUCTION,
                    dependencies=("LAB-21",),
                ),
                dependency_graph=dep_graph,
            )
        assert exc_transitive.value.decision is not None
        assert exc_transitive.value.decision.reason_code == "ERR_LAB10_PRODUCTION_VETO"
        assert LAB_10_COMPONENT_ID in exc_transitive.value.decision.blocked_dependencies

    def test_cascading_block_for_quarantined_and_revoked_dependencies_and_identity_stability(
        self,
    ) -> None:
        store = ImmutableArtifactStore()
        _register_verified_artifact(store, artifact_id="art-lab01", component_id="LAB-01")
        _register_verified_artifact(store, artifact_id="art-lab12", component_id="LAB-12")
        _register_verified_artifact(store, artifact_id="art-lab24", component_id="LAB-24")

        policy = PolicyEngine(store=store)
        policy.add_rule(
            PolicyRule(
                policy_id="pol-op",
                principal_id="usf://control/PRINCIPAL/operator-01",
                allowed_permissions=frozenset({"filesystem:read_only:/workspace"}),
                allowed_environments=frozenset(
                    {ExecutionEnvironment.STAGING, ExecutionEnvironment.PRODUCTION}
                ),
            )
        )
        broker = ExecutionBroker(store=store, policy_engine=policy)
        dep_graph = {"LAB-01": ("LAB-12",), "LAB-12": ("LAB-24",)}

        # Coloca dependência transitiva LAB-24 em QUARANTINED -> bloqueio em cascata de LAB-01.
        policy.quarantine_component("LAB-24", reason="anomalia de memória detectada")
        with pytest.raises(PolicyDeniedError) as exc_q:
            broker.issue_execution_contract(
                _request(
                    component_id="LAB-01",
                    artifact_id="art-lab01",
                    dependencies=("LAB-12",),
                ),
                dependency_graph=dep_graph,
            )
        assert exc_q.value.decision is not None
        assert exc_q.value.decision.reason_code == "ERR_DEPENDENCY_QUARANTINED"
        assert "LAB-24" in exc_q.value.decision.blocked_dependencies

        # Revoga LAB-12 -> bloqueio em cascata com ERR_DEPENDENCY_REVOKED preservando histórico (`USF-I18`).
        policy.revoke_component("LAB-12", reason="vulnerabilidade crítica no filesystem")
        with pytest.raises(PolicyDeniedError) as exc_r:
            broker.issue_execution_contract(
                _request(
                    component_id="LAB-01",
                    artifact_id="art-lab01",
                    dependencies=("LAB-12",),
                ),
                dependency_graph=dep_graph,
            )
        assert exc_r.value.decision is not None
        assert exc_r.value.decision.reason_code in {
            "ERR_DEPENDENCY_REVOKED",
            "ERR_DEPENDENCY_QUARANTINED",
        }
        assert len(policy.revocation_history) >= 2

        # Estabilidade de identidade (`USF-I03`): não permite reutilizar component_id para outra entidade.
        broker.register_component_identity("LAB-01", "usf://catalog/COMPONENT/os-primary")
        with pytest.raises(IdentityCollisionError):
            broker.register_component_identity("LAB-01", "usf://catalog/COMPONENT/rogue-os")

        # Estado honesto (`USF-I10`): declaração de VERIFIED sem evidência real em PRODUCTION é negada.
        _register_verified_artifact(
            store,
            artifact_id="art-unverified",
            component_id="LAB-08",
            lifecycle_state=LifecycleState.IMPLEMENTED,
        )
        with pytest.raises(PolicyDeniedError) as exc_honest:
            broker.issue_execution_contract(
                _request(
                    component_id="LAB-08",
                    artifact_id="art-unverified",
                    environment=ExecutionEnvironment.PRODUCTION,
                    declared_lifecycle_state=LifecycleState.VERIFIED,
                )
            )
        assert exc_honest.value.decision is not None
        assert exc_honest.value.decision.reason_code == "ERR_UNVERIFIED_STATE_CLAIM"
