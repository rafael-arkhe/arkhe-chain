"""Testes unitários e negativos do Build Orchestrator DAG da USF (`F3` / `P6` / `USF-I07`, `USF-I08`, `USF-I13`)."""

from __future__ import annotations

import pytest
from arkhe_runtime.universal_systems_foundry_orchestrator import (
    USF_LAB_MANIFEST_SCHEMA_VERSION,
    BuildGraphCycleError,
    BuildNodeStatus,
    BuildOrchestrator,
    BuildOrchestratorProtocol,
    BuildRequest,
    CyclePolicy,
    DependencyCompatibilityError,
    DependencyType,
    IdempotencyConflictError,
    LabDependency,
    LabManifest,
    ManifestValidationError,
    manifest_from_dict,
)


def _manifest(
    lab_id: str,
    version: str = "0.1.0",
    deps: tuple[LabDependency, ...] = (),
) -> LabManifest:
    return LabManifest(
        lab_id=lab_id,
        version=version,
        dependencies=deps,
    )


class TestManifestValidationAndVersionCompatibility:
    def test_valid_raw_manifest_v1_parses_and_rejects_unknown_fields(self) -> None:
        raw = {
            "schema_version": USF_LAB_MANIFEST_SCHEMA_VERSION,
            "lab_id": "LAB-11",
            "version": "0.1.0",
            "dependencies": [
                {
                    "target_id": "P0",
                    "dependency_type": "B",
                    "version_constraint": ">=0.1.0",
                }
            ],
        }
        parsed = manifest_from_dict(raw)
        assert parsed.lab_id == "LAB-11"
        assert parsed.dependencies[0].dependency_type is DependencyType.B

        invalid = dict(raw)
        invalid["unexpected_field"] = True
        with pytest.raises(ManifestValidationError) as exc_invalid:
            manifest_from_dict(invalid)
        assert exc_invalid.value.error_code == "ERR_INVALID_LAB_MANIFEST"

    def test_incompatible_version_constraint_rejected_fail_closed(self) -> None:
        orch = BuildOrchestrator()
        manifests = (
            _manifest("LAB-24", version="0.1.0"),
            _manifest(
                "LAB-01",
                version="0.1.0",
                deps=(
                    LabDependency(
                        target_id="LAB-24",
                        dependency_type=DependencyType.H,
                        version_constraint=">=1.0.0",
                    ),
                ),
            ),
        )
        with pytest.raises(DependencyCompatibilityError) as exc_ver:
            orch.resolve_build_plan(manifests)
        assert exc_ver.value.error_code == "ERR_DEPENDENCY_CONFLICT"


class TestKahnDagAndCyclePolicies:
    def test_kahn_topological_order_is_deterministic(self) -> None:
        orch = BuildOrchestrator()
        assert isinstance(orch, BuildOrchestratorProtocol)

        manifests = (
            _manifest(
                "LAB-01",
                deps=(
                    LabDependency("LAB-12", DependencyType.H),
                    LabDependency("LAB-23", DependencyType.H),
                    LabDependency("LAB-24", DependencyType.H),
                ),
            ),
            _manifest("LAB-12"),
            _manifest("LAB-23", deps=(LabDependency("LAB-24", DependencyType.H),)),
            _manifest("LAB-24"),
        )
        plan = orch.resolve_build_plan(manifests)
        order = plan.topological_order
        assert order.index("LAB-24") < order.index("LAB-23")
        assert order.index("LAB-12") < order.index("LAB-01")
        assert order.index("LAB-23") < order.index("LAB-01")
        assert order == ("LAB-12", "LAB-24", "LAB-23", "LAB-01")
        assert plan.soft_cycles == ()

    def test_hard_and_baseline_cycles_rejected_with_err_build_graph_cycle(self) -> None:
        orch = BuildOrchestrator()

        # Ciclo H: LAB-06 -> LAB-07 -> LAB-06
        hard_cycle = (
            _manifest("LAB-06", deps=(LabDependency("LAB-07", DependencyType.H),)),
            _manifest("LAB-07", deps=(LabDependency("LAB-06", DependencyType.H),)),
        )
        with pytest.raises(BuildGraphCycleError) as exc_h:
            orch.resolve_build_plan(hard_cycle)
        assert exc_h.value.error_code == "ERR_BUILD_GRAPH_CYCLE"
        assert set(exc_h.value.cycle_nodes) == {"LAB-06", "LAB-07"}

        # Ciclo B: LAB-22 -> LAB-11 -> LAB-22
        baseline_cycle = (
            _manifest("LAB-22", deps=(LabDependency("LAB-11", DependencyType.B),)),
            _manifest("LAB-11", deps=(LabDependency("LAB-22", DependencyType.B),)),
        )
        with pytest.raises(BuildGraphCycleError) as exc_b:
            orch.resolve_build_plan(baseline_cycle)
        assert exc_b.value.error_code == "ERR_BUILD_GRAPH_CYCLE"
        assert set(exc_b.value.cycle_nodes) == {"LAB-11", "LAB-22"}

    def test_soft_cycle_requires_declared_ordered_with_explicit_startup_and_shutdown_order(
        self,
    ) -> None:
        orch = BuildOrchestrator()

        # Ciclo S sem DECLARED_ORDERED -> rejeitado fail-closed.
        undeclared_soft_cycle = (
            _manifest("LAB-19", deps=(LabDependency("LAB-06", DependencyType.S),)),
            _manifest("LAB-06", deps=(LabDependency("LAB-19", DependencyType.S),)),
        )
        with pytest.raises(BuildGraphCycleError) as exc_undeclared:
            orch.resolve_build_plan(undeclared_soft_cycle)
        assert exc_undeclared.value.error_code == "ERR_BUILD_GRAPH_CYCLE"

        # Ciclo S com DECLARED_ORDERED mas sem shutdown_order -> rejeitado.
        missing_shutdown = (
            _manifest(
                "LAB-19",
                deps=(
                    LabDependency(
                        "LAB-06",
                        DependencyType.S,
                        cycle_policy=CyclePolicy.DECLARED_ORDERED,
                        startup_order=("LAB-06", "LAB-19"),
                        shutdown_order=(),
                    ),
                ),
            ),
            _manifest(
                "LAB-06",
                deps=(
                    LabDependency(
                        "LAB-19",
                        DependencyType.S,
                        cycle_policy=CyclePolicy.DECLARED_ORDERED,
                        startup_order=("LAB-06", "LAB-19"),
                        shutdown_order=(),
                    ),
                ),
            ),
        )
        with pytest.raises(BuildGraphCycleError) as exc_missing:
            orch.resolve_build_plan(missing_shutdown)
        assert exc_missing.value.error_code == "ERR_BUILD_GRAPH_CYCLE"

        # Ciclo S com DECLARED_ORDERED e startup_order/shutdown_order explícitos -> aceito.
        declared_soft_cycle = (
            _manifest(
                "LAB-19",
                deps=(
                    LabDependency(
                        "LAB-06",
                        DependencyType.S,
                        cycle_policy=CyclePolicy.DECLARED_ORDERED,
                        startup_order=("LAB-06", "LAB-19"),
                        shutdown_order=("LAB-19", "LAB-06"),
                    ),
                ),
            ),
            _manifest(
                "LAB-06",
                deps=(
                    LabDependency(
                        "LAB-19",
                        DependencyType.S,
                        cycle_policy=CyclePolicy.DECLARED_ORDERED,
                        startup_order=("LAB-06", "LAB-19"),
                        shutdown_order=("LAB-19", "LAB-06"),
                    ),
                ),
            ),
        )
        plan = orch.resolve_build_plan(declared_soft_cycle)
        assert len(plan.soft_cycles) == 1
        assert plan.soft_cycles[0].startup_order == ("LAB-06", "LAB-19")
        assert plan.soft_cycles[0].shutdown_order == ("LAB-19", "LAB-06")


class TestIdempotencyFailureContainmentAndAudit:
    def test_idempotency_deduplicates_same_payload_and_rejects_conflicting_payload(self) -> None:
        orch = BuildOrchestrator()
        executions: list[str] = []

        def builder(m: LabManifest) -> str:
            executions.append(m.lab_id)
            return f"sha256:{m.lab_id.lower().replace('-', '')}".ljust(71, "0")

        manifests_v1 = (_manifest("LAB-11", version="0.1.0"),)
        req_1 = BuildRequest(
            idempotency_key="build-key-001",
            manifests=manifests_v1,
            actor_id="usf://control/PRINCIPAL/dev-01",
            correlation_id="corr-001",
        )
        res_1 = orch.submit_build(req_1, node_builder=builder)
        assert res_1.deduplicated is False
        assert executions == ["LAB-11"]

        # Mesma chave + mesmo payload -> deduplicação sem reexecutar o builder.
        res_2 = orch.submit_build(req_1, node_builder=builder)
        assert res_2.deduplicated is True
        assert res_2.operation_id == res_1.operation_id
        assert res_2.payload_digest == res_1.payload_digest
        assert executions == ["LAB-11"]

        # Mesma chave + payload divergente -> ERR_IDEMPOTENCY_CONFLICT.
        manifests_v2 = (_manifest("LAB-11", version="0.2.0"),)
        req_conflict = BuildRequest(
            idempotency_key="build-key-001",
            manifests=manifests_v2,
            actor_id="usf://control/PRINCIPAL/dev-01",
            correlation_id="corr-002",
        )
        with pytest.raises(IdempotencyConflictError) as exc_conflict:
            orch.submit_build(req_conflict, node_builder=builder)
        assert exc_conflict.value.error_code == "ERR_IDEMPOTENCY_CONFLICT"
        assert exc_conflict.value.idempotency_key == "build-key-001"

    def test_failure_containment_blocks_dependents_without_affecting_independent_labs(self) -> None:
        orch = BuildOrchestrator()
        manifests = (
            _manifest("LAB-24"),
            _manifest("LAB-23", deps=(LabDependency("LAB-24", DependencyType.H),)),
            _manifest("LAB-12"),
        )

        def flaky_builder(m: LabManifest) -> str:
            if m.lab_id == "LAB-24":
                raise RuntimeError("falha simulada no alocador")
            return "sha256:" + ("a" * 64)

        req = BuildRequest(
            idempotency_key="build-key-containment",
            manifests=manifests,
            actor_id="usf://control/PRINCIPAL/ci-bot",
            correlation_id="corr-containment",
        )
        result = orch.submit_build(req, node_builder=flaky_builder)
        status_by_lab = {r.lab_id: r.status for r in result.node_results}
        assert status_by_lab["LAB-24"] is BuildNodeStatus.FAILED
        assert status_by_lab["LAB-23"] is BuildNodeStatus.BLOCKED
        assert status_by_lab["LAB-12"] is BuildNodeStatus.SUCCEEDED

        # Trilha de auditoria encadeada por hash (`USF-I13`).
        events = orch.audit_events
        assert len(events) >= 4
        for idx in range(1, len(events)):
            assert events[idx].previous_event_digest == events[idx - 1].payload_digest
