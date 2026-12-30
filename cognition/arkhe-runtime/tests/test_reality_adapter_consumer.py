"""Teste consumidor da fronteira `ActionGate` -> Reality Compiler canônico (`python/reality_compiler/`).

Garante que `arkhe_runtime.reality_adapter.ActionGateRealityCompilerAdapter` delega
integralmente ao `reality_compiler.compiler_engine.ExecutionEngine` canônico em modo
fail-closed (`RC-I11`/`RC-AC20`), sem duplicação em `cognition/arkhe-runtime/`.
"""

from __future__ import annotations

import pytest
from arkhe_runtime.action_gate_client import (
    TERMINAL_STATE_E_EXEC,
    ActionGateClient,
    LocalActionGateSimulator,
)
from arkhe_runtime.episodic_memory import keccak256_hex
from arkhe_runtime.reality_adapter import (
    CANONICAL_ENGINE_MODULE,
    ActionGateRealityAdapterProtocol,
    ActionGateRealityCompilerAdapter,
    RealityCompilerAdapterError,
)


def test_action_gate_boundary_uses_canonical_reality_compiler() -> None:
    """Teste consumidor obrigatório: prova que a fronteira ActionGate usa python/reality_compiler/."""
    scope_hex = keccak256_hex(b"scope:rc-m10:canonical-adapter-v1")
    actuator_calls = 0

    def physical_executor(_spec: object, xs: list[float]) -> list[tuple[float, float]]:
        nonlocal actuator_calls
        actuator_calls += 1
        return [(float(x), float(x) * 2.0) for x in xs]

    # 1. Sem ActionGateClient -> bloqueio fail-closed (RC-I11/RC-AC20)
    unwired_adapter = ActionGateRealityCompilerAdapter(action_gate_client=None)
    assert isinstance(unwired_adapter, ActionGateRealityAdapterProtocol)
    assert unwired_adapter.canonical_engine_module == "reality_compiler.compiler_engine"
    assert CANONICAL_ENGINE_MODULE == "reality_compiler.compiler_engine"
    assert unwired_adapter.engine.__class__.__module__ == "reality_compiler.compiler_engine"
    assert unwired_adapter.canonical_catalog["invariants"]["RC-I11"].name == "Authorized Execution"

    with pytest.raises(RealityCompilerAdapterError):
        unwired_adapter.authorize_and_execute(
            model_id="thermal-chamber-v1",
            model_name="ThermalChamber",
            expression="2.0 * x",
            inputs=[1.0, 2.0],
            action="set_heater_power",
            goal="manter temperatura em 300 K",
            anchor="state:chamber-idle",
            required_scope=scope_hex,
            physical_executor=physical_executor,
        )
    assert actuator_calls == 0

    # 2. ActionGate vetando a ação -> bloqueio fail-closed, atuador nunca chamado
    veto_sim = LocalActionGateSimulator(veto_actions={"set_heater_power"})
    veto_client = ActionGateClient(
        model_id=veto_sim.model_id,
        executor=veto_sim.execute,
        action_scope=scope_hex,
    )
    veto_adapter = ActionGateRealityCompilerAdapter(
        action_gate_client=veto_client,
        signing_secret="canonical-rc-secret",
    )
    with pytest.raises(RealityCompilerAdapterError):
        veto_adapter.authorize_and_execute(
            model_id="thermal-chamber-v1",
            model_name="ThermalChamber",
            expression="2.0 * x",
            inputs=[1.0, 2.0],
            action="set_heater_power",
            goal="manter temperatura em 300 K",
            anchor="state:chamber-idle",
            required_scope=scope_hex,
            physical_executor=physical_executor,
        )
    assert actuator_calls == 0

    # 3. Caminho autorizado via ActionGateClient -> executa no ExecutionEngine canônico
    ok_sim = LocalActionGateSimulator()
    ok_client = ActionGateClient(
        model_id=ok_sim.model_id,
        executor=ok_sim.execute,
        action_scope=scope_hex,
    )
    adapter = ActionGateRealityCompilerAdapter(
        action_gate_client=ok_client,
        signing_secret="canonical-rc-secret",
    )
    bridge_result = adapter.authorize_and_execute(
        model_id="thermal-chamber-v1",
        model_name="ThermalChamber",
        expression="2.0 * x",
        inputs=[1.0, 2.0],
        action="set_heater_power",
        goal="manter temperatura em 300 K",
        anchor="state:chamber-idle",
        required_scope=scope_hex,
        telemetry={"target_temp_k": 300.0},
        physical_executor=physical_executor,
    )
    assert actuator_calls == 1
    assert bridge_result.canonical_engine_module == "reality_compiler.compiler_engine"
    assert bridge_result.action_gate_terminal_state == TERMINAL_STATE_E_EXEC
    assert bridge_result.execution_result.is_synthetic is False
    assert bridge_result.execution_result.epistemic_category == "OBSERVATION"
    assert bridge_result.execution_result.outputs == ((1.0, 2.0), (2.0, 4.0))
