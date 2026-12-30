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


def test_eval_receipt_ed25519_fails_closed_without_cryptography(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sem `cryptography`, helpers stdlib funcionam e operações Ed25519 falham fechado."""
    import arkhe_runtime.eval_receipt as eval_receipt

    monkeypatch.setattr(eval_receipt, "_CRYPTOGRAPHY_AVAILABLE", False)

    # Funções puramente stdlib permanecem operacionais
    canonical = eval_receipt.canonical_json_bytes({"b": 2, "a": 1})
    assert canonical == b'{"a":1,"b":2}'
    digest = eval_receipt.sha256_canonical({"b": 2, "a": 1})
    assert len(digest) == 64

    # Operações Ed25519 falham fechado (nunca aprovam assinatura sem backend real)
    with pytest.raises(eval_receipt.CryptographyUnavailableError):
        eval_receipt.generate_evaluator_keypair()

    with pytest.raises(eval_receipt.CryptographyUnavailableError):
        eval_receipt.pubkey_hex_from_private_hex("11" * 32)

    with pytest.raises(eval_receipt.CryptographyUnavailableError):
        eval_receipt.EvaluatorKeyRegistry(trusted_pubkeys=["22" * 32])

    step_metrics = eval_receipt.StepMetricsSummary(
        weight_norm_e6=1_000_000,
        loss_before_e6=500_000,
        loss_after_e6=400_000,
        loss_delta_e6=-100_000,
        entropy_e6=250_000,
    )
    policy_delta = eval_receipt.GuardrailPolicyDeltaSummary(
        previous_required_invariants=("INV-1",),
        proposed_required_invariants=("INV-1",),
        previous_min_quorum=1,
        proposed_min_quorum=1,
        weakens_rejecting_guardrail=False,
    )
    envelope = eval_receipt.ConstitutionalEnvelopeSummary(
        max_weight_delta_bps=100,
        observed_weight_delta_bps=10,
        allowed_capability_scope=("read",),
        requested_capability_scope=("read",),
        within_constitutional_bounds=True,
    )
    with pytest.raises(eval_receipt.CryptographyUnavailableError):
        eval_receipt.sign_evaluation_receipt(
            receipt_id="rcpt-fail-closed-1",
            checkpoint_digest="a" * 64,
            parent_digest="b" * 64,
            delta_norm_e6=10,
            budget_ratio_e6=100,
            forgetting_estimate_e6=0,
            step_metrics=step_metrics,
            metacognitive_profile={
                "metacognitive_accuracy": "pass",
                "error_recovery": "pass",
            },
            constraint_outcomes={"INV-1": "pass"},
            guardrail_policy_delta=policy_delta,
            constitutional_envelope=envelope,
            benchmark_suite_digest="c" * 64,
            evaluator_key_id="eval-key-1",
            private_key_hex="11" * 32,
            issued_at=1_700_000_000,
        )

    empty_registry = eval_receipt.EvaluatorKeyRegistry()
    with pytest.raises(eval_receipt.CryptographyUnavailableError):
        eval_receipt.verify_evaluation_receipt({}, key_registry=empty_registry)


def test_action_gate_client_decoupled_from_operational_governance_eager_import() -> None:
    """Fronteira `action_gate_client` não deve importar `operational_governance` ansiosamente."""
    import os
    import subprocess
    import sys

    from arkhe_runtime.action_gate_client import (
        AsmCandidateActProtocol,
        AsmSlotCandidateActProtocol,
        AsmTransitionKindProtocol,
    )

    assert getattr(AsmTransitionKindProtocol, "_is_runtime_protocol", False) is True
    assert getattr(AsmCandidateActProtocol, "_is_runtime_protocol", False) is True
    assert getattr(AsmSlotCandidateActProtocol, "_is_runtime_protocol", False) is True

    probe = (
        "import sys; "
        "import arkhe_runtime.action_gate_client as agc; "
        "assert 'arkhe_runtime.operational_governance' not in sys.modules, "
        "'operational_governance importado ansiosamente por action_gate_client'; "
        "assert agc.ActionType.STATE_TRANSITION == 2"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        env=os.environ.copy(),
        check=False,
    )
    assert proc.returncode == 0, f"Falha no isolamento de import: {proc.stderr or proc.stdout}"
