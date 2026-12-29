"""Testes de contrato para `RC-M07` (segurança dimensional/causal) e `RC-M10` (gate físico fail-closed).

Cobre os testes âncora do Rank 2:
- `test_rc_t007_dimensional_mismatch_rejected`
- `test_rc_t011_physical_execution_blocked_without_action_gate_receipt`
além da separação `P(Y|do(X))` vs `P(Y|X)`, critério backdoor de Pearl,
preservação de hipóteses concorrentes (`RIR-FX-007`) e trilha autorizada via `ActionGateClient`.
"""

from __future__ import annotations

import math
from dataclasses import replace

import pytest
from arkhe_runtime.action_gate_client import (
    TERMINAL_STATE_E_EXEC,
    ActionGateClient,
    EvmActionGateAdapter,
    LocalActionGateSimulator,
)
from arkhe_runtime.episodic_memory import ZERO_BYTES32_HEX, keccak256_hex
from arkhe_runtime.reality_compiler_causal_gate import (
    DIM_FORCE,
    DIM_TEMPERATURE,
    DIM_VELOCITY,
    RIR_E_CAUSAL_BACKDOOR_UNBLOCKED,
    RIR_E_CAUSAL_COLLIDER_BIAS,
    RIR_E_CAUSAL_CYCLE,
    RIR_E_CAUSAL_INCOMPLETE,
    RIR_E_CAUSAL_OBSERVATIONAL_CONFUSION,
    RIR_E_EXEC_001,
    RIR_E_EXEC_005,
    RIR_E_EXEC_SCOPE_MISMATCH,
    RIR_E_EXEC_SEMANTIC_PRECHECK,
    RIR_E_TYPE_DIMENSION_MISMATCH,
    RIR_E_TYPE_INVALID_NUMERIC,
    RIR_E_TYPE_TEMPERATURE_SCALE,
    RIR_E_TYPE_UNKNOWN_UNIT,
    CausalClaimSpec,
    CausalEdgeSpec,
    CausalGraphSpec,
    CompetingHypothesisRecord,
    DimensionalMismatchError,
    DistributionSemantics,
    EvidenceKind,
    ExecutionKind,
    InterventionStatus,
    PhysicalInterventionProposal,
    RcM07SemanticCausalAnalyzer,
    RcM10PhysicalExecutionError,
    RcM10PhysicalExecutionGate,
    RelationKind,
    SemanticAnalysisStatus,
)


def test_rc_t007_dimensional_mismatch_rejected() -> None:
    """Fixture normativa `RIR-FX-003`/`RIR-FX-050`: soma de Length + Time deve falhar com `RIR-E-TYPE-DIMENSION-MISMATCH`."""
    analyzer = RcM07SemanticCausalAnalyzer()
    distance = analyzer.quantity(10.0, "m", uncertainty=0.1, measurement_context="bench-length")
    elapsed = analyzer.quantity(2.0, "s", uncertainty=0.05, measurement_context="bench-time")

    # API direta lança DimensionalMismatchError fail-closed
    with pytest.raises(DimensionalMismatchError) as exc_info:
        analyzer.add(distance, elapsed)
    assert exc_info.value.error_code == RIR_E_TYPE_DIMENSION_MISMATCH
    assert exc_info.value.status == SemanticAnalysisStatus.SEMANTIC_INVALID

    with pytest.raises(DimensionalMismatchError) as sub_exc:
        analyzer.subtract(distance, elapsed)
    assert sub_exc.value.error_code == RIR_E_TYPE_DIMENSION_MISMATCH

    # Conversão entre dimensões incompatíveis também é rejeitada
    with pytest.raises(DimensionalMismatchError) as conv_exc:
        analyzer.convert(distance, "s")
    assert conv_exc.value.error_code == RIR_E_TYPE_DIMENSION_MISMATCH

    # Veredito estruturado `check_binary_operation` preserva código normativo
    verdict = analyzer.check_binary_operation("add", distance, elapsed)
    assert verdict.valid is False
    assert verdict.status == SemanticAnalysisStatus.SEMANTIC_INVALID
    assert verdict.error_code == RIR_E_TYPE_DIMENSION_MISMATCH
    assert verdict.result_quantity is None

    # Operação dimensionalmente válida (velocity = distance / time) é aceita
    vel_verdict = analyzer.check_binary_operation("divide", distance, elapsed)
    assert vel_verdict.valid is True
    assert vel_verdict.status == SemanticAnalysisStatus.SEMANTIC_VALID
    assert vel_verdict.result_quantity is not None
    assert vel_verdict.result_quantity.dimension == DIM_VELOCITY
    assert vel_verdict.result_quantity.unit == "m/s"
    assert math.isclose(vel_verdict.result_quantity.value, 5.0)


def test_rc_m07_dimensional_algebra_conversions_and_temperature_semantics() -> None:
    """Valida álgebra SI, conversões registradas, divisão por zero e escalas de temperatura."""
    analyzer = RcM07SemanticCausalAnalyzer()

    # Conversão explícita registrada: km + m -> km
    d_km = analyzer.quantity(1.5, "km", uncertainty=0.01)
    d_m = analyzer.quantity(500.0, "m", uncertainty=10.0)
    total_km = analyzer.add(d_km, d_m)
    assert total_km.unit == "km"
    assert math.isclose(total_km.value, 2.0)

    # Força = massa * aceleração -> N
    mass = analyzer.quantity(2.0, "kg")
    accel = analyzer.quantity(9.81, "m/s^2")
    force = analyzer.multiply(mass, accel)
    assert force.dimension == DIM_FORCE
    assert force.unit == "N"
    assert math.isclose(force.value, 19.62)

    # Temperatura absoluta vs diferença de temperatura (§8)
    t1 = analyzer.quantity(300.0, "K")
    t2 = analyzer.quantity(280.0, "K")
    dt = analyzer.quantity(15.0, "dK")

    # Soma de duas temperaturas absolutas é rejeitada
    with pytest.raises(DimensionalMismatchError) as abs_add_exc:
        analyzer.add(t1, t2)
    assert abs_add_exc.value.error_code == RIR_E_TYPE_TEMPERATURE_SCALE

    # Diferença de duas temperaturas absolutas produz diferença de temperatura (dK)
    diff_t = analyzer.subtract(t1, t2)
    assert diff_t.dimension == DIM_TEMPERATURE
    assert diff_t.unit == "dK"
    assert diff_t.is_absolute_temperature is False
    assert math.isclose(diff_t.value, 20.0)

    # Temperatura absoluta + diferença produz temperatura absoluta
    heated = analyzer.add(t2, dt)
    assert heated.unit == "K"
    assert heated.is_absolute_temperature is True
    assert math.isclose(heated.value, 295.0)

    # Conversão degC -> K
    t_celsius = analyzer.quantity(26.85, "degC")
    t_kelvin = analyzer.convert(t_celsius, "K")
    assert math.isclose(t_kelvin.value, 300.0, rel_tol=1e-9)

    # Multiplicação com escala com offset (degC) exige conversão explícita para K
    with pytest.raises(DimensionalMismatchError) as offset_exc:
        analyzer.multiply(t_celsius, analyzer.quantity(2.0, "1"))
    assert offset_exc.value.error_code == RIR_E_TYPE_TEMPERATURE_SCALE

    # Divisão por zero (`RIR-FX-051`)
    with pytest.raises(DimensionalMismatchError) as div0_exc:
        analyzer.divide(d_m, analyzer.quantity(0.0, "s"))
    assert div0_exc.value.error_code == RIR_E_EXEC_005

    # Valores não finitos, bool e unidades desconhecidas são rejeitados fail-closed
    with pytest.raises(DimensionalMismatchError) as nan_exc:
        analyzer.quantity(float("nan"), "m")
    assert nan_exc.value.error_code == RIR_E_TYPE_INVALID_NUMERIC

    with pytest.raises(DimensionalMismatchError) as bool_exc:
        analyzer.quantity(True, "m")  # type: ignore[arg-type]
    assert bool_exc.value.error_code == RIR_E_TYPE_INVALID_NUMERIC

    with pytest.raises(DimensionalMismatchError) as unk_exc:
        analyzer.quantity(1.0, "furlongs")
    assert unk_exc.value.error_code == RIR_E_TYPE_UNKNOWN_UNIT


def test_rc_m07_separates_interventional_do_x_from_observational_x() -> None:
    """Garante separação estrita `P(Y|do(X))` vs `P(Y|X)` e verificação backdoor de Pearl."""
    analyzer = RcM07SemanticCausalAnalyzer()
    confounded_graph = CausalGraphSpec(
        nodes=("U", "X", "Y"),
        edges=(
            CausalEdgeSpec("U", "X"),
            CausalEdgeSpec("U", "Y"),
            CausalEdgeSpec("X", "Y"),
        ),
    )

    # 1. Correlação observacional P(Y|X) é válida apenas como observacional
    obs_claim = CausalClaimSpec(
        claim_id="claim-obs-1",
        relation_kind=RelationKind.CORRELATION,
        distribution_semantics=DistributionSemantics.OBSERVATIONAL,
        treatment="X",
        outcome="Y",
        graph=confounded_graph,
    )
    obs_verdict = analyzer.analyze_causal_claim(obs_claim)
    assert obs_verdict.valid is True
    assert obs_verdict.status == SemanticAnalysisStatus.SEMANTIC_VALID
    assert obs_verdict.distribution_semantics == DistributionSemantics.OBSERVATIONAL

    # 2. Promoção silenciosa de correlação para P(Y|do(X)) é rejeitada
    promoted_corr = CausalClaimSpec(
        claim_id="claim-corr-as-do",
        relation_kind=RelationKind.CORRELATION,
        distribution_semantics=DistributionSemantics.INTERVENTIONAL,
        treatment="X",
        outcome="Y",
        graph=confounded_graph,
    )
    corr_verdict = analyzer.analyze_causal_claim(promoted_corr)
    assert corr_verdict.valid is False
    assert corr_verdict.status == SemanticAnalysisStatus.CAUSAL_CLAIM_UNSUPPORTED
    assert corr_verdict.error_code == RIR_E_CAUSAL_OBSERVATIONAL_CONFUSION

    # 3. Alegação causal usando evidência puramente observacional sem backdoor é rejeitada
    causal_obs_only = CausalClaimSpec(
        claim_id="claim-causal-obs-only",
        relation_kind=RelationKind.CAUSAL,
        distribution_semantics=DistributionSemantics.INTERVENTIONAL,
        treatment="X",
        outcome="Y",
        graph=confounded_graph,
        assumptions=("no-unmeasured-confounders",),
        identifiability_conditions=("backdoor-criterion",),
        evidence_kind=EvidenceKind.OBSERVATIONAL,
    )
    obs_only_verdict = analyzer.analyze_causal_claim(causal_obs_only)
    assert obs_only_verdict.valid is False
    assert obs_only_verdict.status == SemanticAnalysisStatus.CAUSAL_CLAIM_UNSUPPORTED
    assert obs_only_verdict.error_code == RIR_E_CAUSAL_OBSERVATIONAL_CONFUSION

    # 4. P(Y|do(X)) sem ajustar pelo confundidor U falha por caminho backdoor aberto
    unadjusted_do = CausalClaimSpec(
        claim_id="claim-do-unadjusted",
        relation_kind=RelationKind.CAUSAL,
        distribution_semantics=DistributionSemantics.INTERVENTIONAL,
        treatment="X",
        outcome="Y",
        graph=confounded_graph,
        adjustment_set=(),
        assumptions=("acyclic-scm",),
        considered_confounders=("U",),
        identifiability_conditions=("backdoor-on-U",),
        evidence_kind=EvidenceKind.IDENTIFIED_BACKDOOR,
    )
    unadj_verdict = analyzer.analyze_causal_claim(unadjusted_do)
    assert unadj_verdict.valid is False
    assert unadj_verdict.status == SemanticAnalysisStatus.CAUSAL_CLAIM_UNSUPPORTED
    assert unadj_verdict.error_code == RIR_E_CAUSAL_BACKDOOR_UNBLOCKED

    # 5. P(Y|do(X)) ajustando pelo confundidor U passa e sinaliza P(Y|do(X)) != P(Y|X)
    adjusted_do = CausalClaimSpec(
        claim_id="claim-do-adjusted",
        relation_kind=RelationKind.CAUSAL,
        distribution_semantics=DistributionSemantics.INTERVENTIONAL,
        treatment="X",
        outcome="Y",
        graph=confounded_graph,
        adjustment_set=("U",),
        assumptions=("acyclic-scm",),
        considered_confounders=("U",),
        identifiability_conditions=("backdoor-on-U",),
        evidence_kind=EvidenceKind.IDENTIFIED_BACKDOOR,
    )
    adj_verdict = analyzer.analyze_causal_claim(adjusted_do)
    assert adj_verdict.valid is True
    assert adj_verdict.status == SemanticAnalysisStatus.SEMANTIC_VALID
    assert adj_verdict.backdoor_report is not None
    assert adj_verdict.backdoor_report.d_separated_in_mutilated_graph is True
    assert adj_verdict.backdoor_report.confounding_present is True
    assert adj_verdict.backdoor_report.observational_equals_interventional is False


def test_rc_m07_blocks_collider_bias_cycles_and_preserves_competing_hypotheses() -> None:
    """Valida bloqueio de viés M-bias/colisor, ciclos, declarações incompletas e `RIR-FX-007`."""
    analyzer = RcM07SemanticCausalAnalyzer()

    # M-bias: condicionar no colisor M abre caminho backdoor espúrio
    mbias_graph = CausalGraphSpec(
        nodes=("U1", "U2", "M", "X", "Y"),
        edges=(
            CausalEdgeSpec("U1", "X"),
            CausalEdgeSpec("U1", "M"),
            CausalEdgeSpec("U2", "M"),
            CausalEdgeSpec("U2", "Y"),
            CausalEdgeSpec("X", "Y"),
        ),
    )
    mbias_claim = CausalClaimSpec(
        claim_id="claim-mbias",
        relation_kind=RelationKind.CAUSAL,
        distribution_semantics=DistributionSemantics.INTERVENTIONAL,
        treatment="X",
        outcome="Y",
        graph=mbias_graph,
        adjustment_set=("M",),
        assumptions=("acyclic-scm",),
        identifiability_conditions=("backdoor",),
        evidence_kind=EvidenceKind.IDENTIFIED_BACKDOOR,
    )
    mbias_verdict = analyzer.analyze_causal_claim(mbias_claim)
    assert mbias_verdict.valid is False
    assert mbias_verdict.error_code == RIR_E_CAUSAL_COLLIDER_BIAS

    # Ciclo no grafo causal é rejeitado
    cyclic_graph = CausalGraphSpec(
        nodes=("X", "Y"),
        edges=(CausalEdgeSpec("X", "Y"), CausalEdgeSpec("Y", "X")),
    )
    cyclic_claim = CausalClaimSpec(
        claim_id="claim-cycle",
        relation_kind=RelationKind.CAUSAL,
        distribution_semantics=DistributionSemantics.INTERVENTIONAL,
        treatment="X",
        outcome="Y",
        graph=cyclic_graph,
        assumptions=("acyclic-scm",),
        identifiability_conditions=("backdoor",),
        evidence_kind=EvidenceKind.IDENTIFIED_BACKDOOR,
    )
    cyclic_verdict = analyzer.analyze_causal_claim(cyclic_claim)
    assert cyclic_verdict.valid is False
    assert cyclic_verdict.error_code == RIR_E_CAUSAL_CYCLE

    # Declaração causal sem pressupostos ou condições de identificabilidade -> SEMANTIC_INCOMPLETE
    incomplete_claim = CausalClaimSpec(
        claim_id="claim-incomplete",
        relation_kind=RelationKind.CAUSAL,
        distribution_semantics=DistributionSemantics.INTERVENTIONAL,
        treatment="X",
        outcome="Y",
        graph=CausalGraphSpec(nodes=("X", "Y"), edges=(CausalEdgeSpec("X", "Y"),)),
    )
    inc_verdict = analyzer.analyze_causal_claim(incomplete_claim)
    assert inc_verdict.valid is False
    assert inc_verdict.status == SemanticAnalysisStatus.SEMANTIC_INCOMPLETE
    assert inc_verdict.error_code == RIR_E_CAUSAL_INCOMPLETE

    # RIR-FX-007 / I07: hipóteses concorrentes preservadas
    competing = analyzer.evaluate_competing_hypotheses(
        observation_id="O1:B-occurred",
        hypotheses=(
            CompetingHypothesisRecord("H1", "A causes B"),
            CompetingHypothesisRecord("H2", "C causes B"),
        ),
    )
    assert competing.causal_conclusion == "NOT_ESTABLISHED"
    assert [h.epistemic_state for h in competing.preserved_hypotheses] == ["PROPOSED", "PROPOSED"]


def test_rc_t011_physical_execution_blocked_without_action_gate_receipt() -> None:
    """Invariante `I11` (`RC-T011`): nenhuma intervenção física pode executar sem `ActionGateReceipt` válido."""
    scope_hex = keccak256_hex(b"scope:rc-m10:actuator-lab-v1")
    proposal = PhysicalInterventionProposal(
        intervention_id="int-phys-001",
        goal="adjust_thermal_chamber",
        anchor_state="state:chamber-idle",
        action="set_heater_power",
        action_scope=scope_hex,
        execution_kind=ExecutionKind.PHYSICAL_INTERVENTION,
        status=InterventionStatus.AUTHORIZED,
        telemetry={"target_temp_k": 300.0},
    )

    actuator_calls = 0

    def physical_actuator(_prop: PhysicalInterventionProposal, _receipt: object) -> str:
        nonlocal actuator_calls
        actuator_calls += 1
        return "ACTUATED"

    # 1. Sem ActionGateClient configurado -> bloqueio fail-closed (RIR-E-EXEC-001)
    gate_unwired = RcM10PhysicalExecutionGate(action_gate=None)
    with pytest.raises(RcM10PhysicalExecutionError) as no_client_exc:
        gate_unwired.authorize_and_execute_physical(proposal, actuator=physical_actuator)
    assert no_client_exc.value.error_code == RIR_E_EXEC_001
    assert actuator_calls == 0

    # 2. Execução direta com receipt=None -> bloqueio fail-closed (RIR-E-EXEC-001)
    with pytest.raises(RcM10PhysicalExecutionError) as no_receipt_exc:
        gate_unwired.execute_physical_with_receipt(
            proposal, receipt=None, actuator=physical_actuator
        )
    assert no_receipt_exc.value.error_code == RIR_E_EXEC_001
    assert actuator_calls == 0

    # 3. ActionGateClient com ação vetada -> bloqueio fail-closed, atuador nunca chamado
    veto_sim = LocalActionGateSimulator(veto_actions={"set_heater_power"})
    veto_client = ActionGateClient(
        model_id=veto_sim.model_id,
        executor=veto_sim.execute,
        action_scope=scope_hex,
    )
    gate_vetoed = RcM10PhysicalExecutionGate(action_gate=veto_client)
    with pytest.raises(RcM10PhysicalExecutionError) as veto_exc:
        gate_vetoed.authorize_and_execute_physical(proposal, actuator=physical_actuator)
    assert veto_exc.value.error_code == RIR_E_EXEC_001
    assert actuator_calls == 0

    # 4. Recibo aprovado mas sem seam_s7_approved (sem finalização E_EXEC) -> bloqueado
    no_s7_sim = LocalActionGateSimulator(seam_s7_enabled=False)
    no_s7_client = ActionGateClient(
        model_id=no_s7_sim.model_id,
        executor=no_s7_sim.execute,
        action_scope=scope_hex,
    )
    gate_no_s7 = RcM10PhysicalExecutionGate(action_gate=no_s7_client)
    with pytest.raises(RcM10PhysicalExecutionError) as no_s7_exc:
        gate_no_s7.authorize_and_execute_physical(proposal, actuator=physical_actuator)
    assert no_s7_exc.value.error_code == RIR_E_EXEC_001
    assert actuator_calls == 0

    # 5. Recibo adulterado com receipt_hash zerado -> bloqueado fail-closed
    ok_sim = LocalActionGateSimulator()
    ok_client = ActionGateClient(
        model_id=ok_sim.model_id,
        executor=ok_sim.execute,
        action_scope=scope_hex,
    )
    valid_receipt = ok_client.execute_action(
        action=proposal.action,
        goal=proposal.goal,
        anchor=proposal.anchor_state,
        telemetry=dict(proposal.telemetry),
        step_index=0,
        action_scope=scope_hex,
    )
    tampered_receipt = replace(valid_receipt, receipt_hash=ZERO_BYTES32_HEX)
    with pytest.raises(RcM10PhysicalExecutionError) as zero_hash_exc:
        gate_unwired.execute_physical_with_receipt(
            proposal, receipt=tampered_receipt, actuator=physical_actuator
        )
    assert zero_hash_exc.value.error_code == RIR_E_EXEC_001
    assert actuator_calls == 0


def test_rc_m10_enforces_status_scope_semantic_precheck_and_executes_when_authorized() -> None:
    """Valida bloqueios de status/escopo/pré-checagem RC-M07 e caminho positivo com ActionGateClient/Adapter."""
    scope_hex = keccak256_hex(b"scope:rc-m10:actuator-lab-v2")
    other_scope_hex = keccak256_hex(b"scope:rc-m10:unauthorized-lab")
    analyzer = RcM07SemanticCausalAnalyzer()

    # Pré-checagem dimensional inválida bloqueia execução física antes do atuador
    bad_dim = analyzer.check_binary_operation(
        "add",
        analyzer.quantity(5.0, "m"),
        analyzer.quantity(2.0, "s"),
    )
    good_dim = analyzer.check_binary_operation(
        "divide",
        analyzer.quantity(10.0, "m"),
        analyzer.quantity(2.0, "s"),
    )

    sim = LocalActionGateSimulator()
    client = ActionGateClient(
        model_id=sim.model_id,
        executor=sim.execute,
        action_scope=scope_hex,
    )
    gate = RcM10PhysicalExecutionGate(
        action_gate=client,
        allowed_scopes=(scope_hex,),
        require_semantic_precheck=True,
    )

    actuator_calls = 0

    def physical_actuator(prop: PhysicalInterventionProposal, receipt: object) -> dict[str, str]:
        nonlocal actuator_calls
        actuator_calls += 1
        return {"intervention_id": prop.intervention_id, "receipt_hash": receipt.receipt_hash}  # type: ignore[attr-defined]

    # Status PROPOSED (`RIR-FX-012`) bloqueado
    proposed_only = PhysicalInterventionProposal(
        intervention_id="int-proposed",
        goal="move_stage",
        anchor_state="state:ready",
        action="translate_stage",
        action_scope=scope_hex,
        status=InterventionStatus.PROPOSED,
        dimensional_verdict=good_dim,
    )
    with pytest.raises(RcM10PhysicalExecutionError) as prop_exc:
        gate.authorize_and_execute_physical(proposed_only, actuator=physical_actuator)
    assert prop_exc.value.error_code == RIR_E_EXEC_001
    assert actuator_calls == 0

    # Escopo fora da lista permitida bloqueado
    out_of_scope = replace(
        proposed_only,
        intervention_id="int-bad-scope",
        status=InterventionStatus.AUTHORIZED,
        action_scope=other_scope_hex,
    )
    with pytest.raises(RcM10PhysicalExecutionError) as scope_exc:
        gate.authorize_and_execute_physical(out_of_scope, actuator=physical_actuator)
    assert scope_exc.value.error_code == RIR_E_EXEC_SCOPE_MISMATCH
    assert actuator_calls == 0

    # Pré-checagem dimensional inválida bloqueada
    bad_precheck = replace(
        proposed_only,
        intervention_id="int-bad-dim",
        status=InterventionStatus.AUTHORIZED,
        dimensional_verdict=bad_dim,
    )
    with pytest.raises(RcM10PhysicalExecutionError) as dim_exc:
        gate.authorize_and_execute_physical(bad_precheck, actuator=physical_actuator)
    assert dim_exc.value.error_code == RIR_E_EXEC_SEMANTIC_PRECHECK
    assert actuator_calls == 0

    # Caminho positivo via ActionGateClient -> executa atuador 1x com recibo E_EXEC
    authorized = replace(
        proposed_only,
        intervention_id="int-ok-client",
        status=InterventionStatus.AUTHORIZED,
        dimensional_verdict=good_dim,
    )
    record = gate.authorize_and_execute_physical(authorized, actuator=physical_actuator)
    assert actuator_calls == 1
    assert record.terminal_state == TERMINAL_STATE_E_EXEC
    assert record.action_scope == scope_hex
    assert record.receipt_hash != ZERO_BYTES32_HEX
    assert record.record_digest.startswith("0x") and len(record.record_digest) == 66
    assert record.actuator_output["receipt_hash"] == record.receipt_hash

    # Caminho positivo via EvmActionGateAdapter
    sim2 = LocalActionGateSimulator()
    adapter = EvmActionGateAdapter(
        ActionGateClient(
            model_id=sim2.model_id,
            executor=sim2.execute,
            action_scope=scope_hex,
        )
    )
    adapter_gate = RcM10PhysicalExecutionGate(
        action_gate=adapter,
        allowed_scopes=(scope_hex,),
        require_semantic_precheck=True,
    )
    record2 = adapter_gate.authorize_and_execute_physical(
        replace(authorized, intervention_id="int-ok-adapter"),
        actuator=physical_actuator,
    )
    assert actuator_calls == 2
    assert record2.terminal_state == TERMINAL_STATE_E_EXEC
    assert record2.receipt_hash == adapter.history[-1].receipt_hash

    # Separação estrita: simulação computacional não dispara atuador físico e bloqueia PHYSICAL_INTERVENTION
    sim_proposal = PhysicalInterventionProposal(
        intervention_id="sim-001",
        goal="simulate_thermal_curve",
        anchor_state="state:sim",
        action="integrate_ode",
        action_scope=scope_hex,
        execution_kind=ExecutionKind.SIMULATION,
        dimensional_verdict=good_dim,
    )
    sim_out = gate.execute_simulation(sim_proposal, simulator=lambda p: f"SIM:{p.action}")
    assert sim_out == "SIM:integrate_ode"
    assert actuator_calls == 2

    with pytest.raises(RcM10PhysicalExecutionError) as sim_phys_exc:
        gate.execute_simulation(authorized, simulator=lambda _p: "SHOULD_NOT_RUN")
    assert sim_phys_exc.value.error_code == RIR_E_EXEC_001
