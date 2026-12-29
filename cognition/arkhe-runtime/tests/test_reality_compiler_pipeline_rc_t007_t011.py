"""Testes determinísticos RC-T007..RC-T011 do pipeline Reality Compiler (Rank 1).

Cobre:
- RC-T007: rejeição fail-closed de incompatibilidade dimensional SI;
- RC-T008: bloqueio de promoção indevida de observação `P(Y|X)` para `P(Y|do(X))`
  e validação determinística do critério backdoor em DAGs causais;
- RC-T009: seleção multiobjetivo determinística na fronteira de Pareto
  `(erro, complexidade, parcimônia)` com invariância a permutações e preservação
  de hipóteses concorrentes (`RC-I07`);
- RC-T010: cadeia de hashes JCS/SHA-256 de `TransformationReceipt` com VVUQ e alvos
  `FMI 3.0.2`, `SED-ML`, `Modelica`, `QIR` e `OpenQASM 3`;
- RC-T011: bloqueio fail-closed de `PHYSICAL_INTERVENTION` sem recibo `AUTHORIZED`
  do `ActionGate` (`FAIL_CLOSED_ACTION_GATE_REQUIRED`) e delegação exclusiva a
  `action_gate_client.py` sem emissão de veredito de verdade científica.
"""

from __future__ import annotations

import dataclasses
import hashlib
import itertools

import pytest
from arkhe_runtime.action_gate_client import (
    TERMINAL_STATE_E_EXEC,
    ActionGateClient,
    LocalActionGateSimulator,
)
from arkhe_runtime.reality_compiler_pipeline import (
    ActionGateExecutionBoundary,
    DefaultDimensionalCausalAnalyzer,
    ParetoModelDiscoverySelector,
    VvuqTransformationReceiptChain,
)
from arkhe_runtime.reality_compiler_pipeline_contracts import (
    FAIL_CLOSED_ACTION_GATE_DENIED,
    FAIL_CLOSED_ACTION_GATE_REQUIRED,
    FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED,
    FAIL_CLOSED_DIMENSIONAL_MISMATCH,
    FAIL_CLOSED_HASH_CHAIN_BROKEN,
    FAIL_CLOSED_INVALID_TRANSFORMATION_RECEIPT,
    FAIL_CLOSED_OBSERVATIONAL_AS_DO_FORBIDDEN,
    FAIL_CLOSED_UNDECLARED_APPROXIMATION,
    AuthorizationVerdict,
    CausalClaimSpec,
    CausalEvidenceBasis,
    CausalGraphSpec,
    CausalQueryKind,
    CompilationTarget,
    DeclaredApproximation,
    DimensionalAnalysisError,
    DimensionalCausalAnalyzer,
    DimensionalEquationSpec,
    DimensionalTerm,
    DimensionVector,
    EquivalenceClass,
    ExecutionLane,
    ExecutionLaneGate,
    ModelCandidateSpec,
    ModelDiscoverySelector,
    ParetoSelectionPolicy,
    PhysicalExecutionGateError,
    PhysicalExecutionRequest,
    ScientificTruthAuthority,
    TransformationReceiptChainBuilder,
    TransformationReceiptError,
    VvuqAssessment,
    VvuqVerificationStatus,
)


def _sha256_tag(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _verified_vvuq(*, uncertainty_bound: float = 0.01) -> VvuqAssessment:
    return VvuqAssessment(
        code_verification=VvuqVerificationStatus.VERIFIED,
        solution_verification=VvuqVerificationStatus.VERIFIED,
        model_validation=VvuqVerificationStatus.VERIFIED,
        uncertainty_quantification=VvuqVerificationStatus.VERIFIED,
        applicability_assessment=VvuqVerificationStatus.VERIFIED,
        uncertainty_bound=uncertainty_bound,
        notes="Verificação VVUQ determinística completa.",
    )


def _sample_approximation() -> DeclaredApproximation:
    return DeclaredApproximation(
        approximation_type="discretization_rk4",
        justification="Integração temporal explícita RK4 com passo fixo.",
        domain="t in [0, 10] s",
        estimated_error_bound=1e-4,
        observable_impact="Erro local O(dt^5) na posição x(t).",
        invalidation_condition="Passo dt > 1e-2 s ou rigidez numérica.",
    )


# =============================================================================
# RC-T007 — Análise Dimensional SI
# =============================================================================


def test_rc_t007_dimensional_mismatch_rejected() -> None:
    """RC-T007: equações com dimensões SI incompatíveis devem falhar fechado."""
    analyzer = DefaultDimensionalCausalAnalyzer()
    assert isinstance(analyzer, DimensionalCausalAnalyzer)

    length = DimensionVector(length_m=1)
    mass = DimensionVector(mass_kg=1)
    time_s = DimensionVector(time_s=1)
    accel = length.divide(time_s.power(2))
    force = mass.multiply(accel)
    energy = force.multiply(length)

    valid_newton = DimensionalEquationSpec(
        equation_id="eq-newton-2nd",
        lhs=DimensionalTerm(symbol="F", dimension=force, quantity_kind="force"),
        rhs=DimensionalTerm(symbol="m*a", dimension=mass.multiply(accel), quantity_kind="force"),
        operator="=",
    )
    mismatch_force_energy = DimensionalEquationSpec(
        equation_id="eq-force-vs-energy",
        lhs=DimensionalTerm(symbol="F", dimension=force, quantity_kind="force"),
        rhs=DimensionalTerm(symbol="E", dimension=energy, quantity_kind="energy"),
        operator="=",
    )
    mismatch_length_plus_time = DimensionalEquationSpec(
        equation_id="eq-length-plus-time",
        lhs=DimensionalTerm(symbol="x", dimension=length, quantity_kind="length"),
        rhs=DimensionalTerm(symbol="t", dimension=time_s, quantity_kind="time"),
        operator="+",
    )

    ok_result = analyzer.require_equation_consistency(valid_newton)
    assert ok_result.consistent is True
    assert ok_result.reason_code is None

    with pytest.raises(DimensionalAnalysisError) as exc_info:
        analyzer.require_equation_consistency(mismatch_force_energy)
    assert exc_info.value.reason_code == FAIL_CLOSED_DIMENSIONAL_MISMATCH

    report = analyzer.analyze(
        equations=(valid_newton, mismatch_force_energy, mismatch_length_plus_time),
        causal_claims=(),
    )
    assert report.passed is False
    assert FAIL_CLOSED_DIMENSIONAL_MISMATCH in report.reason_codes
    assert len(report.canonical_digest) == 64


# =============================================================================
# RC-T008 — Separação Causal `P(Y|X)` vs `P(Y|do(X))`
# =============================================================================


def test_rc_t008_observational_cannot_masquerade_as_do_intervention() -> None:
    """RC-T008: evidência observacional nunca pode se passar por intervenção `do(X)`."""
    analyzer = DefaultDimensionalCausalAnalyzer()

    # 1) Evidência observacional tentando alegar P(Y|do(X)) -> bloqueada fail-closed.
    masquerading_claim = CausalClaimSpec(
        claim_id="claim-obs-as-do",
        treatment="X",
        outcome="Y",
        claimed_query=CausalQueryKind.INTERVENTIONAL,
        evidence_basis=CausalEvidenceBasis.OBSERVATIONAL_DATA,
    )
    audit_obs = analyzer.audit_causal_claim(masquerading_claim)
    assert audit_obs.admissible is False
    assert audit_obs.justified_query == CausalQueryKind.OBSERVATIONAL
    assert audit_obs.reason_code == FAIL_CLOSED_OBSERVATIONAL_AS_DO_FORBIDDEN

    # 2) DAG com confundidor Z -> X, Z -> Y, X -> Y:
    #    sem ajustar Z, P(Y|do(X)) não é identificável; ajustando Z, passa.
    confounded_dag = CausalGraphSpec(
        nodes=("Z", "X", "Y"),
        edges=(("Z", "X"), ("Z", "Y"), ("X", "Y")),
    )
    unadjusted_claim = CausalClaimSpec(
        claim_id="claim-unadjusted-confounder",
        treatment="X",
        outcome="Y",
        claimed_query=CausalQueryKind.INTERVENTIONAL,
        evidence_basis=CausalEvidenceBasis.BACKDOOR_IDENTIFIED,
        adjustment_set=(),
        graph=confounded_dag,
    )
    audit_unadjusted = analyzer.audit_causal_claim(unadjusted_claim)
    assert audit_unadjusted.admissible is False
    assert audit_unadjusted.backdoor_valid is False
    assert audit_unadjusted.justified_query == CausalQueryKind.OBSERVATIONAL
    assert audit_unadjusted.reason_code == FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED

    adjusted_claim = CausalClaimSpec(
        claim_id="claim-adjusted-backdoor",
        treatment="X",
        outcome="Y",
        claimed_query=CausalQueryKind.INTERVENTIONAL,
        evidence_basis=CausalEvidenceBasis.BACKDOOR_IDENTIFIED,
        adjustment_set=("Z",),
        graph=confounded_dag,
    )
    audit_adjusted = analyzer.audit_causal_claim(adjusted_claim)
    assert audit_adjusted.admissible is True
    assert audit_adjusted.backdoor_valid is True
    assert audit_adjusted.justified_query == CausalQueryKind.INTERVENTIONAL
    assert audit_adjusted.reason_code is None

    # 3) Ajuste por descendente do tratamento (mediador M em X -> M -> Y) viola backdoor.
    mediator_dag = CausalGraphSpec(
        nodes=("X", "M", "Y"),
        edges=(("X", "M"), ("M", "Y")),
    )
    bad_descendant_claim = CausalClaimSpec(
        claim_id="claim-descendant-adjustment",
        treatment="X",
        outcome="Y",
        claimed_query=CausalQueryKind.INTERVENTIONAL,
        evidence_basis=CausalEvidenceBasis.BACKDOOR_IDENTIFIED,
        adjustment_set=("M",),
        graph=mediator_dag,
    )
    audit_desc = analyzer.audit_causal_claim(bad_descendant_claim)
    assert audit_desc.admissible is False
    assert audit_desc.reason_code == FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED


# =============================================================================
# RC-T009 — Seleção Multiobjetivo Determinística na Fronteira de Pareto
# =============================================================================


def test_rc_t009_multiobjective_model_selection_deterministic() -> None:
    """RC-T009: seleção Pareto sobre (erro, complexidade, parcimônia) é determinística."""
    selector = ParetoModelDiscoverySelector()
    assert isinstance(selector, ModelDiscoverySelector)

    candidates = [
        # Fronteira de Pareto: baixo erro, complexidade moderada, boa parcimônia.
        ModelCandidateSpec(
            model_id="m_balanced",
            family="symbolic_ode",
            prediction_error=0.05,
            complexity=4.0,
            parsimony_score=0.85,
            dimensionally_consistent=True,
        ),
        # Fronteira de Pareto: erro mínimo, mas mais complexo e menos parcimonioso.
        ModelCandidateSpec(
            model_id="m_accurate",
            family="neural_ode",
            prediction_error=0.02,
            complexity=12.0,
            parsimony_score=0.45,
            dimensionally_consistent=True,
        ),
        # Fronteira de Pareto: máxima parcimônia e menor complexidade, erro um pouco maior.
        ModelCandidateSpec(
            model_id="m_parsimonious",
            family="linear_conservation",
            prediction_error=0.09,
            complexity=2.0,
            parsimony_score=0.95,
            dimensionally_consistent=True,
        ),
        # Dominado por `m_balanced` em todos os 3 critérios.
        ModelCandidateSpec(
            model_id="m_dominated",
            family="polynomial_fit",
            prediction_error=0.08,
            complexity=7.0,
            parsimony_score=0.60,
            dimensionally_consistent=True,
        ),
        # Rejeitado por inconsistência dimensional antes da seleção Pareto.
        ModelCandidateSpec(
            model_id="m_invalid_dim",
            family="unconstrained_mlp",
            prediction_error=0.001,
            complexity=1.0,
            parsimony_score=0.99,
            dimensionally_consistent=False,
        ),
    ]

    policy = ParetoSelectionPolicy(
        error_weight=0.5,
        complexity_weight=0.3,
        parsimony_weight=0.2,
        require_dimensional_consistency=True,
        preserve_competing_hypotheses=True,
    )

    baseline = selector.select(candidates, policy)
    assert baseline.selected_model.model_id == "m_balanced"
    assert {c.model_id for c in baseline.pareto_frontier} == {
        "m_balanced",
        "m_accurate",
        "m_parsimonious",
    }
    assert baseline.dominated_model_ids == ("m_dominated",)
    assert baseline.rejected_model_ids == ("m_invalid_dim",)
    # RC-I07: hipóteses concorrentes não dominadas permanecem preservadas.
    assert {c.model_id for c in baseline.competing_hypotheses} == {
        "m_accurate",
        "m_parsimonious",
    }

    # Invariância estrita a permutações da entrada.
    for perm in list(itertools.permutations(candidates))[:24]:
        result = selector.select(perm, policy)
        assert result.selected_model == baseline.selected_model
        assert result.pareto_frontier == baseline.pareto_frontier
        assert result.competing_hypotheses == baseline.competing_hypotheses
        assert result.selection_digest == baseline.selection_digest


# =============================================================================
# RC-T010 — `TransformationReceipt` com VVUQ e Cadeia de Hashes
# =============================================================================


def test_rc_t010_transformation_receipt_vvuq_hash_chain() -> None:
    """RC-T010: recibos VVUQ formam cadeia de hashes íntegra para os alvos normativos."""
    chain = VvuqTransformationReceiptChain()
    assert isinstance(chain, TransformationReceiptChainBuilder)

    h_ir = _sha256_tag("model:harmonic-oscillator:rir-v1")
    h_modelica = _sha256_tag("model:harmonic-oscillator:modelica-3.6")
    h_fmi = _sha256_tag("model:harmonic-oscillator:fmi-3.0.2")
    h_sedml = _sha256_tag("model:harmonic-oscillator:sed-ml")

    r1 = chain.issue_receipt(
        receipt_id="rcpt-001",
        transformation_id="tx-rir-to-modelica",
        transformation_name="RIR_TO_MODELICA",
        transformation_version="1.0.0",
        source_model_hash=h_ir,
        target_model_hash=h_modelica,
        compilation_target=CompilationTarget.MODELICA,
        execution_lane=ExecutionLane.CLASSICAL_SIMULATION,
        equivalence_class=EquivalenceClass.MATHEMATICAL,
        semantic_contract="Preservação exata das EDOs conservativas sob SI.",
        preserved_observables=("position_x", "velocity_v", "total_energy"),
        declared_approximations=(),
        input_domain="x0 in [-1, 1] m, v0 in [-2, 2] m/s",
        validity_conditions=("regime_linear_hooke",),
        vvuq=_verified_vvuq(uncertainty_bound=0.0),
        provenance_ref="prov:run:001",
        timestamp_utc="2026-12-29T12:00:00Z",
    )
    r2 = chain.issue_receipt(
        receipt_id="rcpt-002",
        transformation_id="tx-modelica-to-fmi",
        transformation_name="MODELICA_TO_FMI_3_0_2",
        transformation_version="1.0.0",
        source_model_hash=h_modelica,
        target_model_hash=h_fmi,
        previous_receipt_hash=r1.receipt_hash,
        compilation_target=CompilationTarget.FMI_3_0_2,
        execution_lane=ExecutionLane.CLASSICAL_SIMULATION,
        equivalence_class=EquivalenceClass.OBSERVATIONAL,
        semantic_contract="Co-simulação FMI 3.0.2 com erro limitado sobre observáveis.",
        preserved_observables=("position_x", "velocity_v"),
        declared_approximations=(_sample_approximation(),),
        input_domain="t in [0, 10] s, dt = 1e-3 s",
        validity_conditions=("step_size_le_1e-2",),
        vvuq=_verified_vvuq(uncertainty_bound=1e-4),
        provenance_ref="prov:run:002",
        timestamp_utc="2026-12-29T12:01:00Z",
    )
    r3 = chain.issue_receipt(
        receipt_id="rcpt-003",
        transformation_id="tx-fmi-to-sedml",
        transformation_name="FMI_TO_SED_ML",
        transformation_version="1.0.0",
        source_model_hash=h_fmi,
        target_model_hash=h_sedml,
        previous_receipt_hash=r2.receipt_hash,
        compilation_target=CompilationTarget.SED_ML,
        execution_lane=ExecutionLane.CLASSICAL_SIMULATION,
        equivalence_class=EquivalenceClass.NUMERICAL,
        semantic_contract="Experimento computacional reprodutível SED-ML.",
        preserved_observables=("position_x",),
        declared_approximations=(_sample_approximation(),),
        input_domain="t in [0, 10] s",
        validity_conditions=("deterministic_seed_42",),
        vvuq=_verified_vvuq(uncertainty_bound=1e-4),
        provenance_ref="prov:run:003",
        timestamp_utc="2026-12-29T12:02:00Z",
    )
    assert chain.verify_chain((r1, r2, r3)) is True

    # Valida também alvos quânticos QIR e OpenQASM 3 na faixa QUANTUM_SIMULATION.
    h_qir = _sha256_tag("model:spin-chain:qir")
    h_qasm = _sha256_tag("model:spin-chain:openqasm3")
    rq1 = chain.issue_receipt(
        receipt_id="rcpt-q1",
        transformation_id="tx-rir-to-qir",
        transformation_name="RIR_TO_QIR",
        transformation_version="1.0.0",
        source_model_hash=h_ir,
        target_model_hash=h_qir,
        compilation_target=CompilationTarget.QIR,
        execution_lane=ExecutionLane.QUANTUM_SIMULATION,
        equivalence_class=EquivalenceClass.OBSERVATIONAL,
        semantic_contract="Decomposição Trotter-Suzuki em QIR para simulação clássica.",
        preserved_observables=("magnetization_z",),
        declared_approximations=(_sample_approximation(),),
        input_domain="n_qubits <= 12",
        validity_conditions=("trotter_steps >= 64",),
        vvuq=_verified_vvuq(uncertainty_bound=5e-3),
        provenance_ref="prov:quantum:001",
        timestamp_utc="2026-12-29T12:03:00Z",
    )
    rq2 = chain.issue_receipt(
        receipt_id="rcpt-q2",
        transformation_id="tx-qir-to-openqasm3",
        transformation_name="QIR_TO_OPENQASM_3",
        transformation_version="1.0.0",
        source_model_hash=h_qir,
        target_model_hash=h_qasm,
        previous_receipt_hash=rq1.receipt_hash,
        compilation_target=CompilationTarget.OPENQASM_3,
        execution_lane=ExecutionLane.QUANTUM_SIMULATION,
        equivalence_class=EquivalenceClass.OBSERVATIONAL,
        semantic_contract="Tradução QIR -> OpenQASM 3 preservando conjunto de portas.",
        preserved_observables=("magnetization_z",),
        declared_approximations=(),
        input_domain="n_qubits <= 12",
        validity_conditions=("unitary_gate_equivalence",),
        vvuq=_verified_vvuq(uncertainty_bound=5e-3),
        provenance_ref="prov:quantum:002",
        timestamp_utc="2026-12-29T12:04:00Z",
    )
    assert chain.verify_chain((rq1, rq2)) is True

    # Adulteração em qualquer campo VVUQ ou hash quebra a cadeia em modo fail-closed.
    tampered_r2 = dataclasses.replace(r2, vvuq=_verified_vvuq(uncertainty_bound=0.5))
    with pytest.raises(TransformationReceiptError) as exc_tamper:
        chain.verify_chain((r1, tampered_r2, r3))
    assert exc_tamper.value.reason_code == FAIL_CLOSED_HASH_CHAIN_BROKEN

    # Aproximação não caracterizada é bloqueada fail-closed.
    with pytest.raises(TransformationReceiptError) as exc_approx:
        chain.issue_receipt(
            receipt_id="rcpt-bad-approx",
            transformation_id="tx-bad",
            transformation_name="BAD_APPROX",
            transformation_version="1.0.0",
            source_model_hash=h_ir,
            target_model_hash=h_fmi,
            compilation_target=CompilationTarget.FMI_3_0_2,
            execution_lane=ExecutionLane.CLASSICAL_SIMULATION,
            equivalence_class=EquivalenceClass.NUMERICAL,
            semantic_contract="Contrato de teste.",
            preserved_observables=("position_x",),
            declared_approximations=(
                DeclaredApproximation(
                    approximation_type="UNCHARACTERIZED_APPROXIMATION",
                    justification="desconhecida",
                    domain="qualquer",
                    estimated_error_bound=0.1,
                    observable_impact="incerto",
                    invalidation_condition="sempre",
                ),
            ),
            input_domain="t in [0, 1]",
            validity_conditions=("none",),
            vvuq=_verified_vvuq(),
            provenance_ref="prov:bad",
            timestamp_utc="2026-12-29T12:05:00Z",
        )
    assert exc_approx.value.reason_code == FAIL_CLOSED_UNDECLARED_APPROXIMATION

    # Promoção a equivalência matemática com VVUQ inconclusivo é rejeitada.
    inconclusive_vvuq = VvuqAssessment(
        code_verification=VvuqVerificationStatus.VERIFIED,
        solution_verification=VvuqVerificationStatus.INCONCLUSIVE,
        model_validation=VvuqVerificationStatus.VERIFIED,
        uncertainty_quantification=VvuqVerificationStatus.VERIFIED,
        applicability_assessment=VvuqVerificationStatus.VERIFIED,
        uncertainty_bound=0.01,
    )
    with pytest.raises(TransformationReceiptError) as exc_vvuq:
        chain.issue_receipt(
            receipt_id="rcpt-bad-vvuq",
            transformation_id="tx-bad-vvuq",
            transformation_name="BAD_VVUQ",
            transformation_version="1.0.0",
            source_model_hash=h_ir,
            target_model_hash=h_fmi,
            compilation_target=CompilationTarget.FMI_3_0_2,
            execution_lane=ExecutionLane.CLASSICAL_SIMULATION,
            equivalence_class=EquivalenceClass.MATHEMATICAL,
            semantic_contract="Contrato de teste.",
            preserved_observables=("position_x",),
            declared_approximations=(),
            input_domain="t in [0, 1]",
            validity_conditions=("ok",),
            vvuq=inconclusive_vvuq,
            provenance_ref="prov:bad:vvuq",
            timestamp_utc="2026-12-29T12:06:00Z",
        )
    assert exc_vvuq.value.reason_code == FAIL_CLOSED_INVALID_TRANSFORMATION_RECEIPT


# =============================================================================
# RC-T011 — Fronteira `PHYSICAL_INTERVENTION` -> `ActionGate` (`RC-I11`, `RC-AC20`)
# =============================================================================


def test_rc_t011_physical_execution_blocked_without_action_gate_receipt() -> None:
    """RC-T011: intervenção física sem recibo AUTHORIZED do ActionGate falha fechado."""
    chain = VvuqTransformationReceiptChain()
    boundary = ActionGateExecutionBoundary(receipt_verifier=chain)
    assert isinstance(boundary, ExecutionLaneGate)

    physical_receipt = chain.issue_receipt(
        receipt_id="rcpt-phys-001",
        transformation_id="tx-phys-actuation",
        transformation_name="MODELICA_TO_HIL_ACTUATOR",
        transformation_version="1.0.0",
        source_model_hash=_sha256_tag("model:thermal-chamber:rir"),
        target_model_hash=_sha256_tag("model:thermal-chamber:fmi-hil"),
        compilation_target=CompilationTarget.FMI_3_0_2,
        execution_lane=ExecutionLane.PHYSICAL_INTERVENTION,
        equivalence_class=EquivalenceClass.OBSERVATIONAL,
        semantic_contract="Protocolo HIL sob supervisão obrigatória do ActionGate.",
        preserved_observables=("chamber_temperature_k",),
        declared_approximations=(_sample_approximation(),),
        input_domain="T in [290, 320] K",
        validity_conditions=("thermal_interlock_active",),
        vvuq=_verified_vvuq(uncertainty_bound=0.02),
        provenance_ref="prov:hil:001",
        timestamp_utc="2026-12-29T12:10:00Z",
    )

    physical_request = PhysicalExecutionRequest(
        request_id="req-phys-001",
        execution_lane=ExecutionLane.PHYSICAL_INTERVENTION,
        action="actuate_thermal_valve",
        goal="manter temperatura controlada em 300 K",
        anchor="lab-bench-01",
        transformation_receipt=physical_receipt,
        step_index=0,
        telemetry=(("chamber_temp_k", 299.5),),
        action_scope="scope:rc:physical-intervention:lab-bench-01",
        plan_id="plan-thermal-001",
    )

    # 1) Sem ActionGateClient e sem ActionGateReceipt -> bloqueio fail-closed obrigatório.
    blocked_decision = boundary.evaluate_execution(physical_request)
    assert blocked_decision.allowed_to_execute is False
    assert blocked_decision.authorization_verdict == AuthorizationVerdict.DENIED
    assert blocked_decision.reason_code == FAIL_CLOSED_ACTION_GATE_REQUIRED
    assert (
        blocked_decision.scientific_truth_verdict
        == ScientificTruthAuthority.NONE_ACTION_GATE_AUTHORIZATION_ONLY
    )

    with pytest.raises(PhysicalExecutionGateError) as exc_blocked:
        boundary.require_authorized_execution(physical_request)
    assert exc_blocked.value.reason_code == FAIL_CLOSED_ACTION_GATE_REQUIRED

    # 2) Com ActionGateClient vetando a ação -> bloqueio fail-closed (DENIED).
    vetoing_sim = LocalActionGateSimulator(veto_actions={"actuate_thermal_valve"})
    vetoing_client = ActionGateClient(executor=vetoing_sim.execute)
    denied_decision = boundary.evaluate_execution(
        physical_request, action_gate_client=vetoing_client
    )
    assert denied_decision.allowed_to_execute is False
    assert denied_decision.authorization_verdict == AuthorizationVerdict.DENIED
    assert denied_decision.reason_code == FAIL_CLOSED_ACTION_GATE_DENIED
    assert (
        denied_decision.scientific_truth_verdict
        == ScientificTruthAuthority.NONE_ACTION_GATE_AUTHORIZATION_ONLY
    )

    # 3) Delegação exclusiva a `action_gate_client.py` com autorização válida -> AUTHORIZED,
    #    jamais emitindo veredito de verdade científica.
    approving_sim = LocalActionGateSimulator()
    approving_client = ActionGateClient(executor=approving_sim.execute)
    authorized_decision = boundary.require_authorized_execution(
        physical_request, action_gate_client=approving_client
    )
    assert authorized_decision.allowed_to_execute is True
    assert authorized_decision.authorization_verdict == AuthorizationVerdict.AUTHORIZED
    assert authorized_decision.action_gate_terminal_state == TERMINAL_STATE_E_EXEC
    assert authorized_decision.action_gate_receipt_hash is not None
    assert len(authorized_decision.action_gate_receipt_hash) == 66
    assert (
        authorized_decision.scientific_truth_verdict
        == ScientificTruthAuthority.NONE_ACTION_GATE_AUTHORIZATION_ONLY
    )

    # 4) Replay de recibo autorizado para outra ação física é bloqueado fail-closed.
    other_action_receipt = approving_client.execute_action(
        action="read_sensor_only",
        goal="leitura passiva",
        anchor="lab-bench-01",
        telemetry={},
        step_index=0,
    )
    assert other_action_receipt.approved is True
    replay_decision = boundary.evaluate_execution(
        physical_request, action_gate_receipt=other_action_receipt
    )
    assert replay_decision.allowed_to_execute is False
    assert replay_decision.reason_code == FAIL_CLOSED_ACTION_GATE_DENIED

    # 5) Simulação clássica não exige ActionGate físico, mas preserva a integridade do recibo.
    sim_receipt = chain.issue_receipt(
        receipt_id="rcpt-sim-001",
        transformation_id="tx-sim-fmi",
        transformation_name="MODELICA_TO_FMI",
        transformation_version="1.0.0",
        source_model_hash=_sha256_tag("model:sim:rir"),
        target_model_hash=_sha256_tag("model:sim:fmi"),
        compilation_target=CompilationTarget.FMI_3_0_2,
        execution_lane=ExecutionLane.CLASSICAL_SIMULATION,
        equivalence_class=EquivalenceClass.OBSERVATIONAL,
        semantic_contract="Simulação pura sem efeito físico.",
        preserved_observables=("temperature_k",),
        declared_approximations=(),
        input_domain="T in [290, 320] K",
        validity_conditions=("offline_only",),
        vvuq=_verified_vvuq(),
        provenance_ref="prov:sim:001",
        timestamp_utc="2026-12-29T12:11:00Z",
    )
    sim_request = PhysicalExecutionRequest(
        request_id="req-sim-001",
        execution_lane=ExecutionLane.CLASSICAL_SIMULATION,
        action="run_offline_fmi_simulation",
        goal="simular curva térmica",
        anchor="sim-node-01",
        transformation_receipt=sim_receipt,
    )
    sim_decision = boundary.require_authorized_execution(sim_request)
    assert sim_decision.allowed_to_execute is True
    assert sim_decision.authorization_verdict == AuthorizationVerdict.NOT_REQUIRED
    assert (
        sim_decision.scientific_truth_verdict
        == ScientificTruthAuthority.NONE_ACTION_GATE_AUTHORIZATION_ONLY
    )
