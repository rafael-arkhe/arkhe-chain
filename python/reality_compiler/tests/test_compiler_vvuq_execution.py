"""Testes de consumidor e integração do Reality Compiler (RC-T006, RC-T007, RC-T011, RC-T014..RC-T016).

Cobre os contratos fail-closed alinhados ao catálogo canônico (CANONICAL_RC_CATALOG):
- RC-M05 (RC-I07 / RC-T007): HypothesisGenerator & HypothesisSpec
- RC-M07 (RC-I03 / RC-I15 / RC-AC07): CausalGraph, CausalQueryKind & CausalAnalyzer
- RC-M08 (RC-I06 / RC-I07 / RC-I14): SymbolicModelDiscovery & PySRAdapter
- RC-M09 (RC-I06 / RC-I14 / RC-I16): VerifiedCompiler, CompilationTarget, VVUQReport & TransformationReceipt
- RC-M10 (RC-I11 / RC-I15 / RC-I16 / RC-AC20): ExecutionEngine, ExecutionMode & ActionGateAuthorization
"""

from __future__ import annotations

import hashlib
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta

import pytest

from python.reality_compiler.compiler_engine import (
    ActionGateAuthorization,
    CausalAnalyzer,
    CausalConflationError,
    CausalCycleError,
    CausalGraph,
    CausalQuery,
    CausalQueryKind,
    CompilationTarget,
    CompilationVerificationError,
    EpistemicCategory,
    ExecutionEngine,
    ExecutionMode,
    HypothesisGenerator,
    HypothesisSpec,
    MissingReproducibilityMetadataError,
    ModelSpec,
    NonFalsifiableHypothesisError,
    PySRAdapter,
    ReproducibilityMetadata,
    ScopeViolationError,
    SymbolicModelDiscovery,
    UnauthorizedPhysicalExecutionError,
    UndeclaredApproximationError,
    VerifiedCompiler,
    VVUQStatus,
)

# =============================================================================
# RC-M07 (RC-I03 / RC-I15 / RC-AC07): Causal Analyzer — P(Y|X) vs P(Y|do(X)) e Critério Backdoor
# =============================================================================


def test_rc_m07_causal_analyzer_separates_observational_and_interventional() -> None:
    """Confundidor aberto bloqueia P(Y|do(X)), mas aceita com ajuste backdoor válido."""
    # Grafo com confundidor clássico Z -> X, Z -> Y e efeito causal X -> Y
    graph = CausalGraph(
        nodes=frozenset({"Z", "X", "Y"}),
        edges=frozenset({("Z", "X"), ("Z", "Y"), ("X", "Y")}),
    )
    analyzer = CausalAnalyzer()

    # Consulta observacional P(Y|X) é permitida, reportando caminho backdoor aberto
    obs_result = analyzer.analyze(
        graph,
        CausalQuery(treatment="X", outcome="Y", kind=CausalQueryKind.OBSERVATIONAL),
    )
    assert obs_result.identifiable is True
    assert obs_result.estimand == "P(Y|X)"
    assert obs_result.open_backdoor_paths == (("X", "Z", "Y"),)

    # Negativo (fail-closed): tentar P(Y|do(X)) sem ajustar por Z lança CausalConflationError
    with pytest.raises(CausalConflationError, match="backdoor"):
        analyzer.analyze(
            graph,
            CausalQuery(treatment="X", outcome="Y", kind=CausalQueryKind.INTERVENTIONAL),
        )

    # Positivo: com conjunto de ajuste backdoor válido Z, P(Y|do(X)) é identificável
    do_result = analyzer.analyze(
        graph,
        CausalQuery(
            treatment="X",
            outcome="Y",
            kind=CausalQueryKind.INTERVENTIONAL,
            adjustment_set=frozenset({"Z"}),
        ),
    )
    assert do_result.identifiable is True
    assert do_result.valid_adjustment_set == frozenset({"Z"})
    assert do_result.open_backdoor_paths == ()
    assert "do(X)" in do_result.estimand
    assert analyzer.find_minimal_backdoor_sets(graph, "X", "Y") == (frozenset({"Z"}),)


def test_rc_m07_causal_graph_rejects_cycles_and_post_treatment_adjustment() -> None:
    """Rejeita ciclos em DAG e bloqueia ajuste por descendentes de X ou colisores."""
    with pytest.raises(CausalCycleError):
        CausalGraph(
            nodes=frozenset({"A", "B", "C"}),
            edges=frozenset({("A", "B"), ("B", "C"), ("C", "A")}),
        )

    with pytest.raises(CausalCycleError):
        CausalGraph(nodes=frozenset({"A"}), edges=frozenset({("A", "A")}))

    # Grafo com mediador M (descendente de X): X -> M -> Y
    mediator_graph = CausalGraph(
        nodes=frozenset({"X", "M", "Y"}),
        edges=frozenset({("X", "M"), ("M", "Y")}),
    )
    analyzer = CausalAnalyzer()
    with pytest.raises(CausalConflationError, match="descendente"):
        analyzer.assert_interventional_identifiable(
            mediator_graph,
            "X",
            "Y",
            adjustment_set=frozenset({"M"}),
        )


# =============================================================================
# RC-T007 (RC-I07): Hypothesis Competition — Falsificabilidade e Hipóteses Concorrentes
# =============================================================================


def test_rc_t007_hypothesis_competition_requires_falsification_criteria() -> None:
    """Rejeita hipótese sem critério de falsificação e registra hipóteses concorrentes."""
    generator = HypothesisGenerator()

    # Negativo (fail-closed): critério vazio ou em branco é rejeitado imediatamente
    with pytest.raises(NonFalsifiableHypothesisError):
        HypothesisSpec(
            hypothesis_id="h_invalid_empty",
            statement="O sistema responde a qualquer entrada de forma adequada.",
            variables=("x", "y"),
            falsification_criteria=(),
            predicted_observable="y",
        )

    with pytest.raises(NonFalsifiableHypothesisError):
        generator.propose(
            hypothesis_id="h_invalid_blank",
            statement="Hipótese vaga com critério em branco.",
            variables=("x", "y"),
            falsification_criteria=("   ",),
            predicted_observable="y",
        )

    # Positivo: registra múltiplas hipóteses concorrentes com critérios explícitos
    h_linear = HypothesisSpec(
        hypothesis_id="h_linear",
        statement="Relação linear y = 2*x + 1",
        variables=("x", "y"),
        falsification_criteria=("RMSE > 0.05 em amostras fora da amostra",),
        predicted_observable="y",
    )
    h_quad = HypothesisSpec(
        hypothesis_id="h_quad",
        statement="Relação quadrática y = 2*x**2 + 1",
        variables=("x", "y"),
        falsification_criteria=("RMSE > 0.05 em amostras de validação",),
        predicted_observable="y",
    )
    registered = generator.generate_competing([h_linear, h_quad])
    assert len(registered) == 2
    assert {h.hypothesis_id for h in generator.list_hypotheses()} == {"h_linear", "h_quad"}

    # Avalia concorrentes sem apagar o registro auditável
    observations = [(1.0, 3.0), (2.0, 9.0), (3.0, 19.0)]
    evals = generator.evaluate_competing(
        observations,
        {
            "h_linear": lambda x: 2.0 * x + 1.0,
            "h_quad": lambda x: 2.0 * x**2 + 1.0,
        },
        tolerance=0.05,
    )
    by_id = {ev.hypothesis_id: ev for ev in evals}
    assert by_id["h_quad"].falsified is False
    assert by_id["h_quad"].rmse == pytest.approx(0.0, abs=1e-12)
    assert by_id["h_linear"].falsified is True
    assert len(generator.list_hypotheses()) == 2


# =============================================================================
# RC-T007 (RC-I07 / RC-M08): Symbolic Model Discovery — Fronteira de Pareto e Concorrência
# =============================================================================


def test_rc_t007_hypothesis_competition_symbolic_discovery_pareto_frontier() -> None:
    """Recupera lei simbólica exata y = 2.0 * x**2 + 1.0 na fronteira de Pareto."""
    dataset = [(float(x), 2.0 * (float(x) ** 2) + 1.0) for x in (-3, -2, -1, 0, 1, 2, 3, 4)]
    adapter = PySRAdapter(prefer_pysr=False)
    discovery = SymbolicModelDiscovery(pysr_adapter=adapter)
    result = discovery.discover(dataset)

    assert result.backend == "deterministic_symbolic"
    # Preserva todas as candidatas concorrentes avaliadas
    assert len(result.all_candidates) >= 4
    assert {c.family for c in result.all_candidates} >= {
        "constant",
        "linear",
        "quadratic_pure",
        "quadratic",
    }

    # Fronteira de Pareto deve ser estritamente ordenada por complexidade crescente e MSE decrescente
    assert len(result.pareto_frontier) >= 2
    for prev, curr in zip(result.pareto_frontier, result.pareto_frontier[1:], strict=False):
        assert prev.complexity <= curr.complexity
        assert curr.mse < prev.mse

    # Melhor modelo recupera exatamente y = 2.0 * x**2 + 1.0
    assert result.best_model in result.pareto_frontier
    assert result.best_model.expression == "2.0 * x**2 + 1.0"
    assert result.best_model.mse == pytest.approx(0.0, abs=1e-12)
    assert result.best_model.predict(5.0) == pytest.approx(51.0, abs=1e-9)

    # Adaptador lazy reporta backend consistente sem quebrar quando PySR está ausente
    lazy_adapter = PySRAdapter(prefer_pysr=True)
    expected_backend = "pysr" if lazy_adapter.is_available() else "deterministic_symbolic"
    assert lazy_adapter.backend_name == expected_backend


# =============================================================================
# RC-T006 (RC-I06): Verified Compiler — Preservação Semântica, Recibos, VVUQ e Targets
# =============================================================================


def test_rc_t006_semantic_preservation_verified_compiler_vvuq_and_targets() -> None:
    """Gera artefatos válidos FMI 3.0.2, SED-ML, Modelica, OpenQASM 3 e QIR com VVUQ."""
    compiler = VerifiedCompiler()
    spec = ModelSpec(
        model_id="mdl-harmonic-001",
        name="HarmonicQuadratic",
        expression="a * x**2 + c",
        parameters=(("a", 2.0), ("c", 1.0)),
        domain_min=-5.0,
        domain_max=5.0,
        reference_samples=((-2.0, 9.0), (0.0, 1.0), (2.0, 9.0), (3.0, 19.0)),
        max_verification_error=1e-3,
        min_validation_coverage=1.0,
        uncertainty_band=0.02,
        qubits=2,
    )

    # FMI 3.0.2
    fmi = compiler.compile(spec, CompilationTarget.FMI_3_0_2)
    assert fmi.filename == "modelDescription.xml"
    fmi_root = ET.fromstring(fmi.payload)
    assert fmi_root.tag == "fmiModelDescription"
    assert fmi_root.attrib["fmiVersion"] == "3.0"
    assert fmi.receipt.vvuq_report.status is VVUQStatus.VERIFIED_IN_SCOPE
    assert fmi.receipt.vvuq_report.verification_error == pytest.approx(0.0, abs=1e-12)
    assert fmi.receipt.artifact_digest_sha256 == hashlib.sha256(fmi.payload.encode()).hexdigest()

    # SED-ML
    sedml = compiler.compile(spec, CompilationTarget.SED_ML)
    assert sedml.filename == "simulation.sedml"
    sedml_root = ET.fromstring(sedml.payload)
    assert sedml_root.tag.endswith("sedML")
    assert sedml.receipt.source_digest_sha256 == fmi.receipt.source_digest_sha256

    # Modelica
    modelica = compiler.compile(spec, CompilationTarget.MODELICA)
    assert modelica.filename == "HarmonicQuadratic.mo"
    assert "model HarmonicQuadratic" in modelica.payload
    assert "y = a * x^2 + c;" in modelica.payload
    assert "end HarmonicQuadratic;" in modelica.payload

    # OpenQASM 3.0
    qasm = compiler.compile(spec, CompilationTarget.OPENQASM_3)
    assert qasm.filename == "HarmonicQuadratic.qasm"
    assert qasm.payload.startswith("OPENQASM 3.0;")
    assert 'include "stdgates.inc";' in qasm.payload
    assert "qubit[2] q;" in qasm.payload
    assert "c = measure q;" in qasm.payload

    # QIR
    qir = compiler.compile(spec, CompilationTarget.QIR)
    assert qir.filename == "HarmonicQuadratic.ll"
    assert "define void @HarmonicQuadratic()" in qir.payload

    # Negativo (fail-closed): modelo inconsistente com amostras de referência falha VVUQ
    inconsistent_spec = ModelSpec(
        model_id="mdl-bad-001",
        name="InconsistentModel",
        expression="x + 1.0",
        domain_min=-5.0,
        domain_max=5.0,
        reference_samples=((1.0, 100.0), (2.0, 200.0)),
        max_verification_error=1e-3,
        min_validation_coverage=0.9,
    )
    with pytest.raises(CompilationVerificationError) as exc_info:
        compiler.compile(inconsistent_spec, CompilationTarget.FMI_3_0_2)
    assert exc_info.value.vvuq_report is not None
    assert exc_info.value.vvuq_report.status is VVUQStatus.FAILED

    # Negativo (fail-closed): expressão insegura é bloqueada
    unsafe_spec = ModelSpec(
        model_id="mdl-unsafe-001",
        name="UnsafeModel",
        expression="__import__('os').system('echo pwn')",
    )
    with pytest.raises(CompilationVerificationError):
        compiler.compile(unsafe_spec, CompilationTarget.MODELICA)


# =============================================================================
# RC-T011 (RC-I11): Execution Engine — Simulação Sintética vs Gate Físico Fail-Closed
# =============================================================================


def test_rc_t011_execution_engine_separates_simulation_and_fail_closed_physical_gate() -> None:
    """Simulação sempre retorna is_synthetic=True; execução física exige ActionGate válido."""
    secret = "arkhe-actiongate-test-secret"
    engine = ExecutionEngine(signing_secret=secret)
    spec = ModelSpec(
        model_id="mdl-exp-001",
        name="QuadraticLaw",
        expression="2.0 * x**2 + 1.0",
        domain_min=-5.0,
        domain_max=5.0,
    )
    fixed_now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)

    # 1. Simulação clássica -> PREDICTION e is_synthetic=True (nunca OBSERVATION)
    classical = engine.execute(spec, [0.0, 2.0], ExecutionMode.CLASSICAL_SIMULATION)
    assert classical.epistemic_category == EpistemicCategory.PREDICTION.value
    assert classical.epistemic_category != EpistemicCategory.OBSERVATION.value
    assert classical.is_synthetic is True
    assert classical.outputs == ((0.0, 1.0), (2.0, 9.0))
    assert "verdade científica" in classical.action_gate_role

    # 2. Simulação quântica -> PREDICTION e is_synthetic=True
    quantum = engine.execute(spec, [0.0, 1.0], ExecutionMode.QUANTUM_SIMULATION)
    assert quantum.epistemic_category == EpistemicCategory.PREDICTION.value
    assert quantum.is_synthetic is True
    assert all(0.0 <= prob <= 1.0 for _, prob in quantum.outputs)

    # 3. Negativo (fail-closed): execução física sem ActionGateAuthorization falha
    with pytest.raises(UnauthorizedPhysicalExecutionError, match="ausente"):
        engine.execute(
            spec,
            [1.0],
            ExecutionMode.AUTHORIZED_PHYSICAL_EXECUTION,
            required_scope="lab:optics:bench-1",
            now_utc=fixed_now,
        )

    # 4. Negativo (fail-closed): autorização expirada falha
    expired_ts = (fixed_now - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    expired_auth = ActionGateAuthorization(
        token_id="tok-expired-01",
        scope="lab:optics:bench-1",
        expires_at_utc=expired_ts,
        signature_sha256=ExecutionEngine.compute_authorization_signature(
            token_id="tok-expired-01",
            scope="lab:optics:bench-1",
            expires_at_utc=expired_ts,
            approved_by="operator-a",
            signing_secret=secret,
        ),
        approved_by="operator-a",
    )
    with pytest.raises(UnauthorizedPhysicalExecutionError, match="expirado"):
        engine.execute(
            spec,
            [1.0],
            ExecutionMode.AUTHORIZED_PHYSICAL_EXECUTION,
            authorization=expired_auth,
            required_scope="lab:optics:bench-1",
            now_utc=fixed_now,
        )

    # 5. Negativo (fail-closed): autorização fora de escopo falha
    valid_ts = (fixed_now + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    wrong_scope_auth = ActionGateAuthorization(
        token_id="tok-wrong-scope-01",
        scope="lab:chemistry:bench-2",
        expires_at_utc=valid_ts,
        signature_sha256=ExecutionEngine.compute_authorization_signature(
            token_id="tok-wrong-scope-01",
            scope="lab:chemistry:bench-2",
            expires_at_utc=valid_ts,
            approved_by="operator-a",
            signing_secret=secret,
        ),
        approved_by="operator-a",
    )
    with pytest.raises(UnauthorizedPhysicalExecutionError, match="escopo"):
        engine.execute(
            spec,
            [1.0],
            ExecutionMode.AUTHORIZED_PHYSICAL_EXECUTION,
            authorization=wrong_scope_auth,
            required_scope="lab:optics:bench-1",
            now_utc=fixed_now,
        )

    # 6. Positivo: autorização válida no escopo e prazo permite execução física
    valid_auth = ActionGateAuthorization(
        token_id="tok-valid-01",
        scope="lab:optics:bench-1",
        expires_at_utc=valid_ts,
        signature_sha256=ExecutionEngine.compute_authorization_signature(
            token_id="tok-valid-01",
            scope="lab:optics:bench-1",
            expires_at_utc=valid_ts,
            approved_by="safety-officer-1",
            signing_secret=secret,
        ),
        approved_by="safety-officer-1",
    )
    physical = engine.execute(
        spec,
        [2.0],
        ExecutionMode.AUTHORIZED_PHYSICAL_EXECUTION,
        authorization=valid_auth,
        required_scope="lab:optics:bench-1",
        now_utc=fixed_now,
        physical_executor=lambda _m, xs: [(x, 8.98) for x in xs],
    )
    assert physical.is_synthetic is False
    assert physical.epistemic_category == EpistemicCategory.OBSERVATION.value
    assert physical.authorization_token_id == "tok-valid-01"
    assert physical.outputs == ((2.0, 8.98),)
    assert "sem arbitrar verdade científica" in physical.action_gate_role


# =============================================================================
# RC-T014 (RC-I14): Explicit Approximation — Aproximação Não Declarada Bloqueada
# =============================================================================


def test_rc_t014_explicit_approximation_blocks_undeclared_approximation() -> None:
    """RC-T014: aproximação numérica não declarada falha fail-closed; aproximação declarada é caracterizada."""
    compiler = VerifiedCompiler()
    # Amostras exatas de y = 2*x^2 + 1; modelo aproximado introduz desvio sistemático de +0.05
    reference_samples = ((-2.0, 9.0), (0.0, 1.0), (2.0, 9.0), (3.0, 19.0))

    # Negativo 1 (fail-closed): aproximação sem declarar erro/banda de incerteza é bloqueada
    undeclared_approx_spec = ModelSpec(
        model_id="mdl-approx-undeclared",
        name="UndeclaredApprox",
        expression="2.0 * x**2 + 1.05",
        domain_min=-5.0,
        domain_max=5.0,
        reference_samples=reference_samples,
        max_verification_error=1e-4,
        min_validation_coverage=1.0,
        uncertainty_band=0.0,
    )
    with pytest.raises(CompilationVerificationError) as exc_info:
        compiler.compile(undeclared_approx_spec, CompilationTarget.FMI_3_0_2)
    assert exc_info.value.vvuq_report is not None
    assert exc_info.value.vvuq_report.status is VVUQStatus.FAILED
    assert exc_info.value.vvuq_report.verification_error == pytest.approx(0.05, abs=1e-9)

    # Negativo 2 (fail-closed): banda de incerteza negativa ou não finita é rejeitada
    invalid_band_spec = ModelSpec(
        model_id="mdl-approx-neg-band",
        name="InvalidBandApprox",
        expression="2.0 * x**2 + 1.05",
        domain_min=-5.0,
        domain_max=5.0,
        uncertainty_band=-0.01,
    )
    with pytest.raises(CompilationVerificationError, match="uncertainty_band"):
        compiler.compile(invalid_band_spec, CompilationTarget.MODELICA)

    # Positivo: aproximação explicitamente declarada com tolerância e banda caracterizadas é aceita
    declared_approx_spec = ModelSpec(
        model_id="mdl-approx-declared",
        name="DeclaredApprox",
        expression="2.0 * x**2 + 1.05",
        domain_min=-5.0,
        domain_max=5.0,
        reference_samples=reference_samples,
        max_verification_error=0.1,
        min_validation_coverage=1.0,
        uncertainty_band=0.06,
        uses_approximation=True,
        declared_approximations=("offset_sistematico_0_05_caracterizado_em_vvuq",),
    )
    compiled = compiler.compile(declared_approx_spec, CompilationTarget.FMI_3_0_2)
    assert compiled.receipt.vvuq_report.status is VVUQStatus.VERIFIED_IN_SCOPE
    assert compiled.receipt.vvuq_report.verification_error == pytest.approx(0.05, abs=1e-9)
    assert compiled.receipt.vvuq_report.uncertainty_band == pytest.approx(0.06, abs=1e-12)


def test_rc_t014_explicit_approximation_blocks_undeclared_and_records_declared() -> None:
    """RC-T014/RC-I14: bloqueia compilação com aproximação não declarada e aceita aproximação explícita."""
    compiler = VerifiedCompiler()

    # Negativo (fail-closed): uses_approximation=True sem declared_approximations falha.
    undeclared_spec = ModelSpec(
        model_id="mdl-approx-undeclared",
        name="UndeclaredApprox",
        expression="0.5 * 9.81 * x**2",
        domain_min=0.0,
        domain_max=5.0,
        uses_approximation=True,
        declared_approximations=(),
    )
    with pytest.raises(UndeclaredApproximationError, match="RC-I14"):
        compiler.compile(undeclared_spec, CompilationTarget.FMI_3_0_2)

    # Negativo (fail-closed): entrada vazia em declared_approximations falha.
    blank_approx_spec = ModelSpec(
        model_id="mdl-approx-blank",
        name="BlankApprox",
        expression="0.5 * 9.81 * x**2",
        domain_min=0.0,
        domain_max=5.0,
        uses_approximation=True,
        declared_approximations=("   ",),
    )
    with pytest.raises(UndeclaredApproximationError, match="RC-I14"):
        compiler.compile(blank_approx_spec, CompilationTarget.MODELICA)

    # Positivo: aproximação declarada explicitamente compila e aparece no recibo.
    declared_spec = ModelSpec(
        model_id="mdl-approx-declared",
        name="DeclaredApprox",
        expression="0.5 * 9.81 * x**2",
        domain_min=0.0,
        domain_max=5.0,
        uses_approximation=True,
        declared_approximations=(
            "aproximacao_sem_arrasto_aerodinamico_v_menor_20_ms",
            "gravidade_constante_g_9_81_nivel_do_mar",
        ),
    )
    compiled = compiler.compile(declared_spec, CompilationTarget.FMI_3_0_2)
    assert compiled.receipt.vvuq_report.status is VVUQStatus.VERIFIED_IN_SCOPE
    assert compiled.receipt.declared_approximations == declared_spec.declared_approximations


# =============================================================================
# RC-T015 (RC-I15): Scope-Bounded Claims — Afirmação e Execução Fora do Escopo Rejeitadas
# =============================================================================


def test_rc_t015_scope_bounded_claims_rejects_out_of_scope_compilation() -> None:
    """RC-T015: amostras fora do domínio declarado ou limites inválidos falham fail-closed."""
    compiler = VerifiedCompiler()

    # Negativo 1 (fail-closed): amostras de referência fora do domínio [0.0, 2.0] são rejeitadas
    out_of_scope_spec = ModelSpec(
        model_id="mdl-out-of-scope",
        name="OutOfScopeModel",
        expression="2.0 * x**2 + 1.0",
        domain_min=0.0,
        domain_max=2.0,
        reference_samples=((5.0, 51.0), (10.0, 201.0)),
        max_verification_error=1e-3,
        min_validation_coverage=0.8,
    )
    with pytest.raises(CompilationVerificationError, match="fora de escopo") as exc_info:
        compiler.compile(out_of_scope_spec, CompilationTarget.FMI_3_0_2)
    assert exc_info.value.vvuq_report is not None
    assert exc_info.value.vvuq_report.status is VVUQStatus.FAILED
    assert exc_info.value.vvuq_report.validation_coverage == pytest.approx(0.0, abs=1e-12)

    # Negativo 2 (fail-closed): domínio vazio/invertido é rejeitado
    inverted_domain_spec = ModelSpec(
        model_id="mdl-bad-domain",
        name="InvertedDomainModel",
        expression="x + 1.0",
        domain_min=5.0,
        domain_max=1.0,
    )
    with pytest.raises(CompilationVerificationError, match="domain_min"):
        compiler.compile(inverted_domain_spec, CompilationTarget.MODELICA)

    # Positivo: amostras dentro do escopo [0.0, 2.0] validam e registram os limites no relatório
    in_scope_spec = ModelSpec(
        model_id="mdl-in-scope",
        name="InScopeModel",
        expression="2.0 * x**2 + 1.0",
        domain_min=0.0,
        domain_max=2.0,
        reference_samples=((0.0, 1.0), (1.0, 3.0), (2.0, 9.0)),
        max_verification_error=1e-3,
        min_validation_coverage=1.0,
    )
    compiled = compiler.compile(in_scope_spec, CompilationTarget.FMI_3_0_2)
    assert compiled.receipt.vvuq_report.status is VVUQStatus.VERIFIED_IN_SCOPE
    assert "[0.0, 2.0]" in compiled.receipt.vvuq_report.details


def test_rc_t015_scope_bounded_execution_blocks_out_of_domain_inputs() -> None:
    """RC-T015/RC-I15: rejeita predição/execução fora de [domain_min, domain_max] e aceita no escopo."""
    engine = ExecutionEngine(signing_secret="arkhe-scope-secret")
    spec = ModelSpec(
        model_id="mdl-scope-001",
        name="ScopedModel",
        expression="2.0 * x + 1.0",
        domain_min=0.0,
        domain_max=10.0,
    )

    # Negativo (fail-closed): entrada acima ou abaixo do domínio declarado falha.
    with pytest.raises(ScopeViolationError, match="RC-I15"):
        engine.execute(spec, [1.0, 12.5], ExecutionMode.CLASSICAL_SIMULATION)

    with pytest.raises(ScopeViolationError, match="RC-I15"):
        engine.execute(spec, [-0.1], ExecutionMode.CLASSICAL_SIMULATION)

    # Positivo: entradas dentro de [0.0, 10.0] executam com sucesso.
    result = engine.execute(spec, [0.0, 5.0, 10.0], ExecutionMode.CLASSICAL_SIMULATION)
    assert result.outputs == ((0.0, 1.0), (5.0, 11.0), (10.0, 21.0))


# =============================================================================
# RC-T016 (RC-I16): Reproducibility Metadata — Metadados de Execução Obrigatórios e SHA-256
# =============================================================================


def test_rc_t016_reproducibility_metadata_rejects_missing_execution_metadata() -> None:
    """RC-T016: compilação/execução sem metadados obrigatórios falha fail-closed; execução válida emite recibo completo."""
    compiler = VerifiedCompiler()
    engine = ExecutionEngine(signing_secret="rc-t016-secret")

    # Negativo 1 (fail-closed): model_id vazio bloqueia emissão de recibo de compilação
    missing_id_spec = ModelSpec(
        model_id="   ",
        name="MissingIdModel",
        expression="x + 1.0",
    )
    with pytest.raises(CompilationVerificationError, match="model_id"):
        compiler.compile(missing_id_spec, CompilationTarget.FMI_3_0_2)

    valid_spec = ModelSpec(
        model_id="mdl-repro-016",
        name="ReproducibleModel",
        expression="2.0 * x + 1.0",
        domain_min=0.0,
        domain_max=10.0,
    )

    # Negativo 2 (fail-closed): execução sem entradas ou com valor não finito é rejeitada
    with pytest.raises(ValueError, match="inputs"):
        engine.execute(valid_spec, [], ExecutionMode.CLASSICAL_SIMULATION)
    with pytest.raises(ValueError, match="não finitos"):
        engine.execute(valid_spec, [float("nan")], ExecutionMode.CLASSICAL_SIMULATION)

    # Negativo 3 (fail-closed): metadados de autorização física incompletos (approved_by vazio) são rejeitados
    fixed_now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)
    valid_ts = (fixed_now + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    incomplete_auth = ActionGateAuthorization(
        token_id="tok-repro-01",
        scope="lab:repro:01",
        expires_at_utc=valid_ts,
        signature_sha256="a" * 64,
        approved_by="   ",
    )
    with pytest.raises(UnauthorizedPhysicalExecutionError, match="approved_by"):
        engine.execute(
            valid_spec,
            [1.0],
            ExecutionMode.AUTHORIZED_PHYSICAL_EXECUTION,
            authorization=incomplete_auth,
            required_scope="lab:repro:01",
            now_utc=fixed_now,
        )

    # Positivo: compilação e execução válidas emitem metadados completos e determinísticos
    artifact_a = compiler.compile(valid_spec, CompilationTarget.MODELICA)
    artifact_b = compiler.compile(valid_spec, CompilationTarget.MODELICA)
    assert len(artifact_a.receipt.source_digest_sha256) == 64
    assert len(artifact_a.receipt.artifact_digest_sha256) == 64
    assert artifact_a.receipt.source_digest_sha256 == artifact_b.receipt.source_digest_sha256
    assert artifact_a.receipt.artifact_digest_sha256 == artifact_b.receipt.artifact_digest_sha256
    assert artifact_a.receipt.compiled_at_utc.endswith("Z")

    sim_result = engine.execute(valid_spec, [1.0, 2.0], ExecutionMode.CLASSICAL_SIMULATION)
    assert sim_result.execution_id.startswith("sim-")
    assert sim_result.executed_at_utc.endswith("Z")


def test_rc_t016_reproducibility_metadata_enforcement_and_receipt() -> None:
    """RC-T016/RC-I16: rejeita execução/recibo sem metadados obrigatórios e valida pacote completo."""
    engine = ExecutionEngine(signing_secret="arkhe-repro-secret")
    spec = ModelSpec(
        model_id="mdl-repro-001",
        name="ReproModel",
        expression="0.5 * 9.81 * x**2",
        domain_min=0.0,
        domain_max=5.0,
    )

    # Negativo (fail-closed): exigir metadados sem fornecê-los falha.
    with pytest.raises(MissingReproducibilityMetadataError, match="RC-I16"):
        engine.execute(
            spec,
            [1.0, 2.0],
            ExecutionMode.CLASSICAL_SIMULATION,
            require_reproducibility_metadata=True,
        )

    # Negativo (fail-closed): metadados com hash SHA-256 inválido ou versão vazia falham.
    with pytest.raises(MissingReproducibilityMetadataError, match="RC-I16"):
        ReproducibilityMetadata(
            seed=42,
            model_version="",
            parameters=(("g", 9.81),),
            input_digest_sha256="a" * 64,
        )

    with pytest.raises(MissingReproducibilityMetadataError, match="RC-I16"):
        ReproducibilityMetadata(
            seed=42,
            model_version="1.0.0",
            parameters=(("g", 9.81),),
            input_digest_sha256="not-a-valid-sha256",
        )

    # Positivo: metadados completos são validados e anexados ao ExecutionResult.
    meta = ReproducibilityMetadata(
        seed=42,
        model_version="1.0.0",
        parameters=(("g", 9.81), ("domain_max", 5.0)),
        input_digest_sha256=hashlib.sha256(b"mdl-repro-001-v1").hexdigest(),
    )
    res = engine.execute(
        spec,
        [1.0, 2.0],
        ExecutionMode.CLASSICAL_SIMULATION,
        reproducibility_metadata=meta,
        require_reproducibility_metadata=True,
    )
    assert res.reproducibility_metadata == meta
    assert len(res.reproducibility_metadata.input_digest_sha256) == 64
    assert res.execution_id.startswith("sim-")


def test_verified_compiler_rejects_newline_in_model_identifiers() -> None:
    """Rejeita fail-closed '\\n' em identificadores de ModelSpec (5 alvos) e whitespace em digests SHA-256."""
    compiler = VerifiedCompiler()
    all_targets = (
        CompilationTarget.MODELICA,
        CompilationTarget.FMI_3_0_2,
        CompilationTarget.SED_ML,
        CompilationTarget.OPENQASM_3,
        CompilationTarget.QIR,
    )

    injected_specs = (
        ModelSpec(
            model_id="mdl-nl-name",
            name="InjectedModel\n",
            expression="2.0 * x",
            domain_min=0.0,
            domain_max=2.0,
            qubits=1,
        ),
        ModelSpec(
            model_id="mdl-nl-input",
            name="SafeModel",
            input_var="x\n",
            output_var="y",
            expression="2.0 * x",
            domain_min=0.0,
            domain_max=2.0,
            qubits=1,
        ),
        ModelSpec(
            model_id="mdl-nl-output",
            name="SafeModel",
            input_var="x",
            output_var="y\n",
            expression="2.0 * x",
            domain_min=0.0,
            domain_max=2.0,
            qubits=1,
        ),
        ModelSpec(
            model_id="mdl-nl-param",
            name="SafeModel",
            expression="2.0 * x",
            parameters=(("k\n", 1.0),),
            domain_min=0.0,
            domain_max=2.0,
            qubits=1,
        ),
    )

    for bad_spec in injected_specs:
        for target in all_targets:
            with pytest.raises(CompilationVerificationError):
                compiler.compile(bad_spec, target)

    # ReproducibilityMetadata rejeita whitespace/newline em input_digest_sha256 sem .strip() silencioso
    for bad_digest in ("a" * 64 + "\n", "\n" + "a" * 64, " " + "a" * 64, "a" * 64 + " "):
        with pytest.raises(MissingReproducibilityMetadataError):
            ReproducibilityMetadata(
                seed=42,
                model_version="1.0.0",
                parameters=(("g", 9.81),),
                input_digest_sha256=bad_digest,
            )

    # ActionGateAuthorization rejeita whitespace/newline em signature_sha256 sem .strip() silencioso
    engine = ExecutionEngine()
    valid_spec = ModelSpec(
        model_id="mdl-auth-nl",
        name="SafeModel",
        expression="2.0 * x",
        domain_min=0.0,
        domain_max=2.0,
    )
    compiled = compiler.compile(valid_spec, CompilationTarget.MODELICA)
    assert "\n" not in compiled.filename

    future_exp = (datetime.now(UTC) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    for bad_sig in ("a" * 64 + "\n", "\n" + "a" * 64, " " + "a" * 64, "a" * 64 + " "):
        auth = ActionGateAuthorization(
            token_id="tok-nl-1",
            scope="actuator:lab",
            expires_at_utc=future_exp,
            signature_sha256=bad_sig,
            approved_by="operator-1",
        )
        with pytest.raises(UnauthorizedPhysicalExecutionError):
            engine.execute(
                valid_spec,
                [1.0],
                ExecutionMode.AUTHORIZED_PHYSICAL_EXECUTION,
                authorization=auth,
                required_scope="actuator:lab",
            )


def test_verified_compiler_rejects_control_chars_in_model_id_expression_and_approximations() -> (
    None
):
    """Rejeita fail-closed \\n, \\r e controles ASCII em model_id, expression e declared_approximations."""
    compiler = VerifiedCompiler()

    # Injeção OpenQASM 3 via newline/CR/NUL em model_id ou expression
    injected_specs = (
        ModelSpec(
            model_id="mdl-qasm-1\nx q[0];",
            name="SafeModel",
            expression="2.0 * x",
            domain_min=0.0,
            domain_max=2.0,
            qubits=2,
        ),
        ModelSpec(
            model_id="mdl-qasm-cr\rx q[0];",
            name="SafeModel",
            expression="2.0 * x",
            domain_min=0.0,
            domain_max=2.0,
            qubits=2,
        ),
        ModelSpec(
            model_id="mdl-qasm-expr-nl",
            name="SafeModel",
            expression="2.0 * x\n+ 1.0",
            domain_min=0.0,
            domain_max=2.0,
            qubits=2,
        ),
        ModelSpec(
            model_id="mdl-qasm-expr-cr",
            name="SafeModel",
            expression="2.0 * x\r+ 1.0",
            domain_min=0.0,
            domain_max=2.0,
            qubits=2,
        ),
        ModelSpec(
            model_id="mdl-qasm-expr-del",
            name="SafeModel",
            expression="2.0 * x\x7f",
            domain_min=0.0,
            domain_max=2.0,
            qubits=2,
        ),
    )

    for bad_spec in injected_specs:
        with pytest.raises(CompilationVerificationError):
            compiler.compile(bad_spec, CompilationTarget.OPENQASM_3)

    # Caracteres de controle em declared_approximations
    for bad_approx in ("approx\nline2", "approx\rcr", "approx\x00nul", "approx\x1fctl"):
        approx_spec = ModelSpec(
            model_id="mdl-approx-ctl",
            name="SafeModel",
            expression="2.0 * x",
            domain_min=0.0,
            domain_max=2.0,
            qubits=2,
            uses_approximation=True,
            declared_approximations=(bad_approx,),
        )
        with pytest.raises(UndeclaredApproximationError):
            compiler.compile(approx_spec, CompilationTarget.OPENQASM_3)


def test_verified_compiler_rejects_bool_in_numeric_fields_and_qubits() -> None:
    """Rejeita fail-closed bool em parâmetros, limites, qubits, tolerâncias, incerteza e amostras."""
    compiler = VerifiedCompiler()

    bool_specs: list[tuple[ModelSpec, CompilationTarget]] = [
        (
            ModelSpec(
                model_id="mdl-bool-param",
                name="BoolParamModel",
                expression="k * x",
                parameters=(("k", True),),  # type: ignore[arg-type]
                domain_min=0.0,
                domain_max=2.0,
            ),
            CompilationTarget.MODELICA,
        ),
        (
            ModelSpec(
                model_id="mdl-bool-dmin",
                name="BoolDomainMinModel",
                expression="2.0 * x",
                domain_min=False,  # type: ignore[arg-type]
                domain_max=2.0,
            ),
            CompilationTarget.FMI_3_0_2,
        ),
        (
            ModelSpec(
                model_id="mdl-bool-dmax",
                name="BoolDomainMaxModel",
                expression="2.0 * x",
                domain_min=0.0,
                domain_max=True,  # type: ignore[arg-type]
            ),
            CompilationTarget.FMI_3_0_2,
        ),
        (
            ModelSpec(
                model_id="mdl-bool-qubits",
                name="BoolQubitsModel",
                expression="2.0 * x",
                domain_min=0.0,
                domain_max=2.0,
                qubits=True,  # type: ignore[arg-type]
            ),
            CompilationTarget.OPENQASM_3,
        ),
        (
            ModelSpec(
                model_id="mdl-bool-maxerr",
                name="BoolMaxErrModel",
                expression="2.0 * x",
                domain_min=0.0,
                domain_max=2.0,
                max_verification_error=True,  # type: ignore[arg-type]
            ),
            CompilationTarget.MODELICA,
        ),
        (
            ModelSpec(
                model_id="mdl-bool-mincov",
                name="BoolMinCovModel",
                expression="2.0 * x",
                domain_min=0.0,
                domain_max=2.0,
                min_validation_coverage=True,  # type: ignore[arg-type]
            ),
            CompilationTarget.MODELICA,
        ),
        (
            ModelSpec(
                model_id="mdl-bool-uband",
                name="BoolUncertaintyModel",
                expression="2.0 * x",
                domain_min=0.0,
                domain_max=2.0,
                uncertainty_band=False,  # type: ignore[arg-type]
            ),
            CompilationTarget.MODELICA,
        ),
        (
            ModelSpec(
                model_id="mdl-bool-sample",
                name="BoolSampleModel",
                expression="x",
                domain_min=0.0,
                domain_max=2.0,
                reference_samples=((True, 1.0),),  # type: ignore[arg-type]
            ),
            CompilationTarget.MODELICA,
        ),
    ]

    for bad_spec, target in bool_specs:
        with pytest.raises(CompilationVerificationError):
            compiler.compile(bad_spec, target)


def test_verified_compiler_source_digest_commits_approximations() -> None:
    """source_digest_sha256 deve mudar obrigatoriamente quando uses_approximation ou declared_approximations mudam."""
    compiler = VerifiedCompiler()

    exact_spec = ModelSpec(
        model_id="mdl-digest-approx",
        name="DigestApproxModel",
        expression="2.0 * x",
        domain_min=0.0,
        domain_max=2.0,
        uses_approximation=False,
        declared_approximations=(),
    )
    approx_a_spec = ModelSpec(
        model_id="mdl-digest-approx",
        name="DigestApproxModel",
        expression="2.0 * x",
        domain_min=0.0,
        domain_max=2.0,
        uses_approximation=True,
        declared_approximations=("linearizacao_pequenos_angulos",),
    )
    approx_b_spec = ModelSpec(
        model_id="mdl-digest-approx",
        name="DigestApproxModel",
        expression="2.0 * x",
        domain_min=0.0,
        domain_max=2.0,
        uses_approximation=True,
        declared_approximations=("linearizacao_pequenos_angulos", "sem_atrito"),
    )

    exact_compiled = compiler.compile(exact_spec, CompilationTarget.MODELICA)
    approx_a_compiled = compiler.compile(approx_a_spec, CompilationTarget.MODELICA)
    approx_b_compiled = compiler.compile(approx_b_spec, CompilationTarget.MODELICA)

    assert (
        exact_compiled.receipt.source_digest_sha256
        != approx_a_compiled.receipt.source_digest_sha256
    )
    assert (
        approx_a_compiled.receipt.source_digest_sha256
        != approx_b_compiled.receipt.source_digest_sha256
    )
    assert (
        exact_compiled.receipt.source_digest_sha256
        != approx_b_compiled.receipt.source_digest_sha256
    )


def test_verified_compiler_source_digest_includes_approximations_and_forbids_nan() -> None:
    """_canonical_source_digest distingue aproximações declaradas e rejeita NaN/Infinity."""
    from python.reality_compiler.compiler_engine import (
        DiffPhysicsDiscoveryConfig,
        MassSpringFrame,
        MassSpringTrajectorySpec,
    )
    from python.reality_compiler.diff_physics_backend import _compute_input_digest

    compiler = VerifiedCompiler()
    base_spec = ModelSpec(
        model_id="mdl-approx-digest",
        name="ApproxDigestModel",
        expression="2.0 * x + 1.0",
        domain_min=0.0,
        domain_max=2.0,
        uses_approximation=False,
        declared_approximations=(),
    )
    approx_spec = ModelSpec(
        model_id="mdl-approx-digest",
        name="ApproxDigestModel",
        expression="2.0 * x + 1.0",
        domain_min=0.0,
        domain_max=2.0,
        uses_approximation=True,
        declared_approximations=("sem_arrasto_aerodinamico",),
    )
    alt_approx_spec = ModelSpec(
        model_id="mdl-approx-digest",
        name="ApproxDigestModel",
        expression="2.0 * x + 1.0",
        domain_min=0.0,
        domain_max=2.0,
        uses_approximation=True,
        declared_approximations=("linearizacao_pequenos_angulos",),
    )

    compiled_base = compiler.compile(base_spec, CompilationTarget.MODELICA)
    compiled_approx = compiler.compile(approx_spec, CompilationTarget.MODELICA)
    compiled_alt = compiler.compile(alt_approx_spec, CompilationTarget.MODELICA)

    assert (
        compiled_base.receipt.source_digest_sha256 != compiled_approx.receipt.source_digest_sha256
    )
    assert compiled_approx.receipt.source_digest_sha256 != compiled_alt.receipt.source_digest_sha256

    # _canonical_source_digest deve rejeitar NaN/Infinity fail-closed (allow_nan=False)
    nan_spec = ModelSpec(
        model_id="mdl-nan-digest",
        name="NanDigestModel",
        expression="2.0 * x",
        domain_min=float("nan"),
        domain_max=2.0,
    )
    with pytest.raises(ValueError):
        VerifiedCompiler._canonical_source_digest(nan_spec)

    # diff_physics_backend._compute_input_digest também deve rejeitar NaN/Infinity (allow_nan=False)
    nan_traj = MassSpringTrajectorySpec(
        frames=tuple(
            MassSpringFrame(time_step=i, pixels=((0.0, 0.0), (0.0, 0.0))) for i in range(3)
        ),
        initial_positions=((0.0, 0.0), (1.0, 0.0)),
        initial_velocities=((0.0, 0.0), (0.0, 0.0)),
        masses=(1.0, 1.0),
        dt=0.05,
    )
    object.__setattr__(nan_traj, "dt", float("nan"))
    with pytest.raises(ValueError):
        _compute_input_digest(nan_traj, DiffPhysicsDiscoveryConfig())


def test_verified_compiler_rejects_newline_injection_and_bool_as_numeric() -> None:
    """Rejeita fail-closed newline em model_id/expression (injeção OpenQASM 3) e bool em campos numéricos/qubits."""
    compiler = VerifiedCompiler()
    all_targets = (
        CompilationTarget.MODELICA,
        CompilationTarget.FMI_3_0_2,
        CompilationTarget.SED_ML,
        CompilationTarget.OPENQASM_3,
        CompilationTarget.QIR,
    )

    newline_specs = (
        ModelSpec(
            model_id="mdl-ok\nreset q;",
            name="SafeModel",
            expression="2.0 * x",
            domain_min=0.0,
            domain_max=2.0,
            qubits=1,
        ),
        ModelSpec(
            model_id="mdl-ok\rreset q;",
            name="SafeModel",
            expression="2.0 * x",
            domain_min=0.0,
            domain_max=2.0,
            qubits=1,
        ),
        ModelSpec(
            model_id="mdl-expr-nl",
            name="SafeModel",
            expression="2.0 * x\n# reset q;",
            domain_min=0.0,
            domain_max=2.0,
            qubits=1,
        ),
        ModelSpec(
            model_id="mdl-expr-cr",
            name="SafeModel",
            expression="2.0 * x\r",
            domain_min=0.0,
            domain_max=2.0,
            qubits=1,
        ),
    )
    for bad_spec in newline_specs:
        for target in all_targets:
            with pytest.raises(CompilationVerificationError):
                compiler.compile(bad_spec, target)

    bool_specs = (
        ModelSpec(
            model_id="mdl-bool-qubits",
            name="SafeModel",
            expression="2.0 * x",
            domain_min=0.0,
            domain_max=2.0,
            qubits=True,  # type: ignore[arg-type]
        ),
        ModelSpec(
            model_id="mdl-bool-param",
            name="SafeModel",
            expression="k * x",
            parameters=(("k", True),),  # type: ignore[arg-type]
            domain_min=0.0,
            domain_max=2.0,
            qubits=1,
        ),
        ModelSpec(
            model_id="mdl-bool-domain-min",
            name="SafeModel",
            expression="2.0 * x",
            domain_min=False,  # type: ignore[arg-type]
            domain_max=2.0,
            qubits=1,
        ),
        ModelSpec(
            model_id="mdl-bool-domain-max",
            name="SafeModel",
            expression="2.0 * x",
            domain_min=0.0,
            domain_max=True,  # type: ignore[arg-type]
            qubits=1,
        ),
        ModelSpec(
            model_id="mdl-bool-max-err",
            name="SafeModel",
            expression="2.0 * x",
            domain_min=0.0,
            domain_max=2.0,
            max_verification_error=True,  # type: ignore[arg-type]
            qubits=1,
        ),
        ModelSpec(
            model_id="mdl-bool-coverage",
            name="SafeModel",
            expression="2.0 * x",
            domain_min=0.0,
            domain_max=2.0,
            min_validation_coverage=True,  # type: ignore[arg-type]
            qubits=1,
        ),
        ModelSpec(
            model_id="mdl-bool-band",
            name="SafeModel",
            expression="2.0 * x",
            domain_min=0.0,
            domain_max=2.0,
            uncertainty_band=False,  # type: ignore[arg-type]
            qubits=1,
        ),
        ModelSpec(
            model_id="mdl-bool-sample",
            name="SafeModel",
            expression="2.0 * x",
            domain_min=0.0,
            domain_max=2.0,
            reference_samples=((True, 2.0),),  # type: ignore[arg-type]
            qubits=1,
        ),
    )
    for bad_spec in bool_specs:
        for target in all_targets:
            with pytest.raises(CompilationVerificationError):
                compiler.compile(bad_spec, target)


def test_execution_engine_authorization_hmac_blocks_pipe_delimiter_collision() -> None:
    """Assinatura HMAC de ActionGateAuthorization é imune à colisão de delimitador '|' entre campos."""
    secret = "arkhe-hmac-collision-secret"
    engine = ExecutionEngine(signing_secret=secret)
    fixed_now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)
    expires_at = (fixed_now + timedelta(hours=1)).isoformat().replace("+00:00", "Z")

    sig_original = ExecutionEngine.compute_authorization_signature(
        token_id="t1",
        scope="a|b",
        expires_at_utc=expires_at,
        approved_by="operator-1",
        signing_secret=secret,
    )
    sig_shifted = ExecutionEngine.compute_authorization_signature(
        token_id="t1|a",
        scope="b",
        expires_at_utc=expires_at,
        approved_by="operator-1",
        signing_secret=secret,
    )
    assert sig_original != sig_shifted

    # Reutilizar assinatura de (token_id='t1', scope='a|b') para (token_id='t1|a', scope='b') deve falhar
    forged_auth = ActionGateAuthorization(
        token_id="t1|a",
        scope="b",
        expires_at_utc=expires_at,
        signature_sha256=sig_original,
        approved_by="operator-1",
    )
    with pytest.raises(UnauthorizedPhysicalExecutionError, match="assinatura"):
        engine.verify_authorization(forged_auth, required_scope="b", now_utc=fixed_now)


def test_execution_engine_verify_authorization_rejects_whitespace_padded_scope() -> None:
    """RC-M10/RC-I11: verify_authorization rejeita fail-closed scope ou required_scope com whitespace nas bordas."""
    secret = "arkhe-scope-whitespace-secret"
    engine = ExecutionEngine(signing_secret=secret)
    fixed_now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)
    expires_at = (fixed_now + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    padded_scope = "  lab:phys:1  "

    sig_padded = ExecutionEngine.compute_authorization_signature(
        token_id="tok-scope-ws-1",
        scope=padded_scope,
        expires_at_utc=expires_at,
        approved_by="operator-1",
        signing_secret=secret,
    )
    auth_padded = ActionGateAuthorization(
        token_id="tok-scope-ws-1",
        scope=padded_scope,
        expires_at_utc=expires_at,
        signature_sha256=sig_padded,
        approved_by="operator-1",
    )
    with pytest.raises(UnauthorizedPhysicalExecutionError):
        engine.verify_authorization(auth_padded, required_scope="lab:phys:1", now_utc=fixed_now)
    with pytest.raises(UnauthorizedPhysicalExecutionError):
        engine.verify_authorization(auth_padded, required_scope=padded_scope, now_utc=fixed_now)

    sig_clean = ExecutionEngine.compute_authorization_signature(
        token_id="tok-scope-ws-2",
        scope="lab:phys:1",
        expires_at_utc=expires_at,
        approved_by="operator-1",
        signing_secret=secret,
    )
    auth_clean = ActionGateAuthorization(
        token_id="tok-scope-ws-2",
        scope="lab:phys:1",
        expires_at_utc=expires_at,
        signature_sha256=sig_clean,
        approved_by="operator-1",
    )
    with pytest.raises(UnauthorizedPhysicalExecutionError):
        engine.verify_authorization(auth_clean, required_scope=padded_scope, now_utc=fixed_now)
