"""Suíte consumidora e de integração para os benchmarks variacionais VQE e QAOA.

Valida:
- Ausência absoluta de Qiskit no motor ideal ``variational_benchmarks.py`` (NumPy puro
  sobre ``NumpyStatevectorOracle``) e conformidade com ``VariationalBenchmarkProtocol``.
- VQE em Hamiltonianos Pauli de 2 qubits (Ising 1D ``Z_0 Z_1 + h(X_0 + X_1)`` e ``H_2``
  STO-3G reduzido) com ``|E_VQE - E_0| < 1e-3`` contra ``np.linalg.eigvalsh``, ``disclaimer``
  anti-hype e envelope validado com ``authority_eligible=False``.
- QAOA Max-Cut em grafo de 4 vértices (``p=1, 2``) com razão de aproximação ``> 0.85``
  contra busca exata clássica, além de comparação sob ``AerSimulatorAdapter`` com
  ``NoiseModel`` (``local_aer_noisy``) evidenciando degradação sob ruído.
- Determinismo exato com a mesma ``seed`` e rejeições fail-closed.
"""

from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
from typing import Any

import jsonschema
import numpy as np
import pytest
from arkhe_rf.quantum_envelope import AerSimulatorAdapter, validate_quantum_execution_envelope
from qiskit import QuantumCircuit
from qiskit_aer.noise import NoiseModel, depolarizing_error

from arkhe_quantum_validator import (
    DEFAULT_MAXCUT_4V_EDGES,
    DEFAULT_QAOA_MIN_APPROXIMATION_RATIO,
    DEFAULT_VQE_TOLERANCE,
    ORACLE_BACKEND_NAME,
    ORACLE_EXECUTION_REGIME,
    ORACLE_PROVIDER,
    CircuitSpec,
    NumpyVariationalBenchmarks,
    PauliTerm,
    QAOAResult,
    VariationalBenchmarkError,
    VariationalBenchmarkProtocol,
    VQEResult,
    build_h2_sto3g_2q_hamiltonian,
    build_ising_1d_2q_hamiltonian,
    evaluate_counts_expected_cut,
    exact_ground_energy,
    exact_max_cut,
    hamiltonian_matrix,
    run_qaoa_maxcut_benchmark,
    run_vqe_benchmark,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
SCHEMA_PATH = REPO_ROOT / "schemas" / "quantum-execution-envelope.schema.json"
VARIATIONAL_MODULE_PATH = (
    REPO_ROOT
    / "python"
    / "packages"
    / "arkhe-quantum-validator"
    / "src"
    / "arkhe_quantum_validator"
    / "variational_benchmarks.py"
)


def _load_schema_validator() -> jsonschema.Draft202012Validator:
    assert SCHEMA_PATH.is_file(), f"Schema ausente em {SCHEMA_PATH}"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def _to_qiskit_circuit(spec: CircuitSpec, *, measure: bool = True) -> QuantumCircuit:
    """Traduz ``CircuitSpec`` para ``QuantumCircuit`` do Qiskit apenas para verificação ruidosa."""
    qc = QuantumCircuit(spec.num_qubits, spec.num_qubits if measure else 0)
    for inst in spec.instructions:
        name = inst.name
        t = inst.targets
        p = inst.params
        if name == "H":
            qc.h(t[0])
        elif name == "Rx":
            qc.rx(p[0], t[0])
        elif name == "Ry":
            qc.ry(p[0], t[0])
        elif name == "Rz":
            qc.rz(p[0], t[0])
        elif name == "CX":
            qc.cx(t[0], t[1])
        else:  # pragma: no cover
            raise AssertionError(f"Porta inesperada no tradutor variacional de teste: {name}")
    if measure:
        qc.measure(range(spec.num_qubits), range(spec.num_qubits))
    return qc


def _assert_valid_ideal_envelope(envelope: dict) -> None:
    schema_validator = _load_schema_validator()
    schema_validator.validate(envelope)
    validate_quantum_execution_envelope(envelope)

    assert envelope["schema_version"] == "1.1.0"
    assert envelope["execution_regime"] == ORACLE_EXECUTION_REGIME
    assert envelope["provider"] == ORACLE_PROVIDER
    assert envelope["backend_name"] == ORACLE_BACKEND_NAME
    assert envelope["noise_model_applied"] is False
    assert envelope["calibration_timestamp"] is None
    assert envelope["authority_eligible"] is False
    assert envelope["payload"]["qiskit_dependency_in_engine"] is False


def test_variational_engine_has_zero_qiskit_imports_and_implements_protocol() -> None:
    """Garante zero import de Qiskit no motor ideal e conformidade com VariationalBenchmarkProtocol."""
    tree = ast.parse(VARIATIONAL_MODULE_PATH.read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported_roots.add(node.module.split(".")[0])

    assert "numpy" in imported_roots
    assert "qiskit" not in imported_roots
    assert "qiskit_aer" not in imported_roots
    assert "scipy" not in imported_roots

    runner = NumpyVariationalBenchmarks()
    assert isinstance(runner, VariationalBenchmarkProtocol)


def test_vqe_matches_exact_ground_energy_and_emits_valid_envelope() -> None:
    """Teste consumidor VQE: valida |E_VQE - E_0| < 1e-3 contra np.linalg.eigvalsh e envelope."""
    # 1. Ising 1D de 2 qubits: H = Z_0 Z_1 + 0.7(X_0 + X_1)
    ising_h = build_ising_1d_2q_hamiltonian(h=0.7)
    ising_ref_e0 = float(np.linalg.eigvalsh(hamiltonian_matrix(ising_h))[0])
    assert ising_ref_e0 == pytest.approx(exact_ground_energy(ising_h), abs=1e-12)

    ising_res = run_vqe_benchmark(
        hamiltonian=ising_h,
        hamiltonian_name="ising_1d_2q",
        ansatz_layers=2,
        shots=4096,
        seed=42,
        signed_at="2026-12-30T00:00:00Z",
    )
    assert isinstance(ising_res, VQEResult)
    assert ising_res.exact_ground_energy == pytest.approx(ising_ref_e0, abs=1e-12)
    assert ising_res.absolute_error == pytest.approx(
        abs(ising_res.energy - ising_ref_e0), abs=1e-12
    )
    assert ising_res.absolute_error < DEFAULT_VQE_TOLERANCE
    assert "authority_eligible=false" in ising_res.disclaimer
    assert "local_aer_ideal" in ising_res.disclaimer
    _assert_valid_ideal_envelope(dict(ising_res.quantum_execution_envelope))

    # 2. H_2 STO-3G reduzido de 2 qubits
    h2_h = build_h2_sto3g_2q_hamiltonian()
    h2_ref_e0 = float(np.linalg.eigvalsh(hamiltonian_matrix(h2_h))[0])

    h2_res = run_vqe_benchmark(
        hamiltonian=h2_h,
        hamiltonian_name="h2_sto3g_2q",
        ansatz_layers=2,
        shots=4096,
        seed=7,
        signed_at="2026-12-30T00:00:00Z",
    )
    assert isinstance(h2_res, VQEResult)
    assert h2_res.exact_ground_energy == pytest.approx(h2_ref_e0, abs=1e-12)
    assert h2_res.absolute_error < DEFAULT_VQE_TOLERANCE
    assert h2_res.quantum_execution_envelope["authority_eligible"] is False
    _assert_valid_ideal_envelope(dict(h2_res.quantum_execution_envelope))


def test_qaoa_maxcut_approximation_ratio_and_noisy_degradation() -> None:
    """Teste consumidor QAOA: razão > 0.85 (p=1,2) e degradação sob AerSimulatorAdapter ruidoso."""
    exact_cut, exact_solutions = exact_max_cut(num_vertices=4, edges=DEFAULT_MAXCUT_4V_EDGES)
    assert exact_cut == 4
    assert len(exact_solutions) > 0

    results_by_p: dict[int, QAOAResult] = {}
    for p_layers in (1, 2):
        res = run_qaoa_maxcut_benchmark(
            edges=DEFAULT_MAXCUT_4V_EDGES,
            num_vertices=4,
            p_layers=p_layers,
            shots=4096,
            seed=42,
            signed_at="2026-12-30T00:00:00Z",
        )
        assert isinstance(res, QAOAResult)
        assert res.exact_max_cut == pytest.approx(float(exact_cut), abs=1e-12)
        assert res.approximation_ratio > DEFAULT_QAOA_MIN_APPROXIMATION_RATIO
        assert res.best_cut == exact_cut
        assert "authority_eligible=false" in res.disclaimer
        _assert_valid_ideal_envelope(dict(res.quantum_execution_envelope))
        results_by_p[p_layers] = res

    # p=2 deve atingir razão de aproximação >= p=1 no simulador ideal.
    assert results_by_p[2].approximation_ratio >= results_by_p[1].approximation_ratio - 1e-6

    # Comparação sob AerSimulatorAdapter com NoiseModel (local_aer_noisy) evidenciando degradação.
    ideal_p2 = results_by_p[2]
    qc_p2 = _to_qiskit_circuit(ideal_p2.circuit, measure=True)

    noise_model = NoiseModel()
    noise_model.add_all_qubit_quantum_error(depolarizing_error(0.02, 1), ["h", "rx", "rz"])
    noise_model.add_all_qubit_quantum_error(depolarizing_error(0.08, 2), ["cx"])

    noisy_adapter = AerSimulatorAdapter(
        noise_model=noise_model,
        calibration_timestamp="2026-12-30T00:00:00Z",
    )
    noisy_counts, noisy_envelope = noisy_adapter.run(
        qc_p2,
        shots=4096,
        seed=42,
        payload={"benchmark": "qaoa_maxcut_noisy_comparison", "p_layers": 2},
        signed_at="2026-12-30T00:00:00Z",
    )

    schema_validator = _load_schema_validator()
    schema_validator.validate(noisy_envelope)
    validate_quantum_execution_envelope(noisy_envelope)
    assert noisy_envelope["execution_regime"] == "local_aer_noisy"
    assert noisy_envelope["noise_model_applied"] is True
    assert noisy_envelope["authority_eligible"] is False

    noisy_expected_cut = evaluate_counts_expected_cut(
        noisy_counts,
        num_vertices=4,
        edges=DEFAULT_MAXCUT_4V_EDGES,
    )
    noisy_ratio = noisy_expected_cut / float(exact_cut)
    assert noisy_expected_cut < ideal_p2.expected_cut - 0.1
    assert noisy_ratio < ideal_p2.approximation_ratio - 0.025


def _strip_volatile_timing_from_envelope(env: dict[str, Any]) -> dict[str, Any]:
    """Remove apenas timing_breakdown real e assinatura dependente dele para comparar determinismo."""
    cleaned = copy.deepcopy(env)
    payload = cleaned.get("payload")
    if isinstance(payload, dict):
        payload.pop("timing_breakdown", None)
    cleaned.pop("provenance_signature", None)
    return cleaned


def test_variational_benchmarks_determinism_and_fail_closed_rejections() -> None:
    """Garante determinismo exato com a mesma seed e rejeições fail-closed de entradas inválidas."""
    vqe_a = run_vqe_benchmark(seed=123, shots=1024, signed_at="2026-12-30T00:00:00Z")
    vqe_b = run_vqe_benchmark(seed=123, shots=1024, signed_at="2026-12-30T00:00:00Z")
    assert vqe_a.energy == vqe_b.energy
    assert vqe_a.optimal_parameters == vqe_b.optimal_parameters
    assert "timing_breakdown" in vqe_a.quantum_execution_envelope["payload"]
    assert "timing_breakdown" in vqe_b.quantum_execution_envelope["payload"]
    assert (
        vqe_a.quantum_execution_envelope["payload"]["codesign_budget"]
        == vqe_b.quantum_execution_envelope["payload"]["codesign_budget"]
    )
    assert _strip_volatile_timing_from_envelope(
        vqe_a.quantum_execution_envelope
    ) == _strip_volatile_timing_from_envelope(vqe_b.quantum_execution_envelope)

    qaoa_a = run_qaoa_maxcut_benchmark(
        p_layers=1,
        seed=123,
        shots=1024,
        signed_at="2026-12-30T00:00:00Z",
    )
    qaoa_b = run_qaoa_maxcut_benchmark(
        p_layers=1,
        seed=123,
        shots=1024,
        signed_at="2026-12-30T00:00:00Z",
    )
    assert qaoa_a.expected_cut == qaoa_b.expected_cut
    assert qaoa_a.optimal_gammas == qaoa_b.optimal_gammas
    assert qaoa_a.optimal_betas == qaoa_b.optimal_betas
    assert "timing_breakdown" in qaoa_a.quantum_execution_envelope["payload"]
    assert "timing_breakdown" in qaoa_b.quantum_execution_envelope["payload"]
    assert (
        qaoa_a.quantum_execution_envelope["payload"]["codesign_budget"]
        == qaoa_b.quantum_execution_envelope["payload"]["codesign_budget"]
    )
    assert _strip_volatile_timing_from_envelope(
        qaoa_a.quantum_execution_envelope
    ) == _strip_volatile_timing_from_envelope(qaoa_b.quantum_execution_envelope)

    # Rejeições fail-closed
    with pytest.raises(VariationalBenchmarkError, match="pauli_string"):
        PauliTerm(1.0, "ZQ")
    with pytest.raises(VariationalBenchmarkError, match="coefficient"):
        PauliTerm(float("nan"), "ZZ")
    with pytest.raises(VariationalBenchmarkError, match="hamiltonian"):
        run_vqe_benchmark(hamiltonian=[])
    with pytest.raises(VariationalBenchmarkError, match="seed"):
        run_vqe_benchmark(seed=-1)
    with pytest.raises(VariationalBenchmarkError, match="p_layers"):
        run_qaoa_maxcut_benchmark(p_layers=0)
    with pytest.raises(VariationalBenchmarkError, match="aresta"):
        run_qaoa_maxcut_benchmark(edges=[])
    with pytest.raises(VariationalBenchmarkError, match="aresta"):
        run_qaoa_maxcut_benchmark(edges=[(0, 0)], num_vertices=4)
    with pytest.raises(VariationalBenchmarkError, match="authority_eligible"):
        VQEResult(
            benchmark_name="vqe",
            hamiltonian_name="ising_1d_2q",
            num_qubits=2,
            ansatz_layers=1,
            energy=-1.0,
            exact_ground_energy=-1.0,
            absolute_error=0.0,
            optimal_parameters=(0.0, 0.0, 0.0, 0.0),
            iterations=1,
            seed=42,
            shots=128,
            circuit=vqe_a.circuit,
            outcome=vqe_a.outcome,
            provenance=vqe_a.provenance,
            quantum_execution_envelope={"authority_eligible": True},
        )


def test_single_canonical_vqe_qaoa_and_envelope_validator() -> None:
    """Teste consumidor fail-closed: garante API única de VQE/QAOA e validador canônico sem duplicação."""
    from arkhe_rf.quantum_envelope import (
        compute_provenance_payload_sha256 as canonical_sha256,
    )
    from arkhe_rf.quantum_envelope import (
        validate_quantum_execution_envelope as canonical_validator,
    )

    import arkhe_quantum_validator as aqv
    from arkhe_quantum_validator import statevector_oracle

    forbidden_duplicates = (
        "DEFAULT_QAOA_C4_EDGES",
        "DEFAULT_VQE_H2_HAMILTONIAN",
        "build_qaoa_circuit",
        "build_vqe_ansatz_circuit",
        "compute_oracle_provenance_payload_sha256",
        "validate_oracle_envelope",
    )
    for symbol in forbidden_duplicates:
        assert not hasattr(aqv, symbol), (
            f"Alias duplicado reapareceu em arkhe_quantum_validator: {symbol}"
        )
        assert symbol not in aqv.__all__, f"Alias duplicado em __all__: {symbol}"
        assert not hasattr(statevector_oracle, symbol), (
            f"Implementação duplicada ainda presente em statevector_oracle: {symbol}"
        )

    assert not hasattr(statevector_oracle.NumpyStatevectorOracle, "run_vqe_benchmark")
    assert not hasattr(statevector_oracle.NumpyStatevectorOracle, "run_qaoa_benchmark")
    assert not hasattr(statevector_oracle.QuantumCatalogProtocol, "run_vqe_benchmark")
    assert not hasattr(statevector_oracle.QuantumCatalogProtocol, "run_qaoa_benchmark")

    assert aqv.validate_quantum_execution_envelope is canonical_validator
    assert aqv.compute_provenance_payload_sha256 is canonical_sha256
    assert aqv.run_vqe_benchmark is run_vqe_benchmark
    assert aqv.run_qaoa_maxcut_benchmark is run_qaoa_maxcut_benchmark
