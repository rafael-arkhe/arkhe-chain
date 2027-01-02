"""Suíte consumidora e de integração para o oráculo independente statevector em NumPy.

Valida:
- Ausência absoluta de Qiskit no motor ``statevector_oracle.py`` (álgebra linear pura em NumPy).
- Paridade numérica estrita (``atol=1e-12``) contra Qiskit ``Statevector`` e paridade
  estatística contra ``AerSimulator`` nos 4 benchmarks do catálogo do oráculo (Bloch sphere,
  QRNG, Quantum Teleportation e QFT de 3 a 5 qubits). VQE e QAOA são validados exclusivamente
  em ``test_variational_benchmarks.py``.
- Determinismo exato com a mesma ``seed`` e divergência controlada com seeds distintas.
- Conformidade estrita dos envelopes emitidos contra ``schemas/quantum-execution-envelope.schema.json``
  via ``jsonschema`` e testes negativos fail-closed.
"""

from __future__ import annotations

import ast
import copy
import json
import math
from pathlib import Path

import jsonschema
import numpy as np
import pytest
from arkhe_rf.quantum_envelope import (
    QuantumEnvelopeError,
    validate_quantum_execution_envelope,
)
from qiskit import QuantumCircuit
from qiskit.circuit.library import QFTGate
from qiskit.quantum_info import Statevector
from qiskit_aer import AerSimulator

from arkhe_quantum_validator import (
    ORACLE_BACKEND_NAME,
    ORACLE_EXECUTION_REGIME,
    ORACLE_PROVIDER,
    BlochVector,
    CircuitSpec,
    GateInstruction,
    NumpyStatevectorOracle,
    QuantumCatalogProtocol,
    StatevectorOracleError,
    StatevectorOracleProtocol,
    build_bloch_circuit,
    build_oracle_envelope,
    build_qft_circuit,
    build_qrng_circuit,
    build_teleportation_circuit,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
SCHEMA_PATH = REPO_ROOT / "schemas" / "quantum-execution-envelope.schema.json"
ORACLE_MODULE_PATH = (
    REPO_ROOT
    / "python"
    / "packages"
    / "arkhe-quantum-validator"
    / "src"
    / "arkhe_quantum_validator"
    / "statevector_oracle.py"
)


def _load_schema_validator() -> jsonschema.Draft202012Validator:
    assert SCHEMA_PATH.is_file(), f"Schema ausente em {SCHEMA_PATH}"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def _to_qiskit_circuit(spec: CircuitSpec, *, measure: bool = False) -> QuantumCircuit:
    """Traduz ``CircuitSpec`` para ``QuantumCircuit`` do Qiskit apenas para verificação cruzada."""
    qc = QuantumCircuit(spec.num_qubits, spec.num_qubits if measure else 0)
    for inst in spec.instructions:
        name = inst.name
        t = inst.targets
        p = inst.params
        if name == "I":
            qc.id(t[0])
        elif name == "X":
            qc.x(t[0])
        elif name == "Y":
            qc.y(t[0])
        elif name == "Z":
            qc.z(t[0])
        elif name == "H":
            qc.h(t[0])
        elif name == "S":
            qc.s(t[0])
        elif name == "T":
            qc.t(t[0])
        elif name == "P":
            qc.p(p[0], t[0])
        elif name == "Rx":
            qc.rx(p[0], t[0])
        elif name == "Ry":
            qc.ry(p[0], t[0])
        elif name == "Rz":
            qc.rz(p[0], t[0])
        elif name == "CX":
            qc.cx(t[0], t[1])
        elif name == "CZ":
            qc.cz(t[0], t[1])
        elif name == "CP":
            qc.cp(p[0], t[0], t[1])
        elif name == "SWAP":
            qc.swap(t[0], t[1])
        elif name == "CCX":
            qc.ccx(t[0], t[1], t[2])
        else:  # pragma: no cover
            raise AssertionError(f"Porta inesperada no tradutor de teste: {name}")
    if measure:
        qc.measure(range(spec.num_qubits), range(spec.num_qubits))
    return qc


def _assert_valid_oracle_envelope(envelope: dict) -> None:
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
    assert f"numpy=={np.__version__}" in envelope["sdk_version"]
    assert envelope["payload"]["qiskit_dependency_in_engine"] is False


def test_oracle_engine_has_zero_qiskit_imports_and_implements_protocols() -> None:
    """Garante independência total do motor NumPy (zero import de Qiskit) e conformidade de protocolos."""
    tree = ast.parse(ORACLE_MODULE_PATH.read_text(encoding="utf-8"))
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

    oracle = NumpyStatevectorOracle()
    assert isinstance(oracle, StatevectorOracleProtocol)
    assert isinstance(oracle, QuantumCatalogProtocol)


def test_all_supported_gates_and_composition_match_qiskit_statevector() -> None:
    """Valida paridade exata (atol=1e-12) de todas as portas suportadas e composição contra Qiskit."""
    oracle = NumpyStatevectorOracle()

    part_a = (
        CircuitSpec(num_qubits=3, name="gates_part_a")
        .with_gate("I", 0)
        .with_gate("H", 0)
        .with_gate("X", 1)
        .with_gate("Y", 2)
        .with_gate("Z", 0)
        .with_gate("S", 1)
        .with_gate("T", 2)
        .with_gate("P", 0, 0.37)
        .with_gate("Rx", 0, 0.61)
        .with_gate("Ry", 1, 1.13)
        .with_gate("Rz", 2, -0.89)
    )
    part_b = (
        CircuitSpec(num_qubits=3, name="gates_part_b")
        .with_gate("CX", (0, 1))
        .with_gate("CZ", (1, 2))
        .with_gate("CP", (0, 2), 0.73)
        .with_gate("SWAP", (0, 2))
        .with_gate("CCX", (0, 1, 2))
    )
    composed = part_a.compose(part_b, name="full_gate_basis")

    numpy_sv = oracle.simulate_statevector(composed)
    qiskit_sv = np.asarray(Statevector.from_instruction(_to_qiskit_circuit(composed)).data)

    np.testing.assert_allclose(numpy_sv, qiskit_sv, atol=1e-12, rtol=0.0)
    assert "OPENQASM 3.0;" in composed.to_openqasm3()
    assert "ccx q[0], q[1], q[2];" in composed.to_openqasm3()


@pytest.mark.parametrize(
    ("theta", "phi", "expected_xyz"),
    [
        (0.0, 0.0, (0.0, 0.0, 1.0)),  # |0>
        (math.pi, 0.0, (0.0, 0.0, -1.0)),  # |1>
        (math.pi / 2.0, 0.0, (1.0, 0.0, 0.0)),  # |+>
        (math.pi / 2.0, math.pi, (-1.0, 0.0, 0.0)),  # |->
        (math.pi / 2.0, math.pi / 2.0, (0.0, 1.0, 0.0)),  # |+i>
        (math.pi / 2.0, -math.pi / 2.0, (0.0, -1.0, 0.0)),  # |-i>
        (
            1.23,
            2.34,
            (
                math.sin(1.23) * math.cos(2.34),
                math.sin(1.23) * math.sin(2.34),
                math.cos(1.23),
            ),
        ),
    ],
)
def test_bloch_sphere_benchmark_parity_and_envelope(
    theta: float,
    phi: float,
    expected_xyz: tuple[float, float, float],
) -> None:
    """Catálogo 1 — Bloch sphere visualiser: coordenadas exatas, paridade Qiskit e envelope válido."""
    oracle = NumpyStatevectorOracle()
    result = oracle.run_bloch_sphere_benchmark(
        theta=theta,
        phi=phi,
        shots=2048,
        seed=42,
        signed_at="2026-12-30T00:00:00Z",
    )

    bloch = result.metrics["bloch_vector"]
    assert bloch["x"] == pytest.approx(expected_xyz[0], abs=1e-12)
    assert bloch["y"] == pytest.approx(expected_xyz[1], abs=1e-12)
    assert bloch["z"] == pytest.approx(expected_xyz[2], abs=1e-12)
    assert bloch["norm"] == pytest.approx(1.0, abs=1e-12)

    numpy_sv = np.asarray(result.outcome.statevector, dtype=np.complex128)
    qiskit_sv = np.asarray(Statevector.from_instruction(_to_qiskit_circuit(result.circuit)).data)
    np.testing.assert_allclose(numpy_sv, qiskit_sv, atol=1e-12, rtol=0.0)

    _assert_valid_oracle_envelope(result.provenance.to_dict())

    # Par de Bell maximamente emaranhado deve ter vetor de Bloch reduzido (0, 0, 0).
    bell = CircuitSpec(num_qubits=2, name="bell_pair").with_gate("H", 0).with_gate("CX", (0, 1))
    bell_bloch = oracle.bloch_vector(bell, qubit=0)
    assert isinstance(bell_bloch, BlochVector)
    assert bell_bloch.norm == pytest.approx(0.0, abs=1e-12)


def test_qrng_benchmark_parity_with_qiskit_and_aer() -> None:
    """Catálogo 2 — QRNG (H|0> e 3 qubits): paridade exata com Statevector e estatística com Aer."""
    oracle = NumpyStatevectorOracle()

    # Caso canônico H|0> (1 qubit)
    res_1q = oracle.run_qrng_benchmark(
        num_qubits=1,
        shots=4096,
        seed=42,
        signed_at="2026-12-30T00:00:00Z",
    )
    numpy_sv = np.asarray(res_1q.outcome.statevector, dtype=np.complex128)
    qiskit_sv = np.asarray(Statevector.from_instruction(_to_qiskit_circuit(res_1q.circuit)).data)
    np.testing.assert_allclose(numpy_sv, qiskit_sv, atol=1e-12, rtol=0.0)
    assert res_1q.metrics["shannon_entropy_bits"] > 0.99
    assert res_1q.metrics["max_abs_uniformity_bias"] < 0.03
    _assert_valid_oracle_envelope(res_1q.provenance.to_dict())

    # Paridade estatística contra AerSimulator com seed pinada (3 qubits)
    res_3q = oracle.run_qrng_benchmark(
        num_qubits=3,
        shots=8192,
        seed=42,
        signed_at="2026-12-30T00:00:00Z",
    )
    aer_counts = (
        AerSimulator(seed_simulator=42)
        .run(_to_qiskit_circuit(res_3q.circuit, measure=True), shots=8192, seed_simulator=42)
        .result()
        .get_counts()
    )
    for idx in range(8):
        bitstring = format(idx, "03b")
        p_oracle = res_3q.outcome.counts.get(bitstring, 0) / 8192
        p_aer = aer_counts.get(bitstring, 0) / 8192
        assert abs(p_oracle - 0.125) < 0.02
        assert abs(p_oracle - p_aer) < 0.03
    _assert_valid_oracle_envelope(res_3q.provenance.to_dict())


@pytest.mark.parametrize(
    ("theta", "phi"),
    [
        (1.1, 0.7),
        (0.4, 2.5),
        (math.pi / 2.0, math.pi / 2.0),
        (math.pi, 0.0),
    ],
)
def test_quantum_teleportation_preserves_arbitrary_state_and_matches_qiskit(
    theta: float,
    phi: float,
) -> None:
    """Catálogo 3 — Teletransporte Quântico preserva fidelidade ~1.0 e coincide com Qiskit."""
    oracle = NumpyStatevectorOracle()
    result = oracle.run_teleportation_benchmark(
        theta=theta,
        phi=phi,
        shots=4096,
        seed=42,
        signed_at="2026-12-30T00:00:00Z",
    )

    assert result.metrics["bob_fidelity"] == pytest.approx(1.0, abs=1e-12)
    assert result.metrics["bob_purity"] == pytest.approx(1.0, abs=1e-12)
    assert result.metrics["bloch_l2_error"] == pytest.approx(0.0, abs=1e-12)

    numpy_sv = np.asarray(result.outcome.statevector, dtype=np.complex128)
    qiskit_sv = np.asarray(Statevector.from_instruction(_to_qiskit_circuit(result.circuit)).data)
    np.testing.assert_allclose(numpy_sv, qiskit_sv, atol=1e-12, rtol=0.0)

    # Marginal de Bob (bit mais significativo da bitstring |q2 q1 q0>) na amostragem Aer vs NumPy.
    aer_counts = (
        AerSimulator(seed_simulator=42)
        .run(_to_qiskit_circuit(result.circuit, measure=True), shots=4096, seed_simulator=42)
        .result()
        .get_counts()
    )
    p_bob1_oracle = sum(c for bs, c in result.outcome.counts.items() if bs[0] == "1") / 4096
    p_bob1_aer = sum(c for bs, c in aer_counts.items() if bs[0] == "1") / 4096
    expected_p1 = math.sin(theta / 2.0) ** 2
    assert abs(p_bob1_oracle - expected_p1) < 0.03
    assert abs(p_bob1_oracle - p_bob1_aer) < 0.04

    _assert_valid_oracle_envelope(result.provenance.to_dict())


@pytest.mark.parametrize(
    ("num_qubits", "basis_state"),
    [
        (3, "101"),
        (4, "1011"),
        (5, "10110"),
    ],
)
def test_qft_benchmark_3_to_5_qubits_matches_qiskit_qftgate(
    num_qubits: int,
    basis_state: str,
) -> None:
    """Catálogo 4 — QFT de 3 a 5 qubits coincide com Qiskit QFTGate (atol=1e-12) e emite envelope válido."""
    oracle = NumpyStatevectorOracle()
    result = oracle.run_qft_benchmark(
        num_qubits=num_qubits,
        basis_state=basis_state,
        shots=4096,
        seed=42,
        signed_at="2026-12-30T00:00:00Z",
    )

    # Constrói circuito de referência no Qiskit usando QFTGate oficial.
    qc_ref = QuantumCircuit(num_qubits)
    for qubit_idx, bit in enumerate(basis_state[::-1]):
        if bit == "1":
            qc_ref.x(qubit_idx)
    qc_ref.append(QFTGate(num_qubits), range(num_qubits))

    numpy_sv = np.asarray(result.outcome.statevector, dtype=np.complex128)
    qiskit_sv = np.asarray(Statevector.from_instruction(qc_ref).data)
    np.testing.assert_allclose(numpy_sv, qiskit_sv, atol=1e-12, rtol=0.0)

    # Todas as amplitudes de QFT|x> têm magnitude uniforme 1/sqrt(2^n).
    assert result.metrics["max_uniform_amplitude_prob_deviation"] == pytest.approx(0.0, abs=1e-12)
    _assert_valid_oracle_envelope(result.provenance.to_dict())


def test_determinism_with_same_seed_and_divergence_with_distinct_seeds() -> None:
    """Mesma seed gera saída e digests idênticos; seeds distintas geram divergência controlada."""
    oracle = NumpyStatevectorOracle()
    circuit = build_qrng_circuit(num_qubits=3)

    out_a, env_a = oracle.execute_with_envelope(
        circuit,
        shots=4096,
        seed=1337,
        signed_at="2026-12-30T00:00:00Z",
    )
    out_b, env_b = oracle.execute_with_envelope(
        circuit,
        shots=4096,
        seed=1337,
        signed_at="2026-12-30T00:00:00Z",
    )
    out_c, env_c = oracle.execute_with_envelope(
        circuit,
        shots=4096,
        seed=9001,
        signed_at="2026-12-30T00:00:00Z",
    )

    assert out_a == out_b
    dict_a = copy.deepcopy(env_a.to_dict())
    dict_b = copy.deepcopy(env_b.to_dict())
    assert "timing_breakdown" in dict_a["payload"]
    assert "timing_breakdown" in dict_b["payload"]
    assert dict_a["payload"]["codesign_budget"] == dict_b["payload"]["codesign_budget"]
    dict_a["payload"].pop("timing_breakdown")
    dict_b["payload"].pop("timing_breakdown")
    dict_a.pop("provenance_signature")
    dict_b.pop("provenance_signature")
    assert dict_a == dict_b
    assert len(env_a.payload_sha256) == 64
    assert len(env_b.payload_sha256) == 64

    assert out_a.statevector == out_c.statevector
    assert out_a.counts != out_c.counts
    assert env_a.circuit_hash == env_c.circuit_hash
    assert env_a.payload_sha256 != env_c.payload_sha256


def test_fail_closed_rejections_for_authority_seed_regime_and_invalid_circuits() -> None:
    """Testes negativos fail-closed: rejeita promoção de autoridade, omissão de seed/regime e circuitos inválidos."""
    oracle = NumpyStatevectorOracle()
    circuit = build_bloch_circuit(theta=0.5, phi=0.25)

    # 1. Tentativa de promover authority_eligible != False deve falhar fechado.
    with pytest.raises(StatevectorOracleError, match="authority_eligible"):
        oracle.execute_with_envelope(circuit, shots=256, seed=42, authority_eligible=True)
    with pytest.raises(StatevectorOracleError, match="authority_eligible"):
        build_oracle_envelope(circuit=circuit, seed=42, shots=256, authority_eligible=True)

    # 2. Omissão ou invalidade de seed deve falhar fechado.
    with pytest.raises(StatevectorOracleError, match="seed"):
        build_oracle_envelope(circuit=circuit, seed=None, shots=256)
    with pytest.raises(StatevectorOracleError, match="seed"):
        oracle.sample(circuit, shots=256, seed=-1)
    with pytest.raises(StatevectorOracleError, match="seed"):
        oracle.sample(circuit, shots=256, seed=True)  # type: ignore[arg-type]

    # 3. Regime inválido ou tentativa de forjar QPU/ruído no oráculo ideal deve falhar fechado.
    for bad_regime in ("", "unverified", "local_aer_noisy", "ibm_quantum_qpu", "azure_quantum_qpu"):
        with pytest.raises(StatevectorOracleError, match="execution_regime|local_aer_ideal"):
            oracle.execute_with_envelope(
                circuit,
                shots=256,
                seed=42,
                execution_regime=bad_regime,
            )

    # 4. Shots inválidos devem falhar fechado.
    with pytest.raises(StatevectorOracleError, match="shots"):
        oracle.sample(circuit, shots=0, seed=42)

    # 5. Circuitos/portas inválidos devem falhar fechado.
    with pytest.raises(StatevectorOracleError):
        CircuitSpec(num_qubits=0)
    with pytest.raises(StatevectorOracleError):
        GateInstruction("UNKNOWN_GATE", (0,))
    with pytest.raises(StatevectorOracleError):
        CircuitSpec(num_qubits=2).with_gate("CX", (0, 0))
    with pytest.raises(StatevectorOracleError):
        CircuitSpec(num_qubits=2).with_gate("H", 2)
    with pytest.raises(StatevectorOracleError):
        CircuitSpec(num_qubits=1).with_gate("Rx", 0, float("nan"))
    with pytest.raises(StatevectorOracleError):
        build_qft_circuit(num_qubits=3, basis_state="102")
    with pytest.raises(StatevectorOracleError):
        build_teleportation_circuit(theta=float("inf"), phi=0.0)

    # 6. Envelope adulterado (authority_eligible=True, payload_sha256 ou circuit_hash placeholder) falha fechado.
    valid_env = build_oracle_envelope(
        circuit=circuit,
        seed=42,
        shots=256,
        signed_at="2026-12-30T00:00:00Z",
    ).to_dict()

    tampered_authority = copy.deepcopy(valid_env)
    tampered_authority["authority_eligible"] = True
    with pytest.raises(QuantumEnvelopeError, match="authority_eligible"):
        validate_quantum_execution_envelope(tampered_authority)

    tampered_hash = copy.deepcopy(valid_env)
    tampered_hash["circuit_hash"] = "0" * 64
    with pytest.raises(QuantumEnvelopeError, match="circuit_hash"):
        validate_quantum_execution_envelope(tampered_hash)

    tampered_sig = copy.deepcopy(valid_env)
    tampered_sig["shots"] = 512
    with pytest.raises(QuantumEnvelopeError, match="payload_sha256"):
        validate_quantum_execution_envelope(tampered_sig)
