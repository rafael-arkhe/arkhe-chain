"""Benchmarks variacionais determinísticos (VQE e QAOA) sobre ``NumpyStatevectorOracle``.

Este módulo implementa os contratos públicos e o motor variacional determinístico em
NumPy puro (zero dependência de Qiskit ou SciPy no motor ideal) para o catálogo avançado
do loop ``iY9itmBSEs0``:

- **VQE (Variational Quantum Eigensolver):** Hamiltoniano Pauli de 2 qubits (Ising 1D
  ``Z_0 Z_1 + h(X_0 + X_1)`` ou ``H_2`` STO-3G reduzido), ansatz hardware-efficient
  (``Ry`` + ``CX``) e otimização determinística com ``seed``, validando
  ``|E_VQE - E_0| < 1e-3`` contra diagonalização clássica exata (``np.linalg.eigvalsh``).
- **QAOA (Quantum Approximate Optimization Algorithm):** Max-Cut em grafo de 4 vértices
  (``p = 1, 2``), validando razão de aproximação ``> 0.85`` contra busca exata clássica.

Disciplina epistêmica obrigatória:
- ``simulador ideal != simulador com ruído != QPU real != autoridade de execução``.
- Todo resultado expõe referência clássica exata, ``disclaimer`` anti-hype explícito e
  ``quantum_execution_envelope`` validado contra ``schemas/quantum-execution-envelope.schema.json``
  com ``authority_eligible = False``.
"""

from __future__ import annotations

import math
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

import numpy as np
from arkhe_rf.quantum_envelope import build_codesign_budget, build_timing_breakdown

from arkhe_quantum_validator.statevector_oracle import (
    MAX_ORACLE_QUBITS,
    CircuitSpec,
    GateInstruction,
    MeasurementOutcome,
    NumpyStatevectorOracle,
    ProvenanceEnvelope,
    StatevectorOracleError,
)

VARIATIONAL_BENCHMARK_DISCLAIMER = (
    "AVISO EPISTEMICO ANTI-HYPE: benchmark variacional executado em simulador statevector "
    "ideal em NumPy puro (local_aer_ideal) sobre problema de pequeno porte com referencia "
    "classica exata; nao demonstra vantagem quantica, nao substitui avaliacao sob ruido "
    "(local_aer_noisy) nem hardware QPU real, e nao e elegivel como prova de autoridade "
    "(authority_eligible=false)."
)

DEFAULT_VQE_TOLERANCE = 1e-3
DEFAULT_QAOA_MIN_APPROXIMATION_RATIO = 0.85
VALID_PAULI_CHARS = frozenset({"I", "X", "Y", "Z"})

# Grafo completo K_4 (4 vértices, 6 arestas, Max-Cut exato = 4).
# Permite avaliar p=1 (razão teórica ~0.923 > 0.85) e p=2 (razão ~0.99+),
# além de evidenciar degradação clara em direção ao corte aleatório (0.75) sob ruído.
DEFAULT_MAXCUT_4V_EDGES: tuple[tuple[int, int], ...] = (
    (0, 1),
    (0, 2),
    (0, 3),
    (1, 2),
    (1, 3),
    (2, 3),
)

_PAULI_MATRICES: dict[str, np.ndarray] = {
    "I": np.array([[1.0, 0.0], [0.0, 1.0]], dtype=np.complex128),
    "X": np.array([[0.0, 1.0], [1.0, 0.0]], dtype=np.complex128),
    "Y": np.array([[0.0, -1.0j], [1.0j, 0.0]], dtype=np.complex128),
    "Z": np.array([[1.0, 0.0], [0.0, -1.0]], dtype=np.complex128),
}


class VariationalBenchmarkError(StatevectorOracleError):
    """Erro fail-closed do contrato ou execução dos benchmarks variacionais VQE/QAOA."""


def _validate_seed(seed: Any) -> int:
    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise VariationalBenchmarkError(
            f"FAIL_CLOSED: seed determinística obrigatória (inteiro >= 0), obtido {seed!r}"
        )
    return seed


def _validate_positive_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise VariationalBenchmarkError(
            f"FAIL_CLOSED: {field_name} deve ser inteiro >= 1, obtido {value!r}"
        )
    return value


def _validate_finite_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise VariationalBenchmarkError(
            f"FAIL_CLOSED: {field_name} deve ser numérico real, obtido {value!r}"
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise VariationalBenchmarkError(
            f"FAIL_CLOSED: {field_name} deve ser finito, obtido {value!r}"
        )
    return fval


@dataclass(frozen=True, slots=True)
class PauliTerm:
    """Termo individual ``coefficient * P_{n-1} ... P_0`` de um Hamiltoniano Pauli.

    A convenção de ordenação segue LSB-first consistente com ``NumpyStatevectorOracle``:
    o caractere mais à direita da string Pauli atua no qubit ``q[0]`` e o mais à esquerda
    atua no qubit ``q[n-1]``.
    """

    coefficient: float
    pauli_string: str

    def __post_init__(self) -> None:
        _validate_finite_float(self.coefficient, "coefficient")
        if not isinstance(self.pauli_string, str) or not self.pauli_string:
            raise VariationalBenchmarkError(
                f"FAIL_CLOSED: pauli_string não pode ser vazia, obtido {self.pauli_string!r}"
            )
        if any(ch not in VALID_PAULI_CHARS for ch in self.pauli_string):
            raise VariationalBenchmarkError(
                f"FAIL_CLOSED: pauli_string contém operador inválido: {self.pauli_string!r}; "
                f"permitidos={sorted(VALID_PAULI_CHARS)}"
            )


@dataclass(frozen=True, slots=True)
class VQEResult:
    """Resultado verificável e fail-closed de um benchmark VQE."""

    benchmark_name: str
    hamiltonian_name: str
    num_qubits: int
    ansatz_layers: int
    energy: float
    exact_ground_energy: float
    absolute_error: float
    optimal_parameters: tuple[float, ...]
    iterations: int
    seed: int
    shots: int
    circuit: CircuitSpec
    outcome: MeasurementOutcome
    provenance: ProvenanceEnvelope
    quantum_execution_envelope: Mapping[str, Any]
    disclaimer: str = VARIATIONAL_BENCHMARK_DISCLAIMER

    def __post_init__(self) -> None:
        if self.quantum_execution_envelope.get("authority_eligible") is not False:
            raise VariationalBenchmarkError(
                "FAIL_CLOSED: VQEResult exige quantum_execution_envelope com "
                "authority_eligible=False."
            )
        if not isinstance(self.disclaimer, str) or not self.disclaimer.strip():
            raise VariationalBenchmarkError(
                "FAIL_CLOSED: VQEResult exige disclaimer anti-hype não vazio."
            )


@dataclass(frozen=True, slots=True)
class QAOAResult:
    """Resultado verificável e fail-closed de um benchmark QAOA Max-Cut."""

    benchmark_name: str
    graph_edges: tuple[tuple[int, int], ...]
    num_vertices: int
    p_layers: int
    expected_cut: float
    exact_max_cut: float
    approximation_ratio: float
    best_bitstring: str
    best_cut: int
    optimal_gammas: tuple[float, ...]
    optimal_betas: tuple[float, ...]
    iterations: int
    seed: int
    shots: int
    circuit: CircuitSpec
    outcome: MeasurementOutcome
    provenance: ProvenanceEnvelope
    quantum_execution_envelope: Mapping[str, Any]
    disclaimer: str = VARIATIONAL_BENCHMARK_DISCLAIMER

    def __post_init__(self) -> None:
        if self.quantum_execution_envelope.get("authority_eligible") is not False:
            raise VariationalBenchmarkError(
                "FAIL_CLOSED: QAOAResult exige quantum_execution_envelope com "
                "authority_eligible=False."
            )
        if not isinstance(self.disclaimer, str) or not self.disclaimer.strip():
            raise VariationalBenchmarkError(
                "FAIL_CLOSED: QAOAResult exige disclaimer anti-hype não vazio."
            )


@runtime_checkable
class VariationalBenchmarkProtocol(Protocol):
    """Protocolo público dos benchmarks variacionais VQE e QAOA."""

    def run_vqe_benchmark(
        self,
        *,
        hamiltonian: Sequence[PauliTerm] | None = None,
        hamiltonian_name: str = "ising_1d_2q",
        ansatz_layers: int = 2,
        shots: int = 4096,
        seed: int = 42,
        max_iterations: int = 160,
        signed_at: str | None = None,
    ) -> VQEResult:
        """Executa benchmark determinístico de VQE contra diagonalização clássica exata."""
        ...

    def run_qaoa_maxcut_benchmark(
        self,
        *,
        edges: Sequence[tuple[int, int]] | None = None,
        num_vertices: int = 4,
        p_layers: int = 1,
        shots: int = 4096,
        seed: int = 42,
        max_iterations: int = 120,
        signed_at: str | None = None,
    ) -> QAOAResult:
        """Executa benchmark determinístico de QAOA Max-Cut contra busca exata clássica."""
        ...


def build_ising_1d_2q_hamiltonian(*, h: float = 0.7) -> tuple[PauliTerm, ...]:
    """Constrói o Hamiltoniano Ising 1D de 2 qubits ``Z_0 Z_1 + h(X_0 + X_1)``."""
    field = _validate_finite_float(h, "h")
    return (
        PauliTerm(1.0, "ZZ"),
        PauliTerm(field, "IX"),
        PauliTerm(field, "XI"),
    )


def build_h2_sto3g_2q_hamiltonian() -> tuple[PauliTerm, ...]:
    """Constrói o Hamiltoniano reduzido de 2 qubits para ``H_2`` (STO-3G, R=0.735 Å)."""
    return (
        PauliTerm(-1.052373245772859, "II"),
        PauliTerm(0.39793742484318045, "IZ"),
        PauliTerm(-0.39793742484318045, "ZI"),
        PauliTerm(-0.01128010425623538, "ZZ"),
        PauliTerm(0.18093119978423156, "XX"),
    )


def _validate_hamiltonian(hamiltonian: Sequence[PauliTerm]) -> tuple[tuple[PauliTerm, ...], int]:
    if not isinstance(hamiltonian, Sequence) or len(hamiltonian) == 0:
        raise VariationalBenchmarkError(
            "FAIL_CLOSED: hamiltonian deve conter ao menos um PauliTerm."
        )
    terms: list[PauliTerm] = []
    num_qubits: int | None = None
    for term in hamiltonian:
        if not isinstance(term, PauliTerm):
            raise VariationalBenchmarkError(
                f"FAIL_CLOSED: termo de Hamiltoniano deve ser PauliTerm, obtido {type(term).__name__}"
            )
        n = len(term.pauli_string)
        if num_qubits is None:
            num_qubits = n
        elif n != num_qubits:
            raise VariationalBenchmarkError(
                f"FAIL_CLOSED: pauli_string com comprimento inconsistente ({n} vs {num_qubits})."
            )
        terms.append(term)

    if num_qubits is None:
        raise ValueError("Hamiltoniano inválido: num_qubits indefinido.")
    if num_qubits > 10:
        raise VariationalBenchmarkError(
            f"FAIL_CLOSED: diagonalização clássica exata limitada a <= 10 qubits, obtido {num_qubits}"
        )
    return tuple(terms), num_qubits


def hamiltonian_matrix(hamiltonian: Sequence[PauliTerm]) -> np.ndarray:
    """Monta a matriz Hermitiana densa ``(2^n, 2^n)`` de um Hamiltoniano Pauli."""
    terms, num_qubits = _validate_hamiltonian(hamiltonian)
    dim = 1 << num_qubits
    mat = np.zeros((dim, dim), dtype=np.complex128)
    for term in terms:
        op = _PAULI_MATRICES[term.pauli_string[0]]
        for ch in term.pauli_string[1:]:
            op = np.kron(op, _PAULI_MATRICES[ch])
        mat += float(term.coefficient) * op
    return mat


def exact_ground_energy(hamiltonian: Sequence[PauliTerm]) -> float:
    """Calcula a energia exata do estado fundamental via ``np.linalg.eigvalsh``."""
    mat = hamiltonian_matrix(hamiltonian)
    eigvals = np.linalg.eigvalsh(mat)
    return float(np.real(eigvals[0]))


def build_vqe_hardware_efficient_ansatz(
    *,
    num_qubits: int,
    parameters: Sequence[float],
    ansatz_layers: int = 2,
    name: str = "vqe_hardware_efficient_ansatz",
) -> CircuitSpec:
    """Constrói ansatz hardware-efficient (``Ry`` + ``CX``) em ``CircuitSpec``."""
    n = _validate_positive_int(num_qubits, "num_qubits")
    layers = _validate_positive_int(ansatz_layers, "ansatz_layers")
    expected_params = n * (layers + 1)
    if len(parameters) != expected_params:
        raise VariationalBenchmarkError(
            f"FAIL_CLOSED: ansatz exige {expected_params} parâmetro(s) para "
            f"num_qubits={n}, ansatz_layers={layers}, obtido {len(parameters)}"
        )

    validated = [_validate_finite_float(p, f"theta[{idx}]") for idx, p in enumerate(parameters)]
    instructions: list[GateInstruction] = []
    offset = 0

    for q in range(n):
        instructions.append(GateInstruction("Ry", (q,), (validated[offset],)))
        offset += 1

    for _ in range(layers):
        for q in range(n - 1):
            instructions.append(GateInstruction("CX", (q, q + 1)))
        for q in range(n):
            instructions.append(GateInstruction("Ry", (q,), (validated[offset],)))
            offset += 1

    return CircuitSpec(num_qubits=n, instructions=tuple(instructions), name=name)


def _validate_graph(
    num_vertices: int,
    edges: Sequence[tuple[int, int]],
) -> tuple[int, tuple[tuple[int, int], ...]]:
    n = _validate_positive_int(num_vertices, "num_vertices")
    if n < 2 or n > MAX_ORACLE_QUBITS:
        raise VariationalBenchmarkError(
            f"FAIL_CLOSED: num_vertices deve estar entre 2 e {MAX_ORACLE_QUBITS}, obtido {n}"
        )
    if not isinstance(edges, Sequence) or len(edges) == 0:
        raise VariationalBenchmarkError(
            "FAIL_CLOSED: grafo Max-Cut deve possuir ao menos 1 aresta."
        )

    normalized: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    for edge in edges:
        if not isinstance(edge, Sequence) or len(edge) != 2:
            raise VariationalBenchmarkError(f"FAIL_CLOSED: aresta inválida {edge!r}")
        u, v = edge[0], edge[1]
        if (
            isinstance(u, bool)
            or isinstance(v, bool)
            or not isinstance(u, int)
            or not isinstance(v, int)
            or u < 0
            or v < 0
            or u >= n
            or v >= n
            or u == v
        ):
            raise VariationalBenchmarkError(
                f"FAIL_CLOSED: aresta ({u!r}, {v!r}) inválida para grafo de {n} vértice(s)"
            )
        canon = (u, v) if u < v else (v, u)
        if canon in seen:
            raise VariationalBenchmarkError(f"FAIL_CLOSED: aresta duplicada {canon}")
        seen.add(canon)
        normalized.append(canon)
    return n, tuple(normalized)


def evaluate_cut_value(bitstring: str, edges: Sequence[tuple[int, int]]) -> int:
    """Avalia o corte Max-Cut de uma bitstring LSB-first (``q[0]`` no bit mais à direita)."""
    if (
        not isinstance(bitstring, str)
        or not bitstring
        or any(b not in ("0", "1") for b in bitstring)
    ):
        raise VariationalBenchmarkError(f"FAIL_CLOSED: bitstring binária inválida: {bitstring!r}")
    n = len(bitstring)
    cut = 0
    for u, v in edges:
        if bitstring[n - 1 - u] != bitstring[n - 1 - v]:
            cut += 1
    return cut


def evaluate_counts_expected_cut(
    counts: Mapping[str, int],
    *,
    num_vertices: int,
    edges: Sequence[tuple[int, int]],
) -> float:
    """Calcula o valor esperado de corte Max-Cut a partir de contagens de medição."""
    n, norm_edges = _validate_graph(num_vertices, edges)
    total_shots = sum(counts.values())
    if total_shots <= 0:
        raise VariationalBenchmarkError("FAIL_CLOSED: contagens vazias para avaliação de corte.")
    expected = 0.0
    for bitstring, count in counts.items():
        if len(bitstring) != n:
            raise VariationalBenchmarkError(
                f"FAIL_CLOSED: bitstring {bitstring!r} incompatível com {n} vértices"
            )
        expected += (count / total_shots) * evaluate_cut_value(bitstring, norm_edges)
    return float(expected)


def exact_max_cut(
    *,
    num_vertices: int,
    edges: Sequence[tuple[int, int]],
) -> tuple[int, tuple[str, ...]]:
    """Busca exata clássica sobre todos os ``2^n`` cortes do grafo."""
    n, norm_edges = _validate_graph(num_vertices, edges)
    best_cut = -1
    best_bitstrings: list[str] = []
    for idx in range(1 << n):
        bs = format(idx, f"0{n}b")
        val = evaluate_cut_value(bs, norm_edges)
        if val > best_cut:
            best_cut = val
            best_bitstrings = [bs]
        elif val == best_cut:
            best_bitstrings.append(bs)
    return best_cut, tuple(best_bitstrings)


def build_qaoa_maxcut_circuit(
    *,
    num_vertices: int,
    edges: Sequence[tuple[int, int]],
    gammas: Sequence[float],
    betas: Sequence[float],
    name: str | None = None,
) -> CircuitSpec:
    """Constrói circuito QAOA Max-Cut (``H``, ``CX-Rz-CX`` e ``Rx``) em ``CircuitSpec``."""
    n, norm_edges = _validate_graph(num_vertices, edges)
    if len(gammas) == 0 or len(gammas) != len(betas):
        raise VariationalBenchmarkError(
            f"FAIL_CLOSED: gammas e betas devem ter mesmo comprimento >= 1, "
            f"obtido ({len(gammas)}, {len(betas)})"
        )
    v_gammas = [_validate_finite_float(g, f"gamma[{i}]") for i, g in enumerate(gammas)]
    v_betas = [_validate_finite_float(b, f"beta[{i}]") for i, b in enumerate(betas)]

    instructions: list[GateInstruction] = [GateInstruction("H", (q,)) for q in range(n)]
    for gamma, beta in zip(v_gammas, v_betas, strict=True):
        # Operador de custo exp(-i * gamma * C): para cada aresta (u, v),
        # exp(+i * (gamma / 2) * Z_u Z_v) == CX(u, v) Rz(-gamma, v) CX(u, v).
        for u, v in norm_edges:
            instructions.append(GateInstruction("CX", (u, v)))
            instructions.append(GateInstruction("Rz", (v,), (-gamma,)))
            instructions.append(GateInstruction("CX", (u, v)))
        # Misturador exp(-i * beta * sum_q X_q) == prod_q Rx(2 * beta, q).
        for q in range(n):
            instructions.append(GateInstruction("Rx", (q,), (2.0 * beta,)))

    p_layers = len(v_gammas)
    circuit_name = name if name is not None else f"qaoa_maxcut_{n}v_p{p_layers}"
    return CircuitSpec(num_qubits=n, instructions=tuple(instructions), name=circuit_name)


class NumpyVariationalBenchmarks:
    """Executor determinístico de benchmarks variacionais (VQE e QAOA) em NumPy puro."""

    def __init__(self, *, oracle: NumpyStatevectorOracle | None = None) -> None:
        if oracle is not None and not isinstance(oracle, NumpyStatevectorOracle):
            raise VariationalBenchmarkError(
                "FAIL_CLOSED: oracle deve ser uma instância de NumpyStatevectorOracle."
            )
        self.oracle = oracle if oracle is not None else NumpyStatevectorOracle()

    def run_vqe_benchmark(
        self,
        *,
        hamiltonian: Sequence[PauliTerm] | None = None,
        hamiltonian_name: str = "ising_1d_2q",
        ansatz_layers: int = 2,
        shots: int = 4096,
        seed: int = 42,
        max_iterations: int = 160,
        signed_at: str | None = None,
    ) -> VQEResult:
        """Executa VQE determinístico via ``NumpyStatevectorOracle`` e parameter-shift + Adam."""
        validated_seed = _validate_seed(seed)
        validated_shots = _validate_positive_int(shots, "shots")
        validated_layers = _validate_positive_int(ansatz_layers, "ansatz_layers")
        validated_max_iters = _validate_positive_int(max_iterations, "max_iterations")
        if not isinstance(hamiltonian_name, str) or not hamiltonian_name.strip():
            raise VariationalBenchmarkError("FAIL_CLOSED: hamiltonian_name não pode ser vazio.")

        t_prep0 = time.perf_counter()
        if hamiltonian is None:
            resolved_hamiltonian: Sequence[PauliTerm] = (
                build_h2_sto3g_2q_hamiltonian()
                if hamiltonian_name == "h2_sto3g_2q"
                else build_ising_1d_2q_hamiltonian()
            )
        else:
            resolved_hamiltonian = hamiltonian

        terms, num_qubits = _validate_hamiltonian(resolved_hamiltonian)
        h_mat = hamiltonian_matrix(terms)
        exact_e0 = float(np.real(np.linalg.eigvalsh(h_mat)[0]))
        num_params = num_qubits * (validated_layers + 1)
        t_exec0 = time.perf_counter()

        def eval_energy(params: np.ndarray) -> float:
            circ = build_vqe_hardware_efficient_ansatz(
                num_qubits=num_qubits,
                parameters=params.tolist(),
                ansatz_layers=validated_layers,
                name=f"vqe_{hamiltonian_name}",
            )
            sv = self.oracle.simulate_statevector(circ)
            return float(np.real(np.vdot(sv, h_mat @ sv)))

        rng = np.random.default_rng(validated_seed)
        num_restarts = 3
        half_pi = 0.5 * math.pi

        best_energy = math.inf
        best_params = np.zeros(num_params, dtype=np.float64)
        total_iterations = 0

        for _ in range(num_restarts):
            theta = rng.uniform(-math.pi, math.pi, size=num_params)
            m = np.zeros(num_params, dtype=np.float64)
            v = np.zeros(num_params, dtype=np.float64)
            lr = 0.2
            beta1, beta2, eps = 0.9, 0.999, 1e-8

            cur_energy = eval_energy(theta)
            if cur_energy < best_energy:
                best_energy = cur_energy
                best_params = theta.copy()

            for step in range(1, validated_max_iters + 1):
                total_iterations += 1
                grad = np.empty(num_params, dtype=np.float64)
                for k in range(num_params):
                    shifted_plus = theta.copy()
                    shifted_plus[k] += half_pi
                    shifted_minus = theta.copy()
                    shifted_minus[k] -= half_pi
                    grad[k] = 0.5 * (eval_energy(shifted_plus) - eval_energy(shifted_minus))

                if float(np.max(np.abs(grad))) < 1e-7:
                    break

                m = beta1 * m + (1.0 - beta1) * grad
                v = beta2 * v + (1.0 - beta2) * (grad * grad)
                m_hat = m / (1.0 - beta1**step)
                v_hat = v / (1.0 - beta2**step)
                step_lr = lr * (0.985 ** (step - 1))
                theta = theta - step_lr * m_hat / (np.sqrt(v_hat) + eps)

                cur_energy = eval_energy(theta)
                if cur_energy < best_energy:
                    best_energy = cur_energy
                    best_params = theta.copy()

                if abs(best_energy - exact_e0) < 1e-8:
                    break

            if abs(best_energy - exact_e0) < 1e-8:
                break

        t_post0 = time.perf_counter()
        optimal_circuit = build_vqe_hardware_efficient_ansatz(
            num_qubits=num_qubits,
            parameters=best_params.tolist(),
            ansatz_layers=validated_layers,
            name=f"vqe_{hamiltonian_name}",
        )
        abs_error = abs(best_energy - exact_e0)
        t_post1 = time.perf_counter()

        payload_metrics: dict[str, Any] = {
            "benchmark": "vqe",
            "hamiltonian_name": hamiltonian_name,
            "num_qubits": num_qubits,
            "ansatz_layers": validated_layers,
            "energy": best_energy,
            "exact_ground_energy": exact_e0,
            "absolute_error": abs_error,
            "tolerance": DEFAULT_VQE_TOLERANCE,
            "iterations": total_iterations,
            "disclaimer": VARIATIONAL_BENCHMARK_DISCLAIMER,
            "timing_breakdown": build_timing_breakdown(
                t_preparation_ms=(t_exec0 - t_prep0) * 1000.0,
                t_encoding_ms=0.0,
                t_execution_ms=(t_post0 - t_exec0) * 1000.0,
                t_mitigation_ms=0.0,
                t_postprocessing_ms=(t_post1 - t_post0) * 1000.0,
            ),
            "codesign_budget": build_codesign_budget(
                physical_qubits=num_qubits,
                logical_qubits=0,
                code_distance=1,
                physical_error_rate=0.0,
                erasure_rate=0.0,
            ),
        }
        outcome, provenance = self.oracle.execute_with_envelope(
            optimal_circuit,
            shots=validated_shots,
            seed=validated_seed,
            signed_at=signed_at,
            payload=payload_metrics,
        )
        envelope_dict = provenance.to_dict()

        return VQEResult(
            benchmark_name="vqe",
            hamiltonian_name=hamiltonian_name,
            num_qubits=num_qubits,
            ansatz_layers=validated_layers,
            energy=best_energy,
            exact_ground_energy=exact_e0,
            absolute_error=abs_error,
            optimal_parameters=tuple(float(x) for x in best_params),
            iterations=total_iterations,
            seed=validated_seed,
            shots=validated_shots,
            circuit=optimal_circuit,
            outcome=outcome,
            provenance=provenance,
            quantum_execution_envelope=envelope_dict,
            disclaimer=VARIATIONAL_BENCHMARK_DISCLAIMER,
        )

    def run_qaoa_maxcut_benchmark(
        self,
        *,
        edges: Sequence[tuple[int, int]] | None = None,
        num_vertices: int = 4,
        p_layers: int = 1,
        shots: int = 4096,
        seed: int = 42,
        max_iterations: int = 120,
        signed_at: str | None = None,
    ) -> QAOAResult:
        """Executa QAOA Max-Cut determinístico via ``NumpyStatevectorOracle``."""
        validated_seed = _validate_seed(seed)
        validated_shots = _validate_positive_int(shots, "shots")
        validated_p = _validate_positive_int(p_layers, "p_layers")
        validated_max_iters = _validate_positive_int(max_iterations, "max_iterations")

        t_prep0 = time.perf_counter()
        resolved_edges = DEFAULT_MAXCUT_4V_EDGES if edges is None else edges
        n, norm_edges = _validate_graph(num_vertices, resolved_edges)
        max_cut_val, _ = exact_max_cut(num_vertices=n, edges=norm_edges)
        if max_cut_val <= 0:  # pragma: no cover - protegido por grafo não vazio
            raise VariationalBenchmarkError("FAIL_CLOSED: grafo sem corte positivo.")

        # Vetor diagonal de valores de corte na base computacional (LSB-first).
        cut_vector = np.array(
            [evaluate_cut_value(format(idx, f"0{n}b"), norm_edges) for idx in range(1 << n)],
            dtype=np.float64,
        )
        t_exec0 = time.perf_counter()

        def eval_expected_cut(params: np.ndarray) -> float:
            gammas = params[:validated_p].tolist()
            betas = params[validated_p:].tolist()
            circ = build_qaoa_maxcut_circuit(
                num_vertices=n,
                edges=norm_edges,
                gammas=gammas,
                betas=betas,
            )
            sv = self.oracle.simulate_statevector(circ)
            probs = np.abs(sv) ** 2
            return float(np.dot(probs, cut_vector))

        rng = np.random.default_rng(validated_seed)
        num_params = 2 * validated_p
        candidates: list[np.ndarray] = []

        if validated_p == 1:
            # Grade determinística compacta para p=1 + refinamento fino.
            best_grid_val = -1.0
            best_grid_pt = np.array([0.5, 0.25], dtype=np.float64)
            for gamma in np.linspace(0.1, math.pi - 0.1, 13):
                for beta in np.linspace(0.05, 0.5 * math.pi - 0.05, 9):
                    pt = np.array([float(gamma), float(beta)], dtype=np.float64)
                    val = eval_expected_cut(pt)
                    if val > best_grid_val:
                        best_grid_val = val
                        best_grid_pt = pt
            candidates.append(best_grid_pt)
            candidates.append(
                np.clip(
                    best_grid_pt + rng.uniform(-0.15, 0.15, size=2),
                    0.0,
                    math.pi,
                )
            )
        else:
            # Inicialização adiabática linear (ramp) + partidas determinísticas via seed.
            ramp_gammas = np.array(
                [
                    ((layer + 1) / (validated_p + 1)) * (0.5 * math.pi)
                    for layer in range(validated_p)
                ],
                dtype=np.float64,
            )
            ramp_betas = np.array(
                [
                    (1.0 - (layer + 1) / (validated_p + 1)) * (0.25 * math.pi)
                    for layer in range(validated_p)
                ],
                dtype=np.float64,
            )
            candidates.append(np.concatenate([ramp_gammas, ramp_betas]))
            for _ in range(4):
                g_init = rng.uniform(0.05, math.pi, size=validated_p)
                b_init = rng.uniform(0.05, 0.5 * math.pi, size=validated_p)
                candidates.append(np.concatenate([g_init, b_init]))

        best_cut_val = -1.0
        best_params = candidates[0].copy()
        total_iterations = 0
        fd_eps = 1e-4

        for start_pt in candidates:
            theta = start_pt.copy()
            m = np.zeros(num_params, dtype=np.float64)
            v = np.zeros(num_params, dtype=np.float64)
            lr = 0.08
            beta1, beta2, eps = 0.9, 0.999, 1e-8

            cur_val = eval_expected_cut(theta)
            if cur_val > best_cut_val:
                best_cut_val = cur_val
                best_params = theta.copy()

            for step in range(1, validated_max_iters + 1):
                total_iterations += 1
                grad = np.empty(num_params, dtype=np.float64)
                for k in range(num_params):
                    p_plus = theta.copy()
                    p_plus[k] += fd_eps
                    p_minus = theta.copy()
                    p_minus[k] -= fd_eps
                    grad[k] = (eval_expected_cut(p_plus) - eval_expected_cut(p_minus)) / (
                        2.0 * fd_eps
                    )

                if float(np.max(np.abs(grad))) < 1e-6:
                    break

                # Ascensão de gradiente (maximização do corte esperado).
                m = beta1 * m + (1.0 - beta1) * grad
                v = beta2 * v + (1.0 - beta2) * (grad * grad)
                m_hat = m / (1.0 - beta1**step)
                v_hat = v / (1.0 - beta2**step)
                step_lr = lr * (0.985 ** (step - 1))
                theta = theta + step_lr * m_hat / (np.sqrt(v_hat) + eps)

                cur_val = eval_expected_cut(theta)
                if cur_val > best_cut_val:
                    best_cut_val = cur_val
                    best_params = theta.copy()

                if best_cut_val / float(max_cut_val) > 0.9999:
                    break

            if best_cut_val / float(max_cut_val) > 0.9999:
                break

        t_post0 = time.perf_counter()
        opt_gammas = tuple(float(x) for x in best_params[:validated_p])
        opt_betas = tuple(float(x) for x in best_params[validated_p:])
        optimal_circuit = build_qaoa_maxcut_circuit(
            num_vertices=n,
            edges=norm_edges,
            gammas=opt_gammas,
            betas=opt_betas,
        )
        approx_ratio = best_cut_val / float(max_cut_val)
        t_post1 = time.perf_counter()

        payload_metrics: dict[str, Any] = {
            "benchmark": "qaoa_maxcut",
            "num_vertices": n,
            "num_edges": len(norm_edges),
            "p_layers": validated_p,
            "expected_cut": best_cut_val,
            "exact_max_cut": float(max_cut_val),
            "approximation_ratio": approx_ratio,
            "min_approximation_ratio": DEFAULT_QAOA_MIN_APPROXIMATION_RATIO,
            "iterations": total_iterations,
            "disclaimer": VARIATIONAL_BENCHMARK_DISCLAIMER,
            "timing_breakdown": build_timing_breakdown(
                t_preparation_ms=(t_exec0 - t_prep0) * 1000.0,
                t_encoding_ms=0.0,
                t_execution_ms=(t_post0 - t_exec0) * 1000.0,
                t_mitigation_ms=0.0,
                t_postprocessing_ms=(t_post1 - t_post0) * 1000.0,
            ),
            "codesign_budget": build_codesign_budget(
                physical_qubits=n,
                logical_qubits=0,
                code_distance=1,
                physical_error_rate=0.0,
                erasure_rate=0.0,
            ),
        }
        outcome, provenance = self.oracle.execute_with_envelope(
            optimal_circuit,
            shots=validated_shots,
            seed=validated_seed,
            signed_at=signed_at,
            payload=payload_metrics,
        )

        # Melhor bitstring observada na amostragem (desempate por maior contagem).
        best_bitstring = max(
            outcome.counts.keys(),
            key=lambda bs: (evaluate_cut_value(bs, norm_edges), outcome.counts[bs]),
        )
        best_sampled_cut = evaluate_cut_value(best_bitstring, norm_edges)
        envelope_dict = provenance.to_dict()

        return QAOAResult(
            benchmark_name="qaoa_maxcut",
            graph_edges=norm_edges,
            num_vertices=n,
            p_layers=validated_p,
            expected_cut=best_cut_val,
            exact_max_cut=float(max_cut_val),
            approximation_ratio=approx_ratio,
            best_bitstring=best_bitstring,
            best_cut=best_sampled_cut,
            optimal_gammas=opt_gammas,
            optimal_betas=opt_betas,
            iterations=total_iterations,
            seed=validated_seed,
            shots=validated_shots,
            circuit=optimal_circuit,
            outcome=outcome,
            provenance=provenance,
            quantum_execution_envelope=envelope_dict,
            disclaimer=VARIATIONAL_BENCHMARK_DISCLAIMER,
        )


def run_vqe_benchmark(
    *,
    hamiltonian: Sequence[PauliTerm] | None = None,
    hamiltonian_name: str = "ising_1d_2q",
    ansatz_layers: int = 2,
    shots: int = 4096,
    seed: int = 42,
    max_iterations: int = 160,
    signed_at: str | None = None,
) -> VQEResult:
    """Função de conveniência para executar o benchmark VQE determinístico."""
    return NumpyVariationalBenchmarks().run_vqe_benchmark(
        hamiltonian=hamiltonian,
        hamiltonian_name=hamiltonian_name,
        ansatz_layers=ansatz_layers,
        shots=shots,
        seed=seed,
        max_iterations=max_iterations,
        signed_at=signed_at,
    )


def run_qaoa_maxcut_benchmark(
    *,
    edges: Sequence[tuple[int, int]] | None = None,
    num_vertices: int = 4,
    p_layers: int = 1,
    shots: int = 4096,
    seed: int = 42,
    max_iterations: int = 120,
    signed_at: str | None = None,
) -> QAOAResult:
    """Função de conveniência para executar o benchmark QAOA Max-Cut determinístico."""
    return NumpyVariationalBenchmarks().run_qaoa_maxcut_benchmark(
        edges=edges,
        num_vertices=num_vertices,
        p_layers=p_layers,
        shots=shots,
        seed=seed,
        max_iterations=max_iterations,
        signed_at=signed_at,
    )


__all__ = [
    "DEFAULT_MAXCUT_4V_EDGES",
    "DEFAULT_QAOA_MIN_APPROXIMATION_RATIO",
    "DEFAULT_VQE_TOLERANCE",
    "NumpyVariationalBenchmarks",
    "PauliTerm",
    "QAOAResult",
    "VALID_PAULI_CHARS",
    "VARIATIONAL_BENCHMARK_DISCLAIMER",
    "VQEResult",
    "VariationalBenchmarkError",
    "VariationalBenchmarkProtocol",
    "build_h2_sto3g_2q_hamiltonian",
    "build_ising_1d_2q_hamiltonian",
    "build_qaoa_maxcut_circuit",
    "build_vqe_hardware_efficient_ansatz",
    "evaluate_counts_expected_cut",
    "evaluate_cut_value",
    "exact_ground_energy",
    "exact_max_cut",
    "hamiltonian_matrix",
    "run_qaoa_maxcut_benchmark",
    "run_vqe_benchmark",
]
