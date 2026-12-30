"""Contratos públicos e protocolos para benchmarks variacionais (VQE e QAOA).

Este módulo define a interface fail-closed, os resultados estruturados e a disciplina
epistêmica anti-hype para benchmarks variacionais do catálogo avançado do loop
``iY9itmBSEs0`` construídos sobre ``NumpyStatevectorOracle`` e validados contra
``schemas/quantum-execution-envelope.schema.json``.

Disciplina epistêmica obrigatória:
- ``simulador ideal != simulador com ruído != QPU real != autoridade de execução``.
- Todo resultado expõe referência clássica exata (diagonalização via ``np.linalg.eigvalsh``
  para VQE e busca exata clássica para QAOA Max-Cut), ``disclaimer`` anti-hype explícito
  e ``quantum_execution_envelope`` validado com ``authority_eligible = False``.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from arkhe_quantum_validator.statevector_oracle import (
    CircuitSpec,
    MeasurementOutcome,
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


class VariationalBenchmarkError(StatevectorOracleError):
    """Erro fail-closed do contrato ou execução dos benchmarks variacionais VQE/QAOA."""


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
        if isinstance(self.coefficient, bool) or not isinstance(self.coefficient, int | float):
            raise VariationalBenchmarkError(
                f"FAIL_CLOSED: coeficiente Pauli deve ser numérico real, obtido {self.coefficient!r}"
            )
        if not math.isfinite(float(self.coefficient)):
            raise VariationalBenchmarkError(
                f"FAIL_CLOSED: coeficiente Pauli deve ser finito, obtido {self.coefficient!r}"
            )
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


__all__ = [
    "DEFAULT_QAOA_MIN_APPROXIMATION_RATIO",
    "DEFAULT_VQE_TOLERANCE",
    "PauliTerm",
    "QAOAResult",
    "VALID_PAULI_CHARS",
    "VARIATIONAL_BENCHMARK_DISCLAIMER",
    "VQEResult",
    "VariationalBenchmarkError",
    "VariationalBenchmarkProtocol",
]
