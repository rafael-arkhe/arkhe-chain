"""Contrato público e oráculo independente statevector em NumPy puro.

Este módulo define as interfaces, dataclasses imutáveis e protocolos do simulador
de circuitos quânticos construído do zero em álgebra linear pura com NumPy
(zero dependência de Qiskit no motor de simulação), atuando como oráculo
independente de verificação para o catálogo quântico do loop ``iY9itmBSEs0``
(Bloch sphere, QRNG, Quantum Teleportation e QFT).

Disciplina epistêmica obrigatória:
- ``simulador ideal != simulador com ruído != QPU real != autoridade de execução``.
- Todo envelope emitido obedece estritamente a ``schemas/quantum-execution-envelope.schema.json``
  com ``authority_eligible = False``, ``seed`` explícita e digest SHA-256 canônico.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

import numpy as np

QUANTUM_ENVELOPE_SCHEMA_VERSION = "1.0.0"
ORACLE_EXECUTION_REGIME = "local_aer_ideal"
ORACLE_PROVIDER = "qiskit_statevector_sampler"
ORACLE_BACKEND_NAME = "arkhe_numpy_statevector_oracle"
ORACLE_CIRCUIT_IR_FORMAT = "openqasm3"
ORACLE_SIGNER_ID = "arkhe-quantum-validator-statevector-oracle"
ORACLE_ENGINE_VERSION = "0.1.0"

VALID_EXECUTION_REGIMES = frozenset(
    {
        "local_aer_ideal",
        "local_aer_noisy",
        "ibm_quantum_qpu",
        "azure_quantum_qpu",
    }
)

VALID_PROVIDERS = frozenset(
    {
        "qiskit_statevector_sampler",
        "qiskit_aer_simulator",
        "ibm_quantum_runtime",
        "azure_quantum",
    }
)

SUPPORTED_GATES = frozenset(
    {
        "I",
        "X",
        "Y",
        "Z",
        "H",
        "S",
        "T",
        "P",
        "Rx",
        "Ry",
        "Rz",
        "CX",
        "CZ",
        "CP",
        "SWAP",
        "CCX",
    }
)


class StatevectorOracleError(ValueError):
    """Erro fail-closed do contrato ou execução do oráculo statevector."""


@dataclass(frozen=True, slots=True)
class GateInstruction:
    """Instrução imutável de porta quântica sobre índices de qubits (LSB-first)."""

    name: str
    targets: tuple[int, ...]
    params: tuple[float, ...] = ()


@dataclass(frozen=True, slots=True)
class BlochVector:
    """Coordenadas cartesianas ``(x, y, z)`` de um qubit na esfera de Bloch."""

    x: float
    y: float
    z: float

    @property
    def norm(self) -> float:
        """Norma euclidiana ``sqrt(x^2 + y^2 + z^2)`` (1.0 para estado puro)."""
        return float(np.sqrt(self.x * self.x + self.y * self.y + self.z * self.z))

    def to_dict(self) -> dict[str, float]:
        """Serializa o vetor de Bloch em dicionário JSON-compatível."""
        return {"x": self.x, "y": self.y, "z": self.z, "norm": self.norm}


@dataclass(frozen=True, slots=True)
class CircuitSpec:
    """Especificação imutável de um circuito quântico puro para o oráculo NumPy."""

    num_qubits: int
    instructions: tuple[GateInstruction, ...] = ()
    name: str = "circuit"

    def with_gate(
        self,
        name: str,
        targets: tuple[int, ...] | int,
        params: tuple[float, ...] | float = (),
    ) -> CircuitSpec:
        """Retorna novo ``CircuitSpec`` com a porta anexada ao final."""
        raise NotImplementedError("Implementação pendente no Commit 2.")

    def compose(self, other: CircuitSpec, *, name: str | None = None) -> CircuitSpec:
        """Compõe sequencialmente dois circuitos compatíveis sem mutação."""
        raise NotImplementedError("Implementação pendente no Commit 2.")

    def to_openqasm3(self) -> str:
        """Serializa o circuito em OpenQASM 3 canônico sem dependência de Qiskit."""
        raise NotImplementedError("Implementação pendente no Commit 2.")


@dataclass(frozen=True, slots=True)
class MeasurementOutcome:
    """Resultado determinístico de simulação e amostragem pela regra de Born."""

    counts: Mapping[str, int]
    probabilities: Mapping[str, float]
    shots: int
    seed: int
    statevector: tuple[complex, ...]


@dataclass(frozen=True, slots=True)
class ProvenanceEnvelope:
    """Envelope canônico de proveniência selado para ``quantum-execution-envelope.schema.json``."""

    envelope: Mapping[str, Any]
    openqasm3: str
    circuit_hash: str
    payload_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Retorna cópia superficial serializável do envelope JSON."""
        return dict(self.envelope)


@dataclass(frozen=True, slots=True)
class CatalogBenchmarkResult:
    """Resultado consolidado de um benchmark canônico do catálogo quântico."""

    benchmark_name: str
    circuit: CircuitSpec
    outcome: MeasurementOutcome
    provenance: ProvenanceEnvelope
    metrics: Mapping[str, Any]


@runtime_checkable
class StatevectorOracleProtocol(Protocol):
    """Protocolo público do motor independente de simulação statevector."""

    def simulate_statevector(self, circuit: CircuitSpec) -> np.ndarray:
        """Evolui ``|0...0>`` pelo circuito e retorna o vetor de estado complexo ``(2^n,)``."""
        ...

    def bloch_vector(self, circuit: CircuitSpec, qubit: int = 0) -> BlochVector:
        """Calcula o vetor de Bloch reduzido ``(x, y, z)`` do qubit especificado."""
        ...

    def sample(
        self,
        circuit: CircuitSpec,
        *,
        shots: int,
        seed: int,
    ) -> MeasurementOutcome:
        """Executa amostragem determinística pela regra de Born com ``seed`` pinada."""
        ...

    def execute_with_envelope(
        self,
        circuit: CircuitSpec,
        *,
        shots: int,
        seed: int,
        execution_regime: str = ORACLE_EXECUTION_REGIME,
        authority_eligible: bool = False,
        signer_id: str = ORACLE_SIGNER_ID,
        signed_at: str | None = None,
        payload: Mapping[str, Any] | None = None,
    ) -> tuple[MeasurementOutcome, ProvenanceEnvelope]:
        """Simula, amostra e emite envelope selado e validado fail-closed."""
        ...


@runtime_checkable
class QuantumCatalogProtocol(Protocol):
    """Protocolo público dos benchmarks canônicos do catálogo Beginner/Intermediate."""

    def run_bloch_sphere_benchmark(
        self,
        *,
        theta: float = 0.0,
        phi: float = 0.0,
        shots: int = 4096,
        seed: int = 42,
        signed_at: str | None = None,
    ) -> CatalogBenchmarkResult:
        """Executa o benchmark de visualização na esfera de Bloch."""
        ...

    def run_qrng_benchmark(
        self,
        *,
        num_qubits: int = 1,
        shots: int = 4096,
        seed: int = 42,
        signed_at: str | None = None,
    ) -> CatalogBenchmarkResult:
        """Executa o benchmark de Gerador Quântico de Números Aleatórios (QRNG)."""
        ...

    def run_teleportation_benchmark(
        self,
        *,
        theta: float = 1.1,
        phi: float = 0.7,
        shots: int = 4096,
        seed: int = 42,
        signed_at: str | None = None,
    ) -> CatalogBenchmarkResult:
        """Executa o benchmark de Teletransporte Quântico de 3 qubits."""
        ...

    def run_qft_benchmark(
        self,
        *,
        num_qubits: int = 3,
        basis_state: str | None = None,
        shots: int = 4096,
        seed: int = 42,
        signed_at: str | None = None,
    ) -> CatalogBenchmarkResult:
        """Executa o benchmark de Transformada Quântica de Fourier (QFT)."""
        ...


def compute_oracle_provenance_payload_sha256(envelope: Mapping[str, Any]) -> str:
    """Calcula SHA-256 canônico dos 12 metadados de proveniência (paridade Rust/Python)."""
    raise NotImplementedError("Implementação pendente no Commit 2.")


def build_oracle_envelope(
    *,
    circuit: CircuitSpec,
    seed: int | None,
    shots: int,
    execution_regime: str = ORACLE_EXECUTION_REGIME,
    authority_eligible: bool = False,
    signer_id: str = ORACLE_SIGNER_ID,
    signed_at: str | None = None,
    payload: Mapping[str, Any] | None = None,
) -> ProvenanceEnvelope:
    """Constrói e valida fail-closed o envelope ``quantum-execution-envelope.schema.json``."""
    raise NotImplementedError("Implementação pendente no Commit 2.")


def validate_oracle_envelope(envelope: Mapping[str, Any]) -> dict[str, Any]:
    """Valida fail-closed todos os invariantes do envelope emitido pelo oráculo."""
    raise NotImplementedError("Implementação pendente no Commit 2.")


def build_bloch_circuit(*, theta: float = 0.0, phi: float = 0.0) -> CircuitSpec:
    """Constrói circuito de 1 qubit preparando ``Rz(phi) Ry(theta) |0>``."""
    raise NotImplementedError("Implementação pendente no Commit 2.")


def build_qrng_circuit(*, num_qubits: int = 1) -> CircuitSpec:
    """Constrói circuito QRNG ``H^{otimes n} |0^n>``."""
    raise NotImplementedError("Implementação pendente no Commit 2.")


def build_teleportation_circuit(*, theta: float = 1.1, phi: float = 0.7) -> CircuitSpec:
    """Constrói circuito de Teletransporte Quântico de 3 qubits com correção coerente."""
    raise NotImplementedError("Implementação pendente no Commit 2.")


def build_qft_circuit(*, num_qubits: int = 3, basis_state: str | None = None) -> CircuitSpec:
    """Constrói circuito QFT (LSB-first compatível com Qiskit) com estado inicial opcional."""
    raise NotImplementedError("Implementação pendente no Commit 2.")


class NumpyStatevectorOracle:
    """Oráculo independente statevector em NumPy puro (implementado no Commit 2)."""

    def __init__(self, *, signer_id: str = ORACLE_SIGNER_ID) -> None:
        self.signer_id = signer_id

    def simulate_statevector(self, circuit: CircuitSpec) -> np.ndarray:
        raise NotImplementedError("Implementação pendente no Commit 2.")

    def bloch_vector(self, circuit: CircuitSpec, qubit: int = 0) -> BlochVector:
        raise NotImplementedError("Implementação pendente no Commit 2.")

    def sample(
        self,
        circuit: CircuitSpec,
        *,
        shots: int,
        seed: int,
    ) -> MeasurementOutcome:
        raise NotImplementedError("Implementação pendente no Commit 2.")

    def execute_with_envelope(
        self,
        circuit: CircuitSpec,
        *,
        shots: int,
        seed: int,
        execution_regime: str = ORACLE_EXECUTION_REGIME,
        authority_eligible: bool = False,
        signer_id: str | None = None,
        signed_at: str | None = None,
        payload: Mapping[str, Any] | None = None,
    ) -> tuple[MeasurementOutcome, ProvenanceEnvelope]:
        raise NotImplementedError("Implementação pendente no Commit 2.")

    def run_bloch_sphere_benchmark(
        self,
        *,
        theta: float = 0.0,
        phi: float = 0.0,
        shots: int = 4096,
        seed: int = 42,
        signed_at: str | None = None,
    ) -> CatalogBenchmarkResult:
        raise NotImplementedError("Implementação pendente no Commit 2.")

    def run_qrng_benchmark(
        self,
        *,
        num_qubits: int = 1,
        shots: int = 4096,
        seed: int = 42,
        signed_at: str | None = None,
    ) -> CatalogBenchmarkResult:
        raise NotImplementedError("Implementação pendente no Commit 2.")

    def run_teleportation_benchmark(
        self,
        *,
        theta: float = 1.1,
        phi: float = 0.7,
        shots: int = 4096,
        seed: int = 42,
        signed_at: str | None = None,
    ) -> CatalogBenchmarkResult:
        raise NotImplementedError("Implementação pendente no Commit 2.")

    def run_qft_benchmark(
        self,
        *,
        num_qubits: int = 3,
        basis_state: str | None = None,
        shots: int = 4096,
        seed: int = 42,
        signed_at: str | None = None,
    ) -> CatalogBenchmarkResult:
        raise NotImplementedError("Implementação pendente no Commit 2.")


__all__ = [
    "BlochVector",
    "CatalogBenchmarkResult",
    "CircuitSpec",
    "GateInstruction",
    "MeasurementOutcome",
    "NumpyStatevectorOracle",
    "ORACLE_BACKEND_NAME",
    "ORACLE_CIRCUIT_IR_FORMAT",
    "ORACLE_ENGINE_VERSION",
    "ORACLE_EXECUTION_REGIME",
    "ORACLE_PROVIDER",
    "ORACLE_SIGNER_ID",
    "ProvenanceEnvelope",
    "QUANTUM_ENVELOPE_SCHEMA_VERSION",
    "QuantumCatalogProtocol",
    "SUPPORTED_GATES",
    "StatevectorOracleError",
    "StatevectorOracleProtocol",
    "VALID_EXECUTION_REGIMES",
    "VALID_PROVIDERS",
    "build_bloch_circuit",
    "build_oracle_envelope",
    "build_qft_circuit",
    "build_qrng_circuit",
    "build_teleportation_circuit",
    "compute_oracle_provenance_payload_sha256",
    "validate_oracle_envelope",
]
