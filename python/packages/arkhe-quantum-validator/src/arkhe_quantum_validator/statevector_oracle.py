"""Contrato público e oráculo independente statevector em NumPy puro.

Este módulo implementa o simulador de circuitos quânticos construído do zero em
álgebra linear pura com NumPy (zero dependência de Qiskit no motor de simulação),
atuando como oráculo independente de verificação para o catálogo quântico do loop
``iY9itmBSEs0`` (Bloch sphere, QRNG, Quantum Teleportation, QFT, VQE e QAOA).

Disciplina epistêmica obrigatória:
- ``simulador ideal != simulador com ruído != QPU real != autoridade de execução``.
- Todo envelope emitido obedece estritamente a ``schemas/quantum-execution-envelope.schema.json``
  com ``authority_eligible = False``, ``seed`` explícita e digest SHA-256 canônico
  compatível byte-a-byte com ``arkhe-verify-core/src/quantum_envelope.rs`` e
  ``arkhe_rf.quantum_envelope``.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

import numpy as np

QUANTUM_ENVELOPE_SCHEMA_VERSION = "1.0.0"
ORACLE_EXECUTION_REGIME = "local_aer_ideal"
ORACLE_PROVIDER = "qiskit_statevector_sampler"
ORACLE_BACKEND_NAME = "arkhe_numpy_statevector_oracle"
ORACLE_CIRCUIT_IR_FORMAT = "openqasm3"
ORACLE_SIGNER_ID = "arkhe-quantum-validator-statevector-oracle"
ORACLE_ENGINE_VERSION = "0.1.0"
MAX_ORACLE_QUBITS = 20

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

VALID_CIRCUIT_IR_FORMATS = frozenset({"openqasm3", "qir"})
VALID_SIGNATURE_ALGORITHMS = frozenset({"sha256-envelope-digest-v1", "ed25519", "ml-dsa-65"})

_REGIME_ALLOWED_PROVIDERS: dict[str, frozenset[str]] = {
    "local_aer_ideal": frozenset({"qiskit_statevector_sampler", "qiskit_aer_simulator"}),
    "local_aer_noisy": frozenset({"qiskit_aer_simulator"}),
    "ibm_quantum_qpu": frozenset({"ibm_quantum_runtime"}),
    "azure_quantum_qpu": frozenset({"azure_quantum"}),
}

_REQUIRED_ENVELOPE_KEYS = frozenset(
    {
        "schema_version",
        "execution_regime",
        "provider",
        "backend_name",
        "sdk_version",
        "circuit_ir_format",
        "circuit_hash",
        "seed",
        "shots",
        "calibration_timestamp",
        "noise_model_applied",
        "authority_eligible",
        "provenance_signature",
        "payload",
    }
)

_REQUIRED_SIGNATURE_KEYS = frozenset(
    {
        "algorithm",
        "payload_sha256",
        "signature_hex",
        "signer_id",
        "signed_at",
    }
)

_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX_SIG_RE = re.compile(r"^[0-9a-f]{64,16384}$")
_RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")

# Aridade canônica: (num_qubits_alvo, num_parametros)
_GATE_ARITY: dict[str, tuple[int, int]] = {
    "I": (1, 0),
    "X": (1, 0),
    "Y": (1, 0),
    "Z": (1, 0),
    "H": (1, 0),
    "S": (1, 0),
    "T": (1, 0),
    "P": (1, 1),
    "Rx": (1, 1),
    "Ry": (1, 1),
    "Rz": (1, 1),
    "CX": (2, 0),
    "CZ": (2, 0),
    "CP": (2, 1),
    "SWAP": (2, 0),
    "CCX": (3, 0),
}

_QASM3_GATE_MAP: dict[str, str] = {
    "I": "id",
    "X": "x",
    "Y": "y",
    "Z": "z",
    "H": "h",
    "S": "s",
    "T": "t",
    "P": "p",
    "Rx": "rx",
    "Ry": "ry",
    "Rz": "rz",
    "CX": "cx",
    "CZ": "cz",
    "CP": "cp",
    "SWAP": "swap",
    "CCX": "ccx",
}

SUPPORTED_GATES = frozenset(_GATE_ARITY.keys())

_INV_SQRT2 = 1.0 / math.sqrt(2.0)

_PAULI_I = np.array([[1.0, 0.0], [0.0, 1.0]], dtype=np.complex128)
_PAULI_X = np.array([[0.0, 1.0], [1.0, 0.0]], dtype=np.complex128)
_PAULI_Y = np.array([[0.0, -1.0j], [1.0j, 0.0]], dtype=np.complex128)
_PAULI_Z = np.array([[1.0, 0.0], [0.0, -1.0]], dtype=np.complex128)

_PAULI_MATRICES: dict[str, np.ndarray] = {
    "I": _PAULI_I,
    "X": _PAULI_X,
    "Y": _PAULI_Y,
    "Z": _PAULI_Z,
}

# Hamiltoniano canônico H2 em equilíbrio (2 qubits reduzidos, STO-3G)
DEFAULT_VQE_H2_HAMILTONIAN: tuple[tuple[str, float], ...] = (
    ("II", -1.052373245772859),
    ("IZ", 0.39793742484318045),
    ("ZI", -0.39793742484318045),
    ("ZZ", -0.01128010425623538),
    ("XX", 0.18093119978423156),
)

# Grafo ciclo C4 canônico para benchmark QAOA MaxCut (corte ótimo = 4.0)
DEFAULT_QAOA_C4_EDGES: tuple[tuple[int, int, float], ...] = (
    (0, 1, 1.0),
    (1, 2, 1.0),
    (2, 3, 1.0),
    (3, 0, 1.0),
)

_MAX_EXACT_DIAG_QUBITS = 10

_FIXED_SINGLE_QUBIT_GATES: dict[str, np.ndarray] = {
    "I": np.array([[1.0, 0.0], [0.0, 1.0]], dtype=np.complex128),
    "X": _PAULI_X,
    "Y": _PAULI_Y,
    "Z": _PAULI_Z,
    "H": np.array([[_INV_SQRT2, _INV_SQRT2], [_INV_SQRT2, -_INV_SQRT2]], dtype=np.complex128),
    "S": np.array([[1.0, 0.0], [0.0, 1.0j]], dtype=np.complex128),
    "T": np.array(
        [[1.0, 0.0], [0.0, complex(math.cos(math.pi / 4.0), math.sin(math.pi / 4.0))]],
        dtype=np.complex128,
    ),
}


class StatevectorOracleError(ValueError):
    """Erro fail-closed do contrato ou execução do oráculo statevector."""


def _validate_positive_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: {field_name} deve ser inteiro >= 1, obtido {value!r}"
        )
    return value


def _validate_seed(seed: Any) -> int:
    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: seed determinística obrigatória (inteiro >= 0), obtido {seed!r}"
        )
    return seed


def _validate_angle(value: Any, label: str = "param") -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise StatevectorOracleError(f"FAIL_CLOSED: {label} deve ser numérico, obtido {value!r}")
    fval = float(value)
    if not math.isfinite(fval):
        raise StatevectorOracleError(f"FAIL_CLOSED: {label} deve ser finito, obtido {value!r}")
    return fval


def _validate_instruction(instruction: GateInstruction, num_qubits: int) -> None:
    if instruction.name not in _GATE_ARITY:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: porta não suportada {instruction.name!r}; "
            f"suportadas={sorted(SUPPORTED_GATES)}"
        )
    expected_targets, expected_params = _GATE_ARITY[instruction.name]
    if len(instruction.targets) != expected_targets:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: porta {instruction.name} exige {expected_targets} qubit(s), "
            f"obtido {len(instruction.targets)}"
        )
    if len(instruction.params) != expected_params:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: porta {instruction.name} exige {expected_params} parâmetro(s), "
            f"obtido {len(instruction.params)}"
        )
    seen: set[int] = set()
    for q in instruction.targets:
        if isinstance(q, bool) or not isinstance(q, int) or q < 0 or q >= num_qubits:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: índice de qubit inválido {q!r} para circuito de {num_qubits} qubit(s)"
            )
        if q in seen:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: qubit duplicado {q} na instrução {instruction.name}{instruction.targets}"
            )
        seen.add(q)
    for p in instruction.params:
        _validate_angle(p, f"{instruction.name}.param")


def _is_non_placeholder_sha256(digest: Any) -> bool:
    if not isinstance(digest, str) or not _HEX_64_RE.fullmatch(digest):
        return False
    if len(set(digest)) == 1:
        return False
    if digest.startswith("deadbeef") and digest.endswith("deadbeef"):
        return False
    return True


def _is_valid_rfc3339(ts: Any) -> bool:
    return isinstance(ts, str) and bool(_RFC3339_RE.fullmatch(ts))


def _default_utc_timestamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _single_qubit_matrix(name: str, params: tuple[float, ...]) -> np.ndarray:
    if name in _FIXED_SINGLE_QUBIT_GATES:
        return _FIXED_SINGLE_QUBIT_GATES[name]
    theta = params[0]
    if name == "P":
        return np.array(
            [[1.0, 0.0], [0.0, complex(math.cos(theta), math.sin(theta))]],
            dtype=np.complex128,
        )
    half = 0.5 * theta
    c = math.cos(half)
    s = math.sin(half)
    if name == "Rx":
        return np.array([[c, -1.0j * s], [-1.0j * s, c]], dtype=np.complex128)
    if name == "Ry":
        return np.array([[c, -s], [s, c]], dtype=np.complex128)
    if name == "Rz":
        return np.array(
            [[complex(c, -s), 0.0], [0.0, complex(c, s)]],
            dtype=np.complex128,
        )
    raise StatevectorOracleError(f"FAIL_CLOSED: porta de 1 qubit desconhecida: {name!r}")


def _reduced_density_matrix(statevector: np.ndarray, num_qubits: int, qubit: int) -> np.ndarray:
    if isinstance(qubit, bool) or not isinstance(qubit, int) or qubit < 0 or qubit >= num_qubits:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: qubit inválido {qubit!r} para circuito de {num_qubits} qubit(s)"
        )
    axis = num_qubits - 1 - qubit
    tensor = statevector.reshape((2,) * num_qubits)
    moved = np.moveaxis(tensor, axis, 0).reshape(2, -1)
    return moved @ moved.conj().T


def _bloch_from_rho(rho: np.ndarray) -> BlochVector:
    x = float(np.real(np.trace(rho @ _PAULI_X)))
    y = float(np.real(np.trace(rho @ _PAULI_Y)))
    z = float(np.real(np.trace(rho @ _PAULI_Z)))
    return BlochVector(x=x, y=y, z=z)


def _validate_pauli_hamiltonian(
    hamiltonian: Sequence[tuple[str, float]],
) -> tuple[tuple[tuple[str, float], ...], int]:
    if isinstance(hamiltonian, str | bytes) or not isinstance(hamiltonian, Sequence):
        raise StatevectorOracleError(
            "FAIL_CLOSED: hamiltonian deve ser sequência não vazia de tuplas (pauli_str, coeff)."
        )
    if len(hamiltonian) == 0:
        raise StatevectorOracleError("FAIL_CLOSED: hamiltonian não pode ser vazio.")

    validated: list[tuple[str, float]] = []
    num_qubits: int | None = None
    for idx, term in enumerate(hamiltonian):
        if isinstance(term, str | bytes) or not isinstance(term, Sequence) or len(term) != 2:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: termo #{idx} do hamiltoniano deve ser par (pauli_str, coeff)."
            )
        pauli_str, coeff = term[0], term[1]
        if not isinstance(pauli_str, str) or not pauli_str:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: pauli_str inválida no termo #{idx}: {pauli_str!r}"
            )
        if any(ch not in _PAULI_MATRICES for ch in pauli_str):
            raise StatevectorOracleError(
                f"FAIL_CLOSED: string de Pauli deve conter apenas I/X/Y/Z, obtido {pauli_str!r}"
            )
        if num_qubits is None:
            num_qubits = len(pauli_str)
            if num_qubits > MAX_ORACLE_QUBITS:
                raise StatevectorOracleError(
                    f"FAIL_CLOSED: hamiltoniano com {num_qubits} qubits excede o limite ({MAX_ORACLE_QUBITS})"
                )
        elif len(pauli_str) != num_qubits:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: comprimento inconsistente no termo #{idx} "
                f"({len(pauli_str)} vs {num_qubits} qubits)"
            )
        validated_coeff = _validate_angle(coeff, f"hamiltonian[{idx}].coeff")
        validated.append((pauli_str, validated_coeff))

    if num_qubits is None:  # pragma: no cover - protegido por len(hamiltonian) == 0
        raise StatevectorOracleError("FAIL_CLOSED: hamiltonian não pode ser vazio.")
    return tuple(validated), num_qubits


def _validate_maxcut_edges(
    edges: Sequence[tuple[int, int] | tuple[int, int, float]],
    num_qubits: int,
) -> tuple[tuple[int, int, float], ...]:
    n = _validate_positive_int(num_qubits, "num_qubits")
    if n < 2:
        raise StatevectorOracleError(f"FAIL_CLOSED: QAOA MaxCut exige num_qubits >= 2, obtido {n}")
    if n > MAX_ORACLE_QUBITS:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: num_qubits={n} excede o limite seguro do oráculo ({MAX_ORACLE_QUBITS})"
        )
    if isinstance(edges, str | bytes) or not isinstance(edges, Sequence) or len(edges) == 0:
        raise StatevectorOracleError(
            "FAIL_CLOSED: edges deve ser sequência não vazia de arestas (u, v) ou (u, v, peso)."
        )

    validated: list[tuple[int, int, float]] = []
    for idx, edge in enumerate(edges):
        if (
            isinstance(edge, str | bytes)
            or not isinstance(edge, Sequence)
            or len(edge) not in (2, 3)
        ):
            raise StatevectorOracleError(
                f"FAIL_CLOSED: aresta #{idx} deve ter formato (u, v) ou (u, v, peso), obtido {edge!r}"
            )
        u, v = edge[0], edge[1]
        for label, vertex in (("u", u), ("v", v)):
            if isinstance(vertex, bool) or not isinstance(vertex, int) or vertex < 0 or vertex >= n:
                raise StatevectorOracleError(
                    f"FAIL_CLOSED: vértice {label}={vertex!r} inválido na aresta #{idx} para {n} qubits"
                )
        if u == v:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: auto-laço ({u}, {v}) proibido no grafo MaxCut (aresta #{idx})"
            )
        weight = 1.0 if len(edge) == 2 else _validate_angle(edge[2], f"edges[{idx}].weight")
        if weight <= 0.0:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: peso da aresta #{idx} deve ser > 0, obtido {weight!r}"
            )
        validated.append((u, v, weight))
    return tuple(validated)


def _validate_param_vector(
    values: Sequence[float],
    expected_len: int,
    label: str,
) -> tuple[float, ...]:
    if isinstance(values, str | bytes) or not isinstance(values, Sequence):
        raise StatevectorOracleError(
            f"FAIL_CLOSED: {label} deve ser sequência numérica de comprimento {expected_len}."
        )
    if len(values) != expected_len:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: {label} exige {expected_len} parâmetro(s), obtido {len(values)}"
        )
    return tuple(_validate_angle(val, f"{label}[{i}]") for i, val in enumerate(values))


def _pauli_expectation(
    statevector: np.ndarray,
    num_qubits: int,
    hamiltonian: Sequence[tuple[str, float]],
) -> float:
    """Calcula exatamente ``<psi|H|psi>`` em NumPy puro (convenção MSB->LSB compatível com Qiskit)."""
    psi_tensor = statevector.reshape((2,) * num_qubits)
    energy = 0.0
    for pauli_str, coeff in hamiltonian:
        term_tensor = psi_tensor
        for axis, pauli_char in enumerate(pauli_str):
            if pauli_char == "I":
                continue
            mat = _PAULI_MATRICES[pauli_char]
            term_tensor = np.moveaxis(
                np.tensordot(mat, term_tensor, axes=([1], [axis])),
                0,
                axis,
            )
        expectation = complex(np.vdot(statevector, term_tensor.reshape(-1)))
        energy += coeff * float(np.real(expectation))
    return float(energy)


def _exact_hamiltonian_ground_energy(
    num_qubits: int,
    hamiltonian: Sequence[tuple[str, float]],
) -> float | None:
    """Calcula o menor autovalor exato de ``H`` por diagonalização densa (até 10 qubits)."""
    if num_qubits > _MAX_EXACT_DIAG_QUBITS:
        return None
    dim = 1 << num_qubits
    h_mat = np.zeros((dim, dim), dtype=np.complex128)
    for pauli_str, coeff in hamiltonian:
        term_mat = np.array([[1.0 + 0.0j]], dtype=np.complex128)
        for pauli_char in pauli_str:
            term_mat = np.kron(term_mat, _PAULI_MATRICES[pauli_char])
        h_mat += coeff * term_mat
    eigenvalues = np.linalg.eigvalsh(h_mat)
    return float(np.real(eigenvalues[0]))


def _maxcut_values_vector(
    num_qubits: int,
    edges: Sequence[tuple[int, int, float]],
) -> np.ndarray:
    """Retorna vetor com o valor do corte MaxCut para cada bitstring de ``0`` a ``2^n - 1``."""
    indices = np.arange(1 << num_qubits, dtype=np.int64)
    cuts = np.zeros(1 << num_qubits, dtype=np.float64)
    for u, v, weight in edges:
        bit_u = (indices >> u) & 1
        bit_v = (indices >> v) & 1
        cuts += weight * (bit_u ^ bit_v)
    return cuts


def _bfgs_minimize(
    objective: Callable[[np.ndarray], float],
    x0: np.ndarray,
    *,
    max_iterations: int,
    grad_fn: Callable[[np.ndarray], np.ndarray] | None = None,
    tol: float = 1e-8,
    fd_eps: float = 1e-6,
) -> tuple[np.ndarray, float, int, bool]:
    """Minimizador determinístico BFGS com busca linear de Armijo em NumPy puro."""
    x = np.array(x0, dtype=np.float64, copy=True)
    dim = x.size

    def _compute_grad(point: np.ndarray) -> np.ndarray:
        if grad_fn is not None:
            return grad_fn(point)
        grad = np.zeros(dim, dtype=np.float64)
        for i in range(dim):
            xp = point.copy()
            xm = point.copy()
            xp[i] += fd_eps
            xm[i] -= fd_eps
            grad[i] = (objective(xp) - objective(xm)) / (2.0 * fd_eps)
        return grad

    fx = float(objective(x))
    g = _compute_grad(x)
    inv_hess = np.eye(dim, dtype=np.float64)

    if float(np.linalg.norm(g)) <= tol:
        return x, fx, 0, True

    converged = False
    iterations = 0
    for step in range(1, max_iterations + 1):
        iterations = step
        direction = -(inv_hess @ g)
        slope = float(np.dot(g, direction))
        if not math.isfinite(slope) or slope >= 0.0:
            inv_hess = np.eye(dim, dtype=np.float64)
            direction = -g
            slope = float(np.dot(g, direction))
            if slope >= 0.0:
                break

        alpha = 1.0
        accepted = False
        x_next = x
        f_next = fx
        for _ in range(25):
            cand_x = x + alpha * direction
            cand_f = float(objective(cand_x))
            if math.isfinite(cand_f) and cand_f <= fx + 1e-4 * alpha * slope:
                x_next = cand_x
                f_next = cand_f
                accepted = True
                break
            alpha *= 0.5

        if not accepted:
            break

        g_next = _compute_grad(x_next)
        s = x_next - x
        y = g_next - g
        sy = float(np.dot(s, y))

        x = x_next
        fx = f_next
        g = g_next

        if float(np.linalg.norm(g)) <= tol:
            converged = True
            break

        if sy > 1e-12:
            rho = 1.0 / sy
            identity = np.eye(dim, dtype=np.float64)
            left = identity - rho * np.outer(s, y)
            right = identity - rho * np.outer(y, s)
            inv_hess = left @ inv_hess @ right + rho * np.outer(s, s)

    return x, fx, iterations, converged


@dataclass(frozen=True, slots=True)
class GateInstruction:
    """Instrução imutável de porta quântica sobre índices de qubits (LSB-first)."""

    name: str
    targets: tuple[int, ...]
    params: tuple[float, ...] = ()

    def __post_init__(self) -> None:
        if self.name not in _GATE_ARITY:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: porta não suportada {self.name!r}; "
                f"suportadas={sorted(SUPPORTED_GATES)}"
            )
        expected_targets, expected_params = _GATE_ARITY[self.name]
        if len(self.targets) != expected_targets:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: porta {self.name} exige {expected_targets} qubit(s), "
                f"obtido {len(self.targets)}"
            )
        if len(self.params) != expected_params:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: porta {self.name} exige {expected_params} parâmetro(s), "
                f"obtido {len(self.params)}"
            )
        for p in self.params:
            _validate_angle(p, f"{self.name}.param")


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

    def __post_init__(self) -> None:
        n = _validate_positive_int(self.num_qubits, "num_qubits")
        if n > MAX_ORACLE_QUBITS:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: num_qubits={n} excede o limite seguro do oráculo ({MAX_ORACLE_QUBITS})"
            )
        if not isinstance(self.name, str) or not self.name.strip():
            raise StatevectorOracleError("FAIL_CLOSED: nome do circuito não pode ser vazio.")
        for inst in self.instructions:
            if not isinstance(inst, GateInstruction):
                raise StatevectorOracleError(
                    f"FAIL_CLOSED: instrução deve ser GateInstruction, obtido {type(inst).__name__}"
                )
            _validate_instruction(inst, n)

    def with_gate(
        self,
        name: str,
        targets: tuple[int, ...] | int,
        params: tuple[float, ...] | float = (),
    ) -> CircuitSpec:
        """Retorna novo ``CircuitSpec`` com a porta anexada ao final."""
        norm_targets = (
            (targets,) if isinstance(targets, int) and not isinstance(targets, bool) else targets
        )
        if not isinstance(norm_targets, tuple):
            raise StatevectorOracleError(
                f"FAIL_CLOSED: targets deve ser int ou tuple[int, ...], obtido {targets!r}"
            )
        norm_params: tuple[float, ...]
        if isinstance(params, int | float) and not isinstance(params, bool):
            norm_params = (float(params),)
        elif isinstance(params, tuple):
            norm_params = tuple(_validate_angle(p, f"{name}.param") for p in params)
        else:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: params deve ser float ou tuple[float, ...], obtido {params!r}"
            )
        inst = GateInstruction(name=name, targets=norm_targets, params=norm_params)
        return CircuitSpec(
            num_qubits=self.num_qubits,
            instructions=(*self.instructions, inst),
            name=self.name,
        )

    def compose(self, other: CircuitSpec, *, name: str | None = None) -> CircuitSpec:
        """Compõe sequencialmente dois circuitos compatíveis sem mutação."""
        if not isinstance(other, CircuitSpec):
            raise StatevectorOracleError("FAIL_CLOSED: compose exige outro CircuitSpec.")
        if self.num_qubits != other.num_qubits:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: composição incompatível ({self.num_qubits} vs {other.num_qubits} qubits)"
            )
        composed_name = name if name is not None else f"{self.name}__{other.name}"
        return CircuitSpec(
            num_qubits=self.num_qubits,
            instructions=(*self.instructions, *other.instructions),
            name=composed_name,
        )

    def to_openqasm3(self) -> str:
        """Serializa o circuito em OpenQASM 3 canônico sem dependência de Qiskit."""
        lines = [
            "OPENQASM 3.0;",
            'include "stdgates.inc";',
            f"// circuit: {self.name}",
            f"qubit[{self.num_qubits}] q;",
            f"bit[{self.num_qubits}] c;",
        ]
        for inst in self.instructions:
            qasm_name = _QASM3_GATE_MAP[inst.name]
            qargs = ", ".join(f"q[{q}]" for q in inst.targets)
            if inst.params:
                pargs = ", ".join(f"{p:.12g}" for p in inst.params)
                lines.append(f"{qasm_name}({pargs}) {qargs};")
            else:
                lines.append(f"{qasm_name} {qargs};")
        lines.append("c = measure q;")
        return "\n".join(lines) + "\n"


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
        signer_id: str | None = None,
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

    def run_vqe_benchmark(
        self,
        *,
        hamiltonian: Sequence[tuple[str, float]] | None = None,
        layers: int = 1,
        initial_params: Sequence[float] | None = None,
        max_iterations: int = 64,
        shots: int = 4096,
        seed: int = 42,
        signed_at: str | None = None,
    ) -> CatalogBenchmarkResult:
        """Executa o benchmark variacional VQE (deprecado: use ``NumpyVariationalBenchmarks.run_vqe_benchmark``).

        .. deprecated::
            Assinatura mantida apenas como shim de compatibilidade temporária;
            novos consumidores devem utilizar ``arkhe_quantum_validator.variational_benchmarks.NumpyVariationalBenchmarks``.
        """
        ...

    def run_qaoa_benchmark(
        self,
        *,
        num_qubits: int = 4,
        edges: Sequence[tuple[int, int] | tuple[int, int, float]] | None = None,
        p: int = 2,
        initial_gammas: Sequence[float] | None = None,
        initial_betas: Sequence[float] | None = None,
        max_iterations: int = 64,
        shots: int = 4096,
        seed: int = 42,
        signed_at: str | None = None,
    ) -> CatalogBenchmarkResult:
        """Executa o benchmark QAOA MaxCut (deprecado: use ``NumpyVariationalBenchmarks.run_qaoa_maxcut_benchmark``).

        .. deprecated::
            Assinatura mantida apenas como shim de compatibilidade temporária;
            novos consumidores devem utilizar ``arkhe_quantum_validator.variational_benchmarks.NumpyVariationalBenchmarks``.
        """
        ...


def compute_oracle_provenance_payload_sha256(envelope: Mapping[str, Any]) -> str:
    """Calcula SHA-256 canônico dos 12 metadados de proveniência (paridade Rust/Python)."""
    metadata = {
        "authority_eligible": envelope["authority_eligible"],
        "backend_name": envelope["backend_name"],
        "calibration_timestamp": envelope["calibration_timestamp"],
        "circuit_hash": envelope["circuit_hash"],
        "circuit_ir_format": envelope["circuit_ir_format"],
        "execution_regime": envelope["execution_regime"],
        "noise_model_applied": envelope["noise_model_applied"],
        "provider": envelope["provider"],
        "schema_version": envelope["schema_version"],
        "sdk_version": envelope["sdk_version"],
        "seed": envelope["seed"],
        "shots": envelope["shots"],
    }
    canonical = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def validate_oracle_envelope(envelope: Mapping[str, Any]) -> dict[str, Any]:
    """Valida fail-closed todos os invariantes do envelope emitido pelo oráculo."""
    if not isinstance(envelope, Mapping):
        raise StatevectorOracleError("FAIL_CLOSED: envelope deve ser um objeto JSON/Mapping.")

    keys = set(envelope.keys())
    missing = _REQUIRED_ENVELOPE_KEYS - keys
    extra = keys - _REQUIRED_ENVELOPE_KEYS
    if missing:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: campos obrigatórios ausentes no envelope: {sorted(missing)}"
        )
    if extra:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: campos desconhecidos rejeitados (additionalProperties=false): {sorted(extra)}"
        )

    if envelope["schema_version"] != QUANTUM_ENVELOPE_SCHEMA_VERSION:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: schema_version não suportada: {envelope['schema_version']!r}"
        )

    regime = envelope["execution_regime"]
    if not isinstance(regime, str) or regime not in VALID_EXECUTION_REGIMES:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: execution_regime ausente ou inválido: {regime!r}"
        )

    if envelope["authority_eligible"] is not False:
        raise StatevectorOracleError(
            "FAIL_CLOSED: authority_eligible deve ser estritamente booleano false."
        )

    provider = envelope["provider"]
    if not isinstance(provider, str) or provider not in VALID_PROVIDERS:
        raise StatevectorOracleError(f"FAIL_CLOSED: provider inválido: {provider!r}")
    if provider not in _REGIME_ALLOWED_PROVIDERS[regime]:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: provider {provider!r} incompatível com execution_regime {regime!r}"
        )

    for text_field in ("backend_name", "sdk_version"):
        val = envelope[text_field]
        if not isinstance(val, str) or not val.strip():
            raise StatevectorOracleError(
                f"FAIL_CLOSED: campo {text_field!r} obrigatório e não vazio."
            )

    ir_format = envelope["circuit_ir_format"]
    if not isinstance(ir_format, str) or ir_format not in VALID_CIRCUIT_IR_FORMATS:
        raise StatevectorOracleError(f"FAIL_CLOSED: circuit_ir_format inválido: {ir_format!r}")

    if not _is_non_placeholder_sha256(envelope["circuit_hash"]):
        raise StatevectorOracleError(
            f"FAIL_CLOSED: circuit_hash inválido ou placeholder: {envelope['circuit_hash']!r}"
        )

    _validate_seed(envelope["seed"])
    _validate_positive_int(envelope["shots"], "shots")

    noise_applied = envelope["noise_model_applied"]
    if not isinstance(noise_applied, bool):
        raise StatevectorOracleError("FAIL_CLOSED: noise_model_applied deve ser booleano.")
    expected_noise = regime != "local_aer_ideal"
    if noise_applied is not expected_noise:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: noise_model_applied={noise_applied} inválido para {regime!r}"
        )

    cal_ts = envelope["calibration_timestamp"]
    if expected_noise:
        if not _is_valid_rfc3339(cal_ts):
            raise StatevectorOracleError(
                f"FAIL_CLOSED: calibration_timestamp RFC 3339 obrigatório para {regime!r}"
            )
    elif cal_ts is not None and not _is_valid_rfc3339(cal_ts):
        raise StatevectorOracleError(
            f"FAIL_CLOSED: calibration_timestamp fora do formato RFC 3339: {cal_ts!r}"
        )

    sig = envelope["provenance_signature"]
    if not isinstance(sig, Mapping) or set(sig.keys()) != _REQUIRED_SIGNATURE_KEYS:
        raise StatevectorOracleError("FAIL_CLOSED: bloco provenance_signature malformado.")
    if sig["algorithm"] not in VALID_SIGNATURE_ALGORITHMS:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: algoritmo de assinatura inválido: {sig['algorithm']!r}"
        )
    if not isinstance(sig["signer_id"], str) or not sig["signer_id"].strip():
        raise StatevectorOracleError("FAIL_CLOSED: provenance_signature.signer_id vazio.")
    if not _is_valid_rfc3339(sig["signed_at"]):
        raise StatevectorOracleError(
            f"FAIL_CLOSED: provenance_signature.signed_at inválido: {sig['signed_at']!r}"
        )
    if not _is_non_placeholder_sha256(sig["payload_sha256"]):
        raise StatevectorOracleError("FAIL_CLOSED: provenance_signature.payload_sha256 inválido.")
    if not isinstance(sig["signature_hex"], str) or not _HEX_SIG_RE.fullmatch(sig["signature_hex"]):
        raise StatevectorOracleError("FAIL_CLOSED: provenance_signature.signature_hex inválido.")

    expected_digest = compute_oracle_provenance_payload_sha256(envelope)
    if sig["payload_sha256"] != expected_digest:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: payload_sha256 divergente (esperado {expected_digest}, "
            f"obtido {sig['payload_sha256']})"
        )
    if sig["algorithm"] == "sha256-envelope-digest-v1" and sig["signature_hex"] != expected_digest:
        raise StatevectorOracleError(
            "FAIL_CLOSED: signature_hex deve coincidir com payload_sha256 em sha256-envelope-digest-v1"
        )

    if not isinstance(envelope["payload"], Mapping):
        raise StatevectorOracleError("FAIL_CLOSED: payload deve ser um objeto JSON/Mapping.")

    return dict(envelope)


def build_oracle_envelope(
    *,
    circuit: CircuitSpec | None = None,
    openqasm3_source: str | None = None,
    seed: int | None,
    shots: int,
    execution_regime: str = ORACLE_EXECUTION_REGIME,
    provider: str = ORACLE_PROVIDER,
    backend_name: str = ORACLE_BACKEND_NAME,
    sdk_version: str | None = None,
    authority_eligible: bool = False,
    signer_id: str = ORACLE_SIGNER_ID,
    signed_at: str | None = None,
    payload: Mapping[str, Any] | None = None,
) -> ProvenanceEnvelope:
    """Constrói e valida fail-closed o envelope ``quantum-execution-envelope.schema.json``."""
    if (circuit is None) == (openqasm3_source is None):
        raise StatevectorOracleError(
            "FAIL_CLOSED: informe exatamente um entre 'circuit' (CircuitSpec) ou 'openqasm3_source'."
        )
    if authority_eligible is not False:
        raise StatevectorOracleError(
            "FAIL_CLOSED: authority_eligible != false é proibido; resultados do simulador "
            "nunca constituem autoridade de execução."
        )
    if execution_regime != ORACLE_EXECUTION_REGIME:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: o envelope ideal opera exclusivamente em "
            f"{ORACLE_EXECUTION_REGIME!r}, obtido {execution_regime!r}"
        )

    validated_seed = _validate_seed(seed)
    validated_shots = _validate_positive_int(shots, "shots")
    if not isinstance(signer_id, str) or not signer_id.strip():
        raise StatevectorOracleError("FAIL_CLOSED: signer_id obrigatório e não vazio.")

    merged_payload: dict[str, Any] = dict(payload) if payload is not None else {}
    if circuit is not None:
        if not isinstance(circuit, CircuitSpec):
            raise StatevectorOracleError("FAIL_CLOSED: circuit deve ser um CircuitSpec válido.")
        openqasm3 = circuit.to_openqasm3()
        resolved_sdk_version = (
            sdk_version
            if sdk_version is not None
            else f"arkhe-numpy-statevector-oracle=={ORACLE_ENGINE_VERSION};numpy=={np.__version__}"
        )
        merged_payload.setdefault("oracle_engine", "pure_numpy_linear_algebra")
        merged_payload.setdefault("qiskit_dependency_in_engine", False)
        merged_payload.setdefault("circuit_name", circuit.name)
        merged_payload.setdefault("num_qubits", circuit.num_qubits)
        merged_payload.setdefault("gate_count", len(circuit.instructions))
    else:
        if not isinstance(openqasm3_source, str) or not openqasm3_source.strip():
            raise StatevectorOracleError(
                "FAIL_CLOSED: openqasm3_source deve ser uma string OpenQASM 3 não vazia."
            )
        if not isinstance(sdk_version, str) or not sdk_version.strip():
            raise StatevectorOracleError(
                "FAIL_CLOSED: sdk_version obrigatório e não vazio ao usar openqasm3_source."
            )
        openqasm3 = openqasm3_source
        resolved_sdk_version = sdk_version

    circuit_hash = hashlib.sha256(openqasm3.encode("utf-8")).hexdigest()
    resolved_signed_at = signed_at if signed_at is not None else _default_utc_timestamp()

    envelope: dict[str, Any] = {
        "schema_version": QUANTUM_ENVELOPE_SCHEMA_VERSION,
        "execution_regime": ORACLE_EXECUTION_REGIME,
        "provider": provider,
        "backend_name": backend_name,
        "sdk_version": resolved_sdk_version,
        "circuit_ir_format": ORACLE_CIRCUIT_IR_FORMAT,
        "circuit_hash": circuit_hash,
        "seed": validated_seed,
        "shots": validated_shots,
        "calibration_timestamp": None,
        "noise_model_applied": False,
        "authority_eligible": False,
        "provenance_signature": {
            "algorithm": "sha256-envelope-digest-v1",
            "payload_sha256": "",
            "signature_hex": "",
            "signer_id": signer_id,
            "signed_at": resolved_signed_at,
        },
        "payload": merged_payload,
    }

    digest = compute_oracle_provenance_payload_sha256(envelope)
    envelope["provenance_signature"]["payload_sha256"] = digest
    envelope["provenance_signature"]["signature_hex"] = digest

    validated = validate_oracle_envelope(envelope)
    return ProvenanceEnvelope(
        envelope=validated,
        openqasm3=openqasm3,
        circuit_hash=circuit_hash,
        payload_sha256=digest,
    )


def build_bloch_circuit(*, theta: float = 0.0, phi: float = 0.0) -> CircuitSpec:
    """Constrói circuito de 1 qubit preparando ``Rz(phi) Ry(theta) |0>``."""
    t = _validate_angle(theta, "theta")
    p = _validate_angle(phi, "phi")
    return CircuitSpec(
        num_qubits=1,
        instructions=(
            GateInstruction("Ry", (0,), (t,)),
            GateInstruction("Rz", (0,), (p,)),
        ),
        name="bloch_sphere_state",
    )


def build_qrng_circuit(*, num_qubits: int = 1) -> CircuitSpec:
    """Constrói circuito QRNG ``H^{otimes n} |0^n>``."""
    n = _validate_positive_int(num_qubits, "num_qubits")
    return CircuitSpec(
        num_qubits=n,
        instructions=tuple(GateInstruction("H", (q,)) for q in range(n)),
        name=f"qrng_{n}q",
    )


def build_teleportation_circuit(*, theta: float = 1.1, phi: float = 0.7) -> CircuitSpec:
    """Constrói circuito de Teletransporte Quântico de 3 qubits com correção coerente.

    - ``q[0]``: estado arbitrário de Alice ``|psi> = Rz(phi) Ry(theta) |0>``.
    - ``q[1], q[2]``: par de Bell compartilhado entre Alice e Bob.
    - Correção coerente via princípio da medição adiada (``CX(1, 2)``, ``CZ(0, 2)``)
      transfere exatamente ``|psi>`` para o qubit ``q[2]`` de Bob.
    """
    t = _validate_angle(theta, "theta")
    p = _validate_angle(phi, "phi")
    return CircuitSpec(
        num_qubits=3,
        instructions=(
            # 1. Preparação do estado arbitrário |psi> em q[0]
            GateInstruction("Ry", (0,), (t,)),
            GateInstruction("Rz", (0,), (p,)),
            # 2. Emaranhamento do par de Bell em (q[1], q[2])
            GateInstruction("H", (1,)),
            GateInstruction("CX", (1, 2)),
            # 3. Rotação na base de Bell por Alice em (q[0], q[1])
            GateInstruction("CX", (0, 1)),
            GateInstruction("H", (0,)),
            # 4. Correção coerente em Bob (q[2]) — princípio da medição adiada
            GateInstruction("CX", (1, 2)),
            GateInstruction("CZ", (0, 2)),
        ),
        name="quantum_teleportation_3q",
    )


def build_qft_circuit(*, num_qubits: int = 3, basis_state: str | None = None) -> CircuitSpec:
    """Constrói circuito QFT (LSB-first compatível com Qiskit) com estado inicial opcional."""
    n = _validate_positive_int(num_qubits, "num_qubits")
    instructions: list[GateInstruction] = []

    if basis_state is not None:
        if (
            not isinstance(basis_state, str)
            or len(basis_state) != n
            or any(bit not in ("0", "1") for bit in basis_state)
        ):
            raise StatevectorOracleError(
                f"FAIL_CLOSED: basis_state deve ser bitstring binária de comprimento {n}, "
                f"obtido {basis_state!r}"
            )
        for qubit_idx, bit in enumerate(
            basis_state[::-1]
        ):  # LSB-first (q0 = bit menos significativo)
            if bit == "1":
                instructions.append(GateInstruction("X", (qubit_idx,)))

    for j in range(n - 1, -1, -1):
        instructions.append(GateInstruction("H", (j,)))
        for k in range(j - 1, -1, -1):
            angle = math.pi / (2 ** (j - k))
            instructions.append(GateInstruction("CP", (k, j), (angle,)))

    for i in range(n // 2):
        instructions.append(GateInstruction("SWAP", (i, n - 1 - i)))

    suffix = f"_{basis_state}" if basis_state is not None else ""
    return CircuitSpec(
        num_qubits=n,
        instructions=tuple(instructions),
        name=f"qft_{n}q{suffix}",
    )


def build_vqe_ansatz_circuit(
    *,
    num_qubits: int = 2,
    params: Sequence[float],
    layers: int = 1,
) -> CircuitSpec:
    """Constrói ansatz ``RealAmplitudes`` (``Ry`` + emaranhamento linear ``CX``) para VQE."""
    n = _validate_positive_int(num_qubits, "num_qubits")
    if n > MAX_ORACLE_QUBITS:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: num_qubits={n} excede o limite seguro do oráculo ({MAX_ORACLE_QUBITS})"
        )
    validated_layers = _validate_positive_int(layers, "layers")
    expected_params = n * (validated_layers + 1)
    validated_params = _validate_param_vector(params, expected_params, "params")

    instructions: list[GateInstruction] = []
    offset = 0
    for q in range(n):
        instructions.append(GateInstruction("Ry", (q,), (validated_params[offset],)))
        offset += 1

    for _ in range(validated_layers):
        for q in range(n - 1):
            instructions.append(GateInstruction("CX", (q, q + 1)))
        for q in range(n):
            instructions.append(GateInstruction("Ry", (q,), (validated_params[offset],)))
            offset += 1

    return CircuitSpec(
        num_qubits=n,
        instructions=tuple(instructions),
        name=f"vqe_ansatz_{n}q_l{validated_layers}",
    )


def build_qaoa_circuit(
    *,
    num_qubits: int = 4,
    edges: Sequence[tuple[int, int] | tuple[int, int, float]] | None = None,
    gammas: Sequence[float],
    betas: Sequence[float],
) -> CircuitSpec:
    """Constrói circuito QAOA MaxCut usando exclusivamente portas ``H``, ``CX``, ``Rz`` e ``Rx``."""
    resolved_edges = DEFAULT_QAOA_C4_EDGES if edges is None else edges
    validated_edges = _validate_maxcut_edges(resolved_edges, num_qubits)
    if isinstance(gammas, str | bytes) or not isinstance(gammas, Sequence) or len(gammas) == 0:
        raise StatevectorOracleError("FAIL_CLOSED: gammas deve ser sequência numérica não vazia.")
    p = len(gammas)
    validated_gammas = _validate_param_vector(gammas, p, "gammas")
    validated_betas = _validate_param_vector(betas, p, "betas")

    instructions: list[GateInstruction] = [GateInstruction("H", (q,)) for q in range(num_qubits)]
    for gamma, beta in zip(validated_gammas, validated_betas, strict=True):
        # Operador de custo exp(-i * gamma * sum(w_uv * Z_u Z_v / 2)) via decomposição RZZ
        for u, v, weight in validated_edges:
            instructions.append(GateInstruction("CX", (u, v)))
            instructions.append(GateInstruction("Rz", (v,), (gamma * weight,)))
            instructions.append(GateInstruction("CX", (u, v)))
        # Operador misturador exp(-i * beta * sum(X_q))
        for q in range(num_qubits):
            instructions.append(GateInstruction("Rx", (q,), (2.0 * beta,)))

    return CircuitSpec(
        num_qubits=num_qubits,
        instructions=tuple(instructions),
        name=f"qaoa_maxcut_{num_qubits}q_p{p}",
    )


class NumpyStatevectorOracle:
    """Oráculo independente statevector em NumPy puro (zero dependência de Qiskit)."""

    def __init__(self, *, signer_id: str = ORACLE_SIGNER_ID) -> None:
        if not isinstance(signer_id, str) or not signer_id.strip():
            raise StatevectorOracleError("FAIL_CLOSED: signer_id não pode ser vazio.")
        self.signer_id = signer_id

    def simulate_statevector(self, circuit: CircuitSpec) -> np.ndarray:
        """Evolui ``|0...0>`` pelo circuito e retorna o vetor de estado complexo ``(2^n,)``."""
        if not isinstance(circuit, CircuitSpec):
            raise StatevectorOracleError("FAIL_CLOSED: circuit deve ser um CircuitSpec válido.")

        n = circuit.num_qubits
        state = np.zeros(1 << n, dtype=np.complex128)
        state[0] = 1.0 + 0.0j
        tensor = state.reshape((2,) * n)

        for inst in circuit.instructions:
            name = inst.name
            if name in ("I", "X", "Y", "Z", "H", "S", "T", "P", "Rx", "Ry", "Rz"):
                mat = _single_qubit_matrix(name, inst.params)
                axis = n - 1 - inst.targets[0]
                tensor = np.moveaxis(np.tensordot(mat, tensor, axes=([1], [axis])), 0, axis)
            elif name == "CX":
                ac = n - 1 - inst.targets[0]
                at = n - 1 - inst.targets[1]
                idx0: list[int | slice] = [slice(None)] * n
                idx1: list[int | slice] = [slice(None)] * n
                idx0[ac] = 1
                idx1[ac] = 1
                idx0[at] = 0
                idx1[at] = 1
                t0, t1 = tuple(idx0), tuple(idx1)
                tmp = tensor[t0].copy()
                tensor[t0] = tensor[t1]
                tensor[t1] = tmp
            elif name == "CZ":
                ac = n - 1 - inst.targets[0]
                at = n - 1 - inst.targets[1]
                idx: list[int | slice] = [slice(None)] * n
                idx[ac] = 1
                idx[at] = 1
                tensor[tuple(idx)] *= -1.0
            elif name == "CP":
                ac = n - 1 - inst.targets[0]
                at = n - 1 - inst.targets[1]
                theta = inst.params[0]
                phase = complex(math.cos(theta), math.sin(theta))
                idx = [slice(None)] * n
                idx[ac] = 1
                idx[at] = 1
                tensor[tuple(idx)] *= phase
            elif name == "SWAP":
                a0 = n - 1 - inst.targets[0]
                a1 = n - 1 - inst.targets[1]
                tensor = np.swapaxes(tensor, a0, a1).copy()
            elif name == "CCX":
                ac0 = n - 1 - inst.targets[0]
                ac1 = n - 1 - inst.targets[1]
                at = n - 1 - inst.targets[2]
                idx0 = [slice(None)] * n
                idx1 = [slice(None)] * n
                idx0[ac0] = 1
                idx0[ac1] = 1
                idx1[ac0] = 1
                idx1[ac1] = 1
                idx0[at] = 0
                idx1[at] = 1
                t0, t1 = tuple(idx0), tuple(idx1)
                tmp = tensor[t0].copy()
                tensor[t0] = tensor[t1]
                tensor[t1] = tmp
            else:  # pragma: no cover - protegido por _validate_instruction
                raise StatevectorOracleError(f"FAIL_CLOSED: porta não tratada: {name!r}")

        return np.ascontiguousarray(tensor.reshape(-1), dtype=np.complex128)

    def bloch_vector(self, circuit: CircuitSpec, qubit: int = 0) -> BlochVector:
        """Calcula o vetor de Bloch reduzido ``(x, y, z)`` do qubit especificado."""
        sv = self.simulate_statevector(circuit)
        rho = _reduced_density_matrix(sv, circuit.num_qubits, qubit)
        return _bloch_from_rho(rho)

    def sample(
        self,
        circuit: CircuitSpec,
        *,
        shots: int,
        seed: int,
    ) -> MeasurementOutcome:
        """Executa amostragem determinística pela regra de Born com ``seed`` pinada."""
        validated_shots = _validate_positive_int(shots, "shots")
        validated_seed = _validate_seed(seed)

        sv = self.simulate_statevector(circuit)
        probs_arr = np.abs(sv) ** 2
        total_prob = float(np.sum(probs_arr))
        if not math.isfinite(total_prob) or abs(total_prob - 1.0) > 1e-9:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: norma do statevector violada (soma de probabilidades={total_prob})"
            )
        probs_arr = probs_arr / total_prob

        rng = np.random.default_rng(validated_seed)
        draws = rng.multinomial(validated_shots, probs_arr)

        n = circuit.num_qubits
        counts: dict[str, int] = {}
        probabilities: dict[str, float] = {}
        for idx in range(len(probs_arr)):
            bitstring = format(idx, f"0{n}b")
            p_val = float(probs_arr[idx])
            if p_val > 0.0:
                probabilities[bitstring] = p_val
            c_val = int(draws[idx])
            if c_val > 0:
                counts[bitstring] = c_val

        return MeasurementOutcome(
            counts=counts,
            probabilities=probabilities,
            shots=validated_shots,
            seed=validated_seed,
            statevector=tuple(complex(amp) for amp in sv),
        )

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
        """Simula, amostra e emite envelope selado e validado fail-closed."""
        if authority_eligible is not False:
            raise StatevectorOracleError(
                "FAIL_CLOSED: authority_eligible != false é proibido no oráculo statevector."
            )
        if execution_regime != ORACLE_EXECUTION_REGIME:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: execution_regime inválido para o oráculo ideal: {execution_regime!r}"
            )

        outcome = self.sample(circuit, shots=shots, seed=seed)
        merged_payload: dict[str, Any] = dict(payload) if payload is not None else {}
        merged_payload.setdefault("counts", dict(outcome.counts))
        merged_payload.setdefault("counts_total", len(outcome.counts))

        provenance = build_oracle_envelope(
            circuit=circuit,
            seed=outcome.seed,
            shots=outcome.shots,
            execution_regime=execution_regime,
            authority_eligible=authority_eligible,
            signer_id=signer_id if signer_id is not None else self.signer_id,
            signed_at=signed_at,
            payload=merged_payload,
        )
        return outcome, provenance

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
        circuit = build_bloch_circuit(theta=theta, phi=phi)
        bloch = self.bloch_vector(circuit, qubit=0)
        metrics: dict[str, Any] = {
            "benchmark": "bloch_sphere_visualiser",
            "theta": float(theta),
            "phi": float(phi),
            "bloch_vector": bloch.to_dict(),
        }
        outcome, provenance = self.execute_with_envelope(
            circuit,
            shots=shots,
            seed=seed,
            signed_at=signed_at,
            payload=metrics,
        )
        return CatalogBenchmarkResult(
            benchmark_name="bloch_sphere_visualiser",
            circuit=circuit,
            outcome=outcome,
            provenance=provenance,
            metrics=metrics,
        )

    def run_qrng_benchmark(
        self,
        *,
        num_qubits: int = 1,
        shots: int = 4096,
        seed: int = 42,
        signed_at: str | None = None,
    ) -> CatalogBenchmarkResult:
        """Executa o benchmark de Gerador Quântico de Números Aleatórios (QRNG)."""
        circuit = build_qrng_circuit(num_qubits=num_qubits)
        outcome = self.sample(circuit, shots=shots, seed=seed)

        shannon_entropy = 0.0
        for count in outcome.counts.values():
            p = count / outcome.shots
            if p > 0.0:
                shannon_entropy -= p * math.log2(p)

        ideal_prob = 1.0 / (1 << num_qubits)
        max_abs_bias = max(
            abs((outcome.counts.get(format(i, f"0{num_qubits}b"), 0) / outcome.shots) - ideal_prob)
            for i in range(1 << num_qubits)
        )

        metrics: dict[str, Any] = {
            "benchmark": "qrng",
            "num_qubits": num_qubits,
            "shannon_entropy_bits": shannon_entropy,
            "ideal_entropy_bits": float(num_qubits),
            "max_abs_uniformity_bias": max_abs_bias,
        }
        provenance = build_oracle_envelope(
            circuit=circuit,
            seed=outcome.seed,
            shots=outcome.shots,
            signer_id=self.signer_id,
            signed_at=signed_at,
            payload={
                **metrics,
                "counts": dict(outcome.counts),
                "counts_total": len(outcome.counts),
            },
        )
        return CatalogBenchmarkResult(
            benchmark_name="qrng",
            circuit=circuit,
            outcome=outcome,
            provenance=provenance,
            metrics=metrics,
        )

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
        source_circuit = build_bloch_circuit(theta=theta, phi=phi)
        source_sv = self.simulate_statevector(source_circuit)
        source_bloch = _bloch_from_rho(_reduced_density_matrix(source_sv, 1, 0))

        teleport_circuit = build_teleportation_circuit(theta=theta, phi=phi)
        teleport_sv = self.simulate_statevector(teleport_circuit)
        bob_rho = _reduced_density_matrix(teleport_sv, 3, qubit=2)
        bob_bloch = _bloch_from_rho(bob_rho)

        fidelity = float(np.real(np.vdot(source_sv, bob_rho @ source_sv)))
        purity = float(np.real(np.trace(bob_rho @ bob_rho)))
        bloch_l2_error = math.sqrt(
            (source_bloch.x - bob_bloch.x) ** 2
            + (source_bloch.y - bob_bloch.y) ** 2
            + (source_bloch.z - bob_bloch.z) ** 2
        )

        metrics: dict[str, Any] = {
            "benchmark": "quantum_teleportation",
            "theta": float(theta),
            "phi": float(phi),
            "source_bloch": source_bloch.to_dict(),
            "bob_bloch": bob_bloch.to_dict(),
            "bob_fidelity": fidelity,
            "bob_purity": purity,
            "bloch_l2_error": bloch_l2_error,
        }
        outcome, provenance = self.execute_with_envelope(
            teleport_circuit,
            shots=shots,
            seed=seed,
            signed_at=signed_at,
            payload=metrics,
        )
        return CatalogBenchmarkResult(
            benchmark_name="quantum_teleportation",
            circuit=teleport_circuit,
            outcome=outcome,
            provenance=provenance,
            metrics=metrics,
        )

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
        circuit = build_qft_circuit(num_qubits=num_qubits, basis_state=basis_state)
        sv = self.simulate_statevector(circuit)
        probs = np.abs(sv) ** 2
        ideal_uniform = 1.0 / (1 << num_qubits)
        max_prob_deviation = float(np.max(np.abs(probs - ideal_uniform)))

        metrics: dict[str, Any] = {
            "benchmark": "qft",
            "num_qubits": num_qubits,
            "basis_state": basis_state if basis_state is not None else "0" * num_qubits,
            "max_uniform_amplitude_prob_deviation": max_prob_deviation,
        }
        outcome, provenance = self.execute_with_envelope(
            circuit,
            shots=shots,
            seed=seed,
            signed_at=signed_at,
            payload=metrics,
        )
        return CatalogBenchmarkResult(
            benchmark_name="qft",
            circuit=circuit,
            outcome=outcome,
            provenance=provenance,
            metrics=metrics,
        )

    def run_vqe_benchmark(
        self,
        *,
        hamiltonian: Sequence[tuple[str, float]] | None = None,
        layers: int = 1,
        initial_params: Sequence[float] | None = None,
        max_iterations: int = 64,
        shots: int = 4096,
        seed: int = 42,
        signed_at: str | None = None,
    ) -> CatalogBenchmarkResult:
        """Executa o benchmark variacional VQE em álgebra linear pura com NumPy.

        .. deprecated::
            Shim de compatibilidade temporária. Use
            ``arkhe_quantum_validator.variational_benchmarks.NumpyVariationalBenchmarks.run_vqe_benchmark``.
        """
        resolved_hamiltonian = DEFAULT_VQE_H2_HAMILTONIAN if hamiltonian is None else hamiltonian
        validated_hamiltonian, num_qubits = _validate_pauli_hamiltonian(resolved_hamiltonian)
        validated_layers = _validate_positive_int(layers, "layers")
        validated_max_iter = _validate_positive_int(max_iterations, "max_iterations")
        validated_shots = _validate_positive_int(shots, "shots")
        validated_seed = _validate_seed(seed)

        num_params = num_qubits * (validated_layers + 1)
        if initial_params is not None:
            x0 = np.array(
                _validate_param_vector(initial_params, num_params, "initial_params"),
                dtype=np.float64,
            )
        else:
            rng = np.random.default_rng(validated_seed)
            x0 = rng.uniform(-math.pi, math.pi, size=num_params)

        def _energy(params_vec: np.ndarray) -> float:
            circ = build_vqe_ansatz_circuit(
                num_qubits=num_qubits,
                params=tuple(float(v) for v in params_vec),
                layers=validated_layers,
            )
            sv = self.simulate_statevector(circ)
            return _pauli_expectation(sv, num_qubits, validated_hamiltonian)

        def _parameter_shift_grad(params_vec: np.ndarray) -> np.ndarray:
            grad = np.zeros(num_params, dtype=np.float64)
            shift = 0.5 * math.pi
            for idx in range(num_params):
                plus = params_vec.copy()
                minus = params_vec.copy()
                plus[idx] += shift
                minus[idx] -= shift
                grad[idx] = 0.5 * (_energy(plus) - _energy(minus))
            return grad

        initial_energy = _energy(x0)
        opt_params, opt_energy, iterations, converged = _bfgs_minimize(
            _energy,
            x0,
            max_iterations=validated_max_iter,
            grad_fn=_parameter_shift_grad,
            tol=1e-9,
        )

        exact_ground = _exact_hamiltonian_ground_energy(num_qubits, validated_hamiltonian)
        energy_error = abs(opt_energy - exact_ground) if exact_ground is not None else None
        variational_bound_ok = (
            bool(opt_energy >= exact_ground - 1e-9) if exact_ground is not None else True
        )

        optimal_circuit = build_vqe_ansatz_circuit(
            num_qubits=num_qubits,
            params=tuple(float(v) for v in opt_params),
            layers=validated_layers,
        )
        metrics: dict[str, Any] = {
            "benchmark": "vqe",
            "num_qubits": num_qubits,
            "layers": validated_layers,
            "num_parameters": num_params,
            "hamiltonian_terms": len(validated_hamiltonian),
            "initial_energy": initial_energy,
            "optimal_energy": opt_energy,
            "exact_ground_energy": exact_ground,
            "energy_error": energy_error,
            "variational_bound_satisfied": variational_bound_ok,
            "optimal_params": [float(v) for v in opt_params],
            "iterations": iterations,
            "converged": converged,
        }
        outcome, provenance = self.execute_with_envelope(
            optimal_circuit,
            shots=validated_shots,
            seed=validated_seed,
            signed_at=signed_at,
            payload=metrics,
        )
        return CatalogBenchmarkResult(
            benchmark_name="vqe",
            circuit=optimal_circuit,
            outcome=outcome,
            provenance=provenance,
            metrics=metrics,
        )

    def run_qaoa_benchmark(
        self,
        *,
        num_qubits: int = 4,
        edges: Sequence[tuple[int, int] | tuple[int, int, float]] | None = None,
        p: int = 2,
        initial_gammas: Sequence[float] | None = None,
        initial_betas: Sequence[float] | None = None,
        max_iterations: int = 64,
        shots: int = 4096,
        seed: int = 42,
        signed_at: str | None = None,
    ) -> CatalogBenchmarkResult:
        """Executa o benchmark QAOA MaxCut em álgebra linear pura com NumPy.

        .. deprecated::
            Shim de compatibilidade temporária. Use
            ``arkhe_quantum_validator.variational_benchmarks.NumpyVariationalBenchmarks.run_qaoa_maxcut_benchmark``.
        """
        resolved_edges = DEFAULT_QAOA_C4_EDGES if edges is None else edges
        validated_edges = _validate_maxcut_edges(resolved_edges, num_qubits)
        validated_p = _validate_positive_int(p, "p")
        validated_max_iter = _validate_positive_int(max_iterations, "max_iterations")
        validated_shots = _validate_positive_int(shots, "shots")
        validated_seed = _validate_seed(seed)

        if (initial_gammas is None) != (initial_betas is None):
            raise StatevectorOracleError(
                "FAIL_CLOSED: initial_gammas e initial_betas devem ser fornecidos juntos ou ambos omitidos."
            )

        cut_values = _maxcut_values_vector(num_qubits, validated_edges)
        optimal_cut = float(np.max(cut_values))

        def _neg_expected_cut(theta: np.ndarray) -> float:
            gammas = tuple(float(v) for v in theta[:validated_p])
            betas = tuple(float(v) for v in theta[validated_p:])
            circ = build_qaoa_circuit(
                num_qubits=num_qubits,
                edges=validated_edges,
                gammas=gammas,
                betas=betas,
            )
            sv = self.simulate_statevector(circ)
            probs = np.abs(sv) ** 2
            return -float(np.dot(probs, cut_values))

        starts: list[np.ndarray] = []
        if initial_gammas is not None and initial_betas is not None:
            g0 = _validate_param_vector(initial_gammas, validated_p, "initial_gammas")
            b0 = _validate_param_vector(initial_betas, validated_p, "initial_betas")
            starts.append(np.array([*g0, *b0], dtype=np.float64))
        else:
            # Inicialização determinística multi-start: rampa linear + sementes derivadas de seed
            ramp_gammas = [
                ((k + 1) / (validated_p + 1)) * (0.5 * math.pi) for k in range(validated_p)
            ]
            ramp_betas = [
                ((validated_p - k) / (validated_p + 1)) * (0.25 * math.pi)
                for k in range(validated_p)
            ]
            starts.append(np.array([*ramp_gammas, *ramp_betas], dtype=np.float64))
            rng = np.random.default_rng(validated_seed)
            for _ in range(3):
                g_rand = rng.uniform(0.1, math.pi, size=validated_p)
                b_rand = rng.uniform(0.1, 0.5 * math.pi, size=validated_p)
                starts.append(np.concatenate([g_rand, b_rand]))

        best_theta = starts[0]
        best_neg_cut = float("inf")
        best_iterations = 0
        best_converged = False
        for start_vec in starts:
            cand_theta, cand_neg_cut, cand_iter, cand_conv = _bfgs_minimize(
                _neg_expected_cut,
                start_vec,
                max_iterations=validated_max_iter,
                tol=1e-7,
            )
            if cand_neg_cut < best_neg_cut:
                best_theta = cand_theta
                best_neg_cut = cand_neg_cut
                best_iterations = cand_iter
                best_converged = cand_conv

        opt_gammas = tuple(float(v) for v in best_theta[:validated_p])
        opt_betas = tuple(float(v) for v in best_theta[validated_p:])
        optimal_circuit = build_qaoa_circuit(
            num_qubits=num_qubits,
            edges=validated_edges,
            gammas=opt_gammas,
            betas=opt_betas,
        )
        expected_cut = -best_neg_cut
        approx_ratio = expected_cut / optimal_cut if optimal_cut > 0.0 else 1.0

        outcome = self.sample(optimal_circuit, shots=validated_shots, seed=validated_seed)
        sampled_expected_cut = 0.0
        best_bitstring = ""
        best_bitstring_cut = -1.0
        for bitstring, count in outcome.counts.items():
            idx = int(bitstring, 2)
            cut_val = float(cut_values[idx])
            sampled_expected_cut += (count / outcome.shots) * cut_val
            if cut_val > best_bitstring_cut or (
                cut_val == best_bitstring_cut and (not best_bitstring or bitstring < best_bitstring)
            ):
                best_bitstring_cut = cut_val
                best_bitstring = bitstring

        sampled_approx_ratio = sampled_expected_cut / optimal_cut if optimal_cut > 0.0 else 1.0
        metrics: dict[str, Any] = {
            "benchmark": "qaoa_maxcut",
            "num_qubits": num_qubits,
            "p": validated_p,
            "num_edges": len(validated_edges),
            "gammas": list(opt_gammas),
            "betas": list(opt_betas),
            "expected_cut": expected_cut,
            "sampled_expected_cut": sampled_expected_cut,
            "optimal_cut": optimal_cut,
            "approximation_ratio": approx_ratio,
            "sampled_approximation_ratio": sampled_approx_ratio,
            "best_bitstring": best_bitstring,
            "best_bitstring_cut": best_bitstring_cut,
            "iterations": best_iterations,
            "converged": best_converged,
        }
        provenance = build_oracle_envelope(
            circuit=optimal_circuit,
            seed=outcome.seed,
            shots=outcome.shots,
            signer_id=self.signer_id,
            signed_at=signed_at,
            payload={
                **metrics,
                "counts": dict(outcome.counts),
                "counts_total": len(outcome.counts),
            },
        )
        return CatalogBenchmarkResult(
            benchmark_name="qaoa_maxcut",
            circuit=optimal_circuit,
            outcome=outcome,
            provenance=provenance,
            metrics=metrics,
        )


__all__ = [
    "BlochVector",
    "CatalogBenchmarkResult",
    "CircuitSpec",
    "DEFAULT_QAOA_C4_EDGES",
    "DEFAULT_VQE_H2_HAMILTONIAN",
    "GateInstruction",
    "MAX_ORACLE_QUBITS",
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
    "VALID_CIRCUIT_IR_FORMATS",
    "VALID_EXECUTION_REGIMES",
    "VALID_PROVIDERS",
    "VALID_SIGNATURE_ALGORITHMS",
    "build_bloch_circuit",
    "build_oracle_envelope",
    "build_qaoa_circuit",
    "build_qft_circuit",
    "build_qrng_circuit",
    "build_teleportation_circuit",
    "build_vqe_ansatz_circuit",
    "compute_oracle_provenance_payload_sha256",
    "validate_oracle_envelope",
]
