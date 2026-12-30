"""Contrato público e oráculo independente statevector em NumPy puro.

Este módulo implementa o simulador de circuitos quânticos construído do zero em
álgebra linear pura com NumPy (zero dependência de Qiskit no motor de simulação),
atuando como oráculo independente de verificação para o catálogo quântico do loop
``iY9itmBSEs0`` (Bloch sphere, QRNG, Quantum Teleportation e QFT).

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
from collections.abc import Mapping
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

_PAULI_X = np.array([[0.0, 1.0], [1.0, 0.0]], dtype=np.complex128)
_PAULI_Y = np.array([[0.0, -1.0j], [1.0j, 0.0]], dtype=np.complex128)
_PAULI_Z = np.array([[1.0, 0.0], [0.0, -1.0]], dtype=np.complex128)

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


__all__ = [
    "BlochVector",
    "CatalogBenchmarkResult",
    "CircuitSpec",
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
    "build_qft_circuit",
    "build_qrng_circuit",
    "build_teleportation_circuit",
    "compute_oracle_provenance_payload_sha256",
    "validate_oracle_envelope",
]
