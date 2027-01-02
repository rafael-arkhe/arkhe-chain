"""
Estimador de fase quântico (QPE) com ruído de frequência de plasma (DPDM).

A conversão ressonante no plasma gera inomogeneidades δn/n que variam a
frequência de plasma: δω_p = ω_p·(sqrt(1 + δn/n) − 1). O ruído de fase
resultante degrada a fase estimada pelo QPE — o alargamento espectral é a
assinatura de saturação medida pelo pipeline quântico.

O circuito QPE usa a API do Qiskit 2.x (`StatevectorSampler` no regime
`ideal_statevector` e `qiskit_aer.AerSimulator` com `NoiseModel` no regime
`noisy_simulator`). Sem `qiskit` instalado, apenas o modelo de ruído
clássico (numpy puro) fica disponível.
"""

from __future__ import annotations

import math
import time
from datetime import datetime, timezone
from typing import Any, Literal, TypedDict

import numpy as np

from .quantum_envelope import (
    AerSimulatorAdapter,
    StatevectorSamplerAdapter,
    build_codesign_budget,
    build_quantum_execution_envelope,
    build_timing_breakdown,
)

ExecutionRegime = Literal["ideal_statevector", "noisy_simulator", "qpu_hardware"]

SIMULATION_AUTHORITY = "non_authoritative_simulation"
DEFAULT_DEPOLARIZING_1Q = 0.002
DEFAULT_DEPOLARIZING_2Q = 0.01
DEFAULT_READOUT_ERROR = 0.02


class _QPEResultRequired(TypedDict):
    phi_estimated: float
    k_decimal: int
    confidence: float
    counts: dict[str, int]
    n_est: int
    shots: int
    seed: int
    simulation_mode: ExecutionRegime
    execution_regime: str
    noise_model: Literal["none", "classical_postprocess"] | dict[str, float]
    backend: str
    authority: str
    sdk_version: str
    authority_eligible: Literal[False]
    quantum_execution_envelope: dict[str, Any]


class QPEResult(_QPEResultRequired, total=False):
    """Contrato de saída do estimador QPE com proveniência e fronteira de autoridade."""

    plasma_noise: float
    density_perturb: float


__all__ = [
    "DEFAULT_DEPOLARIZING_1Q",
    "DEFAULT_DEPOLARIZING_2Q",
    "DEFAULT_READOUT_ERROR",
    "ExecutionRegime",
    "QISKIT_AER_AVAILABLE",
    "QISKIT_AVAILABLE",
    "QPEResult",
    "SIMULATION_AUTHORITY",
    "add_plasma_phase_noise",
    "run_qpe",
    "run_qpe_with_plasma_noise",
]


try:
    from qiskit import ClassicalRegister, QuantumCircuit, QuantumRegister, transpile
    from qiskit.primitives import StatevectorSampler  # noqa: F401

    QISKIT_AVAILABLE = True
except ImportError:  # pragma: no cover
    QISKIT_AVAILABLE = False

try:
    from qiskit_aer import AerSimulator
    from qiskit_aer.noise import NoiseModel, ReadoutError, depolarizing_error

    QISKIT_AER_AVAILABLE = True
except ImportError:  # pragma: no cover
    QISKIT_AER_AVAILABLE = False


def _validate_probability(name: str, value: float, *, upper: float = 1.0) -> float:
    val = float(value)
    if not math.isfinite(val) or val < 0.0 or val > upper:
        raise ValueError(f"{name} deve estar no intervalo [0.0, {upper}], recebido: {value!r}")
    return val


def _validate_regime(simulation_mode: str) -> ExecutionRegime:
    if simulation_mode == "ideal_statevector":
        return "ideal_statevector"
    if simulation_mode == "noisy_simulator":
        return "noisy_simulator"
    if simulation_mode == "qpu_hardware":
        raise NotImplementedError(
            "Regime 'qpu_hardware' não está configurado neste ambiente; "
            "use explicitamente 'ideal_statevector' ou 'noisy_simulator'."
        )
    raise ValueError(
        f"simulation_mode inválido: {simulation_mode!r}. "
        "Valores aceitos: 'ideal_statevector', 'noisy_simulator', 'qpu_hardware'."
    )


def _build_qpe_circuit(phase: float, n_est: int) -> QuantumCircuit:
    q_est = QuantumRegister(n_est, "q_est")
    q_aux = QuantumRegister(1, "q_aux")
    c_out = ClassicalRegister(n_est, "c")
    qc = QuantumCircuit(q_est, q_aux, c_out)

    qc.h(q_est)
    qc.x(q_aux)

    # Controlled-U^(2^i): phase kickback acumula 2πφ·2^i no qubit de estimativa.
    for i in range(n_est):
        qc.cp(2 * np.pi * phase * (2**i), q_est[i], q_aux)

    # QFT† — H e fases controladas.
    for i in range(n_est - 1, -1, -1):
        qc.h(q_est[i])
        for j in range(i):
            qc.cp(-np.pi / (2 ** (i - j)), q_est[i], q_est[j])
    for i in range(n_est // 2):  # swap → ordem natural dos bits
        qc.swap(q_est[i], q_est[n_est - 1 - i])

    qc.measure(q_est, c_out)
    return qc


def _build_aer_noise_model(
    depolarizing_1q: float,
    depolarizing_2q: float,
    readout_error: float,
) -> NoiseModel:
    noise_model = NoiseModel()
    if depolarizing_1q > 0.0:
        noise_model.add_all_qubit_quantum_error(
            depolarizing_error(depolarizing_1q, 1),
            ["h", "x", "rz", "sx", "u", "u1", "u2", "u3"],
        )
    if depolarizing_2q > 0.0:
        noise_model.add_all_qubit_quantum_error(
            depolarizing_error(depolarizing_2q, 2),
            ["cp", "cx", "swap"],
        )
    if readout_error > 0.0:
        noise_model.add_all_qubit_readout_error(
            ReadoutError([[1.0 - readout_error, readout_error], [readout_error, 1.0 - readout_error]])
        )
    return noise_model


def add_plasma_phase_noise(
    phi_estimated: float,
    density_perturb: float,
    n_est: int,
) -> dict:
    """
    Aplica ruído de fase devido a inomogeneidades de densidade do plasma.

    δω_p = ω_p·(sqrt(1 + δn/n) − 1);  δφ = δω_p·Δt/(2π).

    Returns:
        `phi_noisy`, `k_noisy` (inteiro no registrador), `confidence`
        (degradada pelo ruído), `phase_noise` e `density_perturb`.
    """
    density_perturb = float(density_perturb)
    omega_p = 2 * np.pi * 1e6  # 1 MHz (ex.: ionosfera terrestre)
    delta_t = 12.5e-9  # 12.5 ns
    delta_omega_p = omega_p * (np.sqrt(max(1.0 + density_perturb, 0.0)) - 1.0)
    phase_noise = float(delta_omega_p * delta_t / (2 * np.pi))

    phi_noisy = float(phi_estimated) + phase_noise
    k_noisy = int(round(phi_noisy * (2 ** int(n_est)))) % (2 ** int(n_est))
    confidence = float(1.0 / (1.0 + abs(phase_noise) * 10.0))

    return {
        "phi_noisy": phi_noisy,
        "k_noisy": k_noisy,
        "confidence": confidence,
        "phase_noise": phase_noise,
        "density_perturb": density_perturb,
    }


def run_qpe(
    unitary_phase: float,
    n_est: int = 6,
    shots: int = 4096,
    seed: int = 0,
    simulation_mode: ExecutionRegime = "ideal_statevector",
    *,
    depolarizing_1q: float = DEFAULT_DEPOLARIZING_1Q,
    depolarizing_2q: float = DEFAULT_DEPOLARIZING_2Q,
    readout_error: float = DEFAULT_READOUT_ERROR,
) -> QPEResult:
    """
    QPE de um unitário diagonal U = diag(1, e^{2πiφ}) por phase kickback.

    Args:
        unitary_phase: Fase alvo φ (normalizada módulo 1).
        n_est: Número de qubits de estimativa (>= 1).
        shots: Número de medições (>= 1).
        seed: Semente determinística para amostragem/simulação.
        simulation_mode: Regime explícito de execução
            (`"ideal_statevector"`, `"noisy_simulator"` ou `"qpu_hardware"`).
        depolarizing_1q: Probabilidade de erro de despolarização em portas de 1 qubit
            (usado em `"noisy_simulator"`).
        depolarizing_2q: Probabilidade de erro de despolarização em portas de 2 qubits
            (usado em `"noisy_simulator"`).
        readout_error: Probabilidade simétrica de erro de leitura
            (usado em `"noisy_simulator"`).

    Returns:
        `QPEResult` contendo `phi_estimated` ∈ [0, 1), `k_decimal`, `confidence`
        empírica (`counts[top_bitstring] / sum(counts.values())`), `counts`,
        `n_est` e metadados obrigatórios de proveniência (`shots`, `seed`,
        `simulation_mode`, `execution_regime`, `noise_model`, `backend`,
        `sdk_version`, `authority`, `authority_eligible=False`).
    """
    if not QISKIT_AVAILABLE:
        raise ImportError("qiskit necessário. `pip install 'arkhe-rf[quantum]'`")

    regime = _validate_regime(simulation_mode)
    n_est_int = int(n_est)
    shots_int = int(shots)
    seed_int = int(seed)
    if n_est_int < 1:
        raise ValueError(f"n_est deve ser >= 1, recebido: {n_est!r}")
    if shots_int < 1:
        raise ValueError(f"shots deve ser >= 1, recebido: {shots!r}")

    p1 = _validate_probability("depolarizing_1q", depolarizing_1q, upper=1.0)
    p2 = _validate_probability("depolarizing_2q", depolarizing_2q, upper=1.0)
    ro = _validate_probability("readout_error", readout_error, upper=0.5)

    t_prep0 = time.perf_counter()
    phase = float(unitary_phase) % 1.0
    qc = _build_qpe_circuit(phase, n_est_int)
    t_prep1 = time.perf_counter()
    t_prep_ms = (t_prep1 - t_prep0) * 1000.0
    physical_qubits = int(qc.num_qubits)

    noise_metadata: Literal["none", "classical_postprocess"] | dict[str, float] = "none"
    if regime == "ideal_statevector":
        codesign_budget = build_codesign_budget(
            physical_qubits=physical_qubits,
            logical_qubits=0,
            code_distance=1,
            physical_error_rate=0.0,
            erasure_rate=0.0,
        )
        adapter = StatevectorSamplerAdapter(signer_id="arkhe-rf-qpe-estimator")
        raw_counts, signed_envelope = adapter.run(
            qc,
            shots=shots_int,
            seed=seed_int,
            classical_register="c",
            payload={
                "n_est": n_est_int,
                "unitary_phase": phase,
                "simulation_mode": regime,
                "codesign_budget": codesign_budget,
            },
        )
        backend_name = "qiskit.primitives.StatevectorSampler"
    else:
        if not QISKIT_AER_AVAILABLE:
            raise ImportError(
                "qiskit-aer necessário para simulation_mode='noisy_simulator'. "
                "`pip install 'arkhe-rf[quantum]'`"
            )
        t_enc0 = time.perf_counter()
        noise_model = _build_aer_noise_model(p1, p2, ro)
        simulator = AerSimulator(noise_model=noise_model, seed_simulator=seed_int)
        transpiled = transpile(qc, simulator, optimization_level=0)
        t_enc1 = time.perf_counter()
        t_prep_ms += (t_enc1 - t_enc0) * 1000.0
        codesign_budget = build_codesign_budget(
            physical_qubits=int(transpiled.num_qubits),
            logical_qubits=0,
            code_distance=1,
            physical_error_rate=max(p1, p2, ro),
            erasure_rate=0.0,
        )
        aer_adapter = AerSimulatorAdapter(
            noise_model=noise_model,
            signer_id="arkhe-rf-qpe-estimator",
        )
        raw_counts, signed_envelope = aer_adapter.run(
            transpiled,
            shots=shots_int,
            seed=seed_int,
            payload={
                "n_est": n_est_int,
                "unitary_phase": phase,
                "simulation_mode": regime,
                "depolarizing_1q": p1,
                "depolarizing_2q": p2,
                "readout_error": ro,
                "codesign_budget": codesign_budget,
            },
        )
        backend_name = "qiskit_aer.AerSimulator"
        noise_metadata = {
            "depolarizing_1q": p1,
            "depolarizing_2q": p2,
            "readout_error": ro,
        }

    t_post0 = time.perf_counter()
    counts = {str(bitstring): int(count) for bitstring, count in raw_counts.items()}
    total_shots = sum(counts.values())
    if total_shots <= 0:
        raise RuntimeError("Simulador QPE retornou contagem vazia de shots.")

    top_bitstring = max(counts, key=lambda b: (counts[b], -int(b, 2)))
    k_decimal = int(top_bitstring, 2)
    phi_estimated = k_decimal / (2**n_est_int)
    empirical_confidence = float(counts[top_bitstring] / total_shots)
    t_post1 = time.perf_counter()

    # Atualiza timing_breakdown incluindo preparação do circuito e pós-processamento QPE.
    adapter_timing = signed_envelope["payload"]["timing_breakdown"]
    updated_timing = build_timing_breakdown(
        t_preparation_ms=t_prep_ms + float(adapter_timing["t_preparation_ms"]),
        t_encoding_ms=float(adapter_timing["t_encoding_ms"]),
        t_execution_ms=float(adapter_timing["t_execution_ms"]),
        t_mitigation_ms=float(adapter_timing["t_mitigation_ms"]),
        t_postprocessing_ms=float(adapter_timing["t_postprocessing_ms"]) + (t_post1 - t_post0) * 1000.0,
    )
    updated_payload = dict(signed_envelope["payload"])
    updated_payload["timing_breakdown"] = updated_timing
    signed_envelope = build_quantum_execution_envelope(
        execution_regime=str(signed_envelope["execution_regime"]),
        provider=str(signed_envelope["provider"]),
        backend_name=str(signed_envelope["backend_name"]),
        sdk_version=str(signed_envelope["sdk_version"]),
        circuit_ir_format=str(signed_envelope["circuit_ir_format"]),
        circuit_hash=str(signed_envelope["circuit_hash"]),
        seed=signed_envelope["seed"],
        shots=int(signed_envelope["shots"]),
        calibration_timestamp=signed_envelope["calibration_timestamp"],
        noise_model_applied=bool(signed_envelope["noise_model_applied"]),
        authority_eligible=False,
        signer_id=str(signed_envelope["provenance_signature"]["signer_id"]),
        signed_at=str(signed_envelope["provenance_signature"]["signed_at"]),
        payload=updated_payload,
    )

    result: QPEResult = {
        "phi_estimated": float(phi_estimated),
        "k_decimal": int(k_decimal),
        "confidence": empirical_confidence,
        "counts": counts,
        "n_est": n_est_int,
        "shots": shots_int,
        "seed": seed_int,
        "simulation_mode": regime,
        "execution_regime": str(signed_envelope["execution_regime"]),
        "noise_model": noise_metadata,
        "backend": backend_name,
        "authority": SIMULATION_AUTHORITY,
        "sdk_version": str(signed_envelope["sdk_version"]),
        "authority_eligible": False,
        "quantum_execution_envelope": signed_envelope,
    }
    return result


def run_qpe_with_plasma_noise(
    unitary_phase: float,
    n_est: int = 6,
    shots: int = 4096,
    density_perturb: float = 0.0,
    seed: int = 0,
    simulation_mode: ExecutionRegime = "ideal_statevector",
    *,
    depolarizing_1q: float = DEFAULT_DEPOLARIZING_1Q,
    depolarizing_2q: float = DEFAULT_DEPOLARIZING_2Q,
    readout_error: float = DEFAULT_READOUT_ERROR,
) -> QPEResult:
    """
    Executa o QPE no regime explícito escolhido e aplica o ruído de plasma DPDM.

    Quando `density_perturb > 0`, `phi_estimated`, `k_decimal` e
    `confidence` são degradados pelo modelo de saturação, e o resultado
    ganha os campos `plasma_noise` e `density_perturb`, reconstruindo
    `quantum_execution_envelope` em `execution_regime="local_aer_noisy"`
    com `noise_model_applied=True`, `authority_eligible=False` e `payload`
    sincronizado com os valores perturbados.
    """
    result = run_qpe(
        unitary_phase,
        n_est=n_est,
        shots=shots,
        seed=seed,
        simulation_mode=simulation_mode,
        depolarizing_1q=depolarizing_1q,
        depolarizing_2q=depolarizing_2q,
        readout_error=readout_error,
    )

    if float(density_perturb) > 0.0:
        t_plasma0 = time.perf_counter()
        dp = float(density_perturb)
        noise = add_plasma_phase_noise(result["phi_estimated"], dp, n_est)
        result["phi_estimated"] = noise["phi_noisy"]
        result["k_decimal"] = noise["k_noisy"]
        result["confidence"] *= noise["confidence"]
        if result["noise_model"] == "none":
            result["noise_model"] = "classical_postprocess"
        result["plasma_noise"] = noise["phase_noise"]
        result["density_perturb"] = dp
        t_plasma1 = time.perf_counter()

        base_env = result["quantum_execution_envelope"]
        base_payload = dict(base_env.get("payload", {}))
        base_payload["density_perturb"] = dp
        base_payload["phi_estimated"] = float(result["phi_estimated"])
        base_payload["k_decimal"] = result["k_decimal"]
        base_payload["confidence"] = float(result["confidence"])
        base_payload["noise_model"] = result["noise_model"]
        base_payload["plasma_noise"] = True
        base_payload["plasma_phase_noise"] = float(noise["phase_noise"])
        prev_timing = base_payload["timing_breakdown"]
        base_payload["timing_breakdown"] = build_timing_breakdown(
            t_preparation_ms=float(prev_timing["t_preparation_ms"]),
            t_encoding_ms=float(prev_timing["t_encoding_ms"]),
            t_execution_ms=float(prev_timing["t_execution_ms"]),
            t_mitigation_ms=float(prev_timing["t_mitigation_ms"]),
            t_postprocessing_ms=float(prev_timing["t_postprocessing_ms"]) + (t_plasma1 - t_plasma0) * 1000.0,
        )

        cal_ts = base_env.get("calibration_timestamp") or datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        noisy_envelope = build_quantum_execution_envelope(
            execution_regime="local_aer_noisy",
            provider="qiskit_aer_simulator",
            backend_name=str(base_env["backend_name"]),
            sdk_version=str(base_env["sdk_version"]),
            circuit_ir_format=str(base_env["circuit_ir_format"]),
            circuit_hash=str(base_env["circuit_hash"]),
            seed=base_env["seed"],
            shots=int(base_env["shots"]),
            calibration_timestamp=cal_ts,
            noise_model_applied=True,
            authority_eligible=False,
            signer_id=str(base_env["provenance_signature"]["signer_id"]),
            payload=base_payload,
            plasma_noise=True,
            density_perturb=dp,
        )
        result["quantum_execution_envelope"] = noisy_envelope
        result["execution_regime"] = str(noisy_envelope["execution_regime"])

    return result


if __name__ == "__main__":
    if QISKIT_AVAILABLE:
        r = run_qpe_with_plasma_noise(0.25, n_est=6, density_perturb=10.0)
        print(f"phi={r['phi_estimated']:.4f} conf={r['confidence']:.3f}")
        print(f"plasma_noise={r.get('plasma_noise', 0.0):.2e}")
    else:
        n = add_plasma_phase_noise(0.25, 10.0, 6)
        print(f"phi_noisy={n['phi_noisy']:.4f} conf={n['confidence']:.3f}")
