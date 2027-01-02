#!/usr/bin/env python3
"""Estimador não-enviesado de S2 (Rényi-2) via randomized Pauli measurements.

Migrado de ``rafael-arkhe/arkhe`` (``arkhe-monorepo/estimator_s2_brydges_elben.py``) para
``rafael-arkhe/arkhe-chain/python/packages/arkhe-quantum-validator``, integrado diretamente
ao contrato ``schemas/quantum-execution-envelope.schema.json`` (fail-closed,
``authority_eligible=False``).

Fórmula correta (estimador de 2 corpos / "swap" via 3 bases de Pauli):
  Tr(rho_A^2) = mean_{i<j} prod_{l in A} ( 9 * delta[P_{i,l}=P_{j,l} AND b_{i,l}=b_{j,l}] - 1 )

Referências:
- Brydges et al., Science 364, 260 (2019). DOI: 10.1126/science.aau4963
- Elben et al., PRL 124, 010504 (2020). DOI: 10.1103/PhysRevLett.124.010504
- Elben et al., "The randomized measurement toolbox", arXiv:2203.11374
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

import numpy as np
from arkhe_rf.quantum_envelope import (
    QuantumEnvelopeError,
    build_codesign_budget,
    build_timing_breakdown,
    compute_provenance_payload_sha256,
    validate_quantum_execution_envelope,
)

from arkhe_quantum_validator.statevector_oracle import (
    QUANTUM_ENVELOPE_SCHEMA_VERSION,
    ProvenanceEnvelope,
    StatevectorOracleError,
)

S2_ESTIMATOR_SIGNER_ID = "arkhe-quantum-validator-s2-estimator"


def _default_utc_timestamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_random_pauli_basis(n_qubits: int, rng: np.random.Generator) -> np.ndarray:
    """Gera uma base de Pauli aleatória para ``n_qubits`` (0=X, 1=Y, 2=Z)."""
    return rng.integers(0, 3, size=n_qubits)


def apply_pauli_basis_rotations(circuit: Any, qubits: Sequence[int], basis: Sequence[int]) -> None:
    """Aplica rotações para medir ``qubits`` na base de Pauli especificada (0=X, 1=Y, 2=Z)."""
    for i, b in enumerate(basis):
        q = qubits[i]
        if b == 0:  # X basis: aplicar H
            circuit.h(q)
        elif b == 1:  # Y basis: aplicar S^dagger + H
            circuit.sdg(q)
            circuit.h(q)
        # b == 2: Z basis (padrão, nada a fazer)


def measure_in_pauli_basis(
    circuit: Any,
    qubits: Sequence[int],
    basis: Sequence[int],
    backend: Any,
    shots: int = 1,
    seed: int | None = None,
) -> dict[str, int]:
    """Mede o circuito na base de Pauli especificada e retorna ``counts``."""
    from qiskit import ClassicalRegister, transpile

    qc = circuit.copy()
    if qc.num_clbits < len(qubits):
        qc.add_register(ClassicalRegister(len(qubits)))
    apply_pauli_basis_rotations(qc, qubits, basis)
    qc.measure(qubits, range(len(qubits)))

    qc_t = transpile(qc, backend, optimization_level=0, seed_transpiler=seed)
    run_kwargs: dict[str, Any] = {"shots": shots}
    if seed is not None:
        run_kwargs["seed_simulator"] = seed
    job = backend.run(qc_t, **run_kwargs)
    result = job.result()
    return dict(result.get_counts())


def collect_shadows_batch(
    circuit: Any,
    qubits_A: Sequence[int],
    N_shadows: int,
    backend: Any,
    rng: np.random.Generator,
    readout_mitigation: Mapping[tuple[int, ...], np.ndarray] | None = None,
    shots_per_shadow: int = 1,
    seed: int | None = None,
) -> list[tuple[tuple[int, ...], int]]:
    """Coleta ``N_shadows`` em um único batch (transpile + run únicos no backend)."""
    from qiskit import ClassicalRegister, transpile

    k = len(qubits_A)
    bases: list[tuple[int, ...]] = []
    circuits = []
    for _ in range(N_shadows):
        basis = tuple(int(x) for x in generate_random_pauli_basis(k, rng))
        qc = circuit.copy()
        if qc.num_clbits < k:
            qc.add_register(ClassicalRegister(k))
        apply_pauli_basis_rotations(qc, qubits_A, basis)
        qc.measure(qubits_A, range(k))
        bases.append(basis)
        circuits.append(qc)

    transpiled = transpile(circuits, backend, optimization_level=0, seed_transpiler=seed)
    run_kwargs: dict[str, Any] = {"shots": shots_per_shadow}
    if seed is not None:
        run_kwargs["seed_simulator"] = seed
    result = backend.run(transpiled, **run_kwargs).result()

    shadows: list[tuple[tuple[int, ...], int]] = []
    for j, basis in enumerate(bases):
        counts = result.get_counts(j)
        if readout_mitigation is not None and basis in readout_mitigation:
            counts = apply_readout_mitigation(counts, readout_mitigation[basis], k)
        if shots_per_shadow == 1:
            b_str = next(iter(counts))
        else:
            b_str = max(counts, key=counts.get)
        shadows.append((basis, int(b_str, 2)))
    return shadows


def _purity_from_shadows(
    shadows: Sequence[tuple[tuple[int, ...], int]],
    k: int,
) -> tuple[float, None]:
    """Estimador não-enviesado de ``Tr(rho_A^2)`` a partir dos shadows coletados."""
    B = np.array([b for b, _ in shadows], dtype=np.int8)  # (N, k)
    outcomes = np.array([o for _, o in shadows], dtype=np.int64)  # (N,)
    N = len(outcomes)
    if N < 2:
        return float("nan"), None

    obits = np.array([(outcomes >> bit) & 1 for bit in range(k)]).T  # (N, k)

    pair_sum = 0.0
    for i in range(N):
        j = slice(i + 1, N)
        contrib = np.ones(N - i - 1)
        for bit in range(k):
            T = (B[j, bit] == B[i, bit]) & (obits[j, bit] == obits[i, bit])
            contrib *= 9.0 * T.astype(np.float64) - 1.0
        if N - i - 1 > 0:
            pair_sum += float(contrib.sum())

    n_pairs = N * (N - 1) // 2
    purity = pair_sum / n_pairs
    return float(purity), None


def _bootstrap_std(
    shadows: Sequence[tuple[tuple[int, ...], int]],
    k: int,
    n_bootstrap: int = 40,
    seed: int = 1,
) -> float:
    """Erro padrão via bootstrap sobre shadows (capturando correlação entre pares)."""
    rng = np.random.default_rng(seed)
    N = len(shadows)
    B = np.array([b for b, _ in shadows], dtype=np.int8)  # (N, k)
    outcomes = np.array([o for _, o in shadows], dtype=np.int64)  # (N,)
    obits = np.array([(outcomes >> bit) & 1 for bit in range(k)]).T  # (N, k)
    n_pairs = N * (N - 1) // 2

    purities = np.empty(n_bootstrap)
    for t in range(n_bootstrap):
        idx = rng.integers(0, N, size=N)
        Bb, ob = B[idx], obits[idx]
        pair_sum = 0.0
        for i in range(N):
            j = slice(i + 1, N)
            contrib = np.ones(N - i - 1)
            for bit in range(k):
                T = (Bb[j, bit] == Bb[i, bit]) & (ob[j, bit] == ob[i, bit])
                contrib *= 9.0 * T.astype(np.float64) - 1.0
            pair_sum += float(contrib.sum())
        purities[t] = pair_sum / n_pairs
    return float(np.std(purities))


def estimate_purity_randomized_pauli(
    circuit: Any,
    qubits_A: Sequence[int],
    N_shadows: int,
    backend: Any,
    readout_mitigation: Mapping[tuple[int, ...], np.ndarray] | None = None,
    rng: np.random.Generator | None = None,
    shots_per_shadow: int = 1,
    seed: int | None = 42,
) -> dict[str, Any]:
    """Estima ``Tr(rho_A^2)`` e ``S2`` via randomized Pauli measurements (fórmula de 2 corpos)."""
    if isinstance(N_shadows, bool) or not isinstance(N_shadows, int) or N_shadows < 2:
        raise ValueError(f"FAIL_CLOSED: N_shadows deve ser inteiro >= 2, obtido {N_shadows!r}")
    if (
        isinstance(shots_per_shadow, bool)
        or not isinstance(shots_per_shadow, int)
        or shots_per_shadow < 1
    ):
        raise ValueError(
            f"FAIL_CLOSED: shots_per_shadow deve ser inteiro >= 1, obtido {shots_per_shadow!r}"
        )
    if len(qubits_A) < 1:
        raise ValueError("FAIL_CLOSED: qubits_A deve conter ao menos 1 qubit.")

    if rng is None:
        rng = np.random.default_rng(seed)

    k = len(qubits_A)

    shadows = collect_shadows_batch(
        circuit,
        qubits_A,
        N_shadows,
        backend,
        rng,
        readout_mitigation=readout_mitigation,
        shots_per_shadow=shots_per_shadow,
        seed=seed,
    )

    purity_est, _ = _purity_from_shadows(shadows, k)

    if not np.isfinite(purity_est):
        raise ValueError(f"Estimativa não convergiu. Aumente N_shadows (N={N_shadows}, k={k}).")

    purity_est = float(np.clip(purity_est, 1.0 / (2**k), 1.0))
    purity_std = _bootstrap_std(shadows, k, seed=1 if seed is None else seed)

    S2_est = float(-np.log2(purity_est))
    S2_std = float(purity_std / (purity_est * np.log(2))) if purity_est > 0 else float("nan")

    return {
        "purity_est": purity_est,
        "purity_std": purity_std,
        "S2_est": S2_est,
        "S2_std": S2_std,
        "n_bases_observed": len({b for b, _ in shadows}),
        "n_pairs_total": len(shadows) * (len(shadows) - 1) // 2,
        "n_shadows": N_shadows,
        "k": k,
    }


def apply_readout_mitigation(
    counts: Mapping[str, float], M_inv: np.ndarray, k: int
) -> dict[str, float]:
    """Aplica mitigação de erro de leitura via inversão de matriz."""
    n_states = 2**k
    total = sum(counts.values())
    c = np.zeros(n_states)
    for b_str, count in counts.items():
        c[int(b_str, 2)] = count / total

    c_mit = M_inv @ c
    c_mit = np.maximum(c_mit, 0)
    c_mit = c_mit / np.sum(c_mit)

    counts_mit: dict[str, float] = {}
    for idx in range(n_states):
        if c_mit[idx] > 1e-10:
            counts_mit[format(idx, f"0{k}b")] = float(c_mit[idx] * total)
    return counts_mit


def build_readout_mitigation_matrix_per_basis(
    backend: Any,
    qubits: Sequence[int],
    shots: int = 8192,
    seed: int | None = None,
) -> tuple[np.ndarray, list[np.ndarray]]:
    """Calibra matriz de mitigação de leitura (produto tensorial por qubit)."""
    from qiskit import QuantumCircuit, transpile

    k = len(qubits)
    M_single: list[np.ndarray] = []
    run_kwargs: dict[str, Any] = {"shots": shots}
    if seed is not None:
        run_kwargs["seed_simulator"] = seed

    for q in qubits:
        M_q = np.zeros((2, 2))
        for prep_bit in [0, 1]:
            qc = QuantumCircuit(max(qubits) + 1, 1)
            if prep_bit == 1:
                qc.x(q)
            qc.measure(q, 0)
            qc_t = transpile(qc, backend, optimization_level=0, seed_transpiler=seed)
            counts = backend.run(qc_t, **run_kwargs).result().get_counts()
            total = sum(counts.values())
            for meas_str, count in counts.items():
                M_q[int(meas_str, 2), prep_bit] = count / total
        M_single.append(M_q)

    M_total = M_single[0]
    for i in range(1, k):
        M_total = np.kron(M_total, M_single[i])

    return np.linalg.inv(M_total), M_single


def estimate_s2_v2_2(
    circuit: Any,
    qubits_A: Sequence[int],
    N_shadows: int,
    backend: Any,
    readout_mitigation: Mapping[tuple[int, ...], np.ndarray] | None = None,
    rng: np.random.Generator | None = None,
    shots_per_shadow: int = 1,
    seed: int | None = 42,
) -> dict[str, Any]:
    """Wrapper da API v2.0 usando o estimador não-enviesado de 2 corpos (v2.2)."""
    return estimate_purity_randomized_pauli(
        circuit,
        qubits_A,
        N_shadows,
        backend,
        readout_mitigation=readout_mitigation,
        rng=rng,
        shots_per_shadow=shots_per_shadow,
        seed=seed,
    )


def estimate_s2_with_envelope(
    circuit: Any,
    qubits_A: Sequence[int],
    N_shadows: int,
    backend: Any,
    *,
    execution_regime: str = "local_aer_ideal",
    provider: str = "qiskit_aer_simulator",
    backend_name: str | None = None,
    calibration_timestamp: str | None = None,
    noise_model_applied: bool | None = None,
    authority_eligible: bool = False,
    readout_mitigation: Mapping[tuple[int, ...], np.ndarray] | None = None,
    rng: np.random.Generator | None = None,
    shots_per_shadow: int = 1,
    seed: int = 42,
    signer_id: str = S2_ESTIMATOR_SIGNER_ID,
    signed_at: str | None = None,
) -> tuple[dict[str, Any], ProvenanceEnvelope]:
    """Executa o estimador S2 e emite envelope validado em ``quantum-execution-envelope.schema.json``."""
    import qiskit
    from qiskit.qasm3 import dumps as qasm3_dumps

    if authority_eligible is not False:
        raise StatevectorOracleError(
            "FAIL_CLOSED: authority_eligible != false é proibido; estimativas S2 "
            "nunca constituem autoridade de execução."
        )
    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: seed determinística obrigatória (inteiro >= 0), obtido {seed!r}"
        )

    t_exec0 = time.perf_counter()
    result = estimate_purity_randomized_pauli(
        circuit,
        qubits_A,
        N_shadows,
        backend,
        readout_mitigation=readout_mitigation,
        rng=rng,
        shots_per_shadow=shots_per_shadow,
        seed=seed,
    )
    t_post0 = time.perf_counter()

    openqasm3 = qasm3_dumps(circuit)
    if not openqasm3.endswith("\n"):
        openqasm3 += "\n"
    circuit_hash = hashlib.sha256(openqasm3.encode("utf-8")).hexdigest()

    resolved_backend_name = (
        backend_name
        if backend_name is not None
        else str(getattr(backend, "name", "") or type(backend).__name__)
    )
    resolved_noise = (
        execution_regime != "local_aer_ideal"
        if noise_model_applied is None
        else noise_model_applied
    )
    resolved_signed_at = signed_at if signed_at is not None else _default_utc_timestamp()
    sdk_version = f"qiskit=={qiskit.__version__};numpy=={np.__version__}"
    t_post1 = time.perf_counter()

    physical_qubits = max(1, int(getattr(circuit, "num_qubits", len(qubits_A))))
    timing_breakdown = build_timing_breakdown(
        t_preparation_ms=0.0,
        t_encoding_ms=0.0,
        t_execution_ms=(t_post0 - t_exec0) * 1000.0,
        t_mitigation_ms=0.0,
        t_postprocessing_ms=(t_post1 - t_post0) * 1000.0,
    )
    codesign_budget = build_codesign_budget(
        physical_qubits=physical_qubits,
        logical_qubits=0,
        code_distance=1,
        physical_error_rate=0.0,
        erasure_rate=0.0,
    )

    envelope: dict[str, Any] = {
        "schema_version": QUANTUM_ENVELOPE_SCHEMA_VERSION,
        "execution_regime": execution_regime,
        "provider": provider,
        "backend_name": resolved_backend_name,
        "sdk_version": sdk_version,
        "circuit_ir_format": "openqasm3",
        "circuit_hash": circuit_hash,
        "seed": seed,
        "shots": N_shadows * shots_per_shadow,
        "calibration_timestamp": calibration_timestamp,
        "noise_model_applied": resolved_noise,
        "authority_eligible": False,
        "provenance_signature": {
            "algorithm": "sha256-envelope-digest-v1",
            "payload_sha256": "",
            "signature_hex": "",
            "signer_id": signer_id,
            "signed_at": resolved_signed_at,
        },
        "payload": {
            **result,
            "qubits_A": list(qubits_A),
            "shots_per_shadow": shots_per_shadow,
            "estimator": "brydges_elben_2body_swap",
            "timing_breakdown": timing_breakdown,
            "codesign_budget": codesign_budget,
        },
    }

    digest = compute_provenance_payload_sha256(envelope)
    envelope["provenance_signature"]["payload_sha256"] = digest
    envelope["provenance_signature"]["signature_hex"] = digest

    try:
        validated = validate_quantum_execution_envelope(envelope)
    except QuantumEnvelopeError as exc:
        raise StatevectorOracleError(str(exc)) from exc
    provenance = ProvenanceEnvelope(
        envelope=validated,
        openqasm3=openqasm3,
        circuit_hash=circuit_hash,
        payload_sha256=digest,
    )
    return result, provenance
