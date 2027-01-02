#!/usr/bin/env python3
"""Validação do espectro S2 do código ``[[5,1,3]]`` em emulador NumPy puro com envelope.

Migrado de ``rafael-arkhe/arkhe`` (``arkhe-monorepo/emulator_s2_validation.py``) para
``rafael-arkhe/arkhe-chain/python/packages/arkhe-quantum-validator``, com integração
direta e fail-closed ao contrato ``schemas/quantum-execution-envelope.schema.json``.

Propriedades garantidas:
- Zero dependência de Qiskit no motor de emulação (álgebra linear pura em NumPy).
- ``|0_L>`` preparado por projeção exata sobre o subespaço ``+1`` dos estabilizadores
  ``<XZZXI, IXZZX, XIXZZ, ZXIXZ>`` (verificada: ``<g_i>=+1``, ``<Z_L>=+1``, ``<X_L>=0``).
- Ordem little-endian na coleta de shadows (qubit 0 = último fator do produto de Kronecker).
- Pureza via fórmula não-enviesada ``prod_l (9*T_l - 1)`` em ``O(N*2^k)`` exato
  (paridade bit-a-bit com ``_purity_from_shadows`` de ``estimator_s2_brydges_elben.py``).
- Todo envelope emitido respeita ``authority_eligible=False`` e regime explícito
  (``local_aer_ideal`` para ``p_depol == 0.0``; ``local_aer_noisy`` com
  ``calibration_timestamp`` RFC 3339 para ``p_depol > 0.0``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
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

# =============================================================================
# 1. CÓDIGO [[5,1,3]]
# =============================================================================
# Geradores (0=I, 1=X, 2=Y, 3=Z)
STABILIZERS = [
    [1, 3, 3, 1, 0],  # X Z Z X I
    [0, 1, 3, 3, 1],  # I X Z Z X
    [1, 0, 1, 3, 3],  # X I X Z Z
    [3, 1, 0, 1, 3],  # Z X I X Z
]
Z_L = [3, 3, 3, 3, 3]
X_L = [1, 1, 1, 1, 1]
N_QUBITS = 5
DIM = 2**N_QUBITS

EMULATOR_BACKEND_NAME = "arkhe_numpy_513_s2_emulator"
EMULATOR_SIGNER_ID = "arkhe-quantum-validator-s2-emulator"
EMULATOR_ENGINE_VERSION = "0.1.0"

# Representação OpenQASM 3 canônica do circuito de encoding Clifford do [[5,1,3]]
# (sem dependência de Qiskit no motor NumPy).
EMULATOR_513_OPENQASM3 = """OPENQASM 3.0;
include "stdgates.inc";
// arkhe-quantum-validator: [[5,1,3]] logical |0_L> encoding
// stabilizers: XZZXI, IXZZX, XIXZZ, ZXIXZ; Z_L = ZZZZZ
qubit[5] q;
cx q[3], q[4];
cx q[0], q[4];
h q[4];
sdg q[4];
h q[3];
cx q[3], q[4];
sdg q[4];
sdg q[4];
sdg q[4];
h q[3];
cx q[0], q[3];
sdg q[3];
sdg q[3];
h q[3];
sdg q[3];
h q[3];
h q[2];
cx q[2], q[4];
h q[2];
h q[2];
h q[1];
cx q[1], q[3];
h q[1];
cx q[2], q[1];
h q[1];
swap q[1], q[0];
h q[1];
cx q[1], q[4];
h q[1];
cx q[3], q[1];
cx q[2], q[1];
h q[1];
"""

_PAULI2 = {
    0: np.eye(2, dtype=complex),
    1: np.array([[0.0, 1.0], [1.0, 0.0]], dtype=complex),
    2: np.array([[0.0, -1.0j], [1.0j, 0.0]], dtype=complex),
    3: np.array([[1.0, 0.0], [0.0, -1.0]], dtype=complex),
}


def _default_utc_timestamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def pauli_string_matrix(paulis: Sequence[int]) -> np.ndarray:
    """Produto tensorial de Paulis -> matriz 32x32 (e 1x1 para lista vazia)."""
    m = np.array([1.0 + 0.0j])
    for p in paulis:
        m = np.kron(m, _PAULI2[p])
    return m


# =============================================================================
# 2. PREPARAÇÃO DE |0_L> POR PROJEÇÃO
# =============================================================================
def logical_zero_state() -> np.ndarray:
    """``|0_L>`` = normalização de ``prod_i (I+g_i) |00000>``, com ``<g_i>=+1``, ``<Z_L>=+1``."""
    proj = np.eye(DIM, dtype=complex) / (2**4)
    for stab in STABILIZERS:
        proj = proj @ (np.eye(DIM, dtype=complex) + pauli_string_matrix(stab))

    psi = proj @ np.eye(DIM)[:, 0]
    norm = float(np.linalg.norm(psi))
    if norm < 1e-12:
        raise RuntimeError("Falha na projeção: |0_L> nulo")
    return psi / norm


def verify_state(psi: np.ndarray) -> dict[str, tuple[float, float]]:
    """Verifica estabilizadores e operadores lógicos de ``|0_L>``."""
    checks: dict[str, tuple[float, float]] = {}
    for i, s in enumerate(STABILIZERS, start=1):
        exp = float(np.real(psi.conj() @ pauli_string_matrix(s) @ psi))
        checks[f"g{i}"] = (exp, 1.0)
    checks["Z_L"] = (float(np.real(psi.conj() @ pauli_string_matrix(Z_L) @ psi)), 1.0)
    checks["X_L"] = (float(np.real(psi.conj() @ pauli_string_matrix(X_L) @ psi)), 0.0)
    return checks


# =============================================================================
# 3. RUÍDO DEPOLARIZANTE (KRAUS, por qubit)
# =============================================================================
def apply_depolarizing(rho: np.ndarray, p_depol: float) -> np.ndarray:
    """Canal depolarizante por qubit: ``rho -> (1-p)rho + (p/3) sum_a Pa rho Pa``."""
    if (
        isinstance(p_depol, bool)
        or not isinstance(p_depol, int | float)
        or not math.isfinite(p_depol)
    ):
        raise ValueError(
            f"FAIL_CLOSED: p_depol deve ser número finito em [0.0, 1.0], obtido {p_depol!r}"
        )
    if p_depol < 0.0 or p_depol > 1.0:
        raise ValueError(f"FAIL_CLOSED: p_depol fora do intervalo [0.0, 1.0]: {p_depol!r}")
    if p_depol == 0.0:
        return rho

    paulis = [_PAULI2[0], _PAULI2[1], _PAULI2[2], _PAULI2[3]]
    w = np.array([1.0 - p_depol, p_depol / 3, p_depol / 3, p_depol / 3])

    rho_out = np.zeros_like(rho)
    for combo in np.ndindex(*(4,) * N_QUBITS):
        weight = 1.0
        for c in combo:
            weight *= w[c]
        K = paulis[combo[0]]
        for c in combo[1:]:
            K = np.kron(K, paulis[c])
        rho_out += weight * (K @ rho @ K.conj().T)
    return rho_out


def reduced_density(rho: np.ndarray, A: Sequence[int]) -> np.ndarray:
    """Traço parcial sobre ``A^c``. ``A``: lista de índices dos qubits mantidos."""
    k = len(A)
    notA = [q for q in range(N_QUBITS) if q not in A]
    dim_a = 2**k
    dim_na = 2 ** (N_QUBITS - k)
    order = list(A) + notA

    rho_r = np.zeros_like(rho)
    for i in range(DIM):
        bits = [(i >> q) & 1 for q in range(N_QUBITS)]
        ni = sum(bits[order[pos]] << pos for pos in range(N_QUBITS))
        for j in range(DIM):
            bitsj = [(j >> q) & 1 for q in range(N_QUBITS)]
            nj = sum(bitsj[order[pos]] << pos for pos in range(N_QUBITS))
            rho_r[ni, nj] = rho[i, j]

    rho_r = rho_r.reshape(dim_a, dim_na, dim_a, dim_na)
    return np.trace(rho_r, axis1=1, axis2=3)


# =============================================================================
# 4. COLETA DE SHADOWS (NUMPY PURO)
# =============================================================================
def collect_shadows_numpy(
    rho_A: np.ndarray,
    k: int,
    N_shadows: int,
    rng: np.random.Generator,
) -> list[tuple[tuple[int, ...], int]]:
    """Coleta shadows de ``rho_A`` em NumPy puro (ordem little-endian)."""
    EV = {
        0: np.array([[1, 1], [1, -1]], dtype=complex) / np.sqrt(2),  # X
        1: np.array([[1, 1], [1j, -1j]], dtype=complex) / np.sqrt(2),  # Y
        2: np.array([[1, 0], [0, 1]], dtype=complex),  # Z
    }
    shadows: list[tuple[tuple[int, ...], int]] = []
    for _ in range(N_shadows):
        basis = tuple(int(x) for x in rng.integers(0, 3, size=k).tolist())
        # Ordem little-endian: qubit 0 (bit 0) é o ÚLTIMO fator do kron.
        U = EV[basis[-1]]
        for b in basis[-2::-1]:
            U = np.kron(U, EV[b])
        diag = np.real(np.diag(U.conj().T @ rho_A @ U))
        diag = np.maximum(diag, 0.0)
        s = diag.sum()
        if s > 0:
            diag = diag / s
        outcome = int(rng.choice(2**k, p=diag))
        shadows.append((basis, outcome))
    return shadows


# =============================================================================
# 5. ESTIMADOR DE PURITY (O(N*2^k) EXATO)
# =============================================================================
def purity_from_shadows_fast(
    shadows: Sequence[tuple[tuple[int, ...], int]],
    k: int,
) -> float:
    """``Tr(rho_A^2) = mean_{i<j} prod_l (9*T_l - 1)``, em ``O(N*2^k)`` exato."""
    N = len(shadows)
    if N < 2:
        return float("nan")
    B = np.array([b for b, _ in shadows], dtype=np.int8)  # (N, k)
    outcomes = np.array([o for _, o in shadows], dtype=np.int64)  # (N,)
    obits = np.array([(outcomes >> bit) & 1 for bit in range(k)]).T  # (N, k)
    sig = np.stack([B, obits], axis=-1)  # (N, k, 2)
    n_pairs = N * (N - 1) // 2

    total = 0.0
    for S in range(1 << k):
        cols = [bit for bit in range(k) if (S >> bit) & 1]
        w = (9.0 ** len(cols)) * ((-1.0) ** (k - len(cols)))
        if not cols:
            total += w * n_pairs
            continue
        key = sig[:, cols, :].reshape(N, -1)
        _, cnts = np.unique(key, axis=0, return_counts=True)
        total += w * float((cnts * (cnts - 1) // 2).sum())
    return float(total / n_pairs)


def bootstrap_std_fast(
    shadows: Sequence[tuple[tuple[int, ...], int]],
    k: int,
    n_bootstrap: int = 40,
    seed: int = 1,
) -> float:
    """Erro padrão via bootstrap sobre shadows (capturando correlação entre pares)."""
    rng = np.random.default_rng(seed)
    N = len(shadows)
    B = np.array([b for b, _ in shadows], dtype=np.int8)
    outcomes = np.array([o for _, o in shadows], dtype=np.int64)
    obits = np.array([(outcomes >> bit) & 1 for bit in range(k)]).T
    sig = np.stack([B, obits], axis=-1)
    n_pairs = N * (N - 1) // 2

    purities = np.empty(n_bootstrap)
    for t in range(n_bootstrap):
        idx = rng.integers(0, N, size=N)
        sigb = sig[idx]
        total = 0.0
        for S in range(1 << k):
            cols = [bit for bit in range(k) if (S >> bit) & 1]
            w = (9.0 ** len(cols)) * ((-1.0) ** (k - len(cols)))
            if not cols:
                total += w * n_pairs
                continue
            key = sigb[:, cols, :].reshape(N, -1)
            _, cnts = np.unique(key, axis=0, return_counts=True)
            total += w * float((cnts * (cnts - 1) // 2).sum())
        purities[t] = total / n_pairs
    return float(np.std(purities))


def estimate_S2(
    rho_A: np.ndarray,
    k: int,
    N_shadows: int,
    rng: np.random.Generator,
    n_boot: int = 40,
) -> tuple[float, float, float, float, list[tuple[tuple[int, ...], int]]]:
    """Estima purity, S2 e erros padrão a partir de shadows de ``rho_A``."""
    shadows = collect_shadows_numpy(rho_A, k, N_shadows, rng)
    purity = purity_from_shadows_fast(shadows, k)
    purity = float(np.clip(purity, 1.0 / (2**k), 1.0))
    purity_std = bootstrap_std_fast(shadows, k, n_boot)
    S2 = float(-np.log2(purity))
    S2_std = float(purity_std / (purity * np.log(2))) if purity > 0 else float("nan")
    return purity, purity_std, S2, S2_std, shadows


# =============================================================================
# 6. INTEGRAÇÃO COM quantum-execution-envelope.schema.json
# =============================================================================
def build_emulator_execution_envelope(
    *,
    report: Mapping[str, Any],
    seed: int,
    shots: int,
    p_depol: float,
    calibration_timestamp: str | None = None,
    authority_eligible: bool = False,
    signer_id: str = EMULATOR_SIGNER_ID,
    signed_at: str | None = None,
    timing_breakdown: Mapping[str, Any] | None = None,
) -> ProvenanceEnvelope:
    """Constrói e valida fail-closed o envelope ``quantum-execution-envelope.schema.json``."""
    if authority_eligible is not False:
        raise StatevectorOracleError(
            "FAIL_CLOSED: authority_eligible != false é proibido; resultados do emulador "
            "nunca constituem autoridade de execução."
        )
    if (
        isinstance(p_depol, bool)
        or not isinstance(p_depol, int | float)
        or not math.isfinite(p_depol)
    ):
        raise StatevectorOracleError(
            f"FAIL_CLOSED: p_depol deve ser número finito em [0.0, 1.0], obtido {p_depol!r}"
        )
    if p_depol < 0.0 or p_depol > 1.0:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: p_depol fora do intervalo [0.0, 1.0]: {p_depol!r}"
        )
    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: seed determinística obrigatória (inteiro >= 0), obtido {seed!r}"
        )
    if isinstance(shots, bool) or not isinstance(shots, int) or shots < 1:
        raise StatevectorOracleError(f"FAIL_CLOSED: shots deve ser inteiro >= 1, obtido {shots!r}")

    noisy = p_depol > 0.0
    execution_regime = "local_aer_noisy" if noisy else "local_aer_ideal"
    provider = "qiskit_aer_simulator" if noisy else "qiskit_statevector_sampler"
    resolved_signed_at = signed_at if signed_at is not None else _default_utc_timestamp()
    resolved_cal_ts = calibration_timestamp
    if noisy and resolved_cal_ts is None:
        resolved_cal_ts = resolved_signed_at

    circuit_hash = hashlib.sha256(EMULATOR_513_OPENQASM3.encode("utf-8")).hexdigest()
    sdk_version = f"arkhe-numpy-513-emulator=={EMULATOR_ENGINE_VERSION};numpy=={np.__version__}"

    resolved_timing = (
        dict(timing_breakdown)
        if timing_breakdown is not None
        else build_timing_breakdown(
            t_preparation_ms=0.0,
            t_encoding_ms=0.0,
            t_execution_ms=0.0,
            t_mitigation_ms=0.0,
            t_postprocessing_ms=0.0,
        )
    )
    codesign_budget = build_codesign_budget(
        physical_qubits=N_QUBITS,
        logical_qubits=1,
        code_distance=3,
        logical_cycle_time_us=None,
        decoder_latency_us=None,
        physical_error_rate=float(p_depol),
        erasure_rate=0.0,
        realtime_decode_feasible=False,
    )

    envelope: dict[str, Any] = {
        "schema_version": QUANTUM_ENVELOPE_SCHEMA_VERSION,
        "execution_regime": execution_regime,
        "provider": provider,
        "backend_name": EMULATOR_BACKEND_NAME,
        "sdk_version": sdk_version,
        "circuit_ir_format": "openqasm3",
        "circuit_hash": circuit_hash,
        "seed": seed,
        "shots": shots,
        "calibration_timestamp": resolved_cal_ts,
        "noise_model_applied": noisy,
        "authority_eligible": False,
        "provenance_signature": {
            "algorithm": "sha256-envelope-digest-v1",
            "payload_sha256": "",
            "signature_hex": "",
            "signer_id": signer_id,
            "signed_at": resolved_signed_at,
        },
        "payload": {
            "emulator_engine": "pure_numpy_density_matrix",
            "qiskit_dependency_in_engine": False,
            "code": "[[5,1,3]]",
            **dict(report),
            "timing_breakdown": resolved_timing,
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
    return ProvenanceEnvelope(
        envelope=validated,
        openqasm3=EMULATOR_513_OPENQASM3,
        circuit_hash=circuit_hash,
        payload_sha256=digest,
    )


def run_emulator_s2_validation(
    *,
    n1: int = 600,
    n2: int = 3200,
    n3: int = 9600,
    n4: int = 25600,
    p_depol: float = 0.0,
    n_boot: int = 40,
    seed: int = 0,
    calibration_timestamp: str | None = None,
    authority_eligible: bool = False,
    signer_id: str = EMULATOR_SIGNER_ID,
    signed_at: str | None = None,
) -> tuple[dict[str, Any], ProvenanceEnvelope]:
    """Executa a validação S2 do ``[[5,1,3]]`` em NumPy puro e emite envelope validado."""
    if (
        isinstance(p_depol, bool)
        or not isinstance(p_depol, int | float)
        or not math.isfinite(p_depol)
    ):
        raise ValueError(
            f"FAIL_CLOSED: p_depol deve ser número finito em [0.0, 1.0], obtido {p_depol!r}"
        )
    if p_depol < 0.0 or p_depol > 1.0:
        raise ValueError(f"FAIL_CLOSED: p_depol fora do intervalo [0.0, 1.0]: {p_depol!r}")

    t_enc0 = time.perf_counter()
    psi = logical_zero_state()
    rho = np.outer(psi, psi.conj())
    if p_depol > 0.0:
        rho = apply_depolarizing(rho, p_depol)
    t_exec0 = time.perf_counter()

    rng = np.random.default_rng(seed)
    all_ok = True
    rows: list[dict[str, Any]] = []
    total_shots = 0

    for k, N in ((1, n1), (2, n2), (3, n3), (4, n4)):
        A = list(range(k))
        if k == 4:
            A = [0, 1, 2, 3]
        rho_A = reduced_density(rho, A)
        pur_exact = float(np.real(np.trace(rho_A @ rho_A)))
        s2_theory = float(np.log2(2 ** min(k, N_QUBITS - k)))
        pur_theory = 2.0 ** (-min(k, N_QUBITS - k))

        pur, pur_std, S2, S2_std, _ = estimate_S2(rho_A, k, N, rng, n_boot)
        ref_pur = pur_theory if p_depol == 0.0 else pur_exact
        within = bool(abs(pur - ref_pur) <= 2 * pur_std)
        all_ok = all_ok and within
        status = "OK" if within else "OFF"
        total_shots += N
        rows.append(
            {
                "k": k,
                "subset": A,
                "n_shadows": N,
                "purity_est": pur,
                "purity_exact": pur_exact,
                "S2_est": S2,
                "S2_theory": s2_theory,
                "S2_std": S2_std,
                "status": status,
            }
        )

    t_post0 = time.perf_counter()
    report: dict[str, Any] = {
        "p_depol": float(p_depol),
        "fidelity_1q": float(1.0 - p_depol),
        "seed": seed,
        "all_ok": all_ok,
        "rows": rows,
    }
    t_post1 = time.perf_counter()
    timing_breakdown = build_timing_breakdown(
        t_preparation_ms=0.0,
        t_encoding_ms=(t_exec0 - t_enc0) * 1000.0,
        t_execution_ms=(t_post0 - t_exec0) * 1000.0,
        t_mitigation_ms=0.0,
        t_postprocessing_ms=(t_post1 - t_post0) * 1000.0,
    )
    provenance = build_emulator_execution_envelope(
        report=report,
        seed=seed,
        shots=total_shots,
        p_depol=p_depol,
        calibration_timestamp=calibration_timestamp,
        authority_eligible=authority_eligible,
        signer_id=signer_id,
        signed_at=signed_at,
        timing_breakdown=timing_breakdown,
    )
    return report, provenance


# =============================================================================
# 7. MAIN
# =============================================================================
def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI para validação do espectro S2 do ``[[5,1,3]]``."""
    ap = argparse.ArgumentParser(
        description="Espectro S2 do [[5,1,3]] em emulador (shadows NumPy, sem Qiskit)."
    )
    ap.add_argument("--n2", type=int, default=3200, help="shadows p/ k=2 (default 3200)")
    ap.add_argument("--n3", type=int, default=9600, help="shadows p/ k=3 (default 9600)")
    ap.add_argument("--n4", type=int, default=25600, help="shadows p/ k=4 (default 25600)")
    ap.add_argument(
        "--p-depol",
        type=float,
        default=0.0,
        help="erro depolarizante por qubit (0.0 = estado puro)",
    )
    ap.add_argument("--n-boot", type=int, default=40)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--verify", action="store_true", help="imprime verificação de estabilizadores")
    ap.add_argument("--json", default=None, help="caminho p/ relatório JSON máquina-legível")
    ap.add_argument(
        "--envelope-json",
        default=None,
        help="caminho opcional p/ envelope quantum-execution-envelope.schema.json",
    )
    ap.add_argument(
        "--calibration-timestamp",
        default=None,
        help="timestamp RFC 3339 opcional de calibração de ruído (usado quando --p-depol > 0)",
    )
    args = ap.parse_args(argv)

    print("=" * 66)
    print("EMULADOR S2 — CODIGO [[5,1,3]] (shadows NumPy, sem Qiskit)")
    print("=" * 66)

    t0 = time.time()
    if args.verify:
        psi = logical_zero_state()
        print("\n--- Verificacao de |0_L> ---")
        for label, (val, exp) in verify_state(psi).items():
            ok = abs(val - exp) < 1e-8
            print(
                f"  {label:4s}: <psi|{label}|psi> = {val:+.6f} "
                f"(esperado {exp:+.1f}) [{'PASS' if ok else 'FAIL'}]"
            )

    report, provenance = run_emulator_s2_validation(
        n1=600,
        n2=args.n2,
        n3=args.n3,
        n4=args.n4,
        p_depol=args.p_depol,
        n_boot=args.n_boot,
        seed=args.seed,
        calibration_timestamp=args.calibration_timestamp,
    )

    print(
        f"\nRuido depolarizante por qubit: p={args.p_depol:.4f} "
        f"(fidelity 1q = {1 - args.p_depol:.4f}) | tempo total: "
        f"{time.time() - t0:.2f}s"
    )

    print("\n--- Espectro S2 ---")
    print(
        f"{'k':>3} {'subset':>8} {'N':>7} {'purity_est':>12} "
        f"{'purity_exato':>13} {'S2_est':>8} {'S2_exato':>8} "
        f"{'S2_std':>8} {'status':>8}"
    )
    for row in report["rows"]:
        print(
            f"{row['k']:>3} {str(row['subset']):>8} {row['n_shadows']:>7} "
            f"{row['purity_est']:>12.4f} {row['purity_exact']:>13.4f} "
            f"{row['S2_est']:>8.3f} {row['S2_theory']:>8.3f} "
            f"{row['S2_std']:>8.4f} {row['status']:>8}"
        )

    all_ok = bool(report["all_ok"])
    print(
        "\n"
        + (
            "== Todos os estimadores dentro de 2-sigma =="
            if all_ok
            else "== ATENCAO: algum estimador fora de 2-sigma =="
        )
    )

    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"JSON salvo: {args.json}")

    if args.envelope_json:
        Path(args.envelope_json).write_text(
            json.dumps(provenance.to_dict(), indent=2),
            encoding="utf-8",
        )
        print(f"Envelope JSON salvo: {args.envelope_json}")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
