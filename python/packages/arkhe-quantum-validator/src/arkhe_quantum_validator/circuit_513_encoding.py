#!/usr/bin/env python3
"""Circuito de encoding do código ``[[5,1,3]]`` de Laflamme com envelope de proveniência.

Migrado de ``rafael-arkhe/arkhe`` (``arkhe-monorepo/circuit_513_encoding.py``) para
``rafael-arkhe/arkhe-chain/python/packages/arkhe-quantum-validator``, integrado diretamente
ao contrato ``schemas/quantum-execution-envelope.schema.json`` (fail-closed,
``authority_eligible=False``).

Estabilizadores do ``[[5,1,3]]``:
  g1 = XZZXI   g2 = IXZZX   g3 = XIXZZ   g4 = ZXIXZ
Operadores lógicos:
  Z_L = ZZZZZ (|0_L> é autoestado +1)   X_L = XXXXX (leva |0_L> -> |1_L>)

Referências: Laflamme et al. (1996), Gottesman (1997).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import qiskit
from arkhe_rf.quantum_envelope import (
    QuantumEnvelopeError,
    compute_provenance_payload_sha256,
    validate_quantum_execution_envelope,
)
from qiskit import QuantumCircuit
from qiskit.qasm2 import dumps as qasm2_dumps
from qiskit.qasm3 import dumps as qasm3_dumps
from qiskit.quantum_info import Pauli, Statevector
from qiskit.synthesis import synth_circuit_from_stabilizers

from arkhe_quantum_validator.statevector_oracle import (
    QUANTUM_ENVELOPE_SCHEMA_VERSION,
    ProvenanceEnvelope,
    StatevectorOracleError,
)

STABILIZERS = ["XZZXI", "IXZZX", "XIXZZ", "ZXIXZ"]
Z_LOGICAL = "ZZZZZ"
X_LOGICAL = "XXXXX"

QEC_513_EXECUTION_REGIME = "local_aer_ideal"
QEC_513_PROVIDER = "qiskit_statevector_sampler"
QEC_513_BACKEND_NAME = "qiskit_statevector_513_verifier"
QEC_513_SIGNER_ID = "arkhe-quantum-validator-qec-513"

QEC_513_CODESIGN_BUDGET: dict[str, Any] = {
    "physical_qubits": 5,
    "logical_qubits": 1,
    "code_distance": 3,
    "logical_cycle_budget_us": 10.0,
    "decoder_latency_budget_us": 2.0,
    "erasure_model": "none",
    "erasure_conversion_fraction": 0.0,
}


def _default_utc_timestamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_513_encoding_verified() -> QuantumCircuit:
    """Constrói o circuito de encoding de ``|0_L>`` do código ``[[5,1,3]]``.

    Usa síntese de Clifford determinística a partir dos estabilizadores ``g1..g4`` e
    ``Z_L``, produzindo o autoestado ``+1`` comum (``|0_L>``) a partir de ``|00000>``.
    """
    qc = synth_circuit_from_stabilizers(STABILIZERS + [Z_LOGICAL])
    qc.name = "[[5,1,3]]_encoding"
    return qc


build_513_encoder = build_513_encoding_verified


def build_513_logical_state(logical_bit: int = 0) -> QuantumCircuit:
    """Prepara ``|0_L>`` (``logical_bit=0``) ou ``|1_L>`` (``logical_bit=1``) do ``[[5,1,3]]``."""
    if isinstance(logical_bit, bool) or logical_bit not in (0, 1):
        raise ValueError(f"FAIL_CLOSED: logical_bit deve ser 0 ou 1, obtido {logical_bit!r}")
    qc = build_513_encoding_verified()
    if logical_bit == 1:
        for q in range(5):
            qc.x(q)
    return qc


def verify_513_stabilizers(
    qc: QuantumCircuit,
    *,
    logical_bit: int = 0,
) -> dict[str, dict[str, Any]]:
    """Verifica os estabilizadores e operadores lógicos no estado preparado.

    Para ``|0_L>``: ``<g_i> = +1`` (i=1..4), ``<Z_L> = +1`` e ``<X_L> = 0``.
    Para ``|1_L>``: ``<g_i> = +1`` (i=1..4), ``<Z_L> = -1`` e ``<X_L> = 0``.
    """
    if isinstance(logical_bit, bool) or logical_bit not in (0, 1):
        raise ValueError(f"FAIL_CLOSED: logical_bit deve ser 0 ou 1, obtido {logical_bit!r}")

    state = Statevector.from_instruction(qc)

    checks: dict[str, Pauli] = {}
    for i, s in enumerate(STABILIZERS, start=1):
        checks[f"g{i}_{s}"] = Pauli(s)
    checks["Z_L"] = Pauli(Z_LOGICAL)
    checks["X_L"] = Pauli(X_LOGICAL)

    expected_z = 1.0 if logical_bit == 0 else -1.0
    results: dict[str, dict[str, Any]] = {}
    for label, op in checks.items():
        exp_val = float(state.expectation_value(op).real)
        if label == "X_L":
            expected = 0.0
        elif label == "Z_L":
            expected = expected_z
        else:
            expected = 1.0
        results[label] = {
            "expectation": exp_val,
            "expected": expected,
            "pass": bool(abs(exp_val - expected) < 1e-8),
        }
    return results


def build_513_smoke_test_stabilizers() -> list[tuple[str, QuantumCircuit]]:
    """Constrói circuitos de medição de cada estabilizador ``g_i`` (base rotacionada)."""
    circuits: list[tuple[str, QuantumCircuit]] = []
    paulis = {
        "g1_XZZXI": ["x", "z", "z", "x", "i"],
        "g2_IXZZX": ["i", "x", "z", "z", "x"],
        "g3_XIXZZ": ["x", "i", "x", "z", "z"],
        "g4_ZXIXZ": ["z", "x", "i", "x", "z"],
    }
    for name, basis in paulis.items():
        qc = QuantumCircuit(5, 4, name=f"stab_meas_{name}")
        qc.compose(build_513_encoding_verified(), inplace=True)
        idx = 0
        for q, p in enumerate(basis):
            if p == "x":
                qc.h(q)
            elif p == "y":
                qc.sdg(q)
                qc.h(q)
            if p != "i":
                qc.measure(q, idx)
                idx += 1
        circuits.append((name, qc))
    return circuits


def circuit_513_to_openqasm3(qc: QuantumCircuit) -> str:
    """Serializa o circuito ``[[5,1,3]]`` em OpenQASM 3 canônico."""
    if not isinstance(qc, QuantumCircuit):
        raise StatevectorOracleError(
            f"FAIL_CLOSED: qc deve ser QuantumCircuit, obtido {type(qc).__name__}"
        )
    qasm3 = qasm3_dumps(qc)
    if not qasm3.endswith("\n"):
        qasm3 += "\n"
    return qasm3


def build_513_execution_envelope(
    qc: QuantumCircuit | None = None,
    *,
    logical_bit: int = 0,
    seed: int = 42,
    shots: int = 1,
    execution_regime: str = QEC_513_EXECUTION_REGIME,
    provider: str = QEC_513_PROVIDER,
    backend_name: str = QEC_513_BACKEND_NAME,
    authority_eligible: bool = False,
    signer_id: str = QEC_513_SIGNER_ID,
    signed_at: str | None = None,
    payload: Mapping[str, Any] | None = None,
) -> ProvenanceEnvelope:
    """Verifica o circuito ``[[5,1,3]]`` e emite envelope ``quantum-execution-envelope.schema.json``."""
    if authority_eligible is not False:
        raise StatevectorOracleError(
            "FAIL_CLOSED: authority_eligible != false é proibido; resultados de verificação "
            "quântica nunca constituem autoridade de execução."
        )
    if execution_regime != QEC_513_EXECUTION_REGIME:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: a verificação statevector do [[5,1,3]] opera exclusivamente em "
            f"{QEC_513_EXECUTION_REGIME!r}, obtido {execution_regime!r}"
        )
    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: seed determinística obrigatória (inteiro >= 0), obtido {seed!r}"
        )
    if isinstance(shots, bool) or not isinstance(shots, int) or shots < 1:
        raise StatevectorOracleError(f"FAIL_CLOSED: shots deve ser inteiro >= 1, obtido {shots!r}")
    if not isinstance(signer_id, str) or not signer_id.strip():
        raise StatevectorOracleError("FAIL_CLOSED: signer_id obrigatório e não vazio.")

    t_prep_start = time.perf_counter()
    circuit = build_513_logical_state(logical_bit=logical_bit) if qc is None else qc
    t_preparacao = max(0.0, time.perf_counter() - t_prep_start)

    t_cod_start = time.perf_counter()
    openqasm3 = circuit_513_to_openqasm3(circuit)
    circuit_hash = hashlib.sha256(openqasm3.encode("utf-8")).hexdigest()
    t_codificacao = max(0.0, time.perf_counter() - t_cod_start)

    t_exec_start = time.perf_counter()
    stabilizer_results = verify_513_stabilizers(circuit, logical_bit=logical_bit)
    t_execucao = max(0.0, time.perf_counter() - t_exec_start)

    t_mitigacao = 0.0

    t_post_start = time.perf_counter()
    all_pass = all(entry["pass"] for entry in stabilizer_results.values())
    resolved_signed_at = signed_at if signed_at is not None else _default_utc_timestamp()
    sdk_version = f"qiskit=={qiskit.__version__}"
    merged_payload: dict[str, Any] = dict(payload) if payload is not None else {}
    merged_payload.setdefault("code", "[[5,1,3]]")
    merged_payload.setdefault("logical_bit", logical_bit)
    merged_payload.setdefault("num_qubits", circuit.num_qubits)
    merged_payload.setdefault("gate_count", len(circuit.data))
    merged_payload.setdefault("all_stabilizers_pass", all_pass)
    merged_payload.setdefault("stabilizers", stabilizer_results)
    t_pos_processamento = max(0.0, time.perf_counter() - t_post_start)

    timing_breakdown: dict[str, float] = {
        "T_preparação": t_preparacao,
        "T_codificação": t_codificacao,
        "T_execução": t_execucao,
        "T_mitigação": t_mitigacao,
        "T_pós-processamento": t_pos_processamento,
        "T_total": t_preparacao + t_codificacao + t_execucao + t_mitigacao + t_pos_processamento,
    }
    merged_payload.setdefault("timing_breakdown", timing_breakdown)
    merged_payload.setdefault("codesign_budget", dict(QEC_513_CODESIGN_BUDGET))

    envelope: dict[str, Any] = {
        "schema_version": QUANTUM_ENVELOPE_SCHEMA_VERSION,
        "execution_regime": execution_regime,
        "provider": provider,
        "backend_name": backend_name,
        "sdk_version": sdk_version,
        "circuit_ir_format": "openqasm3",
        "circuit_hash": circuit_hash,
        "seed": seed,
        "shots": shots,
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

    digest = compute_provenance_payload_sha256(envelope)
    envelope["provenance_signature"]["payload_sha256"] = digest
    envelope["provenance_signature"]["signature_hex"] = digest

    try:
        validated = validate_quantum_execution_envelope(envelope)
    except QuantumEnvelopeError as exc:
        raise StatevectorOracleError(str(exc)) from exc
    return ProvenanceEnvelope(
        envelope=validated,
        openqasm3=openqasm3,
        circuit_hash=circuit_hash,
        payload_sha256=digest,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Executa a verificação do circuito ``[[5,1,3]]`` via CLI sem efeitos colaterais no import."""
    parser = argparse.ArgumentParser(description="Verificação do circuito de encoding [[5,1,3]].")
    parser.add_argument(
        "--write-qasm",
        default=None,
        help="caminho opcional para exportar o arquivo OPENQASM 2.0",
    )
    parser.add_argument(
        "--envelope-json",
        default=None,
        help="caminho opcional para salvar o envelope quantum-execution-envelope.schema.json",
    )
    parser.add_argument("--seed", type=int, default=42, help="seed determinística do envelope")
    args = parser.parse_args(argv)

    print("=" * 60)
    print("VERIFICACAO DO CIRCUITO [[5,1,3]] (arkhe-quantum-validator)")
    print("=" * 60)

    qc = build_513_encoding_verified()
    print("\n--- Circuito de Encoding (sintese de Clifford) ---")
    print(qc.draw(output="text"))

    print("\n--- Verificacao de Estabilizadores ---")
    results = verify_513_stabilizers(qc, logical_bit=0)
    all_pass = True
    for label, res in results.items():
        status = "PASS" if res["pass"] else "FAIL"
        all_pass = all_pass and res["pass"]
        print(
            f"  {label:10s}: <psi|{label}|psi> = {res['expectation']:+.6f} "
            f"(esperado {res['expected']:+.1f}) [{status}]"
        )

    if args.write_qasm:
        qasm_str = qasm2_dumps(qc)
        Path(args.write_qasm).write_text(qasm_str, encoding="utf-8")
        print(f"\nArquivo '{args.write_qasm}' gerado.")

    if args.envelope_json:
        provenance = build_513_execution_envelope(qc, logical_bit=0, seed=args.seed)
        Path(args.envelope_json).write_text(
            json.dumps(provenance.to_dict(), indent=2),
            encoding="utf-8",
        )
        print(f"\nEnvelope JSON salvo: {args.envelope_json}")

    qc1 = build_513_logical_state(logical_bit=1)
    res1 = verify_513_stabilizers(qc1, logical_bit=1)
    ok_one = all(entry["pass"] for entry in res1.values())
    print("\n--- Estado |1_L> (aplicando X_L) ---")
    print(f"  <Z_L> = {res1['Z_L']['expectation']:+.6f} (esperado -1 para |1_L>)")
    print(
        f"  <X_L> = {res1['X_L']['expectation']:+.6f} (esperado 0) -> {'PASS' if ok_one else 'FAIL'}"
    )

    print("\n--- Smoke Test: Medicao de Estabilizadores ---")
    for name, qc_s in build_513_smoke_test_stabilizers():
        print(f"  {name}: {qc_s.num_qubits} qubits, {len(qc_s.data)} operacoes")

    return 0 if (all_pass and ok_one) else 1


if __name__ == "__main__":
    sys.exit(main())
