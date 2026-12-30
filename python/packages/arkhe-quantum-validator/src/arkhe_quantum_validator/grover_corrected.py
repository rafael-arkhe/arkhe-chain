"""
Gerador QASM determinístico de busca de Grover (6 qubits) — compatível com Qiskit 2.x.

Migrado de ``rafael-arkhe/arkhe`` (``arkhe-grover``) para o workspace ``uv`` governado
em ``rafael-arkhe/arkhe-chain``, sem efeitos colaterais no import e com simulação
reprodutível por ``seed``.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import qiskit
import qiskit.qasm2 as qasm2
import qiskit.qasm3 as qasm3
from qiskit import QuantumCircuit
from qiskit.circuit.library import grover_operator
from qiskit.providers.basic_provider import BasicSimulator
from qiskit.transpiler.preset_passmanagers import generate_preset_pass_manager

from arkhe_quantum_validator.statevector_oracle import (
    ORACLE_EXECUTION_REGIME,
    ORACLE_PROVIDER,
    StatevectorOracleError,
    build_oracle_envelope,
)

N = 6
MARKED = "011001"
ITERS = 6
SHOTS = 8192
DEFAULT_SEED = 42
BASIS = ["cx", "t", "tdg", "p", "h", "rz", "x", "ccx", "measure"]
_GROVER_BACKEND_NAME = "basic_simulator"
_GROVER_SIGNER_ID = "arkhe-quantum-validator-grover-corrected"


def _validate_marked(marked: str, n: int) -> str:
    if (
        not isinstance(marked, str)
        or len(marked) < 2
        or any(bit not in ("0", "1") for bit in marked)
    ):
        raise ValueError(
            f"marked inválido: esperado bitstring binária com comprimento >= 2, obtido {marked!r}"
        )
    if n != len(marked):
        raise ValueError(f"Incompatibilidade entre n={n} e len(marked)={len(marked)}.")
    return marked


def build_grover_circuit(
    n: int = N,
    marked: str = MARKED,
    iters: int = ITERS,
) -> QuantumCircuit:
    """Constrói o circuito de busca de Grover de fase sobre ``n`` qubits."""
    marked = _validate_marked(marked, n)
    if iters <= 0:
        raise ValueError(f"iters deve ser positivo, obtido {iters}.")

    # Oracle de fase sobre N qubits (sem ancilla no registrador de busca):
    # marca |marked> com flip-X -> H-mcx-H -> desfaz flip-X.
    oracle = QuantumCircuit(n, name="oracle")
    for i, bit in enumerate(marked[::-1]):  # Qiskit LSB-first
        if bit == "0":
            oracle.x(i)
    oracle.h(n - 1)
    oracle.mcx(list(range(n - 1)), n - 1)
    oracle.h(n - 1)
    for i, bit in enumerate(marked[::-1]):
        if bit == "0":
            oracle.x(i)

    grover = grover_operator(oracle)

    qc = QuantumCircuit(n, n)
    qc.h(range(n))
    for _ in range(iters):
        qc.compose(grover, inplace=True)
    qc.measure(range(n), range(n))
    return qc


def format_qasm_document(
    qasm_body: str,
    n: int = N,
    marked: str = MARKED,
    iters: int = ITERS,
) -> str:
    """Adiciona cabeçalho documental ao OPENQASM 2.0 gerado pelo Qiskit."""
    header = (
        "// ARKHE OS — substrate KSM680 quantum task dispatch\n"
        f"// Grover: {n} qubits, marcado |{marked}>, {iters} iteracoes\n"
        "// Gerado via Qiskit qasm2.dumps() deterministico\n\n"
    )
    return f"{header}{qasm_body}"


def run_grover(
    n: int = N,
    marked: str = MARKED,
    iters: int = ITERS,
    shots: int = SHOTS,
    seed: int | None = DEFAULT_SEED,
    qasm_output_path: str | Path | None = None,
    signed_at: str | None = None,
) -> dict[str, Any]:
    """Transpila, simula deterministicamente e emite envelope ``local_aer_ideal`` validado."""
    if shots <= 0:
        raise ValueError(f"shots deve ser positivo, obtido {shots}.")
    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: seed determinística obrigatória (inteiro >= 0), obtido {seed!r}"
        )

    qc = build_grover_circuit(n=n, marked=marked, iters=iters)
    pm = generate_preset_pass_manager(
        optimization_level=1,
        basis_gates=BASIS,
        seed_transpiler=seed,
    )
    qc_t = pm.run(qc)
    counts = BasicSimulator().run(qc_t, shots=shots, seed_simulator=seed).result().get_counts()
    marked_count = counts.get(marked, 0)
    fidelity = marked_count / shots
    ops = dict(qc_t.count_ops())
    qasm_str = qasm2.dumps(qc_t)
    qasm3_str = qasm3.dumps(qc_t)

    provenance = build_oracle_envelope(
        openqasm3_source=qasm3_str,
        seed=seed,
        shots=shots,
        execution_regime=ORACLE_EXECUTION_REGIME,
        provider=ORACLE_PROVIDER,
        backend_name=_GROVER_BACKEND_NAME,
        sdk_version=f"qiskit=={qiskit.__version__}",
        authority_eligible=False,
        signer_id=_GROVER_SIGNER_ID,
        signed_at=signed_at,
        payload={
            "n": n,
            "marked": marked,
            "iters": iters,
            "marked_count": marked_count,
            "fidelity": fidelity,
            "ops": ops,
        },
    )

    saved_path: Path | None = None
    if qasm_output_path is not None:
        saved_path = Path(qasm_output_path)
        saved_path.write_text(
            format_qasm_document(qasm_str, n=n, marked=marked, iters=iters),
            encoding="utf-8",
        )

    return {
        "n": n,
        "marked": marked,
        "iters": iters,
        "shots": shots,
        "seed": seed,
        "marked_count": marked_count,
        "fidelity": fidelity,
        "counts": dict(counts),
        "ops": ops,
        "qasm": qasm_str,
        "qasm_path": str(saved_path) if saved_path is not None else None,
        "execution_envelope": provenance.to_dict(),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gerador QASM determinístico de Grover (Qiskit 2.x)"
    )
    parser.add_argument("--marked", default=MARKED, help="Bitstring alvo (padrão: 011001)")
    parser.add_argument("--iters", type=int, default=ITERS, help="Número de iterações de Grover")
    parser.add_argument("--shots", type=int, default=SHOTS, help="Número de shots de simulação")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Seed determinística")
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho opcional para salvar o circuito OPENQASM 2.0",
    )
    args = parser.parse_args(argv)

    result = run_grover(
        n=len(args.marked),
        marked=args.marked,
        iters=args.iters,
        shots=args.shots,
        seed=args.seed,
        qasm_output_path=args.output,
    )
    top = sorted(result["counts"].items(), key=lambda x: -x[1])[:4]
    print(f"ops: {result['ops']}")
    print(f"{result['marked']} -> {result['marked_count']}/{result['shots']}")
    print(f"top: {top}")
    if result["qasm_path"] is not None:
        print(f"\nQASM salvo: {result['qasm_path']} ({len(result['qasm'])} caracteres)")

    return 0 if result["fidelity"] > 0.9 else 1


if __name__ == "__main__":
    sys.exit(main())
