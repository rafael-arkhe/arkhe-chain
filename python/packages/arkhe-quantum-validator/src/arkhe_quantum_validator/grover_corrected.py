"""
Gerador QASM determinístico de busca de Grover (6 qubits) — compatível com Qiskit 2.x.

Migrado de ``rafael-arkhe/arkhe`` (``arkhe-grover``) para o workspace ``uv`` governado
em ``rafael-arkhe/arkhe-chain``, sem efeitos colaterais no import e com simulação
reprodutível por ``seed``.
"""

from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import qiskit.qasm2 as qasm2
from qiskit import QuantumCircuit
from qiskit.circuit.library import grover_operator
from qiskit.transpiler.preset_passmanagers import generate_preset_pass_manager

from arkhe_quantum_validator.statevector_oracle import StatevectorOracleError
from arkhe_quantum_validator.validator_v3 import _execute_aer_and_build_envelope

N = 6
MARKED = "011001"
ITERS = 6
SHOTS = 8192
DEFAULT_SEED = 42
BASIS = ["cx", "t", "tdg", "p", "h", "rz", "x", "ccx", "measure"]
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
    execution_regime: str = "local_aer_ideal",
    noise_model: Any | None = None,
    calibration_timestamp: str | None = None,
    signed_at: str | None = None,
) -> dict[str, Any]:
    """Transpila, simula deterministicamente e opcionalmente grava o QASM.

    Contrato:
    - ``execution_regime`` aceita ``local_aer_ideal`` (padrão) e ``local_aer_noisy`` (exige
      ``noise_model`` do ``qiskit_aer`` e ``calibration_timestamp`` RFC 3339); regimes QPU
      (``ibm_quantum_qpu``, ``azure_quantum_qpu``) falham fechado sem credenciais.
    - Retorna ``execution_regime``, ``sdk_version``, ``noise_model_applied``,
      ``authority_eligible: False``, ``quantum_execution_envelope`` (e alias compatível
      ``execution_envelope``) validado contra ``schemas/quantum-execution-envelope.schema.json``.
    """
    if shots <= 0:
        raise ValueError(f"shots deve ser positivo, obtido {shots}.")
    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise StatevectorOracleError(
            f"FAIL_CLOSED: seed determinística obrigatória (inteiro >= 0), obtido {seed!r}"
        )

    t_prep0 = time.perf_counter()
    qc = build_grover_circuit(n=n, marked=marked, iters=iters)
    pm = generate_preset_pass_manager(
        optimization_level=1,
        basis_gates=BASIS,
        seed_transpiler=seed,
    )
    qc_t = pm.run(qc)
    ops = dict(qc_t.count_ops())
    t_prep1 = time.perf_counter()

    def _build_payload(sim_counts: dict[str, int]) -> dict[str, Any]:
        sim_marked_count = sim_counts.get(marked, 0)
        return {
            "n": n,
            "marked": marked,
            "iters": iters,
            "marked_count": sim_marked_count,
            "fidelity": sim_marked_count / shots,
            "counts_total": len(sim_counts),
            "ops": ops,
        }

    counts, envelope, sdk_version = _execute_aer_and_build_envelope(
        qc_t,
        shots=shots,
        seed=seed,
        execution_regime=execution_regime,
        noise_model=noise_model,
        calibration_timestamp=calibration_timestamp,
        signed_at=signed_at,
        signer_id=_GROVER_SIGNER_ID,
        payload_builder=_build_payload,
        t_preparation_ms=(t_prep1 - t_prep0) * 1000.0,
    )
    marked_count = counts.get(marked, 0)
    fidelity = marked_count / shots
    qasm_str = qasm2.dumps(qc_t)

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
        "execution_regime": execution_regime,
        "sdk_version": sdk_version,
        "noise_model_applied": envelope["noise_model_applied"],
        "authority_eligible": False,
        "quantum_execution_envelope": envelope,
        "execution_envelope": envelope,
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
