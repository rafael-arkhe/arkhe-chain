"""
Validador quântico V3.0 — decomposição parametrizada de Grover.
Gera circuito (Qiskit ou síntese v-chain com ancillas), simula e certifica. (v10.33)
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

try:
    import qiskit
    import qiskit.qasm3 as qasm3
    from qiskit import ClassicalRegister, QuantumCircuit, QuantumRegister
    from qiskit.circuit.library import grover_operator
    from qiskit.providers.basic_provider import BasicSimulator
    from qiskit.transpiler.preset_passmanagers import generate_preset_pass_manager
except ImportError as exc:  # pragma: no cover
    raise RuntimeError(
        "validator_v3 requires qiskit (instale o extra 'quantum' no workspace uv)"
    ) from exc

from arkhe_quantum_validator.statevector_oracle import (
    ORACLE_EXECUTION_REGIME,
    ORACLE_PROVIDER,
    StatevectorOracleError,
    build_oracle_envelope,
)

_BASIS_GATES = ["cx", "t", "tdg", "p", "h", "rz", "x", "ccx", "measure"]
_VALIDATOR_BACKEND_NAME = "basic_simulator"
_VALIDATOR_SIGNER_ID = "arkhe-quantum-validator-v3"


def _validate_bitstring(marked: str) -> str:
    if (
        not isinstance(marked, str)
        or len(marked) < 2
        or any(bit not in ("0", "1") for bit in marked)
    ):
        raise ValueError(
            f"target inválido: esperado bitstring binária com comprimento >= 2, obtido {marked!r}"
        )
    return marked


def _apply_vchain_mcx(
    qc: QuantumCircuit,
    controls: Sequence,
    target_qubit,
    ancillas: Sequence,
) -> None:
    """Aplica porta multi-controlada X usando decomposição v-chain com ancillas limpas.

    Para ``k >= 3`` controles, exige ``k - 2`` ancillas iniciadas em ``|0>`` e descomputa
    todas elas de volta para ``|0>`` ao final da aplicação.
    """
    k = len(controls)
    if k == 0:
        qc.x(target_qubit)
        return
    if k == 1:
        qc.cx(controls[0], target_qubit)
        return
    if k == 2:
        qc.ccx(controls[0], controls[1], target_qubit)
        return

    required_ancillas = k - 2
    if len(ancillas) < required_ancillas:
        raise ValueError(
            f"Ancillas insuficientes para v-chain: necessário {required_ancillas}, "
            f"disponível {len(ancillas)}"
        )

    # Cômputo progressivo em cadeia V (v-chain).
    qc.ccx(controls[0], controls[1], ancillas[0])
    for i in range(2, k - 1):
        qc.ccx(controls[i], ancillas[i - 2], ancillas[i - 1])

    # Ação controlada sobre o qubit alvo.
    qc.ccx(controls[k - 1], ancillas[k - 3], target_qubit)

    # Descomputação reversa: restaura todas as ancillas para |0>.
    for i in range(k - 2, 1, -1):
        qc.ccx(controls[i], ancillas[i - 2], ancillas[i - 1])
    qc.ccx(controls[0], controls[1], ancillas[0])


class QuantumResilienceValidatorV3:
    def __init__(self, use_ancilla: bool = False):
        self.use_ancilla = use_ancilla
        self.script_path = Path(__file__).with_name("grover_corrected.py")

    @staticmethod
    def _resolve_target(
        latent_vector: Sequence[float] | None,
        target: str | None,
    ) -> str:
        if latent_vector is not None and target is not None:
            raise ValueError("Informe apenas 'latent_vector' ou 'target', não ambos.")
        if target is not None:
            return _validate_bitstring(target)
        if latent_vector is not None:
            if len(latent_vector) < 2:
                raise ValueError(
                    f"latent_vector inválido: esperado comprimento >= 2, obtido {len(latent_vector)}"
                )
            return "".join("1" if v > 0.5 else "0" for v in latent_vector)
        return "011001"

    def _build_corrected_circuit(
        self, n: int = 6, marked: str = "011001", iters: int = 6
    ) -> tuple[QuantumCircuit, int, str]:
        marked = _validate_bitstring(marked)
        if n != len(marked):
            raise ValueError(f"Incompatibilidade entre n={n} e len(marked)={len(marked)}.")
        if iters <= 0:
            raise ValueError(f"iters deve ser positivo, obtido {iters}.")

        oracle = QuantumCircuit(n, name="oracle")
        for i, bit in enumerate(marked[::-1]):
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
        return qc, n, marked

    def _build_vchain_ancilla_circuit(
        self, marked: str = "011001", iters: int = 6
    ) -> tuple[QuantumCircuit, int, str]:
        """Sintetiza circuito Grover parametrizado com decomposição v-chain (ancillas limpas).

        Contrato:
        - Aceita qualquer bitstring ``marked`` composta por ``'0'`` e ``'1'`` com ``len >= 2``.
        - Utiliza ``max(0, len(marked) - 3)`` qubits ancilla limpos (devolvidos a ``|0>`` ao
          final de cada aplicação de oráculo e difusor).
        - Retorna ``(circuito, num_qubits_dados, marked)`` com medição apenas nos qubits de dados.
        """
        marked = _validate_bitstring(marked)
        if iters <= 0:
            raise ValueError(f"iters deve ser positivo, obtido {iters}.")

        n = len(marked)
        num_ancillas = max(0, (n - 1) - 2)
        q = QuantumRegister(n, "q")
        c = ClassicalRegister(n, "c")
        if num_ancillas > 0:
            a = QuantumRegister(num_ancillas, "a")
            qc = QuantumCircuit(q, a, c)
            ancillas = list(a)
        else:
            qc = QuantumCircuit(q, c)
            ancillas = []

        controls = list(q[:-1])
        target_qubit = q[n - 1]
        zero_indices = [i for i, bit in enumerate(marked[::-1]) if bit == "0"]

        qc.h(q)
        for _ in range(iters):
            # Oráculo de fase para |marked> (ordem LSB-first do Qiskit).
            for idx in zero_indices:
                qc.x(q[idx])
            qc.h(target_qubit)
            _apply_vchain_mcx(qc, controls, target_qubit, ancillas)
            qc.h(target_qubit)
            for idx in zero_indices:
                qc.x(q[idx])

            # Difusor de Grover com a mesma decomposição v-chain.
            qc.h(q)
            qc.x(q)
            qc.h(target_qubit)
            _apply_vchain_mcx(qc, controls, target_qubit, ancillas)
            qc.h(target_qubit)
            qc.x(q)
            qc.h(q)

        qc.measure(q, c)
        return qc, n, marked

    def validate(
        self,
        latent_vector: Sequence[float] | None = None,
        shots: int = 8192,
        iters: int = 6,
        seed: int | None = 42,
        target: str | None = None,
        signed_at: str | None = None,
    ) -> dict:
        """Executa a validação quântica de resiliência via busca de Grover.

        Contrato:
        - ``latent_vector`` (sequência de floats com ``len >= 2``) ou ``target`` (bitstring
          binária com ``len >= 2``) define o estado marcado; passar ambos ou valores inválidos
          deve falhar de forma fechada (``ValueError``).
        - Quando ``use_ancilla=True``, sintetiza dinamicamente o oráculo e difusor Grover com
          decomposição ``v-chain`` para o ``target`` arbitrário (sem arquivo QASM estático nem
          sobrescrita fixa de ``target``).
        - Quando ``use_ancilla=False``, propaga ``marked=target`` para o circuito corrigido.
        - ``seed`` (padrão ``42``; obrigatório >= 0) garante determinismo na transpilação e na
          simulação e compõe o envelope ``local_aer_ideal`` com ``authority_eligible=False``.
        """
        if shots <= 0:
            raise ValueError(f"shots deve ser positivo, obtido {shots}.")
        if iters <= 0:
            raise ValueError(f"iters deve ser positivo, obtido {iters}.")
        if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: seed determinística obrigatória (inteiro >= 0), obtido {seed!r}"
            )

        resolved_target = self._resolve_target(latent_vector, target)

        if self.use_ancilla:
            qc, _, _ = self._build_vchain_ancilla_circuit(marked=resolved_target, iters=iters)
        else:
            qc, _, _ = self._build_corrected_circuit(
                n=len(resolved_target), marked=resolved_target, iters=iters
            )

        pm = generate_preset_pass_manager(
            optimization_level=1,
            basis_gates=_BASIS_GATES,
            seed_transpiler=seed,
        )
        qc_t = pm.run(qc)
        counts = BasicSimulator().run(qc_t, shots=shots, seed_simulator=seed).result().get_counts()
        fidelity = counts.get(resolved_target, 0) / shots
        is_resilient = fidelity > 0.9
        decomposition = "ancilla" if self.use_ancilla else "qiskit"
        qasm3_src = qasm3.dumps(qc_t)

        provenance = build_oracle_envelope(
            openqasm3_source=qasm3_src,
            seed=seed,
            shots=shots,
            execution_regime=ORACLE_EXECUTION_REGIME,
            provider=ORACLE_PROVIDER,
            backend_name=_VALIDATOR_BACKEND_NAME,
            sdk_version=f"qiskit=={qiskit.__version__}",
            authority_eligible=False,
            signer_id=_VALIDATOR_SIGNER_ID,
            signed_at=signed_at,
            payload={
                "marked_state": resolved_target,
                "fidelity": fidelity,
                "is_resilient": is_resilient,
                "decomposition": decomposition,
                "iters": iters,
                "counts_total": len(counts),
            },
        )

        return {
            "marked_state": resolved_target,
            "fidelity": fidelity,
            "is_resilient": is_resilient,
            "circuit_hash": provenance.circuit_hash,
            "decomposition": decomposition,
            "shots": shots,
            "counts_total": len(counts),
            "execution_envelope": provenance.to_dict(),
        }


if __name__ == "__main__":
    for anc in (False, True):
        r = QuantumResilienceValidatorV3(use_ancilla=anc).validate()
        print(
            f"decomposition={r['decomposition']:7s} "
            f"fidelity={r['fidelity']:.4f} "
            f"resilient={r['is_resilient']} "
            f"hash={r['circuit_hash']}"
        )
