"""
Validador quântico V3.0 — decomposição parametrizada de Grover.
Gera circuito (Qiskit ou síntese v-chain com ancillas), simula e certifica. (v10.33)
"""

from __future__ import annotations

import hashlib
import os
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from arkhe_rf.quantum_envelope import (
    QUANTUM_ENVELOPE_SCHEMA_VERSION,
    VALID_EXECUTION_REGIMES,
    QuantumEnvelopeError,
    build_codesign_budget,
    build_timing_breakdown,
    compute_provenance_payload_sha256,
    validate_quantum_execution_envelope,
)

from arkhe_quantum_validator.statevector_oracle import (
    _RFC3339_RE,
    StatevectorOracleError,
    _validate_seed,
)

try:
    import qiskit
    import qiskit.qasm3 as qasm3
    import qiskit_aer
    from qiskit import ClassicalRegister, QuantumCircuit, QuantumRegister
    from qiskit.circuit.library import grover_operator
    from qiskit.transpiler.preset_passmanagers import generate_preset_pass_manager
    from qiskit_aer import AerSimulator
    from qiskit_aer.noise import NoiseModel
except ImportError as exc:  # pragma: no cover
    raise RuntimeError(
        "validator_v3 requires qiskit e qiskit-aer (instale o extra 'quantum' no workspace uv)"
    ) from exc

_BASIS_GATES = ["cx", "t", "tdg", "p", "h", "rz", "x", "ccx", "measure"]
_VALIDATOR_SIGNER_ID = "arkhe-quantum-validator-v3"
_DEFAULT_DETERMINISTIC_SIGNED_AT = "1970-01-01T00:00:00Z"


def _detect_sdk_version() -> str:
    qiskit_ver = getattr(qiskit, "__version__", "unknown")
    aer_ver = getattr(qiskit_aer, "__version__", "unknown")
    return f"qiskit=={qiskit_ver};qiskit-aer=={aer_ver}"


def _execute_aer_and_build_envelope(
    qc_t: QuantumCircuit,
    *,
    shots: int,
    seed: int | None,
    execution_regime: str,
    noise_model: Any | None,
    calibration_timestamp: str | None,
    signed_at: str | None,
    signer_id: str,
    payload_builder: Callable[[dict[str, int]], Mapping[str, Any]],
    t_preparation_ms: float = 0.0,
    t_encoding_ms: float = 0.0,
    physical_error_rate: float = 0.0,
) -> tuple[dict[str, int], dict[str, Any], str]:
    """Executa circuito transpilado no AerSimulator e emite envelope validado fail-closed."""
    if not isinstance(execution_regime, str) or execution_regime not in VALID_EXECUTION_REGIMES:
        raise ValueError(
            f"FAIL_CLOSED: execution_regime inválido: {execution_regime!r}. "
            f"Valores aceitos: {sorted(VALID_EXECUTION_REGIMES)}."
        )

    if execution_regime == "ibm_quantum_qpu":
        token = os.environ.get("IBM_QUANTUM_TOKEN", "").strip()
        if not token:
            raise RuntimeError(
                "FAIL_CLOSED: credenciais IBM Quantum Runtime ausentes "
                "(IBM_QUANTUM_TOKEN não configurado)."
            )
        raise RuntimeError(
            "FAIL_CLOSED: execução QPU remota em ibm_quantum_qpu bloqueada sem sessão "
            "IBM Quantum Runtime autenticada."
        )

    if execution_regime == "azure_quantum_qpu":
        resource_id = os.environ.get("AZURE_QUANTUM_RESOURCE_ID", "").strip()
        location = os.environ.get("AZURE_QUANTUM_LOCATION", "").strip()
        if not resource_id or not location:
            raise RuntimeError(
                "FAIL_CLOSED: credenciais Azure Quantum ausentes "
                "(AZURE_QUANTUM_RESOURCE_ID / AZURE_QUANTUM_LOCATION)."
            )
        raise RuntimeError(
            "FAIL_CLOSED: execução QPU remota em azure_quantum_qpu bloqueada sem workspace "
            "Azure Quantum autenticado."
        )

    if execution_regime == "local_aer_ideal":
        if noise_model is not None:
            raise ValueError(
                "FAIL_CLOSED: noise_model não pode ser informado no regime local_aer_ideal; "
                "utilize execution_regime='local_aer_noisy'."
            )
        if calibration_timestamp is not None and (
            not isinstance(calibration_timestamp, str)
            or not _RFC3339_RE.fullmatch(calibration_timestamp)
        ):
            raise ValueError(
                "FAIL_CLOSED: calibration_timestamp fora do formato RFC 3339: "
                f"{calibration_timestamp!r}"
            )
        noise_model_applied = False
    else:
        # local_aer_noisy
        if noise_model is None or not isinstance(noise_model, NoiseModel):
            raise ValueError(
                "FAIL_CLOSED: local_aer_noisy exige uma instância válida de "
                "qiskit_aer.noise.NoiseModel."
            )
        if not isinstance(calibration_timestamp, str) or not _RFC3339_RE.fullmatch(
            calibration_timestamp
        ):
            raise ValueError(
                "FAIL_CLOSED: local_aer_noisy exige calibration_timestamp válido no formato RFC 3339."
            )
        noise_model_applied = True

    validated_seed = _validate_seed(seed)
    sim_kwargs: dict[str, Any] = {"seed_simulator": validated_seed}
    if noise_model is not None:
        sim_kwargs["noise_model"] = noise_model

    run_kwargs: dict[str, Any] = {"shots": shots, "seed_simulator": validated_seed}

    t_exec0 = time.perf_counter()
    counts = dict(AerSimulator(**sim_kwargs).run(qc_t, **run_kwargs).result().get_counts())
    t_post0 = time.perf_counter()

    qasm3_src = str(qasm3.dumps(qc_t))
    circuit_hash_sha256 = hashlib.sha256(qasm3_src.encode("utf-8")).hexdigest()
    sdk_version = _detect_sdk_version()
    resolved_signed_at = (
        signed_at
        if signed_at is not None
        else (
            calibration_timestamp
            if calibration_timestamp is not None
            else _DEFAULT_DETERMINISTIC_SIGNED_AT
        )
    )
    payload_dict = dict(payload_builder(counts))
    t_post1 = time.perf_counter()
    payload_dict.setdefault(
        "timing_breakdown",
        build_timing_breakdown(
            t_preparation_ms=t_preparation_ms,
            t_encoding_ms=t_encoding_ms,
            t_execution_ms=(t_post0 - t_exec0) * 1000.0,
            t_mitigation_ms=0.0,
            t_postprocessing_ms=(t_post1 - t_post0) * 1000.0,
        ),
    )
    payload_dict.setdefault(
        "codesign_budget",
        build_codesign_budget(
            physical_qubits=max(1, int(qc_t.num_qubits)),
            logical_qubits=0,
            code_distance=1,
            physical_error_rate=physical_error_rate,
            erasure_rate=0.0,
        ),
    )

    envelope: dict[str, Any] = {
        "schema_version": QUANTUM_ENVELOPE_SCHEMA_VERSION,
        "execution_regime": execution_regime,
        "provider": "qiskit_aer_simulator",
        "backend_name": "aer_simulator",
        "sdk_version": sdk_version,
        "circuit_ir_format": "openqasm3",
        "circuit_hash": circuit_hash_sha256,
        "seed": validated_seed,
        "shots": shots,
        "calibration_timestamp": calibration_timestamp,
        "noise_model_applied": noise_model_applied,
        "authority_eligible": False,
        "provenance_signature": {
            "algorithm": "sha256-envelope-digest-v1",
            "payload_sha256": "",
            "signature_hex": "",
            "signer_id": signer_id,
            "signed_at": resolved_signed_at,
        },
        "payload": payload_dict,
    }
    digest = compute_provenance_payload_sha256(envelope)
    envelope["provenance_signature"]["payload_sha256"] = digest
    envelope["provenance_signature"]["signature_hex"] = digest

    try:
        validated_envelope = validate_quantum_execution_envelope(envelope)
    except QuantumEnvelopeError as exc:
        raise StatevectorOracleError(str(exc)) from exc
    return counts, validated_envelope, sdk_version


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
        execution_regime: str = "local_aer_ideal",
        noise_model: Any | None = None,
        calibration_timestamp: str | None = None,
        signed_at: str | None = None,
    ) -> dict[str, Any]:
        """Executa a validação quântica de resiliência via busca de Grover.

        Contrato:
        - ``latent_vector`` (sequência de floats com ``len >= 2``) ou ``target`` (bitstring
          binária com ``len >= 2``) define o estado marcado; passar ambos ou valores inválidos
          deve falhar de forma fechada (``ValueError``).
        - Quando ``use_ancilla=True``, sintetiza dinamicamente o oráculo e difusor Grover com
          decomposição ``v-chain`` para o ``target`` arbitrário (sem arquivo QASM estático nem
          sobrescrita fixa de ``target``).
        - Quando ``use_ancilla=False``, propaga ``marked=target`` para o circuito corrigido.
        - ``execution_regime`` aceita ``local_aer_ideal`` (padrão) e ``local_aer_noisy`` (exige
          ``noise_model`` do ``qiskit_aer`` e ``calibration_timestamp`` RFC 3339); regimes QPU
          (``ibm_quantum_qpu``, ``azure_quantum_qpu``) falham fechado sem credenciais.
        - ``seed`` (padrão ``42``; obrigatório >= 0) garante determinismo na transpilação e na
          simulação.
        - O retorno inclui ``execution_regime``, ``sdk_version``, ``noise_model_applied``,
          ``authority_eligible: False``, ``quantum_execution_envelope`` (e alias compatível
          ``execution_envelope``) validado contra ``schemas/quantum-execution-envelope.schema.json``.
        """
        if shots <= 0:
            raise ValueError(f"shots deve ser positivo, obtido {shots}.")
        if iters <= 0:
            raise ValueError(f"iters deve ser positivo, obtido {iters}.")
        if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
            raise StatevectorOracleError(
                f"FAIL_CLOSED: seed determinística obrigatória (inteiro >= 0), obtido {seed!r}"
            )

        t_prep0 = time.perf_counter()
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
        t_prep1 = time.perf_counter()
        decomposition = "ancilla" if self.use_ancilla else "qiskit"

        def _build_payload(sim_counts: dict[str, int]) -> dict[str, Any]:
            sim_fidelity = sim_counts.get(resolved_target, 0) / shots
            return {
                "marked_state": resolved_target,
                "fidelity": sim_fidelity,
                "is_resilient": sim_fidelity > 0.9,
                "decomposition": decomposition,
                "iters": iters,
                "counts_total": len(sim_counts),
            }

        counts, envelope, sdk_version = _execute_aer_and_build_envelope(
            qc_t,
            shots=shots,
            seed=seed,
            execution_regime=execution_regime,
            noise_model=noise_model,
            calibration_timestamp=calibration_timestamp,
            signed_at=signed_at,
            signer_id=_VALIDATOR_SIGNER_ID,
            payload_builder=_build_payload,
            t_preparation_ms=(t_prep1 - t_prep0) * 1000.0,
        )
        fidelity = counts.get(resolved_target, 0) / shots
        is_resilient = fidelity > 0.9

        return {
            "marked_state": resolved_target,
            "fidelity": fidelity,
            "is_resilient": is_resilient,
            "circuit_hash": envelope["circuit_hash"],
            "decomposition": decomposition,
            "shots": shots,
            "counts_total": len(counts),
            "execution_regime": execution_regime,
            "sdk_version": sdk_version,
            "noise_model_applied": envelope["noise_model_applied"],
            "authority_eligible": False,
            "quantum_execution_envelope": envelope,
            "execution_envelope": envelope,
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
