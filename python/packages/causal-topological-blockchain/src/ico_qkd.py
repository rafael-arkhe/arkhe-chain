"""
Módulo QKD-ICO: Protocolo de distribuição de chaves quânticas
com ordem causal indefinida (Spencer-Wood, 2025).

A detecção de Eve ocorre via medição do qubit de controle,
sem comparação pública de subconjunto da chave.

Referências:
- Spencer-Wood, H. (2025). Indefinite causal key distribution.
  J. Phys. A: Math. Theor. 58 495303. DOI: 10.1088/1751-8121/ae1e44
- Valibouse et al. (2026). Experimental QKD in an Indefinite Causal Order.
  arXiv:2608.13561
"""

from dataclasses import dataclass

import numpy as np
from scipy import stats


@dataclass
class ICOQKDResult:
    """Resultado de uma sessão QKD-ICO."""

    key: bytes
    control_measurements: list[int]
    detection_probability: float
    session_aborted: bool = False
    abort_reason: str = ""
    n_qubits_used: int = 0


class ICOQKDProtocol:
    """
    Protocolo QKD-ICO de Spencer-Wood (2025).

    O quantum switch coloca as operações de Alice e Bob em superposição
    de ordens causais:

        |Ψ⟩ = (1/√2)(|A antes de B⟩ + |B antes de A⟩)

    A medição do qubit de controle revela se Eve perturbou a interferência.
    A probabilidade de detecção é proporcional ao termo de interferência
    2·Re(α*β), que é máximo quando as amplitudes são iguais.
    """

    def __init__(
        self,
        n_qubits: int = 500,
        p_detect_honest: float = 0.001,
        p_detect_eve: float = 0.15,
        seed: int | None = None,
        rng: np.random.Generator | None = None,
    ):
        if seed is not None and rng is not None:
            raise ValueError("Forneça apenas 'seed' ou 'rng', não ambos.")
        self.n_qubits = n_qubits
        self.p_detect_honest = p_detect_honest
        self.p_detect_eve = p_detect_eve
        self.detection_threshold = 1
        self.n_detected_total = 0
        self.seed = seed
        self._rng = rng if rng is not None else np.random.default_rng(seed)

    def calibrate_threshold(self, alpha: float = 0.01) -> int:
        """Calibra k tal que P(Bin(n, p_honest) >= k) <= alpha."""
        k = 0
        while stats.binom.sf(k - 1, self.n_qubits, self.p_detect_honest) > alpha:
            k += 1
        self.detection_threshold = max(1, k)
        return self.detection_threshold

    def _quantum_switch_amplitude(
        self, phase_control: float, eve_perturbation: float = 0.0
    ) -> tuple[complex, complex]:
        """
        Modela o quantum switch com amplitudes complexas.

        α = amplitude de |A antes de B⟩
        β = amplitude de |B antes de A⟩

        Eve, ao interceptar, introduz uma perturbação de fase
        que reduz a visibilidade da interferência.
        """
        alpha = np.exp(1j * phase_control) / np.sqrt(2)
        beta = np.exp(-1j * phase_control) / np.sqrt(2)

        if eve_perturbation > 0:
            alpha = alpha * np.exp(1j * eve_perturbation)
            beta = beta * np.exp(-1j * eve_perturbation)

        return alpha, beta

    def _detection_probability(
        self, has_eve: bool, eve_strength: float = 0.3, phase_control: float = 0.0
    ) -> float:
        """
        Probabilidade de detecção derivada da interferência do quantum switch:

            p_det = (1 - (1 - 2 * p_detect_honest) * 2 * Re(α* β)) / 2

        Requer ``0.0 <= eve_strength <= 1.0`` (falha fechada com ``ValueError``)
        e garante ``p_det ∈ [p_detect_honest, 1.0]``.
        """
        if not (0.0 <= eve_strength <= 1.0):
            raise ValueError(f"eve_strength deve estar em [0.0, 1.0], recebido: {eve_strength}")
        eve_perturbation = float(eve_strength) * (np.pi / 2.0) if has_eve else 0.0
        alpha, beta = self._quantum_switch_amplitude(phase_control, eve_perturbation)
        interference = float(2.0 * np.real(np.conj(alpha) * beta))
        baseline_visibility = 1.0 - 2.0 * self.p_detect_honest
        p_det = (1.0 - baseline_visibility * interference) / 2.0
        return float(np.clip(p_det, self.p_detect_honest, 1.0))

    def run_session(
        self,
        has_eve: bool = False,
        eve_intercept_prob: float = 0.0,
        eve_strength: float = 0.3,
        seed: int | None = None,
        rng: np.random.Generator | None = None,
        phase_control: float = 0.0,
    ) -> ICOQKDResult:
        """
        Executa uma sessão de QKD-ICO com gerador aleatório isolado.

        Args:
            has_eve: se True, Eve está presente
            eve_intercept_prob: fração de qubits interceptados
            eve_strength: força normalizada da perturbação de fase de Eve em [0.0, 1.0]
            seed: semente opcional para reprodutibilidade determinística isolada
            rng: instância opcional de ``np.random.Generator`` para esta sessão
            phase_control: fase de controle do quantum switch (radianos)
        """
        if seed is not None and rng is not None:
            raise ValueError("Forneça apenas 'seed' ou 'rng', não ambos.")
        if rng is not None:
            session_rng = rng
        elif seed is not None:
            session_rng = np.random.default_rng(seed)
        else:
            session_rng = self._rng

        p_det_honest = self._detection_probability(False, 0.0, phase_control=phase_control)
        p_det_eve = (
            self._detection_probability(True, eve_strength, phase_control=phase_control)
            if has_eve
            else p_det_honest
        )

        control_measurements = []
        key_bits = []
        n_detected = 0

        for _ in range(self.n_qubits):
            # Eve intercepta?
            if has_eve and session_rng.random() < eve_intercept_prob:
                p_det = p_det_eve
            else:
                p_det = p_det_honest

            # Detecção?
            if session_rng.random() < p_det:
                control_measurements.append(1)
                n_detected += 1
            else:
                control_measurements.append(0)

            # Bit de chave (simulado)
            key_bits.append(int(session_rng.integers(0, 2)))

        self.n_detected_total = n_detected
        session_aborted = n_detected >= self.detection_threshold

        if session_aborted:
            return ICOQKDResult(
                key=b"",
                control_measurements=control_measurements,
                detection_probability=n_detected / self.n_qubits,
                session_aborted=True,
                abort_reason=(
                    f"Eve detectado: {n_detected} medições "
                    f"de controle (limiar={self.detection_threshold})"
                ),
                n_qubits_used=self.n_qubits,
            )

        key = bytes(np.packbits(key_bits).tolist())
        return ICOQKDResult(
            key=key,
            control_measurements=control_measurements,
            detection_probability=n_detected / self.n_qubits,
            session_aborted=False,
            n_qubits_used=self.n_qubits,
        )

    def power_against_eve(self, p_eve: float) -> float:
        """Potência do teste contra Eve."""
        return stats.binom.sf(self.detection_threshold - 1, self.n_qubits, p_eve)
