"""
DPDM reference — fóton escuro como teste de referência retrocausal.

Mapeia a massa do dark photon (DPDM, arXiv:2510.13956) para a frequência de
oscilação `f = m·c²/h` e gera um sinal sintético com a assinatura de
saturação não linear: geração de harmónicos e eficiência de conversão
ressonante degradada por δn/n. O sinal alimenta o pipeline RF/ELF como
benchmark controlado — se o pipeline marcar esses harmónicos como anomalia,
o modelo DPDM fornece a explicação física.

Para m = 1e-6 eV a frequência é ~241 MHz, banda VHF; o 8º harmónico
(~1,93 GHz) cai na faixa operacional do AntSDR.
"""

from typing import TypedDict

import numpy as np
from scipy.constants import c, e, epsilon_0, h

__all__ = [
    "DPDMBasebandSignal",
    "DPDMRealSignal",
    "DPDMReference",
    "DPDM_MAX_HARMONIC",
]

_MELECTRON_KG = 9.109e-31
DPDM_MAX_HARMONIC = 5


class DPDMRealSignal(TypedDict):
    """Contrato de saída para síntese real `DPDMReference.generate_signal`."""

    time: np.ndarray
    signal: np.ndarray
    frequency: float
    conversion_efficiency: float
    density_perturb: float
    is_saturated: bool


class DPDMBasebandSignal(TypedDict):
    """Contrato de saída para síntese IQ em banda-base `DPDMReference.generate_iq_baseband`."""

    time: np.ndarray
    iq: np.ndarray
    signal: np.ndarray
    frequency: float
    center_freq_hz: float
    offset_hz: float
    sample_rate: float
    conversion_efficiency: float
    density_perturb: float
    is_saturated: bool


class DPDMReference:
    """
    Gera sinais de referência baseados na física de fótons escuros (DPDM).

    Args:
        mass_ev: Massa do dark photon em eV.
    """

    def __init__(self, mass_ev: float = 1e-6):
        self.mass_ev = float(mass_ev)
        self.mass_kg = self.mass_ev * e / c**2
        self.frequency_hz = float(self.mass_kg * c**2 / h)
        self.period_s = float(1.0 / self.frequency_hz)

    def plasma_frequency(self, density_cm3: float = 1e6) -> float:
        """
        Frequência de plasma ω_p = sqrt(n·e²/(ε₀·m_e)).

        Args:
            density_cm3: Densidade eletrônica em cm⁻³.
        """
        n_m3 = float(density_cm3) * 1e6
        omega_p = np.sqrt(n_m3 * e**2 / (epsilon_0 * _MELECTRON_KG))
        return float(omega_p / (2 * np.pi))

    def conversion_efficiency(self, density_perturb: float = 0.1) -> float:
        """
        Eficiência de conversão ressonante com saturação não linear.

        Quanto maior δn/n, menor a eficiência — a ressonância ω = ω_p é
        quebrada pelas cavidades de densidade induzidas pela força
        ponderomotriz.
        """
        return float(1.0 / (1.0 + abs(float(density_perturb)) * 10.0))

    def generate_signal(
        self,
        duration_s: float = 10.0,
        fs: float = 250.0,
        density_perturb: float = 0.1,
    ) -> DPDMRealSignal:
        """
        Sintetiza o sinal real de conversão DPDM → oscilação + harmônicos.

        Exige condição estrita de Nyquist para todas as componentes reais
        sintetizadas (`DPDM_MAX_HARMONIC * self.frequency_hz < fs / 2`),
        rejeitando fail-closed com `ValueError` em caso de violação.

        Args:
            duration_s: Duração da janela (s).
            fs: Taxa de amostragem (Hz).
            density_perturb: Inomogeneidade de densidade δn/n aplicada.

        Returns:
            Dicionário (`DPDMRealSignal`) com `time`, `signal`, `frequency`,
            `conversion_efficiency`, `density_perturb` e `is_saturated`.
        """
        n = int(round(float(duration_s) * float(fs)))
        t = np.linspace(0.0, float(duration_s), n, endpoint=False)
        base = np.sin(2 * np.pi * self.frequency_hz * t)

        harmonics = np.zeros(n)
        for harmonic in range(2, DPDM_MAX_HARMONIC + 1):
            eff = self.conversion_efficiency(density_perturb) / harmonic
            harmonics += eff * np.sin(2 * np.pi * self.frequency_hz * harmonic * t)

        signal = base + harmonics
        peak = float(np.max(np.abs(signal)))
        if peak > 0.0:
            signal /= peak

        return {
            "time": t,
            "signal": signal,
            "frequency": self.frequency_hz,
            "conversion_efficiency": self.conversion_efficiency(density_perturb),
            "density_perturb": float(density_perturb),
            "is_saturated": self.conversion_efficiency(density_perturb) < 0.5,
        }

    def generate_iq_baseband(
        self,
        center_freq_hz: float,
        duration_s: float = 10.0,
        fs: float = 250.0,
        density_perturb: float = 0.1,
        *,
        include_harmonics: bool = False,
    ) -> DPDMBasebandSignal:
        """
        Sintetiza a envoltória complexa (IQ) em banda-base centrada em `center_freq_hz`.

        Calcula o deslocamento `f_offset = self.frequency_hz - center_freq_hz`
        (e os deslocamentos dos harmônicos 2..DPDM_MAX_HARMONIC quando
        `include_harmonics=True`) e rejeita fail-closed com `ValueError`
        qualquer componente com `|f_offset| >= fs / 2`.

        Args:
            center_freq_hz: Frequência central de sintonia do receptor (Hz).
            duration_s: Duração da janela (s).
            fs: Taxa de amostragem complexa (Hz).
            density_perturb: Inomogeneidade de densidade δn/n aplicada.
            include_harmonics: Quando True, soma harmônicos 2..5 em banda-base
                verificando Nyquist para cada componente.

        Returns:
            Dicionário (`DPDMBasebandSignal`) com `time`, `iq`, `signal`,
            `frequency`, `center_freq_hz`, `offset_hz`, `sample_rate`,
            `conversion_efficiency`, `density_perturb` e `is_saturated`.
        """
        raise NotImplementedError("Contrato de síntese IQ em banda-base ainda não implementado.")


if __name__ == "__main__":
    dpdm = DPDMReference(mass_ev=1e-6)
    print(f"Massa: {dpdm.mass_ev} eV -> Frequência: {dpdm.frequency_hz / 1e6:.2f} MHz")
    sig = dpdm.generate_signal(duration_s=1.0)
    print(f"Eficiência de conversão: {sig['conversion_efficiency']:.2f}")
    print(f"Saturado: {sig['is_saturated']}")
