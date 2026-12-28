"""
DPDM reference — fóton escuro como teste de referência retrocausal.

Mapeia a massa do dark photon (DPDM, arXiv:2510.13956) para a frequência de
oscilação `f = m·c²/h` e gera um sinal sintético com a assinatura de
saturação não linear: geração de harmônicos e eficiência de conversão
ressonante degradada por δn/n. O sinal alimenta o pipeline RF/ELF como
benchmark controlado — se o pipeline marcar esses harmônicos como anomalia,
o modelo DPDM fornece a explicação física.

Para m = 1e-6 eV a frequência é ~241 MHz, banda VHF; o 8º harmônico
(~1,93 GHz) cai na faixa operacional do AntSDR.
"""

import math
from typing import TypedDict

import numpy as np
from scipy.constants import c, e, epsilon_0, h

__all__ = ["DPDMReference", "DPDMSignalResult"]

_MELECTRON_KG = 9.109e-31


class DPDMSignalResult(TypedDict):
    """Contrato tipado do sinal sintético gerado por `DPDMReference.generate_signal`."""

    time: np.ndarray
    signal: np.ndarray
    frequency: float
    carrier_frequency_hz: float
    baseband_freq_hz: float | None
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
        baseband_freq_hz: float | None = None,
        max_harmonic: int = 5,
    ) -> DPDMSignalResult:
        """
        Sintetiza o sinal de conversão DPDM → oscilação + harmônicos.

        Args:
            duration_s: Duração da janela (s).
            fs: Taxa de amostragem (Hz).
            density_perturb: Inomogeneidade de densidade δn/n aplicada.
            baseband_freq_hz: Frequência explícita em banda-base/IF (Hz) após
                downconversion SDR. Quando ``None``, sintetiza na frequência
                física ``self.frequency_hz`` exigindo ``fs > 2 * frequency_hz * max_harmonic``.
            max_harmonic: Ordem máxima do harmônico sintetizado (padrão ``5``).

        Raises:
            ValueError: Quando ``fs``, ``duration_s``, ``max_harmonic`` ou a
                frequência de síntese violam o critério de Nyquist.

        Returns:
            Dicionário ``DPDMSignalResult`` com ``time``, ``signal``, ``frequency``,
            ``carrier_frequency_hz``, ``baseband_freq_hz``, ``conversion_efficiency``,
            ``density_perturb`` e flag ``is_saturated``.
        """
        fs_val = float(fs)
        if not math.isfinite(fs_val) or fs_val <= 0.0:
            raise ValueError(f"Taxa de amostragem fs inválida ({fs!r}): exige valor finito > 0 Hz.")

        duration_val = float(duration_s)
        if not math.isfinite(duration_val) or duration_val <= 0.0:
            raise ValueError(f"Duração duration_s inválida ({duration_s!r}): exige valor finito > 0 s.")

        if not isinstance(max_harmonic, int) or isinstance(max_harmonic, bool) or max_harmonic < 1:
            raise ValueError(f"Ordem máxima max_harmonic inválida ({max_harmonic!r}): exige inteiro >= 1.")

        nyquist_hz = fs_val / 2.0
        if baseband_freq_hz is None:
            synth_freq_hz = self.frequency_hz
            if not math.isfinite(synth_freq_hz) or synth_freq_hz <= 0.0:
                raise ValueError(
                    f"Frequência física inválida ({synth_freq_hz!r} Hz): exige valor finito > 0 Hz."
                )
            max_signal_freq_hz = synth_freq_hz * max_harmonic
            if not (fs_val > 2.0 * max_signal_freq_hz):
                raise ValueError(
                    f"Violação de Nyquist (fail-closed): frequência física {synth_freq_hz:.6g} Hz "
                    f"com {max_harmonic} harmônicos atinge {max_signal_freq_hz:.6g} Hz >= "
                    f"f_Nyquist={nyquist_hz:.6g} Hz (fs={fs_val:.6g} Hz; exige "
                    f"fs > {2.0 * max_signal_freq_hz:.6g} Hz). Para síntese em banda-base/IF "
                    f"após downconversion SDR, forneça baseband_freq_hz explícito."
                )
            recorded_baseband_hz: float | None = None
        else:
            bb_hz = float(baseband_freq_hz)
            if not math.isfinite(bb_hz) or bb_hz <= 0.0:
                raise ValueError(
                    f"Frequência baseband_freq_hz inválida ({baseband_freq_hz!r}): exige valor finito > 0 Hz."
                )
            max_signal_freq_hz = bb_hz * max_harmonic
            if not (0.0 < max_signal_freq_hz < nyquist_hz):
                raise ValueError(
                    f"Violação de Nyquist (fail-closed): baseband_freq_hz={bb_hz:.6g} Hz "
                    f"com {max_harmonic} harmônicos atinge {max_signal_freq_hz:.6g} Hz >= "
                    f"f_Nyquist={nyquist_hz:.6g} Hz (fs={fs_val:.6g} Hz; exige "
                    f"0 < baseband_freq_hz * max_harmonic < fs / 2)."
                )
            synth_freq_hz = bb_hz
            recorded_baseband_hz = bb_hz

        n = int(round(duration_val * fs_val))
        if n <= 0:
            raise ValueError(
                f"Número de amostras inválido ({n}) para duration_s={duration_val} e fs={fs_val}."
            )

        t = np.linspace(0.0, duration_val, n, endpoint=False)
        base = np.sin(2 * np.pi * synth_freq_hz * t)

        conv_eff = self.conversion_efficiency(density_perturb)
        harmonics = np.zeros(n)
        for harmonic in range(2, max_harmonic + 1):
            eff = conv_eff / harmonic
            harmonics += eff * np.sin(2 * np.pi * synth_freq_hz * harmonic * t)

        signal = base + harmonics
        peak = float(np.max(np.abs(signal)))
        if peak > 0.0:
            signal /= peak

        return {
            "time": t,
            "signal": signal,
            "frequency": self.frequency_hz,
            "carrier_frequency_hz": self.frequency_hz,
            "baseband_freq_hz": recorded_baseband_hz,
            "conversion_efficiency": conv_eff,
            "density_perturb": float(density_perturb),
            "is_saturated": conv_eff < 0.5,
        }


if __name__ == "__main__":
    dpdm = DPDMReference(mass_ev=1e-6)
    print(f"Massa: {dpdm.mass_ev} eV -> Frequência: {dpdm.frequency_hz / 1e6:.2f} MHz")
    sig = dpdm.generate_signal(duration_s=1.0, fs=250.0, baseband_freq_hz=10.0)
    print(f"Banda-base/IF: {sig['baseband_freq_hz']:.2f} Hz")
    print(f"Eficiência de conversão: {sig['conversion_efficiency']:.2f}")
    print(f"Saturado: {sig['is_saturated']}")
