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

__all__ = [
    "DPDMBasebandSignal",
    "DPDMRealSignal",
    "DPDMReference",
    "DPDMSignalResult",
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


class DPDMSignalResult(DPDMRealSignal):
    """Contrato tipado do sinal sintético gerado por `DPDMReference.generate_signal`."""

    carrier_frequency_hz: float
    baseband_freq_hz: float | None


class DPDMReference:
    """
    Gera sinais de referência baseados na física de fótons escuros (DPDM).

    Args:
        mass_ev: Massa do dark photon em eV.
    """

    def __init__(self, mass_ev: float = 1e-6):
        mass = float(mass_ev)
        if not np.isfinite(mass) or mass <= 0.0:
            raise ValueError(f"FAIL_CLOSED: mass_ev deve ser finito e positivo (recebido: {mass_ev}).")
        self.mass_ev = mass
        self.mass_kg = self.mass_ev * e / c**2
        self.frequency_hz = float(self.mass_kg * c**2 / h)
        self.period_s = float(1.0 / self.frequency_hz)

    @staticmethod
    def _validate_sampling_params(
        duration_s: float,
        fs: float,
        density_perturb: float,
    ) -> tuple[float, float, int, float]:
        dur = float(duration_s)
        sample_rate = float(fs)
        perturb = float(density_perturb)
        if not np.isfinite(dur) or dur <= 0.0:
            raise ValueError(f"FAIL_CLOSED: duration_s deve ser finito e positivo (recebido: {duration_s}).")
        if not np.isfinite(sample_rate) or sample_rate <= 0.0:
            raise ValueError(f"FAIL_CLOSED: fs deve ser finito e positivo (recebido: {fs}).")
        if not np.isfinite(perturb):
            raise ValueError(f"FAIL_CLOSED: density_perturb deve ser finito (recebido: {density_perturb}).")
        n = int(round(dur * sample_rate))
        if n < 1:
            raise ValueError(
                f"FAIL_CLOSED: janela produz menos de 1 amostra (duration_s={dur}, fs={sample_rate})."
            )
        return dur, sample_rate, n, perturb

    @staticmethod
    def _validate_nyquist_real(max_freq_hz: float, fs: float) -> None:
        nyquist_hz = fs / 2.0
        if max_freq_hz >= nyquist_hz:
            raise ValueError(
                "FAIL_CLOSED: violação de Nyquist na síntese real — "
                f"maior componente {max_freq_hz:.6g} Hz >= fs/2 ({nyquist_hz:.6g} Hz). "
                "Aumente fs ou utilize generate_iq_baseband(center_freq_hz=..., fs=...)."
            )

    @staticmethod
    def _validate_nyquist_iq(offsets_hz: list[tuple[int, float]], fs: float) -> None:
        nyquist_hz = fs / 2.0
        for harmonic, offset_hz in offsets_hz:
            if abs(offset_hz) >= nyquist_hz:
                raise ValueError(
                    "FAIL_CLOSED: violação de Nyquist na síntese IQ em banda-base — "
                    f"harmônico {harmonic} com |f_offset|={abs(offset_hz):.6g} Hz >= fs/2 ({nyquist_hz:.6g} Hz)."
                )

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
        max_harmonic: int = DPDM_MAX_HARMONIC,
    ) -> DPDMSignalResult:
        """
        Sintetiza o sinal real de conversão DPDM → oscilação + harmônicos.

        Exige condição estrita de Nyquist para todas as componentes reais
        sintetizadas (`max_harmonic * f_synth < fs / 2`), rejeitando
        fail-closed com `ValueError` em caso de violação.

        Args:
            duration_s: Duração da janela (s).
            fs: Taxa de amostragem (Hz).
            density_perturb: Inomogeneidade de densidade δn/n aplicada.
            baseband_freq_hz: Frequência explícita em banda-base/IF (Hz) após
                downconversion SDR. Quando ``None``, sintetiza na frequência
                física ``self.frequency_hz`` exigindo ``fs > 2 * frequency_hz * max_harmonic``.
            max_harmonic: Ordem máxima do harmônico sintetizado (padrão ``DPDM_MAX_HARMONIC``).

        Raises:
            ValueError: Quando ``fs``, ``duration_s``, ``max_harmonic`` ou a
                frequência de síntese violam o critério de Nyquist.

        Returns:
            Dicionário ``DPDMSignalResult`` com ``time``, ``signal``, ``frequency``,
            ``carrier_frequency_hz``, ``baseband_freq_hz``, ``conversion_efficiency``,
            ``density_perturb`` e flag ``is_saturated``.
        """
        dur, sample_rate, n, perturb = self._validate_sampling_params(duration_s, fs, density_perturb)
        if not isinstance(max_harmonic, int) or isinstance(max_harmonic, bool) or max_harmonic < 1:
            raise ValueError(
                f"FAIL_CLOSED: ordem máxima max_harmonic inválida ({max_harmonic!r}): exige inteiro >= 1."
            )

        if baseband_freq_hz is None:
            synth_freq_hz = self.frequency_hz
            self._validate_nyquist_real(max_harmonic * synth_freq_hz, sample_rate)
            recorded_baseband_hz: float | None = None
        else:
            bb_hz = float(baseband_freq_hz)
            if not math.isfinite(bb_hz) or bb_hz <= 0.0:
                raise ValueError(
                    f"FAIL_CLOSED: baseband_freq_hz deve ser finito e positivo (recebido: {baseband_freq_hz!r})."
                )
            self._validate_nyquist_real(max_harmonic * bb_hz, sample_rate)
            synth_freq_hz = bb_hz
            recorded_baseband_hz = bb_hz

        t = np.linspace(0.0, dur, n, endpoint=False)
        base = np.sin(2 * np.pi * synth_freq_hz * t)
        conv_eff = self.conversion_efficiency(perturb)

        harmonics = np.zeros(n, dtype=np.float64)
        for harmonic in range(2, max_harmonic + 1):
            harmonics += (conv_eff / harmonic) * np.sin(2 * np.pi * synth_freq_hz * harmonic * t)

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
            "density_perturb": perturb,
            "is_saturated": conv_eff < 0.5,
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
        center = float(center_freq_hz)
        if not np.isfinite(center) or center < 0.0:
            raise ValueError(
                f"FAIL_CLOSED: center_freq_hz deve ser finito e não negativo (recebido: {center_freq_hz})."
            )
        dur, sample_rate, n, perturb = self._validate_sampling_params(duration_s, fs, density_perturb)

        f_offset = float(self.frequency_hz - center)
        max_harmonic = DPDM_MAX_HARMONIC if include_harmonics else 1
        offsets = [(h_idx, float(h_idx * self.frequency_hz - center)) for h_idx in range(1, max_harmonic + 1)]
        self._validate_nyquist_iq(offsets, sample_rate)

        t = np.linspace(0.0, dur, n, endpoint=False)
        conv_eff = self.conversion_efficiency(perturb)
        iq = np.exp(2j * np.pi * f_offset * t).astype(np.complex128)

        if include_harmonics:
            for h_idx, h_offset in offsets[1:]:
                iq += (conv_eff / h_idx) * np.exp(2j * np.pi * h_offset * t)
            peak = float(np.max(np.abs(iq)))
            if peak > 0.0:
                iq /= peak

        return {
            "time": t,
            "iq": iq,
            "signal": iq,
            "frequency": self.frequency_hz,
            "center_freq_hz": center,
            "offset_hz": f_offset,
            "sample_rate": sample_rate,
            "conversion_efficiency": conv_eff,
            "density_perturb": perturb,
            "is_saturated": conv_eff < 0.5,
        }


if __name__ == "__main__":
    dpdm = DPDMReference(mass_ev=1e-6)
    print(f"Massa: {dpdm.mass_ev} eV -> Frequência: {dpdm.frequency_hz / 1e6:.2f} MHz")
    sig = dpdm.generate_signal(duration_s=1.0, fs=250.0, baseband_freq_hz=10.0)
    print(f"Banda-base/IF: {sig['baseband_freq_hz']:.2f} Hz")
    iq_sig = dpdm.generate_iq_baseband(center_freq_hz=dpdm.frequency_hz - 25.0, duration_s=1.0, fs=250.0)
    print(f"Deslocamento IQ: {iq_sig['offset_hz']:.2f} Hz @ fs={iq_sig['sample_rate']:.1f} Hz")
    print(f"Eficiência de conversão: {sig['conversion_efficiency']:.2f}")
    print(f"Saturado: {sig['is_saturated']}")
