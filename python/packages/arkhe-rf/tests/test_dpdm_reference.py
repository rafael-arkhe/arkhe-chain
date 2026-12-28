"""Testes do DPDM reference (fóton escuro como benchmark)."""

import numpy as np
import pytest
from scipy.constants import e, h

from arkhe_rf.dpdm_reference import DPDMReference


def test_mass_to_frequency_mapping():
    # m = 1e-6 eV → f = m·c²/h ≈ 241 MHz.
    dpdm = DPDMReference(mass_ev=1e-6)
    assert dpdm.frequency_hz / 1e6 == pytest.approx(241.0, rel=0.02)
    assert dpdm.period_s > 0.0


def test_frequency_grows_with_mass():
    light = DPDMReference(mass_ev=1e-6)
    heavy = DPDMReference(mass_ev=1e-4)
    assert heavy.frequency_hz > light.frequency_hz


def test_plasma_frequency_si_scale():
    # 1e6 cm⁻³ → f_p ≈ 8,98 MHz.
    dpdm = DPDMReference()
    f_p = dpdm.plasma_frequency(density_cm3=1e6)
    assert f_p / 1e6 == pytest.approx(8.98, rel=0.02)


def test_conversion_efficiency_degrades_with_perturbation():
    dpdm = DPDMReference()
    eff_clean = dpdm.conversion_efficiency(density_perturb=0.0)
    eff_noisy = dpdm.conversion_efficiency(density_perturb=1.0)
    assert eff_clean == pytest.approx(1.0)
    assert eff_noisy < eff_clean
    assert dpdm.conversion_efficiency(density_perturb=1.0) < 0.5


def test_generate_signal_shape_and_normalization():
    dpdm = DPDMReference(mass_ev=1e-6)
    sig = dpdm.generate_signal(duration_s=2.0, fs=100.0, baseband_freq_hz=5.0)
    assert len(sig["time"]) == 200
    assert len(sig["signal"]) == 200
    assert np.max(np.abs(sig["signal"])) == pytest.approx(1.0)
    assert sig["frequency"] == dpdm.frequency_hz
    assert sig["carrier_frequency_hz"] == dpdm.frequency_hz
    assert sig["baseband_freq_hz"] == pytest.approx(5.0)
    assert np.isfinite(sig["signal"]).all()


def test_generate_signal_saturation_flag():
    dpdm = DPDMReference(mass_ev=1e-6)
    clean = dpdm.generate_signal(density_perturb=0.0, baseband_freq_hz=10.0)
    saturated = dpdm.generate_signal(density_perturb=10.0, baseband_freq_hz=10.0)
    assert clean["is_saturated"] is False
    assert saturated["is_saturated"] is True
    assert saturated["density_perturb"] == 10.0


def test_generate_signal_rejects_nyquist_violation():
    """Guardrail #1: falha fechada com ValueError ao violar Nyquist em vez de gerar aliasing."""
    dpdm = DPDMReference(mass_ev=1e-6)
    with pytest.raises(ValueError, match="Nyquist"):
        dpdm.generate_signal(duration_s=1.0, fs=250.0)

    # Banda-base/IF exatamente no limite de Nyquist (25 * 5 = 125 Hz == fs / 2) ou acima falha fechado.
    with pytest.raises(ValueError, match="Nyquist"):
        dpdm.generate_signal(duration_s=1.0, fs=250.0, baseband_freq_hz=25.0, max_harmonic=5)

    with pytest.raises(ValueError, match="Nyquist"):
        dpdm.generate_signal(duration_s=1.0, fs=250.0, baseband_freq_hz=30.0, max_harmonic=5)

    # Entradas não positivas ou inválidas falham fechado.
    with pytest.raises(ValueError):
        dpdm.generate_signal(duration_s=1.0, fs=250.0, baseband_freq_hz=0.0)
    with pytest.raises(ValueError):
        dpdm.generate_signal(duration_s=1.0, fs=250.0, baseband_freq_hz=-10.0)
    with pytest.raises(ValueError):
        dpdm.generate_signal(duration_s=1.0, fs=0.0, baseband_freq_hz=10.0)
    with pytest.raises(ValueError):
        dpdm.generate_signal(duration_s=1.0, fs=250.0, baseband_freq_hz=10.0, max_harmonic=0)


def test_generate_signal_spectral_peaks_match_harmonics():
    """Verifica picos FFT exatos em 1×..5× (tolerância de 1 bin) em banda-base/IF e em ELF físico."""
    fs = 250.0
    duration_s = 4.0
    bin_hz = 1.0 / duration_s

    # 1) Modo banda-base/IF explícito para portadora VHF (m = 1e-6 eV -> ~241.8 MHz).
    dpdm_vhf = DPDMReference(mass_ev=1e-6)
    f0 = 10.0
    sig_bb = dpdm_vhf.generate_signal(
        duration_s=duration_s,
        fs=fs,
        density_perturb=0.0,
        baseband_freq_hz=f0,
        max_harmonic=5,
    )
    assert sig_bb["carrier_frequency_hz"] == dpdm_vhf.frequency_hz
    assert sig_bb["baseband_freq_hz"] == pytest.approx(f0)

    freqs = np.fft.rfftfreq(len(sig_bb["signal"]), d=1.0 / fs)
    mag = np.abs(np.fft.rfft(sig_bb["signal"]))
    top5_freqs = np.sort(freqs[np.argsort(mag)[-5:]])
    expected_harmonics = np.array([f0 * k for k in range(1, 6)])
    assert np.allclose(top5_freqs, expected_harmonics, atol=bin_hz)

    # 2) Modo físico direto em faixa ELF (m correspondente a f = 10 Hz, fs = 250 Hz > 2 * 10 * 5).
    elf_mass_ev = 10.0 * h / e
    dpdm_elf = DPDMReference(mass_ev=elf_mass_ev)
    sig_elf = dpdm_elf.generate_signal(
        duration_s=duration_s,
        fs=fs,
        density_perturb=0.0,
        max_harmonic=5,
    )
    assert sig_elf["baseband_freq_hz"] is None
    assert sig_elf["carrier_frequency_hz"] == pytest.approx(10.0, rel=1e-9)

    freqs_elf = np.fft.rfftfreq(len(sig_elf["signal"]), d=1.0 / fs)
    mag_elf = np.abs(np.fft.rfft(sig_elf["signal"]))
    top5_freqs_elf = np.sort(freqs_elf[np.argsort(mag_elf)[-5:]])
    assert np.allclose(top5_freqs_elf, expected_harmonics, atol=bin_hz)
