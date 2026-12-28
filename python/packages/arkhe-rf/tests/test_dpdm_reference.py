"""Testes do DPDM reference (fóton escuro como benchmark)."""

import numpy as np
import pytest
from scipy.constants import e, h

from arkhe_rf.dpdm_reference import DPDM_MAX_HARMONIC, DPDMReference
from arkhe_rf.features import compute_spectrum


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
    # Modo físico ELF: m = 1e-14 eV → f ≈ 2,42 Hz; 5º harmônico ≈ 12,09 Hz < f_Nyquist = 50 Hz.
    dpdm_elf = DPDMReference(mass_ev=1e-14)
    sig_elf = dpdm_elf.generate_signal(duration_s=2.0, fs=100.0)
    assert len(sig_elf["time"]) == 200
    assert len(sig_elf["signal"]) == 200
    assert np.max(np.abs(sig_elf["signal"])) == pytest.approx(1.0)
    assert sig_elf["frequency"] == dpdm_elf.frequency_hz
    assert sig_elf["carrier_frequency_hz"] == dpdm_elf.frequency_hz
    assert sig_elf["baseband_freq_hz"] is None
    assert np.isfinite(sig_elf["signal"]).all()

    # Modo banda-base/IF explícito para portadora VHF (m = 1e-6 eV).
    dpdm_vhf = DPDMReference(mass_ev=1e-6)
    sig_bb = dpdm_vhf.generate_signal(duration_s=2.0, fs=100.0, baseband_freq_hz=5.0)
    assert len(sig_bb["time"]) == 200
    assert len(sig_bb["signal"]) == 200
    assert np.max(np.abs(sig_bb["signal"])) == pytest.approx(1.0)
    assert sig_bb["frequency"] == dpdm_vhf.frequency_hz
    assert sig_bb["carrier_frequency_hz"] == dpdm_vhf.frequency_hz
    assert sig_bb["baseband_freq_hz"] == pytest.approx(5.0)
    assert np.isfinite(sig_bb["signal"]).all()


def test_generate_signal_saturation_flag():
    # m = 1e-14 eV respeita Nyquist para fs padrão de 250 Hz (5º harmônico ≈ 12,09 Hz < 125 Hz).
    dpdm = DPDMReference(mass_ev=1e-14)
    clean = dpdm.generate_signal(density_perturb=0.0)
    saturated = dpdm.generate_signal(density_perturb=10.0)
    assert clean["is_saturated"] is False
    assert saturated["is_saturated"] is True
    assert saturated["density_perturb"] == 10.0


def test_generate_signal_rejects_nyquist_violation():
    """Guardrail #1: falha fechada com ValueError ao violar Nyquist em vez de gerar aliasing."""
    # Caso original de aliasing: 241,8 MHz amostrado a 250 Hz deve falhar fechado (fail-closed).
    dpdm_vhf = DPDMReference(mass_ev=1e-6)
    with pytest.raises(ValueError, match="Nyquist"):
        dpdm_vhf.generate_signal(duration_s=1.0, fs=250.0)

    # Fronteira exata de Nyquist para o maior harmônico (5 * f == fs / 2) também deve ser rejeitada.
    dpdm_low = DPDMReference(mass_ev=1e-14)
    fs_boundary = 2.0 * DPDM_MAX_HARMONIC * dpdm_low.frequency_hz
    with pytest.raises(ValueError, match="Nyquist"):
        dpdm_low.generate_signal(duration_s=1.0, fs=fs_boundary)

    # Banda-base/IF exatamente no limite de Nyquist (25 * 5 = 125 Hz == fs / 2) ou acima falha fechado.
    with pytest.raises(ValueError, match="Nyquist"):
        dpdm_vhf.generate_signal(duration_s=1.0, fs=250.0, baseband_freq_hz=25.0, max_harmonic=5)

    with pytest.raises(ValueError, match="Nyquist"):
        dpdm_vhf.generate_signal(duration_s=1.0, fs=250.0, baseband_freq_hz=30.0, max_harmonic=5)

    # Entradas não positivas ou inválidas falham fechado.
    with pytest.raises(ValueError):
        dpdm_vhf.generate_signal(duration_s=1.0, fs=250.0, baseband_freq_hz=0.0)
    with pytest.raises(ValueError):
        dpdm_vhf.generate_signal(duration_s=1.0, fs=250.0, baseband_freq_hz=-10.0)
    with pytest.raises(ValueError):
        dpdm_low.generate_signal(duration_s=1.0, fs=0.0)
    with pytest.raises(ValueError):
        dpdm_low.generate_signal(duration_s=0.0, fs=250.0)
    with pytest.raises(ValueError):
        dpdm_vhf.generate_signal(duration_s=1.0, fs=250.0, baseband_freq_hz=10.0, max_harmonic=0)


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


@pytest.mark.parametrize("f_offset", [35.0, -40.0, 0.0])
def test_generate_iq_baseband_spectrum_peak_matches_offset(f_offset: float):
    """Teste consumidor (Guardrail #1): valida via compute_spectrum que o pico IQ coincide com f_offset."""
    dpdm = DPDMReference(mass_ev=1e-6)
    fs = 250.0
    duration_s = 1.0
    center_freq_hz = dpdm.frequency_hz - f_offset

    res = dpdm.generate_iq_baseband(
        center_freq_hz=center_freq_hz,
        duration_s=duration_s,
        fs=fs,
        density_perturb=0.1,
    )

    assert np.iscomplexobj(res["iq"])
    assert len(res["iq"]) == 250
    assert np.isfinite(res["iq"]).all()
    assert res["offset_hz"] == pytest.approx(f_offset)
    assert res["center_freq_hz"] == pytest.approx(center_freq_hz)
    assert res["sample_rate"] == pytest.approx(fs)

    freqs, psd_db = compute_spectrum(res["iq"], sample_rate=fs, fft_size=len(res["iq"]))
    peak_freq_hz = float(freqs[int(np.argmax(psd_db))])
    assert peak_freq_hz == pytest.approx(f_offset, abs=fs / len(res["iq"]))


def test_generate_iq_baseband_rejects_nyquist_violation():
    """Rejeita fail-closed qualquer componente com |f_offset| >= fs / 2."""
    dpdm = DPDMReference(mass_ev=1e-6)
    fs = 250.0

    # Fronteira exata positiva (+fs/2) e negativa (-fs/2) e além de Nyquist.
    for offset in (fs / 2.0, -fs / 2.0, 150.0, -200.0):
        with pytest.raises(ValueError, match="Nyquist"):
            dpdm.generate_iq_baseband(
                center_freq_hz=dpdm.frequency_hz - offset,
                duration_s=1.0,
                fs=fs,
            )

    # Harmônicos fora da banda com include_harmonics=True devem falhar fechado.
    with pytest.raises(ValueError, match="Nyquist"):
        dpdm.generate_iq_baseband(
            center_freq_hz=dpdm.frequency_hz - 25.0,
            duration_s=1.0,
            fs=fs,
            include_harmonics=True,
        )


def test_generate_iq_baseband_with_harmonics_in_band():
    """Quando todos os harmônicos cabem em (-fs/2, +fs/2), include_harmonics=True preserva o pico fundamental."""
    dpdm = DPDMReference(mass_ev=1e-14)  # f ≈ 2,42 Hz; 5º harmônico ≈ 12,09 Hz
    fs = 250.0
    center_freq_hz = 5.0
    expected_offset = dpdm.frequency_hz - center_freq_hz

    res = dpdm.generate_iq_baseband(
        center_freq_hz=center_freq_hz,
        duration_s=4.0,
        fs=fs,
        density_perturb=0.0,
        include_harmonics=True,
    )

    assert np.iscomplexobj(res["iq"])
    assert np.max(np.abs(res["iq"])) == pytest.approx(1.0)
    freqs, psd_db = compute_spectrum(res["iq"], sample_rate=fs, fft_size=len(res["iq"]))
    peak_freq_hz = float(freqs[int(np.argmax(psd_db))])
    assert peak_freq_hz == pytest.approx(expected_offset, abs=fs / len(res["iq"]))
