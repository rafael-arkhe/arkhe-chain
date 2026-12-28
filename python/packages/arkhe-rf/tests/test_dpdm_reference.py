"""Testes do DPDM reference (fóton escuro como benchmark)."""

import numpy as np
import pytest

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
    # m = 1e-14 eV → f ≈ 2,42 Hz; 5º harmônico ≈ 12,09 Hz < f_Nyquist = 50 Hz.
    dpdm = DPDMReference(mass_ev=1e-14)
    sig = dpdm.generate_signal(duration_s=2.0, fs=100.0)
    assert len(sig["time"]) == 200
    assert len(sig["signal"]) == 200
    assert np.max(np.abs(sig["signal"])) == pytest.approx(1.0)
    assert sig["frequency"] == dpdm.frequency_hz
    assert np.isfinite(sig["signal"]).all()


def test_generate_signal_saturation_flag():
    # m = 1e-14 eV respeita Nyquist para fs padrão de 250 Hz (5º harmônico ≈ 12,09 Hz < 125 Hz).
    dpdm = DPDMReference(mass_ev=1e-14)
    clean = dpdm.generate_signal(density_perturb=0.0)
    saturated = dpdm.generate_signal(density_perturb=10.0)
    assert clean["is_saturated"] is False
    assert saturated["is_saturated"] is True
    assert saturated["density_perturb"] == 10.0


def test_generate_signal_rejects_nyquist_violation():
    # Caso original de aliasing: 241,8 MHz amostrado a 250 Hz deve falhar fechado (fail-closed).
    dpdm_vhf = DPDMReference(mass_ev=1e-6)
    with pytest.raises(ValueError, match="Nyquist"):
        dpdm_vhf.generate_signal(duration_s=1.0, fs=250.0)

    # Fronteira exata de Nyquist para o maior harmônico (5 * f == fs / 2) também deve ser rejeitada.
    dpdm_low = DPDMReference(mass_ev=1e-14)
    fs_boundary = 2.0 * DPDM_MAX_HARMONIC * dpdm_low.frequency_hz
    with pytest.raises(ValueError, match="Nyquist"):
        dpdm_low.generate_signal(duration_s=1.0, fs=fs_boundary)

    # Taxa de amostragem ou duração não positivas devem falhar fechado.
    with pytest.raises(ValueError):
        dpdm_low.generate_signal(duration_s=1.0, fs=0.0)
    with pytest.raises(ValueError):
        dpdm_low.generate_signal(duration_s=0.0, fs=250.0)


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
