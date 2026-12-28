"""Testes de física Doppler e do rastreador."""

import numpy as np
import pytest

from arkhe_rf import config as rf_config
from arkhe_rf.doppler import (
    DopplerTracker,
    doppler_shift_iq,
    estimate_leo_doppler_max,
    validate_doppler_claim,
)
from arkhe_rf.features import compute_spectrum, extract_features


def _spherical_slant_range(t: np.ndarray | float, altitude_km: float) -> np.ndarray | float:
    """Distância inclinada s(t) de um satélite circular em passagem zenital sobre a Terra esférica."""
    r_earth = rf_config.EARTH_RADIUS_M
    r_orbit = r_earth + altitude_km * 1e3
    v_orbital = np.sqrt(rf_config.GRAVITATIONAL_CONSTANT * rf_config.EARTH_MASS_KG / r_orbit)
    omega = v_orbital / r_orbit
    return np.sqrt(r_earth**2 + r_orbit**2 - 2.0 * r_earth * r_orbit * np.cos(omega * t))


def test_leo_orbital_physics():
    est = estimate_leo_doppler_max(1992.5e6)
    # v_orbital a 550 km ≈ 7589 m/s
    assert 7400 < est["v_orbital_m_s"] < 7800
    # Geometria esférica a ~1,9925 GHz / 550 km: Δf_max ≈ ±46,43 kHz (não 254 kHz!)
    assert 45e3 < est["delta_f_max_hz"] < 48e3
    assert est["delta_f_max_khz"] == pytest.approx(46.43, abs=0.05)
    # Taxa máxima no zênite ≈ 0,641 kHz/s (640,6 Hz/s)
    assert est["doppler_rate_khz_per_s"] == pytest.approx(0.641, abs=0.005)
    # Coerência direta com a janela padrão de classificação do DopplerTracker
    tracker = DopplerTracker()
    assert tracker.slope_min <= est["doppler_rate_hz_per_s"] <= tracker.slope_max


@pytest.mark.parametrize(
    ("freq_hz", "altitude_km"),
    [
        (1.9e9, 550.0),
        (1992.5e6, 550.0),
        (10.0e9, 340.0),
        (10.0e9, 1200.0),
    ],
)
def test_estimate_leo_doppler_max_matches_spherical_slant_range_derivatives(
    freq_hz: float,
    altitude_km: float,
):
    """Teste consumidor (Guardrail #1): valida horizonte e zênite contra derivadas numéricas de s(t)."""
    r_earth = rf_config.EARTH_RADIUS_M
    r_orbit = r_earth + altitude_km * 1e3
    v_orbital = float(np.sqrt(rf_config.GRAVITATIONAL_CONSTANT * rf_config.EARTH_MASS_KG / r_orbit))
    omega = v_orbital / r_orbit
    c = rf_config.SPEED_OF_LIGHT_MS

    # Horizonte geométrico: cos(theta_horiz) = R_earth / r_orbit
    t_horiz = float(np.arccos(r_earth / r_orbit) / omega)
    dt = 1e-2

    # 1ª derivada numérica central de s(t) no horizonte -> desvio Doppler máximo
    s_dot_horiz = float(
        (
            _spherical_slant_range(t_horiz + dt, altitude_km)
            - _spherical_slant_range(t_horiz - dt, altitude_km)
        )
        / (2.0 * dt)
    )
    expected_delta_f_max_hz = abs(s_dot_horiz) / c * freq_hz

    # Confirmar por varredura que o máximo de |ṡ(t)| ocorre no horizonte
    t_grid = np.linspace(0.0, t_horiz, 2001)
    s_grid = _spherical_slant_range(t_grid, altitude_km)
    max_radial_speed = float(np.max(np.abs(np.gradient(s_grid, t_grid))))
    assert max_radial_speed == pytest.approx(abs(s_dot_horiz), rel=1e-4)

    # 2ª derivada numérica central de s(t) no zênite (t = 0) -> taxa Doppler máxima
    s_ddot_zenith = float(
        (
            _spherical_slant_range(dt, altitude_km)
            - 2.0 * _spherical_slant_range(0.0, altitude_km)
            + _spherical_slant_range(-dt, altitude_km)
        )
        / (dt**2)
    )
    expected_doppler_rate_hz_per_s = abs(s_ddot_zenith) / c * freq_hz

    est = estimate_leo_doppler_max(freq_hz, altitude_km)

    assert est["delta_f_max_hz"] == pytest.approx(expected_delta_f_max_hz, abs=0.15)
    assert est["delta_f_max_khz"] == pytest.approx(expected_delta_f_max_hz / 1e3, abs=0.015)
    assert est["doppler_rate_hz_per_s"] == pytest.approx(expected_doppler_rate_hz_per_s, abs=0.15)
    assert est["doppler_rate_khz_per_s"] == pytest.approx(expected_doppler_rate_hz_per_s / 1e3, abs=0.0015)

    if freq_hz == 1.9e9 and altitude_km == 550.0:
        assert est["doppler_rate_hz_per_s"] == pytest.approx(610.9, abs=0.2)
        assert est["doppler_rate_hz_per_s"] >= DopplerTracker().slope_min


@pytest.mark.parametrize("bad_altitude_km", [0.0, -1.0, -10.0, -550.0])
def test_estimate_leo_doppler_max_rejects_non_positive_altitude(bad_altitude_km: float):
    with pytest.raises(ValueError, match="altitude_km deve ser positivo"):
        estimate_leo_doppler_max(1.9e9, bad_altitude_km)


def test_validate_claim_pcs_is_discrepant():
    val = validate_doppler_claim(254.6, 1992.5e6)
    assert val["ratio"] > 3.0
    assert "DISCREPANTE" in val["verdict"]


def test_validate_claim_ku_is_consistent():
    # 254,6 kHz é Doppler de banda Ku (~10 GHz), não da banda PCS DTC.
    val = validate_doppler_claim(254.6, 10.0e9)
    assert val["verdict"] == "CONSISTENTE"


def make_leo_trajectory(dmax=50e3, tau=50.0, t0=-40.0):
    t = []
    f = []
    for k in range(80):
        ta = t0 + k  # 1s por frame
        t.append(ta)
        f.append(dmax * np.tanh((ta - 30.0) / tau))
    return np.array(t), np.array(f)


def test_tracker_detects_leo_pass():
    t, f = make_leo_trajectory()
    tracker = DopplerTracker(window_size=40, slope_min_hz=500.0, slope_max_hz=5000.0, r_squared_min=0.7)
    states = [tracker.update(float(fi), float(ti)) for fi, ti in zip(f, t)]
    good = [s for s in states if s.is_satellite]
    assert good, "nenhum frame classificado como satélite"
    best = max(good, key=lambda s: s.r_squared)
    assert best.confidence in ("PROVAVEL", "SATELITE")
    assert 0.5 < abs(best.slope_khz_per_s) < 5.0


def test_tracker_labels_static_signal():
    tracker = DopplerTracker(window_size=60, slope_min_hz=500.0, slope_max_hz=5000.0)
    states = [tracker.update(0.0, float(k)) for k in range(30)]
    assert not states[-1].is_satellite
    assert states[-1].confidence == "ESTATICO"


def test_doppler_shift_moves_peak():
    sr = 10e6
    n = int(sr * 0.02)
    tt = np.arange(n) / sr
    tone = 100e3
    iq = 0.5 * np.exp(2j * np.pi * tone * tt)
    iq += 0.01 * (
        np.random.default_rng(0).standard_normal(n) + 1j * np.random.default_rng(1).standard_normal(n)
    )

    f0 = extract_features(iq, sample_rate=sr, center_freq=1992.5e6)
    shifted = doppler_shift_iq(iq, tone, sr)  # puxa o tom para ~DC
    f1 = extract_features(shifted, sample_rate=sr, center_freq=1992.5e6)

    assert abs(f0["peak_freq_offset"] - tone) < 5e3
    assert abs(f1["peak_freq_offset"]) < 5e3


def test_compute_spectrum_centered():
    sr = 10e6
    n = int(sr * 0.01)
    tt = np.arange(n) / sr
    iq = np.exp(2j * np.pi * 0 * tt)  # DC
    freqs, psd = compute_spectrum(iq, sr, fft_size=1024)
    assert psd.shape[0] == 1024
    binw = sr / 1024.0
    assert freqs[0] == pytest.approx(-sr / 2.0)
    assert freqs[-1] == pytest.approx(sr / 2.0 - binw)
    assert np.isclose(np.max(freqs), sr / 2.0 - binw)
