"""Testes de exportação de pacote e resolução de biblioteca de `arkhe_validators`."""

from __future__ import annotations

import math
import statistics
import sys
from pathlib import Path

import arkhe_validators
from arkhe_validators import (
    cluster_client,
    governance_validators,
    likelihood_analysis,
    thermodynamics_simulator,
    toon_ledger,
)


def test_arkhe_validators_exports_governance_modules() -> None:
    for name in (
        "agi_validators",
        "cluster_client",
        "governance_validators",
        "likelihood_analysis",
        "thermodynamics_simulator",
        "toon_ledger",
    ):
        assert name in arkhe_validators.__all__
        assert hasattr(arkhe_validators, name)

    assert toon_ledger.governance_validators is governance_validators
    assert cluster_client.governance_validators is governance_validators
    assert likelihood_analysis.governance_validators is governance_validators
    assert hasattr(thermodynamics_simulator, "ThermodynamicsLedger")

    for symbol in (
        "Event",
        "Result",
        "Xorshift64Star",
        "pdf_nr",
        "pdf_er",
        "chi2_pvalue_1dof",
        "norm_ppf",
        "look_elsewhere_toy",
        "analyze",
    ):
        assert hasattr(likelihood_analysis, symbol)


def test_likelihood_norm_ppf_accuracy_clamps_and_antisymmetry() -> None:
    nd = statistics.NormalDist()
    assert likelihood_analysis.norm_ppf(0.0) == -8.0
    assert likelihood_analysis.norm_ppf(-0.5) == -8.0
    assert likelihood_analysis.norm_ppf(1.0) == 8.0
    assert likelihood_analysis.norm_ppf(1.5) == 8.0
    assert likelihood_analysis.norm_ppf(0.5) == 0.0

    probs = (
        1e-12,
        1e-6,
        0.001,
        0.01,
        0.02425,
        0.05,
        0.08,
        0.1,
        0.25,
        0.5,
        0.75,
        0.9,
        0.92,
        0.95,
        0.97575,
        0.99,
        0.999,
        1.0 - 1e-6,
        1.0 - 1e-12,
    )
    prev = -math.inf
    for p in probs:
        got = likelihood_analysis.norm_ppf(p)
        expected = max(-8.0, min(8.0, nd.inv_cdf(p)))
        assert abs(got - expected) < 1e-7, f"p={p}: got={got}, expected={expected}"
        assert got >= prev
        prev = got

    for p in (0.001, 0.05, 0.08, 0.25, 0.42):
        assert abs(likelihood_analysis.norm_ppf(1.0 - p) + likelihood_analysis.norm_ppf(p)) < 1e-12


def test_likelihood_pdf_er_clamps_negative_s1() -> None:
    clamped = likelihood_analysis.pdf_er(-10.0, 3.80, 0.85)
    at_zero = likelihood_analysis.pdf_er(0.0, 3.80, 0.85)
    assert clamped == at_zero
    assert clamped != likelihood_analysis.pdf_er(10.0, 3.80, 0.85)


def test_likelihood_xorshift64_star_golden_vectors_and_distribution() -> None:
    rng = likelihood_analysis.Xorshift64Star(0xCACA)
    assert [rng.next_u64() for _ in range(4)] == [
        0x371ACC4A3DCEE07B,
        0x3F97ABE791319004,
        0x8F9FE6E415157832,
        0xF4324384EEEDD01D,
    ]

    rng_zero = likelihood_analysis.Xorshift64Star(0)
    assert [rng_zero.next_u64() for _ in range(4)] == [
        0xA7217D2B5A8C33B1,
        0xE5AFD929C23594E7,
        0x10480497498A7073,
        0x5B33DAEE4309ECAC,
    ]

    rng_u = likelihood_analysis.Xorshift64Star(0xCACA)
    units = [rng_u.unit() for _ in range(2000)]
    assert all(0.0 <= u < 1.0 for u in units)
    assert min(units) < 0.05
    assert max(units) > 0.95
    assert 0.45 < statistics.fmean(units) < 0.55

    rng_g = likelihood_analysis.Xorshift64Star(0xCACA)
    gauss_vals = [rng_g.gauss() for _ in range(2000)]
    assert min(gauss_vals) < -2.0
    assert max(gauss_vals) > 2.0
    assert abs(statistics.fmean(gauss_vals)) < 0.1
    assert 0.85 < statistics.pstdev(gauss_vals) < 1.15


def test_likelihood_analyze_uses_xorshift64_and_preserves_gates(monkeypatch) -> None:
    monkeypatch.setattr(
        governance_validators,
        "validate_likelihood_report",
        lambda mu_ppm, p_loc_ppm, p_glob_ppm, _chi2_th, n: (
            n > 0 and p_loc_ppm <= p_glob_ppm <= 1_000_000 and mu_ppm <= 1_000_000
        ),
    )
    monkeypatch.setattr(
        governance_validators,
        "likelihood_is_signal",
        lambda sig_th, mu_ppm: sig_th > 2_500 and mu_ppm > 100_000,
    )

    r_bg = likelihood_analysis.analyze(likelihood_analysis._fill(False), 0.85, toy_seed=0xCACA)
    assert r_bg.chi2 == 0.0
    assert not r_bg.is_signal
    assert r_bg.significance_local == 0.0
    assert r_bg.significance_global == 0.0

    r_sig = likelihood_analysis.analyze(likelihood_analysis._fill(True), 0.85, toy_seed=0xCACA)
    assert r_sig.is_signal
    assert 0.0 < r_sig.mu_hat <= 1.0
    assert r_sig.p_value_local <= r_sig.p_global <= 1.0
    assert r_sig.significance_global <= r_sig.significance_local + 1e-9
    assert r_sig.significance_local <= 8.0
    assert r_sig.significance_global > 2.5
    assert (
        likelihood_analysis.analyze(likelihood_analysis._fill(True), 0.85, toy_seed=0xCACA) == r_sig
    )


def test_default_library_path_prefers_env_then_cwd(monkeypatch, tmp_path: Path) -> None:
    ext = ".dylib" if sys.platform == "darwin" else ".so"
    env_lib = tmp_path / f"custom_gov{ext}"
    env_lib.write_bytes(b"")

    monkeypatch.setenv("ARKHE_GOVERNANCE_LIB", str(env_lib))
    assert governance_validators._default_library_path() == env_lib

    monkeypatch.delenv("ARKHE_GOVERNANCE_LIB", raising=False)
    monkeypatch.chdir(tmp_path)
    expected_cwd_lib = (
        tmp_path
        / "src"
        / "Governance"
        / ".lake"
        / "build"
        / "lib"
        / f"libgovernance__proofs_Governance{ext}"
    )
    assert governance_validators._default_library_path() == expected_cwd_lib

    expected_cwd_lib.parent.mkdir(parents=True, exist_ok=True)
    expected_cwd_lib.write_bytes(b"")
    assert governance_validators._default_library_path() == expected_cwd_lib
