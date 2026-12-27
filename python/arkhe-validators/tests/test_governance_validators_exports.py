"""Testes de exportação de pacote e resolução de biblioteca de `arkhe_validators`."""

from __future__ import annotations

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


def test_likelihood_norm_ppf_parity_and_signal_gate(monkeypatch) -> None:
    # Fronteiras HEP: p <= 0.0 -> -8.0, p >= 1.0 -> +8.0
    assert likelihood_analysis.norm_ppf(0.0) == -8.0
    assert likelihood_analysis.norm_ppf(-0.25) == -8.0
    assert likelihood_analysis.norm_ppf(1.0) == 8.0
    assert likelihood_analysis.norm_ppf(1.25) == 8.0

    # Vetores de referência (região central e caudas) com precisão < 1e-6
    reference_vectors = (
        (1e-6, -4.753424308822899),
        (0.001, -3.090232306167813),
        (0.01, -2.326347874040841),
        (0.05, -1.6448536269514722),
        (0.08, -1.4050715603096329),
        (0.5, 0.0),
        (0.92, 1.4050715603096329),
        (0.95, 1.6448536269514722),
        (0.99, 2.326347874040841),
        (0.999, 3.090232306167813),
        (1.0 - 1e-6, 4.753424308822899),
    )
    for p, expected in reference_vectors:
        actual = likelihood_analysis.norm_ppf(p)
        assert abs(actual - expected) < 1e-6, f"norm_ppf({p})={actual} != {expected}"

    # Sem falso positivo no signal gate para p_global = 0.08 (z ≈ 1.405 <= 2.5)
    z_p008 = likelihood_analysis.norm_ppf(1.0 - 0.08)
    assert abs(z_p008 - 1.4050715603096329) < 1e-6
    assert round(z_p008 * 1_000) <= 2_500

    # Validação ponta a ponta do signal gate em analyze() com p_global = 0.08
    monkeypatch.setattr(
        governance_validators,
        "validate_likelihood_report",
        lambda mu_ppm, pl_ppm, pg_ppm, _chi2, n: (
            n > 0 and pl_ppm <= pg_ppm <= 1_000_000 and mu_ppm <= 1_000_000
        ),
    )
    monkeypatch.setattr(
        governance_validators,
        "likelihood_is_signal",
        lambda sig_th, mu_ppm: sig_th > 2_500 and mu_ppm > 100_000,
    )
    monkeypatch.setattr(
        likelihood_analysis,
        "look_elsewhere_toy",
        lambda _events, _phi_c, _ts_obs, _seed: 0.08,
    )
    res_p008 = likelihood_analysis.analyze(likelihood_analysis._fill(True), 0.85, toy_seed=0xCACA)
    assert res_p008.p_global == 0.08
    assert not res_p008.is_signal
    monkeypatch.undo()

    # Clamp s1 >= 0 em pdf_er
    phi_c = 0.85
    log_s2 = likelihood_analysis.ER_LOG10S2_MEAN0 - 0.1 * (1.0 - phi_c)
    assert (
        abs(
            likelihood_analysis.pdf_er(-25.0, log_s2, phi_c)
            - likelihood_analysis.pdf_er(0.0, log_s2, phi_c)
        )
        < 1e-12
    )

    # Paridade xorshift64* em look_elsewhere_toy com o kernel Rust (arkhe-likelihood-kernel)
    ev_slice = likelihood_analysis._fill(False)[:8]
    expected_p = 1.0 / (likelihood_analysis.LEE_TOYS + 1)
    p_caca = likelihood_analysis.look_elsewhere_toy(ev_slice, 0.85, 0.1, 0xCACA)
    p_zero = likelihood_analysis.look_elsewhere_toy(ev_slice, 0.85, 0.1, 0)
    p_default = likelihood_analysis.look_elsewhere_toy(ev_slice, 0.85, 0.1, 0xCACA_1234_5678)
    assert p_zero == p_default
    assert abs(p_caca - expected_p) < 1e-12
    assert abs(p_zero - expected_p) < 1e-12
