# catedral_os_v152/tests/test_spectral.py
"""Testes dos invariantes I157.I160 (estrutura espectral)."""

import math

import pytest

from catedral_os.orchestration.v152.core import spectral as sp
from catedral_os.orchestration.v152.core.entropy import spectral_entropy


def test_irreducible_coherence_saturation():
    # Para N>=10 satura em 1.0.
    assert sp.irreducible_coherence(10) == pytest.approx(1.0)
    assert sp.irreducible_coherence(2) == 0.0
    # N=4 nao satura: (3/2)*log2(ln4) ~ 0.707
    expected = 1.5 * math.log2(math.log(4))
    assert sp.irreducible_coherence(4) == pytest.approx(expected)


def test_godel_threshold():
    assert sp.godel_threshold(100) == pytest.approx(1.0 / math.log2(100))
    assert sp.godel_threshold(1) == 0.0


def test_phi_irr_normalized():
    spectrum = [0.25, 0.25, 0.25, 0.25]
    phi = sp.compute_phi_irr(spectrum)
    # Renyi-2 de distrib. uniforme de 4 estados = log2(4) = 2, limitada por
    # universal (0.707).
    assert phi == pytest.approx(sp.irreducible_coherence(4))


def test_godel_threshold_reached():
    assert sp.is_godel_threshold_reached([0.9, 0.9, 0.9, 0.9])
    # Espectro de pico unico: Renyi-2 baixa, abaixo do limiar.
    assert not sp.is_godel_threshold_reached([0.9, 0.05, 0.05, 0.0])


def test_anti_flatness_nonneg_and_flat_mesh_is_zero():
    spec = [0.1, 0.2, 0.3, 0.4]
    assert sp.compute_anti_flatness(spec) >= 0.0
    flat = [0.25, 0.25, 0.25, 0.25]
    assert sp.compute_anti_flatness(flat) == pytest.approx(0.0, abs=1e-9)


def test_diadic_shells():
    shells = sp.organize_in_shells([0.1, 0.2, 0.3, 0.4])
    # niveis: i=1→0, i=2→1, i=3→1, i=4→2
    assert set(shells.keys()) == {0, 1, 2}
    assert sp.handover_level(1) == 0
    assert sp.handover_level(2) == 1
    assert sp.handover_level(4) == 2


def test_spectral_handover_extraction():
    h = sp.SpectralHandover.extract([0.4, 0.4, 0.2], source="TCameraS3")
    assert h.source == "TCameraS3"
    assert h.phi_irr > 0.0
    assert h.phi_crit > 0.0
    assert h.shells


def _reference_anti_flatness_pairwise(phi: list[float], alpha: float) -> float:
    """Referência quadrática O(n^2) exata usada apenas para validação de contrato em teste."""
    total = sum(phi)
    p = [x / total for x in phi]
    q = [pi ** (alpha - 1.0) if pi > 0.0 else 0.0 for pi in p]
    acc = 0.0
    n = len(p)
    for i in range(n):
        for j in range(i + 1, n):
            d = q[i] - q[j]
            acc += p[i] * p[j] * d * d
    return acc


def test_native_ffi_contract_exposed():
    import arkhe_native

    expected_symbols = (
        "v152_irreducible_coherence",
        "v152_godel_threshold",
        "v152_compute_phi_irr",
        "v152_is_godel_threshold_reached",
        "v152_compute_anti_flatness",
        "v152_handover_level",
        "v152_organize_in_shells",
        "v152_log2_ceil",
        "v152_spectral_entropy",
        "v152_constructive_entropy",
    )
    for sym in expected_symbols:
        assert callable(getattr(arkhe_native, sym))


@pytest.mark.parametrize("alpha", [1.5, 2.0])
def test_anti_flatness_exact_o_n_matches_pairwise_beyond_100(alpha: float):
    # Espectro com 256 elementos (acima do antigo corte max_samples=100) e cauda
    # não-uniforme: o espelho Python truncado divergia materialmente da identidade exata.
    spectrum = [1.0 / (i + 1) if i < 100 else 10.0 / (i - 98) for i in range(256)]
    expected = _reference_anti_flatness_pairwise(spectrum, alpha)
    got = sp.compute_anti_flatness(spectrum, alpha=alpha)
    assert got == pytest.approx(expected, rel=1e-11, abs=1e-12)


@pytest.mark.parametrize(
    "bad_spectrum",
    [
        [-0.1, 0.5, 0.6],
        [0.25, float("nan"), 0.5],
        [0.25, float("inf"), 0.5],
        [0.25, float("-inf"), 0.5],
    ],
)
def test_domain_validation_rejects_invalid_spectrum(bad_spectrum: list[float]):
    from catedral_os.orchestration.v152.core import entropy as ent

    with pytest.raises(ValueError):
        sp.compute_phi_irr(bad_spectrum)
    with pytest.raises(ValueError):
        sp.is_godel_threshold_reached(bad_spectrum)
    with pytest.raises(ValueError):
        sp.compute_anti_flatness(bad_spectrum)
    with pytest.raises(ValueError):
        sp.organize_in_shells(bad_spectrum)
    with pytest.raises(ValueError):
        ent.spectral_entropy(bad_spectrum, n_total=8)
    with pytest.raises(ValueError):
        ent.constructive_entropy(bad_spectrum, n_total=8, n_handovers=4)


@pytest.mark.parametrize("bad_alpha", [1.0, 0.5, 0.0, -1.5, float("nan"), float("inf")])
def test_domain_validation_rejects_invalid_alpha(bad_alpha: float):
    from catedral_os.orchestration.v152.core import entropy as ent

    spec = [0.2, 0.3, 0.5]
    with pytest.raises(ValueError):
        sp.compute_anti_flatness(spec, alpha=bad_alpha)
    with pytest.raises(ValueError):
        ent.constructive_entropy(spec, n_total=8, n_handovers=4, alpha=bad_alpha)


def test_domain_validation_rejects_negative_counts():
    from catedral_os.orchestration.v152.core import entropy as ent

    with pytest.raises(ValueError):
        sp.irreducible_coherence(-1)
    with pytest.raises(ValueError):
        sp.godel_threshold(-1)
    with pytest.raises(ValueError):
        sp.handover_level(-1)
    with pytest.raises(ValueError):
        ent.log2_ceil(-1)
    with pytest.raises(ValueError):
        ent.spectral_entropy([0.5, 0.5], n_total=-1)
    with pytest.raises(ValueError):
        ent.constructive_entropy([0.5, 0.5], n_total=4, n_handovers=-1)


def test_spectral_and_entropy_delegate_to_arkhe_native(monkeypatch):
    import arkhe_native

    from catedral_os.orchestration.v152.core import entropy as ent

    calls: list[str] = []

    def fake_anti_flatness(spectrum, alpha=1.5):
        calls.append("anti_flatness")
        return 0.42

    def fake_constructive_entropy(spectrum, n_total, n_handovers, alpha=1.5):
        calls.append("constructive_entropy")
        return 1.23

    monkeypatch.setattr(arkhe_native, "v152_compute_anti_flatness", fake_anti_flatness)
    monkeypatch.setattr(arkhe_native, "v152_constructive_entropy", fake_constructive_entropy)

    assert sp.compute_anti_flatness([0.2, 0.8]) == pytest.approx(0.42)
    assert ent.constructive_entropy([0.2, 0.8], 4, 2) == pytest.approx(1.23)
    assert calls == ["anti_flatness", "constructive_entropy"]


def test_anti_flatness_exact_large_spectrum_and_nonneg_entropy():
    spec = [1.0] * 500
    spec[105] = 100.0
    alpha = 1.5

    # Referência exata par-a-par O(n^2) sem truncamento.
    total = sum(spec)
    p = [x / total for x in spec]
    q = [pi ** (alpha - 1.0) if pi > 1e-12 else 0.0 for pi in p]
    expected = 0.0
    for i in range(len(p)):
        for j in range(i + 1, len(p)):
            d = q[i] - q[j]
            expected += p[i] * p[j] * d * d

    got = sp.compute_anti_flatness(spec, alpha=alpha, max_samples=100)
    assert got > 0.0
    assert got == pytest.approx(expected, abs=1e-12)
    # max_samples é legado e não trunca o espectro.
    assert sp.compute_anti_flatness(spec, alpha=alpha, max_samples=1) == pytest.approx(
        expected, abs=1e-12
    )

    # Espectro com valores negativos, NaN ou Inf deve ser rejeitado com ValueError.
    with pytest.raises(ValueError):
        spectral_entropy([1.0, 1.0, -1.5], 3)
    with pytest.raises(ValueError):
        spectral_entropy([1.0, float("nan"), 1.0], 3)
    with pytest.raises(ValueError):
        spectral_entropy([1.0, float("inf"), 1.0], 3)

    with pytest.raises(ValueError):
        sp.compute_phi_irr([1.0, 1.0, -1.5])
    with pytest.raises(ValueError):
        sp.compute_phi_irr([1.0, float("nan"), 1.0])
    with pytest.raises(ValueError):
        sp.compute_phi_irr([1.0, float("inf"), 1.0])

    with pytest.raises(ValueError):
        sp.compute_anti_flatness([1.0, 1.0, -1.5])
    with pytest.raises(ValueError):
        sp.compute_anti_flatness([1.0, float("nan"), 1.0])
    with pytest.raises(ValueError):
        sp.compute_anti_flatness([1.0, float("inf"), 1.0])
    with pytest.raises(ValueError):
        sp.compute_anti_flatness([0.2, 0.8], alpha=float("nan"))
    with pytest.raises(ValueError):
        sp.compute_anti_flatness([0.2, 0.8], alpha=float("inf"))
