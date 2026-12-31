#!/usr/bin/env python3
"""
Testes automatizados para Substrato 257 v5 (pytest) — BSTCM Audit-Fixed.
"""

import numpy as np
import pytest

from catedral_os.substrates.epistemic_boundary import (
    EPISTEMIC_LAYER,
    assert_non_authority_analytical_payload,
)
from catedral_os.substrates.v98.substrate_257_v5_bstcm import (
    HarmonicChannel,
    HarmonicCipherSplit,
    SSVEPFrequency,
    SSVEPProcessor,
    STCCommandMapping,
    STCMetasurface,
    Substrate257BSTCM,
    assert_non_authority_stc_payload,
)


def make_signal(
    freq: float,
    fs: int = 512,
    duration: float = 4.0,
    snr: float = 4.0,
    seed: int = 0,
    amplitude: float = 0.8,
):
    np.random.seed(seed)
    t = np.linspace(0, duration, int(fs * duration))
    noise = amplitude / snr
    return np.column_stack(
        [
            amplitude * np.sin(2 * np.pi * freq * t) + noise * np.random.randn(len(t)),
            amplitude * np.sin(2 * np.pi * freq * t + 0.2) + noise * np.random.randn(len(t)),
        ]
    )


@pytest.fixture
def processor():
    return SSVEPProcessor()


def test_frequency_enum_values():
    assert [f.value for f in SSVEPFrequency] == [8.5, 10.0, 11.5, 7.0]


def test_harmonic_enum_values():
    assert HarmonicChannel.PLUS_2ND.value == 2
    assert HarmonicChannel.MINUS_1ST.value == -1


def test_reference_signals_2harmonics(processor):
    refs = processor._ref_signals
    assert set(refs.keys()) == set(processor.frequencies)
    for freq, ref in refs.items():
        # fundamental sin/cos + 2º harmônico sin/cos = 4 colunas
        assert ref.shape == (processor.n_samples, 4)


def test_filter_bank_returns_4_bands(processor):
    sig = make_signal(10.0)
    bands = processor._apply_filter_bank(sig)
    assert len(bands) == 4
    for band in bands:
        assert band.shape[0] == processor.n_samples
        assert band.shape[1] == 2


def test_cca_detects_true_frequency(processor):
    # FBCCA deve detectar a frequência dominante corretamente
    for target in [7.0, 8.5, 10.0, 11.5]:
        sig = make_signal(target, snr=5.0)
        freq, conf = processor._fbcca_classify(processor._apply_filter_bank(sig))
        assert freq == pytest.approx(target, abs=0.01)


def test_process_signal_valid_high_confidence(processor):
    sig = make_signal(11.5, snr=5.0)
    result = processor.process_signal(sig)
    assert result["detected_frequency"] == pytest.approx(11.5)
    assert result["command"] == 2
    assert result["status"] == "valid"
    assert 0.0 < result["confidence"] <= 1.0


def test_process_signal_noise_rejected(processor):
    # Ruído puro não deve atingir o threshold
    np.random.seed(3)
    sig = np.random.randn(processor.n_samples, 2) * 0.05
    result = processor.process_signal(sig)
    assert result["command"] == -1
    assert result["status"] == "noise_rejected"


def test_process_signal_dimension_validation(processor):
    with pytest.raises(AssertionError):
        processor.process_signal(np.random.randn(100))  # 1D
    with pytest.raises(AssertionError):
        processor.process_signal(np.random.randn(2000, 3))  # 3 canais
    with pytest.raises(AssertionError):
        processor.process_signal(np.random.randn(100, 2))  # poucas amostras


def test_stc_physics_computation():
    # Com T_mod=8.74ns, λ=0.043, d=0.019: sin_θ = m*0.043/(0.019*8.74e-9)
    ms = STCMetasurface()
    for h in HarmonicChannel:
        beam = ms.generate_harmonic_beam(h)
        assert beam["valid"] is True
        assert abs(beam["angle_deg"]) <= 90.0
        # Fundamental -> broa normal (θ=0)
        if h == HarmonicChannel.FUNDAMENTAL:
            assert beam["angle_deg"] == pytest.approx(0.0)


def test_stc_does_not_collapse_arcsin():
    # A física corrigida NÃO deve produzir -90° por colapso de arcsin.
    ms = STCMetasurface()
    for h in list(HarmonicChannel):
        if h == HarmonicChannel.FUNDAMENTAL:
            continue
        beam = ms.generate_harmonic_beam(h)
        assert abs(beam["angle_deg"]) != pytest.approx(90.0)


def test_command_mapping():
    assert STCCommandMapping.harmonic_for_command(0) == HarmonicChannel.PLUS_1ST
    assert STCCommandMapping.harmonic_for_command(3) == HarmonicChannel.MINUS_2ND
    assert STCCommandMapping.angle_for_command(1) == 30.0


def test_harmonic_cipher_roundtrip():
    plain = b"comando_SSVEP"
    nonce, cipher, key = HarmonicCipherSplit.encrypt(plain)
    assert cipher != plain
    assert len(nonce) == 12 and len(key) == 32
    h1, h2 = HarmonicCipherSplit.split_ciphertext(cipher)
    # reconexão e descriptografia
    joined = HarmonicCipherSplit.join_ciphertext(h1, h2)
    assert joined == cipher
    assert HarmonicCipherSplit.decrypt(nonce, joined, key) == plain


def test_cipher_tamper_detected():
    plain = b"segredo"
    nonce, cipher, key = HarmonicCipherSplit.encrypt(plain)
    tampered = bytearray(cipher)
    tampered[0] ^= 0xFF
    with pytest.raises(Exception):
        HarmonicCipherSplit.decrypt(nonce, bytes(tampered), key)


def test_full_substrate_pipeline():
    sub = Substrate257BSTCM()
    sig = make_signal(8.5, snr=5.0)
    out = sub.process_signal(sig)
    assert out["classification"]["status"] == "valid"
    assert out["classification"]["command"] == 0
    assert out["beam"] is not None
    assert len(sub.history) == 1
    status = sub.get_status()
    assert status["n_signals"] == 1
    assert status["confidence_threshold"] == 0.3


EXPECTED_STC_EPISTEMIC_LOCKS = {
    "evidence_tier": "ANALYTICAL_MODEL",
    "epistemic_layer": "ANALYTICAL_MODEL",
    "simulation_only": True,
    "fdtd_fem_validated": False,
    "device_fabricated": False,
    "hardware_backed": False,
    "authority_eligible": False,
}


def test_stc_metasurface_beam_and_wormgraph_enforce_analytical_non_authority(monkeypatch):
    """Teste consumidor fail-closed: feixes STC v5 e commits no wormgraph não elevam autoridade."""
    assert assert_non_authority_stc_payload is assert_non_authority_analytical_payload

    class RecordingWormGraph:
        def __init__(self):
            self.commits: list[dict] = []

        def commit(self, payload: dict) -> None:
            self.commits.append(payload)

    ms = STCMetasurface()
    for harmonic in HarmonicChannel:
        beam = ms.generate_harmonic_beam(harmonic)
        assert beam["valid"] is True
        assert_non_authority_analytical_payload(beam)
        assert beam["evidence_tier"] == EPISTEMIC_LAYER
        for key, expected in EXPECTED_STC_EPISTEMIC_LOCKS.items():
            assert beam[key] == expected
            assert type(beam[key]) is type(expected)

    # Garante cópia defensiva: mutar o feixe retornado não contamina chamadas futuras.
    tampered_beam = ms.generate_harmonic_beam(HarmonicChannel.PLUS_1ST)
    tampered_beam["authority_eligible"] = True
    tampered_beam["evidence_tier"] = "EXPERIMENTAL_MEASUREMENT"
    fresh_beam = ms.generate_harmonic_beam(HarmonicChannel.PLUS_1ST)
    assert_non_authority_analytical_payload(fresh_beam)

    wormgraph = RecordingWormGraph()
    sub = Substrate257BSTCM(wormgraph=wormgraph)

    # Sinal válido (gera feixe + grava no wormgraph)
    valid_out = sub.process_signal(make_signal(8.5, snr=5.0))
    assert_non_authority_analytical_payload(valid_out)
    assert valid_out["beam"] is not None
    assert_non_authority_analytical_payload(valid_out["beam"])

    # Ruído puro (beam=None, ainda assim grava no wormgraph com travas analíticas)
    np.random.seed(3)
    noise_sig = np.random.randn(sub.ssvep.n_samples, 2) * 0.05
    noise_out = sub.process_signal(noise_sig)
    assert_non_authority_analytical_payload(noise_out)
    assert noise_out["beam"] is None

    assert len(wormgraph.commits) == 2
    for commit_payload in wormgraph.commits:
        assert_non_authority_analytical_payload(commit_payload)
        assert commit_payload["evidence_tier"] == EPISTEMIC_LAYER
        assert commit_payload["authority_eligible"] is False

    assert_non_authority_analytical_payload(wormgraph.commits[0]["beam"])

    # Negativos fail-closed no validador compartilhado (incluindo sub-payload aninhado)
    for tampered in (
        {**fresh_beam, "authority_eligible": True},
        {**fresh_beam, "authority_eligible": 0},
        {k: v for k, v in fresh_beam.items() if k != "evidence_tier"},
        {**fresh_beam, "evidence_tier": "FABRICATED_DEVICE"},
        {**fresh_beam, "epistemic_layer": "EXPERIMENTAL"},
        {**fresh_beam, "simulation_only": False},
        {**fresh_beam, "fdtd_fem_validated": True},
        {**fresh_beam, "device_fabricated": True},
        {**fresh_beam, "hardware_backed": True},
        {**fresh_beam, "simulation_fidelity": ""},
        {**wormgraph.commits[0], "beam": {**fresh_beam, "authority_eligible": True}},
    ):
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            assert_non_authority_analytical_payload(tampered)

    # Negativo de consumidor: beam adulterado deve bloquear commit no wormgraph (fail-closed)
    blocked_wg = RecordingWormGraph()
    tampered_sub = Substrate257BSTCM(wormgraph=blocked_wg)
    monkeypatch.setattr(
        tampered_sub.metasurface,
        "generate_harmonic_beam",
        lambda _harmonic: {**fresh_beam, "authority_eligible": True},
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        tampered_sub.process_signal(make_signal(8.5, snr=5.0))
    assert blocked_wg.commits == []


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
