#!/usr/bin/env python3
"""
Testes unitários para o Substrato Metasuperfície.

Executar: pytest tests/test_metasurface.py -v
"""

from catedral_os.substrates.v86.substrate_metasurface_modulator import (
    MetasurfaceConfig,
    SiliconMetasurface,
)
from catedral_os.substrates.v86.substrate_spinor_cayley import PauliSpinor


class TestSiliconMetasurface:
    def test_init_defaults(self):
        ms = SiliconMetasurface()
        assert ms.modulation_depth == 0.28
        assert ms.speed_ps == 25.0

    def test_modulate(self):
        ms = SiliconMetasurface()
        s = PauliSpinor(1.0, 0.0)
        modulated = ms.modulate(s)
        assert modulated is not None
        norm = abs(modulated.alpha) ** 2 + abs(modulated.beta) ** 2
        assert abs(norm - 1.0) < 1e-8

    def test_modulate_with_override(self):
        ms = SiliconMetasurface()
        s = PauliSpinor(1.0, 0.0)
        modulated = ms.modulate(s, modulation=0.5)
        assert modulated is not None

    def test_modulate_with_phase(self):
        ms = SiliconMetasurface()
        s = PauliSpinor(1.0, 0.0)
        modulated = ms.modulate(s, phase_shift=0.5)
        norm = abs(modulated.alpha) ** 2 + abs(modulated.beta) ** 2
        assert abs(norm - 1.0) < 1e-8

    def test_modulation_count(self):
        ms = SiliconMetasurface()
        s = PauliSpinor(1.0, 0.0)
        ms.modulate(s)
        ms.modulate(s)
        assert ms.modulation_count == 2

    def test_throughput(self):
        ms = SiliconMetasurface()
        tp = ms.estimate_throughput()
        assert tp["max_rate_hz"] > 0
        assert tp["modulation_depth"] == 0.28

    def test_status(self):
        ms = SiliconMetasurface()
        status = ms.get_status()
        assert "modulation_depth" in status
        assert "speed_ps" in status
        assert "bandwidth_nm" in status

    def test_custom_config(self):
        config = MetasurfaceConfig(modulation_depth=0.5, speed_ps=10.0)
        ms = SiliconMetasurface(config)
        assert ms.modulation_depth == 0.5
        assert ms.speed_ps == 10.0


EXPECTED_EPISTEMIC_LOCKS = {
    "evidence_tier": "ANALYTICAL_MODEL",
    "simulation_only": True,
    "fdtd_fem_validated": False,
    "device_fabricated": False,
    "authority_eligible": False,
}


def test_epistemic_metadata_fail_closed():
    """Teste consumidor fail-closed: exige travas epistêmicas em get_status() e estimate_throughput()."""
    default_ms = SiliconMetasurface()
    custom_ms = SiliconMetasurface(MetasurfaceConfig(modulation_depth=0.4, speed_ps=15.0))
    custom_ms.modulate(PauliSpinor(1.0, 0.0))

    for ms in (default_ms, custom_ms):
        status = ms.get_status()
        throughput = ms.estimate_throughput()
        for payload in (status, throughput):
            for key, expected in EXPECTED_EPISTEMIC_LOCKS.items():
                assert key in payload, f"Trava epistêmica obrigatória ausente: {key}"
                assert payload[key] == expected, (
                    f"Trava epistêmica violada para {key}: obtido {payload[key]!r}, esperado {expected!r}"
                )
                assert type(payload[key]) is type(expected), (
                    f"Tipo inválido para trava epistêmica {key}: {type(payload[key]).__name__}"
                )

    # Garante cópia defensiva: mutar o dicionário retornado não pode contaminar chamadas futuras.
    mutated = default_ms.get_status()
    mutated["authority_eligible"] = True
    mutated["evidence_tier"] = "FABRICATED_DEVICE"
    fresh = default_ms.get_status()
    assert fresh["authority_eligible"] is False
    assert fresh["evidence_tier"] == "ANALYTICAL_MODEL"
