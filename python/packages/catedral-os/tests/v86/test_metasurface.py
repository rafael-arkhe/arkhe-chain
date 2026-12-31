#!/usr/bin/env python3
"""
Testes unitários para o Substrato Metasuperfície.

Executar: pytest tests/test_metasurface.py -v
"""

import json
from pathlib import Path

import pytest

from catedral_os.orchestration.v86_orchestrator import CatedralOSv86
from catedral_os.substrates.epistemic_boundary import (
    assert_non_authority_analytical_payload,
)
from catedral_os.substrates.v86.substrate_metasurface_modulator import (
    EPISTEMIC_LAYER,
    SIMULATION_FIDELITY,
    MetasurfaceConfig,
    SiliconMetasurface,
    assert_non_authority_metasurface_payload,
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
        assert tp["epistemic_layer"] == EPISTEMIC_LAYER
        assert tp["authority_eligible"] is False
        assert tp["hardware_backed"] is False
        assert tp["simulation_fidelity"] == SIMULATION_FIDELITY
        assert_non_authority_metasurface_payload(tp)

    def test_status(self):
        ms = SiliconMetasurface()
        status = ms.get_status()
        assert "modulation_depth" in status
        assert "speed_ps" in status
        assert "bandwidth_nm" in status
        assert status["epistemic_layer"] == EPISTEMIC_LAYER
        assert status["authority_eligible"] is False
        assert status["hardware_backed"] is False
        assert status["simulation_fidelity"] == SIMULATION_FIDELITY
        assert_non_authority_metasurface_payload(status)

    def test_custom_config(self):
        config = MetasurfaceConfig(modulation_depth=0.5, speed_ps=10.0)
        ms = SiliconMetasurface(config)
        assert ms.modulation_depth == 0.5
        assert ms.speed_ps == 10.0

    def test_invalid_speed_ps_rejected(self):
        with pytest.raises(ValueError, match="speed_ps"):
            MetasurfaceConfig(speed_ps=0.0)
        with pytest.raises(ValueError, match="speed_ps"):
            MetasurfaceConfig(speed_ps=-5.0)

    def test_v86_orchestrator_consumes_epistemic_boundary(self):
        cat = CatedralOSv86()
        cat.cycle()
        metasurface_state = cat.get_state()["metasurface"]
        assert metasurface_state["epistemic_layer"] == EPISTEMIC_LAYER
        assert metasurface_state["authority_eligible"] is False
        assert metasurface_state["hardware_backed"] is False
        assert metasurface_state["simulation_fidelity"] == SIMULATION_FIDELITY
        assert_non_authority_metasurface_payload(metasurface_state)

    def test_fail_closed_rejects_authority_elevation_and_conflation(self):
        ms = SiliconMetasurface()
        valid_status = ms.get_status()

        with pytest.raises(ValueError, match="authority_eligible"):
            assert_non_authority_metasurface_payload({**valid_status, "authority_eligible": True})

        with pytest.raises(ValueError, match="authority_eligible"):
            assert_non_authority_metasurface_payload({**valid_status, "authority_eligible": 0})

        missing_authority = {k: v for k, v in valid_status.items() if k != "authority_eligible"}
        with pytest.raises(ValueError, match="authority_eligible"):
            assert_non_authority_metasurface_payload(missing_authority)

        with pytest.raises(ValueError, match="epistemic_layer"):
            assert_non_authority_metasurface_payload(
                {**valid_status, "epistemic_layer": "EXPERIMENTAL_MEASUREMENT"}
            )

        with pytest.raises(ValueError, match="hardware_backed"):
            assert_non_authority_metasurface_payload({**valid_status, "hardware_backed": True})


EXPECTED_EPISTEMIC_LOCKS = {
    "evidence_tier": "ANALYTICAL_MODEL",
    "epistemic_layer": "ANALYTICAL_MODEL",
    "simulation_only": True,
    "fdtd_fem_validated": False,
    "device_fabricated": False,
    "hardware_backed": False,
    "authority_eligible": False,
}


def test_epistemic_metadata_fail_closed():
    """Teste consumidor fail-closed: exige travas epistêmicas em v86 e no snapshot empacotado."""
    assert assert_non_authority_metasurface_payload is assert_non_authority_analytical_payload

    default_ms = SiliconMetasurface()
    custom_ms = SiliconMetasurface(MetasurfaceConfig(modulation_depth=0.4, speed_ps=15.0))
    custom_ms.modulate(PauliSpinor(1.0, 0.0))

    snapshot_path = (
        Path(__file__).resolve().parents[2]
        / "catedral_os"
        / "assets"
        / "data"
        / "v86"
        / "catedral_os_v86_state.json"
    )
    snapshot_metasurface = json.loads(snapshot_path.read_text(encoding="utf-8"))["metasurface"]

    for ms in (default_ms, custom_ms):
        status = ms.get_status()
        throughput = ms.estimate_throughput()
        for payload in (status, throughput, snapshot_metasurface):
            assert_non_authority_analytical_payload(payload)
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

    # Rejeição fail-closed no validador compartilhado contra elevação/adulteração.
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        assert_non_authority_analytical_payload("not-a-dict")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="evidence_tier"):
        assert_non_authority_analytical_payload({**fresh, "evidence_tier": "EXPERIMENTAL"})
    with pytest.raises(ValueError, match="simulation_only"):
        assert_non_authority_analytical_payload({**fresh, "simulation_only": False})
    with pytest.raises(ValueError, match="fdtd_fem_validated"):
        assert_non_authority_analytical_payload({**fresh, "fdtd_fem_validated": True})
    with pytest.raises(ValueError, match="device_fabricated"):
        assert_non_authority_analytical_payload({**fresh, "device_fabricated": True})
    with pytest.raises(ValueError, match="simulation_fidelity"):
        assert_non_authority_analytical_payload({**fresh, "simulation_fidelity": ""})


def test_v86_state_snapshot_aligns_with_metasurface_epistemic_status():
    """Garante que o snapshot v86 reflete todas as travas epistêmicas de SiliconMetasurface.get_status()."""
    snapshot_path = (
        Path(__file__).resolve().parents[2]
        / "catedral_os"
        / "assets"
        / "data"
        / "v86"
        / "catedral_os_v86_state.json"
    )
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    metasurface_snapshot = snapshot["metasurface"]
    assert_non_authority_metasurface_payload(metasurface_snapshot)

    expected_status = SiliconMetasurface().get_status()
    for key in (
        "evidence_tier",
        "epistemic_layer",
        "simulation_only",
        "fdtd_fem_validated",
        "device_fabricated",
        "hardware_backed",
        "simulation_fidelity",
        "authority_eligible",
    ):
        assert key in metasurface_snapshot, f"Campo epistêmico ausente no snapshot v86: {key}"
        assert metasurface_snapshot[key] == expected_status[key]
        assert type(metasurface_snapshot[key]) is type(expected_status[key])
