#!/usr/bin/env python3
"""
Fronteira Epistêmica Compartilhada para Substratos Analíticos (Catedral OS).

Define o contrato canônico de metadados não-autoritativos e o validador
fail-closed para modelos analíticos e de simulação (ex.: metasuperfícies v86 e
v98), impedindo elevação silenciosa de autoridade ou confusão entre modelo
analítico e caracterização experimental em hardware real.
"""

from __future__ import annotations

from typing import Any

EPISTEMIC_LAYER = "ANALYTICAL_MODEL"
EVIDENCE_TIER = EPISTEMIC_LAYER
AUTHORITY_ELIGIBLE = False
HARDWARE_BACKED = False
SIMULATION_ONLY = True
FDTD_FEM_VALIDATED = False
DEVICE_FABRICATED = False


def build_analytical_epistemic_metadata(*, simulation_fidelity: str) -> dict[str, Any]:
    """Retorna cópia defensiva das travas epistêmicas fail-closed de modelo analítico."""
    if type(simulation_fidelity) is not str or not simulation_fidelity.strip():
        raise ValueError("FAIL_CLOSED: simulation_fidelity deve ser uma string não vazia")
    return {
        "evidence_tier": EVIDENCE_TIER,
        "epistemic_layer": EPISTEMIC_LAYER,
        "simulation_only": SIMULATION_ONLY,
        "fdtd_fem_validated": FDTD_FEM_VALIDATED,
        "device_fabricated": DEVICE_FABRICATED,
        "hardware_backed": HARDWARE_BACKED,
        "simulation_fidelity": simulation_fidelity,
        "authority_eligible": AUTHORITY_ELIGIBLE,
    }


def assert_non_authority_analytical_payload(payload: dict[str, Any]) -> None:
    """Valida em modo fail-closed que o payload analítico não eleva autoridade."""
    if not isinstance(payload, dict):
        raise ValueError("FAIL_CLOSED: payload analítico deve ser um dicionário")

    if payload.get("authority_eligible") is not False:
        raise ValueError(
            "FAIL_CLOSED: authority_eligible deve ser estritamente False "
            "(modelo analítico não-autoritativo)"
        )

    evidence_tier = payload.get("evidence_tier")
    if type(evidence_tier) is not str or evidence_tier != EVIDENCE_TIER:
        raise ValueError(
            f"FAIL_CLOSED: evidence_tier deve ser {EVIDENCE_TIER!r}, recebido {evidence_tier!r}"
        )

    epistemic_layer = payload.get("epistemic_layer")
    if type(epistemic_layer) is not str or epistemic_layer != EPISTEMIC_LAYER:
        raise ValueError(
            f"FAIL_CLOSED: epistemic_layer deve ser {EPISTEMIC_LAYER!r}, "
            f"recebido {epistemic_layer!r}"
        )

    if payload.get("simulation_only") is not True:
        raise ValueError(
            "FAIL_CLOSED: simulation_only deve ser estritamente True "
            "(modelo analítico sem execução em hardware real)"
        )

    if payload.get("fdtd_fem_validated") is not False:
        raise ValueError(
            "FAIL_CLOSED: fdtd_fem_validated deve ser estritamente False "
            "(sem validação eletromagnética FDTD/FEM completa)"
        )

    if payload.get("device_fabricated") is not False:
        raise ValueError(
            "FAIL_CLOSED: device_fabricated deve ser estritamente False (sem dispositivo fabricado)"
        )

    if payload.get("hardware_backed") is not False:
        raise ValueError(
            "FAIL_CLOSED: hardware_backed deve ser estritamente False "
            "(sem fabricação ou caracterização experimental)"
        )

    simulation_fidelity = payload.get("simulation_fidelity")
    if type(simulation_fidelity) is not str or not simulation_fidelity.strip():
        raise ValueError("FAIL_CLOSED: simulation_fidelity deve ser uma string não vazia")

    for nested_key in ("beam", "rsi"):
        if nested_key in payload and payload[nested_key] is not None:
            assert_non_authority_analytical_payload(payload[nested_key])
