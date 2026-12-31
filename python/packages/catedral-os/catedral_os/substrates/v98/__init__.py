"""Catedral OS subpackage (v98) — interface epistêmica fail-closed para substratos STC."""

from typing import Any

STC_EPISTEMIC_LAYER = "ANALYTICAL_MODEL"
STC_AUTHORITY_ELIGIBLE = False
STC_HARDWARE_BACKED = False


def stc_epistemic_metadata() -> dict[str, Any]:
    """Retorna uma cópia nova das travas epistêmicas fail-closed do modelo analítico STC."""
    return {
        "evidence_tier": STC_EPISTEMIC_LAYER,
        "epistemic_layer": STC_EPISTEMIC_LAYER,
        "simulation_only": True,
        "fdtd_fem_validated": False,
        "device_fabricated": False,
        "hardware_backed": STC_HARDWARE_BACKED,
        "authority_eligible": STC_AUTHORITY_ELIGIBLE,
    }


def assert_non_authority_stc_payload(payload: dict[str, Any]) -> None:
    """Valida em modo fail-closed que o payload STC não eleva autoridade nem conflaciona evidência."""
    if not isinstance(payload, dict):
        raise ValueError("FAIL_CLOSED: payload STC deve ser um dicionário")

    for str_key in ("evidence_tier", "epistemic_layer"):
        value = payload.get(str_key)
        if type(value) is not str or value != STC_EPISTEMIC_LAYER:
            raise ValueError(
                f"FAIL_CLOSED: {str_key} deve ser {STC_EPISTEMIC_LAYER!r}, recebido {value!r}"
            )

    if payload.get("simulation_only") is not True:
        raise ValueError(
            "FAIL_CLOSED: simulation_only deve ser estritamente True (modelo analítico simulado)"
        )

    for false_key in (
        "fdtd_fem_validated",
        "device_fabricated",
        "hardware_backed",
        "authority_eligible",
    ):
        if payload.get(false_key) is not False:
            raise ValueError(
                f"FAIL_CLOSED: {false_key} deve ser estritamente False "
                "(modelo analítico STC não-autoritativo)"
            )

    for nested_key in ("beam", "rsi"):
        if nested_key in payload and payload[nested_key] is not None:
            assert_non_authority_stc_payload(payload[nested_key])


__all__ = [
    "STC_AUTHORITY_ELIGIBLE",
    "STC_EPISTEMIC_LAYER",
    "STC_HARDWARE_BACKED",
    "assert_non_authority_stc_payload",
    "stc_epistemic_metadata",
]
