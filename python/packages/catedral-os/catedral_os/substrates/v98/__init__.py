"""Catedral OS subpackage (v98) — interface epistêmica fail-closed para substratos STC."""

from typing import Any

from catedral_os.substrates.epistemic_boundary import (
    AUTHORITY_ELIGIBLE as STC_AUTHORITY_ELIGIBLE,
)
from catedral_os.substrates.epistemic_boundary import (
    EPISTEMIC_LAYER as STC_EPISTEMIC_LAYER,
)
from catedral_os.substrates.epistemic_boundary import (
    HARDWARE_BACKED as STC_HARDWARE_BACKED,
)
from catedral_os.substrates.epistemic_boundary import (
    assert_non_authority_analytical_payload,
    build_analytical_epistemic_metadata,
)

DEFAULT_STC_SIMULATION_FIDELITY = "analytical_stc_model"
assert_non_authority_stc_payload = assert_non_authority_analytical_payload


def stc_epistemic_metadata(
    simulation_fidelity: str = DEFAULT_STC_SIMULATION_FIDELITY,
) -> dict[str, Any]:
    """Retorna uma cópia nova das travas epistêmicas fail-closed do modelo analítico STC."""
    return build_analytical_epistemic_metadata(simulation_fidelity=simulation_fidelity)


__all__ = [
    "DEFAULT_STC_SIMULATION_FIDELITY",
    "STC_AUTHORITY_ELIGIBLE",
    "STC_EPISTEMIC_LAYER",
    "STC_HARDWARE_BACKED",
    "assert_non_authority_stc_payload",
    "stc_epistemic_metadata",
]
