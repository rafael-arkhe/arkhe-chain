"""Implementação canônica única do Reality Compiler (`REALITY-COMPILER-ARCHITECTURE-v0.1-draft`).

Reexporta o catálogo normativo ``CANONICAL_RC_CATALOG`` (`RC-M01..M12`, `RC-I01..I16`,
`RC-T001..T016`, `RC-AC01..AC25`) e os protocolos canônicos de interface/reexportação.

Perfis `RealityIR.Physical` do domínio EMW (ver ``python/reality_compiler/README.md``):
- Frentes 1–7: ativas e protegidas por gate ``python -O`` no CI em
  ``emw_multiscale_auditor.py``, ``emw_thz_contracts.py``, ``emw_spintronics_contracts.py`` e
  ``emw_kaband_correlated_contracts.py``, alinhadas ao par modular SSOT em ``arkhe-os``
  (``ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1`` para a Frente 5 e
  ``ARKHE-EMW-CORRELATED-PHASES-v0.1`` para as Frentes 6–7).
- Frentes 9–11: ativas e protegidas por gate ``python -O`` no CI em
  ``emw_thz_tomography_photonics_contracts.py``, alinhadas ao par modular SSOT em ``arkhe-os``
  (``ARKHE-EMW-THZ-TOMOGRAPHY-v0.1`` para a Frente 9 e
  ``ARKHE-EMW-THZ-WAVEGUIDE-QCL-v0.1`` para as Frentes 10–11).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from reality_compiler.ir_contracts import (
    CANONICAL_ACCEPTANCE_CRITERIA_MANIFEST,
    CANONICAL_INVARIANT_MANIFEST,
    CANONICAL_RC_CATALOG,
    CANONICAL_SUBSYSTEM_MANIFEST,
    CANONICAL_TEST_MANIFEST,
    REALITY_COMPILER_SPEC_DOCUMENT_ID,
    REALITY_COMPILER_SPEC_VERSION,
    ActionGateRealityAdapterProtocol,
    CanonicalAcceptanceCriterionSpec,
    CanonicalInvariantSpec,
    CanonicalSubsystemSpec,
    CanonicalTestSpec,
    RealityCompilerCatalogProtocol,
    RealityCompilerReexportProtocol,
)

CANONICAL_PACKAGE_NAME = "reality_compiler"


class CanonicalRealityCompilerRegistry:
    """Implementação canônica de `RealityCompilerCatalogProtocol` e `RealityCompilerReexportProtocol`."""

    @property
    def document_id(self) -> str:
        return REALITY_COMPILER_SPEC_DOCUMENT_ID

    @property
    def canonical_package(self) -> str:
        return CANONICAL_PACKAGE_NAME

    def get_catalog(self) -> Mapping[str, Mapping[str, Any]]:
        return CANONICAL_RC_CATALOG

    def catalog(self) -> Mapping[str, Mapping[str, Any]]:
        return CANONICAL_RC_CATALOG


__all__ = [
    "CANONICAL_ACCEPTANCE_CRITERIA_MANIFEST",
    "CANONICAL_INVARIANT_MANIFEST",
    "CANONICAL_PACKAGE_NAME",
    "CANONICAL_RC_CATALOG",
    "CANONICAL_SUBSYSTEM_MANIFEST",
    "CANONICAL_TEST_MANIFEST",
    "REALITY_COMPILER_SPEC_DOCUMENT_ID",
    "REALITY_COMPILER_SPEC_VERSION",
    "ActionGateRealityAdapterProtocol",
    "CanonicalAcceptanceCriterionSpec",
    "CanonicalInvariantSpec",
    "CanonicalRealityCompilerRegistry",
    "CanonicalSubsystemSpec",
    "CanonicalTestSpec",
    "RealityCompilerCatalogProtocol",
    "RealityCompilerReexportProtocol",
]
