"""Contratos e auditor multiescala EMW para arquivos Touchstone (`.s2p`) e tabelas CSV (CST/FEM).

Define o esquema multiescala em 3 camadas (atômica/eletrônica, microestrutural e macroscópica),
verificação fail-closed de passividade ($|S_{11}|^2 + |S_{21}|^2 \\le 1$), cálculo de absorção
$A(\\omega) \\in [0, 1]$, perda de retorno RL (dB), largura de banda efetiva de absorção (RAB),
checagem do limite de Rozanov e emissão de envelope ``RealityIR.Physical`` com marcação explícita
de origem (empírica VNA vs. simulação CST/FEM).
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Protocol, runtime_checkable

from reality_compiler.ir_contracts import (
    DataOrigin,
    EpistemicCategory,
    EpistemicNode,
    RealityCompilerError,
    RealityIRGraph,
)

SPEED_OF_LIGHT_M_S: float = 299_792_458.0
DEFAULT_RL_THRESHOLD_DB: float = -10.0
DEFAULT_PASSIVITY_TOLERANCE: float = 1e-6
DEFAULT_ROZANOV_TOLERANCE: float = 1e-6
MIN_REFLECTION_FLOOR: float = 1e-12


# ---------------------------------------------------------------------------
# Exceções tipadas (fail-closed)
# ---------------------------------------------------------------------------


class EmwAuditError(RealityCompilerError):
    """Exceção base tipada para auditoria multiescala EMW."""


class TouchstoneParseError(EmwAuditError):
    """Lançada quando um arquivo Touchstone `.s2p` ou tabela CSV CST/FEM é inválido."""


class PassivityViolationError(EmwAuditError):
    """Lançada quando uma amostra viola passividade ($|S_{11}|^2 + |S_{21}|^2 > 1 + \\varepsilon$)."""


class RozanovViolationError(EmwAuditError):
    """Lançada quando a integral de reflexão viola o limite físico de Rozanov."""


# ---------------------------------------------------------------------------
# Enumerações e Contratos de Dados (Guardrail 3 — Interface antes da implementação)
# ---------------------------------------------------------------------------


class EmwSourceFormat(str, Enum):
    """Formato de entrada auditado para parâmetros S de absorvedores EMW."""

    TOUCHSTONE_S2P = "touchstone_s2p"
    CST_FEM_CSV = "cst_fem_csv"


@dataclass(frozen=True)
class MultiscaleEmwSpec:
    """Especificação multiescala em 3 camadas de um absorvedor EMW com incertezas explícitas.

    Camadas modeladas:
    1. Atômica / eletrônica (ex.: perda dielétrica/dipolar, condutividade eletrônica);
    2. Microestrutural (ex.: porosidade, interfaces heterogêneas, inclusões);
    3. Macroscópica (ex.: espessura física ``thickness_mm``, permeabilidade estática ``static_permeability``,
       terminação PEC e banda de operação).
    """

    design_id: str
    thickness_mm: float
    atomic_electronic_model: str = "unspecified-atomic-electronic"
    microstructure_model: str = "unspecified-microstructure"
    static_permeability: float = 1.0
    pec_backed: bool = True
    rl_threshold_db: float = DEFAULT_RL_THRESHOLD_DB
    passivity_tolerance: float = DEFAULT_PASSIVITY_TOLERANCE
    rozanov_tolerance: float = DEFAULT_ROZANOV_TOLERANCE
    uncertainty_atomic: float = 0.0
    uncertainty_microstructural: float = 0.0
    uncertainty_macroscopic: float = 0.0

    def __post_init__(self) -> None:
        if not isinstance(self.design_id, str) or not self.design_id.strip():
            raise EmwAuditError("design_id não pode ser vazio.")
        if (
            not isinstance(self.atomic_electronic_model, str)
            or not self.atomic_electronic_model.strip()
        ):
            raise EmwAuditError("atomic_electronic_model não pode ser vazio.")
        if not isinstance(self.microstructure_model, str) or not self.microstructure_model.strip():
            raise EmwAuditError("microstructure_model não pode ser vazio.")
        if (
            isinstance(self.thickness_mm, bool)
            or not math.isfinite(float(self.thickness_mm))
            or float(self.thickness_mm) <= 0.0
        ):
            raise EmwAuditError(
                f"thickness_mm deve ser finito e > 0; recebido {self.thickness_mm!r}."
            )
        if (
            isinstance(self.static_permeability, bool)
            or not math.isfinite(float(self.static_permeability))
            or float(self.static_permeability) < 1.0
        ):
            raise EmwAuditError(
                f"static_permeability (mu_s) deve ser finito e >= 1.0; recebido {self.static_permeability!r}."
            )
        if isinstance(self.rl_threshold_db, bool) or not math.isfinite(float(self.rl_threshold_db)):
            raise EmwAuditError(
                f"rl_threshold_db deve ser finito; recebido {self.rl_threshold_db!r}."
            )
        for name, val in (
            ("passivity_tolerance", self.passivity_tolerance),
            ("rozanov_tolerance", self.rozanov_tolerance),
            ("uncertainty_atomic", self.uncertainty_atomic),
            ("uncertainty_microstructural", self.uncertainty_microstructural),
            ("uncertainty_macroscopic", self.uncertainty_macroscopic),
        ):
            if isinstance(val, bool) or not math.isfinite(float(val)) or float(val) < 0.0:
                raise EmwAuditError(f"{name} deve ser finito e >= 0; recebido {val!r}.")

        object.__setattr__(self, "thickness_mm", float(self.thickness_mm))
        object.__setattr__(self, "static_permeability", float(self.static_permeability))
        object.__setattr__(self, "rl_threshold_db", float(self.rl_threshold_db))
        object.__setattr__(self, "passivity_tolerance", float(self.passivity_tolerance))
        object.__setattr__(self, "rozanov_tolerance", float(self.rozanov_tolerance))
        object.__setattr__(self, "uncertainty_atomic", float(self.uncertainty_atomic))
        object.__setattr__(
            self, "uncertainty_microstructural", float(self.uncertainty_microstructural)
        )
        object.__setattr__(self, "uncertainty_macroscopic", float(self.uncertainty_macroscopic))

    @property
    def thickness_m(self) -> float:
        """Espessura macroscópica em metros."""
        return self.thickness_mm * 1e-3

    @property
    def combined_uncertainty(self) -> float:
        """Incerteza propagada em quadratura entre as 3 camadas multiescala."""
        return math.sqrt(
            self.uncertainty_atomic**2
            + self.uncertainty_microstructural**2
            + self.uncertainty_macroscopic**2
        )


@dataclass(frozen=True)
class SParameterSample:
    """Amostra espectral auditada de parâmetros S em uma frequência específica."""

    frequency_hz: float
    s11_mag: float
    s21_mag: float
    s12_mag: float
    s22_mag: float
    absorption: float
    return_loss_db: float
    passivity_sum: float

    @property
    def frequency_ghz(self) -> float:
        """Frequência da amostra em GHz."""
        return self.frequency_hz * 1e-9


@dataclass(frozen=True)
class RozanovCheckResult:
    """Resultado determinístico da verificação do limite físico de Rozanov."""

    integral_m: float
    bound_m: float
    min_thickness_mm: float
    utilization_ratio: float
    compliant: bool
    pec_backed: bool


@dataclass(frozen=True)
class TouchstoneAuditResult:
    """Resultado completo e auditável da validação multiescala EMW com envelope `RealityIR.Physical`."""

    spec: MultiscaleEmwSpec
    source_format: EmwSourceFormat
    origin: DataOrigin
    is_synthetic: bool
    epistemic_category: EpistemicCategory
    samples: tuple[SParameterSample, ...]
    passive: bool
    max_passivity_sum: float
    min_absorption: float
    max_absorption: float
    min_return_loss_db: float
    rab_ghz: float
    rozanov: RozanovCheckResult
    combined_uncertainty: float
    violations: tuple[str, ...]
    reality_ir_node: EpistemicNode
    reality_ir_graph: RealityIRGraph
    envelope_digest_sha256: str


@runtime_checkable
class EmwMultiscaleAuditorProtocol(Protocol):
    """Protocolo canônico do auditor multiescala EMW para `.s2p` (VNA) e CSV (CST/FEM)."""

    def audit_touchstone_s2p(
        self,
        content: str,
        spec: MultiscaleEmwSpec,
        *,
        source_id: str,
        origin: DataOrigin | str | None = None,
        observed_at_utc: str | None = None,
        fail_closed: bool = True,
        enforce_rozanov_fail_closed: bool = False,
    ) -> TouchstoneAuditResult: ...

    def audit_touchstone_file(
        self,
        file_path: str | Path,
        spec: MultiscaleEmwSpec,
        *,
        source_id: str | None = None,
        origin: DataOrigin | str | None = None,
        observed_at_utc: str | None = None,
        fail_closed: bool = True,
        enforce_rozanov_fail_closed: bool = False,
    ) -> TouchstoneAuditResult: ...

    def audit_cst_fem_csv(
        self,
        content: str,
        spec: MultiscaleEmwSpec,
        *,
        source_id: str,
        origin: DataOrigin | str = DataOrigin.SIMULATION,
        observed_at_utc: str | None = None,
        fail_closed: bool = True,
        enforce_rozanov_fail_closed: bool = False,
    ) -> TouchstoneAuditResult: ...

    def audit_csv_file(
        self,
        file_path: str | Path,
        spec: MultiscaleEmwSpec,
        *,
        source_id: str | None = None,
        origin: DataOrigin | str = DataOrigin.SIMULATION,
        observed_at_utc: str | None = None,
        fail_closed: bool = True,
        enforce_rozanov_fail_closed: bool = False,
    ) -> TouchstoneAuditResult: ...


__all__ = [
    "DEFAULT_PASSIVITY_TOLERANCE",
    "DEFAULT_RL_THRESHOLD_DB",
    "DEFAULT_ROZANOV_TOLERANCE",
    "MIN_REFLECTION_FLOOR",
    "SPEED_OF_LIGHT_M_S",
    "EmwAuditError",
    "EmwMultiscaleAuditorProtocol",
    "EmwSourceFormat",
    "MultiscaleEmwSpec",
    "PassivityViolationError",
    "RozanovCheckResult",
    "RozanovViolationError",
    "SParameterSample",
    "TouchstoneAuditResult",
    "TouchstoneParseError",
]
