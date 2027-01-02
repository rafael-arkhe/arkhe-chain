"""Contratos e auditor multiescala EMW para arquivos Touchstone (`.s2p`) e tabelas CSV (CST/FEM).

Define o esquema multiescala em 3 camadas (atômica/eletrônica, microestrutural e macroscópica),
verificação fail-closed de passividade ($|S_{11}|^2 + |S_{21}|^2 \\le 1$), cálculo de absorção
$A(\\omega) \\in [0, 1]$, perda de retorno RL (dB), largura de banda efetiva de absorção (RAB),
checagem do limite de Rozanov e emissão de envelope ``RealityIR.Physical`` com marcação explícita
de origem (empírica VNA vs. simulação CST/FEM).
"""

from __future__ import annotations

import csv
import io
import math
import re
import warnings
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from reality_compiler.ir_contracts import (
    SYNTHETIC_ORIGINS,
    DataOrigin,
    EpistemicCategory,
    EpistemicLaunderingError,
    EpistemicMaturity,
    EpistemicNode,
    EpistemicParser,
    ObservationGateway,
    OntologyRegistry,
    ProvenanceActivity,
    ProvenanceAgent,
    RealityCompilerError,
    RealityExtension,
    RealityIRGraph,
    ShaclShapeValidator,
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


class OperationalQualificationError(EmwAuditError, EpistemicLaunderingError):
    """Lançada quando amostra de bancada (ex.: parafina FCN@CAs) ou sem qualificação ambiental completa tenta promoção operacional (EMW-I05)."""


# ---------------------------------------------------------------------------
# Enumerações e Contratos de Dados (Guardrail 3 — Interface antes da implementação)
# ---------------------------------------------------------------------------


class EmwSourceFormat(str, Enum):
    """Formato de entrada auditado para parâmetros S de absorvedores EMW."""

    TOUCHSTONE_S2P = "touchstone_s2p"
    CST_FEM_CSV = "cst_fem_csv"


class TestMatrixType(str, Enum):
    """Matriz física de ensaio do absorvedor EMW (invariante EMW-I05).

    Distingue explicitamente compósitos de bancada dispersos em parafina (ex.: FCN@CAs em linha
    coaxial VNA, doi:10.1016/j.jallcom.2026.193449) ou cupons de laboratório de revestimentos
    estruturais qualificados em ambiente operacional.
    """

    __test__ = False

    UNSPECIFIED_SIMULATION = "unspecified_simulation"
    PARAFFIN_LAB_COMPOSITE = "paraffin_lab_composite"
    EPOXY_LAB_COUPON = "epoxy_lab_coupon"
    STRUCTURAL_COATING_QUALIFIED = "structural_coating_qualified"


@dataclass(frozen=True)
class EnvironmentalQualificationStatus:
    """Evidência de qualificação ambiental e industrial exigida pelo invariante EMW-I05."""

    thermal_cycling_qualified: bool = False
    humidity_qualified: bool = False
    oxidation_resistance_qualified: bool = False
    industrial_tolerance_qualified: bool = False

    def __post_init__(self) -> None:
        for field_name in (
            "thermal_cycling_qualified",
            "humidity_qualified",
            "oxidation_resistance_qualified",
            "industrial_tolerance_qualified",
        ):
            value = getattr(self, field_name)
            if not isinstance(value, bool):
                raise EmwAuditError(
                    f"environmental_qualification.{field_name} deve ser booleano; recebido {value!r}."
                )

    @property
    def is_fully_qualified(self) -> bool:
        """Verdadeiro somente quando todos os 4 requisitos ambientais/industriais estão aprovados."""
        return (
            self.thermal_cycling_qualified
            and self.humidity_qualified
            and self.oxidation_resistance_qualified
            and self.industrial_tolerance_qualified
        )

    @property
    def missing_qualifications(self) -> tuple[str, ...]:
        """Lista ordenada dos requisitos ambientais/industriais ainda não qualificados."""
        missing: list[str] = []
        if not self.thermal_cycling_qualified:
            missing.append("thermal_cycling_qualified")
        if not self.humidity_qualified:
            missing.append("humidity_qualified")
        if not self.oxidation_resistance_qualified:
            missing.append("oxidation_resistance_qualified")
        if not self.industrial_tolerance_qualified:
            missing.append("industrial_tolerance_qualified")
        return tuple(missing)


class SpecimenMatrix(str, Enum):
    """Matriz física legada do corpo de prova EMW (alias depreciado de ``TestMatrixType``; EMW-I05).

    Depreciado: prefira ``TestMatrixType`` via ``MultiscaleEmwSpec.test_matrix_type``.
    Valores são mapeados de forma estrita e fail-closed para ``TestMatrixType``.
    """

    PARAFFIN_LAB_COMPOSITE = "paraffin_lab_composite"
    FREE_STANDING_COUPON = "free_standing_coupon"
    STRUCTURAL_PANEL = "structural_panel"


_SPECIMEN_MATRIX_TO_TEST_MATRIX: dict[SpecimenMatrix, TestMatrixType] = {
    SpecimenMatrix.PARAFFIN_LAB_COMPOSITE: TestMatrixType.PARAFFIN_LAB_COMPOSITE,
    SpecimenMatrix.FREE_STANDING_COUPON: TestMatrixType.EPOXY_LAB_COUPON,
    SpecimenMatrix.STRUCTURAL_PANEL: TestMatrixType.STRUCTURAL_COATING_QUALIFIED,
}

_TEST_MATRIX_TO_SPECIMEN_MATRIX: dict[TestMatrixType, SpecimenMatrix] = {
    TestMatrixType.UNSPECIFIED_SIMULATION: SpecimenMatrix.PARAFFIN_LAB_COMPOSITE,
    TestMatrixType.PARAFFIN_LAB_COMPOSITE: SpecimenMatrix.PARAFFIN_LAB_COMPOSITE,
    TestMatrixType.EPOXY_LAB_COUPON: SpecimenMatrix.FREE_STANDING_COUPON,
    TestMatrixType.STRUCTURAL_COATING_QUALIFIED: SpecimenMatrix.STRUCTURAL_PANEL,
}


@dataclass(frozen=True)
class MultiscaleEmwSpec:
    """Especificação multiescala em 3 camadas de um absorvedor EMW com incertezas explícitas.

    Camadas modeladas:
    1. Atômica / eletrônica (ex.: perda dielétrica/dipolar, condutividade eletrônica);
    2. Microestrutural (ex.: porosidade, interfaces heterogêneas, inclusões);
    3. Macroscópica (ex.: espessura física ``thickness_mm``, permeabilidade estática ``static_permeability``,
       terminação PEC, matriz de ensaio ``test_matrix_type`` e banda de operação).

    Aliases depreciados (emitem ``DeprecationWarning`` e convergem para o gate canônico ``EMW-I05``):
    - ``specimen_matrix``: alias depreciado de ``test_matrix_type``; conflito explícito entre ambos
      falha fail-closed com ``EmwAuditError``.
    - ``operational_qualification_claimed``: alias depreciado de ``claim_operational_qualification``;
      conflito explícito entre ambos falha fail-closed com ``EmwAuditError``.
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
    test_matrix_type: TestMatrixType | str | None = None
    environmental_qualification: EnvironmentalQualificationStatus = (
        EnvironmentalQualificationStatus()
    )
    claim_operational_qualification: bool | None = None
    specimen_matrix: SpecimenMatrix | str | None = None
    operational_qualification_claimed: bool | None = None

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

        raw_specimen_matrix = self.specimen_matrix
        raw_test_matrix = self.test_matrix_type
        coerced_specimen_matrix: SpecimenMatrix | None = None
        resolved_test_matrix: TestMatrixType | None = None

        if raw_specimen_matrix is not None:
            warnings.warn(
                "MultiscaleEmwSpec.specimen_matrix está depreciado (EMW-I05); "
                "use test_matrix_type.",
                DeprecationWarning,
                stacklevel=3,
            )
            if isinstance(raw_specimen_matrix, SpecimenMatrix):
                coerced_specimen_matrix = raw_specimen_matrix
            elif isinstance(raw_specimen_matrix, str):
                try:
                    coerced_specimen_matrix = SpecimenMatrix(raw_specimen_matrix.strip().lower())
                except ValueError as exc:
                    raise EmwAuditError(
                        f"specimen_matrix inválido: {raw_specimen_matrix!r}; "
                        f"valores permitidos: {[m.value for m in SpecimenMatrix]}."
                    ) from exc
            else:
                raise EmwAuditError(
                    "specimen_matrix deve ser SpecimenMatrix ou str; "
                    f"recebido {type(raw_specimen_matrix).__name__}."
                )

        if raw_test_matrix is not None:
            if isinstance(raw_test_matrix, TestMatrixType):
                resolved_test_matrix = raw_test_matrix
            elif isinstance(raw_test_matrix, str):
                try:
                    resolved_test_matrix = TestMatrixType(raw_test_matrix.strip().lower())
                except ValueError as exc:
                    raise EmwAuditError(
                        f"test_matrix_type desconhecido: {raw_test_matrix!r}."
                    ) from exc
            else:
                raise EmwAuditError(
                    "test_matrix_type inválido: esperado TestMatrixType ou str; "
                    f"recebido {type(raw_test_matrix).__name__}."
                )

        if coerced_specimen_matrix is not None and resolved_test_matrix is not None:
            expected_test_matrix = _SPECIMEN_MATRIX_TO_TEST_MATRIX[coerced_specimen_matrix]
            if resolved_test_matrix is not expected_test_matrix:
                raise EmwAuditError(
                    "Conflito fail-closed EMW-I05 entre specimen_matrix="
                    f"{coerced_specimen_matrix.value!r} (mapeado para "
                    f"{expected_test_matrix.value!r}) e test_matrix_type="
                    f"{resolved_test_matrix.value!r}."
                )
        elif coerced_specimen_matrix is not None:
            resolved_test_matrix = _SPECIMEN_MATRIX_TO_TEST_MATRIX[coerced_specimen_matrix]
        elif resolved_test_matrix is not None:
            coerced_specimen_matrix = _TEST_MATRIX_TO_SPECIMEN_MATRIX[resolved_test_matrix]
        else:
            resolved_test_matrix = TestMatrixType.UNSPECIFIED_SIMULATION
            coerced_specimen_matrix = SpecimenMatrix.PARAFFIN_LAB_COMPOSITE

        raw_claim_op = self.claim_operational_qualification
        raw_op_claimed = self.operational_qualification_claimed

        if raw_op_claimed is not None:
            warnings.warn(
                "MultiscaleEmwSpec.operational_qualification_claimed está depreciado (EMW-I05); "
                "use claim_operational_qualification.",
                DeprecationWarning,
                stacklevel=3,
            )
            if not isinstance(raw_op_claimed, bool):
                raise EmwAuditError(
                    "operational_qualification_claimed deve ser booleano; "
                    f"recebido {raw_op_claimed!r}."
                )

        if raw_claim_op is not None and not isinstance(raw_claim_op, bool):
            raise EmwAuditError("claim_operational_qualification deve ser booleano.")

        if (
            raw_claim_op is not None
            and raw_op_claimed is not None
            and raw_claim_op is not raw_op_claimed
        ):
            raise EmwAuditError(
                "Conflito fail-closed EMW-I05 entre claim_operational_qualification="
                f"{raw_claim_op!r} e operational_qualification_claimed={raw_op_claimed!r}."
            )

        resolved_claim_op = (
            raw_claim_op
            if raw_claim_op is not None
            else (raw_op_claimed if raw_op_claimed is not None else False)
        )

        if not isinstance(self.environmental_qualification, EnvironmentalQualificationStatus):
            raise EmwAuditError(
                "environmental_qualification deve ser instância de EnvironmentalQualificationStatus."
            )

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
        object.__setattr__(self, "specimen_matrix", coerced_specimen_matrix)
        object.__setattr__(self, "test_matrix_type", resolved_test_matrix)
        object.__setattr__(self, "claim_operational_qualification", resolved_claim_op)
        object.__setattr__(self, "operational_qualification_claimed", resolved_claim_op)

    @property
    def is_bench_matrix(self) -> bool:
        """Verdadeiro para amostras de bancada (parafina ou cupom epóxi laboratorial)."""
        return self.test_matrix_type in {
            TestMatrixType.PARAFFIN_LAB_COMPOSITE,
            TestMatrixType.EPOXY_LAB_COUPON,
        }

    @property
    def is_structurally_qualified_matrix(self) -> bool:
        """Verdadeiro somente para revestimento/componente estrutural qualificado."""
        return self.test_matrix_type is TestMatrixType.STRUCTURAL_COATING_QUALIFIED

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
    test_matrix_type: TestMatrixType = TestMatrixType.UNSPECIFIED_SIMULATION
    operational_qualification_authorized: bool = False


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


# ---------------------------------------------------------------------------
# Helpers de parsing (.s2p Touchstone e CSV CST/FEM) e cálculos físicos EMW
# ---------------------------------------------------------------------------

_FREQ_UNIT_SCALE_HZ: dict[str, float] = {
    "HZ": 1.0,
    "KHZ": 1e3,
    "MHZ": 1e6,
    "GHZ": 1e9,
}

_SIMULATION_COMMENT_TOKENS: tuple[str, ...] = (
    "cst",
    "hfss",
    "comsol",
    "fem",
    "fdtd",
    "simulation",
    "simulated",
    "synthetic",
)

_PARAFFIN_BENCH_COMMENT_TOKENS: tuple[str, ...] = (
    "paraffin",
    "parafina",
    "fcn@cas",
    "wax",
)


def _parse_finite_float(raw: str, context: str) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise TouchstoneParseError(f"Valor numérico inválido em {context}: {raw!r}.") from exc
    if not math.isfinite(value):
        raise TouchstoneParseError(f"Valor não-finito (NaN/Inf) rejeitado em {context}: {raw!r}.")
    return value


def _s_pair_to_magnitude(first: float, second: float, fmt: str, label: str) -> float:
    if fmt == "RI":
        return math.hypot(first, second)
    if fmt == "MA":
        if first < 0.0:
            raise TouchstoneParseError(
                f"Magnitude negativa inválida em formato MA para {label}: {first!r}."
            )
        return first
    if fmt == "DB":
        return 10.0 ** (first / 20.0)
    raise TouchstoneParseError(f"Formato Touchstone não suportado: {fmt!r}.")


def _detect_simulation_hint(comments: Sequence[str]) -> bool:
    joined = " ".join(comments).lower()
    for token in _SIMULATION_COMMENT_TOKENS:
        if re.search(rf"\b{re.escape(token)}\b", joined):
            return True
    return False


def _detect_paraffin_bench_hint(comments: Sequence[str]) -> bool:
    joined = " ".join(comments).lower()
    for token in _PARAFFIN_BENCH_COMMENT_TOKENS:
        if "@" in token:
            if token in joined:
                return True
        elif re.search(rf"\b{re.escape(token)}\b", joined):
            return True
    return False


def parse_touchstone_s2p(
    content: str,
) -> tuple[tuple[tuple[float, float, float, float, float], ...], dict[str, Any]]:
    """Analisa um texto Touchstone `.s2p` (formatos RI, MA e DB).

    Retorna ``(raw_rows, metadata)`` onde cada linha em ``raw_rows`` é
    ``(frequency_hz, |S11|, |S21|, |S12|, |S22|)`` ordenada por frequência crescente.
    """
    if not isinstance(content, str) or not content.strip():
        raise TouchstoneParseError("Conteúdo Touchstone .s2p não pode ser vazio.")

    freq_unit = "GHZ"
    param_type = "S"
    data_format = "MA"
    ref_impedance_ohm = 50.0
    option_seen = False
    comments: list[str] = []
    numeric_tokens: list[str] = []

    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.startswith("!"):
            comments.append(stripped[1:].strip())
            continue

        code_part, _, comment_part = stripped.partition("!")
        if comment_part.strip():
            comments.append(comment_part.strip())
        code = code_part.strip()
        if not code:
            continue

        if code.startswith("#"):
            if option_seen:
                raise TouchstoneParseError(
                    f"Múltiplas linhas de opção '#' detectadas no arquivo .s2p (linha {line_no})."
                )
            option_seen = True
            tokens = code[1:].upper().split()
            idx = 0
            while idx < len(tokens):
                tok = tokens[idx]
                if tok in _FREQ_UNIT_SCALE_HZ:
                    freq_unit = tok
                elif tok in {"S", "Y", "Z", "H", "G"}:
                    param_type = tok
                elif tok in {"RI", "MA", "DB"}:
                    data_format = tok
                elif tok == "R":
                    if idx + 1 >= len(tokens):
                        raise TouchstoneParseError(
                            f"Impedância de referência ausente após 'R' na linha {line_no}."
                        )
                    ref_impedance_ohm = _parse_finite_float(
                        tokens[idx + 1], f"linha de opção {line_no} (R)"
                    )
                    if ref_impedance_ohm <= 0.0:
                        raise TouchstoneParseError(
                            f"Impedância de referência R deve ser > 0; recebido {ref_impedance_ohm!r}."
                        )
                    idx += 1
                else:
                    raise TouchstoneParseError(
                        f"Token desconhecido na linha de opção Touchstone (linha {line_no}): {tok!r}."
                    )
                idx += 1
            continue

        # Ignora diretivas Touchstone 2.0 entre colchetes se presentes no cabeçalho,
        # rejeitando portas != 2 explicitamente.
        if code.startswith("[") and code.endswith("]"):
            upper_dir = code.upper()
            if upper_dir.startswith("[NUMBER OF PORTS]"):
                parts = upper_dir.split()
                if parts and parts[-1] != "2":
                    raise TouchstoneParseError(
                        f"Apenas arquivos Touchstone de 2 portas (.s2p) são suportados; recebido {code!r}."
                    )
            continue

        numeric_tokens.extend(code.split())

    if param_type != "S":
        raise TouchstoneParseError(
            f"Auditor EMW requer parâmetros S ('S'); arquivo declarou parâmetro {param_type!r}."
        )
    if not numeric_tokens:
        raise TouchstoneParseError("Nenhuma amostra de parâmetros S encontrada no arquivo .s2p.")
    if len(numeric_tokens) % 9 != 0:
        raise TouchstoneParseError(
            f"Contagem de tokens numéricos em .s2p deve ser múltipla de 9; encontrado {len(numeric_tokens)}."
        )

    scale_hz = _FREQ_UNIT_SCALE_HZ[freq_unit]
    rows: list[tuple[float, float, float, float, float]] = []
    seen_freqs: set[float] = set()

    for row_idx in range(0, len(numeric_tokens), 9):
        chunk = numeric_tokens[row_idx : row_idx + 9]
        sample_num = row_idx // 9 + 1
        freq_val = _parse_finite_float(chunk[0], f"amostra {sample_num} (frequência)")
        if freq_val <= 0.0:
            raise TouchstoneParseError(
                f"Frequência deve ser estritamente positiva na amostra {sample_num}; recebido {freq_val!r}."
            )
        freq_hz = freq_val * scale_hz
        if freq_hz in seen_freqs:
            raise TouchstoneParseError(
                f"Frequência duplicada detectada no arquivo .s2p: {freq_hz} Hz."
            )
        seen_freqs.add(freq_hz)

        s11 = _s_pair_to_magnitude(
            _parse_finite_float(chunk[1], f"amostra {sample_num} (S11_1)"),
            _parse_finite_float(chunk[2], f"amostra {sample_num} (S11_2)"),
            data_format,
            "S11",
        )
        s21 = _s_pair_to_magnitude(
            _parse_finite_float(chunk[3], f"amostra {sample_num} (S21_1)"),
            _parse_finite_float(chunk[4], f"amostra {sample_num} (S21_2)"),
            data_format,
            "S21",
        )
        s12 = _s_pair_to_magnitude(
            _parse_finite_float(chunk[5], f"amostra {sample_num} (S12_1)"),
            _parse_finite_float(chunk[6], f"amostra {sample_num} (S12_2)"),
            data_format,
            "S12",
        )
        s22 = _s_pair_to_magnitude(
            _parse_finite_float(chunk[7], f"amostra {sample_num} (S22_1)"),
            _parse_finite_float(chunk[8], f"amostra {sample_num} (S22_2)"),
            data_format,
            "S22",
        )
        rows.append((freq_hz, s11, s21, s12, s22))

    rows.sort(key=lambda item: item[0])
    metadata: dict[str, Any] = {
        "freq_unit": freq_unit,
        "param_type": param_type,
        "format": data_format,
        "reference_impedance_ohm": ref_impedance_ohm,
        "simulation_hint_in_comments": _detect_simulation_hint(comments),
        "paraffin_bench_hint_in_comments": _detect_paraffin_bench_hint(comments),
        "comment_count": len(comments),
    }
    return tuple(rows), metadata


def _normalize_csv_header(name: str) -> str:
    cleaned = name.strip().lower()
    cleaned = cleaned.replace("|", "")
    cleaned = re.sub(r"[\s/\-\(\)\[\]]+", "_", cleaned)
    return cleaned.strip("_")


def _detect_freq_column(headers: Sequence[str]) -> tuple[int, float, str]:
    for idx, norm in enumerate(headers):
        if "freq" in norm or norm in {"f", "f_ghz", "f_mhz", "f_khz", "f_hz"}:
            if "ghz" in norm:
                return idx, 1e9, "GHZ"
            if "mhz" in norm:
                return idx, 1e6, "MHZ"
            if "khz" in norm:
                return idx, 1e3, "KHZ"
            if "hz" in norm:
                return idx, 1.0, "HZ"
            # Padrão CST/FEM para absorvedores EMW quando unidade não está no nome: GHz
            return idx, 1e9, "GHZ"
    raise TouchstoneParseError(
        "Coluna de frequência não encontrada na tabela CSV (esperado ex.: freq_ghz, frequency_hz)."
    )


def _extract_csv_s_mag(
    row: Sequence[str],
    header_index: dict[str, int],
    prefix: str,
    *,
    required: bool,
    row_num: int,
) -> float:
    re_keys = (f"{prefix}_re", f"re_{prefix}", f"{prefix}_real")
    im_keys = (f"{prefix}_im", f"im_{prefix}", f"{prefix}_imag")
    mag_keys = (f"{prefix}_mag", f"abs_{prefix}", prefix, f"mag_{prefix}")
    db_keys = (f"{prefix}_db", "rl_db", "return_loss_db") if prefix == "s11" else (f"{prefix}_db",)

    re_idx = next((header_index[k] for k in re_keys if k in header_index), None)
    im_idx = next((header_index[k] for k in im_keys if k in header_index), None)
    if re_idx is not None and im_idx is not None:
        re_val = _parse_finite_float(row[re_idx], f"CSV linha {row_num} ({prefix}_re)")
        im_val = _parse_finite_float(row[im_idx], f"CSV linha {row_num} ({prefix}_im)")
        return math.hypot(re_val, im_val)

    mag_idx = next((header_index[k] for k in mag_keys if k in header_index), None)
    if mag_idx is not None:
        mag_val = _parse_finite_float(row[mag_idx], f"CSV linha {row_num} ({prefix}_mag)")
        if mag_val < 0.0:
            raise TouchstoneParseError(
                f"Magnitude negativa inválida na tabela CSV (linha {row_num}, {prefix}): {mag_val!r}."
            )
        return mag_val

    db_idx = next((header_index[k] for k in db_keys if k in header_index), None)
    if db_idx is not None:
        db_val = _parse_finite_float(row[db_idx], f"CSV linha {row_num} ({prefix}_db)")
        return 10.0 ** (db_val / 20.0)

    if required:
        raise TouchstoneParseError(
            f"Colunas de {prefix.upper()} ausentes na tabela CSV "
            f"(esperado {prefix}_re/{prefix}_im, {prefix}_mag ou {prefix}_db)."
        )
    return 0.0


def parse_cst_fem_csv(
    content: str,
    *,
    pec_backed: bool = True,
) -> tuple[tuple[tuple[float, float, float, float, float], ...], dict[str, Any]]:
    """Analisa uma tabela CSV/TSV exportada de simuladores CST/FEM.

    Suporta colunas de frequência (`freq_ghz`, `frequency_hz`, `freq_mhz`, etc.) e
    parâmetros S em formato real/imaginário (`s11_re`, `s11_im`), magnitude linear
    (`s11_mag` / `|S11|`) ou decibéis (`s11_db` / `rl_db`).
    """
    if not isinstance(content, str) or not content.strip():
        raise TouchstoneParseError("Conteúdo CSV CST/FEM não pode ser vazio.")

    data_lines: list[str] = []
    comments: list[str] = []
    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.startswith(("#", "!", "//")):
            comments.append(stripped)
            continue
        data_lines.append(stripped)

    if len(data_lines) < 2:
        raise TouchstoneParseError(
            "Tabela CSV CST/FEM deve conter cabeçalho e ao menos uma linha de dados."
        )

    header_line = data_lines[0]
    if ";" in header_line and "," not in header_line:
        delimiter = ";"
    elif "\t" in header_line and "," not in header_line:
        delimiter = "\t"
    else:
        delimiter = ","

    reader = csv.reader(io.StringIO("\n".join(data_lines)), delimiter=delimiter)
    parsed_rows = [row for row in reader if any(cell.strip() for cell in row)]
    if len(parsed_rows) < 2:
        raise TouchstoneParseError("Nenhuma linha numérica válida encontrada na tabela CSV.")

    raw_headers = parsed_rows[0]
    norm_headers = [_normalize_csv_header(col) for col in raw_headers]
    freq_idx, scale_hz, freq_unit = _detect_freq_column(norm_headers)
    header_index = {name: idx for idx, name in enumerate(norm_headers)}

    has_s21 = any(
        key in header_index
        for key in (
            "s21_re",
            "re_s21",
            "s21_real",
            "s21_mag",
            "abs_s21",
            "s21",
            "mag_s21",
            "s21_db",
        )
    )
    if not pec_backed and not has_s21:
        raise TouchstoneParseError(
            "Amostra não-PEC (pec_backed=False) exige colunas S21 explícitas na tabela CSV."
        )

    rows: list[tuple[float, float, float, float, float]] = []
    seen_freqs: set[float] = set()

    for row_num, row in enumerate(parsed_rows[1:], start=2):
        if len(row) != len(raw_headers):
            raise TouchstoneParseError(
                f"Número inconsistente de colunas na linha {row_num} do CSV: "
                f"esperado {len(raw_headers)}, recebido {len(row)}."
            )
        freq_val = _parse_finite_float(row[freq_idx], f"CSV linha {row_num} (frequência)")
        if freq_val <= 0.0:
            raise TouchstoneParseError(
                f"Frequência deve ser estritamente positiva na linha {row_num} do CSV; recebido {freq_val!r}."
            )
        freq_hz = freq_val * scale_hz
        if freq_hz in seen_freqs:
            raise TouchstoneParseError(
                f"Frequência duplicada detectada na tabela CSV: {freq_hz} Hz."
            )
        seen_freqs.add(freq_hz)

        s11 = _extract_csv_s_mag(row, header_index, "s11", required=True, row_num=row_num)
        s21 = _extract_csv_s_mag(row, header_index, "s21", required=False, row_num=row_num)
        s12 = _extract_csv_s_mag(row, header_index, "s12", required=False, row_num=row_num)
        s22 = _extract_csv_s_mag(row, header_index, "s22", required=False, row_num=row_num)
        rows.append((freq_hz, s11, s21, s12, s22))

    rows.sort(key=lambda item: item[0])
    metadata: dict[str, Any] = {
        "freq_unit": freq_unit,
        "delimiter": delimiter,
        "columns": list(norm_headers),
        "has_s21_column": has_s21,
        "paraffin_bench_hint_in_comments": _detect_paraffin_bench_hint(comments),
        "comment_count": len(comments),
    }
    return tuple(rows), metadata


def compute_return_loss_db(s11_mag: float) -> float:
    """Calcula a perda de retorno RL (dB) = 20 * log10(max(|S11|, floor))."""
    return 20.0 * math.log10(max(s11_mag, MIN_REFLECTION_FLOOR))


def compute_rab_ghz(
    samples: Sequence[SParameterSample],
    *,
    rl_threshold_db: float = DEFAULT_RL_THRESHOLD_DB,
) -> float:
    """Calcula a largura de banda efetiva de absorção (RAB, em GHz) para RL <= limiar.

    Usa interpolação linear exata nos cruzamentos do limiar ``rl_threshold_db``
    sobre a grade espectral ordenada.
    """
    if len(samples) < 2:
        return 0.0

    total_hz = 0.0
    for left, right in zip(samples, samples[1:], strict=False):
        df = right.frequency_hz - left.frequency_hz
        if df <= 0.0:
            continue
        left_ok = left.return_loss_db <= rl_threshold_db
        right_ok = right.return_loss_db <= rl_threshold_db
        if left_ok and right_ok:
            total_hz += df
        elif left_ok != right_ok:
            denom = right.return_loss_db - left.return_loss_db
            if denom == 0.0:
                continue
            frac = (rl_threshold_db - left.return_loss_db) / denom
            frac = max(0.0, min(1.0, frac))
            total_hz += df * (frac if left_ok else (1.0 - frac))

    return total_hz * 1e-9


def check_rozanov_limit(
    samples: Sequence[SParameterSample],
    spec: MultiscaleEmwSpec,
) -> RozanovCheckResult:
    """Verifica o limite físico de Rozanov para absorvedores planares causais e passivos.

    Para um absorvedor planar com terminação PEC de espessura ``d`` e permeabilidade
    estática ``mu_s``:

    .. math::
        \\int_{\\lambda_{\\min}}^{\\lambda_{\\max}} (-\\ln |S_{11}(\\lambda)|)\\, d\\lambda
        \\le 2 \\pi^2 \\mu_s d
    """
    bound_m = 2.0 * (math.pi**2) * spec.static_permeability * spec.thickness_m

    if len(samples) < 2:
        return RozanovCheckResult(
            integral_m=0.0,
            bound_m=bound_m,
            min_thickness_mm=0.0,
            utilization_ratio=0.0,
            compliant=True,
            pec_backed=spec.pec_backed,
        )

    # Ordena por comprimento de onda lambda = c / f crescente (frequência decrescente)
    wavelength_points = sorted(
        (
            SPEED_OF_LIGHT_M_S / sample.frequency_hz,
            -math.log(max(min(sample.s11_mag, 1.0), MIN_REFLECTION_FLOOR)),
        )
        for sample in samples
    )

    integral_m = 0.0
    for (lam_a, val_a), (lam_b, val_b) in zip(
        wavelength_points, wavelength_points[1:], strict=False
    ):
        d_lam = lam_b - lam_a
        if d_lam > 0.0:
            integral_m += 0.5 * (val_a + val_b) * d_lam

    min_thickness_mm = (integral_m / (2.0 * (math.pi**2) * spec.static_permeability)) * 1e3
    utilization_ratio = integral_m / bound_m
    compliant = integral_m <= bound_m * (1.0 + spec.rozanov_tolerance)

    return RozanovCheckResult(
        integral_m=integral_m,
        bound_m=bound_m,
        min_thickness_mm=min_thickness_mm,
        utilization_ratio=utilization_ratio,
        compliant=compliant,
        pec_backed=spec.pec_backed,
    )


def _coerce_origin(origin: DataOrigin | str) -> DataOrigin:
    if isinstance(origin, DataOrigin):
        return origin
    if isinstance(origin, str):
        normalized = origin.strip().lower()
        try:
            return DataOrigin(normalized)
        except ValueError as exc:
            raise EpistemicLaunderingError(f"Origem de dados desconhecida: {origin!r}.") from exc
    raise EpistemicLaunderingError(f"Tipo inválido para origem de dados: {type(origin).__name__}.")


# ---------------------------------------------------------------------------
# Auditor Multiescala EMW + Emissão de Envelope RealityIR.Physical
# ---------------------------------------------------------------------------


class EmwMultiscaleAuditor:
    """Auditor multiescala EMW integrado ao núcleo canônico ``RealityIR.Physical``.

    Garante:
    - Verificação fail-closed de passividade ($|S_{11}|^2 + |S_{21}|^2 \\le 1 + \\varepsilon$);
    - Cálculo de $A(\\omega) \\in [0, 1]$, RL (dB), RAB (GHz) e checagem do limite de Rozanov;
    - Separação epistêmica estrita: exportações CST/FEM (e `.s2p` simulados) são sempre marcadas
      como ``DataOrigin.SIMULATION``, ``is_synthetic=True`` e ``EpistemicCategory.MODEL``;
      medições empíricas de VNA (`.s2p`) são ingeridas via ``ObservationGateway`` como
      ``EpistemicCategory.OBSERVATION`` com digest SHA-256 imutável.
    """

    def __init__(
        self,
        *,
        gateway: ObservationGateway | None = None,
        epistemic_parser: EpistemicParser | None = None,
        ontology_registry: OntologyRegistry | None = None,
    ) -> None:
        self._gateway = gateway or ObservationGateway()
        self._epistemic_parser = epistemic_parser or EpistemicParser()
        self._ontology_registry = ontology_registry or OntologyRegistry(load_defaults=True)
        self._shacl_validator = ShaclShapeValidator(self._ontology_registry)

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
    ) -> TouchstoneAuditResult:
        """Audita um payload Touchstone `.s2p` (VNA empírico ou simulador) e emite ``RealityIR.Physical``."""
        raw_rows, parser_meta = parse_touchstone_s2p(content)
        if origin is None:
            resolved_origin = (
                DataOrigin.SIMULATION
                if parser_meta.get("simulation_hint_in_comments")
                else DataOrigin.EXPERIMENT
            )
        else:
            resolved_origin = _coerce_origin(origin)

        return self._evaluate_and_emit(
            raw_rows=raw_rows,
            spec=spec,
            source_format=EmwSourceFormat.TOUCHSTONE_S2P,
            source_id=source_id,
            origin=resolved_origin,
            parser_metadata=parser_meta,
            observed_at_utc=observed_at_utc,
            fail_closed=fail_closed,
            enforce_rozanov_fail_closed=enforce_rozanov_fail_closed,
        )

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
    ) -> TouchstoneAuditResult:
        """Lê e audita um arquivo Touchstone `.s2p` do disco."""
        path = Path(file_path)
        try:
            content = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise TouchstoneParseError(f"Falha ao ler arquivo Touchstone {path}: {exc}") from exc
        return self.audit_touchstone_s2p(
            content,
            spec,
            source_id=source_id or f"vna:{path.name}",
            origin=origin,
            observed_at_utc=observed_at_utc,
            fail_closed=fail_closed,
            enforce_rozanov_fail_closed=enforce_rozanov_fail_closed,
        )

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
    ) -> TouchstoneAuditResult:
        """Audita uma tabela CSV exportada de CST/FEM exigindo marcação explícita de origem simulada."""
        resolved_origin = _coerce_origin(origin)
        if resolved_origin not in SYNTHETIC_ORIGINS:
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: tabela CSV CST/FEM não pode ser rotulada com "
                f"origem empírica ({resolved_origin.value!r}); use DataOrigin.SIMULATION."
            )

        raw_rows, parser_meta = parse_cst_fem_csv(content, pec_backed=spec.pec_backed)
        return self._evaluate_and_emit(
            raw_rows=raw_rows,
            spec=spec,
            source_format=EmwSourceFormat.CST_FEM_CSV,
            source_id=source_id,
            origin=resolved_origin,
            parser_metadata=parser_meta,
            observed_at_utc=observed_at_utc,
            fail_closed=fail_closed,
            enforce_rozanov_fail_closed=enforce_rozanov_fail_closed,
        )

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
    ) -> TouchstoneAuditResult:
        """Lê e audita um arquivo CSV exportado de CST/FEM do disco."""
        path = Path(file_path)
        try:
            content = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise TouchstoneParseError(f"Falha ao ler arquivo CSV CST/FEM {path}: {exc}") from exc
        return self.audit_cst_fem_csv(
            content,
            spec,
            source_id=source_id or f"cst-fem:{path.name}",
            origin=origin,
            observed_at_utc=observed_at_utc,
            fail_closed=fail_closed,
            enforce_rozanov_fail_closed=enforce_rozanov_fail_closed,
        )

    def _evaluate_and_emit(
        self,
        *,
        raw_rows: tuple[tuple[float, float, float, float, float], ...],
        spec: MultiscaleEmwSpec,
        source_format: EmwSourceFormat,
        source_id: str,
        origin: DataOrigin,
        parser_metadata: dict[str, Any],
        observed_at_utc: str | None,
        fail_closed: bool,
        enforce_rozanov_fail_closed: bool,
    ) -> TouchstoneAuditResult:
        if not isinstance(source_id, str) or not source_id.strip():
            raise EmwAuditError("source_id não pode ser vazio.")

        is_synthetic = origin in SYNTHETIC_ORIGINS

        # Trava fail-closed EMW-I05 (sem assert): impede promoção de compósito disperso em
        # parafina de bancada (paraffin_lab_composite) ou simulação a qualificação operacional
        # (qualificação industrial H05/HW-I01..I20 remetida à fronteira MT50apLf6HA).
        if (
            spec.specimen_matrix is SpecimenMatrix.PARAFFIN_LAB_COMPOSITE
            and spec.operational_qualification_claimed
        ):
            raise EpistemicLaunderingError(
                "Bloqueio fail-closed EMW-I05: medição VNA em compósito disperso em parafina "
                "de bancada (specimen_matrix='paraffin_lab_composite') não pode ser promovida "
                "a revestimento ou componente estrutural qualificado em ambiente operacional; "
                "qualificação industrial H05/HW-I01..I20 remetida à fronteira MT50apLf6HA."
            )
        if is_synthetic and spec.operational_qualification_claimed:
            raise EpistemicLaunderingError(
                f"Bloqueio fail-closed EMW-I05: evidência sintética/simulada "
                f"(origin={origin.value!r}) não pode reivindicar qualificação operacional; "
                "qualificação industrial H05/HW-I01..I20 remetida à fronteira MT50apLf6HA."
            )

        samples: list[SParameterSample] = []
        violations: list[str] = []
        max_passivity_sum = 0.0

        for freq_hz, s11_mag, s21_mag, s12_mag, s22_mag in raw_rows:
            port1_sum = s11_mag**2 + s21_mag**2
            port2_sum = s12_mag**2 + s22_mag**2
            passivity_sum = max(port1_sum, port2_sum)
            if passivity_sum > max_passivity_sum:
                max_passivity_sum = passivity_sum

            if port1_sum > 1.0 + spec.passivity_tolerance:
                msg = (
                    f"Violação de passividade (porta 1) em {freq_hz * 1e-9:.6f} GHz: "
                    f"|S11|^2 + |S21|^2 = {port1_sum:.8f} > 1 + {spec.passivity_tolerance:g}."
                )
                if fail_closed:
                    raise PassivityViolationError(msg)
                violations.append(msg)

            if port2_sum > 1.0 + spec.passivity_tolerance:
                msg = (
                    f"Violação de passividade (porta 2) em {freq_hz * 1e-9:.6f} GHz: "
                    f"|S12|^2 + |S22|^2 = {port2_sum:.8f} > 1 + {spec.passivity_tolerance:g}."
                )
                if fail_closed:
                    raise PassivityViolationError(msg)
                violations.append(msg)

            raw_absorption = 1.0 - port1_sum
            if port1_sum <= 1.0 + spec.passivity_tolerance:
                absorption = max(0.0, min(1.0, raw_absorption))
            else:
                absorption = raw_absorption

            rl_db = compute_return_loss_db(s11_mag)
            samples.append(
                SParameterSample(
                    frequency_hz=freq_hz,
                    s11_mag=s11_mag,
                    s21_mag=s21_mag,
                    s12_mag=s12_mag,
                    s22_mag=s22_mag,
                    absorption=absorption,
                    return_loss_db=rl_db,
                    passivity_sum=passivity_sum,
                )
            )

        sample_tuple = tuple(samples)
        passive = max_passivity_sum <= 1.0 + spec.passivity_tolerance
        min_absorption = min(s.absorption for s in sample_tuple)
        max_absorption = max(s.absorption for s in sample_tuple)
        min_return_loss_db = min(s.return_loss_db for s in sample_tuple)
        rab_ghz = compute_rab_ghz(sample_tuple, rl_threshold_db=spec.rl_threshold_db)
        rozanov = check_rozanov_limit(sample_tuple, spec)

        if spec.pec_backed and not rozanov.compliant:
            rozanov_msg = (
                f"Violação do limite de Rozanov para '{spec.design_id}': "
                f"integral={rozanov.integral_m:.6e} m > bound={rozanov.bound_m:.6e} m "
                f"(espessura mínima teórica {rozanov.min_thickness_mm:.3f} mm > "
                f"declarada {spec.thickness_mm:.3f} mm)."
            )
            if enforce_rozanov_fail_closed:
                raise RozanovViolationError(rozanov_msg)
            violations.append(rozanov_msg)

        paraffin_hint = bool(parser_metadata.get("paraffin_bench_hint_in_comments"))
        emw_i05_violations: list[str] = []

        # EMW-I05: VNA em parafina de bancada != revestimento estrutural qualificado em ambiente operacional
        if spec.claim_operational_qualification:
            if is_synthetic:
                emw_i05_violations.append(
                    "EMW-I05 (OPERATIONAL_QUALIFICATION_BLOCKED): origem sintética/simulação "
                    f"({origin.value!r}) não pode ser promovida a qualificação operacional."
                )
            if not spec.is_structurally_qualified_matrix:
                emw_i05_violations.append(
                    "EMW-I05 (OPERATIONAL_QUALIFICATION_BLOCKED): matriz de ensaio "
                    f"{spec.test_matrix_type.value!r} (amostra de bancada/parafina ou simulação) "
                    "bloqueia promoção a revestimento estrutural qualificado."
                )
            if paraffin_hint:
                emw_i05_violations.append(
                    "EMW-I05 (OPERATIONAL_QUALIFICATION_BLOCKED): metadados/comentários do "
                    "arquivo indicam amostra de bancada em parafina (ex.: FCN@CAs), bloqueando "
                    "promoção a qualificação operacional."
                )
            if not spec.environmental_qualification.is_fully_qualified:
                missing_env = ", ".join(spec.environmental_qualification.missing_qualifications)
                emw_i05_violations.append(
                    "EMW-I05 (OPERATIONAL_QUALIFICATION_BLOCKED): qualificação ambiental/"
                    f"industrial incompleta; requisitos ausentes: {missing_env}."
                )
            if not passive or (spec.pec_backed and not rozanov.compliant):
                emw_i05_violations.append(
                    "EMW-I05 (OPERATIONAL_QUALIFICATION_BLOCKED): qualificação operacional "
                    "bloqueada por violação física de passividade ou limite de Rozanov."
                )

            if emw_i05_violations:
                if fail_closed:
                    raise OperationalQualificationError(" ".join(emw_i05_violations))
                violations.extend(emw_i05_violations)

        authorized_by_test_matrix = bool(
            spec.claim_operational_qualification
            and not emw_i05_violations
            and not is_synthetic
            and passive
            and (not spec.pec_backed or rozanov.compliant)
            and spec.is_structurally_qualified_matrix
            and spec.environmental_qualification.is_fully_qualified
            and not paraffin_hint
        )
        authorized_by_specimen_matrix = bool(
            spec.operational_qualification_claimed
            and not is_synthetic
            and spec.specimen_matrix is not SpecimenMatrix.PARAFFIN_LAB_COMPOSITE
            and passive
            and rozanov.compliant
        )

        epistemic_category = (
            EpistemicCategory.MODEL if is_synthetic else EpistemicCategory.OBSERVATION
        )
        epistemic_maturity = (
            EpistemicMaturity.VERIFIED_IN_SCOPE
            if (passive and rozanov.compliant and not emw_i05_violations)
            else EpistemicMaturity.FALSIFIED
        )
        if spec.claim_operational_qualification and spec.operational_qualification_claimed:
            operational_qualification_authorized = (
                authorized_by_test_matrix and authorized_by_specimen_matrix
            )
        elif spec.claim_operational_qualification:
            operational_qualification_authorized = authorized_by_test_matrix
        elif spec.operational_qualification_claimed:
            operational_qualification_authorized = authorized_by_specimen_matrix
        else:
            operational_qualification_authorized = False

        timestamp_utc = observed_at_utc or datetime.now(UTC).isoformat().replace("+00:00", "Z")
        envelope_payload: dict[str, Any] = {
            "envelope_type": "EMWMultiscaleAbsorptionAudit",
            "design_id": spec.design_id,
            "source_format": source_format.value,
            "origin": origin.value,
            "is_synthetic": is_synthetic,
            "epistemic_governance": {
                "invariant_id": "EMW-I05",
                "specimen_matrix": spec.specimen_matrix.value,
                "operational_qualification_claimed": spec.operational_qualification_claimed,
                "test_matrix_type": spec.test_matrix_type.value,
                "claim_operational_qualification": spec.claim_operational_qualification,
                "operational_qualification_authorized": operational_qualification_authorized,
                "industrial_qualification_boundary": "MT50apLf6HA",
                "environmental_qualification": {
                    "thermal_cycling_qualified": (
                        spec.environmental_qualification.thermal_cycling_qualified
                    ),
                    "humidity_qualified": spec.environmental_qualification.humidity_qualified,
                    "oxidation_resistance_qualified": (
                        spec.environmental_qualification.oxidation_resistance_qualified
                    ),
                    "industrial_tolerance_qualified": (
                        spec.environmental_qualification.industrial_tolerance_qualified
                    ),
                },
            },
            "multiscale_layers": {
                "atomic_electronic_model": spec.atomic_electronic_model,
                "microstructure_model": spec.microstructure_model,
                "macroscopic": {
                    "thickness_mm": spec.thickness_mm,
                    "static_permeability": spec.static_permeability,
                    "pec_backed": spec.pec_backed,
                    "specimen_matrix": spec.specimen_matrix.value,
                },
            },
            "uncertainty_propagation": {
                "atomic": spec.uncertainty_atomic,
                "microstructural": spec.uncertainty_microstructural,
                "macroscopic": spec.uncertainty_macroscopic,
                "combined_quadrature": spec.combined_uncertainty,
            },
            "metrics": {
                "sample_count": len(sample_tuple),
                "freq_min_ghz": sample_tuple[0].frequency_ghz,
                "freq_max_ghz": sample_tuple[-1].frequency_ghz,
                "passive": passive,
                "max_passivity_sum": max_passivity_sum,
                "min_absorption": min_absorption,
                "max_absorption": max_absorption,
                "min_return_loss_db": min_return_loss_db,
                "rl_threshold_db": spec.rl_threshold_db,
                "rab_ghz": rab_ghz,
            },
            "rozanov_check": {
                "integral_m": rozanov.integral_m,
                "bound_m": rozanov.bound_m,
                "min_thickness_mm": rozanov.min_thickness_mm,
                "utilization_ratio": rozanov.utilization_ratio,
                "compliant": rozanov.compliant,
                "pec_backed": rozanov.pec_backed,
            },
            "violations": list(violations),
        }

        node_metadata: dict[str, Any] = {
            "source_format": source_format.value,
            "parser_metadata": parser_metadata,
            "emw_invariant": "EMW-I05",
            "specimen_matrix": spec.specimen_matrix.value,
            "test_matrix_type": spec.test_matrix_type.value,
            "operational_qualification_claimed": spec.operational_qualification_claimed,
            "claim_operational_qualification": spec.claim_operational_qualification,
            "operational_qualification_authorized": operational_qualification_authorized,
            "industrial_qualification_boundary": "MT50apLf6HA",
        }

        raw_obs_record = None
        if not is_synthetic:
            raw_obs_record = self._gateway.ingest(
                source_id=source_id.strip(),
                payload=envelope_payload,
                observed_at_utc=timestamp_utc,
                metadata=node_metadata,
            )

        node = self._epistemic_parser.parse_node(
            node_id=f"emw:{spec.design_id}:{source_format.value}",
            category=epistemic_category,
            maturity=epistemic_maturity,
            extension=RealityExtension.PHYSICAL,
            symbol_type="PhysicalSystem",
            payload=envelope_payload,
            origin=origin,
            is_synthetic=is_synthetic,
            source_id=source_id.strip(),
            observation_record=raw_obs_record,
            metadata=node_metadata,
        )

        active_extensions = frozenset({RealityExtension.PHYSICAL})
        self._shacl_validator.validate_node(node, active_extensions, fail_closed=True)

        graph = RealityIRGraph(
            graph_id=f"emw-audit-{spec.design_id}",
            active_extensions=active_extensions,
            nodes=(node,),
            agents=(
                ProvenanceAgent(
                    agent_id="emw-multiscale-auditor",
                    name="EMW Multiscale Auditor (RealityIR.Physical)",
                ),
            ),
            activities=(
                ProvenanceActivity(
                    activity_id=f"audit-{spec.design_id}",
                    label=f"EMW Multiscale Audit ({source_format.value})",
                    started_at_utc=timestamp_utc,
                    ended_at_utc=timestamp_utc,
                    agent_id="emw-multiscale-auditor",
                ),
            ),
            created_at_utc=timestamp_utc,
            title=f"RealityIR.Physical EMW Multiscale Audit: {spec.design_id}",
        )

        return TouchstoneAuditResult(
            spec=spec,
            source_format=source_format,
            origin=origin,
            is_synthetic=is_synthetic,
            epistemic_category=epistemic_category,
            samples=sample_tuple,
            passive=passive,
            max_passivity_sum=max_passivity_sum,
            min_absorption=min_absorption,
            max_absorption=max_absorption,
            min_return_loss_db=min_return_loss_db,
            rab_ghz=rab_ghz,
            rozanov=rozanov,
            combined_uncertainty=spec.combined_uncertainty,
            violations=tuple(violations),
            reality_ir_node=node,
            reality_ir_graph=graph,
            envelope_digest_sha256=graph.canonical_digest_sha256,
            test_matrix_type=spec.test_matrix_type,
            operational_qualification_authorized=operational_qualification_authorized,
        )


__all__ = [
    "DEFAULT_PASSIVITY_TOLERANCE",
    "DEFAULT_RL_THRESHOLD_DB",
    "DEFAULT_ROZANOV_TOLERANCE",
    "MIN_REFLECTION_FLOOR",
    "SPEED_OF_LIGHT_M_S",
    "EmwAuditError",
    "EmwMultiscaleAuditor",
    "EmwMultiscaleAuditorProtocol",
    "EmwSourceFormat",
    "EnvironmentalQualificationStatus",
    "MultiscaleEmwSpec",
    "OperationalQualificationError",
    "PassivityViolationError",
    "RozanovCheckResult",
    "RozanovViolationError",
    "SParameterSample",
    "SpecimenMatrix",
    "TestMatrixType",
    "TouchstoneAuditResult",
    "TouchstoneParseError",
    "check_rozanov_limit",
    "compute_rab_ghz",
    "compute_return_loss_db",
    "parse_cst_fem_csv",
    "parse_touchstone_s2p",
]
