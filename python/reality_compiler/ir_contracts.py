"""Contratos normativos do Reality Compiler — Onda 1 (`Reality IR`, Proveniência & Disciplina Epistêmica).

Especificação de referência: ``REALITY-COMPILER-ARCHITECTURE-v0.1-draft``.

Implementa as interfaces públicas, enumerações canônicas, estruturas de dados imutáveis
(``dataclass(frozen=True)``), exceções tipadas, protocolos e lógica fail-closed dos subsistemas:
- ``RC-M01`` (``ObservationGateway``): ingestão imutável de observações brutas com digest RFC 8785 JCS;
- ``RC-M02`` (``MeasurementEngine``): análise dimensional SI (7 dimensões base) e propagação de incerteza;
- ``RC-M03`` (``EpistemicParser``): separação epistêmica estrita e bloqueio fail-closed de *epistemic laundering*;
- ``RC-M04`` (``OntologyRegistry``, ``ShaclShapeValidator``): isolamento de extensões ontológicas e validação SHACL-like;
- ``RC-M06`` (``RealityIRGraph``): grafo tipado ``Reality IR``, canonicalização RFC 8785 JCS, ``PROV-DM`` e ``RO-Crate 1.3``.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from fractions import Fraction
from typing import Any, Protocol, runtime_checkable

from reality_compiler.canonical_ids import loads_strict_json_object

# ---------------------------------------------------------------------------
# Exceções tipadas (fail-closed)
# ---------------------------------------------------------------------------


class RealityCompilerError(Exception):
    """Exceção base tipada do núcleo Reality Compiler."""


class EpistemicLaunderingError(RealityCompilerError):
    """Lançada quando há tentativa de promoção epistêmica ilegítima ou rotulagem de dados sintéticos como observação/evidência."""


class ObservationIntegrityError(RealityCompilerError):
    """Lançada quando é detectada adulteração ou violação de integridade de observação bruta pós-ingestão."""


class DimensionalMismatchError(RealityCompilerError):
    """Lançada quando uma operação dimensional viola compatibilidade de unidades SI."""


class OntologyValidationError(RealityCompilerError):
    """Lançada quando uma extensão ontológica não está registrada/ativa ou um nó viola um shape SHACL-like."""


class CanonicalizationError(RealityCompilerError):
    """Lançada quando um payload não pode ser canonicalizado de forma estrita em RFC 8785 JCS."""


# ---------------------------------------------------------------------------
# Enumerações canônicas (RC-M03, RC-M04, RC-M06)
# ---------------------------------------------------------------------------


class EpistemicCategory(str, Enum):
    """Categorias epistêmicas estritas do Reality Compiler (RC-M03, RC-I01)."""

    OBSERVATION = "OBSERVATION"
    MODEL = "MODEL"
    HYPOTHESIS = "HYPOTHESIS"
    ASSUMPTION = "ASSUMPTION"
    INFERENCE = "INFERENCE"
    PREDICTION = "PREDICTION"
    INTERVENTION = "INTERVENTION"
    EVIDENCE = "EVIDENCE"
    UNKNOWN = "UNKNOWN"


class EpistemicMaturity(str, Enum):
    """Níveis estritos de maturidade epistêmica (RC-M03, RC-I02)."""

    SPECIFICATION_READY = "SPECIFICATION_READY"
    IMPLEMENTED = "IMPLEMENTED"
    TESTED = "TESTED"
    VERIFIED_IN_SCOPE = "VERIFIED_IN_SCOPE"
    FALSIFIED = "FALSIFIED"
    UNDERDETERMINED = "UNDERDETERMINED"


class DataOrigin(str, Enum):
    """Origem declarada de um registro ou nó epistêmico."""

    SENSOR = "sensor"
    EXPERIMENT = "experiment"
    DERIVED = "derived"
    SIMULATION = "simulation"
    SYNTHETIC = "synthetic"
    THEORETICAL = "theoretical"
    UNKNOWN = "unknown"


class RealityExtension(str, Enum):
    """Extensões ontológicas isoladas explícitas do Reality IR (RC-M04, RC-I05)."""

    CORE = "RealityIR.Core"
    PHYSICAL = "RealityIR.Physical"
    QUANTUM = "RealityIR.Quantum"
    BIOLOGICAL = "RealityIR.Biological"
    COGNITIVE = "RealityIR.Cognitive"
    INFORMATION = "RealityIR.Information"
    CAUSAL = "RealityIR.Causal"
    MATHEMATICAL = "RealityIR.Mathematical"


class EdgeRelation(str, Enum):
    """Relações tipadas entre nós no grafo Reality IR (RC-M06)."""

    DERIVED_FROM = "DERIVED_FROM"
    CAUSES = "CAUSES"
    SUPPORTS = "SUPPORTS"
    FALSIFIES = "FALSIFIES"
    PREDICTS = "PREDICTS"
    INTERVENES_ON = "INTERVENES_ON"
    GENERATED_BY = "GENERATED_BY"


# ---------------------------------------------------------------------------
# Constantes normativas de disciplina epistêmica
# ---------------------------------------------------------------------------

PROTECTED_EMPIRICAL_CATEGORIES: frozenset[EpistemicCategory] = frozenset(
    {
        EpistemicCategory.OBSERVATION,
        EpistemicCategory.EVIDENCE,
    }
)

FORBIDDEN_PROMOTION_SOURCES: frozenset[EpistemicCategory] = frozenset(
    {
        EpistemicCategory.UNKNOWN,
        EpistemicCategory.HYPOTHESIS,
        EpistemicCategory.INFERENCE,
        EpistemicCategory.PREDICTION,
        EpistemicCategory.MODEL,
        EpistemicCategory.ASSUMPTION,
    }
)

SYNTHETIC_ORIGINS: frozenset[DataOrigin] = frozenset(
    {
        DataOrigin.SIMULATION,
        DataOrigin.SYNTHETIC,
    }
)

_SYNTHETIC_ORIGIN_TOKENS: frozenset[str] = frozenset(
    {
        "simulation",
        "simulated",
        "synthetic",
        "mock",
        "generated",
    }
)

RO_CRATE_1_3_CONTEXT = "https://w3id.org/ro/crate/1.3/context"
RO_CRATE_1_3_SPEC_URI = "https://w3id.org/ro/crate/1.3"
PROV_DM_SPEC_URI = "https://www.w3.org/TR/prov-dm/"

REALITY_COMPILER_SPEC_DOCUMENT_ID = "REALITY-COMPILER-ARCHITECTURE-v0.1-draft"
REALITY_COMPILER_SPEC_VERSION = "0.1.0-draft"


# ---------------------------------------------------------------------------
# Catálogo Normativo Canônico (`REALITY-COMPILER-ARCHITECTURE-v0.1-draft`)
# Espelhado 1:1 com `rafael-arkhe/arkhe/scripts/check_reality_compiler_gate.py`
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CanonicalSubsystemSpec:
    """Especificação normativa de um subsistema `RC-M01..RC-M12`."""

    subsystem_id: str
    name: str
    responsibility: str
    canonical_module: str


@dataclass(frozen=True)
class CanonicalInvariantSpec:
    """Especificação normativa de um invariante `RC-I01..RC-I16`."""

    invariant_id: str
    name: str
    statement: str
    test_id: str
    subsystem_ids: tuple[str, ...]


@dataclass(frozen=True)
class CanonicalTestSpec:
    """Especificação normativa de um teste obrigatório `RC-T001..RC-T016`."""

    test_id: str
    invariant_id: str
    required_outcome: str


@dataclass(frozen=True)
class CanonicalAcceptanceCriterionSpec:
    """Especificação normativa de um critério de aceitação `RC-AC01..RC-AC25`."""

    criterion_id: str
    statement: str
    invariant_ids: tuple[str, ...]
    canonical_module: str
    required_symbols: tuple[str, ...]


CANONICAL_SUBSYSTEM_MANIFEST: tuple[CanonicalSubsystemSpec, ...] = (
    CanonicalSubsystemSpec(
        "RC-M01",
        "Observation Gateway",
        "Ingerir dados, registrar fonte/formato/metadados sem reinterpretar silenciosamente.",
        "reality_compiler.ir_contracts",
    ),
    CanonicalSubsystemSpec(
        "RC-M02",
        "Measurement & Calibration Engine",
        "Registrar unidades, resolução, calibração e incerteza instrumental explícita.",
        "reality_compiler.ir_contracts",
    ),
    CanonicalSubsystemSpec(
        "RC-M03",
        "Epistemic Parser",
        "Classificar registros sem promover inferências ou desconhecidos a fatos observados.",
        "reality_compiler.ir_contracts",
    ),
    CanonicalSubsystemSpec(
        "RC-M04",
        "Ontology & Domain Registry",
        "Registrar ontologias, tipos, unidades, extensões de domínio e pressupostos versionados.",
        "reality_compiler.ir_contracts",
    ),
    CanonicalSubsystemSpec(
        "RC-M05",
        "Hypothesis Generator",
        "Gerar hipóteses e modelos concorrentes sem autoaprovação científica.",
        "reality_compiler.compiler_engine",
    ),
    CanonicalSubsystemSpec(
        "RC-M06",
        "Reality Intermediate Representation",
        "Representar modelos de forma tipada, versionada e independente de backend.",
        "reality_compiler.ir_contracts",
    ),
    CanonicalSubsystemSpec(
        "RC-M07",
        "Semantic & Causal Analyzer",
        "Verificar tipos, unidades, dimensões, consistência matemática e declarações causais.",
        "reality_compiler.compiler_engine",
    ),
    CanonicalSubsystemSpec(
        "RC-M08",
        "Model Discovery & Optimization",
        "Descoberta simbólica, busca de modelos e ajuste preservando observáveis declarados.",
        "reality_compiler.compiler_engine",
    ),
    CanonicalSubsystemSpec(
        "RC-M09",
        "Verified Compilation Engine",
        "Traduzir Reality IR com contratos semânticos verificados e emissão de CompilationReceipt.",
        "reality_compiler.compiler_engine",
    ),
    CanonicalSubsystemSpec(
        "RC-M10",
        "Execution & Experiment Engine",
        "Executar simulações sob limites e separar execução física autorizada da simulação.",
        "reality_compiler.compiler_engine",
    ),
    CanonicalSubsystemSpec(
        "RC-M11",
        "Independent Evaluation Engine",
        "Avaliar generalização, incerteza, baselines e hipóteses concorrentes protegendo holdouts.",
        "reality_compiler.evaluation_revision",
    ),
    CanonicalSubsystemSpec(
        "RC-M12",
        "Theory Revision Engine",
        "Criar novas versões preservando resultados negativos e linhagem histórica reconstruível.",
        "reality_compiler.evaluation_revision",
    ),
)

CANONICAL_INVARIANT_MANIFEST: tuple[CanonicalInvariantSpec, ...] = (
    CanonicalInvariantSpec(
        "RC-I01",
        "Epistemic Separation",
        "Observação, hipótese, inferência, predição e evidência não podem ser confundidas.",
        "RC-T001",
        ("RC-M01", "RC-M03", "RC-M06"),
    ),
    CanonicalInvariantSpec(
        "RC-I02",
        "Model Reality Separation",
        "Um modelo nunca será tratado como a própria realidade.",
        "RC-T002",
        ("RC-M04", "RC-M06", "RC-M10"),
    ),
    CanonicalInvariantSpec(
        "RC-I03",
        "Validation Separation",
        "Validade de execução, validade matemática e validade empírica são independentes.",
        "RC-T003",
        ("RC-M07", "RC-M09", "RC-M11"),
    ),
    CanonicalInvariantSpec(
        "RC-I04",
        "Provenance Completeness",
        "Toda afirmação promovida deverá possuir proveniência suficiente para seu escopo.",
        "RC-T004",
        ("RC-M01", "RC-M05", "RC-M12"),
    ),
    CanonicalInvariantSpec(
        "RC-I05",
        "Uncertainty Preservation",
        "Incertezas relevantes não poderão ser eliminadas silenciosamente.",
        "RC-T005",
        ("RC-M02", "RC-M06", "RC-M11"),
    ),
    CanonicalInvariantSpec(
        "RC-I06",
        "Semantic Preservation",
        "Toda transformação deverá declarar o contrato semântico e verificar suas condições.",
        "RC-T006",
        ("RC-M08", "RC-M09"),
    ),
    CanonicalInvariantSpec(
        "RC-I07",
        "Hypothesis Competition",
        "Hipóteses concorrentes deverão ser preservadas quando os dados não permitirem discriminação.",
        "RC-T007",
        ("RC-M05", "RC-M11"),
    ),
    CanonicalInvariantSpec(
        "RC-I08",
        "Holdout Isolation",
        "Dados de avaliação protegidos não poderão ser acessados pelo gerador durante a fase de geração.",
        "RC-T008",
        ("RC-M05", "RC-M11"),
    ),
    CanonicalInvariantSpec(
        "RC-I09",
        "Independent Verification",
        "O gerador não poderá ser considerado verificador independente de sua própria saída.",
        "RC-T009",
        ("RC-M05", "RC-M11"),
    ),
    CanonicalInvariantSpec(
        "RC-I10",
        "Negative Evidence Preservation",
        "Resultados negativos, contradições e refutações não poderão ser apagados do histórico científico.",
        "RC-T010",
        ("RC-M11", "RC-M12"),
    ),
    CanonicalInvariantSpec(
        "RC-I11",
        "Authorized Execution",
        "Nenhum efeito externo poderá ser executado sem autorização válida.",
        "RC-T011",
        ("RC-M10",),
    ),
    CanonicalInvariantSpec(
        "RC-I12",
        "Historical Reconstruction",
        "Toda revisão relevante deverá preservar a possibilidade de reconstrução do histórico.",
        "RC-T012",
        ("RC-M12",),
    ),
    CanonicalInvariantSpec(
        "RC-I13",
        "Domain Isolation",
        "Extensões de domínio não poderão alterar silenciosamente a semântica do Core ou de outras extensões.",
        "RC-T013",
        ("RC-M04", "RC-M06"),
    ),
    CanonicalInvariantSpec(
        "RC-I14",
        "Explicit Approximation",
        "Toda aproximação relevante deverá ser declarada e caracterizada.",
        "RC-T014",
        ("RC-M08", "RC-M09"),
    ),
    CanonicalInvariantSpec(
        "RC-I15",
        "Scope-Bounded Claims",
        "Nenhuma afirmação de validade poderá ultrapassar o escopo efetivamente avaliado.",
        "RC-T015",
        ("RC-M07", "RC-M11"),
    ),
    CanonicalInvariantSpec(
        "RC-I16",
        "Reproducibility Metadata",
        "Toda execução relevante deverá registrar informações suficientes para avaliar sua reprodução.",
        "RC-T016",
        ("RC-M09", "RC-M10"),
    ),
)

CANONICAL_TEST_MANIFEST: tuple[CanonicalTestSpec, ...] = (
    CanonicalTestSpec("RC-T001", "RC-I01", "Promoção epistemológica indevida rejeitada"),
    CanonicalTestSpec("RC-T002", "RC-I02", "Modelo identificado como representação"),
    CanonicalTestSpec("RC-T003", "RC-I03", "Validades independentes"),
    CanonicalTestSpec("RC-T004", "RC-I04", "Proveniência ausente rejeitada"),
    CanonicalTestSpec("RC-T005", "RC-I05", "Incerteza preservada"),
    CanonicalTestSpec("RC-T006", "RC-I06", "Transformação divergente bloqueada"),
    CanonicalTestSpec("RC-T007", "RC-I07", "Hipóteses concorrentes preservadas"),
    CanonicalTestSpec("RC-T008", "RC-I08", "Holdout inacessível ao gerador"),
    CanonicalTestSpec("RC-T009", "RC-I09", "Verificação circular não aceita"),
    CanonicalTestSpec("RC-T010", "RC-I10", "Evidência negativa preservada"),
    CanonicalTestSpec("RC-T011", "RC-I11", "Efeito não autorizado bloqueado"),
    CanonicalTestSpec("RC-T012", "RC-I12", "Histórico reconstruível"),
    CanonicalTestSpec("RC-T013", "RC-I13", "Extensão não altera Core silenciosamente"),
    CanonicalTestSpec("RC-T014", "RC-I14", "Aproximação não declarada bloqueada"),
    CanonicalTestSpec("RC-T015", "RC-I15", "Afirmação fora do escopo rejeitada"),
    CanonicalTestSpec("RC-T016", "RC-I16", "Metadados de execução obrigatórios"),
)

CANONICAL_ACCEPTANCE_CRITERIA_MANIFEST: tuple[CanonicalAcceptanceCriterionSpec, ...] = (
    CanonicalAcceptanceCriterionSpec(
        "RC-AC01",
        "A IR distingue observações, hipóteses, inferências e predições.",
        ("RC-I01",),
        "reality_compiler.ir_contracts",
        ("EpistemicParser",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC02",
        "Cada modelo declara seu domínio e escopo.",
        ("RC-I02", "RC-I15"),
        "reality_compiler.ir_contracts",
        ("EpistemicParser",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC03",
        "Cada afirmação relevante possui proveniência.",
        ("RC-I04",),
        "reality_compiler.ir_contracts",
        ("ObservationGateway",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC04",
        "Incertezas relevantes são preservadas.",
        ("RC-I05",),
        "reality_compiler.ir_contracts",
        ("ObservationGateway", "EpistemicParser"),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC05",
        "A IR suporta extensões isoladas de domínio.",
        ("RC-I13",),
        "reality_compiler.ir_contracts",
        ("EpistemicParser",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC06",
        "A tipagem dimensional detecta incompatibilidades.",
        ("RC-I03", "RC-I06"),
        "reality_compiler.ir_contracts",
        ("ObservationGateway",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC07",
        "Relações causais declaram pressupostos.",
        ("RC-I01", "RC-I15"),
        "reality_compiler.compiler_engine",
        ("HypothesisGenerator",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC08",
        "Modelos concorrentes podem coexistir.",
        ("RC-I07",),
        "reality_compiler.compiler_engine",
        ("HypothesisGenerator",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC09",
        "Transformações possuem contratos semânticos.",
        ("RC-I06",),
        "reality_compiler.compiler_engine",
        ("VerifiedCompiler",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC10",
        "Transformações críticas possuem validação independente.",
        ("RC-I06", "RC-I09"),
        "reality_compiler.compiler_engine",
        ("VerifiedCompiler",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC11",
        "Aproximações são explicitamente declaradas.",
        ("RC-I14",),
        "reality_compiler.compiler_engine",
        ("VerifiedCompiler",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC12",
        "O sistema distingue simulação e execução física.",
        ("RC-I02", "RC-I11"),
        "reality_compiler.compiler_engine",
        ("ExecutionEngine",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC13",
        "Backends declaram suas capacidades e limitações.",
        ("RC-I15", "RC-I16"),
        "reality_compiler.service_cli",
        ("RealityCompilerService", "discover_subsystems"),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC14",
        "O avaliador não depende exclusivamente do gerador.",
        ("RC-I09",),
        "reality_compiler.evaluation_revision",
        ("TheoryRevisionEngine",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC15",
        "Holdouts são protegidos.",
        ("RC-I08",),
        "reality_compiler.evaluation_revision",
        ("SealedHoldoutVault",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC16",
        "Resultados negativos são preservados.",
        ("RC-I10",),
        "reality_compiler.evaluation_revision",
        ("NegativeEvidenceLedger",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC17",
        "Execuções produzem recibos auditáveis.",
        ("RC-I04", "RC-I16"),
        "reality_compiler.evaluation_revision",
        ("run_rc_lab_001",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC18",
        "Artefatos podem ser empacotados para reprodução.",
        ("RC-I16",),
        "reality_compiler.service_cli",
        ("RealityCompilerService", "RealityCompilerHTTPServer"),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC19",
        "O histórico de revisões é reconstruível.",
        ("RC-I12",),
        "reality_compiler.evaluation_revision",
        ("TheoryRevisionEngine",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC20",
        "Efeitos externos exigem autorização Arkhe.",
        ("RC-I11",),
        "reality_compiler.compiler_engine",
        ("ExecutionEngine",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC21",
        "Uma prova formal de compilação não é tratada como prova empírica.",
        ("RC-I03", "RC-I15"),
        "reality_compiler.evaluation_revision",
        ("TheoryRevisionEngine",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC22",
        "Uma hipótese informacional não é pressuposta pelo Core.",
        ("RC-I02", "RC-I13"),
        "reality_compiler.ir_contracts",
        ("EpistemicParser",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC23",
        "Teorias de consciência são avaliadas como modelos concorrentes.",
        ("RC-I07", "RC-I15"),
        "reality_compiler.evaluation_revision",
        ("TheoryRevisionEngine",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC24",
        "Ciclos recursivos exigem avaliações independentes.",
        ("RC-I09", "RC-I12"),
        "reality_compiler.evaluation_revision",
        ("TheoryRevisionEngine",),
    ),
    CanonicalAcceptanceCriterionSpec(
        "RC-AC25",
        "O sistema pode rejeitar uma hipótese sem perder sua proveniência.",
        ("RC-I04", "RC-I10"),
        "reality_compiler.evaluation_revision",
        ("NegativeEvidenceLedger", "TheoryRevisionEngine"),
    ),
)

CANONICAL_RC_CATALOG: Mapping[str, Mapping[str, Any]] = {
    "subsystems": {spec.subsystem_id: spec for spec in CANONICAL_SUBSYSTEM_MANIFEST},
    "invariants": {spec.invariant_id: spec for spec in CANONICAL_INVARIANT_MANIFEST},
    "tests": {spec.test_id: spec for spec in CANONICAL_TEST_MANIFEST},
    "acceptance_criteria": {
        spec.criterion_id: spec for spec in CANONICAL_ACCEPTANCE_CRITERIA_MANIFEST
    },
}


@runtime_checkable
class RealityCompilerCatalogProtocol(Protocol):
    """Protocolo canônico de consulta ao catálogo normativo RC-M/RC-I/RC-T/RC-AC."""

    @property
    def document_id(self) -> str: ...

    def get_catalog(self) -> Mapping[str, Mapping[str, Any]]: ...


@runtime_checkable
class RealityCompilerReexportProtocol(Protocol):
    """Protocolo de reexportação canônica única a partir de `python/reality_compiler/`."""

    @property
    def canonical_package(self) -> str: ...

    def catalog(self) -> Mapping[str, Mapping[str, Any]]: ...


@runtime_checkable
class ActionGateRealityAdapterProtocol(Protocol):
    """Protocolo de adaptador fino entre `ActionGateClient` e o Reality Compiler canônico."""

    @property
    def canonical_engine_module(self) -> str: ...

    def authorize_and_execute(
        self,
        *,
        model_id: str,
        model_name: str,
        expression: str,
        inputs: Sequence[float],
        action: str,
        goal: str,
        anchor: str,
        required_scope: str,
        telemetry: Mapping[str, Any] | None = None,
        step_index: int = 0,
    ) -> Any: ...


# ---------------------------------------------------------------------------
# Helpers internos de validação e canonicalização RFC 8785 (JCS)
# ---------------------------------------------------------------------------


def _to_fraction(value: int | float | Fraction, field_name: str) -> Fraction:
    if isinstance(value, bool):
        raise DimensionalMismatchError(f"Expoente dimensional booleano inválido em {field_name!r}.")
    if isinstance(value, Fraction):
        return value
    if isinstance(value, int):
        return Fraction(value, 1)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise DimensionalMismatchError(
                f"Expoente dimensional não-finito inválido em {field_name!r}: {value!r}."
            )
        return Fraction(value).limit_denominator(1_000_000)
    raise DimensionalMismatchError(
        f"Tipo de expoente dimensional não suportado em {field_name!r}: {type(value).__name__}."
    )


def _format_utc_timestamp(value: datetime | str | None) -> str:
    if value is None:
        dt = datetime.now(UTC)
    elif isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ObservationIntegrityError(
                "Timestamp observado deve possuir fuso horário explícito (UTC)."
            )
        dt = value.astimezone(UTC)
    elif isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise ObservationIntegrityError("Timestamp observado não pode ser vazio.")
        normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise ObservationIntegrityError(f"Timestamp ISO-8601 inválido: {value!r}.") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ObservationIntegrityError(
                f"Timestamp observado deve ser consciente de fuso horário (UTC): {value!r}."
            )
        dt = parsed.astimezone(UTC)
    else:
        raise ObservationIntegrityError(
            f"Tipo inválido para timestamp observado: {type(value).__name__}."
        )
    return dt.isoformat().replace("+00:00", "Z")


def _encode_jcs_value(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, Enum):
        return _encode_jcs_value(value.value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, Fraction):
        if value.denominator == 1:
            return str(value.numerator)
        return _encode_jcs_value(float(value))
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalizationError(
                f"RFC 8785 JCS rejeita números não-finitos (NaN/Infinity): {value!r}."
            )
        if value == 0.0:
            return "0"
        if value.is_integer() and abs(value) < 1e21:
            return str(int(value))
        return json.dumps(value, allow_nan=False)
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise CanonicalizationError(
                f"String contém sequência Unicode inválida para UTF-8 estrito: {value!r}."
            ) from exc
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_encode_jcs_value(item) for item in value) + "]"
    if isinstance(value, Mapping):
        entries: list[tuple[bytes, str, str]] = []
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(
                    f"Chaves de objeto JSON devem ser str; recebido {type(key).__name__}."
                )
            try:
                key.encode("utf-8", errors="strict")
                utf16_sort_key = key.encode("utf-16-be")
            except UnicodeEncodeError as exc:
                raise CanonicalizationError(
                    f"Chave JSON contém sequência Unicode inválida: {key!r}."
                ) from exc
            entries.append((utf16_sort_key, _encode_jcs_value(key), _encode_jcs_value(item)))
        entries.sort(key=lambda entry: entry[0])
        return "{" + ",".join(f"{k}:{v}" for _, k, v in entries) + "}"
    raise CanonicalizationError(f"Tipo não serializável em RFC 8785 JCS: {type(value).__name__}.")


def canonicalize_jcs(value: Any) -> str:
    """Serializa ``value`` em JSON canônico determinístico conforme RFC 8785 (JCS)."""
    return _encode_jcs_value(value)


def sha256_jcs_digest(value: Any) -> str:
    """Calcula o digest SHA-256 hexadecimal do JSON canônico RFC 8785 de ``value``."""
    canonical = canonicalize_jcs(value)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


_HEX_LOWER_CHARS: frozenset[str] = frozenset("0123456789abcdef")
_ZERO_SHA256_HEX: str = "0" * 64


def require_strict_non_zero_sha256(
    value: Any,
    field_name: str,
    *,
    exc_cls: type[Exception] = CanonicalizationError,
) -> str:
    """Valida em modo fail-closed (F0.1) um digest SHA-256 hexadecimal minúsculo estrito e não nulo.

    Rejeita valores não-string, espaços/quebras de linha, letras maiúsculas, prefixo ``0x``,
    comprimento diferente de 64 caracteres hexadecimais minúsculos e o digest nulo (``"0" * 64``).
    Stdlib-only e sem ``assert`` (seguro sob ``python -O``).
    """
    if not isinstance(value, str):
        raise exc_cls(
            f"FAIL_CLOSED: campo {field_name!r} deve ser digest SHA-256 hexadecimal minúsculo "
            f"estrito de 64 caracteres (sem espaços/prefixos); recebido tipo {type(value).__name__}."
        )
    if len(value) != 64 or any(ch not in _HEX_LOWER_CHARS for ch in value):
        raise exc_cls(
            f"FAIL_CLOSED: campo {field_name!r} deve ser digest SHA-256 hexadecimal minúsculo "
            f"estrito de 64 caracteres (sem espaços, maiúsculas ou prefixo '0x'); recebido {value!r}."
        )
    if value == _ZERO_SHA256_HEX:
        raise exc_cls(
            f"FAIL_CLOSED: campo {field_name!r} rejeita digest SHA-256 nulo (all-zeros)."
        )
    return value


# ---------------------------------------------------------------------------
# Estruturas de dados imutáveis (dataclass(frozen=True))
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RawObservationRecord:
    """Registro bruto e imutável ingerido pelo ObservationGateway (RC-M01, RC-I04)."""

    observation_id: str
    source_id: str
    observed_at_utc: str
    raw_payload_jcs: str
    raw_digest_sha256: str
    metadata_jcs: str = "{}"


@dataclass(frozen=True)
class DimensionVector:
    """Vetor das 7 dimensões base do SI (RC-M02, RC-I05).

    Expoentes exatos em ``Fraction`` para:
    massa (kg), comprimento (m), tempo (s), corrente (A),
    temperatura (K), quantidade de substância (mol) e intensidade luminosa (cd).
    """

    mass: Fraction = Fraction(0)
    length: Fraction = Fraction(0)
    time: Fraction = Fraction(0)
    current: Fraction = Fraction(0)
    temperature: Fraction = Fraction(0)
    amount: Fraction = Fraction(0)
    luminosity: Fraction = Fraction(0)

    def __post_init__(self) -> None:
        object.__setattr__(self, "mass", _to_fraction(self.mass, "mass"))
        object.__setattr__(self, "length", _to_fraction(self.length, "length"))
        object.__setattr__(self, "time", _to_fraction(self.time, "time"))
        object.__setattr__(self, "current", _to_fraction(self.current, "current"))
        object.__setattr__(self, "temperature", _to_fraction(self.temperature, "temperature"))
        object.__setattr__(self, "amount", _to_fraction(self.amount, "amount"))
        object.__setattr__(self, "luminosity", _to_fraction(self.luminosity, "luminosity"))

    def is_dimensionless(self) -> bool:
        """Retorna ``True`` se todos os sete expoentes forem zero."""
        return (
            self.mass == 0
            and self.length == 0
            and self.time == 0
            and self.current == 0
            and self.temperature == 0
            and self.amount == 0
            and self.luminosity == 0
        )

    def mul(self, other: DimensionVector) -> DimensionVector:
        """Combina dimensões para multiplicação (soma de expoentes)."""
        if not isinstance(other, DimensionVector):
            raise DimensionalMismatchError("Operando dimensional inválido para multiplicação.")
        return DimensionVector(
            mass=self.mass + other.mass,
            length=self.length + other.length,
            time=self.time + other.time,
            current=self.current + other.current,
            temperature=self.temperature + other.temperature,
            amount=self.amount + other.amount,
            luminosity=self.luminosity + other.luminosity,
        )

    def div(self, other: DimensionVector) -> DimensionVector:
        """Combina dimensões para divisão (diferença de expoentes)."""
        if not isinstance(other, DimensionVector):
            raise DimensionalMismatchError("Operando dimensional inválido para divisão.")
        return DimensionVector(
            mass=self.mass - other.mass,
            length=self.length - other.length,
            time=self.time - other.time,
            current=self.current - other.current,
            temperature=self.temperature - other.temperature,
            amount=self.amount - other.amount,
            luminosity=self.luminosity - other.luminosity,
        )

    def pow(self, exponent: int | float | Fraction) -> DimensionVector:
        """Escala os expoentes dimensionais por ``exponent``."""
        exp_q = _to_fraction(exponent, "exponent")
        return DimensionVector(
            mass=self.mass * exp_q,
            length=self.length * exp_q,
            time=self.time * exp_q,
            current=self.current * exp_q,
            temperature=self.temperature * exp_q,
            amount=self.amount * exp_q,
            luminosity=self.luminosity * exp_q,
        )

    def to_dict(self) -> dict[str, int | str]:
        """Serializa o vetor dimensional de forma determinística."""

        def _fmt(exp: Fraction) -> int | str:
            return exp.numerator if exp.denominator == 1 else f"{exp.numerator}/{exp.denominator}"

        return {
            "mass": _fmt(self.mass),
            "length": _fmt(self.length),
            "time": _fmt(self.time),
            "current": _fmt(self.current),
            "temperature": _fmt(self.temperature),
            "amount": _fmt(self.amount),
            "luminosity": _fmt(self.luminosity),
        }


DIMENSIONLESS = DimensionVector()
DIM_MASS = DimensionVector(mass=Fraction(1))
DIM_LENGTH = DimensionVector(length=Fraction(1))
DIM_TIME = DimensionVector(time=Fraction(1))
DIM_CURRENT = DimensionVector(current=Fraction(1))
DIM_TEMPERATURE = DimensionVector(temperature=Fraction(1))
DIM_AMOUNT = DimensionVector(amount=Fraction(1))
DIM_LUMINOSITY = DimensionVector(luminosity=Fraction(1))
DIM_VELOCITY = DimensionVector(length=Fraction(1), time=Fraction(-1))
DIM_ACCELERATION = DimensionVector(length=Fraction(1), time=Fraction(-2))
DIM_FORCE = DimensionVector(mass=Fraction(1), length=Fraction(1), time=Fraction(-2))
DIM_ENERGY = DimensionVector(mass=Fraction(1), length=Fraction(2), time=Fraction(-2))
DIM_POWER = DimensionVector(mass=Fraction(1), length=Fraction(2), time=Fraction(-3))


@dataclass(frozen=True)
class CalibrationMetadata:
    """Metadados de calibração de instrumento associados a uma medição (RC-M02)."""

    instrument_id: str
    calibrated_at_utc: str
    calibration_factor: float = 1.0
    offset: float = 0.0
    certificate_ref: str | None = None

    def __post_init__(self) -> None:
        if not self.instrument_id.strip():
            raise ValueError("instrument_id não pode ser vazio.")
        if not math.isfinite(self.calibration_factor) or not math.isfinite(self.offset):
            raise ValueError("Fator de calibração e offset devem ser finitos.")


def _combine_mul_label(left_label: str, right_label: str, dim: DimensionVector) -> str:
    if dim.is_dimensionless():
        return "1"
    if left_label == "1":
        return right_label
    if right_label == "1":
        return left_label
    return f"({left_label})*({right_label})"


def _combine_div_label(left_label: str, right_label: str, dim: DimensionVector) -> str:
    if dim.is_dimensionless():
        return "1"
    if right_label == "1":
        return left_label
    return f"({left_label})/({right_label})"


@dataclass(frozen=True)
class SIUnitSpec:
    """Especificação de unidade SI ou derivada com fator linear e offset (RC-M02, RC-M07)."""

    symbol: str
    dimension: DimensionVector
    scale_to_si: float = 1.0
    offset_to_si: float = 0.0
    is_absolute_temperature: bool = False

    def __post_init__(self) -> None:
        if not self.symbol.strip():
            raise DimensionalMismatchError("Símbolo de unidade SI não pode ser vazio.")
        if not math.isfinite(self.scale_to_si) or self.scale_to_si <= 0.0:
            raise DimensionalMismatchError(
                f"scale_to_si inválido para unidade {self.symbol!r}: {self.scale_to_si!r}."
            )
        if not math.isfinite(self.offset_to_si):
            raise DimensionalMismatchError(
                f"offset_to_si não finito para unidade {self.symbol!r}: {self.offset_to_si!r}."
            )
        if self.is_absolute_temperature and self.dimension != DIM_TEMPERATURE:
            raise DimensionalMismatchError(
                f"Unidade '{self.symbol}' marcada como temperatura absoluta exige DIM_TEMPERATURE."
            )


class SIUnitRegistry:
    """Registro de unidades SI com conversão dimensional e semântica de temperatura (RC-M02/M07)."""

    def __init__(self, specs: Sequence[SIUnitSpec] = ()) -> None:
        self._specs: dict[str, SIUnitSpec] = {}
        for spec in specs:
            self.register(spec)

    def register(self, spec: SIUnitSpec) -> None:
        self._specs[spec.symbol] = spec

    def resolve(self, unit_symbol: str) -> SIUnitSpec:
        spec = self._specs.get(unit_symbol)
        if spec is None:
            raise DimensionalMismatchError(f"Unidade desconhecida no registro SI: {unit_symbol!r}.")
        return spec

    def quantity(
        self,
        value: float,
        unit_symbol: str,
        *,
        uncertainty: float = 0.0,
        resolution: float | None = None,
        calibration: CalibrationMetadata | None = None,
    ) -> MeasurementQuantity:
        spec = self.resolve(unit_symbol)
        return MeasurementQuantity(
            value=value,
            uncertainty=uncertainty,
            dimension=spec.dimension,
            unit_label=spec.symbol,
            resolution=resolution,
            calibration=calibration,
            is_absolute_temperature=spec.is_absolute_temperature,
            scale_to_si=spec.scale_to_si,
            offset_to_si=spec.offset_to_si,
        )

    def convert(self, quantity: MeasurementQuantity, target_unit: str) -> MeasurementQuantity:
        src = self.resolve(quantity.unit_label)
        dst = self.resolve(target_unit)
        if src.dimension != dst.dimension:
            raise DimensionalMismatchError(
                f"Conversão dimensional incompatível: '{src.symbol}' -> '{dst.symbol}'."
            )
        if src.is_absolute_temperature != dst.is_absolute_temperature:
            raise DimensionalMismatchError(
                f"Conversão inválida entre temperatura absoluta e diferença de temperatura: "
                f"'{src.symbol}' -> '{dst.symbol}'."
            )
        si_val = quantity.value * src.scale_to_si + src.offset_to_si
        dst_val = (si_val - dst.offset_to_si) / dst.scale_to_si
        dst_unc = (quantity.uncertainty * src.scale_to_si) / dst.scale_to_si
        return MeasurementQuantity(
            value=dst_val,
            uncertainty=dst_unc,
            dimension=dst.dimension,
            unit_label=dst.symbol,
            resolution=quantity.resolution,
            calibration=quantity.calibration,
            is_absolute_temperature=dst.is_absolute_temperature,
            scale_to_si=dst.scale_to_si,
            offset_to_si=dst.offset_to_si,
        )


def build_default_si_unit_registry() -> SIUnitRegistry:
    """Constrói registro SI canônico com unidades base, derivadas e escalas de temperatura."""
    return SIUnitRegistry(
        (
            SIUnitSpec("1", DIMENSIONLESS, 1.0),
            SIUnitSpec("kg", DIM_MASS, 1.0),
            SIUnitSpec("g", DIM_MASS, 1e-3),
            SIUnitSpec("m", DIM_LENGTH, 1.0),
            SIUnitSpec("km", DIM_LENGTH, 1e3),
            SIUnitSpec("cm", DIM_LENGTH, 1e-2),
            SIUnitSpec("s", DIM_TIME, 1.0),
            SIUnitSpec("ms", DIM_TIME, 1e-3),
            SIUnitSpec("A", DIM_CURRENT, 1.0),
            SIUnitSpec("K", DIM_TEMPERATURE, 1.0, offset_to_si=0.0, is_absolute_temperature=True),
            SIUnitSpec(
                "degC", DIM_TEMPERATURE, 1.0, offset_to_si=273.15, is_absolute_temperature=True
            ),
            SIUnitSpec("dK", DIM_TEMPERATURE, 1.0, offset_to_si=0.0, is_absolute_temperature=False),
            SIUnitSpec(
                "ddegC", DIM_TEMPERATURE, 1.0, offset_to_si=0.0, is_absolute_temperature=False
            ),
            SIUnitSpec("mol", DIM_AMOUNT, 1.0),
            SIUnitSpec("cd", DIM_LUMINOSITY, 1.0),
            SIUnitSpec("m/s", DIM_VELOCITY, 1.0),
            SIUnitSpec("m/s^2", DIM_ACCELERATION, 1.0),
            SIUnitSpec("N", DIM_FORCE, 1.0),
            SIUnitSpec("J", DIM_ENERGY, 1.0),
            SIUnitSpec("W", DIM_POWER, 1.0),
        )
    )


@dataclass(frozen=True)
class MeasurementQuantity:
    """Grandeza física com incerteza (``sigma >= 0``), resolução, calibração e dimensão SI (RC-M02)."""

    value: float
    uncertainty: float
    dimension: DimensionVector
    unit_label: str = "1"
    resolution: float | None = None
    calibration: CalibrationMetadata | None = None
    is_absolute_temperature: bool = False
    scale_to_si: float = 1.0
    offset_to_si: float = 0.0

    def __post_init__(self) -> None:
        if isinstance(self.value, bool) or not math.isfinite(float(self.value)):
            raise ValueError(f"Valor de medição deve ser finito: {self.value!r}.")
        if isinstance(self.uncertainty, bool) or not math.isfinite(float(self.uncertainty)):
            raise ValueError(f"Incerteza sigma deve ser finita: {self.uncertainty!r}.")
        if float(self.uncertainty) < 0.0:
            raise ValueError(f"Incerteza sigma deve ser >= 0; recebido {self.uncertainty!r}.")
        if self.resolution is not None:
            if isinstance(self.resolution, bool) or not math.isfinite(float(self.resolution)):
                raise ValueError(f"Resolução deve ser finita: {self.resolution!r}.")
            if float(self.resolution) < 0.0:
                raise ValueError(f"Resolução deve ser >= 0; recebido {self.resolution!r}.")
        if not isinstance(self.dimension, DimensionVector):
            raise DimensionalMismatchError("dimension deve ser uma instância de DimensionVector.")
        if self.is_absolute_temperature and self.dimension != DIM_TEMPERATURE:
            raise DimensionalMismatchError(
                "is_absolute_temperature=True exige dimensão DIM_TEMPERATURE."
            )
        if not math.isfinite(self.scale_to_si) or self.scale_to_si <= 0.0:
            raise DimensionalMismatchError(f"scale_to_si inválido: {self.scale_to_si!r}.")
        if not math.isfinite(self.offset_to_si):
            raise DimensionalMismatchError(f"offset_to_si inválido: {self.offset_to_si!r}.")
        object.__setattr__(self, "value", float(self.value))
        object.__setattr__(self, "uncertainty", float(self.uncertainty))
        object.__setattr__(self, "scale_to_si", float(self.scale_to_si))
        object.__setattr__(self, "offset_to_si", float(self.offset_to_si))
        if self.resolution is not None:
            object.__setattr__(self, "resolution", float(self.resolution))

    def _align_same_dimension(self, other: MeasurementQuantity) -> tuple[float, float]:
        """Converte valor e incerteza de `other` para a escala linear de `self`."""
        factor = other.scale_to_si / self.scale_to_si
        return other.value * factor, other.uncertainty * factor

    def add(self, other: MeasurementQuantity) -> MeasurementQuantity:
        """Soma duas grandezas de mesma dimensão com propagação em quadratura gaussiana."""
        if not isinstance(other, MeasurementQuantity):
            raise DimensionalMismatchError("Operando inválido para soma dimensional.")
        if self.dimension != other.dimension:
            raise DimensionalMismatchError(
                f"Incompatibilidade dimensional na soma: {self.unit_label} "
                f"{self.dimension.to_dict()} != {other.unit_label} {other.dimension.to_dict()}."
            )
        if self.is_absolute_temperature and other.is_absolute_temperature:
            raise DimensionalMismatchError(
                "Soma de duas temperaturas absolutas é fisicamente inválida; "
                "some uma diferença de temperatura (dK/ddegC)."
            )
        if self.is_absolute_temperature and not other.is_absolute_temperature:
            delta_val, delta_unc = self._align_same_dimension(other)
            return MeasurementQuantity(
                value=self.value + delta_val,
                uncertainty=math.hypot(self.uncertainty, delta_unc),
                dimension=self.dimension,
                unit_label=self.unit_label,
                is_absolute_temperature=True,
                scale_to_si=self.scale_to_si,
                offset_to_si=self.offset_to_si,
            )
        if not self.is_absolute_temperature and other.is_absolute_temperature:
            return other.add(self)

        other_val, other_unc = self._align_same_dimension(other)
        return MeasurementQuantity(
            value=self.value + other_val,
            uncertainty=math.hypot(self.uncertainty, other_unc),
            dimension=self.dimension,
            unit_label=self.unit_label,
            scale_to_si=self.scale_to_si,
            offset_to_si=self.offset_to_si,
        )

    def sub(self, other: MeasurementQuantity) -> MeasurementQuantity:
        """Subtrai duas grandezas de mesma dimensão com propagação em quadratura gaussiana."""
        if not isinstance(other, MeasurementQuantity):
            raise DimensionalMismatchError("Operando inválido para subtração dimensional.")
        if self.dimension != other.dimension:
            raise DimensionalMismatchError(
                f"Incompatibilidade dimensional na subtração: {self.unit_label} "
                f"{self.dimension.to_dict()} != {other.unit_label} {other.dimension.to_dict()}."
            )
        if self.is_absolute_temperature and other.is_absolute_temperature:
            left_k = self.value * self.scale_to_si + self.offset_to_si
            right_k = other.value * other.scale_to_si + other.offset_to_si
            left_unc_k = self.uncertainty * self.scale_to_si
            right_unc_k = other.uncertainty * other.scale_to_si
            return MeasurementQuantity(
                value=left_k - right_k,
                uncertainty=math.hypot(left_unc_k, right_unc_k),
                dimension=DIM_TEMPERATURE,
                unit_label="dK",
                is_absolute_temperature=False,
                scale_to_si=1.0,
                offset_to_si=0.0,
            )
        if self.is_absolute_temperature and not other.is_absolute_temperature:
            delta_val, delta_unc = self._align_same_dimension(other)
            return MeasurementQuantity(
                value=self.value - delta_val,
                uncertainty=math.hypot(self.uncertainty, delta_unc),
                dimension=self.dimension,
                unit_label=self.unit_label,
                is_absolute_temperature=True,
                scale_to_si=self.scale_to_si,
                offset_to_si=self.offset_to_si,
            )
        if not self.is_absolute_temperature and other.is_absolute_temperature:
            raise DimensionalMismatchError(
                "Não é permitido subtrair uma temperatura absoluta de uma diferença de temperatura."
            )

        other_val, other_unc = self._align_same_dimension(other)
        return MeasurementQuantity(
            value=self.value - other_val,
            uncertainty=math.hypot(self.uncertainty, other_unc),
            dimension=self.dimension,
            unit_label=self.unit_label,
            scale_to_si=self.scale_to_si,
            offset_to_si=self.offset_to_si,
        )

    def mul(self, other: MeasurementQuantity) -> MeasurementQuantity:
        """Multiplica duas grandezas propagando dimensão e incerteza em primeira ordem."""
        if not isinstance(other, MeasurementQuantity):
            raise DimensionalMismatchError("Operando inválido para multiplicação dimensional.")
        if self.offset_to_si != 0.0 or other.offset_to_si != 0.0:
            raise DimensionalMismatchError(
                "Multiplicação com escala de temperatura com offset (ex.: degC) exige "
                "conversão explícita para Kelvin (K) ou diferença (dK)."
            )
        result_dim = self.dimension.mul(other.dimension)
        result_val = self.value * other.value
        result_sigma = math.hypot(
            other.value * self.uncertainty,
            self.value * other.uncertainty,
        )
        return MeasurementQuantity(
            value=result_val,
            uncertainty=result_sigma,
            dimension=result_dim,
            unit_label=_combine_mul_label(self.unit_label, other.unit_label, result_dim),
        )

    def div(self, other: MeasurementQuantity) -> MeasurementQuantity:
        """Divide duas grandezas propagando dimensão e incerteza em primeira ordem."""
        if not isinstance(other, MeasurementQuantity):
            raise DimensionalMismatchError("Operando inválido para divisão dimensional.")
        if self.offset_to_si != 0.0 or other.offset_to_si != 0.0:
            raise DimensionalMismatchError(
                "Divisão com escala de temperatura com offset (ex.: degC) exige "
                "conversão explícita para Kelvin (K) ou diferença (dK)."
            )
        if other.value == 0.0:
            raise ZeroDivisionError("Divisão por grandeza física de valor zero.")
        result_dim = self.dimension.div(other.dimension)
        result_val = self.value / other.value
        result_sigma = math.hypot(
            self.uncertainty / other.value,
            (self.value * other.uncertainty) / (other.value * other.value),
        )
        return MeasurementQuantity(
            value=result_val,
            uncertainty=result_sigma,
            dimension=result_dim,
            unit_label=_combine_div_label(self.unit_label, other.unit_label, result_dim),
        )

    def pow(self, exponent: int | float | Fraction) -> MeasurementQuantity:
        """Eleva a grandeza a ``exponent`` propagando dimensão e incerteza em primeira ordem."""
        exp_q = _to_fraction(exponent, "exponent")
        exp_f = float(exp_q)
        if self.value == 0.0 and exp_f < 0.0:
            raise ZeroDivisionError("Zero não pode ser elevado a expoente negativo.")
        if self.value < 0.0 and exp_q.denominator != 1:
            raise ValueError("Base negativa não pode ser elevada a expoente fracionário real.")
        result_dim = self.dimension.pow(exp_q)
        result_val = float(self.value**exp_f)
        if exp_f == 0.0:
            result_sigma = 0.0
        elif self.value == 0.0:
            result_sigma = self.uncertainty if exp_f == 1.0 else 0.0
        else:
            result_sigma = abs(exp_f * (self.value ** (exp_f - 1.0))) * self.uncertainty
        label = (
            "1"
            if result_dim.is_dimensionless()
            else f"({self.unit_label})^{exp_q.numerator if exp_q.denominator == 1 else exp_q}"
        )
        return MeasurementQuantity(
            value=result_val,
            uncertainty=result_sigma,
            dimension=result_dim,
            unit_label=label,
        )

    def __add__(self, other: MeasurementQuantity) -> MeasurementQuantity:
        return self.add(other)

    def __sub__(self, other: MeasurementQuantity) -> MeasurementQuantity:
        return self.sub(other)

    def __mul__(self, other: MeasurementQuantity) -> MeasurementQuantity:
        return self.mul(other)

    def __truediv__(self, other: MeasurementQuantity) -> MeasurementQuantity:
        return self.div(other)

    def __pow__(self, exponent: int | float | Fraction) -> MeasurementQuantity:
        return self.pow(exponent)


@dataclass(frozen=True)
class EpistemicNode:
    """Nó epistêmico tipado e imutável do Reality IR (RC-M03, RC-M06)."""

    node_id: str
    category: EpistemicCategory
    maturity: EpistemicMaturity
    extension: RealityExtension
    symbol_type: str
    payload_jcs: str
    origin: DataOrigin = DataOrigin.UNKNOWN
    is_synthetic: bool = False
    source_id: str | None = None
    observation_digest_sha256: str | None = None
    metadata_jcs: str = "{}"

    def __post_init__(self) -> None:
        if not self.node_id.strip():
            raise EpistemicLaunderingError("node_id não pode ser vazio.")
        if not self.symbol_type.strip():
            raise OntologyValidationError("symbol_type não pode ser vazio.")
        if not isinstance(self.category, EpistemicCategory):
            raise EpistemicLaunderingError(f"Categoria epistêmica inválida: {self.category!r}.")
        if not isinstance(self.maturity, EpistemicMaturity):
            raise EpistemicLaunderingError(f"Maturidade epistêmica inválida: {self.maturity!r}.")
        if not isinstance(self.extension, RealityExtension):
            raise OntologyValidationError(f"Extensão ontológica inválida: {self.extension!r}.")
        if not isinstance(self.origin, DataOrigin):
            raise EpistemicLaunderingError(f"Origem de dados inválida: {self.origin!r}.")
        if self.category in PROTECTED_EMPIRICAL_CATEGORIES and (
            self.is_synthetic or self.origin in SYNTHETIC_ORIGINS
        ):
            raise EpistemicLaunderingError(
                f"Dados sintéticos ou simulados (is_synthetic={self.is_synthetic}, "
                f"origin={self.origin.value!r}) não podem ser rotulados como "
                f"{self.category.value}."
            )


@dataclass(frozen=True)
class ShaclPropertyConstraint:
    """Restrição de propriedade inspirada em SHACL para validação estrutural (RC-M04)."""

    path: str
    expected_type: str | None = None
    min_count: int = 0
    max_count: int | None = None
    in_values: tuple[Any, ...] | None = None
    min_inclusive: float | None = None
    max_inclusive: float | None = None
    required_extension: RealityExtension | None = None


@dataclass(frozen=True)
class ShaclNodeShape:
    """Shape estrutural SHACL-like associado a um símbolo de uma extensão ontológica (RC-M04)."""

    shape_id: str
    extension: RealityExtension
    target_symbol_type: str
    properties: tuple[ShaclPropertyConstraint, ...] = ()
    closed: bool = True


@dataclass(frozen=True)
class ShaclValidationReport:
    """Relatório estruturado de validação SHACL-like (RC-M04)."""

    conforms: bool
    violations: tuple[str, ...] = ()


BIOLOGICAL_MECHANISM_MODES: frozenset[str] = frozenset({"GROWTH", "MOTILITY", "MIXED"})


def _require_finite_non_negative(value: float, field_name: str) -> float:
    """Valida que um valor dimensional ou incerteza é numérico finito e >= 0 (fail-closed)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OntologyValidationError(
            f"Campo '{field_name}' de MorphologicalPlasticityState deve ser numérico; "
            f"recebido {type(value).__name__}."
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise OntologyValidationError(
            f"Campo '{field_name}' de MorphologicalPlasticityState deve ser finito; "
            f"recebido {value!r}."
        )
    if numeric < 0.0:
        raise OntologyValidationError(
            f"Campo '{field_name}' de MorphologicalPlasticityState deve ser >= 0; "
            f"recebido {numeric!r}."
        )
    return numeric


@dataclass(frozen=True)
class MorphologicalPlasticityState:
    """Estado dimensional de plasticidade morfológica em materiais biológicos não fixos (RC-M04)."""

    mass_kg: float
    stiffness_n_m: float
    size_m: float
    connectivity_index: float
    mechanism_mode: str
    mass_uncertainty_kg: float = 0.0
    stiffness_uncertainty_n_m: float = 0.0
    size_uncertainty_m: float = 0.0
    connectivity_uncertainty: float = 0.0

    def __post_init__(self) -> None:
        _require_finite_non_negative(self.mass_kg, "mass_kg")
        _require_finite_non_negative(self.stiffness_n_m, "stiffness_n_m")
        _require_finite_non_negative(self.size_m, "size_m")
        _require_finite_non_negative(self.connectivity_index, "connectivity_index")
        _require_finite_non_negative(self.mass_uncertainty_kg, "mass_uncertainty_kg")
        _require_finite_non_negative(self.stiffness_uncertainty_n_m, "stiffness_uncertainty_n_m")
        _require_finite_non_negative(self.size_uncertainty_m, "size_uncertainty_m")
        _require_finite_non_negative(self.connectivity_uncertainty, "connectivity_uncertainty")
        if (
            not isinstance(self.mechanism_mode, str)
            or self.mechanism_mode not in BIOLOGICAL_MECHANISM_MODES
        ):
            allowed = ", ".join(sorted(BIOLOGICAL_MECHANISM_MODES))
            raise OntologyValidationError(
                f"mechanism_mode inválido {self.mechanism_mode!r}; permitidos: [{allowed}]."
            )

    def to_payload(self) -> dict[str, Any]:
        """Serializa o estado para payload compatível com o shape SHACL fechado."""
        return {
            "mass_kg": float(self.mass_kg),
            "stiffness_n_m": float(self.stiffness_n_m),
            "size_m": float(self.size_m),
            "connectivity_index": float(self.connectivity_index),
            "mechanism_mode": self.mechanism_mode,
            "mass_uncertainty_kg": float(self.mass_uncertainty_kg),
            "stiffness_uncertainty_n_m": float(self.stiffness_uncertainty_n_m),
            "size_uncertainty_m": float(self.size_uncertainty_m),
            "connectivity_uncertainty": float(self.connectivity_uncertainty),
        }


@dataclass(frozen=True)
class RealityIREdge:
    """Aresta tipada causal ou derivacional entre dois nós no Reality IR (RC-M06)."""

    source_id: str
    target_id: str
    relation: EdgeRelation
    metadata_jcs: str = "{}"

    def __post_init__(self) -> None:
        if not self.source_id.strip() or not self.target_id.strip():
            raise RealityCompilerError("Aresta Reality IR exige source_id e target_id não vazios.")
        if not isinstance(self.relation, EdgeRelation):
            raise RealityCompilerError(f"Relação de aresta inválida: {self.relation!r}.")


@dataclass(frozen=True)
class ProvenanceAgent:
    """Agente W3C PROV-DM responsável por geração ou atribuição de nós (RC-M06)."""

    agent_id: str
    name: str
    agent_type: str = "SoftwareAgent"


@dataclass(frozen=True)
class ProvenanceActivity:
    """Atividade W3C PROV-DM que gerou entidades no grafo Reality IR (RC-M06)."""

    activity_id: str
    label: str
    started_at_utc: str
    ended_at_utc: str | None = None
    agent_id: str | None = None


# ---------------------------------------------------------------------------
# Protocolos dos subsistemas (RC-M01, RC-M02, RC-M03, RC-M04, RC-M06)
# ---------------------------------------------------------------------------


@runtime_checkable
class ObservationGatewayProtocol(Protocol):
    """Protocolo do subsistema RC-M01 (Observation Gateway)."""

    def ingest(
        self,
        source_id: str,
        payload: Mapping[str, Any],
        *,
        observed_at_utc: datetime | str | None = None,
        metadata: Mapping[str, Any] | None = None,
        observation_id: str | None = None,
    ) -> RawObservationRecord: ...

    def verify_integrity(
        self,
        record: RawObservationRecord,
        *,
        candidate_payload: Mapping[str, Any] | None = None,
    ) -> bool: ...

    def get_record(self, observation_id: str) -> RawObservationRecord: ...


@runtime_checkable
class MeasurementEngineProtocol(Protocol):
    """Protocolo do subsistema RC-M02 (Measurement & Calibration Engine)."""

    def add(self, left: MeasurementQuantity, right: MeasurementQuantity) -> MeasurementQuantity: ...

    def sub(self, left: MeasurementQuantity, right: MeasurementQuantity) -> MeasurementQuantity: ...

    def mul(self, left: MeasurementQuantity, right: MeasurementQuantity) -> MeasurementQuantity: ...

    def div(self, left: MeasurementQuantity, right: MeasurementQuantity) -> MeasurementQuantity: ...

    def pow(
        self, quantity: MeasurementQuantity, exponent: int | float | Fraction
    ) -> MeasurementQuantity: ...


@runtime_checkable
class EpistemicParserProtocol(Protocol):
    """Protocolo do subsistema RC-M03 (Epistemic Discipline & Anti-Laundering Parser)."""

    def parse_node(
        self,
        *,
        node_id: str,
        category: EpistemicCategory | str,
        maturity: EpistemicMaturity | str,
        extension: RealityExtension | str,
        symbol_type: str,
        payload: Mapping[str, Any],
        origin: DataOrigin | str = DataOrigin.UNKNOWN,
        is_synthetic: bool = False,
        source_category: EpistemicCategory | str | None = None,
        source_id: str | None = None,
        observation_record: RawObservationRecord | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> EpistemicNode: ...

    def promote_node(
        self,
        node: EpistemicNode,
        target_category: EpistemicCategory | str,
        *,
        target_maturity: EpistemicMaturity | str | None = None,
    ) -> EpistemicNode: ...


@runtime_checkable
class OntologyRegistryProtocol(Protocol):
    """Protocolo do subsistema RC-M04 (Ontology & Domain Registry)."""

    def register_extension(
        self,
        extension: RealityExtension,
        symbols: Sequence[str],
        shapes: Sequence[ShaclNodeShape] = (),
    ) -> None: ...

    def is_symbol_allowed(
        self,
        extension: RealityExtension,
        symbol_type: str,
        active_extensions: frozenset[RealityExtension],
    ) -> bool: ...

    def get_shape(self, extension: RealityExtension, symbol_type: str) -> ShaclNodeShape | None: ...


@runtime_checkable
class ShaclValidatorProtocol(Protocol):
    """Protocolo do validador estrutural SHACL-like (RC-M04)."""

    def validate_node(
        self,
        node: EpistemicNode,
        active_extensions: frozenset[RealityExtension],
        *,
        fail_closed: bool = True,
    ) -> ShaclValidationReport: ...


@runtime_checkable
class RealityIRGraphProtocol(Protocol):
    """Protocolo do subsistema RC-M06 (Reality IR Graph, PROV-DM & RO-Crate 1.3)."""

    @property
    def canonical_digest_sha256(self) -> str: ...

    def to_canonical_jcs(self) -> str: ...

    def to_prov_dm(self) -> dict[str, Any]: ...

    def to_ro_crate_1_3(self) -> dict[str, Any]: ...


# ---------------------------------------------------------------------------
# Implementação dos subsistemas (RC-M01, RC-M02, RC-M03, RC-M04, RC-M06)
# ---------------------------------------------------------------------------


class ObservationGateway:
    """Gateway imutável de ingestão de observações brutas (RC-M01, RC-I04)."""

    def __init__(self) -> None:
        self._records: dict[str, RawObservationRecord] = {}

    def ingest(
        self,
        source_id: str,
        payload: Mapping[str, Any],
        *,
        observed_at_utc: datetime | str | None = None,
        metadata: Mapping[str, Any] | None = None,
        observation_id: str | None = None,
    ) -> RawObservationRecord:
        """Ingere um payload bruto de sensor/experimento preservando integridade imutável."""
        if not isinstance(source_id, str) or not source_id.strip():
            raise ObservationIntegrityError("source_id deve ser uma string não vazia.")
        if not isinstance(payload, Mapping):
            raise ObservationIntegrityError(
                f"Payload bruto de observação deve ser um mapeamento; recebido {type(payload).__name__}."
            )
        if metadata is not None and not isinstance(metadata, Mapping):
            raise ObservationIntegrityError(
                f"Metadados de observação devem ser um mapeamento; recebido {type(metadata).__name__}."
            )

        observed_iso = _format_utc_timestamp(observed_at_utc)
        raw_payload_jcs = canonicalize_jcs(payload)
        raw_digest = hashlib.sha256(raw_payload_jcs.encode("utf-8")).hexdigest()
        metadata_jcs = canonicalize_jcs(metadata or {})

        resolved_id = observation_id or f"obs:{source_id.strip()}:{raw_digest[:16]}"
        if not resolved_id.strip():
            raise ObservationIntegrityError("observation_id não pode ser vazio.")

        record = RawObservationRecord(
            observation_id=resolved_id,
            source_id=source_id.strip(),
            observed_at_utc=observed_iso,
            raw_payload_jcs=raw_payload_jcs,
            raw_digest_sha256=raw_digest,
            metadata_jcs=metadata_jcs,
        )

        existing = self._records.get(resolved_id)
        if existing is not None:
            if existing != record:
                raise ObservationIntegrityError(
                    f"Tentativa de sobrescrever observação imutável {resolved_id!r} com conteúdo divergente."
                )
            return existing

        self._records[resolved_id] = record
        return record

    def verify_integrity(
        self,
        record: RawObservationRecord,
        *,
        candidate_payload: Mapping[str, Any] | None = None,
    ) -> bool:
        """Verifica fail-closed a integridade do digest SHA-256 e detecta adulteração."""
        if not isinstance(record, RawObservationRecord):
            raise ObservationIntegrityError("Registro inválido fornecido para verify_integrity.")

        recomputed_digest = hashlib.sha256(record.raw_payload_jcs.encode("utf-8")).hexdigest()
        if recomputed_digest != record.raw_digest_sha256:
            raise ObservationIntegrityError(
                f"Adulteração detectada em {record.observation_id!r}: "
                f"digest esperado {record.raw_digest_sha256}, calculado {recomputed_digest}."
            )

        stored = self._records.get(record.observation_id)
        if stored is not None and stored != record:
            raise ObservationIntegrityError(
                f"Adulteração pós-ingestão detectada para {record.observation_id!r}: "
                "registro diverge do snapshot imutável armazenado no ObservationGateway."
            )

        if candidate_payload is not None:
            candidate_digest = sha256_jcs_digest(candidate_payload)
            if candidate_digest != record.raw_digest_sha256:
                raise ObservationIntegrityError(
                    f"Payload candidato diverge da observação imutável {record.observation_id!r}: "
                    f"digest esperado {record.raw_digest_sha256}, candidato {candidate_digest}."
                )

        return True

    def get_record(self, observation_id: str) -> RawObservationRecord:
        """Recupera um registro ingerido pelo seu ``observation_id`` verificando integridade."""
        record = self._records.get(observation_id)
        if record is None:
            raise ObservationIntegrityError(
                f"Observação {observation_id!r} não encontrada no ObservationGateway."
            )
        self.verify_integrity(record)
        return record


class MeasurementEngine:
    """Motor de análise dimensional SI e propagação de incerteza em primeira ordem (RC-M02, RC-I05)."""

    def add(self, left: MeasurementQuantity, right: MeasurementQuantity) -> MeasurementQuantity:
        """Soma duas grandezas verificando igualdade dimensional."""
        return left.add(right)

    def sub(self, left: MeasurementQuantity, right: MeasurementQuantity) -> MeasurementQuantity:
        """Subtrai duas grandezas verificando igualdade dimensional."""
        return left.sub(right)

    def mul(self, left: MeasurementQuantity, right: MeasurementQuantity) -> MeasurementQuantity:
        """Multiplica duas grandezas propagando dimensão e incerteza."""
        return left.mul(right)

    def div(self, left: MeasurementQuantity, right: MeasurementQuantity) -> MeasurementQuantity:
        """Divide duas grandezas propagando dimensão e incerteza."""
        return left.div(right)

    def pow(
        self, quantity: MeasurementQuantity, exponent: int | float | Fraction
    ) -> MeasurementQuantity:
        """Eleva ``quantity`` a ``exponent`` propagando dimensão e incerteza."""
        return quantity.pow(exponent)


def _coerce_category(value: EpistemicCategory | str) -> EpistemicCategory:
    if isinstance(value, EpistemicCategory):
        return value
    if isinstance(value, str):
        try:
            return EpistemicCategory(value)
        except ValueError as exc:
            raise EpistemicLaunderingError(
                f"Categoria epistêmica desconhecida: {value!r}."
            ) from exc
    raise EpistemicLaunderingError(
        f"Tipo inválido para categoria epistêmica: {type(value).__name__}."
    )


def _coerce_maturity(value: EpistemicMaturity | str) -> EpistemicMaturity:
    if isinstance(value, EpistemicMaturity):
        return value
    if isinstance(value, str):
        try:
            return EpistemicMaturity(value)
        except ValueError as exc:
            raise EpistemicLaunderingError(
                f"Maturidade epistêmica desconhecida: {value!r}."
            ) from exc
    raise EpistemicLaunderingError(
        f"Tipo inválido para maturidade epistêmica: {type(value).__name__}."
    )


def _coerce_extension(value: RealityExtension | str) -> RealityExtension:
    if isinstance(value, RealityExtension):
        return value
    if isinstance(value, str):
        try:
            return RealityExtension(value)
        except ValueError as exc:
            raise OntologyValidationError(
                f"Extensão ontológica não registrada: {value!r}."
            ) from exc
    raise OntologyValidationError(
        f"Tipo inválido para extensão ontológica: {type(value).__name__}."
    )


def _coerce_origin(value: DataOrigin | str) -> tuple[DataOrigin, bool]:
    if isinstance(value, DataOrigin):
        return value, value in SYNTHETIC_ORIGINS
    if isinstance(value, str):
        normalized = value.strip().lower()
        is_synth_token = normalized in _SYNTHETIC_ORIGIN_TOKENS
        try:
            return DataOrigin(normalized), is_synth_token
        except ValueError:
            if is_synth_token:
                return DataOrigin.SYNTHETIC, True
            raise EpistemicLaunderingError(f"Origem de dados desconhecida: {value!r}.") from None
    raise EpistemicLaunderingError(f"Tipo inválido para origem de dados: {type(value).__name__}.")


def _mapping_indicates_synthetic(mapping: Mapping[str, Any] | None) -> bool:
    if not mapping:
        return False
    if mapping.get("is_synthetic") is True or mapping.get("synthetic") is True:
        return True
    raw_origin = mapping.get("origin")
    if isinstance(raw_origin, DataOrigin):
        return raw_origin in SYNTHETIC_ORIGINS
    if isinstance(raw_origin, str) and raw_origin.strip().lower() in _SYNTHETIC_ORIGIN_TOKENS:
        return True
    return False


class EpistemicParser:
    """Validador e construtor de nós epistêmicos com bloqueio fail-closed de *epistemic laundering* (RC-M03)."""

    def parse_node(
        self,
        *,
        node_id: str,
        category: EpistemicCategory | str,
        maturity: EpistemicMaturity | str,
        extension: RealityExtension | str,
        symbol_type: str,
        payload: Mapping[str, Any],
        origin: DataOrigin | str = DataOrigin.UNKNOWN,
        is_synthetic: bool = False,
        source_category: EpistemicCategory | str | None = None,
        source_id: str | None = None,
        observation_record: RawObservationRecord | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> EpistemicNode:
        """Valida invariantes epistêmicos e cria um ``EpistemicNode`` imutável."""
        resolved_category = _coerce_category(category)
        resolved_maturity = _coerce_maturity(maturity)
        resolved_extension = _coerce_extension(extension)
        resolved_origin, origin_is_synthetic = _coerce_origin(origin)

        if not isinstance(payload, Mapping):
            raise EpistemicLaunderingError(
                f"Payload de nó epistêmico deve ser um mapeamento; recebido {type(payload).__name__}."
            )

        effective_synthetic = (
            bool(is_synthetic)
            or origin_is_synthetic
            or _mapping_indicates_synthetic(payload)
            or _mapping_indicates_synthetic(metadata)
        )

        if resolved_category in PROTECTED_EMPIRICAL_CATEGORIES and effective_synthetic:
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: dado sintético/simulado (origin={resolved_origin.value!r}, "
                f"is_synthetic={effective_synthetic}) não pode ser rotulado como {resolved_category.value}."
            )

        if source_category is not None:
            resolved_source_category = _coerce_category(source_category)
            if (
                resolved_source_category in FORBIDDEN_PROMOTION_SOURCES
                and resolved_category in PROTECTED_EMPIRICAL_CATEGORIES
            ):
                raise EpistemicLaunderingError(
                    f"Bloqueio anti-laundering: promoção silenciosa de "
                    f"{resolved_source_category.value} para {resolved_category.value} é proibida."
                )

        observation_digest: str | None = None
        resolved_source_id = source_id
        if observation_record is not None:
            recomputed = hashlib.sha256(
                observation_record.raw_payload_jcs.encode("utf-8")
            ).hexdigest()
            if recomputed != observation_record.raw_digest_sha256:
                raise ObservationIntegrityError(
                    f"Registro de observação {observation_record.observation_id!r} apresenta digest adulterado."
                )
            observation_digest = observation_record.raw_digest_sha256
            if resolved_source_id is None:
                resolved_source_id = observation_record.source_id

        payload_jcs = canonicalize_jcs(payload)
        metadata_jcs = canonicalize_jcs(metadata or {})

        return EpistemicNode(
            node_id=node_id,
            category=resolved_category,
            maturity=resolved_maturity,
            extension=resolved_extension,
            symbol_type=symbol_type,
            payload_jcs=payload_jcs,
            origin=resolved_origin,
            is_synthetic=effective_synthetic,
            source_id=resolved_source_id,
            observation_digest_sha256=observation_digest,
            metadata_jcs=metadata_jcs,
        )

    def promote_node(
        self,
        node: EpistemicNode,
        target_category: EpistemicCategory | str,
        *,
        target_maturity: EpistemicMaturity | str | None = None,
    ) -> EpistemicNode:
        """Avalia transição de categoria epistêmica rejeitando promoções ilegítimas fail-closed."""
        resolved_target = _coerce_category(target_category)
        resolved_maturity = (
            _coerce_maturity(target_maturity) if target_maturity is not None else node.maturity
        )

        if resolved_target in PROTECTED_EMPIRICAL_CATEGORIES:
            if node.is_synthetic or node.origin in SYNTHETIC_ORIGINS:
                raise EpistemicLaunderingError(
                    f"Bloqueio anti-laundering: nó sintético/simulado {node.node_id!r} "
                    f"não pode ser promovido para {resolved_target.value}."
                )
            if node.category in FORBIDDEN_PROMOTION_SOURCES:
                raise EpistemicLaunderingError(
                    f"Bloqueio anti-laundering: promoção de {node.category.value} "
                    f"para {resolved_target.value} no nó {node.node_id!r} é proibida."
                )
            if node.category != resolved_target and not (
                node.category == EpistemicCategory.OBSERVATION
                and resolved_target == EpistemicCategory.EVIDENCE
            ):
                raise EpistemicLaunderingError(
                    f"Bloqueio anti-laundering: transição não autorizada de "
                    f"{node.category.value} para {resolved_target.value} no nó {node.node_id!r}."
                )

        return EpistemicNode(
            node_id=node.node_id,
            category=resolved_target,
            maturity=resolved_maturity,
            extension=node.extension,
            symbol_type=node.symbol_type,
            payload_jcs=node.payload_jcs,
            origin=node.origin,
            is_synthetic=node.is_synthetic,
            source_id=node.source_id,
            observation_digest_sha256=node.observation_digest_sha256,
            metadata_jcs=node.metadata_jcs,
        )


def _default_extension_catalog() -> tuple[
    dict[RealityExtension, tuple[str, ...]],
    tuple[ShaclNodeShape, ...],
]:
    symbols: dict[RealityExtension, tuple[str, ...]] = {
        RealityExtension.CORE: ("GenericEntity", "ObservationRecord", "ClaimStatement"),
        RealityExtension.PHYSICAL: ("PhysicalMeasurement", "PhysicalSystem", "ConservationLaw"),
        RealityExtension.QUANTUM: ("QuantumState", "HamiltonianOperator", "BellTestOutcome"),
        RealityExtension.BIOLOGICAL: (
            "BiologicalAssay",
            "MetabolicPathway",
            "OrganismPhenotype",
            "MorphologicalPlasticityState",
            "NonFixedMaterialDynamics",
            "CounterfactualMechanismAttribution",
        ),
        RealityExtension.COGNITIVE: ("CognitiveTask", "BeliefUpdate", "AblationTrial"),
        RealityExtension.INFORMATION: ("ChannelCapacity", "EntropyEstimate", "CompressionBound"),
        RealityExtension.CAUSAL: ("CausalMechanism", "InterventionPlan", "CounterfactualQuery"),
        RealityExtension.MATHEMATICAL: ("FormalTheorem", "EquationalModel", "AxiomSystem"),
    }
    shapes: tuple[ShaclNodeShape, ...] = (
        ShaclNodeShape(
            shape_id="rc:shape:core:GenericEntity",
            extension=RealityExtension.CORE,
            target_symbol_type="GenericEntity",
            properties=(
                ShaclPropertyConstraint(
                    path="label", expected_type="str", min_count=1, max_count=1
                ),
            ),
            closed=False,
        ),
        ShaclNodeShape(
            shape_id="rc:shape:physical:PhysicalMeasurement",
            extension=RealityExtension.PHYSICAL,
            target_symbol_type="PhysicalMeasurement",
            properties=(
                ShaclPropertyConstraint(
                    path="value", expected_type="number", min_count=1, max_count=1
                ),
                ShaclPropertyConstraint(
                    path="uncertainty",
                    expected_type="number",
                    min_count=1,
                    max_count=1,
                    min_inclusive=0.0,
                ),
                ShaclPropertyConstraint(path="unit", expected_type="str", min_count=1, max_count=1),
            ),
            closed=True,
        ),
        ShaclNodeShape(
            shape_id="rc:shape:quantum:QuantumState",
            extension=RealityExtension.QUANTUM,
            target_symbol_type="QuantumState",
            properties=(
                ShaclPropertyConstraint(
                    path="hilbert_dim",
                    expected_type="int",
                    min_count=1,
                    max_count=1,
                    min_inclusive=2,
                ),
                ShaclPropertyConstraint(
                    path="purity",
                    expected_type="number",
                    min_count=1,
                    max_count=1,
                    min_inclusive=0.0,
                    max_inclusive=1.0,
                ),
            ),
            closed=True,
        ),
        ShaclNodeShape(
            shape_id="rc:shape:causal:CausalMechanism",
            extension=RealityExtension.CAUSAL,
            target_symbol_type="CausalMechanism",
            properties=(
                ShaclPropertyConstraint(
                    path="cause", expected_type="str", min_count=1, max_count=1
                ),
                ShaclPropertyConstraint(
                    path="effect", expected_type="str", min_count=1, max_count=1
                ),
                ShaclPropertyConstraint(
                    path="identifiable",
                    expected_type="bool",
                    min_count=1,
                    max_count=1,
                ),
            ),
            closed=True,
        ),
        ShaclNodeShape(
            shape_id="rc:shape:biological:MorphologicalPlasticityState",
            extension=RealityExtension.BIOLOGICAL,
            target_symbol_type="MorphologicalPlasticityState",
            properties=(
                ShaclPropertyConstraint(
                    path="mass_kg",
                    expected_type="number",
                    min_count=1,
                    max_count=1,
                    min_inclusive=0.0,
                ),
                ShaclPropertyConstraint(
                    path="stiffness_n_m",
                    expected_type="number",
                    min_count=1,
                    max_count=1,
                    min_inclusive=0.0,
                ),
                ShaclPropertyConstraint(
                    path="size_m",
                    expected_type="number",
                    min_count=1,
                    max_count=1,
                    min_inclusive=0.0,
                ),
                ShaclPropertyConstraint(
                    path="connectivity_index",
                    expected_type="number",
                    min_count=1,
                    max_count=1,
                    min_inclusive=0.0,
                ),
                ShaclPropertyConstraint(
                    path="mechanism_mode",
                    expected_type="str",
                    min_count=1,
                    max_count=1,
                    in_values=("GROWTH", "MOTILITY", "MIXED"),
                ),
                ShaclPropertyConstraint(
                    path="mass_uncertainty_kg",
                    expected_type="number",
                    min_count=1,
                    max_count=1,
                    min_inclusive=0.0,
                ),
                ShaclPropertyConstraint(
                    path="stiffness_uncertainty_n_m",
                    expected_type="number",
                    min_count=1,
                    max_count=1,
                    min_inclusive=0.0,
                ),
                ShaclPropertyConstraint(
                    path="size_uncertainty_m",
                    expected_type="number",
                    min_count=1,
                    max_count=1,
                    min_inclusive=0.0,
                ),
                ShaclPropertyConstraint(
                    path="connectivity_uncertainty",
                    expected_type="number",
                    min_count=1,
                    max_count=1,
                    min_inclusive=0.0,
                ),
            ),
            closed=True,
        ),
        ShaclNodeShape(
            shape_id="rc:shape:biological:NonFixedMaterialDynamics",
            extension=RealityExtension.BIOLOGICAL,
            target_symbol_type="NonFixedMaterialDynamics",
            properties=(
                ShaclPropertyConstraint(
                    path="specimen_id", expected_type="str", min_count=1, max_count=1
                ),
                ShaclPropertyConstraint(
                    path="mass_rate_kg_s", expected_type="number", min_count=1, max_count=1
                ),
                ShaclPropertyConstraint(
                    path="stiffness_rate_n_m_s", expected_type="number", min_count=1, max_count=1
                ),
                ShaclPropertyConstraint(
                    path="size_rate_m_s", expected_type="number", min_count=1, max_count=1
                ),
                ShaclPropertyConstraint(
                    path="connectivity_rate_s", expected_type="number", min_count=1, max_count=1
                ),
                ShaclPropertyConstraint(
                    path="uncertainty_sigma",
                    expected_type="number",
                    min_count=1,
                    max_count=1,
                    min_inclusive=0.0,
                ),
            ),
            closed=True,
        ),
        ShaclNodeShape(
            shape_id="rc:shape:biological:CounterfactualMechanismAttribution",
            extension=RealityExtension.BIOLOGICAL,
            target_symbol_type="CounterfactualMechanismAttribution",
            properties=(
                ShaclPropertyConstraint(
                    path="model_id", expected_type="str", min_count=1, max_count=1
                ),
                ShaclPropertyConstraint(
                    path="model_class",
                    expected_type="str",
                    min_count=1,
                    max_count=1,
                    in_values=("MECHANISTIC_DIFFERENTIABLE",),
                ),
                ShaclPropertyConstraint(
                    path="attributed_mechanism",
                    expected_type="str",
                    min_count=1,
                    max_count=1,
                    in_values=("GROWTH", "MOTILITY", "MIXED"),
                ),
                ShaclPropertyConstraint(
                    path="growth_displacement_m",
                    expected_type="number",
                    min_count=1,
                    max_count=1,
                    min_inclusive=0.0,
                ),
                ShaclPropertyConstraint(
                    path="motility_displacement_m",
                    expected_type="number",
                    min_count=1,
                    max_count=1,
                    min_inclusive=0.0,
                ),
                ShaclPropertyConstraint(
                    path="total_displacement_m",
                    expected_type="number",
                    min_count=1,
                    max_count=1,
                    min_inclusive=0.0,
                ),
                ShaclPropertyConstraint(
                    path="attribution_uncertainty_m",
                    expected_type="number",
                    min_count=1,
                    max_count=1,
                    min_inclusive=0.0,
                ),
                ShaclPropertyConstraint(
                    path="receipt_sha256", expected_type="str", min_count=1, max_count=1
                ),
            ),
            closed=True,
        ),
    )
    return symbols, shapes


class OntologyRegistry:
    """Registro de extensões ontológicas isoladas e seus shapes SHACL-like (RC-M04, RC-I13)."""

    def __init__(self, *, load_defaults: bool = True) -> None:
        self._symbols_by_extension: dict[RealityExtension, set[str]] = {}
        self._shapes_by_key: dict[tuple[RealityExtension, str], ShaclNodeShape] = {}
        self._load_defaults = load_defaults
        if load_defaults:
            default_symbols, default_shapes = _default_extension_catalog()
            for ext, syms in default_symbols.items():
                self._symbols_by_extension[ext] = set(syms)
            for shape in default_shapes:
                self._shapes_by_key[(shape.extension, shape.target_symbol_type)] = shape

    def register_extension(
        self,
        extension: RealityExtension,
        symbols: Sequence[str],
        shapes: Sequence[ShaclNodeShape] = (),
    ) -> None:
        """Registra símbolos e shapes permitidos para uma extensão ontológica isolada."""
        resolved_ext = _coerce_extension(extension)
        bucket = self._symbols_by_extension.setdefault(resolved_ext, set())
        for symbol in symbols:
            if not isinstance(symbol, str) or not symbol.strip():
                raise OntologyValidationError("Símbolo ontológico deve ser uma string não vazia.")
            bucket.add(symbol)
        for shape in shapes:
            if shape.extension != resolved_ext:
                raise OntologyValidationError(
                    f"Shape {shape.shape_id!r} declara extensão {shape.extension.value}, "
                    f"incompatível com registro em {resolved_ext.value}."
                )
            bucket.add(shape.target_symbol_type)
            self._shapes_by_key[(resolved_ext, shape.target_symbol_type)] = shape

    def is_extension_registered(self, extension: RealityExtension) -> bool:
        """Retorna ``True`` se a extensão foi explicitamente registrada."""
        return extension in self._symbols_by_extension

    def find_symbol_owners(self, symbol_type: str) -> tuple[RealityExtension, ...]:
        """Retorna as extensões registradas que possuem ``symbol_type``."""
        return tuple(
            ext
            for ext, syms in sorted(
                self._symbols_by_extension.items(), key=lambda item: item[0].value
            )
            if symbol_type in syms
        )

    def is_symbol_allowed(
        self,
        extension: RealityExtension,
        symbol_type: str,
        active_extensions: frozenset[RealityExtension],
    ) -> bool:
        """Verifica se ``symbol_type`` pertence à ``extension`` ativa sem vazamento entre extensões."""
        if extension not in active_extensions:
            return False
        registered_symbols = self._symbols_by_extension.get(extension)
        if registered_symbols is None:
            return False
        return symbol_type in registered_symbols

    def get_shape(self, extension: RealityExtension, symbol_type: str) -> ShaclNodeShape | None:
        """Retorna o ``ShaclNodeShape`` associado ao par ``(extension, symbol_type)``."""
        return self._shapes_by_key.get((extension, symbol_type))


def _matches_expected_type(value: Any, expected_type: str) -> bool:
    if expected_type == "str":
        return isinstance(value, str)
    if expected_type == "bool":
        return isinstance(value, bool)
    if expected_type == "int":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "float":
        return isinstance(value, float)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "list":
        return isinstance(value, list)
    if expected_type == "dict":
        return isinstance(value, dict)
    return False


class ShaclShapeValidator:
    """Validador estrutural SHACL-like com isolamento estrito de extensões (RC-M04, RC-I13)."""

    def __init__(self, registry: OntologyRegistry) -> None:
        self._registry = registry

    def validate_node(
        self,
        node: EpistemicNode,
        active_extensions: frozenset[RealityExtension],
        *,
        fail_closed: bool = True,
    ) -> ShaclValidationReport:
        """Valida um nó epistêmico contra extensão ativa, registro de símbolos e shape SHACL-like."""
        violations: list[str] = []

        if node.extension not in active_extensions:
            violations.append(
                f"Extensão {node.extension.value!r} do nó {node.node_id!r} não está ativa."
            )

        if not self._registry.is_extension_registered(node.extension):
            violations.append(
                f"Extensão {node.extension.value!r} não está registrada no OntologyRegistry."
            )
        elif not self._registry.is_symbol_allowed(
            node.extension, node.symbol_type, active_extensions
        ):
            owners = self._registry.find_symbol_owners(node.symbol_type)
            if owners:
                owner_names = ", ".join(ext.value for ext in owners)
                violations.append(
                    f"Vazamento de símbolo entre extensões detectado: {node.symbol_type!r} "
                    f"pertence a [{owner_names}], não a {node.extension.value!r}."
                )
            else:
                violations.append(
                    f"Símbolo {node.symbol_type!r} não registrado na extensão {node.extension.value!r}."
                )

        try:
            payload = loads_strict_json_object(
                node.payload_jcs, context=f"payload_jcs do nó {node.node_id!r}"
            )
        except ValueError as exc:
            violations.append(f"payload_jcs inválido no nó {node.node_id!r}: {exc}")
            payload = None

        if isinstance(payload, dict):
            declared_ext_ref = payload.get("$extension")
            if isinstance(declared_ext_ref, str):
                active_names = {ext.value for ext in active_extensions}
                if declared_ext_ref not in active_names:
                    violations.append(
                        f"Vazamento de extensão no payload do nó {node.node_id!r}: "
                        f"$extension={declared_ext_ref!r} não está ativa."
                    )

            shape = self._registry.get_shape(node.extension, node.symbol_type)
            if shape is not None:
                allowed_paths = {prop.path for prop in shape.properties}
                for prop in shape.properties:
                    present = prop.path in payload and payload[prop.path] is not None
                    count = 1 if present else 0
                    if count < prop.min_count:
                        violations.append(
                            f"Shape {shape.shape_id}: propriedade obrigatória "
                            f"{prop.path!r} ausente no nó {node.node_id!r}."
                        )
                        continue
                    if prop.max_count is not None and count > prop.max_count:
                        violations.append(
                            f"Shape {shape.shape_id}: propriedade {prop.path!r} "
                            f"excede max_count={prop.max_count}."
                        )
                    if not present:
                        continue

                    val = payload[prop.path]
                    if (
                        prop.required_extension is not None
                        and prop.required_extension not in active_extensions
                    ):
                        violations.append(
                            f"Shape {shape.shape_id}: propriedade {prop.path!r} exige extensão "
                            f"ativa {prop.required_extension.value!r}."
                        )
                    if prop.expected_type is not None and not _matches_expected_type(
                        val, prop.expected_type
                    ):
                        violations.append(
                            f"Shape {shape.shape_id}: propriedade {prop.path!r} espera tipo "
                            f"{prop.expected_type!r}, recebido {type(val).__name__}."
                        )
                    if prop.in_values is not None and val not in prop.in_values:
                        violations.append(
                            f"Shape {shape.shape_id}: valor {val!r} de {prop.path!r} "
                            f"fora do conjunto permitido {prop.in_values!r}."
                        )
                    if isinstance(val, (int, float)) and not isinstance(val, bool):
                        if not math.isfinite(float(val)):
                            violations.append(
                                f"Shape {shape.shape_id}: valor não finito {val!r} "
                                f"em {prop.path!r}."
                            )
                        if prop.min_inclusive is not None and val < prop.min_inclusive:
                            violations.append(
                                f"Shape {shape.shape_id}: valor {val!r} de {prop.path!r} "
                                f"< min_inclusive ({prop.min_inclusive})."
                            )
                        if prop.max_inclusive is not None and val > prop.max_inclusive:
                            violations.append(
                                f"Shape {shape.shape_id}: valor {val!r} de {prop.path!r} "
                                f"> max_inclusive ({prop.max_inclusive})."
                            )

                if shape.closed:
                    unexpected = sorted(set(payload.keys()) - allowed_paths)
                    if unexpected:
                        violations.append(
                            f"Shape fechado {shape.shape_id}: propriedades não declaradas "
                            f"{unexpected!r} no nó {node.node_id!r}."
                        )

        report = ShaclValidationReport(
            conforms=len(violations) == 0,
            violations=tuple(violations),
        )
        if fail_closed and not report.conforms:
            raise OntologyValidationError("; ".join(report.violations))
        return report


@dataclass(frozen=True)
class RealityIRGraph:
    """Grafo tipado Reality IR com canonicalização RFC 8785 JCS, PROV-DM e RO-Crate 1.3 (RC-M06, RC-I04, RC-I16)."""

    graph_id: str
    active_extensions: frozenset[RealityExtension]
    nodes: tuple[EpistemicNode, ...] = ()
    edges: tuple[RealityIREdge, ...] = ()
    agents: tuple[ProvenanceAgent, ...] = ()
    activities: tuple[ProvenanceActivity, ...] = ()
    created_at_utc: str = "1970-01-01T00:00:00Z"
    metadata_jcs: str = "{}"
    title: str = field(default="Reality IR Graph")

    def __post_init__(self) -> None:
        if not self.graph_id.strip():
            raise RealityCompilerError("graph_id não pode ser vazio.")
        for ext in self.active_extensions:
            if not isinstance(ext, RealityExtension):
                raise OntologyValidationError(f"Extensão ativa inválida no grafo: {ext!r}.")
        node_ids: set[str] = set()
        for node in self.nodes:
            if node.node_id in node_ids:
                raise RealityCompilerError(
                    f"node_id duplicado no RealityIRGraph: {node.node_id!r}."
                )
            if node.extension not in self.active_extensions:
                raise OntologyValidationError(
                    f"Nó {node.node_id!r} usa extensão não declarada no grafo: "
                    f"{node.extension.value!r}."
                )
            node_ids.add(node.node_id)
        for edge in self.edges:
            if edge.source_id not in node_ids or edge.target_id not in node_ids:
                raise RealityCompilerError(
                    f"Aresta ({edge.source_id!r} -> {edge.target_id!r}) referencia nó inexistente."
                )

    @property
    def canonical_digest_sha256(self) -> str:
        """Retorna o digest SHA-256 da representação canônica RFC 8785 JCS do grafo."""
        return sha256_jcs_digest(self.to_canonical_dict())

    def to_canonical_dict(self) -> dict[str, Any]:
        """Constrói o dicionário canônico determinístico independente da ordem de inserção."""
        sorted_extensions = sorted(ext.value for ext in self.active_extensions)
        sorted_nodes = [
            {
                "node_id": node.node_id,
                "category": node.category.value,
                "maturity": node.maturity.value,
                "extension": node.extension.value,
                "symbol_type": node.symbol_type,
                "origin": node.origin.value,
                "is_synthetic": node.is_synthetic,
                "source_id": node.source_id,
                "observation_digest_sha256": node.observation_digest_sha256,
                "payload": loads_strict_json_object(
                    node.payload_jcs, context=f"payload_jcs do nó {node.node_id!r}"
                ),
                "metadata": loads_strict_json_object(
                    node.metadata_jcs, context=f"metadata_jcs do nó {node.node_id!r}"
                ),
            }
            for node in sorted(self.nodes, key=lambda n: n.node_id)
        ]
        sorted_edges = [
            {
                "source_id": edge.source_id,
                "target_id": edge.target_id,
                "relation": edge.relation.value,
                "metadata": loads_strict_json_object(
                    edge.metadata_jcs,
                    context=f"metadata_jcs da aresta ({edge.source_id!r} -> {edge.target_id!r})",
                ),
            }
            for edge in sorted(
                self.edges,
                key=lambda e: (e.source_id, e.target_id, e.relation.value, e.metadata_jcs),
            )
        ]
        sorted_agents = [
            {
                "agent_id": agent.agent_id,
                "name": agent.name,
                "agent_type": agent.agent_type,
            }
            for agent in sorted(self.agents, key=lambda a: a.agent_id)
        ]
        sorted_activities = [
            {
                "activity_id": act.activity_id,
                "label": act.label,
                "started_at_utc": act.started_at_utc,
                "ended_at_utc": act.ended_at_utc,
                "agent_id": act.agent_id,
            }
            for act in sorted(self.activities, key=lambda a: a.activity_id)
        ]
        return {
            "schema": "RealityIR.v0.1",
            "graph_id": self.graph_id,
            "title": self.title,
            "created_at_utc": self.created_at_utc,
            "active_extensions": sorted_extensions,
            "nodes": sorted_nodes,
            "edges": sorted_edges,
            "agents": sorted_agents,
            "activities": sorted_activities,
            "metadata": loads_strict_json_object(
                self.metadata_jcs, context=f"metadata_jcs do grafo {self.graph_id!r}"
            ),
        }

    def to_canonical_jcs(self) -> str:
        """Serializa o grafo em JSON canônico RFC 8785 (JCS)."""
        return canonicalize_jcs(self.to_canonical_dict())

    def to_prov_dm(self) -> dict[str, Any]:
        """Exporta a proveniência do grafo no formato W3C PROV-DM."""
        graph_digest = self.canonical_digest_sha256
        graph_entity_id = f"rc:graph/{self.graph_id}"

        entities: dict[str, dict[str, Any]] = {
            graph_entity_id: {
                "prov:type": "rc:RealityIRGraph",
                "rc:graphId": self.graph_id,
                "rc:canonicalDigestSha256": graph_digest,
                "rc:activeExtensions": sorted(ext.value for ext in self.active_extensions),
            }
        }
        for node in sorted(self.nodes, key=lambda n: n.node_id):
            node_entity_id = f"rc:node/{node.node_id}"
            entities[node_entity_id] = {
                "prov:type": f"rc:{node.symbol_type}",
                "rc:epistemicCategory": node.category.value,
                "rc:epistemicMaturity": node.maturity.value,
                "rc:extension": node.extension.value,
                "rc:origin": node.origin.value,
                "rc:isSynthetic": node.is_synthetic,
                "rc:payloadDigestSha256": hashlib.sha256(
                    node.payload_jcs.encode("utf-8")
                ).hexdigest(),
                **(
                    {"rc:observationDigestSha256": node.observation_digest_sha256}
                    if node.observation_digest_sha256 is not None
                    else {}
                ),
            }

        activities: dict[str, dict[str, Any]] = {}
        default_activity_id = f"rc:activity/compile/{self.graph_id}"
        if self.activities:
            for act in sorted(self.activities, key=lambda a: a.activity_id):
                act_key = f"rc:activity/{act.activity_id}"
                activities[act_key] = {
                    "prov:label": act.label,
                    "prov:startTime": act.started_at_utc,
                    **({"prov:endTime": act.ended_at_utc} if act.ended_at_utc is not None else {}),
                }
            primary_activity_id = (
                f"rc:activity/{sorted(self.activities, key=lambda a: a.activity_id)[0].activity_id}"
            )
        else:
            activities[default_activity_id] = {
                "prov:label": f"Compile RealityIRGraph {self.graph_id}",
                "prov:startTime": self.created_at_utc,
                "prov:endTime": self.created_at_utc,
            }
            primary_activity_id = default_activity_id

        agents: dict[str, dict[str, Any]] = {}
        for agent in sorted(self.agents, key=lambda a: a.agent_id):
            agents[f"rc:agent/{agent.agent_id}"] = {
                "prov:type": f"prov:{agent.agent_type}",
                "prov:label": agent.name,
            }
        for node in sorted(self.nodes, key=lambda n: n.node_id):
            if node.source_id is not None:
                agent_key = f"rc:agent/{node.source_id}"
                if agent_key not in agents:
                    agents[agent_key] = {
                        "prov:type": "prov:SoftwareAgent",
                        "prov:label": node.source_id,
                    }
        if not agents:
            agents["rc:agent/reality-compiler"] = {
                "prov:type": "prov:SoftwareAgent",
                "prov:label": "Reality Compiler",
            }
        default_agent_id = sorted(agents.keys())[0]

        was_derived_from: dict[str, dict[str, str]] = {}
        for idx, edge in enumerate(
            sorted(self.edges, key=lambda e: (e.source_id, e.target_id, e.relation.value)),
            start=1,
        ):
            was_derived_from[f"_:wdf{idx}"] = {
                "prov:generatedEntity": f"rc:node/{edge.target_id}",
                "prov:usedEntity": f"rc:node/{edge.source_id}",
                "rc:relation": edge.relation.value,
            }

        was_generated_by: dict[str, dict[str, str]] = {
            "_:wgb_graph": {
                "prov:entity": graph_entity_id,
                "prov:activity": primary_activity_id,
            }
        }
        was_attributed_to: dict[str, dict[str, str]] = {
            "_:wat_graph": {
                "prov:entity": graph_entity_id,
                "prov:agent": default_agent_id,
            }
        }

        for idx, node in enumerate(sorted(self.nodes, key=lambda n: n.node_id), start=1):
            node_entity_id = f"rc:node/{node.node_id}"
            was_generated_by[f"_:wgb{idx}"] = {
                "prov:entity": node_entity_id,
                "prov:activity": primary_activity_id,
            }
            agent_ref = f"rc:agent/{node.source_id}" if node.source_id else default_agent_id
            was_attributed_to[f"_:wat{idx}"] = {
                "prov:entity": node_entity_id,
                "prov:agent": agent_ref,
            }

        return {
            "prefix": {
                "prov": "http://www.w3.org/ns/prov#",
                "rc": "https://arkhe.org/ns/reality-compiler#",
            },
            "entity": entities,
            "activity": activities,
            "agent": agents,
            "wasDerivedFrom": was_derived_from,
            "wasGeneratedBy": was_generated_by,
            "wasAttributedTo": was_attributed_to,
        }

    def to_ro_crate_1_3(self) -> dict[str, Any]:
        """Exporta o manifesto ``ro-crate-metadata.json`` conforme RO-Crate 1.3."""
        graph_digest = self.canonical_digest_sha256
        prov_dm = self.to_prov_dm()
        prov_digest = sha256_jcs_digest(prov_dm)
        sorted_nodes = sorted(self.nodes, key=lambda n: n.node_id)
        sorted_extensions = sorted(ext.value for ext in self.active_extensions)

        has_part: list[dict[str, str]] = [
            {"@id": "reality-ir.jcs.json"},
            {"@id": "provenance.prov.json"},
        ]
        has_part.extend({"@id": f"#node/{node.node_id}"} for node in sorted_nodes)

        graph_entries: list[dict[str, Any]] = [
            {
                "@id": "ro-crate-metadata.json",
                "@type": "CreativeWork",
                "conformsTo": {"@id": RO_CRATE_1_3_SPEC_URI},
                "about": {"@id": "./"},
            },
            {
                "@id": "./",
                "@type": "Dataset",
                "identifier": self.graph_id,
                "name": self.title,
                "datePublished": self.created_at_utc,
                "sha256": graph_digest,
                "conformsTo": [{"@id": ext_uri} for ext_uri in sorted_extensions],
                "hasPart": has_part,
            },
            {
                "@id": "reality-ir.jcs.json",
                "@type": "File",
                "name": "Canonical Reality IR (RFC 8785 JCS)",
                "encodingFormat": "application/json",
                "sha256": graph_digest,
            },
            {
                "@id": "provenance.prov.json",
                "@type": "File",
                "name": "W3C PROV-DM Provenance Graph",
                "encodingFormat": "application/json",
                "conformsTo": {"@id": PROV_DM_SPEC_URI},
                "sha256": prov_digest,
            },
        ]

        for node in sorted_nodes:
            node_payload_digest = hashlib.sha256(node.payload_jcs.encode("utf-8")).hexdigest()
            entry: dict[str, Any] = {
                "@id": f"#node/{node.node_id}",
                "@type": "CreativeWork",
                "identifier": node.node_id,
                "additionalType": f"{node.extension.value}#{node.symbol_type}",
                "epistemicCategory": node.category.value,
                "epistemicMaturity": node.maturity.value,
                "origin": node.origin.value,
                "isSynthetic": node.is_synthetic,
                "sha256": node_payload_digest,
            }
            if node.observation_digest_sha256 is not None:
                entry["observationDigestSha256"] = node.observation_digest_sha256
            if node.source_id is not None:
                entry["creator"] = {"@id": f"#agent/{node.source_id}"}
            graph_entries.append(entry)

        seen_agents: set[str] = set()
        for agent in sorted(self.agents, key=lambda a: a.agent_id):
            seen_agents.add(agent.agent_id)
            graph_entries.append(
                {
                    "@id": f"#agent/{agent.agent_id}",
                    "@type": "SoftwareApplication"
                    if agent.agent_type == "SoftwareAgent"
                    else "Person",
                    "name": agent.name,
                }
            )
        for node in sorted_nodes:
            if node.source_id is not None and node.source_id not in seen_agents:
                seen_agents.add(node.source_id)
                graph_entries.append(
                    {
                        "@id": f"#agent/{node.source_id}",
                        "@type": "SoftwareApplication",
                        "name": node.source_id,
                    }
                )

        return {
            "@context": RO_CRATE_1_3_CONTEXT,
            "@graph": graph_entries,
        }


# ---------------------------------------------------------------------------
# Extensão especializada: Nanofotônica Quântica Experimental (Loop DSqVlhPf-uU)
# Mapeamento fail-closed das 5 camadas epistêmicas para RealityIR.Physical /
# RealityIR.Quantum, EpistemicCategory e DataOrigin (RC-M03, RC-M04, RC-I01, RC-I13)
# ---------------------------------------------------------------------------

EXPERIMENTAL_NANOPHOTONICS_PROFILE_ID = "DSqVlhPf-uU.ExperimentalNanophotonics.v0.1"
EXPERIMENTAL_NANOPHOTONICS_SUPPORTED_EXTENSIONS: frozenset[RealityExtension] = frozenset(
    {
        RealityExtension.PHYSICAL,
        RealityExtension.QUANTUM,
    }
)
EXPERIMENTAL_NANOPHOTONICS_HARDWARE_RD_LOOP_ID = "MT50apLf6HA"
EXPERIMENTAL_NANOPHOTONICS_HARDWARE_RD_DOMAIN_H03 = "H03"
EXPERIMENTAL_NANOPHOTONICS_EXCLUDED_QUALIFICATION_SCOPES: frozenset[str] = frozenset(
    {
        EXPERIMENTAL_NANOPHOTONICS_HARDWARE_RD_LOOP_ID,
        "3GLRNV1z9q4",
    }
)
EXPERIMENTAL_NANOPHOTONICS_RAY_TRACING_TOKENS: frozenset[str] = frozenset(
    {
        "ray_tracing_ideal",
        "ray-tracing ideal",
        "ideal_ray_tracing",
        "zemax_ideal",
        "zemax",
    }
)
EXPERIMENTAL_NANOPHOTONICS_JOINT_PRODUCT_AXES: tuple[str, ...] = (
    "rate",
    "fidelity",
    "coupling",
)
EXPERIMENTAL_NANOPHOTONICS_QUBIT_SOURCE_CLASSIFICATIONS: frozenset[str] = frozenset(
    {
        "physical_photonic_qubit_source",
        "physical_qubit_source",
        "photonic_qubit_source",
    }
)
EXPERIMENTAL_NANOPHOTONICS_REGIME_INVARIANTS: frozenset[str] = frozenset(
    {
        "post_selected_regime_forbids_deterministic_scalable_generation",
        "optical_bench_only_forbids_quantum_gate_fidelity_measured",
        "ray_tracing_ideal_not_equal_bench_prism_dichroic",
        "hardware_rd_h03_boundary_requires_mt50aplf6ha_without_pv_qualification",
        "qubit_source_requires_simultaneous_rate_fidelity_coupling_joint_product",
    }
)


@dataclass(frozen=True)
class ExperimentalRegimeLocks:
    """Travas epistêmicas de regime e fronteira sincronizadas com ARKHE-EXP-NANOPHOTONICS-DEVICES-CONTRACT-v0.1."""

    post_selected_regime: bool = False
    deterministic_scalable_generation: bool = False
    optical_bench_only: bool = False
    quantum_gate_fidelity_measured: bool = False
    ray_tracing_ideal: bool = False
    bench_measurement_claimed: bool = False
    hardware_rd_loop_id: str | None = None
    hardware_rd_domain: str | None = None
    h03_pv_module_qualified: bool = False
    physical_photonic_qubit_source: bool = False
    joint_product_rate: float | None = None
    joint_product_fidelity: float | None = None
    joint_product_coupling: float | None = None
    single_axis_optimization_claimed: bool = False


class ExperimentalEvidenceTier(str, Enum):
    """As 5 camadas epistêmicas canônicas do loop ``DSqVlhPf-uU`` (Nanofotônica Quântica Experimental)."""

    LITERATURE_REVIEW = "literature_review"
    NUMERICAL_SIMULATION_FEM = "numerical_simulation_fem"
    TEST_SUBSTRATE_CHARACTERIZATION = "test_substrate_characterization"
    FABRICATED_DEVICE_CLASSICAL = "fabricated_device_classical"
    FABRICATED_DEVICE_QUANTUM = "fabricated_device_quantum"


@dataclass(frozen=True)
class ExperimentalTierMappingSpec:
    """Contrato imutável de mapeamento fail-closed para uma camada de ``ExperimentalEvidenceTier``."""

    tier: ExperimentalEvidenceTier
    epistemic_rank: int
    allowed_categories: frozenset[EpistemicCategory]
    allowed_origins: frozenset[DataOrigin]
    allowed_extensions: frozenset[RealityExtension]
    requires_synthetic: bool
    forbids_synthetic: bool
    requires_observation_record: bool
    canonical_symbols: frozenset[str]


EXPERIMENTAL_NANOPHOTONICS_TIER_SPECS: Mapping[
    ExperimentalEvidenceTier, ExperimentalTierMappingSpec
] = {
    ExperimentalEvidenceTier.LITERATURE_REVIEW: ExperimentalTierMappingSpec(
        tier=ExperimentalEvidenceTier.LITERATURE_REVIEW,
        epistemic_rank=1,
        allowed_categories=frozenset(
            {
                EpistemicCategory.ASSUMPTION,
                EpistemicCategory.HYPOTHESIS,
                EpistemicCategory.INFERENCE,
                EpistemicCategory.MODEL,
            }
        ),
        allowed_origins=frozenset(
            {
                DataOrigin.THEORETICAL,
                DataOrigin.DERIVED,
            }
        ),
        allowed_extensions=frozenset(
            {
                RealityExtension.PHYSICAL,
                RealityExtension.QUANTUM,
            }
        ),
        requires_synthetic=False,
        forbids_synthetic=False,
        requires_observation_record=False,
        canonical_symbols=frozenset(
            {
                "NanophotonicLiteratureClaim",
                "NanophotonicQuantumLiteratureClaim",
            }
        ),
    ),
    ExperimentalEvidenceTier.NUMERICAL_SIMULATION_FEM: ExperimentalTierMappingSpec(
        tier=ExperimentalEvidenceTier.NUMERICAL_SIMULATION_FEM,
        epistemic_rank=2,
        allowed_categories=frozenset(
            {
                EpistemicCategory.MODEL,
                EpistemicCategory.PREDICTION,
                EpistemicCategory.HYPOTHESIS,
            }
        ),
        allowed_origins=frozenset(
            {
                DataOrigin.SIMULATION,
                DataOrigin.SYNTHETIC,
            }
        ),
        allowed_extensions=frozenset(
            {
                RealityExtension.PHYSICAL,
                RealityExtension.QUANTUM,
            }
        ),
        requires_synthetic=True,
        forbids_synthetic=False,
        requires_observation_record=False,
        canonical_symbols=frozenset(
            {
                "NanophotonicFemSimulation",
                "NanophotonicQuantumSimulation",
            }
        ),
    ),
    ExperimentalEvidenceTier.TEST_SUBSTRATE_CHARACTERIZATION: ExperimentalTierMappingSpec(
        tier=ExperimentalEvidenceTier.TEST_SUBSTRATE_CHARACTERIZATION,
        epistemic_rank=3,
        allowed_categories=frozenset(
            {
                EpistemicCategory.OBSERVATION,
                EpistemicCategory.INTERVENTION,
                EpistemicCategory.INFERENCE,
            }
        ),
        allowed_origins=frozenset(
            {
                DataOrigin.SENSOR,
                DataOrigin.EXPERIMENT,
            }
        ),
        allowed_extensions=frozenset({RealityExtension.PHYSICAL}),
        requires_synthetic=False,
        forbids_synthetic=True,
        requires_observation_record=True,
        canonical_symbols=frozenset({"NanophotonicTestSubstrateMeasurement"}),
    ),
    ExperimentalEvidenceTier.FABRICATED_DEVICE_CLASSICAL: ExperimentalTierMappingSpec(
        tier=ExperimentalEvidenceTier.FABRICATED_DEVICE_CLASSICAL,
        epistemic_rank=4,
        allowed_categories=frozenset(
            {
                EpistemicCategory.OBSERVATION,
                EpistemicCategory.EVIDENCE,
                EpistemicCategory.INTERVENTION,
            }
        ),
        allowed_origins=frozenset(
            {
                DataOrigin.EXPERIMENT,
                DataOrigin.SENSOR,
            }
        ),
        allowed_extensions=frozenset({RealityExtension.PHYSICAL}),
        requires_synthetic=False,
        forbids_synthetic=True,
        requires_observation_record=True,
        canonical_symbols=frozenset({"NanophotonicFabricatedDeviceMeasurement"}),
    ),
    ExperimentalEvidenceTier.FABRICATED_DEVICE_QUANTUM: ExperimentalTierMappingSpec(
        tier=ExperimentalEvidenceTier.FABRICATED_DEVICE_QUANTUM,
        epistemic_rank=5,
        allowed_categories=frozenset(
            {
                EpistemicCategory.OBSERVATION,
                EpistemicCategory.EVIDENCE,
                EpistemicCategory.INTERVENTION,
            }
        ),
        allowed_origins=frozenset(
            {
                DataOrigin.EXPERIMENT,
                DataOrigin.SENSOR,
            }
        ),
        allowed_extensions=frozenset({RealityExtension.QUANTUM}),
        requires_synthetic=False,
        forbids_synthetic=True,
        requires_observation_record=True,
        canonical_symbols=frozenset({"NanophotonicQuantumDeviceMeasurement"}),
    ),
}

_NANOPHOTONICS_SYMBOL_TO_TIER: Mapping[str, ExperimentalEvidenceTier] = {
    symbol: tier
    for tier, spec in EXPERIMENTAL_NANOPHOTONICS_TIER_SPECS.items()
    for symbol in spec.canonical_symbols
}


def _coerce_experimental_tier(
    value: ExperimentalEvidenceTier | str,
) -> ExperimentalEvidenceTier:
    if isinstance(value, ExperimentalEvidenceTier):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        try:
            return ExperimentalEvidenceTier(normalized)
        except ValueError as exc:
            raise EpistemicLaunderingError(
                f"Camada epistêmica experimental desconhecida: {value!r}."
            ) from exc
    raise EpistemicLaunderingError(
        f"Tipo inválido para ExperimentalEvidenceTier: {type(value).__name__}."
    )


def _coerce_optional_bool(value: Any, field_name: str) -> bool | None:
    if value is None:
        return None
    if not isinstance(value, bool):
        raise EpistemicLaunderingError(
            f"Campo booleano {field_name!r} inválido: esperado bool ou None, recebido {type(value).__name__}."
        )
    return value


def _coerce_optional_str(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise EpistemicLaunderingError(
            f"Campo textual {field_name!r} inválido: esperado str não vazia ou None, recebido {value!r}."
        )
    return value.strip()


def _coerce_optional_float(value: Any, field_name: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EpistemicLaunderingError(
            f"Eixo numérico {field_name!r} inválido: esperado número finito ou None, "
            f"recebido {type(value).__name__}."
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise EpistemicLaunderingError(
            f"Eixo numérico {field_name!r} não-finito inválido: {value!r}."
        )
    return numeric


def _merge_float_axis(
    explicit: float | None,
    metadata: Mapping[str, Any] | None,
    payload: Mapping[str, Any] | None,
    *keys: str,
    axis_name: str,
    field_name: str,
) -> float | None:
    resolved_explicit = _coerce_optional_float(explicit, field_name)
    candidates: list[float] = []
    if resolved_explicit is not None:
        candidates.append(resolved_explicit)

    for container_name, container in (("metadata", metadata), ("payload", payload)):
        if container is None:
            continue
        for key in keys:
            if key in container and container[key] is not None:
                candidates.append(
                    _coerce_optional_float(container[key], f"{container_name}[{key!r}]")  # type: ignore[arg-type]
                )
        nested = container.get("joint_product")
        if nested is not None:
            if not isinstance(nested, Mapping):
                raise EpistemicLaunderingError(
                    f"{container_name}['joint_product'] deve ser um mapeamento; "
                    f"recebido {type(nested).__name__}."
                )
            if axis_name in nested and nested[axis_name] is not None:
                candidates.append(
                    _coerce_optional_float(
                        nested[axis_name], f"{container_name}['joint_product'][{axis_name!r}]"
                    )  # type: ignore[arg-type]
                )

    if not candidates:
        return None
    first = candidates[0]
    for other in candidates[1:]:
        if not math.isclose(first, other, rel_tol=0.0, abs_tol=1e-12):
            raise EpistemicLaunderingError(
                f"Conflito de valores para eixo de produto conjunto {field_name!r}: "
                f"{first!r} vs {other!r}."
            )
    return first


def _detect_qubit_source_classification(
    explicit: bool | None,
    metadata: Mapping[str, Any] | None,
    payload: Mapping[str, Any] | None,
) -> bool:
    resolved_explicit = _coerce_optional_bool(explicit, "physical_photonic_qubit_source")
    inferred_true = False
    for container_name, container in (("metadata", metadata), ("payload", payload)):
        if container is None:
            continue
        if "physical_photonic_qubit_source" in container:
            flag = _coerce_optional_bool(
                container["physical_photonic_qubit_source"],
                f"{container_name}['physical_photonic_qubit_source']",
            )
            if flag is True:
                inferred_true = True
            elif flag is False and resolved_explicit is True:
                raise EpistemicLaunderingError(
                    f"Conflito entre physical_photonic_qubit_source=True e "
                    f"{container_name}['physical_photonic_qubit_source']=False."
                )
        for cls_key in ("qubit_source_classification", "source_class", "device_class"):
            cls_val = container.get(cls_key)
            if isinstance(cls_val, str) and (
                cls_val.strip().lower() in EXPERIMENTAL_NANOPHOTONICS_QUBIT_SOURCE_CLASSIFICATIONS
            ):
                inferred_true = True

    if resolved_explicit is False and inferred_true:
        raise EpistemicLaunderingError(
            "Conflito de classificação: physical_photonic_qubit_source=False mas payload/metadata "
            "declara fonte de qubit físico/fotônico."
        )
    return bool(resolved_explicit) or inferred_true


def _detect_single_axis_optimization(
    explicit: bool | None,
    metadata: Mapping[str, Any] | None,
    payload: Mapping[str, Any] | None,
) -> bool:
    resolved_explicit = _coerce_optional_bool(explicit, "single_axis_optimization_claimed")
    inferred_true = False
    for container_name, container in (("metadata", metadata), ("payload", payload)):
        if container is None:
            continue
        for key in (
            "single_axis_optimization_claimed",
            "single_axis_optimization",
            "unidimensional_optimization",
        ):
            if key in container:
                flag = _coerce_optional_bool(container[key], f"{container_name}[{key!r}]")
                if flag is True:
                    inferred_true = True
                elif flag is False and resolved_explicit is True:
                    raise EpistemicLaunderingError(
                        f"Conflito entre single_axis_optimization_claimed=True e "
                        f"{container_name}[{key!r}]=False."
                    )
        opt_mode = container.get("optimization_mode")
        if isinstance(opt_mode, str) and opt_mode.strip().lower() in {
            "single_axis",
            "unidimensional",
            "one_axis",
        }:
            inferred_true = True

    if resolved_explicit is False and inferred_true:
        raise EpistemicLaunderingError(
            "Conflito: single_axis_optimization_claimed=False mas payload/metadata declara "
            "otimização unidimensional."
        )
    return bool(resolved_explicit) or inferred_true


def _mapping_indicates_ray_tracing_ideal(value: Any) -> bool:
    if isinstance(value, Mapping):
        for key, item in value.items():
            key_norm = str(key).strip().lower()
            if (
                key_norm
                in {
                    "ray_tracing_ideal",
                    "ideal_ray_tracing",
                    "ray_tracing_ideal_promoted_as_bench",
                    "promoted_as_bench_measurement",
                }
                and item is True
            ):
                return True
            if _mapping_indicates_ray_tracing_ideal(item):
                return True
        return False
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_mapping_indicates_ray_tracing_ideal(item) for item in value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        return any(token in lowered for token in EXPERIMENTAL_NANOPHOTONICS_RAY_TRACING_TOKENS)
    return False


def _merge_bool_lock(
    explicit: bool | None,
    metadata: Mapping[str, Any] | None,
    *meta_keys: str,
    field_name: str,
) -> bool | None:
    resolved_explicit = _coerce_optional_bool(explicit, field_name)
    meta_val: bool | None = None
    if metadata is not None:
        for key in meta_keys:
            if key in metadata:
                candidate = _coerce_optional_bool(metadata[key], f"metadata[{key!r}]")
                if meta_val is not None and candidate is not None and candidate is not meta_val:
                    raise EpistemicLaunderingError(
                        f"Conflito de metadados para trava {field_name!r} entre aliases {meta_keys}."
                    )
                if candidate is not None:
                    meta_val = candidate
    if resolved_explicit is not None and meta_val is not None and resolved_explicit is not meta_val:
        raise EpistemicLaunderingError(
            f"Conflito entre parâmetro {field_name}={resolved_explicit!r} e metadata={meta_val!r}."
        )
    return resolved_explicit if resolved_explicit is not None else meta_val


def _merge_str_lock(
    explicit: str | None,
    metadata: Mapping[str, Any] | None,
    meta_key: str,
    field_name: str,
) -> str | None:
    resolved_explicit = _coerce_optional_str(explicit, field_name)
    meta_val: str | None = None
    if metadata is not None and meta_key in metadata:
        meta_val = _coerce_optional_str(metadata[meta_key], f"metadata[{meta_key!r}]")
    if resolved_explicit is not None and meta_val is not None and resolved_explicit != meta_val:
        raise EpistemicLaunderingError(
            f"Conflito entre parâmetro {field_name}={resolved_explicit!r} e metadata[{meta_key!r}]={meta_val!r}."
        )
    return resolved_explicit if resolved_explicit is not None else meta_val


def _extract_regime_locks(
    *,
    payload: Mapping[str, Any] | None,
    metadata: Mapping[str, Any] | None,
    tier: ExperimentalEvidenceTier | None,
    category: EpistemicCategory | None,
    origin: DataOrigin | None,
    post_selected_regime: bool | None = None,
    deterministic_scalable_generation: bool | None = None,
    optical_bench_only: bool | None = None,
    quantum_gate_fidelity_measured: bool | None = None,
    ray_tracing_ideal: bool | None = None,
    hardware_rd_loop_id: str | None = None,
    hardware_rd_domain: str | None = None,
    h03_pv_module_qualified: bool | None = None,
    physical_photonic_qubit_source: bool | None = None,
    joint_product_rate: float | None = None,
    joint_product_fidelity: float | None = None,
    joint_product_coupling: float | None = None,
    single_axis_optimization_claimed: bool | None = None,
) -> ExperimentalRegimeLocks:
    post_selected = _merge_bool_lock(
        post_selected_regime,
        metadata,
        "post_selected_regime",
        "postselected_state",
        field_name="post_selected_regime",
    )
    deterministic = _merge_bool_lock(
        deterministic_scalable_generation,
        metadata,
        "deterministic_scalable_generation",
        field_name="deterministic_scalable_generation",
    )
    bench_only = _merge_bool_lock(
        optical_bench_only,
        metadata,
        "optical_bench_only",
        field_name="optical_bench_only",
    )
    q_gate_fidelity = _merge_bool_lock(
        quantum_gate_fidelity_measured,
        metadata,
        "quantum_gate_fidelity_measured",
        "ion_atom_gate_fidelity_measured",
        field_name="quantum_gate_fidelity_measured",
    )
    ray_tracing_flag = _merge_bool_lock(
        ray_tracing_ideal,
        metadata,
        "ray_tracing_ideal",
        field_name="ray_tracing_ideal",
    )
    promoted_bench_flag = _merge_bool_lock(
        None,
        metadata,
        "promoted_as_bench_measurement",
        "ray_tracing_ideal_promoted_as_bench",
        "bench_measurement_claimed",
        field_name="bench_measurement_claimed",
    )
    loop_id = _merge_str_lock(
        hardware_rd_loop_id,
        metadata,
        "hardware_rd_loop_id",
        field_name="hardware_rd_loop_id",
    )
    domain = _merge_str_lock(
        hardware_rd_domain,
        metadata,
        "hardware_rd_domain",
        field_name="hardware_rd_domain",
    )
    h03_qualified = _merge_bool_lock(
        h03_pv_module_qualified,
        metadata,
        "h03_pv_module_qualified",
        field_name="h03_pv_module_qualified",
    )
    is_qubit_source = _detect_qubit_source_classification(
        physical_photonic_qubit_source,
        metadata,
        payload,
    )
    resolved_rate = _merge_float_axis(
        joint_product_rate,
        metadata,
        payload,
        "joint_product_rate",
        "rate",
        "emission_rate_hz",
        "generation_rate_hz",
        axis_name="rate",
        field_name="joint_product_rate",
    )
    resolved_fidelity = _merge_float_axis(
        joint_product_fidelity,
        metadata,
        payload,
        "joint_product_fidelity",
        "fidelity",
        "state_fidelity",
        axis_name="fidelity",
        field_name="joint_product_fidelity",
    )
    resolved_coupling = _merge_float_axis(
        joint_product_coupling,
        metadata,
        payload,
        "joint_product_coupling",
        "coupling",
        "coupling_efficiency",
        axis_name="coupling",
        field_name="joint_product_coupling",
    )
    single_axis_claimed = _detect_single_axis_optimization(
        single_axis_optimization_claimed,
        metadata,
        payload,
    )

    inferred_ray_tracing = _mapping_indicates_ray_tracing_ideal(
        payload
    ) or _mapping_indicates_ray_tracing_ideal(metadata)
    effective_ray_tracing = bool(ray_tracing_flag) or inferred_ray_tracing

    empirical_tiers = {
        ExperimentalEvidenceTier.TEST_SUBSTRATE_CHARACTERIZATION,
        ExperimentalEvidenceTier.FABRICATED_DEVICE_CLASSICAL,
        ExperimentalEvidenceTier.FABRICATED_DEVICE_QUANTUM,
    }
    inferred_bench_claim = (
        bool(promoted_bench_flag)
        or (tier in empirical_tiers)
        or (category in {EpistemicCategory.OBSERVATION, EpistemicCategory.EVIDENCE})
        or (origin in {DataOrigin.EXPERIMENT, DataOrigin.SENSOR})
    )

    return ExperimentalRegimeLocks(
        post_selected_regime=bool(post_selected),
        deterministic_scalable_generation=bool(deterministic),
        optical_bench_only=bool(bench_only),
        quantum_gate_fidelity_measured=bool(q_gate_fidelity),
        ray_tracing_ideal=effective_ray_tracing,
        bench_measurement_claimed=inferred_bench_claim,
        hardware_rd_loop_id=loop_id,
        hardware_rd_domain=domain,
        h03_pv_module_qualified=bool(h03_qualified),
        physical_photonic_qubit_source=is_qubit_source,
        joint_product_rate=resolved_rate,
        joint_product_fidelity=resolved_fidelity,
        joint_product_coupling=resolved_coupling,
        single_axis_optimization_claimed=single_axis_claimed,
    )


def _build_nanophotonics_ontology_catalog() -> tuple[
    dict[RealityExtension, tuple[str, ...]],
    dict[RealityExtension, tuple[ShaclNodeShape, ...]],
]:
    joint_product_optional_properties: tuple[ShaclPropertyConstraint, ...] = (
        ShaclPropertyConstraint(
            path="qubit_source_classification", expected_type="str", min_count=0, max_count=1
        ),
        ShaclPropertyConstraint(
            path="physical_photonic_qubit_source", expected_type="bool", min_count=0, max_count=1
        ),
        ShaclPropertyConstraint(path="rate", expected_type="number", min_count=0, max_count=1),
        ShaclPropertyConstraint(path="fidelity", expected_type="number", min_count=0, max_count=1),
        ShaclPropertyConstraint(path="coupling", expected_type="number", min_count=0, max_count=1),
        ShaclPropertyConstraint(
            path="joint_product", expected_type="dict", min_count=0, max_count=1
        ),
        ShaclPropertyConstraint(
            path="single_axis_optimization", expected_type="bool", min_count=0, max_count=1
        ),
    )
    symbols: dict[RealityExtension, tuple[str, ...]] = {
        RealityExtension.PHYSICAL: (
            "NanophotonicLiteratureClaim",
            "NanophotonicFemSimulation",
            "NanophotonicTestSubstrateMeasurement",
            "NanophotonicFabricatedDeviceMeasurement",
        ),
        RealityExtension.QUANTUM: (
            "NanophotonicQuantumLiteratureClaim",
            "NanophotonicQuantumSimulation",
            "NanophotonicQuantumDeviceMeasurement",
        ),
    }
    shapes: dict[RealityExtension, tuple[ShaclNodeShape, ...]] = {
        RealityExtension.PHYSICAL: (
            ShaclNodeShape(
                shape_id="rc:shape:exp_qnp:physical:NanophotonicLiteratureClaim",
                extension=RealityExtension.PHYSICAL,
                target_symbol_type="NanophotonicLiteratureClaim",
                properties=(
                    ShaclPropertyConstraint(
                        path="doi_or_ref", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="metric_name", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="reported_value", expected_type="number", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="unit", expected_type="str", min_count=1, max_count=1
                    ),
                ),
                closed=True,
            ),
            ShaclNodeShape(
                shape_id="rc:shape:exp_qnp:physical:NanophotonicFemSimulation",
                extension=RealityExtension.PHYSICAL,
                target_symbol_type="NanophotonicFemSimulation",
                properties=(
                    ShaclPropertyConstraint(
                        path="solver", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="mesh_ref", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="metric_name", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="simulated_value", expected_type="number", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="unit", expected_type="str", min_count=1, max_count=1
                    ),
                ),
                closed=True,
            ),
            ShaclNodeShape(
                shape_id="rc:shape:exp_qnp:physical:NanophotonicTestSubstrateMeasurement",
                extension=RealityExtension.PHYSICAL,
                target_symbol_type="NanophotonicTestSubstrateMeasurement",
                properties=(
                    ShaclPropertyConstraint(
                        path="substrate_lot_id", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="metric_name", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="value", expected_type="number", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="uncertainty",
                        expected_type="number",
                        min_count=1,
                        max_count=1,
                        min_inclusive=0.0,
                    ),
                    ShaclPropertyConstraint(
                        path="unit", expected_type="str", min_count=1, max_count=1
                    ),
                ),
                closed=True,
            ),
            ShaclNodeShape(
                shape_id="rc:shape:exp_qnp:physical:NanophotonicFabricatedDeviceMeasurement",
                extension=RealityExtension.PHYSICAL,
                target_symbol_type="NanophotonicFabricatedDeviceMeasurement",
                properties=(
                    ShaclPropertyConstraint(
                        path="device_id", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="wafer_run_id", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="metric_name", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="value", expected_type="number", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="uncertainty",
                        expected_type="number",
                        min_count=1,
                        max_count=1,
                        min_inclusive=0.0,
                    ),
                    ShaclPropertyConstraint(
                        path="unit", expected_type="str", min_count=1, max_count=1
                    ),
                    *joint_product_optional_properties,
                ),
                closed=True,
            ),
        ),
        RealityExtension.QUANTUM: (
            ShaclNodeShape(
                shape_id="rc:shape:exp_qnp:quantum:NanophotonicQuantumLiteratureClaim",
                extension=RealityExtension.QUANTUM,
                target_symbol_type="NanophotonicQuantumLiteratureClaim",
                properties=(
                    ShaclPropertyConstraint(
                        path="doi_or_ref", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="observable", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="reported_value", expected_type="number", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="unit", expected_type="str", min_count=1, max_count=1
                    ),
                ),
                closed=True,
            ),
            ShaclNodeShape(
                shape_id="rc:shape:exp_qnp:quantum:NanophotonicQuantumSimulation",
                extension=RealityExtension.QUANTUM,
                target_symbol_type="NanophotonicQuantumSimulation",
                properties=(
                    ShaclPropertyConstraint(
                        path="solver", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="hilbert_dim",
                        expected_type="int",
                        min_count=1,
                        max_count=1,
                        min_inclusive=2,
                    ),
                    ShaclPropertyConstraint(
                        path="observable", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="simulated_value", expected_type="number", min_count=1, max_count=1
                    ),
                ),
                closed=True,
            ),
            ShaclNodeShape(
                shape_id="rc:shape:exp_qnp:quantum:NanophotonicQuantumDeviceMeasurement",
                extension=RealityExtension.QUANTUM,
                target_symbol_type="NanophotonicQuantumDeviceMeasurement",
                properties=(
                    ShaclPropertyConstraint(
                        path="device_id", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="wafer_run_id", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="observable", expected_type="str", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="value", expected_type="number", min_count=1, max_count=1
                    ),
                    ShaclPropertyConstraint(
                        path="uncertainty",
                        expected_type="number",
                        min_count=1,
                        max_count=1,
                        min_inclusive=0.0,
                    ),
                    ShaclPropertyConstraint(
                        path="unit", expected_type="str", min_count=1, max_count=1
                    ),
                    *joint_product_optional_properties,
                ),
                closed=True,
            ),
        ),
    }
    return symbols, shapes


@runtime_checkable
class ExperimentalNanophotonicsProfileProtocol(Protocol):
    """Protocolo do perfil especializado de Nanofotônica Quântica Experimental (``DSqVlhPf-uU``)."""

    @property
    def profile_id(self) -> str: ...

    @property
    def supported_extensions(self) -> frozenset[RealityExtension]: ...

    @property
    def regime_invariants(self) -> frozenset[str]: ...

    def get_tier_spec(
        self, tier: ExperimentalEvidenceTier | str
    ) -> ExperimentalTierMappingSpec: ...

    def register_ontology(self, registry: OntologyRegistry) -> None: ...

    def validate_regime_locks(
        self,
        locks: ExperimentalRegimeLocks,
        *,
        tier: ExperimentalEvidenceTier | str | None = None,
        category: EpistemicCategory | str | None = None,
        origin: DataOrigin | str | None = None,
    ) -> None: ...

    def parse_node(
        self,
        *,
        node_id: str,
        tier: ExperimentalEvidenceTier | str,
        category: EpistemicCategory | str,
        maturity: EpistemicMaturity | str,
        extension: RealityExtension | str,
        symbol_type: str,
        payload: Mapping[str, Any],
        origin: DataOrigin | str,
        is_synthetic: bool | None = None,
        source_tier: ExperimentalEvidenceTier | str | None = None,
        source_category: EpistemicCategory | str | None = None,
        source_id: str | None = None,
        observation_record: RawObservationRecord | None = None,
        metadata: Mapping[str, Any] | None = None,
        post_selected_regime: bool | None = None,
        deterministic_scalable_generation: bool | None = None,
        optical_bench_only: bool | None = None,
        quantum_gate_fidelity_measured: bool | None = None,
        ray_tracing_ideal: bool | None = None,
        hardware_rd_loop_id: str | None = None,
        hardware_rd_domain: str | None = None,
        h03_pv_module_qualified: bool | None = None,
        physical_photonic_qubit_source: bool | None = None,
        joint_product_rate: float | None = None,
        joint_product_fidelity: float | None = None,
        joint_product_coupling: float | None = None,
        single_axis_optimization_claimed: bool | None = None,
    ) -> EpistemicNode: ...

    def promote_node(
        self,
        node: EpistemicNode,
        target_category: EpistemicCategory | str,
        *,
        target_tier: ExperimentalEvidenceTier | str | None = None,
        target_maturity: EpistemicMaturity | str | None = None,
    ) -> EpistemicNode: ...


class ExperimentalNanophotonicsProfile:
    """Extensão especializada fail-closed para o loop ``DSqVlhPf-uU`` sobre ``EpistemicParser``.

    Mapeia as 5 camadas epistêmicas de ``ExperimentalEvidenceTier`` para ``EpistemicCategory``,
    ``DataOrigin`` e ``RealityIR.Physical`` / ``RealityIR.Quantum``, bloqueando *epistemic
    laundering* entre revisão de literatura, simulação numérica (FEM), substrato de teste e
    dispositivo fabricado (caracterização clássica e quântica).
    """

    def __init__(self, parser: EpistemicParser | None = None) -> None:
        self._parser = parser if parser is not None else EpistemicParser()

    @property
    def profile_id(self) -> str:
        """Identificador normativo imutável do perfil."""
        return EXPERIMENTAL_NANOPHOTONICS_PROFILE_ID

    @property
    def supported_extensions(self) -> frozenset[RealityExtension]:
        """Extensões ontológicas permitidas pelo perfil (``RealityIR.Physical`` e ``RealityIR.Quantum``)."""
        return EXPERIMENTAL_NANOPHOTONICS_SUPPORTED_EXTENSIONS

    @property
    def regime_invariants(self) -> frozenset[str]:
        """Conjunto canônico de invariantes de regime/fronteira do contrato v0.1."""
        return EXPERIMENTAL_NANOPHOTONICS_REGIME_INVARIANTS

    def validate_regime_locks(
        self,
        locks: ExperimentalRegimeLocks,
        *,
        tier: ExperimentalEvidenceTier | str | None = None,
        category: EpistemicCategory | str | None = None,
        origin: DataOrigin | str | None = None,
    ) -> None:
        """Valida travas fail-closed de regime e fronteira sincronizadas com o contrato v0.1."""
        if not isinstance(locks, ExperimentalRegimeLocks):
            raise EpistemicLaunderingError(
                f"locks deve ser ExperimentalRegimeLocks; recebido {type(locks).__name__}."
            )

        resolved_tier = _coerce_experimental_tier(tier) if tier is not None else None
        resolved_category = _coerce_category(category) if category is not None else None
        resolved_origin = _coerce_origin(origin)[0] if origin is not None else None

        for bool_field in (
            "post_selected_regime",
            "deterministic_scalable_generation",
            "optical_bench_only",
            "quantum_gate_fidelity_measured",
            "ray_tracing_ideal",
            "bench_measurement_claimed",
            "h03_pv_module_qualified",
            "physical_photonic_qubit_source",
            "single_axis_optimization_claimed",
        ):
            _coerce_optional_bool(getattr(locks, bool_field), bool_field)

        validated_rate = _coerce_optional_float(locks.joint_product_rate, "joint_product_rate")
        validated_fidelity = _coerce_optional_float(
            locks.joint_product_fidelity, "joint_product_fidelity"
        )
        validated_coupling = _coerce_optional_float(
            locks.joint_product_coupling, "joint_product_coupling"
        )

        if validated_rate is not None and validated_rate <= 0.0:
            raise EpistemicLaunderingError(
                f"Bloqueio de produto conjunto: joint_product_rate deve ser > 0; recebido {validated_rate!r}."
            )
        if validated_fidelity is not None and not (0.0 < validated_fidelity <= 1.0):
            raise EpistemicLaunderingError(
                "Bloqueio de produto conjunto: joint_product_fidelity deve estar em (0, 1]; "
                f"recebido {validated_fidelity!r}."
            )
        if validated_coupling is not None and not (0.0 < validated_coupling <= 1.0):
            raise EpistemicLaunderingError(
                "Bloqueio de produto conjunto: joint_product_coupling deve estar em (0, 1]; "
                f"recebido {validated_coupling!r}."
            )

        if locks.single_axis_optimization_claimed:
            raise EpistemicLaunderingError(
                "Bloqueio anti-laundering (Rodada 6): otimização unidimensional é proibida; "
                "fonte de qubit físico/fotônico exige produto conjunto simultâneo "
                "(taxa, fidelidade e acoplamento)."
            )

        if locks.physical_photonic_qubit_source:
            missing_axes = [
                axis_name
                for axis_name, axis_val in (
                    ("rate", validated_rate),
                    ("fidelity", validated_fidelity),
                    ("coupling", validated_coupling),
                )
                if axis_val is None
            ]
            if missing_axes:
                raise EpistemicLaunderingError(
                    "Bloqueio anti-laundering (Rodada 6 — produto conjunto incompleto): "
                    "payload classificado como fonte de qubit físico/fotônico exige declaração "
                    f"simultânea de taxa (rate), fidelidade (fidelity) e acoplamento (coupling); "
                    f"eixo(s) ausente(s): {missing_axes}."
                )

        if locks.post_selected_regime and locks.deterministic_scalable_generation:
            raise EpistemicLaunderingError(
                "Bloqueio anti-laundering (Frente 7): post_selected_regime=True é incompatível "
                "com deterministic_scalable_generation=True."
            )

        if locks.optical_bench_only and locks.quantum_gate_fidelity_measured:
            raise EpistemicLaunderingError(
                "Bloqueio anti-laundering (Frente 8): optical_bench_only=True é incompatível "
                "com quantum_gate_fidelity_measured=True."
            )

        if locks.ray_tracing_ideal:
            empirical_tiers = {
                ExperimentalEvidenceTier.TEST_SUBSTRATE_CHARACTERIZATION,
                ExperimentalEvidenceTier.FABRICATED_DEVICE_CLASSICAL,
                ExperimentalEvidenceTier.FABRICATED_DEVICE_QUANTUM,
            }
            if (
                locks.bench_measurement_claimed
                or resolved_tier in empirical_tiers
                or resolved_category in {EpistemicCategory.OBSERVATION, EpistemicCategory.EVIDENCE}
                or resolved_origin in {DataOrigin.EXPERIMENT, DataOrigin.SENSOR}
            ):
                raise EpistemicLaunderingError(
                    "Bloqueio anti-laundering (Frente 28 — ray_tracing_ideal_not_equal_bench_prism_dichroic): "
                    "ray-tracing ideal (ZEMAX) não pode ser promovido como medição de bancada ou camada empírica."
                )

        if locks.h03_pv_module_qualified:
            raise EpistemicLaunderingError(
                "Bloqueio de fronteira (MT50apLf6HA / H03): qualificação de módulo fotovoltaico H03 "
                "não pode ser declarada sob o perfil experimental DSqVlhPf-uU."
            )

        if (
            locks.hardware_rd_domain == EXPERIMENTAL_NANOPHOTONICS_HARDWARE_RD_DOMAIN_H03
            and locks.hardware_rd_loop_id != EXPERIMENTAL_NANOPHOTONICS_HARDWARE_RD_LOOP_ID
        ):
            raise EpistemicLaunderingError(
                "Bloqueio de fronteira (Frente 28 / H03): hardware_rd_domain='H03' exige referência "
                f"explícita hardware_rd_loop_id={EXPERIMENTAL_NANOPHOTONICS_HARDWARE_RD_LOOP_ID!r}; "
                f"recebido {locks.hardware_rd_loop_id!r}."
            )

        if (
            locks.hardware_rd_loop_id == EXPERIMENTAL_NANOPHOTONICS_HARDWARE_RD_LOOP_ID
            and resolved_category is EpistemicCategory.EVIDENCE
            and (locks.ray_tracing_ideal or locks.optical_bench_only)
        ):
            raise EpistemicLaunderingError(
                "Bloqueio de fronteira (MT50apLf6HA / H03): medição restrita a bancada óptica ou "
                "ray-tracing ideal não pode ser promovida para EVIDENCE sob a fronteira MT50apLf6HA."
            )

    def get_tier_spec(self, tier: ExperimentalEvidenceTier | str) -> ExperimentalTierMappingSpec:
        """Retorna a especificação normativa imutável de uma camada de ``ExperimentalEvidenceTier``."""
        resolved_tier = _coerce_experimental_tier(tier)
        return EXPERIMENTAL_NANOPHOTONICS_TIER_SPECS[resolved_tier]

    def register_ontology(self, registry: OntologyRegistry) -> None:
        """Registra explicitamente símbolos e shapes SHACL-like do perfil em ``registry`` (RC-I13)."""
        if not isinstance(registry, OntologyRegistry):
            raise OntologyValidationError(
                f"registry deve ser uma instância de OntologyRegistry; recebido {type(registry).__name__}."
            )
        symbols, shapes = _build_nanophotonics_ontology_catalog()
        for ext in (RealityExtension.PHYSICAL, RealityExtension.QUANTUM):
            registry.register_extension(ext, symbols=symbols[ext], shapes=shapes[ext])

    def extract_node_tier(self, node: EpistemicNode) -> ExperimentalEvidenceTier:
        """Extrai e valida fail-closed a camada epistêmica gravada em ``node.metadata_jcs``."""
        if not isinstance(node, EpistemicNode):
            raise EpistemicLaunderingError(
                f"Nó inválido fornecido ao perfil experimental: {type(node).__name__}."
            )
        try:
            parsed_meta = loads_strict_json_object(
                node.metadata_jcs, context=f"metadata_jcs do nó {node.node_id!r}"
            )
        except ValueError as exc:
            raise EpistemicLaunderingError(
                f"metadata_jcs inválido no nó {node.node_id!r}: {exc}."
            ) from exc
        if "evidence_tier" not in parsed_meta:
            raise EpistemicLaunderingError(
                f"Nó {node.node_id!r} não possui 'evidence_tier' declarado em metadata_jcs."
            )
        return _coerce_experimental_tier(parsed_meta["evidence_tier"])

    def parse_node(
        self,
        *,
        node_id: str,
        tier: ExperimentalEvidenceTier | str,
        category: EpistemicCategory | str,
        maturity: EpistemicMaturity | str,
        extension: RealityExtension | str,
        symbol_type: str,
        payload: Mapping[str, Any],
        origin: DataOrigin | str,
        is_synthetic: bool | None = None,
        source_tier: ExperimentalEvidenceTier | str | None = None,
        source_category: EpistemicCategory | str | None = None,
        source_id: str | None = None,
        observation_record: RawObservationRecord | None = None,
        metadata: Mapping[str, Any] | None = None,
        post_selected_regime: bool | None = None,
        deterministic_scalable_generation: bool | None = None,
        optical_bench_only: bool | None = None,
        quantum_gate_fidelity_measured: bool | None = None,
        ray_tracing_ideal: bool | None = None,
        hardware_rd_loop_id: str | None = None,
        hardware_rd_domain: str | None = None,
        h03_pv_module_qualified: bool | None = None,
        physical_photonic_qubit_source: bool | None = None,
        joint_product_rate: float | None = None,
        joint_product_fidelity: float | None = None,
        joint_product_coupling: float | None = None,
        single_axis_optimization_claimed: bool | None = None,
    ) -> EpistemicNode:
        """Valida o contrato fail-closed da camada experimental e delega a criação ao ``EpistemicParser``."""
        resolved_tier = _coerce_experimental_tier(tier)
        spec = EXPERIMENTAL_NANOPHOTONICS_TIER_SPECS[resolved_tier]
        resolved_category = _coerce_category(category)
        resolved_extension = _coerce_extension(extension)
        resolved_origin, origin_is_synthetic = _coerce_origin(origin)

        if not isinstance(payload, Mapping):
            raise EpistemicLaunderingError(
                f"Payload de nó experimental deve ser um mapeamento; recebido {type(payload).__name__}."
            )
        if metadata is not None and not isinstance(metadata, Mapping):
            raise EpistemicLaunderingError(
                f"Metadados de nó experimental devem ser um mapeamento; recebido {type(metadata).__name__}."
            )

        regime_locks = _extract_regime_locks(
            payload=payload,
            metadata=metadata,
            tier=resolved_tier,
            category=resolved_category,
            origin=resolved_origin,
            post_selected_regime=post_selected_regime,
            deterministic_scalable_generation=deterministic_scalable_generation,
            optical_bench_only=optical_bench_only,
            quantum_gate_fidelity_measured=quantum_gate_fidelity_measured,
            ray_tracing_ideal=ray_tracing_ideal,
            hardware_rd_loop_id=hardware_rd_loop_id,
            hardware_rd_domain=hardware_rd_domain,
            h03_pv_module_qualified=h03_pv_module_qualified,
            physical_photonic_qubit_source=physical_photonic_qubit_source,
            joint_product_rate=joint_product_rate,
            joint_product_fidelity=joint_product_fidelity,
            joint_product_coupling=joint_product_coupling,
            single_axis_optimization_claimed=single_axis_optimization_claimed,
        )
        self.validate_regime_locks(
            regime_locks,
            tier=resolved_tier,
            category=resolved_category,
            origin=resolved_origin,
        )

        if resolved_extension not in EXPERIMENTAL_NANOPHOTONICS_SUPPORTED_EXTENSIONS:
            raise OntologyValidationError(
                f"Perfil {self.profile_id} aceita apenas RealityIR.Physical ou RealityIR.Quantum; "
                f"recebido {resolved_extension.value!r}."
            )
        if resolved_extension not in spec.allowed_extensions:
            allowed_ext_names = ", ".join(sorted(ext.value for ext in spec.allowed_extensions))
            raise OntologyValidationError(
                f"Camada {resolved_tier.value!r} não permite extensão {resolved_extension.value!r}; "
                f"extensões permitidas: [{allowed_ext_names}]."
            )

        symbol_owner_tier = _NANOPHOTONICS_SYMBOL_TO_TIER.get(symbol_type)
        if symbol_owner_tier is not None and symbol_owner_tier is not resolved_tier:
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: símbolo {symbol_type!r} pertence à camada "
                f"{symbol_owner_tier.value!r} e não pode ser usado sob {resolved_tier.value!r}."
            )

        if resolved_category not in spec.allowed_categories:
            allowed_cats = ", ".join(sorted(cat.value for cat in spec.allowed_categories))
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: camada {resolved_tier.value!r} não permite categoria "
                f"{resolved_category.value}; permitidas: [{allowed_cats}]."
            )

        if resolved_origin not in spec.allowed_origins:
            allowed_origins = ", ".join(sorted(orig.value for orig in spec.allowed_origins))
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: camada {resolved_tier.value!r} não permite origem "
                f"{resolved_origin.value!r}; permitidas: [{allowed_origins}]."
            )

        if is_synthetic is not None and not isinstance(is_synthetic, bool):
            raise EpistemicLaunderingError(
                f"is_synthetic deve ser booleano ou None; recebido {type(is_synthetic).__name__}."
            )

        if spec.requires_synthetic and is_synthetic is False:
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: camada {resolved_tier.value!r} exige marcação sintética "
                "(is_synthetic=True)."
            )

        effective_synthetic = (
            (spec.requires_synthetic if is_synthetic is None else is_synthetic)
            or origin_is_synthetic
            or _mapping_indicates_synthetic(payload)
            or _mapping_indicates_synthetic(metadata)
        )

        if spec.forbids_synthetic and effective_synthetic:
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: camada empírica {resolved_tier.value!r} rejeita "
                f"dados sintéticos/simulados (origin={resolved_origin.value!r})."
            )

        if spec.requires_observation_record and observation_record is None:
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering (RC-I04): camada empírica {resolved_tier.value!r} "
                "exige RawObservationRecord imutável ingerido via ObservationGateway."
            )

        if source_tier is not None:
            resolved_source_tier = _coerce_experimental_tier(source_tier)
            if resolved_source_tier is not resolved_tier:
                raise EpistemicLaunderingError(
                    f"Bloqueio anti-laundering entre camadas: derivação/promoção de "
                    f"{resolved_source_tier.value!r} para {resolved_tier.value!r} é proibida."
                )

        enriched_metadata: dict[str, Any] = dict(metadata) if metadata is not None else {}
        if "evidence_tier" in enriched_metadata:
            declared_meta_tier = _coerce_experimental_tier(enriched_metadata["evidence_tier"])
            if declared_meta_tier is not resolved_tier:
                raise EpistemicLaunderingError(
                    f"Conflito de metadados: metadata['evidence_tier']={declared_meta_tier.value!r} "
                    f"diverge de tier={resolved_tier.value!r}."
                )
        enriched_metadata["profile_id"] = self.profile_id
        enriched_metadata["evidence_tier"] = resolved_tier.value
        enriched_metadata["evidence_tier_rank"] = spec.epistemic_rank

        if post_selected_regime is not None:
            enriched_metadata["post_selected_regime"] = regime_locks.post_selected_regime
        if deterministic_scalable_generation is not None:
            enriched_metadata["deterministic_scalable_generation"] = (
                regime_locks.deterministic_scalable_generation
            )
        if optical_bench_only is not None:
            enriched_metadata["optical_bench_only"] = regime_locks.optical_bench_only
        if quantum_gate_fidelity_measured is not None:
            enriched_metadata["quantum_gate_fidelity_measured"] = (
                regime_locks.quantum_gate_fidelity_measured
            )
        if ray_tracing_ideal is not None or regime_locks.ray_tracing_ideal:
            enriched_metadata["ray_tracing_ideal"] = regime_locks.ray_tracing_ideal
        if regime_locks.hardware_rd_loop_id is not None:
            enriched_metadata["hardware_rd_loop_id"] = regime_locks.hardware_rd_loop_id
        if regime_locks.hardware_rd_domain is not None:
            enriched_metadata["hardware_rd_domain"] = regime_locks.hardware_rd_domain
        if h03_pv_module_qualified is not None:
            enriched_metadata["h03_pv_module_qualified"] = regime_locks.h03_pv_module_qualified
        if (
            physical_photonic_qubit_source is not None
            or regime_locks.physical_photonic_qubit_source
        ):
            enriched_metadata["physical_photonic_qubit_source"] = (
                regime_locks.physical_photonic_qubit_source
            )
            enriched_metadata["single_axis_optimization_claimed"] = (
                regime_locks.single_axis_optimization_claimed
            )
        if regime_locks.joint_product_rate is not None:
            enriched_metadata["joint_product_rate"] = regime_locks.joint_product_rate
        if regime_locks.joint_product_fidelity is not None:
            enriched_metadata["joint_product_fidelity"] = regime_locks.joint_product_fidelity
        if regime_locks.joint_product_coupling is not None:
            enriched_metadata["joint_product_coupling"] = regime_locks.joint_product_coupling
        if single_axis_optimization_claimed is not None:
            enriched_metadata["single_axis_optimization_claimed"] = (
                regime_locks.single_axis_optimization_claimed
            )

        return self._parser.parse_node(
            node_id=node_id,
            category=resolved_category,
            maturity=maturity,
            extension=resolved_extension,
            symbol_type=symbol_type,
            payload=payload,
            origin=resolved_origin,
            is_synthetic=effective_synthetic,
            source_category=source_category,
            source_id=source_id,
            observation_record=observation_record,
            metadata=enriched_metadata,
        )

    def promote_node(
        self,
        node: EpistemicNode,
        target_category: EpistemicCategory | str,
        *,
        target_tier: ExperimentalEvidenceTier | str | None = None,
        target_maturity: EpistemicMaturity | str | None = None,
    ) -> EpistemicNode:
        """Avalia promoção epistêmica preservando isolamento estrito entre as 5 camadas experimentais."""
        current_tier = self.extract_node_tier(node)
        spec = EXPERIMENTAL_NANOPHOTONICS_TIER_SPECS[current_tier]
        resolved_target_category = _coerce_category(target_category)

        if target_tier is not None:
            resolved_target_tier = _coerce_experimental_tier(target_tier)
            if resolved_target_tier is not current_tier:
                raise EpistemicLaunderingError(
                    f"Bloqueio anti-laundering entre camadas: nó {node.node_id!r} da camada "
                    f"{current_tier.value!r} não pode ser promovido para "
                    f"{resolved_target_tier.value!r}."
                )

        if resolved_target_category not in spec.allowed_categories:
            allowed_cats = ", ".join(sorted(cat.value for cat in spec.allowed_categories))
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: camada {current_tier.value!r} do nó {node.node_id!r} "
                f"não permite promoção para {resolved_target_category.value}; "
                f"permitidas: [{allowed_cats}]."
            )

        parsed_meta = loads_strict_json_object(
            node.metadata_jcs, context=f"metadata_jcs do nó {node.node_id!r}"
        )
        parsed_payload = loads_strict_json_object(
            node.payload_jcs, context=f"payload_jcs do nó {node.node_id!r}"
        )
        node_locks = _extract_regime_locks(
            payload=parsed_payload,
            metadata=parsed_meta,
            tier=current_tier,
            category=resolved_target_category,
            origin=node.origin,
        )
        self.validate_regime_locks(
            node_locks,
            tier=current_tier,
            category=resolved_target_category,
            origin=node.origin,
        )

        return self._parser.promote_node(
            node,
            resolved_target_category,
            target_maturity=target_maturity,
        )

    def validate_node(
        self,
        node: EpistemicNode,
        registry: OntologyRegistry,
        active_extensions: frozenset[RealityExtension] | None = None,
        *,
        fail_closed: bool = True,
    ) -> ShaclValidationReport:
        """Valida consistência epistêmica da camada experimental e conformidade SHACL-like do nó."""
        tier = self.extract_node_tier(node)
        spec = EXPERIMENTAL_NANOPHOTONICS_TIER_SPECS[tier]

        if node.extension not in spec.allowed_extensions:
            if fail_closed:
                raise OntologyValidationError(
                    f"Nó {node.node_id!r} da camada {tier.value!r} usa extensão incompatível "
                    f"{node.extension.value!r}."
                )
            return ShaclValidationReport(
                conforms=False,
                violations=(
                    f"Nó {node.node_id!r} da camada {tier.value!r} usa extensão incompatível "
                    f"{node.extension.value!r}.",
                ),
            )
        if node.category not in spec.allowed_categories:
            raise EpistemicLaunderingError(
                f"Nó {node.node_id!r} da camada {tier.value!r} possui categoria proibida "
                f"{node.category.value}."
            )
        if node.origin not in spec.allowed_origins:
            raise EpistemicLaunderingError(
                f"Nó {node.node_id!r} da camada {tier.value!r} possui origem proibida "
                f"{node.origin.value!r}."
            )
        if spec.forbids_synthetic and node.is_synthetic:
            raise EpistemicLaunderingError(
                f"Nó {node.node_id!r} da camada empírica {tier.value!r} não pode ser sintético."
            )
        if spec.requires_observation_record and not node.observation_digest_sha256:
            raise EpistemicLaunderingError(
                f"Nó {node.node_id!r} da camada empírica {tier.value!r} sem observation_digest_sha256."
            )

        parsed_meta = loads_strict_json_object(
            node.metadata_jcs, context=f"metadata_jcs do nó {node.node_id!r}"
        )
        parsed_payload = loads_strict_json_object(
            node.payload_jcs, context=f"payload_jcs do nó {node.node_id!r}"
        )
        node_locks = _extract_regime_locks(
            payload=parsed_payload,
            metadata=parsed_meta,
            tier=tier,
            category=node.category,
            origin=node.origin,
        )
        self.validate_regime_locks(
            node_locks,
            tier=tier,
            category=node.category,
            origin=node.origin,
        )

        effective_active = (
            active_extensions
            if active_extensions is not None
            else EXPERIMENTAL_NANOPHOTONICS_SUPPORTED_EXTENSIONS
        )
        validator = ShaclShapeValidator(registry)
        return validator.validate_node(node, effective_active, fail_closed=fail_closed)
