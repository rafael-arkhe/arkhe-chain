"""Contratos normativos do Reality Compiler — Onda 1 (`Reality IR`, Proveniência & Disciplina Epistêmica).

Especificação de referência: ``REALITY-COMPILER-ARCHITECTURE-v0.1-draft``.

Define as interfaces públicas, enumerações canônicas, estruturas de dados imutáveis
(``dataclass(frozen=True)``), exceções tipadas e protocolos dos subsistemas:
- ``RC-M01`` (``ObservationGateway``): ingestão imutável de observações brutas com digest RFC 8785 JCS;
- ``RC-M02`` (``MeasurementEngine``): análise dimensional SI (7 dimensões base) e propagação de incerteza;
- ``RC-M03`` (``EpistemicParser``): separação epistêmica estrita e bloqueio fail-closed de *epistemic laundering*;
- ``RC-M04`` (``OntologyRegistry``, ``ShaclShapeValidator``): isolamento de extensões ontológicas e validação SHACL-like;
- ``RC-M06`` (``RealityIRGraph``): grafo tipado ``Reality IR``, canonicalização RFC 8785 JCS, ``PROV-DM`` e ``RO-Crate 1.3``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from fractions import Fraction
from typing import Any, Protocol, runtime_checkable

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
# Estruturas de dados imutáveis (dataclass(frozen=True))
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RawObservationRecord:
    """Registro bruto e imutável ingerido pelo ObservationGateway (RC-M01, RC-I03)."""

    observation_id: str
    source_id: str
    observed_at_utc: str
    raw_payload_jcs: str
    raw_digest_sha256: str
    metadata_jcs: str = "{}"


@dataclass(frozen=True)
class DimensionVector:
    """Vetor das 7 dimensões base do SI (RC-M02, RC-I04).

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

    def is_dimensionless(self) -> bool:
        """Retorna ``True`` se todos os sete expoentes forem zero."""
        raise NotImplementedError

    def mul(self, other: DimensionVector) -> DimensionVector:
        """Combina dimensões para multiplicação (soma de expoentes)."""
        raise NotImplementedError

    def div(self, other: DimensionVector) -> DimensionVector:
        """Combina dimensões para divisão (diferença de expoentes)."""
        raise NotImplementedError

    def pow(self, exponent: int | float | Fraction) -> DimensionVector:
        """Escala os expoentes dimensionais por ``exponent``."""
        raise NotImplementedError

    def to_dict(self) -> dict[str, int | str]:
        """Serializa o vetor dimensional de forma determinística."""
        raise NotImplementedError


@dataclass(frozen=True)
class CalibrationMetadata:
    """Metadados de calibração de instrumento associados a uma medição (RC-M02)."""

    instrument_id: str
    calibrated_at_utc: str
    calibration_factor: float = 1.0
    offset: float = 0.0
    certificate_ref: str | None = None


@dataclass(frozen=True)
class MeasurementQuantity:
    """Grandeza física com incerteza (``sigma >= 0``), resolução, calibração e dimensão SI (RC-M02)."""

    value: float
    uncertainty: float
    dimension: DimensionVector
    unit_label: str = "1"
    resolution: float | None = None
    calibration: CalibrationMetadata | None = None

    def add(self, other: MeasurementQuantity) -> MeasurementQuantity:
        """Soma duas grandezas de mesma dimensão com propagação em quadratura gaussiana."""
        raise NotImplementedError

    def sub(self, other: MeasurementQuantity) -> MeasurementQuantity:
        """Subtrai duas grandezas de mesma dimensão com propagação em quadratura gaussiana."""
        raise NotImplementedError

    def mul(self, other: MeasurementQuantity) -> MeasurementQuantity:
        """Multiplica duas grandezas propagando dimensão e incerteza em primeira ordem."""
        raise NotImplementedError

    def div(self, other: MeasurementQuantity) -> MeasurementQuantity:
        """Divide duas grandezas propagando dimensão e incerteza em primeira ordem."""
        raise NotImplementedError

    def pow(self, exponent: int | float | Fraction) -> MeasurementQuantity:
        """Eleva a grandeza a ``exponent`` propagando dimensão e incerteza em primeira ordem."""
        raise NotImplementedError

    def __add__(self, other: MeasurementQuantity) -> MeasurementQuantity:
        raise NotImplementedError

    def __sub__(self, other: MeasurementQuantity) -> MeasurementQuantity:
        raise NotImplementedError

    def __mul__(self, other: MeasurementQuantity) -> MeasurementQuantity:
        raise NotImplementedError

    def __truediv__(self, other: MeasurementQuantity) -> MeasurementQuantity:
        raise NotImplementedError

    def __pow__(self, exponent: int | float | Fraction) -> MeasurementQuantity:
        raise NotImplementedError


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


@dataclass(frozen=True)
class RealityIREdge:
    """Aresta tipada causal ou derivacional entre dois nós no Reality IR (RC-M06)."""

    source_id: str
    target_id: str
    relation: EdgeRelation
    metadata_jcs: str = "{}"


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
# Assinaturas públicas de canonicalização (RFC 8785 JCS)
# ---------------------------------------------------------------------------


def canonicalize_jcs(value: Any) -> str:
    """Serializa ``value`` em JSON canônico determinístico conforme RFC 8785 (JCS)."""
    raise NotImplementedError


def sha256_jcs_digest(value: Any) -> str:
    """Calcula o digest SHA-256 hexadecimal do JSON canônico RFC 8785 de ``value``."""
    raise NotImplementedError


# ---------------------------------------------------------------------------
# Assinaturas públicas dos subsistemas (RC-M01, RC-M02, RC-M03, RC-M04, RC-M06)
# ---------------------------------------------------------------------------


class ObservationGateway:
    """Gateway imutável de ingestão de observações brutas (RC-M01, RC-I03)."""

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
        raise NotImplementedError

    def verify_integrity(
        self,
        record: RawObservationRecord,
        *,
        candidate_payload: Mapping[str, Any] | None = None,
    ) -> bool:
        """Verifica fail-closed a integridade do digest SHA-256 e detecta adulteração."""
        raise NotImplementedError

    def get_record(self, observation_id: str) -> RawObservationRecord:
        """Recupera um registro ingerido pelo seu ``observation_id`` verificando integridade."""
        raise NotImplementedError


class MeasurementEngine:
    """Motor de análise dimensional SI e propagação de incerteza em primeira ordem (RC-M02, RC-I04)."""

    def add(self, left: MeasurementQuantity, right: MeasurementQuantity) -> MeasurementQuantity:
        """Soma duas grandezas verificando igualdade dimensional."""
        raise NotImplementedError

    def sub(self, left: MeasurementQuantity, right: MeasurementQuantity) -> MeasurementQuantity:
        """Subtrai duas grandezas verificando igualdade dimensional."""
        raise NotImplementedError

    def mul(self, left: MeasurementQuantity, right: MeasurementQuantity) -> MeasurementQuantity:
        """Multiplica duas grandezas propagando dimensão e incerteza."""
        raise NotImplementedError

    def div(self, left: MeasurementQuantity, right: MeasurementQuantity) -> MeasurementQuantity:
        """Divide duas grandezas propagando dimensão e incerteza."""
        raise NotImplementedError

    def pow(
        self, quantity: MeasurementQuantity, exponent: int | float | Fraction
    ) -> MeasurementQuantity:
        """Eleva ``quantity`` a ``exponent`` propagando dimensão e incerteza."""
        raise NotImplementedError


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
        raise NotImplementedError

    def promote_node(
        self,
        node: EpistemicNode,
        target_category: EpistemicCategory | str,
        *,
        target_maturity: EpistemicMaturity | str | None = None,
    ) -> EpistemicNode:
        """Avalia transição de categoria epistêmica rejeitando promoções ilegítimas fail-closed."""
        raise NotImplementedError


class OntologyRegistry:
    """Registro de extensões ontológicas isoladas e seus shapes SHACL-like (RC-M04, RC-I05)."""

    def __init__(self, *, load_defaults: bool = True) -> None:
        self._symbols_by_extension: dict[RealityExtension, set[str]] = {}
        self._shapes_by_key: dict[tuple[RealityExtension, str], ShaclNodeShape] = {}
        self._load_defaults = load_defaults

    def register_extension(
        self,
        extension: RealityExtension,
        symbols: Sequence[str],
        shapes: Sequence[ShaclNodeShape] = (),
    ) -> None:
        """Registra símbolos e shapes permitidos para uma extensão ontológica isolada."""
        raise NotImplementedError

    def is_symbol_allowed(
        self,
        extension: RealityExtension,
        symbol_type: str,
        active_extensions: frozenset[RealityExtension],
    ) -> bool:
        """Verifica se ``symbol_type`` pertence à ``extension`` ativa sem vazamento entre extensões."""
        raise NotImplementedError

    def get_shape(self, extension: RealityExtension, symbol_type: str) -> ShaclNodeShape | None:
        """Retorna o ``ShaclNodeShape`` associado ao par ``(extension, symbol_type)``."""
        raise NotImplementedError


class ShaclShapeValidator:
    """Validador estrutural SHACL-like com isolamento estrito de extensões (RC-M04, RC-I05)."""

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
        raise NotImplementedError


@dataclass(frozen=True)
class RealityIRGraph:
    """Grafo tipado Reality IR com canonicalização RFC 8785 JCS, PROV-DM e RO-Crate 1.3 (RC-M06, RC-I06)."""

    graph_id: str
    active_extensions: frozenset[RealityExtension]
    nodes: tuple[EpistemicNode, ...] = ()
    edges: tuple[RealityIREdge, ...] = ()
    agents: tuple[ProvenanceAgent, ...] = ()
    activities: tuple[ProvenanceActivity, ...] = ()
    created_at_utc: str = "1970-01-01T00:00:00Z"
    metadata_jcs: str = "{}"
    title: str = field(default="Reality IR Graph")

    @property
    def canonical_digest_sha256(self) -> str:
        """Retorna o digest SHA-256 da representação canônica RFC 8785 JCS do grafo."""
        raise NotImplementedError

    def to_canonical_dict(self) -> dict[str, Any]:
        """Constrói o dicionário canônico determinístico independente da ordem de inserção."""
        raise NotImplementedError

    def to_canonical_jcs(self) -> str:
        """Serializa o grafo em JSON canônico RFC 8785 (JCS)."""
        raise NotImplementedError

    def to_prov_dm(self) -> dict[str, Any]:
        """Exporta a proveniência do grafo no formato W3C PROV-DM."""
        raise NotImplementedError

    def to_ro_crate_1_3(self) -> dict[str, Any]:
        """Exporta o manifesto ``ro-crate-metadata.json`` conforme RO-Crate 1.3."""
        raise NotImplementedError
