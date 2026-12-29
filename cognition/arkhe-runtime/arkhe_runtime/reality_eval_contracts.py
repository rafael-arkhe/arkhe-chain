"""Contratos de interface fail-closed para avaliação independente, revisão teórica,
proveniência PROV-DM / RO-Crate 1.3 e laboratório RC-LAB-001.

Este módulo define exclusivamente os contratos públicos (constantes canônicas,
enumerações fechadas, exceções tipadas, dataclasses imutáveis e protocolos) para:

- `HoldoutVaultProtocol` / `SplitManifest`: isolamento criptográfico por digest de
  split (`train` vs. `holdout`), bloqueando vazamento treino -> holdout;
- `NegativeEvidenceLedgerProtocol` / `NegativeEvidenceEntry`: registro append-only
  encadeado por SHA-256 que impede exclusão, sobrescrita ou rebaixamento silencioso
  de refutações;
- `TheoryRevisionRecord`: registro determinístico do ciclo `RD-01..RD-04`;
- `RoCrate13ProvBundle`: manifesto `ro-crate-metadata.json` v1.3 com entidades,
  atividades, agentes e relações `PROV-DM` (`Entity`, `Activity`, `Agent`,
  `wasGeneratedBy`, `used`, `wasDerivedFrom`);
- `ConsciousnessResearchExtension`: extensão de pesquisa sob disciplina epistêmica
  estrita com bloqueio fail-closed de afirmações fenomenais não falsificáveis.

Módulo estritamente stdlib-only (com núcleo canônico `f01_jcs_core`) e sem uso de
`assert` em validações de segurança (seguro sob `python3 -O`).
"""

from __future__ import annotations

import hashlib
import math
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.f01_jcs_core import (
    is_strict_sha256_hex,
    jcs_canonical_bytes,
    normalize_utf8_nfc,
)

# =============================================================================
# Constantes Canônicas e Domínios Criptográficos
# =============================================================================

REALITY_EVAL_SCHEMA_VERSION: str = "arkhe.reality-eval.v1"
RC_LAB_001_ID: str = "RC-LAB-001"
RC_LAB_001_NAME: str = "Symbolic Law Discovery"

RO_CRATE_13_CONTEXT: str = "https://w3id.org/ro/crate/1.3/context"
RO_CRATE_13_CONFORMS_TO: str = "https://w3id.org/ro/crate/1.3"
RO_CRATE_METADATA_FILENAME: str = "ro-crate-metadata.json"
PROV_DM_NAMESPACE: str = "http://www.w3.org/ns/prov#"

HOLDOUT_SPLIT_DOMAIN: str = "ARKHE:REALITY_EVAL:HOLDOUT_SPLIT:v1"
HOLDOUT_VAULT_SEAL_DOMAIN: str = "ARKHE:REALITY_EVAL:HOLDOUT_SEAL:v1"
NEGATIVE_LEDGER_ENTRY_DOMAIN: str = "ARKHE:REALITY_EVAL:NEGATIVE_LEDGER:v1"
THEORY_REVISION_DOMAIN: str = "ARKHE:REALITY_EVAL:THEORY_REVISION:v1"
RO_CRATE_PROV_BUNDLE_DOMAIN: str = "ARKHE:REALITY_EVAL:RO_CRATE_1_3_PROV:v1"
CONSCIOUSNESS_EXT_DOMAIN: str = "ARKHE:REALITY_EVAL:CONSCIOUSNESS_EXT:v1"

GENESIS_CHAIN_DIGEST: str = "0" * 64

MAX_IDENTIFIER_LEN: int = 256
MAX_TEXT_FIELD_LEN: int = 4096

# Marcadores proibidos em extensões de pesquisa de consciência (alegações fenomenais / IIT Phi).
FORBIDDEN_PHENOMENAL_MARKERS: tuple[str, ...] = (
    "qualia",
    "phenomenal consciousness",
    "consciencia fenomenal",
    "consciência fenomenal",
    "phenomenal experience",
    "experiencia fenomenal",
    "experiência fenomenal",
    "subjective experience",
    "experiencia subjetiva",
    "experiência subjetiva",
    "sentience",
    "senciencia",
    "senciência",
    "sentient",
    "senciente",
    "inner feeling",
    "sentimento interno",
    "felt experience",
    "what it is like",
    "como e ser",
    "como é ser",
    "iit",
    "integrated information theory",
    "teoria da informacao integrada",
    "teoria da informação integrada",
    "phi=",
    "φ",
)

# Expressão regular linear (sem backtracking catastrófico) para atribuições `phi = ...` / `phi: ...`.
FORBIDDEN_PHI_ASSIGNMENT_RE: re.Pattern[str] = re.compile(r"\bphi\s*[:=]")

_UTC_ISO_RE: re.Pattern[str] = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


# =============================================================================
# Códigos de Erro e Exceções Fail-Closed
# =============================================================================


class RealityEvalErrorCode(str, Enum):
    """Códigos discretos de rejeição fail-closed do módulo de avaliação de realidade."""

    INVALID_CONTRACT = "invalid_contract"
    NON_FINITE_NUMBER = "non_finite_number"
    INVALID_DIGEST = "invalid_digest"
    HOLDOUT_LEAKAGE_SAMPLE_ID = "holdout_leakage_sample_id"
    HOLDOUT_LEAKAGE_CONTENT_DIGEST = "holdout_leakage_content_digest"
    HOLDOUT_SPLIT_TAMPERED = "holdout_split_tampered"
    HOLDOUT_EMPTY_SPLIT = "holdout_empty_split"
    HOLDOUT_ACCESS_VIOLATION = "holdout_access_violation"
    NEGATIVE_EVIDENCE_DELETION_FORBIDDEN = "negative_evidence_deletion_forbidden"
    NEGATIVE_EVIDENCE_DOWNGRADE_FORBIDDEN = "negative_evidence_downgrade_forbidden"
    NEGATIVE_EVIDENCE_CHAIN_BROKEN = "negative_evidence_chain_broken"
    NEGATIVE_EVIDENCE_DUPLICATE_REFUTATION = "negative_evidence_duplicate_refutation"
    SIMULATED_DATA_PROMOTION_FORBIDDEN = "simulated_data_promotion_forbidden"
    INVALID_REVISION_CYCLE = "invalid_revision_cycle"
    RO_CRATE_INVALID_VERSION = "ro_crate_invalid_version"
    RO_CRATE_INVALID_STRUCTURE = "ro_crate_invalid_structure"
    RO_CRATE_DANGLING_REFERENCE = "ro_crate_dangling_reference"
    RO_CRATE_DIGEST_MISMATCH = "ro_crate_digest_mismatch"
    PROV_DM_MISSING_CORE_RELATIONS = "prov_dm_missing_core_relations"
    PHENOMENAL_CLAIM_BLOCKED = "phenomenal_claim_blocked"
    UNFALSIFIABLE_CLAIM_BLOCKED = "unfalsifiable_claim_blocked"


class RealityEvalContractError(ValueError):
    """Exceção base fail-closed para violações de contrato de avaliação de realidade."""

    def __init__(
        self,
        message: str,
        *,
        code: RealityEvalErrorCode = RealityEvalErrorCode.INVALID_CONTRACT,
    ) -> None:
        super().__init__(message)
        self.code = code


class HoldoutLeakageError(RealityEvalContractError):
    """Exceção fail-closed para qualquer vazamento ou adulteração de split holdout."""


class NegativeEvidenceTamperError(RealityEvalContractError):
    """Exceção fail-closed para exclusão, mutação ou rebaixamento no ledger de refutações."""


class ProvRoCrateIntegrityError(RealityEvalContractError):
    """Exceção fail-closed para violações de integridade em `PROV-DM` / `RO-Crate 1.3`."""


class PhenomenalClaimBlockedError(RealityEvalContractError):
    """Exceção fail-closed para bloqueio de afirmações fenomenais não falsificáveis."""


# =============================================================================
# Enumerações Fechadas
# =============================================================================


class DataProvenanceKind(str, Enum):
    """Origem epistêmica dos dados avaliados (nunca misturar sintético com observação)."""

    SIMULATED_BENCHMARK = "SIMULATED_BENCHMARK"
    OBSERVATION = "OBSERVATION"


class SplitRole(str, Enum):
    """Papel canônico de um split de dados dentro do `HoldoutVault`."""

    TRAIN = "TRAIN"
    HOLDOUT = "HOLDOUT"


class RevisionPhase(str, Enum):
    """Ciclos canônicos de descoberta e revisão teórica (`RD-01..RD-04`)."""

    RD_01_HYPOTHESIS_FORMULATION = "RD-01"
    RD_02_INDEPENDENT_EVALUATION = "RD-02"
    RD_03_REFUTATION_RECORDING = "RD-03"
    RD_04_THEORY_REVISION = "RD-04"


CANONICAL_REVISION_CYCLE: tuple[RevisionPhase, ...] = (
    RevisionPhase.RD_01_HYPOTHESIS_FORMULATION,
    RevisionPhase.RD_02_INDEPENDENT_EVALUATION,
    RevisionPhase.RD_03_REFUTATION_RECORDING,
    RevisionPhase.RD_04_THEORY_REVISION,
)


class HypothesisStatus(str, Enum):
    """Estado epistêmico de uma hipótese científica no ciclo de avaliação."""

    PROPOSED = "PROPOSED"
    CORROBORATED_IN_SIMULATION = "CORROBORATED_IN_SIMULATION"
    CORROBORATED_EMPIRICAL = "CORROBORATED_EMPIRICAL"
    REFUTED = "REFUTED"
    SUPERSEDED = "SUPERSEDED"


class ProvNodeKind(str, Enum):
    """Tipos centrais de nós do modelo W3C `PROV-DM`."""

    ENTITY = "Entity"
    ACTIVITY = "Activity"
    AGENT = "Agent"


class ProvRelationKind(str, Enum):
    """Relações centrais do modelo W3C `PROV-DM`."""

    WAS_GENERATED_BY = "wasGeneratedBy"
    USED = "used"
    WAS_DERIVED_FROM = "wasDerivedFrom"
    WAS_ASSOCIATED_WITH = "wasAssociatedWith"


REQUIRED_PROV_DM_RELATIONS: frozenset[ProvRelationKind] = frozenset(
    {
        ProvRelationKind.WAS_GENERATED_BY,
        ProvRelationKind.USED,
        ProvRelationKind.WAS_DERIVED_FROM,
    }
)


class EpistemicDisciplineLabel(str, Enum):
    """Rótulos epistêmicos permitidos sob disciplina estrita de falsificabilidade."""

    HIPOTESE = "HIPÓTESE"
    DERIVADO = "DERIVADO"
    SIMULATED_BENCHMARK = "SIMULATED_BENCHMARK"
    REFUTADO = "REFUTADO"
    NAO_DEMONSTRADO = "NÃO_DEMONSTRADO"


# =============================================================================
# Utilitários Determinísticos de Validação e Digest
# =============================================================================


def domain_sha256_jcs(domain: str, payload: Any) -> str:
    """Calcula SHA-256 separado por domínio sobre bytes canônicos JCS (`UTF-8 -> NFC -> JCS`)."""
    prefix = f"{domain}\x00".encode()
    return hashlib.sha256(prefix + jcs_canonical_bytes(payload)).hexdigest()


def require_non_empty_text(
    value: Any,
    *,
    field_name: str,
    max_length: int = MAX_TEXT_FIELD_LEN,
    error_cls: type[RealityEvalContractError] = RealityEvalContractError,
    code: RealityEvalErrorCode = RealityEvalErrorCode.INVALID_CONTRACT,
) -> str:
    """Valida e normaliza texto UTF-8 NFC não vazio em modo fail-closed."""
    if not isinstance(value, str):
        raise error_cls(
            f"Campo '{field_name}' deve ser string, recebido {type(value).__name__}.",
            code=code,
        )
    normalized = normalize_utf8_nfc(value).strip()
    if not normalized:
        raise error_cls(f"Campo '{field_name}' não pode ser vazio.", code=code)
    if len(normalized) > max_length:
        raise error_cls(
            f"Campo '{field_name}' excede o limite de {max_length} caracteres.",
            code=code,
        )
    if "\x00" in normalized:
        raise error_cls(
            f"Campo '{field_name}' contém byte NUL proibido.",
            code=code,
        )
    return normalized


def require_finite_float(
    value: Any,
    *,
    field_name: str,
    error_cls: type[RealityEvalContractError] = RealityEvalContractError,
) -> float:
    """Valida número finito (`float`), rejeitando booleanos, `NaN` e `Inf`."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise error_cls(
            f"Campo '{field_name}' deve ser numérico, recebido {type(value).__name__}.",
            code=RealityEvalErrorCode.INVALID_CONTRACT,
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise error_cls(
            f"Campo '{field_name}' contém valor não finito: {value!r}.",
            code=RealityEvalErrorCode.NON_FINITE_NUMBER,
        )
    return 0.0 if fval == 0.0 else fval


def require_sha256_hex(
    value: Any,
    *,
    field_name: str,
    allow_zero: bool = False,
    error_cls: type[RealityEvalContractError] = RealityEvalContractError,
) -> str:
    """Valida digest SHA-256 hexadecimal estrito de 64 caracteres minúsculos."""
    if not is_strict_sha256_hex(value, allow_zero=allow_zero, lowercase_only=True):
        raise error_cls(
            f"Campo '{field_name}' deve ser digest SHA-256 hexadecimal válido.",
            code=RealityEvalErrorCode.INVALID_DIGEST,
        )
    return str(value)


def require_utc_timestamp(
    value: Any,
    *,
    field_name: str,
    error_cls: type[RealityEvalContractError] = RealityEvalContractError,
) -> str:
    """Valida timestamp UTC ISO-8601 estrito terminado em `Z`."""
    text = require_non_empty_text(
        value,
        field_name=field_name,
        max_length=64,
        error_cls=error_cls,
    )
    if not _UTC_ISO_RE.fullmatch(text):
        raise error_cls(
            f"Campo '{field_name}' deve ser timestamp UTC ISO-8601 válido (ex.: 2026-01-01T00:00:00Z).",
            code=RealityEvalErrorCode.INVALID_CONTRACT,
        )
    return text


def normalize_epistemic_claim_text(raw: str) -> str:
    """Normaliza texto de alegação em tempo linear `O(L)` para detecção anti-ofuscação.

    Pipeline determinístico: `NFKC` -> remoção de caracteres de formatação invisíveis
    (`Cf`, como zero-width spaces) -> decomposição `NFD` sem marcas combinantes (`Mn`)
    -> `casefold()` + `strip()`.
    """
    nfkc = unicodedata.normalize("NFKC", str(raw))
    no_cf = "".join(ch for ch in nfkc if unicodedata.category(ch) != "Cf")
    nfd = unicodedata.normalize("NFD", no_cf)
    no_mn = "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")
    return no_mn.casefold().strip()


_NORMALIZED_PHENOMENAL_MARKERS: tuple[str, ...] = tuple(
    dict.fromkeys(normalize_epistemic_claim_text(m) for m in FORBIDDEN_PHENOMENAL_MARKERS)
)


def detect_phenomenal_markers(text: str) -> tuple[str, ...]:
    """Detecta marcadores de alegações fenomenais ou IIT `Phi` em tempo linear."""
    normalized = normalize_epistemic_claim_text(text)
    found: list[str] = []
    for marker in _NORMALIZED_PHENOMENAL_MARKERS:
        if marker and marker in normalized:
            found.append(marker)
    if FORBIDDEN_PHI_ASSIGNMENT_RE.search(normalized):
        found.append("phi_assignment")
    return tuple(dict.fromkeys(found))


# =============================================================================
# Contratos de Dados e HoldoutVault
# =============================================================================


@dataclass(frozen=True)
class DataSample:
    """Amostra imutável de entrada/saída com origem epistêmica explícita."""

    sample_id: str
    features: tuple[tuple[str, float], ...]
    target: float
    provenance_kind: DataProvenanceKind

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "sample_id",
            require_non_empty_text(
                self.sample_id,
                field_name="sample.sample_id",
                max_length=MAX_IDENTIFIER_LEN,
            ),
        )
        if not isinstance(self.provenance_kind, DataProvenanceKind):
            raise RealityEvalContractError(
                "Campo 'sample.provenance_kind' deve ser DataProvenanceKind explícito.",
                code=RealityEvalErrorCode.INVALID_CONTRACT,
            )
        object.__setattr__(
            self,
            "target",
            require_finite_float(self.target, field_name="sample.target"),
        )
        seen_keys: set[str] = set()
        normalized_features: list[tuple[str, float]] = []
        for pair in self.features:
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise RealityEvalContractError(
                    "Cada feature em 'sample.features' deve ser par (chave, float).",
                    code=RealityEvalErrorCode.INVALID_CONTRACT,
                )
            k_raw, v_raw = pair
            key = require_non_empty_text(
                k_raw,
                field_name="sample.feature_key",
                max_length=MAX_IDENTIFIER_LEN,
            )
            if key in seen_keys:
                raise RealityEvalContractError(
                    f"Feature duplicada '{key}' na amostra '{self.sample_id}'.",
                    code=RealityEvalErrorCode.INVALID_CONTRACT,
                )
            seen_keys.add(key)
            val = require_finite_float(v_raw, field_name=f"sample.features[{key!r}]")
            normalized_features.append((key, val))
        if not normalized_features:
            raise RealityEvalContractError(
                f"Amostra '{self.sample_id}' deve conter ao menos uma feature.",
                code=RealityEvalErrorCode.INVALID_CONTRACT,
            )
        normalized_features.sort(key=lambda item: item[0])
        object.__setattr__(self, "features", tuple(normalized_features))

    @classmethod
    def create(
        cls,
        *,
        sample_id: str,
        features: Mapping[str, float],
        target: float,
        provenance_kind: DataProvenanceKind,
    ) -> DataSample:
        """Constrói `DataSample` a partir de mapeamento de features."""
        return cls(
            sample_id=sample_id,
            features=tuple(features.items()),
            target=target,
            provenance_kind=provenance_kind,
        )

    def feature_map(self) -> dict[str, float]:
        """Retorna cópia mutável do mapa de features."""
        return dict(self.features)

    def content_digest(self) -> str:
        """Calcula digest criptográfico canônico do conteúdo (independente de `sample_id`)."""
        return domain_sha256_jcs(
            HOLDOUT_SPLIT_DOMAIN,
            {
                "features": dict(self.features),
                "provenance_kind": self.provenance_kind.value,
                "target": self.target,
            },
        )

    def canonical_record(self) -> dict[str, Any]:
        """Retorna representação canônica completa da amostra."""
        return {
            "content_digest": self.content_digest(),
            "features": dict(self.features),
            "provenance_kind": self.provenance_kind.value,
            "sample_id": self.sample_id,
            "target": self.target,
        }


@dataclass(frozen=True)
class SplitManifest:
    """Manifesto criptográfico imutável de um split (`TRAIN` ou `HOLDOUT`)."""

    split_id: str
    role: SplitRole
    provenance_kind: DataProvenanceKind
    sample_count: int
    sample_ids: tuple[str, ...]
    content_digests: tuple[str, ...]
    split_digest: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "split_id",
            require_non_empty_text(
                self.split_id,
                field_name="split_manifest.split_id",
                max_length=MAX_IDENTIFIER_LEN,
            ),
        )
        if not isinstance(self.role, SplitRole):
            raise RealityEvalContractError(
                "Campo 'split_manifest.role' deve ser SplitRole.",
                code=RealityEvalErrorCode.INVALID_CONTRACT,
            )
        if not isinstance(self.provenance_kind, DataProvenanceKind):
            raise RealityEvalContractError(
                "Campo 'split_manifest.provenance_kind' deve ser DataProvenanceKind.",
                code=RealityEvalErrorCode.INVALID_CONTRACT,
            )
        if self.sample_count <= 0 or len(self.sample_ids) != self.sample_count:
            raise HoldoutLeakageError(
                "SplitManifest deve conter ao menos uma amostra com contagem consistente.",
                code=RealityEvalErrorCode.HOLDOUT_EMPTY_SPLIT,
            )
        if len(self.content_digests) != self.sample_count:
            raise HoldoutLeakageError(
                "Quantidade de content_digests diverge de sample_count.",
                code=RealityEvalErrorCode.HOLDOUT_SPLIT_TAMPERED,
            )
        object.__setattr__(
            self,
            "split_digest",
            require_sha256_hex(
                self.split_digest,
                field_name="split_manifest.split_digest",
                error_cls=HoldoutLeakageError,
            ),
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna dicionário canônico determinístico do manifesto de split."""
        return {
            "content_digests": list(self.content_digests),
            "provenance_kind": self.provenance_kind.value,
            "role": self.role.value,
            "sample_count": self.sample_count,
            "sample_ids": list(self.sample_ids),
            "split_digest": self.split_digest,
            "split_id": self.split_id,
        }


@runtime_checkable
class HoldoutVaultProtocol(Protocol):
    """Protocolo canônico de isolamento criptográfico treino -> holdout."""

    @property
    def vault_id(self) -> str: ...

    @property
    def provenance_kind(self) -> DataProvenanceKind: ...

    @property
    def train_manifest(self) -> SplitManifest: ...

    @property
    def holdout_manifest(self) -> SplitManifest: ...

    @property
    def vault_seal_digest(self) -> str: ...

    def training_samples(self) -> tuple[DataSample, ...]:
        """Retorna exclusivamente as amostras do split de treino."""
        ...

    def verify_seal(self) -> str:
        """Recomputa e valida o selo criptográfico do cofre em modo fail-closed."""
        ...

    def assert_no_leakage(self, candidate_samples: Sequence[DataSample]) -> None:
        """Bloqueia qualquer sobreposição de IDs ou digests com o split holdout."""
        ...


# =============================================================================
# Contratos de NegativeEvidenceLedger (Append-Only)
# =============================================================================


@dataclass(frozen=True)
class NegativeEvidenceEntry:
    """Registro imutável de refutação encadeado criptograficamente (append-only)."""

    sequence_index: int
    entry_id: str
    hypothesis_id: str
    hypothesis_expression: str
    refutation_reason: str
    observed_error: float
    falsification_threshold: float
    holdout_split_digest: str
    provenance_kind: DataProvenanceKind
    recorded_at_utc: str
    prev_entry_digest: str
    entry_digest: str
    status: HypothesisStatus = HypothesisStatus.REFUTED

    def __post_init__(self) -> None:
        if isinstance(self.sequence_index, bool) or not isinstance(self.sequence_index, int):
            raise NegativeEvidenceTamperError(
                "Campo 'sequence_index' deve ser inteiro não negativo.",
                code=RealityEvalErrorCode.NEGATIVE_EVIDENCE_CHAIN_BROKEN,
            )
        if self.sequence_index < 0:
            raise NegativeEvidenceTamperError(
                "Campo 'sequence_index' não pode ser negativo.",
                code=RealityEvalErrorCode.NEGATIVE_EVIDENCE_CHAIN_BROKEN,
            )
        object.__setattr__(
            self,
            "entry_id",
            require_non_empty_text(
                self.entry_id,
                field_name="negative_entry.entry_id",
                max_length=MAX_IDENTIFIER_LEN,
                error_cls=NegativeEvidenceTamperError,
            ),
        )
        object.__setattr__(
            self,
            "hypothesis_id",
            require_non_empty_text(
                self.hypothesis_id,
                field_name="negative_entry.hypothesis_id",
                max_length=MAX_IDENTIFIER_LEN,
                error_cls=NegativeEvidenceTamperError,
            ),
        )
        object.__setattr__(
            self,
            "hypothesis_expression",
            require_non_empty_text(
                self.hypothesis_expression,
                field_name="negative_entry.hypothesis_expression",
                error_cls=NegativeEvidenceTamperError,
            ),
        )
        object.__setattr__(
            self,
            "refutation_reason",
            require_non_empty_text(
                self.refutation_reason,
                field_name="negative_entry.refutation_reason",
                error_cls=NegativeEvidenceTamperError,
            ),
        )
        object.__setattr__(
            self,
            "observed_error",
            require_finite_float(
                self.observed_error,
                field_name="negative_entry.observed_error",
                error_cls=NegativeEvidenceTamperError,
            ),
        )
        object.__setattr__(
            self,
            "falsification_threshold",
            require_finite_float(
                self.falsification_threshold,
                field_name="negative_entry.falsification_threshold",
                error_cls=NegativeEvidenceTamperError,
            ),
        )
        object.__setattr__(
            self,
            "holdout_split_digest",
            require_sha256_hex(
                self.holdout_split_digest,
                field_name="negative_entry.holdout_split_digest",
                error_cls=NegativeEvidenceTamperError,
            ),
        )
        if not isinstance(self.provenance_kind, DataProvenanceKind):
            raise NegativeEvidenceTamperError(
                "Campo 'provenance_kind' deve ser DataProvenanceKind.",
                code=RealityEvalErrorCode.INVALID_CONTRACT,
            )
        object.__setattr__(
            self,
            "recorded_at_utc",
            require_utc_timestamp(
                self.recorded_at_utc,
                field_name="negative_entry.recorded_at_utc",
                error_cls=NegativeEvidenceTamperError,
            ),
        )
        if self.status is not HypothesisStatus.REFUTED:
            raise NegativeEvidenceTamperError(
                "Entrada do NegativeEvidenceLedger deve manter status estrito REFUTED "
                "(rebaixamento silencioso proibido).",
                code=RealityEvalErrorCode.NEGATIVE_EVIDENCE_DOWNGRADE_FORBIDDEN,
            )
        object.__setattr__(
            self,
            "prev_entry_digest",
            require_sha256_hex(
                self.prev_entry_digest,
                field_name="negative_entry.prev_entry_digest",
                allow_zero=(self.sequence_index == 0),
                error_cls=NegativeEvidenceTamperError,
            ),
        )
        object.__setattr__(
            self,
            "entry_digest",
            require_sha256_hex(
                self.entry_digest,
                field_name="negative_entry.entry_digest",
                error_cls=NegativeEvidenceTamperError,
            ),
        )

    def digest_payload(self) -> dict[str, Any]:
        """Payload canônico usado no cálculo do digest encadeado da entrada."""
        return {
            "entry_id": self.entry_id,
            "falsification_threshold": self.falsification_threshold,
            "holdout_split_digest": self.holdout_split_digest,
            "hypothesis_expression": self.hypothesis_expression,
            "hypothesis_id": self.hypothesis_id,
            "observed_error": self.observed_error,
            "prev_entry_digest": self.prev_entry_digest,
            "provenance_kind": self.provenance_kind.value,
            "recorded_at_utc": self.recorded_at_utc,
            "refutation_reason": self.refutation_reason,
            "sequence_index": self.sequence_index,
            "status": self.status.value,
        }

    def expected_digest(self) -> str:
        """Recomputa o digest SHA-256 JCS esperado para esta entrada."""
        return domain_sha256_jcs(NEGATIVE_LEDGER_ENTRY_DOMAIN, self.digest_payload())

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna dicionário canônico completo da entrada."""
        payload = self.digest_payload()
        payload["entry_digest"] = self.entry_digest
        return payload


@runtime_checkable
class NegativeEvidenceLedgerProtocol(Protocol):
    """Protocolo append-only para preservação irrevogável de evidências negativas."""

    @property
    def ledger_id(self) -> str: ...

    @property
    def head_digest(self) -> str: ...

    def entries(self) -> tuple[NegativeEvidenceEntry, ...]: ...

    def append_refutation(
        self,
        *,
        entry_id: str,
        hypothesis_id: str,
        hypothesis_expression: str,
        refutation_reason: str,
        observed_error: float,
        falsification_threshold: float,
        holdout_split_digest: str,
        provenance_kind: DataProvenanceKind,
        recorded_at_utc: str,
    ) -> NegativeEvidenceEntry: ...

    def verify_chain(self) -> str: ...


# =============================================================================
# Contrato de Revisão Teórica (Ciclos RD-01..RD-04)
# =============================================================================


@dataclass(frozen=True)
class TheoryRevisionRecord:
    """Registro canônico de um passo ou ciclo de revisão teórica (`RD-01..RD-04`)."""

    revision_id: str
    lab_id: str
    phase: RevisionPhase
    hypothesis_id: str
    hypothesis_expression: str
    status: HypothesisStatus
    provenance_kind: DataProvenanceKind
    train_split_digest: str
    holdout_split_digest: str
    holdout_rmse: float | None
    refuted_entry_ids: tuple[str, ...]
    parent_revision_id: str | None
    recorded_at_utc: str
    notes: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "revision_id",
            require_non_empty_text(
                self.revision_id,
                field_name="theory_revision.revision_id",
                max_length=MAX_IDENTIFIER_LEN,
            ),
        )
        object.__setattr__(
            self,
            "lab_id",
            require_non_empty_text(
                self.lab_id,
                field_name="theory_revision.lab_id",
                max_length=MAX_IDENTIFIER_LEN,
            ),
        )
        if not isinstance(self.phase, RevisionPhase):
            raise RealityEvalContractError(
                "Campo 'theory_revision.phase' deve ser RevisionPhase (RD-01..RD-04).",
                code=RealityEvalErrorCode.INVALID_REVISION_CYCLE,
            )
        object.__setattr__(
            self,
            "hypothesis_id",
            require_non_empty_text(
                self.hypothesis_id,
                field_name="theory_revision.hypothesis_id",
                max_length=MAX_IDENTIFIER_LEN,
            ),
        )
        object.__setattr__(
            self,
            "hypothesis_expression",
            require_non_empty_text(
                self.hypothesis_expression,
                field_name="theory_revision.hypothesis_expression",
            ),
        )
        if not isinstance(self.status, HypothesisStatus):
            raise RealityEvalContractError(
                "Campo 'theory_revision.status' deve ser HypothesisStatus.",
                code=RealityEvalErrorCode.INVALID_CONTRACT,
            )
        if not isinstance(self.provenance_kind, DataProvenanceKind):
            raise RealityEvalContractError(
                "Campo 'theory_revision.provenance_kind' deve ser DataProvenanceKind.",
                code=RealityEvalErrorCode.INVALID_CONTRACT,
            )
        if (
            self.provenance_kind is DataProvenanceKind.SIMULATED_BENCHMARK
            and self.status is HypothesisStatus.CORROBORATED_EMPIRICAL
        ):
            raise RealityEvalContractError(
                "Dados SIMULATED_BENCHMARK nunca podem promover hipótese para "
                "CORROBORATED_EMPIRICAL (somente CORROBORATED_IN_SIMULATION).",
                code=RealityEvalErrorCode.SIMULATED_DATA_PROMOTION_FORBIDDEN,
            )
        object.__setattr__(
            self,
            "train_split_digest",
            require_sha256_hex(
                self.train_split_digest,
                field_name="theory_revision.train_split_digest",
            ),
        )
        object.__setattr__(
            self,
            "holdout_split_digest",
            require_sha256_hex(
                self.holdout_split_digest,
                field_name="theory_revision.holdout_split_digest",
            ),
        )
        if self.holdout_rmse is not None:
            rmse = require_finite_float(
                self.holdout_rmse,
                field_name="theory_revision.holdout_rmse",
            )
            if rmse < 0.0:
                raise RealityEvalContractError(
                    "Campo 'theory_revision.holdout_rmse' não pode ser negativo.",
                    code=RealityEvalErrorCode.INVALID_CONTRACT,
                )
            object.__setattr__(self, "holdout_rmse", rmse)
        normalized_refs = tuple(
            require_non_empty_text(
                ref,
                field_name="theory_revision.refuted_entry_id",
                max_length=MAX_IDENTIFIER_LEN,
            )
            for ref in self.refuted_entry_ids
        )
        object.__setattr__(self, "refuted_entry_ids", normalized_refs)
        if self.parent_revision_id is not None:
            object.__setattr__(
                self,
                "parent_revision_id",
                require_non_empty_text(
                    self.parent_revision_id,
                    field_name="theory_revision.parent_revision_id",
                    max_length=MAX_IDENTIFIER_LEN,
                ),
            )
        object.__setattr__(
            self,
            "recorded_at_utc",
            require_utc_timestamp(
                self.recorded_at_utc,
                field_name="theory_revision.recorded_at_utc",
            ),
        )
        if not isinstance(self.notes, str):
            raise RealityEvalContractError(
                "Campo 'theory_revision.notes' deve ser string.",
                code=RealityEvalErrorCode.INVALID_CONTRACT,
            )
        object.__setattr__(self, "notes", normalize_utf8_nfc(self.notes))

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística do registro de revisão."""
        return {
            "holdout_rmse": self.holdout_rmse,
            "holdout_split_digest": self.holdout_split_digest,
            "hypothesis_expression": self.hypothesis_expression,
            "hypothesis_id": self.hypothesis_id,
            "lab_id": self.lab_id,
            "notes": self.notes,
            "parent_revision_id": self.parent_revision_id,
            "phase": self.phase.value,
            "provenance_kind": self.provenance_kind.value,
            "recorded_at_utc": self.recorded_at_utc,
            "refuted_entry_ids": list(self.refuted_entry_ids),
            "revision_id": self.revision_id,
            "status": self.status.value,
            "train_split_digest": self.train_split_digest,
        }

    def canonical_digest(self) -> str:
        """Calcula digest SHA-256 JCS separado por domínio do registro de revisão."""
        return domain_sha256_jcs(THEORY_REVISION_DOMAIN, self.to_canonical_dict())


# =============================================================================
# Contratos PROV-DM / RO-Crate 1.3
# =============================================================================


@dataclass(frozen=True)
class ProvNodeRecord:
    """Nó canônico `PROV-DM` (`Entity`, `Activity` ou `Agent`) para RO-Crate 1.3."""

    node_id: str
    prov_kind: ProvNodeKind
    name: str
    schema_type: str
    content_digest: str | None = None
    attributes: tuple[tuple[str, str | int | float | bool], ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "node_id",
            require_non_empty_text(
                self.node_id,
                field_name="prov_node.node_id",
                max_length=MAX_IDENTIFIER_LEN,
                error_cls=ProvRoCrateIntegrityError,
            ),
        )
        if not isinstance(self.prov_kind, ProvNodeKind):
            raise ProvRoCrateIntegrityError(
                "Campo 'prov_node.prov_kind' deve ser ProvNodeKind (Entity|Activity|Agent).",
                code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
            )
        object.__setattr__(
            self,
            "name",
            require_non_empty_text(
                self.name,
                field_name="prov_node.name",
                error_cls=ProvRoCrateIntegrityError,
            ),
        )
        object.__setattr__(
            self,
            "schema_type",
            require_non_empty_text(
                self.schema_type,
                field_name="prov_node.schema_type",
                max_length=MAX_IDENTIFIER_LEN,
                error_cls=ProvRoCrateIntegrityError,
            ),
        )
        if self.content_digest is not None:
            object.__setattr__(
                self,
                "content_digest",
                require_sha256_hex(
                    self.content_digest,
                    field_name="prov_node.content_digest",
                    error_cls=ProvRoCrateIntegrityError,
                ),
            )
        seen: set[str] = set()
        cleaned_attrs: list[tuple[str, str | int | float | bool]] = []
        for pair in self.attributes:
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise ProvRoCrateIntegrityError(
                    "Atributo PROV-DM inválido: esperado par (chave, escalar).",
                    code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
                )
            k_raw, v_raw = pair
            key = require_non_empty_text(
                k_raw,
                field_name="prov_node.attribute_key",
                max_length=128,
                error_cls=ProvRoCrateIntegrityError,
            )
            if key in seen:
                raise ProvRoCrateIntegrityError(
                    f"Chave de atributo duplicada '{key}' no nó '{self.node_id}'.",
                    code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
                )
            seen.add(key)
            if isinstance(v_raw, bool) or isinstance(v_raw, int):
                cleaned_val: str | int | float | bool = v_raw
            elif isinstance(v_raw, float):
                cleaned_val = require_finite_float(
                    v_raw,
                    field_name=f"prov_node.attributes[{key!r}]",
                    error_cls=ProvRoCrateIntegrityError,
                )
            elif isinstance(v_raw, str):
                cleaned_val = normalize_utf8_nfc(v_raw)
            else:
                raise ProvRoCrateIntegrityError(
                    f"Valor de atributo não escalar em '{self.node_id}.{key}'.",
                    code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
                )
            cleaned_attrs.append((key, cleaned_val))
        cleaned_attrs.sort(key=lambda item: item[0])
        object.__setattr__(self, "attributes", tuple(cleaned_attrs))

    def to_ro_crate_entity(self) -> dict[str, Any]:
        """Converte nó PROV-DM em entrada JSON-LD para `@graph` do `RO-Crate 1.3`."""
        entry: dict[str, Any] = {
            "@id": self.node_id,
            "@type": [self.schema_type, f"prov:{self.prov_kind.value}"],
            "name": self.name,
            "provKind": self.prov_kind.value,
        }
        if self.content_digest is not None:
            entry["sha256"] = self.content_digest
        if self.attributes:
            entry["arkheAttributes"] = dict(self.attributes)
        return entry


@dataclass(frozen=True)
class ProvRelationRecord:
    """Relação direcionada `PROV-DM` (`wasGeneratedBy`, `used`, `wasDerivedFrom`, `wasAssociatedWith`)."""

    relation_id: str
    relation: ProvRelationKind
    source_id: str
    target_id: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "relation_id",
            require_non_empty_text(
                self.relation_id,
                field_name="prov_relation.relation_id",
                max_length=MAX_IDENTIFIER_LEN,
                error_cls=ProvRoCrateIntegrityError,
            ),
        )
        if not isinstance(self.relation, ProvRelationKind):
            raise ProvRoCrateIntegrityError(
                "Campo 'prov_relation.relation' deve ser ProvRelationKind.",
                code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
            )
        object.__setattr__(
            self,
            "source_id",
            require_non_empty_text(
                self.source_id,
                field_name="prov_relation.source_id",
                max_length=MAX_IDENTIFIER_LEN,
                error_cls=ProvRoCrateIntegrityError,
            ),
        )
        object.__setattr__(
            self,
            "target_id",
            require_non_empty_text(
                self.target_id,
                field_name="prov_relation.target_id",
                max_length=MAX_IDENTIFIER_LEN,
                error_cls=ProvRoCrateIntegrityError,
            ),
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna dicionário canônico da relação PROV-DM."""
        return {
            "relation": self.relation.value,
            "relation_id": self.relation_id,
            "source_id": self.source_id,
            "target_id": self.target_id,
        }


@dataclass(frozen=True)
class RoCrate13ProvBundle:
    """Pacote verificável `RO-Crate 1.3` + `PROV-DM` (`ro-crate-metadata.json`)."""

    bundle_id: str
    crate_name: str
    crate_description: str
    provenance_kind: DataProvenanceKind
    created_at_utc: str
    nodes: tuple[ProvNodeRecord, ...]
    relations: tuple[ProvRelationRecord, ...]
    ro_crate_metadata: Mapping[str, Any]
    manifest_digest: str
    evidence_graph_gai: str | None = None
    evidence_graph_digest: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "bundle_id",
            require_non_empty_text(
                self.bundle_id,
                field_name="ro_crate.bundle_id",
                max_length=MAX_IDENTIFIER_LEN,
                error_cls=ProvRoCrateIntegrityError,
            ),
        )
        object.__setattr__(
            self,
            "crate_name",
            require_non_empty_text(
                self.crate_name,
                field_name="ro_crate.crate_name",
                error_cls=ProvRoCrateIntegrityError,
            ),
        )
        object.__setattr__(
            self,
            "crate_description",
            require_non_empty_text(
                self.crate_description,
                field_name="ro_crate.crate_description",
                error_cls=ProvRoCrateIntegrityError,
            ),
        )
        if not isinstance(self.provenance_kind, DataProvenanceKind):
            raise ProvRoCrateIntegrityError(
                "Campo 'ro_crate.provenance_kind' deve ser DataProvenanceKind.",
                code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
            )
        object.__setattr__(
            self,
            "created_at_utc",
            require_utc_timestamp(
                self.created_at_utc,
                field_name="ro_crate.created_at_utc",
                error_cls=ProvRoCrateIntegrityError,
            ),
        )
        object.__setattr__(
            self,
            "manifest_digest",
            require_sha256_hex(
                self.manifest_digest,
                field_name="ro_crate.manifest_digest",
                error_cls=ProvRoCrateIntegrityError,
            ),
        )
        if self.evidence_graph_digest is not None:
            object.__setattr__(
                self,
                "evidence_graph_digest",
                require_sha256_hex(
                    self.evidence_graph_digest,
                    field_name="ro_crate.evidence_graph_digest",
                    error_cls=ProvRoCrateIntegrityError,
                ),
            )

    def ro_crate_metadata_json(self) -> str:
        """Serializa `ro-crate-metadata.json` em JSON canônico JCS UTF-8."""
        return jcs_canonical_bytes(self.ro_crate_metadata).decode("utf-8") + "\n"


# =============================================================================
# Contrato ConsciousnessResearchExtension (Disciplina Epistêmica Estrita)
# =============================================================================


@dataclass(frozen=True)
class ConsciousnessResearchExtension:
    """Extensão de pesquisa de indicadores funcionais sob disciplina epistêmica estrita.

    Invariantes fail-closed:
    - Zero afirmações fenomenais não falsificáveis (`qualia`, `consciência fenomenal`,
      `senciência`, `experiência subjetiva`, IIT `Phi`/`Φ`, etc.);
    - `phenomenal_claim_asserted` deve ser estritamente `False`;
    - Exige hipótese operacional falsificável e protocolo de teste/ablação explícito;
    - Exige rótulo epistêmico compatível com `EpistemicDisciplineLabel`.
    """

    extension_id: str
    research_question: str
    operational_hypothesis: str
    falsifiable_prediction: str
    ablation_or_test_protocol: str
    epistemic_label: EpistemicDisciplineLabel
    provenance_kind: DataProvenanceKind
    phenomenal_claim_asserted: bool = False
    notes: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "extension_id",
            require_non_empty_text(
                self.extension_id,
                field_name="consciousness_ext.extension_id",
                max_length=MAX_IDENTIFIER_LEN,
                error_cls=PhenomenalClaimBlockedError,
            ),
        )
        if not isinstance(self.phenomenal_claim_asserted, bool) or self.phenomenal_claim_asserted:
            raise PhenomenalClaimBlockedError(
                "Afirmação fenomenal explicitamente bloqueada: "
                "'phenomenal_claim_asserted' deve ser False.",
                code=RealityEvalErrorCode.PHENOMENAL_CLAIM_BLOCKED,
            )
        if not isinstance(self.epistemic_label, EpistemicDisciplineLabel):
            raise PhenomenalClaimBlockedError(
                "Campo 'epistemic_label' deve ser EpistemicDisciplineLabel.",
                code=RealityEvalErrorCode.UNFALSIFIABLE_CLAIM_BLOCKED,
            )
        if not isinstance(self.provenance_kind, DataProvenanceKind):
            raise PhenomenalClaimBlockedError(
                "Campo 'provenance_kind' deve ser DataProvenanceKind.",
                code=RealityEvalErrorCode.INVALID_CONTRACT,
            )

        text_fields = {
            "research_question": self.research_question,
            "operational_hypothesis": self.operational_hypothesis,
            "falsifiable_prediction": self.falsifiable_prediction,
            "ablation_or_test_protocol": self.ablation_or_test_protocol,
        }
        for fname, raw_val in text_fields.items():
            cleaned = require_non_empty_text(
                raw_val,
                field_name=f"consciousness_ext.{fname}",
                error_cls=PhenomenalClaimBlockedError,
                code=RealityEvalErrorCode.UNFALSIFIABLE_CLAIM_BLOCKED,
            )
            markers = detect_phenomenal_markers(cleaned)
            if markers:
                raise PhenomenalClaimBlockedError(
                    f"Afirmação fenomenal não falsificável bloqueada em '{fname}': "
                    f"marcadores={list(markers)}.",
                    code=RealityEvalErrorCode.PHENOMENAL_CLAIM_BLOCKED,
                )
            object.__setattr__(self, fname, cleaned)

        if not isinstance(self.notes, str):
            raise PhenomenalClaimBlockedError(
                "Campo 'consciousness_ext.notes' deve ser string.",
                code=RealityEvalErrorCode.INVALID_CONTRACT,
            )
        cleaned_notes = normalize_utf8_nfc(self.notes)
        note_markers = detect_phenomenal_markers(cleaned_notes)
        if note_markers:
            raise PhenomenalClaimBlockedError(
                f"Afirmação fenomenal não falsificável bloqueada em 'notes': "
                f"marcadores={list(note_markers)}.",
                code=RealityEvalErrorCode.PHENOMENAL_CLAIM_BLOCKED,
            )
        object.__setattr__(self, "notes", cleaned_notes)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística da extensão."""
        return {
            "ablation_or_test_protocol": self.ablation_or_test_protocol,
            "epistemic_label": self.epistemic_label.value,
            "extension_id": self.extension_id,
            "falsifiable_prediction": self.falsifiable_prediction,
            "notes": self.notes,
            "operational_hypothesis": self.operational_hypothesis,
            "phenomenal_claim_asserted": self.phenomenal_claim_asserted,
            "provenance_kind": self.provenance_kind.value,
            "research_question": self.research_question,
        }

    def canonical_digest(self) -> str:
        """Calcula digest SHA-256 JCS separado por domínio."""
        return domain_sha256_jcs(CONSCIOUSNESS_EXT_DOMAIN, self.to_canonical_dict())


# =============================================================================
# Contrato de Avaliação de Hipótese e Relatório RC-LAB-001
# =============================================================================


@dataclass(frozen=True)
class CandidateHypothesisEvaluation:
    """Resultado imutável da avaliação independente de uma hipótese simbólica."""

    hypothesis_id: str
    family: str
    expression: str
    parameters: tuple[tuple[str, float], ...]
    train_rmse: float
    holdout_rmse: float
    falsification_threshold: float
    status: HypothesisStatus
    provenance_kind: DataProvenanceKind

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica da avaliação da hipótese."""
        return {
            "expression": self.expression,
            "falsification_threshold": self.falsification_threshold,
            "family": self.family,
            "holdout_rmse": self.holdout_rmse,
            "hypothesis_id": self.hypothesis_id,
            "parameters": dict(self.parameters),
            "provenance_kind": self.provenance_kind.value,
            "status": self.status.value,
            "train_rmse": self.train_rmse,
        }


@dataclass(frozen=True)
class RcLab001Report:
    """Relatório completo e verificável do laboratório `RC-LAB-001` (*Symbolic Law Discovery*)."""

    lab_id: str
    seed: int
    provenance_kind: DataProvenanceKind
    vault_seal_digest: str
    train_split_digest: str
    holdout_split_digest: str
    discovered_hypothesis: CandidateHypothesisEvaluation
    evaluated_hypotheses: tuple[CandidateHypothesisEvaluation, ...]
    revision_records: tuple[TheoryRevisionRecord, ...]
    negative_evidence_entries: tuple[NegativeEvidenceEntry, ...]
    negative_ledger_head_digest: str
    ro_crate_bundle: RoCrate13ProvBundle
    evidence_graph_gai: str
    evidence_graph_digest: str


__all__ = [
    "CANONICAL_REVISION_CYCLE",
    "CONSCIOUSNESS_EXT_DOMAIN",
    "FORBIDDEN_PHENOMENAL_MARKERS",
    "FORBIDDEN_PHI_ASSIGNMENT_RE",
    "GENESIS_CHAIN_DIGEST",
    "HOLDOUT_SPLIT_DOMAIN",
    "HOLDOUT_VAULT_SEAL_DOMAIN",
    "MAX_IDENTIFIER_LEN",
    "MAX_TEXT_FIELD_LEN",
    "NEGATIVE_LEDGER_ENTRY_DOMAIN",
    "PROV_DM_NAMESPACE",
    "RC_LAB_001_ID",
    "RC_LAB_001_NAME",
    "REALITY_EVAL_SCHEMA_VERSION",
    "REQUIRED_PROV_DM_RELATIONS",
    "RO_CRATE_13_CONFORMS_TO",
    "RO_CRATE_13_CONTEXT",
    "RO_CRATE_METADATA_FILENAME",
    "RO_CRATE_PROV_BUNDLE_DOMAIN",
    "THEORY_REVISION_DOMAIN",
    "CandidateHypothesisEvaluation",
    "ConsciousnessResearchExtension",
    "DataProvenanceKind",
    "DataSample",
    "EpistemicDisciplineLabel",
    "HoldoutLeakageError",
    "HoldoutVaultProtocol",
    "HypothesisStatus",
    "NegativeEvidenceEntry",
    "NegativeEvidenceLedgerProtocol",
    "NegativeEvidenceTamperError",
    "PhenomenalClaimBlockedError",
    "ProvNodeKind",
    "ProvNodeRecord",
    "ProvRelationKind",
    "ProvRelationRecord",
    "ProvRoCrateIntegrityError",
    "RcLab001Report",
    "RealityEvalContractError",
    "RealityEvalErrorCode",
    "RevisionPhase",
    "RoCrate13ProvBundle",
    "SplitManifest",
    "SplitRole",
    "TheoryRevisionRecord",
    "detect_phenomenal_markers",
    "domain_sha256_jcs",
    "normalize_epistemic_claim_text",
    "require_finite_float",
    "require_non_empty_text",
    "require_sha256_hex",
    "require_utc_timestamp",
]
