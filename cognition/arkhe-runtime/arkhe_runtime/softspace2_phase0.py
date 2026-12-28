"""Registro executável de congelamento da Phase 0 (`OD-01`–`OD-25`) do `SOFTSPACE2-CORE-CONTRACT`.

Preserva o status **`DRAFT / NOT FROZEN`** até que todas as 25 decisões abertas
(`OD-01`–`OD-25`) estejam formalmente fechadas com evidência em `pt-BR` (`ADR-021`)
e validadas mecanicamente em modo fail-closed.

Fronteiras canônicas de não-duplicação:
- **Capacidade/Quantização:** impõe unidade explícita (`GB_DECIMAL` vs `GIB_BINARY`)
  com piso verificável de **13,5 GB decimais (`13_500_000_000` bytes)** para pesos
  4-bit de modelos 27B; rejeita entradas sem unidade ou abaixo do piso.
- **Criptografia PQC vs Clássica:** referencia `arkhe/safe-core-monorepo/crates/arkhe-pqc-core`
  (NIST FIPS 204 `ML-DSA-65/87` e NIST FIPS 205 `SLH-DSA-SHA2-128s`) e
  `docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md`; rotula explicitamente `Ed25519`
  (`model_artifact_manifest.py:51`) como `CLASSICAL_ED25519` e rejeita fail-closed
  qualquer classificação de `Ed25519` como pós-quântico.
- **LGPD (`OD-23`) e Multi-Tenant:** referencia `6YhdAFMPkzo` (`PiiMaskVault`,
  crypto-shredding + `RetractionEvent` append-only em `arkhe-wormgraph`) e
  `gJds5lxZPoI` (`arkhe-chain#1664` `RetrievalSecurityContext`).
- **Política Documental (`ADR-021`):** exige redação e evidência em `pt-BR` antes de
  qualquer selagem em `MANIFEST.sha256` (`scripts/source_manifest.py`).
- **Canonicalização (`F0-I03`):** todo digest de manifesto de congelamento e evidência
  de decisão `OD-XX` impõe disciplina `UTF-8 -> NFC -> RFC 8785 JCS` fail-closed,
  rejeitando UTF-8 inválido, valores não finitos (`NaN`/`Inf`) e colisões de chave NFC.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from enum import Enum
from pathlib import Path
from typing import Any

from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    jcs_canonical_bytes,
)

# ---------------------------------------------------------------------------
# Constantes canônicas da Phase 0 (`SOFTSPACE2-CORE-CONTRACT` v2.2.0-draft)
# ---------------------------------------------------------------------------

SOFTSPACE2_CONTRACT_ID: str = "SOFTSPACE2-CORE-CONTRACT"
SOFTSPACE2_CONTRACT_VERSION: str = "v2.2.0-draft"
SOFTSPACE2_PHASE0_SCHEMA_VERSION: str = "arkhe.softspace2.phase0-freeze.v1"
PHASE0_FREEZE_MANIFEST_DOMAIN: bytes = b"ARKHE:SOFTSPACE2:PHASE0:FREEZE:v1\x00"
PHASE0_DECISION_EVIDENCE_DOMAIN: bytes = b"ARKHE:SOFTSPACE2:PHASE0:OD:v1\x00"
CANONICAL_SOFTSPACE2_CONTRACT_RELPATH: str = "docs/contracts/SOFTSPACE2-CORE-CONTRACT.md"

PHASE0_OD_IDS: tuple[str, ...] = tuple(f"OD-{index:02d}" for index in range(1, 26))
_PHASE0_OD_ID_SET: frozenset[str] = frozenset(PHASE0_OD_IDS)

BYTES_PER_GB_DECIMAL: int = 1_000_000_000
BYTES_PER_GIB_BINARY: int = 1_073_741_824
MIN_27B_4BIT_GB_DECIMAL: Decimal = Decimal("13.5")
MIN_27B_4BIT_BYTES: int = 13_500_000_000

REQUIRED_CONTRACT_LOCALE: str = "pt-BR"

CANONICAL_PQC_CRATE_REF: str = "arkhe/safe-core-monorepo/crates/arkhe-pqc-core"
CANONICAL_ZERO_TRUST_MATRIX_REF: str = "docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md"
CANONICAL_MODEL_MANIFEST_REF: str = (
    "cognition/arkhe-runtime/arkhe_runtime/model_artifact_manifest.py:51"
)
CANONICAL_LGPD_REF: str = "6YhdAFMPkzo"
CANONICAL_MULTITENANT_REF: str = "gJds5lxZPoI"
CANONICAL_DOCUMENT_POLICY_ADR: str = "ADR-021"
CANONICAL_SOURCE_MANIFEST_SCRIPT: str = "scripts/source_manifest.py"

CANONICAL_PHASE0_REFERENCES: Mapping[str, str] = {
    "pqc_crate": CANONICAL_PQC_CRATE_REF,
    "zero_trust_matrix": CANONICAL_ZERO_TRUST_MATRIX_REF,
    "model_manifest_ed25519": CANONICAL_MODEL_MANIFEST_REF,
    "lgpd_od23": (
        f"{CANONICAL_LGPD_REF} (PiiMaskVault, crypto-shredding + RetractionEvent "
        "append-only em arkhe-wormgraph)"
    ),
    "multi_tenant": f"{CANONICAL_MULTITENANT_REF} (arkhe-chain#1664 RetrievalSecurityContext)",
    "document_policy": f"{CANONICAL_DOCUMENT_POLICY_ADR} ({CANONICAL_SOURCE_MANIFEST_SCRIPT})",
}

_CLASSICAL_ED25519_ALIASES: frozenset[str] = frozenset(
    {
        "ed25519",
        "ed25519-dalek",
        "classical-ed25519",
    }
)
_PQC_FIPS_204_ALIASES: frozenset[str] = frozenset(
    {
        "ml-dsa",
        "ml-dsa-44",
        "ml-dsa-65",
        "ml-dsa-87",
        "fips-204",
        "fips204",
        "pqc-fips-204-ml-dsa",
    }
)
_PQC_FIPS_205_ALIASES: frozenset[str] = frozenset(
    {
        "slh-dsa",
        "slh-dsa-128s",
        "slh-dsa-sha2-128s",
        "slh-dsa-sha2-128f",
        "slh-dsa-shake-128s",
        "fips-205",
        "fips205",
        "pqc-fips-205-slh-dsa",
    }
)

_PQC_KEYWORD_RE = re.compile(
    r"\b(?:pqc|post[- ]?quantum|p[oó]s[- ]?qu[aâ]nt(?:ic[oa]s?)?|"
    r"fips[- ]?20[45]|ml[- ]?dsa(?:[- ]?(?:44|65|87))?|slh[- ]?dsa)\b",
    re.IGNORECASE,
)
_ED25519_MENTION_RE = re.compile(r"\bed25519\b", re.IGNORECASE)
_ED25519_AS_PQC_CLAIM_RE = re.compile(
    r"(?:\bed25519\b[^.\n;]{0,80}?\b(?:como\s+|é\s+|eh\s+|is\s+|as\s+|"
    r"equivalente\s+a\s+|classificad[oa]\s+como\s+|rotulad[oa]\s+como\s+|"
    r"assinatura\s+)?"
    r"(?:pqc|post[- ]?quantum|p[oó]s[- ]?qu[aâ]nt(?:ic[oa]s?)?|fips[- ]?20[45]|ml[- ]?dsa|slh[- ]?dsa)\b)"
    r"|(?:\b(?:pqc|post[- ]?quantum|p[oó]s[- ]?qu[aâ]nt(?:ic[oa]s?)?)[- _]+ed25519\b)"
    r"|(?:\bed25519[- _]+(?:pqc|post[- ]?quantum|p[oó]s[- ]?qu[aâ]nt(?:ic[oa]s?)?)\b)",
    re.IGNORECASE,
)
_EXPLICIT_NEGATION_RE = re.compile(
    r"\b(?:n[aã]o\s+(?:é|eh|classificar|rotular|usar|tratar)|sem\s+classificar|"
    r"n[aã]o\s+pqc|not\s+pqc|proibi[çc][aã]o|rejeita|separa[çc][aã]o|versus|\bvs\b)\b",
    re.IGNORECASE,
)
_FORBIDDEN_PT_PT_RE = re.compile(
    r"\b(?:"
    + "fich"
    + "eiro(?:s)?|"
    + "reg"
    + "isto(?:s)?|"
    + "artef"
    + "acto(?:s)?|"
    + "control"
    + "o(?:s)?|"
    + "utiliz"
    + "ador(?:es)?"
    + r")\b",
    re.IGNORECASE,
)

# Catálogo canônico de títulos e referências cruzadas para OD-01..OD-25 (pt-BR)
_PHASE0_OD_CATALOG: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "OD-01",
        "Fronteira de escopo e congelamento formal do SOFTSPACE2-CORE-CONTRACT v2.2.0-draft",
        (SOFTSPACE2_CONTRACT_ID, SOFTSPACE2_CONTRACT_VERSION),
    ),
    (
        "OD-02",
        "Unidades explícitas de capacidade (GB_DECIMAL vs GIB_BINARY) e piso 13,5 GB decimais para 27B 4-bit",
        ("GB_DECIMAL", "GIB_BINARY", "13_500_000_000 bytes"),
    ),
    (
        "OD-03",
        "Perfil de quantização 4-bit e orçamento de memória dos pesos 27B sem truncamento implícito",
        ("27b-4bit", "MIN_27B_4BIT_BYTES=13_500_000_000"),
    ),
    (
        "OD-04",
        "Separação criptográfica estrita entre Ed25519 clássico e PQC NIST FIPS 204/205",
        (
            CANONICAL_PQC_CRATE_REF,
            CANONICAL_ZERO_TRUST_MATRIX_REF,
            CANONICAL_MODEL_MANIFEST_REF,
        ),
    ),
    (
        "OD-05",
        "Política de contextos estritos FIPS 204 (ML-DSA-65/87) e FIPS 205 (SLH-DSA-SHA2-128s)",
        (CANONICAL_PQC_CRATE_REF, CANONICAL_ZERO_TRUST_MATRIX_REF),
    ),
    (
        "OD-06",
        "Ciclo de vida determinístico de blocos KV (HOT, WARM_PAGED, EVICTED, ZEROIZED)",
        ("cognition/arkhe-runtime/arkhe_runtime/softspace2_kv_lifecycle.py",),
    ),
    (
        "OD-07",
        "Política de paginação e despejo determinístico sob seed fixa",
        ("cognition/arkhe-runtime/arkhe_runtime/softspace2_kv_lifecycle.py",),
    ),
    (
        "OD-08",
        "Zeragem de buffers KV na troca de tenant e prevenção de vazamento residual",
        (
            CANONICAL_MULTITENANT_REF,
            "arkhe-chain#1664",
            "RetrievalSecurityContext",
        ),
    ),
    (
        "OD-09",
        "Isolamento multi-tenant acoplado a RetrievalSecurityContext",
        (
            CANONICAL_MULTITENANT_REF,
            "arkhe-chain#1664",
            "cognition/arkhe-rag/src/retrieval.rs",
            "RetrievalSecurityContext",
        ),
    ),
    (
        "OD-10",
        "Contrato de serving local com digest de modelo pinado (ollama, vllm, azure)",
        ("apps/arkhe-ask/src/providers/local_serving.rs",),
    ),
    (
        "OD-11",
        "Contrato de telemetria e orçamentos de latência sem bypass de segurança",
        ("ops/prometheus/slo-rules.yml",),
    ),
    (
        "OD-12",
        "Controle de admissão fail-closed e precedência de vetos de segurança",
        ("docs/SECURITY-MODEL.md",),
    ),
    (
        "OD-13",
        "Fronteira de não-custódia de chaves privadas no plano de cognição",
        (CANONICAL_ZERO_TRUST_MATRIX_REF, "docs/SECURITY-MODEL.md"),
    ),
    (
        "OD-14",
        "Autenticação delegada IPC/MCP com janela temporal e modo não custodial",
        (CANONICAL_ZERO_TRUST_MATRIX_REF,),
    ),
    (
        "OD-15",
        "Propagação de taint em memória recuperada e barreira anti-injeção de prompt",
        ("cognition/arkhe-runtime/arkhe_runtime/softspace2_governance.py",),
    ),
    (
        "OD-16",
        "Escada de evidência verificável (SPECIFIED até INDEPENDENTLY_REPRODUCED)",
        ("cognition/arkhe-runtime/arkhe_runtime/softspace2_governance.py",),
    ),
    (
        "OD-17",
        "Verificação independente de recibos e trilha de auditoria reproduzível",
        ("cognition/arkhe-runtime/arkhe_runtime/eval_receipt.py",),
    ),
    (
        "OD-18",
        "Integridade de manifestos anti-adulteração e cadeia SHA-256",
        (CANONICAL_SOURCE_MANIFEST_SCRIPT, "MANIFEST.sha256"),
    ),
    (
        "OD-19",
        "Pinagem de versões de modelo e proibição de aliases mutáveis no ModelRegistry",
        (CANONICAL_MODEL_MANIFEST_REF,),
    ),
    (
        "OD-20",
        "Política de rotação e revogação de chaves sem ruptura de verificação histórica",
        (CANONICAL_ZERO_TRUST_MATRIX_REF,),
    ),
    (
        "OD-21",
        "Critérios de replay determinístico e verificação cruzada de invariantes",
        ("cognition/arkhe-runtime/arkhe_runtime/experiment_contract.py",),
    ),
    (
        "OD-22",
        "Limites de quarentena, contenção e recuperação auditável",
        ("cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py",),
    ),
    (
        "OD-23",
        "Conformidade LGPD com PiiMaskVault, crypto-shredding e RetractionEvent append-only em arkhe-wormgraph",
        (
            CANONICAL_LGPD_REF,
            "PiiMaskVault",
            "crypto-shredding",
            "RetractionEvent",
            "arkhe-wormgraph",
        ),
    ),
    (
        "OD-24",
        "Política documental pt-BR obrigatória antes de qualquer selagem em MANIFEST.sha256",
        (CANONICAL_DOCUMENT_POLICY_ADR, CANONICAL_SOURCE_MANIFEST_SCRIPT),
    ),
    (
        "OD-25",
        "Critério final de promoção de DRAFT / NOT FROZEN para FROZEN após 25/25 ODs fechadas",
        (SOFTSPACE2_CONTRACT_ID, CANONICAL_DOCUMENT_POLICY_ADR),
    ),
)


# ---------------------------------------------------------------------------
# Utilitários puros de validação e hashing
# ---------------------------------------------------------------------------


def _is_valid_sha256_hex(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        return False
    if value == "0" * 64:
        return False
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return False
    return len(raw) == 32


def _normalize_algorithm(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    return raw.strip().lower().replace("_", "-").replace(" ", "-")


def _is_27b_4bit_profile(model_profile: str) -> bool:
    normalized = model_profile.lower().replace("-", "").replace("_", "").replace(" ", "")
    return "27b" in normalized and "4bit" in normalized


def _claims_ed25519_is_pqc(text: str) -> bool:
    if not text or not _ED25519_MENTION_RE.search(text):
        return False
    if not _PQC_KEYWORD_RE.search(text):
        return False
    if _EXPLICIT_NEGATION_RE.search(text):
        return False
    return bool(_ED25519_AS_PQC_CLAIM_RE.search(text))


def _parse_positive_decimal(value: Decimal | int | float | str) -> Decimal:
    if isinstance(value, bool):
        raise Phase0FreezeError(
            "Valor de capacidade não pode ser booleano",
            reason="invalid_capacity_value",
            invariant="PHASE0-CAPACITY",
        )
    try:
        if isinstance(value, Decimal):
            parsed = value
        elif isinstance(value, int):
            parsed = Decimal(value)
        elif isinstance(value, float):
            parsed = Decimal(str(value))
        elif isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                raise InvalidOperation("empty")
            parsed = Decimal(stripped)
        else:
            raise InvalidOperation("unsupported type")
    except InvalidOperation as exc:
        raise Phase0FreezeError(
            f"Valor numérico inválido para capacidade: {value!r}",
            reason="invalid_capacity_value",
            invariant="PHASE0-CAPACITY",
        ) from exc

    if not parsed.is_finite() or parsed <= 0:
        raise Phase0FreezeError(
            f"Valor de capacidade deve ser finito e estritamente positivo: {value!r}",
            reason="non_positive_capacity_value",
            invariant="PHASE0-CAPACITY",
        )
    return parsed


def _compute_freeze_manifest_sha256(payload: Mapping[str, Any]) -> str:
    """Computa SHA-256 com separação de domínio sob `UTF-8 -> NFC -> RFC 8785 JCS` (`F0-I03`)."""
    try:
        canonical = jcs_canonical_bytes(payload)
    except ExperimentContractError as exc:
        raise Phase0FreezeError(
            f"Canonicalização UTF-8 -> NFC -> RFC 8785 JCS rejeitada no manifesto Phase 0: {exc}",
            reason="invalid_jcs_canonical_payload",
            invariant="F0-I03",
        ) from exc
    return hashlib.sha256(PHASE0_FREEZE_MANIFEST_DOMAIN + canonical).hexdigest()


def default_contract_path() -> Path:
    """Retorna o caminho canônico de `docs/contracts/SOFTSPACE2-CORE-CONTRACT.md` no repositório."""
    repo_root = Path(__file__).resolve().parents[3]
    return repo_root / CANONICAL_SOFTSPACE2_CONTRACT_RELPATH


def compute_decision_evidence_sha256(decision_id: str, canonical_section_body: str) -> str:
    """Computa SHA-256 determinístico (`UTF-8 -> NFC`, `F0-I03`) com separação de domínio para `OD-XX`."""
    if not isinstance(decision_id, str) or not isinstance(canonical_section_body, str):
        raise Phase0FreezeError(
            "decision_id e canonical_section_body devem ser strings UTF-8 válidas",
            reason="invalid_evidence_utf8",
            invariant="F0-I03",
        )
    try:
        decision_id.encode("utf-8", errors="strict")
        canonical_section_body.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise Phase0FreezeError(
            f"Evidência Phase 0 contém sequência inválida em UTF-8: {exc}",
            reason="invalid_evidence_utf8",
            invariant="F0-I03",
        ) from exc
    normalized_id = unicodedata.normalize("NFC", decision_id.strip())
    normalized_body = unicodedata.normalize(
        "NFC",
        canonical_section_body.replace("\r\n", "\n").strip(),
    )
    payload = (
        PHASE0_DECISION_EVIDENCE_DOMAIN
        + normalized_id.encode("utf-8", errors="strict")
        + b"\x00"
        + normalized_body.encode("utf-8", errors="strict")
    )
    return hashlib.sha256(payload).hexdigest()


# ---------------------------------------------------------------------------
# Enumerações e exceção fail-closed
# ---------------------------------------------------------------------------


class ContractFreezeStatus(str, Enum):
    """Status normativo de congelamento do `SOFTSPACE2-CORE-CONTRACT`."""

    DRAFT_NOT_FROZEN = "DRAFT / NOT FROZEN"
    FROZEN = "FROZEN"


class DecisionState(str, Enum):
    """Estado de fechamento de uma decisão aberta da Phase 0 (`OD-01`–`OD-25`)."""

    OPEN = "OPEN"
    CLOSED = "CLOSED"


class CapacityUnit(str, Enum):
    """Unidade explícita obrigatória de capacidade/memória (`GB_DECIMAL` vs `GIB_BINARY`)."""

    GB_DECIMAL = "GB_DECIMAL"
    GIB_BINARY = "GIB_BINARY"

    @property
    def bytes_per_unit(self) -> int:
        """Retorna o fator exato em bytes da unidade."""
        if self is CapacityUnit.GB_DECIMAL:
            return BYTES_PER_GB_DECIMAL
        return BYTES_PER_GIB_BINARY


class CryptoSuiteClass(str, Enum):
    """Classificação criptográfica explícita separando Ed25519 clássico de PQC FIPS 204/205."""

    CLASSICAL_ED25519 = "CLASSICAL_ED25519"
    PQC_FIPS_204_ML_DSA = "PQC_FIPS_204_ML_DSA"
    PQC_FIPS_205_SLH_DSA = "PQC_FIPS_205_SLH_DSA"

    @property
    def is_pqc(self) -> bool:
        """Indica se a suíte pertence às primitivas pós-quânticas de `arkhe-pqc-core`."""
        return self in (
            CryptoSuiteClass.PQC_FIPS_204_ML_DSA,
            CryptoSuiteClass.PQC_FIPS_205_SLH_DSA,
        )


class Phase0FreezeError(ValueError):
    """Exceção fail-closed emitida em violações de congelamento da Phase 0."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "phase0_freeze_rejected",
        decision_id: str | None = None,
        invariant: str | None = None,
    ) -> None:
        self.reason = reason
        self.decision_id = decision_id
        self.invariant = invariant
        prefix = "FAIL_CLOSED:"
        tags = [tag for tag in (invariant, decision_id, reason) if tag]
        tag_str = f" [{'/'.join(tags)}]" if tags else ""
        full_message = message if message.startswith(prefix) else f"{prefix}{tag_str} {message}"
        super().__init__(full_message)


# ---------------------------------------------------------------------------
# Estruturas de contrato da Phase 0
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CapacitySpecification:
    """Especificação de capacidade com unidade explícita (`GB_DECIMAL` ou `GIB_BINARY`)."""

    model_profile: str
    value: Decimal | int | float | str
    unit: CapacityUnit | None


@dataclass(frozen=True)
class CryptoBindingRecord:
    """Vínculo criptográfico auditável entre algoritmo declarado e `CryptoSuiteClass`."""

    suite_class: CryptoSuiteClass
    algorithm: str
    claimed_pqc: bool = False
    source_reference: str = ""
    notes: str = ""


@dataclass(frozen=True)
class OpenDecisionRecord:
    """Registro executável de uma decisão aberta da Phase 0 (`OD-01`–`OD-25`)."""

    decision_id: str
    title: str
    state: DecisionState = DecisionState.OPEN
    evidence_locale: str = REQUIRED_CONTRACT_LOCALE
    evidence_summary: str = ""
    evidence_sha256: str | None = None
    canonical_references: tuple[str, ...] = ()
    capacity_spec: CapacitySpecification | None = None
    crypto_binding: CryptoBindingRecord | None = None


@dataclass(frozen=True)
class Phase0FreezeEvaluation:
    """Resultado determinístico da avaliação de congelamento da Phase 0."""

    contract_id: str
    contract_version: str
    contract_status: ContractFreezeStatus
    promotion_allowed: bool
    closed_decisions: tuple[str, ...]
    open_decisions: tuple[str, ...]
    missing_decisions: tuple[str, ...]
    blocking_reasons: tuple[str, ...]
    freeze_manifest_sha256: str | None
    canonical_references: Mapping[str, str]


# ---------------------------------------------------------------------------
# Avaliador fail-closed de congelamento da Phase 0
# ---------------------------------------------------------------------------


class Phase0FreezeEvaluator:
    """Avalia o registro de decisões `OD-01`–`OD-25` para congelamento da Phase 0."""

    def __init__(
        self,
        *,
        contract_id: str = SOFTSPACE2_CONTRACT_ID,
        contract_version: str = SOFTSPACE2_CONTRACT_VERSION,
    ) -> None:
        self.contract_id = contract_id
        self.contract_version = contract_version

    @classmethod
    def default_draft_registry(cls) -> tuple[OpenDecisionRecord, ...]:
        """Retorna o catálogo canônico inicial `OD-01`–`OD-25` em estado `OPEN`."""
        return tuple(
            OpenDecisionRecord(
                decision_id=decision_id,
                title=title,
                state=DecisionState.OPEN,
                evidence_locale=REQUIRED_CONTRACT_LOCALE,
                evidence_summary="",
                evidence_sha256=None,
                canonical_references=references,
            )
            for decision_id, title, references in _PHASE0_OD_CATALOG
        )

    def validate_capacity(self, spec: CapacitySpecification) -> int:
        """Valida unidade explícita e piso de 13,5 GB decimais (`13_500_000_000` bytes) para 27B 4-bit."""
        if not isinstance(spec, CapacitySpecification):
            raise Phase0FreezeError(
                "Especificação de capacidade inválida: esperado CapacitySpecification",
                reason="invalid_capacity_spec",
                invariant="PHASE0-CAPACITY",
            )
        if not isinstance(spec.model_profile, str) or not spec.model_profile.strip():
            raise Phase0FreezeError(
                "model_profile obrigatório para validação de capacidade",
                reason="missing_model_profile",
                invariant="PHASE0-CAPACITY",
            )
        if not isinstance(spec.unit, CapacityUnit):
            raise Phase0FreezeError(
                "Unidade de capacidade explícita obrigatória (GB_DECIMAL ou GIB_BINARY); "
                f"recebido {spec.unit!r}",
                reason="missing_or_invalid_capacity_unit",
                invariant="PHASE0-CAPACITY",
            )

        decimal_value = _parse_positive_decimal(spec.value)
        total_bytes = int(decimal_value * Decimal(spec.unit.bytes_per_unit))

        if _is_27b_4bit_profile(spec.model_profile) and total_bytes < MIN_27B_4BIT_BYTES:
            raise Phase0FreezeError(
                f"Capacidade para perfil {spec.model_profile!r} ({decimal_value} "
                f"{spec.unit.value} = {total_bytes} bytes) está abaixo do piso "
                f"verificável de {MIN_27B_4BIT_GB_DECIMAL} GB decimais "
                f"({MIN_27B_4BIT_BYTES} bytes)",
                reason="capacity_below_27b_4bit_floor",
                invariant="PHASE0-CAPACITY",
            )

        return total_bytes

    def validate_crypto_binding(self, binding: CryptoBindingRecord) -> CryptoSuiteClass:
        """Valida separação estrita entre `CLASSICAL_ED25519` e PQC FIPS 204/205."""
        if not isinstance(binding, CryptoBindingRecord):
            raise Phase0FreezeError(
                "Vínculo criptográfico inválido: esperado CryptoBindingRecord",
                reason="invalid_crypto_binding",
                invariant="PHASE0-CRYPTO",
            )
        if not isinstance(binding.suite_class, CryptoSuiteClass):
            raise Phase0FreezeError(
                f"CryptoSuiteClass obrigatório e explícito; recebido {binding.suite_class!r}",
                reason="invalid_crypto_suite_class",
                invariant="PHASE0-CRYPTO",
            )

        normalized_alg = _normalize_algorithm(binding.algorithm)
        if not normalized_alg:
            raise Phase0FreezeError(
                "Algoritmo criptográfico obrigatório no vínculo da Phase 0",
                reason="missing_crypto_algorithm",
                invariant="PHASE0-CRYPTO",
            )

        if normalized_alg in _CLASSICAL_ED25519_ALIASES:
            if binding.suite_class is not CryptoSuiteClass.CLASSICAL_ED25519:
                raise Phase0FreezeError(
                    "Ed25519 deve ser rotulado exclusivamente como CLASSICAL_ED25519 "
                    f"(proibido rotular como {binding.suite_class.value})",
                    reason="ed25519_labeled_as_pqc",
                    invariant="PHASE0-CRYPTO",
                )
            if binding.claimed_pqc:
                raise Phase0FreezeError(
                    "Ed25519 (CLASSICAL_ED25519) não pode declarar claimed_pqc=True",
                    reason="ed25519_claimed_as_pqc",
                    invariant="PHASE0-CRYPTO",
                )
            notes_text = f"{binding.notes} {binding.source_reference}".strip()
            if (
                notes_text
                and _PQC_KEYWORD_RE.search(notes_text)
                and not _EXPLICIT_NEGATION_RE.search(notes_text)
            ):
                raise Phase0FreezeError(
                    "Texto associado a Ed25519 (CLASSICAL_ED25519) não pode classificá-lo "
                    "como assinatura pós-quântica (PQC / FIPS 204 / FIPS 205)",
                    reason="ed25519_prose_claims_pqc",
                    invariant="PHASE0-CRYPTO",
                )
            return CryptoSuiteClass.CLASSICAL_ED25519

        if normalized_alg in _PQC_FIPS_204_ALIASES:
            if binding.suite_class is not CryptoSuiteClass.PQC_FIPS_204_ML_DSA:
                raise Phase0FreezeError(
                    f"Algoritmo {binding.algorithm!r} exige suite_class PQC_FIPS_204_ML_DSA; "
                    f"recebido {binding.suite_class.value}",
                    reason="fips204_suite_mismatch",
                    invariant="PHASE0-CRYPTO",
                )
            if not binding.claimed_pqc:
                raise Phase0FreezeError(
                    f"Algoritmo PQC FIPS 204 ({binding.algorithm!r}) exige claimed_pqc=True",
                    reason="pqc_flag_missing",
                    invariant="PHASE0-CRYPTO",
                )
            return CryptoSuiteClass.PQC_FIPS_204_ML_DSA

        if normalized_alg in _PQC_FIPS_205_ALIASES:
            if binding.suite_class is not CryptoSuiteClass.PQC_FIPS_205_SLH_DSA:
                raise Phase0FreezeError(
                    f"Algoritmo {binding.algorithm!r} exige suite_class PQC_FIPS_205_SLH_DSA; "
                    f"recebido {binding.suite_class.value}",
                    reason="fips205_suite_mismatch",
                    invariant="PHASE0-CRYPTO",
                )
            if not binding.claimed_pqc:
                raise Phase0FreezeError(
                    f"Algoritmo PQC FIPS 205 ({binding.algorithm!r}) exige claimed_pqc=True",
                    reason="pqc_flag_missing",
                    invariant="PHASE0-CRYPTO",
                )
            return CryptoSuiteClass.PQC_FIPS_205_SLH_DSA

        raise Phase0FreezeError(
            f"Algoritmo criptográfico não reconhecido na matriz canônica da Phase 0: "
            f"{binding.algorithm!r}",
            reason="unknown_crypto_algorithm",
            invariant="PHASE0-CRYPTO",
        )

    def validate_ptbr_evidence(self, decision: OpenDecisionRecord) -> None:
        """Valida aderência à política documental `pt-BR` (`ADR-021`) antes de selagem."""
        if decision.evidence_locale != REQUIRED_CONTRACT_LOCALE:
            raise Phase0FreezeError(
                f"Evidência da decisão {decision.decision_id} deve estar em pt-BR "
                f"(ADR-021); recebido {decision.evidence_locale!r}",
                reason="invalid_evidence_locale",
                decision_id=decision.decision_id,
                invariant="ADR-021",
            )

        if not isinstance(decision.evidence_summary, str) or not decision.evidence_summary.strip():
            raise Phase0FreezeError(
                f"Decisão {decision.decision_id} fechada exige evidence_summary em pt-BR",
                reason="missing_evidence_summary",
                decision_id=decision.decision_id,
                invariant="ADR-021",
            )

        if not _is_valid_sha256_hex(decision.evidence_sha256):
            raise Phase0FreezeError(
                f"Decisão {decision.decision_id} fechada exige evidence_sha256 "
                "hexadecimal minúsculo de 64 caracteres não nulo",
                reason="invalid_evidence_sha256",
                decision_id=decision.decision_id,
                invariant="ADR-021",
            )

        for field_name, content in (
            ("title", decision.title),
            ("evidence_summary", decision.evidence_summary),
        ):
            if _FORBIDDEN_PT_PT_RE.search(content):
                raise Phase0FreezeError(
                    f"Campo {field_name} da decisão {decision.decision_id} contém termo "
                    "pt-PT proibido pela política pt-BR (ADR-021)",
                    reason="forbidden_pt_pt_term",
                    decision_id=decision.decision_id,
                    invariant="ADR-021",
                )
            if _claims_ed25519_is_pqc(content):
                raise Phase0FreezeError(
                    f"Campo {field_name} da decisão {decision.decision_id} classifica "
                    "Ed25519 como pós-quântico (PQC), violando a separação CLASSICAL_ED25519",
                    reason="ed25519_prose_claims_pqc",
                    decision_id=decision.decision_id,
                    invariant="PHASE0-CRYPTO",
                )

    def evaluate(
        self,
        decisions: Sequence[OpenDecisionRecord],
        *,
        contract_locale: str = REQUIRED_CONTRACT_LOCALE,
        capacity_spec: CapacitySpecification | None = None,
        crypto_bindings: Sequence[CryptoBindingRecord] = (),
    ) -> Phase0FreezeEvaluation:
        """Avalia o conjunto `OD-01`–`OD-25` e determina se o contrato pode ser congelado."""
        if contract_locale != REQUIRED_CONTRACT_LOCALE:
            raise Phase0FreezeError(
                f"Contrato deve ser redigido em pt-BR (ADR-021) antes de qualquer selagem "
                f"em MANIFEST.sha256; recebido {contract_locale!r}",
                reason="invalid_contract_locale",
                invariant="ADR-021",
            )

        validated_capacity_bytes: int | None = None
        if capacity_spec is not None:
            validated_capacity_bytes = self.validate_capacity(capacity_spec)

        validated_suites: list[str] = []
        for binding in crypto_bindings:
            suite = self.validate_crypto_binding(binding)
            validated_suites.append(suite.value)

        records_by_id: dict[str, OpenDecisionRecord] = {}
        for record in decisions:
            if not isinstance(record, OpenDecisionRecord):
                raise Phase0FreezeError(
                    "Registro de decisão inválido: esperado OpenDecisionRecord",
                    reason="invalid_decision_record",
                    invariant="PHASE0-REGISTRY",
                )
            if record.decision_id not in _PHASE0_OD_ID_SET:
                raise Phase0FreezeError(
                    f"Identificador de decisão fora do catálogo canônico OD-01..OD-25: "
                    f"{record.decision_id!r}",
                    reason="unknown_decision_id",
                    decision_id=str(record.decision_id),
                    invariant="PHASE0-REGISTRY",
                )
            if record.decision_id in records_by_id:
                raise Phase0FreezeError(
                    f"Decisão duplicada no registro da Phase 0: {record.decision_id}",
                    reason="duplicate_decision_id",
                    decision_id=record.decision_id,
                    invariant="PHASE0-REGISTRY",
                )
            if not isinstance(record.state, DecisionState):
                raise Phase0FreezeError(
                    f"Estado inválido para decisão {record.decision_id}: {record.state!r}",
                    reason="invalid_decision_state",
                    decision_id=record.decision_id,
                    invariant="PHASE0-REGISTRY",
                )

            if _claims_ed25519_is_pqc(record.title) or _claims_ed25519_is_pqc(
                record.evidence_summary
            ):
                raise Phase0FreezeError(
                    f"Decisão {record.decision_id} classifica Ed25519 como pós-quântico (PQC)",
                    reason="ed25519_prose_claims_pqc",
                    decision_id=record.decision_id,
                    invariant="PHASE0-CRYPTO",
                )

            if record.capacity_spec is not None:
                self.validate_capacity(record.capacity_spec)
            if record.crypto_binding is not None:
                self.validate_crypto_binding(record.crypto_binding)

            if record.state is DecisionState.CLOSED:
                self.validate_ptbr_evidence(record)

            records_by_id[record.decision_id] = record

        closed_ids: list[str] = []
        open_ids: list[str] = []
        missing_ids: list[str] = []

        for decision_id in PHASE0_OD_IDS:
            entry = records_by_id.get(decision_id)
            if entry is None:
                missing_ids.append(decision_id)
            elif entry.state is DecisionState.CLOSED:
                closed_ids.append(decision_id)
            else:
                open_ids.append(decision_id)

        blocking_reasons: list[str] = []
        if missing_ids:
            blocking_reasons.append(f"Decisões ausentes do registro: {', '.join(missing_ids)}")
        if open_ids:
            blocking_reasons.append(f"Decisões ainda em estado OPEN: {', '.join(open_ids)}")

        if blocking_reasons:
            return Phase0FreezeEvaluation(
                contract_id=self.contract_id,
                contract_version=self.contract_version,
                contract_status=ContractFreezeStatus.DRAFT_NOT_FROZEN,
                promotion_allowed=False,
                closed_decisions=tuple(closed_ids),
                open_decisions=tuple(open_ids),
                missing_decisions=tuple(missing_ids),
                blocking_reasons=tuple(blocking_reasons),
                freeze_manifest_sha256=None,
                canonical_references=dict(CANONICAL_PHASE0_REFERENCES),
            )

        manifest_payload: dict[str, Any] = {
            "schema_version": SOFTSPACE2_PHASE0_SCHEMA_VERSION,
            "contract_id": self.contract_id,
            "contract_version": self.contract_version,
            "contract_locale": contract_locale,
            "validated_capacity_bytes": validated_capacity_bytes,
            "validated_crypto_suites": sorted(set(validated_suites)),
            "decisions": [
                {
                    "decision_id": decision_id,
                    "evidence_locale": records_by_id[decision_id].evidence_locale,
                    "evidence_sha256": records_by_id[decision_id].evidence_sha256,
                }
                for decision_id in PHASE0_OD_IDS
            ],
        }
        freeze_digest = _compute_freeze_manifest_sha256(manifest_payload)

        return Phase0FreezeEvaluation(
            contract_id=self.contract_id,
            contract_version=self.contract_version,
            contract_status=ContractFreezeStatus.FROZEN,
            promotion_allowed=True,
            closed_decisions=tuple(closed_ids),
            open_decisions=(),
            missing_decisions=(),
            blocking_reasons=(),
            freeze_manifest_sha256=freeze_digest,
            canonical_references=dict(CANONICAL_PHASE0_REFERENCES),
        )

    def require_frozen(
        self,
        decisions: Sequence[OpenDecisionRecord],
        *,
        contract_locale: str = REQUIRED_CONTRACT_LOCALE,
        capacity_spec: CapacitySpecification | None = None,
        crypto_bindings: Sequence[CryptoBindingRecord] = (),
    ) -> Phase0FreezeEvaluation:
        """Exige `ContractFreezeStatus.FROZEN` e falha fechado caso contrário."""
        evaluation = self.evaluate(
            decisions,
            contract_locale=contract_locale,
            capacity_spec=capacity_spec,
            crypto_bindings=crypto_bindings,
        )
        if not evaluation.promotion_allowed or (
            evaluation.contract_status is not ContractFreezeStatus.FROZEN
        ):
            reasons = "; ".join(evaluation.blocking_reasons)
            raise Phase0FreezeError(
                f"Promoção bloqueada: contrato permanece em status "
                f"{evaluation.contract_status.value}. {reasons}",
                reason="phase0_not_frozen",
                invariant="PHASE0-FREEZE",
            )
        return evaluation

    @classmethod
    def from_normative_contract(
        cls,
        contract_path: Path | str | None = None,
    ) -> tuple[OpenDecisionRecord, ...]:
        """Carrega e verifica as decisões `OD-01`–`OD-25` a partir do contrato normativo selado."""
        return load_phase0_contract_decisions(contract_path)

    def evaluate_contract(
        self,
        contract_path: Path | str | None = None,
        *,
        capacity_spec: CapacitySpecification | None = None,
        crypto_bindings: Sequence[CryptoBindingRecord] = (),
    ) -> Phase0FreezeEvaluation:
        """Carrega o documento normativo e avalia o congelamento da Phase 0 em modo fail-closed."""
        decisions = load_phase0_contract_decisions(contract_path)
        return self.evaluate(
            decisions,
            contract_locale=REQUIRED_CONTRACT_LOCALE,
            capacity_spec=capacity_spec,
            crypto_bindings=crypto_bindings,
        )

    def require_frozen_contract(
        self,
        contract_path: Path | str | None = None,
        *,
        capacity_spec: CapacitySpecification | None = None,
        crypto_bindings: Sequence[CryptoBindingRecord] = (),
    ) -> Phase0FreezeEvaluation:
        """Carrega o documento normativo e exige `ContractFreezeStatus.FROZEN` (fail-closed)."""
        decisions = load_phase0_contract_decisions(contract_path)
        return self.require_frozen(
            decisions,
            contract_locale=REQUIRED_CONTRACT_LOCALE,
            capacity_spec=capacity_spec,
            crypto_bindings=crypto_bindings,
        )


# ---------------------------------------------------------------------------
# Parser e verificador fail-closed de `docs/contracts/SOFTSPACE2-CORE-CONTRACT.md`
# ---------------------------------------------------------------------------

_CONTRACT_META_RE = re.compile(r"^-\s+\*\*(?P<key>[^*:]+):\*\*\s*(?P<value>.+?)\s*$")
_OD_HEADING_RE = re.compile(r"^###\s+(?P<id>OD-\d{2})\s+[—-]\s+(?P<title>.+?)\s*$")
_EVIDENCE_SHA_LINE_RE = re.compile(r"^-\s+\*\*Evid[êe]ncia\s+SHA-256:\*\*\s*(?P<sha>.+?)\s*$")
_INLINE_CODE_RE = re.compile(r"`([^`]+)`")


def _parse_kv_fields(raw: str, *, decision_id: str, field_name: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for part in raw.split(";"):
        item = part.strip()
        if not item:
            continue
        if "=" not in item:
            raise Phase0FreezeError(
                f"Campo estruturado {field_name!r} inválido na decisão {decision_id}: {item!r}",
                reason="invalid_structured_field",
                decision_id=decision_id,
                invariant="PHASE0-CONTRACT",
            )
        key, val = item.split("=", 1)
        parsed[key.strip().lower()] = val.strip().strip("`")
    return parsed


def _parse_capacity_field(raw: str, *, decision_id: str) -> CapacitySpecification:
    fields = _parse_kv_fields(raw, decision_id=decision_id, field_name="Capacidade")
    model_profile = fields.get("model_profile", "")
    value_raw = fields.get("value", "")
    unit_raw = fields.get("unit", "")
    unit: CapacityUnit | None = None
    if unit_raw:
        try:
            unit = CapacityUnit(unit_raw)
        except ValueError as exc:
            raise Phase0FreezeError(
                f"Unidade de capacidade inválida em {decision_id}: {unit_raw!r}",
                reason="missing_or_invalid_capacity_unit",
                decision_id=decision_id,
                invariant="PHASE0-CAPACITY",
            ) from exc
    return CapacitySpecification(
        model_profile=model_profile,
        value=value_raw,
        unit=unit,
    )


def _parse_crypto_binding_field(raw: str, *, decision_id: str) -> CryptoBindingRecord:
    fields = _parse_kv_fields(raw, decision_id=decision_id, field_name="Vínculo criptográfico")
    suite_raw = fields.get("suite_class", "")
    try:
        suite_class = CryptoSuiteClass(suite_raw)
    except ValueError as exc:
        raise Phase0FreezeError(
            f"CryptoSuiteClass inválido em {decision_id}: {suite_raw!r}",
            reason="invalid_crypto_suite_class",
            decision_id=decision_id,
            invariant="PHASE0-CRYPTO",
        ) from exc

    claimed_raw = fields.get("claimed_pqc", "").lower()
    if claimed_raw == "true":
        claimed_pqc = True
    elif claimed_raw == "false":
        claimed_pqc = False
    else:
        raise Phase0FreezeError(
            f"Campo claimed_pqc inválido em {decision_id}: {claimed_raw!r} (esperado true/false)",
            reason="invalid_crypto_binding",
            decision_id=decision_id,
            invariant="PHASE0-CRYPTO",
        )

    return CryptoBindingRecord(
        suite_class=suite_class,
        algorithm=fields.get("algorithm", ""),
        claimed_pqc=claimed_pqc,
        source_reference=fields.get("source_reference", ""),
        notes=fields.get("notes", ""),
    )


def _parse_canonical_references(raw: str) -> tuple[str, ...]:
    backticked = [m.strip() for m in _INLINE_CODE_RE.findall(raw) if m.strip()]
    if backticked:
        return tuple(backticked)
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def load_phase0_contract_decisions(
    contract_path: Path | str | None = None,
) -> tuple[OpenDecisionRecord, ...]:
    """Carrega e verifica em modo fail-closed as 25 decisões `OD-01`–`OD-25` do contrato normativo.

    Valida:
    - existência e leitura UTF-8 do documento `docs/contracts/SOFTSPACE2-CORE-CONTRACT.md`;
    - metadados normativos (`contract_id`, `locale: pt-BR`, `adr: ADR-021`) e ausência de termos `pt-PT`;
    - integridade criptográfica (`evidence_sha256`) de cada seção `OD-01`–`OD-25` via
      `compute_decision_evidence_sha256` (falha fechado em caso de adulteração ou omissão);
    - vínculos estruturados de capacidade (`GB_DECIMAL`/`GIB_BINARY`) e criptografia
      (`CLASSICAL_ED25519` vs `PQC_FIPS_204_ML_DSA` / `PQC_FIPS_205_SLH_DSA`).
    """
    resolved_path = default_contract_path() if contract_path is None else Path(contract_path)
    if not resolved_path.is_file():
        raise Phase0FreezeError(
            f"Documento normativo do contrato ausente: {resolved_path}",
            reason="missing_contract_document",
            invariant="PHASE0-CONTRACT",
        )

    try:
        raw_text = resolved_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise Phase0FreezeError(
            f"Falha ao ler documento normativo {resolved_path}: {exc}",
            reason="unreadable_contract_document",
            invariant="PHASE0-CONTRACT",
        ) from exc

    if not raw_text.strip():
        raise Phase0FreezeError(
            f"Documento normativo vazio: {resolved_path}",
            reason="empty_contract_document",
            invariant="PHASE0-CONTRACT",
        )

    if _FORBIDDEN_PT_PT_RE.search(raw_text):
        raise Phase0FreezeError(
            f"Documento normativo {resolved_path} contém termo pt-PT proibido (ADR-021)",
            reason="forbidden_pt_pt_term",
            invariant="ADR-021",
        )

    lines = raw_text.replace("\r\n", "\n").split("\n")

    # Validação de cabeçalho normativo antes da primeira seção OD-XX
    header_meta: dict[str, str] = {}
    first_od_idx = len(lines)
    for idx, line in enumerate(lines):
        if _OD_HEADING_RE.match(line):
            first_od_idx = idx
            break
        meta_match = _CONTRACT_META_RE.match(line)
        if meta_match:
            key = meta_match.group("key").strip().lower()
            val = meta_match.group("value").strip().strip("`")
            header_meta[key] = val

    contract_id = header_meta.get("contract_id", "")
    if contract_id != SOFTSPACE2_CONTRACT_ID:
        raise Phase0FreezeError(
            f"Cabeçalho contract_id inválido em {resolved_path}: esperado "
            f"{SOFTSPACE2_CONTRACT_ID!r}, recebido {contract_id!r}",
            reason="invalid_contract_header",
            invariant="PHASE0-CONTRACT",
        )

    contract_locale = header_meta.get("idioma") or header_meta.get("locale") or ""
    if contract_locale != REQUIRED_CONTRACT_LOCALE:
        raise Phase0FreezeError(
            f"Contrato normativo deve declarar idioma {REQUIRED_CONTRACT_LOCALE!r} (ADR-021); "
            f"recebido {contract_locale!r}",
            reason="invalid_contract_locale",
            invariant="ADR-021",
        )

    contract_adr = header_meta.get("adr", "")
    if CANONICAL_DOCUMENT_POLICY_ADR not in contract_adr:
        raise Phase0FreezeError(
            f"Contrato normativo deve referenciar {CANONICAL_DOCUMENT_POLICY_ADR} no cabeçalho; "
            f"recebido {contract_adr!r}",
            reason="missing_adr021_header",
            invariant="ADR-021",
        )

    # Fatiamento das seções ### OD-XX — Título
    sections: list[tuple[str, str, list[str]]] = []
    current_id: str | None = None
    current_title: str = ""
    current_lines: list[str] = []

    for line in lines[first_od_idx:]:
        od_match = _OD_HEADING_RE.match(line)
        if od_match:
            if current_id is not None:
                sections.append((current_id, current_title, current_lines))
            current_id = od_match.group("id")
            current_title = od_match.group("title").strip()
            current_lines = []
        elif line.startswith("## ") and current_id is not None:
            sections.append((current_id, current_title, current_lines))
            current_id = None
            current_title = ""
            current_lines = []
        elif current_id is not None:
            current_lines.append(line)

    if current_id is not None:
        sections.append((current_id, current_title, current_lines))

    if not sections:
        raise Phase0FreezeError(
            f"Nenhuma seção normativa OD-01..OD-25 encontrada em {resolved_path}",
            reason="missing_contract_decisions",
            invariant="PHASE0-CONTRACT",
        )

    records: list[OpenDecisionRecord] = []
    seen_ids: set[str] = set()

    for decision_id, title, body_lines in sections:
        if decision_id not in _PHASE0_OD_ID_SET:
            raise Phase0FreezeError(
                f"Identificador de decisão fora do catálogo canônico OD-01..OD-25: {decision_id!r}",
                reason="unknown_decision_id",
                decision_id=decision_id,
                invariant="PHASE0-REGISTRY",
            )
        if decision_id in seen_ids:
            raise Phase0FreezeError(
                f"Decisão duplicada no contrato normativo: {decision_id}",
                reason="duplicate_decision_id",
                decision_id=decision_id,
                invariant="PHASE0-REGISTRY",
            )
        seen_ids.add(decision_id)

        fields: dict[str, str] = {}
        declared_sha: str | None = None
        hashable_lines: list[str] = [f"### {decision_id} — {title}"]

        for body_line in body_lines:
            sha_match = _EVIDENCE_SHA_LINE_RE.match(body_line)
            if sha_match:
                declared_sha = sha_match.group("sha").strip().strip("`")
                continue
            hashable_lines.append(body_line)
            meta_match = _CONTRACT_META_RE.match(body_line)
            if meta_match:
                key = meta_match.group("key").strip().lower()
                val = meta_match.group("value").strip()
                fields[key] = val

        state_raw = fields.get("estado", "").strip().strip("`").upper()
        try:
            state = DecisionState(state_raw)
        except ValueError as exc:
            raise Phase0FreezeError(
                f"Estado inválido para decisão {decision_id}: {state_raw!r} (esperado OPEN/CLOSED)",
                reason="invalid_decision_state",
                decision_id=decision_id,
                invariant="PHASE0-REGISTRY",
            ) from exc

        evidence_locale = fields.get("idioma", "").strip().strip("`")
        evidence_summary = fields.get("evidência", fields.get("evidencia", "")).strip()
        refs_raw = fields.get(
            "referências canônicas",
            fields.get("referencias canonicas", ""),
        )
        canonical_references = _parse_canonical_references(refs_raw) if refs_raw else ()

        capacity_spec: CapacitySpecification | None = None
        if "capacidade" in fields:
            capacity_spec = _parse_capacity_field(fields["capacidade"], decision_id=decision_id)

        crypto_binding: CryptoBindingRecord | None = None
        crypto_raw = fields.get("vínculo criptográfico", fields.get("vinculo criptografico"))
        if crypto_raw is not None:
            crypto_binding = _parse_crypto_binding_field(crypto_raw, decision_id=decision_id)

        expected_sha = compute_decision_evidence_sha256(decision_id, "\n".join(hashable_lines))
        verified_sha: str | None = None
        if state is DecisionState.CLOSED:
            if not _is_valid_sha256_hex(declared_sha):
                raise Phase0FreezeError(
                    f"Decisão {decision_id} fechada no contrato exige 'Evidência SHA-256' "
                    "hexadecimal minúsculo de 64 caracteres não nulo",
                    reason="invalid_evidence_sha256",
                    decision_id=decision_id,
                    invariant="PHASE0-CONTRACT",
                )
            if declared_sha != expected_sha:
                raise Phase0FreezeError(
                    f"Evidência SHA-256 adulterada ou divergente na decisão {decision_id}: "
                    f"declarado={declared_sha}, esperado={expected_sha}",
                    reason="evidence_sha256_mismatch",
                    decision_id=decision_id,
                    invariant="PHASE0-CONTRACT",
                )
            verified_sha = declared_sha

        records.append(
            OpenDecisionRecord(
                decision_id=decision_id,
                title=title,
                state=state,
                evidence_locale=evidence_locale,
                evidence_summary=evidence_summary,
                evidence_sha256=verified_sha,
                canonical_references=canonical_references,
                capacity_spec=capacity_spec,
                crypto_binding=crypto_binding,
            )
        )

    return tuple(records)


__all__ = [
    "BYTES_PER_GB_DECIMAL",
    "BYTES_PER_GIB_BINARY",
    "CANONICAL_DOCUMENT_POLICY_ADR",
    "CANONICAL_LGPD_REF",
    "CANONICAL_MODEL_MANIFEST_REF",
    "CANONICAL_MULTITENANT_REF",
    "CANONICAL_PHASE0_REFERENCES",
    "CANONICAL_PQC_CRATE_REF",
    "CANONICAL_SOFTSPACE2_CONTRACT_RELPATH",
    "CANONICAL_SOURCE_MANIFEST_SCRIPT",
    "CANONICAL_ZERO_TRUST_MATRIX_REF",
    "MIN_27B_4BIT_BYTES",
    "MIN_27B_4BIT_GB_DECIMAL",
    "PHASE0_DECISION_EVIDENCE_DOMAIN",
    "PHASE0_FREEZE_MANIFEST_DOMAIN",
    "PHASE0_OD_IDS",
    "REQUIRED_CONTRACT_LOCALE",
    "SOFTSPACE2_CONTRACT_ID",
    "SOFTSPACE2_CONTRACT_VERSION",
    "SOFTSPACE2_PHASE0_SCHEMA_VERSION",
    "CapacitySpecification",
    "CapacityUnit",
    "ContractFreezeStatus",
    "CryptoBindingRecord",
    "CryptoSuiteClass",
    "DecisionState",
    "OpenDecisionRecord",
    "Phase0FreezeError",
    "Phase0FreezeEvaluation",
    "Phase0FreezeEvaluator",
    "compute_decision_evidence_sha256",
    "default_contract_path",
    "load_phase0_contract_decisions",
]
