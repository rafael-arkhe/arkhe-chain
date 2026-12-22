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
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from enum import Enum

# ---------------------------------------------------------------------------
# Constantes canônicas da Phase 0 (`SOFTSPACE2-CORE-CONTRACT` v2.2.0-draft)
# ---------------------------------------------------------------------------

SOFTSPACE2_CONTRACT_ID: str = "SOFTSPACE2-CORE-CONTRACT"
SOFTSPACE2_CONTRACT_VERSION: str = "v2.2.0-draft"
SOFTSPACE2_PHASE0_SCHEMA_VERSION: str = "arkhe.softspace2.phase0-freeze.v1"

PHASE0_OD_IDS: tuple[str, ...] = tuple(f"OD-{index:02d}" for index in range(1, 26))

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
        raise NotImplementedError("Phase0FreezeEvaluator.default_draft_registry não implementado")

    def validate_capacity(self, spec: CapacitySpecification) -> int:
        """Valida unidade explícita e piso de 13,5 GB decimais (`13_500_000_000` bytes) para 27B 4-bit."""
        raise NotImplementedError("Phase0FreezeEvaluator.validate_capacity não implementado")

    def validate_crypto_binding(self, binding: CryptoBindingRecord) -> CryptoSuiteClass:
        """Valida separação estrita entre `CLASSICAL_ED25519` e PQC FIPS 204/205."""
        raise NotImplementedError("Phase0FreezeEvaluator.validate_crypto_binding não implementado")

    def validate_ptbr_evidence(self, decision: OpenDecisionRecord) -> None:
        """Valida aderência à política documental `pt-BR` (`ADR-021`) antes de selagem."""
        raise NotImplementedError("Phase0FreezeEvaluator.validate_ptbr_evidence não implementado")

    def evaluate(
        self,
        decisions: Sequence[OpenDecisionRecord],
        *,
        contract_locale: str = REQUIRED_CONTRACT_LOCALE,
        capacity_spec: CapacitySpecification | None = None,
        crypto_bindings: Sequence[CryptoBindingRecord] = (),
    ) -> Phase0FreezeEvaluation:
        """Avalia o conjunto `OD-01`–`OD-25` e determina se o contrato pode ser congelado."""
        raise NotImplementedError("Phase0FreezeEvaluator.evaluate não implementado")

    def require_frozen(
        self,
        decisions: Sequence[OpenDecisionRecord],
        *,
        contract_locale: str = REQUIRED_CONTRACT_LOCALE,
        capacity_spec: CapacitySpecification | None = None,
        crypto_bindings: Sequence[CryptoBindingRecord] = (),
    ) -> Phase0FreezeEvaluation:
        """Exige `ContractFreezeStatus.FROZEN` e falha fechado caso contrário."""
        raise NotImplementedError("Phase0FreezeEvaluator.require_frozen não implementado")


__all__ = [
    "BYTES_PER_GB_DECIMAL",
    "BYTES_PER_GIB_BINARY",
    "CANONICAL_DOCUMENT_POLICY_ADR",
    "CANONICAL_LGPD_REF",
    "CANONICAL_MODEL_MANIFEST_REF",
    "CANONICAL_MULTITENANT_REF",
    "CANONICAL_PHASE0_REFERENCES",
    "CANONICAL_PQC_CRATE_REF",
    "CANONICAL_SOURCE_MANIFEST_SCRIPT",
    "CANONICAL_ZERO_TRUST_MATRIX_REF",
    "MIN_27B_4BIT_BYTES",
    "MIN_27B_4BIT_GB_DECIMAL",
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
]
