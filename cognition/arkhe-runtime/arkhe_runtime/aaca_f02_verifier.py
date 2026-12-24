"""Contratos e protocolos normativos da camada `AACA-F0.2` (Verificação Cruzada Independente).

Define exclusivamente as interfaces formais (Commit 1) antes da implementação:
- `F02VerifierProtocol`: interface canônica para verificadores independentes
  (Python de referência, clean-room isolado e binário Rust independente) cobrindo
  canonicalização B22/B27, Merkle RFC 9162 B25, preimages B26, causalidade B24
  e matriz normativa `TC-157..TC-210+`.
- `CrashInjectionHarnessProtocol`: interface determinística para injeção de falhas
  em SQLite `WAL + synchronous=FULL` (B23/B28) nas transições `Reserve`, `Confirm`
  e `Abandon`.
- `CrossVerificationReport`: relatório imutável de equivalência byte-a-byte entre
  dois verificadores independentes antes da emissão de `INDEPENDENTLY_VERIFIED`.
- Separação em 3 níveis do Mutation Runner A3 (`EvidenceManifest`, `MutationResult`,
  `MutationReport`) para os mutantes pré-registrados `M01..M07` sem promoção parcial.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

# ---------------------------------------------------------------------------
# Constantes normativas AACA-F0.1 / AACA-F0.2 (blocos B22..B28)
# ---------------------------------------------------------------------------

AACA_F02_SPEC_ID = "AACA-F0.2"
AACA_F01_REQUIRED_STATUS = "READY_FOR_IMPLEMENTATION"
AACA_F00_SCHEMA_ID = "arkhe-evidence-aaca-algorithmic-competence/v1"

# Limites agregados normativos (AACA-F0.1 §3.3 — Bloco B22)
MAX_PAYLOAD_BYTES = 1_048_576
MAX_JSON_DEPTH = 32
MAX_OBJECT_KEYS = 1_024
MAX_ARRAY_ELEMENTS = 4_096
MAX_STRING_BYTES = 65_536
MAX_TOTAL_NODES = 16_384
MAX_SAFE_INTEGER = 9_007_199_254_740_991  # 2^53 - 1

# Âncoras Unicode 15.0.0 e Merkle vazio (B25 / B27)
REQUIRED_UNICODE_VERSION = "15.0.0"
UNICODE_15_0_0_NORMALIZATION_TEST_SHA256 = (
    "fb9ac8cc154a80cad6caac9897af55a4e75176af6f4e2bb6edc2bf8b1d57f326"
)
EMPTY_MERKLE_ROOT_SHA256 = (
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

# Mutantes pré-registrados do Mutation Runner A3 (M01..M07)
PREREGISTERED_A3_MUTANT_IDS: tuple[str, ...] = (
    "M01",
    "M02",
    "M03",
    "M04",
    "M05",
    "M06",
    "M07",
)

# Faixa normativa de casos de teste executáveis
NORMATIVE_TC_IDS: tuple[str, ...] = tuple(f"TC-{idx}" for idx in range(157, 211))


class EpistemicStage(str, Enum):
    """Disciplina epistêmica de estágio (B28 / AACA-I9):
    `SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED`.
    """

    SPECIFIED = "SPECIFIED"
    IMPLEMENTED = "IMPLEMENTED"
    VERIFIED = "VERIFIED"
    INDEPENDENTLY_VERIFIED = "INDEPENDENTLY_VERIFIED"
    INCOMPLETE = "INCOMPLETE"
    REJECTED_CROSS_VERIFICATION_DIVERGENCE = "REJECTED_CROSS_VERIFICATION_DIVERGENCE"
    REJECTED_INCOMPLETE_EVIDENCE = "REJECTED_INCOMPLETE_EVIDENCE"


class CrashPoint(str, Enum):
    """Pontos determinísticos de injeção de falha no motor SQLite WAL (B23)."""

    NONE = "NONE"
    BEFORE_COMMIT = "BEFORE_COMMIT"
    AFTER_COMMIT_BEFORE_ACK = "AFTER_COMMIT_BEFORE_ACK"


class MutationVerdict(str, Enum):
    """Classificação determinística individual de cada mutante A3 (M01..M07)."""

    KILLED = "KILLED"
    SURVIVED = "SURVIVED"
    ERROR = "ERROR"


class MutationReportStatus(str, Enum):
    """Veredito agregado do Mutation Runner A3 — proíbe promoção por score parcial."""

    ALL_KILLED = "ALL_KILLED"
    SURVIVING_MUTANTS = "SURVIVING_MUTANTS"
    INCOMPLETE = "INCOMPLETE"


# ---------------------------------------------------------------------------
# Artefatos imutáveis de verificação (B22..B28 e 3 níveis do Mutation Runner)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CanonicalizationResult:
    """Resultado determinístico do pipeline B22/B27 (UTF-8 -> NFC -> F0.0 -> JCS -> SHA-256)."""

    ok: bool
    canonical_jcs_utf8: str | None
    sha256_hex: str | None
    rejection_code: str | None


@dataclass(frozen=True)
class MerkleCheckResult:
    """Resultado determinístico de verificação RFC 9162 iterativa (B25)."""

    ok: bool
    computed_root_hex: str | None
    rejection_code: str | None


@dataclass(frozen=True)
class CrashTransitionReport:
    """Relatório determinístico de uma transição SQLite WAL sob crash-injection (B23/B28)."""

    operation: str
    crash_point: CrashPoint
    initial_state: str
    final_state: str
    idempotent_replay: bool
    receipt_digest_hex: str | None
    rejection_code: str | None
    attestation_preserved: bool


@dataclass(frozen=True)
class EvidenceManifest:
    """Nível 1 do Mutation Runner A3: manifesto pré-registrado e imutável dos mutantes M01..M07."""

    manifest_version: str
    algorithm_id: str
    preregistered_mutants: tuple[str, ...]
    seed: int
    manifest_sha256: str


@dataclass(frozen=True)
class MutationResult:
    """Nível 2 do Mutation Runner A3: resultado executável individual de um mutante."""

    mutant_id: str
    invariant_targeted: str
    verdict: MutationVerdict
    rejection_code: str | None
    detail: str
    evidence_sha256: str


@dataclass(frozen=True)
class MutationReport:
    """Nível 3 do Mutation Runner A3: veredito agregado sem promoção por score parcial."""

    manifest_sha256: str
    status: MutationReportStatus
    results: tuple[MutationResult, ...]
    missing_mutants: tuple[str, ...]
    killed_count: int
    total_preregistered: int
    promotable: bool
    report_sha256: str


@dataclass(frozen=True)
class VerificationCaseResult:
    """Saída canônica normalizada de um caso normativo `TC-*` para comparação byte-a-byte."""

    tc_id: str
    category: str
    ok: bool
    code: str
    digest_hex: str | None
    canonical_payload: str

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica ordenada para serialização byte-a-byte."""
        return {
            "canonical_payload": self.canonical_payload,
            "category": self.category,
            "code": self.code,
            "digest_hex": self.digest_hex,
            "ok": self.ok,
            "tc_id": self.tc_id,
        }


@dataclass(frozen=True)
class CrossVerificationReport:
    """Relatório final do comparador cruzado entre dois verificadores independentes."""

    verifier_a_id: str
    verifier_b_id: str
    total_cases: int
    matched_cases: int
    divergent_tc_ids: tuple[str, ...]
    missing_tc_ids: tuple[str, ...]
    verifier_a_output_sha256: str
    verifier_b_output_sha256: str
    byte_for_byte_equal: bool
    epistemic_stage: EpistemicStage
    rejection_code: str | None


# ---------------------------------------------------------------------------
# Protocolos normativos obrigatórios (Commit 1)
# ---------------------------------------------------------------------------


@runtime_checkable
class F02VerifierProtocol(Protocol):
    """Protocolo canônico implementado por cada verificador independente AACA-F0.2."""

    @property
    def verifier_id(self) -> str:
        """Identificador único e imutável da implementação do verificador."""
        ...

    def canonicalize_json_bytes(
        self,
        raw_bytes: bytes,
        *,
        validate_f00_schema: bool = False,
    ) -> CanonicalizationResult:
        """Executa o pipeline B22/B27: Strict JSON -> NFC -> Schema F0.0 -> JCS -> SHA-256."""
        ...

    def verify_merkle_inclusion(
        self,
        leaf_hash_hex: str,
        leaf_index: int,
        tree_size: int,
        audit_path_hex: Sequence[str],
        expected_root_hex: str,
    ) -> MerkleCheckResult:
        """Executa verificação iterativa de inclusão RFC 9162 §2.1.3.2 (B25)."""
        ...

    def verify_merkle_consistency(
        self,
        first_size: int,
        second_size: int,
        first_root_hex: str,
        second_root_hex: str,
        consistency_path_hex: Sequence[str],
    ) -> MerkleCheckResult:
        """Executa verificação iterativa de consistência RFC 9162 §2.1.4.2 (B25)."""
        ...

    def execute_normative_matrix(self) -> tuple[VerificationCaseResult, ...]:
        """Executa toda a matriz normativa `TC-157..TC-210+` de forma determinística."""
        ...


@runtime_checkable
class CrashInjectionHarnessProtocol(Protocol):
    """Protocolo determinístico para injeção de falhas em SQLite WAL + synchronous=FULL (B23/B28)."""

    def verify_pragmas(self) -> dict[str, Any]:
        """Verifica `journal_mode=wal`, `synchronous=FULL`, `foreign_keys=ON` e `busy_timeout`."""
        ...

    def run_reserve(
        self,
        *,
        tx_id: str,
        idempotency_key: str,
        request_digest: str,
        spec_digest: str,
        crash_point: CrashPoint = CrashPoint.NONE,
    ) -> CrashTransitionReport:
        """Executa `Reserve` com injeção determinística de falha e recuperação."""
        ...

    def run_confirm(
        self,
        *,
        tx_id: str,
        idempotency_key: str,
        request_digest: str,
        result_digest: str,
        crash_point: CrashPoint = CrashPoint.NONE,
    ) -> CrashTransitionReport:
        """Executa `Confirm` verificando idempotência antes de `RESERVED` (B23)."""
        ...

    def run_abandon(
        self,
        *,
        tx_id: str,
        idempotency_key: str,
        request_digest: str,
        reason_code: str,
        crash_point: CrashPoint = CrashPoint.NONE,
    ) -> CrashTransitionReport:
        """Executa `Abandon` verificando idempotência antes de `RESERVED` (B23)."""
        ...

    def verify_recovery_after_reopen(self, tx_id: str) -> tuple[str, str | None]:
        """Reabre o banco SQLite WAL em nova conexão e confirma ausência de perda de atestação."""
        ...
