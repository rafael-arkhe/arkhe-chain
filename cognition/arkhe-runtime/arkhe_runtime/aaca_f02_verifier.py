"""Contratos e protocolos do verificador cruzado executável AACA-F0.2.

Define as fronteiras imutáveis e fail-closed para verificação independente cruzada
(`TC-157..TC-210+`) sob a especificação `AACA-F0.1` (`READY_FOR_IMPLEMENTATION`):
- Pipeline de canonicalização B27 (`Strict JSON -> Unicode 15.0.0 NFC -> Schema F0.0 -> JCS -> SHA-256`);
- Árvore de Merkle iterativa RFC 9162 (B25, vetores `1..9`, inclusão e consistência);
- Harness determinístico de crash-injection SQLite `WAL + synchronous=FULL` (B23 / B28);
- Mutation Runner A3 com separação estrita em 3 níveis (`EvidenceManifest`, `MutationResult`,
  `MutationReport`) para os mutantes pré-registrados `M01..M07` sem promoção parcial (`INCOMPLETE`);
- Comparador cruzado byte-a-byte emitindo `INDEPENDENTLY_VERIFIED` apenas sob equivalência total.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

AACA_F02_SCHEMA_VERSION = "arkhe.aaca.f02.v1"
UNICODE_NORMATIVE_VERSION = "15.0.0"
EMPTY_MERKLE_ROOT_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# Limites agregados normativos B22 (§3.3 de AACA-F0.1-CANONICAL.md)
MAX_PAYLOAD_BYTES = 1_048_576
MAX_JSON_DEPTH = 32
MAX_OBJECT_KEYS = 1_024
MAX_ARRAY_ELEMENTS = 4_096
MAX_STRING_BYTES = 65_536
MAX_TOTAL_NODES = 16_384
MAX_SAFE_INTEGER = 9_007_199_254_740_991

PREREGISTERED_A3_MUTANTS: tuple[str, ...] = (
    "M01",
    "M02",
    "M03",
    "M04",
    "M05",
    "M06",
    "M07",
)


class F02EpistemicStatus(str, Enum):
    """Estágio epistêmico derivado exclusivamente de artefatos verificáveis (B28 / AACA-I9)."""

    SPECIFIED = "SPECIFIED"
    IMPLEMENTED = "IMPLEMENTED"
    VERIFIED = "VERIFIED"
    INDEPENDENTLY_VERIFIED = "INDEPENDENTLY_VERIFIED"
    INCOMPLETE = "INCOMPLETE"
    FAILED = "FAILED"
    DIVERGENT = "DIVERGENT"


class CrashInjectionPoint(str, Enum):
    """Pontos determinísticos de injeção de falha nas transições SQLite WAL (B23)."""

    NONE = "NONE"
    PRE_COMMIT = "PRE_COMMIT"
    MID_TX_ROLLBACK = "MID_TX_ROLLBACK"
    POST_COMMIT_PRE_RESPONSE = "POST_COMMIT_PRE_RESPONSE"


class MutantStatus(str, Enum):
    """Estado determinístico de execução de um mutante A3 pré-registrado."""

    KILLED = "KILLED"
    SURVIVED = "SURVIVED"
    ERROR = "ERROR"
    NOT_RUN = "NOT_RUN"


class AacaF02Error(ValueError):
    """Erro fail-closed emitido pelo verificador AACA-F0.2 com código determinístico."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class CanonicalizationOutcome:
    """Resultado determinístico do pipeline B27/B22 para um payload bruto."""

    ok: bool
    canonical_jcs_utf8: str | None
    sha256_hex: str | None
    error_code: str | None


@dataclass(frozen=True)
class MerkleVectorResult:
    """Resultado determinístico de verificação Merkle RFC 9162 (B25)."""

    ok: bool
    computed_root_hex: str | None
    error_code: str | None


@dataclass(frozen=True)
class CrashTransitionOutcome:
    """Resultado determinístico de transição B23 sob SQLite WAL + synchronous=FULL."""

    tx_id: str
    operation: str
    idempotency_key: str
    injection_point: CrashInjectionPoint
    committed_before_crash: bool
    recovered_after_reopen: bool
    idempotent_replay: bool
    final_state_q: str
    receipt_digest: str | None
    error_code: str | None


@dataclass(frozen=True)
class EvidenceManifest:
    """Nível 1 do Mutation Runner A3: manifesto imutável de baseline e mutantes pré-registrados."""

    schema_version: str
    algorithm_id: str
    baseline_digest: str
    registered_mutants: tuple[str, ...]
    manifest_sha256: str


@dataclass(frozen=True)
class MutationResult:
    """Nível 2 do Mutation Runner A3: resultado individual de um mutante `M01..M07`."""

    schema_version: str
    manifest_sha256: str
    mutant_id: str
    mechanism_removed: str
    status: MutantStatus
    failure_code: str | None
    result_sha256: str


@dataclass(frozen=True)
class MutationReport:
    """Nível 3 do Mutation Runner A3: veredito agregado sem promoção por score parcial."""

    schema_version: str
    manifest_sha256: str
    registered_count: int
    executed_count: int
    killed_count: int
    survived_count: int
    incomplete_mutants: tuple[str, ...]
    verdict: F02EpistemicStatus
    report_sha256: str


@dataclass(frozen=True)
class TestCaseOutcome:
    """Saída normalizada de um caso normativo da matriz `TC-157..TC-210+`."""

    case_id: str
    category: str
    ok: bool
    verdict: str
    digest_hex: str | None
    canonical_output: str | None
    error_code: str | None


@dataclass(frozen=True)
class F02VerificationBatchReport:
    """Relatório determinístico emitido por um verificador individual para um lote de casos."""

    verifier_id: str
    implementation_language: str
    total_cases: int
    outcomes: tuple[TestCaseOutcome, ...]
    canonical_report_bytes: bytes
    report_sha256: str


@dataclass(frozen=True)
class CrossVerificationReport:
    """Relatório consolidado do comparador cruzado byte-a-byte entre dois verificadores."""

    primary_verifier_id: str
    secondary_verifier_id: str
    total_cases: int
    all_matched: bool
    mismatched_case_ids: tuple[str, ...]
    primary_report_sha256: str
    secondary_report_sha256: str
    epistemic_state: F02EpistemicStatus


@runtime_checkable
class F02VerifierProtocol(Protocol):
    """Protocolo canônico que todo verificador independente AACA-F0.2 deve implementar."""

    @property
    def verifier_id(self) -> str:
        """Identificador único e determinístico do verificador."""

    @property
    def implementation_language(self) -> str:
        """Linguagem de implementação do verificador (`python` ou `rust`)."""

    def verify_batch(
        self, cases: Sequence[Mapping[str, Any]]
    ) -> F02VerificationBatchReport:
        """Executa a matriz normativa de casos e retorna relatório canônico serializado."""


@runtime_checkable
class CrashInjectionHarnessProtocol(Protocol):
    """Protocolo canônico do harness determinístico de crash-injection SQLite WAL (B23)."""

    def verify_pragmas_fail_closed(self) -> Mapping[str, Any]:
        """Confirma `journal_mode=WAL`, `synchronous=FULL` e `foreign_keys=ON`."""

    def execute_transition(
        self,
        *,
        tx_id: str,
        operation: str,
        idempotency_key: str,
        request_digest: str,
        payload_digest: str,
        injection_point: CrashInjectionPoint = CrashInjectionPoint.NONE,
    ) -> CrashTransitionOutcome:
        """Executa `Reserve`, `Confirm` ou `Abandon` com ponto de falha determinístico."""

    def reopen_and_replay(
        self,
        *,
        tx_id: str,
        operation: str,
        idempotency_key: str,
        request_digest: str,
        payload_digest: str,
    ) -> CrashTransitionOutcome:
        """Reabre a conexão SQLite WAL do disco e reexecuta a operação para provar recuperação."""
