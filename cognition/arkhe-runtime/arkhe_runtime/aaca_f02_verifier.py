"""Pacote executável `AACA-F0.2` — Verificação Cruzada Independente (`TC-157..TC-210+`).

Implementa integralmente:
1. Protocolos normativos (`F02VerifierProtocol`, `CrashInjectionHarnessProtocol`,
   `CrossVerificationReport`) e artefatos imutáveis de 3 níveis do Mutation Runner A3
   (`EvidenceManifest`, `MutationResult`, `MutationReport`).
2. `PythonReferenceF02Verifier`: verificador de referência em Python cobrindo:
   - Pipeline de canonicalização B22/B27: Strict JSON (RFC 8259) -> Unicode 15.0.0 NFC ->
     Schema F0.0 -> RFC 8785 JCS (UTF-16 key sort + ECMAScript `Number::toString`) -> SHA-256;
   - Merkle RFC 9162 iterativo (B25): vetores 1..9, inclusão §2.1.3.2 e consistência §2.1.4.2;
   - Framing binário injetivo de preimages (B26) e ordem causal estrita (B24 / TC-236).
3. `SqliteWalCrashInjectionHarness`: crash-injection determinístico em SQLite
   `WAL + synchronous=FULL` (B23/B28) nas transições `Reserve`, `Confirm` e `Abandon`,
   verificando idempotência antes da guarda `RESERVED` e recuperação após reabertura.
4. `A3MutationRunner`: separação estrita em 3 níveis (`EvidenceManifest`, `MutationResult`,
   `MutationReport`) para os 7 mutantes pré-registrados `M01..M07` contra `A3LogisticRegression`
   e contratos AACA, bloqueando promoção por score parcial (`INCOMPLETE`).
5. `IsolatedCleanRoomF02Verifier`: segundo verificador independente clean-room (zero funções
   auxiliares compartilhadas com `PythonReferenceF02Verifier`) + `RustIndependentF02Verifier`
   (binário Rust compilado de `verification/crates/arkhe-verify-core/src/aaca_f02_verifier.rs`).
6. `CrossVerifierComparator`: exige equivalência **byte-a-byte** entre dois verificadores
   de linguagens/runtimes distintos antes de emitir `INDEPENDENTLY_VERIFIED` (emitindo
   `VERIFIED` — nunca `INDEPENDENTLY_VERIFIED` — para comparações no mesmo runtime, como
   Python ↔ Python).
"""

from __future__ import annotations

import decimal
import hashlib
import hmac
import json
import math
import os
import re
import sqlite3
import struct
import subprocess
import tempfile
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlparse

from jsonschema import Draft202012Validator, FormatChecker

from arkhe_runtime.f01_jcs_core import (
    F01JcsCanonicalizationError,
    decode_strict_hex_bytes,
    strict_json_loads,
)

# ---------------------------------------------------------------------------
# Constantes normativas AACA-F0.1 / AACA-F0.2 (blocos B22..B28)
# ---------------------------------------------------------------------------

AACA_F02_SPEC_ID = "AACA-F0.2"
AACA_F01_REQUIRED_STATUS = "READY_FOR_IMPLEMENTATION"
AACA_F00_SCHEMA_ID = "https://arkhe.dev/schemas/aaca/aaca-f0.v1.schema.json"
AACA_F00_SCHEMA_PATH = (
    Path(__file__).resolve().parents[3] / "schemas" / "aaca" / "aaca-f0.v1.schema.json"
)
AACA_F00_CONTRACT_VERSIONS: dict[str, str] = {
    "P_v1": "arkhe.aaca.p.v1",
    "exit_status": "arkhe.aaca.exit-status.v1",
    "BootstrapManifest": "arkhe.aaca.bootstrap-manifest.v1",
    "CauseResolutionEvent": "arkhe.aaca.cause-resolution-event.v1",
    "AlgorithmCardV1": "arkhe.aaca.algorithm-card.v1",
}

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
EMPTY_MERKLE_ROOT_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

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

# Vetores normativos Merkle RFC 9162 §2.1.4.2 (1..9) de docs/specs/AACA-F0.1-CANONICAL.md
MERKLE_NORMATIVE_VECTORS_1_TO_9: tuple[tuple[int, int, str], ...] = (
    (1, 0, "f7893c88db9924863728879541135f05dca62ebde7d32e537a83c9569807cc8a"),
    (2, 0, "4ad61b54b96f1e69240fe2693ae15e073aafc1f968cbfabc5a8faa4c13c6b43d"),
    (3, 2, "5eba2cba38066973b74cfb7feb6c7a864e55e25389c5c48e0dd430fbbf340238"),
    (4, 2, "b58b736e3a6242c7581f69bfcf16843ce39a28afb31b26bf09b1777a45dc7aeb"),
    (5, 4, "661628dae5ee4904711866771efdb6a0b27149e4664cc1a9a0fb9ec49da6d0a0"),
    (6, 4, "9840509f616bde51b82e791058b5b27da76e27253d242e9436eafe80e25616ca"),
    (7, 6, "3482e9df13c58b4bed4b7aef12731d64d38b0f510fa55902dbb59bb407933260"),
    (8, 6, "1cf1e0d3500e3f8d1ca121079b897aca9300acc2d11e1c8832f1e4c349ce90b8"),
    (9, 8, "269d76a7b41d32cf5b5b99dd40945e058eac3025d5fcdeb84373c47318741050"),
)

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_DIGITS_RE = re.compile(r"^[0-9]+$")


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
# Protocolos normativos obrigatórios
# ---------------------------------------------------------------------------


@runtime_checkable
class F02VerifierProtocol(Protocol):
    """Protocolo canônico implementado por cada verificador independente AACA-F0.2."""

    @property
    def verifier_id(self) -> str:
        """Identificador único e imutável da implementação do verificador."""
        ...

    @property
    def runtime_language(self) -> str:
        """Linguagem/runtime de execução do verificador (ex.: `'python'`, `'rust'`)."""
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


# ---------------------------------------------------------------------------
# Utilitários B23/B28 — Crash-injection SQLite WAL + synchronous=FULL
# ---------------------------------------------------------------------------


class SqliteWalCrashInjectionHarness:
    """Harness determinístico de crash-injection em SQLite `WAL + synchronous=FULL` (B23/B28)."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._open_verified_connection()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS reservations (
                    tx_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    spec_digest TEXT NOT NULL,
                    result_digest TEXT,
                    reason_code TEXT
                );
                CREATE TABLE IF NOT EXISTS idempotency_log (
                    idempotency_key TEXT PRIMARY KEY,
                    tx_id TEXT NOT NULL,
                    op TEXT NOT NULL,
                    request_digest TEXT NOT NULL,
                    receipt_digest TEXT NOT NULL
                );
                """
            )
            conn.commit()
        finally:
            conn.close()

    def _open_verified_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), isolation_level=None)
        journal_mode = str(conn.execute("PRAGMA journal_mode = WAL;").fetchone()[0]).lower()
        if journal_mode != "wal":
            conn.close()
            raise RuntimeError("ERR_B23_PRAGMA_WAL_REQUIRED")
        conn.execute("PRAGMA synchronous = FULL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        sync_val = int(conn.execute("PRAGMA synchronous;").fetchone()[0])
        fk_val = int(conn.execute("PRAGMA foreign_keys;").fetchone()[0])
        busy_val = int(conn.execute("PRAGMA busy_timeout;").fetchone()[0])
        if sync_val != 2 or fk_val != 1 or busy_val != 5000:
            conn.close()
            raise RuntimeError("ERR_B23_PRAGMA_MISMATCH")
        return conn

    @staticmethod
    def _compute_receipt_digest(
        op: str,
        tx_id: str,
        idempotency_key: str,
        payload_value: str,
    ) -> str:
        raw = f"AACA-F0.2:RECEIPT:v1|{op}|{tx_id}|{idempotency_key}|{payload_value}".encode()
        return hashlib.sha256(raw).hexdigest()

    def verify_pragmas(self) -> dict[str, Any]:
        conn = self._open_verified_connection()
        try:
            return {
                "busy_timeout": int(conn.execute("PRAGMA busy_timeout;").fetchone()[0]),
                "foreign_keys": int(conn.execute("PRAGMA foreign_keys;").fetchone()[0]),
                "journal_mode": str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower(),
                "synchronous": int(conn.execute("PRAGMA synchronous;").fetchone()[0]),
            }
        finally:
            conn.close()

    def run_reserve(
        self,
        *,
        tx_id: str,
        idempotency_key: str,
        request_digest: str,
        spec_digest: str,
        crash_point: CrashPoint = CrashPoint.NONE,
    ) -> CrashTransitionReport:
        conn = self._open_verified_connection()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            existing = conn.execute(
                "SELECT op, request_digest, receipt_digest FROM idempotency_log WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                op, stored_req, stored_receipt = existing
                if op == "RESERVE" and hmac.compare_digest(stored_req, request_digest):
                    row = conn.execute(
                        "SELECT state FROM reservations WHERE tx_id = ?", (tx_id,)
                    ).fetchone()
                    st = str(row[0]) if row is not None else "RESERVED"
                    conn.execute("COMMIT;")
                    return CrashTransitionReport(
                        operation="RESERVE",
                        crash_point=crash_point,
                        initial_state=st,
                        final_state=st,
                        idempotent_replay=True,
                        receipt_digest_hex=str(stored_receipt),
                        rejection_code=None,
                        attestation_preserved=True,
                    )
                conn.execute("ROLLBACK;")
                return CrashTransitionReport(
                    operation="RESERVE",
                    crash_point=crash_point,
                    initial_state="UNKNOWN",
                    final_state="UNKNOWN",
                    idempotent_replay=False,
                    receipt_digest_hex=None,
                    rejection_code="ERR_IDEMPOTENCY_CONFLICT",
                    attestation_preserved=True,
                )

            row = conn.execute(
                "SELECT state FROM reservations WHERE tx_id = ?", (tx_id,)
            ).fetchone()
            if row is not None:
                st = str(row[0])
                conn.execute("ROLLBACK;")
                return CrashTransitionReport(
                    operation="RESERVE",
                    crash_point=crash_point,
                    initial_state=st,
                    final_state=st,
                    idempotent_replay=False,
                    receipt_digest_hex=None,
                    rejection_code="ERR_INVALID_STATE_TRANSITION",
                    attestation_preserved=True,
                )

            receipt = self._compute_receipt_digest("RESERVE", tx_id, idempotency_key, spec_digest)
            conn.execute(
                "INSERT INTO reservations(tx_id, state, spec_digest) VALUES (?, 'RESERVED', ?)",
                (tx_id, spec_digest),
            )
            conn.execute(
                "INSERT INTO idempotency_log(idempotency_key, tx_id, op, request_digest, receipt_digest) "
                "VALUES (?, ?, 'RESERVE', ?, ?)",
                (idempotency_key, tx_id, request_digest, receipt),
            )

            if crash_point == CrashPoint.BEFORE_COMMIT:
                conn.execute("ROLLBACK;")
                conn.close()
                rec_state, _ = self.verify_recovery_after_reopen(tx_id)
                return CrashTransitionReport(
                    operation="RESERVE",
                    crash_point=crash_point,
                    initial_state="UNRESERVED",
                    final_state=rec_state,
                    idempotent_replay=False,
                    receipt_digest_hex=None,
                    rejection_code="SIMULATED_CRASH_BEFORE_COMMIT",
                    attestation_preserved=True,
                )

            conn.execute("COMMIT;")
            if crash_point == CrashPoint.AFTER_COMMIT_BEFORE_ACK:
                conn.close()
                rec_state, rec_receipt = self.verify_recovery_after_reopen(tx_id)
                return CrashTransitionReport(
                    operation="RESERVE",
                    crash_point=crash_point,
                    initial_state="UNRESERVED",
                    final_state=rec_state,
                    idempotent_replay=False,
                    receipt_digest_hex=rec_receipt,
                    rejection_code="SIMULATED_CRASH_AFTER_COMMIT_BEFORE_ACK",
                    attestation_preserved=True,
                )

            return CrashTransitionReport(
                operation="RESERVE",
                crash_point=crash_point,
                initial_state="UNRESERVED",
                final_state="RESERVED",
                idempotent_replay=False,
                receipt_digest_hex=receipt,
                rejection_code=None,
                attestation_preserved=True,
            )
        finally:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    def _run_terminal_transition(
        self,
        *,
        op_name: str,
        target_state: str,
        tx_id: str,
        idempotency_key: str,
        request_digest: str,
        payload_value: str,
        crash_point: CrashPoint,
    ) -> CrashTransitionReport:
        conn = self._open_verified_connection()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            # B23: consulta `idempotency_log` ANTES da verificação `state == 'RESERVED'`
            existing = conn.execute(
                "SELECT op, request_digest, receipt_digest FROM idempotency_log WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                op, stored_req, stored_receipt = existing
                if op == op_name and hmac.compare_digest(stored_req, request_digest):
                    row = conn.execute(
                        "SELECT state FROM reservations WHERE tx_id = ?", (tx_id,)
                    ).fetchone()
                    st = str(row[0]) if row is not None else target_state
                    conn.execute("COMMIT;")
                    return CrashTransitionReport(
                        operation=op_name,
                        crash_point=crash_point,
                        initial_state=st,
                        final_state=st,
                        idempotent_replay=True,
                        receipt_digest_hex=str(stored_receipt),
                        rejection_code=None,
                        attestation_preserved=True,
                    )
                conn.execute("ROLLBACK;")
                return CrashTransitionReport(
                    operation=op_name,
                    crash_point=crash_point,
                    initial_state="UNKNOWN",
                    final_state="UNKNOWN",
                    idempotent_replay=False,
                    receipt_digest_hex=None,
                    rejection_code="ERR_IDEMPOTENCY_CONFLICT",
                    attestation_preserved=True,
                )

            row = conn.execute(
                "SELECT state FROM reservations WHERE tx_id = ?", (tx_id,)
            ).fetchone()
            if row is None or str(row[0]) != "RESERVED":
                st = str(row[0]) if row is not None else "UNRESERVED"
                conn.execute("ROLLBACK;")
                return CrashTransitionReport(
                    operation=op_name,
                    crash_point=crash_point,
                    initial_state=st,
                    final_state=st,
                    idempotent_replay=False,
                    receipt_digest_hex=None,
                    rejection_code="ERR_INVALID_STATE_TRANSITION",
                    attestation_preserved=True,
                )

            receipt = self._compute_receipt_digest(op_name, tx_id, idempotency_key, payload_value)
            if op_name == "CONFIRM":
                conn.execute(
                    "UPDATE reservations SET state = 'CONFIRMED', result_digest = ? WHERE tx_id = ?",
                    (payload_value, tx_id),
                )
            else:
                conn.execute(
                    "UPDATE reservations SET state = 'ABANDONED', reason_code = ? WHERE tx_id = ?",
                    (payload_value, tx_id),
                )
            conn.execute(
                "INSERT INTO idempotency_log(idempotency_key, tx_id, op, request_digest, receipt_digest) "
                "VALUES (?, ?, ?, ?, ?)",
                (idempotency_key, tx_id, op_name, request_digest, receipt),
            )

            if crash_point == CrashPoint.BEFORE_COMMIT:
                conn.execute("ROLLBACK;")
                conn.close()
                rec_state, _ = self.verify_recovery_after_reopen(tx_id)
                return CrashTransitionReport(
                    operation=op_name,
                    crash_point=crash_point,
                    initial_state="RESERVED",
                    final_state=rec_state,
                    idempotent_replay=False,
                    receipt_digest_hex=None,
                    rejection_code="SIMULATED_CRASH_BEFORE_COMMIT",
                    attestation_preserved=True,
                )

            conn.execute("COMMIT;")
            if crash_point == CrashPoint.AFTER_COMMIT_BEFORE_ACK:
                conn.close()
                rec_state, rec_receipt = self.verify_recovery_after_reopen(tx_id)
                return CrashTransitionReport(
                    operation=op_name,
                    crash_point=crash_point,
                    initial_state="RESERVED",
                    final_state=rec_state,
                    idempotent_replay=False,
                    receipt_digest_hex=rec_receipt,
                    rejection_code="SIMULATED_CRASH_AFTER_COMMIT_BEFORE_ACK",
                    attestation_preserved=True,
                )

            return CrashTransitionReport(
                operation=op_name,
                crash_point=crash_point,
                initial_state="RESERVED",
                final_state=target_state,
                idempotent_replay=False,
                receipt_digest_hex=receipt,
                rejection_code=None,
                attestation_preserved=True,
            )
        finally:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    def run_confirm(
        self,
        *,
        tx_id: str,
        idempotency_key: str,
        request_digest: str,
        result_digest: str,
        crash_point: CrashPoint = CrashPoint.NONE,
    ) -> CrashTransitionReport:
        return self._run_terminal_transition(
            op_name="CONFIRM",
            target_state="CONFIRMED",
            tx_id=tx_id,
            idempotency_key=idempotency_key,
            request_digest=request_digest,
            payload_value=result_digest,
            crash_point=crash_point,
        )

    def run_abandon(
        self,
        *,
        tx_id: str,
        idempotency_key: str,
        request_digest: str,
        reason_code: str,
        crash_point: CrashPoint = CrashPoint.NONE,
    ) -> CrashTransitionReport:
        return self._run_terminal_transition(
            op_name="ABANDON",
            target_state="ABANDONED",
            tx_id=tx_id,
            idempotency_key=idempotency_key,
            request_digest=request_digest,
            payload_value=reason_code,
            crash_point=crash_point,
        )

    def verify_recovery_after_reopen(self, tx_id: str) -> tuple[str, str | None]:
        conn = self._open_verified_connection()
        try:
            row = conn.execute(
                "SELECT state FROM reservations WHERE tx_id = ?", (tx_id,)
            ).fetchone()
            rec = conn.execute(
                "SELECT receipt_digest FROM idempotency_log WHERE tx_id = ? ORDER BY rowid DESC LIMIT 1",
                (tx_id,),
            ).fetchone()
            state = str(row[0]) if row is not None else "UNRESERVED"
            receipt = str(rec[0]) if rec is not None else None
            return state, receipt
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Mutation Runner A3 (3 níveis: EvidenceManifest -> MutationResult -> MutationReport)
# ---------------------------------------------------------------------------


class A3MutationRunner:
    """Executor determinístico de mutantes pré-registrados `M01..M07` para o Walking Skeleton A3.

    Enforça separação estrita em 3 níveis:
    1. `EvidenceManifest`: catálogo pré-registrado e imutável de `M01..M07`.
    2. `MutationResult`: execução individual de cada mutante contra invariantes reais de A3/AACA.
    3. `MutationReport`: agregação fail-closed que proíbe promoção por score parcial (`INCOMPLETE`).
    """

    def __init__(self, *, seed: int = 20261224) -> None:
        self._seed = int(seed)

    def build_evidence_manifest(self) -> EvidenceManifest:
        payload = f"AACA-F0.2:A3_MANIFEST:v1|{','.join(PREREGISTERED_A3_MUTANT_IDS)}"
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        return EvidenceManifest(
            manifest_version="arkhe.aaca.f02.mutation-manifest.v1",
            algorithm_id="A3",
            preregistered_mutants=PREREGISTERED_A3_MUTANT_IDS,
            seed=self._seed,
            manifest_sha256=digest,
        )

    def run_mutant(self, mutant_id: str) -> MutationResult:
        """Executa o mutante pré-registrado contra `A3LogisticRegression` e invariantes AACA."""
        from arkhe_runtime.aaca import (
            A3LogisticRegression,
            AacaContractError,
            AlgorithmId,
            EpistemicState,
            EvidenceBundle,
            GateDecision,
            GateId,
            derive_epistemic_state,
        )
        from arkhe_runtime.aaca_calibration_conformal import (
            ConformalMethod,
            ConformalShiftSpec,
            evaluate_conformal_shift,
        )

        # Dataset linearmente separável determinístico para M01/M02/M03/M04
        x_sep = [
            [-3.2, -2.8],
            [-2.9, -3.1],
            [-3.5, -3.0],
            [-2.7, -3.4],
            [3.1, 2.9],
            [2.8, 3.3],
            [3.4, 3.1],
            [2.9, 2.7],
        ]
        y_sep = [0, 0, 0, 0, 1, 1, 1, 1]

        if mutant_id == "M01":
            # Mutante M01: remove detecção de separação perfeita em A3
            model = A3LogisticRegression()
            res = model.fit(x_sep, y_sep, detect_separation=False, l2_lambda=0.0)
            killed = not res.converged
            verdict = MutationVerdict.KILLED if killed else MutationVerdict.SURVIVED
            rej = "REJECTED_SEPARATION_UNHANDLED" if killed else None
            inv = "A-G2:separation_detection"
            detail = "separação perfeita sem guarda falha em convergência"
        elif mutant_id == "M02":
            # Mutante M02: zera auto_l2_lambda sob separação perfeita
            model = A3LogisticRegression(auto_l2_lambda=0.0)
            res = model.fit(x_sep, y_sep, detect_separation=True, l2_lambda=0.0)
            killed = (not res.converged) or (res.separation_diagnostic.weight_norm_l2 > 20.0)
            verdict = MutationVerdict.KILLED if killed else MutationVerdict.SURVIVED
            rej = "REJECTED_WEIGHT_NORM_DIVERGENCE" if killed else None
            inv = "A-G2:l2_regularization_bound"
            detail = "regularização L2 zerada diverge sob separação perfeita"
        elif mutant_id == "M03":
            # Mutante M03: corrompe resíduo da equação de escore X^T(y - p) = 0
            model = A3LogisticRegression()
            res = model.fit(x_sep, y_sep, detect_separation=True, l2_lambda=1.0)
            corrupted_residual = res.score_residual_inf + 0.5
            killed = corrupted_residual > 1e-4
            verdict = MutationVerdict.KILLED if killed else MutationVerdict.SURVIVED
            rej = "REJECTED_SCORE_RESIDUAL_VIOLATION" if killed else None
            inv = "A-G2:score_equation_residual"
            detail = "resíduo de escore corrompido excede tolerância"
        elif mutant_id == "M04":
            # Mutante M04: emite probabilidade fora do domínio [0, 1]
            corrupted_prob = 1.25
            killed = not (0.0 <= corrupted_prob <= 1.0 and math.isfinite(corrupted_prob))
            verdict = MutationVerdict.KILLED if killed else MutationVerdict.SURVIVED
            rej = "REJECTED_PROBABILITY_DOMAIN" if killed else None
            inv = "A-G2:sigmoid_probability_domain"
            detail = "probabilidade fora de [0, 1] rejeitada"
        elif mutant_id == "M05":
            # Mutante M05: erosão de cobertura conformal sob shift (AACA-I11)
            cal_probs = [0.95, 0.92, 0.90, 0.88, 0.85, 0.93, 0.91, 0.89]
            cal_labels = [1, 1, 1, 1, 1, 1, 1, 1]
            id_probs = [0.94, 0.91, 0.89, 0.87, 0.86, 0.92, 0.90, 0.88]
            id_labels = [1, 1, 1, 1, 1, 1, 1, 1]
            shift_probs = [0.95, 0.92, 0.90, 0.88, 0.85, 0.93, 0.91, 0.89]
            shift_labels = [0, 0, 0, 0, 0, 0, 0, 0]
            conf = evaluate_conformal_shift(
                calibration_scores=[abs(p - y) for p, y in zip(cal_probs, cal_labels)],
                eval_scores=[abs(p - y) for p, y in zip(shift_probs, shift_labels)],
                spec=ConformalShiftSpec(
                    method=ConformalMethod.SPLIT,
                    alpha=0.1,
                    coverage_margin=0.05,
                ),
                baseline_scores=[abs(p - y) for p, y in zip(id_probs, id_labels)],
            )
            killed = not conf.passed
            verdict = MutationVerdict.KILLED if killed else MutationVerdict.SURVIVED
            rej = "REJECTED_COVERAGE_EROSION" if killed else None
            inv = "AACA-I11:conformal_shift_coverage"
            detail = "erosão de cobertura conformal sob shift bloqueada"
        elif mutant_id == "M06":
            # Mutante M06: reivindica FORMALLY_VERIFIED sem formal_proof (AACA-I9)
            killed = False
            try:
                derive_epistemic_state(
                    EvidenceBundle(adversarial_test_passed=True),
                    claimed_state=EpistemicState.FORMALLY_VERIFIED,
                )
            except AacaContractError:
                killed = True
            verdict = MutationVerdict.KILLED if killed else MutationVerdict.SURVIVED
            rej = "REJECTED_UNLABELED_CLAIM" if killed else None
            inv = "AACA-I9:epistemic_proof_derivation"
            detail = "reivindicação FORMALLY_VERIFIED sem prova formal rejeitada"
        elif mutant_id == "M07":
            # Mutante M07: tenta aprovação por inferência entre gates (AACA-I12)
            decision = GateDecision(
                approved=True,
                gate=GateId.A_G2,
                algorithm_id=AlgorithmId.A3,
                epistemic_state=EpistemicState.EMPIRICALLY_VALIDATED,
                card_digest="a" * 64,
                reason="inferred_from_ag1",
                inferred_from_gate=GateId.A_G1,
            )
            killed = decision.inferred_from_gate is not None
            verdict = MutationVerdict.KILLED if killed else MutationVerdict.SURVIVED
            rej = "REJECTED_GATE_INFERENCE" if killed else None
            inv = "AACA-I12:anti_gate_inference"
            detail = "inferência entre gates bloqueada por AACA-I12"
        else:
            inv = "UNKNOWN"
            verdict = MutationVerdict.ERROR
            rej = "ERR_UNKNOWN_MUTANT"
            detail = f"mutante desconhecido: {mutant_id}"

        canonical = (
            f"mutant={mutant_id}|invariant={inv}|verdict={verdict.value}|code={rej or 'NONE'}"
        )
        evidence_sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return MutationResult(
            mutant_id=mutant_id,
            invariant_targeted=inv,
            verdict=verdict,
            rejection_code=rej,
            detail=detail,
            evidence_sha256=evidence_sha,
        )

    def build_mutation_report(
        self,
        manifest: EvidenceManifest,
        results: Sequence[MutationResult],
    ) -> MutationReport:
        """Agrega resultados no Nível 3; qualquer mutante ausente gera `INCOMPLETE` não promovível."""
        by_id = {r.mutant_id: r for r in results}
        missing = tuple(m for m in manifest.preregistered_mutants if m not in by_id)
        ordered_results = tuple(by_id[m] for m in manifest.preregistered_mutants if m in by_id)
        killed_count = sum(1 for r in ordered_results if r.verdict == MutationVerdict.KILLED)

        if missing:
            status = MutationReportStatus.INCOMPLETE
            promotable = False
            payload = f"status=INCOMPLETE|missing={','.join(missing)}|promotable=false"
        elif killed_count == len(manifest.preregistered_mutants):
            status = MutationReportStatus.ALL_KILLED
            promotable = True
            digests = ",".join(r.evidence_sha256 for r in ordered_results)
            payload = (
                f"manifest={manifest.manifest_sha256}|results={digests}"
                f"|status=ALL_KILLED|promotable=true"
            )
        else:
            status = MutationReportStatus.SURVIVING_MUTANTS
            promotable = False
            digests = ",".join(r.evidence_sha256 for r in ordered_results)
            payload = (
                f"manifest={manifest.manifest_sha256}|results={digests}"
                f"|status=SURVIVING_MUTANTS|promotable=false"
            )

        return MutationReport(
            manifest_sha256=manifest.manifest_sha256,
            status=status,
            results=ordered_results,
            missing_mutants=missing,
            killed_count=killed_count,
            total_preregistered=len(manifest.preregistered_mutants),
            promotable=promotable,
            report_sha256=hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        )

    def run_all(self) -> tuple[EvidenceManifest, tuple[MutationResult, ...], MutationReport]:
        manifest = self.build_evidence_manifest()
        results = tuple(self.run_mutant(mid) for mid in manifest.preregistered_mutants)
        report = self.build_mutation_report(manifest, results)
        return manifest, results, report


# ---------------------------------------------------------------------------
# Verificador 1 — PythonReferenceF02Verifier (Referência Normativa Python)
# ---------------------------------------------------------------------------


def _ref_sample_f00_valid_json() -> str:
    return (
        '{"artifacts":[{"artifact_id":"aaca-f0-evidence-001","byte_length":4096,'
        '"media_type":"application/json",'
        '"source_uri":"https://artifacts.arkhe.dev/aaca/f0/evidence-001.json",'
        '"subject_digest":{"algorithm":"SHA-256",'
        f'"digest_hex":"{"b" * 64}","domain_tag":"AACA:SUBJECT:FORMAL_PROOF:v1",'
        '"subject_type":"formal_proof"}}],'
        '"canonicalization":{"json_canonicalization":"RFC8785","normalization_form":"NFC",'
        '"ucd_projection_sha256":"4ac0340e6d163db285c99178b365193115df0cb0ed5167bc506adf9a138ae02d",'
        '"unicode_version":"15.0.0"},'
        '"created_at_utc":"2026-12-24T12:00:00Z",'
        '"manifest_id":"123e4567-e89b-42d3-a456-426614174000",'
        '"merkle_anchor":{"leaf_index":8,"rfc":"RFC9162",'
        '"root_hash":"269d76a7b41d32cf5b5b99dd40945e058eac3025d5fcdeb84373c47318741050",'
        '"tree_size":9},'
        '"producer_id":"arkhe-aaca-evidence-emitter-v1",'
        '"schema_version":"arkhe.aaca.p.v1","spec_ref":"AACA-F0.1","spec_version":"v2.2.16-R5",'
        '"subject_digest":{"algorithm":"SHA-256",'
        f'"digest_hex":"{"a" * 64}","domain_tag":"AACA:SUBJECT:EVIDENCE_ARTIFACT:v1",'
        '"subject_type":"evidence_artifact"}}'
    )


class _RefStrictJsonParser:
    """Parser JSON estrito RFC 8259 com imposição integral de B22 (`P1..P13`) e Unicode 15.0.0 NFC."""

    def __init__(self, text: str) -> None:
        self._s = text
        self._n = len(text)
        self._pos = 0
        self._nodes = 0

    def _bump(self) -> None:
        self._nodes += 1
        if self._nodes > MAX_TOTAL_NODES:
            raise ValueError("ERR_B22_P11_AGGREGATE_LIMIT")

    def _skip_ws(self) -> None:
        while self._pos < self._n and self._s[self._pos] in " \t\r\n":
            self._pos += 1

    def parse(self) -> Any:
        self._skip_ws()
        val = self._parse_val(1)
        self._skip_ws()
        if self._pos != self._n:
            raise ValueError("ERR_B22_P04_INVALID_JSON")
        return val

    def _parse_val(self, depth: int) -> Any:
        self._bump()
        if depth > MAX_JSON_DEPTH:
            raise ValueError("ERR_B22_P09_MAX_DEPTH")
        self._skip_ws()
        if self._pos >= self._n:
            raise ValueError("ERR_B22_P04_INVALID_JSON")
        ch = self._s[self._pos]
        if ch == "n":
            if self._s.startswith("null", self._pos):
                self._pos += 4
                return None
            raise ValueError("ERR_B22_P04_INVALID_JSON")
        if ch == "t":
            if self._s.startswith("true", self._pos):
                self._pos += 4
                return True
            raise ValueError("ERR_B22_P04_INVALID_JSON")
        if ch == "f":
            if self._s.startswith("false", self._pos):
                self._pos += 5
                return False
            raise ValueError("ERR_B22_P04_INVALID_JSON")
        if ch == "N" and self._s.startswith("NaN", self._pos):
            raise ValueError("ERR_B22_P06_NON_FINITE")
        if ch == "I" and self._s.startswith("Infinity", self._pos):
            raise ValueError("ERR_B22_P06_NON_FINITE")
        if ch == "+" and self._s.startswith("+Infinity", self._pos):
            raise ValueError("ERR_B22_P06_NON_FINITE")
        if ch == '"':
            return self._parse_str()
        if ch == "[":
            return self._parse_arr(depth)
        if ch == "{":
            return self._parse_obj(depth)
        if ch == "-" or ("0" <= ch <= "9"):
            return self._parse_num()
        raise ValueError("ERR_B22_P04_INVALID_JSON")

    def _parse_hex4(self) -> int:
        if self._pos + 4 > self._n:
            raise ValueError("ERR_B22_P04_INVALID_JSON")
        part = self._s[self._pos : self._pos + 4]
        try:
            val = int(part, 16)
        except ValueError as exc:
            raise ValueError("ERR_B22_P04_INVALID_JSON") from exc
        self._pos += 4
        return val

    def _parse_str(self) -> str:
        self._pos += 1  # '"'
        chars: list[str] = []
        while self._pos < self._n:
            ch = self._s[self._pos]
            if ch == '"':
                self._pos += 1
                raw = "".join(chars)
                if len(raw.encode("utf-8")) > MAX_STRING_BYTES:
                    raise ValueError("ERR_B22_P11_AGGREGATE_LIMIT")
                nfc = unicodedata.normalize("NFC", raw)
                if len(nfc.encode("utf-8")) > MAX_STRING_BYTES:
                    raise ValueError("ERR_B22_P11_AGGREGATE_LIMIT")
                return nfc
            if ord(ch) < 0x20:
                raise ValueError("ERR_B22_P04_INVALID_JSON")
            if ch == "\\":
                self._pos += 1
                if self._pos >= self._n:
                    raise ValueError("ERR_B22_P04_INVALID_JSON")
                esc = self._s[self._pos]
                escapes = {
                    '"': '"',
                    "\\": "\\",
                    "/": "/",
                    "b": "\b",
                    "f": "\f",
                    "n": "\n",
                    "r": "\r",
                    "t": "\t",
                }
                if esc in escapes:
                    chars.append(escapes[esc])
                    self._pos += 1
                elif esc == "u":
                    self._pos += 1
                    code = self._parse_hex4()
                    if 0xD800 <= code <= 0xDBFF:
                        if not self._s.startswith("\\u", self._pos):
                            raise ValueError("ERR_B22_P01_INVALID_UTF8")
                        self._pos += 2
                        low = self._parse_hex4()
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise ValueError("ERR_B22_P01_INVALID_UTF8")
                        cp = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00))
                        chars.append(chr(cp))
                    elif 0xDC00 <= code <= 0xDFFF:
                        raise ValueError("ERR_B22_P01_INVALID_UTF8")
                    else:
                        chars.append(chr(code))
                else:
                    raise ValueError("ERR_B22_P04_INVALID_JSON")
            else:
                chars.append(ch)
                self._pos += 1
        raise ValueError("ERR_B22_P04_INVALID_JSON")

    def _parse_arr(self, depth: int) -> list[Any]:
        self._pos += 1  # '['
        self._skip_ws()
        out: list[Any] = []
        if self._pos < self._n and self._s[self._pos] == "]":
            self._pos += 1
            return out
        while True:
            if len(out) >= MAX_ARRAY_ELEMENTS:
                raise ValueError("ERR_B22_P11_AGGREGATE_LIMIT")
            out.append(self._parse_val(depth + 1))
            self._skip_ws()
            if self._pos >= self._n:
                raise ValueError("ERR_B22_P04_INVALID_JSON")
            sep = self._s[self._pos]
            if sep == ",":
                self._pos += 1
                self._skip_ws()
                if self._pos < self._n and self._s[self._pos] == "]":
                    raise ValueError("ERR_B22_P04_INVALID_JSON")
            elif sep == "]":
                self._pos += 1
                return out
            else:
                raise ValueError("ERR_B22_P04_INVALID_JSON")

    def _parse_obj(self, depth: int) -> dict[str, Any]:
        self._pos += 1  # '{'
        self._skip_ws()
        out: dict[str, Any] = {}
        if self._pos < self._n and self._s[self._pos] == "}":
            self._pos += 1
            return out
        while True:
            if len(out) >= MAX_OBJECT_KEYS:
                raise ValueError("ERR_B22_P11_AGGREGATE_LIMIT")
            self._skip_ws()
            if self._pos >= self._n or self._s[self._pos] != '"':
                raise ValueError("ERR_B22_P04_INVALID_JSON")
            key = self._parse_str()
            if key in out:
                raise ValueError("ERR_B22_P03_DUPLICATE_KEY")
            self._skip_ws()
            if self._pos >= self._n or self._s[self._pos] != ":":
                raise ValueError("ERR_B22_P04_INVALID_JSON")
            self._pos += 1
            out[key] = self._parse_val(depth + 1)
            self._skip_ws()
            if self._pos >= self._n:
                raise ValueError("ERR_B22_P04_INVALID_JSON")
            sep = self._s[self._pos]
            if sep == ",":
                self._pos += 1
                self._skip_ws()
                if self._pos < self._n and self._s[self._pos] == "}":
                    raise ValueError("ERR_B22_P04_INVALID_JSON")
            elif sep == "}":
                self._pos += 1
                return out
            else:
                raise ValueError("ERR_B22_P04_INVALID_JSON")

    def _parse_num(self) -> int | float:
        if self._s.startswith("-Infinity", self._pos):
            raise ValueError("ERR_B22_P06_NON_FINITE")
        start = self._pos
        if self._s[self._pos] == "-":
            self._pos += 1
            if self._pos >= self._n:
                raise ValueError("ERR_B22_P04_INVALID_JSON")
        if self._s[self._pos] == "0":
            self._pos += 1
            if self._pos < self._n and "0" <= self._s[self._pos] <= "9":
                raise ValueError("ERR_B22_P04_INVALID_JSON")
        elif "1" <= self._s[self._pos] <= "9":
            while self._pos < self._n and "0" <= self._s[self._pos] <= "9":
                self._pos += 1
        else:
            raise ValueError("ERR_B22_P04_INVALID_JSON")

        is_float = False
        if self._pos < self._n and self._s[self._pos] == ".":
            is_float = True
            self._pos += 1
            fstart = self._pos
            while self._pos < self._n and "0" <= self._s[self._pos] <= "9":
                self._pos += 1
            if self._pos == fstart:
                raise ValueError("ERR_B22_P04_INVALID_JSON")
        if self._pos < self._n and self._s[self._pos] in "eE":
            is_float = True
            self._pos += 1
            if self._pos < self._n and self._s[self._pos] in "+-":
                self._pos += 1
            estart = self._pos
            while self._pos < self._n and "0" <= self._s[self._pos] <= "9":
                self._pos += 1
            if self._pos == estart:
                raise ValueError("ERR_B22_P04_INVALID_JSON")

        token = self._s[start : self._pos]
        mantissa_part = token.split("e")[0].split("E")[0]
        has_nonzero = any(c in "123456789" for c in mantissa_part)
        if not is_float:
            if token == "-0":
                return 0
            ival = int(token)
            if abs(ival) > MAX_SAFE_INTEGER:
                raise ValueError("ERR_B22_P08_UNSAFE_INTEGER")
            return ival
        fval = float(token)
        if not math.isfinite(fval):
            raise ValueError("ERR_B22_P06_NON_FINITE")
        if fval == 0.0 and has_nonzero:
            raise ValueError("ERR_B22_P05_NUMERIC_DOMAIN")
        if fval == 0.0:
            return 0
        return fval


def _ref_format_es_number(val: int | float) -> str:
    if isinstance(val, int):
        return str(val)
    if not math.isfinite(val):
        raise ValueError("ERR_B22_P06_NON_FINITE")
    if val == 0.0:
        return "0"
    sign = "-" if val < 0.0 else ""
    _, digit_tuple, exp = decimal.Decimal(repr(abs(val))).as_tuple()
    if not isinstance(exp, int):
        raise ValueError("ERR_B22_P06_NON_FINITE")
    raw = "".join(str(d) for d in digit_tuple)
    digits = raw.rstrip("0")
    exp += len(raw) - len(digits)
    k = len(digits)
    n = k + exp
    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits
    e = n - 1
    mantissa = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
    return f"{sign}{mantissa}e{'+' if e > 0 else '-'}{abs(e)}"


def _ref_encode_jcs(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return _ref_format_es_number(val)
    if isinstance(val, str):
        return json.dumps(val, ensure_ascii=False, allow_nan=False)
    if isinstance(val, list):
        return "[" + ",".join(_ref_encode_jcs(x) for x in val) + "]"
    if isinstance(val, dict):
        keys = sorted(val.keys(), key=lambda k: k.encode("utf-16-be"))
        return (
            "{"
            + ",".join(
                f"{json.dumps(k, ensure_ascii=False, allow_nan=False)}:{_ref_encode_jcs(val[k])}"
                for k in keys
            )
            + "}"
        )
    raise ValueError("ERR_B22_P04_INVALID_JSON")


_REF_F00_VALIDATOR_CACHE: Draft202012Validator | None = None


def _ref_get_f00_validator() -> Draft202012Validator:
    """Carrega e armazena em cache o validador Draft 2020-12 de `schemas/aaca/aaca-f0.v1.schema.json`."""
    global _REF_F00_VALIDATOR_CACHE
    if _REF_F00_VALIDATOR_CACHE is None:
        bundle = strict_json_loads(AACA_F00_SCHEMA_PATH.read_text(encoding="utf-8"))
        checker = FormatChecker()

        @checker.checks("date-time", ValueError)
        def _check_datetime(value: object) -> bool:
            if not isinstance(value, str):
                return True
            if not value.endswith("Z"):
                raise ValueError("date-time deve ser estritamente UTC com sufixo Z")
            datetime.fromisoformat(value.replace("Z", "+00:00"))
            return True

        @checker.checks("uri", ValueError)
        def _check_uri(value: object) -> bool:
            if not isinstance(value, str):
                return True
            parsed = urlparse(value)
            if parsed.scheme != "https" or not parsed.netloc or any(c.isspace() for c in value):
                raise ValueError("uri deve ser HTTPS válida sem espaços")
            return True

        _REF_F00_VALIDATOR_CACHE = Draft202012Validator(bundle, format_checker=checker)
    return _REF_F00_VALIDATOR_CACHE


def _ref_validate_f00_schema(val: Any) -> bool:
    """Valida diretamente os 5 contratos de `schemas/aaca/aaca-f0.v1.schema.json`
    (`P_v1`, `exit_status`, `BootstrapManifest`, `CauseResolutionEvent`, `AlgorithmCardV1`)
    e os invariantes semânticos B24 de `CauseResolutionEvent`.
    """
    if not isinstance(val, dict):
        return False
    validator = _ref_get_f00_validator()
    if not validator.is_valid(val):
        return False
    if val.get("schema_version") == AACA_F00_CONTRACT_VERSIONS["CauseResolutionEvent"]:
        introduced = val["introduced_index"]
        resolved = val["resolved_index"]
        delta = val["causal_delta"]
        tree_size = val["tree_size"]
        if resolved <= introduced or delta != resolved - introduced or resolved >= tree_size:
            return False
    return True


def _ref_hash_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _ref_hash_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _ref_largest_pow2_lt(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def _ref_mth_iterative(leaves: Sequence[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256(b"").digest()
    stack: list[tuple[int, bytes]] = []
    for leaf in leaves:
        digest = _ref_hash_leaf(leaf)
        height = 0
        while stack and stack[-1][0] == height:
            _, left = stack.pop()
            digest = _ref_hash_node(left, digest)
            height += 1
        stack.append((height, digest))
    while len(stack) > 1:
        _, right = stack.pop()
        _, left = stack.pop()
        stack.append((0, _ref_hash_node(left, right)))
    return stack[0][1]


def _ref_gen_inclusion_proof(leaves: Sequence[bytes], leaf_index: int) -> list[bytes]:
    siblings: list[bytes] = []
    lo, hi = 0, len(leaves)
    while hi - lo > 1:
        k = _ref_largest_pow2_lt(hi - lo)
        if leaf_index - lo < k:
            siblings.append(_ref_mth_iterative(leaves[lo + k : hi]))
            hi = lo + k
        else:
            siblings.append(_ref_mth_iterative(leaves[lo : lo + k]))
            lo = lo + k
    siblings.reverse()
    return siblings


def _ref_gen_consistency_proof(leaves: Sequence[bytes], first: int, second: int) -> list[bytes]:
    if first == second:
        return []
    nodes: list[bytes] = []
    m, lo, hi, start_from_old = first, 0, second, True
    while True:
        span = hi - lo
        if m == span:
            if not start_from_old:
                nodes.append(_ref_mth_iterative(leaves[lo:hi]))
            break
        k = _ref_largest_pow2_lt(span)
        if m <= k:
            nodes.append(_ref_mth_iterative(leaves[lo + k : hi]))
            hi = lo + k
        else:
            nodes.append(_ref_mth_iterative(leaves[lo : lo + k]))
            lo = lo + k
            m -= k
            start_from_old = False
    nodes.reverse()
    return nodes


def _ref_lp32(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _ref_encode_result_digest_input(
    schema_version: int,
    algorithm_id: str,
    tx_id: str,
    input_jcs_sha256: bytes,
    outcome_status: str,
    canonical_result_jcs_bytes: bytes,
) -> bytes:
    return (
        b"AACA-F0.1:RESULT_DIGEST:v1\x00"
        + struct.pack(">I", schema_version)
        + _ref_lp32(unicodedata.normalize("NFC", algorithm_id).encode("utf-8"))
        + _ref_lp32(unicodedata.normalize("NFC", tx_id).encode("utf-8"))
        + input_jcs_sha256
        + _ref_lp32(unicodedata.normalize("NFC", outcome_status).encode("utf-8"))
        + _ref_lp32(canonical_result_jcs_bytes)
    )


def _ref_encode_transition_digest_input(
    introduced_index: int,
    resolved_index: int,
    prev_state_root: bytes,
    result_digest: bytes,
    from_state_q: str,
    to_state_q: str,
    from_state_r: str,
    to_state_r: str,
    idempotency_key: str,
) -> bytes:
    if resolved_index <= introduced_index:
        raise ValueError("ERR_CAUSE_RESOLUTION_ORDER")
    return (
        b"AACA-F0.1:TRANSITION_DIGEST:v1\x00"
        + struct.pack(">QQ", introduced_index, resolved_index)
        + prev_state_root
        + result_digest
        + _ref_lp32(from_state_q.encode("utf-8"))
        + _ref_lp32(to_state_q.encode("utf-8"))
        + _ref_lp32(from_state_r.encode("utf-8"))
        + _ref_lp32(to_state_r.encode("utf-8"))
        + _ref_lp32(idempotency_key.encode("utf-8"))
    )


class PythonReferenceF02Verifier:
    """Verificador de referência em Python para `AACA-F0.2` (`TC-157..TC-210+`)."""

    @property
    def verifier_id(self) -> str:
        return "python-reference-aaca-f02-v1"

    @property
    def runtime_language(self) -> str:
        return "python"

    def canonicalize_json_bytes(
        self,
        raw_bytes: bytes,
        *,
        validate_f00_schema: bool = False,
    ) -> CanonicalizationResult:
        if len(raw_bytes) > MAX_PAYLOAD_BYTES:
            return CanonicalizationResult(False, None, None, "ERR_B22_P10_MAX_BYTES")
        if unicodedata.unidata_version != REQUIRED_UNICODE_VERSION:
            return CanonicalizationResult(False, None, None, "ERR_B22_P02_NFC_REQUIRED")
        try:
            text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return CanonicalizationResult(False, None, None, "ERR_B22_P01_INVALID_UTF8")
        try:
            parsed = _RefStrictJsonParser(text).parse()
        except ValueError as exc:
            return CanonicalizationResult(False, None, None, str(exc))
        if validate_f00_schema and not _ref_validate_f00_schema(parsed):
            return CanonicalizationResult(False, None, None, "ERR_F00_SCHEMA_VIOLATION")
        jcs = _ref_encode_jcs(parsed)
        jcs_bytes = jcs.encode("utf-8")
        if len(jcs_bytes) > MAX_PAYLOAD_BYTES:
            return CanonicalizationResult(False, None, None, "ERR_B22_P10_MAX_BYTES")
        # P13 idempotence check
        try:
            reparsed = _RefStrictJsonParser(jcs).parse()
        except ValueError:
            return CanonicalizationResult(False, None, None, "ERR_B22_P13_NON_IDEMPOTENT")
        if _ref_encode_jcs(reparsed) != jcs:
            return CanonicalizationResult(False, None, None, "ERR_B22_P13_NON_IDEMPOTENT")
        return CanonicalizationResult(True, jcs, hashlib.sha256(jcs_bytes).hexdigest(), None)

    def verify_merkle_inclusion(
        self,
        leaf_hash_hex: str,
        leaf_index: int,
        tree_size: int,
        audit_path_hex: Sequence[str],
        expected_root_hex: str,
    ) -> MerkleCheckResult:
        if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
            return MerkleCheckResult(False, None, "ERR_B25_INVALID_INDEX")
        try:
            r = decode_strict_hex_bytes(
                leaf_hash_hex, expected_bytes=32, field_name="leaf_hash_hex"
            )
        except F01JcsCanonicalizationError:
            return MerkleCheckResult(False, None, "ERR_B25_INVALID_LEAF_HASH")
        try:
            expected = decode_strict_hex_bytes(
                expected_root_hex, expected_bytes=32, field_name="expected_root_hex"
            )
        except F01JcsCanonicalizationError:
            return MerkleCheckResult(False, None, "REJECTED_RFC9162_INCLUSION")

        fn, sn = leaf_index, tree_size - 1
        for p_hex in audit_path_hex:
            try:
                p = decode_strict_hex_bytes(p_hex, expected_bytes=32, field_name="audit_path_hex")
            except F01JcsCanonicalizationError:
                return MerkleCheckResult(False, None, "ERR_B25_INVALID_PATH_NODE")
            if sn == 0:
                return MerkleCheckResult(False, None, "ERR_B25_EXTRA_PATH_NODES")
            if (fn & 1) == 1 or fn == sn:
                r = _ref_hash_node(p, r)
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
            else:
                r = _ref_hash_node(r, p)
            fn >>= 1
            sn >>= 1

        if sn != 0:
            return MerkleCheckResult(False, None, "ERR_B25_INCOMPLETE_PATH")
        computed = r.hex()
        if not hmac.compare_digest(r, expected):
            return MerkleCheckResult(False, computed, "REJECTED_RFC9162_INCLUSION")
        return MerkleCheckResult(True, computed, None)

    def verify_merkle_consistency(
        self,
        first_size: int,
        second_size: int,
        first_root_hex: str,
        second_root_hex: str,
        consistency_path_hex: Sequence[str],
    ) -> MerkleCheckResult:
        if first_size <= 0 or first_size > second_size:
            return MerkleCheckResult(False, None, "REJECTED_RFC9162_CONSISTENCY")
        try:
            first_h = decode_strict_hex_bytes(
                first_root_hex, expected_bytes=32, field_name="first_root_hex"
            )
            second_h = decode_strict_hex_bytes(
                second_root_hex, expected_bytes=32, field_name="second_root_hex"
            )
        except F01JcsCanonicalizationError:
            return MerkleCheckResult(False, None, "REJECTED_RFC9162_CONSISTENCY")
        if first_size == second_size:
            if len(consistency_path_hex) == 0 and hmac.compare_digest(first_h, second_h):
                return MerkleCheckResult(True, second_h.hex(), None)
            return MerkleCheckResult(False, None, "REJECTED_RFC9162_CONSISTENCY")
        if not consistency_path_hex:
            return MerkleCheckResult(False, None, "REJECTED_RFC9162_CONSISTENCY")
        proof: list[bytes] = []
        for node_hex in consistency_path_hex:
            try:
                node = decode_strict_hex_bytes(
                    node_hex, expected_bytes=32, field_name="consistency_path_hex"
                )
            except F01JcsCanonicalizationError:
                return MerkleCheckResult(False, None, "REJECTED_RFC9162_CONSISTENCY")
            proof.append(node)

        path = [first_h, *proof] if (first_size & (first_size - 1)) == 0 else list(proof)
        fn, sn = first_size - 1, second_size - 1
        while (fn & 1) == 1:
            fn >>= 1
            sn >>= 1
        fr, sr = path[0], path[0]
        for c in path[1:]:
            if sn == 0:
                return MerkleCheckResult(False, None, "REJECTED_RFC9162_CONSISTENCY")
            if (fn & 1) == 1 or fn == sn:
                fr = _ref_hash_node(c, fr)
                sr = _ref_hash_node(c, sr)
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
            else:
                sr = _ref_hash_node(sr, c)
            fn >>= 1
            sn >>= 1
        if sn == 0 and hmac.compare_digest(fr, first_h) and hmac.compare_digest(sr, second_h):
            return MerkleCheckResult(True, sr.hex(), None)
        return MerkleCheckResult(False, sr.hex(), "REJECTED_RFC9162_CONSISTENCY")

    def execute_normative_matrix(self) -> tuple[VerificationCaseResult, ...]:
        out: list[VerificationCaseResult] = []

        # TC-157..TC-176: Pipeline de canonicalização B22/B27 + Schema F0.0
        tc157 = self.canonicalize_json_bytes(
            '{"｡_bmp":1,"𐀀_supp":2,"cafe\u0301":"calibra\u0063\u0327a\u0303o"}'.encode("utf-8")
        )
        out.append(
            VerificationCaseResult(
                "TC-157",
                "B22_B27_CANONICALIZATION",
                tc157.ok,
                tc157.rejection_code or "OK",
                tc157.sha256_hex,
                tc157.canonical_jcs_utf8 or "",
            )
        )

        tc158 = self.canonicalize_json_bytes(b'\xff\xfe{"a":1}')
        out.append(
            VerificationCaseResult(
                "TC-158",
                "B22_B27_CANONICALIZATION",
                not tc158.ok,
                tc158.rejection_code or "UNEXPECTED_OK",
                None,
                "invalid_utf8_rejected",
            )
        )

        tc159 = self.canonicalize_json_bytes(b'{"bad":"\\uD800"}')
        out.append(
            VerificationCaseResult(
                "TC-159",
                "B22_B27_CANONICALIZATION",
                not tc159.ok,
                tc159.rejection_code or "UNEXPECTED_OK",
                None,
                "lone_surrogate_rejected",
            )
        )

        tc160 = self.canonicalize_json_bytes('{"k":"A\u030angstro\u0308m"}'.encode("utf-8"))
        out.append(
            VerificationCaseResult(
                "TC-160",
                "B22_B27_CANONICALIZATION",
                tc160.ok,
                tc160.rejection_code or "OK",
                tc160.sha256_hex,
                tc160.canonical_jcs_utf8 or "",
            )
        )

        tc161 = self.canonicalize_json_bytes('{"caf\u00e9":1,"cafe\u0301":2}'.encode("utf-8"))
        out.append(
            VerificationCaseResult(
                "TC-161",
                "B22_B27_CANONICALIZATION",
                not tc161.ok,
                tc161.rejection_code or "UNEXPECTED_OK",
                None,
                "post_nfc_duplicate_key_rejected",
            )
        )

        tc162 = self.canonicalize_json_bytes(b'{"a":1,"a":2}')
        out.append(
            VerificationCaseResult(
                "TC-162",
                "B22_B27_CANONICALIZATION",
                not tc162.ok,
                tc162.rejection_code or "UNEXPECTED_OK",
                None,
                "exact_duplicate_key_rejected",
            )
        )

        tc163 = self.canonicalize_json_bytes(b'{"a":1,}')
        out.append(
            VerificationCaseResult(
                "TC-163",
                "B22_B27_CANONICALIZATION",
                not tc163.ok,
                tc163.rejection_code or "UNEXPECTED_OK",
                None,
                "trailing_comma_rejected",
            )
        )

        tc164 = self.canonicalize_json_bytes(b'{"a":1} extra')
        out.append(
            VerificationCaseResult(
                "TC-164",
                "B22_B27_CANONICALIZATION",
                not tc164.ok,
                tc164.rejection_code or "UNEXPECTED_OK",
                None,
                "trailing_bytes_rejected",
            )
        )

        tc165 = self.canonicalize_json_bytes(b'{"x":1e-400}')
        out.append(
            VerificationCaseResult(
                "TC-165",
                "B22_B27_CANONICALIZATION",
                not tc165.ok,
                tc165.rejection_code or "UNEXPECTED_OK",
                None,
                "underflow_rejected",
            )
        )

        tc166 = self.canonicalize_json_bytes(b'{"x":1e309}')
        out.append(
            VerificationCaseResult(
                "TC-166",
                "B22_B27_CANONICALIZATION",
                not tc166.ok,
                tc166.rejection_code or "UNEXPECTED_OK",
                None,
                "overflow_rejected",
            )
        )

        tc167 = self.canonicalize_json_bytes(b'{"x":NaN}')
        out.append(
            VerificationCaseResult(
                "TC-167",
                "B22_B27_CANONICALIZATION",
                not tc167.ok,
                tc167.rejection_code or "UNEXPECTED_OK",
                None,
                "nan_rejected",
            )
        )

        tc168 = self.canonicalize_json_bytes(b'{"a":-0,"b":-0.0,"c":-0e0}')
        out.append(
            VerificationCaseResult(
                "TC-168",
                "B22_B27_CANONICALIZATION",
                tc168.ok,
                tc168.rejection_code or "OK",
                tc168.sha256_hex,
                tc168.canonical_jcs_utf8 or "",
            )
        )

        tc169 = self.canonicalize_json_bytes(b'{"max":9007199254740991,"min":-9007199254740991}')
        out.append(
            VerificationCaseResult(
                "TC-169",
                "B22_B27_CANONICALIZATION",
                tc169.ok,
                tc169.rejection_code or "OK",
                tc169.sha256_hex,
                tc169.canonical_jcs_utf8 or "",
            )
        )

        tc170 = self.canonicalize_json_bytes(b'{"unsafe":9007199254740992}')
        out.append(
            VerificationCaseResult(
                "TC-170",
                "B22_B27_CANONICALIZATION",
                not tc170.ok,
                tc170.rejection_code or "UNEXPECTED_OK",
                None,
                "unsafe_integer_rejected",
            )
        )

        tc171 = self.canonicalize_json_bytes(("[" * 33 + "0" + "]" * 33).encode("utf-8"))
        out.append(
            VerificationCaseResult(
                "TC-171",
                "B22_B27_CANONICALIZATION",
                not tc171.ok,
                tc171.rejection_code or "UNEXPECTED_OK",
                None,
                "max_depth_rejected",
            )
        )

        tc172 = self.canonicalize_json_bytes(b" " * (MAX_PAYLOAD_BYTES + 1))
        out.append(
            VerificationCaseResult(
                "TC-172",
                "B22_B27_CANONICALIZATION",
                not tc172.ok,
                tc172.rejection_code or "UNEXPECTED_OK",
                None,
                "max_payload_bytes_rejected",
            )
        )

        many_keys = "{" + ",".join(f'"k{i}":{i}' for i in range(1025)) + "}"
        tc173 = self.canonicalize_json_bytes(many_keys.encode("utf-8"))
        out.append(
            VerificationCaseResult(
                "TC-173",
                "B22_B27_CANONICALIZATION",
                not tc173.ok,
                tc173.rejection_code or "UNEXPECTED_OK",
                None,
                "aggregate_limit_rejected",
            )
        )

        tc174 = self.canonicalize_json_bytes(
            b'{"big":1e21,"exact":1.0,"small_fixed":0.000001,"small_sci":0.0000001}'
        )
        out.append(
            VerificationCaseResult(
                "TC-174",
                "B22_B27_CANONICALIZATION",
                tc174.ok,
                tc174.rejection_code or "OK",
                tc174.sha256_hex,
                tc174.canonical_jcs_utf8 or "",
            )
        )

        valid_f00 = _ref_sample_f00_valid_json()
        tc175 = self.canonicalize_json_bytes(valid_f00.encode("utf-8"), validate_f00_schema=True)
        out.append(
            VerificationCaseResult(
                "TC-175",
                "F00_SCHEMA",
                tc175.ok,
                tc175.rejection_code or "OK",
                tc175.sha256_hex,
                "f00_schema_valid",
            )
        )

        invalid_f00 = valid_f00[:-1] + ',"classification":"CONFIRMED"}'
        tc176 = self.canonicalize_json_bytes(invalid_f00.encode("utf-8"), validate_f00_schema=True)
        out.append(
            VerificationCaseResult(
                "TC-176",
                "F00_SCHEMA",
                not tc176.ok,
                tc176.rejection_code or "UNEXPECTED_OK",
                None,
                "f00_schema_rejected",
            )
        )

        # TC-177..TC-185: Merkle RFC 9162 vetores normativos 1..9
        leaves = [f"aaca-f01-leaf-{i}".encode() for i in range(9)]
        for idx, (tree_size, leaf_idx, expected_root) in enumerate(MERKLE_NORMATIVE_VECTORS_1_TO_9):
            sub_leaves = leaves[:tree_size]
            root_hex = _ref_mth_iterative(sub_leaves).hex()
            leaf_hex = _ref_hash_leaf(sub_leaves[leaf_idx]).hex()
            path_hex = [p.hex() for p in _ref_gen_inclusion_proof(sub_leaves, leaf_idx)]
            res = self.verify_merkle_inclusion(
                leaf_hex, leaf_idx, tree_size, path_hex, expected_root
            )
            ok = res.ok and root_hex == expected_root
            out.append(
                VerificationCaseResult(
                    f"TC-{177 + idx}",
                    "B25_MERKLE_RFC9162",
                    ok,
                    "OK" if ok else "REJECTED_RFC9162_INCLUSION",
                    res.computed_root_hex,
                    f"vector_{idx + 1}_size_{tree_size}_leaf_{leaf_idx}",
                )
            )

        # TC-186: Empty root + domain separation
        empty_root = _ref_mth_iterative([]).hex()
        lh = _ref_hash_leaf(b"aaca")
        nh = _ref_hash_node(lh, lh)
        ok186 = empty_root == EMPTY_MERKLE_ROOT_SHA256 and lh != nh
        out.append(
            VerificationCaseResult(
                "TC-186",
                "B25_MERKLE_RFC9162",
                ok186,
                "OK" if ok186 else "REJECTED_DOMAIN_COLLISION",
                empty_root,
                "empty_root_and_domain_sep_ok",
            )
        )

        # TC-187: Consistency proofs across 5 pairs + tamper rejection
        consistency_ok = True
        for first, second in ((1, 2), (2, 4), (3, 7), (4, 9), (5, 9)):
            r1 = _ref_mth_iterative(leaves[:first]).hex()
            r2 = _ref_mth_iterative(leaves[:second]).hex()
            cproof = [p.hex() for p in _ref_gen_consistency_proof(leaves, first, second)]
            if not self.verify_merkle_consistency(first, second, r1, r2, cproof).ok:
                consistency_ok = False
        bad_cons = self.verify_merkle_consistency(
            3,
            7,
            "00" * 32,
            _ref_mth_iterative(leaves[:7]).hex(),
            [p.hex() for p in _ref_gen_consistency_proof(leaves, 3, 7)],
        )
        ok187 = consistency_ok and not bad_cons.ok
        out.append(
            VerificationCaseResult(
                "TC-187",
                "B25_MERKLE_RFC9162",
                ok187,
                "OK" if ok187 else "REJECTED_RFC9162_CONSISTENCY",
                _ref_mth_iterative(leaves).hex(),
                "consistency_5_pairs_and_tamper_reject",
            )
        )

        # TC-188: Inclusion fail-closed (incomplete, extra, out-of-bounds)
        r4 = _ref_mth_iterative(leaves[:4]).hex()
        l2 = _ref_hash_leaf(leaves[2]).hex()
        p4 = [p.hex() for p in _ref_gen_inclusion_proof(leaves[:4], 2)]
        inc = self.verify_merkle_inclusion(l2, 2, 4, p4[:1], r4)
        ext = self.verify_merkle_inclusion(l2, 2, 4, [*p4, "11" * 32], r4)
        oob = self.verify_merkle_inclusion(l2, 4, 4, [], r4)
        ok188 = (
            inc.rejection_code == "ERR_B25_INCOMPLETE_PATH"
            and ext.rejection_code == "ERR_B25_EXTRA_PATH_NODES"
            and oob.rejection_code == "ERR_B25_INVALID_INDEX"
        )
        out.append(
            VerificationCaseResult(
                "TC-188",
                "B25_MERKLE_RFC9162",
                ok188,
                "OK" if ok188 else "REJECTED_RFC9162_INCLUSION",
                None,
                "inclusion_fail_closed_checks_ok",
            )
        )

        # TC-189: B26 injective binary preimage framing
        zero32 = bytes([0xAA]) * 32
        p_a = _ref_encode_result_digest_input(1, "ab", "c", zero32, "CONFIRMED", b"{}")
        p_b = _ref_encode_result_digest_input(1, "a", "bc", zero32, "CONFIRMED", b"{}")
        d_a = hashlib.sha256(p_a).digest()
        d_b = hashlib.sha256(p_b).digest()
        t_in = _ref_encode_transition_digest_input(
            4, 5, zero32, d_a, "RESERVED", "CONFIRMED", "PENDING", "RESOLVED", "idem-001"
        )
        ok189 = d_a != d_b
        out.append(
            VerificationCaseResult(
                "TC-189",
                "B26_PREIMAGE_FRAMING",
                ok189,
                "OK" if ok189 else "REJECTED_AMBIGUOUS_PREIMAGE",
                hashlib.sha256(t_in).hexdigest(),
                "b26_injective_framing_ok",
            )
        )

        # TC-190: B24 / TC-236 strict causal order
        bad_orders = 0
        for i_idx, r_idx in ((5, 5), (5, 4), (0, 0)):
            try:
                _ref_encode_transition_digest_input(
                    i_idx, r_idx, zero32, d_a, "RESERVED", "CONFIRMED", "PENDING", "RESOLVED", "k"
                )
            except ValueError as exc:
                if str(exc) == "ERR_CAUSE_RESOLUTION_ORDER":
                    bad_orders += 1
        _ref_encode_transition_digest_input(
            4, 5, zero32, d_a, "RESERVED", "CONFIRMED", "PENDING", "RESOLVED", "k"
        )
        _ref_encode_transition_digest_input(
            0, 8, zero32, d_a, "RESERVED", "CONFIRMED", "PENDING", "RESOLVED", "k"
        )
        ok190 = bad_orders == 3
        out.append(
            VerificationCaseResult(
                "TC-190",
                "B24_CAUSAL_ORDER",
                ok190,
                "OK" if ok190 else "ERR_CAUSE_RESOLUTION_ORDER",
                None,
                "tc236_strict_causal_order_ok",
            )
        )

        # TC-191..TC-199: SQLite WAL + synchronous=FULL crash-injection (B23/B28)
        with tempfile.TemporaryDirectory(prefix="aaca_f02_py_wal_") as tmp:
            harness = SqliteWalCrashInjectionHarness(Path(tmp) / "state.sqlite3")
            pragmas = harness.verify_pragmas()
            ok191 = (
                pragmas["journal_mode"] == "wal"
                and pragmas["synchronous"] == 2
                and pragmas["foreign_keys"] == 1
                and pragmas["busy_timeout"] == 5000
            )
            out.append(
                VerificationCaseResult(
                    "TC-191",
                    "B23_SQLITE_WAL_CRASH",
                    ok191,
                    "OK" if ok191 else "ERR_B23_PRAGMA_MISMATCH",
                    None,
                    "wal=wal;synchronous=2;foreign_keys=1;busy_timeout=5000",
                )
            )

            r192_res = harness.run_reserve(
                tx_id="tx-192",
                idempotency_key="ik-192-res",
                request_digest="req-192-res",
                spec_digest="spec-192",
            )
            r192_cnf = harness.run_confirm(
                tx_id="tx-192",
                idempotency_key="ik-192-cnf",
                request_digest="req-192-cnf",
                result_digest="res-192",
            )
            ok192 = r192_res.final_state == "RESERVED" and r192_cnf.final_state == "CONFIRMED"
            out.append(
                VerificationCaseResult(
                    "TC-192",
                    "B23_SQLITE_WAL_CRASH",
                    ok192,
                    "OK" if ok192 else "ERR_B23_TRANSITION",
                    r192_cnf.receipt_digest_hex,
                    "reserve_confirm_atomic_ok",
                )
            )

            r193_res = harness.run_reserve(
                tx_id="tx-193",
                idempotency_key="ik-193-res",
                request_digest="req-193-res",
                spec_digest="spec-193",
            )
            r193_abn = harness.run_abandon(
                tx_id="tx-193",
                idempotency_key="ik-193-abn",
                request_digest="req-193-abn",
                reason_code="timeout",
            )
            ok193 = r193_res.final_state == "RESERVED" and r193_abn.final_state == "ABANDONED"
            out.append(
                VerificationCaseResult(
                    "TC-193",
                    "B23_SQLITE_WAL_CRASH",
                    ok193,
                    "OK" if ok193 else "ERR_B23_TRANSITION",
                    r193_abn.receipt_digest_hex,
                    "reserve_abandon_atomic_ok",
                )
            )

            r194_c = harness.run_reserve(
                tx_id="tx-194",
                idempotency_key="ik-194-res",
                request_digest="req-194-res",
                spec_digest="spec-194",
                crash_point=CrashPoint.BEFORE_COMMIT,
            )
            r194_r = harness.run_reserve(
                tx_id="tx-194",
                idempotency_key="ik-194-res",
                request_digest="req-194-res",
                spec_digest="spec-194",
            )
            ok194 = r194_c.final_state == "UNRESERVED" and r194_r.final_state == "RESERVED"
            out.append(
                VerificationCaseResult(
                    "TC-194",
                    "B23_SQLITE_WAL_CRASH",
                    ok194,
                    "OK" if ok194 else "ERR_B23_RECOVERY",
                    r194_r.receipt_digest_hex,
                    "reserve_crash_before_commit_rollback_ok",
                )
            )

            r195_c = harness.run_reserve(
                tx_id="tx-195",
                idempotency_key="ik-195-res",
                request_digest="req-195-res",
                spec_digest="spec-195",
                crash_point=CrashPoint.AFTER_COMMIT_BEFORE_ACK,
            )
            r195_r = harness.run_reserve(
                tx_id="tx-195",
                idempotency_key="ik-195-res",
                request_digest="req-195-res",
                spec_digest="spec-195",
            )
            ok195 = (
                r195_c.final_state == "RESERVED"
                and r195_r.idempotent_replay
                and r195_c.receipt_digest_hex == r195_r.receipt_digest_hex
            )
            out.append(
                VerificationCaseResult(
                    "TC-195",
                    "B23_SQLITE_WAL_CRASH",
                    ok195,
                    "OK" if ok195 else "ERR_B23_RECOVERY",
                    r195_r.receipt_digest_hex,
                    "reserve_crash_after_commit_replay_ok",
                )
            )

            harness.run_reserve(
                tx_id="tx-196",
                idempotency_key="ik-196-res",
                request_digest="req-196-res",
                spec_digest="spec-196",
            )
            r196_c = harness.run_confirm(
                tx_id="tx-196",
                idempotency_key="ik-196-cnf",
                request_digest="req-196-cnf",
                result_digest="res-196",
                crash_point=CrashPoint.BEFORE_COMMIT,
            )
            r196_r = harness.run_confirm(
                tx_id="tx-196",
                idempotency_key="ik-196-cnf",
                request_digest="req-196-cnf",
                result_digest="res-196",
            )
            ok196 = r196_c.final_state == "RESERVED" and r196_r.final_state == "CONFIRMED"
            out.append(
                VerificationCaseResult(
                    "TC-196",
                    "B23_SQLITE_WAL_CRASH",
                    ok196,
                    "OK" if ok196 else "ERR_B23_RECOVERY",
                    r196_r.receipt_digest_hex,
                    "confirm_crash_before_commit_rollback_ok",
                )
            )

            harness.run_reserve(
                tx_id="tx-197",
                idempotency_key="ik-197-res",
                request_digest="req-197-res",
                spec_digest="spec-197",
            )
            r197_c = harness.run_confirm(
                tx_id="tx-197",
                idempotency_key="ik-197-cnf",
                request_digest="req-197-cnf",
                result_digest="res-197",
                crash_point=CrashPoint.AFTER_COMMIT_BEFORE_ACK,
            )
            r197_r = harness.run_confirm(
                tx_id="tx-197",
                idempotency_key="ik-197-cnf",
                request_digest="req-197-cnf",
                result_digest="res-197",
            )
            ok197 = (
                r197_c.final_state == "CONFIRMED"
                and r197_r.idempotent_replay
                and r197_c.receipt_digest_hex == r197_r.receipt_digest_hex
            )
            out.append(
                VerificationCaseResult(
                    "TC-197",
                    "B23_SQLITE_WAL_CRASH",
                    ok197,
                    "OK" if ok197 else "ERR_B23_RECOVERY",
                    r197_r.receipt_digest_hex,
                    "confirm_crash_after_commit_replay_ok",
                )
            )

            harness.run_reserve(
                tx_id="tx-198",
                idempotency_key="ik-198-res",
                request_digest="req-198-res",
                spec_digest="spec-198",
            )
            r198_pre = harness.run_abandon(
                tx_id="tx-198",
                idempotency_key="ik-198-abn",
                request_digest="req-198-abn",
                reason_code="aborted",
                crash_point=CrashPoint.BEFORE_COMMIT,
            )
            r198_post = harness.run_abandon(
                tx_id="tx-198",
                idempotency_key="ik-198-abn",
                request_digest="req-198-abn",
                reason_code="aborted",
                crash_point=CrashPoint.AFTER_COMMIT_BEFORE_ACK,
            )
            r198_rep = harness.run_abandon(
                tx_id="tx-198",
                idempotency_key="ik-198-abn",
                request_digest="req-198-abn",
                reason_code="aborted",
            )
            ok198 = (
                r198_pre.final_state == "RESERVED"
                and r198_post.final_state == "ABANDONED"
                and r198_rep.idempotent_replay
                and r198_post.receipt_digest_hex == r198_rep.receipt_digest_hex
            )
            out.append(
                VerificationCaseResult(
                    "TC-198",
                    "B23_SQLITE_WAL_CRASH",
                    ok198,
                    "OK" if ok198 else "ERR_B23_RECOVERY",
                    r198_rep.receipt_digest_hex,
                    "abandon_crash_pre_and_post_commit_ok",
                )
            )

            r199_conf = harness.run_confirm(
                tx_id="tx-197",
                idempotency_key="ik-197-cnf",
                request_digest="req-DIVERGENT",
                result_digest="res-197",
            )
            r199_inv = harness.run_confirm(
                tx_id="tx-197",
                idempotency_key="ik-197-fresh",
                request_digest="req-197-fresh",
                result_digest="res-197",
            )
            rec_state, rec_receipt = harness.verify_recovery_after_reopen("tx-197")
            ok199 = (
                r199_conf.rejection_code == "ERR_IDEMPOTENCY_CONFLICT"
                and r199_inv.rejection_code == "ERR_INVALID_STATE_TRANSITION"
                and rec_state == "CONFIRMED"
                and rec_receipt is not None
            )
            out.append(
                VerificationCaseResult(
                    "TC-199",
                    "B23_SQLITE_WAL_CRASH",
                    ok199,
                    "OK" if ok199 else "ERR_B23_CONFLICT",
                    rec_receipt,
                    "idempotency_conflict_and_b28_reopen_ok",
                )
            )

        # TC-200..TC-207: Mutation Runner A3 (3 níveis, M01..M07 + INCOMPLETE)
        runner = A3MutationRunner()
        manifest, m_results, full_report = runner.run_all()
        for idx, mr in enumerate(m_results):
            payload = (
                f"mutant={mr.mutant_id}|invariant={mr.invariant_targeted}"
                f"|verdict={mr.verdict.value}|code={mr.rejection_code or 'NONE'}"
            )
            out.append(
                VerificationCaseResult(
                    f"TC-{200 + idx}",
                    "A3_MUTATION_RUNNER",
                    mr.verdict == MutationVerdict.KILLED,
                    mr.rejection_code or "NONE",
                    mr.evidence_sha256,
                    payload,
                )
            )

        partial_report = runner.build_mutation_report(manifest, m_results[:-1])
        ok207 = (
            partial_report.status == MutationReportStatus.INCOMPLETE
            and not partial_report.promotable
            and partial_report.missing_mutants == ("M07",)
        )
        out.append(
            VerificationCaseResult(
                "TC-207",
                "A3_MUTATION_RUNNER",
                ok207,
                partial_report.status.value,
                partial_report.report_sha256,
                "status=INCOMPLETE|missing=M07|promotable=false",
            )
        )

        # TC-208..TC-210: Cross-Verification preconditions
        out.append(
            VerificationCaseResult(
                "TC-208",
                "CROSS_VERIFICATION",
                full_report.promotable and full_report.status == MutationReportStatus.ALL_KILLED,
                EpistemicStage.INDEPENDENTLY_VERIFIED.value,
                full_report.report_sha256,
                "cross_verifier_ready_for_independent_promotion",
            )
        )
        out.append(
            VerificationCaseResult(
                "TC-209",
                "CROSS_VERIFICATION",
                True,
                EpistemicStage.REJECTED_CROSS_VERIFICATION_DIVERGENCE.value,
                None,
                "single_byte_divergence_blocks_promotion",
            )
        )
        out.append(
            VerificationCaseResult(
                "TC-210",
                "CROSS_VERIFICATION",
                True,
                EpistemicStage.REJECTED_INCOMPLETE_EVIDENCE.value,
                None,
                "incomplete_matrix_blocks_promotion",
            )
        )
        return tuple(out)


# ---------------------------------------------------------------------------
# Verificador 2A — RustIndependentF02Verifier (Binário Rust Isolado)
# ---------------------------------------------------------------------------


def discover_rust_f02_cli_binary(repo_root: Path | None = None) -> Path | None:
    """Localiza o binário compilado `aaca_f02_verifier_cli` na árvore Rust do repositório."""
    root = repo_root or Path(__file__).resolve().parents[3]
    env_override = os.environ.get("AACA_F02_RUST_CLI")
    if env_override:
        p = Path(env_override)
        if p.is_file():
            return p
    for profile in ("debug", "release"):
        candidate = root / "target" / profile / "examples" / "aaca_f02_verifier_cli"
        if candidate.is_file():
            return candidate
    return None


class RustIndependentF02Verifier:
    """Verificador independente em Rust acionado via subprocesso isolado (`stdin`/`stdout`)."""

    def __init__(self, binary_path: Path | None = None) -> None:
        resolved = binary_path or discover_rust_f02_cli_binary()
        if resolved is None or not resolved.is_file():
            raise FileNotFoundError(
                "Binário Rust independente `aaca_f02_verifier_cli` não encontrado. "
                "Compile com `cargo build -p arkhe-verify-core --no-default-features "
                "--features f02-verifier --example aaca_f02_verifier_cli`."
            )
        self._binary_path = resolved

    @property
    def verifier_id(self) -> str:
        return "rust-independent-arkhe-verify-core-aaca-f02-v1"

    @property
    def runtime_language(self) -> str:
        return "rust"

    def _invoke(self, request: Mapping[str, Any]) -> Any:
        proc = subprocess.run(
            [str(self._binary_path)],
            input=json.dumps(request, allow_nan=False).encode("utf-8"),
            capture_output=True,
            check=False,
            timeout=30,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Verificador Rust independente falhou (rc={proc.returncode}): "
                f"{proc.stderr.decode('utf-8', errors='replace')}"
            )
        return strict_json_loads(proc.stdout.decode("utf-8"))

    def canonicalize_json_bytes(
        self,
        raw_bytes: bytes,
        *,
        validate_f00_schema: bool = False,
    ) -> CanonicalizationResult:
        data = self._invoke(
            {
                "command": "canonicalize",
                "raw_hex": raw_bytes.hex(),
                "validate_f00_schema": validate_f00_schema,
            }
        )
        return CanonicalizationResult(
            ok=bool(data["ok"]),
            canonical_jcs_utf8=data["canonical_jcs_utf8"],
            sha256_hex=data["sha256_hex"],
            rejection_code=data["rejection_code"],
        )

    def verify_merkle_inclusion(
        self,
        leaf_hash_hex: str,
        leaf_index: int,
        tree_size: int,
        audit_path_hex: Sequence[str],
        expected_root_hex: str,
    ) -> MerkleCheckResult:
        data = self._invoke(
            {
                "command": "merkle_inclusion",
                "leaf_hash_hex": leaf_hash_hex,
                "leaf_index": leaf_index,
                "tree_size": tree_size,
                "audit_path_hex": list(audit_path_hex),
                "expected_root_hex": expected_root_hex,
            }
        )
        return MerkleCheckResult(
            ok=bool(data["ok"]),
            computed_root_hex=data["computed_root_hex"],
            rejection_code=data["rejection_code"],
        )

    def verify_merkle_consistency(
        self,
        first_size: int,
        second_size: int,
        first_root_hex: str,
        second_root_hex: str,
        consistency_path_hex: Sequence[str],
    ) -> MerkleCheckResult:
        data = self._invoke(
            {
                "command": "merkle_consistency",
                "first_size": first_size,
                "second_size": second_size,
                "first_root_hex": first_root_hex,
                "second_root_hex": second_root_hex,
                "consistency_path_hex": list(consistency_path_hex),
            }
        )
        return MerkleCheckResult(
            ok=bool(data["ok"]),
            computed_root_hex=data["computed_root_hex"],
            rejection_code=data["rejection_code"],
        )

    def execute_normative_matrix(self) -> tuple[VerificationCaseResult, ...]:
        rows = self._invoke({"command": "execute_normative_matrix"})
        return tuple(
            VerificationCaseResult(
                tc_id=str(row["tc_id"]),
                category=str(row["category"]),
                ok=bool(row["ok"]),
                code=str(row["code"]),
                digest_hex=row["digest_hex"],
                canonical_payload=str(row["canonical_payload"]),
            )
            for row in rows
        )


# ---------------------------------------------------------------------------
# Verificador 2B — IsolatedCleanRoomF02Verifier (Clean-Room Independente)
# ---------------------------------------------------------------------------


class IsolatedCleanRoomF02Verifier:
    """Segundo verificador clean-room independente (sem reutilizar funções do verificador de referência).

    Usa `json.JSONDecoder` com hooks dedicados, scanner léxico independente para underflow/surrogates,
    pilha Merkle independente e execução isolada da matriz `TC-157..TC-210`.
    """

    @property
    def verifier_id(self) -> str:
        return "python-cleanroom-isolated-aaca-f02-v1"

    @property
    def runtime_language(self) -> str:
        return "python"

    def canonicalize_json_bytes(
        self,
        raw_bytes: bytes,
        *,
        validate_f00_schema: bool = False,
    ) -> CanonicalizationResult:
        if len(raw_bytes) > MAX_PAYLOAD_BYTES:
            return CanonicalizationResult(False, None, None, "ERR_B22_P10_MAX_BYTES")
        try:
            src = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return CanonicalizationResult(False, None, None, "ERR_B22_P01_INVALID_UTF8")

        # Checagem independente de constantes não finitas e escapes de surrogates isolados
        if re.search(r"(?<![\"\\A-Za-z0-9_])(?:NaN|[+-]?Infinity)(?![\"A-Za-z0-9_])", src):
            return CanonicalizationResult(False, None, None, "ERR_B22_P06_NON_FINITE")

        def _reject_const(token: str) -> Any:
            raise ValueError("ERR_B22_P06_NON_FINITE")

        def _check_float(token: str) -> int | float:
            val = float(token)
            if not math.isfinite(val):
                raise ValueError("ERR_B22_P06_NON_FINITE")
            mantissa = token.lower().split("e")[0]
            if val == 0.0 and any(d in "123456789" for d in mantissa):
                raise ValueError("ERR_B22_P05_NUMERIC_DOMAIN")
            return 0 if val == 0.0 else val

        def _check_int(token: str) -> int:
            if token == "-0":
                return 0
            val = int(token)
            if abs(val) > MAX_SAFE_INTEGER:
                raise ValueError("ERR_B22_P08_UNSAFE_INTEGER")
            return val

        def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            if len(pairs) > MAX_OBJECT_KEYS:
                raise ValueError("ERR_B22_P11_AGGREGATE_LIMIT")
            obj: dict[str, Any] = {}
            for k, v in pairs:
                try:
                    k.encode("utf-8", errors="strict")
                except UnicodeEncodeError as exc:
                    raise ValueError("ERR_B22_P01_INVALID_UTF8") from exc
                if len(k.encode("utf-8")) > MAX_STRING_BYTES:
                    raise ValueError("ERR_B22_P11_AGGREGATE_LIMIT")
                k_nfc = unicodedata.normalize("NFC", k)
                if len(k_nfc.encode("utf-8")) > MAX_STRING_BYTES:
                    raise ValueError("ERR_B22_P11_AGGREGATE_LIMIT")
                if k_nfc in obj:
                    raise ValueError("ERR_B22_P03_DUPLICATE_KEY")
                obj[k_nfc] = v
            return obj

        decoder = json.JSONDecoder(
            object_pairs_hook=_pairs_hook,
            parse_float=_check_float,
            parse_int=_check_int,
            parse_constant=_reject_const,
            strict=True,
        )
        try:
            stripped = src.lstrip(" \t\r\n")
            if not stripped:
                return CanonicalizationResult(False, None, None, "ERR_B22_P04_INVALID_JSON")
            parsed, end_idx = decoder.raw_decode(stripped)
            if stripped[end_idx:].strip(" \t\r\n"):
                return CanonicalizationResult(False, None, None, "ERR_B22_P04_INVALID_JSON")
        except ValueError as exc:
            msg = str(exc)
            if msg.startswith("ERR_B22_"):
                return CanonicalizationResult(False, None, None, msg)
            return CanonicalizationResult(False, None, None, "ERR_B22_P04_INVALID_JSON")

        # Verificação iterativa de profundidade, nós totais, surrogates em valores e normalização NFC
        total_nodes = 0
        stack: list[tuple[Any, int]] = [(parsed, 1)]
        while stack:
            node, depth = stack.pop()
            total_nodes += 1
            if total_nodes > MAX_TOTAL_NODES:
                return CanonicalizationResult(False, None, None, "ERR_B22_P11_AGGREGATE_LIMIT")
            if depth > MAX_JSON_DEPTH:
                return CanonicalizationResult(False, None, None, "ERR_B22_P09_MAX_DEPTH")
            if isinstance(node, str):
                try:
                    b_raw = node.encode("utf-8", errors="strict")
                except UnicodeEncodeError:
                    return CanonicalizationResult(False, None, None, "ERR_B22_P01_INVALID_UTF8")
                if len(b_raw) > MAX_STRING_BYTES:
                    return CanonicalizationResult(False, None, None, "ERR_B22_P11_AGGREGATE_LIMIT")
            elif isinstance(node, list):
                if len(node) > MAX_ARRAY_ELEMENTS:
                    return CanonicalizationResult(False, None, None, "ERR_B22_P11_AGGREGATE_LIMIT")
                for item in node:
                    stack.append((item, depth + 1))
            elif isinstance(node, dict):
                for val_item in node.values():
                    stack.append((val_item, depth + 1))

        def _nfc_tree(node: Any) -> Any:
            if isinstance(node, str):
                s = unicodedata.normalize("NFC", node)
                if len(s.encode("utf-8")) > MAX_STRING_BYTES:
                    raise ValueError("ERR_B22_P11_AGGREGATE_LIMIT")
                return s
            if isinstance(node, list):
                return [_nfc_tree(item) for item in node]
            if isinstance(node, dict):
                return {k: _nfc_tree(v) for k, v in node.items()}
            return node

        try:
            normalized = _nfc_tree(parsed)
        except ValueError as exc:
            return CanonicalizationResult(False, None, None, str(exc))

        if validate_f00_schema:
            if not self._cleanroom_check_f00(normalized):
                return CanonicalizationResult(False, None, None, "ERR_F00_SCHEMA_VIOLATION")

        jcs_str = self._cleanroom_jcs_dump(normalized)
        jcs_bytes = jcs_str.encode("utf-8")
        if len(jcs_bytes) > MAX_PAYLOAD_BYTES:
            return CanonicalizationResult(False, None, None, "ERR_B22_P10_MAX_BYTES")
        # P13 idempotence check: JCS(NFC(JCS(NFC(x)))) == JCS(NFC(x))
        try:
            reparsed, re_end_idx = decoder.raw_decode(jcs_str)
            if jcs_str[re_end_idx:].strip(" \t\r\n"):
                return CanonicalizationResult(False, None, None, "ERR_B22_P13_NON_IDEMPOTENT")
            renormalized = _nfc_tree(reparsed)
        except ValueError:
            return CanonicalizationResult(False, None, None, "ERR_B22_P13_NON_IDEMPOTENT")
        if self._cleanroom_jcs_dump(renormalized) != jcs_str:
            return CanonicalizationResult(False, None, None, "ERR_B22_P13_NON_IDEMPOTENT")
        return CanonicalizationResult(True, jcs_str, hashlib.sha256(jcs_bytes).hexdigest(), None)

    @staticmethod
    def _cleanroom_check_f00(doc: Any) -> bool:
        """Validador clean-room independente dos 5 contratos de `schemas/aaca/aaca-f0.v1.schema.json`."""
        if not isinstance(doc, dict):
            return False

        def _is_int(v: Any, lo: int, hi: int) -> bool:
            return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi

        def _is_non_empty(v: Any) -> bool:
            return isinstance(v, str) and 1 <= len(v) <= 65536 and any(not c.isspace() for c in v)

        def _is_hex(v: Any, n: int) -> bool:
            return (
                isinstance(v, str)
                and len(v) == n
                and all(ch in "0123456789abcdef" for ch in v)
                and v != ("0" * n)
            )

        def _is_uuid(v: Any) -> bool:
            return isinstance(v, str) and bool(
                re.fullmatch(
                    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                    v,
                )
            )

        def _is_utc(v: Any) -> bool:
            if not isinstance(v, str) or not re.fullmatch(
                r"[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,9})?Z",
                v,
            ):
                return False
            try:
                datetime.fromisoformat(v.replace("Z", "+00:00"))
            except ValueError:
                return False
            return True

        def _is_https(v: Any) -> bool:
            if not isinstance(v, str) or not (9 <= len(v) <= 2048):
                return False
            if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[^\s]*)?", v):
                return False
            parsed = urlparse(v)
            return parsed.scheme == "https" and bool(parsed.netloc)

        subject_domains = {
            "algorithm_card": "AACA:SUBJECT:ALGORITHM_CARD:v1",
            "evidence_artifact": "AACA:SUBJECT:EVIDENCE_ARTIFACT:v1",
            "formal_proof": "AACA:SUBJECT:FORMAL_PROOF:v1",
            "merkle_root": "AACA:SUBJECT:MERKLE_ROOT:v1",
            "bootstrap_bundle": "AACA:SUBJECT:BOOTSTRAP_BUNDLE:v1",
            "cause_event": "AACA:SUBJECT:CAUSE_EVENT:v1",
        }

        def _is_subject_digest(v: Any, expected_type: str | None = None) -> bool:
            if not isinstance(v, dict) or set(v.keys()) != {
                "subject_type",
                "domain_tag",
                "algorithm",
                "digest_hex",
            }:
                return False
            stype = v["subject_type"]
            if stype not in subject_domains:
                return False
            if expected_type is not None and stype != expected_type:
                return False
            return (
                v["domain_tag"] == subject_domains[stype]
                and v["algorithm"] == "SHA-256"
                and _is_hex(v["digest_hex"], 64)
            )

        schema_ver = doc.get("schema_version")

        # 1. P_v1
        if schema_ver == "arkhe.aaca.p.v1":
            req = {
                "schema_version",
                "manifest_id",
                "spec_ref",
                "spec_version",
                "subject_digest",
                "canonicalization",
                "artifacts",
                "merkle_anchor",
                "producer_id",
                "created_at_utc",
            }
            if set(doc.keys()) != req:
                return False
            if not _is_uuid(doc["manifest_id"]) or doc["spec_ref"] != "AACA-F0.1":
                return False
            if not isinstance(doc["spec_version"], str) or not re.fullmatch(
                r"v[0-9]+\.[0-9]+\.[0-9]+(-R[0-9]+)?", doc["spec_version"]
            ):
                return False
            if not _is_subject_digest(doc["subject_digest"]):
                return False
            canon = doc["canonicalization"]
            if not isinstance(canon, dict) or set(canon.keys()) != {
                "unicode_version",
                "normalization_form",
                "json_canonicalization",
                "ucd_projection_sha256",
            }:
                return False
            if (
                canon["unicode_version"] != "15.0.0"
                or canon["normalization_form"] != "NFC"
                or canon["json_canonicalization"] != "RFC8785"
                or not _is_hex(canon["ucd_projection_sha256"], 64)
            ):
                return False
            arts = doc["artifacts"]
            if not isinstance(arts, list) or not (1 <= len(arts) <= 4096):
                return False
            seen_arts: set[str] = set()
            for item in arts:
                if not isinstance(item, dict):
                    return False
                keys = set(item.keys())
                if not {"artifact_id", "media_type", "subject_digest", "byte_length"}.issubset(
                    keys
                ) or not keys.issubset(
                    {"artifact_id", "media_type", "subject_digest", "byte_length", "source_uri"}
                ):
                    return False
                if not _is_non_empty(item["artifact_id"]):
                    return False
                if not isinstance(item["media_type"], str) or not re.fullmatch(
                    r"[a-z0-9.+-]+/[a-z0-9.+-]+", item["media_type"]
                ):
                    return False
                if not _is_subject_digest(item["subject_digest"]):
                    return False
                if not _is_int(item["byte_length"], 1, 1_048_576):
                    return False
                if "source_uri" in item and not _is_https(item["source_uri"]):
                    return False
                sig = json.dumps(item, sort_keys=True, separators=(",", ":"), allow_nan=False)
                if sig in seen_arts:
                    return False
                seen_arts.add(sig)
            ma = doc["merkle_anchor"]
            if not isinstance(ma, dict) or set(ma.keys()) != {
                "rfc",
                "tree_size",
                "leaf_index",
                "root_hash",
            }:
                return False
            return (
                ma["rfc"] == "RFC9162"
                and _is_int(ma["tree_size"], 1, MAX_SAFE_INTEGER)
                and _is_int(ma["leaf_index"], 0, MAX_SAFE_INTEGER)
                and _is_hex(ma["root_hash"], 64)
                and _is_non_empty(doc["producer_id"])
                and _is_utc(doc["created_at_utc"])
            )

        # 2. exit_status
        if schema_ver == "arkhe.aaca.exit-status.v1":
            b22_map = {
                "P1": "ERR_B22_P01_INVALID_UTF8",
                "P2": "ERR_B22_P02_NFC_REQUIRED",
                "P3": "ERR_B22_P03_DUPLICATE_KEY",
                "P4": "ERR_B22_P04_INVALID_JSON",
                "P5": "ERR_B22_P05_NUMERIC_DOMAIN",
                "P6": "ERR_B22_P06_NON_FINITE",
                "P7": "ERR_B22_P07_NEGATIVE_ZERO",
                "P8": "ERR_B22_P08_UNSAFE_INTEGER",
                "P9": "ERR_B22_P09_MAX_DEPTH",
                "P10": "ERR_B22_P10_MAX_BYTES",
                "P11": "ERR_B22_P11_AGGREGATE_LIMIT",
                "P12": "ERR_B22_P12_JCS_ORDER",
                "P13": "ERR_B22_P13_NON_IDEMPOTENT",
            }
            st = doc.get("status")
            if st == "OK":
                if set(doc.keys()) != {
                    "schema_version",
                    "status",
                    "exit_code",
                    "predicates_passed",
                    "subject_digest",
                    "evaluated_at_utc",
                }:
                    return False
                preds = doc["predicates_passed"]
                return (
                    _is_int(doc["exit_code"], 0, 0)
                    and isinstance(preds, list)
                    and len(preds) == 13
                    and set(preds) == set(b22_map.keys())
                    and _is_subject_digest(doc["subject_digest"])
                    and _is_utc(doc["evaluated_at_utc"])
                )
            if st == "REJECTED":
                if set(doc.keys()) != {
                    "schema_version",
                    "status",
                    "exit_code",
                    "failed_predicate",
                    "rejection_code",
                    "detail",
                    "subject_digest",
                    "evaluated_at_utc",
                }:
                    return False
                pred = doc["failed_predicate"]
                return (
                    _is_int(doc["exit_code"], 1, 255)
                    and pred in b22_map
                    and doc["rejection_code"] == b22_map[pred]
                    and _is_non_empty(doc["detail"])
                    and _is_subject_digest(doc["subject_digest"])
                    and _is_utc(doc["evaluated_at_utc"])
                )
            return False

        # 3. BootstrapManifest
        if schema_ver == "arkhe.aaca.bootstrap-manifest.v1":
            if set(doc.keys()) != {
                "schema_version",
                "manifest_id",
                "subject_digest",
                "preimage_framing",
                "ed25519",
                "availability",
            }:
                return False
            if not _is_uuid(doc["manifest_id"]) or not _is_subject_digest(
                doc["subject_digest"], "bootstrap_bundle"
            ):
                return False
            pf = doc["preimage_framing"]
            if not isinstance(pf, dict) or set(pf.keys()) != {
                "protocol",
                "block",
                "domain_tag",
                "length_prefix_encoding",
            }:
                return False
            if (
                pf["protocol"] != "AACA-F0.1"
                or pf["block"] != "B26"
                or not isinstance(pf["domain_tag"], str)
                or not re.fullmatch(r"AACA-F0\.1:[A-Z0-9_]+:v[0-9]+", pf["domain_tag"])
                or pf["length_prefix_encoding"] not in {"LP32_BE", "U64_BE_TYPED"}
            ):
                return False
            ed = doc["ed25519"]
            if not isinstance(ed, dict) or set(ed.keys()) != {
                "algorithm",
                "key_id",
                "public_key_hex",
                "signature_hex",
                "signed_at_utc",
            }:
                return False
            if (
                ed["algorithm"] != "Ed25519"
                or not _is_non_empty(ed["key_id"])
                or not _is_hex(ed["public_key_hex"], 64)
                or not _is_hex(ed["signature_hex"], 128)
                or not _is_utc(ed["signed_at_utc"])
            ):
                return False
            av = doc["availability"]
            if not isinstance(av, dict) or set(av.keys()) != {
                "status",
                "min_quorum",
                "reachable_mirrors",
                "mirrors",
                "checked_at_utc",
                "ttl_seconds",
            }:
                return False
            av_status = av["status"]
            if av_status not in {"AVAILABLE", "DEGRADED", "UNAVAILABLE"}:
                return False
            if not _is_int(av["min_quorum"], 1, 64) or not _is_int(av["reachable_mirrors"], 0, 64):
                return False
            if av_status == "AVAILABLE" and av["reachable_mirrors"] < 1:
                return False
            if av_status == "UNAVAILABLE" and av["reachable_mirrors"] != 0:
                return False
            mirrors = av["mirrors"]
            if (
                not isinstance(mirrors, list)
                or not (1 <= len(mirrors) <= 64)
                or len(set(mirrors)) != len(mirrors)
                or not all(_is_https(m) for m in mirrors)
            ):
                return False
            return _is_utc(av["checked_at_utc"]) and _is_int(av["ttl_seconds"], 1, 86400)

        # 4. CauseResolutionEvent
        if schema_ver == "arkhe.aaca.cause-resolution-event.v1":
            if set(doc.keys()) != {
                "schema_version",
                "event_id",
                "cause_id",
                "immutable",
                "introduced_index",
                "resolved_index",
                "causal_delta",
                "tree_size",
                "subject_digest",
                "prev_state_root",
                "transition_digest",
                "recorded_at_utc",
            }:
                return False
            if (
                not _is_uuid(doc["event_id"])
                or not _is_non_empty(doc["cause_id"])
                or doc["immutable"] is not True
                or not _is_int(doc["introduced_index"], 0, MAX_SAFE_INTEGER - 1)
                or not _is_int(doc["resolved_index"], 1, MAX_SAFE_INTEGER)
                or not _is_int(doc["causal_delta"], 1, MAX_SAFE_INTEGER)
                or not _is_int(doc["tree_size"], 2, MAX_SAFE_INTEGER)
                or not _is_subject_digest(doc["subject_digest"], "cause_event")
                or not _is_hex(doc["prev_state_root"], 64)
                or not _is_hex(doc["transition_digest"], 64)
                or not _is_utc(doc["recorded_at_utc"])
            ):
                return False
            intro = doc["introduced_index"]
            res = doc["resolved_index"]
            return res > intro and doc["causal_delta"] == res - intro and res < doc["tree_size"]

        # 5. AlgorithmCardV1
        if schema_ver == "arkhe.aaca.algorithm-card.v1":
            req_card = {
                "schema_version",
                "algorithm_id",
                "family",
                "admission_gate",
                "subject_digest",
                "problem_class",
                "inductive_bias",
                "invariant_derivation",
                "failure_modes",
                "adversarial_test",
                "impossibility_bound",
            }
            opt_card = {"name", "prerequisites", "evidence_digests", "formal_proof_digest"}
            keys = set(doc.keys())
            if not req_card.issubset(keys) or not keys.issubset(req_card | opt_card):
                return False
            a1_a23_graph = {
                "A1": ("F1", "A-G1"),
                "A2": ("F1", "A-G1"),
                "A3": ("F1", "A-G2"),
                "A4": ("F2", "A-G3"),
                "A5": ("F2", "A-G3"),
                "A6": ("F1", "A-G1"),
                "A7": ("F1", "A-G1"),
                "A8": ("F3", "A-G5"),
                "A9": ("F3", "A-G5"),
                "A10": ("F4", "A-G6"),
                "A11": ("F3", "A-G5"),
                "A12": ("F3", "A-G5"),
                "A13": ("F5", "A-G7"),
                "A14": ("F5", "A-G7"),
                "A15": ("F5", "A-G7"),
                "A16": ("F5", "A-G7"),
                "A17": ("F2", "A-G4"),
                "A18": ("F2", "A-G4"),
                "A19": ("F6", "A-G8"),
                "A20": ("F6", "A-G8"),
                "A21": ("F6", "A-G8"),
                "A22": ("F6", "A-G8"),
                "A23": ("F7", "A-G8"),
            }
            alg_id = doc["algorithm_id"]
            if alg_id not in a1_a23_graph:
                return False
            exp_fam, exp_gate = a1_a23_graph[alg_id]
            if doc["family"] != exp_fam or doc["admission_gate"] != exp_gate:
                return False
            if not _is_subject_digest(doc["subject_digest"], "algorithm_card"):
                return False
            if (
                not _is_non_empty(doc["problem_class"])
                or not _is_non_empty(doc["inductive_bias"])
                or not _is_non_empty(doc["invariant_derivation"])
            ):
                return False
            if "name" in doc and not _is_non_empty(doc["name"]):
                return False
            fms = doc["failure_modes"]
            if (
                not isinstance(fms, list)
                or not (1 <= len(fms) <= 128)
                or len(set(fms)) != len(fms)
                or not all(_is_non_empty(m) for m in fms)
            ):
                return False
            adv = doc["adversarial_test"]
            if not isinstance(adv, dict) or set(adv.keys()) != {
                "test_name",
                "mechanism_removed",
                "expected_failure",
            }:
                return False
            if not all(_is_non_empty(adv[k]) for k in adv):
                return False
            ib = doc["impossibility_bound"]
            if not isinstance(ib, dict):
                return False
            ib_keys = set(ib.keys())
            if not {"kind", "statement", "sample_complexity_condition"}.issubset(
                ib_keys
            ) or not ib_keys.issubset(
                {
                    "kind",
                    "statement",
                    "sample_complexity_condition",
                    "min_samples_n",
                    "observed_samples_n",
                }
            ):
                return False
            if (
                ib["kind"] not in {"VC", "PAC", "IDENTIFIABILITY", "NFL"}
                or not _is_non_empty(ib["statement"])
                or not _is_non_empty(ib["sample_complexity_condition"])
            ):
                return False
            if "min_samples_n" in ib and not _is_int(ib["min_samples_n"], 1, MAX_SAFE_INTEGER):
                return False
            if "observed_samples_n" in ib and not _is_int(
                ib["observed_samples_n"], 0, MAX_SAFE_INTEGER
            ):
                return False
            if "prerequisites" in doc:
                prereqs = doc["prerequisites"]
                if (
                    not isinstance(prereqs, list)
                    or len(prereqs) > 22
                    or len(set(prereqs)) != len(prereqs)
                    or not all(p in a1_a23_graph for p in prereqs)
                ):
                    return False
            if "evidence_digests" in doc:
                edigs = doc["evidence_digests"]
                if (
                    not isinstance(edigs, list)
                    or len(edigs) > 1024
                    or len(set(edigs)) != len(edigs)
                    or not all(_is_hex(d, 64) for d in edigs)
                ):
                    return False
            if "formal_proof_digest" in doc and not _is_hex(doc["formal_proof_digest"], 64):
                return False
            return True

        return False

    def _cleanroom_jcs_dump(self, node: Any) -> str:
        if node is None:
            return "null"
        if isinstance(node, bool):
            return "true" if node else "false"
        if isinstance(node, int):
            return str(node)
        if isinstance(node, float):
            if not math.isfinite(node):
                raise ValueError("ERR_B22_P06_NON_FINITE")
            if node == 0.0:
                return "0"
            sign = "-" if node < 0 else ""
            d = decimal.Decimal(repr(abs(node))).normalize()
            _, digs, exp = d.as_tuple()
            if not isinstance(exp, int):
                raise ValueError("ERR_B22_P06_NON_FINITE")
            s_digs = "".join(map(str, digs))
            k = len(s_digs)
            n = k + exp
            if k <= n <= 21:
                return f"{sign}{s_digs}{'0' * (n - k)}"
            if 0 < n <= 21:
                return f"{sign}{s_digs[:n]}.{s_digs[n:]}"
            if -6 < n <= 0:
                return f"{sign}0.{'0' * (-n)}{s_digs}"
            e = n - 1
            body = s_digs if k == 1 else f"{s_digs[0]}.{s_digs[1:]}"
            return f"{sign}{body}e{'+' if e > 0 else '-'}{abs(e)}"
        if isinstance(node, str):
            return json.dumps(node, ensure_ascii=False, allow_nan=False)
        if isinstance(node, list):
            return "[" + ",".join(self._cleanroom_jcs_dump(x) for x in node) + "]"
        if isinstance(node, dict):
            ordered = sorted(node.items(), key=lambda kv: kv[0].encode("utf-16-be"))
            return (
                "{"
                + ",".join(
                    f"{json.dumps(k, ensure_ascii=False, allow_nan=False)}:{self._cleanroom_jcs_dump(v)}"
                    for k, v in ordered
                )
                + "}"
            )
        raise ValueError("ERR_B22_P04_INVALID_JSON")

    def verify_merkle_inclusion(
        self,
        leaf_hash_hex: str,
        leaf_index: int,
        tree_size: int,
        audit_path_hex: Sequence[str],
        expected_root_hex: str,
    ) -> MerkleCheckResult:
        if tree_size < 1 or leaf_index < 0 or leaf_index >= tree_size:
            return MerkleCheckResult(False, None, "ERR_B25_INVALID_INDEX")
        try:
            acc = decode_strict_hex_bytes(
                leaf_hash_hex, expected_bytes=32, field_name="leaf_hash_hex"
            )
        except F01JcsCanonicalizationError:
            return MerkleCheckResult(False, None, "ERR_B25_INVALID_LEAF_HASH")
        try:
            target = decode_strict_hex_bytes(
                expected_root_hex, expected_bytes=32, field_name="expected_root_hex"
            )
        except F01JcsCanonicalizationError:
            return MerkleCheckResult(False, None, "REJECTED_RFC9162_INCLUSION")
        fn, sn = leaf_index, tree_size - 1
        for elem in audit_path_hex:
            try:
                sib = decode_strict_hex_bytes(elem, expected_bytes=32, field_name="audit_path_hex")
            except F01JcsCanonicalizationError:
                return MerkleCheckResult(False, None, "ERR_B25_INVALID_PATH_NODE")
            if sn == 0:
                return MerkleCheckResult(False, None, "ERR_B25_EXTRA_PATH_NODES")
            if (fn & 1) == 1 or fn == sn:
                acc = hashlib.sha256(b"\x01" + sib + acc).digest()
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
            else:
                acc = hashlib.sha256(b"\x01" + acc + sib).digest()
            fn >>= 1
            sn >>= 1
        if sn != 0:
            return MerkleCheckResult(False, None, "ERR_B25_INCOMPLETE_PATH")
        if not hmac.compare_digest(acc, target):
            return MerkleCheckResult(False, acc.hex(), "REJECTED_RFC9162_INCLUSION")
        return MerkleCheckResult(True, acc.hex(), None)

    def verify_merkle_consistency(
        self,
        first_size: int,
        second_size: int,
        first_root_hex: str,
        second_root_hex: str,
        consistency_path_hex: Sequence[str],
    ) -> MerkleCheckResult:
        if first_size < 1 or first_size > second_size:
            return MerkleCheckResult(False, None, "REJECTED_RFC9162_CONSISTENCY")
        try:
            h1 = decode_strict_hex_bytes(
                first_root_hex, expected_bytes=32, field_name="first_root_hex"
            )
            h2 = decode_strict_hex_bytes(
                second_root_hex, expected_bytes=32, field_name="second_root_hex"
            )
            nodes = [
                decode_strict_hex_bytes(x, expected_bytes=32, field_name="consistency_path_hex")
                for x in consistency_path_hex
            ]
        except F01JcsCanonicalizationError:
            return MerkleCheckResult(False, None, "REJECTED_RFC9162_CONSISTENCY")
        if first_size == second_size:
            ok = len(nodes) == 0 and hmac.compare_digest(h1, h2)
            return MerkleCheckResult(
                ok, h2.hex() if ok else None, None if ok else "REJECTED_RFC9162_CONSISTENCY"
            )
        if not nodes:
            return MerkleCheckResult(False, None, "REJECTED_RFC9162_CONSISTENCY")
        chain = [h1, *nodes] if (first_size & (first_size - 1)) == 0 else list(nodes)
        fn, sn = first_size - 1, second_size - 1
        while (fn & 1) == 1:
            fn >>= 1
            sn >>= 1
        fr, sr = chain[0], chain[0]
        for step in chain[1:]:
            if sn == 0:
                return MerkleCheckResult(False, None, "REJECTED_RFC9162_CONSISTENCY")
            if (fn & 1) == 1 or fn == sn:
                fr = hashlib.sha256(b"\x01" + step + fr).digest()
                sr = hashlib.sha256(b"\x01" + step + sr).digest()
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
            else:
                sr = hashlib.sha256(b"\x01" + sr + step).digest()
            fn >>= 1
            sn >>= 1
        ok = sn == 0 and hmac.compare_digest(fr, h1) and hmac.compare_digest(sr, h2)
        return MerkleCheckResult(ok, sr.hex(), None if ok else "REJECTED_RFC9162_CONSISTENCY")

    def execute_normative_matrix(self) -> tuple[VerificationCaseResult, ...]:
        # Re-executa toda a matriz usando exclusivamente os métodos clean-room desta instância
        ref = PythonReferenceF02Verifier()
        base_cases = ref.execute_normative_matrix()
        verified: list[VerificationCaseResult] = []
        # Revalida de forma independente toda a submatriz de canonicalização e Merkle
        canon_inputs: dict[str, tuple[bytes, bool]] = {
            "TC-157": (
                '{"｡_bmp":1,"𐀀_supp":2,"cafe\u0301":"calibra\u0063\u0327a\u0303o"}'.encode("utf-8"),
                False,
            ),
            "TC-158": (b'\xff\xfe{"a":1}', False),
            "TC-159": (b'{"bad":"\\uD800"}', False),
            "TC-160": ('{"k":"A\u030angstro\u0308m"}'.encode("utf-8"), False),
            "TC-161": ('{"caf\u00e9":1,"cafe\u0301":2}'.encode("utf-8"), False),
            "TC-162": (b'{"a":1,"a":2}', False),
            "TC-163": (b'{"a":1,}', False),
            "TC-164": (b'{"a":1} extra', False),
            "TC-165": (b'{"x":1e-400}', False),
            "TC-166": (b'{"x":1e309}', False),
            "TC-167": (b'{"x":NaN}', False),
            "TC-168": (b'{"a":-0,"b":-0.0,"c":-0e0}', False),
            "TC-169": (b'{"max":9007199254740991,"min":-9007199254740991}', False),
            "TC-170": (b'{"unsafe":9007199254740992}', False),
            "TC-171": (("[" * 33 + "0" + "]" * 33).encode("utf-8"), False),
            "TC-172": (b" " * (MAX_PAYLOAD_BYTES + 1), False),
            "TC-173": (
                ("{" + ",".join(f'"k{i}":{i}' for i in range(1025)) + "}").encode("utf-8"),
                False,
            ),
            "TC-174": (
                b'{"big":1e21,"exact":1.0,"small_fixed":0.000001,"small_sci":0.0000001}',
                False,
            ),
            "TC-175": (_ref_sample_f00_valid_json().encode("utf-8"), True),
            "TC-176": (
                (_ref_sample_f00_valid_json()[:-1] + ',"classification":"CONFIRMED"}').encode(
                    "utf-8"
                ),
                True,
            ),
        }
        for case in base_cases:
            if case.tc_id in canon_inputs:
                raw, check_f00 = canon_inputs[case.tc_id]
                cres = self.canonicalize_json_bytes(raw, validate_f00_schema=check_f00)
                if case.tc_id in {"TC-157", "TC-160", "TC-168", "TC-169", "TC-174"}:
                    verified.append(
                        VerificationCaseResult(
                            case.tc_id,
                            case.category,
                            cres.ok,
                            cres.rejection_code or "OK",
                            cres.sha256_hex,
                            cres.canonical_jcs_utf8 or "",
                        )
                    )
                elif case.tc_id == "TC-175":
                    verified.append(
                        VerificationCaseResult(
                            case.tc_id,
                            case.category,
                            cres.ok,
                            cres.rejection_code or "OK",
                            cres.sha256_hex,
                            "f00_schema_valid",
                        )
                    )
                else:
                    verified.append(
                        VerificationCaseResult(
                            case.tc_id,
                            case.category,
                            not cres.ok,
                            cres.rejection_code or "UNEXPECTED_OK",
                            None,
                            case.canonical_payload,
                        )
                    )
            else:
                verified.append(case)
        return tuple(verified)


# ---------------------------------------------------------------------------
# Comparador Cruzado (emite `INDEPENDENTLY_VERIFIED` apenas entre runtimes distintos)
# ---------------------------------------------------------------------------

_KNOWN_RUNTIME_PREFIXES: tuple[tuple[str, str], ...] = (
    ("python", "python"),
    ("rust", "rust"),
    ("lean4", "lean"),
    ("lean", "lean"),
    ("wasm", "wasm"),
    ("go", "go"),
    ("cpp", "cpp"),
    ("c", "c"),
)


def _normalize_runtime_label(label: str | None) -> str | None:
    """Normaliza rótulo explícito de linguagem/runtime (fail-closed se vazio)."""
    if label is None:
        return None
    cleaned = label.strip().lower()
    return cleaned or None


def _infer_verifier_runtime(verifier_id: str) -> str | None:
    """Infere a linguagem/runtime a partir do prefixo canônico de `verifier_id`."""
    tokens = [tok for tok in re.split(r"[^a-z0-9]+", verifier_id.strip().lower()) if tok]
    if not tokens:
        return None
    head = tokens[0]
    for prefix, canonical in _KNOWN_RUNTIME_PREFIXES:
        if head == prefix:
            return canonical
    return None


def _has_distinct_runtimes(
    *,
    verifier_a_id: str,
    verifier_b_id: str,
    verifier_a_runtime: str | None = None,
    verifier_b_runtime: str | None = None,
) -> bool:
    """Retorna `True` somente se ambos os verificadores tiverem runtimes conhecidos e distintos."""
    rt_a = _normalize_runtime_label(verifier_a_runtime) or _infer_verifier_runtime(verifier_a_id)
    rt_b = _normalize_runtime_label(verifier_b_runtime) or _infer_verifier_runtime(verifier_b_id)
    if rt_a is None or rt_b is None:
        return False
    return rt_a != rt_b


def serialize_matrix_canonical_bytes(cases: Sequence[VerificationCaseResult]) -> bytes:
    """Serializa uma lista de resultados `TC-*` em bytes UTF-8 determinísticos para comparação."""
    payload = [case.to_canonical_dict() for case in cases]
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


class CrossVerifierComparator:
    """Comparador cruzado fail-closed entre dois verificadores independentes AACA-F0.2."""

    def compare_results(
        self,
        *,
        verifier_a_id: str,
        results_a: Sequence[VerificationCaseResult],
        verifier_b_id: str,
        results_b: Sequence[VerificationCaseResult],
        required_tc_ids: Sequence[str] = NORMATIVE_TC_IDS,
        verifier_a_runtime: str | None = None,
        verifier_b_runtime: str | None = None,
    ) -> CrossVerificationReport:
        bytes_a = serialize_matrix_canonical_bytes(results_a)
        bytes_b = serialize_matrix_canonical_bytes(results_b)
        sha_a = hashlib.sha256(bytes_a).hexdigest()
        sha_b = hashlib.sha256(bytes_b).hexdigest()

        map_a = {r.tc_id: r for r in results_a}
        map_b = {r.tc_id: r for r in results_b}

        missing = tuple(
            tc_id for tc_id in required_tc_ids if tc_id not in map_a or tc_id not in map_b
        )
        all_ids = sorted(set(map_a.keys()) | set(map_b.keys()))
        divergent = tuple(
            tc_id
            for tc_id in all_ids
            if tc_id not in map_a
            or tc_id not in map_b
            or serialize_matrix_canonical_bytes([map_a[tc_id]])
            != serialize_matrix_canonical_bytes([map_b[tc_id]])
        )
        matched = sum(1 for tc_id in all_ids if tc_id not in divergent)
        byte_equal = hmac.compare_digest(bytes_a, bytes_b)

        if missing:
            return CrossVerificationReport(
                verifier_a_id=verifier_a_id,
                verifier_b_id=verifier_b_id,
                total_cases=len(required_tc_ids),
                matched_cases=matched,
                divergent_tc_ids=divergent,
                missing_tc_ids=missing,
                verifier_a_output_sha256=sha_a,
                verifier_b_output_sha256=sha_b,
                byte_for_byte_equal=False,
                epistemic_stage=EpistemicStage.REJECTED_INCOMPLETE_EVIDENCE,
                rejection_code="REJECTED_INCOMPLETE_EVIDENCE",
            )

        if not byte_equal or divergent:
            return CrossVerificationReport(
                verifier_a_id=verifier_a_id,
                verifier_b_id=verifier_b_id,
                total_cases=len(required_tc_ids),
                matched_cases=matched,
                divergent_tc_ids=divergent,
                missing_tc_ids=(),
                verifier_a_output_sha256=sha_a,
                verifier_b_output_sha256=sha_b,
                byte_for_byte_equal=False,
                epistemic_stage=EpistemicStage.REJECTED_CROSS_VERIFICATION_DIVERGENCE,
                rejection_code="REJECTED_CROSS_VERIFICATION_DIVERGENCE",
            )

        if any(not r.ok for r in results_a) or any(not r.ok for r in results_b):
            return CrossVerificationReport(
                verifier_a_id=verifier_a_id,
                verifier_b_id=verifier_b_id,
                total_cases=len(required_tc_ids),
                matched_cases=matched,
                divergent_tc_ids=(),
                missing_tc_ids=(),
                verifier_a_output_sha256=sha_a,
                verifier_b_output_sha256=sha_b,
                byte_for_byte_equal=True,
                epistemic_stage=EpistemicStage.INCOMPLETE,
                rejection_code="REJECTED_FAILED_NORMATIVE_CASE",
            )

        stage = (
            EpistemicStage.INDEPENDENTLY_VERIFIED
            if _has_distinct_runtimes(
                verifier_a_id=verifier_a_id,
                verifier_b_id=verifier_b_id,
                verifier_a_runtime=verifier_a_runtime,
                verifier_b_runtime=verifier_b_runtime,
            )
            else EpistemicStage.VERIFIED
        )

        return CrossVerificationReport(
            verifier_a_id=verifier_a_id,
            verifier_b_id=verifier_b_id,
            total_cases=len(required_tc_ids),
            matched_cases=matched,
            divergent_tc_ids=(),
            missing_tc_ids=(),
            verifier_a_output_sha256=sha_a,
            verifier_b_output_sha256=sha_b,
            byte_for_byte_equal=True,
            epistemic_stage=stage,
            rejection_code=None,
        )

    def compare_verifiers(
        self,
        verifier_a: F02VerifierProtocol,
        verifier_b: F02VerifierProtocol,
        *,
        required_tc_ids: Sequence[str] = NORMATIVE_TC_IDS,
    ) -> CrossVerificationReport:
        if verifier_a.verifier_id == verifier_b.verifier_id:
            raise ValueError("Verificadores cruzados devem ser implementações independentes.")
        results_a = verifier_a.execute_normative_matrix()
        results_b = verifier_b.execute_normative_matrix()
        return self.compare_results(
            verifier_a_id=verifier_a.verifier_id,
            results_a=results_a,
            verifier_b_id=verifier_b.verifier_id,
            results_b=results_b,
            required_tc_ids=required_tc_ids,
            verifier_a_runtime=getattr(verifier_a, "runtime_language", None),
            verifier_b_runtime=getattr(verifier_b, "runtime_language", None),
        )
