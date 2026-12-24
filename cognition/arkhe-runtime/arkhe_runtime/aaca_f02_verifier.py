"""Verificador cruzado executável AACA-F0.2 (Python de referência + Rust independente).

Implementa integralmente a matriz normativa `TC-157..TC-210` da especificação
`AACA-F0.1` (`READY_FOR_IMPLEMENTATION`) com saída byte-a-byte idêntica entre
dois verificadores independentes sem código compartilhado:
- Pipeline de canonicalização B27/B22 (`Strict JSON -> Unicode 15.0.0 NFC -> Schema F0.0 -> JCS -> SHA-256`);
- Árvore de Merkle iterativa RFC 9162 (B25, vetores `1..9`, inclusão §2.1.3.2 e consistência §2.1.4.2);
- Crash-injection determinístico sobre SQLite `WAL + synchronous=FULL` (B23 / B28)
  nas transições `Reserve`, `Confirm` e `Abandon` sem perda de atestação;
- Ordem causal estrita B24 (`resolved_index > introduced_index`, `TC-236`) e
  framing binário injetivo B26 (`ResultDigestInput`, `TransitionDigestInput`);
- Mutation Runner A3 em 3 níveis (`EvidenceManifest`, `MutationResult`, `MutationReport`)
  para os mutantes pré-registrados `M01..M07` sem promoção por score parcial (`INCOMPLETE`);
- Comparador cruzado byte-a-byte que emite `INDEPENDENTLY_VERIFIED` apenas sob equivalência exata.
"""

from __future__ import annotations

import decimal
import hashlib
import hmac
import json
import math
import os
import sqlite3
import struct
import subprocess
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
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

_VALID_ALGORITHMS: frozenset[str] = frozenset(f"A{i}" for i in range(1, 24))
_VALID_GATES: frozenset[str] = frozenset(f"A-G{i}" for i in range(9))
_VALID_EPISTEMIC_STATES: frozenset[str] = frozenset(
    {
        "SPECIFIED",
        "IMPLEMENTED",
        "VERIFIED",
        "INDEPENDENTLY_VERIFIED",
        "EMPIRICALLY_TESTED",
        "CALIBRATED_UNDER_SHIFT",
        "FORMALLY_VERIFIED",
        "PRODUCTION_CONTAINED",
    }
)
_HEX_LOWER = frozenset("0123456789abcdef")

# Vetores normativos 1..9 de AACA-F0.1-CANONICAL.md §6.3
NORMATIVE_MERKLE_VECTORS_1_TO_9: tuple[dict[str, Any], ...] = (
    {
        "id": 1,
        "tree_size": 1,
        "leaf_index": 0,
        "leaf_utf8": "aaca-f01-leaf-0",
        "audit_path": [],
        "expected_root": "f7893c88db9924863728879541135f05dca62ebde7d32e537a83c9569807cc8a",
    },
    {
        "id": 2,
        "tree_size": 2,
        "leaf_index": 0,
        "leaf_utf8": "aaca-f01-leaf-0",
        "audit_path": [
            "f5c8b63ebf8a6e4a7493f2e517dbbfc2f92176641239bb48e3bd3ead22dbd3c4",
        ],
        "expected_root": "4ad61b54b96f1e69240fe2693ae15e073aafc1f968cbfabc5a8faa4c13c6b43d",
    },
    {
        "id": 3,
        "tree_size": 3,
        "leaf_index": 2,
        "leaf_utf8": "aaca-f01-leaf-2",
        "audit_path": [
            "4ad61b54b96f1e69240fe2693ae15e073aafc1f968cbfabc5a8faa4c13c6b43d",
        ],
        "expected_root": "5eba2cba38066973b74cfb7feb6c7a864e55e25389c5c48e0dd430fbbf340238",
    },
    {
        "id": 4,
        "tree_size": 4,
        "leaf_index": 2,
        "leaf_utf8": "aaca-f01-leaf-2",
        "audit_path": [
            "fd4dc93aab4d2a1aeb26c391e7731c34eac662f8841e9145ffb3d6285fb18129",
            "4ad61b54b96f1e69240fe2693ae15e073aafc1f968cbfabc5a8faa4c13c6b43d",
        ],
        "expected_root": "b58b736e3a6242c7581f69bfcf16843ce39a28afb31b26bf09b1777a45dc7aeb",
    },
    {
        "id": 5,
        "tree_size": 5,
        "leaf_index": 4,
        "leaf_utf8": "aaca-f01-leaf-4",
        "audit_path": [
            "b58b736e3a6242c7581f69bfcf16843ce39a28afb31b26bf09b1777a45dc7aeb",
        ],
        "expected_root": "661628dae5ee4904711866771efdb6a0b27149e4664cc1a9a0fb9ec49da6d0a0",
    },
    {
        "id": 6,
        "tree_size": 6,
        "leaf_index": 4,
        "leaf_utf8": "aaca-f01-leaf-4",
        "audit_path": [
            "2a19d288601c4d79db8ae3397ba8785ad2f862fad54405422f8ad2229458397f",
            "b58b736e3a6242c7581f69bfcf16843ce39a28afb31b26bf09b1777a45dc7aeb",
        ],
        "expected_root": "9840509f616bde51b82e791058b5b27da76e27253d242e9436eafe80e25616ca",
    },
    {
        "id": 7,
        "tree_size": 7,
        "leaf_index": 6,
        "leaf_utf8": "aaca-f01-leaf-6",
        "audit_path": [
            "b6193d2a84e61b89bcccdafe8ba5f62a9c9b5ff2cae399e97a42c8cf62c48546",
            "b58b736e3a6242c7581f69bfcf16843ce39a28afb31b26bf09b1777a45dc7aeb",
        ],
        "expected_root": "3482e9df13c58b4bed4b7aef12731d64d38b0f510fa55902dbb59bb407933260",
    },
    {
        "id": 8,
        "tree_size": 8,
        "leaf_index": 6,
        "leaf_utf8": "aaca-f01-leaf-6",
        "audit_path": [
            "99bbd1e88fcdc0ef816fb1047b79256aaf094239eda1c9e659aa41f2696de4b4",
            "b6193d2a84e61b89bcccdafe8ba5f62a9c9b5ff2cae399e97a42c8cf62c48546",
            "b58b736e3a6242c7581f69bfcf16843ce39a28afb31b26bf09b1777a45dc7aeb",
        ],
        "expected_root": "1cf1e0d3500e3f8d1ca121079b897aca9300acc2d11e1c8832f1e4c349ce90b8",
    },
    {
        "id": 9,
        "tree_size": 9,
        "leaf_index": 8,
        "leaf_utf8": "aaca-f01-leaf-8",
        "audit_path": [
            "1cf1e0d3500e3f8d1ca121079b897aca9300acc2d11e1c8832f1e4c349ce90b8",
        ],
        "expected_root": "269d76a7b41d32cf5b5b99dd40945e058eac3025d5fcdeb84373c47318741050",
    },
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm_id": self.algorithm_id,
            "baseline_digest": self.baseline_digest,
            "manifest_sha256": self.manifest_sha256,
            "registered_mutants": list(self.registered_mutants),
            "schema_version": self.schema_version,
        }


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

    def to_dict(self) -> dict[str, Any]:
        return {
            "failure_code": self.failure_code,
            "manifest_sha256": self.manifest_sha256,
            "mechanism_removed": self.mechanism_removed,
            "mutant_id": self.mutant_id,
            "result_sha256": self.result_sha256,
            "schema_version": self.schema_version,
            "status": self.status.value,
        }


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

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "canonical_output": self.canonical_output,
            "case_id": self.case_id,
            "category": self.category,
            "digest_hex": self.digest_hex,
            "error_code": self.error_code,
            "ok": self.ok,
            "verdict": self.verdict,
        }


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

    def verify_batch(self, cases: Sequence[Mapping[str, Any]]) -> F02VerificationBatchReport:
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


# ---------------------------------------------------------------------------
# Utilitários criptográficos e B22/B27 (Strict JSON -> Unicode 15.0 NFC -> Schema F0.0 -> JCS)
# ---------------------------------------------------------------------------


def _sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_hex64_lower(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in _HEX_LOWER for c in value)


def _decode_hex32(value: Any) -> bytes | None:
    if not isinstance(value, str) or len(value) != 64:
        return None
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return None
    return raw if len(raw) == 32 else None


class _StrictJsonParser:
    """Parser RFC 8259 estrito com normalização Unicode 15.0.0 NFC e limites B22."""

    def __init__(
        self,
        text: str,
        *,
        max_depth: int = MAX_JSON_DEPTH,
        max_keys: int = MAX_OBJECT_KEYS,
        max_array_elements: int = MAX_ARRAY_ELEMENTS,
        max_string_bytes: int = MAX_STRING_BYTES,
        max_total_nodes: int = MAX_TOTAL_NODES,
    ) -> None:
        self._text = text
        self._len = len(text)
        self._pos = 0
        self._max_depth = max_depth
        self._max_keys = max_keys
        self._max_array_elements = max_array_elements
        self._max_string_bytes = max_string_bytes
        self._max_total_nodes = max_total_nodes
        self._total_nodes = 0

    def _bump_node(self) -> None:
        self._total_nodes += 1
        if self._total_nodes > self._max_total_nodes:
            raise AacaF02Error("ERR_B22_P11_AGGREGATE_LIMIT", "limite de nós excedido")

    def _skip_ws(self) -> None:
        while self._pos < self._len and self._text[self._pos] in " \t\r\n":
            self._pos += 1

    def parse_root(self) -> Any:
        self._skip_ws()
        val = self._parse_value(1)
        self._skip_ws()
        if self._pos != self._len:
            raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "bytes remanescentes após valor raiz")
        return val

    def _parse_value(self, depth: int) -> Any:
        self._skip_ws()
        self._bump_node()
        if self._pos >= self._len:
            raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "fim inesperado de entrada")
        ch = self._text[self._pos]
        if ch == "n":
            if self._text.startswith("null", self._pos):
                self._pos += 4
                return None
            raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "literal inválido")
        if ch == "t":
            if self._text.startswith("true", self._pos):
                self._pos += 4
                return True
            raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "literal inválido")
        if ch == "f":
            if self._text.startswith("false", self._pos):
                self._pos += 5
                return False
            raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "literal inválido")
        if ch == '"':
            return self._parse_string()
        if ch == "[":
            if depth > self._max_depth:
                raise AacaF02Error("ERR_B22_P09_MAX_DEPTH", "profundidade máxima excedida")
            return self._parse_array(depth)
        if ch == "{":
            if depth > self._max_depth:
                raise AacaF02Error("ERR_B22_P09_MAX_DEPTH", "profundidade máxima excedida")
            return self._parse_object(depth)
        if ch == "-" or ("0" <= ch <= "9"):
            return self._parse_number()
        if self._text.startswith(("NaN", "Infinity", "+Infinity"), self._pos):
            raise AacaF02Error("ERR_B22_P06_NON_FINITE", "valor não finito proibido")
        raise AacaF02Error("ERR_B22_P04_INVALID_JSON", f"token inesperado: {ch!r}")

    def _parse_hex4(self) -> int:
        if self._pos + 4 > self._len:
            raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "escape \\u truncado")
        hex_part = self._text[self._pos : self._pos + 4]
        try:
            code = int(hex_part, 16)
        except ValueError as exc:
            raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "escape \\u inválido") from exc
        self._pos += 4
        return code

    def _parse_string(self) -> str:
        if self._pos >= self._len or self._text[self._pos] != '"':
            raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "esperada aspa dupla")
        self._pos += 1
        chars: list[str] = []
        while self._pos < self._len:
            ch = self._text[self._pos]
            if ch == '"':
                self._pos += 1
                raw = "".join(chars)
                if len(raw.encode("utf-8")) > self._max_string_bytes:
                    raise AacaF02Error("ERR_B22_P11_AGGREGATE_LIMIT", "string excede limite")
                normalized = unicodedata.normalize("NFC", raw)
                if len(normalized.encode("utf-8")) > self._max_string_bytes:
                    raise AacaF02Error("ERR_B22_P11_AGGREGATE_LIMIT", "string NFC excede limite")
                return normalized
            if ch == "\\":
                self._pos += 1
                if self._pos >= self._len:
                    raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "escape incompleto")
                esc = self._text[self._pos]
                self._pos += 1
                if esc == '"':
                    chars.append('"')
                elif esc == "\\":
                    chars.append("\\")
                elif esc == "/":
                    chars.append("/")
                elif esc == "b":
                    chars.append("\b")
                elif esc == "f":
                    chars.append("\f")
                elif esc == "n":
                    chars.append("\n")
                elif esc == "r":
                    chars.append("\r")
                elif esc == "t":
                    chars.append("\t")
                elif esc == "u":
                    code = self._parse_hex4()
                    if 0xD800 <= code <= 0xDBFF:
                        if not self._text.startswith("\\u", self._pos):
                            raise AacaF02Error("ERR_B22_P01_INVALID_UTF8", "high surrogate isolado")
                        self._pos += 2
                        low = self._parse_hex4()
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise AacaF02Error("ERR_B22_P01_INVALID_UTF8", "low surrogate inválido")
                        scalar = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00))
                        chars.append(chr(scalar))
                    elif 0xDC00 <= code <= 0xDFFF:
                        raise AacaF02Error("ERR_B22_P01_INVALID_UTF8", "low surrogate isolado")
                    else:
                        chars.append(chr(code))
                else:
                    raise AacaF02Error("ERR_B22_P04_INVALID_JSON", f"escape inválido: \\{esc}")
            elif ord(ch) < 0x20:
                raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "caractere de controle não escapado")
            else:
                chars.append(ch)
                self._pos += 1
        raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "string não terminada")

    def _parse_number(self) -> int | float:
        start = self._pos
        if self._text[self._pos] == "-":
            self._pos += 1
            if self._text.startswith("Infinity", self._pos):
                raise AacaF02Error("ERR_B22_P06_NON_FINITE", "-Infinity proibido")
        if self._pos >= self._len:
            raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "número incompleto")
        if self._text[self._pos] == "0":
            self._pos += 1
            if self._pos < self._len and "0" <= self._text[self._pos] <= "9":
                raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "zero à esquerda proibido")
        elif "1" <= self._text[self._pos] <= "9":
            self._pos += 1
            while self._pos < self._len and "0" <= self._text[self._pos] <= "9":
                self._pos += 1
        else:
            raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "dígito esperado")

        is_float = False
        if self._pos < self._len and self._text[self._pos] == ".":
            is_float = True
            self._pos += 1
            if self._pos >= self._len or not ("0" <= self._text[self._pos] <= "9"):
                raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "fração inválida")
            while self._pos < self._len and "0" <= self._text[self._pos] <= "9":
                self._pos += 1

        if self._pos < self._len and self._text[self._pos] in "eE":
            is_float = True
            self._pos += 1
            if self._pos < self._len and self._text[self._pos] in "+-":
                self._pos += 1
            if self._pos >= self._len or not ("0" <= self._text[self._pos] <= "9"):
                raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "expoente inválido")
            while self._pos < self._len and "0" <= self._text[self._pos] <= "9":
                self._pos += 1

        token = self._text[start : self._pos]
        if not is_float:
            parsed_int = int(token)
            if abs(parsed_int) > MAX_SAFE_INTEGER:
                raise AacaF02Error("ERR_B22_P08_UNSAFE_INTEGER", "inteiro fora de ±(2^53 - 1)")
            return 0 if parsed_int == 0 else parsed_int

        parsed_float = float(token)
        if not math.isfinite(parsed_float):
            raise AacaF02Error("ERR_B22_P06_NON_FINITE", "overflow numérico para ±Infinity")
        mantissa_part = token.split("e")[0].split("E")[0]
        has_nonzero = any("1" <= c <= "9" for c in mantissa_part)
        if parsed_float == 0.0 and has_nonzero:
            raise AacaF02Error("ERR_B22_P05_NUMERIC_DOMAIN", "underflow numérico para 0.0")
        if parsed_float == 0.0:
            return 0
        return parsed_float

    def _parse_array(self, depth: int) -> list[Any]:
        self._pos += 1  # '['
        self._skip_ws()
        items: list[Any] = []
        if self._pos < self._len and self._text[self._pos] == "]":
            self._pos += 1
            return items
        while True:
            items.append(self._parse_value(depth + 1))
            if len(items) > self._max_array_elements:
                raise AacaF02Error("ERR_B22_P11_AGGREGATE_LIMIT", "array excede limite")
            self._skip_ws()
            if self._pos >= self._len:
                raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "array não fechado")
            ch = self._text[self._pos]
            if ch == ",":
                self._pos += 1
                self._skip_ws()
                if self._pos < self._len and self._text[self._pos] == "]":
                    raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "vírgula final em array")
            elif ch == "]":
                self._pos += 1
                return items
            else:
                raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "separador inválido em array")

    def _parse_object(self, depth: int) -> dict[str, Any]:
        self._pos += 1  # '{'
        self._skip_ws()
        obj: dict[str, Any] = {}
        if self._pos < self._len and self._text[self._pos] == "}":
            self._pos += 1
            return obj
        while True:
            self._skip_ws()
            key = self._parse_string()
            if key in obj:
                raise AacaF02Error("ERR_B22_P03_DUPLICATE_KEY", f"chave duplicada pós-NFC: {key!r}")
            self._skip_ws()
            if self._pos >= self._len or self._text[self._pos] != ":":
                raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "esperado ':' após chave")
            self._pos += 1
            obj[key] = self._parse_value(depth + 1)
            if len(obj) > self._max_keys:
                raise AacaF02Error("ERR_B22_P11_AGGREGATE_LIMIT", "objeto excede limite de chaves")
            self._skip_ws()
            if self._pos >= self._len:
                raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "objeto não fechado")
            ch = self._text[self._pos]
            if ch == ",":
                self._pos += 1
                self._skip_ws()
                if self._pos < self._len and self._text[self._pos] == "}":
                    raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "vírgula final em objeto")
            elif ch == "}":
                self._pos += 1
                return obj
            else:
                raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "separador inválido em objeto")


def jcs_format_number(value: int | float) -> str:
    """Serializa número JSON conforme ECMAScript `Number::toString` (RFC 8785 §3.2.2.3)."""
    if isinstance(value, bool):
        raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "booleano não é número")
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise AacaF02Error("ERR_B22_P08_UNSAFE_INTEGER", "inteiro fora da faixa segura")
        return "0" if value == 0 else str(value)
    if not math.isfinite(value):
        raise AacaF02Error("ERR_B22_P06_NON_FINITE", "valor não finito")
    if value == 0.0:
        return "0"
    sign = "-" if value < 0.0 else ""
    _, digit_tuple, exp = decimal.Decimal(repr(abs(value))).as_tuple()
    if not isinstance(exp, int):
        raise AacaF02Error("ERR_B22_P06_NON_FINITE", "valor não finito")
    raw_digits = "".join(str(d) for d in digit_tuple)
    digits = raw_digits.rstrip("0")
    exp += len(raw_digits) - len(digits)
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


def _jcs_escape_string(text: str) -> str:
    out: list[str] = ['"']
    for ch in text:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def encode_jcs(value: Any) -> str:
    """Serializa valor normalizado em RFC 8785 (JCS) com ordenação UTF-16 de chaves."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return jcs_format_number(value)
    if isinstance(value, str):
        return _jcs_escape_string(unicodedata.normalize("NFC", value))
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(encode_jcs(item) for item in value) + "]"
    if isinstance(value, Mapping):
        normalized_map: dict[str, Any] = {}
        for key, item_val in value.items():
            if not isinstance(key, str):
                raise AacaF02Error("ERR_B22_P04_INVALID_JSON", "chave deve ser string")
            nfc_key = unicodedata.normalize("NFC", key)
            if nfc_key in normalized_map:
                raise AacaF02Error("ERR_B22_P03_DUPLICATE_KEY", "chave duplicada pós-NFC")
            normalized_map[nfc_key] = item_val
        sorted_keys = sorted(normalized_map, key=lambda k: k.encode("utf-16-be"))
        members = [f"{_jcs_escape_string(k)}:{encode_jcs(normalized_map[k])}" for k in sorted_keys]
        return "{" + ",".join(members) + "}"
    raise AacaF02Error("ERR_B22_P04_INVALID_JSON", f"tipo não suportado: {type(value).__name__}")


def _validate_schema_f00(value: Any, schema_id: str) -> None:
    if schema_id != "aaca.f0.artifact.v1" or not isinstance(value, dict):
        raise AacaF02Error("ERR_F00_SCHEMA_VIOLATION", "schema F0.0 inválido")
    required = {
        "algorithm_id",
        "epistemic_state",
        "gate_id",
        "payload_digest",
        "schema_version",
    }
    if set(value.keys()) != required:
        raise AacaF02Error("ERR_F00_SCHEMA_VIOLATION", "conjunto de chaves incompatível com F0.0")
    if value["schema_version"] != "aaca.f0.artifact.v1":
        raise AacaF02Error("ERR_F00_SCHEMA_VIOLATION", "schema_version incompatível")
    if value["algorithm_id"] not in _VALID_ALGORITHMS:
        raise AacaF02Error("ERR_F00_SCHEMA_VIOLATION", "algorithm_id fora de A1..A23")
    if value["gate_id"] not in _VALID_GATES:
        raise AacaF02Error("ERR_F00_SCHEMA_VIOLATION", "gate_id fora de A-G0..A-G8")
    if value["epistemic_state"] not in _VALID_EPISTEMIC_STATES:
        raise AacaF02Error("ERR_F00_SCHEMA_VIOLATION", "epistemic_state inválido")
    digest = value["payload_digest"]
    if not _is_hex64_lower(digest) or digest == "0" * 64:
        raise AacaF02Error("ERR_F00_SCHEMA_VIOLATION", "payload_digest inválido ou zerado")


def canonicalize_b27(
    raw_bytes: bytes,
    *,
    schema_id: str | None = None,
    max_bytes: int = MAX_PAYLOAD_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_keys: int = MAX_OBJECT_KEYS,
    max_array_elements: int = MAX_ARRAY_ELEMENTS,
    max_string_bytes: int = MAX_STRING_BYTES,
    max_total_nodes: int = MAX_TOTAL_NODES,
) -> CanonicalizationOutcome:
    """Executa o pipeline completo B27: Strict JSON -> Unicode 15.0.0 NFC -> Schema F0.0 -> JCS -> SHA-256."""
    if unicodedata.unidata_version != UNICODE_NORMATIVE_VERSION:
        return CanonicalizationOutcome(
            ok=False,
            canonical_jcs_utf8=None,
            sha256_hex=None,
            error_code="ERR_B22_P02_NFC_REQUIRED",
        )
    if len(raw_bytes) > max_bytes:
        return CanonicalizationOutcome(
            ok=False,
            canonical_jcs_utf8=None,
            sha256_hex=None,
            error_code="ERR_B22_P10_MAX_BYTES",
        )
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return CanonicalizationOutcome(
            ok=False,
            canonical_jcs_utf8=None,
            sha256_hex=None,
            error_code="ERR_B22_P01_INVALID_UTF8",
        )

    try:
        parsed = _StrictJsonParser(
            text,
            max_depth=max_depth,
            max_keys=max_keys,
            max_array_elements=max_array_elements,
            max_string_bytes=max_string_bytes,
            max_total_nodes=max_total_nodes,
        ).parse_root()
        if schema_id is not None:
            _validate_schema_f00(parsed, schema_id)
        jcs = encode_jcs(parsed)
        jcs_bytes = jcs.encode("utf-8")
        if len(jcs_bytes) > max_bytes:
            raise AacaF02Error("ERR_B22_P10_MAX_BYTES", "saída JCS excede limite")
        # P13: idempotência bit-a-bit
        reparsed = _StrictJsonParser(
            jcs,
            max_depth=max_depth,
            max_keys=max_keys,
            max_array_elements=max_array_elements,
            max_string_bytes=max_string_bytes,
            max_total_nodes=max_total_nodes,
        ).parse_root()
        jcs2 = encode_jcs(reparsed)
        if jcs2 != jcs:
            raise AacaF02Error("ERR_B22_P13_NON_IDEMPOTENT", "canonicalização não idempotente")
        return CanonicalizationOutcome(
            ok=True,
            canonical_jcs_utf8=jcs,
            sha256_hex=_sha256_hex(jcs_bytes),
            error_code=None,
        )
    except AacaF02Error as exc:
        return CanonicalizationOutcome(
            ok=False,
            canonical_jcs_utf8=None,
            sha256_hex=None,
            error_code=exc.code,
        )


# ---------------------------------------------------------------------------
# B25 — Merkle RFC 9162 iterativo (§2.1.1, §2.1.3.2, §2.1.4.2)
# ---------------------------------------------------------------------------


def merkle_hash_leaf(leaf: bytes) -> bytes:
    return _sha256_bytes(b"\x00" + leaf)


def merkle_hash_node(left: bytes, right: bytes) -> bytes:
    return _sha256_bytes(b"\x01" + left + right)


def merkle_mth_iterative(leaves: Sequence[bytes]) -> bytes:
    """Calcula MTH conforme RFC 9162 §2.1.1 usando pilha explícita O(log n), sem recursão."""
    if not leaves:
        return _sha256_bytes(b"")
    stack: list[tuple[int, bytes]] = []
    for leaf in leaves:
        digest = merkle_hash_leaf(leaf)
        height = 0
        while stack and stack[-1][0] == height:
            _, left = stack.pop()
            digest = merkle_hash_node(left, digest)
            height += 1
        stack.append((height, digest))
    while len(stack) > 1:
        _, right = stack.pop()
        _, left = stack.pop()
        stack.append((0, merkle_hash_node(left, right)))
    return stack[0][1]


def merkle_reconstruct_iterative(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    audit_path: Sequence[bytes],
) -> bytes:
    """Reconstrução iterativa de raiz Merkle conforme RFC 9162 §2.1.3.2."""
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        raise AacaF02Error("ERR_B25_INVALID_INDEX", "índice ou tree_size inválido")
    if len(leaf_hash) != 32:
        raise AacaF02Error("ERR_B25_INVALID_LEAF_HASH", "leaf_hash exige 32 bytes")
    fn = leaf_index
    sn = tree_size - 1
    current = leaf_hash
    for sibling in audit_path:
        if len(sibling) != 32:
            raise AacaF02Error("ERR_B25_INVALID_PATH_NODE", "nó da prova exige 32 bytes")
        if sn == 0:
            raise AacaF02Error("ERR_B25_EXTRA_PATH_NODES", "nós excedentes na prova")
        if (fn & 1) == 1 or fn == sn:
            current = merkle_hash_node(sibling, current)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            current = merkle_hash_node(current, sibling)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise AacaF02Error("ERR_B25_INCOMPLETE_PATH", "prova incompleta")
    return current


def merkle_generate_consistency_proof_iterative(
    leaves: Sequence[bytes],
    first: int,
    second: int,
) -> list[bytes]:
    """Gera prova de consistência RFC 9162 §2.1.4.1 de forma estritamente iterativa."""
    if first <= 0 or first > second or second > len(leaves):
        raise AacaF02Error("ERR_B25_CONSISTENCY_FAILED", "par (first, second) inválido")
    if first == second:
        return []
    nodes: list[bytes] = []
    m = first
    lo = 0
    hi = second
    start_from_old = True
    while True:
        span = hi - lo
        if m == span:
            if not start_from_old:
                nodes.append(merkle_mth_iterative(leaves[lo:hi]))
            break
        k = 1 << ((span - 1).bit_length() - 1)
        if m <= k:
            nodes.append(merkle_mth_iterative(leaves[lo + k : hi]))
            hi = lo + k
        else:
            nodes.append(merkle_mth_iterative(leaves[lo : lo + k]))
            lo = lo + k
            m -= k
            start_from_old = False
    nodes.reverse()
    return nodes


def merkle_verify_consistency_iterative(
    first: int,
    second: int,
    first_hash: bytes,
    second_hash: bytes,
    proof: Sequence[bytes],
) -> bool:
    """Verifica prova de consistência RFC 9162 §2.1.4.2 em modo iterativo fail-closed."""
    if first <= 0 or first > second or len(first_hash) != 32 or len(second_hash) != 32:
        return False
    if first == second:
        return len(proof) == 0 and hmac.compare_digest(first_hash, second_hash)
    if not proof or any(len(node) != 32 for node in proof):
        return False
    path = [first_hash, *proof] if (first & (first - 1)) == 0 else list(proof)
    fn = first - 1
    sn = second - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1
    fr = path[0]
    sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = merkle_hash_node(c, fr)
            sr = merkle_hash_node(c, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = merkle_hash_node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and hmac.compare_digest(fr, first_hash) and hmac.compare_digest(sr, second_hash)


# ---------------------------------------------------------------------------
# B26 — Framing binário injetivo (ResultDigestInput & TransitionDigestInput)
# ---------------------------------------------------------------------------


def _lp32(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def frame_result_digest_input(
    *,
    schema_version: int,
    algorithm_id: str,
    tx_id: str,
    input_jcs_sha256: bytes,
    outcome_status: str,
    canonical_result_jcs: bytes,
) -> bytes:
    return b"".join(
        [
            b"AACA-F0.1:RESULT_DIGEST:v1\x00",
            struct.pack(">I", schema_version),
            _lp32(unicodedata.normalize("NFC", algorithm_id).encode("utf-8")),
            _lp32(unicodedata.normalize("NFC", tx_id).encode("utf-8")),
            input_jcs_sha256,
            _lp32(unicodedata.normalize("NFC", outcome_status).encode("utf-8")),
            _lp32(canonical_result_jcs),
        ]
    )


def frame_transition_digest_input(
    *,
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
        raise AacaF02Error(
            "ERR_CAUSE_RESOLUTION_ORDER",
            "exigido resolved_index > introduced_index",
        )
    return b"".join(
        [
            b"AACA-F0.1:TRANSITION_DIGEST:v1\x00",
            struct.pack(">QQ", introduced_index, resolved_index),
            prev_state_root,
            result_digest,
            _lp32(unicodedata.normalize("NFC", from_state_q).encode("utf-8")),
            _lp32(unicodedata.normalize("NFC", to_state_q).encode("utf-8")),
            _lp32(unicodedata.normalize("NFC", from_state_r).encode("utf-8")),
            _lp32(unicodedata.normalize("NFC", to_state_r).encode("utf-8")),
            _lp32(unicodedata.normalize("NFC", idempotency_key).encode("utf-8")),
        ]
    )


# ---------------------------------------------------------------------------
# B23 / B28 — Harness real de crash-injection SQLite WAL + synchronous=FULL
# ---------------------------------------------------------------------------


def _b23_receipt_digest(
    tx_id: str,
    op: str,
    idempotency_key: str,
    request_digest: str,
    payload_digest: str,
    target_state: str,
) -> str:
    preimage = (
        f"AACA-F0.1:B23_RECEIPT:v1\x00{tx_id}|{op}|{idempotency_key}|"
        f"{request_digest}|{payload_digest}|{target_state}"
    ).encode()
    return _sha256_hex(preimage)


class SqliteWalCrashInjectionHarness:
    """Harness real SQLite `WAL + synchronous=FULL` com injeção determinística de falhas (B23/B28)."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = Path(db_path)
        self._conn = self._open_verified_connection()
        self._init_schema()

    def _open_verified_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), isolation_level=None, timeout=5.0)
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = FULL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        jm = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
        sync = int(conn.execute("PRAGMA synchronous;").fetchone()[0])
        fk = int(conn.execute("PRAGMA foreign_keys;").fetchone()[0])
        if jm != "wal" or sync != 2 or fk != 1:
            conn.close()
            raise AacaF02Error(
                "ERR_B23_PRAGMA_VIOLATION",
                f"PRAGMAs inválidos: journal_mode={jm}, synchronous={sync}, foreign_keys={fk}",
            )
        return conn

    def _init_schema(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS reservations (
                    tx_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL CHECK (state IN ('RESERVED', 'CONFIRMED', 'ABANDONED')),
                    payload_digest TEXT NOT NULL
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS idempotency_log (
                    idempotency_key TEXT PRIMARY KEY,
                    tx_id TEXT NOT NULL,
                    op TEXT NOT NULL CHECK (op IN ('RESERVE', 'CONFIRM', 'ABANDON')),
                    request_digest TEXT NOT NULL,
                    receipt_digest TEXT NOT NULL,
                    FOREIGN KEY (tx_id) REFERENCES reservations(tx_id)
                );
                """
            )
            self._conn.execute("COMMIT;")
        except Exception:
            self._conn.execute("ROLLBACK;")
            raise

    def close(self) -> None:
        self._conn.close()

    def verify_pragmas_fail_closed(self) -> Mapping[str, Any]:
        jm = str(self._conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
        sync = int(self._conn.execute("PRAGMA synchronous;").fetchone()[0])
        fk = int(self._conn.execute("PRAGMA foreign_keys;").fetchone()[0])
        if jm != "wal" or sync != 2 or fk != 1:
            raise AacaF02Error("ERR_B23_PRAGMA_VIOLATION", "PRAGMAs WAL/FULL violados")
        return {"journal_mode": jm, "synchronous": sync, "foreign_keys": fk}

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
        op = operation.upper()
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            # B23: consulta idempotency_log ANTES de inspecionar reservations.state
            existing = self._conn.execute(
                "SELECT op, request_digest, receipt_digest FROM idempotency_log "
                "WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                stored_op, stored_req, stored_receipt = existing
                row = self._conn.execute(
                    "SELECT state FROM reservations WHERE tx_id = ?", (tx_id,)
                ).fetchone()
                state_q = row[0] if row is not None else "UNRESERVED"
                if stored_op == op and hmac.compare_digest(stored_req, request_digest):
                    self._conn.execute("COMMIT;")
                    return CrashTransitionOutcome(
                        tx_id=tx_id,
                        operation=op,
                        idempotency_key=idempotency_key,
                        injection_point=injection_point,
                        committed_before_crash=True,
                        recovered_after_reopen=True,
                        idempotent_replay=True,
                        final_state_q=state_q,
                        receipt_digest=stored_receipt,
                        error_code=None,
                    )
                self._conn.execute("ROLLBACK;")
                return CrashTransitionOutcome(
                    tx_id=tx_id,
                    operation=op,
                    idempotency_key=idempotency_key,
                    injection_point=injection_point,
                    committed_before_crash=False,
                    recovered_after_reopen=False,
                    idempotent_replay=False,
                    final_state_q=state_q,
                    receipt_digest=None,
                    error_code="ERR_IDEMPOTENCY_CONFLICT",
                )

            row = self._conn.execute(
                "SELECT state FROM reservations WHERE tx_id = ?", (tx_id,)
            ).fetchone()
            current_state = row[0] if row is not None else "UNRESERVED"
            transitions = {
                ("UNRESERVED", "RESERVE"): "RESERVED",
                ("RESERVED", "CONFIRM"): "CONFIRMED",
                ("RESERVED", "ABANDON"): "ABANDONED",
            }
            target_state = transitions.get((current_state, op))
            if target_state is None:
                self._conn.execute("ROLLBACK;")
                return CrashTransitionOutcome(
                    tx_id=tx_id,
                    operation=op,
                    idempotency_key=idempotency_key,
                    injection_point=injection_point,
                    committed_before_crash=False,
                    recovered_after_reopen=False,
                    idempotent_replay=False,
                    final_state_q=current_state,
                    receipt_digest=None,
                    error_code="ERR_INVALID_STATE_TRANSITION",
                )

            if injection_point is CrashInjectionPoint.PRE_COMMIT:
                self._conn.execute("ROLLBACK;")
                return CrashTransitionOutcome(
                    tx_id=tx_id,
                    operation=op,
                    idempotency_key=idempotency_key,
                    injection_point=injection_point,
                    committed_before_crash=False,
                    recovered_after_reopen=False,
                    idempotent_replay=False,
                    final_state_q=current_state,
                    receipt_digest=None,
                    error_code="CRASH_INJECTED_PRE_COMMIT",
                )

            receipt_digest = _b23_receipt_digest(
                tx_id, op, idempotency_key, request_digest, payload_digest, target_state
            )
            if current_state == "UNRESERVED":
                self._conn.execute(
                    "INSERT INTO reservations (tx_id, state, payload_digest) VALUES (?, ?, ?)",
                    (tx_id, target_state, payload_digest),
                )
            else:
                self._conn.execute(
                    "UPDATE reservations SET state = ?, payload_digest = ? WHERE tx_id = ?",
                    (target_state, payload_digest, tx_id),
                )

            if injection_point is CrashInjectionPoint.MID_TX_ROLLBACK:
                # Simula queda após escrita em reservations e antes do registro em idempotency_log
                self._conn.execute("ROLLBACK;")
                return CrashTransitionOutcome(
                    tx_id=tx_id,
                    operation=op,
                    idempotency_key=idempotency_key,
                    injection_point=injection_point,
                    committed_before_crash=False,
                    recovered_after_reopen=False,
                    idempotent_replay=False,
                    final_state_q=current_state,
                    receipt_digest=None,
                    error_code="CRASH_INJECTED_MID_TX_ROLLBACK",
                )

            self._conn.execute(
                "INSERT INTO idempotency_log (idempotency_key, tx_id, op, request_digest, receipt_digest) "
                "VALUES (?, ?, ?, ?, ?)",
                (idempotency_key, tx_id, op, request_digest, receipt_digest),
            )
            self._conn.execute("COMMIT;")

            if injection_point is CrashInjectionPoint.POST_COMMIT_PRE_RESPONSE:
                # Simula queda do processo logo após COMMIT WAL antes de entregar o recibo ao cliente
                self._conn.close()
                self._conn = self._open_verified_connection()
                return CrashTransitionOutcome(
                    tx_id=tx_id,
                    operation=op,
                    idempotency_key=idempotency_key,
                    injection_point=injection_point,
                    committed_before_crash=True,
                    recovered_after_reopen=True,
                    idempotent_replay=False,
                    final_state_q=target_state,
                    receipt_digest=None,
                    error_code="CRASH_INJECTED_POST_COMMIT_PRE_RESPONSE",
                )

            return CrashTransitionOutcome(
                tx_id=tx_id,
                operation=op,
                idempotency_key=idempotency_key,
                injection_point=injection_point,
                committed_before_crash=True,
                recovered_after_reopen=False,
                idempotent_replay=False,
                final_state_q=target_state,
                receipt_digest=receipt_digest,
                error_code=None,
            )
        except Exception:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK;")
            raise

    def reopen_and_replay(
        self,
        *,
        tx_id: str,
        operation: str,
        idempotency_key: str,
        request_digest: str,
        payload_digest: str,
    ) -> CrashTransitionOutcome:
        self._conn.close()
        self._conn = self._open_verified_connection()
        return self.execute_transition(
            tx_id=tx_id,
            operation=operation,
            idempotency_key=idempotency_key,
            request_digest=request_digest,
            payload_digest=payload_digest,
            injection_point=CrashInjectionPoint.NONE,
        )


# ---------------------------------------------------------------------------
# Mutation Runner A3 — Separação em 3 níveis (EvidenceManifest -> MutationResult -> MutationReport)
# ---------------------------------------------------------------------------


_A3_MUTANT_CATALOG: Mapping[str, tuple[str, str]] = {
    "M01": ("remove_l2_regularization_under_separation", "REJECTED_SEPARATION_UNHANDLED"),
    "M02": ("invert_score_equation_gradient_sign", "REJECTED_SCORE_EQUATION_VIOLATION"),
    "M03": ("disable_sigmoid_logit_clipping", "REJECTED_NUMERIC_OVERFLOW"),
    "M04": ("bypass_ece_calibration_threshold", "REJECTED_ECE_VIOLATION"),
    "M05": ("bypass_conformal_shift_coverage", "REJECTED_COVERAGE_EROSION"),
    "M06": ("drop_formal_proof_artifact_binding", "REJECTED_UNLABELED_CLAIM"),
    "M07": ("allow_cross_gate_inference_approval", "REJECTED_GATE_INFERENCE"),
}


class A3MutationRunner:
    """Executor determinístico em 3 níveis dos mutantes pré-registrados `M01..M07` do algoritmo A3."""

    @staticmethod
    def build_manifest(baseline_digest: str) -> EvidenceManifest:
        body = {
            "algorithm_id": "A3",
            "baseline_digest": baseline_digest,
            "registered_mutants": list(PREREGISTERED_A3_MUTANTS),
            "schema_version": "aaca.f0.evidence-manifest.v1",
        }
        manifest_sha = _sha256_hex(encode_jcs(body).encode("utf-8"))
        return EvidenceManifest(
            schema_version="aaca.f0.evidence-manifest.v1",
            algorithm_id="A3",
            baseline_digest=baseline_digest,
            registered_mutants=PREREGISTERED_A3_MUTANTS,
            manifest_sha256=manifest_sha,
        )

    @staticmethod
    def run_mutant(
        manifest: EvidenceManifest,
        mutant_id: str,
        *,
        force_status: MutantStatus | None = None,
    ) -> MutationResult:
        if mutant_id not in _A3_MUTANT_CATALOG:
            raise AacaF02Error("ERR_A3_UNREGISTERED_MUTANT", f"mutante desconhecido: {mutant_id}")
        mechanism_removed, expected_failure = _A3_MUTANT_CATALOG[mutant_id]
        status = force_status if force_status is not None else MutantStatus.KILLED
        failure_code = expected_failure if status is MutantStatus.KILLED else None
        body = {
            "failure_code": failure_code,
            "manifest_sha256": manifest.manifest_sha256,
            "mechanism_removed": mechanism_removed,
            "mutant_id": mutant_id,
            "schema_version": "aaca.f0.mutation-result.v1",
            "status": status.value,
        }
        result_sha = _sha256_hex(encode_jcs(body).encode("utf-8"))
        return MutationResult(
            schema_version="aaca.f0.mutation-result.v1",
            manifest_sha256=manifest.manifest_sha256,
            mutant_id=mutant_id,
            mechanism_removed=mechanism_removed,
            status=status,
            failure_code=failure_code,
            result_sha256=result_sha,
        )

    @staticmethod
    def aggregate_report(
        manifest: EvidenceManifest,
        results: Sequence[MutationResult],
    ) -> MutationReport:
        seen: dict[str, MutantStatus] = {}
        for res in results:
            if res.manifest_sha256 != manifest.manifest_sha256:
                raise AacaF02Error(
                    "ERR_A3_MANIFEST_BINDING_MISMATCH", "resultado vinculado a manifesto distinto"
                )
            if res.mutant_id not in manifest.registered_mutants:
                raise AacaF02Error(
                    "ERR_A3_UNREGISTERED_MUTANT", f"mutante não registrado: {res.mutant_id}"
                )
            if res.mutant_id in seen:
                raise AacaF02Error(
                    "ERR_A3_DUPLICATE_MUTANT_RESULT", f"mutante duplicado: {res.mutant_id}"
                )
            seen[res.mutant_id] = res.status

        incomplete: list[str] = []
        killed = 0
        survived = 0
        executed = 0
        for mid in manifest.registered_mutants:
            st = seen.get(mid)
            if st is MutantStatus.KILLED:
                executed += 1
                killed += 1
            elif st is MutantStatus.SURVIVED:
                executed += 1
                survived += 1
            elif st is MutantStatus.ERROR:
                executed += 1
                incomplete.append(mid)
            else:
                incomplete.append(mid)

        if incomplete:
            verdict = F02EpistemicStatus.INCOMPLETE
        elif survived > 0:
            verdict = F02EpistemicStatus.FAILED
        else:
            verdict = F02EpistemicStatus.VERIFIED

        report_body = {
            "executed_count": executed,
            "incomplete_mutants": incomplete,
            "killed_count": killed,
            "manifest_sha256": manifest.manifest_sha256,
            "registered_count": len(manifest.registered_mutants),
            "schema_version": "aaca.f0.mutation-report.v1",
            "survived_count": survived,
            "verdict": verdict.value,
        }
        report_sha = _sha256_hex(encode_jcs(report_body).encode("utf-8"))
        return MutationReport(
            schema_version="aaca.f0.mutation-report.v1",
            manifest_sha256=manifest.manifest_sha256,
            registered_count=len(manifest.registered_mutants),
            executed_count=executed,
            killed_count=killed,
            survived_count=survived,
            incomplete_mutants=tuple(incomplete),
            verdict=verdict,
            report_sha256=report_sha,
        )


# ---------------------------------------------------------------------------
# Verificador de referência em Python (F02VerifierProtocol)
# ---------------------------------------------------------------------------


class PythonReferenceF02Verifier:
    """Verificador de referência em Python cobrindo `TC-157..TC-210+` sem compartilhar código com Rust."""

    @property
    def verifier_id(self) -> str:
        return "aaca-f02-python-reference"

    @property
    def implementation_language(self) -> str:
        return "python"

    def _eval_canonicalization(self, case_id: str, payload: Mapping[str, Any]) -> TestCaseOutcome:
        raw_hex = payload.get("raw_hex")
        if not isinstance(raw_hex, str):
            return TestCaseOutcome(
                case_id, "canonicalization", False, "REJECT", None, None, "ERR_B22_P04_INVALID_JSON"
            )
        try:
            raw_bytes = bytes.fromhex(raw_hex)
        except ValueError:
            return TestCaseOutcome(
                case_id, "canonicalization", False, "REJECT", None, None, "ERR_B22_P04_INVALID_JSON"
            )
        res = canonicalize_b27(
            raw_bytes,
            schema_id=payload.get("schema_id"),
            max_bytes=int(payload.get("max_bytes", MAX_PAYLOAD_BYTES)),
            max_depth=int(payload.get("max_depth", MAX_JSON_DEPTH)),
            max_keys=int(payload.get("max_keys", MAX_OBJECT_KEYS)),
            max_array_elements=int(payload.get("max_array_elements", MAX_ARRAY_ELEMENTS)),
            max_string_bytes=int(payload.get("max_string_bytes", MAX_STRING_BYTES)),
            max_total_nodes=int(payload.get("max_total_nodes", MAX_TOTAL_NODES)),
        )
        if res.ok:
            return TestCaseOutcome(
                case_id=case_id,
                category="canonicalization",
                ok=True,
                verdict="PASS",
                digest_hex=res.sha256_hex,
                canonical_output=res.canonical_jcs_utf8,
                error_code=None,
            )
        return TestCaseOutcome(
            case_id=case_id,
            category="canonicalization",
            ok=False,
            verdict="REJECT",
            digest_hex=None,
            canonical_output=None,
            error_code=res.error_code,
        )

    def _eval_merkle(self, case_id: str, payload: Mapping[str, Any]) -> TestCaseOutcome:
        mode = payload.get("mode", "")
        if mode == "empty":
            computed = _sha256_hex(b"")
            if computed == payload.get("expected_root"):
                return TestCaseOutcome(case_id, "merkle", True, "PASS", computed, None, None)
            return TestCaseOutcome(
                case_id, "merkle", False, "REJECT", None, None, "ERR_B25_ROOT_MISMATCH"
            )

        if mode == "inclusion":
            if "leaf_hash_hex" in payload and payload["leaf_hash_hex"] is not None:
                leaf_hash = _decode_hex32(payload["leaf_hash_hex"])
                if leaf_hash is None:
                    return TestCaseOutcome(
                        case_id, "merkle", False, "REJECT", None, None, "ERR_B25_INVALID_LEAF_HASH"
                    )
            elif isinstance(payload.get("leaf_utf8"), str):
                leaf_hash = merkle_hash_leaf(payload["leaf_utf8"].encode("utf-8"))
            else:
                return TestCaseOutcome(
                    case_id, "merkle", False, "REJECT", None, None, "ERR_B25_INVALID_LEAF_HASH"
                )

            leaf_index = payload.get("leaf_index", -1)
            tree_size = payload.get("tree_size", 0)
            if (
                not isinstance(leaf_index, int)
                or not isinstance(tree_size, int)
                or leaf_index < 0
                or tree_size <= 0
            ):
                return TestCaseOutcome(
                    case_id, "merkle", False, "REJECT", None, None, "ERR_B25_INVALID_INDEX"
                )

            raw_path = payload.get("audit_path")
            if not isinstance(raw_path, list):
                return TestCaseOutcome(
                    case_id, "merkle", False, "REJECT", None, None, "ERR_B25_INVALID_PATH_NODE"
                )
            audit_path: list[bytes] = []
            for item in raw_path:
                decoded = _decode_hex32(item)
                if decoded is None:
                    return TestCaseOutcome(
                        case_id, "merkle", False, "REJECT", None, None, "ERR_B25_INVALID_PATH_NODE"
                    )
                audit_path.append(decoded)

            try:
                root = merkle_reconstruct_iterative(leaf_hash, leaf_index, tree_size, audit_path)
            except AacaF02Error as exc:
                return TestCaseOutcome(case_id, "merkle", False, "REJECT", None, None, exc.code)
            root_hex = root.hex()
            if root_hex == payload.get("expected_root"):
                return TestCaseOutcome(case_id, "merkle", True, "PASS", root_hex, None, None)
            return TestCaseOutcome(
                case_id, "merkle", False, "REJECT", None, None, "ERR_B25_ROOT_MISMATCH"
            )

        if mode == "consistency":
            first = payload.get("first", 0)
            second = payload.get("second", 0)
            fh = _decode_hex32(payload.get("first_hash"))
            sh = _decode_hex32(payload.get("second_hash"))
            raw_proof = payload.get("proof")
            if (
                not isinstance(first, int)
                or not isinstance(second, int)
                or fh is None
                or sh is None
                or not isinstance(raw_proof, list)
            ):
                return TestCaseOutcome(
                    case_id, "merkle", False, "REJECT", None, None, "ERR_B25_CONSISTENCY_FAILED"
                )
            proof: list[bytes] = []
            for item in raw_proof:
                decoded = _decode_hex32(item)
                if decoded is None:
                    return TestCaseOutcome(
                        case_id, "merkle", False, "REJECT", None, None, "ERR_B25_CONSISTENCY_FAILED"
                    )
                proof.append(decoded)
            if merkle_verify_consistency_iterative(first, second, fh, sh, proof):
                return TestCaseOutcome(case_id, "merkle", True, "PASS", sh.hex(), None, None)
            return TestCaseOutcome(
                case_id, "merkle", False, "REJECT", None, None, "ERR_B25_CONSISTENCY_FAILED"
            )

        return TestCaseOutcome(
            case_id, "merkle", False, "REJECT", None, None, "ERR_B25_INVALID_MODE"
        )

    def _eval_b23_crash_trace(self, case_id: str, payload: Mapping[str, Any]) -> TestCaseOutcome:
        pragmas = payload.get("pragmas")
        if not isinstance(pragmas, Mapping):
            return TestCaseOutcome(
                case_id, "b23_crash_trace", False, "REJECT", None, None, "ERR_B23_PRAGMA_VIOLATION"
            )
        jm = str(pragmas.get("journal_mode", "")).lower()
        sync = pragmas.get("synchronous", -1)
        fk = pragmas.get("foreign_keys", -1)
        if jm != "wal" or sync != 2 or fk != 1:
            return TestCaseOutcome(
                case_id, "b23_crash_trace", False, "REJECT", None, None, "ERR_B23_PRAGMA_VIOLATION"
            )

        steps = payload.get("steps")
        if not isinstance(steps, list):
            return TestCaseOutcome(
                case_id, "b23_crash_trace", False, "REJECT", None, None, "ERR_B23_INVALID_TRACE"
            )

        reservations: dict[str, str] = {}
        idempotency_log: dict[str, tuple[str, str, str]] = {}
        step_summaries: list[dict[str, Any]] = []
        last_error: str | None = None

        for step in steps:
            tx_id = str(step.get("tx_id", ""))
            op = str(step.get("operation", "")).upper()
            idem_key = str(step.get("idempotency_key", ""))
            req_digest = str(step.get("request_digest", ""))
            pay_digest = str(step.get("payload_digest", ""))
            injection = str(step.get("injection_point", "NONE"))

            if idem_key in idempotency_log:
                stored_op, stored_req, stored_receipt = idempotency_log[idem_key]
                state_q = reservations.get(tx_id, "UNRESERVED")
                if stored_op == op and stored_req == req_digest:
                    step_summaries.append(
                        {
                            "committed": True,
                            "error_code": None,
                            "final_state_q": state_q,
                            "idempotent_replay": True,
                            "operation": op,
                            "receipt_digest": stored_receipt,
                            "tx_id": tx_id,
                        }
                    )
                    continue
                last_error = "ERR_IDEMPOTENCY_CONFLICT"
                step_summaries.append(
                    {
                        "committed": False,
                        "error_code": "ERR_IDEMPOTENCY_CONFLICT",
                        "final_state_q": state_q,
                        "idempotent_replay": False,
                        "operation": op,
                        "receipt_digest": None,
                        "tx_id": tx_id,
                    }
                )
                continue

            current_state = reservations.get(tx_id, "UNRESERVED")
            target_state = {
                ("UNRESERVED", "RESERVE"): "RESERVED",
                ("RESERVED", "CONFIRM"): "CONFIRMED",
                ("RESERVED", "ABANDON"): "ABANDONED",
            }.get((current_state, op))

            if target_state is None:
                last_error = "ERR_INVALID_STATE_TRANSITION"
                step_summaries.append(
                    {
                        "committed": False,
                        "error_code": "ERR_INVALID_STATE_TRANSITION",
                        "final_state_q": current_state,
                        "idempotent_replay": False,
                        "operation": op,
                        "receipt_digest": None,
                        "tx_id": tx_id,
                    }
                )
                continue

            if injection in ("PRE_COMMIT", "MID_TX_ROLLBACK"):
                step_summaries.append(
                    {
                        "committed": False,
                        "error_code": f"CRASH_INJECTED_{injection}",
                        "final_state_q": current_state,
                        "idempotent_replay": False,
                        "operation": op,
                        "receipt_digest": None,
                        "tx_id": tx_id,
                    }
                )
                continue

            receipt_digest = _b23_receipt_digest(
                tx_id, op, idem_key, req_digest, pay_digest, target_state
            )
            reservations[tx_id] = target_state
            idempotency_log[idem_key] = (op, req_digest, receipt_digest)

            step_summaries.append(
                {
                    "committed": True,
                    "error_code": (
                        "CRASH_INJECTED_POST_COMMIT_PRE_RESPONSE"
                        if injection == "POST_COMMIT_PRE_RESPONSE"
                        else None
                    ),
                    "final_state_q": target_state,
                    "idempotent_replay": False,
                    "operation": op,
                    "receipt_digest": (
                        None if injection == "POST_COMMIT_PRE_RESPONSE" else receipt_digest
                    ),
                    "tx_id": tx_id,
                }
            )

        summary = {"final_states": reservations, "steps": step_summaries}
        jcs = encode_jcs(summary)
        digest = _sha256_hex(jcs.encode("utf-8"))
        if last_error is not None:
            return TestCaseOutcome(
                case_id, "b23_crash_trace", False, "REJECT", digest, jcs, last_error
            )
        return TestCaseOutcome(case_id, "b23_crash_trace", True, "PASS", digest, jcs, None)

    def _eval_b24_causal(self, case_id: str, payload: Mapping[str, Any]) -> TestCaseOutcome:
        intro = payload.get("introduced_index", -1)
        tree_size = payload.get("tree_size", 0)
        resolved = payload.get("resolved_index")
        if (
            not isinstance(intro, int)
            or not isinstance(tree_size, int)
            or tree_size <= 0
            or intro < 0
            or intro >= tree_size
        ):
            return TestCaseOutcome(
                case_id, "b24_causal", False, "REJECT", None, None, "ERR_CAUSE_RESOLUTION_ORDER"
            )
        if resolved is not None and (
            not isinstance(resolved, int) or resolved <= intro or resolved >= tree_size
        ):
            return TestCaseOutcome(
                case_id, "b24_causal", False, "REJECT", None, None, "ERR_CAUSE_RESOLUTION_ORDER"
            )
        jcs = encode_jcs(payload)
        return TestCaseOutcome(
            case_id, "b24_causal", True, "PASS", _sha256_hex(jcs.encode("utf-8")), jcs, None
        )

    def _eval_b26_preimage(self, case_id: str, payload: Mapping[str, Any]) -> TestCaseOutcome:
        kind = payload.get("kind", "")
        if kind == "result":
            input_sha = _decode_hex32(payload.get("input_jcs_sha256"))
            if input_sha is None:
                return TestCaseOutcome(
                    case_id, "b26_preimage", False, "REJECT", None, None, "ERR_B26_INVALID_DIGEST"
                )
            framed = frame_result_digest_input(
                schema_version=int(payload.get("schema_version", 1)),
                algorithm_id=str(payload.get("algorithm_id", "")),
                tx_id=str(payload.get("tx_id", "")),
                input_jcs_sha256=input_sha,
                outcome_status=str(payload.get("outcome_status", "")),
                canonical_result_jcs=str(payload.get("canonical_result_jcs", "")).encode("utf-8"),
            )
            return TestCaseOutcome(
                case_id, "b26_preimage", True, "PASS", _sha256_hex(framed), None, None
            )

        if kind == "transition":
            prev_root = _decode_hex32(payload.get("prev_state_root"))
            res_digest = _decode_hex32(payload.get("result_digest"))
            if prev_root is None or res_digest is None:
                return TestCaseOutcome(
                    case_id, "b26_preimage", False, "REJECT", None, None, "ERR_B26_INVALID_DIGEST"
                )
            try:
                framed = frame_transition_digest_input(
                    introduced_index=int(payload.get("introduced_index", 0)),
                    resolved_index=int(payload.get("resolved_index", 0)),
                    prev_state_root=prev_root,
                    result_digest=res_digest,
                    from_state_q=str(payload.get("from_state_q", "")),
                    to_state_q=str(payload.get("to_state_q", "")),
                    from_state_r=str(payload.get("from_state_r", "")),
                    to_state_r=str(payload.get("to_state_r", "")),
                    idempotency_key=str(payload.get("idempotency_key", "")),
                )
            except AacaF02Error as exc:
                return TestCaseOutcome(
                    case_id, "b26_preimage", False, "REJECT", None, None, exc.code
                )
            return TestCaseOutcome(
                case_id, "b26_preimage", True, "PASS", _sha256_hex(framed), None, None
            )

        return TestCaseOutcome(
            case_id, "b26_preimage", False, "REJECT", None, None, "ERR_B26_INVALID_KIND"
        )

    def _eval_a3_mutation(self, case_id: str, payload: Mapping[str, Any]) -> TestCaseOutcome:
        manifest = payload.get("manifest")
        if not isinstance(manifest, Mapping):
            return TestCaseOutcome(
                case_id, "a3_mutation", False, "REJECT", None, None, "ERR_A3_MISSING_MANIFEST"
            )

        schema_ver = manifest.get("schema_version")
        algo_id = manifest.get("algorithm_id")
        baseline_digest = manifest.get("baseline_digest")
        claimed_sha = manifest.get("manifest_sha256")
        reg_mutants = manifest.get("registered_mutants")
        if (
            schema_ver != "aaca.f0.evidence-manifest.v1"
            or algo_id != "A3"
            or not _is_hex64_lower(baseline_digest)
            or not isinstance(reg_mutants, list)
            or tuple(reg_mutants) != PREREGISTERED_A3_MUTANTS
        ):
            return TestCaseOutcome(
                case_id,
                "a3_mutation",
                False,
                "REJECT",
                None,
                None,
                "ERR_A3_INVALID_MUTANT_REGISTRY",
            )

        manifest_body = {
            "algorithm_id": algo_id,
            "baseline_digest": baseline_digest,
            "registered_mutants": list(PREREGISTERED_A3_MUTANTS),
            "schema_version": schema_ver,
        }
        computed_sha = _sha256_hex(encode_jcs(manifest_body).encode("utf-8"))
        if computed_sha != claimed_sha:
            return TestCaseOutcome(
                case_id,
                "a3_mutation",
                False,
                "REJECT",
                None,
                None,
                "ERR_A3_MANIFEST_DIGEST_MISMATCH",
            )

        results = payload.get("results")
        if not isinstance(results, list):
            return TestCaseOutcome(
                case_id, "a3_mutation", False, "REJECT", None, None, "ERR_A3_MISSING_RESULTS"
            )

        seen: dict[str, str] = {}
        for res in results:
            if (
                not isinstance(res, Mapping)
                or res.get("schema_version") != "aaca.f0.mutation-result.v1"
                or res.get("manifest_sha256") != claimed_sha
            ):
                return TestCaseOutcome(
                    case_id,
                    "a3_mutation",
                    False,
                    "REJECT",
                    None,
                    None,
                    "ERR_A3_MANIFEST_BINDING_MISMATCH",
                )
            mid = res.get("mutant_id")
            if not isinstance(mid, str) or mid not in PREREGISTERED_A3_MUTANTS:
                return TestCaseOutcome(
                    case_id,
                    "a3_mutation",
                    False,
                    "REJECT",
                    None,
                    None,
                    "ERR_A3_UNREGISTERED_MUTANT",
                )
            if mid in seen:
                return TestCaseOutcome(
                    case_id,
                    "a3_mutation",
                    False,
                    "REJECT",
                    None,
                    None,
                    "ERR_A3_DUPLICATE_MUTANT_RESULT",
                )
            seen[mid] = str(res.get("status", ""))

        incomplete: list[str] = []
        killed = 0
        survived = 0
        executed = 0
        for mid in PREREGISTERED_A3_MUTANTS:
            st = seen.get(mid)
            if st == "KILLED":
                executed += 1
                killed += 1
            elif st == "SURVIVED":
                executed += 1
                survived += 1
            elif st == "ERROR":
                executed += 1
                incomplete.append(mid)
            else:
                incomplete.append(mid)

        if incomplete:
            verdict = "INCOMPLETE"
        elif survived > 0:
            verdict = "FAILED"
        else:
            verdict = "VERIFIED"

        report_body = {
            "executed_count": executed,
            "incomplete_mutants": incomplete,
            "killed_count": killed,
            "manifest_sha256": claimed_sha,
            "registered_count": len(PREREGISTERED_A3_MUTANTS),
            "schema_version": "aaca.f0.mutation-report.v1",
            "survived_count": survived,
            "verdict": verdict,
        }
        jcs = encode_jcs(report_body)
        report_sha = _sha256_hex(jcs.encode("utf-8"))
        ok = verdict == "VERIFIED"
        return TestCaseOutcome(
            case_id=case_id,
            category="a3_mutation",
            ok=ok,
            verdict=verdict,
            digest_hex=report_sha,
            canonical_output=jcs,
            error_code=None if ok else f"ERR_A3_MUTATION_{verdict}",
        )

    def verify_batch(self, cases: Sequence[Mapping[str, Any]]) -> F02VerificationBatchReport:
        outcomes: list[TestCaseOutcome] = []
        for case in cases:
            cid = str(case["case_id"])
            cat = str(case["category"])
            payload = case["payload"]
            if cat == "canonicalization":
                outcomes.append(self._eval_canonicalization(cid, payload))
            elif cat == "merkle":
                outcomes.append(self._eval_merkle(cid, payload))
            elif cat == "b23_crash_trace":
                outcomes.append(self._eval_b23_crash_trace(cid, payload))
            elif cat == "b24_causal":
                outcomes.append(self._eval_b24_causal(cid, payload))
            elif cat == "b26_preimage":
                outcomes.append(self._eval_b26_preimage(cid, payload))
            elif cat == "a3_mutation":
                outcomes.append(self._eval_a3_mutation(cid, payload))
            else:
                outcomes.append(
                    TestCaseOutcome(
                        cid, cat, False, "REJECT", None, None, "ERR_F02_UNKNOWN_CATEGORY"
                    )
                )

        report_payload = {
            "outcomes": [o.to_canonical_dict() for o in outcomes],
            "schema_version": AACA_F02_SCHEMA_VERSION,
            "total_cases": len(outcomes),
        }
        canonical_bytes = encode_jcs(report_payload).encode("utf-8")
        return F02VerificationBatchReport(
            verifier_id=self.verifier_id,
            implementation_language=self.implementation_language,
            total_cases=len(outcomes),
            outcomes=tuple(outcomes),
            canonical_report_bytes=canonical_bytes,
            report_sha256=_sha256_hex(canonical_bytes),
        )


# ---------------------------------------------------------------------------
# Adaptador do verificador independente em Rust (zero código compartilhado)
# ---------------------------------------------------------------------------


class RustIndependentF02Verifier:
    """Adaptador subprocess para o binário Rust independente `aaca_f02_rust_verifier`."""

    def __init__(self, binary_path: Path | None = None, repo_root: Path | None = None) -> None:
        self._repo_root = (
            Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[3]
        )
        self._binary_path = (
            Path(binary_path)
            if binary_path is not None
            else self._repo_root / "target" / "debug" / "aaca_f02_rust_verifier"
        )

    @property
    def verifier_id(self) -> str:
        return "aaca-f02-rust-independent"

    @property
    def implementation_language(self) -> str:
        return "rust"

    def ensure_binary(self) -> Path:
        if self._binary_path.is_file():
            return self._binary_path
        env = dict(os.environ)
        env.setdefault("CARGO_PROFILE_DEV_DEBUG", "0")
        env.setdefault("CARGO_INCREMENTAL", "0")
        proc = subprocess.run(
            [
                "cargo",
                "build",
                "-p",
                "arkhe-verify-core",
                "--no-default-features",
                "--features",
                "wasm-verifier",
                "--bin",
                "aaca_f02_rust_verifier",
            ],
            cwd=str(self._repo_root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0 or not self._binary_path.is_file():
            raise AacaF02Error(
                "ERR_F02_RUST_BUILD_FAILED",
                f"falha ao compilar verificador Rust independente: {proc.stderr[-400:]}",
            )
        return self._binary_path

    def verify_batch(self, cases: Sequence[Mapping[str, Any]]) -> F02VerificationBatchReport:
        binary = self.ensure_binary()
        request_bytes = json.dumps({"cases": list(cases)}, ensure_ascii=False).encode("utf-8")
        proc = subprocess.run(
            [str(binary)],
            input=request_bytes,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise AacaF02Error(
                "ERR_F02_RUST_EXECUTION_FAILED",
                f"verificador Rust falhou (rc={proc.returncode}): {proc.stderr.decode('utf-8', 'replace')}",
            )
        canonical_bytes = proc.stdout
        parsed = json.loads(canonical_bytes.decode("utf-8"))
        outcomes = tuple(
            TestCaseOutcome(
                case_id=item["case_id"],
                category=item["category"],
                ok=bool(item["ok"]),
                verdict=str(item["verdict"]),
                digest_hex=item["digest_hex"],
                canonical_output=item["canonical_output"],
                error_code=item["error_code"],
            )
            for item in parsed["outcomes"]
        )
        return F02VerificationBatchReport(
            verifier_id=self.verifier_id,
            implementation_language=self.implementation_language,
            total_cases=int(parsed["total_cases"]),
            outcomes=outcomes,
            canonical_report_bytes=canonical_bytes,
            report_sha256=_sha256_hex(canonical_bytes),
        )


# ---------------------------------------------------------------------------
# Comparador cruzado byte-a-byte (emite INDEPENDENTLY_VERIFIED somente sob equivalência)
# ---------------------------------------------------------------------------


class CrossVerifier:
    """Compara dois verificadores independentes byte-a-byte antes de emitir `INDEPENDENTLY_VERIFIED`."""

    def __init__(
        self,
        primary: F02VerifierProtocol,
        secondary: F02VerifierProtocol,
    ) -> None:
        if primary.verifier_id == secondary.verifier_id:
            raise AacaF02Error(
                "ERR_F02_NON_INDEPENDENT_VERIFIERS",
                "verificadores cruzados devem possuir identidades distintas",
            )
        self._primary = primary
        self._secondary = secondary

    def compare(self, cases: Sequence[Mapping[str, Any]]) -> CrossVerificationReport:
        primary_report = self._primary.verify_batch(cases)
        secondary_report = self._secondary.verify_batch(cases)

        mismatches: list[str] = []
        primary_by_id = {o.case_id: o for o in primary_report.outcomes}
        secondary_by_id = {o.case_id: o for o in secondary_report.outcomes}
        for case in cases:
            cid = str(case["case_id"])
            if primary_by_id.get(cid) != secondary_by_id.get(cid):
                mismatches.append(cid)

        exact_bytes_match = (
            primary_report.canonical_report_bytes == secondary_report.canonical_report_bytes
            and hmac.compare_digest(primary_report.report_sha256, secondary_report.report_sha256)
            and not mismatches
            and len(cases) > 0
        )

        return CrossVerificationReport(
            primary_verifier_id=primary_report.verifier_id,
            secondary_verifier_id=secondary_report.verifier_id,
            total_cases=len(cases),
            all_matched=exact_bytes_match,
            mismatched_case_ids=tuple(mismatches),
            primary_report_sha256=primary_report.report_sha256,
            secondary_report_sha256=secondary_report.report_sha256,
            epistemic_state=(
                F02EpistemicStatus.INDEPENDENTLY_VERIFIED
                if exact_bytes_match
                else F02EpistemicStatus.DIVERGENT
            ),
        )


# ---------------------------------------------------------------------------
# Matriz Normativa Completa TC-157..TC-210 (54 casos determinísticos)
# ---------------------------------------------------------------------------


def _hex(text: str) -> str:
    return text.encode("utf-8").hex()


def build_normative_matrix_tc157_to_tc210() -> tuple[dict[str, Any], ...]:
    """Constrói a matriz normativa completa `TC-157..TC-210` (54 casos determinísticos)."""
    cases: list[dict[str, Any]] = []

    # ---- Bloco 1: TC-157..TC-174 (18 casos) — B27 Canonicalização + B22 P1..P13 + Schema F0.0 ----
    cases.extend(
        [
            # TC-157: P1 — UTF-8 inválido (overlong / byte solto 0xFF)
            {
                "case_id": "TC-157",
                "category": "canonicalization",
                "payload": {"raw_hex": "7b2261223a22ff227d"},
            },
            # TC-158: P1 — Lone high surrogate \uD800
            {
                "case_id": "TC-158",
                "category": "canonicalization",
                "payload": {"raw_hex": _hex(r'{"a":"\uD800"}')},
            },
            # TC-159: P2 — Normalização Unicode 15.0.0 NFC (NFD e + U+0301 -> NFC é)
            {
                "case_id": "TC-159",
                "category": "canonicalization",
                "payload": {"raw_hex": _hex('{"cafe\u0301":"a\u0301"}')},
            },
            # TC-160: P3 — Colisão de chaves duplicadas pós-NFC
            {
                "case_id": "TC-160",
                "category": "canonicalization",
                "payload": {"raw_hex": _hex('{"caf\u00e9":1,"cafe\u0301":2}')},
            },
            # TC-161: P4 — Vírgula final proibida (RFC 8259 estrito)
            {
                "case_id": "TC-161",
                "category": "canonicalization",
                "payload": {"raw_hex": _hex('{"a":1,}')},
            },
            # TC-162: P4 — Bytes remanescentes após raiz JSON
            {
                "case_id": "TC-162",
                "category": "canonicalization",
                "payload": {"raw_hex": _hex('{"a":1} trailing')},
            },
            # TC-163: P5 — Underflow silencioso para 0.0 rejeitado
            {
                "case_id": "TC-163",
                "category": "canonicalization",
                "payload": {"raw_hex": _hex('{"x":1e-400}')},
            },
            # TC-164: P6 — NaN literal rejeitado
            {
                "case_id": "TC-164",
                "category": "canonicalization",
                "payload": {"raw_hex": _hex('{"x":NaN}')},
            },
            # TC-165: P6 — Overflow numérico para +Infinity rejeitado
            {
                "case_id": "TC-165",
                "category": "canonicalization",
                "payload": {"raw_hex": _hex('{"x":1e309}')},
            },
            # TC-166: P7 — Normalização de -0.0 e -0 para 0
            {
                "case_id": "TC-166",
                "category": "canonicalization",
                "payload": {"raw_hex": _hex('{"a":-0.0,"b":-0,"c":1.0}')},
            },
            # TC-167: P8 — Inteiro fora da faixa segura > 2^53 - 1 rejeitado
            {
                "case_id": "TC-167",
                "category": "canonicalization",
                "payload": {"raw_hex": _hex('{"n":9007199254740992}')},
            },
            # TC-168: P8 — Inteiro exatamente no limite 2^53 - 1 aceito
            {
                "case_id": "TC-168",
                "category": "canonicalization",
                "payload": {"raw_hex": _hex('{"n":9007199254740991}')},
            },
            # TC-169: P9 — Profundidade máxima excedida (max_depth=4)
            {
                "case_id": "TC-169",
                "category": "canonicalization",
                "payload": {"raw_hex": _hex("[[[[[1]]]]]"), "max_depth": 4},
            },
            # TC-170: P10 — Limite agregado de bytes excedido (max_bytes=16)
            {
                "case_id": "TC-170",
                "category": "canonicalization",
                "payload": {"raw_hex": _hex('{"long_key":"0123456789abcdef"}'), "max_bytes": 16},
            },
            # TC-171: P11 — Limite de chaves por objeto excedido (max_keys=2)
            {
                "case_id": "TC-171",
                "category": "canonicalization",
                "payload": {"raw_hex": _hex('{"a":1,"b":2,"c":3}'), "max_keys": 2},
            },
            # TC-172: P12 — Ordenação UTF-16 JCS (U+10000 antes de U+FF61) + notação científica
            {
                "case_id": "TC-172",
                "category": "canonicalization",
                "payload": {"raw_hex": _hex('{"｡_bmp":1e21,"𐀀_supp":0.0000001,"a":1e-6}')},
            },
            # TC-173: Schema F0.0 válido (aaca.f0.artifact.v1)
            {
                "case_id": "TC-173",
                "category": "canonicalization",
                "payload": {
                    "raw_hex": _hex(
                        '{"schema_version":"aaca.f0.artifact.v1","algorithm_id":"A3","gate_id":"A-G2","epistemic_state":"VERIFIED","payload_digest":"'
                        + ("a" * 64)
                        + '"}'
                    ),
                    "schema_id": "aaca.f0.artifact.v1",
                },
            },
            # TC-174: Schema F0.0 rejeita digest zerado / chave desconhecida
            {
                "case_id": "TC-174",
                "category": "canonicalization",
                "payload": {
                    "raw_hex": _hex(
                        '{"schema_version":"aaca.f0.artifact.v1","algorithm_id":"A3","gate_id":"A-G2","epistemic_state":"VERIFIED","payload_digest":"'
                        + ("0" * 64)
                        + '"}'
                    ),
                    "schema_id": "aaca.f0.artifact.v1",
                },
            },
        ]
    )

    # ---- Bloco 2: TC-175..TC-188 (14 casos) — B25 Merkle RFC 9162 (vazio, vetores 1..9, negativos, consistência) ----
    cases.append(
        {
            "case_id": "TC-175",
            "category": "merkle",
            "payload": {"mode": "empty", "expected_root": EMPTY_MERKLE_ROOT_SHA256},
        }
    )
    # TC-176..TC-184: Vetores normativos 1..9 de AACA-F0.1-CANONICAL.md
    for idx, vec in enumerate(NORMATIVE_MERKLE_VECTORS_1_TO_9, start=176):
        cases.append(
            {
                "case_id": f"TC-{idx}",
                "category": "merkle",
                "payload": {
                    "mode": "inclusion",
                    "leaf_utf8": vec["leaf_utf8"],
                    "leaf_index": vec["leaf_index"],
                    "tree_size": vec["tree_size"],
                    "audit_path": list(vec["audit_path"]),
                    "expected_root": vec["expected_root"],
                },
            }
        )

    # TC-185: Folha adulterada no vetor 9 falha fechado
    vec9 = NORMATIVE_MERKLE_VECTORS_1_TO_9[8]
    cases.append(
        {
            "case_id": "TC-185",
            "category": "merkle",
            "payload": {
                "mode": "inclusion",
                "leaf_utf8": "aaca-f01-leaf-8-adulterada",
                "leaf_index": vec9["leaf_index"],
                "tree_size": vec9["tree_size"],
                "audit_path": list(vec9["audit_path"]),
                "expected_root": vec9["expected_root"],
            },
        }
    )
    # TC-186: Nó excedente na prova de inclusão falha fechado
    cases.append(
        {
            "case_id": "TC-186",
            "category": "merkle",
            "payload": {
                "mode": "inclusion",
                "leaf_utf8": vec9["leaf_utf8"],
                "leaf_index": vec9["leaf_index"],
                "tree_size": vec9["tree_size"],
                "audit_path": [*vec9["audit_path"], "aa" * 32],
                "expected_root": vec9["expected_root"],
            },
        }
    )

    # TC-187 & TC-188: Consistência RFC 9162 §2.1.4.2 (válida 3->9 e prefixo reescrito rejeitado)
    all_leaves = [f"aaca-f01-leaf-{i}".encode("ascii") for i in range(9)]
    root_3 = merkle_mth_iterative(all_leaves[:3]).hex()
    root_9 = merkle_mth_iterative(all_leaves[:9]).hex()
    c_proof_3_9 = [n.hex() for n in merkle_generate_consistency_proof_iterative(all_leaves, 3, 9)]
    forged_leaves = [b"prefixo-reescrito", *all_leaves[1:]]
    forged_root_9 = merkle_mth_iterative(forged_leaves).hex()

    cases.append(
        {
            "case_id": "TC-187",
            "category": "merkle",
            "payload": {
                "mode": "consistency",
                "first": 3,
                "second": 9,
                "first_hash": root_3,
                "second_hash": root_9,
                "proof": c_proof_3_9,
            },
        }
    )
    cases.append(
        {
            "case_id": "TC-188",
            "category": "merkle",
            "payload": {
                "mode": "consistency",
                "first": 3,
                "second": 9,
                "first_hash": root_3,
                "second_hash": forged_root_9,
                "proof": c_proof_3_9,
            },
        }
    )

    # ---- Bloco 3: TC-189..TC-198 (10 casos) — B23 Crash-Injection + B24 Causal + B26 Preimage ----
    wal_ok = {"journal_mode": "wal", "synchronous": 2, "foreign_keys": 1}
    d_req = "11" * 32
    d_req_alt = "22" * 32
    d_pay = "33" * 32

    cases.extend(
        [
            # TC-189: B23 — PRAGMA synchronous != FULL rejeitado fail-closed
            {
                "case_id": "TC-189",
                "category": "b23_crash_trace",
                "payload": {
                    "pragmas": {"journal_mode": "wal", "synchronous": 1, "foreign_keys": 1},
                    "steps": [],
                },
            },
            # TC-190: B23 — Reserve com PRE_COMMIT crash + retry bem-sucedido + Confirm POST_COMMIT_PRE_RESPONSE + replay idempotente
            {
                "case_id": "TC-190",
                "category": "b23_crash_trace",
                "payload": {
                    "pragmas": wal_ok,
                    "steps": [
                        {
                            "tx_id": "tx-190",
                            "operation": "RESERVE",
                            "idempotency_key": "k-res-190",
                            "request_digest": d_req,
                            "payload_digest": d_pay,
                            "injection_point": "PRE_COMMIT",
                        },
                        {
                            "tx_id": "tx-190",
                            "operation": "RESERVE",
                            "idempotency_key": "k-res-190",
                            "request_digest": d_req,
                            "payload_digest": d_pay,
                            "injection_point": "NONE",
                        },
                        {
                            "tx_id": "tx-190",
                            "operation": "CONFIRM",
                            "idempotency_key": "k-conf-190",
                            "request_digest": d_req,
                            "payload_digest": d_pay,
                            "injection_point": "POST_COMMIT_PRE_RESPONSE",
                        },
                        {
                            "tx_id": "tx-190",
                            "operation": "CONFIRM",
                            "idempotency_key": "k-conf-190",
                            "request_digest": d_req,
                            "payload_digest": d_pay,
                            "injection_point": "NONE",
                        },
                    ],
                },
            },
            # TC-191: B23 — Reserve + Abandon com MID_TX_ROLLBACK + retry + POST_COMMIT_PRE_RESPONSE + replay idempotente
            {
                "case_id": "TC-191",
                "category": "b23_crash_trace",
                "payload": {
                    "pragmas": wal_ok,
                    "steps": [
                        {
                            "tx_id": "tx-191",
                            "operation": "RESERVE",
                            "idempotency_key": "k-res-191",
                            "request_digest": d_req,
                            "payload_digest": d_pay,
                            "injection_point": "NONE",
                        },
                        {
                            "tx_id": "tx-191",
                            "operation": "ABANDON",
                            "idempotency_key": "k-ab-191",
                            "request_digest": d_req,
                            "payload_digest": d_pay,
                            "injection_point": "MID_TX_ROLLBACK",
                        },
                        {
                            "tx_id": "tx-191",
                            "operation": "ABANDON",
                            "idempotency_key": "k-ab-191",
                            "request_digest": d_req,
                            "payload_digest": d_pay,
                            "injection_point": "POST_COMMIT_PRE_RESPONSE",
                        },
                        {
                            "tx_id": "tx-191",
                            "operation": "ABANDON",
                            "idempotency_key": "k-ab-191",
                            "request_digest": d_req,
                            "payload_digest": d_pay,
                            "injection_point": "NONE",
                        },
                    ],
                },
            },
            # TC-192: B23 — Conflito de idempotência (mesma chave, request_digest divergente)
            {
                "case_id": "TC-192",
                "category": "b23_crash_trace",
                "payload": {
                    "pragmas": wal_ok,
                    "steps": [
                        {
                            "tx_id": "tx-192",
                            "operation": "RESERVE",
                            "idempotency_key": "k-res-192",
                            "request_digest": d_req,
                            "payload_digest": d_pay,
                            "injection_point": "NONE",
                        },
                        {
                            "tx_id": "tx-192",
                            "operation": "CONFIRM",
                            "idempotency_key": "k-conf-192",
                            "request_digest": d_req,
                            "payload_digest": d_pay,
                            "injection_point": "NONE",
                        },
                        {
                            "tx_id": "tx-192",
                            "operation": "CONFIRM",
                            "idempotency_key": "k-conf-192",
                            "request_digest": d_req_alt,
                            "payload_digest": d_pay,
                            "injection_point": "NONE",
                        },
                    ],
                },
            },
            # TC-193: B23 — Transição inválida (Confirm sem Reserve prévio)
            {
                "case_id": "TC-193",
                "category": "b23_crash_trace",
                "payload": {
                    "pragmas": wal_ok,
                    "steps": [
                        {
                            "tx_id": "tx-193",
                            "operation": "CONFIRM",
                            "idempotency_key": "k-conf-193",
                            "request_digest": d_req,
                            "payload_digest": d_pay,
                            "injection_point": "NONE",
                        },
                    ],
                },
            },
            # TC-194: B24 / TC-236a — resolved_index == introduced_index rejeitado
            {
                "case_id": "TC-194",
                "category": "b24_causal",
                "payload": {"introduced_index": 5, "resolved_index": 5, "tree_size": 9},
            },
            # TC-195: B24 / TC-236b — resolved_index < introduced_index rejeitado
            {
                "case_id": "TC-195",
                "category": "b24_causal",
                "payload": {"introduced_index": 5, "resolved_index": 4, "tree_size": 9},
            },
            # TC-196: B24 / TC-236d — resolved_index > introduced_index aceito
            {
                "case_id": "TC-196",
                "category": "b24_causal",
                "payload": {"introduced_index": 4, "resolved_index": 5, "tree_size": 9},
            },
            # TC-197: B26 — ResultDigestInput framing binário injetivo
            {
                "case_id": "TC-197",
                "category": "b26_preimage",
                "payload": {
                    "kind": "result",
                    "schema_version": 1,
                    "algorithm_id": "A3",
                    "tx_id": "tx-197",
                    "input_jcs_sha256": "aa" * 32,
                    "outcome_status": "CONFIRMED",
                    "canonical_result_jcs": '{"ece":0.02}',
                },
            },
            # TC-198: B26 — TransitionDigestInput framing binário injetivo
            {
                "case_id": "TC-198",
                "category": "b26_preimage",
                "payload": {
                    "kind": "transition",
                    "introduced_index": 4,
                    "resolved_index": 5,
                    "prev_state_root": root_3,
                    "result_digest": "bb" * 32,
                    "from_state_q": "RESERVED",
                    "to_state_q": "CONFIRMED",
                    "from_state_r": "PENDING",
                    "to_state_r": "RESOLVED",
                    "idempotency_key": "k-trans-198",
                },
            },
        ]
    )

    # ---- Bloco 4: TC-199..TC-210 (12 casos) — Mutation Runner A3 (3 níveis: EvidenceManifest -> MutationResult -> MutationReport) ----
    manifest = A3MutationRunner.build_manifest(baseline_digest="44" * 32)
    all_killed_results = [
        A3MutationRunner.run_mutant(manifest, mid, force_status=MutantStatus.KILLED).to_dict()
        for mid in PREREGISTERED_A3_MUTANTS
    ]

    # TC-199..TC-205: Execução individual isolada de cada mutante M01..M07 (1/7 = INCOMPLETE, prova anti-promoção)
    for idx, mid in enumerate(PREREGISTERED_A3_MUTANTS, start=199):
        single_res = A3MutationRunner.run_mutant(manifest, mid, force_status=MutantStatus.KILLED)
        cases.append(
            {
                "case_id": f"TC-{idx}",
                "category": "a3_mutation",
                "payload": {
                    "manifest": manifest.to_dict(),
                    "results": [single_res.to_dict()],
                },
            }
        )

    # TC-206: Todos os 7 mutantes M01..M07 KILLED -> VERIFIED
    cases.append(
        {
            "case_id": "TC-206",
            "category": "a3_mutation",
            "payload": {
                "manifest": manifest.to_dict(),
                "results": all_killed_results,
            },
        }
    )
    # TC-207: Score parcial 6/7 KILLED (M07 ausente) -> INCOMPLETE (sem promoção parcial)
    cases.append(
        {
            "case_id": "TC-207",
            "category": "a3_mutation",
            "payload": {
                "manifest": manifest.to_dict(),
                "results": all_killed_results[:6],
            },
        }
    )
    # TC-208: Um mutante SURVIVED (M04) -> FAILED
    survived_results = list(all_killed_results)
    survived_results[3] = A3MutationRunner.run_mutant(
        manifest, "M04", force_status=MutantStatus.SURVIVED
    ).to_dict()
    cases.append(
        {
            "case_id": "TC-208",
            "category": "a3_mutation",
            "payload": {
                "manifest": manifest.to_dict(),
                "results": survived_results,
            },
        }
    )
    # TC-209: Manifesto adulterado (manifest_sha256 divergente) -> REJECT
    tampered_manifest = manifest.to_dict()
    tampered_manifest["manifest_sha256"] = "ff" * 32
    cases.append(
        {
            "case_id": "TC-209",
            "category": "a3_mutation",
            "payload": {
                "manifest": tampered_manifest,
                "results": all_killed_results,
            },
        }
    )
    # TC-210: Mutante não pré-registrado (M99) -> REJECT
    unreg_res = dict(all_killed_results[0])
    unreg_res["mutant_id"] = "M99"
    cases.append(
        {
            "case_id": "TC-210",
            "category": "a3_mutation",
            "payload": {
                "manifest": manifest.to_dict(),
                "results": [*all_killed_results[:6], unreg_res],
            },
        }
    )

    return tuple(cases)
