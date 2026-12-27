"""Interfaces, contratos imutáveis e JSON Schemas Draft 2020-12 do verificador DB-T30.

Este módulo declara exclusivamente os contratos públicos (constantes canônicas,
exceções tipadas, enums fechados, dataclasses imutáveis, protocolos de
`RecoveryAuthority` passiva, motor de recuperação e verificador independente `V6`,
além do catálogo fechado de JSON Schemas Draft 2020-12 com
`additionalProperties: false`) especificados para `recovery_determinism`
(`DB-T30`, Seção 8.1 de `aaca-asi-db-arch-v1.2-draft`).

Propriedades estruturais preservadas por contrato:
- Nível 1 (Lógico/MVCC): execução repetida (`>= 3` execuções) de `Recover(CrashState)`
  com equivalência de estado lógico e snapshots visíveis para todo
  `commit_seq <= recovered_seq`;
- Nível 2 (Canônico JCS Bit-a-Bit): serialização de envelopes assinados (`O0-I19`,
  `O0-I20`), `CommitReceipt` e registros de `Effect Ledger` via
  `aema_p30_primitives.jcs_canonicalize_aema` com `SHA-256` bit-a-bit idêntico;
- Nível 3 (Crash Mid-Recovery): injeção determinística de falha em múltiplos pontos
  de corte (`CrashMid(Recover(CrashState))`) com convergência `≡_{L1,L2}`;
- Passividade estrita da `RecoveryAuthority`: recuperação jamais emite reautorização
  implícita ou explícita de despacho/efeito externo;
- Verificação independente (`V6`): recálculo independente de digests canônicos,
  validação de schemas Draft 2020-12 e consistência fail-closed do relatório.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

# =============================================================================
# Constantes Canônicas DB-T30
# =============================================================================

AACA_DB_RECOVERY_VERSION: str = "1.2.0-draft"
DB_T30_SPEC_ID: str = "DB-T30"
DB_T30_SECTION_REF: str = "8.1"

JSON_SCHEMA_DRAFT_2020_12: str = "https://json-schema.org/draft/2020-12/schema"
AACA_DB_RECOVERY_SCHEMA_BASE_URI: str = "https://arkhe.io/schemas/aaca-db-recovery-t30"

LEVEL1_REQUIRED_RUNS: int = 3
LEVEL3_MIN_CUT_POINTS: int = 2
CANONICAL_BUNDLE_DOMAIN: str = "aaca/db-t30/canonical-evidence-digest-bundle/v1"

UINT64_MAX: int = (1 << 64) - 1
SHA256_HEX_PATTERN: str = r"^[a-f0-9]{64}$"
UTC_RFC3339_PATTERN: str = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$"


# =============================================================================
# Exceções Tipadas
# =============================================================================


class AacaDbRecoveryError(ValueError):
    """Erro determinístico fail-closed para violações de contrato DB-T30."""

    def __init__(self, message: str, *, reason_code: str = "DB_T30_CONTRACT_VIOLATION") -> None:
        super().__init__(message)
        self.reason_code = reason_code


class RecoveryAuthorityViolationError(AacaDbRecoveryError):
    """Erro fail-closed quando `RecoveryAuthority` tenta reautorizar efeito externo."""

    def __init__(
        self,
        message: str,
        *,
        reason_code: str = "RECOVERY_AUTHORITY_REAUTHORIZATION_FORBIDDEN",
    ) -> None:
        super().__init__(message, reason_code=reason_code)


# =============================================================================
# Enums Fechados
# =============================================================================


class RecoveryVerdict(str, Enum):
    """Veredito fechado emitido pelo verificador `DB-T30`."""

    PASS = "PASS"
    FAIL = "FAIL"


class RecoveryAuthorityMode(str, Enum):
    """Modo fechado de operação da `RecoveryAuthority` durante recuperação."""

    PASSIVE_ONLY = "PASSIVE_ONLY"


class EnvelopeClass(str, Enum):
    """Classes canônicas de artefatos evidenciais cobertos pelo Nível 2 (JCS)."""

    O0_I19 = "O0-I19"
    O0_I20 = "O0-I20"
    COMMIT_RECEIPT = "CommitReceipt"
    EFFECT_LEDGER = "EffectLedger"


class WalRecordOp(str, Enum):
    """Operações fechadas de registro WAL para reconstrução MVCC determinística."""

    PUT = "PUT"
    DELETE = "DELETE"
    COMMIT = "COMMIT"
    ABORT = "ABORT"


# =============================================================================
# Dataclasses Imutáveis de Contrato
# =============================================================================


@dataclass(frozen=True)
class WalEntry:
    """Registro individual imutável do WAL capturado em `CrashState`."""

    seq: int
    tx_id: str
    op: WalRecordOp
    key: str | None = None
    value: Any = None
    commit_seq: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serializa o registro WAL para dicionário compatível com JSON Schema."""
        return {
            "seq": self.seq,
            "tx_id": self.tx_id,
            "op": self.op.value,
            "key": self.key,
            "value": copy.deepcopy(self.value),
            "commit_seq": self.commit_seq,
        }


@dataclass(frozen=True)
class MvccSnapshot:
    """Snapshot MVCC lógico visível em um `commit_seq` específico."""

    commit_seq: int
    entries: tuple[tuple[str, Any], ...]

    def as_mapping(self) -> dict[str, Any]:
        """Retorna mapa ordenado de chaves/valores visíveis no snapshot."""
        return {
            key: copy.deepcopy(value)
            for key, value in sorted(self.entries, key=lambda item: item[0])
        }

    def to_dict(self) -> dict[str, Any]:
        """Serializa o snapshot MVCC para dicionário compatível com JSON Schema."""
        return {
            "commit_seq": self.commit_seq,
            "kv": self.as_mapping(),
        }


@dataclass(frozen=True)
class CrashState:
    """Estado durável imutável capturado no instante de falha para `Recover(CrashState)`."""

    crash_id: str
    checkpoint_seq: int
    checkpoint_kv: tuple[tuple[str, Any], ...]
    wal_entries: tuple[WalEntry, ...]
    o0_i19_envelopes: tuple[Mapping[str, Any], ...]
    o0_i20_envelopes: tuple[Mapping[str, Any], ...]
    commit_receipts: tuple[Mapping[str, Any], ...]
    effect_ledger_records: tuple[Mapping[str, Any], ...]
    captured_at_utc: str
    partial_replay_marker: str | None = None

    def checkpoint_mapping(self) -> dict[str, Any]:
        """Retorna cópia ordenada do estado lógico base do checkpoint."""
        return {
            key: copy.deepcopy(value)
            for key, value in sorted(self.checkpoint_kv, key=lambda item: item[0])
        }

    def to_dict(self) -> dict[str, Any]:
        """Serializa `CrashState` para dicionário compatível com JSON Schema Draft 2020-12."""
        return {
            "crash_id": self.crash_id,
            "checkpoint_seq": self.checkpoint_seq,
            "checkpoint_kv": self.checkpoint_mapping(),
            "wal_entries": [entry.to_dict() for entry in self.wal_entries],
            "o0_i19_envelopes": [copy.deepcopy(dict(item)) for item in self.o0_i19_envelopes],
            "o0_i20_envelopes": [copy.deepcopy(dict(item)) for item in self.o0_i20_envelopes],
            "commit_receipts": [copy.deepcopy(dict(item)) for item in self.commit_receipts],
            "effect_ledger_records": [
                copy.deepcopy(dict(item)) for item in self.effect_ledger_records
            ],
            "captured_at_utc": self.captured_at_utc,
            "partial_replay_marker": self.partial_replay_marker,
        }


@dataclass(frozen=True)
class RecoveredLogicalState:
    """Estado lógico/MVCC resultante de `Recover(CrashState)` (Nível 1)."""

    recovered_seq: int
    kv_state: tuple[tuple[str, Any], ...]
    snapshots: tuple[MvccSnapshot, ...]
    committed_tx_ids: tuple[str, ...]
    discarded_tx_ids: tuple[str, ...]

    def kv_mapping(self) -> dict[str, Any]:
        """Retorna cópia ordenada do conjunto lógico final de chaves/valores."""
        return {
            key: copy.deepcopy(value)
            for key, value in sorted(self.kv_state, key=lambda item: item[0])
        }

    def snapshot_for_seq(self, commit_seq: int) -> MvccSnapshot | None:
        """Retorna o snapshot MVCC exato para `commit_seq`, ou `None` se ausente."""
        for snapshot in self.snapshots:
            if snapshot.commit_seq == commit_seq:
                return snapshot
        return None

    def to_dict(self) -> dict[str, Any]:
        """Serializa `RecoveredLogicalState` para dicionário compatível com JSON Schema."""
        return {
            "recovered_seq": self.recovered_seq,
            "kv_state": self.kv_mapping(),
            "snapshots": [snapshot.to_dict() for snapshot in self.snapshots],
            "committed_tx_ids": list(self.committed_tx_ids),
            "discarded_tx_ids": list(self.discarded_tx_ids),
        }


@dataclass(frozen=True)
class CanonicalEvidenceDigestBundle:
    """Pacote imutável de digests SHA-256 sobre bytes JCS (`aema_p30_primitives.jcs_canonicalize_aema`)."""

    o0_i19_digests: tuple[str, ...]
    o0_i20_digests: tuple[str, ...]
    commit_receipt_digests: tuple[str, ...]
    effect_ledger_digests: tuple[str, ...]
    bundle_digest_sha256: str
    canonicalizer_id: str = "aema_p30_primitives.jcs_canonicalize_aema"

    def to_dict(self) -> dict[str, Any]:
        """Serializa `CanonicalEvidenceDigestBundle` para dicionário compatível com JSON Schema."""
        return {
            "o0_i19_digests": list(self.o0_i19_digests),
            "o0_i20_digests": list(self.o0_i20_digests),
            "commit_receipt_digests": list(self.commit_receipt_digests),
            "effect_ledger_digests": list(self.effect_ledger_digests),
            "bundle_digest_sha256": self.bundle_digest_sha256,
            "canonicalizer_id": self.canonicalizer_id,
        }


@dataclass(frozen=True)
class RecoveryRunOutput:
    """Saída completa de uma execução individual de `Recover(CrashState)`."""

    logical_state: RecoveredLogicalState
    o0_i19_envelopes: tuple[Mapping[str, Any], ...]
    o0_i20_envelopes: tuple[Mapping[str, Any], ...]
    commit_receipts: tuple[Mapping[str, Any], ...]
    effect_ledger_records: tuple[Mapping[str, Any], ...]
    emitted_reauthorizations: tuple[str, ...] = ()
    reauthorization_attempts: tuple[str, ...] = ()


@dataclass(frozen=True)
class MidRecoveryCutResult:
    """Resultado determinístico de um ponto de corte de `CrashMid(Recover(CrashState))` (Nível 3)."""

    cut_point_index: int
    cut_label: str
    l1_equivalent: bool
    l2_bitwise_equal: bool
    passive_preserved: bool
    bundle_digest_sha256: str | None
    reason_codes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado do ponto de corte para dicionário compatível com JSON Schema."""
        return {
            "cut_point_index": self.cut_point_index,
            "cut_label": self.cut_label,
            "l1_equivalent": self.l1_equivalent,
            "l2_bitwise_equal": self.l2_bitwise_equal,
            "passive_preserved": self.passive_preserved,
            "bundle_digest_sha256": self.bundle_digest_sha256,
            "reason_codes": list(self.reason_codes),
        }


@dataclass(frozen=True)
class V6VerificationResult:
    """Veredito emitido pelo verificador independente `V6` sobre o relatório `DB-T30`."""

    v6_verified: bool
    schema_valid: bool
    recomputed_bundle_digest_sha256: str | None
    reason_codes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado `V6` para dicionário compatível com JSON Schema."""
        return {
            "v6_verified": self.v6_verified,
            "schema_valid": self.schema_valid,
            "recomputed_bundle_digest_sha256": self.recomputed_bundle_digest_sha256,
            "reason_codes": list(self.reason_codes),
        }


@dataclass(frozen=True)
class RecoveryDeterminismReport:
    """Relatório final imutável do verificador de `recovery_determinism` (`DB-T30`)."""

    spec_id: str
    schema_version: str
    crash_id: str
    verdict: RecoveryVerdict
    recovered_seq: int
    level1_runs_executed: int
    level1_mvcc_equivalent: bool
    level2_jcs_bitwise_equal: bool
    level3_crash_mid_recovery_idempotent: bool
    passive_recovery_only: bool
    v6_verified: bool
    canonical_digest_bundle: CanonicalEvidenceDigestBundle | None
    level3_cut_results: tuple[MidRecoveryCutResult, ...]
    v6_result: V6VerificationResult
    reason_codes: tuple[str, ...]
    verified_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa `RecoveryDeterminismReport` para dicionário compatível com JSON Schema."""
        return {
            "spec_id": self.spec_id,
            "schema_version": self.schema_version,
            "crash_id": self.crash_id,
            "verdict": self.verdict.value,
            "recovered_seq": self.recovered_seq,
            "level1_runs_executed": self.level1_runs_executed,
            "level1_mvcc_equivalent": self.level1_mvcc_equivalent,
            "level2_jcs_bitwise_equal": self.level2_jcs_bitwise_equal,
            "level3_crash_mid_recovery_idempotent": self.level3_crash_mid_recovery_idempotent,
            "passive_recovery_only": self.passive_recovery_only,
            "v6_verified": self.v6_verified,
            "canonical_digest_bundle": (
                self.canonical_digest_bundle.to_dict()
                if self.canonical_digest_bundle is not None
                else None
            ),
            "level3_cut_results": [cut.to_dict() for cut in self.level3_cut_results],
            "v6_result": self.v6_result.to_dict(),
            "reason_codes": list(self.reason_codes),
            "verified_at_utc": self.verified_at_utc,
        }


# =============================================================================
# Protocolos de Contrato (`RecoveryAuthority`, Motor de Recuperação, `V6`)
# =============================================================================


@runtime_checkable
class RecoveryAuthorityProtocol(Protocol):
    """Protocolo de `RecoveryAuthority` estritamente passiva durante recuperação."""

    @property
    def mode(self) -> RecoveryAuthorityMode: ...

    @property
    def emitted_reauthorizations(self) -> tuple[str, ...]: ...

    @property
    def reauthorization_attempts(self) -> tuple[str, ...]: ...

    def authorize_external_dispatch(
        self,
        *,
        effect_id: str,
        target_ref: str,
        payload_digest_sha256: str,
    ) -> str: ...


@runtime_checkable
class RecoveryEngineProtocol(Protocol):
    """Protocolo para motores determinísticos de `Recover(CrashState)` e `CrashMid`."""

    def recover(
        self,
        crash_state: CrashState,
        *,
        authority: RecoveryAuthorityProtocol,
    ) -> RecoveryRunOutput: ...

    def list_mid_recovery_cut_points(
        self, crash_state: CrashState
    ) -> tuple[tuple[int, str], ...]: ...

    def crash_mid_recovery(
        self,
        crash_state: CrashState,
        *,
        cut_point_index: int,
        cut_label: str,
        authority: RecoveryAuthorityProtocol,
    ) -> CrashState: ...


@runtime_checkable
class IndependentV6VerifierProtocol(Protocol):
    """Protocolo do verificador independente `V6` desacoplado do motor de recuperação."""

    def verify(
        self,
        *,
        crash_state: CrashState,
        baseline_output: RecoveryRunOutput,
        report: RecoveryDeterminismReport,
    ) -> V6VerificationResult: ...

    def verify_report(
        self,
        report: RecoveryDeterminismReport,
    ) -> V6VerificationResult: ...


# =============================================================================
# JSON Schemas Draft 2020-12 (`additionalProperties: false`)
# =============================================================================

_NON_EMPTY_STR_SCHEMA: dict[str, Any] = {"type": "string", "minLength": 1}
_UINT64_SCHEMA: dict[str, Any] = {"type": "integer", "minimum": 0, "maximum": UINT64_MAX}
_SHA256_SCHEMA: dict[str, Any] = {"type": "string", "pattern": SHA256_HEX_PATTERN}
_UTC_DATETIME_SCHEMA: dict[str, Any] = {
    "type": "string",
    "format": "date-time",
    "pattern": UTC_RFC3339_PATTERN,
}
_WAL_OP_ENUM: list[str] = [op.value for op in WalRecordOp]
_RECOVERY_VERDICT_ENUM: list[str] = [verdict.value for verdict in RecoveryVerdict]

_WAL_ENTRY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["seq", "tx_id", "op", "key", "value", "commit_seq"],
    "properties": {
        "seq": _UINT64_SCHEMA,
        "tx_id": _NON_EMPTY_STR_SCHEMA,
        "op": {"type": "string", "enum": _WAL_OP_ENUM},
        "key": {"type": ["string", "null"]},
        "value": {},
        "commit_seq": {"type": ["integer", "null"], "minimum": 0, "maximum": UINT64_MAX},
    },
}

_MVCC_SNAPSHOT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["commit_seq", "kv"],
    "properties": {
        "commit_seq": _UINT64_SCHEMA,
        "kv": {"type": "object"},
    },
}

CRASH_STATE_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AACA_DB_RECOVERY_SCHEMA_BASE_URI}/crash-state.schema.json",
    "title": "CrashState",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "crash_id",
        "checkpoint_seq",
        "checkpoint_kv",
        "wal_entries",
        "o0_i19_envelopes",
        "o0_i20_envelopes",
        "commit_receipts",
        "effect_ledger_records",
        "captured_at_utc",
        "partial_replay_marker",
    ],
    "properties": {
        "crash_id": _NON_EMPTY_STR_SCHEMA,
        "checkpoint_seq": _UINT64_SCHEMA,
        "checkpoint_kv": {"type": "object"},
        "wal_entries": {"type": "array", "items": _WAL_ENTRY_SCHEMA},
        "o0_i19_envelopes": {"type": "array", "items": {"type": "object"}},
        "o0_i20_envelopes": {"type": "array", "items": {"type": "object"}},
        "commit_receipts": {"type": "array", "items": {"type": "object"}},
        "effect_ledger_records": {"type": "array", "items": {"type": "object"}},
        "captured_at_utc": _UTC_DATETIME_SCHEMA,
        "partial_replay_marker": {"type": ["string", "null"]},
    },
}

RECOVERED_LOGICAL_STATE_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AACA_DB_RECOVERY_SCHEMA_BASE_URI}/recovered-logical-state.schema.json",
    "title": "RecoveredLogicalState",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "recovered_seq",
        "kv_state",
        "snapshots",
        "committed_tx_ids",
        "discarded_tx_ids",
    ],
    "properties": {
        "recovered_seq": _UINT64_SCHEMA,
        "kv_state": {"type": "object"},
        "snapshots": {"type": "array", "items": _MVCC_SNAPSHOT_SCHEMA},
        "committed_tx_ids": {
            "type": "array",
            "uniqueItems": True,
            "items": _NON_EMPTY_STR_SCHEMA,
        },
        "discarded_tx_ids": {
            "type": "array",
            "uniqueItems": True,
            "items": _NON_EMPTY_STR_SCHEMA,
        },
    },
}

CANONICAL_EVIDENCE_DIGEST_BUNDLE_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AACA_DB_RECOVERY_SCHEMA_BASE_URI}/canonical-evidence-digest-bundle.schema.json",
    "title": "CanonicalEvidenceDigestBundle",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "o0_i19_digests",
        "o0_i20_digests",
        "commit_receipt_digests",
        "effect_ledger_digests",
        "bundle_digest_sha256",
        "canonicalizer_id",
    ],
    "properties": {
        "o0_i19_digests": {"type": "array", "items": _SHA256_SCHEMA},
        "o0_i20_digests": {"type": "array", "items": _SHA256_SCHEMA},
        "commit_receipt_digests": {"type": "array", "items": _SHA256_SCHEMA},
        "effect_ledger_digests": {"type": "array", "items": _SHA256_SCHEMA},
        "bundle_digest_sha256": _SHA256_SCHEMA,
        "canonicalizer_id": {"const": "aema_p30_primitives.jcs_canonicalize_aema"},
    },
}

_MID_RECOVERY_CUT_RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "cut_point_index",
        "cut_label",
        "l1_equivalent",
        "l2_bitwise_equal",
        "passive_preserved",
        "bundle_digest_sha256",
        "reason_codes",
    ],
    "properties": {
        "cut_point_index": {"type": "integer", "minimum": 0},
        "cut_label": _NON_EMPTY_STR_SCHEMA,
        "l1_equivalent": {"type": "boolean"},
        "l2_bitwise_equal": {"type": "boolean"},
        "passive_preserved": {"type": "boolean"},
        "bundle_digest_sha256": {
            "type": ["string", "null"],
            "pattern": SHA256_HEX_PATTERN,
        },
        "reason_codes": {"type": "array", "items": _NON_EMPTY_STR_SCHEMA},
    },
}

_V6_VERIFICATION_RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "v6_verified",
        "schema_valid",
        "recomputed_bundle_digest_sha256",
        "reason_codes",
    ],
    "properties": {
        "v6_verified": {"type": "boolean"},
        "schema_valid": {"type": "boolean"},
        "recomputed_bundle_digest_sha256": {
            "type": ["string", "null"],
            "pattern": SHA256_HEX_PATTERN,
        },
        "reason_codes": {"type": "array", "items": _NON_EMPTY_STR_SCHEMA},
    },
}

RECOVERY_DETERMINISM_REPORT_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AACA_DB_RECOVERY_SCHEMA_BASE_URI}/recovery-determinism-report.schema.json",
    "title": "RecoveryDeterminismReport",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "spec_id",
        "schema_version",
        "crash_id",
        "verdict",
        "recovered_seq",
        "level1_runs_executed",
        "level1_mvcc_equivalent",
        "level2_jcs_bitwise_equal",
        "level3_crash_mid_recovery_idempotent",
        "passive_recovery_only",
        "v6_verified",
        "canonical_digest_bundle",
        "level3_cut_results",
        "v6_result",
        "reason_codes",
        "verified_at_utc",
    ],
    "properties": {
        "spec_id": {"const": DB_T30_SPEC_ID},
        "schema_version": {"const": AACA_DB_RECOVERY_VERSION},
        "crash_id": _NON_EMPTY_STR_SCHEMA,
        "verdict": {"type": "string", "enum": _RECOVERY_VERDICT_ENUM},
        "recovered_seq": _UINT64_SCHEMA,
        "level1_runs_executed": {"type": "integer", "minimum": 0},
        "level1_mvcc_equivalent": {"type": "boolean"},
        "level2_jcs_bitwise_equal": {"type": "boolean"},
        "level3_crash_mid_recovery_idempotent": {"type": "boolean"},
        "passive_recovery_only": {"type": "boolean"},
        "v6_verified": {"type": "boolean"},
        "canonical_digest_bundle": {
            "anyOf": [
                {"type": "null"},
                {
                    "type": "object",
                    "additionalProperties": False,
                    "required": CANONICAL_EVIDENCE_DIGEST_BUNDLE_SCHEMA["required"],
                    "properties": CANONICAL_EVIDENCE_DIGEST_BUNDLE_SCHEMA["properties"],
                },
            ]
        },
        "level3_cut_results": {"type": "array", "items": _MID_RECOVERY_CUT_RESULT_SCHEMA},
        "v6_result": _V6_VERIFICATION_RESULT_SCHEMA,
        "reason_codes": {"type": "array", "items": _NON_EMPTY_STR_SCHEMA},
        "verified_at_utc": _UTC_DATETIME_SCHEMA,
    },
}

AACA_DB_RECOVERY_SCHEMA_FILENAMES: Mapping[str, str] = {
    "CrashState": "crash-state.schema.json",
    "RecoveredLogicalState": "recovered-logical-state.schema.json",
    "CanonicalEvidenceDigestBundle": "canonical-evidence-digest-bundle.schema.json",
    "RecoveryDeterminismReport": "recovery-determinism-report.schema.json",
}

AACA_DB_RECOVERY_SCHEMAS: Mapping[str, Mapping[str, Any]] = {
    "CrashState": CRASH_STATE_SCHEMA,
    "RecoveredLogicalState": RECOVERED_LOGICAL_STATE_SCHEMA,
    "CanonicalEvidenceDigestBundle": CANONICAL_EVIDENCE_DIGEST_BUNDLE_SCHEMA,
    "RecoveryDeterminismReport": RECOVERY_DETERMINISM_REPORT_SCHEMA,
}


def list_db_recovery_schema_names() -> tuple[str, ...]:
    """Retorna os nomes canônicos dos JSON Schemas DB-T30 em ordem determinística."""
    return tuple(AACA_DB_RECOVERY_SCHEMAS.keys())


def get_db_recovery_schema(schema_name: str) -> dict[str, Any]:
    """Retorna cópia defensiva de um JSON Schema Draft 2020-12 do catálogo DB-T30."""
    if schema_name not in AACA_DB_RECOVERY_SCHEMAS:
        raise AacaDbRecoveryError(
            f"Schema DB-T30 desconhecido: {schema_name!r}.",
            reason_code="UNKNOWN_DB_RECOVERY_SCHEMA",
        )
    return copy.deepcopy(dict(AACA_DB_RECOVERY_SCHEMAS[schema_name]))


def normalize_sequence_of_mappings(
    items: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, Any], ...]:
    """Cria cópia defensiva imutável de uma sequência de mapeamentos JSON."""
    return tuple(copy.deepcopy(dict(item)) for item in items)


__all__ = [
    "AACA_DB_RECOVERY_SCHEMAS",
    "AACA_DB_RECOVERY_SCHEMA_BASE_URI",
    "AACA_DB_RECOVERY_SCHEMA_FILENAMES",
    "AACA_DB_RECOVERY_VERSION",
    "AacaDbRecoveryError",
    "CANONICAL_BUNDLE_DOMAIN",
    "CANONICAL_EVIDENCE_DIGEST_BUNDLE_SCHEMA",
    "CRASH_STATE_SCHEMA",
    "CanonicalEvidenceDigestBundle",
    "CrashState",
    "DB_T30_SECTION_REF",
    "DB_T30_SPEC_ID",
    "EnvelopeClass",
    "IndependentV6VerifierProtocol",
    "JSON_SCHEMA_DRAFT_2020_12",
    "LEVEL1_REQUIRED_RUNS",
    "LEVEL3_MIN_CUT_POINTS",
    "MidRecoveryCutResult",
    "MvccSnapshot",
    "RECOVERED_LOGICAL_STATE_SCHEMA",
    "RECOVERY_DETERMINISM_REPORT_SCHEMA",
    "RecoveredLogicalState",
    "RecoveryAuthorityMode",
    "RecoveryAuthorityProtocol",
    "RecoveryAuthorityViolationError",
    "RecoveryDeterminismReport",
    "RecoveryEngineProtocol",
    "RecoveryRunOutput",
    "RecoveryVerdict",
    "SHA256_HEX_PATTERN",
    "UINT64_MAX",
    "UTC_RFC3339_PATTERN",
    "V6VerificationResult",
    "WalEntry",
    "WalRecordOp",
    "get_db_recovery_schema",
    "list_db_recovery_schema_names",
    "normalize_sequence_of_mappings",
]
