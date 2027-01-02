#!/usr/bin/env python3
"""Linter CI fail-closed para migrações SQL PostgreSQL expand-and-contract (zero-downtime).

Bloqueia novas migrações em ``apps/arkhe-ask/migrations/``,
``storage/sql/migrations/``, ``apps/arkhe-custody/migrations/``,
``integrations/arkhe-ritual/migrations/``,
``packaging/core/deploy/cloud/migrations/`` e
``evidence/aaca-evidence-api/migrations/`` que contenham operações bloqueantes em PostgreSQL:

1. ``MISSING_LOCK_TIMEOUT``: DDL sem ``SET [LOCAL|SESSION] lock_timeout`` ou ``set_config('lock_timeout', ...)`` ativo com valor estritamente positivo (``> 0ms``) antes da sentença;
2. ``NON_CONCURRENT_INDEX``: ``CREATE [UNIQUE] INDEX`` sem ``CONCURRENTLY``;
3. ``NON_CONCURRENT_DROP_INDEX``: ``DROP INDEX`` sem ``CONCURRENTLY``;
4. ``BLOCKING_ADD_CONSTRAINT``: ``ALTER TABLE ... ADD CONSTRAINT`` sem ``NOT VALID``;
5. ``UNSAFE_ADD_NOT_NULL``: ``ALTER TABLE ... ADD COLUMN ... NOT NULL`` sem ``DEFAULT``;
6. ``BLOCKING_SET_NOT_NULL``: ``ALTER TABLE ... ALTER [COLUMN] ... SET NOT NULL``;
7. ``BLOCKING_ALTER_COLUMN_TYPE``: ``ALTER TABLE ... ALTER [COLUMN] ... [SET DATA] TYPE``;
8. ``UNSAFE_DROP_COLUMN``: ``ALTER TABLE ... DROP [COLUMN] [IF EXISTS]`` sem guarda explícita de fase *contract* do ciclo *expand-and-contract* (exige ``-- zero-downtime-allow: UNSAFE_DROP_COLUMN (<justificativa com referência à fase contract/expand>)``);
9. ``UNPAGINATED_UPDATE``: ``UPDATE``/``DELETE`` de nível superior sem paginação (``LIMIT``/lote por ``ctid``);
10. ``DUPLICATE_INDEX_DEFINITION``: ``CREATE [UNIQUE] INDEX`` redeclarando nome de índice já ativo na mesma migração ou em migração anterior sem ``DROP INDEX`` intermediário;
11. ``UNKNOWN_ALLOW_PRAGMA``: diretiva ``-- zero-downtime-allow: <TOKEN>`` fora do enum fechado ``KNOWN_RULES`` / ``LEGACY_RULE_ALIASES``;
12. ``MISSING_MIGRATIONS_DIR``: diretório configurado em ``--migrations-dir`` ausente ou inacessível;
13. ``UUID_V4_DEFAULT``: ``DEFAULT gen_random_uuid()`` ou ``DEFAULT uuid_generate_v4()`` em novas migrações (use ``arkhe_uuidv7()`` para evitar fragmentação B-Tree);
14. ``REPEATING_COLUMN_GROUP``: grupo repetitivo de colunas numeradas em ``CREATE TABLE`` (violação de 1NF, Módulo 04 — ex.: ``tag1``/``tag2`` ou ``phone_1``/``phone_2``); normalize em tabela filha ``1:N``;
15. ``POLYMORPHIC_ASSOCIATION_FORBIDDEN``: par polimórfico ``<prefix>_type`` + ``<prefix>_id`` em ``CREATE TABLE`` (mesmo com ``CHECK (<prefix>_type IN (...))``); exige *Exclusive Arc* (FKs nullable distintas com ``REFERENCES`` + ``CHECK (num_nonnulls(...) = 1)``), salvo opt-out documentado via ``-- zero-downtime-allow: POLYMORPHIC_ASSOCIATION_FORBIDDEN``;
16. ``UNCONSTRAINED_POLYMORPHIC_REF``: ``CREATE TABLE`` com par polimórfico ``<prefix>_type`` + ``<prefix>_id``/``<prefix>_uuid`` sem ``CHECK (... <prefix>_type IN (...))`` ou padrão *Exclusive Arc*;
17. ``TIMESTAMP_WITHOUT_TZ``: coluna declarada com ``TIMESTAMP`` sem fuso horário (``TIMESTAMP``/``TIMESTAMP WITHOUT TIME ZONE``) em ``CREATE TABLE`` ou ``ALTER TABLE``; use ``TIMESTAMPTZ`` (``TIMESTAMP WITH TIME ZONE``);
18. ``FK_MISSING_ON_DELETE``: chave estrangeira (``REFERENCES`` / ``FOREIGN KEY``) sem cláusula ``ON DELETE`` explícita (``CASCADE``, ``RESTRICT``, ``SET NULL``, ``SET DEFAULT`` ou ``NO ACTION``).

Migrações históricas imutáveis já seladas antes da introdução deste gate são
isoladas na allowlist congelada (``HISTORICAL_MIGRATIONS_ALLOWLIST`` /
``FROZEN_LEGACY_MIGRATIONS``).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import unicodedata
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Literal

try:
    import pglast as _pglast
    from pglast import ast as _pg_ast
    from pglast import enums as _pg_enums
    from pglast import parser as _pg_parser
except ImportError:  # pragma: no cover - exercitado via testes de fallback fail-closed
    _pglast = None  # type: ignore[assignment]
    _pg_ast = None  # type: ignore[assignment]
    _pg_enums = None  # type: ignore[assignment]
    _pg_parser = None  # type: ignore[assignment]

LockTimeoutScope = Literal["none", "local", "session"]
SqlAstBackend = Literal["pglast", "fallback"]


ENV_REQUIRE_SQL_AST = "ARKHE_REQUIRE_SQL_AST"


def sql_ast_backend() -> SqlAstBackend:
    """Retorna o backend ativo de inspeção AST PostgreSQL (`pglast` ou `fallback`)."""
    return "pglast" if _pglast is not None else "fallback"


def require_sql_ast_enabled(cli_flag: bool = False) -> bool:
    """Retorna True se o backend AST `pglast` for obrigatório via CLI ou variável de ambiente."""
    if cli_flag:
        return True
    return os.environ.get(ENV_REQUIRE_SQL_AST, "").strip().lower() in {"1", "true", "yes", "on"}


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_VERSION = "2"

DEFAULT_MIGRATIONS_DIR = ROOT / "apps/arkhe-ask/migrations"
DEFAULT_MIGRATION_DIRS: tuple[str, ...] = (
    "apps/arkhe-ask/migrations",
    "storage/sql/migrations",
    "apps/arkhe-custody/migrations",
    "integrations/arkhe-ritual/migrations",
    "packaging/core/deploy/cloud/migrations",
    "evidence/aaca-evidence-api/migrations",
)
DEFAULT_RUST_PERSISTENCE_DIRS: tuple[str, ...] = (
    "apps/arkhe-ask/src",
    "apps/arkhe-custody/src",
    "storage/sql/crates/arkhe-sql/src",
    "orchestration/arkhe-broker-daemon/src",
    "orchestration/arkhe-runtime/src",
    "integrations/arkhe-bugbounty/src",
    "integrations/arkhe-ritual/src",
)

# Allowlist explícita apenas para migrações históricas de apps/arkhe-ask já seladas em config/migrations.lock.json.
# Novas migrações NÃO devem ser adicionadas aqui; devem cumprir todas as regras zero-downtime.
HISTORICAL_ARKHE_ASK_MIGRATIONS: frozenset[str] = frozenset(
    {
        "apps/arkhe-ask/migrations/20261201000001_chunks.sql",
        "apps/arkhe-ask/migrations/20261201000002_tenant_chunks.sql",
        "apps/arkhe-ask/migrations/20261201000003_verified_outbox.sql",
        "apps/arkhe-ask/migrations/20261201000004_outbox_trace_context.sql",
        "apps/arkhe-ask/migrations/20261201000005_proof_anchor_custody.sql",
        "apps/arkhe-ask/migrations/20261201000006_custody_batches_and_receipts.sql",
        "apps/arkhe-ask/migrations/20261201000007_rls_and_roles.sql",
        "apps/arkhe-ask/migrations/20261201000008_async_outbox_leases_and_kafka_partitions.sql",
        "apps/arkhe-ask/migrations/20261201000009_outbox_leases_and_kafka_quarantine.sql",
        "apps/arkhe-ask/migrations/20261215000010_ask_kafka_quarantine_rls.sql",
        "apps/arkhe-ask/migrations/20261216000010_kafka_quarantine_security_definer.sql",
        "apps/arkhe-ask/migrations/20261218000011_proof_anchor_leaf_count.sql",
        "apps/arkhe-ask/migrations/20261218000012_proof_anchor_epoch_mmr.sql",
        "apps/arkhe-ask/migrations/20261220000013_outbox_drop_pending_idx_concurrently.sql",
        "apps/arkhe-ask/migrations/20261220000014_outbox_drop_claimable_idx_concurrently.sql",
        "apps/arkhe-ask/migrations/20261220000015_outbox_drop_orphan_lease_columns.sql",
    }
)

FROZEN_LEGACY_MIGRATIONS: frozenset[str] = frozenset(
    Path(rel_path).name for rel_path in HISTORICAL_ARKHE_ASK_MIGRATIONS
)

# Allowlist explícita para as migrações históricas de storage/sql já aplicadas.
HISTORICAL_STORAGE_SQL_MIGRATIONS: frozenset[str] = frozenset(
    {
        "storage/sql/migrations/20261017000001_init_roles.sql",
        "storage/sql/migrations/20261017000002_core_tables.sql",
        "storage/sql/migrations/20261017000003_append_only.sql",
        "storage/sql/migrations/20261017000004_rls.sql",
        "storage/sql/migrations/20261017000005_privileges.sql",
        "storage/sql/migrations/20261017000006_indexes.sql",
        "storage/sql/migrations/20261017000007_projections.sql",
        "storage/sql/migrations/20261017000008_wormgraph.sql",
        "storage/sql/migrations/20261017000009_bugbounty.sql",
        "storage/sql/migrations/20261017000010_wormgraph_sequence.sql",
        "storage/sql/migrations/20261017000011_worker_receipts.sql",
        "storage/sql/migrations/20261017000012_manual_reconciliation.sql",
        "storage/sql/migrations/20261018000013_payout_witness.sql",
        "storage/sql/migrations/20261021000014_stripe_billing.sql",
        "storage/sql/migrations/20261022000015_preview_admission.sql",
        "storage/sql/migrations/20261022000016_preview_dispatch.sql",
        "storage/sql/migrations/20261023000017_memo_observations.sql",
        "storage/sql/migrations/20261026000018_wormgraph_fencing.sql",
        "storage/sql/migrations/20261030000019_custody_single_successor.sql",
        "storage/sql/migrations/20261031000020_broker_dispatch_journal.sql",
        "storage/sql/migrations/20261211000020_broker_dispatch.sql",
        "storage/sql/migrations/20261211000021_pg_broker_journal.sql",
        "storage/sql/migrations/20261211000022_portable_wer_custody.sql",
        "storage/sql/migrations/20261211000023_portable_wer_worm.sql",
        "storage/sql/migrations/20261212000021_preview_dispatch_trigger_and_indexes.sql",
        "storage/sql/migrations/20261212000022_wormgraph_commit_functions.sql",
        "storage/sql/migrations/20261212000023_wormgraph_cohort_indexes.sql",
        "storage/sql/migrations/20261212000024_calibration_projection.sql",
        "storage/sql/migrations/20261213000025_ap2_challenge_nonces.sql",
        "storage/sql/migrations/20261213000026_incremental_mmr_peaks.sql",
        "storage/sql/migrations/20261213000027_wormgraph_tenant_sequence_idx.sql",
        "storage/sql/migrations/20261213000028_broker_dispatches_arkhe_broker_grants.sql",
        "storage/sql/migrations/20261213000029_calibration_pairs_sequence.sql",
        "storage/sql/migrations/20261213000030_incremental_calibration_accumulator.sql",
        "storage/sql/migrations/20261213000031_broker_daemon_consumption.sql",
        "storage/sql/migrations/20261213000032_mmr_checkpoint_evm_anchors.sql",
        "storage/sql/migrations/20261214000033_broker_dispatch_partial_indexes.sql",
        "storage/sql/migrations/20261215000034_ap2_challenge_nonces_rls.sql",
        "storage/sql/migrations/20261216000035_ap2_nonce_app_role.sql",
    }
)

# Allowlist explícita para as migrações históricas de apps/arkhe-custody já aplicadas.
# Novas migrações (a partir de 20261221000003) NÃO entram aqui e devem cumprir o gate zero-downtime.
HISTORICAL_ARKHE_CUSTODY_MIGRATIONS: frozenset[str] = frozenset(
    {
        "apps/arkhe-custody/migrations/20261201000001_custody_records.sql",
        "apps/arkhe-custody/migrations/20261215000002_custody_records_rls.sql",
    }
)

# Allowlist explícita para as migrações históricas de integrations/arkhe-ritual já aplicadas.
HISTORICAL_ARKHE_RITUAL_MIGRATIONS: frozenset[str] = frozenset(
    {
        "integrations/arkhe-ritual/migrations/20261201000001_ritual.sql",
        "integrations/arkhe-ritual/migrations/20261201000002_stripe_test.sql",
        "integrations/arkhe-ritual/migrations/20261219000003_tenant_mmr_state.sql",
    }
)

# Allowlist explícita para as migrações históricas de packaging/core/deploy/cloud já aplicadas.
# Novas migrações NÃO devem ser adicionadas aqui e devem cumprir o gate zero-downtime.
HISTORICAL_CLOUD_MIGRATIONS: frozenset[str] = frozenset(
    {
        "packaging/core/deploy/cloud/migrations/20261201000001_cloud_billing_rls.sql",
        "packaging/core/deploy/cloud/migrations/20261201000002_billing_meter_sync_trigger.sql",
        "packaging/core/deploy/cloud/migrations/20261201000003_api_keys_rls.sql",
        "packaging/core/deploy/cloud/migrations/20261201000004_meter_sync_discovery.sql",
        "packaging/core/deploy/cloud/migrations/20261201000005_billing_usage_rollups_and_quota_alerts.sql",
        "packaging/core/deploy/cloud/migrations/20261201000006_billing_meter_sync_leases.sql",
        "packaging/core/deploy/cloud/migrations/20261215000007_cloud_billing_role.sql",
        "packaging/core/deploy/cloud/migrations/20261215000008_api_key_lookup_by_hash.sql",
        "packaging/core/deploy/cloud/migrations/20261216000008_revoke_public_definer_execute.sql",
        "packaging/core/deploy/cloud/migrations/20261216000009_revoked_tokens_tenant_pk.sql",
        "packaging/core/deploy/cloud/migrations/20261216000010_batch_billing_helpers.sql",
        "packaging/core/deploy/cloud/migrations/20261217000010_revoked_tokens_hydration_and_global.sql",
    }
)

HISTORICAL_MIGRATIONS_ALLOWLIST: frozenset[str] = (
    HISTORICAL_ARKHE_ASK_MIGRATIONS
    | HISTORICAL_STORAGE_SQL_MIGRATIONS
    | HISTORICAL_ARKHE_CUSTODY_MIGRATIONS
    | HISTORICAL_ARKHE_RITUAL_MIGRATIONS
    | HISTORICAL_CLOUD_MIGRATIONS
)

RULE_MISSING_LOCK_TIMEOUT = "MISSING_LOCK_TIMEOUT"
RULE_NON_CONCURRENT_INDEX = "NON_CONCURRENT_INDEX"
RULE_NON_CONCURRENT_DROP_INDEX = "NON_CONCURRENT_DROP_INDEX"
RULE_BLOCKING_CREATE_INDEX = RULE_NON_CONCURRENT_INDEX
RULE_BLOCKING_ADD_CONSTRAINT = "BLOCKING_ADD_CONSTRAINT"
RULE_UNSAFE_ADD_NOT_NULL = "UNSAFE_ADD_NOT_NULL"
RULE_BLOCKING_SET_NOT_NULL = "BLOCKING_SET_NOT_NULL"
RULE_BLOCKING_ALTER_COLUMN_TYPE = "BLOCKING_ALTER_COLUMN_TYPE"
RULE_UNSAFE_DROP_COLUMN = "UNSAFE_DROP_COLUMN"
RULE_UNPAGINATED_UPDATE = "UNPAGINATED_UPDATE"
RULE_DUPLICATE_INDEX_DEFINITION = "DUPLICATE_INDEX_DEFINITION"
RULE_UNKNOWN_ALLOW_PRAGMA = "UNKNOWN_ALLOW_PRAGMA"
RULE_MISSING_MIGRATIONS_DIR = "MISSING_MIGRATIONS_DIR"
RULE_FINANCIAL_FLOAT_TYPE = "FINANCIAL_FLOAT_TYPE"
RULE_MV_MISSING_UNIQUE_INDEX = "MV_MISSING_UNIQUE_INDEX"
RULE_UUID_V4_DEFAULT = "UUID_V4_DEFAULT"
RULE_REPEATING_COLUMN_GROUP = "REPEATING_COLUMN_GROUP"
RULE_POLYMORPHIC_ASSOCIATION_FORBIDDEN = "POLYMORPHIC_ASSOCIATION_FORBIDDEN"
RULE_UNCONSTRAINED_POLYMORPHIC_REF = "UNCONSTRAINED_POLYMORPHIC_REF"
RULE_TIMESTAMP_WITHOUT_TZ = "TIMESTAMP_WITHOUT_TZ"
RULE_FK_MISSING_ON_DELETE = "FK_MISSING_ON_DELETE"
RULE_RUST_UUID_V4_UNJUSTIFIED = "RUST_UUID_V4_UNJUSTIFIED"
RULE_MISSING_PERSISTENCE_DIR = "MISSING_PERSISTENCE_DIR"
RULE_SQL_AST_BACKEND_REQUIRED = "SQL_AST_BACKEND_REQUIRED"

KNOWN_RULES: frozenset[str] = frozenset(
    {
        RULE_MISSING_LOCK_TIMEOUT,
        RULE_NON_CONCURRENT_INDEX,
        RULE_NON_CONCURRENT_DROP_INDEX,
        RULE_BLOCKING_ADD_CONSTRAINT,
        RULE_UNSAFE_ADD_NOT_NULL,
        RULE_BLOCKING_SET_NOT_NULL,
        RULE_BLOCKING_ALTER_COLUMN_TYPE,
        RULE_UNSAFE_DROP_COLUMN,
        RULE_UNPAGINATED_UPDATE,
        RULE_DUPLICATE_INDEX_DEFINITION,
        RULE_UNKNOWN_ALLOW_PRAGMA,
        RULE_MISSING_MIGRATIONS_DIR,
        RULE_FINANCIAL_FLOAT_TYPE,
        RULE_MV_MISSING_UNIQUE_INDEX,
        RULE_UUID_V4_DEFAULT,
        RULE_REPEATING_COLUMN_GROUP,
        RULE_POLYMORPHIC_ASSOCIATION_FORBIDDEN,
        RULE_UNCONSTRAINED_POLYMORPHIC_REF,
        RULE_TIMESTAMP_WITHOUT_TZ,
        RULE_FK_MISSING_ON_DELETE,
    }
)
RULE_ENUM: frozenset[str] = KNOWN_RULES

LEGACY_RULE_ALIASES: dict[str, str] = {
    "BLOCKING_CREATE_INDEX": RULE_NON_CONCURRENT_INDEX,
}

ALLOW_PRAGMA_RE = re.compile(r"--\s*zero-downtime-allow:\s*([^\s(,;]+)", re.IGNORECASE)
DROP_COLUMN_CONTRACT_EVIDENCE_RE = re.compile(r"^\s*\((?P<reason>[^)]+)\)")
DROP_COLUMN_CONTRACT_MARKER_RE = re.compile(
    r"\b(?:contract|expand(?:[-_\s]+(?:and[-_\s]+contract|migration|phase|ref))?)\b",
    re.IGNORECASE,
)
SET_LOCK_TIMEOUT_RE = re.compile(
    r"(?:^\s*SET\s+(?:(?:LOCAL|SESSION)\s+)?\"?lock_timeout\"?\s*(?:=|TO)\s*|\b(?:pg_catalog\s*\.\s*)?set_config\s*\(\s*'lock_timeout'\s*,)",
    re.IGNORECASE,
)
SET_LOCK_TIMEOUT_STMT_RE = re.compile(
    r"^\s*SET\s+(?:(?P<scope>LOCAL|SESSION)\s+)?\"?lock_timeout\"?\s*(?:=|TO)\s*(?P<value>.+?)\s*$",
    re.IGNORECASE | re.DOTALL,
)
SET_LOCK_TIMEOUT_INLINE_RE = re.compile(
    r"\bSET\s+(?:(?P<scope>LOCAL|SESSION)\s+)?\"?lock_timeout\"?\s*(?:=|TO)\s*(?P<value>[^;]+?)\s*$",
    re.IGNORECASE | re.DOTALL,
)
SET_CONFIG_LOCK_TIMEOUT_RE = re.compile(
    r"\b(?:pg_catalog\s*\.\s*)?set_config\s*\(\s*'lock_timeout'\s*,\s*"
    r"(?P<value>'[^']*'|[^,)]+?)\s*,\s*"
    r"(?P<is_local>true|false|'true'|'false'|'t'|'f')\s*\)",
    re.IGNORECASE,
)
RESET_LOCK_TIMEOUT_RE = re.compile(
    r"^\s*RESET\s+(?:\"?lock_timeout\"?|ALL)\b",
    re.IGNORECASE,
)
ROLLBACK_TO_SAVEPOINT_RE = re.compile(
    r"^\s*ROLLBACK\s+(?:(?:WORK|TRANSACTION)\s+)?TO\b",
    re.IGNORECASE,
)
TRANSACTION_END_RE = re.compile(
    r"^\s*(?:COMMIT|END|ROLLBACK)(?:\s+(?:WORK|TRANSACTION))?(?:\s+AND\s+(?:NO\s+)?CHAIN)?\s*$",
    re.IGNORECASE,
)
DO_TRANSACTION_END_RE = re.compile(
    r"^\s*(?:(?:COMMIT|ROLLBACK)(?:\s+(?:WORK|TRANSACTION))?|END\s+(?:WORK|TRANSACTION))(?:\s+AND\s+(?:NO\s+)?CHAIN)?\s*$",
    re.IGNORECASE,
)
LOCK_TIMEOUT_VALUE_RE = re.compile(
    r"^\s*(?P<num>\d+(?:\.\d+)?)\s*(?P<unit>us|ms|s|min)?\s*$",
    re.IGNORECASE,
)
_LOCK_TIMEOUT_UNIT_MS: dict[str, Decimal] = {
    "us": Decimal("0.001"),
    "ms": Decimal("1"),
    "s": Decimal("1000"),
    "min": Decimal("60000"),
}
DDL_STATEMENT_RE = re.compile(
    r"\b(?:ALTER\s+TABLE|CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+INDEX|CREATE\s+TABLE|DROP\s+TABLE|TRUNCATE)\b",
    re.IGNORECASE,
)
CREATE_INDEX_RE = re.compile(r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\b", re.IGNORECASE)
CREATE_INDEX_CONCURRENTLY_RE = re.compile(
    r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\b",
    re.IGNORECASE,
)
CREATE_INDEX_NAME_RE = re.compile(
    r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+"
    r"(?:CONCURRENTLY\s+)?"
    r"(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?!ON\b)(?P<name>(?:\"?[A-Za-z_][A-Za-z0-9_]*\"?\.)?\"?[A-Za-z_][A-Za-z0-9_]*\"?)\s+"
    r"ON\b",
    re.IGNORECASE,
)
DROP_INDEX_STMT_RE = re.compile(r"\bDROP\s+INDEX\b", re.IGNORECASE)
DROP_INDEX_CONCURRENTLY_RE = re.compile(r"\bDROP\s+INDEX\s+CONCURRENTLY\b", re.IGNORECASE)
DROP_INDEX_RE = re.compile(
    r"\bDROP\s+INDEX\s+"
    r"(?:CONCURRENTLY\s+)?"
    r"(?:IF\s+EXISTS\s+)?"
    r"(?P<names>[^;]+?)(?:\s+(?:CASCADE|RESTRICT))?\s*$",
    re.IGNORECASE,
)
ALTER_TABLE_RE = re.compile(r"^\s*ALTER\s+TABLE\b", re.IGNORECASE)
ALTER_TABLE_HEADER_RE = re.compile(
    r"^\s*ALTER\s+TABLE\s+"
    r"(?:IF\s+EXISTS\s+)?"
    r"(?:ONLY\s+)?"
    r"(?:(?:\"(?:[^\"]|\"\")+\"|[A-Za-z_][A-Za-z0-9_$]*)\s*\.\s*)?"
    r"(?:\"(?:[^\"]|\"\")+\"|[A-Za-z_][A-Za-z0-9_$]*)"
    r"(?:\s*\*)?\s+",
    re.IGNORECASE,
)
DROP_COLUMN_ACTION_RE = re.compile(
    r"^DROP\s+"
    r"(?:"
    r"COLUMN\s+(?:IF\s+EXISTS\s+)?(?P<col_explicit>\"(?:[^\"]|\"\")+\"|[A-Za-z_][A-Za-z0-9_$]*)"
    r"|"
    r"(?!CONSTRAINT\b|DEFAULT\b|NOT\s+NULL\b|EXPRESSION\b|IDENTITY\b)"
    r"(?:IF\s+EXISTS\s+)?(?P<col_implicit>\"(?:[^\"]|\"\")+\"|[A-Za-z_][A-Za-z0-9_$]*)"
    r")(?=\s|$)",
    re.IGNORECASE,
)
ADD_CONSTRAINT_RE = re.compile(r"\bADD\s+CONSTRAINT\b", re.IGNORECASE)
NOT_VALID_RE = re.compile(r"\bNOT\s+VALID\b", re.IGNORECASE)
ADD_COLUMN_NOT_NULL_RE = re.compile(
    r"\bADD\s+COLUMN\b[^;]*\bNOT\s+NULL\b",
    re.IGNORECASE,
)
SET_NOT_NULL_RE = re.compile(
    r"\bALTER\s+(?:COLUMN\s+)?(?:\"?[A-Za-z_][A-Za-z0-9_]*\"?)\s+SET\s+NOT\s+NULL\b",
    re.IGNORECASE,
)
ALTER_COLUMN_TYPE_RE = re.compile(
    r"\bALTER\s+(?:COLUMN\s+)?(?:\"?[A-Za-z_][A-Za-z0-9_]*\"?)\s+(?:SET\s+DATA\s+)?TYPE\b",
    re.IGNORECASE,
)
DEFAULT_CLAUSE_RE = re.compile(r"\bDEFAULT\b", re.IGNORECASE)
CREATE_ROUTINE_RE = re.compile(
    r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE|TRIGGER)\b",
    re.IGNORECASE,
)
DO_BLOCK_RE = re.compile(r"^\s*DO\b", re.IGNORECASE)
DO_EXECUTE_RE = re.compile(r"\bEXECUTE\b(?!\s+(?:FUNCTION|PROCEDURE)\b)", re.IGNORECASE)
DO_FORMAT_CALL_RE = re.compile(r"^\s*format\s*\(", re.IGNORECASE)
FORMAT_SPECIFIER_RE = re.compile(r"%(?:\d+\$)?[IsL]")
PLPGSQL_PREFIX_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*<<[A-Za-z_][A-Za-z0-9_]*>>\s*", re.IGNORECASE),
    re.compile(r"^\s*BEGIN\b\s*", re.IGNORECASE),
    re.compile(r"^\s*ELSE\b\s*", re.IGNORECASE),
    re.compile(r"^\s*LOOP\b\s*", re.IGNORECASE),
    re.compile(r"^\s*EXCEPTION\b\s*", re.IGNORECASE),
    re.compile(r"^\s*(?:IF|ELSIF|ELSEIF|WHEN)\b[\s\S]*?\bTHEN\b\s*", re.IGNORECASE),
    re.compile(r"^\s*(?:FOR|FOREACH|WHILE)\b[\s\S]*?\bLOOP\b\s*", re.IGNORECASE),
)
INLINE_RESET_LOCK_TIMEOUT_RE = re.compile(
    r"\bRESET\s+(?:\"?lock_timeout\"?|ALL)\b",
    re.IGNORECASE,
)
TOP_LEVEL_DML_RE = re.compile(
    r"^\s*(?:WITH\b[\s\S]*?\b)?(?:UPDATE\s+(?:ONLY\s+)?[A-Za-z_\"][A-Za-z0-9_.\"]*[\s\S]*?\bSET\b|DELETE\s+FROM\s+[A-Za-z_\"][A-Za-z0-9_.\"]*\b)",
    re.IGNORECASE,
)
PAGINATION_GUARD_RE = re.compile(
    r"\b(?:LIMIT\s+\d+|ctid\b|FOR\s+UPDATE\s+SKIP\s+LOCKED|FETCH\s+FIRST\s+\d+\s+ROWS\s+ONLY)\b",
    re.IGNORECASE,
)
CREATE_TABLE_NAME_RE = re.compile(
    r"^\s*CREATE\s+(?:(?:TEMP(?:ORARY)?|UNLOGGED)\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?:(?:\"?[A-Za-z_][A-Za-z0-9_]*\"?)\s*\.\s*)?"
    r"(?P<name>\"?[A-Za-z_][A-Za-z0-9_]*\"?)\b",
    re.IGNORECASE,
)
ALTER_TABLE_NAME_RE = re.compile(
    r"^\s*ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?"
    r"(?:(?:\"?[A-Za-z_][A-Za-z0-9_]*\"?)\s*\.\s*)?"
    r"(?P<name>\"?[A-Za-z_][A-Za-z0-9_]*\"?)\b",
    re.IGNORECASE,
)
CREATE_MV_NAME_RE = re.compile(
    r"^\s*CREATE\s+MATERIALIZED\s+VIEW\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?:(?:\"?[A-Za-z_][A-Za-z0-9_]*\"?)\s*\.\s*)?"
    r"(?P<name>\"?[A-Za-z_][A-Za-z0-9_]*\"?)\b",
    re.IGNORECASE,
)
CREATE_INDEX_TARGET_RE = re.compile(
    r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+"
    r"(?:CONCURRENTLY\s+)?"
    r"(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?:(?:\"?[A-Za-z_][A-Za-z0-9_]*\"?\.)?\"?[A-Za-z_][A-Za-z0-9_]*\"?\s+)?"
    r"ON\s+(?:ONLY\s+)?"
    r"(?:(?:\"?[A-Za-z_][A-Za-z0-9_]*\"?)\s*\.\s*)?"
    r"(?P<target>\"?[A-Za-z_][A-Za-z0-9_]*\"?)\b",
    re.IGNORECASE,
)
CREATE_UNIQUE_INDEX_TARGET_RE = re.compile(
    r"\bCREATE\s+UNIQUE\s+INDEX\s+"
    r"(?:CONCURRENTLY\s+)?"
    r"(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?:(?:\"?[A-Za-z_][A-Za-z0-9_]*\"?\.)?\"?[A-Za-z_][A-Za-z0-9_]*\"?\s+)?"
    r"ON\s+(?:ONLY\s+)?"
    r"(?:(?:\"?[A-Za-z_][A-Za-z0-9_]*\"?)\s*\.\s*)?"
    r"(?P<target>\"?[A-Za-z_][A-Za-z0-9_]*\"?)\b",
    re.IGNORECASE,
)
FINANCIAL_TABLE_NAME_RE = re.compile(
    r"(?:billing|revenue|invoice|payout|fee|mrr|subscription|scd2|charge|payment|pricing)",
    re.IGNORECASE,
)
FINANCIAL_FLOAT_TYPE_RE = re.compile(
    r"\b(?:DOUBLE\s+PRECISION|FLOAT8|FLOAT4|FLOAT|DOUBLE|REAL)\b",
    re.IGNORECASE,
)
UUID_V4_DEFAULT_RE = re.compile(
    r"\bDEFAULT\s+(?:(?:\"?[A-Za-z_][A-Za-z0-9_]*\"?)\s*\.\s*)?(?:gen_random_uuid|uuid_generate_v4)\s*\(\s*\)",
    re.IGNORECASE,
)
CREATE_TABLE_ITEM_IDENT_RE = re.compile(
    r"^(?P<quoted>\"(?:[^\"]|\"\")+\")|^(?P<unquoted>[A-Za-z_][A-Za-z0-9_$]*)"
)
TABLE_CONSTRAINT_KEYWORDS: frozenset[str] = frozenset(
    {
        "CONSTRAINT",
        "PRIMARY",
        "UNIQUE",
        "CHECK",
        "FOREIGN",
        "EXCLUDE",
        "LIKE",
        "INHERITS",
    }
)
REPEATING_COLUMN_SUFFIX_RE = re.compile(r"^(?P<stem>[a-z][a-z0-9_]*?)_?(?P<num>\d+)$")
REPEATING_COLUMN_INFIX_RE = re.compile(
    r"^(?P<stem>[a-z][a-z0-9_]*)_(?P<num>\d+)_(?P<suffix>[a-z][a-z0-9_]*)$"
)
POLYMORPHIC_TARGET_PREFIXES: frozenset[str] = frozenset(
    {
        "entity",
        "target",
        "object",
        "parent",
        "resource",
        "subject",
        "owner",
        "actor",
    }
)
CHECK_CLAUSE_START_RE = re.compile(r"\bCHECK\s*\(", re.IGNORECASE)
COLUMN_TYPE_TIMESTAMP_WITHOUT_TZ_RE = re.compile(
    r"^\s*(?:(?:\"pg_catalog\"|pg_catalog)\s*\.\s*)?"
    r"(?:\"TIMESTAMP\"|TIMESTAMP\b)"
    r"(?!\s*(?:\(\s*\d+\s*\)\s*)?WITH\s+TIME\s+ZONE\b)",
    re.IGNORECASE,
)
REFERENCES_CLAUSE_RE = re.compile(r"\bREFERENCES\b", re.IGNORECASE)
ON_DELETE_CLAUSE_RE = re.compile(
    r"\bON\s+DELETE\s+(?:CASCADE|RESTRICT|SET\s+NULL|SET\s+DEFAULT|NO\s+ACTION)\b",
    re.IGNORECASE,
)
CONSTRAINT_NAME_RE = re.compile(
    r"\bCONSTRAINT\s+(?P<name>\"(?:[^\"]|\"\")+\"|[A-Za-z_][A-Za-z0-9_$]*)",
    re.IGNORECASE,
)
FOREIGN_KEY_COLS_RE = re.compile(r"\bFOREIGN\s+KEY\s*\((?P<cols>[^)]+)\)", re.IGNORECASE)
ALTER_ADD_COLUMN_ACTION_RE = re.compile(
    r"^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?!CONSTRAINT\b|FOREIGN\b|PRIMARY\b|UNIQUE\b|CHECK\b|EXCLUDE\b)"
    r"(?P<col>\"(?:[^\"]|\"\")+\"|[A-Za-z_][A-Za-z0-9_$]*)\s+(?P<rest>.+)$",
    re.IGNORECASE | re.DOTALL,
)
ALTER_COLUMN_TYPE_ACTION_RE = re.compile(
    r"^ALTER\s+(?:COLUMN\s+)?(?P<col>\"(?:[^\"]|\"\")+\"|[A-Za-z_][A-Za-z0-9_$]*)\s+"
    r"(?:SET\s+DATA\s+)?TYPE\s+(?P<rest>.+)$",
    re.IGNORECASE | re.DOTALL,
)
RUST_UUID_V4_CALL_RE = re.compile(r"\b(?:uuid\s*::\s*)?Uuid\s*::\s*new_v4\s*\(")
RUST_UUID_V4_ALLOW_RE = re.compile(
    r"//\s*uuidv4-allow:\s*security-token\s*\(\s*(?P<reason>[^)]+?)\s*\)",
    re.IGNORECASE,
)
DOLLAR_TAG_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$")


@dataclass(frozen=True)
class LintFinding:
    file: str
    line: int
    rule: str
    message: str

    def format_text(self) -> str:
        return f"{self.file}:{self.line}: [{self.rule}] {self.message}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


Violation = LintFinding


@dataclass(frozen=True)
class Statement:
    text: str
    start_line: int


@dataclass(frozen=True)
class LintReport:
    schema_version: str
    status: str
    checked_files: list[str]
    allowlisted_files: list[str]
    violations: list[LintFinding]
    ast_backend: SqlAstBackend = field(default_factory=sql_ast_backend)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "status": self.status,
            "ast_backend": self.ast_backend,
            "checked_files": self.checked_files,
            "allowlisted_files": self.allowlisted_files,
            "violations": [v.to_dict() for v in self.violations],
        }


def _normalize_nfc(value: Any) -> Any:
    """Normaliza recursivamente strings para Unicode NFC."""
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, list):
        return [_normalize_nfc(item) for item in value]
    if isinstance(value, dict):
        return {_normalize_nfc(k): _normalize_nfc(v) for k, v in value.items()}
    return value


def canonical_json(payload: Any) -> str:
    """Serializa payload em JSON determinístico (UTF-8 -> NFC -> sort_keys=True)."""
    return json.dumps(_normalize_nfc(payload), indent=2, sort_keys=True, ensure_ascii=False)


def _has_valid_drop_column_contract_evidence(trailing_text: str) -> bool:
    """Exige evidência explícita da fase contract/expand na justificativa do pragma UNSAFE_DROP_COLUMN."""
    evidence_match = DROP_COLUMN_CONTRACT_EVIDENCE_RE.match(trailing_text)
    if not evidence_match:
        return False
    reason = evidence_match.group("reason").strip()
    if not DROP_COLUMN_CONTRACT_MARKER_RE.search(reason):
        return False
    residual = DROP_COLUMN_CONTRACT_MARKER_RE.sub("", reason)
    residual_cleaned = re.sub(r"[\s:;,\-./()]+", "", residual)
    return len(residual_cleaned) >= 4


def _parse_allow_pragmas(filename: str, raw_sql: str) -> tuple[set[str], list[LintFinding]]:
    """Extrai e valida pragmas `-- zero-downtime-allow:` contra o enum fechado KNOWN_RULES."""
    allowed: set[str] = set()
    unknown_findings: list[LintFinding] = []
    valid_tokens = KNOWN_RULES | set(LEGACY_RULE_ALIASES)

    for line_no, raw_line in enumerate(raw_sql.splitlines(), start=1):
        for match in ALLOW_PRAGMA_RE.finditer(raw_line):
            token = unicodedata.normalize("NFC", match.group(1)).upper()
            if token in LEGACY_RULE_ALIASES:
                allowed.add(LEGACY_RULE_ALIASES[token])
            elif token == RULE_UNSAFE_DROP_COLUMN:
                if _has_valid_drop_column_contract_evidence(raw_line[match.end() :]):
                    allowed.add(token)
            elif token in KNOWN_RULES:
                allowed.add(token)
            elif token not in valid_tokens:
                unknown_findings.append(
                    LintFinding(
                        file=filename,
                        line=line_no,
                        rule=RULE_UNKNOWN_ALLOW_PRAGMA,
                        message=(
                            f"Pragma `-- zero-downtime-allow: {token}` desconhecido; "
                            f"apenas regras do enum fechado KNOWN_RULES são permitidas."
                        ),
                    )
                )

    return allowed, unknown_findings


def _strip_comments_and_split_statements(sql: str) -> list[Statement]:
    """Remove comentários SQL preservando quebras de linha e divide em sentenças."""
    statements: list[Statement] = []
    buf: list[str] = []
    stmt_start_line: int | None = None

    i = 0
    n = len(sql)
    line = 1
    in_single_quote = False
    dollar_tag: str | None = None

    while i < n:
        ch = sql[i]

        if dollar_tag is not None:
            if sql.startswith(dollar_tag, i):
                buf.append(dollar_tag)
                i += len(dollar_tag)
                dollar_tag = None
                continue
            buf.append(ch)
            if ch == "\n":
                line += 1
            i += 1
            continue

        if in_single_quote:
            buf.append(ch)
            if ch == "'" and i + 1 < n and sql[i + 1] == "'":
                buf.append("'")
                i += 2
                continue
            if ch == "'":
                in_single_quote = False
            if ch == "\n":
                line += 1
            i += 1
            continue

        # Comentário de linha (-- ...)
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            continue

        # Comentário de bloco (/* ... */) com suporte a aninhamento PostgreSQL
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if sql[i] == "/" and i + 1 < n and sql[i + 1] == "*":
                    depth += 1
                    i += 2
                elif sql[i] == "*" and i + 1 < n and sql[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if sql[i] == "\n":
                        line += 1
                        buf.append("\n")
                    i += 1
            buf.append(" ")
            continue

        if ch == "'":
            if stmt_start_line is None:
                stmt_start_line = line
            in_single_quote = True
            buf.append(ch)
            i += 1
            continue

        if ch == "$":
            match = DOLLAR_TAG_RE.match(sql, i)
            if match:
                if stmt_start_line is None:
                    stmt_start_line = line
                dollar_tag = match.group(0)
                buf.append(dollar_tag)
                i += len(dollar_tag)
                continue

        if ch == ";":
            text = "".join(buf).strip()
            if text:
                statements.append(Statement(text=text, start_line=stmt_start_line or line))
            buf = []
            stmt_start_line = None
            i += 1
            continue

        if not ch.isspace() and stmt_start_line is None:
            stmt_start_line = line
        buf.append(ch)
        if ch == "\n":
            line += 1
        i += 1

    trailing = "".join(buf).strip()
    if trailing:
        statements.append(Statement(text=trailing, start_line=stmt_start_line or line))

    return statements


def _mask_string_literals(sql: str) -> str:
    """Substitui o conteúdo de strings SQL ('...' e $tag$...$tag$) por '' preservando quebras de linha."""
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append("''")
            i += 1
            while i < n:
                if sql[i] == "'" and i + 1 < n and sql[i + 1] == "'":
                    i += 2
                    continue
                if sql[i] == "'":
                    i += 1
                    break
                if sql[i] == "\n":
                    out.append("\n")
                i += 1
            continue
        if ch == "$":
            match = DOLLAR_TAG_RE.match(sql, i)
            if match:
                tag = match.group(0)
                out.append("''")
                i += len(tag)
                end_idx = sql.find(tag, i)
                if end_idx == -1:
                    out.append("\n" * sql[i:].count("\n"))
                    break
                out.append("\n" * sql[i:end_idx].count("\n"))
                i = end_idx + len(tag)
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_top_level_commas(text: str) -> list[str]:
    """Divide cláusulas separadas por vírgula no nível superior (fora de parênteses e aspas duplas)."""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_double_quote = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_double_quote:
            buf.append(ch)
            if ch == '"' and i + 1 < n and text[i + 1] == '"':
                buf.append('"')
                i += 2
                continue
            if ch == '"':
                in_double_quote = False
            i += 1
            continue
        if ch == '"':
            in_double_quote = True
            buf.append(ch)
        elif ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    if buf:
        parts.append("".join(buf))
    return parts


def _extract_balanced_parens_body(text: str, open_paren_idx: int) -> str | None:
    """Retorna o conteúdo entre parênteses balanceados iniciando em `open_paren_idx`."""
    n = len(text)
    if open_paren_idx < 0 or open_paren_idx >= n or text[open_paren_idx] != "(":
        return None
    depth = 0
    in_double_quote = False
    i = open_paren_idx
    while i < n:
        ch = text[i]
        if in_double_quote:
            if ch == '"' and i + 1 < n and text[i + 1] == '"':
                i += 2
                continue
            if ch == '"':
                in_double_quote = False
        elif ch == '"':
            in_double_quote = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1 : i]
        i += 1
    return None


def _has_check_in_constraint(masked_stmt: str, column_name: str) -> bool:
    """Verifica se há `CHECK (... <column_name> IN (...))` na instrução `CREATE TABLE`."""
    in_pattern = re.compile(
        rf'(?:(?<![A-Za-z0-9_])|"){re.escape(column_name)}(?:(?![A-Za-z0-9_])|")\s+IN\s*\(',
        re.IGNORECASE,
    )
    for match in CHECK_CLAUSE_START_RE.finditer(masked_stmt):
        check_body = _extract_balanced_parens_body(masked_stmt, match.end() - 1)
        if check_body is not None and in_pattern.search(check_body):
            return True
    return False


def _is_polymorphic_target_prefix(prefix: str) -> bool:
    """Retorna True para prefixos polimórficos de alvo ou terminados em `able`."""
    return prefix in POLYMORPHIC_TARGET_PREFIXES or (prefix.endswith("able") and len(prefix) > 4)


def _find_unconstrained_polymorphic_refs(
    masked_stmt: str,
    columns: Sequence[str],
) -> list[tuple[str, str]]:
    """Detecta pares `<prefix>_type` + `<prefix>_id`/`<prefix>_uuid` sem `CHECK (... IN (...))`."""
    col_set = set(columns)
    unconstrained: list[tuple[str, str]] = []
    for col in columns:
        if not col.endswith("_type"):
            continue
        prefix = col[:-5]
        if not _is_polymorphic_target_prefix(prefix):
            continue
        ref_col: str | None = None
        if f"{prefix}_id" in col_set:
            ref_col = f"{prefix}_id"
        elif f"{prefix}_uuid" in col_set:
            ref_col = f"{prefix}_uuid"
        if ref_col is None:
            continue
        if not _has_check_in_constraint(masked_stmt, col):
            unconstrained.append((col, ref_col))
    return unconstrained


def _extract_dropped_columns(stmt_text: str) -> list[str]:
    """Extrai nomes de colunas removidas por `ALTER TABLE ... DROP [COLUMN] [IF EXISTS]`."""
    masked = _mask_string_literals(stmt_text)
    header = ALTER_TABLE_HEADER_RE.match(masked)
    if not header:
        return []
    body = masked[header.end() :]
    dropped: list[str] = []
    for raw_action in _split_top_level_commas(body):
        action = raw_action.strip()
        if not action:
            continue
        match = DROP_COLUMN_ACTION_RE.match(action)
        if match:
            col = match.group("col_explicit") or match.group("col_implicit")
            if col:
                cleaned = col[1:-1].replace('""', '"') if col.startswith('"') else col
                dropped.append(cleaned)
    return dropped


def _extract_create_table_columns(stmt_text: str) -> tuple[str, list[str]] | None:
    """Extrai `(table_name, column_names)` de um `CREATE TABLE (...)` (ignora `AS SELECT` / `PARTITION OF`)."""
    masked = _mask_string_literals(stmt_text)
    table_match = CREATE_TABLE_NAME_RE.match(masked)
    if not table_match:
        return None
    table_name = _normalize_index_name(table_match.group("name"))
    idx = table_match.end()
    n = len(masked)
    while idx < n and masked[idx].isspace():
        idx += 1
    if idx >= n or masked[idx] != "(":
        return None

    depth = 0
    in_double_quote = False
    end_idx = -1
    i = idx
    while i < n:
        ch = masked[i]
        if in_double_quote:
            if ch == '"' and i + 1 < n and masked[i + 1] == '"':
                i += 2
                continue
            if ch == '"':
                in_double_quote = False
            i += 1
            continue
        if ch == '"':
            in_double_quote = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                end_idx = i
                break
        i += 1
    if end_idx == -1:
        return None

    body = masked[idx + 1 : end_idx]
    columns: list[str] = []
    for raw_item in _split_top_level_commas(body):
        item = raw_item.strip()
        if not item:
            continue
        ident_match = CREATE_TABLE_ITEM_IDENT_RE.match(item)
        if not ident_match:
            continue
        quoted = ident_match.group("quoted")
        if quoted is not None:
            col_name = quoted[1:-1].replace('""', '"').lower()
        else:
            unquoted = ident_match.group("unquoted")
            if unquoted.upper() in TABLE_CONSTRAINT_KEYWORDS:
                continue
            col_name = unquoted.lower()
        if col_name:
            columns.append(col_name)
    return table_name, columns


@dataclass(frozen=True)
class _RelationalDdlInspection:
    created_tables: list[tuple[str, list[str]]]
    timestamp_without_tz: list[tuple[str, str]]
    fk_missing_on_delete: list[tuple[str, str]]


def _unquote_sql_ident(raw_ident: str) -> str:
    ident = raw_ident.strip()
    if len(ident) >= 2 and ident.startswith('"') and ident.endswith('"'):
        return ident[1:-1].replace('""', '"').lower()
    return ident.lower()


def _is_ast_timestamp_without_tz(type_name: Any) -> bool:
    """Retorna True se o nó `TypeName` representa `TIMESTAMP` sem timezone."""
    if type_name is None:
        return False
    raw_names = getattr(type_name, "names", None) or ()
    names = [str(getattr(n, "sval", "")).lower() for n in raw_names if getattr(n, "sval", None)]
    if not names or names[-1] != "timestamp":
        return False
    return len(names) == 1 or (len(names) == 2 and names[0] == "pg_catalog")


def _ast_fk_constraint_label(constr: Any) -> str:
    conname = getattr(constr, "conname", None)
    if conname:
        return str(conname).lower()
    fk_attrs = getattr(constr, "fk_attrs", None) or ()
    col_names = [str(getattr(a, "sval", "")).lower() for a in fk_attrs if getattr(a, "sval", None)]
    if col_names:
        return ", ".join(col_names)
    return "<unnamed>"


def _ast_fk_has_explicit_on_delete(stmt_bytes: bytes, constr: Any) -> bool:
    """Verifica se um nó `Constraint` (`CONSTR_FOREIGN`) declara `ON DELETE` explicitamente."""
    del_action = getattr(constr, "fk_del_action", None)
    if del_action in {"c", "r", "n", "d"}:
        return True
    if del_action != "a" or _pg_parser is None:
        return False

    loc = getattr(constr, "location", None)
    if not isinstance(loc, int) or loc < 0 or loc >= len(stmt_bytes):
        return False

    tail = stmt_bytes[loc:].decode("utf-8", errors="ignore")
    try:
        tokens = list(_pg_parser.scan(tail))
    except Exception:
        return False

    depth = 0
    seen_references = False
    for idx, tok in enumerate(tokens):
        name = tok.name
        if name == "ASCII_40":  # (
            depth += 1
            continue
        if name == "ASCII_41":  # )
            if depth == 0:
                break
            depth -= 1
            continue
        if depth > 0:
            continue
        if name in {"ASCII_44", "ASCII_59"}:  # , or ;
            break
        if name == "REFERENCES":
            if seen_references:
                break
            seen_references = True
            continue
        if name == "ON" and idx + 1 < len(tokens) and tokens[idx + 1].name == "DELETE_P":
            return True
    return False


def _inspect_relational_ddl_ast(stmt_text: str) -> _RelationalDdlInspection | None:
    """Inspeciona `CREATE TABLE` / `ALTER TABLE` via AST PostgreSQL (`pglast`)."""
    if _pglast is None or _pg_ast is None or _pg_enums is None:
        return None
    if not (CREATE_TABLE_NAME_RE.search(stmt_text) or ALTER_TABLE_RE.search(stmt_text)):
        return _RelationalDdlInspection([], [], [])

    try:
        tree = _pglast.parse_sql(stmt_text)
    except _pglast.Error:
        return None

    stmt_bytes = stmt_text.encode("utf-8")
    created_tables: list[tuple[str, list[str]]] = []
    timestamp_without_tz: list[tuple[str, str]] = []
    fk_missing_on_delete: list[tuple[str, str]] = []

    for raw_stmt in tree:
        node = getattr(raw_stmt, "stmt", None)
        if isinstance(node, _pg_ast.CreateStmt):
            rel = getattr(node, "relation", None)
            table_name = str(getattr(rel, "relname", None) or "<unknown>").lower()
            columns: list[str] = []
            for elt in getattr(node, "tableElts", None) or ():
                if isinstance(elt, _pg_ast.ColumnDef):
                    col_name = str(getattr(elt, "colname", None) or "").lower()
                    if col_name:
                        columns.append(col_name)
                    if _is_ast_timestamp_without_tz(getattr(elt, "typeName", None)):
                        timestamp_without_tz.append((table_name, col_name or "<unnamed>"))
                    for constr in getattr(elt, "constraints", None) or ():
                        if (
                            isinstance(constr, _pg_ast.Constraint)
                            and constr.contype == _pg_enums.ConstrType.CONSTR_FOREIGN
                            and not _ast_fk_has_explicit_on_delete(stmt_bytes, constr)
                        ):
                            fk_label = (
                                str(constr.conname).lower()
                                if getattr(constr, "conname", None)
                                else (col_name or "<unnamed>")
                            )
                            fk_missing_on_delete.append((table_name, fk_label))
                elif (
                    isinstance(elt, _pg_ast.Constraint)
                    and elt.contype == _pg_enums.ConstrType.CONSTR_FOREIGN
                    and not _ast_fk_has_explicit_on_delete(stmt_bytes, elt)
                ):
                    fk_missing_on_delete.append((table_name, _ast_fk_constraint_label(elt)))
            if columns:
                created_tables.append((table_name, columns))
        elif isinstance(node, _pg_ast.AlterTableStmt):
            rel = getattr(node, "relation", None)
            table_name = str(getattr(rel, "relname", None) or "<unknown>").lower()
            for cmd in getattr(node, "cmds", None) or ():
                cmd_def = getattr(cmd, "def_", None)
                if isinstance(cmd_def, _pg_ast.ColumnDef):
                    col_name = str(
                        getattr(cmd_def, "colname", None) or getattr(cmd, "name", None) or ""
                    ).lower()
                    if _is_ast_timestamp_without_tz(getattr(cmd_def, "typeName", None)):
                        timestamp_without_tz.append((table_name, col_name or "<unnamed>"))
                    for constr in getattr(cmd_def, "constraints", None) or ():
                        if (
                            isinstance(constr, _pg_ast.Constraint)
                            and constr.contype == _pg_enums.ConstrType.CONSTR_FOREIGN
                            and not _ast_fk_has_explicit_on_delete(stmt_bytes, constr)
                        ):
                            fk_label = (
                                str(constr.conname).lower()
                                if getattr(constr, "conname", None)
                                else (col_name or "<unnamed>")
                            )
                            fk_missing_on_delete.append((table_name, fk_label))
                elif (
                    isinstance(cmd_def, _pg_ast.Constraint)
                    and cmd_def.contype == _pg_enums.ConstrType.CONSTR_FOREIGN
                    and not _ast_fk_has_explicit_on_delete(stmt_bytes, cmd_def)
                ):
                    fk_missing_on_delete.append((table_name, _ast_fk_constraint_label(cmd_def)))

    return _RelationalDdlInspection(
        created_tables=created_tables,
        timestamp_without_tz=timestamp_without_tz,
        fk_missing_on_delete=fk_missing_on_delete,
    )


def _fallback_fk_label(clause: str, default: str = "<unnamed>") -> str:
    con_match = CONSTRAINT_NAME_RE.search(clause)
    if con_match:
        return _unquote_sql_ident(con_match.group("name"))
    cols_match = FOREIGN_KEY_COLS_RE.search(clause)
    if cols_match:
        cols = [_unquote_sql_ident(c) for c in cols_match.group("cols").split(",") if c.strip()]
        if cols:
            return ", ".join(cols)
    return default


def _inspect_relational_ddl_fallback(masked_stmt: str) -> _RelationalDdlInspection:
    """Fallback determinístico fail-closed quando `pglast` está ausente ou SQL é dinâmico parcial."""
    created_tables: list[tuple[str, list[str]]] = []
    timestamp_without_tz: list[tuple[str, str]] = []
    fk_missing_on_delete: list[tuple[str, str]] = []

    table_match = CREATE_TABLE_NAME_RE.match(masked_stmt)
    if table_match:
        table_name = _normalize_index_name(table_match.group("name"))
        idx = table_match.end()
        n = len(masked_stmt)
        while idx < n and masked_stmt[idx].isspace():
            idx += 1
        if idx < n and masked_stmt[idx] == "(":
            body = _extract_balanced_parens_body(masked_stmt, idx)
            if body is not None:
                columns: list[str] = []
                for raw_item in _split_top_level_commas(body):
                    item = raw_item.strip()
                    if not item:
                        continue
                    ident_match = CREATE_TABLE_ITEM_IDENT_RE.match(item)
                    is_table_constraint = False
                    col_name = ""
                    rest = ""
                    if ident_match:
                        quoted = ident_match.group("quoted")
                        if quoted is not None:
                            col_name = _unquote_sql_ident(quoted)
                            rest = item[ident_match.end() :]
                        else:
                            unquoted = ident_match.group("unquoted")
                            if unquoted.upper() in TABLE_CONSTRAINT_KEYWORDS:
                                is_table_constraint = True
                            else:
                                col_name = unquoted.lower()
                                rest = item[ident_match.end() :]
                    else:
                        is_table_constraint = True

                    if not is_table_constraint and col_name:
                        columns.append(col_name)
                        if COLUMN_TYPE_TIMESTAMP_WITHOUT_TZ_RE.match(rest):
                            timestamp_without_tz.append((table_name, col_name))
                        if REFERENCES_CLAUSE_RE.search(rest) and not ON_DELETE_CLAUSE_RE.search(
                            rest
                        ):
                            fk_missing_on_delete.append(
                                (table_name, _fallback_fk_label(rest, col_name))
                            )
                    elif REFERENCES_CLAUSE_RE.search(item) and not ON_DELETE_CLAUSE_RE.search(item):
                        fk_missing_on_delete.append((table_name, _fallback_fk_label(item)))
                if columns:
                    created_tables.append((table_name, columns))

    alter_header = ALTER_TABLE_HEADER_RE.match(masked_stmt)
    if alter_header:
        alter_name_match = ALTER_TABLE_NAME_RE.match(masked_stmt)
        table_name = (
            _normalize_index_name(alter_name_match.group("name"))
            if alter_name_match
            else "<unknown>"
        )
        body = masked_stmt[alter_header.end() :]
        for raw_action in _split_top_level_commas(body):
            action = raw_action.strip()
            if not action:
                continue
            add_col_match = ALTER_ADD_COLUMN_ACTION_RE.match(action)
            if add_col_match:
                col_name = _unquote_sql_ident(add_col_match.group("col"))
                rest = add_col_match.group("rest")
                if COLUMN_TYPE_TIMESTAMP_WITHOUT_TZ_RE.match(rest):
                    timestamp_without_tz.append((table_name, col_name))
                if REFERENCES_CLAUSE_RE.search(rest) and not ON_DELETE_CLAUSE_RE.search(rest):
                    fk_missing_on_delete.append((table_name, _fallback_fk_label(rest, col_name)))
                continue
            alter_type_match = ALTER_COLUMN_TYPE_ACTION_RE.match(action)
            if alter_type_match:
                col_name = _unquote_sql_ident(alter_type_match.group("col"))
                rest = alter_type_match.group("rest")
                if COLUMN_TYPE_TIMESTAMP_WITHOUT_TZ_RE.match(rest):
                    timestamp_without_tz.append((table_name, col_name))
                continue
            if REFERENCES_CLAUSE_RE.search(action) and not ON_DELETE_CLAUSE_RE.search(action):
                fk_missing_on_delete.append((table_name, _fallback_fk_label(action)))

    return _RelationalDdlInspection(
        created_tables=created_tables,
        timestamp_without_tz=timestamp_without_tz,
        fk_missing_on_delete=fk_missing_on_delete,
    )


def _inspect_relational_ddl(stmt_text: str, masked_stmt: str) -> _RelationalDdlInspection:
    """Inspeciona DDL relacional priorizando AST `pglast` com fallback fail-closed."""
    ast_result = _inspect_relational_ddl_ast(stmt_text)
    if ast_result is not None:
        return ast_result
    return _inspect_relational_ddl_fallback(masked_stmt)


def _has_repeating_sequence(indices: set[int]) -> bool:
    """Retorna True se os índices numéricos formam sequência repetitiva iniciando em 0 ou 1."""
    if len(indices) < 2:
        return False
    min_idx = min(indices)
    if min_idx not in {0, 1}:
        return False
    return (min_idx + 1) in indices


def _find_repeating_column_groups(columns: Sequence[str]) -> list[tuple[str, list[str]]]:
    """Detecta grupos repetitivos de colunas numeradas (violação 1NF, Módulo 04)."""
    grouped: dict[str, list[tuple[int, str]]] = {}
    for col in columns:
        suffix_match = REPEATING_COLUMN_SUFFIX_RE.match(col)
        if suffix_match:
            stem = suffix_match.group("stem").rstrip("_")
            if stem:
                grouped.setdefault(stem, []).append((int(suffix_match.group("num")), col))
                continue
        infix_match = REPEATING_COLUMN_INFIX_RE.match(col)
        if infix_match:
            stem = infix_match.group("stem").rstrip("_")
            suffix = infix_match.group("suffix").lstrip("_")
            if stem and suffix:
                key = f"{stem}_*_{suffix}"
                grouped.setdefault(key, []).append((int(infix_match.group("num")), col))

    violations: list[tuple[str, list[str]]] = []
    for group_key in sorted(grouped):
        entries = grouped[group_key]
        indices = {num for num, _ in entries}
        if _has_repeating_sequence(indices):
            ordered_cols = [col for _, col in sorted(entries, key=lambda pair: (pair[0], pair[1]))]
            violations.append((group_key, ordered_cols))
    return violations


def _find_polymorphic_association_pairs(columns: Sequence[str]) -> list[str]:
    """Detecta prefixos `<prefix>` com par `<prefix>_type` + `<prefix>_id` na mesma tabela."""
    col_set = set(columns)
    prefixes: list[str] = []
    for col in sorted(col_set):
        if col.endswith("_type") and len(col) > len("_type"):
            prefix = col[: -len("_type")]
            if prefix and f"{prefix}_id" in col_set:
                prefixes.append(prefix)
    return prefixes


def _normalize_index_name(raw_name: str) -> str:
    """Normaliza nome de índice PostgreSQL (remove qualificação de schema e aspas)."""
    unqualified = raw_name.strip().split(".")[-1]
    return unqualified.strip().strip('"').lower()


def _extract_created_index_name(stmt_text: str) -> str | None:
    match = CREATE_INDEX_NAME_RE.search(stmt_text)
    if not match:
        return None
    return _normalize_index_name(match.group("name"))


def _extract_created_index_target(stmt_text: str) -> str | None:
    match = CREATE_INDEX_TARGET_RE.search(stmt_text)
    if not match:
        return None
    return _normalize_index_name(match.group("target"))


def _extract_dropped_index_names(stmt_text: str) -> list[str]:
    match = DROP_INDEX_RE.search(stmt_text.strip())
    if not match:
        return []
    names: list[str] = []
    for part in match.group("names").split(","):
        cleaned = _normalize_index_name(part)
        if cleaned:
            names.append(cleaned)
    return names


def _parse_lock_timeout_duration_ms(raw_value: str) -> int | None:
    """Converte literal de duração PostgreSQL em milissegundos positivos (> 0); falha fechado em None."""
    token = raw_value.strip()
    if not token:
        return None
    if token.startswith("'") or token.endswith("'"):
        if len(token) < 2 or not (token.startswith("'") and token.endswith("'")):
            return None
        token = token[1:-1].strip()
        if "'" in token:
            return None
    if not token or token.upper() == "DEFAULT":
        return None

    match = LOCK_TIMEOUT_VALUE_RE.match(token)
    if not match:
        return None

    unit = (match.group("unit") or "ms").lower()
    multiplier = _LOCK_TIMEOUT_UNIT_MS.get(unit)
    if multiplier is None:
        return None

    try:
        ms_value = Decimal(match.group("num")) * multiplier
    except InvalidOperation:
        return None

    ms_int = int(ms_value)
    return ms_int if ms_int > 0 else None


def _parse_positive_lock_timeout(
    stmt_text: str,
    *,
    allow_inline: bool = False,
) -> tuple[int, LockTimeoutScope] | None:
    """Extrai (duração em ms > 0, escopo 'local'|'session') de SET lock_timeout ou set_config."""
    set_match = (
        SET_LOCK_TIMEOUT_INLINE_RE.search(stmt_text)
        if allow_inline
        else SET_LOCK_TIMEOUT_STMT_RE.match(stmt_text)
    )
    if set_match:
        ms = _parse_lock_timeout_duration_ms(set_match.group("value"))
        if ms is None:
            return None
        raw_scope = (set_match.group("scope") or "SESSION").upper()
        scope: LockTimeoutScope = "local" if raw_scope == "LOCAL" else "session"
        return ms, scope

    config_matches = list(SET_CONFIG_LOCK_TIMEOUT_RE.finditer(stmt_text))
    if config_matches:
        last_match = config_matches[-1]
        ms = _parse_lock_timeout_duration_ms(last_match.group("value"))
        if ms is None:
            return None
        is_local_token = last_match.group("is_local").strip().strip("'").lower()
        scope = "local" if is_local_token in {"true", "t"} else "session"
        return ms, scope

    return None


def _parse_positive_lock_timeout_ms(stmt_text: str) -> int | None:
    """Extrai duração estritamente positiva (> 0ms) de SET lock_timeout ou set_config('lock_timeout', ...)."""
    parsed = _parse_positive_lock_timeout(stmt_text)
    return parsed[0] if parsed is not None else None


def _is_transaction_end(stmt_text: str) -> bool:
    """Retorna True se a sentença encerra uma transação PostgreSQL (exceto ROLLBACK TO SAVEPOINT)."""
    if ROLLBACK_TO_SAVEPOINT_RE.match(stmt_text):
        return False
    return bool(TRANSACTION_END_RE.match(stmt_text))


def _is_do_transaction_end(stmt_text: str) -> bool:
    """Retorna True se a sentença interna de DO $$ encerra transação (COMMIT/ROLLBACK, exceto SAVEPOINT)."""
    if ROLLBACK_TO_SAVEPOINT_RE.match(stmt_text):
        return False
    return bool(DO_TRANSACTION_END_RE.match(stmt_text))


def _extract_string_literal_at(text: str, start: int) -> tuple[str, int] | None:
    """Extrai o conteúdo de um literal SQL ('...' ou $tag$...$tag$) a partir de `start`."""
    n = len(text)
    if start >= n:
        return None
    if text[start] == "'":
        buf: list[str] = []
        i = start + 1
        while i < n:
            if text[i] == "'" and i + 1 < n and text[i + 1] == "'":
                buf.append("'")
                i += 2
                continue
            if text[i] == "'":
                return "".join(buf), i + 1
            buf.append(text[i])
            i += 1
        return "".join(buf), n
    if text[start] == "$":
        match = DOLLAR_TAG_RE.match(text, start)
        if not match:
            return None
        tag = match.group(0)
        body_start = start + len(tag)
        end_idx = text.find(tag, body_start)
        if end_idx == -1:
            return text[body_start:], n
        return text[body_start:end_idx], end_idx + len(tag)
    return None


def _extract_do_block_body(stmt_text: str) -> tuple[str, int]:
    """Extrai o corpo de um bloco `DO $$...$$` (ou `DO '...'`) e seu deslocamento de linha."""
    i = 0
    n = len(stmt_text)
    while i < n:
        ch = stmt_text[i]
        if ch == "'":
            extracted = _extract_string_literal_at(stmt_text, i)
            if extracted is not None:
                return extracted[0], stmt_text[: i + 1].count("\n")
        elif ch == "$":
            match = DOLLAR_TAG_RE.match(stmt_text, i)
            if match:
                tag = match.group(0)
                body_start = i + len(tag)
                end_idx = stmt_text.find(tag, body_start)
                body = stmt_text[body_start:] if end_idx == -1 else stmt_text[body_start:end_idx]
                return body, stmt_text[:body_start].count("\n")
        i += 1
    return stmt_text, 0


def _parse_concat_sql_expression(expr: str) -> str | None:
    """Reconstrói uma expressão SQL concatenada com `||`, preservando literais e marcando partes dinâmicas."""
    parts: list[str] = []
    has_literal = False
    i = 0
    n = len(expr)
    depth = 0
    token_buf: list[str] = []

    def _flush_token() -> None:
        raw = "".join(token_buf).strip()
        token_buf.clear()
        if raw:
            parts.append(" __dyn__ ")

    while i < n:
        ch = expr[i]
        if depth == 0 and (ch == "'" or (ch == "$" and DOLLAR_TAG_RE.match(expr, i))):
            extracted = _extract_string_literal_at(expr, i)
            if extracted is not None:
                _flush_token()
                parts.append(extracted[0])
                has_literal = True
                i = extracted[1]
                continue
        if ch == "'" or (ch == "$" and DOLLAR_TAG_RE.match(expr, i)):
            extracted = _extract_string_literal_at(expr, i)
            if extracted is not None:
                token_buf.append(expr[i : extracted[1]])
                i = extracted[1]
                continue
        if ch == "(":
            depth += 1
            token_buf.append(ch)
            i += 1
            continue
        if ch == ")":
            if depth == 0:
                break
            depth -= 1
            token_buf.append(ch)
            i += 1
            continue
        if depth == 0 and ch == "|" and i + 1 < n and expr[i + 1] == "|":
            _flush_token()
            i += 2
            continue
        if depth == 0 and ch.isalpha():
            kw_match = re.match(r"(?:INTO|USING)\b", expr[i:], re.IGNORECASE)
            if kw_match and (i == 0 or not (expr[i - 1].isalnum() or expr[i - 1] == "_")):
                break
        token_buf.append(ch)
        i += 1

    _flush_token()
    if not has_literal:
        return None
    return "".join(parts)


def _extract_first_call_arg(text: str, open_paren_idx: int) -> str:
    """Extrai o primeiro argumento de uma chamada SQL `func(arg1, ...)` a partir do `(`."""
    i = open_paren_idx + 1
    n = len(text)
    depth = 0
    start = i
    while i < n:
        ch = text[i]
        if ch == "'" or (ch == "$" and DOLLAR_TAG_RE.match(text, i)):
            extracted = _extract_string_literal_at(text, i)
            if extracted is not None:
                i = extracted[1]
                continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                return text[start:i]
            depth -= 1
        elif ch == "," and depth == 0:
            return text[start:i]
        i += 1
    return text[start:]


def _extract_execute_sql_fragments(stmt_text: str) -> list[str]:
    """Extrai fragmentos SQL de chamadas `EXECUTE` (literal, `format(...)` ou concatenação `||`)."""
    fragments: list[str] = []
    i = 0
    n = len(stmt_text)
    while i < n:
        ch = stmt_text[i]
        if ch == "'" or (ch == "$" and DOLLAR_TAG_RE.match(stmt_text, i)):
            extracted = _extract_string_literal_at(stmt_text, i)
            if extracted is not None:
                i = extracted[1]
                continue
        if ch in ("E", "e") and (
            i == 0 or not (stmt_text[i - 1].isalnum() or stmt_text[i - 1] == "_")
        ):
            exec_match = DO_EXECUTE_RE.match(stmt_text, i)
            if exec_match:
                rest = stmt_text[exec_match.end() :]
                fmt_match = DO_FORMAT_CALL_RE.match(rest)
                if fmt_match:
                    first_arg = _extract_first_call_arg(rest, fmt_match.end() - 1)
                    reconstructed = _parse_concat_sql_expression(first_arg)
                    if reconstructed:
                        fragments.append(FORMAT_SPECIFIER_RE.sub("__format_arg__", reconstructed))
                else:
                    reconstructed = _parse_concat_sql_expression(rest)
                    if reconstructed:
                        fragments.append(reconstructed)
                break
        i += 1
    return fragments


def _strip_plpgsql_control_prefix(stmt_text: str) -> str:
    """Remove prefixos de controle PL/pgSQL (`BEGIN`, `IF ... THEN`, `LOOP`, etc.) do início de uma sentença."""
    current = stmt_text.strip()
    while current:
        for pattern in PLPGSQL_PREFIX_PATTERNS:
            match = pattern.match(current)
            if match:
                current = current[match.end() :].lstrip()
                break
        else:
            break
    return current


def _audit_statement_rules(
    *,
    filename: str,
    line: int,
    stmt_text: str,
    allowed: set[str],
    findings: list[LintFinding],
    exempt_index_tables: set[str] | None = None,
    in_do_block: bool = False,
) -> None:
    """Audita regras de DDL/DML bloqueantes em uma sentença SQL (nível superior ou interna a `DO $$`)."""
    masked = _mask_string_literals(stmt_text)

    if (
        RULE_NON_CONCURRENT_INDEX not in allowed
        and CREATE_INDEX_RE.search(masked)
        and not CREATE_INDEX_CONCURRENTLY_RE.search(masked)
    ):
        target_table = _extract_created_index_target(masked)
        if not (exempt_index_tables and target_table and target_table in exempt_index_tables):
            findings.append(
                LintFinding(
                    file=filename,
                    line=line,
                    rule=RULE_NON_CONCURRENT_INDEX,
                    message=(
                        "CREATE [UNIQUE] INDEX sem CONCURRENTLY adquire SHARE lock e bloqueia "
                        "escritas; use CREATE [UNIQUE] INDEX CONCURRENTLY."
                    ),
                )
            )

    if (
        RULE_NON_CONCURRENT_DROP_INDEX not in allowed
        and DROP_INDEX_STMT_RE.search(masked)
        and not DROP_INDEX_CONCURRENTLY_RE.search(masked)
    ):
        findings.append(
            LintFinding(
                file=filename,
                line=line,
                rule=RULE_NON_CONCURRENT_DROP_INDEX,
                message=(
                    "DROP INDEX sem CONCURRENTLY adquire ACCESS EXCLUSIVE lock e bloqueia "
                    "leituras/escritas; use DROP INDEX CONCURRENTLY."
                ),
            )
        )

    if (
        RULE_BLOCKING_ADD_CONSTRAINT not in allowed
        and ALTER_TABLE_RE.search(masked)
        and ADD_CONSTRAINT_RE.search(masked)
        and not NOT_VALID_RE.search(masked)
    ):
        findings.append(
            LintFinding(
                file=filename,
                line=line,
                rule=RULE_BLOCKING_ADD_CONSTRAINT,
                message=(
                    "ALTER TABLE ... ADD CONSTRAINT sem NOT VALID exige varredura com "
                    "ACCESS EXCLUSIVE; adicione NOT VALID e valide em etapa separada."
                ),
            )
        )

    if (
        RULE_UNSAFE_ADD_NOT_NULL not in allowed
        and ALTER_TABLE_RE.search(masked)
        and ADD_COLUMN_NOT_NULL_RE.search(masked)
    ):
        for match in ADD_COLUMN_NOT_NULL_RE.finditer(masked):
            if not DEFAULT_CLAUSE_RE.search(match.group(0)):
                findings.append(
                    LintFinding(
                        file=filename,
                        line=line,
                        rule=RULE_UNSAFE_ADD_NOT_NULL,
                        message=(
                            "`ADD COLUMN ... NOT NULL` sem `DEFAULT` falha em tabelas não vazias "
                            "ou exige rewrite; adicione nullable ou com `DEFAULT` seguro."
                        ),
                    )
                )

    if (
        RULE_BLOCKING_SET_NOT_NULL not in allowed
        and ALTER_TABLE_RE.search(masked)
        and SET_NOT_NULL_RE.search(masked)
    ):
        findings.append(
            LintFinding(
                file=filename,
                line=line,
                rule=RULE_BLOCKING_SET_NOT_NULL,
                message=(
                    "`ALTER TABLE ... ALTER [COLUMN] ... SET NOT NULL` adquire ACCESS EXCLUSIVE "
                    "e realiza varredura completa da tabela; use CHECK (...) NOT VALID seguido "
                    "de VALIDATE CONSTRAINT."
                ),
            )
        )

    if (
        RULE_BLOCKING_ALTER_COLUMN_TYPE not in allowed
        and ALTER_TABLE_RE.search(masked)
        and ALTER_COLUMN_TYPE_RE.search(masked)
    ):
        findings.append(
            LintFinding(
                file=filename,
                line=line,
                rule=RULE_BLOCKING_ALTER_COLUMN_TYPE,
                message=(
                    "`ALTER TABLE ... ALTER [COLUMN] ... [SET DATA] TYPE` adquire ACCESS "
                    "EXCLUSIVE e pode reescrever a tabela; aplique expand-and-contract com "
                    "nova coluna e backfill em lotes."
                ),
            )
        )

    if RULE_UNSAFE_DROP_COLUMN not in allowed and ALTER_TABLE_RE.search(masked):
        scope_suffix = " em bloco DO $$" if in_do_block else ""
        for dropped_col in _extract_dropped_columns(masked):
            findings.append(
                LintFinding(
                    file=filename,
                    line=line,
                    rule=RULE_UNSAFE_DROP_COLUMN,
                    message=(
                        f"`ALTER TABLE ... DROP [COLUMN]` na coluna `{dropped_col}`{scope_suffix} exige "
                        "evidência explícita de fase contract do ciclo expand-and-contract "
                        "(adicione `-- zero-downtime-allow: UNSAFE_DROP_COLUMN "
                        "(<justificativa da fase contract/expand>)` após remover todas as "
                        "referências ativas na aplicação)."
                    ),
                )
            )

    if (
        RULE_UNPAGINATED_UPDATE not in allowed
        and TOP_LEVEL_DML_RE.search(masked)
        and not PAGINATION_GUARD_RE.search(masked)
    ):
        findings.append(
            LintFinding(
                file=filename,
                line=line,
                rule=RULE_UNPAGINATED_UPDATE,
                message=(
                    "UPDATE/DELETE em nível superior sem paginação (`LIMIT` / lote por `ctid`) "
                    "pode reter locks longos e saturar WAL/bloat em produção."
                ),
            )
        )

    if (
        RULE_REPEATING_COLUMN_GROUP not in allowed
        or RULE_POLYMORPHIC_ASSOCIATION_FORBIDDEN not in allowed
        or RULE_UNCONSTRAINED_POLYMORPHIC_REF not in allowed
        or RULE_TIMESTAMP_WITHOUT_TZ not in allowed
        or RULE_FK_MISSING_ON_DELETE not in allowed
    ):
        relational_inspection = _inspect_relational_ddl(stmt_text, masked)
        for table_name, columns in relational_inspection.created_tables:
            if RULE_REPEATING_COLUMN_GROUP not in allowed:
                for group_key, group_cols in _find_repeating_column_groups(columns):
                    cols_display = ", ".join(f"`{col}`" for col in group_cols)
                    findings.append(
                        LintFinding(
                            file=filename,
                            line=line,
                            rule=RULE_REPEATING_COLUMN_GROUP,
                            message=(
                                f"Tabela `{table_name}` declara grupo repetitivo de colunas "
                                f"numeradas ({cols_display}, prefixo `{group_key}`), violando 1NF "
                                "(Módulo 04); normalize em tabela filha 1:N com chave estrangeira "
                                "ou declare opt-out explícito via `-- zero-downtime-allow: "
                                "REPEATING_COLUMN_GROUP (<justificativa>)`."
                            ),
                        )
                    )
            if RULE_POLYMORPHIC_ASSOCIATION_FORBIDDEN not in allowed:
                for prefix in _find_polymorphic_association_pairs(columns):
                    findings.append(
                        LintFinding(
                            file=filename,
                            line=line,
                            rule=RULE_POLYMORPHIC_ASSOCIATION_FORBIDDEN,
                            message=(
                                f"Tabela `{table_name}` declara par polimórfico "
                                f"`{prefix}_type` + `{prefix}_id`, proibido mesmo com "
                                f"`CHECK ({prefix}_type IN (...))` por impedir chaves estrangeiras "
                                "nativas (`REFERENCES`); utilize Exclusive Arc (colunas FK "
                                "nullable distintas + `CHECK (num_nonnulls(...) = 1)`) ou declare "
                                "opt-out documentado via `-- zero-downtime-allow: "
                                "POLYMORPHIC_ASSOCIATION_FORBIDDEN (<justificativa>)`."
                            ),
                        )
                    )
            if RULE_UNCONSTRAINED_POLYMORPHIC_REF not in allowed:
                for type_col, ref_col in _find_unconstrained_polymorphic_refs(masked, columns):
                    findings.append(
                        LintFinding(
                            file=filename,
                            line=line,
                            rule=RULE_UNCONSTRAINED_POLYMORPHIC_REF,
                            message=(
                                f"Tabela `{table_name}` declara associação polimórfica sem "
                                f"restrição (`{type_col}` + `{ref_col}`); prefira o padrão "
                                "Exclusive Arc (FKs nullable + `CHECK (num_nonnulls(...) = 1)`) "
                                f"ou adicione discriminador `CHECK ({type_col} IN (...))`."
                            ),
                        )
                    )
        if RULE_TIMESTAMP_WITHOUT_TZ not in allowed:
            for table_name, col_name in relational_inspection.timestamp_without_tz:
                findings.append(
                    LintFinding(
                        file=filename,
                        line=line,
                        rule=RULE_TIMESTAMP_WITHOUT_TZ,
                        message=(
                            f"Coluna `{table_name}.{col_name}` usa `TIMESTAMP` sem fuso horário "
                            "(`TIMESTAMP WITHOUT TIME ZONE`); utilize `TIMESTAMPTZ` "
                            "(`TIMESTAMP WITH TIME ZONE`) para evitar ambiguidade de fuso e "
                            "horário de verão, ou declare opt-out via "
                            "`-- zero-downtime-allow: TIMESTAMP_WITHOUT_TZ (<justificativa>)`."
                        ),
                    )
                )
        if RULE_FK_MISSING_ON_DELETE not in allowed:
            for table_name, fk_label in relational_inspection.fk_missing_on_delete:
                findings.append(
                    LintFinding(
                        file=filename,
                        line=line,
                        rule=RULE_FK_MISSING_ON_DELETE,
                        message=(
                            f"Chave estrangeira `{table_name}.{fk_label}` (`REFERENCES`) não "
                            "declara ação `ON DELETE` explícita (`CASCADE`, `RESTRICT`, "
                            "`SET NULL`, `SET DEFAULT` ou `NO ACTION`); especifique a política "
                            "referencial ou declare opt-out via "
                            "`-- zero-downtime-allow: FK_MISSING_ON_DELETE (<justificativa>)`."
                        ),
                    )
                )


def _update_do_lock_timeout_state(
    stmt_text: str,
    lock_timeout_scope: LockTimeoutScope,
    reported_missing_lock_timeout: bool,
) -> tuple[LockTimeoutScope, bool]:
    """Atualiza o estado local de `lock_timeout` para uma sentença interna de bloco `DO $$`."""
    normalized = _strip_plpgsql_control_prefix(stmt_text)
    if _is_do_transaction_end(normalized):
        if lock_timeout_scope == "local":
            return "none", False
        return lock_timeout_scope, reported_missing_lock_timeout
    parsed = _parse_positive_lock_timeout(normalized, allow_inline=True)
    if parsed is not None and parsed[0] > 0:
        return parsed[1], False
    masked = _mask_string_literals(normalized)
    if (
        INLINE_RESET_LOCK_TIMEOUT_RE.search(masked)
        or SET_LOCK_TIMEOUT_INLINE_RE.search(masked)
        or SET_LOCK_TIMEOUT_RE.search(masked)
    ):
        return "none", False
    return lock_timeout_scope, reported_missing_lock_timeout


def _audit_do_block(
    *,
    filename: str,
    stmt: Statement,
    lock_timeout_scope: LockTimeoutScope,
    reported_missing_lock_timeout: bool,
    allowed: set[str],
    findings: list[LintFinding],
) -> tuple[LockTimeoutScope, bool]:
    """Audita `lock_timeout` e regras de DDL/DML (diretas ou via `EXECUTE`) dentro de blocos `DO $$`."""
    do_body, body_line_offset = _extract_do_block_body(stmt.text)
    do_lock_timeout_scope: LockTimeoutScope = lock_timeout_scope
    do_created_tables: set[str] = set()

    for inner_stmt in _strip_comments_and_split_statements(do_body):
        inner_line = stmt.start_line + body_line_offset + inner_stmt.start_line - 1
        inner_text = inner_stmt.text

        do_lock_timeout_scope, reported_missing_lock_timeout = _update_do_lock_timeout_state(
            inner_text,
            do_lock_timeout_scope,
            reported_missing_lock_timeout,
        )

        candidates: list[str] = []
        masked_inner = _strip_plpgsql_control_prefix(_mask_string_literals(inner_text))
        if masked_inner and not CREATE_ROUTINE_RE.search(masked_inner):
            candidates.append(masked_inner)

        for exec_sql in _extract_execute_sql_fragments(inner_text):
            for exec_stmt in _strip_comments_and_split_statements(exec_sql):
                exec_text = exec_stmt.text
                do_lock_timeout_scope, reported_missing_lock_timeout = (
                    _update_do_lock_timeout_state(
                        exec_text,
                        do_lock_timeout_scope,
                        reported_missing_lock_timeout,
                    )
                )
                if CREATE_ROUTINE_RE.search(exec_text):
                    continue
                candidates.append(_mask_string_literals(exec_text))

        for candidate_sql in candidates:
            created_table_match = CREATE_TABLE_NAME_RE.search(candidate_sql)
            if created_table_match:
                do_created_tables.add(_normalize_index_name(created_table_match.group("name")))

            if (
                DDL_STATEMENT_RE.search(candidate_sql)
                and do_lock_timeout_scope == "none"
                and not reported_missing_lock_timeout
                and RULE_MISSING_LOCK_TIMEOUT not in allowed
            ):
                findings.append(
                    LintFinding(
                        file=filename,
                        line=inner_line,
                        rule=RULE_MISSING_LOCK_TIMEOUT,
                        message=(
                            "Migração executa DDL em bloco DO $$ sem 'SET [LOCAL|SESSION] lock_timeout' ou "
                            "set_config('lock_timeout', ...) ativo com valor positivo (> 0ms) "
                            "antes da sentença, podendo bloquear tráfego em produção."
                        ),
                    )
                )
                reported_missing_lock_timeout = True

            _audit_statement_rules(
                filename=filename,
                line=inner_line,
                stmt_text=candidate_sql,
                allowed=allowed,
                findings=findings,
                exempt_index_tables=do_created_tables,
                in_do_block=True,
            )
    return do_lock_timeout_scope, reported_missing_lock_timeout


def _update_active_indexes(
    filename: str,
    raw_sql: str,
    active_indexes: dict[str, str],
) -> None:
    """Atualiza o mapa de índices ativos com base nas sentenças DDL de uma migração."""
    for stmt in _strip_comments_and_split_statements(raw_sql):
        text = stmt.text
        if CREATE_ROUTINE_RE.search(text) or DO_BLOCK_RE.search(text):
            continue
        created = _extract_created_index_name(text)
        if created:
            active_indexes.setdefault(created, filename)
        for dropped in _extract_dropped_index_names(text):
            active_indexes.pop(dropped, None)


def lint_migration_text(
    filename: str,
    raw_sql: str,
    *,
    prior_indexes: dict[str, str] | None = None,
) -> list[LintFinding]:
    """Audita o conteúdo SQL de uma única migração contra regras zero-downtime."""
    filename = unicodedata.normalize("NFC", filename)
    raw_sql = unicodedata.normalize("NFC", raw_sql)
    statements = _strip_comments_and_split_statements(raw_sql)
    allowed, pragma_findings = _parse_allow_pragmas(filename, raw_sql)
    findings: list[LintFinding] = list(pragma_findings)
    active_indexes: dict[str, str] = dict(prior_indexes) if prior_indexes is not None else {}

    lock_timeout_scope: LockTimeoutScope = "none"
    reported_missing_lock_timeout = False

    created_mvs: dict[str, int] = {}
    unique_index_targets: set[str] = set()
    is_cloud_billing_migration = "deploy/cloud/migrations" in filename

    for stmt in statements:
        text = stmt.text

        # Definições de funções/procedimentos/triggers não são DDL/DML simples de topo.
        if CREATE_ROUTINE_RE.search(text):
            continue

        # Blocos DO $$...$$ são auditados para escopo de lock_timeout e regras de DDL/DML (direto ou via EXECUTE).
        if DO_BLOCK_RE.search(text):
            lock_timeout_scope, reported_missing_lock_timeout = _audit_do_block(
                filename=filename,
                stmt=stmt,
                lock_timeout_scope=lock_timeout_scope,
                reported_missing_lock_timeout=reported_missing_lock_timeout,
                allowed=allowed,
                findings=findings,
            )
            continue

        if _is_transaction_end(text):
            if lock_timeout_scope == "local":
                lock_timeout_scope = "none"
                reported_missing_lock_timeout = False
            continue

        parsed_lock_timeout = _parse_positive_lock_timeout(text)
        if parsed_lock_timeout is not None and parsed_lock_timeout[0] > 0:
            lock_timeout_scope = parsed_lock_timeout[1]
            reported_missing_lock_timeout = False
        elif RESET_LOCK_TIMEOUT_RE.search(text) or SET_LOCK_TIMEOUT_RE.search(text):
            lock_timeout_scope = "none"
            reported_missing_lock_timeout = False

        if (
            DDL_STATEMENT_RE.search(text)
            and lock_timeout_scope == "none"
            and not reported_missing_lock_timeout
            and RULE_MISSING_LOCK_TIMEOUT not in allowed
        ):
            findings.append(
                LintFinding(
                    file=filename,
                    line=stmt.start_line,
                    rule=RULE_MISSING_LOCK_TIMEOUT,
                    message=(
                        "Migração executa DDL sem 'SET [LOCAL|SESSION] lock_timeout' ou "
                        "set_config('lock_timeout', ...) ativo com valor positivo (> 0ms) "
                        "antes da sentença, podendo bloquear tráfego em produção."
                    ),
                )
            )
            reported_missing_lock_timeout = True

        mv_match = CREATE_MV_NAME_RE.search(text)
        if mv_match:
            mv_name = _normalize_index_name(mv_match.group("name"))
            created_mvs[mv_name] = stmt.start_line

        uniq_target_match = CREATE_UNIQUE_INDEX_TARGET_RE.search(text)
        if uniq_target_match:
            unique_index_targets.add(_normalize_index_name(uniq_target_match.group("target")))

        if RULE_FINANCIAL_FLOAT_TYPE not in allowed:
            table_match = CREATE_TABLE_NAME_RE.search(text) or ALTER_TABLE_NAME_RE.search(text)
            if table_match:
                table_name = _normalize_index_name(table_match.group("name"))
                if is_cloud_billing_migration or FINANCIAL_TABLE_NAME_RE.search(table_name):
                    masked_stmt = _mask_string_literals(text)
                    float_match = FINANCIAL_FLOAT_TYPE_RE.search(masked_stmt)
                    if float_match:
                        findings.append(
                            LintFinding(
                                file=filename,
                                line=stmt.start_line,
                                rule=RULE_FINANCIAL_FLOAT_TYPE,
                                message=(
                                    f"Tabela financeira `{table_name}` declara tipo de ponto flutuante "
                                    f"`{float_match.group(0)}`; use valores inteiros em centavos (`bigint`)."
                                ),
                            )
                        )

        if RULE_UUID_V4_DEFAULT not in allowed and (
            CREATE_TABLE_NAME_RE.search(text) or ALTER_TABLE_RE.search(text)
        ):
            masked_stmt = _mask_string_literals(text)
            uuid_v4_match = UUID_V4_DEFAULT_RE.search(masked_stmt)
            if uuid_v4_match:
                findings.append(
                    LintFinding(
                        file=filename,
                        line=stmt.start_line,
                        rule=RULE_UUID_V4_DEFAULT,
                        message=(
                            f"Coluna declara `{uuid_v4_match.group(0)}` (UUIDv4 aleatório), "
                            "que fragmenta índices B-Tree; utilize `DEFAULT arkhe_uuidv7()`."
                        ),
                    )
                )

        created_index = _extract_created_index_name(text)
        if created_index is not None:
            previous_origin = active_indexes.get(created_index)
            if previous_origin is not None and RULE_DUPLICATE_INDEX_DEFINITION not in allowed:
                findings.append(
                    LintFinding(
                        file=filename,
                        line=stmt.start_line,
                        rule=RULE_DUPLICATE_INDEX_DEFINITION,
                        message=(
                            f"Índice `{created_index}` já está ativo (definido anteriormente em "
                            f"`{previous_origin}`); remova a declaração duplicada ou execute "
                            f"`DROP INDEX CONCURRENTLY` antes de recriá-lo."
                        ),
                    )
                )
            else:
                active_indexes[created_index] = filename

        for dropped_index in _extract_dropped_index_names(text):
            active_indexes.pop(dropped_index, None)

        _audit_statement_rules(
            filename=filename,
            line=stmt.start_line,
            stmt_text=text,
            allowed=allowed,
            findings=findings,
        )

    if RULE_MV_MISSING_UNIQUE_INDEX not in allowed:
        for mv_name, mv_line in created_mvs.items():
            if mv_name not in unique_index_targets:
                findings.append(
                    LintFinding(
                        file=filename,
                        line=mv_line,
                        rule=RULE_MV_MISSING_UNIQUE_INDEX,
                        message=(
                            f"Materialized View `{mv_name}` não possui `CREATE UNIQUE INDEX` "
                            "obrigatório para `REFRESH MATERIALIZED VIEW CONCURRENTLY` (ADR-026)."
                        ),
                    )
                )

    return findings


def lint_sql_content(rel_path: str, sql: str) -> list[LintFinding]:
    """Alias compatível para auditoria de conteúdo SQL por caminho relativo."""
    return lint_migration_text(rel_path, sql)


def lint_migrations_dir(
    migrations_dir: Path,
    *,
    use_baseline: bool = True,
    frozen_baseline: frozenset[str] = FROZEN_LEGACY_MIGRATIONS,
) -> list[LintFinding]:
    """Audita todos os arquivos `.sql` em `migrations_dir`."""
    if not migrations_dir.is_dir():
        raise FileNotFoundError(f"Diretório de migrações ausente: {migrations_dir}")

    findings: list[LintFinding] = []
    active_indexes: dict[str, str] = {}
    for sql_file in sorted(migrations_dir.glob("*.sql")):
        content = sql_file.read_text(encoding="utf-8")
        if use_baseline and sql_file.name in frozen_baseline:
            _update_active_indexes(sql_file.name, content, active_indexes)
            continue
        findings.extend(lint_migration_text(sql_file.name, content, prior_indexes=active_indexes))
        _update_active_indexes(sql_file.name, content, active_indexes)
    return findings


def _strip_rust_block_comments(content: str) -> str:
    """Remove comentários de bloco Rust (`/* ... */`) preservando quebras de linha."""
    out: list[str] = []
    i = 0
    n = len(content)
    depth = 0
    in_string = False
    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""
        if depth == 0:
            if in_string:
                out.append(ch)
                if ch == "\\" and i + 1 < n:
                    out.append(nxt)
                    i += 2
                    continue
                if ch == '"':
                    in_string = False
                i += 1
                continue
            if ch == '"':
                in_string = True
                out.append(ch)
                i += 1
                continue
            if ch == "/" and nxt == "/":
                end = content.find("\n", i)
                if end == -1:
                    out.append(content[i:])
                    break
                out.append(content[i:end])
                i = end
                continue
            if ch == "/" and nxt == "*":
                depth = 1
                out.append("  ")
                i += 2
                continue
            out.append(ch)
            i += 1
        else:
            if ch == "/" and nxt == "*":
                depth += 1
                out.append("  ")
                i += 2
                continue
            if ch == "*" and nxt == "/":
                depth -= 1
                out.append("  ")
                i += 2
                continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
    return "".join(out)


def _split_rust_line_code_and_comment(line: str) -> tuple[str, str]:
    """Separa código Rust (com literais de string mascarados) e comentário `//` da linha."""
    code_chars: list[str] = []
    in_string = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if in_string:
            if ch == "\\" and i + 1 < n:
                code_chars.append("  ")
                i += 2
                continue
            if ch == '"':
                in_string = False
                code_chars.append('"')
            else:
                code_chars.append(" ")
            i += 1
            continue
        if ch == '"':
            in_string = True
            code_chars.append('"')
            i += 1
            continue
        if ch == "/" and nxt == "/":
            return "".join(code_chars), line[i:]
        code_chars.append(ch)
        i += 1
    return "".join(code_chars), ""


def _has_rust_uuidv4_security_token_allow(comment: str) -> bool:
    match = RUST_UUID_V4_ALLOW_RE.search(comment)
    return bool(match and match.group("reason").strip())


def lint_rust_uuid_v4_text(filename: str, content: str) -> list[LintFinding]:
    """Verifica usos de `Uuid::new_v4()` em código Rust sem pragma de token de segurança."""
    stripped = _strip_rust_block_comments(content)
    lines = stripped.splitlines()
    findings: list[LintFinding] = []

    for idx, line in enumerate(lines):
        code, inline_comment = _split_rust_line_code_and_comment(line)
        if not RUST_UUID_V4_CALL_RE.search(code):
            continue

        allowed = _has_rust_uuidv4_security_token_allow(inline_comment)
        if not allowed:
            prev = idx - 1
            while prev >= 0:
                prev_code, prev_comment = _split_rust_line_code_and_comment(lines[prev])
                if prev_code.strip():
                    break
                if prev_comment:
                    if _has_rust_uuidv4_security_token_allow(prev_comment):
                        allowed = True
                        break
                    prev -= 1
                    continue
                break

        if not allowed:
            findings.append(
                LintFinding(
                    file=filename,
                    line=idx + 1,
                    rule=RULE_RUST_UUID_V4_UNJUSTIFIED,
                    message=(
                        "`Uuid::new_v4()` em módulo de persistência exige migração para "
                        "`Uuid::now_v7()` (PKs B-Tree) ou justificativa explícita de token de "
                        "segurança (`// uuidv4-allow: security-token (<justificativa>)`)."
                    ),
                )
            )
    return findings


def lint_rust_uuid_v4_dirs(
    repo_root: Path,
    rust_dirs: Sequence[str] = DEFAULT_RUST_PERSISTENCE_DIRS,
) -> tuple[list[str], list[LintFinding]]:
    """Audita arquivos `.rs` em diretórios de persistência contra `Uuid::new_v4()` não justificado."""
    checked_files: list[str] = []
    findings: list[LintFinding] = []
    for rel_dir in rust_dirs:
        candidate = Path(rel_dir)
        dir_path = candidate if candidate.is_absolute() else (repo_root / candidate)
        if not dir_path.is_dir():
            try:
                display_dir = dir_path.relative_to(repo_root).as_posix()
            except ValueError:
                display_dir = str(rel_dir)
            findings.append(
                LintFinding(
                    file=unicodedata.normalize("NFC", display_dir),
                    line=0,
                    rule=RULE_MISSING_PERSISTENCE_DIR,
                    message=(
                        f"Diretório de persistência Rust ausente ou inacessível: '{rel_dir}' "
                        f"(resolvido para '{dir_path}')."
                    ),
                )
            )
            continue
        for rs_file in sorted(dir_path.rglob("*.rs")):
            try:
                rel_path = rs_file.relative_to(repo_root).as_posix()
            except ValueError:
                rel_path = rs_file.name
            checked_files.append(rel_path)
            findings.extend(lint_rust_uuid_v4_text(rel_path, rs_file.read_text(encoding="utf-8")))
    return checked_files, findings


def run_lint(
    repo_root: Path,
    migration_dirs: Sequence[str] = DEFAULT_MIGRATION_DIRS,
    allowlist: frozenset[str] = HISTORICAL_MIGRATIONS_ALLOWLIST,
    *,
    check_rust_uuid_v4: bool = False,
    rust_persistence_dirs: Sequence[str] = DEFAULT_RUST_PERSISTENCE_DIRS,
    require_ast: bool = False,
) -> LintReport:
    """Executa o linter sobre todos os arquivos `.sql` dos diretórios configurados."""
    active_backend = sql_ast_backend()
    if require_ast and active_backend != "pglast":
        return LintReport(
            schema_version=SCHEMA_VERSION,
            status="failed",
            checked_files=[],
            allowlisted_files=[],
            violations=[
                LintFinding(
                    file="scripts/check_sql_migrations_zero_downtime.py",
                    line=0,
                    rule=RULE_SQL_AST_BACKEND_REQUIRED,
                    message=(
                        "Backend AST PostgreSQL (`pglast`) obrigatório (--require-ast ou "
                        f"{ENV_REQUIRE_SQL_AST}=1), mas não está instalado; degradação "
                        "silenciosa para fallback bloqueada (fail-closed). Instale o extra "
                        "`sql-ast` (`pglast>=7.0`)."
                    ),
                )
            ],
            ast_backend=active_backend,
        )

    checked_files: list[str] = []
    allowlisted_files: list[str] = []
    violations: list[LintFinding] = []

    for rel_dir in migration_dirs:
        candidate = Path(rel_dir)
        dir_path = candidate if candidate.is_absolute() else (repo_root / candidate)
        if not dir_path.is_dir():
            try:
                display_dir = dir_path.relative_to(repo_root).as_posix()
            except ValueError:
                display_dir = str(rel_dir)
            violations.append(
                LintFinding(
                    file=unicodedata.normalize("NFC", display_dir),
                    line=0,
                    rule=RULE_MISSING_MIGRATIONS_DIR,
                    message=(
                        f"Diretório de migrações ausente ou inacessível: '{rel_dir}' "
                        f"(resolvido para '{dir_path}')."
                    ),
                )
            )
            continue
        active_indexes: dict[str, str] = {}
        for sql_file in sorted(dir_path.glob("*.sql")):
            try:
                rel_path = sql_file.relative_to(repo_root).as_posix()
            except ValueError:
                rel_path = sql_file.name
            content = sql_file.read_text(encoding="utf-8")
            if rel_path in allowlist or sql_file.name in allowlist:
                allowlisted_files.append(rel_path)
                _update_active_indexes(rel_path, content, active_indexes)
                continue
            checked_files.append(rel_path)
            violations.extend(lint_migration_text(rel_path, content, prior_indexes=active_indexes))
            _update_active_indexes(rel_path, content, active_indexes)

    if check_rust_uuid_v4:
        rust_checked, rust_findings = lint_rust_uuid_v4_dirs(repo_root, rust_persistence_dirs)
        checked_files.extend(rust_checked)
        violations.extend(rust_findings)

    status = "ok" if not violations else "failed"
    return LintReport(
        schema_version=SCHEMA_VERSION,
        status=status,
        checked_files=checked_files,
        allowlisted_files=allowlisted_files,
        violations=violations,
        ast_backend=active_backend,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validador CI fail-closed de migrações PostgreSQL zero-downtime."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=ROOT,
        help="Raiz do repositório contendo os diretórios de migração.",
    )
    parser.add_argument(
        "--migrations-dir",
        action="append",
        dest="migration_dirs",
        help=(
            "Diretório com arquivos .sql (relativo ao repo-root ou absoluto; pode ser repetido). "
            "Padrão: apps/arkhe-ask/migrations, storage/sql/migrations, "
            "apps/arkhe-custody/migrations, integrations/arkhe-ritual/migrations, "
            "packaging/core/deploy/cloud/migrations e "
            "evidence/aaca-evidence-api/migrations."
        ),
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Formato da saída (text ou json).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Atalho para --format json.",
    )
    parser.add_argument(
        "--no-baseline",
        "--strict-no-allowlist",
        action="store_true",
        dest="no_baseline",
        help="Ignora a allowlist/baseline histórico e valida todos os arquivos .sql encontrados.",
    )
    parser.add_argument(
        "--check-rust-uuid-v4",
        action="store_true",
        help=(
            "Ativa checagem estática opcional de `Uuid::new_v4()` em módulos Rust de persistência, "
            "exigindo `// uuidv4-allow: security-token (<justificativa>)`."
        ),
    )
    parser.add_argument(
        "--rust-persistence-dir",
        action="append",
        dest="rust_persistence_dirs",
        help=(
            "Diretório Rust de persistência a auditar quando --check-rust-uuid-v4 está ativo "
            "(pode ser repetido; padrão: apps/arkhe-ask/src, apps/arkhe-custody/src, "
            "storage/sql/crates/arkhe-sql/src, orchestration/arkhe-broker-daemon/src, "
            "orchestration/arkhe-runtime/src, integrations/arkhe-bugbounty/src, "
            "integrations/arkhe-ritual/src)."
        ),
    )
    parser.add_argument(
        "--require-ast",
        action="store_true",
        help=(
            "Falha fechado (exit code != 0) se o backend AST PostgreSQL (`pglast`) não estiver "
            f"instalado (também ativável via variável de ambiente {ENV_REQUIRE_SQL_AST}=1)."
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    migration_dirs = tuple(args.migration_dirs) if args.migration_dirs else DEFAULT_MIGRATION_DIRS
    rust_persistence_dirs = (
        tuple(args.rust_persistence_dirs)
        if args.rust_persistence_dirs
        else DEFAULT_RUST_PERSISTENCE_DIRS
    )
    allowlist = frozenset() if args.no_baseline else HISTORICAL_MIGRATIONS_ALLOWLIST
    require_ast = require_sql_ast_enabled(args.require_ast)

    report = run_lint(
        repo_root=args.repo_root.resolve(),
        migration_dirs=migration_dirs,
        allowlist=allowlist,
        check_rust_uuid_v4=args.check_rust_uuid_v4,
        rust_persistence_dirs=rust_persistence_dirs,
        require_ast=require_ast,
    )

    if args.json or args.format == "json":
        print(canonical_json(report.to_dict()))
    elif report.violations:
        for violation in report.violations:
            print(violation.format_text(), file=sys.stderr)
        print(
            f"FAIL: {len(report.violations)} violação(ões) de migração zero-downtime "
            f"em {len(report.checked_files)} arquivo(s) verificado(s).",
            file=sys.stderr,
        )
    else:
        print(
            f"OK: {len(report.checked_files)} nova(s) migração(ões) verificada(s), "
            f"{len(report.allowlisted_files)} histórica(s) na allowlist."
        )

    return 0 if not report.violations else 1


if __name__ == "__main__":
    raise SystemExit(main())
