#!/usr/bin/env python3
"""Linter CI fail-closed para migrações SQL expand-and-contract (zero-downtime).

Bloqueia novas migrações em ``apps/arkhe-ask/migrations/`` e
``storage/sql/migrations/`` que contenham operações bloqueantes em PostgreSQL:

1. Ausência de ``SET [LOCAL] lock_timeout``;
2. ``CREATE [UNIQUE] INDEX`` sem ``CONCURRENTLY``;
3. ``ADD CONSTRAINT`` em ``ALTER TABLE`` sem ``NOT VALID``;
4. ``UPDATE`` não paginado (sem ``LIMIT``/lote por ``ctid`` ou paginação).

As migrações históricas já aplicadas antes da introdução deste gate são
registradas em uma allowlist explícita e imutável por caminho relativo.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1"

DEFAULT_MIGRATION_DIRS: tuple[str, ...] = (
    "apps/arkhe-ask/migrations",
    "storage/sql/migrations",
)

# Allowlist explícita apenas para as 13 migrações históricas de apps/arkhe-ask já aplicadas.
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
    }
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

HISTORICAL_MIGRATIONS_ALLOWLIST: frozenset[str] = (
    HISTORICAL_ARKHE_ASK_MIGRATIONS | HISTORICAL_STORAGE_SQL_MIGRATIONS
)

RULE_MISSING_LOCK_TIMEOUT = "MISSING_LOCK_TIMEOUT"
RULE_BLOCKING_CREATE_INDEX = "BLOCKING_CREATE_INDEX"
RULE_BLOCKING_ADD_CONSTRAINT = "BLOCKING_ADD_CONSTRAINT"
RULE_UNPAGINATED_UPDATE = "UNPAGINATED_UPDATE"

SET_LOCK_TIMEOUT_RE = re.compile(
    r"^\s*SET\s+(?:LOCAL\s+|SESSION\s+)?lock_timeout\s*(?:=|TO)\s*",
    re.IGNORECASE,
)
CREATE_INDEX_RE = re.compile(
    r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\b",
    re.IGNORECASE,
)
CREATE_INDEX_CONCURRENTLY_RE = re.compile(
    r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\b",
    re.IGNORECASE,
)
ALTER_TABLE_RE = re.compile(r"^\s*ALTER\s+TABLE\b", re.IGNORECASE)
ADD_CONSTRAINT_RE = re.compile(r"\bADD\s+CONSTRAINT\b", re.IGNORECASE)
NOT_VALID_RE = re.compile(r"\bNOT\s+VALID\b", re.IGNORECASE)
CREATE_ROUTINE_RE = re.compile(
    r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE|TRIGGER)\b",
    re.IGNORECASE,
)
TOP_LEVEL_UPDATE_RE = re.compile(
    r"^\s*(?:WITH\b[\s\S]*?\b)?UPDATE\s+(?:ONLY\s+)?[A-Za-z_\"][A-Za-z0-9_.\"]*[\s\S]*?\bSET\b",
    re.IGNORECASE,
)
PAGINATION_GUARD_RE = re.compile(
    r"\bLIMIT\s+\d+|\bctid\b|\bFETCH\s+FIRST\s+\d+\s+ROWS\s+ONLY\b",
    re.IGNORECASE,
)
DOLLAR_TAG_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$")


@dataclass(frozen=True)
class Violation:
    file: str
    line: int
    rule: str
    message: str

    def format_text(self) -> str:
        return f"{self.file}:{self.line}: [{self.rule}] {self.message}"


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
    violations: list[Violation]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "status": self.status,
            "checked_files": self.checked_files,
            "allowlisted_files": self.allowlisted_files,
            "violations": [asdict(v) for v in self.violations],
        }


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


def lint_sql_content(rel_path: str, sql: str) -> list[Violation]:
    """Avalia uma migração SQL contra as regras de expand-and-contract zero-downtime."""
    statements = _strip_comments_and_split_statements(sql)
    violations: list[Violation] = []

    has_lock_timeout = any(SET_LOCK_TIMEOUT_RE.search(stmt.text) for stmt in statements)
    if not has_lock_timeout:
        violations.append(
            Violation(
                file=rel_path,
                line=1,
                rule=RULE_MISSING_LOCK_TIMEOUT,
                message=(
                    "Migração deve declarar 'SET lock_timeout' (ou 'SET LOCAL lock_timeout') "
                    "para evitar fila bloqueante de locks em produção."
                ),
            )
        )

    for stmt in statements:
        text = stmt.text

        # Definições de funções/triggers não executam DDL/DML bloqueante em massa no momento da migração.
        if CREATE_ROUTINE_RE.search(text):
            continue

        if CREATE_INDEX_RE.search(text) and not CREATE_INDEX_CONCURRENTLY_RE.search(text):
            violations.append(
                Violation(
                    file=rel_path,
                    line=stmt.start_line,
                    rule=RULE_BLOCKING_CREATE_INDEX,
                    message=(
                        "CREATE [UNIQUE] INDEX sem CONCURRENTLY bloqueia escritas; "
                        "use CREATE [UNIQUE] INDEX CONCURRENTLY."
                    ),
                )
            )

        if (
            ALTER_TABLE_RE.search(text)
            and ADD_CONSTRAINT_RE.search(text)
            and not NOT_VALID_RE.search(text)
        ):
            violations.append(
                Violation(
                    file=rel_path,
                    line=stmt.start_line,
                    rule=RULE_BLOCKING_ADD_CONSTRAINT,
                    message=(
                        "ALTER TABLE ... ADD CONSTRAINT sem NOT VALID exige varredura com "
                        "ACCESS EXCLUSIVE; adicione NOT VALID e valide em etapa separada."
                    ),
                )
            )

        if TOP_LEVEL_UPDATE_RE.search(text) and not PAGINATION_GUARD_RE.search(text):
            violations.append(
                Violation(
                    file=rel_path,
                    line=stmt.start_line,
                    rule=RULE_UNPAGINATED_UPDATE,
                    message=(
                        "UPDATE não paginado em migração pode travar tabelas grandes; "
                        "pagine o backfill em lotes com LIMIT ou ctid."
                    ),
                )
            )

    return violations


def run_lint(
    repo_root: Path,
    migration_dirs: Sequence[str] = DEFAULT_MIGRATION_DIRS,
    allowlist: frozenset[str] = HISTORICAL_MIGRATIONS_ALLOWLIST,
) -> LintReport:
    """Executa o linter sobre todos os arquivos ``.sql`` dos diretórios configurados."""
    checked_files: list[str] = []
    allowlisted_files: list[str] = []
    violations: list[Violation] = []

    for rel_dir in migration_dirs:
        dir_path = repo_root / rel_dir
        if not dir_path.is_dir():
            continue
        for sql_file in sorted(dir_path.glob("*.sql")):
            rel_path = sql_file.relative_to(repo_root).as_posix()
            if rel_path in allowlist:
                allowlisted_files.append(rel_path)
                continue
            checked_files.append(rel_path)
            content = sql_file.read_text(encoding="utf-8")
            violations.extend(lint_sql_content(rel_path, content))

    status = "ok" if not violations else "failed"
    return LintReport(
        schema_version=SCHEMA_VERSION,
        status=status,
        checked_files=checked_files,
        allowlisted_files=allowlisted_files,
        violations=violations,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Valida migrações SQL contra operações bloqueantes (expand-and-contract)."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Raiz do repositório contendo os diretórios de migração.",
    )
    parser.add_argument(
        "--migrations-dir",
        action="append",
        dest="migration_dirs",
        help=(
            "Diretório relativo ao repo-root com arquivos .sql (pode ser repetido). "
            "Padrão: apps/arkhe-ask/migrations e storage/sql/migrations."
        ),
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Formato da saída (text ou json).",
    )
    parser.add_argument(
        "--strict-no-allowlist",
        action="store_true",
        help="Ignora a allowlist histórica e valida todos os arquivos .sql encontrados.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    migration_dirs = tuple(args.migration_dirs) if args.migration_dirs else DEFAULT_MIGRATION_DIRS
    allowlist = frozenset() if args.strict_no_allowlist else HISTORICAL_MIGRATIONS_ALLOWLIST

    report = run_lint(
        repo_root=args.repo_root.resolve(),
        migration_dirs=migration_dirs,
        allowlist=allowlist,
    )

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        if report.violations:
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
