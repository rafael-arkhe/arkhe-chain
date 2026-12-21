#!/usr/bin/env python3
"""Linter fail-closed de migrações SQL PostgreSQL zero-downtime.

Verifica migrações SQL contra padrões bloqueantes em produção:
- `MISSING_LOCK_TIMEOUT`: DDL sem `SET [LOCAL] lock_timeout = '...'` (ou `set_config('lock_timeout', ...)`).
- `NON_CONCURRENT_INDEX`: `CREATE [UNIQUE] INDEX` sem `CONCURRENTLY`.
- `UNPAGINATED_UPDATE`: `UPDATE` ou `DELETE` em nível superior sem paginação (`LIMIT` / `ctid` em lote).
- `UNSAFE_ADD_NOT_NULL`: `ALTER TABLE ... ADD COLUMN ... NOT NULL` sem `DEFAULT`.

Migrações históricas imutáveis já seladas em `config/migrations.lock.json`
podem ser isoladas no baseline congelado (`FROZEN_LEGACY_MIGRATIONS`), enquanto
qualquer nova migração fora do baseline falha fechada (exit code 1).
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MIGRATIONS_DIR = ROOT / "apps/arkhe-ask/migrations"

# Migrações históricas já seladas em `config/migrations.lock.json` (imutáveis).
# Novas migrações NÃO devem ser adicionadas aqui; devem cumprir todas as regras zero-downtime.
FROZEN_LEGACY_MIGRATIONS: frozenset[str] = frozenset(
    {
        "20261201000001_chunks.sql",
        "20261201000002_tenant_chunks.sql",
        "20261201000003_verified_outbox.sql",
        "20261201000004_outbox_trace_context.sql",
        "20261201000005_proof_anchor_custody.sql",
        "20261201000006_custody_batches_and_receipts.sql",
        "20261201000007_rls_and_roles.sql",
        "20261201000008_async_outbox_leases_and_kafka_partitions.sql",
        "20261201000009_outbox_leases_and_kafka_quarantine.sql",
        "20261215000010_ask_kafka_quarantine_rls.sql",
        "20261216000010_kafka_quarantine_security_definer.sql",
        "20261218000011_proof_anchor_leaf_count.sql",
        "20261218000012_proof_anchor_epoch_mmr.sql",
        "20261220000013_outbox_drop_pending_idx_concurrently.sql",
        "20261220000014_outbox_drop_claimable_idx_concurrently.sql",
        "20261220000015_outbox_drop_orphan_lease_columns.sql",
    }
)

ALLOW_PRAGMA_RE = re.compile(r"--\s*zero-downtime-allow:\s*([A-Z0-9_]+)", re.IGNORECASE)
LOCK_TIMEOUT_RE = re.compile(
    r"(?:\bSET\s+(?:LOCAL\s+)?lock_timeout\s*=|\bset_config\s*\(\s*'lock_timeout'\s*,)",
    re.IGNORECASE,
)
DDL_STATEMENT_RE = re.compile(
    r"\b(?:ALTER\s+TABLE|CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+INDEX|CREATE\s+TABLE|DROP\s+TABLE|TRUNCATE)\b",
    re.IGNORECASE,
)
CREATE_INDEX_RE = re.compile(
    r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\b(?!\s+CONCURRENTLY\b)",
    re.IGNORECASE,
)
TOP_LEVEL_DML_RE = re.compile(
    r"(?:^|;)\s*(UPDATE\s+[A-Za-z_][A-Za-z0-9_.\"]*\s+SET\b|DELETE\s+FROM\s+[A-Za-z_][A-Za-z0-9_.\"]*\b)",
    re.IGNORECASE,
)
PAGINATION_HINT_RE = re.compile(
    r"\b(?:LIMIT\s+\d+|ctid\s*=\s*ANY|FOR\s+UPDATE\s+SKIP\s+LOCKED)\b", re.IGNORECASE
)
ADD_COLUMN_NOT_NULL_RE = re.compile(
    r"\bADD\s+COLUMN\b[^;]*\bNOT\s+NULL\b",
    re.IGNORECASE,
)
DEFAULT_CLAUSE_RE = re.compile(r"\bDEFAULT\b", re.IGNORECASE)


@dataclasses.dataclass(frozen=True)
class LintFinding:
    file: str
    rule: str
    line: int
    message: str

    def to_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "rule": self.rule,
            "line": self.line,
            "message": self.message,
        }


def _strip_comments_and_dollar_blocks(sql: str) -> str:
    """Remove comentários SQL e corpos de blocos dollar-quoted (`$$...$$` / `$fn$...$fn$`),
    preservando quebras de linha para números de linha exatos."""
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        # Comentário de linha --
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            while i < n and sql[i] != "\n":
                i += 1
            continue
        # Comentário de bloco /* ... */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            i += 2
            while i + 1 < n and not (sql[i] == "*" and sql[i + 1] == "/"):
                out.append("\n" if sql[i] == "\n" else " ")
                i += 1
            i += 2
            continue
        # Bloco dollar-quoted ($tag$ ... $tag$)
        if ch == "$":
            tag_match = re.match(r"\$[A-Za-z0-9_]*\$", sql[i:])
            if tag_match:
                tag = tag_match.group(0)
                end_idx = sql.find(tag, i + len(tag))
                if end_idx != -1:
                    block = sql[i : end_idx + len(tag)]
                    out.append("".join("\n" if c == "\n" else " " for c in block))
                    i = end_idx + len(tag)
                    continue
        out.append(ch)
        i += 1
    return "".join(out)


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _allowed_rules(raw_sql: str) -> set[str]:
    return {m.group(1).upper() for m in ALLOW_PRAGMA_RE.finditer(raw_sql)}


def lint_migration_text(filename: str, raw_sql: str) -> list[LintFinding]:
    """Audita o conteúdo SQL de uma única migração contra regras zero-downtime."""
    findings: list[LintFinding] = []
    allowed = _allowed_rules(raw_sql)
    cleaned = _strip_comments_and_dollar_blocks(raw_sql)

    # 1. lock_timeout obrigatório em qualquer migração com DDL
    if DDL_STATEMENT_RE.search(cleaned) and not LOCK_TIMEOUT_RE.search(cleaned):
        if "MISSING_LOCK_TIMEOUT" not in allowed:
            first_ddl = DDL_STATEMENT_RE.search(cleaned)
            line_no = _line_of(cleaned, first_ddl.start()) if first_ddl else 1
            findings.append(
                LintFinding(
                    file=filename,
                    rule="MISSING_LOCK_TIMEOUT",
                    line=line_no,
                    message=(
                        "Migração executa DDL sem definir `SET lock_timeout = '...'` "
                        "(ex.: `SET lock_timeout = '5s';`), podendo bloquear tráfego em produção."
                    ),
                )
            )

    # 2. CREATE [UNIQUE] INDEX deve usar CONCURRENTLY
    if "NON_CONCURRENT_INDEX" not in allowed:
        for match in CREATE_INDEX_RE.finditer(cleaned):
            findings.append(
                LintFinding(
                    file=filename,
                    rule="NON_CONCURRENT_INDEX",
                    line=_line_of(cleaned, match.start()),
                    message=(
                        "Criação de índice sem `CONCURRENTLY` adquire SHARE lock e bloqueia "
                        "escritas; utilize `CREATE [UNIQUE] INDEX CONCURRENTLY`."
                    ),
                )
            )

    # 3. UPDATE / DELETE em nível superior deve ser paginado
    if "UNPAGINATED_UPDATE" not in allowed:
        for match in TOP_LEVEL_DML_RE.finditer(cleaned):
            stmt_start = match.start(1)
            stmt_end = cleaned.find(";", stmt_start)
            stmt = cleaned[stmt_start:] if stmt_end == -1 else cleaned[stmt_start:stmt_end]
            if not PAGINATION_HINT_RE.search(stmt):
                findings.append(
                    LintFinding(
                        file=filename,
                        rule="UNPAGINATED_UPDATE",
                        line=_line_of(cleaned, stmt_start),
                        message=(
                            "UPDATE/DELETE em nível superior sem paginação (`LIMIT` / lote por `ctid`) "
                            "pode reter locks longos e saturar WAL/bloat em produção."
                        ),
                    )
                )

    # 4. ALTER TABLE ... ADD COLUMN ... NOT NULL sem DEFAULT
    if "UNSAFE_ADD_NOT_NULL" not in allowed:
        for match in ADD_COLUMN_NOT_NULL_RE.finditer(cleaned):
            clause = match.group(0)
            if not DEFAULT_CLAUSE_RE.search(clause):
                findings.append(
                    LintFinding(
                        file=filename,
                        rule="UNSAFE_ADD_NOT_NULL",
                        line=_line_of(cleaned, match.start()),
                        message=(
                            "`ADD COLUMN ... NOT NULL` sem `DEFAULT` falha em tabelas não vazias "
                            "ou exige rewrite; adicione nullable ou com `DEFAULT` seguro."
                        ),
                    )
                )

    return findings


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
    for sql_file in sorted(migrations_dir.glob("*.sql")):
        if use_baseline and sql_file.name in frozen_baseline:
            continue
        findings.extend(lint_migration_text(sql_file.name, sql_file.read_text(encoding="utf-8")))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validador CI fail-closed de migrações PostgreSQL zero-downtime."
    )
    parser.add_argument(
        "--migrations-dir",
        type=Path,
        default=DEFAULT_MIGRATIONS_DIR,
        help="Diretório contendo arquivos `.sql` (padrão: apps/arkhe-ask/migrations).",
    )
    parser.add_argument(
        "--no-baseline",
        action="store_true",
        help="Audita também as migrações legadas congeladas no baseline histórico.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite saída estruturada em JSON.",
    )
    args = parser.parse_args(argv)

    findings = lint_migrations_dir(args.migrations_dir, use_baseline=not args.no_baseline)

    if args.json:
        print(
            json.dumps(
                {
                    "migrations_dir": str(args.migrations_dir),
                    "use_baseline": not args.no_baseline,
                    "findings": [f.to_dict() for f in findings],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    elif findings:
        print(
            f"FAIL: {len(findings)} violação(ões) zero-downtime encontrada(s) em {args.migrations_dir}:",
            file=sys.stderr,
        )
        for finding in findings:
            print(
                f"  - {finding.file}:{finding.line} [{finding.rule}] {finding.message}",
                file=sys.stderr,
            )
    else:
        print(f"OK: migrações zero-downtime validadas em {args.migrations_dir}.")

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
