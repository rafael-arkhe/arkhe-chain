#!/usr/bin/env python3
"""Contrato e utilitário fail-closed de verificação de backup e restore (PostgreSQL e SQLite).

Este módulo define o esquema canônico do manifesto de integridade
(``arkhe-backup-restore-manifest/v1``), o relatório estruturado de verificação
(``arkhe-backup-restore-report/v1``), os códigos de erro ``FAIL_CLOSED:`` e a
interface CLI para execução automatizada de backup, checagem de checksum SHA-256
e restore real em ambiente limpo isolado.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

_MULTICLOUD_SCRIPTS_DIR = str(
    Path(__file__).resolve().parents[1] / "ops" / "multicloud" / "scripts"
)
if _MULTICLOUD_SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _MULTICLOUD_SCRIPTS_DIR)

from strict_io import StrictParseError, strict_json_load_object  # noqa: E402

MANIFEST_SCHEMA = "arkhe-backup-restore-manifest/v1"
REPORT_SCHEMA = "arkhe-backup-restore-report/v1"
CHECKSUM_ALGORITHM = "sha256"
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
TABLE_SNAPSHOT_ALLOWED_KEYS = frozenset({"name", "row_count", "content_sha256"})
BACKUP_MANIFEST_ALLOWED_KEYS = frozenset(
    {
        "schema",
        "engine",
        "created_at_utc",
        "backup_filename",
        "backup_format",
        "backup_bytes",
        "checksum_algorithm",
        "backup_sha256",
        "source_target",
        "total_rows",
        "tables",
    }
)

EngineName = Literal["postgres", "sqlite"]
ModeName = Literal["verify", "restore-only", "self-test"]

FAIL_CLOSED_CODES = frozenset(
    {
        "EMPTY_BACKUP",
        "MISSING_BACKUP",
        "INVALID_MANIFEST",
        "CHECKSUM_MISMATCH",
        "SIZE_MISMATCH",
        "BACKUP_COMMAND_FAILED",
        "RESTORE_COMMAND_FAILED",
        "INTEGRITY_CHECK_FAILED",
        "RESTORE_PARITY_MISMATCH",
        "INSUFFICIENT_ROWS",
        "INVALID_IDENTIFIER",
        "UNSUPPORTED_ENGINE",
    }
)


class FailClosedVerificationError(RuntimeError):
    """Erro fail-closed emitido quando qualquer invariante de backup/restore falha."""

    def __init__(self, code: str, message: str) -> None:
        if code not in FAIL_CLOSED_CODES:
            raise ValueError(f"Código fail-closed desconhecido: {code!r}")
        self.code = code
        self.detail = message
        super().__init__(f"FAIL_CLOSED: {code}: {message}")


@dataclass(frozen=True)
class TableSnapshot:
    """Resumo determinístico de uma tabela para validação de paridade pós-restore."""

    name: str
    row_count: int
    content_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "row_count": self.row_count,
            "content_sha256": self.content_sha256,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> TableSnapshot:
        if not isinstance(raw, dict):
            raise FailClosedVerificationError(
                "INVALID_MANIFEST", "Entrada de tabela no manifesto deve ser um objeto JSON."
            )
        unknown_keys = sorted(set(raw.keys()) - TABLE_SNAPSHOT_ALLOWED_KEYS)
        if unknown_keys:
            raise FailClosedVerificationError(
                "INVALID_MANIFEST",
                f"Campos desconhecidos na entrada de tabela do manifesto: {', '.join(unknown_keys)}.",
            )
        name = raw.get("name")
        row_count = raw.get("row_count")
        content_sha256 = raw.get("content_sha256")
        if not isinstance(name, str) or not name.strip():
            raise FailClosedVerificationError(
                "INVALID_MANIFEST", "Nome de tabela ausente ou inválido no manifesto."
            )
        if isinstance(row_count, bool) or not isinstance(row_count, int) or row_count < 0:
            raise FailClosedVerificationError(
                "INVALID_MANIFEST",
                f"Contagem de linhas inválida para tabela {name!r} no manifesto.",
            )
        if not isinstance(content_sha256, str) or not SHA256_HEX_RE.fullmatch(content_sha256):
            raise FailClosedVerificationError(
                "INVALID_MANIFEST",
                f"Digest SHA-256 inválido para tabela {name!r} no manifesto.",
            )
        return cls(name=name, row_count=row_count, content_sha256=content_sha256.lower())


@dataclass(frozen=True)
class BackupManifest:
    """Manifesto canônico de integridade de um artefato de backup."""

    schema: str
    engine: EngineName
    created_at_utc: str
    backup_filename: str
    backup_format: str
    backup_bytes: int
    checksum_algorithm: str
    backup_sha256: str
    source_target: str
    total_rows: int
    tables: tuple[TableSnapshot, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "engine": self.engine,
            "created_at_utc": self.created_at_utc,
            "backup_filename": self.backup_filename,
            "backup_format": self.backup_format,
            "backup_bytes": self.backup_bytes,
            "checksum_algorithm": self.checksum_algorithm,
            "backup_sha256": self.backup_sha256,
            "source_target": self.source_target,
            "total_rows": self.total_rows,
            "tables": [table.to_dict() for table in self.tables],
        }

    @classmethod
    def from_dict(cls, raw: Any) -> BackupManifest:
        if not isinstance(raw, dict):
            raise FailClosedVerificationError(
                "INVALID_MANIFEST", "Manifesto de backup deve ser um objeto JSON."
            )
        unknown_keys = sorted(set(raw.keys()) - BACKUP_MANIFEST_ALLOWED_KEYS)
        if unknown_keys:
            raise FailClosedVerificationError(
                "INVALID_MANIFEST",
                f"Campos desconhecidos no manifesto de backup: {', '.join(unknown_keys)}.",
            )
        schema = raw.get("schema")
        if schema != MANIFEST_SCHEMA:
            raise FailClosedVerificationError(
                "INVALID_MANIFEST",
                f"Esquema de manifesto incompatível: esperado {MANIFEST_SCHEMA!r}, recebido {schema!r}.",
            )
        engine = raw.get("engine")
        if engine not in ("postgres", "sqlite"):
            raise FailClosedVerificationError(
                "INVALID_MANIFEST", f"Motor de backup inválido no manifesto: {engine!r}."
            )
        backup_bytes = raw.get("backup_bytes")
        if isinstance(backup_bytes, bool) or not isinstance(backup_bytes, int) or backup_bytes <= 0:
            raise FailClosedVerificationError(
                "INVALID_MANIFEST", "Campo 'backup_bytes' deve ser inteiro positivo no manifesto."
            )
        checksum_algorithm = raw.get("checksum_algorithm")
        if checksum_algorithm != CHECKSUM_ALGORITHM:
            raise FailClosedVerificationError(
                "INVALID_MANIFEST",
                f"Algoritmo de checksum inválido: esperado {CHECKSUM_ALGORITHM!r}, recebido {checksum_algorithm!r}.",
            )
        backup_sha256 = raw.get("backup_sha256")
        if not isinstance(backup_sha256, str) or not SHA256_HEX_RE.fullmatch(backup_sha256):
            raise FailClosedVerificationError(
                "INVALID_MANIFEST", "Campo 'backup_sha256' deve conter 64 caracteres hexadecimais."
            )
        raw_tables = raw.get("tables")
        if not isinstance(raw_tables, list):
            raise FailClosedVerificationError(
                "INVALID_MANIFEST", "Campo 'tables' deve ser uma lista no manifesto."
            )
        tables = tuple(TableSnapshot.from_dict(item) for item in raw_tables)
        total_rows = raw.get("total_rows")
        if isinstance(total_rows, bool) or not isinstance(total_rows, int) or total_rows < 0:
            raise FailClosedVerificationError(
                "INVALID_MANIFEST", "Campo 'total_rows' deve ser inteiro não negativo no manifesto."
            )
        if total_rows != sum(t.row_count for t in tables):
            raise FailClosedVerificationError(
                "INVALID_MANIFEST",
                "Campo 'total_rows' diverge da soma das linhas declaradas em 'tables'.",
            )
        created_at_utc = raw.get("created_at_utc")
        backup_filename = raw.get("backup_filename")
        backup_format = raw.get("backup_format")
        source_target = raw.get("source_target")
        for field_name, val in (
            ("created_at_utc", created_at_utc),
            ("backup_filename", backup_filename),
            ("backup_format", backup_format),
            ("source_target", source_target),
        ):
            if not isinstance(val, str) or not val.strip():
                raise FailClosedVerificationError(
                    "INVALID_MANIFEST",
                    f"Campo obrigatório '{field_name}' ausente ou vazio no manifesto.",
                )
        return cls(
            schema=schema,
            engine=engine,
            created_at_utc=created_at_utc,
            backup_filename=backup_filename,
            backup_format=backup_format,
            backup_bytes=backup_bytes,
            checksum_algorithm=checksum_algorithm,
            backup_sha256=backup_sha256.lower(),
            source_target=source_target,
            total_rows=total_rows,
            tables=tables,
        )


@dataclass(frozen=True)
class VerificationReport:
    """Relatório estruturado emitido ao final de uma verificação de backup/restore."""

    schema: str
    ok: bool
    mode: ModeName
    engine: EngineName
    executed_at_utc: str
    duration_seconds: float
    backup_path: str | None
    manifest_path: str | None
    backup_bytes: int
    backup_sha256: str
    source_rows: int
    restored_rows: int
    tables_verified: int
    checks: dict[str, bool]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "ok": self.ok,
            "mode": self.mode,
            "engine": self.engine,
            "executed_at_utc": self.executed_at_utc,
            "duration_seconds": self.duration_seconds,
            "backup_path": self.backup_path,
            "manifest_path": self.manifest_path,
            "backup_bytes": self.backup_bytes,
            "backup_sha256": self.backup_sha256,
            "source_rows": self.source_rows,
            "restored_rows": self.restored_rows,
            "tables_verified": self.tables_verified,
            "checks": dict(self.checks),
        }


def build_parser() -> argparse.ArgumentParser:
    """Constrói o parser CLI canônico para verificação de backup e restore."""
    parser = argparse.ArgumentParser(
        prog="backup_restore_verify.py",
        description=(
            "Executa backup verificável com checksum SHA-256, manifesto de integridade "
            "e restore real isolado em modo fail-closed (PostgreSQL ou SQLite)."
        ),
    )
    parser.add_argument(
        "--engine",
        choices=("postgres", "sqlite"),
        default="sqlite",
        help="Motor de banco de dados alvo (padrão: sqlite).",
    )
    parser.add_argument(
        "--mode",
        choices=("verify", "restore-only", "self-test"),
        default="verify",
        help="Modo de operação: verify (backup + restore), restore-only ou self-test.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Atalho para --mode self-test (execução local determinística sem credenciais externas).",
    )
    parser.add_argument(
        "--source-url",
        default=None,
        help="URL PostgreSQL de origem (ou variável de ambiente DATABASE_URL).",
    )
    parser.add_argument(
        "--admin-url",
        default=None,
        help="URL PostgreSQL administrativa para criar/remover banco efêmero de restore.",
    )
    parser.add_argument(
        "--sqlite-source",
        type=Path,
        default=None,
        help="Caminho do arquivo SQLite de origem no motor sqlite.",
    )
    parser.add_argument(
        "--backup-file",
        type=Path,
        default=None,
        help="Caminho do arquivo de backup (gerado em verify ou consumido em restore-only).",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Caminho do manifesto JSON de integridade (gerado em verify ou consumido em restore-only).",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="Diretório de trabalho opcional para artefatos efêmeros.",
    )
    parser.add_argument(
        "--restore-db-prefix",
        default="arkhe_restore_verify",
        help="Prefixo seguro para o banco PostgreSQL limpo efêmero (padrão: arkhe_restore_verify).",
    )
    parser.add_argument(
        "--min-rows",
        type=int,
        default=1,
        help="Quantidade mínima de linhas exigida para evitar aprovação silenciosa de banco vazio (padrão: 1).",
    )
    parser.add_argument(
        "--seed-smoke",
        action="store_true",
        help="Popula tabelas determinísticas de fumaça no banco de origem antes do backup.",
    )
    parser.add_argument(
        "--keep-restored",
        action="store_true",
        help="Preserva o banco ou diretório restaurado após a verificação (apenas diagnóstico).",
    )
    parser.add_argument(
        "--output-report",
        type=Path,
        default=None,
        help="Caminho opcional para gravar o relatório JSON de verificação.",
    )
    return parser


_PG_IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> tuple[int, str]:
    """Calcula tamanho e SHA-256 em streaming, falhando fechado se arquivo faltar ou estiver vazio."""
    if not path.is_file():
        raise FailClosedVerificationError(
            "MISSING_BACKUP", f"Arquivo de backup inexistente ou não regular: {path}"
        )
    hasher = hashlib.sha256()
    total_bytes = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            total_bytes += len(chunk)
            hasher.update(chunk)
    if total_bytes <= 0:
        raise FailClosedVerificationError(
            "EMPTY_BACKUP", f"Arquivo de backup está vazio (0 bytes): {path}"
        )
    return total_bytes, hasher.hexdigest()


def redact_database_url(url: str) -> str:
    """Remove senha de URLs de banco antes de registrar em manifestos ou relatórios."""
    parsed = urlsplit(url)
    if parsed.password is None:
        return url
    host = parsed.hostname or ""
    if parsed.port is not None:
        host = f"{host}:{parsed.port}"
    user = parsed.username or ""
    netloc = f"{user}:***@{host}" if user else host
    return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


def _replace_database_in_url(url: str, database: str) -> str:
    parsed = urlsplit(url)
    return urlunsplit((parsed.scheme, parsed.netloc, f"/{database}", parsed.query, parsed.fragment))


def _validate_pg_identifier(name: str, label: str = "identificador") -> str:
    if not _PG_IDENTIFIER_RE.match(name):
        raise FailClosedVerificationError(
            "INVALID_IDENTIFIER",
            f"O {label} PostgreSQL {name!r} deve corresponder a ^[a-z][a-z0-9_]{{0,62}}$.",
        )
    return name


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def load_manifest(manifest_path: Path) -> BackupManifest:
    """Lê e valida o manifesto JSON em modo fail-closed."""
    if not manifest_path.is_file():
        raise FailClosedVerificationError(
            "INVALID_MANIFEST", f"Manifesto de backup inexistente: {manifest_path}"
        )
    try:
        raw = strict_json_load_object(manifest_path)
    except (OSError, StrictParseError) as exc:
        raise FailClosedVerificationError(
            "INVALID_MANIFEST", f"Falha ao interpretar JSON do manifesto {manifest_path}: {exc}"
        ) from exc
    return BackupManifest.from_dict(raw)


def write_manifest(manifest_path: Path, manifest: BackupManifest) -> None:
    """Grava o manifesto JSON canônico com quebra de linha final."""
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(manifest.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def verify_backup_integrity(backup_path: Path, manifest: BackupManifest) -> str:
    """Valida existência, tamanho não nulo e checksum SHA-256 do backup contra o manifesto."""
    actual_bytes, actual_sha256 = sha256_file(backup_path)
    if actual_bytes != manifest.backup_bytes:
        raise FailClosedVerificationError(
            "SIZE_MISMATCH",
            (
                f"Tamanho do backup diverge do manifesto para {backup_path.name}: "
                f"esperado {manifest.backup_bytes} bytes, encontrado {actual_bytes} bytes."
            ),
        )
    if actual_sha256 != manifest.backup_sha256:
        raise FailClosedVerificationError(
            "CHECKSUM_MISMATCH",
            (
                f"Checksum SHA-256 diverge do manifesto para {backup_path.name}: "
                f"esperado {manifest.backup_sha256}, encontrado {actual_sha256}."
            ),
        )
    return actual_sha256


def _compare_table_snapshots(
    expected: tuple[TableSnapshot, ...],
    actual: tuple[TableSnapshot, ...],
    *,
    min_rows: int,
) -> tuple[int, int]:
    expected_total = sum(table.row_count for table in expected)
    actual_total = sum(table.row_count for table in actual)
    if expected_total < min_rows or actual_total < min_rows:
        raise FailClosedVerificationError(
            "INSUFFICIENT_ROWS",
            (
                f"Quantidade de linhas abaixo do mínimo exigido ({min_rows}): "
                f"origem={expected_total}, restaurado={actual_total}."
            ),
        )
    expected_map = {table.name: table for table in expected}
    actual_map = {table.name: table for table in actual}
    if set(expected_map.keys()) != set(actual_map.keys()):
        raise FailClosedVerificationError(
            "RESTORE_PARITY_MISMATCH",
            (
                f"Conjunto de tabelas restauradas diverge do manifesto: "
                f"esperado={sorted(expected_map)}, encontrado={sorted(actual_map)}."
            ),
        )
    for name in sorted(expected_map):
        exp = expected_map[name]
        act = actual_map[name]
        if exp.row_count != act.row_count or exp.content_sha256 != act.content_sha256:
            raise FailClosedVerificationError(
                "RESTORE_PARITY_MISMATCH",
                (
                    f"Paridade falhou na tabela {name!r}: "
                    f"esperado=(linhas={exp.row_count}, sha256={exp.content_sha256[:12]}...), "
                    f"restaurado=(linhas={act.row_count}, sha256={act.content_sha256[:12]}...)."
                ),
            )
    return expected_total, actual_total


def seed_sqlite_smoke(db_path: Path) -> None:
    """Popula tabelas determinísticas de fumaça em um banco SQLite."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS arkhe_backup_smoke_receipts (
                receipt_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                digest_sha256 TEXT NOT NULL,
                seq_no INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS arkhe_backup_smoke_checkpoints (
                checkpoint_id TEXT PRIMARY KEY,
                mmr_root TEXT NOT NULL,
                leaf_count INTEGER NOT NULL
            )
            """
        )
        conn.execute("DELETE FROM arkhe_backup_smoke_receipts")
        conn.execute("DELETE FROM arkhe_backup_smoke_checkpoints")
        conn.executemany(
            "INSERT INTO arkhe_backup_smoke_receipts VALUES (?, ?, ?, ?)",
            [
                ("rcpt-001", "tenant-alpha", "a" * 64, 1),
                ("rcpt-002", "tenant-alpha", "b" * 64, 2),
                ("rcpt-003", "tenant-beta", "c" * 64, 3),
            ],
        )
        conn.executemany(
            "INSERT INTO arkhe_backup_smoke_checkpoints VALUES (?, ?, ?)",
            [
                ("ckpt-001", "d" * 64, 2),
                ("ckpt-002", "e" * 64, 3),
            ],
        )
        conn.commit()
    finally:
        conn.close()


def inspect_sqlite_tables(db_path: Path) -> tuple[TableSnapshot, ...]:
    """Executa PRAGMA integrity_check e calcula snapshots determinísticos de tabelas SQLite."""
    if not db_path.is_file():
        raise FailClosedVerificationError(
            "INTEGRITY_CHECK_FAILED", f"Banco SQLite inexistente para inspeção: {db_path}"
        )
    try:
        conn = sqlite3.connect(db_path)
    except sqlite3.DatabaseError as exc:
        raise FailClosedVerificationError(
            "INTEGRITY_CHECK_FAILED", f"Falha ao abrir banco SQLite {db_path}: {exc}"
        ) from exc
    try:
        try:
            integrity = conn.execute("PRAGMA integrity_check").fetchall()
        except sqlite3.DatabaseError as exc:
            raise FailClosedVerificationError(
                "INTEGRITY_CHECK_FAILED", f"PRAGMA integrity_check falhou em {db_path}: {exc}"
            ) from exc
        if integrity != [("ok",)]:
            raise FailClosedVerificationError(
                "INTEGRITY_CHECK_FAILED",
                f"PRAGMA integrity_check retornou falha em {db_path}: {integrity!r}",
            )
        table_rows = conn.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
            ORDER BY name
            """
        ).fetchall()
        snapshots: list[TableSnapshot] = []
        for (table_name,) in table_rows:
            quoted = _quote_ident(table_name)
            rows = conn.execute(f"SELECT * FROM {quoted}").fetchall()
            encoded_rows = sorted(
                json.dumps(list(row), separators=(",", ":"), ensure_ascii=False, default=str)
                for row in rows
            )
            hasher = hashlib.sha256()
            for item in encoded_rows:
                hasher.update(item.encode("utf-8"))
                hasher.update(b"\n")
            snapshots.append(
                TableSnapshot(
                    name=table_name,
                    row_count=len(rows),
                    content_sha256=hasher.hexdigest(),
                )
            )
        return tuple(snapshots)
    finally:
        conn.close()


def run_sqlite_verify(
    *,
    source_path: Path,
    backup_path: Path,
    manifest_path: Path,
    work_dir: Path,
    min_rows: int = 1,
    seed_smoke: bool = False,
    keep_restored: bool = False,
) -> VerificationReport:
    """Executa backup SQLite, gera manifesto SHA-256 e valida restore real isolado."""
    started = time.monotonic()
    if seed_smoke:
        seed_sqlite_smoke(source_path)

    source_tables = inspect_sqlite_tables(source_path)
    source_total = sum(table.row_count for table in source_tables)
    if source_total < min_rows:
        raise FailClosedVerificationError(
            "INSUFFICIENT_ROWS",
            f"Banco SQLite de origem possui {source_total} linhas (mínimo exigido: {min_rows}).",
        )

    backup_path.parent.mkdir(parents=True, exist_ok=True)
    if backup_path.exists():
        backup_path.unlink()

    src_conn = sqlite3.connect(source_path)
    dst_conn = sqlite3.connect(backup_path)
    try:
        src_conn.backup(dst_conn)
    except sqlite3.DatabaseError as exc:
        raise FailClosedVerificationError(
            "BACKUP_COMMAND_FAILED", f"Falha ao executar backup SQLite: {exc}"
        ) from exc
    finally:
        dst_conn.close()
        src_conn.close()

    backup_bytes, backup_sha256 = sha256_file(backup_path)
    manifest = BackupManifest(
        schema=MANIFEST_SCHEMA,
        engine="sqlite",
        created_at_utc=_utc_now_iso(),
        backup_filename=backup_path.name,
        backup_format="sqlite-snapshot",
        backup_bytes=backup_bytes,
        checksum_algorithm=CHECKSUM_ALGORITHM,
        backup_sha256=backup_sha256,
        source_target=str(source_path),
        total_rows=source_total,
        tables=source_tables,
    )
    write_manifest(manifest_path, manifest)

    report = run_sqlite_restore_only(
        backup_path=backup_path,
        manifest_path=manifest_path,
        work_dir=work_dir,
        min_rows=min_rows,
        keep_restored=keep_restored,
    )
    return VerificationReport(
        schema=REPORT_SCHEMA,
        ok=report.ok,
        mode="verify",
        engine="sqlite",
        executed_at_utc=_utc_now_iso(),
        duration_seconds=round(time.monotonic() - started, 4),
        backup_path=str(backup_path),
        manifest_path=str(manifest_path),
        backup_bytes=backup_bytes,
        backup_sha256=backup_sha256,
        source_rows=report.source_rows,
        restored_rows=report.restored_rows,
        tables_verified=report.tables_verified,
        checks={
            "backup_created": True,
            **report.checks,
        },
    )


def run_sqlite_restore_only(
    *,
    backup_path: Path,
    manifest_path: Path,
    work_dir: Path,
    min_rows: int = 1,
    keep_restored: bool = False,
) -> VerificationReport:
    """Valida manifesto/checksum e executa restore SQLite isolado com checagem de paridade."""
    started = time.monotonic()
    manifest = load_manifest(manifest_path)
    if manifest.engine != "sqlite":
        raise FailClosedVerificationError(
            "INVALID_MANIFEST",
            f"Manifesto declara motor {manifest.engine!r}, mas o modo atual exige 'sqlite'.",
        )
    verified_sha256 = verify_backup_integrity(backup_path, manifest)

    work_dir.mkdir(parents=True, exist_ok=True)
    isolated_dir = Path(tempfile.mkdtemp(prefix="arkhe-sqlite-restore-", dir=work_dir))
    restored_path = isolated_dir / "restored.sqlite"
    try:
        try:
            bkp_conn = sqlite3.connect(backup_path)
            dst_conn = sqlite3.connect(restored_path)
            try:
                bkp_conn.backup(dst_conn)
            finally:
                dst_conn.close()
                bkp_conn.close()
        except sqlite3.DatabaseError as exc:
            raise FailClosedVerificationError(
                "RESTORE_COMMAND_FAILED", f"Falha ao restaurar snapshot SQLite: {exc}"
            ) from exc

        restored_tables = inspect_sqlite_tables(restored_path)
        expected_total, actual_total = _compare_table_snapshots(
            manifest.tables, restored_tables, min_rows=min_rows
        )
    finally:
        if not keep_restored:
            shutil.rmtree(isolated_dir, ignore_errors=True)

    return VerificationReport(
        schema=REPORT_SCHEMA,
        ok=True,
        mode="restore-only",
        engine="sqlite",
        executed_at_utc=_utc_now_iso(),
        duration_seconds=round(time.monotonic() - started, 4),
        backup_path=str(backup_path),
        manifest_path=str(manifest_path),
        backup_bytes=manifest.backup_bytes,
        backup_sha256=verified_sha256,
        source_rows=expected_total,
        restored_rows=actual_total,
        tables_verified=len(manifest.tables),
        checks={
            "manifest_valid": True,
            "checksum_verified": True,
            "restore_isolated_ok": True,
            "integrity_check_ok": True,
            "data_parity_ok": True,
        },
    )


def _run_subprocess(
    command: list[str], *, error_code: str, action_label: str
) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError as exc:
        raise FailClosedVerificationError(
            error_code, f"Falha ao executar {action_label} ({command[0]}): {exc}"
        ) from exc
    if proc.returncode != 0:
        stderr_snippet = (proc.stderr or proc.stdout or "").strip()[:500]
        raise FailClosedVerificationError(
            error_code,
            f"Comando {action_label} retornou rc={proc.returncode}: {stderr_snippet}",
        )
    return proc


def seed_postgres_smoke(source_url: str) -> None:
    """Popula tabelas determinísticas de fumaça em PostgreSQL antes do backup."""
    sql = """
    CREATE TABLE IF NOT EXISTS public.arkhe_backup_smoke_receipts (
        receipt_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        digest_sha256 TEXT NOT NULL,
        seq_no INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS public.arkhe_backup_smoke_checkpoints (
        checkpoint_id TEXT PRIMARY KEY,
        mmr_root TEXT NOT NULL,
        leaf_count INTEGER NOT NULL
    );
    TRUNCATE TABLE public.arkhe_backup_smoke_receipts, public.arkhe_backup_smoke_checkpoints;
    INSERT INTO public.arkhe_backup_smoke_receipts (receipt_id, tenant_id, digest_sha256, seq_no) VALUES
        ('rcpt-001', 'tenant-alpha', repeat('a', 64), 1),
        ('rcpt-002', 'tenant-alpha', repeat('b', 64), 2),
        ('rcpt-003', 'tenant-beta', repeat('c', 64), 3);
    INSERT INTO public.arkhe_backup_smoke_checkpoints (checkpoint_id, mmr_root, leaf_count) VALUES
        ('ckpt-001', repeat('d', 64), 2),
        ('ckpt-002', repeat('e', 64), 3);
    """
    _run_subprocess(
        ["psql", source_url, "-v", "ON_ERROR_STOP=1", "-c", sql],
        error_code="BACKUP_COMMAND_FAILED",
        action_label="semeadura de dados de fumaça PostgreSQL",
    )


def inspect_postgres_tables(db_url: str) -> tuple[TableSnapshot, ...]:
    """Inspeciona tabelas de public em PostgreSQL com contagem e digest determinístico de linhas."""
    tables_proc = _run_subprocess(
        [
            "psql",
            db_url,
            "-v",
            "ON_ERROR_STOP=1",
            "-tAc",
            (
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public' AND table_type = 'BASE TABLE' "
                "ORDER BY table_name;"
            ),
        ],
        error_code="INTEGRITY_CHECK_FAILED",
        action_label="listagem de tabelas PostgreSQL",
    )
    table_names = [line.strip() for line in tables_proc.stdout.splitlines() if line.strip()]
    snapshots: list[TableSnapshot] = []
    for table_name in table_names:
        quoted = _quote_ident(table_name)
        rows_proc = _run_subprocess(
            [
                "psql",
                db_url,
                "-v",
                "ON_ERROR_STOP=1",
                "-tAc",
                f'SELECT row_to_json(t)::text FROM "public".{quoted} AS t ORDER BY 1;',
            ],
            error_code="INTEGRITY_CHECK_FAILED",
            action_label=f"leitura da tabela PostgreSQL {table_name}",
        )
        rows = [line for line in rows_proc.stdout.splitlines() if line]
        rows.sort()
        hasher = hashlib.sha256()
        for row_json in rows:
            hasher.update(row_json.encode("utf-8"))
            hasher.update(b"\n")
        snapshots.append(
            TableSnapshot(
                name=table_name,
                row_count=len(rows),
                content_sha256=hasher.hexdigest(),
            )
        )
    return tuple(snapshots)


def run_postgres_verify(
    *,
    source_url: str,
    admin_url: str,
    backup_path: Path,
    manifest_path: Path,
    restore_db_prefix: str = "arkhe_restore_verify",
    min_rows: int = 1,
    seed_smoke: bool = False,
    keep_restored: bool = False,
) -> VerificationReport:
    """Executa pg_dump, gera manifesto SHA-256 e valida pg_restore real em banco limpo isolado."""
    started = time.monotonic()
    _validate_pg_identifier(restore_db_prefix, "prefixo de banco")

    if seed_smoke:
        seed_postgres_smoke(source_url)

    source_tables = inspect_postgres_tables(source_url)
    source_total = sum(table.row_count for table in source_tables)
    if source_total < min_rows:
        raise FailClosedVerificationError(
            "INSUFFICIENT_ROWS",
            f"Banco PostgreSQL de origem possui {source_total} linhas (mínimo exigido: {min_rows}).",
        )

    backup_path.parent.mkdir(parents=True, exist_ok=True)
    if backup_path.exists():
        backup_path.unlink()

    _run_subprocess(
        [
            "pg_dump",
            "--format=custom",
            "--no-owner",
            "--file",
            str(backup_path),
            source_url,
        ],
        error_code="BACKUP_COMMAND_FAILED",
        action_label="pg_dump",
    )

    backup_bytes, backup_sha256 = sha256_file(backup_path)
    manifest = BackupManifest(
        schema=MANIFEST_SCHEMA,
        engine="postgres",
        created_at_utc=_utc_now_iso(),
        backup_filename=backup_path.name,
        backup_format="pg_dump-custom",
        backup_bytes=backup_bytes,
        checksum_algorithm=CHECKSUM_ALGORITHM,
        backup_sha256=backup_sha256,
        source_target=redact_database_url(source_url),
        total_rows=source_total,
        tables=source_tables,
    )
    write_manifest(manifest_path, manifest)

    report = run_postgres_restore_only(
        admin_url=admin_url,
        backup_path=backup_path,
        manifest_path=manifest_path,
        restore_db_prefix=restore_db_prefix,
        min_rows=min_rows,
        keep_restored=keep_restored,
    )
    return VerificationReport(
        schema=REPORT_SCHEMA,
        ok=report.ok,
        mode="verify",
        engine="postgres",
        executed_at_utc=_utc_now_iso(),
        duration_seconds=round(time.monotonic() - started, 4),
        backup_path=str(backup_path),
        manifest_path=str(manifest_path),
        backup_bytes=backup_bytes,
        backup_sha256=backup_sha256,
        source_rows=report.source_rows,
        restored_rows=report.restored_rows,
        tables_verified=report.tables_verified,
        checks={
            "backup_created": True,
            **report.checks,
        },
    )


def run_postgres_restore_only(
    *,
    admin_url: str,
    backup_path: Path,
    manifest_path: Path,
    restore_db_prefix: str = "arkhe_restore_verify",
    min_rows: int = 1,
    keep_restored: bool = False,
) -> VerificationReport:
    """Valida manifesto/checksum e executa pg_restore real em banco limpo isolado."""
    started = time.monotonic()
    prefix = _validate_pg_identifier(restore_db_prefix, "prefixo de banco")
    manifest = load_manifest(manifest_path)
    if manifest.engine != "postgres":
        raise FailClosedVerificationError(
            "INVALID_MANIFEST",
            f"Manifesto declara motor {manifest.engine!r}, mas o modo atual exige 'postgres'.",
        )
    # Fail-closed ANTES de criar banco efêmero ou chamar pg_restore
    verified_sha256 = verify_backup_integrity(backup_path, manifest)

    suffix = secrets.token_hex(4)
    isolated_db = _validate_pg_identifier(f"{prefix}_{suffix}"[:63], "banco isolado")
    restored_url = _replace_database_in_url(admin_url, isolated_db)

    created_db = False
    try:
        _run_subprocess(
            [
                "psql",
                admin_url,
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                f"CREATE DATABASE {_quote_ident(isolated_db)};",
            ],
            error_code="RESTORE_COMMAND_FAILED",
            action_label=f"criação do banco isolado {isolated_db}",
        )
        created_db = True

        _run_subprocess(
            [
                "pg_restore",
                "--no-owner",
                "--exit-on-error",
                "--dbname",
                restored_url,
                str(backup_path),
            ],
            error_code="RESTORE_COMMAND_FAILED",
            action_label="pg_restore",
        )

        restored_tables = inspect_postgres_tables(restored_url)
        expected_total, actual_total = _compare_table_snapshots(
            manifest.tables, restored_tables, min_rows=min_rows
        )
    finally:
        if created_db and not keep_restored:
            subprocess.run(
                [
                    "psql",
                    admin_url,
                    "-v",
                    "ON_ERROR_STOP=1",
                    "-c",
                    f"DROP DATABASE IF EXISTS {_quote_ident(isolated_db)} WITH (FORCE);",
                ],
                check=False,
                capture_output=True,
                text=True,
            )

    return VerificationReport(
        schema=REPORT_SCHEMA,
        ok=True,
        mode="restore-only",
        engine="postgres",
        executed_at_utc=_utc_now_iso(),
        duration_seconds=round(time.monotonic() - started, 4),
        backup_path=str(backup_path),
        manifest_path=str(manifest_path),
        backup_bytes=manifest.backup_bytes,
        backup_sha256=verified_sha256,
        source_rows=expected_total,
        restored_rows=actual_total,
        tables_verified=len(manifest.tables),
        checks={
            "manifest_valid": True,
            "checksum_verified": True,
            "restore_isolated_ok": True,
            "integrity_check_ok": True,
            "data_parity_ok": True,
        },
    )


def _expect_fail_closed(expected_code: str, fn: Any) -> bool:
    try:
        fn()
    except FailClosedVerificationError as exc:
        if exc.code == expected_code:
            return True
        raise FailClosedVerificationError(
            "INTEGRITY_CHECK_FAILED",
            f"Auto-teste esperava código {expected_code!r}, mas recebeu {exc.code!r}: {exc}",
        ) from exc
    raise FailClosedVerificationError(
        "INTEGRITY_CHECK_FAILED",
        f"Auto-teste falhou: cenário negativo {expected_code!r} foi aceito sem erro.",
    )


def run_self_test() -> dict[str, Any]:
    """Executa auto-teste local determinístico (caminho feliz + cenários fail-closed)."""
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="arkhe-backup-selftest-") as tmp:
        root = Path(tmp)
        source_db = root / "source.sqlite"
        backup_file = root / "backup.sqlite"
        manifest_file = root / "manifest.json"
        work_dir = root / "work"

        # 1. Caminho feliz completo
        happy = run_sqlite_verify(
            source_path=source_db,
            backup_path=backup_file,
            manifest_path=manifest_file,
            work_dir=work_dir,
            min_rows=5,
            seed_smoke=True,
        )

        # 2. Backup corrompido (1 byte invertido) -> CHECKSUM_MISMATCH
        corrupted_backup = root / "corrupted.sqlite"
        raw_bytes = bytearray(backup_file.read_bytes())
        raw_bytes[len(raw_bytes) // 2] ^= 0xFF
        corrupted_backup.write_bytes(bytes(raw_bytes))
        corrupted_rejected = _expect_fail_closed(
            "CHECKSUM_MISMATCH",
            lambda: run_sqlite_restore_only(
                backup_path=corrupted_backup,
                manifest_path=manifest_file,
                work_dir=work_dir,
            ),
        )

        # 3. Backup vazio (0 bytes) -> EMPTY_BACKUP
        empty_backup = root / "empty.sqlite"
        empty_backup.write_bytes(b"")
        empty_rejected = _expect_fail_closed(
            "EMPTY_BACKUP",
            lambda: run_sqlite_restore_only(
                backup_path=empty_backup,
                manifest_path=manifest_file,
                work_dir=work_dir,
            ),
        )

        # 4. Backup truncado -> SIZE_MISMATCH
        truncated_backup = root / "truncated.sqlite"
        truncated_backup.write_bytes(backup_file.read_bytes()[: max(1, len(raw_bytes) // 2)])
        truncated_rejected = _expect_fail_closed(
            "SIZE_MISMATCH",
            lambda: run_sqlite_restore_only(
                backup_path=truncated_backup,
                manifest_path=manifest_file,
                work_dir=work_dir,
            ),
        )

        # 5. Divergência de paridade no restore (contagem esperada adulterada no manifesto)
        tampered_manifest_file = root / "tampered-parity-manifest.json"
        manifest_dict = json.loads(manifest_file.read_text(encoding="utf-8"))
        manifest_dict["tables"][0]["row_count"] += 1
        manifest_dict["total_rows"] += 1
        tampered_manifest_file.write_text(json.dumps(manifest_dict, indent=2), encoding="utf-8")
        parity_rejected = _expect_fail_closed(
            "RESTORE_PARITY_MISMATCH",
            lambda: run_sqlite_restore_only(
                backup_path=backup_file,
                manifest_path=tampered_manifest_file,
                work_dir=work_dir,
            ),
        )

        # 6. Esquema de manifesto inválido -> INVALID_MANIFEST
        bad_schema_file = root / "bad-schema-manifest.json"
        bad_schema_dict = json.loads(manifest_file.read_text(encoding="utf-8"))
        bad_schema_dict["schema"] = "arkhe-invalid-schema/v0"
        bad_schema_file.write_text(json.dumps(bad_schema_dict, indent=2), encoding="utf-8")
        schema_rejected = _expect_fail_closed(
            "INVALID_MANIFEST",
            lambda: run_sqlite_restore_only(
                backup_path=backup_file,
                manifest_path=bad_schema_file,
                work_dir=work_dir,
            ),
        )

        return {
            "schema": REPORT_SCHEMA,
            "ok": True,
            "mode": "self-test",
            "engine": "sqlite",
            "executed_at_utc": _utc_now_iso(),
            "duration_seconds": round(time.monotonic() - started, 4),
            "happy_path": happy.to_dict(),
            "checks": {
                "happy_path_sqlite_verify": happy.ok,
                "rejects_corrupted_backup_checksum": corrupted_rejected,
                "rejects_empty_backup": empty_rejected,
                "rejects_truncated_backup": truncated_rejected,
                "rejects_incomplete_restore_parity": parity_rejected,
                "rejects_invalid_manifest_schema": schema_rejected,
            },
        }


def _write_report_if_requested(output_report: Path | None, payload: dict[str, Any]) -> None:
    if output_report is None:
        return
    output_report.parent.mkdir(parents=True, exist_ok=True)
    output_report.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada CLI com semântica estritamente fail-closed."""
    args = build_parser().parse_args(argv)
    mode: ModeName = "self-test" if args.self_test else args.mode

    try:
        if mode == "self-test":
            payload = run_self_test()
            _write_report_if_requested(args.output_report, payload)
            print(json.dumps(payload, indent=2, ensure_ascii=False))
            return 0

        if args.min_rows < 0:
            raise FailClosedVerificationError(
                "INSUFFICIENT_ROWS", "--min-rows deve ser inteiro não negativo."
            )

        with tempfile.TemporaryDirectory(prefix="arkhe-backup-verify-") as temp_dir:
            work_dir = args.work_dir or Path(temp_dir)
            work_dir.mkdir(parents=True, exist_ok=True)

            if args.engine == "sqlite":
                backup_path = args.backup_file or (work_dir / "backup.sqlite")
                manifest_path = args.manifest or (work_dir / "backup-manifest.json")
                if mode == "verify":
                    source_path = args.sqlite_source or (work_dir / "source.sqlite")
                    report = run_sqlite_verify(
                        source_path=source_path,
                        backup_path=backup_path,
                        manifest_path=manifest_path,
                        work_dir=work_dir,
                        min_rows=args.min_rows,
                        seed_smoke=args.seed_smoke,
                        keep_restored=args.keep_restored,
                    )
                else:
                    if args.backup_file is None or args.manifest is None:
                        raise FailClosedVerificationError(
                            "INVALID_MANIFEST",
                            "O modo restore-only exige --backup-file e --manifest.",
                        )
                    report = run_sqlite_restore_only(
                        backup_path=args.backup_file,
                        manifest_path=args.manifest,
                        work_dir=work_dir,
                        min_rows=args.min_rows,
                        keep_restored=args.keep_restored,
                    )
            elif args.engine == "postgres":
                source_url = args.source_url or os.environ.get("DATABASE_URL")
                admin_url = (
                    args.admin_url
                    or os.environ.get("ARKHE_ADMIN_DATABASE_URL")
                    or (_replace_database_in_url(source_url, "postgres") if source_url else None)
                )
                backup_path = args.backup_file or (work_dir / "backup.dump")
                manifest_path = args.manifest or (work_dir / "backup-manifest.json")
                if mode == "verify":
                    if not source_url or not admin_url:
                        raise FailClosedVerificationError(
                            "BACKUP_COMMAND_FAILED",
                            "O motor postgres em modo verify exige --source-url (ou DATABASE_URL).",
                        )
                    report = run_postgres_verify(
                        source_url=source_url,
                        admin_url=admin_url,
                        backup_path=backup_path,
                        manifest_path=manifest_path,
                        restore_db_prefix=args.restore_db_prefix,
                        min_rows=args.min_rows,
                        seed_smoke=args.seed_smoke,
                        keep_restored=args.keep_restored,
                    )
                else:
                    if not admin_url:
                        raise FailClosedVerificationError(
                            "RESTORE_COMMAND_FAILED",
                            "O motor postgres em modo restore-only exige --admin-url (ou ARKHE_ADMIN_DATABASE_URL).",
                        )
                    if args.backup_file is None or args.manifest is None:
                        raise FailClosedVerificationError(
                            "INVALID_MANIFEST",
                            "O modo restore-only exige --backup-file e --manifest.",
                        )
                    report = run_postgres_restore_only(
                        admin_url=admin_url,
                        backup_path=args.backup_file,
                        manifest_path=args.manifest,
                        restore_db_prefix=args.restore_db_prefix,
                        min_rows=args.min_rows,
                        keep_restored=args.keep_restored,
                    )
            else:
                raise FailClosedVerificationError(
                    "UNSUPPORTED_ENGINE", f"Motor não suportado: {args.engine!r}"
                )

            payload = report.to_dict()
            _write_report_if_requested(args.output_report, payload)
            print(json.dumps(payload, indent=2, ensure_ascii=False))
            return 0
    except FailClosedVerificationError as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
