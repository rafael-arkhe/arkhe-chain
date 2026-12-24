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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

MANIFEST_SCHEMA = "arkhe-backup-restore-manifest/v1"
REPORT_SCHEMA = "arkhe-backup-restore-report/v1"
CHECKSUM_ALGORITHM = "sha256"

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
        if not isinstance(content_sha256, str) or len(content_sha256) != 64:
            raise FailClosedVerificationError(
                "INVALID_MANIFEST",
                f"Digest SHA-256 inválido para tabela {name!r} no manifesto.",
            )
        return cls(name=name, row_count=row_count, content_sha256=content_sha256)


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
        if not isinstance(backup_sha256, str) or len(backup_sha256) != 64:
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


def verify_backup_integrity(backup_path: Path, manifest: BackupManifest) -> str:
    """Valida existência, tamanho não nulo e checksum SHA-256 do backup contra o manifesto."""
    raise NotImplementedError("Implementação pendente no commit 2.")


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
    raise NotImplementedError("Implementação pendente no commit 2.")


def run_sqlite_restore_only(
    *,
    backup_path: Path,
    manifest_path: Path,
    work_dir: Path,
    min_rows: int = 1,
    keep_restored: bool = False,
) -> VerificationReport:
    """Valida manifesto/checksum e executa restore SQLite isolado com checagem de paridade."""
    raise NotImplementedError("Implementação pendente no commit 2.")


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
    raise NotImplementedError("Implementação pendente no commit 2.")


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
    raise NotImplementedError("Implementação pendente no commit 2.")


def run_self_test() -> dict[str, Any]:
    """Executa auto-teste local determinístico (caminho feliz + cenários fail-closed)."""
    raise NotImplementedError("Implementação pendente no commit 2.")


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada CLI."""
    build_parser().parse_args(argv)
    raise NotImplementedError("Implementação pendente no commit 2.")


if __name__ == "__main__":
    raise SystemExit(main())
