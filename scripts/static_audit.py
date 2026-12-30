#!/usr/bin/env python3
"""Auditoria estática fail-closed da estrutura canônica e honestidade epistêmica (ADR-021)."""

from __future__ import annotations

import argparse
import re
from collections.abc import Sequence
from pathlib import Path

COGNITION_CRATES: tuple[str, ...] = (
    "arkhe-perception",
    "arkhe-rag",
    "arkhe-metacognition",
    "arkhe-world-model",
    "arkhe-learning",
    "arkhe-agent",
)

STATUS_HONESTY_MARKERS: tuple[str, ...] = (
    "não demonstrad",
    "<!-- honestidade-epistemica:",
)

EXCLUDED_RUST_DIRS: frozenset[str] = frozenset(
    {".git", "target", "node_modules", "vendor", "tests", "benches", "examples"}
)

# Catálogo congelado de arquivos legados pré-existentes fora do escopo da migração.
# Novos clientes HTTP de produção NÃO podem entrar aqui; os clientes migrados
# (`arkhe-custody/src/service.rs`, `arkhe-anchor-gateway/src/witness.rs`,
# `arkhe-ritual/src/anchor_gateway.rs`, `arkhe-p2p/src/transport.rs`,
# `arkhe-runtime-client/src/http_egress.rs`, `arkhe-runtime-client/src/lib.rs`,
# `arkhe-provenance-mcp/src/billing_stripe.rs`, `arkhe-provenance-mcp/src/meter_worker.rs`,
# `arkhe-license-issuer/src/main.rs`, `arkhe-ollama/src/lib.rs`,
# `arkhe-ollama/src/providers.rs`) são estritamente proibidos.
LEGACY_UNMIGRATED_HTTP_CLIENT_ALLOWLIST: frozenset[str] = frozenset(
    {
        "apps/arkhe-ask/src/providers/local_serving.rs",
        "evidence/arkhe-wormgraph/src/evm_anchor.rs",
        "kernel/arkhe-chain/src/ethereum.rs",
        "orchestration/arkhe-health-agent/src/probers/http.rs",
        "orchestration/arkhe-heartbeat-bridge/src/lib.rs",
        "orchestration/arkhe-lease-distributor/src/lib.rs",
        "orchestration/arkhe-runtime/onchain-client/src/lib.rs",
        "orchestration/arkhe-runtime/src/cognitive_advisory.rs",
        "p2p/crates/l1-distribution/arkhe-omninode-client/src/fetcher.rs",
    }
)

_REQWEST_BUILDER_RE = re.compile(
    r"\b(?:reqwest::(?:blocking::)?Client|blocking::Client|Client)::builder\s*\(\s*\)"
)
_REQWEST_IMPORT_RE = re.compile(r"\breqwest\b")
_CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")

ARKHE_SQL_SRC_PREFIX = "storage/sql/crates/arkhe-sql/src/"
ARKHE_SQL_SRC_PREFIXES: tuple[str, ...] = (
    ARKHE_SQL_SRC_PREFIX,
    "storage/sql/crates/arkhe-sql-pool/src/",
)

# Allowlist congelada de helpers legítimos fora de `arkhe-sql` que já invocam
# explicitamente `arkhe_sql::pool::validate_database_url_environment(...)` antes de
# construir `PgConnectOptions`. Crates migrados (incluindo `state/arkhe-state/src/journal.rs`,
# `apps/arkhe-ask/src/events_pool_config.rs`, `storage/sql/crates/arkhe-sql-migrate/src/main.rs`)
# NÃO podem constar aqui.
DIRECT_PG_CONNECTION_ALLOWLIST: frozenset[str] = frozenset(
    {
        "packaging/core/crates/arkhe-provenance-mcp/src/lib.rs",
    }
)

_DIRECT_PG_CONNECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PgPool::connect",
        re.compile(r"\b(?:sqlx::(?:postgres::)?)?PgPool::connect(?:_lazy)?(?:_with)?\s*\("),
    ),
    (
        "PgConnectOptions::from_str",
        re.compile(r"\b(?:sqlx::(?:postgres::)?)?PgConnectOptions::from_str\s*\("),
    ),
    (
        "parse::<PgConnectOptions>",
        re.compile(r"\.parse::<[^>\n]*PgConnectOptions>\s*\("),
    ),
    (
        "PgPoolOptions::new().connect",
        re.compile(
            r"\b(?:sqlx::(?:postgres::)?)?PgPoolOptions::new\s*\(\s*\)(?:[^;]{0,300})\.connect(?:_lazy)?\s*\("
        ),
    ),
)

_LINE_COMMENT_RE = re.compile(r"//[^\n]*")


def _read_text_or_empty(path: Path) -> str:
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8")


def has_status_honesty_marker(status_text: str) -> bool:
    """Verifica presença de marcador canônico em pt-BR de não-demonstração ou honestidade epistêmica."""
    normalized = status_text.casefold()
    return any(marker in normalized for marker in STATUS_HONESTY_MARKERS)


def _strip_cfg_test_blocks(source: str) -> str:
    """Substitui blocos anotados com `#[cfg(test)]` por linhas em branco preservando numeração."""
    out: list[str] = []
    idx = 0
    length = len(source)
    while idx < length:
        match = _CFG_TEST_RE.search(source, idx)
        if match is None:
            out.append(source[idx:])
            break
        out.append(source[idx : match.start()])
        # Avança até o bloco `{ ... }` ou `;` pertencente ao item `#[cfg(test)]`.
        scan = match.end()
        brace_depth = 0
        seen_brace = False
        while scan < length:
            ch = source[scan]
            if ch == "{":
                brace_depth += 1
                seen_brace = True
            elif ch == "}":
                brace_depth -= 1
                if seen_brace and brace_depth == 0:
                    scan += 1
                    break
            elif ch == ";" and not seen_brace:
                scan += 1
                break
            scan += 1
        skipped = source[match.start() : scan]
        out.append("\n" * skipped.count("\n"))
        idx = scan
    return "".join(out)


def audit_unhardened_http_clients(
    root: Path,
    allowlist: frozenset[str] = LEGACY_UNMIGRATED_HTTP_CLIENT_ALLOWLIST,
) -> list[str]:
    """Retorna violações `arquivo:linha` onde um builder `reqwest` omite `.dns_resolver(` ou `.no_proxy()`."""
    violations: list[str] = []
    for rs_path in sorted(root.rglob("*.rs")):
        rel_parts = rs_path.relative_to(root).parts
        if any(part in EXCLUDED_RUST_DIRS for part in rel_parts):
            continue
        if rs_path.name.endswith("_test.rs"):
            continue
        rel_posix = rs_path.relative_to(root).as_posix()
        if rel_posix in allowlist:
            continue
        source = _read_text_or_empty(rs_path)
        if "Client::builder" not in source:
            continue
        prod_source = _strip_cfg_test_blocks(source)
        has_reqwest = bool(_REQWEST_IMPORT_RE.search(prod_source))
        for match in _REQWEST_BUILDER_RE.finditer(prod_source):
            matched = match.group(0)
            if not matched.startswith("reqwest::") and not has_reqwest:
                continue
            # Inspeciona a cadeia do builder até `.build(` (ou até 800 caracteres).
            window_end = prod_source.find(".build(", match.end())
            if window_end == -1:
                window_end = min(len(prod_source), match.end() + 800)
            else:
                window_end = min(len(prod_source), window_end + 8)
            snippet = prod_source[match.start() : window_end]
            if ".dns_resolver(" not in snippet or ".no_proxy()" not in snippet:
                line_no = prod_source[: match.start()].count("\n") + 1
                violations.append(f"{rel_posix}:{line_no}")
    return violations


def _strip_line_comments(source: str) -> str:
    """Remove comentários de linha `//...` preservando a numeração original das linhas."""
    return _LINE_COMMENT_RE.sub("", source)


def audit_direct_pg_connections(
    root: Path,
    allowlist: frozenset[str] = DIRECT_PG_CONNECTION_ALLOWLIST,
) -> list[str]:
    """Retorna violações `arquivo:linha (padrão)` de conexão PostgreSQL direta em `src/` fora de `arkhe-sql`."""
    violations: list[str] = []
    for rs_path in sorted(root.rglob("*.rs")):
        rel_parts = rs_path.relative_to(root).parts
        if any(part in EXCLUDED_RUST_DIRS for part in rel_parts):
            continue
        if "src" not in rel_parts:
            continue
        if rs_path.name.endswith("_test.rs"):
            continue
        rel_posix = rs_path.relative_to(root).as_posix()
        if rel_posix.startswith(ARKHE_SQL_SRC_PREFIXES) or rel_posix in allowlist:
            continue
        source = _read_text_or_empty(rs_path)
        if "PgPool" not in source and "PgConnectOptions" not in source:
            continue
        prod_source = _strip_line_comments(_strip_cfg_test_blocks(source))
        file_hits: list[tuple[int, str]] = []
        for label, pattern in _DIRECT_PG_CONNECTION_PATTERNS:
            for match in pattern.finditer(prod_source):
                line_no = prod_source[: match.start()].count("\n") + 1
                file_hits.append((line_no, label))
        for line_no, label in sorted(set(file_hits)):
            violations.append(f"{rel_posix}:{line_no} ({label})")
    return violations


def run_audit(root: Path) -> dict[str, bool]:
    """Executa verificações estáticas canônicas sobre a raiz `root` do repositório."""
    checks: dict[str, bool] = {}

    checks["workspace exists"] = (root / "Cargo.toml").exists()
    checks["containment exists"] = (root / "kernel/arkhe-kernel/src/lib.rs").exists()
    checks["worker record exists"] = "WorkerExecutionRecord" in _read_text_or_empty(
        root / "kernel/arkhe-core/src/worker.rs"
    )
    checks["wormgraph boundary exists"] = "EvidenceCommitter" in _read_text_or_empty(
        root / "evidence/arkhe-wormgraph/src/lib.rs"
    )
    checks["cognition modules complete"] = all(
        (root / "cognition" / name / "src/lib.rs").exists() for name in COGNITION_CRATES
    )
    checks["work layer exists"] = (root / "work/arkhe-work/src/lib.rs").exists()
    checks["governance exists"] = (root / "governance/arkhe-governance/src/lib.rs").exists()
    checks["compose exists"] = (root / "docker-compose.yml").exists()
    checks["status honesty"] = has_status_honesty_marker(
        _read_text_or_empty(root / "docs/STATUS.md")
    )
    checks["hardened http egress clients"] = not audit_unhardened_http_clients(root)
    checks["centralized sqlx pg connections"] = not audit_direct_pg_connections(root)
    return checks


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Auditoria estática fail-closed da estrutura do repositório e honestidade epistêmica."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Raiz do repositório a auditar (padrão: raiz deste repositório).",
    )
    args = parser.parse_args(argv)

    checks = run_audit(args.root)
    bad = []
    for key, passed in checks.items():
        print(("PASS" if passed else "FAIL"), key)
        if not passed:
            bad.append(key)
    if "hardened http egress clients" in bad:
        for violation in audit_unhardened_http_clients(args.root):
            print(
                f"  VIOLATION reqwest Client::builder() sem .dns_resolver( ou .no_proxy(): {violation}"
            )
    if "centralized sqlx pg connections" in bad:
        for violation in audit_direct_pg_connections(args.root):
            print(
                f"  VIOLATION conexão PostgreSQL direta fora de arkhe-sql (use arkhe_sql::pool): {violation}"
            )
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
