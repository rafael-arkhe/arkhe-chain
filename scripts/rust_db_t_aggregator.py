#!/usr/bin/env python3
"""Agregador leve e fail-closed de testes Rust mapeados para protocolos DB-T01..DB-T31 + DB-T14b.

Valida o manifesto declarativo (`config/rust-db-t-mapping.json`, schema v1.3) contra os
arquivos de teste Rust reais e a especificação canônica (`docs/specs/AACA-ASI-DB-ARCH-CANONICAL.md`),
agregando resultados de execução via `cargo test` e calculando `mapped_coverage` e
`failure_injection_coverage` sem inflar cenários `NOT_RUN`, `IGNORED` ou reutilizar a mesma
função de teste Rust entre múltiplos protocolos `DB-T`.

Contratos fail-closed (schema v1.3):
- Unicidade 1:1: cada tupla `(package, source_file, test_function)` mapeada em protocolos
  `MAPPED` deve ser única; reutilizações falham fechado com `ERR_DUPLICATE_RUST_TEST_MAPPING`.
- Guarda semântica: cada protocolo `MAPPED` deve declarar explicitamente `invariant_ids` e
  `threat_id` coerentes com a tabela canônica de `docs/specs/AACA-ASI-DB-ARCH-CANONICAL.md`;
  qualquer divergência falha fechado com `ERR_SEMANTIC_SPEC_MISMATCH`.

Usa apenas a biblioteca padrão do Python 3.10+.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_VERSION = "1.3"
DEFAULT_MANIFEST_REL = "config/rust-db-t-mapping.json"
DEFAULT_CANONICAL_SPEC_REL = "docs/specs/AACA-ASI-DB-ARCH-CANONICAL.md"
EXPECTED_TOTAL_PROTOCOLS = 32
EXPECTED_PROTOCOL_IDS: tuple[str, ...] = (
    *(f"DB-T{idx:02d}" for idx in range(1, 15)),
    "DB-T14b",
    *(f"DB-T{idx:02d}" for idx in range(15, 32)),
)
ALLOWED_MANIFEST_STATUSES: frozenset[str] = frozenset({"MAPPED", "NOT_RUN"})
ALLOWED_TEST_KINDS: frozenset[str] = frozenset({"lib", "integration"})

ERR_MANIFEST_MISSING = "DB_T_MANIFEST_MISSING"
ERR_INVALID_JSON = "DB_T_MANIFEST_INVALID_JSON"
ERR_SCHEMA_VIOLATION = "DB_T_MANIFEST_SCHEMA_VIOLATION"
ERR_DUPLICATE_PROTOCOL = "DB_T_DUPLICATE_PROTOCOL_ID"
ERR_PROTOCOL_SET_MISMATCH = "DB_T_PROTOCOL_SET_MISMATCH"
ERR_PATH_TRAVERSAL = "DB_T_PATH_TRAVERSAL"
ERR_MAPPED_FILE_MISSING = "DB_T_MAPPED_TEST_FILE_MISSING"
ERR_MAPPED_TEST_MISSING = "DB_T_MAPPED_TEST_FUNCTION_MISSING"
ERR_IGNORED_MISMATCH = "DB_T_MAPPED_TEST_IGNORE_MISMATCH"
ERR_DUPLICATE_RUST_TEST_MAPPING = "DB_T_DUPLICATE_RUST_TEST_MAPPING"
ERR_SEMANTIC_SPEC_MISMATCH = "ERR_SEMANTIC_SPEC_MISMATCH"
ERR_MERGE_FILE_MISSING = "DB_T_MERGE_FILE_MISSING"
ERR_MERGE_INVALID_JSON = "DB_T_MERGE_INVALID_JSON"
ERR_MERGE_SCHEMA_MISMATCH = "DB_T_MERGE_SCHEMA_MISMATCH"
ERR_MERGE_SHA_MISMATCH = "DB_T_MERGE_SHA_MISMATCH"
ERR_MERGE_MANIFEST_MISMATCH = "DB_T_MERGE_MANIFEST_MISMATCH"
ERR_MERGE_PROTOCOL_CONFLICT = "DB_T_MERGE_PROTOCOL_CONFLICT"
ERR_MERGE_PROTOCOL_SET_MISMATCH = "DB_T_MERGE_PROTOCOL_SET_MISMATCH"

ALLOWED_EXECUTION_STATUSES: frozenset[str] = frozenset({"PASSED", "FAILED", "IGNORED", "NOT_RUN"})
_MERGE_STATIC_FIELDS: tuple[str, ...] = (
    "invariant_ids",
    "threat_id",
    "package",
    "test_kind",
    "test_target",
    "source_file",
)

_SPEC_PROTOCOL_ROW_RE = re.compile(
    r"^\|\s*`(DB-T\d{2}b?)`\s*\|[^|]+\|\s*([^|]+?)\s*\|",
)
_INVARIANT_ID_RE = re.compile(r"\bDB-ASI-I\d{2}\b")
_THREAT_ID_RE = re.compile(r"\bTM-DB-\d{2}\b")

_TEST_ATTR_RE = re.compile(
    r"\A#\[\s*(?:(?:tokio|async_std|core::prelude::v1)::)?test(?:\s*\([^]]*\))?\s*\]\Z",
    re.DOTALL,
)
_IGNORE_ATTR_RE = re.compile(
    r"\A#\[\s*ignore(?:\s*=\s*.*)?\s*\]\Z",
    re.DOTALL,
)
_FN_DECL_RE = re.compile(
    r"^(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_RUST_IDENT_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")


@dataclass(frozen=True)
class MappingViolation:
    """Violação determinística e fail-closed do manifesto de mapeamento DB-T."""

    protocol_id: str
    code: str
    message: str
    file: str = DEFAULT_MANIFEST_REL

    def format_annotation(self) -> str:
        return (
            f"::error file={self.file}::"
            f"[rust-db-t-aggregator] [{self.protocol_id}] [{self.code}] {self.message}"
        )


@dataclass(frozen=True)
class CommandResult:
    """Resultado mínimo da execução de um comando `cargo test`."""

    returncode: int
    stdout: str
    stderr: str


CommandRunner = Callable[[Sequence[str], Path], CommandResult]


def _default_command_runner(cmd: Sequence[str], cwd: Path) -> CommandResult:
    proc = subprocess.run(
        list(cmd),
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    return CommandResult(
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_valid_rust_test_path(value: Any) -> bool:
    if not isinstance(value, str) or not value or value != value.strip():
        return False
    segments = value.split("::")
    return bool(segments) and all(_RUST_IDENT_RE.fullmatch(seg) is not None for seg in segments)


def _normalize_rel_path(rel_path: str) -> str | None:
    if "\x00" in rel_path or "\\" in rel_path:
        return None
    stripped = rel_path.strip()
    if not stripped or stripped.startswith("/"):
        return None
    parts = Path(stripped).parts
    if not parts or any(part in {"..", "."} for part in parts):
        return None
    return "/".join(parts)


def _resolve_safe_repo_path(repo_root: Path, rel_path: str) -> Path | None:
    normalized = _normalize_rel_path(rel_path)
    if normalized is None:
        return None
    resolved_root = repo_root.resolve()
    candidate = (resolved_root / normalized).resolve()
    try:
        candidate.relative_to(resolved_root)
    except ValueError:
        return None
    return candidate


def _strip_rust_comments(source: str) -> str:
    """Remove comentários de linha (`//`) e bloco (`/* ... */`) preservando strings e quebras."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_string = False
    block_depth = 0
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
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
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def extract_rust_tests(source_text: str) -> dict[str, bool]:
    """Extrai funções de teste Rust anotadas com `#[test]` / `#[tokio::test]`.

    Retorna um dicionário `{nome_da_funcao: possui_ignore}` ignorando comentários.
    """
    cleaned = _strip_rust_comments(source_text)
    tests: dict[str, bool] = {}

    in_test_attr = False
    has_ignore_attr = False
    attr_buf: list[str] = []
    bracket_depth = 0

    for raw_line in cleaned.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if bracket_depth > 0:
            attr_buf.append(line)
            bracket_depth += line.count("[") - line.count("]")
            if bracket_depth <= 0:
                bracket_depth = 0
                full_attr = " ".join(attr_buf)
                attr_buf.clear()
                if _TEST_ATTR_RE.fullmatch(full_attr):
                    in_test_attr = True
                elif _IGNORE_ATTR_RE.fullmatch(full_attr):
                    has_ignore_attr = True
            continue

        if line.startswith("#["):
            bracket_depth = line.count("[") - line.count("]")
            if bracket_depth <= 0:
                bracket_depth = 0
                if _TEST_ATTR_RE.fullmatch(line):
                    in_test_attr = True
                elif _IGNORE_ATTR_RE.fullmatch(line):
                    has_ignore_attr = True
            else:
                attr_buf = [line]
            continue

        fn_match = _FN_DECL_RE.match(line)
        if fn_match:
            if in_test_attr:
                tests[fn_match.group(1)] = has_ignore_attr
            in_test_attr = False
            has_ignore_attr = False
            continue

        in_test_attr = False
        has_ignore_attr = False

    return tests


def _load_manifest_bytes_and_doc(
    manifest_path: Path,
) -> tuple[str | None, dict[str, Any] | None, list[MappingViolation]]:
    if not manifest_path.is_file():
        return (
            None,
            None,
            [
                MappingViolation(
                    protocol_id="MANIFEST",
                    code=ERR_MANIFEST_MISSING,
                    message=f"FAIL_CLOSED: manifesto não encontrado em '{manifest_path}'.",
                    file=str(manifest_path),
                )
            ],
        )

    raw_bytes = manifest_path.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return (
            digest,
            None,
            [
                MappingViolation(
                    protocol_id="MANIFEST",
                    code=ERR_INVALID_JSON,
                    message=f"FAIL_CLOSED: JSON inválido no manifesto: {exc}",
                    file=str(manifest_path),
                )
            ],
        )

    if not isinstance(doc, dict):
        return (
            digest,
            None,
            [
                MappingViolation(
                    protocol_id="MANIFEST",
                    code=ERR_SCHEMA_VIOLATION,
                    message="FAIL_CLOSED: raiz do manifesto deve ser um objeto JSON.",
                    file=str(manifest_path),
                )
            ],
        )
    return digest, doc, []


def load_canonical_protocol_expectations(
    spec_path: Path,
) -> dict[str, tuple[frozenset[str], str]]:
    """Carrega em passada única `O(S)` o mapa `protocol_id -> (invariant_ids, threat_id)`.

    Faz varredura linear sobre a tabela canônica de protocolos (`DB-T01..DB-T31` + `DB-T14b`)
    em `docs/specs/AACA-ASI-DB-ARCH-CANONICAL.md`, retornando tabela hash para lookup `O(1)`.
    Falha fechado (`FileNotFoundError` ou `ValueError`) se o arquivo estiver ausente, contiver
    linhas malformadas/duplicadas ou não cobrir integralmente os 32 protocolos canônicos.
    """
    spec_text = spec_path.read_text(encoding="utf-8")
    expectations: dict[str, tuple[frozenset[str], str]] = {}
    in_protocol_section = False

    for line in spec_text.splitlines():
        if line.startswith("## 9. "):
            in_protocol_section = True
            continue
        if in_protocol_section and line.startswith("## "):
            break
        if not in_protocol_section or not line.startswith("| `DB-T"):
            continue

        match = _SPEC_PROTOCOL_ROW_RE.match(line)
        if match is None:
            raise ValueError(
                f"FAIL_CLOSED: linha de protocolo malformada na especificação canônica: {line!r}"
            )
        protocol_id = match.group(1)
        if protocol_id in expectations:
            raise ValueError(
                f"FAIL_CLOSED: protocolo duplicado '{protocol_id}' na especificação canônica."
            )
        target_col = match.group(2)
        invariants = frozenset(_INVARIANT_ID_RE.findall(target_col))
        threats = _THREAT_ID_RE.findall(target_col)
        if not invariants or len(threats) != 1:
            raise ValueError(
                f"FAIL_CLOSED: alvo (DB-ASI / TM-DB) inválido para '{protocol_id}': {target_col!r}"
            )
        expectations[protocol_id] = (invariants, threats[0])

    expected_set = set(EXPECTED_PROTOCOL_IDS)
    found_set = set(expectations.keys())
    if found_set != expected_set:
        missing = sorted(expected_set - found_set)
        unexpected = sorted(found_set - expected_set)
        raise ValueError(
            "FAIL_CLOSED: tabela canônica de protocolos incompleta na especificação "
            f"(ausentes={missing}, inesperados={unexpected})."
        )
    return expectations


def validate_manifest(
    repo_root: Path,
    manifest_path: Path | None = None,
    spec_path: Path | None = None,
) -> tuple[dict[str, Any] | None, str | None, list[MappingViolation]]:
    """Valida estaticamente o manifesto DB-T -> cargo test (schema v1.3) em modo fail-closed.

    Além de integridade estrutural, existência real das funções `#[test]`/`#[tokio::test]`
    e paridade de `#[ignore]`, enforça unicidade fail-closed da tupla
    `(package, source_file, test_function)` entre protocolos `MAPPED` via
    `ERR_DUPLICATE_RUST_TEST_MAPPING` e valida semanticamente `invariant_ids` e `threat_id`
    contra a tabela canônica de `docs/specs/AACA-ASI-DB-ARCH-CANONICAL.md` via
    `ERR_SEMANTIC_SPEC_MISMATCH`.
    """
    resolved_root = repo_root.resolve()
    resolved_manifest = (
        manifest_path.resolve()
        if manifest_path is not None
        else (resolved_root / DEFAULT_MANIFEST_REL).resolve()
    )
    resolved_spec = (
        spec_path.resolve()
        if spec_path is not None
        else (resolved_root / DEFAULT_CANONICAL_SPEC_REL).resolve()
    )
    try:
        manifest_rel = resolved_manifest.relative_to(resolved_root).as_posix()
    except ValueError:
        manifest_rel = str(resolved_manifest)
    try:
        spec_rel = resolved_spec.relative_to(resolved_root).as_posix()
    except ValueError:
        spec_rel = str(resolved_spec)

    digest, doc, load_violations = _load_manifest_bytes_and_doc(resolved_manifest)
    if load_violations or doc is None:
        return None, digest, load_violations

    violations: list[MappingViolation] = []

    canonical_expectations: dict[str, tuple[frozenset[str], str]] | None = None
    try:
        canonical_expectations = load_canonical_protocol_expectations(resolved_spec)
    except (OSError, ValueError) as exc:
        violations.append(
            MappingViolation(
                protocol_id="SPEC",
                code=ERR_SEMANTIC_SPEC_MISMATCH,
                message=(
                    "FAIL_CLOSED: falha ao carregar expectativas semânticas da "
                    f"especificação canônica '{spec_rel}': {exc}"
                ),
                file=spec_rel,
            )
        )

    if doc.get("schema_version") != SCHEMA_VERSION:
        violations.append(
            MappingViolation(
                protocol_id="MANIFEST",
                code=ERR_SCHEMA_VIOLATION,
                message=(
                    f"FAIL_CLOSED: schema_version esperado '{SCHEMA_VERSION}', "
                    f"obtido {doc.get('schema_version')!r}."
                ),
                file=manifest_rel,
            )
        )

    total_protocols = doc.get("total_protocols")
    if isinstance(total_protocols, bool) or total_protocols != EXPECTED_TOTAL_PROTOCOLS:
        violations.append(
            MappingViolation(
                protocol_id="MANIFEST",
                code=ERR_SCHEMA_VIOLATION,
                message=(
                    f"FAIL_CLOSED: total_protocols deve ser {EXPECTED_TOTAL_PROTOCOLS}, "
                    f"obtido {total_protocols!r}."
                ),
                file=manifest_rel,
            )
        )

    protocols = doc.get("protocols")
    if not isinstance(protocols, list):
        violations.append(
            MappingViolation(
                protocol_id="MANIFEST",
                code=ERR_SCHEMA_VIOLATION,
                message="FAIL_CLOSED: campo 'protocols' deve ser uma lista.",
                file=manifest_rel,
            )
        )
        return doc, digest, violations

    seen_ids: set[str] = set()
    seen_test_mappings: dict[tuple[str, str, str], str] = {}
    extracted_cache: dict[Path, dict[str, bool]] = {}

    for idx, entry in enumerate(protocols):
        if not isinstance(entry, dict):
            violations.append(
                MappingViolation(
                    protocol_id=f"INDEX-{idx}",
                    code=ERR_SCHEMA_VIOLATION,
                    message="FAIL_CLOSED: entrada em 'protocols' deve ser um objeto JSON.",
                    file=manifest_rel,
                )
            )
            continue

        protocol_id = entry.get("protocol_id")
        if not _is_non_empty_str(protocol_id):
            violations.append(
                MappingViolation(
                    protocol_id=f"INDEX-{idx}",
                    code=ERR_SCHEMA_VIOLATION,
                    message="FAIL_CLOSED: 'protocol_id' ausente ou inválido.",
                    file=manifest_rel,
                )
            )
            continue

        if protocol_id in seen_ids:
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_DUPLICATE_PROTOCOL,
                    message=f"FAIL_CLOSED: protocol_id duplicado '{protocol_id}'.",
                    file=manifest_rel,
                )
            )
            continue
        seen_ids.add(protocol_id)

        status = entry.get("status")
        if status not in ALLOWED_MANIFEST_STATUSES:
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_SCHEMA_VIOLATION,
                    message=(
                        f"FAIL_CLOSED: status inválido {status!r}; "
                        f"esperado um de {sorted(ALLOWED_MANIFEST_STATUSES)}."
                    ),
                    file=manifest_rel,
                )
            )
            continue

        cargo_test = entry.get("cargo_test")
        if status == "NOT_RUN":
            if cargo_test is not None:
                violations.append(
                    MappingViolation(
                        protocol_id=protocol_id,
                        code=ERR_SCHEMA_VIOLATION,
                        message="FAIL_CLOSED: protocolo NOT_RUN deve ter cargo_test = null.",
                        file=manifest_rel,
                    )
                )
            continue

        invariant_ids = entry.get("invariant_ids")
        if (
            not isinstance(invariant_ids, list)
            or not invariant_ids
            or not all(
                isinstance(inv, str) and _INVARIANT_ID_RE.fullmatch(inv) is not None
                for inv in invariant_ids
            )
            or len(set(invariant_ids)) != len(invariant_ids)
        ):
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_SCHEMA_VIOLATION,
                    message=(
                        "FAIL_CLOSED: protocolo MAPPED exige 'invariant_ids' como lista "
                        "não vazia e sem duplicatas de identificadores DB-ASI-Ixx."
                    ),
                    file=manifest_rel,
                )
            )
            continue

        threat_id = entry.get("threat_id")
        if not isinstance(threat_id, str) or _THREAT_ID_RE.fullmatch(threat_id) is None:
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_SCHEMA_VIOLATION,
                    message=(
                        "FAIL_CLOSED: protocolo MAPPED exige 'threat_id' no formato "
                        "canônico TM-DB-xx."
                    ),
                    file=manifest_rel,
                )
            )
            continue

        if canonical_expectations is not None:
            expected_pair = canonical_expectations.get(protocol_id)
            if expected_pair is None:
                violations.append(
                    MappingViolation(
                        protocol_id=protocol_id,
                        code=ERR_SEMANTIC_SPEC_MISMATCH,
                        message=(
                            f"FAIL_CLOSED: protocolo '{protocol_id}' ausente na tabela "
                            f"canônica de '{spec_rel}'."
                        ),
                        file=manifest_rel,
                    )
                )
            else:
                expected_invariants, expected_threat = expected_pair
                declared_invariants = frozenset(invariant_ids)
                if declared_invariants != expected_invariants or threat_id != expected_threat:
                    violations.append(
                        MappingViolation(
                            protocol_id=protocol_id,
                            code=ERR_SEMANTIC_SPEC_MISMATCH,
                            message=(
                                f"FAIL_CLOSED: desalinhamento semântico para '{protocol_id}' "
                                f"contra '{spec_rel}': declarado "
                                f"(invariant_ids={sorted(declared_invariants)}, "
                                f"threat_id={threat_id!r}), esperado "
                                f"(invariant_ids={sorted(expected_invariants)}, "
                                f"threat_id={expected_threat!r})."
                            ),
                            file=manifest_rel,
                        )
                    )

        if not isinstance(cargo_test, dict):
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_SCHEMA_VIOLATION,
                    message="FAIL_CLOSED: protocolo MAPPED exige objeto 'cargo_test'.",
                    file=manifest_rel,
                )
            )
            continue

        package = cargo_test.get("package")
        test_kind = cargo_test.get("test_kind")
        test_target = cargo_test.get("test_target")
        source_file = cargo_test.get("source_file")
        test_functions = cargo_test.get("test_functions")
        requires_ignored = cargo_test.get("requires_ignored")
        external_deps = cargo_test.get("external_dependencies")

        if not _is_non_empty_str(package):
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_SCHEMA_VIOLATION,
                    message="FAIL_CLOSED: 'package' deve ser string não vazia.",
                    file=manifest_rel,
                )
            )
            continue

        if test_kind not in ALLOWED_TEST_KINDS:
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_SCHEMA_VIOLATION,
                    message=(
                        f"FAIL_CLOSED: 'test_kind' inválido {test_kind!r}; "
                        f"esperado um de {sorted(ALLOWED_TEST_KINDS)}."
                    ),
                    file=manifest_rel,
                )
            )
            continue

        if test_kind == "integration" and not _is_non_empty_str(test_target):
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_SCHEMA_VIOLATION,
                    message=(
                        "FAIL_CLOSED: 'test_target' deve ser string não vazia "
                        "quando test_kind == 'integration'."
                    ),
                    file=manifest_rel,
                )
            )
            continue

        if test_kind == "lib" and test_target is not None:
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_SCHEMA_VIOLATION,
                    message="FAIL_CLOSED: 'test_target' deve ser null quando test_kind == 'lib'.",
                    file=manifest_rel,
                )
            )
            continue

        if not isinstance(requires_ignored, bool):
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_SCHEMA_VIOLATION,
                    message="FAIL_CLOSED: 'requires_ignored' deve ser booleano.",
                    file=manifest_rel,
                )
            )
            continue

        if not isinstance(external_deps, list) or not all(
            _is_non_empty_str(dep) for dep in external_deps
        ):
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_SCHEMA_VIOLATION,
                    message="FAIL_CLOSED: 'external_dependencies' deve ser lista de strings.",
                    file=manifest_rel,
                )
            )
            continue

        if (
            not isinstance(test_functions, list)
            or not test_functions
            or not all(_is_valid_rust_test_path(fn) for fn in test_functions)
        ):
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_SCHEMA_VIOLATION,
                    message=(
                        "FAIL_CLOSED: 'test_functions' deve ser lista não vazia de "
                        "caminhos/nomes válidos de funções Rust."
                    ),
                    file=manifest_rel,
                )
            )
            continue

        if not _is_non_empty_str(source_file):
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_SCHEMA_VIOLATION,
                    message="FAIL_CLOSED: 'source_file' deve ser caminho relativo não vazio.",
                    file=manifest_rel,
                )
            )
            continue

        resolved_source = _resolve_safe_repo_path(resolved_root, source_file)
        if resolved_source is None:
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_PATH_TRAVERSAL,
                    message=(
                        f"FAIL_CLOSED: caminho inseguro ou fora do repositório: '{source_file}'."
                    ),
                    file=manifest_rel,
                )
            )
            continue

        if not resolved_source.is_file():
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_MAPPED_FILE_MISSING,
                    message=(
                        f"FAIL_CLOSED: arquivo de teste Rust mapeado ausente: '{source_file}'."
                    ),
                    file=source_file,
                )
            )
            continue

        if resolved_source not in extracted_cache:
            extracted_cache[resolved_source] = extract_rust_tests(
                resolved_source.read_text(encoding="utf-8")
            )
        discovered_tests = extracted_cache[resolved_source]

        normalized_source = resolved_source.relative_to(resolved_root).as_posix()
        any_ignored = False
        for fn_name in test_functions:
            leaf_fn_name = fn_name.rsplit("::", 1)[-1]
            mapping_key = (package.strip(), normalized_source, leaf_fn_name)
            first_protocol = seen_test_mappings.get(mapping_key)
            if first_protocol is not None:
                if first_protocol == protocol_id:
                    dup_msg = (
                        f"FAIL_CLOSED: função de teste Rust '{fn_name}' em '{source_file}' "
                        f"(pacote '{package}') duplicada dentro do protocolo '{protocol_id}'."
                    )
                else:
                    dup_msg = (
                        f"FAIL_CLOSED: função de teste Rust '{fn_name}' em '{source_file}' "
                        f"(pacote '{package}') já está mapeada em '{first_protocol}'; "
                        "reutilização entre protocolos DB-T distintos é proibida."
                    )
                violations.append(
                    MappingViolation(
                        protocol_id=protocol_id,
                        code=ERR_DUPLICATE_RUST_TEST_MAPPING,
                        message=dup_msg,
                        file=manifest_rel,
                    )
                )
            else:
                seen_test_mappings[mapping_key] = protocol_id

            if leaf_fn_name not in discovered_tests:
                violations.append(
                    MappingViolation(
                        protocol_id=protocol_id,
                        code=ERR_MAPPED_TEST_MISSING,
                        message=(
                            f"FAIL_CLOSED: função de teste Rust mapeada '{fn_name}' "
                            f"não encontrada com #[test]/#[tokio::test] em '{source_file}'."
                        ),
                        file=source_file,
                    )
                )
            elif discovered_tests[leaf_fn_name]:
                any_ignored = True

        if not any(
            v.protocol_id == protocol_id and v.code == ERR_MAPPED_TEST_MISSING for v in violations
        ):
            if any_ignored != requires_ignored:
                violations.append(
                    MappingViolation(
                        protocol_id=protocol_id,
                        code=ERR_IGNORED_MISMATCH,
                        message=(
                            f"FAIL_CLOSED: divergência de #[ignore] em '{source_file}': "
                            f"manifesto declara requires_ignored={requires_ignored}, "
                            f"mas código Rust possui ignore={any_ignored}."
                        ),
                        file=source_file,
                    )
                )

    expected_set = set(EXPECTED_PROTOCOL_IDS)
    if seen_ids != expected_set:
        missing = sorted(expected_set - seen_ids)
        unexpected = sorted(seen_ids - expected_set)
        violations.append(
            MappingViolation(
                protocol_id="MANIFEST",
                code=ERR_PROTOCOL_SET_MISMATCH,
                message=(
                    "FAIL_CLOSED: conjunto de protocolos divergente de DB-T01..DB-T31 + DB-T14b "
                    f"(ausentes={missing}, inesperados={unexpected})."
                ),
                file=manifest_rel,
            )
        )

    return doc, digest, violations


def build_cargo_test_command(
    package: str,
    test_target: str | None,
    test_function: str,
    *,
    test_kind: str = "integration",
    include_ignored: bool = False,
) -> list[str]:
    """Monta a linha de comando canônica `cargo test` para uma função mapeada."""
    if test_kind not in ALLOWED_TEST_KINDS:
        raise ValueError(
            f"FAIL_CLOSED: test_kind inválido {test_kind!r}; "
            f"esperado um de {sorted(ALLOWED_TEST_KINDS)}."
        )
    if test_kind == "lib":
        cmd = [
            "cargo",
            "test",
            "--locked",
            "-p",
            package,
            "--lib",
            test_function,
            "--",
            "--exact",
        ]
    else:
        if not isinstance(test_target, str) or not test_target.strip():
            raise ValueError(
                "FAIL_CLOSED: test_target deve ser string não vazia para test_kind == 'integration'."
            )
        cmd = [
            "cargo",
            "test",
            "--locked",
            "-p",
            package,
            "--test",
            test_target,
            "--",
            "--exact",
            test_function,
        ]
    if include_ignored:
        cmd.append("--ignored")
    return cmd


def parse_cargo_test_function_outcome(
    stdout: str,
    stderr: str,
    test_function: str,
) -> str:
    """Interpreta o veredito de uma função específica na saída do `cargo test`."""
    pattern = re.compile(
        rf"^test\s+(?:[A-Za-z0-9_]+::)*{re.escape(test_function)}\s+\.\.\.\s+(ok|FAILED|ignored)\b",
        re.MULTILINE,
    )
    combined = f"{stdout}\n{stderr}"
    match = pattern.search(combined)
    if not match:
        return "MISSING"
    token = match.group(1)
    if token == "ok":
        return "PASSED"
    if token == "ignored":
        return "IGNORED"
    return "FAILED"


def collect_results(
    repo_root: Path,
    *,
    manifest_path: Path | None = None,
    spec_path: Path | None = None,
    run_cargo: bool = False,
    include_ignored: bool = False,
    exclude_external_deps: bool = False,
    selected_protocols: Sequence[str] | None = None,
    runner: CommandRunner = _default_command_runner,
) -> dict[str, Any]:
    """Valida o manifesto e agrega resultados dos protocolos DB-T01..DB-T31 + DB-T14b."""
    resolved_root = repo_root.resolve()
    resolved_manifest = (
        manifest_path.resolve()
        if manifest_path is not None
        else (resolved_root / DEFAULT_MANIFEST_REL).resolve()
    )
    try:
        manifest_rel = resolved_manifest.relative_to(resolved_root).as_posix()
    except ValueError:
        manifest_rel = str(resolved_manifest)

    doc, digest, violations = validate_manifest(
        resolved_root,
        resolved_manifest,
        spec_path=spec_path,
    )
    selected_set = set(selected_protocols) if selected_protocols else None
    github_sha = os.environ.get("GITHUB_SHA") or None

    if violations or doc is None:
        return {
            "schema_version": SCHEMA_VERSION,
            "manifest_path": manifest_rel,
            "manifest_sha256": digest,
            "github_sha": github_sha,
            "mode": "execute" if run_cargo else "validate-only",
            "include_ignored": include_ignored,
            "exclude_external_deps": exclude_external_deps,
            "status": "FAIL",
            "summary": {
                "total_protocols": EXPECTED_TOTAL_PROTOCOLS,
                "mapped_protocols": 0,
                "unmapped_protocols": EXPECTED_TOTAL_PROTOCOLS,
                "passed_protocols": 0,
                "failed_protocols": 0,
                "ignored_protocols": 0,
                "not_run_protocols": EXPECTED_TOTAL_PROTOCOLS,
                "mapped_coverage": 0.0,
                "failure_injection_coverage": 0.0,
            },
            "violations": [asdict(v) for v in violations],
            "protocols": [],
        }

    protocol_results: list[dict[str, Any]] = []
    mapped_count = 0
    unmapped_count = 0
    passed_count = 0
    failed_count = 0
    ignored_count = 0
    not_run_count = 0

    for entry in doc["protocols"]:
        protocol_id = entry["protocol_id"]
        manifest_status = entry["status"]

        if manifest_status == "NOT_RUN":
            unmapped_count += 1
            not_run_count += 1
            protocol_results.append(
                {
                    "protocol_id": protocol_id,
                    "manifest_status": "NOT_RUN",
                    "execution_status": "NOT_RUN",
                    "phase": entry.get("phase", "subsequent"),
                    "reason": entry.get("reason", "Protocolo reservado para fases subsequentes."),
                    "tests": [],
                }
            )
            continue

        mapped_count += 1
        invariant_ids: list[str] = list(entry["invariant_ids"])
        threat_id: str = str(entry["threat_id"])
        cargo_cfg = entry["cargo_test"]
        package = cargo_cfg["package"]
        test_kind: str = cargo_cfg["test_kind"]
        test_target: str | None = cargo_cfg.get("test_target")
        source_file = cargo_cfg["source_file"]
        test_functions: list[str] = list(cargo_cfg["test_functions"])
        requires_ignored: bool = bool(cargo_cfg["requires_ignored"])
        external_deps: list[str] = list(cargo_cfg["external_dependencies"])

        excluded_by_external_deps = exclude_external_deps and bool(external_deps)
        if (
            not run_cargo
            or (selected_set is not None and protocol_id not in selected_set)
            or excluded_by_external_deps
        ):
            not_run_count += 1
            entry_result: dict[str, Any] = {
                "protocol_id": protocol_id,
                "manifest_status": "MAPPED",
                "execution_status": "NOT_RUN",
                "invariant_ids": invariant_ids,
                "threat_id": threat_id,
                "package": package,
                "test_kind": test_kind,
                "test_target": test_target,
                "source_file": source_file,
                "requires_ignored": requires_ignored,
                "external_dependencies": external_deps,
                "tests": [
                    {
                        "name": fn_name,
                        "status": "NOT_RUN",
                        "command": build_cargo_test_command(
                            package,
                            test_target,
                            fn_name,
                            test_kind=test_kind,
                            include_ignored=requires_ignored,
                        ),
                    }
                    for fn_name in test_functions
                ],
            }
            if run_cargo and excluded_by_external_deps:
                entry_result["reason"] = (
                    "Protocolo excluído em modo offline por --exclude-external-deps "
                    f"(depende de {', '.join(external_deps)})."
                )
            protocol_results.append(entry_result)
            continue

        if requires_ignored and not include_ignored:
            ignored_count += 1
            protocol_results.append(
                {
                    "protocol_id": protocol_id,
                    "manifest_status": "MAPPED",
                    "execution_status": "IGNORED",
                    "invariant_ids": invariant_ids,
                    "threat_id": threat_id,
                    "package": package,
                    "test_kind": test_kind,
                    "test_target": test_target,
                    "source_file": source_file,
                    "requires_ignored": True,
                    "external_dependencies": external_deps,
                    "reason": (
                        "Teste marcado com #[ignore] (depende de "
                        f"{', '.join(external_deps) or 'serviços externos'}); "
                        "use --include-ignored quando a infraestrutura estiver disponível."
                    ),
                    "tests": [
                        {
                            "name": fn_name,
                            "status": "IGNORED",
                            "command": build_cargo_test_command(
                                package,
                                test_target,
                                fn_name,
                                test_kind=test_kind,
                                include_ignored=True,
                            ),
                        }
                        for fn_name in test_functions
                    ],
                }
            )
            continue

        fn_results: list[dict[str, Any]] = []
        protocol_failed = False
        for fn_name in test_functions:
            cmd = build_cargo_test_command(
                package,
                test_target,
                fn_name,
                test_kind=test_kind,
                include_ignored=requires_ignored and include_ignored,
            )
            cmd_res = runner(cmd, resolved_root)
            parsed = parse_cargo_test_function_outcome(cmd_res.stdout, cmd_res.stderr, fn_name)
            if cmd_res.returncode != 0 or parsed != "PASSED":
                protocol_failed = True
                if parsed == "MISSING":
                    failure_reason = (
                        "FAIL_CLOSED: teste mapeado não apareceu na saída do cargo test "
                        "(0 executados ou teste removido/renomeado)."
                    )
                elif parsed == "IGNORED":
                    failure_reason = (
                        "FAIL_CLOSED: teste permaneceu ignored mesmo com execução solicitada."
                    )
                else:
                    failure_reason = f"FAIL_CLOSED: cargo test falhou (rc={cmd_res.returncode})."
                fn_results.append(
                    {
                        "name": fn_name,
                        "status": "FAILED",
                        "returncode": cmd_res.returncode,
                        "command": cmd,
                        "reason": failure_reason,
                    }
                )
            else:
                fn_results.append(
                    {
                        "name": fn_name,
                        "status": "PASSED",
                        "returncode": cmd_res.returncode,
                        "command": cmd,
                    }
                )

        if protocol_failed:
            failed_count += 1
            exec_status = "FAILED"
        else:
            passed_count += 1
            exec_status = "PASSED"

        protocol_results.append(
            {
                "protocol_id": protocol_id,
                "manifest_status": "MAPPED",
                "execution_status": exec_status,
                "invariant_ids": invariant_ids,
                "threat_id": threat_id,
                "package": package,
                "test_kind": test_kind,
                "test_target": test_target,
                "source_file": source_file,
                "requires_ignored": requires_ignored,
                "external_dependencies": external_deps,
                "tests": fn_results,
            }
        )

    total = EXPECTED_TOTAL_PROTOCOLS
    mapped_coverage = round(mapped_count / total, 6)
    failure_injection_coverage = round(passed_count / total, 6)
    overall_status = "PASS" if failed_count == 0 else "FAIL"

    return {
        "schema_version": SCHEMA_VERSION,
        "manifest_path": manifest_rel,
        "manifest_sha256": digest,
        "github_sha": github_sha,
        "mode": "execute" if run_cargo else "validate-only",
        "include_ignored": include_ignored,
        "exclude_external_deps": exclude_external_deps,
        "status": overall_status,
        "summary": {
            "total_protocols": total,
            "mapped_protocols": mapped_count,
            "unmapped_protocols": unmapped_count,
            "passed_protocols": passed_count,
            "failed_protocols": failed_count,
            "ignored_protocols": ignored_count,
            "not_run_protocols": not_run_count,
            "mapped_coverage": mapped_coverage,
            "failure_injection_coverage": failure_injection_coverage,
        },
        "violations": [],
        "protocols": protocol_results,
    }


def _build_merge_failure_report(
    violations: list[MappingViolation],
    *,
    manifest_path: str | None = None,
    manifest_sha256: str | None = None,
    github_sha: str | None = None,
    source_reports: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "manifest_path": manifest_path or DEFAULT_MANIFEST_REL,
        "manifest_sha256": manifest_sha256,
        "github_sha": github_sha,
        "mode": "merge",
        "source_reports": source_reports or [],
        "status": "FAIL",
        "summary": {
            "total_protocols": EXPECTED_TOTAL_PROTOCOLS,
            "mapped_protocols": 0,
            "unmapped_protocols": EXPECTED_TOTAL_PROTOCOLS,
            "passed_protocols": 0,
            "failed_protocols": 0,
            "ignored_protocols": 0,
            "not_run_protocols": EXPECTED_TOTAL_PROTOCOLS,
            "mapped_coverage": 0.0,
            "failure_injection_coverage": 0.0,
        },
        "violations": [asdict(v) for v in violations],
        "protocols": [],
    }


def merge_reports(
    report_paths: Sequence[Path],
    *,
    expected_github_sha: str | None = None,
) -> dict[str, Any]:
    """Consolida fail-closed dois ou mais relatórios JSON DB-T do mesmo GITHUB_SHA e manifesto.

    Rejeita fail-closed qualquer ausência de arquivo, JSON inválido, divergência de
    `schema_version`, `github_sha` ausente ou divergente (inclusive cross-commit ou contra
    `expected_github_sha`/`GITHUB_SHA`), divergência de `manifest_sha256`, violações de
    entrada ou conflito estrutural entre protocolos. Preserva precedência fail-closed por
    protocolo (`FAILED` > `PASSED` > `IGNORED` > `NOT_RUN`).
    """
    violations: list[MappingViolation] = []
    if len(report_paths) < 2:
        violations.append(
            MappingViolation(
                protocol_id="MERGE",
                code=ERR_MERGE_SCHEMA_MISMATCH,
                message=(
                    "FAIL_CLOSED: --merge exige ao menos 2 relatórios JSON "
                    f"(recebidos: {len(report_paths)})."
                ),
                file="MERGE",
            )
        )
        return _build_merge_failure_report(violations)

    loaded_docs: list[tuple[Path, dict[str, Any]]] = []
    for raw_path in report_paths:
        path_str = str(raw_path)
        if not raw_path.is_file():
            violations.append(
                MappingViolation(
                    protocol_id="MERGE",
                    code=ERR_MERGE_FILE_MISSING,
                    message=f"FAIL_CLOSED: relatório de entrada ausente para --merge: '{path_str}'.",
                    file=path_str,
                )
            )
            continue
        try:
            doc = json.loads(raw_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            violations.append(
                MappingViolation(
                    protocol_id="MERGE",
                    code=ERR_MERGE_INVALID_JSON,
                    message=f"FAIL_CLOSED: JSON inválido em '{path_str}': {exc}",
                    file=path_str,
                )
            )
            continue
        if not isinstance(doc, dict):
            violations.append(
                MappingViolation(
                    protocol_id="MERGE",
                    code=ERR_MERGE_SCHEMA_MISMATCH,
                    message=f"FAIL_CLOSED: raiz do relatório '{path_str}' deve ser um objeto JSON.",
                    file=path_str,
                )
            )
            continue
        loaded_docs.append((raw_path, doc))

    if violations:
        return _build_merge_failure_report(violations)

    common_github_sha: str | None = None
    common_manifest_sha: str | None = None
    common_manifest_path: str | None = None
    source_reports: list[dict[str, Any]] = []
    indexed_protocols: list[tuple[Path, dict[str, dict[str, Any]]]] = []

    env_github_sha = (
        expected_github_sha
        if expected_github_sha is not None
        else (os.environ.get("GITHUB_SHA") or None)
    )

    for raw_path, doc in loaded_docs:
        path_str = str(raw_path)
        schema_ver = doc.get("schema_version")
        if schema_ver != SCHEMA_VERSION:
            violations.append(
                MappingViolation(
                    protocol_id="MERGE",
                    code=ERR_MERGE_SCHEMA_MISMATCH,
                    message=(
                        f"FAIL_CLOSED: schema_version incompatível em '{path_str}': "
                        f"esperado '{SCHEMA_VERSION}', obtido {schema_ver!r}."
                    ),
                    file=path_str,
                )
            )

        doc_github_sha = doc.get("github_sha")
        if not _is_non_empty_str(doc_github_sha):
            violations.append(
                MappingViolation(
                    protocol_id="MERGE",
                    code=ERR_MERGE_SHA_MISMATCH,
                    message=(
                        f"FAIL_CLOSED: 'github_sha' ausente ou vazio em '{path_str}'; "
                        "merge sem vínculo de commit é proibido."
                    ),
                    file=path_str,
                )
            )
        else:
            stripped_sha = doc_github_sha.strip()
            if common_github_sha is None:
                common_github_sha = stripped_sha
            elif stripped_sha != common_github_sha:
                violations.append(
                    MappingViolation(
                        protocol_id="MERGE",
                        code=ERR_MERGE_SHA_MISMATCH,
                        message=(
                            f"FAIL_CLOSED: divergência cross-commit de 'github_sha' em '{path_str}': "
                            f"esperado '{common_github_sha}', obtido '{stripped_sha}'."
                        ),
                        file=path_str,
                    )
                )
            if env_github_sha is not None and stripped_sha != env_github_sha.strip():
                violations.append(
                    MappingViolation(
                        protocol_id="MERGE",
                        code=ERR_MERGE_SHA_MISMATCH,
                        message=(
                            f"FAIL_CLOSED: 'github_sha' de '{path_str}' ('{stripped_sha}') "
                            f"diverge do GITHUB_SHA esperado ('{env_github_sha.strip()}')."
                        ),
                        file=path_str,
                    )
                )

        doc_manifest_sha = doc.get("manifest_sha256")
        if not _is_non_empty_str(doc_manifest_sha):
            violations.append(
                MappingViolation(
                    protocol_id="MERGE",
                    code=ERR_MERGE_MANIFEST_MISMATCH,
                    message=(
                        f"FAIL_CLOSED: 'manifest_sha256' ausente ou vazio em '{path_str}'; "
                        "merge sem vínculo de manifesto é proibido."
                    ),
                    file=path_str,
                )
            )
        else:
            stripped_manifest_sha = doc_manifest_sha.strip()
            if common_manifest_sha is None:
                common_manifest_sha = stripped_manifest_sha
            elif stripped_manifest_sha != common_manifest_sha:
                violations.append(
                    MappingViolation(
                        protocol_id="MERGE",
                        code=ERR_MERGE_MANIFEST_MISMATCH,
                        message=(
                            f"FAIL_CLOSED: divergência de 'manifest_sha256' em '{path_str}': "
                            f"esperado '{common_manifest_sha}', obtido '{stripped_manifest_sha}'."
                        ),
                        file=path_str,
                    )
                )

        if common_manifest_path is None and _is_non_empty_str(doc.get("manifest_path")):
            common_manifest_path = str(doc["manifest_path"])

        doc_violations = doc.get("violations")
        if not isinstance(doc_violations, list) or doc_violations:
            violations.append(
                MappingViolation(
                    protocol_id="MERGE",
                    code=ERR_MERGE_SCHEMA_MISMATCH,
                    message=(
                        f"FAIL_CLOSED: relatório '{path_str}' contém violações de validação "
                        "ou campo 'violations' inválido e não pode ser consolidado."
                    ),
                    file=path_str,
                )
            )

        protocols_list = doc.get("protocols")
        if not isinstance(protocols_list, list):
            violations.append(
                MappingViolation(
                    protocol_id="MERGE",
                    code=ERR_MERGE_PROTOCOL_SET_MISMATCH,
                    message=f"FAIL_CLOSED: campo 'protocols' inválido em '{path_str}'.",
                    file=path_str,
                )
            )
            continue

        by_id: dict[str, dict[str, Any]] = {}
        duplicate_ids: list[str] = []
        for entry in protocols_list:
            if not isinstance(entry, dict) or not _is_non_empty_str(entry.get("protocol_id")):
                violations.append(
                    MappingViolation(
                        protocol_id="MERGE",
                        code=ERR_MERGE_SCHEMA_MISMATCH,
                        message=f"FAIL_CLOSED: entrada de protocolo malformada em '{path_str}'.",
                        file=path_str,
                    )
                )
                continue
            pid = str(entry["protocol_id"])
            if pid in by_id:
                duplicate_ids.append(pid)
                continue
            by_id[pid] = entry

        expected_set = set(EXPECTED_PROTOCOL_IDS)
        found_set = set(by_id.keys())
        if duplicate_ids or found_set != expected_set:
            missing = sorted(expected_set - found_set)
            unexpected = sorted(found_set - expected_set)
            violations.append(
                MappingViolation(
                    protocol_id="MERGE",
                    code=ERR_MERGE_PROTOCOL_SET_MISMATCH,
                    message=(
                        f"FAIL_CLOSED: conjunto de protocolos divergente em '{path_str}' "
                        f"(ausentes={missing}, inesperados={unexpected}, duplicados={duplicate_ids})."
                    ),
                    file=path_str,
                )
            )
            continue

        doc_summary = doc.get("summary") if isinstance(doc.get("summary"), dict) else {}
        doc_status = doc.get("status")
        if doc_status not in {"PASS", "FAIL"}:
            violations.append(
                MappingViolation(
                    protocol_id="MERGE",
                    code=ERR_MERGE_SCHEMA_MISMATCH,
                    message=(
                        f"FAIL_CLOSED: status de relatório inválido em '{path_str}': {doc_status!r}."
                    ),
                    file=path_str,
                )
            )
        elif doc_status == "FAIL" and not any(
            entry.get("execution_status") == "FAILED" for entry in by_id.values()
        ):
            violations.append(
                MappingViolation(
                    protocol_id="MERGE",
                    code=ERR_MERGE_SCHEMA_MISMATCH,
                    message=(
                        f"FAIL_CLOSED: relatório '{path_str}' declara status='FAIL' "
                        "sem protocolo FAILED nem violações."
                    ),
                    file=path_str,
                )
            )

        source_reports.append(
            {
                "path": path_str,
                "mode": doc.get("mode"),
                "status": doc_status,
                "passed_protocols": doc_summary.get("passed_protocols", 0),
                "failed_protocols": doc_summary.get("failed_protocols", 0),
                "not_run_protocols": doc_summary.get("not_run_protocols", 0),
            }
        )
        indexed_protocols.append((raw_path, by_id))

    if violations:
        return _build_merge_failure_report(
            violations,
            manifest_path=common_manifest_path,
            manifest_sha256=common_manifest_sha,
            github_sha=common_github_sha,
            source_reports=source_reports,
        )

    merged_protocols: list[dict[str, Any]] = []
    mapped_count = 0
    unmapped_count = 0
    passed_count = 0
    failed_count = 0
    ignored_count = 0
    not_run_count = 0

    for protocol_id in EXPECTED_PROTOCOL_IDS:
        entries = [(path, by_id[protocol_id]) for path, by_id in indexed_protocols]
        manifest_statuses = {entry.get("manifest_status") for _, entry in entries}
        if len(manifest_statuses) != 1:
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_MERGE_PROTOCOL_CONFLICT,
                    message=(
                        f"FAIL_CLOSED: divergência de manifest_status para '{protocol_id}' "
                        f"entre relatórios: {sorted(str(s) for s in manifest_statuses)}."
                    ),
                    file=str(entries[0][0]),
                )
            )
            continue

        manifest_status = next(iter(manifest_statuses))
        if manifest_status not in ALLOWED_MANIFEST_STATUSES:
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_MERGE_SCHEMA_MISMATCH,
                    message=(
                        f"FAIL_CLOSED: manifest_status inválido para '{protocol_id}': "
                        f"{manifest_status!r}."
                    ),
                    file=str(entries[0][0]),
                )
            )
            continue

        invalid_exec = [
            (str(p), e.get("execution_status"))
            for p, e in entries
            if e.get("execution_status") not in ALLOWED_EXECUTION_STATUSES
        ]
        if invalid_exec:
            violations.append(
                MappingViolation(
                    protocol_id=protocol_id,
                    code=ERR_MERGE_SCHEMA_MISMATCH,
                    message=(
                        f"FAIL_CLOSED: execution_status inválido para '{protocol_id}': "
                        f"{invalid_exec}."
                    ),
                    file=invalid_exec[0][0],
                )
            )
            continue

        if manifest_status == "NOT_RUN":
            if any(e.get("execution_status") != "NOT_RUN" for _, e in entries):
                violations.append(
                    MappingViolation(
                        protocol_id=protocol_id,
                        code=ERR_MERGE_PROTOCOL_CONFLICT,
                        message=(
                            f"FAIL_CLOSED: protocolo não mapeado '{protocol_id}' "
                            "não pode possuir execution_status diferente de NOT_RUN."
                        ),
                        file=str(entries[0][0]),
                    )
                )
                continue
            unmapped_count += 1
            not_run_count += 1
            merged_protocols.append(json.loads(json.dumps(entries[0][1])))
            continue

        base_entry = entries[0][1]
        for other_path, other_entry in entries[1:]:
            for field in _MERGE_STATIC_FIELDS:
                if base_entry.get(field) != other_entry.get(field):
                    violations.append(
                        MappingViolation(
                            protocol_id=protocol_id,
                            code=ERR_MERGE_PROTOCOL_CONFLICT,
                            message=(
                                f"FAIL_CLOSED: metadado '{field}' divergente para '{protocol_id}' "
                                f"em '{other_path}': esperado {base_entry.get(field)!r}, "
                                f"obtido {other_entry.get(field)!r}."
                            ),
                            file=str(other_path),
                        )
                    )
                    break

        mapped_count += 1
        failed_entries = [e for _, e in entries if e["execution_status"] == "FAILED"]
        passed_entries = [e for _, e in entries if e["execution_status"] == "PASSED"]
        ignored_entries = [e for _, e in entries if e["execution_status"] == "IGNORED"]

        if failed_entries:
            chosen = json.loads(json.dumps(failed_entries[0]))
            failed_count += 1
        elif passed_entries:
            chosen = json.loads(json.dumps(passed_entries[0]))
            chosen.pop("reason", None)
            passed_count += 1
        elif ignored_entries:
            chosen = json.loads(json.dumps(ignored_entries[0]))
            ignored_count += 1
        else:
            chosen = json.loads(json.dumps(base_entry))
            not_run_count += 1

        merged_protocols.append(chosen)

    if violations:
        return _build_merge_failure_report(
            violations,
            manifest_path=common_manifest_path,
            manifest_sha256=common_manifest_sha,
            github_sha=common_github_sha,
            source_reports=source_reports,
        )

    total = EXPECTED_TOTAL_PROTOCOLS
    mapped_coverage = round(mapped_count / total, 6)
    failure_injection_coverage = round(passed_count / total, 6)
    overall_status = "PASS" if failed_count == 0 else "FAIL"

    return {
        "schema_version": SCHEMA_VERSION,
        "manifest_path": common_manifest_path or DEFAULT_MANIFEST_REL,
        "manifest_sha256": common_manifest_sha,
        "github_sha": common_github_sha,
        "mode": "merge",
        "source_reports": source_reports,
        "status": overall_status,
        "summary": {
            "total_protocols": total,
            "mapped_protocols": mapped_count,
            "unmapped_protocols": unmapped_count,
            "passed_protocols": passed_count,
            "failed_protocols": failed_count,
            "ignored_protocols": ignored_count,
            "not_run_protocols": not_run_count,
            "mapped_coverage": mapped_coverage,
            "failure_injection_coverage": failure_injection_coverage,
        },
        "violations": [],
        "protocols": merged_protocols,
    }


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Valida o manifesto DB-T -> cargo test e agrega resultados dos testes "
            "Rust mapeados para os protocolos canônicos DB-T01..DB-T31 + DB-T14b."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=ROOT,
        help="Diretório raiz do repositório (padrão: raiz de arkhe-chain).",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help=f"Caminho para o manifesto JSON (padrão: <repo-root>/{DEFAULT_MANIFEST_REL}).",
    )
    parser.add_argument(
        "--spec",
        type=Path,
        default=None,
        help=(
            "Caminho para a especificação canônica Markdown "
            f"(padrão: <repo-root>/{DEFAULT_CANONICAL_SPEC_REL})."
        ),
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Valida apenas o manifesto e a existência dos testes Rust sem executar cargo test.",
    )
    parser.add_argument(
        "--include-ignored",
        action="store_true",
        help="Executa também testes mapeados com #[ignore] (ex.: DB-T29 com Postgres/Kafka).",
    )
    parser.add_argument(
        "--exclude-external-deps",
        action="store_true",
        help=(
            "Exclui protocolos mapeados que declaram external_dependencies não vazia "
            "(ex.: postgres), executando apenas protocolos offline."
        ),
    )
    parser.add_argument(
        "--protocol",
        action="append",
        dest="protocols",
        default=None,
        help="Filtra a execução para um ou mais IDs DB-T específicos (pode ser repetido).",
    )
    parser.add_argument(
        "--merge",
        nargs="+",
        type=Path,
        default=None,
        metavar="REPORT_JSON",
        help=(
            "Consolida fail-closed dois ou mais relatórios JSON DB-T do mesmo GITHUB_SHA "
            "e manifest_sha256 (ex.: --merge offline.json online.json)."
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Grava o relatório JSON agregado no caminho informado.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Imprime o relatório JSON completo em stdout.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.merge is not None:
        if (
            args.validate_only
            or args.include_ignored
            or args.exclude_external_deps
            or args.protocols
        ):
            report = _build_merge_failure_report(
                [
                    MappingViolation(
                        protocol_id="MERGE",
                        code=ERR_MERGE_SCHEMA_MISMATCH,
                        message=(
                            "FAIL_CLOSED: --merge não pode ser combinado com "
                            "--validate-only, --include-ignored, --exclude-external-deps ou --protocol."
                        ),
                        file="MERGE",
                    )
                ]
            )
        else:
            report = merge_reports(args.merge)
    else:
        report = collect_results(
            args.repo_root,
            manifest_path=args.manifest,
            spec_path=args.spec,
            run_cargo=not args.validate_only,
            include_ignored=args.include_ignored,
            exclude_external_deps=args.exclude_external_deps,
            selected_protocols=args.protocols,
        )

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    if args.emit_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        summary = report["summary"]
        for violation in report["violations"]:
            v = MappingViolation(
                protocol_id=violation["protocol_id"],
                code=violation["code"],
                message=violation["message"],
                file=violation["file"],
            )
            print(v.format_annotation(), file=sys.stderr)
        print(
            f"[rust-db-t-aggregator] status={report['status']} mode={report['mode']} "
            f"mapped={summary['mapped_protocols']}/{summary['total_protocols']} "
            f"passed={summary['passed_protocols']} failed={summary['failed_protocols']} "
            f"ignored={summary['ignored_protocols']} not_run={summary['not_run_protocols']} "
            f"mapped_coverage={summary['mapped_coverage'] * 100:.1f}% "
            f"failure_injection_coverage={summary['failure_injection_coverage'] * 100:.2f}%"
        )

    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
