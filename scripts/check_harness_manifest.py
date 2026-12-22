#!/usr/bin/env python3
"""Contrato e validador estático de manifesto de harness para rafael-arkhe/arkhe-chain.

Define o schema JSON canônico do manifesto de harness (`HARNESS_MANIFEST_SCHEMA`) e o
contrato de erro determinístico (`HarnessManifestViolation`) para impor orçamento de linhas
em `AGENTS.md` e fixação por digest SHA-256 de prompts e skills.

Usa apenas a biblioteca padrão do Python 3.10+.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_VERSION = "1.0"
DEFAULT_AGENTS_MD_REL = "AGENTS.md"
DEFAULT_AGENTS_MD_MAX_LINES = 400
DEFAULT_MANIFEST_CANDIDATES: tuple[str, ...] = (
    "harness-manifest.json",
    ".github/harness-manifest.json",
)
DEFAULT_PROMPT_DIRS: tuple[str, ...] = ("prompts", ".github/prompts")
DEFAULT_SKILL_DIRS: tuple[str, ...] = ("skills", ".github/skills")
ALLOWED_MCP_MODES: frozenset[str] = frozenset({"read-only", "mediated"})
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

ERR_INVALID_JSON = "HARNESS_MANIFEST_INVALID_JSON"
ERR_SCHEMA_VIOLATION = "HARNESS_MANIFEST_SCHEMA_VIOLATION"
ERR_MISSING_MANIFEST = "HARNESS_MANIFEST_MISSING"
ERR_AGENTS_MD_MISSING = "AGENTS_MD_MISSING"
ERR_AGENTS_MD_OVERSIZED = "AGENTS_MD_LINE_BUDGET_EXCEEDED"
ERR_AGENTS_MD_DIGEST_MISMATCH = "AGENTS_MD_DIGEST_MISMATCH"
ERR_UNPINNED_ARTIFACT = "HARNESS_ARTIFACT_UNPINNED"
ERR_ARTIFACT_MISSING = "HARNESS_ARTIFACT_MISSING"
ERR_ARTIFACT_DIGEST_MISMATCH = "HARNESS_ARTIFACT_DIGEST_MISMATCH"
ERR_ARTIFACT_OVERSIZED = "HARNESS_ARTIFACT_LINE_BUDGET_EXCEEDED"
ERR_PATH_TRAVERSAL = "HARNESS_PATH_TRAVERSAL"
ERR_DUPLICATE_ID = "HARNESS_DUPLICATE_ARTIFACT_ID"
ERR_MCP_CAPABILITY_VIOLATION = "HARNESS_MCP_CAPABILITY_VIOLATION"

HARNESS_MANIFEST_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://arkhe.dev/schemas/harness-manifest-v1.json",
    "title": "Arkhe Harness Manifest",
    "description": (
        "Contrato estático fail-closed para orçamento de linhas de AGENTS.md, "
        "fixação SHA-256 de prompts/skills e fronteira de capabilities MCP."
    ),
    "type": "object",
    "additionalProperties": False,
    "required": ["schema_version", "harness_id", "agents_md", "prompts", "skills"],
    "properties": {
        "schema_version": {
            "type": "string",
            "const": SCHEMA_VERSION,
        },
        "harness_id": {
            "type": "string",
            "minLength": 1,
        },
        "agents_md": {
            "type": "object",
            "additionalProperties": False,
            "required": ["path", "max_lines"],
            "properties": {
                "path": {
                    "type": "string",
                    "minLength": 1,
                },
                "max_lines": {
                    "type": "integer",
                    "minimum": 1,
                },
                "sha256": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{64}$",
                },
            },
        },
        "prompts": {
            "type": "array",
            "items": {"$ref": "#/$defs/pinned_artifact"},
        },
        "skills": {
            "type": "array",
            "items": {"$ref": "#/$defs/pinned_artifact"},
        },
        "mcp_capabilities": {
            "type": "array",
            "items": {"$ref": "#/$defs/mcp_capability"},
        },
    },
    "$defs": {
        "pinned_artifact": {
            "type": "object",
            "additionalProperties": False,
            "required": ["id", "path", "sha256"],
            "properties": {
                "id": {
                    "type": "string",
                    "minLength": 1,
                },
                "path": {
                    "type": "string",
                    "minLength": 1,
                },
                "sha256": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{64}$",
                },
                "max_lines": {
                    "type": "integer",
                    "minimum": 1,
                },
            },
        },
        "mcp_capability": {
            "type": "object",
            "additionalProperties": False,
            "required": ["server", "mode", "allowed_tools"],
            "properties": {
                "server": {
                    "type": "string",
                    "minLength": 1,
                },
                "mode": {
                    "type": "string",
                    "enum": ["read-only", "mediated"],
                },
                "allowed_tools": {
                    "type": "array",
                    "items": {
                        "type": "string",
                        "minLength": 1,
                    },
                },
            },
        },
    },
}


@dataclass(frozen=True)
class HarnessManifestViolation:
    """Violação determinística do contrato de manifesto de harness (fail-closed)."""

    file: str
    line: int
    code: str
    message: str
    category: str = "harness-manifest"

    def format_annotation(self) -> str:
        return (
            f"::error file={self.file},line={self.line}::"
            f"[{self.category}] [{self.code}] {self.message}"
        )


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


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


def _count_text_lines(path: Path) -> int:
    return len(path.read_text(encoding="utf-8").splitlines())


def compute_sha256(path: Path) -> str:
    """Calcula o resumo SHA-256 hexadecimal minúsculo de um arquivo."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_artifact_entry(
    entry: Any,
    section: str,
    index: int,
    manifest_rel: str,
) -> list[HarnessManifestViolation]:
    violations: list[HarnessManifestViolation] = []
    prefix = f"{section}[{index}]"
    if not isinstance(entry, dict):
        violations.append(
            HarnessManifestViolation(
                file=manifest_rel,
                line=1,
                code=ERR_SCHEMA_VIOLATION,
                message=f"Entrada '{prefix}' deve ser um objeto JSON.",
            )
        )
        return violations

    allowed_keys = {"id", "path", "sha256", "max_lines"}
    unknown = sorted(set(entry.keys()) - allowed_keys)
    if unknown:
        violations.append(
            HarnessManifestViolation(
                file=manifest_rel,
                line=1,
                code=ERR_SCHEMA_VIOLATION,
                message=f"Entrada '{prefix}' contém chave(s) não permitida(s): {', '.join(unknown)}.",
            )
        )

    if not _is_non_empty_str(entry.get("id")):
        violations.append(
            HarnessManifestViolation(
                file=manifest_rel,
                line=1,
                code=ERR_SCHEMA_VIOLATION,
                message=f"Entrada '{prefix}' exige campo 'id' string não vazio.",
            )
        )

    if not _is_non_empty_str(entry.get("path")):
        violations.append(
            HarnessManifestViolation(
                file=manifest_rel,
                line=1,
                code=ERR_SCHEMA_VIOLATION,
                message=f"Entrada '{prefix}' exige campo 'path' string não vazio.",
            )
        )

    sha_val = entry.get("sha256")
    if not isinstance(sha_val, str) or not SHA256_HEX_RE.match(sha_val):
        violations.append(
            HarnessManifestViolation(
                file=manifest_rel,
                line=1,
                code=ERR_UNPINNED_ARTIFACT,
                message=(
                    f"Entrada '{prefix}' deve declarar 'sha256' hexadecimal minúsculo "
                    f"de 64 caracteres (obtido: {sha_val!r})."
                ),
            )
        )

    if "max_lines" in entry and not _is_positive_int(entry["max_lines"]):
        violations.append(
            HarnessManifestViolation(
                file=manifest_rel,
                line=1,
                code=ERR_SCHEMA_VIOLATION,
                message=f"Entrada '{prefix}.max_lines' deve ser inteiro positivo >= 1.",
            )
        )

    return violations


def validate_manifest_schema(
    manifest: Any,
    manifest_rel: str,
) -> list[HarnessManifestViolation]:
    """Valida um documento JSON de manifesto contra `HARNESS_MANIFEST_SCHEMA`."""
    violations: list[HarnessManifestViolation] = []
    if not isinstance(manifest, dict):
        return [
            HarnessManifestViolation(
                file=manifest_rel,
                line=1,
                code=ERR_SCHEMA_VIOLATION,
                message="O manifesto de harness deve ser um objeto JSON na raiz.",
            )
        ]

    required_root = {"schema_version", "harness_id", "agents_md", "prompts", "skills"}
    allowed_root = required_root | {"mcp_capabilities"}

    missing_root = sorted(required_root - set(manifest.keys()))
    if missing_root:
        violations.append(
            HarnessManifestViolation(
                file=manifest_rel,
                line=1,
                code=ERR_SCHEMA_VIOLATION,
                message=f"Campo(s) obrigatório(s) ausente(s) no manifesto: {', '.join(missing_root)}.",
            )
        )

    unknown_root = sorted(set(manifest.keys()) - allowed_root)
    if unknown_root:
        violations.append(
            HarnessManifestViolation(
                file=manifest_rel,
                line=1,
                code=ERR_SCHEMA_VIOLATION,
                message=f"Campo(s) desconhecido(s) no manifesto: {', '.join(unknown_root)}.",
            )
        )

    if manifest.get("schema_version") != SCHEMA_VERSION:
        violations.append(
            HarnessManifestViolation(
                file=manifest_rel,
                line=1,
                code=ERR_SCHEMA_VIOLATION,
                message=(
                    f"'schema_version' inválido: esperado '{SCHEMA_VERSION}', "
                    f"obtido {manifest.get('schema_version')!r}."
                ),
            )
        )

    if not _is_non_empty_str(manifest.get("harness_id")):
        violations.append(
            HarnessManifestViolation(
                file=manifest_rel,
                line=1,
                code=ERR_SCHEMA_VIOLATION,
                message="'harness_id' deve ser uma string não vazia.",
            )
        )

    agents_md = manifest.get("agents_md")
    if not isinstance(agents_md, dict):
        violations.append(
            HarnessManifestViolation(
                file=manifest_rel,
                line=1,
                code=ERR_SCHEMA_VIOLATION,
                message="'agents_md' deve ser um objeto JSON.",
            )
        )
    else:
        allowed_agents = {"path", "max_lines", "sha256"}
        unknown_agents = sorted(set(agents_md.keys()) - allowed_agents)
        if unknown_agents:
            violations.append(
                HarnessManifestViolation(
                    file=manifest_rel,
                    line=1,
                    code=ERR_SCHEMA_VIOLATION,
                    message=(
                        f"'agents_md' contém chave(s) não permitida(s): {', '.join(unknown_agents)}."
                    ),
                )
            )
        if not _is_non_empty_str(agents_md.get("path")):
            violations.append(
                HarnessManifestViolation(
                    file=manifest_rel,
                    line=1,
                    code=ERR_SCHEMA_VIOLATION,
                    message="'agents_md.path' deve ser uma string não vazia.",
                )
            )
        if not _is_positive_int(agents_md.get("max_lines")):
            violations.append(
                HarnessManifestViolation(
                    file=manifest_rel,
                    line=1,
                    code=ERR_SCHEMA_VIOLATION,
                    message="'agents_md.max_lines' deve ser inteiro positivo >= 1.",
                )
            )
        if "sha256" in agents_md:
            sha_val = agents_md["sha256"]
            if not isinstance(sha_val, str) or not SHA256_HEX_RE.match(sha_val):
                violations.append(
                    HarnessManifestViolation(
                        file=manifest_rel,
                        line=1,
                        code=ERR_UNPINNED_ARTIFACT,
                        message=(
                            "'agents_md.sha256' deve ser hexadecimal minúsculo de 64 caracteres."
                        ),
                    )
                )

    for section in ("prompts", "skills"):
        items = manifest.get(section)
        if not isinstance(items, list):
            violations.append(
                HarnessManifestViolation(
                    file=manifest_rel,
                    line=1,
                    code=ERR_SCHEMA_VIOLATION,
                    message=f"'{section}' deve ser uma lista JSON.",
                )
            )
            continue
        for idx, entry in enumerate(items):
            violations.extend(_validate_artifact_entry(entry, section, idx, manifest_rel))

    if "mcp_capabilities" in manifest:
        caps = manifest["mcp_capabilities"]
        if not isinstance(caps, list):
            violations.append(
                HarnessManifestViolation(
                    file=manifest_rel,
                    line=1,
                    code=ERR_SCHEMA_VIOLATION,
                    message="'mcp_capabilities' deve ser uma lista JSON.",
                )
            )
        else:
            for idx, cap in enumerate(caps):
                prefix = f"mcp_capabilities[{idx}]"
                if not isinstance(cap, dict):
                    violations.append(
                        HarnessManifestViolation(
                            file=manifest_rel,
                            line=1,
                            code=ERR_SCHEMA_VIOLATION,
                            message=f"Entrada '{prefix}' deve ser um objeto JSON.",
                        )
                    )
                    continue
                allowed_cap = {"server", "mode", "allowed_tools"}
                unknown_cap = sorted(set(cap.keys()) - allowed_cap)
                if unknown_cap:
                    violations.append(
                        HarnessManifestViolation(
                            file=manifest_rel,
                            line=1,
                            code=ERR_SCHEMA_VIOLATION,
                            message=(
                                f"Entrada '{prefix}' contém chave(s) não permitida(s): "
                                f"{', '.join(unknown_cap)}."
                            ),
                        )
                    )
                if not _is_non_empty_str(cap.get("server")):
                    violations.append(
                        HarnessManifestViolation(
                            file=manifest_rel,
                            line=1,
                            code=ERR_SCHEMA_VIOLATION,
                            message=f"Entrada '{prefix}.server' deve ser string não vazia.",
                        )
                    )
                mode = cap.get("mode")
                if mode not in ALLOWED_MCP_MODES:
                    violations.append(
                        HarnessManifestViolation(
                            file=manifest_rel,
                            line=1,
                            code=ERR_MCP_CAPABILITY_VIOLATION,
                            message=(
                                f"Entrada '{prefix}.mode' inválida ({mode!r}); "
                                f"permitidos: {', '.join(sorted(ALLOWED_MCP_MODES))}."
                            ),
                        )
                    )
                tools = cap.get("allowed_tools")
                if not isinstance(tools, list) or not all(_is_non_empty_str(t) for t in tools):
                    violations.append(
                        HarnessManifestViolation(
                            file=manifest_rel,
                            line=1,
                            code=ERR_SCHEMA_VIOLATION,
                            message=(
                                f"Entrada '{prefix}.allowed_tools' deve ser lista de strings não vazias."
                            ),
                        )
                    )
                elif any("*" in t for t in tools):
                    violations.append(
                        HarnessManifestViolation(
                            file=manifest_rel,
                            line=1,
                            code=ERR_MCP_CAPABILITY_VIOLATION,
                            message=(
                                f"Entrada '{prefix}.allowed_tools' não pode usar wildcard '*' "
                                "(violação de privilégio mínimo fail-closed)."
                            ),
                        )
                    )

    return violations


def _discover_harness_files(repo_root: Path) -> list[str]:
    discovered: list[str] = []
    for rel_dir in (*DEFAULT_PROMPT_DIRS, *DEFAULT_SKILL_DIRS):
        base = repo_root / rel_dir
        if not base.is_dir():
            continue
        for candidate in sorted(base.rglob("*")):
            if candidate.is_file():
                discovered.append(candidate.relative_to(repo_root).as_posix())
    return discovered


def _validate_agents_md(
    repo_root: Path,
    *,
    agents_rel: str,
    max_lines: int,
    expected_sha256: str | None = None,
    manifest_rel: str | None = None,
) -> list[HarnessManifestViolation]:
    violations: list[HarnessManifestViolation] = []
    resolved = _resolve_safe_repo_path(repo_root, agents_rel)
    if resolved is None:
        return [
            HarnessManifestViolation(
                file=manifest_rel or agents_rel,
                line=1,
                code=ERR_PATH_TRAVERSAL,
                message=f"Caminho inválido ou fora do repositório para AGENTS.md: {agents_rel!r}.",
            )
        ]

    if not resolved.is_file():
        return [
            HarnessManifestViolation(
                file=agents_rel,
                line=1,
                code=ERR_AGENTS_MD_MISSING,
                message=f"Arquivo obrigatório '{agents_rel}' não encontrado.",
            )
        ]

    try:
        line_count = _count_text_lines(resolved)
    except (OSError, UnicodeDecodeError) as exc:
        return [
            HarnessManifestViolation(
                file=agents_rel,
                line=1,
                code=ERR_AGENTS_MD_MISSING,
                message=f"Falha ao ler '{agents_rel}' em UTF-8: {exc}",
            )
        ]

    if line_count > max_lines:
        violations.append(
            HarnessManifestViolation(
                file=agents_rel,
                line=max_lines + 1,
                code=ERR_AGENTS_MD_OVERSIZED,
                message=(
                    f"'{agents_rel}' excede o orçamento de linhas: {line_count} > {max_lines}."
                ),
            )
        )

    if expected_sha256 is not None and SHA256_HEX_RE.match(expected_sha256):
        actual = compute_sha256(resolved)
        if actual != expected_sha256:
            violations.append(
                HarnessManifestViolation(
                    file=agents_rel,
                    line=1,
                    code=ERR_AGENTS_MD_DIGEST_MISMATCH,
                    message=(
                        f"Digest SHA-256 divergente para '{agents_rel}': "
                        f"esperado {expected_sha256}, obtido {actual}."
                    ),
                )
            )

    return violations


def check_harness_manifest(
    repo_root: Path,
    *,
    manifest_rel: str | None = None,
    max_agents_lines: int = DEFAULT_AGENTS_MD_MAX_LINES,
) -> list[HarnessManifestViolation]:
    """Executa a verificação fail-closed de `AGENTS.md` e do manifesto de harness."""
    root = repo_root.resolve()
    violations: list[HarnessManifestViolation] = []

    selected_manifest_rel: str | None = None
    if manifest_rel is not None:
        resolved_manifest = _resolve_safe_repo_path(root, manifest_rel)
        if resolved_manifest is None:
            return [
                HarnessManifestViolation(
                    file=manifest_rel,
                    line=1,
                    code=ERR_PATH_TRAVERSAL,
                    message=f"Caminho inválido para manifesto de harness: {manifest_rel!r}.",
                )
            ]
        if not resolved_manifest.is_file():
            return [
                HarnessManifestViolation(
                    file=manifest_rel,
                    line=1,
                    code=ERR_MISSING_MANIFEST,
                    message=f"Manifesto de harness obrigatório não encontrado: '{manifest_rel}'.",
                )
            ]
        selected_manifest_rel = _normalize_rel_path(manifest_rel)
    else:
        for candidate_rel in DEFAULT_MANIFEST_CANDIDATES:
            if (root / candidate_rel).is_file():
                selected_manifest_rel = candidate_rel
                break

    if selected_manifest_rel is None:
        violations.extend(
            _validate_agents_md(
                root,
                agents_rel=DEFAULT_AGENTS_MD_REL,
                max_lines=max_agents_lines,
            )
        )
        for unpinned_rel in _discover_harness_files(root):
            violations.append(
                HarnessManifestViolation(
                    file=unpinned_rel,
                    line=1,
                    code=ERR_UNPINNED_ARTIFACT,
                    message=(
                        f"Prompt/skill '{unpinned_rel}' encontrado sem manifesto de harness "
                        "com digest SHA-256 pinado."
                    ),
                )
            )
        return violations

    manifest_path = root / selected_manifest_rel
    try:
        manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [
            HarnessManifestViolation(
                file=selected_manifest_rel,
                line=exc.lineno or 1,
                code=ERR_INVALID_JSON,
                message=f"JSON inválido no manifesto de harness: {exc.msg}.",
            )
        ]
    except OSError as exc:
        return [
            HarnessManifestViolation(
                file=selected_manifest_rel,
                line=1,
                code=ERR_MISSING_MANIFEST,
                message=f"Falha ao ler manifesto de harness: {exc}.",
            )
        ]

    violations.extend(validate_manifest_schema(manifest_doc, selected_manifest_rel))
    if not isinstance(manifest_doc, dict):
        return violations

    agents_cfg = manifest_doc.get("agents_md")
    if isinstance(agents_cfg, dict) and _is_non_empty_str(agents_cfg.get("path")):
        declared_max = agents_cfg.get("max_lines")
        effective_max = max_agents_lines
        if _is_positive_int(declared_max):
            if declared_max > max_agents_lines:
                violations.append(
                    HarnessManifestViolation(
                        file=selected_manifest_rel,
                        line=1,
                        code=ERR_AGENTS_MD_OVERSIZED,
                        message=(
                            f"'agents_md.max_lines' ({declared_max}) excede o teto "
                            f"do repositório ({max_agents_lines})."
                        ),
                    )
                )
            effective_max = min(declared_max, max_agents_lines)
        expected_sha = agents_cfg.get("sha256")
        violations.extend(
            _validate_agents_md(
                root,
                agents_rel=agents_cfg["path"],
                max_lines=effective_max,
                expected_sha256=expected_sha if isinstance(expected_sha, str) else None,
                manifest_rel=selected_manifest_rel,
            )
        )
    else:
        violations.extend(
            _validate_agents_md(
                root,
                agents_rel=DEFAULT_AGENTS_MD_REL,
                max_lines=max_agents_lines,
                manifest_rel=selected_manifest_rel,
            )
        )

    pinned_paths: set[str] = set()
    for section in ("prompts", "skills"):
        items = manifest_doc.get(section)
        if not isinstance(items, list):
            continue
        seen_ids: set[str] = set()
        for entry in items:
            if not isinstance(entry, dict):
                continue
            art_id = entry.get("id")
            if _is_non_empty_str(art_id):
                if art_id in seen_ids:
                    violations.append(
                        HarnessManifestViolation(
                            file=selected_manifest_rel,
                            line=1,
                            code=ERR_DUPLICATE_ID,
                            message=f"ID duplicado '{art_id}' na seção '{section}'.",
                        )
                    )
                else:
                    seen_ids.add(art_id)

            raw_path = entry.get("path")
            if not _is_non_empty_str(raw_path):
                continue
            normalized = _normalize_rel_path(raw_path)
            resolved = _resolve_safe_repo_path(root, raw_path)
            if normalized is None or resolved is None:
                violations.append(
                    HarnessManifestViolation(
                        file=selected_manifest_rel,
                        line=1,
                        code=ERR_PATH_TRAVERSAL,
                        message=(
                            f"Caminho inválido ou fora do repositório em '{section}': {raw_path!r}."
                        ),
                    )
                )
                continue

            pinned_paths.add(normalized)
            if not resolved.is_file():
                violations.append(
                    HarnessManifestViolation(
                        file=normalized,
                        line=1,
                        code=ERR_ARTIFACT_MISSING,
                        message=f"Artefato declarado em '{section}' não encontrado: '{normalized}'.",
                    )
                )
                continue

            expected_sha = entry.get("sha256")
            if isinstance(expected_sha, str) and SHA256_HEX_RE.match(expected_sha):
                actual_sha = compute_sha256(resolved)
                if actual_sha != expected_sha:
                    violations.append(
                        HarnessManifestViolation(
                            file=normalized,
                            line=1,
                            code=ERR_ARTIFACT_DIGEST_MISMATCH,
                            message=(
                                f"Digest SHA-256 divergente para '{normalized}': "
                                f"esperado {expected_sha}, obtido {actual_sha}."
                            ),
                        )
                    )

            entry_max_lines = entry.get("max_lines")
            if _is_positive_int(entry_max_lines):
                try:
                    line_count = _count_text_lines(resolved)
                except (OSError, UnicodeDecodeError) as exc:
                    violations.append(
                        HarnessManifestViolation(
                            file=normalized,
                            line=1,
                            code=ERR_ARTIFACT_MISSING,
                            message=f"Falha ao ler '{normalized}' em UTF-8: {exc}",
                        )
                    )
                else:
                    if line_count > entry_max_lines:
                        violations.append(
                            HarnessManifestViolation(
                                file=normalized,
                                line=entry_max_lines + 1,
                                code=ERR_ARTIFACT_OVERSIZED,
                                message=(
                                    f"'{normalized}' excede o orçamento de linhas: "
                                    f"{line_count} > {entry_max_lines}."
                                ),
                            )
                        )

    for discovered_rel in _discover_harness_files(root):
        if discovered_rel not in pinned_paths:
            violations.append(
                HarnessManifestViolation(
                    file=discovered_rel,
                    line=1,
                    code=ERR_UNPINNED_ARTIFACT,
                    message=(
                        f"Prompt/skill '{discovered_rel}' não está declarado nem pinado por "
                        f"SHA-256 em '{selected_manifest_rel}'."
                    ),
                )
            )

    return violations


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada CLI do verificador de manifesto de harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Portão estático fail-closed para orçamento de linhas de AGENTS.md "
            "e digests SHA-256 do manifesto de harness."
        )
    )
    parser.add_argument(
        "--root",
        default=str(ROOT),
        help="Raiz do repositório (padrão: raiz atual de rafael-arkhe/arkhe-chain).",
    )
    parser.add_argument(
        "--manifest",
        default=None,
        help="Caminho relativo opcional para o arquivo JSON do manifesto de harness.",
    )
    parser.add_argument(
        "--max-agents-lines",
        type=int,
        default=DEFAULT_AGENTS_MD_MAX_LINES,
        help=f"Orçamento máximo de linhas para AGENTS.md (padrão: {DEFAULT_AGENTS_MD_MAX_LINES}).",
    )
    parser.add_argument(
        "--print-schema",
        action="store_true",
        help="Imprime o JSON Schema canônico do manifesto de harness e encerra.",
    )
    args = parser.parse_args(argv)

    if args.print_schema:
        print(json.dumps(HARNESS_MANIFEST_SCHEMA, indent=2, ensure_ascii=False))
        return 0

    root = Path(args.root).resolve()
    violations = check_harness_manifest(
        root,
        manifest_rel=args.manifest,
        max_agents_lines=args.max_agents_lines,
    )
    if violations:
        for violation in violations:
            print(violation.format_annotation(), file=sys.stderr)
        print(
            f"FAIL: harness-manifest found {len(violations)} violation(s).",
            file=sys.stderr,
        )
        return 1

    print("ok: harness-manifest validated AGENTS.md budget and pinned prompt/skill digests.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
