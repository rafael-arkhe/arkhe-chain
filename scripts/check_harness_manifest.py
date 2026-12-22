#!/usr/bin/env python3
"""Contrato e validador estático de manifesto de harness para rafael-arkhe/arkhe-chain.

Define o schema JSON canônico do manifesto de harness (`HARNESS_MANIFEST_SCHEMA`) e o
contrato de erro determinístico (`HarnessManifestViolation`) para impor orçamento de linhas
em `AGENTS.md` e fixação por digest SHA-256 de prompts e skills.

Usa apenas a biblioteca padrão do Python 3.10+.
"""

from __future__ import annotations

import re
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


def compute_sha256(path: Path) -> str:
    """Calcula o resumo SHA-256 hexadecimal minúsculo de um arquivo."""
    raise NotImplementedError("Implementado no Commit 2.")


def validate_manifest_schema(
    manifest: Any,
    manifest_rel: str,
) -> list[HarnessManifestViolation]:
    """Valida um documento JSON de manifesto contra `HARNESS_MANIFEST_SCHEMA`."""
    raise NotImplementedError("Implementado no Commit 2.")


def check_harness_manifest(
    repo_root: Path,
    *,
    manifest_rel: str | None = None,
    max_agents_lines: int = DEFAULT_AGENTS_MD_MAX_LINES,
) -> list[HarnessManifestViolation]:
    """Executa a verificação fail-closed de `AGENTS.md` e do manifesto de harness."""
    raise NotImplementedError("Implementado no Commit 2.")


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada CLI do verificador de manifesto de harness."""
    raise NotImplementedError("Implementado no Commit 2.")
