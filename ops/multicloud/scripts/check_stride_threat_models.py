#!/usr/bin/env python3
"""Validador automatizado e fail-closed dos Threat Models STRIDE do Arkhe.

Audita mecanicamente os artefatos STRIDE canônicos em `docs/security/`:
1. Existência obrigatória dos dois threat models canônicos:
   - `docs/security/THREAT-MODEL-API-RAG-HTTP.md`
   - `docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md`
2. Presença de bloco estruturado ````json stride-threat-model```` conforme o
   contrato de schema (`schema_version`, `surface`, `assets`, `trust_boundaries`,
   `threats[]` com `id`, `stride_category`, `entry_point`, `mitigation_ref`,
   `verification_test`, `residual_risk`, `owner_role`).
3. Cobertura completa das 6 categorias STRIDE em cada documento:
   `Spoofing`, `Tampering`, `Repudiation`, `Information Disclosure`,
   `Denial of Service` e `Elevation of Privilege`.
4. Existência física no repositório de todo caminho citado em `mitigation_ref`
   e `verification_test`, validando também a presença real do símbolo quando o
   sufixo `::simbolo` estiver presente (fail-closed com `STRIDE_SYMBOL_NOT_FOUND`).
5. Validação opcional de `external_refs` prefixados com `quadratic-agi/` quando
   `--quadratic-agi-root` for informado, aplicando a mesma regra de arquivo + `::simbolo`.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from strict_io import StrictParseError, strict_json_loads  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
SCHEMA_VERSION = "1.0"
STRIDE_SYMBOL_NOT_FOUND = "STRIDE_SYMBOL_NOT_FOUND"
STRIDE_EXTERNAL_REF_NOT_FOUND = "STRIDE_EXTERNAL_REF_NOT_FOUND"
STRIDE_REQUIRED_SURFACE_MISSING = "STRIDE_REQUIRED_SURFACE_MISSING"
STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING = "STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING"
STRIDE_UNKNOWN_FIELD = "STRIDE_UNKNOWN_FIELD"
SECURITY_BOUNDARIES_MANIFEST_REL_PATH = "docs/security/security-boundaries.manifest.json"
SECURITY_BOUNDARIES_MANIFEST_MISSING = "SECURITY_BOUNDARIES_MANIFEST_MISSING"
SECURITY_BOUNDARIES_MANIFEST_INVALID_JSON = "SECURITY_BOUNDARIES_MANIFEST_INVALID_JSON"
SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID = "SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID"

REQUIRED_THREAT_MODELS: tuple[str, ...] = (
    "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
    "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
)

VALID_BOUNDARY_RINGS: tuple[str, ...] = (
    "ring-0",
    "ring-1",
    "ring-2",
    "ring-3",
    "ring-4",
    "ring-5",
    "ring-6",
)
VALID_BOUNDARY_REPOS: tuple[str, ...] = (
    "arkhe-chain",
    "quadratic-agi",
)
VALID_BOUNDARY_SYMBOL_KINDS: tuple[str, ...] = (
    "function",
    "type",
    "constant",
    "rego_rule",
    "manifest_file",
)
VALID_ZERO_TRUST_BOUNDARIES: tuple[str, ...] = (
    "Ingress Edge",
    "Data Plane HTTP/API",
    "IPC/Unix Socket & MCP",
    "RAG & Cognition Boundary",
    "Evidence Plane & WormGraph",
    "P2P/Consensus & Signers",
    "On-Chain EVM/CosmWasm & Relayers",
)
ALLOWED_MANIFEST_ROOT_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "enums",
        "boundaries",
    }
)
ALLOWED_MANIFEST_ENUM_KEYS: frozenset[str] = frozenset(
    {
        "ring",
        "repo",
        "surface",
        "zero_trust_boundary",
        "symbol_kind",
    }
)
ALLOWED_MANIFEST_BOUNDARY_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "ring",
        "repo",
        "surface",
        "zero_trust_boundary",
        "path",
        "symbol",
        "symbol_kind",
    }
)
ALLOWED_BOUNDARY_ENTRY_KEYS: frozenset[str] = ALLOWED_MANIFEST_BOUNDARY_KEYS
_SYMBOL_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_BOUNDARY_ID_RE = re.compile(r"^SB-[0-9]{3,}$")
_FORBIDDEN_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "todo",
        "tbd",
        "fixme",
        "placeholder",
        "changeme",
        "example",
        "dummy",
        "xxx",
        "none",
        "null",
    }
)

REQUIRED_STRIDE_CATEGORIES: tuple[str, ...] = (
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
)

REQUIRED_THREAT_FIELDS: tuple[str, ...] = (
    "id",
    "stride_category",
    "entry_point",
    "mitigation_ref",
    "verification_test",
    "residual_risk",
    "owner_role",
)

ALLOWED_STRIDE_ROOT_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "surface",
        "assets",
        "trust_boundaries",
        "external_refs",
        "threats",
    }
)
ALLOWED_STRIDE_THREAT_KEYS: frozenset[str] = frozenset(REQUIRED_THREAT_FIELDS)

STRIDE_FENCE_RE = re.compile(
    r"```json\s+stride-threat-model[ \t]*\r?\n(.*?)\r?\n```",
    re.DOTALL,
)


@dataclasses.dataclass(frozen=True)
class Finding:
    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": self.message}


def _rel(path: Path, base: Path) -> str:
    try:
        return str(path.relative_to(base))
    except ValueError:
        return str(path)


def _is_placeholder(value: str) -> bool:
    return value.strip().lower() in _FORBIDDEN_PLACEHOLDERS or "..." in value


def load_security_boundaries_manifest(
    repo_root: Path = ROOT,
) -> tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]], list[Finding]]:
    """Carrega e valida em modo fail-closed o manifesto `docs/security/security-boundaries.manifest.json`."""
    manifest_path = repo_root / SECURITY_BOUNDARIES_MANIFEST_REL_PATH
    rel_manifest = _rel(manifest_path, repo_root)
    if not manifest_path.is_file():
        return (
            {},
            {},
            [
                Finding(
                    code=SECURITY_BOUNDARIES_MANIFEST_MISSING,
                    path=rel_manifest,
                    message=(
                        "Manifesto declarativo obrigatório de fronteiras de segurança ausente: "
                        f"`{rel_manifest}`."
                    ),
                )
            ],
        )

    try:
        raw_bytes = manifest_path.read_bytes()
        payload = strict_json_loads(raw_bytes, source=rel_manifest)
    except (OSError, StrictParseError) as exc:
        return (
            {},
            {},
            [
                Finding(
                    code=SECURITY_BOUNDARIES_MANIFEST_INVALID_JSON,
                    path=rel_manifest,
                    message=f"JSON estrito inválido em `{rel_manifest}`: {exc}",
                )
            ],
        )

    findings: list[Finding] = []
    if not isinstance(payload, dict):
        return (
            {},
            {},
            [
                Finding(
                    code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                    path=rel_manifest,
                    message="Raiz do manifesto de fronteiras deve ser um objeto JSON.",
                )
            ],
        )

    unknown_root_keys = sorted(set(payload.keys()) - ALLOWED_MANIFEST_ROOT_KEYS)
    if unknown_root_keys:
        findings.append(
            Finding(
                code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                path=rel_manifest,
                message=(
                    "Chaves desconhecidas na raiz do manifesto (schema fechado F0.1): "
                    f"{unknown_root_keys}."
                ),
            )
        )

    if payload.get("schema_version") != SCHEMA_VERSION:
        findings.append(
            Finding(
                code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                path=rel_manifest,
                message=(
                    f"`schema_version` deve ser `{SCHEMA_VERSION}` "
                    f"(obtido: `{payload.get('schema_version')}`)."
                ),
            )
        )

    enums = payload.get("enums")
    expected_enums: dict[str, tuple[str, ...]] = {
        "ring": VALID_BOUNDARY_RINGS,
        "repo": VALID_BOUNDARY_REPOS,
        "surface": REQUIRED_THREAT_MODELS,
        "zero_trust_boundary": VALID_ZERO_TRUST_BOUNDARIES,
        "symbol_kind": VALID_BOUNDARY_SYMBOL_KINDS,
    }
    if not isinstance(enums, dict):
        findings.append(
            Finding(
                code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                path=rel_manifest,
                message="Campo obrigatório `enums` deve ser um objeto JSON.",
            )
        )
    else:
        unknown_enum_keys = sorted(set(enums.keys()) - ALLOWED_MANIFEST_ENUM_KEYS)
        if unknown_enum_keys:
            findings.append(
                Finding(
                    code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                    path=rel_manifest,
                    message=(
                        "Chaves desconhecidas em `enums` (schema fechado F0.1): "
                        f"{unknown_enum_keys}."
                    ),
                )
            )
        for enum_name, expected_vals in expected_enums.items():
            actual_vals = enums.get(enum_name)
            if actual_vals != list(expected_vals):
                findings.append(
                    Finding(
                        code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                        path=rel_manifest,
                        message=(
                            f"`enums.{enum_name}` diverge do contrato canônico "
                            f"(esperado: {list(expected_vals)}, obtido: {actual_vals})."
                        ),
                    )
                )

    boundaries = payload.get("boundaries")
    if not isinstance(boundaries, list) or not boundaries:
        findings.append(
            Finding(
                code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                path=rel_manifest,
                message="Campo obrigatório `boundaries` deve ser uma lista não vazia.",
            )
        )
        return {}, {}, findings

    local_by_doc: dict[str, list[str]] = {doc: [] for doc in REQUIRED_THREAT_MODELS}
    external_by_doc: dict[str, list[str]] = {doc: [] for doc in REQUIRED_THREAT_MODELS}
    seen_ids: set[str] = set()
    seen_anchors: set[tuple[str, str]] = set()
    covered_rings: set[str] = set()

    valid_rings = set(VALID_BOUNDARY_RINGS)
    valid_repos = set(VALID_BOUNDARY_REPOS)
    valid_surfaces = set(REQUIRED_THREAT_MODELS)
    valid_zt = set(VALID_ZERO_TRUST_BOUNDARIES)
    valid_kinds = set(VALID_BOUNDARY_SYMBOL_KINDS)

    for idx, entry in enumerate(boundaries):
        if not isinstance(entry, dict):
            findings.append(
                Finding(
                    code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                    path=rel_manifest,
                    message=f"boundaries[{idx}] deve ser um objeto JSON.",
                )
            )
            continue

        entry_id = entry.get("id")
        if not isinstance(entry_id, str) or not _BOUNDARY_ID_RE.match(entry_id):
            findings.append(
                Finding(
                    code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                    path=rel_manifest,
                    message=f"boundaries[{idx}].id inválido (`{entry_id}`); esperado formato `SB-NNN`.",
                )
            )
            label = f"boundaries[{idx}]"
        else:
            label = entry_id
            if entry_id in seen_ids:
                findings.append(
                    Finding(
                        code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                        path=rel_manifest,
                        message=f"ID duplicado no manifesto de fronteiras: `{entry_id}`.",
                    )
                )
            seen_ids.add(entry_id)

        unknown_entry_keys = sorted(set(entry.keys()) - ALLOWED_MANIFEST_BOUNDARY_KEYS)
        if unknown_entry_keys:
            findings.append(
                Finding(
                    code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                    path=rel_manifest,
                    message=(
                        f"{label}: chaves desconhecidas no objeto de fronteira "
                        f"(schema fechado F0.1): {unknown_entry_keys}."
                    ),
                )
            )

        ring = entry.get("ring")
        if not isinstance(ring, str) or ring not in valid_rings:
            findings.append(
                Finding(
                    code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                    path=rel_manifest,
                    message=f"{label}: `ring` inválido (`{ring}`).",
                )
            )
        else:
            covered_rings.add(ring)

        repo = entry.get("repo")
        if not isinstance(repo, str) or repo not in valid_repos:
            findings.append(
                Finding(
                    code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                    path=rel_manifest,
                    message=f"{label}: `repo` inválido (`{repo}`).",
                )
            )

        surface = entry.get("surface")
        if not isinstance(surface, str) or surface not in valid_surfaces:
            findings.append(
                Finding(
                    code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                    path=rel_manifest,
                    message=f"{label}: `surface` inválido (`{surface}`).",
                )
            )

        zt_boundary = entry.get("zero_trust_boundary")
        if not isinstance(zt_boundary, str) or zt_boundary not in valid_zt:
            findings.append(
                Finding(
                    code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                    path=rel_manifest,
                    message=f"{label}: `zero_trust_boundary` inválido (`{zt_boundary}`).",
                )
            )

        path_val = entry.get("path")
        if (
            not isinstance(path_val, str)
            or not path_val.strip()
            or path_val != path_val.strip()
            or path_val.startswith("/")
            or ".." in Path(path_val).parts
            or "::" in path_val
            or _is_placeholder(path_val)
        ):
            findings.append(
                Finding(
                    code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                    path=rel_manifest,
                    message=f"{label}: `path` inválido ou placeholder (`{path_val}`).",
                )
            )
            continue

        symbol_kind = entry.get("symbol_kind")
        if not isinstance(symbol_kind, str) or symbol_kind not in valid_kinds:
            findings.append(
                Finding(
                    code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                    path=rel_manifest,
                    message=f"{label}: `symbol_kind` inválido (`{symbol_kind}`).",
                )
            )
            continue

        symbol = entry.get("symbol")
        if symbol_kind == "manifest_file":
            if symbol is not None:
                findings.append(
                    Finding(
                        code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                        path=rel_manifest,
                        message=f"{label}: `symbol` deve ser `null` quando `symbol_kind` é `manifest_file`.",
                    )
                )
                continue
        else:
            if (
                not isinstance(symbol, str)
                or not _SYMBOL_IDENTIFIER_RE.match(symbol)
                or _is_placeholder(symbol)
            ):
                findings.append(
                    Finding(
                        code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                        path=rel_manifest,
                        message=f"{label}: `symbol` inválido ou placeholder (`{symbol}`).",
                    )
                )
                continue

        if repo not in valid_repos or surface not in valid_surfaces:
            continue

        base_ref = f"{path_val}::{symbol}" if symbol is not None else path_val
        anchor = f"{repo}/{base_ref}" if repo == "quadratic-agi" else base_ref
        anchor_key = (surface, anchor)
        if anchor_key in seen_anchors:
            findings.append(
                Finding(
                    code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                    path=rel_manifest,
                    message=f"{label}: âncora duplicada `{anchor}` em `{surface}`.",
                )
            )
            continue
        seen_anchors.add(anchor_key)

        if repo == "arkhe-chain":
            local_by_doc[surface].append(anchor)
        else:
            external_by_doc[surface].append(anchor)

    missing_rings = sorted(valid_rings - covered_rings)
    if missing_rings:
        findings.append(
            Finding(
                code=SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
                path=rel_manifest,
                message=f"Manifesto deve cobrir todos os anéis Ring 0–6 (ausentes: {missing_rings}).",
            )
        )

    return (
        {doc: tuple(refs) for doc, refs in local_by_doc.items()},
        {doc: tuple(refs) for doc, refs in external_by_doc.items()},
        findings,
    )


def load_required_surface_anchors(
    repo_root: Path = ROOT,
) -> tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]]]:
    """Retorna `(local_anchors, external_anchors)` do manifesto canônico ou falha em modo fail-closed."""
    local_anchors, external_anchors, findings = load_security_boundaries_manifest(repo_root)
    if findings:
        details = "; ".join(f"[{f.code}] {f.message}" for f in findings)
        raise ValueError(f"Manifesto de fronteiras inválido: {details}")
    return local_anchors, external_anchors


def _normalize_ref_list(value: Any) -> list[str] | None:
    """Aceita string não vazia ou lista não vazia de strings não vazias."""
    if isinstance(value, str):
        cleaned = value.strip()
        return [cleaned] if cleaned else None
    if isinstance(value, list) and value:
        result: list[str] = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                return None
            result.append(item.strip())
        return result
    return None


def _validate_repo_ref(ref: str, repo_root: Path) -> tuple[bool, str, str | None]:
    """Valida que um caminho (e opcionalmente `::simbolo`) existe no repositório."""
    has_symbol = "::" in ref
    if has_symbol:
        file_part, symbol_part = ref.split("::", 1)
        file_part = file_part.strip()
        symbol = symbol_part.strip()
    else:
        file_part = ref.strip()
        symbol = ""

    if not file_part:
        return False, "referência vazia", None

    rel_path = Path(file_part)
    if rel_path.is_absolute() or file_part.startswith("/"):
        return False, f"caminho absoluto não permitido: `{ref}`", None
    if ".." in rel_path.parts:
        return False, f"path traversal (`..`) não permitido: `{ref}`", None

    resolved = repo_root / rel_path
    if not resolved.exists():
        return False, f"caminho inexistente no repositório: `{file_part}` (ref: `{ref}`)", None

    if has_symbol:
        if not symbol:
            return (
                False,
                f"símbolo vazio após `::` em `{ref}`",
                STRIDE_SYMBOL_NOT_FOUND,
            )
        if not resolved.is_file():
            return (
                False,
                f"caminho `{file_part}` não é um arquivo para validar o símbolo `{symbol}` (ref: `{ref}`)",
                STRIDE_SYMBOL_NOT_FOUND,
            )
        content = resolved.read_text(encoding="utf-8", errors="replace")
        if re.search(rf"\b{re.escape(symbol)}\b", content) is None:
            return (
                False,
                f"símbolo `{symbol}` não encontrado em `{file_part}` (ref: `{ref}`)",
                STRIDE_SYMBOL_NOT_FOUND,
            )

    return True, "", None


def audit_stride_threat_model(
    doc_path: Path,
    *,
    repo_root: Path = ROOT,
    quadratic_agi_root: Path | None = None,
    required_local_anchors: dict[str, tuple[str, ...]] | None = None,
    required_external_anchors: dict[str, tuple[str, ...]] | None = None,
) -> list[Finding]:
    """Audita um único documento de threat model STRIDE em modo fail-closed."""
    rel_doc = _rel(doc_path, repo_root)
    manifest_findings: list[Finding] = []
    if required_local_anchors is None or required_external_anchors is None:
        loaded_local, loaded_external, manifest_findings = load_security_boundaries_manifest(
            repo_root
        )
        if required_local_anchors is None:
            required_local_anchors = loaded_local
        if required_external_anchors is None:
            required_external_anchors = loaded_external

    if not doc_path.is_file():
        return [
            *manifest_findings,
            Finding(
                code="STRIDE_DOC_MISSING",
                path=rel_doc,
                message=f"Documento obrigatório de threat model STRIDE ausente: `{rel_doc}`.",
            ),
        ]

    text = doc_path.read_text(encoding="utf-8")
    matches = list(STRIDE_FENCE_RE.finditer(text))
    if not matches:
        return [
            Finding(
                code="STRIDE_SCHEMA_BLOCK_MISSING",
                path=rel_doc,
                message=(
                    "Bloco estruturado ```json stride-threat-model ... ``` ausente no documento."
                ),
            )
        ]
    if len(matches) > 1:
        return [
            Finding(
                code="STRIDE_SCHEMA_BLOCK_DUPLICATE",
                path=rel_doc,
                message=(
                    "Documento deve conter exatamente um bloco ```json stride-threat-model```."
                ),
            )
        ]

    try:
        payload = strict_json_loads(matches[0].group(1), source=rel_doc)
    except StrictParseError as exc:
        return [
            Finding(
                code="STRIDE_SCHEMA_INVALID_JSON",
                path=rel_doc,
                message=f"JSON inválido no bloco stride-threat-model: {exc}",
            )
        ]

    if not isinstance(payload, dict):
        return [
            *manifest_findings,
            Finding(
                code="STRIDE_SCHEMA_INVALID_ROOT",
                path=rel_doc,
                message="O bloco stride-threat-model deve ser um objeto JSON.",
            ),
        ]

    findings: list[Finding] = list(manifest_findings)

    unknown_root_keys = sorted(set(payload.keys()) - ALLOWED_STRIDE_ROOT_KEYS)
    if unknown_root_keys:
        findings.append(
            Finding(
                code=STRIDE_UNKNOWN_FIELD,
                path=rel_doc,
                message=(
                    "Chaves desconhecidas na raiz do bloco stride-threat-model "
                    f"(schema fechado F0.1): {unknown_root_keys}."
                ),
            )
        )

    if payload.get("schema_version") != SCHEMA_VERSION:
        findings.append(
            Finding(
                code="STRIDE_SCHEMA_VERSION_INVALID",
                path=rel_doc,
                message=(
                    f"`schema_version` deve ser `{SCHEMA_VERSION}` "
                    f"(encontrado: `{payload.get('schema_version')}`)."
                ),
            )
        )

    surface = payload.get("surface")
    if not isinstance(surface, str) or not surface.strip():
        findings.append(
            Finding(
                code="STRIDE_FIELD_MISSING",
                path=rel_doc,
                message="Campo obrigatório `surface` ausente ou vazio.",
            )
        )

    for list_field in ("assets", "trust_boundaries"):
        items = payload.get(list_field)
        if (
            not isinstance(items, list)
            or not items
            or not all(isinstance(it, str) and it.strip() for it in items)
        ):
            findings.append(
                Finding(
                    code="STRIDE_FIELD_MISSING",
                    path=rel_doc,
                    message=(
                        f"Campo obrigatório `{list_field}` deve ser uma lista não vazia de strings."
                    ),
                )
            )

    threats = payload.get("threats")
    if not isinstance(threats, list) or not threats:
        findings.append(
            Finding(
                code="STRIDE_THREATS_EMPTY",
                path=rel_doc,
                message="Campo obrigatório `threats` deve ser uma lista não vazia.",
            )
        )
        return findings

    seen_ids: set[str] = set()
    covered_categories: set[str] = set()
    declared_mitigation_refs: set[str] = set()
    valid_categories = set(REQUIRED_STRIDE_CATEGORIES)

    for idx, threat in enumerate(threats):
        if not isinstance(threat, dict):
            findings.append(
                Finding(
                    code="STRIDE_THREAT_INVALID",
                    path=rel_doc,
                    message=f"threats[{idx}] deve ser um objeto JSON.",
                )
            )
            continue

        for req_field in REQUIRED_THREAT_FIELDS:
            if req_field not in threat:
                findings.append(
                    Finding(
                        code="STRIDE_THREAT_FIELD_MISSING",
                        path=rel_doc,
                        message=f"threats[{idx}] sem campo obrigatório `{req_field}`.",
                    )
                )

        threat_id = threat.get("id")
        if not isinstance(threat_id, str) or not threat_id.strip():
            findings.append(
                Finding(
                    code="STRIDE_THREAT_FIELD_MISSING",
                    path=rel_doc,
                    message=f"threats[{idx}].id deve ser uma string não vazia.",
                )
            )
            threat_label = f"threats[{idx}]"
        else:
            threat_label = threat_id.strip()
            if threat_label in seen_ids:
                findings.append(
                    Finding(
                        code="STRIDE_DUPLICATE_THREAT_ID",
                        path=rel_doc,
                        message=f"ID de ameaça duplicado: `{threat_label}`.",
                    )
                )
            seen_ids.add(threat_label)

        unknown_threat_keys = sorted(set(threat.keys()) - ALLOWED_STRIDE_THREAT_KEYS)
        if unknown_threat_keys:
            findings.append(
                Finding(
                    code=STRIDE_UNKNOWN_FIELD,
                    path=rel_doc,
                    message=(
                        f"{threat_label}: chaves desconhecidas no objeto de ameaça "
                        f"(schema fechado F0.1): {unknown_threat_keys}."
                    ),
                )
            )

        category = threat.get("stride_category")
        if not isinstance(category, str) or category not in valid_categories:
            findings.append(
                Finding(
                    code="STRIDE_CATEGORY_INVALID",
                    path=rel_doc,
                    message=(
                        f"{threat_label}: `stride_category` inválido (`{category}`). "
                        f"Esperado um de: {', '.join(REQUIRED_STRIDE_CATEGORIES)}."
                    ),
                )
            )
        else:
            covered_categories.add(category)

        for str_field in ("entry_point", "residual_risk", "owner_role"):
            val = threat.get(str_field)
            if not isinstance(val, str) or not val.strip():
                findings.append(
                    Finding(
                        code="STRIDE_THREAT_FIELD_MISSING",
                        path=rel_doc,
                        message=f"{threat_label}: campo `{str_field}` deve ser string não vazia.",
                    )
                )

        for ref_field, missing_code in (
            ("mitigation_ref", "STRIDE_MITIGATION_REF_NOT_FOUND"),
            ("verification_test", "STRIDE_VERIFICATION_TEST_NOT_FOUND"),
        ):
            refs = _normalize_ref_list(threat.get(ref_field))
            if refs is None:
                findings.append(
                    Finding(
                        code="STRIDE_THREAT_FIELD_MISSING",
                        path=rel_doc,
                        message=(
                            f"{threat_label}: campo `{ref_field}` deve ser string não vazia "
                            "ou lista não vazia de strings."
                        ),
                    )
                )
                continue
            for ref in refs:
                if ref_field == "mitigation_ref":
                    declared_mitigation_refs.add(ref)
                ok, reason, error_code = _validate_repo_ref(ref, repo_root)
                if not ok:
                    findings.append(
                        Finding(
                            code=error_code or missing_code,
                            path=rel_doc,
                            message=f"{threat_label}.{ref_field}: {reason}",
                        )
                    )

    for required_anchor in required_local_anchors.get(rel_doc, ()):
        if required_anchor not in declared_mitigation_refs:
            findings.append(
                Finding(
                    code=STRIDE_REQUIRED_SURFACE_MISSING,
                    path=rel_doc,
                    message=(
                        f"Superfície obrigatória ausente em `threats[*].mitigation_ref` de "
                        f"`{rel_doc}`: `{required_anchor}`."
                    ),
                )
            )

    declared_external_refs: set[str] = set()
    if "external_refs" in payload:
        raw_ext = payload.get("external_refs")
        if raw_ext != []:
            ext_refs = _normalize_ref_list(raw_ext)
            if ext_refs is None:
                findings.append(
                    Finding(
                        code="STRIDE_FIELD_MISSING",
                        path=rel_doc,
                        message="Campo `external_refs` deve ser uma lista de strings não vazias.",
                    )
                )
            else:
                declared_external_refs.update(ext_refs)
                if quadratic_agi_root is not None:
                    for ext_ref in ext_refs:
                        if not ext_ref.startswith("quadratic-agi/"):
                            continue
                        inner_ref = ext_ref[len("quadratic-agi/") :]
                        ok, reason, error_code = _validate_repo_ref(inner_ref, quadratic_agi_root)
                        if not ok:
                            findings.append(
                                Finding(
                                    code=error_code or STRIDE_EXTERNAL_REF_NOT_FOUND,
                                    path=rel_doc,
                                    message=f"external_refs (`{ext_ref}`): {reason}",
                                )
                            )

    for required_ext_anchor in required_external_anchors.get(rel_doc, ()):
        if required_ext_anchor not in declared_external_refs:
            findings.append(
                Finding(
                    code=STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING,
                    path=rel_doc,
                    message=(
                        f"Superfície cross-repo obrigatória ausente em `external_refs` de "
                        f"`{rel_doc}`: `{required_ext_anchor}`."
                    ),
                )
            )

    for category in REQUIRED_STRIDE_CATEGORIES:
        if category not in covered_categories:
            findings.append(
                Finding(
                    code="STRIDE_CATEGORY_MISSING",
                    path=rel_doc,
                    message=(f"Categoria STRIDE obrigatória ausente em `{rel_doc}`: `{category}`."),
                )
            )

    return findings


def audit_stride_threat_models(
    repo_root: Path = ROOT,
    *,
    quadratic_agi_root: Path | None = None,
) -> list[Finding]:
    """Audita todos os threat models STRIDE obrigatórios no repositório."""
    local_anchors, external_anchors, findings = load_security_boundaries_manifest(repo_root)
    for rel_path in REQUIRED_THREAT_MODELS:
        findings.extend(
            audit_stride_threat_model(
                repo_root / rel_path,
                repo_root=repo_root,
                quadratic_agi_root=quadratic_agi_root,
                required_local_anchors=local_anchors,
                required_external_anchors=external_anchors,
            )
        )
    return findings


def run_stride_audit(
    repo_root: Path = ROOT,
    *,
    quadratic_agi_root: Path | None = None,
) -> list[Finding]:
    """Alias retrocompatível para `audit_stride_threat_models`."""
    return audit_stride_threat_models(repo_root, quadratic_agi_root=quadratic_agi_root)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Diretório raiz do repositório a auditar.",
    )
    parser.add_argument(
        "--quadratic-agi-root",
        type=Path,
        default=None,
        help=(
            "Diretório raiz opcional do repositório `rafael-arkhe/quadratic-agi` "
            "para validar `external_refs` prefixados com `quadratic-agi/`."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite resultado estruturado em JSON.",
    )
    args = parser.parse_args(argv)

    findings = audit_stride_threat_models(
        args.root,
        quadratic_agi_root=args.quadratic_agi_root,
    )
    if args.json:
        print(
            json.dumps(
                {
                    "ok": len(findings) == 0,
                    "count": len(findings),
                    "required_models": list(REQUIRED_THREAT_MODELS),
                    "required_categories": list(REQUIRED_STRIDE_CATEGORIES),
                    "findings": [f.to_dict() for f in findings],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    elif findings:
        for finding in findings:
            print(f"FAIL [{finding.code}] {finding.path}: {finding.message}", file=sys.stderr)
    else:
        print(
            "OK: Threat models STRIDE verificados "
            f"({len(REQUIRED_THREAT_MODELS)} artefatos canônicos, 6 categorias STRIDE, "
            "todas as referências de mitigação e testes existentes)."
        )
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
