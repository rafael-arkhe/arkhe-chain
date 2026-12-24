#!/usr/bin/env python3
"""Validador fail-closed do manifesto canônico `humanoid-invariants-v1.json` e de `spec.lock.json`."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any, NoReturn

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST_PATH = REPO_ROOT / "docs/humanoid/humanoid-invariants-v1.json"
DEFAULT_SPEC_PATH = REPO_ROOT / "docs/humanoid/architecture-spec-v1.md"
MANIFEST_SCHEMA_VERSION = "humanoid-invariants-manifest/v1"
SPEC_LOCK_SCHEMA_VERSION = "humanoid-spec-lock/v1"
REQUIRED_ADR_IDS: tuple[str, ...] = ("ADR-001",)
REQUIRED_TRACEABILITY_FIELDS: tuple[str, ...] = ("crate", "test_file", "test_fn", "status")
ALLOWED_TRACEABILITY_STATUSES: frozenset[str] = frozenset({"verified"})
ALLOWED_MANIFEST_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "spec_version",
        "canonical_repository",
        "document_path",
        "document_sha256",
        "sections",
        "invariants",
        "release_blockers",
        "traceability_graph",
    }
)
ALLOWED_TRACEABILITY_ENTRY_KEYS: frozenset[str] = frozenset(REQUIRED_TRACEABILITY_FIELDS)
ALLOWED_SPEC_LOCK_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "spec_version",
        "canonical_repository",
        "canonical_document_path",
        "canonical_manifest_path",
        "document_sha256",
        "aae_section_range",
        "aae_section_sha256",
    }
)


def _reject_non_finite_json_constant(token: str) -> NoReturn:
    """Rejeita em modo fail-closed constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise ValueError(f"FAIL_CLOSED: constante JSON não-finita proibida (AACA/F0.1): {token}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita em modo fail-closed chaves duplicadas (incluindo colisões pós-NFC)."""
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada proibida (AACA/F0.1): {key!r}")
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def load_strict_json(raw: str) -> Any:
    """Parser JSON fail-closed (AACA/F0.1): rejeita NaN/Infinity e chaves duplicadas."""
    return json.loads(
        raw,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )


def _validate_allowed_keys(
    obj: dict[str, Any],
    allowed_keys: frozenset[str],
    context: str,
) -> None:
    """Enforça schema fechado (`additionalProperties: false`) em modo fail-closed."""
    unknown_keys = sorted(set(obj.keys()) - allowed_keys)
    if unknown_keys:
        raise RuntimeError(
            f"FAIL_CLOSED: chaves desconhecidas proibidas em {context} (AACA/F0.1): "
            + ", ".join(unknown_keys)
        )


def compute_spec_digests(
    spec_path: Path,
    start_line: int = 173,
    end_line: int = 183,
) -> tuple[str, str]:
    raw = spec_path.read_bytes()
    full_sha256 = hashlib.sha256(raw).hexdigest()
    lines = spec_path.read_text(encoding="utf-8").splitlines(keepends=True)
    if start_line < 1 or end_line > len(lines) or start_line > end_line:
        raise ValueError(
            f"FAIL_CLOSED: intervalo de linhas inválido ({start_line}..{end_line}) para {spec_path}"
        )
    section_bytes = "".join(lines[start_line - 1 : end_line]).encode("utf-8")
    section_sha256 = hashlib.sha256(section_bytes).hexdigest()
    return full_sha256, section_sha256


def verify_canonical_manifest(
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
    spec_path: Path = DEFAULT_SPEC_PATH,
) -> dict[str, Any]:
    if not manifest_path.is_file():
        raise RuntimeError(f"FAIL_CLOSED: manifesto canônico ausente: {manifest_path}")
    if not spec_path.is_file():
        raise RuntimeError(f"FAIL_CLOSED: especificação canônica ausente: {spec_path}")

    try:
        manifest = load_strict_json(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"FAIL_CLOSED: manifesto canônico corrompido: {exc}") from exc

    if not isinstance(manifest, dict):
        raise RuntimeError("FAIL_CLOSED: manifesto canônico deve ser um objeto JSON")
    _validate_allowed_keys(manifest, ALLOWED_MANIFEST_KEYS, "manifesto canônico")

    if manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        raise RuntimeError(
            f"FAIL_CLOSED: schema_version inválido no manifesto: {manifest.get('schema_version')!r}"
        )

    aae_meta = manifest.get("sections", {}).get("AAE-1..AAE-6")
    if not isinstance(aae_meta, dict):
        raise RuntimeError("FAIL_CLOSED: seção 'AAE-1..AAE-6' ausente no manifesto canônico")

    start_line = int(aae_meta.get("start_line", 173))
    end_line = int(aae_meta.get("end_line", 183))
    actual_full, actual_aae = compute_spec_digests(spec_path, start_line, end_line)

    if manifest.get("document_sha256") != actual_full:
        raise RuntimeError(
            "FAIL_CLOSED: divergência SHA-256 em docs/humanoid/architecture-spec-v1.md "
            f"(esperado={manifest.get('document_sha256')}, atual={actual_full})"
        )
    if aae_meta.get("sha256") != actual_aae:
        raise RuntimeError(
            "FAIL_CLOSED: divergência SHA-256 na seção AAE-1..AAE-6 "
            f"(L{start_line}-L{end_line}) (esperado={aae_meta.get('sha256')}, atual={actual_aae})"
        )
    return manifest


def required_traceability_ids(manifest: dict[str, Any]) -> list[str]:
    """Retorna a lista ordenada de IDs obrigatórios no grafo de rastreabilidade."""
    invariants = manifest.get("invariants")
    if not isinstance(invariants, dict) or not invariants:
        raise RuntimeError(
            "FAIL_CLOSED: seção 'invariants' ausente ou inválida no manifesto canônico"
        )
    ids: list[str] = []
    for group_name, group_ids in invariants.items():
        if not isinstance(group_ids, list) or not group_ids:
            raise RuntimeError(
                f"FAIL_CLOSED: grupo de invariantes inválido ou vazio no manifesto: {group_name!r}"
            )
        for inv_id in group_ids:
            if not isinstance(inv_id, str) or not inv_id.strip():
                raise RuntimeError(
                    f"FAIL_CLOSED: identificador de invariante inválido em {group_name!r}: {inv_id!r}"
                )
            ids.append(inv_id)
    for adr_id in REQUIRED_ADR_IDS:
        if adr_id not in ids:
            ids.append(adr_id)
    return ids


def _resolve_test_file(repo_root: Path, relative_test_file: str, inv_id: str) -> Path:
    """Resolve `test_file` dentro de `repo_root` em modo fail-closed (bloqueia path traversal)."""
    rel_path = Path(relative_test_file)
    if rel_path.is_absolute():
        raise RuntimeError(
            f"FAIL_CLOSED: caminho absoluto proibido em 'test_file' para {inv_id!r}: {relative_test_file!r}"
        )
    repo_root_resolved = repo_root.resolve()
    candidate = (repo_root_resolved / rel_path).resolve()
    if not candidate.is_relative_to(repo_root_resolved):
        raise RuntimeError(
            f"FAIL_CLOSED: 'test_file' escapa da raiz do repositório para {inv_id!r}: {relative_test_file!r}"
        )
    if not candidate.is_file():
        raise RuntimeError(
            f"FAIL_CLOSED: arquivo de teste ausente para {inv_id!r}: {relative_test_file}"
        )
    return candidate


def _source_defines_rust_fn(source_text: str, test_fn: str) -> bool:
    """Verifica se o arquivo-fonte define o símbolo Rust `fn <test_fn>` fora de comentários."""
    pattern = re.compile(
        rf"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+{re.escape(test_fn)}\s*(?:<[^>]*>)?\s*\(",
        re.MULTILINE,
    )
    return pattern.search(source_text) is not None


def validate_traceability_graph(
    manifest: dict[str, Any],
    repo_root: Path = REPO_ROOT,
    *,
    verify_files: bool = True,
) -> dict[str, dict[str, str]]:
    """Valida em modo fail-closed o schema `traceability_graph` e os testes reais no código-fonte."""
    graph = manifest.get("traceability_graph")
    if not isinstance(graph, dict):
        raise RuntimeError(
            "FAIL_CLOSED: seção 'traceability_graph' ausente ou inválida no manifesto canônico"
        )

    expected_ids = required_traceability_ids(manifest)
    missing_ids = [inv_id for inv_id in expected_ids if inv_id not in graph]
    if missing_ids:
        raise RuntimeError(
            "FAIL_CLOSED: invariantes sem mapeamento em 'traceability_graph': "
            + ", ".join(missing_ids)
        )

    source_cache: dict[Path, str] = {}
    validated: dict[str, dict[str, str]] = {}
    for inv_id in expected_ids:
        entry = graph[inv_id]
        if not isinstance(entry, dict):
            raise RuntimeError(
                f"FAIL_CLOSED: entrada de rastreabilidade inválida para {inv_id!r} (esperado objeto JSON)"
            )
        _validate_allowed_keys(
            entry,
            ALLOWED_TRACEABILITY_ENTRY_KEYS,
            f"traceability_graph[{inv_id!r}]",
        )
        normalized: dict[str, str] = {}
        for field in REQUIRED_TRACEABILITY_FIELDS:
            value = entry.get(field)
            if not isinstance(value, str) or not value.strip():
                raise RuntimeError(
                    f"FAIL_CLOSED: campo obrigatório {field!r} ausente ou vazio para {inv_id!r}"
                )
            normalized[field] = value.strip()
        if normalized["status"] not in ALLOWED_TRACEABILITY_STATUSES:
            raise RuntimeError(
                f"FAIL_CLOSED: status de rastreabilidade inválido para {inv_id!r}: "
                f"{normalized['status']!r} (esperado: {sorted(ALLOWED_TRACEABILITY_STATUSES)})"
            )
        if verify_files:
            test_path = _resolve_test_file(repo_root, normalized["test_file"], inv_id)
            source_text = source_cache.get(test_path)
            if source_text is None:
                try:
                    source_text = test_path.read_text(encoding="utf-8")
                except OSError as exc:
                    raise RuntimeError(
                        f"FAIL_CLOSED: falha ao ler arquivo de teste para {inv_id!r} ({test_path}): {exc}"
                    ) from exc
                source_cache[test_path] = source_text
            if not _source_defines_rust_fn(source_text, normalized["test_fn"]):
                raise RuntimeError(
                    f"FAIL_CLOSED: função de teste 'fn {normalized['test_fn']}' não encontrada em "
                    f"{normalized['test_file']} para {inv_id!r}"
                )
        validated[inv_id] = normalized

    return validated


def verify_satellite_spec_lock(
    lock_path: Path,
    manifest: dict[str, Any],
) -> dict[str, Any]:
    if not lock_path.is_file():
        raise RuntimeError(f"FAIL_CLOSED: spec.lock.json ausente: {lock_path}")
    try:
        lock = load_strict_json(lock_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"FAIL_CLOSED: spec.lock.json corrompido ({lock_path}): {exc}") from exc

    if not isinstance(lock, dict):
        raise RuntimeError("FAIL_CLOSED: spec.lock.json deve ser um objeto JSON")
    _validate_allowed_keys(lock, ALLOWED_SPEC_LOCK_KEYS, "spec.lock.json")
    if lock.get("schema_version") != SPEC_LOCK_SCHEMA_VERSION:
        raise RuntimeError(
            f"FAIL_CLOSED: schema_version inválido em spec.lock.json: {lock.get('schema_version')!r}"
        )
    if lock.get("canonical_repository") != manifest.get("canonical_repository"):
        raise RuntimeError(
            f"FAIL_CLOSED: canonical_repository divergente: {lock.get('canonical_repository')!r}"
        )
    if lock.get("canonical_document_path") != manifest.get("document_path"):
        raise RuntimeError(
            f"FAIL_CLOSED: canonical_document_path divergente: {lock.get('canonical_document_path')!r}"
        )
    if lock.get("document_sha256") != manifest.get("document_sha256"):
        raise RuntimeError(
            "FAIL_CLOSED: document_sha256 de spec.lock.json diverge do manifesto canônico "
            f"(lock={lock.get('document_sha256')}, canonico={manifest.get('document_sha256')})"
        )
    expected_aae = manifest["sections"]["AAE-1..AAE-6"]["sha256"]
    if lock.get("aae_section_sha256") != expected_aae:
        raise RuntimeError(
            "FAIL_CLOSED: aae_section_sha256 de spec.lock.json diverge do manifesto canônico "
            f"(lock={lock.get('aae_section_sha256')}, canonico={expected_aae})"
        )
    return lock


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida o manifesto canônico de invariantes humanoides e opcionalmente um spec.lock.json."
    )
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    parser.add_argument("--spec", type=Path, default=DEFAULT_SPEC_PATH)
    parser.add_argument("--spec-lock", type=Path, default=None)
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    args = parser.parse_args(argv)

    try:
        manifest = verify_canonical_manifest(args.manifest, args.spec)
        if args.spec_lock is not None:
            validate_traceability_graph(manifest, repo_root=args.repo_root, verify_files=False)
            verify_satellite_spec_lock(args.spec_lock, manifest)
            print(
                f"OK: spec.lock.json ({args.spec_lock}) sincronizado com "
                f"{manifest['canonical_repository']}/{manifest['document_path']} "
                f"(sha256={manifest['document_sha256'][:12]})"
            )
        else:
            validated_graph = validate_traceability_graph(
                manifest, repo_root=args.repo_root, verify_files=True
            )
            print(
                f"OK: manifesto canônico ({args.manifest}) verificado contra "
                f"{args.spec} (sha256={manifest['document_sha256'][:12]}, "
                f"traceability={len(validated_graph)}/{len(validated_graph)})"
            )
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
