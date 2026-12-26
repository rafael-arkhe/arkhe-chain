#!/usr/bin/env python3
"""Gate pré-merge stdlib para detectar quebras retroativas em contratos OpenAPI 3.1.

Uso:
  python3 scripts/check_openapi_breaking.py --check-breaking origin/main
  python3 scripts/check_openapi_breaking.py --check-breaking origin/main --allow-breaking
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from openapi_breaking_diff import (  # noqa: E402
    ALL_BREAKING_CODES,
    CODE_INVALID_BASE_REF,
    CODE_METHOD_REMOVED,
    CODE_PATH_REMOVED,
    CODE_REQUEST_BODY_BECAME_REQUIRED,
    CODE_REQUEST_MEDIA_TYPE_REMOVED,
    CODE_REQUEST_REQUIRED_FIELD_ADDED,
    CODE_REQUEST_REQUIRED_PARAM_ADDED,
    CODE_REQUEST_TYPE_INCOMPATIBLE,
    CODE_RESPONSE_2XX_REMOVED,
    CODE_RESPONSE_FIELD_REMOVED,
    CODE_RESPONSE_MEDIA_TYPE_REMOVED,
    CODE_RESPONSE_TYPE_INCOMPATIBLE,
    CODE_SPEC_INVALID,
    CODE_SPEC_MISSING,
    HTTP_METHODS,
    OpenApiBreakingDiff,
    diff_openapi_compatibility,
)

__all__ = [
    "ALL_BREAKING_CODES",
    "BREAKING_OVERRIDE_LABEL",
    "CODE_INVALID_BASE_REF",
    "CODE_METHOD_REMOVED",
    "CODE_PATH_REMOVED",
    "CODE_REQUEST_BODY_BECAME_REQUIRED",
    "CODE_REQUEST_MEDIA_TYPE_REMOVED",
    "CODE_REQUEST_REQUIRED_FIELD_ADDED",
    "CODE_REQUEST_REQUIRED_PARAM_ADDED",
    "CODE_REQUEST_TYPE_INCOMPATIBLE",
    "CODE_RESPONSE_2XX_REMOVED",
    "CODE_RESPONSE_FIELD_REMOVED",
    "CODE_RESPONSE_MEDIA_TYPE_REMOVED",
    "CODE_RESPONSE_TYPE_INCOMPATIBLE",
    "CODE_SPEC_INVALID",
    "CODE_SPEC_MISSING",
    "DEFAULT_BASE_REF",
    "DEFAULT_OPENAPI_SPECS",
    "HTTP_METHODS",
    "OPENAPI_BREAKING_SCHEMA_VERSION",
    "OpenApiBreakingDiff",
    "check_openapi_breaking_against_ref",
    "diff_openapi_compatibility",
    "main",
]

OPENAPI_BREAKING_SCHEMA_VERSION = "arkhe-openapi-breaking-v1"
BREAKING_OVERRIDE_LABEL = "contract-breaking-approved"

DEFAULT_OPENAPI_SPECS: tuple[str, ...] = (
    "apps/arkhe-ask/openapi.json",
    "apps/arkhe-custody/openapi.json",
    "orchestration/arkhe-runtime/openapi.json",
    "orchestration/arkhe-runtime/config/solana-swap-openapi.json",
    "integrations/arkhe-python-runtime/openapi.json",
    "schemas/aaca/aaca-evidence-api.openapi.v1.json",
)


def _resolve_pointer(doc: Mapping[str, Any], ref: str) -> Mapping[str, Any] | None:
    """Resolve um ponteiro JSON interno (`#/components/...`) dentro do documento OpenAPI."""
    if not ref.startswith("#/"):
        return None
    current: Any = doc
    for raw_part in ref[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        else:
            return None
    return current if isinstance(current, Mapping) else None


def _resolve_ref(
    doc: Mapping[str, Any],
    obj: Mapping[str, Any],
    seen: frozenset[str] = frozenset(),
) -> tuple[Mapping[str, Any], frozenset[str]]:
    """Desreferencia `$ref` encadeados com proteção contra ciclos."""
    current = obj
    visited = seen
    while isinstance(current, Mapping) and isinstance(current.get("$ref"), str):
        ref = current["$ref"]
        if ref in visited:
            break
        target = _resolve_pointer(doc, ref)
        if target is None:
            break
        visited = visited | {ref}
        # OpenAPI 3.1 permite palavras-chave irmãs junto a `$ref`.
        if len(current) > 1:
            merged = dict(target)
            for key, value in current.items():
                if key != "$ref":
                    merged[key] = value
            current = merged
        else:
            current = target
    return current, visited


def _infer_json_value_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


def _extract_schema_types(
    doc: Mapping[str, Any],
    schema: Mapping[str, Any],
    seen: frozenset[str] = frozenset(),
) -> frozenset[str]:
    """Extrai o conjunto de tipos JSON Schema 2020-12 / OpenAPI 3.1 aceitos por `schema`."""
    resolved, visited = _resolve_ref(doc, schema, seen)
    types: set[str] = set()

    raw_type = resolved.get("type")
    if isinstance(raw_type, str):
        types.add(raw_type)
    elif isinstance(raw_type, list):
        for entry in raw_type:
            if isinstance(entry, str):
                types.add(entry)

    if resolved.get("nullable") is True:
        types.add("null")

    for combiner in ("anyOf", "oneOf"):
        branches = resolved.get(combiner)
        if isinstance(branches, list):
            for branch in branches:
                if isinstance(branch, Mapping):
                    types.update(_extract_schema_types(doc, branch, visited))

    all_of = resolved.get("allOf")
    if isinstance(all_of, list):
        for branch in all_of:
            if isinstance(branch, Mapping):
                types.update(_extract_schema_types(doc, branch, visited))

    if not types:
        if "properties" in resolved or "additionalProperties" in resolved:
            types.add("object")
        elif "items" in resolved:
            types.add("array")
        elif isinstance(resolved.get("enum"), list) and resolved["enum"]:
            for item in resolved["enum"]:
                types.add(_infer_json_value_type(item))

    return frozenset(types)


def _unwrap_effective_schema(
    doc: Mapping[str, Any],
    schema: Mapping[str, Any],
    seen: frozenset[str] = frozenset(),
) -> tuple[dict[str, Any], frozenset[str]]:
    """Normaliza `$ref`, `allOf` e uniões nuláveis (`anyOf`/`oneOf` com `null`)."""
    resolved, visited = _resolve_ref(doc, schema, seen)
    effective: dict[str, Any] = dict(resolved)

    # Desempacota `anyOf`/`oneOf` com exatamente um ramo não-nulo (padrão OpenAPI 3.1 para `$ref | null`).
    for combiner in ("anyOf", "oneOf"):
        branches = effective.get(combiner)
        if isinstance(branches, list):
            non_null_branches: list[Mapping[str, Any]] = []
            for branch in branches:
                if not isinstance(branch, Mapping):
                    continue
                branch_types = _extract_schema_types(doc, branch, visited)
                if branch_types == frozenset({"null"}):
                    continue
                non_null_branches.append(branch)
            if len(non_null_branches) == 1:
                inner, visited = _unwrap_effective_schema(doc, non_null_branches[0], visited)
                merged = dict(inner)
                for key, value in effective.items():
                    if key not in (combiner, "$ref"):
                        merged[key] = value
                effective = merged

    # Mescla ramos `allOf` (propriedades e lista `required`).
    all_of = effective.get("allOf")
    if isinstance(all_of, list):
        merged_props: dict[str, Any] = dict(effective.get("properties") or {})
        merged_req: set[str] = set(effective.get("required") or [])
        for branch in all_of:
            if not isinstance(branch, Mapping):
                continue
            inner, visited = _unwrap_effective_schema(doc, branch, visited)
            if isinstance(inner.get("properties"), Mapping):
                merged_props.update(inner["properties"])
            if isinstance(inner.get("required"), list):
                merged_req.update(str(item) for item in inner["required"])
        if merged_props:
            effective["properties"] = merged_props
        if merged_req:
            effective["required"] = sorted(merged_req)

    return effective, visited


def _is_type_accepted(needed_type: str, allowed_types: frozenset[str]) -> bool:
    if needed_type in allowed_types:
        return True
    return needed_type == "integer" and "number" in allowed_types


def _types_compatible(
    base_types: frozenset[str],
    head_types: frozenset[str],
    *,
    direction: str,
) -> bool:
    if not base_types or not head_types:
        return True
    if direction == "request":
        # Contravariância: o servidor atual deve continuar aceitando todo tipo aceito no baseline.
        return all(_is_type_accepted(base_t, head_types) for base_t in base_types)
    # Covariância: a resposta atual só pode emitir tipos já esperados pelo cliente do baseline.
    return all(_is_type_accepted(head_t, base_types) for head_t in head_types)


def _format_types(types: frozenset[str]) -> str:
    return "|".join(sorted(types)) if types else "<any>"


def _diff_schemas(
    spec_path: str,
    symbol: str,
    base_doc: Mapping[str, Any],
    head_doc: Mapping[str, Any],
    base_schema: Mapping[str, Any],
    head_schema: Mapping[str, Any],
    *,
    direction: str,
    diffs: list[OpenApiBreakingDiff],
    base_seen: frozenset[str] = frozenset(),
    head_seen: frozenset[str] = frozenset(),
) -> None:
    """Compara dois schemas OpenAPI 3.1 recursivamente (request contravariante, response covariante)."""
    base_types = _extract_schema_types(base_doc, base_schema, base_seen)
    head_types = _extract_schema_types(head_doc, head_schema, head_seen)
    type_code = (
        CODE_REQUEST_TYPE_INCOMPATIBLE
        if direction == "request"
        else CODE_RESPONSE_TYPE_INCOMPATIBLE
    )

    if not _types_compatible(base_types, head_types, direction=direction):
        diffs.append(
            OpenApiBreakingDiff(
                code=type_code,
                spec=spec_path,
                symbol=symbol,
                detail=(
                    f"tipo incompatível em {direction} `{symbol}`: "
                    f"base={_format_types(base_types)} head={_format_types(head_types)}"
                ),
            )
        )
        return

    base_eff, next_base_seen = _unwrap_effective_schema(base_doc, base_schema, base_seen)
    head_eff, next_head_seen = _unwrap_effective_schema(head_doc, head_schema, head_seen)

    # Verificação de `enum`.
    base_enum = base_eff.get("enum")
    head_enum = head_eff.get("enum")
    if isinstance(base_enum, list) and isinstance(head_enum, list):
        base_enum_set = {json.dumps(v, sort_keys=True) for v in base_enum}
        head_enum_set = {json.dumps(v, sort_keys=True) for v in head_enum}
        if direction == "request":
            removed_values = sorted(base_enum_set - head_enum_set)
            if removed_values:
                diffs.append(
                    OpenApiBreakingDiff(
                        code=CODE_REQUEST_TYPE_INCOMPATIBLE,
                        spec=spec_path,
                        symbol=symbol,
                        detail=(
                            f"valores de enum removidos em request `{symbol}`: "
                            f"{', '.join(removed_values)}"
                        ),
                    )
                )
        else:
            added_values = sorted(head_enum_set - base_enum_set)
            if added_values:
                diffs.append(
                    OpenApiBreakingDiff(
                        code=CODE_RESPONSE_TYPE_INCOMPATIBLE,
                        spec=spec_path,
                        symbol=symbol,
                        detail=(
                            f"valores de enum incompatíveis adicionados em response `{symbol}`: "
                            f"{', '.join(added_values)}"
                        ),
                    )
                )

    # Verificação de itens de array.
    base_items = base_eff.get("items")
    head_items = head_eff.get("items")
    if isinstance(base_items, Mapping) and isinstance(head_items, Mapping):
        _diff_schemas(
            spec_path,
            f"{symbol}[]",
            base_doc,
            head_doc,
            base_items,
            head_items,
            direction=direction,
            diffs=diffs,
            base_seen=next_base_seen,
            head_seen=next_head_seen,
        )

    # Verificação de objetos (`properties` e `required`).
    base_props_raw = base_eff.get("properties")
    head_props_raw = head_eff.get("properties")
    base_props: Mapping[str, Any] = base_props_raw if isinstance(base_props_raw, Mapping) else {}
    head_props: Mapping[str, Any] = head_props_raw if isinstance(head_props_raw, Mapping) else {}
    base_req = {str(field) for field in (base_eff.get("required") or []) if isinstance(field, str)}
    head_req = {str(field) for field in (head_eff.get("required") or []) if isinstance(field, str)}

    if direction == "request":
        for new_req in sorted(head_req - base_req):
            diffs.append(
                OpenApiBreakingDiff(
                    code=CODE_REQUEST_REQUIRED_FIELD_ADDED,
                    spec=spec_path,
                    symbol=f"{symbol}.{new_req}",
                    detail=f"campo obrigatório adicionado em request: `{symbol}.{new_req}`",
                )
            )
        for prop_name, base_prop_schema in sorted(base_props.items()):
            head_prop_schema = head_props.get(prop_name)
            if head_prop_schema is None:
                if head_eff.get("additionalProperties") is False:
                    diffs.append(
                        OpenApiBreakingDiff(
                            code=CODE_REQUEST_TYPE_INCOMPATIBLE,
                            spec=spec_path,
                            symbol=f"{symbol}.{prop_name}",
                            detail=(
                                f"campo de request `{symbol}.{prop_name}` removido com "
                                "`additionalProperties: false`"
                            ),
                        )
                    )
                continue
            if isinstance(base_prop_schema, Mapping) and isinstance(head_prop_schema, Mapping):
                _diff_schemas(
                    spec_path,
                    f"{symbol}.{prop_name}",
                    base_doc,
                    head_doc,
                    base_prop_schema,
                    head_prop_schema,
                    direction="request",
                    diffs=diffs,
                    base_seen=next_base_seen,
                    head_seen=next_head_seen,
                )
    else:
        for prop_name, base_prop_schema in sorted(base_props.items()):
            head_prop_schema = head_props.get(prop_name)
            if head_prop_schema is None:
                diffs.append(
                    OpenApiBreakingDiff(
                        code=CODE_RESPONSE_FIELD_REMOVED,
                        spec=spec_path,
                        symbol=f"{symbol}.{prop_name}",
                        detail=f"campo removido em response 2xx: `{symbol}.{prop_name}`",
                    )
                )
                continue
            if isinstance(base_prop_schema, Mapping) and isinstance(head_prop_schema, Mapping):
                _diff_schemas(
                    spec_path,
                    f"{symbol}.{prop_name}",
                    base_doc,
                    head_doc,
                    base_prop_schema,
                    head_prop_schema,
                    direction="response",
                    diffs=diffs,
                    base_seen=next_base_seen,
                    head_seen=next_head_seen,
                )


def _collect_parameters(
    doc: Mapping[str, Any],
    path_item: Mapping[str, Any],
    operation: Mapping[str, Any],
) -> dict[tuple[str, str], Mapping[str, Any]]:
    """Combina parâmetros de nível de path e de operação, normalizando cabeçalhos."""
    params: dict[tuple[str, str], Mapping[str, Any]] = {}
    for container in (path_item, operation):
        raw_params = container.get("parameters")
        if not isinstance(raw_params, list):
            continue
        for entry in raw_params:
            if not isinstance(entry, Mapping):
                continue
            resolved, _ = _resolve_ref(doc, entry)
            name = resolved.get("name")
            location = resolved.get("in")
            if not isinstance(name, str) or not isinstance(location, str):
                continue
            norm_name = name.lower() if location == "header" else name
            params[(location, norm_name)] = resolved
    return params


def _is_2xx_status(status_code: str) -> bool:
    normalized = status_code.strip().upper()
    if normalized == "2XX":
        return True
    return len(normalized) == 3 and normalized.isdigit() and normalized.startswith("2")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _resolve_git_repo_root(start_dir: Path) -> Path | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(start_dir), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    root = proc.stdout.strip()
    return Path(root).resolve() if root else None


def _git_rev_parse_commit(repo_root: Path, base_ref: str) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--verify", f"{base_ref}^{{commit}}"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    sha = proc.stdout.strip()
    return sha or None


def _parse_openapi_json(raw_text: str, source_label: str) -> dict[str, Any]:
    parsed = json.loads(raw_text)
    if not isinstance(parsed, dict):
        raise ValueError(f"documento OpenAPI inválido em {source_label}: esperado objeto JSON")
    if not isinstance(parsed.get("openapi"), str) or not isinstance(parsed.get("paths"), dict):
        raise ValueError(
            f"documento OpenAPI inválido em {source_label}: chaves `openapi` e `paths` são obrigatórias"
        )
    return parsed


def _error_report(
    *,
    base_ref: str,
    allow_breaking: bool,
    diff: OpenApiBreakingDiff,
    specs_checked: int = 0,
    specs_meta: list[dict[str, str]] | None = None,
) -> tuple[int, dict[str, object]]:
    return 1, {
        "schema_version": OPENAPI_BREAKING_SCHEMA_VERSION,
        "status": "breaking_rejected",
        "base_ref": base_ref,
        "allow_breaking": allow_breaking,
        "specs_checked": specs_checked,
        "specs": specs_meta or [],
        "breaking_changes": [diff.to_dict()],
    }


def check_openapi_breaking_against_ref(
    base_ref: str,
    *,
    specs: Sequence[str] = DEFAULT_OPENAPI_SPECS,
    allow_breaking: bool = False,
    repo_root: Path | None = None,
) -> tuple[int, dict[str, object]]:
    """Compara as especificações OpenAPI 3.1 atuais contra `<base_ref>` via git show."""
    default_start = Path(__file__).resolve().parent.parent
    resolved_root = (
        repo_root.resolve() if repo_root is not None else _resolve_git_repo_root(default_start)
    )
    if resolved_root is None:
        return _error_report(
            base_ref=base_ref,
            allow_breaking=allow_breaking,
            diff=OpenApiBreakingDiff(
                code=CODE_INVALID_BASE_REF,
                spec="*",
                symbol=base_ref,
                detail=f"repositório git não encontrado para resolver base_ref '{base_ref}'",
            ),
        )

    if _git_rev_parse_commit(resolved_root, base_ref) is None:
        return _error_report(
            base_ref=base_ref,
            allow_breaking=allow_breaking,
            diff=OpenApiBreakingDiff(
                code=CODE_INVALID_BASE_REF,
                spec="*",
                symbol=base_ref,
                detail=f"base_ref inválido ou inacessível no git em {resolved_root}: '{base_ref}'",
            ),
        )

    all_diffs: list[OpenApiBreakingDiff] = []
    specs_meta: list[dict[str, str]] = []
    hard_failure = False

    for raw_spec in specs:
        spec_rel = Path(raw_spec).as_posix()
        head_file = resolved_root / spec_rel
        if not head_file.is_file():
            hard_failure = True
            all_diffs.append(
                OpenApiBreakingDiff(
                    code=CODE_SPEC_MISSING,
                    spec=spec_rel,
                    symbol=spec_rel,
                    detail=f"arquivo OpenAPI ausente na árvore atual: {spec_rel}",
                )
            )
            continue

        show_proc = subprocess.run(
            ["git", "-C", str(resolved_root), "show", f"{base_ref}:{spec_rel}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if show_proc.returncode != 0:
            # Se o arquivo ainda não existia na árvore de `base_ref` (spec recém-introduzido),
            # valida o JSON OpenAPI atual e trata a adição como mudança retrocompatível.
            exists_in_base = subprocess.run(
                ["git", "-C", str(resolved_root), "cat-file", "-e", f"{base_ref}:{spec_rel}"],
                capture_output=True,
                text=True,
                check=False,
            )
            if exists_in_base.returncode != 0:
                try:
                    _parse_openapi_json(head_file.read_text(encoding="utf-8"), spec_rel)
                except (json.JSONDecodeError, ValueError) as exc:
                    hard_failure = True
                    all_diffs.append(
                        OpenApiBreakingDiff(
                            code=CODE_SPEC_INVALID,
                            spec=spec_rel,
                            symbol=spec_rel,
                            detail=f"falha ao analisar OpenAPI JSON em `{spec_rel}`: {exc}",
                        )
                    )
                    continue
                specs_meta.append({"path": spec_rel, "sha256": _sha256_file(head_file)})
                continue
            hard_failure = True
            all_diffs.append(
                OpenApiBreakingDiff(
                    code=CODE_INVALID_BASE_REF,
                    spec=spec_rel,
                    symbol=f"{base_ref}:{spec_rel}",
                    detail=f"falha ao ler {base_ref}:{spec_rel}: {show_proc.stderr.strip()}",
                )
            )
            continue

        try:
            base_doc = _parse_openapi_json(show_proc.stdout, f"{base_ref}:{spec_rel}")
            head_doc = _parse_openapi_json(head_file.read_text(encoding="utf-8"), spec_rel)
        except (json.JSONDecodeError, ValueError) as exc:
            hard_failure = True
            all_diffs.append(
                OpenApiBreakingDiff(
                    code=CODE_SPEC_INVALID,
                    spec=spec_rel,
                    symbol=spec_rel,
                    detail=f"falha ao analisar OpenAPI JSON em `{spec_rel}`: {exc}",
                )
            )
            continue

        specs_meta.append({"path": spec_rel, "sha256": _sha256_file(head_file)})
        all_diffs.extend(diff_openapi_compatibility(spec_rel, base_doc, head_doc))

    all_diffs.sort(key=lambda item: (item.spec, item.symbol, item.code, item.detail))

    if not all_diffs:
        status = "ok"
        rc = 0
    elif allow_breaking and not hard_failure:
        status = "breaking_allowed"
        rc = 0
    else:
        status = "breaking_rejected"
        rc = 1

    report: dict[str, object] = {
        "schema_version": OPENAPI_BREAKING_SCHEMA_VERSION,
        "status": status,
        "base_ref": base_ref,
        "allow_breaking": allow_breaking,
        "specs_checked": len(specs_meta),
        "specs": specs_meta,
        "breaking_changes": [item.to_dict() for item in all_diffs],
    }
    return rc, report


DEFAULT_BASE_REF = "origin/main"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verifica compatibilidade retroativa das especificações OpenAPI 3.1 "
            "(`arkhe-ask`, `arkhe-custody`, `arkhe-runtime`, `solana-swap` e `arkhe-python-runtime`) "
            "contra uma referência Git base."
        )
    )
    parser.add_argument(
        "--check-breaking",
        metavar="BASE_REF",
        nargs="?",
        const="",
        default=None,
        required=True,
        help=(
            "Ativa a verificação de quebra retroativa; aceita opcionalmente a referência Git base "
            f"(ex.: origin/main) ou combina com --base-ref (padrão: {DEFAULT_BASE_REF})."
        ),
    )
    parser.add_argument(
        "--base-ref",
        metavar="BASE_REF",
        default=None,
        help=(
            f"Referência Git base (padrão: {DEFAULT_BASE_REF}) usada como baseline via `git show`."
        ),
    )
    parser.add_argument(
        "--allow-breaking",
        action="store_true",
        help=(
            "Dispensa explícita para quebras OpenAPI em --check-breaking "
            f"(acionada em CI apenas com label `{BREAKING_OVERRIDE_LABEL}`)."
        ),
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Raiz do repositório Git (padrão: autodetectado a partir do script).",
    )
    parser.add_argument(
        "--spec",
        action="append",
        dest="specs",
        default=None,
        help=(
            "Caminho relativo de especificação OpenAPI 3.1 a verificar "
            "(pode ser repetido; padrão: DEFAULT_OPENAPI_SPECS)."
        ),
    )
    return parser


def _resolve_cli_base_ref(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
) -> str:
    positional_ref = (args.check_breaking or "").strip()
    flag_ref = (args.base_ref or "").strip() if args.base_ref is not None else ""
    if positional_ref and flag_ref and positional_ref != flag_ref:
        parser.error(
            f"referências base conflitantes: --check-breaking={positional_ref!r} vs --base-ref={flag_ref!r}"
        )
    return flag_ref or positional_ref or DEFAULT_BASE_REF


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI para o gate pré-merge de compatibilidade OpenAPI 3.1."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    base_ref = _resolve_cli_base_ref(parser, args)
    specs = tuple(args.specs) if args.specs else DEFAULT_OPENAPI_SPECS

    rc, report = check_openapi_breaking_against_ref(
        base_ref,
        specs=specs,
        allow_breaking=args.allow_breaking,
        repo_root=args.repo_root,
    )
    print(json.dumps(report, indent=2, sort_keys=True))

    if rc != 0:
        print(
            f"FAIL: quebra retroativa OpenAPI 3.1 detectada contra {base_ref} "
            f"(use --allow-breaking / label `{BREAKING_OVERRIDE_LABEL}` para dispensa explícita).",
            file=sys.stderr,
        )
    elif report["status"] == "breaking_allowed":
        print(
            f"AVISO: quebras OpenAPI 3.1 dispensadas via --allow-breaking ({BREAKING_OVERRIDE_LABEL}).",
            file=sys.stderr,
        )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
