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
from collections.abc import Sequence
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
    _resolve_ref,
    diff_openapi_compatibility,
)
from verify_federation_contract import loads_strict_json_object  # noqa: E402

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
    "_resolve_ref",
    "check_openapi_breaking_against_ref",
    "diff_openapi_compatibility",
    "main",
]

OPENAPI_BREAKING_SCHEMA_VERSION = "arkhe-openapi-breaking-v1"
BREAKING_OVERRIDE_LABEL = "contract-breaking-approved"
SUBPROCESS_TIMEOUT_SECS = 30

DEFAULT_OPENAPI_SPECS: tuple[str, ...] = (
    "apps/arkhe-ask/openapi.json",
    "apps/arkhe-custody/openapi.json",
    "orchestration/arkhe-runtime/openapi.json",
    "orchestration/arkhe-runtime/config/solana-swap-openapi.json",
    "integrations/arkhe-python-runtime/openapi.json",
    "schemas/aaca/aaca-evidence-api.openapi.v1.json",
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _resolve_git_repo_root(start_dir: Path) -> Path | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(start_dir), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=False,
            timeout=SUBPROCESS_TIMEOUT_SECS,
        )
    except (OSError, subprocess.TimeoutExpired):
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
            timeout=SUBPROCESS_TIMEOUT_SECS,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    sha = proc.stdout.strip()
    return sha or None


def _parse_openapi_json(raw_text: str, source_label: str) -> dict[str, Any]:
    parsed = loads_strict_json_object(raw_text, context=f"documento OpenAPI em {source_label}")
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

        try:
            show_proc = subprocess.run(
                ["git", "-C", str(resolved_root), "show", f"{base_ref}:{spec_rel}"],
                capture_output=True,
                text=True,
                check=False,
                timeout=SUBPROCESS_TIMEOUT_SECS,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            hard_failure = True
            all_diffs.append(
                OpenApiBreakingDiff(
                    code=CODE_INVALID_BASE_REF,
                    spec=spec_rel,
                    symbol=f"{base_ref}:{spec_rel}",
                    detail=f"timeout ou falha ao ler {base_ref}:{spec_rel}: {exc}",
                )
            )
            continue
        if show_proc.returncode != 0:
            # Se o arquivo ainda não existia na árvore de `base_ref` (spec recém-introduzido),
            # valida o JSON OpenAPI atual e trata a adição como mudança retrocompatível.
            try:
                exists_in_base = subprocess.run(
                    ["git", "-C", str(resolved_root), "cat-file", "-e", f"{base_ref}:{spec_rel}"],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=SUBPROCESS_TIMEOUT_SECS,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                hard_failure = True
                all_diffs.append(
                    OpenApiBreakingDiff(
                        code=CODE_INVALID_BASE_REF,
                        spec=spec_rel,
                        symbol=f"{base_ref}:{spec_rel}",
                        detail=f"timeout ou falha ao verificar {base_ref}:{spec_rel}: {exc}",
                    )
                )
                continue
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
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))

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
