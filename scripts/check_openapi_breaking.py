#!/usr/bin/env python3
"""Gate pré-merge stdlib para detectar quebras retroativas em contratos OpenAPI 3.1.

Uso:
  python3 scripts/check_openapi_breaking.py --check-breaking origin/main
  python3 scripts/check_openapi_breaking.py --check-breaking origin/main --allow-breaking
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

OPENAPI_BREAKING_SCHEMA_VERSION = "arkhe-openapi-breaking-v1"
BREAKING_OVERRIDE_LABEL = "contract-breaking-approved"

DEFAULT_OPENAPI_SPECS: tuple[str, ...] = (
    "apps/arkhe-ask/openapi.json",
    "apps/arkhe-custody/openapi.json",
)

HTTP_METHODS: tuple[str, ...] = (
    "get",
    "put",
    "post",
    "delete",
    "options",
    "head",
    "patch",
    "trace",
)

CODE_PATH_REMOVED = "OPENAPI_PATH_REMOVED"
CODE_METHOD_REMOVED = "OPENAPI_METHOD_REMOVED"
CODE_REQUEST_REQUIRED_PARAM_ADDED = "OPENAPI_REQUEST_REQUIRED_PARAM_ADDED"
CODE_REQUEST_BODY_BECAME_REQUIRED = "OPENAPI_REQUEST_BODY_BECAME_REQUIRED"
CODE_REQUEST_MEDIA_TYPE_REMOVED = "OPENAPI_REQUEST_MEDIA_TYPE_REMOVED"
CODE_REQUEST_REQUIRED_FIELD_ADDED = "OPENAPI_REQUEST_REQUIRED_FIELD_ADDED"
CODE_REQUEST_TYPE_INCOMPATIBLE = "OPENAPI_REQUEST_TYPE_INCOMPATIBLE"
CODE_RESPONSE_2XX_REMOVED = "OPENAPI_RESPONSE_2XX_REMOVED"
CODE_RESPONSE_MEDIA_TYPE_REMOVED = "OPENAPI_RESPONSE_MEDIA_TYPE_REMOVED"
CODE_RESPONSE_FIELD_REMOVED = "OPENAPI_RESPONSE_FIELD_REMOVED"
CODE_RESPONSE_TYPE_INCOMPATIBLE = "OPENAPI_RESPONSE_TYPE_INCOMPATIBLE"
CODE_SPEC_MISSING = "OPENAPI_SPEC_MISSING"
CODE_SPEC_INVALID = "OPENAPI_SPEC_INVALID"
CODE_INVALID_BASE_REF = "OPENAPI_INVALID_BASE_REF"

ALL_BREAKING_CODES: frozenset[str] = frozenset(
    {
        CODE_PATH_REMOVED,
        CODE_METHOD_REMOVED,
        CODE_REQUEST_REQUIRED_PARAM_ADDED,
        CODE_REQUEST_BODY_BECAME_REQUIRED,
        CODE_REQUEST_MEDIA_TYPE_REMOVED,
        CODE_REQUEST_REQUIRED_FIELD_ADDED,
        CODE_REQUEST_TYPE_INCOMPATIBLE,
        CODE_RESPONSE_2XX_REMOVED,
        CODE_RESPONSE_MEDIA_TYPE_REMOVED,
        CODE_RESPONSE_FIELD_REMOVED,
        CODE_RESPONSE_TYPE_INCOMPATIBLE,
        CODE_SPEC_MISSING,
        CODE_SPEC_INVALID,
        CODE_INVALID_BASE_REF,
    }
)


@dataclass(frozen=True)
class OpenApiBreakingDiff:
    """Divergência incompatível detectada entre o contrato OpenAPI 3.1 base e o atual."""

    code: str
    spec: str
    symbol: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "spec": self.spec,
            "symbol": self.symbol,
            "detail": self.detail,
        }


def diff_openapi_compatibility(
    spec_path: str,
    base_doc: Mapping[str, Any],
    head_doc: Mapping[str, Any],
) -> list[OpenApiBreakingDiff]:
    """Compara dois documentos OpenAPI 3.1 (base vs head) sob regras fail-closed."""
    raise NotImplementedError("implementado no Commit 2")


def check_openapi_breaking_against_ref(
    base_ref: str,
    *,
    specs: Sequence[str] = DEFAULT_OPENAPI_SPECS,
    allow_breaking: bool = False,
    repo_root: Path | None = None,
) -> tuple[int, dict[str, object]]:
    """Compara as especificações OpenAPI 3.1 atuais contra `<base_ref>` via git show."""
    raise NotImplementedError("implementado no Commit 2")


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI para o gate pré-merge de compatibilidade OpenAPI 3.1."""
    raise NotImplementedError("implementado no Commit 2")


if __name__ == "__main__":
    raise SystemExit(main())
