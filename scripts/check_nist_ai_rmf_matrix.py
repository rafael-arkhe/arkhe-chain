#!/usr/bin/env python3
"""Contrato e validador determinístico fail-closed para NIST AI RMF 1.0 e AI 600-1.

Valida a matriz formal em `docs/compliance/nist-ai-rmf-600-1-matrix.json` garantindo:
1. Cobertura obrigatória das 4 funções e 19 categorias do NIST AI RMF 1.0
   (`Govern`, `Map`, `Measure`, `Manage`).
2. Cobertura explícita dos 7 domínios de risco obrigatórios do NIST AI 600-1
   (Generative AI Profile): CBRN, confabulação/alucinação, segurança da informação,
   privacidade de dados/LGPD, conteúdo perigoso/toxicidade, cadeia de suprimentos/AIBOM
   e resposta a incidentes.
3. Existência verificável em disco de todos os caminhos locais de `arkhe-chain`
   citados em `local_artifacts` e `verification_tests`, com bloqueio fail-closed
   contra path traversal e referências cruzadas desconhecidas.

Usa apenas a biblioteca padrão do Python 3.10+.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_VERSION = "1.0"
DEFAULT_MATRIX_REL = "docs/compliance/nist-ai-rmf-600-1-matrix.json"
EXPECTED_REPOSITORY = "rafael-arkhe/arkhe-chain"

REQUIRED_RMF_FUNCTIONS: tuple[str, ...] = ("Govern", "Map", "Measure", "Manage")
REQUIRED_RMF_CATEGORIES: dict[str, tuple[str, ...]] = {
    "Govern": (
        "GOVERN 1",
        "GOVERN 2",
        "GOVERN 3",
        "GOVERN 4",
        "GOVERN 5",
        "GOVERN 6",
    ),
    "Map": (
        "MAP 1",
        "MAP 2",
        "MAP 3",
        "MAP 4",
        "MAP 5",
    ),
    "Measure": (
        "MEASURE 1",
        "MEASURE 2",
        "MEASURE 3",
        "MEASURE 4",
    ),
    "Manage": (
        "MANAGE 1",
        "MANAGE 2",
        "MANAGE 3",
        "MANAGE 4",
    ),
}
REQUIRED_AI_600_1_RISKS: tuple[str, ...] = (
    "cbrn",
    "confabulation",
    "information_security",
    "data_privacy_lgpd",
    "dangerous_content_toxicity",
    "supply_chain_aibom",
    "incident_response",
)
REQUIRED_CROSS_REPOS: tuple[str, ...] = (
    "rafael-arkhe/quadratic-agi",
    "rafael-arkhe/arkhe",
)
ALLOWED_CONTROL_STATUSES: frozenset[str] = frozenset({"IMPLEMENTED", "PARTIAL", "PLANNED"})

ERR_MATRIX_MISSING = "NIST_MATRIX_MISSING"
ERR_MATRIX_INVALID_JSON = "NIST_MATRIX_INVALID_JSON"
ERR_MATRIX_SCHEMA_VIOLATION = "NIST_MATRIX_SCHEMA_VIOLATION"
ERR_RMF_FUNCTION_MISSING = "NIST_RMF_FUNCTION_MISSING"
ERR_RMF_CATEGORY_MISSING = "NIST_RMF_CATEGORY_MISSING"
ERR_RMF_CATEGORY_DUPLICATE = "NIST_RMF_CATEGORY_DUPLICATE"
ERR_AI_600_1_RISK_MISSING = "NIST_AI_600_1_RISK_MISSING"
ERR_AI_600_1_RISK_DUPLICATE = "NIST_AI_600_1_RISK_DUPLICATE"
ERR_LOCAL_ARTIFACT_MISSING = "NIST_LOCAL_ARTIFACT_MISSING"
ERR_PATH_TRAVERSAL = "NIST_PATH_TRAVERSAL"
ERR_CROSS_REPO_REF_UNKNOWN = "NIST_CROSS_REPO_REF_UNKNOWN"
ERR_CROSS_REPO_COVERAGE_MISSING = "NIST_CROSS_REPO_COVERAGE_MISSING"

NIST_AI_RMF_MATRIX_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://arkhe.dev/schemas/nist-ai-rmf-600-1-matrix-v1.json",
    "title": "Matriz Formal NIST AI RMF 1.0 e NIST AI 600-1 (Arkhe)",
    "description": (
        "Contrato estático fail-closed que mapeia funções/categorias do NIST AI RMF 1.0 "
        "e riscos do Generative AI Profile (NIST AI 600-1) para artefatos locais "
        "verificáveis em rafael-arkhe/arkhe-chain e referências cruzadas explícitas."
    ),
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "document_id",
        "repository",
        "standards",
        "epistemic_scope_disclaimer",
        "cross_repo_references",
        "nist_ai_rmf_1_0",
        "nist_ai_600_1_genai_profile",
    ],
    "properties": {
        "schema_version": {"type": "string", "const": SCHEMA_VERSION},
        "document_id": {"type": "string", "minLength": 1},
        "repository": {"type": "string", "const": EXPECTED_REPOSITORY},
        "standards": {
            "type": "array",
            "minItems": 2,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["id", "title", "version"],
                "properties": {
                    "id": {"type": "string", "minLength": 1},
                    "title": {"type": "string", "minLength": 1},
                    "version": {"type": "string", "minLength": 1},
                },
            },
        },
        "epistemic_scope_disclaimer": {"type": "string", "minLength": 1},
        "cross_repo_references": {
            "type": "array",
            "minItems": 2,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["reference_id", "repo", "component", "scope", "link_rationale"],
                "properties": {
                    "reference_id": {"type": "string", "minLength": 1},
                    "repo": {"type": "string", "minLength": 1},
                    "component": {"type": "string", "minLength": 1},
                    "scope": {"type": "string", "minLength": 1},
                    "link_rationale": {"type": "string", "minLength": 1},
                },
            },
        },
        "nist_ai_rmf_1_0": {
            "type": "object",
            "additionalProperties": False,
            "required": list(REQUIRED_RMF_FUNCTIONS),
            "properties": {
                fn: {
                    "type": "array",
                    "minItems": len(REQUIRED_RMF_CATEGORIES[fn]),
                    "items": {"$ref": "#/$defs/rmf_category"},
                }
                for fn in REQUIRED_RMF_FUNCTIONS
            },
        },
        "nist_ai_600_1_genai_profile": {
            "type": "object",
            "additionalProperties": False,
            "required": list(REQUIRED_AI_600_1_RISKS),
            "properties": {
                risk_key: {"$ref": "#/$defs/ai_600_1_risk"}
                for risk_key in REQUIRED_AI_600_1_RISKS
            },
        },
    },
    "$defs": {
        "rmf_category": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "category_id",
                "title",
                "description",
                "control_status",
                "local_artifacts",
                "verification_tests",
                "cross_repo_refs",
                "residual_risk",
            ],
            "properties": {
                "category_id": {"type": "string", "minLength": 1},
                "title": {"type": "string", "minLength": 1},
                "description": {"type": "string", "minLength": 1},
                "control_status": {"type": "string", "enum": sorted(ALLOWED_CONTROL_STATUSES)},
                "local_artifacts": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "minLength": 1},
                },
                "verification_tests": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "minLength": 1},
                },
                "cross_repo_refs": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                },
                "residual_risk": {"type": "string", "minLength": 1},
            },
        },
        "ai_600_1_risk": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "risk_id",
                "title",
                "nist_600_1_reference",
                "rmf_functions",
                "control_status",
                "mitigation_summary",
                "local_artifacts",
                "verification_tests",
                "cross_repo_refs",
                "residual_risk",
            ],
            "properties": {
                "risk_id": {"type": "string", "minLength": 1},
                "title": {"type": "string", "minLength": 1},
                "nist_600_1_reference": {"type": "string", "minLength": 1},
                "rmf_functions": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "enum": list(REQUIRED_RMF_FUNCTIONS)},
                },
                "control_status": {"type": "string", "enum": sorted(ALLOWED_CONTROL_STATUSES)},
                "mitigation_summary": {"type": "string", "minLength": 1},
                "local_artifacts": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "minLength": 1},
                },
                "verification_tests": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "minLength": 1},
                },
                "cross_repo_refs": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                },
                "residual_risk": {"type": "string", "minLength": 1},
            },
        },
    },
}


@dataclass(frozen=True)
class MatrixViolation:
    """Violação determinística emitida pelo validador NIST AI RMF 1.0 / AI 600-1."""

    code: str
    path: str
    message: str

    def format_annotation(self, file_rel: str = DEFAULT_MATRIX_REL) -> str:
        return f"::error file={file_rel}::[{self.code}] ({self.path}) {self.message}"

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "path": self.path,
            "message": self.message,
        }


def validate_matrix_payload(payload: Any, repo_root: Path) -> list[MatrixViolation]:
    """Valida em memória um payload de matriz NIST AI RMF 1.0 + AI 600-1 contra `repo_root`."""
    raise NotImplementedError("Implementação fail-closed pendente no Commit 2.")


def validate_matrix_file(matrix_path: Path, repo_root: Path) -> list[MatrixViolation]:
    """Carrega e valida um arquivo JSON de matriz NIST AI RMF 1.0 + AI 600-1."""
    raise NotImplementedError("Implementação fail-closed pendente no Commit 2.")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validador determinístico fail-closed da matriz formal "
            "NIST AI RMF 1.0 e NIST AI 600-1 (Generative AI Profile)."
        )
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Diretório raiz do repositório arkhe-chain.",
    )
    parser.add_argument(
        "--matrix",
        type=Path,
        default=None,
        help=f"Caminho para a matriz JSON (padrão: {DEFAULT_MATRIX_REL}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite resultado estruturado em JSON.",
    )
    parser.add_argument(
        "--print-schema",
        action="store_true",
        help="Imprime o JSON Schema canônico do contrato e encerra com código 0.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.print_schema:
        print(json.dumps(NIST_AI_RMF_MATRIX_SCHEMA, indent=2, ensure_ascii=False))
        return 0

    repo_root = args.root.resolve()
    matrix_path = (
        args.matrix.resolve() if args.matrix is not None else (repo_root / DEFAULT_MATRIX_REL)
    )
    violations = validate_matrix_file(matrix_path, repo_root)
    if args.json:
        print(
            json.dumps(
                {
                    "ok": len(violations) == 0,
                    "schema_version": SCHEMA_VERSION,
                    "matrix": str(matrix_path),
                    "violation_count": len(violations),
                    "violations": [v.to_dict() for v in violations],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    elif violations:
        for violation in violations:
            print(violation.format_annotation(), file=sys.stderr)
        print(
            f"FAIL_CLOSED: matriz NIST AI RMF 1.0 / AI 600-1 reprovada "
            f"({len(violations)} violação(ões)).",
            file=sys.stderr,
        )
    else:
        print(
            f"PASS: matriz NIST AI RMF 1.0 & AI 600-1 validada com sucesso ({DEFAULT_MATRIX_REL})."
        )
    return 0 if not violations else 1


if __name__ == "__main__":
    raise SystemExit(main())
