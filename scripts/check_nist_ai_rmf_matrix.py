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
import math
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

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
ERR_MATRIX_JSON_DUPLICATE_KEY = "NIST_MATRIX_JSON_DUPLICATE_KEY"
ERR_MATRIX_JSON_NFC_KEY_COLLISION = "NIST_MATRIX_JSON_NFC_KEY_COLLISION"
ERR_MATRIX_JSON_NON_FINITE_CONSTANT = "NIST_MATRIX_JSON_NON_FINITE_CONSTANT"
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
                risk_key: {"$ref": "#/$defs/ai_600_1_risk"} for risk_key in REQUIRED_AI_600_1_RISKS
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


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _validate_repo_relative_path(
    raw_path: Any,
    *,
    field_path: str,
    repo_root: Path,
    violations: list[MatrixViolation],
) -> None:
    if not _is_non_empty_str(raw_path):
        violations.append(
            MatrixViolation(
                code=ERR_MATRIX_SCHEMA_VIOLATION,
                path=field_path,
                message="Caminho de artefato local deve ser string não vazia.",
            )
        )
        return

    path_str = raw_path.strip()
    if "\\" in path_str or path_str.startswith("/") or ":" in path_str.split("/", 1)[0]:
        violations.append(
            MatrixViolation(
                code=ERR_PATH_TRAVERSAL,
                path=field_path,
                message=f"Caminho não relativo ou inválido rejeitado (fail-closed): '{path_str}'.",
            )
        )
        return

    rel = Path(path_str)
    if rel.is_absolute() or ".." in rel.parts:
        violations.append(
            MatrixViolation(
                code=ERR_PATH_TRAVERSAL,
                path=field_path,
                message=f"Tentativa de path traversal bloqueada (fail-closed): '{path_str}'.",
            )
        )
        return

    root_resolved = repo_root.resolve()
    candidate = (root_resolved / rel).resolve()
    if not candidate.is_relative_to(root_resolved):
        violations.append(
            MatrixViolation(
                code=ERR_PATH_TRAVERSAL,
                path=field_path,
                message=f"Caminho escapa da raiz do repositório após resolução: '{path_str}'.",
            )
        )
        return

    if not candidate.exists():
        violations.append(
            MatrixViolation(
                code=ERR_LOCAL_ARTIFACT_MISSING,
                path=field_path,
                message=f"Artefato local citado na matriz não existe no repositório: '{path_str}'.",
            )
        )


def _validate_path_list(
    raw_list: Any,
    *,
    field_path: str,
    repo_root: Path,
    violations: list[MatrixViolation],
) -> None:
    if not isinstance(raw_list, list) or len(raw_list) == 0:
        violations.append(
            MatrixViolation(
                code=ERR_MATRIX_SCHEMA_VIOLATION,
                path=field_path,
                message="Lista de caminhos locais deve ser não vazia.",
            )
        )
        return
    for idx, entry in enumerate(raw_list):
        _validate_repo_relative_path(
            entry,
            field_path=f"{field_path}[{idx}]",
            repo_root=repo_root,
            violations=violations,
        )


def _validate_cross_repo_refs_list(
    raw_refs: Any,
    *,
    field_path: str,
    known_ref_ids: set[str],
    violations: list[MatrixViolation],
) -> None:
    if not isinstance(raw_refs, list):
        violations.append(
            MatrixViolation(
                code=ERR_MATRIX_SCHEMA_VIOLATION,
                path=field_path,
                message="Campo `cross_repo_refs` deve ser uma lista.",
            )
        )
        return
    for idx, ref_id in enumerate(raw_refs):
        if not _is_non_empty_str(ref_id):
            violations.append(
                MatrixViolation(
                    code=ERR_MATRIX_SCHEMA_VIOLATION,
                    path=f"{field_path}[{idx}]",
                    message="Referência cruzada deve ser string não vazia.",
                )
            )
            continue
        if ref_id not in known_ref_ids:
            violations.append(
                MatrixViolation(
                    code=ERR_CROSS_REPO_REF_UNKNOWN,
                    path=f"{field_path}[{idx}]",
                    message=f"Referência cruzada desconhecida: '{ref_id}'.",
                )
            )


def _validate_exact_keys(
    obj: dict[str, Any],
    *,
    required_keys: set[str],
    field_path: str,
    violations: list[MatrixViolation],
) -> None:
    missing = sorted(required_keys - set(obj.keys()))
    extra = sorted(set(obj.keys()) - required_keys)
    for key in missing:
        violations.append(
            MatrixViolation(
                code=ERR_MATRIX_SCHEMA_VIOLATION,
                path=f"{field_path}.{key}",
                message=f"Campo obrigatório ausente: '{key}'.",
            )
        )
    for key in extra:
        violations.append(
            MatrixViolation(
                code=ERR_MATRIX_SCHEMA_VIOLATION,
                path=f"{field_path}.{key}",
                message=f"Campo não permitido pelo contrato estrito: '{key}'.",
            )
        )


def validate_matrix_payload(payload: Any, repo_root: Path) -> list[MatrixViolation]:
    """Valida em memória um payload de matriz NIST AI RMF 1.0 + AI 600-1 contra `repo_root`."""
    violations: list[MatrixViolation] = []
    if not isinstance(payload, dict):
        violations.append(
            MatrixViolation(
                code=ERR_MATRIX_SCHEMA_VIOLATION,
                path="$",
                message="Raiz da matriz deve ser um objeto JSON.",
            )
        )
        return violations

    top_keys = set(NIST_AI_RMF_MATRIX_SCHEMA["required"])
    _validate_exact_keys(payload, required_keys=top_keys, field_path="$", violations=violations)

    if payload.get("schema_version") != SCHEMA_VERSION:
        violations.append(
            MatrixViolation(
                code=ERR_MATRIX_SCHEMA_VIOLATION,
                path="$.schema_version",
                message=f"Versão de schema inválida: esperado '{SCHEMA_VERSION}'.",
            )
        )
    if not _is_non_empty_str(payload.get("document_id")):
        violations.append(
            MatrixViolation(
                code=ERR_MATRIX_SCHEMA_VIOLATION,
                path="$.document_id",
                message="Campo `document_id` deve ser string não vazia.",
            )
        )
    if payload.get("repository") != EXPECTED_REPOSITORY:
        violations.append(
            MatrixViolation(
                code=ERR_MATRIX_SCHEMA_VIOLATION,
                path="$.repository",
                message=f"Repositório esperado '{EXPECTED_REPOSITORY}'.",
            )
        )
    if not _is_non_empty_str(payload.get("epistemic_scope_disclaimer")):
        violations.append(
            MatrixViolation(
                code=ERR_MATRIX_SCHEMA_VIOLATION,
                path="$.epistemic_scope_disclaimer",
                message="Campo `epistemic_scope_disclaimer` deve ser string não vazia.",
            )
        )

    standards = payload.get("standards")
    if not isinstance(standards, list) or len(standards) < 2:
        violations.append(
            MatrixViolation(
                code=ERR_MATRIX_SCHEMA_VIOLATION,
                path="$.standards",
                message="Campo `standards` deve listar NIST AI RMF 1.0 e NIST AI 600-1.",
            )
        )
    else:
        std_ids: set[str] = set()
        for idx, std in enumerate(standards):
            if not isinstance(std, dict):
                violations.append(
                    MatrixViolation(
                        code=ERR_MATRIX_SCHEMA_VIOLATION,
                        path=f"$.standards[{idx}]",
                        message="Item de `standards` deve ser objeto.",
                    )
                )
                continue
            _validate_exact_keys(
                std,
                required_keys={"id", "title", "version"},
                field_path=f"$.standards[{idx}]",
                violations=violations,
            )
            if _is_non_empty_str(std.get("id")):
                std_ids.add(std["id"])
        for required_std in ("NIST-AI-100-1", "NIST-AI-600-1"):
            if required_std not in std_ids:
                violations.append(
                    MatrixViolation(
                        code=ERR_MATRIX_SCHEMA_VIOLATION,
                        path="$.standards",
                        message=f"Norma obrigatória ausente em `standards`: '{required_std}'.",
                    )
                )

    known_ref_ids: set[str] = set()
    covered_cross_repos: set[str] = set()
    cross_refs = payload.get("cross_repo_references")
    if not isinstance(cross_refs, list) or len(cross_refs) < 2:
        violations.append(
            MatrixViolation(
                code=ERR_CROSS_REPO_COVERAGE_MISSING,
                path="$.cross_repo_references",
                message="Campo `cross_repo_references` deve declarar referências cruzadas explícitas.",
            )
        )
    else:
        for idx, ref in enumerate(cross_refs):
            ref_path = f"$.cross_repo_references[{idx}]"
            if not isinstance(ref, dict):
                violations.append(
                    MatrixViolation(
                        code=ERR_MATRIX_SCHEMA_VIOLATION,
                        path=ref_path,
                        message="Referência cruzada deve ser objeto.",
                    )
                )
                continue
            _validate_exact_keys(
                ref,
                required_keys={"reference_id", "repo", "component", "scope", "link_rationale"},
                field_path=ref_path,
                violations=violations,
            )
            for req_field in ("reference_id", "repo", "component", "scope", "link_rationale"):
                if not _is_non_empty_str(ref.get(req_field)):
                    violations.append(
                        MatrixViolation(
                            code=ERR_MATRIX_SCHEMA_VIOLATION,
                            path=f"{ref_path}.{req_field}",
                            message=f"Campo '{req_field}' deve ser string não vazia.",
                        )
                    )
            ref_id = ref.get("reference_id")
            if _is_non_empty_str(ref_id):
                if ref_id in known_ref_ids:
                    violations.append(
                        MatrixViolation(
                            code=ERR_MATRIX_SCHEMA_VIOLATION,
                            path=f"{ref_path}.reference_id",
                            message=f"ID de referência cruzada duplicado: '{ref_id}'.",
                        )
                    )
                known_ref_ids.add(ref_id)
            if _is_non_empty_str(ref.get("repo")):
                covered_cross_repos.add(ref["repo"])

        for req_repo in REQUIRED_CROSS_REPOS:
            if req_repo not in covered_cross_repos:
                violations.append(
                    MatrixViolation(
                        code=ERR_CROSS_REPO_COVERAGE_MISSING,
                        path="$.cross_repo_references",
                        message=(
                            f"Referência cruzada obrigatória ausente para o repositório '{req_repo}'."
                        ),
                    )
                )

    rmf = payload.get("nist_ai_rmf_1_0")
    if not isinstance(rmf, dict):
        violations.append(
            MatrixViolation(
                code=ERR_MATRIX_SCHEMA_VIOLATION,
                path="$.nist_ai_rmf_1_0",
                message="Campo `nist_ai_rmf_1_0` deve ser um objeto com Govern, Map, Measure e Manage.",
            )
        )
    else:
        for fn in REQUIRED_RMF_FUNCTIONS:
            if fn not in rmf:
                violations.append(
                    MatrixViolation(
                        code=ERR_RMF_FUNCTION_MISSING,
                        path=f"$.nist_ai_rmf_1_0.{fn}",
                        message=f"Função obrigatória NIST AI RMF 1.0 ausente: '{fn}'.",
                    )
                )
        for extra_fn in sorted(set(rmf.keys()) - set(REQUIRED_RMF_FUNCTIONS)):
            violations.append(
                MatrixViolation(
                    code=ERR_MATRIX_SCHEMA_VIOLATION,
                    path=f"$.nist_ai_rmf_1_0.{extra_fn}",
                    message=f"Função NIST AI RMF 1.0 não reconhecida: '{extra_fn}'.",
                )
            )

        category_required_keys = {
            "category_id",
            "title",
            "description",
            "control_status",
            "local_artifacts",
            "verification_tests",
            "cross_repo_refs",
            "residual_risk",
        }
        for fn in REQUIRED_RMF_FUNCTIONS:
            if fn not in rmf:
                continue
            entries = rmf[fn]
            fn_path = f"$.nist_ai_rmf_1_0.{fn}"
            if not isinstance(entries, list) or len(entries) == 0:
                violations.append(
                    MatrixViolation(
                        code=ERR_RMF_CATEGORY_MISSING,
                        path=fn_path,
                        message=f"Função '{fn}' deve conter todas as categorias obrigatórias.",
                    )
                )
                continue
            seen_cat_ids: set[str] = set()
            for idx, entry in enumerate(entries):
                entry_path = f"{fn_path}[{idx}]"
                if not isinstance(entry, dict):
                    violations.append(
                        MatrixViolation(
                            code=ERR_MATRIX_SCHEMA_VIOLATION,
                            path=entry_path,
                            message="Entrada de categoria RMF deve ser objeto.",
                        )
                    )
                    continue
                _validate_exact_keys(
                    entry,
                    required_keys=category_required_keys,
                    field_path=entry_path,
                    violations=violations,
                )
                for text_field in ("category_id", "title", "description", "residual_risk"):
                    if not _is_non_empty_str(entry.get(text_field)):
                        violations.append(
                            MatrixViolation(
                                code=ERR_MATRIX_SCHEMA_VIOLATION,
                                path=f"{entry_path}.{text_field}",
                                message=f"Campo '{text_field}' deve ser string não vazia.",
                            )
                        )
                cat_id = entry.get("category_id")
                if _is_non_empty_str(cat_id):
                    if cat_id in seen_cat_ids:
                        violations.append(
                            MatrixViolation(
                                code=ERR_RMF_CATEGORY_DUPLICATE,
                                path=f"{entry_path}.category_id",
                                message=f"Categoria RMF duplicada em '{fn}': '{cat_id}'.",
                            )
                        )
                    seen_cat_ids.add(cat_id)
                if entry.get("control_status") not in ALLOWED_CONTROL_STATUSES:
                    violations.append(
                        MatrixViolation(
                            code=ERR_MATRIX_SCHEMA_VIOLATION,
                            path=f"{entry_path}.control_status",
                            message=(
                                f"Status de controle inválido: '{entry.get('control_status')}'. "
                                f"Permitidos: {sorted(ALLOWED_CONTROL_STATUSES)}."
                            ),
                        )
                    )
                _validate_path_list(
                    entry.get("local_artifacts"),
                    field_path=f"{entry_path}.local_artifacts",
                    repo_root=repo_root,
                    violations=violations,
                )
                _validate_path_list(
                    entry.get("verification_tests"),
                    field_path=f"{entry_path}.verification_tests",
                    repo_root=repo_root,
                    violations=violations,
                )
                _validate_cross_repo_refs_list(
                    entry.get("cross_repo_refs"),
                    field_path=f"{entry_path}.cross_repo_refs",
                    known_ref_ids=known_ref_ids,
                    violations=violations,
                )

            for req_cat in REQUIRED_RMF_CATEGORIES[fn]:
                if req_cat not in seen_cat_ids:
                    violations.append(
                        MatrixViolation(
                            code=ERR_RMF_CATEGORY_MISSING,
                            path=fn_path,
                            message=f"Categoria obrigatória ausente em '{fn}': '{req_cat}'.",
                        )
                    )

    genai = payload.get("nist_ai_600_1_genai_profile")
    if not isinstance(genai, dict):
        violations.append(
            MatrixViolation(
                code=ERR_MATRIX_SCHEMA_VIOLATION,
                path="$.nist_ai_600_1_genai_profile",
                message="Campo `nist_ai_600_1_genai_profile` deve ser um objeto.",
            )
        )
    else:
        for risk_key in REQUIRED_AI_600_1_RISKS:
            if risk_key not in genai:
                violations.append(
                    MatrixViolation(
                        code=ERR_AI_600_1_RISK_MISSING,
                        path=f"$.nist_ai_600_1_genai_profile.{risk_key}",
                        message=f"Risco obrigatório NIST AI 600-1 ausente: '{risk_key}'.",
                    )
                )
        for extra_risk in sorted(set(genai.keys()) - set(REQUIRED_AI_600_1_RISKS)):
            violations.append(
                MatrixViolation(
                    code=ERR_MATRIX_SCHEMA_VIOLATION,
                    path=f"$.nist_ai_600_1_genai_profile.{extra_risk}",
                    message=f"Chave de risco AI 600-1 não prevista no contrato: '{extra_risk}'.",
                )
            )

        risk_required_keys = {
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
        }
        seen_risk_ids: set[str] = set()
        for risk_key in REQUIRED_AI_600_1_RISKS:
            if risk_key not in genai:
                continue
            entry = genai[risk_key]
            entry_path = f"$.nist_ai_600_1_genai_profile.{risk_key}"
            if not isinstance(entry, dict):
                violations.append(
                    MatrixViolation(
                        code=ERR_MATRIX_SCHEMA_VIOLATION,
                        path=entry_path,
                        message="Entrada de risco NIST AI 600-1 deve ser objeto.",
                    )
                )
                continue
            _validate_exact_keys(
                entry,
                required_keys=risk_required_keys,
                field_path=entry_path,
                violations=violations,
            )
            for text_field in (
                "risk_id",
                "title",
                "nist_600_1_reference",
                "mitigation_summary",
                "residual_risk",
            ):
                if not _is_non_empty_str(entry.get(text_field)):
                    violations.append(
                        MatrixViolation(
                            code=ERR_MATRIX_SCHEMA_VIOLATION,
                            path=f"{entry_path}.{text_field}",
                            message=f"Campo '{text_field}' deve ser string não vazia.",
                        )
                    )
            risk_id = entry.get("risk_id")
            if _is_non_empty_str(risk_id):
                if risk_id in seen_risk_ids:
                    violations.append(
                        MatrixViolation(
                            code=ERR_AI_600_1_RISK_DUPLICATE,
                            path=f"{entry_path}.risk_id",
                            message=f"ID de risco NIST AI 600-1 duplicado: '{risk_id}'.",
                        )
                    )
                seen_risk_ids.add(risk_id)
            rmf_fns = entry.get("rmf_functions")
            if not isinstance(rmf_fns, list) or len(rmf_fns) == 0:
                violations.append(
                    MatrixViolation(
                        code=ERR_MATRIX_SCHEMA_VIOLATION,
                        path=f"{entry_path}.rmf_functions",
                        message="Campo `rmf_functions` deve listar ao menos uma função RMF válida.",
                    )
                )
            else:
                for fn_idx, fn_name in enumerate(rmf_fns):
                    if fn_name not in REQUIRED_RMF_FUNCTIONS:
                        violations.append(
                            MatrixViolation(
                                code=ERR_MATRIX_SCHEMA_VIOLATION,
                                path=f"{entry_path}.rmf_functions[{fn_idx}]",
                                message=f"Função RMF inválida em risco AI 600-1: '{fn_name}'.",
                            )
                        )
            if entry.get("control_status") not in ALLOWED_CONTROL_STATUSES:
                violations.append(
                    MatrixViolation(
                        code=ERR_MATRIX_SCHEMA_VIOLATION,
                        path=f"{entry_path}.control_status",
                        message=(
                            f"Status de controle inválido: '{entry.get('control_status')}'. "
                            f"Permitidos: {sorted(ALLOWED_CONTROL_STATUSES)}."
                        ),
                    )
                )
            _validate_path_list(
                entry.get("local_artifacts"),
                field_path=f"{entry_path}.local_artifacts",
                repo_root=repo_root,
                violations=violations,
            )
            _validate_path_list(
                entry.get("verification_tests"),
                field_path=f"{entry_path}.verification_tests",
                repo_root=repo_root,
                violations=violations,
            )
            _validate_cross_repo_refs_list(
                entry.get("cross_repo_refs"),
                field_path=f"{entry_path}.cross_repo_refs",
                known_ref_ids=known_ref_ids,
                violations=violations,
            )

    return violations


class _StrictJsonMatrixError(ValueError):
    """Erro determinístico fail-closed para violações JSON estritas F0.1 na matriz NIST."""

    def __init__(self, message: str, *, code: str) -> None:
        super().__init__(message)
        self.code = code


def _reject_non_finite_constant(token: str) -> NoReturn:
    """Rejeita constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise _StrictJsonMatrixError(
        f"FAIL_CLOSED: constante JSON não-finita proibida pela disciplina F0.1: {token}",
        code=ERR_MATRIX_JSON_NON_FINITE_CONSTANT,
    )


def _parse_strict_finite_float(token: str) -> float:
    """Converte literal numérico JSON em `float`, rejeitando overflow IEEE-754 não-finito."""
    value = float(token)
    if not math.isfinite(value):
        raise _StrictJsonMatrixError(
            "FAIL_CLOSED: literal numérico JSON não-finito (overflow IEEE-754) "
            f"proibido pela disciplina F0.1: {token!r}",
            code=ERR_MATRIX_JSON_NON_FINITE_CONSTANT,
        )
    return value


def _validate_decoded_json_utf8_iterative(root: Any) -> None:
    """Valida iterativamente em O(N) que todas as strings decodificadas são UTF-8 válidas (sem surrogates)."""
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise _StrictJsonMatrixError(
                    "FAIL_CLOSED: string JSON decodificada com surrogate/UTF-8 inválido "
                    "proibida pela disciplina F0.1",
                    code=ERR_MATRIX_INVALID_JSON,
                ) from exc
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def _reject_duplicate_and_nfc_collision_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves JSON duplicadas, colisões após normalização NFC e chaves com surrogates."""
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        try:
            key.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise _StrictJsonMatrixError(
                "FAIL_CLOSED: chave JSON com surrogate/UTF-8 inválido proibida pela disciplina F0.1",
                code=ERR_MATRIX_INVALID_JSON,
            ) from exc
        if key in result:
            raise _StrictJsonMatrixError(
                f"FAIL_CLOSED: chave JSON duplicada proibida pela disciplina F0.1: {key!r}",
                code=ERR_MATRIX_JSON_DUPLICATE_KEY,
            )
        nfc_key = unicodedata.normalize("NFC", key)
        if nfc_key in seen_nfc:
            raise _StrictJsonMatrixError(
                "FAIL_CLOSED: colisão de chaves JSON após normalização NFC "
                f"proibida pela disciplina F0.1: {nfc_key!r}",
                code=ERR_MATRIX_JSON_NFC_KEY_COLLISION,
            )
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def _loads_strict_matrix_json(raw_text: str) -> Any:
    """Desserializa JSON da matriz NIST AI RMF em modo estrito fail-closed (F0.1).

    Rejeita chaves duplicadas exatas, colisões Unicode NFC/NFD, constantes e literais
    numéricos não-finitos (`NaN`, `Infinity`, `-Infinity`, `1e309`) e surrogates UTF-16
    isolados em chaves ou valores decodificados.
    """
    try:
        raw_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise _StrictJsonMatrixError(
            "FAIL_CLOSED: entrada JSON com surrogate/UTF-8 inválido proibida pela disciplina F0.1",
            code=ERR_MATRIX_INVALID_JSON,
        ) from exc

    parsed = json.loads(
        raw_text,
        parse_constant=_reject_non_finite_constant,
        parse_float=_parse_strict_finite_float,
        object_pairs_hook=_reject_duplicate_and_nfc_collision_keys,
    )
    _validate_decoded_json_utf8_iterative(parsed)
    return parsed


def validate_matrix_file(matrix_path: Path, repo_root: Path) -> list[MatrixViolation]:
    """Carrega e valida um arquivo JSON de matriz NIST AI RMF 1.0 + AI 600-1."""
    if not matrix_path.is_file():
        return [
            MatrixViolation(
                code=ERR_MATRIX_MISSING,
                path="$",
                message=f"Arquivo de matriz NIST AI RMF não encontrado: '{matrix_path}'.",
            )
        ]
    try:
        payload = _loads_strict_matrix_json(matrix_path.read_text(encoding="utf-8"))
    except _StrictJsonMatrixError as exc:
        return [
            MatrixViolation(
                code=exc.code,
                path="$",
                message=f"Violação JSON estrita F0.1 na matriz NIST AI RMF: {exc}",
            )
        ]
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return [
            MatrixViolation(
                code=ERR_MATRIX_INVALID_JSON,
                path="$",
                message=f"Falha ao ler ou decodificar JSON da matriz: {exc}",
            )
        ]
    return validate_matrix_payload(payload, repo_root)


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
