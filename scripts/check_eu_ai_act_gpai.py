#!/usr/bin/env python3
"""Contrato e validador fail-closed de conformidade EU AI Act (GPAI — Art. 53 e Art. 55).

Define o schema canônico (`EU_AI_ACT_GPAI_SCHEMA`), os códigos de erro determinísticos
e a interface de validação para o pacote formal de conformidade GPAI em
`docs/compliance/eu-ai-act-gpai-package.json`.

Usa apenas a biblioteca padrão do Python 3.10+.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PACKAGE_REL = "docs/compliance/eu-ai-act-gpai-package.json"
EU_AI_ACT_GPAI_SCHEMA_VERSION = "arkhe.eu-ai-act.gpai-compliance.v1"

ALLOWED_EPISTEMIC_STATUSES: frozenset[str] = frozenset(
    {
        "TECHNICAL_EVIDENCE_ONLY",
        "PENDING_LEGAL_REVIEW",
    }
)

REQUIRED_TOP_LEVEL_FIELDS: tuple[str, ...] = (
    "schema_version",
    "package_id",
    "regulation",
    "epistemic_scope",
    "art_53_1_a_b_technical_dossier",
    "art_53_1_c_d_training_data_and_copyright",
    "art_55_systemic_risk_mitigation",
    "governance_integration",
)

REQUIRED_ART_53_1_A_B_FIELDS: tuple[str, ...] = (
    "architecture",
    "parameter_scale_ladder",
    "pretraining_isoflop",
    "compute_budget_flops",
    "usage_limits",
    "empirical_evaluation",
    "artifacts",
    "scripts",
    "tests",
)

REQUIRED_ART_53_1_C_D_FIELDS: tuple[str, ...] = (
    "public_training_data_summary",
    "copyright_tdm_compliance",
    "tdm_opt_out_policy",
    "f1_sha256_manifests",
    "lgpd_m6_retention",
    "artifacts",
    "scripts",
    "tests",
)

REQUIRED_ART_55_FIELDS: tuple[str, ...] = (
    "systemic_risk_classification",
    "trace_l0_l5",
    "action_gate_g0_g6",
    "ring_0_6",
    "mitre_atlas_redteam",
    "incident_response",
    "artifacts",
    "scripts",
    "tests",
)

REQUIRED_GOVERNANCE_INTEGRATION_FIELDS: tuple[str, ...] = (
    "compliance_model_card",
    "regulatory_alignment",
    "artifacts",
    "tests",
)

ERR_PACKAGE_MISSING = "EU_AI_ACT_PACKAGE_MISSING"
ERR_INVALID_JSON = "EU_AI_ACT_INVALID_JSON"
ERR_SCHEMA_VERSION_MISMATCH = "EU_AI_ACT_SCHEMA_VERSION_MISMATCH"
ERR_MISSING_REQUIRED_FIELD = "EU_AI_ACT_MISSING_REQUIRED_FIELD"
ERR_INVALID_FIELD_VALUE = "EU_AI_ACT_INVALID_FIELD_VALUE"
ERR_EMPTY_REFERENCE_LIST = "EU_AI_ACT_EMPTY_REFERENCE_LIST"
ERR_PATH_TRAVERSAL = "EU_AI_ACT_PATH_TRAVERSAL"
ERR_REFERENCED_PATH_MISSING = "EU_AI_ACT_REFERENCED_PATH_MISSING"
ERR_REFERENCED_PATH_EMPTY = "EU_AI_ACT_REFERENCED_PATH_EMPTY"
ERR_VALIDATOR_NOT_IMPLEMENTED = "EU_AI_ACT_VALIDATOR_NOT_IMPLEMENTED"

EU_AI_ACT_GPAI_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://arkhe.dev/schemas/eu-ai-act-gpai-compliance-v1.json",
    "title": "Pacote de Conformidade EU AI Act (GPAI — Art. 53 e Art. 55)",
    "description": (
        "Contrato fail-closed para o dossiê técnico GPAI (Art. 53(1)(a)/(b)), resumo público "
        "de dados de treinamento e copyright/TDM (Art. 53(1)(c)/(d)) e mitigação de risco "
        "sistêmico (Art. 55) ancorados em artefatos verificáveis do repositório."
    ),
    "type": "object",
    "required": list(REQUIRED_TOP_LEVEL_FIELDS),
    "properties": {
        "schema_version": {"type": "string", "const": EU_AI_ACT_GPAI_SCHEMA_VERSION},
        "package_id": {"type": "string", "minLength": 1},
        "regulation": {"type": "string", "minLength": 1},
        "epistemic_scope": {
            "type": "object",
            "required": ["status", "legal_certification_claimed", "statement"],
        },
        "art_53_1_a_b_technical_dossier": {
            "type": "object",
            "required": list(REQUIRED_ART_53_1_A_B_FIELDS),
        },
        "art_53_1_c_d_training_data_and_copyright": {
            "type": "object",
            "required": list(REQUIRED_ART_53_1_C_D_FIELDS),
        },
        "art_55_systemic_risk_mitigation": {
            "type": "object",
            "required": list(REQUIRED_ART_55_FIELDS),
        },
        "governance_integration": {
            "type": "object",
            "required": list(REQUIRED_GOVERNANCE_INTEGRATION_FIELDS),
        },
    },
}


@dataclass(frozen=True)
class ComplianceViolation:
    """Violação determinística emitida pelo validador fail-closed do EU AI Act GPAI."""

    code: str
    field: str
    message: str
    path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "code": self.code,
            "field": self.field,
            "message": self.message,
        }
        if self.path is not None:
            payload["path"] = self.path
        return payload


def validate_package_structure(
    payload: Mapping[str, Any],
    *,
    repo_root: Path = ROOT,
) -> list[ComplianceViolation]:
    """Valida o contrato estrutural e a existência real dos caminhos referenciados."""
    _ = (payload, repo_root)
    return [
        ComplianceViolation(
            code=ERR_VALIDATOR_NOT_IMPLEMENTED,
            field="$",
            message="Validador EU AI Act GPAI ainda não implementado (contrato de interface).",
        )
    ]


def validate_package_file(
    package_path: Path,
    *,
    repo_root: Path = ROOT,
) -> tuple[list[ComplianceViolation], dict[str, Any]]:
    """Carrega e valida o arquivo de pacote EU AI Act GPAI em modo fail-closed."""
    resolved_package = package_path if package_path.is_absolute() else repo_root / package_path
    if not resolved_package.is_file():
        return (
            [
                ComplianceViolation(
                    code=ERR_PACKAGE_MISSING,
                    field="$",
                    path=str(package_path),
                    message=f"Pacote EU AI Act GPAI ausente: {package_path}",
                )
            ],
            {"checked_paths": 0, "package_path": str(package_path)},
        )

    try:
        raw = json.loads(resolved_package.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return (
            [
                ComplianceViolation(
                    code=ERR_INVALID_JSON,
                    field="$",
                    path=str(package_path),
                    message=f"JSON inválido no pacote EU AI Act GPAI: {exc}",
                )
            ],
            {"checked_paths": 0, "package_path": str(package_path)},
        )

    if not isinstance(raw, Mapping):
        return (
            [
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field="$",
                    path=str(package_path),
                    message="Raiz do pacote EU AI Act GPAI deve ser um objeto JSON.",
                )
            ],
            {"checked_paths": 0, "package_path": str(package_path)},
        )

    violations = validate_package_structure(raw, repo_root=repo_root)
    return violations, {"checked_paths": 0, "package_path": str(package_path)}


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validador determinístico fail-closed do pacote de conformidade "
            "EU AI Act (GPAI — Art. 53 e Art. 55)."
        )
    )
    parser.add_argument(
        "--root",
        default=str(ROOT),
        help="Diretório raiz do repositório (padrão: raiz atual do repositório).",
    )
    parser.add_argument(
        "--package",
        default=DEFAULT_PACKAGE_REL,
        help=f"Caminho do pacote EU AI Act GPAI (padrão: {DEFAULT_PACKAGE_REL}).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Executa a validação fail-closed (comportamento padrão).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite o relatório determinístico em formato JSON no stdout.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = Path(args.root).resolve()
    violations, summary = validate_package_file(Path(args.package), repo_root=repo_root)
    report = {
        "schema_version": EU_AI_ACT_GPAI_SCHEMA_VERSION,
        "status": "PASS" if not violations else "FAIL",
        "package_path": summary["package_path"],
        "checked_paths": summary["checked_paths"],
        "violation_count": len(violations),
        "violations": [v.to_dict() for v in violations],
    }

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    elif violations:
        for violation in violations:
            loc = f" ({violation.path})" if violation.path else ""
            print(
                f"FAIL_CLOSED [{violation.code}] {violation.field}{loc}: {violation.message}",
                file=sys.stderr,
            )
    else:
        print(
            f"OK: pacote EU AI Act GPAI validado ({summary['checked_paths']} "
            f"caminhos verificados em {summary['package_path']})."
        )
    return 0 if not violations else 1


if __name__ == "__main__":
    raise SystemExit(main())
