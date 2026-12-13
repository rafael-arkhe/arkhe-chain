#!/usr/bin/env python3
"""Deterministic release gate manifest builder and CI drift checker.

Tracks M1 (Gate 0), M4 (Gate 1), and Salesforce CRM Bridge states separately for:
- code readiness (in-repo implementation & CI wiring), and
- external evidence (independent third-party Gate 0 report, external paying
  customer in production, and live Salesforce sandbox validation).

Also validates `docs/STATUS.md` against:
- `packaging/core/scripts/verify_gate0_report.py` (single canonical Gate 0 verifier),
- `packaging/core/crates/arkhe-platform/src/lib.rs` (`bill` vs `bill_commercial`),
- `packaging/core/crates/arkhe-platform/src/billing.rs` (`BillingLedger::build_invoice`),
- `docs/mercado/design-partners.md` (discovery interviews, partner integrations, paying customers), and
- `config/release-gates.json` (committed deterministic gate manifest).

Guardrail: Never marks M1, M4, or Salesforce org validation closed using synthetic
fixtures, draft invoices, blank templates, or author self-audits.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA = "arkhe-release-gates/v1"
DEFAULT_ROOT = Path(__file__).resolve().parents[1]

CANONICAL_GATE0_VERIFIER_REL = "packaging/core/scripts/verify_gate0_report.py"
GATE0_TEMPLATE_REL = "docs/evidence/2026-11-25-gate0-handoff/GATE0-REPORT-TEMPLATE.md"
PHASE_B_RESULTS_REL = "docs/evidence/2026-11-25-phase-b-alpha-release/RESULTS.md"
GATE0_WORKFLOW_REL = ".github/workflows/gate0-report-verify.yml"

PLATFORM_LIB_REL = "packaging/core/crates/arkhe-platform/src/lib.rs"
PLATFORM_BILLING_REL = "packaging/core/crates/arkhe-platform/src/billing.rs"
DESIGN_PARTNERS_REL = "docs/mercado/design-partners.md"

SALESFORCE_ROOT_WORKFLOW_REL = ".github/workflows/salesforce-crm-bridge.yml"
SALESFORCE_NESTED_WORKFLOW_REL = "integration/arkhe-crm-bridge/salesforce/.github/workflows/salesforce-ci.yml"
SALESFORCE_OPERATIONS_REL = "integration/arkhe-crm-bridge/salesforce/docs/OPERATIONS.md"
SALESFORCE_IMPLEMENTATION_REL = "docs/SALESFORCE-IMPLEMENTATION-2026-10-25.md"
SALESFORCE_VALIDATION_EVIDENCE_REL = "integration/arkhe-crm-bridge/salesforce/evidence/validation.json"

ONPREM_PROFILE_REL = "packaging/core/deploy/ONPREM-PRODUCTION-PROFILE.md"
ONPREM_REHEARSAL_SCRIPT_REL = "packaging/core/deploy/pg-backup-restore-rehearsal.sh"
ONPREM_ALERTS_REL = "packaging/core/deploy/prometheus-alerts.yaml"

EVIDENCE_LEDGER_REL = "evidence/release-ledger"
EVIDENCE_VERIFIER_REL = "scripts/verify_release_evidence.py"
RELEASE_TRAIN_WORKFLOW_REL = ".github/workflows/release-train-gate.yml"

STATUS_MD_REL = "docs/STATUS.md"
CLOSEOUT_MD_REL = "docs/RELEASE-GATE-CLOSEOUT.md"
MANIFEST_REL = "config/release-gates.json"

STATUS_GEN_START = "<!-- BEGIN GENERATED:release-gates -->"
STATUS_GEN_END = "<!-- END GENERATED:release-gates -->"

FORBIDDEN_EXTERNAL_TOKENS = (
    "rafael-arkhe",
    "rafael_arkhe",
    "gate0-lab",
    "draft",
    "synthetic",
    "sintetic",
    "fixture",
    "example",
    "exemplo",
    "placeholder",
    "todo",
    "tbd",
    "n/a",
)


def _load_canonical_gate0_verifier(root: Path) -> Any:
    verifier_path = root / CANONICAL_GATE0_VERIFIER_REL
    spec = importlib.util.spec_from_file_location("_arkhe_release_gates_verify_gate0", verifier_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load canonical Gate 0 verifier: {verifier_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_evidence_verifier() -> Any:
    verifier_path = Path(__file__).resolve().parent / "verify_release_evidence.py"
    spec = importlib.util.spec_from_file_location("_arkhe_release_gates_verify_evidence", verifier_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load release evidence verifier: {verifier_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _has_forbidden_external_token(cells: list[str]) -> bool:
    combined = " ".join(cells).lower()
    return any(tok in combined for tok in FORBIDDEN_EXTERNAL_TOKENS)


def _is_non_empty_cell(cell: str) -> bool:
    cleaned = re.sub(r"[`*_.\-\s]+", "", cell)
    return bool(cleaned)


def _extract_markdown_section(text: str, heading_prefix: str) -> str:
    lines = text.splitlines()
    start_idx: int | None = None
    for idx, line in enumerate(lines):
        if line.strip().startswith(heading_prefix):
            start_idx = idx + 1
            break
    if start_idx is None:
        return ""
    section_lines: list[str] = []
    for line in lines[start_idx:]:
        if line.strip().startswith("## "):
            break
        section_lines.append(line)
    return "\n".join(section_lines)


def _parse_markdown_table_rows(section_text: str) -> list[list[str]]:
    rows: list[list[str]] = []
    in_table = False
    for raw_line in section_text.splitlines():
        line = raw_line.strip()
        if line.startswith("|") and line.endswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if any(cells) and all(re.fullmatch(r":?-+:?", c) for c in cells if c):
                in_table = True
                continue
            if in_table:
                rows.append(cells)
        elif in_table:
            break
    return rows


def inspect_billing_code(root: Path) -> dict[str, bool]:
    lib_path = root / PLATFORM_LIB_REL
    billing_path = root / PLATFORM_BILLING_REL
    lib_text = lib_path.read_text(encoding="utf-8") if lib_path.is_file() else ""
    billing_text = billing_path.read_text(encoding="utf-8") if billing_path.is_file() else ""

    draft_match = re.search(
        r"pub\s+fn\s+bill\s*\(.*?status:\s*\"draft\".*?collects_payment:\s*false",
        lib_text,
        re.DOTALL,
    )
    commercial_match = re.search(
        r"pub\s+fn\s+bill_commercial\s*\(.*?status:\s*\"issued\".*?collects_payment:\s*true",
        lib_text,
        re.DOTALL,
    )
    ledger_match = re.search(
        r"pub\s+fn\s+build_invoice\s*\(.*?collects_payment:\s*true",
        billing_text,
        re.DOTALL,
    )
    return {
        "draft_billing_present": bool(draft_match),
        "commercial_billing_present": bool(commercial_match),
        "stripe_billing_ledger_present": bool(ledger_match),
    }


def inspect_design_partners(root: Path) -> dict[str, int]:
    partners_path = root / DESIGN_PARTNERS_REL
    if not partners_path.is_file():
        return {
            "discovery_interviews_count": 0,
            "partner_integrations_count": 0,
            "paying_customers_count": 0,
        }
    text = partners_path.read_text(encoding="utf-8")

    # Section 3: Dez entrevistas — columns: #, Data, Cargo, Organização, Episódio, Rodou..., Preço..., Seguimento
    sec3_rows = _parse_markdown_table_rows(_extract_markdown_section(text, "## 3."))
    interviews = 0
    for cells in sec3_rows:
        if len(cells) >= 5 and _is_non_empty_cell(cells[1]) and _is_non_empty_cell(cells[3]):
            if not _has_forbidden_external_token(cells[1:]):
                interviews += 1

    # Section 4: Fornecedores na integração — columns: #, Data, Organização, Superfície, Id do recibo, overall, Ambiente
    sec4_rows = _parse_markdown_table_rows(_extract_markdown_section(text, "## 4."))
    integrations = 0
    for cells in sec4_rows:
        if len(cells) >= 6 and all(_is_non_empty_cell(c) for c in cells[1:6]):
            if not _has_forbidden_external_token(cells[1:]):
                integrations += 1

    # Section 5: Gate 1 — columns: Data, Pagador, Referência do pagamento, Id do recibo em produção, overall, Quem mais viu
    sec5_rows = _parse_markdown_table_rows(_extract_markdown_section(text, "## 5."))
    paying_customers = 0
    for cells in sec5_rows:
        if len(cells) >= 5 and all(_is_non_empty_cell(c) for c in cells[:5]):
            overall = cells[4].strip("`*_ ").upper()
            if overall == "PASS" and not _has_forbidden_external_token(cells):
                paying_customers += 1

    return {
        "discovery_interviews_count": interviews,
        "partner_integrations_count": integrations,
        "paying_customers_count": paying_customers,
    }


def inspect_gate0_reports(root: Path) -> list[str]:
    evidence_dir = root / "docs" / "evidence"
    if not evidence_dir.is_dir():
        return []
    verifier = _load_canonical_gate0_verifier(root)
    results_md = root / PHASE_B_RESULTS_REL
    valid_reports: list[str] = []
    for report_path in sorted(evidence_dir.rglob("GATE0-REPORT-*.md")):
        if report_path.name == "GATE0-REPORT-TEMPLATE.md":
            continue
        res = verifier.validate_gate0_report(
            report_path,
            results_md_path=results_md if results_md.is_file() else None,
            require_sigstore=True,
        )
        if res.get("eligible_to_close_m1") is True:
            valid_reports.append(report_path.relative_to(root).as_posix())
    return valid_reports


def inspect_salesforce_bridge(root: Path) -> dict[str, Any]:
    code_ready = all(
        (root / rel).is_file()
        for rel in (
            SALESFORCE_ROOT_WORKFLOW_REL,
            "integration/arkhe-crm-bridge/salesforce/package.json",
            "integration/arkhe-crm-bridge/salesforce/scripts/check_metadata.py",
            "integration/arkhe-crm-bridge/Cargo.toml",
        )
    )

    valid_evidence: list[str] = []
    validation_file = root / SALESFORCE_VALIDATION_EVIDENCE_REL
    if validation_file.is_file():
        try:
            payload = json.loads(validation_file.read_text(encoding="utf-8"))
        except Exception:
            payload = {}
        if (
            isinstance(payload, dict)
            and payload.get("is_sandbox") is True
            and payload.get("salesforce_compilation_verified") is True
            and payload.get("passed") is True
            and payload.get("synthetic") is not True
        ):
            valid_evidence.append(SALESFORCE_VALIDATION_EVIDENCE_REL)

    return {
        "code_ready": code_ready,
        "org_compilation_verified": len(valid_evidence) > 0,
        "sandbox_validation_evidence": valid_evidence,
    }


def build_release_gate_manifest(root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    ev_mod = _load_evidence_verifier()
    ledger_scan = ev_mod.scan_evidence_ledger(root / EVIDENCE_LEDGER_REL, root=root)
    valid_by_gate = ledger_scan["valid_by_gate"]

    m1_code_ready = all(
        (root / rel).is_file()
        for rel in (
            CANONICAL_GATE0_VERIFIER_REL,
            GATE0_TEMPLATE_REL,
            PHASE_B_RESULTS_REL,
            GATE0_WORKFLOW_REL,
        )
    )
    valid_gate0_reports = inspect_gate0_reports(root) if m1_code_ready else []
    m1_signed_bundles = [item["relative_path"] for item in valid_by_gate["M1"]]
    m1_ext_closed = len(valid_gate0_reports) > 0 or len(m1_signed_bundles) > 0

    billing = inspect_billing_code(root)
    m4_code_ready = (
        billing["draft_billing_present"]
        and billing["commercial_billing_present"]
        and billing["stripe_billing_ledger_present"]
    )
    partners = inspect_design_partners(root)
    m4_signed_bundles = [item["relative_path"] for item in valid_by_gate["M4"]]
    m4_ext_closed = partners["paying_customers_count"] > 0 or len(m4_signed_bundles) > 0

    sf = inspect_salesforce_bridge(root)
    sf_code_ready = sf["code_ready"]
    sf_signed_bundles = [item["relative_path"] for item in valid_by_gate["salesforce_crm_bridge"]]
    sf_ext_closed = sf["org_compilation_verified"] or len(sf_signed_bundles) > 0

    onprem_code_ready = all(
        (root / rel).is_file()
        for rel in (
            ONPREM_PROFILE_REL,
            ONPREM_REHEARSAL_SCRIPT_REL,
            ONPREM_ALERTS_REL,
        )
    )
    onprem_signed_bundles = [item["relative_path"] for item in valid_by_gate["onprem_production_profile"]]
    onprem_ext_closed = len(onprem_signed_bundles) > 0

    return {
        "schema": SCHEMA,
        "authority": False,
        "canonical_gate0_verifier": CANONICAL_GATE0_VERIFIER_REL,
        "evidence_verifier": EVIDENCE_VERIFIER_REL,
        "evidence_ledger_dir": EVIDENCE_LEDGER_REL,
        "release_train_workflow": RELEASE_TRAIN_WORKFLOW_REL,
        "closeout_checklist": CLOSEOUT_MD_REL,
        "gates": {
            "M1": {
                "name": "Gate 0 — Independent Third-Party Verification",
                "code_readiness": {
                    "status": "READY" if m1_code_ready else "NOT_READY",
                    "canonical_verifier": CANONICAL_GATE0_VERIFIER_REL,
                    "workflow": GATE0_WORKFLOW_REL,
                    "template": GATE0_TEMPLATE_REL,
                },
                "external_evidence": {
                    "status": "CLOSED" if m1_ext_closed else "OPEN",
                    "valid_third_party_reports": valid_gate0_reports,
                    "valid_third_party_report_count": len(valid_gate0_reports),
                    "signed_evidence_bundles": m1_signed_bundles,
                    "evidence_schema": "schemas/release-evidence/m1-third-party-audit.v1.schema.json",
                    "checklist": f"{CLOSEOUT_MD_REL}#m1--gate-0-auditoria-independente-por-terceiro",
                },
                "overall_status": "CLOSED" if (m1_code_ready and m1_ext_closed) else "OPEN",
            },
            "M4": {
                "name": "Gate 1 — First External Paying Customer",
                "code_readiness": {
                    "status": "READY" if m4_code_ready else "NOT_READY",
                    "draft_billing_present": billing["draft_billing_present"],
                    "commercial_billing_present": billing["commercial_billing_present"],
                    "stripe_billing_ledger_present": billing["stripe_billing_ledger_present"],
                    "sources": [PLATFORM_LIB_REL, PLATFORM_BILLING_REL],
                },
                "external_evidence": {
                    "status": "CLOSED" if m4_ext_closed else "OPEN",
                    "discovery_interviews_count": partners["discovery_interviews_count"],
                    "partner_integrations_count": partners["partner_integrations_count"],
                    "paying_customers_count": partners["paying_customers_count"],
                    "signed_evidence_bundles": m4_signed_bundles,
                    "evidence_schema": "schemas/release-evidence/m4-commercial-payment.v1.schema.json",
                    "evidence_source": DESIGN_PARTNERS_REL,
                    "checklist": f"{CLOSEOUT_MD_REL}#m4--gate-1-primeiro-cliente-pagante-externo",
                },
                "overall_status": "CLOSED" if (m4_code_ready and m4_ext_closed) else "OPEN",
            },
            "salesforce_crm_bridge": {
                "name": "Salesforce CRM Bridge — Org Validation & Governance",
                "code_readiness": {
                    "status": "READY" if sf_code_ready else "NOT_READY",
                    "root_workflow": SALESFORCE_ROOT_WORKFLOW_REL,
                    "nested_workflow_reference": SALESFORCE_NESTED_WORKFLOW_REL,
                    "operations_runbook": SALESFORCE_OPERATIONS_REL,
                },
                "external_evidence": {
                    "status": "CLOSED" if sf_ext_closed else "OPEN",
                    "org_compilation_verified": sf_ext_closed,
                    "sandbox_validation_evidence": sf["sandbox_validation_evidence"],
                    "signed_evidence_bundles": sf_signed_bundles,
                    "evidence_schema": "schemas/release-evidence/salesforce-sandbox-run.v1.schema.json",
                    "governance_blockers_ref": SALESFORCE_IMPLEMENTATION_REL,
                    "checklist": f"{CLOSEOUT_MD_REL}#salesforce-crm-bridge--validação-em-sandbox-e-governança",
                },
                "overall_status": "CLOSED" if (sf_code_ready and sf_ext_closed) else "OPEN",
            },
            "onprem_production_profile": {
                "name": "On-Prem Single-Host Profile — 6 Operational Rehearsals",
                "code_readiness": {
                    "status": "READY" if onprem_code_ready else "NOT_READY",
                    "profile_doc": ONPREM_PROFILE_REL,
                    "rehearsal_script": ONPREM_REHEARSAL_SCRIPT_REL,
                    "prometheus_alerts": ONPREM_ALERTS_REL,
                },
                "external_evidence": {
                    "status": "CLOSED" if onprem_ext_closed else "OPEN",
                    "rehearsals_required_count": len(ev_mod.REQUIRED_ONPREM_REHEARSALS),
                    "rehearsals_verified_count": len(ev_mod.REQUIRED_ONPREM_REHEARSALS) if onprem_ext_closed else 0,
                    "signed_evidence_bundles": onprem_signed_bundles,
                    "evidence_schema": "schemas/release-evidence/onprem-rehearsals.v1.schema.json",
                },
                "overall_status": "CLOSED" if (onprem_code_ready and onprem_ext_closed) else "OPEN",
            },
        },
    }


def render_status_gate_block(manifest: dict[str, Any]) -> str:
    """Render deterministic pt-BR Markdown gate status block for docs/STATUS.md."""
    gates = manifest["gates"]
    m1 = gates["M1"]
    m4 = gates["M4"]
    sf = gates["salesforce_crm_bridge"]
    onprem = gates["onprem_production_profile"]

    m1_ext = m1["external_evidence"]
    m4_ext = m4["external_evidence"]
    sf_ext = sf["external_evidence"]
    onprem_ext = onprem["external_evidence"]

    sf_verified_str = "true" if sf_ext["org_compilation_verified"] else "false"
    lines = [
        STATUS_GEN_START,
        "## Painel de Portões de Release (gerado automaticamente do ledger de evidências)",
        "",
        (
            "> Bloco gerado automaticamente por `python scripts/check_release_gates.py --sync` a partir de "
            "[`config/release-gates.json`](../config/release-gates.json) e do verificador offline "
            "[`scripts/verify_release_evidence.py`](../scripts/verify_release_evidence.py). "
            "Edições manuais neste bloco são rejeitadas pelo CI."
        ),
        "",
        "| Portão | Prontidão de Código | Evidência Externa | Status Geral | Evidências Verificadas |",
        "|---|---|---|---|---|",
        (
            f"| **M1 / Gate 0** — Auditoria independente | `{m1['code_readiness']['status']}` | "
            f"`{m1_ext['status']}` | `{m1['overall_status']}` | "
            f"`{m1_ext['valid_third_party_report_count']}` relatórios válidos · "
            f"`{len(m1_ext['signed_evidence_bundles'])}` bundles assinados |"
        ),
        (
            f"| **M4 / Gate 1** — Primeiro cliente pagante | `{m4['code_readiness']['status']}` | "
            f"`{m4_ext['status']}` | `{m4['overall_status']}` | "
            f"`{m4_ext['discovery_interviews_count']}/10` entrevistas · "
            f"`{m4_ext['partner_integrations_count']}` integrações de parceiros · "
            f"`{m4_ext['paying_customers_count']}` clientes pagantes · "
            f"`{len(m4_ext['signed_evidence_bundles'])}` bundles assinados |"
        ),
        (
            f"| **Salesforce CRM Bridge** — Sandbox real | `{sf['code_readiness']['status']}` | "
            f"`{sf_ext['status']}` | `{sf['overall_status']}` | "
            f"`org_compilation_verified={sf_verified_str}` · "
            f"`{len(sf_ext['signed_evidence_bundles'])}` bundles assinados |"
        ),
        (
            f"| **Perfil On-Prem** — 6 ensaios operacionais | `{onprem['code_readiness']['status']}` | "
            f"`{onprem_ext['status']}` | `{onprem['overall_status']}` | "
            f"`{onprem_ext['rehearsals_verified_count']}/{onprem_ext['rehearsals_required_count']}` ensaios verificados · "
            f"`{len(onprem_ext['signed_evidence_bundles'])}` bundles assinados |"
        ),
        "",
        (
            f"- **Verificador canônico Gate 0:** [`{CANONICAL_GATE0_VERIFIER_REL}`](../{CANONICAL_GATE0_VERIFIER_REL}) · "
            f"**Workflow agregador:** [`{RELEASE_TRAIN_WORKFLOW_REL}`](../{RELEASE_TRAIN_WORKFLOW_REL})"
        ),
        (
            "- **Faturamento comercial (`M4`):** `bill_commercial` (`status: \"issued\"`, `collects_payment: true`) em "
            f"`{PLATFORM_LIB_REL}` e `BillingLedger::build_invoice` em `{PLATFORM_BILLING_REL}` "
            "(prontidão de código não substitui pagamento externo)."
        ),
        STATUS_GEN_END,
    ]
    return "\n".join(lines)


def sync_status_md_text(status_text: str, manifest: dict[str, Any]) -> str:
    """Replace or insert the auto-generated release gates block in docs/STATUS.md."""
    newline = "\r\n" if "\r\n" in status_text else "\n"
    normalized = status_text.replace("\r\n", "\n")
    block = render_status_gate_block(manifest)

    pattern = re.compile(
        rf"{re.escape(STATUS_GEN_START)}.*?{re.escape(STATUS_GEN_END)}",
        re.DOTALL,
    )
    if pattern.search(normalized):
        updated = pattern.sub(block, normalized, count=1)
    elif normalized.startswith("# Status\n"):
        updated = normalized.replace("# Status\n", f"# Status\n\n{block}\n", 1)
    else:
        updated = f"{block}\n\n{normalized}"

    if newline == "\r\n":
        return updated.replace("\n", "\r\n")
    return updated


def check_status_md_drift(root: Path, manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    status_path = root / STATUS_MD_REL
    if not status_path.is_file():
        return [f"Missing status file: {STATUS_MD_REL}"]
    text = status_path.read_text(encoding="utf-8")
    normalized_text = text.replace("\r\n", "\n")

    # 0. Auto-generated release gate block integrity (rejects manual edits)
    expected_block = render_status_gate_block(manifest)
    gen_match = re.search(
        rf"{re.escape(STATUS_GEN_START)}.*?{re.escape(STATUS_GEN_END)}",
        normalized_text,
        re.DOTALL,
    )
    if gen_match is None:
        errors.append(
            f"{STATUS_MD_REL} is missing auto-generated release gates block ({STATUS_GEN_START} ... {STATUS_GEN_END}). "
            "Regenerate with `python scripts/check_release_gates.py --sync`."
        )
    elif gen_match.group(0) != expected_block:
        errors.append(
            f"Manual edit or drift detected in auto-generated gate block of {STATUS_MD_REL}. "
            "Regenerate with `python scripts/check_release_gates.py --sync`."
        )

    # 1. Canonical Gate 0 verifier citation
    if CANONICAL_GATE0_VERIFIER_REL not in text:
        errors.append(
            f"{STATUS_MD_REL} does not cite the canonical Gate 0 verifier `{CANONICAL_GATE0_VERIFIER_REL}`"
        )

    # 2. Commercial billing code readiness vs stale read-only claim
    m4_code = manifest["gates"]["M4"]["code_readiness"]
    if m4_code["commercial_billing_present"] and m4_code["stripe_billing_ledger_present"]:
        stale_patterns = (
            r"permanece\s+inalterado\s*\([^)]*collects_payment\s*:\s*false",
            r"hardcod(?:es|ed)\s+`?collects_payment\s*:\s*false`?",
            r"faturamento\s+somente\s+leitura\s+preservado",
        )
        for pat in stale_patterns:
            if re.search(pat, text, re.IGNORECASE):
                errors.append(
                    f"{STATUS_MD_REL} contradicts `bill_commercial` (`collects_payment: true`) in "
                    f"`{PLATFORM_LIB_REL}` and `BillingLedger::build_invoice` in `{PLATFORM_BILLING_REL}`"
                )
                break
        if "bill_commercial" not in text:
            errors.append(
                f"{STATUS_MD_REL} must reference `bill_commercial` to reflect commercial billing code readiness"
            )
        if "billing.rs" not in text and "build_invoice" not in text:
            errors.append(
                f"{STATUS_MD_REL} must reference `billing.rs` / `build_invoice` to reflect Stripe billing ledger readiness"
            )

    # 3. Partner counts and external gate status alignment
    m1_ext = manifest["gates"]["M1"]["external_evidence"]
    m4_ext = manifest["gates"]["M4"]["external_evidence"]
    sf_ext = manifest["gates"]["salesforce_crm_bridge"]["external_evidence"]

    if m1_ext["status"] == "OPEN":
        if re.search(r"\b(?:M1|Gate\s*0)\b[^.\n]{0,40}\b(?:fechad[oa]|closed)\b", text, re.IGNORECASE):
            errors.append(
                f"{STATUS_MD_REL} claims M1 / Gate 0 is closed while 0 valid third-party reports exist"
            )

    if m4_ext["status"] == "OPEN":
        if re.search(r"\b(?:M4|Gate\s*1)\b[^.\n]{0,40}\b(?:fechad[oa]|closed)\b", text, re.IGNORECASE):
            errors.append(
                f"{STATUS_MD_REL} claims M4 / Gate 1 is closed while paying_customers_count is 0"
            )

    interviews_actual = m4_ext["discovery_interviews_count"]
    for match in re.finditer(r"`?(\d+)\s*/\s*10`?\s+entrevistas", text, re.IGNORECASE):
        claimed = int(match.group(1))
        if claimed != interviews_actual:
            errors.append(
                f"{STATUS_MD_REL} claims {claimed}/10 discovery interviews, but `{DESIGN_PARTNERS_REL}` records {interviews_actual}/10"
            )

    integrations_actual = m4_ext["partner_integrations_count"]
    for match in re.finditer(r"`?(\d+)`?\s+integraç(?:ões|ão|ao)\s+de\s+parceiros", text, re.IGNORECASE):
        claimed = int(match.group(1))
        if claimed != integrations_actual:
            errors.append(
                f"{STATUS_MD_REL} claims {claimed} partner integrations, but `{DESIGN_PARTNERS_REL}` records {integrations_actual}"
            )

    paying_actual = m4_ext["paying_customers_count"]
    for match in re.finditer(r"`?(\d+)`?\s+clientes?\s+pagantes?", text, re.IGNORECASE):
        claimed = int(match.group(1))
        if claimed != paying_actual:
            errors.append(
                f"{STATUS_MD_REL} claims {claimed} paying customer(s), but `{DESIGN_PARTNERS_REL}` records {paying_actual}"
            )

    if sf_ext["status"] == "OPEN":
        if re.search(
            r"salesforce[^.\n]{0,60}\b(?:compilad[oa]\s+na\s+org|org\s+validation\s+closed|validado\s+em\s+org)\b",
            text,
            re.IGNORECASE,
        ):
            errors.append(
                f"{STATUS_MD_REL} claims Salesforce org validation passed while org_compilation_verified is false"
            )

    return errors


def check_manifest_file_drift(root: Path, computed_manifest: dict[str, Any]) -> list[str]:
    manifest_path = root / MANIFEST_REL
    if not manifest_path.is_file():
        return [f"Missing committed release gate manifest: {MANIFEST_REL}"]
    try:
        committed = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"Failed to parse {MANIFEST_REL}: {exc}"]
    if committed != computed_manifest:
        return [
            f"Drift detected in {MANIFEST_REL}: committed manifest does not match computed gate state. "
            "Regenerate with `python scripts/check_release_gates.py --write-manifest`."
        ]
    return []


def format_manifest_json(manifest: dict[str, Any]) -> str:
    return json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"


def run_all_checks(root: Path = DEFAULT_ROOT) -> tuple[dict[str, Any], list[str]]:
    manifest = build_release_gate_manifest(root)
    errors: list[str] = []
    errors.extend(check_manifest_file_drift(root, manifest))
    errors.extend(check_status_md_drift(root, manifest))
    return manifest, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Emit deterministic release gate manifest and verify docs/STATUS.md and manifest drift."
    )
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT, help="Repository root path.")
    parser.add_argument("--emit-manifest", action="store_true", help="Print deterministic manifest JSON to stdout.")
    parser.add_argument(
        "--write-manifest",
        action="store_true",
        help="Write computed deterministic manifest JSON to config/release-gates.json.",
    )
    parser.add_argument(
        "--write-status",
        action="store_true",
        help="Regenerate the auto-generated release gates block in docs/STATUS.md.",
    )
    parser.add_argument(
        "--sync",
        action="store_true",
        help="Regenerate both config/release-gates.json and the generated gate block in docs/STATUS.md.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail non-zero if config/release-gates.json or docs/STATUS.md drifts from code/evidence.",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    manifest = build_release_gate_manifest(root)

    if args.write_manifest or args.sync:
        out_path = root / MANIFEST_REL
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(format_manifest_json(manifest), encoding="utf-8")

    if args.write_status or args.sync:
        status_path = root / STATUS_MD_REL
        if status_path.is_file():
            raw_bytes = status_path.read_bytes()
            use_crlf = b"\r\n" in raw_bytes
            current_status = raw_bytes.decode("utf-8")
        else:
            use_crlf = False
            current_status = "# Status\n"
        updated = sync_status_md_text(current_status, manifest)
        if use_crlf and "\r\n" not in updated:
            updated = updated.replace("\n", "\r\n")
        status_path.write_bytes(updated.encode("utf-8"))

    if args.emit_manifest:
        sys.stdout.write(format_manifest_json(manifest))
        if not args.check:
            return 0

    if args.check or (not args.emit_manifest and not args.write_manifest and not args.write_status and not args.sync):
        _, errors = run_all_checks(root)
        if errors:
            print(f"FAIL: Release gate drift detected ({len(errors)} error(s)):", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
        gates = manifest["gates"]
        print(
            "PASS: Release gate manifest and docs/STATUS.md are aligned "
            f"(M1={gates['M1']['overall_status']}, "
            f"M4={gates['M4']['overall_status']}, "
            f"salesforce_crm_bridge={gates['salesforce_crm_bridge']['overall_status']}, "
            f"onprem_production_profile={gates['onprem_production_profile']['overall_status']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
