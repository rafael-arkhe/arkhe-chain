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
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from datetime import datetime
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
ONPREM_ALERTS_REL = "packaging/core/deploy/prometheus-alerts.yaml"
ONPREM_REHEARSAL_SCRIPT_REL = "packaging/core/deploy/pg-backup-restore-rehearsal.sh"
ONPREM_REHEARSAL_HARNESS_REL = "packaging/core/deploy/run_onprem_rehearsals.py"
ONPREM_REQUIRED_FILES = (
    ONPREM_PROFILE_REL,
    "packaging/core/deploy/compose.yaml",
    ONPREM_ALERTS_REL,
    ONPREM_REHEARSAL_SCRIPT_REL,
    ONPREM_REHEARSAL_HARNESS_REL,
)
ONPREM_REQUIRED_SIGNOFF_COUNT = 6

PODMAN_CONTRACT_REL = "config/runtime-executor-contract.json"
PODMAN_VECTORS_REL = "config/runtime-containment-vectors.json"
PODMAN_VERIFIER_REL = "scripts/containment_verifier.py"
PODMAN_RUNNER_REL = "scripts/runtime_containment.py"
PODMAN_REQUIRED_VECTORS = 22

EVIDENCE_LEDGER_REL = "evidence/release-ledger"
EVIDENCE_VERIFIER_REL = "scripts/verify_release_evidence.py"
RELEASE_TRAIN_WORKFLOW_REL = ".github/workflows/release-train-gate.yml"

ARKHE_VERIFY_RELEASE_WORKFLOW_REL = ".github/workflows/arkhe-verify-release.yml"
WINDOWS_RELEASE_WORKFLOW_REL = ".github/workflows/windows-release.yml"
WINDOWS_REUSABLE_WORKFLOW_REL = ".github/workflows/reusable-windows-build-and-sign.yml"
WINDOWS_MSI_WORKFLOW_REL = ".github/workflows/windows-msi.yml"
WINDOWS_ATTESTATION_EVIDENCE_REL = "packaging/windows/evidence/release-attestation.json"

STATUS_MD_REL = "docs/STATUS.md"
STATUS_SUMMARY_START = "<!-- RELEASE_GATES_SUMMARY:START -->"
STATUS_SUMMARY_END = "<!-- RELEASE_GATES_SUMMARY:END -->"
CLOSEOUT_MD_REL = "docs/RELEASE-GATE-CLOSEOUT.md"
MANIFEST_REL = "config/release-gates.json"

RELEASE_WORKFLOW_RELS = (
    ARKHE_VERIFY_RELEASE_WORKFLOW_REL,
    GATE0_WORKFLOW_REL,
    SALESFORCE_ROOT_WORKFLOW_REL,
    WINDOWS_MSI_WORKFLOW_REL,
    WINDOWS_RELEASE_WORKFLOW_REL,
)

FRESHNESS_WATCHED_PATHS = (MANIFEST_REL,) + RELEASE_WORKFLOW_RELS
STATUS_FINGERPRINT_RE = re.compile(r"release-status-fingerprint:\s*`?([0-9a-f]{16,64})`?")
ACTION_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", re.MULTILINE)
PINNED_SHA_RE = re.compile(r"@[0-9a-f]{40}$")

PINNED_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", re.MULTILINE)
SHA40_REF_RE = re.compile(r"@[0-9a-f]{40}$")
CLOSED_SIGNOFF_STATUSES = {
    "PASS",
    "PASSED",
    "CLOSED",
    "COMPLETED",
    "SIGNED OFF",
    "SIGNED_OFF",
    "VERIFIED",
}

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


def _is_valid_utc_timestamp(value: str) -> bool:
    cleaned = value.strip("`*_ ")
    if not cleaned:
        return False
    normalized = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return dt.tzinfo is not None and dt.utcoffset() is not None and dt.utcoffset().total_seconds() == 0


def _find_unpinned_uses(workflow_text: str) -> list[str]:
    unpinned: list[str] = []
    for match in PINNED_USES_RE.finditer(workflow_text):
        target = match.group(1).strip().strip("'\"")
        if target.startswith("./") or target.startswith("docker://"):
            continue
        if not SHA40_REF_RE.search(target):
            unpinned.append(target)
    return unpinned


def inspect_onprem_signoffs(root: Path) -> dict[str, Any]:
    files_present = all((root / rel).is_file() for rel in ONPREM_REQUIRED_FILES)
    profile_path = root / ONPREM_PROFILE_REL
    signoffs: list[dict[str, Any]] = []
    pending_signoffs: list[str] = []
    completed_count = 0

    if profile_path.is_file():
        text = profile_path.read_text(encoding="utf-8")
        sec6_rows = _parse_markdown_table_rows(_extract_markdown_section(text, "## 6."))
        for cells in sec6_rows:
            if len(cells) < 5 or not _is_non_empty_cell(cells[0]):
                continue
            gate_name = cells[0].strip()
            status_raw = cells[2].strip("`*_ ")
            executed_at = cells[3].strip("`*_ ")
            operator = cells[4].strip("`*_ ")
            is_closed = (
                status_raw.upper() in CLOSED_SIGNOFF_STATUSES
                and _is_valid_utc_timestamp(executed_at)
                and _is_non_empty_cell(operator)
                and not _has_forbidden_external_token(cells[2:])
            )
            if is_closed:
                completed_count += 1
            else:
                pending_signoffs.append(gate_name)
            signoffs.append(
                {
                    "gate": gate_name,
                    "status": "CLOSED" if is_closed else "OPEN",
                    "executed_at_utc": executed_at if is_closed else None,
                    "operator": operator if is_closed else None,
                }
            )

    required_count = ONPREM_REQUIRED_SIGNOFF_COUNT
    code_ready = files_present and len(signoffs) == required_count
    status = "CLOSED" if (required_count > 0 and completed_count >= required_count) else "OPEN"
    return {
        "code_ready": code_ready,
        "source": f"{ONPREM_PROFILE_REL}#6-pre-onboarding-operational-sign-off-ledger",
        "required_count": required_count,
        "completed_count": completed_count,
        "required_signoffs_count": required_count,
        "found_signoffs_count": len(signoffs),
        "completed_signoffs_count": completed_count,
        "pending_signoffs": pending_signoffs,
        "signoffs": signoffs,
        "status": status,
    }


def _workflow_actions_all_pinned(workflow_path: Path) -> bool:
    if not workflow_path.is_file():
        return False
    text = workflow_path.read_text(encoding="utf-8")
    uses = [u.strip().strip("'\"") for u in ACTION_USES_RE.findall(text)]
    external_uses = [u for u in uses if not u.startswith("./") and not u.startswith("docker://")]
    if not external_uses:
        return False
    return all(bool(PINNED_SHA_RE.search(u)) for u in external_uses)


def _read_windows_release_surface(root: Path) -> tuple[str, list[Path]]:
    """Return combined text and workflow paths for windows-release (including delegated reusable workflow)."""
    win_rel_path = root / WINDOWS_RELEASE_WORKFLOW_REL
    win_reusable_path = root / WINDOWS_REUSABLE_WORKFLOW_REL
    paths: list[Path] = []
    texts: list[str] = []
    if win_rel_path.is_file():
        paths.append(win_rel_path)
        rel_text = win_rel_path.read_text(encoding="utf-8")
        texts.append(rel_text)
        if (
            "reusable-windows-build-and-sign.yml" in rel_text
            and win_reusable_path.is_file()
        ):
            paths.append(win_reusable_path)
            texts.append(win_reusable_path.read_text(encoding="utf-8"))
    return "\n".join(texts), paths


def inspect_windows_release_workflows(root: Path) -> dict[str, bool]:
    win_rel_text, win_rel_paths = _read_windows_release_surface(root)
    win_msi_path = root / WINDOWS_MSI_WORKFLOW_REL
    win_msi_text = win_msi_path.read_text(encoding="utf-8") if win_msi_path.is_file() else ""

    cosign_configured = (
        "sigstore/cosign-installer@" in win_rel_text
        and "cosign sign-blob" in win_rel_text
        and "SHA256SUMS.json" in win_rel_text
        and ("actions/attest@" in win_rel_text or "actions/attest-build-provenance@" in win_rel_text)
    )
    msi_marked_unsigned = (
        "unsigned preview" in win_msi_text.lower()
        or "unsigned-preview" in win_msi_text.lower()
        or "unsigned ci verification" in win_msi_text.lower()
    )
    windows_pinned = (
        bool(win_rel_paths)
        and all(_workflow_actions_all_pinned(p) for p in win_rel_paths)
        and _workflow_actions_all_pinned(win_msi_path)
    )
    return {
        "windows_workflows_sha_pinned": windows_pinned,
        "cosign_oidc_attestation_configured": cosign_configured,
        "windows_msi_marked_unsigned_preview": msi_marked_unsigned,
    }


def inspect_windows_signed_release(root: Path) -> dict[str, Any]:
    release_wf = root / WINDOWS_RELEASE_WORKFLOW_REL
    msi_wf = root / WINDOWS_MSI_WORKFLOW_REL
    release_text, _ = _read_windows_release_surface(root)
    msi_text = msi_wf.read_text(encoding="utf-8") if msi_wf.is_file() else ""

    win_wf = inspect_windows_release_workflows(root)
    authenticode_present = (
        "Get-AuthenticodeSignature" in release_text
        and "--require-signing" in release_text
    )
    msi_ci_labeled_unsigned = (
        win_wf["windows_msi_marked_unsigned_preview"]
        and "action-gh-release" not in msi_text
    )
    code_ready = (
        release_wf.is_file()
        and msi_wf.is_file()
        and win_wf["windows_workflows_sha_pinned"]
        and win_wf["cosign_oidc_attestation_configured"]
        and authenticode_present
        and msi_ci_labeled_unsigned
    )

    candidate_files: list[Path] = []
    primary_ev = root / WINDOWS_ATTESTATION_EVIDENCE_REL
    if primary_ev.is_file():
        candidate_files.append(primary_ev)
    evidence_dir = root / "docs" / "evidence"
    if evidence_dir.is_dir():
        candidate_files.extend(sorted(evidence_dir.rglob("windows-release-attestation*.json")))

    valid_attestations: list[str] = []
    for ev_path in candidate_files:
        try:
            payload = json.loads(ev_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(payload, dict):
            continue
        release_tag = str(payload.get("release_tag", "")).strip()
        signer = str(payload.get("signer", "")).strip()
        if (
            payload.get("authenticode_verified") is True
            and payload.get("cosign_attestation_verified") is True
            and payload.get("synthetic") is not True
            and bool(release_tag)
            and bool(signer)
            and not _has_forbidden_external_token([release_tag, signer])
        ):
            rel = ev_path.relative_to(root).as_posix()
            if rel not in valid_attestations:
                valid_attestations.append(rel)

    return {
        "code_ready": code_ready,
        "all_actions_pinned": win_wf["windows_workflows_sha_pinned"],
        "cosign_attestation_job_present": win_wf["cosign_oidc_attestation_configured"],
        "authenticode_verification_present": authenticode_present,
        "msi_ci_labeled_unsigned": msi_ci_labeled_unsigned,
        "verified_release_attestations": valid_attestations,
    }


def inspect_podman_runtime_qualification(root: Path) -> dict[str, Any]:
    contract_path = root / PODMAN_CONTRACT_REL
    vectors_path = root / PODMAN_VECTORS_REL
    verifier_path = root / PODMAN_VERIFIER_REL
    runner_path = root / PODMAN_RUNNER_REL

    required_vectors = PODMAN_REQUIRED_VECTORS
    catalog_vectors = 0
    contract_verified = False

    if vectors_path.is_file():
        try:
            cat = json.loads(vectors_path.read_text(encoding="utf-8"))
            if isinstance(cat, dict) and isinstance(cat.get("vectors"), list):
                catalog_vectors = len(cat["vectors"])
        except Exception:
            catalog_vectors = 0

    if contract_path.is_file():
        try:
            contract = json.loads(contract_path.read_text(encoding="utf-8"))
            if isinstance(contract, dict):
                fs_ok = bool(contract.get("filesystem_trial", {}).get("full_suite_runtime_verified") is True)
                uni_ok = bool(contract.get("unified_trial_contract", {}).get("runtime_verified") is True)
                contract_verified = fs_ok and uni_ok
        except Exception:
            contract_verified = False

    code_ready = (
        contract_path.is_file()
        and vectors_path.is_file()
        and verifier_path.is_file()
        and runner_path.is_file()
        and catalog_vectors == required_vectors
    )
    return {
        "code_ready": code_ready,
        "contract_ref": PODMAN_CONTRACT_REL,
        "vectors_catalog_ref": PODMAN_VECTORS_REL,
        "verifier_script": PODMAN_VERIFIER_REL,
        "runner_script": PODMAN_RUNNER_REL,
        "required_vectors_count": required_vectors,
        "catalog_vectors_count": catalog_vectors,
        "contract_runtime_verified": contract_verified,
    }


def compute_release_surface_fingerprint(root: Path, manifest: dict[str, Any] | None = None) -> str:
    hasher = hashlib.sha256()
    for rel in FRESHNESS_WATCHED_PATHS:
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\n")
        if rel == MANIFEST_REL and manifest is not None:
            content = format_manifest_json(manifest)
        else:
            path = root / rel
            content = path.read_text(encoding="utf-8") if path.is_file() else ""
        normalized = content.replace("\r\n", "\n").replace("\r", "\n")
        hasher.update(normalized.encode("utf-8"))
        hasher.update(b"\0")
    return hasher.hexdigest()[:16]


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

    onprem = inspect_onprem_signoffs(root)
    onprem_code_ready = onprem["code_ready"]
    onprem_signed_bundles = [item["relative_path"] for item in valid_by_gate["onprem_production_profile"]]
    onprem_ext_closed = (
        onprem["completed_signoffs_count"] >= onprem["required_signoffs_count"]
        and onprem["required_signoffs_count"] == ONPREM_REQUIRED_SIGNOFF_COUNT
    ) or len(onprem_signed_bundles) > 0

    onprem_tier_summary = {
        "source": onprem["source"],
        "required_count": onprem["required_count"],
        "completed_count": onprem["completed_count"],
        "status": "CLOSED" if onprem_ext_closed else "OPEN",
    }

    win_wf = inspect_windows_release_workflows(root)
    win = inspect_windows_signed_release(root)
    win_code_ready = win["code_ready"]
    win_signed_bundles = [item["relative_path"] for item in valid_by_gate["windows_signed_release"]]
    win_attestations = sorted(set(win["verified_release_attestations"] + win_signed_bundles))
    win_ext_closed = len(win_attestations) > 0

    podman = inspect_podman_runtime_qualification(root)
    podman_code_ready = podman["code_ready"]
    podman_signed_bundles = [item["relative_path"] for item in valid_by_gate["podman_runtime_qualification"]]
    podman_ext_closed = len(podman_signed_bundles) > 0

    tp_code_ready = (
        m1_code_ready
        and win_wf["windows_workflows_sha_pinned"]
        and win_wf["cosign_oidc_attestation_configured"]
        and win_wf["windows_msi_marked_unsigned_preview"]
        and (root / ARKHE_VERIFY_RELEASE_WORKFLOW_REL).is_file()
    )
    tp_blocking = []
    if not tp_code_ready:
        tp_blocking.append("ci_and_signing_hardening")
    if not m1_ext_closed:
        tp_blocking.append("M1")
    if not win_ext_closed:
        tp_blocking.append("windows_signed_release")
    tp_eligible = tp_code_ready and m1_ext_closed and win_ext_closed

    ga_blocking = []
    if not tp_eligible:
        ga_blocking.append("technical_preview")
    if not (m4_code_ready and m4_ext_closed):
        ga_blocking.append("M4")
    if not (sf_code_ready and sf_ext_closed):
        ga_blocking.append("salesforce_crm_bridge")
    if not (onprem_code_ready and onprem_ext_closed):
        ga_blocking.append("onprem_production_signoffs")
    if not (win_code_ready and win_ext_closed):
        ga_blocking.append("windows_signed_release")
    if not (podman_code_ready and podman_ext_closed):
        ga_blocking.append("podman_runtime_qualification")
    ga_eligible = len(ga_blocking) == 0

    return {
        "schema": SCHEMA,
        "authority": False,
        "canonical_gate0_verifier": CANONICAL_GATE0_VERIFIER_REL,
        "evidence_verifier": EVIDENCE_VERIFIER_REL,
        "evidence_ledger_dir": EVIDENCE_LEDGER_REL,
        "release_train_workflow": RELEASE_TRAIN_WORKFLOW_REL,
        "closeout_checklist": CLOSEOUT_MD_REL,
        "release_tier": {
            "technical_preview": {
                "name": "Technical Preview (Alpha)",
                "description": (
                    "Hardened signed and attested technical evaluation builds for external auditors "
                    "and design partners; never claims Commercial GA, M4 closure, or Salesforce org validation."
                ),
                "claims_production_readiness": False,
                "required_gates": [
                    "ci_gates_green",
                    "signed_and_attested_builds",
                    "M1",
                    "windows_signed_release",
                ],
                "code_readiness": {
                    "status": "READY" if tp_code_ready else "NOT_READY",
                    "gate0_workflow": GATE0_WORKFLOW_REL,
                    "release_workflows": [
                        ARKHE_VERIFY_RELEASE_WORKFLOW_REL,
                        WINDOWS_RELEASE_WORKFLOW_REL,
                    ],
                    "unsigned_preview_workflows": [
                        WINDOWS_MSI_WORKFLOW_REL,
                    ],
                    "windows_workflows_sha_pinned": win_wf["windows_workflows_sha_pinned"],
                    "cosign_oidc_attestation_configured": win_wf["cosign_oidc_attestation_configured"],
                    "windows_msi_marked_unsigned_preview": win_wf["windows_msi_marked_unsigned_preview"],
                },
                "external_evidence": {
                    "status": "CLOSED" if (m1_ext_closed and win_ext_closed) else "OPEN",
                    "blocking_gates": tp_blocking,
                },
                "eligible": tp_eligible,
                "status": "READY" if tp_eligible else "OPEN",
            },
            "commercial_ga": {
                "name": "Commercial GA (Production)",
                "description": (
                    "Commercial production release requiring Technical Preview closure plus "
                    "M4 external paying customer, live Salesforce org validation, all 6 on-prem operational sign-offs, "
                    "Windows signed release attestation, and 22-vector Podman runtime qualification."
                ),
                "claims_production_readiness": True,
                "required_gates": [
                    "technical_preview",
                    "M4",
                    "salesforce_crm_bridge",
                    "onprem_production_signoffs",
                    "windows_signed_release",
                    "podman_runtime_qualification",
                ],
                "onprem_signoffs": onprem_tier_summary,
                "external_evidence": {
                    "status": "CLOSED" if ga_eligible else "OPEN",
                    "blocking_gates": ga_blocking,
                },
                "eligible": ga_eligible,
                "status": "READY" if ga_eligible else "OPEN",
            },
        },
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
            "onprem_operational_signoffs": {
                "name": "On-Prem Production Profile — 6 Pre-Onboarding Operational Sign-Offs",
                "code_readiness": {
                    "status": "READY" if onprem_code_ready else "NOT_READY",
                    "profile_doc": ONPREM_PROFILE_REL,
                    "required_signoffs_count": onprem["required_signoffs_count"],
                    "found_signoffs_count": onprem["found_signoffs_count"],
                },
                "external_evidence": {
                    "status": "CLOSED" if onprem_ext_closed else "OPEN",
                    "completed_signoffs_count": onprem["completed_signoffs_count"],
                    "required_signoffs_count": onprem["required_signoffs_count"],
                    "pending_signoffs": onprem["pending_signoffs"],
                    "signoffs": onprem["signoffs"],
                    "signed_evidence_bundles": onprem_signed_bundles,
                    "evidence_schema": "schemas/release-evidence/onprem-rehearsals.v1.schema.json",
                    "evidence_source": ONPREM_PROFILE_REL,
                },
                "overall_status": "CLOSED" if (onprem_code_ready and onprem_ext_closed) else "OPEN",
            },
            "windows_signed_release": {
                "name": "Windows Signed Release — Authenticode & Cosign OIDC Attestation",
                "code_readiness": {
                    "status": "READY" if win_code_ready else "NOT_READY",
                    "release_workflow": WINDOWS_RELEASE_WORKFLOW_REL,
                    "msi_ci_workflow": WINDOWS_MSI_WORKFLOW_REL,
                    "all_actions_pinned": win["all_actions_pinned"],
                    "cosign_attestation_job_present": win["cosign_attestation_job_present"],
                    "authenticode_verification_present": win["authenticode_verification_present"],
                    "msi_ci_labeled_unsigned": win["msi_ci_labeled_unsigned"],
                },
                "external_evidence": {
                    "status": "CLOSED" if win_ext_closed else "OPEN",
                    "verified_release_attestations": win_attestations,
                    "verified_release_attestation_count": len(win_attestations),
                    "signed_evidence_bundles": win_signed_bundles,
                    "evidence_schema": "schemas/release-evidence/windows-signed-release.v1.schema.json",
                },
                "overall_status": "CLOSED" if (win_code_ready and win_ext_closed) else "OPEN",
            },
            "podman_runtime_qualification": {
                "name": "Podman Runtime Qualification — 22-Vector Containment Suite",
                "code_readiness": {
                    "status": "READY" if podman_code_ready else "NOT_READY",
                    "contract_ref": podman["contract_ref"],
                    "vectors_catalog_ref": podman["vectors_catalog_ref"],
                    "verifier_script": podman["verifier_script"],
                    "runner_script": podman["runner_script"],
                    "required_vectors_count": podman["required_vectors_count"],
                    "catalog_vectors_count": podman["catalog_vectors_count"],
                },
                "external_evidence": {
                    "status": "CLOSED" if podman_ext_closed else "OPEN",
                    "runtime_verified": podman_ext_closed,
                    "signed_evidence_bundles": podman_signed_bundles,
                    "verified_bundle_count": len(podman_signed_bundles),
                    "evidence_schema": "schemas/release-evidence/podman-runtime-qualification.v1.schema.json",
                },
                "overall_status": "CLOSED" if (podman_code_ready and podman_ext_closed) else "OPEN",
            },
        },
    }


def render_status_summary_block(manifest: dict[str, Any]) -> str:
    gates = manifest["gates"]
    m1 = gates["M1"]
    m4 = gates["M4"]
    sf = gates["salesforce_crm_bridge"]
    onprem = gates["onprem_operational_signoffs"]
    win = gates["windows_signed_release"]
    podman = gates["podman_runtime_qualification"]

    lines = [
        STATUS_SUMMARY_START,
        "## Resumo Automático de Portões de Release (`config/release-gates.json`)",
        "",
        "> Bloco gerado automaticamente por `python3 scripts/check_release_gates.py --sync-status`. Não editar manualmente.",
        "",
        "| Portão | Prontidão de Código | Evidência Externa | Status Geral | Resumo de Evidências |",
        "|---|---|---|---|---|",
        (
            f"| `M1` — Gate 0 (Auditoria Independente) | `{m1['code_readiness']['status']}` "
            f"| `{m1['external_evidence']['status']}` | `{m1['overall_status']}` "
            f"| `{m1['external_evidence']['valid_third_party_report_count']}` relatórios válidos de terceiro independente |"
        ),
        (
            f"| `M4` — Gate 1 (Primeiro Cliente Pagante) | `{m4['code_readiness']['status']}` "
            f"| `{m4['external_evidence']['status']}` | `{m4['overall_status']}` "
            f"| `{m4['external_evidence']['discovery_interviews_count']}/10` entrevistas, "
            f"`{m4['external_evidence']['partner_integrations_count']}` integrações de parceiros, "
            f"`{m4['external_evidence']['paying_customers_count']}` clientes pagantes |"
        ),
        (
            f"| `salesforce_crm_bridge` — Sandbox & Governança | `{sf['code_readiness']['status']}` "
            f"| `{sf['external_evidence']['status']}` | `{sf['overall_status']}` "
            f"| `org_compilation_verified={str(sf['external_evidence']['org_compilation_verified']).lower()}` "
            f"(`{len(sf['external_evidence']['sandbox_validation_evidence'])}` evidências de sandbox) |"
        ),
        (
            f"| `onprem_operational_signoffs` — Perfil On-Prem | `{onprem['code_readiness']['status']}` "
            f"| `{onprem['external_evidence']['status']}` | `{onprem['overall_status']}` "
            f"| `{onprem['external_evidence']['completed_signoffs_count']}/{onprem['external_evidence']['required_signoffs_count']}` "
            f"aprovações operacionais concluídas em `ONPREM-PRODUCTION-PROFILE.md` |"
        ),
        (
            f"| `windows_signed_release` — Release Windows Assinada | `{win['code_readiness']['status']}` "
            f"| `{win['external_evidence']['status']}` | `{win['overall_status']}` "
            f"| `all_actions_pinned={str(win['code_readiness']['all_actions_pinned']).lower()}`, "
            f"`cosign_job={str(win['code_readiness']['cosign_attestation_job_present']).lower()}`, "
            f"`{win['external_evidence']['verified_release_attestation_count']}` atestações de release verificadas |"
        ),
        (
            f"| `podman_runtime_qualification` — Contenção Podman (22 vetores) | `{podman['code_readiness']['status']}` "
            f"| `{podman['external_evidence']['status']}` | `{podman['overall_status']}` "
            f"| `runtime_verified={str(podman['external_evidence']['runtime_verified']).lower()}`, "
            f"`{podman['code_readiness']['catalog_vectors_count']}/{podman['code_readiness']['required_vectors_count']}` vetores catalogados, "
            f"`{podman['external_evidence']['verified_bundle_count']}` pacotes assinados |"
        ),
        STATUS_SUMMARY_END,
    ]
    return "\n".join(lines)


def sync_status_md(root: Path, manifest: dict[str, Any]) -> None:
    status_path = root / STATUS_MD_REL
    raw_bytes = status_path.read_bytes()
    newline = "\r\n" if b"\r\n" in raw_bytes else "\n"
    normalized = raw_bytes.decode("utf-8").replace("\r\n", "\n")
    expected_block = render_status_summary_block(manifest)

    if STATUS_SUMMARY_START in normalized and STATUS_SUMMARY_END in normalized:
        pattern = re.compile(
            re.escape(STATUS_SUMMARY_START) + r".*?" + re.escape(STATUS_SUMMARY_END),
            re.DOTALL,
        )
        updated = pattern.sub(expected_block, normalized, count=1)
    else:
        lines = normalized.splitlines()
        if lines and lines[0].startswith("# "):
            updated = "\n".join([lines[0], "", expected_block, ""] + lines[1:]) + "\n"
        else:
            updated = expected_block + "\n\n" + normalized

    expected_fp = compute_release_surface_fingerprint(root, manifest)
    if STATUS_FINGERPRINT_RE.search(updated):
        updated = STATUS_FINGERPRINT_RE.sub(f"release-status-fingerprint: {expected_fp}", updated, count=1)

    status_path.write_bytes(updated.replace("\n", newline).encode("utf-8"))


def check_status_md_drift(root: Path, manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    status_path = root / STATUS_MD_REL
    if not status_path.is_file():
        return [f"Missing status file: {STATUS_MD_REL}"]
    text = status_path.read_text(encoding="utf-8")
    normalized_text = text.replace("\r\n", "\n")

    # 0. Auto-generated release gate summary block integrity (rejects manual edits)
    expected_summary = render_status_summary_block(manifest)
    summary_match = re.search(
        re.escape(STATUS_SUMMARY_START) + r".*?" + re.escape(STATUS_SUMMARY_END),
        normalized_text,
        re.DOTALL,
    )
    if summary_match is None:
        errors.append(
            f"{STATUS_MD_REL} is missing the generated release gate summary block "
            f"({STATUS_SUMMARY_START} ... {STATUS_SUMMARY_END}). "
            "Run `python3 scripts/check_release_gates.py --sync-status`."
        )
    elif summary_match.group(0) != expected_summary:
        errors.append(
            f"Drift detected in {STATUS_MD_REL} release gate summary block: does not match {MANIFEST_REL}. "
            "Regenerate with `python3 scripts/check_release_gates.py --sync-status`."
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

    # 4. Tier separation: Technical Preview vs Commercial GA
    if "Technical Preview" not in text or "Commercial GA" not in text:
        errors.append(
            f"{STATUS_MD_REL} must explicitly distinguish `Technical Preview` from `Commercial GA` release tiers"
        )

    ga_tier = manifest.get("release_tier", {}).get("commercial_ga", {})
    if ga_tier.get("status") != "READY":
        if re.search(r"\bCommercial\s+GA\b[^.\n]{0,40}\b(?:pront[oa]|fechad[oa]|closed|ready)\b", text, re.IGNORECASE):
            errors.append(
                f"{STATUS_MD_REL} claims Commercial GA is ready/closed while commercial_ga blocking gates remain open"
            )

    # 5. Freshness fingerprint: fail when release workflows or config/release-gates.json change without updating docs/STATUS.md
    expected_fp = compute_release_surface_fingerprint(root, manifest)
    fp_match = STATUS_FINGERPRINT_RE.search(text)
    if fp_match is None:
        errors.append(
            f"{STATUS_MD_REL} is missing `release-status-fingerprint: {expected_fp}` for release workflows and `{MANIFEST_REL}`"
        )
    elif fp_match.group(1) != expected_fp:
        errors.append(
            f"{STATUS_MD_REL} freshness drift: recorded `release-status-fingerprint: {fp_match.group(1)}` "
            f"does not match current release workflows / `{MANIFEST_REL}` fingerprint `{expected_fp}`. "
            f"Update {STATUS_MD_REL} to reflect release gate or workflow changes."
        )

    return errors


def check_git_status_freshness(root: Path, base_ref: str) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(root), "diff", "--name-only", f"{base_ref}...HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return [f"Unable to compute git diff against {base_ref!r}: {proc.stderr.strip()}"]
    changed = {line.strip() for line in proc.stdout.splitlines() if line.strip()}
    watched_changed = sorted(changed.intersection(FRESHNESS_WATCHED_PATHS))
    if watched_changed and STATUS_MD_REL not in changed:
        return [
            f"{STATUS_MD_REL} was not updated after modifying release gate/workflow file(s): "
            f"{', '.join(watched_changed)}"
        ]
    return []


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


def check_onprem_profile_drift(root: Path, manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    profile_path = root / ONPREM_PROFILE_REL
    if not profile_path.is_file():
        return [f"Missing on-prem operational profile: {ONPREM_PROFILE_REL}"]
    onprem = manifest["gates"]["onprem_operational_signoffs"]
    found = onprem["code_readiness"]["found_signoffs_count"]
    required = onprem["code_readiness"]["required_signoffs_count"]
    if found != required:
        errors.append(
            f"{ONPREM_PROFILE_REL} defines {found} sign-off gate(s) in Section 6, expected {required}"
        )
    return errors


def run_all_checks(root: Path = DEFAULT_ROOT, *, base_ref: str | None = None) -> tuple[dict[str, Any], list[str]]:
    manifest = build_release_gate_manifest(root)
    errors: list[str] = []
    errors.extend(check_manifest_file_drift(root, manifest))
    errors.extend(check_status_md_drift(root, manifest))
    errors.extend(check_onprem_profile_drift(root, manifest))
    if base_ref:
        errors.extend(check_git_status_freshness(root, base_ref))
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
        "--sync-status",
        action="store_true",
        help="Synchronize the generated release gate summary block in docs/STATUS.md.",
    )
    parser.add_argument(
        "--sync",
        action="store_true",
        help="Write config/release-gates.json and synchronize the generated release gate summary block in docs/STATUS.md.",
    )
    parser.add_argument(
        "--print-status-fingerprint",
        action="store_true",
        help="Print the expected release-status-fingerprint for docs/STATUS.md.",
    )
    parser.add_argument(
        "--base-ref",
        default=None,
        help="Optional git base ref to verify docs/STATUS.md changed alongside release workflows or config/release-gates.json.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail non-zero if config/release-gates.json, docs/STATUS.md, or ONPREM-PRODUCTION-PROFILE.md drifts.",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    manifest = build_release_gate_manifest(root)

    if args.write_manifest or args.sync:
        out_path = root / MANIFEST_REL
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(format_manifest_json(manifest), encoding="utf-8")

    if args.sync_status or args.sync:
        sync_status_md(root, manifest)

    if args.print_status_fingerprint:
        print(compute_release_surface_fingerprint(root, manifest))
        if not args.check and not args.emit_manifest:
            return 0

    if args.emit_manifest:
        sys.stdout.write(format_manifest_json(manifest))
        if not args.check:
            return 0

    if args.check or (
        not args.emit_manifest
        and not args.write_manifest
        and not args.sync_status
        and not args.sync
        and not args.print_status_fingerprint
    ):
        _, errors = run_all_checks(root, base_ref=args.base_ref)
        if errors:
            print(f"FAIL: Release gate drift detected ({len(errors)} error(s)):", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
        gates = manifest["gates"]
        tiers = manifest["release_tier"]
        print(
            "PASS: Release gate manifest and docs/STATUS.md are aligned "
            f"(technical_preview={tiers['technical_preview']['status']}, "
            f"commercial_ga={tiers['commercial_ga']['status']}, "
            f"M1={gates['M1']['overall_status']}, "
            f"M4={gates['M4']['overall_status']}, "
            f"salesforce_crm_bridge={gates['salesforce_crm_bridge']['overall_status']}, "
            f"onprem_operational_signoffs={gates['onprem_operational_signoffs']['overall_status']}, "
            f"windows_signed_release={gates['windows_signed_release']['overall_status']}, "
            f"podman_runtime_qualification={gates['podman_runtime_qualification']['overall_status']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
