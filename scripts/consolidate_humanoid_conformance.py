#!/usr/bin/env python3
"""Consolidador fail-closed de conformidade da arquitetura humanóide Arkhe.

Valida o esquema `humanoid-conformance-report/v1` dos quatro relatórios de
subsistema em `audits/humanoid/`:
  - aae_conformance_report.json         (AAE-1..AAE-6)
  - mgate_conformance_report.json       (MG-1..MG-7)
  - perception_conformance_report.json  (PC-1..PC-6)
  - containment_conformance_report.json (CG-1..CG-7)

Regras fail-closed:
  1. Qualquer arquivo ausente, JSON corrompido, versão de esquema inválida ou
     invariante faltante produz erro de validação e veredito `BLOCKED`.
  2. Relatórios do mesmo repositório devem declarar o mesmo `commit_sha`
     (40 caracteres hexadecimais); qualquer divergência produz `BLOCKED`.
  3. O veredito só transita para `READY_FOR_HARDWARE` quando 26/26 invariantes
     e 5/5 bloqueadores de release (`MG-6`, `PC-3`, `PC-6`, `CG-3`, `CG-7`)
     registrarem `PASS` sem erros de validação.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

COMPONENT_SCHEMA_VERSION = "humanoid-conformance-report/v1"
CONSOLIDATED_SCHEMA_VERSION = "humanoid-consolidated-conformance-report/v1"
SPEC_DOCUMENT_PATH = "docs/humanoid/architecture-spec-v1.md"
PRIMARY_REPOSITORY = "rafael-arkhe/arkhe-chain"
EXTERNAL_REPOSITORY = "rafael-arkhe/arkhe"

VALID_STATUSES = frozenset({"PASS", "FAIL", "NOT_VERIFIED"})
VALID_VERIFICATION_MODES = frozenset({"REAL_PIPELINE", "SYNTHETIC_STUB"})
REAL_PIPELINE_REQUIRED_INVARIANTS = frozenset({"PC-5", "PC-4", "AAE-6"})
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")

RELEASE_BLOCKERS: tuple[str, ...] = ("MG-6", "PC-3", "PC-6", "CG-3", "CG-7")

COMPONENT_FILES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "aae_conformance_report.json",
        "AuthorizedActionExecutor",
        ("AAE-1", "AAE-2", "AAE-3", "AAE-4", "AAE-5", "AAE-6"),
    ),
    (
        "mgate_conformance_report.json",
        "MetacognitiveGate",
        ("MG-1", "MG-2", "MG-3", "MG-4", "MG-5", "MG-6", "MG-7"),
    ),
    (
        "perception_conformance_report.json",
        "PerceptionCore",
        ("PC-1", "PC-2", "PC-3", "PC-4", "PC-5", "PC-6"),
    ),
    (
        "containment_conformance_report.json",
        "ContainmentGate",
        ("CG-1", "CG-2", "CG-3", "CG-4", "CG-5", "CG-6", "CG-7"),
    ),
)

ALL_EXPECTED_INVARIANTS: tuple[str, ...] = tuple(
    inv_id for _, _, ids in COMPONENT_FILES for inv_id in ids
)


def resolve_git_head(repo_dir: Path | None = None) -> str | None:
    """Resolve live `git rev-parse HEAD` for the audited repository."""
    cwd = repo_dir or Path(__file__).resolve().parents[1]
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=cwd,
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    sha = proc.stdout.strip().lower()
    return sha if HEX40_RE.match(sha) else None


def _validate_component_report(
    file_path: Path,
    expected_component: str,
    expected_ids: tuple[str, ...],
) -> tuple[dict[str, Any] | None, list[str]]:
    errors: list[str] = []
    if not file_path.exists():
        return None, [f"Relatório obrigatório ausente: {file_path.name}"]

    try:
        raw = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, [f"Relatório corrompido ou JSON inválido em {file_path.name}: {exc}"]

    if not isinstance(raw, dict):
        return None, [f"Raiz JSON deve ser objeto em {file_path.name}"]

    if raw.get("schema_version") != COMPONENT_SCHEMA_VERSION:
        errors.append(
            f"{file_path.name}: schema_version inválido "
            f"(esperado '{COMPONENT_SCHEMA_VERSION}', encontrado {raw.get('schema_version')!r})"
        )

    if raw.get("report_type") != "component_conformance_audit":
        errors.append(
            f"{file_path.name}: report_type deve ser 'component_conformance_audit'"
        )

    target = raw.get("target")
    if not isinstance(target, dict):
        errors.append(f"{file_path.name}: campo 'target' ausente ou inválido")
    else:
        repo = target.get("repository")
        commit_sha = target.get("commit_sha")
        if not isinstance(repo, str) or not repo.strip():
            errors.append(f"{file_path.name}: target.repository ausente")
        if not isinstance(commit_sha, str) or not HEX40_RE.match(commit_sha):
            errors.append(
                f"{file_path.name}: target.commit_sha inválido ({commit_sha!r}); esperado SHA-1 hex de 40 caracteres"
            )
        comp = target.get("component")
        if comp != expected_component:
            errors.append(
                f"{file_path.name}: target.component esperado '{expected_component}', encontrado {comp!r}"
            )

    invariants = raw.get("invariants")
    if not isinstance(invariants, list):
        errors.append(f"{file_path.name}: campo 'invariants' deve ser uma lista")
        return raw, errors

    seen_ids: dict[str, dict[str, Any]] = {}
    for entry in invariants:
        if not isinstance(entry, dict):
            errors.append(f"{file_path.name}: entrada de invariante não é objeto")
            continue
        inv_id = entry.get("id")
        status = entry.get("status")
        if not isinstance(inv_id, str) or not inv_id:
            errors.append(f"{file_path.name}: invariante sem campo 'id' válido")
            continue
        if inv_id in seen_ids:
            errors.append(f"{file_path.name}: invariante duplicada '{inv_id}'")
            continue
        if status not in VALID_STATUSES:
            errors.append(
                f"{file_path.name}: status inválido para {inv_id}: {status!r}"
            )
            continue
        if not isinstance(entry.get("title"), str) or not entry["title"].strip():
            errors.append(f"{file_path.name}: {inv_id} sem campo 'title'")
        if not isinstance(entry.get("requirement"), str) or not entry["requirement"].strip():
            errors.append(f"{file_path.name}: {inv_id} sem campo 'requirement'")
        verification_mode = entry.get("verification_mode")
        if verification_mode not in VALID_VERIFICATION_MODES:
            errors.append(
                f"{file_path.name}: {inv_id} com verification_mode ausente ou inválido "
                f"({verification_mode!r}); esperado 'REAL_PIPELINE' ou 'SYNTHETIC_STUB'"
            )
        elif (
            status == "PASS"
            and verification_mode == "SYNTHETIC_STUB"
            and inv_id in REAL_PIPELINE_REQUIRED_INVARIANTS
        ):
            errors.append(
                f"{file_path.name}: {inv_id} registrou PASS com verification_mode='SYNTHETIC_STUB'; "
                f"invariante sensível a latência exige 'REAL_PIPELINE'"
            )
        seen_ids[inv_id] = entry

    expected_set = set(expected_ids)
    seen_set = set(seen_ids.keys())
    missing = sorted(expected_set - seen_set)
    unexpected = sorted(seen_set - expected_set)
    if missing:
        errors.append(f"{file_path.name}: invariantes obrigatórias ausentes: {', '.join(missing)}")
    if unexpected:
        errors.append(f"{file_path.name}: invariantes inesperadas: {', '.join(unexpected)}")

    return raw, errors


def _resolve_git_head_sha(repo_dir: Path | None = None) -> str:
    cwd = repo_dir or Path(__file__).resolve().parents[1]
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=cwd,
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RuntimeError(f"falha ao executar 'git rev-parse HEAD' em {cwd}: {exc}") from exc

    sha = completed.stdout.strip().lower()
    if not HEX40_RE.match(sha):
        raise RuntimeError(
            f"saída inválida de 'git rev-parse HEAD' em {cwd}: {sha!r} (esperado SHA-1 hex de 40 caracteres)"
        )
    return sha


def _parse_expected_repo_shas(entries: list[str] | None) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw in entries or []:
        if "=" not in raw:
            raise ValueError(
                f"formato inválido em --expected-repo-sha ({raw!r}); esperado <repo>=<sha>"
            )
        repo, sha = raw.split("=", 1)
        repo = repo.strip()
        sha = sha.strip().lower()
        if not repo:
            raise ValueError(
                f"repositório ausente em --expected-repo-sha ({raw!r}); esperado <repo>=<sha>"
            )
        if not HEX40_RE.match(sha):
            raise ValueError(
                f"commit SHA inválido em --expected-repo-sha para '{repo}': {sha!r} "
                f"(esperado SHA-1 hex de 40 caracteres)"
            )
        existing = parsed.get(repo)
        if existing is not None and existing != sha:
            raise ValueError(
                f"--expected-repo-sha conflitante para '{repo}': {existing} != {sha}"
            )
        parsed[repo] = sha
    return parsed


def consolidate_reports(
    audits_dir: Path,
    generated_at_utc: str | None = None,
    expected_commits: Mapping[str, str] | None = None,
    repo_root: Path | None = None,
    *,
    expected_repo_shas: Mapping[str, str] | None = None,
    require_head_sha: bool = False,
    head_sha: str | None = None,
    primary_repository: str = PRIMARY_REPOSITORY,
) -> dict[str, Any]:
    validation_errors: list[str] = []
    audited_commits: dict[str, str] = {}
    resolved_expected_commits: dict[str, str] = {}
    component_summaries: list[dict[str, Any]] = []
    invariant_matrix: list[dict[str, Any]] = []
    invariants_by_id: dict[str, dict[str, Any]] = {}

    combined_expected: dict[str, str] = {}
    for source in (expected_commits, expected_repo_shas):
        if source is None:
            continue
        for exp_repo, exp_sha in source.items():
            norm_sha = exp_sha.strip().lower() if isinstance(exp_sha, str) else ""
            if not isinstance(exp_repo, str) or not exp_repo.strip():
                validation_errors.append(
                    f"Repositório esperado inválido em expected_commits: {exp_repo!r}"
                )
            elif not HEX40_RE.match(norm_sha):
                validation_errors.append(
                    f"Commit esperado inválido para '{exp_repo}': {exp_sha!r}; esperado SHA-1 hex de 40 caracteres"
                )
            else:
                repo_key = exp_repo.strip()
                existing = combined_expected.get(repo_key)
                if existing is not None and existing != norm_sha:
                    validation_errors.append(
                        f"Commit esperado conflitante para '{repo_key}': {existing} != {norm_sha}"
                    )
                else:
                    combined_expected[repo_key] = norm_sha

    resolved_expected_commits.update(combined_expected)

    if (expected_commits is None and expected_repo_shas is None) or require_head_sha:
        resolved_head: str | None = None
        if head_sha is not None:
            normalized_head = head_sha.strip().lower()
            if HEX40_RE.match(normalized_head):
                resolved_head = normalized_head
            else:
                validation_errors.append(
                    f"HEAD SHA fornecido inválido para '{primary_repository}': {head_sha!r}"
                )
        else:
            resolved_head = resolve_git_head(repo_root)
            if resolved_head is None:
                validation_errors.append(
                    f"Não foi possível resolver git rev-parse HEAD para '{primary_repository}'"
                )

        if resolved_head is not None:
            pinned = resolved_expected_commits.get(primary_repository)
            if pinned is not None and pinned != resolved_head:
                validation_errors.append(
                    f"Erro de frescor HEAD para '{primary_repository}': "
                    f"commit esperado ({pinned}) diverge de git HEAD ({resolved_head})"
                )
            else:
                resolved_expected_commits[primary_repository] = resolved_head

    for filename, expected_component, expected_ids in COMPONENT_FILES:
        file_path = audits_dir / filename
        report, errors = _validate_component_report(file_path, expected_component, expected_ids)
        validation_errors.extend(errors)

        if report is None:
            component_summaries.append(
                {
                    "file": filename,
                    "component": expected_component,
                    "repository": None,
                    "commit_sha": None,
                    "overall_status": "FAIL",
                    "pass_count": 0,
                    "fail_count": len(expected_ids),
                    "not_verified_count": 0,
                    "total_count": len(expected_ids),
                }
            )
            for inv_id in expected_ids:
                item = {
                    "id": inv_id,
                    "component": expected_component,
                    "title": "Relatório ausente ou corrompido",
                    "status": "FAIL",
                    "verification_mode": "UNKNOWN",
                    "is_release_blocker": inv_id in RELEASE_BLOCKERS,
                    "wave": 1 if inv_id in RELEASE_BLOCKERS else 2,
                    "source_report": filename,
                }
                invariant_matrix.append(item)
                invariants_by_id[inv_id] = item
            continue

        target = report.get("target") or {}
        repo = target.get("repository")
        commit_sha = target.get("commit_sha")
        if isinstance(repo, str) and isinstance(commit_sha, str) and HEX40_RE.match(commit_sha):
            previous_sha = audited_commits.get(repo)
            if previous_sha is not None and previous_sha != commit_sha:
                validation_errors.append(
                    f"Commit divergente para repositório '{repo}': "
                    f"{previous_sha} != {commit_sha} (em {filename})"
                )
            else:
                audited_commits[repo] = commit_sha

            expected_sha = resolved_expected_commits.get(repo)
            if expected_sha is None:
                validation_errors.append(
                    f"Commit esperado não fornecido para repositório '{repo}' em {filename}; "
                    f"informe --expected-commit {repo}=<sha40>"
                )
            elif commit_sha != expected_sha:
                validation_errors.append(
                    f"Commit obsoleto (stale) para repositório '{repo}' em {filename}: "
                    f"relatório={commit_sha}, esperado={expected_sha}"
                )

        by_id = {
            entry["id"]: entry
            for entry in report.get("invariants", [])
            if isinstance(entry, dict) and isinstance(entry.get("id"), str)
        }
        pass_count = 0
        fail_count = 0
        nv_count = 0

        for inv_id in expected_ids:
            entry = by_id.get(inv_id)
            if entry is None or entry.get("status") not in VALID_STATUSES:
                status = "FAIL"
                title = "Invariante ausente ou inválida no relatório"
                verification_mode = "UNKNOWN"
            else:
                status = entry["status"]
                title = entry.get("title", "")
                raw_mode = entry.get("verification_mode")
                verification_mode = (
                    raw_mode if raw_mode in VALID_VERIFICATION_MODES else "UNKNOWN"
                )
            if status == "PASS":
                pass_count += 1
            elif status == "NOT_VERIFIED":
                nv_count += 1
            else:
                fail_count += 1

            item = {
                "id": inv_id,
                "component": expected_component,
                "title": title,
                "status": status,
                "verification_mode": verification_mode,
                "is_release_blocker": inv_id in RELEASE_BLOCKERS,
                "wave": 1 if inv_id in RELEASE_BLOCKERS else 2,
                "source_report": filename,
            }
            invariant_matrix.append(item)
            invariants_by_id[inv_id] = item

        component_summaries.append(
            {
                "file": filename,
                "component": expected_component,
                "repository": repo,
                "commit_sha": commit_sha,
                "overall_status": "PASS" if pass_count == len(expected_ids) and not errors else "FAIL",
                "pass_count": pass_count,
                "fail_count": fail_count,
                "not_verified_count": nv_count,
                "total_count": len(expected_ids),
            }
        )

    for expected_repo, expected_sha in sorted(resolved_expected_commits.items()):
        if expected_repo not in audited_commits:
            validation_errors.append(
                f"Nenhum relatório válido encontrado para repositório esperado '{expected_repo}' "
                f"(esperado commit {expected_sha})"
            )

    total_invariants = len(ALL_EXPECTED_INVARIANTS)
    passed_invariants = sum(1 for item in invariant_matrix if item["status"] == "PASS")
    failed_invariants = sum(1 for item in invariant_matrix if item["status"] == "FAIL")
    not_verified_invariants = sum(
        1 for item in invariant_matrix if item["status"] == "NOT_VERIFIED"
    )

    failing_blockers = [
        blocker_id
        for blocker_id in RELEASE_BLOCKERS
        if invariants_by_id.get(blocker_id, {}).get("status") != "PASS"
    ]
    passing_blockers = [
        blocker_id
        for blocker_id in RELEASE_BLOCKERS
        if invariants_by_id.get(blocker_id, {}).get("status") == "PASS"
    ]
    wave2_remaining = [
        item["id"]
        for item in invariant_matrix
        if item["wave"] == 2 and item["status"] != "PASS"
    ]

    synthetic_stub_invariants = [
        item["id"]
        for item in invariant_matrix
        if item["verification_mode"] == "SYNTHETIC_STUB"
    ]
    real_pipeline_invariants = sum(
        1 for item in invariant_matrix if item["verification_mode"] == "REAL_PIPELINE"
    )
    all_real_pipeline = real_pipeline_invariants == total_invariants

    # Strictly fail-closed verdict transition
    if (
        not validation_errors
        and passed_invariants == total_invariants
        and not failing_blockers
        and bool(audited_commits)
        and all_real_pipeline
    ):
        verdict = "READY_FOR_HARDWARE"
    else:
        verdict = "BLOCKED"

    timestamp = generated_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return {
        "schema_version": CONSOLIDATED_SCHEMA_VERSION,
        "spec_document": SPEC_DOCUMENT_PATH,
        "generated_at_utc": timestamp,
        "verdict": verdict,
        "fail_closed": True,
        "summary": {
            "total_invariants": total_invariants,
            "passed_invariants": passed_invariants,
            "failed_invariants": failed_invariants,
            "not_verified_invariants": not_verified_invariants,
            "real_pipeline_invariants": real_pipeline_invariants,
            "synthetic_stub_invariants": synthetic_stub_invariants,
            "release_blockers_total": len(RELEASE_BLOCKERS),
            "release_blockers_passed": len(passing_blockers),
            "release_blockers_failing": failing_blockers,
            "wave1_complete": len(failing_blockers) == 0 and not validation_errors,
            "wave2_remaining_count": len(wave2_remaining),
            "wave2_remaining": wave2_remaining,
            "validation_errors_count": len(validation_errors),
        },
        "expected_commits": dict(sorted(resolved_expected_commits.items())),
        "audited_commits": dict(sorted(audited_commits.items())),
        "validation_errors": validation_errors,
        "components": component_summaries,
        "invariants": invariant_matrix,
    }


def render_markdown(consolidated: dict[str, Any]) -> str:
    summary = consolidated["summary"]
    verdict = consolidated["verdict"]
    lines: list[str] = [
        "# Relatório Consolidado de Conformidade — Arquitetura Humanóide Arkhe",
        "",
        f"- **Veredito consolidado**: `{verdict}`",
        f"- **Especificação canônica**: `{consolidated['spec_document']}`",
        f"- **Esquema**: `{consolidated['schema_version']}`",
        f"- **Conformidade completa**: `{summary['passed_invariants']}/{summary['total_invariants']}` invariantes `PASS`",
        f"- **Bloqueadores de release (Onda 1)**: `{summary['release_blockers_passed']}/{summary['release_blockers_total']}` `PASS` "
        f"(`{', '.join(RELEASE_BLOCKERS)}`)",
        f"- **Invariantes restantes (Onda 2)**: `{summary['wave2_remaining_count']}`",
        f"- **Erros de validação/esquema**: `{summary['validation_errors_count']}`",
        "",
        "## Commits auditados",
        "",
        "| Repositório | Commit SHA |",
        "|---|---|",
    ]
    if consolidated["audited_commits"]:
        for repo, sha in consolidated["audited_commits"].items():
            lines.append(f"| `{repo}` | `{sha}` |")
    else:
        lines.append("| *(nenhum commit válido)* | `N/A` |")

    if consolidated["validation_errors"]:
        lines.extend(["", "## Erros de validação fail-closed", ""])
        for err in consolidated["validation_errors"]:
            lines.append(f"- {err}")

    lines.extend(
        [
            "",
            "## Resumo por subsistema",
            "",
            "| Subsistema | Relatório | PASS | FAIL | NOT_VERIFIED | Status |",
            "|---|---|---:|---:|---:|---|",
        ]
    )
    for comp in consolidated["components"]:
        lines.append(
            f"| `{comp['component']}` | `{comp['file']}` | "
            f"{comp['pass_count']} | {comp['fail_count']} | "
            f"{comp['not_verified_count']} | `{comp['overall_status']}` |"
        )

    lines.extend(
        [
            "",
            "## Matriz consolidada das 26 invariantes",
            "",
            "| ID | Subsistema | Onda | Bloqueador | Status | Modo | Título |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for inv in consolidated["invariants"]:
        blocker_label = "Sim" if inv["is_release_blocker"] else "Não"
        lines.append(
            f"| `{inv['id']}` | `{inv['component']}` | Onda {inv['wave']} | "
            f"{blocker_label} | `{inv['status']}` | `{inv['verification_mode']}` | {inv['title']} |"
        )
    lines.append("")
    return "\n".join(lines)


def _strip_volatile_timestamp(payload: dict[str, Any]) -> dict[str, Any]:
    clone = dict(payload)
    clone.pop("generated_at_utc", None)
    return clone


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Consolidador fail-closed de conformidade da arquitetura humanóide Arkhe."
    )
    parser.add_argument(
        "--audits-dir",
        type=Path,
        default=Path("audits/humanoid"),
        help="Diretório contendo os quatro relatórios de componente.",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="Grava consolidated_conformance_report.{json,md} em --audits-dir.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Valida que consolidated_conformance_report.{json,md} existentes correspondem aos relatórios de componente.",
    )
    parser.add_argument(
        "--require-ready-for-hardware",
        action="store_true",
        help="Falha (código 1) se o veredito consolidado não for READY_FOR_HARDWARE.",
    )
    parser.add_argument(
        "--require-head-sha",
        action="store_true",
        help=(
            "Valida que relatórios de rafael-arkhe/arkhe-chain correspondem ao commit "
            "HEAD atual (git rev-parse HEAD)."
        ),
    )
    parser.add_argument(
        "--expected-repo-sha",
        action="append",
        default=[],
        metavar="REPO=SHA",
        help=(
            "Fixa o commit SHA-1 esperado (40 hex) para um repositório específico no formato "
            "<repo>=<sha> (pode ser repetido)."
        ),
    )
    parser.add_argument(
        "--timestamp",
        default=None,
        help="Timestamp UTC determinístico opcional (YYYY-MM-DDTHH:MM:SSZ).",
    )
    parser.add_argument(
        "--expected-commit",
        action="append",
        default=[],
        metavar="REPO=SHA",
        help="SHA-1 hex esperado para um repositório (ex.: rafael-arkhe/arkhe-chain=<sha40>). Pode ser repetido.",
    )
    parser.add_argument(
        "--expected-chain-sha",
        default=None,
        help="SHA-1 hex esperado para rafael-arkhe/arkhe-chain (padrão: git rev-parse HEAD).",
    )
    parser.add_argument(
        "--expected-arkhe-sha",
        default=None,
        help="SHA-1 hex esperado para rafael-arkhe/arkhe (ou variável ARKHE_EXPECTED_COMMIT_SHA).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Diretório raiz do repositório git para resolver HEAD ao vivo.",
    )
    args = parser.parse_args(argv)

    expected_commits: dict[str, str] = {}
    parse_errors: list[str] = []
    for raw_spec in list(args.expected_commit) + list(args.expected_repo_sha):
        if "=" not in raw_spec:
            parse_errors.append(
                f"Formato inválido em --expected-commit/--expected-repo-sha {raw_spec!r}; esperado REPO=SHA"
            )
            continue
        repo_name, sha_val = raw_spec.split("=", 1)
        repo_key = repo_name.strip()
        sha_norm = sha_val.strip().lower()
        existing = expected_commits.get(repo_key)
        if existing is not None and existing != sha_norm:
            parse_errors.append(
                f"Commit esperado conflitante para '{repo_key}': {existing} != {sha_norm}"
            )
            continue
        expected_commits[repo_key] = sha_norm

    if args.expected_chain_sha:
        expected_commits[PRIMARY_REPOSITORY] = args.expected_chain_sha.strip().lower()
    elif PRIMARY_REPOSITORY not in expected_commits:
        live_head = resolve_git_head(args.repo_root)
        if live_head is not None:
            expected_commits[PRIMARY_REPOSITORY] = live_head

    arkhe_sha = args.expected_arkhe_sha or os.environ.get("ARKHE_EXPECTED_COMMIT_SHA")
    if arkhe_sha and EXTERNAL_REPOSITORY not in expected_commits:
        expected_commits[EXTERNAL_REPOSITORY] = arkhe_sha.strip().lower()

    if parse_errors:
        for err in parse_errors:
            print(f"ERRO: {err}", file=sys.stderr)
        return 1

    consolidated = consolidate_reports(
        args.audits_dir,
        generated_at_utc=args.timestamp,
        expected_commits=expected_commits if expected_commits else None,
        repo_root=args.repo_root,
        require_head_sha=args.require_head_sha,
    )
    markdown = render_markdown(consolidated)

    json_path = args.audits_dir / "consolidated_conformance_report.json"
    md_path = args.audits_dir / "consolidated_conformance_report.md"

    if args.write:
        args.audits_dir.mkdir(parents=True, exist_ok=True)
        json_path.write_text(
            json.dumps(consolidated, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        md_path.write_text(markdown, encoding="utf-8")

    exit_code = 0

    if consolidated["validation_errors"]:
        print("ERROS DE VALIDAÇÃO FAIL-CLOSED:", file=sys.stderr)
        for err in consolidated["validation_errors"]:
            print(f"  - {err}", file=sys.stderr)
        exit_code = 1

    if args.check:
        if not json_path.exists() or not md_path.exists():
            print(
                "ERRO: consolidated_conformance_report.{json,md} ausente(s) em --audits-dir.",
                file=sys.stderr,
            )
            exit_code = 1
        else:
            try:
                existing_json = json.loads(json_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                print(f"ERRO: consolidated_conformance_report.json inválido: {exc}", file=sys.stderr)
                exit_code = 1
            else:
                if _strip_volatile_timestamp(existing_json) != _strip_volatile_timestamp(consolidated):
                    print(
                        "ERRO: consolidated_conformance_report.json está desatualizado em relação aos relatórios de componente.",
                        file=sys.stderr,
                    )
                    exit_code = 1
            existing_md = md_path.read_text(encoding="utf-8")
            if existing_md != markdown:
                print(
                    "ERRO: consolidated_conformance_report.md está desatualizado em relação aos relatórios de componente.",
                    file=sys.stderr,
                )
                exit_code = 1

    summary = consolidated["summary"]
    print(
        f"Veredito consolidado: {consolidated['verdict']} "
        f"({summary['passed_invariants']}/{summary['total_invariants']} PASS, "
        f"bloqueadores Onda 1: {summary['release_blockers_passed']}/{summary['release_blockers_total']} PASS, "
        f"erros de validação: {summary['validation_errors_count']})"
    )

    if args.require_ready_for_hardware and consolidated["verdict"] != "READY_FOR_HARDWARE":
        print(
            f"GATE DE RELEASE DE HARDWARE BLOQUEADO: veredito={consolidated['verdict']} "
            f"(exige READY_FOR_HARDWARE com 26/26 PASS).",
            file=sys.stderr,
        )
        return 1

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
