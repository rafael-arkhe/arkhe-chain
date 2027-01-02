#!/usr/bin/env python3
"""Consolidador fail-closed de conformidade assinada (keyless OIDC Sigstore) da arquitetura humanóide Arkhe.

Valida bundles Sigstore DSSE (Fulcio + Rekor + in-toto v1) emitidos via GitHub Actions OIDC
no repositório canônico `rafael-arkhe/arkhe-chain`:
  - `rafael-arkhe/arkhe-chain`   -> aae_conformance_report.sigstore.json (AAE-1..AAE-6)
                                 -> mgate_conformance_report.sigstore.json (MG-1..MG-7)
                                 -> perception_conformance_report.sigstore.json (PC-1..PC-6)
                                 -> containment_conformance_report.sigstore.json (CG-1..CG-7)
  - *(advisory cross-repo)*      -> `rafael-arkhe/arkhe`: proof_release_conformance_report.sigstore.json (PRV-1..PRV-3)
                                 -> `rafael-arkhe/quadratic-agi`: containment_secondary_conformance_report.sigstore.json (CG-3, CG-7)

Regras fail-closed:
  1. Relatórios estáticos não assinados e envelopes legados Ed25519 estáticos são SEMPRE
     rejeitados (`BLOCKED`, código de saída 1).
  2. Toda atestação primária deve ser um bundle Sigstore DSSE válido verificado contra a política OIDC
     (`oidc_policy.json`) que fixa emissor OIDC, repositório, URI de workflow, branch/tag e runner.
  3. Toda atestação primária deve conter registro válido no log de transparência Rekor dentro da janela
     de validade do certificado efêmero e respeitar o TTL máximo (`--max-age-seconds`).
  4. Todos os `commit_sha` (no certificado OIDC e no predicado) devem corresponder exatamente
     ao `HEAD` fixado de `rafael-arkhe/arkhe-chain` (via `--release-manifest`, `--require-head-sha`
     e/ou `--expected-repo-sha`).
  5. Quando `--require-hil-runner` estiver ativo, `PerceptionCore` (`PC-5`) deve ter sido
     executado em runner Jetson Orin HIL (`self-hosted` OIDC + `jetson-orin-hil` + TensorRT/GPU).
  6. O veredito só transita para `READY_FOR_HARDWARE` quando 26/26 invariantes e 5/5 bloqueadores
     de release (`MG-6`, `PC-3`, `PC-6`, `CG-3`, `CG-7`) registrarem `PASS` com modo `REAL_PIPELINE`
     e zero erros de validação. Atestações secundárias cross-repo são avaliadas em modo advisory
     (não bloqueante).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from conformance_attestation import (  # noqa: E402
    DEFAULT_MAX_ATTESTATION_AGE_SECONDS,
    HEX40_RE,
    OIDC_POLICY_SCHEMA_VERSION,
    load_oidc_policy,
    loads_strict_json,
    parse_utc_iso,
    verify_sigstore_conformance_bundle,
)

COMPONENT_SCHEMA_VERSION = "humanoid-conformance-report/v1"
CONSOLIDATED_SCHEMA_VERSION = "humanoid-consolidated-conformance-report/v3"
RELEASE_MANIFEST_SCHEMA_VERSION = "humanoid-release-manifest/v1"
SPEC_DOCUMENT_PATH = "docs/humanoid/architecture-spec-v1.md"
PRIMARY_REPOSITORY = "rafael-arkhe/arkhe-chain"
SECONDARY_REPOSITORY = "rafael-arkhe/quadratic-agi"
EXTERNAL_REPOSITORY = SECONDARY_REPOSITORY

VALID_STATUSES = frozenset({"PASS", "FAIL", "NOT_VERIFIED"})
VALID_VERIFICATION_MODES = frozenset({"REAL_PIPELINE", "SYNTHETIC_STUB"})
REAL_PIPELINE_REQUIRED_INVARIANTS = frozenset({"PC-5", "PC-4", "AAE-6"})

RELEASE_BLOCKERS: tuple[str, ...] = ("MG-6", "PC-3", "PC-6", "CG-3", "CG-7")

REQUIRED_REPOSITORIES: tuple[str, ...] = ("rafael-arkhe/arkhe-chain",)

# (arquivo_bundle_sigstore, componente, repositorio_esperado, invariantes)
COMPONENT_FILES: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "aae_conformance_report.sigstore.json",
        "AuthorizedActionExecutor",
        "rafael-arkhe/arkhe-chain",
        ("AAE-1", "AAE-2", "AAE-3", "AAE-4", "AAE-5", "AAE-6"),
    ),
    (
        "mgate_conformance_report.sigstore.json",
        "MetacognitiveGate",
        "rafael-arkhe/arkhe-chain",
        ("MG-1", "MG-2", "MG-3", "MG-4", "MG-5", "MG-6", "MG-7"),
    ),
    (
        "perception_conformance_report.sigstore.json",
        "PerceptionCore",
        "rafael-arkhe/arkhe-chain",
        ("PC-1", "PC-2", "PC-3", "PC-4", "PC-5", "PC-6"),
    ),
    (
        "containment_conformance_report.sigstore.json",
        "ContainmentGate",
        "rafael-arkhe/arkhe-chain",
        ("CG-1", "CG-2", "CG-3", "CG-4", "CG-5", "CG-6", "CG-7"),
    ),
)

# Atestações secundárias em modo advisory (não bloqueiam READY_FOR_HARDWARE).
SECONDARY_ATTESTATIONS: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "proof_release_conformance_report.sigstore.json",
        "ProofReleaseVerifier",
        "rafael-arkhe/arkhe",
        ("PRV-1", "PRV-2", "PRV-3"),
    ),
    (
        "containment_secondary_conformance_report.sigstore.json",
        "ContainmentGateSecondary",
        "rafael-arkhe/quadratic-agi",
        ("CG-3", "CG-7"),
    ),
)

ALL_EXPECTED_INVARIANTS: tuple[str, ...] = tuple(
    inv_id for _, _, _, ids in COMPONENT_FILES for inv_id in ids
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


def _load_release_manifest(path: Path) -> tuple[dict[str, str], list[str]]:
    if not path.exists():
        return {}, [f"Manifesto de release obrigatório ausente: {path}"]
    try:
        raw = loads_strict_json(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return {}, [f"Manifesto de release corrompido ({path}): {exc}"]

    if not isinstance(raw, dict):
        return {}, [f"Manifesto de release deve ser objeto JSON: {path}"]

    errors: list[str] = []
    if raw.get("schema_version") != RELEASE_MANIFEST_SCHEMA_VERSION:
        errors.append(
            f"schema_version inválido em {path.name}: esperado '{RELEASE_MANIFEST_SCHEMA_VERSION}', "
            f"encontrado {raw.get('schema_version')!r}"
        )

    repos_raw = raw.get("repositories")
    if not isinstance(repos_raw, dict):
        errors.append(f"Manifesto de release sem objeto 'repositories': {path}")
        return {}, errors

    expected_shas: dict[str, str] = {}
    for repo in REQUIRED_REPOSITORIES:
        sha = repos_raw.get(repo)
        if not isinstance(sha, str) or not HEX40_RE.match(sha.lower()):
            errors.append(
                f"Manifesto de release sem SHA-1 válido de 40 caracteres para '{repo}': {sha!r}"
            )
        else:
            expected_shas[repo] = sha.lower()

    for repo, sha in repos_raw.items():
        if repo in expected_shas:
            continue
        if isinstance(repo, str) and isinstance(sha, str) and HEX40_RE.match(sha.lower()):
            expected_shas[repo] = sha.lower()

    return expected_shas, errors


def _validate_component_payload(
    label: str,
    raw: dict[str, Any],
    expected_component: str,
    expected_repository: str,
    expected_ids: tuple[str, ...],
) -> list[str]:
    errors: list[str] = []

    if raw.get("schema_version") != COMPONENT_SCHEMA_VERSION:
        errors.append(
            f"{label}: schema_version inválido "
            f"(esperado '{COMPONENT_SCHEMA_VERSION}', encontrado {raw.get('schema_version')!r})"
        )

    if raw.get("report_type") != "component_conformance_audit":
        errors.append(f"{label}: report_type deve ser 'component_conformance_audit'")

    target = raw.get("target")
    if not isinstance(target, dict):
        errors.append(f"{label}: campo 'target' ausente ou inválido")
    else:
        repo = target.get("repository")
        commit_sha = target.get("commit_sha")
        if repo != expected_repository:
            errors.append(
                f"{label}: target.repository esperado '{expected_repository}', encontrado {repo!r}"
            )
        if not isinstance(commit_sha, str) or not HEX40_RE.match(commit_sha):
            errors.append(
                f"{label}: target.commit_sha inválido ({commit_sha!r}); esperado SHA-1 hex de 40 caracteres"
            )
        comp = target.get("component")
        if comp != expected_component:
            errors.append(
                f"{label}: target.component esperado '{expected_component}', encontrado {comp!r}"
            )

    invariants = raw.get("invariants")
    if not isinstance(invariants, list):
        errors.append(f"{label}: campo 'invariants' deve ser uma lista")
        return errors

    seen_ids: dict[str, dict[str, Any]] = {}
    for entry in invariants:
        if not isinstance(entry, dict):
            errors.append(f"{label}: entrada de invariante não é objeto")
            continue
        inv_id = entry.get("id")
        status = entry.get("status")
        if not isinstance(inv_id, str) or not inv_id:
            errors.append(f"{label}: invariante sem campo 'id' válido")
            continue
        if inv_id in seen_ids:
            errors.append(f"{label}: invariante duplicada '{inv_id}'")
            continue
        if status not in VALID_STATUSES:
            errors.append(f"{label}: status inválido para {inv_id}: {status!r}")
            continue
        if not isinstance(entry.get("title"), str) or not entry["title"].strip():
            errors.append(f"{label}: {inv_id} sem campo 'title'")
        if not isinstance(entry.get("requirement"), str) or not entry["requirement"].strip():
            errors.append(f"{label}: {inv_id} sem campo 'requirement'")
        verification_mode = entry.get("verification_mode")
        if verification_mode not in VALID_VERIFICATION_MODES:
            errors.append(
                f"{label}: {inv_id} com verification_mode ausente ou inválido "
                f"({verification_mode!r}); esperado 'REAL_PIPELINE' ou 'SYNTHETIC_STUB'"
            )
        elif (
            status == "PASS"
            and verification_mode == "SYNTHETIC_STUB"
            and inv_id in REAL_PIPELINE_REQUIRED_INVARIANTS
        ):
            errors.append(
                f"{label}: {inv_id} registrou PASS com verification_mode='SYNTHETIC_STUB'; "
                f"invariante sensível a latência exige 'REAL_PIPELINE'"
            )
        seen_ids[inv_id] = entry

    expected_set = set(expected_ids)
    seen_set = set(seen_ids.keys())
    missing = sorted(expected_set - seen_set)
    unexpected = sorted(seen_set - expected_set)
    if missing:
        errors.append(f"{label}: invariantes obrigatórias ausentes: {', '.join(missing)}")
    if unexpected:
        errors.append(f"{label}: invariantes inesperadas: {', '.join(unexpected)}")

    return errors


def _validate_sigstore_bundle_file(
    file_path: Path,
    *,
    expected_component: str,
    expected_repository: str,
    expected_ids: tuple[str, ...],
    oidc_policy: dict[str, Any],
    expected_repo_shas: dict[str, str],
    max_age_seconds: int,
    now_utc: datetime,
    require_hil: bool = False,
) -> tuple[dict[str, Any] | None, dict[str, Any], list[str]]:
    if not file_path.exists():
        # Detecta tentativa de fornecer relatório não assinado ou envelope legado Ed25519
        legacy_unsigned = file_path.parent / file_path.name.replace(".sigstore.json", ".json")
        legacy_ed25519 = file_path.parent / file_path.name.replace(
            ".sigstore.json", ".attestation.json"
        )
        if legacy_ed25519.exists():
            return (
                None,
                {},
                [
                    f"Bundle OIDC Sigstore ausente ({file_path.name}); envelope legado estático "
                    f"Ed25519 ({legacy_ed25519.name}) é rejeitado em modo fail-closed"
                ],
            )
        if legacy_unsigned.exists():
            return (
                None,
                {},
                [
                    f"Bundle OIDC Sigstore ausente ({file_path.name}); relatório estático não assinado "
                    f"({legacy_unsigned.name}) é rejeitado em modo fail-closed"
                ],
            )
        return None, {}, [f"Bundle OIDC Sigstore obrigatório ausente: {file_path.name}"]

    try:
        bundle = loads_strict_json(file_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return None, {}, [f"Bundle Sigstore corrompido ou JSON inválido em {file_path.name}: {exc}"]

    if not isinstance(bundle, dict):
        return None, {}, [f"Raiz JSON deve ser objeto em {file_path.name}"]

    predicate, provenance, verify_errors = verify_sigstore_conformance_bundle(
        bundle,
        oidc_policy,
        expected_repository=expected_repository,
        expected_component=expected_component,
        max_age_seconds=max_age_seconds,
        now_utc=now_utc,
        require_hil_runner=require_hil,
    )
    errors = [f"{file_path.name}: {err}" for err in verify_errors]

    if isinstance(predicate, dict):
        errors.extend(
            _validate_component_payload(
                file_path.name,
                predicate,
                expected_component,
                expected_repository,
                expected_ids,
            )
        )
    else:
        predicate = None

    commit_sha = provenance.get("source_repository_digest") or (
        (predicate.get("target") or {}).get("commit_sha") if isinstance(predicate, dict) else None
    )
    manifest_sha = expected_repo_shas.get(expected_repository)
    if manifest_sha and commit_sha != manifest_sha:
        errors.append(
            f"{file_path.name}: commit_sha ({commit_sha!r}) diverge do HEAD do manifesto de release "
            f"para '{expected_repository}' ({manifest_sha!r}); possível replay de commit antigo"
        )

    if require_hil:
        runner_env = (
            (predicate.get("runner_environment") or {}) if isinstance(predicate, dict) else {}
        )
        hw_profile = runner_env.get("hardware_profile")
        hil_verified = runner_env.get("hil_verified")
        vision_backend = (
            predicate.get("vision_backend") if isinstance(predicate, dict) else None
        ) or runner_env.get("vision_backend")
        hw_accel = predicate.get("hardware_accelerated") if isinstance(predicate, dict) else False
        if hw_profile != "jetson-orin-hil" or hil_verified is not True or hw_accel is not True:
            errors.append(
                f"{file_path.name}: gate HIL exige execução verificada em 'jetson-orin-hil' "
                f"com TensorRT/GPU ativo (encontrado hardware_profile={hw_profile!r}, "
                f"hil_verified={hil_verified!r}, hardware_accelerated={hw_accel!r}, "
                f"vision_backend={vision_backend!r})"
            )

    return predicate, provenance, errors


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


def consolidate_reports(
    audits_dir: Path,
    *,
    oidc_policy_path: Path | None = None,
    release_manifest_path: Path | None = None,
    max_age_seconds: int = DEFAULT_MAX_ATTESTATION_AGE_SECONDS,
    require_hil_runner: bool = False,
    generated_at_utc: str | None = None,
    expected_commits: Mapping[str, str] | None = None,
    expected_repo_shas: Mapping[str, str] | None = None,
    repo_root: Path | None = None,
    require_head_sha: bool = False,
    head_sha: str | None = None,
    primary_repository: str = PRIMARY_REPOSITORY,
) -> dict[str, Any]:
    now_dt = parse_utc_iso(generated_at_utc) if generated_at_utc else datetime.now(UTC)
    timestamp = generated_at_utc or now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    policy_file = oidc_policy_path or (audits_dir / "oidc_policy.json")
    manifest_file = release_manifest_path or (audits_dir / "release_manifest.json")

    validation_errors: list[str] = []
    oidc_policy, policy_errors = load_oidc_policy(policy_file)
    validation_errors.extend(policy_errors)

    manifest_shas: dict[str, str] = {}
    manifest_missing = False
    if release_manifest_path is not None or manifest_file.exists():
        manifest_shas, manifest_errors = _load_release_manifest(manifest_file)
        validation_errors.extend(manifest_errors)
    else:
        manifest_missing = True

    resolved_expected_shas: dict[str, str] = dict(manifest_shas)
    for source in (expected_commits, expected_repo_shas):
        if source is None:
            continue
        for repo, sha in source.items():
            normalized = sha.strip().lower() if isinstance(sha, str) else ""
            if not isinstance(repo, str) or not repo.strip() or not HEX40_RE.match(normalized):
                validation_errors.append(
                    f"Commit esperado inválido para repositório {repo!r}: {sha!r} "
                    f"(esperado SHA-1 hex de 40 caracteres)"
                )
            else:
                repo_name = repo.strip()
                existing_sha = resolved_expected_shas.get(repo_name)
                if existing_sha is not None and existing_sha != normalized:
                    validation_errors.append(
                        f"Commit esperado conflitante para repositório '{repo_name}': "
                        f"release_manifest={existing_sha} != --expected-repo-sha={normalized}"
                    )
                resolved_expected_shas[repo_name] = normalized

    if require_head_sha:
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
            try:
                resolved_head = _resolve_git_head_sha(repo_root)
            except RuntimeError as exc:
                validation_errors.append(f"Erro de frescor HEAD para '{primary_repository}': {exc}")

        if resolved_head is not None:
            pinned = resolved_expected_shas.get(primary_repository)
            if pinned is not None and pinned != resolved_head:
                validation_errors.append(
                    f"Erro de frescor HEAD para '{primary_repository}': "
                    f"commit fixado ({pinned}) diverge de git HEAD ({resolved_head})"
                )
            resolved_expected_shas[primary_repository] = resolved_head

    if manifest_missing and any(
        repo not in resolved_expected_shas for repo in REQUIRED_REPOSITORIES
    ):
        validation_errors.append(f"Manifesto de release obrigatório ausente: {manifest_file}")

    audited_commits: dict[str, str] = {}
    component_summaries: list[dict[str, Any]] = []
    invariant_matrix: list[dict[str, Any]] = []
    invariants_by_id: dict[str, dict[str, Any]] = {}
    secondary_summaries: list[dict[str, Any]] = []

    for filename, expected_component, expected_repo, expected_ids in COMPONENT_FILES:
        file_path = audits_dir / filename
        report, provenance, errors = _validate_sigstore_bundle_file(
            file_path,
            expected_component=expected_component,
            expected_repository=expected_repo,
            expected_ids=expected_ids,
            oidc_policy=oidc_policy,
            expected_repo_shas=resolved_expected_shas,
            max_age_seconds=max_age_seconds,
            now_utc=now_dt,
            require_hil=require_hil_runner and expected_component == "PerceptionCore",
        )
        validation_errors.extend(errors)

        if report is None:
            component_summaries.append(
                {
                    "file": filename,
                    "component": expected_component,
                    "repository": expected_repo,
                    "commit_sha": None,
                    "oidc_issuer": provenance.get("oidc_issuer"),
                    "workflow_uri": provenance.get("workflow_uri"),
                    "signature_verified": False,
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
                    "title": "Bundle Sigstore ausente, não assinado ou inválido",
                    "status": "FAIL",
                    "verification_mode": "UNKNOWN",
                    "is_release_blocker": inv_id in RELEASE_BLOCKERS,
                    "wave": 1 if inv_id in RELEASE_BLOCKERS else 2,
                    "source_report": filename,
                }
                invariant_matrix.append(item)
                invariants_by_id[inv_id] = item
            continue

        commit_sha = provenance.get("source_repository_digest") or (report.get("target") or {}).get(
            "commit_sha"
        )
        if isinstance(commit_sha, str) and HEX40_RE.match(commit_sha):
            previous_sha = audited_commits.get(expected_repo)
            if previous_sha is not None and previous_sha != commit_sha:
                validation_errors.append(
                    f"Commit divergente para repositório '{expected_repo}': "
                    f"{previous_sha} != {commit_sha} (em {filename})"
                )
            else:
                audited_commits[expected_repo] = commit_sha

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
                verification_mode = raw_mode if raw_mode in VALID_VERIFICATION_MODES else "UNKNOWN"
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

        runner_env = report.get("runner_environment") or {}
        component_summaries.append(
            {
                "file": filename,
                "component": expected_component,
                "repository": expected_repo,
                "commit_sha": commit_sha,
                "oidc_issuer": provenance.get("oidc_issuer"),
                "workflow_uri": provenance.get("workflow_uri"),
                "oidc_runner_environment": provenance.get("runner_environment"),
                "tlog_log_index": provenance.get("tlog_log_index"),
                "integrated_time_utc": provenance.get("integrated_time_utc"),
                "generated_at_utc": report.get("generated_at_utc"),
                "hardware_profile": runner_env.get("hardware_profile"),
                "signature_verified": not errors,
                "overall_status": (
                    "PASS" if pass_count == len(expected_ids) and not errors else "FAIL"
                ),
                "pass_count": pass_count,
                "fail_count": fail_count,
                "not_verified_count": nv_count,
                "total_count": len(expected_ids),
            }
        )

    # Verifica atestações secundárias cross-repo em modo advisory (não bloqueia READY_FOR_HARDWARE)
    secondary_all_pass = True
    for filename, expected_component, expected_repo, expected_ids in SECONDARY_ATTESTATIONS:
        file_path = audits_dir / filename
        if not file_path.exists():
            secondary_summaries.append(
                {
                    "file": filename,
                    "component": expected_component,
                    "repository": expected_repo,
                    "commit_sha": None,
                    "oidc_issuer": None,
                    "workflow_uri": None,
                    "signature_verified": False,
                    "advisory": True,
                    "overall_status": "ADVISORY_NOT_PRESENT",
                }
            )
            continue

        report, provenance, errors = _validate_sigstore_bundle_file(
            file_path,
            expected_component=expected_component,
            expected_repository=expected_repo,
            expected_ids=expected_ids,
            oidc_policy=oidc_policy,
            expected_repo_shas=resolved_expected_shas,
            max_age_seconds=max_age_seconds,
            now_utc=now_dt,
            require_hil=False,
        )

        if report is None:
            secondary_all_pass = False
            secondary_summaries.append(
                {
                    "file": filename,
                    "component": expected_component,
                    "repository": expected_repo,
                    "commit_sha": None,
                    "oidc_issuer": provenance.get("oidc_issuer"),
                    "workflow_uri": provenance.get("workflow_uri"),
                    "signature_verified": False,
                    "advisory": True,
                    "overall_status": "FAIL",
                    "advisory_errors": errors,
                }
            )
            continue

        commit_sha = provenance.get("source_repository_digest") or (report.get("target") or {}).get(
            "commit_sha"
        )
        if isinstance(commit_sha, str) and HEX40_RE.match(commit_sha) and not errors:
            audited_commits[expected_repo] = commit_sha

        by_id = {
            entry["id"]: entry
            for entry in report.get("invariants", [])
            if isinstance(entry, dict) and isinstance(entry.get("id"), str)
        }
        sec_pass = sum(
            1
            for inv_id in expected_ids
            if (by_id.get(inv_id) or {}).get("status") == "PASS"
            and (by_id.get(inv_id) or {}).get("verification_mode") == "REAL_PIPELINE"
        )
        sec_ok = sec_pass == len(expected_ids) and not errors
        if not sec_ok:
            secondary_all_pass = False
        secondary_summaries.append(
            {
                "file": filename,
                "component": expected_component,
                "repository": expected_repo,
                "commit_sha": commit_sha,
                "oidc_issuer": provenance.get("oidc_issuer"),
                "workflow_uri": provenance.get("workflow_uri"),
                "tlog_log_index": provenance.get("tlog_log_index"),
                "integrated_time_utc": provenance.get("integrated_time_utc"),
                "generated_at_utc": report.get("generated_at_utc"),
                "signature_verified": not errors,
                "advisory": True,
                "overall_status": "PASS" if sec_ok else "FAIL",
                "pass_count": sec_pass,
                "total_count": len(expected_ids),
                "advisory_errors": errors,
            }
        )

    for required_repo in REQUIRED_REPOSITORIES:
        if required_repo not in audited_commits:
            validation_errors.append(
                f"Repositório obrigatório sem atestação OIDC Sigstore verificada: '{required_repo}'"
            )

    advisory_repos = {repo for _, _, repo, _ in SECONDARY_ATTESTATIONS}
    for expected_repo, expected_sha in sorted(resolved_expected_shas.items()):
        if (
            expected_repo not in audited_commits
            and expected_repo not in REQUIRED_REPOSITORIES
            and expected_repo not in advisory_repos
        ):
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
        item["id"] for item in invariant_matrix if item["wave"] == 2 and item["status"] != "PASS"
    ]

    synthetic_stub_invariants = [
        item["id"] for item in invariant_matrix if item["verification_mode"] == "SYNTHETIC_STUB"
    ]
    real_pipeline_invariants = sum(
        1 for item in invariant_matrix if item["verification_mode"] == "REAL_PIPELINE"
    )
    all_real_pipeline = real_pipeline_invariants == total_invariants

    # Transição estritamente fail-closed para READY_FOR_HARDWARE
    if (
        not validation_errors
        and passed_invariants == total_invariants
        and not failing_blockers
        and all_real_pipeline
        and all(repo in audited_commits for repo in REQUIRED_REPOSITORIES)
    ):
        verdict = "READY_FOR_HARDWARE"
    else:
        verdict = "BLOCKED"

    return {
        "schema_version": CONSOLIDATED_SCHEMA_VERSION,
        "spec_document": SPEC_DOCUMENT_PATH,
        "generated_at_utc": timestamp,
        "verdict": verdict,
        "fail_closed": True,
        "attestation_policy": {
            "mode": "keyless-oidc-sigstore-dsse",
            "policy_schema_version": OIDC_POLICY_SCHEMA_VERSION,
            "oidc_issuer": oidc_policy.get(
                "oidc_issuer", "https://token.actions.githubusercontent.com"
            ),
            "max_age_seconds": max_age_seconds,
            "require_hil_runner": require_hil_runner,
            "unsigned_reports_rejected": True,
            "legacy_static_ed25519_rejected": True,
            "secondary_attestations_advisory": True,
        },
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
            "secondary_attestations_passed": secondary_all_pass,
            "validation_errors_count": len(validation_errors),
        },
        "expected_commits": dict(sorted(resolved_expected_shas.items())),
        "audited_commits": dict(sorted(audited_commits.items())),
        "validation_errors": validation_errors,
        "components": component_summaries,
        "secondary_attestations": secondary_summaries,
        "invariants": invariant_matrix,
    }


def render_markdown(consolidated: dict[str, Any]) -> str:
    summary = consolidated["summary"]
    verdict = consolidated["verdict"]
    policy = consolidated["attestation_policy"]
    lines: list[str] = [
        "# Relatório Consolidado de Conformidade Keyless OIDC Sigstore — Arquitetura Humanóide Arkhe",
        "",
        f"- **Veredito consolidado**: `{verdict}`",
        f"- **Especificação canônica**: `{consolidated['spec_document']}`",
        f"- **Esquema**: `{consolidated['schema_version']}`",
        f"- **Política criptográfica**: `{policy['mode']}` (emissor: `{policy['oidc_issuer']}`, TTL máx.: `{policy['max_age_seconds']}s`, HIL obrigatório: `{policy['require_hil_runner']}`)",
        f"- **Conformidade completa**: `{summary['passed_invariants']}/{summary['total_invariants']}` invariantes `PASS`",
        f"- **Bloqueadores de release (Onda 1)**: `{summary['release_blockers_passed']}/{summary['release_blockers_total']}` `PASS` "
        f"(`{', '.join(RELEASE_BLOCKERS)}`)",
        f"- **Invariantes restantes (Onda 2)**: `{summary['wave2_remaining_count']}`",
        f"- **Erros de validação/assinatura**: `{summary['validation_errors_count']}`",
        "",
        "## Commits verificados",
        "",
        "| Repositório | Commit SHA |",
        "|---|---|",
    ]
    if consolidated["audited_commits"]:
        for repo, sha in consolidated["audited_commits"].items():
            lines.append(f"| `{repo}` | `{sha}` |")
    else:
        lines.append("| *(nenhum commit verificado)* | `N/A` |")

    if consolidated["validation_errors"]:
        lines.extend(["", "## Erros de validação fail-closed", ""])
        for err in consolidated["validation_errors"]:
            lines.append(f"- {err}")

    lines.extend(
        [
            "",
            "## Resumo por subsistema (`rafael-arkhe/arkhe-chain`)",
            "",
            "| Subsistema | Bundle Sigstore | Perfil HW | OIDC/Sigstore | PASS | FAIL | Status |",
            "|---|---|---|---|---:|---:|---|",
        ]
    )
    for comp in consolidated["components"]:
        hw = comp.get("hardware_profile") or "N/A"
        sig_ok = "VÁLIDA" if comp.get("signature_verified") else "INVÁLIDA"
        lines.append(
            f"| `{comp['component']}` | `{comp['file']}` | `{hw}` | `{sig_ok}` | "
            f"{comp['pass_count']} | {comp['fail_count']} | `{comp['overall_status']}` |"
        )

    lines.extend(
        [
            "",
            "## Atestações secundárias cross-repo (advisory / não bloqueantes)",
            "",
            "| Componente | Repositório | Workflow OIDC | OIDC/Sigstore | Status |",
            "|---|---|---|---|---|",
        ]
    )
    for sec in consolidated.get("secondary_attestations", []):
        if sec.get("overall_status") == "ADVISORY_NOT_PRESENT":
            sig_ok = "N/A"
        else:
            sig_ok = "VÁLIDA" if sec.get("signature_verified") else "INVÁLIDA"
        wf = sec.get("workflow_uri") or "N/A"
        lines.append(
            f"| `{sec['component']}` | `{sec['repository']}` | `{wf}` | `{sig_ok}` | `{sec['overall_status']}` |"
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
        description="Consolidador fail-closed de conformidade keyless OIDC Sigstore da arquitetura humanóide Arkhe."
    )
    parser.add_argument(
        "--audits-dir",
        type=Path,
        default=Path("audits/humanoid"),
        help="Diretório contendo os bundles Sigstore DSSE (*.sigstore.json).",
    )
    parser.add_argument(
        "--oidc-policy",
        type=Path,
        default=None,
        help="Caminho para oidc_policy.json (padrão: <audits-dir>/oidc_policy.json).",
    )
    parser.add_argument(
        "--release-manifest",
        type=Path,
        default=None,
        help="Caminho para release_manifest.json com HEAD SHA de rafael-arkhe/arkhe-chain.",
    )
    parser.add_argument(
        "--max-age-seconds",
        type=int,
        default=DEFAULT_MAX_ATTESTATION_AGE_SECONDS,
        help="Idade máxima (TTL) em segundos para cada atestação Sigstore.",
    )
    parser.add_argument(
        "--require-hil-runner",
        action="store_true",
        help="Exige que PerceptionCore (PC-5) tenha sido executado em runner Jetson Orin HIL.",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="Grava consolidated_conformance_report.{json,md} em --audits-dir.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Valida que consolidated_conformance_report.{json,md} existentes correspondem às atestações.",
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
        "--expected-quadratic-sha",
        default=None,
        help="SHA-1 hex esperado para rafael-arkhe/quadratic-agi (ou variável QUADRATIC_AGI_EXPECTED_COMMIT_SHA).",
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

    quadratic_sha = args.expected_quadratic_sha or os.environ.get(
        "QUADRATIC_AGI_EXPECTED_COMMIT_SHA"
    )
    if quadratic_sha and SECONDARY_REPOSITORY not in expected_commits:
        expected_commits[SECONDARY_REPOSITORY] = quadratic_sha.strip().lower()

    if parse_errors:
        for err in parse_errors:
            print(f"ERRO: {err}", file=sys.stderr)
        return 1

    consolidated = consolidate_reports(
        args.audits_dir,
        oidc_policy_path=args.oidc_policy,
        release_manifest_path=args.release_manifest,
        max_age_seconds=args.max_age_seconds,
        require_hil_runner=args.require_hil_runner,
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
            json.dumps(consolidated, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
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
                existing_json = loads_strict_json(json_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                print(
                    f"ERRO: consolidated_conformance_report.json inválido: {exc}",
                    file=sys.stderr,
                )
                exit_code = 1
            else:
                if _strip_volatile_timestamp(existing_json) != _strip_volatile_timestamp(
                    consolidated
                ):
                    print(
                        "ERRO: consolidated_conformance_report.json está desatualizado em relação às atestações.",
                        file=sys.stderr,
                    )
                    exit_code = 1
            existing_md = md_path.read_text(encoding="utf-8")
            if existing_md != markdown:
                print(
                    "ERRO: consolidated_conformance_report.md está desatualizado em relação às atestações.",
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
            f"(exige READY_FOR_HARDWARE com 26/26 PASS e bundles OIDC Sigstore válidos em {PRIMARY_REPOSITORY}).",
            file=sys.stderr,
        )
        return 1

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
