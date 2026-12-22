"""Fail closed if manual approval, exact-commit QA validation, or production release ledger cannot be established."""

import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
RELEASE_EVIDENCE_VERIFIER = REPO_ROOT / "scripts" / "verify_release_evidence.py"


def verify_production_release_evidence(
    *,
    repo_root: Path = REPO_ROOT,
    ledger_dir: Path | None = None,
    tag: str | None = None,
) -> None:
    """Fail closed unless `evidence/release-ledger/` approves `commercial_ga`."""
    verifier = repo_root / "scripts" / "verify_release_evidence.py"
    if not verifier.is_file():
        raise SystemExit(
            f"Production promotion blocked (commercial_ga): missing verifier at {verifier}"
        )

    cmd = [
        sys.executable,
        str(verifier),
        "--evaluate-release-train",
        "--tier",
        "commercial_ga",
        "--root",
        str(repo_root),
    ]
    resolved_ledger = ledger_dir
    if resolved_ledger is None:
        env_ledger = os.environ.get("ARKHE_RELEASE_LEDGER_DIR", "").strip()
        if env_ledger:
            resolved_ledger = Path(env_ledger)
    if resolved_ledger is not None:
        cmd.extend(["--ledger-dir", str(resolved_ledger)])

    effective_tag = (tag or os.environ.get("GITHUB_REF_NAME", "")).strip()
    if effective_tag:
        cmd.extend(["--tag", effective_tag])

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise SystemExit(
            "Production promotion blocked: release evidence ledger did not approve "
            f"commercial_ga (exit {proc.returncode}): {detail}"
        )


def get(path):
    request = urllib.request.Request(
        "https://api.github.com/" + path,
        headers={
            "Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def main():
    repo = os.environ["GITHUB_REPOSITORY"]
    sha = os.environ["GITHUB_SHA"]
    environment = os.environ["TARGET_ENVIRONMENT"]
    if environment == "production":
        verify_production_release_evidence()
    config = get(f"repos/{repo}/environments/{environment}")
    if not any(
        rule.get("type") == "required_reviewers" and rule.get("reviewers")
        for rule in config.get("protection_rules", [])
    ):
        raise SystemExit("Target environment must have required reviewers configured in GitHub")
    protection = get(f"repos/{repo}/branches/main/protection")
    contexts = set(protection.get("required_status_checks", {}).get("contexts", []))
    if not {"offline", "sandbox"}.issubset(contexts) or not protection.get(
        "required_pull_request_reviews"
    ):
        raise SystemExit(
            "Branch protection on main must require PR reviews and offline/sandbox status checks"
        )
    runs = get(
        f"repos/{repo}/actions/workflows/salesforce-crm-bridge.yml/runs?head_sha={sha}&event=push&status=success&per_page=30"
    )
    for run in runs.get("workflow_runs", []):
        if run.get("head_branch") != "main" or run.get("head_sha") != sha:
            continue
        jobs = get(f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100")
        if any(
            job.get("name") == "sandbox" and job.get("conclusion") == "success"
            for job in jobs.get("jobs", [])
        ):
            print("Manual environment approval and exact-commit QA CI verified")
            return
    raise SystemExit("No successful main-branch QA sandbox job for this exact commit")


if __name__ == "__main__":
    main()
