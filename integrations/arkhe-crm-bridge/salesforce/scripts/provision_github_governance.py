"""Idempotently provision and audit GitHub governance for salesforce-arkhe-integration.

Configures or verifies:
  1. `main` branch protection (required PR review + `offline` and `sandbox` checks).
  2. GitHub Environments:
     - `validation-qa`
     - `integration-qa` (required reviewers + `main` deployment branch policy)
     - `production` (required reviewers + `main` deployment branch policy)
  3. Required secrets (`SF_JWT_KEY`, `SF_CLIENT_ID`, `SF_USERNAME`) and variable
     (`SF_INSTANCE_URL`) in all three environments.

Explicitly diagnoses HTTP 422 (repository plan lacks environment protection rules on
private repos) and HTTP 403 (insufficient token/admin permissions) without ever
weakening or bypassing protection rules.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

ENVIRONMENTS = ("validation-qa", "integration-qa", "production")
PROTECTED_ENVIRONMENTS = ("integration-qa", "production")
REQUIRED_SECRETS = ("SF_JWT_KEY", "SF_CLIENT_ID", "SF_USERNAME")
REQUIRED_VARS = ("SF_INSTANCE_URL",)
REQUIRED_STATUS_CHECKS = ("offline", "sandbox")


class GovernanceError(RuntimeError):
    """Structured error with explicit remediation for HTTP 422 / HTTP 403 failures."""


def diagnose_http_error(status: int, endpoint: str, body: str) -> str:
    if status == 422:
        return (
            f"HTTP 422 on {endpoint}: GitHub rejected environment protection rules. "
            "On private repositories, Required Reviewers and deployment branch policies "
            "require GitHub Team/Enterprise (or a public repository). Upgrade the repository "
            f"plan before re-running. Response: {body[:300]}"
        )
    if status == 403:
        return (
            f"HTTP 403 on {endpoint}: Token lacks repository administration permissions. "
            "Use a repository owner/admin token with Administration: Read & Write and "
            f"Environments: Read & Write scopes. Response: {body[:300]}"
        )
    return f"HTTP {status} on {endpoint}: {body[:300]}"


def make_github_requester(
    token: str,
) -> Callable[[str, str, dict[str, Any] | None], tuple[int, dict[str, Any]]]:
    def request(
        method: str, path: str, payload: dict[str, Any] | None = None
    ) -> tuple[int, dict[str, Any]]:
        url = f"https://api.github.com/{path.lstrip('/')}"
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            raise GovernanceError(diagnose_http_error(err.code, f"{method} {path}", raw)) from err

    return request


def provision_branch_protection(
    repo: str,
    requester: Callable[[str, str, dict[str, Any] | None], tuple[int, dict[str, Any]]],
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    payload = {
        "required_status_checks": {
            "strict": True,
            "contexts": list(REQUIRED_STATUS_CHECKS),
        },
        "enforce_admins": True,
        "required_pull_request_reviews": {
            "dismiss_stale_reviews": True,
            "require_code_owner_reviews": True,
            "required_approving_review_count": 1,
        },
        "restrictions": None,
    }
    if dry_run:
        return {
            "action": "PUT",
            "path": f"repos/{repo}/branches/main/protection",
            "payload": payload,
        }
    _, result = requester("PUT", f"repos/{repo}/branches/main/protection", payload)
    return result


def provision_environments(
    repo: str,
    reviewer_user_ids: list[int],
    requester: Callable[[str, str, dict[str, Any] | None], tuple[int, dict[str, Any]]],
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    if not reviewer_user_ids:
        raise GovernanceError(
            "At least one GitHub reviewer user ID is required for integration-qa and production."
        )
    results: dict[str, Any] = {}
    for env_name in ENVIRONMENTS:
        payload: dict[str, Any] = {}
        if env_name in PROTECTED_ENVIRONMENTS:
            payload = {
                "reviewers": [{"type": "User", "id": uid} for uid in reviewer_user_ids],
                "deployment_branch_policy": {
                    "protected_branches": True,
                    "custom_branch_policies": False,
                },
            }
        path = f"repos/{repo}/environments/{env_name}"
        if dry_run:
            results[env_name] = {"action": "PUT", "path": path, "payload": payload}
        else:
            _, resp = requester("PUT", path, payload)
            results[env_name] = resp
    return results


def audit_governance(
    repo: str,
    requester: Callable[[str, str, dict[str, Any] | None], tuple[int, dict[str, Any]]],
) -> dict[str, Any]:
    """Audit branch protection, environment reviewers, and required Salesforce secrets/vars."""
    findings: list[str] = []
    # 1. Check main branch protection
    _, branch = requester("GET", f"repos/{repo}/branches/main/protection", None)
    contexts = set(branch.get("required_status_checks", {}).get("contexts", []))
    missing_checks = set(REQUIRED_STATUS_CHECKS) - contexts
    if missing_checks:
        findings.append(
            f"main branch protection missing status checks: {', '.join(sorted(missing_checks))}"
        )
    if not branch.get("required_pull_request_reviews"):
        findings.append("main branch protection missing required pull request reviews")

    # 2. Check all 3 environments
    env_summary: dict[str, Any] = {}
    for env_name in ENVIRONMENTS:
        _, cfg = requester("GET", f"repos/{repo}/environments/{env_name}", None)
        rules = cfg.get("protection_rules", [])
        has_reviewers = any(
            r.get("type") == "required_reviewers" and r.get("reviewers") for r in rules
        )
        if env_name in PROTECTED_ENVIRONMENTS and not has_reviewers:
            findings.append(f"environment {env_name} lacks required_reviewers protection rule")

        _, secrets_resp = requester("GET", f"repos/{repo}/environments/{env_name}/secrets", None)
        secret_names = {s["name"] for s in secrets_resp.get("secrets", [])}
        missing_secrets = sorted(set(REQUIRED_SECRETS) - secret_names)
        if missing_secrets:
            findings.append(f"environment {env_name} missing secrets: {', '.join(missing_secrets)}")

        _, vars_resp = requester("GET", f"repos/{repo}/environments/{env_name}/variables", None)
        var_names = {v["name"] for v in vars_resp.get("variables", [])}
        missing_vars = sorted(set(REQUIRED_VARS) - var_names)
        if missing_vars:
            findings.append(f"environment {env_name} missing variables: {', '.join(missing_vars)}")

        env_summary[env_name] = {
            "required_reviewers": has_reviewers,
            "missing_secrets": missing_secrets,
            "missing_vars": missing_vars,
        }

    return {"repo": repo, "ok": not findings, "findings": findings, "environments": env_summary}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Provision or audit GitHub governance for salesforce-arkhe-integration."
    )
    parser.add_argument("--repo", default="rafael-arkhe/salesforce-arkhe-integration")
    parser.add_argument(
        "--reviewer-id",
        action="append",
        type=int,
        default=[],
        help="GitHub User ID for required reviewers",
    )
    parser.add_argument(
        "--verify-only", action="store_true", help="Audit governance without mutating"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Print planned API calls without executing"
    )
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token and not args.dry_run:
        raise SystemExit("GITHUB_TOKEN is required (with repo admin + environments permissions).")

    requester = make_github_requester(token)
    try:
        if args.verify_only:
            report = audit_governance(args.repo, requester)
            print(json.dumps(report, indent=2))
            if not report["ok"]:
                sys.exit(1)
            return
        bp = provision_branch_protection(args.repo, requester, dry_run=args.dry_run)
        envs = provision_environments(args.repo, args.reviewer_id, requester, dry_run=args.dry_run)
        print(
            json.dumps(
                {
                    "repo": args.repo,
                    "dry_run": args.dry_run,
                    "branch_protection": bp,
                    "environments": envs,
                },
                indent=2,
            )
        )
    except GovernanceError as err:
        print(f"ERROR: {err}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
