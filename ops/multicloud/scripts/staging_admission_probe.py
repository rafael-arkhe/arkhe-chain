#!/usr/bin/env python3
"""Staging Kubernetes admission probe harness for Sigstore Policy Controller.

Verifies fail-closed webhook configuration (failurePolicy=Fail) and executes
server-side admission probes confirming:
  1. Signed release image digest is ADMITTED.
  2. Unsigned image is REJECTED.
  3. Image signed by an unauthorized OIDC identity is REJECTED.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from strict_io import strict_json_load_object  # noqa: E402

DIGEST_RE = re.compile(r"^[^@\s]+@sha256:[a-f0-9]{64}$")
WEBHOOK_NAME_DEFAULT = "policy.sigstore.dev"


def validate_image_ref(ref: str, label: str) -> None:
    if not ref or "*" in ref or not DIGEST_RE.match(ref):
        raise ValueError(
            f"{label} must be an exact digest-pinned image ref without wildcards: {ref!r}"
        )


def build_probe_pod_manifest(name: str, namespace: str, image_ref: str) -> dict:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {"arkhe.io/admission-probe": "true"},
        },
        "spec": {
            "restartPolicy": "Never",
            "automountServiceAccountToken": False,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 65534,
                "runAsGroup": 65534,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "probe",
                    "image": image_ref,
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                }
            ],
        },
    }


def default_kubectl_runner(args: list[str], stdin_text: str | None = None) -> tuple[int, str, str]:
    proc = subprocess.run(
        ["kubectl", *args],
        input=stdin_text,
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def check_policy_controller_fail_closed(
    webhook_name: str,
    runner: Callable[[list[str], str | None], tuple[int, str, str]] = default_kubectl_runner,
) -> dict:
    rc, stdout, stderr = runner(
        ["get", "validatingwebhookconfiguration", webhook_name, "-o", "json"],
        None,
    )
    if rc != 0:
        raise RuntimeError(
            f"Sigstore Policy Controller webhook {webhook_name!r} unavailable (fail-closed): {stderr.strip()}"
        )
    config = strict_json_load_object(
        stdout,
        source=f"validatingwebhookconfiguration/{webhook_name}",
    )
    webhooks = config.get("webhooks") or []
    if not webhooks:
        raise RuntimeError(f"ValidatingWebhookConfiguration {webhook_name!r} defines no webhooks")
    non_fail = [w.get("name", "<unnamed>") for w in webhooks if w.get("failurePolicy") != "Fail"]
    if non_fail:
        raise RuntimeError(
            f"Sigstore Policy Controller webhooks must use failurePolicy=Fail; non-Fail webhooks: {non_fail}"
        )
    return {
        "webhook_configuration": webhook_name,
        "webhook_count": len(webhooks),
        "failure_policy": "Fail",
        "status": "PASS",
    }


def run_admission_probes(
    *,
    namespace: str,
    signed_image: str,
    unsigned_image: str,
    unauthorized_image: str,
    webhook_name: str = WEBHOOK_NAME_DEFAULT,
    runner: Callable[[list[str], str | None], tuple[int, str, str]] = default_kubectl_runner,
) -> dict:
    validate_image_ref(signed_image, "signed_image")
    validate_image_ref(unsigned_image, "unsigned_image")
    validate_image_ref(unauthorized_image, "unauthorized_image")
    if len({signed_image, unsigned_image, unauthorized_image}) != 3:
        raise ValueError("probe images must be three distinct digest-pinned references")

    webhook_check = check_policy_controller_fail_closed(webhook_name, runner=runner)

    probes = [
        ("signed_release_image", signed_image, True),
        ("unsigned_image", unsigned_image, False),
        ("unauthorized_identity_image", unauthorized_image, False),
    ]
    results = []
    all_passed = True

    for probe_name, image_ref, expect_admitted in probes:
        manifest = build_probe_pod_manifest(
            f"arkhe-probe-{probe_name.replace('_', '-')}", namespace, image_ref
        )
        rc, stdout, stderr = runner(
            ["apply", "--dry-run=server", "-f", "-"],
            json.dumps(manifest),
        )
        admitted = rc == 0
        passed = admitted == expect_admitted
        if not passed:
            all_passed = False
        results.append(
            {
                "probe": probe_name,
                "image": image_ref,
                "expected": "ADMITTED" if expect_admitted else "REJECTED",
                "observed": "ADMITTED" if admitted else "REJECTED",
                "passed": passed,
                "detail": (stdout if admitted else stderr).strip()[:512],
            }
        )

    report = {
        "schema": 1,
        "profile": "arkhe-k8s-staging-admission-probe@1",
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "namespace": namespace,
        "webhook_check": webhook_check,
        "probes": results,
        "all_passed": all_passed,
    }
    if not all_passed:
        raise RuntimeError(f"Staging admission probes failed: {json.dumps(report)}")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Kubernetes staging ClusterImagePolicy admission probes."
    )
    parser.add_argument("--namespace", default="arkhe-system")
    parser.add_argument("--signed-image", required=True)
    parser.add_argument("--unsigned-image", required=True)
    parser.add_argument("--unauthorized-image", required=True)
    parser.add_argument("--webhook-name", default=WEBHOOK_NAME_DEFAULT)
    parser.add_argument("--out", help="Optional path to write JSON evidence report")
    args = parser.parse_args(argv)

    report = run_admission_probes(
        namespace=args.namespace,
        signed_image=args.signed_image,
        unsigned_image=args.unsigned_image,
        unauthorized_image=args.unauthorized_image,
        webhook_name=args.webhook_name,
    )
    rendered = json.dumps(report, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(rendered + "\n")
    print(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())
