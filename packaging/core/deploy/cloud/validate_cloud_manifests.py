#!/usr/bin/env python3
"""Validate managed cloud Kubernetes manifests and PostgreSQL RLS/append-only migration."""

from pathlib import Path
import sys

CLOUD_DIR = Path(__file__).resolve().parent

REQUIRED_MANIFESTS = [
    "kustomization.yaml",
    "deployment.yaml",
    "service.yaml",
    "hpa-pdb.yaml",
    "ingress-tls-waf.yaml",
    "networkpolicy.yaml",
    "postgres-ha.yaml",
    "monitoring.yaml",
]


def main() -> int:
    errors = []

    for name in REQUIRED_MANIFESTS:
        path = CLOUD_DIR / name
        if not path.is_file():
            errors.append(f"missing manifest: {name}")

    deployment = (CLOUD_DIR / "deployment.yaml").read_text(encoding="utf-8")
    for token in [
        "runAsNonRoot: true",
        "readOnlyRootFilesystem: true",
        "allowPrivilegeEscalation: false",
        "path: /health",
        "path: /readyz",
        "prometheus.io/scrape: \"true\"",
        "ARKHE_OIDC_CONFIG",
        "ARKHE_KMS_KEYRING",
        "ARKHE_RATE_LIMIT_CAPACITY",
        "ARKHE_STRIPE_WEBHOOK_SECRET",
    ]:
        if token not in deployment:
            errors.append(f"deployment.yaml missing required setting: {token}")

    ingress = (CLOUD_DIR / "ingress-tls-waf.yaml").read_text(encoding="utf-8")
    for token in [
        "TLSv1.3",
        "enable-modsecurity: \"true\"",
        "enable-owasp-core-rules: \"true\"",
        "/v1/verify",
        "/v1/billing/plans",
        "/v1/billing/portal",
        "/v1/billing/webhooks/stripe",
    ]:
        if token not in ingress:
            errors.append(f"ingress-tls-waf.yaml missing required setting: {token}")

    pg_ha = (CLOUD_DIR / "postgres-ha.yaml").read_text(encoding="utf-8")
    for token in ["instances: 3", "enableSuperuserAccess: false", "barmanObjectStore", "ScheduledBackup"]:
        if token not in pg_ha:
            errors.append(f"postgres-ha.yaml missing required setting: {token}")

    mon = (CLOUD_DIR / "monitoring.yaml").read_text(encoding="utf-8")
    for token in ["ServiceMonitor", "PrometheusRule", "ArkheVerifyHighLatencyP99", "oncall-sre"]:
        if token not in mon:
            errors.append(f"monitoring.yaml missing required setting: {token}")

    sql = (CLOUD_DIR / "migrations" / "001_cloud_billing_rls.sql").read_text(encoding="utf-8")
    for token in [
        "arkhe_assert_tenant()",
        "arkhe_reject_mutation()",
        "ENABLE ROW LEVEL SECURITY",
        "FORCE ROW LEVEL SECURITY",
        "BEFORE UPDATE OR DELETE",
        "billing_meter_events",
        "provenance_observations",
        "stripe_webhook_events",
        "stripe_invoices",
        "revoked_tokens",
    ]:
        if token not in sql:
            errors.append(f"001_cloud_billing_rls.sql missing required security invariant: {token}")

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(
        f"PASS cloud deployment validation: {len(REQUIRED_MANIFESTS)} manifests + "
        "FORCE RLS & append-only SQL migration verified"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
