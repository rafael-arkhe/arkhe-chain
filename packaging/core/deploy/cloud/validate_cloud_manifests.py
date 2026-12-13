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
    "billing-deployment.yaml",
    "billing-service.yaml",
    "billing-hpa-pdb.yaml",
    "billing-networkpolicy.yaml",
    "ingress-tls-waf.yaml",
    "networkpolicy.yaml",
    "postgres-ha.yaml",
    "monitoring.yaml",
]


def parse_ingress_routes(ingress_text: str) -> dict[str, tuple[str, str]]:
    """Extract (path -> (pathType, service_name)) pairs from ingress-tls-waf.yaml."""
    routes: dict[str, tuple[str, str]] = {}
    current_path = None
    current_type = None
    in_service = False
    for raw_line in ingress_text.splitlines():
        line = raw_line.strip()
        if line.startswith("- path:"):
            current_path = line.split(":", 1)[1].strip()
            current_type = None
            in_service = False
        elif line.startswith("pathType:") and current_path is not None:
            current_type = line.split(":", 1)[1].strip()
        elif line == "service:":
            in_service = True
        elif in_service and line.startswith("name:") and current_path is not None:
            svc = line.split(":", 1)[1].strip()
            routes[current_path] = (current_type or "", svc)
            in_service = False
    return routes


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
        "ARKHE_ENFORCE_BILLING_STATUS",
    ]:
        if token not in deployment:
            errors.append(f"deployment.yaml missing required setting: {token}")

    for forbidden in [
        "ARKHE_STRIPE_SECRET_KEY",
        "ARKHE_STRIPE_ACCOUNT_ID",
        "ARKHE_STRIPE_WEBHOOK_SECRET",
        "ARKHE_STRIPE_PRICE_STARTER",
        "ARKHE_STRIPE_PRICE_PRO",
        "ARKHE_STRIPE_PRICE_ENTERPRISE",
        "arkhe-stripe-billing",
    ]:
        if forbidden in deployment:
            errors.append(
                f"deployment.yaml (arkhe-verify-api) must not mount Stripe secret/env: {forbidden}"
            )

    netpol = (CLOUD_DIR / "networkpolicy.yaml").read_text(encoding="utf-8")
    if "port: 443" in netpol:
        errors.append("networkpolicy.yaml (arkhe-verify-api) must not allow port 443 egress")

    billing_deploy = (CLOUD_DIR / "billing-deployment.yaml").read_text(encoding="utf-8")
    for token in [
        "name: arkhe-billing-api",
        "runAsNonRoot: true",
        "readOnlyRootFilesystem: true",
        "allowPrivilegeEscalation: false",
        "path: /health",
        "path: /readyz",
        "prometheus.io/scrape: \"true\"",
        "ARKHE_OIDC_CONFIG",
        "ARKHE_KMS_KEYRING",
        "ARKHE_STRIPE_SECRET_KEY",
        "ARKHE_STRIPE_ACCOUNT_ID",
        "ARKHE_STRIPE_WEBHOOK_SECRET",
        "ARKHE_STRIPE_PRICE_STARTER",
        "ARKHE_STRIPE_PRICE_PRO",
        "ARKHE_STRIPE_PRICE_ENTERPRISE",
        "ARKHE_BILLING_ALLOWED_ORIGINS",
    ]:
        if token not in billing_deploy:
            errors.append(f"billing-deployment.yaml missing required setting: {token}")

    billing_netpol = (CLOUD_DIR / "billing-networkpolicy.yaml").read_text(encoding="utf-8")
    for token in ["app: arkhe-billing-api", "port: 5432", "port: 443"]:
        if token not in billing_netpol:
            errors.append(f"billing-networkpolicy.yaml missing required setting: {token}")

    ingress = (CLOUD_DIR / "ingress-tls-waf.yaml").read_text(encoding="utf-8")
    for token in [
        "TLSv1.3",
        "enable-modsecurity: \"true\"",
        "enable-owasp-core-rules: \"true\"",
        "/v1/verify",
        "/v1/billing",
    ]:
        if token not in ingress:
            errors.append(f"ingress-tls-waf.yaml missing required setting: {token}")

    routes = parse_ingress_routes(ingress)
    if routes.get("/v1/verify") != ("Exact", "arkhe-verify-api"):
        errors.append(
            f"ingress-tls-waf.yaml must route /v1/verify (Exact) to arkhe-verify-api, got {routes.get('/v1/verify')}"
        )
    if routes.get("/v1/billing") != ("Prefix", "arkhe-billing-api"):
        errors.append(
            f"ingress-tls-waf.yaml must route /v1/billing (Prefix) to arkhe-billing-api, got {routes.get('/v1/billing')}"
        )

    pg_ha = (CLOUD_DIR / "postgres-ha.yaml").read_text(encoding="utf-8")
    for token in ["instances: 3", "enableSuperuserAccess: false", "barmanObjectStore", "ScheduledBackup"]:
        if token not in pg_ha:
            errors.append(f"postgres-ha.yaml missing required setting: {token}")

    mon = (CLOUD_DIR / "monitoring.yaml").read_text(encoding="utf-8")
    for token in [
        "ServiceMonitor",
        "PrometheusRule",
        "ArkheVerifyHighLatencyP99",
        "oncall-sre",
        "name: arkhe-billing-api",
    ]:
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
        "tenant_billing_accounts",
        "stripe_invoices",
        "revoked_tokens",
    ]:
        if token not in sql:
            errors.append(f"001_cloud_billing_rls.sql missing required security invariant: {token}")

    sql2 = (CLOUD_DIR / "migrations" / "002_billing_meter_sync_trigger.sql").read_text(
        encoding="utf-8"
    )
    for token in [
        "arkhe_reject_meter_event_mutation()",
        "BEFORE UPDATE OR DELETE ON billing_meter_events",
        "OLD.stripe_usage_record_id IS NULL",
    ]:
        if token not in sql2:
            errors.append(
                f"002_billing_meter_sync_trigger.sql missing required security invariant: {token}"
            )

    sql3 = (CLOUD_DIR / "migrations" / "003_billing_worker_and_lookup.sql").read_text(
        encoding="utf-8"
    )
    for token in [
        "arkhe_discover_unsent_meter_tenants",
        "arkhe_resolve_tenant_by_stripe_customer",
        "SECURITY DEFINER",
        "SET search_path = pg_catalog, public",
    ]:
        if token not in sql3:
            errors.append(
                f"003_billing_worker_and_lookup.sql missing required security invariant: {token}"
            )
    if "GRANT BYPASSRLS" in sql3.upper() or "ALTER ROLE" in sql3.upper():
        errors.append("003_billing_worker_and_lookup.sql must not grant BYPASSRLS to any role")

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
