-- Revoke default PUBLIC EXECUTE privileges from SECURITY DEFINER functions in
-- the cloud-billing suite while preserving execution for `arkhe_cloud_billing_app`.

REVOKE ALL ON FUNCTION arkhe_discover_unsent_meter_tenants(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION arkhe_discover_unsent_meter_tenants(integer) TO arkhe_cloud_billing_app;

REVOKE ALL ON FUNCTION arkhe_resolve_tenant_by_stripe_customer(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION arkhe_resolve_tenant_by_stripe_customer(text) TO arkhe_cloud_billing_app;

REVOKE ALL ON FUNCTION arkhe_claim_unsent_meter_tenants(text, bigint, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION arkhe_claim_unsent_meter_tenants(text, bigint, integer) TO arkhe_cloud_billing_app;

REVOKE ALL ON FUNCTION arkhe_release_meter_tenant_lease(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION arkhe_release_meter_tenant_lease(text, text) TO arkhe_cloud_billing_app;
