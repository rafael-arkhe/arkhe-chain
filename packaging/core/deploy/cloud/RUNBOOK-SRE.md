# Arkhe Verify Managed Cloud — Production SRE Runbook

## Scope & Guardrails
- **Trust Boundary**: The hosted verifier NEVER holds customer receipt signing private keys. Customers own their `trust.json` trust roots (`docs/mercado/oferta.md:L37`). KMS/HSM key rings (`ARKHE_KMS_KEYRING`) strictly manage **operator** authentication credentials (`custody_scope: "operator-auth-only"`).
- **Offline Verifier Independence**: `arkhe-provenance-mcp verify` and `arkhe-provenance-mcp mcp` remain 100% offline with zero dependency on `DATABASE_URL`, OIDC, KMS, or Stripe.
- **PostgreSQL Tenant Isolation**: All multi-tenant tables in `migrations/001_cloud_billing_rls.sql` enforce `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` via `arkhe_assert_tenant()`, and immutable ledger tables (`provenance_observations`, `billing_meter_events`, `stripe_webhook_events`) enforce append-only `BEFORE UPDATE OR DELETE` triggers.
- **External Launch Gates**: Commercial claims in `docs/mercado/oferta.md` and gate ledgers in `docs/STATUS.md` / `docs/mercado/design-partners.md` stay unchanged until an independent third party completes Gate 0 (M1) and an external paying customer settles a live Stripe invoice (M4).

## 1. KMS/HSM Operator Key Rotation
1. Provision a new Ed25519 key version in cloud KMS/HSM (`Active`), move the prior key to `VerifyOnly`, and mark expired keys `Retired`.
2. Validate the keyring before rollout:
   ```bash
   arkhe-platform kms-check --keyring /etc/arkhe/kms-keyring.json
   ```
3. Roll the Deployment; tokens signed by `VerifyOnly` keys remain accepted during the grace window while `Retired` keys are rejected immediately.

## 2. Token Revocation Incident Response
Revoke a compromised OIDC `jti` or operator token `nonce` immediately:
```bash
curl -fsS -X POST https://verify.arkhe.cloud/v1/auth/revoke \
  -H "Authorization: Bearer $OPERATOR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"token_id":"jti-compromised","expires_at":1800000000}'
```

## 3. Stripe Billing & Reconciliation
- Stripe webhook deliveries hit `POST /v1/billing/webhooks/stripe` and are verified with RFC 2104 HMAC-SHA256 (`Stripe-Signature`) and a 300-second replay tolerance window.
- Reconcile metered usage against PostgreSQL `provenance_observations` daily via `arkhe-platform reconcile` and `BillingLedger::reconcile_with_observations`.

## 4. SLOs, Alerting & Multi-Region Synthetic Probes
- **Availability SLO**: 99.90% (9990 bps) verified by >= 2 independent external synthetic probe regions.
- **Latency SLO**: p99 verification latency <= 250ms (`ArkheVerifyHighLatencyP99` pages `oncall-sre`).
- Evaluate customer-facing SLA compliance (`customer_commitment: true`):
  ```bash
  arkhe-platform customer-sla --spec customer-sla-spec.json --probes external-probes.jsonl
  ```

## 5. Disaster Recovery & Failover Rehearsal
- **Target RPO**: <= 5 minutes (continuous WAL archiving to encrypted S3 via CloudNativePG Barman).
- **Target RTO**: <= 15 minutes (3-zone HA cluster automatic failover + verified PITR restore).
- Execute the automated DR rehearsal and PostgreSQL integration suite against a disposable PostgreSQL 16 cluster:
  ```bash
  ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL="postgres://postgres@127.0.0.1:5432/postgres" \
    ./scripts/pg_dr_rehearsal.sh
  ```
