-- Managed Multi-Tenant Cloud Verifier: PostgreSQL Billing Ledger, Observations & Revocations
-- Guardrails:
--   1. Multi-tenant tables enforce ENABLE + FORCE ROW LEVEL SECURITY via arkhe_assert_tenant().
--   2. Immutable audit/billing ledger tables enforce append-only BEFORE UPDATE OR DELETE triggers.
--   3. Runtime DB role must be non-superuser without BYPASSRLS.
--   4. Customer receipt signing private keys are NEVER stored in PostgreSQL.

CREATE OR REPLACE FUNCTION arkhe_assert_tenant()
RETURNS text
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
  tid text := current_setting('app.tenant_id', true);
BEGIN
  IF tid IS NULL OR tid = '' THEN
    RAISE EXCEPTION 'app.tenant_id is not set'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN tid;
END
$$;

CREATE OR REPLACE FUNCTION arkhe_reject_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'table % is append-only; % is forbidden', TG_TABLE_NAME, TG_OP
    USING ERRCODE = 'check_violation';
END
$$;

-- 1. Multi-tenant verification observations (append-only + FORCE RLS)
CREATE TABLE IF NOT EXISTS provenance_observations (
  id bigserial PRIMARY KEY,
  tenant_id text NOT NULL,
  seat text NOT NULL,
  idempotency_key text,
  observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  receipt_id text NOT NULL,
  receipt_kind text NOT NULL,
  overall text NOT NULL CHECK (overall IN ('PASS', 'FAIL', 'INCONCLUSIVE')),
  receipt_sha256 text NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_provenance_observations_tenant_time
  ON provenance_observations (tenant_id, observed_at DESC);

-- 2. Transactional billing meter ledger (append-only + FORCE RLS)
CREATE TABLE IF NOT EXISTS billing_meter_events (
  id bigserial PRIMARY KEY,
  tenant_id text NOT NULL,
  seat text NOT NULL,
  idempotency_key text NOT NULL,
  receipt_id text NOT NULL,
  overall text NOT NULL CHECK (overall IN ('PASS', 'FAIL', 'INCONCLUSIVE')),
  units bigint NOT NULL CHECK (units = 1),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  stripe_usage_record_id text,
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_billing_meter_events_tenant_time
  ON billing_meter_events (tenant_id, recorded_at DESC);

-- 3. Verified Stripe webhook audit log (append-only + FORCE RLS)
CREATE TABLE IF NOT EXISTS stripe_webhook_events (
  stripe_event_id text PRIMARY KEY,
  tenant_id text NOT NULL,
  event_type text NOT NULL,
  payload_sha256 text NOT NULL,
  received_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- 4. Tenant Stripe billing account state (FORCE RLS; mutated only by billing worker)
CREATE TABLE IF NOT EXISTS tenant_billing_accounts (
  tenant_id text PRIMARY KEY,
  stripe_customer_id text UNIQUE NOT NULL,
  stripe_subscription_id text UNIQUE,
  plan_tier text NOT NULL CHECK (plan_tier IN ('starter', 'pro', 'enterprise')),
  status text NOT NULL DEFAULT 'incomplete' CHECK (
    status IN ('incomplete', 'incomplete_expired', 'trialing', 'active', 'past_due', 'canceled', 'unpaid', 'paused')
  ),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- 5. Settled Stripe invoices (FORCE RLS)
CREATE TABLE IF NOT EXISTS stripe_invoices (
  stripe_invoice_id text PRIMARY KEY,
  tenant_id text NOT NULL,
  stripe_customer_id text NOT NULL,
  stripe_payment_intent_id text,
  status text NOT NULL CHECK (status IN ('open', 'paid', 'past_due', 'void', 'uncollectible')),
  collects_payment boolean NOT NULL DEFAULT true,
  currency text NOT NULL CHECK (char_length(currency) = 3),
  total_minor bigint NOT NULL CHECK (total_minor >= 0),
  settled_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- 6. Distributed token revocation list (FORCE RLS)
CREATE TABLE IF NOT EXISTS revoked_tokens (
  token_id text PRIMARY KEY,
  tenant_id text NOT NULL,
  revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires
  ON revoked_tokens (expires_at);

-- Enforce FORCE RLS on all 6 multi-tenant tables
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'provenance_observations',
    'billing_meter_events',
    'stripe_webhook_events',
    'tenant_billing_accounts',
    'stripe_invoices',
    'revoked_tokens'
  ]
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation_%I ON %I', t, t);
    EXECUTE format(
      'CREATE POLICY tenant_isolation_%I ON %I
         USING (tenant_id = arkhe_assert_tenant())
         WITH CHECK (tenant_id = arkhe_assert_tenant())',
      t, t
    );
  END LOOP;
END $$;

-- Enforce append-only triggers on immutable audit and billing ledger tables
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'provenance_observations',
    'billing_meter_events',
    'stripe_webhook_events'
  ]
  LOOP
    EXECUTE format('DROP TRIGGER IF EXISTS %I_no_update_delete ON %I', t, t);
    EXECUTE format(
      'CREATE TRIGGER %I_no_update_delete BEFORE UPDATE OR DELETE ON %I
         FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation()',
      t, t
    );
  END LOOP;
END $$;
