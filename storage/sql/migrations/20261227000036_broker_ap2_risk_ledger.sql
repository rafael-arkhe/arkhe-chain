-- Ledger durável de exposição acumulada AP2 por canal/moeda no mesmo store
-- transacional da fila de reconciliação do `arkhe-broker-daemon`.
-- Preserva FORCE ROW LEVEL SECURITY, privilégio mínimo (`arkhe_broker_execute`)
-- e trilha de auditoria sem exclusões (`BEFORE DELETE`).

SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS broker_ap2_risk_ledger (
    tenant_id text NOT NULL,
    channel_id text NOT NULL,
    currency text NOT NULL,
    operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 32),
    requested_by text NOT NULL,
    amount_minor bigint NOT NULL CHECK (amount_minor > 0),
    status text NOT NULL DEFAULT 'RESERVED' CHECK (status IN ('RESERVED', 'SETTLED', 'RELEASED')),
    window_start_unix bigint NOT NULL CHECK (window_start_unix >= 0),
    window_seconds bigint NOT NULL CHECK (window_seconds > 0),
    rail_receipt_id text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, channel_id, currency, operation_id)
);

CREATE OR REPLACE FUNCTION arkhe_broker_ap2_risk_ledger_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF ROW(NEW.tenant_id, NEW.channel_id, NEW.currency, NEW.operation_id, NEW.requested_by, NEW.amount_minor, NEW.window_start_unix, NEW.window_seconds)
       IS DISTINCT FROM
       ROW(OLD.tenant_id, OLD.channel_id, OLD.currency, OLD.operation_id, OLD.requested_by, OLD.amount_minor, OLD.window_start_unix, OLD.window_seconds)
    OR NOT (
        (OLD.status = 'RESERVED' AND NEW.status IN ('SETTLED', 'RELEASED'))
        OR (OLD.status = 'SETTLED' AND NEW.status = 'SETTLED')
    ) THEN
        RAISE EXCEPTION 'invalid broker AP2 risk ledger transition';
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS broker_ap2_risk_ledger_transition ON broker_ap2_risk_ledger;
CREATE TRIGGER broker_ap2_risk_ledger_transition
    BEFORE UPDATE ON broker_ap2_risk_ledger
    FOR EACH ROW EXECUTE FUNCTION arkhe_broker_ap2_risk_ledger_transition();

DROP TRIGGER IF EXISTS broker_ap2_risk_ledger_no_delete ON broker_ap2_risk_ledger;
CREATE TRIGGER broker_ap2_risk_ledger_no_delete
    BEFORE DELETE ON broker_ap2_risk_ledger
    FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

ALTER TABLE broker_ap2_risk_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE broker_ap2_risk_ledger FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_broker_ap2_risk_ledger ON broker_ap2_risk_ledger;
CREATE POLICY tenant_isolation_broker_ap2_risk_ledger
    ON broker_ap2_risk_ledger
    USING (tenant_id = arkhe_assert_tenant())
    WITH CHECK (tenant_id = arkhe_assert_tenant());

REVOKE ALL ON broker_ap2_risk_ledger FROM PUBLIC;
GRANT SELECT ON broker_ap2_risk_ledger TO arkhe_read;
GRANT SELECT, INSERT ON broker_ap2_risk_ledger TO arkhe_broker_execute;
GRANT UPDATE (status, rail_receipt_id, updated_at) ON broker_ap2_risk_ledger TO arkhe_broker_execute;
