-- Estado durável do circuit-breaker de drawdown acumulado e trilha append-only
-- de resets auditados por (tenant_id, channel_id, currency) no store transacional
-- do `arkhe-broker-daemon`.
-- Preserva FORCE ROW LEVEL SECURITY, privilégio mínimo (`arkhe_broker_execute`)
-- e proibição de exclusão (`BEFORE DELETE`).

SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS broker_ap2_risk_channel_state (
    tenant_id text NOT NULL,
    channel_id text NOT NULL,
    currency text NOT NULL,
    cumulative_drawdown_minor bigint NOT NULL DEFAULT 0 CHECK (cumulative_drawdown_minor >= 0),
    drawdown_halt_threshold_minor bigint NOT NULL DEFAULT 0 CHECK (drawdown_halt_threshold_minor >= 0),
    halted boolean NOT NULL DEFAULT false,
    halt_reason text,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, channel_id, currency)
);

DROP TRIGGER IF EXISTS broker_ap2_risk_channel_state_no_delete ON broker_ap2_risk_channel_state;
CREATE TRIGGER broker_ap2_risk_channel_state_no_delete
    BEFORE DELETE ON broker_ap2_risk_channel_state
    FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

ALTER TABLE broker_ap2_risk_channel_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE broker_ap2_risk_channel_state FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_broker_ap2_risk_channel_state ON broker_ap2_risk_channel_state;
CREATE POLICY tenant_isolation_broker_ap2_risk_channel_state
    ON broker_ap2_risk_channel_state
    USING (tenant_id = arkhe_assert_tenant())
    WITH CHECK (tenant_id = arkhe_assert_tenant());

REVOKE ALL ON broker_ap2_risk_channel_state FROM PUBLIC;
GRANT SELECT ON broker_ap2_risk_channel_state TO arkhe_read;
GRANT SELECT, INSERT, UPDATE ON broker_ap2_risk_channel_state TO arkhe_broker_execute;

CREATE TABLE IF NOT EXISTS broker_ap2_risk_drawdown_resets (
    id bigserial PRIMARY KEY,
    tenant_id text NOT NULL,
    channel_id text NOT NULL,
    currency text NOT NULL,
    operator_id text NOT NULL CHECK (btrim(operator_id) <> ''),
    reason text NOT NULL CHECK (btrim(reason) <> ''),
    reset_at_unix bigint NOT NULL CHECK (reset_at_unix >= 0),
    previous_drawdown_minor bigint NOT NULL CHECK (previous_drawdown_minor >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

DROP TRIGGER IF EXISTS broker_ap2_risk_drawdown_resets_append_only ON broker_ap2_risk_drawdown_resets;
CREATE TRIGGER broker_ap2_risk_drawdown_resets_append_only
    BEFORE UPDATE OR DELETE ON broker_ap2_risk_drawdown_resets
    FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

ALTER TABLE broker_ap2_risk_drawdown_resets ENABLE ROW LEVEL SECURITY;
ALTER TABLE broker_ap2_risk_drawdown_resets FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_broker_ap2_risk_drawdown_resets ON broker_ap2_risk_drawdown_resets;
CREATE POLICY tenant_isolation_broker_ap2_risk_drawdown_resets
    ON broker_ap2_risk_drawdown_resets
    USING (tenant_id = arkhe_assert_tenant())
    WITH CHECK (tenant_id = arkhe_assert_tenant());

REVOKE ALL ON broker_ap2_risk_drawdown_resets FROM PUBLIC;
GRANT SELECT ON broker_ap2_risk_drawdown_resets TO arkhe_read;
GRANT SELECT, INSERT ON broker_ap2_risk_drawdown_resets TO arkhe_broker_execute;
GRANT USAGE, SELECT ON SEQUENCE broker_ap2_risk_drawdown_resets_id_seq TO arkhe_broker_execute;
