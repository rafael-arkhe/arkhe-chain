-- Allow the billing control-plane worker to stamp stripe_usage_record_id once
-- (NULL -> non-empty) on billing_meter_events while preserving append-only
-- immutability for all ledger columns and forbidding DELETE or overwrites.

CREATE OR REPLACE FUNCTION arkhe_reject_meter_event_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'table % is append-only; DELETE is forbidden', TG_TABLE_NAME
      USING ERRCODE = 'check_violation';
  END IF;

  IF OLD.stripe_usage_record_id IS NULL
     AND NEW.stripe_usage_record_id IS NOT NULL
     AND length(trim(NEW.stripe_usage_record_id)) > 0
     AND NEW.id = OLD.id
     AND NEW.tenant_id = OLD.tenant_id
     AND NEW.seat = OLD.seat
     AND NEW.idempotency_key = OLD.idempotency_key
     AND NEW.receipt_id = OLD.receipt_id
     AND NEW.overall = OLD.overall
     AND NEW.units = OLD.units
     AND NEW.recorded_at = OLD.recorded_at
  THEN
    RETURN NEW;
  END IF;

  RAISE EXCEPTION 'table % is append-only; only write-once stripe_usage_record_id sync is permitted', TG_TABLE_NAME
    USING ERRCODE = 'check_violation';
END
$$;

DROP TRIGGER IF EXISTS billing_meter_events_no_update_delete ON billing_meter_events;
CREATE TRIGGER billing_meter_events_no_update_delete
  BEFORE UPDATE OR DELETE ON billing_meter_events
  FOR EACH ROW EXECUTE FUNCTION arkhe_reject_meter_event_mutation();
