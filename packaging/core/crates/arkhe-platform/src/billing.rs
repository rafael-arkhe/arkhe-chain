//! Transactional multi-tenant billing ledger synchronized to Stripe metered
//! billing and webhook settlement.
//!
//! Preserves the existing on-prem draft invoicing (`bill()` with
//! `collects_payment: false`) while providing cloud-mode metered billing,
//! RFC 2104 HMAC-SHA256 Stripe webhook verification, settled invoices
//! (`collects_payment: true`), and automated reconciliation against PostgreSQL
//! `provenance_observations`.

use crate::{
    is_hex64, valid_id, valid_key, InvoiceLine, MeterOutcome, ObservationRow, ReconcileDiscrepancy,
    ReconcileReport, SeatReconcileSummary, RECONCILE_SCHEMA,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;

pub const CLOUD_INVOICE_SCHEMA: &str = "arkhe-invoice/v1";
pub const STRIPE_METER_EVENT_SCHEMA: &str = "arkhe-stripe-meter-event/v1";

/// Configuration for Stripe metered billing and webhook verification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StripeBillingConfig {
    pub stripe_account_id: String,
    pub meter_event_name: String,
    pub webhook_secret: String,
    pub currency: String,
    pub unit_price_minor: i64,
    #[serde(default = "default_webhook_tolerance")]
    pub webhook_tolerance_seconds: i64,
}

fn default_webhook_tolerance() -> i64 {
    300
}

impl StripeBillingConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.stripe_account_id.trim().is_empty()
            || self.meter_event_name.trim().is_empty()
            || self.webhook_secret.trim().is_empty()
        {
            anyhow::bail!("stripe account, meter_event_name, and webhook_secret must be non-empty");
        }
        if self.currency.len() != 3 || !self.currency.chars().all(|c| c.is_ascii_uppercase()) {
            anyhow::bail!("currency must be three uppercase ASCII letters");
        }
        if self.unit_price_minor < 0 {
            anyhow::bail!("unit_price_minor cannot be negative");
        }
        if self.webhook_tolerance_seconds <= 0 || self.webhook_tolerance_seconds > 3600 {
            anyhow::bail!("webhook_tolerance_seconds must be 1..=3600");
        }
        Ok(())
    }
}

/// One transactional tenant-scoped billing ledger row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LedgerMeterEvent {
    pub tenant_id: String,
    pub seat: String,
    pub idempotency_key: String,
    pub receipt_id: String,
    pub overall: String,
    pub units: u64,
    pub recorded_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stripe_usage_record_id: Option<String>,
}

impl LedgerMeterEvent {
    pub fn new_now(
        tenant_id: String,
        seat: String,
        idempotency_key: String,
        receipt_id: String,
        overall: String,
    ) -> Self {
        Self {
            tenant_id,
            seat,
            idempotency_key,
            receipt_id,
            overall,
            units: 1,
            recorded_at: Utc::now(),
            stripe_usage_record_id: None,
        }
    }
}

/// Payload formatted for the Stripe Billing Meter Events API (`POST /v1/billing/meter_events`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeUsagePayload {
    pub schema: String,
    pub event_name: String,
    pub identifier: String,
    pub timestamp: i64,
    pub payload: StripeUsageEventData,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeUsageEventData {
    pub stripe_customer_id: String,
    pub value: String,
    pub tenant_id: String,
    pub seat: String,
}

/// Build an idempotent Stripe Billing Meter Event payload from a ledger row.
pub fn build_stripe_usage_payload(
    config: &StripeBillingConfig,
    stripe_customer_id: &str,
    event: &LedgerMeterEvent,
) -> anyhow::Result<StripeUsagePayload> {
    config.validate()?;
    if stripe_customer_id.trim().is_empty() {
        anyhow::bail!("stripe_customer_id must be non-empty");
    }
    Ok(StripeUsagePayload {
        schema: STRIPE_METER_EVENT_SCHEMA.to_string(),
        event_name: config.meter_event_name.clone(),
        identifier: format!("{}:{}", event.tenant_id, event.idempotency_key),
        timestamp: event.recorded_at.timestamp(),
        payload: StripeUsageEventData {
            stripe_customer_id: stripe_customer_id.to_string(),
            value: event.units.to_string(),
            tenant_id: event.tenant_id.clone(),
            seat: event.seat.clone(),
        },
    })
}

/// Verified Stripe webhook payload for invoice settlement (`invoice.paid`,
/// `invoice.payment_failed`, `invoice.voided`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeWebhookEvent {
    pub id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub data: StripeWebhookInvoiceData,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeWebhookInvoiceData {
    pub stripe_invoice_id: String,
    pub stripe_customer_id: String,
    #[serde(default)]
    pub stripe_payment_intent_id: Option<String>,
    pub tenant_id: String,
    pub currency: String,
    pub amount_paid_minor: i64,
    #[serde(default)]
    pub paid_at: Option<DateTime<Utc>>,
}

/// Cloud metered invoice synchronized with Stripe (`collects_payment: true`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SettledInvoice {
    pub schema: String,
    pub status: String,
    pub collects_payment: bool,
    pub tenant_id: String,
    pub stripe_customer_id: String,
    pub stripe_invoice_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stripe_payment_intent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settled_at: Option<DateTime<Utc>>,
    pub currency: String,
    pub unit_price_minor: i64,
    pub lines: Vec<InvoiceLine>,
    pub total_minor: i64,
}

/// Compute RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

/// Constant-time byte slice equality.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Construct a valid `Stripe-Signature` header value (`t=<ts>,v1=<hex>`) for tests/CLI.
pub fn sign_stripe_webhook_payload(secret: &str, timestamp: i64, payload: &[u8]) -> String {
    let mut signed = format!("{timestamp}.").into_bytes();
    signed.extend_from_slice(payload);
    let mac = hmac_sha256(secret.as_bytes(), &signed);
    format!("t={timestamp},v1={}", hex::encode(mac))
}

/// Verify a `Stripe-Signature` header against `payload` and `webhook_secret`,
/// enforcing constant-time MAC comparison and replay timestamp tolerance.
pub fn verify_stripe_webhook_signature(
    header: &str,
    payload: &[u8],
    webhook_secret: &str,
    now_unix: i64,
    tolerance_seconds: i64,
) -> anyhow::Result<i64> {
    if webhook_secret.is_empty() {
        anyhow::bail!("webhook_secret must be non-empty");
    }
    let mut timestamp: Option<i64> = None;
    let mut signatures: Vec<Vec<u8>> = Vec::new();
    for part in header.split(',') {
        let part = part.trim();
        if let Some(t) = part.strip_prefix("t=") {
            timestamp = Some(t.parse::<i64>()?);
        } else if let Some(v1) = part.strip_prefix("v1=") {
            if let Ok(decoded) = hex::decode(v1) {
                signatures.push(decoded);
            }
        }
    }
    let ts = timestamp.ok_or_else(|| anyhow::anyhow!("Stripe-Signature missing timestamp"))?;
    if signatures.is_empty() {
        anyhow::bail!("Stripe-Signature missing v1 signature");
    }
    if (now_unix - ts).abs() > tolerance_seconds {
        anyhow::bail!("Stripe-Signature timestamp outside tolerance window");
    }
    let mut signed = format!("{ts}.").into_bytes();
    signed.extend_from_slice(payload);
    let expected = hmac_sha256(webhook_secret.as_bytes(), &signed);
    if signatures.iter().any(|sig| ct_eq(sig, &expected)) {
        Ok(ts)
    } else {
        anyhow::bail!("Stripe-Signature verification failed")
    }
}

/// In-memory transactional billing ledger mirroring the PostgreSQL
/// `billing_meter_events` + `stripe_invoices` + `stripe_webhook_events` schema.
#[derive(Debug, Default)]
pub struct BillingLedger {
    inner: Mutex<LedgerState>,
}

#[derive(Debug, Default)]
struct LedgerState {
    events: Vec<LedgerMeterEvent>,
    event_index: HashMap<(String, String), usize>,
    processed_webhooks: HashSet<String>,
    invoices: BTreeMap<String, SettledInvoice>,
}

impl BillingLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one metered unit idempotently per `(tenant_id, idempotency_key)`.
    pub fn record_event(&self, event: LedgerMeterEvent) -> anyhow::Result<MeterOutcome> {
        if event.units != 1 {
            anyhow::bail!("ledger meter event must be 1 unit");
        }
        if !valid_id(&event.tenant_id)
            || !valid_id(&event.seat)
            || !valid_key(&event.idempotency_key)
            || !is_hex64(&event.receipt_id)
        {
            anyhow::bail!("ledger meter identity is out of range");
        }
        if !matches!(event.overall.as_str(), "PASS" | "FAIL" | "INCONCLUSIVE") {
            anyhow::bail!("overall is not a verdict");
        }
        let key = (event.tenant_id.clone(), event.idempotency_key.clone());
        let mut guard = self.inner.lock().expect("billing ledger lock");
        if let Some(&idx) = guard.event_index.get(&key) {
            let existing = &guard.events[idx];
            if existing.seat != event.seat || existing.receipt_id != event.receipt_id {
                anyhow::bail!("idempotency key already recorded for another receipt");
            }
            return Ok(MeterOutcome::Replay);
        }
        let idx = guard.events.len();
        guard.events.push(event);
        guard.event_index.insert(key, idx);
        Ok(MeterOutcome::Appended)
    }

    /// Build a Stripe-backed billable invoice (`collects_payment: true`) for `tenant_id`.
    pub fn build_invoice(
        &self,
        tenant_id: &str,
        stripe_customer_id: &str,
        stripe_invoice_id: &str,
        config: &StripeBillingConfig,
    ) -> anyhow::Result<SettledInvoice> {
        config.validate()?;
        if !valid_id(tenant_id) || stripe_customer_id.is_empty() || stripe_invoice_id.is_empty() {
            anyhow::bail!("tenant_id, stripe_customer_id, and stripe_invoice_id are required");
        }
        let guard = self.inner.lock().expect("billing ledger lock");
        let mut units_by_seat: BTreeMap<String, u64> = BTreeMap::new();
        for ev in guard.events.iter().filter(|e| e.tenant_id == tenant_id) {
            let entry = units_by_seat.entry(ev.seat.clone()).or_insert(0);
            *entry = entry
                .checked_add(ev.units)
                .ok_or_else(|| anyhow::anyhow!("unit overflow"))?;
        }
        let mut lines = Vec::new();
        let mut total_minor: i64 = 0;
        for (seat, units) in units_by_seat {
            let amount = i64::try_from(units)
                .ok()
                .and_then(|c| c.checked_mul(config.unit_price_minor))
                .ok_or_else(|| anyhow::anyhow!("amount overflow"))?;
            total_minor = total_minor
                .checked_add(amount)
                .ok_or_else(|| anyhow::anyhow!("amount overflow"))?;
            lines.push(InvoiceLine {
                seat,
                units,
                amount_minor: amount,
            });
        }
        Ok(SettledInvoice {
            schema: CLOUD_INVOICE_SCHEMA.to_string(),
            status: "open".to_string(),
            collects_payment: true,
            tenant_id: tenant_id.to_string(),
            stripe_customer_id: stripe_customer_id.to_string(),
            stripe_invoice_id: stripe_invoice_id.to_string(),
            stripe_payment_intent_id: None,
            settled_at: None,
            currency: config.currency.clone(),
            unit_price_minor: config.unit_price_minor,
            lines,
            total_minor,
        })
    }

    /// Apply a verified Stripe webhook event idempotently to settle or update an invoice.
    pub fn apply_webhook(
        &self,
        event: &StripeWebhookEvent,
        config: &StripeBillingConfig,
    ) -> anyhow::Result<Option<SettledInvoice>> {
        let mut guard = self.inner.lock().expect("billing ledger lock");
        if !guard.processed_webhooks.insert(event.id.clone()) {
            return Ok(guard.invoices.get(&event.data.stripe_invoice_id).cloned());
        }
        drop(guard);

        let mut invoice = self.build_invoice(
            &event.data.tenant_id,
            &event.data.stripe_customer_id,
            &event.data.stripe_invoice_id,
            config,
        )?;
        match event.event_type.as_str() {
            "invoice.paid" => {
                if event.data.amount_paid_minor != invoice.total_minor {
                    anyhow::bail!(
                        "stripe paid amount {} does not match ledger total {}",
                        event.data.amount_paid_minor,
                        invoice.total_minor
                    );
                }
                invoice.status = "paid".to_string();
                invoice.stripe_payment_intent_id = event.data.stripe_payment_intent_id.clone();
                invoice.settled_at = event.data.paid_at;
            }
            "invoice.payment_failed" => {
                invoice.status = "past_due".to_string();
            }
            "invoice.voided" => {
                invoice.status = "void".to_string();
            }
            other => anyhow::bail!("unsupported stripe webhook event type {other}"),
        }
        let mut guard = self.inner.lock().expect("billing ledger lock");
        guard
            .invoices
            .insert(invoice.stripe_invoice_id.clone(), invoice.clone());
        Ok(Some(invoice))
    }

    /// Reconcile the transactional billing ledger for `tenant_id` against
    /// exported PostgreSQL `provenance_observations` rows.
    pub fn reconcile_with_observations(
        &self,
        tenant_id: &str,
        observations: &[ObservationRow],
        window_start: Option<DateTime<Utc>>,
        window_end: Option<DateTime<Utc>>,
    ) -> ReconcileReport {
        let guard = self.inner.lock().expect("billing ledger lock");
        let meter_events: Vec<&LedgerMeterEvent> = guard
            .events
            .iter()
            .filter(|e| {
                e.tenant_id == tenant_id
                    && window_start.is_none_or(|s| e.recorded_at >= s)
                    && window_end.is_none_or(|end| e.recorded_at <= end)
            })
            .collect();
        let filtered_obs: Vec<&ObservationRow> = observations
            .iter()
            .filter(|row| {
                window_start.is_none_or(|s| row.observed_at >= s)
                    && window_end.is_none_or(|end| row.observed_at <= end)
            })
            .collect();

        let mut db_counts: BTreeMap<(String, String, String, Option<String>), usize> = BTreeMap::new();
        let mut by_seat: BTreeMap<String, SeatReconcileSummary> = BTreeMap::new();

        for row in &filtered_obs {
            let seat = row.seat.clone().unwrap_or_else(|| "unknown".into());
            by_seat.entry(seat.clone()).or_default().db_rows += 1;
            let key = (
                seat,
                row.receipt_id.clone(),
                row.overall.clone(),
                row.idempotency_key.clone(),
            );
            *db_counts.entry(key).or_insert(0) += 1;
        }

        let mut missing_in_db = Vec::new();
        for ev in &meter_events {
            by_seat.entry(ev.seat.clone()).or_default().meter_units += ev.units;
            let exact_key = (
                ev.seat.clone(),
                ev.receipt_id.clone(),
                ev.overall.clone(),
                Some(ev.idempotency_key.clone()),
            );
            let fallback_key = (
                ev.seat.clone(),
                ev.receipt_id.clone(),
                ev.overall.clone(),
                None,
            );
            let matched = if let Some(c) = db_counts.get_mut(&exact_key).filter(|c| **c > 0) {
                *c -= 1;
                true
            } else if let Some(c) = db_counts.get_mut(&fallback_key).filter(|c| **c > 0) {
                *c -= 1;
                true
            } else {
                false
            };
            if !matched {
                by_seat.entry(ev.seat.clone()).or_default().missing_in_db += 1;
                missing_in_db.push(ReconcileDiscrepancy {
                    source: "ledger".into(),
                    seat: ev.seat.clone(),
                    receipt_id: ev.receipt_id.clone(),
                    overall: ev.overall.clone(),
                    idempotency_key: Some(ev.idempotency_key.clone()),
                });
            }
        }

        let mut missing_in_meter = Vec::new();
        for ((seat, receipt_id, overall, idempotency_key), remaining) in db_counts {
            for _ in 0..remaining {
                by_seat.entry(seat.clone()).or_default().missing_in_meter += 1;
                missing_in_meter.push(ReconcileDiscrepancy {
                    source: "database".into(),
                    seat: seat.clone(),
                    receipt_id: receipt_id.clone(),
                    overall: overall.clone(),
                    idempotency_key: idempotency_key.clone(),
                });
            }
        }

        let ok = missing_in_db.is_empty() && missing_in_meter.is_empty();
        ReconcileReport {
            schema: RECONCILE_SCHEMA.into(),
            ok,
            meter_count: meter_events.len(),
            db_count: filtered_obs.len(),
            missing_in_db,
            missing_in_meter,
            by_seat,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn cfg() -> StripeBillingConfig {
        StripeBillingConfig {
            stripe_account_id: "acct_arkhe_live".into(),
            meter_event_name: "arkhe_verify_units".into(),
            webhook_secret: "whsec_test_secret_12345".into(),
            currency: "USD".into(),
            unit_price_minor: 25,
            webhook_tolerance_seconds: 300,
        }
    }

    #[test]
    fn stripe_webhook_signature_verifies_and_rejects_tamper_or_replay() {
        let payload = br#"{"id":"evt_1","type":"invoice.paid"}"#;
        let ts = 1_700_000_000;
        let sig = sign_stripe_webhook_payload("whsec_test", ts, payload);
        assert_eq!(
            verify_stripe_webhook_signature(&sig, payload, "whsec_test", ts + 10, 300).unwrap(),
            ts
        );
        // Tampered payload rejected.
        assert!(verify_stripe_webhook_signature(&sig, b"tampered", "whsec_test", ts + 10, 300).is_err());
        // Outside replay tolerance rejected.
        assert!(verify_stripe_webhook_signature(&sig, payload, "whsec_test", ts + 600, 300).is_err());
    }

    #[test]
    fn ledger_meters_builds_stripe_usage_settles_invoice_and_reconciles() {
        let ledger = BillingLedger::new();
        let now = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
        let ev1 = LedgerMeterEvent {
            tenant_id: "acme".into(),
            seat: "acme-prod".into(),
            idempotency_key: "idem-1".into(),
            receipt_id: "aa".repeat(32),
            overall: "PASS".into(),
            units: 1,
            recorded_at: now,
            stripe_usage_record_id: None,
        };
        assert_eq!(ledger.record_event(ev1.clone()).unwrap(), MeterOutcome::Appended);
        assert_eq!(ledger.record_event(ev1.clone()).unwrap(), MeterOutcome::Replay);
        // Conflicting receipt for same idempotency key fails.
        assert!(ledger
            .record_event(LedgerMeterEvent {
                receipt_id: "bb".repeat(32),
                ..ev1.clone()
            })
            .is_err());

        let usage = build_stripe_usage_payload(&cfg(), "cus_acme_1", &ev1).unwrap();
        assert_eq!(usage.identifier, "acme:idem-1");
        assert_eq!(usage.payload.value, "1");

        let webhook = StripeWebhookEvent {
            id: "evt_paid_1".into(),
            event_type: "invoice.paid".into(),
            data: StripeWebhookInvoiceData {
                stripe_invoice_id: "in_123".into(),
                stripe_customer_id: "cus_acme_1".into(),
                stripe_payment_intent_id: Some("pi_123".into()),
                tenant_id: "acme".into(),
                currency: "USD".into(),
                amount_paid_minor: 25,
                paid_at: Some(now),
            },
        };
        let settled = ledger.apply_webhook(&webhook, &cfg()).unwrap().unwrap();
        assert!(settled.collects_payment);
        assert_eq!(settled.status, "paid");
        assert_eq!(settled.total_minor, 25);
        assert_eq!(settled.stripe_payment_intent_id.as_deref(), Some("pi_123"));

        // Reconcile against matching PostgreSQL observation rows.
        let obs = vec![ObservationRow {
            observed_at: now,
            seat: Some("acme-prod".into()),
            idempotency_key: Some("idem-1".into()),
            receipt_id: "aa".repeat(32),
            overall: "PASS".into(),
        }];
        let report = ledger.reconcile_with_observations("acme", &obs, None, None);
        assert!(report.ok);
        assert_eq!(report.meter_count, 1);
        assert_eq!(report.db_count, 1);
    }

    #[test]
    fn ledger_index_replay_conflict_and_multi_tenant_isolation() {
        let ledger = BillingLedger::new();
        let now = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();

        let acme_ev = LedgerMeterEvent {
            tenant_id: "acme".into(),
            seat: "acme-prod".into(),
            idempotency_key: "shared-key".into(),
            receipt_id: "aa".repeat(32),
            overall: "PASS".into(),
            units: 1,
            recorded_at: now,
            stripe_usage_record_id: None,
        };
        let beta_ev = LedgerMeterEvent {
            tenant_id: "beta".into(),
            seat: "beta-prod".into(),
            idempotency_key: "shared-key".into(),
            receipt_id: "bb".repeat(32),
            overall: "PASS".into(),
            units: 1,
            recorded_at: now,
            stripe_usage_record_id: None,
        };

        // Same idempotency_key across different tenants must both append.
        assert_eq!(ledger.record_event(acme_ev.clone()).unwrap(), MeterOutcome::Appended);
        assert_eq!(ledger.record_event(beta_ev.clone()).unwrap(), MeterOutcome::Appended);

        // Exact replay per tenant returns Replay without inflating event counts.
        assert_eq!(ledger.record_event(acme_ev.clone()).unwrap(), MeterOutcome::Replay);
        assert_eq!(ledger.record_event(beta_ev.clone()).unwrap(), MeterOutcome::Replay);

        // Conflict on receipt_id or seat within a tenant is rejected.
        let seat_conflict = ledger.record_event(LedgerMeterEvent {
            seat: "acme-staging".into(),
            ..acme_ev.clone()
        });
        assert!(seat_conflict.unwrap_err().to_string().contains("another receipt"));

        let receipt_conflict = ledger.record_event(LedgerMeterEvent {
            receipt_id: "cc".repeat(32),
            ..beta_ev.clone()
        });
        assert!(receipt_conflict.unwrap_err().to_string().contains("another receipt"));

        // Invoice and reconciliation parity per tenant.
        let acme_inv = ledger
            .build_invoice("acme", "cus_acme", "in_acme", &cfg())
            .unwrap();
        assert_eq!(acme_inv.lines.len(), 1);
        assert_eq!(acme_inv.lines[0].units, 1);
        assert_eq!(acme_inv.total_minor, 25);

        let beta_obs = vec![ObservationRow {
            observed_at: now,
            seat: Some("beta-prod".into()),
            idempotency_key: Some("shared-key".into()),
            receipt_id: "bb".repeat(32),
            overall: "PASS".into(),
        }];
        let beta_report = ledger.reconcile_with_observations("beta", &beta_obs, None, None);
        assert!(beta_report.ok);
        assert_eq!(beta_report.meter_count, 1);
        assert_eq!(beta_report.db_count, 1);
    }

    #[test]
    fn ledger_scaling_5000_events_stays_constant_time() {
        use std::time::{Duration, Instant};

        let ledger = BillingLedger::new();
        let now = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
        let total = 5_000usize;
        let window = 500usize;

        let mut first_window = Duration::ZERO;
        let mut last_window = Duration::ZERO;

        for i in 0..total {
            let ev = LedgerMeterEvent {
                tenant_id: "acme".into(),
                seat: "acme-prod".into(),
                idempotency_key: format!("ledger-scale-{i:05}"),
                receipt_id: format!("{i:064x}"),
                overall: "PASS".into(),
                units: 1,
                recorded_at: now,
                stripe_usage_record_id: None,
            };
            let t0 = Instant::now();
            assert_eq!(ledger.record_event(ev).unwrap(), MeterOutcome::Appended);
            let dt = t0.elapsed();
            if i < window {
                first_window += dt;
            } else if i >= total - window {
                last_window += dt;
            }
        }

        let inv = ledger
            .build_invoice("acme", "cus_acme", "in_scale", &cfg())
            .unwrap();
        assert_eq!(inv.total_minor, (total as i64) * 25);

        eprintln!(
            "billing ledger 5000-event scaling: first_{window}={first_window:?}, last_{window}={last_window:?}"
        );
        assert!(
            last_window <= first_window * 5 + Duration::from_millis(20),
            "expected constant per-write latency; first_{window}={first_window:?}, last_{window}={last_window:?}"
        );
    }
}
