//! On-prem seats, a file meter, draft & commercial invoicing, and operator/customer SLA reports.
//!
//! Draft invoices never collect payment (`collects_payment: false`). Commercial invoices
//! (`status: "issued"`, `collects_payment: true`) require a published `commercial` price book,
//! passing meter/DB reconciliation, and a verifiable payment reference / settlement adapter.

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

pub mod billing;
pub mod broker;
pub mod charge_skeleton;
pub mod cloud_auth;
pub mod customer_sla;
pub mod ring6_reconciliation;
pub mod saas_governance;
pub mod telemetry;

pub use billing::{
    build_stripe_usage_payload, commercial_plans, default_plan_catalog, hmac_sha256,
    is_entitled_status, is_valid_plan_tier, sign_stripe_webhook_payload,
    validate_stripe_hosted_url, verify_stripe_webhook_signature, BillingLedger, CommercialPlan,
    LedgerMeterEvent, ParsedStripeSignatureHeader, SettledInvoice, StripeBillingConfig,
    StripeBillingWebhookEvent, StripeCheckoutConfig, StripeUsageEventData, StripeUsagePayload,
    StripeWebhookEvent, StripeWebhookInvoiceData, StripeWebhookKind, TenantBillingAccount,
    WebhookApplyOutcome, ALLOWED_PLAN_TIERS, BILLING_ACCOUNT_SCHEMA, CLOUD_INVOICE_SCHEMA,
    DEFAULT_STRIPE_API_BASE_URL, MAX_STRIPE_SIGNATURE_HEADER_BYTES,
    MAX_STRIPE_SIGNATURE_V1_ENTRIES, MAX_STRIPE_WEBHOOK_SIGNATURES, STRIPE_METER_EVENT_SCHEMA,
};
pub use broker::{
    BillingEventBroker, BrokerError, BrokerMessage, BrokerOutagePolicy, EntitlementCache,
    EntitlementDecision, EntitlementUpdateEvent, InMemoryBroker, MeterPublisher, MeterUsageEvent,
    NatsJetStreamBroker, PublishOutcome, TenantEntitlement, BILLING_ENTITLEMENT_UPDATES_TOPIC,
    BILLING_METER_EVENTS_TOPIC, DEFAULT_METER_CONSUMER_GROUP, ENTITLEMENT_UPDATE_SCHEMA,
    METER_EVENT_SCHEMA,
};
pub use charge_skeleton::{
    ChargeCandidateAct, ChargeError, ChargeReceiptV1H5, ChargeSink, DeterministicChargeEngine,
    ExternalReceiptVerificationSpec, ExternalVerificationVerdict, FinalitySinkState,
    G0GateDecision, Med2DisputePolicy, PspRail, PspSettlementProof, Ring6Attestation,
    Ring6PolicyContext, Ring6Verdict, SimulatedPixAutomaticoMed2Sink, SimulatedStripeSink,
    SingleUseChargeToken, SingleUseReplayGuard, CHARGE_CANDIDATE_ACT_SCHEMA,
    CHARGE_RECEIPT_EXTERNAL_VERDICT_SCHEMA, CHARGE_RECEIPT_EXTERNAL_VERIFIER_SPEC_SCHEMA,
    CHARGE_RECEIPT_V1_H5_SCHEMA, CHARGE_SINGLE_USE_SCHEMA, DEFAULT_MAX_SINGLE_USE_NONCES,
    DEFAULT_MAX_V1_JOURNAL_ENTRIES, RING6_CANONICAL_ESCALATION_PATH, V1_H5_RECONCILIATION_ROUTE,
    WALKING_SKELETON_AMOUNT_MINOR, WALKING_SKELETON_CURRENCY,
};
pub use cloud_auth::{
    b64url_decode, b64url_encode, sign_oidc_jwt, sign_oidc_jwt_hybrid, sign_oidc_jwt_ml_dsa_65,
    verify_oidc_jwt, verify_oidc_jwt_with_profile, JwkEd25519, KmsKeyRing, KmsKeyStatus,
    KmsKeyVersion, OidcClaims, OidcConfig, PqcJwk, PqcOidcConfig, RateLimitDecision,
    RevocationBoxFuture, RevocationEntry, RevocationList, RevocationSyncBackend, TenantRateLimiter,
    KMS_KEYRING_SCHEMA, OIDC_CONFIG_SCHEMA,
};
pub use customer_sla::{
    CustomerSlaReport, CustomerSlaSpec, CUSTOMER_SLA_REPORT_SCHEMA, CUSTOMER_SLA_SPEC_SCHEMA,
};
pub use ring6_reconciliation::{
    CandidateActDecision, ChurnReason, ChurnSplitSummary, DunningState, FinalizedMultiSinkSplit,
    GateReentryTarget, MultiSinkSplitPolicy, PixReconciliationEvent, PixReconciliationOutcome,
    Ring6Error, Ring6Reconciler, SinkAllocation, StripeAttemptRecord, StripeRetryDecision,
    BRT_UTC_OFFSET_SECS, PIX_AUTOMATICO_CUTOFF_HOUR_BRT, STRIPE_IDEMPOTENCY_WINDOW_SECS,
};
pub use saas_governance::{
    evaluate_pricing_gate, resolve_effective_entitlements, revenue_gate_descriptor,
    validate_discovery_icp, validate_gtm_motion, validate_instrumentation_evolution,
    validate_mvp_kill_criteria, validate_pricing_boot_config, validate_versioned_instrumentation,
    CacPaybackInput, CacPaybackReport, CohortPricingPolicy, ContributionMarginInput,
    DiscoveryIcpSpec, EffectiveEntitlements, ExpiringGrant, GtmMotionKind, GtmMotionSpec,
    InstrumentationEvolutionSpec, LtvCacInput, LtvCacReport, LtvMethod, MetricDefinitionVersion,
    MrrArrReport, MvpKillCriteriaSpec, OwnedExpiringFlag, PricingBootConfig, PricingFlagDomain,
    PricingGateDecision, PricingGateVerdict, RetentionCohortInput, RetentionReport,
    RevenueGateDescriptor, RevenueGateId, SaasGovernanceError, SaasMetricsRegistry,
    VersionedInstrumentationSpec, PRICING_GATE_DECISION_SCHEMA, REVENUE_GATE_CATALOG,
    SAAS_GOVERNANCE_SCHEMA,
};

pub const CALLER_TOKEN_SCHEMA: &str = "arkhe-caller-token/v1";
pub const CALLER_AUTH_KEY_SCHEMA: &str = "arkhe-caller-auth-key/v1";
pub const CALLER_TOKEN_DOMAIN: &[u8] = b"ARKHE-CALLER-TOKEN-V1\n";
pub const DEFAULT_CALLER_TOKEN_TTL_SECONDS: i64 = 3_600;
pub const MAX_CALLER_TOKEN_TTL_SECONDS: i64 = 86_400;
pub const ALLOWED_CALLER_TOKEN_SCOPES: &[&str] = &["verify:read", "billing:read"];
pub const RECONCILE_SCHEMA: &str = "arkhe-reconcile/v1";
pub const PRICE_BOOK_SCHEMA: &str = "arkhe-price-book/v1";
pub const PRICE_BOOK_STATUS_OPERATOR: &str = "operator-supplied";
pub const PRICE_BOOK_STATUS_COMMERCIAL: &str = "commercial";
pub const INVOICE_DRAFT_SCHEMA: &str = "arkhe-invoice-draft/v1";
pub const INVOICE_ISSUED_SCHEMA: &str = "arkhe-invoice/v1";
pub const SIGNED_SLA_WINDOW_SCHEMA: &str = "arkhe-sla-window/v1";
pub const SIGNED_SLA_WINDOW_DOMAIN: &[u8] = b"ARKHE-SLA-WINDOW-V1\n";
/// Limite máximo de bytes por linha em `events.jsonl` para evitar alocação ilimitada.
pub const MAX_METER_LINE_BYTES: usize = 64 * 1024;

/// Ordem canônica de variáveis de ambiente consultadas para resolver [`RuntimeEnvironment`].
pub const RUNTIME_ENV_VAR_KEYS: [&str; 3] = ["ARKHE_ENV", "APP_ENV", "ENV"];

/// Ambiente de execução canônico resolvido a partir de `ARKHE_ENV` (com fallback
/// para `APP_ENV` e `ENV`).
///
/// Segue a política fail-closed do Arkhe: valores ausentes, vazios ou desconhecidos
/// assumem [`Self::Production`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeEnvironment {
    /// Desenvolvimento, teste ou execução local.
    Development,
    /// Homologação / staging.
    Staging,
    /// Produção (padrão fail-closed quando `ARKHE_ENV` está ausente ou desconhecido).
    Production,
}

impl RuntimeEnvironment {
    /// Resolve o ambiente a partir das variáveis de ambiente do processo
    /// (`ARKHE_ENV`, `APP_ENV`, `ENV`), assumindo [`Self::Production`] em modo fail-closed.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Resolve o ambiente usando uma função determinística de consulta (sem ler `std::env`),
    /// assumindo [`Self::Production`] quando nenhuma variável estiver definida ou reconhecida.
    #[must_use]
    pub fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw = RUNTIME_ENV_VAR_KEYS.into_iter().find_map(|key| {
            lookup(key)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        });
        Self::from_env_value(raw.as_deref())
    }

    /// Interpreta um valor opcional de `ARKHE_ENV`; ausente, vazio ou desconhecido resolve
    /// fail-closed para [`Self::Production`].
    #[must_use]
    pub fn from_env_value(value: Option<&str>) -> Self {
        match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("development" | "dev" | "local" | "test" | "testing") => Self::Development,
            Some("staging" | "stage" | "stg" | "homolog" | "homologacao" | "preprod") => {
                Self::Staging
            }
            _ => Self::Production,
        }
    }

    /// Retorna `true` quando o ambiente resolvido é [`Self::Production`].
    #[must_use]
    pub const fn is_production(self) -> bool {
        matches!(self, Self::Production)
    }

    /// Retorna o rótulo textual canônico do ambiente.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Staging => "staging",
            Self::Production => "production",
        }
    }
}

impl std::fmt::Display for RuntimeEnvironment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<&str> for RuntimeEnvironment {
    fn from(value: &str) -> Self {
        Self::from_env_value(Some(value))
    }
}

impl From<String> for RuntimeEnvironment {
    fn from(value: String) -> Self {
        Self::from_env_value(Some(value.as_str()))
    }
}

/// Operator public key used to verify signed caller identity tokens (P-03).
/// Separate from `X-Arkhe-Seat` (which remains strictly a metering unit).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CallerAuthKey {
    pub schema: String,
    pub public_key_hex: String,
}

/// Operator-signed caller credential bound to a specific `seat` (P-03).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CallerToken {
    pub schema: String,
    pub seat: String,
    pub subject: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub nonce: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    pub signature: String,
}

fn caller_token_preimage(token: &CallerToken) -> Vec<u8> {
    let body = if token.scopes.is_empty() {
        serde_json::json!({
            "expires_at": token.expires_at,
            "issued_at": token.issued_at,
            "nonce": token.nonce,
            "schema": token.schema,
            "seat": token.seat,
            "subject": token.subject,
        })
    } else {
        serde_json::json!({
            "expires_at": token.expires_at,
            "issued_at": token.issued_at,
            "nonce": token.nonce,
            "schema": token.schema,
            "scopes": token.scopes,
            "seat": token.seat,
            "subject": token.subject,
        })
    };
    let mut out = CALLER_TOKEN_DOMAIN.to_vec();
    out.extend_from_slice(serde_json::to_string(&body).expect("json").as_bytes());
    out
}

/// Validate a requested CallerToken TTL in seconds (`1..=86_400`, max 24 hours).
pub fn validate_caller_token_ttl(ttl_seconds: i64) -> anyhow::Result<i64> {
    if ttl_seconds <= 0 || ttl_seconds > MAX_CALLER_TOKEN_TTL_SECONDS {
        anyhow::bail!(
            "ttl_seconds must be between 1 and {MAX_CALLER_TOKEN_TTL_SECONDS} seconds (24 hours)"
        );
    }
    Ok(ttl_seconds)
}

/// Validate and deduplicate explicit CallerToken scopes.
pub fn validate_caller_token_scopes(scopes: &[String]) -> anyhow::Result<Vec<String>> {
    if scopes.is_empty() {
        anyhow::bail!("at least one scope is required");
    }
    let mut normalized = Vec::with_capacity(scopes.len());
    for raw in scopes {
        let scope = raw.trim();
        if !ALLOWED_CALLER_TOKEN_SCOPES.contains(&scope) {
            anyhow::bail!(
                "unsupported scope '{scope}'; allowed scopes: {}",
                ALLOWED_CALLER_TOKEN_SCOPES.join(", ")
            );
        }
        if !normalized.iter().any(|existing: &String| existing == scope) {
            normalized.push(scope.to_string());
        }
    }
    Ok(normalized)
}

/// Generate a cryptographically random `nc_<hex>` nonce for a minted [`CallerToken`].
pub fn generate_caller_token_nonce() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("nc_{}", hex::encode(bytes))
}

/// Parse a 32-byte Ed25519 signing seed from a 64-character hex string.
pub fn parse_signing_seed_hex(raw: &str) -> anyhow::Result<[u8; 32]> {
    let trimmed = raw.trim();
    let bytes = hex::decode(trimmed)
        .map_err(|_| anyhow::anyhow!("signing seed must be valid 64-character hex"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signing seed must decode to exactly 32 bytes"))
}

/// Encode a signed [`CallerToken`] as a hex string suitable for `Authorization: Bearer <token>`.
pub fn encode_caller_token_bearer(token: &CallerToken) -> anyhow::Result<String> {
    Ok(hex::encode(serde_json::to_vec(token)?))
}

/// Sign a [`CallerToken`] using the operator's Ed25519 signing seed.
pub fn sign_caller_token(
    seat: &str,
    subject: &str,
    issued_at: i64,
    expires_at: i64,
    nonce: &str,
    seed: [u8; 32],
) -> anyhow::Result<CallerToken> {
    sign_caller_token_inner(
        seat,
        subject,
        issued_at,
        expires_at,
        nonce,
        Vec::new(),
        seed,
    )
}

/// Sign a short-lived [`CallerToken`] with explicit scope claims and bounded TTL (max 24h).
pub fn sign_caller_token_with_scopes(
    seat: &str,
    subject: &str,
    issued_at: i64,
    expires_at: i64,
    nonce: &str,
    scopes: &[String],
    seed: [u8; 32],
) -> anyhow::Result<CallerToken> {
    let ttl = expires_at
        .checked_sub(issued_at)
        .ok_or_else(|| anyhow::anyhow!("expires_at overflow"))?;
    validate_caller_token_ttl(ttl)?;
    let validated_scopes = validate_caller_token_scopes(scopes)?;
    sign_caller_token_inner(
        seat,
        subject,
        issued_at,
        expires_at,
        nonce,
        validated_scopes,
        seed,
    )
}

fn sign_caller_token_inner(
    seat: &str,
    subject: &str,
    issued_at: i64,
    expires_at: i64,
    nonce: &str,
    scopes: Vec<String>,
    seed: [u8; 32],
) -> anyhow::Result<CallerToken> {
    if !valid_id(seat) {
        anyhow::bail!("seat id is out of range");
    }
    if subject.is_empty() || subject.len() > 128 || !valid_key(nonce) {
        anyhow::bail!("subject or nonce is out of range");
    }
    if expires_at <= issued_at {
        anyhow::bail!("expires_at must be greater than issued_at");
    }
    let mut token = CallerToken {
        schema: CALLER_TOKEN_SCHEMA.to_string(),
        seat: seat.to_string(),
        subject: subject.to_string(),
        issued_at,
        expires_at,
        nonce: nonce.to_string(),
        scopes,
        signature: String::new(),
    };
    let key = SigningKey::from_bytes(&seed);
    let sig = key.sign(&caller_token_preimage(&token));
    token.signature = hex::encode(sig.to_bytes());
    Ok(token)
}

/// Load a [`CallerAuthKey`] (public key only) from disk.
pub fn load_caller_auth_key(path: &Path) -> anyhow::Result<CallerAuthKey> {
    let key: CallerAuthKey = serde_json::from_slice(&fs::read(path)?)?;
    validate_caller_auth_key(&key)?;
    Ok(key)
}

pub fn validate_caller_auth_key(key: &CallerAuthKey) -> anyhow::Result<VerifyingKey> {
    if key.schema != CALLER_AUTH_KEY_SCHEMA {
        anyhow::bail!("caller auth key schema is not {CALLER_AUTH_KEY_SCHEMA}");
    }
    let bytes = hex::decode(&key.public_key_hex)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("caller auth public_key_hex must be 32 bytes"))?;
    Ok(VerifyingKey::from_bytes(&arr)?)
}

/// Verify an operator-signed [`CallerToken`] at `now_unix` (P-03).
pub fn verify_caller_token(
    token: &CallerToken,
    auth_key: &CallerAuthKey,
    now_unix: i64,
) -> anyhow::Result<()> {
    if token.schema != CALLER_TOKEN_SCHEMA {
        anyhow::bail!("caller token schema is not {CALLER_TOKEN_SCHEMA}");
    }
    if !valid_id(&token.seat)
        || token.subject.is_empty()
        || token.subject.len() > 128
        || !valid_key(&token.nonce)
    {
        anyhow::bail!("caller token fields out of range");
    }
    if !token.scopes.is_empty() {
        validate_caller_token_scopes(&token.scopes)?;
    }
    if now_unix < token.issued_at || now_unix >= token.expires_at {
        anyhow::bail!("caller token is outside validity window");
    }
    let vk = validate_caller_auth_key(auth_key)?;
    let sig_bytes = hex::decode(&token.signature)?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|_| anyhow::anyhow!("caller token signature length invalid"))?;
    vk.verify_strict(&caller_token_preimage(token), &sig)
        .map_err(|_| anyhow::anyhow!("caller token signature verification failed"))?;
    Ok(())
}

/// Parse a `Bearer <token>` header value (accepts raw JSON or hex-encoded JSON).
pub fn parse_bearer_caller_token(header_value: &str) -> anyhow::Result<CallerToken> {
    let raw = header_value
        .strip_prefix("Bearer ")
        .ok_or_else(|| anyhow::anyhow!("authorization header must start with Bearer"))?
        .trim();
    if raw.starts_with('{') {
        Ok(serde_json::from_str(raw)?)
    } else {
        let bytes = hex::decode(raw)?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

/// One observation row exported from `provenance_observations` for P-07 reconciliation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObservationRow {
    pub observed_at: DateTime<Utc>,
    #[serde(default)]
    pub seat: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    pub receipt_id: String,
    pub overall: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReconcileDiscrepancy {
    pub source: String,
    pub seat: String,
    pub receipt_id: String,
    pub overall: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SeatReconcileSummary {
    pub meter_units: u64,
    pub db_rows: u64,
    pub missing_in_db: u64,
    pub missing_in_meter: u64,
}

/// Operator reconciliation report comparing `events.jsonl` (billing source of
/// truth) against `provenance_observations` rows (P-07).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReconcileReport {
    pub schema: String,
    pub ok: bool,
    pub meter_count: usize,
    pub db_count: usize,
    pub missing_in_db: Vec<ReconcileDiscrepancy>,
    pub missing_in_meter: Vec<ReconcileDiscrepancy>,
    pub by_seat: BTreeMap<String, SeatReconcileSummary>,
}

/// Reconcile the file meter (`dir/events.jsonl`) against database observation rows (P-07).
///
/// The file meter remains the sole source of draft invoices; discrepancies are
/// reported by seat and never mutate verdicts or billing files.
pub fn reconcile(
    meter_dir: &Path,
    observations: &[ObservationRow],
    window_start: Option<DateTime<Utc>>,
    window_end: Option<DateTime<Utc>>,
) -> anyhow::Result<ReconcileReport> {
    let meter_events = read_events(&meter_dir.join("events.jsonl"))?;
    let filtered_obs: Vec<&ObservationRow> = observations
        .iter()
        .filter(|row| {
            let after_start = window_start.is_none_or(|s| row.observed_at >= s);
            let before_end = window_end.is_none_or(|e| row.observed_at <= e);
            after_start && before_end
        })
        .collect();

    // Multiset key: (seat_or_unknown, receipt_id, overall). If both sides carry
    // idempotency_key, match on idempotency_key as well.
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
        let unknown_seat_key = (
            "unknown".into(),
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
        } else if let Some(c) = db_counts.get_mut(&unknown_seat_key).filter(|c| **c > 0) {
            *c -= 1;
            true
        } else {
            false
        };

        if !matched {
            by_seat.entry(ev.seat.clone()).or_default().missing_in_db += 1;
            missing_in_db.push(ReconcileDiscrepancy {
                source: "meter".into(),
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
    Ok(ReconcileReport {
        schema: RECONCILE_SCHEMA.into(),
        ok,
        meter_count: meter_events.len(),
        db_count: filtered_obs.len(),
        missing_in_db,
        missing_in_meter,
        by_seat,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatFile {
    pub schema: String,
    pub seat_limit: u32,
    pub seats: Vec<Seat>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seat {
    pub id: String,
    pub label: String,
    pub active: bool,
}

#[derive(Debug, Clone)]
pub struct Platform {
    pub seats: SeatFile,
    pub meter_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MeterEvent {
    pub schema: String,
    pub idempotency_key: String,
    pub seat: String,
    pub receipt_id: String,
    pub overall: String,
    pub units: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeterOutcome {
    Appended,
    Replay,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriceBook {
    pub schema: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price_book_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_from: Option<DateTime<Utc>>,
    pub currency: String,
    pub unit_price_minor: i64,
}

/// Verified settlement metadata required to issue a finalized commercial invoice.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommercialIssuance {
    pub invoice_id: String,
    pub payment_reference: String,
    pub settlement_adapter: String,
    pub reconciliation_ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvoiceDraft {
    pub schema: String,
    pub status: String,
    pub collects_payment: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invoice_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price_book_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement_adapter: Option<String>,
    pub currency: String,
    pub unit_price_minor: i64,
    pub lines: Vec<InvoiceLine>,
    pub total_minor: i64,
}

pub type Invoice = InvoiceDraft;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvoiceLine {
    pub seat: String,
    pub units: u64,
    pub amount_minor: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SlaSpec {
    pub schema: String,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
    pub probe_interval_seconds: u64,
    pub max_failed_probes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    pub at: DateTime<Utc>,
    pub ok: bool,
}

/// Signed service window authorizing customer-facing SLA reporting when backed
/// by external synthetic probes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedSlaWindow {
    pub schema: String,
    pub customer_id: String,
    pub spec: SlaSpec,
    pub external_probe_source: String,
    pub signature: String,
}

/// Synthetic probe observation with explicit provenance (`external: true` required
/// for customer-facing commitment reports).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExternalProbe {
    pub at: DateTime<Utc>,
    pub ok: bool,
    pub probe_source: String,
    pub external: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SlaReport {
    pub schema: String,
    pub observed: String,
    pub customer_commitment: bool,
    pub failed_probes: u64,
    pub notes: Vec<String>,
}

pub fn load_seats(path: &Path) -> anyhow::Result<SeatFile> {
    let file: SeatFile = serde_json::from_slice(&fs::read(path)?)?;
    validate_seats(&file)?;
    Ok(file)
}

pub fn validate_seats(file: &SeatFile) -> anyhow::Result<()> {
    if file.schema != "arkhe-seats/v1" {
        anyhow::bail!("seat file schema is not arkhe-seats/v1");
    }
    if file.seat_limit == 0 || file.seat_limit > 10_000 {
        anyhow::bail!("seat_limit must be 1 to 10000");
    }
    let mut seen = BTreeMap::new();
    let mut active = 0u32;
    for seat in &file.seats {
        if !valid_id(&seat.id) || seat.label.is_empty() || seat.label.len() > 128 {
            anyhow::bail!("seat id or label is out of range");
        }
        if seen.insert(seat.id.clone(), ()).is_some() {
            anyhow::bail!("duplicate seat {}", seat.id);
        }
        if seat.active {
            active += 1;
        }
    }
    if active > file.seat_limit {
        anyhow::bail!("active seats exceed seat_limit");
    }
    Ok(())
}

pub fn require_active(file: &SeatFile, seat_id: &str) -> anyhow::Result<()> {
    match file.seats.iter().find(|seat| seat.id == seat_id) {
        Some(seat) if seat.active => Ok(()),
        Some(_) => anyhow::bail!("seat is inactive"),
        None => anyhow::bail!("seat is unknown"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileIdentity {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    created: Option<SystemTime>,
}

impl FileIdentity {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
                created: meta.created().ok(),
            }
        }
    }

    fn same_file(&self, other: &Self) -> bool {
        #[cfg(unix)]
        {
            self.dev == other.dev && self.ino == other.ino
        }
        #[cfg(not(unix))]
        {
            self.created == other.created
        }
    }
}

#[derive(Debug, Default)]
struct MeterIndex {
    keys: HashMap<String, (String, String)>,
    offset: u64,
    identity: Option<FileIdentity>,
}

impl MeterIndex {
    fn reset(&mut self) {
        self.keys.clear();
        self.offset = 0;
        self.identity = None;
    }

    fn sync_from_disk(&mut self, path: &Path) -> anyhow::Result<()> {
        let meta = match fs::metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.reset();
                return Ok(());
            }
            Err(err) => return Err(err.into()),
        };

        let current = FileIdentity::from_metadata(&meta);
        let file_len = current.len;

        match &self.identity {
            Some(prev) if prev.same_file(&current) => {
                if file_len < self.offset {
                    self.reset();
                    self.load_from_offset(path, 0, current)?;
                } else if file_len > self.offset {
                    let start = self.offset;
                    self.load_from_offset(path, start, current)?;
                } else if prev.modified != current.modified {
                    self.reset();
                    self.load_from_offset(path, 0, current)?;
                }
            }
            _ => {
                self.reset();
                self.load_from_offset(path, 0, current)?;
            }
        }
        Ok(())
    }

    /// Carrega entradas incrementais de `events.jsonl` a partir de `start_offset`.
    ///
    /// Contrato de robustez e recuperação:
    /// - Cada linha é limitada a [`MAX_METER_LINE_BYTES`] bytes; linhas acima do limite falham
    ///   em modo fail-closed antes de alocar ilimitadamente.
    /// - Se a linha final em EOF não terminar com `\n` e contiver JSON incompleto/inválido
    ///   (queda durante `writeln!`), o arquivo é truncado para o último offset íntegro com
    ///   `set_len(valid_offset)` + `sync_data()` e um aviso estruturado é registrado.
    /// - Corrupção em linha terminada por `\n` (intermediária ou completa) falha em modo
    ///   fail-closed sem truncar o arquivo.
    fn load_from_offset(
        &mut self,
        path: &Path,
        start_offset: u64,
        identity: FileIdentity,
    ) -> anyhow::Result<()> {
        let mut file = fs::File::open(path)?;
        if start_offset > 0 {
            file.seek(SeekFrom::Start(start_offset))?;
        }
        let mut reader = io::BufReader::new(file);
        let mut parsed = Vec::new();
        let mut buf = Vec::new();
        let mut valid_offset = start_offset;
        let mut effective_identity = identity;
        loop {
            buf.clear();
            let n = (&mut reader)
                .take((MAX_METER_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut buf)?;
            if n == 0 {
                break;
            }
            if n > MAX_METER_LINE_BYTES {
                anyhow::bail!(
                    "linha de events.jsonl excede o limite de {MAX_METER_LINE_BYTES} bytes (MAX_METER_LINE_BYTES)"
                );
            }
            let has_newline = buf.ends_with(b"\n");
            let mut end = buf.len();
            while end > 0 && matches!(buf[end - 1], b'\r' | b'\n') {
                end -= 1;
            }
            let trimmed = &buf[..end];
            if trimmed.is_empty() {
                valid_offset += n as u64;
                continue;
            }
            let parse_result: anyhow::Result<MeterEvent> = std::str::from_utf8(trimmed)
                .map_err(anyhow::Error::from)
                .and_then(|s| serde_json::from_str::<MeterEvent>(s).map_err(anyhow::Error::from));
            match parse_result {
                Ok(ev) => {
                    parsed.push((ev.idempotency_key, (ev.seat, ev.receipt_id)));
                    valid_offset += n as u64;
                }
                Err(err) if !has_newline => {
                    drop(reader);
                    let write_file = OpenOptions::new().write(true).open(path)?;
                    write_file.set_len(valid_offset)?;
                    write_file.sync_data()?;
                    effective_identity = FileIdentity::from_metadata(&write_file.metadata()?);
                    tracing::warn!(
                        path = %path.display(),
                        truncated_to_offset = valid_offset,
                        discarded_bytes = n,
                        error = %err,
                        "tail truncado detectado em events.jsonl; arquivo truncado para o último offset íntegro"
                    );
                    break;
                }
                Err(err) => return Err(err),
            }
        }
        for (k, v) in parsed {
            self.keys.entry(k).or_insert(v);
        }
        self.offset = valid_offset;
        self.identity = Some(effective_identity);
        Ok(())
    }
}

fn meter_index_registry() -> &'static Mutex<HashMap<PathBuf, Arc<Mutex<MeterIndex>>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<MeterIndex>>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn meter_index_for_dir_in(
    registry_mutex: &Mutex<HashMap<PathBuf, Arc<Mutex<MeterIndex>>>>,
    dir: &Path,
) -> anyhow::Result<Arc<Mutex<MeterIndex>>> {
    let key = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut registry = registry_mutex
        .lock()
        .map_err(|_| anyhow::anyhow!("meter index registry mutex poisoned (fail-closed)"))?;
    Ok(registry
        .entry(key)
        .or_insert_with(|| Arc::new(Mutex::new(MeterIndex::default())))
        .clone())
}

fn meter_index_for_dir(dir: &Path) -> anyhow::Result<Arc<Mutex<MeterIndex>>> {
    meter_index_for_dir_in(meter_index_registry(), dir)
}

/// Registra um evento de medição em `events.jsonl` com idempotência e persistência durável
/// (`flush()` + `sync_data()`).
pub fn record(dir: &Path, event: &MeterEvent) -> anyhow::Result<MeterOutcome> {
    if event.schema != "arkhe-meter/v1" || event.units != 1 {
        anyhow::bail!("meter event must be one unit of arkhe-meter/v1");
    }
    if !valid_key(&event.idempotency_key) || !valid_id(&event.seat) || !is_hex64(&event.receipt_id)
    {
        anyhow::bail!("meter identity is out of range");
    }
    if !matches!(event.overall.as_str(), "PASS" | "FAIL" | "INCONCLUSIVE") {
        anyhow::bail!("overall is not a verdict");
    }
    fs::create_dir_all(dir)?;
    let path = dir.join("events.jsonl");
    let dir_index = meter_index_for_dir(dir)?;
    let mut index = dir_index
        .lock()
        .map_err(|_| anyhow::anyhow!("meter index mutex poisoned (fail-closed)"))?;
    index.sync_from_disk(&path)?;
    if let Some((prior_seat, prior_receipt_id)) = index.keys.get(&event.idempotency_key) {
        if prior_seat != &event.seat || prior_receipt_id != &event.receipt_id {
            anyhow::bail!("idempotency key already recorded for another receipt");
        }
        return Ok(MeterOutcome::Replay);
    }
    let serialized = serde_json::to_string(event)?;
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    writeln!(file, "{serialized}")?;
    file.flush()?;
    file.sync_data()?;
    let post_meta = file.metadata()?;
    index.offset = post_meta.len();
    index.identity = Some(FileIdentity::from_metadata(&post_meta));
    index.keys.insert(
        event.idempotency_key.clone(),
        (event.seat.clone(), event.receipt_id.clone()),
    );
    Ok(MeterOutcome::Appended)
}

fn validate_price_book_common(book: &PriceBook) -> anyhow::Result<()> {
    if book.schema != PRICE_BOOK_SCHEMA {
        anyhow::bail!("price book schema must be {PRICE_BOOK_SCHEMA}");
    }
    if book.currency.len() != 3 || !book.currency.chars().all(|char| char.is_ascii_uppercase()) {
        anyhow::bail!("currency must be three uppercase letters");
    }
    if book.unit_price_minor < 0 {
        anyhow::bail!("unit price cannot be negative");
    }
    if book.status == PRICE_BOOK_STATUS_COMMERCIAL {
        match book.price_book_id.as_deref() {
            Some(id) if valid_key(id) => {}
            _ => anyhow::bail!("commercial price book requires a valid price_book_id"),
        }
    }
    Ok(())
}

fn compute_invoice_lines(
    dir: &Path,
    unit_price_minor: i64,
) -> anyhow::Result<(Vec<InvoiceLine>, i64)> {
    let mut units_by_seat: BTreeMap<String, u64> = BTreeMap::new();
    for event in read_events(&dir.join("events.jsonl"))? {
        let total = units_by_seat.entry(event.seat).or_insert(0);
        *total = total
            .checked_add(event.units)
            .ok_or_else(|| anyhow::anyhow!("unit overflow"))?;
    }
    let mut lines = Vec::new();
    let mut total_minor: i64 = 0;
    for (seat, units) in units_by_seat {
        let amount = i64::try_from(units)
            .ok()
            .and_then(|count| count.checked_mul(unit_price_minor))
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
    Ok((lines, total_minor))
}

/// Emit a non-collecting draft invoice (`status: "draft"`, `collects_payment: false`).
/// Accepts both `"operator-supplied"` and published `"commercial"` price books for draft preview.
pub fn bill(dir: &Path, book: &PriceBook) -> anyhow::Result<InvoiceDraft> {
    if book.status != PRICE_BOOK_STATUS_OPERATOR && book.status != PRICE_BOOK_STATUS_COMMERCIAL {
        anyhow::bail!("price book status must be {PRICE_BOOK_STATUS_OPERATOR} or {PRICE_BOOK_STATUS_COMMERCIAL}");
    }
    validate_price_book_common(book)?;
    let (lines, total_minor) = compute_invoice_lines(dir, book.unit_price_minor)?;
    Ok(InvoiceDraft {
        schema: INVOICE_DRAFT_SCHEMA.to_string(),
        status: "draft".to_string(),
        collects_payment: false,
        invoice_id: None,
        price_book_id: book.price_book_id.clone(),
        payment_reference: None,
        settlement_adapter: None,
        currency: book.currency.clone(),
        unit_price_minor: book.unit_price_minor,
        lines,
        total_minor,
    })
}

/// Emit a finalized commercial invoice (`status: "issued"`, `collects_payment: true`).
/// Requires a published `commercial` price book, passing reconciliation (`reconciliation_ok: true`),
/// non-zero billable usage, and a verifiable payment reference / settlement adapter.
pub fn bill_commercial(
    dir: &Path,
    book: &PriceBook,
    issuance: &CommercialIssuance,
) -> anyhow::Result<Invoice> {
    if book.status != PRICE_BOOK_STATUS_COMMERCIAL {
        anyhow::bail!("finalized commercial invoicing requires price book status {PRICE_BOOK_STATUS_COMMERCIAL}");
    }
    validate_price_book_common(book)?;
    if book.unit_price_minor <= 0 {
        anyhow::bail!("commercial price book unit_price_minor must be positive");
    }
    if !issuance.reconciliation_ok {
        anyhow::bail!(
            "cannot issue commercial invoice before meter/database reconciliation passes"
        );
    }
    if !valid_key(&issuance.invoice_id) {
        anyhow::bail!("invoice_id is out of range");
    }
    if !valid_key(&issuance.payment_reference) {
        anyhow::bail!("payment_reference is out of range");
    }
    if !valid_id(&issuance.settlement_adapter) {
        anyhow::bail!("settlement_adapter is out of range");
    }
    let (lines, total_minor) = compute_invoice_lines(dir, book.unit_price_minor)?;
    if lines.is_empty() || total_minor <= 0 {
        anyhow::bail!("cannot issue commercial invoice with zero billable usage");
    }
    Ok(InvoiceDraft {
        schema: INVOICE_ISSUED_SCHEMA.to_string(),
        status: "issued".to_string(),
        collects_payment: true,
        invoice_id: Some(issuance.invoice_id.clone()),
        price_book_id: book.price_book_id.clone(),
        payment_reference: Some(issuance.payment_reference.clone()),
        settlement_adapter: Some(issuance.settlement_adapter.clone()),
        currency: book.currency.clone(),
        unit_price_minor: book.unit_price_minor,
        lines,
        total_minor,
    })
}

fn validate_sla_spec(spec: &SlaSpec) -> anyhow::Result<()> {
    if spec.schema != "arkhe-sla/v1" {
        anyhow::bail!("sla schema is not arkhe-sla/v1");
    }
    if spec.window_end <= spec.window_start
        || spec.probe_interval_seconds == 0
        || spec.probe_interval_seconds > 86_400
    {
        anyhow::bail!("sla window or interval is out of range");
    }
    Ok(())
}

fn evaluate_probes(
    spec: &SlaSpec,
    probes: &[Probe],
    notes: &mut Vec<String>,
) -> (&'static str, u64) {
    if probes.is_empty() {
        notes.push("no probes in the window".into());
        return ("INCONCLUSIVE", 0);
    }
    let mut ordered = probes.to_vec();
    ordered.sort_by_key(|probe| probe.at);
    let interval = spec.probe_interval_seconds as i64;
    let gap = |left: DateTime<Utc>, right: DateTime<Utc>| (right - left).num_seconds() > interval;
    if gap(spec.window_start, ordered[0].at) || gap(ordered[ordered.len() - 1].at, spec.window_end)
    {
        notes.push("probes do not cover the window".into());
        return (
            "INCONCLUSIVE",
            ordered.iter().filter(|probe| !probe.ok).count() as u64,
        );
    }
    for pair in ordered.windows(2) {
        if gap(pair[0].at, pair[1].at) {
            notes.push("probes leave a gap inside the window".into());
            return (
                "INCONCLUSIVE",
                ordered.iter().filter(|probe| !probe.ok).count() as u64,
            );
        }
    }
    let failed = ordered.iter().filter(|probe| !probe.ok).count() as u64;
    if failed > spec.max_failed_probes {
        notes.push("failed probes exceed the operator threshold".into());
        return ("FAIL", failed);
    }
    ("COVERED", failed)
}

pub fn observe_sla(spec: &SlaSpec, probes: &[Probe]) -> anyhow::Result<SlaReport> {
    validate_sla_spec(spec)?;
    let mut notes = vec![
        "this report is the operator's own probes, not a commitment sold to a customer".into(),
    ];
    let (observed, failed) = evaluate_probes(spec, probes, &mut notes);
    Ok(report_with(observed, false, failed, notes))
}

fn is_internal_probe_source(source: &str) -> bool {
    let lower = source.to_ascii_lowercase();
    lower.is_empty()
        || lower == "internal"
        || lower.starts_with("internal-")
        || lower.contains("operator-internal")
}

fn sla_window_preimage(window: &SignedSlaWindow) -> Vec<u8> {
    let body = serde_json::json!({
        "customer_id": window.customer_id,
        "external_probe_source": window.external_probe_source,
        "schema": window.schema,
        "spec": {
            "max_failed_probes": window.spec.max_failed_probes,
            "probe_interval_seconds": window.spec.probe_interval_seconds,
            "schema": window.spec.schema,
            "window_end": window.spec.window_end.to_rfc3339(),
            "window_start": window.spec.window_start.to_rfc3339(),
        },
    });
    let mut out = SIGNED_SLA_WINDOW_DOMAIN.to_vec();
    out.extend_from_slice(serde_json::to_string(&body).expect("json").as_bytes());
    out
}

/// Sign a service window for opt-in customer-facing SLA reporting.
pub fn sign_sla_window(
    customer_id: &str,
    spec: SlaSpec,
    external_probe_source: &str,
    seed: [u8; 32],
) -> anyhow::Result<SignedSlaWindow> {
    if !valid_id(customer_id) {
        anyhow::bail!("customer_id is out of range");
    }
    validate_sla_spec(&spec)?;
    if !valid_key(external_probe_source) || is_internal_probe_source(external_probe_source) {
        anyhow::bail!("external_probe_source must name a non-internal synthetic probe source");
    }
    let mut window = SignedSlaWindow {
        schema: SIGNED_SLA_WINDOW_SCHEMA.to_string(),
        customer_id: customer_id.to_string(),
        spec,
        external_probe_source: external_probe_source.to_string(),
        signature: String::new(),
    };
    let key = SigningKey::from_bytes(&seed);
    let sig = key.sign(&sla_window_preimage(&window));
    window.signature = hex::encode(sig.to_bytes());
    Ok(window)
}

/// Verify a [`SignedSlaWindow`] against the operator's Ed25519 public key.
pub fn verify_sla_window(window: &SignedSlaWindow, auth_key: &CallerAuthKey) -> anyhow::Result<()> {
    if window.schema != SIGNED_SLA_WINDOW_SCHEMA {
        anyhow::bail!("signed sla window schema is not {SIGNED_SLA_WINDOW_SCHEMA}");
    }
    if !valid_id(&window.customer_id) {
        anyhow::bail!("customer_id is out of range");
    }
    validate_sla_spec(&window.spec)?;
    if !valid_key(&window.external_probe_source)
        || is_internal_probe_source(&window.external_probe_source)
    {
        anyhow::bail!("external_probe_source must name a non-internal synthetic probe source");
    }
    let vk = validate_caller_auth_key(auth_key)?;
    let sig_bytes = hex::decode(&window.signature)?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|_| anyhow::anyhow!("signed sla window signature length invalid"))?;
    vk.verify_strict(&sla_window_preimage(window), &sig)
        .map_err(|_| anyhow::anyhow!("signed sla window signature verification failed"))?;
    Ok(())
}

/// Evaluate a customer-facing SLA report backed by a verified [`SignedSlaWindow`]
/// and external synthetic probes. Internal probes are always marked
/// `customer_commitment: false`.
pub fn observe_customer_sla(
    window: &SignedSlaWindow,
    auth_key: &CallerAuthKey,
    probes: &[ExternalProbe],
) -> anyhow::Result<SlaReport> {
    verify_sla_window(window, auth_key)?;
    let mut notes = Vec::new();
    if probes.is_empty() {
        notes.push(
            "no external synthetic probes in the window; customer_commitment remains false".into(),
        );
        return Ok(report_with("INCONCLUSIVE", false, 0, notes));
    }
    let mut has_internal = false;
    let mut raw_probes = Vec::with_capacity(probes.len());
    for probe in probes {
        if !probe.external || is_internal_probe_source(&probe.probe_source) {
            has_internal = true;
        } else if probe.probe_source != window.external_probe_source {
            anyhow::bail!(
                "external probe source {} does not match signed service window source {}",
                probe.probe_source,
                window.external_probe_source
            );
        }
        raw_probes.push(Probe {
            at: probe.at,
            ok: probe.ok,
        });
    }
    let customer_commitment = !has_internal;
    if has_internal {
        notes.push("internal probes detected; customer_commitment remains false".into());
    } else {
        notes.push(format!(
            "backed by signed service window for customer {} and external synthetic probes ({})",
            window.customer_id, window.external_probe_source
        ));
    }
    let (observed, failed) = evaluate_probes(&window.spec, &raw_probes, &mut notes);
    Ok(report_with(observed, customer_commitment, failed, notes))
}

fn report_with(
    observed: &str,
    customer_commitment: bool,
    failed: u64,
    notes: Vec<String>,
) -> SlaReport {
    SlaReport {
        schema: "arkhe-sla-report/v1".to_string(),
        observed: observed.to_string(),
        customer_commitment,
        failed_probes: failed,
        notes,
    }
}

fn read_events(path: &Path) -> anyhow::Result<Vec<MeterEvent>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = fs::File::open(path)?;
    let mut events = Vec::new();
    for line in std::io::BufReader::new(file).lines() {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        events.push(serde_json::from_str(&line)?);
    }
    Ok(events)
}

pub(crate) fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

pub(crate) fn valid_key(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.bytes().all(|byte| byte.is_ascii_graphic())
}

pub(crate) fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn seats(limit: u32, active: bool) -> SeatFile {
        SeatFile {
            schema: "arkhe-seats/v1".to_string(),
            seat_limit: limit,
            seats: vec![Seat {
                id: "lab".into(),
                label: "Lab".into(),
                active,
            }],
        }
    }

    fn event(key: &str) -> MeterEvent {
        MeterEvent {
            schema: "arkhe-meter/v1".to_string(),
            idempotency_key: key.into(),
            seat: "lab".into(),
            receipt_id: "ab".repeat(32),
            overall: "PASS".into(),
            units: 1,
        }
    }

    #[test]
    fn unknown_seat_and_over_limit_fail() {
        let file = seats(1, true);
        assert!(require_active(&file, "other").is_err());
        assert!(require_active(&seats(1, false), "lab").is_err());
        let mut over = seats(1, true);
        over.seats.push(Seat {
            id: "two".into(),
            label: "Two".into(),
            active: true,
        });
        assert!(validate_seats(&over).is_err());
    }

    #[test]
    fn replay_bills_one_unit_and_refuses_an_adopted_price() {
        let dir = std::env::temp_dir().join(format!("arkhe-meter-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(record(&dir, &event("k1")).unwrap(), MeterOutcome::Appended);
        assert_eq!(record(&dir, &event("k1")).unwrap(), MeterOutcome::Replay);
        assert!(record(
            &dir,
            &MeterEvent {
                receipt_id: "cd".repeat(32),
                ..event("k1")
            }
        )
        .is_err());
        let book = PriceBook {
            schema: "arkhe-price-book/v1".into(),
            status: "operator-supplied".into(),
            price_book_id: None,
            effective_from: None,
            currency: "USD".into(),
            unit_price_minor: 100,
        };
        let invoice = bill(&dir, &book).unwrap();
        assert_eq!(invoice.total_minor, 100);
        assert!(!invoice.collects_payment);
        assert_eq!(invoice.status, "draft");
        let adopted = PriceBook {
            status: "not-adopted".into(),
            ..book
        };
        assert!(bill(&dir, &adopted).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn commercial_billing_supports_draft_and_issued_states_with_reconciliation_gate() {
        let dir = std::env::temp_dir().join(format!("arkhe-commercial-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        record(&dir, &event("k-c1")).unwrap();
        record(&dir, &event("k-c2")).unwrap();

        let commercial_book = PriceBook {
            schema: PRICE_BOOK_SCHEMA.into(),
            status: PRICE_BOOK_STATUS_COMMERCIAL.into(),
            price_book_id: Some("pb-onprem-2026-v1".into()),
            effective_from: Some(Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap()),
            currency: "USD".into(),
            unit_price_minor: 50,
        };

        // Draft preview from commercial price book still does not collect payment.
        let draft = bill(&dir, &commercial_book).unwrap();
        assert_eq!(draft.status, "draft");
        assert!(!draft.collects_payment);
        assert_eq!(draft.total_minor, 100);

        let issuance = CommercialIssuance {
            invoice_id: "inv-2026-0001".into(),
            payment_reference: "wire-ref-998877".into(),
            settlement_adapter: "wire-transfer".into(),
            reconciliation_ok: true,
        };
        let issued = bill_commercial(&dir, &commercial_book, &issuance).unwrap();
        assert_eq!(issued.schema, INVOICE_ISSUED_SCHEMA);
        assert_eq!(issued.status, "issued");
        assert!(issued.collects_payment);
        assert_eq!(issued.total_minor, 100);
        assert_eq!(issued.invoice_id.as_deref(), Some("inv-2026-0001"));
        assert_eq!(issued.price_book_id.as_deref(), Some("pb-onprem-2026-v1"));
        assert_eq!(issued.payment_reference.as_deref(), Some("wire-ref-998877"));
        assert_eq!(issued.settlement_adapter.as_deref(), Some("wire-transfer"));

        // Must refuse commercial issuance if reconciliation failed.
        let un_reconciled = CommercialIssuance {
            reconciliation_ok: false,
            ..issuance.clone()
        };
        assert!(bill_commercial(&dir, &commercial_book, &un_reconciled).is_err());

        // Must refuse commercial issuance with operator-supplied price book.
        let operator_book = PriceBook {
            status: PRICE_BOOK_STATUS_OPERATOR.into(),
            ..commercial_book
        };
        assert!(bill_commercial(&dir, &operator_book, &issuance).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn customer_sla_requires_signed_window_and_external_probes() {
        let seed = [0x77u8; 32];
        let pub_hex = hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        let auth_key = CallerAuthKey {
            schema: CALLER_AUTH_KEY_SCHEMA.into(),
            public_key_hex: pub_hex,
        };
        let start = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
        let spec = SlaSpec {
            schema: "arkhe-sla/v1".into(),
            window_start: start,
            window_end: start + chrono::Duration::minutes(2),
            probe_interval_seconds: 60,
            max_failed_probes: 0,
        };
        let window =
            sign_sla_window("partner-acme", spec.clone(), "synthetic-external-v1", seed).unwrap();

        // External probes with valid signed window -> customer_commitment: true.
        let external_probes = vec![
            ExternalProbe {
                at: start,
                ok: true,
                probe_source: "synthetic-external-v1".into(),
                external: true,
            },
            ExternalProbe {
                at: start + chrono::Duration::seconds(60),
                ok: true,
                probe_source: "synthetic-external-v1".into(),
                external: true,
            },
            ExternalProbe {
                at: spec.window_end,
                ok: true,
                probe_source: "synthetic-external-v1".into(),
                external: true,
            },
        ];
        let report = observe_customer_sla(&window, &auth_key, &external_probes).unwrap();
        assert_eq!(report.observed, "COVERED");
        assert!(report.customer_commitment);

        // Internal probes always stay customer_commitment: false.
        let mut mixed_probes = external_probes.clone();
        mixed_probes[1].external = false;
        let internal_report = observe_customer_sla(&window, &auth_key, &mixed_probes).unwrap();
        assert_eq!(internal_report.observed, "COVERED");
        assert!(!internal_report.customer_commitment);

        // Empty probes stay INCONCLUSIVE and customer_commitment: false.
        let empty_report = observe_customer_sla(&window, &auth_key, &[]).unwrap();
        assert_eq!(empty_report.observed, "INCONCLUSIVE");
        assert!(!empty_report.customer_commitment);

        // Tampered signed window is rejected.
        let mut tampered = window.clone();
        tampered.customer_id = "other-partner".into();
        assert!(observe_customer_sla(&tampered, &auth_key, &external_probes).is_err());

        // Mismatched external probe source is rejected.
        let mut wrong_source = external_probes;
        wrong_source[0].probe_source = "other-external-probe".into();
        assert!(observe_customer_sla(&window, &auth_key, &wrong_source).is_err());
    }

    #[test]
    fn sla_without_probes_stays_inconclusive() {
        let start = Utc.with_ymd_and_hms(2026, 11, 17, 0, 0, 0).unwrap();
        let spec = SlaSpec {
            schema: "arkhe-sla/v1".into(),
            window_start: start,
            window_end: start + chrono::Duration::minutes(2),
            probe_interval_seconds: 60,
            max_failed_probes: 0,
        };
        let empty = observe_sla(&spec, &[]).unwrap();
        assert_eq!(empty.observed, "INCONCLUSIVE");
        assert!(!empty.customer_commitment);
        let probes = vec![
            Probe {
                at: start,
                ok: true,
            },
            Probe {
                at: start + chrono::Duration::seconds(60),
                ok: false,
            },
            Probe {
                at: spec.window_end,
                ok: true,
            },
        ];
        let failed = observe_sla(&spec, &probes).unwrap();
        assert_eq!(failed.observed, "FAIL");
        let covered = observe_sla(
            &spec,
            &[
                probes[0].clone(),
                Probe {
                    at: probes[1].at,
                    ok: true,
                },
                probes[2].clone(),
            ],
        )
        .unwrap();
        assert_eq!(covered.observed, "COVERED");
        assert!(!covered.customer_commitment);
    }

    #[test]
    fn p03_caller_token_verifies_strictly_and_rejects_tampering_or_expiry() {
        let seed = [0x42u8; 32];
        let pub_hex = hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        let auth_key = CallerAuthKey {
            schema: CALLER_AUTH_KEY_SCHEMA.into(),
            public_key_hex: pub_hex,
        };
        let token = sign_caller_token(
            "lab",
            "ops-client",
            1_700_000_000,
            1_700_003_600,
            "n1",
            seed,
        )
        .unwrap();
        verify_caller_token(&token, &auth_key, 1_700_000_100).unwrap();

        // Expired token rejected.
        assert!(verify_caller_token(&token, &auth_key, 1_700_003_600).is_err());

        // Seat tamper rejected.
        let mut tampered = token.clone();
        tampered.seat = "other".into();
        assert!(verify_caller_token(&tampered, &auth_key, 1_700_000_100).is_err());

        // Round-trip Bearer hex parsing.
        let header = format!(
            "Bearer {}",
            hex::encode(serde_json::to_vec(&token).unwrap())
        );
        let parsed = parse_bearer_caller_token(&header).unwrap();
        assert_eq!(parsed, token);
    }

    #[test]
    fn scoped_caller_token_enforces_ttl_bounds_and_binds_scopes_to_signature() {
        let seed = [0x44u8; 32];
        let pub_hex = hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        let auth_key = CallerAuthKey {
            schema: CALLER_AUTH_KEY_SCHEMA.into(),
            public_key_hex: pub_hex,
        };
        let nonce = generate_caller_token_nonce();
        assert!(nonce.starts_with("nc_"));
        assert!(valid_key(&nonce));

        let scopes = vec!["verify:read".to_string(), "billing:read".to_string()];
        let token = sign_caller_token_with_scopes(
            "prod-core-01",
            "agent-verifier-ci",
            1_700_000_000,
            1_700_003_600,
            &nonce,
            &scopes,
            seed,
        )
        .unwrap();
        assert_eq!(token.scopes, scopes);
        verify_caller_token(&token, &auth_key, 1_700_000_100).unwrap();

        // Scope tamper must fail signature verification.
        let mut tampered = token.clone();
        tampered.scopes = vec!["verify:read".to_string()];
        assert!(verify_caller_token(&tampered, &auth_key, 1_700_000_100).is_err());

        // TTL > 24h must be rejected.
        assert!(sign_caller_token_with_scopes(
            "prod-core-01",
            "agent-verifier-ci",
            1_700_000_000,
            1_700_000_000 + MAX_CALLER_TOKEN_TTL_SECONDS + 1,
            &nonce,
            &scopes,
            seed,
        )
        .is_err());

        // Unknown scope must be rejected.
        assert!(sign_caller_token_with_scopes(
            "prod-core-01",
            "agent-verifier-ci",
            1_700_000_000,
            1_700_003_600,
            &nonce,
            &["admin:all".to_string()],
            seed,
        )
        .is_err());

        // Bearer round-trip.
        let bearer = encode_caller_token_bearer(&token).unwrap();
        let parsed = parse_bearer_caller_token(&format!("Bearer {bearer}")).unwrap();
        assert_eq!(parsed, token);
    }

    #[test]
    fn p07_reconcile_reports_both_meter_only_and_db_only_discrepancies() {
        let dir = std::env::temp_dir().join(format!("arkhe-reconcile-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let shared = event("k-shared");
        let meter_only = MeterEvent {
            idempotency_key: "k-meter-only".into(),
            receipt_id: "11".repeat(32),
            ..event("k-meter-only")
        };
        record(&dir, &shared).unwrap();
        record(&dir, &meter_only).unwrap();

        let now = Utc.with_ymd_and_hms(2026, 11, 21, 12, 0, 0).unwrap();
        let obs = vec![
            ObservationRow {
                observed_at: now,
                seat: Some("lab".into()),
                idempotency_key: Some("k-shared".into()),
                receipt_id: shared.receipt_id.clone(),
                overall: "PASS".into(),
            },
            ObservationRow {
                observed_at: now,
                seat: Some("lab".into()),
                idempotency_key: Some("k-db-only".into()),
                receipt_id: "22".repeat(32),
                overall: "FAIL".into(),
            },
        ];

        let report = reconcile(&dir, &obs, None, None).unwrap();
        assert!(!report.ok);
        assert_eq!(report.missing_in_db.len(), 1);
        assert_eq!(report.missing_in_db[0].receipt_id, "11".repeat(32));
        assert_eq!(report.missing_in_meter.len(), 1);
        assert_eq!(report.missing_in_meter[0].receipt_id, "22".repeat(32));
        assert_eq!(report.by_seat["lab"].missing_in_db, 1);
        assert_eq!(report.by_seat["lab"].missing_in_meter, 1);

        // Matching rows produce ok == true.
        let matching_obs = vec![
            obs[0].clone(),
            ObservationRow {
                observed_at: now,
                seat: Some("lab".into()),
                idempotency_key: Some("k-meter-only".into()),
                receipt_id: "11".repeat(32),
                overall: "PASS".into(),
            },
        ];
        let ok_report = reconcile(&dir, &matching_obs, None, None).unwrap();
        assert!(ok_report.ok);
        let _ = fs::remove_dir_all(&dir);
    }

    fn unique_temp_dir(label: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("arkhe-meter-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn record_index_handles_replay_and_conflict_rejection() {
        let dir = unique_temp_dir("replay-conflict");
        let base = event("k-rc-1");
        assert_eq!(record(&dir, &base).unwrap(), MeterOutcome::Appended);
        assert_eq!(record(&dir, &base).unwrap(), MeterOutcome::Replay);

        // Mismatched receipt_id must fail with conflict message.
        let bad_receipt = MeterEvent {
            receipt_id: "cd".repeat(32),
            ..base.clone()
        };
        let err = record(&dir, &bad_receipt).unwrap_err();
        assert!(err.to_string().contains("another receipt"));

        // Mismatched seat must also fail with conflict message.
        let bad_seat = MeterEvent {
            seat: "other-seat".into(),
            ..base.clone()
        };
        let err = record(&dir, &bad_seat).unwrap_err();
        assert!(err.to_string().contains("another receipt"));

        assert_eq!(read_events(&dir.join("events.jsonl")).unwrap().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_index_cold_start_reloads_existing_events_jsonl() {
        let dir = unique_temp_dir("cold-start");
        let ev1 = event("k-cold-1");
        let ev2 = MeterEvent {
            idempotency_key: "k-cold-2".into(),
            receipt_id: "11".repeat(32),
            ..event("k-cold-2")
        };
        assert_eq!(record(&dir, &ev1).unwrap(), MeterOutcome::Appended);
        assert_eq!(record(&dir, &ev2).unwrap(), MeterOutcome::Appended);

        // Simulate process cold start by removing the cached directory entry.
        let canonical = fs::canonicalize(&dir).unwrap();
        meter_index_registry().lock().unwrap().remove(&canonical);

        // Existing keys must still replay and reject conflicts after reload.
        assert_eq!(record(&dir, &ev1).unwrap(), MeterOutcome::Replay);
        assert!(record(
            &dir,
            &MeterEvent {
                receipt_id: "ff".repeat(32),
                ..ev2.clone()
            }
        )
        .is_err());

        // New key appends cleanly after cold-start reload.
        let ev3 = MeterEvent {
            idempotency_key: "k-cold-3".into(),
            receipt_id: "22".repeat(32),
            ..event("k-cold-3")
        };
        assert_eq!(record(&dir, &ev3).unwrap(), MeterOutcome::Appended);
        assert_eq!(read_events(&dir.join("events.jsonl")).unwrap().len(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_index_detects_external_tail_append() {
        let dir = unique_temp_dir("external-tail");
        let ev1 = event("k-tail-1");
        assert_eq!(record(&dir, &ev1).unwrap(), MeterOutcome::Appended);

        // Externally append a second event directly to events.jsonl.
        let ext = MeterEvent {
            idempotency_key: "k-tail-ext".into(),
            receipt_id: "33".repeat(32),
            ..event("k-tail-ext")
        };
        let path = dir.join("events.jsonl");
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(file, "{}", serde_json::to_string(&ext).unwrap()).unwrap();
        file.flush().unwrap();

        // Next record call should ingest only the tail and recognize `ext`.
        assert_eq!(record(&dir, &ext).unwrap(), MeterOutcome::Replay);
        assert!(record(
            &dir,
            &MeterEvent {
                receipt_id: "44".repeat(32),
                ..ext.clone()
            }
        )
        .is_err());

        let ev3 = MeterEvent {
            idempotency_key: "k-tail-3".into(),
            receipt_id: "55".repeat(32),
            ..event("k-tail-3")
        };
        assert_eq!(record(&dir, &ev3).unwrap(), MeterOutcome::Appended);
        assert_eq!(read_events(&path).unwrap().len(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_index_resets_on_file_deletion_truncation_or_replacement() {
        let dir = unique_temp_dir("reset-events");
        let path = dir.join("events.jsonl");
        let ev1 = event("k-reset-1");
        assert_eq!(record(&dir, &ev1).unwrap(), MeterOutcome::Appended);
        assert_eq!(record(&dir, &ev1).unwrap(), MeterOutcome::Replay);

        // 1. Deletion resets index so key can be recorded again with a new receipt.
        fs::remove_file(&path).unwrap();
        let ev1_new = MeterEvent {
            receipt_id: "66".repeat(32),
            ..ev1.clone()
        };
        assert_eq!(record(&dir, &ev1_new).unwrap(), MeterOutcome::Appended);
        assert_eq!(record(&dir, &ev1_new).unwrap(), MeterOutcome::Replay);

        // 2. Truncation to 0 bytes resets index.
        fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let ev1_trunc = MeterEvent {
            receipt_id: "77".repeat(32),
            ..ev1.clone()
        };
        assert_eq!(record(&dir, &ev1_trunc).unwrap(), MeterOutcome::Appended);

        // 3. Atomic file replacement (new inode/content) rebuilds index from byte 0.
        let replacement_path = dir.join("events.jsonl.new");
        let replaced_ev = MeterEvent {
            idempotency_key: "k-replaced".into(),
            receipt_id: "88".repeat(32),
            ..event("k-replaced")
        };
        fs::write(
            &replacement_path,
            format!("{}\n", serde_json::to_string(&replaced_ev).unwrap()),
        )
        .unwrap();
        fs::rename(&replacement_path, &path).unwrap();

        assert_eq!(record(&dir, &replaced_ev).unwrap(), MeterOutcome::Replay);
        // Old key from before replacement is gone, so it appends cleanly.
        assert_eq!(record(&dir, &ev1).unwrap(), MeterOutcome::Appended);
        assert_eq!(read_events(&path).unwrap().len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_index_handles_concurrent_writes_to_one_directory() {
        let dir = unique_temp_dir("concurrent");
        let threads = 8usize;
        let unique_keys = 40usize;
        let shared_key = "k-shared-concurrent";

        let handles: Vec<_> = (0..threads)
            .map(|tid| {
                let dir = dir.clone();
                std::thread::spawn(move || {
                    let mut appended_shared = 0usize;
                    let shared_ev = event(shared_key);
                    if record(&dir, &shared_ev).unwrap() == MeterOutcome::Appended {
                        appended_shared += 1;
                    }
                    for i in 0..unique_keys {
                        let key = format!("k-t{tid}-{i}");
                        let ev = MeterEvent {
                            idempotency_key: key.clone(),
                            receipt_id: format!("{tid:02x}{i:062x}"),
                            ..event(&key)
                        };
                        assert_eq!(record(&dir, &ev).unwrap(), MeterOutcome::Appended);
                    }
                    appended_shared
                })
            })
            .collect();

        let shared_appends: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(shared_appends, 1);

        let all = read_events(&dir.join("events.jsonl")).unwrap();
        assert_eq!(all.len(), 1 + threads * unique_keys);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_scaling_5000_events_stays_constant_time() {
        use std::time::{Duration, Instant};

        let dir = unique_temp_dir("scaling-5000");
        let total = 5_000usize;
        let window = 500usize;

        let mut first_window = Duration::ZERO;
        let mut last_window = Duration::ZERO;

        for i in 0..total {
            let ev = MeterEvent {
                schema: "arkhe-meter/v1".into(),
                idempotency_key: format!("k-scale-{i:05}"),
                seat: "lab".into(),
                receipt_id: format!("{i:064x}"),
                overall: "PASS".into(),
                units: 1,
            };
            let t0 = Instant::now();
            assert_eq!(record(&dir, &ev).unwrap(), MeterOutcome::Appended);
            let dt = t0.elapsed();
            if i < window {
                first_window += dt;
            } else if i >= total - window {
                last_window += dt;
            }
        }

        // Verify O(1) replay on first and last keys.
        let first_ev = MeterEvent {
            schema: "arkhe-meter/v1".into(),
            idempotency_key: "k-scale-00000".into(),
            seat: "lab".into(),
            receipt_id: format!("{:064x}", 0usize),
            overall: "PASS".into(),
            units: 1,
        };
        assert_eq!(record(&dir, &first_ev).unwrap(), MeterOutcome::Replay);
        assert_eq!(read_events(&dir.join("events.jsonl")).unwrap().len(), total);

        eprintln!(
            "file meter 5000-event scaling: first_{window}={first_window:?}, last_{window}={last_window:?}"
        );
        // Under O(N) linear scanning, last_500 parses ~19x more lines than first_500.
        // With O(1) indexing, per-write latency remains flat.
        assert!(
            last_window <= first_window * 5 + Duration::from_millis(50),
            "expected constant per-write latency; first_{window}={first_window:?}, last_{window}={last_window:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn meter_index_recovers_truncated_tail_rejects_midfile_corruption_and_oversized_line() {
        // 1. Recuperação de tail truncado sem '\n' (simulação de queda durante writeln!).
        let dir = unique_temp_dir("truncated-tail");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.jsonl");

        let ev1 = event("k-tail-ok-1");
        let valid_line = format!("{}\n", serde_json::to_string(&ev1).unwrap());
        let partial_tail = r#"{"schema":"arkhe-meter/v1","idempotency_key":"k-crashed"#;
        fs::write(&path, format!("{valid_line}{partial_tail}")).unwrap();

        let ev2 = MeterEvent {
            idempotency_key: "k-tail-ok-2".into(),
            receipt_id: "99".repeat(32),
            ..event("k-tail-ok-2")
        };
        assert_eq!(record(&dir, &ev2).unwrap(), MeterOutcome::Appended);
        // Evento íntegro anterior continua indexado para replay.
        assert_eq!(record(&dir, &ev1).unwrap(), MeterOutcome::Replay);

        let all = read_events(&path).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].idempotency_key, ev1.idempotency_key);
        assert_eq!(all[1].idempotency_key, ev2.idempotency_key);

        let raw_content = fs::read_to_string(&path).unwrap();
        assert!(!raw_content.contains("k-crashed"));
        assert_eq!(raw_content.lines().count(), 2);
        let _ = fs::remove_dir_all(&dir);

        // 2. Corrupção em linha intermediária terminada por '\n' deve falhar (fail-closed)
        //    sem truncar o arquivo.
        let mid_dir = unique_temp_dir("midfile-corrupt");
        fs::create_dir_all(&mid_dir).unwrap();
        let mid_path = mid_dir.join("events.jsonl");
        let corrupted_content = format!(
            "{valid_line}{{\"schema\":\"arkhe-meter/v1\",CORRUPT}}\n{}\n",
            serde_json::to_string(&ev2).unwrap()
        );
        fs::write(&mid_path, &corrupted_content).unwrap();

        let ev3 = MeterEvent {
            idempotency_key: "k-mid-3".into(),
            receipt_id: "aa".repeat(32),
            ..event("k-mid-3")
        };
        assert!(record(&mid_dir, &ev3).is_err());
        assert_eq!(fs::read_to_string(&mid_path).unwrap(), corrupted_content);
        let _ = fs::remove_dir_all(&mid_dir);

        // 3. Linha acima de MAX_METER_LINE_BYTES deve falhar em modo fail-closed
        //    (tanto terminada por '\n' quanto em EOF sem '\n').
        for (label, suffix) in [("oversized-nl", "\n"), ("oversized-eof", "")] {
            let over_dir = unique_temp_dir(label);
            fs::create_dir_all(&over_dir).unwrap();
            let over_path = over_dir.join("events.jsonl");
            let oversized = format!(
                "{valid_line}{{\"pad\":\"{}\"}}{suffix}",
                "x".repeat(MAX_METER_LINE_BYTES + 128)
            );
            fs::write(&over_path, &oversized).unwrap();

            let err = record(&over_dir, &ev3).unwrap_err();
            assert!(
                err.to_string().contains("MAX_METER_LINE_BYTES")
                    || err.to_string().contains("limite")
                    || err.to_string().contains("exceeds"),
                "esperava erro explícito de limite de linha para {label}, obtido: {err}"
            );
            // Arquivo não deve ser truncado silenciosamente quando a linha excede o limite.
            assert_eq!(
                fs::metadata(&over_path).unwrap().len(),
                oversized.len() as u64
            );
            let _ = fs::remove_dir_all(&over_dir);
        }
    }

    #[test]
    fn meter_index_for_dir_in_fails_closed_on_poisoned_registry_mutex() {
        let dir = unique_temp_dir("poison-registry");
        fs::create_dir_all(&dir).unwrap();
        let registry: Mutex<HashMap<PathBuf, Arc<Mutex<MeterIndex>>>> = Mutex::new(HashMap::new());
        std::thread::scope(|s| {
            let _ = s
                .spawn(|| {
                    let _guard = registry.lock().unwrap();
                    panic!("simulated panic while holding meter index registry lock");
                })
                .join();
        });

        let err = meter_index_for_dir_in(&registry, &dir).unwrap_err();
        assert!(
            err.to_string().contains("poisoned"),
            "esperava erro de mutex envenenado em meter_index_for_dir_in, recebeu: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_fails_closed_on_poisoned_dir_meter_index_mutex() {
        let dir = unique_temp_dir("poison-dir-index");
        fs::create_dir_all(&dir).unwrap();
        let dir_index = meter_index_for_dir(&dir).unwrap();
        std::thread::scope(|s| {
            let _ = s
                .spawn(|| {
                    let _guard = dir_index.lock().unwrap();
                    panic!("simulated panic while holding per-dir meter index lock");
                })
                .join();
        });

        let ev = event("k-poison-1");
        let err = record(&dir, &ev).unwrap_err();
        assert!(
            err.to_string().contains("poisoned"),
            "esperava erro de mutex envenenado em record(), recebeu: {err}"
        );
        let canonical = fs::canonicalize(&dir).unwrap();
        let _ = meter_index_registry()
            .lock()
            .map(|mut reg| reg.remove(&canonical));
        let _ = fs::remove_dir_all(&dir);
    }
}
