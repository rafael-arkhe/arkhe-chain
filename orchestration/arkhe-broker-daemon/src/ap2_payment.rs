//! Isolated AP2 payment channel execution and settlement-rail idempotency probing
//! for `arkhe-broker-daemon`.
//!
//! Security boundary:
//! - Settlement rail credentials live exclusively inside `arkhe-broker-daemon`
//!   (loaded from owner-only `0600` credential files, broker-only env vars, or
//!   daemon-private config; never accepted from agent payloads or `arkhe-runtime`).
//! - Outbound payment payloads are strictly derived from verified
//!   [`PaymentExecution`] fields (`network`, `payee`, `currency`, `amount_minor`,
//!   `instrument_digest`, `checkout_sha256`).
//! - Operational payment receipts are signed via [`BrokerReceiptSigner`] built
//!   from [`crate::kms::KmsSignerConfig`] (non-exportable KMS/HSM custody).
//! - Uncertain post-crash payment dispatches are probed via the settlement rail's
//!   status/idempotency endpoint before any terminal resolution or escalation.

use crate::{
    daemon::BrokerEffectExecutor,
    kms::BrokerReceiptSigner,
    providers::ProviderAdapterRegistry,
    queue::{LeasedBrokerJob, PersistentRiskLedger, RiskReservationRequest, UncertainJob},
    reconciler::{ProviderIdempotencyClient, ProviderQueryOutcome},
    temporal_guard::{
        is_med2_blocking_status, DefaultTemporalReconciliationGuard, TemporalGuardDecision,
        TemporalReconciliationGuard,
    },
};

pub use crate::queue::{
    PersistentRiskLedger as Ap2PersistentRiskLedger,
    RiskExposureSnapshot as Ap2RiskExposureSnapshot,
    RiskLedgerEntryStatus as Ap2RiskLedgerEntryStatus, RiskLedgerError as Ap2RiskLedgerError,
    RiskReservationRequest as Ap2RiskReservationRequest,
};
use arkhe_barrier::MediatedGrant;
use arkhe_core::{formal_proof::PaymentExecution, Digest32};
use arkhe_runtime::portable_wer::{
    build_hardened_http_client, read_http_body_bounded, validate_service_url_with_policy,
    MAX_HTTP_RESPONSE_BYTES,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, VecDeque},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Action names routed to [`Ap2PaymentExecutor`] by [`UnifiedBrokerProvider`].
pub const AP2_PAYMENT_ACTION: &str = "ap2_payment";
pub const AP2_PAYMENT_LEGACY_ACTION: &str = "execute_payment";

fn default_timeout_ms() -> u64 {
    15_000
}

fn default_cumulative_window_secs() -> u64 {
    86_400
}

/// Host-only AP2 payment channel configuration held exclusively by `arkhe-broker-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ap2PaymentChannel {
    pub channel_id: String,
    /// External settlement rail execution endpoint (`https://...` or loopback `http://` in tests).
    pub settlement_rail: String,
    /// Optional status/idempotency probe endpoint (defaults to `<settlement_rail>/status`).
    #[serde(default)]
    pub status_url: Option<String>,
    /// Optional path to owner-only (`0600`) bearer credential file.
    #[serde(default)]
    pub credential_file: Option<PathBuf>,
    /// Optional broker-only environment variable holding the settlement rail bearer secret.
    #[serde(default)]
    pub bearer_token_env: Option<String>,
    /// Optional direct credential secret in daemon-only config (compatibility with `HostPaymentChannel`).
    #[serde(default)]
    pub credential_secret: Option<String>,
    /// Currencies permitted on this network rail (ISO-4217 uppercase).
    pub allowed_currencies: Vec<String>,
    /// Maximum single payment amount in minor units.
    pub max_amount_minor: u64,
    /// Teto opcional de exposição acumulada durável por `(channel_id, currency)` na janela configurada.
    #[serde(default)]
    pub max_cumulative_amount_minor: Option<u64>,
    /// Duração da janela de exposição acumulada durável em segundos (padrão: 86.400s / 24h).
    #[serde(default = "default_cumulative_window_secs")]
    pub cumulative_window_secs: u64,
    /// Duração da janela deslizante em segundos para orçamento acumulado e velocidade.
    #[serde(default)]
    pub window_secs: u64,
    /// Teto acumulado de gasto por moeda na janela deslizante (unidades menores).
    #[serde(default)]
    pub window_max_amount_minor: u64,
    /// Limite máximo de transações por moeda dentro da janela deslizante.
    #[serde(default)]
    pub max_tx_per_window: u32,
    /// Limiar de drawdown acumulado por moeda que abre o circuit-breaker fail-closed.
    #[serde(default)]
    pub drawdown_halt_threshold_minor: u64,
    /// Per-request HTTP timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

/// Limites fail-closed de orçamento de risco para um canal de pagamento AP2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelRiskLimits {
    /// Teto máximo de um único pagamento em unidades menores.
    pub max_amount_minor: u64,
    /// Duração da janela deslizante em segundos.
    pub window_secs: u64,
    /// Teto acumulado de gasto por moeda na janela deslizante.
    pub window_max_amount_minor: u64,
    /// Número máximo de transações por moeda na janela deslizante.
    pub max_tx_per_window: u32,
    /// Limiar de drawdown acumulado por moeda que coloca o canal em quarentena fail-closed.
    pub drawdown_halt_threshold_minor: u64,
}

impl ChannelRiskLimits {
    /// Valida de forma fail-closed que todos os parâmetros de risco são estritamente positivos.
    pub fn validate(&self, network: &str) -> Result<(), String> {
        if self.max_amount_minor == 0
            || self.window_secs == 0
            || self.window_max_amount_minor == 0
            || self.max_tx_per_window == 0
            || self.drawdown_halt_threshold_minor == 0
        {
            return Err(format!(
                "FAIL_CLOSED: invalid AP2 payment channel risk budget for network '{network}' (all risk limits must be > 0)"
            ));
        }
        Ok(())
    }
}

/// Reserva pré-envio de orçamento de risco vinculada a uma operação AP2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskBudgetReservation {
    pub operation_id: Digest32,
    pub currency: String,
    pub amount_minor: u64,
    pub reserved_at_unix: i64,
}

/// Registro auditado de reset explícito do circuit-breaker de drawdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrawdownResetAudit {
    pub channel_id: String,
    pub currency: String,
    pub operator_id: String,
    pub reason: String,
    pub reset_at_unix: i64,
    pub previous_drawdown_minor: u64,
}

#[derive(Debug, Clone)]
struct WindowLedgerEntry {
    operation_id: Digest32,
    amount_minor: u64,
    timestamp_unix: i64,
}

#[derive(Debug, Default)]
struct CurrencyRiskState {
    window_entries: VecDeque<WindowLedgerEntry>,
    cumulative_drawdown_minor: u64,
    halted: bool,
    halt_reason: Option<String>,
    reset_audits: Vec<DrawdownResetAudit>,
}

/// Avaliador composto de orçamento de risco acumulado fail-closed por canal/moeda.
///
/// Controla teto por transação, teto acumulado em janela deslizante, limite de
/// velocidade (`max_tx_per_window`) e circuit-breaker de drawdown acumulado com
/// reserva pré-envio e liberação em erro pré-liquidação.
#[derive(Debug)]
pub struct ChannelRiskBudget {
    channel_id: String,
    limits: ChannelRiskLimits,
    per_currency: Mutex<BTreeMap<String, CurrencyRiskState>>,
}

impl ChannelRiskBudget {
    pub fn new(channel_id: String, limits: ChannelRiskLimits) -> Self {
        Self {
            channel_id,
            limits,
            per_currency: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn limits(&self) -> ChannelRiskLimits {
        self.limits
    }

    /// Avalia teto por transação, circuit-breaker de drawdown, limite de velocidade e
    /// teto acumulado na janela deslizante, reservando o orçamento antes do envio HTTP.
    pub fn check_and_reserve(
        &self,
        operation_id: Digest32,
        currency: &str,
        amount_minor: u64,
        now_unix: i64,
    ) -> Result<RiskBudgetReservation, String> {
        if amount_minor == 0 || amount_minor > self.limits.max_amount_minor {
            return Err(format!(
                "FAIL_CLOSED: payment amount {} outside channel ceiling {}",
                amount_minor, self.limits.max_amount_minor
            ));
        }

        let currency_key = currency.trim().to_ascii_uppercase();
        let mut guard = self
            .per_currency
            .lock()
            .map_err(|_| "FAIL_CLOSED: channel risk budget lock poisoned".to_string())?;
        let state = guard.entry(currency_key.clone()).or_default();

        if state.halted {
            let reason = state
                .halt_reason
                .as_deref()
                .unwrap_or("drawdown circuit-breaker active");
            return Err(format!(
                "FAIL_CLOSED: drawdown circuit-breaker halted channel '{}' currency '{}': {}",
                self.channel_id, currency_key, reason
            ));
        }

        let projected_drawdown = state.cumulative_drawdown_minor.saturating_add(amount_minor);
        if projected_drawdown > self.limits.drawdown_halt_threshold_minor {
            let reason = format!(
                "projected drawdown {} exceeds drawdown_halt_threshold_minor {}",
                projected_drawdown, self.limits.drawdown_halt_threshold_minor
            );
            state.halted = true;
            state.halt_reason = Some(reason.clone());
            return Err(format!(
                "FAIL_CLOSED: drawdown circuit-breaker halted channel '{}' currency '{}': {}",
                self.channel_id, currency_key, reason
            ));
        }

        let window_secs = i64::try_from(self.limits.window_secs).unwrap_or(i64::MAX);
        while let Some(front) = state.window_entries.front() {
            if now_unix >= front.timestamp_unix
                && now_unix.saturating_sub(front.timestamp_unix) >= window_secs
            {
                state.window_entries.pop_front();
            } else {
                break;
            }
        }

        let window_tx_count = state.window_entries.len();
        if window_tx_count >= self.limits.max_tx_per_window as usize {
            return Err(format!(
                "FAIL_CLOSED: cumulative spend/velocity ceiling exceeded on channel '{}' currency '{}': tx_count={} >= max_tx_per_window={}",
                self.channel_id, currency_key, window_tx_count, self.limits.max_tx_per_window
            ));
        }

        let window_spent_minor: u64 = state
            .window_entries
            .iter()
            .fold(0u64, |acc, entry| acc.saturating_add(entry.amount_minor));
        let projected_window_spent = window_spent_minor.saturating_add(amount_minor);
        if projected_window_spent > self.limits.window_max_amount_minor {
            return Err(format!(
                "FAIL_CLOSED: cumulative spend/velocity ceiling exceeded on channel '{}' currency '{}': projected_window_minor={} > window_max_amount_minor={}",
                self.channel_id,
                currency_key,
                projected_window_spent,
                self.limits.window_max_amount_minor
            ));
        }

        state.window_entries.push_back(WindowLedgerEntry {
            operation_id,
            amount_minor,
            timestamp_unix: now_unix,
        });
        state.cumulative_drawdown_minor = projected_drawdown;

        Ok(RiskBudgetReservation {
            operation_id,
            currency: currency_key,
            amount_minor,
            reserved_at_unix: now_unix,
        })
    }

    /// Confirma a liquidação da reserva e aciona quarentena fail-closed caso o drawdown
    /// acumulado tenha atingido `drawdown_halt_threshold_minor`.
    pub fn commit(&self, reservation: &RiskBudgetReservation) -> Result<(), String> {
        let mut guard = self
            .per_currency
            .lock()
            .map_err(|_| "FAIL_CLOSED: channel risk budget lock poisoned".to_string())?;
        if let Some(state) = guard.get_mut(&reservation.currency) {
            if state.cumulative_drawdown_minor >= self.limits.drawdown_halt_threshold_minor {
                state.halted = true;
                state.halt_reason = Some(format!(
                    "cumulative drawdown {} reached drawdown_halt_threshold_minor {}",
                    state.cumulative_drawdown_minor, self.limits.drawdown_halt_threshold_minor
                ));
            }
        }
        Ok(())
    }

    /// Libera uma reserva pré-envio quando ocorre falha pré-liquidação (erro de transporte,
    /// redirect bloqueado ou rejeição HTTP pelo trilho).
    pub fn release(&self, reservation: &RiskBudgetReservation) {
        let Ok(mut guard) = self.per_currency.lock() else {
            return;
        };
        if let Some(state) = guard.get_mut(&reservation.currency) {
            if let Some(pos) = state
                .window_entries
                .iter()
                .rposition(|e| e.operation_id == reservation.operation_id)
            {
                state.window_entries.remove(pos);
                state.cumulative_drawdown_minor = state
                    .cumulative_drawdown_minor
                    .saturating_sub(reservation.amount_minor);
            }
        }
    }

    /// Indica se o par `(canal, moeda)` está em quarentena fail-closed pelo circuit-breaker.
    pub fn is_halted(&self, currency: &str) -> Result<bool, String> {
        let currency_key = currency.trim().to_ascii_uppercase();
        let guard = self
            .per_currency
            .lock()
            .map_err(|_| "FAIL_CLOSED: channel risk budget lock poisoned".to_string())?;
        Ok(guard.get(&currency_key).is_some_and(|s| s.halted))
    }

    /// Executa reset explícito e auditado da quarentena de drawdown para `(canal, moeda)`.
    pub fn reset_drawdown_quarantine(
        &self,
        currency: &str,
        operator_id: &str,
        reason: &str,
        now_unix: i64,
    ) -> Result<DrawdownResetAudit, String> {
        let operator = operator_id.trim();
        let reason_trimmed = reason.trim();
        if operator.is_empty() || reason_trimmed.is_empty() {
            return Err(
                "FAIL_CLOSED: drawdown quarantine reset requires non-empty operator_id and reason"
                    .into(),
            );
        }
        let currency_key = currency.trim().to_ascii_uppercase();
        let mut guard = self
            .per_currency
            .lock()
            .map_err(|_| "FAIL_CLOSED: channel risk budget lock poisoned".to_string())?;
        let state = guard.entry(currency_key.clone()).or_default();
        let audit = DrawdownResetAudit {
            channel_id: self.channel_id.clone(),
            currency: currency_key,
            operator_id: operator.to_owned(),
            reason: reason_trimmed.to_owned(),
            reset_at_unix: now_unix,
            previous_drawdown_minor: state.cumulative_drawdown_minor,
        };
        state.halted = false;
        state.halt_reason = None;
        state.cumulative_drawdown_minor = 0;
        state.reset_audits.push(audit.clone());
        Ok(audit)
    }

    /// Retorna o histórico auditado de resets explícitos de drawdown para `(canal, moeda)`.
    pub fn reset_audits(&self, currency: &str) -> Result<Vec<DrawdownResetAudit>, String> {
        let currency_key = currency.trim().to_ascii_uppercase();
        let guard = self
            .per_currency
            .lock()
            .map_err(|_| "FAIL_CLOSED: channel risk budget lock poisoned".to_string())?;
        Ok(guard
            .get(&currency_key)
            .map(|s| s.reset_audits.clone())
            .unwrap_or_default())
    }
}

/// Map of payment `network` name -> host-configured [`Ap2PaymentChannel`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ap2PaymentChannelConfig {
    pub channels: BTreeMap<String, Ap2PaymentChannel>,
}

/// Outbound JSON payload sent to an external settlement rail (matches `HostPaymentExecutor`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementRailRequest {
    pub operation_id: String,
    pub channel_id: String,
    pub network: String,
    pub payee: String,
    pub currency: String,
    pub amount_minor: u64,
    pub instrument_digest: String,
    pub checkout_sha256: String,
}

/// Expected JSON response from an external settlement rail execution endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementRailResponse {
    pub rail_receipt_id: String,
    #[serde(default)]
    pub status: Option<String>,
}

/// Expected JSON response from a settlement rail idempotency/status probe endpoint.
#[derive(Debug, Clone, Deserialize)]
struct SettlementRailStatusResponse {
    status: String,
    #[serde(default)]
    rail_receipt_id: Option<String>,
    #[serde(default)]
    receipt_hex: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

/// Durable signed payment receipt matching `HostPaymentReceipt` schema v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ap2PaymentReceipt {
    pub schema: u16,
    pub receipt_id: String,
    pub operation_id: Digest32,
    pub channel_id: String,
    pub network: String,
    pub payee: String,
    pub currency: String,
    pub amount_minor: u64,
    pub instrument_digest: Digest32,
    pub checkout_sha256: [u8; 32],
    pub execution_digest: Digest32,
    pub executed_at_ns: i64,
    pub broker_signature_hex: String,
}

#[derive(Debug)]
struct BoundPaymentChannel {
    channel_id: String,
    settlement_rail: String,
    status_url: String,
    credential_secret: String,
    allowed_currencies: Vec<String>,
    max_cumulative_amount_minor: Option<u64>,
    cumulative_window_secs: u64,
    risk_budget: ChannelRiskBudget,
    client: reqwest::Client,
}

fn resolve_channel_secret(
    network: &str,
    ch: &Ap2PaymentChannel,
    credential_dir: Option<&Path>,
) -> Result<String, String> {
    if let Some(file_path) = &ch.credential_file {
        let resolved = if file_path.is_absolute() {
            file_path.clone()
        } else if let Some(dir) = credential_dir {
            dir.join(file_path)
        } else {
            return Err(format!(
                "FAIL_CLOSED: payment channel '{network}' uses relative credential_file without credential_dir"
            ));
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(&resolved).map_err(|e| {
                format!(
                    "FAIL_CLOSED: payment channel '{network}' credential file {} inaccessible: {e}",
                    resolved.display()
                )
            })?;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(format!(
                    "FAIL_CLOSED: payment channel '{network}' credential file {} permissions {:o} are too permissive (must be 0600)",
                    resolved.display(),
                    mode
                ));
            }
        }
        let secret = std::fs::read_to_string(&resolved).map_err(|e| {
            format!(
                "FAIL_CLOSED: failed reading payment channel '{network}' credential file {}: {e}",
                resolved.display()
            )
        })?;
        let trimmed = secret.trim().to_owned();
        if trimmed.len() < 16 {
            return Err(format!(
                "FAIL_CLOSED: payment channel '{network}' credential_secret must be at least 16 bytes"
            ));
        }
        return Ok(trimmed);
    }

    if let Some(env_var) = &ch.bearer_token_env {
        if !env_var.trim().is_empty() {
            let val = std::env::var(env_var).map_err(|_| {
                format!(
                    "FAIL_CLOSED: payment channel '{network}' missing credential env var {env_var}"
                )
            })?;
            let trimmed = val.trim().to_owned();
            if trimmed.len() < 16 {
                return Err(format!(
                    "FAIL_CLOSED: payment channel '{network}' credential env var {env_var} must be at least 16 bytes"
                ));
            }
            return Ok(trimmed);
        }
    }

    if let Some(secret) = &ch.credential_secret {
        let trimmed = secret.trim().to_owned();
        if trimmed.len() < 16 {
            return Err(format!(
                "FAIL_CLOSED: payment channel '{network}' credential_secret must be at least 16 bytes"
            ));
        }
        return Ok(trimmed);
    }

    Err(format!(
        "FAIL_CLOSED: payment channel '{network}' requires credential_file, bearer_token_env, or credential_secret"
    ))
}

fn unix_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Isolated AP2 payment executor and settlement-rail idempotency prober backed by
/// [`BrokerReceiptSigner`] (KMS/HSM custody).
pub struct Ap2PaymentExecutor {
    channels: BTreeMap<String, BoundPaymentChannel>,
    receipt_signer: Arc<dyn BrokerReceiptSigner>,
    risk_ledger: Option<Arc<dyn PersistentRiskLedger>>,
}

impl Ap2PaymentExecutor {
    pub fn from_config(
        config: &Ap2PaymentChannelConfig,
        credential_dir: Option<&Path>,
        receipt_signer: Arc<dyn BrokerReceiptSigner>,
        allow_loopback_http: bool,
    ) -> Result<Self, String> {
        if config.channels.is_empty() {
            return Err(
                "FAIL_CLOSED: Ap2PaymentExecutor requires at least one configured channel".into(),
            );
        }
        let mut channels = BTreeMap::new();
        for (network, ch) in &config.channels {
            if network.trim().is_empty()
                || ch.channel_id.trim().is_empty()
                || ch.allowed_currencies.is_empty()
                || ch.cumulative_window_secs == 0
                || ch.max_cumulative_amount_minor == Some(0)
            {
                return Err(format!(
                    "FAIL_CLOSED: invalid AP2 payment channel configuration for network '{network}'"
                ));
            }
            let risk_limits = ChannelRiskLimits {
                max_amount_minor: ch.max_amount_minor,
                window_secs: ch.window_secs,
                window_max_amount_minor: ch.window_max_amount_minor,
                max_tx_per_window: ch.max_tx_per_window,
                drawdown_halt_threshold_minor: ch.drawdown_halt_threshold_minor,
            };
            risk_limits.validate(network)?;
            validate_service_url_with_policy(&ch.settlement_rail, allow_loopback_http)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
            let status_url = ch
                .status_url
                .clone()
                .unwrap_or_else(|| format!("{}/status", ch.settlement_rail.trim_end_matches('/')));
            validate_service_url_with_policy(&status_url, allow_loopback_http)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
            let credential_secret = resolve_channel_secret(network, ch, credential_dir)?;
            let timeout_ms = ch.timeout_ms.max(500);
            let client =
                build_hardened_http_client(Some(Duration::from_millis(timeout_ms)), network)
                    .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
            channels.insert(
                network.clone(),
                BoundPaymentChannel {
                    channel_id: ch.channel_id.clone(),
                    settlement_rail: ch.settlement_rail.clone(),
                    status_url,
                    credential_secret,
                    allowed_currencies: ch.allowed_currencies.clone(),
                    max_cumulative_amount_minor: ch.max_cumulative_amount_minor,
                    cumulative_window_secs: ch.cumulative_window_secs,
                    risk_budget: ChannelRiskBudget::new(ch.channel_id.clone(), risk_limits),
                    client,
                },
            );
        }
        Ok(Self {
            channels,
            receipt_signer,
            risk_ledger: None,
        })
    }

    /// Associa o [`PersistentRiskLedger`] durável do store do broker-daemon ao executor AP2.
    pub fn with_risk_ledger(mut self, risk_ledger: Arc<dyn PersistentRiskLedger>) -> Self {
        self.risk_ledger = Some(risk_ledger);
        self
    }

    pub fn receipt_public_key(&self) -> [u8; 32] {
        self.receipt_signer.public_key()
    }

    pub fn channel_count(&self) -> usize {
        self.channels.len()
    }

    /// Indica se o canal/moeda está em quarentena fail-closed por drawdown acumulado.
    pub fn is_channel_halted(&self, network: &str, currency: &str) -> Result<bool, String> {
        let channel = self
            .channels
            .get(network)
            .ok_or_else(|| format!("FAIL_CLOSED: unconfigured payment network '{network}'"))?;
        channel.risk_budget.is_halted(currency)
    }

    /// Executa reset explícito e auditado da quarentena de drawdown para um canal/moeda.
    pub fn reset_channel_drawdown_quarantine(
        &self,
        network: &str,
        currency: &str,
        operator_id: &str,
        reason: &str,
    ) -> Result<DrawdownResetAudit, String> {
        let channel = self
            .channels
            .get(network)
            .ok_or_else(|| format!("FAIL_CLOSED: unconfigured payment network '{network}'"))?;
        let now_unix = unix_now_ns() / 1_000_000_000;
        channel
            .risk_budget
            .reset_drawdown_quarantine(currency, operator_id, reason, now_unix)
    }

    /// Retorna o histórico auditado de resets explícitos de drawdown para um canal/moeda.
    pub fn drawdown_reset_audits(
        &self,
        network: &str,
        currency: &str,
    ) -> Result<Vec<DrawdownResetAudit>, String> {
        let channel = self
            .channels
            .get(network)
            .ok_or_else(|| format!("FAIL_CLOSED: unconfigured payment network '{network}'"))?;
        channel.risk_budget.reset_audits(currency)
    }

    fn extract_payment_execution(payload: &serde_json::Value) -> Result<PaymentExecution, String> {
        if let Some(exec_val) = payload.get("payment_execution") {
            return serde_json::from_value::<PaymentExecution>(exec_val.clone())
                .map_err(|e| format!("FAIL_CLOSED: invalid payment_execution payload: {e}"));
        }
        serde_json::from_value::<PaymentExecution>(payload.clone())
            .map_err(|e| format!("FAIL_CLOSED: invalid AP2 PaymentExecution payload: {e}"))
    }

    async fn sign_payment_receipt(
        &self,
        channel: &BoundPaymentChannel,
        operation_id: Digest32,
        execution: &PaymentExecution,
        rail_receipt_id: String,
    ) -> Result<Vec<u8>, String> {
        let executed_at_ns = unix_now_ns();
        let execution_digest = execution.digest();

        let mut commit_bytes = Vec::new();
        commit_bytes.extend_from_slice(rail_receipt_id.as_bytes());
        commit_bytes.push(0);
        commit_bytes.extend_from_slice(&operation_id.0);
        commit_bytes.extend_from_slice(channel.channel_id.as_bytes());
        commit_bytes.push(0);
        commit_bytes.extend_from_slice(&execution_digest.0);
        commit_bytes.extend_from_slice(&executed_at_ns.to_be_bytes());
        let commit_digest = Digest32::blake3(b"AKG:BROKER:PAYMENT-RECEIPT:v1\0", &commit_bytes);
        let signature = self
            .receipt_signer
            .sign(&commit_digest.0)
            .await
            .map_err(|e| format!("FAIL_CLOSED: KMS payment receipt signing failed: {e}"))?;

        let receipt = Ap2PaymentReceipt {
            schema: 1,
            receipt_id: rail_receipt_id,
            operation_id,
            channel_id: channel.channel_id.clone(),
            network: execution.network.clone(),
            payee: execution.payee.clone(),
            currency: execution.currency.clone(),
            amount_minor: execution.amount_minor,
            instrument_digest: execution.instrument_digest,
            checkout_sha256: execution.checkout_sha256,
            execution_digest,
            executed_at_ns,
            broker_signature_hex: hex::encode(signature),
        };
        serde_json::to_vec(&receipt)
            .map_err(|e| format!("failed to serialize Ap2PaymentReceipt: {e}"))
    }

    async fn probe_channel_status(
        &self,
        network: &str,
        caller: &str,
        operation_id: Digest32,
        execution: Option<&PaymentExecution>,
    ) -> Result<ProviderQueryOutcome, String> {
        let Some(channel) = self.channels.get(network) else {
            return Ok(ProviderQueryOutcome::Unresolvable {
                reason: format!("FAIL_CLOSED: unconfigured AP2 payment network '{network}'"),
            });
        };

        let op_hex = operation_id.to_hex();
        let body = json!({
            "channel_id": channel.channel_id,
            "network": network,
            "caller": caller,
            "operation_id": op_hex,
        });
        let req = channel
            .client
            .post(&channel.status_url)
            .bearer_auth(&channel.credential_secret)
            .header("Idempotency-Key", &op_hex)
            .json(&body);
        let resp = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        )
        .send()
        .await
        .map_err(|e| format!("settlement rail status probe transport error: {e}"))?;

        let status = resp.status();
        if status.is_redirection() {
            return Err(format!(
                "FAIL_CLOSED: settlement rail status probe redirect HTTP {} rejected",
                status.as_u16()
            ));
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(ProviderQueryOutcome::ConfirmedNotExecuted);
        }
        if !status.is_success() {
            return Err(format!(
                "settlement rail status probe returned HTTP {status}"
            ));
        }
        let resp_bytes =
            read_http_body_bounded(resp, MAX_HTTP_RESPONSE_BYTES, "settlement rail status")
                .await
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        let parsed: SettlementRailStatusResponse = serde_json::from_slice(&resp_bytes)
            .map_err(|e| format!("invalid settlement rail status JSON: {e}"))?;

        match parsed.status.trim().to_ascii_lowercase().as_str() {
            "completed" | "succeeded" | "settled" => {
                if let Some(hex_str) = parsed.receipt_hex {
                    let receipt = hex::decode(hex_str.trim())
                        .map_err(|e| format!("invalid settlement rail receipt_hex: {e}"))?;
                    return Ok(ProviderQueryOutcome::ConfirmedCompleted { receipt });
                }
                if let Some(rail_receipt_id) = parsed.rail_receipt_id {
                    if rail_receipt_id.trim().is_empty() {
                        return Ok(ProviderQueryOutcome::Unresolvable {
                            reason: "settlement rail reported completed with empty rail_receipt_id"
                                .into(),
                        });
                    }
                    if let Some(exec) = execution {
                        let receipt = self
                            .sign_payment_receipt(channel, operation_id, exec, rail_receipt_id)
                            .await?;
                        return Ok(ProviderQueryOutcome::ConfirmedCompleted { receipt });
                    }
                    let receipt = serde_json::to_vec(&json!({
                        "channel_id": channel.channel_id,
                        "network": network,
                        "operation_id": op_hex,
                        "rail_receipt_id": rail_receipt_id,
                        "reconciled": true,
                    }))
                    .map_err(|e| format!("failed to encode reconciled payment receipt: {e}"))?;
                    return Ok(ProviderQueryOutcome::ConfirmedCompleted { receipt });
                }
                Ok(ProviderQueryOutcome::Unresolvable {
                    reason: "settlement rail reported completed without receipt_id or receipt_hex"
                        .into(),
                })
            }
            "not_executed" | "not_found" | "absent" => {
                Ok(ProviderQueryOutcome::ConfirmedNotExecuted)
            }
            "pending" | "in_flight" | "processing" => Ok(ProviderQueryOutcome::StillPending),
            other if is_med2_blocking_status(other) => Ok(ProviderQueryOutcome::Unresolvable {
                reason: parsed.reason.unwrap_or_else(|| {
                    format!(
                        "FAIL_CLOSED: MED 2.0 status '{other}' no trilho '{network}' exige revisão manual"
                    )
                }),
            }),
            other => Ok(ProviderQueryOutcome::Unresolvable {
                reason: parsed.reason.unwrap_or_else(|| {
                    format!("unrecognized settlement rail status '{other}' for network '{network}'")
                }),
            }),
        }
    }
}

#[async_trait]
impl BrokerEffectExecutor for Ap2PaymentExecutor {
    async fn execute(
        &self,
        job: &LeasedBrokerJob,
        _grants: &[MediatedGrant],
    ) -> Result<Vec<u8>, String> {
        let execution = Self::extract_payment_execution(&job.payload)?;
        let channel = self.channels.get(&execution.network).ok_or_else(|| {
            format!(
                "FAIL_CLOSED: unconfigured payment network '{}'",
                execution.network
            )
        })?;
        if !channel
            .allowed_currencies
            .iter()
            .any(|c| c == &execution.currency)
        {
            return Err(format!(
                "FAIL_CLOSED: currency {} not permitted on network {}",
                execution.currency, execution.network
            ));
        }
        if execution.payee.trim().is_empty() || execution.instrument_digest == Digest32::ZERO {
            return Err(
                "FAIL_CLOSED: invalid verified payment execution payee or instrument".into(),
            );
        }

        // Substitui o replay cego de Idempotency-Key pela guarda temporal fail-closed
        // antes de enviar qualquer POST ao trilho de liquidação.
        let now_unix = unix_now_ns() / 1_000_000_000;
        let guard = DefaultTemporalReconciliationGuard;
        let ctx = guard.extract_context(&execution.network, &job.payload, now_unix);
        match guard.evaluate_dispatch(&ctx) {
            TemporalGuardDecision::Allow => {}
            TemporalGuardDecision::RequireNewSingleUseAndCandidateAct { reason, .. }
            | TemporalGuardDecision::EscalateMed2Hold { reason, .. }
            | TemporalGuardDecision::DeferPixPost21h { reason, .. } => {
                return Err(format!("FAIL_CLOSED: {reason}"));
            }
        }

        // Reserva exposição acumulada no store durável antes de acionar o trilho externo.
        if channel.max_cumulative_amount_minor.is_some() && self.risk_ledger.is_none() {
            return Err(format!(
                "FAIL_CLOSED: canal AP2 '{}' exige PersistentRiskLedger para aplicar teto acumulado",
                channel.channel_id
            ));
        }

        // Substitui a checagem isolada de teto por transação pelo avaliador composto
        // de orçamento de risco (teto por tx, janela deslizante, velocidade e drawdown)
        // com reserva pré-envio antes de qualquer POST ao trilho de liquidação.
        let reservation = channel.risk_budget.check_and_reserve(
            job.operation_id,
            &execution.currency,
            execution.amount_minor,
            now_unix,
        )?;

        if let Some(risk_ledger) = &self.risk_ledger {
            let max_cumulative_amount_minor =
                channel.max_cumulative_amount_minor.unwrap_or(u64::MAX);
            if let Err(e) = risk_ledger
                .reserve_exposure(&RiskReservationRequest {
                    tenant_id: job.tenant_id.clone(),
                    requested_by: job.requested_by.clone(),
                    channel_id: channel.channel_id.clone(),
                    currency: execution.currency.clone(),
                    operation_id: job.operation_id,
                    amount_minor: execution.amount_minor,
                    max_cumulative_amount_minor,
                    window_seconds: channel.cumulative_window_secs,
                    now_unix,
                })
                .await
            {
                channel.risk_budget.release(&reservation);
                return Err(e.to_string());
            }
        }

        let op_hex = job.operation_id.to_hex();
        let rail_req = SettlementRailRequest {
            operation_id: op_hex.clone(),
            channel_id: channel.channel_id.clone(),
            network: execution.network.clone(),
            payee: execution.payee.clone(),
            currency: execution.currency.clone(),
            amount_minor: execution.amount_minor,
            instrument_digest: execution.instrument_digest.to_hex(),
            checkout_sha256: hex::encode(execution.checkout_sha256),
        };

        let req = channel
            .client
            .post(&channel.settlement_rail)
            .bearer_auth(&channel.credential_secret)
            .header("Idempotency-Key", &op_hex)
            .header("X-Arkhe-Fence", job.fence.to_string())
            .json(&rail_req);
        let resp = match arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        )
        .send()
        .await
        {
            Ok(resp) => resp,
            Err(e) => {
                channel.risk_budget.release(&reservation);
                return Err(format!("settlement rail transport error: {e}"));
            }
        };
        let status = resp.status();
        if status.is_redirection() {
            channel.risk_budget.release(&reservation);
            return Err(format!(
                "FAIL_CLOSED: settlement rail redirect HTTP {} rejected",
                status.as_u16()
            ));
        }
        if !status.is_success() {
            channel.risk_budget.release(&reservation);
            return Err(format!("settlement rail rejected payment: HTTP {status}"));
        }
        let resp_bytes = read_http_body_bounded(resp, MAX_HTTP_RESPONSE_BYTES, "settlement rail")
            .await
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        let parsed: SettlementRailResponse = serde_json::from_slice(&resp_bytes)
            .map_err(|e| format!("invalid settlement rail response JSON: {e}"))?;
        if parsed.rail_receipt_id.trim().is_empty() {
            return Err("settlement rail returned empty rail_receipt_id".into());
        }

        if let Some(risk_ledger) = &self.risk_ledger {
            risk_ledger
                .settle_exposure(
                    &job.tenant_id,
                    &channel.channel_id,
                    &execution.currency,
                    job.operation_id,
                    &parsed.rail_receipt_id,
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        channel.risk_budget.commit(&reservation)?;

        self.sign_payment_receipt(
            channel,
            job.operation_id,
            &execution,
            parsed.rail_receipt_id,
        )
        .await
    }
}

#[async_trait]
impl ProviderIdempotencyClient for Ap2PaymentExecutor {
    async fn query_idempotency(
        &self,
        caller: &str,
        operation_id: Digest32,
        _action: &str,
        scope: &str,
    ) -> Result<ProviderQueryOutcome, String> {
        self.probe_channel_status(scope, caller, operation_id, None)
            .await
    }

    async fn query_idempotency_for_job(
        &self,
        job: &UncertainJob,
    ) -> Result<ProviderQueryOutcome, String> {
        if let Ok(exec) = Self::extract_payment_execution(&job.payload) {
            return self
                .probe_channel_status(
                    &exec.network,
                    &job.requested_by,
                    job.operation_id,
                    Some(&exec),
                )
                .await;
        }
        let network = job
            .payload
            .get("network")
            .and_then(|v| v.as_str())
            .unwrap_or(&job.scope);
        self.probe_channel_status(network, &job.requested_by, job.operation_id, None)
            .await
    }
}

fn is_ap2_payment_action(action: &str) -> bool {
    matches!(
        action.trim().to_ascii_lowercase().as_str(),
        AP2_PAYMENT_ACTION | AP2_PAYMENT_LEGACY_ACTION
    )
}

/// Unified provider router combining generic HTTP [`ProviderAdapterRegistry`]
/// with optional [`Ap2PaymentExecutor`] for AP2 payment channels.
pub struct UnifiedBrokerProvider {
    pub adapters: Arc<ProviderAdapterRegistry>,
    pub ap2_payments: Option<Arc<Ap2PaymentExecutor>>,
}

impl UnifiedBrokerProvider {
    pub fn new(
        adapters: Arc<ProviderAdapterRegistry>,
        ap2_payments: Option<Arc<Ap2PaymentExecutor>>,
    ) -> Self {
        Self {
            adapters,
            ap2_payments,
        }
    }
}

#[async_trait]
impl BrokerEffectExecutor for UnifiedBrokerProvider {
    async fn execute(
        &self,
        job: &LeasedBrokerJob,
        grants: &[MediatedGrant],
    ) -> Result<Vec<u8>, String> {
        if is_ap2_payment_action(&job.action) {
            let Some(payments) = &self.ap2_payments else {
                return Err(format!(
                    "FAIL_CLOSED: AP2 payment channels not configured for action={}",
                    job.action
                ));
            };
            return payments.execute(job, grants).await;
        }
        self.adapters.execute(job, grants).await
    }
}

#[async_trait]
impl ProviderIdempotencyClient for UnifiedBrokerProvider {
    async fn query_idempotency(
        &self,
        caller: &str,
        operation_id: Digest32,
        action: &str,
        scope: &str,
    ) -> Result<ProviderQueryOutcome, String> {
        if is_ap2_payment_action(action) {
            let Some(payments) = &self.ap2_payments else {
                return Ok(ProviderQueryOutcome::Unresolvable {
                    reason: format!(
                        "FAIL_CLOSED: AP2 payment channels not configured for action={action}"
                    ),
                });
            };
            return payments
                .query_idempotency(caller, operation_id, action, scope)
                .await;
        }
        self.adapters
            .query_idempotency(caller, operation_id, action, scope)
            .await
    }

    async fn query_idempotency_for_job(
        &self,
        job: &UncertainJob,
    ) -> Result<ProviderQueryOutcome, String> {
        if is_ap2_payment_action(&job.action) {
            let Some(payments) = &self.ap2_payments else {
                return Ok(ProviderQueryOutcome::Unresolvable {
                    reason: format!(
                        "FAIL_CLOSED: AP2 payment channels not configured for action={}",
                        job.action
                    ),
                });
            };
            return payments.query_idempotency_for_job(job).await;
        }
        self.adapters.query_idempotency_for_job(job).await
    }
}
