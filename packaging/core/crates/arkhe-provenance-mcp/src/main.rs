mod cli_verify;

use arkhe_provenance_mcp::{
    connect_if_configured, parse_strict_json_slice, runtime_client_from_env, serve_stdio_async,
    try_router_with_runtime, AppState, TenantRosters,
};
use clap::{Parser, Subcommand};
use cli_verify::{run_verify, run_verify_zkagent, VerifyArgs, VerifyZkAgentArgs};
use std::path::PathBuf;

/// Tamanho máximo aceito para o arquivo JSON de configuração de boot de pricing
/// (`ARKHE_PRICING_BOOT_CONFIG`, 1 MiB).
const MAX_PRICING_BOOT_CONFIG_BYTES: usize = 1024 * 1024;

fn load_pricing_boot_config(
    path: &std::path::Path,
) -> anyhow::Result<arkhe_platform::PricingBootConfig> {
    use std::io::Read;

    let file = std::fs::File::open(path).map_err(|err| {
        anyhow::anyhow!(
            "FAIL_CLOSED: falha ao ler ARKHE_PRICING_BOOT_CONFIG '{}': {err}",
            path.display()
        )
    })?;
    let max_read = (MAX_PRICING_BOOT_CONFIG_BYTES as u64).saturating_add(1);
    let mut raw = Vec::new();
    file.take(max_read).read_to_end(&mut raw).map_err(|err| {
        anyhow::anyhow!(
            "FAIL_CLOSED: falha ao ler ARKHE_PRICING_BOOT_CONFIG '{}': {err}",
            path.display()
        )
    })?;
    if raw.len() > MAX_PRICING_BOOT_CONFIG_BYTES {
        anyhow::bail!(
            "FAIL_CLOSED: ARKHE_PRICING_BOOT_CONFIG '{}' excede o limite de {} bytes",
            path.display(),
            MAX_PRICING_BOOT_CONFIG_BYTES
        );
    }
    parse_strict_json_slice(&raw).map_err(|err| {
        anyhow::anyhow!(
            "FAIL_CLOSED: ARKHE_PRICING_BOOT_CONFIG JSON inválido '{}': {err}",
            path.display()
        )
    })
}

#[derive(Parser)]
#[command(name = "arkhe-provenance-mcp")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Recompute one receipt. This command does not open PostgreSQL.
    ///
    /// Files are hashed; receipts are read for their id. `--artifact` is the
    /// bytes storage committed and `--output` the bytes the action says it
    /// produced: for one artifact they are the same file, and passing both is
    /// what makes the two claims meet rather than be assumed equal.
    Verify(Box<VerifyArgs>),
    /// Verifica offline um pacote `.zkagent` (wire canônico `arkhe-zkagent/v1` via
    /// `arkhe-verify-core::zkagent` ou bundle interno `arkhe-zkagent-bundle/v1`) contra
    /// `trust.json` e provas `AKG-MMR-v2`.
    #[command(name = "verify-zkagent")]
    VerifyZkAgent(Box<VerifyZkAgentArgs>),
    /// Serve GET /health, GET /readyz, GET /metrics, POST /mcp and POST /v1/verify.
    /// DATABASE_URL is optional. When it is set, the process connects and
    /// creates provenance_observations before accepting requests.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
    },
    /// Speak consolidated MCP on stdin/stdout (verify_receipt, get_acal_snapshot, verify_artifact, verify_mmr, verify_c2pa_claim_signature, arkhe_submit_work).
    Mcp,
}

async fn run_probe_readyz() -> anyhow::Result<()> {
    let port: u16 = std::env::var("MCP_PORT")
        .ok()
        .as_deref()
        .unwrap_or("8787")
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("MCP_PORT inválido para --probe-readyz"))?;
    let url = format!("http://127.0.0.1:{port}/readyz");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .build()?;
    let resp = client.get(&url).send().await?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "sonda /readyz retornou status inválido: HTTP {}",
            resp.status()
        );
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args().skip(1).any(|arg| arg == "--probe-readyz") {
        return run_probe_readyz().await;
    }
    match Cli::parse().command {
        Command::Verify(args) => run_verify(*args)?,
        Command::VerifyZkAgent(args) => run_verify_zkagent(*args)?,
        Command::Serve { bind } => {
            let telemetry = arkhe_platform::telemetry::init(
                "arkhe-provenance-mcp",
                "info,arkhe_provenance_mcp=info",
            )
            .await
            .map_err(anyhow::Error::msg)?;
            let pool = connect_if_configured().await?;
            let platform = match std::env::var("ARKHE_SEATS") {
                Ok(path) if !path.is_empty() => {
                    let meter = std::env::var("ARKHE_METER_DIR").map_err(|_| {
                        anyhow::anyhow!("ARKHE_METER_DIR is required when ARKHE_SEATS is set")
                    })?;
                    Some(arkhe_platform::Platform {
                        seats: arkhe_platform::load_seats(std::path::Path::new(&path))?,
                        meter_dir: std::path::PathBuf::from(meter),
                    })
                }
                _ => None,
            };
            let caller_auth = match std::env::var("ARKHE_CALLER_AUTH_KEY") {
                Ok(path) if !path.is_empty() => Some(arkhe_platform::load_caller_auth_key(
                    std::path::Path::new(&path),
                )?),
                _ => None,
            };
            let tenant_rosters = match std::env::var("ARKHE_TENANT_ROSTERS") {
                Ok(path) if !path.is_empty() => {
                    Some(TenantRosters::load(std::path::Path::new(&path))?)
                }
                _ => None,
            };
            let oidc = match std::env::var("ARKHE_OIDC_CONFIG") {
                Ok(path) if !path.is_empty() => Some(arkhe_platform::OidcConfig::load(
                    std::path::Path::new(&path),
                )?),
                _ => None,
            };
            let kms_keyring = match std::env::var("ARKHE_KMS_KEYRING") {
                Ok(path) if !path.is_empty() => Some(arkhe_platform::KmsKeyRing::load(
                    std::path::Path::new(&path),
                )?),
                _ => None,
            };
            let caller_token_signing_seed =
                match std::env::var("ARKHE_CALLER_TOKEN_SIGNING_SEED_FILE") {
                    Ok(path) if !path.is_empty() => {
                        Some(arkhe_provenance_mcp::OperatorSigningSeed::load_file(
                            std::path::Path::new(&path),
                        )?)
                    }
                    _ => match std::env::var("ARKHE_CALLER_TOKEN_SIGNING_SEED_HEX") {
                        Ok(raw) if !raw.is_empty() => {
                            Some(arkhe_provenance_mcp::OperatorSigningSeed::from_hex(&raw)?)
                        }
                        _ => None,
                    },
                };
            let rate_limiter = match (
                std::env::var("ARKHE_RATE_LIMIT_CAPACITY").ok(),
                std::env::var("ARKHE_RATE_LIMIT_RPS").ok(),
            ) {
                (Some(cap), Some(rps)) if !cap.is_empty() && !rps.is_empty() => {
                    let cap: u64 = cap.parse()?;
                    let rps: u64 = rps.parse()?;
                    Some(std::sync::Arc::new(arkhe_platform::TenantRateLimiter::new(
                        cap, rps,
                    )?))
                }
                _ => None,
            };
            let mut supervisor = arkhe_provenance_mcp::WorkerSupervisor::from_env();
            let shutdown_rx = supervisor.shutdown_receiver();
            let (broker, entitlement_cache, meter_publisher) =
                match std::env::var("ARKHE_BROKER_URL") {
                    Ok(url) if !url.trim().is_empty() => {
                        let broker: std::sync::Arc<dyn arkhe_platform::BillingEventBroker> =
                            std::sync::Arc::new(
                                arkhe_platform::NatsJetStreamBroker::connect(url.trim()).await?,
                            );
                        let cache = std::sync::Arc::new(arkhe_platform::EntitlementCache::new());
                        let roster_tenants: Vec<String> = tenant_rosters
                            .as_ref()
                            .map(|r| r.tenants.keys().cloned().collect())
                            .unwrap_or_default();
                        if let (Some(pg), false) = (&pool, roster_tenants.is_empty()) {
                            let hydrated =
                                arkhe_provenance_mcp::cloud::hydrate_entitlement_cache_from_db(
                                    pg,
                                    &cache,
                                    &roster_tenants,
                                )
                                .await;
                            tracing::info!(
                                hydrated,
                                "hydrated local entitlement cache from PostgreSQL"
                            );
                        }

                        let pod_name = std::env::var("HOSTNAME")
                            .ok()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| format!("arkhe-verify-{}", std::process::id()));
                        let consumer_name = format!(
                            "entitlements-{}",
                            pod_name
                                .chars()
                                .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                                    c
                                } else {
                                    '-'
                                })
                                .collect::<String>()
                        );
                        supervisor.register(
                            "entitlement_subscriber",
                            arkhe_provenance_mcp::cloud::spawn_entitlement_subscriber(
                                std::sync::Arc::clone(&broker),
                                std::sync::Arc::clone(&cache),
                                consumer_name,
                                shutdown_rx.clone(),
                            ),
                        );

                        if let Some(pg) = &pool {
                            let reconcile_secs: u64 =
                                std::env::var("ARKHE_ENTITLEMENT_RECONCILE_SECS")
                                    .ok()
                                    .and_then(|v| v.parse().ok())
                                    .unwrap_or(60)
                                    .max(5);
                            supervisor.register(
                                "entitlement_reconciler",
                                arkhe_provenance_mcp::cloud::spawn_entitlement_reconciler(
                                    pg.clone(),
                                    std::sync::Arc::clone(&cache),
                                    roster_tenants,
                                    std::time::Duration::from_secs(reconcile_secs),
                                    shutdown_rx.clone(),
                                ),
                            );
                        }

                        let outage_policy = match std::env::var("ARKHE_BROKER_OUTAGE_POLICY")
                            .unwrap_or_else(|_| "fail_closed".into())
                            .trim()
                            .to_ascii_lowercase()
                            .as_str()
                        {
                            "bounded_spill" => {
                                let path = PathBuf::from(
                                    std::env::var("ARKHE_BROKER_SPILL_PATH")
                                        .unwrap_or_else(|_| "/tmp/arkhe-meter-spill".into()),
                                );
                                let max_events: usize =
                                    std::env::var("ARKHE_BROKER_SPILL_MAX_EVENTS")
                                        .ok()
                                        .and_then(|v| v.parse().ok())
                                        .unwrap_or(1000)
                                        .max(1);
                                arkhe_platform::BrokerOutagePolicy::BoundedSpill {
                                    path,
                                    max_events,
                                }
                            }
                            _ => arkhe_platform::BrokerOutagePolicy::FailClosed,
                        };
                        let is_spill = matches!(
                            outage_policy,
                            arkhe_platform::BrokerOutagePolicy::BoundedSpill { .. }
                        );
                        let publisher = std::sync::Arc::new(arkhe_platform::MeterPublisher::new(
                            std::sync::Arc::clone(&broker),
                            outage_policy,
                        ));
                        if is_spill {
                            supervisor.set_meter_publisher(std::sync::Arc::clone(&publisher));
                            supervisor.register(
                                "spill_drainer",
                                arkhe_provenance_mcp::cloud::spawn_spill_drainer(
                                    std::sync::Arc::clone(&publisher),
                                    std::time::Duration::from_secs(10),
                                    shutdown_rx.clone(),
                                ),
                            );
                        }
                        (Some(broker), Some(cache), Some(publisher))
                    }
                    _ => (None, None, None),
                };
            let mut payment_links = std::collections::BTreeMap::new();
            if let Ok(raw_links) = std::env::var("ARKHE_STRIPE_PAYMENT_LINKS") {
                if !raw_links.trim().is_empty() {
                    let parsed: std::collections::BTreeMap<String, String> =
                        parse_strict_json_slice(raw_links.as_bytes()).map_err(|e| {
                            anyhow::anyhow!("invalid ARKHE_STRIPE_PAYMENT_LINKS JSON: {e}")
                        })?;
                    payment_links.extend(parsed);
                }
            }
            for (tier, env_key) in [
                ("starter", "ARKHE_STRIPE_PAYMENT_LINK_STARTER"),
                ("pro", "ARKHE_STRIPE_PAYMENT_LINK_PRO"),
                ("enterprise", "ARKHE_STRIPE_PAYMENT_LINK_ENTERPRISE"),
            ] {
                if let Ok(url) = std::env::var(env_key) {
                    if !url.is_empty() {
                        payment_links.insert(tier.to_string(), url);
                    }
                }
            }
            let customer_portal_url = std::env::var("ARKHE_STRIPE_CUSTOMER_PORTAL_URL")
                .ok()
                .filter(|v| !v.is_empty());
            for (tier, url) in &payment_links {
                if !arkhe_platform::ALLOWED_PLAN_TIERS.contains(&tier.as_str()) {
                    anyhow::bail!(
                        "unsupported payment link tier '{tier}'; expected one of starter, pro, enterprise"
                    );
                }
                arkhe_platform::validate_stripe_hosted_url(url)
                    .map_err(|e| anyhow::anyhow!("invalid payment link for tier '{tier}': {e}"))?;
            }
            if let Some(portal_url) = &customer_portal_url {
                arkhe_platform::validate_stripe_hosted_url(portal_url).map_err(|e| {
                    anyhow::anyhow!("invalid ARKHE_STRIPE_CUSTOMER_PORTAL_URL: {e}")
                })?;
            }
            let stripe_billing = match std::env::var("ARKHE_STRIPE_WEBHOOK_SECRET") {
                Ok(secret) if !secret.is_empty() => {
                    let cfg = arkhe_platform::StripeBillingConfig {
                        stripe_account_id: std::env::var("ARKHE_STRIPE_ACCOUNT_ID")
                            .unwrap_or_else(|_| "acct_arkhe".into()),
                        meter_event_name: std::env::var("ARKHE_STRIPE_METER_EVENT")
                            .unwrap_or_else(|_| "arkhe_verify_units".into()),
                        webhook_secret: secret,
                        currency: std::env::var("ARKHE_BILLING_CURRENCY")
                            .unwrap_or_else(|_| "USD".into()),
                        unit_price_minor: std::env::var("ARKHE_BILLING_UNIT_PRICE_MINOR")
                            .ok()
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(100),
                        webhook_tolerance_seconds: 300,
                        payment_links,
                        customer_portal_url,
                    };
                    cfg.validate()?;
                    Some(cfg)
                }
                _ => None,
            };
            let stripe_checkout = arkhe_provenance_mcp::load_stripe_checkout_config_from_env()?;
            let stripe_client: Option<std::sync::Arc<dyn arkhe_provenance_mcp::StripeApiClient>> =
                match &stripe_checkout {
                    Some(cfg) => Some(std::sync::Arc::new(
                        arkhe_provenance_mcp::HttpStripeClient::from_config(cfg)?,
                    )),
                    None => None,
                };
            let enforce_billing_status = std::env::var("ARKHE_ENFORCE_BILLING_STATUS")
                .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            let billing_ledger = if stripe_billing.is_some()
                || stripe_checkout.is_some()
                || broker.is_some()
                || std::env::var("ARKHE_BILLING_LEDGER").is_ok_and(|v| v == "1" || v == "true")
            {
                Some(std::sync::Arc::new(arkhe_platform::BillingLedger::new()))
            } else {
                None
            };
            let revocations = if oidc.is_some() || kms_keyring.is_some() || caller_auth.is_some() {
                let list = std::sync::Arc::new(arkhe_platform::RevocationList::new());
                if let Some(pg) = &pool {
                    let hydrated = arkhe_provenance_mcp::hydrate_revocations_from_db(pg, &list)
                        .await
                        .map_err(|err| {
                            anyhow::anyhow!(
                                "falha ao hidratar lista de tokens revogados do PostgreSQL na inicialização: {err}"
                            )
                        })?;
                    tracing::info!(
                        hydrated,
                        channel = arkhe_provenance_mcp::TOKEN_REVOCATION_CHANNEL,
                        "lista de revogações hidratada do PostgreSQL na inicialização"
                    );
                    supervisor.register(
                        "revocation_listener",
                        arkhe_provenance_mcp::spawn_revocation_listener(
                            pg.clone(),
                            std::sync::Arc::clone(&list),
                            shutdown_rx.clone(),
                        ),
                    );
                }
                let prune_secs: u64 = std::env::var("ARKHE_REVOCATION_PRUNE_INTERVAL_SECS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .filter(|&s| s > 0)
                    .unwrap_or(arkhe_provenance_mcp::DEFAULT_REVOCATION_PRUNE_INTERVAL.as_secs());
                supervisor.register(
                    "revocation_pruner",
                    arkhe_provenance_mcp::spawn_revocation_pruner(
                        std::sync::Arc::clone(&list),
                        std::time::Duration::from_secs(prune_secs),
                        shutdown_rx.clone(),
                    ),
                );
                Some(list)
            } else {
                None
            };
            let postgres = if pool.is_some() { "ready" } else { "absent" };
            let seats = if platform.is_some() {
                "enforced"
            } else {
                "absent"
            };
            let auth = if oidc.is_some() {
                "oidc-jwt"
            } else if kms_keyring.is_some() {
                "kms-keyring"
            } else if caller_auth.is_some() {
                "operator-signed-token"
            } else {
                "absent"
            };
            let rosters = if tenant_rosters.is_some() {
                "enforced"
            } else {
                "absent"
            };
            let stripe_meter_id = std::env::var("ARKHE_STRIPE_METER_ID")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            let summary_cache = std::sync::Arc::new(
                arkhe_provenance_mcp::billing_api::StripeSummaryCache::default(),
            );
            let quota_alerts =
                std::sync::Arc::new(arkhe_provenance_mcp::meter_worker::QuotaAlertStore::new());
            let metrics = std::sync::Arc::new(arkhe_provenance_mcp::MetricsRegistry::default());
            let meter_worker = match (&stripe_billing, &stripe_client, &billing_ledger) {
                (Some(cfg), Some(client), Some(ledger)) => {
                    let sync_secs: u64 = std::env::var("ARKHE_BILLING_SYNC_INTERVAL_SECS")
                        .ok()
                        .and_then(|v| v.parse().ok())
                        .filter(|&s| s > 0)
                        .unwrap_or(15);
                    let lease_secs: u64 = std::env::var("ARKHE_BILLING_LEASE_SECS")
                        .ok()
                        .and_then(|v| v.parse().ok())
                        .filter(|&s| s > 0)
                        .unwrap_or(60);
                    let worker = arkhe_provenance_mcp::MeterSyncWorker::new(
                        pool.clone(),
                        std::sync::Arc::clone(ledger),
                        cfg.clone(),
                        std::sync::Arc::clone(client),
                        std::sync::Arc::clone(&metrics),
                    )
                    .with_lease_duration(std::time::Duration::from_secs(lease_secs));
                    tracing::info!(
                        sync_interval_secs = sync_secs,
                        lease_secs,
                        worker_id = %worker.worker_id,
                        "starting background billing meter sync worker"
                    );
                    supervisor.register(
                        "meter_sync_worker",
                        worker.clone().spawn_background_loop(
                            std::time::Duration::from_secs(sync_secs),
                            shutdown_rx.clone(),
                        ),
                    );
                    Some(worker)
                }
                _ => None,
            };
            let alert_email_relay_url = std::env::var("ARKHE_ALERT_EMAIL_RELAY_URL")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            let alert_webhook_secret = std::env::var("ARKHE_ALERT_WEBHOOK_SECRET")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            let billing_alerts_enabled = std::env::var("ARKHE_BILLING_ALERTS_ENABLED")
                .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"))
                .unwrap_or(true);
            if billing_alerts_enabled {
                if let Some(ledger) = &billing_ledger {
                    let alert_secs: u64 = std::env::var("ARKHE_QUOTA_ALERT_INTERVAL_SECS")
                        .ok()
                        .and_then(|v| v.parse().ok())
                        .filter(|&s| s > 0)
                        .unwrap_or(60);
                    let currency = stripe_billing
                        .as_ref()
                        .map(|c| c.currency.as_str())
                        .unwrap_or("USD");
                    let plans = match &stripe_checkout {
                        Some(cfg) => arkhe_platform::commercial_plans(
                            currency,
                            cfg.starter_price_id.clone(),
                            cfg.pro_price_id.clone(),
                            cfg.enterprise_price_id.clone(),
                        ),
                        None => arkhe_platform::commercial_plans(
                            currency,
                            String::new(),
                            String::new(),
                            String::new(),
                        ),
                    };
                    let local_dev_logging = std::env::var("ARKHE_LOCAL_DEV").is_ok_and(|v| {
                        matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true")
                    }) && std::env::var("ARKHE_ALERT_NOTIFIER_MODE")
                        .is_ok_and(|v| v.trim().eq_ignore_ascii_case("logging"));
                    let alert_notifier: std::sync::Arc<dyn arkhe_provenance_mcp::AlertNotifier> =
                        if local_dev_logging {
                            tracing::warn!(
                                "ARKHE_LOCAL_DEV + ARKHE_ALERT_NOTIFIER_MODE=logging active; using LoggingAlertNotifier"
                            );
                            std::sync::Arc::new(arkhe_provenance_mcp::LoggingAlertNotifier)
                        } else {
                            std::sync::Arc::new(
                                arkhe_provenance_mcp::HttpWebhookAlertNotifier::default()
                                    .with_email_relay_url(alert_email_relay_url.clone())
                                    .with_signing_secret(alert_webhook_secret.clone()),
                            )
                        };
                    let evaluator = arkhe_provenance_mcp::QuotaAlertEvaluator::new(
                        pool.clone(),
                        std::sync::Arc::clone(ledger),
                        plans,
                        std::sync::Arc::clone(&quota_alerts),
                        alert_notifier,
                        std::sync::Arc::clone(&metrics),
                    );
                    tracing::info!(
                        alert_interval_secs = alert_secs,
                        email_relay_configured = alert_email_relay_url.is_some(),
                        webhook_signing_configured = alert_webhook_secret.is_some(),
                        "starting background billing quota alert evaluator"
                    );
                    supervisor.register(
                        "quota_alert_evaluator",
                        evaluator.spawn_background_loop(
                            std::time::Duration::from_secs(alert_secs),
                            shutdown_rx.clone(),
                        ),
                    );
                }
            }
            if let (Some(broker_arc), Some(ledger)) = (&broker, &billing_ledger) {
                let consumer = arkhe_provenance_mcp::consumer::MeterEventConsumer::new(
                    std::sync::Arc::clone(broker_arc),
                    pool.clone(),
                    std::sync::Arc::clone(ledger),
                    meter_worker,
                    std::sync::Arc::clone(&metrics),
                );
                tracing::info!(
                    consumer_group = %consumer.consumer_group,
                    "starting durable billing meter event consumer"
                );
                supervisor.register(
                    "meter_event_consumer",
                    consumer.spawn_background_loop(shutdown_rx.clone()),
                );
            }
            let api_key_cache_ttl_secs: u64 = std::env::var("ARKHE_API_KEY_CACHE_TTL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .filter(|&s| s > 0)
                .unwrap_or(arkhe_provenance_mcp::api_keys::DEFAULT_KEY_CACHE_TTL.as_secs());
            let api_key_cache_max_entries: usize = std::env::var("ARKHE_API_KEY_CACHE_MAX_ENTRIES")
                .ok()
                .and_then(|v| v.parse().ok())
                .filter(|&n| n > 0)
                .unwrap_or(arkhe_provenance_mcp::api_keys::DEFAULT_KEY_CACHE_MAX_ENTRIES);
            let api_key_flush_secs: u64 = std::env::var("ARKHE_API_KEY_LAST_USED_FLUSH_SECS")
                .or_else(|_| std::env::var("ARKHE_API_KEY_LAST_USED_FLUSH_INTERVAL_SECS"))
                .ok()
                .and_then(|v| v.parse().ok())
                .filter(|&s| s > 0)
                .unwrap_or(
                    arkhe_provenance_mcp::api_keys::DEFAULT_LAST_USED_FLUSH_INTERVAL.as_secs(),
                );
            let api_keys =
                std::sync::Arc::new(arkhe_provenance_mcp::ApiKeyStore::with_cache_config(
                    std::time::Duration::from_secs(api_key_cache_ttl_secs),
                    api_key_cache_max_entries,
                ));
            if let Some(pg) = &pool {
                tracing::info!(
                    channel = arkhe_provenance_mcp::api_keys::API_KEY_INVALIDATION_CHANNEL,
                    cache_ttl_secs = api_key_cache_ttl_secs,
                    cache_max_entries = api_key_cache_max_entries,
                    flush_interval_secs = api_key_flush_secs,
                    "starting API key invalidation listener and async last_used_at batch flusher"
                );
                supervisor.register(
                    "api_key_invalidation_listener",
                    std::sync::Arc::clone(&api_keys)
                        .spawn_invalidation_listener(pg.clone(), shutdown_rx.clone()),
                );
            } else {
                tracing::info!(
                    cache_ttl_secs = api_key_cache_ttl_secs,
                    cache_max_entries = api_key_cache_max_entries,
                    flush_interval_secs = api_key_flush_secs,
                    "starting background api_keys last_used_at flusher"
                );
            }
            supervisor.register(
                "api_key_last_used_flusher",
                std::sync::Arc::clone(&api_keys).spawn_last_used_flusher(
                    pool.clone(),
                    std::time::Duration::from_secs(api_key_flush_secs),
                    shutdown_rx.clone(),
                ),
            );
            let pricing_boot_config = match std::env::var("ARKHE_PRICING_BOOT_CONFIG") {
                Ok(path) if !path.trim().is_empty() => {
                    Some(load_pricing_boot_config(std::path::Path::new(path.trim()))?)
                }
                _ => None,
            };
            let app_state = AppState {
                pool,
                platform,
                caller_auth,
                tenant_rosters,
                wormgraph: std::sync::Arc::new(arkhe_wormgraph::WormGraph::new()),
                cloud: arkhe_provenance_mcp::CloudState {
                    oidc,
                    kms_keyring,
                    caller_token_signing_seed,
                    revocations,
                    rate_limiter,
                    entitlement_cache,
                    meter_publisher,
                    broker,
                    stripe_billing,
                    stripe_checkout,
                    stripe_client,
                    stripe_meter_id,
                    summary_cache,
                    quota_alerts,
                    alert_email_relay_url,
                    billing_ledger,
                    pricing_boot_config,
                    enforce_billing_status,
                    api_keys,
                    metrics: std::sync::Arc::clone(&metrics),
                },
            };
            let runtime_client = runtime_client_from_env().map(std::sync::Arc::new);
            let app_router = try_router_with_runtime(app_state, runtime_client).map_err(|err| {
                anyhow::anyhow!(
                    "FAIL_CLOSED: falha de governança de pricing/flags no boot (M-S21): {err}"
                )
            })?;
            let listener = tokio::net::TcpListener::bind(&bind).await?;
            tracing::info!(%bind, postgres, seats, auth, rosters, "verification endpoint listening");
            axum::serve(listener, app_router)
                .with_graceful_shutdown(arkhe_platform::telemetry::shutdown_signal())
                .await?;
            let shutdown_report = supervisor.shutdown().await;
            tracing::info!(
                completed = shutdown_report.completed,
                panicked = shutdown_report.panicked,
                aborted = shutdown_report.aborted,
                final_spill_drained = shutdown_report.final_spill_drained,
                "background worker supervisor shutdown complete"
            );
            arkhe_platform::telemetry::shutdown(telemetry).await;
        }
        Command::Mcp => serve_stdio_async(runtime_client_from_env()).await?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli_verify::{
        evaluate_verify, parse_workload_identity, read_strict_json_file, MAX_CLI_JSON_BYTES,
    };
    use arkhe_core::{Digest32, WorkloadAttestationKind, WorkloadIdentity};

    fn sample_workload_identity() -> WorkloadIdentity {
        WorkloadIdentity::new(
            "spiffe://arkhe.local/ns/cli/sa/verifier",
            Digest32::blake3(b"CLI:BIN", b"verifier-v1"),
            Some(Digest32::blake3(b"CLI:MODEL", b"model-v1")),
            WorkloadAttestationKind::Tee,
            Digest32::blake3(b"CLI:QUOTE", b"quote-v1"),
        )
        .expect("WorkloadIdentity válida")
    }

    #[test]
    fn cli_verify_parses_workload_identity_flag() {
        let cli = Cli::try_parse_from([
            "arkhe-provenance-mcp",
            "verify",
            "--receipt",
            "admission.json",
            "--trust",
            "trust.json",
            "--expect-purpose",
            "gate0-lab",
            "--workload-identity",
            "workload_identity.json",
        ])
        .expect("flag --workload-identity deve ser aceita pelo subcomando verify");
        match cli.command {
            Command::Verify(args) => {
                assert_eq!(
                    args.workload_identity.as_deref(),
                    Some("workload_identity.json")
                );
            }
            _ => panic!("esperado subcomando Command::Verify"),
        }
    }

    #[test]
    fn verify_cli_parses_workload_identity_inline_json() {
        let wi = sample_workload_identity();
        let wi_json = serde_json::to_string(&wi).expect("serializar JSON");

        let cli = Cli::try_parse_from([
            "arkhe-provenance-mcp",
            "verify",
            "--receipt",
            "receipt.json",
            "--trust",
            "trust.json",
            "--expect-purpose",
            "gate0",
            "--workload-identity",
            &wi_json,
        ])
        .expect("parse CLI com --workload-identity");

        match cli.command {
            Command::Verify(args) => {
                let parsed = parse_workload_identity(args.workload_identity)
                    .expect("parse JSON inline")
                    .expect("Some(WorkloadIdentity)");
                assert_eq!(parsed, wi);
            }
            _ => panic!("esperado subcomando verify"),
        }
    }

    #[test]
    fn parse_workload_identity_accepts_json_file_and_rejects_invalid_json() {
        let wi = sample_workload_identity();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("arkhe-cli-wi-{stamp}.json"));
        std::fs::write(&path, serde_json::to_vec(&wi).expect("json")).expect("write tmp");

        let parsed = parse_workload_identity(Some(path.to_string_lossy().into_owned()))
            .expect("parse arquivo JSON")
            .expect("Some(WorkloadIdentity)");
        let _ = std::fs::remove_file(&path);
        assert_eq!(parsed, wi);

        assert!(parse_workload_identity(Some("{not-valid-json".to_string())).is_err());
    }

    #[test]
    fn parse_workload_identity_rejects_duplicate_keys_inline_and_file() {
        let wi = sample_workload_identity();
        let base_json = serde_json::to_string(&wi).expect("serializar WorkloadIdentity");
        let dup_inline = base_json.replacen(
            "{",
            r#"{"workload_id":"spiffe://arkhe.local/ns/attacker/sa/spoof","#,
            1,
        );

        let inline_err = parse_workload_identity(Some(dup_inline.clone()))
            .expect_err("JSON inline com chave duplicada deve falhar fechado (F0.1)");
        let inline_msg = inline_err.to_string();
        assert!(
            inline_msg.contains("FAIL_CLOSED") && inline_msg.contains("F0.1"),
            "erro inline deve indicar rejeição F0.1, obteve: {inline_msg}"
        );

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("relógio do sistema")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "arkhe-cli-wi-dup-{}-{stamp}.json",
            std::process::id()
        ));
        std::fs::write(&path, dup_inline.as_bytes()).expect("gravar JSON com chave duplicada");
        let file_err = parse_workload_identity(Some(path.to_string_lossy().into_owned()))
            .expect_err(
                "arquivo JSON com chave duplicada deve falhar fechado via arkhe_flow::read_json",
            );
        let _ = std::fs::remove_file(&path);
        let file_msg = file_err.to_string();
        assert!(
            file_msg.contains("FAIL_CLOSED") && file_msg.contains("F0.1"),
            "erro em arquivo deve indicar rejeição F0.1, obteve: {file_msg}"
        );
    }

    #[test]
    fn cli_verify_zkagent_parses_bundle_trust_and_mmr_flags() {
        let cli = Cli::try_parse_from([
            "arkhe-provenance-mcp",
            "verify-zkagent",
            "--bundle",
            "agent.zkagent",
            "--trust",
            "trust.json",
            "--expect-purpose",
            "gate0-lab",
            "--expect-mmr-root",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--mmr-proof",
            "mmr_proof.json",
            "--anchor-checkpoint",
            "checkpoint.json",
        ])
        .expect("subcomando verify-zkagent deve aceitar flags canônicas");
        match cli.command {
            Command::VerifyZkAgent(args) => {
                assert_eq!(args.bundle, PathBuf::from("agent.zkagent"));
                assert_eq!(args.trust, PathBuf::from("trust.json"));
                assert_eq!(args.expect_purpose, "gate0-lab");
                assert_eq!(
                    args.expect_mmr_root.as_deref(),
                    Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                );
                assert_eq!(args.mmr_proof, Some(PathBuf::from("mmr_proof.json")));
                assert_eq!(
                    args.anchor_checkpoint,
                    Some(PathBuf::from("checkpoint.json"))
                );
            }
            _ => panic!("esperado subcomando Command::VerifyZkAgent"),
        }
    }

    #[test]
    fn pricing_boot_config_rejects_oversized_file() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("relógio do sistema")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "arkhe-pricing-boot-oversized-{}-{stamp}.json",
            std::process::id()
        ));
        let mut payload = b"{".to_vec();
        payload.resize(MAX_PRICING_BOOT_CONFIG_BYTES + 1, b' ');
        std::fs::write(&path, &payload).expect("gravar pricing boot config acima do limite");

        let err = load_pricing_boot_config(&path).expect_err(
            "ARKHE_PRICING_BOOT_CONFIG acima de MAX_PRICING_BOOT_CONFIG_BYTES deve falhar",
        );
        let _ = std::fs::remove_file(&path);
        let msg = err.to_string();
        assert!(
            msg.contains("excede o limite"),
            "erro deve indicar rejeição fail-closed por excesso de tamanho, obteve: {msg}"
        );
    }

    #[test]
    fn pricing_boot_config_rejects_duplicate_keys() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("relógio do sistema")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "arkhe-pricing-boot-dup-{}-{stamp}.json",
            std::process::id()
        ));
        // Em BTreeMap, `serde_json::from_slice` aceitaria a última chave silenciosamente;
        // `parse_strict_json_slice` (F0.1) deve rejeitar fail-closed.
        let payload =
            br#"{"current_plan_entitlements":{"starter":["verify"],"starter":["admin"]}}"#;
        std::fs::write(&path, payload).expect("gravar pricing boot config com chave duplicada");

        let err = load_pricing_boot_config(&path).expect_err(
            "ARKHE_PRICING_BOOT_CONFIG com chave duplicada em mapa deve falhar fechado (F0.1)",
        );
        let _ = std::fs::remove_file(&path);
        let msg = err.to_string();
        assert!(
            msg.contains("FAIL_CLOSED") && msg.contains("F0.1"),
            "erro deve indicar rejeição F0.1 por chave duplicada, obteve: {msg}"
        );
    }

    #[test]
    fn stripe_startup_rejects_test_key_in_production() {
        use std::collections::HashMap;

        let build_env = |arkhe_env: Option<&str>, secret_key: &str| {
            let mut vars = HashMap::from([
                ("ARKHE_STRIPE_SECRET_KEY", secret_key.to_string()),
                ("ARKHE_STRIPE_PRICE_STARTER", "price_1QkStarterReal".into()),
                ("ARKHE_STRIPE_PRICE_PRO", "price_1QkProReal".into()),
                (
                    "ARKHE_STRIPE_PRICE_ENTERPRISE",
                    "price_1QkEnterpriseReal".into(),
                ),
            ]);
            if let Some(env_val) = arkhe_env {
                vars.insert("ARKHE_ENV", env_val.to_string());
            }
            vars
        };

        // Em produção (explícita `production`/`prod` ou ausente fail-closed), chaves de teste e pk_* falham.
        for env_val in [Some("production"), Some("prod"), None] {
            for bad_key in [
                "sk_test_51abc",
                "rk_test_51abc",
                "pk_test_51abc",
                "pk_live_51abc",
            ] {
                let vars = build_env(env_val, bad_key);
                let err = arkhe_provenance_mcp::load_stripe_checkout_config_from_lookup(|k| {
                    vars.get(k).cloned()
                })
                .expect_err("startup em produção deve rejeitar chave Stripe não-live/pk_*");
                let msg = err.to_string();
                assert!(
                    msg.contains("FAIL_CLOSED"),
                    "startup em produção ({env_val:?}) com '{bad_key}' deve retornar FAIL_CLOSED, obteve: {msg}"
                );
            }

            // Chaves live válidas são aceitas em produção.
            for live_key in ["sk_live_51prod", "rk_live_51prod"] {
                let vars = build_env(env_val, live_key);
                assert!(
                    arkhe_provenance_mcp::load_stripe_checkout_config_from_lookup(|k| {
                        vars.get(k).cloned()
                    })
                    .expect("startup em produção deve aceitar chave live")
                    .is_some(),
                    "esperava StripeCheckoutConfig preenchida para '{live_key}'"
                );
            }
        }

        // Em desenvolvimento/staging, chaves de teste continuam aceitas, mas pk_* segue bloqueada.
        for dev_env in ["development", "staging"] {
            for test_key in ["sk_test_51dev", "rk_test_51dev"] {
                let vars = build_env(Some(dev_env), test_key);
                assert!(
                    arkhe_provenance_mcp::load_stripe_checkout_config_from_lookup(|k| {
                        vars.get(k).cloned()
                    })
                    .expect("startup não-produtivo deve aceitar chave de teste")
                    .is_some()
                );
            }

            let vars_pk = build_env(Some(dev_env), "pk_test_51dev");
            assert!(
                arkhe_provenance_mcp::load_stripe_checkout_config_from_lookup(|k| {
                    vars_pk.get(k).cloned()
                })
                .is_err(),
                "startup em {dev_env} deve rejeitar chave publicável pk_test_ como secret_key"
            );
        }
    }

    #[test]
    fn cli_verify_rejects_duplicate_json_keys_in_gate0_receipt_body() {
        let gate0_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/gate0");
        let admission_path = gate0_dir.join("admission.json");
        let trust_path = gate0_dir.join("trust.json");
        let subject_path = gate0_dir.join("subject.bin");
        let policy_path = gate0_dir.join("policy.json");

        // Controle positivo: a fixture original de Gate 0 deve passar.
        let valid_cli = Cli::try_parse_from([
            "arkhe-provenance-mcp",
            "verify",
            "--receipt",
            admission_path.to_str().expect("caminho UTF-8"),
            "--trust",
            trust_path.to_str().expect("caminho UTF-8"),
            "--expect-purpose",
            "gate0-lab",
            "--subject",
            subject_path.to_str().expect("caminho UTF-8"),
            "--policy",
            policy_path.to_str().expect("caminho UTF-8"),
        ])
        .expect("parse CLI para fixture Gate 0 válida");
        match valid_cli.command {
            Command::Verify(args) => {
                let verdict = evaluate_verify(*args).expect("fixture Gate 0 válida deve avaliar");
                assert_eq!(verdict.overall, "PASS");
            }
            _ => panic!("esperado subcomando Command::Verify"),
        }

        // Injeção de chave duplicada `"kind"` dentro de `body` preservando o último valor
        // válido (`"admission"`), que passaria silenciosamente sem parsing estrito F0.1.
        let original =
            std::fs::read_to_string(&admission_path).expect("ler fixtures/gate0/admission.json");
        let needle = "\"kind\": \"admission\",";
        assert!(
            original.contains(needle),
            "fixture admission.json deve conter {needle}"
        );
        let tampered = original.replacen(
            needle,
            "\"kind\": \"tampered\",\n    \"kind\": \"admission\",",
            1,
        );

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("relógio do sistema")
            .as_nanos();
        let tampered_path = std::env::temp_dir().join(format!(
            "arkhe-cli-gate0-dup-kind-{}-{stamp}.json",
            std::process::id()
        ));
        std::fs::write(&tampered_path, tampered).expect("gravar admission.json adulterado");

        let cli = Cli::try_parse_from([
            "arkhe-provenance-mcp",
            "verify",
            "--receipt",
            tampered_path.to_str().expect("caminho UTF-8"),
            "--trust",
            trust_path.to_str().expect("caminho UTF-8"),
            "--expect-purpose",
            "gate0-lab",
            "--subject",
            subject_path.to_str().expect("caminho UTF-8"),
            "--policy",
            policy_path.to_str().expect("caminho UTF-8"),
        ])
        .expect("parse CLI para fixture Gate 0 adulterada");

        let result = match cli.command {
            Command::Verify(args) => evaluate_verify(*args),
            _ => panic!("esperado subcomando Command::Verify"),
        };
        let _ = std::fs::remove_file(&tampered_path);

        let err = result.expect_err(
            "CLI verify deve rejeitar chave JSON duplicada em fixtures/gate0/admission.json (F0.1)",
        );
        let msg = err.to_string();
        assert!(
            msg.contains("FAIL_CLOSED") && msg.contains("F0.1"),
            "erro deve sinalizar rejeição fail-closed F0.1 por chave duplicada, obteve: {msg}"
        );
    }

    #[test]
    fn parse_workload_identity_rejects_duplicate_keys() {
        let wi = sample_workload_identity();
        let valid_json = serde_json::to_string(&wi).expect("serializar WorkloadIdentity");
        let needle = "\"workload_id\":\"";
        assert!(
            valid_json.contains(needle),
            "JSON serializado de WorkloadIdentity deve conter {needle}"
        );
        let dup_json = valid_json.replacen(
            needle,
            "\"workload_id\":\"spiffe://arkhe.local/ns/attacker/sa/spoof\",\"workload_id\":\"",
            1,
        );

        // 1. JSON inline com chave duplicada deve falhar fechado (F0.1).
        let inline_err = parse_workload_identity(Some(dup_json.clone())).expect_err(
            "parse_workload_identity deve rejeitar chave duplicada em JSON inline (F0.1)",
        );
        let inline_msg = inline_err.to_string();
        assert!(
            inline_msg.contains("FAIL_CLOSED") && inline_msg.contains("F0.1"),
            "erro inline deve indicar rejeição F0.1 fail-closed, obteve: {inline_msg}"
        );

        // 2. Arquivo JSON com chave duplicada deve falhar fechado (F0.1).
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("relógio do sistema")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "arkhe-cli-wi-dup-{}-{stamp}.json",
            std::process::id()
        ));
        std::fs::write(&path, dup_json).expect("gravar arquivo WorkloadIdentity duplicado");

        let file_err = parse_workload_identity(Some(path.to_string_lossy().into_owned()))
            .expect_err("parse_workload_identity deve rejeitar chave duplicada em arquivo (F0.1)");
        let _ = std::fs::remove_file(&path);
        let file_msg = file_err.to_string();
        assert!(
            file_msg.contains("FAIL_CLOSED") && file_msg.contains("F0.1"),
            "erro em arquivo deve indicar rejeição F0.1 fail-closed, obteve: {file_msg}"
        );
    }

    #[test]
    fn load_pricing_boot_config_rejects_duplicate_keys() {
        // Chave duplicada dentro do mapa `current_plan_entitlements` (sobrescreveria
        // silenciosamente o plano `starter` em `serde_json::from_slice`).
        let payload = r#"{
            "current_plan_entitlements": {
                "starter": ["verify"],
                "starter": ["verify", "enterprise_admin"]
            }
        }"#;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("relógio do sistema")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "arkhe-pricing-boot-dup-{}-{stamp}.json",
            std::process::id()
        ));
        std::fs::write(&path, payload).expect("gravar pricing boot config com chave duplicada");

        let err = load_pricing_boot_config(&path).expect_err(
            "load_pricing_boot_config deve rejeitar chave duplicada em current_plan_entitlements (F0.1)",
        );
        let _ = std::fs::remove_file(&path);
        let msg = err.to_string();
        assert!(
            msg.contains("FAIL_CLOSED") && msg.contains("F0.1"),
            "erro deve sinalizar rejeição fail-closed F0.1 por chave duplicada, obteve: {msg}"
        );
    }

    #[test]
    fn read_strict_json_file_rejects_oversized_file() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("relógio do sistema")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "arkhe-cli-json-oversized-{}-{stamp}.json",
            std::process::id()
        ));
        let mut payload = b"{".to_vec();
        payload.resize(MAX_CLI_JSON_BYTES + 1, b' ');
        std::fs::write(&path, &payload).expect("gravar JSON CLI acima do limite");

        let err = read_strict_json_file::<serde_json::Value>(&path)
            .expect_err("read_strict_json_file deve rejeitar arquivo acima de MAX_CLI_JSON_BYTES");
        let _ = std::fs::remove_file(&path);
        let msg = err.to_string();
        assert!(
            msg.contains("FAIL_CLOSED") && msg.contains("excede o limite"),
            "erro deve indicar rejeição fail-closed por excesso de tamanho, obteve: {msg}"
        );
    }
}
