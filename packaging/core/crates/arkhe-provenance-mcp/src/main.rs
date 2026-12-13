use arkhe_flow::{read_json, sha256_hex, AnchorCheckpoint, AnchorInclusionProof, Receipt, Trust};
use arkhe_provenance_mcp::{
    connect_if_configured, judge, router_with, serve_stdio, AppState, TenantRosters, VerifyRequest,
};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "arkhe-provenance-mcp")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Args)]
struct VerifyArgs {
    #[arg(long)]
    receipt: PathBuf,
    #[arg(long)]
    trust: PathBuf,
    #[arg(long)]
    expect_purpose: String,
    #[arg(long)]
    subject: Option<PathBuf>,
    #[arg(long)]
    policy: Option<PathBuf>,
    #[arg(long)]
    admission: Option<PathBuf>,
    #[arg(long)]
    commit: Option<PathBuf>,
    #[arg(long)]
    artifact: Option<PathBuf>,
    #[arg(long)]
    model: Option<PathBuf>,
    #[arg(long)]
    data: Option<PathBuf>,
    #[arg(long)]
    pipeline: Option<PathBuf>,
    #[arg(long)]
    plan: Option<PathBuf>,
    #[arg(long)]
    output: Option<PathBuf>,
    /// An agent-action receipt, for a verdict that claims to be about it.
    #[arg(long)]
    action: Option<PathBuf>,
    /// A signed invariant verdict offered to discharge the axiom.
    #[arg(long)]
    invariant: Option<PathBuf>,
    /// The invariant id you require. Without it nothing discharges.
    #[arg(long)]
    expect_invariant: Option<String>,
    /// Optional exact invariant_version you require (R-02; exact string match).
    #[arg(long)]
    expect_invariant_version: Option<String>,
    /// Auditor-configured transparency log checkpoint for anchor verification (P-02).
    #[arg(long)]
    anchor_checkpoint: Option<PathBuf>,
    /// RFC 6962 inclusion proof for an anchor receipt (P-02).
    #[arg(long)]
    anchor_inclusion: Option<PathBuf>,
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
    /// Serve GET /health and POST /v1/verify.
    /// DATABASE_URL is optional. When it is set, the process connects and
    /// creates provenance_observations before accepting requests.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
    },
    /// Speak MCP on stdin/stdout. One tool, verify_receipt. No database.
    Mcp,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Verify(args) => {
            let VerifyArgs {
                receipt,
                trust,
                expect_purpose,
                subject,
                policy,
                admission,
                commit,
                artifact,
                model,
                data,
                pipeline,
                plan,
                output,
                action,
                invariant,
                expect_invariant,
                expect_invariant_version,
                anchor_checkpoint,
                anchor_inclusion,
            } = *args;
            let receipt: Receipt = read_json(&receipt)?;
            let trust: Trust = read_json(&trust)?;
            fn hash_of(path: Option<PathBuf>) -> anyhow::Result<Option<String>> {
                match path {
                    Some(path) => Ok(Some(sha256_hex(&std::fs::read(path)?))),
                    None => Ok(None),
                }
            }
            fn id_of(path: Option<PathBuf>) -> anyhow::Result<Option<String>> {
                match path {
                    Some(path) => Ok(Some(read_json::<Receipt>(&path)?.id)),
                    None => Ok(None),
                }
            }
            let invariant = match invariant {
                Some(path) => Some(read_json::<Receipt>(&path)?),
                None => None,
            };
            let anchor_checkpoint = match anchor_checkpoint {
                Some(path) => Some(read_json::<AnchorCheckpoint>(&path)?),
                None => None,
            };
            let anchor_inclusion = match anchor_inclusion {
                Some(path) => Some(read_json::<AnchorInclusionProof>(&path)?),
                None => None,
            };
            let verdict = judge(&VerifyRequest {
                receipt,
                trust,
                expect_purpose: Some(expect_purpose),
                tenant: None,
                subject_sha256: hash_of(subject)?,
                policy_sha256: hash_of(policy)?,
                admission_id: id_of(admission)?,
                commit_id: id_of(commit)?,
                artifact_sha256: hash_of(artifact)?,
                model_sha256: hash_of(model)?,
                data_sha256: hash_of(data)?,
                pipeline_sha256: hash_of(pipeline)?,
                plan_sha256: hash_of(plan)?,
                output_sha256: hash_of(output)?,
                action_id: id_of(action)?,
                invariant,
                expect_invariant,
                expect_invariant_version,
                anchor_checkpoint,
                anchor_inclusion,
                pqc_envelope: None,
            });
            println!("{}", serde_json::to_string_pretty(&verdict)?);
            std::process::exit(verdict.exit_code());
        }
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
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let mut bg_handles = Vec::new();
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
                        bg_handles.push(arkhe_provenance_mcp::cloud::spawn_entitlement_subscriber(
                            std::sync::Arc::clone(&broker),
                            std::sync::Arc::clone(&cache),
                            consumer_name,
                            shutdown_rx.clone(),
                        ));

                        if let Some(pg) = &pool {
                            let reconcile_secs: u64 =
                                std::env::var("ARKHE_ENTITLEMENT_RECONCILE_SECS")
                                    .ok()
                                    .and_then(|v| v.parse().ok())
                                    .unwrap_or(60)
                                    .max(5);
                            bg_handles.push(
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
                                        .unwrap_or_else(|_| "/tmp/arkhe-meter-spill.jsonl".into()),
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
                            bg_handles.push(arkhe_provenance_mcp::cloud::spawn_spill_drainer(
                                std::sync::Arc::clone(&publisher),
                                std::time::Duration::from_secs(10),
                                shutdown_rx.clone(),
                            ));
                        }
                        (Some(broker), Some(cache), Some(publisher))
                    }
                    _ => (None, None, None),
                };
            let mut payment_links = std::collections::BTreeMap::new();
            if let Ok(raw_links) = std::env::var("ARKHE_STRIPE_PAYMENT_LINKS") {
                if !raw_links.trim().is_empty() {
                    let parsed: std::collections::BTreeMap<String, String> =
                        serde_json::from_str(&raw_links).map_err(|e| {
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
            let stripe_checkout = match std::env::var("ARKHE_STRIPE_SECRET_KEY") {
                Ok(secret_key) if !secret_key.is_empty() => {
                    let allowed_redirect_origins: Vec<String> =
                        std::env::var("ARKHE_BILLING_ALLOWED_REDIRECT_ORIGINS")
                            .or_else(|_| std::env::var("ARKHE_BILLING_ALLOWED_ORIGINS"))
                            .unwrap_or_default()
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect();
                    let require_price = |env_name: &str| -> anyhow::Result<String> {
                        std::env::var(env_name)
                            .ok()
                            .map(|v| v.trim().to_string())
                            .filter(|v| !v.is_empty())
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "{env_name} is required when ARKHE_STRIPE_SECRET_KEY is configured"
                                )
                            })
                    };
                    let cfg = arkhe_platform::StripeCheckoutConfig {
                        api_base_url: std::env::var("ARKHE_STRIPE_API_BASE_URL")
                            .ok()
                            .filter(|v| !v.is_empty())
                            .unwrap_or_else(|| arkhe_platform::DEFAULT_STRIPE_API_BASE_URL.into()),
                        secret_key,
                        allowed_redirect_origins,
                        starter_price_id: require_price("ARKHE_STRIPE_PRICE_STARTER")?,
                        pro_price_id: require_price("ARKHE_STRIPE_PRICE_PRO")?,
                        enterprise_price_id: require_price("ARKHE_STRIPE_PRICE_ENTERPRISE")?,
                    };
                    cfg.validate()?;
                    Some(cfg)
                }
                _ => None,
            };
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
                Some(std::sync::Arc::new(arkhe_platform::RevocationList::new()))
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
            let summary_cache =
                std::sync::Arc::new(arkhe_provenance_mcp::StripeSummaryCache::default());
            let quota_alerts = std::sync::Arc::new(arkhe_provenance_mcp::QuotaAlertStore::new());
            let metrics = std::sync::Arc::new(arkhe_provenance_mcp::MetricsRegistry::default());
            let meter_worker = match (&stripe_billing, &stripe_client, &billing_ledger) {
                (Some(cfg), Some(client), Some(ledger)) => {
                    let sync_secs: u64 = std::env::var("ARKHE_BILLING_SYNC_INTERVAL_SECS")
                        .ok()
                        .and_then(|v| v.parse().ok())
                        .filter(|&s| s > 0)
                        .unwrap_or(15);
                    let worker = arkhe_provenance_mcp::MeterSyncWorker::new(
                        pool.clone(),
                        std::sync::Arc::clone(ledger),
                        cfg.clone(),
                        std::sync::Arc::clone(client),
                        std::sync::Arc::clone(&metrics),
                    );
                    tracing::info!(
                        sync_interval_secs = sync_secs,
                        "starting background billing meter sync worker"
                    );
                    bg_handles.push(worker.clone().spawn_background_loop(
                        std::time::Duration::from_secs(sync_secs),
                        shutdown_rx.clone(),
                    ));
                    Some(worker)
                }
                _ => None,
            };
            if let (Some(broker_arc), Some(ledger)) = (&broker, &billing_ledger) {
                let consumer = arkhe_provenance_mcp::MeterEventConsumer::new(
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
                bg_handles.push(consumer.spawn_background_loop(shutdown_rx.clone()));
            }
            let listener = tokio::net::TcpListener::bind(&bind).await?;
            tracing::info!(%bind, postgres, seats, auth, rosters, "verification endpoint listening");
            axum::serve(
                listener,
                router_with(AppState {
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
                        billing_ledger,
                        enforce_billing_status,
                        api_keys: std::sync::Arc::new(arkhe_provenance_mcp::ApiKeyStore::new()),
                        metrics: std::sync::Arc::clone(&metrics),
                    },
                }),
            )
            .with_graceful_shutdown(arkhe_platform::telemetry::shutdown_signal())
            .await?;
            let shutdown_timeout_secs: u64 = std::env::var("ARKHE_SHUTDOWN_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .filter(|&s| s > 0)
                .unwrap_or(10);
            drain_background_handles(
                &shutdown_tx,
                bg_handles,
                std::time::Duration::from_secs(shutdown_timeout_secs),
            )
            .await;
            arkhe_platform::telemetry::shutdown(telemetry).await;
        }
        Command::Mcp => serve_stdio()?,
    }
    Ok(())
}

/// Broadcast `true` on `shutdown_tx` and await all spawned background task handles
/// within a bounded `timeout` so a stalled worker cannot block pod termination.
async fn drain_background_handles(
    shutdown_tx: &tokio::sync::watch::Sender<bool>,
    bg_handles: Vec<tokio::task::JoinHandle<()>>,
    timeout: std::time::Duration,
) -> bool {
    let _ = shutdown_tx.send(true);
    let drain_all = async {
        for handle in bg_handles {
            if let Err(err) = handle.await {
                tracing::warn!(error = %err, "background task exited with error during shutdown");
            }
        }
    };
    if tokio::time::timeout(timeout, drain_all).await.is_err() {
        tracing::warn!(
            timeout_ms = timeout.as_millis() as u64,
            "timed out waiting for background tasks to stop during shutdown"
        );
        false
    } else {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[tokio::test]
    async fn drain_background_handles_signals_shutdown_and_enforces_timeout() {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let stopped = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let mut rx = shutdown_rx.clone();
            let stopped = Arc::clone(&stopped);
            handles.push(tokio::spawn(async move {
                let _ = rx.changed().await;
                if *rx.borrow() {
                    stopped.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }

        let clean =
            drain_background_handles(&shutdown_tx, handles, std::time::Duration::from_secs(2))
                .await;
        assert!(clean);
        assert_eq!(stopped.load(Ordering::SeqCst), 2);

        // Stalled worker must not block past the bounded timeout.
        let (tx2, _rx2) = tokio::sync::watch::channel(false);
        let stalled = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        });
        let timed_out =
            drain_background_handles(&tx2, vec![stalled], std::time::Duration::from_millis(50))
                .await;
        assert!(!timed_out);
    }
}
