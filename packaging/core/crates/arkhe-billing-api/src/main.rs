use arkhe_billing_api::{
    load_required_stripe_prices, router, BillingAppState, BillingMetrics, HttpStripeClient,
    MeterEventConsumer, MeterSyncWorker,
};
use arkhe_platform::{
    commercial_plans, load_caller_auth_key, BillingEventBroker, BillingLedger, KmsKeyRing,
    NatsJetStreamBroker, OidcConfig, RevocationList, StripeBillingConfig, TenantRateLimiter,
    DEFAULT_METER_CONSUMER_GROUP,
};
use clap::{Parser, Subcommand};
use sqlx::postgres::PgPoolOptions;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

#[derive(Parser)]
#[command(name = "arkhe-billing-api")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the dedicated billing control-plane HTTP API and background meter sync worker.
    Serve {
        #[arg(long, default_value = "0.0.0.0:8081")]
        bind: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Serve { bind } => {
            tracing_subscriber::fmt()
                .json()
                .flatten_event(true)
                .with_current_span(true)
                .with_span_list(false)
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| "info,arkhe_billing_api=info".into()),
                )
                .init();

            let pool = match std::env::var("DATABASE_URL") {
                Ok(url) if !url.trim().is_empty() => {
                    let pool = PgPoolOptions::new()
                        .max_connections(10)
                        .connect(&url)
                        .await?;
                    Some(pool)
                }
                _ => None,
            };

            let oidc = match std::env::var("ARKHE_OIDC_CONFIG") {
                Ok(path) if !path.trim().is_empty() => Some(OidcConfig::load(Path::new(&path))?),
                _ => None,
            };
            let kms_keyring = match std::env::var("ARKHE_KMS_KEYRING") {
                Ok(path) if !path.trim().is_empty() => Some(KmsKeyRing::load(Path::new(&path))?),
                _ => None,
            };
            let caller_auth = match std::env::var("ARKHE_CALLER_AUTH_KEY") {
                Ok(path) if !path.trim().is_empty() => {
                    Some(load_caller_auth_key(Path::new(&path))?)
                }
                _ => None,
            };

            let rate_limiter = match (
                std::env::var("ARKHE_RATE_LIMIT_CAPACITY").ok(),
                std::env::var("ARKHE_RATE_LIMIT_RPS").ok(),
            ) {
                (Some(cap), Some(rps)) if !cap.is_empty() && !rps.is_empty() => Some(Arc::new(
                    TenantRateLimiter::new(cap.parse()?, rps.parse()?)?,
                )),
                _ => None,
            };

            let stripe_config = StripeBillingConfig {
                stripe_account_id: std::env::var("ARKHE_STRIPE_ACCOUNT_ID")
                    .unwrap_or_else(|_| "acct_arkhe".into()),
                meter_event_name: std::env::var("ARKHE_STRIPE_METER_EVENT")
                    .unwrap_or_else(|_| "arkhe_verify_units".into()),
                webhook_secret: std::env::var("ARKHE_STRIPE_WEBHOOK_SECRET")
                    .map_err(|_| anyhow::anyhow!("ARKHE_STRIPE_WEBHOOK_SECRET is required"))?,
                currency: std::env::var("ARKHE_BILLING_CURRENCY").unwrap_or_else(|_| "USD".into()),
                unit_price_minor: std::env::var("ARKHE_BILLING_UNIT_PRICE_MINOR")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(25),
                webhook_tolerance_seconds: 300,
                payment_links: Default::default(),
                customer_portal_url: None,
            };
            stripe_config.validate()?;

            let stripe_secret_key = std::env::var("ARKHE_STRIPE_SECRET_KEY")
                .map_err(|_| anyhow::anyhow!("ARKHE_STRIPE_SECRET_KEY is required"))?;
            let stripe_api_base = std::env::var("ARKHE_STRIPE_API_BASE").ok();
            let stripe_client = Arc::new(HttpStripeClient::new(
                stripe_secret_key,
                Some(stripe_config.stripe_account_id.clone()),
                stripe_api_base,
            )?);

            let allowed_redirect_origins: Vec<String> =
                std::env::var("ARKHE_BILLING_ALLOWED_ORIGINS")
                    .unwrap_or_else(|_| "https://verify.arkhe.cloud".into())
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();

            let (starter_price_id, pro_price_id, enterprise_price_id) =
                load_required_stripe_prices()?;
            let plans = commercial_plans(
                &stripe_config.currency,
                starter_price_id,
                pro_price_id,
                enterprise_price_id,
            );

            let ledger = Arc::new(BillingLedger::new());
            let metrics = Arc::new(BillingMetrics::default());
            let revocations = if oidc.is_some() || kms_keyring.is_some() || caller_auth.is_some() {
                Some(Arc::new(RevocationList::new()))
            } else {
                None
            };

            let broker: Option<Arc<dyn BillingEventBroker>> = match std::env::var("ARKHE_BROKER_URL")
            {
                Ok(url) if !url.trim().is_empty() => {
                    let nats = NatsJetStreamBroker::connect(url.trim()).await?;
                    tracing::info!(broker_url = %url.trim(), "connected to NATS JetStream broker");
                    Some(Arc::new(nats))
                }
                _ => None,
            };

            let sync_interval_secs: u64 = std::env::var("ARKHE_BILLING_SYNC_INTERVAL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(15);

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let worker = MeterSyncWorker::new(
                pool.clone(),
                ledger.clone(),
                stripe_config.clone(),
                stripe_client.clone(),
                metrics.clone(),
            );
            let consumer_handle = if let Some(b) = &broker {
                let consumer_group = std::env::var("ARKHE_BROKER_CONSUMER_GROUP")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_METER_CONSUMER_GROUP.to_string());
                let consumer = MeterEventConsumer::new(
                    Arc::clone(b),
                    pool.clone(),
                    ledger.clone(),
                    worker.clone(),
                    metrics.clone(),
                )
                .with_consumer_group(consumer_group);
                Some(consumer.spawn_background_loop(shutdown_rx.clone()))
            } else {
                None
            };
            let worker_handle = worker
                .spawn_background_loop(Duration::from_secs(sync_interval_secs.max(1)), shutdown_rx);

            let state = BillingAppState {
                pool,
                oidc,
                kms_keyring,
                caller_auth,
                revocations,
                rate_limiter,
                stripe_config,
                stripe_client,
                ledger,
                broker,
                plans,
                allowed_redirect_origins,
                metrics,
            };

            let telemetry = arkhe_billing_api::telemetry::init()
                .await
                .unwrap_or_else(|e| {
                    eprintln!("arkhe-billing-api telemetry init warning: {e}");
                    None
                });
            let listener = tokio::net::TcpListener::bind(&bind).await?;
            tracing::info!(%bind, sync_interval_secs, "billing control-plane listening");
            axum::serve(
                listener,
                arkhe_billing_api::telemetry::instrument_http(router(state)),
            )
            .with_graceful_shutdown(async move {
                let _ = tokio::signal::ctrl_c().await;
                let _ = shutdown_tx.send(true);
            })
            .await?;
            if let Some(h) = consumer_handle {
                let _ = h.await;
            }
            let _ = worker_handle.await;
            if let Some(guard) = telemetry {
                let _ = tokio::task::spawn_blocking(move || guard.shutdown()).await;
            }
        }
    }
    Ok(())
}
