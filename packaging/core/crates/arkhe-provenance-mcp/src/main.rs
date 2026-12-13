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
            let telemetry = arkhe_provenance_mcp::telemetry::init()
                .await
                .unwrap_or_else(|e| {
                    eprintln!("arkhe-provenance-mcp telemetry init warning: {e}");
                    None
                });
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
            let (entitlement_cache, meter_publisher) = match std::env::var("ARKHE_BROKER_URL") {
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
                        let hydrated = arkhe_provenance_mcp::cloud::hydrate_entitlement_cache_from_db(
                            pg,
                            &cache,
                            &roster_tenants,
                        )
                        .await;
                        tracing::info!(hydrated, "hydrated local entitlement cache from PostgreSQL");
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
                        let reconcile_secs: u64 = std::env::var("ARKHE_ENTITLEMENT_RECONCILE_SECS")
                            .ok()
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(60)
                            .max(5);
                        bg_handles.push(arkhe_provenance_mcp::cloud::spawn_entitlement_reconciler(
                            pg.clone(),
                            std::sync::Arc::clone(&cache),
                            roster_tenants,
                            std::time::Duration::from_secs(reconcile_secs),
                            shutdown_rx.clone(),
                        ));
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
                            let max_events: usize = std::env::var("ARKHE_BROKER_SPILL_MAX_EVENTS")
                                .ok()
                                .and_then(|v| v.parse().ok())
                                .unwrap_or(1000)
                                .max(1);
                            arkhe_platform::BrokerOutagePolicy::BoundedSpill { path, max_events }
                        }
                        _ => arkhe_platform::BrokerOutagePolicy::FailClosed,
                    };
                    let is_spill = matches!(
                        outage_policy,
                        arkhe_platform::BrokerOutagePolicy::BoundedSpill { .. }
                    );
                    let publisher = std::sync::Arc::new(arkhe_platform::MeterPublisher::new(
                        broker,
                        outage_policy,
                    ));
                    if is_spill {
                        bg_handles.push(arkhe_provenance_mcp::cloud::spawn_spill_drainer(
                            std::sync::Arc::clone(&publisher),
                            std::time::Duration::from_secs(10),
                            shutdown_rx.clone(),
                        ));
                    }
                    (Some(cache), Some(publisher))
                }
                _ => (None, None),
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
            let listener = tokio::net::TcpListener::bind(&bind).await?;
            tracing::info!(%bind, postgres, seats, auth, rosters, "verification endpoint listening");
            let app = arkhe_provenance_mcp::telemetry::instrument_http(router_with(AppState {
                pool,
                platform,
                caller_auth,
                tenant_rosters,
                wormgraph: std::sync::Arc::new(arkhe_wormgraph::WormGraph::new()),
                cloud: arkhe_provenance_mcp::CloudState {
                    oidc,
                    kms_keyring,
                    revocations,
                    rate_limiter,
                    entitlement_cache,
                    meter_publisher,
                    metrics: std::sync::Arc::new(arkhe_provenance_mcp::MetricsRegistry::default()),
                },
            }));
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = tokio::signal::ctrl_c().await;
                    let _ = shutdown_tx.send(true);
                })
                .await?;
            for handle in bg_handles {
                let _ = handle.await;
            }
            if let Some(guard) = telemetry {
                let _ = tokio::task::spawn_blocking(move || guard.shutdown()).await;
            }
        }
        Command::Mcp => serve_stdio()?,
    }
    Ok(())
}
