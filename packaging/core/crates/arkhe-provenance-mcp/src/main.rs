mod cli_verify;

use arkhe_core::WorkloadIdentity;
use arkhe_flow::{read_json, sha256_hex, AnchorCheckpoint, AnchorInclusionProof, Receipt, Trust};
use arkhe_provenance_mcp::{
    connect_if_configured, fail_closed_parse_verdict, judge, parse_zkagent_input,
    runtime_client_from_env, serve_stdio_async, try_router_with, validate_canonical_wire_flags,
    verify_zkagent_bundle, verify_zkagent_wire_package, AppState, TenantRosters, VerifyRequest,
    ZkAgentInput, ZkAgentVerifyRequest, ZkAgentWireVerifyRequest, ZKAGENT_ENVELOPE_MAX_BYTES,
};
use arkhe_verify_core::mmr::InclusionProof as AkgMmrV2InclusionProof;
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
    /// Identidade criptográfica canônica de workload (`WorkloadIdentity`) em JSON
    /// (objeto JSON inline ou caminho para arquivo JSON).
    #[arg(long, value_name = "JSON")]
    workload_identity: Option<String>,
}

fn parse_workload_identity(raw: Option<String>) -> anyhow::Result<Option<WorkloadIdentity>> {
    match raw {
        Some(value) => {
            let trimmed = value.trim();
            let wi: WorkloadIdentity = if trimmed.starts_with('{') {
                serde_json::from_str(trimmed)
                    .map_err(|err| anyhow::anyhow!("workload_identity JSON inválido: {err}"))?
            } else {
                read_json(std::path::Path::new(trimmed))?
            };
            Ok(Some(wi))
        }
        None => Ok(None),
    }
}

#[derive(clap::Args)]
struct VerifyZkAgentArgs {
    /// Caminho para o pacote `.zkagent` (wire canônico `arkhe-zkagent/v1` com prefixo
    /// `ARKHE:ZKAGENT:v1` ou bundle JSON interno `arkhe-zkagent-bundle/v1`).
    #[arg(long, alias = "zkagent")]
    bundle: PathBuf,
    /// Caminho para o catálogo público `trust.json`.
    #[arg(long)]
    trust: PathBuf,
    /// Propósito esperado em `trust.json` (ex.: `gate0-lab`).
    #[arg(long)]
    expect_purpose: String,
    /// Raiz MMR de 32 bytes em hexadecimal fixada externamente pelo auditor.
    #[arg(long)]
    expect_mmr_root: Option<String>,
    /// Prova de inclusão `AKG-MMR-v2` externa fornecida pelo kit de auditoria.
    #[arg(long)]
    mmr_proof: Option<PathBuf>,
    /// Checkpoint de âncora configurado pelo auditor (`arkhe-anchor-checkpoint/v1`).
    #[arg(long)]
    anchor_checkpoint: Option<PathBuf>,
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
    /// Recibo de ação de agente para um veredito de invariante que o referencia.
    #[arg(long)]
    action: Option<PathBuf>,
    /// Veredito assinado de invariante oferecido para descarregar o axioma.
    #[arg(long)]
    invariant: Option<PathBuf>,
    /// Identificador de invariante exigido pelo auditor.
    #[arg(long)]
    expect_invariant: Option<String>,
    /// Versão exata de invariante exigida pelo auditor.
    #[arg(long)]
    expect_invariant_version: Option<String>,
    /// Identidade criptográfica canônica de workload (`WorkloadIdentity`) em JSON
    /// (objeto JSON inline ou caminho para arquivo JSON).
    #[arg(long, value_name = "JSON")]
    workload_identity: Option<String>,
}

fn read_zkagent_file_bounded(path: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;

    let file = std::fs::File::open(path)?;
    let max_read = (ZKAGENT_ENVELOPE_MAX_BYTES as u64).saturating_add(1);
    let mut raw = Vec::new();
    file.take(max_read).read_to_end(&mut raw)?;
    Ok(raw)
}

fn hash_of_file(path: Option<PathBuf>) -> anyhow::Result<Option<String>> {
    match path {
        Some(path) => Ok(Some(sha256_hex(&std::fs::read(path)?))),
        None => Ok(None),
    }
}

fn id_of_receipt(path: Option<PathBuf>) -> anyhow::Result<Option<String>> {
    match path {
        Some(path) => Ok(Some(read_json::<Receipt>(&path)?.id)),
        None => Ok(None),
    }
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
                workload_identity,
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
            let workload_identity = parse_workload_identity(workload_identity)?;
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
                receipt_envelope: None,
                receipt_envelope_mmr_proof: None,
                workload_identity,
            });
            println!("{}", serde_json::to_string_pretty(&verdict)?);
            std::process::exit(verdict.exit_code());
        }
        Command::VerifyZkAgent(args) => {
            let VerifyZkAgentArgs {
                bundle,
                trust,
                expect_purpose,
                expect_mmr_root,
                mmr_proof,
                anchor_checkpoint,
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
                workload_identity,
            } = *args;
            let raw_zkagent = read_zkagent_file_bounded(&bundle)?;
            let trust: Trust = read_json(&trust)?;
            let external_mmr_proof = match mmr_proof {
                Some(path) => Some(read_json::<AkgMmrV2InclusionProof>(&path)?),
                None => None,
            };
            let anchor_checkpoint = match anchor_checkpoint {
                Some(path) => Some(read_json::<AnchorCheckpoint>(&path)?),
                None => None,
            };
            let verdict = match parse_zkagent_input(&raw_zkagent) {
                Ok(ZkAgentInput::CanonicalWire(package)) => {
                    if let Err(reason) = validate_canonical_wire_flags(&[
                        ("--subject", subject.is_some()),
                        ("--policy", policy.is_some()),
                        ("--admission", admission.is_some()),
                        ("--commit", commit.is_some()),
                        ("--artifact", artifact.is_some()),
                        ("--model", model.is_some()),
                        ("--data", data.is_some()),
                        ("--pipeline", pipeline.is_some()),
                        ("--plan", plan.is_some()),
                        ("--output", output.is_some()),
                        ("--action", action.is_some()),
                        ("--invariant", invariant.is_some()),
                        ("--expect-invariant", expect_invariant.is_some()),
                        (
                            "--expect-invariant-version",
                            expect_invariant_version.is_some(),
                        ),
                        ("--workload-identity", workload_identity.is_some()),
                    ]) {
                        fail_closed_parse_verdict(reason)
                    } else {
                        verify_zkagent_wire_package(&ZkAgentWireVerifyRequest {
                            package: *package,
                            trust,
                            expect_purpose: Some(expect_purpose),
                            expect_mmr_root,
                            external_mmr_proof,
                            anchor_checkpoint,
                        })
                    }
                }
                Ok(ZkAgentInput::InternalBundle(bundle)) => {
                    let invariant = match invariant {
                        Some(path) => Some(read_json::<Receipt>(&path)?),
                        None => None,
                    };
                    let workload_identity = parse_workload_identity(workload_identity)?;
                    verify_zkagent_bundle(&ZkAgentVerifyRequest {
                        bundle: *bundle,
                        trust,
                        expect_purpose: Some(expect_purpose),
                        expect_mmr_root,
                        external_mmr_proof,
                        anchor_checkpoint,
                        subject_sha256: hash_of_file(subject)?,
                        policy_sha256: hash_of_file(policy)?,
                        admission_id: id_of_receipt(admission)?,
                        commit_id: id_of_receipt(commit)?,
                        artifact_sha256: hash_of_file(artifact)?,
                        model_sha256: hash_of_file(model)?,
                        data_sha256: hash_of_file(data)?,
                        pipeline_sha256: hash_of_file(pipeline)?,
                        plan_sha256: hash_of_file(plan)?,
                        output_sha256: hash_of_file(output)?,
                        action_id: id_of_receipt(action)?,
                        invariant,
                        expect_invariant,
                        expect_invariant_version,
                        workload_identity,
                    })
                }
                Err(reason) => fail_closed_parse_verdict(reason),
            };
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
                    let raw = std::fs::read(std::path::Path::new(path.trim())).map_err(|err| {
                        anyhow::anyhow!(
                            "FAIL_CLOSED: falha ao ler ARKHE_PRICING_BOOT_CONFIG '{}': {err}",
                            path.trim()
                        )
                    })?;
                    let parsed: arkhe_platform::PricingBootConfig = serde_json::from_slice(&raw)
                        .map_err(|err| {
                            anyhow::anyhow!(
                                "FAIL_CLOSED: ARKHE_PRICING_BOOT_CONFIG JSON inválido '{}': {err}",
                                path.trim()
                            )
                        })?;
                    Some(parsed)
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
            let app_router = try_router_with(app_state).map_err(|err| {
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
    use arkhe_core::{Digest32, WorkloadAttestationKind};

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
}
