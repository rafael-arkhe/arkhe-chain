//! Standalone isolated host `arkhe-capability-broker` daemon and admin CLI.
//!
//! Usage:
//!   arkhe-capability-broker serve \
//!       --db /var/lib/arkhe-broker/journal.sqlite \
//!       --admin-socket /run/arkhe-broker/admin.sock \
//!       --dispatch-socket /run/arkhe-broker/dispatch.sock \
//!       --channels-config /etc/arkhe-broker/channels.json \
//!       --payment-policy /etc/arkhe-broker/payment-policy.json
//!
//!   arkhe-capability-broker admin --socket /run/arkhe-broker/admin.sock status
//!   arkhe-capability-broker admin --socket /run/arkhe-broker/admin.sock disengage --reason "operator-ready"
//!   arkhe-capability-broker admin --socket /run/arkhe-broker/admin.sock engage --reason "incident-halt"

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arkhe_core::formal_proof::PaymentPolicy;
use arkhe_runtime::canonical_submission::{
    CanonicalPipelineClient, CanonicalRuntimeSubmissionConfig,
};
use arkhe_runtime::capability_broker_daemon::{
    enforce_l1_uid_separation, BrokerAdminRequest, BrokerDaemonState, HostPaymentChannelConfig,
    HostPaymentExecutor, HostPaymentPolicyResolver, DEFAULT_SANDBOX_AGENT_UID,
};
use arkhe_runtime::key_custody::load_signing_key_file;
use clap::{Parser, Subcommand, ValueEnum};
use ed25519_dalek::SigningKey;
use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum JournalBackend {
    Sqlite,
    Postgres,
}

#[derive(Parser)]
#[command(
    name = "arkhe-capability-broker",
    about = "Isolated host CapabilityBroker daemon with pluggable SQLite/PostgreSQL journal and SO_PEERCRED admin kill switch"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the host capability broker daemon (always starts fail-closed with global kill switch engaged).
    Serve {
        /// Durable dispatch journal backend (`sqlite` or `postgres`).
        #[arg(long, value_enum, default_value_t = JournalBackend::Sqlite)]
        journal_backend: JournalBackend,
        /// Path to the durable SQLite WAL journal database file (required for `--journal-backend sqlite`).
        #[arg(long)]
        db: Option<PathBuf>,
        /// PostgreSQL connection URL (required for `--journal-backend postgres`; falls back to DATABASE_URL).
        #[arg(long)]
        database_url: Option<String>,
        /// Tenant identifier for PostgreSQL RLS isolation (required for `--journal-backend postgres`; falls back to ARKHE_TENANT_ID).
        #[arg(long)]
        tenant_id: Option<String>,
        /// Path to the restricted admin Unix domain socket (chmod 0600, SO_PEERCRED).
        #[arg(long)]
        admin_socket: PathBuf,
        /// Path to the agent dispatch Unix domain socket.
        #[arg(long)]
        dispatch_socket: PathBuf,
        /// Path to host-only payment channel configuration JSON.
        #[arg(long)]
        channels_config: PathBuf,
        /// Path to host-pinned AP2 PaymentPolicy JSON.
        #[arg(long)]
        payment_policy: PathBuf,
        /// Path to 32-byte hex Ed25519 broker receipt signing key file (owner-only 0600; or ARKHE_BROKER_RECEIPT_KEY_PATH).
        #[arg(long)]
        signing_key: Option<PathBuf>,
        /// Optional directory containing `broker-receipt.key.hex` (owner-only 0600; never auto-generates keys).
        #[arg(long)]
        keys_dir: Option<PathBuf>,
        /// Sandboxed agent OS UID that the broker must refuse to run as (L1 UID isolation).
        #[arg(long, default_value_t = DEFAULT_SANDBOX_AGENT_UID)]
        agent_uid: u32,
        /// Allowed admin peer UID(s) for SO_PEERCRED authentication (defaults to broker EUID).
        #[arg(long)]
        allowed_admin_uid: Vec<u32>,
        /// Allowed worker module ID(s) for payment evidence authorization.
        #[arg(long, default_value = "ap2-payment-worker")]
        allowed_module: Vec<String>,
        /// URL base do `arkhe-runtime` canônico para submissão de ações protegidas (ou ARKHE_RUNTIME_URL).
        #[arg(long)]
        runtime_url: Option<String>,
        /// Bearer token opcional para o `arkhe-runtime` canônico (ou ARKHE_RUNTIME_TOKEN).
        #[arg(long)]
        runtime_token: Option<String>,
    },
    /// Control the live broker kill switch over the restricted admin Unix domain socket.
    Admin {
        /// Path to the restricted admin Unix domain socket.
        #[arg(long)]
        socket: PathBuf,
        #[command(subcommand)]
        action: AdminAction,
    },
    /// Submete uma ação protegida do broker ao pipeline canônico `POST /v1/work` via `arkhe-runtime-client`.
    SubmitAction {
        /// URL base do `arkhe-runtime` canônico (ou ARKHE_RUNTIME_URL).
        #[arg(long)]
        runtime_url: Option<String>,
        /// Bearer token opcional (ou ARKHE_RUNTIME_TOKEN).
        #[arg(long)]
        runtime_token: Option<String>,
        /// Capacidade alvo (ex.: `payment`, `broker`, `tool`).
        #[arg(long, default_value = "payment")]
        capability: String,
        /// Resumo determinístico da ação protegida.
        #[arg(long)]
        summary: String,
        /// Âncora de confiança opcional (ex.: digest do recibo ou política).
        #[arg(long)]
        trust_anchor: Option<String>,
        /// Identificador do ator solicitante.
        #[arg(long, default_value = "arkhe-capability-broker")]
        actor: String,
    },
}

#[derive(Subcommand)]
enum AdminAction {
    /// Query current global kill-switch state.
    Status,
    /// Engage the global kill switch immediately (halts all dispatches).
    Engage {
        #[arg(long)]
        reason: String,
    },
    /// Disengage the global kill switch to permit guarded dispatches.
    Disengage {
        #[arg(long)]
        reason: String,
    },
    /// Read the append-only kill-switch audit log.
    Audit,
}

fn resolve_receipt_key_path(
    signing_key: Option<&Path>,
    keys_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(path) = signing_key {
        return Ok(path.to_path_buf());
    }
    if let Ok(path) = std::env::var("ARKHE_BROKER_RECEIPT_KEY_PATH") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Some(dir) = keys_dir {
        return Ok(dir.join("broker-receipt.key.hex"));
    }
    Err(
        "broker receipt signing key file is required (--signing-key, ARKHE_BROKER_RECEIPT_KEY_PATH, or --keys-dir containing 0600 broker-receipt.key.hex)"
            .into(),
    )
}

fn load_receipt_key(
    signing_key: Option<&Path>,
    keys_dir: Option<&Path>,
) -> Result<SigningKey, String> {
    let path = resolve_receipt_key_path(signing_key, keys_dir)?;
    load_signing_key_file(&path, "broker-receipt.key.hex")
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn run_serve(
    journal_backend: JournalBackend,
    db: Option<PathBuf>,
    database_url: Option<String>,
    tenant_id: Option<String>,
    admin_socket: PathBuf,
    dispatch_socket: PathBuf,
    channels_config: PathBuf,
    payment_policy: PathBuf,
    signing_key: Option<PathBuf>,
    keys_dir: Option<PathBuf>,
    agent_uid: u32,
    mut allowed_admin_uids: Vec<u32>,
    allowed_modules: Vec<String>,
    runtime_url: Option<String>,
    runtime_token: Option<String>,
) -> Result<(), String> {
    use arkhe_runtime::capability_broker_daemon::unix_sockets::{
        bind_restricted_socket, serve_admin_listener, serve_dispatch_listener,
    };

    let canonical_runtime_url = if let Some(cfg) = CanonicalRuntimeSubmissionConfig::from_cli_or_env(
        runtime_url,
        runtime_token,
        "arkhe-capability-broker",
    ) {
        let _client = cfg
            .build_client()
            .map_err(|e| format!("configuração inválida de arkhe-runtime-client: {e}"))?;
        Some(cfg.runtime_url)
    } else {
        None
    };

    let _telemetry = arkhe_runtime::telemetry::init("arkhe-capability-broker")
        .await
        .unwrap_or(None);
    let broker_euid = enforce_l1_uid_separation(agent_uid)?;
    if allowed_admin_uids.is_empty() {
        allowed_admin_uids.push(broker_euid);
    }

    let channels_raw = fs::read_to_string(&channels_config).map_err(|e| {
        format!(
            "failed reading channels config {}: {e}",
            channels_config.display()
        )
    })?;
    let channels: HostPaymentChannelConfig = serde_json::from_str(&channels_raw)
        .map_err(|e| format!("invalid HostPaymentChannelConfig JSON: {e}"))?;

    let policy_raw = fs::read_to_string(&payment_policy).map_err(|e| {
        format!(
            "failed reading payment policy {}: {e}",
            payment_policy.display()
        )
    })?;
    let policy: PaymentPolicy = serde_json::from_str(&policy_raw)
        .map_err(|e| format!("invalid PaymentPolicy JSON: {e}"))?;

    let receipt_signer = load_receipt_key(signing_key.as_deref(), keys_dir.as_deref())?;
    let executor = HostPaymentExecutor::new(channels, receipt_signer)?;
    let receipt_vk_hex = hex::encode(executor.receipt_verifying_key_bytes());
    let resolver = HostPaymentPolicyResolver {
        payment_policy: policy,
        allowed_modules,
    };

    let state = match journal_backend {
        JournalBackend::Sqlite => {
            let db_path = db.ok_or("--db is required when --journal-backend sqlite is selected")?;
            if let Some(parent) = db_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("failed creating db dir {}: {e}", parent.display()))?;
                }
            }
            Arc::new(BrokerDaemonState::open_halted(
                &db_path,
                resolver,
                executor,
                allowed_admin_uids.clone(),
            )?)
        }
        JournalBackend::Postgres => {
            let url = database_url
                .or_else(|| std::env::var("DATABASE_URL").ok())
                .filter(|v| !v.trim().is_empty())
                .ok_or("--database-url or DATABASE_URL is required when --journal-backend postgres is selected")?;
            let tenant = tenant_id
                .or_else(|| std::env::var("ARKHE_TENANT_ID").ok())
                .filter(|v| !v.trim().is_empty())
                .ok_or("--tenant-id or ARKHE_TENANT_ID is required when --journal-backend postgres is selected")?;
            Arc::new(
                BrokerDaemonState::open_postgres_halted(
                    &url,
                    &tenant,
                    resolver,
                    executor,
                    allowed_admin_uids.clone(),
                )
                .await?,
            )
        }
    };
    let initial_ks = state.broker.journal().global_kill_switch_state().await?;

    let admin_listener = bind_restricted_socket(&admin_socket, 0o600)?;
    let dispatch_listener = bind_restricted_socket(&dispatch_socket, 0o660)?;

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "listening",
            "brokerEuid": broker_euid,
            "isolatedFromAgentUid": agent_uid,
            "allowedAdminUids": allowed_admin_uids,
            "journalBackend": state.backend_description,
            "adminSocket": admin_socket.display().to_string(),
            "dispatchSocket": dispatch_socket.display().to_string(),
            "receiptPublicKeyHex": receipt_vk_hex,
            "initialKillSwitch": initial_ks,
            "canonicalRuntimeUrl": canonical_runtime_url,
        }))
        .unwrap()
    );

    let admin_task = tokio::spawn(serve_admin_listener(admin_listener, Arc::clone(&state)));
    let dispatch_task = tokio::spawn(serve_dispatch_listener(dispatch_listener, state));

    shutdown_signal().await;
    admin_task.abort();
    dispatch_task.abort();
    let _ = fs::remove_file(&admin_socket);
    let _ = fs::remove_file(&dispatch_socket);
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
async fn run_serve(
    _journal_backend: JournalBackend,
    _db: Option<PathBuf>,
    _database_url: Option<String>,
    _tenant_id: Option<String>,
    _admin_socket: PathBuf,
    _dispatch_socket: PathBuf,
    _channels_config: PathBuf,
    _payment_policy: PathBuf,
    _signing_key: Option<PathBuf>,
    _keys_dir: Option<PathBuf>,
    _agent_uid: u32,
    _allowed_admin_uids: Vec<u32>,
    _allowed_modules: Vec<String>,
    _runtime_url: Option<String>,
    _runtime_token: Option<String>,
) -> Result<(), String> {
    Err("arkhe-capability-broker Unix domain socket daemon requires a Unix/Linux host".into())
}

#[cfg(unix)]
async fn run_admin(socket: PathBuf, action: AdminAction) -> Result<(), String> {
    use arkhe_runtime::capability_broker_daemon::unix_sockets::send_admin_command;
    let req = match action {
        AdminAction::Status => BrokerAdminRequest::Status,
        AdminAction::Engage { reason } => BrokerAdminRequest::Engage { reason },
        AdminAction::Disengage { reason } => BrokerAdminRequest::Disengage { reason },
        AdminAction::Audit => BrokerAdminRequest::Audit,
    };
    let resp = send_admin_command(&socket, &req).await?;
    println!("{}", serde_json::to_string_pretty(&resp).unwrap());
    if resp.ok {
        Ok(())
    } else {
        Err(resp
            .error
            .unwrap_or_else(|| "admin command rejected".into()))
    }
}

#[cfg(not(unix))]
async fn run_admin(_socket: PathBuf, _action: AdminAction) -> Result<(), String> {
    Err("arkhe-capability-broker admin Unix socket requires a Unix/Linux host".into())
}

async fn run_submit_action(
    runtime_url: Option<String>,
    runtime_token: Option<String>,
    capability: String,
    summary: String,
    trust_anchor: Option<String>,
    actor: String,
) -> Result<(), String> {
    let cfg = CanonicalRuntimeSubmissionConfig::from_cli_or_env(runtime_url, runtime_token, &actor)
        .ok_or_else(|| "--runtime-url ou ARKHE_RUNTIME_URL é obrigatório".to_string())?;
    let client = CanonicalPipelineClient::new(cfg.runtime_url, cfg.runtime_token, actor)
        .map_err(|e| format!("falha ao inicializar arkhe-runtime-client: {e}"))?;
    let resp = client
        .submit_protected_action(&capability, &summary, trust_anchor.as_deref())
        .await
        .map_err(|e| format!("falha ao submeter ação ao pipeline canônico: {e}"))?;
    println!("{}", serde_json::to_string_pretty(&resp).unwrap());
    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Serve {
            journal_backend,
            db,
            database_url,
            tenant_id,
            admin_socket,
            dispatch_socket,
            channels_config,
            payment_policy,
            signing_key,
            keys_dir,
            agent_uid,
            allowed_admin_uid,
            allowed_module,
            runtime_url,
            runtime_token,
        } => {
            run_serve(
                journal_backend,
                db,
                database_url,
                tenant_id,
                admin_socket,
                dispatch_socket,
                channels_config,
                payment_policy,
                signing_key,
                keys_dir,
                agent_uid,
                allowed_admin_uid,
                allowed_module,
                runtime_url,
                runtime_token,
            )
            .await
        }
        Commands::Admin { socket, action } => run_admin(socket, action).await,
        Commands::SubmitAction {
            runtime_url,
            runtime_token,
            capability,
            summary,
            trust_anchor,
            actor,
        } => {
            run_submit_action(
                runtime_url,
                runtime_token,
                capability,
                summary,
                trust_anchor,
                actor,
            )
            .await
        }
    };
    if let Err(err) = result {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
