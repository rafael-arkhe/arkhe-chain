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
use std::path::PathBuf;
use std::sync::Arc;

use arkhe_core::formal_proof::PaymentPolicy;
use arkhe_runtime::capability_broker_daemon::{
    enforce_l1_uid_separation, BrokerAdminRequest, BrokerDaemonState, HostPaymentChannelConfig,
    HostPaymentExecutor, HostPaymentPolicyResolver, DEFAULT_SANDBOX_AGENT_UID,
};
use arkhe_runtime::portable_wer::{HttpKmsBackend, KmsHsmSigner, WerSigner};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum JournalBackend {
    Postgres,
    Sqlite,
}

#[derive(Parser)]
#[command(
    name = "arkhe-capability-broker",
    about = "Isolated host CapabilityBroker daemon (DEPRECATED: prefer arkhe-broker-daemon for unified PostgreSQL queue, KMS signing, and crash reconciliation)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the host capability broker daemon (always starts fail-closed with global kill switch engaged).
    Serve {
        /// Durable dispatch journal backend (`postgres` default; `sqlite` deprecated).
        #[arg(long, value_enum, default_value_t = JournalBackend::Postgres)]
        journal_backend: JournalBackend,
        /// Path to the durable SQLite WAL journal database file (required only when `--journal-backend sqlite` is selected).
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
        /// External KMS/HSM signing endpoint URL (falls back to ARKHE_BROKER_KMS_URL).
        #[arg(long)]
        kms_url: Option<String>,
        /// Non-exportable KMS/HSM key handle ID (falls back to ARKHE_BROKER_KMS_KEY_ID).
        #[arg(long)]
        kms_key_id: Option<String>,
        /// Pinned 32-byte Ed25519 KMS public key hex (falls back to ARKHE_BROKER_KMS_PUBLIC_KEY_HEX).
        #[arg(long)]
        kms_public_key_hex: Option<String>,
        /// Optional env var holding the KMS bearer token (falls back to ARKHE_BROKER_KMS_TOKEN_ENV).
        #[arg(long)]
        kms_token_env: Option<String>,
        /// Sandboxed agent OS UID that the broker must refuse to run as (L1 UID isolation).
        #[arg(long, default_value_t = DEFAULT_SANDBOX_AGENT_UID)]
        agent_uid: u32,
        /// Allowed admin peer UID(s) for SO_PEERCRED authentication (defaults to broker EUID).
        #[arg(long)]
        allowed_admin_uid: Vec<u32>,
        /// Allowed worker module ID(s) for payment evidence authorization.
        #[arg(long, default_value = "ap2-payment-worker")]
        allowed_module: Vec<String>,
    },
    /// Control the live broker kill switch over the restricted admin Unix domain socket.
    Admin {
        /// Path to the restricted admin Unix domain socket.
        #[arg(long)]
        socket: PathBuf,
        #[command(subcommand)]
        action: AdminAction,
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

fn build_kms_receipt_signer(
    kms_url: Option<String>,
    kms_key_id: Option<String>,
    kms_public_key_hex: Option<String>,
    kms_token_env: Option<String>,
) -> Result<Arc<dyn WerSigner>, String> {
    let endpoint_url = kms_url
        .or_else(|| std::env::var("ARKHE_BROKER_KMS_URL").ok())
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            "FAIL_CLOSED: KMS/HSM signer endpoint is required (--kms-url or ARKHE_BROKER_KMS_URL)"
                .to_owned()
        })?;
    let key_id = kms_key_id
        .or_else(|| std::env::var("ARKHE_BROKER_KMS_KEY_ID").ok())
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            "FAIL_CLOSED: KMS/HSM key_id is required (--kms-key-id or ARKHE_BROKER_KMS_KEY_ID)"
                .to_owned()
        })?;
    let public_key_hex = kms_public_key_hex
        .or_else(|| std::env::var("ARKHE_BROKER_KMS_PUBLIC_KEY_HEX").ok())
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            "FAIL_CLOSED: KMS/HSM public_key_hex is required (--kms-public-key-hex or ARKHE_BROKER_KMS_PUBLIC_KEY_HEX)"
                .to_owned()
        })?;
    let bearer_token_env = kms_token_env
        .or_else(|| std::env::var("ARKHE_BROKER_KMS_TOKEN_ENV").ok())
        .filter(|v| !v.trim().is_empty());

    let pk_bytes = hex::decode(public_key_hex.trim())
        .map_err(|e| format!("FAIL_CLOSED: invalid KMS public_key_hex: {e}"))?;
    let pk: [u8; 32] = pk_bytes.try_into().map_err(|_| {
        "FAIL_CLOSED: KMS public_key_hex must be 32 bytes (64 hex chars)".to_owned()
    })?;
    let backend = Arc::new(HttpKmsBackend::new(endpoint_url, bearer_token_env)?);
    let signer = KmsHsmSigner::new(key_id, pk, backend)?;
    Ok(Arc::new(signer))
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
    kms_url: Option<String>,
    kms_key_id: Option<String>,
    kms_public_key_hex: Option<String>,
    kms_token_env: Option<String>,
    agent_uid: u32,
    mut allowed_admin_uids: Vec<u32>,
    allowed_modules: Vec<String>,
) -> Result<(), String> {
    use arkhe_runtime::capability_broker_daemon::unix_sockets::{
        bind_restricted_socket, serve_admin_listener, serve_dispatch_listener,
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

    eprintln!(
        "AVISO: arkhe-capability-broker está obsoleto; migre para arkhe-broker-daemon para fila PostgreSQL unificada (broker_daemon_dispatches), assinatura KMS e reconciliação automática."
    );
    let receipt_signer =
        build_kms_receipt_signer(kms_url, kms_key_id, kms_public_key_hex, kms_token_env)?;
    let executor = HostPaymentExecutor::new_with_signer(channels, receipt_signer)?;
    let receipt_vk_hex = hex::encode(executor.receipt_verifying_key_bytes());
    let resolver = HostPaymentPolicyResolver {
        payment_policy: policy,
        allowed_modules,
    };

    let state = match journal_backend {
        JournalBackend::Sqlite => {
            eprintln!(
                "AVISO: --journal-backend sqlite está obsoleto para produção; utilize --journal-backend postgres ou migre para arkhe-broker-daemon."
            );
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
    _kms_url: Option<String>,
    _kms_key_id: Option<String>,
    _kms_public_key_hex: Option<String>,
    _kms_token_env: Option<String>,
    _agent_uid: u32,
    _allowed_admin_uids: Vec<u32>,
    _allowed_modules: Vec<String>,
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
            kms_url,
            kms_key_id,
            kms_public_key_hex,
            kms_token_env,
            agent_uid,
            allowed_admin_uid,
            allowed_module,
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
                kms_url,
                kms_key_id,
                kms_public_key_hex,
                kms_token_env,
                agent_uid,
                allowed_admin_uid,
                allowed_module,
            )
            .await
        }
        Commands::Admin { socket, action } => run_admin(socket, action).await,
    };
    if let Err(err) = result {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
