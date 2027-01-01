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
use arkhe_runtime::{
    canonical_submission::{
        CanonicalPipelineClient, CanonicalRuntimeSubmissionConfig, ProtectedActionEnvelopeInputs,
    },
    capability_broker_daemon::{
        enforce_l1_uid_separation, BrokerAdminRequest, BrokerDaemonState, HostPaymentChannelConfig,
        HostPaymentExecutor, HostPaymentPolicyResolver, DEFAULT_SANDBOX_AGENT_UID,
    },
    portable_wer::{HttpKmsBackend, KmsHsmSigner, WerSigner},
};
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
#[allow(clippy::large_enum_variant)]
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
        /// External KMS/HSM HTTP signing endpoint URL (falls back to ARKHE_BROKER_KMS_URL or ARKHE_KMS_URL).
        #[arg(long)]
        kms_url: Option<String>,
        /// Non-exportable KMS/HSM key handle ID for receipt signing (falls back to ARKHE_BROKER_KMS_KEY_ID or ARKHE_KMS_KEY_ID).
        #[arg(long)]
        kms_key_id: Option<String>,
        /// Pinned 32-byte hex Ed25519 public key for the KMS receipt signing key (falls back to ARKHE_BROKER_KMS_PUBLIC_KEY_HEX or ARKHE_KMS_PUBLIC_KEY_HEX).
        #[arg(long)]
        kms_public_key_hex: Option<String>,
        /// Optional environment variable name holding the bearer token for the KMS endpoint (falls back to ARKHE_BROKER_KMS_TOKEN_ENV or ARKHE_KMS_TOKEN_ENV).
        #[arg(long)]
        kms_token_env: Option<String>,
        /// Sandboxed agent OS UID that the broker must refuse to run as (L1 UID isolation).
        #[arg(long, default_value_t = DEFAULT_SANDBOX_AGENT_UID)]
        agent_uid: u32,
        /// Allowed admin peer UID(s) for SO_PEERCRED authentication (defaults to broker EUID).
        #[arg(long)]
        allowed_admin_uid: Vec<u32>,
        /// Allowlist explícita de UID(s) autorizados via SO_PEERCRED no socket dispatch (obrigatório; falha fechado se vazio).
        #[arg(long)]
        allowed_dispatch_uid: Vec<u32>,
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
        /// Rótulo epistêmico `τ` não auto-autorizante (ou ARKHE_TAU_EPISTEMIC_LABEL).
        #[arg(long)]
        tau_epistemic_label: Option<String>,
        /// Identificador lexical P9 do manifesto do adaptador (ou ARKHE_ADAPTER_MANIFEST_ID).
        #[arg(long)]
        adapter_manifest_id: Option<String>,
        /// Caminho para arquivo JSON com `AgiProtocolDispatchEnvelope` (`P9->P8->P7-HLC->P6`) (ou ARKHE_AGI_PROTOCOL_ENVELOPE_PATH).
        #[arg(long)]
        agi_protocol_envelope: Option<PathBuf>,
        /// Caminho opcional para arquivo JSON de `TelemetryInput` (omitido por padrão, sem telemetria sintética).
        #[arg(long)]
        telemetry_json: Option<PathBuf>,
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

fn resolve_opt_or_envs(flag: Option<String>, env_vars: &[&str]) -> Option<String> {
    flag.or_else(|| {
        env_vars.iter().find_map(|var| {
            std::env::var(var)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        })
    })
    .map(|v| v.trim().to_owned())
    .filter(|v| !v.is_empty())
}

fn build_kms_receipt_signer(
    kms_url: Option<String>,
    kms_key_id: Option<String>,
    kms_public_key_hex: Option<String>,
    kms_token_env: Option<String>,
) -> Result<Arc<dyn WerSigner>, String> {
    let url = resolve_opt_or_envs(kms_url, &["ARKHE_BROKER_KMS_URL", "ARKHE_KMS_URL"]).ok_or_else(
        || {
            "FAIL_CLOSED: KMS/HSM signer endpoint is required (--kms-url, ARKHE_BROKER_KMS_URL, or ARKHE_KMS_URL; local plaintext signing keys are refused)"
                .to_owned()
        },
    )?;
    let key_id = resolve_opt_or_envs(kms_key_id, &["ARKHE_BROKER_KMS_KEY_ID", "ARKHE_KMS_KEY_ID"])
        .ok_or_else(|| {
            "FAIL_CLOSED: KMS/HSM key_id is required (--kms-key-id, ARKHE_BROKER_KMS_KEY_ID, or ARKHE_KMS_KEY_ID)"
                .to_owned()
        })?;
    let public_key_hex = resolve_opt_or_envs(
        kms_public_key_hex,
        &["ARKHE_BROKER_KMS_PUBLIC_KEY_HEX", "ARKHE_KMS_PUBLIC_KEY_HEX"],
    )
    .ok_or_else(|| {
        "FAIL_CLOSED: KMS/HSM public_key_hex is required (--kms-public-key-hex, ARKHE_BROKER_KMS_PUBLIC_KEY_HEX, or ARKHE_KMS_PUBLIC_KEY_HEX)"
            .to_owned()
    })?;
    let token_env = resolve_opt_or_envs(
        kms_token_env,
        &["ARKHE_BROKER_KMS_TOKEN_ENV", "ARKHE_KMS_TOKEN_ENV"],
    );

    let pubkey_bytes = hex::decode(&public_key_hex)
        .map_err(|e| format!("FAIL_CLOSED: invalid --kms-public-key-hex: {e}"))?;
    let pubkey: [u8; 32] = pubkey_bytes.try_into().map_err(|_| {
        "FAIL_CLOSED: --kms-public-key-hex must decode to exactly 32 bytes".to_owned()
    })?;

    let backend = HttpKmsBackend::new(url, token_env)?;
    let signer = KmsHsmSigner::new(key_id, pubkey, Arc::new(backend))?;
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
    allowed_dispatch_uids: Vec<u32>,
    allowed_modules: Vec<String>,
    runtime_url: Option<String>,
    runtime_token: Option<String>,
) -> Result<(), String> {
    use arkhe_runtime::capability_broker_daemon::unix_sockets::{
        bind_admin_listener, bind_dispatch_listener, serve_admin_listener, serve_dispatch_listener,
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
    if allowed_dispatch_uids.is_empty() {
        return Err(
            "FAIL_CLOSED: --allowed-dispatch-uid é obrigatório e não pode estar vazio".into(),
        );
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
            Arc::new(
                BrokerDaemonState::open_halted_async(
                    &db_path,
                    resolver,
                    executor,
                    allowed_admin_uids.clone(),
                )
                .await?
                .with_allowed_dispatch_uids(allowed_dispatch_uids.clone())?,
            )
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
                .await?
                .with_allowed_dispatch_uids(allowed_dispatch_uids.clone())?,
            )
        }
    };
    let initial_ks = state.broker.journal().global_kill_switch_state().await?;

    let admin_listener = bind_admin_listener(&admin_socket, &state)?;
    let dispatch_listener = bind_dispatch_listener(&dispatch_socket, &state)?;

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "listening",
            "brokerEuid": broker_euid,
            "isolatedFromAgentUid": agent_uid,
            "allowedAdminUids": allowed_admin_uids,
            "allowedDispatchUids": allowed_dispatch_uids,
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
    let dispatch_task = tokio::spawn(serve_dispatch_listener(
        dispatch_listener,
        Arc::clone(&state),
    ));

    shutdown_signal().await;
    admin_task.abort();
    dispatch_task.abort();
    state.shutdown().await;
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
    _allowed_dispatch_uids: Vec<u32>,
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

#[allow(clippy::too_many_arguments)]
async fn run_submit_action(
    runtime_url: Option<String>,
    runtime_token: Option<String>,
    capability: String,
    summary: String,
    trust_anchor: Option<String>,
    actor: String,
    tau_epistemic_label: Option<String>,
    adapter_manifest_id: Option<String>,
    agi_protocol_envelope: Option<PathBuf>,
    telemetry_json: Option<PathBuf>,
) -> Result<(), String> {
    let cfg = CanonicalRuntimeSubmissionConfig::from_cli_or_env(runtime_url, runtime_token, &actor)
        .ok_or_else(|| "--runtime-url ou ARKHE_RUNTIME_URL é obrigatório".to_string())?;
    let protected_inputs = ProtectedActionEnvelopeInputs::from_cli_or_env(
        tau_epistemic_label,
        adapter_manifest_id,
        agi_protocol_envelope,
        telemetry_json,
    )?;
    let client = CanonicalPipelineClient::new(cfg.runtime_url, cfg.runtime_token, actor)
        .map_err(|e| format!("falha ao inicializar arkhe-runtime-client: {e}"))?;
    let resp = client
        .submit_protected_action(
            &capability,
            &summary,
            trust_anchor.as_deref(),
            protected_inputs.tau_epistemic_label,
            &protected_inputs.adapter_manifest_id,
            protected_inputs.agi_protocol_envelope,
            protected_inputs.telemetry,
        )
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
            kms_url,
            kms_key_id,
            kms_public_key_hex,
            kms_token_env,
            agent_uid,
            allowed_admin_uid,
            allowed_dispatch_uid,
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
                kms_url,
                kms_key_id,
                kms_public_key_hex,
                kms_token_env,
                agent_uid,
                allowed_admin_uid,
                allowed_dispatch_uid,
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
            tau_epistemic_label,
            adapter_manifest_id,
            agi_protocol_envelope,
            telemetry_json,
        } => {
            run_submit_action(
                runtime_url,
                runtime_token,
                capability,
                summary,
                trust_anchor,
                actor,
                tau_epistemic_label,
                adapter_manifest_id,
                agi_protocol_envelope,
                telemetry_json,
            )
            .await
        }
    };
    if let Err(err) = result {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_runtime::capability_broker_daemon::HostPaymentChannel;
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeMap;

    #[test]
    fn serve_defaults_to_postgres_and_accepts_kms_flags() {
        let cli = Cli::try_parse_from([
            "arkhe-capability-broker",
            "serve",
            "--admin-socket",
            "/tmp/admin.sock",
            "--dispatch-socket",
            "/tmp/dispatch.sock",
            "--channels-config",
            "/tmp/channels.json",
            "--payment-policy",
            "/tmp/policy.json",
            "--kms-url",
            "https://kms.example.internal/v1/sign",
            "--kms-key-id",
            "broker-receipt-prod",
            "--kms-public-key-hex",
            &hex::encode(
                SigningKey::from_bytes(&[7u8; 32])
                    .verifying_key()
                    .to_bytes(),
            ),
            "--kms-token-env",
            "ARKHE_KMS_BEARER_TOKEN",
        ])
        .expect("serve CLI with KMS flags must parse");

        match cli.command {
            Commands::Serve {
                journal_backend,
                kms_url,
                kms_key_id,
                kms_public_key_hex,
                kms_token_env,
                ..
            } => {
                assert_eq!(journal_backend, JournalBackend::Postgres);
                assert_eq!(
                    kms_url.as_deref(),
                    Some("https://kms.example.internal/v1/sign")
                );
                assert_eq!(kms_key_id.as_deref(), Some("broker-receipt-prod"));
                assert!(kms_public_key_hex.is_some());
                assert_eq!(kms_token_env.as_deref(), Some("ARKHE_KMS_BEARER_TOKEN"));
            }
            Commands::Admin { .. } | Commands::SubmitAction { .. } => {
                panic!("expected Serve command")
            }
        }
    }

    #[test]
    fn serve_allows_explicit_sqlite_opt_in() {
        let cli = Cli::try_parse_from([
            "arkhe-capability-broker",
            "serve",
            "--journal-backend",
            "sqlite",
            "--db",
            "/tmp/journal.sqlite",
            "--admin-socket",
            "/tmp/admin.sock",
            "--dispatch-socket",
            "/tmp/dispatch.sock",
            "--channels-config",
            "/tmp/channels.json",
            "--payment-policy",
            "/tmp/policy.json",
        ])
        .expect("explicit sqlite opt-in must parse");

        match cli.command {
            Commands::Serve {
                journal_backend,
                db,
                ..
            } => {
                assert_eq!(journal_backend, JournalBackend::Sqlite);
                assert_eq!(db, Some(PathBuf::from("/tmp/journal.sqlite")));
            }
            Commands::Admin { .. } | Commands::SubmitAction { .. } => {
                panic!("expected Serve command")
            }
        }
    }

    #[test]
    fn kms_receipt_signer_fails_closed_without_config_and_initializes_host_executor() {
        assert!(build_kms_receipt_signer(None, None, None, None).is_err());

        let pubkey_bytes = SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        let signer = build_kms_receipt_signer(
            Some("https://kms.example.internal/v1/sign".into()),
            Some("broker-receipt-key-1".into()),
            Some(hex::encode(pubkey_bytes)),
            Some("ARKHE_KMS_TOKEN".into()),
        )
        .expect("valid KMS parameters must construct KmsHsmSigner");

        assert_eq!(signer.key_id(), Some("broker-receipt-key-1"));
        assert_eq!(signer.public_key(), pubkey_bytes);

        let mut channels = BTreeMap::new();
        channels.insert(
            "ap2-settlement".into(),
            HostPaymentChannel {
                channel_id: "ch-prod-1".into(),
                settlement_rail: "https://rail.example.internal/v1/settle".into(),
                credential_secret: "host-only-secret-credential-0123456789".into(),
                allowed_currencies: vec!["USD".into()],
                max_amount_minor: 50_000,
            },
        );
        let executor =
            HostPaymentExecutor::new_with_signer(HostPaymentChannelConfig { channels }, signer)
                .expect("HostPaymentExecutor::new_with_signer must accept KmsHsmSigner");
        assert_eq!(executor.receipt_verifying_key_bytes(), pubkey_bytes);
    }
}
