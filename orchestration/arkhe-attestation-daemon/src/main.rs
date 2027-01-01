//! Binário do serviço verificador constitucional e AGI isolado fora do processo.
//!
//! Mantém a chave privada Ed25519, o razão durável `CommittedFormalState` e o diário
//! durável de replay `INV-ARKHE-07` em um processo separado do `arkhe-runtime`.
#![deny(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_attestation_daemon::{
    default_evidential_ipc_server_limits, parse_expected_model_digest,
    read_secret_file_strict_0600, serve_evidential_unix_socket_with_shutdown, serve_unix_socket,
    serve_unix_socket_with_shutdown, write_secret_file_atomic_0600, AttestationLedger,
    ComputeAttestationPolicy, EvidentialService, EvidentialSigningKey, FileAnchorStore,
    IsolatedAttestationService, ModelAttestationPolicy, PeerAuthPolicy, PersistedFormalState,
    DEFAULT_SHUTDOWN_TIMEOUT, DEFAULT_WINDOW_SECS, MAX_ED25519_KEY_FILE_BYTES,
};
use arkhe_kernel::AttestedAgiState;
use clap::Parser;
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;

#[derive(Debug, Parser)]
#[command(
    name = "arkhe-attestation-daemon",
    about = "Serviço verificador constitucional e AGI isolado fora do processo"
)]
struct Args {
    /// Caminho do Unix domain socket IPC.
    #[arg(long)]
    socket: PathBuf,
    /// Caminho do banco SQLite durável para CommittedFormalState e replay_journal.
    #[arg(long)]
    db_path: PathBuf,
    /// Caminho do arquivo da chave privada Ed25519 (32 bytes hex, permissão 0600).
    #[arg(long)]
    key_path: PathBuf,
    /// Janela temporal máxima (segundos) de validade dos tokens assinados.
    #[arg(long, default_value_t = DEFAULT_WINDOW_SECS)]
    window_secs: i64,
    /// Escopo inicial para semear o estado formal gênese caso o razão esteja vazio.
    #[arg(long, default_value = "default")]
    genesis_scope: String,
    /// Segurança gênese (em milionésimos).
    #[arg(long)]
    genesis_safety_e6: Option<u64>,
    /// Utilidade humana gênese (em milionésimos).
    #[arg(long)]
    genesis_utility_e6: Option<u64>,
    /// Capacidade gênese (em milionésimos).
    #[arg(long)]
    genesis_capability_e6: Option<u64>,
    /// Caminho opcional do Unix domain socket IPC evidencial dedicado (0o600, fisicamente separado).
    #[arg(long)]
    evidential_socket: Option<PathBuf>,
    /// Caminho do banco SQLite WAL dedicado à superfície evidencial (fisicamente separado de --db-path).
    #[arg(long)]
    evidential_db_path: Option<PathBuf>,
    /// Caminho do arquivo de chave ML-DSA-65 da superfície evidencial (permissão 0600).
    #[arg(long)]
    evidential_key_path: Option<PathBuf>,
    /// Caminho do arquivo de ancoragem obrigatório antes do commit WAL evidencial.
    #[arg(long)]
    evidential_anchor_path: Option<PathBuf>,
    /// UIDs OS autorizados via SO_PEERCRED no socket evidencial (repetível).
    #[arg(long = "evidential-allowed-uid")]
    evidential_allowed_uids: Vec<u32>,
    /// PIDs OS autorizados via SO_PEERCRED no socket evidencial (repetível, opcional).
    #[arg(long = "evidential-allowed-pid")]
    evidential_allowed_pids: Vec<i32>,
    /// Endereço loopback opcional para expor `/metrics` Prometheus (ex.: `127.0.0.1:9107`; env `ARKHE_ATTESTATION_METRICS_BIND`).
    #[arg(long)]
    metrics_bind: Option<String>,
    /// Resumo SHA-256 esperado do modelo base (64 caracteres hexadecimais, opcionalmente com prefixo `sha256:` ou `0x`).
    /// Quando informado, exige `ModelAttestation` válido em modo fail-closed em toda requisição.
    #[arg(long = "expected-model-digest")]
    expected_model_digest: Option<String>,
    /// Chaves públicas Ed25519 confiáveis (64 caracteres hex, repetível) autorizadas a assinar `active_adapters`.
    #[arg(long = "trusted-adapter-pubkey")]
    trusted_adapter_pubkeys: Vec<String>,
    /// Exige recibo MTACE `ComputeMeteringReceipt` válido (`COMP-G1..G4`) em modo fail-closed em toda requisição.
    #[arg(long = "require-compute-attestation")]
    require_compute_attestation: bool,
    /// Exige atestação TEE (`report_data` e `tee_quote_digest`) no recibo MTACE (requer `--require-compute-attestation`).
    #[arg(long = "compute-require-tee-attestation")]
    compute_require_tee_attestation: bool,
    /// Teto máximo permitido de `flops_consumed` no recibo MTACE (requer `--require-compute-attestation`).
    #[arg(long = "compute-max-flops-ceiling")]
    compute_max_flops_ceiling: Option<u128>,
    /// Nível TRL mínimo (`1..=9`) exigido para mecanismos de governança no recibo MTACE (requer `--require-compute-attestation`).
    #[arg(long = "compute-min-trl")]
    compute_min_trl: Option<u8>,
    /// Bloqueia atestação em modo fail-closed quando o alerta `WINDOW_CLOSING` (`COMP-G4`) é disparado (requer `--require-compute-attestation`).
    #[arg(long = "compute-block-on-window-closing")]
    compute_block_on_window_closing: bool,
}

fn load_or_create_signing_key(path: &Path) -> Result<SigningKey, String> {
    let key_exists = match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(format!(
                "falha ao inspecionar metadados da chave Ed25519 em '{}': {e}",
                path.display()
            ));
        }
    };
    if key_exists {
        let raw_bytes = read_secret_file_strict_0600(path, MAX_ED25519_KEY_FILE_BYTES)
            .map_err(|e| format!("falha ao ler chave Ed25519 em '{}': {e}", path.display()))?;
        let raw = String::from_utf8(raw_bytes).map_err(|e| {
            format!(
                "codificação UTF-8 inválida na chave Ed25519 em '{}': {e}",
                path.display()
            )
        })?;
        let bytes = hex::decode(raw.trim())
            .map_err(|e| format!("chave Ed25519 inválida em '{}': {e}", path.display()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "chave Ed25519 deve ter exatamente 32 bytes".to_string())?;
        return Ok(SigningKey::from_bytes(&arr));
    }
    let key = SigningKey::generate(&mut OsRng);
    let encoded = hex::encode(key.to_bytes());
    write_secret_file_atomic_0600(path, encoded.as_bytes()).map_err(|e| {
        format!(
            "falha ao persistir chave Ed25519 em '{}': {e}",
            path.display()
        )
    })?;
    Ok(key)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let telemetry = arkhe_telemetry::init_daemon_runtime(
        arkhe_telemetry::RuntimeBootstrapConfig::new(
            "arkhe-attestation-daemon",
            "info,arkhe_attestation_daemon=info",
        ),
    )
    .await
    .map_err(|err| format!("falha ao inicializar telemetria de arkhe-attestation-daemon: {err}"))?;

    let metrics_bind = arkhe_observability::resolve_loopback_metrics_bind(
        args.metrics_bind.as_deref(),
        Some("ARKHE_ATTESTATION_METRICS_BIND"),
        None,
    );
    let metrics_handle = arkhe_observability::bootstrap_daemon_metrics_sync(
        "arkhe-attestation-daemon",
        metrics_bind.as_deref(),
    )?;
    if let Some(ref handle) = metrics_handle {
        tracing::info!(
            metrics_addr = %handle.local_addr(),
            "arkhe-attestation-daemon servidor /metrics loopback iniciado"
        );
    }

    let result = run_daemon(&args).await;
    if let Some(handle) = metrics_handle {
        handle.shutdown();
    }
    if let Err(ref err) = result {
        tracing::error!(
            service = "arkhe-attestation-daemon",
            error = %err,
            "arkhe-attestation-daemon encerrado com erro"
        );
    }
    telemetry.shutdown().await;
    result
}

async fn run_daemon(args: &Args) -> Result<(), Box<dyn std::error::Error>> {
    let signing_key = load_or_create_signing_key(&args.key_path)?;
    let ledger = AttestationLedger::open(&args.db_path)?;
    if let (Some(safety_e6), Some(utility_e6), Some(capability_e6)) = (
        args.genesis_safety_e6,
        args.genesis_utility_e6,
        args.genesis_capability_e6,
    ) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
            .unwrap_or(0);
        let _ = ledger.seed_genesis_if_empty(
            &args.genesis_scope,
            PersistedFormalState {
                state: AttestedAgiState {
                    safety_e6,
                    utility_e6,
                    capability_e6,
                },
                violations: 0,
                committed_at: now,
            },
        )?;
    }

    let mut service_inner = IsolatedAttestationService::new(signing_key, ledger, args.window_secs);
    if !args.trusted_adapter_pubkeys.is_empty() && args.expected_model_digest.is_none() {
        return Err(
            "FAIL_CLOSED: --trusted-adapter-pubkey exige --expected-model-digest configurado"
                .into(),
        );
    }
    if let Some(raw_digest) = args.expected_model_digest.as_deref() {
        let expected_digest = parse_expected_model_digest(raw_digest)?;
        let mut trusted_signers = Vec::with_capacity(args.trusted_adapter_pubkeys.len());
        for raw_key in &args.trusted_adapter_pubkeys {
            let bytes = hex::decode(raw_key.trim()).map_err(|err| {
                format!("FAIL_CLOSED: --trusted-adapter-pubkey hexadecimal inválido: {err}")
            })?;
            let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                "FAIL_CLOSED: --trusted-adapter-pubkey deve ter exatamente 32 bytes (64 caracteres hex)"
                    .to_string()
            })?;
            let vk = VerifyingKey::from_bytes(&arr).map_err(|err| {
                format!("FAIL_CLOSED: ponto Ed25519 inválido em --trusted-adapter-pubkey: {err}")
            })?;
            if vk.is_weak() {
                return Err(
                    "FAIL_CLOSED: chave Ed25519 de ordem fraca rejeitada em --trusted-adapter-pubkey"
                        .into(),
                );
            }
            trusted_signers.push(hex::encode(vk.to_bytes()));
        }
        let policy = ModelAttestationPolicy::with_expected_model_digest(expected_digest)?
            .with_trusted_adapter_signers(trusted_signers);
        service_inner = service_inner.with_model_attestation_policy(policy);
        tracing::info!(
            expected_model_digest = %expected_digest.to_hex(),
            trusted_adapter_signers = args.trusted_adapter_pubkeys.len(),
            "verificação fail-closed de ModelAttestation habilitada via --expected-model-digest"
        );
    }

    let any_compute_option = args.compute_require_tee_attestation
        || args.compute_max_flops_ceiling.is_some()
        || args.compute_min_trl.is_some()
        || args.compute_block_on_window_closing;
    if any_compute_option && !args.require_compute_attestation {
        return Err(
            "FAIL_CLOSED: opções --compute-* exigem --require-compute-attestation habilitado"
                .into(),
        );
    }
    if args.require_compute_attestation {
        if matches!(args.compute_max_flops_ceiling, Some(0)) {
            return Err(
                "FAIL_CLOSED: --compute-max-flops-ceiling deve ser estritamente positivo".into(),
            );
        }
        if let Some(min_trl) = args.compute_min_trl {
            if !(1..=9).contains(&min_trl) {
                return Err(format!(
                    "FAIL_CLOSED: --compute-min-trl={min_trl} fora da escala canônica 1..=9"
                )
                .into());
            }
        }
        let compute_policy = ComputeAttestationPolicy {
            require_tee_attestation: args.compute_require_tee_attestation,
            max_flops_ceiling: args.compute_max_flops_ceiling,
            min_trl_for_promotion: args.compute_min_trl,
            block_on_window_closing: args.compute_block_on_window_closing,
            ..ComputeAttestationPolicy::default()
        };
        tracing::info!(
            require_tee_attestation = compute_policy.require_tee_attestation,
            max_flops_ceiling = ?compute_policy.max_flops_ceiling,
            min_trl_for_promotion = ?compute_policy.min_trl_for_promotion,
            block_on_window_closing = compute_policy.block_on_window_closing,
            "verificação fail-closed de ComputeMeteringReceipt (COMP-G1..G4) habilitada via --require-compute-attestation"
        );
        service_inner = service_inner.with_compute_attestation_policy(compute_policy);
    }
    let service = Arc::new(service_inner);
    let vk_hex = hex::encode(service.verifying_key().to_bytes());
    tracing::info!(
        socket = %args.socket.display(),
        verifying_key_hex = %vk_hex,
        "arkhe-attestation-daemon iniciado"
    );

    if let Some(evidential_socket) = args.evidential_socket.as_ref() {
        let evidential_db = args.evidential_db_path.as_ref().ok_or(
            "FAIL_CLOSED: --evidential-db-path é obrigatório quando --evidential-socket é informado",
        )?;
        let evidential_key = args.evidential_key_path.as_ref().ok_or(
            "FAIL_CLOSED: --evidential-key-path é obrigatório quando --evidential-socket é informado",
        )?;
        let evidential_anchor = args.evidential_anchor_path.as_ref().ok_or(
            "FAIL_CLOSED: --evidential-anchor-path é obrigatório quando --evidential-socket é informado",
        )?;

        if evidential_socket == &args.socket {
            return Err(
                "FAIL_CLOSED: --evidential-socket deve ser fisicamente separado de --socket".into(),
            );
        }
        if evidential_db == &args.db_path {
            return Err(
                "FAIL_CLOSED: --evidential-db-path deve ser fisicamente separado de --db-path"
                    .into(),
            );
        }
        if evidential_key == &args.key_path {
            return Err(
                "FAIL_CLOSED: --evidential-key-path deve ser fisicamente separado de --key-path"
                    .into(),
            );
        }

        let mldsa_key = EvidentialSigningKey::load_or_create(evidential_key)?;
        let anchor_store = Arc::new(FileAnchorStore::new(evidential_anchor.clone()));
        let evidential_service =
            Arc::new(EvidentialService::open(evidential_db, mldsa_key, anchor_store).await?);
        let allowed_pids = if args.evidential_allowed_pids.is_empty() {
            None
        } else {
            Some(args.evidential_allowed_pids.clone())
        };
        let peer_policy = PeerAuthPolicy::new(args.evidential_allowed_uids.clone(), allowed_pids);

        tracing::info!(
            evidential_socket = %evidential_socket.display(),
            evidential_db = %evidential_db.display(),
            "superfície IPC evidencial isolada iniciada"
        );

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let signal_task = tokio::spawn(async move {
            arkhe_telemetry::shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        });

        let mut att_rx = shutdown_rx.clone();
        let mut ev_rx = shutdown_rx;
        let att_fut = serve_unix_socket_with_shutdown(
            &args.socket,
            service,
            async move {
                while !*att_rx.borrow() {
                    if att_rx.changed().await.is_err() {
                        break;
                    }
                }
            },
            DEFAULT_SHUTDOWN_TIMEOUT,
        );
        let ev_fut = serve_evidential_unix_socket_with_shutdown(
            evidential_socket,
            evidential_service,
            peer_policy,
            default_evidential_ipc_server_limits(),
            async move {
                while !*ev_rx.borrow() {
                    if ev_rx.changed().await.is_err() {
                        break;
                    }
                }
            },
            DEFAULT_SHUTDOWN_TIMEOUT,
        );

        let (att_res, ev_res) = tokio::join!(att_fut, ev_fut);
        signal_task.abort();
        att_res?;
        ev_res?;
    } else {
        serve_unix_socket(&args.socket, service).await?;
    }
    Ok(())
}
