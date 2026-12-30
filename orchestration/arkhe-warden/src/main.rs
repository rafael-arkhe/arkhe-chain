#![forbid(unsafe_code)]
//! `arkhe-warden` — binário isolado do daemon Warden sob UID próprio.
//!
//! Serve `W1–W4` via Unix domain socket restrito (`0o600`) autenticado por `SO_PEERCRED`
//! sobre store SQLite WAL estritamente append-only onde `W4` (`reset`) preserva `revoked_grants`.

use arkhe_warden::{
    serve_unix_socket, verify_process_isolation, InitialWardenMode, UnixSocketWardenClient,
    WardenClient, WardenEngine, WardenPeerPolicy,
};
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

#[derive(Parser)]
#[command(
    about = "Daemon Warden isolado sob UID próprio servindo W1–W4 via Unix socket 0o600 com SO_PEERCRED e SQLite WAL append-only."
)]
struct Args {
    /// Caminho do Unix domain socket restrito (0o600) do Warden (env: ARKHE_WARDEN_SOCKET).
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Caminho do banco SQLite WAL append-only (env: ARKHE_WARDEN_DB_PATH).
    #[arg(long)]
    db_path: Option<PathBuf>,
    /// Lista separada por vírgulas de UIDs de clientes autorizados (W1–W3, status, health) via SO_PEERCRED.
    #[arg(long, value_delimiter = ',')]
    allowed_client_uids: Vec<u32>,
    /// Lista separada por vírgulas de UIDs de operadores autorizados (W1–W3, status, health) via SO_PEERCRED.
    #[arg(long, value_delimiter = ',')]
    allowed_operator_uids: Vec<u32>,
    /// Lista separada por vírgulas de UIDs de autoridades de reset não-operador (W4 reset — R-I40) via SO_PEERCRED.
    #[arg(long, value_delimiter = ',')]
    allowed_reset_authority_uids: Vec<u32>,
    /// Lista opcional separada por vírgulas de PIDs autorizados via SO_PEERCRED.
    #[arg(long, value_delimiter = ',')]
    allowed_pids: Option<Vec<i32>>,
    /// UID não-root dedicado esperado para execução do daemon Warden (env: ARKHE_WARDEN_EXPECTED_UID).
    #[arg(long)]
    expected_uid: Option<u32>,
    /// Permite executar como root (desabilitado por padrão; uso restrito a depuração).
    #[arg(long, default_value_t = false)]
    allow_root: bool,
    /// Inicializa um banco novo em modo aberto (`halted = 0`). Por padrão inicia em modo conservador `halted = 1`.
    #[arg(long, default_value_t = false)]
    open_initial: bool,
    /// Executa sonda de prontidão IPC no socket e encerra com código 0 (saudável) ou != 0.
    #[arg(long, default_value_t = false)]
    check_health: bool,
}

fn parse_env_u32_list(var: &str) -> Result<Vec<u32>, String> {
    match std::env::var(var) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .split(',')
            .map(|item| {
                item.trim()
                    .parse::<u32>()
                    .map_err(|e| format!("valor inválido em {var} ('{item}'): {e}"))
            })
            .collect(),
        _ => Ok(Vec::new()),
    }
}

fn parse_env_i32_list(var: &str) -> Result<Option<Vec<i32>>, String> {
    match std::env::var(var) {
        Ok(raw) if !raw.trim().is_empty() => {
            let parsed: Result<Vec<i32>, String> = raw
                .split(',')
                .map(|item| {
                    item.trim()
                        .parse::<i32>()
                        .map_err(|e| format!("valor inválido em {var} ('{item}'): {e}"))
                })
                .collect();
            parsed.map(Some)
        }
        _ => Ok(None),
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("handler SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() {
    let telemetry = match arkhe_telemetry::init_daemon_runtime(
        arkhe_telemetry::RuntimeBootstrapConfig::new("arkhe-warden", "info,arkhe_warden=info"),
    )
    .await
    {
        Ok(provider) => provider,
        Err(_) => std::process::exit(1),
    };

    let result = run().await;
    if let Err(err) = &result {
        tracing::error!(service = "arkhe-warden", error = %err, "arkhe-warden encerrado com erro");
    }
    telemetry.shutdown().await;
    if result.is_err() {
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let args = Args::parse();
    let socket = args
        .socket
        .or_else(|| {
            std::env::var("ARKHE_WARDEN_SOCKET")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from)
        })
        .ok_or_else(|| "--socket ou ARKHE_WARDEN_SOCKET é obrigatório".to_owned())?;

    if args.check_health {
        let client = UnixSocketWardenClient::new(socket, Duration::from_secs(2));
        let state = client.health().await.map_err(|e| e.to_string())?;
        println!(
            "{}",
            serde_json::json!({
                "ready": true,
                "halted": state.halted,
                "epoch": state.epoch,
                "revoked_grants_count": state.revoked_grants_count
            })
        );
        return Ok(());
    }

    let expected_uid = match args.expected_uid {
        Some(v) => Some(v),
        None => match std::env::var("ARKHE_WARDEN_EXPECTED_UID") {
            Ok(raw) if !raw.trim().is_empty() => Some(
                raw.trim()
                    .parse::<u32>()
                    .map_err(|e| format!("ARKHE_WARDEN_EXPECTED_UID inválido: {e}"))?,
            ),
            _ => None,
        },
    };
    let uid =
        verify_process_isolation(expected_uid, !args.allow_root).map_err(|e| e.to_string())?;
    let db_path = args
        .db_path
        .or_else(|| {
            std::env::var("ARKHE_WARDEN_DB_PATH")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from)
        })
        .ok_or_else(|| "--db-path ou ARKHE_WARDEN_DB_PATH é obrigatório".to_owned())?;
    let client_uids = if args.allowed_client_uids.is_empty() {
        parse_env_u32_list("ARKHE_WARDEN_CLIENT_UIDS")?
    } else {
        args.allowed_client_uids
    };
    let operator_uids = if args.allowed_operator_uids.is_empty() {
        parse_env_u32_list("ARKHE_WARDEN_OPERATOR_UIDS")?
    } else {
        args.allowed_operator_uids
    };
    let reset_authority_uids = if args.allowed_reset_authority_uids.is_empty() {
        parse_env_u32_list("ARKHE_WARDEN_RESET_AUTHORITY_UIDS")?
    } else {
        args.allowed_reset_authority_uids
    };
    let allowed_pids = match args.allowed_pids {
        Some(pids) => Some(pids),
        None => parse_env_i32_list("ARKHE_WARDEN_ALLOWED_PIDS")?,
    };
    let policy = WardenPeerPolicy::new(
        client_uids,
        operator_uids,
        reset_authority_uids,
        allowed_pids,
    )
    .map_err(|e| e.to_string())?;
    let initial_mode = if args.open_initial {
        InitialWardenMode::Open
    } else {
        InitialWardenMode::Halted
    };

    let engine = Arc::new(
        WardenEngine::open_with_mode(&db_path, policy, initial_mode).map_err(|e| e.to_string())?,
    );
    tracing::info!(
        service = "arkhe-warden",
        uid,
        socket = %socket.display(),
        db_path = %db_path.display(),
        "arkhe-warden iniciado com isolamento de UID e socket Unix 0o600"
    );

    let (tx, rx) = watch::channel(false);
    let server_task = tokio::spawn(async move { serve_unix_socket(&socket, engine, rx).await });
    shutdown_signal().await;
    let _ = tx.send(true);
    server_task
        .await
        .map_err(|e| format!("falha ao aguardar tarefa do servidor Warden: {e}"))?
        .map_err(|e| e.to_string())
}
