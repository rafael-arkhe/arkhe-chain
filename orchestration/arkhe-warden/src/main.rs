#![forbid(unsafe_code)]
//! `arkhe-warden` — binário isolado do daemon Warden sob UID próprio.
//!
//! Serve `W1–W4` via Unix domain socket restrito (`0o600`) autenticado por `SO_PEERCRED`
//! sobre store SQLite WAL estritamente append-only onde `W4` (`reset`) preserva `revoked_grants`.

use arkhe_warden::{
    serve_unix_socket, server::validate_positive_zombie_bound_config, verify_process_isolation,
    AuthorityRole, InitialWardenMode, UnixSocketWardenClient, WardenClient, WardenEngine,
    WardenPeerPolicy, ZombieBoundConfig, ZombieBoundMonitor, DEFAULT_ZOMBIE_BOUND_CONFIG,
};
use clap::Parser;
use ed25519_dalek::VerifyingKey;
use std::collections::BTreeMap;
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
    /// Autoridades Ed25519 confiáveis para ordens assinadas (`<issuer>:<ROLE>:<verifying_key_hex>`,
    /// onde ROLE é `OPERATOR`, `SAFETY_OFFICER` ou `CUSTODIAN_QUORUM`; env: ARKHE_WARDEN_TRUSTED_AUTHORITIES).
    #[arg(long, value_delimiter = ',')]
    trusted_authority: Vec<String>,
    /// Limite `w_max_ms` do `ZombieBoundMonitor` (`R-I37`; env: ARKHE_WARDEN_ZOMBIE_W_MAX_MS).
    #[arg(long)]
    zombie_w_max_ms: Option<u64>,
    /// Folga `delta_h_ms` do `ZombieBoundMonitor` (`R-I37`; env: ARKHE_WARDEN_ZOMBIE_DELTA_H_MS).
    #[arg(long)]
    zombie_delta_h_ms: Option<u64>,
    /// Folga `epsilon_ms` do `ZombieBoundMonitor` (`R-I37`; env: ARKHE_WARDEN_ZOMBIE_EPSILON_MS).
    #[arg(long)]
    zombie_epsilon_ms: Option<u64>,
}

fn parse_env_u64(var: &str) -> Result<Option<u64>, String> {
    match std::env::var(var) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|e| format!("valor inválido em {var} ('{raw}'): {e}")),
        _ => Ok(None),
    }
}

fn resolve_zombie_bound_config(
    arg_w_max_ms: Option<u64>,
    env_w_max_ms: Option<u64>,
    arg_delta_h_ms: Option<u64>,
    env_delta_h_ms: Option<u64>,
    arg_epsilon_ms: Option<u64>,
    env_epsilon_ms: Option<u64>,
) -> Result<ZombieBoundConfig, String> {
    let w_max_ms = arg_w_max_ms
        .or(env_w_max_ms)
        .unwrap_or(DEFAULT_ZOMBIE_BOUND_CONFIG.w_max_ms);
    let delta_h_ms = arg_delta_h_ms
        .or(env_delta_h_ms)
        .unwrap_or(DEFAULT_ZOMBIE_BOUND_CONFIG.delta_h_ms);
    let epsilon_ms = arg_epsilon_ms
        .or(env_epsilon_ms)
        .unwrap_or(DEFAULT_ZOMBIE_BOUND_CONFIG.epsilon_ms);
    validate_positive_zombie_bound_config(ZombieBoundConfig::new(w_max_ms, delta_h_ms, epsilon_ms))
        .map_err(|err| {
            format!(
                "FAIL_CLOSED: --zombie-w-max-ms / ARKHE_WARDEN_ZOMBIE_W_MAX_MS deve ser maior que zero (R-I37): {err}"
            )
        })
}

fn parse_trusted_authorities(
    specs: &[String],
) -> Result<BTreeMap<String, (VerifyingKey, AuthorityRole)>, String> {
    let mut out = BTreeMap::new();
    for raw in specs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(3, ':');
        let issuer = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("autoridade confiável inválida (issuer ausente): '{raw}'"))?;
        let role_str = parts
            .next()
            .map(str::trim)
            .ok_or_else(|| format!("autoridade confiável inválida (role ausente): '{raw}'"))?;
        let key_hex = parts.next().map(str::trim).ok_or_else(|| {
            format!("autoridade confiável inválida (verifying_key_hex ausente): '{raw}'")
        })?;
        let role = AuthorityRole::parse_str(role_str).ok_or_else(|| {
            format!(
                "papel de autoridade inválido '{role_str}' para '{issuer}' (esperado OPERATOR, SAFETY_OFFICER ou CUSTODIAN_QUORUM)"
            )
        })?;
        let key_bytes = hex::decode(key_hex)
            .map_err(|e| format!("chave pública Ed25519 inválida em hex para '{issuer}': {e}"))?;
        let key_arr: [u8; 32] = key_bytes.try_into().map_err(|_| {
            format!("chave pública Ed25519 para '{issuer}' deve conter exatamente 32 bytes")
        })?;
        let vk = VerifyingKey::from_bytes(&key_arr)
            .map_err(|e| format!("chave pública Ed25519 malformada para '{issuer}': {e}"))?;
        out.insert(issuer.to_owned(), (vk, role));
    }
    Ok(out)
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

    let authority_specs = if args.trusted_authority.is_empty() {
        std::env::var("ARKHE_WARDEN_TRUSTED_AUTHORITIES")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    } else {
        args.trusted_authority
    };
    let trusted_authorities = parse_trusted_authorities(&authority_specs)?;
    let zombie_config = resolve_zombie_bound_config(
        args.zombie_w_max_ms,
        parse_env_u64("ARKHE_WARDEN_ZOMBIE_W_MAX_MS")?,
        args.zombie_delta_h_ms,
        parse_env_u64("ARKHE_WARDEN_ZOMBIE_DELTA_H_MS")?,
        args.zombie_epsilon_ms,
        parse_env_u64("ARKHE_WARDEN_ZOMBIE_EPSILON_MS")?,
    )?;
    let zombie_monitor = ZombieBoundMonitor::new(zombie_config);

    let engine = Arc::new(
        WardenEngine::open_with_mode(&db_path, policy, initial_mode)
            .map_err(|e| e.to_string())?
            .with_trusted_authorities(trusted_authorities)
            .with_zombie_bound_monitor(zombie_monitor),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_zombie_bound_config_uses_positive_default_when_omitted() {
        let cfg = resolve_zombie_bound_config(None, None, None, None, None, None)
            .expect("omissão deve usar DEFAULT_ZOMBIE_BOUND_CONFIG positivo");
        assert_eq!(cfg, DEFAULT_ZOMBIE_BOUND_CONFIG);
        assert!(cfg.w_max_ms > 0);
        let monitor = ZombieBoundMonitor::new(cfg);
        assert!(monitor.check_age(0).is_ok());
        assert!(monitor.check_age(cfg.bound_ms()).is_ok());
        assert!(monitor.check_age(cfg.bound_ms() + 1).is_err());
    }

    #[test]
    fn resolve_zombie_bound_config_prefers_cli_over_env() {
        let cfg =
            resolve_zombie_bound_config(Some(1_200), Some(9_000), None, Some(300), Some(50), None)
                .expect("sobrescritas positivas devem ser aceitas");
        assert_eq!(cfg, ZombieBoundConfig::new(1_200, 300, 50));
    }

    #[test]
    fn resolve_zombie_bound_config_rejects_explicit_zero_w_max() {
        let err_cli = resolve_zombie_bound_config(Some(0), None, None, None, None, None)
            .expect_err("w_max_ms=0 via CLI deve falhar fechado na inicialização");
        assert!(err_cli.contains("maior que zero"));

        let err_env = resolve_zombie_bound_config(None, Some(0), None, None, None, None)
            .expect_err("w_max_ms=0 via env deve falhar fechado na inicialização");
        assert!(err_env.contains("maior que zero"));
    }
}
