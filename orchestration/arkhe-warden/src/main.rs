#![forbid(unsafe_code)]
//! `arkhe-warden` — binário isolado do daemon Warden sob UID próprio.
//!
//! Serve `W1–W4` via Unix domain socket restrito (`0o600`) autenticado por `SO_PEERCRED`
//! sobre store SQLite WAL estritamente append-only onde `W4` (`reset`) preserva `revoked_grants`.

use arkhe_warden::{
    serve_unix_socket, server::validate_positive_zombie_bound_config, verify_process_isolation,
    AuthorityRole, InitialWardenMode, TrustedWardenAuthorityKey, UnixSocketWardenClient,
    WardenClient, WardenEngine, WardenPeerPolicy, WardenPqcPolicy, ZombieBoundConfig,
    ZombieBoundMonitor, DEFAULT_ZOMBIE_BOUND_CONFIG,
};
use clap::Parser;
use ed25519_dalek::VerifyingKey;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

const ED25519_PUBLIC_KEY_LEN: usize = 32;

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
    /// Política PQC aplicada à validação de ordens assinadas (`pqc_strict` ou `legacy_allow_ed25519`;
    /// env: ARKHE_WARDEN_PQC_POLICY; padrão fail-closed: `pqc_strict`).
    #[arg(long)]
    pqc_policy: Option<String>,
    /// Autoridades confiáveis para ordens assinadas (env: ARKHE_WARDEN_TRUSTED_AUTHORITIES).
    /// Formatos aceitos:
    /// - Híbrida: `<issuer>:<ROLE>:<ed25519_hex>:<ml_dsa_65_hex>`
    /// - Pura ML-DSA-65: `<issuer>:<ROLE>::<ml_dsa_65_hex>`, `<issuer>:<ROLE>:<ml_dsa_65_hex>` ou `<issuer>:<ROLE>:ml_dsa_65=<ml_dsa_65_hex>`
    /// - Legada Ed25519 (apenas sob `legacy_allow_ed25519`): `<issuer>:<ROLE>:<ed25519_hex>` ou `<issuer>:<ROLE>:ed25519=<ed25519_hex>`
    ///
    /// Onde ROLE é `OPERATOR`, `SAFETY_OFFICER` ou `CUSTODIAN_QUORUM`.
    #[arg(long, value_delimiter = ',')]
    trusted_authority: Vec<String>,
    /// Autoridades híbridas (`Ed25519 + ML-DSA-65`) confiáveis para ordens assinadas
    /// (`<issuer>:<ROLE>:<ed25519_hex>:<ml_dsa_65_hex>`; env: ARKHE_WARDEN_TRUSTED_HYBRID_AUTHORITIES).
    #[arg(long, value_delimiter = ',')]
    trusted_hybrid_authority: Vec<String>,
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

fn parse_pqc_policy(raw: &str) -> Result<WardenPqcPolicy, String> {
    match raw.trim() {
        "pqc_strict" => Ok(WardenPqcPolicy::PqcStrict),
        "legacy_allow_ed25519" => Ok(WardenPqcPolicy::LegacyAllowEd25519),
        other => Err(format!(
            "FAIL_CLOSED: política PQC inválida '{other}' (esperado 'pqc_strict' ou 'legacy_allow_ed25519')"
        )),
    }
}

fn resolve_pqc_policy(
    arg_policy: Option<&str>,
    env_policy: Option<&str>,
) -> Result<WardenPqcPolicy, String> {
    if let Some(raw) = arg_policy {
        return parse_pqc_policy(raw);
    }
    if let Some(raw) = env_policy.filter(|v| !v.trim().is_empty()) {
        return parse_pqc_policy(raw);
    }
    Ok(WardenPqcPolicy::PqcStrict)
}

fn pqc_policy_as_str(policy: WardenPqcPolicy) -> &'static str {
    match policy {
        WardenPqcPolicy::PqcStrict => "pqc_strict",
        WardenPqcPolicy::LegacyAllowEd25519 => "legacy_allow_ed25519",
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

fn decode_ed25519_public_key(issuer: &str, key_hex: &str) -> Result<VerifyingKey, String> {
    let key_bytes = hex::decode(key_hex)
        .map_err(|e| format!("chave pública Ed25519 inválida em hex para '{issuer}': {e}"))?;
    let key_arr: [u8; ED25519_PUBLIC_KEY_LEN] = key_bytes.try_into().map_err(|bytes: Vec<u8>| {
        format!(
            "chave pública Ed25519 para '{issuer}' deve conter exatamente {ED25519_PUBLIC_KEY_LEN} bytes (recebido {})",
            bytes.len()
        )
    })?;
    VerifyingKey::from_bytes(&key_arr)
        .map_err(|e| format!("chave pública Ed25519 malformada para '{issuer}': {e}"))
}

fn decode_ml_dsa_65_public_key(issuer: &str, key_hex: &str) -> Result<Vec<u8>, String> {
    let key_bytes = hex::decode(key_hex)
        .map_err(|e| format!("chave pública ML-DSA-65 inválida em hex para '{issuer}': {e}"))?;
    if key_bytes.len() != arkhe_pqc_core::ML_DSA_65_PK_LEN {
        return Err(format!(
            "chave pública ML-DSA-65 para '{issuer}' deve conter exatamente {} bytes (recebido {})",
            arkhe_pqc_core::ML_DSA_65_PK_LEN,
            key_bytes.len()
        ));
    }
    Ok(key_bytes)
}

fn parse_single_authority_spec(
    raw: &str,
    require_hybrid: bool,
) -> Result<(String, TrustedWardenAuthorityKey), String> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split(':').map(str::trim).collect();
    if parts.len() < 3 || parts.len() > 4 {
        return Err(format!(
            "autoridade confiável inválida (esperado 3 ou 4 segmentos separados por ':'): '{raw}'"
        ));
    }
    let issuer = parts[0];
    if issuer.is_empty() {
        return Err(format!(
            "autoridade confiável inválida (issuer ausente): '{raw}'"
        ));
    }
    let role_str = parts[1];
    let role = AuthorityRole::parse_str(role_str).ok_or_else(|| {
        format!(
            "papel de autoridade inválido '{role_str}' para '{issuer}' (esperado OPERATOR, SAFETY_OFFICER ou CUSTODIAN_QUORUM)"
        )
    })?;

    if require_hybrid {
        if parts.len() != 4 || parts[2].is_empty() || parts[3].is_empty() {
            return Err(format!(
                "FAIL_CLOSED: autoridade híbrida inválida para '{issuer}' (esperado '<issuer>:<ROLE>:<ed25519_hex>:<ml_dsa_65_hex>')"
            ));
        }
        let ed_vk = decode_ed25519_public_key(issuer, parts[2])?;
        let ml_pk = decode_ml_dsa_65_public_key(issuer, parts[3])?;
        return Ok((
            issuer.to_owned(),
            TrustedWardenAuthorityKey::hybrid(ed_vk, ml_pk, Some(role)),
        ));
    }

    let key = match parts.len() {
        4 => {
            let ed_hex = parts[2];
            let ml_hex = parts[3];
            match (ed_hex.is_empty(), ml_hex.is_empty()) {
                (false, false) => {
                    let ed_vk = decode_ed25519_public_key(issuer, ed_hex)?;
                    let ml_pk = decode_ml_dsa_65_public_key(issuer, ml_hex)?;
                    TrustedWardenAuthorityKey::hybrid(ed_vk, ml_pk, Some(role))
                }
                (true, false) => {
                    let ml_pk = decode_ml_dsa_65_public_key(issuer, ml_hex)?;
                    TrustedWardenAuthorityKey::ml_dsa_65_only(ml_pk, Some(role))
                }
                (false, true) => {
                    let ed_vk = decode_ed25519_public_key(issuer, ed_hex)?;
                    TrustedWardenAuthorityKey::legacy_ed25519(ed_vk, Some(role))
                }
                (true, true) => {
                    return Err(format!(
                        "autoridade confiável inválida para '{issuer}' (nenhuma chave pública informada)"
                    ));
                }
            }
        }
        3 => {
            let key_spec = parts[2];
            if key_spec.is_empty() {
                return Err(format!(
                    "autoridade confiável inválida (chave pública ausente para '{issuer}'): '{raw}'"
                ));
            }
            if let Some(ml_hex) = key_spec.strip_prefix("ml_dsa_65=") {
                let ml_pk = decode_ml_dsa_65_public_key(issuer, ml_hex.trim())?;
                TrustedWardenAuthorityKey::ml_dsa_65_only(ml_pk, Some(role))
            } else if let Some(ed_hex) = key_spec.strip_prefix("ed25519=") {
                let ed_vk = decode_ed25519_public_key(issuer, ed_hex.trim())?;
                TrustedWardenAuthorityKey::legacy_ed25519(ed_vk, Some(role))
            } else {
                let key_bytes = hex::decode(key_spec)
                    .map_err(|e| format!("chave pública inválida em hex para '{issuer}': {e}"))?;
                if key_bytes.len() == ED25519_PUBLIC_KEY_LEN {
                    let ed_vk = decode_ed25519_public_key(issuer, key_spec)?;
                    TrustedWardenAuthorityKey::legacy_ed25519(ed_vk, Some(role))
                } else if key_bytes.len() == arkhe_pqc_core::ML_DSA_65_PK_LEN {
                    TrustedWardenAuthorityKey::ml_dsa_65_only(key_bytes, Some(role))
                } else {
                    return Err(format!(
                        "chave pública para '{issuer}' possui tamanho inválido ({} bytes; esperado {ED25519_PUBLIC_KEY_LEN} bytes para Ed25519 ou {} bytes para ML-DSA-65)",
                        key_bytes.len(),
                        arkhe_pqc_core::ML_DSA_65_PK_LEN
                    ));
                }
            }
        }
        _ => unreachable!(),
    };

    Ok((issuer.to_owned(), key))
}

fn parse_trusted_authorities(
    specs: &[String],
    hybrid_specs: &[String],
) -> Result<BTreeMap<String, TrustedWardenAuthorityKey>, String> {
    let mut out = BTreeMap::new();
    for raw in specs {
        if raw.trim().is_empty() {
            continue;
        }
        let (issuer, key) = parse_single_authority_spec(raw, false)?;
        if out.insert(issuer.clone(), key).is_some() {
            return Err(format!(
                "FAIL_CLOSED: autoridade confiável duplicada para issuer '{issuer}'"
            ));
        }
    }
    for raw in hybrid_specs {
        if raw.trim().is_empty() {
            continue;
        }
        let (issuer, key) = parse_single_authority_spec(raw, true)?;
        if out.insert(issuer.clone(), key).is_some() {
            return Err(format!(
                "FAIL_CLOSED: autoridade confiável duplicada para issuer '{issuer}'"
            ));
        }
    }
    Ok(out)
}

fn validate_trusted_authorities_for_policy(
    authorities: &BTreeMap<String, TrustedWardenAuthorityKey>,
    pqc_policy: WardenPqcPolicy,
) -> Result<(), String> {
    for (issuer, key) in authorities {
        if key.ed25519_key.is_none() && key.ml_dsa_65_public_key.is_none() {
            return Err(format!(
                "FAIL_CLOSED: autoridade '{issuer}' não possui nenhuma chave pública configurada"
            ));
        }
        if let Some(ml_pk) = &key.ml_dsa_65_public_key {
            if ml_pk.len() != arkhe_pqc_core::ML_DSA_65_PK_LEN {
                return Err(format!(
                    "FAIL_CLOSED: chave pública ML-DSA-65 para '{issuer}' deve conter exatamente {} bytes (recebido {})",
                    arkhe_pqc_core::ML_DSA_65_PK_LEN,
                    ml_pk.len()
                ));
            }
        }
        if pqc_policy == WardenPqcPolicy::PqcStrict && key.ml_dsa_65_public_key.is_none() {
            return Err(format!(
                "FAIL_CLOSED: autoridade '{issuer}' configurada apenas com Ed25519 sem chave pública ML-DSA-65 é rejeitada sob política pqc_strict (configure chave híbrida/ML-DSA-65 ou use --pqc-policy legacy_allow_ed25519)"
            ));
        }
    }
    Ok(())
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

    let pqc_policy = resolve_pqc_policy(
        args.pqc_policy.as_deref(),
        std::env::var("ARKHE_WARDEN_PQC_POLICY").ok().as_deref(),
    )?;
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
    let hybrid_authority_specs = if args.trusted_hybrid_authority.is_empty() {
        std::env::var("ARKHE_WARDEN_TRUSTED_HYBRID_AUTHORITIES")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    } else {
        args.trusted_hybrid_authority
    };
    let trusted_authorities = parse_trusted_authorities(&authority_specs, &hybrid_authority_specs)?;
    validate_trusted_authorities_for_policy(&trusted_authorities, pqc_policy)?;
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
            .with_trusted_hybrid_authorities(trusted_authorities, pqc_policy)
            .with_zombie_bound_monitor(zombie_monitor),
    );
    tracing::info!(
        service = "arkhe-warden",
        uid,
        pqc_policy = pqc_policy_as_str(pqc_policy),
        socket = %socket.display(),
        db_path = %db_path.display(),
        "arkhe-warden iniciado com isolamento de UID, política PQC e socket Unix 0o600"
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
    use ed25519_dalek::SigningKey;

    fn sample_ed25519_hex(seed: u8) -> (VerifyingKey, String) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let vk = sk.verifying_key();
        (vk, hex::encode(vk.to_bytes()))
    }

    fn sample_ml_dsa_65_hex(seed: u8) -> (Vec<u8>, String) {
        let (pk, _sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[seed; 32]);
        let bytes = pk.to_bytes().to_vec();
        let encoded = hex::encode(&bytes);
        (bytes, encoded)
    }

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

    #[test]
    fn resolve_pqc_policy_defaults_to_pqc_strict_and_prefers_cli() {
        assert_eq!(
            resolve_pqc_policy(None, None).expect("padrão deve ser pqc_strict"),
            WardenPqcPolicy::PqcStrict
        );
        assert_eq!(
            resolve_pqc_policy(None, Some("legacy_allow_ed25519"))
                .expect("env legacy_allow_ed25519 deve ser aceito"),
            WardenPqcPolicy::LegacyAllowEd25519
        );
        assert_eq!(
            resolve_pqc_policy(Some("pqc_strict"), Some("legacy_allow_ed25519"))
                .expect("CLI deve prevalecer sobre env"),
            WardenPqcPolicy::PqcStrict
        );
        let err = resolve_pqc_policy(Some("permissive"), None)
            .expect_err("política desconhecida deve falhar fechado");
        assert!(err.contains("pqc_strict"));
        let empty_cli_err = resolve_pqc_policy(Some(""), None)
            .expect_err("política vazia na CLI deve falhar fechado");
        assert!(empty_cli_err.contains("política PQC inválida"));
    }

    #[test]
    fn parse_trusted_authorities_supports_hybrid_ml_dsa_65_and_legacy_formats() {
        let (ed_vk, ed_hex) = sample_ed25519_hex(0x11);
        let (ml_pk, ml_hex) = sample_ml_dsa_65_hex(0x22);
        let (ml_pk_2, ml_hex_2) = sample_ml_dsa_65_hex(0x33);

        let specs = vec![
            format!("officer-hybrid:SAFETY_OFFICER:{ed_hex}:{ml_hex}"),
            format!("quorum-pqc-raw:CUSTODIAN_QUORUM:{ml_hex_2}"),
            format!("quorum-pqc-empty-ed:CUSTODIAN_QUORUM::{ml_hex_2}"),
            format!("quorum-pqc-prefixed:CUSTODIAN_QUORUM:ml_dsa_65={ml_hex_2}"),
        ];
        let hybrid_specs = vec![format!(
            "officer-cli-hybrid:SAFETY_OFFICER:{ed_hex}:{ml_hex}"
        )];

        let parsed = parse_trusted_authorities(&specs, &hybrid_specs)
            .expect("autoridades híbridas e ML-DSA-65 válidas devem ser aceitas");
        assert_eq!(parsed.len(), 5);

        assert_eq!(
            parsed.get("officer-hybrid"),
            Some(&TrustedWardenAuthorityKey::hybrid(
                ed_vk,
                ml_pk.clone(),
                Some(AuthorityRole::SafetyOfficer),
            ))
        );
        assert_eq!(
            parsed.get("officer-cli-hybrid"),
            Some(&TrustedWardenAuthorityKey::hybrid(
                ed_vk,
                ml_pk,
                Some(AuthorityRole::SafetyOfficer),
            ))
        );
        for key_name in [
            "quorum-pqc-raw",
            "quorum-pqc-empty-ed",
            "quorum-pqc-prefixed",
        ] {
            assert_eq!(
                parsed.get(key_name),
                Some(&TrustedWardenAuthorityKey::ml_dsa_65_only(
                    ml_pk_2.clone(),
                    Some(AuthorityRole::CustodianQuorum),
                ))
            );
        }

        validate_trusted_authorities_for_policy(&parsed, WardenPqcPolicy::PqcStrict)
            .expect("autoridades híbridas e ML-DSA-65 devem passar sob pqc_strict");
    }

    #[test]
    fn parse_trusted_authorities_rejects_invalid_key_lengths_and_duplicates() {
        let (_ed_vk, ed_hex) = sample_ed25519_hex(0x44);
        let (_ml_pk, ml_hex) = sample_ml_dsa_65_hex(0x55);

        let short_ed = hex::encode([0xabu8; 31]);
        let err_ed =
            parse_trusted_authorities(&[format!("bad-ed:SAFETY_OFFICER:{short_ed}:{ml_hex}")], &[])
                .expect_err("Ed25519 com 31 bytes deve falhar fechado");
        assert!(err_ed.contains("exatamente 32 bytes"));

        let short_ml = hex::encode(vec![0xcdu8; arkhe_pqc_core::ML_DSA_65_PK_LEN - 1]);
        let err_ml =
            parse_trusted_authorities(&[format!("bad-ml:SAFETY_OFFICER:{ed_hex}:{short_ml}")], &[])
                .expect_err("ML-DSA-65 truncada deve falhar fechado");
        assert!(err_ml.contains(&arkhe_pqc_core::ML_DSA_65_PK_LEN.to_string()));

        let err_3part =
            parse_trusted_authorities(&[format!("bad-3part:SAFETY_OFFICER:{short_ed}")], &[])
                .expect_err("chave 3-partes com tamanho inválido deve falhar fechado");
        assert!(err_3part.contains("tamanho inválido"));

        let err_hybrid_missing_ml =
            parse_trusted_authorities(&[], &[format!("bad-hybrid:SAFETY_OFFICER:{ed_hex}")])
                .expect_err("--trusted-hybrid-authority sem ML-DSA-65 deve falhar fechado");
        assert!(err_hybrid_missing_ml.contains("autoridade híbrida inválida"));

        let err_dup = parse_trusted_authorities(
            &[format!("dup-issuer:SAFETY_OFFICER:{ed_hex}:{ml_hex}")],
            &[format!("dup-issuer:SAFETY_OFFICER:{ed_hex}:{ml_hex}")],
        )
        .expect_err("issuer duplicado deve falhar fechado");
        assert!(err_dup.contains("duplicada"));
    }

    #[test]
    fn validate_authorities_rejects_ed25519_only_under_pqc_strict_and_allows_under_legacy() {
        let (_ed_vk, ed_hex) = sample_ed25519_hex(0x66);
        let parsed =
            parse_trusted_authorities(&[format!("legacy-officer:SAFETY_OFFICER:{ed_hex}")], &[])
                .expect("formato legado Ed25519 deve parsear antes da checagem de política");

        let err = validate_trusted_authorities_for_policy(&parsed, WardenPqcPolicy::PqcStrict)
            .expect_err("Ed25519 isolado deve falhar fechado sob pqc_strict");
        assert!(err.contains("pqc_strict"));
        assert!(err.contains("legacy-officer"));

        validate_trusted_authorities_for_policy(&parsed, WardenPqcPolicy::LegacyAllowEd25519)
            .expect("Ed25519 isolado deve ser aceito apenas sob legacy_allow_ed25519");
    }
}
