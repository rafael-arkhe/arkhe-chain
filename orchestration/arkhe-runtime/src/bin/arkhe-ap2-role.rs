//! Standalone external AP2 v0.2 role verifier service (`arkhe-ap2-role`).
//!
//! Speaks `arkhe-ap2-payment-role@1`:
//! - `GET /health`
//! - `POST /v1/ap2/challenge` — issues single-use `kb+jwt` challenge nonces
//! - `POST /v1/ap2/attest` — verifies SD-JWT, selective disclosures, `kb+jwt`
//!   (including single-use nonce consumption), and `checkout_jwt`, returning a
//!   signed `Ap2RoleAttestation`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arkhe_runtime::ap2_role_connector::{
    ap2_role_service_router, Ap2RoleVerifier, Ap2RoleVerifierConfig, DEFAULT_CHALLENGE_TTL_SECS,
};
use clap::Parser;
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::json;

#[derive(Parser)]
#[command(
    name = "arkhe-ap2-role",
    about = "Standalone AP2 v0.2 role verifier HTTP service with single-use kb+jwt challenge nonces"
)]
struct Cli {
    /// Listen address (host:port) for the HTTP service (or ARKHE_AP2_ROLE_LISTEN).
    #[arg(long)]
    listen: Option<String>,
    /// Role identifier (`aud` expected in `kb+jwt` presentations; or ARKHE_AP2_ROLE_ID).
    #[arg(long)]
    role_id: Option<String>,
    /// Path to JSON file containing trusted issuer and checkout Ed25519 public keys (hex; or ARKHE_AP2_ROLE_CONFIG).
    #[arg(long)]
    config: Option<PathBuf>,
    /// Optional directory to load/persist the role Ed25519 signing seed (or ARKHE_AP2_ROLE_KEYS_DIR).
    #[arg(long)]
    keys_dir: Option<PathBuf>,
    /// Challenge nonce TTL in seconds (1..=3600; or ARKHE_AP2_CHALLENGE_TTL_SECS).
    #[arg(long)]
    challenge_ttl_secs: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ap2RoleConfigFile {
    /// Map of trusted Credential Provider / Issuer `iss` -> 64-char hex Ed25519 public key.
    trusted_issuer_keys: BTreeMap<String, String>,
    /// Map of trusted Shopping Agent / Merchant `iss` -> 64-char hex Ed25519 public key.
    trusted_checkout_keys: BTreeMap<String, String>,
}

fn decode_hex_32(hex_str: &str, label: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(hex_str.trim()).map_err(|e| format!("invalid hex for {label}: {e}"))?;
    raw.try_into()
        .map_err(|_| format!("{label} must be exactly 32 bytes (64 hex chars)"))
}

fn decode_key_map(
    raw: BTreeMap<String, String>,
    label: &str,
) -> Result<BTreeMap<String, [u8; 32]>, String> {
    let mut out = BTreeMap::new();
    for (iss, hex_key) in raw {
        if iss.trim().is_empty() {
            return Err(format!("empty issuer key in {label}"));
        }
        let key = decode_hex_32(&hex_key, &format!("{label}[{iss}]"))?;
        out.insert(iss, key);
    }
    Ok(out)
}

fn load_or_create_role_key(keys_dir: Option<&Path>) -> Result<SigningKey, String> {
    if let Ok(val) = std::env::var("ARKHE_AP2_ROLE_SIGNING_KEY_HEX") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            let seed = decode_hex_32(trimmed, "ARKHE_AP2_ROLE_SIGNING_KEY_HEX")?;
            return Ok(SigningKey::from_bytes(&seed));
        }
    }
    if let Some(dir) = keys_dir {
        fs::create_dir_all(dir)
            .map_err(|e| format!("failed to create keys_dir {}: {e}", dir.display()))?;
        let path = dir.join("ap2-role.key.hex");
        if path.exists() {
            let text = fs::read_to_string(&path)
                .map_err(|e| format!("failed reading key {}: {e}", path.display()))?;
            let seed = decode_hex_32(&text, "ap2-role.key.hex")?;
            return Ok(SigningKey::from_bytes(&seed));
        }
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        fs::write(&path, hex::encode(seed))
            .map_err(|e| format!("failed writing key {}: {e}", path.display()))?;
        return Ok(SigningKey::from_bytes(&seed));
    }
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    Ok(SigningKey::from_bytes(&seed))
}

async fn run(cli: Cli) -> Result<(), String> {
    let listen = cli
        .listen
        .or_else(|| std::env::var("ARKHE_AP2_ROLE_LISTEN").ok())
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:8791".to_string());
    let role_id = cli
        .role_id
        .or_else(|| std::env::var("ARKHE_AP2_ROLE_ID").ok())
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "arkhe-ap2-role-1".to_string());
    let config_path = cli
        .config
        .or_else(|| {
            std::env::var("ARKHE_AP2_ROLE_CONFIG")
                .ok()
                .map(PathBuf::from)
        })
        .ok_or_else(|| "--config or ARKHE_AP2_ROLE_CONFIG is required".to_string())?;
    let keys_dir = cli.keys_dir.or_else(|| {
        std::env::var("ARKHE_AP2_ROLE_KEYS_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
    });
    let challenge_ttl_secs = match cli.challenge_ttl_secs {
        Some(ttl) => ttl,
        None => match std::env::var("ARKHE_AP2_CHALLENGE_TTL_SECS") {
            Ok(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<i64>()
                .map_err(|e| format!("invalid ARKHE_AP2_CHALLENGE_TTL_SECS: {e}"))?,
            _ => DEFAULT_CHALLENGE_TTL_SECS,
        },
    };

    let raw_cfg = fs::read_to_string(&config_path).map_err(|e| {
        format!(
            "failed reading AP2 role config {}: {e}",
            config_path.display()
        )
    })?;
    let cfg_file: Ap2RoleConfigFile =
        serde_json::from_str(&raw_cfg).map_err(|e| format!("invalid AP2 role config JSON: {e}"))?;

    let trusted_issuer_keys = decode_key_map(cfg_file.trusted_issuer_keys, "trusted_issuer_keys")?;
    let trusted_checkout_keys =
        decode_key_map(cfg_file.trusted_checkout_keys, "trusted_checkout_keys")?;
    let role_signing_key = load_or_create_role_key(keys_dir.as_deref())?;

    let verifier = Arc::new(
        Ap2RoleVerifier::new(Ap2RoleVerifierConfig {
            role_id,
            role_signing_key,
            trusted_issuer_keys,
            trusted_checkout_keys,
        })?
        .with_challenge_ttl(challenge_ttl_secs)?,
    );

    let telemetry = arkhe_runtime::telemetry::init("arkhe-ap2-role").await?;
    let role_id = verifier.role_id().to_owned();
    let role_vk_hex = hex::encode(verifier.role_public_key());
    let app = arkhe_runtime::telemetry::instrument_http(ap2_role_service_router(verifier));

    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .map_err(|e| format!("failed binding {listen}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed reading local addr: {e}"))?;

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "listening",
            "roleId": role_id,
            "rolePublicKeyHex": role_vk_hex,
            "listenAddr": local_addr.to_string(),
            "challengeTtlSecs": challenge_ttl_secs,
        }))
        .unwrap()
    );

    let res = axum::serve(listener, app)
        .await
        .map_err(|e| format!("arkhe-ap2-role server error: {e}"));
    if let Some(guard) = telemetry {
        let _ = tokio::task::spawn_blocking(move || guard.shutdown()).await;
    }
    res
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
