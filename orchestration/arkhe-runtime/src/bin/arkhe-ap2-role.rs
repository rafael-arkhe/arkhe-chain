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
    ap2_role_service_router, Ap2RoleVerifier, Ap2RoleVerifierConfig, PgAp2NonceStore,
    DEFAULT_CHALLENGE_TTL_SECS,
};
use arkhe_runtime::key_custody::{decode_hex_32, load_signing_key_file};
use clap::Parser;
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::json;

#[derive(Parser)]
#[command(
    name = "arkhe-ap2-role",
    about = "Standalone AP2 v0.2 role verifier HTTP service with PostgreSQL-persisted single-use kb+jwt challenge nonces"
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
    /// Path to 32-byte hex Ed25519 role signing key file (owner-only 0600; or ARKHE_AP2_ROLE_SIGNING_KEY_PATH).
    #[arg(long)]
    signing_key: Option<PathBuf>,
    /// Optional directory containing `ap2-role.key.hex` (owner-only 0600; or ARKHE_AP2_ROLE_KEYS_DIR; never auto-generates keys).
    #[arg(long)]
    keys_dir: Option<PathBuf>,
    /// PostgreSQL connection URL for durable AP2 challenge nonces (or ARKHE_AP2_DATABASE_URL / DATABASE_URL).
    #[arg(long)]
    kms_key_id: Option<String>,
    /// Pinned Ed25519 public key (64 hex chars) of the KMS/HSM role key (or ARKHE_AP2_ROLE_KMS_PUBLIC_KEY_HEX).
    #[arg(long)]
    kms_public_key_hex: Option<String>,
    /// Optional environment variable holding the bearer token for KMS authentication (or ARKHE_AP2_ROLE_KMS_TOKEN_ENV).
    #[arg(long)]
    kms_token_env: Option<String>,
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

fn decode_hex_32(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(raw.trim()).map_err(|e| format!("invalid hex for {label}: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must decode to exactly 32 bytes"))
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

fn resolve_role_key_path(
    signing_key: Option<&Path>,
    keys_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(path) = signing_key {
        return Ok(path.to_path_buf());
    }
    if let Ok(path) = std::env::var("ARKHE_AP2_ROLE_SIGNING_KEY_PATH") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Some(dir) = keys_dir {
        return Ok(dir.join("ap2-role.key.hex"));
    }
    Err(
        "AP2 role signing key file is required (--signing-key, ARKHE_AP2_ROLE_SIGNING_KEY_PATH, or --keys-dir / ARKHE_AP2_ROLE_KEYS_DIR containing 0600 ap2-role.key.hex)"
            .into(),
    )
}

fn load_role_key(
    signing_key: Option<&Path>,
    keys_dir: Option<&Path>,
) -> Result<SigningKey, String> {
    let path = resolve_role_key_path(signing_key, keys_dir)?;
    load_signing_key_file(&path, "ap2-role.key.hex")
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
    let database_url = cli
        .database_url
        .or_else(|| std::env::var("ARKHE_AP2_ROLE_DATABASE_URL").ok())
        .or_else(|| std::env::var("DATABASE_URL").ok())
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            "--database-url, ARKHE_AP2_DATABASE_URL, or DATABASE_URL is required for PostgreSQL AP2 nonce persistence"
                .to_string()
        })?;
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
    let role_signing_key = load_role_key(cli.signing_key.as_deref(), keys_dir.as_deref())?;
    let nonce_store = PgAp2NonceStore::connect(&database_url).await?;

    let verifier = Arc::new(
        Ap2RoleVerifier::with_pg_nonce_store(
            Ap2RoleVerifierConfig {
                role_id,
                role_signing_key,
                trusted_issuer_keys,
                trusted_checkout_keys,
            },
            nonce_store,
        )?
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
