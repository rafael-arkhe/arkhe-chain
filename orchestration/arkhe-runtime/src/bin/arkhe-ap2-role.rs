//! Standalone external AP2 v0.2 role verifier service (`arkhe-ap2-role`).
//!
//! Speaks `arkhe-ap2-payment-role@1`:
//! - `GET /health`
//! - `POST /v1/ap2/challenge` — issues single-use `kb+jwt` challenge nonces persisted in PostgreSQL
//! - `POST /v1/ap2/attest` — verifies SD-JWT, selective disclosures, `kb+jwt`
//!   (including atomic single-use nonce consumption), and `checkout_jwt`, returning a
//!   KMS/HSM-signed `Ap2RoleAttestation`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use arkhe_runtime::{
    ap2_role_connector::{
        ap2_role_service_router, Ap2RoleVerifier, PgAp2NonceStore, DEFAULT_CHALLENGE_TTL_SECS,
    },
    canonical_submission::{CanonicalRuntimeSubmissionConfig, ProtectedActionEnvelopeInputs},
    http_auth::{FencingEpochGuard, HttpAuthConfig, JtiReplayCache},
    portable_wer::{HttpKmsBackend, KmsHsmSigner, WerSigner},
};
use clap::Parser;
use serde::Deserialize;
use serde_json::json;

#[derive(Parser)]
#[command(
    name = "arkhe-ap2-role",
    about = "Standalone AP2 v0.2 role verifier HTTP service with KMS signing and PostgreSQL single-use kb+jwt challenge nonces"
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
    /// PostgreSQL connection URL for persistent single-use challenge nonces (or ARKHE_AP2_ROLE_DATABASE_URL / DATABASE_URL).
    #[arg(long)]
    database_url: Option<String>,
    /// KMS/HSM HTTP endpoint URL for role attestation signing (or ARKHE_AP2_ROLE_KMS_URL).
    #[arg(long)]
    kms_url: Option<String>,
    /// KMS/HSM key identifier for role attestation signing (or ARKHE_AP2_ROLE_KMS_KEY_ID).
    #[arg(long)]
    kms_key_id: Option<String>,
    /// Pinned 32-byte hex Ed25519 public key for the KMS role signing key (or ARKHE_AP2_ROLE_KMS_PUBLIC_KEY_HEX).
    #[arg(long)]
    kms_public_key_hex: Option<String>,
    /// Optional environment variable name holding the bearer token for the KMS endpoint (or ARKHE_AP2_ROLE_KMS_TOKEN_ENV).
    #[arg(long)]
    kms_token_env: Option<String>,
    /// Challenge nonce TTL in seconds (1..=3600; or ARKHE_AP2_CHALLENGE_TTL_SECS).
    #[arg(long)]
    challenge_ttl_secs: Option<i64>,
    /// URL base do `arkhe-runtime` canônico para submissão governada de ações AP2 (ou ARKHE_RUNTIME_URL).
    #[arg(long)]
    runtime_url: Option<String>,
    /// Bearer token opcional para autenticação no `arkhe-runtime` canônico (ou ARKHE_RUNTIME_TOKEN).
    #[arg(long)]
    runtime_token: Option<String>,
    /// Submete imediatamente uma ação protegida ao pipeline canônico `POST /v1/work` e encerra.
    #[arg(long)]
    submit_protected_action: Option<String>,
    /// Rótulo epistêmico `τ` não auto-autorizante para `--submit-protected-action` (ou ARKHE_TAU_EPISTEMIC_LABEL).
    #[arg(long)]
    tau_epistemic_label: Option<String>,
    /// Identificador lexical P9 do manifesto do adaptador para `--submit-protected-action` (ou ARKHE_ADAPTER_MANIFEST_ID).
    #[arg(long)]
    adapter_manifest_id: Option<String>,
    /// Caminho para arquivo JSON com `AgiProtocolDispatchEnvelope` (`P9->P8->P7-HLC->P6`) (ou ARKHE_AGI_PROTOCOL_ENVELOPE_PATH).
    #[arg(long)]
    agi_protocol_envelope: Option<PathBuf>,
    /// Caminho opcional para arquivo JSON de `TelemetryInput` (omitido por padrão, sem telemetria sintética).
    #[arg(long)]
    telemetry_json: Option<PathBuf>,
    /// Chave secreta HMAC-SHA256 para autenticação delegada na borda HTTP (ou ARKHE_AP2_ROLE_DELEGATION_KEY / ARKHE_RUNTIME_DELEGATION_KEY).
    #[arg(long)]
    delegation_key: Option<String>,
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

const MIN_DELEGATION_KEY_BYTES: usize = 32;

fn load_delegation_auth_config(cli_key: Option<String>) -> Result<Arc<HttpAuthConfig>, String> {
    let raw = cli_key
        .or_else(|| std::env::var("ARKHE_AP2_ROLE_DELEGATION_KEY").ok())
        .or_else(|| std::env::var("ARKHE_RUNTIME_DELEGATION_KEY").ok())
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            "FAIL_CLOSED: --delegation-key, ARKHE_AP2_ROLE_DELEGATION_KEY ou ARKHE_RUNTIME_DELEGATION_KEY é obrigatório para autenticar a borda HTTP do arkhe-ap2-role"
                .to_string()
        })?;
    let key_bytes = raw.into_bytes();
    if key_bytes.len() < MIN_DELEGATION_KEY_BYTES {
        return Err(format!(
            "FAIL_CLOSED: chave de delegação HTTP deve ter pelo menos {MIN_DELEGATION_KEY_BYTES} bytes"
        ));
    }
    Ok(Arc::new(HttpAuthConfig {
        static_token: String::new(),
        static_actor: String::new(),
        allow_static_dev_token: false,
        delegation_key: Some(key_bytes),
        jti_replay_cache: Arc::new(JtiReplayCache::default()),
        fencing_epoch_guard: Arc::new(FencingEpochGuard::default()),
    }))
}

fn load_kms_role_signer(
    kms_url: Option<String>,
    kms_key_id: Option<String>,
    kms_public_key_hex: Option<String>,
    kms_token_env: Option<String>,
) -> Result<Arc<dyn WerSigner>, String> {
    let endpoint = kms_url
        .or_else(|| std::env::var("ARKHE_AP2_ROLE_KMS_URL").ok())
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            "FAIL_CLOSED: --kms-url ou ARKHE_AP2_ROLE_KMS_URL é obrigatório (geração efêmera de chaves não é permitida)"
                .to_string()
        })?;
    let key_id = kms_key_id
        .or_else(|| std::env::var("ARKHE_AP2_ROLE_KMS_KEY_ID").ok())
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            "FAIL_CLOSED: --kms-key-id ou ARKHE_AP2_ROLE_KMS_KEY_ID é obrigatório".to_string()
        })?;
    let pub_hex = kms_public_key_hex
        .or_else(|| std::env::var("ARKHE_AP2_ROLE_KMS_PUBLIC_KEY_HEX").ok())
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            "FAIL_CLOSED: --kms-public-key-hex ou ARKHE_AP2_ROLE_KMS_PUBLIC_KEY_HEX é obrigatório"
                .to_string()
        })?;
    let token_env = kms_token_env
        .or_else(|| std::env::var("ARKHE_AP2_ROLE_KMS_TOKEN_ENV").ok())
        .filter(|v| !v.trim().is_empty());
    let public_key = decode_hex_32(&pub_hex, "ARKHE_AP2_ROLE_KMS_PUBLIC_KEY_HEX")?;
    let backend = Arc::new(HttpKmsBackend::new(endpoint, token_env)?);
    let signer = KmsHsmSigner::new(key_id, public_key, backend)?;
    Ok(Arc::new(signer))
}

async fn run(cli: Cli) -> Result<(), String> {
    let canonical_cfg = CanonicalRuntimeSubmissionConfig::from_cli_or_env(
        cli.runtime_url.clone(),
        cli.runtime_token.clone(),
        "arkhe-ap2-role",
    );
    if let Some(action_summary) = cli.submit_protected_action.as_deref() {
        let cfg = canonical_cfg.ok_or_else(|| {
            "--runtime-url ou ARKHE_RUNTIME_URL é obrigatório para --submit-protected-action"
                .to_string()
        })?;
        let protected_inputs = ProtectedActionEnvelopeInputs::from_cli_or_env(
            cli.tau_epistemic_label,
            cli.adapter_manifest_id,
            cli.agi_protocol_envelope,
            cli.telemetry_json,
        )?;
        let client = cfg
            .build_client()
            .map_err(|e| format!("falha ao inicializar arkhe-runtime-client: {e}"))?;
        let resp = client
            .submit_protected_action(
                "payment",
                action_summary,
                Some("ap2-role"),
                protected_inputs.tau_epistemic_label,
                &protected_inputs.adapter_manifest_id,
                protected_inputs.agi_protocol_envelope,
                protected_inputs.telemetry,
            )
            .await
            .map_err(|e| format!("falha ao submeter ação AP2 ao pipeline canônico: {e}"))?;
        println!("{}", serde_json::to_string_pretty(&resp).unwrap());
        return Ok(());
    }
    let canonical_runtime_url = if let Some(cfg) = canonical_cfg.as_ref() {
        let _client = cfg
            .build_client()
            .map_err(|e| format!("configuração inválida de arkhe-runtime-client: {e}"))?;
        Some(cfg.runtime_url.clone())
    } else {
        None
    };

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
    let database_url = cli
        .database_url
        .or_else(|| std::env::var("ARKHE_AP2_DATABASE_URL").ok())
        .or_else(|| std::env::var("DATABASE_URL").ok())
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            "FAIL_CLOSED: --database-url, ARKHE_AP2_ROLE_DATABASE_URL ou DATABASE_URL é obrigatório para persistir nonces de desafio AP2"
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
    let auth_config = load_delegation_auth_config(cli.delegation_key)?;
    let role_signer = load_kms_role_signer(
        cli.kms_url,
        cli.kms_key_id,
        cli.kms_public_key_hex,
        cli.kms_token_env,
    )?;
    let nonce_store = PgAp2NonceStore::connect(&database_url).await?;
    nonce_store.verify_ready().await?;

    let verifier = Arc::new(
        Ap2RoleVerifier::new_with_signer_and_store(
            role_id,
            role_signer,
            trusted_issuer_keys,
            trusted_checkout_keys,
            Arc::new(nonce_store),
        )?
        .with_challenge_ttl(challenge_ttl_secs)?,
    );

    let telemetry = arkhe_runtime::telemetry::init("arkhe-ap2-role").await?;
    let role_id = verifier.role_id().to_owned();
    let role_vk_hex = hex::encode(verifier.role_public_key());
    let app =
        arkhe_runtime::telemetry::instrument_http(ap2_role_service_router(verifier, auth_config));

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
            "canonicalRuntimeUrl": canonical_runtime_url,
            "nonceStore": "postgresql",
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

#[cfg(test)]
mod tests {
    use super::load_delegation_auth_config;

    #[test]
    fn delegation_auth_config_fails_closed_when_missing_or_short() {
        let prev_ap2 = std::env::var("ARKHE_AP2_ROLE_DELEGATION_KEY").ok();
        let prev_rt = std::env::var("ARKHE_RUNTIME_DELEGATION_KEY").ok();
        std::env::remove_var("ARKHE_AP2_ROLE_DELEGATION_KEY");
        std::env::remove_var("ARKHE_RUNTIME_DELEGATION_KEY");

        let missing = load_delegation_auth_config(None)
            .expect_err("ausência de chave de delegação deve falhar fechado");
        assert!(missing.contains("FAIL_CLOSED"), "got: {missing}");

        let short = load_delegation_auth_config(Some("chave-curta-123".into()))
            .expect_err("chave curta deve falhar fechado");
        assert!(short.contains("FAIL_CLOSED"), "got: {short}");

        let valid =
            load_delegation_auth_config(Some("chave-delegacao-ap2-producao-32-bytes!".into()))
                .expect("chave válida >= 32 bytes deve ser aceita");
        assert!(!valid.allow_static_dev_token);
        assert!(valid.delegation_key.as_ref().is_some_and(|k| k.len() >= 32));

        match prev_ap2 {
            Some(v) => std::env::set_var("ARKHE_AP2_ROLE_DELEGATION_KEY", v),
            None => std::env::remove_var("ARKHE_AP2_ROLE_DELEGATION_KEY"),
        }
        match prev_rt {
            Some(v) => std::env::set_var("ARKHE_RUNTIME_DELEGATION_KEY", v),
            None => std::env::remove_var("ARKHE_RUNTIME_DELEGATION_KEY"),
        }
    }
}
