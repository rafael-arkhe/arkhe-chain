//! Standalone `arkhe-custody` daemon backed by PostgreSQL.
//!
//! Refuses startup if any raw Bitcoin private key environment variables are present,
//! connects to PostgreSQL (`DATABASE_URL`), runs embedded migrations, and serves
//! authenticated commit and proof-lookup APIs for `arkhe-ask`.

use arkhe_chain::{
    validate_bitcoin_custody_env, BitcoinBroadcastPolicy, HttpBitcoinRpc, HttpPsbtHsmSigner,
    HttpRekorSubmitter, RekorEntrySigner,
};
use arkhe_custody::revocation::HttpRevocationFetcher;
use arkhe_custody::service::{
    build_router, BitcoinRail, CustodyAppState, CustodyService, HttpKmsCheckpointSigner,
    HttpTsaClient, LiveBitcoinRail, LiveRekorRail, RekorRail,
};
use arkhe_custody::store::PgCustodyStore;
use arkhe_verify_core::rfc3161::validate_x509_cert_der;
use arkhe_verify_core::snapshot_checkpoint::SnapshotCheckpointTrust;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info};

/// Remote HTTP KMS signer adapter for Rekor `hashedrekord` entries (zero raw keys in env).
struct HttpRekorKmsSigner {
    endpoint: String,
    bearer_token: String,
    key_id: String,
    public_key_pem_b64: String,
}

impl RekorEntrySigner for HttpRekorKmsSigner {
    fn sign_hashedrekord_digest(
        &self,
        artifact_sha256: &[u8; 32],
    ) -> Result<(String, String), arkhe_chain::ChainError> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| arkhe_chain::ChainError::RpcUnavailable)?;
        let resp = client
            .post(&self.endpoint)
            .bearer_auth(&self.bearer_token)
            .json(&serde_json::json!({
                "key_id": self.key_id,
                "digest_b64": STANDARD.encode(artifact_sha256),
            }))
            .send()
            .map_err(|_| arkhe_chain::ChainError::RpcUnavailable)?;
        if !resp.status().is_success() {
            return Err(arkhe_chain::ChainError::RpcAuth);
        }
        #[derive(serde::Deserialize)]
        struct SignResp {
            signature_b64: String,
        }
        let body: SignResp = resp
            .json()
            .map_err(|_| arkhe_chain::ChainError::RpcUnavailable)?;
        Ok((body.signature_b64, self.public_key_pem_b64.clone()))
    }
}

fn require_env(name: &str) -> Result<String, String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("missing required environment variable {name}"))
}

fn parse_tsa_trust_anchors_b64(raw: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut anchors = Vec::new();
    for (idx, part) in raw.split(',').enumerate() {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            return Err(format!(
                "ARKHE_TSA_ROOT_DER_B64 entry [{idx}] must not be empty"
            ));
        }
        let der = STANDARD
            .decode(trimmed)
            .map_err(|e| format!("ARKHE_TSA_ROOT_DER_B64 entry [{idx}] invalid base64: {e}"))?;
        validate_x509_cert_der(&der)
            .map_err(|e| format!("ARKHE_TSA_ROOT_DER_B64 entry [{idx}] invalid X.509 DER: {e}"))?;
        anchors.push(der);
    }
    if anchors.is_empty() {
        return Err(
            "ARKHE_TSA_ROOT_DER_B64 must contain at least one DER X.509 certificate".into(),
        );
    }
    Ok(anchors)
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "arkhe_custody=info".into()),
        )
        .init();

    // Refuse raw private key environment variables (Bitcoin signing MUST use isolated PSBT/HSM).
    if let Err(err) = validate_bitcoin_custody_env(|k| std::env::var(k).ok()) {
        error!("Refusing startup due to forbidden raw private key env var: {err}");
        std::process::exit(1);
    }

    let database_url = match require_env("DATABASE_URL") {
        Ok(v) => v,
        Err(e) => {
            error!("{e}");
            std::process::exit(1);
        }
    };
    let bearer_token = match require_env("ARKHE_CUSTODY_TOKEN") {
        Ok(v) => v,
        Err(e) => {
            error!("{e}");
            std::process::exit(1);
        }
    };
    let kms_endpoint = match require_env("ARKHE_KMS_ENDPOINT") {
        Ok(v) => v,
        Err(e) => {
            error!("{e}");
            std::process::exit(1);
        }
    };
    let kms_token = match require_env("ARKHE_KMS_TOKEN") {
        Ok(v) => v,
        Err(e) => {
            error!("{e}");
            std::process::exit(1);
        }
    };
    let kms_key_id =
        std::env::var("ARKHE_KMS_KEY_ID").unwrap_or_else(|_| "arkhe-custody-v1".into());
    let tsa_endpoint = match require_env("ARKHE_TSA_URL") {
        Ok(v) => v,
        Err(e) => {
            error!("{e}");
            std::process::exit(1);
        }
    };
    let snapshot_pubkey_hex = match require_env("ARKHE_SNAPSHOT_PUBKEY_HEX") {
        Ok(v) => v,
        Err(e) => {
            error!("{e}");
            std::process::exit(1);
        }
    };
    let mut snapshot_pk = [0u8; 32];
    if hex::decode_to_slice(snapshot_pubkey_hex.trim(), &mut snapshot_pk).is_err() {
        error!("ARKHE_SNAPSHOT_PUBKEY_HEX must be 64 hex chars (32-byte Ed25519 verifying key)");
        std::process::exit(1);
    }
    let snapshot_trust = SnapshotCheckpointTrust::single_key("default", snapshot_pk);
    let tsa_root_b64 = match require_env("ARKHE_TSA_ROOT_DER_B64") {
        Ok(v) => v,
        Err(e) => {
            error!("{e}");
            std::process::exit(1);
        }
    };
    let tsa_trust_anchors_der = match parse_tsa_trust_anchors_b64(&tsa_root_b64) {
        Ok(anchors) => anchors,
        Err(e) => {
            error!("Refusing startup due to invalid ARKHE_TSA_ROOT_DER_B64: {e}");
            std::process::exit(1);
        }
    };

    let pool = match PgPoolOptions::new()
        .max_connections(16)
        .connect(&database_url)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            error!("Failed to connect to PostgreSQL: {e}");
            std::process::exit(1);
        }
    };
    let store = Arc::new(PgCustodyStore::new(pool));
    if let Err(e) = store.run_migrations().await {
        error!("Failed to run arkhe-custody migrations: {e}");
        std::process::exit(1);
    }

    let kms_signer = Arc::new(
        HttpKmsCheckpointSigner::new(
            &kms_endpoint,
            &kms_token,
            &kms_key_id,
            Duration::from_secs(10),
        )
        .expect("KMS client init"),
    );
    let tsa_client = Arc::new(
        HttpTsaClient::new(
            &tsa_endpoint,
            std::env::var("ARKHE_TSA_TOKEN").ok(),
            Duration::from_secs(15),
        )
        .expect("TSA client init"),
    );
    let require_collateral = std::env::var("ARKHE_REQUIRE_REVOCATION_COLLATERAL")
        .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
        .unwrap_or(true);
    let revocation_fetcher = Arc::new(
        HttpRevocationFetcher::new(Duration::from_secs(10), require_collateral)
            .expect("revocation fetcher init")
            .with_trust_anchors(tsa_trust_anchors_der.clone()),
    );

    let rekor_rail: Option<Arc<dyn RekorRail>> = match (
        std::env::var("ARKHE_REKOR_URL").ok(),
        std::env::var("ARKHE_REKOR_PUBKEY_PEM_B64").ok(),
    ) {
        (Some(url), Some(pub_pem_b64)) if !url.trim().is_empty() => {
            let origin = std::env::var("ARKHE_REKOR_ORIGIN")
                .unwrap_or_else(|_| "rekor.sigstore.dev - 1193050959916656506".into());
            let mut submitter = HttpRekorSubmitter::new(url, origin);
            if let Ok(root_json) = std::env::var("ARKHE_REKOR_TRUSTED_ROOT_JSON") {
                if !root_json.trim().is_empty() {
                    submitter = submitter.with_trusted_root_json(root_json);
                }
            }
            let signer = Arc::new(HttpRekorKmsSigner {
                endpoint: kms_endpoint.clone(),
                bearer_token: kms_token.clone(),
                key_id: kms_key_id.clone(),
                public_key_pem_b64: pub_pem_b64,
            });
            Some(Arc::new(LiveRekorRail::new(submitter, signer)))
        }
        _ => None,
    };

    let bitcoin_rail: Option<Arc<dyn BitcoinRail>> = match (
        std::env::var("ARKHE_BTC_RPC_URL").ok(),
        std::env::var("ARKHE_BTC_HSM_URL").ok(),
        std::env::var("ARKHE_BTC_HSM_TOKEN").ok(),
    ) {
        (Some(rpc_url), Some(hsm_url), Some(hsm_token)) if !rpc_url.trim().is_empty() => {
            let mut rpc = HttpBitcoinRpc::new(rpc_url);
            if let Ok(token) = std::env::var("ARKHE_BTC_RPC_TOKEN") {
                if !token.trim().is_empty() {
                    rpc = rpc.with_bearer_token(token);
                }
            }
            let signer = Arc::new(HttpPsbtHsmSigner::new(hsm_url, hsm_token));
            let policy = BitcoinBroadcastPolicy::default();
            Some(Arc::new(LiveBitcoinRail::new(rpc, policy, signer)))
        }
        _ => None,
    };

    let service = Arc::new(CustodyService::new(
        store,
        snapshot_trust,
        kms_signer,
        tsa_client,
        tsa_trust_anchors_der,
        revocation_fetcher,
        rekor_rail,
        bitcoin_rail,
    ));
    let state = Arc::new(CustodyAppState {
        service,
        bearer_token,
    });
    let app = build_router(state);

    let bind_addr = std::env::var("ARKHE_CUSTODY_BIND").unwrap_or_else(|_| "127.0.0.1:8090".into());
    info!("arkhe-custody listening on {bind_addr}");
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .expect("bind arkhe-custody listener");
    axum::serve(listener, app)
        .await
        .expect("serve arkhe-custody");
}
