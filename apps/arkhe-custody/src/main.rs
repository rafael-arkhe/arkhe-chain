//! Standalone `arkhe-custody` daemon backed by PostgreSQL.
//!
//! Refuses startup if any raw Bitcoin private key environment variables are present,
//! connects to PostgreSQL (`DATABASE_URL`) under a least-privilege role without running
//! runtime DDL/migrations, and serves authenticated commit and proof-lookup APIs for `arkhe-ask`.

use arkhe_chain::{
    validate_bitcoin_custody_env, BitcoinBroadcastPolicy, HttpBitcoinRpc, HttpPsbtHsmSigner,
    HttpRekorSubmitter, RekorEntrySigner,
};
use arkhe_custody::revocation::HttpRevocationFetcher;
use arkhe_custody::service::{
    build_health_registry, build_router_with_health, validate_custody_service_url, BitcoinRail,
    CustodyAppState, CustodyService, HttpKmsCheckpointSigner, HttpTsaClient, LiveBitcoinRail,
    LiveRekorRail, RekorRail,
};
use arkhe_custody::store::PgCustodyStore;
use arkhe_custody::worker::{AnchorWorker, AnchorWorkerConfig};
use arkhe_verify_core::snapshot_checkpoint::SnapshotCheckpointTrust;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::io::Read as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info};

/// Timeout padrão de conexão TCP/TLS para o cliente KMS síncrono do trilho Rekor.
const REKOR_KMS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Tamanho máximo permitido (64 KiB) para corpo de resposta JSON do KMS do trilho Rekor.
const MAX_REKOR_KMS_RESPONSE_BYTES: usize = 64 * 1024;

/// Remote HTTP KMS signer adapter for Rekor `hashedrekord` entries (zero raw keys in env).
struct HttpRekorKmsSigner {
    endpoint: reqwest::Url,
    bearer_token: String,
    key_id: String,
    public_key_pem_b64: String,
    client: reqwest::blocking::Client,
}

impl HttpRekorKmsSigner {
    fn new(
        endpoint: &str,
        bearer_token: String,
        key_id: String,
        public_key_pem_b64: String,
    ) -> Result<Self, arkhe_chain::ChainError> {
        let validated_url = validate_custody_service_url(endpoint)
            .map_err(|_| arkhe_chain::ChainError::RpcUnavailable)?;
        let allow_loopback = validated_url.host_str().is_some_and(|host| {
            let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
            host_lower == "localhost"
                || host_lower.ends_with(".localhost")
                || host_lower
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(arkhe_core::egress::is_loopback_ip)
        });
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(arkhe_core::egress::SafeEgressResolver::new(
                allow_loopback,
            )))
            .connect_timeout(REKOR_KMS_CONNECT_TIMEOUT)
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| arkhe_chain::ChainError::RpcUnavailable)?;
        Ok(Self {
            endpoint: validated_url,
            bearer_token,
            key_id,
            public_key_pem_b64,
            client,
        })
    }
}

fn read_blocking_body_bounded(
    resp: &mut reqwest::blocking::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, arkhe_chain::ChainError> {
    if let Some(content_len) = resp.content_length() {
        if content_len > max_bytes as u64 {
            return Err(arkhe_chain::ChainError::RpcUnavailable);
        }
    }
    let mut bytes = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = resp
            .read(&mut buf)
            .map_err(|_| arkhe_chain::ChainError::RpcUnavailable)?;
        if n == 0 {
            break;
        }
        if bytes.len().saturating_add(n) > max_bytes {
            return Err(arkhe_chain::ChainError::RpcUnavailable);
        }
        bytes.extend_from_slice(&buf[..n]);
    }
    Ok(bytes)
}

impl RekorEntrySigner for HttpRekorKmsSigner {
    fn sign_hashedrekord_digest(
        &self,
        artifact_sha256: &[u8; 32],
    ) -> Result<(String, String), arkhe_chain::ChainError> {
        let mut req = self
            .client
            .post(self.endpoint.clone())
            .bearer_auth(&self.bearer_token)
            .json(&serde_json::json!({
                "key_id": self.key_id,
                "digest_b64": STANDARD.encode(artifact_sha256),
            }));
        for (name, value) in arkhe_telemetry::current_w3c_headers() {
            req = req.header(name, value);
        }
        let mut resp = req
            .send()
            .map_err(|_| arkhe_chain::ChainError::RpcUnavailable)?;
        if resp.status().is_redirection() {
            return Err(arkhe_chain::ChainError::RpcUnavailable);
        }
        if !resp.status().is_success() {
            return Err(arkhe_chain::ChainError::RpcAuth);
        }
        let raw_bytes = read_blocking_body_bounded(&mut resp, MAX_REKOR_KMS_RESPONSE_BYTES)?;
        #[derive(serde::Deserialize)]
        struct SignResp {
            signature_b64: String,
        }
        let body: SignResp = serde_json::from_slice(&raw_bytes)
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

fn parse_bool_env(raw: Option<&str>, default: bool) -> bool {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        Some(v) => matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        None => default,
    }
}

fn parse_sweep_tenants_env(raw: Option<&str>) -> Vec<String> {
    raw.map(|v| {
        v.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

fn parse_allowed_revocation_hosts_env(raw: Option<&str>) -> Vec<String> {
    raw.map(|v| {
        v.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

fn validate_der_sequence(der: &[u8]) -> Result<(), String> {
    if der.len() < 4 || der[0] != 0x30 {
        return Err("certificate is not a DER SEQUENCE".into());
    }
    let (header_len, content_len) = if der[1] & 0x80 == 0 {
        (2usize, der[1] as usize)
    } else {
        let len_bytes = (der[1] & 0x7f) as usize;
        if len_bytes == 0 || len_bytes > 4 || der.len() < 2 + len_bytes {
            return Err("invalid DER length encoding".into());
        }
        let mut len = 0usize;
        for &b in &der[2..2 + len_bytes] {
            len = (len << 8) | (b as usize);
        }
        (2 + len_bytes, len)
    };
    if content_len == 0 || header_len.checked_add(content_len) != Some(der.len()) {
        return Err("DER SEQUENCE length does not match buffer size".into());
    }
    Ok(())
}

fn parse_tsa_trust_anchors_der(raw: &str) -> Result<Vec<Vec<u8>>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("ARKHE_TSA_ROOT_DER_B64 must not be empty".into());
    }
    let mut anchors = Vec::new();
    for (idx, part) in trimmed.split(',').enumerate() {
        let b64 = part.trim();
        if b64.is_empty() {
            return Err(format!("ARKHE_TSA_ROOT_DER_B64 entry #{idx} is empty"));
        }
        let der = STANDARD
            .decode(b64)
            .map_err(|e| format!("ARKHE_TSA_ROOT_DER_B64 entry #{idx} is not valid base64: {e}"))?;
        validate_der_sequence(&der).map_err(|e| {
            format!("ARKHE_TSA_ROOT_DER_B64 entry #{idx} is not a valid DER certificate: {e}")
        })?;
        anchors.push(der);
    }
    if anchors.is_empty() {
        return Err("ARKHE_TSA_ROOT_DER_B64 must contain at least one DER certificate".into());
    }
    Ok(anchors)
}

#[tokio::main]
async fn main() {
    let telemetry = match arkhe_telemetry::init_http_runtime(
        arkhe_telemetry::RuntimeBootstrapConfig::new("arkhe-custody", "info,arkhe_custody=info"),
    )
    .await
    {
        Ok(guard) => guard,
        Err(err) => {
            eprintln!("falha ao inicializar telemetria de arkhe-custody: {err}");
            std::process::exit(1);
        }
    };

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
    let tsa_trust_anchors_der = match parse_tsa_trust_anchors_der(&tsa_root_b64) {
        Ok(anchors) => anchors,
        Err(e) => {
            error!("{e}");
            std::process::exit(1);
        }
    };

    let pool = match arkhe_sql::pool::connect(&database_url, 16).await {
        Ok(p) => p,
        Err(e) => {
            error!("Failed to connect to PostgreSQL: {e}");
            std::process::exit(1);
        }
    };
    let pool_for_shutdown = pool.clone();
    let sweep_tenants =
        parse_sweep_tenants_env(std::env::var("ARKHE_ANCHOR_SWEEP_TENANTS").ok().as_deref());
    let store = Arc::new(PgCustodyStore::new(pool).with_sweep_tenants(sweep_tenants));
    if let Err(e) = store.verify_ready().await {
        error!("arkhe-custody schema readiness check failed (run arkhe-sql-migrate first): {e}");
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
    let allowed_revocation_hosts = parse_allowed_revocation_hosts_env(
        std::env::var("ARKHE_ALLOWED_REVOCATION_HOSTS")
            .ok()
            .as_deref(),
    );
    let revocation_fetcher = Arc::new(
        HttpRevocationFetcher::new(Duration::from_secs(10), require_collateral)
            .expect("revocation fetcher init")
            .with_trust_anchors(tsa_trust_anchors_der.clone())
            .with_allowed_revocation_hosts(allowed_revocation_hosts),
    );

    let rekor_rail: Option<Arc<dyn RekorRail>> = match (
        std::env::var("ARKHE_REKOR_URL").ok(),
        std::env::var("ARKHE_REKOR_PUBKEY_PEM_B64").ok(),
    ) {
        (Some(url), Some(pub_pem_b64)) if !url.trim().is_empty() => {
            let origin = std::env::var("ARKHE_REKOR_ORIGIN")
                .unwrap_or_else(|_| "rekor.sigstore.dev - 1193050959916656506".into());
            let mut submitter = HttpRekorSubmitter::new(url, origin).expect("rekor submitter init");
            if let Ok(root_json) = std::env::var("ARKHE_REKOR_TRUSTED_ROOT_JSON") {
                if !root_json.trim().is_empty() {
                    submitter = submitter.with_trusted_root_json(root_json);
                }
            }
            let signer = Arc::new(
                HttpRekorKmsSigner::new(
                    &kms_endpoint,
                    kms_token.clone(),
                    kms_key_id.clone(),
                    pub_pem_b64,
                )
                .expect("Rekor KMS signer init"),
            );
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

    let eager_external_anchoring = parse_bool_env(
        std::env::var("ARKHE_EAGER_EXTERNAL_ANCHORING")
            .ok()
            .as_deref(),
        false,
    );
    let worker_config = AnchorWorkerConfig::default();
    let (anchor_tx, anchor_rx) = AnchorWorker::channel(worker_config.channel_capacity);

    let service = Arc::new(
        CustodyService::new(
            store,
            snapshot_trust,
            kms_signer,
            tsa_client,
            tsa_trust_anchors_der,
            revocation_fetcher,
            rekor_rail,
            bitcoin_rail,
        )
        .with_eager_external_anchoring(eager_external_anchoring)
        .with_anchor_sender(anchor_tx),
    );
    let worker_handle = if service.has_external_rails() {
        Some(AnchorWorker::spawn(
            Arc::clone(&service),
            anchor_rx,
            worker_config,
        ))
    } else {
        drop(anchor_rx);
        None
    };
    let draining = Arc::new(AtomicBool::new(false));
    let health_registry = build_health_registry(Arc::clone(&service), Arc::clone(&draining));
    let state = Arc::new(CustodyAppState {
        service,
        bearer_token,
    });
    let app = build_router_with_health(state, health_registry);

    let bind_addr = std::env::var("ARKHE_CUSTODY_BIND").unwrap_or_else(|_| "127.0.0.1:8090".into());
    info!(
        eager_external_anchoring,
        "arkhe-custody listening on {bind_addr}"
    );
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .expect("bind arkhe-custody listener");
    let draining_signal = Arc::clone(&draining);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            arkhe_telemetry::shutdown_signal().await;
            draining_signal.store(true, Ordering::SeqCst);
            info!("arkhe-custody shutdown signal received; draining active HTTP requests");
        })
        .await
        .expect("serve arkhe-custody");
    if let Some(handle) = worker_handle {
        handle.shutdown().await;
    }
    pool_for_shutdown.close().await;
    info!("arkhe-custody PostgreSQL pool closed cleanly");
    telemetry.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_verify_core::rfc3161::build_p256_tsa_chain_from_seeds;

    #[test]
    fn parse_tsa_trust_anchors_der_rejects_empty_or_invalid_and_accepts_valid_der() {
        assert!(parse_tsa_trust_anchors_der("").is_err());
        assert!(parse_tsa_trust_anchors_der("   ").is_err());
        assert!(parse_tsa_trust_anchors_der("not-valid-base64!!!").is_err());
        assert!(parse_tsa_trust_anchors_der(&STANDARD.encode(b"not-der")).is_err());
        // Truncated DER SEQUENCE
        assert!(parse_tsa_trust_anchors_der(&STANDARD.encode([0x30, 0x10, 0x01, 0x02])).is_err());

        let (root_der, _) =
            build_p256_tsa_chain_from_seeds(&[0x11; 32], &[0x22; 32], 1_760_000_000, 1_800_000_000)
                .unwrap();
        let encoded = STANDARD.encode(&root_der);
        let parsed = parse_tsa_trust_anchors_der(&encoded).unwrap();
        assert_eq!(parsed, vec![root_der.clone()]);

        let multi = format!("{encoded}, {encoded}");
        let parsed_multi = parse_tsa_trust_anchors_der(&multi).unwrap();
        assert_eq!(parsed_multi.len(), 2);
        assert_eq!(parsed_multi[0], root_der);
    }

    #[test]
    fn parse_bool_env_and_sweep_tenants_work_as_expected() {
        assert!(!parse_bool_env(None, false));
        assert!(parse_bool_env(None, true));
        assert!(parse_bool_env(Some("true"), false));
        assert!(parse_bool_env(Some("1"), false));
        assert!(parse_bool_env(Some("YES"), false));
        assert!(!parse_bool_env(Some("false"), true));
        assert!(!parse_bool_env(Some("0"), true));
        assert!(!parse_bool_env(Some("  "), false));

        assert_eq!(
            parse_sweep_tenants_env(Some(" tenant-a, ,tenant-b , tenant-c ")),
            vec!["tenant-a", "tenant-b", "tenant-c"]
        );
        assert!(parse_sweep_tenants_env(None).is_empty());
    }

    #[test]
    fn http_rekor_kms_signer_propagates_w3c_trace_headers() {
        use opentelemetry::{global, trace::TracerProvider as _};
        use opentelemetry_sdk::propagation::TraceContextPropagator;
        use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
        use std::collections::HashMap;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use tracing_subscriber::layer::SubscriberExt;

        global::set_text_map_propagator(TraceContextPropagator::new());
        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter)
            .build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("rekor-kms-test")));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let raw_req = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = r#"{"signature_b64":"U0lH"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
            raw_req
        });

        let expected_trace_id = "fedcba9876543210fedcba9876543210";
        let expected_tracestate = "arkhe=rekor-kms";
        let signer = HttpRekorKmsSigner::new(
            &format!("http://{addr}/v1/sign"),
            "rekor-kms-token".into(),
            "rekor-key-1".into(),
            "UEVN".into(),
        )
        .unwrap();

        tracing::subscriber::with_default(subscriber, || {
            let mut incoming = HashMap::new();
            incoming.insert(
                "traceparent".to_string(),
                format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
            );
            incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
            let span = tracing::info_span!("rekor.kms.sign");
            arkhe_telemetry::restore_parent(&span, &incoming);
            let _entered = span.enter();

            let (sig, pub_pem) = signer.sign_hashedrekord_digest(&[0x55; 32]).unwrap();
            assert_eq!(sig, "U0lH");
            assert_eq!(pub_pem, "UEVN");
        });

        let raw_request = server.join().unwrap().to_ascii_lowercase();
        assert!(
            raw_request.contains(&format!("traceparent: 00-{expected_trace_id}-")),
            "HttpRekorKmsSigner must propagate W3C traceparent, got:\n{raw_request}"
        );
        assert!(
            raw_request.contains(&format!("tracestate: {expected_tracestate}")),
            "HttpRekorKmsSigner must propagate W3C tracestate, got:\n{raw_request}"
        );

        provider.shutdown().unwrap();
    }

    #[test]
    fn parse_allowed_revocation_hosts_env_trims_and_skips_empty_entries() {
        assert_eq!(
            parse_allowed_revocation_hosts_env(Some(
                " crl.icpbrasil.gov.br, , ocsp.digicert.com , *.ca.example.com "
            )),
            vec![
                "crl.icpbrasil.gov.br",
                "ocsp.digicert.com",
                "*.ca.example.com"
            ]
        );
        assert!(parse_allowed_revocation_hosts_env(None).is_empty());
        assert!(parse_allowed_revocation_hosts_env(Some("  ,  ")).is_empty());
    }

    #[test]
    fn http_rekor_kms_signer_rejects_redirect_and_oversized_body() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Redirect 302 não pode ser seguido (Policy::none()).
        let redirect_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_srv = Arc::clone(&target_hits);

        target_listener.set_nonblocking(true).unwrap();
        let redirect_server = std::thread::spawn(move || {
            let (mut stream, _) = redirect_listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes());
        });
        let target_server = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_millis(300);
            while std::time::Instant::now() < deadline {
                if let Ok((mut stream, _)) = target_listener.accept() {
                    target_hits_srv.fetch_add(1, Ordering::SeqCst);
                    let body = r#"{"signature_b64":"U0lH"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let redirect_signer = HttpRekorKmsSigner::new(
            &format!("http://{redirect_addr}/v1/sign"),
            "tok".into(),
            "k1".into(),
            "UEVN".into(),
        )
        .unwrap();
        assert!(
            redirect_signer
                .sign_hashedrekord_digest(&[0x11; 32])
                .is_err(),
            "HttpRekorKmsSigner deve rejeitar redirect 302 com Policy::none()"
        );
        redirect_server.join().unwrap();
        target_server.join().unwrap();
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "Policy::none() não pode seguir redirect em HttpRekorKmsSigner"
        );

        // 2. Corpo acima de MAX_REKOR_KMS_RESPONSE_BYTES deve ser rejeitado.
        let oversized_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let oversized_addr = oversized_listener.local_addr().unwrap();
        let oversized_server = std::thread::spawn(move || {
            let (mut stream, _) = oversized_listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let pad = "A".repeat(MAX_REKOR_KMS_RESPONSE_BYTES + 128);
            let body = format!(r#"{{"signature_b64":"{pad}"}}"#);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        });

        let oversized_signer = HttpRekorKmsSigner::new(
            &format!("http://{oversized_addr}/v1/sign"),
            "tok".into(),
            "k1".into(),
            "UEVN".into(),
        )
        .unwrap();
        assert!(
            oversized_signer
                .sign_hashedrekord_digest(&[0x22; 32])
                .is_err(),
            "HttpRekorKmsSigner deve rejeitar resposta acima de MAX_REKOR_KMS_RESPONSE_BYTES"
        );
        oversized_server.join().unwrap();
    }

    #[test]
    fn http_rekor_kms_signer_reuses_keepalive_connection_and_rejects_invalid_endpoint_on_new() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::{AtomicUsize, Ordering};

        fn read_single_http_request(stream: &mut TcpStream) -> bool {
            let mut raw = Vec::new();
            let mut buf = [0u8; 2048];
            let header_end = loop {
                match stream.read(&mut buf) {
                    Ok(0) => return false,
                    Ok(n) => {
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    }
                    Err(_) => return false,
                }
            };
            let headers = String::from_utf8_lossy(&raw[..header_end]);
            let content_len = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while raw.len() < header_end + content_len {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => return false,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
            }
            true
        }

        // 1. Fail-closed na construção para URLs inválidas/proibidas antes de qualquer chamada.
        for bad_endpoint in [
            "://url-invalida",
            "ftp://127.0.0.1:8080/v1/sign",
            "http://user:pass@127.0.0.1:8080/v1/sign",
            "http://169.254.169.254/latest/meta-data",
        ] {
            assert!(
                HttpRekorKmsSigner::new(bad_endpoint, "tok".into(), "k1".into(), "UEVN".into())
                    .is_err(),
                "HttpRekorKmsSigner::new deve rejeitar endpoint inválido fail-closed: {bad_endpoint}"
            );
        }

        // 2. Duas assinaturas sequenciais devem reutilizar a mesma conexão TCP keep-alive.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_count_srv = Arc::clone(&accept_count);

        let server = std::thread::spawn(move || {
            let mut handled = 0usize;
            while handled < 2 {
                let (mut stream, _) = listener.accept().unwrap();
                accept_count_srv.fetch_add(1, Ordering::SeqCst);
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                while handled < 2 {
                    if !read_single_http_request(&mut stream) {
                        break;
                    }
                    handled += 1;
                    let body = format!(r#"{{"signature_b64":"U0lH{handled}"}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                    stream.flush().unwrap();
                }
            }
        });

        let signer = HttpRekorKmsSigner::new(
            &format!("http://{addr}/v1/sign"),
            "tok".into(),
            "k1".into(),
            "UEVN".into(),
        )
        .unwrap();

        let (sig1, pem1) = signer.sign_hashedrekord_digest(&[0x33; 32]).unwrap();
        let (sig2, pem2) = signer.sign_hashedrekord_digest(&[0x44; 32]).unwrap();
        assert_eq!(sig1, "U0lH1");
        assert_eq!(sig2, "U0lH2");
        assert_eq!(pem1, "UEVN");
        assert_eq!(pem2, "UEVN");

        server.join().unwrap();
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            1,
            "HttpRekorKmsSigner deve reutilizar a mesma conexão keep-alive entre chamadas"
        );
    }
}
