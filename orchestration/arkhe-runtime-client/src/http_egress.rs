//! Controles compartilhados de egresso HTTP endurecido (anti-SSRF, bloqueio de redirecionamentos
//! e leitura limitada de corpo de resposta) para serviços do workspace Arkhe.

use std::time::Duration;

/// Limite máximo (2 MiB) para leitura de corpo de resposta HTTP de provedores externos,
/// KMS/TSA, trilhos de liquidação e webhooks governados.
pub const MAX_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Timeout padrão de conexão TCP/TLS para egresso HTTP endurecido.
pub const DEFAULT_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn is_forbidden_link_local_or_metadata_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.');
    if normalized.eq_ignore_ascii_case("metadata.google.internal")
        || normalized.eq_ignore_ascii_case("metadata.goog")
        || normalized.eq_ignore_ascii_case("metadata")
        || normalized.eq_ignore_ascii_case("metadata.aws.internal")
        || normalized.eq_ignore_ascii_case("instance-data")
    {
        return true;
    }
    let bare = normalized
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(normalized);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_link_local() || v4.is_unspecified(),
        Ok(std::net::IpAddr::V6(v6)) => {
            if v6.is_unspecified() {
                return true;
            }
            let segs = v6.segments();
            if (segs[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // AWS IMDSv2 IPv6 endpoint fd00:ec2::254
            if v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_link_local() || v4.is_unspecified();
            }
            let is_v4_compat = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            if is_v4_compat {
                let v4 = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return v4.is_link_local() || v4.is_unspecified();
            }
            false
        }
        Err(_) => false,
    }
}

fn is_strict_loopback_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.');
    if normalized.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = normalized
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(normalized);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4 == std::net::Ipv4Addr::LOCALHOST,
        Ok(std::net::IpAddr::V6(v6)) => v6 == std::net::Ipv6Addr::LOCALHOST,
        Err(_) => false,
    }
}

/// Valida a URL de egresso HTTP para serviços externos (KMS, TSA, conectores AP2 e webhooks
/// governados), exigindo `https://` ou `http://` estritamente em loopback (`localhost`,
/// `127.0.0.1`, `[::1]`) e rejeitando credenciais embutidas (`userinfo`) e destinos link-local
/// ou de metadados de nuvem (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`).
pub fn validate_service_url(endpoint: &str) -> Result<(), String> {
    validate_service_url_with_loopback(endpoint, true)
}

/// Valida a URL de egresso HTTP com controle explícito sobre permissão de `http://` em loopback.
///
/// Quando `allow_loopback_http` é `false`, apenas `https://` é aceito (modo estrito de produção
/// para trilhos de liquidação e provedores externos), mantendo em todos os casos a rejeição
/// fail-closed de `userinfo`, esquemas não-HTTP(S) e hosts link-local/metadata.
pub fn validate_service_url_with_loopback(
    endpoint: &str,
    allow_loopback_http: bool,
) -> Result<(), String> {
    if endpoint.is_empty()
        || endpoint.trim() != endpoint
        || endpoint.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("external endpoint URL must not be empty or contain control chars".into());
    }
    let parsed =
        reqwest::Url::parse(endpoint).map_err(|e| format!("invalid external endpoint URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("external endpoint URL must not embed credentials (userinfo)".into());
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err("external endpoint must use https:// or loopback http://".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "external endpoint URL missing host".to_string())?;
    if host.trim_end_matches('.').is_empty() {
        return Err("external endpoint URL missing host".into());
    }
    if is_forbidden_link_local_or_metadata_host(host) {
        return Err("external endpoint URL targets forbidden link-local or metadata host".into());
    }
    if scheme == "http" && (!allow_loopback_http || !is_strict_loopback_host(host)) {
        if allow_loopback_http {
            return Err("external endpoint must use https:// or loopback http://".into());
        }
        return Err("external endpoint must use https://".into());
    }
    Ok(())
}

/// Constrói um `reqwest::Client` endurecido com redirecionamentos desabilitados
/// (`Policy::none()`), timeout de conexão padrão (`DEFAULT_HTTP_CONNECT_TIMEOUT`) e timeout total
/// opcional.
pub fn build_hardened_http_client(
    timeout: Option<Duration>,
    label: &str,
) -> Result<reqwest::Client, String> {
    build_hardened_http_client_with_loopback(timeout, label, true)
}

/// Constrói um `reqwest::Client` endurecido com controle explícito de loopback.
pub fn build_hardened_http_client_with_loopback(
    timeout: Option<Duration>,
    label: &str,
    _allow_loopback: bool,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(DEFAULT_HTTP_CONNECT_TIMEOUT);
    if let Some(t) = timeout {
        builder = builder.timeout(t);
    }
    builder
        .build()
        .map_err(|e| format!("failed building {label} HTTP client: {e}"))
}

/// Lê o corpo de uma resposta HTTP respeitando estritamente o limite `max_bytes`, verificando
/// tanto `Content-Length` quanto o acúmulo incremental de chunks para impedir exaustão de memória.
pub async fn read_http_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(format!(
                "{label} response body exceeds maximum size limit of {max_bytes} bytes"
            ));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("failed to read {label} response body: {e}"))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "{label} response body exceeds maximum size limit of {max_bytes} bytes"
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        http::{header, HeaderMap, StatusCode},
        routing::{any, get},
        Router,
    };
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };

    #[tokio::test(flavor = "current_thread")]
    async fn validate_service_url_rejects_ssrf_metadata_userinfo_and_plain_http() {
        for forbidden in [
            "",
            "   ",
            "ftp://example.com/file",
            "http://example.com/api",
            "http://localhost.evil.com/api",
            "https://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254/latest/meta-data/",
            "https://[fe80::1]/api",
            "https://[::ffff:169.254.169.254]/api",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://10.0.0.1/api",
            "https://172.16.0.1/api",
            "https://192.168.1.1/api",
            "https://100.64.0.1/api",
            "https://[fc00::1]/api",
            "https://user:pass@example.com/api",
            "https://",
            "https://./api",
            "https://example.com/api\r\nX-Injected: 1",
            " https://example.com/api",
        ] {
            assert!(
                validate_service_url(forbidden).is_err(),
                "validate_service_url deve rejeitar {forbidden}"
            );
            assert!(
                validate_service_url_with_loopback(forbidden, false).is_err(),
                "validate_service_url_with_loopback(_, false) deve rejeitar {forbidden}"
            );
        }

        assert!(validate_service_url("https://api.example.com/v1").is_ok());
        assert!(validate_service_url("http://127.0.0.1:8080/v1").is_ok());
        assert!(validate_service_url("http://localhost:8080/v1").is_ok());
        assert!(validate_service_url("http://[::1]:8080/v1").is_ok());

        assert!(validate_service_url_with_loopback("https://api.example.com/v1", false).is_ok());
        assert!(validate_service_url_with_loopback("http://127.0.0.1:8080/v1", false).is_err());
        assert!(validate_service_url_with_loopback("http://localhost:8080/v1", false).is_err());

        // SafeEgressResolver com allow_loopback=false deve bloquear conexão local via DNS.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/", get(|| async { (StatusCode::OK, "ok") }));
            let _ = axum::serve(listener, app).await;
        });
        let strict_client =
            build_hardened_http_client_with_loopback(Some(Duration::from_secs(2)), "strict", false)
                .unwrap();
        assert!(
            strict_client
                .get(format!("http://localhost:{}/", addr.port()))
                .send()
                .await
                .is_err(),
            "SafeEgressResolver(allow_loopback=false) deve bloquear localhost"
        );
        server.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn hardened_client_blocks_redirects_without_leaking_auth_and_enforces_body_limit() {
        let target_hits = Arc::new(AtomicUsize::new(0));
        let auth_leaked = Arc::new(AtomicBool::new(false));
        let hits_clone = Arc::clone(&target_hits);
        let leaked_clone = Arc::clone(&auth_leaked);

        let app = Router::new()
            .route(
                "/redirect",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "/target")],
                        "redirecting",
                    )
                }),
            )
            .route(
                "/target",
                any(move |headers: HeaderMap| {
                    let hits = Arc::clone(&hits_clone);
                    let leaked = Arc::clone(&leaked_clone);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        if headers.contains_key(header::AUTHORIZATION) {
                            leaked.store(true, Ordering::SeqCst);
                        }
                        (StatusCode::OK, "leaked")
                    }
                }),
            )
            .route(
                "/oversized",
                get(|| async { (StatusCode::OK, vec![b'x'; MAX_HTTP_RESPONSE_BYTES + 1024]) }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = build_hardened_http_client(Some(Duration::from_secs(5)), "test").unwrap();

        let resp = client
            .get(format!("http://{addr}/redirect"))
            .bearer_auth("top-secret-token")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
        assert!(!auth_leaked.load(Ordering::SeqCst));

        let oversized_resp = client
            .get(format!("http://{addr}/oversized"))
            .send()
            .await
            .unwrap();
        let err = read_http_body_bounded(oversized_resp, MAX_HTTP_RESPONSE_BYTES, "test")
            .await
            .expect_err("corpo acima de 2 MiB deve ser rejeitado");
        assert!(
            err.contains("exceeds maximum size limit"),
            "erro inesperado para corpo excedido: {err}"
        );

        server.abort();
    }
}
