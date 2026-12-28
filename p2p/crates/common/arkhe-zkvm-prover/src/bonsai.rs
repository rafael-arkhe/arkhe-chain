use crate::{
    encode_canonical_risc0_seal, guest_image_id, sha256_bytes, verify_journal_header, ProofOutput,
    ProverError, MAX_BONSAI_RESPONSE_BYTES, RISC0_GROTH16_SELECTOR,
};
use reqwest::{redirect::Policy, Client, Response, StatusCode, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::net::IpAddr;
#[cfg(not(target_arch = "wasm32"))]
use std::net::SocketAddr;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;
use std::time::{Duration, Instant};

const RISC0_VERSION_HEADER: &str = "3.1.0";
const BONSAI_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const BONSAI_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadRes {
    url: String,
    #[serde(default)]
    uuid: String,
}

#[derive(Serialize)]
struct CreateSessionReq {
    img: String,
    input: String,
    assumptions: Vec<String>,
    execute_only: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateSessionRes {
    uuid: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionStatusRes {
    status: String,
    error_msg: Option<String>,
}

#[derive(Serialize)]
struct SnarkReq {
    session_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnarkStatusRes {
    status: String,
    output: Option<SnarkReceiptPayload>,
    error_msg: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnarkReceiptPayload {
    snark: Groth16SealJson,
    journal: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Groth16SealJson {
    a: [Vec<u8>; 2],
    b: [[Vec<u8>; 2]; 2],
    c: [Vec<u8>; 2],
}

fn flatten_groth16_seal(seal: &Groth16SealJson) -> Result<Vec<u8>, ProverError> {
    let mut out = Vec::with_capacity(256);
    for elem in &seal.a {
        if elem.len() != 32 {
            return Err(ProverError::ReceiptVerificationFailed(
                "elemento G1 A do selo Bonsai não tem 32 bytes".into(),
            ));
        }
        out.extend_from_slice(elem);
    }
    for pair in &seal.b {
        for elem in pair {
            if elem.len() != 32 {
                return Err(ProverError::ReceiptVerificationFailed(
                    "elemento G2 B do selo Bonsai não tem 32 bytes".into(),
                ));
            }
            out.extend_from_slice(elem);
        }
    }
    for elem in &seal.c {
        if elem.len() != 32 {
            return Err(ProverError::ReceiptVerificationFailed(
                "elemento G1 C do selo Bonsai não tem 32 bytes".into(),
            ));
        }
        out.extend_from_slice(elem);
    }
    Ok(out)
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback())
        }
    }
}

fn is_loopback_hostname(host_lower: &str) -> bool {
    host_lower == "localhost" || host_lower.ends_with(".localhost")
}

fn is_forbidden_hostname(host_lower: &str) -> bool {
    matches!(
        host_lower,
        "" | "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.internal"
            | "instance-data"
    ) || host_lower.ends_with(".internal")
        || host_lower.ends_with(".local")
}

fn is_loopback_url(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let host_lower = normalize_host(host);
    if let Ok(ip) = host_lower.parse::<IpAddr>() {
        return is_loopback_ip(ip);
    }
    is_loopback_hostname(&host_lower)
}

fn validate_egress_ip(ip: IpAddr, allow_loopback: bool) -> Result<(), String> {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_this_network = octets[0] == 0;
            let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
            let is_benchmark = octets[0] == 198 && (octets[1] & 0xfe) == 18;
            let is_reserved = octets[0] >= 240;

            if v4.is_unspecified()
                || is_this_network
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || is_benchmark
                || is_reserved
            {
                return Err(format!("IP não roteável bloqueado por anti-SSRF: {v4}"));
            }
            if v4.is_link_local() {
                return Err(format!(
                    "IP link-local/metadata bloqueado por anti-SSRF: {v4}"
                ));
            }
            if v4.is_private() || is_cgnat {
                return Err(format!("IP privado/interno bloqueado por anti-SSRF: {v4}"));
            }
            if !allow_loopback && v4.is_loopback() {
                return Err(format!("IP loopback bloqueado por anti-SSRF: {v4}"));
            }
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return validate_egress_ip(IpAddr::V4(mapped), allow_loopback);
            }
            let segs = v6.segments();
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
            let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
            let is_ipv4_compat = segs[0..6] == [0, 0, 0, 0, 0, 0] && !v6.is_loopback();

            if v6.is_unspecified() || v6.is_multicast() || is_doc || is_ipv4_compat {
                return Err(format!("IPv6 não roteável bloqueado por anti-SSRF: {v6}"));
            }
            if is_link_local {
                return Err(format!(
                    "IPv6 link-local/metadata bloqueado por anti-SSRF: {v6}"
                ));
            }
            if is_ula || is_site_local {
                return Err(format!("IPv6 privado/ULA bloqueado por anti-SSRF: {v6}"));
            }
            if !allow_loopback && v6.is_loopback() {
                return Err(format!("IPv6 loopback bloqueado por anti-SSRF: {v6}"));
            }
        }
    }
    Ok(())
}

fn validate_bonsai_url_common(
    raw: &str,
    allow_query: bool,
    allow_loopback: bool,
    required_loopback_port: Option<u16>,
    context: &str,
    map_err: impl Fn(String) -> ProverError,
) -> Result<(Url, bool), ProverError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(map_err(format!(
            "{context}: URL Bonsai não pode estar vazia"
        )));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(map_err(format!(
            "{context}: URL contém caracteres de controle inválidos"
        )));
    }
    let parsed =
        Url::parse(trimmed).map_err(|e| map_err(format!("{context}: URL malformada: {e}")))?;

    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(map_err(format!(
            "{context}: esquema de URL não permitido: {}",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(map_err(format!(
            "{context}: credenciais embutidas na URL não são permitidas"
        )));
    }
    if parsed.fragment().is_some() {
        return Err(map_err(format!(
            "{context}: URL Bonsai não pode conter fragmento (#)"
        )));
    }
    if !allow_query && parsed.query().is_some() {
        return Err(map_err(format!(
            "{context}: URL Bonsai não pode conter query string"
        )));
    }

    let Some(host_str) = parsed.host_str() else {
        return Err(map_err(format!("{context}: URL sem host")));
    };
    let host_lower = normalize_host(host_str);
    if is_forbidden_hostname(&host_lower) {
        return Err(map_err(format!(
            "{context}: host interno/metadata bloqueado por anti-SSRF: {host_lower}"
        )));
    }

    let effective_allow_loopback = allow_loopback && cfg!(any(test, debug_assertions));
    let is_loopback_name = is_loopback_hostname(&host_lower);
    if !effective_allow_loopback && is_loopback_name {
        return Err(map_err(format!(
            "{context}: host loopback bloqueado por anti-SSRF: {host_lower}"
        )));
    }

    let parsed_ip = host_lower.parse::<IpAddr>().ok();
    if let Some(ip) = parsed_ip {
        validate_egress_ip(ip, effective_allow_loopback)
            .map_err(|msg| map_err(format!("{context}: {msg}")))?;
    }

    let is_loopback = is_loopback_name || parsed_ip.is_some_and(is_loopback_ip);
    if parsed.scheme() == "http" && !is_loopback {
        return Err(map_err(format!(
            "{context}: HTTP em texto claro não é permitido para host não-loopback: {host_lower}"
        )));
    }
    if is_loopback {
        if let Some(expected_port) = required_loopback_port {
            if parsed.port_or_known_default() != Some(expected_port) {
                return Err(map_err(format!(
                    "{context}: porta loopback não autorizada por anti-SSRF"
                )));
            }
        }
    }

    Ok((parsed, is_loopback))
}

/// Valida fail-closed a URL base da API Bonsai (`BONSAI_API_URL`) contra SSRF.
pub(crate) fn validate_bonsai_endpoint_url(api_url: &str) -> Result<Url, ProverError> {
    let (parsed, _) = validate_bonsai_url_common(
        api_url,
        false,
        true,
        None,
        "BONSAI_API_URL",
        ProverError::InvalidConfig,
    )?;
    Ok(parsed)
}

fn host_matches_allowlist_entry(host: &str, raw_pattern: &str) -> bool {
    let trimmed = raw_pattern.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@'))
    {
        return false;
    }

    let normalized = normalize_host(trimmed);
    if normalized.is_empty() {
        return false;
    }

    if normalized.parse::<IpAddr>().is_ok() {
        return host == normalized;
    }

    if normalized.contains(':') {
        return false;
    }

    if let Some(suffix) = normalized.strip_prefix("*.") {
        if suffix.is_empty() || suffix.contains('*') || suffix.starts_with('.') {
            return false;
        }
        return host.len() > suffix.len() + 1
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.';
    }

    if normalized.contains('*') {
        return false;
    }

    host == normalized
}

fn validate_presigned_upload_url(
    raw_url: &str,
    allow_loopback: bool,
    base_loopback_port: Option<u16>,
    presigned_host_allowlist: Option<&[String]>,
    context: &str,
) -> Result<Url, ProverError> {
    let required_loopback_port = if presigned_host_allowlist.is_some() {
        None
    } else {
        base_loopback_port
    };
    let (parsed, _) = validate_bonsai_url_common(
        raw_url,
        true,
        allow_loopback,
        required_loopback_port,
        context,
        ProverError::BonsaiHttp,
    )?;

    if let Some(allowlist) = presigned_host_allowlist {
        if allowlist.is_empty() {
            return Err(ProverError::BonsaiHttp(format!(
                "{context}: presigned_host_allowlist vazia bloqueia upload pré-assinado"
            )));
        }
        let host = parsed.host_str().map(normalize_host).unwrap_or_default();
        if !allowlist
            .iter()
            .any(|entry| host_matches_allowlist_entry(&host, entry))
        {
            return Err(ProverError::BonsaiHttp(format!(
                "{context}: host pré-assinado '{host}' não autorizado pela presigned_host_allowlist"
            )));
        }
    }

    Ok(parsed)
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug)]
struct SafeBonsaiDnsResolver {
    allow_loopback: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl SafeBonsaiDnsResolver {
    const fn new(allow_loopback: bool) -> Self {
        Self { allow_loopback }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl reqwest::dns::Resolve for SafeBonsaiDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_loopback = self.allow_loopback;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let host_lower = normalize_host(&host);
            if is_forbidden_hostname(&host_lower) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("host interno/metadata bloqueado na resolução DNS: {host_lower}"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            if !allow_loopback && is_loopback_hostname(&host_lower) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("host loopback bloqueado na resolução DNS: {host_lower}"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            let resolved: Vec<SocketAddr> = if let Ok(ip) = host_lower.parse::<IpAddr>() {
                vec![SocketAddr::new(ip, 0)]
            } else {
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect()
            };

            if resolved.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "resolução DNS não retornou endereços válidos",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &resolved {
                validate_egress_ip(addr.ip(), allow_loopback).map_err(|msg| {
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        msg,
                    )) as Box<dyn std::error::Error + Send + Sync>
                })?;
            }

            let addrs: reqwest::dns::Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

/// Lê e desserializa um corpo JSON de resposta HTTP Bonsai respeitando o teto `max_bytes`.
pub(crate) async fn read_bounded_json<T: DeserializeOwned>(
    mut resp: Response,
    max_bytes: usize,
    context: &str,
) -> Result<T, ProverError> {
    if let Some(content_length) = resp.content_length() {
        if content_length > max_bytes as u64 {
            return Err(ProverError::BonsaiHttp(format!(
                "{context}: corpo da resposta excede o limite de {max_bytes} bytes (Content-Length: {content_length})"
            )));
        }
    }

    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ProverError::BonsaiHttp(format!("{context} leitura: {e}")))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ProverError::BonsaiHttp(format!(
                "{context}: corpo da resposta excede o limite de {max_bytes} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }

    serde_json::from_slice(&body)
        .map_err(|e| ProverError::BonsaiHttp(format!("{context} json: {e}")))
}

/// Submits a proving job to a remote RISC Zero Bonsai HTTP endpoint and polls until the
/// BN254 Groth16 SNARK receipt is ready.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn prove_via_bonsai(
    api_url: &str,
    api_key: &str,
    poll_interval_ms: u64,
    timeout_secs: u64,
    presigned_host_allowlist: Option<&[String]>,
    input_frame: Vec<u8>,
    expected_workload_id: [u8; 32],
    expected_public_values: Vec<u8>,
) -> Result<ProofOutput, ProverError> {
    let validated_base_url = validate_bonsai_endpoint_url(api_url)?;
    if api_key.trim().is_empty() {
        return Err(ProverError::InvalidConfig(
            "BONSAI_API_KEY não pode estar vazia".into(),
        ));
    }
    let base_is_loopback = is_loopback_url(&validated_base_url);
    let base_loopback_port = if base_is_loopback {
        validated_base_url.port_or_known_default()
    } else {
        None
    };
    let base = validated_base_url.as_str().trim_end_matches('/');

    let overall_timeout = Duration::from_secs(timeout_secs.max(1));
    let request_timeout = BONSAI_REQUEST_TIMEOUT.min(overall_timeout);
    let connect_timeout = BONSAI_CONNECT_TIMEOUT.min(request_timeout);

    let builder = Client::builder()
        .no_proxy()
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .redirect(Policy::none());
    #[cfg(not(target_arch = "wasm32"))]
    let builder = builder.dns_resolver(Arc::new(SafeBonsaiDnsResolver::new(
        base_is_loopback && cfg!(any(test, debug_assertions)),
    )));
    let client = builder
        .build()
        .map_err(|e| ProverError::BonsaiHttp(e.to_string()))?;

    let image_id = guest_image_id();
    let image_id_hex = hex::encode(image_id);
    let deadline = Instant::now() + overall_timeout;
    let poll_interval = Duration::from_millis(poll_interval_ms.max(10));

    // 1. Ensure guest ELF image is uploaded (204 No Content means already present).
    let img_upload_resp = client
        .get(format!("{base}/images/upload/{image_id_hex}"))
        .header("x-api-key", api_key)
        .header("x-risc0-version", RISC0_VERSION_HEADER)
        .send()
        .await
        .map_err(|e| ProverError::BonsaiHttp(format!("images/upload: {e}")))?;

    match img_upload_resp.status() {
        StatusCode::NO_CONTENT => {}
        StatusCode::OK => {
            let upload: UploadRes =
                read_bounded_json(img_upload_resp, MAX_BONSAI_RESPONSE_BYTES, "images/upload")
                    .await?;
            let upload_url = validate_presigned_upload_url(
                &upload.url,
                base_is_loopback,
                base_loopback_port,
                presigned_host_allowlist,
                "PUT image",
            )?;
            let elf_bytes: &[u8] = {
                #[cfg(all(feature = "local-prover", not(target_arch = "wasm32")))]
                {
                    crate::guest_program_binary()
                }
                #[cfg(all(not(feature = "local-prover"), not(target_arch = "wasm32")))]
                {
                    crate::P2P_ZKVM_GUEST_ELF
                }
                #[cfg(target_arch = "wasm32")]
                {
                    return Err(ProverError::BackendUnavailable(
                        "upload de ELF Bonsai não suportado em wasm32",
                    ));
                }
            };
            let put_resp = client
                .put(upload_url)
                .body(elf_bytes.to_vec())
                .send()
                .await
                .map_err(|e| ProverError::BonsaiHttp(format!("PUT image: {e}")))?;
            if !put_resp.status().is_success() {
                return Err(ProverError::BonsaiHttp(format!(
                    "PUT image retornou status {}",
                    put_resp.status()
                )));
            }
        }
        status => {
            return Err(ProverError::BonsaiHttp(format!(
                "images/upload retornou status inesperado {status}"
            )));
        }
    }

    // 2. Upload length-prefixed CBOR guest input frame.
    let input_upload_resp = client
        .get(format!("{base}/inputs/upload"))
        .header("x-api-key", api_key)
        .header("x-risc0-version", RISC0_VERSION_HEADER)
        .send()
        .await
        .map_err(|e| ProverError::BonsaiHttp(format!("inputs/upload: {e}")))?;
    if !input_upload_resp.status().is_success() {
        return Err(ProverError::BonsaiHttp(format!(
            "inputs/upload retornou status {}",
            input_upload_resp.status()
        )));
    }
    let input_upload: UploadRes = read_bounded_json(
        input_upload_resp,
        MAX_BONSAI_RESPONSE_BYTES,
        "inputs/upload",
    )
    .await?;
    let input_upload_url = validate_presigned_upload_url(
        &input_upload.url,
        base_is_loopback,
        base_loopback_port,
        presigned_host_allowlist,
        "PUT input",
    )?;

    let put_input = client
        .put(input_upload_url)
        .body(input_frame)
        .send()
        .await
        .map_err(|e| ProverError::BonsaiHttp(format!("PUT input: {e}")))?;
    if !put_input.status().is_success() {
        return Err(ProverError::BonsaiHttp(format!(
            "PUT input retornou status {}",
            put_input.status()
        )));
    }

    // 3. Create STARK proving session and poll until SUCCEEDED.
    let session_resp = client
        .post(format!("{base}/sessions/create"))
        .header("x-api-key", api_key)
        .header("x-risc0-version", RISC0_VERSION_HEADER)
        .json(&CreateSessionReq {
            img: image_id_hex,
            input: input_upload.uuid,
            assumptions: Vec::new(),
            execute_only: false,
        })
        .send()
        .await
        .map_err(|e| ProverError::BonsaiHttp(format!("sessions/create: {e}")))?;
    if !session_resp.status().is_success() {
        return Err(ProverError::BonsaiHttp(format!(
            "sessions/create retornou status {}",
            session_resp.status()
        )));
    }
    let session: CreateSessionRes =
        read_bounded_json(session_resp, MAX_BONSAI_RESPONSE_BYTES, "sessions/create").await?;

    loop {
        if Instant::now() >= deadline {
            return Err(ProverError::BonsaiHttp(
                "tempo limite excedido aguardando sessão Bonsai".into(),
            ));
        }
        let status_resp = client
            .get(format!("{base}/sessions/status/{}", session.uuid))
            .header("x-api-key", api_key)
            .header("x-risc0-version", RISC0_VERSION_HEADER)
            .send()
            .await
            .map_err(|e| ProverError::BonsaiHttp(format!("sessions/status: {e}")))?;
        if !status_resp.status().is_success() {
            return Err(ProverError::BonsaiHttp(format!(
                "sessions/status retornou status {}",
                status_resp.status()
            )));
        }
        let status: SessionStatusRes =
            read_bounded_json(status_resp, MAX_BONSAI_RESPONSE_BYTES, "sessions/status").await?;
        match status.status.as_str() {
            "RUNNING" => tokio::time::sleep(poll_interval).await,
            "SUCCEEDED" => break,
            other => {
                return Err(ProverError::ProvingFailed(format!(
                    "sessão Bonsai {} finalizou com status {other}: {}",
                    session.uuid,
                    status.error_msg.unwrap_or_default()
                )));
            }
        }
    }

    // 4. Request Groth16 SNARK wrapping for the completed STARK session.
    let snark_create_resp = client
        .post(format!("{base}/snark/create"))
        .header("x-api-key", api_key)
        .header("x-risc0-version", RISC0_VERSION_HEADER)
        .json(&SnarkReq {
            session_id: session.uuid,
        })
        .send()
        .await
        .map_err(|e| ProverError::BonsaiHttp(format!("snark/create: {e}")))?;
    if !snark_create_resp.status().is_success() {
        return Err(ProverError::BonsaiHttp(format!(
            "snark/create retornou status {}",
            snark_create_resp.status()
        )));
    }
    let snark_session: CreateSessionRes =
        read_bounded_json(snark_create_resp, MAX_BONSAI_RESPONSE_BYTES, "snark/create").await?;

    let snark_payload = loop {
        if Instant::now() >= deadline {
            return Err(ProverError::BonsaiHttp(
                "tempo limite excedido aguardando SNARK Groth16 Bonsai".into(),
            ));
        }
        let status_resp = client
            .get(format!("{base}/snark/status/{}", snark_session.uuid))
            .header("x-api-key", api_key)
            .header("x-risc0-version", RISC0_VERSION_HEADER)
            .send()
            .await
            .map_err(|e| ProverError::BonsaiHttp(format!("snark/status: {e}")))?;
        if !status_resp.status().is_success() {
            return Err(ProverError::BonsaiHttp(format!(
                "snark/status retornou status {}",
                status_resp.status()
            )));
        }
        let status: SnarkStatusRes =
            read_bounded_json(status_resp, MAX_BONSAI_RESPONSE_BYTES, "snark/status").await?;
        match status.status.as_str() {
            "RUNNING" => tokio::time::sleep(poll_interval).await,
            "SUCCEEDED" => {
                break status.output.ok_or_else(|| {
                    ProverError::BonsaiHttp("Bonsai retornou SUCCEEDED sem payload SNARK".into())
                })?;
            }
            other => {
                return Err(ProverError::ProvingFailed(format!(
                    "SNARK Bonsai {} finalizou com status {other}: {}",
                    snark_session.uuid,
                    status.error_msg.unwrap_or_default()
                )));
            }
        }
    };

    verify_journal_header(&snark_payload.journal, expected_workload_id)?;
    if snark_payload.journal != expected_public_values {
        return Err(ProverError::JournalMismatch);
    }

    let raw_seal = flatten_groth16_seal(&snark_payload.snark)?;
    let proof_bytes = encode_canonical_risc0_seal(RISC0_GROTH16_SELECTOR, &raw_seal);
    let journal_digest = sha256_bytes(&snark_payload.journal);

    Ok(ProofOutput {
        image_id,
        public_values: snark_payload.journal,
        proof_bytes,
        raw_seal,
        journal_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_allowlist_matching_handles_exact_wildcard_and_rejects_malformed() {
        assert!(host_matches_allowlist_entry(
            "s3.us-west-2.amazonaws.com",
            "s3.us-west-2.amazonaws.com"
        ));
        assert!(host_matches_allowlist_entry(
            "bucket.s3.amazonaws.com",
            "*.s3.amazonaws.com"
        ));
        assert!(!host_matches_allowlist_entry(
            "s3.amazonaws.com",
            "*.s3.amazonaws.com"
        ));
        assert!(!host_matches_allowlist_entry(
            "evils3.amazonaws.com",
            "*.s3.amazonaws.com"
        ));
        assert!(!host_matches_allowlist_entry("example.com", "*"));
        assert!(!host_matches_allowlist_entry("example.com", "*."));
        assert!(!host_matches_allowlist_entry(
            "example.com",
            "https://example.com"
        ));
        assert!(!host_matches_allowlist_entry(
            "example.com",
            "example.com:443"
        ));
        assert!(host_matches_allowlist_entry("127.0.0.1", "127.0.0.1"));
        assert!(host_matches_allowlist_entry("::1", "[::1]"));
    }

    #[test]
    fn validates_allowed_and_blocks_ssrf_bonsai_urls() {
        assert!(validate_bonsai_endpoint_url("https://api.bonsai.xyz").is_ok());
        assert!(validate_bonsai_endpoint_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_presigned_upload_url(
            "https://s3.us-west-2.amazonaws.com/bonsai-bucket/obj?X-Amz-Signature=deadbeef",
            true,
            None,
            None,
            "PUT presigned",
        )
        .is_ok());

        for bad in [
            "",
            "http://api.bonsai.xyz",
            "https://api.bonsai.xyz?foo=bar",
            "https://api.bonsai.xyz#frag",
            "https://user:pass@api.bonsai.xyz",
            "https://169.254.169.254/latest/meta-data/",
            "https://[fe80::1]/",
            "https://[fc00::1]/",
            "https://[::ffff:169.254.169.254]/",
            "https://10.0.0.1/",
            "https://172.16.0.1/",
            "https://192.168.1.1/",
            "https://100.64.0.1/",
            "https://metadata.google.internal/",
            "https://service.local/",
        ] {
            assert!(
                validate_bonsai_endpoint_url(bad).is_err(),
                "endpoint '{bad}' deveria ser rejeitado"
            );
        }

        for bad_presigned in [
            "http://s3.amazonaws.com/bucket/key",
            "https://user:pass@s3.amazonaws.com/bucket/key",
            "https://169.254.169.254/latest/meta-data/",
            "https://[fe80::1]/upload",
            "https://10.20.30.40/upload",
            "https://s3.amazonaws.com/bucket/key#fragment",
        ] {
            assert!(
                validate_presigned_upload_url(bad_presigned, true, None, None, "PUT presigned")
                    .is_err(),
                "URL pré-assinada '{bad_presigned}' deveria ser rejeitada"
            );
        }
    }
}
