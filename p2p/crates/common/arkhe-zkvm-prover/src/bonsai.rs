use crate::{
    encode_canonical_risc0_seal, guest_image_id, sha256_bytes, verify_journal_header, ProofOutput,
    ProverError, RISC0_GROTH16_SELECTOR,
};
use reqwest::{redirect::Policy, Client, Response, StatusCode, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

const RISC0_VERSION_HEADER: &str = "3.1.0";

/// Limite máximo de corpo de resposta JSON aceito do endpoint Bonsai (4 MiB).
pub(crate) const MAX_BONSAI_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    let is_benchmark = octets[0] == 198 && (octets[1] & 0xfe) == 18;
    let is_this_network = octets[0] == 0;
    let is_reserved = octets[0] >= 240;

    ip.is_unspecified()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || is_cgnat
        || is_benchmark
        || is_this_network
        || is_reserved
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return !v4.is_loopback() && is_forbidden_ipv4(v4);
    }

    let segments = ip.segments();
    let is_link_local = (segments[0] & 0xffc0) == 0xfe80;
    let is_unique_local = (segments[0] & 0xfe00) == 0xfc00;
    let is_site_local = (segments[0] & 0xffc0) == 0xfec0;
    let is_documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
    let is_ipv4_compat = segments[0..6] == [0, 0, 0, 0, 0, 0] && !ip.is_loopback();

    ip.is_unspecified()
        || ip.is_multicast()
        || is_link_local
        || is_unique_local
        || is_site_local
        || is_documentation
        || is_ipv4_compat
}

fn parse_host_ip(host: &str) -> Option<IpAddr> {
    let trimmed = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    trimmed.parse::<IpAddr>().ok()
}

pub(crate) fn is_loopback_url(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if let Some(ip) = parse_host_ip(host) {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        };
    }
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    normalized == "localhost" || normalized.ends_with(".localhost")
}

fn validate_bonsai_url_common(
    raw: &str,
    allow_query: bool,
    map_err: impl Fn(String) -> ProverError,
) -> Result<Url, ProverError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(map_err("URL Bonsai não pode estar vazia".into()));
    }

    let parsed = Url::parse(trimmed).map_err(|e| map_err(format!("URL Bonsai inválida: {e}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(map_err(
            "URL Bonsai não pode conter credenciais embutidas (user:pass@)".into(),
        ));
    }

    if parsed.fragment().is_some() {
        return Err(map_err("URL Bonsai não pode conter fragmento (#)".into()));
    }

    if !allow_query && parsed.query().is_some() {
        return Err(map_err(
            "BONSAI_API_URL não pode conter query string".into(),
        ));
    }

    let allow_loopback = cfg!(any(test, debug_assertions));
    let host = parsed
        .host_str()
        .ok_or_else(|| map_err("URL Bonsai sem host válido".into()))?;

    let is_loopback = if let Some(ip) = parse_host_ip(host) {
        match ip {
            IpAddr::V4(v4) if v4.is_loopback() => true,
            IpAddr::V4(v4) if is_forbidden_ipv4(v4) => {
                return Err(map_err(format!(
                    "URL Bonsai bloqueada por política anti-SSRF (IPv4 não público: {v4})"
                )));
            }
            IpAddr::V6(v6)
                if v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()) =>
            {
                true
            }
            IpAddr::V6(v6) if is_forbidden_ipv6(v6) => {
                return Err(map_err(format!(
                    "URL Bonsai bloqueada por política anti-SSRF (IPv6 não público: {v6})"
                )));
            }
            _ => false,
        }
    } else {
        let normalized = host.trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(map_err("URL Bonsai com domínio vazio".into()));
        }
        if normalized == "localhost" || normalized.ends_with(".localhost") {
            true
        } else if normalized == "metadata.google.internal"
            || normalized == "metadata"
            || normalized == "instance-data"
            || normalized.ends_with(".internal")
            || normalized.ends_with(".local")
        {
            return Err(map_err(format!(
                "URL Bonsai bloqueada por política anti-SSRF (host interno/metadados: {normalized})"
            )));
        } else {
            false
        }
    };

    if is_loopback && !allow_loopback {
        return Err(map_err(
            "URL Bonsai apontando para loopback não é permitida fora de ambiente de teste".into(),
        ));
    }

    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if is_loopback && allow_loopback => Ok(parsed),
        other => Err(map_err(format!(
            "esquema '{other}' não permitido para URL Bonsai (exige https:// fora de loopback em teste)"
        ))),
    }
}

/// Valida fail-closed a URL base da API Bonsai (`BONSAI_API_URL`) contra SSRF.
pub(crate) fn validate_bonsai_endpoint_url(api_url: &str) -> Result<Url, ProverError> {
    validate_bonsai_url_common(api_url, false, ProverError::InvalidConfig)
}

/// Valida fail-closed uma URL pré-assinada (`upload.url` / `input_upload.url`) retornada pelo Bonsai.
pub(crate) fn validate_bonsai_presigned_upload_url(upload_url: &str) -> Result<Url, ProverError> {
    validate_bonsai_url_common(upload_url, true, ProverError::BonsaiHttp)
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

#[derive(Deserialize)]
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
struct CreateSessionRes {
    uuid: String,
}

#[derive(Deserialize)]
struct SessionStatusRes {
    status: String,
    error_msg: Option<String>,
}

#[derive(Serialize)]
struct SnarkReq {
    session_id: String,
}

#[derive(Deserialize)]
struct SnarkStatusRes {
    status: String,
    output: Option<SnarkReceiptPayload>,
    error_msg: Option<String>,
}

#[derive(Deserialize)]
struct SnarkReceiptPayload {
    snark: Groth16SealJson,
    journal: Vec<u8>,
}

#[derive(Deserialize)]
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

/// Submits a proving job to a remote RISC Zero Bonsai HTTP endpoint and polls until the
/// BN254 Groth16 SNARK receipt is ready.
pub(crate) async fn prove_via_bonsai(
    api_url: &str,
    api_key: &str,
    poll_interval_ms: u64,
    timeout_secs: u64,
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
    let base = validated_base_url.as_str().trim_end_matches('/');

    let client = Client::builder()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| ProverError::BonsaiHttp(e.to_string()))?;

    let image_id = guest_image_id();
    let image_id_hex = hex::encode(image_id);
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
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
            let upload_url = validate_bonsai_presigned_upload_url(&upload.url)?;
            if !base_is_loopback && is_loopback_url(&upload_url) {
                return Err(ProverError::BonsaiHttp(
                    "images/upload retornou URL pré-assinada loopback para endpoint não-loopback"
                        .into(),
                ));
            }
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
    let input_upload_url = validate_bonsai_presigned_upload_url(&input_upload.url)?;
    if !base_is_loopback && is_loopback_url(&input_upload_url) {
        return Err(ProverError::BonsaiHttp(
            "inputs/upload retornou URL pré-assinada loopback para endpoint não-loopback".into(),
        ));
    }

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
    fn validates_allowed_and_blocks_ssrf_bonsai_urls() {
        assert!(validate_bonsai_endpoint_url("https://api.bonsai.xyz").is_ok());
        assert!(validate_bonsai_endpoint_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_bonsai_presigned_upload_url(
            "https://s3.us-west-2.amazonaws.com/bonsai-bucket/obj?X-Amz-Signature=deadbeef"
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
                validate_bonsai_presigned_upload_url(bad_presigned).is_err(),
                "URL pré-assinada '{bad_presigned}' deveria ser rejeitada"
            );
        }
    }
}
