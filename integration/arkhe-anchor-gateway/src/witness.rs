//! Coordenador de testemunhas independentes para coassinatura k-of-n Ed25519.
//!
//! As chaves privadas das testemunhas devem residir em hosts separados com
//! conexões RPC independentes (`HttpWitnessSigner`).

use crate::GatewayError;
use arkhe_verify_core::anchor_attestation::AnchorWitnessSignature;
use arkhe_verify_core::release_keyset::message_with_domain;
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

/// Requisição enviada a cada testemunha independente para coassinatura.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessSignRequest {
    pub domain_hex: String,
    pub object_digest_hex: String,
}

/// Interface de uma testemunha independente capaz de coassinar um resumo.
#[async_trait]
pub trait WitnessSigner: Send + Sync {
    async fn cosign(
        &self,
        request: &WitnessSignRequest,
    ) -> Result<AnchorWitnessSignature, GatewayError>;

    /// Verificação leve de alcançabilidade para sondas `/readyz`.
    async fn health_check(&self) -> bool {
        true
    }
}

/// Limite máximo de corpo de resposta HTTP aceito de upstreams do gateway (2 MiB).
pub const MAX_WITNESS_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_WITNESS_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

fn is_loopback_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(std::net::IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => false,
    }
}

fn is_forbidden_witness_ipv4(v4: std::net::Ipv4Addr) -> bool {
    v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()
}

fn is_forbidden_witness_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let lower = bare.trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "metadata.google.internal" | "metadata.goog" | "metadata" | "instance-data"
    ) {
        return true;
    }
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => is_forbidden_witness_ipv4(v4),
        Ok(std::net::IpAddr::V6(v6)) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_witness_ipv4(mapped);
            }
            let segs = v6.segments();
            if segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
                return true;
            }
            let is_v4_compatible = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            if is_v4_compatible && (segs[6] != 0 || segs[7] > 1) {
                let v4 = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_forbidden_witness_ipv4(v4);
            }
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            v6.is_unspecified() || v6.is_multicast() || is_link_local
        }
        Err(_) => false,
    }
}

/// Valida o endpoint HTTP de um upstream contra SSRF: rejeita `userinfo`,
/// endereços link-local (`169.254.0.0/16`, `fe80::/10`), endpoints de metadados
/// (`metadata.google.internal`, `fd00:ec2::254`) e `http://` não-loopback.
pub(crate) fn validate_upstream_endpoint(
    raw: &str,
    label: &str,
    map_err: impl Fn(String) -> GatewayError,
) -> Result<String, GatewayError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(map_err(format!("endpoint de {label} vazio")));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| map_err(format!("endpoint de {label} inválido: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(map_err(format!(
            "endpoint de {label} não pode conter credenciais userinfo"
        )));
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(map_err(format!(
            "endpoint de {label} deve usar esquema https ou http (loopback)"
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| map_err(format!("endpoint de {label} deve incluir host válido")))?;
    if is_forbidden_witness_host(host) {
        return Err(map_err(format!(
            "endpoint de {label} bloqueado por proteção anti-SSRF (host proibido)"
        )));
    }
    if scheme == "http" && !is_loopback_host(host) {
        return Err(map_err(format!(
            "endpoint de {label} com http em texto claro só é permitido em loopback"
        )));
    }
    Ok(parsed.to_string())
}

/// Constrói um `reqwest::Client` endurecido com `Policy::none()`, `connect_timeout`
/// explícito e `timeout` total.
pub(crate) fn build_hardened_http_client(
    timeout: Duration,
    map_err: impl FnOnce(String) -> GatewayError,
) -> Result<reqwest::Client, GatewayError> {
    let connect_timeout = DEFAULT_WITNESS_CONNECT_TIMEOUT.min(timeout);
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .build()
        .map_err(|e| map_err(format!("erro cliente HTTP: {e}")))
}

/// Lê o corpo de uma resposta HTTP respeitando o teto `max_bytes` tanto via
/// `Content-Length` quanto por streaming incremental de chunks.
pub(crate) async fn read_response_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
    map_err: impl Fn(String) -> GatewayError,
) -> Result<Vec<u8>, GatewayError> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(map_err(format!(
                "resposta de {label} excedeu o limite de 2 MiB ({len} bytes > {max_bytes})"
            )));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| map_err(format!("erro ao ler corpo de {label}: {e}")))?
    {
        let next_len = body.len().saturating_add(chunk.len());
        if next_len > max_bytes {
            return Err(map_err(format!(
                "resposta de {label} excedeu o limite de 2 MiB ({next_len} bytes > {max_bytes})"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Valida o endpoint HTTP de uma testemunha contra SSRF: rejeita `userinfo`,
/// endereços link-local (`169.254.0.0/16`, `fe80::/10`), endpoints de metadados
/// (`metadata.google.internal`, `fd00:ec2::254`) e `http://` não-loopback.
pub fn validate_witness_endpoint(raw: &str) -> Result<String, GatewayError> {
    validate_upstream_endpoint(raw, "testemunha", GatewayError::WitnessQuorum)
}

async fn read_witness_body_bounded(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, GatewayError> {
    read_response_body_bounded(resp, max_bytes, "testemunha", GatewayError::WitnessQuorum).await
}

/// Cliente HTTP autenticado para um serviço de testemunha em host separado.
#[derive(Debug, Clone)]
pub struct HttpWitnessSigner {
    endpoint: String,
    bearer_token: String,
    timeout: Duration,
    health_timeout: Duration,
    client: reqwest::Client,
}

impl HttpWitnessSigner {
    /// Constrói um cliente HTTP validado e endurecido para um serviço de testemunha
    /// em host separado, reutilizando um `reqwest::Client` com `Policy::none()` e
    /// `connect_timeout` explícito.
    pub fn new(
        endpoint: impl Into<String>,
        bearer_token: impl Into<String>,
        timeout_ms: u64,
    ) -> Result<Self, GatewayError> {
        let raw_endpoint = endpoint.into();
        let validated_endpoint = validate_witness_endpoint(&raw_endpoint)?;
        let timeout = Duration::from_millis(timeout_ms.max(500));
        let health_timeout = Duration::from_millis(timeout_ms.clamp(250, 1_500));
        let client = build_hardened_http_client(timeout, GatewayError::WitnessQuorum)?;
        Ok(Self {
            endpoint: validated_endpoint,
            bearer_token: bearer_token.into(),
            timeout,
            health_timeout,
            client,
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

#[async_trait]
impl WitnessSigner for HttpWitnessSigner {
    async fn cosign(
        &self,
        request: &WitnessSignRequest,
    ) -> Result<AnchorWitnessSignature, GatewayError> {
        let req = self
            .client
            .post(&self.endpoint)
            .timeout(self.timeout)
            .bearer_auth(&self.bearer_token)
            .json(request);
        let resp = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        )
        .send()
        .await
        .map_err(|e| {
            GatewayError::WitnessQuorum(format!("falha testemunha {}: {e}", self.endpoint))
        })?;
        if !resp.status().is_success() {
            return Err(GatewayError::WitnessQuorum(format!(
                "testemunha {} retornou HTTP {}",
                self.endpoint,
                resp.status()
            )));
        }
        let body = read_witness_body_bounded(resp, MAX_WITNESS_RESPONSE_BYTES).await?;
        serde_json::from_slice::<AnchorWitnessSignature>(&body).map_err(|e| {
            GatewayError::WitnessQuorum(format!("resposta inválida da testemunha: {e}"))
        })
    }

    async fn health_check(&self) -> bool {
        let req = self
            .client
            .head(&self.endpoint)
            .timeout(self.health_timeout)
            .bearer_auth(&self.bearer_token);
        match arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        )
        .send()
        .await
        {
            Ok(resp) => !resp.status().is_server_error() && !resp.status().is_redirection(),
            Err(_) => false,
        }
    }
}

/// Testemunha Ed25519 em processo (usada em testes de integração e nós testemunha isolados).
pub struct LocalEd25519WitnessSigner {
    signing_key: SigningKey,
}

impl LocalEd25519WitnessSigner {
    pub fn from_bytes(secret: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(secret),
        }
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }
}

#[async_trait]
impl WitnessSigner for LocalEd25519WitnessSigner {
    async fn cosign(
        &self,
        request: &WitnessSignRequest,
    ) -> Result<AnchorWitnessSignature, GatewayError> {
        let domain = hex::decode(&request.domain_hex)
            .map_err(|_| GatewayError::WitnessQuorum("domain_hex inválido".into()))?;
        let digest_vec = hex::decode(&request.object_digest_hex)
            .map_err(|_| GatewayError::WitnessQuorum("object_digest_hex inválido".into()))?;
        let digest: [u8; 32] = digest_vec
            .try_into()
            .map_err(|_| GatewayError::WitnessQuorum("object_digest deve ter 32 bytes".into()))?;
        let message = message_with_domain(&domain, &digest);
        let sig = self.signing_key.sign(&message);
        Ok(AnchorWitnessSignature {
            public_key_hex: hex::encode(self.signing_key.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }
}

/// Coletor de quórum k-of-n de testemunhas independentes.
pub struct WitnessQuorumCollector {
    pub signers: Vec<Arc<dyn WitnessSigner>>,
}

impl WitnessQuorumCollector {
    /// Verifica em paralelo se pelo menos `threshold` testemunhas configuradas estão alcançáveis.
    pub async fn health_check(&self, threshold: usize) -> bool {
        if threshold < 2 || self.signers.len() < threshold {
            return false;
        }
        let mut set = tokio::task::JoinSet::new();
        for signer in &self.signers {
            let signer = Arc::clone(signer);
            set.spawn(async move { signer.health_check().await });
        }
        let mut healthy = 0usize;
        while let Some(res) = set.join_next().await {
            if matches!(res, Ok(true)) {
                healthy += 1;
            }
        }
        healthy >= threshold
    }

    pub async fn collect(
        &self,
        domain: &[u8],
        object_digest: &[u8; 32],
        request: &WitnessSignRequest,
        threshold: usize,
    ) -> Result<Vec<AnchorWitnessSignature>, GatewayError> {
        if threshold < 2 {
            return Err(GatewayError::WitnessQuorum(
                "limiar mínimo de testemunhas deve ser >= 2".into(),
            ));
        }
        if self.signers.len() < threshold {
            return Err(GatewayError::WitnessQuorum(
                "número de testemunhas configuradas menor que o limiar".into(),
            ));
        }

        let expected_msg = message_with_domain(domain, object_digest);
        let mut seen_keys = HashSet::new();
        let mut collected = Vec::new();

        for signer in &self.signers {
            let Ok(vote) = signer.cosign(request).await else {
                continue;
            };
            let Ok(pk_vec) = hex::decode(&vote.public_key_hex) else {
                continue;
            };
            let Ok(pk_arr): Result<[u8; 32], _> = pk_vec.try_into() else {
                continue;
            };
            if !seen_keys.insert(pk_arr) {
                continue;
            }
            let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
                continue;
            };
            if vk.is_weak() {
                continue;
            }
            let Ok(sig_vec) = hex::decode(&vote.signature_hex) else {
                continue;
            };
            let Ok(sig) = Signature::from_slice(&sig_vec) else {
                continue;
            };
            if vk.verify_strict(&expected_msg, &sig).is_err() {
                continue;
            }
            collected.push(vote);
            if collected.len() >= threshold {
                break;
            }
        }

        if collected.len() < threshold {
            return Err(GatewayError::WitnessQuorum(format!(
                "quórum insuficiente: obtidas {} de {} testemunhas válidas",
                collected.len(),
                threshold
            )));
        }
        Ok(collected)
    }
}
