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

/// Teto máximo de corpo HTTP aceito nas respostas de testemunhas (2 MiB).
pub const MAX_WITNESS_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

fn is_forbidden_link_local_or_metadata_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let normalized = bare.trim_end_matches('.').to_ascii_lowercase();
    if normalized == "metadata.google.internal"
        || normalized == "metadata"
        || normalized == "instance-data"
    {
        return true;
    }
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_link_local(),
        Ok(std::net::IpAddr::V6(v6)) => {
            let segs = v6.segments();
            if (segs[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            if segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
                return true;
            }
            #[allow(deprecated)]
            let embedded_v4 = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4());
            embedded_v4.is_some_and(|v4| v4.is_link_local())
        }
        Err(_) => false,
    }
}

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

/// Valida o endpoint HTTP de uma testemunha contra SSRF: rejeita `userinfo`,
/// endereços link-local (`169.254.0.0/16`, `fe80::/10`), endpoints de metadados
/// (`metadata.google.internal`) e `http://` não-loopback.
pub fn validate_witness_endpoint(raw: &str) -> Result<String, GatewayError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(GatewayError::WitnessQuorum(
            "endpoint da testemunha não pode estar vazio".into(),
        ));
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|err| {
        GatewayError::WitnessQuorum(format!("endpoint da testemunha inválido: {err}"))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(GatewayError::WitnessQuorum(
            "endpoint da testemunha não pode conter userinfo".into(),
        ));
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(GatewayError::WitnessQuorum(
            "endpoint da testemunha deve usar esquema https ou http loopback".into(),
        ));
    }
    let host = parsed.host_str().ok_or_else(|| {
        GatewayError::WitnessQuorum("endpoint da testemunha sem host válido".into())
    })?;
    if is_forbidden_link_local_or_metadata_host(host) {
        return Err(GatewayError::WitnessQuorum(
            "endpoint da testemunha aponta para endereço link-local ou de metadados proibido"
                .into(),
        ));
    }
    if scheme == "http" && !is_loopback_host(host) {
        return Err(GatewayError::WitnessQuorum(
            "endpoint da testemunha exige https para hosts não-loopback".into(),
        ));
    }
    Ok(trimmed.to_string())
}

async fn read_witness_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, GatewayError> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(GatewayError::WitnessQuorum(format!(
                "resposta da testemunha excedeu o limite de {max_bytes} bytes"
            )));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        GatewayError::WitnessQuorum(format!("erro ao ler resposta da testemunha: {e}"))
    })? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(GatewayError::WitnessQuorum(format!(
                "resposta da testemunha excedeu o limite de {max_bytes} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Cliente HTTP autenticado para um serviço de testemunha em host separado.
#[derive(Debug, Clone)]
pub struct HttpWitnessSigner {
    pub endpoint: String,
    pub bearer_token: String,
    pub timeout_ms: u64,
}

#[async_trait]
impl WitnessSigner for HttpWitnessSigner {
    async fn cosign(
        &self,
        request: &WitnessSignRequest,
    ) -> Result<AnchorWitnessSignature, GatewayError> {
        let endpoint = validate_witness_endpoint(&self.endpoint)?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_millis(self.timeout_ms.clamp(250, 5_000)))
            .timeout(Duration::from_millis(self.timeout_ms.max(500)))
            .build()
            .map_err(|e| GatewayError::WitnessQuorum(format!("erro cliente HTTP: {e}")))?;
        let req = client
            .post(&endpoint)
            .bearer_auth(&self.bearer_token)
            .json(request);
        let resp = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        )
        .send()
        .await
        .map_err(|e| GatewayError::WitnessQuorum(format!("falha testemunha {endpoint}: {e}")))?;
        if !resp.status().is_success() {
            return Err(GatewayError::WitnessQuorum(format!(
                "testemunha {endpoint} retornou HTTP {}",
                resp.status()
            )));
        }
        let body = read_witness_body_bounded(resp, MAX_WITNESS_RESPONSE_BYTES).await?;
        serde_json::from_slice::<AnchorWitnessSignature>(&body).map_err(|e| {
            GatewayError::WitnessQuorum(format!("resposta inválida da testemunha: {e}"))
        })
    }

    async fn health_check(&self) -> bool {
        let Ok(endpoint) = validate_witness_endpoint(&self.endpoint) else {
            return false;
        };
        let timeout = Duration::from_millis(self.timeout_ms.clamp(250, 1500));
        let Ok(client) = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(timeout)
            .timeout(timeout)
            .build()
        else {
            return false;
        };
        let req = client.head(&endpoint).bearer_auth(&self.bearer_token);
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
