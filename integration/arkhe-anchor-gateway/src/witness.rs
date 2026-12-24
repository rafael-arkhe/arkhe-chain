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

/// Limite máximo de corpo de resposta HTTP aceito de uma testemunha (2 MiB).
pub const MAX_WITNESS_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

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
    /// Constrói um cliente HTTP validado para um serviço de testemunha em host separado.
    pub fn new(
        endpoint: impl Into<String>,
        bearer_token: impl Into<String>,
        timeout_ms: u64,
    ) -> Result<Self, GatewayError> {
        let raw_endpoint = endpoint.into();
        let trimmed = raw_endpoint.trim();
        if trimmed.is_empty() {
            return Err(GatewayError::WitnessQuorum(
                "endpoint de testemunha vazio".into(),
            ));
        }
        let timeout = Duration::from_millis(timeout_ms.max(500));
        let health_timeout = Duration::from_millis(timeout_ms.clamp(250, 1_500));
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| GatewayError::WitnessQuorum(format!("erro cliente HTTP: {e}")))?;
        Ok(Self {
            endpoint: trimmed.to_string(),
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
        let resp = self
            .client
            .post(&self.endpoint)
            .timeout(self.timeout)
            .bearer_auth(&self.bearer_token)
            .json(request)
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
        resp.json::<AnchorWitnessSignature>().await.map_err(|e| {
            GatewayError::WitnessQuorum(format!("resposta inválida da testemunha: {e}"))
        })
    }

    async fn health_check(&self) -> bool {
        match self
            .client
            .head(&self.endpoint)
            .timeout(self.health_timeout)
            .bearer_auth(&self.bearer_token)
            .send()
            .await
        {
            Ok(resp) => !resp.status().is_server_error(),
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
