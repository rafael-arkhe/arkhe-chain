//! Gateway unificado e stateless de ancoragem cross-chain (`arkhe-anchor-gateway`).
//!
//! Este serviço não mantém chaves de custódia de usuários. Ele propaga transações
//! para Bitcoin, Ethereum e Solana, verifica consenso de finalidade em um quórum
//! de endpoints RPC independentes, solicita prova externa de carimbo de tempo
//! (RFC 3161 CMS ou Rekor) e coleta coassinaturas k-of-n de testemunhas independentes.

pub mod rpc;
pub mod server;
pub mod timestamp;
pub mod tls;
pub mod witness;

use arkhe_verify_core::anchor_attestation::{
    AnchorAttestation, AnchorChain, AnchorTimestampProof, AnchorTrustPolicy,
    AnchorWitnessSignature, ANCHOR_ATTESTATION_DOMAIN, ANCHOR_ATTESTATION_VERSION,
};
use serde::de::{self, DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use std::sync::Arc;
use thiserror::Error;

pub use rpc::{
    BitcoinAnchorInput, BitcoinRpcQuorum, EthereumAnchorInput, EthereumRpcQuorum, RpcQuorumConfig,
    SolanaAnchorInput, SolanaRpcQuorum,
};
pub use server::{
    build_api_router, build_health_registry, compute_proxy_hmac_hex, router, router_with_health,
    GatewayAuth, StrictJson, StrictJsonRejection, VerifiedClientIdentity,
    ANCHOR_REQUEST_BODY_LIMIT_BYTES, COSIGN_REQUEST_BODY_LIMIT_BYTES, PROXY_HMAC_MAX_SKEW_SECS,
    PROXY_HMAC_SIG_HEADER, PROXY_HMAC_TS_HEADER,
};
pub use timestamp::{HttpRfc3161TsaProvider, LocalRfc3161TsaProvider, TimestampProvider};
pub use tls::{
    build_tls_acceptor, resolve_tls_config_from_env, serve_tls, validate_health_bind, TlsConfig,
    TlsError,
};
pub use witness::{
    HttpWitnessSigner, LocalEd25519WitnessSigner, WitnessQuorumCollector, WitnessSignRequest,
    WitnessSigner, MAX_WITNESS_RESPONSE_BYTES,
};

/// Erro fail-closed do gateway de ancoragem.
#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("FAIL_CLOSED: GATEWAY_AUTH: {0}")]
    Unauthorized(String),
    #[error("FAIL_CLOSED: INVALID_REQUEST: {0}")]
    InvalidRequest(String),
    #[error("FAIL_CLOSED: RPC_QUORUM: {0}")]
    RpcQuorum(String),
    #[error("FAIL_CLOSED: TIMESTAMP_PROOF: {0}")]
    TimestampProof(String),
    #[error("FAIL_CLOSED: WITNESS_QUORUM: {0}")]
    WitnessQuorum(String),
    #[error("FAIL_CLOSED: ATTESTATION_VERIFY: {0}")]
    AttestationVerify(String),
}

/// Faz parsing JSON estrito F0.1 rejeitando chaves duplicadas em qualquer profundidade
/// via [`arkhe_verify_core::parse_json_value_no_duplicate_keys`] antes de desserializar `T`.
pub fn parse_strict_json_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let value = arkhe_verify_core::parse_json_value_no_duplicate_keys(bytes)
        .map_err(|err| err.to_string())?;
    serde_json::from_value(value).map_err(|err| err.to_string())
}

/// Parâmetros específicos da rede alvo para ancoragem via gateway.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "chain", rename_all = "lowercase", deny_unknown_fields)]
pub enum AnchorChainRequest {
    Bitcoin(BitcoinAnchorInput),
    Ethereum(EthereumAnchorInput),
    Solana(SolanaAnchorInput),
}

/// Requisição autenticada submetida ao endpoint `POST /v1/anchor`.
#[derive(Debug, Clone, Serialize)]
pub struct AnchorRequest {
    pub chain_id: String,
    /// Resumo hexadecimal de 32 bytes do payload ancorado (ex.: `state_root`, `OP_RETURN`, ou dataset root).
    pub payload_digest: String,
    #[serde(flatten)]
    pub target: AnchorChainRequest,
}

impl<'de> Deserialize<'de> for AnchorRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct AnchorRequestVisitor;

        impl<'de> Visitor<'de> for AnchorRequestVisitor {
            type Value = AnchorRequest;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("objeto JSON AnchorRequest sem campos desconhecidos")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut chain_id: Option<String> = None;
                let mut payload_digest: Option<String> = None;
                let mut chain: Option<String> = None;
                let mut rest = serde_json::Map::new();

                while let Some((key, value)) = map.next_entry::<String, serde_json::Value>()? {
                    match key.as_str() {
                        "chain_id" => {
                            if chain_id.is_some() {
                                return Err(de::Error::duplicate_field("chain_id"));
                            }
                            chain_id = Some(
                                serde_json::from_value::<String>(value)
                                    .map_err(de::Error::custom)?,
                            );
                        }
                        "payload_digest" => {
                            if payload_digest.is_some() {
                                return Err(de::Error::duplicate_field("payload_digest"));
                            }
                            payload_digest = Some(
                                serde_json::from_value::<String>(value)
                                    .map_err(de::Error::custom)?,
                            );
                        }
                        "chain" => {
                            if chain.is_some() {
                                return Err(de::Error::duplicate_field("chain"));
                            }
                            chain = Some(
                                serde_json::from_value::<String>(value)
                                    .map_err(de::Error::custom)?,
                            );
                        }
                        _ => {
                            if rest.contains_key(&key) {
                                return Err(de::Error::custom(format!(
                                    "chave JSON duplicada: {key}"
                                )));
                            }
                            rest.insert(key, value);
                        }
                    }
                }

                let chain_id = chain_id.ok_or_else(|| de::Error::missing_field("chain_id"))?;
                let payload_digest =
                    payload_digest.ok_or_else(|| de::Error::missing_field("payload_digest"))?;
                let chain = chain.ok_or_else(|| de::Error::missing_field("chain"))?;

                const BITCOIN_FIELDS: &[&str] = &[
                    "chain_id",
                    "payload_digest",
                    "chain",
                    "raw_tx_hex",
                    "tx_id",
                    "min_confirmations",
                ];
                const ETHEREUM_FIELDS: &[&str] = &[
                    "chain_id",
                    "payload_digest",
                    "chain",
                    "raw_tx_hex",
                    "tx_hash",
                    "contract_address",
                    "storage_slot",
                ];
                const SOLANA_FIELDS: &[&str] = &[
                    "chain_id",
                    "payload_digest",
                    "chain",
                    "raw_tx_base64",
                    "signature",
                ];

                let target = match chain.as_str() {
                    "bitcoin" => {
                        for key in rest.keys() {
                            if !matches!(key.as_str(), "raw_tx_hex" | "tx_id" | "min_confirmations")
                            {
                                return Err(de::Error::unknown_field(key, BITCOIN_FIELDS));
                            }
                        }
                        let input: BitcoinAnchorInput =
                            serde_json::from_value(serde_json::Value::Object(rest))
                                .map_err(de::Error::custom)?;
                        AnchorChainRequest::Bitcoin(input)
                    }
                    "ethereum" => {
                        for key in rest.keys() {
                            if !matches!(
                                key.as_str(),
                                "raw_tx_hex" | "tx_hash" | "contract_address" | "storage_slot"
                            ) {
                                return Err(de::Error::unknown_field(key, ETHEREUM_FIELDS));
                            }
                        }
                        let input: EthereumAnchorInput =
                            serde_json::from_value(serde_json::Value::Object(rest))
                                .map_err(de::Error::custom)?;
                        AnchorChainRequest::Ethereum(input)
                    }
                    "solana" => {
                        for key in rest.keys() {
                            if !matches!(key.as_str(), "raw_tx_base64" | "signature") {
                                return Err(de::Error::unknown_field(key, SOLANA_FIELDS));
                            }
                        }
                        let input: SolanaAnchorInput =
                            serde_json::from_value(serde_json::Value::Object(rest))
                                .map_err(de::Error::custom)?;
                        AnchorChainRequest::Solana(input)
                    }
                    other => {
                        return Err(de::Error::unknown_variant(
                            other,
                            &["bitcoin", "ethereum", "solana"],
                        ));
                    }
                };

                Ok(AnchorRequest {
                    chain_id,
                    payload_digest,
                    target,
                })
            }
        }

        deserializer.deserialize_map(AnchorRequestVisitor)
    }
}

/// Requisição autenticada submetida ao endpoint `POST /v1/timestamp-and-cosign`
/// (usada por `arkhe-ritual` e `arkhe-wormgraph`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointCosignRequest {
    /// Resumo BLAKE3 de 32 bytes (hex) do `SignedCheckpoint`.
    pub checkpoint_digest_hex: String,
    /// `messageImprint` SHA-256 de 32 bytes (hex) submetido à TSA RFC 3161.
    pub timestamp_imprint_hex: String,
    /// Domínio de coassinatura (hex) — por padrão `AKG:WORMGRAPH:WITNESS:v1\0`.
    pub witness_domain_hex: String,
}

/// Resposta autenticada do endpoint `POST /v1/timestamp-and-cosign`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointCosignResponse {
    pub timestamp_proof: AnchorTimestampProof,
    pub witness_signatures: Vec<AnchorWitnessSignature>,
}

/// Coordenador stateless de ancoragem cross-chain.
pub struct AnchorGateway {
    pub bitcoin_rpc: Option<BitcoinRpcQuorum>,
    pub ethereum_rpc: Option<EthereumRpcQuorum>,
    pub solana_rpc: Option<SolanaRpcQuorum>,
    pub timestamp_provider: Arc<dyn TimestampProvider>,
    pub witness_collector: WitnessQuorumCollector,
    pub trust_policy: AnchorTrustPolicy,
}

impl AnchorGateway {
    /// Executa broadcast (quando aplicável), aguarda consenso de finalidade em
    /// quórum RPC, obtém prova externa de carimbo de tempo e coleta coassinaturas
    /// k-of-n de testemunhas independentes.
    pub async fn anchor(&self, req: AnchorRequest) -> Result<AnchorAttestation, GatewayError> {
        if req.chain_id.trim().is_empty() {
            return Err(GatewayError::InvalidRequest("chain_id obrigatório".into()));
        }
        decode_hex_32(&req.payload_digest, "payload_digest")?;

        let (chain, observed) = match &req.target {
            AnchorChainRequest::Bitcoin(input) => {
                let rpc = self.bitcoin_rpc.as_ref().ok_or_else(|| {
                    GatewayError::RpcQuorum("quórum RPC Bitcoin não configurado".into())
                })?;
                (
                    AnchorChain::Bitcoin,
                    rpc.broadcast_and_finalize(input).await?,
                )
            }
            AnchorChainRequest::Ethereum(input) => {
                let rpc = self.ethereum_rpc.as_ref().ok_or_else(|| {
                    GatewayError::RpcQuorum("quórum RPC Ethereum não configurado".into())
                })?;
                (
                    AnchorChain::Ethereum,
                    rpc.broadcast_and_finalize(input).await?,
                )
            }
            AnchorChainRequest::Solana(input) => {
                let rpc = self.solana_rpc.as_ref().ok_or_else(|| {
                    GatewayError::RpcQuorum("quórum RPC Solana não configurado".into())
                })?;
                (
                    AnchorChain::Solana,
                    rpc.broadcast_and_finalize(input).await?,
                )
            }
        };

        let mut attestation = AnchorAttestation {
            version: ANCHOR_ATTESTATION_VERSION,
            chain,
            chain_id: req.chain_id,
            tx_id: observed.tx_id,
            finalized_block_hash: observed.finalized_block_hash,
            finalized_block_height: observed.finalized_block_height,
            state_root_or_proof_digest: observed.state_root_or_proof_digest,
            payload_digest: req.payload_digest,
            timestamp_proof: AnchorTimestampProof::Rfc3161Cms {
                tsa_id: String::new(),
                token_der_hex: String::new(),
                gen_time: 0,
                message_imprint_hex: String::new(),
            },
            witness_signatures: Vec::new(),
        };

        let imprint = attestation.timestamp_imprint();
        attestation.timestamp_proof = self.timestamp_provider.timestamp(&imprint).await?;

        let signing_digest = attestation.signing_digest();
        let sign_req = WitnessSignRequest {
            domain_hex: hex::encode(ANCHOR_ATTESTATION_DOMAIN),
            object_digest_hex: hex::encode(signing_digest),
        };
        attestation.witness_signatures = self
            .witness_collector
            .collect(
                ANCHOR_ATTESTATION_DOMAIN,
                &signing_digest,
                &sign_req,
                self.trust_policy.witness_threshold,
            )
            .await?;

        attestation
            .verify(&self.trust_policy)
            .map_err(|err| GatewayError::AttestationVerify(err.to_string()))?;

        Ok(attestation)
    }

    /// Emite prova RFC 3161 CMS e coassinaturas k-of-n de testemunhas para um checkpoint.
    pub async fn timestamp_and_cosign(
        &self,
        req: CheckpointCosignRequest,
    ) -> Result<CheckpointCosignResponse, GatewayError> {
        let checkpoint_digest = decode_hex_32(&req.checkpoint_digest_hex, "checkpoint_digest_hex")?;
        let imprint = decode_hex_32(&req.timestamp_imprint_hex, "timestamp_imprint_hex")?;
        let domain = hex::decode(&req.witness_domain_hex)
            .map_err(|_| GatewayError::InvalidRequest("witness_domain_hex inválido".into()))?;
        if domain.is_empty() {
            return Err(GatewayError::InvalidRequest(
                "witness_domain_hex vazio".into(),
            ));
        }

        let timestamp_proof = self.timestamp_provider.timestamp(&imprint).await?;
        let sign_req = WitnessSignRequest {
            domain_hex: req.witness_domain_hex,
            object_digest_hex: hex::encode(checkpoint_digest),
        };
        let witness_signatures = self
            .witness_collector
            .collect(
                &domain,
                &checkpoint_digest,
                &sign_req,
                self.trust_policy.witness_threshold,
            )
            .await?;

        Ok(CheckpointCosignResponse {
            timestamp_proof,
            witness_signatures,
        })
    }
}

fn decode_hex_32(input: &str, label: &str) -> Result<[u8; 32], GatewayError> {
    let trimmed = input.strip_prefix("0x").unwrap_or(input);
    if trimmed.len() != 64 {
        return Err(GatewayError::InvalidRequest(format!(
            "{label} deve ter 64 caracteres hex"
        )));
    }
    let bytes = hex::decode(trimmed)
        .map_err(|_| GatewayError::InvalidRequest(format!("{label} hex inválido")))?;
    bytes
        .try_into()
        .map_err(|_| GatewayError::InvalidRequest(format!("{label} deve ter 32 bytes")))
}
