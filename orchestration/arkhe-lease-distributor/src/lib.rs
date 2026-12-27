//! `arkhe-lease-distributor`: observes Juno `xclock-heartbeat-supervisor` and EVM `SafetyPlane.sol`,
//! relays `recordHeartbeat(uint64,uint64,bytes32)` on-chain, and publishes Ed25519-signed
//! [`SafetyEpochLease`] records to a fast-read shared-memory bus.

use arkhe_kernel::safety_lease::{
    derive_evm_proof_hash, SafetyEpochLease, SafetyLeaseError, SharedMemoryLeaseBus,
    DEFAULT_MAX_CLOCK_SKEW_SECS, SAFETY_EPOCH_LEASE_VERSION,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

/// Mirrors `xclock-heartbeat-supervisor::msg::HeartbeatStateResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XClockHeartbeatState {
    pub tick_count: u64,
    pub last_block_height: u64,
    pub last_block_time: u64,
    pub last_hash: String,
    #[serde(default)]
    pub unjail_count: u64,
    #[serde(default)]
    pub last_unjail_height: u64,
    #[serde(default)]
    pub last_unjail_time: u64,
}

/// Observed on-chain safety state from `SafetyPlane.sol`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmSafetyPlaneState {
    pub circuit_breaker_tripped: bool,
    pub safety_veto_active: bool,
    pub heartbeat_enforced: bool,
    pub heartbeat_ttl_seconds: u64,
    pub last_heartbeat_block_height: u64,
    pub is_heartbeat_fresh: bool,
}

/// Errors emitted by [`LeaseDistributor`] and its on-chain observers/relayers.
#[derive(Debug, Error)]
pub enum DistributorError {
    #[error("xclock observer error: {0}")]
    XClock(String),
    #[error("SafetyPlane.sol RPC error: {0}")]
    Evm(String),
    #[error("shared-memory lease bus error: {0}")]
    LeaseBus(#[from] SafetyLeaseError),
    #[error("invalid distributor configuration: {0}")]
    Config(String),
    #[error("URL de endpoint HTTP inválida: {0}")]
    InvalidEndpointUrl(String),
    #[error("resposta HTTP excede o limite máximo de {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },
}

/// Observer interface for Juno `xclock-heartbeat-supervisor` CosmWasm contract.
#[async_trait]
pub trait XClockObserver: Send + Sync {
    async fn fetch_heartbeat_state(&self) -> Result<XClockHeartbeatState, DistributorError>;
}

/// Prova verificável e assinada de retorno ao envelope operacional saudável
/// (`IGuardianHierarchy.EnvelopeRecoveryProof`) exigida na desescalada L7.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnChainEnvelopeRecoveryProof {
    pub envelope_digest: [u8; 32],
    pub recovery_evidence_digest: [u8; 32],
    pub measured_at: u64,
    pub signature: Vec<u8>,
    pub pubkey: Vec<u8>,
    pub signature_scheme: [u8; 32],
}

/// Observer and relayer interface for EVM `SafetyPlane.sol`.
#[async_trait]
pub trait SafetyPlaneEvmClient: Send + Sync {
    async fn fetch_safety_state(&self) -> Result<EvmSafetyPlaneState, DistributorError>;

    /// Invokes `SafetyPlane.sol::recordHeartbeat(uint64 junoHeight, uint64 junoTimestamp, bytes32 proofHash)`.
    async fn record_heartbeat(
        &self,
        juno_height: u64,
        juno_timestamp: u64,
        proof_hash: [u8; 32],
    ) -> Result<String, DistributorError>;

    /// Invokes `SafetyPlane.sol::placeProposalHold(bytes32 proposalHash, bytes32 reasonCode)`.
    async fn place_proposal_hold(
        &self,
        proposal_hash: [u8; 32],
        reason_code: [u8; 32],
    ) -> Result<String, DistributorError>;

    /// Invokes `SafetyPlane.sol::approveRecoveryAction(bytes32 actionHash)`.
    async fn approve_recovery_action(
        &self,
        action_hash: [u8; 32],
    ) -> Result<String, DistributorError>;

    /// Invokes `SafetyPlane.sol::releaseProposalHold(bytes32 proposalHash, EnvelopeRecoveryProof proof)`.
    async fn release_proposal_hold(
        &self,
        proposal_hash: [u8; 32],
        proof: &OnChainEnvelopeRecoveryProof,
    ) -> Result<String, DistributorError>;

    /// Invokes `SafetyPlane.sol::disarmCircuitBreaker(EnvelopeRecoveryProof proof)`.
    async fn disarm_circuit_breaker(
        &self,
        proof: &OnChainEnvelopeRecoveryProof,
    ) -> Result<String, DistributorError>;
}

/// Concessão canônica de autoridade (`ISeamS7.AuthorityGrant`) vinculada ao protocolo
/// de refutação pré-registrado (`prereg_refutation_hash != [0u8; 32]`) no contrato
/// `SeamS7AuthorityVerifier.sol`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnChainAuthorityGrant {
    pub proposal_hash: [u8; 32],
    pub model_id: [u8; 32],
    pub message_hash: [u8; 32],
    pub signer_key: [u8; 32],
    pub token_digest: [u8; 32],
    pub expires_at: u64,
    pub prereg_refutation_hash: [u8; 32],
}

impl OnChainAuthorityGrant {
    /// Valida em modo fail-closed que `prereg_refutation_hash` não é nulo (`[0u8; 32]`).
    pub fn validate(&self) -> Result<(), DistributorError> {
        if self.prereg_refutation_hash == [0u8; 32] {
            return Err(DistributorError::Config(
                "prereg_refutation_hash não pode ser nulo ([0u8; 32]) em OnChainAuthorityGrant"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Envelope operacional on-chain (`ISeamS7OperationalEnvelope.OperationalEnvelope`) vinculado
/// aos atestados `AuthorityToken` L8/L9 no contrato `SeamS7AuthorityVerifier.sol`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnChainOperationalEnvelope {
    pub model_id: [u8; 32],
    pub chain_id: u64,
    pub max_latency_ms: u64,
    pub hardware_profile_hash: [u8; 32],
}

/// Contexto operacional observado (`ISeamS7OperationalEnvelope.OperationalContext`) enviado a
/// `SeamS7AuthorityVerifier.sol::enforceSeamS7WithEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnChainOperationalContext {
    pub model_id: [u8; 32],
    pub chain_id: u64,
    pub observed_latency_ms: u64,
    pub hardware_profile_hash: [u8; 32],
}

/// Interface de publicação off-chain L9 -> Seam S7 para `SeamS7AuthorityVerifier.sol`.
#[async_trait]
pub trait SeamS7AuthorityPublisher: Send + Sync {
    /// Invoca `SeamS7AuthorityVerifier.sol::registerAuthorityTokenWithEnvelope(AuthorityGrant, OperationalEnvelope)`.
    async fn register_authority_token_with_envelope(
        &self,
        grant: &OnChainAuthorityGrant,
        envelope: &OnChainOperationalEnvelope,
    ) -> Result<String, DistributorError>;

    /// Invoca `SeamS7AuthorityVerifier.sol::enforceSeamS7WithEnvelope(...)`.
    async fn enforce_seam_s7_with_envelope(
        &self,
        proposal_hash: [u8; 32],
        model_id: [u8; 32],
        message_hash: [u8; 32],
        signer_key: [u8; 32],
        context: &OnChainOperationalContext,
    ) -> Result<String, DistributorError>;

    /// Invoca `SeamS7AuthorityVerifier.sol::revokeAuthorityToken(...)`.
    async fn revoke_authority_token(
        &self,
        proposal_hash: [u8; 32],
        model_id: [u8; 32],
        message_hash: [u8; 32],
        signer_key: [u8; 32],
    ) -> Result<String, DistributorError>;
}

/// Computes the 4-byte Solidity function selector `keccak256(signature)[0..4]`.
pub fn solidity_selector(signature: &str) -> [u8; 4] {
    let digest = Keccak256::digest(signature.as_bytes());
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Calcula o hash `keccak256` de 32 bytes compatível com Solidity `keccak256(bytes)`.
pub fn keccak256_bytes(input: &[u8]) -> [u8; 32] {
    let digest = Keccak256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn encode_u64_abi_word(value: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..32].copy_from_slice(&value.to_be_bytes());
    word
}

fn encode_usize_abi_word(value: usize) -> [u8; 32] {
    encode_u64_abi_word(value as u64)
}

fn append_abi_dynamic_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&encode_usize_abi_word(data.len()));
    out.extend_from_slice(data);
    let rem = data.len() % 32;
    if rem != 0 {
        out.resize(out.len() + (32 - rem), 0u8);
    }
}

fn encode_envelope_recovery_proof_tuple(proof: &OnChainEnvelopeRecoveryProof) -> Vec<u8> {
    let sig_padded_len = proof.signature.len().div_ceil(32) * 32;
    let sig_offset: usize = 32 * 6;
    let pubkey_offset: usize = sig_offset + 32 + sig_padded_len;
    let pubkey_padded_len = proof.pubkey.len().div_ceil(32) * 32;

    let mut tuple = Vec::with_capacity(pubkey_offset + 32 + pubkey_padded_len);
    tuple.extend_from_slice(&proof.envelope_digest);
    tuple.extend_from_slice(&proof.recovery_evidence_digest);
    tuple.extend_from_slice(&encode_u64_abi_word(proof.measured_at));
    tuple.extend_from_slice(&encode_usize_abi_word(sig_offset));
    tuple.extend_from_slice(&encode_usize_abi_word(pubkey_offset));
    tuple.extend_from_slice(&proof.signature_scheme);
    append_abi_dynamic_bytes(&mut tuple, &proof.signature);
    append_abi_dynamic_bytes(&mut tuple, &proof.pubkey);
    tuple
}

/// Calcula o digest determinístico de [`OnChainOperationalEnvelope`] idêntico a
/// `SeamS7AuthorityVerifier.sol::computeEnvelopeDigest`.
pub fn compute_operational_envelope_digest(envelope: &OnChainOperationalEnvelope) -> [u8; 32] {
    let domain = keccak256_bytes(b"ARKHE_SEAM_S7_OPERATIONAL_ENVELOPE_V1");
    let mut encoded = Vec::with_capacity(32 * 5);
    encoded.extend_from_slice(&domain);
    encoded.extend_from_slice(&envelope.model_id);
    encoded.extend_from_slice(&encode_u64_abi_word(envelope.chain_id));
    encoded.extend_from_slice(&encode_u64_abi_word(envelope.max_latency_ms));
    encoded.extend_from_slice(&envelope.hardware_profile_hash);
    keccak256_bytes(&encoded)
}

/// Assinatura canônica Solidity de `registerAuthorityTokenWithEnvelope`.
pub const REGISTER_AUTHORITY_TOKEN_WITH_ENVELOPE_SIG: &str = "registerAuthorityTokenWithEnvelope((bytes32,bytes32,bytes32,bytes32,bytes32,uint64,bytes32),(bytes32,uint256,uint64,bytes32))";

/// Assinatura canônica Solidity de `enforceSeamS7WithEnvelope`.
pub const ENFORCE_SEAM_S7_WITH_ENVELOPE_SIG: &str =
    "enforceSeamS7WithEnvelope(bytes32,bytes32,bytes32,bytes32,(bytes32,uint256,uint64,bytes32))";

/// Assinatura canônica Solidity de `revokeAuthorityToken`.
pub const REVOKE_AUTHORITY_TOKEN_SIG: &str =
    "revokeAuthorityToken(bytes32,bytes32,bytes32,bytes32)";

/// Codifica em ABI determinístico o calldata (356 bytes = 4 + 32 * 11) de
/// `SeamS7AuthorityVerifier.sol::registerAuthorityTokenWithEnvelope(AuthorityGrant, OperationalEnvelope)`.
/// Falha fechado se `grant.prereg_refutation_hash == [0u8; 32]`.
pub fn encode_register_authority_token_with_envelope_calldata(
    grant: &OnChainAuthorityGrant,
    envelope: &OnChainOperationalEnvelope,
) -> Result<Vec<u8>, DistributorError> {
    grant.validate()?;
    let mut out = Vec::with_capacity(4 + 32 * 11);
    out.extend_from_slice(&solidity_selector(
        REGISTER_AUTHORITY_TOKEN_WITH_ENVELOPE_SIG,
    ));
    out.extend_from_slice(&grant.proposal_hash);
    out.extend_from_slice(&grant.model_id);
    out.extend_from_slice(&grant.message_hash);
    out.extend_from_slice(&grant.signer_key);
    out.extend_from_slice(&grant.token_digest);
    out.extend_from_slice(&encode_u64_abi_word(grant.expires_at));
    out.extend_from_slice(&grant.prereg_refutation_hash);
    out.extend_from_slice(&envelope.model_id);
    out.extend_from_slice(&encode_u64_abi_word(envelope.chain_id));
    out.extend_from_slice(&encode_u64_abi_word(envelope.max_latency_ms));
    out.extend_from_slice(&envelope.hardware_profile_hash);
    Ok(out)
}

/// Codifica em ABI determinístico o calldata de
/// `SeamS7AuthorityVerifier.sol::enforceSeamS7WithEnvelope(...)`.
pub fn encode_enforce_seam_s7_with_envelope_calldata(
    proposal_hash: [u8; 32],
    model_id: [u8; 32],
    message_hash: [u8; 32],
    signer_key: [u8; 32],
    context: &OnChainOperationalContext,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 32 * 8);
    out.extend_from_slice(&solidity_selector(ENFORCE_SEAM_S7_WITH_ENVELOPE_SIG));
    out.extend_from_slice(&proposal_hash);
    out.extend_from_slice(&model_id);
    out.extend_from_slice(&message_hash);
    out.extend_from_slice(&signer_key);
    out.extend_from_slice(&context.model_id);
    out.extend_from_slice(&encode_u64_abi_word(context.chain_id));
    out.extend_from_slice(&encode_u64_abi_word(context.observed_latency_ms));
    out.extend_from_slice(&context.hardware_profile_hash);
    out
}

/// Codifica em ABI determinístico o calldata de
/// `SeamS7AuthorityVerifier.sol::revokeAuthorityToken(...)`.
pub fn encode_revoke_authority_token_calldata(
    proposal_hash: [u8; 32],
    model_id: [u8; 32],
    message_hash: [u8; 32],
    signer_key: [u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 32 * 4);
    out.extend_from_slice(&solidity_selector(REVOKE_AUTHORITY_TOKEN_SIG));
    out.extend_from_slice(&proposal_hash);
    out.extend_from_slice(&model_id);
    out.extend_from_slice(&message_hash);
    out.extend_from_slice(&signer_key);
    out
}

/// Assinatura canônica Solidity de `SafetyPlane.placeProposalHold`.
pub const PLACE_PROPOSAL_HOLD_SIG: &str = "placeProposalHold(bytes32,bytes32)";

/// Assinatura canônica Solidity de `SafetyPlane.approveRecoveryAction`.
pub const APPROVE_RECOVERY_ACTION_SIG: &str = "approveRecoveryAction(bytes32)";

/// Assinatura canônica Solidity de `SafetyPlane.releaseProposalHold`.
pub const RELEASE_PROPOSAL_HOLD_SIG: &str =
    "releaseProposalHold(bytes32,(bytes32,bytes32,uint64,bytes,bytes,bytes32))";

/// Assinatura canônica Solidity de `SafetyPlane.disarmCircuitBreaker`.
pub const DISARM_CIRCUIT_BREAKER_SIG: &str =
    "disarmCircuitBreaker((bytes32,bytes32,uint64,bytes,bytes,bytes32))";

/// ABI-encodes `SafetyPlane.sol::recordHeartbeat(uint64,uint64,bytes32)`.
pub fn encode_record_heartbeat_calldata(
    juno_height: u64,
    juno_timestamp: u64,
    proof_hash: [u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 32 * 3);
    out.extend_from_slice(&solidity_selector("recordHeartbeat(uint64,uint64,bytes32)"));
    let mut word1 = [0u8; 32];
    word1[24..32].copy_from_slice(&juno_height.to_be_bytes());
    out.extend_from_slice(&word1);
    let mut word2 = [0u8; 32];
    word2[24..32].copy_from_slice(&juno_timestamp.to_be_bytes());
    out.extend_from_slice(&word2);
    out.extend_from_slice(&proof_hash);
    out
}

/// Codifica em ABI determinístico o calldata de `SafetyPlane.sol::placeProposalHold(bytes32,bytes32)`.
pub fn encode_place_proposal_hold_calldata(
    proposal_hash: [u8; 32],
    reason_code: [u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 32 * 2);
    out.extend_from_slice(&solidity_selector(PLACE_PROPOSAL_HOLD_SIG));
    out.extend_from_slice(&proposal_hash);
    out.extend_from_slice(&reason_code);
    out
}

/// Codifica em ABI determinístico o calldata de `SafetyPlane.sol::approveRecoveryAction(bytes32)`.
pub fn encode_approve_recovery_action_calldata(action_hash: [u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 32);
    out.extend_from_slice(&solidity_selector(APPROVE_RECOVERY_ACTION_SIG));
    out.extend_from_slice(&action_hash);
    out
}

/// Codifica em ABI determinístico o calldata de `SafetyPlane.sol::releaseProposalHold(bytes32,EnvelopeRecoveryProof)`.
pub fn encode_release_proposal_hold_calldata(
    proposal_hash: [u8; 32],
    proof: &OnChainEnvelopeRecoveryProof,
) -> Vec<u8> {
    let tuple = encode_envelope_recovery_proof_tuple(proof);
    let mut out = Vec::with_capacity(4 + 64 + tuple.len());
    out.extend_from_slice(&solidity_selector(RELEASE_PROPOSAL_HOLD_SIG));
    out.extend_from_slice(&proposal_hash);
    out.extend_from_slice(&encode_usize_abi_word(64));
    out.extend_from_slice(&tuple);
    out
}

/// Codifica em ABI determinístico o calldata de `SafetyPlane.sol::disarmCircuitBreaker(EnvelopeRecoveryProof)`.
pub fn encode_disarm_circuit_breaker_calldata(proof: &OnChainEnvelopeRecoveryProof) -> Vec<u8> {
    let tuple = encode_envelope_recovery_proof_tuple(proof);
    let mut out = Vec::with_capacity(4 + 32 + tuple.len());
    out.extend_from_slice(&solidity_selector(DISARM_CIRCUIT_BREAKER_SIG));
    out.extend_from_slice(&encode_usize_abi_word(32));
    out.extend_from_slice(&tuple);
    out
}

/// Timeout padrão de conexão TCP/TLS para clientes HTTP do `arkhe-lease-distributor`.
pub const DEFAULT_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout padrão total de requisição HTTP para clientes RPC/LCD do `arkhe-lease-distributor`.
pub const DEFAULT_HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Tamanho máximo aceito para respostas HTTP/JSON dos clientes do `arkhe-lease-distributor` (2 MiB).
pub const MAX_LEASE_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

fn is_metadata_hostname(host_lower: &str) -> bool {
    matches!(
        host_lower,
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "metadata.aws.internal"
            | "metadata.azure.internal"
    )
}

fn is_loopback_host(host_lower: &str) -> bool {
    if host_lower == "localhost" {
        return true;
    }
    let bare = host_lower
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_lower);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback())
        }
        Err(_) => false,
    }
}

fn validate_outbound_ip(ip: std::net::IpAddr) -> Result<(), String> {
    match ip {
        std::net::IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() {
                return Err(format!("IP não roteável bloqueado por SSRF: {v4}"));
            }
            if v4.is_link_local() {
                return Err(format!("IP link-local/metadata bloqueado por SSRF: {v4}"));
            }
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
            let is_reserved = octets[0] >= 240;
            if v4.is_private() || is_cgnat || is_reserved {
                return Err(format!("IP privado/RFC1918 bloqueado por SSRF: {v4}"));
            }
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return validate_outbound_ip(std::net::IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            let is_v4_compatible = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0
                && (segs[6] != 0 || segs[7] > 1);
            if is_v4_compatible {
                let compat = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return validate_outbound_ip(std::net::IpAddr::V4(compat));
            }
            if v6.is_unspecified() || v6.is_multicast() {
                return Err(format!("IPv6 não roteável bloqueado por SSRF: {v6}"));
            }
            let seg0 = segs[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_aws_ec2_metadata = segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            if is_link_local || is_aws_ec2_metadata {
                return Err(format!("IPv6 link-local/metadata bloqueado por SSRF: {v6}"));
            }
            if is_ula {
                return Err(format!("IPv6 privado (ULA) bloqueado por SSRF: {v6}"));
            }
        }
    }
    Ok(())
}

/// Valida localmente a URL de endpoint HTTP/JSON-RPC contra SSRF e transporte inseguro
/// (fail-closed), sem adicionar dependência de `arkhe-core` ao grafo Cargo.
///
/// Rejeita URLs vazias, com caracteres de controle, credenciais embutidas (`userinfo`),
/// esquemas fora de `https://` / `http://`, `http://` não-loopback, hostnames de metadata
/// de nuvem e IPs literais privados/link-local/não roteáveis.
///
/// **Limitação explícita:** validação apenas sintática/literal da URL não bloqueia
/// DNS rebinding até acoplar `arkhe_core::egress::SafeEgressResolver`.
fn validate_endpoint_url(raw: &str) -> Result<String, DistributorError> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DistributorError::InvalidEndpointUrl(
            "URL não pode conter caracteres de controle".into(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DistributorError::InvalidEndpointUrl(
            "URL de endpoint vazia".into(),
        ));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| DistributorError::InvalidEndpointUrl(format!("URL malformada: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DistributorError::InvalidEndpointUrl(
            "URL não pode conter credenciais embutidas (userinfo)".into(),
        ));
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(DistributorError::InvalidEndpointUrl(
            "URL deve usar https:// ou http:// em loopback".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| DistributorError::InvalidEndpointUrl("URL sem host".into()))?;
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err(DistributorError::InvalidEndpointUrl("URL sem host".into()));
    }
    if is_metadata_hostname(&host_lower) {
        return Err(DistributorError::InvalidEndpointUrl(format!(
            "host de metadata bloqueado por SSRF: {host_lower}"
        )));
    }
    let bare = host_lower
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&host_lower);
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        validate_outbound_ip(ip).map_err(DistributorError::InvalidEndpointUrl)?;
    }
    if scheme == "http" && !is_loopback_host(&host_lower) {
        return Err(DistributorError::InvalidEndpointUrl(
            "URL externa deve usar https:// (http:// permitido apenas em loopback)".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Lê o corpo de uma resposta HTTP em chunks respeitando estritamente o teto `max_bytes`
/// e desserializa o JSON resultante.
async fn read_json_bounded<T, F>(
    mut resp: reqwest::Response,
    max_bytes: usize,
    map_err: F,
) -> Result<T, DistributorError>
where
    T: serde::de::DeserializeOwned,
    F: Fn(String) -> DistributorError,
{
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(DistributorError::ResponseTooLarge { max_bytes });
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| map_err(e.to_string()))? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(DistributorError::ResponseTooLarge { max_bytes });
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|e| map_err(e.to_string()))
}

fn build_hardened_http_client(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::Client, DistributorError> {
    if connect_timeout.is_zero() || request_timeout.is_zero() {
        return Err(DistributorError::Config(
            "connect_timeout e request_timeout devem ser maiores que zero".into(),
        ));
    }
    reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| {
            DistributorError::Config(format!("falha ao construir cliente HTTP endurecido: {e}"))
        })
}

/// Injeta cabeçalhos W3C (`traceparent` e `tracestate`) do span ativo na requisição HTTP
/// sem sobrescrever cabeçalhos já definidos explicitamente pelo chamador.
fn with_w3c_trace_headers(req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    arkhe_telemetry::apply_w3c_trace_headers(
        req,
        |builder, name| {
            builder
                .try_clone()
                .and_then(|cloned| cloned.build().ok())
                .is_some_and(|built| built.headers().contains_key(name))
        },
        |builder, name, value| builder.header(name, value),
    )
}

/// CosmWasm REST smart-query observer for `xclock-heartbeat-supervisor`.
pub struct CosmWasmXClockObserver {
    client: reqwest::Client,
    lcd_url: String,
    contract_address: String,
}

impl CosmWasmXClockObserver {
    /// Cria um observador REST CosmWasm com os timeouts padrão endurecidos.
    pub fn new(
        lcd_url: impl Into<String>,
        contract_address: impl Into<String>,
    ) -> Result<Self, DistributorError> {
        Self::with_timeouts(
            lcd_url,
            contract_address,
            DEFAULT_HTTP_CONNECT_TIMEOUT,
            DEFAULT_HTTP_REQUEST_TIMEOUT,
        )
    }

    /// Cria um observador REST CosmWasm com timeouts explícitos de conexão e requisição.
    pub fn with_timeouts(
        lcd_url: impl Into<String>,
        contract_address: impl Into<String>,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, DistributorError> {
        let lcd_url = validate_endpoint_url(&lcd_url.into())?
            .trim_end_matches('/')
            .to_string();
        let client = build_hardened_http_client(connect_timeout, request_timeout)?;
        Ok(Self {
            client,
            lcd_url,
            contract_address: contract_address.into(),
        })
    }
}

#[derive(Deserialize)]
struct CosmWasmSmartQueryEnvelope {
    data: XClockHeartbeatState,
}

#[async_trait]
impl XClockObserver for CosmWasmXClockObserver {
    async fn fetch_heartbeat_state(&self) -> Result<XClockHeartbeatState, DistributorError> {
        let query_b64 = BASE64_STANDARD.encode(br#"{"heartbeat_state":{}}"#);
        let url = format!(
            "{}/cosmwasm/wasm/v1/contract/{}/smart/{}",
            self.lcd_url, self.contract_address, query_b64
        );
        let resp = with_w3c_trace_headers(self.client.get(&url))
            .send()
            .await
            .map_err(|e| DistributorError::XClock(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(DistributorError::XClock(format!(
                "HTTP {} querying xclock-heartbeat-supervisor",
                resp.status()
            )));
        }
        let env: CosmWasmSmartQueryEnvelope = read_json_bounded(
            resp,
            MAX_LEASE_HTTP_RESPONSE_BYTES,
            DistributorError::XClock,
        )
        .await?;
        Ok(env.data)
    }
}

/// JSON-RPC client for EVM `SafetyPlane.sol`.
pub struct EvmJsonRpcSafetyPlaneClient {
    client: reqwest::Client,
    rpc_url: String,
    contract_address: String,
    relayer_from: String,
    watched_proposal_hash: Option<[u8; 32]>,
}

impl EvmJsonRpcSafetyPlaneClient {
    /// Cria um cliente JSON-RPC para `SafetyPlane.sol` com os timeouts padrão endurecidos.
    pub fn new(
        rpc_url: impl Into<String>,
        contract_address: impl Into<String>,
        relayer_from: impl Into<String>,
    ) -> Result<Self, DistributorError> {
        Self::with_timeouts(
            rpc_url,
            contract_address,
            relayer_from,
            DEFAULT_HTTP_CONNECT_TIMEOUT,
            DEFAULT_HTTP_REQUEST_TIMEOUT,
        )
    }

    /// Cria um cliente JSON-RPC para `SafetyPlane.sol` com timeouts explícitos de conexão e requisição.
    pub fn with_timeouts(
        rpc_url: impl Into<String>,
        contract_address: impl Into<String>,
        relayer_from: impl Into<String>,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, DistributorError> {
        let rpc_url = validate_endpoint_url(&rpc_url.into())?;
        let client = build_hardened_http_client(connect_timeout, request_timeout)?;
        Ok(Self {
            client,
            rpc_url,
            contract_address: contract_address.into(),
            relayer_from: relayer_from.into(),
            watched_proposal_hash: None,
        })
    }

    pub fn with_watched_proposal_hash(mut self, proposal_hash: [u8; 32]) -> Self {
        self.watched_proposal_hash = Some(proposal_hash);
        self
    }

    async fn eth_call_raw(&self, calldata_hex: &str) -> Result<Vec<u8>, DistributorError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [
                {
                    "to": self.contract_address,
                    "data": calldata_hex,
                },
                "latest"
            ]
        });
        let resp = with_w3c_trace_headers(self.client.post(&self.rpc_url).json(&body))
            .send()
            .await
            .map_err(|e| DistributorError::Evm(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(DistributorError::Evm(format!(
                "eth_call HTTP {} from SafetyPlane RPC",
                resp.status()
            )));
        }
        let val: serde_json::Value =
            read_json_bounded(resp, MAX_LEASE_HTTP_RESPONSE_BYTES, DistributorError::Evm).await?;
        if let Some(err) = val.get("error") {
            return Err(DistributorError::Evm(format!("eth_call error: {err}")));
        }
        let hex_res = val
            .get("result")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DistributorError::Evm("missing eth_call result".into()))?;
        let trimmed = hex_res.strip_prefix("0x").unwrap_or(hex_res);
        hex::decode(trimmed).map_err(|e| DistributorError::Evm(e.to_string()))
    }

    async fn call_bool(&self, signature: &str) -> Result<bool, DistributorError> {
        let sel = format!("0x{}", hex::encode(solidity_selector(signature)));
        let bytes = self.eth_call_raw(&sel).await?;
        Ok(bytes.last().copied().unwrap_or(0) != 0)
    }

    async fn call_u64(&self, signature: &str) -> Result<u64, DistributorError> {
        let sel = format!("0x{}", hex::encode(solidity_selector(signature)));
        let bytes = self.eth_call_raw(&sel).await?;
        if bytes.len() < 32 {
            return Err(DistributorError::Evm(format!(
                "short uint64 ABI response for {signature}"
            )));
        }
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&bytes[24..32]);
        Ok(u64::from_be_bytes(arr))
    }
    async fn send_tx(&self, action: &str, calldata: Vec<u8>) -> Result<String, DistributorError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_sendTransaction",
            "params": [
                {
                    "from": self.relayer_from,
                    "to": self.contract_address,
                    "data": format!("0x{}", hex::encode(calldata)),
                }
            ]
        });
        let resp = with_w3c_trace_headers(self.client.post(&self.rpc_url).json(&body))
            .send()
            .await
            .map_err(|e| DistributorError::Evm(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(DistributorError::Evm(format!(
                "{action} HTTP {} from SafetyPlane RPC",
                resp.status()
            )));
        }
        let val: serde_json::Value =
            read_json_bounded(resp, MAX_LEASE_HTTP_RESPONSE_BYTES, DistributorError::Evm).await?;
        if let Some(err) = val.get("error") {
            return Err(DistributorError::Evm(format!("{action} tx failed: {err}")));
        }
        Ok(val
            .get("result")
            .and_then(|v| v.as_str())
            .unwrap_or("0x")
            .to_string())
    }
}

#[async_trait]
impl SafetyPlaneEvmClient for EvmJsonRpcSafetyPlaneClient {
    async fn fetch_safety_state(&self) -> Result<EvmSafetyPlaneState, DistributorError> {
        let circuit_breaker_tripped = self.call_bool("circuitBreakerTripped()").await?;
        let heartbeat_enforced = self.call_bool("heartbeatEnforced()").await?;
        let heartbeat_ttl_seconds = self.call_u64("heartbeatTtlSeconds()").await?;
        let last_heartbeat_block_height = self.call_u64("lastHeartbeatBlockHeight()").await?;
        let is_heartbeat_fresh = self.call_bool("isHeartbeatFresh()").await?;
        let safety_veto_active = if let Some(proposal_hash) = self.watched_proposal_hash {
            let mut data = Vec::with_capacity(36);
            data.extend_from_slice(&solidity_selector("hasPermanentSafetyVeto(bytes32)"));
            data.extend_from_slice(&proposal_hash);
            let bytes = self
                .eth_call_raw(&format!("0x{}", hex::encode(&data)))
                .await?;
            bytes.last().copied().unwrap_or(0) != 0
        } else {
            false
        };

        Ok(EvmSafetyPlaneState {
            circuit_breaker_tripped,
            safety_veto_active,
            heartbeat_enforced,
            heartbeat_ttl_seconds,
            last_heartbeat_block_height,
            is_heartbeat_fresh,
        })
    }

    async fn record_heartbeat(
        &self,
        juno_height: u64,
        juno_timestamp: u64,
        proof_hash: [u8; 32],
    ) -> Result<String, DistributorError> {
        let calldata = encode_record_heartbeat_calldata(juno_height, juno_timestamp, proof_hash);
        self.send_tx("recordHeartbeat", calldata).await
    }

    async fn place_proposal_hold(
        &self,
        proposal_hash: [u8; 32],
        reason_code: [u8; 32],
    ) -> Result<String, DistributorError> {
        let calldata = encode_place_proposal_hold_calldata(proposal_hash, reason_code);
        self.send_tx("placeProposalHold", calldata).await
    }

    async fn approve_recovery_action(
        &self,
        action_hash: [u8; 32],
    ) -> Result<String, DistributorError> {
        let calldata = encode_approve_recovery_action_calldata(action_hash);
        self.send_tx("approveRecoveryAction", calldata).await
    }

    async fn release_proposal_hold(
        &self,
        proposal_hash: [u8; 32],
        proof: &OnChainEnvelopeRecoveryProof,
    ) -> Result<String, DistributorError> {
        let calldata = encode_release_proposal_hold_calldata(proposal_hash, proof);
        self.send_tx("releaseProposalHold", calldata).await
    }

    async fn disarm_circuit_breaker(
        &self,
        proof: &OnChainEnvelopeRecoveryProof,
    ) -> Result<String, DistributorError> {
        let calldata = encode_disarm_circuit_breaker_calldata(proof);
        self.send_tx("disarmCircuitBreaker", calldata).await
    }
}

/// Publicador off-chain JSON-RPC para o contrato `SeamS7AuthorityVerifier.sol`.
pub struct EvmJsonRpcSeamS7AuthorityPublisher {
    client: reqwest::Client,
    rpc_url: String,
    contract_address: String,
    governance_from: String,
}

impl EvmJsonRpcSeamS7AuthorityPublisher {
    /// Cria um novo publicador JSON-RPC para `SeamS7AuthorityVerifier.sol` com os timeouts padrão endurecidos.
    pub fn new(
        rpc_url: impl Into<String>,
        contract_address: impl Into<String>,
        governance_from: impl Into<String>,
    ) -> Result<Self, DistributorError> {
        Self::with_timeouts(
            rpc_url,
            contract_address,
            governance_from,
            DEFAULT_HTTP_CONNECT_TIMEOUT,
            DEFAULT_HTTP_REQUEST_TIMEOUT,
        )
    }

    /// Cria um novo publicador JSON-RPC para `SeamS7AuthorityVerifier.sol` com timeouts explícitos.
    pub fn with_timeouts(
        rpc_url: impl Into<String>,
        contract_address: impl Into<String>,
        governance_from: impl Into<String>,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, DistributorError> {
        let rpc_url = validate_endpoint_url(&rpc_url.into())?;
        let client = build_hardened_http_client(connect_timeout, request_timeout)?;
        Ok(Self {
            client,
            rpc_url,
            contract_address: contract_address.into(),
            governance_from: governance_from.into(),
        })
    }

    async fn send_tx(&self, action: &str, calldata: Vec<u8>) -> Result<String, DistributorError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_sendTransaction",
            "params": [
                {
                    "from": self.governance_from,
                    "to": self.contract_address,
                    "data": format!("0x{}", hex::encode(calldata)),
                }
            ]
        });
        let resp = with_w3c_trace_headers(self.client.post(&self.rpc_url).json(&body))
            .send()
            .await
            .map_err(|e| DistributorError::Evm(format!("{action} RPC transport error: {e}")))?;
        if !resp.status().is_success() {
            return Err(DistributorError::Evm(format!(
                "{action} HTTP {} from SeamS7AuthorityVerifier RPC",
                resp.status()
            )));
        }
        let val: serde_json::Value = read_json_bounded(resp, MAX_LEASE_HTTP_RESPONSE_BYTES, |e| {
            DistributorError::Evm(format!("{action} invalid JSON-RPC payload: {e}"))
        })
        .await?;
        if let Some(err) = val.get("error") {
            return Err(DistributorError::Evm(format!("{action} tx failed: {err}")));
        }
        let tx_hash = val
            .get("result")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DistributorError::Evm(format!("{action} missing JSON-RPC tx hash result"))
            })?;
        Ok(tx_hash.to_string())
    }
}

#[async_trait]
impl SeamS7AuthorityPublisher for EvmJsonRpcSeamS7AuthorityPublisher {
    async fn register_authority_token_with_envelope(
        &self,
        grant: &OnChainAuthorityGrant,
        envelope: &OnChainOperationalEnvelope,
    ) -> Result<String, DistributorError> {
        let calldata = encode_register_authority_token_with_envelope_calldata(grant, envelope)?;
        self.send_tx("registerAuthorityTokenWithEnvelope", calldata)
            .await
    }

    async fn enforce_seam_s7_with_envelope(
        &self,
        proposal_hash: [u8; 32],
        model_id: [u8; 32],
        message_hash: [u8; 32],
        signer_key: [u8; 32],
        context: &OnChainOperationalContext,
    ) -> Result<String, DistributorError> {
        let calldata = encode_enforce_seam_s7_with_envelope_calldata(
            proposal_hash,
            model_id,
            message_hash,
            signer_key,
            context,
        );
        self.send_tx("enforceSeamS7WithEnvelope", calldata).await
    }

    async fn revoke_authority_token(
        &self,
        proposal_hash: [u8; 32],
        model_id: [u8; 32],
        message_hash: [u8; 32],
        signer_key: [u8; 32],
    ) -> Result<String, DistributorError> {
        let calldata = encode_revoke_authority_token_calldata(
            proposal_hash,
            model_id,
            message_hash,
            signer_key,
        );
        self.send_tx("revokeAuthorityToken", calldata).await
    }
}

/// Rotatable Ed25519 signer entry used by [`LeaseDistributor`].
#[derive(Clone)]
pub struct LeaseSignerEntry {
    pub key_id: String,
    pub signing_key: SigningKey,
}

/// Configuration for [`LeaseDistributor`].
#[derive(Clone)]
pub struct LeaseDistributorConfig {
    pub lease_ttl_secs: u64,
    pub max_clock_skew_secs: u64,
    pub max_xclock_stall_secs: u64,
    pub threshold: u32,
    pub signers: Vec<LeaseSignerEntry>,
}

/// Outcome of a single [`LeaseDistributor::publish_once`] cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishOutcome {
    /// Nominal signed lease published to the shared-memory bus.
    PublishedNominal {
        lease: SafetyEpochLease,
        relayed_on_chain: bool,
    },
    /// Signed revocation lease published immediately because of on-chain veto or circuit breaker.
    PublishedRevocation {
        lease: SafetyEpochLease,
        reason: String,
    },
    /// Consensus stalled (`xclock-heartbeat-supervisor` stopped advancing); renewals halted so local TTLs expire fail-closed.
    RenewalHaltedStalled {
        last_height: u64,
        stalled_for_secs: u64,
    },
}

/// Coordinates on-chain observation (`xclock-heartbeat-supervisor` + `SafetyPlane.sol`),
/// `recordHeartbeat` relaying, and fast-read `SafetyEpochLease` publication.
pub struct LeaseDistributor {
    xclock: Arc<dyn XClockObserver>,
    evm: Arc<dyn SafetyPlaneEvmClient>,
    bus: SharedMemoryLeaseBus,
    config: LeaseDistributorConfig,
    epoch_counter: AtomicU64,
    last_observed_height: AtomicU64,
    last_height_advance_unix: AtomicU64,
}

impl LeaseDistributor {
    pub fn new(
        xclock: Arc<dyn XClockObserver>,
        evm: Arc<dyn SafetyPlaneEvmClient>,
        bus: SharedMemoryLeaseBus,
        config: LeaseDistributorConfig,
    ) -> Result<Self, DistributorError> {
        if config.lease_ttl_secs == 0 {
            return Err(DistributorError::Config(
                "lease_ttl_secs must be greater than zero".into(),
            ));
        }
        if config.signers.is_empty() || (config.signers.len() as u32) < config.threshold.max(1) {
            return Err(DistributorError::Config(
                "number of signers must be >= threshold".into(),
            ));
        }
        Ok(Self {
            xclock,
            evm,
            bus,
            config,
            epoch_counter: AtomicU64::new(0),
            last_observed_height: AtomicU64::new(0),
            last_height_advance_unix: AtomicU64::new(0),
        })
    }

    pub fn bus(&self) -> &SharedMemoryLeaseBus {
        &self.bus
    }

    /// Executes one poll -> relay -> sign -> publish cycle at the given UNIX timestamp.
    pub async fn publish_once_at(
        &self,
        now_unix_secs: u64,
    ) -> Result<PublishOutcome, DistributorError> {
        let xclock_state = self.xclock.fetch_heartbeat_state().await?;
        let evm_state = self.evm.fetch_safety_state().await?;

        let proof_hash = derive_evm_proof_hash(
            xclock_state.last_block_height,
            xclock_state.last_block_time,
            &xclock_state.last_hash,
        );
        let proof_hash_hex = hex::encode(proof_hash);

        // Immediate revocation if on-chain SAFETY_VETO or circuit breaker is active.
        if evm_state.circuit_breaker_tripped || evm_state.safety_veto_active {
            let epoch_id = self.epoch_counter.fetch_add(1, Ordering::SeqCst) + 1;
            let mut lease = SafetyEpochLease {
                version: SAFETY_EPOCH_LEASE_VERSION,
                epoch_id,
                juno_block_height: xclock_state.last_block_height,
                juno_block_time_secs: xclock_state.last_block_time,
                juno_block_hash: xclock_state.last_hash,
                evm_proof_hash: proof_hash_hex,
                global_estop: evm_state.circuit_breaker_tripped,
                safety_veto_active: evm_state.safety_veto_active,
                local_estop_revoked: false,
                revocation_reason: Some(if evm_state.safety_veto_active {
                    "on_chain_safety_veto".into()
                } else {
                    "on_chain_circuit_breaker".into()
                }),
                issued_at_unix_secs: now_unix_secs,
                ttl_secs: self.config.lease_ttl_secs,
                max_clock_skew_secs: self.config.max_clock_skew_secs,
                threshold: self.config.threshold.max(1),
                signatures: Vec::new(),
            };
            self.sign_lease(&mut lease);
            self.bus.write_lease(&lease)?;
            return Ok(PublishOutcome::PublishedRevocation {
                reason: lease.revocation_reason.clone().unwrap_or_default(),
                lease,
            });
        }

        // Check xclock liveness: halt renewals if consensus stops advancing.
        let prev_height = self.last_observed_height.load(Ordering::SeqCst);
        if xclock_state.last_block_height == 0 {
            return Ok(PublishOutcome::RenewalHaltedStalled {
                last_height: 0,
                stalled_for_secs: self.config.max_xclock_stall_secs,
            });
        }
        if xclock_state.last_block_height > prev_height {
            self.last_observed_height
                .store(xclock_state.last_block_height, Ordering::SeqCst);
            self.last_height_advance_unix
                .store(now_unix_secs, Ordering::SeqCst);
        } else {
            let last_advance = self.last_height_advance_unix.load(Ordering::SeqCst);
            let stalled_for = now_unix_secs.saturating_sub(last_advance);
            if stalled_for > self.config.max_xclock_stall_secs {
                return Ok(PublishOutcome::RenewalHaltedStalled {
                    last_height: xclock_state.last_block_height,
                    stalled_for_secs: stalled_for,
                });
            }
        }

        // Relay monotonic heartbeat on-chain to SafetyPlane.sol::recordHeartbeat.
        let relayed_on_chain =
            if xclock_state.last_block_height > evm_state.last_heartbeat_block_height {
                self.evm
                    .record_heartbeat(
                        xclock_state.last_block_height,
                        xclock_state.last_block_time,
                        proof_hash,
                    )
                    .await?;
                true
            } else {
                false
            };

        let epoch_id = self.epoch_counter.fetch_add(1, Ordering::SeqCst) + 1;
        let mut lease = SafetyEpochLease {
            version: SAFETY_EPOCH_LEASE_VERSION,
            epoch_id,
            juno_block_height: xclock_state.last_block_height,
            juno_block_time_secs: xclock_state.last_block_time,
            juno_block_hash: xclock_state.last_hash,
            evm_proof_hash: proof_hash_hex,
            global_estop: false,
            safety_veto_active: false,
            local_estop_revoked: false,
            revocation_reason: None,
            issued_at_unix_secs: now_unix_secs,
            ttl_secs: self.config.lease_ttl_secs,
            max_clock_skew_secs: self.config.max_clock_skew_secs,
            threshold: self.config.threshold.max(1),
            signatures: Vec::new(),
        };
        self.sign_lease(&mut lease);
        self.bus.write_lease(&lease)?;

        Ok(PublishOutcome::PublishedNominal {
            lease,
            relayed_on_chain,
        })
    }

    /// Convenience wrapper using the current system wall clock.
    pub async fn publish_once(&self) -> Result<PublishOutcome, DistributorError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.publish_once_at(now).await
    }

    fn sign_lease(&self, lease: &mut SafetyEpochLease) {
        for signer in &self.config.signers {
            lease.sign_with(&signer.key_id, &signer.signing_key);
        }
    }
}

/// Default distributor configuration helper with a single signer.
pub fn default_single_signer_config(
    key_id: impl Into<String>,
    signing_key: SigningKey,
    lease_ttl_secs: u64,
) -> LeaseDistributorConfig {
    LeaseDistributorConfig {
        lease_ttl_secs,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        max_xclock_stall_secs: lease_ttl_secs,
        threshold: 1,
        signers: vec![LeaseSignerEntry {
            key_id: key_id.into(),
            signing_key,
        }],
    }
}

/// Runs the distributor polling loop until `shutdown_rx` signals `true`.
///
/// Updates `heartbeat_file` on healthy publish cycles so `arkhe-health-agent` can expose
/// `/healthz` and `/readyz` without embedding an async HTTP framework in the daemon.
pub async fn run_distributor_loop(
    distributor: &LeaseDistributor,
    poll_interval: std::time::Duration,
    heartbeat_file: Option<&std::path::Path>,
    ready: Arc<AtomicBool>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    ready.store(false, Ordering::SeqCst);
    let mut interval =
        tokio::time::interval(poll_interval.max(std::time::Duration::from_millis(50)));
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = interval.tick() => {
                match distributor.publish_once().await {
                    Ok(PublishOutcome::PublishedNominal { lease, relayed_on_chain }) => {
                        ready.store(true, Ordering::SeqCst);
                        tracing::info!(
                            epoch_id = lease.epoch_id,
                            height = lease.juno_block_height,
                            relayed_on_chain,
                            "published nominal SafetyEpochLease"
                        );
                        metrics::counter!(
                            "arkhe_lease_distributor_cycles_total",
                            "outcome" => "nominal"
                        )
                        .increment(1);
                        if let Some(hb) = heartbeat_file {
                            let _ = arkhe_observability::touch_heartbeat_file(hb);
                        }
                    }
                    Ok(PublishOutcome::PublishedRevocation { lease, reason }) => {
                        ready.store(true, Ordering::SeqCst);
                        tracing::warn!(
                            epoch_id = lease.epoch_id,
                            reason = %reason,
                            "published global E-stop/veto SafetyEpochLease revocation"
                        );
                        metrics::counter!(
                            "arkhe_lease_distributor_cycles_total",
                            "outcome" => "revocation"
                        )
                        .increment(1);
                        if let Some(hb) = heartbeat_file {
                            let _ = arkhe_observability::touch_heartbeat_file(hb);
                        }
                    }
                    Ok(PublishOutcome::RenewalHaltedStalled { last_height, stalled_for_secs }) => {
                        ready.store(false, Ordering::SeqCst);
                        metrics::counter!(
                            "arkhe_lease_distributor_cycles_total",
                            "outcome" => "stalled"
                        )
                        .increment(1);
                        tracing::error!(
                            last_height,
                            stalled_for_secs,
                            "xclock-heartbeat-supervisor stalled; halting lease renewals for fail-closed expiry"
                        );
                    }
                    Err(err) => {
                        ready.store(false, Ordering::SeqCst);
                        metrics::counter!(
                            "arkhe_lease_distributor_cycles_total",
                            "outcome" => "error"
                        )
                        .increment(1);
                        tracing::error!(error = %err, "lease distributor cycle failed; fail-closed TTL will expire");
                    }
                }
            }
        }
    }
    ready.store(false, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_kernel::safety_lease::SafetyEpochLeaseVerifier;
    use std::sync::Mutex;
    use std::time::Instant;

    struct MockXClock {
        state: Mutex<XClockHeartbeatState>,
    }

    #[async_trait]
    impl XClockObserver for MockXClock {
        async fn fetch_heartbeat_state(&self) -> Result<XClockHeartbeatState, DistributorError> {
            Ok(self.state.lock().unwrap().clone())
        }
    }

    struct MockEvm {
        state: Mutex<EvmSafetyPlaneState>,
        recorded: Mutex<Vec<(u64, u64, [u8; 32])>>,
    }

    #[async_trait]
    impl SafetyPlaneEvmClient for MockEvm {
        async fn fetch_safety_state(&self) -> Result<EvmSafetyPlaneState, DistributorError> {
            Ok(self.state.lock().unwrap().clone())
        }

        async fn record_heartbeat(
            &self,
            juno_height: u64,
            juno_timestamp: u64,
            proof_hash: [u8; 32],
        ) -> Result<String, DistributorError> {
            self.recorded
                .lock()
                .unwrap()
                .push((juno_height, juno_timestamp, proof_hash));
            self.state.lock().unwrap().last_heartbeat_block_height = juno_height;
            Ok("0xdeadbeef".into())
        }

        async fn place_proposal_hold(
            &self,
            _proposal_hash: [u8; 32],
            _reason_code: [u8; 32],
        ) -> Result<String, DistributorError> {
            Ok("0xhold".into())
        }

        async fn approve_recovery_action(
            &self,
            _action_hash: [u8; 32],
        ) -> Result<String, DistributorError> {
            Ok("0xapprove".into())
        }

        async fn release_proposal_hold(
            &self,
            _proposal_hash: [u8; 32],
            _proof: &OnChainEnvelopeRecoveryProof,
        ) -> Result<String, DistributorError> {
            Ok("0xrelease".into())
        }

        async fn disarm_circuit_breaker(
            &self,
            _proof: &OnChainEnvelopeRecoveryProof,
        ) -> Result<String, DistributorError> {
            Ok("0xdisarm".into())
        }
    }

    #[test]
    fn encodes_record_heartbeat_abi_calldata_deterministically() {
        let proof = [0xABu8; 32];
        let calldata = encode_record_heartbeat_calldata(12345, 1_700_000_000, proof);
        assert_eq!(calldata.len(), 4 + 96);
        assert_eq!(
            &calldata[0..4],
            &solidity_selector("recordHeartbeat(uint64,uint64,bytes32)")
        );
        assert_eq!(&calldata[4 + 24..4 + 32], &12345u64.to_be_bytes());
        assert_eq!(&calldata[36 + 24..36 + 32], &1_700_000_000u64.to_be_bytes());
        assert_eq!(&calldata[68..100], &proof);
    }

    #[tokio::test]
    async fn relays_record_heartbeat_publishes_lease_and_revokes_on_veto_or_stall() {
        let key = SigningKey::from_bytes(&[0x7Au8; 32]);
        let path = std::env::temp_dir().join(format!(
            "arkhe-distributor-test-{}.json",
            std::process::id()
        ));
        let bus = SharedMemoryLeaseBus::new(&path);

        let xclock = Arc::new(MockXClock {
            state: Mutex::new(XClockHeartbeatState {
                tick_count: 1,
                last_block_height: 100,
                last_block_time: 1_700_000_100,
                last_hash: "blockhash100".into(),
                unjail_count: 0,
                last_unjail_height: 0,
                last_unjail_time: 0,
            }),
        });
        let evm = Arc::new(MockEvm {
            state: Mutex::new(EvmSafetyPlaneState {
                circuit_breaker_tripped: false,
                safety_veto_active: false,
                heartbeat_enforced: true,
                heartbeat_ttl_seconds: 30,
                last_heartbeat_block_height: 99,
                is_heartbeat_fresh: true,
            }),
            recorded: Mutex::new(Vec::new()),
        });

        let cfg = default_single_signer_config("dist-v1", key.clone(), 15);
        let distributor = LeaseDistributor::new(xclock.clone(), evm.clone(), bus.clone(), cfg)
            .expect("create distributor");
        let verifier = SafetyEpochLeaseVerifier::with_single_key("dist-v1", key.verifying_key())
            .with_bus(bus.clone());

        // 1. Nominal tick -> relays recordHeartbeat on-chain & writes valid v2 lease
        let out = distributor.publish_once_at(1_700_000_100).await.unwrap();
        match out {
            PublishOutcome::PublishedNominal {
                lease,
                relayed_on_chain,
            } => {
                assert!(relayed_on_chain);
                assert_eq!(lease.version, 2);
                assert!(lease
                    .canonical_signing_bytes()
                    .starts_with(b"ARKHE:SAFETY:EPOCH_LEASE:v2\0"));
                assert_eq!(lease.juno_block_height, 100);
                verifier
                    .verify_lease_at(&lease, 1_700_000_101, Instant::now())
                    .expect("published lease must verify");

                // Legacy v1 leases must be rejected fail-closed
                let mut legacy_v1 = lease.clone();
                legacy_v1.version = 1;
                assert_eq!(
                    verifier.verify_lease_at(&legacy_v1, 1_700_000_101, Instant::now()),
                    Err(SafetyLeaseError::UnsupportedVersion(1))
                );
            }
            other => panic!("expected PublishedNominal, got {other:?}"),
        }
        assert_eq!(evm.recorded.lock().unwrap().len(), 1);

        // Verify cross-repo v2 golden vector fixture compatibility
        let golden: serde_json::Value =
            serde_json::from_str(arkhe_kernel::safety_lease::GOLDEN_VECTORS_V2_JSON)
                .expect("parse golden v2 vectors");
        let golden_nominal: SafetyEpochLease =
            serde_json::from_value(golden["nominal_none"]["lease"].clone()).unwrap();
        assert_eq!(
            hex::encode(golden_nominal.canonical_signing_bytes()),
            golden["nominal_none"]["canonical_signing_bytes_hex"]
                .as_str()
                .unwrap()
        );

        // 2. Consensus stall -> distributor stops renewing so local TTL expires fail-closed
        let stall = distributor.publish_once_at(1_700_000_125).await.unwrap();
        assert!(matches!(
            stall,
            PublishOutcome::RenewalHaltedStalled {
                last_height: 100,
                ..
            }
        ));
        let stale_lease = bus.read_lease().unwrap();
        assert_eq!(
            verifier.verify_lease_at(&stale_lease, 1_700_000_125, Instant::now()),
            Err(SafetyLeaseError::ExpiredWallClock)
        );

        // 3. On-chain SAFETY_VETO -> immediate signed revocation lease published
        evm.state.lock().unwrap().safety_veto_active = true;
        let veto_out = distributor.publish_once_at(1_700_000_126).await.unwrap();
        assert!(matches!(
            veto_out,
            PublishOutcome::PublishedRevocation { .. }
        ));
        let veto_lease = bus.read_lease().unwrap();
        assert_eq!(
            verifier.verify_lease_at(&veto_lease, 1_700_000_126, Instant::now()),
            Err(SafetyLeaseError::OnChainVetoActive)
        );

        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn lease_distributor_admin_server_serves_probes_and_metrics_on_loopback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let registry = Arc::new(
            arkhe_health::HealthRegistry::new("arkhe-lease-distributor").with_check(
                arkhe_health::SyncHealthCheck::new("lease_publisher", || true),
            ),
        );
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (addr, handle) = arkhe_health::axum::spawn_loopback_admin_server(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            shutdown_rx,
        )
        .await
        .unwrap();

        arkhe_observability::record_rpc_request(
            "arkhe-lease-distributor",
            "publish_once",
            "ok",
            std::time::Duration::from_millis(4),
        );

        for (path, expected_substr) in [
            ("/healthz", "\"alive\":true"),
            ("/readyz", "\"ready\":true"),
            ("/metrics", "rpc_requests_total"),
        ] {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let req =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut raw = String::new();
            stream.read_to_string(&mut raw).await.unwrap();
            assert!(
                raw.starts_with("HTTP/1.1 200"),
                "rota {path} deve responder HTTP 200, obtido: {raw}"
            );
            assert!(
                raw.contains(expected_substr),
                "rota {path} deve conter {expected_substr}, obtido: {raw}"
            );
        }

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .expect("admin server do lease-distributor deve encerrar graciosamente")
            .unwrap();
    }

    #[tokio::test]
    async fn daemon_updates_heartbeat_file_and_serves_sync_metrics() {
        use std::io::{Read, Write};

        let key = SigningKey::from_bytes(&[0x7Bu8; 32]);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let lease_path = std::env::temp_dir().join(format!(
            "arkhe-distributor-hb-lease-{}-{nanos}.json",
            std::process::id()
        ));
        let hb_file = std::env::temp_dir().join(format!(
            "arkhe-distributor-hb-{}-{nanos}.hb",
            std::process::id()
        ));
        let bus = SharedMemoryLeaseBus::new(&lease_path);

        let xclock = Arc::new(MockXClock {
            state: Mutex::new(XClockHeartbeatState {
                tick_count: 1,
                last_block_height: 500,
                last_block_time: 1_700_000_500,
                last_hash: "blockhash500".into(),
                unjail_count: 0,
                last_unjail_height: 0,
                last_unjail_time: 0,
            }),
        });
        let evm = Arc::new(MockEvm {
            state: Mutex::new(EvmSafetyPlaneState {
                circuit_breaker_tripped: false,
                safety_veto_active: false,
                heartbeat_enforced: true,
                heartbeat_ttl_seconds: 30,
                last_heartbeat_block_height: 499,
                is_heartbeat_fresh: true,
            }),
            recorded: Mutex::new(Vec::new()),
        });

        let cfg = default_single_signer_config("dist-hb-v1", key, 15);
        let distributor =
            Arc::new(LeaseDistributor::new(xclock, evm, bus, cfg).expect("create distributor"));

        // Reject non-loopback metrics bind address fail-closed.
        assert!(
            arkhe_observability::spawn_loopback_sync_metrics_server(
                "0.0.0.0:0",
                "arkhe-lease-distributor"
            )
            .is_err(),
            "non-loopback metrics address must be rejected"
        );

        let metrics_handle = arkhe_observability::spawn_loopback_sync_metrics_server(
            "127.0.0.1:0",
            "arkhe-lease-distributor",
        )
        .expect("spawn loopback metrics server");
        let metrics_addr = metrics_handle.local_addr();

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let dist_clone = Arc::clone(&distributor);
        let hb_clone = hb_file.clone();
        let loop_handle = tokio::spawn(async move {
            run_distributor_loop(
                &dist_clone,
                std::time::Duration::from_millis(50),
                Some(&hb_clone),
                Arc::new(AtomicBool::new(false)),
                shutdown_rx,
            )
            .await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let raw_hb = std::fs::read_to_string(&hb_file)
            .expect("heartbeat file must be written on healthy distributor cycles");
        let ts: u64 = raw_hb
            .trim()
            .parse()
            .expect("heartbeat file must contain unix timestamp");
        assert!(ts > 0);

        let mut stream = std::net::TcpStream::connect(metrics_addr).expect("connect metrics");
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 OK"),
            "expected 200 OK from /metrics, got: {response}"
        );
        assert!(
            response.contains("http_requests_total"),
            "expected Prometheus metrics exposition, got: {response}"
        );

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(2), loop_handle)
            .await
            .expect("run_distributor_loop must stop on shutdown")
            .expect("loop join");
        metrics_handle.shutdown();
        let _ = std::fs::remove_file(&lease_path);
        let _ = std::fs::remove_file(&hb_file);
    }

    struct ToggleableMockXClock {
        state: Mutex<XClockHeartbeatState>,
        fail: AtomicBool,
    }

    #[async_trait]
    impl XClockObserver for ToggleableMockXClock {
        async fn fetch_heartbeat_state(&self) -> Result<XClockHeartbeatState, DistributorError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(DistributorError::XClock(
                    "xclock indisponível simulado".into(),
                ));
            }
            Ok(self.state.lock().unwrap().clone())
        }
    }

    async fn http_get_status_and_body(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let status = raw
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let body = raw
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body)
    }

    async fn wait_for_readyz_status(
        addr: std::net::SocketAddr,
        expected: u16,
    ) -> (u16, serde_json::Value) {
        let deadline = Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let (status, body) = http_get_status_and_body(addr, "/readyz").await;
            if status == expected {
                let json: serde_json::Value = serde_json::from_str(&body).unwrap();
                return (status, json);
            }
            if Instant::now() >= deadline {
                panic!(
                    "timeout aguardando /readyz HTTP {expected}; último status={status}, body={body}"
                );
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }

    #[tokio::test]
    async fn lease_distributor_readyz_tracks_publish_and_stall_state() {
        let key = SigningKey::from_bytes(&[0x7Cu8; 32]);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let lease_path = std::env::temp_dir().join(format!(
            "arkhe-distributor-readyz-{}-{nanos}.json",
            std::process::id()
        ));
        let bus = SharedMemoryLeaseBus::new(&lease_path);
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let xclock = Arc::new(ToggleableMockXClock {
            state: Mutex::new(XClockHeartbeatState {
                tick_count: 1,
                last_block_height: 700,
                last_block_time: now_secs,
                last_hash: "blockhash700".into(),
                unjail_count: 0,
                last_unjail_height: 0,
                last_unjail_time: 0,
            }),
            fail: AtomicBool::new(false),
        });
        let evm = Arc::new(MockEvm {
            state: Mutex::new(EvmSafetyPlaneState {
                circuit_breaker_tripped: false,
                safety_veto_active: false,
                heartbeat_enforced: true,
                heartbeat_ttl_seconds: 30,
                last_heartbeat_block_height: 699,
                is_heartbeat_fresh: true,
            }),
            recorded: Mutex::new(Vec::new()),
        });

        let cfg = default_single_signer_config("dist-readyz-v1", key, 15);
        let distributor = Arc::new(
            LeaseDistributor::new(xclock.clone(), evm.clone(), bus, cfg)
                .expect("create distributor"),
        );

        let ready = Arc::new(AtomicBool::new(false));
        let ready_flag = Arc::clone(&ready);
        let registry = Arc::new(
            arkhe_health::HealthRegistry::new("arkhe-lease-distributor").with_check(
                arkhe_health::SyncHealthCheck::new("lease_publisher", move || {
                    ready_flag.load(Ordering::SeqCst)
                }),
            ),
        );

        let (admin_shutdown_tx, admin_shutdown_rx) = tokio::sync::watch::channel(false);
        let (addr, admin_handle) = arkhe_health::axum::spawn_loopback_admin_server(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            admin_shutdown_rx,
        )
        .await
        .unwrap();

        // Antes do primeiro ciclo saudável, /readyz deve responder HTTP 503 (fail-closed).
        let (initial_status, initial_body) = http_get_status_and_body(addr, "/readyz").await;
        assert_eq!(
            initial_status, 503,
            "deve iniciar não pronto: {initial_body}"
        );
        let initial_json: serde_json::Value = serde_json::from_str(&initial_body).unwrap();
        assert_eq!(initial_json["ready"], false);
        assert_eq!(initial_json["components"]["lease_publisher"], "unavailable");

        let (loop_shutdown_tx, loop_shutdown_rx) = tokio::sync::watch::channel(false);
        let dist_clone = Arc::clone(&distributor);
        let loop_ready = Arc::clone(&ready);
        let loop_handle = tokio::spawn(async move {
            run_distributor_loop(
                &dist_clone,
                std::time::Duration::from_millis(50),
                None,
                loop_ready,
                loop_shutdown_rx,
            )
            .await;
        });

        // 1. Publicação nominal -> HTTP 200.
        let (_, nominal_json) = wait_for_readyz_status(addr, 200).await;
        assert_eq!(nominal_json["ready"], true);
        assert_eq!(nominal_json["components"]["lease_publisher"], "ready");

        // 2. Stall do x/clock (last_block_height == 0 -> RenewalHaltedStalled) -> HTTP 503.
        xclock.state.lock().unwrap().last_block_height = 0;
        let (_, stall_json) = wait_for_readyz_status(addr, 503).await;
        assert_eq!(stall_json["ready"], false);
        assert_eq!(stall_json["components"]["lease_publisher"], "unavailable");

        // 3. Publicação de revogação (SAFETY_VETO ativo) -> HTTP 200.
        evm.state.lock().unwrap().safety_veto_active = true;
        let (_, rev_json) = wait_for_readyz_status(addr, 200).await;
        assert_eq!(rev_json["ready"], true);

        // 4. Erro de RPC no x/clock -> HTTP 503.
        xclock.fail.store(true, Ordering::SeqCst);
        let (_, err_json) = wait_for_readyz_status(addr, 503).await;
        assert_eq!(err_json["ready"], false);
        assert_eq!(err_json["components"]["lease_publisher"], "unavailable");

        // 5. Recuperação nominal e encerramento gracioso -> HTTP 503 no shutdown.
        xclock.fail.store(false, Ordering::SeqCst);
        evm.state.lock().unwrap().safety_veto_active = false;
        xclock.state.lock().unwrap().last_block_height = 701;
        let _ = wait_for_readyz_status(addr, 200).await;

        let _ = loop_shutdown_tx.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(2), loop_handle)
            .await
            .expect("run_distributor_loop deve encerrar no shutdown")
            .unwrap();
        let (shutdown_status, _) = http_get_status_and_body(addr, "/readyz").await;
        assert_eq!(
            shutdown_status, 503,
            "/readyz deve retornar HTTP 503 após encerramento do loop"
        );

        let _ = admin_shutdown_tx.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), admin_handle).await;
        let _ = std::fs::remove_file(&lease_path);
    }

    #[test]
    fn seam_s7_envelope_abi_encoders_match_solidity_layout() {
        let proposal_hash = [0x11u8; 32];
        let model_id = [0x22u8; 32];
        let message_hash = [0x33u8; 32];
        let signer_key = [0x44u8; 32];
        let commit_cert = [0x55u8; 32];
        let hw_profile = [0x66u8; 32];
        let prereg_refutation_hash = [0x77u8; 32];
        let expires_at = 1_900_000_000u64;
        let chain_id = 421_614u64;
        let max_latency_ms = 250u64;
        let observed_latency_ms = 42u64;

        let grant = OnChainAuthorityGrant {
            proposal_hash,
            model_id,
            message_hash,
            signer_key,
            token_digest: commit_cert,
            expires_at,
            prereg_refutation_hash,
        };
        let envelope = OnChainOperationalEnvelope {
            model_id,
            chain_id,
            max_latency_ms,
            hardware_profile_hash: hw_profile,
        };
        let context = OnChainOperationalContext {
            model_id,
            chain_id,
            observed_latency_ms,
            hardware_profile_hash: hw_profile,
        };

        let reg = encode_register_authority_token_with_envelope_calldata(&grant, &envelope)
            .expect("grant válido com prereg_refutation_hash não nulo deve codificar");
        assert_eq!(reg.len(), 4 + 32 * 11);
        assert_eq!(
            &reg[0..4],
            &solidity_selector(REGISTER_AUTHORITY_TOKEN_WITH_ENVELOPE_SIG)
        );
        assert_eq!(&reg[4..36], &proposal_hash);
        assert_eq!(&reg[36..68], &model_id);
        assert_eq!(&reg[68..100], &message_hash);
        assert_eq!(&reg[100..132], &signer_key);
        assert_eq!(&reg[132..164], &commit_cert);
        assert_eq!(&reg[164..196], &encode_u64_abi_word(expires_at));
        assert_eq!(&reg[196..228], &prereg_refutation_hash);
        assert_eq!(&reg[228..260], &model_id);
        assert_eq!(&reg[260..292], &encode_u64_abi_word(chain_id));
        assert_eq!(&reg[292..324], &encode_u64_abi_word(max_latency_ms));
        assert_eq!(&reg[324..356], &hw_profile);

        let zero_grant = OnChainAuthorityGrant {
            prereg_refutation_hash: [0u8; 32],
            ..grant
        };
        assert!(
            encode_register_authority_token_with_envelope_calldata(&zero_grant, &envelope).is_err(),
            "prereg_refutation_hash nulo deve falhar fechado"
        );

        let enf = encode_enforce_seam_s7_with_envelope_calldata(
            proposal_hash,
            model_id,
            message_hash,
            signer_key,
            &context,
        );
        assert_eq!(enf.len(), 4 + 32 * 8);
        assert_eq!(
            &enf[0..4],
            &solidity_selector(ENFORCE_SEAM_S7_WITH_ENVELOPE_SIG)
        );
        assert_eq!(&enf[132..164], &model_id);
        assert_eq!(&enf[164..196], &encode_u64_abi_word(chain_id));
        assert_eq!(&enf[196..228], &encode_u64_abi_word(observed_latency_ms));
        assert_eq!(&enf[228..260], &hw_profile);

        let rev = encode_revoke_authority_token_calldata(
            proposal_hash,
            model_id,
            message_hash,
            signer_key,
        );
        assert_eq!(rev.len(), 4 + 32 * 4);
        assert_eq!(&rev[0..4], &solidity_selector(REVOKE_AUTHORITY_TOKEN_SIG));
        assert_eq!(&rev[4..36], &proposal_hash);
        assert_eq!(&rev[100..132], &signer_key);

        let digest_a = compute_operational_envelope_digest(&envelope);
        let digest_b = compute_operational_envelope_digest(&envelope);
        assert_eq!(digest_a, digest_b);
        assert_ne!(digest_a, [0u8; 32]);
    }

    fn format_canonical_abi_param(param: &serde_json::Value) -> String {
        let ty = param["type"]
            .as_str()
            .expect("campo 'type' obrigatório no ABI JSON");
        if let Some(suffix) = ty.strip_prefix("tuple") {
            let components = param["components"]
                .as_array()
                .expect("parâmetro tuple deve conter 'components' no ABI JSON");
            let inner: Vec<String> = components.iter().map(format_canonical_abi_param).collect();
            format!("({}){suffix}", inner.join(","))
        } else {
            ty.to_string()
        }
    }

    #[test]
    fn test_seam_s7_register_selector_matches_canonical_abi() {
        let abi_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/agievm/abi/SeamS7AuthorityVerifier.json");
        let abi_raw = std::fs::read_to_string(&abi_path)
            .unwrap_or_else(|e| panic!("falha ao ler ABI canônico em {}: {e}", abi_path.display()));
        let abi_json: serde_json::Value =
            serde_json::from_str(&abi_raw).expect("JSON válido em SeamS7AuthorityVerifier.json");
        let entries = abi_json["abi"]
            .as_array()
            .expect("campo 'abi' deve ser um array JSON");
        let fn_entry = entries
            .iter()
            .find(|item| {
                item["type"].as_str() == Some("function")
                    && item["name"].as_str() == Some("registerAuthorityTokenWithEnvelope")
            })
            .expect("função registerAuthorityTokenWithEnvelope ausente no ABI canônico");

        let inputs = fn_entry["inputs"]
            .as_array()
            .expect("campo 'inputs' deve ser um array JSON");
        let input_types: Vec<String> = inputs.iter().map(format_canonical_abi_param).collect();
        let canonical_sig = format!(
            "registerAuthorityTokenWithEnvelope({})",
            input_types.join(",")
        );
        assert_eq!(
            REGISTER_AUTHORITY_TOKEN_WITH_ENVELOPE_SIG, canonical_sig,
            "assinatura Rust diverge do ABI canônico SeamS7AuthorityVerifier.json"
        );

        let expected_selector = solidity_selector(&canonical_sig);
        let grant = OnChainAuthorityGrant {
            proposal_hash: [0x11u8; 32],
            model_id: [0x22u8; 32],
            message_hash: [0x33u8; 32],
            signer_key: [0x44u8; 32],
            token_digest: [0x55u8; 32],
            expires_at: 1_900_000_000,
            prereg_refutation_hash: [0x99u8; 32],
        };
        let envelope = OnChainOperationalEnvelope {
            model_id: [0x22u8; 32],
            chain_id: 421_614,
            max_latency_ms: 250,
            hardware_profile_hash: [0x66u8; 32],
        };
        let calldata = encode_register_authority_token_with_envelope_calldata(&grant, &envelope)
            .expect("calldata canônico deve codificar com sucesso");
        assert_eq!(
            &calldata[0..4],
            &expected_selector,
            "seletor de 4 bytes diverge do ABI canônico"
        );
        assert_eq!(
            calldata.len(),
            356,
            "calldata deve conter exatamente 356 bytes (4 + 32 * 11)"
        );
        assert_eq!(&calldata[196..228], &grant.prereg_refutation_hash);
    }

    #[test]
    fn test_safety_plane_l7_selectors_and_calldata_match_canonical_abi() {
        let abi_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/agievm/abi/SafetyPlane.json");
        let abi_raw = std::fs::read_to_string(&abi_path)
            .unwrap_or_else(|e| panic!("falha ao ler ABI canônico em {}: {e}", abi_path.display()));
        let abi_json: serde_json::Value =
            serde_json::from_str(&abi_raw).expect("JSON válido em SafetyPlane.json");
        let entries = abi_json["abi"]
            .as_array()
            .expect("campo 'abi' deve ser um array JSON");

        let canonical_sig_for = |name: &str| -> String {
            let fn_entry = entries
                .iter()
                .find(|item| {
                    item["type"].as_str() == Some("function") && item["name"].as_str() == Some(name)
                })
                .unwrap_or_else(|| {
                    panic!("função {name} ausente no ABI canônico SafetyPlane.json")
                });
            let inputs = fn_entry["inputs"]
                .as_array()
                .expect("campo 'inputs' deve ser um array JSON");
            let input_types: Vec<String> = inputs.iter().map(format_canonical_abi_param).collect();
            format!("{name}({})", input_types.join(","))
        };

        let hold_sig = canonical_sig_for("placeProposalHold");
        let approve_sig = canonical_sig_for("approveRecoveryAction");
        let release_sig = canonical_sig_for("releaseProposalHold");
        let disarm_sig = canonical_sig_for("disarmCircuitBreaker");

        assert_eq!(hold_sig, "placeProposalHold(bytes32,bytes32)");
        assert_eq!(approve_sig, "approveRecoveryAction(bytes32)");
        assert_eq!(
            release_sig,
            "releaseProposalHold(bytes32,(bytes32,bytes32,uint64,bytes,bytes,bytes32))"
        );
        assert_eq!(
            disarm_sig,
            "disarmCircuitBreaker((bytes32,bytes32,uint64,bytes,bytes,bytes32))"
        );

        let proposal = [0x11u8; 32];
        let reason = [0x22u8; 32];
        let action_hash = [0x33u8; 32];
        let proof = OnChainEnvelopeRecoveryProof {
            envelope_digest: [0x44u8; 32],
            recovery_evidence_digest: [0x55u8; 32],
            measured_at: 1_700_000_123,
            signature: vec![0xAA; 65],
            pubkey: vec![0xBB; 20],
            signature_scheme: [0x66u8; 32],
        };

        let hold_cd = encode_place_proposal_hold_calldata(proposal, reason);
        assert_eq!(&hold_cd[0..4], &solidity_selector(&hold_sig));
        assert_eq!(hold_cd.len(), 68);
        assert_eq!(&hold_cd[4..36], &proposal);
        assert_eq!(&hold_cd[36..68], &reason);

        let approve_cd = encode_approve_recovery_action_calldata(action_hash);
        assert_eq!(&approve_cd[0..4], &solidity_selector(&approve_sig));
        assert_eq!(approve_cd.len(), 36);
        assert_eq!(&approve_cd[4..36], &action_hash);

        let release_cd = encode_release_proposal_hold_calldata(proposal, &proof);
        assert_eq!(&release_cd[0..4], &solidity_selector(&release_sig));
        assert_eq!(&release_cd[4..36], &proposal);
        // Offset da tupla dinâmica no 2º parâmetro: 0x40 (64 bytes).
        assert_eq!(release_cd[67], 64);

        let disarm_cd = encode_disarm_circuit_breaker_calldata(&proof);
        assert_eq!(&disarm_cd[0..4], &solidity_selector(&disarm_sig));
        // Offset da tupla dinâmica no 1º parâmetro: 0x20 (32 bytes).
        assert_eq!(disarm_cd[35], 32);
    }

    #[test]
    fn http_clients_reject_zero_timeouts_fail_closed() {
        assert!(matches!(
            CosmWasmXClockObserver::with_timeouts(
                "http://127.0.0.1:1317",
                "juno1contract",
                Duration::ZERO,
                Duration::from_secs(1),
            ),
            Err(DistributorError::Config(_))
        ));
        assert!(matches!(
            EvmJsonRpcSafetyPlaneClient::with_timeouts(
                "http://127.0.0.1:8545",
                "0x1111111111111111111111111111111111111111",
                "0x2222222222222222222222222222222222222222",
                Duration::from_secs(1),
                Duration::ZERO,
            ),
            Err(DistributorError::Config(_))
        ));
        assert!(matches!(
            EvmJsonRpcSeamS7AuthorityPublisher::with_timeouts(
                "http://127.0.0.1:8545",
                "0x1111111111111111111111111111111111111111",
                "0x2222222222222222222222222222222222222222",
                Duration::ZERO,
                Duration::ZERO,
            ),
            Err(DistributorError::Config(_))
        ));
    }

    #[tokio::test]
    async fn http_clients_enforce_request_timeout_on_stalling_endpoints() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalling listener");
        let addr = listener.local_addr().expect("local_addr");
        let stall_server = tokio::spawn(async move {
            loop {
                if let Ok((_stream, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    });
                }
            }
        });

        let short_timeout = Duration::from_millis(120);
        let base_url = format!("http://{addr}");

        let xclock = CosmWasmXClockObserver::with_timeouts(
            &base_url,
            "juno1xclock",
            short_timeout,
            short_timeout,
        )
        .expect("construir xclock observer");
        let xclock_res =
            tokio::time::timeout(Duration::from_secs(1), xclock.fetch_heartbeat_state())
                .await
                .expect("CosmWasmXClockObserver deve respeitar timeout sem travar");
        assert!(
            matches!(xclock_res, Err(DistributorError::XClock(_))),
            "esperado erro XClock por timeout, obtido: {xclock_res:?}"
        );

        let safety_plane = EvmJsonRpcSafetyPlaneClient::with_timeouts(
            &base_url,
            "0x1111111111111111111111111111111111111111",
            "0x2222222222222222222222222222222222222222",
            short_timeout,
            short_timeout,
        )
        .expect("construir SafetyPlane client");
        let sp_res =
            tokio::time::timeout(Duration::from_secs(1), safety_plane.fetch_safety_state())
                .await
                .expect("EvmJsonRpcSafetyPlaneClient deve respeitar timeout sem travar");
        assert!(
            matches!(sp_res, Err(DistributorError::Evm(_))),
            "esperado erro Evm por timeout, obtido: {sp_res:?}"
        );

        let seam_s7 = EvmJsonRpcSeamS7AuthorityPublisher::with_timeouts(
            &base_url,
            "0x1111111111111111111111111111111111111111",
            "0x2222222222222222222222222222222222222222",
            short_timeout,
            short_timeout,
        )
        .expect("construir SeamS7 publisher");
        let s7_res = tokio::time::timeout(
            Duration::from_secs(1),
            seam_s7.revoke_authority_token([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]),
        )
        .await
        .expect("EvmJsonRpcSeamS7AuthorityPublisher deve respeitar timeout sem travar");
        assert!(
            matches!(s7_res, Err(DistributorError::Evm(_))),
            "esperado erro Evm por timeout, obtido: {s7_res:?}"
        );

        stall_server.abort();
    }

    #[tokio::test]
    async fn http_clients_reject_302_redirects_without_following() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind target listener");
        let target_addr = target_listener.local_addr().expect("target local_addr");
        let target_hits_clone = Arc::clone(&target_hits);
        let target_server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = target_listener.accept().await {
                target_hits_clone.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"jsonrpc":"2.0","id":1,"result":"0xdeadbeef"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let redirect_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind redirect listener");
        let redirect_addr = redirect_listener.local_addr().expect("redirect local_addr");
        let redirect_server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = redirect_listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/hijacked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let redirect_url = format!("http://{redirect_addr}");

        let xclock = CosmWasmXClockObserver::new(&redirect_url, "juno1xclock")
            .expect("construir xclock observer");
        assert!(
            matches!(
                xclock.fetch_heartbeat_state().await,
                Err(DistributorError::XClock(msg)) if msg.contains("302")
            ),
            "CosmWasmXClockObserver deve falhar fechado em HTTP 302"
        );

        let safety_plane = EvmJsonRpcSafetyPlaneClient::new(
            &redirect_url,
            "0x1111111111111111111111111111111111111111",
            "0x2222222222222222222222222222222222222222",
        )
        .expect("construir SafetyPlane client");
        assert!(
            matches!(
                safety_plane.fetch_safety_state().await,
                Err(DistributorError::Evm(msg)) if msg.contains("302")
            ),
            "EvmJsonRpcSafetyPlaneClient::fetch_safety_state deve falhar fechado em HTTP 302"
        );
        assert!(
            matches!(
                safety_plane.record_heartbeat(1, 100, [0xAA; 32]).await,
                Err(DistributorError::Evm(msg)) if msg.contains("302")
            ),
            "EvmJsonRpcSafetyPlaneClient::record_heartbeat deve falhar fechado em HTTP 302"
        );

        let seam_s7 = EvmJsonRpcSeamS7AuthorityPublisher::new(
            &redirect_url,
            "0x1111111111111111111111111111111111111111",
            "0x2222222222222222222222222222222222222222",
        )
        .expect("construir SeamS7 publisher");
        assert!(
            matches!(
                seam_s7
                    .revoke_authority_token([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32])
                    .await,
                Err(DistributorError::Evm(msg)) if msg.contains("302")
            ),
            "EvmJsonRpcSeamS7AuthorityPublisher deve falhar fechado em HTTP 302"
        );

        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "nenhum cliente HTTP do arkhe-lease-distributor pode seguir redirect 302"
        );

        redirect_server.abort();
        target_server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_clients_propagate_w3c_traceparent_and_tracestate() {
        use std::collections::HashMap;
        use std::sync::Mutex;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tracing::Instrument;

        static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
        TELEMETRY_INIT
            .get_or_init(|| async {
                let _ = arkhe_telemetry::init("arkhe-lease-distributor-test", "info").await;
            })
            .await;

        let captured: Arc<Mutex<Vec<HashMap<String, String>>>> = Arc::new(Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock server listener");
        let addr = listener.local_addr().expect("mock server local_addr");
        let captured_clone = Arc::clone(&captured);
        let mock_server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut raw = Vec::new();
                let mut buf = [0u8; 2048];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") && raw.len() < 16 * 1024 {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&raw);
                let head = text.split("\r\n\r\n").next().unwrap_or("");
                let mut lines = head.lines();
                let request_line = lines.next().unwrap_or("").to_string();
                let mut headers = HashMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                captured_clone.lock().unwrap().push(headers);

                let body = if request_line.starts_with("GET ") {
                    r#"{"data":{"tick_count":1,"last_block_height":42,"last_block_time":1700000000,"last_hash":"abc"}}"#
                } else {
                    r#"{"jsonrpc":"2.0","id":1,"result":"0x0000000000000000000000000000000000000000000000000000000000000001"}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let parent_tracestate = "arkhe=lease-distributor-w3c";
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{parent_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), parent_tracestate.to_string());
        let parent_span = tracing::info_span!("test.lease_distributor.w3c_headers");
        arkhe_telemetry::restore_parent(&parent_span, &incoming);

        let base_url = format!("http://{addr}");

        // 1. Verificar contrato de não-sobrescrita em `with_w3c_trace_headers`.
        {
            let _entered = parent_span.enter();
            let client = reqwest::Client::new();
            let explicit_tp = "00-11111111111111111111111111111111-2222222222222222-01";
            let built =
                with_w3c_trace_headers(client.get(&base_url).header("TraceParent", explicit_tp))
                    .build()
                    .expect("construir requisição com traceparent explícito");
            let tp_values: Vec<&str> = built
                .headers()
                .get_all("traceparent")
                .iter()
                .map(|v| v.to_str().unwrap())
                .collect();
            assert_eq!(
                tp_values,
                vec![explicit_tp],
                "with_w3c_trace_headers não deve sobrescrever nem duplicar traceparent explícito"
            );
            assert_eq!(
                built
                    .headers()
                    .get("tracestate")
                    .and_then(|v| v.to_str().ok()),
                Some(parent_tracestate),
                "with_w3c_trace_headers deve injetar tracestate quando ausente"
            );
        }

        // 2. Exercitar todos os 4 pontos de saída HTTP/JSON-RPC sob o span pai ativo.
        let xclock = CosmWasmXClockObserver::new(&base_url, "juno1xclock")
            .expect("construir xclock observer");
        xclock
            .fetch_heartbeat_state()
            .instrument(parent_span.clone())
            .await
            .expect("CosmWasmXClockObserver::fetch_heartbeat_state deve obter resposta 200");

        let safety_plane = EvmJsonRpcSafetyPlaneClient::new(
            &base_url,
            "0x1111111111111111111111111111111111111111",
            "0x2222222222222222222222222222222222222222",
        )
        .expect("construir SafetyPlane client");
        safety_plane
            .eth_call_raw("0x12345678")
            .instrument(parent_span.clone())
            .await
            .expect("EvmJsonRpcSafetyPlaneClient::eth_call_raw deve obter resposta 200");
        safety_plane
            .send_tx("recordHeartbeat", vec![0xAA; 4])
            .instrument(parent_span.clone())
            .await
            .expect("EvmJsonRpcSafetyPlaneClient::send_tx deve obter resposta 200");

        let seam_s7 = EvmJsonRpcSeamS7AuthorityPublisher::new(
            &base_url,
            "0x1111111111111111111111111111111111111111",
            "0x2222222222222222222222222222222222222222",
        )
        .expect("construir SeamS7 publisher");
        seam_s7
            .send_tx("revokeAuthorityToken", vec![0xBB; 4])
            .instrument(parent_span)
            .await
            .expect("EvmJsonRpcSeamS7AuthorityPublisher::send_tx deve obter resposta 200");

        let recorded = captured.lock().unwrap();
        assert_eq!(
            recorded.len(),
            4,
            "esperadas 4 requisições HTTP/JSON-RPC capturadas no servidor mock"
        );
        let labels = [
            "CosmWasmXClockObserver::fetch_heartbeat_state",
            "EvmJsonRpcSafetyPlaneClient::eth_call_raw",
            "EvmJsonRpcSafetyPlaneClient::send_tx",
            "EvmJsonRpcSeamS7AuthorityPublisher::send_tx",
        ];
        for (idx, label) in labels.iter().enumerate() {
            let headers = &recorded[idx];
            let tp = headers
                .get("traceparent")
                .unwrap_or_else(|| panic!("{label} deve propagar cabeçalho W3C traceparent"));
            let parts: Vec<&str> = tp.split('-').collect();
            assert_eq!(
                parts.len(),
                4,
                "{label}: traceparent W3C deve ter 4 segmentos, obtido: {tp}"
            );
            assert!(
                tp.starts_with(&format!("00-{parent_trace_id}-")),
                "{label}: traceparent deve preservar o trace_id pai, obtido: {tp}"
            );
            assert_eq!(
                headers.get("tracestate").map(String::as_str),
                Some(parent_tracestate),
                "{label}: tracestate deve preservar o contexto W3C pai"
            );
        }

        mock_server.abort();
    }

    #[test]
    fn http_clients_reject_ssrf_and_insecure_urls() {
        let forbidden_urls = [
            "",
            "   ",
            "ftp://rpc.example.com/v1",
            "file:///etc/passwd",
            "http://rpc.example.com/v1",
            "http://localhost.evil.com/v1",
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/rpc",
            "https://172.16.0.1/rpc",
            "https://192.168.1.10/rpc",
            "https://100.64.0.1/rpc",
            "https://0.0.0.0/rpc",
            "https://240.0.0.1/rpc",
            "https://[fe80::1]/rpc",
            "https://[fc00::1]/rpc",
            "https://[fd00:ec2::254]/latest/meta-data/",
            "https://[::ffff:169.254.169.254]/rpc",
            "https://[::ffff:10.0.0.1]/rpc",
            "https://[::169.254.169.254]/rpc",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://metadata.aws.internal/latest/meta-data/",
            "https://metadata.azure.internal/metadata/instance",
            "https://user:pass@rpc.example.com/v1",
            "https://rpc.example.com/v1\r\nX-Injected: 1",
        ];

        for url in forbidden_urls {
            assert!(
                matches!(
                    CosmWasmXClockObserver::new(url, "juno1xclock"),
                    Err(DistributorError::InvalidEndpointUrl(_))
                ),
                "CosmWasmXClockObserver deve rejeitar URL insegura/SSRF: {url}"
            );
            assert!(
                matches!(
                    EvmJsonRpcSafetyPlaneClient::new(
                        url,
                        "0x1111111111111111111111111111111111111111",
                        "0x2222222222222222222222222222222222222222",
                    ),
                    Err(DistributorError::InvalidEndpointUrl(_))
                ),
                "EvmJsonRpcSafetyPlaneClient deve rejeitar URL insegura/SSRF: {url}"
            );
            assert!(
                matches!(
                    EvmJsonRpcSeamS7AuthorityPublisher::new(
                        url,
                        "0x1111111111111111111111111111111111111111",
                        "0x2222222222222222222222222222222222222222",
                    ),
                    Err(DistributorError::InvalidEndpointUrl(_))
                ),
                "EvmJsonRpcSeamS7AuthorityPublisher deve rejeitar URL insegura/SSRF: {url}"
            );
        }

        for allowed in [
            "https://rpc.example.com/v1",
            "http://127.0.0.1:8545",
            "http://localhost:1317",
            "http://[::1]:8545",
        ] {
            assert!(
                CosmWasmXClockObserver::new(allowed, "juno1xclock").is_ok(),
                "CosmWasmXClockObserver deve aceitar URL válida: {allowed}"
            );
            assert!(
                EvmJsonRpcSafetyPlaneClient::new(
                    allowed,
                    "0x1111111111111111111111111111111111111111",
                    "0x2222222222222222222222222222222222222222",
                )
                .is_ok(),
                "EvmJsonRpcSafetyPlaneClient deve aceitar URL válida: {allowed}"
            );
            assert!(
                EvmJsonRpcSeamS7AuthorityPublisher::new(
                    allowed,
                    "0x1111111111111111111111111111111111111111",
                    "0x2222222222222222222222222222222222222222",
                )
                .is_ok(),
                "EvmJsonRpcSeamS7AuthorityPublisher deve aceitar URL válida: {allowed}"
            );
        }
    }

    #[tokio::test]
    async fn http_clients_reject_oversized_json_responses_above_2mib() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn spawn_oversized_server(
            chunked: bool,
        ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind oversized response server");
            let addr = listener.local_addr().expect("local_addr");
            let handle = tokio::spawn(async move {
                let prefix = br#"{"jsonrpc":"2.0","id":1,"result":""#;
                let suffix = br#""}"#;
                let pad_len = MAX_LEASE_HTTP_RESPONSE_BYTES + 64;
                let total_len = prefix.len() + pad_len + suffix.len();
                let chunk_block = vec![b'a'; 64 * 1024];
                while let Ok((mut stream, _)) = listener.accept().await {
                    let block = chunk_block.clone();
                    tokio::spawn(async move {
                        let mut req_buf = [0u8; 2048];
                        let _ = stream.read(&mut req_buf).await;
                        if chunked {
                            let header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                            if stream.write_all(header.as_bytes()).await.is_err() {
                                return;
                            }
                            let p_hdr = format!("{:x}\r\n", prefix.len());
                            if stream.write_all(p_hdr.as_bytes()).await.is_err()
                                || stream.write_all(prefix).await.is_err()
                                || stream.write_all(b"\r\n").await.is_err()
                            {
                                return;
                            }
                            let mut remaining = pad_len;
                            while remaining > 0 {
                                let n = remaining.min(block.len());
                                let c_hdr = format!("{n:x}\r\n");
                                if stream.write_all(c_hdr.as_bytes()).await.is_err()
                                    || stream.write_all(&block[..n]).await.is_err()
                                    || stream.write_all(b"\r\n").await.is_err()
                                {
                                    return;
                                }
                                remaining -= n;
                            }
                            let s_hdr = format!("{:x}\r\n", suffix.len());
                            let _ = stream.write_all(s_hdr.as_bytes()).await;
                            let _ = stream.write_all(suffix).await;
                            let _ = stream.write_all(b"\r\n0\r\n\r\n").await;
                        } else {
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n"
                            );
                            if stream.write_all(header.as_bytes()).await.is_err()
                                || stream.write_all(prefix).await.is_err()
                            {
                                return;
                            }
                            let mut remaining = pad_len;
                            while remaining > 0 {
                                let n = remaining.min(block.len());
                                if stream.write_all(&block[..n]).await.is_err() {
                                    return;
                                }
                                remaining -= n;
                            }
                            let _ = stream.write_all(suffix).await;
                        }
                    });
                }
            });
            (addr, handle)
        }

        for chunked in [false, true] {
            let (addr, server) = spawn_oversized_server(chunked).await;
            let base_url = format!("http://{addr}");

            let xclock = CosmWasmXClockObserver::new(&base_url, "juno1xclock")
                .expect("construir xclock observer");
            assert!(
                matches!(
                    xclock.fetch_heartbeat_state().await,
                    Err(DistributorError::ResponseTooLarge {
                        max_bytes: MAX_LEASE_HTTP_RESPONSE_BYTES
                    })
                ),
                "CosmWasmXClockObserver deve rejeitar JSON > 2 MiB (chunked={chunked})"
            );

            let safety_plane = EvmJsonRpcSafetyPlaneClient::new(
                &base_url,
                "0x1111111111111111111111111111111111111111",
                "0x2222222222222222222222222222222222222222",
            )
            .expect("construir SafetyPlane client");
            assert!(
                matches!(
                    safety_plane.eth_call_raw("0x12345678").await,
                    Err(DistributorError::ResponseTooLarge {
                        max_bytes: MAX_LEASE_HTTP_RESPONSE_BYTES
                    })
                ),
                "EvmJsonRpcSafetyPlaneClient::eth_call_raw deve rejeitar JSON > 2 MiB (chunked={chunked})"
            );
            assert!(
                matches!(
                    safety_plane.send_tx("recordHeartbeat", vec![0xAA; 4]).await,
                    Err(DistributorError::ResponseTooLarge {
                        max_bytes: MAX_LEASE_HTTP_RESPONSE_BYTES
                    })
                ),
                "EvmJsonRpcSafetyPlaneClient::send_tx deve rejeitar JSON > 2 MiB (chunked={chunked})"
            );

            let seam_s7 = EvmJsonRpcSeamS7AuthorityPublisher::new(
                &base_url,
                "0x1111111111111111111111111111111111111111",
                "0x2222222222222222222222222222222222222222",
            )
            .expect("construir SeamS7 publisher");
            assert!(
                matches!(
                    seam_s7.send_tx("revokeAuthorityToken", vec![0xBB; 4]).await,
                    Err(DistributorError::ResponseTooLarge {
                        max_bytes: MAX_LEASE_HTTP_RESPONSE_BYTES
                    })
                ),
                "EvmJsonRpcSeamS7AuthorityPublisher::send_tx deve rejeitar JSON > 2 MiB (chunked={chunked})"
            );

            server.abort();
        }
    }
}
