//! Contrato P0 fail-closed de verificação de handshake e admissão de peers do `omninode`
//! acoplado a `DID`/assinatura Ed25519, `Mandate` monotônico (`arkhe-kya`) e
//! W3C Bitstring Status List v1.0 (`arkhe-kya-status`, perfil `arkhe-kya-status-local@1`).

use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_kya_experimental::Mandate;
use arkhe_kya_status::StatusEnvelope;
use libp2p_identity::PeerId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Domínio criptográfico separado para assinatura de handshake de admissão do `omninode`.
pub const HANDSHAKE_DOMAIN: &[u8] = b"ARKHE:OMNINODE:HANDSHAKE:v1\0";

/// Profundidade máxima aceita para cadeias de delegação monotônica de `Mandate`.
pub const MAX_DELEGATION_DEPTH: usize = 8;

/// Idade máxima padrão (em segundos) do carimbo `issued_at` de um handshake.
pub const DEFAULT_MAX_HANDSHAKE_AGE_SECS: u64 = 300;

/// Idade máxima padrão (em segundos) do snapshot W3C Bitstring Status List v1.0.
pub const DEFAULT_MAX_STATUS_AGE_SECS: u32 = 300;

/// Erros fail-closed emitidos na verificação P0 de handshake e admissão de peers.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum PeerHandshakeError {
    #[error("verificador de handshake KYA/BSL não configurado (fail-closed)")]
    VerifierNotConfigured,
    #[error("DID inválido '{did}': {reason}")]
    InvalidDid { did: String, reason: String },
    #[error(
        "divergência entre PeerId autenticado no Noise ({expected_peer_id}) e DID apresentado ({derived_peer_id:?})"
    )]
    PeerDidMismatch {
        expected_peer_id: String,
        derived_peer_id: Option<String>,
    },
    #[error("assinatura Ed25519 do handshake ausente ou forjada: {reason}")]
    InvalidHandshakeSignature { reason: String },
    #[error("carimbo temporal do handshake inválido (issued_at={issued_at}, now={now})")]
    InvalidHandshakeTimestamp { issued_at: u64, now: u64 },
    #[error("desafio (challenge) do handshake inválido: {reason}")]
    InvalidChallenge { reason: String },
    #[error("principal raiz não confiável: {principal_did}")]
    UntrustedPrincipal { principal_did: String },
    #[error("mandato KYA inválido: {reason}")]
    InvalidMandate { reason: String },
    #[error("assinatura do mandato inválida para principal '{principal_did}': {reason}")]
    InvalidMandateSignature {
        principal_did: String,
        reason: String,
    },
    #[error(
        "mandato KYA fora da janela temporal válida (not_before={not_before}, expires_at={expires_at}, now={now})"
    )]
    ExpiredMandate {
        not_before: u64,
        expires_at: u64,
        now: u64,
    },
    #[error(
        "ampliação de escopo proibida na delegação do mandato: ação '{child_action}' ausente no mandato pai de '{parent_principal}'"
    )]
    MandateScopeEscalation {
        child_action: String,
        parent_principal: String,
    },
    #[error(
        "ampliação de TTL proibida na delegação do mandato: filho [{child_not_before}, {child_expires_at}] excede pai [{parent_not_before}, {parent_expires_at}]"
    )]
    MandateTtlEscalation {
        child_not_before: u64,
        child_expires_at: u64,
        parent_not_before: u64,
        parent_expires_at: u64,
    },
    #[error("cadeia de delegação de mandato inválida: {reason}")]
    InvalidDelegationChain { reason: String },
    #[error("lista de status (W3C Bitstring Status List v1.0) ausente (fail-closed)")]
    MissingStatusList,
    #[error(
        "lista somente-inclusão (CRL parcial) rejeitada como prova de não-revogação (fail-closed)"
    )]
    PartialCrlNotAccepted,
    #[error("lista de status BSL expirada ou obsoleta: {reason}")]
    ExpiredOrStaleStatusList { reason: String },
    #[error("rollback de sequence ou divergência na lista de status BSL: {reason}")]
    StatusListRollbackOrMismatch { reason: String },
    #[error("credencial revogada na W3C Bitstring Status List v1.0")]
    CredentialRevoked,
    #[error("credencial suspensa na W3C Bitstring Status List v1.0")]
    CredentialSuspended,
    #[error("falha na verificação de status BSL: {reason}")]
    StatusVerificationFailed { reason: String },
    #[error("handshake KYA/BSL obrigatório não concluído para o par {peer_id}")]
    HandshakeRequired { peer_id: String },
    #[error("admissão do par {peer_id} expirada em {expired_at} (now={now})")]
    AdmissionExpired {
        peer_id: String,
        expired_at: u64,
        now: u64,
    },
}

/// Mandato KYA acompanhado de sua assinatura Ed25519 pelo `principal_did`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMandate {
    pub mandate: Mandate,
    pub principal_signature: String,
}

/// Evidência de status de revogação apresentada no handshake.
///
/// Somente [`RevocationEvidence::BitstringStatusList`] (W3C Bitstring Status List v1.0
/// completa com assinatura, `sequence` monotônica e janela `[valid_from, valid_until]`)
/// pode comprovar não-revogação. Listas ausentes ou somente-inclusão (CRL parcial)
/// falham fechado.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RevocationEvidence {
    /// Ausência explícita de status-list (fail-closed).
    Missing,
    /// Lista somente-inclusão (CRL parcial): nunca aceita como prova de não-revogação.
    PartialCrlInclusionOnly {
        issuer: String,
        revoked_entries: Vec<String>,
    },
    /// Envelope assinado W3C Bitstring Status List v1.0 (`arkhe-kya-status-local@1`).
    BitstringStatusList(Box<StatusEnvelope>),
}

/// Credenciais apresentadas por um peer no handshake P0 de admissão do `omninode`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerHandshakeCredentials {
    pub agent_did: String,
    pub challenge: String,
    pub issued_at: u64,
    pub handshake_signature: String,
    pub mandate: Mandate,
    pub principal_signature: String,
    /// Cadeia opcional de mandatos ancestrais em ordem do principal raiz até o pai imediato.
    #[serde(default)]
    pub delegation_chain: Vec<SignedMandate>,
    pub revocation_evidence: RevocationEvidence,
    /// Envelope opcional (ou obrigatório pela política) para verificação de suspensão BSL v1.0.
    #[serde(default)]
    pub suspension_status: Option<StatusEnvelope>,
}

/// Comprovante de admissão verificado e limitado temporalmente para um peer `libp2p`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedPeerAdmission {
    pub peer_id: String,
    pub agent_did: String,
    pub root_principal_did: String,
    pub mandate_digest: String,
    pub status_sequence: u32,
    pub status_list_credential: String,
    pub admitted_at_unix_secs: u64,
    pub expires_at_unix_secs: u64,
}

/// Política externa e independente do verificador de handshake KYA/BSL.
///
/// Nunca deve ser populada a partir das credenciais apresentadas pelo peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KyaHandshakePolicy {
    pub trusted_principals: Vec<String>,
    pub trusted_status_issuers: Vec<String>,
    pub expected_audience: String,
    pub required_action: String,
    pub minimum_status_sequence: u32,
    pub max_status_age_seconds: u32,
    pub max_handshake_age_seconds: u64,
    pub require_suspension_check: bool,
}

impl KyaHandshakePolicy {
    /// Constrói uma política estritamente fail-closed sem principais confiáveis.
    pub fn fail_closed(
        expected_audience: impl Into<String>,
        required_action: impl Into<String>,
    ) -> Self {
        Self {
            trusted_principals: Vec::new(),
            trusted_status_issuers: Vec::new(),
            expected_audience: expected_audience.into(),
            required_action: required_action.into(),
            minimum_status_sequence: 0,
            max_status_age_seconds: DEFAULT_MAX_STATUS_AGE_SECS,
            max_handshake_age_seconds: DEFAULT_MAX_HANDSHAKE_AGE_SECS,
            require_suspension_check: false,
        }
    }
}

/// Constrói o payload canônico (RFC 8785 JCS + separação de domínio) assinado pelo peer
/// no handshake P0 de admissão.
pub fn handshake_payload(
    peer_id: &PeerId,
    agent_did: &str,
    principal_did: &str,
    mandate_digest: &str,
    challenge: &str,
    issued_at: u64,
) -> Result<Vec<u8>, String> {
    #[derive(Serialize)]
    struct HandshakeMessage<'a> {
        peer_id: String,
        agent_did: &'a str,
        principal_did: &'a str,
        mandate_digest: &'a str,
        challenge: &'a str,
        issued_at: u64,
    }
    arkhe_kya_primitives::payload(
        HANDSHAKE_DOMAIN,
        &HandshakeMessage {
            peer_id: peer_id.to_string(),
            agent_did,
            principal_did,
            mandate_digest,
            challenge,
            issued_at,
        },
    )
}

/// Contrato P0 fail-closed para verificação de handshake de admissão de peers no `omninode`.
pub trait PeerAdmissionVerifier: Send + Sync {
    /// Verifica DID/assinatura Ed25519, delegação monotônica de `Mandate` e status
    /// W3C Bitstring Status List v1.0 para `peer_id`.
    fn verify_peer_handshake(
        &self,
        peer_id: &PeerId,
        credentials: &PeerHandshakeCredentials,
    ) -> Result<VerifiedPeerAdmission, PeerHandshakeError>;

    /// Retorna o instante atual em segundos Unix utilizado para checar expiração de admissões.
    fn current_unix_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// Implementação padrão fail-closed que rejeita todos os handshakes até que um verificador
/// KYA/BSL válido seja configurado.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAllHandshakeVerifier;

impl PeerAdmissionVerifier for DenyAllHandshakeVerifier {
    fn verify_peer_handshake(
        &self,
        _peer_id: &PeerId,
        _credentials: &PeerHandshakeCredentials,
    ) -> Result<VerifiedPeerAdmission, PeerHandshakeError> {
        Err(PeerHandshakeError::VerifierNotConfigured)
    }
}
