//! Contrato P0 fail-closed de verificação de handshake e admissão de peers do `omninode`
//! acoplado a `DID`/assinatura Ed25519, `Mandate` monotônico (`arkhe-kya`) e
//! W3C Bitstring Status List v1.0 (`arkhe-kya-status`, perfil `arkhe-kya-status-local@1`).

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_kya_experimental::{mandate_digest, mandate_payload, Mandate, PROFILE as KYA_PROFILE};
use arkhe_kya_primitives::{
    did_key, signature as verify_kya_signature, text as valid_kya_text, LABEL as KYA_LABEL,
};
use arkhe_kya_status::{
    check_status, StatusEnvelope, StatusObservation, StatusPurpose, StatusTrust,
};
use arkhe_p2p_guard::peer_id_from_ed25519_pubkey;
use ed25519_dalek::VerifyingKey;
use libp2p_identity::PeerId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

const SAFE_UNIX_TIMESTAMP: u64 = 9_007_199_254_740_991;
const MAX_MANDATE_TTL_SECS: u64 = 86_400;

/// Domínio criptográfico separado para assinatura de handshake de admissão do `omninode`.
pub const HANDSHAKE_DOMAIN: &[u8] = b"ARKHE:OMNINODE:HANDSHAKE:v1\0";

/// Profundidade máxima aceita para cadeias de delegação monotônica de `Mandate`.
pub const MAX_DELEGATION_DEPTH: usize = 8;

/// Idade máxima padrão (em segundos) do carimbo `issued_at` de um handshake.
pub const DEFAULT_MAX_HANDSHAKE_AGE_SECS: u64 = 300;

/// Idade máxima padrão (em segundos) do snapshot W3C Bitstring Status List v1.0.
pub const DEFAULT_MAX_STATUS_AGE_SECS: u32 = 300;

/// Audiência padrão exigida nos mandatos KYA do `omninode`.
pub const DEFAULT_KYA_EXPECTED_AUDIENCE: &str = "arkhe:omninode:p2p:v1";

/// Ação padrão exigida nos mandatos KYA do `omninode`.
pub const DEFAULT_KYA_REQUIRED_ACTION: &str = "omninode:rpc";

/// Variável de ambiente com a lista separada por vírgulas de principais raiz confiáveis (`did:key:z...`).
pub const ENV_KYA_TRUSTED_PRINCIPALS: &str = "OMNINODE_KYA_TRUSTED_PRINCIPALS";

/// Variável de ambiente opcional com a lista separada por vírgulas de emissores de status BSL confiáveis (`did:key:z...`).
pub const ENV_KYA_TRUSTED_STATUS_ISSUERS: &str = "OMNINODE_KYA_TRUSTED_STATUS_ISSUERS";

/// Variável de ambiente opcional com a audiência esperada do mandato KYA.
pub const ENV_KYA_EXPECTED_AUDIENCE: &str = "OMNINODE_KYA_EXPECTED_AUDIENCE";

/// Variável de ambiente opcional com a ação obrigatória do mandato KYA.
pub const ENV_KYA_REQUIRED_ACTION: &str = "OMNINODE_KYA_REQUIRED_ACTION";

/// Variável de ambiente opcional com a `sequence` mínima exigida na lista BSL v1.0.
pub const ENV_KYA_MIN_STATUS_SEQUENCE: &str = "OMNINODE_KYA_MIN_STATUS_SEQUENCE";

/// Variável de ambiente opcional com a idade máxima (em segundos, `1..=3600`) da lista BSL v1.0.
pub const ENV_KYA_MAX_STATUS_AGE_SECS: &str = "OMNINODE_KYA_MAX_STATUS_AGE_SECS";

/// Variável de ambiente opcional com a idade máxima (em segundos, `>= 1`) do carimbo do handshake.
pub const ENV_KYA_MAX_HANDSHAKE_AGE_SECS: &str = "OMNINODE_KYA_MAX_HANDSHAKE_AGE_SECS";

/// Variável de ambiente opcional que exige verificação de suspensão BSL v1.0 (`true`/`1` ou `false`/`0`).
pub const ENV_KYA_REQUIRE_SUSPENSION_CHECK: &str = "OMNINODE_KYA_REQUIRE_SUSPENSION_CHECK";

/// Variável de ambiente que identifica o ambiente operacional do `omninode` (ex.: `production`).
pub const ENV_OMNINODE_ENV: &str = "OMNINODE_ENV";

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

    /// Carrega e valida fail-closed a política de handshake KYA/BSL a partir das variáveis
    /// de ambiente do processo (`OMNINODE_KYA_TRUSTED_PRINCIPALS` obrigatória).
    pub fn from_env() -> Result<Self, String> {
        Self::from_env_with_lookup(|var_name| match std::env::var(var_name) {
            Ok(val) => Ok(Some(val)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                Err(format!("{var_name} contém bytes UTF-8 inválidos"))
            }
        })
    }

    /// Variante determinística de [`Self::from_env`] com função de consulta injetável.
    pub fn from_env_with_lookup<F>(lookup: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Result<Option<String>, String>,
    {
        let raw_principals = lookup(ENV_KYA_TRUSTED_PRINCIPALS)?.ok_or_else(|| {
            format!(
                "{ENV_KYA_TRUSTED_PRINCIPALS} não definida (fail-closed): informe ao menos um principal raiz did:key:z... confiável"
            )
        })?;
        let trusted_principals =
            parse_did_key_csv(ENV_KYA_TRUSTED_PRINCIPALS, &raw_principals, true)?;

        let trusted_status_issuers = match lookup(ENV_KYA_TRUSTED_STATUS_ISSUERS)? {
            Some(raw) if !raw.trim().is_empty() => {
                parse_did_key_csv(ENV_KYA_TRUSTED_STATUS_ISSUERS, &raw, false)?
            }
            _ => Vec::new(),
        };

        let expected_audience = match lookup(ENV_KYA_EXPECTED_AUDIENCE)? {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim().to_string();
                if !valid_kya_text(&trimmed, 1, 256) {
                    return Err(format!(
                        "{ENV_KYA_EXPECTED_AUDIENCE} inválido: deve ter entre 1 e 256 caracteres válidos"
                    ));
                }
                trimmed
            }
            _ => DEFAULT_KYA_EXPECTED_AUDIENCE.to_string(),
        };

        let required_action = match lookup(ENV_KYA_REQUIRED_ACTION)? {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim().to_string();
                if !valid_kya_text(&trimmed, 1, 64) {
                    return Err(format!(
                        "{ENV_KYA_REQUIRED_ACTION} inválido: deve ter entre 1 e 64 caracteres válidos"
                    ));
                }
                trimmed
            }
            _ => DEFAULT_KYA_REQUIRED_ACTION.to_string(),
        };

        let minimum_status_sequence = match lookup(ENV_KYA_MIN_STATUS_SEQUENCE)? {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim();
                trimmed.parse::<u32>().map_err(|err| {
                    format!("{ENV_KYA_MIN_STATUS_SEQUENCE} inválido ('{trimmed}'): {err}")
                })?
            }
            _ => 0,
        };

        let max_status_age_seconds = match lookup(ENV_KYA_MAX_STATUS_AGE_SECS)? {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim();
                let secs = trimmed.parse::<u32>().map_err(|err| {
                    format!("{ENV_KYA_MAX_STATUS_AGE_SECS} inválido ('{trimmed}'): {err}")
                })?;
                if secs == 0 || secs > 3600 {
                    return Err(format!(
                        "{ENV_KYA_MAX_STATUS_AGE_SECS} inválido ({secs}): deve estar entre 1 e 3600 segundos"
                    ));
                }
                secs
            }
            _ => DEFAULT_MAX_STATUS_AGE_SECS,
        };

        let max_handshake_age_seconds = match lookup(ENV_KYA_MAX_HANDSHAKE_AGE_SECS)? {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim();
                let secs = trimmed.parse::<u64>().map_err(|err| {
                    format!("{ENV_KYA_MAX_HANDSHAKE_AGE_SECS} inválido ('{trimmed}'): {err}")
                })?;
                if secs == 0 {
                    return Err(format!(
                        "{ENV_KYA_MAX_HANDSHAKE_AGE_SECS} inválido (0): deve ser maior ou igual a 1 segundo"
                    ));
                }
                secs
            }
            _ => DEFAULT_MAX_HANDSHAKE_AGE_SECS,
        };

        let require_suspension_check = match lookup(ENV_KYA_REQUIRE_SUSPENSION_CHECK)? {
            Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "" | "false" | "0" => false,
                "true" | "1" => true,
                other => {
                    return Err(format!(
                        "{ENV_KYA_REQUIRE_SUSPENSION_CHECK} inválido ('{other}'): use true/false ou 1/0"
                    ));
                }
            },
            None => false,
        };

        Ok(Self {
            trusted_principals,
            trusted_status_issuers,
            expected_audience,
            required_action,
            minimum_status_sequence,
            max_status_age_seconds,
            max_handshake_age_seconds,
            require_suspension_check,
        })
    }
}

fn parse_did_key_csv(
    var_name: &str,
    raw: &str,
    require_non_empty: bool,
) -> Result<Vec<String>, String> {
    if raw.trim().is_empty() {
        if require_non_empty {
            return Err(format!(
                "{var_name} está vazia (fail-closed): informe ao menos um DID Ed25519 did:key:z..."
            ));
        }
        return Ok(Vec::new());
    }

    let mut dids = Vec::new();
    for (idx, part) in raw.split(',').enumerate() {
        let entry = part.trim();
        if entry.is_empty() {
            return Err(format!("{var_name} contém entrada vazia na posição {idx}"));
        }
        decode_ed25519_did_key(entry)
            .map_err(|err| format!("{var_name} contém DID inválido na posição {idx}: {err}"))?;
        if !dids.iter().any(|existing| existing == entry) {
            dids.push(entry.to_string());
        }
    }
    Ok(dids)
}

/// Retorna `true` quando `OMNINODE_ENV` indica ambiente de produção (`production` ou `prod`).
pub fn is_production_env() -> Result<bool, String> {
    is_production_env_with_lookup(|var_name| match std::env::var(var_name) {
        Ok(val) => Ok(Some(val)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{var_name} contém bytes UTF-8 inválidos"))
        }
    })
}

/// Variante determinística de [`is_production_env`] com função de consulta injetável.
pub fn is_production_env_with_lookup<F>(lookup: F) -> Result<bool, String>
where
    F: Fn(&str) -> Result<Option<String>, String>,
{
    let Some(raw) = lookup(ENV_OMNINODE_ENV)? else {
        return Ok(false);
    };
    let normalized = raw.trim().to_ascii_lowercase();
    Ok(matches!(normalized.as_str(), "production" | "prod"))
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

fn system_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn purpose_key(purpose: StatusPurpose) -> u8 {
    match purpose {
        StatusPurpose::Revocation => 0,
        StatusPurpose::Suspension => 1,
    }
}

/// Decodifica um `did:key:z...` Ed25519 canônico para seus 32 bytes de chave pública,
/// rejeitando formatos inválidos, codificação não-canônica ou chaves fracas.
fn decode_ed25519_did_key(did: &str) -> Result<[u8; 32], PeerHandshakeError> {
    let invalid = |reason: &str| PeerHandshakeError::InvalidDid {
        did: did.to_string(),
        reason: reason.to_string(),
    };
    if did.len() > 64 {
        return Err(invalid("comprimento excede 64 caracteres"));
    }
    let encoded = did
        .strip_prefix("did:key:z")
        .ok_or_else(|| invalid("prefixo did:key:z ausente"))?;
    let bytes = bs58::decode(encoded)
        .into_vec()
        .map_err(|_| invalid("base58 inválido"))?;
    if bytes.len() != 34 || bytes[..2] != [0xed, 0x01] {
        return Err(invalid("multicodec Ed25519 (0xed 0x01) inválido"));
    }
    let public: [u8; 32] = bytes[2..]
        .try_into()
        .map_err(|_| invalid("tamanho de chave pública inválido"))?;
    if did_key(&public) != did {
        return Err(invalid("representação did:key não canônica"));
    }
    let key = VerifyingKey::from_bytes(&public).map_err(|_| invalid("ponto Ed25519 inválido"))?;
    if key.is_weak() {
        return Err(invalid("chave pública Ed25519 fraca rejeitada"));
    }
    Ok(public)
}

fn validate_single_mandate(
    mandate: &Mandate,
    principal_signature: &str,
    expected_audience: &str,
    now: u64,
) -> Result<(), PeerHandshakeError> {
    if mandate.profile != KYA_PROFILE || mandate.label != KYA_LABEL {
        return Err(PeerHandshakeError::InvalidMandate {
            reason: format!(
                "perfil/label não permitido (profile={}, label={})",
                mandate.profile, mandate.label
            ),
        });
    }
    if mandate.audience != expected_audience || !valid_kya_text(&mandate.audience, 1, 256) {
        return Err(PeerHandshakeError::InvalidMandate {
            reason: format!(
                "audiência divergente: esperado '{expected_audience}', obtido '{}'",
                mandate.audience
            ),
        });
    }
    if mandate.actions.is_empty()
        || mandate.actions.len() > 16
        || mandate.actions.iter().any(|a| !valid_kya_text(a, 1, 64))
        || mandate
            .actions
            .iter()
            .enumerate()
            .any(|(i, a)| mandate.actions[..i].contains(a))
    {
        return Err(PeerHandshakeError::InvalidMandate {
            reason: "lista de ações do mandato vazia, duplicada ou fora dos limites".to_string(),
        });
    }
    if mandate.expires_at > SAFE_UNIX_TIMESTAMP
        || mandate.not_before > now
        || mandate.expires_at <= mandate.not_before
        || now >= mandate.expires_at
        || mandate.expires_at - mandate.not_before > MAX_MANDATE_TTL_SECS
    {
        return Err(PeerHandshakeError::ExpiredMandate {
            not_before: mandate.not_before,
            expires_at: mandate.expires_at,
            now,
        });
    }
    let payload =
        mandate_payload(mandate).map_err(|reason| PeerHandshakeError::InvalidMandate { reason })?;
    verify_kya_signature(&mandate.principal_did, principal_signature, &payload).map_err(
        |reason| PeerHandshakeError::InvalidMandateSignature {
            principal_did: mandate.principal_did.clone(),
            reason,
        },
    )?;
    Ok(())
}

fn validate_monotonic_delegation(
    parent: &Mandate,
    child: &Mandate,
) -> Result<(), PeerHandshakeError> {
    if child.principal_did != parent.agent_id {
        return Err(PeerHandshakeError::InvalidDelegationChain {
            reason: format!(
                "quebra de custódia: child.principal_did ('{}') != parent.agent_id ('{}')",
                child.principal_did, parent.agent_id
            ),
        });
    }
    if child.audience != parent.audience {
        return Err(PeerHandshakeError::InvalidDelegationChain {
            reason: format!(
                "audiência divergente na delegação: filho '{}' != pai '{}'",
                child.audience, parent.audience
            ),
        });
    }
    for action in &child.actions {
        if !parent.actions.contains(action) {
            return Err(PeerHandshakeError::MandateScopeEscalation {
                child_action: action.clone(),
                parent_principal: parent.principal_did.clone(),
            });
        }
    }
    if child.not_before < parent.not_before || child.expires_at > parent.expires_at {
        return Err(PeerHandshakeError::MandateTtlEscalation {
            child_not_before: child.not_before,
            child_expires_at: child.expires_at,
            parent_not_before: parent.not_before,
            parent_expires_at: parent.expires_at,
        });
    }
    Ok(())
}

/// Verificador P0 fail-closed que acopla `DID`/Ed25519, delegação monotônica de `Mandate`
/// (`arkhe-kya`) e W3C Bitstring Status List v1.0 (`arkhe-kya-status`, com `sequence`
/// monotônica e janela `[valid_from, valid_until]`) ao handshake do `omninode`.
#[derive(Clone)]
pub struct KyaStatusAdmissionVerifier {
    policy: KyaHandshakePolicy,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    highest_sequences: Arc<RwLock<HashMap<(String, u8), u32>>>,
}

impl KyaStatusAdmissionVerifier {
    /// Cria o verificador com a política independente fornecida e relógio de sistema.
    pub fn new(policy: KyaHandshakePolicy) -> Self {
        Self {
            policy,
            clock: Arc::new(system_unix_secs),
            highest_sequences: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Injeta relógio determinístico (Unix secs) para validação temporal de mandatos e BSL.
    pub fn with_clock<F>(mut self, clock: F) -> Self
    where
        F: Fn() -> u64 + Send + Sync + 'static,
    {
        self.clock = Arc::new(clock);
        self
    }

    /// Retorna a política ativa do verificador.
    pub fn policy(&self) -> &KyaHandshakePolicy {
        &self.policy
    }

    /// Retorna a maior `sequence` já aceita para `(status_list_credential, purpose)`.
    pub fn highest_seen_sequence(
        &self,
        status_list_credential: &str,
        purpose: StatusPurpose,
    ) -> Option<u32> {
        let guard = self.highest_sequences.read().ok()?;
        guard
            .get(&(status_list_credential.to_string(), purpose_key(purpose)))
            .copied()
    }

    fn resolve_trusted_status_issuer<'a>(
        &'a self,
        envelope: &StatusEnvelope,
        root_principal_did: &'a str,
    ) -> Result<&'a str, PeerHandshakeError> {
        if self.policy.trusted_status_issuers.is_empty() {
            if envelope.binding.issuer == root_principal_did {
                return Ok(root_principal_did);
            }
            return Err(PeerHandshakeError::StatusVerificationFailed {
                reason: format!(
                    "emissor da status-list '{}' não corresponde ao principal raiz confiável '{}'",
                    envelope.binding.issuer, root_principal_did
                ),
            });
        }
        self.policy
            .trusted_status_issuers
            .iter()
            .find(|issuer| issuer.as_str() == envelope.binding.issuer)
            .map(|s| s.as_str())
            .ok_or_else(|| PeerHandshakeError::StatusVerificationFailed {
                reason: format!(
                    "emissor da status-list '{}' fora da lista confiável",
                    envelope.binding.issuer
                ),
            })
    }

    fn verify_bsl_envelope(
        &self,
        envelope: &StatusEnvelope,
        trusted_issuer: &str,
        expected_mandate_digest: &str,
        purpose: StatusPurpose,
        now: u64,
    ) -> Result<StatusObservation, PeerHandshakeError> {
        if envelope.status_list.is_none() {
            return Err(PeerHandshakeError::MissingStatusList);
        }

        let key = (
            envelope.binding.status_list_credential.clone(),
            purpose_key(purpose),
        );
        let seen_min = self
            .highest_sequences
            .read()
            .map_err(|_| PeerHandshakeError::StatusVerificationFailed {
                reason: "lock de sequence monotônica envenenado (fail-closed)".to_string(),
            })?
            .get(&key)
            .copied()
            .unwrap_or(0);
        let effective_minimum_sequence = self.policy.minimum_status_sequence.max(seen_min);

        let trust = StatusTrust {
            trusted_issuer: trusted_issuer.to_string(),
            expected_passport_digest: expected_mandate_digest.to_string(),
            required_purpose: purpose,
            now,
            minimum_sequence: effective_minimum_sequence,
            max_snapshot_age_seconds: self.policy.max_status_age_seconds,
        };

        let observation = check_status(envelope, &trust).map_err(|code| match code.as_str() {
            "STATUS_UNAVAILABLE" => PeerHandshakeError::MissingStatusList,
            "STATUS_TIME_INVALID" | "STATUS_STALE" => {
                PeerHandshakeError::ExpiredOrStaleStatusList { reason: code }
            }
            "STATUS_LIST_MISMATCH_OR_ROLLBACK" => {
                PeerHandshakeError::StatusListRollbackOrMismatch { reason: code }
            }
            "CredentialRevoked" => PeerHandshakeError::CredentialRevoked,
            "CredentialSuspended" => PeerHandshakeError::CredentialSuspended,
            _ => PeerHandshakeError::StatusVerificationFailed { reason: code },
        })?;

        let mut guard = self.highest_sequences.write().map_err(|_| {
            PeerHandshakeError::StatusVerificationFailed {
                reason: "lock de escrita de sequence monotônica envenenado (fail-closed)"
                    .to_string(),
            }
        })?;
        let entry = guard.entry(key).or_insert(0);
        if observation.sequence > *entry {
            *entry = observation.sequence;
        }

        Ok(observation)
    }
}

impl PeerAdmissionVerifier for KyaStatusAdmissionVerifier {
    fn verify_peer_handshake(
        &self,
        peer_id: &PeerId,
        credentials: &PeerHandshakeCredentials,
    ) -> Result<VerifiedPeerAdmission, PeerHandshakeError> {
        let now = (self.clock)();
        if now > SAFE_UNIX_TIMESTAMP {
            return Err(PeerHandshakeError::InvalidHandshakeTimestamp {
                issued_at: credentials.issued_at,
                now,
            });
        }
        if self.policy.max_status_age_seconds == 0 || self.policy.max_status_age_seconds > 3600 {
            return Err(PeerHandshakeError::StatusVerificationFailed {
                reason: "STATUS_POLICY_INVALID".to_string(),
            });
        }
        if self.policy.trusted_principals.is_empty() {
            return Err(PeerHandshakeError::UntrustedPrincipal {
                principal_did: credentials.mandate.principal_did.clone(),
            });
        }

        // 1. Validar DID do agente e vincular criptograficamente ao PeerId autenticado pelo Noise.
        let agent_pubkey = decode_ed25519_did_key(&credentials.agent_did)?;
        let derived_peer_id = peer_id_from_ed25519_pubkey(&agent_pubkey);
        if derived_peer_id != Some(*peer_id) {
            return Err(PeerHandshakeError::PeerDidMismatch {
                expected_peer_id: peer_id.to_string(),
                derived_peer_id: derived_peer_id.map(|p| p.to_string()),
            });
        }

        // 2. Validar desafio e frescor temporal do handshake.
        if !valid_kya_text(&credentials.challenge, 16, 128) {
            return Err(PeerHandshakeError::InvalidChallenge {
                reason: "challenge deve ter entre 16 e 128 caracteres sem caracteres de controle"
                    .to_string(),
            });
        }
        if credentials.issued_at > now
            || now.saturating_sub(credentials.issued_at) > self.policy.max_handshake_age_seconds
        {
            return Err(PeerHandshakeError::InvalidHandshakeTimestamp {
                issued_at: credentials.issued_at,
                now,
            });
        }

        // 3. Validar cadeia de delegação monotônica e assinatura de cada Mandate.
        if credentials.delegation_chain.len() > MAX_DELEGATION_DEPTH {
            return Err(PeerHandshakeError::InvalidDelegationChain {
                reason: format!(
                    "profundidade {} excede máximo {MAX_DELEGATION_DEPTH}",
                    credentials.delegation_chain.len()
                ),
            });
        }

        let mut chain: Vec<(&Mandate, &str)> =
            Vec::with_capacity(credentials.delegation_chain.len() + 1);
        for ancestor in &credentials.delegation_chain {
            chain.push((&ancestor.mandate, ancestor.principal_signature.as_str()));
        }
        chain.push((
            &credentials.mandate,
            credentials.principal_signature.as_str(),
        ));

        let root_principal_did = chain[0].0.principal_did.as_str();
        if !self
            .policy
            .trusted_principals
            .iter()
            .any(|trusted| trusted == root_principal_did)
        {
            return Err(PeerHandshakeError::UntrustedPrincipal {
                principal_did: root_principal_did.to_string(),
            });
        }

        for (mandate, sig) in &chain {
            validate_single_mandate(mandate, sig, &self.policy.expected_audience, now)?;
        }
        for pair in chain.windows(2) {
            validate_monotonic_delegation(pair[0].0, pair[1].0)?;
        }

        // Validar vinculação do mandato folha ao agente e à ação exigida.
        if credentials.mandate.agent_id != credentials.agent_did {
            return Err(PeerHandshakeError::InvalidMandate {
                reason: format!(
                    "mandato folha emitido para '{}', mas handshake apresentado por '{}'",
                    credentials.mandate.agent_id, credentials.agent_did
                ),
            });
        }
        if !credentials
            .mandate
            .actions
            .contains(&self.policy.required_action)
        {
            return Err(PeerHandshakeError::InvalidMandate {
                reason: format!(
                    "ação obrigatória '{}' ausente no mandato do agente",
                    self.policy.required_action
                ),
            });
        }

        let leaf_mandate_digest = mandate_digest(&credentials.mandate)
            .map_err(|reason| PeerHandshakeError::InvalidMandate { reason })?;

        // 4. Validar assinatura Ed25519 do peer sobre o payload canônico do handshake.
        let hs_payload = handshake_payload(
            peer_id,
            &credentials.agent_did,
            &credentials.mandate.principal_did,
            &leaf_mandate_digest,
            &credentials.challenge,
            credentials.issued_at,
        )
        .map_err(|reason| PeerHandshakeError::InvalidHandshakeSignature { reason })?;
        verify_kya_signature(
            &credentials.agent_did,
            &credentials.handshake_signature,
            &hs_payload,
        )
        .map_err(|reason| PeerHandshakeError::InvalidHandshakeSignature { reason })?;

        // 5. Verificar W3C Bitstring Status List v1.0 (revogação) — estritamente fail-closed.
        let revocation_obs = match &credentials.revocation_evidence {
            RevocationEvidence::Missing => return Err(PeerHandshakeError::MissingStatusList),
            RevocationEvidence::PartialCrlInclusionOnly { .. } => {
                return Err(PeerHandshakeError::PartialCrlNotAccepted);
            }
            RevocationEvidence::BitstringStatusList(envelope) => {
                let trusted_issuer =
                    self.resolve_trusted_status_issuer(envelope, root_principal_did)?;
                self.verify_bsl_envelope(
                    envelope,
                    trusted_issuer,
                    &leaf_mandate_digest,
                    StatusPurpose::Revocation,
                    now,
                )?
            }
        };

        // 6. Verificar suspensão BSL v1.0 quando presente ou exigida pela política.
        let mut effective_expires_at = credentials
            .mandate
            .expires_at
            .min(revocation_obs.snapshot_valid_until);

        if let Some(suspension_envelope) = &credentials.suspension_status {
            let trusted_issuer =
                self.resolve_trusted_status_issuer(suspension_envelope, root_principal_did)?;
            let susp_obs = self.verify_bsl_envelope(
                suspension_envelope,
                trusted_issuer,
                &leaf_mandate_digest,
                StatusPurpose::Suspension,
                now,
            )?;
            effective_expires_at = effective_expires_at.min(susp_obs.snapshot_valid_until);
        } else if self.policy.require_suspension_check {
            return Err(PeerHandshakeError::MissingStatusList);
        }

        Ok(VerifiedPeerAdmission {
            peer_id: peer_id.to_string(),
            agent_did: credentials.agent_did.clone(),
            root_principal_did: root_principal_did.to_string(),
            mandate_digest: leaf_mandate_digest,
            status_sequence: revocation_obs.sequence,
            status_list_credential: revocation_obs.status_list_credential,
            admitted_at_unix_secs: now,
            expires_at_unix_secs: effective_expires_at,
        })
    }

    fn current_unix_secs(&self) -> u64 {
        (self.clock)()
    }
}
