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

use crate::pqc_transport::{
    HybridIdentityProof, HybridKemCiphertextBundle, HybridKemHandshake, HybridKemKeyPair,
    PqcTransportError, PqcTransportPolicy, ENV_OMNINODE_PQC_STRICT, HYBRID_IDENTITY_ML_DSA_CONTEXT,
};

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

/// Variável de ambiente que exige verificação KYA/BSL no bootstrap do `omninode`.
pub const ENV_REQUIRE_KYA_HANDSHAKE: &str = "OMNINODE_REQUIRE_KYA_HANDSHAKE";

/// Variável de ambiente que identifica o ambiente operacional do `omninode` (`staging`/`production`).
pub const ENV_OMNINODE_ENV: &str = "OMNINODE_ENV";

/// Variável canônica de ambiente do ecossistema Arkhe (`staging`/`production` ativam KYA fail-closed).
pub const ENV_ARKHE_ENV: &str = "ARKHE_ENV";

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
    #[error(
        "downgrade clássico rejeitado no handshake KYA sob pqc_strict (fail-closed): {reason}"
    )]
    PqcDowngradeRejected { reason: String },
    #[error("falha criptográfica no handshake PQC híbrido (fail-closed): {reason}")]
    InvalidPqcHandshake { reason: String },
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

/// Envelope de credenciais KYA estendido com KEM híbrido (`X25519 + ML-KEM-1024`)
/// e prova de identidade híbrida (`Ed25519 + ML-DSA-65`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridPeerHandshakeCredentials {
    pub credentials: PeerHandshakeCredentials,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_exchange: Option<HybridKemCiphertextBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_proof: Option<HybridIdentityProof>,
}

/// Comprovante de admissão KYA híbrido com metadados auditáveis da negociação PQC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedHybridPeerAdmission {
    pub admission: VerifiedPeerAdmission,
    pub pqc_hybrid_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_key_digest_hex: Option<String>,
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
    pub pqc_policy: PqcTransportPolicy,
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
            pqc_policy: PqcTransportPolicy::hybrid_preferred(),
        }
    }

    /// Define a política PQC híbrida (`HybridPreferred` ou `PqcStrict`) aplicada ao handshake KYA.
    #[must_use]
    pub fn with_pqc_policy(mut self, pqc_policy: PqcTransportPolicy) -> Self {
        self.pqc_policy = pqc_policy;
        self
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
        Self::from_typed_lookup(&|var| {
            lookup(var).map_err(|reason| KyaHandshakeEnvError::InvalidValue { var, reason })
        })
        .map_err(|err| err.to_string())
    }

    fn from_typed_lookup<F>(lookup: &F) -> Result<Self, KyaHandshakeEnvError>
    where
        F: Fn(&'static str) -> Result<Option<String>, KyaHandshakeEnvError>,
    {
        let trusted_principals = parse_did_list_var(ENV_KYA_TRUSTED_PRINCIPALS, true, lookup)?;
        let trusted_status_issuers =
            parse_did_list_var(ENV_KYA_TRUSTED_STATUS_ISSUERS, false, lookup)?;

        let expected_audience = match lookup(ENV_KYA_EXPECTED_AUDIENCE)? {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim().to_string();
                if !valid_kya_text(&trimmed, 1, 256) {
                    return Err(KyaHandshakeEnvError::InvalidValue {
                        var: ENV_KYA_EXPECTED_AUDIENCE,
                        reason: "deve ter entre 1 e 256 caracteres ASCII imprimíveis sem controle"
                            .to_string(),
                    });
                }
                trimmed
            }
            _ => DEFAULT_KYA_EXPECTED_AUDIENCE.to_string(),
        };

        let required_action = match lookup(ENV_KYA_REQUIRED_ACTION)? {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim().to_string();
                if !valid_kya_text(&trimmed, 1, 64) {
                    return Err(KyaHandshakeEnvError::InvalidValue {
                        var: ENV_KYA_REQUIRED_ACTION,
                        reason: "deve ter entre 1 e 64 caracteres ASCII imprimíveis sem controle"
                            .to_string(),
                    });
                }
                trimmed
            }
            _ => DEFAULT_KYA_REQUIRED_ACTION.to_string(),
        };

        let minimum_status_sequence = match lookup(ENV_KYA_MIN_STATUS_SEQUENCE)? {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim();
                trimmed
                    .parse::<u32>()
                    .map_err(|err| KyaHandshakeEnvError::InvalidValue {
                        var: ENV_KYA_MIN_STATUS_SEQUENCE,
                        reason: format!("inteiro u32 inválido ('{trimmed}'): {err}"),
                    })?
            }
            _ => 0,
        };

        let max_status_age_seconds = match lookup(ENV_KYA_MAX_STATUS_AGE_SECS)? {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim();
                let secs =
                    trimmed
                        .parse::<u32>()
                        .map_err(|err| KyaHandshakeEnvError::InvalidValue {
                            var: ENV_KYA_MAX_STATUS_AGE_SECS,
                            reason: format!("inteiro u32 inválido ('{trimmed}'): {err}"),
                        })?;
                if secs == 0 || secs > 3600 {
                    return Err(KyaHandshakeEnvError::InvalidValue {
                        var: ENV_KYA_MAX_STATUS_AGE_SECS,
                        reason: format!(
                            "valor {secs} fora do intervalo permitido 1..=3600 segundos"
                        ),
                    });
                }
                secs
            }
            _ => DEFAULT_MAX_STATUS_AGE_SECS,
        };

        let max_handshake_age_seconds = match lookup(ENV_KYA_MAX_HANDSHAKE_AGE_SECS)? {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim();
                let secs =
                    trimmed
                        .parse::<u64>()
                        .map_err(|err| KyaHandshakeEnvError::InvalidValue {
                            var: ENV_KYA_MAX_HANDSHAKE_AGE_SECS,
                            reason: format!("inteiro u64 inválido ('{trimmed}'): {err}"),
                        })?;
                if secs == 0 {
                    return Err(KyaHandshakeEnvError::InvalidValue {
                        var: ENV_KYA_MAX_HANDSHAKE_AGE_SECS,
                        reason: "deve ser maior ou igual a 1 segundo".to_string(),
                    });
                }
                secs
            }
            _ => DEFAULT_MAX_HANDSHAKE_AGE_SECS,
        };

        let require_suspension_check =
            parse_optional_bool_var(ENV_KYA_REQUIRE_SUSPENSION_CHECK, lookup)?.unwrap_or(false);
        let pqc_policy = PqcTransportPolicy::from_env_with_lookup(|var| {
            lookup(var).map_err(|err| PqcTransportError::InvalidConfig(err.to_string()))
        })
        .map_err(|err| KyaHandshakeEnvError::InvalidValue {
            var: ENV_OMNINODE_PQC_STRICT,
            reason: err.to_string(),
        })?;

        Ok(Self {
            trusted_principals,
            trusted_status_issuers,
            expected_audience,
            required_action,
            minimum_status_sequence,
            max_status_age_seconds,
            max_handshake_age_seconds,
            require_suspension_check,
            pqc_policy,
        })
    }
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

/// Erros fail-closed ao carregar a configuração de ambiente/CLI do handshake KYA/BSL no bootstrap.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum KyaHandshakeEnvError {
    #[error("variável de ambiente '{var}' contém bytes UTF-8 inválidos")]
    InvalidUnicode { var: &'static str },
    #[error("variável de política KYA obrigatória ausente ou vazia: {var} (fail-closed)")]
    MissingPolicyVar { var: &'static str },
    #[error("valor inválido para '{var}': {reason}")]
    InvalidValue { var: &'static str, reason: String },
    #[error(
        "conflito fail-closed: handshake KYA exigido ({source_reason}); opt-out via --allow-insecure-no-kya-handshake ou {ENV_REQUIRE_KYA_HANDSHAKE}=false é proibido"
    )]
    StrictModeConflict { source_reason: String },
}

/// Contrato único de configuração de ambiente e CLI para instanciar [`KyaStatusAdmissionVerifier`]
/// no bootstrap do `omninode` (`main.rs`).
///
/// Opera em modo *fail-closed* por padrão (`require_kya_handshake == true`): a verificação de
/// handshake KYA/BSL só pode ser desabilitada explicitamente via `--allow-insecure-no-kya-handshake`
/// fora dos perfis estritos (`staging`/`production`) e sem `--require-kya-handshake` ou
/// `OMNINODE_REQUIRE_KYA_HANDSHAKE=true`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KyaHandshakeEnvConfig {
    pub require_kya_handshake: bool,
    pub enforced_by_profile: Option<String>,
    pub policy: Option<KyaHandshakePolicy>,
}

fn is_strict_runtime_profile(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "staging" => Some("staging"),
        "production" | "prod" => Some("production"),
        _ => None,
    }
}

fn parse_optional_bool_var<F>(
    var: &'static str,
    lookup: &F,
) -> Result<Option<bool>, KyaHandshakeEnvError>
where
    F: Fn(&'static str) -> Result<Option<String>, KyaHandshakeEnvError>,
{
    let Some(raw) = lookup(var)? else {
        return Ok(None);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => Ok(None),
        "true" | "1" => Ok(Some(true)),
        "false" | "0" => Ok(Some(false)),
        other => Err(KyaHandshakeEnvError::InvalidValue {
            var,
            reason: format!("valor '{other}' não reconhecido; use true/false ou 1/0"),
        }),
    }
}

fn parse_did_list_var<F>(
    var: &'static str,
    required: bool,
    lookup: &F,
) -> Result<Vec<String>, KyaHandshakeEnvError>
where
    F: Fn(&'static str) -> Result<Option<String>, KyaHandshakeEnvError>,
{
    let raw = match lookup(var)? {
        Some(v) if !v.trim().is_empty() => v,
        _ => {
            return if required {
                Err(KyaHandshakeEnvError::MissingPolicyVar { var })
            } else {
                Ok(Vec::new())
            };
        }
    };
    let mut out = Vec::new();
    for segment in raw.split(',') {
        let did = segment.trim();
        if did.is_empty() {
            return Err(KyaHandshakeEnvError::InvalidValue {
                var,
                reason: "entrada vazia detectada na lista separada por vírgulas".to_string(),
            });
        }
        decode_ed25519_did_key(did).map_err(|err| KyaHandshakeEnvError::InvalidValue {
            var,
            reason: err.to_string(),
        })?;
        if !out.iter().any(|existing: &String| existing == did) {
            out.push(did.to_string());
        }
    }
    if required && out.is_empty() {
        return Err(KyaHandshakeEnvError::MissingPolicyVar { var });
    }
    Ok(out)
}

impl KyaHandshakeEnvConfig {
    /// Carrega e valida *fail-closed* a configuração de handshake KYA/BSL a partir das variáveis
    /// de ambiente do processo e das flags CLI (`--allow-insecure-no-kya-handshake` e
    /// `--require-kya-handshake`).
    pub fn from_env(
        allow_insecure_no_kya_handshake: bool,
        cli_require_flag: bool,
    ) -> Result<Self, KyaHandshakeEnvError> {
        Self::from_lookup(allow_insecure_no_kya_handshake, cli_require_flag, |var| {
            match std::env::var(var) {
                Ok(val) => Ok(Some(val)),
                Err(std::env::VarError::NotPresent) => Ok(None),
                Err(std::env::VarError::NotUnicode(_)) => {
                    Err(KyaHandshakeEnvError::InvalidUnicode { var })
                }
            }
        })
    }

    /// Carrega e valida *fail-closed* a configuração de handshake KYA/BSL usando uma função de
    /// leitura injetada (determinística e isolada para testes).
    pub fn from_lookup<F>(
        allow_insecure_no_kya_handshake: bool,
        cli_require_flag: bool,
        lookup: F,
    ) -> Result<Self, KyaHandshakeEnvError>
    where
        F: Fn(&'static str) -> Result<Option<String>, KyaHandshakeEnvError>,
    {
        let omninode_profile = match lookup(ENV_OMNINODE_ENV)? {
            Some(val) => is_strict_runtime_profile(&val).map(|p| format!("{ENV_OMNINODE_ENV}={p}")),
            None => None,
        };
        let arkhe_profile = match lookup(ENV_ARKHE_ENV)? {
            Some(val) => is_strict_runtime_profile(&val).map(|p| format!("{ENV_ARKHE_ENV}={p}")),
            None => None,
        };
        let enforced_by_profile = omninode_profile.or(arkhe_profile);

        let env_require = parse_optional_bool_var(ENV_REQUIRE_KYA_HANDSHAKE, &lookup)?;

        if allow_insecure_no_kya_handshake {
            if let Some(profile) = enforced_by_profile {
                return Err(KyaHandshakeEnvError::StrictModeConflict {
                    source_reason: format!("perfil estrito {profile}"),
                });
            }
            if cli_require_flag {
                return Err(KyaHandshakeEnvError::StrictModeConflict {
                    source_reason: "flag CLI --require-kya-handshake".to_string(),
                });
            }
            if env_require == Some(true) {
                return Err(KyaHandshakeEnvError::StrictModeConflict {
                    source_reason: format!("{ENV_REQUIRE_KYA_HANDSHAKE}=true"),
                });
            }
            return Ok(Self {
                require_kya_handshake: false,
                enforced_by_profile: None,
                policy: None,
            });
        }

        if env_require == Some(false) {
            let source_reason = if let Some(profile) = enforced_by_profile {
                format!("perfil estrito {profile}")
            } else if cli_require_flag {
                "flag CLI --require-kya-handshake".to_string()
            } else {
                "modo padrão fail-closed".to_string()
            };
            return Err(KyaHandshakeEnvError::StrictModeConflict { source_reason });
        }

        let policy = KyaHandshakePolicy::from_typed_lookup(&lookup)?;

        Ok(Self {
            require_kya_handshake: true,
            enforced_by_profile,
            policy: Some(policy),
        })
    }

    /// Indica se a exigência fail-closed de handshake KYA/BSL está ativa.
    pub fn is_enabled(&self) -> bool {
        self.require_kya_handshake
    }

    /// Retorna a política KYA validada quando o modo estrito está ativo.
    pub fn policy(&self) -> Option<&KyaHandshakePolicy> {
        self.policy.as_ref()
    }

    /// Retorna o perfil (`OMNINODE_ENV` ou `ARKHE_ENV`) que impôs o modo estrito, se aplicável.
    pub fn enforced_by_profile(&self) -> Option<&str> {
        self.enforced_by_profile.as_deref()
    }

    /// Instancia [`KyaStatusAdmissionVerifier`] quando o modo estrito está ativo.
    pub fn build_verifier(&self) -> Option<Arc<KyaStatusAdmissionVerifier>> {
        self.policy
            .as_ref()
            .map(|policy| Arc::new(KyaStatusAdmissionVerifier::new(policy.clone())))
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

    fn verify_classical_kya_core(
        &self,
        peer_id: &PeerId,
        credentials: &PeerHandshakeCredentials,
    ) -> Result<(VerifiedPeerAdmission, [u8; 32], Vec<u8>), PeerHandshakeError> {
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

        let admission = VerifiedPeerAdmission {
            peer_id: peer_id.to_string(),
            agent_did: credentials.agent_did.clone(),
            root_principal_did: root_principal_did.to_string(),
            mandate_digest: leaf_mandate_digest,
            status_sequence: revocation_obs.sequence,
            status_list_credential: revocation_obs.status_list_credential,
            admitted_at_unix_secs: now,
            expires_at_unix_secs: effective_expires_at,
        };
        Ok((admission, agent_pubkey, hs_payload))
    }

    /// Verifica o handshake P0 KYA/BSL estendido com encapsulamento híbrido
    /// `X25519 + ML-KEM-1024` e prova de identidade híbrida `Ed25519 + ML-DSA-65`.
    ///
    /// Sob `pqc_strict`, qualquer ausência de KEM híbrido ou prova híbrida é rejeitada
    /// *fail-closed* com [`PeerHandshakeError::PqcDowngradeRejected`].
    pub fn verify_hybrid_peer_handshake(
        &self,
        peer_id: &PeerId,
        hybrid: &HybridPeerHandshakeCredentials,
        responder_kem_keypair: Option<&HybridKemKeyPair>,
    ) -> Result<VerifiedHybridPeerAdmission, PeerHandshakeError> {
        let require_kem =
            self.policy.pqc_policy.is_pqc_strict() || self.policy.pqc_policy.require_kya_hybrid_kem;
        let require_proof = self.policy.pqc_policy.is_pqc_strict()
            || self.policy.pqc_policy.require_hybrid_identity_proof;

        if require_proof && hybrid.identity_proof.is_none() {
            return Err(PeerHandshakeError::PqcDowngradeRejected {
                reason: "prova de identidade híbrida Ed25519+ML-DSA-65 ausente sob pqc_strict"
                    .to_string(),
            });
        }
        if require_kem && hybrid.kem_exchange.is_none() {
            return Err(PeerHandshakeError::PqcDowngradeRejected {
                reason: "encapsulamento KEM híbrido X25519+ML-KEM-1024 ausente sob pqc_strict"
                    .to_string(),
            });
        }

        let (admission, agent_pubkey, hs_payload) =
            self.verify_classical_kya_core(peer_id, &hybrid.credentials)?;

        let mut proof_verified = false;
        if let Some(proof) = &hybrid.identity_proof {
            proof
                .verify(
                    &hs_payload,
                    HYBRID_IDENTITY_ML_DSA_CONTEXT,
                    Some(&agent_pubkey),
                )
                .map_err(|err| PeerHandshakeError::InvalidPqcHandshake {
                    reason: err.to_string(),
                })?;
            proof_verified = true;
        }

        let mut session_key_digest_hex = None;
        if let Some(kem_bundle) = &hybrid.kem_exchange {
            let kem_kp =
                responder_kem_keypair.ok_or_else(|| PeerHandshakeError::InvalidPqcHandshake {
                    reason: "par de chaves KEM híbrido do servidor não configurado (fail-closed)"
                        .to_string(),
                })?;
            let shared = HybridKemHandshake::decapsulate(kem_kp, kem_bundle, &hs_payload).map_err(
                |err| PeerHandshakeError::InvalidPqcHandshake {
                    reason: err.to_string(),
                },
            )?;
            session_key_digest_hex = Some(shared.session_key_digest_hex());
        }

        let pqc_hybrid_verified = proof_verified && session_key_digest_hex.is_some();
        Ok(VerifiedHybridPeerAdmission {
            admission,
            pqc_hybrid_verified,
            session_key_digest_hex,
        })
    }
}

impl PeerAdmissionVerifier for KyaStatusAdmissionVerifier {
    fn verify_peer_handshake(
        &self,
        peer_id: &PeerId,
        credentials: &PeerHandshakeCredentials,
    ) -> Result<VerifiedPeerAdmission, PeerHandshakeError> {
        if self.policy.pqc_policy.is_pqc_strict()
            || self.policy.pqc_policy.require_kya_hybrid_kem
            || self.policy.pqc_policy.require_hybrid_identity_proof
        {
            return Err(PeerHandshakeError::PqcDowngradeRejected {
                reason: "handshake KYA clássico sem X25519+ML-KEM-1024 e Ed25519+ML-DSA-65 rejeitado sob pqc_strict".to_string(),
            });
        }
        let (admission, _, _) = self.verify_classical_kya_core(peer_id, credentials)?;
        Ok(admission)
    }

    fn current_unix_secs(&self) -> u64 {
        (self.clock)()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::collections::HashMap;

    fn sample_did(seed_byte: u8) -> String {
        let sk = SigningKey::from_bytes(&[seed_byte; 32]);
        did_key(&sk.verifying_key().to_bytes())
    }

    fn map_lookup(
        vars: &[(&'static str, &str)],
    ) -> impl Fn(&'static str) -> Result<Option<String>, KyaHandshakeEnvError> {
        let map: HashMap<&'static str, String> =
            vars.iter().map(|(k, v)| (*k, (*v).to_string())).collect();
        move |key| Ok(map.get(key).cloned())
    }

    #[test]
    fn default_fail_closed_requires_policy_and_explicit_dev_opt_out_disables_kya() {
        let err_default = KyaHandshakeEnvConfig::from_lookup(false, false, map_lookup(&[]))
            .expect_err("modo padrão fail-closed sem política deve falhar fechado");
        assert_eq!(
            err_default,
            KyaHandshakeEnvError::MissingPolicyVar {
                var: ENV_KYA_TRUSTED_PRINCIPALS
            }
        );

        let cfg = KyaHandshakeEnvConfig::from_lookup(
            true,
            false,
            map_lookup(&[(ENV_OMNINODE_ENV, "development")]),
        )
        .expect("opt-out explícito fora de staging/production deve ser permitido");
        assert!(!cfg.is_enabled());
        assert!(cfg.policy().is_none());
        assert!(cfg.build_verifier().is_none());
    }

    #[test]
    fn strict_flag_and_profiles_fail_closed_when_policy_vars_missing() {
        let err_cli = KyaHandshakeEnvConfig::from_lookup(false, true, map_lookup(&[]))
            .expect_err("flag CLI sem política deve falhar fechado");
        assert_eq!(
            err_cli,
            KyaHandshakeEnvError::MissingPolicyVar {
                var: ENV_KYA_TRUSTED_PRINCIPALS
            }
        );

        let err_env = KyaHandshakeEnvConfig::from_lookup(
            false,
            false,
            map_lookup(&[(ENV_REQUIRE_KYA_HANDSHAKE, "true")]),
        )
        .expect_err("env true sem política deve falhar fechado");
        assert_eq!(
            err_env,
            KyaHandshakeEnvError::MissingPolicyVar {
                var: ENV_KYA_TRUSTED_PRINCIPALS
            }
        );

        for (env_key, profile_val) in [
            (ENV_ARKHE_ENV, "staging"),
            (ENV_ARKHE_ENV, "production"),
            (ENV_OMNINODE_ENV, "staging"),
            (ENV_OMNINODE_ENV, "prod"),
        ] {
            let err_profile = KyaHandshakeEnvConfig::from_lookup(
                false,
                false,
                map_lookup(&[(env_key, profile_val)]),
            )
            .expect_err("perfil staging/production sem política deve falhar fechado");
            assert_eq!(
                err_profile,
                KyaHandshakeEnvError::MissingPolicyVar {
                    var: ENV_KYA_TRUSTED_PRINCIPALS
                }
            );
        }
    }

    #[test]
    fn strict_mode_conflict_rejects_opt_out_in_staging_production_or_cli() {
        let err_cli = KyaHandshakeEnvConfig::from_lookup(
            false,
            true,
            map_lookup(&[(ENV_REQUIRE_KYA_HANDSHAKE, "false")]),
        )
        .expect_err("conflito entre --require-kya-handshake e env=false deve falhar fechado");
        assert!(matches!(
            err_cli,
            KyaHandshakeEnvError::StrictModeConflict { .. }
        ));

        let err_prod = KyaHandshakeEnvConfig::from_lookup(
            false,
            false,
            map_lookup(&[
                (ENV_ARKHE_ENV, "production"),
                (ENV_REQUIRE_KYA_HANDSHAKE, "false"),
            ]),
        )
        .expect_err("env=false em production deve falhar fechado");
        assert!(matches!(
            err_prod,
            KyaHandshakeEnvError::StrictModeConflict { .. }
        ));

        let err_insecure_prod = KyaHandshakeEnvConfig::from_lookup(
            true,
            false,
            map_lookup(&[(ENV_OMNINODE_ENV, "production")]),
        )
        .expect_err("--allow-insecure-no-kya-handshake em production deve falhar fechado");
        assert!(matches!(
            err_insecure_prod,
            KyaHandshakeEnvError::StrictModeConflict { ref source_reason }
                if source_reason.contains("OMNINODE_ENV=production")
        ));
    }

    #[test]
    fn valid_policy_env_instantiates_verifier_and_validates_dids_and_bounds() {
        let principal_a = sample_did(41);
        let principal_b = sample_did(42);
        let issuer = sample_did(43);
        let principals_csv = format!("{principal_a}, {principal_b}");

        let cfg = KyaHandshakeEnvConfig::from_lookup(
            false,
            true,
            map_lookup(&[
                (ENV_ARKHE_ENV, "production"),
                (ENV_KYA_TRUSTED_PRINCIPALS, &principals_csv),
                (ENV_KYA_TRUSTED_STATUS_ISSUERS, &issuer),
                (ENV_KYA_EXPECTED_AUDIENCE, "arkhe:omninode:p2p:v1"),
                (ENV_KYA_REQUIRED_ACTION, "omninode:rpc"),
                (ENV_KYA_MIN_STATUS_SEQUENCE, "7"),
                (ENV_KYA_MAX_STATUS_AGE_SECS, "120"),
                (ENV_KYA_MAX_HANDSHAKE_AGE_SECS, "60"),
                (ENV_KYA_REQUIRE_SUSPENSION_CHECK, "true"),
            ]),
        )
        .expect("configuração válida deve construir política e verificador");

        assert!(cfg.is_enabled());
        assert_eq!(cfg.enforced_by_profile(), Some("ARKHE_ENV=production"));
        let verifier = cfg
            .build_verifier()
            .expect("modo estrito deve instanciar KyaStatusAdmissionVerifier");
        assert_eq!(
            verifier.policy().trusted_principals,
            vec![principal_a.clone(), principal_b]
        );
        assert_eq!(verifier.policy().trusted_status_issuers, vec![issuer]);
        assert_eq!(verifier.policy().expected_audience, "arkhe:omninode:p2p:v1");
        assert_eq!(verifier.policy().required_action, "omninode:rpc");
        assert_eq!(verifier.policy().minimum_status_sequence, 7);
        assert_eq!(verifier.policy().max_status_age_seconds, 120);
        assert_eq!(verifier.policy().max_handshake_age_seconds, 60);
        assert!(verifier.policy().require_suspension_check);

        // DID inválido deve falhar fechado.
        let err_did = KyaHandshakeEnvConfig::from_lookup(
            false,
            true,
            map_lookup(&[
                (ENV_KYA_TRUSTED_PRINCIPALS, "did:key:invalid"),
                (ENV_KYA_EXPECTED_AUDIENCE, "arkhe:omninode:p2p:v1"),
                (ENV_KYA_REQUIRED_ACTION, "omninode:rpc"),
            ]),
        )
        .expect_err("DID inválido deve falhar fechado");
        assert!(matches!(
            err_did,
            KyaHandshakeEnvError::InvalidValue {
                var: ENV_KYA_TRUSTED_PRINCIPALS,
                ..
            }
        ));

        // max_status_age_seconds fora de 1..=3600 deve falhar fechado.
        let err_age = KyaHandshakeEnvConfig::from_lookup(
            false,
            true,
            map_lookup(&[
                (ENV_KYA_TRUSTED_PRINCIPALS, &principal_a),
                (ENV_KYA_EXPECTED_AUDIENCE, "arkhe:omninode:p2p:v1"),
                (ENV_KYA_REQUIRED_ACTION, "omninode:rpc"),
                (ENV_KYA_MAX_STATUS_AGE_SECS, "3601"),
            ]),
        )
        .expect_err("max_status_age_seconds > 3600 deve falhar fechado");
        assert!(matches!(
            err_age,
            KyaHandshakeEnvError::InvalidValue {
                var: ENV_KYA_MAX_STATUS_AGE_SECS,
                ..
            }
        ));
    }
}
