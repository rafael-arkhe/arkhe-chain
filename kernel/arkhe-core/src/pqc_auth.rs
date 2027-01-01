//! Interface cripto-ágil de autenticação e assinatura HTTP pós-quântica (Lote 4A).
//!
//! Fornece [`TokenAlg`] e [`PqcAuthProfile`] para governar a transição pós-2027
//! entre `Ed25519`/`RS256` legados e perfis resistentes a computação quântica
//! (`HYBRID_ED25519_ML_DSA_65` e `ML_DSA_65`) exclusivamente via `arkhe-pqc-core`
//! (sem dependência direta de `fips204`), rejeitando contexto FIPS 204 vazio em
//! modo fail-closed.
//!
//! # Fronteira regulatória externa (BCB / ICP-Brasil)
//! O assinador `arkhe-pix-bcb-native/src/signer.rs` opera sob especificação
//! externa obrigatória do Banco Central do Brasil / ICP-Brasil (`RS256`/`ES256`)
//! e permanece explicitamente isolado fora do escopo de corte `pqc_strict`
//! interno até publicação de perfil PQC oficial pelo BCB/ICP-Brasil.

use arkhe_pqc_core::{
    keygen_ml_dsa_65_from_seed as pqc_keygen_ml_dsa_65_from_seed,
    verify_ml_dsa_65 as pqc_verify_ml_dsa_65, MlDsa65PrivateKey, MAX_FIPS204_CONTEXT_LEN,
    ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, ML_DSA_65_SK_LEN,
};
use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Data limite Unix (`2028-01-01T00:00:00Z`) a partir da qual algoritmos legados
/// isolados (`Ed25519` e `RS256` sem janela explícita) são rejeitados em modo fail-closed.
pub const PQC_STRICT_CUTOFF_UNIX: i64 = 1_830_297_600;

/// Representação RFC 3339 da data limite de transição PQC pós-2027.
pub const PQC_STRICT_CUTOFF_UTC: &str = "2028-01-01T00:00:00Z";

/// Tamanho canônico em bytes de chave pública Ed25519.
pub const ED25519_PK_LEN: usize = 32;

/// Tamanho canônico em bytes de assinatura Ed25519.
pub const ED25519_SIG_LEN: usize = 64;

/// Tamanho canônico em bytes de chave pública ML-DSA-65 (FIPS 204).
pub const MLDSA65_PK_LEN: usize = ML_DSA_65_PK_LEN;

/// Tamanho canônico em bytes de chave privada ML-DSA-65 (FIPS 204).
pub const MLDSA65_SK_LEN: usize = ML_DSA_65_SK_LEN;

/// Tamanho canônico em bytes de assinatura ML-DSA-65 (FIPS 204).
pub const MLDSA65_SIG_LEN: usize = ML_DSA_65_SIG_LEN;

/// Tamanho canônico em bytes de assinatura híbrida `Ed25519 (64B) || ML-DSA-65 (3309B)`.
pub const HYBRID_ED25519_ML_DSA_65_SIG_LEN: usize = ED25519_SIG_LEN + ML_DSA_65_SIG_LEN;

/// Contexto FIPS 204 separado por domínio para JWTs OIDC/Cloud em `arkhe-platform`.
pub const FIPS204_CTX_AUTH_CLOUD_JWT_V1: &[u8] = b"arkhe-auth-cloud-jwt-v1";

/// Contexto FIPS 204 separado por domínio para tokens `auth-md` (`ID_JAG` / `ACCESS`).
pub const FIPS204_CTX_AUTH_MD_TOKEN_V1: &[u8] = b"arkhe-auth-md-token-v1";

/// Contexto FIPS 204 separado por domínio para JWS/SD-JWT/KB-JWT/checkout AP2 v0.2.
pub const FIPS204_CTX_AUTH_AP2_JWS_V1: &[u8] = b"arkhe-auth-ap2-jws-v1";

/// Contexto FIPS 204 separado por domínio para tokens offline de entitlement.
pub const FIPS204_CTX_AUTH_ENTITLEMENT_V1: &[u8] = b"arkhe-auth-entitlement-v1";

/// Contexto FIPS 204 separado por domínio para assinaturas HTTP RFC 9421.
pub const FIPS204_CTX_AUTH_RFC9421_V1: &[u8] = b"arkhe-auth-rfc9421-v1";

/// Contexto FIPS 204 separado por domínio para tokens internos em `arkhe-ask`.
pub const FIPS204_CTX_AUTH_ASK_INTERNAL_V1: &[u8] = b"arkhe-auth-ask-internal-v1";

/// Algoritmo cripto-ágil de assinatura de token ou mensagem HTTP.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TokenAlg {
    /// Assinatura pós-quântica pura NIST FIPS 204 ML-DSA-65.
    ML_DSA_65,
    /// Assinatura híbrida composta `Ed25519 || ML-DSA-65` (ambas verificadas fail-closed).
    HYBRID_ED25519_ML_DSA_65,
    /// Algoritmo legado Ed25519 isolado, permitido apenas pré-2028 fora de `pqc_strict`.
    ED25519_LEGACY_PRE_2028,
    /// Algoritmo legado RS256 restrito a IdP externo (Keycloak) na allowlist dentro da janela de depreciação.
    RS256_EXTERNAL_IDP_TRANSITIONAL,
}

impl TokenAlg {
    /// Identificador canônico de cabeçalho JWS (`alg`).
    pub const fn jws_alg(self) -> &'static str {
        match self {
            Self::ML_DSA_65 => "ML-DSA-65",
            Self::HYBRID_ED25519_ML_DSA_65 => "Ed25519+ML-DSA-65",
            Self::ED25519_LEGACY_PRE_2028 => "EdDSA",
            Self::RS256_EXTERNAL_IDP_TRANSITIONAL => "RS256",
        }
    }

    /// Interpreta o campo `alg` de um cabeçalho JWS/JWT em [`TokenAlg`].
    pub fn from_jws_alg(alg: &str) -> Result<Self, PqcAuthError> {
        match alg {
            "ML-DSA-65" => Ok(Self::ML_DSA_65),
            "Ed25519+ML-DSA-65" => Ok(Self::HYBRID_ED25519_ML_DSA_65),
            "EdDSA" => Ok(Self::ED25519_LEGACY_PRE_2028),
            "RS256" => Ok(Self::RS256_EXTERNAL_IDP_TRANSITIONAL),
            other => Err(PqcAuthError::UnsupportedAlgorithm(other.to_string())),
        }
    }

    /// Identificador canônico de parâmetro `alg` em RFC 9421 (`Signature-Input`).
    pub const fn rfc9421_alg(self) -> Option<&'static str> {
        match self {
            Self::ML_DSA_65 => Some("ml-dsa-65"),
            Self::HYBRID_ED25519_ML_DSA_65 => Some("ed25519+ml-dsa-65"),
            Self::ED25519_LEGACY_PRE_2028 => Some("ed25519"),
            Self::RS256_EXTERNAL_IDP_TRANSITIONAL => None,
        }
    }

    /// Interpreta o parâmetro `alg` de RFC 9421 (`Signature-Input`) em [`TokenAlg`].
    pub fn from_rfc9421_alg(alg: &str) -> Result<Self, PqcAuthError> {
        match alg {
            "ml-dsa-65" => Ok(Self::ML_DSA_65),
            "ed25519+ml-dsa-65" => Ok(Self::HYBRID_ED25519_ML_DSA_65),
            "ed25519" => Ok(Self::ED25519_LEGACY_PRE_2028),
            other => Err(PqcAuthError::UnsupportedAlgorithm(other.to_string())),
        }
    }

    /// Retorna `true` se o algoritmo oferece proteção pós-quântica (híbrido ou PQC puro).
    pub const fn is_pqc_ready(self) -> bool {
        matches!(self, Self::ML_DSA_65 | Self::HYBRID_ED25519_ML_DSA_65)
    }
}

/// Erros fail-closed de política e verificação criptográfica PQC de autenticação.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PqcAuthError {
    #[error("algoritmo de autenticação não suportado: {0}")]
    UnsupportedAlgorithm(String),
    #[error("algoritmo legado {alg:?} rejeitado em modo fail-closed: {reason}")]
    LegacyAlgorithmRejected { alg: TokenAlg, reason: String },
    #[error("janela de depreciação expirada para {alg:?} (now={now_unix}, sunset={sunset_unix})")]
    TransitionalWindowExpired {
        alg: TokenAlg,
        now_unix: i64,
        sunset_unix: i64,
    },
    #[error("emissor RS256 externo fora da allowlist de transição: {issuer}")]
    ExternalIdpNotAllowlisted { issuer: String },
    #[error("contexto FIPS 204 vazio é proibido (fail-closed)")]
    EmptyFips204Context,
    #[error("contexto FIPS 204 excede o limite de {max} bytes (recebido {actual})")]
    ContextTooLong { max: usize, actual: usize },
    #[error("comprimento de chave inválido: esperado {expected}, recebido {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },
    #[error("comprimento de assinatura inválido: esperado {expected}, recebido {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },
    #[error("material criptográfico inválido: {0}")]
    InvalidCryptoMaterial(String),
    #[error("falha na verificação de assinatura Ed25519")]
    Ed25519VerificationFailed,
    #[error("falha na verificação de assinatura ML-DSA-65")]
    MlDsa65VerificationFailed,
}

/// Perfil de política cripto-ágil para transição pós-2027 de tokens e assinaturas HTTP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqcAuthProfile {
    /// Quando `true` (modo pós-2028), rejeita fail-closed qualquer `Ed25519` ou `RS256` isolado.
    pub pqc_strict: bool,
    /// Timestamp Unix limite para aceitação de `ED25519_LEGACY_PRE_2028` fora de `pqc_strict`.
    pub legacy_ed25519_sunset_unix: i64,
    /// Lista explícita de emissores (`iss`) externos autorizados para `RS256_EXTERNAL_IDP_TRANSITIONAL`.
    #[serde(default)]
    pub external_rs256_idp_allowlist: Vec<String>,
    /// Timestamp Unix limite da janela de depreciação para `RS256_EXTERNAL_IDP_TRANSITIONAL`.
    pub external_rs256_sunset_unix: i64,
}

impl Default for PqcAuthProfile {
    fn default() -> Self {
        Self::transitional()
    }
}

impl PqcAuthProfile {
    /// Perfil transicional pré-2028: aceita `ML_DSA_65`, `HYBRID_ED25519_ML_DSA_65` e
    /// `ED25519_LEGACY_PRE_2028` até [`PQC_STRICT_CUTOFF_UNIX`]. `RS256` permanece bloqueado
    /// salvo allowlist explícita de IdP externo.
    pub fn transitional() -> Self {
        Self {
            pqc_strict: false,
            legacy_ed25519_sunset_unix: PQC_STRICT_CUTOFF_UNIX,
            external_rs256_idp_allowlist: Vec::new(),
            external_rs256_sunset_unix: PQC_STRICT_CUTOFF_UNIX,
        }
    }

    /// Perfil estrito pós-2028 (`pqc_strict = true`): aceita exclusivamente `ML_DSA_65` e
    /// `HYBRID_ED25519_ML_DSA_65`, rejeitando `Ed25519` e `RS256` isolados em modo fail-closed.
    pub fn pqc_strict() -> Self {
        Self {
            pqc_strict: true,
            legacy_ed25519_sunset_unix: PQC_STRICT_CUTOFF_UNIX,
            external_rs256_idp_allowlist: Vec::new(),
            external_rs256_sunset_unix: PQC_STRICT_CUTOFF_UNIX,
        }
    }

    /// Cria um perfil transicional com allowlist explícita de IdP externo `RS256` (ex.: Keycloak)
    /// e janela de depreciação explícita (`sunset_unix`).
    pub fn with_external_rs256_idp(issuer: impl Into<String>, sunset_unix: i64) -> Self {
        let mut profile = Self::transitional();
        let issuer = issuer.into();
        if !issuer.trim().is_empty() {
            profile.external_rs256_idp_allowlist.push(issuer);
        }
        profile.external_rs256_sunset_unix = sunset_unix;
        profile
    }

    /// Aplica a política de transição e rejeição fail-closed para `(alg, issuer, now_unix)`.
    pub fn enforce_algorithm(
        &self,
        alg: TokenAlg,
        issuer: Option<&str>,
        now_unix: i64,
    ) -> Result<(), PqcAuthError> {
        match alg {
            TokenAlg::ML_DSA_65 | TokenAlg::HYBRID_ED25519_ML_DSA_65 => Ok(()),
            TokenAlg::ED25519_LEGACY_PRE_2028 => {
                if self.pqc_strict {
                    return Err(PqcAuthError::LegacyAlgorithmRejected {
                        alg,
                        reason: "pqc_strict ativo exige ML_DSA_65 ou HYBRID_ED25519_ML_DSA_65"
                            .to_string(),
                    });
                }
                if now_unix >= self.legacy_ed25519_sunset_unix {
                    return Err(PqcAuthError::TransitionalWindowExpired {
                        alg,
                        now_unix,
                        sunset_unix: self.legacy_ed25519_sunset_unix,
                    });
                }
                Ok(())
            }
            TokenAlg::RS256_EXTERNAL_IDP_TRANSITIONAL => {
                if self.pqc_strict {
                    return Err(PqcAuthError::LegacyAlgorithmRejected {
                        alg,
                        reason: "pqc_strict ativo bloqueia RS256 legado".to_string(),
                    });
                }
                if now_unix >= self.external_rs256_sunset_unix {
                    return Err(PqcAuthError::TransitionalWindowExpired {
                        alg,
                        now_unix,
                        sunset_unix: self.external_rs256_sunset_unix,
                    });
                }
                let issuer_str = issuer.map(str::trim).unwrap_or("");
                if issuer_str.is_empty()
                    || !self
                        .external_rs256_idp_allowlist
                        .iter()
                        .any(|allowed| allowed == issuer_str)
                {
                    return Err(PqcAuthError::ExternalIdpNotAllowlisted {
                        issuer: issuer_str.to_string(),
                    });
                }
                Ok(())
            }
        }
    }
}

/// Valida que o contexto FIPS 204 não é vazio e respeita o limite máximo de 255 bytes.
pub fn validate_fips204_context(ctx: &[u8]) -> Result<(), PqcAuthError> {
    if ctx.is_empty() {
        return Err(PqcAuthError::EmptyFips204Context);
    }
    if ctx.len() > MAX_FIPS204_CONTEXT_LEN {
        return Err(PqcAuthError::ContextTooLong {
            max: MAX_FIPS204_CONTEXT_LEN,
            actual: ctx.len(),
        });
    }
    Ok(())
}

/// Gera deterministicamente um par de chaves ML-DSA-65 `(pk_bytes, sk_bytes)` a partir de
/// uma semente de 32 bytes via `arkhe-pqc-core` (uso em testes e vetores reprodutíveis).
pub fn keygen_ml_dsa_65_from_seed(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let (pk, sk) = pqc_keygen_ml_dsa_65_from_seed(seed);
    (pk.to_bytes().to_vec(), sk.to_bytes().to_vec())
}

/// Assina `message` com ML-DSA-65 (FIPS 204) via `arkhe-pqc-core`, rejeitando contexto vazio.
pub fn sign_ml_dsa_65(
    sk_bytes: &[u8],
    message: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, PqcAuthError> {
    validate_fips204_context(ctx)?;
    if sk_bytes.len() != ML_DSA_65_SK_LEN {
        return Err(PqcAuthError::InvalidKeyLength {
            expected: ML_DSA_65_SK_LEN,
            actual: sk_bytes.len(),
        });
    }
    let sk = MlDsa65PrivateKey::from_bytes(sk_bytes)
        .map_err(|e| PqcAuthError::InvalidCryptoMaterial(e.to_string()))?;
    let sig = sk
        .sign_deterministic(message, ctx)
        .map_err(|e| PqcAuthError::InvalidCryptoMaterial(e.to_string()))?;
    Ok(sig.to_vec())
}

/// Verifica uma assinatura ML-DSA-65 (FIPS 204) via `arkhe-pqc-core`, rejeitando contexto vazio.
pub fn verify_ml_dsa_65(
    pk_bytes: &[u8],
    message: &[u8],
    sig_bytes: &[u8],
    ctx: &[u8],
) -> Result<(), PqcAuthError> {
    validate_fips204_context(ctx)?;
    if pk_bytes.len() != ML_DSA_65_PK_LEN {
        return Err(PqcAuthError::InvalidKeyLength {
            expected: ML_DSA_65_PK_LEN,
            actual: pk_bytes.len(),
        });
    }
    if sig_bytes.len() != ML_DSA_65_SIG_LEN {
        return Err(PqcAuthError::InvalidSignatureLength {
            expected: ML_DSA_65_SIG_LEN,
            actual: sig_bytes.len(),
        });
    }
    pqc_verify_ml_dsa_65(pk_bytes, message, sig_bytes, ctx)
        .map_err(|_| PqcAuthError::MlDsa65VerificationFailed)
}

/// Assina `message` no perfil híbrido `Ed25519 || ML-DSA-65` (3373 bytes), rejeitando contexto vazio.
pub fn sign_hybrid_ed25519_ml_dsa_65(
    ed25519_seed: &[u8; 32],
    mldsa65_sk_bytes: &[u8],
    message: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, PqcAuthError> {
    validate_fips204_context(ctx)?;
    let ed_sk = SigningKey::from_bytes(ed25519_seed);
    let ed_sig = ed_sk.sign(message).to_bytes();
    let pqc_sig = sign_ml_dsa_65(mldsa65_sk_bytes, message, ctx)?;
    let mut out = Vec::with_capacity(HYBRID_ED25519_ML_DSA_65_SIG_LEN);
    out.extend_from_slice(&ed_sig);
    out.extend_from_slice(&pqc_sig);
    Ok(out)
}

/// Verifica uma assinatura híbrida `Ed25519 || ML-DSA-65` (3373 bytes).
/// Ambas as assinaturas (clássica e PQC) devem validar em modo fail-closed.
pub fn verify_hybrid_ed25519_ml_dsa_65(
    ed25519_pk: &[u8; 32],
    mldsa65_pk_bytes: &[u8],
    message: &[u8],
    hybrid_sig: &[u8],
    ctx: &[u8],
) -> Result<(), PqcAuthError> {
    validate_fips204_context(ctx)?;
    if hybrid_sig.len() != HYBRID_ED25519_ML_DSA_65_SIG_LEN {
        return Err(PqcAuthError::InvalidSignatureLength {
            expected: HYBRID_ED25519_ML_DSA_65_SIG_LEN,
            actual: hybrid_sig.len(),
        });
    }
    let ed_sig_bytes: [u8; ED25519_SIG_LEN] =
        hybrid_sig[..ED25519_SIG_LEN].try_into().map_err(|_| {
            PqcAuthError::InvalidSignatureLength {
                expected: HYBRID_ED25519_ML_DSA_65_SIG_LEN,
                actual: hybrid_sig.len(),
            }
        })?;
    let pqc_sig_bytes = &hybrid_sig[ED25519_SIG_LEN..];

    let vk = VerifyingKey::from_bytes(ed25519_pk)
        .map_err(|e| PqcAuthError::InvalidCryptoMaterial(e.to_string()))?;
    let ed_sig = Ed25519Signature::from_bytes(&ed_sig_bytes);
    vk.verify_strict(message, &ed_sig)
        .map_err(|_| PqcAuthError::Ed25519VerificationFailed)?;

    verify_ml_dsa_65(mldsa65_pk_bytes, message, pqc_sig_bytes, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_and_ml_dsa_65_sign_verify_and_reject_empty_context() {
        let ed_seed = [0x11u8; 32];
        let ed_pk = SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes();
        let (pqc_pk, pqc_sk) = keygen_ml_dsa_65_from_seed(&[0x22u8; 32]);
        let msg = b"arkhe-lote-4a-auth-message";

        // Contexto FIPS 204 vazio deve falhar fechado na assinatura e na verificação.
        assert_eq!(
            sign_ml_dsa_65(&pqc_sk, msg, b""),
            Err(PqcAuthError::EmptyFips204Context)
        );
        assert_eq!(
            sign_hybrid_ed25519_ml_dsa_65(&ed_seed, &pqc_sk, msg, b""),
            Err(PqcAuthError::EmptyFips204Context)
        );

        let pqc_sig = sign_ml_dsa_65(&pqc_sk, msg, FIPS204_CTX_AUTH_CLOUD_JWT_V1).unwrap();
        assert_eq!(pqc_sig.len(), MLDSA65_SIG_LEN);
        verify_ml_dsa_65(&pqc_pk, msg, &pqc_sig, FIPS204_CTX_AUTH_CLOUD_JWT_V1).unwrap();
        assert_eq!(
            verify_ml_dsa_65(&pqc_pk, msg, &pqc_sig, b""),
            Err(PqcAuthError::EmptyFips204Context)
        );
        assert_eq!(
            verify_ml_dsa_65(&pqc_pk, msg, &pqc_sig, FIPS204_CTX_AUTH_MD_TOKEN_V1),
            Err(PqcAuthError::MlDsa65VerificationFailed)
        );

        let hybrid_sig =
            sign_hybrid_ed25519_ml_dsa_65(&ed_seed, &pqc_sk, msg, FIPS204_CTX_AUTH_CLOUD_JWT_V1)
                .unwrap();
        assert_eq!(hybrid_sig.len(), HYBRID_ED25519_ML_DSA_65_SIG_LEN);
        verify_hybrid_ed25519_ml_dsa_65(
            &ed_pk,
            &pqc_pk,
            msg,
            &hybrid_sig,
            FIPS204_CTX_AUTH_CLOUD_JWT_V1,
        )
        .unwrap();

        // Adulterar metade Ed25519 -> rejeitado.
        let mut tampered_ed = hybrid_sig.clone();
        tampered_ed[0] ^= 0xff;
        assert_eq!(
            verify_hybrid_ed25519_ml_dsa_65(
                &ed_pk,
                &pqc_pk,
                msg,
                &tampered_ed,
                FIPS204_CTX_AUTH_CLOUD_JWT_V1,
            ),
            Err(PqcAuthError::Ed25519VerificationFailed)
        );

        // Adulterar metade ML-DSA-65 -> rejeitado.
        let mut tampered_pqc = hybrid_sig;
        tampered_pqc[ED25519_SIG_LEN] ^= 0xff;
        assert_eq!(
            verify_hybrid_ed25519_ml_dsa_65(
                &ed_pk,
                &pqc_pk,
                msg,
                &tampered_pqc,
                FIPS204_CTX_AUTH_CLOUD_JWT_V1,
            ),
            Err(PqcAuthError::MlDsa65VerificationFailed)
        );
    }

    #[test]
    fn profile_enforces_pqc_strict_and_external_rs256_allowlist_window() {
        let pre_2028 = PQC_STRICT_CUTOFF_UNIX - 3600;
        let post_2028 = PQC_STRICT_CUTOFF_UNIX;

        let strict = PqcAuthProfile::pqc_strict();
        assert!(strict
            .enforce_algorithm(TokenAlg::ML_DSA_65, None, post_2028)
            .is_ok());
        assert!(strict
            .enforce_algorithm(TokenAlg::HYBRID_ED25519_ML_DSA_65, None, post_2028)
            .is_ok());
        assert!(matches!(
            strict.enforce_algorithm(TokenAlg::ED25519_LEGACY_PRE_2028, None, pre_2028),
            Err(PqcAuthError::LegacyAlgorithmRejected { .. })
        ));
        assert!(matches!(
            strict.enforce_algorithm(
                TokenAlg::RS256_EXTERNAL_IDP_TRANSITIONAL,
                Some("https://keycloak.arkhe.internal/realms/prod"),
                pre_2028,
            ),
            Err(PqcAuthError::LegacyAlgorithmRejected { .. })
        ));

        let transitional = PqcAuthProfile::with_external_rs256_idp(
            "https://keycloak.arkhe.internal/realms/prod",
            PQC_STRICT_CUTOFF_UNIX,
        );
        assert!(transitional
            .enforce_algorithm(TokenAlg::ED25519_LEGACY_PRE_2028, None, pre_2028)
            .is_ok());
        assert!(matches!(
            transitional.enforce_algorithm(TokenAlg::ED25519_LEGACY_PRE_2028, None, post_2028),
            Err(PqcAuthError::TransitionalWindowExpired { .. })
        ));
        assert!(transitional
            .enforce_algorithm(
                TokenAlg::RS256_EXTERNAL_IDP_TRANSITIONAL,
                Some("https://keycloak.arkhe.internal/realms/prod"),
                pre_2028,
            )
            .is_ok());
        assert!(matches!(
            transitional.enforce_algorithm(
                TokenAlg::RS256_EXTERNAL_IDP_TRANSITIONAL,
                Some("https://evil-idp.example/realms/prod"),
                pre_2028,
            ),
            Err(PqcAuthError::ExternalIdpNotAllowlisted { .. })
        ));
        assert!(matches!(
            transitional.enforce_algorithm(
                TokenAlg::RS256_EXTERNAL_IDP_TRANSITIONAL,
                Some("https://keycloak.arkhe.internal/realms/prod"),
                post_2028,
            ),
            Err(PqcAuthError::TransitionalWindowExpired { .. })
        ));
    }
}
