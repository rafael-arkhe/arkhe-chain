//! Tokens offline de entitlement cripto-ágeis (`ML-DSA-65`, `Ed25519+ML-DSA-65` e
//! `Ed25519` legado pré-2028) para kits Arkhe. A verificação não requer rede.
use arkhe_core::{
    pqc_auth::{
        sign_hybrid_ed25519_ml_dsa_65, sign_ml_dsa_65 as pqc_sign_ml_dsa_65,
        verify_hybrid_ed25519_ml_dsa_65, verify_ml_dsa_65, PqcAuthProfile, TokenAlg,
        FIPS204_CTX_AUTH_ENTITLEMENT_V1, MLDSA65_PK_LEN, MLDSA65_SK_LEN,
    },
    Digest32,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "arkhe/entitlement/v1";
pub const MAX_TOKEN: usize = 8192;
/// Tolerated issuer clock lead over the verifier, in seconds.
pub const MAX_SKEW: u64 = 300;
pub const TIERS: [&str; 3] = ["personal", "team", "commercial"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entitlement {
    pub profile: String,
    pub product: String,
    pub tier: String,
    /// "prod" or "test" (checkout provider mode at issuance).
    pub mode: String,
    pub license_id: String,
    pub instance_id: String,
    pub issued_at: u64,
    pub expires_at: Option<u64>,
    /// Identificador hexadecimal de 32 bytes da chave do emissor (chave pública Ed25519
    /// para perfis Ed25519/híbrido ou digest BLAKE3 da chave pública ML-DSA-65).
    pub key_id: String,
}

/// Wire form: `payload` is the exact signed JSON text of an [`Entitlement`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    pub payload: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<TokenAlg>,
}

/// Chave confiável de emissor de entitlement para verificação cripto-ágil.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustedEntitlementKey {
    Ed25519([u8; 32]),
    MlDsa65(Vec<u8>),
    HybridEd25519MlDsa65 {
        ed25519: [u8; 32],
        ml_dsa_65: Vec<u8>,
    },
}

impl TrustedEntitlementKey {
    /// Calcula o `key_id` hexadecimal canônico (64 chars) vinculado à chave pública.
    pub fn key_id_hex(&self) -> String {
        match self {
            Self::Ed25519(pk) | Self::HybridEd25519MlDsa65 { ed25519: pk, .. } => hex::encode(pk),
            Self::MlDsa65(pk) => ml_dsa_65_key_id_hex(pk),
        }
    }
}

/// Calcula o `key_id` hexadecimal canônico (64 chars) de uma chave pública ML-DSA-65.
pub fn ml_dsa_65_key_id_hex(pk_bytes: &[u8]) -> String {
    hex::encode(Digest32::blake3(b"AKG:ENTITLEMENT-PK:MLDSA65:v1\0", pk_bytes).0)
}

pub fn digest(payload: &[u8]) -> Digest32 {
    Digest32::blake3(b"AKG:ENTITLEMENT:v1\0", payload)
}

pub fn well_formed(e: &Entitlement) -> bool {
    let id = |s: &str| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic());
    e.profile == PROFILE
        && id(&e.product)
        && TIERS.contains(&e.tier.as_str())
        && (e.mode == "prod" || e.mode == "test")
        && id(&e.license_id)
        && id(&e.instance_id)
        && e.expires_at.is_none_or(|x| x > e.issued_at)
        && e.key_id.len() == 64
        && crate::decode_strict_lower_hex(&e.key_id).is_ok()
}

/// Verifies `raw` against `trusted` Ed25519 issuer keys at unix time `now` (modo transicional pré-2028).
/// Test-mode tokens are accepted only when `allow_test` is set.
pub fn verify(
    raw: &[u8],
    trusted: &[[u8; 32]],
    now: u64,
    allow_test: bool,
) -> Result<Entitlement, &'static str> {
    let keys: Vec<TrustedEntitlementKey> = trusted
        .iter()
        .copied()
        .map(TrustedEntitlementKey::Ed25519)
        .collect();
    verify_with_profile(raw, &keys, &PqcAuthProfile::transitional(), now, allow_test)
}

/// Verifica `raw` contra chaves confiáveis cripto-ágeis sob [`PqcAuthProfile`] em modo fail-closed.
pub fn verify_with_profile(
    raw: &[u8],
    trusted: &[TrustedEntitlementKey],
    profile: &PqcAuthProfile,
    now: u64,
    allow_test: bool,
) -> Result<Entitlement, &'static str> {
    if raw.len() > MAX_TOKEN {
        return Err("entitlement token exceeds size limit");
    }
    let token: Token =
        crate::from_json_slice_strict(raw).map_err(|_| "malformed entitlement token")?;
    let e: Entitlement =
        crate::from_json_str_strict(&token.payload).map_err(|_| "malformed entitlement payload")?;
    if !well_formed(&e) {
        return Err("entitlement payload violates profile");
    }
    let alg = token.alg.unwrap_or(TokenAlg::ED25519_LEGACY_PRE_2028);
    let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);
    profile
        .enforce_algorithm(alg, None, now_i64)
        .map_err(|_| "entitlement algorithm rejected by pqc_strict policy")?;

    let sig_bytes = crate::decode_strict_lower_hex(&token.signature)
        .map_err(|_| "invalid entitlement signature encoding")?;
    let msg = digest(token.payload.as_bytes()).0;

    match alg {
        TokenAlg::ED25519_LEGACY_PRE_2028 => {
            let key: [u8; 32] = crate::decode_strict_lower_hex(&e.key_id)
                .ok()
                .and_then(|k| k.try_into().ok())
                .ok_or("invalid entitlement key id")?;
            let matched = trusted.iter().any(|k| match k {
                TrustedEntitlementKey::Ed25519(pk)
                | TrustedEntitlementKey::HybridEd25519MlDsa65 { ed25519: pk, .. } => *pk == key,
                TrustedEntitlementKey::MlDsa65(_) => false,
            });
            if !matched {
                return Err("entitlement issuer is not trusted");
            }
            let sig = Signature::from_slice(&sig_bytes)
                .map_err(|_| "invalid entitlement signature encoding")?;
            VerifyingKey::from_bytes(&key)
                .map_err(|_| "invalid entitlement issuer key")?
                .verify_strict(&msg, &sig)
                .map_err(|_| "entitlement signature rejected")?;
        }
        TokenAlg::HYBRID_ED25519_ML_DSA_65 => {
            let matched = trusted.iter().find_map(|k| match k {
                TrustedEntitlementKey::HybridEd25519MlDsa65 { ed25519, ml_dsa_65 }
                    if hex::encode(ed25519) == e.key_id =>
                {
                    Some((ed25519, ml_dsa_65.as_slice()))
                }
                _ => None,
            });
            let Some((ed_pk, pqc_pk)) = matched else {
                return Err("entitlement issuer is not trusted");
            };
            if pqc_pk.len() != MLDSA65_PK_LEN {
                return Err("invalid entitlement issuer key");
            }
            verify_hybrid_ed25519_ml_dsa_65(
                ed_pk,
                pqc_pk,
                &msg,
                &sig_bytes,
                FIPS204_CTX_AUTH_ENTITLEMENT_V1,
            )
            .map_err(|_| "entitlement signature rejected")?;
        }
        TokenAlg::ML_DSA_65 => {
            let matched = trusted.iter().find_map(|k| match k {
                TrustedEntitlementKey::MlDsa65(pk) if ml_dsa_65_key_id_hex(pk) == e.key_id => {
                    Some(pk.as_slice())
                }
                _ => None,
            });
            let Some(pqc_pk) = matched else {
                return Err("entitlement issuer is not trusted");
            };
            if pqc_pk.len() != MLDSA65_PK_LEN {
                return Err("invalid entitlement issuer key");
            }
            verify_ml_dsa_65(pqc_pk, &msg, &sig_bytes, FIPS204_CTX_AUTH_ENTITLEMENT_V1)
                .map_err(|_| "entitlement signature rejected")?;
        }
        TokenAlg::RS256_EXTERNAL_IDP_TRANSITIONAL => {
            return Err("entitlement algorithm rejected by pqc_strict policy");
        }
    }

    if e.mode == "test" && !allow_test {
        return Err("test-mode entitlement not accepted by this build");
    }
    if e.issued_at > now.saturating_add(MAX_SKEW) {
        return Err("entitlement issued in the future");
    }
    if e.expires_at.is_some_and(|x| x <= now) {
        return Err("entitlement expired");
    }
    Ok(e)
}

/// Issuer side: serializes and signs `e` with Ed25519 (legado pré-2028).
pub fn sign(e: &Entitlement, key: &ed25519_dalek::SigningKey) -> Result<Token, &'static str> {
    if !well_formed(e) || e.key_id != hex::encode(key.verifying_key().to_bytes()) {
        return Err("entitlement payload violates profile");
    }
    let payload = serde_json::to_string(e).map_err(|_| "entitlement serialization failed")?;
    use ed25519_dalek::Signer as _;
    let signature = hex::encode(key.sign(&digest(payload.as_bytes()).0).to_bytes());
    Ok(Token {
        payload,
        signature,
        alg: None,
    })
}

/// Emite um token de entitlement assinado no perfil híbrido `Ed25519+ML-DSA-65`.
pub fn sign_hybrid(
    e: &Entitlement,
    ed25519_key: &ed25519_dalek::SigningKey,
    mldsa65_sk: &[u8],
) -> Result<Token, &'static str> {
    if !well_formed(e)
        || e.key_id != hex::encode(ed25519_key.verifying_key().to_bytes())
        || mldsa65_sk.len() != MLDSA65_SK_LEN
    {
        return Err("entitlement payload violates profile");
    }
    let payload = serde_json::to_string(e).map_err(|_| "entitlement serialization failed")?;
    let sig = sign_hybrid_ed25519_ml_dsa_65(
        &ed25519_key.to_bytes(),
        mldsa65_sk,
        &digest(payload.as_bytes()).0,
        FIPS204_CTX_AUTH_ENTITLEMENT_V1,
    )
    .map_err(|_| "entitlement signing failed")?;
    Ok(Token {
        payload,
        signature: hex::encode(sig),
        alg: Some(TokenAlg::HYBRID_ED25519_ML_DSA_65),
    })
}

/// Emite um token de entitlement assinado em `ML-DSA-65` puro (FIPS 204).
pub fn sign_ml_dsa_65(
    e: &Entitlement,
    mldsa65_pk: &[u8],
    mldsa65_sk: &[u8],
) -> Result<Token, &'static str> {
    if !well_formed(e)
        || mldsa65_pk.len() != MLDSA65_PK_LEN
        || mldsa65_sk.len() != MLDSA65_SK_LEN
        || e.key_id != ml_dsa_65_key_id_hex(mldsa65_pk)
    {
        return Err("entitlement payload violates profile");
    }
    let payload = serde_json::to_string(e).map_err(|_| "entitlement serialization failed")?;
    let sig = pqc_sign_ml_dsa_65(
        mldsa65_sk,
        &digest(payload.as_bytes()).0,
        FIPS204_CTX_AUTH_ENTITLEMENT_V1,
    )
    .map_err(|_| "entitlement signing failed")?;
    Ok(Token {
        payload,
        signature: hex::encode(sig),
        alg: Some(TokenAlg::ML_DSA_65),
    })
}
