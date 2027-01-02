//! Perfil JWT cripto-ágil (`ML-DSA-65`, `Ed25519+ML-DSA-65` e `Ed25519` legado pré-2028)
//! com chaves provisionadas pelo chamador e vinculadas ao emissor.
use crate::Error;
use arkhe_core::{
    pqc_auth::{
        sign_hybrid_ed25519_ml_dsa_65, sign_ml_dsa_65, verify_hybrid_ed25519_ml_dsa_65,
        verify_ml_dsa_65, PqcAuthProfile, TokenAlg, FIPS204_CTX_AUTH_MD_TOKEN_V1, MLDSA65_PK_LEN,
        MLDSA65_SK_LEN,
    },
    Digest32,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};

pub const ID_JAG: &str = "oauth-id-jag+jwt";
pub const ACCESS: &str = "at+jwt";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub client_id: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
    pub auth_time: i64,
    pub email: String,
    pub email_verified: bool,
    #[serde(default)]
    pub scope: String,
    /// Service-local delegation identifier, bound to all derived tokens.
    #[serde(default)]
    pub registration_id: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    typ: String,
    kid: String,
}

/// Secrets are deliberately not Debug/Serialize. Signer custody belongs to the host.
pub struct Issuer {
    issuer: String,
    kid: String,
    key: SigningKey,
    alg: TokenAlg,
    ml_dsa_65_sk: Option<Vec<u8>>,
}
impl Issuer {
    pub fn new(issuer: String, kid: String, key: SigningKey) -> Self {
        Self {
            issuer,
            kid,
            key,
            alg: TokenAlg::ED25519_LEGACY_PRE_2028,
            ml_dsa_65_sk: None,
        }
    }

    /// Emissor híbrido `Ed25519+ML-DSA-65` (FIPS 204 via `arkhe-pqc-core`).
    pub fn new_hybrid(
        issuer: String,
        kid: String,
        key: SigningKey,
        ml_dsa_65_sk: Vec<u8>,
    ) -> Result<Self, Error> {
        if ml_dsa_65_sk.len() != MLDSA65_SK_LEN {
            return Err(Error::InvalidToken);
        }
        Ok(Self {
            issuer,
            kid,
            key,
            alg: TokenAlg::HYBRID_ED25519_ML_DSA_65,
            ml_dsa_65_sk: Some(ml_dsa_65_sk),
        })
    }

    /// Emissor pós-quântico puro `ML-DSA-65` (FIPS 204 via `arkhe-pqc-core`).
    pub fn new_ml_dsa_65(
        issuer: String,
        kid: String,
        ml_dsa_65_sk: Vec<u8>,
    ) -> Result<Self, Error> {
        if ml_dsa_65_sk.len() != MLDSA65_SK_LEN {
            return Err(Error::InvalidToken);
        }
        Ok(Self {
            issuer,
            kid,
            key: SigningKey::from_bytes(&[0u8; 32]),
            alg: TokenAlg::ML_DSA_65,
            ml_dsa_65_sk: Some(ml_dsa_65_sk),
        })
    }

    pub fn alg(&self) -> TokenAlg {
        self.alg
    }

    pub fn public_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }
    pub fn sign(&self, claims: &Claims, typ: &str) -> Result<String, Error> {
        if claims.iss != self.issuer || ![ID_JAG, ACCESS].contains(&typ) {
            return Err(Error::Untrusted);
        }
        let header = Header {
            alg: self.alg.jws_alg().into(),
            typ: typ.into(),
            kid: self.kid.clone(),
        };
        let h = B64.encode(serde_json::to_vec(&header).map_err(|_| Error::InvalidToken)?);
        let c = B64.encode(serde_json::to_vec(claims).map_err(|_| Error::InvalidToken)?);
        let input = format!("{h}.{c}");
        let sig_bytes = match self.alg {
            TokenAlg::ED25519_LEGACY_PRE_2028 => {
                self.key.sign(input.as_bytes()).to_bytes().to_vec()
            }
            TokenAlg::HYBRID_ED25519_ML_DSA_65 => {
                let sk = self.ml_dsa_65_sk.as_deref().ok_or(Error::InvalidToken)?;
                sign_hybrid_ed25519_ml_dsa_65(
                    &self.key.to_bytes(),
                    sk,
                    input.as_bytes(),
                    FIPS204_CTX_AUTH_MD_TOKEN_V1,
                )
                .map_err(|_| Error::InvalidToken)?
            }
            TokenAlg::ML_DSA_65 => {
                let sk = self.ml_dsa_65_sk.as_deref().ok_or(Error::InvalidToken)?;
                sign_ml_dsa_65(sk, input.as_bytes(), FIPS204_CTX_AUTH_MD_TOKEN_V1)
                    .map_err(|_| Error::InvalidToken)?
            }
            TokenAlg::RS256_EXTERNAL_IDP_TRANSITIONAL => return Err(Error::Untrusted),
        };
        Ok(format!("{input}.{}", B64.encode(sig_bytes)))
    }
}

pub struct Trust {
    pub issuer: String,
    pub kid: String,
    pub key: VerifyingKey,
    pub audience: String,
    pub client_id: String,
    pub max_lifetime: i64,
    pub max_auth_age: i64,
}

/// Âncora de confiança cripto-ágil com suporte a `ML-DSA-65`, híbrido `Ed25519+ML-DSA-65`
/// e política [`PqcAuthProfile`].
pub struct PqcTrust {
    pub issuer: String,
    pub kid: String,
    pub ed25519_key: Option<VerifyingKey>,
    pub ml_dsa_65_public_key: Option<Vec<u8>>,
    pub audience: String,
    pub client_id: String,
    pub max_lifetime: i64,
    pub max_auth_age: i64,
    pub profile: PqcAuthProfile,
}

impl PqcTrust {
    pub fn from_legacy(trust: &Trust, profile: PqcAuthProfile) -> Self {
        Self {
            issuer: trust.issuer.clone(),
            kid: trust.kid.clone(),
            ed25519_key: Some(trust.key),
            ml_dsa_65_public_key: None,
            audience: trust.audience.clone(),
            client_id: trust.client_id.clone(),
            max_lifetime: trust.max_lifetime,
            max_auth_age: trust.max_auth_age,
            profile,
        }
    }
}

/// Process-local reference state. A multi-process host must supply durable atomic state.
#[derive(Default)]
pub struct TokenState {
    seen: HashSet<(String, String)>,
    revoked_tokens: HashSet<Digest32>,
    revoked_registrations: HashSet<(String, String)>,
}
impl TokenState {
    pub fn revoke_token(&mut self, token: &str) {
        self.revoked_tokens.insert(token_digest(token));
    }
    /// Invoke only after authenticated administration or verified provider event delivery.
    pub fn revoke_registration(&mut self, issuer: &str, registration: &str) {
        self.revoked_registrations
            .insert((issuer.into(), registration.into()));
    }
}

/// Constructible only by successful signature/claims verification. Never serializes bearer data.
pub struct VerifiedToken {
    claims: Claims,
    digest: Digest32,
    typ: String,
}
impl VerifiedToken {
    pub fn claims(&self) -> &Claims {
        &self.claims
    }
    pub fn digest(&self) -> Digest32 {
        self.digest
    }
    pub fn is_access(&self) -> bool {
        self.typ == ACCESS
    }
}
pub fn token_digest(token: &str) -> Digest32 {
    Digest32::blake3(b"AKG:AUTH:TOKEN:v1\0", token.as_bytes())
}

/// Rejeita chaves JSON duplicadas (literais, por escape Unicode ou colisão NFC) e bytes residuais (RFC 7515 §4 / F0.1).
fn parse_strict_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    arkhe_core::canonical::from_strict_json_slice(bytes).map_err(|_| Error::InvalidToken)
}

pub fn verify(
    token: &str,
    typ: &str,
    trust: &Trust,
    now: i64,
    required_scopes: &[&str],
    state: &mut TokenState,
) -> Result<VerifiedToken, Error> {
    let pqc_trust = PqcTrust::from_legacy(trust, PqcAuthProfile::transitional());
    verify_with_profile(token, typ, &pqc_trust, now, required_scopes, state)
}

/// Verifica token `auth-md` sob [`PqcTrust`] e [`PqcAuthProfile`], aceitando
/// `HYBRID_ED25519_ML_DSA_65` / `ML_DSA_65` e rejeitando `EdDSA` isolado sob `pqc_strict`.
pub fn verify_with_profile(
    token: &str,
    typ: &str,
    trust: &PqcTrust,
    now: i64,
    required_scopes: &[&str],
    state: &mut TokenState,
) -> Result<VerifiedToken, Error> {
    if token.len() > 16384 || ![ID_JAG, ACCESS].contains(&typ) {
        return Err(Error::InvalidToken);
    }
    let parts: Vec<_> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(Error::InvalidToken);
    }
    let decode = |s: &str| B64.decode(s).map_err(|_| Error::InvalidToken);
    let header: Header = parse_strict_json(&decode(parts[0])?)?;
    if header.typ != typ || header.kid != trust.kid {
        return Err(Error::Untrusted);
    }
    let alg = TokenAlg::from_jws_alg(&header.alg).map_err(|_| Error::Untrusted)?;
    trust
        .profile
        .enforce_algorithm(alg, Some(&trust.issuer), now)
        .map_err(|_| Error::Untrusted)?;

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = decode(parts[2])?;
    match alg {
        TokenAlg::ED25519_LEGACY_PRE_2028 => {
            let vk = trust.ed25519_key.ok_or(Error::Untrusted)?;
            let sig = Signature::from_slice(&sig_bytes).map_err(|_| Error::InvalidToken)?;
            vk.verify_strict(signing_input.as_bytes(), &sig)
                .map_err(|_| Error::InvalidToken)?;
        }
        TokenAlg::HYBRID_ED25519_ML_DSA_65 => {
            let vk = trust.ed25519_key.ok_or(Error::Untrusted)?;
            let pqc_pk = trust
                .ml_dsa_65_public_key
                .as_deref()
                .filter(|k| k.len() == MLDSA65_PK_LEN)
                .ok_or(Error::Untrusted)?;
            verify_hybrid_ed25519_ml_dsa_65(
                &vk.to_bytes(),
                pqc_pk,
                signing_input.as_bytes(),
                &sig_bytes,
                FIPS204_CTX_AUTH_MD_TOKEN_V1,
            )
            .map_err(|_| Error::InvalidToken)?;
        }
        TokenAlg::ML_DSA_65 => {
            let pqc_pk = trust
                .ml_dsa_65_public_key
                .as_deref()
                .filter(|k| k.len() == MLDSA65_PK_LEN)
                .ok_or(Error::Untrusted)?;
            verify_ml_dsa_65(
                pqc_pk,
                signing_input.as_bytes(),
                &sig_bytes,
                FIPS204_CTX_AUTH_MD_TOKEN_V1,
            )
            .map_err(|_| Error::InvalidToken)?;
        }
        TokenAlg::RS256_EXTERNAL_IDP_TRANSITIONAL => return Err(Error::Untrusted),
    }

    let claims: Claims = parse_strict_json(&decode(parts[1])?)?;
    if claims.iss != trust.issuer
        || claims.aud != trust.audience
        || claims.client_id != trust.client_id
    {
        return Err(Error::Untrusted);
    }
    if now < 0
        || claims.iat < 0
        || claims.auth_time < 0
        || claims.iat > now
        || claims.exp <= now
        || claims.exp <= claims.iat
        || trust.max_lifetime <= 0
        || claims.exp - claims.iat > trust.max_lifetime
        || claims.auth_time > now
        || trust.max_auth_age <= 0
        || now - claims.auth_time > trust.max_auth_age
    {
        return Err(Error::Expired);
    }
    if claims.sub.is_empty()
        || claims.jti.is_empty()
        || (typ == ACCESS && claims.registration_id.is_empty())
        || !claims.email_verified
        || !claims.email.contains('@')
    {
        return Err(Error::InvalidToken);
    }
    let scopes: BTreeSet<_> = claims.scope.split_ascii_whitespace().collect();
    if required_scopes.iter().any(|s| !scopes.contains(s)) {
        return Err(Error::Scope);
    }
    let digest = token_digest(token);
    if state.revoked_tokens.contains(&digest)
        || state
            .revoked_registrations
            .contains(&(claims.iss.clone(), claims.registration_id.clone()))
    {
        return Err(Error::Revoked);
    }
    Ok(VerifiedToken {
        claims,
        digest,
        typ: typ.into(),
    })
}

/// Only provider registration consumes the ID-JAG. Service assertions may be re-exchanged.
pub fn verify_registration(
    token: &str,
    trust: &Trust,
    now: i64,
    state: &mut TokenState,
) -> Result<VerifiedToken, Error> {
    let pqc_trust = PqcTrust::from_legacy(trust, PqcAuthProfile::transitional());
    verify_registration_with_profile(token, &pqc_trust, now, state)
}

/// Verifica registro `ID_JAG` sob [`PqcTrust`] com consumo único de `(iss, jti)`.
pub fn verify_registration_with_profile(
    token: &str,
    trust: &PqcTrust,
    now: i64,
    state: &mut TokenState,
) -> Result<VerifiedToken, Error> {
    let verified = verify_with_profile(token, ID_JAG, trust, now, &[], state)?;
    if !state
        .seen
        .insert((verified.claims.iss.clone(), verified.claims.jti.clone()))
    {
        return Err(Error::Replay);
    }
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_duplicate_json_keys_at_any_depth() {
        assert!(
            parse_strict_json::<serde_json::Value>(br#"{"a":1,"b":{"c":2,"d":[1,{"e":3}]}}"#)
                .is_ok()
        );
        assert_eq!(
            parse_strict_json::<serde_json::Value>(br#"{"alg":"EdDSA","alg":"EdDSA"}"#),
            Err(Error::InvalidToken)
        );
        assert_eq!(
            parse_strict_json::<serde_json::Value>(br#"{"\u0061lg":"EdDSA","alg":"EdDSA"}"#),
            Err(Error::InvalidToken)
        );
        assert_eq!(
            parse_strict_json::<serde_json::Value>(br#"{"outer":{"k":1,"k":2}}"#),
            Err(Error::InvalidToken)
        );
        assert_eq!(
            parse_strict_json::<serde_json::Value>(br#"{"arr":[{"k":1,"k":2}]}"#),
            Err(Error::InvalidToken)
        );
    }

    #[test]
    fn accepts_hybrid_and_mldsa65_and_rejects_ed25519_under_pqc_strict() {
        let ed_sk = SigningKey::from_bytes(&[0x31u8; 32]);
        let (pqc_pk, pqc_sk) = arkhe_core::pqc_auth::keygen_ml_dsa_65_from_seed(&[0x32u8; 32]);
        let claims = Claims {
            iss: "https://auth-md.arkhe.cloud".into(),
            sub: "user-1".into(),
            aud: "arkhe-service".into(),
            client_id: "client-1".into(),
            jti: "jti-1".into(),
            iat: 1_830_297_700,
            exp: 1_830_298_000,
            auth_time: 1_830_297_700,
            email: "ops@arkhe.cloud".into(),
            email_verified: true,
            scope: "read write".into(),
            registration_id: "reg-1".into(),
        };
        let strict_trust = PqcTrust {
            issuer: claims.iss.clone(),
            kid: "kid-pqc-1".into(),
            ed25519_key: Some(ed_sk.verifying_key()),
            ml_dsa_65_public_key: Some(pqc_pk),
            audience: claims.aud.clone(),
            client_id: claims.client_id.clone(),
            max_lifetime: 600,
            max_auth_age: 600,
            profile: PqcAuthProfile::pqc_strict(),
        };
        let mut state = TokenState::default();

        let hybrid_issuer = Issuer::new_hybrid(
            claims.iss.clone(),
            "kid-pqc-1".into(),
            ed_sk.clone(),
            pqc_sk.clone(),
        )
        .unwrap();
        let hybrid_tok = hybrid_issuer.sign(&claims, ACCESS).unwrap();
        assert!(verify_with_profile(
            &hybrid_tok,
            ACCESS,
            &strict_trust,
            1_830_297_750,
            &["read"],
            &mut state
        )
        .is_ok());

        let mldsa_issuer =
            Issuer::new_ml_dsa_65(claims.iss.clone(), "kid-pqc-1".into(), pqc_sk).unwrap();
        let mldsa_tok = mldsa_issuer.sign(&claims, ACCESS).unwrap();
        assert!(verify_with_profile(
            &mldsa_tok,
            ACCESS,
            &strict_trust,
            1_830_297_750,
            &["write"],
            &mut state
        )
        .is_ok());

        // Ed25519 isolado deve falhar fechado sob pqc_strict.
        let legacy_issuer = Issuer::new(claims.iss.clone(), "kid-pqc-1".into(), ed_sk);
        let legacy_tok = legacy_issuer.sign(&claims, ACCESS).unwrap();
        assert_eq!(
            verify_with_profile(
                &legacy_tok,
                ACCESS,
                &strict_trust,
                1_830_297_750,
                &["read"],
                &mut state
            )
            .err(),
            Some(Error::Untrusted)
        );
    }
}
