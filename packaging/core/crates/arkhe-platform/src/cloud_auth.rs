//! Multi-tenant cloud IAM, OIDC/SSO EdDSA JWT verification, distributed token
//! revocation, KMS/HSM operator key custody with rotation, and per-tenant
//! token-bucket rate limiting.
//!
//! Guardrail: KMS/HSM key rings manage **operator** platform keys (caller auth
//! signing and verification). Customer receipt signing private keys are NEVER
//! stored or handled here; customers own their `trust.json` trust roots.

use crate::{valid_id, valid_key, CallerAuthKey, CallerToken};
use arkhe_core::pqc_auth::{
    sign_hybrid_ed25519_ml_dsa_65, sign_ml_dsa_65, verify_hybrid_ed25519_ml_dsa_65,
    verify_ml_dsa_65, PqcAuthProfile, TokenAlg, FIPS204_CTX_AUTH_CLOUD_JWT_V1, MLDSA65_PK_LEN,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};

pub const KMS_KEYRING_SCHEMA: &str = "arkhe-kms-keyring/v1";
pub const OIDC_CONFIG_SCHEMA: &str = "arkhe-oidc-config/v1";

/// Lifecycle status of a KMS/HSM-managed operator key version.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KmsKeyStatus {
    /// Used to sign new tokens and verify existing tokens.
    Active,
    /// Accepted for verification during zero-downtime rotation grace window.
    VerifyOnly,
    /// Rejected for both signing and verification.
    Retired,
}

/// One versioned operator public key backed by a cloud KMS/HSM key ARN.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KmsKeyVersion {
    pub kid: String,
    pub kms_key_arn: String,
    pub public_key_hex: String,
    pub status: KmsKeyStatus,
    pub created_at: i64,
    pub rotates_at: i64,
    pub expires_at: i64,
}

/// Operator-only KMS/HSM key ring supporting zero-downtime key rotation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KmsKeyRing {
    pub schema: String,
    /// Explicitly records that customer signing private keys are out of scope.
    pub custody_scope: String,
    pub keys: Vec<KmsKeyVersion>,
}

impl KmsKeyRing {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let ring: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        ring.validate()?;
        Ok(ring)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != KMS_KEYRING_SCHEMA {
            anyhow::bail!("kms keyring schema is not {KMS_KEYRING_SCHEMA}");
        }
        if self.custody_scope != "operator-auth-only" {
            anyhow::bail!("kms keyring custody_scope must be 'operator-auth-only'");
        }
        if self.keys.is_empty() {
            anyhow::bail!("kms keyring must contain at least one key version");
        }
        let mut active_count = 0usize;
        let mut seen_kids = BTreeMap::new();
        for key in &self.keys {
            if !valid_key(&key.kid) || key.kms_key_arn.trim().is_empty() {
                anyhow::bail!("kms key kid or kms_key_arn is invalid");
            }
            if seen_kids.insert(key.kid.clone(), ()).is_some() {
                anyhow::bail!("duplicate kms key id {}", key.kid);
            }
            if key.expires_at <= key.created_at || key.rotates_at <= key.created_at {
                anyhow::bail!("kms key {} timestamps are invalid", key.kid);
            }
            parse_ed25519_pub(&key.public_key_hex)?;
            if key.status == KmsKeyStatus::Active {
                active_count += 1;
            }
        }
        if active_count != 1 {
            anyhow::bail!("kms keyring must have exactly one active key version");
        }
        Ok(())
    }

    /// Return the single active key version used to sign new tokens.
    pub fn active_key(&self) -> anyhow::Result<&KmsKeyVersion> {
        let mut active = self
            .keys
            .iter()
            .filter(|k| k.status == KmsKeyStatus::Active);
        let key = active
            .next()
            .ok_or_else(|| anyhow::anyhow!("kms keyring has no active key version"))?;
        if active.next().is_some() {
            anyhow::bail!("kms keyring has multiple active key versions");
        }
        Ok(key)
    }

    /// Return all key versions currently valid for verification at `now_unix`.
    pub fn verification_keys(&self, now_unix: i64) -> Vec<&KmsKeyVersion> {
        self.keys
            .iter()
            .filter(|k| {
                matches!(k.status, KmsKeyStatus::Active | KmsKeyStatus::VerifyOnly)
                    && now_unix >= k.created_at
                    && now_unix < k.expires_at
            })
            .collect()
    }

    /// Returns true if the active key has reached or passed `rotates_at`.
    pub fn needs_rotation(&self, now_unix: i64) -> bool {
        self.keys
            .iter()
            .find(|k| k.status == KmsKeyStatus::Active)
            .is_some_and(|k| now_unix >= k.rotates_at)
    }

    /// Verify an operator-signed [`CallerToken`] against any non-retired,
    /// non-expired key version in the ring.
    pub fn verify_caller_token(
        &self,
        token: &CallerToken,
        now_unix: i64,
    ) -> anyhow::Result<String> {
        for key in self.verification_keys(now_unix) {
            let auth_key = CallerAuthKey {
                schema: crate::CALLER_AUTH_KEY_SCHEMA.to_string(),
                public_key_hex: key.public_key_hex.clone(),
            };
            if crate::verify_caller_token(token, &auth_key, now_unix).is_ok() {
                return Ok(key.kid.clone());
            }
        }
        anyhow::bail!("caller token did not verify against any active or grace-period KMS key")
    }
}

/// Ed25519 JWK entry for OIDC/SSO JWT verification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JwkEd25519 {
    pub kid: String,
    pub public_key_hex: String,
    #[serde(default = "default_true")]
    pub active: bool,
}

fn default_true() -> bool {
    true
}

/// OIDC/SSO verifier configuration for multi-tenant cloud JWTs (EdDSA / Ed25519).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    pub schema: String,
    pub issuer: String,
    pub audience: String,
    #[serde(default)]
    pub clock_skew_seconds: i64,
    pub jwks: Vec<JwkEd25519>,
}

impl OidcConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let cfg: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != OIDC_CONFIG_SCHEMA {
            anyhow::bail!("oidc config schema is not {OIDC_CONFIG_SCHEMA}");
        }
        if self.issuer.trim().is_empty() || self.audience.trim().is_empty() {
            anyhow::bail!("oidc issuer and audience must be non-empty");
        }
        if self.clock_skew_seconds < 0 || self.clock_skew_seconds > 300 {
            anyhow::bail!("oidc clock_skew_seconds must be 0..=300");
        }
        if self.jwks.is_empty() {
            anyhow::bail!("oidc config must contain at least one JWK");
        }
        for jwk in &self.jwks {
            if !valid_key(&jwk.kid) {
                anyhow::bail!("invalid jwk kid");
            }
            parse_ed25519_pub(&jwk.public_key_hex)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct JwtHeader {
    alg: String,
    typ: String,
    kid: String,
}

/// Verified OIDC/SSO JWT claims bound to a tenant and metering seat.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OidcClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub jti: String,
    pub iat: i64,
    #[serde(default)]
    pub nbf: Option<i64>,
    pub exp: i64,
    pub tenant: String,
    pub seat: String,
    #[serde(default)]
    pub roles: Vec<String>,
}

/// Entrada JWK cripto-ágil para verificação de JWTs OIDC/SSO (Ed25519 legado, híbrido ou ML-DSA-65).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PqcJwk {
    pub kid: String,
    pub alg: TokenAlg,
    #[serde(default)]
    pub ed25519_public_key_hex: Option<String>,
    #[serde(default)]
    pub ml_dsa_65_public_key_hex: Option<String>,
    #[serde(default = "default_true")]
    pub active: bool,
}

/// Configuração OIDC/SSO cripto-ágil com política explícita [`PqcAuthProfile`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PqcOidcConfig {
    pub schema: String,
    pub issuer: String,
    pub audience: String,
    #[serde(default)]
    pub clock_skew_seconds: i64,
    #[serde(default)]
    pub profile: PqcAuthProfile,
    pub jwks: Vec<PqcJwk>,
}

impl PqcOidcConfig {
    /// Converte uma [`OidcConfig`] legada (Ed25519) para [`PqcOidcConfig`] sob o `profile` informado.
    pub fn from_legacy(config: &OidcConfig, profile: PqcAuthProfile) -> Self {
        Self {
            schema: config.schema.clone(),
            issuer: config.issuer.clone(),
            audience: config.audience.clone(),
            clock_skew_seconds: config.clock_skew_seconds,
            profile,
            jwks: config
                .jwks
                .iter()
                .map(|j| PqcJwk {
                    kid: j.kid.clone(),
                    alg: TokenAlg::ED25519_LEGACY_PRE_2028,
                    ed25519_public_key_hex: Some(j.public_key_hex.clone()),
                    ml_dsa_65_public_key_hex: None,
                    active: j.active,
                })
                .collect(),
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != OIDC_CONFIG_SCHEMA {
            anyhow::bail!("oidc config schema is not {OIDC_CONFIG_SCHEMA}");
        }
        if self.issuer.trim().is_empty() || self.audience.trim().is_empty() {
            anyhow::bail!("oidc issuer and audience must be non-empty");
        }
        if self.clock_skew_seconds < 0 || self.clock_skew_seconds > 300 {
            anyhow::bail!("oidc clock_skew_seconds must be 0..=300");
        }
        if self.jwks.is_empty() {
            anyhow::bail!("oidc config must contain at least one JWK");
        }
        for jwk in &self.jwks {
            if !valid_key(&jwk.kid) {
                anyhow::bail!("invalid jwk kid");
            }
            match jwk.alg {
                TokenAlg::ED25519_LEGACY_PRE_2028 => {
                    let pk = jwk
                        .ed25519_public_key_hex
                        .as_deref()
                        .ok_or_else(|| anyhow::anyhow!("ed25519_public_key_hex ausente"))?;
                    parse_ed25519_pub(pk)?;
                }
                TokenAlg::ML_DSA_65 => {
                    let pk = jwk
                        .ml_dsa_65_public_key_hex
                        .as_deref()
                        .ok_or_else(|| anyhow::anyhow!("ml_dsa_65_public_key_hex ausente"))?;
                    parse_mldsa65_pub(pk)?;
                }
                TokenAlg::HYBRID_ED25519_ML_DSA_65 => {
                    let ed_pk = jwk
                        .ed25519_public_key_hex
                        .as_deref()
                        .ok_or_else(|| anyhow::anyhow!("ed25519_public_key_hex ausente"))?;
                    let pqc_pk = jwk
                        .ml_dsa_65_public_key_hex
                        .as_deref()
                        .ok_or_else(|| anyhow::anyhow!("ml_dsa_65_public_key_hex ausente"))?;
                    parse_ed25519_pub(ed_pk)?;
                    parse_mldsa65_pub(pqc_pk)?;
                }
                TokenAlg::RS256_EXTERNAL_IDP_TRANSITIONAL => {
                    anyhow::bail!("RS256 não é suportado em PqcOidcConfig interno");
                }
            }
        }
        Ok(())
    }
}

/// Sign an EdDSA (Ed25519) OIDC JWT for testing or operator issuance (legado pré-2028).
pub fn sign_oidc_jwt(kid: &str, claims: &OidcClaims, seed: [u8; 32]) -> anyhow::Result<String> {
    if !valid_key(kid)
        || !valid_id(&claims.tenant)
        || !valid_id(&claims.seat)
        || !valid_key(&claims.jti)
    {
        anyhow::bail!("oidc jwt fields out of range");
    }
    let header = JwtHeader {
        alg: TokenAlg::ED25519_LEGACY_PRE_2028.jws_alg().to_string(),
        typ: "JWT".to_string(),
        kid: kid.to_string(),
    };
    let h_b64 = b64url_encode(&serde_json::to_vec(&header)?);
    let p_b64 = b64url_encode(&serde_json::to_vec(claims)?);
    let signing_input = format!("{h_b64}.{p_b64}");
    let key = SigningKey::from_bytes(&seed);
    let sig = key.sign(signing_input.as_bytes());
    let s_b64 = b64url_encode(&sig.to_bytes());
    Ok(format!("{signing_input}.{s_b64}"))
}

/// Assina um JWT OIDC no perfil híbrido `Ed25519+ML-DSA-65` sob [`FIPS204_CTX_AUTH_CLOUD_JWT_V1`].
pub fn sign_oidc_jwt_hybrid(
    kid: &str,
    claims: &OidcClaims,
    ed25519_seed: [u8; 32],
    mldsa65_sk: &[u8],
) -> anyhow::Result<String> {
    if !valid_key(kid)
        || !valid_id(&claims.tenant)
        || !valid_id(&claims.seat)
        || !valid_key(&claims.jti)
    {
        anyhow::bail!("oidc jwt fields out of range");
    }
    let header = JwtHeader {
        alg: TokenAlg::HYBRID_ED25519_ML_DSA_65.jws_alg().to_string(),
        typ: "JWT".to_string(),
        kid: kid.to_string(),
    };
    let h_b64 = b64url_encode(&serde_json::to_vec(&header)?);
    let p_b64 = b64url_encode(&serde_json::to_vec(claims)?);
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = sign_hybrid_ed25519_ml_dsa_65(
        &ed25519_seed,
        mldsa65_sk,
        signing_input.as_bytes(),
        FIPS204_CTX_AUTH_CLOUD_JWT_V1,
    )
    .map_err(|e| anyhow::anyhow!("falha ao assinar JWT híbrido: {e}"))?;
    let s_b64 = b64url_encode(&sig);
    Ok(format!("{signing_input}.{s_b64}"))
}

/// Assina um JWT OIDC em `ML-DSA-65` puro sob [`FIPS204_CTX_AUTH_CLOUD_JWT_V1`].
pub fn sign_oidc_jwt_ml_dsa_65(
    kid: &str,
    claims: &OidcClaims,
    mldsa65_sk: &[u8],
) -> anyhow::Result<String> {
    if !valid_key(kid)
        || !valid_id(&claims.tenant)
        || !valid_id(&claims.seat)
        || !valid_key(&claims.jti)
    {
        anyhow::bail!("oidc jwt fields out of range");
    }
    let header = JwtHeader {
        alg: TokenAlg::ML_DSA_65.jws_alg().to_string(),
        typ: "JWT".to_string(),
        kid: kid.to_string(),
    };
    let h_b64 = b64url_encode(&serde_json::to_vec(&header)?);
    let p_b64 = b64url_encode(&serde_json::to_vec(claims)?);
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = sign_ml_dsa_65(
        mldsa65_sk,
        signing_input.as_bytes(),
        FIPS204_CTX_AUTH_CLOUD_JWT_V1,
    )
    .map_err(|e| anyhow::anyhow!("falha ao assinar JWT ML-DSA-65: {e}"))?;
    let s_b64 = b64url_encode(&sig);
    Ok(format!("{signing_input}.{s_b64}"))
}

/// Verify an EdDSA (Ed25519) OIDC JWT against [`OidcConfig`] at `now_unix` (modo transicional pré-2028).
pub fn verify_oidc_jwt(
    jwt: &str,
    config: &OidcConfig,
    now_unix: i64,
) -> anyhow::Result<OidcClaims> {
    let pqc_cfg = PqcOidcConfig::from_legacy(config, PqcAuthProfile::transitional());
    verify_oidc_jwt_with_profile(jwt, &pqc_cfg, now_unix)
}

/// Verifica um JWT OIDC cripto-ágil (`ML-DSA-65`, `Ed25519+ML-DSA-65` ou `EdDSA` pré-2028)
/// contra [`PqcOidcConfig`] aplicando [`PqcAuthProfile`] em modo fail-closed.
pub fn verify_oidc_jwt_with_profile(
    jwt: &str,
    config: &PqcOidcConfig,
    now_unix: i64,
) -> anyhow::Result<OidcClaims> {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        anyhow::bail!("jwt must have three dot-separated segments");
    }
    let header_bytes = b64url_decode(parts[0])?;
    let payload_bytes = b64url_decode(parts[1])?;
    let sig_bytes = b64url_decode(parts[2])?;

    let header: JwtHeader = serde_json::from_slice(&header_bytes)?;
    if header.typ != "JWT" {
        anyhow::bail!("unsupported jwt alg or typ");
    }
    let alg = TokenAlg::from_jws_alg(&header.alg)
        .map_err(|_| anyhow::anyhow!("unsupported jwt alg or typ"))?;
    config
        .profile
        .enforce_algorithm(alg, Some(&config.issuer), now_unix)
        .map_err(|e| anyhow::anyhow!("política PQC rejeitou JWT: {e}"))?;

    let jwk = config
        .jwks
        .iter()
        .find(|j| j.kid == header.kid && j.active && j.alg == alg)
        .ok_or_else(|| anyhow::anyhow!("unknown or inactive jwk kid {}", header.kid))?;

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    match alg {
        TokenAlg::ED25519_LEGACY_PRE_2028 => {
            let pk_hex = jwk
                .ed25519_public_key_hex
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("jwk sem chave pública Ed25519"))?;
            let vk = parse_ed25519_pub(pk_hex)?;
            let sig = Signature::from_slice(&sig_bytes)
                .map_err(|_| anyhow::anyhow!("invalid jwt signature length"))?;
            vk.verify_strict(signing_input.as_bytes(), &sig)
                .map_err(|_| anyhow::anyhow!("jwt signature verification failed"))?;
        }
        TokenAlg::HYBRID_ED25519_ML_DSA_65 => {
            let ed_pk_hex = jwk
                .ed25519_public_key_hex
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("jwk híbrido sem chave pública Ed25519"))?;
            let pqc_pk_hex = jwk
                .ml_dsa_65_public_key_hex
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("jwk híbrido sem chave pública ML-DSA-65"))?;
            let ed_vk = parse_ed25519_pub(ed_pk_hex)?;
            let pqc_pk = parse_mldsa65_pub(pqc_pk_hex)?;
            verify_hybrid_ed25519_ml_dsa_65(
                &ed_vk.to_bytes(),
                &pqc_pk,
                signing_input.as_bytes(),
                &sig_bytes,
                FIPS204_CTX_AUTH_CLOUD_JWT_V1,
            )
            .map_err(|e| anyhow::anyhow!("jwt hybrid signature verification failed: {e}"))?;
        }
        TokenAlg::ML_DSA_65 => {
            let pqc_pk_hex = jwk
                .ml_dsa_65_public_key_hex
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("jwk ML-DSA-65 sem chave pública"))?;
            let pqc_pk = parse_mldsa65_pub(pqc_pk_hex)?;
            verify_ml_dsa_65(
                &pqc_pk,
                signing_input.as_bytes(),
                &sig_bytes,
                FIPS204_CTX_AUTH_CLOUD_JWT_V1,
            )
            .map_err(|e| anyhow::anyhow!("jwt ML-DSA-65 signature verification failed: {e}"))?;
        }
        TokenAlg::RS256_EXTERNAL_IDP_TRANSITIONAL => {
            anyhow::bail!("RS256 não suportado em verify_oidc_jwt_with_profile");
        }
    }

    let claims: OidcClaims = serde_json::from_slice(&payload_bytes)?;
    if claims.iss != config.issuer || claims.aud != config.audience {
        anyhow::bail!("jwt issuer or audience mismatch");
    }
    if !valid_id(&claims.tenant)
        || !valid_id(&claims.seat)
        || !valid_key(&claims.jti)
        || claims.sub.is_empty()
    {
        anyhow::bail!("jwt claims out of range");
    }
    let skew = config.clock_skew_seconds;
    if now_unix - skew >= claims.exp {
        anyhow::bail!("jwt is expired");
    }
    if let Some(nbf) = claims.nbf {
        if now_unix + skew < nbf {
            anyhow::bail!("jwt is not yet valid");
        }
    }
    if now_unix + skew < claims.iat {
        anyhow::bail!("jwt issued in the future");
    }
    Ok(claims)
}

/// Future boxed usado pelas interfaces assíncronas de sincronização de revogações.
pub type RevocationBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Registro serializável de revogação de token (`jti` ou `nonce`) usado tanto
/// na hidratação em lote a partir do banco quanto em eventos `LISTEN/NOTIFY`.
///
/// `expires_at == 0` representa uma revogação permanente de operador.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevocationEntry {
    pub tenant_id: String,
    pub token_id: String,
    pub expires_at: i64,
    #[serde(default)]
    pub is_global: bool,
}

/// Contrato de persistência e hidratação distribuída de tokens revogados.
pub trait RevocationSyncBackend: Send + Sync {
    /// Carrega todas as revogações ativas (não expiradas e permanentes).
    fn load_active_revocations(
        &self,
    ) -> RevocationBoxFuture<'_, anyhow::Result<Vec<RevocationEntry>>>;

    /// Persiste uma revogação de forma durável e notifica réplicas irmãs.
    fn persist_revocation<'a>(
        &'a self,
        entry: &'a RevocationEntry,
    ) -> RevocationBoxFuture<'a, anyhow::Result<()>>;
}

#[derive(Debug, Default)]
struct RevocationEntries {
    global: HashMap<String, i64>,
    by_tenant: HashMap<String, HashMap<String, i64>>,
}

/// Distributed-sync token revocation list keyed by optional tenant scope and
/// token identifier (`jti` or `nonce`).
///
/// Global entries created via [`Self::revoke`] apply across all tenants
/// (reserved for verified operators). Tenant-scoped entries created via
/// [`Self::revoke_for_tenant`] match only requests belonging to that tenant.
#[derive(Debug, Default)]
pub struct RevocationList {
    entries: RwLock<RevocationEntries>,
}

impl RevocationList {
    pub fn new() -> Self {
        Self::default()
    }

    fn read_entries(&self) -> RwLockReadGuard<'_, RevocationEntries> {
        self.entries.read().unwrap_or_else(|err| err.into_inner())
    }

    fn write_entries(&self) -> RwLockWriteGuard<'_, RevocationEntries> {
        self.entries.write().unwrap_or_else(|err| err.into_inner())
    }

    fn is_entry_active(expires_at: i64, now_unix: i64) -> bool {
        expires_at == 0 || now_unix < expires_at
    }

    fn validate_entry(entry: &RevocationEntry) -> anyhow::Result<()> {
        if !valid_key(&entry.token_id) {
            anyhow::bail!("invalid revocation token id");
        }
        if !entry.is_global && !valid_key(&entry.tenant_id) {
            anyhow::bail!("invalid revocation tenant id");
        }
        if entry.expires_at < 0 {
            anyhow::bail!("invalid revocation expires_at");
        }
        Ok(())
    }

    fn insert_entry_locked(
        guard: &mut RevocationEntries,
        entry: &RevocationEntry,
        now_unix: i64,
    ) -> bool {
        if !Self::is_entry_active(entry.expires_at, now_unix) {
            return false;
        }
        if entry.is_global {
            guard
                .global
                .insert(entry.token_id.clone(), entry.expires_at);
        } else {
            guard
                .by_tenant
                .entry(entry.tenant_id.clone())
                .or_default()
                .insert(entry.token_id.clone(), entry.expires_at);
        }
        true
    }

    /// Revoke a token identifier (`jti` or `nonce`) globally across all tenants
    /// until `expires_at` unix seconds (operator-level revocation).
    pub fn revoke(&self, token_id: &str, expires_at: i64) -> anyhow::Result<()> {
        if !valid_key(token_id) {
            anyhow::bail!("invalid revocation token id");
        }
        let mut guard = self.write_entries();
        guard.global.insert(token_id.to_string(), expires_at);
        Ok(())
    }

    /// Revoke a token identifier (`jti` or `nonce`) scoped strictly to `tenant_id`
    /// until `expires_at` unix seconds.
    pub fn revoke_for_tenant(
        &self,
        tenant_id: &str,
        token_id: &str,
        expires_at: i64,
    ) -> anyhow::Result<()> {
        if !valid_key(tenant_id) {
            anyhow::bail!("invalid revocation tenant id");
        }
        if !valid_key(token_id) {
            anyhow::bail!("invalid revocation token id");
        }
        let mut guard = self.write_entries();
        guard
            .by_tenant
            .entry(tenant_id.to_string())
            .or_default()
            .insert(token_id.to_string(), expires_at);
        Ok(())
    }

    /// Aplica uma única entrada de revogação (por exemplo, recebida via `NOTIFY`).
    /// Retorna `true` se a entrada estava ativa em `now_unix` e foi aplicada.
    pub fn apply_entry(&self, entry: &RevocationEntry, now_unix: i64) -> anyhow::Result<bool> {
        Self::validate_entry(entry)?;
        let mut guard = self.write_entries();
        Ok(Self::insert_entry_locked(&mut guard, entry, now_unix))
    }

    /// Hidrata em lote a lista local de revogações a partir de um iterador de
    /// [`RevocationEntry`], aplicando apenas entradas ativas em `now_unix` e
    /// removendo entradas expiradas sob um único lock de escrita.
    pub fn hydrate_entries<I>(&self, entries: I, now_unix: i64) -> anyhow::Result<usize>
    where
        I: IntoIterator<Item = RevocationEntry>,
    {
        let validated: Vec<RevocationEntry> = entries
            .into_iter()
            .map(|entry| {
                Self::validate_entry(&entry)?;
                Ok(entry)
            })
            .collect::<anyhow::Result<Vec<_>>>()?;

        let mut guard = self.write_entries();
        let mut applied = 0usize;
        for entry in &validated {
            if Self::insert_entry_locked(&mut guard, entry, now_unix) {
                applied += 1;
            }
        }
        guard
            .global
            .retain(|_, exp| Self::is_entry_active(*exp, now_unix));
        for tenant_entries in guard.by_tenant.values_mut() {
            tenant_entries.retain(|_, exp| Self::is_entry_active(*exp, now_unix));
        }
        guard.by_tenant.retain(|_, entries| !entries.is_empty());
        Ok(applied)
    }

    /// Returns true if `token_id` is currently revoked globally at `now_unix`.
    pub fn is_revoked(&self, token_id: &str, now_unix: i64) -> bool {
        let guard = self.read_entries();
        guard
            .global
            .get(token_id)
            .is_some_and(|exp| Self::is_entry_active(*exp, now_unix))
    }

    /// Returns true if `token_id` is currently revoked at `now_unix` either
    /// globally (operator revocation) or specifically for `tenant_id`.
    pub fn is_revoked_for_tenant(&self, tenant_id: &str, token_id: &str, now_unix: i64) -> bool {
        let guard = self.read_entries();
        if guard
            .global
            .get(token_id)
            .is_some_and(|exp| Self::is_entry_active(*exp, now_unix))
        {
            return true;
        }
        guard
            .by_tenant
            .get(tenant_id)
            .and_then(|tenant_entries| tenant_entries.get(token_id))
            .is_some_and(|exp| Self::is_entry_active(*exp, now_unix))
    }

    /// Prune expired revocation entries across global and tenant buckets to bound memory.
    pub fn prune_expired(&self, now_unix: i64) -> usize {
        let mut guard = self.write_entries();
        let before_global = guard.global.len();
        guard
            .global
            .retain(|_, exp| Self::is_entry_active(*exp, now_unix));
        let mut pruned = before_global - guard.global.len();

        for tenant_entries in guard.by_tenant.values_mut() {
            let before = tenant_entries.len();
            tenant_entries.retain(|_, exp| Self::is_entry_active(*exp, now_unix));
            pruned += before - tenant_entries.len();
        }
        guard.by_tenant.retain(|_, entries| !entries.is_empty());
        pruned
    }
}

/// Decision returned by [`TenantRateLimiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub remaining: u64,
    pub retry_after_seconds: u64,
}

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last_refill_ms: u64,
}

/// Limite padrão de buckets simultâneos mantidos em memória por [`TenantRateLimiter`].
pub const DEFAULT_MAX_BUCKETS: usize = 10_000;

/// Per-tenant token-bucket rate limiter ensuring strict tenant isolation:
/// exhausting tenant A's bucket never throttles tenant B.
#[derive(Debug)]
pub struct TenantRateLimiter {
    capacity: f64,
    refill_per_second: f64,
    max_buckets: usize,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl TenantRateLimiter {
    pub fn new(capacity: u64, refill_per_second: u64) -> anyhow::Result<Self> {
        if capacity == 0 || refill_per_second == 0 {
            anyhow::bail!("rate limit capacity and refill_per_second must be >= 1");
        }
        Ok(Self {
            capacity: capacity as f64,
            refill_per_second: refill_per_second as f64,
            max_buckets: DEFAULT_MAX_BUCKETS,
            buckets: Mutex::new(HashMap::new()),
        })
    }

    /// Configura explicitamente o limite máximo de buckets mantidos em memória.
    /// Rejeita `max_buckets == 0`.
    pub fn with_max_buckets(mut self, max_buckets: usize) -> anyhow::Result<Self> {
        if max_buckets == 0 {
            anyhow::bail!("rate limit max_buckets must be >= 1");
        }
        self.max_buckets = max_buckets;
        Ok(self)
    }

    fn is_bucket_idle_or_full(&self, bucket: &Bucket, now_ms: u64) -> bool {
        let elapsed_secs = now_ms.saturating_sub(bucket.last_refill_ms) as f64 / 1000.0;
        let effective_tokens =
            (bucket.tokens + elapsed_secs * self.refill_per_second).min(self.capacity);
        let full_refill_secs = self.capacity / self.refill_per_second;
        effective_tokens >= self.capacity || elapsed_secs >= full_refill_secs
    }

    /// Consume 1 token for `tenant_key` at `now_ms` (milliseconds since epoch).
    pub fn check_at(&self, tenant_key: &str, now_ms: u64) -> RateLimitDecision {
        let mut guard = match self.buckets.lock() {
            Ok(guard) => guard,
            Err(err) => {
                tracing::error!(
                    tenant_key = %tenant_key,
                    error = %err,
                    "mutex do TenantRateLimiter envenenado; aplicando recusa fail-closed"
                );
                return RateLimitDecision {
                    allowed: false,
                    remaining: 0,
                    retry_after_seconds: 1,
                };
            }
        };

        if !guard.contains_key(tenant_key) && guard.len() >= self.max_buckets {
            guard.retain(|_, bucket| !self.is_bucket_idle_or_full(bucket, now_ms));
            if guard.len() >= self.max_buckets {
                tracing::warn!(
                    tenant_key = %tenant_key,
                    bucket_count = guard.len(),
                    max_buckets = self.max_buckets,
                    "limite de buckets do TenantRateLimiter atingido; recusando nova chave em modo fail-closed"
                );
                return RateLimitDecision {
                    allowed: false,
                    remaining: 0,
                    retry_after_seconds: 1,
                };
            }
        }

        let bucket = guard.entry(tenant_key.to_string()).or_insert(Bucket {
            tokens: self.capacity,
            last_refill_ms: now_ms,
        });
        if now_ms > bucket.last_refill_ms {
            let elapsed_secs = (now_ms - bucket.last_refill_ms) as f64 / 1000.0;
            bucket.tokens =
                (bucket.tokens + elapsed_secs * self.refill_per_second).min(self.capacity);
            bucket.last_refill_ms = now_ms;
        }
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            RateLimitDecision {
                allowed: true,
                remaining: bucket.tokens.floor() as u64,
                retry_after_seconds: 0,
            }
        } else {
            let needed = 1.0 - bucket.tokens;
            let retry_after = (needed / self.refill_per_second).ceil().max(1.0) as u64;
            RateLimitDecision {
                allowed: false,
                remaining: 0,
                retry_after_seconds: retry_after,
            }
        }
    }
}

fn parse_ed25519_pub(hex_str: &str) -> anyhow::Result<VerifyingKey> {
    let bytes = hex::decode(hex_str)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("ed25519 public key must be 32 bytes"))?;
    Ok(VerifyingKey::from_bytes(&arr)?)
}

fn parse_mldsa65_pub(hex_str: &str) -> anyhow::Result<Vec<u8>> {
    let bytes = hex::decode(hex_str)?;
    if bytes.len() != MLDSA65_PK_LEN {
        anyhow::bail!("ml-dsa-65 public key must be {MLDSA65_PK_LEN} bytes");
    }
    Ok(bytes)
}

/// RFC 4648 base64url encoding without padding.
pub fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
    }
    out
}

/// RFC 4648 base64url decoding without padding.
pub fn b64url_decode(input: &str) -> anyhow::Result<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        anyhow::bail!("invalid base64url length");
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let mut vals = [0u32; 4];
        for (i, &b) in chunk.iter().enumerate() {
            vals[i] = val(b).ok_or_else(|| anyhow::anyhow!("invalid base64url byte"))?;
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push(((n >> 16) & 0xff) as u8);
        if chunk.len() > 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if chunk.len() > 3 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oidc_jwt_sign_verify_and_reject_tamper_or_expiry() {
        let seed = [0x33u8; 32];
        let pub_hex = hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        let cfg = OidcConfig {
            schema: OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.cloud".into(),
            audience: "arkhe-verify-api".into(),
            clock_skew_seconds: 30,
            jwks: vec![JwkEd25519 {
                kid: "idp-2026-q4".into(),
                public_key_hex: pub_hex,
                active: true,
            }],
        };
        cfg.validate().unwrap();
        let claims = OidcClaims {
            iss: cfg.issuer.clone(),
            aud: cfg.audience.clone(),
            sub: "user-123".into(),
            jti: "jti-abc-1".into(),
            iat: 1_700_000_000,
            nbf: Some(1_700_000_000),
            exp: 1_700_003_600,
            tenant: "acme".into(),
            seat: "acme-prod".into(),
            roles: vec!["verifier".into()],
        };
        let token = sign_oidc_jwt("idp-2026-q4", &claims, seed).unwrap();
        let verified = verify_oidc_jwt(&token, &cfg, 1_700_000_100).unwrap();
        assert_eq!(verified, claims);

        // Expired past clock skew -> rejected.
        assert!(verify_oidc_jwt(&token, &cfg, 1_700_003_700).is_err());

        // Tampered payload -> rejected.
        let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
        let mut bad_claims = claims.clone();
        bad_claims.tenant = "other".into();
        parts[1] = b64url_encode(&serde_json::to_vec(&bad_claims).unwrap());
        let tampered = parts.join(".");
        assert!(verify_oidc_jwt(&tampered, &cfg, 1_700_000_100).is_err());
    }

    #[test]
    fn oidc_jwt_accepts_hybrid_and_mldsa65_and_rejects_ed25519_under_pqc_strict() {
        let ed_seed = [0x44u8; 32];
        let ed_pub_hex = hex::encode(SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes());
        let (pqc_pk, pqc_sk) = arkhe_core::pqc_auth::keygen_ml_dsa_65_from_seed(&[0x55u8; 32]);
        let pqc_pub_hex = hex::encode(&pqc_pk);

        let strict_cfg = PqcOidcConfig {
            schema: OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.cloud".into(),
            audience: "arkhe-verify-api".into(),
            clock_skew_seconds: 30,
            profile: PqcAuthProfile::pqc_strict(),
            jwks: vec![
                PqcJwk {
                    kid: "idp-ed25519-legacy".into(),
                    alg: TokenAlg::ED25519_LEGACY_PRE_2028,
                    ed25519_public_key_hex: Some(ed_pub_hex.clone()),
                    ml_dsa_65_public_key_hex: None,
                    active: true,
                },
                PqcJwk {
                    kid: "idp-hybrid-2028".into(),
                    alg: TokenAlg::HYBRID_ED25519_ML_DSA_65,
                    ed25519_public_key_hex: Some(ed_pub_hex),
                    ml_dsa_65_public_key_hex: Some(pqc_pub_hex.clone()),
                    active: true,
                },
                PqcJwk {
                    kid: "idp-mldsa65-2028".into(),
                    alg: TokenAlg::ML_DSA_65,
                    ed25519_public_key_hex: None,
                    ml_dsa_65_public_key_hex: Some(pqc_pub_hex),
                    active: true,
                },
            ],
        };
        strict_cfg.validate().unwrap();

        let claims = OidcClaims {
            iss: strict_cfg.issuer.clone(),
            aud: strict_cfg.audience.clone(),
            sub: "user-pqc-1".into(),
            jti: "jti-pqc-1".into(),
            iat: 1_830_297_700,
            nbf: Some(1_830_297_700),
            exp: 1_830_301_300,
            tenant: "acme".into(),
            seat: "acme-prod".into(),
            roles: vec!["verifier".into()],
        };

        let hybrid_jwt =
            sign_oidc_jwt_hybrid("idp-hybrid-2028", &claims, ed_seed, &pqc_sk).unwrap();
        assert_eq!(
            verify_oidc_jwt_with_profile(&hybrid_jwt, &strict_cfg, 1_830_297_800).unwrap(),
            claims
        );

        let mldsa_jwt = sign_oidc_jwt_ml_dsa_65("idp-mldsa65-2028", &claims, &pqc_sk).unwrap();
        assert_eq!(
            verify_oidc_jwt_with_profile(&mldsa_jwt, &strict_cfg, 1_830_297_800).unwrap(),
            claims
        );

        // Ed25519 isolado deve falhar fechado sob pqc_strict mesmo antes de 2028.
        let legacy_jwt = sign_oidc_jwt("idp-ed25519-legacy", &claims, ed_seed).unwrap();
        let err = verify_oidc_jwt_with_profile(&legacy_jwt, &strict_cfg, 1_830_297_800)
            .expect_err("Ed25519 isolado deve ser rejeitado sob pqc_strict");
        assert!(err.to_string().contains("pqc_strict"));
    }

    #[test]
    fn kms_keyring_supports_zero_downtime_rotation_and_rejects_retired() {
        let seed_v1 = [0x11u8; 32];
        let seed_v2 = [0x22u8; 32];
        let seed_v0 = [0x01u8; 32];
        let pub_hex =
            |s: [u8; 32]| hex::encode(SigningKey::from_bytes(&s).verifying_key().to_bytes());
        let ring = KmsKeyRing {
            schema: KMS_KEYRING_SCHEMA.into(),
            custody_scope: "operator-auth-only".into(),
            keys: vec![
                KmsKeyVersion {
                    kid: "k-v0".into(),
                    kms_key_arn: "arn:aws:kms:us-east-1:111122223333:key/v0".into(),
                    public_key_hex: pub_hex(seed_v0),
                    status: KmsKeyStatus::Retired,
                    created_at: 1_600_000_000,
                    rotates_at: 1_650_000_000,
                    expires_at: 1_800_000_000,
                },
                KmsKeyVersion {
                    kid: "k-v1".into(),
                    kms_key_arn: "arn:aws:kms:us-east-1:111122223333:key/v1".into(),
                    public_key_hex: pub_hex(seed_v1),
                    status: KmsKeyStatus::VerifyOnly,
                    created_at: 1_690_000_000,
                    rotates_at: 1_700_000_000,
                    expires_at: 1_710_000_000,
                },
                KmsKeyVersion {
                    kid: "k-v2".into(),
                    kms_key_arn: "arn:aws:kms:us-east-1:111122223333:key/v2".into(),
                    public_key_hex: pub_hex(seed_v2),
                    status: KmsKeyStatus::Active,
                    created_at: 1_700_000_000,
                    rotates_at: 1_720_000_000,
                    expires_at: 1_740_000_000,
                },
            ],
        };
        ring.validate().unwrap();
        assert!(!ring.needs_rotation(1_700_000_100));
        assert!(ring.needs_rotation(1_720_000_000));

        let t0 =
            crate::sign_caller_token("lab", "svc", 1_700_000_000, 1_700_003_600, "n0", seed_v0)
                .unwrap();
        let t1 =
            crate::sign_caller_token("lab", "svc", 1_700_000_000, 1_700_003_600, "n1", seed_v1)
                .unwrap();
        let t2 =
            crate::sign_caller_token("lab", "svc", 1_700_000_000, 1_700_003_600, "n2", seed_v2)
                .unwrap();

        assert!(ring.verify_caller_token(&t0, 1_700_000_100).is_err());
        assert_eq!(
            ring.verify_caller_token(&t1, 1_700_000_100).unwrap(),
            "k-v1"
        );
        assert_eq!(
            ring.verify_caller_token(&t2, 1_700_000_100).unwrap(),
            "k-v2"
        );
    }

    #[test]
    fn rate_limiter_isolates_tenants_and_refills() {
        let limiter = TenantRateLimiter::new(2, 1).unwrap();
        assert!(limiter.check_at("tenant-a", 1_000).allowed);
        assert!(limiter.check_at("tenant-a", 1_000).allowed);
        let denied = limiter.check_at("tenant-a", 1_000);
        assert!(!denied.allowed);
        assert_eq!(denied.retry_after_seconds, 1);

        // Tenant B is completely unaffected by tenant A exhaustion.
        assert!(limiter.check_at("tenant-b", 1_000).allowed);

        // After 1000ms, tenant A refills 1 token.
        assert!(limiter.check_at("tenant-a", 2_000).allowed);
    }

    #[test]
    fn rate_limiter_bounds_buckets_and_prunes_refilled_entries() {
        assert!(TenantRateLimiter::new(2, 1)
            .unwrap()
            .with_max_buckets(0)
            .is_err());

        let limiter = TenantRateLimiter::new(2, 1)
            .unwrap()
            .with_max_buckets(2)
            .unwrap();

        // Preenche os 2 buckets permitidos.
        assert!(limiter.check_at("tenant-a", 1_000).allowed);
        assert!(limiter.check_at("tenant-b", 1_000).allowed);
        assert_eq!(limiter.buckets.lock().unwrap().len(), 2);

        // Nova chave excedente com buckets ainda ativos é recusada em fail-closed sem crescer o mapa.
        let rejected = limiter.check_at("tenant-c", 1_000);
        assert!(!rejected.allowed);
        assert_eq!(rejected.remaining, 0);
        assert_eq!(rejected.retry_after_seconds, 1);
        assert_eq!(limiter.buckets.lock().unwrap().len(), 2);
        assert!(!limiter.buckets.lock().unwrap().contains_key("tenant-c"));

        // Chave já existente continua funcionando mesmo com o mapa no limite.
        assert!(limiter.check_at("tenant-a", 1_000).allowed);
        assert_eq!(limiter.buckets.lock().unwrap().len(), 2);

        // Após 1000ms: tenant-b (1 token restante) recarrega totalmente (2/2) e deve ser limpo;
        // tenant-a (0 tokens restantes) está em 1/2 e permanece ativo.
        let accepted = limiter.check_at("tenant-c", 2_000);
        assert!(accepted.allowed);
        assert_eq!(accepted.remaining, 1);
        {
            let guard = limiter.buckets.lock().unwrap();
            assert_eq!(guard.len(), 2);
            assert!(guard.contains_key("tenant-a"));
            assert!(guard.contains_key("tenant-c"));
            assert!(!guard.contains_key("tenant-b"));
        }

        // Com tenant-a e tenant-c ainda ativos em t=2000, nova chave excedente volta a ser recusada.
        let rejected_again = limiter.check_at("tenant-d", 2_000);
        assert!(!rejected_again.allowed);
        assert_eq!(rejected_again.remaining, 0);
        assert_eq!(rejected_again.retry_after_seconds, 1);
        assert_eq!(limiter.buckets.lock().unwrap().len(), 2);
    }

    #[test]
    fn rate_limiter_fails_closed_on_poisoned_mutex() {
        let limiter = std::sync::Arc::new(TenantRateLimiter::new(2, 1).unwrap());
        let cloned = std::sync::Arc::clone(&limiter);

        let _ = std::thread::spawn(move || {
            let _guard = cloned.buckets.lock().unwrap();
            panic!("simulated panic while holding rate limiter mutex");
        })
        .join();

        assert!(limiter.buckets.is_poisoned());
        let decision = limiter.check_at("tenant-a", 1_000);
        assert!(!decision.allowed);
        assert_eq!(decision.remaining, 0);
        assert!(decision.retry_after_seconds >= 1);
    }

    #[test]
    fn revocation_list_blocks_and_prunes_expired() {
        let list = RevocationList::new();
        list.revoke("jti-1", 1_000).unwrap();
        assert!(list.is_revoked("jti-1", 999));
        assert!(!list.is_revoked("jti-1", 1_000));
        assert_eq!(list.prune_expired(1_000), 1);
    }

    #[test]
    fn revocation_list_isolates_tenants_and_applies_global_entries() {
        let list = RevocationList::new();
        list.revoke_for_tenant("tenant-a", "jti-shared", 1_000)
            .unwrap();
        assert!(list.is_revoked_for_tenant("tenant-a", "jti-shared", 999));
        assert!(!list.is_revoked_for_tenant("tenant-b", "jti-shared", 999));
        assert!(!list.is_revoked("jti-shared", 999));

        // Global operator revocation applies across all tenants.
        list.revoke("jti-global", 2_000).unwrap();
        assert!(list.is_revoked_for_tenant("tenant-a", "jti-global", 999));
        assert!(list.is_revoked_for_tenant("tenant-b", "jti-global", 999));

        // Pruning removes expired tenant-scoped entries without touching active global ones.
        assert_eq!(list.prune_expired(1_000), 1);
        assert!(!list.is_revoked_for_tenant("tenant-a", "jti-shared", 999));
        assert!(list.is_revoked_for_tenant("tenant-b", "jti-global", 1_500));
        assert_eq!(list.prune_expired(2_000), 1);
    }

    #[test]
    fn revocation_list_hydrate_entries_handles_global_permanent_tenant_and_expired() {
        let list = RevocationList::new();
        // Pre-existing expired entry must be pruned during hydration.
        list.revoke_for_tenant("tenant-old", "jti-stale", 500)
            .unwrap();

        let hydrated = list
            .hydrate_entries(
                vec![
                    RevocationEntry {
                        tenant_id: "tenant-a".into(),
                        token_id: "jti-a".into(),
                        expires_at: 2_000,
                        is_global: false,
                    },
                    RevocationEntry {
                        tenant_id: "operator-tenant".into(),
                        token_id: "jti-global-perm".into(),
                        expires_at: 0,
                        is_global: true,
                    },
                    RevocationEntry {
                        tenant_id: "tenant-a".into(),
                        token_id: "jti-already-expired".into(),
                        expires_at: 999,
                        is_global: false,
                    },
                ],
                1_000,
            )
            .unwrap();
        assert_eq!(hydrated, 2);

        // Tenant-scoped entry only blocks tenant-a.
        assert!(list.is_revoked_for_tenant("tenant-a", "jti-a", 1_500));
        assert!(!list.is_revoked_for_tenant("tenant-b", "jti-a", 1_500));

        // Permanent global entry blocks any tenant even far in the future and survives pruning.
        assert!(list.is_revoked_for_tenant("tenant-a", "jti-global-perm", i64::MAX - 1));
        assert!(list.is_revoked_for_tenant("tenant-b", "jti-global-perm", i64::MAX - 1));
        assert!(list.is_revoked("jti-global-perm", i64::MAX - 1));

        // Expired entries were filtered and stale entries pruned.
        assert!(!list.is_revoked_for_tenant("tenant-a", "jti-already-expired", 1_000));
        assert!(!list.is_revoked_for_tenant("tenant-old", "jti-stale", 400));

        // Invalid entries fail validation without mutating the list.
        let err = list.hydrate_entries(
            vec![RevocationEntry {
                tenant_id: "".into(),
                token_id: "jti-bad".into(),
                expires_at: 2_000,
                is_global: false,
            }],
            1_000,
        );
        assert!(err.is_err());
    }

    #[test]
    fn revocation_list_recovers_from_poisoned_rwlock() {
        let list = std::sync::Arc::new(RevocationList::new());
        list.revoke("jti-before-panic", 5_000).unwrap();

        let cloned = std::sync::Arc::clone(&list);
        let _ = std::thread::spawn(move || {
            let _guard = cloned.entries.write().unwrap();
            panic!("simulated panic while holding revocation write lock");
        })
        .join();

        assert!(list.entries.is_poisoned());
        // Read and write paths must remain operational after poison.
        assert!(list.is_revoked("jti-before-panic", 1_000));
        list.revoke_for_tenant("tenant-a", "jti-after-panic", 5_000)
            .unwrap();
        assert!(list.is_revoked_for_tenant("tenant-a", "jti-after-panic", 1_000));
    }

    #[tokio::test]
    async fn revocation_sync_backend_trait_hydrates_and_persists() {
        struct InMemoryRevocationBackend {
            stored: Mutex<Vec<RevocationEntry>>,
        }

        impl RevocationSyncBackend for InMemoryRevocationBackend {
            fn load_active_revocations(
                &self,
            ) -> RevocationBoxFuture<'_, anyhow::Result<Vec<RevocationEntry>>> {
                Box::pin(async move {
                    let entries = self
                        .stored
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    Ok(entries)
                })
            }

            fn persist_revocation<'a>(
                &'a self,
                entry: &'a RevocationEntry,
            ) -> RevocationBoxFuture<'a, anyhow::Result<()>> {
                Box::pin(async move {
                    self.stored
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(entry.clone());
                    Ok(())
                })
            }
        }

        let backend = InMemoryRevocationBackend {
            stored: Mutex::new(Vec::new()),
        };
        let entry = RevocationEntry {
            tenant_id: "tenant-x".into(),
            token_id: "jti-sync-1".into(),
            expires_at: 3_000,
            is_global: false,
        };
        backend.persist_revocation(&entry).await.unwrap();

        let loaded = backend.load_active_revocations().await.unwrap();
        let list = RevocationList::new();
        assert_eq!(list.hydrate_entries(loaded, 1_000).unwrap(), 1);
        assert!(list.is_revoked_for_tenant("tenant-x", "jti-sync-1", 2_000));
        assert!(!list.is_revoked_for_tenant("tenant-y", "jti-sync-1", 2_000));
    }
}
