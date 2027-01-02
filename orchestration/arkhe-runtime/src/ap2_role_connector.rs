//! External AP2 v0.2 role verifier connector speaking `arkhe-ap2-payment-role@1`.
//!
//! Validates raw RFC 9901 SD-JWT signatures, selective disclosures (`_sd`),
//! Key Binding JWTs (`kb+jwt` with `sd_hash` and `cnf.jwk`), and signed
//! `checkout_jwt` constraints against configured Credential Provider / Shopping
//! Agent public keys, derives a presentation-invariant `closed_mandate_id`, and
//! signs `Ap2RoleAttestation` payloads.

use crate::{
    http_auth::{
        authenticate_delegated_bearer, AuthenticatedActor, DelegatedAuthPolicy, FencingEpochGuard,
        HttpAuthConfig, JtiReplayCache,
    },
    http_error::{resolve_locale, HttpApiError},
    portable_wer::{InMemoryEd25519Signer, WerSigner},
};
use arkhe_core::{
    formal_proof::{Ap2Flow, Ap2RoleAttestation, PaymentExecution},
    pqc_auth::{
        sign_hybrid_ed25519_ml_dsa_65, sign_ml_dsa_65, verify_hybrid_ed25519_ml_dsa_65,
        verify_ml_dsa_65, PqcAuthProfile, TokenAlg, FIPS204_CTX_AUTH_AP2_JWS_V1, MLDSA65_PK_LEN,
    },
    Digest32,
};
use arkhe_runtime_client::{
    http_egress::{
        build_hardened_http_client, read_http_body_bounded, validate_service_url,
        MAX_HTTP_RESPONSE_BYTES,
    },
    sign_delegated_runtime_token, DelegatedRuntimeTokenClaims, RUNTIME_TOKEN_AUDIENCE,
};
use arkhe_verify_core::{hash::sha256, payment};
use async_trait::async_trait;
use axum::{
    extract::{DefaultBodyLimit, Extension, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Accepted AP2 v0.2 Verifiable Credential Type (`vct`) identifiers.
pub const AP2_V02_VCT_URI: &str = "https://ap2.dev/credentials/payment-mandate/v0.2";
pub const AP2_V02_VCT_URN: &str = "ap2:payment_mandate:v0.2";
/// Default validity window (seconds) for issued `kb+jwt` challenge nonces.
pub const DEFAULT_CHALLENGE_TTL_SECS: i64 = 300;
/// Escopo delegado obrigatório na borda HTTP do serviço `arkhe-ap2-role`.
pub const AP2_SCOPE_ATTEST: &str = "ap2:attest";
/// Limite máximo de tamanho de payload JSON aceito na borda HTTP AP2 (256 KiB).
pub const AP2_MAX_BODY_BYTES: usize = 256 * 1024;

/// Minimal RFC 4648 base64url (no padding) encoder.
pub fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let n = (input[i] as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        }
        2 => {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

/// Strict RFC 4648 base64url (unpadded) decoder.
pub fn b64url_decode(input: &str) -> Result<Vec<u8>, String> {
    if input.is_empty() || input.len() % 4 == 1 {
        return Err("comprimento de base64url inválido".into());
    }
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err("caractere base64url inválido".into()),
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= vals.len() {
        let n = ((vals[i] as u32) << 18)
            | ((vals[i + 1] as u32) << 12)
            | ((vals[i + 2] as u32) << 6)
            | (vals[i + 3] as u32);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    match vals.len() - i {
        2 => {
            if (vals[i + 1] & 0x0f) != 0 {
                return Err("bits finais de base64url não canônicos".into());
            }
            let n = ((vals[i] as u32) << 18) | ((vals[i + 1] as u32) << 12);
            out.push(((n >> 16) & 0xff) as u8);
        }
        3 => {
            if (vals[i + 2] & 0x03) != 0 {
                return Err("bits finais de base64url não canônicos".into());
            }
            let n = ((vals[i] as u32) << 18)
                | ((vals[i + 1] as u32) << 12)
                | ((vals[i + 2] as u32) << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        _ => {}
    }
    Ok(out)
}

/// Derive a stable, presentation-invariant `closed_mandate_id` from the
/// issuer-signed credential identity `(iss, jti)`. Different SD-JWT
/// presentations of the same credential (different disclosures or KB-JWT)
/// always map to the same `closed_mandate_id`.
pub fn derive_closed_mandate_id(iss: &str, jti: &str) -> Digest32 {
    let mut material = Vec::with_capacity(iss.len() + 1 + jti.len());
    material.extend_from_slice(iss.as_bytes());
    material.push(0);
    material.extend_from_slice(jti.as_bytes());
    Digest32::blake3(b"AKG:AP2:MANDATE-ID:v1\0", &material)
}

#[derive(Debug, Clone)]
pub struct Ap2RoleVerifierConfig {
    pub role_id: String,
    pub role_signing_key: SigningKey,
    /// Map of trusted Credential Provider / Issuer `iss` -> Ed25519 verifying key bytes.
    pub trusted_issuer_keys: BTreeMap<String, [u8; 32]>,
    /// Map of trusted Shopping Agent / Merchant `iss` -> Ed25519 verifying key bytes.
    pub trusted_checkout_keys: BTreeMap<String, [u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ap2ChallengeResponse {
    pub nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub aud: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ap2AttestRequest {
    pub flow: Ap2Flow,
    pub principal: String,
    pub operation_id: Digest32,
    pub policy_digest: Digest32,
    pub closed_sd_jwt: String,
    pub open_sd_jwt: Option<String>,
    pub checkout_jwt: String,
    /// Evaluation timestamp (Unix seconds). Na borda HTTP (`attest_handler`), este campo é
    /// interno ao servidor e sempre sobrescrito pelo relógio UTC do servidor (`current_unix_secs`).
    #[serde(default)]
    pub now: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ap2AttestResponse {
    pub role: Ap2RoleAttestation,
    pub role_signature: Vec<u8>,
}

struct VerifiedSdJwt {
    iss: String,
    jti: String,
    iat: i64,
    exp: i64,
    kb_nonce: String,
    claims: Map<String, Value>,
}

/// Chave pública cripto-ágil de verificação JWS AP2 (`Ed25519`, `ML-DSA-65` ou híbrida).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ap2JwsVerifyingKey {
    pub ed25519: Option<[u8; 32]>,
    pub ml_dsa_65: Option<Vec<u8>>,
}

fn verify_jws_with_profile(
    compact: &str,
    expected_key: &Ap2JwsVerifyingKey,
    allowed_typs: &[&str],
    profile: &PqcAuthProfile,
    now: i64,
) -> Result<Map<String, Value>, String> {
    let parts: Vec<&str> = compact.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err("JWS compacto malformado".into());
    }
    let header_bytes = b64url_decode(parts[0])?;
    let header: Map<String, Value> =
        serde_json::from_slice(&header_bytes).map_err(|_| "JSON de cabeçalho JWS inválido")?;
    let alg_str = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or("algoritmo JWS ausente")?;
    let alg = TokenAlg::from_jws_alg(alg_str)
        .map_err(|_| format!("algoritmo JWS não suportado: {alg_str}"))?;
    profile
        .enforce_algorithm(alg, None, now)
        .map_err(|e| format!("algoritmo JWS rejeitado pela política PQC: {e}"))?;
    if !allowed_typs.is_empty() {
        let typ = header
            .get("typ")
            .and_then(Value::as_str)
            .ok_or("cabeçalho typ do JWS ausente")?;
        if !allowed_typs.contains(&typ) {
            return Err(format!("cabeçalho typ do JWS inesperado: {typ}"));
        }
    }
    let sig_bytes = b64url_decode(parts[2])?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    match alg {
        TokenAlg::ED25519_LEGACY_PRE_2028 => {
            let expected_ed = expected_key
                .ed25519
                .as_ref()
                .ok_or("chave pública Ed25519 ausente para JWS EdDSA")?;
            let sig = Signature::from_slice(&sig_bytes)
                .map_err(|_| "comprimento de assinatura Ed25519 inválido")?;
            let vk = VerifyingKey::from_bytes(expected_ed)
                .map_err(|_| "chave pública Ed25519 de verificação inválida")?;
            vk.verify_strict(signing_input.as_bytes(), &sig)
                .map_err(|_| "falha na verificação da assinatura Ed25519 do JWS")?;
        }
        TokenAlg::HYBRID_ED25519_ML_DSA_65 => {
            let expected_ed = expected_key
                .ed25519
                .as_ref()
                .ok_or("chave pública Ed25519 ausente para JWS híbrido")?;
            let expected_pqc = expected_key
                .ml_dsa_65
                .as_deref()
                .ok_or("chave pública ML-DSA-65 ausente para JWS híbrido")?;
            verify_hybrid_ed25519_ml_dsa_65(
                expected_ed,
                expected_pqc,
                signing_input.as_bytes(),
                &sig_bytes,
                FIPS204_CTX_AUTH_AP2_JWS_V1,
            )
            .map_err(|e| format!("falha na verificação híbrida do JWS: {e}"))?;
        }
        TokenAlg::ML_DSA_65 => {
            let expected_pqc = expected_key
                .ml_dsa_65
                .as_deref()
                .ok_or("chave pública ML-DSA-65 ausente para JWS ML-DSA-65")?;
            verify_ml_dsa_65(
                expected_pqc,
                signing_input.as_bytes(),
                &sig_bytes,
                FIPS204_CTX_AUTH_AP2_JWS_V1,
            )
            .map_err(|e| format!("falha na verificação ML-DSA-65 do JWS: {e}"))?;
        }
        TokenAlg::RS256_EXTERNAL_IDP_TRANSITIONAL => {
            return Err("RS256 não é aceito em JWS AP2".into());
        }
    }
    let payload_bytes = b64url_decode(parts[1])?;
    serde_json::from_slice(&payload_bytes).map_err(|_| "JSON de payload JWS inválido".into())
}

fn peek_jws_iss(compact: &str) -> Result<String, String> {
    let parts: Vec<&str> = compact.split('.').collect();
    if parts.len() != 3 || parts[1].is_empty() {
        return Err("JWS compacto malformado".into());
    }
    let payload_bytes = b64url_decode(parts[1])?;
    let payload: Map<String, Value> =
        serde_json::from_slice(&payload_bytes).map_err(|_| "JSON de payload JWS inválido")?;
    let iss = payload
        .get("iss")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("claim iss do JWS ausente")?;
    Ok(iss.to_owned())
}

fn extract_holder_verifying_key(
    payload: &Map<String, Value>,
) -> Result<Ap2JwsVerifyingKey, String> {
    let jwk = payload
        .get("cnf")
        .and_then(Value::as_object)
        .and_then(|cnf| cnf.get("jwk"))
        .and_then(Value::as_object)
        .ok_or("chave de vinculação do titular cnf.jwk ausente")?;
    let kty = jwk.get("kty").and_then(Value::as_str).unwrap_or("");
    let crv = jwk.get("crv").and_then(Value::as_str).unwrap_or("");
    match (kty, crv) {
        ("OKP", "Ed25519") => {
            let x = jwk
                .get("x")
                .and_then(Value::as_str)
                .ok_or("campo cnf.jwk.x ausente")?;
            let raw = b64url_decode(x)?;
            let ed25519: [u8; 32] = raw
                .try_into()
                .map_err(|_| "cnf.jwk.x deve decodificar para 32 bytes".to_string())?;
            let ml_dsa_65 = match jwk.get("mldsa65_pk").and_then(Value::as_str) {
                Some(b64) => {
                    let pk = b64url_decode(b64)?;
                    if pk.len() != MLDSA65_PK_LEN {
                        return Err(format!(
                            "cnf.jwk.mldsa65_pk deve decodificar para {MLDSA65_PK_LEN} bytes"
                        ));
                    }
                    Some(pk)
                }
                None => None,
            };
            Ok(Ap2JwsVerifyingKey {
                ed25519: Some(ed25519),
                ml_dsa_65,
            })
        }
        ("AKP", "ML-DSA-65") => {
            let pub_b64 = jwk
                .get("pub")
                .or_else(|| jwk.get("mldsa65_pk"))
                .and_then(Value::as_str)
                .ok_or("campo cnf.jwk.pub ausente para ML-DSA-65")?;
            let pk = b64url_decode(pub_b64)?;
            if pk.len() != MLDSA65_PK_LEN {
                return Err(format!(
                    "cnf.jwk.pub deve decodificar para {MLDSA65_PK_LEN} bytes"
                ));
            }
            Ok(Ap2JwsVerifyingKey {
                ed25519: None,
                ml_dsa_65: Some(pk),
            })
        }
        _ => Err("cnf.jwk deve ser OKP/Ed25519 (opcionalmente híbrido) ou AKP/ML-DSA-65".into()),
    }
}

fn verify_sd_jwt(
    compact_sd_jwt: &str,
    trusted_issuers: &BTreeMap<String, [u8; 32]>,
    trusted_issuer_mldsa65: &BTreeMap<String, Vec<u8>>,
    profile: &PqcAuthProfile,
    expected_aud: &str,
    now: i64,
) -> Result<VerifiedSdJwt, String> {
    if compact_sd_jwt.is_empty() || compact_sd_jwt.len() > 65536 {
        return Err("SD-JWT vazio ou acima do limite de tamanho".into());
    }
    let segments: Vec<&str> = compact_sd_jwt.split('~').collect();
    if segments.len() < 2 {
        return Err("SD-JWT deve incluir o JWT do emissor e o JWT de key-binding".into());
    }
    let issuer_jwt = segments[0];
    let kb_jwt = *segments.last().unwrap();
    if kb_jwt.is_empty() {
        return Err("Key Binding JWT (kb+jwt) ausente".into());
    }
    let disclosures = &segments[1..segments.len() - 1];

    let iss = peek_jws_iss(issuer_jwt)?;
    let issuer_ed = trusted_issuers.get(&iss).copied();
    let issuer_pqc = trusted_issuer_mldsa65.get(&iss).cloned();
    if issuer_ed.is_none() && issuer_pqc.is_none() {
        return Err(format!("emissor SD-JWT não confiável: {iss}"));
    }
    let issuer_key = Ap2JwsVerifyingKey {
        ed25519: issuer_ed,
        ml_dsa_65: issuer_pqc,
    };
    let payload = verify_jws_with_profile(
        issuer_jwt,
        &issuer_key,
        &["dc+sd-jwt", "sd+jwt", "ap2+sd-jwt"],
        profile,
        now,
    )?;

    let vct = payload
        .get("vct")
        .and_then(Value::as_str)
        .ok_or("claim vct ausente")?;
    if vct != AP2_V02_VCT_URI && vct != AP2_V02_VCT_URN {
        return Err(format!("vct AP2 não suportado: {vct}"));
    }
    let jti = payload
        .get("jti")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("identificador de credencial jti ausente")?
        .to_owned();
    let iat = payload
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or("claim iat ausente")?;
    let exp = payload
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or("claim exp ausente")?;
    if iat < 0 || now < iat || exp <= now {
        return Err("timestamp do SD-JWT inválido ou expirado".into());
    }

    let sd_alg = payload
        .get("_sd_alg")
        .and_then(Value::as_str)
        .unwrap_or("sha-256");
    if sd_alg != "sha-256" {
        return Err(format!("algoritmo _sd_alg não suportado: {sd_alg}"));
    }
    let mut allowed_digests = BTreeSet::new();
    if let Some(arr) = payload.get("_sd").and_then(Value::as_array) {
        for item in arr {
            let d = item
                .as_str()
                .ok_or("digest não textual no array _sd")?
                .to_owned();
            if !allowed_digests.insert(d) {
                return Err("digest duplicado no array _sd".into());
            }
        }
    }

    let mut merged = payload.clone();
    merged.remove("_sd");
    merged.remove("_sd_alg");

    let reserved: BTreeSet<&str> = ["iss", "iat", "exp", "jti", "vct", "_sd", "_sd_alg", "cnf"]
        .into_iter()
        .collect();
    let mut seen_digests = BTreeSet::new();
    for raw_disclosure in disclosures {
        if raw_disclosure.is_empty() {
            return Err("segmento de divulgação seletiva vazio".into());
        }
        let digest_b64u = b64url_encode(&sha256(raw_disclosure.as_bytes()));
        if !allowed_digests.contains(&digest_b64u) {
            return Err(
                "digest de divulgação seletiva não comprometido no array _sd do emissor".into(),
            );
        }
        if !seen_digests.insert(digest_b64u) {
            return Err("divulgação seletiva duplicada".into());
        }
        let decoded = b64url_decode(raw_disclosure)?;
        let arr: Vec<Value> = serde_json::from_slice(&decoded)
            .map_err(|_| "divulgação seletiva não é um array JSON")?;
        if arr.len() != 3 {
            return Err(
                "divulgação seletiva deve ser um array de 3 elementos [salt, name, value]".into(),
            );
        }
        let salt = arr[0]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("salt da divulgação seletiva deve ser uma string não vazia")?;
        let _ = salt;
        let claim_name = arr[1]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("nome da claim na divulgação seletiva deve ser uma string não vazia")?;
        if reserved.contains(claim_name) || merged.contains_key(claim_name) {
            return Err(format!(
                "divulgação seletiva tenta sobrescrever claim reservada ou existente: {claim_name}"
            ));
        }
        merged.insert(claim_name.to_owned(), arr[2].clone());
    }

    // Verify Key Binding JWT (kb+jwt) over the exact presentation prefix ending with '~'.
    let holder_key = extract_holder_verifying_key(&payload)?;
    let kb_payload = verify_jws_with_profile(kb_jwt, &holder_key, &["kb+jwt"], profile, now)?;
    let kb_aud = kb_payload
        .get("aud")
        .and_then(Value::as_str)
        .ok_or("claim aud do kb+jwt ausente")?;
    if kb_aud != expected_aud {
        return Err("audiência do kb+jwt não corresponde à esperada".into());
    }
    let kb_nonce = kb_payload
        .get("nonce")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("claim nonce do kb+jwt ausente")?;
    let kb_iat = kb_payload
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or("claim iat do kb+jwt ausente")?;
    if kb_iat < 0 || kb_iat > now {
        return Err("iat do kb+jwt inválido ou no futuro".into());
    }
    let prefix_len = compact_sd_jwt.len() - kb_jwt.len();
    let expected_sd_hash = b64url_encode(&sha256(&compact_sd_jwt.as_bytes()[..prefix_len]));
    let actual_sd_hash = kb_payload
        .get("sd_hash")
        .and_then(Value::as_str)
        .ok_or("claim sd_hash do kb+jwt ausente")?;
    if actual_sd_hash != expected_sd_hash {
        return Err("sd_hash do kb+jwt não vincula o SD-JWT apresentado".into());
    }

    Ok(VerifiedSdJwt {
        iss,
        jti,
        iat,
        exp,
        kb_nonce: kb_nonce.to_owned(),
        claims: merged,
    })
}

fn require_str<'a>(claims: &'a Map<String, Value>, key: &str) -> Result<&'a str, String> {
    claims
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("claim ausente ou vazia: {key}"))
}

fn require_hex_32(claims: &Map<String, Value>, key: &str) -> Result<[u8; 32], String> {
    let hex_str = require_str(claims, key)?;
    let raw = hex::decode(hex_str).map_err(|_| format!("claim hexadecimal inválida: {key}"))?;
    raw.try_into()
        .map_err(|_| format!("claim {key} deve ter 32 bytes (64 caracteres hexadecimais)"))
}

fn current_unix_secs() -> Result<i64, String> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock unavailable".to_owned())?
        .as_secs();
    i64::try_from(secs).map_err(|_| "system clock overflow".to_owned())
}

/// Durable single-use challenge nonce store for AP2 v0.2 `kb+jwt` presentations.
#[async_trait]
pub trait Ap2NonceStore: Send + Sync {
    async fn insert_nonce(
        &self,
        tenant_id: &str,
        role_id: &str,
        nonce: &str,
        issued_at: i64,
        expires_at: i64,
    ) -> Result<(), String>;

    async fn consume_nonce(
        &self,
        tenant_id: &str,
        role_id: &str,
        nonce: &str,
        now: i64,
    ) -> Result<(), String>;
}

/// In-memory nonce store for local/unit tests. Production `arkhe-ap2-role` MUST use [`PgAp2NonceStore`].
#[derive(Default)]
pub struct InMemoryAp2NonceStore {
    nonces: Mutex<BTreeMap<(String, String, String), i64>>,
}

impl InMemoryAp2NonceStore {
    pub fn insert_sync(
        &self,
        tenant_id: &str,
        role_id: &str,
        nonce: &str,
        expires_at: i64,
        now: i64,
    ) -> Result<(), String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id must be non-empty".into());
        }
        let mut store = self
            .nonces
            .lock()
            .map_err(|_| "nonce store lock poisoned".to_owned())?;
        store.retain(|_, exp| *exp > now);
        store.insert(
            (tenant_id.to_owned(), role_id.to_owned(), nonce.to_owned()),
            expires_at,
        );
        Ok(())
    }

    pub fn consume_sync(
        &self,
        tenant_id: &str,
        role_id: &str,
        nonce: &str,
        now: i64,
    ) -> Result<(), String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id must be non-empty".into());
        }
        let mut store = self
            .nonces
            .lock()
            .map_err(|_| "nonce store lock poisoned".to_owned())?;
        let Some(expires_at) =
            store.remove(&(tenant_id.to_owned(), role_id.to_owned(), nonce.to_owned()))
        else {
            return Err("unknown or already consumed kb+jwt nonce".into());
        };
        store.retain(|_, exp| *exp > now);
        if expires_at <= now {
            return Err("kb+jwt nonce expired".into());
        }
        Ok(())
    }
}

#[async_trait]
impl Ap2NonceStore for InMemoryAp2NonceStore {
    async fn insert_nonce(
        &self,
        tenant_id: &str,
        role_id: &str,
        nonce: &str,
        issued_at: i64,
        expires_at: i64,
    ) -> Result<(), String> {
        self.insert_sync(tenant_id, role_id, nonce, expires_at, issued_at)
    }

    async fn consume_nonce(
        &self,
        tenant_id: &str,
        role_id: &str,
        nonce: &str,
        now: i64,
    ) -> Result<(), String> {
        self.consume_sync(tenant_id, role_id, nonce, now)
    }
}

/// PostgreSQL-backed persistent single-use challenge nonce store (`ap2_challenge_nonces`).
///
/// Consumes each nonce atomically via a single conditional `UPDATE ... RETURNING`,
/// ensuring replay resistance across concurrent requests and process restarts.
pub struct PgAp2NonceStore {
    pool: PgPool,
}

impl PgAp2NonceStore {
    /// Configuração canônica do pool compatível com PgBouncer (`poolMode: transaction`).
    pub fn pool_config() -> arkhe_sql::pool::PgPoolConfig {
        arkhe_sql::pool::PgPoolConfig::from_env_or_defaults(8, std::time::Duration::from_secs(5))
    }

    pub async fn connect(database_url: &str) -> Result<Self, String> {
        let pool = Self::pool_config()
            .connect(database_url)
            .await
            .map_err(|e| format!("falha ao conectar ao PostgreSQL de nonces AP2: {e}"))?;
        Ok(Self { pool })
    }

    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Read-only startup readiness probe verifying that the current database
    /// role is neither `SUPERUSER` nor `BYPASSRLS`, `public.ap2_challenge_nonces`
    /// exists, enforces `ENABLE` + `FORCE ROW LEVEL SECURITY`, and grants the
    /// required DML privileges to the current database role (zero runtime DDL).
    pub async fn verify_ready(&self) -> Result<(), String> {
        let (rolname, rolsuper, rolbypassrls): (String, bool, bool) = sqlx::query_as(
            "SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("falha ao inspecionar privilégios da role AP2: {e}"))?;
        if rolsuper || rolbypassrls {
            return Err(format!(
                "FAIL_CLOSED: conexão PostgreSQL de nonces AP2 não pode usar role com SUPERUSER ou BYPASSRLS (role atual: {rolname})"
            ));
        }

        let row: Option<(bool, bool)> = sqlx::query_as(
            r#"
            SELECT
                c.relrowsecurity AND c.relforcerowsecurity,
                has_table_privilege(c.oid, 'SELECT')
                    AND has_table_privilege(c.oid, 'INSERT')
                    AND has_table_privilege(c.oid, 'UPDATE')
                    AND has_table_privilege(c.oid, 'DELETE')
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public'
              AND c.relname = 'ap2_challenge_nonces'
              AND c.relkind IN ('r', 'p')
            "#,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("falha na sonda de prontidão ap2_challenge_nonces: {e}"))?;

        let Some((force_rls, has_privs)) = row else {
            return Err(
                "FAIL_CLOSED: tabela public.ap2_challenge_nonces ausente; execute arkhe-sql-migrate"
                    .into(),
            );
        };
        if !force_rls {
            return Err(
                "FAIL_CLOSED: tabela public.ap2_challenge_nonces sem ENABLE/FORCE ROW LEVEL SECURITY"
                    .into(),
            );
        }
        if !has_privs {
            return Err(
                "FAIL_CLOSED: role PostgreSQL atual sem privilégios SELECT/INSERT/UPDATE/DELETE em ap2_challenge_nonces"
                    .into(),
            );
        }
        Ok(())
    }
}

#[async_trait]
impl Ap2NonceStore for PgAp2NonceStore {
    async fn insert_nonce(
        &self,
        tenant_id: &str,
        role_id: &str,
        nonce: &str,
        issued_at: i64,
        expires_at: i64,
    ) -> Result<(), String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id must be non-empty".into());
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("falha ao iniciar transação de nonce AP2: {e}"))?;
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("falha ao definir app.tenant_id para nonce AP2: {e}"))?;

        // Opportunistic cleanup of expired, unconsumed nonces for this tenant & role.
        let _ = sqlx::query(
            "DELETE FROM ap2_challenge_nonces
             WHERE tenant_id = $1 AND role_id = $2 AND consumed_at IS NULL AND expires_at <= $3",
        )
        .bind(tenant_id)
        .bind(role_id)
        .bind(issued_at)
        .execute(&mut *tx)
        .await;

        sqlx::query(
            "INSERT INTO ap2_challenge_nonces (tenant_id, role_id, nonce, issued_at, expires_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(tenant_id)
        .bind(role_id)
        .bind(nonce)
        .bind(issued_at)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("falha ao persistir nonce de desafio AP2: {e}"))?;

        tx.commit()
            .await
            .map_err(|e| format!("falha ao confirmar transação de nonce AP2: {e}"))?;
        Ok(())
    }

    async fn consume_nonce(
        &self,
        tenant_id: &str,
        role_id: &str,
        nonce: &str,
        now: i64,
    ) -> Result<(), String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id must be non-empty".into());
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("falha ao iniciar transação de consumo AP2: {e}"))?;
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("falha ao definir app.tenant_id para consumo AP2: {e}"))?;

        let consumed: Option<i64> = sqlx::query_scalar(
            "UPDATE ap2_challenge_nonces
             SET consumed_at = $4
             WHERE tenant_id = $1
               AND role_id = $2
               AND nonce = $3
               AND consumed_at IS NULL
               AND expires_at > $4
             RETURNING expires_at",
        )
        .bind(tenant_id)
        .bind(role_id)
        .bind(nonce)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("falha ao consumir nonce de desafio AP2: {e}"))?;

        if consumed.is_some() {
            tx.commit()
                .await
                .map_err(|e| format!("falha ao confirmar consumo de nonce AP2: {e}"))?;
            return Ok(());
        }

        // Distinguish expired vs unknown/already-consumed for clear diagnostics.
        let existing: Option<(i64, Option<i64>)> = sqlx::query_as(
            "SELECT expires_at, consumed_at FROM ap2_challenge_nonces
             WHERE tenant_id = $1 AND role_id = $2 AND nonce = $3",
        )
        .bind(tenant_id)
        .bind(role_id)
        .bind(nonce)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("falha ao consultar nonce de desafio AP2: {e}"))?;

        let _ = tx.rollback().await;

        match existing {
            Some((expires_at, None)) if expires_at <= now => Err("kb+jwt nonce expired".into()),
            _ => Err("unknown or already consumed kb+jwt nonce".into()),
        }
    }
}

pub struct Ap2RoleVerifier {
    role_id: String,
    role_signer: Arc<dyn WerSigner>,
    trusted_issuer_keys: BTreeMap<String, [u8; 32]>,
    trusted_issuer_mldsa65_keys: BTreeMap<String, Vec<u8>>,
    trusted_checkout_keys: BTreeMap<String, [u8; 32]>,
    trusted_checkout_mldsa65_keys: BTreeMap<String, Vec<u8>>,
    pqc_profile: PqcAuthProfile,
    challenge_ttl_secs: i64,
    /// Persistent or in-memory single-use `kb+jwt` challenge nonce store.
    nonce_store: Arc<dyn Ap2NonceStore>,
}

impl Ap2RoleVerifier {
    /// Compatibility constructor for local/unit tests using an in-memory Ed25519 key
    /// and an in-memory nonce store.
    pub fn new(config: Ap2RoleVerifierConfig) -> Result<Self, String> {
        Self::with_nonce_store(config, Arc::new(InMemoryAp2NonceStore::default()))
    }

    pub fn with_pg_nonce_store(
        config: Ap2RoleVerifierConfig,
        nonce_store: PgAp2NonceStore,
    ) -> Result<Self, String> {
        Self::with_nonce_store(config, Arc::new(nonce_store))
    }

    pub fn with_nonce_store(
        config: Ap2RoleVerifierConfig,
        nonce_store: Arc<dyn Ap2NonceStore>,
    ) -> Result<Self, String> {
        Self::new_with_signer_and_store(
            config.role_id,
            Arc::new(InMemoryEd25519Signer::new(config.role_signing_key)),
            config.trusted_issuer_keys,
            config.trusted_checkout_keys,
            nonce_store,
        )
    }

    /// Production constructor backed by a KMS/HSM [`WerSigner`] handle and a
    /// durable [`Ap2NonceStore`] (e.g. [`PgAp2NonceStore`]).
    pub fn new_with_signer_and_store(
        role_id: impl Into<String>,
        role_signer: Arc<dyn WerSigner>,
        trusted_issuer_keys: BTreeMap<String, [u8; 32]>,
        trusted_checkout_keys: BTreeMap<String, [u8; 32]>,
        nonce_store: Arc<dyn Ap2NonceStore>,
    ) -> Result<Self, String> {
        let role_id = role_id.into();
        if role_id.trim().is_empty() {
            return Err("role_id must be non-empty".into());
        }
        if trusted_issuer_keys.is_empty() {
            return Err("at least one trusted issuer key is required".into());
        }
        if trusted_checkout_keys.is_empty() {
            return Err("at least one trusted checkout key is required".into());
        }
        Ok(Self {
            role_id,
            role_signer,
            trusted_issuer_keys,
            trusted_issuer_mldsa65_keys: BTreeMap::new(),
            trusted_checkout_keys,
            trusted_checkout_mldsa65_keys: BTreeMap::new(),
            pqc_profile: PqcAuthProfile::transitional(),
            challenge_ttl_secs: DEFAULT_CHALLENGE_TTL_SECS,
            nonce_store,
        })
    }

    /// Configura o perfil de transição PQC ([`PqcAuthProfile`]) para verificação de JWS/SD-JWT AP2.
    pub fn with_pqc_profile(mut self, profile: PqcAuthProfile) -> Self {
        self.pqc_profile = profile;
        self
    }

    /// Registra uma chave pública ML-DSA-65 confiável para um emissor SD-JWT AP2.
    pub fn with_trusted_issuer_mldsa65_key(
        mut self,
        iss: impl Into<String>,
        pk: Vec<u8>,
    ) -> Result<Self, String> {
        if pk.len() != MLDSA65_PK_LEN {
            return Err(format!(
                "chave pública ML-DSA-65 do emissor deve ter {MLDSA65_PK_LEN} bytes"
            ));
        }
        self.trusted_issuer_mldsa65_keys.insert(iss.into(), pk);
        Ok(self)
    }

    /// Registra uma chave pública ML-DSA-65 confiável para um emissor `checkout_jwt` AP2.
    pub fn with_trusted_checkout_mldsa65_key(
        mut self,
        iss: impl Into<String>,
        pk: Vec<u8>,
    ) -> Result<Self, String> {
        if pk.len() != MLDSA65_PK_LEN {
            return Err(format!(
                "chave pública ML-DSA-65 do checkout deve ter {MLDSA65_PK_LEN} bytes"
            ));
        }
        self.trusted_checkout_mldsa65_keys.insert(iss.into(), pk);
        Ok(self)
    }

    pub fn with_challenge_ttl(mut self, ttl_secs: i64) -> Result<Self, String> {
        if ttl_secs <= 0 || ttl_secs > 3600 {
            return Err("challenge_ttl_secs must be between 1 and 3600".into());
        }
        self.challenge_ttl_secs = ttl_secs;
        Ok(self)
    }

    pub fn role_id(&self) -> &str {
        &self.role_id
    }

    pub fn role_public_key(&self) -> [u8; 32] {
        self.role_signer.public_key()
    }

    fn generate_nonce_material(now: i64, ttl_secs: i64) -> Result<(String, i64), String> {
        if now < 0 {
            return Err("negative challenge timestamp".into());
        }
        let expires_at = now
            .checked_add(ttl_secs)
            .ok_or("challenge expiration overflow")?;
        let mut raw = [0u8; 32];
        // uuidv4-allow: security-token (entropia CSPRNG de challenge/nonce AP2)
        raw[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        // uuidv4-allow: security-token (entropia CSPRNG de challenge/nonce AP2)
        raw[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        Ok((b64url_encode(&raw), expires_at))
    }

    /// Issue a fresh single-use `kb+jwt` challenge nonce persisted in `nonce_store`.
    pub async fn issue_challenge(
        &self,
        tenant_id: &str,
        now: i64,
    ) -> Result<Ap2ChallengeResponse, String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id must be non-empty".into());
        }
        let (nonce, expires_at) = Self::generate_nonce_material(now, self.challenge_ttl_secs)?;
        self.nonce_store
            .insert_nonce(tenant_id, &self.role_id, &nonce, now, expires_at)
            .await?;
        Ok(Ap2ChallengeResponse {
            nonce,
            issued_at: now,
            expires_at,
            aud: self.role_id.clone(),
        })
    }

    /// Alias for [`Self::issue_challenge`].
    pub async fn issue_challenge_async(
        &self,
        tenant_id: &str,
        now: i64,
    ) -> Result<Ap2ChallengeResponse, String> {
        self.issue_challenge(tenant_id, now).await
    }

    async fn consume_nonce(&self, tenant_id: &str, nonce: &str, now: i64) -> Result<(), String> {
        self.nonce_store
            .consume_nonce(tenant_id, &self.role_id, nonce, now)
            .await
    }

    /// Alias for [`Self::attest`].
    pub async fn attest_async(
        &self,
        tenant_id: &str,
        req: &Ap2AttestRequest,
    ) -> Result<Ap2AttestResponse, String> {
        self.attest(tenant_id, req).await
    }

    /// Validate raw SD-JWT(s), selective disclosures, KB-JWT (including single-use
    /// challenge nonce consumption), and checkout JWT, enforce AP2 v0.2 constraints,
    /// and emit a signed `Ap2RoleAttestation`.
    pub async fn attest(
        &self,
        tenant_id: &str,
        req: &Ap2AttestRequest,
    ) -> Result<Ap2AttestResponse, String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id must be non-empty".into());
        }
        if req.principal.trim().is_empty() || req.policy_digest == Digest32::ZERO {
            return Err("principal inválido ou policy_digest zerado".into());
        }
        if req.now < 0 {
            return Err("timestamp de avaliação negativo".into());
        }
        let closed = verify_sd_jwt(
            &req.closed_sd_jwt,
            &self.trusted_issuer_keys,
            &self.trusted_issuer_mldsa65_keys,
            &self.pqc_profile,
            &self.role_id,
            req.now,
        )?;
        self.consume_nonce(tenant_id, &closed.kb_nonce, req.now)
            .await?;
        let open_verified = match (&req.flow, &req.open_sd_jwt) {
            (Ap2Flow::Direct, None) => None,
            (Ap2Flow::Autonomous, Some(open_token)) => {
                let open = verify_sd_jwt(
                    open_token,
                    &self.trusted_issuer_keys,
                    &self.trusted_issuer_mldsa65_keys,
                    &self.pqc_profile,
                    &self.role_id,
                    req.now,
                )?;
                self.consume_nonce(tenant_id, &open.kb_nonce, req.now)
                    .await?;
                Some(open)
            }
            _ => {
                return Err("incompatibilidade entre flow e presença de open_sd_jwt".into());
            }
        };

        // Verify signed checkout_jwt against configured Shopping Agent / Merchant keys.
        let checkout_iss = peek_jws_iss(&req.checkout_jwt)?;
        let checkout_ed = self.trusted_checkout_keys.get(&checkout_iss).copied();
        let checkout_pqc = self
            .trusted_checkout_mldsa65_keys
            .get(&checkout_iss)
            .cloned();
        if checkout_ed.is_none() && checkout_pqc.is_none() {
            return Err(format!("emissor de checkout não confiável: {checkout_iss}"));
        }
        let checkout_key = Ap2JwsVerifyingKey {
            ed25519: checkout_ed,
            ml_dsa_65: checkout_pqc,
        };
        let checkout_claims = verify_jws_with_profile(
            &req.checkout_jwt,
            &checkout_key,
            &[],
            &self.pqc_profile,
            req.now,
        )?;
        let checkout_sha256 = sha256(req.checkout_jwt.as_bytes());

        // Extract payment execution fields strictly from verified SD-JWT claims.
        let network = require_str(&closed.claims, "network")?.to_owned();
        let payee = require_str(&closed.claims, "payee")?.to_owned();
        let currency = require_str(&closed.claims, "currency")?.to_owned();
        if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err("currency deve ser um código ISO-4217 de 3 letras maiúsculas".into());
        }
        let amount_minor = closed
            .claims
            .get("amount_minor")
            .and_then(Value::as_u64)
            .filter(|&a| a > 0)
            .ok_or("amount_minor deve ser um inteiro positivo")?;
        let instrument_digest = Digest32(require_hex_32(&closed.claims, "instrument_digest")?);
        if instrument_digest == Digest32::ZERO {
            return Err("instrument_digest não pode ser zerado".into());
        }
        let bound_checkout_sha256 = require_hex_32(&closed.claims, "checkout_sha256")?;
        if bound_checkout_sha256 != checkout_sha256 {
            return Err(
                "checkout_sha256 do mandato fechado não corresponde ao checkout_jwt".into(),
            );
        }

        // Cross-check checkout JWT claims against closed mandate payment execution.
        let co_payee = require_str(&checkout_claims, "payee")?;
        let co_currency = require_str(&checkout_claims, "currency")?;
        let co_amount = checkout_claims
            .get("amount_minor")
            .and_then(Value::as_u64)
            .ok_or("checkout_jwt sem o campo amount_minor")?;
        if co_payee != payee || co_currency != currency || co_amount != amount_minor {
            return Err(
                "os termos do checkout_jwt não correspondem à execução do mandato fechado".into(),
            );
        }
        if let Some(co_network) = checkout_claims.get("network").and_then(Value::as_str) {
            if co_network != network {
                return Err("a rede do checkout_jwt não corresponde ao mandato fechado".into());
            }
        }

        // Validate Direct vs Autonomous flow and open mandate constraints.
        let (open_sha256, open_issued_at) = match (&req.flow, &req.open_sd_jwt, open_verified) {
            (Ap2Flow::Direct, None, None) => (None, None),
            (Ap2Flow::Autonomous, Some(open_token), Some(open)) => {
                if open.iat >= closed.iat {
                    return Err(
                        "o mandato aberto deve ser emitido estritamente antes do mandato fechado"
                            .into(),
                    );
                }
                if let Some(max_amount) =
                    open.claims.get("max_amount_minor").and_then(Value::as_u64)
                {
                    if amount_minor > max_amount {
                        return Err(
                            "o valor do mandato fechado excede o teto do mandato aberto".into()
                        );
                    }
                }
                if let Some(open_currency) = open.claims.get("currency").and_then(Value::as_str) {
                    if open_currency != currency {
                        return Err("a moeda do mandato fechado viola o mandato aberto".into());
                    }
                }
                if let Some(open_network) = open.claims.get("network").and_then(Value::as_str) {
                    if open_network != network {
                        return Err("a rede do mandato fechado viola o mandato aberto".into());
                    }
                }
                if let Some(open_payee) = open.claims.get("payee").and_then(Value::as_str) {
                    if open_payee != payee {
                        return Err(
                            "o beneficiário do mandato fechado viola o mandato aberto".into()
                        );
                    }
                }
                (Some(sha256(open_token.as_bytes())), Some(open.iat))
            }
            _ => {
                return Err("incompatibilidade entre flow e presença de open_sd_jwt".into());
            }
        };

        let closed_mandate_id = derive_closed_mandate_id(&closed.iss, &closed.jti);
        let execution = PaymentExecution {
            network,
            payee,
            currency,
            amount_minor,
            instrument_digest,
            checkout_sha256,
        };
        let role = Ap2RoleAttestation {
            bridge_profile: payment::BRIDGE.into(),
            ap2_version: "0.2".into(),
            role_id: self.role_id.clone(),
            flow: req.flow.clone(),
            principal: req.principal.clone(),
            operation_id: req.operation_id,
            policy_digest: req.policy_digest,
            closed_sha256: sha256(req.closed_sd_jwt.as_bytes()),
            closed_mandate_id,
            open_sha256,
            execution,
            signatures_validated: true,
            constraints_validated: true,
            checkout_binding_validated: true,
            open_issued_at,
            closed_issued_at: closed.iat,
            validated_at: req.now,
            expires_at: closed.exp,
        };
        let role_signature = self
            .role_signer
            .sign(&role.digest().0)
            .await
            .map_err(|e| format!("FAIL_CLOSED: assinatura de atestação AP2 via KMS falhou: {e}"))?
            .to_vec();
        Ok(Ap2AttestResponse {
            role,
            role_signature,
        })
    }
}

async fn health_handler() -> Json<Value> {
    Json(serde_json::json!({
        "status": "ok",
        "bridge_profile": payment::BRIDGE,
        "ap2_version": "0.2"
    }))
}

fn resolve_authenticated_ap2_tenant(
    headers: &HeaderMap,
    auth: &AuthenticatedActor,
    locale: arkhe_l10n::Locale,
) -> Result<String, HttpApiError> {
    let actor = auth.actor.trim();
    if actor.is_empty() {
        return Err(HttpApiError::new(
            StatusCode::UNAUTHORIZED,
            locale,
            "AUTH_REQUIRED",
            "http.error.AUTH_REQUIRED",
        ));
    }
    if let Some(raw_header) = headers.get("x-tenant-id") {
        let claimed = raw_header.to_str().map(str::trim).map_err(|_| {
            HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "TENANT_MISMATCH",
                "http.error.AUTHORIZATION_REJECTED",
            )
        })?;
        if claimed != actor {
            return Err(HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "TENANT_MISMATCH",
                "http.error.AUTHORIZATION_REJECTED",
            ));
        }
    }
    Ok(actor.to_owned())
}

#[derive(Debug, Clone)]
struct AuthenticatedAp2Tenant(String);

fn authenticate_ap2_service_request(
    headers: &HeaderMap,
    method: &axum::http::Method,
    auth_config: &HttpAuthConfig,
    locale: arkhe_l10n::Locale,
) -> Result<String, HttpApiError> {
    let auth = authenticate_delegated_bearer(
        headers,
        DelegatedAuthPolicy {
            delegation_key: auth_config.delegation_key.as_deref(),
            allow_static_dev_token: false,
            static_token: "",
            static_actor: "",
            jti_replay_cache: &auth_config.jti_replay_cache,
            fencing_epoch_guard: &auth_config.fencing_epoch_guard,
            require_fencing_epoch: crate::http_auth::is_mutating_http_method(method),
        },
        locale,
    )?;
    auth.require_scope(AP2_SCOPE_ATTEST, locale)?;
    resolve_authenticated_ap2_tenant(headers, &auth, locale)
}

async fn ap2_service_auth_middleware(
    State(state): State<Arc<Ap2RoleServiceState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let locale = resolve_locale(request.headers());
    match authenticate_ap2_service_request(request.headers(), request.method(), &state.auth, locale)
    {
        Ok(tenant_id) => {
            request
                .extensions_mut()
                .insert(AuthenticatedAp2Tenant(tenant_id));
            next.run(request).await
        }
        Err(err) => err.into_response(),
    }
}

async fn challenge_handler(
    State(state): State<Arc<Ap2RoleServiceState>>,
    Extension(AuthenticatedAp2Tenant(tenant_id)): Extension<AuthenticatedAp2Tenant>,
    headers: HeaderMap,
) -> Result<Json<Ap2ChallengeResponse>, HttpApiError> {
    let locale = resolve_locale(&headers);
    let now = current_unix_secs().map_err(|_| {
        HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "CLOCK_UNAVAILABLE",
            "http.error.CLOCK_UNAVAILABLE",
        )
    })?;
    state
        .verifier
        .issue_challenge_async(&tenant_id, now)
        .await
        .map(Json)
        .map_err(|_| {
            HttpApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                locale,
                "AP2_CHALLENGE_FAILED",
                "http.error.AP2_CHALLENGE_FAILED",
            )
        })
}

async fn attest_handler(
    State(state): State<Arc<Ap2RoleServiceState>>,
    Extension(AuthenticatedAp2Tenant(tenant_id)): Extension<AuthenticatedAp2Tenant>,
    headers: HeaderMap,
    Json(mut req): Json<Ap2AttestRequest>,
) -> Result<Json<Ap2AttestResponse>, HttpApiError> {
    let locale = resolve_locale(&headers);
    let server_now = current_unix_secs().map_err(|_| {
        HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "CLOCK_UNAVAILABLE",
            "http.error.CLOCK_UNAVAILABLE",
        )
    })?;
    req.now = server_now;
    state
        .verifier
        .attest_async(&tenant_id, &req)
        .await
        .map(Json)
        .map_err(|_| {
            HttpApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                locale,
                "AP2_ATTESTATION_REJECTED",
                "http.error.AP2_ATTESTATION_REJECTED",
            )
        })
}

struct Ap2RoleServiceState {
    verifier: Arc<Ap2RoleVerifier>,
    auth: Arc<HttpAuthConfig>,
}

/// Axum router exposing the external AP2 v0.2 role verifier HTTP service.
pub fn ap2_role_service_router(
    verifier: Arc<Ap2RoleVerifier>,
    auth_config: Arc<HttpAuthConfig>,
) -> Router {
    let state = Arc::new(Ap2RoleServiceState {
        verifier,
        auth: auth_config,
    });
    let protected = Router::new()
        .route("/v1/ap2/challenge", post(challenge_handler))
        .route("/v1/ap2/attest", post(attest_handler))
        .layer(DefaultBodyLimit::max(AP2_MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            ap2_service_auth_middleware,
        ))
        .with_state(state);
    Router::new()
        .route("/health", get(health_handler))
        .merge(protected)
}

/// HTTP client connector for talking to an external AP2 v0.2 role service.
#[derive(Clone)]
pub struct HttpAp2RoleConnector {
    base_url: String,
    client: reqwest::Client,
    delegation_key: Vec<u8>,
    issuer: String,
    fencing_epoch: Arc<std::sync::atomic::AtomicU64>,
}

impl HttpAp2RoleConnector {
    pub fn new(base_url: impl Into<String>, delegation_key: Vec<u8>) -> Result<Self, String> {
        let base_url = base_url.into().trim().trim_end_matches('/').to_owned();
        validate_service_url(&base_url)
            .map_err(|e| format!("AP2 role connector base_url inválido: {e}"))?;
        if delegation_key.is_empty() || delegation_key.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(
                "FAIL_CLOSED: chave de delegação HMAC-SHA256 é obrigatória no HttpAp2RoleConnector"
                    .into(),
            );
        }
        let client = build_hardened_http_client(
            Some(std::time::Duration::from_secs(10)),
            "AP2 role connector",
        )?;
        Ok(Self {
            base_url,
            client,
            delegation_key,
            issuer: "arkhe-runtime".to_owned(),
            fencing_epoch: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn next_fencing_epoch(&self) -> u64 {
        let now_micros = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros().clamp(1, u64::MAX as u128) as u64)
            .unwrap_or(1);
        let mut prev = self.fencing_epoch.load(std::sync::atomic::Ordering::SeqCst);
        loop {
            let next = prev.saturating_add(1).max(now_micros);
            match self.fencing_epoch.compare_exchange_weak(
                prev,
                next,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            ) {
                Ok(_) => return next,
                Err(actual) => prev = actual,
            }
        }
    }

    fn mint_delegated_bearer(&self, tenant_id: &str) -> Result<String, String> {
        let tenant = tenant_id.trim();
        if tenant.is_empty() {
            return Err("tenant_id must be non-empty".into());
        }
        let now = current_unix_secs()?;
        let claims = DelegatedRuntimeTokenClaims {
            tenant_id: tenant.to_owned(),
            iss: self.issuer.clone(),
            aud: RUNTIME_TOKEN_AUDIENCE.to_owned(),
            scope: AP2_SCOPE_ATTEST.to_owned(),
            iat: now,
            exp: now + 60,
            // uuidv4-allow: security-token (jti criptográfico anti-replay de token delegado)
            jti: uuid::Uuid::new_v4().to_string(),
        };
        sign_delegated_runtime_token(&claims, &self.delegation_key)
            .map_err(|e| format!("falha ao assinar token delegado AP2: {e}"))
    }

    pub async fn request_challenge(&self, tenant_id: &str) -> Result<Ap2ChallengeResponse, String> {
        let url = format!("{}/v1/ap2/challenge", self.base_url);
        let token = self.mint_delegated_bearer(tenant_id)?;
        let epoch = self.next_fencing_epoch();
        let req = self
            .client
            .post(&url)
            .bearer_auth(&token)
            .header(crate::http_auth::HEADER_FENCING_EPOCH, epoch.to_string());
        let resp = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        )
        .send()
        .await
        .map_err(|e| format!("AP2 role service challenge request failed: {e}"))?;
        let status = resp.status();
        let body_bytes =
            read_http_body_bounded(resp, MAX_HTTP_RESPONSE_BYTES, "AP2 role service").await?;
        if !status.is_success() {
            let body = String::from_utf8_lossy(&body_bytes);
            return Err(format!(
                "AP2 role service rejected challenge ({status}): {body}"
            ));
        }
        serde_json::from_slice::<Ap2ChallengeResponse>(&body_bytes)
            .map_err(|e| format!("invalid AP2 role challenge response: {e}"))
    }

    pub async fn request_attestation(
        &self,
        tenant_id: &str,
        request: &Ap2AttestRequest,
    ) -> Result<Ap2AttestResponse, String> {
        let url = format!("{}/v1/ap2/attest", self.base_url);
        let token = self.mint_delegated_bearer(tenant_id)?;
        let epoch = self.next_fencing_epoch();
        let req = self
            .client
            .post(&url)
            .bearer_auth(&token)
            .header(crate::http_auth::HEADER_FENCING_EPOCH, epoch.to_string())
            .json(request);
        let resp = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        )
        .send()
        .await
        .map_err(|e| format!("AP2 role service request failed: {e}"))?;
        let status = resp.status();
        let body_bytes =
            read_http_body_bounded(resp, MAX_HTTP_RESPONSE_BYTES, "AP2 role service").await?;
        if !status.is_success() {
            let body = String::from_utf8_lossy(&body_bytes);
            return Err(format!("AP2 role service rejected ({status}): {body}"));
        }
        serde_json::from_slice::<Ap2AttestResponse>(&body_bytes)
            .map_err(|e| format!("invalid AP2 role attestation response: {e}"))
    }
}

struct RuntimeAp2ProxyState {
    connector: HttpAp2RoleConnector,
    auth: Arc<HttpAuthConfig>,
}

fn authenticate_proxy_request(
    headers: &HeaderMap,
    method: &axum::http::Method,
    auth_config: &HttpAuthConfig,
    locale: arkhe_l10n::Locale,
) -> Result<String, HttpApiError> {
    let auth = authenticate_delegated_bearer(
        headers,
        DelegatedAuthPolicy {
            delegation_key: auth_config.delegation_key.as_deref(),
            allow_static_dev_token: auth_config.allow_static_dev_token,
            static_token: &auth_config.static_token,
            static_actor: &auth_config.static_actor,
            jti_replay_cache: &auth_config.jti_replay_cache,
            fencing_epoch_guard: &auth_config.fencing_epoch_guard,
            require_fencing_epoch: crate::http_auth::is_mutating_http_method(method),
        },
        locale,
    )?;
    resolve_authenticated_ap2_tenant(headers, &auth, locale)
}

fn check_proxy_bearer(
    headers: &HeaderMap,
    expected_token: &str,
    locale: arkhe_l10n::Locale,
) -> Result<(), HttpApiError> {
    if !crate::http_auth::verify_bearer_token(headers, expected_token) {
        return Err(HttpApiError::new(
            StatusCode::UNAUTHORIZED,
            locale,
            "AUTH_REQUIRED",
            "http.error.AUTH_REQUIRED",
        ));
    }
    Ok(())
}

async fn ap2_proxy_auth_middleware(
    State(state): State<Arc<RuntimeAp2ProxyState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let locale = resolve_locale(request.headers());
    match authenticate_proxy_request(request.headers(), request.method(), &state.auth, locale) {
        Ok(tenant_id) => {
            request
                .extensions_mut()
                .insert(AuthenticatedAp2Tenant(tenant_id));
            next.run(request).await
        }
        Err(err) => err.into_response(),
    }
}

async fn runtime_ap2_challenge_handler(
    State(state): State<Arc<RuntimeAp2ProxyState>>,
    Extension(AuthenticatedAp2Tenant(tenant_id)): Extension<AuthenticatedAp2Tenant>,
    headers: HeaderMap,
) -> Result<Json<Ap2ChallengeResponse>, HttpApiError> {
    let locale = resolve_locale(&headers);
    state
        .connector
        .request_challenge(&tenant_id)
        .await
        .map(Json)
        .map_err(|_| {
            HttpApiError::new(
                StatusCode::BAD_GATEWAY,
                locale,
                "AP2_UPSTREAM_FAILED",
                "http.error.AP2_UPSTREAM_FAILED",
            )
        })
}

async fn runtime_ap2_attest_handler(
    State(state): State<Arc<RuntimeAp2ProxyState>>,
    Extension(AuthenticatedAp2Tenant(tenant_id)): Extension<AuthenticatedAp2Tenant>,
    headers: HeaderMap,
    Json(mut req): Json<Ap2AttestRequest>,
) -> Result<Json<Ap2AttestResponse>, HttpApiError> {
    let locale = resolve_locale(&headers);
    let server_now = current_unix_secs().map_err(|_| {
        HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "CLOCK_UNAVAILABLE",
            "http.error.CLOCK_UNAVAILABLE",
        )
    })?;
    req.now = server_now;
    state
        .connector
        .request_attestation(&tenant_id, &req)
        .await
        .map(Json)
        .map_err(|err| {
            if err.contains("422") {
                HttpApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    locale,
                    "AP2_ATTESTATION_REJECTED",
                    "http.error.AP2_ATTESTATION_REJECTED",
                )
            } else {
                HttpApiError::new(
                    StatusCode::BAD_GATEWAY,
                    locale,
                    "AP2_UPSTREAM_FAILED",
                    "http.error.AP2_UPSTREAM_FAILED",
                )
            }
        })
}

/// Authenticated runtime routes (`/v1/ap2/challenge` and `/v1/ap2/attest`) that
/// delegate to the external `arkhe-ap2-role` service via `HttpAp2RoleConnector`.
pub fn ap2_role_client_router(connector: HttpAp2RoleConnector, api_token: String) -> Router {
    let auth_config = Arc::new(HttpAuthConfig {
        static_token: api_token,
        static_actor: String::new(),
        allow_static_dev_token: false,
        delegation_key: Some(connector.delegation_key.clone()),
        jti_replay_cache: Arc::new(JtiReplayCache::default()),
        fencing_epoch_guard: Arc::new(FencingEpochGuard::default()),
    });
    ap2_role_client_router_with_auth(connector, auth_config)
}

/// Authenticated runtime routes (`/v1/ap2/challenge` and `/v1/ap2/attest`) applying
/// explicit [`HttpAuthConfig`] delegated authentication policy.
pub fn ap2_role_client_router_with_auth(
    connector: HttpAp2RoleConnector,
    auth_config: Arc<HttpAuthConfig>,
) -> Router {
    let state = Arc::new(RuntimeAp2ProxyState {
        connector,
        auth: auth_config,
    });
    Router::new()
        .route("/v1/ap2/challenge", post(runtime_ap2_challenge_handler))
        .route("/v1/ap2/attest", post(runtime_ap2_attest_handler))
        .layer(DefaultBodyLimit::max(AP2_MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            ap2_proxy_auth_middleware,
        ))
        .with_state(state)
}

/// Returns `true` when `ARKHE_REQUIRE_AP2` or `ARKHE_AP2_REQUIRED` is set to a truthy value.
pub fn is_ap2_required_from_env() -> bool {
    for var in ["ARKHE_REQUIRE_AP2", "ARKHE_AP2_REQUIRED"] {
        if let Ok(raw) = std::env::var(var) {
            if matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            ) {
                return true;
            }
        }
    }
    false
}

/// Build the runtime's `/v1/ap2/*` router from `ARKHE_AP2_ROLE_URL`, failing
/// closed when `required` is `true` and `ARKHE_AP2_ROLE_URL` is absent or empty.
pub fn build_required_ap2_role_router_from_env(
    api_token: &str,
    required: bool,
) -> Result<Option<(String, Router)>, String> {
    let url = std::env::var("ARKHE_AP2_ROLE_URL").ok();
    build_required_ap2_role_router(url.as_deref(), api_token, required)
}

fn resolve_connector_delegation_key(fallback_token: &str) -> Vec<u8> {
    for var in [
        "ARKHE_AP2_ROLE_DELEGATION_KEY",
        "ARKHE_RUNTIME_DELEGATION_KEY",
    ] {
        if let Ok(raw) = std::env::var(var) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return trimmed.as_bytes().to_vec();
            }
        }
    }
    fallback_token.trim().as_bytes().to_vec()
}

/// Build the runtime's `/v1/ap2/*` router from an explicit optional URL, failing
/// closed when `required` is `true` and the URL is absent or empty.
pub fn build_required_ap2_role_router(
    role_url: Option<&str>,
    api_token: &str,
    required: bool,
) -> Result<Option<(String, Router)>, String> {
    let trimmed = role_url.map(str::trim).filter(|s| !s.is_empty());
    let Some(trimmed) = trimmed else {
        if required {
            return Err("ARKHE_AP2_ROLE_URL is required when AP2 verification is enabled".into());
        }
        return Ok(None);
    };
    let delegation_key = resolve_connector_delegation_key(api_token);
    let connector = HttpAp2RoleConnector::new(trimmed, delegation_key)?;
    let base_url = connector.base_url().to_owned();
    let router = ap2_role_client_router(connector, api_token.to_owned());
    Ok(Some((base_url, router)))
}

/// Explicit startup policy controlling how `arkhe-runtime` handles an unset `ARKHE_AP2_ROLE_URL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ap2MountPolicy {
    /// Default fail-closed production posture: refuse startup when `ARKHE_AP2_ROLE_URL` is unset.
    Required,
    /// Mount `/v1/ap2/challenge` and `/v1/ap2/attest` returning `503 Service Unavailable`.
    FailClosed503,
    /// Explicitly disable AP2 routes (only when operator explicitly opts out).
    Disabled,
}

impl Ap2MountPolicy {
    pub fn from_env() -> Result<Self, String> {
        match std::env::var("ARKHE_AP2_POLICY")
            .ok()
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("") | Some("required") => Ok(Self::Required),
            Some("fail_closed_503") | Some("503") | Some("unavailable") => Ok(Self::FailClosed503),
            Some("disabled") => Ok(Self::Disabled),
            Some(other) => Err(format!(
                "FAIL_CLOSED: valor inválido para ARKHE_AP2_POLICY '{other}' (esperado: required, fail_closed_503 ou disabled)"
            )),
        }
    }
}

async fn runtime_ap2_unconfigured_handler(
    State(api_token): State<Arc<String>>,
    headers: HeaderMap,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    check_proxy_bearer(&headers, &api_token, locale)?;
    Err(HttpApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        locale,
        "AP2_ROLE_UNCONFIGURED",
        "http.error.AP2_ROLE_UNCONFIGURED",
    ))
}

/// Fail-closed `/v1/ap2/*` router returning `503 Service Unavailable` when AP2 is unconfigured.
pub fn ap2_role_unconfigured_router(api_token: String) -> Router {
    let token = Arc::new(api_token);
    Router::new()
        .route("/v1/ap2/challenge", post(runtime_ap2_unconfigured_handler))
        .route("/v1/ap2/attest", post(runtime_ap2_unconfigured_handler))
        .with_state(token)
}

/// Build the runtime's `/v1/ap2/*` router according to an explicit [`Ap2MountPolicy`].
pub fn build_ap2_role_router_with_policy(
    role_url: Option<&str>,
    policy: Ap2MountPolicy,
    api_token: &str,
) -> Result<Option<(String, Router)>, String> {
    if let Some(raw) = role_url {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let delegation_key = resolve_connector_delegation_key(api_token);
            let connector = HttpAp2RoleConnector::new(trimmed, delegation_key)?;
            let base_url = connector.base_url().to_owned();
            let router = ap2_role_client_router(connector, api_token.to_owned());
            return Ok(Some((base_url, router)));
        }
    }
    match policy {
        Ap2MountPolicy::Required => Err(
            "FAIL_CLOSED: ARKHE_AP2_ROLE_URL é obrigatório com ARKHE_AP2_POLICY=required; configure ARKHE_AP2_ROLE_URL ou defina explicitamente ARKHE_AP2_POLICY=fail_closed_503|disabled".into(),
        ),
        Ap2MountPolicy::FailClosed503 => Ok(Some((
            "unconfigured:503".to_owned(),
            ap2_role_unconfigured_router(api_token.to_owned()),
        ))),
        Ap2MountPolicy::Disabled => Ok(None),
    }
}

/// Build the runtime's `/v1/ap2/*` router from `ARKHE_AP2_ROLE_URL` and `ARKHE_AP2_POLICY`.
///
/// Defaults to [`Ap2MountPolicy::Required`] (fail-closed at startup if `ARKHE_AP2_ROLE_URL` is unset).
pub fn build_ap2_role_router_from_env(api_token: &str) -> Result<Option<(String, Router)>, String> {
    build_required_ap2_role_router_from_env(api_token, false)
}

/// Build the runtime's `/v1/ap2/*` router from `ARKHE_AP2_ROLE_URL`, failing
/// closed when `required` is `true` and `ARKHE_AP2_ROLE_URL` is absent or empty.
pub fn build_ap2_role_router_from_env_strict(
    api_token: &str,
    required: bool,
) -> Result<Option<(String, Router)>, String> {
    build_required_ap2_role_router_from_env(api_token, required)
        .map_err(|err| format!("FAIL_CLOSED: {err}"))
}

/// Helper to sign a compact EdDSA JWS (used for issuing real SD-JWTs, KB-JWTs, and checkout JWTs).
pub fn sign_eddsa_jws(
    typ: Option<&str>,
    payload: &Value,
    signing_key: &SigningKey,
) -> Result<String, String> {
    let mut header = Map::new();
    header.insert("alg".into(), Value::String("EdDSA".into()));
    if let Some(t) = typ {
        header.insert("typ".into(), Value::String(t.into()));
    }
    let header_b64 = b64url_encode(
        &serde_json::to_vec(&Value::Object(header)).map_err(|e| format!("header encode: {e}"))?,
    );
    let payload_b64 =
        b64url_encode(&serde_json::to_vec(payload).map_err(|e| format!("payload encode: {e}"))?);
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = b64url_encode(&sig.to_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Assina um JWS compacto no perfil híbrido `Ed25519+ML-DSA-65` sob [`FIPS204_CTX_AUTH_AP2_JWS_V1`].
pub fn sign_hybrid_jws(
    typ: Option<&str>,
    payload: &Value,
    ed25519_key: &SigningKey,
    mldsa65_sk: &[u8],
) -> Result<String, String> {
    let mut header = Map::new();
    header.insert(
        "alg".into(),
        Value::String(TokenAlg::HYBRID_ED25519_ML_DSA_65.jws_alg().into()),
    );
    if let Some(t) = typ {
        header.insert("typ".into(), Value::String(t.into()));
    }
    let header_b64 = b64url_encode(
        &serde_json::to_vec(&Value::Object(header)).map_err(|e| format!("header encode: {e}"))?,
    );
    let payload_b64 =
        b64url_encode(&serde_json::to_vec(payload).map_err(|e| format!("payload encode: {e}"))?);
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = sign_hybrid_ed25519_ml_dsa_65(
        &ed25519_key.to_bytes(),
        mldsa65_sk,
        signing_input.as_bytes(),
        FIPS204_CTX_AUTH_AP2_JWS_V1,
    )
    .map_err(|e| format!("falha ao assinar JWS híbrido: {e}"))?;
    Ok(format!("{signing_input}.{}", b64url_encode(&sig)))
}

/// Assina um JWS compacto em `ML-DSA-65` puro sob [`FIPS204_CTX_AUTH_AP2_JWS_V1`].
pub fn sign_ml_dsa_65_jws(
    typ: Option<&str>,
    payload: &Value,
    mldsa65_sk: &[u8],
) -> Result<String, String> {
    let mut header = Map::new();
    header.insert(
        "alg".into(),
        Value::String(TokenAlg::ML_DSA_65.jws_alg().into()),
    );
    if let Some(t) = typ {
        header.insert("typ".into(), Value::String(t.into()));
    }
    let header_b64 = b64url_encode(
        &serde_json::to_vec(&Value::Object(header)).map_err(|e| format!("header encode: {e}"))?,
    );
    let payload_b64 =
        b64url_encode(&serde_json::to_vec(payload).map_err(|e| format!("payload encode: {e}"))?);
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = sign_ml_dsa_65(
        mldsa65_sk,
        signing_input.as_bytes(),
        FIPS204_CTX_AUTH_AP2_JWS_V1,
    )
    .map_err(|e| format!("falha ao assinar JWS ML-DSA-65: {e}"))?;
    Ok(format!("{signing_input}.{}", b64url_encode(&sig)))
}

/// Build an RFC 9901 selective disclosure string (`base64url([salt, name, value])`) and its SHA-256 digest.
pub fn make_sd_disclosure(
    salt: &str,
    name: &str,
    value: Value,
) -> Result<(String, String), String> {
    let arr = serde_json::json!([salt, name, value]);
    let raw = serde_json::to_vec(&arr).map_err(|e| format!("disclosure encode: {e}"))?;
    let encoded = b64url_encode(&raw);
    let digest = b64url_encode(&sha256(encoded.as_bytes()));
    Ok((encoded, digest))
}

/// Build a complete signed SD-JWT + Key Binding JWT (`<issuer_jwt>~<d1>~...~<kb_jwt>`).
#[allow(clippy::too_many_arguments)]
pub fn build_signed_sd_jwt(
    issuer_key: &SigningKey,
    holder_key: &SigningKey,
    iss: &str,
    jti: &str,
    iat: i64,
    exp: i64,
    disclosures: &[(String, String)],
    aud: &str,
    kb_nonce: &str,
    kb_iat: i64,
) -> Result<String, String> {
    let sd_digests: Vec<Value> = disclosures
        .iter()
        .map(|(_, d)| Value::String(d.clone()))
        .collect();
    let holder_x = b64url_encode(&holder_key.verifying_key().to_bytes());
    let payload = serde_json::json!({
        "iss": iss,
        "vct": AP2_V02_VCT_URI,
        "jti": jti,
        "iat": iat,
        "exp": exp,
        "_sd_alg": "sha-256",
        "_sd": sd_digests,
        "cnf": {
            "jwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": holder_x
            }
        }
    });
    let issuer_jwt = sign_eddsa_jws(Some("dc+sd-jwt"), &payload, issuer_key)?;
    let mut prefix = String::new();
    prefix.push_str(&issuer_jwt);
    prefix.push('~');
    for (enc, _) in disclosures {
        prefix.push_str(enc);
        prefix.push('~');
    }
    let sd_hash = b64url_encode(&sha256(prefix.as_bytes()));
    let kb_payload = serde_json::json!({
        "aud": aud,
        "nonce": kb_nonce,
        "iat": kb_iat,
        "sd_hash": sd_hash
    });
    let kb_jwt = sign_eddsa_jws(Some("kb+jwt"), &kb_payload, holder_key)?;
    Ok(format!("{prefix}{kb_jwt}"))
}

#[cfg(test)]
mod pgbouncer_pool_tests {
    use super::*;

    #[test]
    fn pg_pool_config_disables_statement_cache_for_pgbouncer() {
        let cfg = PgAp2NonceStore::pool_config();
        assert_eq!(cfg.statement_cache_capacity, 0);
        let opts = cfg
            .with_runtime_env(arkhe_sql::pool::RuntimeDbEnv::Development)
            .connect_options("postgres://arkhe:secret@127.0.0.1:6432/arkhe")
            .expect("PgConnectOptions válido");
        assert!(
            format!("{opts:?}").contains("statement_cache_capacity: 0"),
            "PgAp2NonceStore deve desabilitar statement_cache_capacity para PgBouncer, obtido: {opts:?}"
        );
    }

    #[test]
    fn ap2_jws_accepts_hybrid_and_mldsa65_and_rejects_ed25519_under_pqc_strict() {
        let ed_sk = SigningKey::from_bytes(&[0x41u8; 32]);
        let ed_pk = ed_sk.verifying_key().to_bytes();
        let (pqc_pk, pqc_sk) = arkhe_core::pqc_auth::keygen_ml_dsa_65_from_seed(&[0x42u8; 32]);
        let payload = serde_json::json!({
            "iss": "https://checkout.arkhe.cloud",
            "payee": "merchant-1",
            "currency": "BRL",
            "amount_minor": 1000
        });
        let vk = Ap2JwsVerifyingKey {
            ed25519: Some(ed_pk),
            ml_dsa_65: Some(pqc_pk),
        };
        let strict = PqcAuthProfile::pqc_strict();
        let now = 1_830_297_700;

        let hybrid = sign_hybrid_jws(Some("ap2+sd-jwt"), &payload, &ed_sk, &pqc_sk).unwrap();
        let claims_h =
            verify_jws_with_profile(&hybrid, &vk, &["ap2+sd-jwt"], &strict, now).unwrap();
        assert_eq!(claims_h["payee"], "merchant-1");

        let mldsa = sign_ml_dsa_65_jws(Some("ap2+sd-jwt"), &payload, &pqc_sk).unwrap();
        let claims_p = verify_jws_with_profile(&mldsa, &vk, &["ap2+sd-jwt"], &strict, now).unwrap();
        assert_eq!(claims_p["currency"], "BRL");

        // Ed25519 isolado deve falhar fechado sob pqc_strict.
        let legacy = sign_eddsa_jws(Some("ap2+sd-jwt"), &payload, &ed_sk).unwrap();
        let err = verify_jws_with_profile(&legacy, &vk, &["ap2+sd-jwt"], &strict, now)
            .expect_err("EdDSA isolado deve falhar fechado sob pqc_strict");
        assert!(err.contains("pqc_strict"));
    }
}
