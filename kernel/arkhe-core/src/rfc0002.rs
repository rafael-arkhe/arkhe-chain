//! Registros canônicos de atestação, objetos de verificação/integração RFC-0002
//! e verificação criptográfica fail-closed em Ed25519 e FIPS 204 ML-DSA-65.
//!
//! Toda serialização CBOR determinística é construída sobre [`crate::canonical::Cbor`]
//! e [`crate::canonical::decode_canonical`], garantindo conformidade estrita com RFC 8949
//! (AKG-CBOR-v1) sem duplicar codificadores CBOR entre repositórios.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as _, Signer as _, Verifier as _};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

use crate::canonical::{decode_canonical, Cbor, DecodeError};
use crate::Digest32;

/// Separadores de domínio normativos do Apêndice B.1 da RFC-0002.
pub const DOMAIN_INTENT: &[u8] = b"AKG:INTENT:v1\0";
pub const DOMAIN_INTENT_SIG: &[u8] = b"AKG:INTENT-SIG:v1\0";
pub const DOMAIN_VERIFY: &[u8] = b"AKG:VERIFY:v1\0";
pub const DOMAIN_VERIFY_SIG: &[u8] = b"AKG:VERIFY-SIG:v1\0";
pub const DOMAIN_ASSESS: &[u8] = b"AKG:ASSESS:v1\0";
pub const DOMAIN_ASSESS_SIG: &[u8] = b"AKG:ASSESS-SIG:v1\0";
pub const DOMAIN_BRANCH: &[u8] = b"AKG:BRANCH:v1\0";
pub const DOMAIN_BRANCH_SIG: &[u8] = b"AKG:BRANCH-SIG:v1\0";
pub const DOMAIN_ATTESTATION: &[u8] = b"AKG:ATTEST:v1\0";
pub const DOMAIN_ATTESTATION_SIG: &[u8] = b"AKG:ATTEST-SIG:v1\0";

/// Tamanhos exatos de chave e assinatura FIPS 204 ML-DSA-65.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
pub const MLDSA65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;
pub const MLDSA65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;

/// Tamanhos exatos de chave e assinatura Ed25519.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub const ED25519_SECRET_KEY_LEN: usize = 32;
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Erros retornados pela serialização, verificação e conformidade RFC-0002.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceError {
    #[error("canonical CBOR error: {0}")]
    CanonicalCbor(#[from] DecodeError),
    #[error("missing required field: {0}")]
    MissingField(&'static str),
    #[error("invalid type for field: {0}")]
    InvalidFieldType(&'static str),
    #[error("unknown field in canonical CBOR: {0}")]
    UnknownField(String),
    #[error("record_hash mismatch: expected {expected}, got {got}")]
    InvalidRecordHash { expected: String, got: String },
    #[error("invalid key length: expected {expected}, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },
    #[error("invalid signature length: expected {expected}, got {got}")]
    InvalidSignatureLength { expected: usize, got: usize },
    #[error("invalid crypto material: {0}")]
    InvalidCryptoMaterial(String),
    #[error("duplicate member in semantic set")]
    DuplicateSetMember,
    #[error("unsupported JSON type (floats and negative integers forbidden)")]
    UnsupportedJsonType,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Calcula um resumo BLAKE3-256 separado por domínio: `BLAKE3(domain || payload)`.
pub fn domain_blake3(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    Digest32::blake3(domain, payload).0
}

/// Constrói uma mensagem de assinatura separada por domínio: `sig_domain || digest`.
pub fn signature_message(sig_domain: &[u8], digest: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(sig_domain.len() + 32);
    out.extend_from_slice(sig_domain);
    out.extend_from_slice(digest);
    out
}

/// Gera um par de chaves Ed25519 como `(public_key_bytes, secret_key_bytes)`.
pub fn generate_ed25519_keypair() -> ([u8; ED25519_PUBLIC_KEY_LEN], [u8; ED25519_SECRET_KEY_LEN]) {
    let sk = SigningKey::generate(&mut OsRng);
    let pk = sk.verifying_key().to_bytes();
    (pk, sk.to_bytes())
}

/// Deriva a chave pública Ed25519 de 32 bytes a partir da chave secreta de 32 bytes.
pub fn derive_ed25519_public_key(
    secret_key: &[u8],
) -> Result<[u8; ED25519_PUBLIC_KEY_LEN], EvidenceError> {
    let sk_arr: [u8; ED25519_SECRET_KEY_LEN] =
        secret_key
            .try_into()
            .map_err(|_| EvidenceError::InvalidKeyLength {
                expected: ED25519_SECRET_KEY_LEN,
                got: secret_key.len(),
            })?;
    let sk = SigningKey::from_bytes(&sk_arr);
    Ok(sk.verifying_key().to_bytes())
}

/// Assina `message` com uma chave secreta Ed25519 de 32 bytes.
pub fn sign_ed25519(
    secret_key: &[u8],
    message: &[u8],
) -> Result<[u8; ED25519_SIGNATURE_LEN], EvidenceError> {
    let sk_arr: [u8; ED25519_SECRET_KEY_LEN] =
        secret_key
            .try_into()
            .map_err(|_| EvidenceError::InvalidKeyLength {
                expected: ED25519_SECRET_KEY_LEN,
                got: secret_key.len(),
            })?;
    let sk = SigningKey::from_bytes(&sk_arr);
    Ok(sk.sign(message).to_bytes())
}

/// Verifica estritamente uma assinatura Ed25519 contra `public_key` e um trust root externo obrigatório.
/// `trusted_keys` deve ser não vazio e conter `public_key` (fail-closed).
pub fn verify_ed25519(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: &[Vec<u8>],
) -> bool {
    if public_key.len() != ED25519_PUBLIC_KEY_LEN || signature.len() != ED25519_SIGNATURE_LEN {
        return false;
    }
    if trusted_keys.is_empty()
        || !trusted_keys
            .iter()
            .any(|k| constant_time_eq(k.as_slice(), public_key))
    {
        return false;
    }
    let Ok(pk_arr): Result<[u8; ED25519_PUBLIC_KEY_LEN], _> = public_key.try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; ED25519_SIGNATURE_LEN], _> = signature.try_into() else {
        return false;
    };
    let sig = Ed25519Signature::from_bytes(&sig_arr);
    vk.verify_strict(message, &sig).is_ok()
}

/// Verifica estritamente uma assinatura Ed25519 contra um trust root não vazio (`trusted_keys`).
pub fn verify_ed25519_pinned(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: &[Vec<u8>],
) -> bool {
    if trusted_keys.is_empty() {
        return false;
    }
    verify_ed25519(public_key, message, signature, trusted_keys)
}

/// Contexto normativo FIPS 204 para assinaturas RFC-0002 (ML-DSA-65).
pub const FIPS204_CTX_RFC0002_V1: &[u8] = b"arkhe-rfc0002-v1";

/// Gera um par de chaves FIPS 204 ML-DSA-65 como `(public_key_bytes, secret_key_bytes)`.
pub fn generate_mldsa65_keypair() -> Result<(Vec<u8>, Vec<u8>), EvidenceError> {
    let (pk, sk) =
        ml_dsa_65::try_keygen().map_err(|e| EvidenceError::InvalidCryptoMaterial(e.to_string()))?;
    Ok((pk.into_bytes().to_vec(), sk.into_bytes().to_vec()))
}

/// Código de diagnóstico estruturado emitido quando o modo de auditoria legada
/// valida uma assinatura RFC-0002 pré-migração gerada sob contexto vazio `&[]`.
pub const RFC0002_LEGACY_EMPTY_CONTEXT_USED: &str = "RFC0002_LEGACY_EMPTY_CONTEXT_USED";

/// Data de encerramento (*sunset*) planejada para o modo de auditoria legada.
pub const LEGACY_AUDIT_SUNSET_DATE: &str = "2027-06-30";

/// Data limite (UTC) para remoção definitiva da verificação dual de contexto vazio (`&[]`).
pub const LEGACY_EMPTY_CTX_SUNSET_UTC: &str = "2027-06-30T00:00:00Z";

/// Ticket de remoção do modo de auditoria legada.
pub const LEGACY_AUDIT_REMOVAL_TICKET: &str = "ARKHE-FIPS204-LEGACY-SUNSET";

#[cfg(feature = "legacy-empty-ctx-verify")]
static LEGACY_EMPTY_CTX_VERIFY_HITS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Retorna o total de verificações legadas RFC-0002 com contexto vazio (`&[]`) aceitas nesta instância.
#[cfg(feature = "legacy-empty-ctx-verify")]
pub fn legacy_empty_ctx_verify_count() -> u64 {
    LEGACY_EMPTY_CTX_VERIFY_HITS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Política de verificação de contexto FIPS 204 para registros RFC-0002.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ContextPolicy {
    /// Modo estrito fail-closed (padrão): aceita apenas [`FIPS204_CTX_RFC0002_V1`].
    #[default]
    Strict,
    /// Modo de auditoria legada (opt-in via feature `legacy-fips204-context-audit`).
    /// Permite fallback controlado para registros pré-migração sob `&[]`,
    /// retornando [`LegacyContextWarning`].
    /// Sunset: `2027-06-30` (ticket: `ARKHE-FIPS204-LEGACY-SUNSET`).
    #[cfg(feature = "legacy-fips204-context-audit")]
    LegacyAudit,
}

/// Diagnóstico estruturado de descontinuação emitido quando uma assinatura
/// RFC-0002 pré-migração é validada via [`ContextPolicy::LegacyAudit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyContextWarning {
    pub code: &'static str,
    pub legacy_context_hex: &'static str,
    pub expected_context: &'static str,
    pub sunset_date: &'static str,
    pub removal_ticket: &'static str,
    pub message: String,
}

/// Resultado estruturado de verificação ML-DSA-65 com política de contexto explícita.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationOutcome {
    pub verified: bool,
    pub warning: Option<LegacyContextWarning>,
}

/// Assina `message` com uma chave secreta FIPS 204 ML-DSA-65 de 4032 bytes
/// utilizando o contexto registrado [`FIPS204_CTX_RFC0002_V1`] (`b"arkhe-rfc0002-v1"`).
pub fn sign_mldsa65(secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, EvidenceError> {
    let sk_arr: [u8; MLDSA65_SECRET_KEY_LEN] =
        secret_key
            .try_into()
            .map_err(|_| EvidenceError::InvalidKeyLength {
                expected: MLDSA65_SECRET_KEY_LEN,
                got: secret_key.len(),
            })?;
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
        .map_err(|e| EvidenceError::InvalidCryptoMaterial(e.to_string()))?;
    let sig = sk
        .try_sign(message, FIPS204_CTX_RFC0002_V1)
        .map_err(|e| EvidenceError::InvalidCryptoMaterial(e.to_string()))?;
    Ok(sig.to_vec())
}

/// Verifica uma assinatura FIPS 204 ML-DSA-65 sob política de contexto explícita.
/// `trusted_keys` deve ser não vazio e conter `public_key` (fail-closed).
pub fn verify_mldsa65_with_policy(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: &[Vec<u8>],
    policy: ContextPolicy,
) -> VerificationOutcome {
    let _ = policy;
    if public_key.len() != MLDSA65_PUBLIC_KEY_LEN || signature.len() != MLDSA65_SIGNATURE_LEN {
        return VerificationOutcome {
            verified: false,
            warning: None,
        };
    }
    if trusted_keys.is_empty()
        || !trusted_keys
            .iter()
            .any(|k| constant_time_eq(k.as_slice(), public_key))
    {
        return VerificationOutcome {
            verified: false,
            warning: None,
        };
    }
    let Ok(pk_arr): Result<[u8; MLDSA65_PUBLIC_KEY_LEN], _> = public_key.try_into() else {
        return VerificationOutcome {
            verified: false,
            warning: None,
        };
    };
    let Ok(sig_arr): Result<[u8; MLDSA65_SIGNATURE_LEN], _> = signature.try_into() else {
        return VerificationOutcome {
            verified: false,
            warning: None,
        };
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
        return VerificationOutcome {
            verified: false,
            warning: None,
        };
    };
    if pk.verify(message, &sig_arr, FIPS204_CTX_RFC0002_V1) {
        return VerificationOutcome {
            verified: true,
            warning: None,
        };
    }
    #[cfg(feature = "legacy-fips204-context-audit")]
    if policy == ContextPolicy::LegacyAudit && pk.verify(message, &sig_arr, &[]) {
        return VerificationOutcome {
            verified: true,
            warning: Some(LegacyContextWarning {
                code: RFC0002_LEGACY_EMPTY_CONTEXT_USED,
                legacy_context_hex: "",
                expected_context: "arkhe-rfc0002-v1",
                sunset_date: LEGACY_AUDIT_SUNSET_DATE,
                removal_ticket: LEGACY_AUDIT_REMOVAL_TICKET,
                message: format!(
                    "RFC-0002 ML-DSA-65 signature verified using deprecated empty FIPS 204 context (&[]) instead of `arkhe-rfc0002-v1`; sunset {LEGACY_AUDIT_SUNSET_DATE} ({LEGACY_AUDIT_REMOVAL_TICKET})"
                ),
            }),
        };
    }
    VerificationOutcome {
        verified: false,
        warning: None,
    }
}

/// Verifica estritamente uma assinatura FIPS 204 ML-DSA-65 (chave pública de 1952 bytes, assinatura de 3309 bytes)
/// sob [`FIPS204_CTX_RFC0002_V1`]. `trusted_keys` deve ser não vazio e conter `public_key` (fail-closed).
pub fn verify_mldsa65(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: &[Vec<u8>],
) -> bool {
    let strict_ok = verify_mldsa65_with_policy(
        public_key,
        message,
        signature,
        trusted_keys,
        ContextPolicy::Strict,
    )
    .verified;
    #[cfg(feature = "legacy-empty-ctx-verify")]
    if !strict_ok {
        if public_key.len() != MLDSA65_PUBLIC_KEY_LEN || signature.len() != MLDSA65_SIGNATURE_LEN {
            return false;
        }
        if trusted_keys.is_empty()
            || !trusted_keys
                .iter()
                .any(|k| constant_time_eq(k.as_slice(), public_key))
        {
            return false;
        }
        if let (Ok(pk_arr), Ok(sig_arr)) = (
            <[u8; MLDSA65_PUBLIC_KEY_LEN]>::try_from(public_key),
            <[u8; MLDSA65_SIGNATURE_LEN]>::try_from(signature),
        ) {
            if let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) {
                if pk.verify(message, &sig_arr, &[]) {
                    let hits = LEGACY_EMPTY_CTX_VERIFY_HITS
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        + 1;
                    eprintln!(
                        "[DEPRECATION] arkhe-core::rfc0002: verificação legada com contexto FIPS 204 vazio aceita (hits={hits}, sunset={LEGACY_EMPTY_CTX_SUNSET_UTC})"
                    );
                    return true;
                }
            }
        }
    }
    strict_ok
}

/// Verifica estritamente uma assinatura FIPS 204 ML-DSA-65 contra um trust root não vazio (`trusted_keys`).
pub fn verify_mldsa65_pinned(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: &[Vec<u8>],
) -> bool {
    if trusted_keys.is_empty() {
        return false;
    }
    verify_mldsa65(public_key, message, signature, trusted_keys)
}

/// Registro canônico de atestação compartilhado entre Rust e Python (`packages/arkhe-attestation`).
///
/// Suporta assinatura única (`signature_algorithm`, `signer_public_key`, `signature`)
/// e assinatura híbrida Ed25519 + ML-DSA-65 (`ed25519_public_key`, `ed25519_signature`,
/// `mldsa65_public_key`, `mldsa65_signature`), preservando o resumo canônico do payload base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationRecord {
    pub name: String,
    pub item_count: u64,
    pub falsifier_count: u64,
    pub status: String,
    pub artifact_hash: String,
    pub tree_commit: String,
    pub counterexamples_executed: u64,
    pub counterexamples_survived: u64,
    pub counterexamples_equivalent: u64,
    pub record_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_public_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_public_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_signature: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_public_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_signature: Option<Vec<u8>>,
}

impl AttestationRecord {
    fn unsigned_pairs(&self) -> Vec<(String, Cbor)> {
        vec![
            ("name".into(), Cbor::Text(self.name.clone())),
            ("item_count".into(), Cbor::Uint(self.item_count)),
            ("falsifier_count".into(), Cbor::Uint(self.falsifier_count)),
            ("status".into(), Cbor::Text(self.status.clone())),
            (
                "artifact_hash".into(),
                Cbor::Text(self.artifact_hash.clone()),
            ),
            ("tree_commit".into(), Cbor::Text(self.tree_commit.clone())),
            (
                "counterexamples_executed".into(),
                Cbor::Uint(self.counterexamples_executed),
            ),
            (
                "counterexamples_survived".into(),
                Cbor::Uint(self.counterexamples_survived),
            ),
            (
                "counterexamples_equivalent".into(),
                Cbor::Uint(self.counterexamples_equivalent),
            ),
        ]
    }

    /// Converte a carga não assinada (excluindo `record_hash` e campos de assinatura) em um [`Cbor::Map`] canônico.
    pub fn to_unsigned_cbor(&self) -> Cbor {
        Cbor::Map(self.unsigned_pairs())
    }

    /// Codifica o registro completo (omitindo campos opcionais `None` conforme AKG-CBOR-v1) em CBOR canônico RFC 8949.
    pub fn to_canonical_cbor(&self) -> Vec<u8> {
        let mut pairs = self.unsigned_pairs();
        if let Some(ref rh) = self.record_hash {
            pairs.push(("record_hash".into(), Cbor::Text(rh.clone())));
        }
        if let Some(ref alg) = self.signature_algorithm {
            pairs.push(("signature_algorithm".into(), Cbor::Text(alg.clone())));
        }
        if let Some(ref pk) = self.signer_public_key {
            pairs.push(("signer_public_key".into(), Cbor::Bytes(pk.clone())));
        }
        if let Some(ref sig) = self.signature {
            pairs.push(("signature".into(), Cbor::Bytes(sig.clone())));
        }
        if let Some(ref pk) = self.ed25519_public_key {
            pairs.push(("ed25519_public_key".into(), Cbor::Bytes(pk.clone())));
        }
        if let Some(ref sig) = self.ed25519_signature {
            pairs.push(("ed25519_signature".into(), Cbor::Bytes(sig.clone())));
        }
        if let Some(ref pk) = self.mldsa65_public_key {
            pairs.push(("mldsa65_public_key".into(), Cbor::Bytes(pk.clone())));
        }
        if let Some(ref sig) = self.mldsa65_signature {
            pairs.push(("mldsa65_signature".into(), Cbor::Bytes(sig.clone())));
        }
        Cbor::Map(pairs).encode()
    }

    /// Codifica a carga não assinada (sempre excluindo `record_hash`) em CBOR canônico RFC 8949.
    pub fn to_unsigned_canonical_cbor(&self) -> Vec<u8> {
        self.to_unsigned_cbor().encode()
    }

    /// Calcula o resumo BLAKE3-256 separado por domínio da carga CBOR canônica não assinada.
    pub fn compute_digest(&self) -> [u8; 32] {
        let payload = self.to_unsigned_canonical_cbor();
        domain_blake3(DOMAIN_ATTESTATION, &payload)
    }

    /// Calcula a mensagem de assinatura separada por domínio para assinar/verificar esta atestação.
    pub fn signing_message(&self) -> Vec<u8> {
        signature_message(DOMAIN_ATTESTATION_SIG, &self.compute_digest())
    }

    /// Decodifica estritamente um [`AttestationRecord`] a partir de bytes CBOR canônicos RFC 8949,
    /// validando o esquema estrito e confirmando `record_hash == compute_digest()` quando presente.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, EvidenceError> {
        let val = decode_canonical(bytes)?;
        let Cbor::Map(pairs) = val else {
            return Err(EvidenceError::InvalidFieldType("root"));
        };

        const ALLOWED_KEYS: &[&str] = &[
            "name",
            "item_count",
            "falsifier_count",
            "status",
            "artifact_hash",
            "tree_commit",
            "counterexamples_executed",
            "counterexamples_survived",
            "counterexamples_equivalent",
            "record_hash",
            "signature_algorithm",
            "signer_public_key",
            "signature",
            "ed25519_public_key",
            "ed25519_signature",
            "mldsa65_public_key",
            "mldsa65_signature",
        ];

        let mut map = BTreeMap::new();
        for (key, value) in pairs {
            if !ALLOWED_KEYS.contains(&key.as_str()) {
                return Err(EvidenceError::UnknownField(key));
            }
            map.insert(key, value);
        }

        let get_text = |key: &'static str| -> Result<String, EvidenceError> {
            match map.get(key) {
                Some(Cbor::Text(s)) => Ok(s.clone()),
                Some(_) => Err(EvidenceError::InvalidFieldType(key)),
                None => Err(EvidenceError::MissingField(key)),
            }
        };
        let get_u64 = |key: &'static str| -> Result<u64, EvidenceError> {
            match map.get(key) {
                Some(Cbor::Uint(u)) => Ok(*u),
                Some(_) => Err(EvidenceError::InvalidFieldType(key)),
                None => Err(EvidenceError::MissingField(key)),
            }
        };
        let get_opt_text = |key: &'static str| -> Result<Option<String>, EvidenceError> {
            match map.get(key) {
                Some(Cbor::Text(s)) => Ok(Some(s.clone())),
                Some(_) => Err(EvidenceError::InvalidFieldType(key)),
                None => Ok(None),
            }
        };
        let get_opt_bytes = |key: &'static str| -> Result<Option<Vec<u8>>, EvidenceError> {
            match map.get(key) {
                Some(Cbor::Bytes(b)) => Ok(Some(b.clone())),
                Some(_) => Err(EvidenceError::InvalidFieldType(key)),
                None => Ok(None),
            }
        };

        let rec = Self {
            name: get_text("name")?,
            item_count: get_u64("item_count")?,
            falsifier_count: get_u64("falsifier_count")?,
            status: get_text("status")?,
            artifact_hash: get_text("artifact_hash")?,
            tree_commit: get_text("tree_commit")?,
            counterexamples_executed: get_u64("counterexamples_executed")?,
            counterexamples_survived: get_u64("counterexamples_survived")?,
            counterexamples_equivalent: get_u64("counterexamples_equivalent")?,
            record_hash: get_opt_text("record_hash")?,
            signature_algorithm: get_opt_text("signature_algorithm")?,
            signer_public_key: get_opt_bytes("signer_public_key")?,
            signature: get_opt_bytes("signature")?,
            ed25519_public_key: get_opt_bytes("ed25519_public_key")?,
            ed25519_signature: get_opt_bytes("ed25519_signature")?,
            mldsa65_public_key: get_opt_bytes("mldsa65_public_key")?,
            mldsa65_signature: get_opt_bytes("mldsa65_signature")?,
        };

        if let Some(ref rh) = rec.record_hash {
            let expected = hex::encode(rec.compute_digest());
            if !constant_time_eq(rh.as_bytes(), expected.as_bytes()) {
                return Err(EvidenceError::InvalidRecordHash {
                    expected,
                    got: rh.clone(),
                });
            }
        }

        Ok(rec)
    }
}

/// Converte um [`serde_json::Value`] para [`Cbor`] sob as regras AKG-CBOR-v1
/// (sem ponto flutuante; campos opcionais `null` em objetos são omitidos).
pub fn json_to_cbor(val: &serde_json::Value) -> Result<Cbor, EvidenceError> {
    match val {
        serde_json::Value::Null => Ok(Cbor::Null),
        serde_json::Value::Bool(b) => Ok(Cbor::Bool(*b)),
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(Cbor::Uint(u))
            } else {
                Err(EvidenceError::UnsupportedJsonType)
            }
        }
        serde_json::Value::String(s) => Ok(Cbor::Text(s.clone())),
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_to_cbor(item)?);
            }
            Ok(Cbor::Array(out))
        }
        serde_json::Value::Object(obj) => {
            let mut pairs = Vec::with_capacity(obj.len());
            for (k, v) in obj {
                // Regra 7 AKG-CBOR-v1: campos opcionais são omitidos, nunca codificados como null.
                if v.is_null() {
                    continue;
                }
                pairs.push((k.clone(), json_to_cbor(v)?));
            }
            Ok(Cbor::Map(pairs))
        }
    }
}

/// Ordena canonicamente uma lista de itens [`Cbor`] pelos bytes de `Cbor::encode()` (RFC-0002 B.0.1 regra 11),
/// rejeitando membros duplicados quando `reject_duplicates` for `true`.
pub fn canonical_sort_items(
    items: &[Cbor],
    reject_duplicates: bool,
) -> Result<Vec<Cbor>, EvidenceError> {
    let mut encoded: Vec<(Vec<u8>, Cbor)> = items
        .iter()
        .map(|item| (item.encode(), item.clone()))
        .collect();
    encoded.sort_by(|a, b| a.0.cmp(&b.0));

    if reject_duplicates {
        for pair in encoded.windows(2) {
            if pair[0].0 == pair[1].0 {
                return Err(EvidenceError::DuplicateSetMember);
            }
        }
    }
    Ok(encoded.into_iter().map(|(_, v)| v).collect())
}

/// Objeto RFC-0002 canonizado: `(canonical_cbor_bytes, blake3_digest, signature_message)`.
pub type CanonicalizedRfc0002Object = (Vec<u8>, [u8; 32], Vec<u8>);

/// Canoniza a representação JSON de um objeto RFC-0002 (`Intent`, `VerificationRecord`,
/// `IntegrationAssessment` ou `BranchIntegrationState`), removendo campos de assinatura e
/// autorresumo, ordenando conjuntos semânticos e achados por `CanonicalCBOR(item)` e
/// retornando `(canonical_cbor_bytes, blake3_digest, signature_message)`.
pub fn canonicalize_rfc0002_object(
    object_type: &str,
    unsigned_json: &serde_json::Value,
) -> Result<CanonicalizedRfc0002Object, EvidenceError> {
    let (domain, sig_domain) = match object_type {
        "Intent" => (DOMAIN_INTENT, DOMAIN_INTENT_SIG),
        "VerificationRecord" => (DOMAIN_VERIFY, DOMAIN_VERIFY_SIG),
        "IntegrationAssessment" => (DOMAIN_ASSESS, DOMAIN_ASSESS_SIG),
        "BranchIntegrationState" => (DOMAIN_BRANCH, DOMAIN_BRANCH_SIG),
        _ => return Err(EvidenceError::InvalidFieldType("object_type")),
    };

    let cbor = match json_to_cbor(unsigned_json)? {
        Cbor::Map(pairs) => {
            let mut map: BTreeMap<String, Cbor> = pairs.into_iter().collect();

            // Remove campos de assinatura e autorresumo conforme RFC-0002 §10 / B.0.1 regra 19.
            for stripped in [
                "signature",
                "signature_hex",
                "verifier_pubkey_hex",
                "record_digest",
                "assessment_digest",
                "state_digest",
            ] {
                map.remove(stripped);
            }

            // Ordenação canônica de `findings` / `interference_findings`.
            for key in ["findings", "interference_findings"] {
                if let Some(Cbor::Array(items)) = map.get(key).cloned() {
                    let sorted = canonical_sort_items(&items, false)?;
                    map.insert(key.into(), Cbor::Array(sorted));
                }
            }

            // Ordenação canônica + rejeição de duplicatas para conjuntos semânticos.
            for key in [
                "claim_refs",
                "frontier",
                "incomparable_intents",
                "ordering_edges",
            ] {
                if let Some(Cbor::Array(items)) = map.get(key).cloned() {
                    let sorted = canonical_sort_items(&items, true)?;
                    map.insert(key.into(), Cbor::Array(sorted));
                }
            }

            Cbor::Map(map.into_iter().collect())
        }
        other => other,
    };

    let cbor_bytes = cbor.encode();
    // Validação de ida e volta estrita em AKG-CBOR-v1.
    decode_canonical(&cbor_bytes)?;
    let digest = domain_blake3(domain, &cbor_bytes);
    let sig_msg = signature_message(sig_domain, &digest);
    Ok((cbor_bytes, digest, sig_msg))
}

/// Avalia deterministicamente um caso de conformidade RFC-0002 Apêndice B.1 (C01..C21),
/// verificando assinaturas Ed25519 estritamente contra o conjunto explícito `trusted_keys`.
pub fn evaluate_rfc0002_conformance(
    case_input: &serde_json::Value,
    trusted_keys: &[Vec<u8>],
) -> Result<String, EvidenceError> {
    let mut store = TrustStore::new();
    for key in trusted_keys {
        if let Ok(arr) = <[u8; ED25519_PUBLIC_KEY_LEN]>::try_from(key.as_slice()) {
            store.add_ed25519_key(arr);
        }
    }
    EvidenceVerifier::new(store).evaluate_rfc0002_conformance(case_input)
}

/// Armazenamento explícito de chaves confiáveis (Ed25519 e ML-DSA-65).
///
/// Opera em modo fail-closed: um `TrustStore` vazio rejeita toda assinatura e
/// nunca aceita chaves autoconfiáveis embutidas no payload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustStore {
    ed25519_keys: BTreeSet<[u8; ED25519_PUBLIC_KEY_LEN]>,
    mldsa65_keys: BTreeSet<Vec<u8>>,
}

impl TrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_ed25519_keys<I>(keys: I) -> Self
    where
        I: IntoIterator<Item = [u8; ED25519_PUBLIC_KEY_LEN]>,
    {
        Self {
            ed25519_keys: keys.into_iter().collect(),
            mldsa65_keys: BTreeSet::new(),
        }
    }

    pub fn add_ed25519_key(&mut self, key: [u8; ED25519_PUBLIC_KEY_LEN]) {
        self.ed25519_keys.insert(key);
    }

    pub fn add_ed25519_hex(&mut self, key_hex: &str) -> Result<(), EvidenceError> {
        let bytes = hex::decode(key_hex)
            .map_err(|e| EvidenceError::InvalidCryptoMaterial(e.to_string()))?;
        let arr: [u8; ED25519_PUBLIC_KEY_LEN] =
            bytes
                .try_into()
                .map_err(|v: Vec<u8>| EvidenceError::InvalidKeyLength {
                    expected: ED25519_PUBLIC_KEY_LEN,
                    got: v.len(),
                })?;
        self.ed25519_keys.insert(arr);
        Ok(())
    }

    pub fn add_mldsa65_key(&mut self, key: Vec<u8>) -> Result<(), EvidenceError> {
        if key.len() != MLDSA65_PUBLIC_KEY_LEN {
            return Err(EvidenceError::InvalidKeyLength {
                expected: MLDSA65_PUBLIC_KEY_LEN,
                got: key.len(),
            });
        }
        self.mldsa65_keys.insert(key);
        Ok(())
    }

    pub fn contains_ed25519(&self, public_key: &[u8]) -> bool {
        let Ok(arr): Result<[u8; ED25519_PUBLIC_KEY_LEN], _> = public_key.try_into() else {
            return false;
        };
        self.ed25519_keys.contains(&arr)
    }

    pub fn contains_mldsa65(&self, public_key: &[u8]) -> bool {
        self.mldsa65_keys.contains(public_key)
    }

    pub fn is_empty(&self) -> bool {
        self.ed25519_keys.is_empty() && self.mldsa65_keys.is_empty()
    }

    pub fn verify_ed25519(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if !self.contains_ed25519(public_key) {
            return false;
        }
        verify_ed25519(public_key, message, signature, &[public_key.to_vec()])
    }

    pub fn verify_mldsa65(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if !self.contains_mldsa65(public_key) {
            return false;
        }
        verify_mldsa65(public_key, message, signature, &[public_key.to_vec()])
    }
}

/// Registro de verificação assinado validado contra um [`TrustStore`] explícito.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRfc0002Record {
    pub verifier_public_key: [u8; ED25519_PUBLIC_KEY_LEN],
    pub digest: [u8; 32],
    pub result: Option<String>,
}

/// Verificador tipado de evidências RFC-0002 vinculado a um [`TrustStore`] explícito.
///
/// Rejeita chaves não presentes no `TrustStore` e registros sem assinatura criptográfica.
#[derive(Debug, Clone)]
pub struct EvidenceVerifier {
    trust_store: TrustStore,
}

impl EvidenceVerifier {
    pub fn new(trust_store: TrustStore) -> Self {
        Self { trust_store }
    }

    pub fn trust_store(&self) -> &TrustStore {
        &self.trust_store
    }

    /// Valida assinatura Ed25519 e confiança da chave para um `VerificationRecord` RFC-0002.
    /// Rejeita registros sem `signature_hex` ou `verifier_pubkey_hex` e chaves fora do `TrustStore`.
    pub fn verify_rfc0002_record(
        &self,
        vr: &serde_json::Value,
    ) -> Result<VerifiedRfc0002Record, EvidenceError> {
        let sig_hex = vr
            .get("signature_hex")
            .and_then(|v| v.as_str())
            .ok_or(EvidenceError::MissingField("signature_hex"))?;
        let pk_hex = vr
            .get("verifier_pubkey_hex")
            .and_then(|v| v.as_str())
            .ok_or(EvidenceError::MissingField("verifier_pubkey_hex"))?;

        let sig = hex::decode(sig_hex)
            .map_err(|e| EvidenceError::InvalidCryptoMaterial(e.to_string()))?;
        let pk =
            hex::decode(pk_hex).map_err(|e| EvidenceError::InvalidCryptoMaterial(e.to_string()))?;

        let pk_arr: [u8; ED25519_PUBLIC_KEY_LEN] =
            pk.try_into()
                .map_err(|v: Vec<u8>| EvidenceError::InvalidKeyLength {
                    expected: ED25519_PUBLIC_KEY_LEN,
                    got: v.len(),
                })?;
        if sig.len() != ED25519_SIGNATURE_LEN {
            return Err(EvidenceError::InvalidSignatureLength {
                expected: ED25519_SIGNATURE_LEN,
                got: sig.len(),
            });
        }

        let (_, digest, sig_msg) = canonicalize_rfc0002_object("VerificationRecord", vr)?;
        if !self.trust_store.verify_ed25519(&pk_arr, &sig_msg, &sig) {
            return Err(EvidenceError::InvalidCryptoMaterial(
                "untrusted verifier key or invalid Ed25519 signature".into(),
            ));
        }

        Ok(VerifiedRfc0002Record {
            verifier_public_key: pk_arr,
            digest,
            result: vr
                .get("result")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned),
        })
    }

    /// Avalia um caso de conformidade RFC-0002 Apêndice B.1 (C01..C21) de forma determinística
    /// usando o [`TrustStore`] explícito, rejeitando chaves não confiáveis e registros sem assinatura.
    pub fn evaluate_rfc0002_conformance(
        &self,
        case_input: &serde_json::Value,
    ) -> Result<String, EvidenceError> {
        // 1. Verificação criptográfica obrigatória do VerificationRecord primário contra o TrustStore.
        if let Some(vr) = case_input.get("verification_record") {
            match self.verify_rfc0002_record(vr) {
                Ok(_) => {}
                Err(
                    EvidenceError::MissingField("signature_hex")
                    | EvidenceError::MissingField("verifier_pubkey_hex")
                    | EvidenceError::InvalidKeyLength { .. }
                    | EvidenceError::InvalidSignatureLength { .. }
                    | EvidenceError::InvalidCryptoMaterial(_),
                ) => return Ok("SIGNATURE_INVALID".into()),
                Err(e) => return Err(e),
            }

            // C03: divergência de intent_digest em relação ao intent alvo.
            if let (Some(vr_intent), Some(target_intent)) = (
                vr.get("intent_digest").and_then(|v| v.as_str()),
                case_input
                    .get("target_intent_digest")
                    .and_then(|v| v.as_str()),
            ) {
                if vr_intent != target_intent {
                    return Ok("EVIDENCE_INVALID".into());
                }
            }

            // C04: autor igual ao verificador -> REJECTED.
            if let (Some(author), Some(verifier)) = (
                case_input.get("author_principal").and_then(|v| v.as_str()),
                vr.get("verifier_principal").and_then(|v| v.as_str()),
            ) {
                if author == verifier {
                    return Ok("REJECTED".into());
                }
            }

            // C05: ambiente materialmente distinto -> RECORD_INSUFFICIENT.
            if let (Some(vr_env), Some(req_env)) = (
                vr.get("environment").and_then(|v| v.as_str()),
                case_input
                    .get("required_environment")
                    .and_then(|v| v.as_str()),
            ) {
                if vr_env != req_env {
                    return Ok("RECORD_INSUFFICIENT".into());
                }
            }

            // C06 / C07: política de frescor determinística (sem relógio de parede).
            if let (Some(issued_at), Some(min_issued_at)) = (
                vr.get("issued_at").and_then(|v| v.as_u64()),
                case_input
                    .get("freshness_min_issued_at")
                    .and_then(|v| v.as_u64()),
            ) {
                if issued_at < min_issued_at {
                    return Ok("RECORD_INSUFFICIENT".into());
                }
                if case_input
                    .get("expect_sufficiency_check")
                    .and_then(|v| v.as_bool())
                    == Some(true)
                {
                    return Ok("EVIDENCE_SUFFICIENT".into());
                }
            }

            // C17: fronteira alterada -> elegibilidade anterior não herdada.
            if let (Some(vr_frontier), Some(current_frontier)) = (
                vr.get("base_frontier_digest").and_then(|v| v.as_str()),
                case_input
                    .get("current_frontier_digest")
                    .and_then(|v| v.as_str()),
            ) {
                if vr_frontier != current_frontier {
                    return Ok("NEEDS_TARGETED_REVERIFICATION".into());
                }
            }

            // Verificação isolada de VerificationRecord válido (C01).
            if case_input.get("composition").is_none()
                && case_input.get("ancestors").is_none()
                && case_input.get("evidence_items").is_none()
            {
                return Ok("VALID".into());
            }
        }

        // 2. Múltiplos ancestrais comuns maximais (C14).
        if let Some(ancestors) = case_input.get("ancestors").and_then(|v| v.as_array()) {
            if ancestors.len() > 1 {
                return Ok("NEEDS_EXPLICIT_ORDER".into());
            }
        }

        // 3. Múltiplos itens de evidência concorrentes (C20 / C21) — assinatura obrigatória contra TrustStore.
        if let Some(items) = case_input.get("evidence_items").and_then(|v| v.as_array()) {
            let mut has_valid_certified = false;
            let mut has_valid_falsified = false;
            for item in items {
                let Ok(verified) = self.verify_rfc0002_record(item) else {
                    // Itens sem assinatura, com chave fora do TrustStore ou assinatura inválida são descartados (fail-closed).
                    continue;
                };
                match verified.result.as_deref() {
                    Some("CERTIFIED") => has_valid_certified = true,
                    Some("FALSIFIED") => has_valid_falsified = true,
                    _ => {}
                }
            }
            if has_valid_certified && has_valid_falsified {
                return Ok("DISPUTED".into());
            }
            if has_valid_certified {
                return Ok("ELIGIBLE".into());
            }
            if has_valid_falsified {
                return Ok("REJECTED".into());
            }
            return Ok("NEEDS_VERIFICATION".into());
        }

        // 4. Avaliação de composição e footprint (C08..C13, C15..C16, C18..C19).
        if let Some(comp) = case_input.get("composition") {
            let mode = comp
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("production");
            let evidence_kind = comp
                .get("evidence_kind")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let evidence_tier = comp
                .get("evidence_tier")
                .and_then(|v| v.as_str())
                .unwrap_or("standard");

            // C16: evidência bootstrap em produção -> REJECTED.
            if mode == "production" && evidence_tier == "bootstrap" {
                return Ok("REJECTED".into());
            }

            // C09: footprint PARTIAL -> INCONCLUSIVE.
            if let Some(fp) = comp.get("footprint_completeness").and_then(|v| v.as_str()) {
                match fp {
                    "PARTIAL" => return Ok("INCONCLUSIVE".into()),
                    "DECLARED_BY_AUTHOR" if mode == "production" => {
                        return Ok("INCONCLUSIVE".into());
                    }
                    "COMPLETE" | "CONSERVATIVE"
                        if comp.get("disjoint_footprint").and_then(|v| v.as_bool())
                            == Some(true) =>
                    {
                        return Ok("COMPOSITION_PASS".into());
                    }
                    _ => {}
                }
            }

            // C11: divergência observada -> BLOCKING.
            if evidence_kind == "OBSERVED_PAIRWISE_DISAGREEMENT" {
                return Ok("BLOCKING".into());
            }

            // C10 / C15: concordância observada.
            if evidence_kind == "OBSERVED_PAIRWISE_AGREEMENT" {
                if mode == "bootstrap" {
                    return Ok("POC_ELIGIBLE".into());
                }
                return Ok("NEEDS_EXPLICIT_ORDER".into());
            }

            // C12: certificado de comutação semântica.
            if evidence_kind == "SEMANTIC_COMMUTATION" {
                return Ok("COMPOSITION_PASS".into());
            }

            // C13: ordenação explícita.
            if evidence_kind == "EXPLICIT_ORDERING" {
                return Ok("EXPLICIT_ORDER_ONLY".into());
            }

            // C18 / C19: cobertura de pares em fechamento de ordem superior.
            if let (Some(pairs), Some(covered)) = (
                comp.get("incomparable_pairs").and_then(|v| v.as_array()),
                comp.get("covered_pairs").and_then(|v| v.as_array()),
            ) {
                let covered_set: BTreeSet<String> = covered
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                let all_covered = pairs
                    .iter()
                    .filter_map(|v| v.as_str())
                    .all(|p| covered_set.contains(p));
                if all_covered {
                    return Ok("COMPOSITION_PASS".into());
                }
                return Ok("NEEDS_EXPLICIT_ORDER".into());
            }
        }

        Ok("INCONCLUSIVE".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attestation_record_canonical_cbor_roundtrip_and_signing() {
        let mut rec = AttestationRecord {
            name: "verifier-v1".into(),
            item_count: 5,
            falsifier_count: 5,
            status: "verified".into(),
            artifact_hash: "deadbeef".into(),
            tree_commit: "abc123".into(),
            counterexamples_executed: 12,
            counterexamples_survived: 0,
            counterexamples_equivalent: 0,
            record_hash: None,
            signature_algorithm: None,
            signer_public_key: None,
            signature: None,
            ed25519_public_key: None,
            ed25519_signature: None,
            mldsa65_public_key: None,
            mldsa65_signature: None,
        };

        let cbor = rec.to_canonical_cbor();
        let decoded = AttestationRecord::from_canonical_cbor(&cbor).unwrap();
        assert_eq!(rec, decoded);

        // Assinatura e verificação Ed25519.
        let (ed_pk, ed_sk) = generate_ed25519_keypair();
        let (other_ed_pk, _) = generate_ed25519_keypair();
        assert_eq!(derive_ed25519_public_key(&ed_sk).unwrap(), ed_pk);
        let msg = rec.signing_message();
        let ed_sig = sign_ed25519(&ed_sk, &msg).unwrap();
        assert!(verify_ed25519(&ed_pk, &msg, &ed_sig, &[ed_pk.to_vec()]));
        assert!(!verify_ed25519(&ed_pk, &msg, &ed_sig, &[]));
        assert!(!verify_ed25519(
            &ed_pk,
            &msg,
            &ed_sig,
            &[other_ed_pk.to_vec()]
        ));

        // Assinatura e verificação FIPS 204 ML-DSA-65.
        let (pq_pk, pq_sk) = generate_mldsa65_keypair().unwrap();
        let (other_pq_pk, _) = generate_mldsa65_keypair().unwrap();
        assert_eq!(pq_pk.len(), MLDSA65_PUBLIC_KEY_LEN);
        let pq_sig = sign_mldsa65(&pq_sk, &msg).unwrap();
        assert_eq!(pq_sig.len(), MLDSA65_SIGNATURE_LEN);
        assert!(verify_mldsa65(
            &pq_pk,
            &msg,
            &pq_sig,
            std::slice::from_ref(&pq_pk)
        ));
        assert!(!verify_mldsa65(
            &pq_pk,
            b"forged",
            &pq_sig,
            std::slice::from_ref(&pq_pk)
        ));
        assert!(!verify_mldsa65(&pq_pk, &msg, &pq_sig, &[]));
        assert!(!verify_mldsa65(
            &pq_pk,
            &msg,
            &pq_sig,
            std::slice::from_ref(&other_pq_pk)
        ));

        // Registro assinado com record_hash válido realiza ida e volta em CBOR canônico.
        rec.record_hash = Some(hex::encode(rec.compute_digest()));
        rec.signature_algorithm = Some("ml-dsa-65".into());
        rec.signer_public_key = Some(pq_pk.clone());
        rec.signature = Some(pq_sig.clone());
        let signed_cbor = rec.to_canonical_cbor();
        let decoded_signed = AttestationRecord::from_canonical_cbor(&signed_cbor).unwrap();
        assert_eq!(rec, decoded_signed);
        assert_eq!(decoded_signed.compute_digest(), rec.compute_digest());

        // record_hash adulterado em CBOR canônico é rejeitado imediatamente.
        let mut tampered_hash = rec.clone();
        tampered_hash.record_hash = Some("0".repeat(64));
        let bad_cbor = tampered_hash.to_canonical_cbor();
        let err = AttestationRecord::from_canonical_cbor(&bad_cbor).unwrap_err();
        assert!(matches!(err, EvidenceError::InvalidRecordHash { .. }));

        // Campo adulterado com record_hash original é rejeitado imediatamente.
        let mut tampered_payload = rec.clone();
        tampered_payload.counterexamples_executed += 1;
        let bad_payload_cbor = tampered_payload.to_canonical_cbor();
        let err2 = AttestationRecord::from_canonical_cbor(&bad_payload_cbor).unwrap_err();
        assert!(matches!(err2, EvidenceError::InvalidRecordHash { .. }));
    }

    #[test]
    fn attestation_record_hybrid_ed25519_mldsa65_cbor_roundtrip() {
        let mut rec = AttestationRecord {
            name: "hybrid-verifier-v1".into(),
            item_count: 7,
            falsifier_count: 7,
            status: "verified".into(),
            artifact_hash: "cafebabe".into(),
            tree_commit: "def456".into(),
            counterexamples_executed: 16,
            counterexamples_survived: 0,
            counterexamples_equivalent: 0,
            record_hash: None,
            signature_algorithm: None,
            signer_public_key: None,
            signature: None,
            ed25519_public_key: None,
            ed25519_signature: None,
            mldsa65_public_key: None,
            mldsa65_signature: None,
        };

        let base_digest = rec.compute_digest();
        let msg = rec.signing_message();

        let (ed_pk, ed_sk) = generate_ed25519_keypair();
        let ed_sig = sign_ed25519(&ed_sk, &msg).unwrap();
        let (pq_pk, pq_sk) = generate_mldsa65_keypair().unwrap();
        let pq_sig = sign_mldsa65(&pq_sk, &msg).unwrap();

        rec.record_hash = Some(hex::encode(base_digest));
        rec.ed25519_public_key = Some(ed_pk.to_vec());
        rec.ed25519_signature = Some(ed_sig.to_vec());
        rec.mldsa65_public_key = Some(pq_pk.clone());
        rec.mldsa65_signature = Some(pq_sig.clone());

        // Digest canônico do payload base permanece invariante após adição dos campos híbridos.
        assert_eq!(rec.compute_digest(), base_digest);

        let hybrid_cbor = rec.to_canonical_cbor();
        let decoded = AttestationRecord::from_canonical_cbor(&hybrid_cbor).unwrap();
        assert_eq!(decoded, rec);
        assert_eq!(
            decoded.ed25519_public_key.as_deref(),
            Some(ed_pk.as_slice())
        );
        assert_eq!(
            decoded.ed25519_signature.as_deref(),
            Some(ed_sig.as_slice())
        );
        assert_eq!(
            decoded.mldsa65_public_key.as_deref(),
            Some(pq_pk.as_slice())
        );
        assert_eq!(
            decoded.mldsa65_signature.as_deref(),
            Some(pq_sig.as_slice())
        );
        assert_eq!(decoded.compute_digest(), base_digest);

        assert!(verify_ed25519(
            decoded.ed25519_public_key.as_deref().unwrap(),
            &decoded.signing_message(),
            decoded.ed25519_signature.as_deref().unwrap(),
            &[ed_pk.to_vec()]
        ));
        assert!(verify_mldsa65(
            decoded.mldsa65_public_key.as_deref().unwrap(),
            &decoded.signing_message(),
            decoded.mldsa65_signature.as_deref().unwrap(),
            std::slice::from_ref(&pq_pk)
        ));

        // record_hash adulterado em registro híbrido é rejeitado.
        let mut bad = rec.clone();
        bad.record_hash = Some("f".repeat(64));
        let err = AttestationRecord::from_canonical_cbor(&bad.to_canonical_cbor()).unwrap_err();
        assert!(matches!(err, EvidenceError::InvalidRecordHash { .. }));
    }

    #[test]
    fn verify_pinned_enforces_mandatory_non_empty_trust_root() {
        let msg = b"pinned-trust-root-message";

        let (ed_pk, ed_sk) = generate_ed25519_keypair();
        let (other_ed_pk, _) = generate_ed25519_keypair();
        let ed_sig = sign_ed25519(&ed_sk, msg).unwrap();
        assert!(verify_ed25519_pinned(
            &ed_pk,
            msg,
            &ed_sig,
            &[ed_pk.to_vec()]
        ));
        assert!(!verify_ed25519_pinned(&ed_pk, msg, &ed_sig, &[]));
        assert!(!verify_ed25519_pinned(
            &ed_pk,
            msg,
            &ed_sig,
            &[other_ed_pk.to_vec()]
        ));

        let (pq_pk, pq_sk) = generate_mldsa65_keypair().unwrap();
        let (other_pq_pk, _) = generate_mldsa65_keypair().unwrap();
        let pq_sig = sign_mldsa65(&pq_sk, msg).unwrap();
        assert!(verify_mldsa65_pinned(
            &pq_pk,
            msg,
            &pq_sig,
            std::slice::from_ref(&pq_pk)
        ));
        assert!(!verify_mldsa65_pinned(&pq_pk, msg, &pq_sig, &[]));
        assert!(!verify_mldsa65_pinned(
            &pq_pk,
            msg,
            &pq_sig,
            std::slice::from_ref(&other_pq_pk)
        ));
    }

    #[test]
    fn rfc0002_parity_vectors_p01_to_p03_match_bit_for_bit() {
        let p01 = serde_json::json!({
            "record_version": 1,
            "intent_digest": "1111111111111111111111111111111111111111111111111111111111111111",
            "claim_refs": ["claim:z", "claim:a"],
            "verifier": { "scheme": "did", "value": "did:arkhe:v1" },
            "verification_method": "smt-z3",
            "result": "CERTIFIED",
            "issued_at": 1790000100,
            "policy_ref": "policy:v1",
            "optional_absent": null
        });
        let (cbor, digest, sig_msg) =
            canonicalize_rfc0002_object("VerificationRecord", &p01).unwrap();
        assert_eq!(
            hex::encode(cbor),
            "a866726573756c7469434552544946494544687665726966696572a26576616c75656c6469643a61726b68653a763166736368656d6563646964696973737565645f61741a6ab13be46a636c61696d5f726566738267636c61696d3a6167636c61696d3a7a6a706f6c6963795f72656669706f6c6963793a76316d696e74656e745f6469676573747840313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131316e7265636f72645f76657273696f6e0173766572696669636174696f6e5f6d6574686f6466736d742d7a33"
        );
        assert_eq!(
            hex::encode(digest),
            "908a993d2180d42206c4d935ce532504b91b655c3a56f6201efe11a1558f9bb4"
        );
        assert_eq!(
            hex::encode(sig_msg),
            "414b473a5645524946592d5349473a763100908a993d2180d42206c4d935ce532504b91b655c3a56f6201efe11a1558f9bb4"
        );

        let p02 = serde_json::json!({
            "assessment_version": 1,
            "interference_mode": "TARGETED",
            "decision": "ELIGIBLE",
            "certificate_ref": "cert:commutation-01",
            "findings": [
                { "code": "F-02", "severity": "INFO", "detail": "second" },
                { "code": "F-01", "severity": "WARN", "detail": "first" }
            ]
        });
        let (cbor, digest, sig_msg) =
            canonicalize_rfc0002_object("IntegrationAssessment", &p02).unwrap();
        assert_eq!(
            hex::encode(cbor),
            "a5686465636973696f6e68454c494749424c456866696e64696e677382a364636f646564462d30316664657461696c656669727374687365766572697479645741524ea364636f646564462d30326664657461696c667365636f6e6468736576657269747964494e464f6f63657274696669636174655f72656673636572743a636f6d6d75746174696f6e2d303171696e746572666572656e63655f6d6f6465685441524745544544726173736573736d656e745f76657273696f6e01"
        );
        assert_eq!(
            hex::encode(digest),
            "3ef2106d5e40556246614f0c55c4cfa7447aa64352c658a925dab8a7976c8331"
        );
        assert_eq!(
            hex::encode(sig_msg),
            "414b473a4153534553532d5349473a7631003ef2106d5e40556246614f0c55c4cfa7447aa64352c658a925dab8a7976c8331"
        );

        let p03 = serde_json::json!({
            "state_version": 1,
            "branch_ref": "refs/heads/main",
            "frontier": ["intent:02", "intent:01"],
            "incomparable_intents": ["intent:b", "intent:a"],
            "ordering_edges": [
                { "from": "intent:01", "to": "intent:02" }
            ]
        });
        let (cbor, digest, sig_msg) =
            canonicalize_rfc0002_object("BranchIntegrationState", &p03).unwrap();
        assert_eq!(
            hex::encode(cbor),
            "a56866726f6e746965728269696e74656e743a303169696e74656e743a30326a6272616e63685f7265666f726566732f68656164732f6d61696e6d73746174655f76657273696f6e016e6f72646572696e675f656467657381a262746f69696e74656e743a30326466726f6d69696e74656e743a303174696e636f6d70617261626c655f696e74656e74738268696e74656e743a6168696e74656e743a62"
        );
        assert_eq!(
            hex::encode(digest),
            "0bfc1fffaf6e057045c85c0e84e71f7a902e6de17d1c69e4c445e196d7bacc84"
        );
        assert_eq!(
            hex::encode(sig_msg),
            "414b473a4252414e43482d5349473a7631000bfc1fffaf6e057045c85c0e84e71f7a902e6de17d1c69e4c445e196d7bacc84"
        );
    }

    #[test]
    fn rfc0002_rejects_untrusted_self_signed_keys_and_unsigned_records() {
        let (trusted_pk, _trusted_sk) = generate_ed25519_keypair();
        let (untrusted_pk, untrusted_sk) = generate_ed25519_keypair();
        let trusted = vec![trusted_pk.to_vec()];

        let unsigned_record = serde_json::json!({
            "intent_digest": "intent-1",
            "verifier_principal": "verifier-a",
            "result": "CERTIFIED",
            "environment": "linux-x86_64",
            "issued_at": 1000
        });

        // 1. Registro primário sem assinatura -> SIGNATURE_INVALID.
        let missing_sig_case = serde_json::json!({
            "verification_record": unsigned_record
        });
        assert_eq!(
            evaluate_rfc0002_conformance(&missing_sig_case, &trusted).unwrap(),
            "SIGNATURE_INVALID"
        );

        // 2. Registro primário autoassinado com chave ausente de trusted_keys -> SIGNATURE_INVALID.
        let (_, _, sig_msg) =
            canonicalize_rfc0002_object("VerificationRecord", &unsigned_record).unwrap();
        let untrusted_sig = sign_ed25519(&untrusted_sk, &sig_msg).unwrap();
        let mut self_signed_record = unsigned_record.clone();
        self_signed_record["verifier_pubkey_hex"] = serde_json::json!(hex::encode(untrusted_pk));
        self_signed_record["signature_hex"] = serde_json::json!(hex::encode(untrusted_sig));

        let untrusted_case = serde_json::json!({
            "verification_record": self_signed_record
        });
        assert_eq!(
            evaluate_rfc0002_conformance(&untrusted_case, &trusted).unwrap(),
            "SIGNATURE_INVALID"
        );

        // 3. Sem trusted_keys fornecidas -> SIGNATURE_INVALID.
        assert_eq!(
            evaluate_rfc0002_conformance(&untrusted_case, &[]).unwrap(),
            "SIGNATURE_INVALID"
        );

        // 4. Item sem assinatura em evidence_items é descartado -> NEEDS_VERIFICATION.
        let unsigned_items_case = serde_json::json!({
            "evidence_items": [
                {
                    "intent_digest": "intent-1",
                    "verifier_principal": "verifier-a",
                    "result": "CERTIFIED"
                }
            ]
        });
        assert_eq!(
            evaluate_rfc0002_conformance(&unsigned_items_case, &trusted).unwrap(),
            "NEEDS_VERIFICATION"
        );

        // 5. Item autoassinado com chave não confiável em evidence_items é descartado -> NEEDS_VERIFICATION.
        let untrusted_items_case = serde_json::json!({
            "evidence_items": [self_signed_record]
        });
        assert_eq!(
            evaluate_rfc0002_conformance(&untrusted_items_case, &trusted).unwrap(),
            "NEEDS_VERIFICATION"
        );
    }

    #[test]
    fn mldsa65_strict_rejects_empty_context_and_wrong_context() {
        let (pk, sk) = generate_mldsa65_keypair().unwrap();
        let msg = b"rfc0002-strict-context-test";
        let sk_arr: [u8; MLDSA65_SECRET_KEY_LEN] = sk.as_slice().try_into().unwrap();
        let sk_obj = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr).unwrap();

        let legacy_sig = sk_obj.try_sign(msg, &[]).unwrap();
        assert!(
            !verify_mldsa65_with_policy(
                &pk,
                msg,
                &legacy_sig,
                std::slice::from_ref(&pk),
                ContextPolicy::Strict,
            )
            .verified
        );
        #[cfg(not(feature = "legacy-empty-ctx-verify"))]
        assert!(!verify_mldsa65(
            &pk,
            msg,
            &legacy_sig,
            std::slice::from_ref(&pk)
        ));

        let wrong_ctx_sig = sk_obj.try_sign(msg, b"arkhe-afir-v2").unwrap();
        assert!(!verify_mldsa65(
            &pk,
            msg,
            &wrong_ctx_sig,
            std::slice::from_ref(&pk)
        ));
    }

    #[cfg(feature = "legacy-fips204-context-audit")]
    #[test]
    fn mldsa65_legacy_audit_verifies_empty_context_with_warning() {
        let (pk, sk) = generate_mldsa65_keypair().unwrap();
        let msg = b"rfc0002-legacy-audit-test";
        let sk_arr: [u8; MLDSA65_SECRET_KEY_LEN] = sk.as_slice().try_into().unwrap();
        let sk_obj = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr).unwrap();
        let legacy_sig = sk_obj.try_sign(msg, &[]).unwrap();

        let strict = verify_mldsa65_with_policy(
            &pk,
            msg,
            &legacy_sig,
            std::slice::from_ref(&pk),
            ContextPolicy::Strict,
        );
        assert!(!strict.verified);
        assert!(strict.warning.is_none());

        let audit = verify_mldsa65_with_policy(
            &pk,
            msg,
            &legacy_sig,
            std::slice::from_ref(&pk),
            ContextPolicy::LegacyAudit,
        );
        assert!(audit.verified);
        let warn = audit.warning.expect("legacy audit warning");
        assert_eq!(warn.code, RFC0002_LEGACY_EMPTY_CONTEXT_USED);
        assert_eq!(warn.expected_context, "arkhe-rfc0002-v1");
        assert_eq!(warn.sunset_date, LEGACY_AUDIT_SUNSET_DATE);
    }

    #[test]
    fn mldsa65_uses_named_rfc0002_context_and_gates_legacy_empty_context() {
        let (pk, sk) = generate_mldsa65_keypair().expect("keygen");
        let trusted = vec![pk.clone()];
        let msg = b"arkhe-rfc0002-named-context-test";

        let named_sig = sign_mldsa65(&sk, msg).expect("sign");
        assert!(verify_mldsa65(&pk, msg, &named_sig, &trusted));

        // Gera assinatura histórica com contexto vazio diretamente via fips204.
        let sk_arr: [u8; MLDSA65_SECRET_KEY_LEN] = sk.as_slice().try_into().unwrap();
        let raw_sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr).unwrap();
        let legacy_sig = raw_sk.try_sign(msg, &[]).unwrap();

        #[cfg(not(feature = "legacy-empty-ctx-verify"))]
        {
            assert!(
                !verify_mldsa65(&pk, msg, &legacy_sig, &trusted),
                "assinatura legada com contexto vazio deve ser rejeitada por padrão"
            );
        }

        #[cfg(feature = "legacy-empty-ctx-verify")]
        {
            let before = legacy_empty_ctx_verify_count();
            assert!(
                verify_mldsa65(&pk, msg, &legacy_sig, &trusted),
                "assinatura legada com contexto vazio deve ser aceita sob legacy-empty-ctx-verify"
            );
            assert_eq!(legacy_empty_ctx_verify_count(), before + 1);
        }
    }
}
