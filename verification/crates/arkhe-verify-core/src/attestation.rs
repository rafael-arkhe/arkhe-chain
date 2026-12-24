//! Registros canônicos de atestação, objetos de verificação/integração RFC-0002
//! e verificação criptográfica fail-closed em Ed25519 e FIPS 204 ML-DSA-65.
//!
//! Reutiliza [`arkhe_core::canonical::Cbor`], [`arkhe_core::canonical::decode_canonical`]
//! e [`arkhe_core::Digest32`] como fonte única de verdade canônica.

use std::collections::{BTreeMap, BTreeSet};

use arkhe_core::canonical::{decode_canonical, Cbor, DecodeError};
use arkhe_core::Digest32;
use arkhe_pqc_core::{
    keygen_ml_dsa_65_from_seed, MlDsa65PrivateKey, MlDsa65PublicKey, ML_DSA_65_PK_LEN,
    ML_DSA_65_SIG_LEN, ML_DSA_65_SK_LEN,
};
pub use arkhe_verify_primitives::FIPS204_CTX_RFC0002_V1;
use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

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

/// Tamanhos exatos de chaves e assinaturas FIPS 204 ML-DSA-65.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = ML_DSA_65_PK_LEN;
pub const MLDSA65_SECRET_KEY_LEN: usize = ML_DSA_65_SK_LEN;
pub const MLDSA65_SIGNATURE_LEN: usize = ML_DSA_65_SIG_LEN;

/// Tamanhos exatos de chaves e assinaturas Ed25519.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub const ED25519_SECRET_KEY_LEN: usize = 32;
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Erros determinísticos de canonicalização, atestação e verificação RFC-0002.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationError {
    CanonicalCbor(DecodeError),
    MissingField(&'static str),
    InvalidFieldType(&'static str),
    UnknownField(String),
    InvalidRecordHash { expected: String, got: String },
    InvalidKeyLength { expected: usize, got: usize },
    InvalidSignatureLength { expected: usize, got: usize },
    InvalidCryptoMaterial(String),
    DuplicateSetMember,
    UnsupportedJsonType,
}

impl std::fmt::Display for AttestationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CanonicalCbor(e) => write!(f, "erro de CBOR canônico: {e}"),
            Self::MissingField(k) => write!(f, "campo obrigatório ausente: {k}"),
            Self::InvalidFieldType(k) => write!(f, "tipo inválido para o campo: {k}"),
            Self::UnknownField(k) => write!(f, "campo desconhecido no CBOR canônico: {k}"),
            Self::InvalidRecordHash { expected, got } => {
                write!(
                    f,
                    "divergência de record_hash: esperado {expected}, obtido {got}"
                )
            }
            Self::InvalidKeyLength { expected, got } => {
                write!(
                    f,
                    "tamanho de chave inválido: esperado {expected}, obtido {got}"
                )
            }
            Self::InvalidSignatureLength { expected, got } => {
                write!(
                    f,
                    "tamanho de assinatura inválido: esperado {expected}, obtido {got}"
                )
            }
            Self::InvalidCryptoMaterial(msg) => {
                write!(f, "material criptográfico inválido: {msg}")
            }
            Self::DuplicateSetMember => write!(f, "membro duplicado em conjunto semântico"),
            Self::UnsupportedJsonType => {
                write!(
                    f,
                    "tipo JSON não suportado (números negativos e floats são proibidos)"
                )
            }
        }
    }
}

impl std::error::Error for AttestationError {}

impl From<DecodeError> for AttestationError {
    fn from(err: DecodeError) -> Self {
        Self::CanonicalCbor(err)
    }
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

fn fill_random_32() -> Result<[u8; 32], AttestationError> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|e| AttestationError::InvalidCryptoMaterial(e.to_string()))?;
    Ok(seed)
}

/// Calcula o resumo BLAKE3-256 separado por domínio via [`Digest32`]: `BLAKE3(domain || payload)`.
pub fn domain_blake3(domain: &[u8], payload: &[u8]) -> Digest32 {
    Digest32::blake3(domain, payload)
}

/// Constrói a mensagem de assinatura separada por domínio: `sig_domain || digest`.
pub fn signature_message(sig_domain: &[u8], digest: &Digest32) -> Vec<u8> {
    let mut out = Vec::with_capacity(sig_domain.len() + 32);
    out.extend_from_slice(sig_domain);
    out.extend_from_slice(&digest.0);
    out
}

/// Gera um par de chaves Ed25519 como `(public_key_bytes, secret_key_bytes)`.
pub fn generate_ed25519_keypair(
) -> Result<([u8; ED25519_PUBLIC_KEY_LEN], [u8; ED25519_SECRET_KEY_LEN]), AttestationError> {
    let seed = fill_random_32()?;
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();
    Ok((pk, sk.to_bytes()))
}

/// Deriva a chave pública Ed25519 de 32 bytes a partir de uma chave secreta de 32 bytes.
pub fn derive_ed25519_public_key(
    secret_key: &[u8],
) -> Result<[u8; ED25519_PUBLIC_KEY_LEN], AttestationError> {
    let sk_arr: [u8; ED25519_SECRET_KEY_LEN] =
        secret_key
            .try_into()
            .map_err(|_| AttestationError::InvalidKeyLength {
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
) -> Result<[u8; ED25519_SIGNATURE_LEN], AttestationError> {
    let sk_arr: [u8; ED25519_SECRET_KEY_LEN] =
        secret_key
            .try_into()
            .map_err(|_| AttestationError::InvalidKeyLength {
                expected: ED25519_SECRET_KEY_LEN,
                got: secret_key.len(),
            })?;
    let sk = SigningKey::from_bytes(&sk_arr);
    Ok(sk.sign(message).to_bytes())
}

/// Verifica estritamente uma assinatura Ed25519 contra `public_key` e uma trust root externa obrigatória.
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

/// Verifica estritamente uma assinatura Ed25519 contra uma trust root não vazia obrigatória.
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

/// Gera um par de chaves FIPS 204 ML-DSA-65 como `(public_key_bytes, secret_key_bytes)`.
pub fn generate_mldsa65_keypair() -> Result<(Vec<u8>, Vec<u8>), AttestationError> {
    let seed = fill_random_32()?;
    let (pk, sk) = keygen_ml_dsa_65_from_seed(&seed);
    Ok((pk.to_bytes().to_vec(), sk.to_bytes().to_vec()))
}

/// Código de diagnóstico estruturado emitido quando o modo de auditoria legada
/// valida uma assinatura RFC-0002 pré-migração gerada sob contexto vazio `&[]`.
pub const RFC0002_LEGACY_EMPTY_CONTEXT_USED: &str = "RFC0002_LEGACY_EMPTY_CONTEXT_USED";

/// Data de encerramento (*sunset*) planejada para o modo de auditoria legada.
pub const LEGACY_AUDIT_SUNSET_DATE: &str = "2027-06-30";

/// Ticket de remoção do modo de auditoria legada.
pub const LEGACY_AUDIT_REMOVAL_TICKET: &str = "ARKHE-FIPS204-LEGACY-SUNSET";

/// Política de verificação de contexto FIPS 204 para atestações RFC-0002.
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
pub fn sign_mldsa65(secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, AttestationError> {
    if secret_key.len() != MLDSA65_SECRET_KEY_LEN {
        return Err(AttestationError::InvalidKeyLength {
            expected: MLDSA65_SECRET_KEY_LEN,
            got: secret_key.len(),
        });
    }
    let sk = MlDsa65PrivateKey::from_bytes(secret_key)
        .map_err(|e| AttestationError::InvalidCryptoMaterial(e.to_string()))?;
    let sig = sk
        .sign_deterministic(message, FIPS204_CTX_RFC0002_V1)
        .map_err(|e| AttestationError::InvalidCryptoMaterial(e.to_string()))?;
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
    let Ok(pk) = MlDsa65PublicKey::from_bytes(public_key) else {
        return VerificationOutcome {
            verified: false,
            warning: None,
        };
    };
    if pk
        .verify(message, signature, FIPS204_CTX_RFC0002_V1)
        .is_ok()
    {
        return VerificationOutcome {
            verified: true,
            warning: None,
        };
    }
    #[cfg(feature = "legacy-fips204-context-audit")]
    if policy == ContextPolicy::LegacyAudit
        && pk.verify_legacy_empty_context(message, signature).is_ok()
    {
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
    verify_mldsa65_with_policy(
        public_key,
        message,
        signature,
        trusted_keys,
        ContextPolicy::Strict,
    )
    .verified
}

/// Verifica estritamente uma assinatura FIPS 204 ML-DSA-65 contra uma trust root não vazia obrigatória.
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

/// Registro canônico de atestação compartilhado entre Rust e Python (`arkhe-attestation`).
///
/// Suporta assinatura única (`signature_algorithm`, `signer_public_key`, `signature`)
/// e assinatura híbrida Ed25519 + ML-DSA-65 (`ed25519_public_key`, `ed25519_signature`,
/// `mldsa65_public_key`, `mldsa65_signature`), preservando o resumo canônico do payload base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acal_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acal_tau_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acal_provenance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aaca_epistemic_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aaca_formal_proof_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aaca_formal_proof_property_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aaca_formal_proof_artifact_hash: Option<String>,
}

impl AttestationRecord {
    /// Converte apenas o payload base sem assinatura (excluindo `record_hash` e campos de assinatura)
    /// em um [`Cbor::Map`] canônico. Campos opcionais ACAL (`acal_digest`, `acal_tau_status`,
    /// `acal_provenance`) e AACA (`aaca_epistemic_state`, `aaca_formal_proof_digest`,
    /// `aaca_formal_proof_property_id`, `aaca_formal_proof_artifact_hash`) são incluídos apenas
    /// quando presentes, preservando paridade byte a byte com v1 e v2.
    pub fn to_unsigned_cbor(&self) -> Cbor {
        let mut pairs = vec![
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
        ];
        if let Some(ref d) = self.acal_digest {
            pairs.push(("acal_digest".into(), Cbor::Text(d.clone())));
        }
        if let Some(ref t) = self.acal_tau_status {
            pairs.push(("acal_tau_status".into(), Cbor::Text(t.clone())));
        }
        if let Some(ref p) = self.acal_provenance {
            pairs.push(("acal_provenance".into(), Cbor::Text(p.clone())));
        }
        if let Some(ref s) = self.aaca_epistemic_state {
            pairs.push(("aaca_epistemic_state".into(), Cbor::Text(s.clone())));
        }
        if let Some(ref d) = self.aaca_formal_proof_digest {
            pairs.push(("aaca_formal_proof_digest".into(), Cbor::Text(d.clone())));
        }
        if let Some(ref id) = self.aaca_formal_proof_property_id {
            pairs.push((
                "aaca_formal_proof_property_id".into(),
                Cbor::Text(id.clone()),
            ));
        }
        if let Some(ref h) = self.aaca_formal_proof_artifact_hash {
            pairs.push((
                "aaca_formal_proof_artifact_hash".into(),
                Cbor::Text(h.clone()),
            ));
        }
        Cbor::Map(pairs)
    }

    /// Codifica o registro completo em CBOR canônico RFC 8949 (omitindo campos opcionais `None`).
    pub fn to_canonical_cbor(&self) -> Vec<u8> {
        let Cbor::Map(mut pairs) = self.to_unsigned_cbor() else {
            unreachable!("to_unsigned_cbor sempre retorna Cbor::Map");
        };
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

    /// Codifica apenas o payload base sem assinatura em CBOR canônico RFC 8949.
    pub fn to_unsigned_canonical_cbor(&self) -> Vec<u8> {
        self.to_unsigned_cbor().encode()
    }

    /// Calcula o resumo BLAKE3-256 separado por domínio do payload base canônico.
    pub fn compute_digest(&self) -> Digest32 {
        let payload = self.to_unsigned_canonical_cbor();
        domain_blake3(DOMAIN_ATTESTATION, &payload)
    }

    /// Calcula a mensagem de assinatura separada por domínio para esta atestação.
    pub fn signing_message(&self) -> Vec<u8> {
        signature_message(DOMAIN_ATTESTATION_SIG, &self.compute_digest())
    }

    /// Decodifica estritamente um [`AttestationRecord`] a partir de bytes CBOR canônicos RFC 8949,
    /// validando pertencimento ao esquema e confirmando `record_hash == compute_digest()` quando presente.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, AttestationError> {
        let val = decode_canonical(bytes)?;
        let Cbor::Map(pairs) = val else {
            return Err(AttestationError::InvalidFieldType("root"));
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
            "acal_digest",
            "acal_tau_status",
            "acal_provenance",
            "aaca_epistemic_state",
            "aaca_formal_proof_digest",
            "aaca_formal_proof_property_id",
            "aaca_formal_proof_artifact_hash",
        ];

        let mut map = BTreeMap::new();
        for (k, v) in pairs {
            if !ALLOWED_KEYS.contains(&k.as_str()) {
                return Err(AttestationError::UnknownField(k));
            }
            map.insert(k, v);
        }

        let get_text = |key: &'static str| -> Result<String, AttestationError> {
            match map.get(key) {
                Some(Cbor::Text(s)) => Ok(s.clone()),
                Some(_) => Err(AttestationError::InvalidFieldType(key)),
                None => Err(AttestationError::MissingField(key)),
            }
        };
        let get_u64 = |key: &'static str| -> Result<u64, AttestationError> {
            match map.get(key) {
                Some(Cbor::Uint(u)) => Ok(*u),
                Some(_) => Err(AttestationError::InvalidFieldType(key)),
                None => Err(AttestationError::MissingField(key)),
            }
        };
        let get_opt_text = |key: &'static str| -> Result<Option<String>, AttestationError> {
            match map.get(key) {
                Some(Cbor::Text(s)) => Ok(Some(s.clone())),
                Some(_) => Err(AttestationError::InvalidFieldType(key)),
                None => Ok(None),
            }
        };
        let get_opt_bytes = |key: &'static str| -> Result<Option<Vec<u8>>, AttestationError> {
            match map.get(key) {
                Some(Cbor::Bytes(b)) => Ok(Some(b.clone())),
                Some(_) => Err(AttestationError::InvalidFieldType(key)),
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
            acal_digest: get_opt_text("acal_digest")?,
            acal_tau_status: get_opt_text("acal_tau_status")?,
            acal_provenance: get_opt_text("acal_provenance")?,
            aaca_epistemic_state: get_opt_text("aaca_epistemic_state")?,
            aaca_formal_proof_digest: get_opt_text("aaca_formal_proof_digest")?,
            aaca_formal_proof_property_id: get_opt_text("aaca_formal_proof_property_id")?,
            aaca_formal_proof_artifact_hash: get_opt_text("aaca_formal_proof_artifact_hash")?,
        };

        if let Some(ref rh) = rec.record_hash {
            let expected = rec.compute_digest().to_hex();
            if !constant_time_eq(rh.as_bytes(), expected.as_bytes()) {
                return Err(AttestationError::InvalidRecordHash {
                    expected,
                    got: rh.clone(),
                });
            }
        }

        Ok(rec)
    }
}

/// Converte um [`serde_json::Value`] em [`Cbor`] sob as regras AKG-CBOR-v1
/// (floats e negativos rejeitados; campos `null` omitidos em objetos).
pub fn json_to_cbor(val: &serde_json::Value) -> Result<Cbor, AttestationError> {
    match val {
        serde_json::Value::Null => Ok(Cbor::Null),
        serde_json::Value::Bool(b) => Ok(Cbor::Bool(*b)),
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(Cbor::Uint(u))
            } else {
                Err(AttestationError::UnsupportedJsonType)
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
                // Regra 7 de AKG-CBOR-v1: campos opcionais ausentes são omitidos, nunca null.
                if v.is_null() {
                    continue;
                }
                pairs.push((k.clone(), json_to_cbor(v)?));
            }
            Ok(Cbor::Map(pairs))
        }
    }
}

/// Ordena canonicamente uma lista de itens [`Cbor`] por `CanonicalCBOR(item)` byte a byte
/// (RFC-0002 B.0.1 regra 11), rejeitando membros duplicados quando `reject_duplicates` é `true`.
pub fn canonical_sort_items(
    items: &[Cbor],
    reject_duplicates: bool,
) -> Result<Vec<Cbor>, AttestationError> {
    let mut encoded: Vec<(Vec<u8>, Cbor)> = Vec::with_capacity(items.len());
    for item in items {
        encoded.push((item.encode(), item.clone()));
    }
    encoded.sort_by(|a, b| a.0.cmp(&b.0));

    if reject_duplicates {
        for pair in encoded.windows(2) {
            if pair[0].0 == pair[1].0 {
                return Err(AttestationError::DuplicateSetMember);
            }
        }
    }
    Ok(encoded.into_iter().map(|(_, v)| v).collect())
}

/// Objeto RFC-0002 canonicalizado: `(canonical_cbor_bytes, blake3_digest, signature_message)`.
pub type CanonicalizedRfc0002Object = (Vec<u8>, Digest32, Vec<u8>);

/// Canonicaliza uma representação JSON de um objeto RFC-0002 (`Intent`, `VerificationRecord`,
/// `IntegrationAssessment` ou `BranchIntegrationState`), removendo campos de assinatura e
/// auto-digest, ordenando conjuntos semânticos e achados por `CanonicalCBOR(item)` e retornando
/// `(canonical_cbor_bytes, blake3_digest, signature_message)`.
pub fn canonicalize_rfc0002_object(
    object_type: &str,
    unsigned_json: &serde_json::Value,
) -> Result<CanonicalizedRfc0002Object, AttestationError> {
    let (domain, sig_domain) = match object_type {
        "Intent" => (DOMAIN_INTENT, DOMAIN_INTENT_SIG),
        "VerificationRecord" => (DOMAIN_VERIFY, DOMAIN_VERIFY_SIG),
        "IntegrationAssessment" => (DOMAIN_ASSESS, DOMAIN_ASSESS_SIG),
        "BranchIntegrationState" => (DOMAIN_BRANCH, DOMAIN_BRANCH_SIG),
        _ => return Err(AttestationError::InvalidFieldType("object_type")),
    };

    let mut cbor = json_to_cbor(unsigned_json)?;
    if let Cbor::Map(ref mut pairs) = cbor {
        // Remove campos de assinatura e auto-digest conforme RFC-0002 §10 / B.0.1 regra 19.
        const STRIPPED_KEYS: &[&str] = &[
            "signature",
            "signature_hex",
            "verifier_pubkey_hex",
            "record_digest",
            "assessment_digest",
            "state_digest",
        ];
        pairs.retain(|(k, _)| !STRIPPED_KEYS.contains(&k.as_str()));

        for (k, v) in pairs.iter_mut() {
            if matches!(k.as_str(), "findings" | "interference_findings") {
                if let Cbor::Array(items) = v {
                    *items = canonical_sort_items(items, false)?;
                }
            } else if matches!(
                k.as_str(),
                "claim_refs" | "frontier" | "incomparable_intents" | "ordering_edges"
            ) {
                if let Cbor::Array(items) = v {
                    *items = canonical_sort_items(items, true)?;
                }
            }
        }
    }

    let cbor_bytes = cbor.encode();
    // Verificação de round-trip em decodificação canônica estrita.
    decode_canonical(&cbor_bytes)?;
    let digest = domain_blake3(domain, &cbor_bytes);
    let sig_msg = signature_message(sig_domain, &digest);
    Ok((cbor_bytes, digest, sig_msg))
}

/// Avalia deterministicamente um caso de conformidade RFC-0002 Apêndice B.1 (C01..C21)
/// verificando assinaturas Ed25519 estritamente contra o conjunto explícito `trusted_keys`.
pub fn evaluate_rfc0002_conformance(
    case_input: &serde_json::Value,
    trusted_keys: &[Vec<u8>],
) -> Result<String, AttestationError> {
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
/// Opera em modo fail-closed: um [`TrustStore`] vazio rejeita toda assinatura e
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

    pub fn add_ed25519_hex(&mut self, key_hex: &str) -> Result<(), AttestationError> {
        let bytes = hex::decode(key_hex)
            .map_err(|e| AttestationError::InvalidCryptoMaterial(e.to_string()))?;
        let arr: [u8; ED25519_PUBLIC_KEY_LEN] =
            bytes
                .try_into()
                .map_err(|v: Vec<u8>| AttestationError::InvalidKeyLength {
                    expected: ED25519_PUBLIC_KEY_LEN,
                    got: v.len(),
                })?;
        self.ed25519_keys.insert(arr);
        Ok(())
    }

    pub fn add_mldsa65_key(&mut self, key: Vec<u8>) -> Result<(), AttestationError> {
        if key.len() != MLDSA65_PUBLIC_KEY_LEN {
            return Err(AttestationError::InvalidKeyLength {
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
    pub digest: Digest32,
    pub result: Option<String>,
}

/// Verificador tipado de evidências RFC-0002 vinculado a um [`TrustStore`] explícito.
///
/// Rejeita chaves não presentes no [`TrustStore`] e registros sem assinatura criptográfica.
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
    pub fn verify_rfc0002_record(
        &self,
        vr: &serde_json::Value,
    ) -> Result<VerifiedRfc0002Record, AttestationError> {
        let sig_hex = vr
            .get("signature_hex")
            .and_then(|v| v.as_str())
            .ok_or(AttestationError::MissingField("signature_hex"))?;
        let pk_hex = vr
            .get("verifier_pubkey_hex")
            .and_then(|v| v.as_str())
            .ok_or(AttestationError::MissingField("verifier_pubkey_hex"))?;

        let sig = hex::decode(sig_hex)
            .map_err(|e| AttestationError::InvalidCryptoMaterial(e.to_string()))?;
        let pk = hex::decode(pk_hex)
            .map_err(|e| AttestationError::InvalidCryptoMaterial(e.to_string()))?;

        let pk_arr: [u8; ED25519_PUBLIC_KEY_LEN] =
            pk.try_into()
                .map_err(|v: Vec<u8>| AttestationError::InvalidKeyLength {
                    expected: ED25519_PUBLIC_KEY_LEN,
                    got: v.len(),
                })?;
        if sig.len() != ED25519_SIGNATURE_LEN {
            return Err(AttestationError::InvalidSignatureLength {
                expected: ED25519_SIGNATURE_LEN,
                got: sig.len(),
            });
        }

        let (_, digest, sig_msg) = canonicalize_rfc0002_object("VerificationRecord", vr)?;
        if !self.trust_store.verify_ed25519(&pk_arr, &sig_msg, &sig) {
            return Err(AttestationError::InvalidCryptoMaterial(
                "chave de verificador não confiável ou assinatura Ed25519 inválida".into(),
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
    ) -> Result<String, AttestationError> {
        // 1. Verificação criptográfica obrigatória do VerificationRecord primário contra o TrustStore.
        if let Some(vr) = case_input.get("verification_record") {
            match self.verify_rfc0002_record(vr) {
                Ok(_) => {}
                Err(
                    AttestationError::MissingField("signature_hex")
                    | AttestationError::MissingField("verifier_pubkey_hex")
                    | AttestationError::InvalidKeyLength { .. }
                    | AttestationError::InvalidSignatureLength { .. }
                    | AttestationError::InvalidCryptoMaterial(_),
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

            // C05: ambiente materialmente diferente -> RECORD_INSUFFICIENT.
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

            // C17: fronteira alterada -> elegibilidade anterior não é herdada.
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

    fn sample_record() -> AttestationRecord {
        AttestationRecord {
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
            acal_digest: None,
            acal_tau_status: None,
            acal_provenance: None,
            aaca_epistemic_state: None,
            aaca_formal_proof_digest: None,
            aaca_formal_proof_property_id: None,
            aaca_formal_proof_artifact_hash: None,
        }
    }

    #[test]
    fn aaca_fields_are_canonical_in_cbor_and_preserve_v1_v2_compatibility() {
        let v1 = sample_record();
        let v1_cbor = v1.to_unsigned_canonical_cbor();
        let v1_digest = v1.compute_digest();

        // Registro v1 sem campos ACAL/AACA mantém exatamente as 9 chaves canônicas.
        let Cbor::Map(v1_pairs) = decode_canonical(&v1_cbor).unwrap() else {
            panic!("esperado Cbor::Map para v1");
        };
        assert_eq!(v1_pairs.len(), 9);
        assert!(!v1_pairs
            .iter()
            .any(|(k, _)| k.starts_with("aaca_") || k.starts_with("acal_")));

        // Registro v2 com apenas campos ACAL omite campos AACA quando None.
        let mut v2 = sample_record();
        v2.acal_digest = Some(format!("blake3:{}", "a".repeat(64)));
        v2.acal_tau_status = Some("CONFIRMADO".into());
        v2.acal_provenance = Some("hardware_attested".into());
        let v2_cbor = v2.to_unsigned_canonical_cbor();
        let v2_digest = v2.compute_digest();
        let Cbor::Map(v2_pairs) = decode_canonical(&v2_cbor).unwrap() else {
            panic!("esperado Cbor::Map para v2");
        };
        assert_eq!(v2_pairs.len(), 12);
        assert!(!v2_pairs.iter().any(|(k, _)| k.starts_with("aaca_")));

        // Registro com os 4 campos AACA altera o digest canônico e realiza round-trip CBOR.
        let mut aaca = v2.clone();
        aaca.aaca_epistemic_state = Some("FORMALLY_VERIFIED".into());
        aaca.aaca_formal_proof_digest = Some("c".repeat(64));
        aaca.aaca_formal_proof_property_id = Some("AACA-A3-CONVEXITY".into());
        aaca.aaca_formal_proof_artifact_hash = Some(aaca.artifact_hash.clone());
        let aaca_digest = aaca.compute_digest();
        assert_ne!(aaca_digest, v1_digest);
        assert_ne!(aaca_digest, v2_digest);

        aaca.record_hash = Some(aaca_digest.to_hex());
        let aaca_cbor = aaca.to_canonical_cbor();
        let decoded = AttestationRecord::from_canonical_cbor(&aaca_cbor).unwrap();
        assert_eq!(decoded, aaca);

        // Adulterar qualquer campo AACA mantendo o record_hash original falha em from_canonical_cbor.
        let mut tampered_proof = aaca.clone();
        tampered_proof.aaca_formal_proof_digest = Some("d".repeat(64));
        assert_ne!(tampered_proof.compute_digest(), aaca_digest);
        let bad_proof_cbor = tampered_proof.to_canonical_cbor();
        assert!(matches!(
            AttestationRecord::from_canonical_cbor(&bad_proof_cbor),
            Err(AttestationError::InvalidRecordHash { .. })
        ));

        let mut tampered_artifact = aaca.clone();
        tampered_artifact.aaca_formal_proof_artifact_hash = Some("0".repeat(64));
        assert_ne!(tampered_artifact.compute_digest(), aaca_digest);
        let bad_artifact_cbor = tampered_artifact.to_canonical_cbor();
        assert!(matches!(
            AttestationRecord::from_canonical_cbor(&bad_artifact_cbor),
            Err(AttestationError::InvalidRecordHash { .. })
        ));

        // Desserialização JSON de AttestationRecord preserva campos válidos e rejeita desconhecidos.
        let valid_json = serde_json::to_value(&aaca).unwrap();
        let decoded_json: AttestationRecord = serde_json::from_value(valid_json.clone()).unwrap();
        assert_eq!(decoded_json, aaca);

        let mut json_with_unknown = valid_json;
        json_with_unknown
            .as_object_mut()
            .unwrap()
            .insert("unexpected_field".into(), serde_json::json!("forged"));
        let unknown_err =
            serde_json::from_value::<AttestationRecord>(json_with_unknown).unwrap_err();
        assert!(unknown_err.to_string().contains("unknown field"));
    }

    #[test]
    fn attestation_record_acal_v2_fields_bound_in_digest_and_cbor_roundtrip() {
        let v1 = sample_record();
        let v1_digest = v1.compute_digest();

        let mut v2 = sample_record();
        v2.acal_digest = Some(format!("blake3:{}", "a".repeat(64)));
        v2.acal_tau_status = Some("CONFIRMADO".into());
        v2.acal_provenance = Some("hardware_attested".into());
        let v2_digest = v2.compute_digest();
        assert_ne!(v1_digest, v2_digest);

        v2.record_hash = Some(v2_digest.to_hex());
        let cbor = v2.to_canonical_cbor();
        let decoded = AttestationRecord::from_canonical_cbor(&cbor).unwrap();
        assert_eq!(decoded, v2);

        let mut tampered = v2.clone();
        tampered.acal_digest = Some(format!("blake3:{}", "b".repeat(64)));
        assert_ne!(tampered.compute_digest(), v2_digest);
        let bad_cbor = tampered.to_canonical_cbor();
        assert!(matches!(
            AttestationRecord::from_canonical_cbor(&bad_cbor),
            Err(AttestationError::InvalidRecordHash { .. })
        ));
    }

    #[test]
    fn attestation_record_canonical_cbor_roundtrip_single_and_hybrid() {
        let mut rec = sample_record();
        let base_digest = rec.compute_digest();

        let cbor = rec.to_canonical_cbor();
        let decoded = AttestationRecord::from_canonical_cbor(&cbor).unwrap();
        assert_eq!(rec, decoded);

        let (ed_pk, ed_sk) = generate_ed25519_keypair().unwrap();
        let (other_ed_pk, _) = generate_ed25519_keypair().unwrap();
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

        // Registro híbrido preserva o digest do payload base e realiza round-trip completo em CBOR.
        rec.record_hash = Some(base_digest.to_hex());
        rec.ed25519_public_key = Some(ed_pk.to_vec());
        rec.ed25519_signature = Some(ed_sig.to_vec());
        rec.mldsa65_public_key = Some(pq_pk.clone());
        rec.mldsa65_signature = Some(pq_sig.clone());
        assert_eq!(rec.compute_digest(), base_digest);

        let hybrid_cbor = rec.to_canonical_cbor();
        let decoded_hybrid = AttestationRecord::from_canonical_cbor(&hybrid_cbor).unwrap();
        assert_eq!(rec, decoded_hybrid);
        assert_eq!(decoded_hybrid.compute_digest(), base_digest);

        // record_hash adulterado deve ser rejeitado imediatamente.
        let mut tampered_hash = rec.clone();
        tampered_hash.record_hash = Some("0".repeat(64));
        let bad_cbor = tampered_hash.to_canonical_cbor();
        let err = AttestationRecord::from_canonical_cbor(&bad_cbor).unwrap_err();
        assert!(matches!(err, AttestationError::InvalidRecordHash { .. }));

        // Campo do payload adulterado mantendo record_hash original deve ser rejeitado.
        let mut tampered_payload = rec.clone();
        tampered_payload.counterexamples_executed += 1;
        let bad_payload_cbor = tampered_payload.to_canonical_cbor();
        let err2 = AttestationRecord::from_canonical_cbor(&bad_payload_cbor).unwrap_err();
        assert!(matches!(err2, AttestationError::InvalidRecordHash { .. }));
    }

    #[test]
    fn rfc0002_parity_vectors_p01_to_p03_exact_bit_match() {
        let p01 = serde_json::json!({
            "record_version": 1,
            "intent_digest": "1111111111111111111111111111111111111111111111111111111111111111",
            "claim_refs": ["claim:z", "claim:a"],
            "verifier": { "scheme": "did", "value": "did:arkhe:v1" },
            "verification_method": "smt-z3",
            "result": "CERTIFIED",
            "issued_at": 1790000100u64,
            "policy_ref": "policy:v1",
            "optional_absent": null
        });
        let (cbor, digest, sig_msg) =
            canonicalize_rfc0002_object("VerificationRecord", &p01).unwrap();
        assert_eq!(
            hex::encode(&cbor),
            "a866726573756c7469434552544946494544687665726966696572a26576616c75656c6469643a61726b68653a763166736368656d6563646964696973737565645f61741a6ab13be46a636c61696d5f726566738267636c61696d3a6167636c61696d3a7a6a706f6c6963795f72656669706f6c6963793a76316d696e74656e745f6469676573747840313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131316e7265636f72645f76657273696f6e0173766572696669636174696f6e5f6d6574686f6466736d742d7a33"
        );
        assert_eq!(
            digest.to_hex(),
            "908a993d2180d42206c4d935ce532504b91b655c3a56f6201efe11a1558f9bb4"
        );
        assert_eq!(
            hex::encode(&sig_msg),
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
            hex::encode(&cbor),
            "a5686465636973696f6e68454c494749424c456866696e64696e677382a364636f646564462d30316664657461696c656669727374687365766572697479645741524ea364636f646564462d30326664657461696c667365636f6e6468736576657269747964494e464f6f63657274696669636174655f72656673636572743a636f6d6d75746174696f6e2d303171696e746572666572656e63655f6d6f6465685441524745544544726173736573736d656e745f76657273696f6e01"
        );
        assert_eq!(
            digest.to_hex(),
            "3ef2106d5e40556246614f0c55c4cfa7447aa64352c658a925dab8a7976c8331"
        );
        assert_eq!(
            hex::encode(&sig_msg),
            "414b473a4153534553532d5349473a7631003ef2106d5e40556246614f0c55c4cfa7447aa64352c658a925dab8a7976c8331"
        );

        let p03 = serde_json::json!({
            "state_version": 1,
            "branch_ref": "refs/heads/main",
            "frontier": ["intent:02", "intent:01"],
            "incomparable_intents": ["intent:b", "intent:a"],
            "ordering_edges": [{ "from": "intent:01", "to": "intent:02" }]
        });
        let (cbor, digest, sig_msg) =
            canonicalize_rfc0002_object("BranchIntegrationState", &p03).unwrap();
        assert_eq!(
            hex::encode(&cbor),
            "a56866726f6e746965728269696e74656e743a303169696e74656e743a30326a6272616e63685f7265666f726566732f68656164732f6d61696e6d73746174655f76657273696f6e016e6f72646572696e675f656467657381a262746f69696e74656e743a30326466726f6d69696e74656e743a303174696e636f6d70617261626c655f696e74656e74738268696e74656e743a6168696e74656e743a62"
        );
        assert_eq!(
            digest.to_hex(),
            "0bfc1fffaf6e057045c85c0e84e71f7a902e6de17d1c69e4c445e196d7bacc84"
        );
        assert_eq!(
            hex::encode(&sig_msg),
            "414b473a4252414e43482d5349473a7631000bfc1fffaf6e057045c85c0e84e71f7a902e6de17d1c69e4c445e196d7bacc84"
        );
    }

    #[test]
    fn rfc0002_conformance_fail_closed_trust_root() {
        let (trusted_pk, trusted_sk) = generate_ed25519_keypair().unwrap();
        let (untrusted_pk, untrusted_sk) = generate_ed25519_keypair().unwrap();
        let trusted = vec![trusted_pk.to_vec()];

        let unsigned_record = serde_json::json!({
            "intent_digest": "intent-1",
            "verifier_principal": "verifier-a",
            "result": "CERTIFIED",
            "environment": "linux-x86_64",
            "issued_at": 1000u64
        });

        let (_, _, sig_msg) =
            canonicalize_rfc0002_object("VerificationRecord", &unsigned_record).unwrap();
        let valid_sig = sign_ed25519(&trusted_sk, &sig_msg).unwrap();
        let untrusted_sig = sign_ed25519(&untrusted_sk, &sig_msg).unwrap();

        let mut signed_record = unsigned_record.clone();
        signed_record["verifier_pubkey_hex"] = serde_json::json!(hex::encode(trusted_pk));
        signed_record["signature_hex"] = serde_json::json!(hex::encode(valid_sig));

        let mut self_signed_record = unsigned_record.clone();
        self_signed_record["verifier_pubkey_hex"] = serde_json::json!(hex::encode(untrusted_pk));
        self_signed_record["signature_hex"] = serde_json::json!(hex::encode(untrusted_sig));

        let sufficient_ctx = serde_json::json!({
            "verification_record": signed_record,
            "required_environment": "linux-x86_64",
            "freshness_min_issued_at": 900u64,
            "expect_sufficiency_check": true
        });
        assert_eq!(
            evaluate_rfc0002_conformance(&sufficient_ctx, &trusted).unwrap(),
            "EVIDENCE_SUFFICIENT"
        );
        assert_eq!(
            evaluate_rfc0002_conformance(&sufficient_ctx, &[]).unwrap(),
            "SIGNATURE_INVALID"
        );

        let untrusted_ctx = serde_json::json!({
            "verification_record": self_signed_record
        });
        assert_eq!(
            evaluate_rfc0002_conformance(&untrusted_ctx, &trusted).unwrap(),
            "SIGNATURE_INVALID"
        );

        let unsigned_ctx = serde_json::json!({
            "verification_record": unsigned_record
        });
        assert_eq!(
            evaluate_rfc0002_conformance(&unsigned_ctx, &trusted).unwrap(),
            "SIGNATURE_INVALID"
        );
    }

    #[test]
    fn mldsa65_uses_rfc0002_v1_context_and_rejects_empty_context() {
        let (pk, sk) = generate_mldsa65_keypair().unwrap();
        let msg = b"arkhe-rfc0002-context-check";
        let sig = sign_mldsa65(&sk, msg).unwrap();

        assert!(verify_mldsa65(&pk, msg, &sig, std::slice::from_ref(&pk)));

        let raw_sk = MlDsa65PrivateKey::from_bytes(&sk).unwrap();
        let empty_ctx_sig = raw_sk.sign_deterministic_legacy_empty_context(msg).unwrap();
        assert!(!verify_mldsa65(
            &pk,
            msg,
            &empty_ctx_sig,
            std::slice::from_ref(&pk)
        ));

        let raw_pk = MlDsa65PublicKey::from_bytes(&pk).unwrap();
        assert!(raw_pk.verify(msg, &sig, b"arkhe-rfc0002-v1").is_ok());
        assert_eq!(
            raw_pk.verify(msg, &sig, &[]),
            Err(arkhe_pqc_core::PqcError::EmptyContext)
        );
    }
}
