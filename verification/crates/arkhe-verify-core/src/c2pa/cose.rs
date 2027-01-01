//! Offline, deterministic RFC 9052 COSE_Sign1 and RFC 5280 X.509 certificate chain
//! validation for standard C2PA claims.
//!
//! Supported COSE algorithms:
//! - `-7` (ES256: ECDSA with P-256 and SHA-256, 64-byte raw r||s signature)
//! - `-35` (ES384: ECDSA with P-384 and SHA-384, 96-byte raw r||s signature)
//! - `-8` (EdDSA: Ed25519, 64-byte signature)
//! - `-37` (PS256: RSASSA-PSS with SHA-256)
//!
//! No ambient clock, network access, or implicit OS trust store is ever used.

use super::x509::{
    check_validity, extract_common_name, get_basic_constraints, get_key_usage,
    verify_cert_signature, OID_EC_PUBLIC_KEY, OID_ED25519, OID_RSASSA_PSS, OID_RSA_ENCRYPTION,
    OID_SECP256R1, OID_SECP384R1,
};
use crate::error::VerifyError;
use const_oid::ObjectIdentifier;
use der::{referenced::OwnedToRef, Decode};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use p256::ecdsa::{
    signature::Verifier as _, Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::RsaPublicKey;
use sha2::Sha256;
use spki::SubjectPublicKeyInfoRef;
use x509_cert::{ext::pkix::KeyUsages, Certificate};

pub use super::cbor::{decode_cbor, decode_cbor_asset, encode_cbor, CborValue};
pub use super::x509::{
    build_ed25519_cert_der, build_p256_cert_der, parse_pem_trust_anchors, AnchorCert,
};

pub const COSE_ALG_ES256: i64 = -7;
pub const COSE_ALG_EDDSA: i64 = -8;
pub const COSE_ALG_ES384: i64 = -35;
pub const COSE_ALG_PS256: i64 = -37;
/// Identificador COSE para ML-DSA-65 (NIST FIPS 204 / draft-ietf-cose-dilithium).
pub const COSE_ALG_ML_DSA_65: i64 = -49;

const COSE_TAG_SIGN1: u64 = 18;
const COSE_HEADER_ALG: i64 = 1;
const COSE_HEADER_X5CHAIN: i64 = 33;
/// Cabeçalho COSE de uso privado para envelope de co-assinatura híbrida PQC (ML-DSA-65).
pub const COSE_HEADER_PQC_COSIG: i64 = -65537;

/// Contexto FIPS 204 canônico para co-assinatura híbrida ML-DSA-65 sobre COSE_Sign1 C2PA.
pub const C2PA_PQC_FIPS204_CONTEXT: &[u8] = b"AKG:C2PA-COSE-PQC:v1";

/// Corte temporal padrão da janela de transição PQC: `2028-01-01T00:00:00Z`.
pub const DEFAULT_C2PA_PQC_CUTOFF_UNIX: u64 = 1_830_297_600;

/// Política explícita de transição pós-quântica para verificação COSE_Sign1 C2PA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CosePqcPolicy {
    /// Aceita assinaturas clássicas isoladas e híbridas (se houver co-assinatura PQC, ela é verificada).
    LegacyAllowed,
    /// Rejeita assinatura clássica isolada a partir de `DEFAULT_C2PA_PQC_CUTOFF_UNIX` (`2028-01-01`).
    HybridPreferred,
    /// Modo fail-closed estrito: rejeita qualquer assinatura clássica isolada e exige co-assinatura ML-DSA-65 válida.
    PqcStrict,
}

/// Envelope de co-assinatura híbrida PQC (`ML-DSA-65`) anexado a um `COSE_Sign1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqcCoSignature {
    pub alg: i64,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
    pub context: Vec<u8>,
}

pub const MAX_COSE_BYTES: usize = 128 * 1024;
pub const MAX_ASSET_CBOR_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_CERT_DER_BYTES: usize = 16 * 1024;
pub const MAX_CHAIN_LEN: usize = 8;
pub const MAX_TRUST_ANCHORS: usize = 64;

#[derive(Debug, Clone)]
pub struct ParsedCoseSign1 {
    pub protected_raw: Vec<u8>,
    pub alg: i64,
    pub x5chain_der: Vec<Vec<u8>>,
    pub payload: Option<Vec<u8>>,
    pub signature: Vec<u8>,
    pub pqc_cosignature: Option<PqcCoSignature>,
}

fn find_header(entries: &[(CborValue, CborValue)], label: i64) -> Option<&CborValue> {
    entries
        .iter()
        .find(|(k, _)| k.as_i64() == Some(label))
        .map(|(_, v)| v)
}

fn parse_x5chain_value(val: &CborValue) -> Result<Vec<Vec<u8>>, VerifyError> {
    let certs = match val {
        CborValue::Bytes(single) => vec![single.clone()],
        CborValue::Array(arr) => {
            if arr.is_empty() || arr.len() > MAX_CHAIN_LEN {
                return Err(VerifyError::InvalidInput(
                    "COSE x5chain must contain between 1 and 8 certificates".into(),
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let bytes = item.as_bytes().ok_or_else(|| {
                    VerifyError::InvalidInput("COSE x5chain entries must be byte strings".into())
                })?;
                out.push(bytes.to_vec());
            }
            out
        }
        _ => {
            return Err(VerifyError::InvalidInput(
                "COSE x5chain must be a DER byte string or array of DER byte strings".into(),
            ));
        }
    };
    for cert in &certs {
        if cert.is_empty() || cert.len() > MAX_CERT_DER_BYTES {
            return Err(VerifyError::InvalidInput(
                "X.509 certificate DER in x5chain is empty or exceeds size limit".into(),
            ));
        }
    }
    Ok(certs)
}

fn parse_pqc_cosignature_value(val: &CborValue) -> Result<PqcCoSignature, VerifyError> {
    let arr = match val {
        CborValue::Array(arr) if arr.len() == 4 => arr,
        _ => {
            return Err(VerifyError::InvalidInput(
                "COSE PQC co-signature (-65537) must be a 4-element CBOR array [alg, pk, sig, context]"
                    .into(),
            ));
        }
    };
    let alg = arr[0].as_i64().ok_or_else(|| {
        VerifyError::InvalidInput("COSE PQC co-signature alg must be an integer".into())
    })?;
    if alg != COSE_ALG_ML_DSA_65 {
        return Err(VerifyError::InvalidInput(format!(
            "unsupported COSE PQC co-signature algorithm {alg} (expected ML-DSA-65 / -49)"
        )));
    }
    let public_key = arr[1]
        .as_bytes()
        .ok_or_else(|| {
            VerifyError::InvalidInput("COSE PQC co-signature public_key must be bytes".into())
        })?
        .to_vec();
    if public_key.len() != arkhe_pqc_core::ML_DSA_65_PK_LEN {
        return Err(VerifyError::InvalidInput(format!(
            "COSE PQC co-signature ML-DSA-65 public key must be {} bytes",
            arkhe_pqc_core::ML_DSA_65_PK_LEN
        )));
    }
    let signature = arr[2]
        .as_bytes()
        .ok_or_else(|| {
            VerifyError::InvalidInput("COSE PQC co-signature signature must be bytes".into())
        })?
        .to_vec();
    if signature.len() != arkhe_pqc_core::ML_DSA_65_SIG_LEN {
        return Err(VerifyError::InvalidInput(format!(
            "COSE PQC co-signature ML-DSA-65 signature must be {} bytes",
            arkhe_pqc_core::ML_DSA_65_SIG_LEN
        )));
    }
    let context = arr[3]
        .as_bytes()
        .ok_or_else(|| {
            VerifyError::InvalidInput("COSE PQC co-signature context must be bytes".into())
        })?
        .to_vec();
    if context.is_empty() || context.len() > 255 {
        return Err(VerifyError::InvalidInput(
            "COSE PQC co-signature FIPS 204 context must be 1..=255 bytes".into(),
        ));
    }
    Ok(PqcCoSignature {
        alg,
        public_key,
        signature,
        context,
    })
}

pub fn parse_cose_sign1(cose_bytes: &[u8]) -> Result<ParsedCoseSign1, VerifyError> {
    parse_cose_sign1_inner(cose_bytes, false)
}

/// Parse a COSE_Sign1 structure extracted from a C2PA JUMBF `c2pa.signature` box.
/// Supports both C2PA 2.x (protected `x5chain`) and C2PA 1.x (unprotected `x5chain`)
/// as well as trailing zero-padding in the JUMBF signature box.
pub fn parse_cose_sign1_asset(cose_bytes: &[u8]) -> Result<ParsedCoseSign1, VerifyError> {
    parse_cose_sign1_inner(cose_bytes, true)
}

fn parse_cose_sign1_inner(
    cose_bytes: &[u8],
    asset_mode: bool,
) -> Result<ParsedCoseSign1, VerifyError> {
    let root = if asset_mode {
        decode_cbor_asset(cose_bytes, true)?
    } else {
        decode_cbor(cose_bytes)?
    };
    let array = match root {
        CborValue::Tag(COSE_TAG_SIGN1, inner) => match *inner {
            CborValue::Array(a) => a,
            _ => {
                return Err(VerifyError::InvalidInput(
                    "COSE_Sign1 tag 18 must wrap a 4-element array".into(),
                ));
            }
        },
        CborValue::Array(a) => a,
        _ => {
            return Err(VerifyError::InvalidInput(
                "COSE_Sign1 must be a CBOR array or tag-18 array".into(),
            ));
        }
    };
    if array.len() != 4 {
        return Err(VerifyError::InvalidInput(
            "COSE_Sign1 array must have exactly 4 elements".into(),
        ));
    }

    let protected_raw = array[0]
        .as_bytes()
        .ok_or_else(|| {
            VerifyError::InvalidInput("COSE_Sign1 protected header must be bytes".into())
        })?
        .to_vec();
    if protected_raw.is_empty() {
        return Err(VerifyError::InvalidInput(
            "COSE_Sign1 protected header must not be empty".into(),
        ));
    }
    let unprotected = array[1].as_map().ok_or_else(|| {
        VerifyError::InvalidInput("COSE_Sign1 unprotected header must be a map".into())
    })?;
    let payload = match &array[2] {
        CborValue::Null => None,
        CborValue::Bytes(b) => Some(b.clone()),
        _ => {
            return Err(VerifyError::InvalidInput(
                "COSE_Sign1 payload must be null (detached) or bytes".into(),
            ));
        }
    };
    let signature = array[3]
        .as_bytes()
        .ok_or_else(|| VerifyError::InvalidInput("COSE_Sign1 signature must be bytes".into()))?
        .to_vec();

    let protected_val = if asset_mode {
        decode_cbor_asset(&protected_raw, false)?
    } else {
        decode_cbor(&protected_raw)?
    };
    let protected_map = protected_val.as_map().ok_or_else(|| {
        VerifyError::InvalidInput("COSE_Sign1 protected header bytes must decode to a map".into())
    })?;

    // Reject duplicate keys in protected header
    let mut seen_keys = std::collections::BTreeSet::new();
    for (k, _) in protected_map {
        if let Some(id) = k.as_i64() {
            if !seen_keys.insert(id) {
                return Err(VerifyError::InvalidInput(
                    "duplicate header label in COSE_Sign1 protected header".into(),
                ));
            }
        }
    }

    let alg = find_header(protected_map, COSE_HEADER_ALG)
        .and_then(CborValue::as_i64)
        .ok_or_else(|| {
            VerifyError::InvalidInput(
                "COSE_Sign1 protected header missing integer alg (label 1)".into(),
            )
        })?;

    let protected_x5chain = find_header(protected_map, COSE_HEADER_X5CHAIN);
    let unprotected_x5chain = find_header(unprotected, COSE_HEADER_X5CHAIN);

    let x5chain_val = if asset_mode {
        match (protected_x5chain, unprotected_x5chain) {
            (Some(v), None) => v,
            (None, Some(v)) => v,
            (Some(_), Some(_)) => {
                return Err(VerifyError::InvalidInput(
                    "COSE_Sign1 x5chain (label 33) must not appear in both protected and unprotected headers".into(),
                ));
            }
            (None, None) => {
                return Err(VerifyError::InvalidInput(
                    "COSE_Sign1 missing x5chain (label 33)".into(),
                ));
            }
        }
    } else {
        // Per C2PA 2.x, x5chain (label 33) must be in the protected header and not duplicated in unprotected.
        if unprotected_x5chain.is_some() {
            return Err(VerifyError::InvalidInput(
                "COSE_Sign1 x5chain (label 33) must reside in protected header only".into(),
            ));
        }
        protected_x5chain.ok_or_else(|| {
            VerifyError::InvalidInput(
                "COSE_Sign1 protected header missing x5chain (label 33)".into(),
            )
        })?
    };
    let x5chain_der = parse_x5chain_value(x5chain_val)?;

    // Parse optional hybrid PQC ML-DSA-65 co-signature envelope from unprotected header.
    if find_header(protected_map, COSE_HEADER_PQC_COSIG).is_some() {
        return Err(VerifyError::InvalidInput(
            "COSE_Sign1 PQC co-signature header (-65537) must reside in unprotected header".into(),
        ));
    }
    let pqc_cosignature = match find_header(unprotected, COSE_HEADER_PQC_COSIG) {
        Some(val) => Some(parse_pqc_cosignature_value(val)?),
        None => None,
    };

    Ok(ParsedCoseSign1 {
        protected_raw,
        alg,
        x5chain_der,
        payload,
        signature,
        pqc_cosignature,
    })
}

/// RFC 9052 §4.4 Sig_structure = ["Signature1", body_protected, external_aad, payload]
pub fn cose_sig_structure(protected_raw: &[u8], payload: &[u8]) -> Vec<u8> {
    encode_cbor(&CborValue::Array(vec![
        CborValue::Text("Signature1".into()),
        CborValue::Bytes(protected_raw.to_vec()),
        CborValue::Bytes(Vec::new()),
        CborValue::Bytes(payload.to_vec()),
    ]))
}

pub fn alg_name(alg: i64) -> Option<&'static str> {
    match alg {
        COSE_ALG_ES256 => Some("ES256"),
        COSE_ALG_ES384 => Some("ES384"),
        COSE_ALG_EDDSA => Some("EdDSA"),
        COSE_ALG_PS256 => Some("PS256"),
        _ => None,
    }
}

fn verify_cose_sig_with_spki(
    alg: i64,
    spki: SubjectPublicKeyInfoRef<'_>,
    sig_structure: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    match alg {
        COSE_ALG_ES256 => {
            if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
                return Err("leaf certificate public key is not EC (required for ES256)".into());
            }
            let curve_oid: ObjectIdentifier = spki
                .algorithm
                .parameters
                .ok_or_else(|| "EC public key missing curve parameter".to_string())?
                .decode_as()
                .map_err(|_| "EC public key curve parameter is not a valid OID".to_string())?;
            if curve_oid != OID_SECP256R1 {
                return Err("leaf certificate EC curve is not P-256 (secp256r1)".into());
            }
            let key_bytes = spki
                .subject_public_key
                .as_bytes()
                .ok_or_else(|| "leaf EC public key bitstring is malformed".to_string())?;
            let vk = P256VerifyingKey::from_sec1_bytes(key_bytes)
                .map_err(|_| "leaf P-256 public key is invalid".to_string())?;
            let sig = P256Signature::from_slice(signature)
                .map_err(|_| "COSE ES256 signature must be 64-byte raw r||s".to_string())?;
            vk.verify(sig_structure, &sig)
                .map_err(|_| "COSE_Sign1 ES256 signature verification failed".to_string())
        }
        COSE_ALG_ES384 => {
            if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
                return Err("leaf certificate public key is not EC (required for ES384)".into());
            }
            let curve_oid: ObjectIdentifier = spki
                .algorithm
                .parameters
                .ok_or_else(|| "EC public key missing curve parameter".to_string())?
                .decode_as()
                .map_err(|_| "EC public key curve parameter is not a valid OID".to_string())?;
            if curve_oid != OID_SECP384R1 {
                return Err("leaf certificate EC curve is not P-384 (secp384r1)".into());
            }
            let key_bytes = spki
                .subject_public_key
                .as_bytes()
                .ok_or_else(|| "leaf EC public key bitstring is malformed".to_string())?;
            let vk = P384VerifyingKey::from_sec1_bytes(key_bytes)
                .map_err(|_| "leaf P-384 public key is invalid".to_string())?;
            let sig = P384Signature::from_slice(signature)
                .map_err(|_| "COSE ES384 signature must be 96-byte raw r||s".to_string())?;
            vk.verify(sig_structure, &sig)
                .map_err(|_| "COSE_Sign1 ES384 signature verification failed".to_string())
        }
        COSE_ALG_EDDSA => {
            if spki.algorithm.oid != OID_ED25519 {
                return Err(
                    "leaf certificate public key is not Ed25519 (required for EdDSA)".into(),
                );
            }
            let key_bytes = spki
                .subject_public_key
                .as_bytes()
                .ok_or_else(|| "leaf Ed25519 public key bitstring is malformed".to_string())?;
            let key_arr: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| "leaf Ed25519 public key must be 32 bytes".to_string())?;
            let vk = Ed25519VerifyingKey::from_bytes(&key_arr)
                .map_err(|_| "leaf Ed25519 public key is invalid".to_string())?;
            let sig_arr: [u8; 64] = signature
                .try_into()
                .map_err(|_| "COSE EdDSA signature must be 64 bytes".to_string())?;
            let sig = Ed25519Signature::from_bytes(&sig_arr);
            vk.verify_strict(sig_structure, &sig)
                .map_err(|_| "COSE_Sign1 EdDSA signature verification failed".to_string())
        }
        COSE_ALG_PS256 => {
            use rsa::signature::Verifier as RsaVerifier;
            if spki.algorithm.oid != OID_RSA_ENCRYPTION && spki.algorithm.oid != OID_RSASSA_PSS {
                return Err("leaf certificate public key is not RSA (required for PS256)".into());
            }
            let key_bytes = spki
                .subject_public_key
                .as_bytes()
                .ok_or_else(|| "leaf RSA public key bitstring is malformed".to_string())?;
            let rsa_pub = RsaPublicKey::from_pkcs1_der(key_bytes)
                .map_err(|_| "leaf RSA public key is invalid PKCS#1 DER".to_string())?;
            let vk = rsa::pss::VerifyingKey::<Sha256>::new(rsa_pub);
            let sig = rsa::pss::Signature::try_from(signature)
                .map_err(|_| "COSE PS256 signature is malformed".to_string())?;
            vk.verify(sig_structure, &sig)
                .map_err(|_| "COSE_Sign1 PS256 signature verification failed".to_string())
        }
        _ => Err(format!("unsupported COSE algorithm {alg}")),
    }
}

#[derive(Debug, Clone)]
pub struct CoseX509Outcome {
    pub status: String,
    pub signature_verified: bool,
    pub trust_root_status: String,
    pub c2pa_standard_validation: String,
    pub provenance_verification: String,
    pub signer_subject: Option<String>,
    pub signer_issuer: Option<String>,
    pub findings: Vec<String>,
}

pub fn verify_cose_and_x509(
    cose: &ParsedCoseSign1,
    canonical_claim: &[u8],
    anchors: &[AnchorCert],
    evaluation_time_unix: u64,
) -> Result<CoseX509Outcome, VerifyError> {
    verify_cose_and_x509_with_policy(
        cose,
        canonical_claim,
        anchors,
        evaluation_time_unix,
        CosePqcPolicy::LegacyAllowed,
    )
}

/// Verifica `COSE_Sign1` + cadeia X.509 com política explícita de transição PQC (`CosePqcPolicy`).
///
/// Sob `CosePqcPolicy::PqcStrict` (ou pós-corte `2028-01-01` em `HybridPreferred`), assinaturas
/// clássicas isoladas são rejeitadas em modo fail-closed (`SIGNATURE_PQC_REQUIRED`). Quando uma
/// co-assinatura híbrida `ML-DSA-65` está presente, ela é verificada via `arkhe_pqc_core` sobre
/// a mesma `Sig_structure` RFC 9052 com contexto FIPS 204 canônico.
pub fn verify_cose_and_x509_with_policy(
    cose: &ParsedCoseSign1,
    canonical_claim: &[u8],
    anchors: &[AnchorCert],
    evaluation_time_unix: u64,
    policy: CosePqcPolicy,
) -> Result<CoseX509Outcome, VerifyError> {
    let Some(alg_label) = alg_name(cose.alg) else {
        return Ok(CoseX509Outcome {
            status: "SIGNATURE_UNSUPPORTED".into(),
            signature_verified: false,
            trust_root_status: "NOT_EVALUATED".into(),
            c2pa_standard_validation: "UNSUPPORTED".into(),
            provenance_verification: "NOT_PERFORMED".into(),
            signer_subject: None,
            signer_issuer: None,
            findings: vec![format!(
                "COSE algorithm {} is not supported (supported: ES256/-7, ES384/-35, EdDSA/-8, PS256/-37)",
                cose.alg
            )],
        });
    };

    // Parse certificates in x5chain
    let mut chain = Vec::with_capacity(cose.x5chain_der.len());
    for (idx, der_bytes) in cose.x5chain_der.iter().enumerate() {
        let cert = Certificate::from_der(der_bytes).map_err(|_| {
            VerifyError::InvalidInput(format!("x5chain certificate {idx} is malformed DER"))
        })?;
        chain.push(cert);
    }

    let leaf = &chain[0];
    let leaf_subject = extract_common_name(&leaf.tbs_certificate.subject)
        .unwrap_or_else(|| leaf.tbs_certificate.subject.to_string());
    let leaf_issuer = extract_common_name(&leaf.tbs_certificate.issuer)
        .unwrap_or_else(|| leaf.tbs_certificate.issuer.to_string());

    // Verify embedded payload matches canonical claim if present
    if let Some(embedded) = &cose.payload {
        if embedded.as_slice() != canonical_claim {
            return Ok(CoseX509Outcome {
                status: "SIGNATURE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec![
                    "COSE_Sign1 embedded payload does not match canonical C2PA claim".into(),
                ],
            });
        }
    }

    // 1. Validate leaf certificate constraints & validity
    if let Err(reason) = check_validity(leaf, evaluation_time_unix, "leaf") {
        return Ok(CoseX509Outcome {
            status: "CERTIFICATE_INVALID".into(),
            signature_verified: false,
            trust_root_status: "NOT_EVALUATED".into(),
            c2pa_standard_validation: "FAILED".into(),
            provenance_verification: "FAILED".into(),
            signer_subject: Some(leaf_subject),
            signer_issuer: Some(leaf_issuer),
            findings: vec![reason],
        });
    }
    match get_basic_constraints(leaf) {
        Ok(Some(bc)) if bc.ca => {
            return Ok(CoseX509Outcome {
                status: "CERTIFICATE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec!["leaf certificate must not have BasicConstraints CA=true".into()],
            });
        }
        Err(reason) => {
            return Ok(CoseX509Outcome {
                status: "CERTIFICATE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec![reason],
            });
        }
        _ => {}
    }
    match get_key_usage(leaf) {
        Ok(Some(ku)) if !ku.0.contains(KeyUsages::DigitalSignature) => {
            return Ok(CoseX509Outcome {
                status: "CERTIFICATE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec!["leaf certificate KeyUsage lacks digitalSignature".into()],
            });
        }
        Err(reason) => {
            return Ok(CoseX509Outcome {
                status: "CERTIFICATE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec![reason],
            });
        }
        _ => {}
    }

    // 2. Validate intermediate links inside x5chain
    for i in 0..chain.len().saturating_sub(1) {
        let child = &chain[i];
        let parent = &chain[i + 1];
        if child.tbs_certificate.issuer != parent.tbs_certificate.subject {
            return Ok(CoseX509Outcome {
                status: "CERTIFICATE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec![format!(
                    "x5chain issuer/subject mismatch between certificate {i} and {}",
                    i + 1
                )],
            });
        }
        if let Err(reason) = check_validity(parent, evaluation_time_unix, "intermediate CA") {
            return Ok(CoseX509Outcome {
                status: "CERTIFICATE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec![reason],
            });
        }
        match get_basic_constraints(parent) {
            Ok(Some(bc)) if bc.ca => {
                if let Some(max_len) = bc.path_len_constraint {
                    if i > max_len as usize {
                        return Ok(CoseX509Outcome {
                            status: "CERTIFICATE_INVALID".into(),
                            signature_verified: false,
                            trust_root_status: "NOT_EVALUATED".into(),
                            c2pa_standard_validation: "FAILED".into(),
                            provenance_verification: "FAILED".into(),
                            signer_subject: Some(leaf_subject),
                            signer_issuer: Some(leaf_issuer),
                            findings: vec!["intermediate CA pathLenConstraint exceeded".into()],
                        });
                    }
                }
            }
            _ => {
                return Ok(CoseX509Outcome {
                    status: "CERTIFICATE_INVALID".into(),
                    signature_verified: false,
                    trust_root_status: "NOT_EVALUATED".into(),
                    c2pa_standard_validation: "FAILED".into(),
                    provenance_verification: "FAILED".into(),
                    signer_subject: Some(leaf_subject),
                    signer_issuer: Some(leaf_issuer),
                    findings: vec!["intermediate certificate lacks BasicConstraints CA=true".into()],
                });
            }
        }
        if let Ok(Some(ku)) = get_key_usage(parent) {
            if !ku.0.contains(KeyUsages::KeyCertSign) {
                return Ok(CoseX509Outcome {
                    status: "CERTIFICATE_INVALID".into(),
                    signature_verified: false,
                    trust_root_status: "NOT_EVALUATED".into(),
                    c2pa_standard_validation: "FAILED".into(),
                    provenance_verification: "FAILED".into(),
                    signer_subject: Some(leaf_subject),
                    signer_issuer: Some(leaf_issuer),
                    findings: vec!["intermediate CA KeyUsage lacks keyCertSign".into()],
                });
            }
        }
        if let Err(reason) = verify_cert_signature(child, parent) {
            return Ok(CoseX509Outcome {
                status: "CERTIFICATE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec![reason],
            });
        }
    }

    // 3. Anchor top of chain against caller-supplied trust anchors
    let top = chain.last().expect("chain is non-empty");
    let mut matched_anchor: Option<&AnchorCert> = None;
    let mut anchor_error: Option<String> = None;
    for anchor in anchors {
        if top.tbs_certificate.issuer != anchor.cert.tbs_certificate.subject {
            continue;
        }
        if verify_cert_signature(top, &anchor.cert).is_ok() {
            matched_anchor = Some(anchor);
            break;
        } else {
            anchor_error = Some(format!(
                "certificate chain signature did not verify under anchor {}",
                anchor.anchor_id
            ));
        }
    }

    let Some(anchor) = matched_anchor else {
        let mut findings =
            vec!["certificate chain does not chain to any supplied trust anchor".into()];
        if let Some(err) = anchor_error {
            findings.push(err);
        }
        return Ok(CoseX509Outcome {
            status: "TRUST_ROOT_REJECTED".into(),
            signature_verified: false,
            trust_root_status: "MISSING".into(),
            c2pa_standard_validation: "FAILED".into(),
            provenance_verification: "FAILED".into(),
            signer_subject: Some(leaf_subject),
            signer_issuer: Some(leaf_issuer),
            findings,
        });
    };

    if anchor.status != "active" {
        return Ok(CoseX509Outcome {
            status: "TRUST_ROOT_REJECTED".into(),
            signature_verified: false,
            trust_root_status: "REVOKED".into(),
            c2pa_standard_validation: "FAILED".into(),
            provenance_verification: "FAILED".into(),
            signer_subject: Some(leaf_subject),
            signer_issuer: Some(leaf_issuer),
            findings: vec![format!(
                "trust anchor {} status is {}",
                anchor.anchor_id, anchor.status
            )],
        });
    }

    if let Err(reason) = check_validity(&anchor.cert, evaluation_time_unix, "trust anchor") {
        return Ok(CoseX509Outcome {
            status: "CERTIFICATE_INVALID".into(),
            signature_verified: false,
            trust_root_status: "EXPIRED".into(),
            c2pa_standard_validation: "FAILED".into(),
            provenance_verification: "FAILED".into(),
            signer_subject: Some(leaf_subject),
            signer_issuer: Some(leaf_issuer),
            findings: vec![reason],
        });
    }

    match get_basic_constraints(&anchor.cert) {
        Ok(Some(bc)) if bc.ca => {}
        _ => {
            return Ok(CoseX509Outcome {
                status: "TRUST_ROOT_REJECTED".into(),
                signature_verified: false,
                trust_root_status: "INVALID".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec!["trust anchor certificate lacks BasicConstraints CA=true".into()],
            });
        }
    }

    // 4. Verify COSE_Sign1 cryptographic signature over Sig_structure using leaf SPKI
    let sig_structure = cose_sig_structure(&cose.protected_raw, canonical_claim);
    let leaf_spki = leaf.tbs_certificate.subject_public_key_info.owned_to_ref();
    if let Err(reason) =
        verify_cose_sig_with_spki(cose.alg, leaf_spki, &sig_structure, &cose.signature)
    {
        return Ok(CoseX509Outcome {
            status: "SIGNATURE_INVALID".into(),
            signature_verified: false,
            trust_root_status: "ACTIVE".into(),
            c2pa_standard_validation: "FAILED".into(),
            provenance_verification: "FAILED".into(),
            signer_subject: Some(leaf_subject),
            signer_issuer: Some(leaf_issuer),
            findings: vec![reason],
        });
    }

    // 5. Enforce PQC transition policy and verify ML-DSA-65 hybrid co-signature via arkhe-pqc-core
    let pqc_required = match policy {
        CosePqcPolicy::PqcStrict => true,
        CosePqcPolicy::HybridPreferred => evaluation_time_unix >= DEFAULT_C2PA_PQC_CUTOFF_UNIX,
        CosePqcPolicy::LegacyAllowed => false,
    };

    if let Some(pqc) = &cose.pqc_cosignature {
        if pqc.alg != COSE_ALG_ML_DSA_65 {
            return Ok(CoseX509Outcome {
                status: "SIGNATURE_UNSUPPORTED".into(),
                signature_verified: false,
                trust_root_status: "ACTIVE".into(),
                c2pa_standard_validation: "UNSUPPORTED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec![format!(
                    "unsupported PQC co-signature algorithm {} (expected ML-DSA-65 / -49)",
                    pqc.alg
                )],
            });
        }
        if pqc.context.as_slice() != C2PA_PQC_FIPS204_CONTEXT {
            return Ok(CoseX509Outcome {
                status: "SIGNATURE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "ACTIVE".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec!["COSE_Sign1 hybrid ML-DSA-65 co-signature context mismatch".into()],
            });
        }
        if arkhe_pqc_core::verify_ml_dsa_65(
            &pqc.public_key,
            &sig_structure,
            &pqc.signature,
            &pqc.context,
        )
        .is_err()
        {
            return Ok(CoseX509Outcome {
                status: "SIGNATURE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "ACTIVE".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec![
                    "COSE_Sign1 hybrid ML-DSA-65 co-signature verification failed".into(),
                ],
            });
        }

        return Ok(CoseX509Outcome {
            status: "SIGNATURE_VALID".into(),
            signature_verified: true,
            trust_root_status: "ACTIVE".into(),
            c2pa_standard_validation: "COSE_SIGN1_X509_PQC_HYBRID_VERIFIED".into(),
            provenance_verification: "OFFLINE_X509_PQC_HYBRID_VERIFIED".into(),
            signer_subject: Some(leaf_subject),
            signer_issuer: Some(leaf_issuer),
            findings: vec![
                format!(
                    "COSE_Sign1 ({alg_label} + ML-DSA-65 hybrid) verified over RFC 9052 Sig_structure"
                ),
                format!(
                    "X.509 certificate chain ({} cert(s)) verified offline against active trust anchor {} ({})",
                    chain.len(),
                    anchor.anchor_id,
                    anchor.issuer_label
                ),
                "offline verification grants no execution authority; revocation freshness remains a host obligation".into(),
            ],
        });
    }

    if pqc_required {
        return Ok(CoseX509Outcome {
            status: "SIGNATURE_PQC_REQUIRED".into(),
            signature_verified: false,
            trust_root_status: "ACTIVE".into(),
            c2pa_standard_validation: "FAILED".into(),
            provenance_verification: "FAILED".into(),
            signer_subject: Some(leaf_subject),
            signer_issuer: Some(leaf_issuer),
            findings: vec![format!(
                "isolated classical COSE_Sign1 ({alg_label}) is disallowed under PQC policy; ML-DSA-65 hybrid co-signature is required"
            )],
        });
    }

    Ok(CoseX509Outcome {
        status: "SIGNATURE_VALID".into(),
        signature_verified: true,
        trust_root_status: "ACTIVE".into(),
        c2pa_standard_validation: "COSE_SIGN1_X509_VERIFIED".into(),
        provenance_verification: "OFFLINE_X509_CHAIN_VERIFIED".into(),
        signer_subject: Some(leaf_subject),
        signer_issuer: Some(leaf_issuer),
        findings: vec![
            format!(
                "COSE_Sign1 ({alg_label}) signature verified over RFC 9052 Sig_structure"
            ),
            format!(
                "X.509 certificate chain ({} cert(s)) verified offline against active trust anchor {} ({})",
                chain.len(),
                anchor.anchor_id,
                anchor.issuer_label
            ),
            "offline verification grants no execution authority; revocation freshness remains a host obligation".into(),
        ],
    })
}

/// Constrói um envelope híbrido `COSE_Sign1` com assinatura clássica e co-assinatura `ML-DSA-65`
/// no cabeçalho não protegido (`COSE_HEADER_PQC_COSIG = -65537`).
pub fn encode_cose_sign1_hybrid(
    alg: i64,
    x5chain_der: &[Vec<u8>],
    signature: &[u8],
    pqc_cosig: &PqcCoSignature,
) -> Vec<u8> {
    let protected_raw = encode_cose_protected_header(alg, x5chain_der);
    let unprotected = CborValue::Map(vec![(
        CborValue::Negative(COSE_HEADER_PQC_COSIG),
        CborValue::Array(vec![
            CborValue::Negative(pqc_cosig.alg),
            CborValue::Bytes(pqc_cosig.public_key.clone()),
            CborValue::Bytes(pqc_cosig.signature.clone()),
            CborValue::Bytes(pqc_cosig.context.clone()),
        ]),
    )]);
    encode_cbor(&CborValue::Tag(
        COSE_TAG_SIGN1,
        Box::new(CborValue::Array(vec![
            CborValue::Bytes(protected_raw),
            unprotected,
            CborValue::Null,
            CborValue::Bytes(signature.to_vec()),
        ])),
    ))
}

/// Deterministic helper to build a tagged RFC 9052 COSE_Sign1 structure with detached payload
/// and protected `alg` (1) and `x5chain` (33) headers.
pub fn encode_cose_sign1(alg: i64, x5chain_der: &[Vec<u8>], signature: &[u8]) -> Vec<u8> {
    let x5chain_val = if x5chain_der.len() == 1 {
        CborValue::Bytes(x5chain_der[0].clone())
    } else {
        CborValue::Array(
            x5chain_der
                .iter()
                .map(|c| CborValue::Bytes(c.clone()))
                .collect(),
        )
    };
    let protected_raw = encode_cbor(&CborValue::Map(vec![
        (
            CborValue::Unsigned(COSE_HEADER_ALG as u64),
            CborValue::Negative(alg),
        ),
        (CborValue::Unsigned(COSE_HEADER_X5CHAIN as u64), x5chain_val),
    ]));
    encode_cbor(&CborValue::Tag(
        COSE_TAG_SIGN1,
        Box::new(CborValue::Array(vec![
            CborValue::Bytes(protected_raw),
            CborValue::Map(Vec::new()),
            CborValue::Null,
            CborValue::Bytes(signature.to_vec()),
        ])),
    ))
}

/// Build the protected header bytes for a COSE_Sign1 with the given alg and x5chain.
pub fn encode_cose_protected_header(alg: i64, x5chain_der: &[Vec<u8>]) -> Vec<u8> {
    let x5chain_val = if x5chain_der.len() == 1 {
        CborValue::Bytes(x5chain_der[0].clone())
    } else {
        CborValue::Array(
            x5chain_der
                .iter()
                .map(|c| CborValue::Bytes(c.clone()))
                .collect(),
        )
    };
    encode_cbor(&CborValue::Map(vec![
        (
            CborValue::Unsigned(COSE_HEADER_ALG as u64),
            CborValue::Negative(alg),
        ),
        (CborValue::Unsigned(COSE_HEADER_X5CHAIN as u64), x5chain_val),
    ]))
}
