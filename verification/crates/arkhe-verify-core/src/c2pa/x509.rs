//! Validação e construção offline de certificados X.509 (RFC 5280) para cadeias C2PA.

use super::cose::{MAX_CERT_DER_BYTES, MAX_TRUST_ANCHORS};
use crate::error::VerifyError;
use const_oid::ObjectIdentifier;
use der::{asn1::BitString, referenced::OwnedToRef, Decode, Encode};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use p256::ecdsa::{
    signature::Verifier as _, Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::RsaPublicKey;
use sha2::{Sha256, Sha384, Sha512};
use x509_cert::{
    ext::pkix::{BasicConstraints, KeyUsage, KeyUsages},
    Certificate,
};

pub(super) const OID_EC_PUBLIC_KEY: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
pub(super) const OID_SECP256R1: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
pub(super) const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
pub(super) const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
pub(super) const OID_RSA_ENCRYPTION: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
pub(super) const OID_RSASSA_PSS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const OID_SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const OID_SHA384_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const OID_SHA512_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const OID_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");

pub(super) fn verify_cert_signature(
    child: &Certificate,
    issuer: &Certificate,
) -> Result<(), String> {
    let tbs_der = child
        .tbs_certificate
        .to_der()
        .map_err(|_| "failed to encode child TBS certificate".to_string())?;
    let sig_bytes = child
        .signature
        .as_bytes()
        .ok_or_else(|| "certificate signature bitstring is malformed".to_string())?;
    let spki = issuer
        .tbs_certificate
        .subject_public_key_info
        .owned_to_ref();

    if child.signature_algorithm.oid == OID_ECDSA_WITH_SHA256 {
        if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
            return Err("issuer SPKI is not EC for ecdsa-with-SHA256 certificate".into());
        }
        let key_bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| "issuer EC public key is malformed".to_string())?;
        let vk = P256VerifyingKey::from_sec1_bytes(key_bytes)
            .map_err(|_| "issuer P-256 public key is invalid".to_string())?;
        let sig = P256Signature::from_der(sig_bytes)
            .map_err(|_| "certificate ECDSA DER signature is malformed".to_string())?;
        vk.verify(&tbs_der, &sig)
            .map_err(|_| "X.509 certificate ECDSA P-256 signature verification failed".to_string())
    } else if child.signature_algorithm.oid == OID_ECDSA_WITH_SHA384 {
        if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
            return Err("issuer SPKI is not EC for ecdsa-with-SHA384 certificate".into());
        }
        let key_bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| "issuer EC public key is malformed".to_string())?;
        let vk = P384VerifyingKey::from_sec1_bytes(key_bytes)
            .map_err(|_| "issuer P-384 public key is invalid".to_string())?;
        let sig = P384Signature::from_der(sig_bytes)
            .map_err(|_| "certificate ECDSA P-384 DER signature is malformed".to_string())?;
        vk.verify(&tbs_der, &sig)
            .map_err(|_| "X.509 certificate ECDSA P-384 signature verification failed".to_string())
    } else if child.signature_algorithm.oid == OID_ED25519 {
        if spki.algorithm.oid != OID_ED25519 {
            return Err("issuer SPKI is not Ed25519 for id-Ed25519 certificate".into());
        }
        let key_bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| "issuer Ed25519 public key is malformed".to_string())?;
        let key_arr: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| "issuer Ed25519 public key must be 32 bytes".to_string())?;
        let vk = Ed25519VerifyingKey::from_bytes(&key_arr)
            .map_err(|_| "issuer Ed25519 public key is invalid".to_string())?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| "certificate Ed25519 signature must be 64 bytes".to_string())?;
        let sig = Ed25519Signature::from_bytes(&sig_arr);
        vk.verify_strict(&tbs_der, &sig)
            .map_err(|_| "X.509 certificate Ed25519 signature verification failed".to_string())
    } else if child.signature_algorithm.oid == OID_SHA256_WITH_RSA
        || child.signature_algorithm.oid == OID_SHA384_WITH_RSA
        || child.signature_algorithm.oid == OID_SHA512_WITH_RSA
        || child.signature_algorithm.oid == OID_RSASSA_PSS
    {
        use rsa::signature::Verifier as RsaVerifier;
        if spki.algorithm.oid != OID_RSA_ENCRYPTION && spki.algorithm.oid != OID_RSASSA_PSS {
            return Err("issuer SPKI is not RSA for RSA-signed certificate".into());
        }
        let key_bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| "issuer RSA public key is malformed".to_string())?;
        let rsa_pub = RsaPublicKey::from_pkcs1_der(key_bytes)
            .map_err(|_| "issuer RSA public key is invalid PKCS#1 DER".to_string())?;
        if child.signature_algorithm.oid == OID_SHA256_WITH_RSA {
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(rsa_pub);
            let sig = rsa::pkcs1v15::Signature::try_from(sig_bytes)
                .map_err(|_| "certificate RSA-SHA256 signature is malformed".to_string())?;
            vk.verify(&tbs_der, &sig).map_err(|_| {
                "X.509 certificate RSA-SHA256 signature verification failed".to_string()
            })
        } else if child.signature_algorithm.oid == OID_SHA384_WITH_RSA {
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha384>::new(rsa_pub);
            let sig = rsa::pkcs1v15::Signature::try_from(sig_bytes)
                .map_err(|_| "certificate RSA-SHA384 signature is malformed".to_string())?;
            vk.verify(&tbs_der, &sig).map_err(|_| {
                "X.509 certificate RSA-SHA384 signature verification failed".to_string()
            })
        } else if child.signature_algorithm.oid == OID_SHA512_WITH_RSA {
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha512>::new(rsa_pub);
            let sig = rsa::pkcs1v15::Signature::try_from(sig_bytes)
                .map_err(|_| "certificate RSA-SHA512 signature is malformed".to_string())?;
            vk.verify(&tbs_der, &sig).map_err(|_| {
                "X.509 certificate RSA-SHA512 signature verification failed".to_string()
            })
        } else {
            let vk = rsa::pss::VerifyingKey::<Sha256>::new(rsa_pub);
            let sig = rsa::pss::Signature::try_from(sig_bytes)
                .map_err(|_| "certificate RSA-PSS signature is malformed".to_string())?;
            vk.verify(&tbs_der, &sig)
                .map_err(|_| "X.509 certificate RSA-PSS signature verification failed".to_string())
        }
    } else {
        Err(format!(
            "unsupported X.509 signature algorithm OID {}",
            child.signature_algorithm.oid
        ))
    }
}

pub(super) fn check_validity(
    cert: &Certificate,
    evaluation_time_unix: u64,
    label: &str,
) -> Result<(), String> {
    let not_before = cert
        .tbs_certificate
        .validity
        .not_before
        .to_unix_duration()
        .as_secs();
    let not_after = cert
        .tbs_certificate
        .validity
        .not_after
        .to_unix_duration()
        .as_secs();
    if evaluation_time_unix < not_before {
        return Err(format!(
            "{label} certificate is not yet valid at evaluation_time_unix={evaluation_time_unix} (not_before={not_before})"
        ));
    }
    if evaluation_time_unix > not_after {
        return Err(format!(
            "{label} certificate expired at evaluation_time_unix={evaluation_time_unix} (not_after={not_after})"
        ));
    }
    Ok(())
}

pub(super) fn get_basic_constraints(
    cert: &Certificate,
) -> Result<Option<BasicConstraints>, String> {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return Ok(None);
    };
    for ext in exts.iter() {
        if ext.extn_id == OID_BASIC_CONSTRAINTS {
            let bc = BasicConstraints::from_der(ext.extn_value.as_bytes())
                .map_err(|_| "malformed BasicConstraints extension".to_string())?;
            return Ok(Some(bc));
        }
    }
    Ok(None)
}

pub(super) fn get_key_usage(cert: &Certificate) -> Result<Option<KeyUsage>, String> {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return Ok(None);
    };
    for ext in exts.iter() {
        if ext.extn_id == OID_KEY_USAGE {
            let ku = KeyUsage::from_der(ext.extn_value.as_bytes())
                .map_err(|_| "malformed KeyUsage extension".to_string())?;
            return Ok(Some(ku));
        }
    }
    Ok(None)
}

pub(super) fn extract_common_name(name: &x509_cert::name::Name) -> Option<String> {
    for rdn in name.0.iter() {
        for atv in rdn.0.iter() {
            if atv.oid == OID_COMMON_NAME {
                if let Ok(s) = std::str::from_utf8(atv.value.value()) {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct AnchorCert {
    pub anchor_id: String,
    pub issuer_label: String,
    pub status: String,
    pub cert: Certificate,
}

/// Constrói um certificado X.509 v3 (RFC 5280) em DER assinado com P-256 (`ecdsa-with-SHA256`).
#[allow(clippy::too_many_arguments)]
pub fn build_p256_cert_der(
    serial: u8,
    subject_cn: &str,
    issuer_cn: &str,
    not_before_unix: u64,
    not_after_unix: u64,
    subject_verifying_key: &P256VerifyingKey,
    issuer_signing_key: &p256::ecdsa::SigningKey,
    is_ca: bool,
) -> Result<Vec<u8>, VerifyError> {
    use der::asn1::OctetString;
    use der::{Any, DateTime};
    use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use std::str::FromStr;
    use x509_cert::{
        ext::Extension,
        name::Name,
        serial_number::SerialNumber,
        time::{Time, Validity},
        TbsCertificate, Version,
    };

    let subject = Name::from_str(&format!("CN={subject_cn}"))
        .map_err(|_| VerifyError::InvalidInput("invalid subject CN".into()))?;
    let issuer = Name::from_str(&format!("CN={issuer_cn}"))
        .map_err(|_| VerifyError::InvalidInput("invalid issuer CN".into()))?;

    let nb = DateTime::from_unix_duration(core::time::Duration::from_secs(not_before_unix))
        .map_err(|_| VerifyError::InvalidInput("invalid not_before".into()))?;
    let na = DateTime::from_unix_duration(core::time::Duration::from_secs(not_after_unix))
        .map_err(|_| VerifyError::InvalidInput("invalid not_after".into()))?;

    let validity = Validity {
        not_before: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(nb)),
        not_after: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(na)),
    };

    let curve_any = Any::encode_from(&OID_SECP256R1)
        .map_err(|_| VerifyError::InvalidInput("failed to encode curve OID".into()))?;
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_EC_PUBLIC_KEY,
            parameters: Some(curve_any),
        },
        subject_public_key: BitString::from_bytes(
            subject_verifying_key.to_sec1_point(false).as_bytes(),
        )
        .map_err(|_| VerifyError::InvalidInput("failed to encode P-256 SPKI".into()))?,
    };

    let bc_der = BasicConstraints {
        ca: is_ca,
        path_len_constraint: None,
    }
    .to_der()
    .map_err(|_| VerifyError::InvalidInput("failed to encode BasicConstraints".into()))?;
    let ku_flags = if is_ca {
        KeyUsages::KeyCertSign | KeyUsages::CRLSign
    } else {
        KeyUsages::DigitalSignature.into()
    };
    let ku_der = KeyUsage(ku_flags)
        .to_der()
        .map_err(|_| VerifyError::InvalidInput("failed to encode KeyUsage".into()))?;

    let extensions = vec![
        Extension {
            extn_id: OID_BASIC_CONSTRAINTS,
            critical: true,
            extn_value: OctetString::new(bc_der)
                .map_err(|_| VerifyError::InvalidInput("octet string error".into()))?,
        },
        Extension {
            extn_id: OID_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(ku_der)
                .map_err(|_| VerifyError::InvalidInput("octet string error".into()))?,
        },
    ];

    let sig_alg = AlgorithmIdentifierOwned {
        oid: OID_ECDSA_WITH_SHA256,
        parameters: None,
    };

    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::from(serial),
        signature: sig_alg.clone(),
        issuer,
        validity,
        subject,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };

    let tbs_der = tbs
        .to_der()
        .map_err(|_| VerifyError::InvalidInput("failed to encode TBS".into()))?;
    use p256::ecdsa::signature::Signer as _;
    let sig: P256Signature = issuer_signing_key.sign(&tbs_der);
    let sig_der = sig.to_der();

    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(sig_der.as_bytes())
            .map_err(|_| VerifyError::InvalidInput("failed to encode cert sig".into()))?,
    };
    cert.to_der()
        .map_err(|_| VerifyError::InvalidInput("failed to encode X.509 cert".into()))
}

/// Constrói um certificado X.509 v3 (RFC 5280) em DER assinado com Ed25519 (`id-Ed25519`).
#[allow(clippy::too_many_arguments)]
pub fn build_ed25519_cert_der(
    serial: u8,
    subject_cn: &str,
    issuer_cn: &str,
    not_before_unix: u64,
    not_after_unix: u64,
    subject_verifying_key: &Ed25519VerifyingKey,
    issuer_signing_key: &ed25519_dalek::SigningKey,
    is_ca: bool,
) -> Result<Vec<u8>, VerifyError> {
    use der::asn1::OctetString;
    use der::DateTime;
    use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use std::str::FromStr;
    use x509_cert::{
        ext::Extension,
        name::Name,
        serial_number::SerialNumber,
        time::{Time, Validity},
        TbsCertificate, Version,
    };

    let subject = Name::from_str(&format!("CN={subject_cn}"))
        .map_err(|_| VerifyError::InvalidInput("invalid subject CN".into()))?;
    let issuer = Name::from_str(&format!("CN={issuer_cn}"))
        .map_err(|_| VerifyError::InvalidInput("invalid issuer CN".into()))?;

    let nb = DateTime::from_unix_duration(core::time::Duration::from_secs(not_before_unix))
        .map_err(|_| VerifyError::InvalidInput("invalid not_before".into()))?;
    let na = DateTime::from_unix_duration(core::time::Duration::from_secs(not_after_unix))
        .map_err(|_| VerifyError::InvalidInput("invalid not_after".into()))?;

    let validity = Validity {
        not_before: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(nb)),
        not_after: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(na)),
    };

    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_ED25519,
            parameters: None,
        },
        subject_public_key: BitString::from_bytes(subject_verifying_key.as_bytes())
            .map_err(|_| VerifyError::InvalidInput("failed to encode Ed25519 SPKI".into()))?,
    };

    let bc_der = BasicConstraints {
        ca: is_ca,
        path_len_constraint: None,
    }
    .to_der()
    .map_err(|_| VerifyError::InvalidInput("failed to encode BasicConstraints".into()))?;
    let ku_flags = if is_ca {
        KeyUsages::KeyCertSign | KeyUsages::CRLSign
    } else {
        KeyUsages::DigitalSignature.into()
    };
    let ku_der = KeyUsage(ku_flags)
        .to_der()
        .map_err(|_| VerifyError::InvalidInput("failed to encode KeyUsage".into()))?;

    let extensions = vec![
        Extension {
            extn_id: OID_BASIC_CONSTRAINTS,
            critical: true,
            extn_value: OctetString::new(bc_der)
                .map_err(|_| VerifyError::InvalidInput("octet string error".into()))?,
        },
        Extension {
            extn_id: OID_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(ku_der)
                .map_err(|_| VerifyError::InvalidInput("octet string error".into()))?,
        },
    ];

    let sig_alg = AlgorithmIdentifierOwned {
        oid: OID_ED25519,
        parameters: None,
    };

    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::from(serial),
        signature: sig_alg.clone(),
        issuer,
        validity,
        subject,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };

    let tbs_der = tbs
        .to_der()
        .map_err(|_| VerifyError::InvalidInput("failed to encode TBS".into()))?;
    use ed25519_dalek::Signer as _;
    let sig = issuer_signing_key.sign(&tbs_der);

    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(&sig.to_bytes())
            .map_err(|_| VerifyError::InvalidInput("failed to encode cert sig".into()))?,
    };
    cert.to_der()
        .map_err(|_| VerifyError::InvalidInput("failed to encode X.509 cert".into()))
}

/// Faz o parsing de um ou mais certificados X.509 em PEM para entradas `AnchorCert` ativas.
pub fn parse_pem_trust_anchors(pem: &str) -> Result<Vec<AnchorCert>, VerifyError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let mut anchors = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after_start = &rest[start..];
        let Some(end_rel) = after_start.find(END) else {
            return Err(VerifyError::InvalidInput(
                "unterminated PEM CERTIFICATE block".into(),
            ));
        };
        let block = &after_start[..end_rel + END.len()];
        let (label, der_bytes) = der::pem::decode_vec(block.as_bytes()).map_err(|_| {
            VerifyError::InvalidInput("failed to decode PEM certificate block".into())
        })?;
        if label != "CERTIFICATE" {
            return Err(VerifyError::InvalidInput(
                "unexpected PEM label in trust anchors".into(),
            ));
        }
        if der_bytes.is_empty() || der_bytes.len() > MAX_CERT_DER_BYTES {
            return Err(VerifyError::InvalidInput(
                "trust anchor certificate DER is empty or exceeds size limit".into(),
            ));
        }
        if anchors.len() >= MAX_TRUST_ANCHORS {
            return Err(VerifyError::InvalidInput(
                "trust anchors exceed maximum count of 64".into(),
            ));
        }
        let cert = Certificate::from_der(&der_bytes).map_err(|_| {
            VerifyError::InvalidInput("trust anchor certificate is malformed DER".into())
        })?;
        let issuer_label = extract_common_name(&cert.tbs_certificate.subject)
            .unwrap_or_else(|| cert.tbs_certificate.subject.to_string());
        anchors.push(AnchorCert {
            anchor_id: format!("pem-anchor-{}", anchors.len() + 1),
            issuer_label,
            status: "active".into(),
            cert,
        });
        rest = &after_start[end_rel + END.len()..];
    }

    if anchors.is_empty() {
        return Err(VerifyError::InvalidInput(
            "trust_anchors_pem contains no PEM CERTIFICATE blocks".into(),
        ));
    }
    Ok(anchors)
}
