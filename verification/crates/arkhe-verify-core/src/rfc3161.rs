//! Pure offline RFC 3161 CMS `TimeStampToken` (`SignedData`) parser, verifier,
//! and `TimeStampReq` / `TimeStampResp` DER codec.
//!
//! Performs zero network, filesystem, or wall-clock I/O. All certificate
//! validity checks are evaluated deterministically against the `TSTInfo.genTime`
//! embedded inside the signed timestamp token.

use const_oid::ObjectIdentifier;
use der::{referenced::OwnedToRef, Decode, Encode};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use p256::ecdsa::{
    signature::Verifier as _, Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};
use sha2::{Digest, Sha256};
use spki::SubjectPublicKeyInfoRef;
use x509_cert::{
    ext::pkix::{BasicConstraints, KeyUsage, KeyUsages},
    Certificate,
};

const MAX_RFC3161_DER_BYTES: usize = 128 * 1024;
const MAX_CERT_CHAIN_LEN: usize = 8;

/// OID 2.16.840.1.101.3.4.2.1 (id-sha256)
pub const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
/// OID 1.2.840.113549.1.7.2 (id-signedData)
pub const OID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
/// OID 1.2.840.113549.1.9.16.1.4 (id-ct-TSTInfo)
pub const OID_CT_TST_INFO: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
/// OID 1.2.840.113549.1.9.3 (id-contentType)
pub const OID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
/// OID 1.2.840.113549.1.9.4 (id-messageDigest)
pub const OID_MESSAGE_DIGEST: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
/// OID 1.2.840.10045.2.1 (id-ecPublicKey)
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// OID 1.2.840.10045.3.1.7 (secp256r1 / prime256v1)
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
/// OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
const OID_ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
/// OID 1.3.101.112 (id-Ed25519)
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
/// OID 2.5.29.19 (id-ce-basicConstraints)
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
/// OID 2.5.29.15 (id-ce-keyUsage)
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
/// OID 1.3.6.1.4.1.99999.1 (Arkhe default TSA policy OID)
const OID_ARKHE_TSA_POLICY: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1");

/// Verified metadata extracted from an RFC 3161 CMS `TimeStampToken`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRfc3161Token {
    pub message_imprint: [u8; 32],
    pub gen_time: u64,
    pub serial_number: Vec<u8>,
    pub tsa_subject: String,
}

#[derive(Debug, Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    value: &'a [u8],
    raw: &'a [u8],
    rest: &'a [u8],
}

fn parse_tlv(input: &[u8]) -> Result<Tlv<'_>, String> {
    if input.len() < 2 {
        return Err("truncated DER TLV".into());
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let num_bytes = usize::from(len_byte & 0x7f);
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err("invalid DER length encoding".into());
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + num_bytes)
    };
    let end = header_len
        .checked_add(len)
        .ok_or_else(|| "DER length overflow".to_string())?;
    if end > input.len() {
        return Err("DER element exceeds buffer".into());
    }
    Ok(Tlv {
        tag,
        value: &input[header_len..end],
        raw: &input[..end],
        rest: &input[end..],
    })
}

fn expect_tag<'a>(input: &'a [u8], expected_tag: u8, label: &str) -> Result<Tlv<'a>, String> {
    let tlv = parse_tlv(input)?;
    if tlv.tag != expected_tag {
        return Err(format!(
            "unexpected DER tag 0x{:02x} for {label} (expected 0x{:02x})",
            tlv.tag, expected_tag
        ));
    }
    Ok(tlv)
}

fn encode_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + value.len());
    out.push(tag);
    if value.len() < 128 {
        out.push(value.len() as u8);
    } else if value.len() <= 0xff {
        out.push(0x81);
        out.push(value.len() as u8);
    } else if value.len() <= 0xffff {
        out.push(0x82);
        out.push((value.len() >> 8) as u8);
        out.push((value.len() & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push((value.len() >> 16) as u8);
        out.push(((value.len() >> 8) & 0xff) as u8);
        out.push((value.len() & 0xff) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn encode_integer_u64(v: u64) -> Vec<u8> {
    let mut bytes = v.to_be_bytes().to_vec();
    while bytes.len() > 1 && bytes[0] == 0 {
        bytes.remove(0);
    }
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0x00);
    }
    encode_tlv(0x02, &bytes)
}

fn encode_alg_id(oid: &ObjectIdentifier, include_null: bool) -> Result<Vec<u8>, String> {
    let mut body = oid
        .to_der()
        .map_err(|_| "failed to DER-encode OID".to_string())?;
    if include_null {
        body.extend_from_slice(&[0x05, 0x00]);
    }
    Ok(encode_tlv(0x30, &body))
}

/// Convert Unix epoch seconds to UTC ASN.1 GeneralizedTime string `YYYYMMDDHHMMSSZ`.
pub fn format_generalized_time(unix_secs: u64) -> String {
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let days = (unix_secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z")
}

/// Parse an ASN.1 GeneralizedTime (`YYYYMMDDHHMMSS[.frac]Z`) into Unix epoch seconds.
pub fn parse_generalized_time(bytes: &[u8]) -> Result<u64, String> {
    let s = std::str::from_utf8(bytes).map_err(|_| "non-UTF8 GeneralizedTime".to_string())?;
    if !s.ends_with('Z') || s.len() < 15 {
        return Err("GeneralizedTime must be UTC ending with Z".into());
    }
    let core = &s[..14];
    if !core.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid digits in GeneralizedTime".into());
    }
    // Optional fractional seconds before 'Z'
    let tail = &s[14..s.len() - 1];
    if !tail.is_empty() && (!tail.starts_with('.') || !tail[1..].bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("invalid fractional seconds in GeneralizedTime".into());
    }
    let year: i64 = core[0..4].parse().map_err(|_| "invalid year".to_string())?;
    let month: u32 = core[4..6].parse().map_err(|_| "invalid month".to_string())?;
    let day: u32 = core[6..8].parse().map_err(|_| "invalid day".to_string())?;
    let hour: u64 = core[8..10].parse().map_err(|_| "invalid hour".to_string())?;
    let minute: u64 = core[10..12]
        .parse()
        .map_err(|_| "invalid minute".to_string())?;
    let second: u64 = core[12..14]
        .parse()
        .map_err(|_| "invalid second".to_string())?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return Err("out-of-range GeneralizedTime component".into());
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    if days < 0 {
        return Err("GeneralizedTime before Unix epoch".into());
    }
    Ok((days as u64) * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Build an RFC 3161 `TimeStampReq` DER payload requesting a SHA-256 timestamp
/// with `certReq = true`.
pub fn build_timestamp_req_der(message_imprint: &[u8; 32], nonce: Option<u64>) -> Result<Vec<u8>, String> {
    let version = encode_integer_u64(1);
    let sha256_alg = encode_alg_id(&OID_SHA256, true)?;
    let mut imprint_body = sha256_alg;
    imprint_body.extend_from_slice(&encode_tlv(0x04, message_imprint));
    let message_imprint_seq = encode_tlv(0x30, &imprint_body);

    let mut req_body = Vec::new();
    req_body.extend_from_slice(&version);
    req_body.extend_from_slice(&message_imprint_seq);
    if let Some(n) = nonce {
        req_body.extend_from_slice(&encode_integer_u64(n));
    }
    // certReq BOOLEAN TRUE
    req_body.extend_from_slice(&encode_tlv(0x01, &[0xff]));
    Ok(encode_tlv(0x30, &req_body))
}

/// Parse an RFC 3161 `TimeStampResp` DER payload, verify `PKIStatus` is
/// `granted` (0) or `grantedWithMods` (1), and return the embedded CMS
/// `TimeStampToken` (`ContentInfo`) DER bytes.
pub fn parse_timestamp_resp_der(resp_der: &[u8]) -> Result<Vec<u8>, String> {
    if resp_der.is_empty() || resp_der.len() > MAX_RFC3161_DER_BYTES {
        return Err("RFC 3161 TimeStampResp outside size bounds".into());
    }
    let outer = expect_tag(resp_der, 0x30, "TimeStampResp")?;
    if !outer.rest.is_empty() {
        return Err("trailing bytes after TimeStampResp".into());
    }
    let status_info = expect_tag(outer.value, 0x30, "PKIStatusInfo")?;
    let status_int = expect_tag(status_info.value, 0x02, "PKIStatus")?;
    let status = if status_int.value.len() == 1 {
        status_int.value[0]
    } else {
        return Err("unsupported PKIStatus integer length".into());
    };
    if status != 0 && status != 1 {
        return Err(format!("RFC 3161 TSA rejected request with PKIStatus={status}"));
    }
    if status_info.rest.is_empty() {
        return Err("TimeStampResp missing TimeStampToken".into());
    }
    let token = expect_tag(status_info.rest, 0x30, "TimeStampToken ContentInfo")?;
    if !token.rest.is_empty() {
        return Err("trailing bytes after TimeStampToken".into());
    }
    Ok(token.raw.to_vec())
}

/// Build an RFC 3161 `TSTInfo` DER structure.
pub fn build_tst_info_der(
    message_imprint: &[u8; 32],
    serial_number: u64,
    gen_time: u64,
) -> Result<Vec<u8>, String> {
    let version = encode_integer_u64(1);
    let policy = OID_ARKHE_TSA_POLICY
        .to_der()
        .map_err(|_| "failed to encode policy OID".to_string())?;
    let sha256_alg = encode_alg_id(&OID_SHA256, true)?;
    let mut imprint_body = sha256_alg;
    imprint_body.extend_from_slice(&encode_tlv(0x04, message_imprint));
    let msg_imprint = encode_tlv(0x30, &imprint_body);
    let serial = encode_integer_u64(serial_number);
    let gen_time_str = format_generalized_time(gen_time);
    let gen_time_tlv = encode_tlv(0x18, gen_time_str.as_bytes());

    let mut body = Vec::new();
    body.extend_from_slice(&version);
    body.extend_from_slice(&policy);
    body.extend_from_slice(&msg_imprint);
    body.extend_from_slice(&serial);
    body.extend_from_slice(&gen_time_tlv);
    Ok(encode_tlv(0x30, &body))
}

fn parse_tst_info(tst_der: &[u8]) -> Result<([u8; 32], u64, Vec<u8>), String> {
    let seq = expect_tag(tst_der, 0x30, "TSTInfo")?;
    if !seq.rest.is_empty() {
        return Err("trailing bytes after TSTInfo".into());
    }
    // version INTEGER (1)
    let version = expect_tag(seq.value, 0x02, "TSTInfo.version")?;
    if version.value != [1] {
        return Err("unsupported TSTInfo version (expected 1)".into());
    }
    // policy OBJECT IDENTIFIER
    let policy = expect_tag(version.rest, 0x06, "TSTInfo.policy")?;
    let _policy_oid =
        ObjectIdentifier::from_der(policy.raw).map_err(|_| "invalid TSTInfo policy OID")?;

    // messageImprint SEQUENCE { hashAlgorithm AlgorithmIdentifier, hashedMessage OCTET STRING }
    let imprint_seq = expect_tag(policy.rest, 0x30, "TSTInfo.messageImprint")?;
    let hash_alg_seq = expect_tag(imprint_seq.value, 0x30, "MessageImprint.hashAlgorithm")?;
    let hash_oid_tlv = expect_tag(hash_alg_seq.value, 0x06, "hashAlgorithm.oid")?;
    let hash_oid = ObjectIdentifier::from_der(hash_oid_tlv.raw)
        .map_err(|_| "invalid MessageImprint hashAlgorithm OID")?;
    if hash_oid != OID_SHA256 {
        return Err("RFC 3161 TSTInfo messageImprint must use SHA-256".into());
    }
    let hashed_msg = expect_tag(hash_alg_seq.rest, 0x04, "MessageImprint.hashedMessage")?;
    if !hashed_msg.rest.is_empty() {
        return Err("trailing bytes in MessageImprint".into());
    }
    let imprint: [u8; 32] = hashed_msg
        .value
        .try_into()
        .map_err(|_| "RFC 3161 SHA-256 messageImprint must be 32 bytes".to_string())?;

    // serialNumber INTEGER
    let serial = expect_tag(imprint_seq.rest, 0x02, "TSTInfo.serialNumber")?;
    // genTime GeneralizedTime
    let gen_time_tlv = expect_tag(serial.rest, 0x18, "TSTInfo.genTime")?;
    let gen_time = parse_generalized_time(gen_time_tlv.value)?;

    Ok((imprint, gen_time, serial.value.to_vec()))
}

fn verify_sig_with_spki(
    sig_alg_oid: ObjectIdentifier,
    spki: SubjectPublicKeyInfoRef<'_>,
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), String> {
    if sig_alg_oid == OID_ECDSA_WITH_SHA256 {
        if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
            return Err("signer SPKI is not EC for ecdsa-with-SHA256".into());
        }
        let curve_oid: ObjectIdentifier = spki
            .algorithm
            .parameters
            .ok_or_else(|| "EC SPKI missing curve parameter".to_string())?
            .decode_as()
            .map_err(|_| "invalid EC curve OID".to_string())?;
        if curve_oid != OID_SECP256R1 {
            return Err("EC SPKI curve is not P-256 (secp256r1)".into());
        }
        let key_bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| "malformed EC public key bitstring".to_string())?;
        let vk = P256VerifyingKey::from_sec1_bytes(key_bytes)
            .map_err(|_| "invalid P-256 public key".to_string())?;
        let sig = P256Signature::from_der(signature_bytes)
            .or_else(|_| P256Signature::from_slice(signature_bytes))
            .map_err(|_| "malformed P-256 ECDSA signature".to_string())?;
        vk.verify(message, &sig)
            .map_err(|_| "ECDSA P-256 signature verification failed".to_string())
    } else if sig_alg_oid == OID_ED25519 {
        if spki.algorithm.oid != OID_ED25519 {
            return Err("signer SPKI is not Ed25519".into());
        }
        let key_bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| "malformed Ed25519 public key bitstring".to_string())?;
        let arr: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| "Ed25519 public key must be 32 bytes".to_string())?;
        let vk = Ed25519VerifyingKey::from_bytes(&arr)
            .map_err(|_| "invalid Ed25519 public key".to_string())?;
        if vk.is_weak() {
            return Err("weak Ed25519 public key".into());
        }
        let sig_arr: [u8; 64] = signature_bytes
            .try_into()
            .map_err(|_| "Ed25519 signature must be 64 bytes".to_string())?;
        let sig = Ed25519Signature::from_bytes(&sig_arr);
        vk.verify_strict(message, &sig)
            .map_err(|_| "Ed25519 signature verification failed".to_string())
    } else {
        Err(format!("unsupported signature algorithm OID {sig_alg_oid}"))
    }
}

/// Verify an X.509 certificate chain `[leaf, intermediate...]` against a set of
/// pinned root CA DER certificates at deterministic `evaluation_time_unix`.
/// Zero wall-clock or network I/O is performed.
pub fn verify_x509_chain(
    chain_certs: &[Certificate],
    pinned_roots_der: &[Vec<u8>],
    evaluation_time_unix: u64,
) -> Result<(), String> {
    if chain_certs.is_empty() || chain_certs.len() > MAX_CERT_CHAIN_LEN {
        return Err("X.509 certificate chain empty or exceeds bounds".into());
    }
    if pinned_roots_der.is_empty() {
        return Err("pinned X.509 root certificates must not be empty".into());
    }
    let mut roots = Vec::with_capacity(pinned_roots_der.len());
    for root_der in pinned_roots_der {
        let cert = Certificate::from_der(root_der)
            .map_err(|_| "invalid pinned root X.509 DER certificate".to_string())?;
        roots.push(cert);
    }

    let check_validity = |cert: &Certificate, label: &str| -> Result<(), String> {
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
        if evaluation_time_unix < not_before || evaluation_time_unix > not_after {
            return Err(format!(
                "{label} certificate not valid at timestamp {evaluation_time_unix}"
            ));
        }
        Ok(())
    };

    let check_ca = |cert: &Certificate, expect_ca: bool, label: &str| -> Result<(), String> {
        let Some(exts) = &cert.tbs_certificate.extensions else {
            if expect_ca {
                return Err(format!("{label} CA certificate missing BasicConstraints"));
            }
            return Ok(());
        };
        let mut found_bc = false;
        for ext in exts.iter() {
            if ext.extn_id == OID_BASIC_CONSTRAINTS {
                let bc = BasicConstraints::from_der(ext.extn_value.as_bytes())
                    .map_err(|_| format!("malformed BasicConstraints on {label}"))?;
                if bc.ca != expect_ca {
                    return Err(format!(
                        "{label} BasicConstraints ca={} (expected {expect_ca})",
                        bc.ca
                    ));
                }
                found_bc = true;
            } else if expect_ca && ext.extn_id == OID_KEY_USAGE {
                let ku = KeyUsage::from_der(ext.extn_value.as_bytes())
                    .map_err(|_| format!("malformed KeyUsage on {label}"))?;
                if !ku.0.contains(KeyUsages::KeyCertSign) {
                    return Err(format!("{label} CA certificate missing KeyCertSign"));
                }
            }
        }
        if expect_ca && !found_bc {
            return Err(format!("{label} CA certificate missing BasicConstraints"));
        }
        Ok(())
    };

    let verify_cert_issued_by = |child: &Certificate, issuer: &Certificate| -> Result<(), String> {
        if child.tbs_certificate.issuer != issuer.tbs_certificate.subject {
            return Err("X.509 certificate issuer DN does not match parent subject DN".into());
        }
        let tbs_der = child
            .tbs_certificate
            .to_der()
            .map_err(|_| "failed to encode child TBS certificate".to_string())?;
        let sig_bytes = child
            .signature
            .as_bytes()
            .ok_or_else(|| "malformed X.509 certificate signature bitstring".to_string())?;
        verify_sig_with_spki(
            child.signature_algorithm.oid,
            issuer
                .tbs_certificate
                .subject_public_key_info
                .owned_to_ref(),
            &tbs_der,
            sig_bytes,
        )
    };

    // Leaf checks.
    check_validity(&chain_certs[0], "leaf")?;
    check_ca(&chain_certs[0], false, "leaf")?;

    // Intermediate chain links.
    for i in 0..chain_certs.len() - 1 {
        let child = &chain_certs[i];
        let parent = &chain_certs[i + 1];
        check_validity(parent, "intermediate")?;
        check_ca(parent, true, "intermediate")?;
        verify_cert_issued_by(child, parent)?;
    }

    // Anchor top of chain against one of the pinned roots.
    let top = chain_certs.last().expect("non-empty chain");
    let top_der = top
        .to_der()
        .map_err(|_| "failed to re-encode top certificate".to_string())?;
    for root in &roots {
        let root_der = root
            .to_der()
            .map_err(|_| "failed to re-encode root certificate".to_string())?;
        if top_der == root_der {
            check_validity(root, "root")?;
            check_ca(root, true, "root")?;
            return Ok(());
        }
        if top.tbs_certificate.issuer == root.tbs_certificate.subject
            && check_validity(root, "root").is_ok()
            && check_ca(root, true, "root").is_ok()
            && verify_cert_issued_by(top, root).is_ok()
        {
            return Ok(());
        }
    }

    Err("X.509 certificate chain does not anchor to any pinned root CA".into())
}

/// Extract the unverified `(message_imprint, gen_time, serial_number)` from an
/// RFC 3161 CMS `TimeStampToken` (`ContentInfo` wrapping `SignedData`).
/// Callers must still verify the token cryptographically via
/// [`verify_rfc3161_cms_token`] against pinned X.509 roots.
pub fn extract_rfc3161_cms_tst_info(
    token_der: &[u8],
) -> Result<([u8; 32], u64, Vec<u8>), String> {
    if token_der.is_empty() || token_der.len() > MAX_RFC3161_DER_BYTES {
        return Err("RFC 3161 CMS token outside size bounds".into());
    }
    let ci = expect_tag(token_der, 0x30, "CMS ContentInfo")?;
    if !ci.rest.is_empty() {
        return Err("trailing bytes after CMS ContentInfo".into());
    }
    let ct_tlv = expect_tag(ci.value, 0x06, "ContentInfo.contentType")?;
    let ct_oid = ObjectIdentifier::from_der(ct_tlv.raw)
        .map_err(|_| "invalid ContentInfo contentType OID")?;
    if ct_oid != OID_SIGNED_DATA {
        return Err("RFC 3161 token ContentInfo is not CMS SignedData".into());
    }
    let content_ctx = expect_tag(ct_tlv.rest, 0xA0, "ContentInfo.content [0]")?;
    let sd = expect_tag(content_ctx.value, 0x30, "CMS SignedData")?;
    let sd_version = expect_tag(sd.value, 0x02, "SignedData.version")?;
    let digest_algs = expect_tag(sd_version.rest, 0x31, "SignedData.digestAlgorithms")?;
    let eci = expect_tag(digest_algs.rest, 0x30, "SignedData.encapContentInfo")?;
    let ect_tlv = expect_tag(eci.value, 0x06, "EncapsulatedContentInfo.eContentType")?;
    let ect_oid = ObjectIdentifier::from_der(ect_tlv.raw)
        .map_err(|_| "invalid EncapsulatedContentInfo eContentType OID")?;
    if ect_oid != OID_CT_TST_INFO {
        return Err("CMS SignedData eContentType is not id-ct-TSTInfo".into());
    }
    let econtent_ctx = expect_tag(ect_tlv.rest, 0xA0, "EncapsulatedContentInfo.eContent [0]")?;
    let econtent_oct = expect_tag(econtent_ctx.value, 0x04, "eContent OCTET STRING")?;
    parse_tst_info(econtent_oct.value)
}

/// Offline verification of a DER-encoded RFC 3161 CMS `TimeStampToken`
/// (`ContentInfo` wrapping `SignedData` wrapping `TSTInfo`) against an expected
/// SHA-256 `message_imprint` and pinned TSA X.509 root certificate(s).
pub fn verify_rfc3161_cms_token(
    token_der: &[u8],
    expected_imprint: &[u8; 32],
    pinned_root_certs_der: &[Vec<u8>],
) -> Result<VerifiedRfc3161Token, String> {
    if token_der.is_empty() || token_der.len() > MAX_RFC3161_DER_BYTES {
        return Err("RFC 3161 CMS token outside size bounds".into());
    }
    // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT ANY }
    let ci = expect_tag(token_der, 0x30, "CMS ContentInfo")?;
    if !ci.rest.is_empty() {
        return Err("trailing bytes after CMS ContentInfo".into());
    }
    let ct_tlv = expect_tag(ci.value, 0x06, "ContentInfo.contentType")?;
    let ct_oid = ObjectIdentifier::from_der(ct_tlv.raw)
        .map_err(|_| "invalid ContentInfo contentType OID")?;
    if ct_oid != OID_SIGNED_DATA {
        return Err("RFC 3161 token ContentInfo is not CMS SignedData".into());
    }
    let content_ctx = expect_tag(ct_tlv.rest, 0xA0, "ContentInfo.content [0]")?;
    if !content_ctx.rest.is_empty() {
        return Err("trailing bytes in CMS ContentInfo".into());
    }

    // SignedData ::= SEQUENCE {
    //   version INTEGER,
    //   digestAlgorithms SET OF AlgorithmIdentifier,
    //   encapContentInfo EncapsulatedContentInfo,
    //   certificates [0] IMPLICIT CertificateSet OPTIONAL,
    //   crls [1] IMPLICIT RevocationInfoChoices OPTIONAL,
    //   signerInfos SET OF SignerInfo
    // }
    let sd = expect_tag(content_ctx.value, 0x30, "CMS SignedData")?;
    if !sd.rest.is_empty() {
        return Err("trailing bytes after CMS SignedData".into());
    }
    let _sd_version = expect_tag(sd.value, 0x02, "SignedData.version")?;
    let _digest_algs = expect_tag(_sd_version.rest, 0x31, "SignedData.digestAlgorithms")?;

    // EncapsulatedContentInfo ::= SEQUENCE { eContentType OID, eContent [0] EXPLICIT OCTET STRING }
    let eci = expect_tag(_digest_algs.rest, 0x30, "SignedData.encapContentInfo")?;
    let ect_tlv = expect_tag(eci.value, 0x06, "EncapsulatedContentInfo.eContentType")?;
    let ect_oid = ObjectIdentifier::from_der(ect_tlv.raw)
        .map_err(|_| "invalid EncapsulatedContentInfo eContentType OID")?;
    if ect_oid != OID_CT_TST_INFO {
        return Err("CMS SignedData eContentType is not id-ct-TSTInfo".into());
    }
    let econtent_ctx = expect_tag(ect_tlv.rest, 0xA0, "EncapsulatedContentInfo.eContent [0]")?;
    let econtent_oct = expect_tag(econtent_ctx.value, 0x04, "eContent OCTET STRING")?;
    let tst_info_der = econtent_oct.value;
    let (imprint, gen_time, serial_number) = parse_tst_info(tst_info_der)?;
    if &imprint != expected_imprint {
        return Err("RFC 3161 TSTInfo messageImprint does not match expected digest".into());
    }

    // Optional certificates [0] IMPLICIT and crls [1] IMPLICIT
    let mut cursor = eci.rest;
    let mut certs = Vec::new();
    if !cursor.is_empty() && cursor[0] == 0xA0 {
        let certs_tlv = parse_tlv(cursor)?;
        let mut cert_cursor = certs_tlv.value;
        while !cert_cursor.is_empty() {
            if certs.len() >= MAX_CERT_CHAIN_LEN {
                return Err("CMS SignedData certificate set exceeds bounds".into());
            }
            let one = expect_tag(cert_cursor, 0x30, "CMS Certificate")?;
            let cert = Certificate::from_der(one.raw)
                .map_err(|_| "malformed X.509 certificate inside CMS SignedData".to_string())?;
            certs.push(cert);
            cert_cursor = one.rest;
        }
        cursor = certs_tlv.rest;
    }
    if !cursor.is_empty() && cursor[0] == 0xA1 {
        let crls_tlv = parse_tlv(cursor)?;
        cursor = crls_tlv.rest;
    }
    if certs.is_empty() {
        return Err("RFC 3161 CMS SignedData missing TSA X.509 certificates".into());
    }

    // signerInfos SET OF SignerInfo
    let signer_infos_set = expect_tag(cursor, 0x31, "SignedData.signerInfos")?;
    if !signer_infos_set.rest.is_empty() {
        return Err("trailing bytes after SignedData.signerInfos".into());
    }
    let signer_info = expect_tag(signer_infos_set.value, 0x30, "CMS SignerInfo")?;

    // SignerInfo ::= SEQUENCE {
    //   version INTEGER,
    //   sid SignerIdentifier (IssuerAndSerialNumber SEQUENCE or [0] SubjectKeyIdentifier),
    //   digestAlgorithm AlgorithmIdentifier,
    //   signedAttrs [0] IMPLICIT SignedAttributes OPTIONAL,
    //   signatureAlgorithm AlgorithmIdentifier,
    //   signature OCTET STRING
    // }
    let si_ver = expect_tag(signer_info.value, 0x02, "SignerInfo.version")?;
    let sid = parse_tlv(si_ver.rest)?;
    let digest_alg = expect_tag(sid.rest, 0x30, "SignerInfo.digestAlgorithm")?;
    let digest_oid_tlv = expect_tag(digest_alg.value, 0x06, "SignerInfo.digestAlgorithm.oid")?;
    let digest_oid = ObjectIdentifier::from_der(digest_oid_tlv.raw)
        .map_err(|_| "invalid SignerInfo digestAlgorithm OID")?;
    if digest_oid != OID_SHA256 {
        return Err("RFC 3161 SignerInfo digestAlgorithm must be SHA-256".into());
    }

    let mut si_cursor = digest_alg.rest;
    let signed_payload: Vec<u8> = if !si_cursor.is_empty() && si_cursor[0] == 0xA0 {
        let attrs_tlv = parse_tlv(si_cursor)?;
        si_cursor = attrs_tlv.rest;

        // Verify required CMS signedAttrs: contentType == id-ct-TSTInfo and messageDigest == SHA-256(tst_info_der)
        let expected_econtent_digest: [u8; 32] = Sha256::digest(tst_info_der).into();
        let mut saw_content_type = false;
        let mut saw_message_digest = false;
        let mut attr_cursor = attrs_tlv.value;
        while !attr_cursor.is_empty() {
            let attr = expect_tag(attr_cursor, 0x30, "CMS Attribute")?;
            let attr_oid_tlv = expect_tag(attr.value, 0x06, "Attribute.attrType")?;
            let attr_oid = ObjectIdentifier::from_der(attr_oid_tlv.raw)
                .map_err(|_| "invalid CMS Attribute OID")?;
            let attr_vals = expect_tag(attr_oid_tlv.rest, 0x31, "Attribute.attrValues")?;
            if attr_oid == OID_CONTENT_TYPE {
                let val = expect_tag(attr_vals.value, 0x06, "contentType value")?;
                let oid = ObjectIdentifier::from_der(val.raw)
                    .map_err(|_| "invalid contentType value OID")?;
                if oid != OID_CT_TST_INFO {
                    return Err("CMS signedAttrs contentType is not id-ct-TSTInfo".into());
                }
                saw_content_type = true;
            } else if attr_oid == OID_MESSAGE_DIGEST {
                let val = expect_tag(attr_vals.value, 0x04, "messageDigest value")?;
                if val.value != expected_econtent_digest.as_slice() {
                    return Err("CMS signedAttrs messageDigest does not match TSTInfo".into());
                }
                saw_message_digest = true;
            }
            attr_cursor = attr.rest;
        }
        if !saw_content_type || !saw_message_digest {
            return Err("CMS signedAttrs missing required contentType or messageDigest".into());
        }
        // RFC 5652 §5.4: signature is computed over DER SET OF (tag 0x31) of signedAttrs
        encode_tlv(0x31, attrs_tlv.value)
    } else {
        tst_info_der.to_vec()
    };

    let sig_alg_seq = expect_tag(si_cursor, 0x30, "SignerInfo.signatureAlgorithm")?;
    let sig_alg_oid_tlv = expect_tag(sig_alg_seq.value, 0x06, "signatureAlgorithm.oid")?;
    let sig_alg_oid = ObjectIdentifier::from_der(sig_alg_oid_tlv.raw)
        .map_err(|_| "invalid SignerInfo signatureAlgorithm OID")?;
    let sig_oct = expect_tag(sig_alg_seq.rest, 0x04, "SignerInfo.signature")?;

    // Order chain so leaf certificate is at index 0, verify X.509 chain against pinned roots at gen_time.
    verify_x509_chain(&certs, pinned_root_certs_der, gen_time)?;

    // Verify CMS signature using leaf TSA certificate's SPKI.
    let leaf = &certs[0];
    verify_sig_with_spki(
        sig_alg_oid,
        leaf.tbs_certificate.subject_public_key_info.owned_to_ref(),
        &signed_payload,
        sig_oct.value,
    )?;

    Ok(VerifiedRfc3161Token {
        message_imprint: imprint,
        gen_time,
        serial_number,
        tsa_subject: leaf.tbs_certificate.subject.to_string(),
    })
}

/// Build a real RFC 3161 CMS `TimeStampToken` (`ContentInfo` -> `SignedData` -> `TSTInfo`)
/// signed with a P-256 TSA leaf key and embedding `cert_chain_der` (`[leaf, intermediate...]`).
pub fn build_rfc3161_cms_token_der(
    message_imprint: &[u8; 32],
    serial_number: u64,
    gen_time: u64,
    tsa_signing_key: &p256::ecdsa::SigningKey,
    cert_chain_der: &[Vec<u8>],
) -> Result<Vec<u8>, String> {
    use p256::ecdsa::signature::Signer as _;
    if cert_chain_der.is_empty() {
        return Err("cert_chain_der must include at least the TSA leaf certificate".into());
    }
    let leaf = Certificate::from_der(&cert_chain_der[0])
        .map_err(|_| "invalid TSA leaf certificate DER".to_string())?;
    let tst_info_der = build_tst_info_der(message_imprint, serial_number, gen_time)?;

    // signedAttrs: contentType + messageDigest
    let ct_oid_der = OID_CONTENT_TYPE.to_der().map_err(|e| e.to_string())?;
    let tst_oid_der = OID_CT_TST_INFO.to_der().map_err(|e| e.to_string())?;
    let mut attr_ct_body = ct_oid_der;
    attr_ct_body.extend_from_slice(&encode_tlv(0x31, &tst_oid_der));
    let attr_ct = encode_tlv(0x30, &attr_ct_body);

    let md_oid_der = OID_MESSAGE_DIGEST.to_der().map_err(|e| e.to_string())?;
    let tst_digest: [u8; 32] = Sha256::digest(&tst_info_der).into();
    let mut attr_md_body = md_oid_der;
    attr_md_body.extend_from_slice(&encode_tlv(0x31, &encode_tlv(0x04, &tst_digest)));
    let attr_md = encode_tlv(0x30, &attr_md_body);

    let mut attrs_inner = Vec::new();
    attrs_inner.extend_from_slice(&attr_ct);
    attrs_inner.extend_from_slice(&attr_md);

    let signed_attrs_for_sig = encode_tlv(0x31, &attrs_inner);
    let sig: P256Signature = tsa_signing_key.sign(&signed_attrs_for_sig);
    let sig_der = sig.to_der();

    // IssuerAndSerialNumber
    let issuer_der = leaf
        .tbs_certificate
        .issuer
        .to_der()
        .map_err(|e| e.to_string())?;
    let serial_der = leaf
        .tbs_certificate
        .serial_number
        .to_der()
        .map_err(|e| e.to_string())?;
    let mut ias_body = issuer_der;
    ias_body.extend_from_slice(&serial_der);
    let sid = encode_tlv(0x30, &ias_body);

    let sha256_alg = encode_alg_id(&OID_SHA256, true)?;
    let ecdsa_alg = encode_alg_id(&OID_ECDSA_WITH_SHA256, false)?;

    let mut signer_info_body = Vec::new();
    signer_info_body.extend_from_slice(&encode_integer_u64(1));
    signer_info_body.extend_from_slice(&sid);
    signer_info_body.extend_from_slice(&sha256_alg);
    signer_info_body.extend_from_slice(&encode_tlv(0xA0, &attrs_inner));
    signer_info_body.extend_from_slice(&ecdsa_alg);
    signer_info_body.extend_from_slice(&encode_tlv(0x04, sig_der.as_bytes()));
    let signer_info = encode_tlv(0x30, &signer_info_body);

    // EncapsulatedContentInfo
    let mut eci_body = tst_oid_der;
    eci_body.extend_from_slice(&encode_tlv(0xA0, &encode_tlv(0x04, &tst_info_der)));
    let eci = encode_tlv(0x30, &eci_body);

    let mut certs_inner = Vec::new();
    for c in cert_chain_der {
        certs_inner.extend_from_slice(c);
    }

    // SignedData
    let mut sd_body = Vec::new();
    sd_body.extend_from_slice(&encode_integer_u64(3));
    sd_body.extend_from_slice(&encode_tlv(0x31, &sha256_alg));
    sd_body.extend_from_slice(&eci);
    sd_body.extend_from_slice(&encode_tlv(0xA0, &certs_inner));
    sd_body.extend_from_slice(&encode_tlv(0x31, &signer_info));
    let signed_data = encode_tlv(0x30, &sd_body);

    // ContentInfo
    let mut ci_body = OID_SIGNED_DATA.to_der().map_err(|e| e.to_string())?;
    ci_body.extend_from_slice(&encode_tlv(0xA0, &signed_data));
    Ok(encode_tlv(0x30, &ci_body))
}

/// Wrap a CMS `TimeStampToken` DER in an RFC 3161 `TimeStampResp` (`PKIStatus = granted (0)`).
pub fn build_rfc3161_cms_resp_der(token_der: &[u8]) -> Vec<u8> {
    let status_info = encode_tlv(0x30, &encode_integer_u64(0));
    let mut body = status_info;
    body.extend_from_slice(token_der);
    encode_tlv(0x30, &body)
}

/// Build a deterministic P-256 TSA root CA + leaf certificate pair from 32-byte seeds
/// for offline RFC 3161 CMS verification fixtures and mock TSA servers.
pub fn build_p256_tsa_chain_from_seeds(
    root_seed: &[u8; 32],
    leaf_seed: &[u8; 32],
    not_before_unix: u64,
    not_after_unix: u64,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let root_key = p256::ecdsa::SigningKey::from_bytes(root_seed.into())
        .map_err(|_| "invalid P-256 root seed".to_string())?;
    let leaf_key = p256::ecdsa::SigningKey::from_bytes(leaf_seed.into())
        .map_err(|_| "invalid P-256 leaf seed".to_string())?;
    let root_der = crate::c2pa::cose::build_p256_cert_der(
        1,
        "Arkhe TSA Root CA",
        "Arkhe TSA Root CA",
        not_before_unix,
        not_after_unix,
        root_key.verifying_key(),
        &root_key,
        true,
    )
    .map_err(|e| e.to_string())?;
    let leaf_der = crate::c2pa::cose::build_p256_cert_der(
        2,
        "Arkhe TSA Signer",
        "Arkhe TSA Root CA",
        not_before_unix,
        not_after_unix,
        leaf_key.verifying_key(),
        &root_key,
        false,
    )
    .map_err(|e| e.to_string())?;
    Ok((root_der, leaf_der))
}

/// Sign an RFC 3161 CMS `TimeStampToken` DER using a P-256 leaf seed and certificate chain.
pub fn build_rfc3161_cms_token_from_seed(
    message_imprint: &[u8; 32],
    serial_number: u64,
    gen_time: u64,
    leaf_seed: &[u8; 32],
    cert_chain_der: &[Vec<u8>],
) -> Result<Vec<u8>, String> {
    let leaf_key = p256::ecdsa::SigningKey::from_bytes(leaf_seed.into())
        .map_err(|_| "invalid P-256 leaf seed".to_string())?;
    build_rfc3161_cms_token_der(
        message_imprint,
        serial_number,
        gen_time,
        &leaf_key,
        cert_chain_der,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::c2pa::cose::build_p256_cert_der;
    use p256::ecdsa::SigningKey as P256SigningKey;

    fn test_tsa_chain() -> (Vec<u8>, Vec<u8>, P256SigningKey) {
        let root_key = P256SigningKey::from_bytes(&[0x11u8; 32].into()).unwrap();
        let leaf_key = P256SigningKey::from_bytes(&[0x22u8; 32].into()).unwrap();
        let root_der = build_p256_cert_der(
            1,
            "Arkhe Test TSA Root CA",
            "Arkhe Test TSA Root CA",
            1_000,
            10_000,
            root_key.verifying_key(),
            &root_key,
            true,
        )
        .unwrap();
        let leaf_der = build_p256_cert_der(
            2,
            "Arkhe Test TSA Signer",
            "Arkhe Test TSA Root CA",
            1_000,
            10_000,
            leaf_key.verifying_key(),
            &root_key,
            false,
        )
        .unwrap();
        (root_der, leaf_der, leaf_key)
    }

    #[test]
    fn rfc3161_cms_token_roundtrip_verifies_and_rejects_tampering() {
        let (root_der, leaf_der, leaf_key) = test_tsa_chain();
        let imprint = [0xABu8; 32];
        let req_der = build_timestamp_req_der(&imprint, Some(77)).unwrap();
        assert_eq!(req_der[0], 0x30);

        let token_der =
            build_rfc3161_cms_token_der(&imprint, 42, 5_000, &leaf_key, &[leaf_der.clone()])
                .unwrap();
        let resp_der = build_rfc3161_cms_resp_der(&token_der);
        let extracted = parse_timestamp_resp_der(&resp_der).unwrap();
        assert_eq!(extracted, token_der);

        let verified =
            verify_rfc3161_cms_token(&extracted, &imprint, std::slice::from_ref(&root_der))
                .expect("valid CMS TimeStampToken must verify");
        assert_eq!(verified.gen_time, 5_000);
        assert_eq!(verified.message_imprint, imprint);

        // Wrong imprint rejected.
        let mut wrong_imprint = imprint;
        wrong_imprint[0] ^= 1;
        assert!(verify_rfc3161_cms_token(
            &extracted,
            &wrong_imprint,
            std::slice::from_ref(&root_der)
        )
        .is_err());

        // Untrusted root rejected.
        let rogue_root_key = P256SigningKey::from_bytes(&[0x33u8; 32].into()).unwrap();
        let rogue_root = build_p256_cert_der(
            9,
            "Rogue Root CA",
            "Rogue Root CA",
            1_000,
            10_000,
            rogue_root_key.verifying_key(),
            &rogue_root_key,
            true,
        )
        .unwrap();
        assert!(verify_rfc3161_cms_token(&extracted, &imprint, &[rogue_root]).is_err());

        // Expired timestamp outside cert validity rejected.
        let expired_token =
            build_rfc3161_cms_token_der(&imprint, 43, 20_000, &leaf_key, &[leaf_der]).unwrap();
        assert!(verify_rfc3161_cms_token(&expired_token, &imprint, &[root_der]).is_err());
    }
}
